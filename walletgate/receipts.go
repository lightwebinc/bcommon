package walletgate

import (
	"bufio"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Receipt is one line of the receipt log. A call from a listed caller
// writes two: "decide" before the wallet is asked, allowed or refused, and
// "done" after an allowed call, with the answer's hash, before the answer
// leaves. Refusals made before a listed caller is known are counted and
// written as one "refusals" line at a time (Log.Flush). Each line names the
// SHA-384 of the line before it, so a line removed or changed breaks the
// chain at that point.
type Receipt struct {
	Seq   uint64 `json:"seq"`
	Time  string `json:"time"`
	Event string `json:"event"`
	// Ref is, on a done line, the seq of its decide line.
	Ref        uint64   `json:"ref,omitempty"`
	Caller     string   `json:"caller,omitempty"`
	Originator string   `json:"originator,omitempty"`
	Call       string   `json:"call,omitempty"`
	Perms      []string `json:"permissions,omitempty"`
	// Level is the BRC-43 security level, absent for a call with no key.
	Level        *int   `json:"level,omitempty"`
	Protocol     string `json:"protocol,omitempty"`
	KeyID        string `json:"key_id,omitempty"`
	Counterparty string `json:"counterparty,omitempty"`
	Args         string `json:"args_sha384,omitempty"`
	// Spend is a createAction's outputs and estimated fee.
	Spend    uint64 `json:"spend,omitempty"`
	Allow    bool   `json:"allow"`
	Reason   string `json:"reason,omitempty"`
	Evidence string `json:"evidence,omitempty"`
	Answer   string `json:"answer_sha384,omitempty"`
	// OK is, on a done line, whether the wallet answered without an error.
	OK *bool `json:"ok,omitempty"`
	// Refund is, on a done line, that the wallet answered with an error of
	// its own, so the call's spend is given back. A call that timed out or
	// whose answer was lost is not refunded.
	Refund bool `json:"refund,omitempty"`
	// Counts and Prefixes are, on a refusals line, the refusals by reason
	// and by the caller key's first PrefixLen hex characters.
	Counts   map[string]uint64 `json:"counts,omitempty"`
	Prefixes map[string]uint64 `json:"caller_prefixes,omitempty"`
	// Checkpoint is, on the first line of a rotated log, what the lines
	// before it left open.
	Checkpoint *Checkpoint `json:"checkpoint,omitempty"`
	Prev       string      `json:"prev"`
}

// Checkpoint is the state a rotated log carries into the next file: the
// day's spend and calls of each caller, and the spends still waiting for
// their done line.
type Checkpoint struct {
	Day     string              `json:"day"`
	Spent   map[string]uint64   `json:"spent,omitempty"`
	Calls   map[string]uint64   `json:"calls,omitempty"`
	Pending map[string]reserved `json:"pending,omitempty"`
}

// Events.
const (
	EventDecide     = "decide"
	EventDone       = "done"
	EventRefusals   = "refusals"
	EventRecovered  = "recovered"
	EventCheckpoint = "checkpoint"
)

// Refusal reasons the gate itself gives.
const (
	ReasonUnauthenticated = "unauthenticated"
	ReasonUnknownCaller   = "unknown caller"
	ReasonUnknownCall     = "unknown call"
	ReasonMethod          = "method"
	ReasonTooLarge        = "too large"
	ReasonArgs            = "arguments"
	ReasonReserved        = "reserved"
	ReasonCallCeiling     = "over the per-call ceiling"
	ReasonDayCeiling      = "over the per-day ceiling"
	ReasonCallsPerDay     = "over the calls per day"
	ReasonRate            = "refusals over the caller's rate"
	ReasonDecider         = "decider failed"
)

// PrefixLen is how much of a caller key a refusals line keeps, and
// MaxPrefixes how many prefixes one line counts apart; the rest count as
// "other".
const (
	PrefixLen   = 16
	MaxPrefixes = 32
)

// genesis is the prev of the first line.
var genesis = strings.Repeat("0", 2*sha512.Size384)

// ErrChain is a receipt log whose chain does not hold: a line changed or
// removed. The gate does not start on one; the log is kept for whoever looks
// into it, and a new one is begun beside it.
var ErrChain = errors.New("walletgate: the receipt log's chain is broken")

// MaxLine bounds one receipt line.
const MaxLine = 1 << 20

// Log is the receipt log: one JSON line a record, appended and synced
// before the gate goes on. It keeps each caller's spend and calls for the
// UTC day, rebuilt from the log when it is opened, which the per-day
// bounds are checked against.
type Log struct {
	path string
	now  func() time.Time

	mu   sync.Mutex
	f    *os.File
	seq  uint64
	prev string
	size int64
	// broken is the first write that failed: the file may hold part of a
	// line, so nothing more is appended to it.
	broken error

	day     string
	spent   map[string]uint64
	calls   map[string]uint64
	pending map[uint64]reserved

	// The refusal counters have their own lock, so counting never waits
	// on a sync.
	refMu    sync.Mutex
	counts   map[string]uint64
	prefixes map[string]uint64
}

type reserved struct {
	Day    string `json:"day"`
	Caller string `json:"caller"`
	Spend  uint64 `json:"spend"`
}

func newLog(path string, now func() time.Time) *Log {
	if now == nil {
		now = time.Now
	}
	return &Log{path: path, now: now, prev: genesis, spent: map[string]uint64{}, calls: map[string]uint64{},
		pending: map[uint64]reserved{}, counts: map[string]uint64{}, prefixes: map[string]uint64{}}
}

// OpenLog opens or creates the receipt log at path (mode 0600), checks its
// chain and rebuilds the day's spend and calls from it. A last line cut
// short (a crash while it was written) is removed, and a "recovered" line
// says so. now is the clock; nil is time.Now.
func OpenLog(path string, now func() time.Time) (*Log, error) {
	l := newLog(path, now)
	if err := finishRotation(path); err != nil {
		return nil, err
	}
	_, statErr := os.Stat(path)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if errors.Is(statErr, os.ErrNotExist) {
		if err := syncDir(path); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	l.f = f
	good, cut, err := l.replay(f, l.now().UTC())
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	l.size = good
	if cut > 0 {
		if err := f.Truncate(good); err != nil {
			_ = f.Close()
			return nil, err
		}
		if _, err := l.appendLocked(Receipt{Event: EventRecovered, Allow: false, Reason: "a last line of " + strconv.FormatInt(cut, 10) + " bytes, cut short, was removed"}); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return l, nil
}

func syncDir(path string) error {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// Close writes the refusals counted since the last flush and closes the
// log.
func (l *Log) Close() error {
	ferr := l.Flush()
	l.mu.Lock()
	defer l.mu.Unlock()
	return errors.Join(ferr, l.f.Close())
}

// VerifyLog checks a receipt log's chain and answers how many lines it has.
// A last line cut short is ErrChain here: OpenLog is what removes one.
func VerifyLog(r io.Reader) (uint64, error) {
	l := newLog("", nil)
	_, cut, err := l.replay(r, l.now().UTC())
	if err == nil && cut > 0 {
		err = fmt.Errorf("%w: the last line is cut short", ErrChain)
	}
	return l.seq, err
}

// replay reads the log and answers the offset after its last whole line and
// the length of a cut last line.
func (l *Log) replay(r io.Reader, now time.Time) (good, cut int64, err error) {
	br := bufio.NewReaderSize(r, 64<<10)
	l.day = now.Format(time.DateOnly)
	for {
		line, rerr := br.ReadBytes('\n')
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return good, 0, rerr
		}
		if len(line) == 0 {
			return good, 0, nil
		}
		if line[len(line)-1] != '\n' {
			return good, int64(len(line)), nil
		}
		if len(line) > MaxLine {
			return good, 0, fmt.Errorf("%w: line %d is too long", ErrChain, l.seq+1)
		}
		body := line[:len(line)-1]
		var rc Receipt
		if err := json.Unmarshal(body, &rc); err != nil {
			return good, 0, fmt.Errorf("%w: line %d: %v", ErrChain, l.seq+1, err)
		}
		// A rotated log begins with a checkpoint that carries the chain on
		// from the file before it.
		if good == 0 && rc.Event == EventCheckpoint && rc.Seq > 0 {
			l.seq, l.prev = rc.Seq-1, rc.Prev
		}
		if rc.Seq != l.seq+1 || rc.Prev != l.prev {
			return good, 0, fmt.Errorf("%w at line %d", ErrChain, l.seq+1)
		}
		l.account(&rc)
		l.seq, l.prev = rc.Seq, lineHash(body)
		good += int64(len(line))
		if errors.Is(rerr, io.EOF) {
			return good, 0, nil
		}
	}
}

func lineHash(line []byte) string {
	h := sha512.Sum384(line)
	return hex.EncodeToString(h[:])
}

func dayOf(rfc3339 string) string {
	if t, err := time.Parse(time.RFC3339Nano, rfc3339); err == nil {
		return t.UTC().Format(time.DateOnly)
	}
	return ""
}

// account keeps the day's spend and calls: an allowed decide counts a call
// and reserves its spend, a done the wallet refused with an error of its
// own gives the spend back.
func (l *Log) account(rc *Receipt) {
	switch rc.Event {
	case EventDecide:
		if !rc.Allow {
			return
		}
		day := dayOf(rc.Time)
		if day == l.day {
			l.calls[rc.Caller]++
		}
		if rc.Spend > 0 {
			l.pending[rc.Seq] = reserved{Day: day, Caller: rc.Caller, Spend: rc.Spend}
			if day == l.day {
				l.spent[rc.Caller] += rc.Spend
			}
		}
	case EventDone:
		res, ok := l.pending[rc.Ref]
		delete(l.pending, rc.Ref)
		if ok && rc.Refund && res.Day == l.day && l.spent[res.Caller] >= res.Spend {
			l.spent[res.Caller] -= res.Spend
		}
	case EventCheckpoint:
		if c := rc.Checkpoint; c != nil {
			if c.Day == l.day {
				for k, v := range c.Spent {
					l.spent[k] += v
				}
				for k, v := range c.Calls {
					l.calls[k] += v
				}
			}
			for k, v := range c.Pending {
				if n, err := strconv.ParseUint(k, 10, 64); err == nil {
					l.pending[n] = v
				}
			}
		}
	}
}

// rollDay starts a new day's spend and calls when the date has changed.
func (l *Log) rollDay(t time.Time) {
	if d := t.Format(time.DateOnly); d != l.day {
		l.day = d
		l.spent = map[string]uint64{}
		l.calls = map[string]uint64{}
	}
}

// Decide appends a decide line. An allowed receipt is first held to the
// caller's calls per day and, when it spends, to its spend per day, under
// the same lock, and written as a refusal when it would go over. It answers
// the line as written, with its seq; an error means nothing was written and
// the call must not go on.
func (l *Log) Decide(rc Receipt, lim Limits) (Receipt, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rc = l.limitLocked(rc, lim)
	rc.Event = EventDecide
	return l.appendLocked(rc)
}

// Within answers rc as Decide would hold it to the day's limits now,
// without writing: a gate learns before writing whether a call is a
// refusal. Decide holds it again under its lock.
func (l *Log) Within(rc Receipt, lim Limits) Receipt {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.limitLocked(rc, lim)
}

func (l *Log) limitLocked(rc Receipt, lim Limits) Receipt {
	l.rollDay(l.now().UTC())
	if rc.Allow && l.calls[rc.Caller] >= lim.CallsPerDay {
		rc.Allow, rc.Reason = false, ReasonCallsPerDay
	}
	if rc.Allow && rc.Spend > 0 && (rc.Spend > lim.SpendPerDay || l.spent[rc.Caller] > lim.SpendPerDay-rc.Spend) {
		rc.Allow, rc.Reason = false, ReasonDayCeiling
	}
	return rc
}

// Done appends the done line of an allowed call. refund gives its spend
// back: only for an error the wallet itself answered.
func (l *Log) Done(ref uint64, answer []byte, ok, refund bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	h := sha512.Sum384(answer)
	_, err := l.appendLocked(Receipt{Event: EventDone, Ref: ref, Allow: true, Answer: hex.EncodeToString(h[:]), OK: &ok, Refund: refund})
	return err
}

// appendLocked writes one line with one clock reading for its time and for
// the day it counts in.
func (l *Log) appendLocked(rc Receipt) (Receipt, error) {
	if l.broken != nil {
		return rc, l.broken
	}
	t := l.now().UTC()
	l.rollDay(t)
	rc.Seq = l.seq + 1
	rc.Prev = l.prev
	rc.Time = t.Format(time.RFC3339Nano)
	line, err := json.Marshal(rc)
	if err != nil {
		return rc, err
	}
	if len(line)+1 > MaxLine {
		return rc, errors.New("walletgate: receipt too large")
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		l.broken = fmt.Errorf("walletgate: receipt log: %w", err)
		return rc, l.broken
	}
	if err := l.f.Sync(); err != nil {
		l.broken = fmt.Errorf("walletgate: receipt log: %w", err)
		return rc, l.broken
	}
	l.size += int64(len(line)) + 1
	l.account(&rc)
	l.seq, l.prev = rc.Seq, lineHash(line)
	return rc, nil
}

// Count counts one refusal made before a listed caller is known, in memory;
// Flush writes the counts. caller is the key in hex, or empty.
func (l *Log) Count(reason, caller string) {
	l.refMu.Lock()
	defer l.refMu.Unlock()
	l.counts[reason]++
	if caller == "" {
		return
	}
	p := caller
	if len(p) > PrefixLen {
		p = p[:PrefixLen]
	}
	if _, seen := l.prefixes[p]; !seen && len(l.prefixes) >= MaxPrefixes {
		p = "other"
	}
	l.prefixes[p]++
}

// Flush writes the refusals counted since the last flush as one refusals
// line, when there are any. A gate calls it every 30 to 60 seconds.
func (l *Log) Flush() error {
	l.refMu.Lock()
	counts, prefixes := l.counts, l.prefixes
	if len(counts) == 0 {
		l.refMu.Unlock()
		return nil
	}
	l.counts, l.prefixes = map[string]uint64{}, map[string]uint64{}
	l.refMu.Unlock()
	l.mu.Lock()
	_, err := l.appendLocked(Receipt{Event: EventRefusals, Counts: counts, Prefixes: prefixes})
	l.mu.Unlock()
	if err != nil {
		// Not written: the counts are kept for the next flush.
		l.refMu.Lock()
		for k, v := range counts {
			l.counts[k] += v
		}
		for k, v := range prefixes {
			if _, seen := l.prefixes[k]; !seen && len(l.prefixes) >= MaxPrefixes {
				k = "other"
			}
			l.prefixes[k] += v
		}
		l.refMu.Unlock()
	}
	return err
}

// Size is the log file's size in bytes, for an alarm and for rotation.
func (l *Log) Size() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.size
}

// rotateStep, when set (tests only), is called after each step of Rotate;
// an error stops Rotate there, as a crash would.
var rotateStep func(step int) error

// The steps of Rotate, for rotateStep.
const (
	stepTmpWritten = iota + 1
	stepOldAside
	stepNewInPlace
	stepDirSynced
)

func (l *Log) step(n int) error {
	if rotateStep == nil {
		return nil
	}
	return rotateStep(n)
}

// Rotate closes the log as path.<last seq> and begins a new one at path
// whose first line is a checkpoint: it names the last line of the old file
// as its prev, so the chain runs on across files, and carries the day's
// spend and calls and the spends of the day still open.
//
// The checkpoint is written and synced to path.tmp first; then the log is
// renamed aside, path.tmp renamed to path and the directory synced. A crash
// before the first rename leaves the log as it was; one after it leaves
// path.tmp beside the rotated file, which OpenLog puts in place. Any
// failure after the first rename stops the log (every call refused) until
// it is opened again.
func (l *Log) Rotate() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.broken != nil {
		return l.broken
	}
	t := l.now().UTC()
	l.rollDay(t)
	cp := &Checkpoint{Day: l.day, Spent: l.spent, Calls: l.calls, Pending: map[string]reserved{}}
	for k, v := range l.pending {
		// A spend reserved on an earlier day no longer counts against
		// anything: it is not carried.
		if v.Day == l.day {
			cp.Pending[strconv.FormatUint(k, 10)] = v
		}
	}
	rc := Receipt{Seq: l.seq + 1, Prev: l.prev, Time: t.Format(time.RFC3339Nano), Event: EventCheckpoint, Checkpoint: cp}
	line, err := json.Marshal(rc)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if len(line) > MaxLine {
		return errors.New("walletgate: the checkpoint is over the line bound; the log is not rotated")
	}
	tmp := l.path + ".tmp"
	if err := writeSynced(tmp, line); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := l.step(stepTmpWritten); err != nil {
		return err
	}
	old := fmt.Sprintf("%s.%020d", l.path, l.seq)
	if err := os.Rename(l.path, old); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	fail := func(err error) error {
		l.broken = fmt.Errorf("walletgate: receipt log rotation: %w", err)
		return l.broken
	}
	if err := l.step(stepOldAside); err != nil {
		return fail(err)
	}
	if err := os.Rename(tmp, l.path); err != nil {
		return fail(err)
	}
	if err := l.step(stepNewInPlace); err != nil {
		return fail(err)
	}
	if err := syncDir(l.path); err != nil {
		return fail(err)
	}
	if err := l.step(stepDirSynced); err != nil {
		return fail(err)
	}
	f, err := os.OpenFile(l.path, os.O_RDWR|os.O_APPEND, 0)
	if err != nil {
		return fail(err)
	}
	_ = l.f.Close()
	l.f, l.size = f, int64(len(line))
	// The checkpoint's state is already counted: account it into empty maps.
	l.spent, l.calls, l.pending = map[string]uint64{}, map[string]uint64{}, map[uint64]reserved{}
	l.account(&rc)
	l.seq, l.prev = rc.Seq, lineHash(line[:len(line)-1])
	return nil
}

// writeSynced writes a new file at path (mode 0600) and syncs it.
func writeSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// ErrRotation is a receipt log missing or empty beside rotated files, with
// no checkpoint that carries their chain on: a rotation was cut short in a
// way OpenLog cannot finish. The newest rotated file holds the chain.
var ErrRotation = errors.New("walletgate: the receipt log is missing beside rotated files")

// finishRotation puts a rotation cut short by a crash right before the log
// is opened: a path.tmp beside an intact log is left from before the first
// rename and is removed; a missing or empty log beside rotated files takes
// path.tmp when it carries the newest rotated file's chain on, and is
// refused (ErrRotation) when there is none.
func finishRotation(path string) error {
	tmp := path + ".tmp"
	fi, err := os.Stat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && fi.Size() > 0 {
		if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	rotated, err := filepath.Glob(path + ".[0-9]*")
	if err != nil {
		return err
	}
	newest := ""
	for _, r := range rotated {
		if suf := strings.TrimPrefix(r, path+"."); len(suf) == 20 && strings.Trim(suf, "0123456789") == "" && r > newest {
			newest = r
		}
	}
	if newest == "" {
		return nil
	}
	raw, err := os.ReadFile(tmp)
	if err != nil {
		return fmt.Errorf("%w: %s holds the chain; no checkpoint to carry it on", ErrRotation, newest)
	}
	var rc Receipt
	if len(raw) == 0 || raw[len(raw)-1] != '\n' || json.Unmarshal(raw[:len(raw)-1], &rc) != nil ||
		rc.Event != EventCheckpoint || rc.Checkpoint == nil {
		return fmt.Errorf("%w: the checkpoint beside %s does not read", ErrRotation, newest)
	}
	day, err := time.Parse(time.DateOnly, rc.Checkpoint.Day)
	if err != nil {
		return fmt.Errorf("%w: the checkpoint beside %s names no day", ErrRotation, newest)
	}
	last := newLog("", nil)
	nf, err := os.Open(newest)
	if err != nil {
		return err
	}
	_, cut, rerr := last.replay(nf, day)
	_ = nf.Close()
	if rerr != nil || cut > 0 {
		return fmt.Errorf("%w: %s does not verify", ErrRotation, newest)
	}
	if rc.Seq != last.seq+1 || rc.Prev != last.prev {
		return fmt.Errorf("%w: %s holds the chain; the checkpoint beside it does not carry it on", ErrRotation, newest)
	}
	// The checkpoint carries at least the day's spend and calls the
	// rotated file shows: one that carries less would forget spend.
	for k, v := range last.spent {
		if rc.Checkpoint.Spent[k] < v {
			return fmt.Errorf("%w: the checkpoint beside %s carries less spend than it shows", ErrRotation, newest)
		}
	}
	for k, v := range last.calls {
		if rc.Checkpoint.Calls[k] < v {
			return fmt.Errorf("%w: the checkpoint beside %s carries fewer calls than it shows", ErrRotation, newest)
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(path)
}

// Spent answers what a caller (compressed key, hex) has spent today.
func (l *Log) Spent(caller string) uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollDay(l.now().UTC())
	return l.spent[caller]
}
