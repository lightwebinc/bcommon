package walletgate

import (
	"bufio"
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Receipt is one line of the receipt log. A call writes two: "decide"
// before the wallet is asked, allowed or refused, and "done" after an
// allowed call, with the answer's hash, before the answer leaves. Each line
// names the SHA-384 of the line before it, so a line removed or changed
// breaks the chain at that point.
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
	Spend        uint64 `json:"spend,omitempty"`
	Allow        bool   `json:"allow"`
	Reason       string `json:"reason,omitempty"`
	Evidence     string `json:"evidence,omitempty"`
	Answer       string `json:"answer_sha384,omitempty"`
	// OK is, on a done line, whether the wallet answered without an error.
	OK   *bool  `json:"ok,omitempty"`
	Prev string `json:"prev"`
}

// Events.
const (
	EventDecide = "decide"
	EventDone   = "done"
)

// Refusal reasons the gate itself gives.
const (
	ReasonUnauthenticated = "unauthenticated"
	ReasonArgs            = "arguments"
	ReasonCallCeiling     = "over the per-call ceiling"
	ReasonDayCeiling      = "over the per-day ceiling"
	ReasonDecider         = "decider failed"
)

// genesis is the prev of the first line.
var genesis = strings.Repeat("0", 2*sha512.Size384)

// ErrChain is a receipt log whose chain does not hold: a line changed,
// removed or cut short. The gate does not start on one; the log is kept for
// whoever looks into it, and a new one is begun beside it.
var ErrChain = errors.New("walletgate: the receipt log's chain is broken")

// MaxLine bounds one receipt line.
const MaxLine = 1 << 20

// Log is the receipt log: one JSON line a record, appended and synced
// before the gate goes on. It also keeps the day's spend of each caller,
// rebuilt from the log when it is opened, which the per-day ceiling is
// checked against.
type Log struct {
	mu   sync.Mutex
	f    *os.File
	seq  uint64
	prev string
	now  func() time.Time
	// broken is the first write that failed: the file may hold part of a
	// line, so nothing more is appended to it.
	broken error

	day     string
	spent   map[string]uint64
	pending map[uint64]reserved
}

type reserved struct {
	day    string
	caller string
	spend  uint64
}

// OpenLog opens or creates the receipt log at path (mode 0600), checks its
// chain and rebuilds the day's spend from it. now is the clock; nil is
// time.Now.
func OpenLog(path string, now func() time.Time) (*Log, error) {
	if now == nil {
		now = time.Now
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	l := &Log{f: f, prev: genesis, now: now, spent: map[string]uint64{}, pending: map[uint64]reserved{}}
	if err := l.replay(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return l, nil
}

// Close closes the log.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

// VerifyLog checks a receipt log's chain and answers how many lines it has.
func VerifyLog(r io.Reader) (uint64, error) {
	l := &Log{prev: genesis, now: time.Now, spent: map[string]uint64{}, pending: map[uint64]reserved{}}
	if err := l.replay(r); err != nil {
		return l.seq, err
	}
	return l.seq, nil
}

func (l *Log) replay(r io.Reader) error {
	br := bufio.NewReaderSize(r, 64<<10)
	l.day = l.today()
	for {
		line, err := br.ReadBytes('\n')
		if len(line) == 0 && errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if !bytes.HasSuffix(line, []byte{'\n'}) || len(line) > MaxLine {
			return fmt.Errorf("%w: line %d is cut short", ErrChain, l.seq+1)
		}
		line = line[:len(line)-1]
		var rc Receipt
		if err := json.Unmarshal(line, &rc); err != nil {
			return fmt.Errorf("%w: line %d: %v", ErrChain, l.seq+1, err)
		}
		if rc.Seq != l.seq+1 || rc.Prev != l.prev {
			return fmt.Errorf("%w at line %d", ErrChain, l.seq+1)
		}
		l.account(&rc)
		l.seq, l.prev = rc.Seq, lineHash(line)
	}
}

func lineHash(line []byte) string {
	h := sha512.Sum384(line)
	return hex.EncodeToString(h[:])
}

func (l *Log) today() string { return l.now().UTC().Format(time.DateOnly) }

// account keeps the day's spend: an allowed decide reserves its spend, a
// done that failed gives it back.
func (l *Log) account(rc *Receipt) {
	switch {
	case rc.Event == EventDecide && rc.Allow && rc.Spend > 0:
		day := rc.Time
		if t, err := time.Parse(time.RFC3339Nano, rc.Time); err == nil {
			day = t.UTC().Format(time.DateOnly)
		}
		l.pending[rc.Seq] = reserved{day: day, caller: rc.Caller, spend: rc.Spend}
		if day == l.day {
			l.spent[rc.Caller] += rc.Spend
		}
	case rc.Event == EventDone:
		res, ok := l.pending[rc.Ref]
		delete(l.pending, rc.Ref)
		if ok && rc.OK != nil && !*rc.OK && res.day == l.day && l.spent[res.caller] >= res.spend {
			l.spent[res.caller] -= res.spend
		}
	}
}

// rollDay starts a new day's spend when the date has changed.
func (l *Log) rollDay() {
	if d := l.today(); d != l.day {
		l.day = d
		l.spent = map[string]uint64{}
	}
}

// Decide appends a decide line. An allowed receipt that spends is first
// held to perDay against the caller's spend today, under the same lock, and
// written as a refusal when it would go over. It answers the line as
// written, with its seq; an error means nothing was written and the call
// must not go on.
func (l *Log) Decide(rc Receipt, perDay uint64) (Receipt, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollDay()
	if rc.Allow && rc.Spend > 0 && (rc.Spend > perDay || l.spent[rc.Caller] > perDay-rc.Spend) {
		rc.Allow, rc.Reason = false, ReasonDayCeiling
	}
	rc.Event = EventDecide
	return l.appendLocked(rc)
}

// Done appends the done line of an allowed call.
func (l *Log) Done(ref uint64, answer []byte, ok bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollDay()
	h := sha512.Sum384(answer)
	_, err := l.appendLocked(Receipt{Event: EventDone, Ref: ref, Allow: true, Answer: hex.EncodeToString(h[:]), OK: &ok})
	return err
}

func (l *Log) appendLocked(rc Receipt) (Receipt, error) {
	if l.broken != nil {
		return rc, l.broken
	}
	rc.Seq = l.seq + 1
	rc.Prev = l.prev
	rc.Time = l.now().UTC().Format(time.RFC3339Nano)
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
	l.account(&rc)
	l.seq, l.prev = rc.Seq, lineHash(line)
	return rc, nil
}

// Spent answers what a caller (compressed key, hex) has spent today.
func (l *Log) Spent(caller string) uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollDay()
	return l.spent[caller]
}
