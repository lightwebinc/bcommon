package postage

// Log is a door's record of stamps used, kept in a file: a Seen that
// survives a restart. It is the file beefcat's readers keep (beefcat
// internal/seen, whose readers move onto this one), byte for byte, so a
// file written by either reads in the other; the magic keeps beefcat's
// name for that reason.
//
// The file is append-only, of fixed records, read into a map when it is
// opened. A carrier is never mined, so the chain keeps no record of a stamp
// having been used; a door that records each stamp as it accepts it, and
// syncs before it acts, can refuse it the second time. A crash between the
// record and the act loses the act and never opens a second use.
//
// The file grows by one record per stamp. Prune drops the records of
// stamps on sheets mined below a height and keeps that height as the
// floor: a door that also refuses stamps older than a limit (MaxAge) needs
// no memory of older ones, so long as it takes nothing from below the
// floor again.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// The file: an 8-byte logMagic, then records of LogRecordLen bytes.
//
//	offset  size  field
//	0       32    funding transaction id
//	32      4     funding output index, big-endian
//	36      32    id of the carrier accepted on that output
//	68      4     height the funding transaction was mined at, big-endian
//
// A record whose first 36 bytes are zero names no output: its height is
// the floor.
const (
	LogRecordLen = 72
	logMagic     = "BCSEEN\x01\n"
)

// NewOutpoint builds an Outpoint.
func NewOutpoint(txid [32]byte, vout uint32) Outpoint {
	var o Outpoint
	copy(o[:32], txid[:])
	binary.BigEndian.PutUint32(o[32:], vout)
	return o
}

type logEntry struct {
	carrier [32]byte
	height  uint32
}

// ErrLogFormat is a file that is not a record of stamps used.
var ErrLogFormat = errors.New("postage: not a record of stamps used")

// Log is an open seen-output file. One process holds it at a time. It is
// not safe for use by several goroutines.
type Log struct {
	path   string
	f      *os.File
	w      *bufio.Writer
	m      map[Outpoint]logEntry
	floor  uint32
	dirty  bool
	unlock func()
	// mu makes the Log safe for a door's goroutines: a Verifier's checks
	// and the door's Sync and Prune.
	mu sync.Mutex
	// failed is the first error that left the file's state in doubt: a
	// failed fsync (a retry may report success over pages the kernel
	// dropped), a rename not made durable, or a file that did not open
	// again after it was replaced. Every write after it fails, so a stamp
	// is never taken on a record that may be lost.
	failed error
}

// ErrLogFailed is a Log whose file failed to sync, or did not open again
// after a prune: it takes no more records. Reopen it, which reads back what
// reached the disk.
var ErrLogFailed = errors.New("postage: the record of stamps used failed to sync")

// OpenLog opens the file at path, creating it when it is not there, and takes
// its lock (path with ".lock" appended). A record cut short at the end of
// the file, left by a crash, is dropped.
func OpenLog(path string) (*Log, error) {
	unlock, err := lockLog(path + ".lock")
	if err != nil {
		return nil, err
	}
	l, err := openLog(path)
	if err != nil {
		unlock()
		return nil, err
	}
	l.unlock = unlock
	return l, nil
}

func openLog(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	l := &Log{path: path, f: f, m: map[Outpoint]logEntry{}}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if st.Size() < int64(len(logMagic)) {
		// New, or a crash before the logMagic was whole: nothing was recorded.
		// A short file of anything else is not ours to replace.
		head := make([]byte, st.Size())
		if _, err := io.ReadFull(f, head); err != nil || !bytes.HasPrefix([]byte(logMagic), head) {
			_ = f.Close()
			return nil, fmt.Errorf("%w: %s", ErrLogFormat, path)
		}
		if err := l.reset(nil, 0); err != nil {
			_ = f.Close()
			return nil, err
		}
		return l, nil
	}
	br := bufio.NewReaderSize(f, 1<<20)
	head := make([]byte, len(logMagic))
	if _, err := io.ReadFull(br, head); err != nil || !bytes.Equal(head, []byte(logMagic)) {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s", ErrLogFormat, path)
	}
	var rec [LogRecordLen]byte
	whole := int64(len(logMagic))
	for {
		if _, err := io.ReadFull(br, rec[:]); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			_ = f.Close()
			return nil, err
		}
		var o Outpoint
		var e logEntry
		copy(o[:], rec[:36])
		copy(e.carrier[:], rec[36:68])
		e.height = binary.BigEndian.Uint32(rec[68:])
		// The first record of an output stands: it is the carrier that
		// was accepted. The record of no output holds the floor.
		if o == (Outpoint{}) {
			l.floor = max(l.floor, e.height)
		} else if _, ok := l.m[o]; !ok {
			l.m[o] = e
		}
		whole += LogRecordLen
	}
	if whole != st.Size() {
		if err := f.Truncate(whole); err != nil {
			_ = f.Close()
			return nil, err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	if _, err := f.Seek(whole, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, err
	}
	l.w = bufio.NewWriterSize(f, 64<<10)
	return l, nil
}

// reset makes the file hold exactly the floor and the records of keep,
// durably. Both files are closed before the one replaces the other, which
// some platforms require, and the log is opened again after. If the
// replacement fails the old file is opened again and nothing is lost. If no
// file opens again the log has failed: it has nowhere to write.
func (l *Log) reset(keep map[Outpoint]logEntry, floor uint32) error {
	tmp, err := os.CreateTemp(filepath.Dir(l.path), filepath.Base(l.path)+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	bw := bufio.NewWriterSize(tmp, 1<<20)
	_, _ = bw.WriteString(logMagic)
	if floor > 0 {
		_, _ = bw.Write(logRecord(Outpoint{}, logEntry{height: floor}))
	}
	for o, e := range keep {
		_, _ = bw.Write(logRecord(o, e))
	}
	err = bw.Flush()
	if err == nil {
		err = tmp.Chmod(0o600)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if l.f != nil {
		_ = l.f.Close()
		l.f = nil
	}
	rerr := os.Rename(tmp.Name(), l.path)
	var derr error
	if rerr == nil {
		derr = syncLogDir(filepath.Dir(l.path))
	}
	f, err := os.OpenFile(l.path, os.O_RDWR, 0o600)
	if err != nil {
		l.failed = fmt.Errorf("%w: it did not open again: %v", ErrLogFailed, err)
		return errors.Join(rerr, l.failed)
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		_ = f.Close()
		l.failed = fmt.Errorf("%w: it did not open again: %v", ErrLogFailed, err)
		return errors.Join(rerr, l.failed)
	}
	l.f, l.w, l.dirty = f, bufio.NewWriterSize(f, 64<<10), false
	if rerr != nil {
		return rerr
	}
	if keep == nil {
		keep = map[Outpoint]logEntry{}
	}
	l.m, l.floor = keep, floor
	if derr != nil {
		l.failed = fmt.Errorf("%w: the replaced file's directory: %v", ErrLogFailed, derr)
		return l.failed
	}
	return nil
}

func logRecord(o Outpoint, e logEntry) []byte {
	var rec [LogRecordLen]byte
	copy(rec[:36], o[:])
	copy(rec[36:68], e.carrier[:])
	binary.BigEndian.PutUint32(rec[68:], e.height)
	return rec[:]
}

// Len is how many outputs are recorded.
func (l *Log) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.m)
}

// Lookup reports the carrier recorded on an output, if any.
func (l *Log) Lookup(o Outpoint) (carrier [32]byte, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.m[o]
	return e.carrier, ok
}

// ErrBelowFloor is Add's refusal of an output mined below the floor: it
// may have been used and forgotten.
var ErrBelowFloor = errors.New("postage: the output was mined below the record's floor")

// Add records a carrier accepted on an output mined at height. The record
// is durable only after Sync. An output already recorded keeps its first
// carrier. The outpoint of all zeros is the floor's record and is refused,
// and so, with ErrBelowFloor, is an output mined below the floor: the floor
// check and the record are one step under the log's lock.
func (l *Log) Add(o Outpoint, carrier [32]byte, height uint32) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed != nil {
		return l.failed
	}
	if o == (Outpoint{}) {
		return errors.New("postage: the zero outpoint names no stamp")
	}
	if height < l.floor {
		return ErrBelowFloor
	}
	if _, ok := l.m[o]; ok {
		return nil
	}
	e := logEntry{carrier: carrier, height: height}
	if _, err := l.w.Write(logRecord(o, e)); err != nil {
		return err
	}
	l.m[o] = e
	l.dirty = true
	return nil
}

// Sync makes every record added so far durable.
func (l *Log) Sync() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sync()
}

func (l *Log) sync() error {
	if l.failed != nil {
		return l.failed
	}
	if !l.dirty {
		return nil
	}
	if l.f == nil {
		return ErrLogFailed
	}
	if err := l.w.Flush(); err != nil {
		l.failed = fmt.Errorf("%w: %v", ErrLogFailed, err)
		return l.failed
	}
	if err := l.f.Sync(); err != nil {
		l.failed = fmt.Errorf("%w: %v", ErrLogFailed, err)
		return l.failed
	}
	l.dirty = false
	return nil
}

// Floor is the height below which the log no longer holds records: the
// highest height it was ever pruned to. An output mined below it may have
// been seen and forgotten, so a reader does not take one.
func (l *Log) Floor() uint32 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.floor
}

// Prune drops the records of outputs mined below height, raises the floor
// to height, and returns how many records it dropped. The floor is kept in
// the file and never falls, so a later prune to a lower height, as after
// a header source reports a lower tip, forgets nothing and admits nothing
// that was forgotten. The file is rewritten whole and replaced.
func (l *Log) Prune(height uint32) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.sync(); err != nil {
		return 0, err
	}
	if height <= l.floor {
		return 0, nil
	}
	keep := make(map[Outpoint]logEntry, len(l.m))
	for o, e := range l.m {
		if e.height >= height {
			keep[o] = e
		}
	}
	return len(l.m) - len(keep), l.reset(keep, height)
}

// Close syncs and releases the file and its lock.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	err := l.sync()
	if l.f != nil {
		if cerr := l.f.Close(); err == nil {
			err = cerr
		}
	}
	if l.unlock != nil {
		l.unlock()
		l.unlock = nil
	}
	return err
}

var _ Seen = (*Log)(nil)
