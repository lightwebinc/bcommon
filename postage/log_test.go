package postage

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func lop(n byte, vout uint32) Outpoint { return NewOutpoint([32]byte{n, 0xee}, vout) }

func mustOpenLog(t *testing.T, path string) *Log {
	t.Helper()
	l, err := OpenLog(path)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestRecordAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seen")
	l := mustOpenLog(t, path)
	if _, ok := l.Lookup(lop(1, 0)); ok {
		t.Fatal("an empty log has a record")
	}
	if err := l.Add(lop(1, 0), [32]byte{0xaa}, 700); err != nil {
		t.Fatal(err)
	}
	// The first carrier of an output stands.
	if err := l.Add(lop(1, 0), [32]byte{0xbb}, 700); err != nil {
		t.Fatal(err)
	}
	if c, ok := l.Lookup(lop(1, 0)); !ok || c != ([32]byte{0xaa}) {
		t.Fatalf("lookup: %x %v", c[:1], ok)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l = mustOpenLog(t, path)
	defer func() { _ = l.Close() }()
	if c, ok := l.Lookup(lop(1, 0)); !ok || c != ([32]byte{0xaa}) || l.Len() != 1 {
		t.Fatalf("after reopening: %x %v, %d logRecord(s)", c[:1], ok, l.Len())
	}
	if _, ok := l.Lookup(lop(1, 1)); ok {
		t.Fatal("another output of the tree reads as seen")
	}
}

// A process that dies after Sync, without Close, loses nothing; one that
// dies before Sync may lose what it added, and never anything older.
func TestCrashOrdering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seen")
	l := mustOpenLog(t, path)
	_ = l.Add(lop(1, 0), [32]byte{1}, 700)
	if err := l.Sync(); err != nil {
		t.Fatal(err)
	}
	_ = l.Add(lop(2, 0), [32]byte{2}, 700) // never synced: still in the buffer
	// The crash: the descriptor and the lock go, the buffer is lost.
	_ = l.f.Close()
	l.unlock()
	l = mustOpenLog(t, path)
	defer func() { _ = l.Close() }()
	if _, ok := l.Lookup(lop(1, 0)); !ok {
		t.Fatal("a synced record was lost")
	}
	if _, ok := l.Lookup(lop(2, 0)); ok {
		t.Fatal("a record that was never written reads as seen")
	}
}

func TestTornTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seen")
	l := mustOpenLog(t, path)
	_ = l.Add(lop(1, 0), [32]byte{1}, 700)
	_ = l.Add(lop(2, 0), [32]byte{2}, 701)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(make([]byte, LogRecordLen-5)); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	l = mustOpenLog(t, path)
	if l.Len() != 2 {
		t.Fatalf("%d logRecord(s), want 2", l.Len())
	}
	// The torn record is gone, so the next one lands on a boundary.
	_ = l.Add(lop(3, 0), [32]byte{3}, 702)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if want := int64(len(logMagic) + 3*LogRecordLen); st.Size() != want {
		t.Fatalf("file is %d bytes, want %d", st.Size(), want)
	}
	l = mustOpenLog(t, path)
	defer func() { _ = l.Close() }()
	if _, ok := l.Lookup(lop(3, 0)); !ok || l.Len() != 3 {
		t.Fatalf("after the torn tail: %d logRecord(s)", l.Len())
	}
}

func TestPrune(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seen")
	l := mustOpenLog(t, path)
	for i := byte(0); i < 10; i++ {
		_ = l.Add(lop(i, 0), [32]byte{i}, 700+uint32(i))
	}
	n, err := l.Prune(705)
	if err != nil || n != 5 || l.Len() != 5 {
		t.Fatalf("pruned %d, %d left: %v", n, l.Len(), err)
	}
	if _, ok := l.Lookup(lop(4, 0)); ok {
		t.Fatal("a pruned record reads as seen")
	}
	if l.Floor() != 705 {
		t.Fatalf("floor %d, want 705", l.Floor())
	}
	// The log still takes records after it was replaced, and a prune to a
	// lower height, as after a tip that fell, changes nothing.
	_ = l.Add(lop(20, 0), [32]byte{20}, 720)
	if n, err := l.Prune(700); err != nil || n != 0 || l.Floor() != 705 {
		t.Fatalf("a prune below the floor: %d %v, floor %d", n, err, l.Floor())
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l = mustOpenLog(t, path)
	defer func() { _ = l.Close() }()
	if l.Len() != 6 || l.Floor() != 705 {
		t.Fatalf("%d logRecord(s) after reopening, want 6; floor %d, want 705", l.Len(), l.Floor())
	}
	for _, i := range []byte{5, 9, 20} {
		if _, ok := l.Lookup(lop(i, 0)); !ok {
			t.Fatalf("record %d was lost", i)
		}
	}
	if left, _ := filepath.Glob(path + ".*"); len(left) != 1 { // the lock file
		t.Fatalf("files left beside the log: %v", left)
	}
}

func TestLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seen")
	l := mustOpenLog(t, path)
	if _, err := OpenLog(path); !errors.Is(err, ErrLogLocked) {
		t.Fatalf("a second open: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l = mustOpenLog(t, path)
	_ = l.Close()
}

func TestNotALog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes")
	if err := os.WriteFile(path, []byte("these are my notes, not a log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLog(path); !errors.Is(err, ErrLogFormat) {
		t.Fatalf("a file of something else: %v", err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "these are my notes, not a log\n" {
		t.Fatal("the file was changed")
	}
	// The lock was released.
	if _, err := OpenLog(path); !errors.Is(err, ErrLogFormat) {
		t.Fatalf("a second open: %v", err)
	}
}

// TestLogFailClosed: the zero outpoint is refused, and a Log whose sync
// failed takes no more records.
func TestLogFailClosed(t *testing.T) {
	l := mustOpenLog(t, filepath.Join(t.TempDir(), "seen"))
	if err := l.Add(Outpoint{}, [32]byte{1}, 9); err == nil {
		t.Fatal("the zero outpoint was taken")
	}
	if err := l.Add(lop(1, 0), [32]byte{1}, 9); err != nil {
		t.Fatal(err)
	}
	_ = l.f.Close() // the next sync fails
	if err := l.Sync(); !errors.Is(err, ErrLogFailed) {
		t.Fatalf("sync: %v, want ErrLogFailed", err)
	}
	if err := l.Add(lop(2, 0), [32]byte{2}, 9); !errors.Is(err, ErrLogFailed) {
		t.Fatalf("add after a failed sync: %v, want ErrLogFailed", err)
	}
	if err := l.Sync(); !errors.Is(err, ErrLogFailed) {
		t.Fatal("a retried sync reported success")
	}
	l.f = nil
	_ = l.Close()
}

// TestLogReopenFails: a prune whose file does not open again marks the log
// failed, so no stamp is taken on a record that is written nowhere.
func TestLogReopenFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seen")
	l := mustOpenLog(t, path)
	defer func() { _ = l.Close() }()
	if err := l.Add(lop(1, 0), [32]byte{1}, 700); err != nil {
		t.Fatal(err)
	}
	if err := l.Sync(); err != nil {
		t.Fatal(err)
	}
	// A directory in the file's place: it is neither replaced nor opened.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Prune(701); !errors.Is(err, ErrLogFailed) {
		t.Fatalf("prune: %v, want ErrLogFailed", err)
	}
	if err := l.Add(lop(2, 0), [32]byte{2}, 800); !errors.Is(err, ErrLogFailed) {
		t.Fatalf("add after the file did not open again: %v, want ErrLogFailed", err)
	}
	if _, ok := l.Lookup(lop(2, 0)); ok {
		t.Fatal("a stamp refused reads as used")
	}
	if err := l.Sync(); !errors.Is(err, ErrLogFailed) {
		t.Fatalf("sync: %v, want ErrLogFailed", err)
	}
	if _, ok := l.Lookup(lop(1, 0)); !ok || l.Floor() != 0 {
		t.Fatal("the failed prune forgot a stamp")
	}
}

// TestLogConcurrent: checks, syncs and prunes from several goroutines
// (run with -race).
func TestLogConcurrent(t *testing.T) {
	l := mustOpenLog(t, filepath.Join(t.TempDir(), "seen"))
	defer func() { _ = l.Close() }()
	done := make(chan struct{})
	for g := byte(0); g < 8; g++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for i := byte(0); i < 50; i++ {
				o := NewOutpoint([32]byte{g, i, 1}, 0)
				_ = l.Add(o, [32]byte{i}, 700+uint32(i))
				l.Lookup(o)
				_ = l.Sync()
				_ = l.Floor()
				if i%10 == 0 {
					_, _ = l.Prune(700 + uint32(i)/2)
				}
			}
		}()
	}
	for range 8 {
		<-done
	}
}
