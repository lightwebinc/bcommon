package postage_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/verify"
)

// pruneOnLookup prunes its log just before its at'th lookup (counted from
// 1; 0 never): the order of a prune that lands between the Verifier's last
// floor check and its record.
type pruneOnLookup struct {
	*postage.Log
	to    uint32
	at, n int
}

func (p *pruneOnLookup) Lookup(o postage.Outpoint) ([32]byte, bool) {
	p.n++
	if p.n == p.at {
		if _, err := p.Prune(p.to); err != nil {
			panic(err)
		}
	}
	return p.Log.Lookup(o)
}

// TestPruneBetweenCheckAndRecord: a stamp accepted once, then offered on
// another carrier while its record is pruned between the last floor check
// and the record, is refused as stale, never admitted a second time.
func TestPruneBetweenCheckAndRecord(t *testing.T) {
	proof, p, tr := passing(t)
	var fork []byte
	for _, c := range readPostageVector(t).Cases {
		if c.Name == "used here before by another carrier" {
			fork = goldentest.Hex(t, c.ProofHex)
		}
	}
	if fork == nil {
		t.Fatal("no second carrier in the vector")
	}
	lg, err := postage.OpenLog(filepath.Join(t.TempDir(), "seen"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lg.Close() })
	s, code, why := (&postage.Verifier{Headers: tr, Policy: postage.Policy{Seen: lg}}).Check(context.Background(), proof, p)
	if code != verify.Verified {
		t.Fatalf("first use: %s (%s)", code, why)
	}
	// The second carrier passes the early lookup (not yet proven) and is
	// refused at the last; prune just before that one.
	seen := &pruneOnLookup{Log: lg, to: s.Height + 1, at: 2}
	_, code, why = (&postage.Verifier{Headers: tr, Policy: postage.Policy{Seen: seen}}).Check(context.Background(), fork, p)
	if seen.n != 2 {
		t.Fatalf("%d lookups, want 2: the test no longer reaches the last one", seen.n)
	}
	if code != verify.RefusedStale {
		t.Fatalf("second carrier after a prune mid-check: %s (%s), want %s", code, why, verify.RefusedStale)
	}
}

// TestLogAddBelowFloor: the log refuses a record below its floor.
func TestLogAddBelowFloor(t *testing.T) {
	lg, err := postage.OpenLog(filepath.Join(t.TempDir(), "seen"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lg.Close() })
	if _, err := lg.Prune(100); err != nil {
		t.Fatal(err)
	}
	var a, b [32]byte
	a[0], b[0] = 1, 2
	if err := lg.Add(postage.NewOutpoint(a, 0), [32]byte{9}, 99); !errors.Is(err, postage.ErrBelowFloor) {
		t.Fatalf("below the floor: %v, want ErrBelowFloor", err)
	}
	if err := lg.Add(postage.NewOutpoint(b, 0), [32]byte{9}, 100); err != nil {
		t.Fatalf("at the floor: %v", err)
	}
	if lg.Len() != 1 {
		t.Fatalf("%d records, want 1", lg.Len())
	}
}
