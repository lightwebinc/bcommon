package postage_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/verify"
)

// passing is the vector's plain passing proof, its profile and a tracker
// that holds its blocks.
func passing(t *testing.T) ([]byte, postage.Profile, *goldentest.Tracker) {
	t.Helper()
	v := readPostageVector(t)
	tr := &goldentest.Tracker{Roots: map[uint32]string{}, Tip: v.Tip}
	for _, b := range v.Blocks {
		tr.Roots[b.Height] = b.RootHex
	}
	for _, c := range v.Cases {
		if c.Name == "pass" {
			return goldentest.Hex(t, c.ProofHex), vectorProfile(t, v, false), tr
		}
	}
	t.Fatal("the vector has no case named pass")
	return nil, postage.Profile{}, nil
}

var errDown = errors.New("down")

type downTracker struct{ *goldentest.Tracker }

func (downTracker) IsValidRootForHeight(context.Context, *chainhash.Hash, uint32) (bool, error) {
	return false, errDown
}

type noTip struct{ *goldentest.Tracker }

func (noTip) CurrentHeight(context.Context) (uint32, error) { return 0, errDown }

type split struct {
	*goldentest.Tracker
	lo, hi uint32
}

func (s split) TipRange(context.Context) (uint32, uint32, error) { return s.lo, s.hi, nil }

type downSpends struct{}

func (downSpends) Spender(context.Context, string, uint32) (string, error) { return "", errDown }

type fullSeen struct{ memSeen }

func (*fullSeen) Add(postage.Outpoint, [32]byte, uint32) error { return errDown }

// TestNoVerdict: whatever could not answer is verify.Error, never a
// refusal, so an outage is never read as a forgery.
func TestNoVerdict(t *testing.T) {
	proof, p, tr := passing(t)
	ctx := context.Background()
	sheetHeight := uint32(100)
	cases := []struct {
		name string
		v    *postage.Verifier
		p    postage.Profile
	}{
		{"no header source", &postage.Verifier{}, p},
		{"incomplete profile", &postage.Verifier{Headers: tr}, postage.Profile{Carrier: p.Carrier, Classify: p.Classify}},
		{"header source down", &postage.Verifier{Headers: downTracker{tr}}, p},
		{"no tip", &postage.Verifier{Headers: noTip{tr}, Policy: postage.Policy{MaxAge: 5}}, p},
		{"tips split on age", &postage.Verifier{Headers: split{tr, sheetHeight + 4, sheetHeight + 6}, Policy: postage.Policy{MaxAge: 5}}, p},
		{"tips split on depth", &postage.Verifier{Headers: split{tr, sheetHeight + 1, sheetHeight + 3}, Policy: postage.Policy{MinConf: 3}}, p},
		{"spend view down", &postage.Verifier{Headers: tr, Policy: postage.Policy{Spends: downSpends{}}}, p},
		{"door wallet down", &postage.Verifier{Headers: tr, Policy: postage.Policy{To: func(context.Context, pushdrop.Derivation, *ec.PublicKey) (*ec.PublicKey, error) {
			return nil, errDown
		}}}, p},
		{"record full", &postage.Verifier{Headers: tr, Policy: postage.Policy{Seen: &fullSeen{memSeen{m: map[postage.Outpoint][32]byte{}}}}}, p},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, code, why := c.v.Check(ctx, proof, c.p)
			if code != verify.Error || s != nil || why == "" {
				t.Fatalf("code %s (%s), want %s with a reason", code, why, verify.Error)
			}
		})
	}
}

// TestTipsAgree: sources that differ but agree on the verdict give it.
func TestTipsAgree(t *testing.T) {
	proof, p, tr := passing(t)
	v := &postage.Verifier{Headers: split{tr, 100 + 7, 100 + 9}, Policy: postage.Policy{MaxAge: 6}}
	if _, code, _ := v.Check(context.Background(), proof, p); code != verify.RefusedStale {
		t.Fatalf("code %s, want %s", code, verify.RefusedStale)
	}
	v.Policy.MaxAge = 9
	if _, code, why := v.Check(context.Background(), proof, p); code != verify.Verified {
		t.Fatalf("code %s (%s), want %s", code, why, verify.Verified)
	}
}

func TestMaxBytes(t *testing.T) {
	proof, p, tr := passing(t)
	v := &postage.Verifier{Headers: tr, MaxBytes: len(proof) - 1}
	if _, code, _ := v.Check(context.Background(), proof, p); code != verify.RefusedDecode {
		t.Fatalf("code %s, want %s", code, verify.RefusedDecode)
	}
	v.MaxBytes = len(proof)
	if _, code, why := v.Check(context.Background(), proof, p); code != verify.Verified {
		t.Fatalf("code %s (%s), want %s", code, why, verify.Verified)
	}
}

// TestOneUseAtOnce: many checks of one stamp at the same time admit it once.
func TestOneUseAtOnce(t *testing.T) {
	proof, p, tr := passing(t)
	seen := &lockedSeen{memSeen: memSeen{m: map[postage.Outpoint][32]byte{}}}
	v := &postage.Verifier{Headers: tr, Policy: postage.Policy{Seen: seen}}
	const n = 32
	codes := make([]verify.Code, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, codes[i], _ = v.Check(context.Background(), proof, p)
		}()
	}
	wg.Wait()
	var passed int
	for _, c := range codes {
		switch c {
		case verify.Verified:
			passed++
		case verify.RefusedReplay:
		default:
			t.Fatalf("code %s, want %s or %s", c, verify.Verified, verify.RefusedReplay)
		}
	}
	if passed != 1 {
		t.Fatalf("%d checks passed, want 1", passed)
	}
}

// lockedSeen is memSeen safe for the lookups Check makes outside its lock.
type lockedSeen struct {
	mu sync.Mutex
	memSeen
}

func (s *lockedSeen) Lookup(o postage.Outpoint) ([32]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.memSeen.Lookup(o)
}

func (s *lockedSeen) Add(o postage.Outpoint, c [32]byte, h uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.memSeen.Add(o, c, h)
}
