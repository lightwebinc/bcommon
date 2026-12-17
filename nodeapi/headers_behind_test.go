package nodeapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/headers"
)

// headerService is a native header source with its tip at tip, holding
// root at height 101 (none when root is empty), and counting what it is
// asked. With noTip it answers 500 for its tip.
type headerService struct {
	tip         uint32
	root        string
	noTip       bool
	roots, tips atomic.Int32
}

func (s *headerService) client(t *testing.T) *headers.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/tip":
			s.tips.Add(1)
			if s.noTip {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = fmt.Fprintf(w, `{"height":%d}`, s.tip)
		case r.URL.Path == "/v1/root/101" && s.root != "":
			s.roots.Add(1)
			_, _ = fmt.Fprintf(w, `{"height":101,"merkleRoot":%q}`, s.root)
		default:
			s.roots.Add(1)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return headers.New(srv.URL)
}

// oneTx is a proof at height 101 of a block of one transaction: the root
// is the txid.
func oneTx(t *testing.T) (string, *transaction.MerklePath) {
	t.Helper()
	txid := strings.Repeat("21", 32)
	h, err := chainhash.NewHashFromHex(txid)
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	return txid, transaction.NewMerklePath(101, [][]*transaction.PathElement{{{Offset: 0, Hash: h, Txid: &yes}}})
}

// CheckProof answers as it always has: headers below the proof's height
// refuse it, from one upstream call. HeadersBehind is the caller's own
// asking, one tip call, and only says "behind" when the tip is below the
// proof's height.
func TestHeadersBehindIsOptIn(t *testing.T) {
	ctx := context.Background()
	txid, mp := oneTx(t)

	behind := &headerService{tip: 100}
	hc := behind.client(t)
	err := CheckProof(ctx, mp, txid, hc)
	var re *RefusedError
	if !errors.Is(err, ErrProofRefused) || errors.Is(err, headers.ErrNotReached) || !errors.As(err, &re) || re.Height != 101 || re.Txid != txid {
		t.Fatalf("headers below the proof's height: %v, want the refusal as before", err)
	}
	if want := ErrProofRefused.Error() + ": " + txid + " at height 101"; err.Error() != want {
		t.Fatalf("the refusal reads %q, want %q", err, want)
	}
	if behind.roots.Load() != 1 || behind.tips.Load() != 0 {
		t.Fatalf("CheckProof made %d root and %d tip calls, want 1 and 0", behind.roots.Load(), behind.tips.Load())
	}
	b := HeadersBehind(ctx, fmt.Errorf("waiting: %w", errors.Join(errors.New("another source failed"), err)), hc)
	if !errors.Is(b, headers.ErrNotReached) || !errors.Is(b, ErrProofRefused) {
		t.Fatalf("HeadersBehind below the height: %v", b)
	}
	if behind.roots.Load() != 1 || behind.tips.Load() != 1 {
		t.Fatalf("HeadersBehind made %d tip and %d more root calls, want 1 and 0", behind.tips.Load(), behind.roots.Load()-1)
	}

	for name, s := range map[string]*headerService{
		"another root at the height":       {tip: 101, root: strings.Repeat("ab", 32)},
		"no header at a height it is past": {tip: 102},
		"no tip":                           {tip: 100, noTip: true},
	} {
		hc := s.client(t)
		err := CheckProof(ctx, mp, txid, hc)
		if !errors.Is(err, ErrProofRefused) {
			t.Fatalf("%s: %v, want a refusal", name, err)
		}
		if b := HeadersBehind(ctx, err, hc); b != nil {
			t.Fatalf("%s: HeadersBehind said %v, want nil: the refusal stands", name, b)
		}
		if s.tips.Load() != 1 {
			t.Fatalf("%s: %d tip calls, want 1", name, s.tips.Load())
		}
	}

	// Not a refusal at a height: nothing is asked.
	idle := &headerService{tip: 100}
	hc = idle.client(t)
	for _, e := range []error{nil, ErrNotMined, fmt.Errorf("%w: no proof", ErrProofRefused), errors.New("the view is down")} {
		if b := HeadersBehind(ctx, e, hc); b != nil {
			t.Fatalf("HeadersBehind(%v) = %v, want nil", e, b)
		}
	}
	if b := HeadersBehind(ctx, err, nil); b != nil || idle.tips.Load() != 0 || idle.roots.Load() != 0 {
		t.Fatalf("no refusal or no tracker must ask nothing: %v, %d tip calls", b, idle.tips.Load())
	}

	// The proof's own root at its height verifies.
	good := &headerService{tip: 101, root: txid}
	if err := CheckProof(ctx, mp, txid, good.client(t)); err != nil {
		t.Fatal(err)
	}
}

// proofOf is a source that has the proof of one transaction.
type proofOf struct {
	txid string
	mp   *transaction.MerklePath
}

func (p proofOf) Proof(_ context.Context, txid string) (*transaction.MerklePath, uint32, error) {
	if txid != p.txid {
		return nil, 0, ErrNotMined
	}
	return p.mp, p.mp.BlockHeight, nil
}

// A wait on checked sources ends at once, as before, when the headers are
// below the proof's block; its error says so to a caller that asks
// HeadersBehind.
func TestAWaitOnCheckedSourcesEndsWithARefusalACallerCanAsk(t *testing.T) {
	txid, mp := oneTx(t)
	behind := &headerService{tip: 100}
	hc := behind.client(t)
	src := &Sources{Proofs: []ProofSource{Checked{Source: proofOf{txid, mp}, Headers: hc}}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	_, _, err := waitOn(ctx, src, nil, txid, nil, time.Hour)
	if !errors.Is(err, ErrProofRefused) || errors.Is(err, headers.ErrNotReached) || time.Since(start) > 2*time.Second {
		t.Fatalf("the wait: %v after %s, want the refusal at once", err, time.Since(start))
	}
	if behind.roots.Load() != 1 || behind.tips.Load() != 0 {
		t.Fatalf("the wait made %d root and %d tip calls, want 1 and 0", behind.roots.Load(), behind.tips.Load())
	}
	if b := HeadersBehind(ctx, err, hc); !errors.Is(b, headers.ErrNotReached) {
		t.Fatalf("HeadersBehind on the wait's error: %v", b)
	}
}
