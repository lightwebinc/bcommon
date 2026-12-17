package walletfund

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/lightwebinc/bcommon/headers"
	"github.com/lightwebinc/bcommon/nodeapi"
)

// headersBehind is a header source that has not reached the payment's block
// for its first askings: those go to a real headers.Client whose service
// holds no header there and reports a tip of 1, so the answer is the
// client's own. After them it is the chain's tracker.
type headersBehind struct {
	chaintracker.ChainTracker
	stalled *headers.Client
	behind  int
	asked   int
}

func (h *headersBehind) IsValidRootForHeight(ctx context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	h.asked++
	if h.behind != 0 {
		h.behind--
		return h.stalled.IsValidRootForHeight(ctx, root, height)
	}
	return h.ChainTracker.IsValidRootForHeight(ctx, root, height)
}

func stalledSource(t *testing.T) *headers.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/tip" {
			_, _ = w.Write([]byte(`{"height":1}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	return headers.New(srv.URL)
}

// A header source behind the payment's block is no verdict on its proof:
// the import asks again and takes the payment once the source has the block.
func TestImportAsksHeadersThatAreBehindAgain(t *testing.T) {
	r := newRig(t)
	w := &standIn{t: t, r: r, e: r.home(t, true), chained: true}
	app := r.home(t, false)
	fund, _ := app.Signer().FundScript()
	p, err := Pay(context.Background(), w, "test", fund, 7_000, "Fund the pool")
	if err != nil {
		t.Fatal(err)
	}
	hc := &headersBehind{ChainTracker: r.chain, stalled: stalledSource(t), behind: 2}
	var told []error
	im, err := ImportWith(context.Background(), p, fund, hc, miner{c: r.chain}, r.asset, Options{
		Settle: 5 * time.Second, Step: time.Millisecond,
		Notify: func(_ time.Duration, err error) { told = append(told, err) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if im.Sats != 7_000 || im.Txid != p.Txid {
		t.Fatalf("imported %+v", im)
	}
	if len(told) != 2 || hc.asked < 3 {
		t.Fatalf("told %d times, headers asked %d times", len(told), hc.asked)
	}
	for _, e := range told {
		if !errors.Is(e, headers.ErrNotReached) || errors.Is(e, nodeapi.ErrProofRefused) {
			t.Fatalf("told of %v: want the headers not having reached the block, not a refused proof", e)
		}
	}
}

// Headers that stay behind end as a pending payment that names its txid,
// never as a refused proof.
func TestImportGivesUpOnHeadersThatStayBehind(t *testing.T) {
	r := newRig(t)
	w := &standIn{t: t, r: r, e: r.home(t, true), chained: true}
	app := r.home(t, false)
	fund, _ := app.Signer().FundScript()
	p, err := Pay(context.Background(), w, "test", fund, 7_000, "Fund the pool")
	if err != nil {
		t.Fatal(err)
	}
	hc := &headersBehind{ChainTracker: r.chain, stalled: stalledSource(t), behind: -1}
	_, err = ImportWith(context.Background(), p, fund, hc, miner{c: r.chain}, r.asset, Options{Settle: 40 * time.Millisecond, Step: 5 * time.Millisecond})
	var pe *PendingError
	if !errors.As(err, &pe) || pe.Txid != p.Txid || !errors.Is(err, headers.ErrNotReached) || errors.Is(err, nodeapi.ErrProofRefused) {
		t.Fatalf("headers still behind: %v", err)
	}
}
