package hoststamp

import (
	"context"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/nodeapi"
)

// pruned is a node that answers 404 for one transaction, fully spent long ago.
type pruned struct {
	*nodeapi.Asset
	gone *string
}

func (p pruned) Spender(ctx context.Context, id string, v uint32) (string, error) {
	if id == *p.gone {
		id = "00000000000000000000000000000000000000000000000000000000000000aa"
	}
	return p.Asset.Spender(ctx, id, v)
}

// failing is a wallet that answers a refused send as a wallet-toolbox does.
type failing struct{ *outside }

func (f failing) CreateAction(ctx context.Context, a wallet.CreateActionArgs, s string) (*wallet.CreateActionResult, error) {
	res, err := f.outside.CreateAction(ctx, a, s)
	if ids := a.Options.SendWith; err != nil && len(ids) > 0 && ctx.Err() == nil {
		f.mu.Lock()
		if x := f.act(ids[0].String()); x != nil {
			x.state = ""
		}
		f.mu.Unlock()
		return &wallet.CreateActionResult{SendWithResults: []wallet.SendWithResult{{Txid: ids[0], Status: wallet.ActionResultStatusFailed}}}, nil
	}
	return res, err
}

func TestWalletListsPrunedCoin(t *testing.T) {
	r, w, host := walletHost(t, 20_000)
	gone := ""
	h := host(func(c *Config) {
		c.Stamps, c.Sats, c.ProofWait = 2, 1000, 2*time.Second
		c.Chain = pruned{r.asset, &gone}
		c.Maker.Wallet = failing{w}
	})
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	if err := h.trees.Wait(r.ctx); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	for _, a := range w.acts {
		if mp, _, ok := r.chain.Proof(a.tx.TxID().String()); ok {
			a.tx.MerklePath = mp
		}
	}
	sheet := w.acts[len(w.acts)-1]
	sheet.state = ""
	w.mu.Unlock()
	gone = sheet.tx.Inputs[0].SourceTXID.String()
	more, err := h.cfg.Maker.Fund(r.ctx, 10_000)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.cfg.Maker.Send(r.ctx, more.Txid()); err != nil {
		t.Fatal(err)
	}
	r.mine(1)
	h.Want([][32]byte{topic(1), topic(2), topic(3), topic(4)})
	for range 30 {
		r.clock.add(10 * time.Minute)
		h.Step(r.ctx)
		_ = h.trees.Wait(r.ctx)
		r.mine(1)
	}
	h.Step(r.ctx)
	n := 0
	for _, a := range w.acts {
		if len(a.tx.Inputs) > 0 && a.tx.Inputs[0].SourceTXID.String() == gone {
			n++
		}
	}
	t.Logf("%d pending, %d sheets ever on the spent coin", len(h.state.pending()), n)
	if _, c := h.Evidence(); len(c) != 4 {
		t.Errorf("%d carriers after 5 h with 10000 sat of good coin\n%s", len(c), r.notes[len(r.notes)-1])
	}
}
