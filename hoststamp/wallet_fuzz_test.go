package hoststamp

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/walletsheet"
)

// wocLike answers for an unknown parent as WhatsOnChain does: 400.
type wocLike struct{ *nodeapi.Asset }

func (w wocLike) Spender(ctx context.Context, id string, v uint32) (string, error) {
	by, err := w.Asset.Spender(ctx, id, v)
	if nodeapi.IsNotFound(err) {
		return "", fmt.Errorf("%w: HTTP 400: UTXO is unknown: %w", nodeapi.ErrSpendUnknown, nodeapi.ErrTxNotFound)
	}
	return by, err
}

// A sheet on a coin that never was, with a chain that says 400 for an unknown parent.
func TestWalletParentGoneWoC(t *testing.T) {
	r, w, host := oddHost(t, 0)
	woc := func(c *Config) { c.Chain = wocLike{r.asset}; c.ProofWait = time.Second }
	h := host(woc)
	m := h.cfg.Maker
	f, err := m.Fund(r.ctx, 20_000)
	if err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	w.act(f.Txid().String()).state = wallet.ActionStatusSending
	w.mu.Unlock()
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	w.mu.Lock()
	for _, a := range w.acts {
		a.state = ""
	}
	w.mu.Unlock()
	r.mine(101)
	g, err := m.Fund(r.ctx, 20_000)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Send(r.ctx, g.Txid()); err != nil {
		t.Fatal(err)
	}
	r.mine(1)
	h2 := host(woc)
	h2.Want([][32]byte{topic(1)})
	for range 200 {
		r.clock.add(10 * time.Minute)
		h2.Step(r.ctx)
	}
	if _, c := h2.Evidence(); len(c) != 1 {
		t.Errorf("no carrier in 33 h\n%s", r.notes[len(r.notes)-1])
	}
}

// paged is a wallet with a long history, answered in pages.
type paged struct {
	*odd
	old   int
	delay time.Duration
	send  time.Duration
}

func (p *paged) ListActions(ctx context.Context, a wallet.ListActionsArgs, s string) (*wallet.ListActionsResult, error) {
	select {
	case <-time.After(p.delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	r, err := p.odd.ListActions(ctx, a, s)
	if err != nil {
		return nil, err
	}
	all := append(make([]wallet.Action, p.old), r.Actions...)
	for i := range p.old {
		all[i].Status = wallet.ActionStatusCompleted
	}
	lo := min(int(*a.Offset), len(all))
	hi := min(lo+int(*a.Limit), len(all))
	return &wallet.ListActionsResult{TotalActions: uint32(len(all)), Actions: all[lo:hi]}, nil
}

func (p *paged) CreateAction(ctx context.Context, a wallet.CreateActionArgs, s string) (*wallet.CreateActionResult, error) {
	if len(a.Options.SendWith) > 0 && p.send > 0 {
		select {
		case <-time.After(p.send):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return p.odd.CreateAction(ctx, a, s)
}

// A long history (300 pages of 40 ms) does not hold up a coin: it is read only
// after an answer was lost.
func TestWalletLongHistory(t *testing.T) {
	r, w, host := oddHost(t, 20_000)
	p := &paged{odd: w}
	h := host(func(c *Config) { c.Sats = 1000; c.Maker.Wallet = p })
	closedSheet(r, h)
	r.clock.add(3 * time.Hour)
	h.Step(r.ctx)
	r.mine(1)
	p.old, p.delay = 30_000, 40*time.Millisecond
	r.clock.add(time.Hour)
	h.Step(r.ctx)
	if h.state.reclaiming() != nil {
		t.Errorf("the mined reclaim's coin is never taken\n%s", dump(r))
	}
}

// A wallet whose send takes 6 s, with a recorded unsent sheet.
func TestWalletSlowSend(t *testing.T) {
	r, w, host := oddHost(t, 20_000)
	p := &paged{odd: w, send: 6 * time.Second}
	holdUnsent(t, r, host(), true)
	h := host(func(c *Config) { c.Maker.Wallet = p })
	h.Want([][32]byte{topic(1)})
	for range 4 {
		h.Step(r.ctx)
		r.clock.add(2 * time.Minute)
	}
	if _, c := h.Evidence(); len(c) != 1 {
		t.Errorf("no carrier after 4 looks\n%s", dump(r))
	}
}

// A mined sheet is held and ready, another is unsettled, the current is used up.
func TestWalletHeldReadyUnsettled(t *testing.T) {
	r, w, host := oddHost(t, 20_000)
	mut := func(c *Config) { c.Stamps = 2; c.Ahead = 2 }
	h := host(mut)
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	_ = h.trees.Wait(r.ctx)
	if len(h.trees.Held()) == 0 {
		t.Fatal("none held")
	}
	holdUnsent(t, r, h, true)
	w.setDown(true)
	w.noKeys.Store(true)
	for range 4 {
		r.clock.add(56 * time.Minute)
		h.Step(r.ctx)
		_ = h.trees.Wait(r.ctx)
	}
	if _, c := h.Evidence(); len(c) != 1 {
		t.Errorf("lapsed with %d mined sheets held, current has %d\n%s", len(h.trees.Held()), h.state.Current().Remaining(), dump(r))
	}
}

// Random faults, stops and restarts; then all is well again: evidence lives,
// nothing is left pending, and the coin is back but for fees.
func TestWalletFuzz(t *testing.T) {
	for s := range int64(12) {
		t.Run(strconv.FormatInt(s, 10), func(t *testing.T) { t.Parallel(); fuzzWallet(t, s) })
	}
}

func fuzzWallet(t *testing.T, s int64) {
	{
		rnd := rand.New(rand.NewSource(s))
		r, w, host := oddHost(t, 60_000)
		mut := func(c *Config) {
			c.Sats = 1000
			c.Stamps = 3
			c.Ahead = 1
			c.ProofWait = 150 * time.Millisecond
		}
		h := host(mut)
		ctx, cancel := context.WithCancel(r.ctx)
		all := [][32]byte{topic(1), topic(2)}
		h.Want(all)
		for range 40 {
			w.setDown(rnd.Intn(4) == 0)
			w.noKeys.Store(rnd.Intn(5) == 0)
			w.lose.Store(rnd.Intn(5) == 0)
			r.chain.SetHold(rnd.Intn(3) == 0)
			if rnd.Intn(3) == 0 {
				r.mine(1)
			}
			h.Step(ctx)
			if rnd.Intn(4) == 0 {
				if rnd.Intn(2) == 0 {
					time.Sleep(time.Duration(rnd.Intn(30)) * time.Millisecond)
				}
				cancel()
				_ = h.trees.Wait(r.ctx) // the stopped process is gone
				ctx, cancel = context.WithCancel(r.ctx)
				h = host(mut)
				h.Want(all)
			}
			if rnd.Intn(10) == 0 {
				holdUnsentQuiet(h)
			}
			r.clock.add(time.Duration(rnd.Intn(25)) * time.Minute)
		}
		w.setDown(false)
		w.noKeys.Store(false)
		w.lose.Store(false)
		r.chain.SetHold(false)
		_ = h.trees.Wait(r.ctx)
		w.mu.Lock()
		for _, a := range w.acts {
			if a.state == wallet.ActionStatusUnsigned {
				a.state = "" // as a wallet drops them, in its own time
			}
		}
		w.mu.Unlock()
		for range 12 {
			r.mine(1)
			r.clock.add(10 * time.Minute)
			h.Step(ctx)
			_ = h.trees.Wait(r.ctx)
		}
		if _, c := h.Evidence(); len(c) != 2 {
			t.Errorf("seed %d: %d carriers\n%s", s, len(c), dump(r)[max(0, len(dump(r))-3000):])
		}
		cancel()
		var err error
		for range 8 {
			r.clock.add(3 * time.Hour)
			_, err = h.RetireAll(r.ctx)
			r.mine(1)
		}
		n, _ := h.cfg.Maker.Unsent(r.ctx)
		// One sent and mined that the wallet did not note as sent is no harm.
		n = slices.DeleteFunc(n, func(id chainhash.Hash) bool { return r.chain.Mined(id.String()) })
		b := basket(t, h)
		t.Logf("seed %d: basket %d, %d sheets ever, err %v", s, b, len(h.state.Trees), err)
		if err != nil || len(h.state.pending()) != 0 || h.state.reclaiming() != nil || len(n) != 0 || b < 60_000-uint64(len(h.state.Trees)+3)*500 {
			t.Errorf("seed %d: pending %d, reclaim %v, unsent %d, basket %d, err %v", s, len(h.state.pending()), h.state.reclaiming() != nil, len(n), b, err)
		}
	}
}

// holdUnsentQuiet is a stop between the signature and the record.
func holdUnsentQuiet(h *Host) {
	ctx := context.Background()
	lock, err := h.trees.Lock(ctx)
	if err != nil {
		return
	}
	coins, err := h.cfg.Maker.CoinsHeld(ctx)
	if err != nil && !errors.Is(err, walletsheet.ErrOddCoin) || len(coins) == 0 {
		return
	}
	_, _ = h.cfg.Maker.Hold(ctx, walletsheet.Order{Lock: lock, Count: h.cfg.Stamps, Sats: h.cfg.Sats, Coins: coins[:1]})
	h.swept = false
}
