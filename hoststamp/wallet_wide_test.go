package hoststamp

import (
	"context"
	"math/rand"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/publish"
)

// hungSend is a wallet whose send never answers while on.
type hungSend struct {
	*odd
	on atomic.Bool
}

func (p *hungSend) CreateAction(ctx context.Context, a wallet.CreateActionArgs, s string) (*wallet.CreateActionResult, error) {
	if len(a.Options.SendWith) > 0 && p.on.Load() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return p.odd.CreateAction(ctx, a, s)
}

// Two pending after a restart: the first has mined and is usable at once, the
// second's send hangs. The renewal does not wait for the long look.
func TestWalletLongLookHoldsReady(t *testing.T) {
	r, w, host := oddHost(t, 60_000)
	p := &hungSend{odd: w}
	mut := func(c *Config) { c.Maker.Wallet = p; c.Stamps = 2; c.Ahead = 2; c.ProofWait = 20 * time.Second }
	h := host(mut)
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	_ = h.trees.Wait(r.ctx) // one ahead, mined, on record
	r.clock.add(56 * time.Minute)
	h.Step(r.ctx) // the current sheet's last stamp
	_ = h.trees.Wait(r.ctx)
	t.Logf("current %d left, held %d, pending %d", h.state.Current().Remaining(), len(h.trees.Held()), len(h.state.pending()))
	holdUnsent(t, r, h, true)
	h2 := host(mut)
	h2.Want([][32]byte{topic(1)})
	p.on.Store(true)
	r.clock.add(56 * time.Minute)
	t0 := time.Now()
	h2.Step(r.ctx)
	_, c := h2.Evidence()
	t.Logf("Step took %v, %d carriers", time.Since(t0), len(c))
	if d := time.Since(t0); d > 10*time.Second {
		t.Errorf("held %v (ProofWait 20 s; 5 min at the default) with a mined sheet ready", d)
	}
	p.on.Store(false)
}

// The wider fuzz: pools of sheets, rotation by MaxAge, a refusing leg, sheets
// the wallet drops unsent, sends whose answer is lost, RetireAll midway.
func TestWalletFuzzWide(t *testing.T) {
	for s := range 10 {
		t.Run(strconv.Itoa(s), func(t *testing.T) { t.Parallel(); fuzz3(t, int64(s)) })
	}
}

func fuzz3(t *testing.T, s int64) {
	rnd := rand.New(rand.NewSource(s))
	r, w, host := oddHost(t, 150_000)
	w.takeOnce = true
	leg := &failLeg{Settler: &publish.RPCSettler{RPC: r.rpc}}
	rot := rnd.Intn(2) == 0
	ahead, stamps := uint32(1+rnd.Intn(5)), 2+rnd.Intn(4)
	mut := func(c *Config) {
		c.Sats, c.Stamps, c.Ahead, c.Settler = 1000, stamps, ahead, leg
		c.ProofWait = 150 * time.Millisecond
		if rot {
			c.MaxAge = 30
			c.MinConf = uint32(1 + s%2)
		}
	}
	h := host(mut)
	ctx, cancel := context.WithCancel(r.ctx)
	all := [][32]byte{topic(1), topic(2)}
	h.Want(all)
	restart := func() {
		cancel()
		_ = h.trees.Wait(r.ctx)
		ctx, cancel = context.WithCancel(r.ctx)
		h = host(mut)
		h.Want(all)
	}
	for range 50 {
		w.setDown(rnd.Intn(4) == 0)
		w.noKeys.Store(rnd.Intn(5) == 0)
		w.lose.Store(rnd.Intn(4) == 0)
		leg.fail.Store(rnd.Intn(4) == 0)
		r.chain.SetHold(rnd.Intn(3) == 0)
		if rnd.Intn(2) == 0 {
			r.mine(1 + rnd.Intn(4))
		}
		h.Step(ctx)
		switch rnd.Intn(12) {
		case 0, 1, 2:
			time.Sleep(time.Duration(rnd.Intn(30)) * time.Millisecond)
			restart()
		case 3:
			holdUnsentQuiet(h)
		case 4:
			cancel()
			_ = h.trees.Wait(r.ctx)
			_, _ = h.RetireAll(r.ctx)
			restart()
		case 5: // the wallet gives up what it holds unsent, and those built on it
			w.mu.Lock()
			gone := map[chainhash.Hash]bool{}
			for _, a := range w.acts {
				id := *a.tx.TxID()
				if r.chain.Tx(id.String()) != nil || a.state == "" {
					continue
				}
				if a.state == wallet.ActionStatusNoSend || slices.ContainsFunc(a.tx.Inputs, func(in *transaction.TransactionInput) bool { return gone[*in.SourceTXID] }) {
					a.state = ""
					gone[id] = true
				}
			}
			w.mu.Unlock()
		}
		r.clock.add(time.Duration(rnd.Intn(25)) * time.Minute)
	}
	w.setDown(false)
	w.noKeys.Store(false)
	w.lose.Store(false)
	leg.fail.Store(false)
	r.chain.SetHold(false)
	_ = h.trees.Wait(r.ctx)
	w.mu.Lock()
	for _, a := range w.acts {
		if a.state == wallet.ActionStatusUnsigned {
			a.state = ""
		}
	}
	w.mu.Unlock()
	for range 20 {
		r.mine(1)
		r.clock.add(10 * time.Minute)
		h.Step(ctx)
		_ = h.trees.Wait(r.ctx)
	}
	// The last step may have met a sheet grown too old, and waits a little.
	for range 5 {
		if _, c := h.Evidence(); len(c) == 2 {
			break
		}
		r.clock.add(time.Minute)
		h.Step(ctx)
		_ = h.trees.Wait(r.ctx)
	}
	tail := func() string { d := dump(r); return d[max(0, len(d)-2500):] }
	if _, c := h.Evidence(); len(c) != 2 {
		t.Errorf("seed %d (rot %v ahead %d stamps %d): %d carriers\n%s", s, rot, ahead, stamps, len(c), tail())
	}
	cancel()
	var err error
	for range 10 {
		r.clock.add(3 * time.Hour)
		_, err = h.RetireAll(r.ctx)
		r.mine(1)
	}
	n, _ := h.cfg.Maker.Unsent(r.ctx)
	n = slices.DeleteFunc(n, func(id chainhash.Hash) bool { return r.chain.Mined(id.String()) })
	b := basket(t, h)
	t.Logf("seed %d: basket %d, %d sheets, err %v", s, b, len(h.state.Trees), err)
	if err != nil || len(h.state.pending()) != 0 || h.state.reclaiming() != nil || len(n) != 0 || b < 150_000-uint64(len(h.state.Trees)+3)*500 {
		t.Errorf("seed %d (rot %v ahead %d stamps %d): pending %d, reclaim %v, unsent %d, basket %d, %d sheets, err %v\n%s", s, rot, ahead, stamps, len(h.state.pending()), h.state.reclaiming() != nil, len(n), b, len(h.state.Trees), err, tail())
	}
}
