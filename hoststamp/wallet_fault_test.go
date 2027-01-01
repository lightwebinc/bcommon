package hoststamp

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/publish"
	"github.com/lightwebinc/bcommon/walletsheet"
)

// odd is the outside wallet with faults.
type odd struct {
	*outside
	hang     atomic.Bool   // no call answers before its ctx ends
	noKeys   atomic.Bool   // out of reach for keys too, as a real one is
	slow     chan struct{} // a createAction waits for it, whatever its ctx
	lose     atomic.Bool   // the answer to one take is lost
	takeOnce bool          // refuses a coin it has
	took     map[string]bool
}

func (o *odd) GetPublicKey(ctx context.Context, a wallet.GetPublicKeyArgs, s string) (*wallet.GetPublicKeyResult, error) {
	if o.hang.Load() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if o.noKeys.Load() {
		return nil, errDown
	}
	return o.outside.GetPublicKey(ctx, a, s)
}

func (o *odd) CreateAction(ctx context.Context, a wallet.CreateActionArgs, s string) (*wallet.CreateActionResult, error) {
	if o.slow != nil && len(a.Options.SendWith) == 0 {
		<-o.slow
	}
	return o.outside.CreateAction(ctx, a, s)
}

func (o *odd) InternalizeAction(ctx context.Context, a wallet.InternalizeActionArgs, s string) (*wallet.InternalizeActionResult, error) {
	_, tx, _, err := transaction.ParseBeef(a.Tx)
	if err != nil {
		return nil, err
	}
	if o.takeOnce && o.took[tx.TxID().String()] {
		return nil, errors.New("output already in the basket")
	}
	r, err := o.outside.InternalizeAction(ctx, a, s)
	if err == nil {
		o.took[tx.TxID().String()] = true
		if o.lose.Swap(false) {
			return nil, errors.New("connection reset")
		}
	}
	return r, err
}

func oddHost(t *testing.T, fund uint64) (*rig, *odd, func(...func(*Config)) *Host) {
	r, w, host := walletHost(t, fund)
	o := &odd{outside: w, took: map[string]bool{}}
	return r, o, func(m ...func(*Config)) *Host {
		return host(append([]func(*Config){func(c *Config) { c.Maker.Wallet = o }}, m...)...)
	}
}

// holdUnsent has the wallet hold a sheet signed and unsent; rec records it.
func holdUnsent(t *testing.T, r *rig, h *Host, rec bool) *walletsheet.Held {
	t.Helper()
	lock, err := h.trees.Lock(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	coins, err := h.cfg.Maker.CoinsHeld(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	held, err := h.cfg.Maker.Hold(r.ctx, walletsheet.Order{Lock: lock, Count: h.cfg.Stamps, Sats: h.cfg.Sats, Coins: coins})
	if err != nil {
		t.Fatal(err)
	}
	if rec {
		keep, _ := funding.KeepBEEF(held.Tx, nil)
		if err := h.wallet.Record(funding.Tree{IdentityKeyHex: h.cfg.Signer.IdentityHex(), Txid: held.Txid().String(), RawHex: held.Tx.Hex(), BeefHex: keep,
			Sats: h.cfg.Sats, Count: uint32(h.cfg.Stamps), Funder: "wallet"}); err != nil {
			t.Fatal(err)
		}
	}
	return held
}

func dump(r *rig) string {
	r.nmu.Lock()
	defer r.nmu.Unlock()
	return strings.Join(r.notes, "\n")
}

// A stop between Record and Send.
func TestWalletStopBeforeSend(t *testing.T) {
	r, _, host := oddHost(t, 20_000)
	h := host()
	held := holdUnsent(t, r, h, true)
	h2 := host()
	h2.Want([][32]byte{topic(1)})
	h2.Step(r.ctx)
	if cur := h2.state.Current(); cur == nil || cur.Txid != held.Txid().String() {
		t.Fatalf("not used\n%s", dump(r))
	}
}

// A wallet that takes a call and never answers does not stop Step.
func TestWalletHungWalletStopsStep(t *testing.T) {
	r, w, host := oddHost(t, 20_000)
	h := host(func(c *Config) { c.Sats = 1000; c.Stamps = 2; c.Ahead = 1 })
	closedSheet(r, h)
	h.Want([][32]byte{topic(9)})
	r.clock.add(3 * time.Hour)
	w.hang.Store(true)
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	done := make(chan struct{})
	go func() { h.Step(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		_, c := h.Evidence()
		t.Errorf("Step has not come back in 15 s; %d carriers, the current sheet has %d stamps", len(c), h.state.Current().Remaining())
		cancel()
		<-done
	}
}

// With the wallet out of reach and an unsent sheet recorded, renewals go on
// from the current sheet, and no sheet is made.
func TestWalletDownWalletLapses(t *testing.T) {
	for _, pend := range []bool{false, true} {
		r, w, host := oddHost(t, 20_000)
		one := func(c *Config) { c.Stamps = 8; c.Ahead = 1 }
		h := host(one)
		h.Want([][32]byte{topic(1)})
		h.Step(r.ctx)
		if pend {
			holdUnsent(t, r, h, true)
		}
		w.setDown(true)
		w.noKeys.Store(true)
		h2 := host(one)
		h2.Want([][32]byte{topic(1)})
		for range 4 {
			r.clock.add(30 * time.Minute)
			h2.Step(r.ctx)
		}
		_, c := h2.Evidence()
		t.Logf("pending %v: %d carriers, %d stamps left", pend, len(c), h2.state.Current().Remaining())
		if len(c) != 1 {
			t.Errorf("lapsed with %d stamps left\n%s", h2.state.Current().Remaining(), dump(r))
		}
	}
}

// A stop between the wallet's signature and Record.
func TestWalletOrphanUnsent(t *testing.T) {
	r, _, host := oddHost(t, 20_000)
	holdUnsent(t, r, host(), false)
	h := host()
	h.Want([][32]byte{topic(1)})
	for range 30 {
		h.Step(r.ctx)
		r.clock.add(11 * time.Minute)
	}
	if _, c := h.Evidence(); len(c) != 1 {
		n, _ := h.cfg.Maker.Unsent(r.ctx)
		t.Errorf("no carrier in 5 h, %d held unsent and never aborted\n%s", len(n), r.notes[len(r.notes)-1])
	}
}

// A reclaim of ours found as the spender while the wallet is away.
func TestWalletSpenderWalletDown(t *testing.T) {
	r, w, host := oddHost(t, 20_000)
	leg := &failLeg{Settler: &publish.RPCSettler{RPC: r.rpc}}
	h := host(func(c *Config) { c.Sats = 1000; c.Settler = leg })
	first := closedSheet(r, h)
	leg.fail.Store(true)
	r.clock.set(time.Unix(h.state.FreeAt[first], 0).Add(DefaultReclaimMargin + time.Minute))
	h.Step(r.ctx)
	parts := h.state.due(r.clock.now().Unix(), false)
	// Fewer stamps make it another transaction on the same ones.
	parts[0].to = 1
	other, _, err := h.reclaimTx(r.ctx, parts)
	if err != nil {
		t.Fatal(err)
	}
	if err := (&publish.RPCSettler{RPC: r.rpc}).Submit(r.ctx, other); err != nil {
		t.Fatal(err)
	}
	r.mine(1)
	before := basket(t, h)
	w.setDown(true)
	w.noKeys.Store(true)
	r.clock.add(time.Minute)
	h.Step(r.ctx)
	w.setDown(false)
	w.noKeys.Store(false)
	leg.fail.Store(false)
	for range 20 {
		r.clock.add(time.Hour)
		h.Step(r.ctx)
		r.mine(1)
	}
	if !w.took[other.TxID().String()] {
		t.Errorf("%d sat paid to the compartment by %s never taken (basket %d, was %d)\n%s", other.Outputs[0].Satoshis, other.TxID(), basket(t, h), before, dump(r))
	}
}

// A state with a reclaim under way is not moved from a Home to a Maker.
func TestWalletHomeToMaker(t *testing.T) {
	r, _, host := oddHost(t, 20_000)
	r.chain.SetHold(false)
	h := r.host(func(c *Config) { c.Sats = 1000 })
	first := closedSheet(r, h)
	r.clock.set(time.Unix(h.state.FreeAt[first], 0).Add(DefaultReclaimMargin + time.Minute))
	h.Step(r.ctx)
	rec := h.state.reclaiming()
	if rec == nil {
		t.Fatal("no reclaim")
	}
	r.mine(1)
	cfg := host(func(c *Config) { c.State = filepath.Join(t.TempDir(), "other.json") }).cfg
	moved := h.cfg
	moved.Home, moved.Maker = nil, cfg.Maker
	if _, err := New(moved); err == nil || !strings.Contains(err.Error(), "the home, not") {
		t.Fatalf("moved with a reclaim under way: %v", err)
	}
}

// Nor is one with a sheet the home signed.
func TestWalletHomePendingToMaker(t *testing.T) {
	r, _, host := oddHost(t, 20_000)
	leg := &failLeg{Settler: &publish.RPCSettler{RPC: r.rpc}}
	leg.fail.Store(true)
	h := r.host(func(c *Config) { c.Settler = leg })
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	if len(h.state.pending()) == 0 {
		t.Fatal("nothing pending")
	}
	cfg := host(func(c *Config) { c.State = filepath.Join(t.TempDir(), "other.json") }).cfg
	moved := h.cfg
	moved.Home, moved.Maker = nil, cfg.Maker
	if _, err := New(moved); err == nil || !strings.Contains(err.Error(), "paid for by the home") {
		t.Fatalf("moved with a sheet of the home's: %v", err)
	}
}

// RetireAll says so with the wallet out of reach.
func TestWalletRetireAllDown(t *testing.T) {
	r, w, host := oddHost(t, 20_000)
	h := host(func(c *Config) { c.Sats = 1000; c.Stamps = 8 })
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	r.clock.add(3 * time.Hour)
	w.setDown(true)
	w.noKeys.Store(true)
	out, err := h.RetireAll(r.ctx)
	if err == nil {
		t.Errorf("8000 sat of stamps, and RetireAll says nothing is left: %+v, %v", out, err)
	}
}

// RetireAll waits for a sheet being made ahead, and says so if it must not.
func TestWalletRetireAllMintAhead(t *testing.T) {
	r, w, host := oddHost(t, 20_000)
	h := host(func(c *Config) { c.Sats = 1000; c.Stamps = 2; c.ProofWait = 500 * time.Millisecond })
	h.Want([][32]byte{topic(1)})
	w.slow = make(chan struct{}, 1)
	w.slow <- struct{}{} // the first sheet
	ctx, cancel := context.WithCancel(r.ctx)
	h.Step(ctx) // leaves one stamp: the next is being made, at the wallet
	time.Sleep(100 * time.Millisecond)
	cancel()
	r.clock.add(3 * time.Hour)
	if out, err := h.RetireAll(r.ctx); err == nil {
		t.Errorf("RetireAll done with a sheet being made: %+v", out)
	}
	close(w.slow)
	_ = h.trees.Wait(r.ctx)
	if out, err := h.RetireAll(r.ctx); err != nil || len(out.Unsettled) != 0 {
		t.Errorf("%+v, %v\n%s", out, err, dump(r))
	}
}

// A sheet on a coin whose own transaction never reached the node.
func TestWalletParentGone(t *testing.T) {
	r, w, host := oddHost(t, 0)
	h := host()
	m := h.cfg.Maker
	f, err := m.Fund(r.ctx, 20_000)
	if err != nil {
		t.Fatal(err)
	}
	// The wallet took the send and its broadcast was lost.
	w.mu.Lock()
	w.act(f.Txid().String()).state = wallet.ActionStatusSending
	w.mu.Unlock()
	h.Want([][32]byte{topic(1)})
	h.cfg.ProofWait = time.Second
	h.Step(r.ctx)
	if len(h.state.pending()) != 1 {
		t.Fatalf("pending %d\n%s", len(h.state.pending()), dump(r))
	}
	// It gives both up, and the operator funds the compartment again.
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
	h2 := host()
	h2.Want([][32]byte{topic(1)})
	for range 200 {
		r.clock.add(10 * time.Minute)
		h2.Step(r.ctx)
	}
	if _, c := h2.Evidence(); len(c) != 1 {
		t.Errorf("no carrier in 33 h with %d sat in the compartment\n%s", basket(t, h2), r.notes[len(r.notes)-1])
	}
}

// The answer to a take is lost, and the wallet refuses a coin it has.
func TestWalletTakeAnswerLost(t *testing.T) {
	r, w, host := oddHost(t, 20_000)
	w.takeOnce = true
	h := host(func(c *Config) { c.Sats = 1000 })
	closedSheet(r, h)
	r.clock.add(3 * time.Hour)
	h.Step(r.ctx)
	r.mine(1)
	w.lose.Store(true)
	for range 50 {
		r.clock.add(time.Hour)
		h.Step(r.ctx)
	}
	if h.state.reclaiming() != nil {
		t.Errorf("the reclaim is stuck after 50 h, and every later one behind it\n%s", r.notes[len(r.notes)-1])
	}
}

// sheets counts the sheets the wallet signed and did not drop.
func sheets(w *odd) (n int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, a := range w.acts {
		if a.state != "" && a.state != wallet.ActionStatusCompleted {
			n++
		}
	}
	return n - 1 // the compartment's first coin
}

// No second sheet is paid for while one waits for its block, in one
// run and across restarts; none is current and held at once.
func TestWalletOnePaid(t *testing.T) {
	for _, restart := range []bool{false, true} {
		r, w, host := oddHost(t, 20_000)
		mut := func(c *Config) { c.ProofWait = 200 * time.Millisecond; c.Stamps = 2; c.Ahead = 1 }
		h := host(mut)
		h.Want([][32]byte{topic(1)})
		r.chain.SetHoldIf(nil)
		r.chain.SetHold(true)
		for i := range 6 {
			h.Step(r.ctx)
			_ = h.trees.Wait(r.ctx)
			if n := sheets(w); n != 1 {
				t.Fatalf("restart %v, step %d: %d sheets", restart, i, n)
			}
			r.clock.add(61 * time.Second)
			if restart {
				h = host(mut)
				h.Want([][32]byte{topic(1)})
			}
		}
		r.chain.SetHold(false)
		r.chain.Mine()
		r.clock.add(11 * time.Minute)
		h.Step(r.ctx)
		_ = h.trees.Wait(r.ctx)
		h.Step(r.ctx)
		r.chain.SetHold(true) // the sheet ahead of the next one waits
		for i := range 8 {
			r.clock.add(56 * time.Minute)
			h.Step(r.ctx)
			_ = h.trees.Wait(r.ctx)
			cur := h.state.Current()
			for _, x := range h.trees.Held() {
				if cur != nil && x.Txid == cur.Txid {
					t.Fatal("current and held")
				}
			}
			if n := sheets(w); n > 4 {
				t.Fatalf("restart %v, step %d: %d sheets with the chain held\n%s", restart, i, n, dump(r))
			}
			if restart {
				h = host(mut)
				h.Want([][32]byte{topic(1)})
			}
		}
		t.Logf("restart %v: %d sheets, %d pending", restart, sheets(w), len(h.state.pending()))
	}
}

// The wallet's send timed out, so it dropped the sheet and lists the coin as
// free; the sheet had landed. The host pays with the other coin it has, not
// with that one for ever.
func TestWalletListsSpentCoin(t *testing.T) {
	r, w, host := walletHost(t, 20_000)
	h := host(func(c *Config) { c.Stamps = 2; c.Sats = 1000 })
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	if err := h.trees.Wait(r.ctx); err != nil { // the next, made ahead
		t.Fatal(err)
	}
	w.mu.Lock()
	sheet := w.acts[len(w.acts)-1]
	sheet.state = ""
	w.mu.Unlock()
	spent := *sheet.tx.Inputs[0].SourceTXID
	if more, err := h.cfg.Maker.Fund(r.ctx, 10_000); err != nil { // less than the spent coin, which is picked first
		t.Fatal(err)
	} else if err := h.cfg.Maker.Send(r.ctx, more.Txid()); err != nil {
		t.Fatal(err)
	}
	r.mine(1)
	n := len(w.acts)
	r.clock.add(3 * time.Hour)
	h.Want([][32]byte{topic(1), topic(2), topic(3)})
	for range 3 {
		h.Step(r.ctx)
		_ = h.trees.Wait(r.ctx)
		r.mine(1)
		r.clock.add(time.Minute)
	}
	if _, c := h.Evidence(); len(c) != 3 {
		t.Errorf("%d carriers\n%s", len(c), dump(r))
	}
	for _, a := range w.acts[n:] {
		if slices.ContainsFunc(a.tx.Inputs, func(in *transaction.TransactionInput) bool { return *in.SourceTXID == spent }) {
			t.Errorf("sheet %s built on the spent coin", a.tx.TxID())
		}
	}
}
