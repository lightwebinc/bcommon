package hoststamp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/producer"
	"github.com/lightwebinc/bcommon/publish"
	"github.com/lightwebinc/bcommon/walletsheet"
)

// outside is a BRC-100 wallet outside the host, on the rig's chain: its
// general coin is the rig's home. It keeps what it is asked to hold, sends
// when told, and can be out of reach.
type outside struct {
	wallet.Interface
	r    *rig
	mu   sync.Mutex
	down bool
	acts []*outAct
}

type outAct struct {
	tx    *transaction.Transaction
	outs  []wallet.CreateActionOutput
	state wallet.ActionStatus
	label []string
	what  string
}

var errDown = errors.New("the wallet is out of reach")

func (w *outside) act(id string) *outAct {
	for _, a := range w.acts {
		if a.tx.TxID().String() == id && a.state != "" {
			return a
		}
	}
	return nil
}

func (w *outside) CreateAction(ctx context.Context, args wallet.CreateActionArgs, _ string) (*wallet.CreateActionResult, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.down {
		return nil, errDown
	}
	if ids := args.Options.SendWith; len(ids) > 0 {
		a := w.act(ids[0].String())
		if a == nil {
			return &wallet.CreateActionResult{SendWithResults: []wallet.SendWithResult{{Txid: ids[0], Status: wallet.ActionResultStatusFailed}}}, nil
		}
		// Sent for good or not at all, however little time the caller has: one
		// that lands after the wallet gave it up has a test of its own.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := (&publish.RPCSettler{RPC: w.r.rpc}).Submit(context.WithoutCancel(ctx), a.tx); err != nil && a.state != wallet.ActionStatusUnproven {
			return nil, err
		}
		a.state = wallet.ActionStatusUnproven
		if err := ctx.Err(); err != nil {
			return nil, err // the answer is lost
		}
		return &wallet.CreateActionResult{SendWithResults: []wallet.SendWithResult{{Txid: ids[0], Status: wallet.ActionResultStatusUnproven}}}, nil
	}
	var outs []*transaction.TransactionOutput
	for _, o := range args.Outputs {
		s := script.Script(o.LockingScript)
		outs = append(outs, &transaction.TransactionOutput{Satoshis: o.Satoshis, LockingScript: &s})
	}
	if len(args.Inputs) == 0 {
		p := &producer.Payer{Pool: w.r.home.Pool, Keys: map[string]*bwallet.Signer{w.r.home.Signer().IdentityHex(): w.r.home.Signer()},
			Asset: w.r.asset, TipFunc: w.r.chain.Height, Fees: mint.DefaultFees}
		fee, err := p.TakeAtLeast(ctx, args.Outputs[0].Satoshis+1000)
		if err != nil {
			return nil, err
		}
		change, _ := w.r.home.Signer().FundScript()
		tx, err := mint.Spend(nil, outs, &fee, change, mint.DefaultFees)
		if err != nil {
			return nil, err
		}
		b, err := tx.AtomicBEEF(false)
		if err != nil {
			return nil, err
		}
		w.acts = append(w.acts, &outAct{tx, args.Outputs, wallet.ActionStatusNoSend, args.Labels, args.Description})
		return &wallet.CreateActionResult{Txid: *tx.TxID(), Tx: b}, nil
	}
	beef, _, _, err := transaction.ParseBeef(args.InputBEEF)
	if err != nil {
		return nil, err
	}
	tx := transaction.NewTransaction()
	for _, i := range args.Inputs {
		id := i.Outpoint.Txid
		tx.AddInput(&transaction.TransactionInput{SourceTXID: &id, SourceTxOutIndex: i.Outpoint.Index, UnlockingScript: &script.Script{},
			SourceTransaction: beef.FindAtomicTransaction(id.String()), SequenceNumber: transaction.MaxTxInSequenceNum})
	}
	tx.Outputs = outs
	w.acts = append(w.acts, &outAct{tx, args.Outputs, wallet.ActionStatusUnsigned, args.Labels, args.Description})
	b, err := tx.AtomicBEEF(false)
	return &wallet.CreateActionResult{SignableTransaction: &wallet.SignableTransaction{Tx: b, Reference: fmt.Appendf(nil, "%d", len(w.acts)-1)}}, err
}

func (w *outside) SignAction(_ context.Context, args wallet.SignActionArgs, _ string) (*wallet.SignActionResult, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var n int
	if _, err := fmt.Sscan(string(args.Reference), &n); err != nil {
		return nil, err
	}
	a := w.acts[n]
	for i, s := range args.Spends {
		u := script.Script(s.UnlockingScript)
		a.tx.Inputs[i].UnlockingScript = &u
	}
	a.state = wallet.ActionStatusNoSend
	b, err := a.tx.AtomicBEEF(false)
	return &wallet.SignActionResult{Txid: *a.tx.TxID(), Tx: b}, err
}

func (w *outside) AbortAction(_ context.Context, args wallet.AbortActionArgs, _ string) (*wallet.AbortActionResult, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	a := w.act(string(args.Reference))
	var n int
	if _, err := fmt.Sscan(string(args.Reference), &n); a == nil && err == nil && len(args.Reference) < 9 && n < len(w.acts) {
		a = w.acts[n]
	}
	if w.down {
		return nil, errDown
	}
	if a == nil || a.state != wallet.ActionStatusNoSend && a.state != wallet.ActionStatusUnsigned {
		return nil, errors.New("not found")
	}
	a.state = ""
	return &wallet.AbortActionResult{Aborted: true}, nil
}

func (w *outside) ListActions(_ context.Context, args wallet.ListActionsArgs, _ string) (*wallet.ListActionsResult, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.down {
		return nil, errDown
	}
	res := &wallet.ListActionsResult{}
	for _, a := range w.acts {
		if a.state != "" && !slices.ContainsFunc(args.Labels, func(l string) bool { return !slices.Contains(a.label, l) }) {
			res.Actions = append(res.Actions, wallet.Action{Txid: *a.tx.TxID(), Status: a.state, Description: a.what})
		}
	}
	res.TotalActions = uint32(len(res.Actions))
	return res, nil
}

func (w *outside) ListOutputs(_ context.Context, args wallet.ListOutputsArgs, _ string) (*wallet.ListOutputsResult, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.down {
		return nil, errDown
	}
	spent := map[transaction.Outpoint]bool{}
	for _, a := range w.acts {
		for _, in := range a.tx.Inputs {
			if a.state != "" {
				spent[transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}] = true
			}
		}
	}
	res, beef := &wallet.ListOutputsResult{}, transaction.NewBeefV2()
	for _, a := range w.acts {
		for i, o := range a.outs {
			p := transaction.Outpoint{Txid: *a.tx.TxID(), Index: uint32(i)}
			if a.state == "" || o.Basket != args.Basket || spent[p] {
				continue
			}
			if a.state == wallet.ActionStatusUnsigned { // as walletd lists it
				res.Outputs = append(res.Outputs, wallet.Output{Satoshis: o.Satoshis, Spendable: true, CustomInstructions: o.CustomInstructions})
				continue
			}
			b, err := a.tx.BEEF()
			if err != nil {
				return nil, err
			}
			if err := beef.MergeBeefBytes(b); err != nil {
				return nil, err
			}
			res.Outputs = append(res.Outputs, wallet.Output{Satoshis: o.Satoshis, Spendable: true, Outpoint: p, CustomInstructions: o.CustomInstructions})
		}
	}
	res.TotalOutputs = uint32(len(res.Outputs))
	var err error
	res.BEEF, err = beef.Bytes()
	return res, err
}

func (w *outside) InternalizeAction(_ context.Context, args wallet.InternalizeActionArgs, _ string) (*wallet.InternalizeActionResult, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.down {
		return nil, errDown
	}
	_, tx, _, err := transaction.ParseBeef(args.Tx)
	if err != nil {
		return nil, err
	}
	outs := make([]wallet.CreateActionOutput, len(tx.Outputs))
	o := args.Outputs[0]
	outs[o.OutputIndex] = wallet.CreateActionOutput{Satoshis: tx.Outputs[o.OutputIndex].Satoshis, Basket: o.InsertionRemittance.Basket, CustomInstructions: o.InsertionRemittance.CustomInstructions}
	w.acts = append(w.acts, &outAct{tx, outs, wallet.ActionStatusCompleted, args.Labels, args.Description})
	return &wallet.InternalizeActionResult{Accepted: true}, nil
}

func (w *outside) setDown(d bool) { w.mu.Lock(); w.down = d; w.mu.Unlock() }

// walletHost is a rig whose host's coin is in an outside wallet, and whose
// own key is no key of that wallet's.
func walletHost(t *testing.T, fund uint64) (*rig, *outside, func(...func(*Config)) *Host) {
	t.Helper()
	r := newRig(t)
	wk, _ := ec.NewPrivateKey()
	keys, _ := wallet.NewCompletedProtoWallet(wk)
	w := &outside{Interface: keys, r: r}
	m := &walletsheet.Maker{Wallet: w, Originator: "host.example", Compartment: walletsheet.Compartment{Name: "host stamps"},
		Coins: wallet.Protocol{SecurityLevel: 2, Protocol: "sample coin"}, Fees: mint.DefaultFees, Journal: func(walletsheet.Event) error { return nil }}
	if fund > 0 {
		h, err := m.Fund(r.ctx, fund)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Send(r.ctx, h.Txid()); err != nil {
			t.Fatal(err)
		}
		r.mine(1)
	}
	hk, _ := ec.NewPrivateKey()
	worker, _ := wallet.NewCompletedProtoWallet(hk)
	sg := &bwallet.Signer{Interface: worker, Identity: hk.PubKey(), Originator: "host.example"}
	return r, w, func(mut ...func(*Config)) *Host {
		t.Helper()
		return r.host(append([]func(*Config){func(c *Config) { c.Home, c.Maker, c.Signer = nil, m, sg }}, mut...)...)
	}
}

func basket(t *testing.T, h *Host) uint64 {
	t.Helper()
	cs, err := h.cfg.Maker.CoinsHeld(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var n uint64
	for i := range cs {
		n += cs[i].Sats()
	}
	return n
}

// With the coin in a wallet: a carrier a door takes, a restart that mints
// nothing again, and the coin of closed sheets back in the basket.
func TestWalletPaid(t *testing.T) {
	r, w, host := walletHost(t, 20_000)
	h := host(func(c *Config) { c.Sats = 1000 })
	h.Want([][32]byte{topic(1), topic(2)})
	h.Step(r.ctx)
	if got := r.present(r.d, h); len(got) != 2 {
		t.Fatalf("%d carriers", len(got))
	}
	if err := h.trees.Wait(r.ctx); err != nil {
		t.Fatal(err)
	}
	h2 := host(func(c *Config) { c.Sats = 1000 })
	h2.Want([][32]byte{topic(1), topic(2)})
	n := len(w.acts)
	h2.Step(r.ctx)
	if len(w.acts) != n {
		t.Fatal("a restart minted again")
	}
	r.present(r.newDoor(), h2)

	// The sheet minted ahead before the restart is the wallet's, recorded,
	// and is used: none of its coin is lost.
	before := basket(t, h2)
	r.clock.add(3 * time.Hour)
	h2.Want(nil)
	out, err := h2.RetireAll(r.ctx)
	if err != nil || len(out.Unsettled) != 0 || len(out.Waiting) != 0 || out.InFlight != "" || out.Back == 0 {
		t.Fatalf("%+v, %v\n%s", out, err, strings.Join(r.notes, "\n"))
	}
	if got := basket(t, h2); got != before+out.Back {
		t.Fatalf("the basket holds %d, want %d and %d back", got, before, out.Back)
	}
	if out.Back < 3000 {
		t.Fatalf("%d back of two sheets of 2,000", out.Back)
	}
}

// A run stopped while its sheet waited for a block: recorded, not paid for
// twice, and used once it mines.
func TestWalletStopped(t *testing.T) {
	r, w, host := walletHost(t, 20_000)
	r.chain.SetHold(true)
	h := host(func(c *Config) { c.ProofWait = 300 * time.Millisecond; c.Ahead = 0; c.Stamps = 2 })
	h.Want([][32]byte{topic(5)})
	h.Step(r.ctx)
	pend := h.state.pending()
	if len(pend) != 1 || len(w.acts) != 2 {
		t.Fatalf("%d pending, %d actions", len(pend), len(w.acts))
	}
	r.chain.SetHold(false)
	r.chain.Mine()
	h2 := host()
	h2.Want([][32]byte{topic(5)})
	h2.Step(r.ctx)
	if cur := h2.state.Current(); cur == nil || cur.Txid != pend[0].Tree.Txid {
		t.Fatalf("not on the stopped run's sheet\n%s", strings.Join(r.notes, "\n"))
	}
	if slices.ContainsFunc(h2.state.pending(), func(p pendingTree) bool { return p.Tree.Txid == pend[0].Tree.Txid }) {
		t.Fatal("still pending")
	}
	r.present(r.newDoor(), h2)
}

func TestWalletWithoutCoin(t *testing.T) {
	r, _, host := walletHost(t, 0)
	h := host()
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	if r.said("HOSTSTAMP: cannot keep host evidence") != 1 || !strings.Contains(strings.Join(r.notes, "\n"), `fund the compartment "host stamps"`) {
		t.Fatalf("%q", r.notes)
	}
}

// A mined reclaim whose coin the wallet could not be given is kept, and
// taken when the wallet is back, once.
func TestWalletDownAtReclaim(t *testing.T) {
	r, w, host := walletHost(t, 20_000)
	h := host(func(c *Config) { c.Sats = 1000 })
	closedSheet(r, h)
	r.clock.add(3 * time.Hour)
	h.Step(r.ctx)
	if h.state.reclaiming() == nil {
		t.Fatalf("no reclaim\n%s", strings.Join(r.notes, "\n"))
	}
	r.mine(1)
	before := basket(t, h)
	w.setDown(true)
	r.clock.add(time.Hour)
	h.Step(r.ctx)
	if h.state.reclaiming() == nil {
		t.Fatal("the coin is dropped with the wallet out of reach")
	}
	w.setDown(false)
	r.clock.add(time.Hour)
	h.Step(r.ctx)
	if h.state.reclaiming() != nil {
		t.Fatalf("still reclaiming\n%s", strings.Join(r.notes, "\n"))
	}
	if got := basket(t, h); got <= before {
		t.Fatalf("basket %d, was %d", got, before)
	}
}

// A sheet recorded and then dropped by the wallet is not waited for for ever.
func TestWalletDroppedSheet(t *testing.T) {
	r, w, host := walletHost(t, 20_000)
	r.chain.SetHold(true)
	h := host(func(c *Config) { c.ProofWait = 200 * time.Millisecond; c.Ahead = 0; c.Stamps = 2 })
	lock, err := h.trees.Lock(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	coins, err := h.cfg.Maker.CoinsHeld(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	held, err := h.cfg.Maker.Hold(r.ctx, walletsheet.Order{Lock: lock, Count: 2, Sats: h.cfg.Sats, Coins: coins})
	if err != nil {
		t.Fatal(err)
	}
	keep, _ := funding.KeepBEEF(held.Tx, nil)
	if err := h.wallet.Record(funding.Tree{IdentityKeyHex: h.cfg.Signer.IdentityHex(), Txid: held.Txid().String(), RawHex: held.Tx.Hex(), BeefHex: keep,
		Sats: h.cfg.Sats, Count: 2, Funder: "wallet"}); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	w.act(held.Txid().String()).state = ""
	w.mu.Unlock()
	for range 2 {
		h.recover(r.ctx)
		r.clock.add(2 * recoverEvery)
	}
	if n := len(h.state.pending()); n != 0 {
		t.Fatalf("%d pending\n%s", n, strings.Join(r.notes, "\n"))
	}
}

func TestHomeOrMaker(t *testing.T) {
	r, _, host := walletHost(t, 0)
	cfg := host().cfg
	cfg.Home = r.home
	if _, err := New(cfg); err == nil {
		t.Fatal("both taken")
	}
}
