package walletsheet_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/walletsheet"
)

var theirs = mint.Fees{Rate: mint.Rate{Sats: 250, Bytes: 1000}, Floor: 1, Dust: 1}

// fake is a BRC-100 wallet that answers as BSV Desktop was seen to: an
// action is held under a reference, a named coin that falls short of the
// wallet's fee is topped up from the pool, a surplus under a change output's
// worth is left to the miner, and lists come ten at a time.
type fake struct {
	wallet.Interface
	mu      sync.Mutex
	n       int
	acts    []*act
	log     []string
	spoil   func(*transaction.Transaction) // what a wallet gone wrong does
	signBad func(*transaction.Transaction)
	sendBad error
}

type act struct {
	tx     *transaction.Transaction
	outs   []wallet.CreateActionOutput
	labels []string
	status wallet.ActionStatus
	ref    string
}

func changeLock() *script.Script {
	s, _ := script.NewFromHex("76a914" + strings.Repeat("77", 20) + "88ac")
	return s
}

// pool is a fresh proven coin of the wallet's own.
func (f *fake) pool(sats uint64) *transaction.TransactionInput {
	f.n++
	tx := transaction.NewTransaction()
	tx.LockTime = uint32(f.n)
	fill := chainhash.Hash(goldentest.Fill(0x11))
	tx.AddInput(&transaction.TransactionInput{SourceTXID: &fill, UnlockingScript: &script.Script{}})
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: sats, LockingScript: changeLock()})
	proven(tx)
	return &transaction.TransactionInput{SourceTXID: tx.TxID(), SourceTransaction: tx, SequenceNumber: transaction.MaxTxInSequenceNum,
		UnlockingScript: &script.Script{}}
}

func proven(tx *transaction.Transaction) *transaction.MerklePath {
	yes, dummy := true, chainhash.Hash(goldentest.Fill(0x33))
	tx.MerklePath = transaction.NewMerklePath(100+tx.LockTime, [][]*transaction.PathElement{{{Offset: 0, Hash: &dummy}, {Offset: 1, Hash: tx.TxID(), Txid: &yes}}})
	return tx.MerklePath
}

func (f *fake) CreateAction(_ context.Context, a wallet.CreateActionArgs, _ string) (*wallet.CreateActionResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(a.Options.SendWith) > 0 {
		id := a.Options.SendWith[0]
		f.log = append(f.log, "send")
		if f.sendBad != nil {
			return nil, f.sendBad
		}
		for _, x := range f.acts {
			if *x.tx.TxID() == id && x.status != "" {
				x.status = wallet.ActionStatusUnproven
				return &wallet.CreateActionResult{SendWithResults: []wallet.SendWithResult{{Txid: id, Status: wallet.ActionResultStatusUnproven}}}, nil
			}
		}
		return &wallet.CreateActionResult{SendWithResults: []wallet.SendWithResult{{Txid: id, Status: wallet.ActionResultStatusFailed}}}, nil
	}
	f.log = append(f.log, "create")
	if a.Options.RandomizeOutputs == nil || *a.Options.RandomizeOutputs {
		return nil, errors.New("outputs must keep their order")
	}
	tx := transaction.NewTransaction()
	var in, out uint64
	for _, i := range a.Inputs {
		beef, _, _, err := transaction.ParseBeef(a.InputBEEF)
		if err != nil {
			return nil, err
		}
		id := i.Outpoint.Txid
		src := beef.FindAtomicTransaction(id.String())
		tx.AddInput(&transaction.TransactionInput{SourceTXID: &id, SourceTxOutIndex: i.Outpoint.Index, SourceTransaction: src, SequenceNumber: transaction.MaxTxInSequenceNum})
		in += src.Outputs[i.Outpoint.Index].Satoshis
	}
	for _, o := range a.Outputs {
		s := script.Script(o.LockingScript)
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: o.Satoshis, LockingScript: &s})
		out += o.Satoshis
	}
	size := 10 + 149*max(len(tx.Inputs), 1)
	for _, o := range tx.Outputs {
		size += 9 + len(*o.LockingScript)
	}
	fee, _ := theirs.For(size)
	if in < out+fee {
		coin := f.pool(out + fee + 5000)
		tx.AddInput(coin)
		fee, _ = theirs.For(size + 149 + 34)
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: in + *coin.SourceTxSatoshis() - out - fee, LockingScript: changeLock()})
	}
	if f.spoil != nil {
		f.spoil(tx)
	}
	f.n++
	x := &act{tx: tx, outs: a.Outputs, labels: a.Labels, status: wallet.ActionStatusUnsigned, ref: fmt.Sprintf("ref-%d", f.n)}
	f.acts = append(f.acts, x)
	if len(a.Inputs) == 0 {
		x.status = wallet.ActionStatusNoSend
		return &wallet.CreateActionResult{Txid: *tx.TxID(), Tx: unsignedBEEF(tx)}, nil
	}
	return &wallet.CreateActionResult{SignableTransaction: &wallet.SignableTransaction{Tx: unsignedBEEF(tx), Reference: []byte(x.ref)}}, nil
}

func unsignedBEEF(tx *transaction.Transaction) []byte {
	for _, in := range tx.Inputs {
		if in.UnlockingScript == nil {
			in.UnlockingScript = &script.Script{}
		}
	}
	b, err := tx.AtomicBEEF(true)
	if err != nil {
		panic(err)
	}
	return b
}

// oneGeneration is tx's BEEF with its parents and nothing behind them, as a
// wallet was seen to answer signAction.
func oneGeneration(tx *transaction.Transaction) []byte {
	beef := transaction.NewBeefV2()
	for _, in := range tx.Inputs {
		if _, err := beef.MergeRawTx(in.SourceTransaction.Bytes(), nil); err != nil {
			panic(err)
		}
	}
	if _, err := beef.MergeRawTx(tx.Bytes(), nil); err != nil {
		panic(err)
	}
	b, err := beef.AtomicBytes(tx.TxID())
	if err != nil {
		panic(err)
	}
	return b
}

func (f *fake) SignAction(_ context.Context, a wallet.SignActionArgs, _ string) (*wallet.SignActionResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, "sign")
	for _, x := range f.acts {
		if x.ref != string(a.Reference) {
			continue
		}
		if a.Options.NoSend == nil || !*a.Options.NoSend {
			return nil, errors.New("asked to send")
		}
		for i, s := range a.Spends {
			u := script.Script(s.UnlockingScript)
			x.tx.Inputs[i].UnlockingScript = &u
		}
		if f.signBad != nil {
			f.signBad(x.tx)
		}
		x.status = wallet.ActionStatusNoSend
		return &wallet.SignActionResult{Txid: *x.tx.TxID(), Tx: oneGeneration(x.tx)}, nil
	}
	return nil, errors.New("no such action")
}

func (f *fake) AbortAction(_ context.Context, a wallet.AbortActionArgs, _ string) (*wallet.AbortActionResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, "abort")
	for _, x := range f.acts {
		if (x.ref == string(a.Reference) || x.tx.TxID().String() == string(a.Reference)) &&
			(x.status == wallet.ActionStatusNoSend || x.status == wallet.ActionStatusUnsigned) {
			x.status = ""
			return &wallet.AbortActionResult{Aborted: true}, nil
		}
	}
	return nil, errors.New("not found")
}

func page[T any](all []T, limit, offset *uint32) []T {
	n := 10
	if limit != nil {
		n = min(int(*limit), 3) // a wallet may answer fewer than asked
	}
	from := min(int(*offset), len(all))
	return all[from:min(from+n, len(all))]
}

func (f *fake) ListActions(_ context.Context, a wallet.ListActionsArgs, _ string) (*wallet.ListActionsResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var got []wallet.Action
	for _, x := range f.acts {
		if x.status == "" || slices.ContainsFunc(a.Labels, func(l string) bool { return !slices.Contains(x.labels, l) }) {
			continue
		}
		got = append(got, wallet.Action{Txid: *x.tx.TxID(), Status: x.status})
	}
	return &wallet.ListActionsResult{TotalActions: uint32(len(got)), Actions: page(got, a.Limit, a.Offset)}, nil
}

func (f *fake) ListOutputs(_ context.Context, a wallet.ListOutputsArgs, _ string) (*wallet.ListOutputsResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	spent := map[transaction.Outpoint]bool{}
	for _, x := range f.acts {
		for _, in := range x.tx.Inputs {
			spent[transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}] = x.status != ""
		}
	}
	var got []wallet.Output
	txs := map[chainhash.Hash]*transaction.Transaction{}
	for _, x := range f.acts {
		for i, o := range x.outs {
			p := transaction.Outpoint{Txid: *x.tx.TxID(), Index: uint32(i)}
			if x.status == "" || o.Basket != a.Basket || spent[p] {
				continue
			}
			got = append(got, wallet.Output{Satoshis: o.Satoshis, Spendable: true, CustomInstructions: o.CustomInstructions, Outpoint: p})
			txs[p.Txid] = x.tx
		}
	}
	res := &wallet.ListOutputsResult{TotalOutputs: uint32(len(got)), Outputs: page(got, a.Limit, a.Offset)}
	beef := transaction.NewBeefV2()
	for _, o := range res.Outputs {
		b, _ := txs[o.Outpoint.Txid].BEEF()
		if err := beef.MergeBeefBytes(b); err != nil {
			return nil, err
		}
	}
	res.BEEF, _ = beef.Bytes()
	return res, nil
}

type rig struct {
	*testing.T
	f  *fake
	m  *walletsheet.Maker
	ev []walletsheet.Event
}

func newRig(t *testing.T) *rig {
	t.Helper()
	keys, err := wallet.NewCompletedProtoWallet(goldentest.FixedKey())
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{T: t, f: &fake{Interface: keys}}
	r.m = &walletsheet.Maker{Wallet: r.f, Originator: "sheet.example", Compartment: walletsheet.Compartment{Name: "web 1", Labels: []string{"shop"}},
		Coins: wallet.Protocol{SecurityLevel: 2, Protocol: "sample coin"}, Fees: theirs,
		Journal: func(e walletsheet.Event) error { r.ev = append(r.ev, e); return nil }}
	return r
}

var stampLock = func() *script.Script {
	s, _ := script.NewFromHex("21" + "02" + strings.Repeat("ab", 32) + "ac" + "03" + "7a7a02" + "75")
	return s
}()

func (r *rig) fund(sats uint64) *walletsheet.Coin {
	r.Helper()
	h, err := r.m.Fund(r.Context(), sats)
	if err != nil {
		r.Fatal(err)
	}
	if err := r.m.Send(r.Context(), h.Txid()); err != nil {
		r.Fatal(err)
	}
	return h.Change
}

func order(n int, sats uint64, c *walletsheet.Coin) walletsheet.Order {
	o := walletsheet.Order{Lock: stampLock, Count: n, Sats: sats}
	if c != nil {
		o.Coins = []walletsheet.Coin{*c}
	}
	return o
}

// A compartment lives on its first coin: each sheet spends the last one's
// change and nothing else, until the coin is too small.
func TestCompartmentChain(t *testing.T) {
	r := newRig(t)
	coin := r.fund(5000)
	sheets := 0
	for coin != nil {
		h, err := r.m.Hold(t.Context(), order(4, 100, coin))
		if errors.Is(err, walletsheet.ErrCoinShort) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		sheets++
		if len(h.Tx.Inputs) != 1 || *h.Tx.Inputs[0].SourceTXID != *coin.Tx.TxID() || h.Tx.Inputs[0].SourceTxOutIndex != coin.Vout {
			t.Fatal("it spends another coin")
		}
		if err := interpreter.NewEngine().Execute(interpreter.WithTx(h.Tx, 0, h.Tx.Inputs[0].SourceTxOutput()),
			interpreter.WithForkID(), interpreter.WithAfterGenesis()); err != nil {
			t.Fatalf("the coin does not unlock: %v", err)
		}
		if need, _ := theirs.For(h.Tx.Size()); h.Fee < need || h.Change != nil && h.Fee > need+walletsheet.DefaultSlack+2 {
			t.Fatalf("fee %d for %d bytes, need %d", h.Fee, h.Tx.Size(), need)
		}
		if err := r.m.Send(t.Context(), h.Txid()); err != nil {
			t.Fatal(err)
		}
		if h.Change != nil && *h.Change.Tx.TxID() != h.Txid() {
			t.Fatal("the change is not the sheet's")
		}
		coin = h.Change
	}
	if sheets < 8 {
		t.Fatalf("%d sheets", sheets)
	}
	// Signed is journaled whole, before sending, every time.
	for i := 0; i < len(r.ev); i += 2 {
		s, g := r.ev[i], r.ev[i+1]
		if s.Kind != walletsheet.EventSigned || g.Kind != walletsheet.EventSending || s.Txid != g.Txid || s.Compartment != "web 1" ||
			len(s.BEEF) == 0 || len(s.Spends) != 1 || s.Fee == 0 {
			t.Fatalf("events %d: %+v %+v", i, s, g)
		}
	}
	for _, x := range r.f.acts {
		if !slices.Equal(x.labels, []string{walletsheet.Label, "postage compartment web 1", "shop"}) {
			t.Fatalf("labels %q", x.labels)
		}
	}
}

// A coin at every size near the edge either pays alone or is refused: the
// wallet never gets to add to it.
func TestNamedCoinNeverToppedUp(t *testing.T) {
	for sats := uint64(400); sats < 620; sats++ {
		r := newRig(t)
		h, err := r.m.Hold(t.Context(), order(4, 100, r.fund(sats)))
		if errors.Is(err, walletsheet.ErrCoinShort) {
			continue
		}
		if err != nil {
			t.Fatalf("coin of %d: %v", sats, err)
		}
		if len(h.Tx.Inputs) != 1 {
			t.Fatalf("coin of %d topped up", sats)
		}
	}
}

func TestWalletChooses(t *testing.T) {
	r := newRig(t)
	h, err := r.m.Hold(t.Context(), order(10, 1, nil))
	if err != nil {
		t.Fatal(err)
	}
	if h.Change != nil || len(h.Tx.Outputs) != 11 || !slices.Equal(r.f.log, []string{"create"}) {
		t.Fatalf("change %v, %d outputs, calls %v", h.Change, len(h.Tx.Outputs), r.f.log)
	}
	// A wallet that charges over the cap is refused and aborted.
	r.m.MaxFee = h.Fee - 1
	if _, err := r.m.Hold(t.Context(), order(10, 1, nil)); !errors.Is(err, walletsheet.ErrFee) {
		t.Fatalf("over the cap: %v", err)
	}
	if got, _ := r.m.Unsent(t.Context()); !slices.Equal(got, []chainhash.Hash{h.Txid()}) {
		t.Fatalf("unsent %v", got)
	}
}

// What a wallet adds or changes is refused, its coins are given back, and
// nothing is journaled.
func TestRefusals(t *testing.T) {
	thief, _ := script.NewFromHex("51")
	add := func(tx *transaction.Transaction) {
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: changeLock()})
	}
	for name, c := range map[string]struct {
		named bool
		spoil func(*rig) func(*transaction.Transaction)
		want  error
	}{
		"coin added": {true, func(r *rig) func(*transaction.Transaction) {
			return func(tx *transaction.Transaction) { tx.AddInput(r.f.pool(9)) }
		}, walletsheet.ErrAdded},
		"output added": {true, func(*rig) func(*transaction.Transaction) { return add }, walletsheet.ErrAdded},
		"not change": {false, func(*rig) func(*transaction.Transaction) {
			return func(tx *transaction.Transaction) {
				tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: thief})
			}
		}, walletsheet.ErrAdded},
		"stamp moved": {false, func(*rig) func(*transaction.Transaction) {
			return func(tx *transaction.Transaction) { tx.Outputs[1].LockingScript = thief }
		}, walletsheet.ErrChanged},
		"stamp shrunk": {true, func(*rig) func(*transaction.Transaction) {
			return func(tx *transaction.Transaction) { tx.Outputs[1].Satoshis-- }
		}, walletsheet.ErrChanged},
		"stamp missing": {true, func(*rig) func(*transaction.Transaction) {
			return func(tx *transaction.Transaction) { tx.Outputs = tx.Outputs[:3] }
		}, walletsheet.ErrChanged},
		"another coin": {true, func(r *rig) func(*transaction.Transaction) {
			return func(tx *transaction.Transaction) { tx.Inputs[0] = r.f.pool(900) }
		}, walletsheet.ErrChanged},
		"held by a date": {true, func(*rig) func(*transaction.Transaction) {
			return func(tx *transaction.Transaction) { tx.LockTime = 9 }
		}, walletsheet.ErrChanged},
	} {
		for _, late := range []bool{false, true} {
			if late && !c.named {
				continue // one call: there is no later
			}
			r := newRig(t)
			var coin *walletsheet.Coin
			if c.named {
				coin = r.fund(1000)
			}
			r.ev, r.f.log = nil, nil
			want := []string{"create", "abort"}
			if late {
				r.f.signBad = c.spoil(r)
				want = []string{"create", "sign", "abort"}
			} else {
				r.f.spoil = c.spoil(r)
			}
			if _, err := r.m.Hold(t.Context(), order(4, 100, coin)); !errors.Is(err, c.want) {
				t.Errorf("%s (late %v): %v", name, late, err)
			}
			if !slices.Equal(r.f.log, want) || len(r.ev) != 0 {
				t.Errorf("%s (late %v): calls %v, %d events", name, late, r.f.log, len(r.ev))
			}
		}
	}
}

func TestJournalStops(t *testing.T) {
	r := newRig(t)
	full := errors.New("disk full")
	r.m.Journal = func(walletsheet.Event) error { return full }
	if _, err := r.m.Hold(t.Context(), order(4, 100, nil)); !errors.Is(err, full) {
		t.Fatal(err)
	}
	if err := r.m.Send(t.Context(), chainhash.Hash{}); !errors.Is(err, full) {
		t.Fatal(err)
	}
	if !slices.Equal(r.f.log, []string{"create", "abort"}) {
		t.Fatalf("calls %v", r.f.log)
	}
}

func TestValidation(t *testing.T) {
	r := newRig(t)
	for _, n := range []string{"", "Web", "a  b", " a", "a ", "a-b", strings.Repeat("a", 51)} {
		r.m.Compartment.Name = n
		if _, err := r.m.Hold(t.Context(), order(1, 1, nil)); !errors.Is(err, walletsheet.ErrName) {
			t.Errorf("name %q: %v", n, err)
		}
	}
	r.m.Compartment.Name = "a"
	for _, o := range []walletsheet.Order{{Count: 1, Sats: 1}, order(0, 1, nil), order(1024, 1, nil), order(1, 0, nil), order(2, 1<<63, nil), order(1, 1, &walletsheet.Coin{})} {
		if _, err := r.m.Hold(t.Context(), o); err == nil {
			t.Errorf("%+v is taken", o)
		}
	}
	if len(r.f.log) != 0 {
		t.Errorf("the wallet was asked: %v", r.f.log)
	}
}

// After a stop the wallet's own lists give back what the journal lost, past
// the first page, and only this compartment's.
func TestFoundAgain(t *testing.T) {
	r := newRig(t)
	want := map[chainhash.Hash]uint64{}
	for i := range uint64(7) {
		c := r.fund(1000 + i)
		want[*c.Tx.TxID()] = c.Sats()
	}
	other := *r.m
	other.Compartment.Name = "web 2"
	for range 4 {
		if _, err := other.Fund(t.Context(), 50); err != nil {
			t.Fatal(err)
		}
	}
	coins, err := r.m.CoinsHeld(t.Context())
	if err != nil || len(coins) != len(want) {
		t.Fatalf("%d coins, %v", len(coins), err)
	}
	for _, c := range coins {
		if want[*c.Tx.TxID()] != c.Sats() {
			t.Fatalf("coin %s holds %d", c.Tx.TxID(), c.Sats())
		}
	}
	// A coin found that way pays.
	var left []chainhash.Hash
	for i := range 5 {
		h, err := r.m.Hold(t.Context(), order(2, 100, &coins[i]))
		if err != nil {
			t.Fatal(err)
		}
		left = append(left, h.Txid())
	}
	got, err := r.m.Unsent(t.Context())
	if err != nil || !slices.Equal(got, left) {
		t.Fatalf("unsent %v, %v", got, err)
	}
	for _, id := range got {
		if err := r.m.Abort(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := r.m.Unsent(t.Context()); len(got) != 0 {
		t.Fatalf("%d left", len(got))
	}
}

// chain serves the proof of each transaction put in it.
type chain map[string]*transaction.MerklePath

func (c chain) Proof(_ context.Context, id string) (*transaction.MerklePath, uint32, error) {
	if mp := c[id]; mp != nil {
		return mp, 100, nil
	}
	return nil, 0, nodeapi.ErrNotMined
}

// Wherever a run stops, the tree is either one the wallet still holds
// unsent or one a record names, and Settle finishes the record.
func TestTreesStopped(t *testing.T) {
	r := newRig(t)
	mined := chain{}
	var recs []funding.Tree
	tr := &walletsheet.Trees{Maker: r.m, Identity: "id", Funder: "wallet", Sats: 100, Proofs: mined, Poll: 1,
		Lock:   func(context.Context) (*script.Script, error) { return stampLock, nil },
		Record: func(x funding.Tree) error { recs = append(recs, x); return nil }}

	// The wallet cannot be reached for the send.
	r.f.sendBad = errors.New("connection refused")
	if _, _, _, err := tr.Fund(t.Context(), 4); !errors.Is(err, r.f.sendBad) {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatal("no record of a tree that may be out")
	}
	if _, err := tr.Settle(t.Context(), recs[0]); !errors.Is(err, r.f.sendBad) {
		t.Fatal(err)
	}
	// Reached again: it is sent, and waits for its block.
	r.f.sendBad = nil
	ctx, cancel := context.WithTimeout(t.Context(), 1e7)
	defer cancel()
	if _, err := tr.Settle(ctx, recs[0]); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	tx, _ := transaction.NewTransactionFromHex(recs[0].RawHex)
	mined[recs[0].Txid] = proven(tx)
	done, err := tr.Settle(t.Context(), recs[0])
	if err != nil || done.BumpHex == "" || done.BeefHex != "" || done.Height != 100 {
		t.Fatalf("%+v, %v", done, err)
	}
	if again, err := tr.Settle(t.Context(), done); err != nil || again != done {
		t.Fatalf("a settled tree: %v", err)
	}
	back, err := funding.Rebuild(done.RawHex, done.BumpHex, done.BeefHex)
	if err != nil || back.TxID().String() != done.Txid {
		t.Fatal(err)
	}

	// A record that cannot be saved: nothing is sent and the coins are back.
	r.f.log = nil
	tr.Record = func(funding.Tree) error { return errors.New("disk full") }
	if _, _, _, err := tr.Fund(t.Context(), 4); err == nil {
		t.Fatal("sent with no record")
	}
	if !slices.Equal(r.f.log, []string{"create", "abort"}) {
		t.Fatalf("calls %v", r.f.log)
	}
}

func (f *fake) InternalizeAction(_ context.Context, a wallet.InternalizeActionArgs, _ string) (*wallet.InternalizeActionResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, tx, _, err := transaction.ParseBeef(a.Tx)
	if err != nil {
		return nil, err
	}
	o := a.Outputs[0]
	if o.Protocol != wallet.InternalizeProtocolBasketInsertion || tx.MerklePath == nil {
		return nil, errors.New("want a mined basket insertion")
	}
	outs := make([]wallet.CreateActionOutput, len(tx.Outputs))
	outs[o.OutputIndex] = wallet.CreateActionOutput{Satoshis: tx.Outputs[o.OutputIndex].Satoshis, Basket: o.InsertionRemittance.Basket,
		CustomInstructions: o.InsertionRemittance.CustomInstructions}
	f.acts = append(f.acts, &act{tx: tx, outs: outs, labels: a.Labels, status: wallet.ActionStatusCompleted})
	return &wallet.InternalizeActionResult{Accepted: true}, nil
}

// Coin that comes back is less than the sheet it paid for, so a sheet is paid
// for by several of the compartment's coins, and by nothing else.
func TestSeveralCoins(t *testing.T) {
	r := newRig(t)
	for i := range uint32(3) {
		lock, err := r.m.BackScript(t.Context(), "web 1 back")
		if err != nil {
			t.Fatal(err)
		}
		in := r.f.pool(300)
		tx := transaction.NewTransaction()
		tx.LockTime = 1000 + i // a block of its own
		tx.AddInput(in)
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: 250, LockingScript: lock})
		proven(tx)
		if err := r.m.Take(t.Context(), tx, 0, "web 1 other"); err == nil {
			t.Fatal("a coin of another key is taken")
		}
		if err := r.m.Take(t.Context(), tx, 0, "web 1 back"); err != nil {
			t.Fatal(err)
		}
	}
	coins, err := r.m.CoinsHeld(t.Context())
	if err != nil || len(coins) != 3 {
		t.Fatalf("%d coins, %v", len(coins), err)
	}
	if _, err := r.m.Pick(coins, stampLock, 4, 200); !errors.Is(err, walletsheet.ErrCoinShort) {
		t.Fatal(err)
	}
	got, err := r.m.Pick(coins, stampLock, 4, 100)
	if err != nil || len(got) != 3 {
		t.Fatalf("%d picked, %v", len(got), err)
	}
	h, err := r.m.Hold(t.Context(), walletsheet.Order{Lock: stampLock, Count: 4, Sats: 100, Coins: got})
	if err != nil || len(h.Tx.Inputs) != 3 {
		t.Fatal(err)
	}
	for i, in := range h.Tx.Inputs {
		if err := interpreter.NewEngine().Execute(interpreter.WithTx(h.Tx, i, in.SourceTxOutput()),
			interpreter.WithForkID(), interpreter.WithAfterGenesis()); err != nil {
			t.Fatalf("input %d: %v", i, err)
		}
	}
	if _, err := r.m.Hold(t.Context(), walletsheet.Order{Lock: stampLock, Count: 1, Sats: 1, Coins: []walletsheet.Coin{coins[0], coins[0]}}); err == nil {
		t.Fatal("one coin named twice")
	}
}

// Trees minted at once never name one coin twice.
func TestTreesAtOnce(t *testing.T) {
	r := newRig(t)
	r.fund(4000) // one coin: each tree spends the last one's change
	r.m.Journal = func(walletsheet.Event) error { return nil }
	tr := &walletsheet.Trees{Maker: r.m, Identity: "id", Sats: 100, Named: true, Proofs: allMined{}, Poll: 1,
		Lock:   func(context.Context) (*script.Script, error) { return stampLock, nil },
		Record: func(funding.Tree) error { return nil }}
	errs := make(chan error, 4)
	for range 4 {
		go func() { _, _, _, err := tr.Fund(t.Context(), 4); errs <- err }()
	}
	for range 4 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

type allMined struct{}

func (allMined) Proof(_ context.Context, id string) (*transaction.MerklePath, uint32, error) {
	h, _ := chainhash.NewHashFromHex(id)
	yes, dummy := true, chainhash.Hash(goldentest.Fill(0x33))
	return transaction.NewMerklePath(7, [][]*transaction.PathElement{{{Offset: 0, Hash: &dummy}, {Offset: 1, Hash: h, Txid: &yes}}}), 7, nil
}
