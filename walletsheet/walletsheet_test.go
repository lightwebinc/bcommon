package walletsheet_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/jsonwallet"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/producer"
	"github.com/lightwebinc/bcommon/purse"
	"github.com/lightwebinc/bcommon/walletsheet"
)

var theirs = mint.Fees{Rate: mint.Rate{Sats: 250, Bytes: 1000}, Floor: 1, Dust: 1}

// fake is a BRC-100 wallet that answers as BSV Desktop was seen to: an
// action is held under a reference, a named coin that falls short of the
// wallet's fee is topped up from the pool, a surplus under twice a change
// output's cost is left to the miner and a larger one is made change, and
// lists come ten at a time.
type fake struct {
	wallet.Interface
	mu      sync.Mutex
	n       int
	acts    []*act
	log     []string
	spoil   func(*transaction.Transaction) // what a wallet gone wrong does
	signBad func(*transaction.Transaction)
	draftID bool // lists the change of an unsigned action by its draft's txid
	sendBad error
	rate    uint64 // satoshis per 1,000 bytes; 0 is theirs
	goRefs  bool   // finds a txid in a reference's bytes, not in their base64
	noAbort error
	lose    int // sends whose answer is lost

	sentAnyway bool
}

func (f *fake) fee(size int) uint64 {
	rate := f.rate
	if rate == 0 {
		rate = 250
	}
	return (uint64(size)*rate + 999) / 1000
}

type act struct {
	tx     *transaction.Transaction
	outs   []wallet.CreateActionOutput
	labels []string
	status wallet.ActionStatus
	ref    string
	what   string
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

func (f *fake) CreateAction(_ context.Context, a wallet.CreateActionArgs, _ string) (res *wallet.CreateActionResult, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(a.Options.SendWith) > 0 {
		id := a.Options.SendWith[0]
		f.log = append(f.log, "send")
		if f.lose > 0 {
			f.lose--
			defer func() { res, err = nil, errors.New("connection reset") }()
		}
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
	fee := f.fee(size)
	if in < out+fee {
		coin := f.pool(out + fee + 5000)
		tx.AddInput(coin)
		fee = f.fee(size + 149 + 34)
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: in + *coin.SourceTxSatoshis() - out - fee, LockingScript: changeLock()})
	} else if left := int64(in-out) - int64(f.fee(size+34)); left >= int64(2*f.fee(192)) {
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: uint64(left), LockingScript: changeLock()})
	}
	if f.spoil != nil {
		f.spoil(tx)
	}
	f.n++
	x := &act{tx: tx, outs: a.Outputs, labels: a.Labels, status: wallet.ActionStatusUnsigned, ref: fmt.Sprintf("ref-%d", f.n), what: a.Description}
	f.acts = append(f.acts, x)
	if len(a.Inputs) == 0 {
		x.status = wallet.ActionStatusNoSend
		if f.sentAnyway {
			x.status, f.sentAnyway, f.spoil = wallet.ActionStatusUnproven, false, nil
		}
		for _, in := range tx.Inputs {
			in.UnlockingScript = &script.Script{0x51}
		}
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
	if f.noAbort != nil {
		return nil, f.noAbort
	}
	named := base64.StdEncoding.EncodeToString(a.Reference)
	if f.goRefs {
		named = string(a.Reference)
	}
	for _, x := range f.acts {
		if (x.ref == string(a.Reference) || x.tx.TxID().String() == named) &&
			(x.status == wallet.ActionStatusNoSend || x.status == wallet.ActionStatusUnsigned) {
			x.status = ""
			f.log = append(f.log, "abort")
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
		got = append(got, wallet.Action{Txid: *x.tx.TxID(), Status: x.status, Description: x.what})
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
	for i, o := range res.Outputs {
		if slices.ContainsFunc(f.acts, func(x *act) bool { return x.tx == txs[o.Outpoint.Txid] && x.status == wallet.ActionStatusUnsigned }) && !f.draftID {
			res.Outputs[i].Outpoint = transaction.Outpoint{} // as walletd was seen to
			continue
		}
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
	tr := &walletsheet.Trees{Maker: r.m, Identity: "id", Funder: "wallet", Sats: 100, Proofs: mined, Spends: spender(""), Poll: 1,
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
	// Reached again: it is sent, and waits for its block, or does not.
	r.f.sendBad = nil
	if _, err := tr.Look(t.Context(), recs[0]); !errors.Is(err, nodeapi.ErrNotMined) {
		t.Fatal(err)
	}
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
	tr := &walletsheet.Trees{Maker: r.m, Identity: "id", Sats: 100, Named: true, Proofs: allMined{}, Spends: spender(""), Poll: 1,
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

func (r *rig) trees(p nodeapi.ProofSource) *walletsheet.Trees {
	return &walletsheet.Trees{Maker: r.m, Identity: "id", Funder: "wallet", Sats: 100, Proofs: p, Spends: spender(""), Poll: time.Millisecond,
		Lock:   func(context.Context) (*script.Script, error) { return stampLock, nil },
		Record: func(funding.Tree) error { return nil }}
}

func (r *rig) hold(o walletsheet.Order) *walletsheet.Held {
	r.Helper()
	h, err := r.m.Hold(r.Context(), o)
	if err != nil {
		r.Fatal(err)
	}
	return h
}

// A wallet reached over JSON reads a reference as base64 text, and a
// wallet-toolbox takes 64 characters of it for a txid.
func TestAbortOverJSON(t *testing.T) {
	r := newRig(t)
	h := r.hold(order(2, 100, nil))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var a struct{ Reference string }
		if err := json.NewDecoder(q.Body).Decode(&a); err == nil && a.Reference == h.Txid().String() {
			_, _ = w.Write([]byte(`{"aborted":true}`))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"message":"not an inprocess action"}`))
	}))
	defer srv.Close()
	w, err := jsonwallet.Open("sheet.example", "json+"+srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	r.m.Wallet = w
	if err := r.m.Abort(t.Context(), h.Txid()); err != nil {
		t.Fatal(err)
	}
}

func TestAbort(t *testing.T) {
	for _, goRefs := range []bool{false, true} {
		r := newRig(t)
		r.f.goRefs = goRefs
		h := r.hold(order(2, 100, nil))
		r.f.noAbort = errors.New("connection refused")
		if err := r.m.Abort(t.Context(), h.Txid()); !errors.Is(err, r.f.noAbort) || errors.Is(err, walletsheet.ErrNotHeld) {
			t.Fatalf("still held: %v", err)
		}
		r.f.noAbort = nil
		if err := r.m.Abort(t.Context(), h.Txid()); err != nil {
			t.Fatal(err)
		}
		if err := r.m.Abort(t.Context(), h.Txid()); !errors.Is(err, walletsheet.ErrNotHeld) {
			t.Fatalf("aborted twice: %v", err)
		}
	}
}

// A label cannot pass one compartment's sheets off as another's.
func TestReservedLabel(t *testing.T) {
	r := newRig(t)
	r.m.Compartment = walletsheet.Compartment{Name: "b", Labels: []string{"postage compartment web 1"}}
	if _, err := r.m.Hold(t.Context(), order(2, 100, nil)); !errors.Is(err, walletsheet.ErrName) {
		t.Fatal(err)
	}
}

// Fees at the wallet's own rate always pay, whatever their floor and dust;
// fees at another rate are refused and never paid.
func TestWalletSurplus(t *testing.T) {
	at := func(sats, floor, dust uint64) mint.Fees {
		return mint.Fees{Rate: mint.Rate{Sats: sats, Bytes: 1000}, Floor: floor, Dust: dust}
	}
	for name, c := range map[string]struct {
		rate uint64
		fees mint.Fees
		pays bool
	}{
		"the defaults":      {100, mint.DefaultFees, true},
		"pool fees":         {100, mint.PoolFees, true},
		"much dust":         {250, at(250, 1, 100), true},
		"floor for dust":    {250, at(250, 500, 0), true},
		"one per 1,000":     {1, at(1, 1, 1), true},
		"over the wallet's": {100, at(250, 1, 1), false},
		"under it":          {250, mint.DefaultFees, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			paid, refused := 0, 0
			for sats := uint64(450); sats < 1500; sats += 7 {
				r := newRig(t)
				r.f.rate, r.m.Fees = c.rate, c.fees
				_, err := r.m.Hold(t.Context(), order(4, 100, r.fund(sats)))
				switch {
				case err == nil:
					paid++
				case errors.Is(err, walletsheet.ErrAdded):
					refused++
				case !errors.Is(err, walletsheet.ErrCoinShort):
					t.Fatal(err)
				}
			}
			if c.pays && (refused > 0 || paid < 100) || !c.pays && refused == 0 {
				t.Errorf("%d paid, %d refused", paid, refused)
			}
		})
	}
}

// signs answers signAction with what alter makes of the true answer.
type signs struct {
	*fake
	alter func(*wallet.SignActionResult, *transaction.Transaction)
}

func (s *signs) SignAction(ctx context.Context, a wallet.SignActionArgs, o string) (*wallet.SignActionResult, error) {
	res, err := s.fake.SignAction(ctx, a, o)
	if err == nil {
		tx := s.acts[len(s.acts)-1].tx.Clone()
		for i, in := range s.acts[len(s.acts)-1].tx.Inputs {
			tx.Inputs[i].SourceTransaction = in.SourceTransaction
		}
		s.alter(res, tx)
	}
	return res, err
}

// What the wallet calls signed is the draft with the signatures it was given,
// under the id it says.
func TestSignedAnswer(t *testing.T) {
	for name, alter := range map[string]func(*wallet.SignActionResult, *transaction.Transaction){
		"unsigned": func(r *wallet.SignActionResult, tx *transaction.Transaction) {
			tx.Inputs[0].UnlockingScript = &script.Script{}
			r.Tx, r.Txid = oneGeneration(tx), *tx.TxID()
		},
		"another signature": func(r *wallet.SignActionResult, tx *transaction.Transaction) {
			tx.Inputs[0].UnlockingScript = &script.Script{0x51}
			r.Tx, r.Txid = oneGeneration(tx), *tx.TxID()
		},
		"another id": func(r *wallet.SignActionResult, _ *transaction.Transaction) { r.Txid[0]++ },
	} {
		r := newRig(t)
		coin := r.fund(1000)
		r.m.Wallet = &signs{r.f, alter}
		if _, err := r.m.Hold(t.Context(), order(4, 100, coin)); !errors.Is(err, walletsheet.ErrChanged) {
			t.Errorf("%s: %v", name, err)
		}
		if ids, _ := r.m.Unsent(t.Context()); len(ids) != 0 {
			t.Errorf("%s: still held", name)
		}
	}
}

// The coin of a compartment can be found from the journal alone.
func TestEventNamesCoin(t *testing.T) {
	r := newRig(t)
	h := r.hold(order(4, 100, r.fund(5000)))
	for _, e := range r.ev {
		if e.Kind != walletsheet.EventSigned {
			continue
		}
		_, tx, _, err := transaction.ParseBeef(e.BEEF)
		if err != nil || e.KeyID == "" {
			t.Fatal(e.KeyID, err)
		}
		if e.Txid == h.Txid() && (e.Vout != 4 || e.KeyID != h.Change.KeyID || tx.Outputs[e.Vout].Satoshis != h.Change.Sats()) {
			t.Fatalf("%+v", e)
		}
	}
}

// dies stops the run between createAction and signAction.
type dies struct{ *fake }

func (dies) SignAction(context.Context, wallet.SignActionArgs, string) (*wallet.SignActionResult, error) {
	panic("stop")
}

func TestStoppedBeforeSigning(t *testing.T) {
	r := newRig(t)
	coin := r.fund(1000)
	r.m.Wallet = dies{r.f}
	func() {
		defer func() { _ = recover() }()
		_, _ = r.m.Hold(t.Context(), order(4, 100, coin))
	}()
	r.m.Wallet = r.f
	if n, err := r.m.Unfinished(t.Context()); err != nil || n != 1 {
		t.Fatalf("%d unfinished, %v", n, err)
	}
	if ids, _ := r.m.Unsent(t.Context()); len(ids) != 0 {
		t.Fatal("unsigned and listed as unsent")
	}
	// A wallet that lists its change all the same: nothing is built on it.
	for _, r.f.draftID = range []bool{false, true} {
		if coins, err := r.m.CoinsHeld(t.Context()); len(coins) != 0 || !errors.Is(err, walletsheet.ErrOddCoin) {
			t.Fatalf("%d coins, %v", len(coins), err)
		}
	}
	r.fund(700)
	if coins, err := r.m.CoinsHeld(t.Context()); len(coins) != 1 || !errors.Is(err, walletsheet.ErrOddCoin) {
		t.Fatalf("beside a good one: %d coins, %v", len(coins), err)
	}
}

// Outputs that are not the compartment's coins do not stop it.
func TestOddCoins(t *testing.T) {
	r := newRig(t)
	r.fund(5000)
	r.fund(9000)
	r.f.acts[1].outs[0].CustomInstructions = "web 1 wrong" // the largest
	r.fund(7000)
	r.f.acts[2].outs[0].CustomInstructions = ""
	coins, err := r.m.CoinsHeld(t.Context())
	if !errors.Is(err, walletsheet.ErrOddCoin) || len(coins) != 2 {
		t.Fatalf("%d coins, %v", len(coins), err)
	}
	tr := r.trees(allMined{})
	tr.Named = true
	tx, _, _, err := tr.Fund(t.Context(), 4)
	if err != nil || *tx.Inputs[0].SourceTXID != *r.f.acts[0].tx.TxID() {
		t.Fatalf("not paid by the good coin: %v", err)
	}
	if _, _, _, err := tr.Fund(t.Context(), 60); !errors.Is(err, walletsheet.ErrCoinShort) || !errors.Is(err, walletsheet.ErrOddCoin) {
		t.Fatal(err)
	}
	if _, err := r.m.Pick([]walletsheet.Coin{{}, {}}, stampLock, 1, 1); err == nil {
		t.Fatal("picked nothing at all")
	}
}

// A tree is never made on the change of a sheet the wallet holds unsent.
func TestNoChildOfUnsent(t *testing.T) {
	r := newRig(t)
	coin := r.fund(5000)
	r.hold(order(4, 100, coin)) // and the run stopped
	tr := r.trees(chain{})
	tr.Named = true
	if _, _, _, err := tr.Fund(t.Context(), 4); !errors.Is(err, walletsheet.ErrCoinShort) {
		t.Fatal(err)
	}
	// Mined, it is one the wallet sent and did not note.
	tr.Proofs = allMined{}
	if _, _, _, err := tr.Fund(t.Context(), 4); err != nil {
		t.Fatal(err)
	}

	r = newRig(t)
	h := r.hold(order(4, 100, r.fund(5000)))
	tr = r.trees(chain{})
	tr.Named = true
	if err := r.m.Abort(t.Context(), h.Txid()); err != nil {
		t.Fatal(err)
	}
	// Neither when the record and then the abort failed.
	full := errors.New("disk full")
	tr.Record = func(funding.Tree) error { return full }
	r.f.noAbort = errors.New("connection refused")
	if _, _, _, err := tr.Fund(t.Context(), 4); !errors.Is(err, full) || !errors.Is(err, r.f.noAbort) {
		t.Fatal(err)
	}
	tr.Record = func(funding.Tree) error { return nil }
	if _, _, _, err := tr.Fund(t.Context(), 4); !errors.Is(err, walletsheet.ErrCoinShort) {
		t.Fatal(err)
	}
}

// dropping is a wallet that gives up what it holds unsent as soon as it has
// listed its coins.
type dropping struct{ *fake }

func (d dropping) ListOutputs(ctx context.Context, a wallet.ListOutputsArgs, s string) (*wallet.ListOutputsResult, error) {
	res, err := d.fake.ListOutputs(ctx, a, s)
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, x := range d.acts {
		if x.status == wallet.ActionStatusNoSend {
			x.status = ""
		}
	}
	return res, err
}

// A sheet dropped while the coins are chosen is no parent: its child could
// never be sent, and would hold off every other.
func TestNoChildOfDropped(t *testing.T) {
	r := newRig(t)
	r.hold(order(4, 100, r.fund(5000)))
	r.m.Wallet = dropping{r.f}
	tr := r.trees(chain{})
	tr.Named = true
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, _, _, err := tr.Fund(ctx, 4); !errors.Is(err, walletsheet.ErrCoinShort) {
		t.Fatal(err)
	}
}

// A coin the node shows spent is not picked, whatever the wallet lists.
func TestSpentCoinPassedOver(t *testing.T) {
	r := newRig(t)
	r.fund(5000)
	tr := r.trees(allMined{})
	tr.Named = true
	tr.Spends = spender(strings.Repeat("ee", 32))
	if _, _, _, err := tr.Fund(t.Context(), 4); !errors.Is(err, walletsheet.ErrCoinShort) || !strings.Contains(err.Error(), "is spent by eeee") {
		t.Fatal(err)
	}
	tr.Spends = spender("?") // a node that does not say holds up nothing
	if _, _, _, err := tr.Fund(t.Context(), 4); err != nil {
		t.Fatal(err)
	}
}

type spender string

func (s spender) Spender(context.Context, string, uint32) (string, error) {
	if s == "404" {
		return "", fmt.Errorf("%w: %w", nodeapi.ErrSpendUnknown, nodeapi.ErrTxNotFound)
	}
	if s == "?" {
		return "", nodeapi.ErrSpendUnknown
	}
	return string(s), nil
}

// Settle says when a tree is over, and why.
func TestSettleDead(t *testing.T) {
	r := newRig(t)
	tr := r.trees(chain{})
	var rec funding.Tree
	tr.Record = func(x funding.Tree) error { rec = x; return errors.New("saved, and then failed") }
	if _, _, _, err := tr.Fund(t.Context(), 4); err == nil {
		t.Fatal("sent")
	}
	if _, err := tr.Settle(t.Context(), rec); !errors.Is(err, purse.ErrSendFailed) {
		t.Fatalf("aborted: %v", err)
	}
	// The node has the tree, or cannot say: it is waited for, and owed.
	for _, by := range []spender{spender(rec.Txid), "?"} {
		tr.Spends = by
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
		_, err := tr.Settle(ctx, rec)
		cancel()
		if err == nil || errors.Is(err, purse.ErrSendFailed) || errors.Is(err, nodeapi.ErrDoubleSpent) {
			t.Fatalf("spender %q: %v", by, err)
		}
	}
	// A coin that never came to be: neither the node nor the wallet has it.
	tr.Spends = spender("404")
	if _, err := tr.Settle(t.Context(), rec); !errors.Is(err, purse.ErrSendFailed) {
		t.Fatalf("no such coin: %v", err)
	}
	tr.Spends = spender(strings.Repeat("ee", 32))
	if _, err := tr.Settle(t.Context(), rec); !errors.Is(err, nodeapi.ErrDoubleSpent) {
		t.Fatalf("spent elsewhere: %v", err)
	}
	tr.Proofs = noProof{}
	if _, err := tr.Settle(t.Context(), rec); err == nil {
		t.Fatal("settled with no proof")
	}
}

type noProof struct{}

func (noProof) Proof(context.Context, string) (*transaction.MerklePath, uint32, error) {
	return nil, 0, nil
}

// refuses says "failed" to every send after the first, and keeps its list.
type refuses struct {
	*fake
	after int
}

func (f *refuses) CreateAction(ctx context.Context, a wallet.CreateActionArgs, o string) (*wallet.CreateActionResult, error) {
	if len(a.Options.SendWith) > 0 {
		if f.after--; f.after < 0 {
			return &wallet.CreateActionResult{SendWithResults: []wallet.SendWithResult{{Txid: a.Options.SendWith[0], Status: wallet.ActionResultStatusFailed}}}, nil
		}
	}
	return f.fake.CreateAction(ctx, a, o)
}

// A wallet that refuses to send a tree again, and lists it as sent or as
// held, has not said that it will never mine.
func TestRefusedAgain(t *testing.T) {
	for _, after := range []int{0, 1} {
		r := newRig(t)
		r.m.Wallet = &refuses{r.f, after}
		tr := r.trees(chain{})
		made := 0
		tr.Record = func(funding.Tree) error { made++; return nil }
		for range 3 {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			_, _, _, err := tr.Fund(ctx, 4)
			cancel()
			if err == nil || errors.Is(err, purse.ErrSendFailed) {
				t.Fatalf("after %d: %v", after, err)
			}
		}
		if made != 1 {
			t.Errorf("after %d: %d trees paid for", after, made)
		}
	}
}

type oneTree struct{ cur *funding.Tree }

func (s *oneTree) Current() *funding.Tree     { return s.cur }
func (s *oneTree) Adopt(t funding.Tree) error { s.cur = &t; return nil }

// An answer lost on the way costs one tree, though producer.Trees asks for
// another within the same Spend.
func TestLostAnswerPaysOnce(t *testing.T) {
	r := newRig(t)
	r.f.lose = 1
	sends := func() (n int) {
		r.f.mu.Lock()
		defer r.f.mu.Unlock()
		for _, l := range r.f.log {
			if l == "send" {
				n++
			}
		}
		return n
	}
	// It mines once it has been sent again.
	tr := r.trees(proofFunc(func(ctx context.Context, id string) (*transaction.MerklePath, uint32, error) {
		if sends() > 1 {
			return allMined{}.Proof(ctx, id)
		}
		return nil, 0, nodeapi.ErrNotMined
	}))
	var recs []funding.Tree
	tr.Record = func(x funding.Tree) error { recs = append(recs, x); return nil }
	seed := r.f.pool(1000).SourceTransaction
	st := &oneTree{cur: &funding.Tree{Txid: seed.TxID().String(), IdentityKeyHex: "id", Count: 1, Sats: 1, BumpHex: "x"}}
	pr := &producer.Trees{State: st, Identity: "id", Count: 4, Sats: 100, Ahead: 3, Fund: tr.Fund,
		Payer: &producer.Payer{Kept: &producer.Kept{Load: func(string) (*transaction.Transaction, error) { return seed, nil }}, Pool: &bwallet.Pool{}, Note: t.Logf}}
	if _, _, err := pr.Spend(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	st.cur.Next = 1
	// This producer has no leg to publish on, which comes after Adopt.
	if _, _, err := pr.Spend(t.Context(), 1); err != nil && !errors.Is(err, producer.ErrPublish) {
		t.Fatal(err)
	}
	if len(recs) != 1 || st.cur.Txid != recs[0].Txid {
		t.Fatalf("%d trees paid for", len(recs))
	}
}

type proofFunc func(context.Context, string) (*transaction.MerklePath, uint32, error)

func (f proofFunc) Proof(ctx context.Context, id string) (*transaction.MerklePath, uint32, error) {
	return f(ctx, id)
}

// A tree its Fund is waiting for is not settled beside it.
func TestSettleBusy(t *testing.T) {
	r := newRig(t)
	tr := r.trees(chain{})
	recs := make(chan funding.Tree, 1)
	tr.Record = func(x funding.Tree) error { recs <- x; return nil }
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { _, _, _, _ = tr.Fund(ctx, 4); close(done) }()
	rec := <-recs
	if _, err := tr.Settle(t.Context(), rec); !errors.Is(err, walletsheet.ErrBusy) {
		t.Fatal(err)
	}
	cancel()
	<-done
	tr.Proofs = allMined{}
	if _, err := tr.Settle(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	// Settled, it is owed no more: the next Fund makes a new one.
	if tx, _, _, err := tr.Fund(t.Context(), 4); err != nil || tx.TxID().String() == rec.Txid {
		t.Fatal("the settled tree again", err)
	}
}

// An owed tree serves only a Fund of its own count, which is what
// producer.Trees records.
func TestOwedOfAnotherCount(t *testing.T) {
	r := newRig(t)
	r.f.lose = 1
	tr := r.trees(chain{})
	var recs []funding.Tree
	tr.Record = func(x funding.Tree) error { recs = append(recs, x); return nil }
	if _, _, _, err := tr.Fund(t.Context(), 10); err == nil {
		t.Fatal("the answer was lost")
	}
	tr.Proofs = allMined{}
	tx, _, _, err := tr.Fund(t.Context(), 4)
	if err != nil || len(recs) != 2 || tx.TxID().String() != recs[1].Txid {
		t.Fatalf("%d recorded, %v", len(recs), err)
	}
	if tx, _, _, err = tr.Fund(t.Context(), 10); err != nil || len(recs) != 2 || tx.TxID().String() != recs[0].Txid {
		t.Fatalf("%d recorded, %v", len(recs), err)
	}
}

// The wallet still lists the coin's transaction, which the node does not have
// yet: the tree is not given up.
func TestParentOnItsWay(t *testing.T) {
	r := newRig(t)
	r.fund(5000)
	tr := r.trees(chain{})
	tr.Named, tr.Spends = true, spender("404")
	var rec funding.Tree
	tr.Record = func(x funding.Tree) error { rec = x; return errors.New("saved, and then failed") }
	_, _, _, _ = tr.Fund(t.Context(), 4)
	if _, err := tr.Settle(t.Context(), rec); err == nil || errors.Is(err, purse.ErrSendFailed) {
		t.Fatal(err)
	}
}

func TestUnsentSheetsAndTook(t *testing.T) {
	r := newRig(t)
	coin, err := r.m.Fund(t.Context(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	h := r.hold(order(2, 100, nil))
	all, _ := r.m.Unsent(t.Context())
	sheets, err := r.m.UnsentSheets(t.Context())
	if err != nil || len(all) != 2 || !slices.Equal(sheets, []chainhash.Hash{h.Txid()}) {
		t.Fatalf("%v of %v, %v", sheets, all, err)
	}
	if ok, err := r.m.Took(t.Context(), coin.Txid()); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := r.m.Took(t.Context(), chainhash.Hash{1}); ok || err != nil {
		t.Fatal(ok, err)
	}
}

// A Fund waiting for its turn gives up with its context.
func TestTurnEndsWithContext(t *testing.T) {
	r := newRig(t)
	r.fund(5000)
	tr := r.trees(allMined{})
	tr.Named = true
	in, out := make(chan struct{}), make(chan struct{})
	tr.Record = func(funding.Tree) error { close(in); <-out; return nil }
	done := make(chan error, 1)
	go func() { _, _, _, err := tr.Fund(t.Context(), 4); done <- err }()
	<-in
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if _, _, _, err := tr.Fund(ctx, 4); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	close(out)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A wallet that sent what it was asked to hold is told of.
func TestRefusedAndSent(t *testing.T) {
	r := newRig(t)
	r.m.MaxFee = 1
	r.f.spoil = func(*transaction.Transaction) { r.f.sentAnyway = true }
	if _, err := r.m.Hold(t.Context(), order(4, 100, nil)); !errors.Is(err, walletsheet.ErrFee) || !errors.Is(err, walletsheet.ErrNotHeld) {
		t.Fatal(err)
	}
	r.m.Slack = 1000
	r.m.MaxFee = 0
	if _, err := r.m.Hold(t.Context(), order(4, 100, r.fund(5000))); err == nil || errors.Is(err, walletsheet.ErrAdded) {
		t.Fatalf("slack: %v", err)
	}
}
