package purse

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/producer"
	"github.com/lightwebinc/bcommon/publish"
)

// toolbox is a BRC-100 wallet for the tests, over a funded Purse's pool,
// that answers the calls External makes as wallet-toolbox does: an action
// asked unsigned is held under a reference; signAction signs it and, with
// noSend, keeps it unsent; abortAction gives its coin back; a createAction
// with sendWith broadcasts it and books its change.
type toolbox struct {
	wallet.Interface
	p       *Purse
	settler publish.Settler
	held    map[string]*held
	n       int
	calls   []string
	// fees, when set, is the stand-in's own fee schedule (a greedy one);
	// extra adds an output of 1 satoshi to it; failSend refuses that many
	// sends.
	fees     *mint.Fees
	extra    []byte
	failSend int
	// status, when set, is what a send answers for each transaction, with
	// no error and nothing sent ("none": no result at all).
	status wallet.ActionResultStatus
}

type held struct {
	payer *producer.Payer
	tx    *transaction.Transaction
}

func (w *toolbox) CreateAction(ctx context.Context, args wallet.CreateActionArgs, _ string) (*wallet.CreateActionResult, error) {
	if args.Options != nil && len(args.Options.SendWith) > 0 {
		w.calls = append(w.calls, "send")
		if w.failSend > 0 {
			w.failSend--
			return nil, errors.New("toolbox: the network is unreachable")
		}
		res := &wallet.CreateActionResult{}
		for _, id := range args.Options.SendWith {
			if w.status != "" {
				if w.status != "none" {
					res.SendWithResults = append(res.SendWithResults, wallet.SendWithResult{Txid: id, Status: w.status})
				}
				continue
			}
			res.SendWithResults = append(res.SendWithResults, wallet.SendWithResult{Txid: id, Status: wallet.ActionResultStatusUnproven})
			for ref, h := range w.held {
				if *h.tx.TxID() == id {
					if err := w.settler.Submit(ctx, h.tx); err != nil {
						return nil, err
					}
					h.payer.Change(h.tx, 0, nil)
					delete(w.held, ref)
				}
			}
		}
		return res, nil
	}
	w.calls = append(w.calls, "create")
	if args.Options == nil || args.Options.SignAndProcess == nil || *args.Options.SignAndProcess || args.Options.RandomizeOutputs == nil || *args.Options.RandomizeOutputs {
		return nil, errors.New("toolbox: External asks unsigned, outputs in order")
	}
	o := args.Outputs[0]
	payer := w.p.NewPayer()
	fee, err := payer.TakeAtLeast(ctx, o.Satoshis+100)
	if err != nil {
		return nil, err
	}
	change, _ := w.p.Signer().FundScript()
	dest := script.Script(o.LockingScript)
	fees := w.p.Fees
	if w.fees != nil {
		fees = *w.fees
	}
	var tx *transaction.Transaction
	if w.extra != nil {
		tx, err = mint.Spend(nil, []*transaction.TransactionOutput{{Satoshis: o.Satoshis, LockingScript: &dest}, {Satoshis: 1, LockingScript: (*script.Script)(&w.extra)}}, &fee, change, fees)
	} else {
		tx, err = mint.Payment(ctx, &dest, o.Satoshis, fee, change, fees)
	}
	if err != nil {
		payer.GiveBack()
		return nil, err
	}
	w.n++
	ref := fmt.Sprintf("ref-%d", w.n)
	w.held[ref] = &held{payer, tx}
	return &wallet.CreateActionResult{SignableTransaction: &wallet.SignableTransaction{Reference: []byte(ref)}}, nil
}

func (w *toolbox) SignAction(_ context.Context, args wallet.SignActionArgs, _ string) (*wallet.SignActionResult, error) {
	w.calls = append(w.calls, "sign")
	h := w.held[string(args.Reference)]
	if h == nil || args.Options == nil || args.Options.NoSend == nil || !*args.Options.NoSend {
		return nil, errors.New("toolbox: unknown reference, or asked to send")
	}
	beef, err := funding.BEEF(h.tx)
	if err != nil {
		return nil, err
	}
	return &wallet.SignActionResult{Txid: *h.tx.TxID(), Tx: beef}, nil
}

func (w *toolbox) AbortAction(_ context.Context, args wallet.AbortActionArgs, _ string) (*wallet.AbortActionResult, error) {
	w.calls = append(w.calls, "abort")
	h := w.held[string(args.Reference)]
	if h == nil {
		return nil, errors.New("toolbox: action with reference not found")
	}
	h.payer.GiveBack()
	delete(w.held, string(args.Reference))
	return &wallet.AbortActionResult{Aborted: true}, nil
}

func TestExternalPaysThroughAnyWallet(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	inner := r.purse(t, 0)
	w := &toolbox{p: inner, settler: inner.Settler, held: map[string]*held{}}
	var e Wallet = &External{Interface: w, Originator: "test", MaxPay: 100}
	lock := p2pkhTo(t, r.purse(t, 0))
	pay := func(sats uint64) (*wallet.CreateActionResult, error) {
		return e.CreateAction(ctx, wallet.CreateActionArgs{Outputs: []wallet.CreateActionOutput{{Satoshis: sats, LockingScript: lock}}}, "")
	}
	// The same refusals as a Purse, before the wallet is asked.
	if _, err := pay(101); !errors.Is(err, ErrOverMaxPay) {
		t.Fatalf("over the cap: %v", err)
	}
	if _, err := e.CreateAction(ctx, wallet.CreateActionArgs{Outputs: []wallet.CreateActionOutput{{Satoshis: 5, LockingScript: []byte{0x51}}}}, ""); !errors.Is(err, ErrRefusedAction) {
		t.Fatalf("not P2PKH: %v", err)
	}
	if len(w.calls) != 0 {
		t.Fatalf("a refused payment reached the wallet: %v", w.calls)
	}
	coins := inner.Pool.Count()
	res, err := pay(7)
	if err != nil {
		t.Fatal(err)
	}
	_, tx, _, err := guard.ParseBEEF(res.Tx, guard.DefaultBound)
	if err != nil || tx.Outputs[0].Satoshis != 7 || r.chain.Tx(tx.TxID().String()) != nil {
		t.Fatalf("the payment: %v (unsent until settled)", err)
	}
	if err := e.RefundContext(ctx); err != nil || inner.Pool.Count() != coins || len(w.held) != 0 {
		t.Fatalf("refund: %v, %d coins (want %d), %d held", err, inner.Pool.Count(), coins, len(w.held))
	}
	// Two payments, the host accepted the last: the first is aborted, the
	// last sent by the wallet, its change booked.
	if _, err := pay(7); err != nil {
		t.Fatal(err)
	}
	if _, err := pay(8); err != nil {
		t.Fatal(err)
	}
	kept, err := e.SettleContext(ctx)
	if err != nil || kept == nil || kept.Outputs[0].Satoshis != 8 || r.chain.Tx(kept.TxID().String()) == nil || len(w.held) != 0 {
		t.Fatalf("settle: %v, kept %v, %d held", err, kept, len(w.held))
	}
	if got, err := e.SettleContext(ctx); got != nil || err != nil {
		t.Fatalf("a second settle: %v %v", got, err)
	}
}

// A wallet that pays other than asked is refused, and its action aborted.
func TestExternalRefusesAWrongPayment(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	inner := r.purse(t, 0)
	w := &toolbox{p: inner, settler: inner.Settler, held: map[string]*held{}}
	other := p2pkhTo(t, r.purse(t, 0))
	e := &External{Interface: &redirect{toolbox: w, to: other}, MaxPay: 100}
	lock := p2pkhTo(t, r.purse(t, 0))
	coins := inner.Pool.Count()
	if _, err := e.CreateAction(ctx, wallet.CreateActionArgs{Outputs: []wallet.CreateActionOutput{{Satoshis: 7, LockingScript: lock}}}, ""); err == nil {
		t.Fatal("a payment to another script was taken")
	}
	if inner.Pool.Count() != coins || len(w.held) != 0 {
		t.Fatal("the wrong payment was not aborted")
	}
}

// redirect is a wallet that pays every action to another script.
type redirect struct {
	*toolbox
	to []byte
}

func (r *redirect) CreateAction(ctx context.Context, args wallet.CreateActionArgs, o string) (*wallet.CreateActionResult, error) {
	if len(args.Outputs) == 1 {
		args.Outputs[0].LockingScript = r.to
	}
	return r.toolbox.CreateAction(ctx, args, o)
}

// A wallet that spends more than the payment and the fee cap is refused,
// and its action aborted: a greedy fee, or an output that is neither the
// payment nor change.
func TestExternalBoundsWhatTheWalletSpends(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	inner := r.purse(t, 0)
	lock := p2pkhTo(t, r.purse(t, 0))
	greedy := mint.Fees{Floor: 5_000, Dust: 1}
	for name, w := range map[string]*toolbox{
		"a fee of 5,000":  {fees: &greedy},
		"an extra output": {extra: []byte{0x6a, 0x01, 0x01}},
	} {
		w.p, w.settler, w.held = inner, inner.Settler, map[string]*held{}
		coins := inner.Pool.Count()
		e := &External{Interface: w, MaxPay: 100}
		_, err := e.CreateAction(ctx, wallet.CreateActionArgs{Outputs: []wallet.CreateActionOutput{{Satoshis: 7, LockingScript: lock}}}, "")
		if !errors.Is(err, ErrOverMaxFee) || inner.Pool.Count() != coins || len(w.held) != 0 {
			t.Fatalf("%s: %v, %d held", name, err, len(w.held))
		}
	}
}

// A send the wallet fails keeps the payment: settle retries it, and the
// record sees it open until it is sent. Abort recovers one left open.
func TestExternalKeepsAFailedSend(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	inner := r.purse(t, 0)
	w := &toolbox{p: inner, settler: inner.Settler, held: map[string]*held{}, failSend: 1}
	open := map[string]bool{}
	e := &External{Interface: w, MaxPay: 100, Record: func(ref []byte, _ string, o bool) error {
		if o {
			open[string(ref)] = true
		} else {
			delete(open, string(ref))
		}
		return nil
	}}
	lock := p2pkhTo(t, r.purse(t, 0))
	if _, err := e.CreateAction(ctx, wallet.CreateActionArgs{Outputs: []wallet.CreateActionOutput{{Satoshis: 7, LockingScript: lock}}}, ""); err != nil {
		t.Fatal(err)
	}
	tx, err := e.SettleContext(ctx)
	if tx == nil || err == nil || len(open) != 1 || r.chain.Tx(tx.TxID().String()) != nil {
		t.Fatalf("a failed send: %v %v, %d open", tx, err, len(open))
	}
	// Nothing more is paid while it is kept.
	if _, err := e.CreateAction(ctx, wallet.CreateActionArgs{Outputs: []wallet.CreateActionOutput{{Satoshis: 7, LockingScript: lock}}}, ""); !errors.Is(err, ErrUnsentPayment) {
		t.Fatalf("a payment while one is unsent: %v", err)
	}
	tx, err = e.SettleContext(ctx)
	if tx == nil || err != nil || len(open) != 0 || r.chain.Tx(tx.TxID().String()) == nil {
		t.Fatalf("the retry: %v %v, %d open", tx, err, len(open))
	}
	// A payment a crash left open: the application aborts it by its record.
	coins := inner.Pool.Count()
	if _, err := e.CreateAction(ctx, wallet.CreateActionArgs{Outputs: []wallet.CreateActionOutput{{Satoshis: 7, LockingScript: lock}}}, ""); err != nil {
		t.Fatal(err)
	}
	restarted := &External{Interface: w, Record: e.Record}
	for ref := range open {
		if err := restarted.Abort(ctx, []byte(ref)); err != nil {
			t.Fatal(err)
		}
	}
	if len(open) != 0 || inner.Pool.Count() != coins {
		t.Fatalf("recovery: %d open, %d coins (want %d)", len(open), inner.Pool.Count(), coins)
	}
	// A record whose action the wallet no longer holds (sent or aborted
	// already) is closed, not left open.
	open["stale"] = true
	if err := restarted.Abort(ctx, []byte("stale")); err != nil || len(open) != 0 {
		t.Fatalf("a stale record: %v, %d open", err, len(open))
	}
}

// A wallet-toolbox wallet answers a send it could not make with a status
// and no error: only "unproven" and "sending" say the payment is the
// wallet's to finish; "failed", no result, or another status keep it.
func TestExternalReadsTheSendStatus(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	inner := r.purse(t, 0)
	lock := p2pkhTo(t, r.purse(t, 0))
	for _, c := range []struct {
		status wallet.ActionResultStatus
		want   error
	}{
		{wallet.ActionResultStatusFailed, ErrSendFailed},
		{"none", ErrNoSendResult},
		{"nonfinal", ErrNoSendResult},
		{wallet.ActionResultStatusSending, nil},
		{wallet.ActionResultStatusUnproven, nil},
	} {
		w := &toolbox{p: inner, settler: inner.Settler, held: map[string]*held{}, status: c.status}
		open := 0
		e := &External{Interface: w, MaxPay: 100, Record: func(_ []byte, _ string, o bool) error {
			if o {
				open++
			} else {
				open--
			}
			return nil
		}}
		if _, err := e.CreateAction(ctx, wallet.CreateActionArgs{Outputs: []wallet.CreateActionOutput{{Satoshis: 7, LockingScript: lock}}}, ""); err != nil {
			t.Fatal(err)
		}
		tx, err := e.SettleContext(ctx)
		if tx == nil || !errors.Is(err, c.want) || (c.want == nil && err != nil) {
			t.Fatalf("status %q: %v %v", c.status, tx, err)
		}
		_, again := e.CreateAction(ctx, wallet.CreateActionArgs{Outputs: []wallet.CreateActionOutput{{Satoshis: 7, LockingScript: lock}}}, "")
		if c.want != nil {
			// Kept: its record stays open, nothing more is paid, and a
			// refund aborts it.
			if open != 1 || !errors.Is(again, ErrUnsentPayment) {
				t.Fatalf("status %q: %d open, a payment while kept: %v", c.status, open, again)
			}
			if err := e.RefundContext(ctx); err != nil || open != 0 {
				t.Fatalf("status %q: refund %v, %d open", c.status, err, open)
			}
			continue
		}
		if open != 1 || again != nil {
			t.Fatalf("status %q: %d open after a new payment (%v)", c.status, open, again)
		}
		if err := e.RefundContext(ctx); err != nil {
			t.Fatal(err)
		}
		// The stand-in sent nothing for the first: let its coin go.
		for ref, h := range w.held {
			h.payer.GiveBack()
			delete(w.held, ref)
		}
	}
}
