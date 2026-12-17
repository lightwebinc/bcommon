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
}

type held struct {
	payer *producer.Payer
	tx    *transaction.Transaction
}

func (w *toolbox) CreateAction(ctx context.Context, args wallet.CreateActionArgs, _ string) (*wallet.CreateActionResult, error) {
	if args.Options != nil && len(args.Options.SendWith) > 0 {
		w.calls = append(w.calls, "send")
		for _, id := range args.Options.SendWith {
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
		return &wallet.CreateActionResult{}, nil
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
	tx, err := mint.Payment(ctx, &dest, o.Satoshis, fee, change, w.p.Fees)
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
		return nil, errors.New("toolbox: nothing to abort")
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
