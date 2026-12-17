package purse

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/guard"
)

// Wallet is what an application hands the SDK's AuthFetch to pay for a
// priced question (BRC-105), and settles or refunds once the host has
// answered. A Purse (the embedded wallet) and an External (any BRC-100
// wallet: BSV Desktop over jsonwallet, a service wallet over the wire) are
// both one, so an application holds a Wallet and does not care which.
type Wallet interface {
	wallet.Interface
	// SettleContext keeps the last payment the host accepted and lets every
	// earlier one go. It returns the kept payment, or nil when none was
	// made.
	SettleContext(ctx context.Context) (*transaction.Transaction, error)
	// RefundContext lets every payment go: the host accepted none.
	RefundContext(ctx context.Context) error
}

var (
	_ Wallet = (*Purse)(nil)
	_ Wallet = (*External)(nil)
)

// SettleContext is Settle: the embedded wallet keeps its pool on disk and
// reaches nothing to settle.
func (p *Purse) SettleContext(context.Context) (*transaction.Transaction, error) {
	return p.Settle(), nil
}

// RefundContext is Refund.
func (p *Purse) RefundContext(context.Context) error {
	p.Refund()
	return nil
}

// External is the client leg of a BRC-105 payment over any BRC-100 wallet:
// the wallet picks the coins, pays the fee, signs and keeps its change, and
// External holds it to the same rules a Purse keeps.
//
//   - CreateAction pays exactly one P2PKH output of at most MaxPay, at
//     index 0, and nothing else. It asks the wallet for the action unsigned
//     (signAndProcess false), signs it without sending (noSend), and returns
//     the payment as Atomic BEEF: the payee broadcasts it, as with a Purse.
//   - SettleContext has the wallet send the last payment (sendWith), so it
//     tracks the payment and its change, and aborts every earlier one, so
//     the coins they reserved go back to it.
//   - RefundContext aborts every payment made.
//
// Every other call (keys, signatures, InternalizeAction for a payment to
// this identity) goes to the wallet as it is: a BRC-100 wallet checks and
// takes a payment itself.
type External struct {
	wallet.Interface
	// Originator is the name the calls are made under; the wallet keeps
	// its permissions by it.
	Originator string
	// MaxPay is the most one CreateAction pays; zero pays nothing.
	MaxPay uint64
	// MaxFee is the most a payment may pay the miner, in satoshis; zero is
	// DefaultMaxFee. With MaxPay it bounds what the wallet may spend.
	MaxFee uint64
	// Timeout bounds a settle or a refund; zero is a minute.
	Timeout time.Duration
	// Record, when set, is told of each payment the wallet holds unsent
	// (open true) and of each it no longer holds (open false: sent or
	// aborted). A payment left open by a crash between CreateAction and a
	// settle or refund keeps the coins it reserved in the wallet; an
	// application that records them aborts them at its next start (Abort).
	// An error from Record refuses the payment before it is returned.
	Record func(reference []byte, txid string, open bool) error

	made []external
	// unsent is a payment the host accepted that the wallet did not send:
	// it must be settled again or refunded before another is made.
	unsent bool
}

// external is one payment the wallet made and has not sent.
type external struct {
	txid      chainhash.Hash
	tx        *transaction.Transaction
	reference []byte
}

// DefaultMaxFee is the fee cap of an External with none set: what 10,000
// bytes pay at the network rate, far above any one-output payment.
const DefaultMaxFee = 1000

// Label marks every action an External asks of a wallet, so that one left
// unsent shows in the wallet's list of actions.
const Label = "purse payment"

// ErrOverMaxFee is a wallet's payment that pays the miner more than MaxFee,
// or spends what cannot be accounted for.
var ErrOverMaxFee = errors.New("purse: the wallet's payment spends more than the payment and the fee cap")

// ErrUnsentPayment is a CreateAction while an accepted payment the wallet
// did not send is still kept: SettleContext again, or RefundContext, first.
var ErrUnsentPayment = errors.New("purse: an accepted payment the wallet did not send is kept; settle again or refund before paying again")

// ErrNoTransaction is a wallet that answered an action without the
// transaction a payee needs.
var ErrNoTransaction = errors.New("purse: the wallet answered no transaction")

// CreateAction asks the wallet for the payment, under the rules a Purse
// keeps. See External.
func (e *External) CreateAction(ctx context.Context, args wallet.CreateActionArgs, _ string) (*wallet.CreateActionResult, error) {
	if e.unsent {
		return nil, ErrUnsentPayment
	}
	if len(args.Inputs) != 0 || len(args.Outputs) != 1 || len(args.InputBEEF) != 0 {
		return nil, fmt.Errorf("%w: only one payment output, funded by this wallet", ErrRefusedAction)
	}
	o := args.Outputs[0]
	switch {
	case o.Satoshis == 0:
		return nil, fmt.Errorf("%w: a payment of nothing", ErrRefusedAction)
	case o.Satoshis > e.MaxPay:
		return nil, fmt.Errorf("%w: %d satoshis asked, at most %d allowed", ErrOverMaxPay, o.Satoshis, e.MaxPay)
	case len(o.LockingScript) == 0:
		return nil, fmt.Errorf("%w: no locking script", ErrRefusedAction)
	}
	if dest := script.Script(o.LockingScript); !dest.IsP2PKH() {
		return nil, fmt.Errorf("%w: the payment output is not P2PKH", ErrRefusedAction)
	}
	desc := args.Description
	if len(desc) < 5 || len(desc) > 50 {
		desc = "Payment for a priced question"
	}
	no, yes := false, true
	res, err := e.Interface.CreateAction(ctx, wallet.CreateActionArgs{
		Description: desc,
		Outputs:     []wallet.CreateActionOutput{{LockingScript: o.LockingScript, Satoshis: o.Satoshis, OutputDescription: outputDescription(o.OutputDescription)}},
		Labels:      append(slices.Clone(args.Labels), Label),
		Options:     &wallet.CreateActionOptions{SignAndProcess: &no, RandomizeOutputs: &no},
	}, e.Originator)
	if err != nil {
		return nil, err
	}
	if res == nil || res.SignableTransaction == nil || len(res.SignableTransaction.Reference) == 0 {
		return nil, fmt.Errorf("%w: it was asked for the payment unsigned and answered no reference", ErrNoTransaction)
	}
	ref := res.SignableTransaction.Reference
	signed, err := e.SignAction(ctx, wallet.SignActionArgs{
		Reference: ref,
		// The wallet's own inputs are its to sign; there are no others.
		Spends:  map[uint32]wallet.SignActionSpend{},
		Options: &wallet.SignActionOptions{NoSend: &yes, AcceptDelayedBroadcast: &no},
	}, e.Originator)
	if err != nil {
		_ = e.abort(ctx, ref)
		return nil, err
	}
	if signed == nil || len(signed.Tx) == 0 {
		_ = e.abort(ctx, ref)
		return nil, ErrNoTransaction
	}
	_, tx, txid, err := guard.ParseBEEF(signed.Tx, guard.DefaultBound)
	if err != nil || tx == nil {
		_ = e.abort(ctx, ref)
		return nil, fmt.Errorf("purse: the wallet's payment is not a BEEF with its subject: %v", err)
	}
	// The wallet made what was asked: the payment at index 0, of the
	// amount and to the script asked, and no other output but its change.
	if len(tx.Outputs) == 0 || tx.Outputs[0].Satoshis != o.Satoshis || tx.Outputs[0].LockingScript == nil ||
		string(*tx.Outputs[0].LockingScript) != string(o.LockingScript) {
		_ = e.abort(ctx, ref)
		return nil, fmt.Errorf("purse: the wallet's transaction does not pay output 0 as asked")
	}
	// What the wallet spent beyond its change: the payment and the fee.
	// Every input's value is in the BEEF; the fee is what the inputs hold
	// above every output. A wallet is trusted with its own change outputs
	// (it alone can tell them), so any other output must at least look like
	// change: P2PKH. The fee is bounded by MaxFee.
	if err := e.bounded(tx); err != nil {
		_ = e.abort(ctx, ref)
		return nil, err
	}
	if e.Record != nil {
		if err := e.Record(ref, txid.String(), true); err != nil {
			_ = e.abort(ctx, ref)
			return nil, fmt.Errorf("purse: recording payment %s: %w", txid, err)
		}
	}
	e.made = append(e.made, external{txid: *txid, tx: tx, reference: ref})
	return &wallet.CreateActionResult{Txid: *txid, Tx: signed.Tx}, nil
}

// bounded checks a wallet's payment spends no more than its payment output,
// its change and at most MaxFee.
func (e *External) bounded(tx *transaction.Transaction) error {
	var in uint64
	for i, txin := range tx.Inputs {
		src := txin.SourceTxOutput()
		if src == nil {
			return fmt.Errorf("%w: input %d's value is not in the BEEF", ErrOverMaxFee, i)
		}
		in += src.Satoshis
	}
	out := tx.TotalOutputSatoshis()
	if in < out {
		return fmt.Errorf("%w: outputs above inputs", ErrOverMaxFee)
	}
	for i, o := range tx.Outputs[1:] {
		if o.LockingScript == nil || !o.LockingScript.IsP2PKH() {
			return fmt.Errorf("%w: output %d is not the payment and not change", ErrOverMaxFee, i+1)
		}
	}
	maxFee := e.MaxFee
	if maxFee == 0 {
		maxFee = DefaultMaxFee
	}
	if fee := in - out; fee > maxFee {
		return fmt.Errorf("%w: a fee of %d satoshis, at most %d allowed", ErrOverMaxFee, fee, maxFee)
	}
	return nil
}

// outputDescription is the description a wallet takes: 5 to 50 characters.
func outputDescription(d string) string {
	if len(d) < 5 || len(d) > 50 {
		return "payment for a priced question"
	}
	return d
}

func (e *External) timeout() time.Duration {
	if e.Timeout > 0 {
		return e.Timeout
	}
	return time.Minute
}

// abort lets a payment go; an abort that fails leaves its coins reserved
// in the wallet until it is aborted again (Abort), and is reported by the
// caller that can say so.
func (e *External) abort(ctx context.Context, ref []byte) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.timeout())
	defer cancel()
	if _, err := e.AbortAction(ctx, wallet.AbortActionArgs{Reference: ref}, e.Originator); err != nil && !gone(err) {
		return err
	}
	if e.Record != nil {
		return e.Record(ref, "", false)
	}
	return nil
}

// gone reports a wallet's answer that it holds no abortable action under a
// reference: one already sent or aborted, or one it never had. Nothing is
// held for it any more, so its record is closed.
func gone(err error) bool {
	s := strings.ToLower(err.Error())
	for _, w := range []string{"not found", "not abortable", "cannot be aborted", "can not be aborted", "unknown reference", "no such action"} {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// Abort aborts the payment the wallet holds unsent under reference: the
// recovery of one a crash left open (see Record).
func (e *External) Abort(ctx context.Context, reference []byte) error {
	return e.abort(ctx, reference)
}

// ErrSendFailed is a wallet that answered a send with the status "failed"
// for the payment: it does not know the transaction, holds it in a state
// it cannot send from, or the network refused it (a double spend, an
// invalid transaction). A wallet-toolbox wallet says so in its result and
// returns no error.
var ErrSendFailed = errors.New("purse: the wallet answered that the send failed")

// ErrNoSendResult is a wallet that answered a send without a result for
// the payment, or with a status that is not one of BRC-100's: nothing says
// it was sent.
var ErrNoSendResult = errors.New("purse: the wallet answered no result for the payment")

// Send has a wallet send a payment it holds unsent (a createAction that
// carries only sendWith) and judges the answer by the wallet's status for
// that transaction, not by the absence of an error: a wallet-toolbox
// wallet answers a send it could not make with status "failed" and no
// error.
//
//   - "unproven": broadcast now, or sent before; "sending": queued, the
//     wallet goes on sending it. Both are the wallet's to finish: nil.
//   - "failed": ErrSendFailed.
//   - no result for txid, or another status: ErrNoSendResult.
//
// The status is returned with either.
func Send(ctx context.Context, w wallet.Interface, originator string, txid chainhash.Hash) (wallet.ActionResultStatus, error) {
	no := false
	res, err := w.CreateAction(ctx, wallet.CreateActionArgs{
		Description: "Send an accepted payment",
		Labels:      []string{Label},
		Options:     &wallet.CreateActionOptions{SendWith: []chainhash.Hash{txid}, AcceptDelayedBroadcast: &no},
	}, originator)
	if err != nil {
		return "", err
	}
	if res != nil {
		for _, r := range res.SendWithResults {
			if r.Txid != txid {
				continue
			}
			switch r.Status {
			case wallet.ActionResultStatusUnproven, wallet.ActionResultStatusSending:
				return r.Status, nil
			case wallet.ActionResultStatusFailed:
				return r.Status, fmt.Errorf("%w (payment %s)", ErrSendFailed, txid)
			default:
				return r.Status, fmt.Errorf("%w (payment %s, status %q)", ErrNoSendResult, txid, r.Status)
			}
		}
	}
	return "", fmt.Errorf("%w (payment %s)", ErrNoSendResult, txid)
}

// SettleContext has the wallet send the last payment and aborts the rest.
//
// It returns the kept payment, and an error that joins what failed:
//   - an earlier payment that could not be aborted is dropped from this
//     External (Record still holds it open, for Abort);
//   - when the wallet does not send the kept payment (an error, or a
//     result that does not say sent: see Send), it stays this
//     External's: SettleContext again retries the send, RefundContext
//     aborts it, and CreateAction refuses (ErrUnsentPayment) until one of
//     them has. The payee holds it too and may broadcast it, in which case
//     the wallet learns of it when it mines.
func (e *External) SettleContext(ctx context.Context) (*transaction.Transaction, error) {
	if len(e.made) == 0 {
		return nil, nil
	}
	last := e.made[len(e.made)-1]
	var errs []error
	for _, m := range e.made[:len(e.made)-1] {
		if err := e.abort(ctx, m.reference); err != nil {
			errs = append(errs, fmt.Errorf("purse: abort payment %s: %w", m.txid, err))
		}
	}
	e.made = []external{last}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.timeout())
	defer cancel()
	if _, err := Send(sctx, e.Interface, e.Originator, last.txid); err != nil {
		errs = append(errs, fmt.Errorf("purse: the wallet did not send payment %s (kept: settle again to retry, refund to abort): %w", last.txid, err))
		e.unsent = true
		return last.tx, errors.Join(errs...)
	}
	e.made, e.unsent = nil, false
	if e.Record != nil {
		if err := e.Record(last.reference, last.txid.String(), false); err != nil {
			errs = append(errs, err)
		}
	}
	return last.tx, errors.Join(errs...)
}

// RefundContext aborts every payment made.
func (e *External) RefundContext(ctx context.Context) error {
	var errs []error
	var kept []external
	for _, m := range e.made {
		if err := e.abort(ctx, m.reference); err != nil {
			errs = append(errs, fmt.Errorf("purse: abort payment %s: %w", m.txid, err))
			kept = append(kept, m)
		}
	}
	// One the wallet would not abort stays, for a later refund.
	e.made = kept
	e.unsent = e.unsent && len(kept) > 0
	return errors.Join(errs...)
}
