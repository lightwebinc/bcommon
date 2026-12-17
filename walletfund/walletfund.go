// Package walletfund moves coin between an application's pool and a
// BRC-100 wallet the user already runs (BSV Desktop over jsonwallet, a
// service wallet over the wire).
//
// The wallet is the better holder of coin: it picks the coins, pays the
// fee at its own rate, keeps its own change and shows its user what each
// application took. An application's pool then holds only what it spends
// on postage and fees, filled from the wallet and paid back to it:
//
//   - Pay has the wallet pay a script of the application's (createAction);
//     Import reads that payment for the pool once it has mined;
//   - Remit hands the wallet a BRC-29 payment the application made to the
//     wallet's identity key (internalizeAction), with no message box
//     between; Identity is that key.
//
// The wallet asks its user before it spends (Pay). Taking a payment in and
// giving its identity key spend nothing.
package walletfund

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/headers"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/purse"
)

// Payment is a payment the wallet made: its txid and its Atomic BEEF as
// the wallet answered it (empty when the wallet answered only the txid).
type Payment struct {
	Txid string
	BEEF []byte
}

// PendingError is a payment the wallet made that is not in the pool: it
// had not mined when the wait ended, or its transaction could not be read
// or checked. The coin is at the script it paid, not lost; the application
// imports it by Txid once it has mined (bwallet.ImportTxid), and says so.
type PendingError struct {
	Txid string
	Err  error
}

func (e *PendingError) Error() string {
	return fmt.Sprintf("walletfund: the wallet paid in %s, and the payment is not in the pool yet: %v", e.Txid, e.Err)
}

func (e *PendingError) Unwrap() error { return e.Err }

// description is a description a wallet takes: 5 to 50 characters.
func description(d, or string) string {
	if len(d) < 5 || len(d) > 50 {
		return or
	}
	return d
}

// Pay has w pay sats to lock in one output at index 0, and broadcast it.
// The wallet asks its user first. A wallet-toolbox wallet that made the
// payment and could not finish sending it answers a review error
// (WERR_REVIEW_ACTIONS) naming the payment: that is a *PendingError with
// its txid, as the payment may still mine. Any other error is no payment
// as far as Pay can tell; a txid it happens to name may be an input or a
// conflicting transaction, so none is taken from it. The wallet may also
// still pay after a timeout while it waits on its user: the error says the
// payment, if made, is imported by its txid.
func Pay(ctx context.Context, w wallet.Interface, originator string, lock *script.Script, sats uint64, desc string) (*Payment, error) {
	if lock == nil || sats == 0 {
		return nil, errors.New("walletfund: a payment needs a script and an amount")
	}
	no := false
	res, err := w.CreateAction(ctx, wallet.CreateActionArgs{
		Description: description(desc, "Fund an application's pool"),
		Outputs:     []wallet.CreateActionOutput{{LockingScript: lock.Bytes(), Satoshis: sats, OutputDescription: "application pool coin"}},
		Options:     &wallet.CreateActionOptions{RandomizeOutputs: &no, AcceptDelayedBroadcast: &no},
	}, originator)
	if err != nil {
		if txid := reviewedTxid(err); txid != "" {
			return nil, &PendingError{Txid: txid, Err: err}
		}
		return nil, fmt.Errorf("walletfund: the wallet did not answer with a payment (if it made one, import it by its txid once mined): %w", err)
	}
	if res == nil {
		return nil, errors.New("walletfund: the wallet answered nothing")
	}
	return &Payment{Txid: res.Txid.String(), BEEF: res.Tx}, nil
}

// txidRE is a transaction id as a wallet writes one in an error.
var txidRE = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)

// reviewMarker is wallet-toolbox's error for an action it made and could
// not finish sending: the action's txid is in it.
const reviewMarker = "WERR_REVIEW_ACTIONS"

// reviewedTxid is the one txid a wallet-toolbox review error names, or ""
// for any other error, or one that names none or more than one.
func reviewedTxid(err error) string {
	if !strings.Contains(err.Error(), reviewMarker) {
		return ""
	}
	m := txidRE.FindAllString(err.Error(), -1)
	if len(m) != 1 {
		return ""
	}
	return strings.ToLower(m[0])
}

// Awaiter waits for a broadcast transaction to mine and answers its proof:
// producer.Payer.Await.
type Awaiter interface {
	Await(ctx context.Context, what string, tx *transaction.Transaction) (*transaction.MerklePath, uint32, error)
}

// Chain reads a mined transaction and its proof by txid: what an import by
// txid needs (bwallet.ImportTxid).
type Chain interface {
	nodeapi.TxSource
	nodeapi.ProofSource
}

// Import reads the outputs of p that pay fund, once p has mined, checked
// against headers: ready for Pool.Add. A payment not yet mined is waited
// for with await. One whose parents are not all proven (a wallet that paid
// from change of its own not yet mined) is waited for too, and then read
// from chain by txid. A payment that is not in the pool when Import returns
// is a *PendingError naming its txid; a payment that pays nothing to fund
// is bwallet.ErrPaysNothing, with its txid.
//
// A payment imported before and spent since is refused (bwallet.ErrSpent)
// when chain can say what spent an output (nodeapi.SpendSource, as every
// chain view does); without one, the pool must refuse an outpoint it holds
// or held, as bwallet.Pool.Add does for one it holds.
//
// The read by txid follows the block closely, and a chain view indexes a
// block some time after it is mined: an answer that only says the view is
// behind (see Behind) is asked again, as Options says. Import is
// ImportWith and the zero Options.
func Import(ctx context.Context, p *Payment, fund *script.Script, hc chaintracker.ChainTracker, await Awaiter, chain Chain) (*bwallet.Import, error) {
	return ImportWith(ctx, p, fund, hc, await, chain, Options{})
}

// Options is how long ImportWith goes on asking a chain view that is
// behind the block that mined the payment.
type Options struct {
	// Settle bounds the asking, from the first answer that the view is
	// behind. Zero is DefaultSettle; negative asks once.
	Settle time.Duration
	// Step is the first wait between two askings; each wait after it is
	// twice the last, up to MaxStep. Zero is DefaultStep.
	Step time.Duration
	// Notify, when set, is told before each wait: how long it is, and
	// what the view answered.
	Notify func(wait time.Duration, err error)
}

// DefaultSettle, DefaultStep and MaxStep are Options' zero values: a chain
// view is asked again for five minutes, after 5 s, 10 s, 20 s and then
// every 30 s.
const (
	DefaultSettle = 5 * time.Minute
	DefaultStep   = 5 * time.Second
	MaxStep       = 30 * time.Second
)

// Behind reports an import's error that only says the chain view, or the
// headers, have not caught up with a block that is mined: the view does
// not know the transaction (nodeapi.ErrTxNotFound, a 404), has no proof
// for it yet (bwallet.ErrUnmined, nodeapi.ErrNotMined), cannot say whether
// its output is spent (nodeapi.ErrSpendUnknown: WhatsOnChain's "does not
// know the output" for one it has not indexed), or the headers have not
// reached the block's height yet (headers.ErrNotReached, which
// ImportWith produces from a refused proof by nodeapi.HeadersBehind;
// headers.ErrUnknownHeight from a tracker that reads headers by height).
// The same asking later can succeed; every other error stands.
func Behind(err error) bool {
	return nodeapi.IsNotFound(err) ||
		errors.Is(err, bwallet.ErrUnmined) ||
		errors.Is(err, nodeapi.ErrNotMined) ||
		errors.Is(err, nodeapi.ErrSpendUnknown) ||
		errors.Is(err, headers.ErrNotReached) ||
		errors.Is(err, headers.ErrUnknownHeight)
}

// ImportWith is Import with its Options.
func ImportWith(ctx context.Context, p *Payment, fund *script.Script, headers chaintracker.ChainTracker, await Awaiter, chain Chain, opts Options) (*bwallet.Import, error) {
	pending := func(err error) error { return &PendingError{Txid: p.Txid, Err: err} }
	if len(p.BEEF) == 0 {
		return nil, pending(errors.New("the wallet handed over no transaction"))
	}
	im, err := bwallet.ImportBEEF(ctx, p.BEEF, fund, headers, bwallet.ImportOptions{})
	switch {
	case errors.Is(err, bwallet.ErrUnprovenParent):
		return afterMined(ctx, p, fund, headers, await, chain, opts)
	case errors.Is(err, bwallet.ErrPaysNothing):
		return nil, fmt.Errorf("%w: payment %s", err, p.Txid)
	case err != nil:
		return nil, pending(err)
	case im.Mined:
		return unspent(ctx, im, chain)
	}
	mp, _, err := await.Await(ctx, "wallet payment", im.Tx)
	if err != nil {
		return nil, pending(err)
	}
	im.Tx.MerklePath = mp
	beef, err := im.Tx.BEEF()
	if err != nil {
		return nil, pending(err)
	}
	im, err = bwallet.ImportBEEF(ctx, beef, fund, headers, bwallet.ImportOptions{RefuseUnmined: true})
	if err != nil {
		return nil, pending(err)
	}
	return unspent(ctx, im, chain)
}

// unspent refuses an import any output of which chain shows spent: a
// payment imported once and spent since, handed over again.
func unspent(ctx context.Context, im *bwallet.Import, chain Chain) (*bwallet.Import, error) {
	sp, ok := chain.(nodeapi.SpendSource)
	if !ok || sp == nil {
		return im, nil
	}
	for _, o := range im.Outputs {
		by, err := sp.Spender(ctx, o.TxID, o.Vout)
		if err != nil {
			return nil, &PendingError{Txid: im.Txid, Err: fmt.Errorf("the chain view could not say whether output %d is spent: %w", o.Vout, err)}
		}
		if by != "" {
			return nil, fmt.Errorf("%w: output %d of payment %s, by %s", bwallet.ErrSpent, o.Vout, im.Txid, by)
		}
	}
	return im, nil
}

// afterMined waits for a payment whose BEEF the import cannot check yet to
// mine, and reads it from the chain by txid, as an import by txid does.
func afterMined(ctx context.Context, p *Payment, fund *script.Script, headers chaintracker.ChainTracker, await Awaiter, chain Chain, opts Options) (*bwallet.Import, error) {
	pending := func(err error) error { return &PendingError{Txid: p.Txid, Err: err} }
	if chain == nil {
		return nil, pending(errors.New("it spends change of the wallet's own not yet mined, and there is no chain view to read it from once it mines"))
	}
	_, tx, _, err := guard.ParseBEEF(p.BEEF, guard.DefaultBound)
	if err != nil || tx == nil {
		return nil, pending(fmt.Errorf("its transaction could not be read: %v", err))
	}
	settle, step := opts.Settle, opts.Step
	if settle == 0 {
		settle = DefaultSettle
	}
	if step <= 0 {
		step = DefaultStep
	}
	// One window for both askings below, from the first answer that says
	// something is behind. wait returns nil to ask again, or the error
	// that ends the import.
	var end time.Time
	wait := func(err error) error {
		if settle < 0 {
			return pending(err)
		}
		if end.IsZero() {
			end = time.Now().Add(settle)
		}
		left := time.Until(end)
		if left <= 0 {
			return pending(fmt.Errorf("still behind after %s: %w", settle, err))
		}
		w := min(step, left)
		if opts.Notify != nil {
			opts.Notify(w, err)
		}
		t := time.NewTimer(w)
		select {
		case <-ctx.Done():
			t.Stop()
			return pending(fmt.Errorf("%w (last answer: %v)", ctx.Err(), err))
		case <-t.C:
		}
		step = min(2*step, MaxStep)
		return nil
	}
	// The wait for the block reads the proof through the caller's checked
	// sources, which refuse a good proof when the headers have not reached
	// its block. That one refusal is asked again; every other error of the
	// wait stands as it always has.
	for {
		_, _, err := await.Await(ctx, "wallet payment", tx)
		if err == nil {
			break
		}
		behind := nodeapi.HeadersBehind(ctx, err, headers)
		if behind == nil {
			return nil, pending(err)
		}
		if err := wait(behind); err != nil {
			return nil, err
		}
	}
	for {
		im, err := bwallet.ImportTxid(ctx, p.Txid, fund, chain, headers)
		if err == nil {
			return im, nil
		}
		// The block is mined (Await said so), so the payment is safe at
		// the script it paid: this only waits for the view, or the
		// headers, to show it.
		if b := nodeapi.HeadersBehind(ctx, err, headers); b != nil {
			err = b
		}
		if !Behind(err) {
			return nil, pending(err)
		}
		if err := wait(err); err != nil {
			return nil, err
		}
	}
}

// Identity is the identity key of w, in hex: the key a payment back to the
// wallet is derived for (BRC-29).
func Identity(ctx context.Context, w wallet.Interface, originator string) (string, error) {
	res, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, originator)
	if err != nil {
		return "", fmt.Errorf("walletfund: the wallet did not give its identity key: %w", err)
	}
	if res == nil || res.PublicKey == nil {
		return "", errors.New("walletfund: the wallet answered no identity key")
	}
	return fmt.Sprintf("%x", res.PublicKey.Compressed()), nil
}

// Remit hands w a BRC-29 payment, beef (Atomic BEEF), whose output vout
// pays the key derived for w's identity under prefix and suffix (base64, as
// bwallet.Signer.PaymentDestination took them) by sender (hex). The wallet
// checks it pays its key and takes it, unmined or mined.
func Remit(ctx context.Context, w wallet.Interface, originator string, beef []byte, vout uint32, prefix, suffix, senderHex, desc string) error {
	r, err := purse.Remittance(prefix, suffix, senderHex)
	if err != nil {
		return err
	}
	res, err := w.InternalizeAction(ctx, wallet.InternalizeActionArgs{
		Tx:          beef,
		Description: description(desc, "Payment back from an application"),
		Labels:      []string{},
		Outputs: []wallet.InternalizeOutput{{
			OutputIndex: vout, Protocol: wallet.InternalizeProtocolWalletPayment, PaymentRemittance: r,
		}},
	}, originator)
	if err != nil {
		return fmt.Errorf("walletfund: the wallet did not take the payment: %w", err)
	}
	if res == nil || !res.Accepted {
		return errors.New("walletfund: the wallet did not accept the payment")
	}
	return nil
}
