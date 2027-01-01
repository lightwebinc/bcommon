package carrier

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/mint"
)

// RefundForm is what a refund's signature commits to, as its sighash byte.
type RefundForm byte

const (
	// RefundPerStamp commits to the stamp's own input and the output at the
	// same position (SINGLE|ANYONECANPAY|FORKID). Any set of refunds of one
	// height, from any sheets, goes into one transaction, and a fee coin and
	// its change can follow them.
	RefundPerStamp RefundForm = 0xC3
	// RefundPerSheet commits to the stamp's own input and every output
	// (ALL|ANYONECANPAY|FORKID). All of a sheet's refunds pay one output, for
	// stamps too small to pay one each. A fee coin can be added but leaves no
	// change, because no output can be.
	RefundPerSheet RefundForm = 0xC1
)

const (
	refundVersion = 1
	// refundSequence lets the lock time bind: at the maximum sequence on
	// every input a transaction's lock time is ignored.
	refundSequence = transaction.MaxTxInSequenceNum - 1
	// maxLockHeight is where a lock time stops being a height and becomes a
	// time.
	maxLockHeight = 500_000_000
	// maxSatoshis is every satoshi there can be. No node takes an output
	// above it, and a sum held to it after each addition cannot wrap.
	maxSatoshis = 21_000_000 * 100_000_000
)

var (
	// ErrRefund is a refund, or the terms of one, that is refused.
	ErrRefund = errors.New("carrier: refund refused")
	// ErrRefundFeeCoin is a fee coin worth more than a per-sheet refund's fee
	// by the dust threshold or more, which would be lost to the fee.
	ErrRefundFeeCoin = errors.New("carrier: the fee coin overpays and no change can be given")
)

// RefundFeeCoinError is ErrRefundFeeCoin with what was measured: a coin
// smaller by Inputs less Outputs less Fee pays the fee exactly, give or take
// a signature's byte or two. When that is the coin's whole value or more, the
// stamps pay the fee themselves and no coin is needed.
type RefundFeeCoinError struct {
	Inputs, Outputs, Fee uint64
}

func (e *RefundFeeCoinError) Error() string {
	return fmt.Sprintf("%v: %d satoshis for a fee of %d", ErrRefundFeeCoin, e.Inputs-e.Outputs, e.Fee)
}

// Unwrap is ErrRefundFeeCoin.
func (e *RefundFeeCoinError) Unwrap() error { return ErrRefundFeeCoin }

func refused(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrRefund}, a...)...)
}

// RefundTerms are the terms every refund of a sheet is signed and checked
// under. Whoever checks refunds holds its own terms: a Refund says nothing
// about what it was signed over, so there is no claim to believe.
type RefundTerms struct {
	Form RefundForm
	// Height is the refund's lock time, a block height: no block of this
	// height or lower can hold the refund.
	Height uint32
	// Pay is, per stamp, what each of the sheet's outputs is refunded to, by
	// output index; an output that is not a stamp may be nil or left off the
	// end. Each pays its stamp's whole value and no other is taken, because
	// what it left would go to whoever put the refund into a transaction.
	// Per sheet, Pay is the one shared output, and its script must be this
	// sheet's alone: two sheets' refunds that pay the same output can be
	// joined, and the second sheet lost to the fee. What it leaves of the
	// stamps' value goes to the fee.
	Pay []*transaction.TransactionOutput
}

// Refund is a stamp's refund, signed before the stamp is used: the sheet's
// output and the signature that spends it under the sheet's RefundTerms.
type Refund struct {
	Vout uint32
	// Signature is the DER signature followed by its sighash byte.
	Signature []byte
}

func (t RefundTerms) validate() error {
	switch {
	case t.Form != RefundPerStamp && t.Form != RefundPerSheet:
		return refused("unknown form 0x%02x", byte(t.Form))
	case t.Height == 0 || t.Height >= maxLockHeight:
		return refused("lock time %d is not a block height", t.Height)
	case len(t.Pay) == 0 || t.Form == RefundPerSheet && len(t.Pay) != 1:
		return refused("%d outputs to pay", len(t.Pay))
	}
	return nil
}

// pay is a copy of the output a refund of vout, worth sats, pays.
func (t RefundTerms) pay(vout uint32, sats uint64) (*transaction.TransactionOutput, error) {
	i := vout
	if t.Form == RefundPerSheet {
		i = 0
	}
	if uint64(i) >= uint64(len(t.Pay)) {
		return nil, refused("the terms do not cover output %d", vout)
	}
	o := t.Pay[i]
	switch {
	case o == nil || o.LockingScript == nil || len(*o.LockingScript) == 0 || o.Satoshis == 0:
		return nil, refused("the refund of output %d pays nothing", vout)
	case o.Satoshis > maxSatoshis:
		return nil, refused("the refund of output %d pays %d satoshis", vout, o.Satoshis)
	case t.Form == RefundPerStamp && o.Satoshis != sats:
		return nil, refused("the refund of output %d pays %d of its %d satoshis", vout, o.Satoshis, sats)
	}
	return &transaction.TransactionOutput{Satoshis: o.Satoshis, LockingScript: script.NewFromBytes(slices.Clone(*o.LockingScript))}, nil
}

// one is the transaction a refund of vout is signed over: its input and its
// output alone. sheetID is passed in because a sheet is hashed whole.
func (t RefundTerms) one(p Params, sheet *transaction.Transaction, sheetID *chainhash.Hash, vout uint32) (*transaction.Transaction, error) {
	if uint64(vout) >= uint64(len(sheet.Outputs)) {
		return nil, refused("the sheet has no output %d", vout)
	}
	stamp := sheet.Outputs[vout]
	if stamp.Satoshis > maxSatoshis {
		return nil, refused("output %d holds no value a node takes", vout)
	}
	if _, ok := DecodeFunding(stamp.LockingScript, p.FundingTag); !ok {
		return nil, refused("output %d is not a stamp", vout)
	}
	out, err := t.pay(vout, stamp.Satoshis)
	if err != nil {
		return nil, err
	}
	tx := &transaction.Transaction{Version: refundVersion, LockTime: t.Height}
	tx.AddInput(&transaction.TransactionInput{SourceTXID: sheetID, SourceTxOutIndex: vout,
		SourceTransaction: sheet, SequenceNumber: refundSequence})
	tx.AddOutput(out)
	return tx, nil
}

// check holds one signature to the terms. The signature must be the one
// canonical encoding with the form's own sighash byte, read from the
// signature itself, and must satisfy the stamp's lock.
func (t RefundTerms) check(p Params, sheet *transaction.Transaction, sheetID *chainhash.Hash, r Refund) error {
	tx, err := t.one(p, sheet, sheetID, r.Vout)
	if err != nil {
		return err
	}
	n := len(r.Signature)
	if n == 0 {
		return refused("output %d: no signature", r.Vout)
	}
	if got := r.Signature[n-1]; got != byte(t.Form) {
		return refused("output %d: sighash type 0x%02x, want 0x%02x", r.Vout, got, byte(t.Form))
	}
	if why := strictSignature(r.Signature[:n-1]); why != "" {
		return refused("output %d: %s", r.Vout, why)
	}
	if tx.Inputs[0].UnlockingScript, err = pushSignature(r.Signature); err != nil {
		return err
	}
	if err := executeInput(tx, 0); err != nil {
		return refused("output %d: %v", r.Vout, err)
	}
	return nil
}

// whole reports whether tx can be hashed: the SDK panics on one with a part
// missing.
func whole(tx *transaction.Transaction) bool {
	return tx != nil &&
		!slices.ContainsFunc(tx.Inputs, func(i *transaction.TransactionInput) bool { return i == nil || i.SourceTXID == nil }) &&
		!slices.ContainsFunc(tx.Outputs, func(o *transaction.TransactionOutput) bool { return o == nil || o.LockingScript == nil })
}

func pushSignature(sig []byte) (*script.Script, error) {
	s := &script.Script{}
	return s, s.AppendPushData(sig)
}

func executeInput(tx *transaction.Transaction, i int) error {
	return interpreter.NewEngine().Execute(interpreter.WithTx(tx, i, tx.Inputs[i].SourceTxOutput()),
		interpreter.WithForkID(), interpreter.WithAfterGenesis())
}

// Sign signs the refunds of a sheet's outputs vouts under the funding
// derivation. The stamps' locks are checked to be the wallet's funding key
// first (ErrFundingKey), and every signature is checked before it is
// returned. The sheet must be final: one signed or changed afterwards has
// another id, and its refunds are void.
func (t RefundTerms) Sign(ctx context.Context, w wallet.Interface, originator string, p Params, sheet *transaction.Transaction, vouts []uint32) ([]Refund, error) {
	if err := t.validate(); err != nil {
		return nil, err
	}
	if w == nil || !whole(sheet) || len(vouts) == 0 {
		return nil, refused("no wallet, no whole sheet or no stamps")
	}
	id, seen := sheet.TxID(), make(map[uint32]bool, len(vouts))
	txs := make([]*transaction.Transaction, len(vouts))
	locks := make([]*script.Script, len(vouts))
	for i, v := range vouts {
		if seen[v] {
			return nil, refused("output %d twice", v)
		}
		seen[v] = true
		tx, err := t.one(p, sheet, id, v)
		if err != nil {
			return nil, err
		}
		txs[i], locks[i] = tx, sheet.Outputs[v].LockingScript
	}
	if err := p.checkFunding(ctx, w, originator, locks...); err != nil {
		return nil, err
	}
	d := p.FundingDerivation()
	rs := make([]Refund, len(vouts))
	for i, v := range vouts {
		digest, err := txs[i].CalcInputSignatureHash(0, sighash.Flag(t.Form))
		if err != nil {
			return nil, err
		}
		res, err := w.CreateSignature(ctx, wallet.CreateSignatureArgs{
			EncryptionArgs:     wallet.EncryptionArgs{ProtocolID: d.Protocol, KeyID: d.KeyID, Counterparty: d.Party()},
			HashToDirectlySign: digest,
		}, originator)
		if err != nil {
			return nil, err
		}
		if res == nil || res.Signature == nil {
			return nil, refused("output %d: the wallet gave no signature", v)
		}
		rs[i] = Refund{Vout: v, Signature: append(res.Signature.Serialize(), byte(t.Form))}
		if err := t.check(p, sheet, id, rs[i]); err != nil {
			return nil, err
		}
	}
	return rs, nil
}

// Check holds refunds of sheet to the terms: each signature canonical, with
// the form's sighash byte, and good for its stamp over exactly the terms'
// height and output, and no stamp twice. It does not say every stamp has a
// refund; the caller knows which it asked for. Nor that the sheet is final
// (Sign).
func (t RefundTerms) Check(p Params, sheet *transaction.Transaction, rs []Refund) error {
	if err := t.validate(); err != nil {
		return err
	}
	if !whole(sheet) || len(rs) == 0 {
		return refused("no whole sheet or no refunds")
	}
	id, seen := sheet.TxID(), make(map[uint32]bool, len(rs))
	for _, r := range rs {
		if seen[r.Vout] {
			return refused("output %d twice", r.Vout)
		}
		seen[r.Vout] = true
		if err := t.check(p, sheet, id, r); err != nil {
			return err
		}
	}
	return nil
}

// RefundSet is the refunds of one sheet to put into a transaction.
type RefundSet struct {
	Sheet   *transaction.Transaction
	Terms   RefundTerms
	Refunds []Refund
}

// BuildRefund puts stored refunds into one transaction and returns it with
// the fee it pays. Every refund is checked again first. Sets share one
// height, and per-sheet refunds come from one sheet alone.
//
// coin, when given, pays what the stamps do not. Its unlocker must sign every
// input and output, as pushdrop's does; only that the coin unlocks is
// checked. Per stamp, what it leaves at fees.Dust
// (fees.Floor when Dust is zero) or more goes to change. Per sheet there is
// no change, and a coin that overpays by that much is refused
// (*RefundFeeCoinError); a larger Dust takes more coins. Without a coin no
// change is given, since no signature would bind it, and all the stamps hold
// beyond what the terms pay goes to the fee. A fee paid above fees.Max is
// mint.ErrFeeTooHigh, what is left below the dust threshold included, and too
// little for the fee a *mint.InsufficientError.
func BuildRefund(p Params, sets []RefundSet, coin *mint.Input, change *script.Script, fees mint.Fees) (*transaction.Transaction, uint64, error) {
	if len(sets) == 0 {
		return nil, 0, refused("nothing to refund")
	}
	type outpoint struct {
		id   chainhash.Hash
		vout uint32
	}
	first := sets[0].Terms
	tx := &transaction.Transaction{Version: refundVersion, LockTime: first.Height}
	spent := map[outpoint]bool{}
	var in, out uint64
	add := func(i *transaction.TransactionInput) error {
		o := outpoint{*i.SourceTXID, i.SourceTxOutIndex}
		if spent[o] {
			return refused("%s:%d spent twice", o.id, o.vout)
		}
		spent[o] = true
		tx.AddInput(i)
		in += *i.SourceTxSatoshis()
		if in > maxSatoshis {
			return refused("the inputs hold more than there is")
		}
		return nil
	}
	pay := func(o *transaction.TransactionOutput) {
		tx.AddOutput(o)
		out += o.Satoshis
	}
	for _, s := range sets {
		if s.Terms.Form != first.Form || s.Terms.Height != first.Height {
			return nil, 0, refused("refunds of different forms or heights")
		}
		if first.Form == RefundPerSheet && len(sets) != 1 {
			return nil, 0, refused("per-sheet refunds of %d sheets", len(sets))
		}
		if err := s.Terms.Check(p, s.Sheet, s.Refunds); err != nil {
			return nil, 0, err
		}
		id := s.Sheet.TxID()
		for _, r := range s.Refunds {
			unlock, err := pushSignature(r.Signature)
			if err != nil {
				return nil, 0, err
			}
			if err := add(&transaction.TransactionInput{SourceTXID: id, SourceTxOutIndex: r.Vout, SourceTransaction: s.Sheet,
				UnlockingScript: unlock, SequenceNumber: refundSequence}); err != nil {
				return nil, 0, err
			}
			// Per stamp, output i belongs to input i: the coin and the change
			// come after every pair.
			if first.Form == RefundPerStamp || len(tx.Outputs) == 0 {
				o, err := s.Terms.pay(r.Vout, s.Sheet.Outputs[r.Vout].Satoshis)
				if err != nil {
					return nil, 0, err
				}
				pay(o)
			}
		}
	}
	if coin != nil {
		if !whole(coin.Tx) || uint64(coin.Vout) >= uint64(len(coin.Tx.Outputs)) || coin.Unlocker == nil {
			return nil, 0, refused("the fee coin has no output or no unlocker")
		}
		if o := coin.Tx.Outputs[coin.Vout]; o.Satoshis > maxSatoshis {
			return nil, 0, refused("the fee coin holds no value a node takes")
		}
		if err := add(&transaction.TransactionInput{SourceTXID: coin.Tx.TxID(), SourceTxOutIndex: coin.Vout, SourceTransaction: coin.Tx,
			UnlockingScriptTemplate: coin.Unlocker, SequenceNumber: transaction.MaxTxInSequenceNum}); err != nil {
			return nil, 0, err
		}
	}
	dust := fees.Dust
	if dust == 0 {
		dust = fees.Floor
	}
	// need signs the coin and gives the fee of the transaction as it stands.
	need := func() (uint64, error) {
		if coin != nil {
			if err := tx.Sign(); err != nil {
				return 0, err
			}
		}
		return fees.For(tx.Size())
	}
	finish := func() (*transaction.Transaction, uint64, error) {
		if fees.Max > 0 && in-out > fees.Max {
			return nil, 0, fmt.Errorf("%w: the refund leaves %d satoshis, maximum %d", mint.ErrFeeTooHigh, in-out, fees.Max)
		}
		if coin != nil {
			if err := executeInput(tx, len(tx.Inputs)-1); err != nil {
				return nil, 0, fmt.Errorf("carrier: the fee coin does not unlock: %w", err)
			}
		}
		return tx, in - out, nil
	}
	fee, err := need()
	if err != nil {
		return nil, 0, err
	}
	if in < out || in-out < fee {
		return nil, 0, &mint.InsufficientError{Inputs: in, Outputs: out, Fee: fee}
	}
	if coin == nil || in-out-fee < max(dust, 1) {
		return finish()
	}
	if first.Form == RefundPerSheet {
		return nil, 0, &RefundFeeCoinError{Inputs: in, Outputs: out, Fee: fee}
	}
	if change == nil || len(*change) == 0 {
		return nil, 0, mint.ErrNoChange
	}
	paid, left := out, in-out
	tx.AddOutput(&transaction.TransactionOutput{LockingScript: script.NewFromBytes(slices.Clone(*change))})
	last := tx.Outputs[len(tx.Outputs)-1]
	// A signature's length varies by a byte or so, so the fee is raised until
	// the signed size agrees with it.
	for range 6 {
		if left < fee+max(dust, 1) {
			// The change output's own bytes cost what it would have held.
			tx.Outputs = tx.Outputs[:len(tx.Outputs)-1]
			out = paid
			if fee, err = need(); err != nil {
				return nil, 0, err
			}
			if left < fee {
				return nil, 0, &mint.InsufficientError{Inputs: in, Outputs: out, Fee: fee}
			}
			return finish()
		}
		last.Satoshis = left - fee
		out = paid + last.Satoshis
		size, err := need()
		if err != nil {
			return nil, 0, err
		}
		if size <= fee {
			return finish()
		}
		fee = size
	}
	return nil, 0, errors.New("carrier: the refund fee did not settle")
}
