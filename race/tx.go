package race

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/mint"
)

// Destinations is the payer's wallet as the settlement uses it: the BRC-29
// destination for a recipient under the payer's key. *bwallet.Signer is one.
type Destinations interface {
	PaymentDestination(ctx context.Context, recipientHex, prefix, suffix string) (*script.Script, error)
}

// Settled is a signed settlement; Vouts[i] is the output of the decision's
// Payees[i].
type Settled struct {
	Tx    *transaction.Transaction
	Vouts []uint32
}

// ErrPayouts is a decision whose payouts are not the bounty output's value.
var ErrPayouts = errors.New("race: the payouts do not sum to the bounty output's value")

// SettlementTx builds and signs the settlement of s: the bounty and the fee
// coin in; one output a payee, in rank order from output 0, each to the key
// BRC-29 derives for it under payer with the payee's prefix and suffix; the
// fee coin's change last, when it is at or above dust. It refuses a
// decision that did not settle and payouts that do not sum to the bounty
// output's value, so the bounty is paid out whole and the fee comes from
// the coin alone.
func SettlementTx(ctx context.Context, payer Destinations, bounty mint.Input, s Settlement, fee mint.Input,
	change *script.Script, fees mint.Fees) (*Settled, error) {
	if !s.Settled || len(s.Payees) == 0 {
		return nil, errors.New("race: the decision did not settle")
	}
	if bounty.Tx == nil || uint64(bounty.Vout) >= uint64(len(bounty.Tx.Outputs)) || bounty.Tx.Outputs[bounty.Vout] == nil {
		return nil, errors.New("race: the bounty is not an output of its transaction")
	}
	value := bounty.Tx.Outputs[bounty.Vout].Satoshis
	var sum uint64
	outs := make([]*transaction.TransactionOutput, 0, len(s.Payees))
	vouts := make([]uint32, 0, len(s.Payees))
	for i, py := range s.Payees {
		if py.Satoshis == 0 || sum+py.Satoshis < sum {
			return nil, ErrPayouts
		}
		sum += py.Satoshis
		dest, err := payer.PaymentDestination(ctx, hex.EncodeToString(py.Advertiser), py.Prefix, py.Suffix)
		if err != nil {
			return nil, err
		}
		outs = append(outs, &transaction.TransactionOutput{Satoshis: py.Satoshis, LockingScript: dest})
		vouts = append(vouts, uint32(i)) //nolint:gosec // at most K
	}
	if sum != value {
		return nil, fmt.Errorf("%w: %d against %d", ErrPayouts, sum, value)
	}
	tx, err := mint.Spend([]mint.Input{bounty}, outs, &fee, change, fees)
	if err != nil {
		return nil, err
	}
	// The payouts are exactly the bounty, whatever was signed.
	var out uint64
	for i, v := range vouts {
		o := tx.Outputs[v]
		if o.Satoshis != s.Payees[i].Satoshis || !bytes.Equal(*o.LockingScript, *outs[i].LockingScript) {
			return nil, ErrPayouts
		}
		out += o.Satoshis
	}
	if out != value {
		return nil, ErrPayouts
	}
	return &Settled{Tx: tx, Vouts: vouts}, nil
}

// ReclaimTx builds and signs a spend of the bounty back to change, in one
// output. With a nil fee the bounty pays its own fee; an error wrapping
// mint.ErrInsufficient says it cannot, and the caller builds again with a
// coin.
func ReclaimTx(bounty mint.Input, fee *mint.Input, change *script.Script, fees mint.Fees) (*transaction.Transaction, error) {
	return mint.Spend([]mint.Input{bounty}, nil, fee, change, fees)
}

// SameEffect reports whether b is a re-encoding of a: the same version and
// lock time, exactly a's outpoints in a's order with a's sequence numbers,
// and exactly a's outputs. Only the unlocking scripts may differ, so the
// transaction id does.
func SameEffect(a, b *transaction.Transaction) bool {
	if a == nil || b == nil || len(a.Inputs) != len(b.Inputs) || len(a.Outputs) != len(b.Outputs) ||
		a.Version != b.Version || a.LockTime != b.LockTime {
		return false
	}
	for i := range a.Inputs {
		x, y := a.Inputs[i], b.Inputs[i]
		if x == nil || y == nil || x.SourceTXID == nil || y.SourceTXID == nil || *x.SourceTXID != *y.SourceTXID ||
			x.SourceTxOutIndex != y.SourceTxOutIndex || x.SequenceNumber != y.SequenceNumber {
			return false
		}
	}
	for i := range a.Outputs {
		x, y := a.Outputs[i], b.Outputs[i]
		if x == nil || y == nil || x.Satoshis != y.Satoshis || x.LockingScript == nil || y.LockingScript == nil || !bytes.Equal(*x.LockingScript, *y.LockingScript) {
			return false
		}
	}
	return true
}
