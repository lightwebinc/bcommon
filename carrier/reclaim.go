package carrier

import (
	"context"
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/mint"
)

// ErrTooLittle is a reclaim whose stamps cannot pay its fee and leave an
// output at the dust threshold.
var ErrTooLittle = errors.New("carrier: the stamps hold too little to pay for their reclaim")

// Stamp is one funding output of a sheet (a funding tree): Tree's output
// Vout.
type Stamp struct {
	Tree *transaction.Transaction
	Vout uint32
}

// Reclaim builds and signs the transaction that takes the coin of stamps
// back: every stamp spent, under the funding derivation, to one output
// locked by to (the home's fund script), the fee taken from the stamps at
// the fee policy. It returns the value paid to to. Unlike Sweep it leaves no
// tombstone: it is for stamps whose carriers no host holds any more, or
// that were never used.
//
// Every stamp's lock is checked to be the wallet's funding key before
// anything is signed (ErrFundingKey). Stamps that cannot pay the fee and
// leave fees.Dust (fees.Floor when Dust is zero) give an error wrapping
// ErrTooLittle.
func Reclaim(ctx context.Context, w wallet.Interface, originator string, p Params, stamps []Stamp, to *script.Script, fees mint.Fees) (*transaction.Transaction, uint64, error) {
	if len(stamps) == 0 || to == nil {
		return nil, 0, errors.New("carrier: a reclaim needs stamps and a script to pay")
	}
	locks := make([]*script.Script, 0, len(stamps))
	var in uint64
	for i, s := range stamps {
		if s.Tree == nil || uint64(s.Vout) >= uint64(len(s.Tree.Outputs)) {
			return nil, 0, fmt.Errorf("carrier: reclaim stamp %d out of range", i)
		}
		locks = append(locks, s.Tree.Outputs[s.Vout].LockingScript)
		in += s.Tree.Outputs[s.Vout].Satoshis
	}
	if err := p.checkFunding(ctx, w, originator, locks...); err != nil {
		return nil, 0, err
	}
	dust := fees.Dust
	if dust == 0 {
		dust = fees.Floor
	}
	unlock := p.FundingDerivation().Unlocker(ctx, w, originator)
	build := func(fee uint64) (*transaction.Transaction, error) {
		if in < fee+dust {
			return nil, fmt.Errorf("%w: %d sat in stamps, a fee of %d", ErrTooLittle, in, fee)
		}
		tx := transaction.NewTransaction()
		for _, s := range stamps {
			tx.AddInputFromTx(s.Tree, s.Vout, unlock)
		}
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: in - fee, LockingScript: to})
		return tx, tx.Sign()
	}
	fee := fees.Floor
	for range 6 {
		tx, err := build(fee)
		if err != nil {
			return nil, 0, err
		}
		need, err := fees.For(tx.Size())
		if err != nil {
			return nil, 0, err
		}
		if need <= fee {
			return tx, in - fee, nil
		}
		fee = need
	}
	return nil, 0, errors.New("carrier: the reclaim fee did not settle")
}
