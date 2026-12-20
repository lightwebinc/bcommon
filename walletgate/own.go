package walletgate

import (
	"context"

	"github.com/bsv-blockchain/go-sdk/wallet"
)

// OwnError marks an error as the wallet's own answer to a call, not a
// failure on the way to it. Only such an error, or a *wallet.Error, gives
// a createAction's reserved spend back.
type OwnError struct{ Err error }

func (e *OwnError) Error() string { return e.Err.Error() }

// Unwrap answers the wallet's error.
func (e *OwnError) Unwrap() error { return e.Err }

// Own wraps a wallet that runs in the gate's own process, such as the
// toolbox wallet, so that an error its createAction returns counts as the
// wallet's answer (OwnError). createAction is the one call that reserves
// spend; every other call is passed through as it is. A context error is
// never marked: a call the gate's timeout cut short counts as spent.
func Own(w wallet.Interface) wallet.Interface { return ownWallet{w} }

type ownWallet struct{ wallet.Interface }

func (o ownWallet) CreateAction(ctx context.Context, a wallet.CreateActionArgs, originator string) (*wallet.CreateActionResult, error) {
	res, err := o.Interface.CreateAction(ctx, a, originator)
	if err != nil && ctx.Err() == nil {
		return res, &OwnError{Err: err}
	}
	return res, err
}
