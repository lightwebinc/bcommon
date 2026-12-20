package walletgate

import (
	"context"
	"errors"
	"io"
	"net"
	"os"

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
// toolbox wallet, so that an error its createAction returns before
// anything was broadcast counts as the wallet's answer (OwnError).
// createAction is the one call that reserves spend; every other call is
// passed through as it is.
//
// before says which errors the wallet returns before it broadcasts; for
// the toolbox, errors.Is its wdk.ErrNotEnoughFunds or wdk.ErrUTXOContention.
// With before nil, every error is taken as the wallet's own except those
// that may come after a broadcast. Either way an error that is, or wraps,
// a context error, os.ErrDeadlineExceeded, a net.Error, io.EOF or
// io.ErrUnexpectedEOF is never marked: a wallet that failed on the way to
// its own storage or to the network may have spent.
func Own(w wallet.Interface, before func(error) bool) wallet.Interface {
	return ownWallet{w, before}
}

type ownWallet struct {
	wallet.Interface
	before func(error) bool
}

func (o ownWallet) CreateAction(ctx context.Context, a wallet.CreateActionArgs, originator string) (*wallet.CreateActionResult, error) {
	res, err := o.Interface.CreateAction(ctx, a, originator)
	if err != nil && ctx.Err() == nil && !transportLike(err) && (o.before == nil || o.before(err)) {
		return res, &OwnError{Err: err}
	}
	return res, err
}

// transportLike reports an error that may have come after the wallet
// reached the network: never a refund.
func transportLike(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.As(err, &ne)
}
