package walletsheet

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/nodeapi"
)

// Trees binds a Maker to a producer.Trees: its Fund is the Trees' Fund, and
// Settle is what the next start runs for each tree Record was given and the
// Trees never adopted. Together they close the gap Fund otherwise leaves, a
// tree the wallet broadcast and no record names.
type Trees struct {
	Maker *Maker
	// Identity, Funder and Sats are the producer.Trees' own.
	Identity, Funder string
	Sats             uint64
	// Lock is the funding lock of the tree's outputs.
	Lock func(ctx context.Context) (*script.Script, error)
	// Named has every tree paid for by the compartment's own coins, chosen
	// from the wallet's basket when the tree is made. Without it the wallet
	// chooses from its general pool.
	Named bool
	// Record saves a tree the wallet signed, before it is sent, and is
	// required. The
	// application drops the record when its TreeState adopts the tree. Its
	// error stops the tree: the wallet is told to drop it.
	Record func(tree funding.Tree) error
	// Proofs says when a tree has mined. Spends, when set, says that it
	// never will, its coin being spent by another transaction
	// (nodeapi.ErrDoubleSpent). Poll is how often they are asked.
	Proofs nodeapi.ProofSource
	Spends nodeapi.SpendSource
	Poll   time.Duration

	mu sync.Mutex
}

func (t *Trees) validate() error {
	if t.Maker == nil || t.Lock == nil || t.Record == nil || t.Proofs == nil {
		return errors.New("walletsheet: Trees needs a Maker, a Lock, a Record and Proofs")
	}
	return nil
}

// Fund is a producer.Trees.Fund: it has the wallet hold a tree of count
// outputs, records it, has it sent, and waits for its block, for as long as
// ctx lasts. After an error that came once the tree was recorded the tree may
// still mine: Settle it before another is made, or two are paid for.
func (t *Trees) Fund(ctx context.Context, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
	if err := t.validate(); err != nil {
		return nil, nil, 0, err
	}
	lock, err := t.Lock(ctx)
	if err != nil {
		return nil, nil, 0, err
	}
	h, serr, err := t.make(ctx, Order{Lock: lock, Count: count, Sats: t.Sats})
	if err != nil {
		return nil, nil, 0, err
	}
	mp, height, err := t.wait(ctx, h.Tx, serr)
	if err != nil {
		return nil, nil, 0, err
	}
	return h.Tx, mp, height, nil
}

// make has a tree held, recorded and sent, and returns what the sending
// answered beside it. With Named it makes one at a time: a second would
// otherwise choose the coins the first was about to, or the change of a first
// that was then not recorded and aborted.
func (t *Trees) make(ctx context.Context, o Order) (h *Held, sendErr, err error) {
	if t.Named {
		t.mu.Lock()
		defer t.mu.Unlock()
		coins, err := t.Maker.CoinsHeld(ctx)
		if err != nil {
			return nil, nil, err
		}
		if o.Coins, err = t.Maker.Pick(coins, o.Lock, o.Count, o.Sats); err != nil {
			return nil, nil, err
		}
	}
	if h, err = t.Maker.Hold(ctx, o); err != nil {
		return nil, nil, err
	}
	keep, err := funding.KeepBEEF(h.Tx, nil)
	if err == nil {
		err = t.Record(funding.Tree{IdentityKeyHex: t.Identity, Txid: h.Txid().String(), RawHex: h.Tx.Hex(), BeefHex: keep,
			Sats: t.Sats, Count: uint32(o.Count), Funder: t.Funder}) //nolint:gosec // at most MaxFundingOutputs
	}
	if err != nil {
		err = fmt.Errorf("walletsheet: record tree %s: %w", h.Txid(), err)
		if aerr := t.Maker.Abort(ctx, h.Txid()); aerr != nil {
			err = fmt.Errorf("%w (and the wallet still holds its coins: %w)", err, aerr)
		}
		return nil, nil, err
	}
	return h, t.Maker.Send(ctx, h.Txid()), nil
}

// wait waits for tx's block after a send that answered serr. What the wallet
// answers settles nothing: it may refuse to send again a transaction it sent
// before. So its error is returned only when there is no block either.
func (t *Trees) wait(ctx context.Context, tx *transaction.Transaction, serr error) (*transaction.MerklePath, uint32, error) {
	if serr != nil {
		mp, height, err := t.Proofs.Proof(ctx, tx.TxID().String())
		if err != nil {
			return nil, 0, fmt.Errorf("walletsheet: tree %s is recorded and the wallet did not say it was sent: %w", tx.TxID(), serr)
		}
		tx.MerklePath = mp
		return mp, height, nil
	}
	mp, height, err := nodeapi.WaitSettledOn(ctx, t.Proofs, t.Spends, tx, t.Poll)
	if err != nil {
		return nil, 0, fmt.Errorf("walletsheet: tree %s is recorded and not settled: %w", tx.TxID(), err)
	}
	tx.MerklePath = mp
	return mp, height, nil
}

// Settle finishes a recorded tree: unless it has mined, the wallet is told to
// send it (again), and its block is waited for. It returns the record with
// its proof, for producer.Trees.Hold. An error wrapping
// nodeapi.ErrDoubleSpent means the tree never mines and its record can go;
// after any other the record stays and Settle is run again.
func (t *Trees) Settle(ctx context.Context, rec funding.Tree) (funding.Tree, error) {
	if err := t.validate(); err != nil {
		return rec, err
	}
	tx, err := funding.Rebuild(rec.RawHex, rec.BumpHex, rec.BeefHex)
	if err != nil {
		return rec, fmt.Errorf("walletsheet: tree %s: %w", rec.Txid, err)
	}
	if id, err := chainhash.NewHashFromHex(rec.Txid); err != nil || *id != *tx.TxID() {
		return rec, fmt.Errorf("walletsheet: the record of tree %s holds transaction %s", rec.Txid, tx.TxID())
	}
	if tx.MerklePath != nil {
		return rec, nil
	}
	mp, height, err := t.Proofs.Proof(ctx, rec.Txid)
	if errors.Is(err, nodeapi.ErrNotMined) {
		mp, height, err = t.wait(ctx, tx, t.Maker.Send(ctx, *tx.TxID()))
	}
	if err != nil {
		return rec, err
	}
	rec.BumpHex, rec.Height, rec.BeefHex = funding.BumpHex(mp), height, ""
	return rec, nil
}
