package walletsheet

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/purse"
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
	// error stops the tree: the wallet is told to drop it, and a record that
	// was saved all the same settles as purse.ErrSendFailed. Calls come from
	// whatever goroutines call Fund.
	Record func(tree funding.Tree) error
	// Proofs says when a tree has mined, and Spends that it never will, its
	// coin being spent by another transaction (nodeapi.ErrDoubleSpent) or by
	// none once the wallet has dropped it. Without that answer a tree that
	// never mines would hold up every Fund after it. Poll is how often they
	// are asked.
	Proofs nodeapi.ProofSource
	Spends nodeapi.SpendSource
	Poll   time.Duration

	making chan struct{} // full while a named tree is made

	pmu sync.Mutex
	// owed are the trees this Trees sent, or may have, whose Fund gave up
	// before their block: paid for, so the next Fund settles one before it
	// pays for another.
	owed []funding.Tree
	// busy are the trees a Fund or a Settle is waiting for.
	busy map[string]bool
}

// ErrBusy is a Settle of a tree another call is waiting for.
var ErrBusy = errors.New("walletsheet: the tree is being settled by another call")

// claim takes the tree id for one call, and reports whether it was free.
func (t *Trees) claim(id string) bool {
	t.pmu.Lock()
	defer t.pmu.Unlock()
	if t.busy[id] {
		return false
	}
	if t.busy == nil {
		t.busy = map[string]bool{}
	}
	t.busy[id] = true
	return true
}

// release gives the tree rec up after a wait that ended in err. One that may
// still mine is owed; any other is not, or not any more.
func (t *Trees) release(rec funding.Tree, err error, owe bool) {
	t.pmu.Lock()
	defer t.pmu.Unlock()
	delete(t.busy, rec.Txid)
	i := slices.IndexFunc(t.owed, func(o funding.Tree) bool { return o.Txid == rec.Txid })
	switch {
	case err == nil || dead(err):
		if i >= 0 {
			t.owed = slices.Delete(t.owed, i, i+1)
		}
	case owe && i < 0:
		t.owed = append(t.owed, rec)
	}
}

// dead reports whether err says that a tree will not mine.
func dead(err error) bool {
	return errors.Is(err, nodeapi.ErrDoubleSpent) || errors.Is(err, purse.ErrSendFailed)
}

// nextOwed claims an owed tree of count outputs under lock. One of another
// count is not handed out: producer.Trees records the count it asked for.
func (t *Trees) nextOwed(count int, lock *script.Script) (funding.Tree, *transaction.Transaction, bool) {
	t.pmu.Lock()
	defer t.pmu.Unlock()
	for _, o := range t.owed {
		if t.busy[o.Txid] || int64(o.Count) != int64(count) {
			continue
		}
		tx, err := funding.Rebuild(o.RawHex, o.BumpHex, o.BeefHex)
		if err != nil || !tx.Outputs[0].LockingScript.Equals(lock) {
			continue // the record is the application's to settle
		}
		t.busy[o.Txid] = true
		return o, tx, true
	}
	return funding.Tree{}, nil, false
}

func (t *Trees) validate() error {
	if t.Maker == nil || t.Lock == nil || t.Record == nil || t.Proofs == nil || t.Spends == nil {
		return errors.New("walletsheet: Trees needs a Maker, a Lock, a Record, Proofs and Spends")
	}
	return nil
}

// Fund is a producer.Trees.Fund: it has the wallet hold a tree of count
// outputs, records it, has it sent, and waits for its block, for as long as
// ctx lasts. After an error that came once the tree was sent, or may have
// been, the tree can still mine and is paid for, so the next Fund goes on
// with that one and pays for no other. Only a Fund of another count pays for
// another tree; Settle finishes the first. The trees of an earlier run it does
// not know: a start first aborts what the wallet holds unsent and no record
// names (Maker.Unsent), then runs Settle on each record, then calls Fund.
func (t *Trees) Fund(ctx context.Context, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
	if err := t.validate(); err != nil {
		return nil, nil, 0, err
	}
	lock, err := t.Lock(ctx)
	if err != nil {
		return nil, nil, 0, err
	}
	for {
		rec, tx, ok := t.nextOwed(count, lock)
		if !ok {
			break
		}
		mp, height, err := t.finish(ctx, tx, true)
		t.release(rec, err, true)
		if err == nil {
			return tx, mp, height, nil
		}
		if !dead(err) {
			return nil, nil, 0, err
		}
	}
	rec, tx, serr, err := t.make(ctx, Order{Lock: lock, Count: count, Sats: t.Sats})
	if err != nil {
		return nil, nil, 0, err
	}
	mp, height, err := t.wait(ctx, tx, serr, true)
	t.release(rec, err, true)
	if err != nil {
		return nil, nil, 0, err
	}
	return tx, mp, height, nil
}

// make has a tree held, recorded and sent, and returns what the sending
// answered beside it, with the tree claimed. With Named it makes one at a
// time: a second would otherwise choose the coins the first was about to, or
// the change of a first that was then not recorded and aborted.
func (t *Trees) make(ctx context.Context, o Order) (rec funding.Tree, tx *transaction.Transaction, sendErr, err error) {
	if t.Named {
		free, err := t.oneAtATime(ctx)
		if err != nil {
			return rec, nil, nil, err
		}
		defer free()
		if o.Coins, err = t.coins(ctx, o); err != nil {
			return rec, nil, nil, err
		}
	}
	h, err := t.Maker.Hold(ctx, o)
	if err != nil {
		return rec, nil, nil, err
	}
	keep, err := funding.KeepBEEF(h.Tx, nil)
	if err == nil {
		rec = funding.Tree{IdentityKeyHex: t.Identity, Txid: h.Txid().String(), RawHex: h.Tx.Hex(), BeefHex: keep,
			Sats: t.Sats, Count: uint32(o.Count), Funder: t.Funder} //nolint:gosec // at most MaxFundingOutputs
		t.claim(rec.Txid) // before a record names it
		err = t.Record(rec)
	}
	if err != nil {
		t.release(rec, err, false)
		err = fmt.Errorf("walletsheet: record tree %s: %w", h.Txid(), err)
		return rec, nil, nil, notDropped(err, t.Maker.Abort(ctx, h.Txid()))
	}
	return rec, h.Tx, t.Maker.Send(ctx, h.Txid()), nil
}

// oneAtATime waits for its turn to make a named tree, as long as ctx lasts.
func (t *Trees) oneAtATime(ctx context.Context) (free func(), err error) {
	t.pmu.Lock()
	if t.making == nil {
		t.making = make(chan struct{}, 1)
	}
	turn := t.making
	t.pmu.Unlock()
	select {
	case turn <- struct{}{}:
		return func() { <-turn }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// coins picks the compartment's coins that pay for o. The change of a sheet
// the wallet holds unsent is passed over: the child's ancestry carries its
// parent, so to send one on it puts on the chain a sheet that may have no
// record. One that has mined is no longer unsent, whatever the wallet lists:
// it can stop between sending a sheet and noting so. A coin locked to some
// other key is passed over too, and so is one the node shows spent: a wallet
// whose send timed out may list the coins as free though the sheet landed.
func (t *Trees) coins(ctx context.Context, o Order) ([]Coin, error) {
	// Asked before the coins and after: a sheet the wallet drops or finishes
	// signing between is then still passed over, and not taken for a sent one.
	unsent, err := t.Maker.Unsent(ctx)
	if err != nil {
		return nil, err
	}
	coins, odd := t.Maker.CoinsHeld(ctx)
	if odd != nil && !errors.Is(odd, ErrOddCoin) {
		return nil, odd
	}
	after, err := t.Maker.Unsent(ctx)
	if err != nil {
		return nil, err
	}
	unsent = append(unsent, after...)
	unsent = slices.DeleteFunc(unsent, func(id chainhash.Hash) bool {
		if !slices.ContainsFunc(coins, func(c Coin) bool { return *c.Tx.TxID() == id }) {
			return false
		}
		mp, _, err := t.Proofs.Proof(ctx, id.String())
		return err == nil && mp != nil
	})
	all := len(coins)
	coins = slices.DeleteFunc(coins, func(c Coin) bool { return slices.Contains(unsent, *c.Tx.TxID()) })
	if n := all - len(coins); n > 0 {
		odd = errors.Join(odd, fmt.Errorf("walletsheet: %d coins are the change of sheets the wallet holds unsent: send those or abort them", n))
	}
	for {
		picked, err := t.Maker.Pick(coins, o.Lock, o.Count, o.Sats)
		if err != nil {
			return nil, errors.Join(err, odd)
		}
		bad := -1
		for i := range picked {
			_, err := t.Maker.keyOf(ctx, &picked[i])
			if err == nil {
				err = t.spent(ctx, &picked[i])
			}
			if errors.Is(err, ErrOddCoin) {
				bad, odd = i, errors.Join(odd, err)
				break
			}
			if err != nil {
				return nil, err
			}
		}
		if bad < 0 {
			return picked, nil
		}
		p := picked[bad].outpoint()
		coins = slices.DeleteFunc(coins, func(c Coin) bool { return c.outpoint() == p })
	}
}

// spendLook bounds the asking after one coin: a node that does not answer
// holds up no sheet, for a spent coin does no harm but to be refused.
const spendLook = 10 * time.Second

// spent is ErrOddCoin when the node shows c spent, whatever the wallet lists.
// A node prunes a transaction once all of it is spent, so one that has mined
// and is not known counts too; were the node only behind, the next Fund asks
// again.
func (t *Trees) spent(ctx context.Context, c *Coin) error {
	ctx, cancel := context.WithTimeout(ctx, spendLook)
	defer cancel()
	by, err := t.Spends.Spender(ctx, c.Tx.TxID().String(), c.Vout)
	if nodeapi.IsNotFound(err) && c.Tx.MerklePath != nil {
		return fmt.Errorf("%w: %s.%d has mined and the node no longer holds it", ErrOddCoin, c.Tx.TxID(), c.Vout)
	}
	if err != nil || by == "" {
		return nil //nolint:nilerr // not known to be spent
	}
	return fmt.Errorf("%w: %s.%d is spent by %s, though the wallet lists it", ErrOddCoin, c.Tx.TxID(), c.Vout, by)
}

// finish finishes a tree sent before, or perhaps sent: unless it has mined,
// the wallet is told to send it again, and with block its block is waited for.
func (t *Trees) finish(ctx context.Context, tx *transaction.Transaction, block bool) (*transaction.MerklePath, uint32, error) {
	mp, height, err := t.proof(ctx, tx)
	if errors.Is(err, nodeapi.ErrNotMined) {
		return t.wait(ctx, tx, t.Maker.Send(ctx, *tx.TxID()), block)
	}
	return mp, height, err
}

func (t *Trees) proof(ctx context.Context, tx *transaction.Transaction) (*transaction.MerklePath, uint32, error) {
	mp, height, err := t.Proofs.Proof(ctx, tx.TxID().String())
	if err == nil && mp == nil {
		err = fmt.Errorf("walletsheet: the proof source answered no proof of %s and no error", tx.TxID())
	}
	if err != nil {
		return nil, 0, err
	}
	tx.MerklePath = mp
	return mp, height, nil
}

// wait waits for tx's block after a send that answered serr, or without block
// only asks for it, and answers nodeapi.ErrNotMined. What the wallet
// answers to a send settles little: it may refuse to send again a transaction
// it sent before, and drop from its list one that mines after all. So a
// refusal is purse.ErrSendFailed only when the wallet no longer lists the tree
// and the node shows every coin of it unspent, or never to have been.
func (t *Trees) wait(ctx context.Context, tx *transaction.Transaction, serr error, block bool) (*transaction.MerklePath, uint32, error) {
	if serr != nil {
		mp, height, err := t.proof(ctx, tx)
		if err == nil {
			return mp, height, nil
		}
		unsure := fmt.Errorf("walletsheet: tree %s is recorded and the wallet did not say it was sent", tx.TxID())
		if !errors.Is(err, nodeapi.ErrNotMined) {
			return nil, 0, fmt.Errorf("%w: %v; and its proof cannot be asked for: %w", unsure, serr, err) //nolint:errorlint // text: not known to have failed
		}
		if err := nodeapi.SpentElsewhereIn(ctx, t.Spends, tx); err != nil {
			return nil, 0, fmt.Errorf("walletsheet: tree %s: %w", tx.TxID(), err)
		}
		if !errors.Is(serr, purse.ErrSendFailed) {
			return nil, 0, fmt.Errorf("%w: %w", unsure, serr)
		}
		st, err := t.Maker.status(ctx, *tx.TxID())
		out := sent(st)
		if err == nil && !out {
			out, err = t.onNode(ctx, tx)
		}
		switch {
		case out: // it was sent before
		case err != nil:
			return nil, 0, fmt.Errorf("%w: %v; %w", unsure, serr, err) //nolint:errorlint // text: not known to have failed
		case st == "" || st == statusFailed:
			return nil, 0, fmt.Errorf("walletsheet: tree %s will not be sent: %w", tx.TxID(), serr)
		default:
			return nil, 0, fmt.Errorf("%w: %v; it holds it as %q", unsure, serr, st) //nolint:errorlint // text: not known to have failed
		}
	}
	if !block {
		mp, height, err := t.proof(ctx, tx)
		if errors.Is(err, nodeapi.ErrNotMined) {
			err = cmp.Or(nodeapi.SpentElsewhereIn(ctx, t.Spends, tx), err)
		}
		if err != nil {
			return nil, 0, fmt.Errorf("walletsheet: tree %s is recorded and not settled: %w", tx.TxID(), err)
		}
		return mp, height, nil
	}
	mp, height, err := nodeapi.WaitSettledOn(ctx, t.Proofs, t.Spends, tx, t.Poll)
	if err == nil && mp == nil {
		err = errors.New("the proof source answered no proof and no error")
	}
	if err != nil {
		return nil, 0, fmt.Errorf("walletsheet: tree %s is recorded and not settled: %w", tx.TxID(), err)
	}
	tx.MerklePath = mp
	return mp, height, nil
}

// onNode reports whether the node shows a coin of tx spent by tx itself: it
// has the tree. Only an answer for every coin is a no. A coin whose own
// transaction the node does not hold, and the wallet does not list either, is
// one that never came to be.
func (t *Trees) onNode(ctx context.Context, tx *transaction.Transaction) (bool, error) {
	var unknown error
	for _, in := range tx.Inputs {
		by, err := t.Spends.Spender(ctx, in.SourceTXID.String(), in.SourceTxOutIndex)
		switch {
		case nodeapi.IsNotFound(err):
			st, serr := t.Maker.status(ctx, *in.SourceTXID)
			if serr != nil || st != "" && st != statusFailed {
				unknown = errors.Join(unknown, err, serr)
			}
		case err != nil:
			unknown = errors.Join(unknown, err)
		case strings.EqualFold(by, tx.TxID().String()):
			return true, nil
		case by != "":
			unknown = errors.Join(unknown, &nodeapi.SpentError{Txid: tx.TxID().String(), Outpoint: fmt.Sprintf("%s.%d", in.SourceTXID, in.SourceTxOutIndex), By: by})
		}
	}
	return false, unknown
}

// Settle finishes a recorded tree: unless it has mined, the wallet is told to
// send it (again), and its block is waited for. It returns the record with
// its proof, for producer.Trees.Hold. The record can go after two errors:
//   - one wrapping nodeapi.ErrDoubleSpent: another transaction spent the
//     tree's coin, and the tree never mines;
//   - one wrapping purse.ErrSendFailed: no block has the tree, the node shows
//     its coins unspent or holds no such coins, and the wallet refuses to send it and no longer
//     lists it, as one it aborted. Nothing else sends it, unless the
//     application gave the record to another.
//
// After any other error, ErrBusy too, the record stays and Settle is run
// again.
func (t *Trees) Settle(ctx context.Context, rec funding.Tree) (funding.Tree, error) {
	return t.settle(ctx, rec, true)
}

// Look is Settle without the wait for a block: a tree that is sent and has
// none yet is nodeapi.ErrNotMined, to be asked about again.
func (t *Trees) Look(ctx context.Context, rec funding.Tree) (funding.Tree, error) {
	return t.settle(ctx, rec, false)
}

func (t *Trees) settle(ctx context.Context, rec funding.Tree, block bool) (funding.Tree, error) {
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
	if !t.claim(rec.Txid) {
		return rec, fmt.Errorf("%w: %s", ErrBusy, rec.Txid)
	}
	mp, height, err := t.finish(ctx, tx, block)
	t.release(rec, err, false)
	if err != nil {
		return rec, err
	}
	rec.BumpHex, rec.Height, rec.BeefHex = funding.BumpHex(mp), height, ""
	return rec, nil
}
