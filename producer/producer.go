// Package producer is the orchestration a producer of committed records runs
// around the builders in mint and carrier: where the fee for a mined
// transaction comes from and where its change goes, the funding tree a
// carrier spends and when to mint the next one, the one copy of each
// transaction the producer keeps while it is unproven, and the collection of
// proofs for what was published before it mined.
//
// A producer publishes on two legs. The settlement leg takes mined
// transactions (a funding tree, a state token, an anchor) for mining; the
// object leg takes each one, and every carrier, as a BEEF to the overlay
// hosts. With proofs collected later rather than waited for, a transaction
// reaches the hosts before it mines, so its BEEF carries its unproven
// ancestry, and the producer keeps that BEEF until the proof arrives. When
// it does, the proven BEEF is published again, and every host upgrades the
// copy it holds.
//
// The pieces:
//
//   - Payer takes a fee input from a coin pool (bwallet.Pool), gives it back
//     if the transaction is not sent, takes change back into the pool, and
//     settles: hands a transaction to the settlement leg and waits for its
//     proof or, with Async, returns once the leg has accepted it.
//   - Kept is the cache that makes every use of one kept transaction the
//     same object, so a BEEF built from it never merges two copies.
//   - Trees is the funding-tree lifecycle: spend from the current tree, or
//     mint, settle, record and publish the next one when the current tree
//     cannot fund what is asked; with Ahead, the next tree is minted and
//     settled in the background before the current one runs out, and a fee
//     the pool cannot pay meanwhile waits for that tree's change;
//     with Prepare, the application records each tree and its fee coin
//     before the tree reaches the settlement leg, and Recover settles the
//     record of a tree a stopped run never adopted.
//   - Inbox takes a fund while the producer runs: a fund command that finds
//     the home locked puts the payment there, and the run drains it into its
//     own pool between spends.
//   - Proofs asks whether a transaction mined; Collector asks it for
//     everything still waiting, records each proof, republishes the proven
//     transaction, and releases change the pool held back.
//
// The application keeps its own state (a state file in its own format) and
// the words for its own commands. The library reaches that state through
// TreeState, Kept.Load and the Pending callbacks, and reports progress
// through a Note function in plain lines that name no application. What a
// user should do about a refusal is the application's to say, so the
// refusals an application may want to word itself come back as typed errors
// (NoCoinError, NoKeyError) or through Pending's Refused and Unbuilt hooks.
//
// Nothing here is safe for concurrent use: one producer run owns its Payer,
// Kept and Trees. The one goroutine the package starts itself is a Trees
// minting ahead (Trees.Ahead), and it touches none of them: the tree's fee
// coin is reserved and signed on the caller's goroutine, and the background
// only settles it, through the Payer's Settler and Asset, or calls Fund.
// Those, and the Settler's own Note, must tolerate being used from that
// goroutine while the application uses them from its own; the ones in
// publish and nodeapi do. The background's notes are held and reported
// through the Payer's Note by the Spend or Wait that collects its result.
//
// One run owns every Payer and every Trees over one pool, not only the
// Payer a Trees was given. A take the pool cannot cover while a tree minted
// ahead holds one of its coins waits for that mint and collects it (see
// Payer.Take), on the goroutine that called Take, whichever Payer over that
// pool it was called on. Collecting calls the Note of the Trees' Payer and
// saves the pool, and calls nothing else of the application's: not
// TreeState, not Prepare, not a leg.
package producer

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/publish"
)

// ErrRefused is a published transaction the network will not mine. It is
// not an ordinary "not yet": hosts hold a state built on it that will never
// be real, and the operator has to know. A refusal found in the node's view
// of the transaction's inputs, whatever arcade said, also wraps a
// *nodeapi.SpentError, so errors.Is finds nodeapi.ErrDoubleSpent too.
var ErrRefused = errors.New("refused by the network")

// Proofs asks whoever can answer whether a transaction has mined.
type Proofs struct {
	// Arcade, when set, is asked first: an arcade installation tracks what
	// it broadcast and reports a refusal, which a node cannot. It does not
	// know a transaction that reached the network some other way, and then
	// Asset answers.
	Arcade *publish.Arcade
	// Asset is the node's asset API. With neither set, nothing has mined.
	Asset *nodeapi.Asset
	// Source and Spends, when set, are asked in Asset's place: Source for
	// a proof arcade cannot give (a transaction it was not sent), Spends
	// for the inputs of one that has not mined. A chain view that needs no
	// node (nodeapi.ParseChain over WhatsOnChain) is both; wrap a third
	// party's proofs in nodeapi.Checked.
	Source nodeapi.ProofSource
	Spends nodeapi.SpendSource
	// Tx, when set, returns the transaction Of is asked about (Kept.Tx is
	// one), so that Of can hold a transaction that has not mined to the
	// node's view of its inputs, as OfTx does. An error from it only skips
	// that check.
	Tx func(txid string) (*transaction.Transaction, error)
}

// OfTx is Of for a transaction the caller holds. While tx has not mined, and
// with Asset set, an input the node shows spent by another transaction is a
// refusal: arcade has answered ACCEPTED_BY_NETWORK for a transaction whose
// input was already spent and mined, which never mines. The error then wraps
// ErrRefused and a *nodeapi.SpentError.
func (p Proofs) OfTx(ctx context.Context, tx *transaction.Transaction) (*transaction.MerklePath, uint32, error) {
	mp, height, err := p.of(ctx, tx.TxID().String())
	if s := p.spends(); errors.Is(err, nodeapi.ErrNotMined) && s != nil {
		if serr := nodeapi.SpentElsewhereIn(ctx, s, tx); serr != nil {
			return nil, 0, fmt.Errorf("%w: %w", ErrRefused, serr)
		}
	}
	return mp, height, err
}

// Of returns txid's proof and block height if it has mined. It returns
// nodeapi.ErrNotMined when it has not yet, and an error wrapping ErrRefused
// when arcade reports that the network refused it, or, with Tx and Asset set,
// when the node shows one of its inputs spent by another transaction (see
// OfTx).
//
// Arcade's proof is held to the checks a node's is: it must parse through
// the BUMP guard, name the transaction asked about, and agree with the block
// height arcade reported. A proof of some other transaction verifies
// perfectly and proves nothing.
func (p Proofs) Of(ctx context.Context, txid string) (*transaction.MerklePath, uint32, error) {
	if p.Tx != nil && p.spends() != nil {
		if tx, err := p.Tx(txid); err == nil && tx != nil && tx.TxID().String() == txid {
			return p.OfTx(ctx, tx)
		}
	}
	return p.of(ctx, txid)
}

func (p Proofs) of(ctx context.Context, txid string) (*transaction.MerklePath, uint32, error) {
	if p.Arcade != nil {
		st, err := p.Arcade.Status(ctx, txid)
		switch {
		case err == nil && st.Refused():
			return nil, 0, fmt.Errorf("%w: %s", ErrRefused, st.Why())
		case err == nil && st.Mined():
			raw, herr := hex.DecodeString(st.MerklePath)
			if herr != nil {
				return nil, 0, fmt.Errorf("arcade's proof for %s is not hex: %w", txid, herr)
			}
			mp, perr := nodeapi.ProofFor(raw, txid)
			if perr != nil {
				return nil, 0, fmt.Errorf("arcade's proof for %s: %w", txid, perr)
			}
			if st.BlockHeight != 0 && st.BlockHeight != mp.BlockHeight {
				// The same disagreement a node is refused for.
				return nil, 0, fmt.Errorf("arcade's proof for %s: proof height %d, reported height %d", txid, mp.BlockHeight, st.BlockHeight)
			}
			return mp, mp.BlockHeight, nil
		case err == nil:
			return nil, 0, nodeapi.ErrNotMined
		case !errors.Is(err, publish.ErrArcadeUnknown):
			return nil, 0, err
		}
	}
	src := p.Source
	if src == nil && p.Asset != nil {
		src = p.Asset
	}
	if src == nil {
		return nil, 0, nodeapi.ErrNotMined
	}
	return src.Proof(ctx, txid)
}

// spends is Spends, else Asset, else nil.
func (p Proofs) spends() nodeapi.SpendSource {
	if p.Spends != nil {
		return p.Spends
	}
	if p.Asset != nil {
		return p.Asset
	}
	return nil
}

// Kept is the one in-memory copy of each transaction a producer published
// and still keeps, by txid.
//
// A transaction the producer spends before it mines (a state token that is
// the next transition's previous input, a funding tree whose change pays the
// next fee) can be needed in more than one place in one run. Two copies of
// it, one that carries its ancestry and one that does not, would leave a
// BEEF built from both depending on which copy it merged first. Every place
// asks Kept, so every place gets the same object. A proof collected during
// the run is carried by the copy every later call gets.
//
// A copy handed out is never written again: a caller may be reading it (a
// BEEF being built under the caller's own lock) while another proves it,
// so Prove swaps in a shallow copy carrying the proof. A transaction built
// from the copy handed out before the proof carries the ancestry instead,
// which is valid and larger.
//
// The zero value is usable once Load is set. It is safe for concurrent
// use: an application spends trees of several kinds at once (each under a
// lock of its own) and every spend asks the one Kept.
type Kept struct {
	// Load rebuilds a transaction the application keeps from its own state,
	// usually with funding.Rebuild. Its error is returned as it is, so it is
	// also how the application words "not one of mine". It is called
	// without Kept's lock held, and may be called for one txid by two
	// callers at once: the first copy stored is the one both get.
	Load func(txid string) (*transaction.Transaction, error)

	mu  sync.Mutex
	txs map[string]*transaction.Transaction
}

// Tx returns the kept transaction txid: the copy already handed out, or one
// Load rebuilds, which is then the copy every later call gets. A failed Load
// is not remembered.
func (k *Kept) Tx(txid string) (*transaction.Transaction, error) {
	if k == nil {
		return nil, fmt.Errorf("producer: no kept transactions, so none is %s", txid)
	}
	k.mu.Lock()
	tx, ok := k.txs[txid]
	k.mu.Unlock()
	if ok {
		return tx, nil
	}
	if k.Load == nil {
		return nil, fmt.Errorf("producer: no loader for kept transaction %s", txid)
	}
	tx, err := k.Load(txid)
	if err != nil {
		return nil, err
	}
	if tx == nil {
		return nil, fmt.Errorf("producer: the loader returned no transaction for %s", txid)
	}
	// A loader may serve a record made from a node's proof, which can flag
	// a sibling leaf as a transaction id too: the copy handed out carries
	// the minimal path, as the hosts take it.
	tx.MerklePath = minimalProof(tx.MerklePath, tx)
	k.mu.Lock()
	defer k.mu.Unlock()
	if had, ok := k.txs[txid]; ok {
		// Another caller loaded it meanwhile: its copy is the one.
		return had, nil
	}
	if k.txs == nil {
		k.txs = map[string]*transaction.Transaction{}
	}
	k.txs[txid] = tx
	return tx, nil
}

// Prove gives txid, if a copy of it was handed out, its proof: every later
// Tx gets a shallow copy that carries it, so a transaction built from then
// on stops its BEEF at the proof rather than carrying the ancestry. The
// copy already handed out is left as it is (see Kept). A nil Kept holds
// nothing.
func (k *Kept) Prove(txid string, mp *transaction.MerklePath) {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if tx, ok := k.txs[txid]; ok {
		proven := *tx
		proven.MerklePath = minimalProof(mp, &proven)
		k.txs[txid] = &proven
	}
}
