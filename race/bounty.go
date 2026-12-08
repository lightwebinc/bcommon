package race

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/bwallet"
)

// MaxK is the most ranks a race can pay: the rank is two bytes in the
// derivation suffix.
const MaxK = 1<<16 - 1

// Bounty is the output a race pays from and what binds its payouts.
type Bounty struct {
	Txid  string   // the transaction that holds it, display order
	Vout  uint32   // its output
	C     [32]byte // the race's commitment, hash byte order
	K     int      // the most ranks paid
	Payer string   // the payer's identity key, 66 hex: the BRC-29 sender
}

// Deriver is the payee's wallet as the checks use it. *bwallet.Signer is one.
type Deriver interface {
	IdentityHex() string
	DerivedScript(ctx context.Context, d *bwallet.Derivation) (*script.Script, error)
}

// Paid is an output of a spend of the bounty found paying one payee.
type Paid struct {
	Rank           int
	Vout           uint32
	Satoshis       uint64
	Prefix, Suffix string
	Derivation     *bwallet.Derivation
}

// Final refusals. Any other error is the wallet's, and is not a refusal.
// ErrRank, ErrPrefix, ErrSuffix and ErrSender each wrap ErrFields, so a
// caller can answer the one field or the class.
var (
	ErrFields   = errors.New("race: the remittance does not follow from the race")
	ErrRank     = fmt.Errorf("%w: the rank is not 1 to K", ErrFields)
	ErrPrefix   = fmt.Errorf("%w: the derivation prefix is not base64 of the commitment", ErrFields)
	ErrSuffix   = fmt.Errorf("%w: the derivation suffix is not base64 of the rank", ErrFields)
	ErrSender   = fmt.Errorf("%w: the sender is not the payer", ErrFields)
	ErrNotSpend = errors.New("race: the transaction does not spend the bounty output")
	ErrNotPaid  = errors.New("race: the output does not pay the key derived for this payee")
)

// ranks is K held to what a suffix can say.
func (b Bounty) ranks() int { return min(b.K, MaxK) }

// Derivation is the BRC-29 derivation of rank's output for payee (an
// identity key, 66 hex): the payment protocol, the key id from the prefix
// and the suffix, the payer as counterparty.
func (b Bounty) Derivation(rank int, payee string) *bwallet.Derivation {
	return &bwallet.Derivation{SecurityLevel: int(bwallet.PaymentProtocol.SecurityLevel),
		Protocol: bwallet.PaymentProtocol.Protocol, KeyID: bwallet.PaymentKeyID(DerivationPrefix(b.C), DerivationSuffix(rank)),
		CounterpartyHex: b.Payer, OwnerHex: payee}
}

// CheckFields holds a remittance's fields to the bounty: rank 1 to K,
// prefix base64(C), suffix base64(uint16be(rank)), sender the payer (hex in
// either case). Parsing alone: it reads no transaction.
func (b Bounty) CheckFields(rank int, prefix, suffix, sender string) error {
	switch {
	case rank < 1 || rank > b.ranks():
		return ErrRank
	case prefix != DerivationPrefix(b.C):
		return ErrPrefix
	case suffix != DerivationSuffix(rank):
		return ErrSuffix
	case !strings.EqualFold(sender, b.Payer):
		return ErrSender
	}
	return nil
}

// Spends reports whether tx spends the bounty output.
func (b Bounty) Spends(tx *transaction.Transaction) bool {
	if tx == nil {
		return false
	}
	for _, in := range tx.Inputs {
		if in != nil && in.SourceTXID != nil && in.SourceTxOutIndex == b.Vout && strings.EqualFold(in.SourceTXID.String(), b.Txid) {
			return true
		}
	}
	return false
}

// At checks that tx spends the bounty and that its output vout pays the key
// derived for w at rank. It verifies no proof: whether tx is mined, or
// accepted, is the caller's own rule.
//
// Each output is checked alone: a spend that pays one rank's key at two
// outputs passes at both, so a caller that credits by output keeps the
// outputs it has credited. Only the payer can sign a spend of the bounty,
// so nothing here asks whose the other inputs are or what the outputs sum
// to.
func (b Bounty) At(ctx context.Context, w Deriver, tx *transaction.Transaction, rank int, vout uint32) (*Paid, error) {
	if rank < 1 || rank > b.ranks() {
		return nil, ErrRank
	}
	if !b.Spends(tx) {
		return nil, ErrNotSpend
	}
	if uint64(vout) >= uint64(len(tx.Outputs)) {
		return nil, fmt.Errorf("%w: output %d of %d", ErrNotPaid, vout, len(tx.Outputs))
	}
	d := b.Derivation(rank, w.IdentityHex())
	want, err := w.DerivedScript(ctx, d)
	if err != nil {
		return nil, err
	}
	o := tx.Outputs[vout]
	if o == nil || o.LockingScript == nil || !bytes.Equal(*o.LockingScript, *want) {
		return nil, ErrNotPaid
	}
	return &Paid{Rank: rank, Vout: vout, Satoshis: o.Satoshis, Prefix: DerivationPrefix(b.C), Suffix: DerivationSuffix(rank), Derivation: d}, nil
}

// Find looks in a spend of the bounty for w's output at any rank 1 to K,
// lowest rank first and, within a rank, lowest output first: nil and no
// error when the spend pays w nothing. A transaction that does not spend
// the bounty is ErrNotSpend.
func (b Bounty) Find(ctx context.Context, w Deriver, tx *transaction.Transaction) (*Paid, error) {
	if !b.Spends(tx) {
		return nil, ErrNotSpend
	}
	me := w.IdentityHex()
	for rank := 1; rank <= b.ranks(); rank++ {
		d := b.Derivation(rank, me)
		want, err := w.DerivedScript(ctx, d)
		if err != nil {
			return nil, err
		}
		for i, o := range tx.Outputs {
			if o == nil || o.LockingScript == nil || !bytes.Equal(*o.LockingScript, *want) {
				continue
			}
			return &Paid{Rank: rank, Vout: uint32(i), Satoshis: o.Satoshis, //nolint:gosec // an output index
				Prefix: DerivationPrefix(b.C), Suffix: DerivationSuffix(rank), Derivation: d}, nil
		}
	}
	return nil, nil
}
