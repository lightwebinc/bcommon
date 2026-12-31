package postage

import (
	"bytes"
	"context"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/spv"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/verify"
)

// Claim is what CheckClaim proved of a carrier whose sheet is not at hand.
// Minter holds the keys and signed this carrier over a stamp of this value
// and lock at Outpoint. That the sheet exists, was mined, and has that
// stamp there is not proven.
type Claim struct {
	// Minter is the identity that signed the record and the input.
	Minter [33]byte
	// Outpoint is the stamp the carrier spends: the sheet's txid and the
	// output.
	Outpoint transaction.Outpoint
	// Value and Lock are the stamp the input's signature is over. A sheet
	// whose output there differs is not the one the minter signed for
	// (Sheet.Output).
	Value uint64
	Lock  []byte
	// Payload is what the carrier says.
	Payload []byte
	// Carrier is the carrier's txid.
	Carrier chainhash.Hash
}

func refuseClaim(c verify.Code, format string, args ...any) (*Claim, verify.Code, string) {
	return nil, c, fmt.Sprintf(format, args...)
}

// CheckClaim proves who made a raw carrier without its sheet, so a door
// keeps nothing for an identity a forger only named. It proves what Check
// proves short of the sheet itself: the carrier's shape, steps 2 to 6, and
// the carrier's input at step 8.
//
// The input can be checked because the stamp can be rebuilt. A carrier pays
// no fee, so its one output holds the stamp's value; and an open stamp's
// lock is the profile's tag under the key the named identity derives. The
// signature covers the outpoint, the value and the lock, so a carrier moved
// to another sheet, or signed by any other key, is refused. The carrier's
// script is run by the same script engine Check runs it with.
//
// Verified is no stamp: the sheet's existence, its Merkle path, the door's
// floor, age, spends and record of stamps used are all left for CheckOn.
// Nothing is asked of the header source and nothing is recorded.
//
// A stamp whose key cannot be derived from the payload alone cannot be
// rebuilt. A Verifier whose Policy.To is set gets verify.Error. Under a
// profile whose stamps are made out to a door, or whose payload names an
// owner and not the minter (OwnerProfile), the rebuilt stamp is not the one
// signed for, and the carrier is REFUSED-SIG.
func (v *Verifier) CheckClaim(ctx context.Context, carrierTx []byte, p Profile) (*Claim, verify.Code, string) {
	if bound := v.bound(); len(carrierTx) > bound {
		return refuseClaim(verify.RefusedDecode, "the carrier is %d bytes, over %d", len(carrierTx), bound)
	}
	tx, err := guard.ParseTransactionWithin(carrierTx, v.bound(), proofLimits)
	if err != nil {
		return refuseClaim(verify.RefusedDecode, "the carrier does not parse: %v", err)
	}
	return v.claim(ctx, tx, *tx.TxID(), p)
}

// claim is CheckClaim on a carrier this package parsed, which it does not
// change.
func (v *Verifier) claim(ctx context.Context, tx *transaction.Transaction, txid chainhash.Hash, p Profile) (*Claim, verify.Code, string) {
	if !p.complete() {
		return refuseClaim(verify.Error, "%v", errIncomplete)
	}
	if v.Policy.To != nil {
		return refuseClaim(verify.Error, "a stamp made out to a door cannot be rebuilt from its carrier")
	}
	if len(tx.Inputs) != 1 || tx.Inputs[0] == nil || tx.Inputs[0].SourceTXID == nil {
		return refuseClaim(verify.RefusedDecode, "the carrier has %d inputs, not one", len(tx.Inputs))
	}
	if len(tx.Outputs) != 1 || tx.Outputs[0] == nil {
		return refuseClaim(verify.RefusedDecode, "the carrier has %d outputs, not one", len(tx.Outputs))
	}
	j, code, why := p.judge(tx, nil)
	if code != "" {
		return refuseClaim(code, "%s", why)
	}
	fd, code, why := p.stampDerivation(j.car.Payload)
	if code != "" {
		return refuseClaim(code, "%s", why)
	}
	key, err := fd.ExpectedLockingKey(j.identity)
	if err != nil {
		return refuseClaim(verify.Error, "the profile's stamp derivation: %v", err)
	}
	lock := script.Script(pushdrop.Script(key, [][]byte{p.Carrier.FundingTag}, nil))
	value := tx.Outputs[0].Satoshis
	t := alone(tx)
	t.Inputs[0].SetSourceTxOutput(&transaction.TransactionOutput{Satoshis: value, LockingScript: &lock})
	if ok, err := spv.VerifyScripts(ctx, t); err != nil || !ok {
		if ctx.Err() != nil {
			return refuseClaim(verify.Error, "the carrier's script was not run to its end: %v", ctx.Err())
		}
		return refuseClaim(verify.RefusedSig, "the carrier's input does not satisfy the stamp the named identity derives: %v", err)
	}
	c := &Claim{
		Outpoint: transaction.Outpoint{Txid: *tx.Inputs[0].SourceTXID, Index: tx.Inputs[0].SourceTxOutIndex},
		Value:    value,
		Lock:     lock,
		Payload:  bytes.Clone(j.car.Payload),
		Carrier:  txid,
	}
	copy(c.Minter[:], j.identity.Compressed())
	return c, verify.Verified, ""
}

// alone is a carrier's transaction with an input of its own and no source,
// so a check may attach one and leave tx as it was parsed.
func alone(tx *transaction.Transaction) *transaction.Transaction {
	in := tx.Inputs[0]
	return &transaction.Transaction{Version: tx.Version, LockTime: tx.LockTime, Outputs: tx.Outputs,
		Inputs: []*transaction.TransactionInput{{SourceTXID: in.SourceTXID, SourceTxOutIndex: in.SourceTxOutIndex,
			UnlockingScript: in.UnlockingScript, SequenceNumber: in.SequenceNumber}}}
}
