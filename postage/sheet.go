package postage

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/verify"
)

// Sheet is a sheet a door checked once and holds, so a carrier on one of
// its stamps is checked with no question to the header source (CheckOn).
// It is safe for concurrent use.
//
// A held sheet is not proven again on each carrier: a door that must follow
// a reorg asks Verifier.OnChain of its Root when its header source reports
// one, and drops the sheets a reorg took.
// Each CheckOn still hashes the sheet to run the carrier's script, so its
// cost grows with the sheet; Verifier.MaxBytes bounds both.
//
// A sheet remembers the keys a carrier that passed on it derived from its
// identity (the record key and the stamp key), so the next carrier of that
// identity under the same derivation does not derive them again. A few
// identities and derivations are remembered per sheet, and only from
// carriers that passed. The key of a stamp made out to a door is derived
// each time.
type Sheet struct {
	tx     *transaction.Transaction
	id     chainhash.Hash
	height uint32
	root   chainhash.Hash
	stamps []uint32
	memo   memo
}

// ID is the sheet's txid.
func (s *Sheet) ID() chainhash.Hash { return s.id }

// Root is the Merkle root the sheet was proven under: a door that follows
// reorgs asks Verifier.OnChain of it.
func (s *Sheet) Root() chainhash.Hash { return s.root }

// Height is the block the sheet was proven in.
func (s *Sheet) Height() uint32 { return s.height }

// Stamps are the sheet's outputs that are stamps of the profile at or
// above the door's floor, in output order. Whose they are is known only
// when a carrier names its minter.
func (s *Sheet) Stamps() []uint32 { return append([]uint32(nil), s.stamps...) }

// Output is the sheet's output vout, its value and a copy of its locking
// script, so a door that keeps what a claim said of the stamp (Claim) can
// hold the sheet to it.
func (s *Sheet) Output(vout uint32) (satoshis uint64, lock []byte, ok bool) {
	if uint64(vout) >= uint64(len(s.tx.Outputs)) || s.tx.Outputs[vout] == nil || s.tx.Outputs[vout].LockingScript == nil {
		return 0, nil, false
	}
	o := s.tx.Outputs[vout]
	return o.Satoshis, bytes.Clone(*o.LockingScript), true
}

// Proof is the sheet as AddSheet takes it: Atomic BEEF with its Merkle
// path. A door that keeps its sheets across a restart writes it, and hands
// it to AddSheet again, which checks everything afresh.
func (s *Sheet) Proof() ([]byte, error) { return s.tx.AtomicBEEF(false) }

func refuseSheet(c verify.Code, format string, args ...any) (*Sheet, verify.Code, string) {
	return nil, c, fmt.Sprintf(format, args...)
}

func (v *Verifier) bound() int {
	if v.MaxBytes > 0 {
		return v.MaxBytes
	}
	return DefaultMaxBytes
}

func (p Profile) complete() bool {
	return p.Classify != nil && p.IdentityOf != nil && p.Carrier.ValidatePayload != nil && len(p.Carrier.FundingTag) != 0
}

// AddSheet checks a sheet once, handed over as Atomic BEEF holding the
// sheet alone with its own Merkle path: steps 1, 7 (the record's floor), 8
// and 9 of the order, for the sheet. It holds at least one stamp of the
// profile at or above the door's floor. The Sheet it returns is what
// CheckOn checks a carrier against.
func (v *Verifier) AddSheet(ctx context.Context, proof []byte, p Profile) (*Sheet, verify.Code, string) {
	if !p.complete() {
		return refuseSheet(verify.Error, "%v", errIncomplete)
	}
	if v.Headers == nil {
		return refuseSheet(verify.Error, "no header source")
	}
	bound := v.bound()
	if len(proof) > bound {
		return refuseSheet(verify.RefusedDecode, "the sheet's proof is %d bytes, over %d", len(proof), bound)
	}
	if len(proof) < 4 || binary.LittleEndian.Uint32(proof) != atomicVersion {
		return refuseSheet(verify.RefusedDecode, "the sheet's proof is not Atomic BEEF")
	}
	beef, tx, txid, err := guard.ParseBEEFWithin(proof, bound, proofLimits)
	if err != nil || tx == nil || txid == nil {
		return refuseSheet(verify.RefusedDecode, "the sheet's proof does not parse: %v", err)
	}
	if tx.MerklePath == nil {
		return refuseSheet(verify.RefusedBump, "the sheet %s carries no Merkle path of its own: it was never mined, or its proof was left out", txid)
	}
	if n, b := len(beef.Transactions), len(beef.BUMPs); n != 1 || b != 1 {
		return refuseSheet(verify.RefusedDecode, "the sheet's proof holds %d transactions and %d Merkle paths, not one and one", n, b)
	}
	var stamps []uint32
	var under bool
	for i, out := range tx.Outputs {
		if out == nil {
			continue
		}
		if _, ok := carrier.DecodeFunding(out.LockingScript, p.Carrier.FundingTag); !ok {
			continue
		}
		if out.Satoshis < v.Policy.MinValue {
			under = true
			continue
		}
		stamps = append(stamps, uint32(i)) //nolint:gosec // bounded by the output count
	}
	switch {
	case len(stamps) == 0 && under:
		return refuseSheet(verify.RefusedValue, "every stamp on the sheet is worth less than this door's floor of %d sat", v.Policy.MinValue)
	case len(stamps) == 0:
		return refuseSheet(verify.RefusedDecode, "the sheet holds no stamp of this profile")
	}
	height := tx.MerklePath.BlockHeight
	if seen := v.Policy.Seen; seen != nil {
		if floor := seen.Floor(); height < floor {
			return refuseSheet(verify.RefusedStale, "the sheet was mined at height %d, below %d, from which this door's record of stamps used was cleared", height, floor)
		}
	}
	if code, why := v.prove(ctx, tx, tx, height); code != "" {
		return refuseSheet(code, "%s", why)
	}
	if code, why := v.age(ctx, height); code != "" {
		return refuseSheet(code, "%s", why)
	}
	root, err := tx.MerklePath.ComputeRoot(txid)
	if err != nil {
		return refuseSheet(verify.RefusedBump, "the Merkle path does not lead from the sheet %s: %v", txid, err)
	}
	return &Sheet{tx: tx, id: *txid, height: height, root: *root, stamps: stamps}, verify.Verified, ""
}

// ErrNotCarrier is SheetOf handed bytes that are not one transaction of one
// input.
var ErrNotCarrier = errors.New("postage: not a carrier of one input")

// SheetOf names the sheet and the output a raw carrier spends, so a door
// finds the sheet it holds before it calls CheckOn. It judges nothing else.
func SheetOf(carrierTx []byte, bound int) (chainhash.Hash, uint32, error) {
	if bound <= 0 {
		bound = DefaultMaxBytes
	}
	tx, err := guard.ParseTransactionWithin(carrierTx, bound, proofLimits)
	if err != nil {
		return chainhash.Hash{}, 0, fmt.Errorf("%w: %v", ErrNotCarrier, err)
	}
	if len(tx.Inputs) != 1 || tx.Inputs[0] == nil || tx.Inputs[0].SourceTXID == nil {
		return chainhash.Hash{}, 0, ErrNotCarrier
	}
	return *tx.Inputs[0].SourceTXID, tx.Inputs[0].SourceTxOutIndex, nil
}

// Peek is what a raw carrier claims before anything is checked: the sheet
// and the output it spends, and its record's payload. A door reads it to
// refuse a carrier that names something else before CheckOn spends the
// stamp; nothing in it is proven until CheckOn passes.
type Peek struct {
	Sheet   chainhash.Hash
	Vout    uint32
	Payload []byte
}

// PeekCarrier reads a raw carrier of profile p without judging it.
func PeekCarrier(carrierTx []byte, bound int, p Profile) (Peek, error) {
	if bound <= 0 {
		bound = DefaultMaxBytes
	}
	tx, err := guard.ParseTransactionWithin(carrierTx, bound, proofLimits)
	if err != nil {
		return Peek{}, fmt.Errorf("%w: %v", ErrNotCarrier, err)
	}
	if len(tx.Inputs) != 1 || tx.Inputs[0] == nil || tx.Inputs[0].SourceTXID == nil {
		return Peek{}, ErrNotCarrier
	}
	car, err := carrier.Decode(tx, p.Classify)
	if err != nil {
		return Peek{}, fmt.Errorf("%w: %v", ErrNotCarrier, err)
	}
	return Peek{Sheet: *tx.Inputs[0].SourceTXID, Vout: tx.Inputs[0].SourceTxOutIndex, Payload: car.Payload}, nil
}

// CheckOn verifies a raw carrier on a stamp of a sheet AddSheet checked:
// the order of Check, with step 8 the carrier's script alone. The header
// source is asked only for its tip, and only when the policy limits age.
func (v *Verifier) CheckOn(ctx context.Context, s *Sheet, carrierTx []byte, p Profile) (*Stamp, verify.Code, string) {
	if !p.complete() {
		return refuse(verify.Error, "%v", errIncomplete)
	}
	if v.Headers == nil {
		return refuse(verify.Error, "no header source")
	}
	if s == nil || s.tx == nil {
		return refuse(verify.Error, "no sheet")
	}
	bound := v.bound()
	if len(carrierTx) > bound {
		return refuse(verify.RefusedDecode, "the carrier is %d bytes, over %d", len(carrierTx), bound)
	}
	tx, err := guard.ParseTransactionWithin(carrierTx, bound, proofLimits)
	if err != nil {
		return refuse(verify.RefusedDecode, "the carrier does not parse: %v", err)
	}
	return v.onSheet(ctx, s, tx, *tx.TxID(), p)
}

// onSheet checks a carrier this package parsed, and may change, on a held
// sheet.
func (v *Verifier) onSheet(ctx context.Context, s *Sheet, tx *transaction.Transaction, txid chainhash.Hash, p Profile) (*Stamp, verify.Code, string) {
	if len(tx.Inputs) != 1 || tx.Inputs[0] == nil {
		return refuse(verify.RefusedDecode, "the carrier has %d inputs, not one", len(tx.Inputs))
	}
	if len(tx.Outputs) != 1 {
		return refuse(verify.RefusedDecode, "the carrier has %d outputs, not one", len(tx.Outputs))
	}
	in := tx.Inputs[0]
	if in.SourceTXID == nil || *in.SourceTXID != s.id {
		return refuse(verify.RefusedDecode, "the carrier does not spend sheet %s", s.id)
	}
	in.SourceTransaction = s.tx
	return v.check(ctx, tx, txid, s.tx, p, false, nil, &s.memo)
}
