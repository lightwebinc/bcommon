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

// ErrObject is bytes that are not a carrier as a topic delivers one.
var ErrObject = errors.New("postage: not a carrier object")

// objectLimits hold an object to what it needs: a carrier, at most its
// sheet, and at most the sheet's Merkle path. A path of 64 levels is under
// 6 KiB, which leaves room for one that proves other transactions of the
// block as well.
var objectLimits = func() guard.Limits {
	l := guard.DefaultLimits()
	l.Transactions, l.BUMPs, l.BUMPBytes = 2, 1, 64<<10
	return l
}()

// Object is a carrier as a topic delivers it: BEEF whose subject is the
// carrier, with its sheet and the sheet's Merkle path beside it, or with
// the sheet named by txid only. It is parsed once: what a door reads in it
// (Peek) is what CheckObjectClaim and CheckObjectOn then judge. It is safe
// for concurrent use, and nothing in it is proven until one of them passes.
type Object struct {
	Peek
	// Carrier is the carrier's txid.
	Carrier chainhash.Hash

	tx    *transaction.Transaction
	sheet *transaction.Transaction
}

// ParseObject reads an object of profile p without judging it: BEEF V2, or
// Atomic BEEF, of at most bound bytes, holding the carrier and at most the
// sheet it spends. It returns ErrObject for bytes that are no such BEEF and
// ErrNotCarrier for a subject that is not a carrier of the profile. The
// bound holds here alone: a Verifier's MaxBytes is not asked again of a
// parsed object, so pass the same one.
func ParseObject(obj []byte, bound int, p Profile) (*Object, error) {
	if bound <= 0 {
		bound = DefaultMaxBytes
	}
	if len(obj) < 4 {
		return nil, fmt.Errorf("%w: %d bytes", ErrObject, len(obj))
	}
	if v := binary.LittleEndian.Uint32(obj); v != atomicVersion && v != transaction.BEEF_V2 {
		return nil, fmt.Errorf("%w: neither Atomic BEEF nor BEEF V2", ErrObject)
	}
	beef, tx, txid, err := guard.ParseBEEFWithin(obj, bound, objectLimits)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrObject, err)
	}
	if tx == nil || txid == nil {
		return nil, fmt.Errorf("%w: no subject transaction", ErrObject)
	}
	// go-sdk keys every transaction it holds in full by the id it computed
	// of it, so the subject under its id is the subject's own.
	if e := beef.Transactions[*txid]; e == nil || e.Transaction != tx {
		return nil, fmt.Errorf("%w: the subject is not the transaction under its txid", ErrObject)
	}
	if tx.MerklePath != nil {
		return nil, fmt.Errorf("%w: it comes with a Merkle path of its own", ErrNotCarrier)
	}
	if len(tx.Inputs) != 1 || tx.Inputs[0] == nil || tx.Inputs[0].SourceTXID == nil {
		return nil, ErrNotCarrier
	}
	in := tx.Inputs[0]
	o := &Object{Carrier: *txid, tx: alone(tx)}
	for id, e := range beef.Transactions {
		switch {
		case id == *txid:
		case id != *in.SourceTXID:
			return nil, fmt.Errorf("%w: it holds %s, which is neither the carrier nor its sheet", ErrObject, id)
		case e != nil:
			o.sheet = e.Transaction
		}
	}
	if len(beef.BUMPs) != 0 && (o.sheet == nil || o.sheet.MerklePath == nil) {
		return nil, fmt.Errorf("%w: it holds a Merkle path of no transaction in it", ErrObject)
	}
	car, err := carrier.Decode(tx, p.Classify)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotCarrier, err)
	}
	o.Peek = Peek{Sheet: *in.SourceTXID, Vout: in.SourceTxOutIndex, Payload: bytes.Clone(car.Payload)}
	return o, nil
}

// HasSheet reports whether the object brought its sheet, not only the
// sheet's txid.
func (o *Object) HasSheet() bool { return o.sheet != nil }

// SheetProof is the sheet that came with the object, as AddSheet takes it.
// The object must have one, with its Merkle path.
func (o *Object) SheetProof() ([]byte, error) {
	switch {
	case o.sheet == nil:
		return nil, errors.New("postage: the object did not bring its sheet")
	case o.sheet.MerklePath == nil:
		return nil, errors.New("postage: the sheet came with no Merkle path")
	}
	return o.sheet.AtomicBEEF(false)
}

// CheckObjectClaim is CheckClaim of the carrier of a parsed object.
func (v *Verifier) CheckObjectClaim(ctx context.Context, o *Object, p Profile) (*Claim, verify.Code, string) {
	if o == nil || o.tx == nil {
		return refuseClaim(verify.Error, "no object")
	}
	return v.claim(ctx, o.tx, o.Carrier, p)
}

// CheckObjectOn is CheckOn of the carrier of a parsed object. The sheet is
// the one the door holds, never the one the object brought.
func (v *Verifier) CheckObjectOn(ctx context.Context, s *Sheet, o *Object, p Profile) (*Stamp, verify.Code, string) {
	switch {
	case !p.complete():
		return refuse(verify.Error, "%v", errIncomplete)
	case v.Headers == nil:
		return refuse(verify.Error, "no header source")
	case s == nil || s.tx == nil:
		return refuse(verify.Error, "no sheet")
	case o == nil || o.tx == nil:
		return refuse(verify.Error, "no object")
	}
	return v.onSheet(ctx, s, alone(o.tx), o.Carrier, p)
}
