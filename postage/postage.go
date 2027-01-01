package postage

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkhash "github.com/bsv-blockchain/go-sdk/primitives/hash"
	"github.com/bsv-blockchain/go-sdk/spv"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/verify"
)

// DefaultMaxBytes bounds a stamp proof when Verifier.MaxBytes is zero. A
// carrier is about 300 bytes, a sheet about 160 bytes plus 60 a stamp, and
// a Merkle path about 33 bytes a level: room for a sheet of several
// thousand stamps.
const DefaultMaxBytes = 1 << 20

// Profile is what makes a stamp an application's: the derivation of the
// record and the stamp, the stamp's tag, and the payload's rules. It is
// frozen at the first mint.
type Profile struct {
	// Carrier holds the derivations (Funding is the stamp's, Derivation
	// the record's), the stamp's tag (FundingTag) and the payload's rules
	// (ValidatePayload).
	Carrier carrier.Params
	// Classify tells the profile's record output from any other.
	Classify carrier.Classify
	// IdentityOf returns the identity key bytes the payload names. It only
	// reads them; step 5 judges them.
	IdentityOf func(payload []byte) ([]byte, error)
	// StampKeyID, when set, is the stamp's key id the payload names, in
	// place of the stamp derivation's own: for a profile whose minter draws
	// a fresh key for each sheet. It runs after the payload's rules passed.
	StampKeyID func(payload []byte) (string, error)
	// AtLeast is true only for a profile frozen with the older rule for
	// "cannot be mined": lock time at least 4102444800 and an input that is
	// not final. Every other profile requires exactly that lock time and
	// sequence 0. A Verifier goes by it alone; Carrier.Exact is the same
	// rule for a caller of carrier.Validate.
	AtLeast bool
}

// Outpoint names a stamp as a door's record of stamps used keeps it: the
// sheet's id as the chain hashes it, then the output index, big-endian.
type Outpoint = [36]byte

// Seen is a door's record of the stamps it accepted. A Verifier calls it
// under its own lock, so one Seen belongs to one Verifier; a Seen shared by
// several must exclude them itself.
type Seen interface {
	// Lookup reports the carrier recorded on a stamp, if any.
	Lookup(o Outpoint) (carrier [32]byte, ok bool)
	// Add records a carrier accepted on a stamp whose sheet was mined at
	// height. It refuses, with ErrBelowFloor, a height below the floor at
	// the moment of the record, so a prune between the Verifier's floor
	// check and its record cannot admit a stamp it has forgotten.
	Add(o Outpoint, carrier [32]byte, height uint32) error
	// Sync makes every record added so far durable.
	Sync() error
	// Floor is the height below which the record no longer holds stamps:
	// one on a sheet mined below it may have been used and forgotten.
	Floor() uint32
}

// SpendView is a view of spends (*nodeapi.Asset): the txid that spent an
// output, "" with a nil error only when it is unspent, and an error for any
// other answer.
type SpendView interface {
	Spender(ctx context.Context, txid string, vout uint32) (string, error)
}

// TipRange is a header source that reports more than one tip. Age is
// measured from the highest and confirmations from the lowest, so a source
// that misreports its tip can make a door refuse postage, never admit it.
type TipRange interface {
	TipRange(ctx context.Context) (lo, hi uint32, err error)
}

// Binder recomputes, with the door's own wallet, the key the minter's
// identity derives under d with the door as counterparty: the key of a
// stamp made out to this door. It only reads minter, which other checks
// may share.
type Binder func(ctx context.Context, d pushdrop.Derivation, minter *ec.PublicKey) (*ec.PublicKey, error)

// WalletBinder is the Binder of the door whose wallet is w.
func WalletBinder(w wallet.Interface, originator string) Binder {
	var (
		once sync.Once
		door *ec.PublicKey
		err  error
	)
	return func(ctx context.Context, d pushdrop.Derivation, minter *ec.PublicKey) (*ec.PublicKey, error) {
		if w == nil {
			return nil, errors.New("postage: nil wallet")
		}
		once.Do(func() {
			var res *wallet.GetPublicKeyResult
			res, err = w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, originator)
			if err == nil {
				door = res.PublicKey
			}
		})
		if err != nil {
			return nil, err
		}
		d.Counterparty = door
		return d.ReaderLockingKey(ctx, w, originator, minter)
	}
}

// Policy is the door's own choice. The zero Policy checks the stamp and
// nothing the door decides.
type Policy struct {
	// MinValue is the face value floor in satoshis.
	MinValue uint64
	// MaxAge, when not zero, refuses a stamp whose sheet lies more than
	// that many blocks below the tip.
	MaxAge uint32
	// MinConf, when above one, refuses a stamp whose sheet has fewer
	// confirmations; the block that mined it is the first.
	MinConf uint32
	// To, when set, requires the stamp to be made out to this door.
	To Binder
	// Seen, when set, allows one use per stamp here. A stamp that passes is
	// added to it; the caller calls Sync before it acts on the stamp.
	Seen Seen
	// Spends, when set, requires the stamp to be unspent, or spent by this
	// carrier.
	Spends SpendView
}

// Stamp is a stamp that passed.
type Stamp struct {
	// Minter is the identity the stamp derives from.
	Minter [33]byte
	// Outpoint is the stamp.
	Outpoint transaction.Outpoint
	// Value is the face value in satoshis.
	Value uint64
	// Height is the sheet's block.
	Height uint32
	// Payload is what the carrier says.
	Payload []byte
	// MadeOut is set when the stamp is made out to this door (Policy.To).
	MadeOut bool
	// Carrier is the carrier's txid.
	Carrier chainhash.Hash
}

// Verifier checks stamp proofs for one door.
type Verifier struct {
	// Headers is the door's header source. Required.
	Headers chaintracker.ChainTracker
	// Policy is the door's.
	Policy Policy
	// MaxBytes bounds a stamp proof; zero is DefaultMaxBytes.
	MaxBytes int

	// mu makes Seen's last lookup and its record one step, so two proofs
	// on one stamp checked at once cannot both pass.
	mu sync.Mutex
}

// proofLimits hold a proof to little more than it needs. The slack lets a
// carrier on an unmined sheet parse, so it is refused for what it is.
var proofLimits = func() guard.Limits {
	l := guard.DefaultLimits()
	l.Transactions, l.BUMPs = 4, 4
	return l
}()

const atomicVersion uint32 = 0x01010101

// errIncomplete is a profile with a rule missing: the caller's fault, so no
// verdict.
var errIncomplete = errors.New("postage: incomplete profile")

func refuse(c verify.Code, format string, args ...any) (*Stamp, verify.Code, string) {
	return nil, c, fmt.Sprintf(format, args...)
}

// Check verifies one stamp proof in the order of the package doc. It
// returns the stamp and verify.Verified, or nil, the code of the first
// check that failed and why. verify.Error is no verdict: the header source,
// the spend view, the door's wallet or its record could not answer, or
// the profile is incomplete.
func (v *Verifier) Check(ctx context.Context, proof []byte, p Profile) (*Stamp, verify.Code, string) {
	if !p.complete() {
		return refuse(verify.Error, "%v", errIncomplete)
	}
	if v.Headers == nil {
		return refuse(verify.Error, "no header source")
	}

	// 1. Bounds and shape.
	tx, txid, sheet, code, why := v.parse(proof)
	if code != "" {
		return refuse(code, "%s", why)
	}
	return v.check(ctx, tx, txid, sheet, p, true, nil, nil)
}

// parse is step 1 of the order: a stamp proof's bounds and shape. It
// returns the carrier with its sheet attached, or the refusal.
func (v *Verifier) parse(proof []byte) (*transaction.Transaction, chainhash.Hash, *transaction.Transaction, verify.Code, string) {
	var none chainhash.Hash
	no := func(c verify.Code, format string, args ...any) (*transaction.Transaction, chainhash.Hash, *transaction.Transaction, verify.Code, string) {
		return nil, none, nil, c, fmt.Sprintf(format, args...)
	}
	bound := v.bound()
	if len(proof) > bound {
		return no(verify.RefusedDecode, "the proof is %d bytes, over %d", len(proof), bound)
	}
	if len(proof) < 4 || binary.LittleEndian.Uint32(proof) != atomicVersion {
		return no(verify.RefusedDecode, "the proof is not Atomic BEEF")
	}
	beef, tx, txid, err := guard.ParseBEEFWithin(proof, bound, proofLimits)
	if err != nil || tx == nil || txid == nil {
		return no(verify.RefusedDecode, "the proof does not parse: %v", err)
	}
	if tx.MerklePath != nil {
		return no(verify.RefusedBump, "the carrier comes with a Merkle path: a carrier is never mined, so the path is forged")
	}
	if len(tx.Inputs) != 1 || tx.Inputs[0] == nil {
		return no(verify.RefusedDecode, "the carrier has %d inputs, not one", len(tx.Inputs))
	}
	if len(tx.Outputs) != 1 {
		return no(verify.RefusedDecode, "the carrier has %d outputs, not one", len(tx.Outputs))
	}
	in := tx.Inputs[0]
	sheet := in.SourceTransaction
	if sheet == nil {
		return no(verify.RefusedBump, "the sheet is not in the proof")
	}
	if sheet.MerklePath == nil {
		return no(verify.RefusedBump, "the sheet %s carries no Merkle path of its own: it was never mined, or its proof was left out", sheet.TxID())
	}
	if n, b := len(beef.Transactions), len(beef.BUMPs); n != 2 || b != 1 {
		return no(verify.RefusedDecode, "the proof holds %d transactions and %d Merkle paths, not two and one", n, b)
	}
	for _, bt := range beef.Transactions {
		if bt == nil || bt.Transaction == nil {
			return no(verify.RefusedDecode, "the proof names a transaction it does not hold")
		}
	}
	return tx, *txid, sheet, "", ""
}

// check runs the rest of the order on a carrier whose one input has its
// sheet attached. prove is false for a sheet AddSheet proved: step 8 then
// runs the carrier's script alone, with no question to the header source.
//
// owner, when set, makes it an ownership check (ProveTopic): at step 6 the
// stamp needs only the profile's tag, its key being tied to its minter by
// the script at step 8; owner then judges the payload against the sheet;
// steps 7, 9 and 10 and the record of stamps used are skipped.
func (v *Verifier) check(ctx context.Context, tx *transaction.Transaction, txid chainhash.Hash, sheet *transaction.Transaction,
	p Profile, prove bool, owner func(payload []byte, sheet chainhash.Hash) (verify.Code, string), m *memo) (*Stamp, verify.Code, string) {
	in := tx.Inputs[0]
	vout := in.SourceTxOutIndex
	if uint64(vout) >= uint64(len(sheet.Outputs)) || sheet.Outputs[vout] == nil {
		return refuse(verify.RefusedDecode, "the carrier spends output %d, which the sheet does not have", vout)
	}
	stampOut := sheet.Outputs[vout]
	if tx.Outputs[0] == nil || tx.Outputs[0].Satoshis != stampOut.Satoshis {
		return refuse(verify.RefusedDecode, "the carrier's fee is not zero: its record must hold the stamp's whole value")
	}
	// The record's own shape, and steps 2 to 5.
	j, code, why := p.judge(tx, m)
	if code != "" {
		return refuse(code, "%s", why)
	}
	car, identity := j.car, j.identity

	// 6. The stamp is the profile's and the same identity's.
	stampKey, ok := carrier.DecodeFunding(stampOut.LockingScript, p.Carrier.FundingTag)
	if !ok {
		return refuse(verify.RefusedDecode, "the carrier does not spend a stamp of this profile")
	}
	if owner != nil {
		if code, why := owner(car.Payload, *sheet.TxID()); code != "" {
			return refuse(code, "%s", why)
		}
		// Always proven: ProveTopic holds no sheet.
		if code, why := v.prove(ctx, tx, sheet, sheet.MerklePath.BlockHeight); code != "" {
			return refuse(code, "%s", why)
		}
		// Minter stays zero: the stamp is tied to its holder by the script,
		// and the identity the payload names is the owner, not the minter.
		s := &Stamp{
			Outpoint: transaction.Outpoint{Txid: *sheet.TxID(), Index: in.SourceTxOutIndex},
			Value:    stampOut.Satoshis,
			Height:   sheet.MerklePath.BlockHeight,
			Payload:  bytes.Clone(car.Payload),
			Carrier:  txid,
		}
		return s, verify.Verified, ""
	}
	fd, code, why := p.stampDerivation(car.Payload)
	if code != "" {
		return refuse(code, "%s", why)
	}
	madeOut := v.Policy.To != nil
	// The key of a stamp made out to a door is the door's to derive and is
	// not remembered: stampMemo stays false.
	var (
		want      *ec.PublicKey
		stampK    memoKey
		stampMemo bool
	)
	// A door that requires stamps made out to it can derive only that key:
	// any other stamp, the minter's open one included, is REFUSED-UNBOUND.
	if madeOut {
		var err error
		if want, err = v.Policy.To(ctx, fd, identity); err != nil {
			return refuse(verify.Error, "the door could not derive the key of a stamp made out to it: %v", err)
		}
		if !want.IsEqual(stampKey) {
			return refuse(verify.RefusedUnbound, "the stamp is not made out to this door")
		}
	} else {
		stampK, stampMemo = memoKeyOf(j.idBytes, fd)
		if want = m.stamp(stampK, stampMemo); want == nil {
			var err error
			if want, err = fd.ExpectedLockingKey(identity); err != nil {
				return refuse(verify.Error, "the profile's stamp derivation: %v", err)
			}
		}
		if !want.IsEqual(stampKey) {
			return refuse(verify.RefusedKeyDerive, "the stamp is not locked to the key the named identity derives")
		}
	}

	// 7. The door's policy, by arithmetic. The height is the path's claim
	// until step 8 proves the path at it.
	sheetID := sheet.TxID()
	height := sheet.MerklePath.BlockHeight
	var op Outpoint
	copy(op[:32], sheetID[:])
	binary.BigEndian.PutUint32(op[32:], vout)
	where := fmt.Sprintf("%s.%d", sheetID, vout)
	if stampOut.Satoshis < v.Policy.MinValue {
		return refuse(verify.RefusedValue, "the stamp is worth %d sat, under this door's floor of %d", stampOut.Satoshis, v.Policy.MinValue)
	}
	// A carrier already recorded is refused here. Another carrier on a
	// recorded stamp is judged only after step 8: until its signature over
	// the stamp is checked it may be anyone's forgery, and REFUSED-FORK
	// says the minter signed two.
	v.mu.Lock()
	code, why = v.used(op, txid, height, where, false)
	v.mu.Unlock()
	if code != "" {
		return refuse(code, "%s", why)
	}

	// 8. SPV: the one question to the header source; for a sheet held, the
	// carrier's script alone.
	if prove {
		if code, why := v.prove(ctx, tx, sheet, height); code != "" {
			return refuse(code, "%s", why)
		}
	} else if ok, err := spv.VerifyScripts(ctx, tx); err != nil || !ok {
		if ctx.Err() != nil {
			return refuse(verify.Error, "the carrier's script was not run to its end: %v", ctx.Err())
		}
		return refuse(verify.RefusedSig, "the carrier's input does not satisfy the stamp: %v", err)
	}

	// 9. Age and confirmations.
	if code, why := v.age(ctx, height); code != "" {
		return refuse(code, "%s", why)
	}

	// 10. Unspent.
	if v.Policy.Spends != nil {
		by, err := v.Policy.Spends.Spender(ctx, sheetID.String(), vout)
		switch {
		case err != nil:
			return refuse(verify.Error, "the spend view could not say whether stamp %s is spent: %v", where, err)
		case by != "" && by != txid.String():
			return refuse(verify.RefusedRetracted, "stamp %s is spent by %s: its minter took the coin back", where, by)
		}
	}

	if v.Policy.Seen != nil {
		v.mu.Lock()
		code, why := v.used(op, txid, height, where, true)
		if code == "" {
			switch err := v.Policy.Seen.Add(op, txid, height); {
			case errors.Is(err, ErrBelowFloor):
				code, why = verify.RefusedStale, fmt.Sprintf("the sheet was mined at height %d, below the floor this door's record of stamps used was just cleared to", height)
			case err != nil:
				code, why = verify.Error, fmt.Sprintf("the record of stamps used could not take %s: %v", where, err)
			}
		}
		v.mu.Unlock()
		if code != "" {
			return refuse(code, "%s", why)
		}
	}

	s := &Stamp{
		Outpoint: transaction.Outpoint{Txid: *sheetID, Index: vout},
		Value:    stampOut.Satoshis,
		Height:   height,
		Payload:  bytes.Clone(car.Payload),
		MadeOut:  madeOut,
		Carrier:  txid,
	}
	copy(s.Minter[:], identity.Compressed())
	// Remembered only now: a carrier that did not pass leaves nothing, so a
	// forger cannot fill a sheet's memo with identities of its choosing.
	if j.memoized {
		m.keep(j.memoKey, identity, j.recordKey)
	}
	if stampMemo {
		m.keep(stampK, nil, want)
	}
	return s, verify.Verified, ""
}

// judged is a carrier whose record passed steps 2 to 5 of the order.
type judged struct {
	car       *carrier.Carrier
	idBytes   []byte
	identity  *ec.PublicKey
	recordKey *ec.PublicKey
	// memoKey is the record derivation's memo key, when memoized is set.
	memoKey  memoKey
	memoized bool
}

// judge is what a carrier of one input shows with no sheet: its one record
// output is the profile's, then steps 2 to 5 of the order. check and
// CheckClaim share it.
func (p Profile) judge(tx *transaction.Transaction, m *memo) (*judged, verify.Code, string) {
	no := func(c verify.Code, format string, args ...any) (*judged, verify.Code, string) {
		return nil, c, fmt.Sprintf(format, args...)
	}
	car, err := carrier.Decode(tx, p.Classify)
	if err != nil {
		return no(verify.RefusedDecode, "not a carrier of this profile: %v", err)
	}

	// 2. It cannot be mined.
	seq := tx.Inputs[0].SequenceNumber
	if p.AtLeast {
		if tx.LockTime < carrier.LockTime || seq == transaction.MaxTxInSequenceNum {
			return no(verify.RefusedMineable, "lock time %d, sequence %d: the carrier could be mined", tx.LockTime, seq)
		}
	} else if tx.LockTime != carrier.LockTime || seq != carrier.Sequence {
		return no(verify.RefusedMineable, "lock time %d, sequence %d: a carrier has lock time %d and sequence %d exactly",
			tx.LockTime, seq, carrier.LockTime, carrier.Sequence)
	}

	// 3. One canonical signature.
	if err := carrier.CheckUnlocking(tx); err != nil {
		return no(verify.RefusedUnlocking, "%v", err)
	}

	// 4. The payload's rules.
	if err := p.Carrier.ValidatePayload(car.Payload); err != nil {
		return no(verify.RefusedDecode, "the payload breaks the profile's rules: %v", err)
	}

	// 5. The record is the identity's, and signed by it.
	idBytes, err := p.IdentityOf(car.Payload)
	if err != nil {
		return no(verify.RefusedDecode, "the payload names no identity: %v", err)
	}
	// A held sheet remembers what a carrier that passed on it derived
	// (memo): the same identity under the same derivation gives the same
	// keys, so they are not derived again.
	recK, recMemo := memoKeyOf(idBytes, p.Carrier.Derivation)
	identity, recordKey := m.record(recK, recMemo)
	if identity == nil {
		if identity, err = guard.ParsePubKey(idBytes); err != nil {
			return no(verify.RefusedDecode, "the identity the payload names does not parse: %v", err)
		}
		if recordKey, err = p.Carrier.Derivation.ExpectedLockingKey(identity); err != nil {
			return no(verify.Error, "the profile's record derivation: %v", err)
		}
	}
	if !recordKey.IsEqual(car.LockingKey) {
		return no(verify.RefusedKeyDerive, "the record is not locked to the key the named identity derives")
	}
	sig, err := ec.ParseDERSignature(car.Signature)
	if err != nil || !sig.Verify(sdkhash.Sha256(car.Payload), car.LockingKey) {
		return no(verify.RefusedSig, "the signature over the payload does not verify")
	}
	return &judged{car: car, idBytes: idBytes, identity: identity, recordKey: recordKey, memoKey: recK, memoized: recMemo}, "", ""
}

// stampDerivation is the derivation of the stamp a payload whose rules
// passed spends: the profile's, under the key id the payload names.
func (p Profile) stampDerivation(payload []byte) (pushdrop.Derivation, verify.Code, string) {
	fd := p.Carrier.FundingDerivation()
	if p.StampKeyID != nil {
		id, err := p.StampKeyID(payload)
		if err != nil {
			return fd, verify.RefusedDecode, fmt.Sprintf("the payload names no stamp key id: %v", err)
		}
		fd.KeyID = id
	}
	return fd, "", ""
}

// used is the record check, under v.mu: the sheet below the record's
// floor, or the stamp already in it. Before step 8 (proven false) only the
// same carrier is refused; another carrier is refused once proven, when
// its minter's signature on it is checked.
func (v *Verifier) used(op Outpoint, txid chainhash.Hash, height uint32, where string, proven bool) (verify.Code, string) {
	seen := v.Policy.Seen
	if seen == nil {
		return "", ""
	}
	if floor := seen.Floor(); height < floor {
		return verify.RefusedStale, fmt.Sprintf("the sheet was mined at height %d, below %d, from which this door's record of stamps used was cleared", height, floor)
	}
	by, ok := seen.Lookup(op)
	switch {
	case !ok:
		return "", ""
	case by == [32]byte(txid):
		return verify.RefusedReplay, fmt.Sprintf("stamp %s was used here before, by this same carrier", where)
	case !proven:
		return "", ""
	default:
		return verify.RefusedFork, fmt.Sprintf("stamp %s was used here before, by another carrier %s: its minter signed two carriers on one stamp", where, chainhash.Hash(by))
	}
}

func tipRange(ctx context.Context, t chaintracker.ChainTracker) (uint32, uint32, error) {
	if r, ok := t.(TipRange); ok {
		return r.TipRange(ctx)
	}
	h, err := t.CurrentHeight(ctx)
	return h, h, err
}

// prove is step 8: the sheet's Merkle path checked by arithmetic, then the
// one question to the header source, through subject (the carrier, whose
// script is run too, or the sheet itself).
func (v *Verifier) prove(ctx context.Context, subject, sheet *transaction.Transaction, height uint32) (verify.Code, string) {
	sheetID := sheet.TxID()
	if len(sheet.Bytes()) == 64 {
		// A 64-byte transaction reads as an inner node of a Merkle tree.
		// No sheet that holds a stamp is that short; the rule stands for
		// the day a profile's stamp is.
		return verify.RefusedBump, "the sheet is 64 bytes, the length of a forged inner node"
	}
	if _, err := sheet.MerklePath.ComputeRoot(sheetID); err != nil {
		return verify.RefusedBump, fmt.Sprintf("the Merkle path does not lead from the sheet %s: %v", sheetID, err)
	}
	switch k, err := verify.Check(ctx, subject, v.Headers); k {
	case verify.Passed:
		return "", ""
	case verify.ProofRefused, verify.AncestryMissing:
		// A header source that has not reached the sheet's block yet says
		// "no" as well: a door that runs one behind the chain refuses a
		// fresh sheet until it catches up, and the minter sends it again.
		return verify.RefusedBump, fmt.Sprintf("the sheet %s is not in a block your header source holds at height %d: %v", sheetID, height, err)
	case verify.ScriptRefused:
		return verify.RefusedSig, fmt.Sprintf("the carrier's input does not satisfy the stamp: %v", err)
	default:
		return verify.Error, fmt.Sprintf("the header source could not answer: %v", err)
	}
}

// age is step 9 for a sheet mined at height.
func (v *Verifier) age(ctx context.Context, height uint32) (verify.Code, string) {
	if v.Policy.MaxAge == 0 && v.Policy.MinConf <= 1 {
		return "", ""
	}
	lo, hi, err := tipRange(ctx, v.Headers)
	if err != nil {
		return verify.Error, fmt.Sprintf("the header source could not give its tip: %v", err)
	}
	ageAt := func(t uint32) uint32 {
		if t > height {
			return t - height
		}
		return 0
	}
	// Sources whose tips put the sheet on both sides of a limit give no
	// verdict: a lagging one must not refuse, a lying one must not admit.
	if c := v.Policy.MinConf; c > 1 && uint64(ageAt(lo))+1 < uint64(c) {
		if uint64(ageAt(hi))+1 >= uint64(c) {
			return verify.Error, fmt.Sprintf("the header sources' tips differ, %d to %d, and disagree on whether the sheet has %d confirmations", lo, hi, c)
		}
		return verify.RefusedStale, fmt.Sprintf("the sheet has %d confirmation(s) at tip %d, under the %d this door requires", ageAt(hi)+1, hi, c)
	}
	if m := v.Policy.MaxAge; m > 0 && ageAt(hi) > m {
		if ageAt(lo) <= m {
			return verify.Error, fmt.Sprintf("the header sources' tips differ, %d to %d, and disagree on whether the sheet is within %d blocks", lo, hi, m)
		}
		return verify.RefusedStale, fmt.Sprintf("the sheet lies %d blocks below tip %d, over the %d this door allows", ageAt(lo), lo, m)
	}
	return "", ""
}
