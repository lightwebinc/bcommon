package bca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	hash "github.com/bsv-blockchain/go-sdk/primitives/hash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/pushdrop"
)

// The registration profile (docs/registry.md, "certified address").
const (
	// ProtocolName is the BRC-43 protocol of the registration key, at
	// security level 1.
	ProtocolName = "certified address"
	// RegistrationKeyID is the registration key's key id.
	RegistrationKeyID = "registration"
)

// Tag is the registration output's first field: the prefix "ca" and type 1.
var Tag = []byte{'c', 'a', 0x01}

// registrationFields is the field count after the tag is counted: tag,
// identity hash, modifier root, prefix.
const registrationFields = 4

// Derivation is the registration key's derivation: counterparty anyone, so
// anyone recomputes the key from the identity key.
func Derivation() pushdrop.Derivation {
	return pushdrop.Derivation{
		Protocol: wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: ProtocolName},
		KeyID:    RegistrationKeyID,
	}
}

// Registration is what a registration output commits to.
type Registration struct {
	IdentityHash [32]byte
	ModifierRoot [32]byte
	Prefix       [PrefixSize]byte

	// Set when read from a transaction.
	tagged *pushdrop.Tagged
}

// NewRegistration is identity's registration of the modifier tree with
// root, for addresses in prefix.
func NewRegistration(identity *ec.PublicKey, root [32]byte, prefix [PrefixSize]byte) Registration {
	return Registration{IdentityHash: sha256.Sum256(identity.Compressed()), ModifierRoot: root, Prefix: prefix}
}

func (r Registration) fields() [][]byte {
	return [][]byte{Tag, r.IdentityHash[:], r.ModifierRoot[:], r.Prefix[:]}
}

// Lock is r's output lock, made by the wallet whose identity r names: a
// PushDrop locked to the wallet's registration key and signed by it.
func (r Registration) Lock(ctx context.Context, w wallet.Interface, originator string) (*script.Script, error) {
	if w == nil {
		return nil, fmt.Errorf("%w: nil wallet", ErrParams)
	}
	id, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, originator)
	if err != nil {
		return nil, err
	}
	if sha256.Sum256(id.PublicKey.Compressed()) != r.IdentityHash {
		return nil, fmt.Errorf("%w: the registration names another identity than the wallet's", ErrParams)
	}
	return Derivation().Lock(ctx, w, originator, r.fields(), true)
}

// AcceptanceTag starts the message an acceptance signs: "caa" and version 1.
var AcceptanceTag = []byte{'c', 'a', 'a', 0x01}

// maxSignatureSize bounds a DER ECDSA signature over secp256k1.
const maxSignatureSize = 72

// outpointMessage is what an acceptance signs: the tag, the txid as it is
// hashed (the reverse of how it is printed) and the output index, 4 bytes
// little-endian.
func outpointMessage(txid chainhash.Hash, vout uint32) []byte {
	m := make([]byte, 0, len(AcceptanceTag)+36)
	m = append(m, AcceptanceTag...)
	m = append(m, txid[:]...)
	return binary.LittleEndian.AppendUint32(m, vout)
}

// SignOutpoint is the acceptance of the registration at txid:vout: the
// signature of w's registration key over that outpoint, which a certificate
// carries (Cert.Acceptance). The registrant makes it once, when its
// registering transaction is known, and only for a registration it made:
// it is what tells its registration from a copy of the lock that somebody
// else put in another transaction.
func SignOutpoint(ctx context.Context, w wallet.Interface, originator string, txid chainhash.Hash, vout uint32) ([]byte, error) {
	if w == nil {
		return nil, fmt.Errorf("%w: nil wallet", ErrParams)
	}
	d := Derivation()
	res, err := w.CreateSignature(ctx, wallet.CreateSignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{ProtocolID: d.Protocol, KeyID: d.KeyID, Counterparty: d.Party()},
		Data:           outpointMessage(txid, vout),
	}, originator)
	if err != nil {
		return nil, err
	}
	if res == nil || res.Signature == nil {
		return nil, fmt.Errorf("%w: the wallet returned no signature", ErrAcceptance)
	}
	sig := res.Signature.Serialize()
	id, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, originator)
	if err != nil {
		return nil, err
	}
	key, err := d.ExpectedLockingKey(id.PublicKey)
	if err != nil {
		return nil, err
	}
	if !verifyOutpoint(sig, key, txid, vout) {
		return nil, fmt.Errorf("%w: the wallet's signature is not its registration key's", ErrAcceptance)
	}
	return sig, nil
}

// verifyOutpoint checks an acceptance under the registration key. The
// signature is strict DER with a low S, so one acceptance has one encoding.
func verifyOutpoint(sig []byte, key *ec.PublicKey, txid chainhash.Hash, vout uint32) bool {
	if key == nil || !canonicalSignature(sig) {
		return false
	}
	s, err := ec.ParseDERSignature(sig)
	if err != nil {
		return false
	}
	return s.Verify(hash.Sha256(outpointMessage(txid, vout)), key)
}

// canonicalSignature reports whether sig is a DER signature that
// serializes back to the same bytes (go-sdk writes a low S).
func canonicalSignature(sig []byte) bool {
	if len(sig) < 8 || len(sig) > maxSignatureSize {
		return false
	}
	s, err := ec.ParseDERSignature(sig)
	return err == nil && bytes.Equal(s.Serialize(), sig)
}

// FindRegistration returns tx's one registration and its output index.
// None, more than one, or one of the tag written another way is refused
// (ErrRegistration). It does not check the registration's key or signature:
// Verify does, against the identity.
func FindRegistration(tx *transaction.Transaction) (*Registration, uint32, error) {
	if tx == nil {
		return nil, 0, fmt.Errorf("%w: nil transaction", ErrParams)
	}
	var found *Registration
	var at uint32
	for i, out := range tx.Outputs {
		// Every output reaches DecodeTagged: a registration written another
		// way (its tag pushed with OP_PUSHDATA2, say) must be refused, not
		// passed over as somebody else's output.
		if out == nil || out.LockingScript == nil {
			continue
		}
		t, err := pushdrop.DecodeTagged(out.LockingScript, Tag, registrationFields)
		if errors.Is(err, pushdrop.ErrNotTagged) {
			if claimsTag(out.LockingScript) {
				return nil, 0, fmt.Errorf("%w: output %d carries the tag but is not the profile's form: %v", ErrRegistration, i, err)
			}
			continue
		}
		if err != nil {
			return nil, 0, fmt.Errorf("%w: output %d: %v", ErrRegistration, i, err)
		}
		if len(t.Fields[1]) != 32 || len(t.Fields[2]) != 32 || len(t.Fields[3]) != PrefixSize {
			return nil, 0, fmt.Errorf("%w: output %d: field lengths %d, %d, %d", ErrRegistration, i,
				len(t.Fields[1]), len(t.Fields[2]), len(t.Fields[3]))
		}
		if found != nil {
			return nil, 0, fmt.Errorf("%w: a second registration at output %d", ErrRegistration, i)
		}
		found = &Registration{
			IdentityHash: [32]byte(t.Fields[1]),
			ModifierRoot: [32]byte(t.Fields[2]),
			Prefix:       [PrefixSize]byte(t.Fields[3]),
			tagged:       t,
		}
		at = uint32(i) //nolint:gosec // bounded by the output count
	}
	if found == nil {
		return nil, 0, fmt.Errorf("%w: none", ErrRegistration)
	}
	return found, at, nil
}

// claimsTag reports whether s carries the registration tag as a PushDrop
// would: as its first field after the key (lock-before, with any number of
// fields), or as its first push (lock-after). Such a script is a
// registration or a refused one, never somebody else's output.
func claimsTag(s *script.Script) bool {
	if d := pushdrop.Loose(s); d != nil && len(d.Fields) > 0 && bytes.Equal(d.Fields[0], Tag) {
		return true
	}
	chunks, err := s.Chunks()
	return err == nil && len(chunks) > 0 && chunks[0].Op <= script.OpPUSHDATA4 && bytes.Equal(chunks[0].Data, Tag)
}

// checkConsent is Verify's step 5: the output is locked to identity's
// registration key and carries that key's signature over its fields.
func (r *Registration) checkConsent(identity *ec.PublicKey) error {
	if r.tagged == nil {
		return fmt.Errorf("%w: not read from a transaction", ErrConsent)
	}
	want, err := Derivation().ExpectedLockingKey(identity)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrConsent, err)
	}
	if !want.IsEqual(r.tagged.LockingKey) {
		return fmt.Errorf("%w: locked to another key", ErrConsent)
	}
	if !r.tagged.VerifySignature() {
		return fmt.Errorf("%w: the signature does not verify", ErrConsent)
	}
	return nil
}
