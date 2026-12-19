// Package interestsig signs and checks topic interest datagrams (BRC-223
// wire version 1) with BRC-77 signatures made to "anyone", so a hop checks
// them with public keys alone and asks no wallet on its hot path.
//
// The signed bytes start with the interest header, which holds the network
// magic, the message type, the hop's token for the sender's address, the
// sender id and the sequence number: a signature is good at one hop, from
// one address, once, and cannot be taken for one over another kind of
// message. A hop keeps the signed datagram as evidence of who asked for
// what.
//
// The key that signs is the announcing program's interest key: an identity
// key in its own home, never a person's wallet root. A program that wants
// not to be linked across hops uses a different key for each (contextkey).
package interestsig

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/bsv-blockchain/go-sdk/message"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

// Sizes of a BRC-77 signature made to anyone: version, the signer's
// compressed key, a zero byte for "anyone", the key id, then the DER
// signature (8 to 72 bytes).
const (
	headLen = 4 + 33 + 1 + 32
	MinLen  = headLen + 8
	MaxLen  = headLen + 72
)

// Errors.
var (
	ErrShape     = errors.New("interestsig: not a BRC-77 signature to anyone")
	ErrSignature = errors.New("interestsig: signature does not verify")
)

var version = []byte{0x42, 0x42, 0x33, 0x01}

// Signer returns a function for the interest client's Sign option.
func Signer(key *ec.PrivateKey) func(signed []byte) ([]byte, error) {
	return func(signed []byte) ([]byte, error) { return message.Sign(signed, key, nil) }
}

// SignerKey returns the key a signature claims to be by, after checking its
// shape, without verifying it: cheap, so a hop can refuse a key it does not
// list before paying for the verification. Only signatures made to anyone,
// with nothing after their DER encoding, have a shape that passes. The
// shape is checked before the SDK sees the bytes, which would otherwise
// panic on a short one.
func SignerKey(sig []byte) ([]byte, error) {
	if len(sig) < MinLen || len(sig) > MaxLen || string(sig[:4]) != string(version) || sig[37] != 0 {
		return nil, ErrShape
	}
	// A DER sequence, its declared length the rest exactly: the SDK's
	// parser ignores trailing bytes, which would make the signature bytes
	// malleable.
	if der := sig[headLen:]; der[0] != 0x30 || int(der[1])+2 != len(der) {
		return nil, ErrShape
	}
	if _, err := ec.ParsePubKey(sig[4:37]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrShape, err)
	}
	return append([]byte(nil), sig[4:37]...), nil
}

// Verify checks sig over signed and returns the signer's compressed public
// key. Only signatures made to anyone are accepted: a hop holds no private
// key for this.
func Verify(signed, sig []byte) ([]byte, error) {
	key, err := SignerKey(sig)
	if err != nil {
		return nil, err
	}
	ok, err := message.Verify(signed, sig, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrShape, err)
	}
	if !ok {
		return nil, ErrSignature
	}
	return key, nil
}

// ErrNotListed is returned by [KeySet.Verify] for a key not in the set.
var ErrNotListed = errors.New("interestsig: key not listed")

// Verify is [Verify] for a signer that must be in the set. The list is
// checked first, so a key that is not on it costs no verification.
func (ks KeySet) Verify(signed, sig []byte) ([]byte, error) {
	key, err := SignerKey(sig)
	if err != nil {
		return nil, err
	}
	if !ks.Has(key) {
		return nil, ErrNotListed
	}
	return Verify(signed, sig)
}

// KeySet is a set of accepted interest keys, by their compressed encoding.
type KeySet map[string]struct{}

// ParseKeys reads a comma or space separated list of compressed public keys
// in hex. An empty list is an empty set.
func ParseKeys(list string) (KeySet, error) {
	ks := KeySet{}
	for _, f := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		b, err := hex.DecodeString(f)
		if err != nil || len(b) != 33 {
			return nil, fmt.Errorf("interestsig: %q is not a compressed public key in hex", f)
		}
		if _, err := ec.ParsePubKey(b); err != nil {
			return nil, fmt.Errorf("interestsig: %q: %w", f, err)
		}
		ks[string(b)] = struct{}{}
	}
	return ks, nil
}

// Has reports whether key is in the set.
func (ks KeySet) Has(key []byte) bool {
	_, ok := ks[string(key)]
	return ok
}
