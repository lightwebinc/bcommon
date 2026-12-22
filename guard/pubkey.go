package guard

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

// ErrPubKey is every refusal of ParsePubKey and ParsePubKeyHex.
var ErrPubKey = errors.New("guard: public key refused")

// fieldPrime is secp256k1's field prime p, written out rather than taken
// from the SDK so that the range check does not rest on the code it guards.
var fieldPrime, _ = new(big.Int).SetString("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)

// ParsePubKey accepts exactly one encoding of a point: 33 bytes, the prefix
// 0x02 or 0x03, and an x coordinate below the field prime that names a point
// on the curve. Only then is the key handed to the SDK.
//
// go-sdk v1.5.2 to v1.7.6 accept a compressed key whose x is at or above
// the prime (02 || p+1 is an alias of the point with x = 1), keep x
// unreduced and write the alias bytes back, so one point has two encodings and IsEqual
// calls them two keys. No private key is known for such a key, so it cannot
// sign, but anything keyed by key bytes before a signature is checked (a
// pin, an index, a de-duplication) would treat the alias as a second key.
// An uncompressed or hybrid encoding is refused too: a key from the wire in
// this module is always compressed, and a second encoding of the same point
// is the same problem. go-sdk refuses the alias itself from v1.7.7; this
// check stays, so the rule does not depend on the SDK an application builds
// with.
func ParsePubKey(b []byte) (*ec.PublicKey, error) {
	if err := checkEncoding(b); err != nil {
		return nil, err
	}
	k, err := ec.PublicKeyFromBytes(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPubKey, err)
	}
	// Belt and braces: the point is on the curve, and it writes back as the
	// bytes it was read from.
	if !k.Validate() || !bytes.Equal(k.Compressed(), b) {
		return nil, fmt.Errorf("%w: not a canonical point", ErrPubKey)
	}
	return k, nil
}

// checkEncoding is ParsePubKey's rule on the bytes alone: 33 of them, the
// prefix 0x02 or 0x03, x below the field prime.
func checkEncoding(b []byte) error {
	if len(b) != 33 {
		return fmt.Errorf("%w: %d bytes, want 33 (compressed)", ErrPubKey, len(b))
	}
	if b[0] != 0x02 && b[0] != 0x03 {
		return fmt.Errorf("%w: prefix 0x%02x, want 0x02 or 0x03", ErrPubKey, b[0])
	}
	if new(big.Int).SetBytes(b[1:]).Cmp(fieldPrime) >= 0 {
		return fmt.Errorf("%w: x is not below the field prime", ErrPubKey)
	}
	return nil
}

// IsPubKey reports, as ParsePubKey would, whether b is the one accepted
// encoding of k, for a caller that already holds the key parsed from b and
// would otherwise parse it a second time: b passes the rule on the bytes,
// and k is a point on the curve that writes back as b. A compressed
// encoding with x below the prime names at most one point, so a k that
// passes is the key ParsePubKey(b) returns.
func IsPubKey(b []byte, k *ec.PublicKey) error {
	if err := checkEncoding(b); err != nil {
		return err
	}
	if k == nil || k.Curve == nil || !reduced(k.X) || !reduced(k.Y) || !k.Validate() || !bytes.Equal(k.Compressed(), b) {
		return fmt.Errorf("%w: not a canonical point", ErrPubKey)
	}
	return nil
}

// reduced reports whether v is a field element as a parsed key holds it:
// set, not negative, below the field prime. The SDK's curve check and
// compressed encoding both ignore a coordinate's sign.
func reduced(v *big.Int) bool {
	return v != nil && v.Sign() >= 0 && v.Cmp(fieldPrime) < 0
}

// ParsePubKeyHex is ParsePubKey over a hex string, which must be exactly the
// key's 66 hex digits.
func ParsePubKeyHex(s string) (*ec.PublicKey, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPubKey, err)
	}
	return ParsePubKey(b)
}
