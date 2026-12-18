// Package groupseal seals a short secret, typically a 32-byte content key, to
// a borg group's receiving key, so that anyone can seal to a group and only
// the members of one epoch can open.
//
// A borg group record carries, for each epoch, a public receiving key R
// whose private half d members derive from the epoch key (borg R27, borg
// docs/spec.md, borgrec.ReceivingKey). This package is the envelope that
// seals to R. It is the one shared by every application (tracker R138):
// borg names no envelope, and an application that seals to a group uses
// this one.
//
// The envelope is ECIES over secp256k1 with an ephemeral key whose public
// half is carried as its x-coordinate only. An opener lifts it to either
// point with that x: the two are negatives of each other, and the shared
// x-coordinate is the same for both, so no parity is carried or chosen:
//
//	E   = x(e·G), e a fresh random scalar                      32 bytes
//	Z   = x(e·R) = x(d·E)                                      32 bytes
//	ikm = Z
//	salt = E || compressed(R)                                  65 bytes
//	info = Domain || len(hall) || hall || origin || group || epoch (4, big endian)
//	key || nonce = HKDF-SHA-256(ikm, salt, info), 32 + 12 bytes
//	envelope = E || AES-256-GCM(key, nonce, plaintext, aad)   48 + len(plaintext)
//
// A 32-byte content key seals to exactly 80 bytes, the size of a BRC-2
// wrap to a person (32-byte IV, 32-byte ciphertext, 16-byte tag), and the
// bytes look alike: E is a uniformly distributed x-coordinate and the rest
// is ciphertext. So a group's wrap reads as a person's, names no group,
// epoch or sender, and needs no sender identity to open.
//
// The context binds the envelope to one epoch of one group of one
// organization: a member of another group, of another epoch or of another
// organization derives another key and fails the tag. The caller's aad
// binds it to whatever the application seals it for (a stream id, a
// content commitment); it is not carried.
//
// Opening needs the receiving private key d, which a member's borg client
// derives from the epoch key outside its wallet's BRC-100 calls: d is not a
// wallet key, and the open is one ECDH with it, with no BRC-42 derivation.
//
// Every key Seal uses is fresh. The nonce is derived, not drawn, which is
// safe only because each envelope's key is derived from a fresh ephemeral
// key: never seal twice under one ephemeral key (SealWith is for vectors).
package groupseal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

// Domain is the HKDF info prefix (docs/registry.md).
const Domain = "bcommon group seal v1"

// Sizes.
const (
	// EphemeralLen is the x-coordinate of the ephemeral key.
	EphemeralLen = 32
	// TagLen is the GCM tag.
	TagLen = 16
	// Overhead is what an envelope adds to its plaintext.
	Overhead = EphemeralLen + TagLen
	// OriginLen and GroupLen are a borg organization's origin outpoint and
	// a group id.
	OriginLen = 36
	GroupLen  = 16
	// MaxPlain bounds what one envelope seals: it is for keys, not content.
	MaxPlain = 4096
	// KeyWrapLen is the envelope of a 32-byte content key.
	KeyWrapLen = Overhead + 32
)

// Context names the epoch an envelope is sealed to: borg's [hall, origin],
// a group and an epoch.
type Context struct {
	Hall   string
	Origin [OriginLen]byte
	Group  [GroupLen]byte
	Epoch  uint32
}

// Errors.
var (
	// ErrContext is a context that cannot be encoded: an empty hall, or one
	// over 255 bytes.
	ErrContext = errors.New("groupseal: hall must be 1 to 255 bytes")
	// ErrPlain is an empty plaintext or one over MaxPlain.
	ErrPlain = fmt.Errorf("groupseal: plaintext must be 1 to %d bytes", MaxPlain)
	// ErrKey is a missing or invalid key.
	ErrKey = errors.New("groupseal: not a usable key")
	// ErrNotForYou is an envelope this key does not open: another group,
	// epoch, organization, receiving key or aad, a changed byte, or bytes
	// that are not an envelope at all. The cases are not told apart.
	ErrNotForYou = errors.New("groupseal: envelope does not open with this key")
)

// info is Domain || len(hall) || hall || origin || group || epoch.
func (c Context) info() ([]byte, error) {
	if len(c.Hall) == 0 || len(c.Hall) > 255 {
		return nil, ErrContext
	}
	b := make([]byte, 0, len(Domain)+1+len(c.Hall)+OriginLen+GroupLen+4)
	b = append(b, Domain...)
	b = append(b, byte(len(c.Hall)))
	b = append(b, c.Hall...)
	b = append(b, c.Origin[:]...)
	b = append(b, c.Group[:]...)
	return binary.BigEndian.AppendUint32(b, c.Epoch), nil
}

// Seal seals plaintext to the receiving key r under ctx and aad, with an
// ephemeral key drawn from rnd (crypto/rand when nil).
func Seal(rnd io.Reader, r *ec.PublicKey, ctx Context, aad, plaintext []byte) ([]byte, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	n := ec.S256().N
	buf := make([]byte, 32)
	for {
		if _, err := io.ReadFull(rnd, buf); err != nil {
			return nil, err
		}
		k := new(big.Int).SetBytes(buf)
		if k.Sign() != 0 && k.Cmp(n) < 0 {
			e, _ := ec.PrivateKeyFromBytes(buf)
			return SealWith(e, r, ctx, aad, plaintext)
		}
	}
}

// SealWith seals with the given ephemeral key. It is for test vectors: an
// ephemeral key used twice reuses a GCM key and nonce.
func SealWith(e *ec.PrivateKey, r *ec.PublicKey, ctx Context, aad, plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 || len(plaintext) > MaxPlain {
		return nil, ErrPlain
	}
	if e == nil || e.D == nil || e.D.Sign() == 0 || e.D.Cmp(ec.S256().N) >= 0 || r == nil || !r.Validate() {
		return nil, ErrKey
	}
	info, err := ctx.info()
	if err != nil {
		return nil, err
	}
	ex := e.PubKey().X.FillBytes(make([]byte, EphemeralLen))
	z, err := e.DeriveSharedSecret(r)
	if err != nil {
		return nil, ErrKey
	}
	aead, nonce, err := derive(z, ex, r, info)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, Overhead+len(plaintext))
	out = append(out, ex...)
	return aead.Seal(out, nonce, plaintext, aad), nil
}

// Open opens an envelope with the receiving private key d. It returns
// ErrNotForYou for anything that is not an envelope sealed to d's public
// key under ctx and aad.
func Open(d *ec.PrivateKey, ctx Context, aad, env []byte) ([]byte, error) {
	if d == nil || d.D == nil || d.D.Sign() == 0 || d.D.Cmp(ec.S256().N) >= 0 {
		return nil, ErrKey
	}
	info, err := ctx.info()
	if err != nil {
		return nil, err
	}
	if len(env) <= Overhead || len(env) > Overhead+MaxPlain {
		return nil, ErrNotForYou
	}
	ex := env[:EphemeralLen]
	// A point with this x (the even-y one; the odd one gives the same
	// shared x). ParsePubKey refuses an x that is not on the curve or not
	// below the field prime.
	e, err := ec.ParsePubKey(append([]byte{0x02}, ex...))
	if err != nil {
		return nil, ErrNotForYou
	}
	z, err := d.DeriveSharedSecret(e)
	if err != nil {
		return nil, ErrNotForYou
	}
	aead, nonce, err := derive(z, ex, d.PubKey(), info)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce, env[EphemeralLen:], aad)
	if err != nil {
		return nil, ErrNotForYou
	}
	return pt, nil
}

// derive is HKDF-SHA-256(ikm x(Z), salt E || compressed(R), info), read as
// an AES-256 key and a 12-byte GCM nonce.
func derive(z *ec.PublicKey, ex []byte, r *ec.PublicKey, info []byte) (cipher.AEAD, []byte, error) {
	ikm := z.X.FillBytes(make([]byte, 32))
	salt := append(append(make([]byte, 0, EphemeralLen+33), ex...), r.Compressed()...)
	okm, err := hkdf.Key(sha256.New, ikm, salt, string(info), 44)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(okm[:32])
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	return aead, okm[32:], nil
}
