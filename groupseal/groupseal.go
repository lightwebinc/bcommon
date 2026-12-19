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
// wrap to a person (32-byte IV, 32-byte ciphertext, 16-byte tag), so a
// group's wrap fits where a person's does. It names no group, epoch or
// sender, and needs no sender identity to open. It is not indistinguishable
// from a person's wrap: E is always the x of a curve point, which a random
// IV is only about half the time, so an observer of many wraps can tell
// group wraps from person wraps. Hiding that would need an encoding such as
// Elligator, which this envelope does not use.
//
// The context binds the envelope to one epoch of one group of one
// organization: a member of another group, of another epoch or of another
// organization derives another key and fails the tag. The caller's aad
// binds it to whatever the application seals it for (a stream id, a
// content commitment); it is not carried.
//
// The hall is bound as the caller passes it: callers pass borg's canonical
// hall (borgrec.CheckHall: lowercase ASCII letters and single underscores,
// a name, an underscore and a ten-letter suffix). This package checks only
// its length, so that it stays free of borg's grammar.
//
// AES-GCM does not commit to its key: a malicious sealer can build one
// envelope that opens, to different plaintexts, under two receiving keys or
// two contexts. An application that seals a content key must check the
// opened key against the content's published commitment (keyed's
// commitment, BRC-369 section 2.2) before using it, as keyed.CheckOpened
// does for a person's wrap.
//
// Opening needs the receiving private key d, which a member's borg client
// derives from the epoch key outside its wallet's BRC-100 calls: d is not a
// wallet key, and the open is one ECDH with it, with no BRC-42 derivation.
//
// The nonce is derived, not drawn, which is safe only because each
// envelope's key comes from its own ephemeral key. Seal hedges that key, in
// the manner of RFC 6979: e is HKDF of 32 fresh random bytes together with
// the plaintext, the receiving key, the context and the aad, so a weak or
// repeating random source still gives a different e for a different
// envelope, and the same e only for the same envelope.
//
// The scalar multiplications are go-sdk's, whose timing is that of its
// curve arithmetic for every caller in this library; nothing here adds a
// secret-dependent branch.
//
// Version 1 of the envelope is frozen: beefcat v0.8.0 is the first
// application to publish envelopes (its group wraps), and they are read
// for as long as anyone holds them. The layout above, the domain string
// "bcommon group seal v1", the context info, the salt and the KDF stay
// as they are, held to testdata/vectors/groupseal-v1.json. A change to
// any of them is a new envelope version under a new domain string, never
// an edit. Only
// the hedge of the ephemeral scalar is local to a sealer: no opener
// computes it, so it may change within version 1.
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

// HedgeInfo is the HKDF info prefix of Seal's ephemeral scalar.
const HedgeInfo = Domain + " ephemeral"

// Seal seals plaintext to the receiving key r under ctx and aad. Its
// ephemeral scalar is HKDF-SHA-256 with ikm 32 bytes read from rnd
// (crypto/rand when nil) followed by the plaintext, salt compressed(r),
// and info HedgeInfo || counter || context || aad, retried with the next
// counter in the negligible case that the result is 0 or not below n.
func Seal(rnd io.Reader, r *ec.PublicKey, ctx Context, aad, plaintext []byte) ([]byte, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	if r == nil || !r.Validate() {
		return nil, ErrKey
	}
	ci, err := ctx.info()
	if err != nil {
		return nil, err
	}
	if len(plaintext) == 0 || len(plaintext) > MaxPlain {
		return nil, ErrPlain
	}
	fresh := make([]byte, 32, 32+len(plaintext))
	if _, err := io.ReadFull(rnd, fresh); err != nil {
		return nil, err
	}
	ikm := append(fresh, plaintext...)
	n := ec.S256().N
	for c := 0; c < 256; c++ {
		info := append(append(append([]byte(HedgeInfo), byte(c)), ci...), aad...)
		k, err := hkdf.Key(sha256.New, ikm, r.Compressed(), string(info), 32)
		if err != nil {
			return nil, err
		}
		if v := new(big.Int).SetBytes(k); v.Sign() != 0 && v.Cmp(n) < 0 {
			e, _ := ec.PrivateKeyFromBytes(k)
			return sealWith(e, r, ctx, aad, plaintext)
		}
	}
	return nil, ErrKey
}

// sealWith seals with the given ephemeral key. An ephemeral key used twice
// reuses a GCM key and nonce, so only Seal and the vector tests call it.
// Seal has checked the plaintext's length.
func sealWith(e *ec.PrivateKey, r *ec.PublicKey, ctx Context, aad, plaintext []byte) ([]byte, error) {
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
