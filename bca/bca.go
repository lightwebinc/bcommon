package bca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/guard"
)

// Sizes of the fixed fields.
const (
	// PrefixSize is the subnet prefix's length: a /64.
	PrefixSize = 8
	// PublicKeySize is a compressed secp256k1 key's length.
	PublicKeySize = 33
	// HeaderSize is a block header's length.
	HeaderSize = 80
)

// MaxCollisionCount is the largest collision count. RFC 3972 section 4,
// generation step 7: after a third collision, stop, since it more likely
// signals an attack or a configuration error than chance.
const MaxCollisionCount = 2

// MaxTxProofHeight is log2 of the most transactions a block may hold for
// this check (2^28): the longest transaction Merkle proof.
const MaxTxProofHeight = 28

// DefaultMaxTxBytes bounds the registering transaction when Params does
// not: 4 MiB holds a sheet of 65,536 stamps.
const DefaultMaxTxBytes = 4 << 20

// maxTxProofBytes bounds a BUMP: a single-transaction path of 28 levels is
// under 2 KB; this leaves room for a compound proof without letting one be
// large.
const maxTxProofBytes = 64 << 10

// Bits of the interface identifier's first byte (RFC 4291 / RFC 3972
// numbering, bit 0 the most significant): sec in bits 0 to 2, u in bit 6, g
// in bit 7. hashBits are the Hash1 bits that survive into the identifier.
const (
	secShift = 5
	hashBits = 0x1c
)

// Errors. Verify wraps exactly one of them; errors.Is names the refusal.
var (
	ErrCollisionCount = errors.New("bca: collision count outside 0 to 2")
	ErrPrefix         = errors.New("bca: prefix mismatch")
	ErrKey            = errors.New("bca: the key is not the certificate's")
	ErrRegistration   = errors.New("bca: registration output missing, ambiguous or malformed")
	ErrConsent        = errors.New("bca: the registration is not locked to and signed by the identity's registration key")
	ErrAcceptance     = errors.New("bca: the certificate does not carry the registration key's signature over the registration's outpoint")
	ErrMalformed      = errors.New("bca: malformed registering transaction")
	ErrTxProof        = errors.New("bca: transaction Merkle proof does not reach the header")
	ErrChain          = errors.New("bca: the header is not the chain's header at the proof's height")
	ErrModifierProof  = errors.New("bca: modifier proof does not reach the committed root")
	ErrWork           = errors.New("bca: header hash has too few leading zero bits")
	ErrMismatch       = errors.New("bca: interface identifier does not match Hash1")
	ErrWithdrawn      = errors.New("bca: the registration output is spent: the address is withdrawn")
	ErrSpendView      = errors.New("bca: the view of spends did not answer")
	ErrParams         = errors.New("bca: invalid parameters")
	ErrEncoding       = errors.New("bca: malformed certificate encoding")
)

// Cert is a registrant's certificate for one address.
type Cert struct {
	// Modifier is the committed modifier in use.
	Modifier Modifier
	// PublicKey is the registrant's compressed identity key.
	PublicKey [PublicKeySize]byte
	// Prefix is the address's /64.
	Prefix [PrefixSize]byte
	// CollisionCount is 0, 1 or 2.
	CollisionCount uint8
	// Header is the header of the block that mined Tx.
	Header [HeaderSize]byte
	// Tx is the raw registering transaction.
	Tx []byte
	// TxProof is Tx's Merkle path in that block.
	TxProof *transaction.MerklePath
	// ModifierProof is Modifier's proof in the committed modifier tree.
	ModifierProof ModifierProof
	// Acceptance is the registration key's DER signature over the
	// registration's outpoint (SignOutpoint): the registrant's word that this
	// output, in this transaction, is its registration. A copy of the lock in
	// another transaction sits at another outpoint and has none.
	Acceptance []byte
}

// Hash1 is the leftmost 64 bits of SHA-256(modifier || header || prefix ||
// collision count || tx).
func Hash1(c *Cert) [8]byte {
	d := Digest(c)
	return [8]byte(d[:8])
}

// Digest is the whole SHA-256 whose leftmost 64 bits are Hash1. It commits
// to every field the address depends on, so a checker may key a cache of
// verified certificates by it and the identity key. A cache hit skips
// Verify's step 11: a checker that refuses withdrawn registrations asks its
// view of spends again on a hit. It does not cover the acceptance, and need
// not: it covers the transaction, so the outpoint, and an entry exists only
// once a valid acceptance of that outpoint was seen.
func Digest(c *Cert) [32]byte {
	h := sha256.New()
	h.Write(c.Modifier[:])
	h.Write(c.Header[:])
	h.Write(c.Prefix[:])
	h.Write([]byte{c.CollisionCount})
	h.Write(c.Tx)
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

// InterfaceID writes sec into Hash1's three leftmost bits and clears u and g.
func InterfaceID(hash1 [8]byte, sec uint8) [8]byte {
	iid := hash1
	iid[0] = sec<<secShift | iid[0]&hashBits
	return iid
}

// Address is prefix || iid.
func Address(prefix [PrefixSize]byte, iid [8]byte) netip.Addr {
	var a [16]byte
	copy(a[:8], prefix[:])
	copy(a[8:], iid[:])
	return netip.AddrFrom16(a)
}

// AddressSec reads sec from an address's interface identifier.
func AddressSec(a netip.Addr) uint8 { return a.As16()[8] >> secShift }

// Generate derives c's address: sec from the header's bits, Hash1, the
// interface identifier, prefix || identifier. It checks none of c's proofs.
func Generate(c *Cert) (netip.Addr, error) {
	if c == nil {
		return netip.Addr{}, fmt.Errorf("%w: nil certificate", ErrParams)
	}
	if c.CollisionCount > MaxCollisionCount {
		return netip.Addr{}, fmt.Errorf("%w: %d", ErrCollisionCount, c.CollisionCount)
	}
	sec, err := Sec(headerBits(c.Header))
	if err != nil {
		return netip.Addr{}, err
	}
	return Address(c.Prefix, InterfaceID(Hash1(c), sec)), nil
}

// NextCollision returns a copy of c with the collision count taken to the
// next value, for when duplicate address detection reports the address in
// use. After the third collision it refuses.
func NextCollision(c *Cert) (*Cert, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: nil certificate", ErrParams)
	}
	if c.CollisionCount >= MaxCollisionCount {
		return nil, fmt.Errorf("%w: collision count %d exhausted", ErrCollisionCount, c.CollisionCount)
	}
	n := *c
	n.CollisionCount++
	return &n, nil
}

func headerBits(h [HeaderSize]byte) uint32 {
	return uint32(h[72]) | uint32(h[73])<<8 | uint32(h[74])<<16 | uint32(h[75])<<24
}

// checkTxProof bounds a transaction Merkle path before go-sdk climbs it,
// then compares the root it reaches with the header's.
func checkTxProof(mp *transaction.MerklePath, txid chainhash.Hash, header [HeaderSize]byte) (err error) {
	if mp == nil || len(mp.Path) == 0 {
		return fmt.Errorf("%w: no proof", ErrTxProof)
	}
	if len(mp.Path) > MaxTxProofHeight {
		return fmt.Errorf("%w: height %d exceeds %d", ErrTxProof, len(mp.Path), MaxTxProofHeight)
	}
	for level, elems := range mp.Path {
		for _, e := range elems {
			if e == nil || (e.Hash == nil && (e.Duplicate == nil || !*e.Duplicate)) {
				return fmt.Errorf("%w: empty element at level %d", ErrTxProof, level)
			}
			// ComputeRoot sizes its climb from level 0's largest offset;
			// bounding every offset keeps it within MaxTxProofHeight.
			if bits.Len64(e.Offset) > MaxTxProofHeight-level {
				return fmt.Errorf("%w: offset %d at level %d out of range", ErrTxProof, e.Offset, level)
			}
		}
	}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: %v", ErrTxProof, r)
		}
	}()
	root, cerr := mp.ComputeRoot(&txid)
	if cerr != nil {
		return fmt.Errorf("%w: %v", ErrTxProof, cerr)
	}
	if !bytes.Equal(root[:], header[36:68]) {
		return fmt.Errorf("%w: the computed root differs from the header's", ErrTxProof)
	}
	return nil
}

// Verify checks that addr belongs to key under c, against p. In order,
// cheapest first where the order does not matter:
//
//  1. the collision count is 0 to 2;
//  2. addr is IPv6 and c.Prefix is its /64;
//  3. key is c's identity key;
//  4. the transaction parses within p's bound and holds exactly one
//     registration; its identity hash is SHA-256 of key and it registers
//     c.Prefix;
//  5. the registration is locked to key's registration key and signed by
//     it, and the certificate carries that key's signature over the
//     registration's outpoint (so a copy of the lock elsewhere certifies
//     nothing);
//  6. the Merkle path takes the transaction to the header's root;
//  7. the header is p.Chain's at the path's height;
//  8. the modifier proof reaches the registered modifier root;
//  9. the header's work meets p's rule for the sec addr carries;
//  10. Hash1 equals addr's interface identifier, ignoring sec, u and g;
//  11. with p.Spends, the registration output is unspent.
func Verify(ctx context.Context, addr netip.Addr, key *ec.PublicKey, c *Cert, p Params) error {
	if c == nil || key == nil {
		return fmt.Errorf("%w: nil certificate or key", ErrParams)
	}
	if p.Chain == nil {
		return fmt.Errorf("%w: no header source: a certificate means something only against a chain", ErrParams)
	}
	if _, err := p.RequiredZeroBits(0); err != nil {
		return err
	}
	// 1.
	if c.CollisionCount > MaxCollisionCount {
		return fmt.Errorf("%w: %d", ErrCollisionCount, c.CollisionCount)
	}
	// 2.
	if !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
		return fmt.Errorf("%w: %v is not an IPv6 address without a zone", ErrPrefix, addr)
	}
	a := addr.As16()
	if [PrefixSize]byte(a[:8]) != c.Prefix {
		return fmt.Errorf("%w: address %v is not under the certified prefix", ErrPrefix, addr)
	}
	// 3.
	if !bytes.Equal(key.Compressed(), c.PublicKey[:]) {
		return fmt.Errorf("%w", ErrKey)
	}
	// 4, 5.
	tx, err := guard.ParseTransaction(c.Tx, p.maxTxBytes())
	if err != nil {
		return fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	reg, vout, err := FindRegistration(tx)
	if err != nil {
		return err
	}
	if sha256.Sum256(c.PublicKey[:]) != reg.IdentityHash {
		return fmt.Errorf("%w: the registration names another identity", ErrKey)
	}
	if reg.Prefix != c.Prefix {
		return fmt.Errorf("%w: the registration names another prefix", ErrPrefix)
	}
	if err := reg.checkConsent(key); err != nil {
		return err
	}
	txid := chainhash.DoubleHashH(c.Tx)
	if !verifyOutpoint(c.Acceptance, reg.tagged.LockingKey, txid, vout) {
		return fmt.Errorf("%w: %s:%d", ErrAcceptance, txid, vout)
	}
	// 6.
	if err := checkTxProof(c.TxProof, txid, c.Header); err != nil {
		return err
	}
	// 7.
	height := c.TxProof.BlockHeight
	h, err := p.Chain.Header(ctx, height)
	if err != nil || h == nil {
		return fmt.Errorf("%w: no header at height %d: %v", ErrChain, height, err)
	}
	if !bytes.Equal(h.Bytes(), c.Header[:]) {
		return fmt.Errorf("%w: height %d holds another header", ErrChain, height)
	}
	// 8.
	if !VerifyModifierProof(c.Modifier, c.ModifierProof, reg.ModifierRoot) {
		return fmt.Errorf("%w: index %d of %d", ErrModifierProof, c.ModifierProof.Index, c.ModifierProof.Size)
	}
	// 9.
	if err := CheckWork(c.Header, AddressSec(addr), p); err != nil {
		return err
	}
	// 10.
	hash1 := Hash1(c)
	if a[8]&hashBits != hash1[0]&hashBits || [7]byte(a[9:16]) != [7]byte(hash1[1:8]) {
		return fmt.Errorf("%w: %v", ErrMismatch, addr)
	}
	// 11.
	if p.Spends != nil {
		by, err := p.Spends.Spender(ctx, txid.String(), vout)
		if err != nil {
			return fmt.Errorf("%w for %s:%d: %v", ErrSpendView, txid, vout, err)
		}
		if by != "" {
			return fmt.Errorf("%w: %s:%d spent by %s", ErrWithdrawn, txid, vout, by)
		}
	}
	return nil
}
