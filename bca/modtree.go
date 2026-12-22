package bca

import (
	"crypto/sha256"
	"fmt"
	"io"
	"math/bits"

	"github.com/lightwebinc/bcommon/commit"
)

// ModifierSize is the modifier's length: 128 bits.
const ModifierSize = 16

// MaxModifiers is Nmax, the most modifiers one registration commits to.
const MaxModifiers = 32

// MaxModifierProofHeight is log2(Nmax): the longest modifier inclusion path.
const MaxModifierProofHeight = 5

// Modifier is one 128-bit random BCA modifier.
type Modifier [ModifierSize]byte

// The modifier tree uses RFC 6962 (Certificate Transparency) domain-separated
// hashing: leaf = SHA-256(0x00 || modifier), node = SHA-256(0x01 || left ||
// right), and the tree over n leaves splits at the largest power of two below
// n. The paper does not specify the modifier tree's hashing; this is our
// choice. Domain separation means a leaf can never be presented as an inner
// node (or the reverse), and the RFC 6962 shape needs no padding for n that
// is not a power of two.
//
// The node hash is commit.NodeHash. The leaf hash is this package's own: a
// modifier is 16 bytes, and commit.LeafHash hashes 32-byte leaves. The proof
// is RFC 9162's index form, where commit.Path carries a side per step.
const leafPrefix = 0x00

func leafHash(m Modifier) [32]byte {
	var b [1 + ModifierSize]byte
	b[0] = leafPrefix
	copy(b[1:], m[:])
	return sha256.Sum256(b[:])
}

func nodeHash(l, r [32]byte) [32]byte { return commit.NodeHash(l, r) }

// split is the largest power of two strictly less than n (n >= 2).
func split(n int) int { return 1 << (bits.Len(uint(n-1)) - 1) }

func mth(leaves [][32]byte) [32]byte {
	if len(leaves) == 1 {
		return leaves[0]
	}
	k := split(len(leaves))
	return nodeHash(mth(leaves[:k]), mth(leaves[k:]))
}

func auditPath(m int, leaves [][32]byte) [][32]byte {
	if len(leaves) == 1 {
		return nil
	}
	k := split(len(leaves))
	if m < k {
		return append(auditPath(m, leaves[:k]), mth(leaves[k:]))
	}
	return append(auditPath(m-k, leaves[k:]), mth(leaves[:k]))
}

// ModifierProof is the inclusion proof of one modifier in a committed
// modifier tree: the leaf index, the tree size and the RFC 6962 audit path
// (leaf to root).
type ModifierProof struct {
	Index uint8
	Size  uint8
	Path  [][32]byte
}

// VerifyModifierProof reports whether m sits at p.Index in the tree of p.Size
// leaves whose root is root. It is RFC 9162 section 2.1.3.2, with the size
// bounded by Nmax and the path by log2(Nmax).
func VerifyModifierProof(m Modifier, p ModifierProof, root [32]byte) bool {
	if p.Size < 1 || p.Size > MaxModifiers || p.Index >= p.Size || len(p.Path) > MaxModifierProofHeight {
		return false
	}
	fn, sn := uint(p.Index), uint(p.Size-1)
	r := leafHash(m)
	for _, sib := range p.Path {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = nodeHash(sib, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = nodeHash(r, sib)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && r == root
}

// ModifierTree is a publisher's committed set of 1 to Nmax modifiers.
type ModifierTree struct {
	mods   []Modifier
	leaves [][32]byte
	root   [32]byte
}

// NewModifierTree commits to mods (1 to MaxModifiers of them, no duplicates,
// since a duplicate would only repeat an address).
func NewModifierTree(mods []Modifier) (*ModifierTree, error) {
	if len(mods) < 1 || len(mods) > MaxModifiers {
		return nil, fmt.Errorf("%w: %d modifiers, want 1 to %d", ErrParams, len(mods), MaxModifiers)
	}
	seen := make(map[Modifier]struct{}, len(mods))
	t := &ModifierTree{mods: append([]Modifier(nil), mods...), leaves: make([][32]byte, len(mods))}
	for i, m := range t.mods {
		if _, dup := seen[m]; dup {
			return nil, fmt.Errorf("%w: duplicate modifier at %d", ErrParams, i)
		}
		seen[m] = struct{}{}
		t.leaves[i] = leafHash(m)
	}
	t.root = mth(t.leaves)
	return t, nil
}

// GenerateModifiers draws n random modifiers from r (crypto/rand.Reader
// outside tests) and commits to them.
func GenerateModifiers(r io.Reader, n int) (*ModifierTree, error) {
	if n < 1 || n > MaxModifiers {
		return nil, fmt.Errorf("%w: %d modifiers, want 1 to %d", ErrParams, n, MaxModifiers)
	}
	mods := make([]Modifier, n)
	for i := range mods {
		if _, err := io.ReadFull(r, mods[i][:]); err != nil {
			return nil, fmt.Errorf("bca: read modifier: %w", err)
		}
	}
	return NewModifierTree(mods)
}

// Len is the number of committed modifiers.
func (t *ModifierTree) Len() int { return len(t.mods) }

// Root is the committed modifier root the registration output carries.
func (t *ModifierTree) Root() [32]byte { return t.root }

// Modifier returns modifier i.
func (t *ModifierTree) Modifier(i int) Modifier { return t.mods[i] }

// Proof returns the inclusion proof of modifier i.
func (t *ModifierTree) Proof(i int) (ModifierProof, error) {
	if i < 0 || i >= len(t.mods) {
		return ModifierProof{}, fmt.Errorf("%w: modifier index %d of %d", ErrParams, i, len(t.mods))
	}
	return ModifierProof{Index: uint8(i), Size: uint8(len(t.mods)), Path: auditPath(i, t.leaves)}, nil
}
