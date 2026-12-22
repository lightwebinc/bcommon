package bca

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/lightwebinc/bcommon/guard"
)

// Magic is the certificate encoding's first four bytes: "cac" and version 2.
// Version 1 carried no acceptance and is not read.
var Magic = [4]byte{'c', 'a', 'c', 0x02}

// MarshalBinary is c's one encoding (see the package documentation).
func (c *Cert) MarshalBinary() ([]byte, error) {
	if c == nil || c.TxProof == nil {
		return nil, fmt.Errorf("%w: nil certificate or transaction proof", ErrParams)
	}
	// Write only what UnmarshalBinary reads back.
	if c.CollisionCount > MaxCollisionCount {
		return nil, fmt.Errorf("%w: collision count %d", ErrParams, c.CollisionCount)
	}
	if _, err := guard.ParsePubKey(c.PublicKey[:]); err != nil {
		return nil, fmt.Errorf("%w: identity key: %v", ErrParams, err)
	}
	if len(c.Tx) > DefaultMaxTxBytes {
		return nil, fmt.Errorf("%w: transaction of %d bytes", ErrParams, len(c.Tx))
	}
	p := c.ModifierProof
	if p.Size < 1 || p.Size > MaxModifiers || p.Index >= p.Size || len(p.Path) > MaxModifierProofHeight {
		return nil, fmt.Errorf("%w: modifier proof index %d of %d, %d steps", ErrParams, p.Index, p.Size, len(p.Path))
	}
	proof := c.TxProof.Bytes()
	if len(proof) > maxTxProofBytes {
		return nil, fmt.Errorf("%w: transaction proof of %d bytes", ErrParams, len(proof))
	}
	if !canonicalSignature(c.Acceptance) {
		return nil, fmt.Errorf("%w: acceptance of %d bytes is not a canonical signature", ErrParams, len(c.Acceptance))
	}
	b := make([]byte, 0, len(Magic)+ModifierSize+PublicKeySize+PrefixSize+1+HeaderSize+18+len(c.Tx)+len(proof)+3+32*len(p.Path))
	b = append(b, Magic[:]...)
	b = append(b, c.Modifier[:]...)
	b = append(b, c.PublicKey[:]...)
	b = append(b, c.Prefix[:]...)
	b = append(b, c.CollisionCount)
	b = append(b, c.Header[:]...)
	b = appendVarInt(b, uint64(len(c.Tx)))
	b = append(b, c.Tx...)
	b = appendVarInt(b, uint64(len(proof)))
	b = append(b, proof...)
	b = append(b, p.Index, p.Size, byte(len(p.Path)))
	for _, h := range p.Path {
		b = append(b, h[:]...)
	}
	b = append(b, byte(len(c.Acceptance)))
	b = append(b, c.Acceptance...)
	return b, nil
}

// UnmarshalBinary reads one encoding, strictly: every length bounded,
// minimal VarInts, the transaction within DefaultMaxTxBytes, a proof that
// guard parses, and nothing after the last field. It checks no signature,
// proof or work: Verify does.
func (c *Cert) UnmarshalBinary(b []byte) error {
	return c.unmarshal(b, DefaultMaxTxBytes)
}

// ParseCert is UnmarshalBinary with the transaction bounded by maxTxBytes
// (0 means DefaultMaxTxBytes), for a checker with a tighter bound.
func ParseCert(b []byte, maxTxBytes int) (*Cert, error) {
	if maxTxBytes <= 0 {
		maxTxBytes = DefaultMaxTxBytes
	}
	c := new(Cert)
	if err := c.unmarshal(b, maxTxBytes); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Cert) unmarshal(b []byte, maxTx int) error {
	r := reader{b: b}
	var n Cert
	if m, ok := r.take(len(Magic)); !ok || [4]byte(m) != Magic {
		return fmt.Errorf("%w: not a version 2 certificate", ErrEncoding)
	}
	fixed, ok := r.take(ModifierSize + PublicKeySize + PrefixSize + 1 + HeaderSize)
	if !ok {
		return fmt.Errorf("%w: short", ErrEncoding)
	}
	n.Modifier = Modifier(fixed[:ModifierSize])
	fixed = fixed[ModifierSize:]
	n.PublicKey = [PublicKeySize]byte(fixed[:PublicKeySize])
	fixed = fixed[PublicKeySize:]
	if _, err := guard.ParsePubKey(n.PublicKey[:]); err != nil {
		return fmt.Errorf("%w: identity key: %v", ErrEncoding, err)
	}
	n.Prefix = [PrefixSize]byte(fixed[:PrefixSize])
	n.CollisionCount = fixed[PrefixSize]
	if n.CollisionCount > MaxCollisionCount {
		return fmt.Errorf("%w: collision count %d", ErrEncoding, n.CollisionCount)
	}
	n.Header = [HeaderSize]byte(fixed[PrefixSize+1:])
	tx, ok := r.sized(maxTx)
	if !ok {
		return fmt.Errorf("%w: transaction length", ErrEncoding)
	}
	n.Tx = append([]byte(nil), tx...)
	proof, ok := r.sized(maxTxProofBytes)
	if !ok {
		return fmt.Errorf("%w: transaction proof length", ErrEncoding)
	}
	mp, err := guard.ParseBUMP(proof, maxTxProofBytes)
	if err != nil {
		return fmt.Errorf("%w: transaction proof: %v", ErrEncoding, err)
	}
	if !bytes.Equal(mp.Bytes(), proof) {
		return fmt.Errorf("%w: the transaction proof is not written the one way", ErrEncoding)
	}
	n.TxProof = mp
	head, ok := r.take(3)
	if !ok {
		return fmt.Errorf("%w: modifier proof", ErrEncoding)
	}
	n.ModifierProof.Index, n.ModifierProof.Size = head[0], head[1]
	steps := int(head[2])
	if n.ModifierProof.Size < 1 || n.ModifierProof.Size > MaxModifiers || n.ModifierProof.Index >= n.ModifierProof.Size || steps > MaxModifierProofHeight {
		return fmt.Errorf("%w: modifier proof index %d of %d, %d steps", ErrEncoding, head[0], head[1], steps)
	}
	if steps > 0 {
		n.ModifierProof.Path = make([][32]byte, steps)
		for i := range n.ModifierProof.Path {
			h, ok := r.take(32)
			if !ok {
				return fmt.Errorf("%w: modifier proof step %d", ErrEncoding, i)
			}
			n.ModifierProof.Path[i] = [32]byte(h)
		}
	}
	sl, ok := r.take(1)
	if !ok {
		return fmt.Errorf("%w: acceptance length", ErrEncoding)
	}
	sig, ok := r.take(int(sl[0]))
	if !ok || !canonicalSignature(sig) {
		return fmt.Errorf("%w: the acceptance is not a canonical signature", ErrEncoding)
	}
	n.Acceptance = append([]byte(nil), sig...)
	if r.left() != 0 {
		return fmt.Errorf("%w: %d bytes after the last field", ErrEncoding, r.left())
	}
	*c = n
	return nil
}

type reader struct {
	b   []byte
	off int
}

func (r *reader) left() int { return len(r.b) - r.off }

func (r *reader) take(n int) ([]byte, bool) {
	if n < 0 || n > r.left() {
		return nil, false
	}
	s := r.b[r.off : r.off+n]
	r.off += n
	return s, true
}

// sized reads a minimal VarInt length of at most limit, then that many bytes.
func (r *reader) sized(limit int) ([]byte, bool) {
	first, ok := r.take(1)
	if !ok {
		return nil, false
	}
	var n uint64
	switch first[0] {
	case 0xfd:
		b, ok := r.take(2)
		if !ok {
			return nil, false
		}
		n = uint64(binary.LittleEndian.Uint16(b))
		if n < 0xfd {
			return nil, false
		}
	case 0xfe:
		b, ok := r.take(4)
		if !ok {
			return nil, false
		}
		n = uint64(binary.LittleEndian.Uint32(b))
		if n <= 0xffff {
			return nil, false
		}
	case 0xff:
		return nil, false // no bound here reaches 2^32
	default:
		n = uint64(first[0])
	}
	if n > uint64(limit) { //nolint:gosec // limit is a positive bound
		return nil, false
	}
	return r.take(int(n)) //nolint:gosec // bounded by limit just above
}

func appendVarInt(b []byte, n uint64) []byte {
	switch {
	case n < 0xfd:
		return append(b, byte(n))
	case n <= 0xffff:
		return binary.LittleEndian.AppendUint16(append(b, 0xfd), uint16(n))
	case n <= 0xffffffff:
		return binary.LittleEndian.AppendUint32(append(b, 0xfe), uint32(n))
	default:
		return binary.LittleEndian.AppendUint64(append(b, 0xff), n)
	}
}
