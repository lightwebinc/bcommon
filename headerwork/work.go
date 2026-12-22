// Package headerwork is a block header's proof of work, read and made, and
// a store of headers for a program that is handed the headers it trusts:
// the leading zero bits of a header's hash, a compact target expanded, a
// hash measured against a target, a header's nonce and timestamp searched
// until its hash meets one (Grind, GrindTarget), and Store, a chain tracker
// over the roots and headers of a file (Load).
//
// The searches are for a lab's chain and for work an application asks of
// its own users at a difficulty it sets. Nothing here follows a chain: a
// Store trusts what it is given, and the one who fills it answers for that.
package headerwork

import (
	"context"
	"crypto/sha256"
	"encoding"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsv-blockchain/go-sdk/block"
	"github.com/bsv-blockchain/go-sdk/chainhash"
)

// GrindChunkBits is log2 of the nonces in one unit of GrindTarget's search: a
// worker takes 2^GrindChunkBits consecutive nonces at one timestamp at a
// time.
const GrindChunkBits = 22

// MaxGrindTimestamps bounds how far GrindTarget advances the timestamp past
// the header's own: 2^16 timestamps of 2^32 nonces each is 2^48 hashes, far
// beyond any target worth asking for.
const MaxGrindTimestamps = 1 << 16

// MaxGrindWorkers bounds the goroutines of one GrindTarget search; a larger
// request is cut to it.
const MaxGrindWorkers = 1024

// GrindResult reports a GrindTarget search.
type GrindResult struct {
	// Index is the position of the winning header in the search order,
	// counting from 1: the hashes one sequential worker would have tried.
	// It depends only on the header's fixed fields and the target.
	Index uint64
	// Hashes is the hashes the workers actually tried: at least Index, and
	// more when workers had started chunks past the winner.
	Hashes uint64
	// Workers is the number of goroutines that searched.
	Workers int
	// Elapsed is the wall time of the search.
	Elapsed time.Duration
}

// Rate is the workers' combined hashes per second.
func (r GrindResult) Rate() float64 {
	if r.Elapsed <= 0 {
		return 0
	}
	return float64(r.Hashes) / r.Elapsed.Seconds()
}

// MeetsTarget reports whether h, read as the proof-of-work number (display
// order, the last byte of the internal order first), is at most target.
func MeetsTarget(h chainhash.Hash, target *big.Int) bool {
	if target == nil || target.Sign() <= 0 {
		return false
	}
	if target.BitLen() > 256 {
		return true
	}
	var t [32]byte
	target.FillBytes(t[:])
	return meets(&h, &t)
}

// meets compares the hash, most significant byte first, with a big-endian
// target.
func meets(h *chainhash.Hash, t *[32]byte) bool {
	for i := 0; i < 32; i++ {
		a, b := h[31-i], t[i]
		if a != b {
			return a < b
		}
	}
	return true
}

// GrindTarget searches h's nonce and timestamp for a header whose hash, read
// as the proof-of-work number, is at most target, and sets h's Nonce and
// Timestamp to the first one found in search order. Version, PrevHash,
// MerkleRoot and Bits are not changed, so the header still commits to its
// block's Merkle root.
//
// The search order is timestamp h.Timestamp with nonces 0 to 2^32-1, then
// the next timestamp, and so on (at most MaxGrindTimestamps of them; a
// timestamp past the largest wraps to zero). The header's own nonce is not
// where the search starts: it starts at nonce 0. It is
// cut into chunks of 2^GrindChunkBits nonces that workers goroutines (0
// means GOMAXPROCS) take in order. A worker that finds a match stops every
// chunk after its own; every chunk before it still runs to the end. The
// result is the earliest match in search order, so it is the same for any
// worker count: the header is a function of its fixed fields and the target.
//
// The header's first 64 bytes do not change during the search, so each
// worker hashes that block once and resumes from its state for every
// candidate.
func GrindTarget(ctx context.Context, h *block.Header, target *big.Int, workers int) (GrindResult, error) {
	return grindTarget(ctx, h, target, workers, GrindChunkBits, 32)
}

// grindTarget is GrindTarget with the chunk size and the nonces searched per
// timestamp (2^nonceBits, at most 2^32) as parameters, so a test can cross
// chunk and timestamp boundaries cheaply.
func grindTarget(ctx context.Context, h *block.Header, target *big.Int, workers int, chunkBits, nonceBits uint) (GrindResult, error) {
	if chunkBits > nonceBits || nonceBits > 32 {
		return GrindResult{}, errors.New("headerwork: grind chunk outside the nonce space")
	}
	if h == nil {
		return GrindResult{}, errors.New("headerwork: nil header")
	}
	if target == nil || target.Sign() <= 0 || target.BitLen() > 256 {
		return GrindResult{}, errors.New("headerwork: target outside (0, 2^256)")
	}
	if ctx == nil {
		return GrindResult{}, errors.New("headerwork: nil context")
	}
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	workers = min(workers, MaxGrindWorkers)
	var tgt [32]byte
	target.FillBytes(tgt[:])

	base := h.Bytes()
	first := sha256.New()
	first.Write(base[:64])
	mid, err := first.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		return GrindResult{}, fmt.Errorf("headerwork: sha256 midstate: %w", err)
	}

	chunksPerTimestamp := uint64(1) << (nonceBits - chunkBits)
	maxChunks := uint64(MaxGrindTimestamps) * chunksPerTimestamp
	chunkLen := uint64(1) << chunkBits
	var (
		next   atomic.Uint64 // the next chunk to hand out
		best   atomic.Uint64 // the lowest chunk holding a match; maxChunks for none
		hashes atomic.Uint64
		mu     sync.Mutex
		winTS  uint32
		winN   uint32
		winIdx = uint64(1<<64 - 1)
		wg     sync.WaitGroup
	)
	best.Store(maxChunks)
	start := time.Now()
	errs := make([]error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			d := sha256.New()
			un := d.(encoding.BinaryUnmarshaler)
			var tail [16]byte
			copy(tail[:], base[64:])
			var sum [32]byte
			var tried uint64
			defer func() { hashes.Add(tried) }()
			for {
				k := next.Add(1) - 1
				if k >= maxChunks || k >= best.Load() {
					return
				}
				if ctx.Err() != nil {
					errs[w] = ctx.Err()
					return
				}
				ts := h.Timestamp + uint32(k/chunksPerTimestamp)
				n0 := uint32(k%chunksPerTimestamp) << chunkBits
				binary.LittleEndian.PutUint32(tail[4:], ts)
				for i := uint64(0); i < chunkLen; i++ {
					// Every 2^16 candidates, give up a chunk that a match in an
					// earlier chunk has made pointless, or a canceled search.
					if i&0xffff == 0 && i != 0 {
						if k > best.Load() {
							break
						}
						if err := ctx.Err(); err != nil {
							errs[w] = err
							return
						}
					}
					n := n0 + uint32(i)
					binary.LittleEndian.PutUint32(tail[12:], n)
					if err := un.UnmarshalBinary(mid); err != nil {
						errs[w] = err
						return
					}
					d.Write(tail[:])
					d.Sum(sum[:0])
					hash := chainhash.Hash(sha256.Sum256(sum[:]))
					tried++
					if !meets(&hash, &tgt) {
						continue
					}
					idx := k<<chunkBits + i + 1
					mu.Lock()
					if idx < winIdx {
						winIdx, winTS, winN = idx, ts, n
					}
					mu.Unlock()
					for {
						b := best.Load()
						if k >= b || best.CompareAndSwap(b, k) {
							break
						}
					}
					break
				}
			}
		}(w)
	}
	wg.Wait()
	res := GrindResult{Hashes: hashes.Load(), Workers: workers, Elapsed: time.Since(start)}
	// A worker that stopped early may have left a chunk before the winner
	// unsearched, so any error voids the result.
	for _, err := range errs {
		if err != nil {
			return res, fmt.Errorf("headerwork: grind: %w", err)
		}
	}
	if winIdx == 1<<64-1 {
		return res, fmt.Errorf("headerwork: grind: no header within %d timestamps", MaxGrindTimestamps)
	}
	res.Index = winIdx
	h.Timestamp, h.Nonce = winTS, winN
	return res, nil
}

// DifficultyOneBits is the compact target of Bitcoin difficulty 1: target
// 0x00000000ffff0000...0000, so a header meeting it has at least 32 leading
// zero bits.
const DifficultyOneBits uint32 = 0x1d00ffff

// TargetFromBits expands a compact nBits to its target the Bitcoin way. A
// negative, zero or over-256-bit target is an error.
func TargetFromBits(nBits uint32) (*big.Int, error) {
	if nBits&0x00800000 != 0 {
		return nil, fmt.Errorf("headerwork: negative compact target %#08x", nBits)
	}
	exp := nBits >> 24
	t := new(big.Int).SetUint64(uint64(nBits & 0x007fffff))
	if exp <= 3 {
		t.Rsh(t, uint(8*(3-exp)))
	} else {
		t.Lsh(t, uint(8*(exp-3)))
	}
	if t.Sign() == 0 || t.BitLen() > 256 {
		return nil, fmt.Errorf("headerwork: compact target %#08x out of range", nBits)
	}
	return t, nil
}

// LeadingZeroBits counts the leading zero bits of a block hash read as the
// proof-of-work number, that is in display order (the last byte of the
// internal order first), as a difficulty target compares it.
func LeadingZeroBits(h chainhash.Hash) int {
	n := 0
	for i := len(h) - 1; i >= 0; i-- {
		b := h[i]
		if b == 0 {
			n += 8
			continue
		}
		for mask := byte(0x80); mask != 0 && b&mask == 0; mask >>= 1 {
			n++
		}
		return n
	}
	return n
}

// MaxGrindBits bounds Grind so a caller cannot ask for a search that never ends
// in practice.
const MaxGrindBits = 40

// Grind increments h's nonce (and, when the nonce wraps, its timestamp) until
// the double SHA-256 of the header has at least minBits leading zero bits. It
// returns the number of hashes tried. It starts from the header's own nonce,
// runs on the calling goroutine and cannot be canceled: it is for a few
// bits. GrindTarget is the search for real work.
func Grind(h *block.Header, minBits int) (uint64, error) {
	if h == nil {
		return 0, errors.New("headerwork: nil header")
	}
	if minBits < 0 || minBits > MaxGrindBits {
		return 0, fmt.Errorf("headerwork: grind bits %d outside [0, %d]", minBits, MaxGrindBits)
	}
	buf := h.Bytes()
	var tries uint64
	for {
		binary.LittleEndian.PutUint32(buf[76:], h.Nonce)
		binary.LittleEndian.PutUint32(buf[68:], h.Timestamp)
		first := sha256.Sum256(buf)
		hash := chainhash.Hash(sha256.Sum256(first[:]))
		tries++
		if LeadingZeroBits(hash) >= minBits {
			return tries, nil
		}
		h.Nonce++
		if h.Nonce == 0 {
			h.Timestamp++
		}
	}
}
