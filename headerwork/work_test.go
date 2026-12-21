package headerwork

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
)

// zeroBitsTarget is the largest target whose matches have n leading zero
// bits: 2^(256-n) - 1.
func zeroBitsTarget(n int) *big.Int {
	t := new(big.Int).Lsh(big.NewInt(1), uint(256-n))
	return t.Sub(t, big.NewInt(1))
}

// sequentialIndex walks GrindTarget's search order one hash at a time and
// returns the first match's position (from 1).
func sequentialIndex(t *testing.T, root chainhash.Hash, ts uint32, target *big.Int) uint64 {
	t.Helper()
	h := NewHeader(chainhash.Hash{}, root, ts)
	buf := h.Bytes()
	for idx := uint64(1); idx < 1<<32; idx++ {
		n := uint32(idx - 1)
		binary.LittleEndian.PutUint32(buf[76:], n)
		first := sha256.Sum256(buf)
		if MeetsTarget(chainhash.Hash(sha256.Sum256(first[:])), target) {
			return idx
		}
	}
	t.Fatal("no match in the first timestamp")
	return 0
}

func TestGrindTargetDeterministic(t *testing.T) {
	ctx := context.Background()
	root := chainhash.DoubleHashH([]byte("grind target root"))
	target := zeroBitsTarget(14)
	want := sequentialIndex(t, root, 1_790_000_000, target)
	var first *uint32
	for _, workers := range []int{1, 3, 16} {
		h := NewHeader(chainhash.Hash{}, root, 1_790_000_000)
		res, err := GrindTarget(ctx, h, target, workers)
		if err != nil {
			t.Fatal(err)
		}
		if res.Index != want {
			t.Fatalf("%d workers: index %d, sequential search finds %d", workers, res.Index, want)
		}
		if !MeetsTarget(h.Hash(), target) || LeadingZeroBits(h.Hash()) < 14 {
			t.Fatalf("%d workers: %s does not meet the target", workers, h.Hash())
		}
		if h.MerkleRoot != root || h.Bits != HeaderBits || res.Hashes < res.Index {
			t.Fatalf("%d workers: header fields or hash count wrong: %+v", workers, res)
		}
		if first == nil {
			n := h.Nonce
			first = &n
		} else if h.Nonce != *first {
			t.Fatalf("%d workers: nonce %d, want %d", workers, h.Nonce, *first)
		}
	}
}

// Small chunks and a small nonce space per timestamp: the search crosses
// many chunk and timestamp boundaries and still finds the first match in
// search order, for any worker count.
func TestGrindTargetAcrossChunks(t *testing.T) {
	const chunkBits, nonceBits = 5, 9
	root := chainhash.DoubleHashH([]byte("across chunks"))
	target := zeroBitsTarget(13)
	// The reference: timestamps in order, 2^nonceBits nonces each.
	h := NewHeader(chainhash.Hash{}, root, 1_790_000_000)
	buf := h.Bytes()
	var want uint64
	for idx := uint64(1); want == 0; idx++ {
		binary.LittleEndian.PutUint32(buf[68:], h.Timestamp+uint32((idx-1)>>nonceBits))
		binary.LittleEndian.PutUint32(buf[76:], uint32((idx-1)&(1<<nonceBits-1)))
		first := sha256.Sum256(buf)
		if MeetsTarget(chainhash.Hash(sha256.Sum256(first[:])), target) {
			want = idx
		}
	}
	if want <= 4<<nonceBits {
		t.Fatalf("match at %d is too early to cross timestamps; pick another root", want)
	}
	for _, workers := range []int{1, 7, 32} {
		g := NewHeader(chainhash.Hash{}, root, 1_790_000_000)
		res, err := grindTarget(context.Background(), g, target, workers, chunkBits, nonceBits)
		if err != nil {
			t.Fatal(err)
		}
		if res.Index != want || !MeetsTarget(g.Hash(), target) {
			t.Fatalf("%d workers: index %d, want %d", workers, res.Index, want)
		}
		if g.Timestamp != h.Timestamp+uint32((want-1)>>nonceBits) || uint64(g.Nonce) != (want-1)&(1<<nonceBits-1) {
			t.Fatalf("%d workers: timestamp %d nonce %d", workers, g.Timestamp, g.Nonce)
		}
	}
}

func TestGrindTargetCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h := NewHeader(chainhash.Hash{}, chainhash.Hash{}, 0)
	if _, err := GrindTarget(ctx, h, zeroBitsTarget(64), 2); err == nil {
		t.Fatal("canceled grind returned a header")
	}
	if h.Nonce != 0 || h.Timestamp != 0 {
		t.Fatal("a canceled grind changed the header")
	}
	if _, err := GrindTarget(context.Background(), h, big.NewInt(0), 1); err == nil {
		t.Fatal("zero target accepted")
	}
	if _, err := GrindTarget(context.Background(), nil, zeroBitsTarget(1), 1); err == nil {
		t.Fatal("nil header accepted")
	}
	//nolint:staticcheck // a nil context is the case under test
	if _, err := GrindTarget(nil, h, zeroBitsTarget(1), 1); err == nil {
		t.Fatal("nil context accepted")
	}
	if _, err := Grind(nil, 1); err == nil {
		t.Fatal("Grind took a nil header")
	}
	// More workers than the bound are cut to it, and the result is the same.
	res, err := GrindTarget(context.Background(), h, zeroBitsTarget(4), MaxGrindWorkers+1000)
	if err != nil || res.Workers != MaxGrindWorkers || res.Index == 0 {
		t.Fatalf("workers past the bound: %+v %v", res, err)
	}
	g := NewHeader(chainhash.Hash{}, chainhash.Hash{}, 0)
	if one, err := GrindTarget(context.Background(), g, zeroBitsTarget(4), 1); err != nil || one.Index != res.Index || g.Nonce != h.Nonce {
		t.Fatalf("one worker found %+v, many found %+v", one, res)
	}
}

func TestTargetFromBits(t *testing.T) {
	one, err := TargetFromBits(DifficultyOneBits)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := new(big.Int).SetString("00000000ffff0000000000000000000000000000000000000000000000000000", 16)
	if one.Cmp(want) != 0 {
		t.Fatalf("difficulty 1 target %x", one)
	}
	for _, bad := range []uint32{0x1d800000, 0x00000000, 0x23ffffff} {
		if _, err := TargetFromBits(bad); err == nil {
			t.Fatalf("%#08x accepted", bad)
		}
	}
	// Bitcoin's genesis hash meets difficulty 1.
	g, _ := chainhash.NewHashFromHex("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
	if !MeetsTarget(*g, one) || MeetsTarget(*g, zeroBitsTarget(44)) {
		t.Fatal("genesis against difficulty 1")
	}
}

// BenchmarkGrindTarget is one worker's cost per candidate header.
func BenchmarkGrindTarget(b *testing.B) {
	root := chainhash.DoubleHashH([]byte("bench grind"))
	target := zeroBitsTarget(20)
	var hashes uint64
	for i := 0; b.Loop(); i++ {
		h := NewHeader(chainhash.Hash{}, root, uint32(i))
		res, err := GrindTarget(context.Background(), h, target, 1)
		if err != nil {
			b.Fatal(err)
		}
		hashes += res.Hashes
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(hashes), "ns/hash")
}
