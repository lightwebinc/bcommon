package headerwork

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/bsv-blockchain/go-sdk/block"
	"github.com/bsv-blockchain/go-sdk/chainhash"
)

// HeaderBits is regtest's compact target, for the test headers.
const HeaderBits = 0x207fffff

// NewHeader is a test header over root.
func NewHeader(prev, root chainhash.Hash, timestamp uint32) *block.Header {
	return &block.Header{Version: 0x20000000, PrevHash: prev, MerkleRoot: root, Timestamp: timestamp, Bits: HeaderBits}
}

func TestGrind(t *testing.T) {
	root := chainhash.DoubleHashH([]byte("root"))
	for _, bits := range []int{8, 10, 12} {
		h := NewHeader(chainhash.Hash{}, root, 1_790_000_000)
		if _, err := Grind(h, bits); err != nil {
			t.Fatal(err)
		}
		if got := LeadingZeroBits(h.Hash()); got < bits {
			t.Fatalf("ground to %d bits, want %d", got, bits)
		}
		if h.MerkleRoot != root || len(h.Bytes()) != 80 {
			t.Fatal("grind changed the root or the header size")
		}
	}
	for _, bits := range []int{-1, MaxGrindBits + 1} {
		if _, err := Grind(NewHeader(chainhash.Hash{}, root, 0), bits); err == nil {
			t.Fatalf("grind to %d bits accepted", bits)
		}
	}
}

func TestLeadingZeroBits(t *testing.T) {
	var h chainhash.Hash
	if LeadingZeroBits(h) != 256 {
		t.Fatal("zero hash")
	}
	h[31] = 0x01
	if LeadingZeroBits(h) != 7 {
		t.Fatal("display order")
	}
	h[31], h[30] = 0, 0x40
	if LeadingZeroBits(h) != 9 {
		t.Fatal("second byte")
	}
}

// TestStore: a root or a whole header at a height answers for that height
// alone; the tip is the highest height given; a header comes back as a copy.
func TestStore(t *testing.T) {
	ctx := context.Background()
	s := NewStore()
	rootA, rootB := chainhash.DoubleHashH([]byte("a")), chainhash.DoubleHashH([]byte("b"))
	s.Register(7, rootA)
	hdr := NewHeader(chainhash.Hash{}, rootB, 5)
	s.RegisterHeader(9, hdr)
	hdr.Timestamp = 99 // the store kept its own copy
	for _, c := range []struct {
		root   *chainhash.Hash
		height uint32
		want   bool
	}{{&rootA, 7, true}, {&rootB, 9, true}, {&rootA, 9, false}, {&rootB, 7, false}, {&rootA, 8, false}, {nil, 7, false}} {
		if ok, err := s.IsValidRootForHeight(ctx, c.root, c.height); err != nil || ok != c.want {
			t.Fatalf("root at %d: %v %v, want %v", c.height, ok, err, c.want)
		}
	}
	if tip, _ := s.CurrentHeight(ctx); tip != 9 {
		t.Fatalf("tip %d", tip)
	}
	got, ok := s.Header(9)
	if !ok || got.Timestamp != 5 {
		t.Fatalf("header at 9: %+v %v", got, ok)
	}
	got.Timestamp = 1
	if again, _ := s.Header(9); again.Timestamp != 5 {
		t.Fatal("Header handed out the store's own header")
	}
	if _, ok := s.Header(7); ok {
		t.Fatal("a root line gave a header")
	}
	// Another root at a height that held a header: the header goes, and the
	// same root again keeps it.
	s.Register(9, rootB)
	if _, ok := s.Header(9); !ok {
		t.Fatal("the header's own root dropped it")
	}
	s.Register(9, rootA)
	if _, ok := s.Header(9); ok {
		t.Fatal("a header stayed under another root")
	}
	if ok, _ := s.IsValidRootForHeight(ctx, &rootA, 9); !ok {
		t.Fatal("the new root does not answer")
	}
	if tip, _ := s.CurrentHeight(ctx); tip != 9 {
		t.Fatalf("tip %d after a lower height", tip)
	}
}

// TestLoad: root lines and whole-header lines, comments and blanks; a bad
// line, a second line for a height and a missing file are refused.
func TestLoad(t *testing.T) {
	ctx := context.Background()
	root := chainhash.DoubleHashH([]byte("root"))
	hdr := NewHeader(chainhash.Hash{}, chainhash.DoubleHashH([]byte("other")), 3)
	write := func(body string) string {
		p := filepath.Join(t.TempDir(), "headers.txt")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := fmt.Sprintf("# lab headers\n\n10 %s\n  11 %s  \n", root, hex.EncodeToString(hdr.Bytes()))
	s, err := Load(write(good))
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.IsValidRootForHeight(ctx, &root, 10); !ok {
		t.Fatal("the root line was not taken")
	}
	if ok, _ := s.IsValidRootForHeight(ctx, &hdr.MerkleRoot, 11); !ok {
		t.Fatal("the header line did not give its root")
	}
	if h, ok := s.Header(11); !ok || h.Hash() != hdr.Hash() {
		t.Fatal("the header line did not give its header")
	}
	if tip, _ := s.CurrentHeight(ctx); tip != 11 {
		t.Fatalf("tip %d", tip)
	}
	for name, body := range map[string]string{
		"one field":      "10\n",
		"three fields":   "10 " + root.String() + " x\n",
		"bad height":     "ten " + root.String() + "\n",
		"height too big": "4294967296 " + root.String() + "\n",
		"short root":     "10 " + root.String()[:62] + "\n",
		"not hex":        "10 " + strings.Repeat("z", 64) + "\n",
		"bad header hex": "10 " + strings.Repeat("z", 160) + "\n",
		"height twice":   "10 " + root.String() + "\n10 " + root.String() + "\n",
	} {
		if _, err := Load(write(body)); err == nil {
			t.Fatalf("%s: loaded", name)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Fatal("a missing file loaded")
	}
	// A file past the bound is refused whole: no height of it is trusted.
	defer func(was int64) { maxHeadersFile = was }(maxHeadersFile)
	maxHeadersFile = int64(len(good))
	if _, err := Load(write(good)); err != nil {
		t.Fatalf("a file of exactly the bound: %v", err)
	}
	maxHeadersFile = int64(len(good)) - 1
	if st, err := Load(write(good)); err == nil || st != nil {
		t.Fatalf("a file past the bound loaded: %v", err)
	}
	// A stream has no size to read first: it is refused once it runs past
	// the bound, and taken when it ends on it.
	pipe := func(body string) string {
		p := filepath.Join(t.TempDir(), "fifo")
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Skip(err)
		}
		go func() {
			if f, err := os.OpenFile(p, os.O_WRONLY, 0); err == nil {
				_, _ = f.WriteString(body)
				_ = f.Close()
			}
		}()
		return p
	}
	if st, err := Load(pipe(good)); err == nil || st != nil {
		t.Fatalf("a stream past the bound loaded: %v", err)
	}
	maxHeadersFile = int64(len(good))
	if _, err := Load(pipe(good)); err != nil {
		t.Fatalf("a stream of exactly the bound: %v", err)
	}
	maxHeadersFile = 1 << 20
	long := "# " + strings.Repeat("x", 70<<10) + "\n10 " + root.String() + "\n"
	if _, err := Load(write(long)); err == nil || !strings.Contains(err.Error(), "headers.txt") {
		t.Fatalf("a line past the scanner's bound: %v", err)
	}
}
