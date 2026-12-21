package headerwork

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/bsv-blockchain/go-sdk/block"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
)

// Store maps heights to Merkle roots (and, when registered, headers). It
// implements go-sdk's chaintracker.ChainTracker. It is safe for concurrent use.
type Store struct {
	mu      sync.RWMutex
	roots   map[uint32]chainhash.Hash
	headers map[uint32]*block.Header
	tip     uint32
}

var _ chaintracker.ChainTracker = (*Store)(nil)

// NewStore returns an empty store.
func NewStore() *Store {
	return &Store{roots: map[uint32]chainhash.Hash{}, headers: map[uint32]*block.Header{}}
}

// Register records root as the Merkle root at height.
func (s *Store) Register(height uint32, root chainhash.Hash) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roots[height] = root
	if height > s.tip {
		s.tip = height
	}
}

// RegisterHeader records h at height, and its Merkle root with it.
func (s *Store) RegisterHeader(height uint32, h *block.Header) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := *h
	s.headers[height] = &c
	s.roots[height] = h.MerkleRoot
	if height > s.tip {
		s.tip = height
	}
}

// Header returns a copy of the header at height, if one was registered.
func (s *Store) Header(height uint32) (*block.Header, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	h, ok := s.headers[height]
	if !ok {
		return nil, false
	}
	c := *h
	return &c, true
}

// IsValidRootForHeight reports whether root is the registered root at height.
func (s *Store) IsValidRootForHeight(_ context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	if root == nil {
		return false, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.roots[height]
	return ok && r == *root, nil
}

// CurrentHeight returns the highest registered height.
func (s *Store) CurrentHeight(context.Context) (uint32, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tip, nil
}

// maxHeadersFile bounds a headers file.
const maxHeadersFile = 64 << 20

// Load reads "HEIGHT ROOT" lines (the root in the usual reversed hex
// of chainhash) or "HEIGHT HEADER" lines (the whole 80-byte header in wire
// order, 160 hex characters, which also registers its root) into a header
// store. Blank lines and lines starting with # are skipped. A second line
// for a height is refused: the store would keep the last root but, after a
// root line, the earlier whole header, trusting two blocks at one height.
func Load(path string) (*Store, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st := NewStore()
	seen := map[uint64]int{}
	sc := bufio.NewScanner(io.LimitReader(f, maxHeadersFile))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("%s:%d: want HEIGHT ROOT or HEIGHT HEADER", path, n)
		}
		h, err := strconv.ParseUint(fields[0], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: height: %w", path, n, err)
		}
		if first, dup := seen[h]; dup {
			return nil, fmt.Errorf("%s:%d: height %d already given on line %d", path, n, h, first)
		}
		seen[h] = n
		if len(fields[1]) == 2*block.HeaderSize {
			raw, err := hex.DecodeString(fields[1])
			if err != nil {
				return nil, fmt.Errorf("%s:%d: header: %w", path, n, err)
			}
			hdr, err := block.NewHeaderFromBytes(raw)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: header: %w", path, n, err)
			}
			st.RegisterHeader(uint32(h), hdr)
			continue
		}
		root, err := chainhash.NewHashFromHex(fields[1])
		if err != nil || len(fields[1]) != 64 {
			return nil, fmt.Errorf("%s:%d: root is not 64 hex characters (nor a header of %d)", path, n, 2*block.HeaderSize)
		}
		st.Register(uint32(h), *root)
	}
	return st, sc.Err()
}
