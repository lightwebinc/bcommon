package bca

import (
	"context"
	"errors"
	"fmt"
	"math/big"

	"github.com/bsv-blockchain/go-sdk/block"
	"github.com/bsv-blockchain/go-sdk/chainhash"

	"github.com/lightwebinc/bcommon/headers"
	"github.com/lightwebinc/bcommon/headerwork"
)

// MaxSec is the largest sec three bits hold.
const MaxSec = 7

// Rule is the proof-of-work rule a checker applies to the header.
type Rule uint8

const (
	// RuleMainnet is the paper's rule: the leftmost 16 x (sec + 2) bits of
	// the header hash are zero, sec read from the address.
	RuleMainnet Rule = iota
	// RuleLab replaces 16 x (sec + 2) with Params.LabZeroBits, for a lab
	// chain whose headers carry regtest bits and a few ground zero bits,
	// which the paper's rule (32 zero bits even at sec 0) would refuse. An
	// address under it costs a registering transaction and nothing more.
	RuleLab
)

// SpendView answers who spent an output: the spending txid, or "" with a
// nil error only when it is unspent. postage's view (*nodeapi.Asset) is one.
type SpendView interface {
	Spender(ctx context.Context, txid string, vout uint32) (string, error)
}

// HeaderSource serves the header the checker's chain holds at a height.
type HeaderSource interface {
	Header(ctx context.Context, height uint32) (*block.Header, error)
}

// Params is a checker's policy.
type Params struct {
	// Rule is RuleMainnet unless a lab says otherwise.
	Rule Rule
	// LabZeroBits is RuleLab's least leading zero bit count (1 to 256).
	LabZeroBits int
	// Chain is the checker's own header source. Required.
	Chain HeaderSource
	// Spends, when set, refuses a registration whose output is spent.
	Spends SpendView
	// MaxTxBytes bounds the registering transaction; 0 means
	// DefaultMaxTxBytes.
	MaxTxBytes int
}

func (p Params) maxTxBytes() int {
	if p.MaxTxBytes > 0 {
		return p.MaxTxBytes
	}
	return DefaultMaxTxBytes
}

// Mainnet is the paper's rule against chain.
func Mainnet(chain HeaderSource) Params { return Params{Rule: RuleMainnet, Chain: chain} }

// Lab is the lab rule of zeroBits against chain.
func Lab(chain HeaderSource, zeroBits int) Params {
	return Params{Rule: RuleLab, LabZeroBits: zeroBits, Chain: chain}
}

// RequiredZeroBits is the leading zero bits p demands of a header hash for
// an address carrying sec.
func (p Params) RequiredZeroBits(sec uint8) (int, error) {
	if sec > MaxSec {
		return 0, fmt.Errorf("%w: sec %d", ErrParams, sec)
	}
	switch p.Rule {
	case RuleMainnet:
		return 16 * (int(sec) + 2), nil
	case RuleLab:
		if p.LabZeroBits < 1 || p.LabZeroBits > 256 {
			return 0, fmt.Errorf("%w: lab zero bits %d outside 1 to 256", ErrParams, p.LabZeroBits)
		}
		return p.LabZeroBits, nil
	default:
		return 0, fmt.Errorf("%w: rule %d", ErrParams, p.Rule)
	}
}

// CheckWork applies p's rule to a header for an address carrying sec.
func CheckWork(header [HeaderSize]byte, sec uint8, p Params) error {
	need, err := p.RequiredZeroBits(sec)
	if err != nil {
		return err
	}
	got := headerwork.LeadingZeroBits(chainhash.DoubleHashH(header[:]))
	if got < need {
		return fmt.Errorf("%w: %d, sec %d needs %d", ErrWork, got, sec, need)
	}
	return nil
}

var difficultyOne = func() *big.Int {
	t, err := headerwork.TargetFromBits(headerwork.DifficultyOneBits)
	if err != nil {
		panic(err)
	}
	return t
}()

// Sec is floor(log2(difficulty) / 16) clamped to 0 to 7, difficulty being
// the difficulty-one target over the target of nBits, computed exactly: the
// largest k with target1 >= target x 2^(16k). A difficulty of exactly 2^16
// is sec 1; anything below difficulty 1 is sec 0.
func Sec(nBits uint32) (uint8, error) {
	t, err := headerwork.TargetFromBits(nBits)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrWork, err)
	}
	var sec uint8
	s := new(big.Int)
	for k := uint8(1); k <= MaxSec; k++ {
		s.Lsh(t, uint(16*k))
		if difficultyOne.Cmp(s) < 0 {
			break
		}
		sec = k
	}
	return sec, nil
}

// ErrNoHeader is a header source that holds nothing at the height.
var ErrNoHeader = errors.New("bca: the header source holds no header at that height")

// FromClient is a HeaderSource over a bcommon header client (a header
// daemon such as bheaderd, chaintracks, WhatsOnChain): each header is read
// and checked by headers.Client.HeaderAt.
func FromClient(c *headers.Client) HeaderSource { return clientSource{c} }

type clientSource struct{ c *headers.Client }

func (s clientSource) Header(ctx context.Context, height uint32) (*block.Header, error) {
	if s.c == nil {
		return nil, ErrNoHeader
	}
	h, err := s.c.HeaderAt(ctx, height)
	if err != nil {
		return nil, err
	}
	b := &block.Header{
		Version:  int32(h.Version), //nolint:gosec // a header's version is four bytes as written
		PrevHash: h.Prev, MerkleRoot: h.MerkleRoot, Timestamp: h.Time, Bits: h.Bits, Nonce: h.Nonce,
	}
	if b.Hash() != h.Hash {
		return nil, fmt.Errorf("%w: the fields at height %d do not hash to the header's hash", ErrNoHeader, height)
	}
	return b, nil
}

// FromStore is a HeaderSource over headers held in memory (a headers file
// loaded by headerwork.Load, or a test's store).
func FromStore(s *headerwork.Store) HeaderSource { return storeSource{s} }

type storeSource struct{ s *headerwork.Store }

func (s storeSource) Header(_ context.Context, height uint32) (*block.Header, error) {
	if s.s == nil {
		return nil, ErrNoHeader
	}
	h, ok := s.s.Header(height)
	if !ok {
		return nil, fmt.Errorf("%w: %d", ErrNoHeader, height)
	}
	return h, nil
}
