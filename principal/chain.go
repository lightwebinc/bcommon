package principal

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"unicode/utf8"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bcommon/contextkey"
)

// Origin names an organization within its hall: the outpoint its first
// token spent, txid then index, 36 bytes, as borg's records carry it.
type Origin [36]byte

// String is the 36 bytes in hex.
func (o Origin) String() string { return hex.EncodeToString(o[:]) }

// ParseOrigin reads String's form.
func ParseOrigin(s string) (Origin, error) {
	var o Origin
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(o) {
		return o, fmt.Errorf("principal: not an origin: %q", s)
	}
	copy(o[:], b)
	return o, nil
}

// Candidate is one chain under the principal's key in its hall, as borg's
// reader sees it.
type Candidate struct {
	Origin Origin
	// Members and Tokens measure its state: grants, then tokens.
	Members, Tokens int
	// Closed is a chain whose latest root token names no signers and
	// leaves every set empty.
	Closed bool
	// FirstUse is a chain with its seq 0 token, one device's grant and the
	// index group, and nothing else: no pages, no other member, no policy.
	FirstUse bool
	// Depth is the confirmations of its seq 0 token.
	Depth uint32
	// HasDevice says whether the asking device's key is a signer in it.
	HasDevice bool
}

// Answer is what hosts said about the chains under a key.
type Answer struct {
	Candidates []Candidate
	// Hosts is how many hosts answered alike. Fewer than MinHosts is no
	// answer: "none" from one host proves nothing.
	Hosts int
}

// MinHosts is the hosts asked before "none" is believed enough to mint.
const MinHosts = 2

// Mint is what a new organization of one is made from.
type Mint struct {
	Hall     string
	Root     *contextkey.Key
	Recovery *ec.PublicKey
	Device   *ec.PublicKey
}

// Chain is what this package needs of borg. borg's client implements it:
// the record bytes, signing, hosts and spending are borg's.
type Chain interface {
	// Origins asks hosts for the chains under root in hall.
	Origins(ctx context.Context, hall string, root *ec.PublicKey, device *ec.PublicKey) (Answer, error)
	// Mint makes the chain tree, the seq 0 token (opaque, the recovery
	// key, the device as its one signer with DevicePermissions, quorum
	// 1), a grant to the device and the index group of the device and the
	// custody key.
	Mint(ctx context.Context, m Mint) (Origin, error)
	// Admit names device a signer with DevicePermissions, grants it and
	// adds it to the index group, under the root.
	Admit(ctx context.Context, hall string, origin Origin, root *contextkey.Key, device *ec.PublicKey) error
	// Close spends a chain to a root token with no signers and every set
	// empty.
	Close(ctx context.Context, hall string, origin Origin, root *contextkey.Key) error
	// Position is the device's place among the chain's signers, from 0,
	// or false when it is not one.
	Position(ctx context.Context, hall string, origin Origin, device *ec.PublicKey) (int, bool, error)
	// Commit seals entries into pages (union semantics: it may append a
	// page or repack) and commits them in one token, signed by device.
	Commit(ctx context.Context, hall string, origin Origin, device *ec.PrivateKey, entries []Entry) error
	// Root is the root key of an organization, for a paired device's
	// member key.
	Root(ctx context.Context, hall string, origin Origin) (*ec.PublicKey, error)
	// Height is the chain tip.
	Height(ctx context.Context) (uint32, error)
}

// DevicePermissions are what a device key holds: enough to keep the index
// and to put a stolen device out, nothing that admits anyone. The index
// group's permission is borg/group/<the index group>, which only borg
// knows; Mint and Admit add it.
var DevicePermissions = []string{"borg/drop/signer", "borg/index/page", "borg/revoke/grant"}

// Entry is one unit in the sealed index.
type Entry struct {
	App   string `json:"app"`
	Unit  string `json:"unit"`
	Key   []byte `json:"key"`
	Label string `json:"label"`
	Added uint64 `json:"added"`
}

// ErrEntry is an entry outside the index's bounds.
var ErrEntry = errors.New("principal: not an index entry")

// Check holds an entry to the bounds of the page record.
func (e Entry) Check() error {
	switch {
	case len(e.App) < 1 || len(e.App) > 16 || !utf8.ValidString(e.App):
		return fmt.Errorf("%w: app of %d bytes; 1 to 16", ErrEntry, len(e.App))
	case len(e.Unit) < 1 || len(e.Unit) > 128 || !utf8.ValidString(e.Unit):
		return fmt.Errorf("%w: unit of %d bytes; 1 to 128", ErrEntry, len(e.Unit))
	case len(e.Label) < 1 || len(e.Label) > 128:
		return fmt.Errorf("%w: label of %d bytes; 1 to 128", ErrEntry, len(e.Label))
	case len(e.Key) != 33:
		return fmt.Errorf("%w: key of %d bytes; 33", ErrEntry, len(e.Key))
	}
	if err := contextkey.Check(e.Label); err != nil {
		return fmt.Errorf("%w: %v", ErrEntry, err)
	}
	if _, err := ec.PublicKeyFromBytes(e.Key); err != nil {
		return fmt.Errorf("%w: key: %v", ErrEntry, err)
	}
	return nil
}

// more orders chains by state: members, then tokens, then the lower origin.
// The origin is the tie-break, so every device ranks the same chains alike.
func more(a, b Candidate) bool {
	if a.Members != b.Members {
		return a.Members > b.Members
	}
	if a.Tokens != b.Tokens {
		return a.Tokens > b.Tokens
	}
	return bytes.Compare(a.Origin[:], b.Origin[:]) < 0
}

// Best is the open chain with the most state, or false when every one is
// closed.
func Best(cs []Candidate) (Candidate, bool) {
	var best Candidate
	found := false
	for _, c := range cs {
		if c.Closed {
			continue
		}
		if !found || more(c, best) {
			best, found = c, true
		}
	}
	return best, found
}

// FirstUseDepth is the depth a first-use chain's seq 0 token must reach
// before it is closed in favor of another.
const FirstUseDepth = 6

// Closable lists the chains this package may close by itself: open, in
// first-use state, seq 0 at least FirstUseDepth deep, and ranked below the
// best open chain. Anything else is closed only by the person.
func Closable(cs []Candidate) []Candidate {
	best, ok := Best(cs)
	if !ok {
		return nil
	}
	var out []Candidate
	for _, c := range cs {
		if c.Closed || c.Origin == best.Origin || !c.FirstUse || c.Depth < FirstUseDepth {
			continue
		}
		out = append(out, c)
	}
	return out
}
