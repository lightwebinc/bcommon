package walletgate

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

// Decider decides whether a caller holds one permission. It is the seam
// for borg's enforce (an Enforcer's Allow with the caller key as the
// subject), whose signed receipt a Decision carries as Evidence, and for a
// gate's own Policy file. A Decider fails closed: an error is a refusal.
type Decider interface {
	Decide(ctx context.Context, caller *ec.PublicKey, permission string) (Decision, error)
}

// Decision is one answer of a Decider.
type Decision struct {
	Allow bool
	// Reason is a short label for a refusal.
	Reason string
	// Evidence is what the decision rested on, kept in the receipt: a
	// borg receipt's record, for one. Empty for a Policy.
	Evidence []byte
}

// Ceilings bounds what a caller's createAction calls spend. enforce decides
// permissions, not amounts, so the gate keeps the amounts itself.
type Ceilings interface {
	// Ceiling answers the most one call and one UTC day may spend; zero
	// allows no spend.
	Ceiling(caller *ec.PublicKey) (perCall, perDay uint64)
}

// Policy is a gate's own grants and ceilings, read from a JSON file:
//
//	{"callers": [{"key": "02…", "name": "web-1",
//	  "allow": ["wallet:getPublicKey:identity", "wallet:createSignature:1:bdns fund"],
//	  "spend_per_call": 10000, "spend_per_day": 1000000}]}
//
// A permission is granted only by being listed in full: there are no
// wildcards. A caller that is not listed is refused everything.
type Policy struct {
	callers map[string]caller
}

type caller struct {
	name   string
	allow  map[string]bool
	call   uint64
	perDay uint64
}

type policyFile struct {
	Callers []struct {
		Key          string   `json:"key"`
		Name         string   `json:"name"`
		Allow        []string `json:"allow"`
		SpendPerCall uint64   `json:"spend_per_call"`
		SpendPerDay  uint64   `json:"spend_per_day"`
	} `json:"callers"`
}

// MaxPolicy bounds a policy file.
const MaxPolicy = 1 << 20

// ReasonNotGranted is a Policy's refusal.
const ReasonNotGranted = "not granted"

// LoadPolicy reads a policy file. An unknown field, a key that is not a
// compressed public key, a caller listed twice, a permission that is not a
// wallet permission or that holds a wildcard, and a per-call ceiling above
// the per-day one are refused.
func LoadPolicy(path string) (*Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePolicy(raw)
}

// ParsePolicy reads a policy from its bytes; see LoadPolicy.
func ParsePolicy(raw []byte) (*Policy, error) {
	if len(raw) > MaxPolicy {
		return nil, errors.New("walletgate: policy too large")
	}
	var f policyFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("walletgate: policy: %w", err)
	}
	if dec.More() {
		return nil, errors.New("walletgate: policy: trailing data")
	}
	p := &Policy{callers: map[string]caller{}}
	for i, c := range f.Callers {
		b, err := hex.DecodeString(c.Key)
		if err != nil || len(b) != 33 {
			return nil, fmt.Errorf("walletgate: policy caller %d: key is not a compressed key", i)
		}
		k, err := ec.ParsePubKey(b)
		if err != nil {
			return nil, fmt.Errorf("walletgate: policy caller %d: %w", i, err)
		}
		id := hex.EncodeToString(k.Compressed())
		if _, dup := p.callers[id]; dup {
			return nil, fmt.Errorf("walletgate: policy lists caller %s twice", id)
		}
		if c.SpendPerCall > c.SpendPerDay {
			return nil, fmt.Errorf("walletgate: policy caller %s: spend_per_call is above spend_per_day", id)
		}
		e := caller{name: c.Name, allow: map[string]bool{}, call: c.SpendPerCall, perDay: c.SpendPerDay}
		for _, perm := range c.Allow {
			if !strings.HasPrefix(perm, "wallet:") || strings.Contains(perm, "*") || len(perm) > 1024 {
				return nil, fmt.Errorf("walletgate: policy caller %s: permission %q", id, perm)
			}
			e.allow[perm] = true
		}
		p.callers[id] = e
	}
	return p, nil
}

// Decide grants a permission listed for the caller.
func (p *Policy) Decide(_ context.Context, c *ec.PublicKey, permission string) (Decision, error) {
	if c == nil {
		return Decision{Reason: ReasonNotGranted}, nil
	}
	if e, ok := p.callers[hex.EncodeToString(c.Compressed())]; ok && e.allow[permission] {
		return Decision{Allow: true}, nil
	}
	return Decision{Reason: ReasonNotGranted}, nil
}

// Ceiling answers a caller's ceilings; an unlisted caller has none.
func (p *Policy) Ceiling(c *ec.PublicKey) (perCall, perDay uint64) {
	if c == nil {
		return 0, 0
	}
	e := p.callers[hex.EncodeToString(c.Compressed())]
	return e.call, e.perDay
}

// Name answers the name a policy gives a caller, for logs.
func (p *Policy) Name(c *ec.PublicKey) string {
	if c == nil {
		return ""
	}
	return p.callers[hex.EncodeToString(c.Compressed())].name
}
