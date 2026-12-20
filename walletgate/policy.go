package walletgate

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bcommon/wirewallet"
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

// Callers is who a gate knows and what it bounds each to. enforce decides
// permissions, not amounts, so the gate keeps the amounts itself.
type Callers interface {
	// Known reports whether the caller is one the gate serves at all. A
	// request from any other is refused before its body is read, and
	// counted rather than written to the receipt log one by one.
	Known(caller *ec.PublicKey) bool
	// Limits answers the caller's bounds.
	Limits(caller *ec.PublicKey) Limits
}

// Limits bound one caller. A zero spend ceiling allows no createAction;
// the days are UTC days.
type Limits struct {
	// SpendPerCall and SpendPerDay bound what createAction spends: the
	// satoshis its outputs carry and its estimated fee.
	SpendPerCall, SpendPerDay uint64
	// CallsPerDay bounds the calls allowed in a day; zero allows none.
	CallsPerDay uint64
	// MaxActionBytes bounds a createAction's or internalizeAction's
	// parameters; zero is MaxActionParams.
	MaxActionBytes int64
	// FeePerKB is the fee rate a createAction's fee is estimated at, in
	// satoshis per 1,000 bytes; zero is DefaultFeePerKB.
	FeePerKB uint64
	// FeeMarginPct multiplies the fee estimate, in percent; zero is
	// DefaultFeeMarginPct. The size estimate is a floor (two funding
	// inputs, one change output), so the margin covers a wallet that
	// funds an action with more.
	FeeMarginPct uint64
}

// DefaultFeePerKB is the fee rate the estimate takes when a policy names none.
const DefaultFeePerKB = 100

// DefaultFeeMarginPct is the fee estimate's margin when a policy names none:
// 150 percent.
const DefaultFeeMarginPct = 150

// DefaultCallsPerDay is a policy caller's calls per day when the policy
// does not say; a policy that says 0 allows the caller no call.
const DefaultCallsPerDay = 10000

// Policy is a gate's own grants and bounds, read from a JSON file:
//
//	{"fee_per_kb": 100, "fee_margin_pct": 150,
//	 "callers": [{"key": "02…", "name": "web-1",
//	  "allow": ["wallet:getPublicKey:identity", "wallet:createSignature:1:bdns fund"],
//	  "spend_per_call": 10000, "spend_per_day": 1000000,
//	  "calls_per_day": 100000, "max_action_bytes": 1048576}]}
//
// A permission is granted only by being listed in full: there are no
// wildcards. A caller that is not listed is refused everything.
type Policy struct {
	callers map[string]caller
}

type caller struct {
	name   string
	allow  map[string]bool
	limits Limits
}

type policyFile struct {
	FeePerKB     uint64 `json:"fee_per_kb"`
	FeeMarginPct uint64 `json:"fee_margin_pct"`
	Callers      []struct {
		Key            string   `json:"key"`
		Name           string   `json:"name"`
		Allow          []string `json:"allow"`
		SpendPerCall   uint64   `json:"spend_per_call"`
		SpendPerDay    uint64   `json:"spend_per_day"`
		CallsPerDay    *uint64  `json:"calls_per_day"`
		MaxActionBytes int64    `json:"max_action_bytes"`
	} `json:"callers"`
}

// MaxPolicy bounds a policy file.
const MaxPolicy = 1 << 20

// ReasonNotGranted is a Policy's refusal.
const ReasonNotGranted = "not granted"

// LoadPolicy reads a policy file. The file must be a regular file of this
// user that others cannot change (wirewallet.ReadOwnedFile). An unknown
// field, a key that is not a compressed public key, a caller listed twice,
// a permission that is not a wallet permission or that holds a wildcard, a
// per-call ceiling above the per-day one and a max_action_bytes outside 0
// to MaxActionParams are refused.
func LoadPolicy(path string) (*Policy, error) {
	raw, err := wirewallet.ReadOwnedFile(path, MaxPolicy, 0o022)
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
	if f.FeeMarginPct != 0 && f.FeeMarginPct < 100 {
		return nil, errors.New("walletgate: policy: fee_margin_pct is below 100")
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
		if c.MaxActionBytes < 0 || c.MaxActionBytes > MaxActionParams {
			return nil, fmt.Errorf("walletgate: policy caller %s: max_action_bytes", id)
		}
		fee := f.FeePerKB
		if fee == 0 {
			fee = DefaultFeePerKB
		}
		calls := uint64(DefaultCallsPerDay)
		if c.CallsPerDay != nil {
			calls = *c.CallsPerDay
		}
		e := caller{name: c.Name, allow: map[string]bool{}, limits: Limits{
			SpendPerCall: c.SpendPerCall, SpendPerDay: c.SpendPerDay, CallsPerDay: calls,
			MaxActionBytes: c.MaxActionBytes, FeePerKB: fee, FeeMarginPct: f.FeeMarginPct,
		}}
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

// Known reports whether the policy lists the caller.
func (p *Policy) Known(c *ec.PublicKey) bool {
	if c == nil {
		return false
	}
	_, ok := p.callers[hex.EncodeToString(c.Compressed())]
	return ok
}

// Limits answers a caller's bounds; an unlisted caller has none, which
// allows no spend.
func (p *Policy) Limits(c *ec.PublicKey) Limits {
	if c == nil {
		return Limits{}
	}
	return p.callers[hex.EncodeToString(c.Compressed())].limits
}

// Name answers the name a policy gives a caller, for logs.
func (p *Policy) Name(c *ec.PublicKey) string {
	if c == nil {
		return ""
	}
	return p.callers[hex.EncodeToString(c.Compressed())].name
}
