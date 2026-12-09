// Package principal reads what a person typed where a key is wanted: a
// key, a name (handle@domain), or an alias the person keeps for a contact.
//
// Hosts, records and rules deal in keys only. A name is resolved here, once,
// at the edge, by the person's own client, and only when a person typed
// one; what goes on the wire afterwards is the key the name resolved to.
// Resolving a name tells its domain the reader's address and interest, so
// the order is the one that tells the least: a key is never resolved, an
// alias is read from the person's own file, a pinned name is answered from
// the pin, and only then is the domain asked.
package principal

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/knownkeys"
	"github.com/lightwebinc/bcommon/resolve"
)

// Kind is what a reference was written as.
type Kind int

const (
	// Key is a compressed public key, 66 hex digits.
	Key Kind = iota + 1
	// Name is handle@domain.
	Name
	// Alias is a word the person's alias file gives a key or a name for.
	Alias
)

func (k Kind) String() string {
	switch k {
	case Key:
		return "key"
	case Name:
		return "name"
	case Alias:
		return "alias"
	}
	return "unknown"
}

// MaxAlias is the most bytes of an alias.
const MaxAlias = 64

var (
	// ErrRef is text that is no key, name or alias.
	ErrRef = errors.New("principal: not a key, a name or an alias")
	// ErrNoNames is a name where no resolver of names was configured.
	ErrNoNames = errors.New("principal: a name was given and this command resolves none; give the key")
	// ErrUnknownAlias is an alias the person's file does not hold.
	ErrUnknownAlias = errors.New("principal: unknown alias")
	// ErrPinMismatch is a domain's answer that differs from the pinned key.
	ErrPinMismatch = errors.New("principal: the domain answers a key other than the one pinned for this name")
	// ErrRetired is a name whose pin was retired.
	ErrRetired = errors.New("principal: this name's key was retired")
)

// Ref is a parsed reference. Exactly one of Key, Acct and Alias is set,
// as Kind says.
type Ref struct {
	Kind  Kind
	Key   *ec.PublicKey
	Acct  resolve.Acct
	Alias string
}

// String is the reference in its canonical form.
func (r Ref) String() string {
	switch r.Kind {
	case Key:
		return fmt.Sprintf("%x", r.Key.Compressed())
	case Name:
		return r.Acct.String()
	}
	return r.Alias
}

// Parse reads a reference and asks nobody. 66 hex digits are a key and
// must be one; text with an "@" is a name (resolve.ParseAcct's grammar);
// anything else is an alias: 1 to 64 of a-z, 0-9, "." "_" "-", beginning
// and ending with a letter or digit, lowercased.
func Parse(s string) (Ref, error) {
	t := strings.TrimSpace(s)
	if len(t) == 66 && isHex(t) {
		k, err := guard.ParsePubKeyHex(strings.ToLower(t))
		if err != nil {
			return Ref{}, fmt.Errorf("%w: %q: %w", ErrRef, s, err)
		}
		return Ref{Kind: Key, Key: k}, nil
	}
	if strings.Contains(t, "@") {
		a, err := resolve.ParseAcct(t)
		if err != nil {
			return Ref{}, fmt.Errorf("%w: %w", ErrRef, err)
		}
		return Ref{Kind: Name, Acct: a}, nil
	}
	a := strings.ToLower(t)
	if !validAlias(a) {
		return Ref{}, fmt.Errorf("%w: %q", ErrRef, s)
	}
	return Ref{Kind: Alias, Alias: a}, nil
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func validAlias(a string) bool {
	if a == "" || len(a) > MaxAlias {
		return false
	}
	for i := 0; i < len(a); i++ {
		c := a[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			continue
		}
		if (c == '.' || c == '_' || c == '-') && i > 0 && i < len(a)-1 {
			continue
		}
		return false
	}
	return true
}

// How a reference became a key.
const (
	ViaKey    = "key"    // a key was given
	ViaPin    = "pin"    // a name, answered from the pin file; nobody was asked
	ViaDomain = "domain" // a name, answered by its domain
)

// Resolved is a reference and the key it stands for.
type Resolved struct {
	// Key is what goes on the wire.
	Key *ec.PublicKey
	// Ref is what was typed.
	Ref Ref
	// Acct is the name the key came from, when one was involved (typed,
	// or behind an alias).
	Acct *resolve.Acct
	// Via is how the key was learned: ViaKey, ViaPin or ViaDomain.
	Via string
	// Handle is the domain's answer when Via is ViaDomain, for a caller
	// that goes on to check its certificate or pin it.
	Handle *resolve.Handle
}

// Hex is the key, compressed, in hex.
func (r *Resolved) Hex() string { return fmt.Sprintf("%x", r.Key.Compressed()) }

// Resolver turns references into keys. The zero Resolver takes keys only.
type Resolver struct {
	// Aliases is the person's alias file as Aliases read it; nil is none.
	Aliases map[string]string
	// Pins is the person's pin file (knownkeys); a pinned name is answered
	// from it and the domain is not asked. Nil is none.
	Pins []knownkeys.Record
	// Names asks a name's domain. Nil refuses names that are not pinned
	// (ErrNoNames). Domain is the one this library has.
	Names func(ctx context.Context, a resolve.Acct) (*resolve.Handle, error)
	// AlwaysAsk asks the domain even for a pinned name and refuses an
	// answer that differs from the pin (ErrPinMismatch). It costs the
	// privacy the pin bought; a command that is about to pay may want it.
	// It needs Names: with Names nil a pinned name is refused (ErrNoNames),
	// never answered from the pin as if the domain had been asked.
	AlwaysAsk bool
}

// Domain is the resolver of names by the two documents a domain publishes
// (resolve.FetchManifest, resolve.ResolveHandle) over c.
//
// A nil c is the safe default: Domain makes one client with resolve's
// discovery policy (resolve.NewHTTPClient), which among the rest refuses to
// connect to an address that is not public, so a name cannot point the
// reader at the loopback interface or a private network. A c the caller
// gives is the caller's responsibility: Domain adds nothing to it. A
// deployment whose domains are served inside a private network gives
// resolve.Policy{AllowPrivate: true}.Client().
//
// It does not check a handle certificate: the caller does, with the
// revocation source it has, when the act calls for it.
func Domain(c *http.Client) func(context.Context, resolve.Acct) (*resolve.Handle, error) {
	if c == nil {
		c = resolve.NewHTTPClient(0)
	}
	return func(ctx context.Context, a resolve.Acct) (*resolve.Handle, error) {
		m, err := resolve.FetchManifest(ctx, c, a.Domain)
		if err != nil {
			return nil, fmt.Errorf("principal: manifest for %s: %w", a.Domain, err)
		}
		h, err := resolve.ResolveHandle(ctx, c, m, a)
		if err != nil {
			return nil, fmt.Errorf("principal: resolve %s: %w", a, err)
		}
		return h, nil
	}
}

// Resolve reads s and answers its key.
func (r *Resolver) Resolve(ctx context.Context, s string) (*Resolved, error) {
	ref, err := Parse(s)
	if err != nil {
		return nil, err
	}
	out := &Resolved{Ref: ref}
	target := ref
	if ref.Kind == Alias {
		v, ok := r.Aliases[ref.Alias]
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrUnknownAlias, ref.Alias)
		}
		if target, err = Parse(v); err != nil || target.Kind == Alias {
			return nil, fmt.Errorf("principal: alias %q stands for %q, which is no key and no name", ref.Alias, v)
		}
	}
	if target.Kind == Key {
		out.Key, out.Via = target.Key, ViaKey
		return out, nil
	}
	acct := target.Acct
	out.Acct = &acct
	pin, pinned := knownkeys.ActiveFor(r.Pins, acct.String())
	if !pinned && pin.Kind == knownkeys.Retired {
		return nil, fmt.Errorf("%w: %s", ErrRetired, acct)
	}
	var pinKey *ec.PublicKey
	if pinned {
		if pinKey, err = guard.ParsePubKeyHex(pin.KeyHex); err != nil {
			return nil, fmt.Errorf("principal: the pin for %s: %w", acct, err)
		}
		if !r.AlwaysAsk {
			out.Key, out.Via = pinKey, ViaPin
			return out, nil
		}
	}
	if r.Names == nil {
		// With AlwaysAsk this refuses a pinned name too: the caller asked
		// for the domain's word on every name, and a pin answered in its
		// place would read as a check that was never made.
		return nil, fmt.Errorf("%w (%s)", ErrNoNames, acct)
	}
	h, err := r.Names(ctx, acct)
	if err != nil {
		return nil, err
	}
	if h == nil {
		return nil, fmt.Errorf("principal: resolve %s: no answer", acct)
	}
	k, err := guard.ParsePubKey(h.IdentityKey[:])
	if err != nil {
		return nil, fmt.Errorf("principal: resolve %s: %w", acct, err)
	}
	if pinKey != nil && !pinKey.IsEqual(k) {
		return nil, fmt.Errorf("%w: %s", ErrPinMismatch, acct)
	}
	out.Key, out.Via, out.Handle = k, ViaDomain, h
	return out, nil
}

// MaxAliasBytes is the largest alias file Aliases reads.
const MaxAliasBytes = 1 << 20

// Aliases reads an alias file: one alias a line, the alias, white space,
// then a key or a name; "#" begins a comment; blank lines are skipped. An
// alias given twice, a bad alias, or a value that is no key and no name is
// an error naming the line: a file a person keeps by hand should not be
// half read. For the same reason a file above MaxAliasBytes is an error, not
// a file read up to the limit.
func Aliases(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	lr := &io.LimitedReader{R: r, N: MaxAliasBytes + 1}
	sc := bufio.NewScanner(lr)
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 2 {
			return nil, fmt.Errorf("principal: aliases line %d: want an alias and a key or name", n)
		}
		a := strings.ToLower(f[0])
		if !validAlias(a) {
			return nil, fmt.Errorf("principal: aliases line %d: %q is not an alias", n, f[0])
		}
		if v, err := Parse(f[1]); err != nil || v.Kind == Alias {
			return nil, fmt.Errorf("principal: aliases line %d: %q is no key and no name", n, f[1])
		}
		if _, dup := out[a]; dup {
			return nil, fmt.Errorf("principal: aliases line %d: %q is given twice", n, a)
		}
		out[a] = f[1]
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("principal: aliases: %w", err)
	}
	if lr.N <= 0 {
		return nil, fmt.Errorf("principal: aliases: the file is over %d bytes", MaxAliasBytes)
	}
	return out, nil
}
