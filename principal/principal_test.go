package principal

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/lightwebinc/bcommon/knownkeys"
	"github.com/lightwebinc/bcommon/resolve"
)

const (
	key1 = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	key2 = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
)

func TestParse(t *testing.T) {
	good := []struct {
		in   string
		kind Kind
		out  string
	}{
		{key1, Key, key1},
		{" " + strings.ToUpper(key1) + "\n", Key, key1},
		{"alice@example.com", Name, "alice@example.com"},
		{"@Alice@Example.COM", Name, "alice@example.com"},
		{"acct:alice+pay@example.com", Name, "alice@example.com"},
		{"Mum", Alias, "mum"},
		{"the-shop_2", Alias, "the-shop_2"},
	}
	for _, c := range good {
		r, err := Parse(c.in)
		if err != nil || r.Kind != c.kind || r.String() != c.out {
			t.Errorf("Parse(%q) = %v %q %v, want %v %q", c.in, r.Kind, r, err, c.kind, c.out)
		}
	}
	bad := []string{"", "  ", "04" + key1[2:], "02" + strings.Repeat("ff", 32), "alice@localhost", "a@b@c.com", "two words", "-x", "x-",
		strings.Repeat("a", MaxAlias+1), "a/b"}
	for _, in := range bad {
		if r, err := Parse(in); !errors.Is(err, ErrRef) {
			t.Errorf("Parse(%q) = %v %v, want ErrRef", in, r, err)
		}
	}
}

func handle(t *testing.T, keyHex string) *resolve.Handle {
	t.Helper()
	b, err := hex.DecodeString(keyHex)
	if err != nil {
		t.Fatal(err)
	}
	return &resolve.Handle{IdentityKey: [33]byte(b)}
}

func TestResolveAsksAsLittleAsItCan(t *testing.T) {
	ctx := context.Background()
	asked := 0
	names := func(_ context.Context, a resolve.Acct) (*resolve.Handle, error) {
		asked++
		if a.String() == "bob@example.com" {
			return handle(t, key2), nil
		}
		return handle(t, key1), nil
	}
	r := &Resolver{
		Aliases: map[string]string{"mum": key1, "bob": "bob@example.com"},
		Pins:    []knownkeys.Record{{Kind: knownkeys.Active, Address: "alice@example.com", KeyHex: key1}, {Kind: knownkeys.Retired, Address: "old@example.com"}},
		Names:   names,
	}

	// A key and an alias for a key ask nobody.
	for _, in := range []string{key1, "mum"} {
		got, err := r.Resolve(ctx, in)
		if err != nil || got.Hex() != key1 || got.Via != ViaKey || got.Acct != nil {
			t.Fatalf("%s: %+v %v", in, got, err)
		}
	}
	// A pinned name is answered from the pin.
	got, err := r.Resolve(ctx, "alice@example.com")
	if err != nil || got.Hex() != key1 || got.Via != ViaPin || got.Acct.String() != "alice@example.com" {
		t.Fatalf("a pinned name: %+v %v", got, err)
	}
	if asked != 0 {
		t.Fatalf("a domain was asked %d time(s) for what the person already held", asked)
	}
	// An alias for a name that is not pinned asks the domain, once.
	got, err = r.Resolve(ctx, "Bob")
	if err != nil || got.Hex() != key2 || got.Via != ViaDomain || got.Handle == nil || got.Ref.Kind != Alias || asked != 1 {
		t.Fatalf("an alias for a name: %+v %v, asked %d", got, err, asked)
	}

	if _, err := r.Resolve(ctx, "nobody"); !errors.Is(err, ErrUnknownAlias) {
		t.Errorf("an unknown alias: %v", err)
	}
	if _, err := r.Resolve(ctx, "old@example.com"); !errors.Is(err, ErrRetired) {
		t.Errorf("a retired name: %v", err)
	}
	if _, err := r.Resolve(ctx, "not a ref"); !errors.Is(err, ErrRef) {
		t.Errorf("no reference: %v", err)
	}
}

func TestAPinHoldsTheDomainToItsKey(t *testing.T) {
	ctx := context.Background()
	answer := key2
	r := &Resolver{
		Pins:      []knownkeys.Record{{Kind: knownkeys.Active, Address: "alice@example.com", KeyHex: key1}},
		Names:     func(context.Context, resolve.Acct) (*resolve.Handle, error) { return handle(t, answer), nil },
		AlwaysAsk: true,
	}
	if _, err := r.Resolve(ctx, "alice@example.com"); !errors.Is(err, ErrPinMismatch) {
		t.Fatalf("a domain that answers another key: %v", err)
	}
	answer = key1
	if got, err := r.Resolve(ctx, "alice@example.com"); err != nil || got.Via != ViaDomain || got.Hex() != key1 {
		t.Fatalf("a domain that answers the pinned key: %+v %v", got, err)
	}
	// A key the domain answers that is no key is refused.
	answer = "04" + key1[2:]
	if _, err := r.Resolve(ctx, "carol@example.com"); err == nil {
		t.Fatal("a bad key from a domain resolved")
	}
}

func TestTheZeroResolverTakesKeysOnly(t *testing.T) {
	var r Resolver
	if got, err := r.Resolve(context.Background(), key1); err != nil || got.Hex() != key1 {
		t.Fatalf("a key: %v", err)
	}
	if _, err := r.Resolve(context.Background(), "alice@example.com"); !errors.Is(err, ErrNoNames) {
		t.Fatalf("a name: %v", err)
	}
	if _, err := r.Resolve(context.Background(), "mum"); !errors.Is(err, ErrUnknownAlias) {
		t.Fatalf("an alias: %v", err)
	}
	// AlwaysAsk with no resolver of names refuses a pinned name: the pin
	// is not the domain's answer.
	pins := []knownkeys.Record{{Kind: knownkeys.Active, Address: "alice@example.com", KeyHex: key1}}
	r = Resolver{AlwaysAsk: true, Pins: pins}
	if got, err := r.Resolve(context.Background(), "alice@example.com"); !errors.Is(err, ErrNoNames) {
		t.Fatalf("AlwaysAsk, a pin and no resolver: %+v, %v", got, err)
	}
	// Without AlwaysAsk the pin answers, as before.
	r = Resolver{Pins: pins}
	if got, err := r.Resolve(context.Background(), "alice@example.com"); err != nil || got.Via != ViaPin {
		t.Fatalf("a pin and no resolver: %v", err)
	}
}

// A domain's answer is a key only when it is a point on the curve.
func TestADomainsKeyMustBeOnTheCurve(t *testing.T) {
	var h resolve.Handle
	h.IdentityKey[0] = 0x02 // x = 0 is no point on secp256k1
	r := Resolver{Names: func(context.Context, resolve.Acct) (*resolve.Handle, error) { return &h, nil }}
	if got, err := r.Resolve(context.Background(), "alice@example.com"); err == nil {
		t.Fatalf("a key that is no point resolved: %+v", got)
	}
}

// A retired name is refused before the domain is asked, AlwaysAsk or not.
func TestARetiredNameIsNotAskedFor(t *testing.T) {
	asked := false
	r := Resolver{
		AlwaysAsk: true,
		Pins:      []knownkeys.Record{{Kind: knownkeys.Retired, Address: "alice@example.com", KeyHex: key1}},
		Names: func(context.Context, resolve.Acct) (*resolve.Handle, error) {
			asked = true
			return handle(t, key1), nil
		},
	}
	if _, err := r.Resolve(context.Background(), "alice@example.com"); !errors.Is(err, ErrRetired) {
		t.Fatalf("a retired name: %v", err)
	}
	if asked {
		t.Fatal("the domain was asked for a retired name")
	}
}

// A pin whose key is no key is an error, never a reason to ask the domain.
func TestAPinWithABadKeyIsRefused(t *testing.T) {
	for _, bad := range []string{"", "02zz", "02" + strings.Repeat("00", 32), key1[:64]} {
		asked := false
		r := Resolver{
			Pins: []knownkeys.Record{{Kind: knownkeys.Active, Address: "alice@example.com", KeyHex: bad}},
			Names: func(context.Context, resolve.Acct) (*resolve.Handle, error) {
				asked = true
				return handle(t, key1), nil
			},
		}
		if got, err := r.Resolve(context.Background(), "alice@example.com"); err == nil || asked {
			t.Errorf("pin %q: %+v, %v, asked %v", bad, got, err, asked)
		}
	}
}

// A name whose domain is an address is no name.
func TestParseRefusesAnAddressForADomain(t *testing.T) {
	for _, bad := range []string{"alice@127.0.0.1", "alice@10.0.0.1", "alice@169.254.169.254", "alice@10.1", "alice@0x7f.0.0.1", "alice@example.123", "alice@[::1]"} {
		if got, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) = %+v", bad, got)
		}
	}
	if _, err := Parse("alice@1.example"); err != nil {
		t.Errorf("a digit label that is not the last: %v", err)
	}
}

// Domain(nil) resolves with resolve's policy, so a name whose domain answers
// with an address that is not public is refused at the connect.
func TestDomainWithNoClientRefusesAPrivateAddress(t *testing.T) {
	// "localhost." style names need a dot to parse; this one resolves in
	// the pure Go resolver without a query (RFC 6761).
	_, err := Domain(nil)(context.Background(), resolve.Acct{Handle: "alice", Domain: "sub.localhost"})
	if !errors.Is(err, resolve.ErrNotPublic) {
		t.Skipf("sub.localhost did not resolve to loopback here: %v", err)
	}
}

// A file over the limit is an error, not a file read up to the limit.
func TestAliasesRefusesAFileOverTheLimit(t *testing.T) {
	line := "# " + strings.Repeat("x", 1021) + "\n" // 1024 bytes
	at := strings.Repeat(line, MaxAliasBytes/len(line))
	if len(at) != MaxAliasBytes {
		t.Fatalf("fixture is %d bytes", len(at))
	}
	if _, err := Aliases(strings.NewReader(at)); err != nil {
		t.Fatalf("a file at the limit: %v", err)
	}
	// One more alias past the limit must not be dropped in silence.
	if m, err := Aliases(strings.NewReader(at + "mum " + key1 + "\n")); err == nil {
		t.Fatalf("a file over the limit read as %d aliases", len(m))
	}
}

func TestAliases(t *testing.T) {
	m, err := Aliases(strings.NewReader("# people\nMum  " + key1 + "\n\nbob\tbob@example.com # work\n"))
	if err != nil || len(m) != 2 || m["mum"] != key1 || m["bob"] != "bob@example.com" {
		t.Fatalf("%v %v", m, err)
	}
	for _, bad := range []string{"mum", "mum " + key1 + " extra", "-m " + key1, "mum other", "mum " + key1 + "\nMUM " + key2, "mum 02zz"} {
		if _, err := Aliases(strings.NewReader(bad)); err == nil {
			t.Errorf("Aliases(%q) read", bad)
		}
	}
}
