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
	// AlwaysAsk with no resolver of names still answers from the pin.
	r = Resolver{AlwaysAsk: true, Pins: []knownkeys.Record{{Kind: knownkeys.Active, Address: "alice@example.com", KeyHex: key1}}}
	if got, err := r.Resolve(context.Background(), "alice@example.com"); err != nil || got.Via != ViaPin {
		t.Fatalf("a pin and no resolver: %v", err)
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
