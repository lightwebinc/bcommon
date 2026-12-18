package groupseal_test

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bcommon/groupseal"
)

type vctx struct {
	Hall      string `json:"hall"`
	OriginHex string `json:"originHex"`
	GroupHex  string `json:"groupHex"`
	Epoch     uint32 `json:"epoch"`
}

type vector struct {
	Domain string `json:"domain"`
	Seals  []struct {
		Name             string `json:"name"`
		ReceivingPrivHex string `json:"receivingPrivHex"`
		ReceivingHex     string `json:"receivingHex"`
		Context          vctx   `json:"context"`
		AADHex           string `json:"aadHex"`
		PlaintextHex     string `json:"plaintextHex"`
		EphemeralHex     string `json:"ephemeralHex"`
		EnvelopeHex      string `json:"envelopeHex"`
	} `json:"seals"`
	Opens []struct {
		Name             string `json:"name"`
		ReceivingPrivHex string `json:"receivingPrivHex"`
		Context          vctx   `json:"context"`
		AADHex           string `json:"aadHex"`
		EnvelopeHex      string `json:"envelopeHex"`
		Refusal          string `json:"refusal"`
		PlaintextHex     string `json:"plaintextHex"`
	} `json:"opens"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ctxOf(t *testing.T, c vctx) groupseal.Context {
	t.Helper()
	return groupseal.Context{Hall: c.Hall, Origin: [36]byte(unhex(t, c.OriginHex)), Group: [16]byte(unhex(t, c.GroupHex)), Epoch: c.Epoch}
}

func priv(t *testing.T, s string) *ec.PrivateKey {
	t.Helper()
	k, _ := ec.PrivateKeyFromBytes(unhex(t, s))
	return k
}

func load(t *testing.T) *vector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "vectors", "groupseal-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func TestVectors(t *testing.T) {
	v := load(t)
	if v.Domain != groupseal.Domain {
		t.Fatalf("domain %q, vectors %q", groupseal.Domain, v.Domain)
	}
	if len(v.Seals) < 5 || len(v.Opens) < 15 {
		t.Fatalf("vector file too small: %d seals, %d opens", len(v.Seals), len(v.Opens))
	}
	for _, s := range v.Seals {
		d := priv(t, s.ReceivingPrivHex)
		if hex.EncodeToString(d.PubKey().Compressed()) != s.ReceivingHex {
			t.Fatalf("%s: receiving key", s.Name)
		}
		env, err := groupseal.SealWith(priv(t, s.EphemeralHex), d.PubKey(), ctxOf(t, s.Context), unhex(t, s.AADHex), unhex(t, s.PlaintextHex))
		if err != nil {
			t.Fatalf("%s: %v", s.Name, err)
		}
		if hex.EncodeToString(env) != s.EnvelopeHex {
			t.Errorf("%s: envelope\n got %x\nwant %s", s.Name, env, s.EnvelopeHex)
		}
		pt, err := groupseal.Open(d, ctxOf(t, s.Context), unhex(t, s.AADHex), env)
		if err != nil || !bytes.Equal(pt, unhex(t, s.PlaintextHex)) {
			t.Errorf("%s: open %v", s.Name, err)
		}
	}
	for _, o := range v.Opens {
		pt, err := groupseal.Open(priv(t, o.ReceivingPrivHex), ctxOf(t, o.Context), unhex(t, o.AADHex), unhex(t, o.EnvelopeHex))
		switch o.Refusal {
		case "":
			if err != nil || hex.EncodeToString(pt) != o.PlaintextHex {
				t.Errorf("%s: got %x, %v", o.Name, pt, err)
			}
		case "not-for-you":
			if !errors.Is(err, groupseal.ErrNotForYou) || pt != nil {
				t.Errorf("%s: got %x, %v; want ErrNotForYou", o.Name, pt, err)
			}
		default:
			t.Fatalf("%s: unknown refusal %q", o.Name, o.Refusal)
		}
	}
}

func testCtx() groupseal.Context {
	c := groupseal.Context{Hall: "acme", Epoch: 1}
	c.Origin[0], c.Group[0] = 1, 2
	return c
}

func TestKeyWrapIs80Bytes(t *testing.T) {
	d, _ := ec.NewPrivateKey()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	for i := 0; i < 64; i++ {
		env, err := groupseal.Seal(nil, d.PubKey(), testCtx(), nil, key)
		if err != nil {
			t.Fatal(err)
		}
		if len(env) != groupseal.KeyWrapLen || groupseal.KeyWrapLen != 80 {
			t.Fatalf("envelope %d bytes", len(env))
		}
		// The carried x is always the even-y point's.
		e, err := ec.ParsePubKey(append([]byte{0x02}, env[:32]...))
		if err != nil || e.Y.Bit(0) != 0 {
			t.Fatalf("ephemeral x does not lift: %v", err)
		}
		pt, err := groupseal.Open(d, testCtx(), nil, env)
		if err != nil || !bytes.Equal(pt, key) {
			t.Fatalf("round trip: %v", err)
		}
	}
}

func TestFreshEphemeral(t *testing.T) {
	d, _ := ec.NewPrivateKey()
	a, _ := groupseal.Seal(nil, d.PubKey(), testCtx(), nil, []byte("k"))
	b, _ := groupseal.Seal(nil, d.PubKey(), testCtx(), nil, []byte("k"))
	if bytes.Equal(a[:32], b[:32]) {
		t.Fatal("two seals share an ephemeral key")
	}
}

// zeroThen yields 32 zero bytes, then 32 bytes of n's value, then a usable
// scalar: Seal must skip zero and anything not below n.
type zeroThen struct{ n int }

func (z *zeroThen) Read(p []byte) (int, error) {
	z.n++
	switch z.n {
	case 1:
		for i := range p {
			p[i] = 0
		}
	case 2:
		copy(p, ec.S256().N.FillBytes(make([]byte, 32)))
	default:
		for i := range p {
			p[i] = 0x5a
		}
	}
	return len(p), nil
}

func TestSealSkipsUnusableScalars(t *testing.T) {
	d, _ := ec.NewPrivateKey()
	r := &zeroThen{}
	env, err := groupseal.Seal(r, d.PubKey(), testCtx(), nil, []byte("k"))
	if err != nil || r.n != 3 {
		t.Fatalf("seal: %v after %d draws", err, r.n)
	}
	want, _ := groupseal.SealWith(priv(t, "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"), d.PubKey(), testCtx(), nil, []byte("k"))
	if !bytes.Equal(env, want) {
		t.Fatal("seal did not use the first usable scalar")
	}
}

func TestRefusals(t *testing.T) {
	d, _ := ec.NewPrivateKey()
	c := testCtx()
	long := c
	long.Hall = string(bytes.Repeat([]byte("a"), 256))
	empty := c
	empty.Hall = ""
	for name, ctx := range map[string]groupseal.Context{"hall over 255": long, "empty hall": empty} {
		if _, err := groupseal.Seal(nil, d.PubKey(), ctx, nil, []byte("k")); !errors.Is(err, groupseal.ErrContext) {
			t.Errorf("seal, %s: %v", name, err)
		}
		if _, err := groupseal.Open(d, ctx, nil, make([]byte, 80)); !errors.Is(err, groupseal.ErrContext) {
			t.Errorf("open, %s: %v", name, err)
		}
	}
	longest := c
	longest.Hall = string(bytes.Repeat([]byte("a"), 255))
	env, err := groupseal.Seal(nil, d.PubKey(), longest, nil, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := groupseal.Open(d, longest, nil, env); err != nil {
		t.Fatalf("255-byte hall: %v", err)
	}
	for name, pt := range map[string][]byte{"empty": nil, "over max": make([]byte, groupseal.MaxPlain+1)} {
		if _, err := groupseal.Seal(nil, d.PubKey(), c, nil, pt); !errors.Is(err, groupseal.ErrPlain) {
			t.Errorf("plaintext %s: %v", name, err)
		}
	}
	largest, err := groupseal.Seal(nil, d.PubKey(), c, nil, make([]byte, groupseal.MaxPlain))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := groupseal.Open(d, c, nil, largest); err != nil {
		t.Fatalf("MaxPlain: %v", err)
	}
	if _, err := groupseal.Open(d, c, nil, append(largest, 0)); !errors.Is(err, groupseal.ErrNotForYou) {
		t.Fatalf("over MaxPlain: %v", err)
	}
	if _, err := groupseal.Seal(nil, nil, c, nil, []byte("k")); !errors.Is(err, groupseal.ErrKey) {
		t.Errorf("nil receiving key: %v", err)
	}
	if _, err := groupseal.SealWith(nil, d.PubKey(), c, nil, []byte("k")); !errors.Is(err, groupseal.ErrKey) {
		t.Errorf("nil ephemeral: %v", err)
	}
	for name, k := range map[string]*ec.PrivateKey{
		"nil opener":  nil,
		"no scalar":   {},
		"zero scalar": {D: new(big.Int)},
		"scalar n":    {D: new(big.Int).Set(ec.S256().N)},
	} {
		if _, err := groupseal.Open(k, c, nil, env); !errors.Is(err, groupseal.ErrKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
	offCurve := &ec.PublicKey{Curve: ec.S256(), X: d.PubKey().X, Y: d.PubKey().X}
	if _, err := groupseal.Seal(nil, offCurve, c, nil, []byte("k")); !errors.Is(err, groupseal.ErrKey) {
		t.Errorf("receiving key off the curve: %v", err)
	}
}
