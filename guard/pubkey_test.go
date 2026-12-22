package guard

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

type pubkeyVector struct {
	Cases []struct {
		Name      string `json:"name"`
		Accept    bool   `json:"accept"`
		SDKParses bool   `json:"sdkParses"`
		KeyHex    string `json:"keyHex"`
	} `json:"cases"`
}

func readPubkeyVector(t testing.TB) pubkeyVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "vectors", "pubkeys-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v pubkeyVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// Every case of the shared key vector. A key is accepted exactly when the
// independent rule accepts it, and an accepted key writes back as the bytes
// it was read from. The SDK's verdict is re-checked, since the cases it
// takes and the rule refuses are why ParsePubKey exists.
func TestParsePubKeyIndependentVector(t *testing.T) {
	for _, c := range readPubkeyVector(t).Cases {
		t.Run(c.Name, func(t *testing.T) {
			b := unhex(t, c.KeyHex)
			k, err := ParsePubKey(b)
			if c.Accept != (err == nil) || (err != nil && !errors.Is(err, ErrPubKey)) {
				t.Fatalf("ParsePubKey: %v, accept %v", err, c.Accept)
			}
			if c.Accept && !bytes.Equal(k.Compressed(), b) {
				t.Fatal("an accepted key does not write back as itself")
			}
			if _, err := ParsePubKeyHex(c.KeyHex); c.Accept != (err == nil) {
				t.Fatalf("ParsePubKeyHex: %v, accept %v", err, c.Accept)
			}
			_, sdkErr := ec.PublicKeyFromBytes(b)
			if c.SDKParses != (sdkErr == nil) {
				t.Fatalf("go-sdk parses: %v, the vector says %v", sdkErr == nil, c.SDKParses)
			}
		})
	}
	// Through go-sdk v1.7.6 the vector also showed cases the SDK took and the
	// rule refused (a compressed key with x at or above the prime). From
	// v1.7.7 the SDK refuses them too, and sdkParses above records that.
}

func TestParsePubKeyHexRefusesWhatIsNotHex(t *testing.T) {
	for _, s := range []string{"", "zz", "02" + strings.Repeat("0", 63)} {
		if _, err := ParsePubKeyHex(s); !errors.Is(err, ErrPubKey) {
			t.Errorf("%q: %v", s, err)
		}
	}
}

// FuzzParsePubKey: whatever ParsePubKey accepts is 33 bytes, is a point on
// the curve, the SDK parses it, and it writes back as itself.
func FuzzParsePubKey(f *testing.F) {
	for _, c := range readPubkeyVector(f).Cases {
		f.Add(unhex(f, c.KeyHex))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		k, err := ParsePubKey(b)
		if err != nil {
			if !errors.Is(err, ErrPubKey) {
				t.Fatalf("a refusal that is not ErrPubKey: %v", err)
			}
			return
		}
		if len(b) != 33 || !k.Validate() || !bytes.Equal(k.Compressed(), b) {
			t.Fatalf("accepted %s", hex.EncodeToString(b))
		}
		if _, err := ec.PublicKeyFromBytes(b); err != nil {
			t.Fatalf("accepted what the SDK refuses: %v", err)
		}
	})
}

// TestIsPubKey: for a key the SDK already parsed from the bytes, IsPubKey
// gives ParsePubKey's verdict on them; a key that is not theirs is refused.
func TestIsPubKey(t *testing.T) {
	var good [][]byte
	for _, c := range readPubkeyVector(t).Cases {
		b := unhex(t, c.KeyHex)
		_, want := ParsePubKey(b)
		k, err := ec.PublicKeyFromBytes(b)
		if err != nil {
			k = nil
		}
		got := IsPubKey(b, k)
		if (want == nil) != (got == nil) {
			t.Errorf("%s: ParsePubKey %v, IsPubKey %v", c.Name, want, got)
		}
		if got != nil && !errors.Is(got, ErrPubKey) {
			t.Errorf("%s: a refusal that is not ErrPubKey: %v", c.Name, got)
		}
		if want == nil {
			good = append(good, b)
		}
	}
	if len(good) < 2 {
		t.Fatalf("%d accepted keys in the vector, want 2 or more", len(good))
	}
	other, _ := ParsePubKey(good[1])
	if err := IsPubKey(good[0], other); !errors.Is(err, ErrPubKey) {
		t.Errorf("another key's point: %v", err)
	}
	if err := IsPubKey(good[0], nil); !errors.Is(err, ErrPubKey) {
		t.Errorf("no key: %v", err)
	}
	if err := IsPubKey(good[0], &ec.PublicKey{}); !errors.Is(err, ErrPubKey) {
		t.Errorf("an empty key: %v", err)
	}
	// Keys built by hand, which no parse returns: each is refused, and none
	// panics.
	k, _ := ParsePubKey(good[0])
	offCurve := new(big.Int).Add(k.Y, big.NewInt(2)) // same parity, so the bytes still match
	for name, bad := range map[string]*ec.PublicKey{
		"no curve":      {X: k.X, Y: k.Y},
		"no y":          {Curve: k.Curve, X: k.X},
		"off the curve": {Curve: k.Curve, X: k.X, Y: offCurve},
		"negative y":    {Curve: k.Curve, X: k.X, Y: new(big.Int).Neg(k.Y)},
		"negative x":    {Curve: k.Curve, X: new(big.Int).Neg(k.X), Y: k.Y},
		"y plus p":      {Curve: k.Curve, X: k.X, Y: new(big.Int).Add(k.Y, fieldPrime)},
	} {
		if err := IsPubKey(good[0], bad); !errors.Is(err, ErrPubKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := IsPubKey(good[0], k); err != nil {
		t.Errorf("the parsed key itself: %v", err)
	}
}
