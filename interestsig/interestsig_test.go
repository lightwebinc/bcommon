package interestsig

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/bsv-blockchain/go-sdk/message"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

func key(t *testing.T, b byte) *ec.PrivateKey {
	t.Helper()
	k, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{b}, 32))
	return k
}

func TestSignVerify(t *testing.T) {
	k := key(t, 7)
	msg := []byte("\xe3\xe1\xf3\xe8 an interest datagram")
	sig, err := Signer(k)(msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) < MinLen || len(sig) > MaxLen {
		t.Fatalf("length %d", len(sig))
	}
	pub, err := Verify(msg, sig)
	if err != nil || !bytes.Equal(pub, k.PubKey().Compressed()) {
		t.Fatalf("verify: %x %v", pub, err)
	}
	bad := bytes.Clone(msg)
	bad[5] ^= 1
	if _, err := Verify(bad, sig); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered: %v", err)
	}
}

func TestVerifyRefusesOtherShapes(t *testing.T) {
	k := key(t, 7)
	msg := []byte("m")
	toOne, err := message.Sign(msg, k, key(t, 9).PubKey())
	if err != nil {
		t.Fatal(err)
	}
	good, _ := Signer(k)(msg)
	cases := map[string][]byte{
		"empty":         nil,
		"short":         good[:MinLen-1],
		"to one party":  toOne,
		"wrong version": append([]byte{0, 0, 0, 0}, good[4:]...),
		"bad key":       append(append(bytes.Clone(good[:4]), bytes.Repeat([]byte{5}, 33)...), good[37:]...),
		"bad DER":       append(bytes.Clone(good[:headLen]), bytes.Repeat([]byte{0xFF}, 10)...),
		"trailing byte": append(bytes.Clone(good), 0),
	}
	for name, sig := range cases {
		if _, err := Verify(msg, sig); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzVerify(f *testing.F) {
	k, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{3}, 32))
	good, _ := Signer(k)([]byte("x"))
	f.Add([]byte("x"), good)
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(_ *testing.T, msg, sig []byte) {
		_, _ = Verify(msg, sig) // must not panic
	})
}

func TestParseKeys(t *testing.T) {
	a := hex.EncodeToString(key(t, 1).PubKey().Compressed())
	b := hex.EncodeToString(key(t, 2).PubKey().Compressed())
	ks, err := ParseKeys(a + ", " + b + "\n")
	if err != nil || len(ks) != 2 || !ks.Has(key(t, 1).PubKey().Compressed()) {
		t.Fatalf("parse: %v %d", err, len(ks))
	}
	if ks, err := ParseKeys(""); err != nil || len(ks) != 0 {
		t.Fatal("empty")
	}
	for _, bad := range []string{"zz", a[:10], "02" + string(bytes.Repeat([]byte("0"), 64))} {
		if _, err := ParseKeys(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	k, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{3}, 32))
	msg := bytes.Repeat([]byte{1}, 1000)
	sig, _ := Signer(k)(msg)
	for b.Loop() {
		if _, err := Verify(msg, sig); err != nil {
			b.Fatal(err)
		}
	}
}

func TestKeySetVerifyChecksTheListFirst(t *testing.T) {
	k := key(t, 7)
	msg := []byte("m")
	sig, _ := Signer(k)(msg)
	listed := KeySet{string(k.PubKey().Compressed()): {}}
	if pub, err := listed.Verify(msg, sig); err != nil || !bytes.Equal(pub, k.PubKey().Compressed()) {
		t.Fatalf("listed: %v", err)
	}
	if _, err := (KeySet{}).Verify(msg, sig); !errors.Is(err, ErrNotListed) {
		t.Fatalf("unlisted: %v", err)
	}
	if _, err := listed.Verify([]byte("other"), sig); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered: %v", err)
	}
}
