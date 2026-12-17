package contextkey

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

// rootHex is the root of the vectors in docs/context-keys.md.
const rootHex = "0000000000000000000000000000000000000000000000000000000000000001"

func root(t *testing.T, h string) *wallet.ProtoWallet {
	t.Helper()
	raw, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ec.PrivateKeyFromBytes(raw)
	w, err := wallet.NewProtoWallet(wallet.ProtoWalletArgs{Type: wallet.ProtoWalletArgsTypePrivateKey, PrivateKey: key})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// The vectors of docs/context-keys.md: a change to the protocol, the key
// id, the prefix or the HMAC changes them, and strands every published
// unit.
var vectors = []struct{ label, public string }{
	{"bdns/zone/example.com", "0331939f98e065a5b79990fb809811e3300c43b52f851a7f172003e94189528be2"},
	{"bweb/site/shop", "03fcdf10ab037cf57c6efcff7e72c1bac55caa9e5b0cc4e87f345df03141da0778"},
	{"borg/member/87610e722b958af4eaf2c697a4b2088ec51c6a52e9b626852410ea1492e8b255", "02658b22e3f4f0aef886b7fa2ca3488b2cdd8990e49fcff257451c0aa5554e5d94"},
	{"bfinger/face/example.com/alice", "03fd9acf823053c570cce2e6f088f8d9f3b4664507da1bd94890376ef21cc7ef93"},
	{"borg/principal/default", "0288d2c1bd4b89fcdabe264f759d7796e8f9a1b978567df2bb635fa1320bb89ca0"},
	{"borg/recovery/default", "02124580690c4c1206493eb4b548284310d374ccd781511d3029d03a1755205620"},
}

func TestVectors(t *testing.T) {
	w := root(t, rootHex)
	for _, v := range vectors {
		k, err := Derive(context.Background(), w, "test.local", v.label)
		if err != nil {
			t.Fatalf("%s: %v", v.label, err)
		}
		if k.Hex() != v.public || k.Label != v.label {
			t.Errorf("%s: %s, want %s", v.label, k.Hex(), v.public)
		}
	}
}

func TestProtocolIsFrozen(t *testing.T) {
	if Protocol.SecurityLevel != 2 || Protocol.Protocol != "bstack context key" || KeyID != "1" || Prefix != "bstack context key v1\n" {
		t.Fatal("the context key protocol changed: every published unit is stranded")
	}
}

func TestAKeyIsItsContextsAlone(t *testing.T) {
	ctx := context.Background()
	w, other := root(t, rootHex), root(t, strings.Repeat("0", 63)+"2")
	a, err := Derive(ctx, w, "test.local", "bdns/zone/example.com")
	if err != nil {
		t.Fatal(err)
	}
	again, _ := Derive(ctx, w, "test.local", "bdns/zone/example.com")
	b, _ := Derive(ctx, w, "test.local", "bdns/zone/example.org")
	c, _ := Derive(ctx, other, "test.local", "bdns/zone/example.com")
	if a.Hex() != again.Hex() {
		t.Error("the wallet does not make the key again")
	}
	if a.Hex() == b.Hex() || a.Hex() == c.Hex() {
		t.Error("two contexts or two roots share a key")
	}
	id, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	if a.Hex() == hex.EncodeToString(id.PublicKey.Compressed()) {
		t.Error("a context key is the identity key")
	}

	// The key's own wallet has the context key as its identity, and signs
	// under it.
	kid, err := a.Wallet.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, "")
	if err != nil || hex.EncodeToString(kid.PublicKey.Compressed()) != a.Hex() {
		t.Fatalf("the key's wallet: %v", err)
	}
	if !a.Private.PubKey().IsEqual(a.Public) {
		t.Error("the private key is not the public key's")
	}
	if a.Wallet.Originator != "test.local" {
		t.Error("the originator is not carried")
	}
}

// From with bdns's own three values is the key bdns made before this
// package: the same HMAC, taken as the same private key.
func TestFromReproducesAnEarlierKey(t *testing.T) {
	ctx := context.Background()
	w := root(t, rootHex)
	proto := wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty, Protocol: "bdns publisher"}
	msg := []byte("bdns publisher key v1")
	res, err := w.CreateHMAC(ctx, wallet.CreateHMACArgs{
		EncryptionArgs: wallet.EncryptionArgs{ProtocolID: proto, KeyID: "1", Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeSelf}},
		Data:           msg,
	}, "bdns")
	if err != nil {
		t.Fatal(err)
	}
	_, want := ec.PrivateKeyFromBytes(res.HMAC[:])
	k, err := From(ctx, w, "bdns", proto, "1", msg)
	if err != nil {
		t.Fatal(err)
	}
	if k.Hex() != hex.EncodeToString(want.Compressed()) || k.Label != "" {
		t.Fatalf("From: %s", k.Hex())
	}
	if k.Hex() != "031dc6ec3f3d1b2ad4a1de533c75482a14bf5cda95b8bd55f04ada236dd6d6e587" {
		t.Errorf("the bdns publisher key of the vector root: %s", k.Hex())
	}
}

func TestLabels(t *testing.T) {
	good := []string{"bdns/zone", "bdns/zone/example.com", "a/b/c/d/e/f/g/h", "borg/member/" + strings.Repeat("a", 66), "b-web/s_1/x.y",
		"bdns/zone/" + strings.Repeat("a", 255), strings.Repeat("a", 127) + strings.Repeat("/"+strings.Repeat("a", 127), 7)}
	for _, l := range good {
		if err := Check(l); err != nil {
			t.Errorf("Check(%q): %v", l, err)
		}
	}
	bad := []string{"", "bdns", "bdns/", "/zone", "bdns//zone", "BDNS/zone", "bdns/zone/Example.com", "bdns/zone/-x", "bdns/zone/x.",
		"bdns/zone/a b", "bdns/zone/a@b", "a/b/c/d/e/f/g/h/i", "bdns/" + strings.Repeat("a", 256),
		strings.Repeat("a", 250) + strings.Repeat("/"+strings.Repeat("a", 250), 4), "bdns/zone\n"}
	for _, l := range bad {
		if err := Check(l); !errors.Is(err, ErrLabel) {
			t.Errorf("Check(%q) = %v, want ErrLabel", l, err)
		}
	}
	if l, err := Label("bdns", "zone", "example.com"); err != nil || l != "bdns/zone/example.com" {
		t.Errorf("Label: %q %v", l, err)
	}
	if _, err := Derive(context.Background(), root(t, rootHex), "", "bdns"); !errors.Is(err, ErrLabel) {
		t.Errorf("Derive of a bad label: %v", err)
	}
	if _, err := From(context.Background(), nil, "", Protocol, KeyID, nil); err == nil {
		t.Error("no wallet is an error")
	}
}

// The label's own bound, at the byte.
func TestTheLabelBoundAtTheByte(t *testing.T) {
	seven := strings.Repeat(strings.Repeat("a", 127)+"/", 7)
	at, over := seven+strings.Repeat("a", 128), seven+strings.Repeat("a", 129)
	if len(at) != MaxLabel || len(over) != MaxLabel+1 {
		t.Fatalf("the fixtures are %d and %d bytes", len(at), len(over))
	}
	if err := Check(at); err != nil {
		t.Errorf("a label of %d bytes: %v", MaxLabel, err)
	}
	if err := Check(over); !errors.Is(err, ErrLabel) {
		t.Errorf("a label of %d bytes: %v", MaxLabel+1, err)
	}
}

// fixed is a wallet whose HMAC is whatever the test says.
type fixed [32]byte

func (f fixed) CreateHMAC(context.Context, wallet.CreateHMACArgs, string) (*wallet.CreateHMACResult, error) {
	return &wallet.CreateHMACResult{HMAC: f}, nil
}

// An HMAC that is no private key is refused: zero, the order, above it.
func TestAnHMACThatIsNoKeyIsRefused(t *testing.T) {
	n := ec.S256().Params().N
	var zero, order, above, below fixed
	n.FillBytes(order[:])
	for i := range above {
		above[i] = 0xff
	}
	new(big.Int).Sub(n, big.NewInt(1)).FillBytes(below[:])
	for name, w := range map[string]fixed{"zero": zero, "the order": order, "above the order": above} {
		if _, err := Derive(context.Background(), w, "", "bdns/zone/x"); !errors.Is(err, ErrNotAKey) {
			t.Errorf("%s: %v, want ErrNotAKey", name, err)
		}
	}
	if _, err := Derive(context.Background(), below, "", "bdns/zone/x"); err != nil {
		t.Errorf("one below the order is a key: %v", err)
	}
}

// From is not a way around the label check: this package's own form is
// Derive's.
func TestFromRefusesDerivesForm(t *testing.T) {
	ctx := context.Background()
	w := root(t, rootHex)
	for _, msg := range []string{Prefix + "bdns/zone/example.com", Prefix + "NOT A LABEL", Prefix} {
		if _, err := From(ctx, w, "", Protocol, KeyID, []byte(msg)); !errors.Is(err, ErrLabel) {
			t.Errorf("From(%q) = %v, want ErrLabel", msg, err)
		}
	}
	// A wallet reads these spellings as the same protocol name.
	for _, name := range []string{"BSTACK CONTEXT KEY", "Bstack Context Key", "  bstack context key ", "\tbstack context key\n"} {
		p := wallet.Protocol{SecurityLevel: Protocol.SecurityLevel, Protocol: name}
		if _, err := From(ctx, w, "", p, KeyID, []byte(Prefix+"NOT A LABEL")); !errors.Is(err, ErrLabel) {
			t.Errorf("From under %q = %v, want ErrLabel", name, err)
		}
	}
	if _, err := From(ctx, w, "", Protocol, "2", []byte(Prefix+"bdns/zone/example.com")); err != nil {
		t.Errorf("another key id is the caller's own: %v", err)
	}
}

// A Key printed or encoded says its label and public key, never the
// private one.
func TestAKeyNeverPrintsItsPrivateHalf(t *testing.T) {
	k, err := Derive(context.Background(), root(t, rootHex), "test.local", "bdns/zone/example.com")
	if err != nil {
		t.Fatal(err)
	}
	secret := hex.EncodeToString(k.Private.Serialize())
	dec := k.Private.D.String()
	j, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	jv, _ := json.Marshal(*k)
	nested, _ := json.Marshal(map[string]any{"key": k, "keys": []Key{*k}})
	outs := []string{string(j), string(jv), string(nested), fmt.Sprint(k), fmt.Sprint(*k), fmt.Sprintf("%v %+v %#v %s %q %x %d", k, k, k, k, k, k, k),
		fmt.Sprintf("%v %+v %#v %s", *k, *k, *k, *k), fmt.Errorf("with %v", k).Error()}
	for _, out := range outs {
		if strings.Contains(strings.ToLower(out), secret) || strings.Contains(out, dec) || strings.Contains(out, "Private") || strings.Contains(out, "\"D\"") {
			t.Errorf("the private key is in %q", out)
		}
	}
	if string(j) != `{"label":"bdns/zone/example.com","public":"`+k.Hex()+`"}` || !strings.Contains(fmt.Sprint(k), k.Hex()) {
		t.Errorf("a key says its label and public key: %s, %s", j, k)
	}
	if s := fmt.Sprint(Key{}); !strings.Contains(s, "none") {
		t.Errorf("an empty key: %s", s)
	}
}
