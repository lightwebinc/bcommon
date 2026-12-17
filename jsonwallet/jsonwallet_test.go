package jsonwallet

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/contextkey"
	"github.com/lightwebinc/bcommon/wirewallet"
)

// desktop stands in for a wallet application: it records what it was sent
// and answers each call with the literal document given for it, or, with
// none given, from a key held in memory after decoding the arguments.
type desktop struct {
	mu      sync.Mutex
	bodies  map[string]string
	headers map[string]http.Header
	answers map[string]string
	keys    *wallet.ProtoWallet
}

func newDesktop(t *testing.T) (*desktop, string) {
	t.Helper()
	key, _ := ec.PrivateKeyFromBytes(append(make([]byte, 31), 1))
	pw, err := wallet.NewProtoWallet(wallet.ProtoWalletArgs{Type: wallet.ProtoWalletArgsTypePrivateKey, PrivateKey: key})
	if err != nil {
		t.Fatal(err)
	}
	d := &desktop{bodies: map[string]string{}, headers: map[string]http.Header{}, answers: map[string]string{}, keys: pw}
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	return d, srv.URL
}

func serve[A, R any](rw http.ResponseWriter, body []byte, call func(context.Context, A, string) (*R, error)) {
	var args A
	if err := json.Unmarshal(body, &args); err != nil {
		http.Error(rw, `{"status":"error","description":"`+err.Error()+`"}`, http.StatusBadRequest)
		return
	}
	res, err := call(context.Background(), args, "")
	if err != nil {
		http.Error(rw, `{"status":"error","description":"`+err.Error()+`"}`, http.StatusBadRequest)
		return
	}
	_ = json.NewEncoder(rw).Encode(res)
}

func (d *desktop) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	call := strings.TrimPrefix(r.URL.Path, "/")
	body, _ := io.ReadAll(r.Body)
	d.mu.Lock()
	d.bodies[call], d.headers[call] = string(body), r.Header.Clone()
	lit, ok := d.answers[call]
	d.mu.Unlock()
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
		http.Error(rw, "want a JSON POST", http.StatusBadRequest)
		return
	}
	if ok {
		_, _ = io.WriteString(rw, lit)
		return
	}
	switch call {
	case "getPublicKey":
		serve(rw, body, d.keys.GetPublicKey)
	case "createHmac":
		serve(rw, body, d.keys.CreateHMAC)
	case "createSignature":
		serve(rw, body, d.keys.CreateSignature)
	case "verifySignature":
		serve(rw, body, d.keys.VerifySignature)
	case "encrypt":
		serve(rw, body, d.keys.Encrypt)
	case "decrypt":
		serve(rw, body, d.keys.Decrypt)
	default:
		http.Error(rw, `{"status":"error","description":"no such call"}`, http.StatusNotFound)
	}
}

func (d *desktop) sent(t *testing.T, call, want string) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bodies[call] != want {
		t.Errorf("%s was sent\n  %s\nwant\n  %s", call, d.bodies[call], want)
	}
}

var self = wallet.EncryptionArgs{
	ProtocolID:   wallet.Protocol{SecurityLevel: 2, Protocol: "bstack test"},
	KeyID:        "1",
	Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeSelf},
}

// What goes to the wallet is the BRC-100 JSON form: a protocol is a pair,
// a counterparty a word or a key, bytes an array of numbers, a script hex.
func TestRequestsAreTheBRC100Forms(t *testing.T) {
	ctx := context.Background()
	d, url := newDesktop(t)
	w, err := Dial("bstack.test", url, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, ""); err != nil {
		t.Fatal(err)
	}
	// Originator is the SDK client's own: the originator as given. Origin
	// is the same as a browser writes one.
	if h := d.headers["getPublicKey"]; h.Get("Origin") != "http://bstack.test" || h.Get("Originator") != "bstack.test" {
		t.Errorf("the originator headers: Origin %q, Originator %q", h.Get("Origin"), h.Get("Originator"))
	}
	yes := true
	if _, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{EncryptionArgs: self, ForSelf: &yes}, ""); err != nil {
		t.Fatal(err)
	}
	d.sent(t, "getPublicKey", `{"protocolID":[2,"bstack test"],"keyID":"1","counterparty":"self","forSelf":true}`)

	if _, err := w.CreateHMAC(ctx, wallet.CreateHMACArgs{EncryptionArgs: self, Data: []byte{1, 2, 3}}, ""); err != nil {
		t.Fatal(err)
	}
	d.sent(t, "createHmac", `{"protocolID":[2,"bstack test"],"keyID":"1","counterparty":"self","data":[1,2,3]}`)

	anyone := self
	anyone.Counterparty = wallet.Counterparty{Type: wallet.CounterpartyTypeAnyone}
	if _, err := w.CreateSignature(ctx, wallet.CreateSignatureArgs{EncryptionArgs: anyone, Data: []byte{9}}, ""); err != nil {
		t.Fatal(err)
	}
	d.sent(t, "createSignature", `{"protocolID":[2,"bstack test"],"keyID":"1","counterparty":"anyone","data":[9]}`)

	// An action's options reach the wallet.
	d.answers["createAction"] = `{"txid":"87610e722b958af4eaf2c697a4b2088ec51c6a52e9b626852410ea1492e8b255","tx":[1,2,3]}`
	no := false
	res, err := w.CreateAction(ctx, wallet.CreateActionArgs{
		Description: "a payment",
		Outputs:     []wallet.CreateActionOutput{{LockingScript: []byte{0x51}, Satoshis: 7, OutputDescription: "out", Basket: "fund", Tags: []string{"t"}}},
		Options:     &wallet.CreateActionOptions{AcceptDelayedBroadcast: &no, RandomizeOutputs: &no, SignAndProcess: &yes},
	}, "")
	if err != nil || hex.EncodeToString(res.Txid[:]) == "" || len(res.Tx) != 3 {
		t.Fatalf("createAction: %+v %v", res, err)
	}
	d.sent(t, "createAction", `{"description":"a payment","outputs":[{"satoshis":7,"outputDescription":"out","basket":"fund","tags":["t"],"lockingScript":"51"}],"options":{"signAndProcess":true,"acceptDelayedBroadcast":false,"randomizeOutputs":false}}`)

	// A list of outputs names a mode: a wallet that validates takes no
	// empty one.
	d.answers["listOutputs"] = `{"totalOutputs":1,"outputs":[{"satoshis":5,"lockingScript":"51","spendable":true,"outpoint":"87610e722b958af4eaf2c697a4b2088ec51c6a52e9b626852410ea1492e8b255.0"}]}`
	lim := uint32(10)
	lo, err := w.ListOutputs(ctx, wallet.ListOutputsArgs{Basket: "fund", Include: wallet.OutputIncludeLockingScripts, Limit: &lim}, "")
	if err != nil || lo.TotalOutputs != 1 || len(lo.Outputs) != 1 || lo.Outputs[0].Satoshis != 5 || !lo.Outputs[0].Spendable {
		t.Fatalf("listOutputs: %+v %v", lo, err)
	}
	d.sent(t, "listOutputs", `{"basket":"fund","tags":[],"tagQueryMode":"any","include":"locking scripts","limit":10}`)

	d.answers["getHeight"] = `{"height":800000}`
	if h, err := w.GetHeight(ctx, nil, ""); err != nil || h.Height != 800000 {
		t.Fatalf("getHeight: %+v %v", h, err)
	}
	d.answers["getNetwork"] = `{"network":"mainnet"}`
	if n, err := w.GetNetwork(ctx, nil, ""); err != nil || n.Network != wallet.NetworkMainnet {
		t.Fatalf("getNetwork: %+v %v", n, err)
	}
}

// The key calls an application makes give over JSON what the same key
// gives in process.
func TestKeyCallsAgreeWithTheKey(t *testing.T) {
	ctx := context.Background()
	d, url := newDesktop(t)
	w, err := Open("bstack.test", Scheme+url+"/", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	id, err := wirewallet.IdentityKeyOf(ctx, w, "")
	want, _ := d.keys.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, "")
	if err != nil || !id.IsEqual(want.PublicKey) {
		t.Fatalf("identity key: %v", err)
	}

	here, err := contextkey.Derive(ctx, d.keys, "", "bdns/zone/example.com")
	if err != nil {
		t.Fatal(err)
	}
	there, err := contextkey.Derive(ctx, w, "", "bdns/zone/example.com")
	if err != nil || there.Hex() != here.Hex() {
		t.Fatalf("a context key over JSON: %v", err)
	}
	// The vector of docs/context-keys.md, through a JSON wallet.
	if there.Hex() != "0331939f98e065a5b79990fb809811e3300c43b52f851a7f172003e94189528be2" {
		t.Errorf("context key %s", there.Hex())
	}

	sig, err := w.CreateSignature(ctx, wallet.CreateSignatureArgs{EncryptionArgs: self, Data: []byte("signed")}, "")
	if err != nil || sig.Signature == nil {
		t.Fatalf("createSignature: %v", err)
	}
	ok, err := w.VerifySignature(ctx, wallet.VerifySignatureArgs{EncryptionArgs: self, Data: []byte("signed"), Signature: sig.Signature, ForSelf: ptr(true)}, "")
	if err != nil || !ok.Valid {
		t.Fatalf("verifySignature: %+v %v", ok, err)
	}
	ct, err := w.Encrypt(ctx, wallet.EncryptArgs{EncryptionArgs: self, Plaintext: []byte("sealed")}, "")
	if err != nil {
		t.Fatal(err)
	}
	pt, err := w.Decrypt(ctx, wallet.DecryptArgs{EncryptionArgs: self, Ciphertext: ct.Ciphertext}, "")
	if err != nil || string(pt.Plaintext) != "sealed" {
		t.Fatalf("decrypt: %v", err)
	}
}

func ptr[T any](v T) *T { return &v }

func TestAWalletsRefusalIsAnError(t *testing.T) {
	_, url := newDesktop(t)
	w, err := Dial("bstack.test", url, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.GetVersion(context.Background(), nil, ""); err == nil || !strings.Contains(err.Error(), "jsonwallet:") || !strings.Contains(err.Error(), "no such call") {
		t.Fatalf("a refusal: %v", err)
	}
}

func TestOnlyLoopback(t *testing.T) {
	for _, raw := range []string{"http://192.0.2.7:3321", Scheme + "http://wallet.example.com:3321", Scheme + "ftp://127.0.0.1"} {
		if _, err := Dial("x", raw, time.Second); err == nil {
			t.Errorf("Dial(%q) was taken", raw)
		}
		if _, err := Open("x", raw, time.Second); err == nil {
			t.Errorf("Open(%q) was taken", raw)
		}
	}
	if _, err := Dial("x", "http://192.0.2.7:3321", time.Second); !errors.Is(err, wirewallet.ErrNotLoopback) {
		t.Errorf("a wallet off this machine: %v", err)
	}
	if _, err := Dial("x", Scheme, time.Second); err == nil {
		t.Error("no URL was taken")
	}
	if _, err := Dial("x", DefaultURL, time.Second); err != nil {
		t.Errorf("the default: %v", err)
	}
	// A plain URL is the wire, a json+ URL is JSON.
	wire, err := Open("x", "http://127.0.0.1:3301", time.Second)
	if _, isJSON := wire.(*client); err != nil || isJSON {
		t.Errorf("a plain URL: %T %v", wire, err)
	}
	js, err := Open("x", DefaultURL, time.Second)
	if _, isJSON := js.(*client); err != nil || !isJSON {
		t.Errorf("a json+ URL: %T %v", js, err)
	}
}

func TestOriginHeader(t *testing.T) {
	for in, want := range map[string]string{"": "", "bdns": "http://bdns", "app.example.com": "http://app.example.com", "https://app.example.com/path": "https://app.example.com"} {
		if got := originHeader(in); got != want {
			t.Errorf("originHeader(%q) = %q, want %q", in, got, want)
		}
	}
}

// body is what the wallet was sent for a call, decoded.
func (d *desktop) body(t *testing.T, call string) map[string]any {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	var m map[string]any
	if err := json.Unmarshal([]byte(d.bodies[call]), &m); err != nil {
		t.Fatalf("%s was sent %q: %v", call, d.bodies[call], err)
	}
	return m
}

// Three arguments leave in the form a wallet that validates takes, where
// the SDK's own encoding differs.
func TestArgumentsATypeScriptWalletTakes(t *testing.T) {
	ctx := context.Background()
	d, url := newDesktop(t)
	w, err := Dial("bstack.test", url, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	// inputBEEF is an array of byte values, not base64.
	d.answers["createAction"] = `{"txid":"87610e722b958af4eaf2c697a4b2088ec51c6a52e9b626852410ea1492e8b255"}`
	if _, err := w.CreateAction(ctx, wallet.CreateActionArgs{Description: "a payment", InputBEEF: []byte{0, 1, 254, 255}}, ""); err != nil {
		t.Fatal(err)
	}
	got := d.body(t, "createAction")
	beef, ok := got["inputBEEF"].([]any)
	if !ok || len(beef) != 4 || beef[0] != 0.0 || beef[1] != 1.0 || beef[2] != 254.0 || beef[3] != 255.0 {
		t.Errorf("inputBEEF was sent as %#v", got["inputBEEF"])
	}
	if got["description"] != "a payment" {
		t.Errorf("the rest of the arguments: %v", got)
	}

	// labels is absent when there are none, and an array when there are.
	d.answers["internalizeAction"] = `{"accepted":true}`
	args := wallet.InternalizeActionArgs{Tx: []byte{1, 2}, Description: "a payment", Outputs: []wallet.InternalizeOutput{}}
	if _, err := w.InternalizeAction(ctx, args, ""); err != nil {
		t.Fatal(err)
	}
	got = d.body(t, "internalizeAction")
	if v, sent := got["labels"]; sent {
		t.Errorf("labels was sent as %#v", v)
	}
	if tx, ok := got["tx"].([]any); !ok || len(tx) != 2 {
		t.Errorf("tx was sent as %#v", got["tx"])
	}
	args.Labels = []string{"a"}
	if _, err := w.InternalizeAction(ctx, args, ""); err != nil {
		t.Fatal(err)
	}
	if l, ok := d.body(t, "internalizeAction")["labels"].([]any); !ok || len(l) != 1 || l[0] != "a" {
		t.Errorf("labels were not sent: %v", d.body(t, "internalizeAction"))
	}

	// include is absent when none was asked for.
	d.answers["listOutputs"] = `{"totalOutputs":0,"outputs":[]}`
	if _, err := w.ListOutputs(ctx, wallet.ListOutputsArgs{Basket: "fund"}, ""); err != nil {
		t.Fatal(err)
	}
	got = d.body(t, "listOutputs")
	if v, sent := got["include"]; sent {
		t.Errorf("include was sent as %#v", v)
	}
	if got["basket"] != "fund" || got["tagQueryMode"] != "any" {
		t.Errorf("the rest of the arguments: %v", got)
	}

	// The identity key names no protocol, key or counterparty: BSV Desktop
	// 3.3.1 refused the SDK's empty protocolID ([0,""]) with a 400.
	if _, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, ""); err != nil {
		t.Fatal(err)
	}
	d.sent(t, "getPublicKey", `{"identityKey":true}`)
	// Only those three go: the other arguments stay.
	no := false
	if _, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true, ForSelf: &no}, ""); err != nil {
		t.Fatal(err)
	}
	d.sent(t, "getPublicKey", `{"forSelf":false,"identityKey":true}`)
	// A derived key keeps them.
	if _, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{EncryptionArgs: self}, ""); err != nil {
		t.Fatal(err)
	}
	d.sent(t, "getPublicKey", `{"protocolID":[2,"bstack test"],"keyID":"1","counterparty":"self"}`)
}

// A 200 answer with nothing in it is not the call having worked.
func TestAnEmptyAnswerIsNoSuccess(t *testing.T) {
	ctx := context.Background()
	d, url := newDesktop(t)
	w, err := Dial("bstack.test", url, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]func() error{
		"createAction": func() error {
			_, err := w.CreateAction(ctx, wallet.CreateActionArgs{Description: "a payment"}, "")
			return err
		},
		"signAction": func() error {
			_, err := w.SignAction(ctx, wallet.SignActionArgs{Reference: []byte{1}}, "")
			return err
		},
		"internalizeAction": func() error {
			_, err := w.InternalizeAction(ctx, wallet.InternalizeActionArgs{Tx: []byte{1}, Description: "a payment"}, "")
			return err
		},
		"getPublicKey": func() error {
			_, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, "")
			return err
		},
		"createHmac": func() error {
			_, err := w.CreateHMAC(ctx, wallet.CreateHMACArgs{EncryptionArgs: self, Data: []byte{1}}, "")
			return err
		},
		"createSignature": func() error {
			_, err := w.CreateSignature(ctx, wallet.CreateSignatureArgs{EncryptionArgs: self, Data: []byte{1}}, "")
			return err
		},
		"encrypt": func() error {
			_, err := w.Encrypt(ctx, wallet.EncryptArgs{EncryptionArgs: self, Plaintext: []byte{1}}, "")
			return err
		},
	}
	for name, call := range calls {
		for _, empty := range []string{`{}`, `{"unknown":1}`} {
			d.mu.Lock()
			d.answers[name] = empty
			d.mu.Unlock()
			if err := call(); err == nil {
				t.Errorf("%s answered %s and the call succeeded", name, empty)
			} else if !errors.Is(err, ErrEmptyAnswer) && name != "getPublicKey" && name != "createHmac" {
				// The SDK may refuse an absent key or hmac itself.
				t.Errorf("%s answered %s: %v, want ErrEmptyAnswer", name, empty, err)
			}
		}
	}
	d.mu.Lock()
	d.answers["internalizeAction"] = `{"accepted":false}`
	d.mu.Unlock()
	if err := calls["internalizeAction"](); !errors.Is(err, ErrEmptyAnswer) {
		t.Errorf("accepted false: %v", err)
	}
}

// An answer at the bound is read; one byte more is an error that says so.
func TestTheAnswerBound(t *testing.T) {
	const head, tail = `{"version":"`, `"}`
	var size int
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(rw, head)
		_, _ = rw.Write([]byte(strings.Repeat("v", size-len(head)-len(tail))))
		_, _ = io.WriteString(rw, tail)
	}))
	t.Cleanup(srv.Close)

	// The rule, at a bound small enough to run every time.
	for _, tc := range []struct {
		size int
		over bool
	}{{1024, false}, {1025, true}, {4096, true}} {
		size = tc.size
		hc := &http.Client{Transport: transport{max: 1024}}
		resp, err := hc.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if tc.over != errors.Is(err, ErrAnswerTooLarge) || (!tc.over && (err != nil || len(b) != tc.size)) {
			t.Errorf("%d bytes at a bound of 1024: read %d, %v", tc.size, len(b), err)
		}
	}

	// The bound Dial sets, at its real size.
	if testing.Short() {
		t.Skip("the 64 MiB answers are skipped in short mode")
	}
	w, err := Dial("bstack.test", srv.URL, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	size = MaxAnswer
	if v, err := w.GetVersion(context.Background(), nil, ""); err != nil || len(v.Version) != MaxAnswer-len(head)-len(tail) {
		t.Fatalf("an answer of MaxAnswer bytes: %v", err)
	}
	size = MaxAnswer + 1
	if _, err := w.GetVersion(context.Background(), nil, ""); !errors.Is(err, ErrAnswerTooLarge) {
		t.Fatalf("an answer one byte over MaxAnswer: %v", err)
	}
}

// A wallet answers its own address: a redirect is not followed, to another
// host or to its own.
func TestARedirectIsNotFollowed(t *testing.T) {
	var elsewhere int
	other := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		elsewhere++
		_, _ = io.WriteString(rw, `{"version":"elsewhere"}`)
	}))
	t.Cleanup(other.Close)
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			http.Redirect(rw, r, other.URL+"/getVersion", code)
		}))
		w, err := Dial("bstack.test", srv.URL, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		v, err := w.GetVersion(context.Background(), nil, "")
		srv.Close()
		if err == nil {
			t.Errorf("a %d redirect answered %+v", code, v)
		}
	}
	if elsewhere != 0 {
		t.Errorf("a redirect was followed %d times", elsewhere)
	}
}

// The wallet's address is a loopback host and a port, and nothing else.
func TestTheFormsOfAWalletURL(t *testing.T) {
	for _, good := range []string{"http://[::1]:3321", Scheme + "http://[::1]:3321/", "http://localhost:3321", "http://127.0.0.2:3321"} {
		if _, err := Dial("x", good, time.Second); err != nil {
			t.Errorf("Dial(%q): %v", good, err)
		}
	}
	for _, bad := range []string{
		"http://user:pass@127.0.0.1:3321", // credentials
		"http://user@127.0.0.1:3321",      // a user name alone
		"http://127.0.0.1@192.0.2.7:3321", // a loopback address as the user name
		"http://127.0.0.1:3321@192.0.2.7", // the same, with a port
		"http://localhost.:3321",          // a rooted name is the resolver's to answer
		"http://localhost.example.com",    // a name that begins as localhost
		"http://[::ffff:192.0.2.7]:3321",  // an IPv4-mapped address off this machine
		"http://[fe80::1]:3321",           // link-local
		"http://0.0.0.0:3321",             // every interface
	} {
		if _, err := Dial("x", bad, time.Second); err == nil {
			t.Errorf("Dial(%q) was taken", bad)
		}
		if _, err := Open("x", Scheme+bad, time.Second); err == nil {
			t.Errorf("Open(%q) was taken", Scheme+bad)
		}
	}
	// A user name is sent nowhere: the call is refused before a request.
	if _, err := Dial("x", "http://user:pass@127.0.0.1:3321", time.Second); err == nil || errors.Is(err, wirewallet.ErrNotLoopback) {
		t.Errorf("credentials on a loopback URL: %v", err)
	}
}
