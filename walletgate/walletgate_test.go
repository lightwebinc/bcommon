package walletgate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/bsv-blockchain/go-sdk/wallet/serializer"
	"github.com/bsv-blockchain/go-sdk/wallet/substrates"

	"github.com/lightwebinc/bcommon/wirewallet"
)

func key(t *testing.T) *ec.PrivateKey {
	t.Helper()
	k, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func hexKey(k *ec.PrivateKey) string { return hex.EncodeToString(k.PubKey().Compressed()) }

func TestAskNames(t *testing.T) {
	other := key(t).PubKey()
	enc := func(lvl wallet.SecurityLevel, proto string, cp wallet.Counterparty) wallet.EncryptionArgs {
		return wallet.EncryptionArgs{ProtocolID: wallet.Protocol{SecurityLevel: lvl, Protocol: proto}, KeyID: "Key 1", Counterparty: cp}
	}
	mustSer := func(b []byte, err error) []byte {
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cases := []struct {
		call   string
		params []byte
		want   []string
		spend  uint64
	}{
		{"getPublicKey", mustSer(serializer.SerializeGetPublicKeyArgs(&wallet.GetPublicKeyArgs{IdentityKey: true})), []string{"wallet:getPublicKey:identity"}, 0},
		{"getPublicKey", mustSer(serializer.SerializeGetPublicKeyArgs(&wallet.GetPublicKeyArgs{EncryptionArgs: enc(1, "  BDNS Fund ", wallet.Counterparty{})})), []string{"wallet:getPublicKey:1:bdns fund"}, 0},
		{"createSignature", mustSer(serializer.SerializeCreateSignatureArgs(&wallet.CreateSignatureArgs{EncryptionArgs: enc(2, "chat message", wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: other}), Data: []byte("x")})),
			[]string{"wallet:createSignature:2:chat message:" + hex.EncodeToString(other.Compressed())}, 0},
		{"createSignature", mustSer(serializer.SerializeCreateSignatureArgs(&wallet.CreateSignatureArgs{EncryptionArgs: enc(2, "chat message", wallet.Counterparty{}), Data: []byte("x")})),
			[]string{"wallet:createSignature:2:chat message:anyone"}, 0},
		{"createHmac", mustSer(serializer.SerializeCreateHMACArgs(&wallet.CreateHMACArgs{EncryptionArgs: enc(0, "hmac stuff", wallet.Counterparty{Type: wallet.CounterpartyTypeSelf}), Data: []byte("x")})),
			[]string{"wallet:createHmac:0:hmac stuff"}, 0},
		{"createAction", mustSer(serializer.SerializeCreateActionArgs(&wallet.CreateActionArgs{Description: "pay two", Outputs: []wallet.CreateActionOutput{
			{LockingScript: []byte{0x51}, Satoshis: 700, OutputDescription: "one", Basket: "My Pool"},
			{LockingScript: []byte{0x51}, Satoshis: 300, OutputDescription: "two"},
		}})), []string{"wallet:createAction", "wallet:createAction:basket:my pool"}, 1000},
		{"listOutputs", mustSer(serializer.SerializeListOutputsArgs(&wallet.ListOutputsArgs{Basket: "default"})), []string{"wallet:listOutputs:basket:default"}, 0},
		{"getHeight", nil, []string{"wallet:getHeight"}, 0},
	}
	for _, c := range cases {
		r, err := Ask(c.call, c.params)
		if err != nil {
			t.Fatalf("%s: %v", c.call, err)
		}
		if fmt.Sprint(r.Permissions) != fmt.Sprint(c.want) || r.Spend != c.spend {
			t.Errorf("%s: %v spend %d; want %v spend %d", c.call, r.Permissions, r.Spend, c.want, c.spend)
		}
	}
	bad := mustSer(serializer.SerializeCreateSignatureArgs(&wallet.CreateSignatureArgs{EncryptionArgs: enc(1, "x:y protocol", wallet.Counterparty{}), Data: []byte("x")}))
	if _, err := Ask("createSignature", bad); !errors.Is(err, ErrArgs) {
		t.Errorf("an invalid protocol ID: %v, want ErrArgs", err)
	}
	if _, err := Ask("nosuchCall", nil); !errors.Is(err, ErrArgs) {
		t.Errorf("an unknown call: %v", err)
	}
	if _, err := Ask("createAction", []byte{0xff}); !errors.Is(err, ErrArgs) {
		t.Errorf("garbage arguments: %v", err)
	}
}

func TestNormalizeProtocol(t *testing.T) {
	for in, want := range map[string]string{" Hello World ": "hello world", "bdns fund": "bdns fund"} {
		if got, err := NormalizeProtocol(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"abc", "two  spaces", "my protocol", "dash-ed", "colon:s", strings.Repeat("a", 401)} {
		if _, err := NormalizeProtocol(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestPolicyRefusals(t *testing.T) {
	k := hexKey(key(t))
	for name, raw := range map[string]string{
		"unknown field": `{"callers":[],"x":1}`,
		"bad key":       `{"callers":[{"key":"02ab"}]}`,
		"twice":         `{"callers":[{"key":"` + k + `"},{"key":"` + k + `"}]}`,
		"wildcard":      `{"callers":[{"key":"` + k + `","allow":["wallet:*"]}]}`,
		"not wallet":    `{"callers":[{"key":"` + k + `","allow":["bstore:write"]}]}`,
		"ceilings":      `{"callers":[{"key":"` + k + `","spend_per_call":10,"spend_per_day":5}]}`,
	} {
		if _, err := ParsePolicy([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// countingWallet counts the calls that reach the wallet.
type countingWallet struct {
	wallet.Interface
	n atomic.Int32
}

func (c *countingWallet) GetPublicKey(ctx context.Context, a wallet.GetPublicKeyArgs, o string) (*wallet.GetPublicKeyResult, error) {
	c.n.Add(1)
	return c.Interface.GetPublicKey(ctx, a, o)
}

func (c *countingWallet) CreateAction(context.Context, wallet.CreateActionArgs, string) (*wallet.CreateActionResult, error) {
	c.n.Add(1)
	return &wallet.CreateActionResult{Txid: [32]byte{1}}, nil
}

type rig struct {
	gate    *Gate
	wallet  *countingWallet
	logPath string
	srv     *httptest.Server
}

const callerHeader = "X-Test-Caller"

// newRig serves a gate on loopback with the caller named by a test header,
// standing in for the BRC-104 layer, and a policy for the callers given.
func newRig(t *testing.T, policy string) *rig {
	t.Helper()
	wk := key(t)
	pw, err := wallet.NewCompletedProtoWallet(wk)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "receipts.log")
	l, err := OpenLog(logPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	cw := &countingWallet{Interface: pw}
	g := &Gate{
		Wallet: cw, Decider: p, Ceilings: p, Log: l,
		Identity: func(r *http.Request) (*ec.PublicKey, error) {
			h := r.Header.Get(callerHeader)
			if h == "" {
				return nil, errors.New("unauthenticated")
			}
			b, _ := hex.DecodeString(h)
			return ec.ParsePubKey(b)
		},
	}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	return &rig{gate: g, wallet: cw, logPath: logPath, srv: srv}
}

type headerRT struct{ caller string }

func (h headerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if h.caller != "" {
		r.Header.Set(callerHeader, h.caller)
	}
	// The plain wire's client names the originator in Origin; the
	// authenticated client in the header BRC-104 signs.
	r.Header.Set(wirewallet.HeaderOriginator, r.Header.Get("Origin"))
	return http.DefaultTransport.RoundTrip(r)
}

func (rg *rig) client(caller string) wallet.Interface {
	wire := substrates.NewHTTPWalletWire("test-app", rg.srv.URL, &http.Client{Transport: headerRT{caller}})
	return &substrates.WalletWireTransceiver{Wire: wire}
}

func (rg *rig) receipts(t *testing.T) []Receipt {
	t.Helper()
	f, err := os.Open(rg.logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []Receipt
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r Receipt
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func policyFor(k *ec.PrivateKey, allow []string, perCall, perDay uint64) string {
	b, _ := json.Marshal(map[string]any{"callers": []map[string]any{{
		"key": hexKey(k), "name": "svc", "allow": allow, "spend_per_call": perCall, "spend_per_day": perDay,
	}}})
	return string(b)
}

func TestGateAllowsWhatIsGranted(t *testing.T) {
	ck := key(t)
	rg := newRig(t, policyFor(ck, []string{"wallet:getPublicKey:identity"}, 0, 0))
	res, err := rg.client(hexKey(ck)).GetPublicKey(context.Background(), wallet.GetPublicKeyArgs{IdentityKey: true}, "test-app")
	if err != nil || res.PublicKey == nil {
		t.Fatalf("granted call: %v", err)
	}
	rs := rg.receipts(t)
	if len(rs) != 2 || rs[0].Event != EventDecide || !rs[0].Allow || rs[0].Caller != hexKey(ck) ||
		rs[0].Originator != "test-app" || rs[1].Event != EventDone || rs[1].Ref != 1 || rs[1].OK == nil || !*rs[1].OK || rs[1].Answer == "" {
		t.Fatalf("receipts: %+v", rs)
	}
}

func TestGateRefusesCallerNotInPolicy(t *testing.T) {
	ck, stranger := key(t), key(t)
	rg := newRig(t, policyFor(ck, []string{"wallet:getPublicKey:identity"}, 0, 0))
	_, err := rg.client(hexKey(stranger)).GetPublicKey(context.Background(), wallet.GetPublicKeyArgs{IdentityKey: true}, "x")
	if err == nil {
		t.Fatal("a caller the policy does not name was answered")
	}
	// A listed caller asking what it is not granted is refused too.
	_, err = rg.client(hexKey(ck)).CreateSignature(context.Background(), wallet.CreateSignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{ProtocolID: wallet.Protocol{SecurityLevel: 1, Protocol: "other app"}, KeyID: "1"}, Data: []byte("x")}, "x")
	if err == nil {
		t.Fatal("an ungranted permission was answered")
	}
	if rg.wallet.n.Load() != 0 {
		t.Fatal("a refused call reached the wallet")
	}
	rs := rg.receipts(t)
	if len(rs) != 2 || rs[0].Allow || rs[0].Caller != hexKey(stranger) || rs[1].Allow ||
		!strings.Contains(rs[1].Reason, "wallet:createSignature:1:other app") {
		t.Fatalf("receipts: %+v", rs)
	}
}

func TestGateRefusesUnauthenticated(t *testing.T) {
	rg := newRig(t, policyFor(key(t), []string{"wallet:getPublicKey:identity"}, 0, 0))
	resp, err := http.Post(rg.srv.URL+"/getPublicKey", "application/octet-stream", bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || rg.wallet.n.Load() != 0 {
		t.Fatalf("status %d, wallet calls %d", resp.StatusCode, rg.wallet.n.Load())
	}
	rs := rg.receipts(t)
	if len(rs) != 1 || rs[0].Allow || rs[0].Reason != ReasonUnauthenticated || rs[0].Caller != "" {
		t.Fatalf("receipts: %+v", rs)
	}
}

func createAction(w wallet.Interface, sats uint64) error {
	_, err := w.CreateAction(context.Background(), wallet.CreateActionArgs{Description: "pay out", Outputs: []wallet.CreateActionOutput{
		{LockingScript: []byte{0x51}, Satoshis: sats, OutputDescription: "out"},
	}}, "x")
	return err
}

func TestGateCeilings(t *testing.T) {
	ck := key(t)
	rg := newRig(t, policyFor(ck, []string{"wallet:createAction"}, 600, 1000))
	w := rg.client(hexKey(ck))
	if err := createAction(w, 601); err == nil {
		t.Fatal("over the per-call ceiling was answered")
	}
	if err := createAction(w, 600); err != nil {
		t.Fatalf("within both ceilings: %v", err)
	}
	if err := createAction(w, 400); err != nil {
		t.Fatalf("up to the per-day ceiling: %v", err)
	}
	if err := createAction(w, 1); err == nil {
		t.Fatal("over the per-day ceiling was answered")
	}
	if got := rg.gate.Log.Spent(hexKey(ck)); got != 1000 {
		t.Fatalf("spent %d, want 1000", got)
	}
	// The day's spend is rebuilt from the log.
	l2, err := OpenLog(rg.logPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l2.Close() }()
	if got := l2.Spent(hexKey(ck)); got != 1000 {
		t.Fatalf("rebuilt spend %d, want 1000", got)
	}
	// A new day starts at zero.
	l3, err := OpenLog(rg.logPath, func() time.Time { return time.Now().Add(48 * time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l3.Close() }()
	if got := l3.Spent(hexKey(ck)); got != 0 {
		t.Fatalf("next day's spend %d", got)
	}
	rs := rg.receipts(t)
	if rs[0].Allow || rs[0].Reason != ReasonCallCeiling || rs[len(rs)-1].Reason != ReasonDayCeiling {
		t.Fatalf("receipts: %+v", rs)
	}
}

func TestGateFailsClosedWhenLogCannotBeWritten(t *testing.T) {
	ck := key(t)
	rg := newRig(t, policyFor(ck, []string{"wallet:getPublicKey:identity"}, 0, 0))
	_ = rg.gate.Log.f.Close()
	_, err := rg.client(hexKey(ck)).GetPublicKey(context.Background(), wallet.GetPublicKeyArgs{IdentityKey: true}, "x")
	if err == nil || rg.wallet.n.Load() != 0 {
		t.Fatalf("an unrecorded call went on: err %v, wallet calls %d", err, rg.wallet.n.Load())
	}
}

func TestLogChain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "r.log")
	l, err := OpenLog(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := l.Decide(Receipt{Call: "getHeight", Allow: true}, 0); err != nil {
			t.Fatal(err)
		}
	}
	_ = l.Close()
	raw, _ := os.ReadFile(path)
	if n, err := VerifyLog(bytes.NewReader(raw)); err != nil || n != 3 {
		t.Fatalf("intact log: %d %v", n, err)
	}
	for name, edit := range map[string]func([]byte) []byte{
		"changed": func(b []byte) []byte { return bytes.Replace(b, []byte(`"seq":2,`), []byte(`"seq":2, `), 1) },
		"removed": func(b []byte) []byte {
			ls := bytes.SplitAfter(b, []byte("\n"))
			return bytes.Join(append(ls[:1:1], ls[2:]...), nil)
		},
		"cut": func(b []byte) []byte { return b[:len(b)-5] },
	} {
		bad := filepath.Join(dir, name)
		if err := os.WriteFile(bad, edit(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenLog(bad, nil); !errors.Is(err, ErrChain) {
			t.Errorf("%s: %v, want ErrChain", name, err)
		}
	}
	// Reopened, the chain goes on from its last line.
	l, err = OpenLog(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := l.Decide(Receipt{Call: "getHeight", Allow: true}, 0)
	if err != nil || rc.Seq != 4 {
		t.Fatalf("seq %d %v", rc.Seq, err)
	}
	_ = l.Close()
	raw, _ = os.ReadFile(path)
	if n, err := VerifyLog(bytes.NewReader(raw)); err != nil || n != 4 {
		t.Fatalf("reopened log: %d %v", n, err)
	}
}
