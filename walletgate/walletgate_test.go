package walletgate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/bsv-blockchain/go-sdk/auth"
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

func mustSer(t *testing.T) func([]byte, error) []byte {
	return func(b []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
}

func TestAskNames(t *testing.T) {
	ser := mustSer(t)
	self, other := key(t).PubKey(), key(t).PubKey()
	_, anyone := wallet.AnyoneKey()
	enc := func(lvl wallet.SecurityLevel, proto string, cp wallet.Counterparty) wallet.EncryptionArgs {
		return wallet.EncryptionArgs{ProtocolID: wallet.Protocol{SecurityLevel: lvl, Protocol: proto}, KeyID: "Key 1", Counterparty: cp}
	}
	sig := func(cp wallet.Counterparty) []byte {
		return ser(serializer.SerializeCreateSignatureArgs(&wallet.CreateSignatureArgs{EncryptionArgs: enc(2, "chat message", cp), Data: []byte("x")}))
	}
	other2 := wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: other}
	certType := [32]byte{7}
	cases := []struct {
		call   string
		params []byte
		want   []string
		spend  uint64
	}{
		{"getPublicKey", ser(serializer.SerializeGetPublicKeyArgs(&wallet.GetPublicKeyArgs{IdentityKey: true})), []string{"wallet:getPublicKey:identity"}, 0},
		{"getPublicKey", ser(serializer.SerializeGetPublicKeyArgs(&wallet.GetPublicKeyArgs{EncryptionArgs: enc(1, "  BDNS Fund ", wallet.Counterparty{})})), []string{"wallet:getPublicKey:1:bdns fund"}, 0},
		{"createSignature", sig(other2), []string{"wallet:createSignature:2:chat message:" + hex.EncodeToString(other.Compressed())}, 0},
		{"createSignature", sig(wallet.Counterparty{}), []string{"wallet:createSignature:2:chat message:anyone"}, 0},
		// A counterparty given as the wallet's own key or the anyone key has
		// one name.
		{"createSignature", sig(wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: self}), []string{"wallet:createSignature:2:chat message:self"}, 0},
		{"createSignature", sig(wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: anyone}), []string{"wallet:createSignature:2:chat message:anyone"}, 0},
		{"createHmac", ser(serializer.SerializeCreateHMACArgs(&wallet.CreateHMACArgs{EncryptionArgs: enc(0, "hmac stuff", wallet.Counterparty{Type: wallet.CounterpartyTypeSelf}), Data: []byte("x")})),
			[]string{"wallet:createHmac:0:hmac stuff"}, 0},
		{"createAction", ser(serializer.SerializeCreateActionArgs(&wallet.CreateActionArgs{Description: "pay two", Outputs: []wallet.CreateActionOutput{
			{LockingScript: []byte{0x51}, Satoshis: 700, OutputDescription: "one", Basket: "My Pool"},
			{LockingScript: []byte{0x51}, Satoshis: 300, OutputDescription: "two"},
		}})), []string{"wallet:createAction", "wallet:createAction:basket:My Pool"}, 1000},
		// Baskets are named as given: the toolbox does not fold them.
		{"listOutputs", ser(serializer.SerializeListOutputsArgs(&wallet.ListOutputsArgs{Basket: "my pool"})), []string{"wallet:listOutputs:basket:my pool"}, 0},
		{"acquireCertificate", ser(serializer.SerializeAcquireCertificateArgs(&wallet.AcquireCertificateArgs{Type: certType, Certifier: other, AcquisitionProtocol: wallet.AcquisitionProtocolIssuance,
			CertifierUrl: "https://certifier.example"})),
			[]string{"wallet:acquireCertificate:" + hex.EncodeToString(certType[:]) + ":" + hex.EncodeToString(other.Compressed())}, 0},
		{"revealCounterpartyKeyLinkage", ser(serializer.SerializeRevealCounterpartyKeyLinkageArgs(&wallet.RevealCounterpartyKeyLinkageArgs{Counterparty: other, Verifier: anyone})),
			[]string{"wallet:revealCounterpartyKeyLinkage:" + hex.EncodeToString(other.Compressed()) + ":anyone"}, 0},
		{"getHeight", nil, []string{"wallet:getHeight"}, 0},
	}
	for _, c := range cases {
		r, err := Ask(c.call, c.params, self)
		if err != nil {
			t.Fatalf("%s: %v", c.call, err)
		}
		if fmt.Sprint(r.Permissions) != fmt.Sprint(c.want) || r.Spend != c.spend {
			t.Errorf("%s: %v spend %d; want %v spend %d", c.call, r.Permissions, r.Spend, c.want, c.spend)
		}
	}
	bad := ser(serializer.SerializeCreateSignatureArgs(&wallet.CreateSignatureArgs{EncryptionArgs: enc(1, "x:y protocol", wallet.Counterparty{}), Data: []byte("x")}))
	if _, err := Ask("createSignature", bad, self); !errors.Is(err, ErrArgs) {
		t.Errorf("an invalid protocol ID: %v, want ErrArgs", err)
	}
	long := ser(serializer.SerializeCreateSignatureArgs(&wallet.CreateSignatureArgs{EncryptionArgs: wallet.EncryptionArgs{
		ProtocolID: wallet.Protocol{SecurityLevel: 1, Protocol: "chat message"}, KeyID: strings.Repeat("k", MaxTerm+1)}, Data: []byte("x")}))
	if _, err := Ask("createSignature", long, self); !errors.Is(err, ErrArgs) {
		t.Errorf("a key ID over MaxTerm: %v", err)
	}
	if _, err := Ask("nosuchCall", nil, self); !errors.Is(err, ErrArgs) {
		t.Errorf("an unknown call: %v", err)
	}
	if _, err := Ask("createAction", []byte{0xff}, self); !errors.Is(err, ErrArgs) {
		t.Errorf("garbage arguments: %v", err)
	}
	// Reserved whatever a policy grants.
	admin := ser(serializer.SerializeCreateSignatureArgs(&wallet.CreateSignatureArgs{EncryptionArgs: enc(1, "Admin tools", wallet.Counterparty{}), Data: []byte("x")}))
	if _, err := Ask("createSignature", admin, self); !errors.Is(err, ErrReserved) {
		t.Errorf("an admin protocol: %v", err)
	}
	for _, b := range []string{"default", " Default", "admin pool", "ADMIN"} {
		p := ser(serializer.SerializeListOutputsArgs(&wallet.ListOutputsArgs{Basket: b}))
		if _, err := Ask("listOutputs", p, self); !errors.Is(err, ErrReserved) {
			t.Errorf("basket %q: %v", b, err)
		}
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
		"action bytes":  `{"callers":[{"key":"` + k + `","max_action_bytes":-1}]}`,
		"fee margin":    `{"fee_margin_pct":99,"callers":[]}`,
	} {
		if _, err := ParsePolicy([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{"callers":[]}`), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy(path); err == nil {
		t.Error("a policy others can change was loaded")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy(path); err != nil {
		t.Errorf("a policy others can read: %v", err)
	}
}

// countingWallet counts the calls that reach the wallet. fail makes
// createAction answer an error of the wallet's own; hang makes it outlast
// any timeout.
type countingWallet struct {
	wallet.Interface
	n    atomic.Int32
	fail atomic.Value // the error createAction answers
	hang atomic.Bool
}

func (c *countingWallet) GetPublicKey(ctx context.Context, a wallet.GetPublicKeyArgs, o string) (*wallet.GetPublicKeyResult, error) {
	c.n.Add(1)
	return c.Interface.GetPublicKey(ctx, a, o)
}

func (c *countingWallet) CreateAction(ctx context.Context, _ wallet.CreateActionArgs, _ string) (*wallet.CreateActionResult, error) {
	c.n.Add(1)
	if c.hang.Load() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err, _ := c.fail.Load().(error); err != nil {
		return nil, err
	}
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
	return newRigWith(t, policy, own)
}

// own is Own with no list of the wallet's errors.
func own(w wallet.Interface) wallet.Interface { return Own(w, nil) }

// errBeforeBroadcast stands for a wallet's error that is known to come
// before anything was broadcast, such as the toolbox's not enough funds.
var errBeforeBroadcast = errors.New("not enough funds")

func ownBefore(w wallet.Interface) wallet.Interface {
	return Own(w, func(err error) bool { return errors.Is(err, errBeforeBroadcast) })
}

// newRigWith serves the wallet as wrap gives it to the gate.
func newRigWith(t *testing.T, policy string, wrap func(wallet.Interface) wallet.Interface) *rig {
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
		Wallet: wrap(cw), Self: wk.PubKey(), Decider: p, Callers: p, Log: l, CallTimeout: 300 * time.Millisecond,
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

func readReceipts(t *testing.T, path string) []Receipt {
	t.Helper()
	f, err := os.Open(path)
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

func (rg *rig) receipts(t *testing.T) []Receipt { return readReceipts(t, rg.logPath) }

type pol struct {
	allow          []string
	perCall        uint64
	perDay         uint64
	callsPerDay    *uint64
	maxActionBytes int64
}

func policyFor(k *ec.PrivateKey, p pol) string {
	c := map[string]any{
		"key": hexKey(k), "name": "svc", "allow": p.allow, "spend_per_call": p.perCall, "spend_per_day": p.perDay,
		"max_action_bytes": p.maxActionBytes,
	}
	if p.callsPerDay != nil {
		c["calls_per_day"] = *p.callsPerDay
	}
	b, _ := json.Marshal(map[string]any{"fee_per_kb": 1000, "callers": []map[string]any{c}})
	return string(b)
}

func u64(n uint64) *uint64 { return &n }

func TestPolicyCallsPerDay(t *testing.T) {
	k := key(t)
	for _, c := range []struct {
		set  *uint64
		want uint64
	}{{nil, DefaultCallsPerDay}, {u64(0), 0}, {u64(5), 5}} {
		p, err := ParsePolicy([]byte(policyFor(k, pol{callsPerDay: c.set})))
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Limits(k.PubKey()).CallsPerDay; got != c.want {
			t.Errorf("calls_per_day %v: %d, want %d", c.set, got, c.want)
		}
	}
	rg := newRig(t, policyFor(k, pol{allow: []string{"wallet:getPublicKey:identity"}, callsPerDay: u64(0)}))
	if _, err := rg.client(hexKey(k)).GetPublicKey(context.Background(), wallet.GetPublicKeyArgs{IdentityKey: true}, "x"); err == nil {
		t.Fatal("a caller with calls_per_day 0 was answered")
	}
}

var identityOnly = pol{allow: []string{"wallet:getPublicKey:identity"}}

func TestGateAllowsWhatIsGranted(t *testing.T) {
	ck := key(t)
	rg := newRig(t, policyFor(ck, identityOnly))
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
	rg := newRig(t, policyFor(ck, identityOnly))
	_, err := rg.client(hexKey(stranger)).GetPublicKey(context.Background(), wallet.GetPublicKeyArgs{IdentityKey: true}, "x")
	if err == nil {
		t.Fatal("a caller the policy does not name was answered")
	}
	// A listed caller asking what it is not granted is refused with a line.
	_, err = rg.client(hexKey(ck)).CreateSignature(context.Background(), wallet.CreateSignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{ProtocolID: wallet.Protocol{SecurityLevel: 1, Protocol: "other app"}, KeyID: "1"}, Data: []byte("x")}, "x")
	if err == nil {
		t.Fatal("an ungranted permission was answered")
	}
	if rg.wallet.n.Load() != 0 {
		t.Fatal("a refused call reached the wallet")
	}
	rs := rg.receipts(t)
	if len(rs) != 1 || rs[0].Allow || rs[0].Caller != hexKey(ck) || !strings.Contains(rs[0].Reason, "wallet:createSignature:1:other app") {
		t.Fatalf("receipts: %+v", rs)
	}
	// The stranger is counted, and written on the next flush.
	if err := rg.gate.Log.Flush(); err != nil {
		t.Fatal(err)
	}
	rs = rg.receipts(t)
	last := rs[len(rs)-1]
	if last.Event != EventRefusals || last.Counts[ReasonUnknownCaller] != 1 || last.Prefixes[hexKey(stranger)[:PrefixLen]] != 1 {
		t.Fatalf("refusals line: %+v", last)
	}
}

func TestGateCountsRefusalsBeforeACallerIsKnown(t *testing.T) {
	ck := key(t)
	rg := newRig(t, policyFor(ck, identityOnly))
	post := func(path, caller string, body []byte) int {
		req, _ := http.NewRequest(http.MethodPost, rg.srv.URL+path, bytes.NewReader(body))
		if caller != "" {
			req.Header.Set(callerHeader, caller)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for i := 0; i < 50; i++ {
		if s := post("/getPublicKey", "", nil); s != http.StatusUnauthorized {
			t.Fatalf("unauthenticated: %d", s)
		}
	}
	if s := post("/nosuchCall", hexKey(ck), nil); s != http.StatusNotFound {
		t.Fatalf("unknown call: %d", s)
	}
	if s := post("/createSignature", hexKey(ck), []byte{0xff}); s != http.StatusBadRequest {
		t.Fatalf("bad arguments: %d", s)
	}
	if s := post("/getPublicKey", hexKey(ck), make([]byte, MaxParams+1)); s != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large: %d", s)
	}
	if len(rg.receipts(t)) != 0 || rg.wallet.n.Load() != 0 {
		t.Fatal("a refusal before a listed caller was known wrote a line or reached the wallet")
	}
	if err := rg.gate.Log.Flush(); err != nil {
		t.Fatal(err)
	}
	rs := rg.receipts(t)
	if len(rs) != 1 || rs[0].Event != EventRefusals || rs[0].Counts[ReasonUnauthenticated] != 50 ||
		rs[0].Counts[ReasonUnknownCall] != 1 || rs[0].Counts[ReasonArgs] != 1 || rs[0].Counts[ReasonTooLarge] != 1 {
		t.Fatalf("refusals: %+v", rs)
	}
	if err := rg.gate.Log.Flush(); err != nil || len(rg.receipts(t)) != 1 {
		t.Fatal("an empty flush wrote a line")
	}
}

func TestGateRateLimitsAListedCallersRefusals(t *testing.T) {
	ck := key(t)
	rg := newRig(t, policyFor(ck, identityOnly))
	w := rg.client(hexKey(ck))
	for i := 0; i < refusalBurst+10; i++ {
		_, _ = w.CreateHMAC(context.Background(), wallet.CreateHMACArgs{EncryptionArgs: wallet.EncryptionArgs{
			ProtocolID: wallet.Protocol{SecurityLevel: 1, Protocol: "not granted"}, KeyID: "1"}, Data: []byte("x")}, "x")
	}
	if n := len(rg.receipts(t)); n < refusalBurst || n > refusalBurst+1 {
		t.Fatalf("%d refusal lines; want the burst, %d", n, refusalBurst)
	}
	_ = rg.gate.Log.Flush()
	rs := rg.receipts(t)
	if last := rs[len(rs)-1]; last.Event != EventRefusals || last.Counts[ReasonRate] < 9 {
		t.Fatalf("refusals line: %+v", last)
	}
}

func TestGateRefusesReservedWithALine(t *testing.T) {
	ck := key(t)
	rg := newRig(t, policyFor(ck, pol{allow: []string{"wallet:listOutputs:basket:default"}}))
	_, err := rg.client(hexKey(ck)).ListOutputs(context.Background(), wallet.ListOutputsArgs{Basket: "default"}, "x")
	if err == nil || rg.wallet.n.Load() != 0 {
		t.Fatalf("the default basket: %v", err)
	}
	if rs := rg.receipts(t); len(rs) != 1 || rs[0].Allow || !strings.HasPrefix(rs[0].Reason, ReasonReserved) {
		t.Fatalf("receipts: %+v", rs)
	}
}

func createAction(w wallet.Interface, sats uint64) error {
	_, err := w.CreateAction(context.Background(), wallet.CreateActionArgs{Description: "pay out", Outputs: []wallet.CreateActionOutput{
		{LockingScript: []byte{0x51}, Satoshis: sats, OutputDescription: "out"},
	}}, "x")
	return err
}

// actionFee is the estimated fee of createAction(w, n) at the test policy's
// rate of 1 sat a byte (overhead, change, two funding inputs, one output),
// at the default margin of 150 percent.
const actionFee = ((txOverhead+changeBytes+2*inputBytes+9+1)*DefaultFeeMarginPct + 99) / 100

// TestGateCeilings holds createAction to its ceilings on what it spends:
// the outputs' satoshis plus the estimated fee. The estimate is a floor on
// the size (two funding inputs, one change output) times the policy's
// rate, times the margin (150 percent by default), so the ceilings below
// are set in whole actionFee steps.
func TestGateCeilings(t *testing.T) {
	ck := key(t)
	rg := newRig(t, policyFor(ck, pol{allow: []string{"wallet:createAction"}, perCall: 600 + actionFee, perDay: 1000 + 2*actionFee}))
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
	if err := createAction(w, 0); err == nil {
		t.Fatal("a zero-sat action over the per-day ceiling (its fee) was answered")
	}
	want := uint64(1000 + 2*actionFee)
	if got := rg.gate.Log.Spent(hexKey(ck)); got != want {
		t.Fatalf("spent %d, want %d", got, want)
	}
	// The day's spend is rebuilt from the log.
	l2, err := OpenLog(rg.logPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := l2.Spent(hexKey(ck)); got != want {
		t.Fatalf("rebuilt spend %d, want %d", got, want)
	}
	_ = l2.Close()
	// A new UTC day starts at zero.
	l3, err := OpenLog(rg.logPath, func() time.Time { return time.Now().Add(48 * time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	if got := l3.Spent(hexKey(ck)); got != 0 {
		t.Fatalf("next day's spend %d", got)
	}
	_ = l3.Close()
	rs := rg.receipts(t)
	if rs[0].Allow || rs[0].Reason != ReasonCallCeiling || rs[len(rs)-1].Reason != ReasonDayCeiling {
		t.Fatalf("receipts: %+v", rs)
	}
}

func TestGateNoSpendCeilingRefusesEveryAction(t *testing.T) {
	ck := key(t)
	rg := newRig(t, policyFor(ck, pol{allow: []string{"wallet:createAction"}}))
	if err := createAction(rg.client(hexKey(ck)), 0); err == nil || rg.wallet.n.Load() != 0 {
		t.Fatalf("an action with no ceiling: %v", err)
	}
}

func TestGateCallsPerDayAndActionBytes(t *testing.T) {
	ck := key(t)
	rg := newRig(t, policyFor(ck, pol{allow: []string{"wallet:getPublicKey:identity", "wallet:createAction"},
		perCall: 1 << 20, perDay: 1 << 30, callsPerDay: u64(2), maxActionBytes: 512}))
	w := rg.client(hexKey(ck))
	big := make([]byte, 600)
	_, err := w.CreateAction(context.Background(), wallet.CreateActionArgs{Description: "too big", Outputs: []wallet.CreateActionOutput{
		{LockingScript: big, Satoshis: 1, OutputDescription: "big"}}}, "x")
	if err == nil {
		t.Fatal("an action over max_action_bytes was answered")
	}
	for i := 0; i < 2; i++ {
		if _, err := w.GetPublicKey(context.Background(), wallet.GetPublicKeyArgs{IdentityKey: true}, "x"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.GetPublicKey(context.Background(), wallet.GetPublicKeyArgs{IdentityKey: true}, "x"); err == nil {
		t.Fatal("a call over calls_per_day was answered")
	}
	rs := rg.receipts(t)
	if last := rs[len(rs)-1]; last.Reason != ReasonCallsPerDay {
		t.Fatalf("last: %+v", last)
	}
	// Refusals over the day's limits are held to the same rate.
	for i := 0; i < refusalBurst+5; i++ {
		_, _ = w.GetPublicKey(context.Background(), wallet.GetPublicKeyArgs{IdentityKey: true}, "x")
	}
	if n := len(rg.receipts(t)); n > len(rs)+refusalBurst {
		t.Fatalf("%d lines past the calls per day; want at most the burst", n-len(rs))
	}
}

func TestGateRefundsOnlyAWalletError(t *testing.T) {
	plain := func(w wallet.Interface) wallet.Interface { return w }
	pl := pol{allow: []string{"wallet:createAction"}, perCall: 10_000, perDay: 100_000}
	cases := []struct {
		name   string
		wrap   func(wallet.Interface) wallet.Interface
		err    error
		refund bool
	}{
		{"the in-process wallet's own error", own, errors.New("insufficient funds"), true},
		{"a listed error before broadcast", ownBefore, fmt.Errorf("create action failed: %w", errBeforeBroadcast), true},
		{"an error not listed as before broadcast", ownBefore, errors.New("broadcast failed"), false},
		{"a net.Error, marked", own, fmt.Errorf("x: %w", &net.OpError{Op: "dial", Err: errors.New("refused")}), false},
		{"io.EOF, marked", own, fmt.Errorf("x: %w", io.EOF), false},
		{"io.ErrUnexpectedEOF, marked", own, fmt.Errorf("x: %w", io.ErrUnexpectedEOF), false},
		{"os.ErrDeadlineExceeded, marked", own, fmt.Errorf("x: %w", os.ErrDeadlineExceeded), false},
		{"a net.Error behind a listed error", ownBefore, errors.Join(errBeforeBroadcast, &net.OpError{Op: "read", Err: errors.New("reset")}), false},
		{"a wallet error", plain, &wallet.Error{Code: 1, Message: "insufficient funds"}, true},
		{"a wallet error, wrapped", plain, fmt.Errorf("remote: %w", &wallet.Error{Code: 1, Message: "no"}), true},
		{"an unmarked error", plain, errors.New("insufficient funds"), false},
		{"a stream reset", plain, errors.New("http2: stream closed"), false},
		{"a GOAWAY", plain, errors.New("http2: server sent GOAWAY and closed the connection"), false},
		{"an answer that does not decode", plain, fmt.Errorf("decode: %w", io.ErrUnexpectedEOF), false},
		{"a gate's refusal on the way", plain, fmt.Errorf("x: %w", wirewallet.ErrRefused), false},
		{"a context error, marked", own, fmt.Errorf("x: %w", context.DeadlineExceeded), false},
	}
	for _, c := range cases {
		ck := key(t)
		rg := newRigWith(t, policyFor(ck, pl), c.wrap)
		rg.wallet.fail.Store(c.err)
		_ = createAction(rg.client(hexKey(ck)), 100)
		want := uint64(100 + actionFee)
		if c.refund {
			want = 0
		}
		if got := rg.gate.Log.Spent(hexKey(ck)); got != want {
			t.Errorf("%s: spent %d, want %d", c.name, got, want)
		}
	}
	ck := key(t)
	rg := newRig(t, policyFor(ck, pl))
	rg.wallet.hang.Store(true)
	_ = createAction(rg.client(hexKey(ck)), 100)
	if got := rg.gate.Log.Spent(hexKey(ck)); got != 100+actionFee {
		t.Fatalf("a timed-out call gave its spend back: %d", got)
	}
	rs := rg.receipts(t)
	if d := rs[len(rs)-1]; d.Event != EventDone || d.Refund || d.OK == nil || *d.OK {
		t.Fatalf("the timed-out done line: %+v", d)
	}
}

func TestFlushKeepsCountsItCouldNotWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.log")
	l, err := OpenLog(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	l.Count(ReasonUnauthenticated, "")
	l.Count(ReasonUnknownCaller, strings.Repeat("ab", 33))
	f := l.f
	l.f, _ = os.Open(path) // read-only: the append fails
	if err := l.Flush(); err == nil {
		t.Fatal("a flush to a log that cannot be written")
	}
	_ = l.f.Close()
	l.f, l.broken = f, nil
	if err := l.Flush(); err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	rs := readReceipts(t, path)
	if len(rs) != 1 || rs[0].Counts[ReasonUnauthenticated] != 1 || rs[0].Counts[ReasonUnknownCaller] != 1 || len(rs[0].Prefixes) != 1 {
		t.Fatalf("receipts: %+v", rs)
	}
}

func TestGateFailsClosedWhenLogCannotBeWritten(t *testing.T) {
	ck := key(t)
	rg := newRig(t, policyFor(ck, identityOnly))
	_ = rg.gate.Log.f.Close()
	_, err := rg.client(hexKey(ck)).GetPublicKey(context.Background(), wallet.GetPublicKeyArgs{IdentityKey: true}, "x")
	if err == nil || rg.wallet.n.Load() != 0 {
		t.Fatalf("an unrecorded call went on: err %v, wallet calls %d", err, rg.wallet.n.Load())
	}
}

// anyCalls allows any number of calls that spend nothing.
var anyCalls = Limits{CallsPerDay: 1 << 40}

func writeLines(t *testing.T, path string, n int) {
	t.Helper()
	l, err := OpenLog(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := l.Decide(Receipt{Call: "getHeight", Allow: true}, anyCalls); err != nil {
			t.Fatal(err)
		}
	}
	_ = l.Close()
}

func TestLogChain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "r.log")
	writeLines(t, path, 3)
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
	l, err := OpenLog(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := l.Decide(Receipt{Call: "getHeight", Allow: true}, anyCalls)
	if err != nil || rc.Seq != 4 {
		t.Fatalf("seq %d %v", rc.Seq, err)
	}
	_ = l.Close()
}

func TestLogRecoversACutLastLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.log")
	l, err := OpenLog(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Decide(Receipt{Call: "createAction", Caller: "c", Allow: true, Spend: 500}, Limits{SpendPerDay: 1000, CallsPerDay: 1 << 40}); err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	f, _ := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	_, _ = f.WriteString(`{"seq":2,"time":"2026`)
	_ = f.Close()
	raw, _ := os.ReadFile(path)
	if _, err := VerifyLog(bytes.NewReader(raw)); !errors.Is(err, ErrChain) {
		t.Fatalf("VerifyLog of a cut line: %v", err)
	}
	l, err = OpenLog(path, nil)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if got := l.Spent("c"); got != 500 {
		t.Fatalf("spend after recovery %d", got)
	}
	_ = l.Close()
	rs := readReceipts(t, path)
	if len(rs) != 2 || rs[1].Event != EventRecovered {
		t.Fatalf("receipts: %+v", rs)
	}
	raw, _ = os.ReadFile(path)
	if n, err := VerifyLog(bytes.NewReader(raw)); err != nil || n != 2 {
		t.Fatalf("recovered log: %d %v", n, err)
	}
}

func TestLogRotationCarriesTheChainAndTheDay(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "r.log")
	l, err := OpenLog(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	lim := Limits{SpendPerDay: 1000, CallsPerDay: 3}
	d, err := l.Decide(Receipt{Call: "createAction", Caller: "c", Allow: true, Spend: 600}, lim)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Rotate(); err != nil {
		t.Fatal(err)
	}
	// The spend reserved before rotation is still pending: a refund after
	// it gives it back.
	if err := l.Done(d.Seq, nil, false, true); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Decide(Receipt{Call: "createAction", Caller: "c", Allow: true, Spend: 900}, lim); err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	l, err = OpenLog(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := l.Spent("c"); got != 900 {
		t.Fatalf("spend across rotation %d, want 900", got)
	}
	// The third call of the day, counted across files, is the last allowed.
	if rc, _ := l.Decide(Receipt{Call: "getHeight", Caller: "c", Allow: true}, lim); !rc.Allow {
		t.Fatal("the third call refused")
	}
	if rc, _ := l.Decide(Receipt{Call: "getHeight", Caller: "c", Allow: true}, lim); rc.Allow {
		t.Fatal("a fourth call allowed")
	}
	_ = l.Close()
	old, _ := filepath.Glob(path + ".*")
	if len(old) != 1 {
		t.Fatalf("rotated files: %v", old)
	}
	a, _ := os.ReadFile(old[0])
	b, _ := os.ReadFile(path)
	if n, err := VerifyLog(bytes.NewReader(append(a, b...))); err != nil || n != 6 {
		t.Fatalf("the chain across files: %d %v", n, err)
	}
}

// keySet lists callers by key, with no limits.
type keySet map[string]bool

func (k keySet) Known(c *ec.PublicKey) bool          { return c != nil && k[hex.EncodeToString(c.Compressed())] }
func (keySet) Limits(*ec.PublicKey) Limits           { return Limits{} }
func (k keySet) add(c *ec.PrivateKey) *ec.PrivateKey { k[hexKey(c)] = true; return c }

// sessionRig is a Sessions with a clock the test moves.
type sessionRig struct {
	s   *Sessions
	now time.Time
	n   int
}

func newSessionRig(callers Callers, limit int) *sessionRig {
	r := &sessionRig{now: time.Now()}
	r.s = NewSessions(callers, limit, time.Minute)
	r.s.now = func() time.Time { return r.now }
	return r
}

// handshake adds a session for k, as go-sdk does on an initial request.
func (r *sessionRig) handshake(k *ec.PrivateKey) (string, error) {
	r.n++
	nonce := fmt.Sprint("s", r.n)
	p := &auth.PeerSession{IsAuthenticated: true, SessionNonce: nonce, PeerIdentityKey: k.PubKey(), LastUpdate: r.now.UnixMilli()}
	return nonce, r.s.AddSession(p)
}

// confirm is the first signed message on a session.
func (r *sessionRig) confirm(t *testing.T, nonce string) {
	t.Helper()
	if !r.s.ClaimMessageNonce(nonce, "m-"+nonce) {
		t.Fatalf("%s not confirmed", nonce)
	}
}

func TestSessionsBoundAndExpire(t *testing.T) {
	listed := keySet{}
	a, b, c := listed.add(key(t)), listed.add(key(t)), listed.add(key(t))
	r := newSessionRig(listed, 2)
	na, _ := r.handshake(a)
	nb, _ := r.handshake(b)
	r.confirm(t, na)
	r.confirm(t, nb)
	// Full of confirmed sessions: a new one is refused, none ended.
	if _, err := r.handshake(c); !errors.Is(err, ErrSessionsFull) {
		t.Fatalf("past the bound: %v", err)
	}
	if !r.s.HasSession(na) || !r.s.HasSession(nb) {
		t.Fatal("a confirmed session was ended for a new one")
	}
	r.s.Sweep(r.now.Add(2 * time.Minute))
	if r.s.Len() != 0 {
		t.Fatal("idle sessions kept")
	}
	nc, err := r.handshake(c)
	if err != nil {
		t.Fatal(err)
	}
	if !r.s.ClaimMessageNonce(nc, "n1") || r.s.ClaimMessageNonce(nc, "n1") {
		t.Fatal("a message nonce claimed twice")
	}
	// A pending session not confirmed within PendingTTL ends.
	np, _ := r.handshake(a)
	r.now = r.now.Add(PendingTTL + time.Second)
	r.s.Sweep(r.now)
	if r.s.HasSession(np) {
		t.Fatal("a pending session outlived PendingTTL")
	}
}

func TestSessionsOnlyForListedCallers(t *testing.T) {
	listed := keySet{}
	caller, stranger := listed.add(key(t)), key(t)
	r := newSessionRig(listed, 1000)
	if _, err := r.handshake(stranger); !errors.Is(err, ErrSessionCaller) {
		t.Fatalf("a stranger's session: %v", err)
	}
	if r.s.ClaimInitialRequestNonce(stranger.PubKey().ToDERHex(), "n") {
		t.Fatal("a stranger's handshake nonce was kept")
	}
	if !r.s.ClaimInitialRequestNonce(caller.PubKey().ToDERHex(), "n") || r.s.ClaimInitialRequestNonce(caller.PubKey().ToDERHex(), "n") {
		t.Fatal("a listed caller's handshake nonce")
	}
	// One caller holds at most MaxSessionsPerIdentity confirmed sessions;
	// past that a new one is refused.
	for i := 0; i < MaxSessionsPerIdentity; i++ {
		n, err := r.handshake(caller)
		if err != nil {
			t.Fatal(err)
		}
		r.confirm(t, n)
	}
	if _, err := r.handshake(caller); !errors.Is(err, ErrSessionsFull) {
		t.Fatalf("past MaxSessionsPerIdentity: %v", err)
	}
}

// Someone who knows a listed key, but not its private half, can make
// pending sessions for it and cannot end the caller's confirmed one, nor
// be chosen over it.
func TestSessionsAClaimedKeyCannotEndAConfirmedSession(t *testing.T) {
	listed := keySet{}
	caller := listed.add(key(t))
	r := newSessionRig(listed, 4)
	mine, err := r.handshake(caller)
	if err != nil {
		t.Fatal(err)
	}
	r.confirm(t, mine)
	for i := 0; i < 100; i++ {
		r.now = r.now.Add(time.Millisecond)
		if _, err := r.handshake(caller); err != nil {
			t.Fatalf("handshake %d: %v", i, err)
		}
	}
	if !r.s.HasSession(mine) {
		t.Fatal("the caller's confirmed session was ended")
	}
	if n := r.s.Len(); n != 1+MaxPendingPerIdentity {
		t.Fatalf("%d sessions held; want the confirmed one and %d pending", n, MaxPendingPerIdentity)
	}
	got, err := r.s.GetSession(caller.PubKey().ToDERHex())
	if err != nil || got.SessionNonce != mine {
		t.Fatalf("by key: %v %v", got, err)
	}
	// Other callers' pending sessions make room for one another, never
	// for the caller's confirmed session.
	other := listed.add(key(t))
	for i := 0; i < 10; i++ {
		if _, err := r.handshake(other); err != nil {
			t.Fatal(err)
		}
	}
	if !r.s.HasSession(mine) || r.s.Len() > 4 {
		t.Fatalf("held %d", r.s.Len())
	}
}

// readChain reads the rotated files in order and then the log, as one.
func readChain(t *testing.T, path string) []byte {
	t.Helper()
	rotated, _ := filepath.Glob(path + ".[0-9]*")
	var all []byte
	for _, r := range append(rotated, path) {
		b, err := os.ReadFile(r)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, b...)
	}
	return all
}

func TestLogRotationSurvivesACrashAtEachStep(t *testing.T) {
	lim := Limits{SpendPerDay: 1000, CallsPerDay: 1 << 40}
	for step := stepTmpWritten; step <= stepDirSynced; step++ {
		path := filepath.Join(t.TempDir(), "r.log")
		l, err := OpenLog(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.Decide(Receipt{Call: "createAction", Caller: "c", Allow: true, Spend: 600}, lim); err != nil {
			t.Fatal(err)
		}
		crash := errors.New("crash")
		rotateStep = func(n int) error {
			if n == step {
				return crash
			}
			return nil
		}
		err = l.Rotate()
		rotateStep = nil
		if !errors.Is(err, crash) {
			t.Fatalf("step %d: %v", step, err)
		}
		// After the first rename the log takes nothing more.
		if _, err := l.Decide(Receipt{Call: "getHeight", Caller: "c", Allow: true}, lim); (err != nil) != (step >= stepOldAside) {
			t.Fatalf("step %d: appending after the crash: %v", step, err)
		}
		_ = l.f.Close()
		l, err = OpenLog(path, nil)
		if err != nil {
			t.Fatalf("step %d: reopen: %v", step, err)
		}
		if got := l.Spent("c"); got != 600 {
			t.Fatalf("step %d: spend after the crash %d, want 600", step, got)
		}
		if _, err := l.Decide(Receipt{Call: "getHeight", Caller: "c", Allow: true}, lim); err != nil {
			t.Fatalf("step %d: append after reopen: %v", step, err)
		}
		_ = l.Close()
		if _, err := os.Stat(path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("step %d: path.tmp left", step)
		}
		if _, err := VerifyLog(bytes.NewReader(readChain(t, path))); err != nil {
			t.Fatalf("step %d: the chain: %v", step, err)
		}
	}
}

func TestLogRefusesAMissingLogBesideRotatedFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.log")
	writeLines(t, path, 2)
	l, err := OpenLog(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Rotate(); err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	for name, damage := range map[string]func() error{
		"missing": func() error { return os.Remove(path) },
		"empty":   func() error { return os.WriteFile(path, nil, 0o600) },
	} {
		saved, _ := os.ReadFile(path)
		if err := damage(); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenLog(path, nil); !errors.Is(err, ErrRotation) {
			t.Errorf("%s: %v, want ErrRotation", name, err)
		}
		_ = os.WriteFile(path, saved, 0o600)
	}
}

func TestLogRotationRefusesAnOversizeCheckpoint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.log")
	l, err := OpenLog(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	l.mu.Lock()
	l.rollDay(time.Now().UTC())
	for i := 0; i < 20000; i++ {
		l.spent[fmt.Sprintf("%066d", i)] = 1
	}
	l.mu.Unlock()
	if err := l.Rotate(); err == nil {
		t.Fatal("an oversize checkpoint was written")
	}
	if _, err := l.Decide(Receipt{Call: "getHeight", Caller: "c", Allow: true}, anyCalls); err != nil {
		t.Fatalf("the log after a refused rotation: %v", err)
	}
	if rotated, _ := filepath.Glob(path + ".*"); len(rotated) != 0 {
		t.Fatalf("files left: %v", rotated)
	}
}

func TestLogRotationDropsEarlierDaysPending(t *testing.T) {
	day := time.Now().UTC()
	clock := func() time.Time { return day }
	path := filepath.Join(t.TempDir(), "r.log")
	l, err := OpenLog(path, clock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Decide(Receipt{Call: "createAction", Caller: "c", Allow: true, Spend: 100}, Limits{SpendPerDay: 1000, CallsPerDay: 1 << 40}); err != nil {
		t.Fatal(err)
	}
	day = day.Add(48 * time.Hour)
	if err := l.Rotate(); err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	rs := readReceipts(t, path)
	if len(rs) != 1 || rs[0].Checkpoint == nil || len(rs[0].Checkpoint.Pending) != 0 {
		t.Fatalf("checkpoint: %+v", rs[0].Checkpoint)
	}
}

// A checkpoint left by a cut rotation that carries less than the rotated
// file shows is not put in place.
func TestLogRefusesACheckpointThatForgetsSpend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.log")
	l, err := OpenLog(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	lim := Limits{SpendPerDay: 1000, CallsPerDay: 1 << 40}
	if _, err := l.Decide(Receipt{Call: "createAction", Caller: "c", Allow: true, Spend: 600}, lim); err != nil {
		t.Fatal(err)
	}
	crash := errors.New("crash")
	rotateStep = func(n int) error {
		if n == stepOldAside {
			return crash
		}
		return nil
	}
	err = l.Rotate()
	rotateStep = nil
	if !errors.Is(err, crash) {
		t.Fatal(err)
	}
	_ = l.f.Close()
	tmp := path + ".tmp"
	raw, _ := os.ReadFile(tmp)
	if err := os.WriteFile(tmp, bytes.Replace(raw, []byte(`"c":600`), []byte(`"c":1`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLog(path, nil); !errors.Is(err, ErrRotation) {
		t.Fatalf("a checkpoint that forgets spend: %v", err)
	}
}

func TestClipKeepsRunesWhole(t *testing.T) {
	s := strings.Repeat("a", notifyField-1) + "é" + "tail"
	got := clip(s)
	if !utf8.ValidString(got) || len(got) > notifyField+len("…") {
		t.Fatalf("%q", got)
	}
	if clip("short") != "short" {
		t.Fatal("a short field was clipped")
	}
}
