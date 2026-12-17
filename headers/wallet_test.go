package headers

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeWallet answers the two header calls of a BRC-100 wallet's HTTP
// interface as the SDK's wallet client sends them: a POST for each call, the
// arguments as JSON, the caller in the Originator header.
type fakeWallet struct {
	mu          sync.Mutex
	tip         uint32
	headers     map[uint32][]byte
	failing     bool
	originators []string
}

func (f *fakeWallet) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.originators = append(f.originators, r.Header.Get("Originator"))
		if r.Method != http.MethodPost || r.Header.Get("Originator") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/getHeight":
			if f.failing {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"height": f.tip})
		case "/getHeaderForHeight":
			var args struct {
				Height uint32 `json:"height"`
			}
			if err := json.NewDecoder(r.Body).Decode(&args); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			raw, ok := f.headers[args.Height]
			if !ok {
				// What a wallet answers for a height it cannot serve.
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"status":"error","code":"ERR_INVALID_PARAMETER","description":"no header"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"header": hex.EncodeToString(raw)})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// header900000 is the 80 bytes of mainnet block 900,000, from the answer
// captured from a public source.
func header900000(t *testing.T) []byte {
	t.Helper()
	var w wireHeader
	if err := json.Unmarshal(sourceFixture(t, "woc-main-900000"), &w); err != nil {
		t.Fatal(err)
	}
	h, err := w.decode()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.check(900000, MainnetMinDifficulty); err != nil {
		t.Fatal(err)
	}
	return h.serialize()
}

func TestParseWallet(t *testing.T) {
	kind, base, network, err := Parse("wallet:http://127.0.0.1:3321/")
	if err != nil || kind != Wallet || base != "http://127.0.0.1:3321" || network != Mainnet || kind.String() != "wallet" {
		t.Fatalf("Parse = %v %q %q %v", kind, base, network, err)
	}
	for _, bad := range []string{"wallet:", "wallet:127.0.0.1:3321", "wallet:ftp://x"} {
		if _, _, _, err := Parse(bad); !errors.Is(err, ErrSource) {
			t.Errorf("Parse(%q) = %v, want ErrSource", bad, err)
		}
	}
}

func TestAWalletsHeaderValidates(t *testing.T) {
	f := &fakeWallet{tip: 900010, headers: map[uint32][]byte{900000: header900000(t)}}
	srv := f.serve(t)
	c := client(srv, Wallet, Mainnet)
	ctx := context.Background()

	ok, err := c.IsValidRootForHeight(ctx, mustHash(t, root900000), 900000)
	if err != nil || !ok {
		t.Fatalf("a real mainnet header from a wallet: %v %v", ok, err)
	}
	if ok, err := c.IsValidRootForHeight(ctx, mustHash(t, strings.Repeat("11", 32)), 900000); err != nil || ok {
		t.Fatalf("a wrong root must be false, not an error: %v %v", ok, err)
	}
	if h, err := c.CurrentHeight(ctx); err != nil || h != 900010 {
		t.Fatalf("height: %d %v", h, err)
	}
	for _, o := range f.originators {
		if o != DefaultOriginator {
			t.Fatalf("originator %q, want %q", o, DefaultOriginator)
		}
	}
	named := client(srv, Wallet, Mainnet)
	named.Originator = "bdns"
	if _, err := named.CurrentHeight(ctx); err != nil || f.originators[len(f.originators)-1] != "bdns" {
		t.Fatalf("a named originator: %v %q", err, f.originators[len(f.originators)-1])
	}
}

// A wallet has one way to say no. Above its height that is "not yet"; at or
// below it, or when it cannot say its height, it is the wallet failing.
func TestAWalletsNoIsNotYetOnlyAboveItsHeight(t *testing.T) {
	f := &fakeWallet{tip: 900010, headers: map[uint32][]byte{900000: header900000(t)}}
	srv := f.serve(t)
	root := mustHash(t, root900000)
	ctx := context.Background()

	if ok, err := client(srv, Wallet, Mainnet).IsValidRootForHeight(ctx, root, 900011); ok || !errors.Is(err, ErrNotReached) {
		t.Fatalf("above the wallet's height: %v %v, want ErrNotReached", ok, err)
	}
	if ok, err := client(srv, Wallet, Mainnet).IsValidRootForHeight(ctx, root, 900005); ok || err == nil {
		t.Fatalf("a height the wallet should hold: %v %v, want an error", ok, err)
	}
	f.mu.Lock()
	f.failing = true
	f.mu.Unlock()
	if ok, err := client(srv, Wallet, Mainnet).IsValidRootForHeight(ctx, root, 900011); ok || err == nil {
		t.Fatalf("a wallet that cannot say its height: %v %v, want an error", ok, err)
	}
	if _, err := client(srv, Wallet, Mainnet).CurrentHeight(ctx); err == nil {
		t.Fatal("a failing wallet's height must be an error")
	}
}

func TestAWalletIsHeldToTheWork(t *testing.T) {
	// A header anyone can mine, at a mainnet height.
	forged := mustHash(t, strings.Repeat("cd", 32))
	var w wireHeader
	if err := json.Unmarshal(mine(t, 900000, forged), &w); err != nil {
		t.Fatal(err)
	}
	h, err := w.decode()
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeWallet{tip: 900010, headers: map[uint32][]byte{900000: h.serialize(), 900001: []byte("short")}}
	srv := f.serve(t)
	ctx := context.Background()

	if ok, err := client(srv, Wallet, Mainnet).IsValidRootForHeight(ctx, forged, 900000); ok || !errors.Is(err, ErrProofOfWork) {
		t.Fatalf("mainnet: %v %v, want ErrProofOfWork", ok, err)
	}
	if ok, err := client(srv, Wallet, Regtest).IsValidRootForHeight(ctx, forged, 900000); err != nil || !ok {
		t.Fatalf("a chain with no floor: %v %v", ok, err)
	}
	if ok, err := client(srv, Wallet, Mainnet).IsValidRootForHeight(ctx, forged, 900001); ok || err == nil {
		t.Fatalf("a header that is not 80 bytes: %v %v, want an error", ok, err)
	}
}

// A wallet's 200 that carries no header, or no height, is a broken answer,
// never "not yet" and never a height of zero.
func TestAWalletsEmptyAnswerIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	ctx := context.Background()
	if ok, err := client(srv, Wallet, Mainnet).IsValidRootForHeight(ctx, mustHash(t, root900000), 900000); ok || err == nil {
		t.Fatalf("a 200 with no header: %v %v, want an error", ok, err)
	}
	if h, err := client(srv, Wallet, Mainnet).CurrentHeight(ctx); err == nil {
		t.Fatalf("a 200 with no height: %d, want an error", h)
	}
}
