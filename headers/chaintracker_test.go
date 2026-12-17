package headers

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
)

// fixture reads one of the bridge's OWN generated response bodies, vendored
// verbatim into testdata/fixtures. Testing against a hand-written body would
// only prove this client agrees with itself.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "testdata", "fixtures", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fixtureField(t *testing.T, name, field string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(fixture(t, name), &m); err != nil {
		t.Fatal(err)
	}
	s, _ := m[field].(string)
	return s
}

func serve(t *testing.T, routes map[string]func(w http.ResponseWriter)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept"); got != "application/json" {
			t.Errorf("%s was asked with Accept %q, want application/json", r.URL.Path, got)
		}
		h, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("content-type", "application/json")
		h(w)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestValidRootAgainstTheBridgesOwnBytes(t *testing.T) {
	srv := serve(t, map[string]func(w http.ResponseWriter){
		"/v1/root/101": func(w http.ResponseWriter) { _, _ = w.Write(fixture(t, "v1_root_known")) },
	})
	root, err := chainhash.NewHashFromHex(fixtureField(t, "v1_root_known", "merkleRoot"))
	if err != nil {
		t.Fatal(err)
	}
	ok, err := New(srv.URL).IsValidRootForHeight(context.Background(), root, 101)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("the bridge's own root did not validate")
	}
}

func TestWrongRootIsFalseNotAnError(t *testing.T) {
	srv := serve(t, map[string]func(w http.ResponseWriter){
		"/v1/root/101": func(w http.ResponseWriter) { _, _ = w.Write(fixture(t, "v1_root_known")) },
	})
	other, err := chainhash.NewHashFromHex(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	ok, err := New(srv.URL).IsValidRootForHeight(context.Background(), other, 101)
	if err != nil {
		t.Fatalf("a mismatching root should be a plain false, got err %v", err)
	}
	if ok {
		t.Fatal("a root the chain does not commit to validated")
	}
}

// tipAt is a native tip route at height.
func tipAt(height uint32) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		_, _ = fmt.Fprintf(w, `{"height":%d,"hash":"%s"}`, height, strings.Repeat("00", 32))
	}
}

// The distinction this whole client exists to get right. A height above the
// source's tip is "cannot check yet" (ErrNotReached), whatever root is asked
// about. A height the source is past and holds nothing at is a plain no. A
// broken service is "something is wrong". A verifier that cannot tell them
// apart either accepts forgeries during an outage or rejects good proofs
// during one.
func TestNotYetAndBrokenAreDifferent(t *testing.T) {
	gone := func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write(fixture(t, "v1_root_unknown"))
	}
	root, _ := chainhash.NewHashFromHex(strings.Repeat("ab", 32))

	behind := serve(t, map[string]func(w http.ResponseWriter){"/v1/root/999999": gone, "/v1/tip": tipAt(999998)})
	if ok, err := New(behind.URL).IsValidRootForHeight(context.Background(), root, 999999); ok || !errors.Is(err, ErrNotReached) {
		t.Fatalf("a height above the tip: (%v, %v), want ErrNotReached", ok, err)
	}
	past := serve(t, map[string]func(w http.ResponseWriter){"/v1/root/999999": gone, "/v1/tip": tipAt(999999)})
	if ok, err := New(past.URL).IsValidRootForHeight(context.Background(), root, 999999); ok || err != nil {
		t.Fatalf("no header at a height the source has reached: (%v, %v), want (false, nil)", ok, err)
	}
	// A source that says "no header there" and cannot say its tip gives no
	// verdict: behind and absent cannot be told apart without the tip.
	noTip := serve(t, map[string]func(w http.ResponseWriter){"/v1/root/999999": gone})
	if ok, err := New(noTip.URL).IsValidRootForHeight(context.Background(), root, 999999); ok || err == nil || errors.Is(err, ErrNotReached) {
		t.Fatalf("no header and no tip: (%v, %v), want another error", ok, err)
	}

	broken := serve(t, map[string]func(w http.ResponseWriter){
		"/v1/root/101": func(w http.ResponseWriter) { w.WriteHeader(http.StatusInternalServerError) },
	})
	if _, err := New(broken.URL).IsValidRootForHeight(context.Background(), root, 101); err == nil {
		t.Fatal("a 500 from the header service was read as a failed proof")
	}
}

// Only a 404 is "not held yet" and only a 200 is an answer: a 4xx that is
// not 404 is an error like any other, and so is a 2xx that is not 200.
func TestOnlyA404IsNotYetAndOnlyA200IsAnAnswer(t *testing.T) {
	srv := serve(t, map[string]func(w http.ResponseWriter){
		"/v1/root/7": func(w http.ResponseWriter) { w.WriteHeader(http.StatusGone) },
		"/v1/tip":    func(w http.ResponseWriter) { w.WriteHeader(http.StatusNoContent) },
	})
	root, _ := chainhash.NewHashFromHex(strings.Repeat("ab", 32))
	_, err := New(srv.URL).IsValidRootForHeight(context.Background(), root, 7)
	if want := "header service: root for height 7: status 410"; err == nil || err.Error() != want {
		t.Errorf("root 410: got %v, want %q", err, want)
	}
	_, err = New(srv.URL).CurrentHeight(context.Background())
	if want := "header service: tip: status 204"; err == nil || err.Error() != want {
		t.Errorf("tip 204: got %v, want %q", err, want)
	}
}

func TestCurrentHeightFromTheBridgesOwnBytes(t *testing.T) {
	srv := serve(t, map[string]func(w http.ResponseWriter){
		"/v1/tip": func(w http.ResponseWriter) { _, _ = w.Write(fixture(t, "v1_tip")) },
	})
	h, err := New(srv.URL).CurrentHeight(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if h != 101 {
		t.Fatalf("height = %d, want 101 (the fixture's)", h)
	}
}

// A byte-reversed root is the failure with no symptom: the service answers
// 200 throughout and every comparison fails. Pin it as a mismatch rather than
// an error so the reading is unambiguous.
func TestReversedRootDoesNotValidate(t *testing.T) {
	display := fixtureField(t, "v1_root_known", "merkleRoot")
	root, err := chainhash.NewHashFromHex(display)
	if err != nil {
		t.Fatal(err)
	}
	reversed := make([]byte, len(root))
	for i := range root {
		reversed[i] = root[len(root)-1-i]
	}
	var m map[string]any
	if err := json.Unmarshal(fixture(t, "v1_root_known"), &m); err != nil {
		t.Fatal(err)
	}
	m["merkleRoot"] = chainhash.Hash(reversed).String()
	bad, _ := json.Marshal(m)

	srv := serve(t, map[string]func(w http.ResponseWriter){
		"/v1/root/101": func(w http.ResponseWriter) { _, _ = w.Write(bad) },
	})
	ok, err := New(srv.URL).IsValidRootForHeight(context.Background(), root, 101)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("a reversed root validated")
	}
}

// The root is compared without case, so a service that renders it in
// capitals still validates a proof. The fixture's root is all digits, so the
// bridge's answer is given a root with letters in it.
func TestUpperCaseRootValidates(t *testing.T) {
	const display = "00000000000000000000000000000000000000000000000000000000deadbeef"
	upper := strings.ToUpper(display)
	root, err := chainhash.NewHashFromHex(display)
	if err != nil {
		t.Fatal(err)
	}
	if root.String() != display {
		t.Fatalf("the root renders as %s, not %s", root, display)
	}
	var m map[string]any
	if err := json.Unmarshal(fixture(t, "v1_root_known"), &m); err != nil {
		t.Fatal(err)
	}
	m["merkleRoot"] = upper
	body, _ := json.Marshal(m)
	srv := serve(t, map[string]func(w http.ResponseWriter){
		"/v1/root/101": func(w http.ResponseWriter) { _, _ = w.Write(body) },
	})
	ok, err := New(srv.URL).IsValidRootForHeight(context.Background(), root, 101)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("the root in capitals did not validate")
	}
}

func TestBaseWithTrailingSlash(t *testing.T) {
	srv := serve(t, map[string]func(w http.ResponseWriter){
		"/v1/tip": func(w http.ResponseWriter) { _, _ = w.Write(fixture(t, "v1_tip")) },
	})
	c := &Client{Base: srv.URL + "/"}
	if _, err := c.CurrentHeight(context.Background()); err != nil {
		t.Fatalf("a base with a trailing slash produced a double slash: %v", err)
	}
}

// A body one byte over the bound is refused rather than truncated. Truncation
// is the worse of the two failures: the prefix that survives the cut still
// parses often enough to be believed, and nothing downstream can tell a
// clipped answer about the chain from a complete one.
func TestBodyOverTheBoundIsRefusedNotTruncated(t *testing.T) {
	tip := func(size int) []byte {
		head, tail := []byte(`{"height":101,"hash":"`), []byte(`"}`)
		pad := size - len(head) - len(tail)
		if pad < 0 {
			t.Fatalf("a tip answer cannot be shaped to %d bytes", size)
		}
		return append(append(head, bytes.Repeat([]byte("a"), pad)...), tail...)
	}

	atBound := serve(t, map[string]func(w http.ResponseWriter){
		"/v1/tip": func(w http.ResponseWriter) { _, _ = w.Write(tip(maxBody)) },
	})
	h, err := New(atBound.URL).CurrentHeight(context.Background())
	if err != nil {
		t.Fatalf("a body of exactly %d bytes was refused: %v", maxBody, err)
	}
	if h != 101 {
		t.Fatalf("height = %d, want 101", h)
	}

	over := serve(t, map[string]func(w http.ResponseWriter){
		"/v1/tip": func(w http.ResponseWriter) { _, _ = w.Write(tip(maxBody + 1)) },
	})
	_, err = New(over.URL).CurrentHeight(context.Background())
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("one byte over the bound: %v, want ErrBodyTooLarge", err)
	}
	if !strings.Contains(err.Error(), strconv.Itoa(maxBody)) {
		t.Fatalf("the refusal does not name the bound: %v", err)
	}
}

// The default client takes no proxy. A header read is the root of trust for
// every proof, so a host named only by HTTP_PROXY must not get to answer for
// the chain. A caller that needs one supplies its own client, where the
// configuration can see it.
func TestDefaultClientTakesNoProxyAndTheCallersClientWins(t *testing.T) {
	tr, ok := New("https://headers.example").httpClient().Transport.(*http.Transport)
	if !ok {
		t.Fatal("the default client has no transport of its own, so it follows HTTP_PROXY from the environment")
	}
	if tr.Proxy != nil {
		t.Fatal("the default transport asks a proxy function where to send a header read")
	}
	mine := &http.Client{Timeout: time.Second}
	if got := (&Client{Base: "https://headers.example", HTTP: mine}).httpClient(); got != mine {
		t.Fatal("a caller-supplied client was replaced")
	}
}

// A nil root is no root the chain commits to: the answer is false, and the
// header service is not asked.
func TestANilRootIsFalseAndAsksNothing(t *testing.T) {
	var asked atomic.Int32
	srv := serve(t, map[string]func(w http.ResponseWriter){
		"/v1/root/101": func(w http.ResponseWriter) {
			asked.Add(1)
			_, _ = w.Write(fixture(t, "v1_root_known"))
		},
	})
	ok, err := New(srv.URL).IsValidRootForHeight(context.Background(), nil, 101)
	if ok || err != nil {
		t.Fatalf("a nil root gave %v, %v; want false and no error", ok, err)
	}
	if n := asked.Load(); n != 0 {
		t.Fatalf("the header service was asked %d time(s) about a nil root", n)
	}
}

// The default client: the Timeout given, or 10s when none is; a 10s bound on
// the TLS handshake either way; verification on and TLS 1.2 at the least;
// and HTTP/2 still attempted, which a transport that sets its own TLS config
// and dialer loses unless it asks for it.
func TestDefaultClientPolicy(t *testing.T) {
	for _, tc := range []struct{ in, want time.Duration }{{0, 10 * time.Second}, {3 * time.Second, 3 * time.Second}} {
		c := (&Client{Base: "https://headers.example", Timeout: tc.in}).httpClient()
		if c.Timeout != tc.want {
			t.Errorf("Timeout %v: the client's timeout is %v, want %v", tc.in, c.Timeout, tc.want)
		}
		tr, ok := c.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("Timeout %v: transport is %T", tc.in, c.Transport)
		}
		if cfg := tr.TLSClientConfig; cfg == nil || cfg.MinVersion != tls.VersionTLS12 || cfg.InsecureSkipVerify {
			t.Errorf("Timeout %v: TLS config %+v, want verification on and TLS 1.2 at the least", tc.in, cfg)
		}
		if !tr.ForceAttemptHTTP2 {
			t.Errorf("Timeout %v: the transport no longer attempts HTTP/2", tc.in)
		}
		if tr.TLSHandshakeTimeout != 10*time.Second {
			t.Errorf("Timeout %v: the TLS handshake is bounded at %v, want 10s", tc.in, tr.TLSHandshakeTimeout)
		}
	}
}

// A web node checks two proofs per read at thousands of reads a second, all
// against one header service. The default transport kept two idle
// connections per host, so every other concurrent request closed its
// connection after use: one host held 28,230 sockets in TIME_WAIT and then
// failed to dial ("cannot assign requested address"). Concurrent requests
// must keep their connections for the next request, not close them.
func TestConcurrentRequestsReuseConnections(t *testing.T) {
	body := fixture(t, "v1_root_known")
	var closed atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write(body)
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			closed.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	root, err := chainhash.NewHashFromHex(fixtureField(t, "v1_root_known", "merkleRoot"))
	if err != nil {
		t.Fatal(err)
	}
	const workers, each = 32, 25
	c := New(srv.URL)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				// A height of its own each time, so no proven root is reused.
				if _, err := c.IsValidRootForHeight(context.Background(), root, uint32(1000+w*each+i)); err != nil {
					t.Error(err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	// Every connection closed while the requests ran is one the pool did not
	// keep: a socket in TIME_WAIT on a real host.
	time.Sleep(50 * time.Millisecond)
	if n := closed.Load(); n > 2 {
		t.Fatalf("%d requests from %d workers closed %d connections on the way, want none kept back", workers*each, workers, n)
	}
}

// The bridge dialect reuses a root it has been answered, as the public
// dialects do: two proofs at one height ask once.
func TestABridgeRootIsReused(t *testing.T) {
	var asked atomic.Int64
	srv := serve(t, map[string]func(w http.ResponseWriter){
		"/v1/root/101": func(w http.ResponseWriter) { asked.Add(1); _, _ = w.Write(fixture(t, "v1_root_known")) },
	})
	root, err := chainhash.NewHashFromHex(fixtureField(t, "v1_root_known", "merkleRoot"))
	if err != nil {
		t.Fatal(err)
	}
	other, _ := chainhash.NewHashFromHex(strings.Repeat("ab", 32))
	c := New(srv.URL)
	for i, tc := range []struct {
		root *chainhash.Hash
		want bool
	}{{root, true}, {root, true}, {other, false}} {
		ok, err := c.IsValidRootForHeight(context.Background(), tc.root, 101)
		if err != nil || ok != tc.want {
			t.Fatalf("call %d: (%v, %v), want (%v, nil)", i, ok, err, tc.want)
		}
	}
	// Two matches ask once; the mismatch asks again.
	if n := asked.Load(); n != 2 {
		t.Fatalf("three checks at one height asked the bridge %d times, want 2", n)
	}
}

// After a reorganisation the bridge answers a new root at a height it
// answered before: a proof against the new root asks again rather than fail
// on the kept one.
func TestABridgeMismatchAsksAgain(t *testing.T) {
	var second atomic.Bool
	other := strings.Repeat("ab", 32)
	srv := serve(t, map[string]func(w http.ResponseWriter){
		"/v1/root/101": func(w http.ResponseWriter) {
			if second.Load() {
				_, _ = w.Write([]byte(`{"height":101,"merkleRoot":"` + other + `"}`))
				return
			}
			_, _ = w.Write(fixture(t, "v1_root_known"))
		},
	})
	first, _ := chainhash.NewHashFromHex(fixtureField(t, "v1_root_known", "merkleRoot"))
	after, _ := chainhash.NewHashFromHex(other)
	c := New(srv.URL)
	if ok, err := c.IsValidRootForHeight(context.Background(), first, 101); !ok || err != nil {
		t.Fatalf("before: (%v, %v)", ok, err)
	}
	second.Store(true)
	if ok, err := c.IsValidRootForHeight(context.Background(), after, 101); !ok || err != nil {
		t.Fatalf("after the reorganisation: (%v, %v), want (true, nil)", ok, err)
	}
}

// Only an answer is reused: a height the bridge does not hold yet is asked
// again, so it validates once the bridge has it.
func TestABridgeNotYetIsNotReused(t *testing.T) {
	var held atomic.Bool
	srv := serve(t, map[string]func(w http.ResponseWriter){
		"/v1/root/101": func(w http.ResponseWriter) {
			if !held.Load() {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(fixture(t, "v1_root_known"))
		},
		"/v1/tip": func(w http.ResponseWriter) {
			if held.Load() {
				tipAt(101)(w)
				return
			}
			tipAt(100)(w)
		},
	})
	root, _ := chainhash.NewHashFromHex(fixtureField(t, "v1_root_known", "merkleRoot"))
	c := New(srv.URL)
	if ok, err := c.IsValidRootForHeight(context.Background(), root, 101); ok || !errors.Is(err, ErrNotReached) {
		t.Fatalf("not yet held: (%v, %v), want ErrNotReached", ok, err)
	}
	held.Store(true)
	if ok, err := c.IsValidRootForHeight(context.Background(), root, 101); !ok || err != nil {
		t.Fatalf("held now: (%v, %v), want (true, nil)", ok, err)
	}
}

// The block arrives between the root asking and the tip asking: the source
// is asked for the root once more, and a good proof is not refused.
func TestABlockThatArrivesBetweenTheAskingsIsRead(t *testing.T) {
	var asked atomic.Int32
	srv := serve(t, map[string]func(w http.ResponseWriter){
		"/v1/root/101": func(w http.ResponseWriter) {
			if asked.Add(1) == 1 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(fixture(t, "v1_root_known"))
		},
		"/v1/tip": tipAt(101),
	})
	root, _ := chainhash.NewHashFromHex(fixtureField(t, "v1_root_known", "merkleRoot"))
	if ok, err := New(srv.URL).IsValidRootForHeight(context.Background(), root, 101); !ok || err != nil {
		t.Fatalf("(%v, %v), want (true, nil)", ok, err)
	}
	if n := asked.Load(); n != 2 {
		t.Fatalf("the root was asked %d times, want 2", n)
	}
}
