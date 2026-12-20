package bstoreclient

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// The AWS documentation's Signature Version 4 example for S3, "GET Object"
// (a range request on examplebucket), with its published signature.
func TestAWSExampleGetObject(t *testing.T) {
	at := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	got := authorization("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", "GET", "/test.txt", "",
		[][2]string{{"host", "examplebucket.s3.amazonaws.com"}, {"range", "bytes=0-9"}, {"x-amz-content-sha256", emptySHA256}, {"x-amz-date", "20130524T000000Z"}},
		emptySHA256, at)
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " +
		"SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, " +
		"Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

const (
	access = "AKEXAMPLEACCESS"
	secret = "an-example-secret-of-some-length"
)

// verify checks a request's signature the way a gateway does, written
// apart from the client: the canonical request rebuilt from what arrived.
func verify(r *http.Request, body []byte) error {
	auth := r.Header.Get("Authorization")
	rest, ok := strings.CutPrefix(auth, "AWS4-HMAC-SHA256 ")
	if !ok {
		return errors.New("not AWS4-HMAC-SHA256")
	}
	parts := map[string]string{}
	for _, p := range strings.Split(rest, ", ") {
		k, v, _ := strings.Cut(p, "=")
		parts[k] = v
	}
	cred := strings.Split(parts["Credential"], "/")
	if len(cred) != 5 || cred[0] != access || cred[2] != "us-east-1" || cred[3] != "s3" || cred[4] != "aws4_request" {
		return fmt.Errorf("credential %q", parts["Credential"])
	}
	signed := strings.Split(parts["SignedHeaders"], ";")
	if !sort.StringsAreSorted(signed) {
		return errors.New("signed headers out of order")
	}
	need := map[string]bool{"host": false}
	for k := range r.Header {
		if lk := strings.ToLower(k); strings.HasPrefix(lk, "x-amz-") {
			need[lk] = false
		}
	}
	var canon strings.Builder
	for _, h := range signed {
		v := r.Header.Get(h)
		if h == "host" {
			v = r.Host
		}
		canon.WriteString(h + ":" + v + "\n")
		need[h] = true
	}
	for h, ok := range need {
		if !ok {
			return fmt.Errorf("%s is not signed", h)
		}
	}
	payload := r.Header.Get("X-Amz-Content-Sha256")
	sum := sha256.Sum256(body)
	if payload != hex.EncodeToString(sum[:]) {
		return errors.New("XAmzContentSHA256Mismatch")
	}
	date := r.Header.Get("X-Amz-Date")
	req := r.Method + "\n" + r.URL.EscapedPath() + "\n" + r.URL.RawQuery + "\n" + canon.String() + "\n" + parts["SignedHeaders"] + "\n" + payload
	rs := sha256.Sum256([]byte(req))
	sts := "AWS4-HMAC-SHA256\n" + date + "\n" + strings.Join(cred[1:], "/") + "\n" + hex.EncodeToString(rs[:])
	mac := func(k []byte, s string) []byte { h := hmac.New(sha256.New, k); h.Write([]byte(s)); return h.Sum(nil) }
	k := mac(mac(mac(mac([]byte("AWS4"+secret), cred[1]), cred[2]), cred[3]), cred[4])
	if hex.EncodeToString(mac(k, sts)) != parts["Signature"] {
		return errors.New("SignatureDoesNotMatch")
	}
	return nil
}

// gateway is a stand-in gateway holding objects by bucket and key.
type gateway struct {
	mu      sync.Mutex
	objects map[string][]byte
	status  int // answered to everything when set
	lie     int // a Content-Length this much over the body
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if err := verify(r, body); err != nil {
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(w, "<Error><Code>SignatureDoesNotMatch</Code><Message>%s</Message></Error>", err)
		return
	}
	if g.status != 0 {
		w.WriteHeader(g.status)
		_, _ = io.WriteString(w, "<Error><Code>SlowDown</Code><Message>shed\nnow</Message></Error>")
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		g.objects[r.URL.Path] = body
	case http.MethodGet, http.MethodHead:
		b, ok := g.objects[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "<Error><Code>NoSuchKey</Code><Message>absent</Message></Error>")
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(b)+g.lie))
		if r.Method == http.MethodGet {
			_, _ = w.Write(b)
		}
	}
}

func rig(t *testing.T) (*gateway, *Client) {
	t.Helper()
	g := &gateway{objects: map[string][]byte{}}
	s := httptest.NewServer(g)
	t.Cleanup(s.Close)
	c, err := New(Config{Endpoint: s.URL, AccessKey: access, SecretKey: NewSecret(secret)})
	if err != nil {
		t.Fatal(err)
	}
	return g, c
}

func TestPutGetHead(t *testing.T) {
	g, c := rig(t)
	ctx := context.Background()
	bucket := BucketName("example_photos_hmqzvtkwrx")
	if bucket != "example-photos-hmqzvtkwrx" {
		t.Fatal(bucket)
	}
	body := []byte(strings.Repeat("ciphertext ", 100))
	key := "dir/a key+with?odd=chars"
	if err := c.Put(ctx, bucket, key, body, "application/octet-stream"); err != nil {
		t.Fatal(err)
	}
	if string(g.objects["/"+bucket+"/"+key]) != string(body) {
		t.Fatal("the gateway holds other bytes")
	}
	got, err := c.Get(ctx, bucket, key, int64(len(body)))
	if err != nil || string(got) != string(body) {
		t.Fatalf("get: %v", err)
	}
	if n, err := c.Head(ctx, bucket, key); err != nil || n != int64(len(body)) {
		t.Fatalf("head: %d %v", n, err)
	}
	// One byte under the bound: refused by the declared length.
	if _, err := c.Get(ctx, bucket, key, int64(len(body))-1); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("bound: %v", err)
	}
	// Absent.
	if _, err := c.Get(ctx, bucket, "nothing", 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("absent: %v", err)
	}
	if _, err := c.Head(ctx, bucket, "nothing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("absent head: %v", err)
	}
	// A body shorter than declared.
	g.lie = 5
	if _, err := c.Get(ctx, bucket, key, 1<<20); err == nil {
		t.Fatal("a short body was taken")
	}
	g.lie = 0
	// A shed answer is temporary, and its message is one bounded line.
	g.status = http.StatusServiceUnavailable
	_, err = c.Get(ctx, bucket, key, 1<<20)
	var se *StatusError
	if !errors.As(err, &se) || !se.Temporary() || se.Code != "SlowDown" || strings.Contains(se.Error(), "\n") {
		t.Fatalf("shed: %v", err)
	}
	g.status = http.StatusForbidden
	if err := c.Put(ctx, bucket, key, body, ""); !errors.As(err, &se) || se.Temporary() || se.Status != 403 {
		t.Fatalf("refused: %v", err)
	}
}

// A body streamed without a length is bounded as it arrives.
func TestGetBoundsAStream(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := verify(r, nil); err != nil {
			w.WriteHeader(403)
			return
		}
		f := w.(http.Flusher)
		for i := 0; i < 100; i++ {
			_, _ = w.Write(make([]byte, 1024))
			f.Flush()
		}
	}))
	defer s.Close()
	c, err := New(Config{Endpoint: s.URL, AccessKey: access, SecretKey: NewSecret(secret)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(context.Background(), "b", "k", 4096); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v", err)
	}
	if b, err := c.Get(context.Background(), "b", "k", 100*1024); err != nil || len(b) != 100*1024 {
		t.Fatalf("got %d %v", len(b), err)
	}
}

func TestNewAndNames(t *testing.T) {
	for _, e := range []string{"", "ftp://h", "http://", "http://h/p", "http://h?q", "http://u:p@h", "http://h#f"} {
		if _, err := New(Config{Endpoint: e, AccessKey: access, SecretKey: NewSecret(secret)}); err == nil {
			t.Errorf("endpoint %q taken", e)
		}
	}
	for _, k := range []string{"", "a/b", "a,b", "a b"} {
		if _, err := New(Config{Endpoint: "https://h", AccessKey: k, SecretKey: NewSecret(secret)}); err == nil {
			t.Errorf("access key %q taken", k)
		}
	}
	if _, err := New(Config{Endpoint: "https://h", AccessKey: access, SecretKey: NewSecret("short")}); err == nil {
		t.Error("a short secret taken")
	}
	cfg := Config{Endpoint: "https://gw.example", AccessKey: access, SecretKey: NewSecret(secret)}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{fmt.Sprint(cfg), fmt.Sprintf("%v %+v %#v", cfg, cfg, cfg), fmt.Sprint(c), fmt.Sprintf("%#v", c)} {
		if strings.Contains(s, secret) || !strings.Contains(s, access) {
			t.Errorf("printed %q", s)
		}
	}
	for _, b := range []string{"", "has_underscore", "a/b", ".", "..", "-b", "b-", ".b", "b."} {
		if err := c.Put(context.Background(), b, "k", nil, ""); err == nil {
			t.Errorf("bucket %q taken", b)
		}
	}
	for _, k := range []string{"", "/k", "k/", "a//b", ".", "..", "a/./b", "a/../b"} {
		if _, err := c.Get(context.Background(), "b", k, 1); err == nil {
			t.Errorf("key %q taken", k)
		}
	}
}

// TestSecretNeverPrints holds the secret to "[redacted]" in a Client value,
// a *Client, a Config, a struct holding a Config unexported, and slog.
func TestSecretNeverPrints(t *testing.T) {
	cfg := Config{Endpoint: "https://gw.example", AccessKey: access, SecretKey: NewSecret(secret)}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	type holder struct {
		cfg Config
		c   Client
	}
	h := holder{cfg: cfg, c: *c}
	var logged strings.Builder
	slog.New(slog.NewTextHandler(&logged, nil)).Info("x", "secret", cfg.SecretKey, "cfg", cfg)
	for _, v := range []any{*c, c, cfg, &cfg, h, &h, cfg.SecretKey} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if out := fmt.Sprintf(verb, v); strings.Contains(out, secret) {
				t.Errorf("%s of %T printed the secret: %s", verb, v, out)
			}
		}
	}
	if strings.Contains(logged.String(), secret) {
		t.Errorf("slog printed the secret: %s", logged.String())
	}
}

// TestPlainHTTPOnlyToLoopback: http to a host that is not loopback only
// when allowed.
func TestPlainHTTPOnlyToLoopback(t *testing.T) {
	for e, ok := range map[string]bool{"http://127.0.0.1:9000": true, "http://localhost": true, "http://[::1]:80": true,
		"http://gw.example": false, "http://192.0.2.1": false, "https://gw.example": true} {
		_, err := New(Config{Endpoint: e, AccessKey: access, SecretKey: NewSecret(secret)})
		if (err == nil) != ok {
			t.Errorf("%s: %v, want taken %v", e, err, ok)
		}
	}
	if _, err := New(Config{Endpoint: "http://gw.example", AllowInsecure: true, AccessKey: access, SecretKey: NewSecret(secret)}); err != nil {
		t.Errorf("allowed insecure: %v", err)
	}
}

// TestNoRedirectIsFollowed: a 307 on a put is the answer, not a second put
// elsewhere, with the package's client and with a supplied one, which is
// left as it was.
func TestNoRedirectIsFollowed(t *testing.T) {
	var elsewhere int
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere++ }))
	defer other.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer s.Close()
	supplied := &http.Client{}
	for _, hc := range []*http.Client{nil, supplied} {
		c, err := New(Config{Endpoint: s.URL, AccessKey: access, SecretKey: NewSecret(secret), HTTP: hc})
		if err != nil {
			t.Fatal(err)
		}
		var se *StatusError
		if err := c.Put(context.Background(), "b", "k", []byte("body"), ""); !errors.As(err, &se) || se.Status != http.StatusTemporaryRedirect {
			t.Errorf("put answered %v, want the 307", err)
		}
	}
	if elsewhere != 0 {
		t.Errorf("the redirect was followed %d times", elsewhere)
	}
	if supplied.CheckRedirect != nil {
		t.Error("the supplied client was changed")
	}
}
