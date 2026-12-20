package wirewallet

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

func gateCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	dir := t.TempDir()
	c, k, err := NewGateCertificate()
	if err != nil {
		t.Fatal(err)
	}
	cf, kf := filepath.Join(dir, "gate.crt"), filepath.Join(dir, "gate.key")
	if err := os.WriteFile(cf, c, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kf, k, 0o600); err != nil {
		t.Fatal(err)
	}
	cert, pin, err := LoadGateCertificate(cf, kf)
	if err != nil {
		t.Fatal(err)
	}
	return cert, pin
}

func TestParseAuthURL(t *testing.T) {
	_, pin := gateCert(t)
	_, next := gateCert(t)
	k, _ := ec.NewPrivateKey()
	id := hex.EncodeToString(k.PubKey().Compressed())
	good := "auth+https://wallet.example:3443/?identity=" + id + "&key=/run/caller.key#" + pin + "," + next
	u, err := ParseAuthURL(good)
	if err != nil {
		t.Fatal(err)
	}
	if u.Base != "https://wallet.example:3443" || len(u.Pins) != 2 || u.KeyFile != "/run/caller.key" || !u.Identity.IsEqual(k.PubKey()) {
		t.Fatalf("%+v", u)
	}
	for name, raw := range map[string]string{
		"plain https":  strings.TrimPrefix(good, AuthScheme),
		"http":         strings.Replace(good, "https", "http", 1),
		"no pin":       strings.Split(good, "#")[0],
		"three pins":   good + "," + pin,
		"short pin":    strings.Split(good, "#")[0] + "#abcd",
		"upper pin":    strings.Split(good, "#")[0] + "#" + strings.ToUpper(pin),
		"no identity":  "auth+https://wallet.example:3443/?key=/k#" + pin,
		"bad identity": "auth+https://wallet.example:3443/?identity=04ab&key=/k#" + pin,
		"no key":       "auth+https://wallet.example:3443/?identity=" + id + "#" + pin,
		"extra":        "auth+https://wallet.example:3443/?identity=" + id + "&key=/k&x=1#" + pin,
		"path":         "auth+https://wallet.example:3443/w?identity=" + id + "&key=/k#" + pin,
		"user":         "auth+https://u:p@wallet.example:3443/?identity=" + id + "&key=/k#" + pin,
	} {
		if _, err := ParseAuthURL(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The plain wire's rule is unchanged: a remote http URL is refused.
	if err := CheckURL("http://wallet.example:3301"); !errors.Is(err, ErrNotLoopback) {
		t.Errorf("remote plain wire: %v", err)
	}
}

func TestCallerKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "caller.key")
	pub, err := NewCallerKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCallerKey(path); err == nil {
		t.Fatal("an existing key was overwritten")
	}
	priv, err := LoadCallerKey(path)
	if err != nil || !priv.PubKey().IsEqual(pub) {
		t.Fatalf("load: %v", err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCallerKey(path); err == nil {
		t.Fatal("a key others can read was loaded")
	}
}

func tlsServer(t *testing.T, cfg *tls.Config) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func get(t *testing.T, url string, pins []string) error {
	t.Helper()
	tc, err := ClientTLS(pins)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}
	resp, err := c.Get(url)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func TestPinnedTLS(t *testing.T) {
	cert, pin := gateCert(t)
	_, other := gateCert(t)
	cfg, err := ServerTLS(cert)
	if err != nil {
		t.Fatal(err)
	}
	srv := tlsServer(t, cfg)
	if err := get(t, srv.URL, []string{pin}); err != nil {
		t.Fatalf("pinned key: %v", err)
	}
	if err := get(t, srv.URL, []string{other, pin}); err != nil {
		t.Fatalf("pinned key second of two: %v", err)
	}
	if err := get(t, srv.URL, []string{other}); err == nil || !strings.Contains(err.Error(), ErrPin.Error()) {
		t.Fatalf("a key not pinned: %v", err)
	}
	if _, err := ClientTLS(nil); err == nil {
		t.Fatal("no pins accepted")
	}
}

func TestTLSProfileRefusals(t *testing.T) {
	cert, pin := gateCert(t)
	// A server that offers TLS 1.2 only.
	old := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12})
	if err := get(t, old.URL, []string{pin}); err == nil {
		t.Fatal("TLS 1.2 accepted")
	}
	// A server whose key is P-256, pinned or not.
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	leaf, _ := x509.ParseCertificate(der)
	p256 := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}}})
	if err := get(t, p256.URL, []string{Pin(leaf)}); err == nil {
		t.Fatal("a P-256 key accepted")
	}
	if _, err := ServerTLS(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}); err == nil {
		t.Fatal("a gate on a P-256 key")
	}
	// A key exchange other than P-384.
	x := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.X25519}})
	if err := get(t, x.URL, []string{pin}); err == nil {
		t.Fatal("X25519 accepted")
	}
}

func TestDialAuthRefusesBadConfig(t *testing.T) {
	_, pin := gateCert(t)
	k, _ := ec.NewPrivateKey()
	ok := AuthConfig{Base: "https://wallet.example:3443", Pins: []string{pin}, Identity: k.PubKey(), Caller: k}
	if _, err := DialAuth("app", ok); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*AuthConfig){
		"http":        func(c *AuthConfig) { c.Base = "http://wallet.example:3443" },
		"no identity": func(c *AuthConfig) { c.Identity = nil },
		"no caller":   func(c *AuthConfig) { c.Caller = nil },
		"no pins":     func(c *AuthConfig) { c.Pins = nil },
	} {
		c := ok
		mut(&c)
		if _, err := DialAuth("app", c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The pin is the whole of what is checked: a gate certificate with any
// name, long expired, is accepted when its P-384 key is pinned.
func TestPinIgnoresNameAndDates(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(9), DNSNames: []string{"not-this-host.example"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}
	cfg, err := ServerTLS(cert)
	if err != nil {
		t.Fatal(err)
	}
	srv := tlsServer(t, cfg)
	if err := get(t, srv.URL, []string{Pin(leaf)}); err != nil {
		t.Fatalf("an odd-named, expired certificate with the pinned key: %v", err)
	}
	_, other := gateCert(t)
	if err := get(t, srv.URL, []string{other}); err == nil {
		t.Fatal("the same certificate under a different pin was accepted")
	}
}

func TestReadOwnedFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "key")
	if err := os.WriteFile(f, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadOwnedFile(f, 64, 0o077); err != nil || string(b) != "secret" {
		t.Fatalf("a private file: %q %v", b, err)
	}
	if _, err := ReadOwnedFile(f, 3, 0o077); err == nil {
		t.Fatal("a file over the limit was read")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(f, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadOwnedFile(link, 64, 0o077); err == nil {
		t.Fatal("a symbolic link was followed")
	}
	if _, err := ReadOwnedFile(dir, 64, 0o077); err == nil {
		t.Fatal("a directory was read")
	}
	if err := os.Chmod(f, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadOwnedFile(f, 64, 0o077); err == nil {
		t.Fatal("a key others can read was read")
	}
	if _, err := ReadOwnedFile(f, 64, 0o022); err != nil {
		t.Fatalf("a file others can read but not change: %v", err)
	}
}

func TestOriginatorIsBounded(t *testing.T) {
	_, pin := gateCert(t)
	ck := filepath.Join(t.TempDir(), "caller.key")
	if _, err := NewCallerKey(ck); err != nil {
		t.Fatal(err)
	}
	k, _ := ec.NewPrivateKey()
	u := "auth+https://127.0.0.1:1/?identity=" + hex.EncodeToString(k.PubKey().Compressed()) + "&key=" + ck + "#" + pin
	if _, err := DialAuthURL(strings.Repeat("o", MaxOriginator+1), u, time.Second); err == nil {
		t.Fatal("an originator over the bound was accepted")
	}
}
