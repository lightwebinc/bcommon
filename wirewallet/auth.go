package wirewallet

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/auth"
	"github.com/bsv-blockchain/go-sdk/auth/authpayload"
	"github.com/bsv-blockchain/go-sdk/auth/transports"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/bsv-blockchain/go-sdk/wallet/serializer"
	"github.com/bsv-blockchain/go-sdk/wallet/substrates"
)

// The wire past loopback. A wallet on another machine sits behind a gate
// that adds what the wire lacks: TLS with a pinned P-384 key for
// confidentiality (pin.go), and BRC-103 mutual authentication over BRC-104
// (go-sdk's auth package) for who is calling and who answers. Each call is
// one authenticated HTTP request, POST /<call> with the call's wire
// parameters as the body, and its answer is the wire's result frame, signed
// by the wallet's identity key.

// AuthScheme prefixes a gate's URL:
//
//	auth+https://host:port/?identity=<wallet identity key>&key=<caller key file>#<pin>[,<next pin>]
const AuthScheme = "auth+"

// HeaderOriginator carries the call's originator. It is an x-bsv- header,
// so BRC-104 signs it with the request.
const HeaderOriginator = "x-bsv-wallet-originator"

// MaxOriginator bounds the originator a client sends and a gate records.
const MaxOriginator = 250

// maxRefusal bounds what a refusal's text carries into an error.
const maxRefusal = 512

var (
	// ErrRefused is a call the gate answered with a refusal: the caller is
	// not allowed it, a ceiling was reached, or the gate could not record it.
	ErrRefused = errors.New("wirewallet: the wallet gate refused the call")
	// ErrWrongWallet is an answer signed by a key other than the wallet's.
	ErrWrongWallet = errors.New("wirewallet: the answer is not from the wallet's identity key")
)

// AuthConfig is how a client reaches a wallet through a gate.
type AuthConfig struct {
	// Base is the gate's https URL, scheme host and port.
	Base string
	// Pins are the SHA-384 pins of the gate's TLS key: one, or two during a
	// rotation.
	Pins []string
	// Identity is the wallet's identity key. An answer signed by any other
	// key is refused, and the request is never sent on a session with one.
	Identity *ec.PublicKey
	// Caller is this client's key: the subject the gate's policy names.
	Caller *ec.PrivateKey
	// Timeout bounds each call, the handshake included; 0 is 30 seconds.
	Timeout time.Duration
}

// AuthURL is a gate's URL, parsed.
type AuthURL struct {
	Base     string
	Pins     []string
	Identity *ec.PublicKey
	// KeyFile is the caller key's file (LoadCallerKey).
	KeyFile string
}

// ParseAuthURL reads a gate's URL. The query names the wallet's identity
// key and the caller key's file; the fragment holds the pins.
func ParseAuthURL(raw string) (*AuthURL, error) {
	if !strings.HasPrefix(raw, AuthScheme+"https://") {
		return nil, fmt.Errorf("wirewallet: a gate URL begins %shttps://", AuthScheme)
	}
	u, err := url.Parse(strings.TrimPrefix(raw, AuthScheme))
	if err != nil {
		return nil, fmt.Errorf("wirewallet: %w", err)
	}
	if u.User != nil {
		return nil, errors.New("wirewallet: the gate URL carries a user name or a password")
	}
	if u.Host == "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("wirewallet: a gate URL is a host and a port, with no path")
	}
	q := u.Query()
	for k := range q {
		if k != "identity" && k != "key" {
			return nil, fmt.Errorf("wirewallet: unknown gate URL setting %q", k)
		}
	}
	if len(q["identity"]) != 1 || len(q["key"]) != 1 {
		return nil, errors.New("wirewallet: a gate URL names identity= and key= once each")
	}
	id, err := parseCompressedKey(q.Get("identity"))
	if err != nil {
		return nil, fmt.Errorf("wirewallet: identity: %w", err)
	}
	if q.Get("key") == "" {
		return nil, errors.New("wirewallet: key= names the caller key's file")
	}
	pins := strings.Split(u.Fragment, ",")
	if u.Fragment == "" || len(pins) > MaxPins {
		return nil, errors.New("wirewallet: the fragment holds one pin, or two during a rotation")
	}
	for _, p := range pins {
		if err := checkPin(p); err != nil {
			return nil, err
		}
	}
	return &AuthURL{Base: "https://" + u.Host, Pins: pins, Identity: id, KeyFile: q.Get("key")}, nil
}

func parseCompressedKey(s string) (*ec.PublicKey, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 33 {
		return nil, errors.New("want a compressed key, 66 hex characters")
	}
	return ec.ParsePubKey(b)
}

// LoadCallerKey reads a caller key: 64 hex characters, in a regular file
// (not a link) of this user that only its owner can read.
func LoadCallerKey(path string) (*ec.PrivateKey, error) {
	raw, err := ReadOwnedFile(path, 4096, 0o077)
	if err != nil {
		return nil, err
	}
	k := strings.TrimSpace(string(raw))
	b, err := hex.DecodeString(k)
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("wirewallet: %s: not 64 hex characters", path)
	}
	priv, _ := ec.PrivateKeyFromBytes(b)
	return priv, nil
}

// NewCallerKey writes a new caller key to path, which must not exist, at
// mode 0600, and answers its public key: what the gate's policy names.
func NewCallerKey(path string) (*ec.PublicKey, error) {
	priv, err := ec.NewPrivateKey()
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.WriteString(hex.EncodeToString(priv.Serialize()) + "\n"); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return priv.PubKey(), nil
}

// DialAuthURL reaches the wallet behind the gate a URL names (ParseAuthURL),
// loading its caller key. It makes no request itself.
func DialAuthURL(originator, raw string, timeout time.Duration) (wallet.Interface, error) {
	u, err := ParseAuthURL(raw)
	if err != nil {
		return nil, err
	}
	caller, err := LoadCallerKey(u.KeyFile)
	if err != nil {
		return nil, err
	}
	return DialAuth(originator, AuthConfig{Base: u.Base, Pins: u.Pins, Identity: u.Identity, Caller: caller, Timeout: timeout})
}

// DialAuth returns a wallet.Interface that reaches a wallet through its
// gate, presenting originator on every call. It makes no request itself:
// the handshake runs on the first call.
func DialAuth(originator string, c AuthConfig) (wallet.Interface, error) {
	w, err := newAuthWire(originator, c)
	if err != nil {
		return nil, err
	}
	return &substrates.WalletWireTransceiver{Wire: w}, nil
}

// authWire is a substrates.WalletWire over BRC-104. It is built on go-sdk's
// auth.Peer and its HTTP transport rather than on authhttp.AuthFetch, which
// falls back to plain HTTP with its own client when a handshake fails and
// pays a 402 from the caller's wallet: neither belongs on a wallet's wire.
// Every session is made with the wallet's identity key named in advance, so
// the peer refuses a handshake answered by any other key before a request
// is sent.
type authWire struct {
	base       string
	originator string
	identity   *ec.PublicKey
	timeout    time.Duration
	sessions   *auth.DefaultSessionManager
	peer       *auth.Peer

	mu      sync.Mutex
	waiting map[string]chan *http.Response
}

func newAuthWire(originator string, c AuthConfig) (*authWire, error) {
	if len(originator) > MaxOriginator {
		return nil, errors.New("wirewallet: originator too long")
	}
	u, err := url.Parse(c.Base)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.User != nil {
		return nil, errors.New("wirewallet: the gate's base is https://host:port")
	}
	if c.Identity == nil || c.Caller == nil {
		return nil, errors.New("wirewallet: a gate needs the wallet's identity key and a caller key")
	}
	tc, err := ClientTLS(c.Pins)
	if err != nil {
		return nil, err
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	callerWallet, err := wallet.NewCompletedProtoWallet(c.Caller)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{
		Timeout: timeout,
		Transport: func() *http.Transport {
			t := NewTransport()
			t.TLSClientConfig, t.ForceAttemptHTTP2, t.TLSHandshakeTimeout = tc, true, timeout
			return t
		}(),
		// A gate answers at its own address; a redirect is another host
		// asking for the call.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	tr, err := transports.NewSimplifiedHTTPTransport(&transports.SimplifiedHTTPTransportOptions{BaseURL: "https://" + u.Host, Client: hc})
	if err != nil {
		return nil, err
	}
	w := &authWire{
		base:       "https://" + u.Host,
		originator: originator,
		identity:   c.Identity,
		timeout:    timeout,
		sessions:   auth.NewSessionManager(),
		waiting:    map[string]chan *http.Response{},
	}
	persist := false
	w.peer = auth.NewPeer(&auth.PeerOptions{Wallet: callerWallet, Transport: tr, SessionManager: w.sessions, AutoPersistLastSession: &persist})
	w.peer.ListenForGeneralMessages(w.answer)
	return w, nil
}

// answer routes an authenticated answer to the call that waits for it.
func (w *authWire) answer(_ context.Context, sender *ec.PublicKey, payload []byte) error {
	if sender == nil || !sender.IsEqual(w.identity) {
		return ErrWrongWallet
	}
	id, resp, err := authpayload.ToHTTPResponse(payload, authpayload.WithSenderPublicKey(sender)) //nolint:bodyclose // the body is in memory
	if err != nil {
		return err
	}
	w.mu.Lock()
	ch := w.waiting[base64.StdEncoding.EncodeToString(id)]
	w.mu.Unlock()
	if ch != nil {
		select {
		case ch <- resp:
		default:
		}
	}
	return nil
}

// callName is the HTTP wire's name of each call code.
var callName = func() map[substrates.Call]string {
	m := make(map[substrates.Call]string, len(callByName))
	for n, c := range callByName {
		m[c] = n
	}
	return m
}()

// TransmitToWallet sends one request frame as one authenticated request and
// answers the wallet's result frame.
func (w *authWire) TransmitToWallet(ctx context.Context, message []byte) ([]byte, error) {
	f, err := serializer.ReadRequestFrame(message)
	if err != nil {
		return nil, fmt.Errorf("wirewallet: %w", err)
	}
	name, ok := callName[substrates.Call(f.Call)]
	if !ok {
		return nil, errors.New("wirewallet: unknown call")
	}
	originator := f.Originator
	if originator == "" {
		originator = w.originator
	}
	if len(originator) > MaxOriginator {
		return nil, errors.New("wirewallet: originator too long")
	}
	ctx, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.base+"/"+name, bytes.NewReader(f.Params))
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/octet-stream")
	if originator != "" {
		req.Header.Set(HeaderOriginator, originator)
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	payload, err := authpayload.FromHTTPRequest(id, req)
	if err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(id)
	ch := make(chan *http.Response, 1)
	w.mu.Lock()
	w.waiting[key] = ch
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		delete(w.waiting, key)
		w.mu.Unlock()
	}()

	if err := w.send(ctx, payload); err != nil {
		return nil, fmt.Errorf("wirewallet: %s: %w", name, err)
	}
	var resp *http.Response
	select {
	case resp = <-ch:
	case <-ctx.Done():
		return nil, fmt.Errorf("wirewallet: %s: %w", name, ctx.Err())
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		if len(body) > maxRefusal {
			body = body[:maxRefusal]
		}
		return nil, fmt.Errorf("%w: %s: %d %s", ErrRefused, name, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

// send sends one general message on a session with the wallet, making one
// when there is none. A gate that restarted has forgotten the session and
// answers so without processing the request; the session is dropped and the
// request sent once more on a new one.
func (w *authWire) send(ctx context.Context, payload []byte) error {
	wait := int(w.timeout / time.Millisecond)
	err := w.peer.ToPeer(ctx, payload, w.identity, wait)
	if err == nil || !errors.Is(err, transports.ErrServerLostSession) {
		return err
	}
	w.dropSessions()
	return w.peer.ToPeer(ctx, payload, w.identity, wait)
}

func (w *authWire) dropSessions() {
	id := w.identity.ToDERHex()
	for i := 0; i < 64; i++ {
		s, err := w.sessions.GetSession(id)
		if err != nil || s == nil {
			return
		}
		w.sessions.RemoveSession(s)
	}
}
