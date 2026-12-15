// Package resolve turns a user@domain into an identity key and the overlay
// host that serves it, using only the two documents a domain publishes about
// itself: its BRC-180 manifest and its BRC-169 handle-resolution endpoint.
//
// The domain is the trust anchor and nothing else is. A manifest says what a
// domain CLAIMS to host and a resolution answer says what it CLAIMS a handle's
// key is; both are secured by control of the domain and by nothing stronger.
// Every later step a reader takes (signature, sequence, proof, pin) exists
// because this step proves so little, so this package is deliberately literal:
// it fetches exactly the documents the specifications name, refuses anything
// that does not match what was asked, and never probes.
//
// The one step that proves more is the handle certificate: where the domain
// declares a certifier key (metanet.trust), CheckHandleCertificate checks
// the BRC-52 certificate a resolution answer carries against it and against
// a revocation source the caller names, so the binding of handle to key is
// signed by the certifier and not only served by the domain.
//
// HTTP here is the one place a reader reaches beyond the host and header
// service it was configured with, so the client policy is part of the security
// posture rather than a convenience: system roots only, HTTPS only, no
// cross-origin redirects, bounded bodies, and no connection to an address
// that is not public. The last matters because the domain in a name is
// chosen by whoever wrote the name, and the resolve URL by whoever serves the
// manifest: without it, a name could make the reader fetch from the loopback
// interface, a private network or a cloud metadata address. NewHTTPClient is
// that policy in one place; Policy is the same with its one opt-out.
package resolve

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

var (
	// ErrNotHTTPS refuses a URL that is not https. RFC 7033 and BRC-169 both
	// require HTTPS for discovery, and a manifest that points resolution at
	// http:// has asked the client to accept a key that anyone on the path
	// could have written.
	ErrNotHTTPS = errors.New("not an https URL")
	// ErrCrossOriginRedirect refuses a redirect that leaves the origin the
	// request was made to. Following one would let a domain hand its
	// authority to a host the user never named.
	ErrCrossOriginRedirect = errors.New("redirect to another origin refused")
	// ErrNotPublic refuses a connection to an address that is not a public
	// unicast address: loopback, private, link-local, unique local, shared,
	// multicast and the other special ranges. The check is on the address
	// being connected to, after DNS, so a public name that answers with a
	// private address is refused as an address literal is.
	ErrNotPublic = errors.New("address is not public")
	// ErrBodyTooLarge refuses a response above the bound.
	ErrBodyTooLarge = errors.New("response body exceeds the bound")
	// ErrNoHandles means the manifest has no metanet.handles object, so the
	// domain does not offer handle resolution. BRC-169 section 5.1 forbids
	// probing the well-known path in that case.
	ErrNoHandles = errors.New("domain does not offer handle resolution (no metanet.handles in its manifest)")
	// ErrNotFound is a 404: no such handle is registered at the domain.
	ErrNotFound = errors.New("handle is not registered at this domain")
	// ErrRevoked means the handle was registered and has been released or
	// revoked. The error may carry a forwarding record; see RevokedError.
	ErrRevoked = errors.New("handle revoked")
	// ErrCertificateUnverified is a handle certificate whose content passed
	// checks 1 to 4 of BRC-169 section 4.1 and whose revocation status was
	// not established: no revocation source was given, or none could
	// answer (CheckHandleCertificate). Such a certificate is not valid for
	// a value-moving action (section 4.2 rule 6).
	ErrCertificateUnverified = errors.New("handle certificate not verified: its revocation status was not checked")
)

// maxBody bounds every response before it is parsed. A manifest is a few
// hundred bytes and a resolution answer with its certificate a few KiB; the
// bound is generous for both and small enough that a hostile domain cannot
// make the reader allocate on demand.
const maxBody = 256 << 10

// maxRedirects bounds a same-origin redirect chain.
const maxRedirects = 5

// NewHTTPClient returns a client that implements the discovery policy: system
// TLS roots only, no way to skip verification, redirects followed only within
// the origin of the first request, no proxy, and no connection to an address
// that is not public (ErrNotPublic). It is Policy{Timeout: timeout}.Client().
//
// No proxy is a choice, not an omission. HTTP_PROXY in the environment would
// route discovery through a host that appears nowhere in the caller's
// configuration or its trace, and a run should reach exactly what it was
// configured to reach.
func NewHTTPClient(timeout time.Duration) *http.Client {
	return Policy{Timeout: timeout}.Client()
}

// Policy is the discovery policy with the settings a caller may change. The
// zero value is the policy NewHTTPClient(0) gives.
type Policy struct {
	// Timeout bounds the dial, the TLS handshake and the whole request.
	// Zero or less is 15 seconds.
	Timeout time.Duration
	// AllowPrivate lets the client connect to addresses that are not
	// public. It is for a deployment whose domains are served inside a
	// private network (a lab, an intranet) and for tests. Leave it false
	// wherever a name can come from someone else: with it set, a name
	// can point the client at any host the machine can reach.
	AllowPrivate bool
}

// Client returns a client that implements the policy.
func (p Policy) Client() *http.Client {
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	d := &net.Dialer{Timeout: timeout}
	if !p.AllowPrivate {
		d.Control = publicOnly
	}
	t := &http.Transport{
		Proxy:               nil, // see NewHTTPClient
		DialContext:         d.DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: timeout,
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
	}
	return &http.Client{
		Transport:     t,
		Timeout:       timeout,
		CheckRedirect: sameOriginRedirect,
	}
}

// publicOnly is the dialer's Control: it runs once for each address a
// connection is tried to, after name resolution and before the connect, so
// what it sees is the address the socket will reach and not the name.
func publicOnly(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %q", ErrNotPublic, address)
	}
	if !IsPublic(ap.Addr()) {
		return fmt.Errorf("%w: %s", ErrNotPublic, ap.Addr())
	}
	return nil
}

// notPublic lists the special ranges the netip predicates do not cover: what
// the IANA special-purpose registries mark not globally reachable, and the
// IPv6 forms that carry an IPv4 address. The registries' reachable
// assignments (AMT, AS112, ORCHIDv2 and the like) are left public; the
// anycast addresses inside 192.0.0.0/24 are not.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // this network
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("192.88.99.0/24"),  // 6to4 relay anycast (deprecated)
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, and broadcast
	netip.MustParsePrefix("100::/64"),        // discard-only (RFC 6666)
	netip.MustParsePrefix("::/96"),           // IPv4-compatible (deprecated): an IPv4 address inside
	netip.MustParsePrefix("::ffff:0:0:0/96"), // IPv4-translated (SIIT): an IPv4 address inside
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64: an IPv4 address inside
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64
	netip.MustParsePrefix("100:0:0:1::/64"),  // dummy prefix (RFC 9780)
	netip.MustParsePrefix("2001::/32"),       // Teredo: IPv4 addresses inside
	netip.MustParsePrefix("2001:2::/48"),     // benchmarking
	netip.MustParsePrefix("2001:10::/28"),    // ORCHID (deprecated)
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("2002::/16"),       // 6to4: an IPv4 address inside
	netip.MustParsePrefix("3fff::/20"),       // documentation (RFC 9637)
	netip.MustParsePrefix("5f00::/16"),       // segment routing SIDs (RFC 9602)
	netip.MustParsePrefix("fec0::/10"),       // site-local (deprecated)
}

// IsPublic reports whether a is an address the discovery policy connects
// to: a global unicast address outside every special range. An IPv4 address
// mapped into IPv6 (::ffff:a.b.c.d) is judged as the IPv4 address it is.
func IsPublic(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	a = a.Unmap().WithZone("")
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// sameOriginRedirect is the CheckRedirect policy: a redirect may move within
// the origin it started at and nowhere else.
func sameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("more than %d redirects", maxRedirects)
	}
	first := via[0].URL
	if req.URL.Scheme != first.Scheme || !strings.EqualFold(req.URL.Host, first.Host) {
		return fmt.Errorf("%w: %s://%s -> %s://%s", ErrCrossOriginRedirect, first.Scheme, first.Host, req.URL.Scheme, req.URL.Host)
	}
	return nil
}

// get performs one bounded HTTPS GET and returns the status and body. Status
// handling belongs to the caller: which non-200s mean what is specified per
// endpoint, not per transport.
func get(ctx context.Context, c *http.Client, u *url.URL) (int, []byte, error) {
	if u.Scheme != "https" {
		return 0, nil, fmt.Errorf("%w: %s", ErrNotHTTPS, u.Redacted())
	}
	if c == nil {
		c = NewHTTPClient(0)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := readBounded(resp.Body, maxBody)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

// readBounded reads at most limit bytes and refuses a body that is longer,
// rather than silently truncating it: a truncated JSON document fails to parse
// with an error that names the wrong problem.
func readBounded(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%w (%d bytes)", ErrBodyTooLarge, limit)
	}
	return b, nil
}
