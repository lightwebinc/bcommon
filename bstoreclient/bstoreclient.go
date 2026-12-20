// Package bstoreclient is a client of a bstore S3 gateway (bstore
// docs/s3.md): PutObject, GetObject and HeadObject with path-style
// addressing, every request signed with AWS Signature Version 4
// (AWS4-HMAC-SHA256), as the gateway requires: it takes no anonymous
// request. It is the standard library alone, so an application that keeps
// a few objects in a bstore bucket (a ciphertext too large for its record,
// for one) links no S3 SDK and nothing of bstore.
//
// What a gateway answers is the gateway's word: a reader that knows what it
// asked for (a hash, a length) holds the bytes to it. Every read is bounded
// by the caller before a byte is taken, and an error body is read to a few
// kilobytes at most.
//
// The secret key signs and is never written anywhere: it is held as a
// Secret, which prints "[redacted]" however it is printed, and a Client
// and its Config print the access key and "[redacted]" in its place.
// Plain http is taken only to a loopback host unless the configuration
// allows it, and no redirect is followed.
package bstoreclient

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultRegion is the region a gateway signs for unless its configuration
// names another (bstore docs/s3.md, "Configure").
const DefaultRegion = "us-east-1"

// MaxErrorBody bounds how much of an error answer is read.
const MaxErrorBody = 4096

// ErrNotFound is a 404: the gateway answers it only on a proven absence
// (NoSuchKey) or a bucket it does not serve (NoSuchBucket).
var ErrNotFound = errors.New("bstoreclient: not found")

// ErrTooLarge is an object larger than the read's bound.
var ErrTooLarge = errors.New("bstoreclient: object over the read bound")

// StatusError is any other answer than the one asked for: its HTTP status
// and, when the body is an S3 error, its code and message.
type StatusError struct {
	Op      string
	Status  int
	Code    string
	Message string
}

func (e *StatusError) Error() string {
	s := fmt.Sprintf("bstoreclient: %s: status %d", e.Op, e.Status)
	if e.Code != "" {
		s += " " + e.Code
	}
	if e.Message != "" {
		s += ": " + e.Message
	}
	return s
}

// Temporary reports an answer worth asking again later: the gateway sheds
// load, cannot prove or fetch yet (503), or a write is still in progress
// (409 OperationAborted).
func (e *StatusError) Temporary() bool {
	return e.Status == http.StatusServiceUnavailable || e.Status == http.StatusTooManyRequests ||
		(e.Status == http.StatusConflict && e.Code == "OperationAborted")
}

// Secret is a secret key that does not print: String, GoString and
// Format give "[redacted]" (so does a log/slog handler, which formats a
// value it does not know with fmt), and the key is held behind a pointer, so
// a struct printed by reflection (an unexported Config or Client field,
// %+v, %#v) shows an address and never the key.
type Secret struct{ p *string }

// NewSecret holds s as a Secret.
func NewSecret(s string) Secret { return Secret{p: &s} }

func (s Secret) reveal() string {
	if s.p == nil {
		return ""
	}
	return *s.p
}

// String is "[redacted]".
func (Secret) String() string { return "[redacted]" }

// GoString is "[redacted]".
func (Secret) GoString() string { return "[redacted]" }

// Format prints "[redacted]" under every verb.
func (Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "[redacted]") }

// Config is a gateway and the access key it maps to an identity.
type Config struct {
	// Endpoint is the gateway's base URL, https, or http to a loopback
	// host, with no path, query or fragment.
	Endpoint string
	// AllowInsecure accepts plain http to a host that is not loopback. The
	// signature binds the body, but the body, and a GetObject's answer,
	// travel in the clear.
	AllowInsecure bool
	// Region is the region the gateway signs for; DefaultRegion if empty.
	Region string
	// AccessKey and SecretKey are an access key the gateway's operator
	// configured. The secret never leaves this process.
	AccessKey string
	SecretKey Secret
	// HTTP is the client requests go through; a client with a one-minute
	// timeout if nil. Redirects are never followed: a copy of it is used
	// with CheckRedirect set to http.ErrUseLastResponse.
	HTTP *http.Client
	// Now is the clock requests are dated by; time.Now if nil.
	Now func() time.Time
}

// String names the endpoint and the access key, never the secret.
func (c Config) String() string {
	return fmt.Sprintf("bstore gateway %s (access key %s, secret [redacted])", c.Endpoint, c.AccessKey)
}

// GoString is String, so %#v prints no secret either.
func (c Config) GoString() string { return c.String() }

// Client signs and sends requests to one gateway.
type Client struct {
	endpoint *url.URL
	region   string
	access   string
	secret   Secret
	http     *http.Client
	now      func() time.Time
}

// New checks c and returns its client.
func New(c Config) (*Client, error) {
	u, err := url.Parse(c.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("bstoreclient: endpoint: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("bstoreclient: endpoint %q is not an http(s) base URL with a host and no path, query or credentials", c.Endpoint)
	}
	u.Path, u.RawPath = "", ""
	if u.Scheme == "http" && !c.AllowInsecure && !Loopback(u.Hostname()) {
		return nil, fmt.Errorf("bstoreclient: endpoint %q is plain http to a host that is not loopback; use https, or allow it explicitly", c.Endpoint)
	}
	if c.AccessKey == "" || strings.ContainsAny(c.AccessKey, "/, \t\r\n") {
		return nil, errors.New("bstoreclient: an access key is required, without slashes, commas or spaces")
	}
	if n := len(c.SecretKey.reveal()); n < 16 || n > 256 {
		return nil, errors.New("bstoreclient: the secret key must be 16 to 256 characters, as a gateway's are")
	}
	cl := &Client{endpoint: u, region: c.Region, access: c.AccessKey, secret: c.SecretKey, http: c.HTTP, now: c.Now}
	if cl.region == "" {
		cl.region = DefaultRegion
	}
	if cl.http == nil {
		cl.http = &http.Client{Timeout: time.Minute}
	} else {
		cp := *cl.http
		cl.http = &cp
	}
	// A gateway's redirect would take a signed request, and its body,
	// somewhere the caller did not name.
	cl.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if cl.now == nil {
		cl.now = time.Now
	}
	return cl, nil
}

// String names the endpoint and the access key, never the secret.
func (c *Client) String() string {
	return fmt.Sprintf("bstore gateway %s (access key %s, secret [redacted])", c.endpoint, c.access)
}

// GoString is String.
func (c *Client) GoString() string { return c.String() }

// Loopback is whether host (a name or an address, no port) is loopback:
// "localhost", or an IP address in 127.0.0.0/8 or ::1.
func Loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// BucketName is a bucket identifier's S3 name: every "_" a "-".
func BucketName(id string) string { return strings.ReplaceAll(id, "_", "-") }

// object checks a bucket's S3 name and a key, and returns the request's
// URL and its canonical path.
func (c *Client) object(bucket, key string) (string, string, error) {
	if !validBucket(bucket) {
		return "", "", fmt.Errorf("bstoreclient: %q is not a bucket's S3 name (BucketName gives it)", bucket)
	}
	if key == "" || len(key) > 1024 {
		return "", "", errors.New("bstoreclient: a key is 1 to 1024 bytes")
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", "", fmt.Errorf("bstoreclient: key %q has an empty, \".\" or \"..\" segment", key)
		}
	}
	path := "/" + uriEncode(bucket) + "/" + uriEncode(key)
	u := *c.endpoint
	u.Path, u.RawPath = "/"+bucket+"/"+key, path
	return u.String(), path, nil
}

// validBucket is an S3 bucket name as the gateway serves one: no "/" or
// "_", beginning and ending with a lowercase letter or digit, so never "."
// or "..".
func validBucket(b string) bool {
	if b == "" || strings.ContainsAny(b, "/_") {
		return false
	}
	an := func(c byte) bool { return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || 'A' <= c && c <= 'Z' }
	return an(b[0]) && an(b[len(b)-1])
}

// Put writes body under key in bucket (PutObject). The body's SHA-256 is
// signed, so the gateway refuses a body changed on the way. A 200 means the
// gateway holds the put durably and will publish it (bstore docs/s3.md,
// "Writes"); other gateways read it once a token anchors it.
func (c *Client) Put(ctx context.Context, bucket, key string, body []byte, contentType string) error {
	u, path, err := c.object(bucket, key)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	sum := sha256.Sum256(body)
	c.sign(req, path, hex.EncodeToString(sum[:]))
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer drain(res.Body)
	if res.StatusCode != http.StatusOK {
		return statusError("put "+bucket+"/"+key, res)
	}
	return nil
}

// Get reads the object under key in bucket (GetObject), at most limit
// bytes: a larger object is refused with ErrTooLarge, by its declared
// length before any byte is read, or once more than limit bytes arrive.
// A body shorter than its declared length is an error.
func (c *Client) Get(ctx context.Context, bucket, key string, limit int64) ([]byte, error) {
	if limit < 0 {
		return nil, errors.New("bstoreclient: a negative read bound")
	}
	res, err := c.do(ctx, http.MethodGet, bucket, key)
	if err != nil {
		return nil, err
	}
	defer drain(res.Body)
	if res.StatusCode != http.StatusOK {
		return nil, statusError("get "+bucket+"/"+key, res)
	}
	if res.ContentLength > limit {
		return nil, fmt.Errorf("%w: %s/%s is %d bytes, the bound %d", ErrTooLarge, bucket, key, res.ContentLength, limit)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%w: %s/%s is over %d bytes", ErrTooLarge, bucket, key, limit)
	}
	if res.ContentLength >= 0 && int64(len(b)) != res.ContentLength {
		return nil, fmt.Errorf("bstoreclient: get %s/%s: %d bytes of %d", bucket, key, len(b), res.ContentLength)
	}
	return b, nil
}

// Head is the size of the object under key in bucket (HeadObject), which
// the gateway proves without asking a provider.
func (c *Client) Head(ctx context.Context, bucket, key string) (int64, error) {
	res, err := c.do(ctx, http.MethodHead, bucket, key)
	if err != nil {
		return 0, err
	}
	defer drain(res.Body)
	if res.StatusCode != http.StatusOK {
		return 0, statusError("head "+bucket+"/"+key, res)
	}
	if v := res.Header.Get("Content-Length"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
			return n, nil
		}
	}
	return 0, fmt.Errorf("bstoreclient: head %s/%s: no length", bucket, key)
}

// do sends a request with no body.
func (c *Client) do(ctx context.Context, method, bucket, key string) (*http.Response, error) {
	u, path, err := c.object(bucket, key)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return nil, err
	}
	c.sign(req, path, emptySHA256)
	return c.http.Do(req)
}

// emptySHA256 is the SHA-256 of no bytes.
const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// sign dates req and adds its Signature Version 4 Authorization, signing
// host, x-amz-content-sha256 and x-amz-date.
func (c *Client) sign(req *http.Request, path, payload string) {
	t := c.now().UTC()
	date := t.Format("20060102T150405Z")
	req.Header.Set("X-Amz-Date", date)
	req.Header.Set("X-Amz-Content-Sha256", payload)
	headers := [][2]string{{"host", c.endpoint.Host}, {"x-amz-content-sha256", payload}, {"x-amz-date", date}}
	req.Header.Set("Authorization", authorization(c.access, c.secret.reveal(), c.region, req.Method, path, "", headers, payload, t))
}

// authorization is the Authorization value of Signature Version 4 for a
// request: headers are its signed headers, lowercase names in name order,
// values trimmed; query is the canonical query string.
func authorization(access, secret, region, method, path, query string, headers [][2]string, payload string, t time.Time) string {
	date, day := t.UTC().Format("20060102T150405Z"), t.UTC().Format("20060102")
	names := make([]string, len(headers))
	var canon strings.Builder
	for i, h := range headers {
		names[i] = h[0]
		canon.WriteString(h[0] + ":" + strings.TrimSpace(h[1]) + "\n")
	}
	signed := strings.Join(names, ";")
	canonical := strings.Join([]string{method, path, query, canon.String(), signed, payload}, "\n")
	scope := day + "/" + region + "/s3/aws4_request"
	sum := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + date + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	k := hmacSHA256([]byte("AWS4"+secret), day)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, "s3")
	k = hmacSHA256(k, "aws4_request")
	return "AWS4-HMAC-SHA256 Credential=" + access + "/" + scope + ", SignedHeaders=" + signed +
		", Signature=" + hex.EncodeToString(hmacSHA256(k, toSign))
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

// uriEncode is Signature Version 4's encoding of a path: every byte but
// the unreserved ones and the slash.
func uriEncode(s string) string {
	const hexd = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case 'A' <= ch && ch <= 'Z', 'a' <= ch && ch <= 'z', '0' <= ch && ch <= '9',
			ch == '-', ch == '_', ch == '.', ch == '~', ch == '/':
			b.WriteByte(ch)
		default:
			b.WriteByte('%')
			b.WriteByte(hexd[ch>>4])
			b.WriteByte(hexd[ch&15])
		}
	}
	return b.String()
}

// statusError reads a bounded error body into a StatusError.
func statusError(op string, res *http.Response) error {
	e := &StatusError{Op: op, Status: res.StatusCode}
	if res.StatusCode == http.StatusNotFound {
		e.Code = "NotFound"
	}
	body, _ := io.ReadAll(io.LimitReader(res.Body, MaxErrorBody))
	var x struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	if xml.Unmarshal(body, &x) == nil && x.Code != "" {
		e.Code, e.Message = clip(x.Code, 64), clip(x.Message, 256)
	}
	if res.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %w", ErrNotFound, e)
	}
	return e
}

// clip bounds a string the gateway wrote and keeps it on one line.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > n {
		s = s[:n]
	}
	return s
}

// drain reads what is left of a body, a bounded amount, so the connection
// can be reused, and closes it.
func drain(b io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(b, MaxErrorBody))
	_ = b.Close()
}
