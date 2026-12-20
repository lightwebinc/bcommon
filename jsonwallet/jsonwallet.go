// Package jsonwallet reaches a BRC-100 wallet over the JSON form of its
// HTTP interface: the one a desktop wallet application serves on loopback
// (BSV Desktop and Metanet Desktop, port 3321 by default), where the wire
// of package wirewallet is what a service wallet serves.
//
// The client is the SDK's (substrates.HTTPWalletJSON). This package adds
// what an application needs around it: wallet.Interface's method set, the
// loopback rule wirewallet holds a URL to, the Origin header beside the
// SDK's Originator, four arguments in the form a TypeScript wallet
// validates, a refusal of an answer with nothing in it, and one Open that
// picks the transport from the URL, so that an application takes either
// wallet by one setting.
//
// The request and answer shapes are held by this package's tests to the
// BRC-100 JSON forms. They are not a proof against a given wallet
// application's release: that is a run against the application.
package jsonwallet

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/bsv-blockchain/go-sdk/wallet/substrates"

	"github.com/lightwebinc/bcommon/wirewallet"
)

// Scheme prefixes a wallet URL that speaks JSON: "json+http://127.0.0.1:3321".
// A URL without it speaks the wire.
const Scheme = "json+"

// DefaultURL is a desktop wallet application's own default address.
const DefaultURL = Scheme + "http://127.0.0.1:3321"

// MaxAnswer bounds one answer's body. A list of outputs with its BEEF is
// the largest an application asks for.
const MaxAnswer = 64 << 20

var (
	// ErrAnswerTooLarge is an answer whose body is over MaxAnswer.
	ErrAnswerTooLarge = errors.New("jsonwallet: the wallet's answer is over the bound")
	// ErrEmptyAnswer is a 200 answer that carries none of what the call
	// returns: "{}" where a transaction, a key, a signature or an
	// acceptance was due. It is not success: a caller that went on would
	// act on a zero value.
	ErrEmptyAnswer = errors.New("jsonwallet: the wallet's answer carries no result")
)

type client struct{ j *substrates.HTTPWalletJSON }

var _ wallet.Interface = (*client)(nil)

// Dial returns a wallet.Interface that speaks JSON to the wallet at base
// (an http URL, loopback only, with or without the json+ prefix),
// presenting originator on every call. It makes no request itself.
func Dial(originator, base string, timeout time.Duration) (wallet.Interface, error) {
	base = strings.TrimRight(strings.TrimPrefix(base, Scheme), "/")
	if base == "" {
		return nil, errors.New("jsonwallet: no wallet URL")
	}
	if err := wirewallet.CheckURL(base); err != nil {
		return nil, err
	}
	// A URL with a user name or a password would have them sent to the
	// wallet as credentials; the wallet's address is a host and a port.
	if u, err := url.Parse(base); err != nil || u.User != nil {
		return nil, errors.New("jsonwallet: the wallet URL carries a user name or a password")
	}
	hc := &http.Client{Timeout: timeout, Transport: transport{origin: originHeader(originator), max: MaxAnswer},
		// A wallet answers its own address; a redirect is another host
		// asking for the call.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &client{j: substrates.NewHTTPWalletJSON(originator, base, hc)}, nil
}

// Open is the one way an application takes a wallet from a URL setting: a
// json+http URL is a desktop wallet application's JSON interface (Dial), a
// plain http URL is the wallet wire (wirewallet.Dial), both loopback only;
// an auth+https URL is a wallet on another machine behind its gate
// (wirewallet.DialAuthURL).
func Open(originator, raw string, timeout time.Duration) (wallet.Interface, error) {
	if strings.HasPrefix(raw, wirewallet.AuthScheme) {
		return wirewallet.DialAuthURL(originator, raw, timeout)
	}
	if strings.HasPrefix(raw, Scheme) {
		return Dial(originator, raw, timeout)
	}
	return wirewallet.Dial(originator, raw, timeout)
}

// transport is what this package adds to each request and answer.
//
// The headers: the SDK's client sends Originator as the caller gave it (a
// bare host name), and that header is left as the SDK sets it, so a wallet
// keys its permissions by the same originator whichever Go client asked.
// Origin is added, as scheme and host, because a wallet application built
// for browsers reads the caller from it, and the TypeScript SDK's client
// sends it outside a browser for that reason.
//
// The arguments: see reshape.
//
// The answer: a body over max is an error (ErrAnswerTooLarge), not a body
// cut at the bound.
type transport struct {
	origin string
	max    int64
}

// pooled is the connection pool every JSON client shares: the default
// transport's settings with more idle connections kept to the wallet.
var pooled = wirewallet.NewTransport()

func (t transport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if t.origin != "" {
		r.Header.Set("Origin", t.origin)
	}
	if r.Body != nil {
		body, err := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil {
			return nil, err
		}
		if body, err = reshape(r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:], body); err != nil {
			return nil, err
		}
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	}
	resp, err := pooled.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	resp.Body = &bounded{r: resp.Body, left: t.max}
	return resp, nil
}

// bounded reads at most left bytes and answers ErrAnswerTooLarge if the
// body goes on: the SDK's client reads a body whole, and a body cut at the
// bound would fail to parse under an error that names the wrong problem.
type bounded struct {
	r    io.ReadCloser
	left int64
}

func (b *bounded) Read(p []byte) (int, error) {
	if b.left <= 0 {
		var one [1]byte
		for {
			n, err := b.r.Read(one[:])
			if n > 0 {
				return 0, ErrAnswerTooLarge
			}
			if err != nil {
				return 0, err
			}
		}
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	return n, err
}

func (b *bounded) Close() error { return b.r.Close() }

// reshape puts four arguments in the form the BRC-100 JSON interface
// gives them, where the SDK's encoding (go-sdk v1.7.11) differs and a
// wallet that validates its arguments, as the TypeScript ones do, refuses
// the call:
//
//   - createAction's inputBEEF is an array of byte values; the SDK sends
//     a base64 string.
//   - internalizeAction's labels is an array or absent; the SDK sends null
//     when there are none.
//   - listOutputs' include is one of two words or absent; the SDK sends an
//     empty string when none was asked for.
//   - getPublicKey with identityKey names no key to derive; the SDK sends
//     an empty protocolID ([0,""]) and a null counterparty beside it, and
//     BSV Desktop 3.3.1 refuses the protocol name as under five
//     characters. They are left out, as the TypeScript SDK leaves them.
//
// A body with none of these is sent as the SDK wrote it, byte for byte.
func reshape(call string, body []byte) ([]byte, error) {
	var member string
	switch call {
	case "createAction":
		member = "inputBEEF"
	case "internalizeAction":
		member = "labels"
	case "listOutputs":
		member = "include"
	case "getPublicKey":
		member = "identityKey"
	default:
		return body, nil
	}
	var args map[string]json.RawMessage
	if err := json.Unmarshal(body, &args); err != nil {
		return body, nil // not an object: the wallet's to refuse
	}
	v, ok := args[member]
	if !ok {
		return body, nil
	}
	switch call {
	case "createAction":
		// encoding/json reads a base64 string into a []byte, and an array
		// of byte values too: either way the member leaves as an array.
		var beef []byte
		if json.Unmarshal(v, &beef) != nil {
			return body, nil // neither form: the wallet's to refuse
		}
		out, err := json.Marshal(wallet.BytesList(beef))
		if err != nil {
			return nil, fmt.Errorf("jsonwallet: inputBEEF: %w", err)
		}
		args[member] = out
	case "internalizeAction":
		if string(v) != "null" {
			return body, nil
		}
		delete(args, member)
	case "listOutputs":
		if string(v) != `""` {
			return body, nil
		}
		delete(args, member)
	case "getPublicKey":
		if string(v) != "true" {
			return body, nil
		}
		delete(args, "protocolID")
		delete(args, "keyID")
		delete(args, "counterparty")
	}
	out, err := json.Marshal(args)
	if err != nil {
		return nil, fmt.Errorf("jsonwallet: %s: %w", call, err)
	}
	return out, nil
}

// originHeader is an originator as an Origin header carries it: a URL's
// scheme and host, with http assumed for a bare host name.
func originHeader(originator string) string {
	if originator == "" {
		return ""
	}
	if u, err := url.Parse(originator); err == nil && u.Scheme != "" && u.Host != "" {
		return u.Scheme + "://" + u.Host
	}
	return "http://" + originator
}

// answer names this package in an error.
func answer[T any](res *T, err error) (*T, error) {
	if err != nil {
		return nil, fmt.Errorf("jsonwallet: %w", err)
	}
	return res, nil
}

// filled is answer for a call whose result must carry something: ok says
// whether res does.
func filled[T any](call string, ok func(*T) bool) func(*T, error) (*T, error) {
	return func(res *T, err error) (*T, error) {
		if err != nil {
			return nil, fmt.Errorf("jsonwallet: %w", err)
		}
		if res == nil || !ok(res) {
			return nil, fmt.Errorf("%w (%s)", ErrEmptyAnswer, call)
		}
		return res, nil
	}
}
