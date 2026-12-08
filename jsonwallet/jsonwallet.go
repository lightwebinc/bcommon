// Package jsonwallet reaches a BRC-100 wallet over the JSON form of its
// HTTP interface: the one a desktop wallet application serves on loopback
// (BSV Desktop and Metanet Desktop, port 3321 by default), where the wire
// of package wirewallet is what a service wallet serves.
//
// The client is the SDK's (substrates.HTTPWalletJSON). This package adds
// what an application needs around it: wallet.Interface's method set, the
// loopback rule wirewallet holds a URL to, both headers a wallet may read
// the originator from, and one Open that picks the transport from the URL,
// so that an application takes either wallet by one setting.
//
// The request and answer shapes are held by this package's tests to the
// BRC-100 JSON forms. They are not a proof against a given wallet
// application's release: that is a run against the application.
package jsonwallet

import (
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
	hc := &http.Client{Timeout: timeout, Transport: origin{originator: originHeader(originator)},
		// A wallet answers its own address; a redirect is another host
		// asking for the call.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &client{j: substrates.NewHTTPWalletJSON(originator, base, hc)}, nil
}

// Open is the one way an application takes a wallet from a URL setting: a
// json+http URL is a desktop wallet application's JSON interface (Dial), a
// plain http URL is the wallet wire (wirewallet.Dial). Loopback only,
// either way.
func Open(originator, raw string, timeout time.Duration) (wallet.Interface, error) {
	if strings.HasPrefix(raw, Scheme) {
		return Dial(originator, raw, timeout)
	}
	return wirewallet.Dial(originator, raw, timeout)
}

// origin sets the two headers a wallet application may read the caller
// from. The SDK's client sends Originator as given; wallet applications
// built for browsers read Origin, which a browser sends as scheme and
// host.
type origin struct{ originator string }

func (o origin) RoundTrip(r *http.Request) (*http.Response, error) {
	if o.originator != "" {
		r = r.Clone(r.Context())
		r.Header.Set("Origin", o.originator)
		r.Header.Set("Originator", o.originator)
	}
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	// An answer past the bound is cut, and then fails to parse: the
	// SDK's client reads a body whole.
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, MaxAnswer), resp.Body}
	return resp, nil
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
