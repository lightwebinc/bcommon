// Package walletgate decides and records each call that reaches a BRC-100
// wallet from another machine. It is the part of a wallet's gate that is
// about the call: what it asks (permissions named from its BRC-43 terms),
// whether the caller holds that (a Decider: borg's enforce, or a Policy
// file), what it may spend and how often it may call (Limits), and a
// receipt of every decision about a listed caller, written and synced
// before the wallet is asked and again before its answer leaves.
// Refusals made before a listed caller is known (no authentication, a key
// the policy does not list, an unknown call, arguments that do not parse
// or are too large) are counted and written as one summary line at a time,
// so that whoever can reach the port cannot make the gate sync a line per
// request.
//
// Who the caller is, the gate takes from the layer in front of it: BRC-103
// mutual authentication over BRC-104 (go-sdk's auth, served by
// go-bsv-middleware's auth middleware), inside TLS with a pinned P-384 key
// (wirewallet.ServerTLS). That layer refuses an unauthenticated request and
// a replayed one; this package refuses a caller the policy does not name.
// The client is wirewallet.DialAuth.
package walletgate

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/bsv-blockchain/go-sdk/wallet/serializer"
	"github.com/bsv-blockchain/go-sdk/wallet/substrates"

	"github.com/lightwebinc/bcommon/wirewallet"
)

// Body bounds: createAction and internalizeAction carry transactions.
const (
	MaxParams       = 1 << 20
	MaxActionParams = 32 << 20
)

// DefaultCallTimeout bounds one call to the wallet when Gate.CallTimeout is
// zero.
const DefaultCallTimeout = 2 * time.Minute

// Each listed caller's refusals are written one by one up to a burst, then
// at a steady rate; beyond it they are counted like the refusals of
// callers the gate does not know.
const (
	refusalBurst = 20
	refusalEvery = time.Second
)

// Gate is an http.Handler that serves a wallet over the wire, one call at
// a time through Callers, Decider and Log.
type Gate struct {
	// Wallet is the wallet the gate stands in front of.
	Wallet wallet.Interface
	// Self is the wallet's identity key, so that a counterparty that is the
	// wallet is named self. Nil names it by its key.
	Self *ec.PublicKey
	// Identity answers the authenticated caller of a request: for
	// go-bsv-middleware, middleware.ShouldGetAuthenticatedIdentity on the
	// request's context. An error is an unauthenticated request.
	Identity func(*http.Request) (*ec.PublicKey, error)
	// Callers says who the gate serves and bounds each. Required: with
	// none, every caller is unknown.
	Callers Callers
	// Decider decides each permission. Required.
	Decider Decider
	// Log is the receipt log. Required.
	Log *Log
	// CallTimeout bounds one call to the wallet; zero is
	// DefaultCallTimeout. The call does not end when the caller goes away.
	CallTimeout time.Duration
	// Notify, when set, is told of each refusal written to the log and each
	// failure to record, for the operator's log: the receipt as far as it
	// was made, and the error when there is one.
	Notify func(rc Receipt, err error)

	bucketMu sync.Mutex
	buckets  map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

var _ http.Handler = (*Gate)(nil)

func (g *Gate) notify(rc Receipt, err error) {
	if g.Notify != nil {
		// The operator's log takes a short form: a caller's terms are
		// bounded, but not for a log line.
		rc.KeyID, rc.Protocol, rc.Reason, rc.Originator = clip(rc.KeyID), clip(rc.Protocol), clip(rc.Reason), clip(rc.Originator)
		rc.Evidence = ""
		perms := make([]string, 0, 9)
		for i, p := range rc.Perms {
			if i == 8 {
				perms = append(perms, "…")
				break
			}
			perms = append(perms, clip(p))
		}
		rc.Perms = perms
		g.Notify(rc, err)
	}
}

// count refuses a request made before a listed caller is known: counted,
// not written one by one.
func (g *Gate) count(rw http.ResponseWriter, status int, reason, caller string) {
	g.Log.Count(reason, caller)
	http.Error(rw, "wallet gate: refused: "+reason, status)
}

// take reports whether a listed caller's refusal is written on its own line.
func (g *Gate) take(caller string) bool {
	g.bucketMu.Lock()
	defer g.bucketMu.Unlock()
	if g.buckets == nil {
		g.buckets = map[string]*bucket{}
	}
	now := time.Now()
	b := g.buckets[caller]
	if b == nil {
		b = &bucket{tokens: refusalBurst, last: now}
		g.buckets[caller] = b
	}
	b.tokens += now.Sub(b.last).Seconds() / refusalEvery.Seconds()
	if b.tokens > refusalBurst {
		b.tokens = refusalBurst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// notifyField bounds each text field of a receipt given to Notify.
const notifyField = 200

// clip shortens s to at most notifyField bytes, on a rune boundary.
func clip(s string) string {
	if len(s) <= notifyField {
		return s
	}
	n := notifyField
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// maxErrorMessage bounds the wallet's error message passed to a caller.
const maxErrorMessage = 1024

// walletAnswered reports that err is the wallet's own answer to a call: a
// *wallet.Error, or an error the wallet in this process returned (Own),
// answered in time. Anything else, a timeout, a cancellation, a transport
// or HTTP/2 stream failure, an answer that does not decode, is not.
func walletAnswered(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	var we *wallet.Error
	var own *OwnError
	return errors.As(err, &we) || errors.As(err, &own)
}

// LimitFor answers the parameters bound for a call by a caller: what the
// gate reads at most, and what an HTTP layer in front of it may cap the
// body at.
func LimitFor(call string, lim Limits) int64 {
	if call != "createAction" && call != "internalizeAction" {
		return MaxParams
	}
	if lim.MaxActionBytes > 0 && lim.MaxActionBytes < MaxActionParams {
		return lim.MaxActionBytes
	}
	return MaxActionParams
}

// ServeHTTP decides, records, and then asks the wallet.
func (g *Gate) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		g.count(rw, http.StatusMethodNotAllowed, ReasonMethod, "")
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/")
	call, known := wirewallet.CallNamed(name)
	if !known {
		name = "?"
	}

	var caller *ec.PublicKey
	if g.Identity != nil {
		if k, err := g.Identity(r); err == nil && k != nil {
			caller = k
		}
	}
	if caller == nil {
		g.count(rw, http.StatusUnauthorized, ReasonUnauthenticated, "")
		return
	}
	id := hex.EncodeToString(caller.Compressed())
	if g.Callers == nil || !g.Callers.Known(caller) {
		g.count(rw, http.StatusForbidden, ReasonUnknownCaller, id)
		return
	}
	if !known {
		g.count(rw, http.StatusNotFound, ReasonUnknownCall, id)
		return
	}
	lim := g.Callers.Limits(caller)
	limit := LimitFor(name, lim)
	params, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || int64(len(params)) > limit {
		g.count(rw, http.StatusRequestEntityTooLarge, ReasonTooLarge, id)
		return
	}

	rc := Receipt{Call: name, Caller: id, Originator: r.Header.Get(wirewallet.HeaderOriginator)}
	if len(rc.Originator) > wirewallet.MaxOriginator {
		rc.Originator = rc.Originator[:wirewallet.MaxOriginator]
	}
	h := sha512.Sum384(params)
	rc.Args = hex.EncodeToString(h[:])

	ask, err := Ask(name, params, g.Self)
	var allow bool
	var reason, evidence string
	switch {
	case errors.Is(err, ErrReserved):
		reason = ReasonReserved + ": " + err.Error()
	case err != nil:
		g.count(rw, http.StatusBadRequest, ReasonArgs, id)
		return
	default:
		rc.Perms, rc.Protocol, rc.KeyID, rc.Counterparty = ask.Permissions, ask.Protocol, ask.KeyID, ask.Counterparty
		if ask.Level >= 0 {
			lvl := ask.Level
			rc.Level = &lvl
		}
		var derr error
		allow, reason, evidence, derr = g.decide(r.Context(), caller, ask)
		if derr != nil {
			g.notify(rc, derr)
		}
		if name == "createAction" {
			// Every action is held to the ceilings, whatever it says it pays:
			// the miner's fee is spent too.
			rc.Spend = spend(ask, lim)
			if allow && (rc.Spend == 0 || rc.Spend > lim.SpendPerCall) {
				allow, reason = false, ReasonCallCeiling
			}
		}
	}
	rc.Allow, rc.Reason, rc.Evidence = allow, reason, evidence
	// Over the day's limits is a refusal too, held to the same rate.
	rc = g.Log.Within(rc, lim)
	if !rc.Allow && !g.take(id) {
		g.count(rw, http.StatusForbidden, ReasonRate, id)
		return
	}
	written, err := g.Log.Decide(rc, lim)
	if err != nil {
		g.notify(rc, err)
		http.Error(rw, "wallet gate: the call could not be recorded", http.StatusServiceUnavailable)
		return
	}
	if !written.Allow {
		g.notify(written, nil)
		http.Error(rw, "wallet gate: refused: "+written.Reason, http.StatusForbidden)
		return
	}

	// The call runs to its own end once it is recorded: a caller that goes
	// away does not cancel a spend halfway.
	timeout := g.CallTimeout
	if timeout <= 0 {
		timeout = DefaultCallTimeout
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), timeout)
	defer cancel()
	frame := serializer.WriteRequestFrame(serializer.RequestFrame{Call: byte(call), Originator: rc.Originator, Params: params})
	out, err := substrates.NewWalletWireProcessor(g.Wallet).TransmitToWallet(ctx, frame)
	// Only an error the wallet itself answered, in time, gives the spend
	// back: a call that timed out, was cut off or failed in transport may
	// still have spent. The wallet's answer goes to the caller as an error
	// frame, as the plain wire gives it.
	ok, refund := false, false
	switch {
	case err == nil && ctx.Err() == nil:
		_, ferr := serializer.ReadResultFrame(out)
		ok = ferr == nil
		// An error frame is the wallet's answer; a frame that does not
		// decode is not.
		refund = walletAnswered(ctx, ferr)
	case walletAnswered(ctx, err):
		msg := err.Error()
		if len(msg) > maxErrorMessage {
			msg = msg[:maxErrorMessage]
		}
		out = serializer.WriteResultFrame(nil, &wallet.Error{Code: 1, Message: msg})
		err, refund = nil, true
	default:
		out = nil
		if err == nil {
			err = ctx.Err()
		}
	}
	if derr := g.Log.Done(written.Seq, out, ok, refund); derr != nil {
		g.notify(written, derr)
		http.Error(rw, "wallet gate: the answer could not be recorded", http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		http.Error(rw, "wallet gate: the wallet failed the call", http.StatusBadGateway)
		return
	}
	rw.Header().Set("Content-Type", "application/octet-stream")
	_, _ = rw.Write(out)
}

// spend is a createAction's outputs and its estimated fee, or zero when the
// sum overflows (refused).
func spend(ask *Request, lim Limits) uint64 {
	rate := lim.FeePerKB
	if rate == 0 {
		rate = DefaultFeePerKB
	}
	margin := lim.FeeMarginPct
	if margin == 0 {
		margin = DefaultFeeMarginPct
	}
	const most = ^uint64(0)
	if ask.Bytes > 0 && rate > most/ask.Bytes {
		return 0
	}
	fee := (ask.Bytes*rate + 999) / 1000
	if fee > 0 && margin > most/fee {
		return 0
	}
	fee = (fee*margin + 99) / 100
	if fee > most-ask.Spend {
		return 0
	}
	return ask.Spend + fee
}

// decide asks the Decider for every permission; the first refusal, or any
// error, refuses the call.
func (g *Gate) decide(ctx context.Context, caller *ec.PublicKey, ask *Request) (bool, string, string, error) {
	if g.Decider == nil || len(ask.Permissions) == 0 {
		return false, ReasonDecider, "", nil
	}
	var evidence []string
	for _, p := range ask.Permissions {
		d, err := g.Decider.Decide(ctx, caller, p)
		if len(d.Evidence) > 0 {
			evidence = append(evidence, hex.EncodeToString(d.Evidence))
		}
		if err != nil {
			return false, ReasonDecider, strings.Join(evidence, ","), fmt.Errorf("decider: %s: %w", p, err)
		}
		if !d.Allow {
			reason := d.Reason
			if reason == "" {
				reason = "refused"
			}
			return false, p + ": " + reason, strings.Join(evidence, ","), nil
		}
	}
	return true, "", strings.Join(evidence, ","), nil
}
