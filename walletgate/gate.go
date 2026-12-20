// Package walletgate decides and records each call that reaches a BRC-100
// wallet from another machine. It is the part of a wallet's gate that is
// about the call: what it asks (permissions named from its BRC-43 terms),
// whether the caller holds that (a Decider: borg's enforce, or a Policy
// file), what it may spend (per-call and per-day ceilings for
// createAction), and a receipt of every decision, written and synced before
// the wallet is asked and again before its answer leaves.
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
	"fmt"
	"io"
	"net/http"
	"strings"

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

// Gate is an http.Handler that serves a wallet over the wire, one call at
// a time through Decider, Ceilings and Log.
type Gate struct {
	// Wallet is the wallet the gate stands in front of.
	Wallet wallet.Interface
	// Identity answers the authenticated caller of a request: for
	// go-bsv-middleware, middleware.ShouldGetAuthenticatedIdentity on the
	// request's context. An error is an unauthenticated request.
	Identity func(*http.Request) (*ec.PublicKey, error)
	// Decider decides each permission. Required.
	Decider Decider
	// Ceilings bounds spending. Nil allows no call that spends.
	Ceilings Ceilings
	// Log is the receipt log. Required.
	Log *Log
	// Notify, when set, is told of each refusal and each failure to record,
	// for the operator's log: the receipt as far as it was made, and the
	// error when there is one.
	Notify func(rc Receipt, err error)
}

var _ http.Handler = (*Gate)(nil)

func (g *Gate) notify(rc Receipt, err error) {
	if g.Notify != nil {
		g.Notify(rc, err)
	}
}

// ServeHTTP decides, records, and then asks the wallet.
func (g *Gate) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "wallet gate: POST a call", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/")
	call, known := wirewallet.CallNamed(name)
	rc := Receipt{Call: name, Originator: r.Header.Get(wirewallet.HeaderOriginator)}
	if len(rc.Originator) > wirewallet.MaxOriginator {
		rc.Originator = rc.Originator[:wirewallet.MaxOriginator]
	}

	var caller *ec.PublicKey
	if g.Identity != nil {
		if k, err := g.Identity(r); err == nil && k != nil {
			caller = k
		}
	}
	if caller == nil {
		g.refuse(rw, rc, http.StatusUnauthorized, ReasonUnauthenticated)
		return
	}
	rc.Caller = hex.EncodeToString(caller.Compressed())
	if !known {
		g.refuse(rw, rc, http.StatusNotFound, "unknown call")
		return
	}

	limit := int64(MaxParams)
	if name == "createAction" || name == "internalizeAction" {
		limit = MaxActionParams
	}
	params, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || int64(len(params)) > limit {
		g.refuse(rw, rc, http.StatusRequestEntityTooLarge, ReasonArgs)
		return
	}
	h := sha512.Sum384(params)
	rc.Args = hex.EncodeToString(h[:])

	ask, err := Ask(name, params)
	if err != nil {
		g.refuse(rw, rc, http.StatusBadRequest, ReasonArgs)
		return
	}
	rc.Perms, rc.Protocol, rc.KeyID, rc.Counterparty, rc.Spend = ask.Permissions, ask.Protocol, ask.KeyID, ask.Counterparty, ask.Spend
	if ask.Level >= 0 {
		lvl := ask.Level
		rc.Level = &lvl
	}

	allow, reason, evidence, derr := g.decide(r.Context(), caller, ask)
	if derr != nil {
		g.notify(rc, derr)
	}
	var perDay uint64
	if allow && ask.Spend > 0 {
		var perCall uint64
		if g.Ceilings != nil {
			perCall, perDay = g.Ceilings.Ceiling(caller)
		}
		if ask.Spend > perCall {
			allow, reason = false, ReasonCallCeiling
		}
	}
	rc.Allow, rc.Reason, rc.Evidence = allow, reason, evidence
	written, err := g.Log.Decide(rc, perDay)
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

	frame := serializer.WriteRequestFrame(serializer.RequestFrame{Call: byte(call), Originator: rc.Originator, Params: params})
	out, err := substrates.NewWalletWireProcessor(g.Wallet).TransmitToWallet(r.Context(), frame)
	ok := err == nil
	if ok {
		_, ferr := serializer.ReadResultFrame(out)
		ok = ferr == nil
	} else {
		out = nil
	}
	if derr := g.Log.Done(written.Seq, out, ok); derr != nil {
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

// refuse records a refusal the gate makes before a decision is possible,
// and answers it. A refusal that cannot be recorded is still a refusal.
func (g *Gate) refuse(rw http.ResponseWriter, rc Receipt, status int, reason string) {
	rc.Allow, rc.Reason = false, reason
	written, err := g.Log.Decide(rc, 0)
	if err != nil {
		g.notify(rc, err)
	} else {
		g.notify(written, nil)
	}
	http.Error(rw, "wallet gate: refused: "+reason, status)
}
