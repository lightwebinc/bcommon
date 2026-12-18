// Package pushdrop is the key derivation an application locks its PushDrop
// outputs under, and the tagged PushDrop those outputs carry: a leading tag
// field, the application's own fields, and the wallet's signature over them.
//
// A derivation is counterparty Anyone with forSelf=true unless it names a
// counterparty (Derivation.Counterparty, below). Measured at
// go-sdk v1.5.2 (the key deriver is unchanged through v1.7.11), that is the only setting under which a reader holding just
// the identity key can recompute the locking key AND the embedded signature
// verifies under it, so a reader checks an output without asking its
// producer anything.
//
// A derivation that names a counterparty locks to a key only that
// counterparty can recompute (BRC-42 between the two identities): the
// owner's wallet with counterparty Other and forSelf=true, the
// counterparty's wallet with the owner as counterparty and forSelf=false.
// No third party can tie such an output to either identity.
//
// A Derivation is frozen at an application's first mint: the protocol and key
// id are hashed into every derived key (BRC-43), so changing either orphans
// every output ever locked under it. The application owns its Derivation and
// its tags; nothing here names one.
package pushdrop

import (
	"context"
	"errors"
	"fmt"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	sdkpushdrop "github.com/bsv-blockchain/go-sdk/transaction/template/pushdrop"
	"github.com/bsv-blockchain/go-sdk/util"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

// Derivation is one key under an application's BRC-43 protocol: the protocol
// (security level and name) and the key id within it, which together give
// the invoice number "<level>-<name>-<key id>".
type Derivation struct {
	Protocol wallet.Protocol
	KeyID    string
	// Counterparty, when set, is the one identity the key is derived
	// with in place of Anyone: an output locked under it is recognized by
	// that identity alone (ReaderLockingKey), not by ExpectedLockingKey.
	Counterparty *ec.PublicKey
}

// ErrDerivation is what Validate refuses a derivation with.
var ErrDerivation = errors.New("pushdrop: invalid derivation")

// ErrNamed is ExpectedLockingKey asked for a derivation that names a
// counterparty: only that counterparty's private key recomputes the key
// (ReaderLockingKey).
var ErrNamed = errors.New("pushdrop: the derivation names a counterparty; only it can recompute the key")

// ErrNotCounterparty is ReaderLockingKey asked of a wallet that is not the
// derivation's counterparty.
var ErrNotCounterparty = errors.New("pushdrop: the wallet is not the derivation's counterparty")

// The SDK's bounds, in bytes as it measures them.
const (
	maxKeyID = 800
	minName  = 5
	maxName  = 400
	// A linkage revelation names the protocol it reveals after this prefix,
	// so the SDK lets such a name run longer.
	linkagePrefix  = "specific linkage revelation "
	maxLinkageName = 430
)

// Validate applies the BRC-43 rules go-sdk v1.7.11's key deriver applies to a
// protocol and key id, in the SDK's order, so an application can refuse a
// derivation that will never produce a key when it builds one rather than at
// its first mint. The SDK stays the authority: no method here calls
// Validate, and each derivation still meets the SDK's own check.
//
// The name is measured as the SDK measures it, trimmed and lower-cased, so
// " Sample " passes here because the SDK derives it as "sample".
func (d Derivation) Validate() error {
	if lvl := d.Protocol.SecurityLevel; lvl < 0 || lvl > 2 {
		return fmt.Errorf("%w: security level %d is not 0, 1 or 2", ErrDerivation, lvl)
	}
	if len(d.KeyID) > maxKeyID {
		return fmt.Errorf("%w: key id is %d bytes, over %d", ErrDerivation, len(d.KeyID), maxKeyID)
	}
	if len(d.KeyID) < 1 {
		return fmt.Errorf("%w: empty key id", ErrDerivation)
	}
	name := strings.ToLower(strings.TrimSpace(d.Protocol.Protocol))
	if len(name) > maxName {
		if !strings.HasPrefix(name, linkagePrefix) {
			return fmt.Errorf("%w: protocol name is %d bytes, over %d", ErrDerivation, len(name), maxName)
		}
		if len(name) > maxLinkageName {
			return fmt.Errorf("%w: linkage revelation protocol name is %d bytes, over %d", ErrDerivation, len(name), maxLinkageName)
		}
	}
	if len(name) < minName {
		return fmt.Errorf("%w: protocol name %q is under %d characters", ErrDerivation, name, minName)
	}
	if strings.Contains(name, "  ") {
		return fmt.Errorf("%w: protocol name %q has consecutive spaces", ErrDerivation, name)
	}
	for _, r := range name {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != ' ' {
			return fmt.Errorf("%w: protocol name %q has %q; only letters, digits and spaces", ErrDerivation, name, r)
		}
	}
	if strings.HasSuffix(name, " protocol") {
		return fmt.Errorf("%w: protocol name %q ends in \" protocol\"", ErrDerivation, name)
	}
	if c := d.Counterparty; c != nil && (c.X == nil || c.Y == nil || !ec.S256().IsOnCurve(c.X, c.Y)) {
		return fmt.Errorf("%w: the counterparty is not a point on the curve", ErrDerivation)
	}
	return nil
}

// Anyone is the counterparty every derivation here uses. A zero-value
// Counterparty is not the same thing (the SDK's GetPublicKey and
// CreateSignature default it differently) and is never passed.
func Anyone() wallet.Counterparty {
	return wallet.Counterparty{Type: wallet.CounterpartyTypeAnyone}
}

// Party is the counterparty the owner's wallet derives d with: Anyone, or
// the named counterparty when d names one.
func (d Derivation) Party() wallet.Counterparty {
	if d.Counterparty == nil {
		return Anyone()
	}
	return wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: d.Counterparty}
}

// ReaderLockingKey is the named counterparty's side of a derivation that
// names one: the key owner's wallet locks to under d, computed by the
// counterparty's wallet w (counterparty owner, forSelf=false). w must be
// d.Counterparty's wallet (ErrNotCounterparty): any other wallet derives a
// key nothing was locked to, which would read as "not ours" rather than as
// the wrong question. A derivation naming no counterparty is answered by
// ExpectedLockingKey, so it is refused here.
func (d Derivation) ReaderLockingKey(ctx context.Context, w wallet.Interface, originator string, owner *ec.PublicKey) (*ec.PublicKey, error) {
	if w == nil {
		return nil, errors.New("pushdrop: nil wallet")
	}
	if owner == nil {
		return nil, errors.New("pushdrop: nil owner key")
	}
	if d.Counterparty == nil {
		return nil, errors.New("pushdrop: the derivation names no counterparty (use ExpectedLockingKey)")
	}
	id, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, originator)
	if err != nil {
		return nil, err
	}
	if id.PublicKey == nil || !id.PublicKey.IsEqual(d.Counterparty) {
		return nil, ErrNotCounterparty
	}
	res, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{
		EncryptionArgs: wallet.EncryptionArgs{ProtocolID: d.Protocol, KeyID: d.KeyID,
			Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: owner}},
		ForSelf: util.BoolPtr(false),
	}, originator)
	if err != nil {
		return nil, err
	}
	return res.PublicKey, nil
}

// ExpectedLockingKey is the reader's side of the derivation: from the anyone
// root, identity's key under d. It equals what identity's own wallet produces
// with counterparty Anyone and forSelf=true, which is the key Lock locks to.
//
// A derivation that passes Validate and a canonical identity key take a
// faster path with the same result (anyoneChild, derive.go); anything else
// goes to go-sdk's key deriver, which keeps the last word on errors.
func (d Derivation) ExpectedLockingKey(identity *ec.PublicKey) (*ec.PublicKey, error) {
	if identity == nil {
		return nil, errors.New("pushdrop: nil identity key")
	}
	if d.Counterparty != nil {
		return nil, ErrNamed
	}
	if d.Validate() == nil {
		if k, ok := anyoneChild(identity, d.invoice()); ok {
			return k, nil
		}
	}
	return wallet.NewKeyDeriver(nil).DerivePublicKey(d.Protocol, d.KeyID,
		wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: identity}, false)
}

// Lock builds a lock-before PushDrop of fields through the wallet, locked to
// the wallet's key under d with counterparty Anyone and forSelf=true. With
// sign, the wallet's signature over the fields concatenated follows them as
// one more field; without it the output carries the fields alone.
//
// The fields slice is freshly allocated on every call because the SDK
// appends the signature into whatever capacity it is handed, and a reused
// buffer would carry one output's signature into the next. The field bytes
// are copied too, so the SDK is never handed a buffer the caller still
// holds.
func (d Derivation) Lock(ctx context.Context, w wallet.Interface, originator string, fields [][]byte, sign bool) (*script.Script, error) {
	if w == nil {
		return nil, errors.New("pushdrop: nil wallet")
	}
	fresh := make([][]byte, len(fields))
	for i, f := range fields {
		fresh[i] = append([]byte(nil), f...)
	}
	pd := &sdkpushdrop.PushDrop{Wallet: w, Originator: originator}
	return pd.Lock(ctx, fresh, d.Protocol, d.KeyID, d.Party(), true, sign, sdkpushdrop.LockBefore)
}

// Unlocker returns the template that spends an output Lock locked under d,
// through the wallet, signing all outputs. The SDK's pushdrop.Unlocker does
// not satisfy transaction.UnlockingScriptTemplate on its own (its Sign takes
// an int and its EstimateLength takes nothing), so Template adapts it.
func (d Derivation) Unlocker(ctx context.Context, w wallet.Interface, originator string) Template {
	pd := &sdkpushdrop.PushDrop{Wallet: w, Originator: originator}
	return Template{U: pd.Unlock(ctx, d.Protocol, d.KeyID, d.Party(), wallet.SignOutputsAll, false)}
}
