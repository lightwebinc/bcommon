package walletgate

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/bsv-blockchain/go-sdk/wallet/serializer"
)

// Permissions name a call by what BRC-43 names the key it uses, as the
// call states it, and invent nothing beside that:
//
//	wallet:<call>:<level>:<protocol>                 a key call at level 0 or 1
//	wallet:<call>:2:<protocol>:<counterparty>        a key call at level 2
//	wallet:<call>:privileged:<level>:<protocol>...   the same, asked privileged
//	wallet:getPublicKey:identity                     the identity key
//	wallet:<call>:basket:<basket>                    a call on a basket's outputs
//	wallet:createAction                              every action, beside its baskets
//	wallet:internalizeAction:payment                 a BRC-29 payment taken in
//	wallet:<call>                                    a call with no terms
//
// The protocol is normalized as BRC-43 says before it is named, so two
// spellings cannot name one protocol and miss a grant; a protocol ID that is
// not valid after normalization is refused. The key ID is never part of a
// permission (a protocol's key IDs are open-ended): it is recorded in the
// receipt as given. A counterparty is self, anyone or a compressed key in
// hex; an unset one is the wallet's default for the call (anyone for
// createSignature, self for the rest), and a key that is the wallet's own
// identity key or the anyone key is named self or anyone, so one
// counterparty has one name.
//
// Some calls are refused whatever a policy grants (ErrReserved): a protocol
// ID beginning "admin", and a basket named "default" (the wallet's change)
// or beginning "admin". The certificate calls and the counterparty linkage
// name what they reach, so a policy grants them one certificate type and
// certifier, or one counterparty, at a time:
//
//	wallet:acquireCertificate:<type hex>:<certifier>
//	wallet:proveCertificate:<type hex>:<certifier>:<verifier>
//	wallet:revealCounterpartyKeyLinkage[:privileged]:<counterparty>:<verifier>
//
// A basket is named as given, without case folding or trimming: the wallet
// toolbox stores it so, and two spellings are two baskets.

// Request is what a call asks: its permissions, all of which must be
// granted, the BRC-43 terms of its key when it has one, and what it spends.
type Request struct {
	Call        string
	Permissions []string
	// Level is the security level, or -1 for a call with no key terms.
	Level        int
	Protocol     string
	KeyID        string
	Counterparty string
	// Spend is the satoshis a createAction's outputs carry: what it moves
	// out of the wallet's coin, counted whole whatever basket an output goes
	// to. The miner's fee is added by the gate from Bytes.
	Spend uint64
	// Bytes is a createAction's estimated size: its outputs, the inputs it
	// names, two inputs the wallet adds to fund it and a change output.
	Bytes uint64
	self  *ec.PublicKey
}

var (
	// ErrArgs is a call whose parameters do not parse or name an invalid
	// term.
	ErrArgs = errors.New("walletgate: the call's arguments are not valid")
	// ErrReserved is a call no policy may grant: an admin protocol, the
	// default basket or an admin basket.
	ErrReserved = errors.New("walletgate: reserved")
)

// Size estimates for a createAction, in bytes.
const (
	txOverhead  = 10
	inputBytes  = 148
	changeBytes = 34
	fundInputs  = 2
)

// anyoneKey is the public key of the anyone counterparty.
var _, anyoneKey = wallet.AnyoneKey()

// Ask reads a call's wire parameters and answers what it asks. self is the
// wallet's identity key, for naming a counterparty that is the wallet; nil
// leaves such a key as a key.
func Ask(call string, params []byte, self *ec.PublicKey) (*Request, error) {
	r := &Request{Call: call, Level: -1, self: self}
	var err error
	switch call {
	case "getPublicKey":
		var a *wallet.GetPublicKeyArgs
		if a, err = serializer.DeserializeGetPublicKeyArgs(params); err == nil {
			if a.IdentityKey {
				r.Permissions = []string{"wallet:getPublicKey:identity"}
			} else {
				err = r.terms(a.EncryptionArgs, "self")
			}
		}
	case "encrypt":
		var a *wallet.EncryptArgs
		if a, err = serializer.DeserializeEncryptArgs(params); err == nil {
			err = r.terms(a.EncryptionArgs, "self")
		}
	case "decrypt":
		var a *wallet.DecryptArgs
		if a, err = serializer.DeserializeDecryptArgs(params); err == nil {
			err = r.terms(a.EncryptionArgs, "self")
		}
	case "createHmac":
		var a *wallet.CreateHMACArgs
		if a, err = serializer.DeserializeCreateHMACArgs(params); err == nil {
			err = r.terms(a.EncryptionArgs, "self")
		}
	case "verifyHmac":
		var a *wallet.VerifyHMACArgs
		if a, err = serializer.DeserializeVerifyHMACArgs(params); err == nil {
			err = r.terms(a.EncryptionArgs, "self")
		}
	case "createSignature":
		var a *wallet.CreateSignatureArgs
		if a, err = serializer.DeserializeCreateSignatureArgs(params); err == nil {
			err = r.terms(a.EncryptionArgs, "anyone")
		}
	case "verifySignature":
		var a *wallet.VerifySignatureArgs
		if a, err = serializer.DeserializeVerifySignatureArgs(params); err == nil {
			err = r.terms(a.EncryptionArgs, "self")
		}
	case "revealSpecificKeyLinkage":
		var a *wallet.RevealSpecificKeyLinkageArgs
		if a, err = serializer.DeserializeRevealSpecificKeyLinkageArgs(params); err == nil {
			err = r.terms(wallet.EncryptionArgs{
				ProtocolID: a.ProtocolID, KeyID: a.KeyID, Counterparty: a.Counterparty,
				Privileged: a.Privileged != nil && *a.Privileged,
			}, "self")
		}
	case "revealCounterpartyKeyLinkage":
		var a *wallet.RevealCounterpartyKeyLinkageArgs
		if a, err = serializer.DeserializeRevealCounterpartyKeyLinkageArgs(params); err == nil {
			if a.Counterparty == nil || a.Verifier == nil {
				err = fmt.Errorf("%w: counterparty and verifier", ErrArgs)
				break
			}
			p := "wallet:revealCounterpartyKeyLinkage"
			if a.Privileged != nil && *a.Privileged {
				p += ":privileged"
			}
			r.Counterparty = r.keyName(a.Counterparty)
			r.Permissions = []string{p + ":" + r.Counterparty + ":" + r.keyName(a.Verifier)}
		}
	case "acquireCertificate":
		var a *wallet.AcquireCertificateArgs
		if a, err = serializer.DeserializeAcquireCertificateArgs(params); err == nil {
			if a.Certifier == nil {
				err = fmt.Errorf("%w: certifier", ErrArgs)
				break
			}
			r.Permissions = []string{"wallet:acquireCertificate:" + hex.EncodeToString(a.Type[:]) + ":" + r.keyName(a.Certifier)}
		}
	case "proveCertificate":
		var a *wallet.ProveCertificateArgs
		if a, err = serializer.DeserializeProveCertificateArgs(params); err == nil {
			if a.Certificate.Certifier == nil || a.Verifier == nil {
				err = fmt.Errorf("%w: certifier and verifier", ErrArgs)
				break
			}
			r.Permissions = []string{"wallet:proveCertificate:" + hex.EncodeToString(a.Certificate.Type[:]) + ":" +
				r.keyName(a.Certificate.Certifier) + ":" + r.keyName(a.Verifier)}
		}
	case "createAction":
		var a *wallet.CreateActionArgs
		if a, err = serializer.DeserializeCreateActionArgs(params); err == nil {
			r.Permissions = []string{"wallet:createAction"}
			r.Bytes = txOverhead + changeBytes + inputBytes*uint64(fundInputs+len(a.Inputs))
			for _, o := range a.Outputs {
				if o.Satoshis > math.MaxUint64-r.Spend {
					return nil, fmt.Errorf("%w: output amounts overflow", ErrArgs)
				}
				r.Spend += o.Satoshis
				r.Bytes += 9 + uint64(len(o.LockingScript))
				if o.Basket != "" {
					if err = r.basket(o.Basket); err != nil {
						break
					}
				}
			}
		}
	case "internalizeAction":
		var a *wallet.InternalizeActionArgs
		if a, err = serializer.DeserializeInternalizeActionArgs(params); err == nil {
			for _, o := range a.Outputs {
				switch {
				case o.Protocol == wallet.InternalizeProtocolWalletPayment:
					r.Permissions = append(r.Permissions, "wallet:internalizeAction:payment")
				case o.Protocol == wallet.InternalizeProtocolBasketInsertion && o.InsertionRemittance != nil:
					err = r.basket(o.InsertionRemittance.Basket)
				default:
					err = fmt.Errorf("%w: output %d: protocol %q", ErrArgs, o.OutputIndex, o.Protocol)
				}
				if err != nil {
					break
				}
			}
			if err == nil && len(r.Permissions) == 0 {
				err = fmt.Errorf("%w: no outputs", ErrArgs)
			}
		}
	case "listOutputs":
		var a *wallet.ListOutputsArgs
		if a, err = serializer.DeserializeListOutputsArgs(params); err == nil {
			err = r.basket(a.Basket)
		}
	case "relinquishOutput":
		var a *wallet.RelinquishOutputArgs
		if a, err = serializer.DeserializeRelinquishOutputArgs(params); err == nil {
			err = r.basket(a.Basket)
		}
	case "signAction", "abortAction", "listActions",
		"listCertificates", "relinquishCertificate",
		"discoverByIdentityKey", "discoverByAttributes",
		"isAuthenticated", "waitForAuthentication", "getHeight", "getHeaderForHeight", "getNetwork", "getVersion":
		r.Permissions = []string{"wallet:" + call}
	default:
		return nil, fmt.Errorf("%w: unknown call %q", ErrArgs, call)
	}
	if err != nil {
		if errors.Is(err, ErrArgs) || errors.Is(err, ErrReserved) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %s: %v", ErrArgs, call, err)
	}
	slices.Sort(r.Permissions)
	r.Permissions = slices.Compact(r.Permissions)
	return r, nil
}

// MaxTerm bounds a key ID, as BRC-43 does (800 bytes). The other terms are
// bounded tighter: a protocol at 400, a basket at 300, keys and
// certificate types by their form.
const MaxTerm = 800

// terms names a key call by its BRC-43 terms.
func (r *Request) terms(a wallet.EncryptionArgs, defaultCounterparty string) error {
	lvl := int(a.ProtocolID.SecurityLevel)
	if lvl < 0 || lvl > 2 {
		return fmt.Errorf("%w: security level %d", ErrArgs, lvl)
	}
	proto, err := NormalizeProtocol(a.ProtocolID.Protocol)
	if err != nil {
		return err
	}
	if strings.HasPrefix(proto, "admin") {
		return fmt.Errorf("%w: protocol %q", ErrReserved, proto)
	}
	cp := defaultCounterparty
	switch a.Counterparty.Type {
	case wallet.CounterpartyTypeAnyone:
		cp = "anyone"
	case wallet.CounterpartyTypeSelf:
		cp = "self"
	case wallet.CounterpartyTypeOther:
		if a.Counterparty.Counterparty == nil {
			return fmt.Errorf("%w: counterparty", ErrArgs)
		}
		cp = r.keyName(a.Counterparty.Counterparty)
	}
	if len(a.KeyID) > MaxTerm {
		return fmt.Errorf("%w: key ID over %d bytes", ErrArgs, MaxTerm)
	}
	r.Level, r.Protocol, r.KeyID, r.Counterparty = lvl, proto, a.KeyID, cp
	p := "wallet:" + r.Call + ":"
	if a.Privileged {
		p += "privileged:"
	}
	p += strconv.Itoa(lvl) + ":" + proto
	if lvl == 2 {
		p += ":" + cp
	}
	r.Permissions = []string{p}
	return nil
}

// keyName names a key: self for the wallet's identity key, anyone for the
// anyone key, else the compressed key in hex.
func (r *Request) keyName(k *ec.PublicKey) string {
	switch {
	case r.self != nil && k.IsEqual(r.self):
		return "self"
	case k.IsEqual(anyoneKey):
		return "anyone"
	}
	return hex.EncodeToString(k.Compressed())
}

// basket names a call on a basket, as the basket is given.
func (r *Request) basket(b string) error {
	if b == "" || len(b) > 300 || strings.ContainsRune(b, ':') || strings.IndexFunc(b, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: basket %q", ErrArgs, b)
	}
	if f := strings.ToLower(strings.TrimSpace(b)); f == "default" || strings.HasPrefix(f, "admin") {
		return fmt.Errorf("%w: basket %q", ErrReserved, b)
	}
	r.Permissions = append(r.Permissions, "wallet:"+r.Call+":basket:"+b)
	return nil
}

// NormalizeProtocol is BRC-43's normalization of a protocol ID, and its
// refusal of one that is not valid: trimmed and lower case; letters, digits
// and single spaces; 5 to 400 characters (430 for a specific linkage
// revelation); not ending in " protocol".
func NormalizeProtocol(p string) (string, error) {
	n := strings.ToLower(strings.TrimSpace(p))
	limit := 400
	if strings.HasPrefix(n, "specific linkage revelation ") {
		limit = 430
	}
	bad := len(n) < 5 || len(n) > limit || strings.Contains(n, "  ") || strings.HasSuffix(n, " protocol")
	for _, c := range n {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != ' ' {
			bad = true
			break
		}
	}
	if bad {
		return "", fmt.Errorf("%w: protocol ID %q", ErrArgs, p)
	}
	return n, nil
}
