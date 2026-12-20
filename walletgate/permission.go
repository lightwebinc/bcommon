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
// createSignature, self for the rest).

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
	// out of the wallet's coin at most, counted whole whatever basket an
	// output goes to.
	Spend uint64
}

// ErrArgs is a call whose parameters do not parse or name an invalid term.
var ErrArgs = errors.New("walletgate: the call's arguments are not valid")

// Ask reads a call's wire parameters and answers what it asks.
func Ask(call string, params []byte) (*Request, error) {
	r := &Request{Call: call, Level: -1}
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
			p := "wallet:revealCounterpartyKeyLinkage"
			if a.Privileged != nil && *a.Privileged {
				p += ":privileged"
			}
			r.Permissions = []string{p}
			if a.Counterparty != nil {
				r.Counterparty = hex.EncodeToString(a.Counterparty.Compressed())
			}
		}
	case "createAction":
		var a *wallet.CreateActionArgs
		if a, err = serializer.DeserializeCreateActionArgs(params); err == nil {
			r.Permissions = []string{"wallet:createAction"}
			for _, o := range a.Outputs {
				if o.Satoshis > math.MaxUint64-r.Spend {
					return nil, fmt.Errorf("%w: output amounts overflow", ErrArgs)
				}
				r.Spend += o.Satoshis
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
		"acquireCertificate", "listCertificates", "proveCertificate", "relinquishCertificate",
		"discoverByIdentityKey", "discoverByAttributes",
		"isAuthenticated", "waitForAuthentication", "getHeight", "getHeaderForHeight", "getNetwork", "getVersion":
		r.Permissions = []string{"wallet:" + call}
	default:
		return nil, fmt.Errorf("%w: unknown call %q", ErrArgs, call)
	}
	if err != nil {
		if errors.Is(err, ErrArgs) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %s: %v", ErrArgs, call, err)
	}
	slices.Sort(r.Permissions)
	r.Permissions = slices.Compact(r.Permissions)
	return r, nil
}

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
		cp = hex.EncodeToString(a.Counterparty.Counterparty.Compressed())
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

// basket names a call on a basket.
func (r *Request) basket(b string) error {
	n := strings.ToLower(strings.TrimSpace(b))
	if n == "" || len(n) > 300 || strings.ContainsRune(n, ':') || strings.IndexFunc(n, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: basket %q", ErrArgs, b)
	}
	r.Permissions = append(r.Permissions, "wallet:"+r.Call+":basket:"+n)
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
