// Package contextkey makes a key for one context from any BRC-100 wallet.
//
// A principal is a wallet root that appears nowhere. What it publishes (a
// zone, a site, a bucket, a membership, a public name) is each under a key
// of its own, made here: the wallet computes an HMAC under one protocol
// with counterparty self over the context's label, and the 32 bytes are the
// context's private key. The wallet alone makes the key again, so losing an
// application's home loses nothing; nobody without the root can tie two
// context keys to each other or to the identity key.
//
// The key is held in memory by the process that asked for it and is never
// written anywhere by this package. A service that should not hold even
// that runs behind a wallet of its own.
//
// The protocol, the key id, the message and the label grammar are frozen:
// a change to any of them makes different keys, and every unit already
// published under the old ones is stranded. docs/context-keys.md is the
// specification, with test vectors.
package contextkey

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
)

// Protocol and KeyID name the HMAC every context key is made from, with
// counterparty self. Frozen.
var Protocol = wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty, Protocol: "bstack context key"}

// KeyID is the BRC-43 key id of the HMAC. Frozen.
const KeyID = "1"

// Prefix begins the HMAC's message; the label follows it. Frozen.
const Prefix = "bstack context key v1\n"

// Label limits. Frozen.
const (
	MaxLabel    = 1024
	MaxSegment  = 255
	MinSegments = 2
	MaxSegments = 8
)

// ErrLabel is a label outside the grammar.
var ErrLabel = errors.New("contextkey: not a context label")

// ErrNotAKey is an HMAC that is not a private key: zero, or not below the
// curve's order. No wallet is expected ever to give one.
var ErrNotAKey = errors.New("contextkey: the wallet's HMAC is not a private key")

// Key is one context's key: a wallet that holds it and nothing else, and
// its public half.
type Key struct {
	// Label is the context the key was made for; empty for a key made by
	// From under an application's own earlier protocol.
	Label string
	// Wallet answers key calls (derivations, signatures, HMACs) with the
	// context key as its root. It holds no coin.
	Wallet *bwallet.Embedded
	// Public is the context's public key: what a record names.
	Public *ec.PublicKey
	// Private is the context's private key, for a caller whose signing
	// does not go through a wallet call. The process holds it for as long
	// as it holds the Key; it is the caller's not to write it anywhere.
	Private *ec.PrivateKey
}

// Hex is the public key, compressed, in hex.
func (k *Key) Hex() string { return fmt.Sprintf("%x", k.Public.Compressed()) }

// A Key says its label and its public half and nothing else, however it is
// printed or encoded: a Key handed to a logger, an error or a JSON encoder
// must not carry the private key with it.

// String is the label and the public key.
func (k Key) String() string {
	pub := "none"
	if k.Public != nil {
		pub = fmt.Sprintf("%x", k.Public.Compressed())
	}
	return fmt.Sprintf("contextkey.Key{%q %s}", k.Label, pub)
}

// GoString is String: %#v prints no more than %v does.
func (k Key) GoString() string { return k.String() }

// Format prints String under every verb.
func (k Key) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, k.String()) }

// MarshalJSON encodes the label and the public key.
func (k Key) MarshalJSON() ([]byte, error) {
	out := struct {
		Label  string `json:"label"`
		Public string `json:"public,omitempty"`
	}{Label: k.Label}
	if k.Public != nil {
		out.Public = fmt.Sprintf("%x", k.Public.Compressed())
	}
	return json.Marshal(out)
}

// Wallet is what a context key needs of a wallet: one HMAC. Every BRC-100
// wallet (wallet.Interface) is one.
type Wallet interface {
	CreateHMAC(ctx context.Context, args wallet.CreateHMACArgs, originator string) (*wallet.CreateHMACResult, error)
}

// Label joins segments into a label and checks it: "bdns", "zone",
// "example.com" is "bdns/zone/example.com".
func Label(segments ...string) (string, error) {
	l := strings.Join(segments, "/")
	return l, Check(l)
}

// Check holds a label to the grammar: 2 to 8 segments joined by "/"; a
// segment is 1 to 255 of a-z, 0-9, ".", "_" and "-" and begins and ends
// with a letter or a digit (so a domain name or a key in hex is one
// segment); 1024 bytes at most. The first segment names the
// application, the second the kind of context, the rest the unit.
func Check(label string) error {
	if label == "" || len(label) > MaxLabel {
		return fmt.Errorf("%w: %d bytes; 1 to %d", ErrLabel, len(label), MaxLabel)
	}
	segs := strings.Split(label, "/")
	if len(segs) < MinSegments || len(segs) > MaxSegments {
		return fmt.Errorf("%w: %d segment(s); %d to %d", ErrLabel, len(segs), MinSegments, MaxSegments)
	}
	for _, s := range segs {
		if s == "" || len(s) > MaxSegment {
			return fmt.Errorf("%w: a segment of %d bytes; 1 to %d", ErrLabel, len(s), MaxSegment)
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			alnum := c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
			if alnum {
				continue
			}
			if (c == '.' || c == '_' || c == '-') && i > 0 && i < len(s)-1 {
				continue
			}
			return fmt.Errorf("%w: segment %q", ErrLabel, s)
		}
	}
	return nil
}

// Derive asks w for the key of the context label names. originator is
// presented to w on the one call made, and on every call the key's own
// wallet makes for itself.
func Derive(ctx context.Context, w Wallet, originator, label string) (*Key, error) {
	if err := Check(label); err != nil {
		return nil, err
	}
	k, err := from(ctx, w, originator, Protocol, KeyID, []byte(Prefix+label))
	if err != nil {
		return nil, err
	}
	k.Label = label
	return k, nil
}

// From is Derive under a protocol, key id and message the caller names, for
// an application that made such keys before this package: bdns's publisher
// key is From with its own three values, and stays the key it was. New
// contexts use Derive.
//
// From refuses this package's own Protocol and KeyID with a message that
// begins with Prefix: that form is Derive's, which holds the label to the
// grammar, and From is not a way around it.
func From(ctx context.Context, w Wallet, originator string, protocol wallet.Protocol, keyID string, message []byte) (*Key, error) {
	// A wallet lowers the case of a protocol name and trims the space
	// around it before it derives, so every such spelling is this protocol.
	name := strings.ToLower(strings.TrimSpace(protocol.Protocol))
	if protocol.SecurityLevel == Protocol.SecurityLevel && name == Protocol.Protocol &&
		keyID == KeyID && bytes.HasPrefix(message, []byte(Prefix)) {
		return nil, fmt.Errorf("%w: a context key under this package's protocol is made by Derive", ErrLabel)
	}
	return from(ctx, w, originator, protocol, keyID, message)
}

func from(ctx context.Context, w Wallet, originator string, protocol wallet.Protocol, keyID string, message []byte) (*Key, error) {
	if w == nil {
		return nil, errors.New("contextkey: no wallet")
	}
	res, err := w.CreateHMAC(ctx, wallet.CreateHMACArgs{
		EncryptionArgs: wallet.EncryptionArgs{ProtocolID: protocol, KeyID: keyID,
			Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeSelf}},
		Data: message,
	}, originator)
	if err != nil {
		return nil, fmt.Errorf("contextkey: an HMAC from the wallet: %w", err)
	}
	if res == nil {
		return nil, errors.New("contextkey: the wallet answered no HMAC")
	}
	key, pub := ec.PrivateKeyFromBytes(res.HMAC[:])
	if key == nil || key.D.Sign() == 0 || key.D.Cmp(ec.S256().Params().N) >= 0 {
		return nil, ErrNotAKey
	}
	pw, err := wallet.NewProtoWallet(wallet.ProtoWalletArgs{Type: wallet.ProtoWalletArgsTypePrivateKey, PrivateKey: key})
	if err != nil {
		return nil, fmt.Errorf("contextkey: %w", err)
	}
	return &Key{Wallet: &bwallet.Embedded{ProtoWallet: pw, Originator: originator}, Public: pub, Private: key}, nil
}

// The labels of borg's organization of one (borg docs/spec.md, bcommon
// docs/registry.md). <name> is one label segment; DefaultName is the name a
// principal takes when the application names none. Frozen.
const (
	BorgPrincipalKind = "principal"
	BorgRecoveryKind  = "recovery"
	BorgMemberKind    = "member"
)

// BorgPrincipal is the label of a principal's root key:
// "borg/principal/<name>".
func BorgPrincipal(name string) (string, error) { return Label("borg", BorgPrincipalKind, name) }

// BorgRecovery is the label of a principal's default recovery key:
// "borg/recovery/<name>".
func BorgRecovery(name string) (string, error) { return Label("borg", BorgRecoveryKind, name) }

// BorgMember is the label of a member key for the organization whose root
// key is org: "borg/member/<org, compressed, hex>".
func BorgMember(org *ec.PublicKey) (string, error) {
	if org == nil {
		return "", fmt.Errorf("%w: no organization key", ErrLabel)
	}
	return Label("borg", BorgMemberKind, fmt.Sprintf("%x", org.Compressed()))
}
