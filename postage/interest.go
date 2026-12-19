package postage

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/pushdrop"
)

// The standing use for topic interest (BRC-223 wire version 1): one stamp
// buys one topic at one door for one period. Its identifiers are in
// docs/registry.md and are frozen at the first mint.
const (
	// InterestVersion is the payload's version byte.
	InterestVersion = 1
	// InterestLen is the payload's length.
	InterestLen = 1 + 32 + 33 + 33 + 16 + 4
	// InterestRecordKeyID is the record's key id.
	InterestRecordKeyID = "record"
)

var (
	// InterestProtocol is the derivation protocol of the record and the
	// stamp.
	InterestProtocol = wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty, Protocol: "topic interest"}
	// InterestTag is the stamp's tag.
	InterestTag = []byte("ti\x02")
)

// ErrInterest is a payload that is not a topic interest payload.
var ErrInterest = errors.New("postage: not a topic interest payload")

// Interest is a topic interest carrier's payload.
type Interest struct {
	// Topic is the topic the stamp buys.
	Topic [32]byte
	// Identity is the minter's identity key, K.
	Identity [33]byte
	// Door is the door's key, D: the stamp is made out to it.
	Door [33]byte
	// SheetKeyID is what the stamp's key is derived from: one per sheet,
	// written as 32 lowercase hex digits for the key id.
	SheetKeyID [16]byte
	// NotAfter is when the stamp's use ends, in unix seconds; 0 is the
	// door's period.
	NotAfter uint32
}

// Bytes is the payload: the version, then the fields in order, NotAfter
// big-endian.
func (i Interest) Bytes() []byte {
	b := make([]byte, 0, InterestLen)
	b = append(b, InterestVersion)
	b = append(b, i.Topic[:]...)
	b = append(b, i.Identity[:]...)
	b = append(b, i.Door[:]...)
	b = append(b, i.SheetKeyID[:]...)
	return binary.BigEndian.AppendUint32(b, i.NotAfter)
}

// StampKeyID is the key id of the stamp the payload spends.
func (i Interest) StampKeyID() string { return hex.EncodeToString(i.SheetKeyID[:]) }

// ParseInterest reads a payload. The identity and the door must be keys.
func ParseInterest(b []byte) (Interest, error) {
	var i Interest
	if len(b) != InterestLen {
		return i, fmt.Errorf("%w: %d bytes, want %d", ErrInterest, len(b), InterestLen)
	}
	if b[0] != InterestVersion {
		return i, fmt.Errorf("%w: version %d", ErrInterest, b[0])
	}
	o := 1
	o += copy(i.Topic[:], b[o:])
	o += copy(i.Identity[:], b[o:])
	o += copy(i.Door[:], b[o:])
	o += copy(i.SheetKeyID[:], b[o:])
	i.NotAfter = binary.BigEndian.Uint32(b[o:])
	if _, err := guard.ParsePubKey(i.Identity[:]); err != nil {
		return i, fmt.Errorf("%w: identity: %v", ErrInterest, err)
	}
	if _, err := guard.ParsePubKey(i.Door[:]); err != nil {
		return i, fmt.Errorf("%w: door: %v", ErrInterest, err)
	}
	return i, nil
}

// InterestProfile is the standing profile for topic interest. The record
// is locked under the identity's public derivation (counterparty anyone),
// so anyone can check it later; the stamp is derived under the sheet's key
// id with the door as counterparty, so a door checks it with Policy.To and
// it is worth nothing at any other door. A door also holds the payload's
// Topic, Door and NotAfter to the request it answers.
func InterestProfile() Profile {
	return Profile{
		Carrier: carrier.Params{
			Derivation: pushdrop.Derivation{Protocol: InterestProtocol, KeyID: InterestRecordKeyID},
			// The stamp's key id is the payload's (StampKeyID); this one
			// only stands in for it.
			Funding:    &pushdrop.Derivation{Protocol: InterestProtocol, KeyID: "sheet"},
			FundingTag: InterestTag,
			ValidatePayload: func(b []byte) error {
				_, err := ParseInterest(b)
				return err
			},
		},
		Classify: func(b []byte) (bool, error) {
			if len(b) != InterestLen {
				return false, nil
			}
			if b[0] != InterestVersion {
				return true, fmt.Errorf("%w: version %d", ErrInterest, b[0])
			}
			return true, nil
		},
		IdentityOf: func(b []byte) ([]byte, error) {
			if len(b) != InterestLen {
				return nil, ErrInterest
			}
			return b[33:66], nil
		},
		StampKeyID: func(b []byte) (string, error) {
			i, err := ParseInterest(b)
			if err != nil {
				return "", err
			}
			return i.StampKeyID(), nil
		},
	}
}

// InterestParams is what a minter mints and uses topic interest stamps
// with (carrier.FundingLock, carrier.Mint, carrier.SweepAt): the profile's
// derivations with the sheet's key id and the door as counterparty.
func InterestParams(sheetKeyID [16]byte, door *ec.PublicKey) carrier.Params {
	p := InterestProfile().Carrier
	p.Funding = &pushdrop.Derivation{Protocol: InterestProtocol, KeyID: hex.EncodeToString(sheetKeyID[:]), Counterparty: door}
	return p
}
