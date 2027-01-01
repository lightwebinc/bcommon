package postage

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/chainhash"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/verify"
)

// Host stamps: a host that
// wants a topic delivered shows, with an open stamp, that it tied coin to
// the chain for it. The stamp is made out to no door, so any hop on the
// path checks it from headers. It is evidence, not a fee: it buys nothing
// at a door. Its identifiers are in docs/registry.md and are frozen at the
// first mint.
const (
	// HostVersion is the version byte of the payload's record magic.
	HostVersion = 1
	// HostLen is the payload's length: the record magic, then the fields.
	HostLen = 4 + 32 + 33 + 16 + 4
	// HostRecordKeyID is the record's key id.
	HostRecordKeyID = "host"
)

// hostMagic is the record magic's first three bytes: the topic interest
// tag prefix and a letter; the version byte follows.
var hostMagic = []byte("tih")

// ErrHost is a payload that is not a host payload.
var ErrHost = errors.New("postage: not a host payload")

// Host is a host stamp carrier's payload: the host Identity wants Topic,
// until NotAfter.
type Host struct {
	// Topic is the topic the host wants delivered.
	Topic [32]byte
	// Identity is the host's identity key: the minter of the sheet.
	Identity [33]byte
	// SheetKeyID is what the stamp's key is derived from: one per sheet.
	SheetKeyID [16]byte
	// NotAfter is when the evidence ends, in unix seconds. A host sets it:
	// a door refuses evidence without an end (0).
	NotAfter uint32
}

// Bytes is the payload: the record magic ("tih" and the version byte),
// then the fields in order, NotAfter big-endian.
func (h Host) Bytes() []byte {
	b := make([]byte, 0, HostLen)
	b = append(b, hostMagic...)
	b = append(b, HostVersion)
	b = append(b, h.Topic[:]...)
	b = append(b, h.Identity[:]...)
	b = append(b, h.SheetKeyID[:]...)
	return binary.BigEndian.AppendUint32(b, h.NotAfter)
}

// StampKeyID is the key id of the stamp the payload spends.
func (h Host) StampKeyID() string { return hex.EncodeToString(h.SheetKeyID[:]) }

// ParseHost reads a host payload. The identity must be a key. It takes a
// NotAfter of 0, as the postage check does: the format allows it, and it is
// the hop that refuses it (package door does). A caller that acts on the
// evidence itself must do the same.
func ParseHost(b []byte) (Host, error) {
	var h Host
	if len(b) != HostLen {
		return h, fmt.Errorf("%w: %d bytes, want %d", ErrHost, len(b), HostLen)
	}
	if !bytes.Equal(b[:3], hostMagic) || b[3] != HostVersion {
		return h, fmt.Errorf("%w: bad magic", ErrHost)
	}
	o := 4
	o += copy(h.Topic[:], b[o:])
	o += copy(h.Identity[:], b[o:])
	o += copy(h.SheetKeyID[:], b[o:])
	h.NotAfter = binary.BigEndian.Uint32(b[o:])
	if _, err := guard.ParsePubKey(h.Identity[:]); err != nil {
		return h, fmt.Errorf("%w: identity: %v", ErrHost, err)
	}
	return h, nil
}

// HostProfile is the profile of a host stamp: the record under the topic
// interest protocol, key id "host", counterparty anyone; the stamp the
// same protocol and tag as a topic interest stamp, under the sheet's key id,
// counterparty anyone, so any hop recomputes its key from the identity.
// Check it with a Verifier whose Policy.To is nil.
func HostProfile() Profile {
	return Profile{
		Carrier: carrier.Params{
			Exact:      true,
			Derivation: pushdrop.Derivation{Protocol: InterestProtocol, KeyID: HostRecordKeyID},
			// Stands in: the stamp's key id is the payload's (StampKeyID).
			Funding:    &pushdrop.Derivation{Protocol: InterestProtocol, KeyID: "sheet"},
			FundingTag: InterestTag,
			ValidatePayload: func(b []byte) error {
				_, err := ParseHost(b)
				return err
			},
		},
		Classify: func(b []byte) (bool, error) {
			if len(b) < 4 || !bytes.Equal(b[:3], hostMagic) {
				return false, nil
			}
			if b[3] != HostVersion || len(b) != HostLen {
				return true, fmt.Errorf("%w: version %d, %d bytes", ErrHost, b[3], len(b))
			}
			return true, nil
		},
		IdentityOf: func(b []byte) ([]byte, error) {
			if len(b) != HostLen {
				return nil, ErrHost
			}
			return b[36:69], nil
		},
		StampKeyID: func(b []byte) (string, error) {
			h, err := ParseHost(b)
			if err != nil {
				return "", err
			}
			return h.StampKeyID(), nil
		},
	}
}

// HostParams is what a host mints and uses its open stamps with
// (carrier.FundingLock, carrier.Mint, carrier.SweepAt): the profile's
// derivations with the sheet's key id and no counterparty.
func HostParams(sheetKeyID [16]byte) carrier.Params {
	p := HostProfile().Carrier
	p.Funding = &pushdrop.Derivation{Protocol: InterestProtocol, KeyID: hex.EncodeToString(sheetKeyID[:])}
	return p
}

// OnChain asks the header source whether a block at height still has the
// Merkle root root: Verified when it does, REFUSED-BUMP when it does not
// (a reorg took it), Error when the source cannot answer. A door that
// holds sheets or ownership asks it after its header source reports a
// reorg.
func (v *Verifier) OnChain(ctx context.Context, root chainhash.Hash, height uint32) (verify.Code, string) {
	if v.Headers == nil {
		return verify.Error, "no header source"
	}
	ok, err := v.Headers.IsValidRootForHeight(ctx, &root, height)
	switch {
	case err != nil:
		return verify.Error, fmt.Sprintf("the header source could not answer: %v", err)
	case !ok:
		return verify.RefusedBump, fmt.Sprintf("no block at height %d has the root %s now", height, root)
	}
	return verify.Verified, ""
}
