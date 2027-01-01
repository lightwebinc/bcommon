package postage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/verify"
)

// A provable topic is a topic named from a sheet of topic interest stamps:
// "tm_pt_", the sheet's txid in lowercase hex as the chain displays it, "_",
// and a counter n in decimal with no leading zero. Its TopicID is the
// SHA-256 of the name. Whose it is, an ownership proof shows: a carrier on
// a stamp of that sheet whose record, signed by the owner, names the sheet
// and n (OwnerProfile). The name and the ownership payload are frozen at
// the first release; docs/registry.md records them.
const (
	// TopicPrefix starts every provable topic's name.
	TopicPrefix = "tm_pt_"
	// OwnerVersion is the version byte of the ownership payload's magic.
	OwnerVersion = 1
	// OwnerLen is the ownership payload's length: the record magic, the
	// sheet's txid, n and the owner's identity key.
	OwnerLen = 4 + 32 + 4 + 33
	// OwnerRecordKeyID is the ownership record's key id.
	OwnerRecordKeyID = "owner"
)

// ownerMagic is the ownership record magic's first three bytes: the topic
// interest prefix and a letter; the version byte follows.
var ownerMagic = []byte("tio")

var (
	// ErrTopicName is a name that is not a provable topic's.
	ErrTopicName = errors.New("postage: not a provable topic name")
	// ErrOwner is a payload that is not an ownership payload.
	ErrOwner = errors.New("postage: not an ownership payload")
)

// TopicName is the name of topic n of the sheet.
func TopicName(sheet chainhash.Hash, n uint32) string {
	return TopicPrefix + sheet.String() + "_" + strconv.FormatUint(uint64(n), 10)
}

// TopicID is the TopicID of topic n of the sheet: SHA-256 of its name.
func TopicID(sheet chainhash.Hash, n uint32) [32]byte {
	return sha256.Sum256([]byte(TopicName(sheet, n)))
}

// ParseTopicName reads a provable topic's name strictly: one spelling for
// each topic, so every reader agrees on its TopicID.
func ParseTopicName(name string) (chainhash.Hash, uint32, error) {
	var h chainhash.Hash
	rest, ok := strings.CutPrefix(name, TopicPrefix)
	if !ok || len(rest) < 64+2 || rest[64] != '_' {
		return h, 0, fmt.Errorf("%w: %q", ErrTopicName, name)
	}
	hx, num := rest[:64], rest[65:]
	for _, c := range hx {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return h, 0, fmt.Errorf("%w: the txid is not lowercase hex", ErrTopicName)
		}
	}
	for _, c := range num {
		if c < '0' || c > '9' {
			return h, 0, fmt.Errorf("%w: n is not decimal", ErrTopicName)
		}
	}
	if len(num) > 1 && num[0] == '0' {
		return h, 0, fmt.Errorf("%w: n has a leading zero", ErrTopicName)
	}
	n, err := strconv.ParseUint(num, 10, 32)
	if err != nil {
		return h, 0, fmt.Errorf("%w: n: %v", ErrTopicName, err)
	}
	p, err := chainhash.NewHashFromHex(hx)
	if err != nil {
		return h, 0, fmt.Errorf("%w: %v", ErrTopicName, err)
	}
	return *p, uint32(n), nil
}

// Owner is an ownership payload: the identity Identity owns topic N of the
// sheet Sheet.
type Owner struct {
	Sheet    chainhash.Hash
	N        uint32
	Identity [33]byte
}

// Bytes is the payload: the record magic ("tio" and the version byte), the
// sheet's txid as the chain hashes it, N big-endian, then the identity.
func (o Owner) Bytes() []byte {
	b := make([]byte, 0, OwnerLen)
	b = append(b, ownerMagic...)
	b = append(b, OwnerVersion)
	b = append(b, o.Sheet[:]...)
	b = binary.BigEndian.AppendUint32(b, o.N)
	return append(b, o.Identity[:]...)
}

// ParseOwner reads an ownership payload. The identity must be a key.
func ParseOwner(b []byte) (Owner, error) {
	var o Owner
	if len(b) != OwnerLen {
		return o, fmt.Errorf("%w: %d bytes, want %d", ErrOwner, len(b), OwnerLen)
	}
	if !bytes.Equal(b[:3], ownerMagic) || b[3] != OwnerVersion {
		return o, fmt.Errorf("%w: bad magic", ErrOwner)
	}
	copy(o.Sheet[:], b[4:36])
	o.N = binary.BigEndian.Uint32(b[36:40])
	copy(o.Identity[:], b[40:73])
	if _, err := guard.ParsePubKey(o.Identity[:]); err != nil {
		return o, fmt.Errorf("%w: the identity is not a key: %v", ErrOwner, err)
	}
	return o, nil
}

// OwnerProfile is the profile of an ownership proof: the record under the
// topic interest protocol, key id "owner", counterparty anyone, so anyone
// checks it from the identity; the stamp any topic interest stamp. It is
// checked by ProveTopic, never by Check: an ownership proof pays for
// nothing.
func OwnerProfile() Profile {
	return Profile{
		Carrier: carrier.Params{
			Exact:      true,
			Derivation: pushdrop.Derivation{Protocol: InterestProtocol, KeyID: OwnerRecordKeyID},
			// Stands in: the stamp's key is checked by its script alone.
			Funding:    &pushdrop.Derivation{Protocol: InterestProtocol, KeyID: "sheet"},
			FundingTag: InterestTag,
			ValidatePayload: func(b []byte) error {
				_, err := ParseOwner(b)
				return err
			},
		},
		Classify: func(b []byte) (bool, error) {
			if len(b) < 4 || !bytes.Equal(b[:3], ownerMagic) {
				return false, nil
			}
			if b[3] != OwnerVersion || len(b) != OwnerLen {
				return true, fmt.Errorf("%w: version %d, %d bytes", ErrOwner, b[3], len(b))
			}
			return true, nil
		},
		IdentityOf: func(b []byte) ([]byte, error) {
			if len(b) != OwnerLen {
				return nil, ErrOwner
			}
			return b[40:73], nil
		},
	}
}

// OwnerParams is what an owner mints an ownership proof with: the
// ownership record's derivation, and the derivation of the sheet's stamps
// (InterestParams) to spend one.
func OwnerParams(sheetKeyID [16]byte, door *ec.PublicKey) carrier.Params {
	p := OwnerProfile().Carrier
	p.Funding = InterestParams(sheetKeyID, door).Funding
	return p
}

// MintOwner is the ownership proof of topic n of sheet, for the wallet's
// identity: a carrier on stamp vout of the sheet (minted under sheetKeyID,
// made out to door), as Atomic BEEF with the sheet and its Merkle path.
// The sheet must carry its path. The stamp is not spent on the chain: the
// carrier cannot be mined, so the stamp still buys a topic.
func MintOwner(ctx context.Context, w wallet.Interface, originator string, sheetKeyID [16]byte, door *ec.PublicKey,
	sheet *transaction.Transaction, vout, n uint32) ([]byte, error) {
	if w == nil || sheet == nil {
		return nil, errors.New("postage: a wallet and a sheet are required")
	}
	if sheet.MerklePath == nil {
		return nil, errors.New("postage: the sheet has no Merkle path")
	}
	res, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, originator)
	if err != nil {
		return nil, err
	}
	o := Owner{Sheet: *sheet.TxID(), N: n}
	copy(o.Identity[:], res.PublicKey.Compressed())
	tx, err := carrier.Mint(ctx, w, originator, OwnerParams(sheetKeyID, door), o.Bytes(), sheet, vout)
	if err != nil {
		return nil, err
	}
	return tx.AtomicBEEF(false)
}

// Topic is a provable topic whose ownership proof passed.
type Topic struct {
	// Name is the topic's name; ID its TopicID.
	Name string
	ID   [32]byte
	// Sheet and N are what the name is made from.
	Sheet chainhash.Hash
	N     uint32
	// Height is the sheet's block, and Root its Merkle root: a door that
	// follows reorgs asks Verifier.OnChain of them.
	Height uint32
	Root   chainhash.Hash
	// Owner is the identity the topic is proven to.
	Owner [33]byte
	// Carrier is the ownership carrier's txid.
	Carrier chainhash.Hash
}

func refuseTopic(c verify.Code, format string, args ...any) (*Topic, verify.Code, string) {
	return nil, c, fmt.Sprintf(format, args...)
}

// ProveTopic checks an ownership proof: Atomic BEEF holding a carrier of
// OwnerProfile, its sheet and the sheet's Merkle path. When want is not
// nil, the topic the proof names must be that TopicID.
//
// It runs the order of Check with three changes. The stamp's key is tied
// to its minter by the carrier's script alone, never by derivation, so a
// stamp made out to any door proves at every door. The payload must name
// the sheet the stamp is on (REFUSED-TOPIC). The door's policy is not
// asked: an ownership proof pays for nothing, so face value, the record of
// stamps used, age and spends do not apply, and a swept sheet's topics
// stay proven.
func (v *Verifier) ProveTopic(ctx context.Context, proof []byte, want *[32]byte) (*Topic, verify.Code, string) {
	if v.Headers == nil {
		return refuseTopic(verify.Error, "no header source")
	}
	tx, txid, sheet, code, why := v.parse(proof)
	if code != "" {
		return refuseTopic(code, "%s", why)
	}
	var t *Topic
	match := func(payload []byte, sheetID chainhash.Hash) (verify.Code, string) {
		o, err := ParseOwner(payload)
		if err != nil {
			return verify.RefusedDecode, err.Error()
		}
		if o.Sheet != sheetID {
			return verify.RefusedTopic, fmt.Sprintf("the payload names the sheet %s, but the carrier spends a stamp of %s", o.Sheet, sheetID)
		}
		id := TopicID(o.Sheet, o.N)
		if want != nil && id != *want {
			return verify.RefusedTopic, fmt.Sprintf("the proof is for %s, not the topic asked about", TopicName(o.Sheet, o.N))
		}
		t = &Topic{Name: TopicName(o.Sheet, o.N), ID: id, Sheet: o.Sheet, N: o.N, Owner: o.Identity}
		return "", ""
	}
	s, code, why := v.check(ctx, tx, txid, sheet, OwnerProfile(), true, match, nil)
	if code != verify.Verified {
		return refuseTopic(code, "%s", why)
	}
	root, err := sheet.MerklePath.ComputeRoot(&t.Sheet)
	if err != nil {
		return refuseTopic(verify.RefusedBump, "the Merkle path does not lead from the sheet %s: %v", t.Sheet, err)
	}
	t.Height, t.Root, t.Carrier = s.Height, *root, s.Carrier
	return t, verify.Verified, ""
}
