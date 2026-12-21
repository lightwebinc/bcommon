package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/pushdrop"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

// The provable topic family: names a reader must take or refuse, and
// ownership proofs, each built to pass or to fail at one step of the
// order with every step before it whole. Built from the topic interest
// sheet of the postage family, from the description alone: the name is
// "tm_pt_", the sheet's txid as displayed, "_" and n in decimal; the
// ownership record is under [2, "topic interest"] key id "owner",
// counterparty anyone, its payload "tio" 0x01, the sheet's txid as hashed,
// n big-endian and the owner's identity.

type topicVector struct {
	Description string          `json:"description"`
	Owner       ownerSpec       `json:"owner"`
	Blocks      []postageBlock  `json:"blocks"`
	Tip         uint32          `json:"tip"`
	Names       []topicNameCase `json:"names"`
	Cases       []topicCase     `json:"cases"`
}

type ownerSpec struct {
	SecurityLevel int    `json:"securityLevel"`
	Protocol      string `json:"protocol"`
	RecordKeyID   string `json:"recordKeyId"`
	StampTagHex   string `json:"stampTagHex"`
	Name          string `json:"name"`
	Payload       string `json:"payload"`
}

// topicNameCase is a name and what a reader makes of it: the sheet and n,
// or Valid false.
type topicNameCase struct {
	Name      string `json:"name"`
	Valid     bool   `json:"valid"`
	SheetTxid string `json:"sheetTxid,omitempty"`
	N         uint32 `json:"n,omitempty"`
	TopicHex  string `json:"topicHex,omitempty"`
}

type topicWant struct {
	Name      string `json:"name"`
	TopicHex  string `json:"topicHex"`
	SheetTxid string `json:"sheetTxid"`
	N         uint32 `json:"n"`
	Height    uint32 `json:"height"`
	OwnerHex  string `json:"ownerHex"`
	Carrier   string `json:"carrier"`
}

// topicCase is one ownership proof, checked under Policy (which a check of
// ownership never asks) and, when WantHex is set, for that TopicID.
type topicCase struct {
	Name     string        `json:"name"`
	Step     int           `json:"step"`
	Policy   postagePolicy `json:"policy"`
	WantHex  string        `json:"wantHex,omitempty"`
	ProofHex string        `json:"proofHex"`
	Code     string        `json:"code"`
	Topic    *topicWant    `json:"topic,omitempty"`
}

func ptName(sheet chainhash.Hash, n uint32) string {
	return "tm_pt_" + sheet.String() + "_" + strconv.FormatUint(uint64(n), 10)
}

func ptID(sheet chainhash.Hash, n uint32) [32]byte { return sha256.Sum256([]byte(ptName(sheet, n))) }

// topicKit is what the postage family hands over: its kit, the topic
// interest sheet and its block, and the interest carrier a subscriber
// signed.
type topicKit struct {
	ctx        context.Context
	k          *postageKit
	proto      wallet.Protocol
	tag        []byte
	sheet      *transaction.Transaction
	height     uint32
	stampKeyID string
	door       *ec.PrivateKey
	away       *ec.PrivateKey
	interest   *transaction.Transaction
	pay        *script.Script
	payer      transaction.UnlockingScriptTemplate
	blocks     []postageBlock
}

// topics also returns its second sheet, mined in a block no header source
// holds, whose change the host family spends.
func topics(t topicKit) (*topicVector, *transaction.Transaction, error) {
	ctx, k := t.ctx, t.k
	minter := k.minter
	sheetID := *t.sheet.TxID()
	tv := &topicVector{
		Description: "Provable topics: names a reader takes or refuses, and ownership proofs, each built to pass or to fail at " +
			"one step with every step before it whole. Code is the code a reader reports. A check of ownership asks no door " +
			"policy, so a case's policy changes nothing.",
		Owner: ownerSpec{SecurityLevel: int(t.proto.SecurityLevel), Protocol: t.proto.Protocol, RecordKeyID: "owner",
			StampTagHex: hex.EncodeToString(t.tag),
			Name:        "\"tm_pt_\", the sheet's txid in lowercase hex as displayed, \"_\", n in decimal with no leading zero",
			Payload:     "record magic \"tio\" and version 1 (4 bytes), the sheet's txid as hashed (32), n (4, big-endian), identity (33): 73 bytes"},
		Blocks: t.blocks,
		Tip:    postageTip,
	}

	// Names.
	good := func(n uint32) topicNameCase {
		id := ptID(sheetID, n)
		return topicNameCase{Name: ptName(sheetID, n), Valid: true, SheetTxid: sheetID.String(), N: n, TopicHex: hex.EncodeToString(id[:])}
	}
	hx := sheetID.String()
	upper := []byte(hx)
	for i, c := range upper {
		if c >= 'a' && c <= 'f' {
			upper[i] = c - 'a' + 'A'
			break
		}
	}
	tv.Names = []topicNameCase{good(0), good(7), good(4294967295),
		{Name: "tm_pt_" + hx + "_07"},
		{Name: "tm_pt_" + hx + "_4294967296"},
		{Name: "tm_pt_" + hx + "_"},
		{Name: "tm_pt_" + hx + "_-1"},
		{Name: "tm_pt_" + hx + "_+1"},
		{Name: "tm_pt_" + hx[:62] + "_0"},
		{Name: "tm_pt_" + hx + "0_0"},
		{Name: "tm_pt_" + string(upper) + "_0"},
		{Name: "tm_pt__" + hx + "_0"},
		{Name: "tm_px_" + hx + "_0"},
		{Name: "tm_pt_" + hx + "_0_"},
	}

	// Ownership carriers.
	ownerPayload := func(sheet chainhash.Hash, n uint32, id []byte, version byte) []byte {
		b := append([]byte("tio"), version)
		b = append(b, sheet[:]...)
		b = binary.BigEndian.AppendUint32(b, n)
		return append(b, id...)
	}
	record := func(keyID string, payload []byte) (*script.Script, error) {
		return k.pd.Lock(ctx, [][]byte{bytes.Clone(payload)}, t.proto, keyID, anyone(), true, true, pushdrop.LockBefore)
	}
	type spec struct {
		name    string
		step    int
		code    string
		vout    uint32
		to      *ec.PrivateKey
		sheet   *transaction.Transaction
		unlock  string
		recKey  string
		payload []byte
		rec     *script.Script
		seq     uint32
		want    *[32]byte
		pol     postagePolicy
		after   func(*transaction.Transaction) error
		n       uint32
	}
	mine0 := ownerPayload(sheetID, 0, minter.PubKey().Compressed(), 1)
	otherSheet := *k.sheet.TxID()
	wrong := ptID(sheetID, 1)
	everyPolicy := postagePolicy{MinValue: postageStampSats * 10, MaxAge: 1, MinConf: 100, To: true,
		Seen:   &postageSeen{Floor: t.height + 1, Entries: []postageSeenEntry{}},
		Spends: &postageSpend{Spender: chainhash.Hash(sha256.Sum256([]byte("a sweep"))).String()}}
	interestRec := t.interest.Outputs[0].LockingScript

	// A second topic interest sheet, spending the first's change, mined in
	// a block no header source holds.
	stamp2, err := k.pd.Lock(ctx, [][]byte{bytes.Clone(t.tag)}, t.proto, t.stampKeyID, other(t.door), true, false, pushdrop.LockBefore)
	if err != nil {
		return nil, nil, err
	}
	change := uint32(len(t.sheet.Outputs) - 1)
	sheet2, err := settle(func(fee uint64) (*transaction.Transaction, error) {
		tx := transaction.NewTransaction()
		tx.AddInputFromTx(t.sheet, change, t.payer)
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: postageStampSats, LockingScript: stamp2})
		in := t.sheet.Outputs[change].Satoshis
		if out := tx.TotalOutputSatoshis(); in > out+fee {
			tx.AddOutput(&transaction.TransactionOutput{Satoshis: in - out - fee, LockingScript: t.pay})
		}
		return tx, nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("second sheet: %w", err)
	}
	if _, err := mine(sheet2, t.height+1, 0x38, true); err != nil {
		return nil, nil, err
	}
	sheet2ID := *sheet2.TxID()
	// A record under the right key whose field signature has one bit flipped.
	goodRec, err := record("owner", mine0)
	if err != nil {
		return nil, nil, err
	}
	sig := bytes.Clone(pushdrop.Decode(goodRec).Fields[1])
	sig[len(sig)/2] ^= 0x01
	badSig, err := k.pd.Lock(ctx, [][]byte{bytes.Clone(mine0), sig}, t.proto, "owner", anyone(), true, false, pushdrop.LockBefore)
	if err != nil {
		return nil, nil, err
	}
	notKey := append([]byte{0x04}, minter.PubKey().Compressed()[1:]...)
	used := everyPolicy
	used.Seen = &postageSeen{Floor: t.height + 1, Entries: []postageSeenEntry{{SheetTxid: sheetID.String(), Vout: 0,
		Carrier: chainhash.Hash(sha256.Sum256([]byte("an earlier carrier"))).String()}}}
	specs := []spec{
		{name: "pass", code: "VERIFIED", vout: 0, to: t.door, payload: mine0},
		{name: "pass for the topic asked about", code: "VERIFIED", vout: 0, to: t.door, payload: mine0, want: func() *[32]byte { id := ptID(sheetID, 0); return &id }()},
		{name: "pass from a stamp made out to another door", code: "VERIFIED", vout: 2, to: t.away, n: 7,
			payload: ownerPayload(sheetID, 7, minter.PubKey().Compressed(), 1)},
		{name: "pass at the largest n", code: "VERIFIED", vout: 1, to: t.door, n: 4294967295,
			payload: ownerPayload(sheetID, 4294967295, minter.PubKey().Compressed(), 1)},
		{name: "pass under every door policy: a used, swept, old, low stamp below the floor", code: "VERIFIED", vout: 0, to: t.door,
			payload: mine0, pol: used},

		{name: "sequence not zero", step: 2, code: "REFUSED-MINEABLE", vout: 0, to: t.door, payload: mine0, seq: 1},
		{name: "high S", step: 3, code: "REFUSED-UNLOCKING", vout: 0, to: t.door, payload: mine0, after: highS},
		{name: "a subscriber's topic interest record copied onto the minter's stamp", step: 1, code: "REFUSED-DECODE",
			vout: 1, to: t.door, rec: interestRec},
		{name: "payload one byte long", step: 1, code: "REFUSED-DECODE", vout: 0, to: t.door, payload: append(bytes.Clone(mine0), 0)},
		{name: "identity is not a key", step: 3, code: "REFUSED-DECODE", vout: 0, to: t.door,
			payload: ownerPayload(sheetID, 0, notKey, 1)},
		{name: "field signature over other bytes", step: 3, code: "REFUSED-SIG", vout: 0, to: t.door, rec: badSig},
		{name: "payload version 2", step: 1, code: "REFUSED-DECODE", vout: 0, to: t.door,
			payload: ownerPayload(sheetID, 0, minter.PubKey().Compressed(), 2)},
		{name: "record under the topic interest key id", step: 3, code: "REFUSED-KEY-DERIVE", vout: 0, to: t.door, recKey: "record", payload: mine0},
		{name: "payload names another identity", step: 3, code: "REFUSED-KEY-DERIVE", vout: 0, to: t.door,
			payload: ownerPayload(sheetID, 0, k.other.PubKey().Compressed(), 1)},
		{name: "stamp of another profile", step: 4, code: "REFUSED-DECODE", sheet: k.sheet, vout: k.vouts["open"],
			unlock: postageStampKeyID, payload: ownerPayload(otherSheet, 0, minter.PubKey().Compressed(), 1)},
		{name: "payload names another sheet", step: 5, code: "REFUSED-TOPIC", vout: 0, to: t.door,
			payload: ownerPayload(otherSheet, 0, minter.PubKey().Compressed(), 1)},
		{name: "carrier on another topic interest sheet's stamp, naming the first", step: 5, code: "REFUSED-TOPIC", sheet: sheet2, vout: 0,
			to: t.door, unlock: t.stampKeyID, payload: mine0},
		{name: "proof for another topic than the one asked about", step: 5, code: "REFUSED-TOPIC", vout: 0, to: t.door, payload: mine0, want: &wrong},
		{name: "sheet in a block no header source holds", step: 6, code: "REFUSED-BUMP", sheet: sheet2, vout: 0, to: t.door,
			unlock: t.stampKeyID, payload: ownerPayload(sheet2ID, 0, minter.PubKey().Compressed(), 1)},
		{name: "input does not satisfy the stamp", step: 6, code: "REFUSED-SIG", vout: 0, to: t.door, unlock: "other", payload: mine0},
	}
	for _, s := range specs {
		sh := t.sheet
		if s.sheet != nil {
			sh = s.sheet
		}
		rec := s.rec
		if rec == nil {
			keyID := "owner"
			if s.recKey != "" {
				keyID = s.recKey
			}
			var err error
			if rec, err = record(keyID, s.payload); err != nil {
				return nil, nil, err
			}
		}
		to := anyone()
		if s.to != nil {
			to = other(s.to)
		}
		unlock, proto := t.stampKeyID, t.proto
		if s.unlock != "" {
			unlock = s.unlock
		}
		if s.sheet == k.sheet {
			proto = wallet.Protocol{}
		}
		tx, err := k.carrier(carrierSpec{sheet: sh, vout: s.vout, to: to, unlockID: unlock, record: rec,
			lockTime: carrierLockTime, sequence: carrierSequence + s.seq, proto: proto, after: s.after})
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", s.name, err)
		}
		proof, err := atomic(tx)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", s.name, err)
		}
		c := topicCase{Name: s.name, Step: s.step, Policy: s.pol, ProofHex: proof, Code: s.code}
		if s.want != nil {
			c.WantHex = hex.EncodeToString(s.want[:])
		}
		if s.code == "VERIFIED" {
			if ok, err := overlaySPV(ctx, tx, k.tracker); err != nil || !ok {
				return nil, nil, fmt.Errorf("%s: built to pass and does not verify: ok=%v err=%v", s.name, ok, err)
			}
			id := ptID(sheetID, s.n)
			c.Topic = &topicWant{Name: ptName(sheetID, s.n), TopicHex: hex.EncodeToString(id[:]), SheetTxid: sheetID.String(),
				N: s.n, Height: t.height, OwnerHex: hex.EncodeToString(minter.PubKey().Compressed()), Carrier: tx.TxID().String()}
		}
		tv.Cases = append(tv.Cases, c)
	}
	raw, _ := hex.DecodeString(tv.Cases[0].ProofHex)
	tv.Cases = append(tv.Cases, topicCase{Name: "truncated", Step: 1, ProofHex: hex.EncodeToString(raw[:len(raw)-10]), Code: "REFUSED-DECODE"})
	return tv, sheet2, nil
}
