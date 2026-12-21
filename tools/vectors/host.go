package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/pushdrop"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

// The host stamp family: a host's evidence that it tied coin to a topic it
// wants, on an open stamp any hop checks from headers. Built from the
// description alone: the stamp under [2, "topic interest"], key id the
// sheet's key id in hex, counterparty anyone, tag "ti" 0x02; the record
// under the same protocol, key id "host", counterparty anyone; the payload
// "tih" 0x01, topic, identity, sheet key id and NotAfter big-endian.

type hostVector struct {
	Description string         `json:"description"`
	Host        hostSpec       `json:"host"`
	Blocks      []postageBlock `json:"blocks"`
	Tip         uint32         `json:"tip"`
	Cases       []hostCase     `json:"cases"`
}

type hostSpec struct {
	SecurityLevel int    `json:"securityLevel"`
	Protocol      string `json:"protocol"`
	RecordKeyID   string `json:"recordKeyId"`
	StampTagHex   string `json:"stampTagHex"`
	SheetKeyIDHex string `json:"sheetKeyIdHex"`
	TopicHex      string `json:"topicHex"`
	Payload       string `json:"payload"`
}

// hostCase is one proof checked under Policy with the host profile; a
// passing case records the stamp.
type hostCase struct {
	Name     string        `json:"name"`
	Step     int           `json:"step"`
	Policy   postagePolicy `json:"policy"`
	ProofHex string        `json:"proofHex"`
	Code     string        `json:"code"`
	Stamp    *postageStamp `json:"stamp,omitempty"`
}

// hostKit is what the postage family hands over.
type hostKit struct {
	ctx        context.Context
	k          *postageKit
	proto      wallet.Protocol
	tag        []byte
	funding    *transaction.Transaction // its last output is the change a host sheet spends
	height     uint32
	madeOut    *transaction.Transaction // the topic interest sheet: stamps made out to door
	madeOutKey string
	door       *ec.PrivateKey
	interest   *transaction.Transaction // a paid topic interest carrier
	pay        *script.Script
	payer      transaction.UnlockingScriptTemplate
	blocks     []postageBlock
}

func hosts(t hostKit) (*hostVector, error) {
	ctx, k := t.ctx, t.k
	minter := k.minter
	kid := bytes.Repeat([]byte{0xb6}, 16)
	keyID := hex.EncodeToString(kid)
	topic := sha256.Sum256([]byte("vector host topic"))
	payload := func(identity, sheetKeyID []byte, version byte, notAfter uint32) []byte {
		b := append([]byte("tih"), version)
		b = append(b, topic[:]...)
		b = append(b, identity...)
		b = append(b, sheetKeyID...)
		return binary.BigEndian.AppendUint32(b, notAfter)
	}
	hv := &hostVector{
		Description: "Host stamps: a host's evidence that it tied coin to a topic it wants, on an open stamp made out to no door. " +
			"Each case is checked with the host profile under its policy, which names no door; it is built to pass, or to fail at " +
			"one step of the order with every step before it whole. Code is the code a hop reports; a passing case records the stamp.",
		Host: hostSpec{SecurityLevel: int(t.proto.SecurityLevel), Protocol: t.proto.Protocol, RecordKeyID: "host",
			StampTagHex: hex.EncodeToString(t.tag), SheetKeyIDHex: keyID, TopicHex: hex.EncodeToString(topic[:]),
			Payload: "record magic \"tih\" and version 1 (4 bytes), topic (32), identity (33), sheet key id (16), NotAfter (4, big-endian): 89 bytes"},
		Tip: postageTip,
	}

	// The host sheet: three open stamps, spending the funding's change.
	stamp, err := k.pd.Lock(ctx, [][]byte{bytes.Clone(t.tag)}, t.proto, keyID, anyone(), true, false, pushdrop.LockBefore)
	if err != nil {
		return nil, err
	}
	change := uint32(len(t.funding.Outputs) - 1)
	sheet, err := settle(func(fee uint64) (*transaction.Transaction, error) {
		tx := transaction.NewTransaction()
		tx.AddInputFromTx(t.funding, change, t.payer)
		for range 3 {
			tx.AddOutput(&transaction.TransactionOutput{Satoshis: postageStampSats, LockingScript: stamp})
		}
		in := t.funding.Outputs[change].Satoshis
		if out := tx.TotalOutputSatoshis(); in > out+fee {
			tx.AddOutput(&transaction.TransactionOutput{Satoshis: in - out - fee, LockingScript: t.pay})
		}
		return tx, nil
	})
	if err != nil {
		return nil, fmt.Errorf("host sheet: %w", err)
	}
	root, err := mine(sheet, t.height, 0x39, true)
	if err != nil {
		return nil, err
	}
	k.tracker[t.height] = root
	hv.Blocks = append(append([]postageBlock(nil), t.blocks...), postageBlock{t.height, root.String()})
	// Anyone recomputes the stamp's key from the identity.
	want, err := pushdropKeyOf(ctx, t.proto, keyID, minter.PubKey())
	if err != nil {
		return nil, err
	}
	if d := pushdrop.Decode(stamp); d == nil || !d.LockingPublicKey.IsEqual(want) {
		return nil, fmt.Errorf("the host stamp's key is not the one anyone derives from the identity")
	}

	record := func(keyID string, p []byte) (*script.Script, error) {
		return k.pd.Lock(ctx, [][]byte{bytes.Clone(p)}, t.proto, keyID, anyone(), true, true, pushdrop.LockBefore)
	}
	mine0 := payload(minter.PubKey().Compressed(), kid, 1, 0)
	goodRec, err := record("host", mine0)
	if err != nil {
		return nil, err
	}
	sig := bytes.Clone(pushdrop.Decode(goodRec).Fields[1])
	sig[len(sig)/2] ^= 0x01
	badSig, err := k.pd.Lock(ctx, [][]byte{bytes.Clone(mine0), sig}, t.proto, "host", anyone(), true, false, pushdrop.LockBefore)
	if err != nil {
		return nil, err
	}
	notKey := append([]byte{0x04}, minter.PubKey().Compressed()[1:]...)
	sheetID := sheet.TxID().String()
	otherCarrier := chainhash.Hash(sha256.Sum256([]byte("an earlier carrier"))).String()

	type spec struct {
		name    string
		step    int
		code    string
		vout    uint32
		sheet   *transaction.Transaction
		to      wallet.Counterparty
		unlock  string
		recKey  string
		payload []byte
		rec     *script.Script
		seq     uint32
		pol     postagePolicy
		after   func(*transaction.Transaction) error
	}
	specs := []spec{
		{name: "pass", code: "VERIFIED", vout: 0, payload: mine0},
		{name: "pass under a floor, an age limit and a record of stamps used", code: "VERIFIED", vout: 1, payload: mine0,
			pol: postagePolicy{MinValue: postageStampSats, MaxAge: 100, Seen: &postageSeen{Entries: []postageSeenEntry{}}}},
		{name: "pass with an end", code: "VERIFIED", vout: 2, payload: payload(minter.PubKey().Compressed(), kid, 1, 4102444799)},

		{name: "payload one byte long", step: 4, code: "REFUSED-DECODE", vout: 0, payload: append(bytes.Clone(mine0), 0)},
		{name: "payload version 2", step: 4, code: "REFUSED-DECODE", vout: 0, payload: payload(minter.PubKey().Compressed(), kid, 2, 0)},
		{name: "identity is not a key", step: 4, code: "REFUSED-DECODE", vout: 0, payload: payload(notKey, kid, 1, 0)},
		{name: "sequence not zero", step: 2, code: "REFUSED-MINEABLE", vout: 0, payload: mine0, seq: 1},
		{name: "high S", step: 3, code: "REFUSED-UNLOCKING", vout: 0, payload: mine0, after: highS},
		{name: "field signature over other bytes", step: 5, code: "REFUSED-SIG", vout: 0, rec: badSig},
		{name: "record under the topic interest key id", step: 5, code: "REFUSED-KEY-DERIVE", vout: 0, recKey: "record", payload: mine0},
		{name: "payload names another identity", step: 5, code: "REFUSED-KEY-DERIVE", vout: 0,
			payload: payload(k.other.PubKey().Compressed(), kid, 1, 0)},
		{name: "payload names another sheet key id", step: 6, code: "REFUSED-KEY-DERIVE", vout: 0,
			payload: payload(minter.PubKey().Compressed(), bytes.Repeat([]byte{0xb7}, 16), 1, 0)},
		{name: "host record on a stamp made out to a door", step: 6, code: "REFUSED-KEY-DERIVE", sheet: t.madeOut, vout: 0,
			to: other(t.door), unlock: t.madeOutKey, payload: payload(minter.PubKey().Compressed(), mustHex(t.madeOutKey), 1, 0)},
		{name: "a second carrier on a stamp used here", step: 8, code: "REFUSED-FORK", vout: 0, payload: mine0,
			pol: postagePolicy{Seen: &postageSeen{Entries: []postageSeenEntry{{SheetTxid: sheetID, Vout: 0, Carrier: otherCarrier}}}}},
		{name: "under this hop's floor", step: 7, code: "REFUSED-VALUE", vout: 0, payload: mine0, pol: postagePolicy{MinValue: postageStampSats + 1}},
		{name: "input does not satisfy the stamp", step: 8, code: "REFUSED-SIG", vout: 0, unlock: "other", payload: mine0},
	}
	for _, s := range specs {
		sh := sheet
		if s.sheet != nil {
			sh = s.sheet
		}
		rec := s.rec
		if rec == nil {
			keyID := "host"
			if s.recKey != "" {
				keyID = s.recKey
			}
			var err error
			if rec, err = record(keyID, s.payload); err != nil {
				return nil, err
			}
		}
		to := anyone()
		if s.to.Type != 0 {
			to = s.to
		}
		unlock := keyID
		if s.unlock != "" {
			unlock = s.unlock
		}
		tx, err := k.carrier(carrierSpec{sheet: sh, vout: s.vout, to: to, unlockID: unlock, record: rec,
			lockTime: carrierLockTime, sequence: carrierSequence + s.seq, proto: t.proto, after: s.after})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.name, err)
		}
		proof, err := atomic(tx)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.name, err)
		}
		c := hostCase{Name: s.name, Step: s.step, Policy: s.pol, ProofHex: proof, Code: s.code}
		if s.code == "VERIFIED" {
			if ok, err := overlaySPV(ctx, tx, k.tracker); err != nil || !ok {
				return nil, fmt.Errorf("%s: built to pass and does not verify: ok=%v err=%v", s.name, ok, err)
			}
			c.Stamp = &postageStamp{MinterHex: hex.EncodeToString(minter.PubKey().Compressed()), SheetTxid: sheetID, Vout: s.vout,
				Value: postageStampSats, Height: t.height, PayloadHex: hex.EncodeToString(s.payload), Carrier: tx.TxID().String()}
		}
		hv.Cases = append(hv.Cases, c)
	}
	paid, err := atomic(t.interest)
	if err != nil {
		return nil, err
	}
	hv.Cases = append(hv.Cases, hostCase{Name: "a paid topic interest carrier is not evidence", Step: 4, ProofHex: paid, Code: "REFUSED-DECODE"})
	raw, _ := hex.DecodeString(hv.Cases[0].ProofHex)
	hv.Cases = append(hv.Cases, hostCase{Name: "truncated", Step: 1, ProofHex: hex.EncodeToString(raw[:len(raw)-10]), Code: "REFUSED-DECODE"})
	return hv, nil
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// pushdropKeyOf is the key anyone derives for identity under the protocol
// and key id: BRC-42 with the anyone key, scalar 1, as the reader.
func pushdropKeyOf(ctx context.Context, proto wallet.Protocol, keyID string, identity *ec.PublicKey) (*ec.PublicKey, error) {
	one := make([]byte, 32)
	one[31] = 1
	anyoneKey, _ := ec.PrivateKeyFromBytes(one)
	w, err := wallet.NewCompletedProtoWallet(anyoneKey)
	if err != nil {
		return nil, err
	}
	res, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{EncryptionArgs: wallet.EncryptionArgs{
		ProtocolID: proto, KeyID: keyID, Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: identity}}}, originator)
	if err != nil {
		return nil, err
	}
	return res.PublicKey, nil
}
