package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	"github.com/bsv-blockchain/go-sdk/transaction/template/pushdrop"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

// The postage family: stamp proofs, each labeled with the step of the
// standard's check it is built to fail and the code a door must report, or
// built to pass. Every code here is the case's construction: what one case
// breaks, with everything before it in the order left whole. The profile
// belongs to no application.
const (
	postageRecordKeyID = "postage record"
	postageStampKeyID  = "postage stamp"
	postageOtherKeyID  = "postage other"
	postageVersion     = 0x01

	postageCoinHeight  uint32 = 90
	postageSheetHeight uint32 = 100
	postageLoneHeight  uint32 = 101
	postageTip         uint32 = 110

	postageStampSats uint64 = 1000
	postageLowSats   uint64 = 1
)

var (
	postageTag      = []byte("vx\x05")
	postageOtherTag = []byte("vx\x06")
)

type postageVector struct {
	Description       string         `json:"description"`
	MinterKeyHex      string         `json:"minterKeyHex"`
	MinterIdentityHex string         `json:"minterIdentityHex"`
	DoorKeyHex        string         `json:"doorKeyHex"`
	DoorIdentityHex   string         `json:"doorIdentityHex"`
	Originator        string         `json:"originator"`
	Profile           postageProfile `json:"profile"`
	Blocks            []postageBlock `json:"blocks"`
	Tip               uint32         `json:"tip"`
	Cases             []postageCase  `json:"cases"`
}

type postageProfile struct {
	SecurityLevel int    `json:"securityLevel"`
	Protocol      string `json:"protocol"`
	RecordKeyID   string `json:"recordKeyId"`
	StampKeyID    string `json:"stampKeyId"`
	StampTagHex   string `json:"stampTagHex"`
	Classify      string `json:"classify"`
	Payload       string `json:"payload"`
}

type postageBlock struct {
	Height  uint32 `json:"height"`
	RootHex string `json:"rootHex"`
}

type postagePolicy struct {
	MinValue uint64        `json:"minValue,omitempty"`
	MaxAge   uint32        `json:"maxAge,omitempty"`
	MinConf  uint32        `json:"minConf,omitempty"`
	To       bool          `json:"to,omitempty"`
	Seen     *postageSeen  `json:"seen,omitempty"`
	Spends   *postageSpend `json:"spends,omitempty"`
}

type postageSeen struct {
	Floor   uint32             `json:"floor"`
	Entries []postageSeenEntry `json:"entries"`
}

type postageSeenEntry struct {
	SheetTxid string `json:"sheetTxid"`
	Vout      uint32 `json:"vout"`
	Carrier   string `json:"carrier"`
}

// postageSpend is the spend view's one answer: the txid that spent the
// stamp, "" for unspent.
type postageSpend struct {
	Spender string `json:"spender"`
}

type postageStamp struct {
	MinterHex  string `json:"minterHex"`
	SheetTxid  string `json:"sheetTxid"`
	Vout       uint32 `json:"vout"`
	Value      uint64 `json:"value"`
	Height     uint32 `json:"height"`
	PayloadHex string `json:"payloadHex"`
	MadeOut    bool   `json:"madeOut"`
	Carrier    string `json:"carrier"`
}

type postageCase struct {
	Name     string        `json:"name"`
	Kind     string        `json:"kind"`
	Step     int           `json:"step"`
	AtLeast  bool          `json:"atLeast,omitempty"`
	Policy   postagePolicy `json:"policy"`
	ProofHex string        `json:"proofHex"`
	Code     string        `json:"code"`
	Stamp    *postageStamp `json:"stamp,omitempty"`
}

// postageKit is what every case is built from.
type postageKit struct {
	ctx     context.Context
	pd      *pushdrop.PushDrop
	minter  *ec.PrivateKey
	other   *ec.PrivateKey
	door    *ec.PrivateKey
	away    *ec.PrivateKey
	sheet   *transaction.Transaction
	lone    *transaction.Transaction
	unmined *transaction.Transaction
	tracker roots
	vouts   map[string]uint32
}

func other(k *ec.PrivateKey) wallet.Counterparty {
	return wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: k.PubKey()}
}

// payload is the vector profile's: the version, the identity, a note.
func postagePayload(version byte, identity []byte, note string) []byte {
	p := append([]byte{version}, identity...)
	return append(p, note...)
}

func (k *postageKit) stampLock(keyID string, to wallet.Counterparty, tag []byte) (*script.Script, error) {
	return k.pd.Lock(k.ctx, [][]byte{bytes.Clone(tag)}, protocol, keyID, to, true, false, pushdrop.LockBefore)
}

func (k *postageKit) record(keyID string, payload []byte) (*script.Script, error) {
	return k.pd.Lock(k.ctx, [][]byte{bytes.Clone(payload)}, protocol, keyID, anyone(), true, true, pushdrop.LockBefore)
}

// carrierSpec is one carrier: what it spends and how it is changed from an
// honest one.
type carrierSpec struct {
	sheet    *transaction.Transaction
	vout     uint32
	to       wallet.Counterparty
	unlockID string
	record   *script.Script
	value    *uint64
	lockTime uint32
	sequence uint32
	extra    bool
	after    func(tx *transaction.Transaction) error
}

func (k *postageKit) carrier(c carrierSpec) (*transaction.Transaction, error) {
	tx := transaction.NewTransaction()
	tx.LockTime = c.lockTime
	unlock := unlockTemplate{k.pd.Unlock(k.ctx, protocol, c.unlockID, c.to, wallet.SignOutputsAll, false)}
	tx.AddInputFromTx(c.sheet, c.vout, unlock)
	tx.Inputs[0].SequenceNumber = c.sequence
	v := c.sheet.Outputs[c.vout].Satoshis
	if c.value != nil {
		v = *c.value
	}
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: v, LockingScript: c.record})
	if c.extra {
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: 0, LockingScript: c.record})
	}
	if err := tx.Sign(); err != nil {
		return nil, err
	}
	if c.after != nil {
		if err := c.after(tx); err != nil {
			return nil, err
		}
	}
	return tx, nil
}

func (k *postageKit) honest(vout uint32, to wallet.Counterparty, note string) (carrierSpec, error) {
	rec, err := k.record(postageRecordKeyID, postagePayload(postageVersion, k.minter.PubKey().Compressed(), note))
	return carrierSpec{sheet: k.sheet, vout: vout, to: to, unlockID: postageStampKeyID, record: rec,
		lockTime: carrierLockTime, sequence: carrierSequence}, err
}

func atomic(tx *transaction.Transaction) (string, error) {
	b, err := tx.AtomicBEEF(false)
	return hex.EncodeToString(b), err
}

// highS rewrites the one signature push of the input's unlocking script
// with S replaced by N - S: the same signature, in the form a door refuses.
func highS(tx *transaction.Transaction) error {
	s := *tx.Inputs[0].UnlockingScript
	der := s[1 : len(s)-1]
	lenR := int(der[3])
	r := new(big.Int).SetBytes(der[4 : 4+lenR])
	sv := new(big.Int).SetBytes(der[6+lenR:])
	sv.Sub(ec.S256().N, sv)
	enc := func(v *big.Int) []byte {
		b := v.Bytes()
		if b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		return append([]byte{0x02, byte(len(b))}, b...)
	}
	body := append(enc(r), enc(sv)...)
	sig := append(append([]byte{0x30, byte(len(body))}, body...), s[len(s)-1])
	out := script.Script(append([]byte{byte(len(sig))}, sig...))
	tx.Inputs[0].UnlockingScript = &out
	return nil
}

func postages() (*postageVector, error) {
	ctx := context.Background()
	key := func(b byte) *ec.PrivateKey {
		k, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{b}, 32))
		return k
	}
	minter, door, away, otherMinter := key(0x42), key(0x43), key(0x44), key(0x45)
	w, err := wallet.NewCompletedProtoWallet(minter)
	if err != nil {
		return nil, err
	}
	k := &postageKit{ctx: ctx, pd: &pushdrop.PushDrop{Wallet: w, Originator: originator},
		minter: minter, other: otherMinter, door: door, away: away, vouts: map[string]uint32{}}

	// The coin: mined, two outputs to the minter, one for each sheet.
	addr, err := script.NewAddressFromPublicKey(minter.PubKey(), true)
	if err != nil {
		return nil, err
	}
	pay, err := p2pkh.Lock(addr)
	if err != nil {
		return nil, err
	}
	payer, err := p2pkh.Unlock(minter, nil)
	if err != nil {
		return nil, err
	}
	coin := transaction.NewTransaction()
	nowhere := chainhash.Hash(bytes.Repeat([]byte{0x12}, 32))
	coin.AddInput(&transaction.TransactionInput{SourceTXID: &nowhere, UnlockingScript: &script.Script{},
		SequenceNumber: transaction.MaxTxInSequenceNum})
	coin.AddOutput(&transaction.TransactionOutput{Satoshis: 20000, LockingScript: pay})
	coin.AddOutput(&transaction.TransactionOutput{Satoshis: 20000, LockingScript: pay})
	coinRoot, err := mine(coin, postageCoinHeight, 0x23, true)
	if err != nil {
		return nil, err
	}
	k.tracker = roots{postageCoinHeight: coinRoot}

	// The sheet's stamps, by name. Each is one output; the cases name them.
	type stampSpec struct {
		name  string
		keyID string
		to    wallet.Counterparty
		tag   []byte
		sats  uint64
	}
	stamps := []stampSpec{
		{"open", postageStampKeyID, anyone(), postageTag, postageStampSats},
		{"madeOut", postageStampKeyID, other(door), postageTag, postageStampSats},
		{"madeOutAway", postageStampKeyID, other(away), postageTag, postageStampSats},
		{"otherTag", postageStampKeyID, anyone(), postageOtherTag, postageStampSats},
		{"otherKey", postageOtherKeyID, anyone(), postageTag, postageStampSats},
		{"low", postageStampKeyID, anyone(), postageTag, postageLowSats},
	}
	buildSheet := func(coinVout uint32) (*transaction.Transaction, error) {
		var outs []*transaction.TransactionOutput
		for i, s := range stamps {
			lock, err := k.stampLock(s.keyID, s.to, s.tag)
			if err != nil {
				return nil, err
			}
			k.vouts[s.name] = uint32(i)
			outs = append(outs, &transaction.TransactionOutput{Satoshis: s.sats, LockingScript: lock})
		}
		return settle(func(fee uint64) (*transaction.Transaction, error) {
			tx := transaction.NewTransaction()
			tx.AddInputFromTx(coin, coinVout, payer)
			for _, o := range outs {
				tx.AddOutput(&transaction.TransactionOutput{Satoshis: o.Satoshis, LockingScript: o.LockingScript})
			}
			in := coin.Outputs[coinVout].Satoshis
			if out := tx.TotalOutputSatoshis(); in > out+fee {
				tx.AddOutput(&transaction.TransactionOutput{Satoshis: in - out - fee, LockingScript: pay})
			}
			return tx, nil
		})
	}
	if k.sheet, err = buildSheet(0); err != nil {
		return nil, fmt.Errorf("sheet: %w", err)
	}
	// The unmined twin: the same sheet with no path, its coin in the proof.
	if k.unmined, err = transaction.NewTransactionFromBytes(k.sheet.Bytes()); err != nil {
		return nil, err
	}
	k.unmined.Inputs[0].SourceTransaction = coin
	sheetRoot, err := mine(k.sheet, postageSheetHeight, 0x34, false)
	if err != nil {
		return nil, err
	}
	k.tracker[postageSheetHeight] = sheetRoot
	// The lone sheet: mined in a block no header source holds.
	if k.lone, err = buildSheet(1); err != nil {
		return nil, fmt.Errorf("lone sheet: %w", err)
	}
	if _, err := mine(k.lone, postageLoneHeight, 0x35, true); err != nil {
		return nil, err
	}

	// The door recomputes the key of a stamp made out to it, from its own
	// key alone; the generator holds the minter to that before writing.
	dw, err := wallet.NewCompletedProtoWallet(door)
	if err != nil {
		return nil, err
	}
	got, err := dw.GetPublicKey(ctx, wallet.GetPublicKeyArgs{EncryptionArgs: wallet.EncryptionArgs{
		ProtocolID: protocol, KeyID: postageStampKeyID, Counterparty: other(minter)}}, originator)
	if err != nil {
		return nil, err
	}
	if d := pushdrop.Decode(k.sheet.Outputs[k.vouts["madeOut"]].LockingScript); d == nil || !d.LockingPublicKey.IsEqual(got.PublicKey) {
		return nil, fmt.Errorf("the door does not recompute the key of the stamp made out to it")
	}

	v := &postageVector{
		Description: "Stamp proofs for the Internet Postage check: each case is built to pass, or to fail at one step " +
			"with every step before it whole. Code is the code a door reports.",
		MinterKeyHex:      hex.EncodeToString(bytes.Repeat([]byte{0x42}, 32)),
		MinterIdentityHex: hex.EncodeToString(minter.PubKey().Compressed()),
		DoorKeyHex:        hex.EncodeToString(bytes.Repeat([]byte{0x43}, 32)),
		DoorIdentityHex:   hex.EncodeToString(door.PubKey().Compressed()),
		Originator:        originator,
		Profile: postageProfile{
			SecurityLevel: int(protocol.SecurityLevel), Protocol: protocol.Protocol,
			RecordKeyID: postageRecordKeyID, StampKeyID: postageStampKeyID,
			StampTagHex: hex.EncodeToString(postageTag),
			Classify:    "a record whose payload is 34 bytes or more is the profile's",
			Payload:     "byte 0 is 0x01, bytes 1 to 33 the identity key, then a note; 35 to 80 bytes in all",
		},
		Blocks: []postageBlock{{postageCoinHeight, coinRoot.String()}, {postageSheetHeight, sheetRoot.String()}},
		Tip:    postageTip,
	}

	sheetID := k.sheet.TxID().String()
	add := func(name, kind string, step int, pol postagePolicy, code string, atLeast bool, proof string, stamp *postageStamp) {
		v.Cases = append(v.Cases, postageCase{Name: name, Kind: kind, Step: step, AtLeast: atLeast, Policy: pol,
			ProofHex: proof, Code: code, Stamp: stamp})
	}
	// one builds a carrier from an honest one changed by edit, and adds its
	// Atomic BEEF as a case.
	one := func(name, kind string, step int, pol postagePolicy, code string, atLeast bool, stamp string,
		edit func(c *carrierSpec) error) (*transaction.Transaction, error) {
		to := anyone()
		switch stamp {
		case "madeOut":
			to = other(door)
		case "madeOutAway":
			to = other(away)
		}
		c, err := k.honest(k.vouts[stamp], to, name)
		if err != nil {
			return nil, err
		}
		if edit != nil {
			if err := edit(&c); err != nil {
				return nil, err
			}
		}
		tx, err := k.carrier(c)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		proof, err := atomic(tx)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		var st *postageStamp
		if code == "VERIFIED" {
			if ok, err := overlaySPV(ctx, tx, k.tracker); err != nil || !ok {
				return nil, fmt.Errorf("%s: built to pass and does not verify: ok=%v err=%v", name, ok, err)
			}
			st = &postageStamp{MinterHex: hex.EncodeToString(minter.PubKey().Compressed()), SheetTxid: sheetID,
				Vout: c.vout, Value: c.sheet.Outputs[c.vout].Satoshis, Height: postageSheetHeight,
				PayloadHex: hex.EncodeToString(pushdrop.Decode(c.record).Fields[0]), MadeOut: kind == "madeOut",
				Carrier: tx.TxID().String()}
		}
		add(name, kind, step, pol, code, atLeast, proof, st)
		return tx, nil
	}
	val := func(n uint64) *uint64 { return &n }
	type simple struct {
		name    string
		kind    string
		step    int
		pol     postagePolicy
		code    string
		atLeast bool
		stamp   string
		edit    func(c *carrierSpec) error
	}
	cases := []simple{
		// Passes.
		{"pass", "open", 0, postagePolicy{}, "VERIFIED", false, "open", nil},
		{"pass under every policy at its limit", "open", 0, postagePolicy{MinValue: postageStampSats, MaxAge: 10, MinConf: 11,
			Seen: &postageSeen{Floor: postageSheetHeight, Entries: []postageSeenEntry{}}, Spends: &postageSpend{}}, "VERIFIED", false, "open", nil},
		{"pass under a frozen profile's rule", "open", 0, postagePolicy{}, "VERIFIED", true, "open", func(c *carrierSpec) error {
			c.lockTime, c.sequence = carrierLockTime+1, 7
			return nil
		}},
		{"pass made out to this door", "madeOut", 0, postagePolicy{To: true}, "VERIFIED", false, "madeOut", nil},

		// 1. Shape.
		{"two outputs", "open", 1, postagePolicy{}, "REFUSED-DECODE", false, "open", func(c *carrierSpec) error { c.extra = true; return nil }},
		{"fee not zero", "open", 1, postagePolicy{}, "REFUSED-DECODE", false, "open", func(c *carrierSpec) error {
			c.value = val(postageStampSats - 1)
			return nil
		}},
		{"no record", "open", 1, postagePolicy{}, "REFUSED-DECODE", false, "open", func(c *carrierSpec) error {
			s, err := p2pkhLiteral(0x68)
			c.record = s
			return err
		}},

		// 2. Cannot be mined.
		{"lock time one second early", "open", 2, postagePolicy{}, "REFUSED-MINEABLE", true, "open", func(c *carrierSpec) error {
			c.lockTime = carrierLockTime - 1
			return nil
		}},
		{"lock time later than the standard's", "open", 2, postagePolicy{}, "REFUSED-MINEABLE", false, "open", func(c *carrierSpec) error {
			c.lockTime = carrierLockTime + 1
			return nil
		}},
		{"sequence not zero", "open", 2, postagePolicy{}, "REFUSED-MINEABLE", false, "open", func(c *carrierSpec) error {
			c.sequence = 1
			return nil
		}},
		{"final input under a frozen profile's rule", "open", 2, postagePolicy{}, "REFUSED-MINEABLE", true, "open", func(c *carrierSpec) error {
			c.sequence = transaction.MaxTxInSequenceNum
			return nil
		}},

		{"two faults: mineable, and the payload breaks the rules", "open", 2, postagePolicy{}, "REFUSED-MINEABLE", false, "open", func(c *carrierSpec) error {
			c.sequence = 1
			r, err := k.record(postageRecordKeyID, postagePayload(0x02, minter.PubKey().Compressed(), "two faults"))
			c.record = r
			return err
		}},

		// 3. One canonical signature.
		{"a second push after the signature", "open", 3, postagePolicy{}, "REFUSED-UNLOCKING", false, "open", func(c *carrierSpec) error {
			c.after = func(tx *transaction.Transaction) error {
				s := append(script.Script{}, *tx.Inputs[0].UnlockingScript...)
				s = append(s, script.Op1)
				tx.Inputs[0].UnlockingScript = &s
				return nil
			}
			return nil
		}},
		{"high S", "open", 3, postagePolicy{}, "REFUSED-UNLOCKING", false, "open", func(c *carrierSpec) error {
			c.after = highS
			return nil
		}},

		{"two faults: high S, and the record under another key id", "open", 3, postagePolicy{}, "REFUSED-UNLOCKING", false, "open", func(c *carrierSpec) error {
			c.after = highS
			r, err := k.record(postageOtherKeyID, postagePayload(postageVersion, minter.PubKey().Compressed(), "two faults"))
			c.record = r
			return err
		}},

		// 4. The payload's rules.
		{"payload version 2", "open", 4, postagePolicy{}, "REFUSED-DECODE", false, "open", func(c *carrierSpec) error {
			r, err := k.record(postageRecordKeyID, postagePayload(0x02, minter.PubKey().Compressed(), "payload version 2"))
			c.record = r
			return err
		}},

		// 5. The record.
		{"identity is not a compressed key", "open", 5, postagePolicy{}, "REFUSED-DECODE", false, "open", func(c *carrierSpec) error {
			id := append([]byte{0x04}, minter.PubKey().Compressed()[1:]...)
			r, err := k.record(postageRecordKeyID, postagePayload(postageVersion, id, "identity is not a compressed key"))
			c.record = r
			return err
		}},
		{"record under another key id", "open", 5, postagePolicy{}, "REFUSED-KEY-DERIVE", false, "open", func(c *carrierSpec) error {
			r, err := k.record(postageOtherKeyID, postagePayload(postageVersion, minter.PubKey().Compressed(), "record under another key id"))
			c.record = r
			return err
		}},
		{"payload names another identity", "open", 5, postagePolicy{}, "REFUSED-KEY-DERIVE", false, "open", func(c *carrierSpec) error {
			r, err := k.record(postageRecordKeyID, postagePayload(postageVersion, otherMinter.PubKey().Compressed(), "payload names another identity"))
			c.record = r
			return err
		}},
		{"signature over other bytes", "open", 5, postagePolicy{}, "REFUSED-SIG", false, "open", func(c *carrierSpec) error {
			p := postagePayload(postageVersion, minter.PubKey().Compressed(), "signature over other bytes")
			signed, err := k.record(postageRecordKeyID, postagePayload(postageVersion, minter.PubKey().Compressed(), "something else"))
			if err != nil {
				return err
			}
			sig := pushdrop.Decode(signed).Fields[1]
			c.record, err = k.pd.Lock(ctx, [][]byte{p, bytes.Clone(sig)}, protocol, postageRecordKeyID, anyone(), true, false, pushdrop.LockBefore)
			return err
		}},

		// 6. The stamp.
		{"another profile's tag", "open", 6, postagePolicy{}, "REFUSED-DECODE", false, "otherTag", nil},
		{"stamp under another key id", "open", 6, postagePolicy{}, "REFUSED-KEY-DERIVE", false, "otherKey", func(c *carrierSpec) error {
			c.unlockID = postageOtherKeyID
			return nil
		}},
		{"stamp made out where none is asked for", "open", 6, postagePolicy{}, "REFUSED-KEY-DERIVE", false, "madeOut", nil},
		{"stamp not made out", "madeOut", 6, postagePolicy{To: true}, "REFUSED-UNBOUND", false, "open", nil},
		{"stamp made out to another door", "madeOut", 6, postagePolicy{To: true}, "REFUSED-UNBOUND", false, "madeOutAway", nil},

		// 7. Policy by arithmetic.
		{"under the floor", "open", 7, postagePolicy{MinValue: postageStampSats + 1}, "REFUSED-VALUE", false, "open", nil},
		{"low face value", "open", 7, postagePolicy{MinValue: 2}, "REFUSED-VALUE", false, "low", nil},
		{"sheet below the record's floor", "open", 7, postagePolicy{Seen: &postageSeen{Floor: postageSheetHeight + 1, Entries: []postageSeenEntry{}}},
			"REFUSED-STALE", false, "open", nil},

		// 8. SPV.
		{"input does not satisfy the stamp", "open", 8, postagePolicy{}, "REFUSED-SIG", false, "open", func(c *carrierSpec) error {
			c.unlockID = postageOtherKeyID
			return nil
		}},
		{"sheet in a block no header source holds", "open", 8, postagePolicy{}, "REFUSED-BUMP", false, "open", func(c *carrierSpec) error {
			c.sheet = k.lone
			return nil
		}},

		// 9. Age.
		{"older than the door allows", "open", 9, postagePolicy{MaxAge: 9}, "REFUSED-STALE", false, "open", nil},
		{"not deep enough", "open", 9, postagePolicy{MinConf: 12}, "REFUSED-STALE", false, "open", nil},
	}
	for _, c := range cases {
		if _, err := one(c.name, c.kind, c.step, c.pol, c.code, c.atLeast, c.stamp, c.edit); err != nil {
			return nil, err
		}
	}

	// Cases built from a carrier's own id, or from bytes no honest builder
	// writes.
	base, err := k.honest(k.vouts["open"], anyone(), "used before")
	if err != nil {
		return nil, err
	}
	used, err := k.carrier(base)
	if err != nil {
		return nil, err
	}
	usedProof, err := atomic(used)
	if err != nil {
		return nil, err
	}
	stranger := chainhash.Hash(sha256.Sum256([]byte("another carrier")))
	seenOn := func(carrier string) *postageSeen {
		return &postageSeen{Floor: 0, Entries: []postageSeenEntry{{SheetTxid: sheetID, Vout: k.vouts["open"], Carrier: carrier}}}
	}
	add("used here before by this carrier", "open", 7, postagePolicy{Seen: seenOn(used.TxID().String())}, "REFUSED-REPLAY", false, usedProof, nil)
	add("used here before by another carrier", "open", 8, postagePolicy{Seen: seenOn(stranger.String())}, "REFUSED-FORK", false, usedProof, nil)
	add("spent by another transaction", "open", 10, postagePolicy{Spends: &postageSpend{Spender: stranger.String()}}, "REFUSED-RETRACTED", false, usedProof, nil)
	add("spent by this carrier", "open", 0, postagePolicy{Spends: &postageSpend{Spender: used.TxID().String()}}, "VERIFIED", false, usedProof,
		&postageStamp{MinterHex: hex.EncodeToString(minter.PubKey().Compressed()), SheetTxid: sheetID, Vout: k.vouts["open"],
			Value: postageStampSats, Height: postageSheetHeight, PayloadHex: hex.EncodeToString(pushdrop.Decode(base.record).Fields[0]),
			Carrier: used.TxID().String()})

	// The used carrier with one bit of R flipped: still one canonical
	// signature, no longer the minter's. On a stamp recorded under the
	// genuine carrier it is a forgery, refused at the script, never taken
	// for the minter signing two.
	forged, err := transaction.NewTransactionFromBytes(used.Bytes())
	if err != nil {
		return nil, err
	}
	forged.Inputs[0].SourceTransaction = k.sheet
	us := append(script.Script{}, *forged.Inputs[0].UnlockingScript...)
	us[1+4+int(us[1+3])/2] ^= 0x01
	forged.Inputs[0].UnlockingScript = &us
	fp, err := atomic(forged)
	if err != nil {
		return nil, err
	}
	add("forged carrier on a used stamp", "open", 8, postagePolicy{Seen: seenOn(used.TxID().String())}, "REFUSED-SIG", false, fp, nil)

	// A carrier that spends an output the sheet does not have.
	missing, err := transaction.NewTransactionFromBytes(used.Bytes())
	if err != nil {
		return nil, err
	}
	missing.Inputs[0].SourceTransaction = k.sheet
	missing.Inputs[0].SourceTxOutIndex = 99
	if p, err := atomic(missing); err != nil {
		return nil, err
	} else {
		add("spends an output the sheet does not have", "open", 1, postagePolicy{}, "REFUSED-DECODE", false, p, nil)
	}

	raw, _ := hex.DecodeString(usedProof)
	add("truncated", "open", 1, postagePolicy{}, "REFUSED-DECODE", false, hex.EncodeToString(raw[:len(raw)-10]), nil)
	plain, err := used.BEEF()
	if err != nil {
		return nil, err
	}
	add("not Atomic BEEF", "open", 1, postagePolicy{}, "REFUSED-DECODE", false, hex.EncodeToString(plain), nil)

	// A carrier mined into a block of its own: its path is forged.
	minedCarrier, err := k.carrier(base)
	if err != nil {
		return nil, err
	}
	if _, err := mine(minedCarrier, postageLoneHeight+1, 0x36, true); err != nil {
		return nil, err
	}
	p, err := atomic(minedCarrier)
	if err != nil {
		return nil, err
	}
	add("carrier with a Merkle path", "open", 1, postagePolicy{}, "REFUSED-BUMP", false, p, nil)

	// The sheet with no path, its coin beside it.
	onUnmined := base
	onUnmined.sheet = k.unmined
	cu, err := k.carrier(onUnmined)
	if err != nil {
		return nil, err
	}
	if p, err = atomic(cu); err != nil {
		return nil, err
	}
	add("sheet never mined", "open", 1, postagePolicy{}, "REFUSED-BUMP", false, p, nil)

	// One transaction too many: the sheet's coin, with its own path.
	extra := transaction.NewBeefV2()
	if _, err := extra.MergeTransaction(used); err != nil {
		return nil, err
	}
	if _, err := extra.MergeTransaction(coin); err != nil {
		return nil, err
	}
	// go-sdk's AtomicBytes keeps the subject's ancestry alone, so the
	// wrapper is written here around the whole BEEF.
	whole, err := extra.Bytes()
	if err != nil {
		return nil, err
	}
	eb := append(binary.LittleEndian.AppendUint32(nil, transaction.ATOMIC_BEEF), used.TxID()[:]...)
	eb = append(eb, whole...)
	if back, _, _, err := transaction.ParseBeef(eb); err != nil || len(back.Transactions) != 3 {
		return nil, fmt.Errorf("a third transaction: go-sdk does not read back three transactions: %v", err)
	}
	add("a third transaction", "open", 1, postagePolicy{}, "REFUSED-DECODE", false, hex.EncodeToString(eb), nil)

	// The sheet's path moved to the coin's height: a root the source holds,
	// not this sheet's.
	moved, err := transaction.NewTransactionFromBytes(k.sheet.Bytes())
	if err != nil {
		return nil, err
	}
	moved.Inputs[0].SourceTransaction = coin
	mp := *k.sheet.MerklePath
	mp.BlockHeight = postageCoinHeight
	moved.MerklePath = &mp
	onMoved := base
	onMoved.sheet = moved
	cm, err := k.carrier(onMoved)
	if err != nil {
		return nil, err
	}
	if p, err = atomic(cm); err != nil {
		return nil, err
	}
	add("path at another block's height", "open", 8, postagePolicy{}, "REFUSED-BUMP", false, p, nil)

	return v, nil
}

func postageFamilies() ([]family, error) {
	v, err := postages()
	if err != nil {
		return nil, fmt.Errorf("postage: %w", err)
	}
	return []family{{"postage-v1.json", v}}, nil
}
