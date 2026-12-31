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
	Sheets            []sheetCase    `json:"sheets"`
	OnSheets          []onSheetCase  `json:"onSheets"`
	Claims            []bareCase     `json:"claims"`
	Interest          interestSpec   `json:"interest"`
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
	Profile  string        `json:"profile,omitempty"`
}

// sheetCase is a sheet handed to a door once: built to be held, or to be
// refused at the step its name says.
type sheetCase struct {
	Name     string        `json:"name"`
	Profile  string        `json:"profile,omitempty"`
	Policy   postagePolicy `json:"policy"`
	ProofHex string        `json:"proofHex"`
	Code     string        `json:"code"`
	Stamps   []uint32      `json:"stamps,omitempty"`
}

// onSheetCase is a raw carrier checked against a sheet the door holds: the
// sheet case named Sheet, held under no policy.
type onSheetCase struct {
	Name       string        `json:"name"`
	Profile    string        `json:"profile,omitempty"`
	Sheet      string        `json:"sheet"`
	Policy     postagePolicy `json:"policy"`
	CarrierHex string        `json:"carrierHex"`
	Code       string        `json:"code"`
	Stamp      *postageStamp `json:"stamp,omitempty"`
}

// bareCase is a raw carrier judged with no sheet: whether the identity it
// names signed it over a stamp of its value and that identity's lock.
type bareCase struct {
	Name       string     `json:"name"`
	Profile    string     `json:"profile,omitempty"`
	CarrierHex string     `json:"carrierHex"`
	Code       string     `json:"code"`
	Claim      *bareClaim `json:"claim,omitempty"`
}

type bareClaim struct {
	MinterHex  string `json:"minterHex"`
	SheetTxid  string `json:"sheetTxid"`
	Vout       uint32 `json:"vout"`
	Value      uint64 `json:"value"`
	LockHex    string `json:"lockHex"`
	PayloadHex string `json:"payloadHex"`
	Carrier    string `json:"carrier"`
}

// interestSpec is the topic interest profile as the generator builds it.
type interestSpec struct {
	SecurityLevel int    `json:"securityLevel"`
	Protocol      string `json:"protocol"`
	RecordKeyID   string `json:"recordKeyId"`
	StampTagHex   string `json:"stampTagHex"`
	SheetKeyIDHex string `json:"sheetKeyIdHex"`
	TopicHex      string `json:"topicHex"`
	Payload       string `json:"payload"`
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
	proto    wallet.Protocol
}

func (k *postageKit) carrier(c carrierSpec) (*transaction.Transaction, error) {
	tx := transaction.NewTransaction()
	tx.LockTime = c.lockTime
	proto := protocol
	if c.proto.Protocol != "" {
		proto = c.proto
	}
	unlock := unlockTemplate{k.pd.Unlock(k.ctx, proto, c.unlockID, c.to, wallet.SignOutputsAll, false)}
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

func postages() (*postageVector, *topicVector, *hostVector, error) {
	ctx := context.Background()
	key := func(b byte) *ec.PrivateKey {
		k, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{b}, 32))
		return k
	}
	minter, door, away, otherMinter := key(0x42), key(0x43), key(0x44), key(0x45)
	w, err := wallet.NewCompletedProtoWallet(minter)
	if err != nil {
		return nil, nil, nil, err
	}
	k := &postageKit{ctx: ctx, pd: &pushdrop.PushDrop{Wallet: w, Originator: originator},
		minter: minter, other: otherMinter, door: door, away: away, vouts: map[string]uint32{}}

	// The coin: mined, two outputs to the minter, one for each sheet.
	addr, err := script.NewAddressFromPublicKey(minter.PubKey(), true)
	if err != nil {
		return nil, nil, nil, err
	}
	pay, err := p2pkh.Lock(addr)
	if err != nil {
		return nil, nil, nil, err
	}
	payer, err := p2pkh.Unlock(minter, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	coin := transaction.NewTransaction()
	nowhere := chainhash.Hash(bytes.Repeat([]byte{0x12}, 32))
	coin.AddInput(&transaction.TransactionInput{SourceTXID: &nowhere, UnlockingScript: &script.Script{},
		SequenceNumber: transaction.MaxTxInSequenceNum})
	coin.AddOutput(&transaction.TransactionOutput{Satoshis: 20000, LockingScript: pay})
	coin.AddOutput(&transaction.TransactionOutput{Satoshis: 20000, LockingScript: pay})
	coinRoot, err := mine(coin, postageCoinHeight, 0x23, true)
	if err != nil {
		return nil, nil, nil, err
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
		return nil, nil, nil, fmt.Errorf("sheet: %w", err)
	}
	// The unmined twin: the same sheet with no path, its coin in the proof.
	if k.unmined, err = transaction.NewTransactionFromBytes(k.sheet.Bytes()); err != nil {
		return nil, nil, nil, err
	}
	k.unmined.Inputs[0].SourceTransaction = coin
	sheetRoot, err := mine(k.sheet, postageSheetHeight, 0x34, false)
	if err != nil {
		return nil, nil, nil, err
	}
	k.tracker[postageSheetHeight] = sheetRoot
	// The lone sheet: mined in a block no header source holds.
	if k.lone, err = buildSheet(1); err != nil {
		return nil, nil, nil, fmt.Errorf("lone sheet: %w", err)
	}
	if _, err := mine(k.lone, postageLoneHeight, 0x35, true); err != nil {
		return nil, nil, nil, err
	}

	// The door recomputes the key of a stamp made out to it, from its own
	// key alone; the generator holds the minter to that before writing.
	dw, err := wallet.NewCompletedProtoWallet(door)
	if err != nil {
		return nil, nil, nil, err
	}
	got, err := dw.GetPublicKey(ctx, wallet.GetPublicKeyArgs{EncryptionArgs: wallet.EncryptionArgs{
		ProtocolID: protocol, KeyID: postageStampKeyID, Counterparty: other(minter)}}, originator)
	if err != nil {
		return nil, nil, nil, err
	}
	if d := pushdrop.Decode(k.sheet.Outputs[k.vouts["madeOut"]].LockingScript); d == nil || !d.LockingPublicKey.IsEqual(got.PublicKey) {
		return nil, nil, nil, fmt.Errorf("the door does not recompute the key of the stamp made out to it")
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
	built := map[string]*transaction.Transaction{}
	for _, c := range cases {
		tx, err := one(c.name, c.kind, c.step, c.pol, c.code, c.atLeast, c.stamp, c.edit)
		if err != nil {
			return nil, nil, nil, err
		}
		built[c.name] = tx
	}

	// Cases built from a carrier's own id, or from bytes no honest builder
	// writes.
	base, err := k.honest(k.vouts["open"], anyone(), "used before")
	if err != nil {
		return nil, nil, nil, err
	}
	used, err := k.carrier(base)
	if err != nil {
		return nil, nil, nil, err
	}
	usedProof, err := atomic(used)
	if err != nil {
		return nil, nil, nil, err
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
		return nil, nil, nil, err
	}
	forged.Inputs[0].SourceTransaction = k.sheet
	us := append(script.Script{}, *forged.Inputs[0].UnlockingScript...)
	us[1+4+int(us[1+3])/2] ^= 0x01
	forged.Inputs[0].UnlockingScript = &us
	fp, err := atomic(forged)
	if err != nil {
		return nil, nil, nil, err
	}
	add("forged carrier on a used stamp", "open", 8, postagePolicy{Seen: seenOn(used.TxID().String())}, "REFUSED-SIG", false, fp, nil)

	// A carrier that spends an output the sheet does not have.
	missing, err := transaction.NewTransactionFromBytes(used.Bytes())
	if err != nil {
		return nil, nil, nil, err
	}
	missing.Inputs[0].SourceTransaction = k.sheet
	missing.Inputs[0].SourceTxOutIndex = 99
	mp1, err := atomic(missing)
	if err != nil {
		return nil, nil, nil, err
	}
	add("spends an output the sheet does not have", "open", 1, postagePolicy{}, "REFUSED-DECODE", false, mp1, nil)

	raw, _ := hex.DecodeString(usedProof)
	add("truncated", "open", 1, postagePolicy{}, "REFUSED-DECODE", false, hex.EncodeToString(raw[:len(raw)-10]), nil)
	plain, err := used.BEEF()
	if err != nil {
		return nil, nil, nil, err
	}
	add("not Atomic BEEF", "open", 1, postagePolicy{}, "REFUSED-DECODE", false, hex.EncodeToString(plain), nil)

	// A carrier mined into a block of its own: its path is forged.
	minedCarrier, err := k.carrier(base)
	if err != nil {
		return nil, nil, nil, err
	}
	if _, err := mine(minedCarrier, postageLoneHeight+1, 0x36, true); err != nil {
		return nil, nil, nil, err
	}
	p, err := atomic(minedCarrier)
	if err != nil {
		return nil, nil, nil, err
	}
	add("carrier with a Merkle path", "open", 1, postagePolicy{}, "REFUSED-BUMP", false, p, nil)

	// The sheet with no path, its coin beside it.
	onUnmined := base
	onUnmined.sheet = k.unmined
	cu, err := k.carrier(onUnmined)
	if err != nil {
		return nil, nil, nil, err
	}
	if p, err = atomic(cu); err != nil {
		return nil, nil, nil, err
	}
	add("sheet never mined", "open", 1, postagePolicy{}, "REFUSED-BUMP", false, p, nil)

	// One transaction too many: the sheet's coin, with its own path.
	extra := transaction.NewBeefV2()
	if _, err := extra.MergeTransaction(used); err != nil {
		return nil, nil, nil, err
	}
	if _, err := extra.MergeTransaction(coin); err != nil {
		return nil, nil, nil, err
	}
	// go-sdk's AtomicBytes keeps the subject's ancestry alone, so the
	// wrapper is written here around the whole BEEF.
	whole, err := extra.Bytes()
	if err != nil {
		return nil, nil, nil, err
	}
	eb := append(binary.LittleEndian.AppendUint32(nil, transaction.ATOMIC_BEEF), used.TxID()[:]...)
	eb = append(eb, whole...)
	if back, _, _, err := transaction.ParseBeef(eb); err != nil || len(back.Transactions) != 3 {
		return nil, nil, nil, fmt.Errorf("a third transaction: go-sdk does not read back three transactions: %v", err)
	}
	add("a third transaction", "open", 1, postagePolicy{}, "REFUSED-DECODE", false, hex.EncodeToString(eb), nil)

	// The sheet's path moved to the coin's height: a root the source holds,
	// not this sheet's.
	moved, err := transaction.NewTransactionFromBytes(k.sheet.Bytes())
	if err != nil {
		return nil, nil, nil, err
	}
	moved.Inputs[0].SourceTransaction = coin
	mp := *k.sheet.MerklePath
	mp.BlockHeight = postageCoinHeight
	moved.MerklePath = &mp
	onMoved := base
	onMoved.sheet = moved
	cm, err := k.carrier(onMoved)
	if err != nil {
		return nil, nil, nil, err
	}
	if p, err = atomic(cm); err != nil {
		return nil, nil, nil, err
	}
	add("path at another block's height", "open", 8, postagePolicy{}, "REFUSED-BUMP", false, p, nil)

	// The topic interest profile, built from its description alone: the
	// record under [2, "topic interest"] key id "record", counterparty
	// anyone; each stamp under the sheet's key id in hex with the door as
	// counterparty, tagged "ti" 0x02; the payload the version, the topic,
	// the identity, the door, the sheet's key id and NotAfter, big-endian,
	// after the record magic "tir" and the version byte.
	tiProto := wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty, Protocol: "topic interest"}
	tiTag := []byte("ti\x02")
	sheetKey := bytes.Repeat([]byte{0xa5}, 16)
	tiKeyID := hex.EncodeToString(sheetKey)
	topic := sha256.Sum256([]byte("vector topic"))
	tiPayload := func(doorKey []byte, keyID []byte, version byte) []byte {
		b := append([]byte("tir"), version)
		b = append(b, topic[:]...)
		b = append(b, minter.PubKey().Compressed()...)
		b = append(b, doorKey...)
		b = append(b, keyID...)
		return binary.BigEndian.AppendUint32(b, 0)
	}
	v.Interest = interestSpec{SecurityLevel: int(tiProto.SecurityLevel), Protocol: tiProto.Protocol, RecordKeyID: "record",
		StampTagHex: hex.EncodeToString(tiTag), SheetKeyIDHex: tiKeyID, TopicHex: hex.EncodeToString(topic[:]),
		Payload: "record magic \"tir\" and version 1 (4 bytes), topic (32), identity (33), door (33), sheet key id (16), NotAfter (4, big-endian): 122 bytes"}
	tiStamp := func(to wallet.Counterparty) (*script.Script, error) {
		return k.pd.Lock(ctx, [][]byte{bytes.Clone(tiTag)}, tiProto, tiKeyID, to, true, false, pushdrop.LockBefore)
	}
	tiRecord := func(payload []byte) (*script.Script, error) {
		return k.pd.Lock(ctx, [][]byte{bytes.Clone(payload)}, tiProto, "record", anyone(), true, true, pushdrop.LockBefore)
	}
	// The interest sheet spends the main sheet's change: two stamps made
	// out to the door, one made out to another door.
	changeVout := uint32(len(k.sheet.Outputs) - 1)
	var tiOuts []*transaction.TransactionOutput
	for _, to := range []wallet.Counterparty{other(door), other(door), other(away)} {
		l, err := tiStamp(to)
		if err != nil {
			return nil, nil, nil, err
		}
		tiOuts = append(tiOuts, &transaction.TransactionOutput{Satoshis: postageStampSats, LockingScript: l})
	}
	tiSheet, err := settle(func(fee uint64) (*transaction.Transaction, error) {
		tx := transaction.NewTransaction()
		tx.AddInputFromTx(k.sheet, changeVout, payer)
		for _, o := range tiOuts {
			tx.AddOutput(&transaction.TransactionOutput{Satoshis: o.Satoshis, LockingScript: o.LockingScript})
		}
		in := k.sheet.Outputs[changeVout].Satoshis
		if out := tx.TotalOutputSatoshis(); in > out+fee {
			tx.AddOutput(&transaction.TransactionOutput{Satoshis: in - out - fee, LockingScript: pay})
		}
		return tx, nil
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("interest sheet: %w", err)
	}
	const tiHeight = postageSheetHeight + 2
	tiRoot, err := mine(tiSheet, tiHeight, 0x37, true)
	if err != nil {
		return nil, nil, nil, err
	}
	k.tracker[tiHeight] = tiRoot
	v.Blocks = append(v.Blocks, postageBlock{tiHeight, tiRoot.String()})
	// The door recomputes the interest stamp's key from its own wallet.
	gotTI, err := dw.GetPublicKey(ctx, wallet.GetPublicKeyArgs{EncryptionArgs: wallet.EncryptionArgs{
		ProtocolID: tiProto, KeyID: tiKeyID, Counterparty: other(minter)}}, originator)
	if err != nil {
		return nil, nil, nil, err
	}
	if d := pushdrop.Decode(tiSheet.Outputs[0].LockingScript); d == nil || !d.LockingPublicKey.IsEqual(gotTI.PublicKey) {
		return nil, nil, nil, fmt.Errorf("the door does not recompute the key of the interest stamp made out to it")
	}
	tiCarrier := func(vout uint32, to wallet.Counterparty, payload []byte) (*transaction.Transaction, error) {
		rec, err := tiRecord(payload)
		if err != nil {
			return nil, err
		}
		return k.carrier(carrierSpec{sheet: tiSheet, vout: vout, to: to, unlockID: tiKeyID, record: rec,
			lockTime: carrierLockTime, sequence: carrierSequence, proto: tiProto})
	}
	doorID := door.PubKey().Compressed()
	tiGood, err := tiCarrier(0, other(door), tiPayload(doorID, sheetKey, 1))
	if err != nil {
		return nil, nil, nil, err
	}
	if ok, err := overlaySPV(ctx, tiGood, k.tracker); err != nil || !ok {
		return nil, nil, nil, fmt.Errorf("interest carrier does not verify: ok=%v err=%v", ok, err)
	}
	tiStampWant := &postageStamp{MinterHex: hex.EncodeToString(minter.PubKey().Compressed()), SheetTxid: tiSheet.TxID().String(),
		Vout: 0, Value: postageStampSats, Height: tiHeight, PayloadHex: hex.EncodeToString(tiPayload(doorID, sheetKey, 1)),
		MadeOut: true, Carrier: tiGood.TxID().String()}
	addTI := func(name string, step int, code string, tx *transaction.Transaction, st *postageStamp) error {
		p, err := atomic(tx)
		if err != nil {
			return err
		}
		v.Cases = append(v.Cases, postageCase{Name: name, Kind: "standing", Step: step, Policy: postagePolicy{To: true},
			ProofHex: p, Code: code, Stamp: st, Profile: "interest"})
		return nil
	}
	if err := addTI("interest: pass", 0, "VERIFIED", tiGood, tiStampWant); err != nil {
		return nil, nil, nil, err
	}
	away1, err := tiCarrier(2, other(away), tiPayload(doorID, sheetKey, 1))
	if err != nil {
		return nil, nil, nil, err
	}
	if err := addTI("interest: stamp made out to another door", 6, "REFUSED-UNBOUND", away1, nil); err != nil {
		return nil, nil, nil, err
	}
	otherKeyID, err := tiCarrier(1, other(door), tiPayload(doorID, bytes.Repeat([]byte{0x5a}, 16), 1))
	if err != nil {
		return nil, nil, nil, err
	}
	if err := addTI("interest: payload names another sheet key id", 6, "REFUSED-UNBOUND", otherKeyID, nil); err != nil {
		return nil, nil, nil, err
	}
	badDoor, err := tiCarrier(1, other(door), tiPayload(append([]byte{0x04}, doorID[1:]...), sheetKey, 1))
	if err != nil {
		return nil, nil, nil, err
	}
	if err := addTI("interest: door is not a key", 4, "REFUSED-DECODE", badDoor, nil); err != nil {
		return nil, nil, nil, err
	}
	v2, err := tiCarrier(1, other(door), tiPayload(doorID, sheetKey, 2))
	if err != nil {
		return nil, nil, nil, err
	}
	if err := addTI("interest: payload version 2", 1, "REFUSED-DECODE", v2, nil); err != nil {
		return nil, nil, nil, err
	}

	// Sheets handed over once. Each held sheet records its stamps of the
	// profile at or above the floor, in output order.
	sheetProof := func(tx *transaction.Transaction) (string, error) { return atomic(tx) }
	addSheet := func(name, profile string, pol postagePolicy, tx *transaction.Transaction, code string, stamps []uint32) error {
		p, err := sheetProof(tx)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		v.Sheets = append(v.Sheets, sheetCase{Name: name, Profile: profile, Policy: pol, ProofHex: p, Code: code, Stamps: stamps})
		return nil
	}
	vo := k.vouts
	for _, s := range []struct {
		name, profile string
		pol           postagePolicy
		tx            *transaction.Transaction
		code          string
		stamps        []uint32
	}{
		{"sheet", "", postagePolicy{}, k.sheet, "VERIFIED", []uint32{vo["open"], vo["madeOut"], vo["madeOutAway"], vo["otherKey"], vo["low"]}},
		{"sheet under a floor of 2 sat", "", postagePolicy{MinValue: 2}, k.sheet, "VERIFIED", []uint32{vo["open"], vo["madeOut"], vo["madeOutAway"], vo["otherKey"]}},
		{"every stamp under the floor", "", postagePolicy{MinValue: postageStampSats + 1}, k.sheet, "REFUSED-VALUE", nil},
		{"no stamp of the profile", "", postagePolicy{}, coin, "REFUSED-DECODE", nil},
		{"sheet never mined", "", postagePolicy{}, k.unmined, "REFUSED-BUMP", nil},
		{"sheet in a block no header source holds", "", postagePolicy{}, k.lone, "REFUSED-BUMP", nil},
		{"a carrier, not a sheet", "", postagePolicy{}, used, "REFUSED-BUMP", nil},
		{"sheet too old", "", postagePolicy{MaxAge: 9}, k.sheet, "REFUSED-STALE", nil},
		{"sheet below the record's floor", "", postagePolicy{Seen: &postageSeen{Floor: postageSheetHeight + 1, Entries: []postageSeenEntry{}}}, k.sheet, "REFUSED-STALE", nil},
		{"interest sheet", "interest", postagePolicy{}, tiSheet, "VERIFIED", []uint32{0, 1, 2}},
	} {
		if err := addSheet(s.name, s.profile, s.pol, s.tx, s.code, s.stamps); err != nil {
			return nil, nil, nil, err
		}
	}

	// Raw carriers on a held sheet.
	onLone, err := k.honest(vo["open"], anyone(), "on the lone sheet")
	if err != nil {
		return nil, nil, nil, err
	}
	onLone.sheet = k.lone
	loneCarrier, err := k.carrier(onLone)
	if err != nil {
		return nil, nil, nil, err
	}
	wrongKey, err := k.honest(vo["open"], anyone(), "input does not satisfy the stamp")
	if err != nil {
		return nil, nil, nil, err
	}
	wrongKey.unlockID = postageOtherKeyID
	wrongCarrier, err := k.carrier(wrongKey)
	if err != nil {
		return nil, nil, nil, err
	}
	usedStamp := &postageStamp{MinterHex: hex.EncodeToString(minter.PubKey().Compressed()), SheetTxid: sheetID, Vout: vo["open"],
		Value: postageStampSats, Height: postageSheetHeight, PayloadHex: hex.EncodeToString(pushdrop.Decode(base.record).Fields[0]),
		Carrier: used.TxID().String()}
	v.OnSheets = append(v.OnSheets, []onSheetCase{
		{Name: "pass on a held sheet", Sheet: "sheet", CarrierHex: used.Hex(), Code: "VERIFIED", Stamp: usedStamp},
		{Name: "carrier on another sheet", Sheet: "sheet", CarrierHex: loneCarrier.Hex(), Code: "REFUSED-DECODE"},
		{Name: "input does not satisfy the stamp", Sheet: "sheet", CarrierHex: wrongCarrier.Hex(), Code: "REFUSED-SIG"},
		{Name: "used here before by this carrier", Sheet: "sheet", Policy: postagePolicy{Seen: seenOn(used.TxID().String())},
			CarrierHex: used.Hex(), Code: "REFUSED-REPLAY"},
		{Name: "forged carrier on a used stamp", Sheet: "sheet", Policy: postagePolicy{Seen: seenOn(used.TxID().String())},
			CarrierHex: forged.Hex(), Code: "REFUSED-SIG"},
		{Name: "interest: pass on a held sheet", Profile: "interest", Sheet: "interest sheet", Policy: postagePolicy{To: true},
			CarrierHex: tiGood.Hex(), Code: "VERIFIED", Stamp: tiStampWant},
		{Name: "interest: stamp made out to another door", Profile: "interest", Sheet: "interest sheet", Policy: postagePolicy{To: true},
			CarrierHex: away1.Hex(), Code: "REFUSED-UNBOUND"},
		{Name: "interest: payload names another sheet key id", Profile: "interest", Sheet: "interest sheet", Policy: postagePolicy{To: true},
			CarrierHex: otherKeyID.Hex(), Code: "REFUSED-UNBOUND"},
		{Name: "interest: door is not a key", Profile: "interest", Sheet: "interest sheet", Policy: postagePolicy{To: true},
			CarrierHex: badDoor.Hex(), Code: "REFUSED-DECODE"},
		{Name: "pass at the depth asked", Sheet: "sheet", Policy: postagePolicy{MaxAge: 10, MinConf: 11}, CarrierHex: used.Hex(),
			Code: "VERIFIED", Stamp: usedStamp},
		{Name: "held sheet grown too old", Sheet: "sheet", Policy: postagePolicy{MaxAge: 9}, CarrierHex: used.Hex(), Code: "REFUSED-STALE"},
		{Name: "held sheet below the record's floor", Sheet: "sheet",
			Policy:     postagePolicy{Seen: &postageSeen{Floor: postageSheetHeight + 1, Entries: []postageSeenEntry{}}},
			CarrierHex: used.Hex(), Code: "REFUSED-STALE"},
	}...)

	// Raw carriers with no sheet at all. A fault in the carrier itself keeps
	// its code; a fault only the sheet shows (another key, another tag, a fee)
	// is a signature over another stamp than the one the identity derives.
	// What the sheet alone decides is not seen: the lone sheet's carrier and
	// one under any door's floor pass.
	repointed, err := transaction.NewTransactionFromBytes(used.Bytes())
	if err != nil {
		return nil, nil, nil, err
	}
	repointed.Inputs[0].SourceTXID = k.lone.TxID()
	proven := func(tx *transaction.Transaction, sheet *transaction.Transaction, vout uint32) *bareClaim {
		o := sheet.Outputs[vout]
		return &bareClaim{MinterHex: hex.EncodeToString(minter.PubKey().Compressed()), SheetTxid: sheet.TxID().String(), Vout: vout,
			Value: o.Satoshis, LockHex: hex.EncodeToString(*o.LockingScript),
			PayloadHex: hex.EncodeToString(pushdrop.Decode(tx.Outputs[0].LockingScript).Fields[0]), Carrier: tx.TxID().String()}
	}
	v.Claims = []bareCase{
		{Name: "pass with no sheet", CarrierHex: used.Hex(), Code: "VERIFIED", Claim: proven(used, k.sheet, vo["open"])},
		{Name: "pass: the sheet is in a block no header source holds", CarrierHex: loneCarrier.Hex(), Code: "VERIFIED",
			Claim: proven(loneCarrier, k.lone, vo["open"])},
		{Name: "pass: a stamp of one satoshi", CarrierHex: built["low face value"].Hex(), Code: "VERIFIED",
			Claim: proven(built["low face value"], k.sheet, vo["low"])},
	}
	for _, c := range []struct{ name, code string }{
		{"two outputs", "REFUSED-DECODE"},
		{"no record", "REFUSED-DECODE"},
		{"lock time later than the standard's", "REFUSED-MINEABLE"},
		{"sequence not zero", "REFUSED-MINEABLE"},
		{"a second push after the signature", "REFUSED-UNLOCKING"},
		{"high S", "REFUSED-UNLOCKING"},
		{"payload version 2", "REFUSED-DECODE"},
		{"identity is not a compressed key", "REFUSED-DECODE"},
		{"record under another key id", "REFUSED-KEY-DERIVE"},
		{"payload names another identity", "REFUSED-KEY-DERIVE"},
		{"signature over other bytes", "REFUSED-SIG"},
		{"fee not zero", "REFUSED-SIG"},
		{"another profile's tag", "REFUSED-SIG"},
		{"stamp under another key id", "REFUSED-SIG"},
		{"stamp made out where none is asked for", "REFUSED-SIG"},
		{"input does not satisfy the stamp", "REFUSED-SIG"},
	} {
		v.Claims = append(v.Claims, bareCase{Name: c.name, CarrierHex: built[c.name].Hex(), Code: c.code})
	}
	v.Claims = append(v.Claims,
		bareCase{Name: "one bit of the signature flipped", CarrierHex: forged.Hex(), Code: "REFUSED-SIG"},
		bareCase{Name: "moved to another sheet", CarrierHex: repointed.Hex(), Code: "REFUSED-SIG"},
		bareCase{Name: "moved to another output", CarrierHex: missing.Hex(), Code: "REFUSED-SIG"},
		bareCase{Name: "interest: made out to a door", Profile: "interest", CarrierHex: tiGood.Hex(), Code: "REFUSED-SIG"},
	)

	tv, sheet2, err := topics(topicKit{ctx: ctx, k: k, proto: tiProto, tag: tiTag, sheet: tiSheet, height: tiHeight, stampKeyID: tiKeyID,
		door: door, away: away, interest: tiGood, pay: pay, payer: payer, blocks: append([]postageBlock(nil), v.Blocks...)})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("topics: %w", err)
	}
	hv, err := hosts(hostKit{ctx: ctx, k: k, proto: tiProto, tag: tiTag, funding: sheet2, height: tiHeight + 2, madeOut: tiSheet,
		madeOutKey: tiKeyID, door: door, interest: tiGood, pay: pay, payer: payer, blocks: append([]postageBlock(nil), v.Blocks...)})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("hosts: %w", err)
	}
	return v, tv, hv, nil
}

func postageFamilies() ([]family, error) {
	v, tv, hv, err := postages()
	if err != nil {
		return nil, fmt.Errorf("postage: %w", err)
	}
	return []family{{"postage-v1.json", v}, {"topic-v1.json", tv}, {"host-v1.json", hv}}, nil
}
