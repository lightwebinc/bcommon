package carrier_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/pushdrop"
)

const refundHeight = 900_000

func payTo(b byte) *script.Script {
	s, _ := script.NewFromHex("76a914" + "00000000000000000000000000000000000000" + string("0123456789abcdef"[b>>4]) + string("0123456789abcdef"[b&15]) + "88ac")
	return s
}

func out(sats uint64, b byte) *transaction.TransactionOutput {
	return &transaction.TransactionOutput{Satoshis: sats, LockingScript: payTo(b)}
}

// perStamp pays each output of the fixture's sheet (1000, 1, 5000) whole.
func perStamp() carrier.RefundTerms {
	return carrier.RefundTerms{Form: carrier.RefundPerStamp, Height: refundHeight,
		Pay: []*transaction.TransactionOutput{out(1000, 1), out(1, 2), out(5000, 3)}}
}

func perSheet() carrier.RefundTerms {
	return carrier.RefundTerms{Form: carrier.RefundPerSheet, Height: refundHeight,
		Pay: []*transaction.TransactionOutput{out(6001, 4)}}
}

// sheet is another sheet like the fixture's under the same key.
func (f *fixture) sheet(fill byte) *transaction.Transaction {
	tx := f.funding.ShallowClone()
	tx.LockTime = uint32(fill)
	return tx
}

func (f *fixture) refunds(t carrier.RefundTerms, sheet *transaction.Transaction, vouts ...uint32) []carrier.Refund {
	f.t.Helper()
	rs, err := t.Sign(f.ctx, f.w, originator, params(), sheet, vouts)
	if err != nil {
		f.t.Fatal(err)
	}
	return rs
}

// coin is a fee coin under the fixture's own key.
func (f *fixture) coin(sats uint64) *mint.Input {
	tx := f.sheet(0xcc)
	o := *tx.Outputs[0]
	o.Satoshis = sats
	tx.Outputs = []*transaction.TransactionOutput{&o}
	return &mint.Input{Tx: tx, Unlocker: sample.Unlocker(f.ctx, f.w, originator)}
}

// valid runs every input's script.
func valid(tx *transaction.Transaction) error {
	for i, in := range tx.Inputs {
		if err := interpreter.NewEngine().Execute(interpreter.WithTx(tx, i, in.SourceTxOutput()),
			interpreter.WithForkID(), interpreter.WithAfterGenesis()); err != nil {
			return err
		}
	}
	return nil
}

func TestRefundPerStamp(t *testing.T) {
	f := newFixture(t)
	second := f.sheet(2)
	terms := perStamp()
	sets := []carrier.RefundSet{
		{Sheet: f.funding, Terms: terms, Refunds: f.refunds(terms, f.funding, 2, 0)},
		{Sheet: second, Terms: terms, Refunds: f.refunds(terms, second, 1)},
	}
	tx, fee, err := carrier.BuildRefund(params(), sets, f.coin(2000), payTo(9), mint.DefaultFees)
	if err != nil {
		t.Fatal(err)
	}
	if err := valid(tx); err != nil {
		t.Fatal(err)
	}
	if len(tx.Inputs) != 4 || len(tx.Outputs) != 4 || tx.LockTime != refundHeight || tx.Version != 1 {
		t.Fatalf("%d in, %d out, lock %d, version %d", len(tx.Inputs), len(tx.Outputs), tx.LockTime, tx.Version)
	}
	for i, want := range []uint64{5000, 1000, 1, 2000 - fee} {
		if tx.Outputs[i].Satoshis != want {
			t.Fatalf("output %d pays %d, want %d", i, tx.Outputs[i].Satoshis, want)
		}
	}
	for i := range 3 {
		if tx.Inputs[i].SequenceNumber != 0xFFFFFFFE {
			t.Fatalf("input %d sequence %#x", i, tx.Inputs[i].SequenceNumber)
		}
	}
	if need, _ := mint.DefaultFees.For(tx.Size()); fee < need || fee > need+1 {
		t.Fatalf("fee %d, need %d", fee, need)
	}
	// Each signature binds its own output, the date and the sequence, not
	// only the coin's signature over the whole.
	for name, change := range map[string]func(*transaction.Transaction){
		"output":   func(x *transaction.Transaction) { x.Outputs[0] = out(5000, 0x66) },
		"amount":   func(x *transaction.Transaction) { x.Outputs[0] = out(4999, 3) },
		"swap":     func(x *transaction.Transaction) { x.Outputs[0], x.Outputs[1] = x.Outputs[1], x.Outputs[0] },
		"date":     func(x *transaction.Transaction) { x.LockTime-- },
		"sequence": func(x *transaction.Transaction) { x.Inputs[0].SequenceNumber++ },
		"version":  func(x *transaction.Transaction) { x.Version++ },
	} {
		x, _, err := carrier.BuildRefund(params(), sets, f.coin(2000), payTo(9), mint.DefaultFees)
		if err != nil {
			t.Fatal(err)
		}
		change(x)
		if err := interpreter.NewEngine().Execute(interpreter.WithTx(x, 0, x.Inputs[0].SourceTxOutput()),
			interpreter.WithForkID(), interpreter.WithAfterGenesis()); err == nil {
			t.Errorf("%s changed and the refund still unlocks", name)
		}
	}
}

func TestRefundPerSheet(t *testing.T) {
	f := newFixture(t)
	terms := perSheet()
	rs := f.refunds(terms, f.funding, 0, 1, 2)
	set := carrier.RefundSet{Sheet: f.funding, Terms: terms, Refunds: rs}
	tx, fee, err := carrier.BuildRefund(params(), []carrier.RefundSet{set}, f.coin(100), nil, mint.DefaultFees)
	if err != nil {
		t.Fatal(err)
	}
	if err := valid(tx); err != nil {
		t.Fatal(err)
	}
	if fee != 100 || len(tx.Outputs) != 1 || tx.Outputs[0].Satoshis != 6001 {
		t.Fatalf("fee %d, outputs %d", fee, len(tx.Outputs))
	}
	// A spent stamp is left out and the coin makes up its value.
	part := set
	part.Refunds = rs[1:]
	if tx, _, err = carrier.BuildRefund(params(), []carrier.RefundSet{part}, f.coin(1100), nil, mint.DefaultFees); err != nil || valid(tx) != nil {
		t.Fatalf("part of a sheet: %v", err)
	}
	// An output added by anyone breaks it.
	tx.AddOutput(out(1, 7))
	if valid(tx) == nil {
		t.Fatal("an added output is taken")
	}
	if _, _, err := carrier.BuildRefund(params(), []carrier.RefundSet{set}, f.coin(200), nil, mint.DefaultFees); !errors.Is(err, carrier.ErrRefundFeeCoin) {
		t.Fatalf("a coin that overpays: %v", err)
	}
	if _, _, err := carrier.BuildRefund(params(), []carrier.RefundSet{set}, nil, nil, mint.DefaultFees); !errors.Is(err, mint.ErrInsufficient) {
		t.Fatalf("no fee: %v", err)
	}
	// Two sheets paying one output would leave one sheet to the fee.
	second := f.sheet(2)
	two := []carrier.RefundSet{set, {Sheet: second, Terms: terms, Refunds: f.refunds(terms, second, 0)}}
	if _, _, err := carrier.BuildRefund(params(), two, nil, nil, mint.DefaultFees); !errors.Is(err, carrier.ErrRefund) {
		t.Fatalf("two sheets joined: %v", err)
	}
}

// The fee settles at every coin size, and what the coin leaves is either
// change at the dust threshold or below what a change output is worth.
func TestBuildRefundFees(t *testing.T) {
	f := newFixture(t)
	terms := perStamp()
	sets := []carrier.RefundSet{{Sheet: f.funding, Terms: terms, Refunds: f.refunds(terms, f.funding, 0, 1, 2)}}
	for _, fees := range []mint.Fees{mint.DefaultFees, mint.NetworkFees, mint.PoolFees, {SatPerByte: 1}} {
		for sats := uint64(1); sats < 1100; sats += 3 {
			tx, fee, err := carrier.BuildRefund(params(), sets, f.coin(sats), payTo(9), fees)
			if errors.Is(err, mint.ErrInsufficient) {
				continue
			}
			if err != nil {
				t.Fatalf("coin %d: %v", sats, err)
			}
			if err := valid(tx); err != nil {
				t.Fatalf("coin %d: %v", sats, err)
			}
			need, _ := fees.For(tx.Size())
			var given uint64
			if len(tx.Outputs) == 4 {
				given = tx.Outputs[3].Satoshis
			}
			if fee < need || given+fee != sats || len(tx.Outputs) == 4 && (given < max(fees.Dust, 1) || fee > need+2) {
				t.Fatalf("coin %d: fee %d, need %d, change %d", sats, fee, need, given)
			}
		}
	}
}

func TestBuildRefundRefusals(t *testing.T) {
	f := newFixture(t)
	terms := perStamp()
	set := carrier.RefundSet{Sheet: f.funding, Terms: terms, Refunds: f.refunds(terms, f.funding, 0, 2)}
	later := terms
	later.Height++
	second := f.sheet(2)
	other := carrier.RefundSet{Sheet: second, Terms: later, Refunds: f.refunds(later, second, 0)}
	self := &mint.Input{Tx: f.funding, Vout: 2, Unlocker: sample.Unlocker(f.ctx, f.w, originator)}
	bad := f.coin(2000)
	key, _ := ec.NewPrivateKey()
	w, _ := wallet.NewCompletedProtoWallet(key)
	bad.Unlocker = sample.Unlocker(f.ctx, w, originator)
	for name, c := range map[string]struct {
		sets []carrier.RefundSet
		coin *mint.Input
		want error
	}{
		"none":            {nil, nil, carrier.ErrRefund},
		"two heights":     {[]carrier.RefundSet{set, other}, f.coin(2000), carrier.ErrRefund},
		"a sheet twice":   {[]carrier.RefundSet{set, set}, f.coin(2000), carrier.ErrRefund},
		"coin is a stamp": {[]carrier.RefundSet{set}, self, carrier.ErrRefund},
		"coin of no tx":   {[]carrier.RefundSet{set}, &mint.Input{}, carrier.ErrRefund},
		"coin's key":      {[]carrier.RefundSet{set}, bad, nil},
	} {
		if _, _, err := carrier.BuildRefund(params(), c.sets, c.coin, payTo(9), mint.DefaultFees); err == nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := carrier.BuildRefund(params(), []carrier.RefundSet{set}, f.coin(2000), nil, mint.DefaultFees); !errors.Is(err, mint.ErrNoChange) {
		t.Errorf("no change script: %v", err)
	}
}

// forge signs a refund over whatever tx it is given, as a broken or hostile
// worker would.
func (f *fixture) forge(w wallet.Interface, tx *transaction.Transaction, flag sighash.Flag) []byte {
	f.t.Helper()
	digest, err := tx.CalcInputSignatureHash(0, flag)
	if err != nil {
		f.t.Fatal(err)
	}
	res, err := w.CreateSignature(f.ctx, wallet.CreateSignatureArgs{EncryptionArgs: wallet.EncryptionArgs{
		ProtocolID: sample.Protocol, KeyID: sample.KeyID, Counterparty: sample.Party()}, HashToDirectlySign: digest}, originator)
	if err != nil {
		f.t.Fatal(err)
	}
	return append(res.Signature.Serialize(), byte(flag))
}

func TestRefundCheckRefusals(t *testing.T) {
	f := newFixture(t)
	key, _ := ec.NewPrivateKey()
	stranger, _ := wallet.NewCompletedProtoWallet(key)
	for _, terms := range []carrier.RefundTerms{perStamp(), perSheet()} {
		flag := sighash.Flag(terms.Form)
		id := f.funding.TxID()
		base := func() *transaction.Transaction {
			tx := &transaction.Transaction{Version: 1, LockTime: refundHeight}
			tx.AddInput(&transaction.TransactionInput{SourceTXID: id, SourceTransaction: f.funding, SequenceNumber: 0xFFFFFFFE})
			tx.AddOutput(terms.Pay[0])
			return tx
		}
		good := f.forge(f.w, base(), flag)
		if got := f.refunds(terms, f.funding, 0)[0].Signature; !bytes.Equal(got, good) {
			t.Fatalf("Sign gives %x, want %x", got, good)
		}
		with := func(change func(*transaction.Transaction)) []byte {
			tx := base()
			change(tx)
			return f.forge(f.w, tx, flag)
		}
		relabel := bytes.Clone(good)
		relabel[len(relabel)-1] = 0x41
		flipped := flipRefund(t, good)
		for name, sig := range map[string][]byte{
			"empty":        nil,
			"flag only":    {byte(flag)},
			"max sequence": with(func(x *transaction.Transaction) { x.Inputs[0].SequenceNumber++ }),
			"no date":      with(func(x *transaction.Transaction) { x.LockTime = 0 }),
			"other date":   with(func(x *transaction.Transaction) { x.LockTime++ }),
			"version 2":    with(func(x *transaction.Transaction) { x.Version = 2 }),
			"other amount": with(func(x *transaction.Transaction) { x.Outputs[0] = out(terms.Pay[0].Satoshis-1, 1) }),
			"other payee":  with(func(x *transaction.Transaction) { x.Outputs[0] = out(terms.Pay[0].Satoshis, 0x66) }),
			"all":          f.forge(f.w, base(), 0x41),
			"none":         f.forge(f.w, base(), 0xC2),
			"no fork id":   f.forge(f.w, base(), sighash.Flag(byte(flag)&^0x40)),
			"relabelled":   relabel,
			"wrong key":    f.forge(stranger, base(), flag),
			"high S":       flipped,
			"trailing":     append(append(bytes.Clone(good[:len(good)-1]), 0), byte(flag)),
		} {
			if err := terms.Check(params(), f.funding, []carrier.Refund{{Signature: sig}}); !errors.Is(err, carrier.ErrRefund) {
				t.Errorf("form %#x, %s: %v", flag, name, err)
			}
		}
		// The other form's signature, and a good one for another stamp, sheet.
		otherForm := sighash.Flag(0xC3 ^ 0xC1 ^ byte(flag))
		for name, r := range map[string]carrier.Refund{
			"other form":  {Signature: f.forge(f.w, base(), otherForm)},
			"other stamp": {Vout: 2, Signature: good},
			"no output":   {Vout: 3, Signature: good},
		} {
			if err := terms.Check(params(), f.funding, []carrier.Refund{r}); !errors.Is(err, carrier.ErrRefund) {
				t.Errorf("form %#x, %s: %v", flag, name, err)
			}
		}
		r := carrier.Refund{Signature: good}
		if err := terms.Check(params(), f.sheet(2), []carrier.Refund{r}); !errors.Is(err, carrier.ErrRefund) {
			t.Errorf("other sheet: %v", err)
		}
		if err := terms.Check(params(), f.funding, []carrier.Refund{r, r}); !errors.Is(err, carrier.ErrRefund) {
			t.Errorf("twice: %v", err)
		}
		if err := terms.Check(params(), f.funding, nil); !errors.Is(err, carrier.ErrRefund) {
			t.Errorf("no refunds: %v", err)
		}
		if _, err := terms.Sign(f.ctx, stranger, originator, params(), f.funding, []uint32{0}); !errors.Is(err, carrier.ErrFundingKey) {
			t.Errorf("a stranger signs: %v", err)
		}
		p := params()
		p.FundingTag = []byte("other")
		if err := terms.Check(p, f.funding, []carrier.Refund{r}); !errors.Is(err, carrier.ErrRefund) {
			t.Errorf("not a stamp: %v", err)
		}
	}
}

func flipRefund(t *testing.T, sig []byte) []byte {
	t.Helper()
	return flipS(t, append([]byte{byte(len(sig))}, sig...))[1:]
}

func TestRefundTermsRefusals(t *testing.T) {
	f := newFixture(t)
	for name, change := range map[string]func(*carrier.RefundTerms){
		"form":          func(x *carrier.RefundTerms) { x.Form = 0x41 },
		"no height":     func(x *carrier.RefundTerms) { x.Height = 0 },
		"a time":        func(x *carrier.RefundTerms) { x.Height = 500_000_000 },
		"no outputs":    func(x *carrier.RefundTerms) { x.Pay = nil },
		"nil output":    func(x *carrier.RefundTerms) { x.Pay[2] = nil },
		"no script":     func(x *carrier.RefundTerms) { x.Pay[2] = &transaction.TransactionOutput{Satoshis: 5000} },
		"no value":      func(x *carrier.RefundTerms) { x.Pay[2] = out(0, 1) },
		"underpays":     func(x *carrier.RefundTerms) { x.Pay[2] = out(4999, 1) },
		"overpays":      func(x *carrier.RefundTerms) { x.Pay[2] = out(5001, 1) },
		"more than all": func(x *carrier.RefundTerms) { *x = perSheet(); x.Pay[0] = out(1<<64-1, 1) },
		"short of it":   func(x *carrier.RefundTerms) { x.Pay = x.Pay[:2] },
		"sheet of many": func(x *carrier.RefundTerms) { x.Form = carrier.RefundPerSheet },
	} {
		terms := perStamp()
		change(&terms)
		if _, err := terms.Sign(f.ctx, f.w, originator, params(), f.funding, []uint32{2}); !errors.Is(err, carrier.ErrRefund) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The digest is the one of the BIP143 preimage written out here by hand, so
// the two forms do not rest on the SDK's reading of their flags alone.
func TestRefundDigest(t *testing.T) {
	f := newFixture(t)
	for _, terms := range []carrier.RefundTerms{perStamp(), perSheet()} {
		sig := f.refunds(terms, f.funding, 0)[0].Signature
		dsha := func(b []byte) []byte { a := sha256.Sum256(b); a = sha256.Sum256(a[:]); return a[:] }
		le32, le64 := binary.LittleEndian.AppendUint32, binary.LittleEndian.AppendUint64
		o := le64(nil, terms.Pay[0].Satoshis)
		o = append(append(o, byte(len(*terms.Pay[0].LockingScript))), *terms.Pay[0].LockingScript...)
		lock := *f.funding.Outputs[0].LockingScript
		pre := le32(nil, 1)
		pre = append(pre, make([]byte, 64)...) // ANYONECANPAY: no prevouts, no sequences
		pre = le32(append(pre, f.funding.TxID()[:]...), 0)
		pre = append(append(pre, byte(len(lock))), lock...)
		pre = le32(le64(pre, 1000), 0xFFFFFFFE)
		pre = le32(le32(append(pre, dsha(o)...), refundHeight), uint32(terms.Form))
		s, err := ec.ParseDERSignature(sig[:len(sig)-1])
		if err != nil {
			t.Fatal(err)
		}
		pub, ok := carrier.DecodeFunding(f.funding.Outputs[0].LockingScript, fundingTag)
		if !ok || !s.Verify(dsha(pre), pub) {
			t.Fatalf("form %#x does not sign the hand-made preimage", terms.Form)
		}
	}
}

// A worker holds the private half of a key its wallet made from the worker's
// public key: the wallet derives the lock, the worker signs.
func TestRefundTwoParties(t *testing.T) {
	f := newFixture(t)
	device, _ := ec.NewPrivateKey()
	worker, _ := wallet.NewCompletedProtoWallet(device)
	theirs := pushdrop.Derivation{Protocol: sample.Protocol, KeyID: "worker 1", Counterparty: device.PubKey()}
	ours := theirs
	ours.Counterparty = goldentest.FixedKey().PubKey()
	no := false
	got, err := f.w.GetPublicKey(f.ctx, wallet.GetPublicKeyArgs{EncryptionArgs: wallet.EncryptionArgs{
		ProtocolID: theirs.Protocol, KeyID: theirs.KeyID, Counterparty: theirs.Party()}, ForSelf: &no}, originator)
	if err != nil {
		t.Fatal(err)
	}
	p := params()
	p.Funding = &ours
	lock, err := carrier.FundingLock(f.ctx, worker, originator, p)
	if err != nil {
		t.Fatal(err)
	}
	if key, ok := carrier.DecodeFunding(lock, fundingTag); !ok || !key.IsEqual(got.PublicKey) {
		t.Fatal("the wallet and the worker derive different keys")
	}
	sheet := f.sheet(3)
	sheet.Outputs = []*transaction.TransactionOutput{{Satoshis: 1000, LockingScript: lock}}
	terms := perStamp()
	rs, err := terms.Sign(f.ctx, worker, originator, p, sheet, []uint32{0})
	if err != nil {
		t.Fatal(err)
	}
	if err := terms.Check(params(), sheet, rs); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkRefundFullSheet(b *testing.B) {
	ctx := b.Context()
	w, _ := wallet.NewCompletedProtoWallet(goldentest.FixedKey())
	lock, err := carrier.FundingLock(ctx, w, originator, params())
	if err != nil {
		b.Fatal(err)
	}
	sheet := transaction.NewTransaction()
	vouts := make([]uint32, 1023)
	terms := carrier.RefundTerms{Form: carrier.RefundPerStamp, Height: refundHeight}
	for i := range vouts {
		vouts[i] = uint32(i)
		sheet.AddOutput(&transaction.TransactionOutput{Satoshis: 1000, LockingScript: lock})
		terms.Pay = append(terms.Pay, out(1000, 1))
	}
	rs, err := terms.Sign(ctx, w, originator, params(), sheet, vouts)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("sign", func(b *testing.B) {
		for b.Loop() {
			_, _ = terms.Sign(ctx, w, originator, params(), sheet, vouts)
		}
	})
	b.Run("check", func(b *testing.B) {
		for b.Loop() {
			_ = terms.Check(params(), sheet, rs)
		}
	})
}

func TestRefundReviewCases(t *testing.T) {
	f := newFixture(t)
	terms := perStamp()
	rs := f.refunds(terms, f.funding, 0, 2)
	set := carrier.RefundSet{Sheet: f.funding, Terms: terms, Refunds: rs}
	build := func(s carrier.RefundSet, coin *mint.Input, change *script.Script, fees mint.Fees) (*transaction.Transaction, uint64, error) {
		return carrier.BuildRefund(params(), []carrier.RefundSet{s}, coin, change, fees)
	}

	if _, _, err := build(set, f.coin(2000), &script.Script{}, mint.DefaultFees); !errors.Is(err, mint.ErrNoChange) {
		t.Errorf("empty change script: %v", err)
	}
	if _, err := terms.Sign(f.ctx, f.w, originator, params(), f.funding, []uint32{0, 0}); !errors.Is(err, carrier.ErrRefund) {
		t.Errorf("signed twice: %v", err)
	}
	if _, err := terms.Sign(f.ctx, nil, originator, params(), f.funding, []uint32{0}); !errors.Is(err, carrier.ErrRefund) {
		t.Errorf("no wallet: %v", err)
	}
	if err := terms.Check(params(), f.nilSheet(), rs[:1]); !errors.Is(err, carrier.ErrRefund) {
		t.Errorf("nil sheet output: %v", err)
	}
	for name, o := range map[string]*transaction.TransactionOutput{"nil": nil, "no script": {Satoshis: 2000},
		"absurd": {Satoshis: 1<<64 - 1, LockingScript: payTo(1)}} {
		coin := f.coin(2000)
		coin.Tx.Outputs[0] = o
		if _, _, err := build(set, coin, payTo(9), mint.DefaultFees); err == nil {
			t.Errorf("coin output %s is taken", name)
		}
	}

	// Without a coin: per stamp nothing is left for a fee, and a free
	// transaction is the caller's policy to allow.
	tx, fee, err := build(set, nil, nil, mint.Fees{})
	if err != nil || fee != 0 || valid(tx) != nil {
		t.Errorf("a free refund: fee %d, %v", fee, err)
	}
	// Editing the result leaves the terms alone.
	tx.Outputs[0].Satoshis = 1
	(*tx.Outputs[0].LockingScript)[3] = 0xff
	if terms.Pay[0].Satoshis != 1000 || !terms.Pay[0].LockingScript.Equals(payTo(1)) {
		t.Error("the result shares the caller's terms")
	}

	// Per sheet the terms can leave a fee in the stamps, within Max.
	lean := perSheet()
	lean.Pay[0] = out(5800, 4)
	ls := carrier.RefundSet{Sheet: f.funding, Terms: lean, Refunds: f.refunds(lean, f.funding, 0, 1, 2)}
	fees := mint.DefaultFees
	if _, fee, err := build(ls, nil, nil, fees); err != nil || fee != 201 {
		t.Errorf("a fee from the stamps: %d, %v", fee, err)
	}
	fees.Max = 200
	if _, _, err := build(ls, nil, nil, fees); !errors.Is(err, mint.ErrFeeTooHigh) {
		t.Errorf("above Max: %v", err)
	}
	// The error says by how much the coin overpays.
	whole := perSheet()
	ws := carrier.RefundSet{Sheet: f.funding, Terms: whole, Refunds: f.refunds(whole, f.funding, 0, 1, 2)}
	_, _, err = build(ws, f.coin(900), nil, mint.DefaultFees)
	var over *carrier.RefundFeeCoinError
	if !errors.As(err, &over) {
		t.Fatalf("overpaying coin: %v", err)
	}
	if _, _, err := build(ws, f.coin(900-(over.Inputs-over.Outputs-over.Fee)), nil, mint.DefaultFees); err != nil {
		t.Errorf("the coin the error asks for: %v", err)
	}

	// An output that is no stamp, in the middle, needs no terms.
	mixed := f.sheet(6)
	mixed.Outputs[1] = out(77, 9)
	gap := perStamp()
	gap.Pay[1] = nil
	if err := gap.Check(params(), mixed, f.refunds(gap, mixed, 0, 2)); err != nil {
		t.Errorf("change in the middle: %v", err)
	}
}

// nilSheet is a sheet whose first output is missing.
func (f *fixture) nilSheet() *transaction.Transaction {
	tx := f.sheet(5)
	tx.Outputs[0] = nil
	return tx
}
