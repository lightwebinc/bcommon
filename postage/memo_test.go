package postage

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/verify"
)

const memoOrig = "postage.test"

// hostSheet is a held sheet of n host stamps minted by key under
// sheetKeyID, with the tracker that proves it.
func hostSheet(t testing.TB, key *ec.PrivateKey, sheetKeyID [16]byte, n int) (*Verifier, *Sheet, *transaction.Transaction, wallet.Interface) {
	t.Helper()
	ctx := context.Background()
	w, err := wallet.NewCompletedProtoWallet(key)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := carrier.FundingLock(ctx, w, memoOrig, HostParams(sheetKeyID))
	if err != nil {
		t.Fatal(err)
	}
	nowhere := chainhash.Hash(bytes.Repeat([]byte{0x01}, 32))
	sheet := transaction.NewTransaction()
	sheet.AddInput(&transaction.TransactionInput{SourceTXID: &nowhere, UnlockingScript: &script.Script{},
		SequenceNumber: transaction.MaxTxInSequenceNum})
	for range n {
		sheet.AddOutput(&transaction.TransactionOutput{Satoshis: 5, LockingScript: lock})
	}
	goldentest.Proven(sheet, 200)
	v := &Verifier{Headers: &goldentest.Tracker{Roots: map[uint32]string{200: sheet.TxID().String()}, Tip: 205}}
	proof, err := sheet.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}
	s, code, why := v.AddSheet(ctx, proof, HostProfile())
	if code != verify.Verified {
		t.Fatalf("AddSheet: %s (%s)", code, why)
	}
	return v, s, sheet, w
}

// hostCarrier is signer's carrier on stamp vout of sheet, naming identity
// and sheetKeyID in its payload.
func hostCarrier(t testing.TB, signer wallet.Interface, identity *ec.PublicKey, sheetKeyID [16]byte, sheet *transaction.Transaction, vout uint32) []byte {
	t.Helper()
	h := Host{Topic: [32]byte{7}, SheetKeyID: sheetKeyID, NotAfter: 1_900_000_000}
	copy(h.Identity[:], identity.Compressed())
	car, err := carrier.Mint(context.Background(), signer, memoOrig, HostParams(sheetKeyID), h.Bytes(), sheet, vout)
	if err != nil {
		t.Fatal(err)
	}
	return car.Bytes()
}

// TestSheetMemo: a held sheet remembers the keys of a carrier that passed,
// gives the same verdicts with them, and takes nothing from one that did
// not pass.
func TestSheetMemo(t *testing.T) {
	ctx := context.Background()
	key := goldentest.FixedKey()
	id := [16]byte{9}
	v, s, sheet, w := hostSheet(t, key, id, 4)
	p := HostProfile()

	// changed flips the last byte of the payload (NotAfter 1_900_000_000,
	// big-endian, ends it) in a carrier of the minter's: the record's
	// signature no longer covers what the carrier says.
	changed := func(raw []byte) []byte {
		bad := bytes.Clone(raw)
		i := bytes.LastIndex(bad, []byte{0x71, 0x3f, 0xb3, 0x00})
		if i < 0 {
			t.Fatal("the payload's end was not found in the carrier")
		}
		bad[i+3] ^= 1
		return bad
	}

	// A carrier that does not pass leaves nothing, though its identity was
	// parsed and its record key derived on the way to the refusal.
	first := hostCarrier(t, w, key.PubKey(), id, sheet, 0)
	if _, code, why := v.CheckOn(ctx, s, changed(first), p); code == verify.Verified {
		t.Fatalf("a changed carrier passed (%s)", why)
	}
	if n := len(s.memo.m); n != 0 {
		t.Fatalf("%d keys remembered from a carrier that did not pass", n)
	}

	// Nor does one refused later, after both of its keys were derived and
	// matched: here the stamp is worth less than the door asks.
	v.Policy.MinValue = 6
	if _, code, why := v.CheckOn(ctx, s, first, p); code == verify.Verified {
		t.Fatalf("a stamp under the door's value passed (%s)", why)
	}
	v.Policy.MinValue = 0
	if n := len(s.memo.m); n != 0 {
		t.Fatalf("%d keys remembered from a carrier refused on value", n)
	}

	// The first carrier that passes is remembered: the record derivation
	// (with the parsed identity) and the stamp derivation.
	st, code, why := v.CheckOn(ctx, s, first, p)
	if code != verify.Verified {
		t.Fatalf("first: %s (%s)", code, why)
	}
	if n := len(s.memo.m); n != 2 {
		t.Fatalf("%d keys remembered after the first carrier, want 2", n)
	}
	recK, ok := memoKeyOf(key.PubKey().Compressed(), p.Carrier.Derivation)
	if identity, rec := s.memo.record(recK, ok); identity == nil || !identity.IsEqual(key.PubKey()) || rec == nil {
		t.Fatal("the record key is not remembered with its identity")
	}

	// With the memo in use the verdicts are the same. The next stamp
	// passes, with the same minter.
	next, code, why := v.CheckOn(ctx, s, hostCarrier(t, w, key.PubKey(), id, sheet, 1), p)
	if code != verify.Verified || next.Minter != st.Minter || next.Outpoint.Index != 1 {
		t.Fatalf("second: %s (%s)", code, why)
	}
	// A remembered key does not stand in for a signature: a changed
	// carrier is refused exactly as it was before anything was remembered.
	fresh, _, _, _ := hostSheet(t, key, id, 4)
	third := hostCarrier(t, w, key.PubKey(), id, sheet, 2)
	_, cold, _ := fresh.Check(ctx, proofOf(t, third, sheet), p)
	_, coldBad, _ := fresh.Check(ctx, proofOf(t, changed(third), sheet), p)
	_, warmBad, _ := v.CheckOn(ctx, s, changed(third), p)
	if cold != verify.Verified || coldBad == verify.Verified || warmBad != coldBad {
		t.Fatalf("changed carrier: %s with the memo, %s without (unchanged: %s)", warmBad, coldBad, cold)
	}
	if n := len(s.memo.m); n != 2 {
		t.Fatalf("%d keys remembered at the end, want 2", n)
	}
}

// TestSheetMemoKeyCompared: a remembered record key is still compared with
// the carrier's. A carrier locked by another wallet that names a
// remembered identity is refused as it is with nothing remembered.
func TestSheetMemoKeyCompared(t *testing.T) {
	ctx := context.Background()
	named := goldentest.FixedKey()
	other, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{0x37}, 32))
	id := [16]byte{9}
	p := HostProfile()
	v, s, sheet, w := hostSheet(t, other, id, 2)
	raw := hostCarrier(t, w, named.PubKey(), id, sheet, 0)

	// The reason is compared too: the stamp's key gives the same code a
	// step later.
	_, cold, coldWhy := v.CheckOn(ctx, s, raw, p)
	if cold != verify.RefusedKeyDerive || !strings.Contains(coldWhy, "the record is not locked") {
		t.Fatalf("with nothing remembered: %s (%s), want %s on the record's key", cold, coldWhy, verify.RefusedKeyDerive)
	}
	// What a carrier of the named identity would have left.
	recK, ok := memoKeyOf(named.PubKey().Compressed(), p.Carrier.Derivation)
	rec, err := p.Carrier.Derivation.ExpectedLockingKey(named.PubKey())
	if err != nil || !ok {
		t.Fatal(err, ok)
	}
	s.memo.keep(recK, named.PubKey(), rec)
	if identity, _ := s.memo.record(recK, ok); identity == nil {
		t.Fatal("the record key was not kept")
	}
	if _, warm, why := v.CheckOn(ctx, s, raw, p); warm != cold || why != coldWhy {
		t.Fatalf("with the identity remembered: %s (%s), want %s (%s)", warm, why, cold, coldWhy)
	}
}

// proofOf is the whole proof of a carrier on sheet (Atomic BEEF), for the
// path that holds no sheet and so has no memo.
func proofOf(t testing.TB, raw []byte, sheet *transaction.Transaction) []byte {
	t.Helper()
	tx, err := transaction.NewTransactionFromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	tx.Inputs[0].SourceTransaction = sheet
	b, err := tx.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestMemo is the memo alone: its key, its bound, and what it will not hold.
func TestMemo(t *testing.T) {
	k1, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{1}, 32))
	k2, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{2}, 32))
	d := pushdrop.Derivation{Protocol: wallet.Protocol{SecurityLevel: 1, Protocol: "memo test"}, KeyID: "a"}
	id := k1.PubKey().Compressed()

	a, ok := memoKeyOf(id, d)
	if !ok {
		t.Fatal("no key for a plain derivation")
	}
	for name, other := range map[string]pushdrop.Derivation{
		"key id":   {Protocol: d.Protocol, KeyID: "b"},
		"protocol": {Protocol: wallet.Protocol{SecurityLevel: 1, Protocol: "memo other"}, KeyID: "a"},
		"level":    {Protocol: wallet.Protocol{SecurityLevel: 2, Protocol: "memo test"}, KeyID: "a"},
	} {
		if b, ok := memoKeyOf(id, other); !ok || a == b {
			t.Errorf("another %s gives the same memo key", name)
		}
	}
	if b, _ := memoKeyOf(k2.PubKey().Compressed(), d); a == b {
		t.Error("another identity gives the same memo key")
	}
	named := d
	named.Counterparty = k2.PubKey()
	if _, ok := memoKeyOf(id, named); ok {
		t.Error("a derivation that names a counterparty has a memo key")
	}
	if _, ok := memoKeyOf(id[:32], d); ok {
		t.Error("a short identity has a memo key")
	}

	var nilMemo *memo
	nilMemo.keep(a, k1.PubKey(), k2.PubKey())
	if i, r := nilMemo.record(a, true); i != nil || r != nil || nilMemo.stamp(a, true) != nil {
		t.Error("a nil memo remembered")
	}

	var m memo
	m.keep(a, nil, k2.PubKey()) // a stamp entry first
	if i, _ := m.record(a, true); i != nil {
		t.Error("a stamp entry answered as a record entry")
	}
	if m.stamp(a, true) == nil || m.stamp(a, false) != nil {
		t.Error("stamp lookup")
	}
	m.keep(a, k1.PubKey(), k2.PubKey()) // the record entry takes its place
	if i, r := m.record(a, true); i == nil || r == nil {
		t.Error("the record entry did not replace the stamp entry")
	}
	m.keep(a, nil, k1.PubKey()) // and is not replaced back, nor its key changed
	if i, r := m.record(a, true); i == nil || !r.IsEqual(k2.PubKey()) {
		t.Error("a kept entry was replaced")
	}
	for i := range memoMax + 4 {
		kd := d
		kd.KeyID = string(rune('c' + i))
		k, _ := memoKeyOf(id, kd)
		m.keep(k, nil, k2.PubKey())
	}
	if len(m.m) != memoMax {
		t.Errorf("%d entries, bound %d", len(m.m), memoMax)
	}
}

// BenchmarkCheckOn is a door's cost for one carrier on a held sheet.
func BenchmarkCheckOn(b *testing.B) {
	ctx := context.Background()
	key := goldentest.FixedKey()
	id := [16]byte{9}
	const n = 1000
	v, s, sheet, w := hostSheet(b, key, id, n)
	p := HostProfile()
	raws := make([][]byte, n)
	for i := range raws {
		raws[i] = hostCarrier(b, w, key.PubKey(), id, sheet, uint32(i)) //nolint:gosec // below n
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, code, why := v.CheckOn(ctx, s, raws[i%n], p); code != verify.Verified {
			b.Fatalf("%s (%s)", code, why)
		}
	}
}
