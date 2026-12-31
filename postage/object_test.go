package postage

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/verify"
)

// TestObjectPayloadIsACopy: what a door does with a parsed payload does not
// reach the carrier that is judged after it.
func TestObjectPayloadIsACopy(t *testing.T) {
	ctx := context.Background()
	key, id := goldentest.FixedKey(), [16]byte{9}
	v, s, sheet, w := hostSheet(t, key, id, 1)
	o, err := ParseObject(proofOf(t, hostCarrier(t, w, key.PubKey(), id, sheet, 0), sheet), 0, HostProfile())
	if err != nil {
		t.Fatal(err)
	}
	_ = append(o.Payload, bytes.Repeat([]byte{0xff}, 64)...)
	o.Payload[0] ^= 1
	if _, code, why := v.CheckObjectClaim(ctx, o, HostProfile()); code != verify.Verified {
		t.Fatalf("claim: %s (%s)", code, why)
	}
	if _, code, why := v.CheckObjectOn(ctx, s, o, HostProfile()); code != verify.Verified {
		t.Fatalf("on the sheet: %s (%s)", code, why)
	}
}

// TestCheckOnCutShort: a check whose context ended says nothing of the
// carrier.
func TestCheckOnCutShort(t *testing.T) {
	key, id := goldentest.FixedKey(), [16]byte{9}
	v, s, sheet, w := hostSheet(t, key, id, 1)
	raw := hostCarrier(t, w, key.PubKey(), id, sheet, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, code, why := v.CheckOn(ctx, s, raw, HostProfile()); code != verify.Error {
		t.Fatalf("%s (%s), want no verdict", code, why)
	}
	if _, code, why := v.CheckOn(context.Background(), s, raw, HostProfile()); code != verify.Verified {
		t.Fatalf("after it: %s (%s)", code, why)
	}
}

// TestClaimOneOutput: a second output that is no record, which the minter
// itself signed for, is refused by a claim as the whole check refuses it.
func TestClaimOneOutput(t *testing.T) {
	ctx := context.Background()
	key, id := goldentest.FixedKey(), [16]byte{9}
	v, s, sheet, w := hostSheet(t, key, id, 1)
	tx, err := transaction.NewTransactionFromBytes(hostCarrier(t, w, key.PubKey(), id, sheet, 0))
	if err != nil {
		t.Fatal(err)
	}
	tx.AddOutput(&transaction.TransactionOutput{LockingScript: &script.Script{script.Op1}})
	tx.Inputs[0].SourceTransaction = sheet
	params := HostParams(id)
	unlock, err := params.FundingDerivation().Unlocker(ctx, w, memoOrig).Sign(tx, 0)
	if err != nil {
		t.Fatal(err)
	}
	tx.Inputs[0].UnlockingScript = unlock
	if _, code, why := v.CheckClaim(ctx, tx.Bytes(), HostProfile()); code != verify.RefusedDecode || !strings.Contains(why, "outputs") {
		t.Fatalf("claim: %s (%s)", code, why)
	}
	if _, code, why := v.CheckOn(ctx, s, tx.Bytes(), HostProfile()); code != verify.RefusedDecode {
		t.Fatalf("on the sheet: %s (%s)", code, why)
	}
}

// TestObjectBounds: an object is a carrier and at most its proven sheet, in
// BEEF V2.
func TestObjectBounds(t *testing.T) {
	key, id := goldentest.FixedKey(), [16]byte{9}
	_, _, sheet, w := hostSheet(t, key, id, 1)
	raw := hostCarrier(t, w, key.PubKey(), id, sheet, 0)
	fresh := func() (tx, sh *transaction.Transaction) {
		tx, err := transaction.NewTransactionFromBytes(raw)
		if err != nil {
			t.Fatal(err)
		}
		sh, err = transaction.NewTransactionFromBytes(sheet.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		return tx, sh
	}
	// object is BEEF V2 of tx, its sheet (nil: by txid only), and bumps.
	object := func(tx, sh *transaction.Transaction, bumps ...*transaction.MerklePath) []byte {
		b := transaction.NewBeefV2()
		b.BUMPs = bumps
		parent := *tx.Inputs[0].SourceTXID
		b.Transactions[parent] = &transaction.BeefTx{DataFormat: transaction.TxIDOnly, KnownTxID: &parent}
		if sh != nil {
			b.Transactions[parent] = &transaction.BeefTx{DataFormat: transaction.RawTx, Transaction: sh}
			if sh.MerklePath != nil {
				b.Transactions[parent].DataFormat = transaction.RawTxAndBumpIndex
			}
		}
		b.Transactions[*tx.TxID()] = &transaction.BeefTx{DataFormat: transaction.RawTx, Transaction: tx}
		b.NewestTxID = tx.TxID()
		out, err := b.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	path := sheet.MerklePath
	otherHeight := func() *transaction.MerklePath { p := path.Clone(); p.BlockHeight++; return p }
	// wide is a path that proves many transactions, over 64 KiB.
	wide := func() *transaction.MerklePath {
		leaves := make([]*transaction.PathElement, 2048)
		for i := range leaves {
			h, tru := chainhash.Hash{byte(i), byte(i >> 8), 1}, true
			leaves[i] = &transaction.PathElement{Offset: uint64(i), Hash: &h, Txid: &tru} //nolint:gosec // small
		}
		p := &transaction.MerklePath{BlockHeight: 200, Path: make([][]*transaction.PathElement, 11)}
		p.Path[0] = leaves
		return p
	}

	tx, sh := fresh()
	sh.MerklePath = path
	if o, err := ParseObject(object(tx, sh, path), 0, HostProfile()); err != nil || !o.HasSheet() {
		t.Fatalf("the plain object: %v", err)
	}
	tx, sh = fresh()
	o, err := ParseObject(object(tx, sh), 0, HostProfile())
	if err != nil || !o.HasSheet() {
		t.Fatalf("an unproven sheet: %v", err)
	}
	if _, err := o.SheetProof(); err == nil || !strings.Contains(err.Error(), "no Merkle path") {
		t.Fatalf("a proof of an unproven sheet: %v", err)
	}

	v1, sh1 := fresh()
	sh1.MerklePath = path
	v1.Inputs[0].SourceTransaction = sh1
	bare, err := v1.BEEF()
	if err != nil {
		t.Fatal(err)
	}
	twoIn, _ := fresh()
	twoIn.AddInput(&transaction.TransactionInput{SourceTXID: twoIn.Inputs[0].SourceTXID, SourceTxOutIndex: 1, UnlockingScript: &script.Script{}})
	plain, sh2 := fresh()
	sh2.MerklePath = path
	noSheet, _ := fresh()
	for _, c := range []struct {
		name string
		obj  []byte
		want error
		why  string
	}{
		{"BEEF V1", bare, ErrObject, "neither"},
		{"two Merkle paths", object(plain, sh2, path, otherHeight()), ErrObject, "BUMP"},
		{"a Merkle path over 64 KiB", object(plain, sh2, wide()), ErrObject, "BUMP"},
		{"a Merkle path and no sheet", object(noSheet, nil, path), ErrObject, "no transaction in it"},
		{"two inputs", object(twoIn, nil), ErrNotCarrier, ""},
	} {
		if _, err := ParseObject(c.obj, 0, HostProfile()); !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v, want %v (%s)", c.name, err, c.want, c.why)
		}
	}
}
