package postage_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/verify"
)

// TestInterestRoundTrip mints a topic interest stamp with the library's own
// minter under InterestParams and checks it at the door it is made out to,
// both whole (Check) and on a held sheet (AddSheet, CheckOn); another door
// refuses it.
func TestInterestRoundTrip(t *testing.T) {
	ctx := context.Background()
	const orig = "postage.test"
	minter, err := wallet.NewCompletedProtoWallet(goldentest.FixedKey())
	if err != nil {
		t.Fatal(err)
	}
	doorKey, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{0x43}, 32))
	awayKey, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{0x44}, 32))
	door, _ := wallet.NewCompletedProtoWallet(doorKey)
	away, _ := wallet.NewCompletedProtoWallet(awayKey)

	var sheetKeyID [16]byte
	copy(sheetKeyID[:], bytes.Repeat([]byte{0x07}, 16))
	params := postage.InterestParams(sheetKeyID, doorKey.PubKey())
	lock, err := carrier.FundingLock(ctx, minter, orig, params)
	if err != nil {
		t.Fatal(err)
	}
	nowhere := chainhash.Hash(bytes.Repeat([]byte{0x01}, 32))
	sheet := transaction.NewTransaction()
	sheet.AddInput(&transaction.TransactionInput{SourceTXID: &nowhere, UnlockingScript: &script.Script{},
		SequenceNumber: transaction.MaxTxInSequenceNum})
	sheet.AddOutput(&transaction.TransactionOutput{Satoshis: 500, LockingScript: lock})
	goldentest.Proven(sheet, 200)

	in := postage.Interest{SheetKeyID: sheetKeyID, NotAfter: 1_900_000_000}
	copy(in.Topic[:], bytes.Repeat([]byte{0x99}, 32))
	copy(in.Identity[:], goldentest.FixedKey().PubKey().Compressed())
	copy(in.Door[:], doorKey.PubKey().Compressed())
	if back, err := postage.ParseInterest(in.Bytes()); err != nil || back != in {
		t.Fatalf("payload does not read back: %v", err)
	}
	car, err := carrier.Mint(ctx, minter, orig, params, in.Bytes(), sheet, 0)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := car.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}
	tr := &goldentest.Tracker{Roots: map[uint32]string{200: sheet.TxID().String()}, Tip: 205}
	p := postage.InterestProfile()

	at := &postage.Verifier{Headers: tr, Policy: postage.Policy{MinValue: 500, To: postage.WalletBinder(door, orig)}}
	s, code, why := at.Check(ctx, proof, p)
	if code != verify.Verified || !s.MadeOut || !bytes.Equal(s.Payload, in.Bytes()) {
		t.Fatalf("at the door: %s (%s)", code, why)
	}
	sheetProof, err := sheet.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}
	held, code, why := at.AddSheet(ctx, sheetProof, p)
	if code != verify.Verified || len(held.Stamps()) != 1 {
		t.Fatalf("AddSheet: %s (%s)", code, why)
	}
	if _, code, why := at.CheckOn(ctx, held, car.Bytes(), p); code != verify.Verified {
		t.Fatalf("CheckOn: %s (%s)", code, why)
	}
	elsewhere := &postage.Verifier{Headers: tr, Policy: postage.Policy{To: postage.WalletBinder(away, orig)}}
	if _, code, _ := elsewhere.Check(ctx, proof, p); code != verify.RefusedUnbound {
		t.Fatalf("at another door: %s, want %s", code, verify.RefusedUnbound)
	}
}
