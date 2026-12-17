package carrier

import (
	"bytes"
	"context"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/pushdrop"
)

// Funding made out to one reader: FundingLock locks under Params.Funding,
// the reader alone recomputes that key, Mint and MintOnce spend it byte for
// byte as the SDK path does, the record output stays under the anyone
// derivation every reader checks, and Sweep spends it.
func TestFundingNamed(t *testing.T) {
	ctx := context.Background()
	w, err := wallet.NewCompletedProtoWallet(goldentest.FixedKey())
	if err != nil {
		t.Fatal(err)
	}
	rk, _ := ec.PrivateKeyFromBytes(append(make([]byte, 31), 7))
	reader, _ := wallet.NewCompletedProtoWallet(rk)
	owner := goldentest.FixedKey().PubKey()

	rec := pushdrop.Derivation{Protocol: wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: "carrier named"}, KeyID: "1"}
	fd := rec
	fd.KeyID = "fund"
	fd.Counterparty = rk.PubKey()
	p := Params{Derivation: rec, Funding: &fd, FundingTag: []byte("fund"),
		ValidatePayload: func([]byte) error { return nil }}
	if p.FundingDerivation().Counterparty == nil || (Params{Derivation: rec}).FundingDerivation().Counterparty != nil {
		t.Fatal("FundingDerivation")
	}

	lock, err := FundingLock(ctx, w, "test", p)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := DecodeFunding(lock, p.FundingTag)
	if !ok {
		t.Fatal("named funding does not decode as funding")
	}
	want, err := fd.ReaderLockingKey(ctx, reader, "test", owner)
	if err != nil || !want.IsEqual(key) {
		t.Fatalf("the reader does not recompute the funding key: %v", err)
	}
	unnamed, _ := FundingLock(ctx, w, "test", Params{Derivation: rec, FundingTag: []byte("fund")})
	if bytes.Equal(*unnamed, *lock) {
		t.Fatal("named funding locks as the unnamed does")
	}

	funding := transaction.NewTransaction()
	for _, sats := range []uint64{1000, 5000} {
		funding.AddOutput(&transaction.TransactionOutput{Satoshis: sats, LockingScript: lock})
	}
	payload := bytes.Repeat([]byte{3}, 300)
	tx, err := Mint(ctx, w, "test", p, payload, funding, 1)
	if err != nil {
		t.Fatal(err)
	}
	// The reference: the SDK's lock under the record derivation, its
	// unlocker under the funding derivation.
	rl, _ := rec.Lock(ctx, w, "test", [][]byte{payload}, true)
	ref := transaction.NewTransaction()
	ref.LockTime = LockTime
	ref.AddInputFromTx(funding, 1, fd.Unlocker(ctx, w, "test"))
	ref.Inputs[0].SequenceNumber = Sequence
	ref.AddOutput(&transaction.TransactionOutput{Satoshis: 5000, LockingScript: rl})
	if err := ref.Sign(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tx.Bytes(), ref.Bytes()) {
		t.Fatal("Mint differs from the SDK path under a named funding derivation")
	}
	o, err := MintOnce(ctx, w, "test", p, payload[:10], payload[10:200], payload[200:], funding, 1)
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := o.AppendTx(nil); !bytes.Equal(raw, tx.Bytes()) {
		t.Fatal("MintOnce differs from Mint under a named funding derivation")
	}
	spends := func(name string, tx *transaction.Transaction, i int, prev *transaction.TransactionOutput) {
		t.Helper()
		if err := interpreter.NewEngine().Execute(interpreter.WithTx(tx, i, prev), interpreter.WithForkID(),
			interpreter.WithAfterGenesis(), interpreter.WithAfterChronicle()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	spends("carrier", tx, 0, funding.Outputs[1])

	c, err := Decode(tx, func(b []byte) (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(p, owner.Compressed()); err != nil {
		t.Fatalf("the record output is not checkable by any reader: %v", err)
	}

	sw, err := SweepAt(ctx, w, "test", p, funding, []uint32{0, 1}, nil, 0, nil, lock, mint.Fees{SatPerByte: 1, Floor: 20})
	if err != nil {
		t.Fatal(err)
	}
	spends("sweep 0", sw, 0, funding.Outputs[0])
	spends("sweep 1", sw, 1, funding.Outputs[1])
	if !bytes.Equal(*sw.Outputs[0].LockingScript, *lock) {
		t.Fatal("the tombstone is not under the funding derivation")
	}
}
