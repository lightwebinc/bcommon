package pushdrop_test

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/pushdrop"
)

func keyWallet(t *testing.T, b byte) (*wallet.CompletedProtoWallet, *ec.PublicKey) {
	t.Helper()
	k, _ := ec.PrivateKeyFromBytes(append(make([]byte, 31), b))
	w, err := wallet.NewCompletedProtoWallet(k)
	if err != nil {
		t.Fatal(err)
	}
	return w, k.PubKey()
}

// A derivation naming a counterparty locks to a key that counterparty, and
// no one else, recomputes; the anyone path refuses to answer for it; the
// unlocker spends it; and it differs from the same derivation unnamed.
func TestNamedCounterparty(t *testing.T) {
	ctx := context.Background()
	owner := newWallet(t)
	ownerID, _ := owner.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, originator)
	reader, readerID := keyWallet(t, 7)
	stranger, strangerID := keyWallet(t, 9)

	named := sample
	named.Counterparty = readerID
	lock, err := named.Lock(ctx, owner, originator, [][]byte{tag}, false)
	if err != nil {
		t.Fatal(err)
	}
	locked := pushdrop.Loose(lock)
	if locked == nil {
		t.Fatal("named lock does not decode")
	}
	got, err := named.ReaderLockingKey(ctx, reader, originator, ownerID.PublicKey)
	if err != nil || !got.IsEqual(locked.LockingPublicKey) {
		t.Fatalf("the reader does not recompute the lock: %v", err)
	}
	if _, err := named.ExpectedLockingKey(ownerID.PublicKey); !errors.Is(err, pushdrop.ErrNamed) {
		t.Fatalf("ExpectedLockingKey on a named derivation: %v", err)
	}
	if _, err := named.ReaderLockingKey(ctx, stranger, originator, ownerID.PublicKey); !errors.Is(err, pushdrop.ErrNotCounterparty) {
		t.Fatalf("a stranger's wallet: %v", err)
	}
	// The stranger named in its own derivation derives another key.
	other := sample
	other.Counterparty = strangerID
	if k, err := other.ReaderLockingKey(ctx, stranger, originator, ownerID.PublicKey); err != nil || k.IsEqual(locked.LockingPublicKey) {
		t.Fatalf("another counterparty's key equals the reader's: %v", err)
	}
	// Another owner, same reader: another key.
	if k, err := named.ReaderLockingKey(ctx, reader, originator, strangerID); err != nil || k.IsEqual(locked.LockingPublicKey) {
		t.Fatalf("another owner's key equals this owner's: %v", err)
	}
	anyone, _ := sample.ExpectedLockingKey(ownerID.PublicKey)
	if anyone.IsEqual(locked.LockingPublicKey) {
		t.Fatal("the named key equals the anyone key")
	}
	if _, err := sample.ReaderLockingKey(ctx, reader, originator, ownerID.PublicKey); err == nil {
		t.Fatal("ReaderLockingKey answered for an unnamed derivation")
	}
	if sample.Party().Type != wallet.CounterpartyTypeAnyone || named.Party().Type != wallet.CounterpartyTypeOther {
		t.Fatal("Party")
	}

	// The owner's unlocker spends it; the unnamed one does not.
	for _, tc := range []struct {
		name string
		d    pushdrop.Derivation
		ok   bool
	}{{"named", named, true}, {"unnamed", sample, false}, {"other counterparty", other, false}} {
		parent := transaction.NewTransaction()
		parent.AddOutput(&transaction.TransactionOutput{Satoshis: 1000, LockingScript: lock})
		tx := transaction.NewTransaction()
		if err := tx.AddInputFrom(parent.TxID().String(), 0, hex.EncodeToString(*lock), 1000, tc.d.Unlocker(ctx, owner, originator)); err != nil {
			t.Fatal(err)
		}
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: 900, LockingScript: lock})
		if err := tx.Sign(); err != nil {
			t.Fatal(err)
		}
		err := interpreter.NewEngine().Execute(interpreter.WithTx(tx, 0, parent.Outputs[0]),
			interpreter.WithForkID(), interpreter.WithAfterGenesis(), interpreter.WithAfterChronicle())
		if (err == nil) != tc.ok {
			t.Errorf("%s: interpreter says %v", tc.name, err)
		}
	}

	// LockOne signs under the named key too.
	one, err := named.LockOne(ctx, owner, originator, []byte("two or more"))
	if err != nil {
		t.Fatal(err)
	}
	if d := pushdrop.Loose(one); d == nil || !d.LockingPublicKey.IsEqual(locked.LockingPublicKey) {
		t.Fatal("LockOne under a named derivation locks elsewhere")
	}
}
