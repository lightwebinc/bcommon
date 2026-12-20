package producer_test

import (
	"errors"
	"sync"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/producer"
)

// Every use of a kept transaction gets the same object, rebuilt once; a
// proof collected during the run reaches every later use, and the copy
// already handed out is not written; a failed load is not remembered.
func TestKeptHandsOutOneCopy(t *testing.T) {
	parent := coinFor(&script.Script{script.OpTRUE}, 10, 0x71)
	tx := transaction.NewTransaction()
	tx.AddInputFromTx(parent, 0, nil)
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 9, LockingScript: &script.Script{script.OpTRUE}})
	beef, err := funding.KeepBEEF(tx, nil)
	if err != nil {
		t.Fatal(err)
	}
	id := tx.TxID().String()
	loads, fail := 0, true
	k := &producer.Kept{Load: func(txid string) (*transaction.Transaction, error) {
		loads++
		if fail {
			return nil, errors.New("state unreadable")
		}
		if txid != id {
			return nil, errors.New(txid + " is not kept")
		}
		return funding.Rebuild(tx.Hex(), "", beef)
	}}

	if _, err := k.Tx(id); err == nil || err.Error() != "state unreadable" {
		t.Fatalf("a failed load: %v", err)
	}
	fail = false
	a, err := k.Tx(id)
	if err != nil {
		t.Fatal(err)
	}
	b, err := k.Tx(id)
	if err != nil || a != b || loads != 2 {
		t.Fatalf("two copies, or a load per use: same %v, loads %d, %v", a == b, loads, err)
	}
	if _, err := k.Tx("other"); err == nil || err.Error() != "other is not kept" {
		t.Fatalf("the loader's own refusal: %v", err)
	}

	mp := proofAt(tx.TxID(), 95)
	k.Prove(id, mp)
	if a.MerklePath != nil {
		t.Fatal("Prove wrote the copy already handed out")
	}
	c, err := k.Tx(id)
	if err != nil || c.MerklePath != mp || c.TxID().String() != id || loads != 3 {
		t.Fatalf("the proof did not reach the next use: proof %v, loads %d, %v", c.MerklePath == mp, loads, err)
	}
	if d, _ := k.Tx(id); d != c {
		t.Fatal("two copies after the proof")
	}
	k.Prove("never loaded", mp) // nothing to reach, and no load
	if loads != 3 {
		t.Fatalf("Prove loaded something: %d loads", loads)
	}

	var none *producer.Kept
	none.Prove(id, mp)
	if _, err := none.Tx(id); err == nil {
		t.Fatal("a nil Kept answered")
	}
	if _, err := (&producer.Kept{}).Tx(id); err == nil {
		t.Fatal("a Kept with no loader answered")
	}
	nilTx := &producer.Kept{Load: func(string) (*transaction.Transaction, error) { return nil, nil }}
	if _, err := nilTx.Tx(id); err == nil {
		t.Fatal("a loader answering nothing was taken for a transaction")
	}
}

// Kept is asked by several spends at once (an application's tree kinds
// each spend under a lock of their own), and proofs land while copies are
// read: every caller gets the one copy until a proof, every copy ends
// proven, and the race detector finds no unguarded access, in Kept or in a
// copy handed out.
func TestKeptConcurrent(t *testing.T) {
	var txs []*transaction.Transaction
	byID := map[string][2]string{}
	for i := range 8 {
		parent := coinFor(&script.Script{script.OpTRUE}, 10, byte(0x40+i))
		tx := transaction.NewTransaction()
		tx.AddInputFromTx(parent, 0, nil)
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: 9, LockingScript: &script.Script{script.OpTRUE}})
		beef, err := funding.KeepBEEF(tx, nil)
		if err != nil {
			t.Fatal(err)
		}
		txs = append(txs, tx)
		byID[tx.TxID().String()] = [2]string{tx.Hex(), beef}
	}
	k := &producer.Kept{Load: func(txid string) (*transaction.Transaction, error) {
		b, ok := byID[txid]
		if !ok {
			return nil, errors.New("not mine")
		}
		return funding.Rebuild(b[0], "", b[1])
	}}
	// Every caller first takes every copy: one copy each.
	got := make([][]*transaction.Transaction, 16)
	var wg sync.WaitGroup
	for g := range got {
		wg.Go(func() {
			for _, tx := range txs {
				c, err := k.Tx(tx.TxID().String())
				if err != nil {
					t.Error(err)
					return
				}
				got[g] = append(got[g], c)
			}
		})
	}
	wg.Wait()
	for g := range got {
		for i := range got[g] {
			if got[g][i] != got[0][i] {
				t.Fatalf("caller %d got another copy of transaction %d", g, i)
			}
		}
	}
	// Then readers walk the copies they hold, and ask again, while the
	// proofs land.
	for g := range 8 {
		wg.Go(func() {
			for i, tx := range txs {
				held := got[g][i]
				_ = held.MerklePath
				_ = held.Hex()
				c, err := k.Tx(tx.TxID().String())
				if err != nil {
					t.Error(err)
					return
				}
				_ = c.MerklePath
				_ = c.TxID()
			}
		})
	}
	for _, tx := range txs {
		wg.Go(func() { k.Prove(tx.TxID().String(), proofAt(tx.TxID(), 95)) })
	}
	wg.Wait()
	for i, tx := range txs {
		c, err := k.Tx(tx.TxID().String())
		if err != nil || c.MerklePath == nil || got[0][i].MerklePath != nil {
			t.Fatalf("transaction %d: proven %v, held copy written %v, %v", i, c != nil && c.MerklePath != nil, got[0][i].MerklePath != nil, err)
		}
	}
}
