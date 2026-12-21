package producer_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/producer"
)

// payment is a stand-in payment, distinct per i, and its BEEF.
func payment(t testing.TB, i int) (string, []byte) {
	t.Helper()
	parent := transaction.NewTransaction()
	prev := chainhash.Hash(goldentest.Fill(0x44))
	parent.AddInput(&transaction.TransactionInput{SourceTXID: &prev, UnlockingScript: &script.Script{script.OpTRUE}, SequenceNumber: transaction.MaxTxInSequenceNum})
	parent.AddOutput(&transaction.TransactionOutput{Satoshis: uint64(5000 + i), LockingScript: &script.Script{script.OpTRUE}}) //nolint:gosec // small i
	parent.MerklePath = proofAt(parent.TxID(), 100)
	tx := transaction.NewTransaction()
	tx.AddInput(&transaction.TransactionInput{SourceTXID: parent.TxID(), SourceTransaction: parent, UnlockingScript: &script.Script{script.OpTRUE}, SequenceNumber: transaction.MaxTxInSequenceNum})
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1000, LockingScript: &script.Script{script.OpTRUE}})
	b, err := tx.BEEF()
	if err != nil {
		t.Fatal(err)
	}
	return tx.TxID().String(), b
}

func take(taken map[string]int, mu *sync.Mutex) func(context.Context, string, []byte) error {
	return func(_ context.Context, txid string, _ []byte) error {
		mu.Lock()
		taken[txid]++
		mu.Unlock()
		return nil
	}
}

// Fund commands put payments while the running producer drains: each is
// taken once, whole, and none is lost.
func TestInboxPutWhileDraining(t *testing.T) {
	in := producer.Inbox{Dir: filepath.Join(t.TempDir(), "fund-inbox")}
	const n = 100
	ids, beefs := make([]string, n), make([][]byte, n)
	for i := range n {
		ids[i], beefs[i] = payment(t, i)
	}
	var mu sync.Mutex
	taken := map[string]int{}
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; i < n; i += 4 {
				if err := in.Put(ids[i], beefs[i]); err != nil {
					t.Error(err)
				}
			}
		}(w)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	drain := func() {
		if _, errs := in.Drain(context.Background(), take(taken, &mu)); len(errs) != 0 {
			t.Error(errs)
		}
	}
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		drain()
	}
	drain()
	// The same payment put again after it was taken is not taken twice.
	if err := in.Put(ids[0], beefs[0]); err != nil {
		t.Fatal(err)
	}
	drain()
	if len(taken) != n {
		t.Fatalf("taken %d of %d", len(taken), n)
	}
	for id, c := range taken {
		if c != 1 {
			t.Fatalf("%s taken %d times", id, c)
		}
	}
	if left, _ := in.Pending(); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
}

// A refused payment moves aside with its reason; one that failed for
// another reason stays for the next drain, and is quarantined after
// MaxInboxTries; a name and a BEEF that disagree are refused at Put.
func TestInboxRefusedRetriedQuarantined(t *testing.T) {
	in := producer.Inbox{Dir: t.TempDir(), Unspent: func(context.Context, string, []byte) (bool, error) { return true, nil }}
	bad, _ := payment(t, 1)
	later, _ := payment(t, 2)
	poison, _ := payment(t, 3)
	for i, id := range []string{bad, later, poison} {
		_, b := payment(t, i+1)
		if err := in.Put(id, b); err != nil {
			t.Fatal(err)
		}
	}
	fail := true
	tk := func(_ context.Context, txid string, _ []byte) error {
		switch {
		case txid == bad:
			return fmt.Errorf("does not pay this home: %w", producer.ErrInboxRefused)
		case txid == poison || fail:
			return errors.New("node did not answer")
		}
		return nil
	}
	if n, errs := in.Drain(context.Background(), tk); n != 0 || len(errs) != 3 {
		t.Fatalf("first drain: %d taken, %v", n, errs)
	}
	if _, err := os.Stat(filepath.Join(in.Dir, "refused", bad+".why")); err != nil {
		t.Fatal(err)
	}
	fail = false
	if n, _ := in.Drain(context.Background(), tk); n != 1 {
		t.Fatalf("second drain: %d taken", n)
	}
	for range producer.MaxInboxTries {
		in.Drain(context.Background(), tk)
	}
	if _, err := os.Stat(filepath.Join(in.Dir, "quarantine", poison+".beef")); err != nil {
		t.Fatalf("poison payment not quarantined: %v", err)
	}
	if left, _ := in.Pending(); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
	_, other := payment(t, 9)
	if err := in.Put(bad, other); err == nil {
		t.Fatal("a BEEF that does not carry its txid was put")
	}
	if err := in.Put("not-a-txid", other); err == nil {
		t.Fatal("a name that is not a txid was put")
	}
}

// A run that stopped between the import and recording it leaves the claim:
// the next drain imports it again only when Unspent says so, else it is
// quarantined, and with no Unspent check it is never imported twice.
func TestInboxCrashBetweenImportAndMove(t *testing.T) {
	for _, c := range []struct {
		name    string
		unspent func(context.Context, string, []byte) (bool, error)
		again   int
		aside   bool
	}{
		{"no check", nil, 0, true},
		{"spent since", func(context.Context, string, []byte) (bool, error) { return false, nil }, 0, true},
		{"unspent", func(context.Context, string, []byte) (bool, error) { return true, nil }, 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := producer.Inbox{Dir: t.TempDir(), Unspent: c.unspent}
			id, b := payment(t, 7)
			if err := in.Put(id, b); err != nil {
				t.Fatal(err)
			}
			// The state a run leaves when it stops after the import and
			// before recording it: the claim in taking/.
			if err := os.MkdirAll(filepath.Join(in.Dir, "taking"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(in.Dir, id+".beef"), filepath.Join(in.Dir, "taking", id+".beef")); err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			taken := map[string]int{}
			in.Drain(context.Background(), take(taken, &mu))
			if taken[id] != c.again {
				t.Fatalf("imported again %d times, want %d", taken[id], c.again)
			}
			_, err := os.Stat(filepath.Join(in.Dir, "quarantine", id+".beef"))
			if (err == nil) != c.aside {
				t.Fatalf("quarantined: %v, want %v", err == nil, c.aside)
			}
			if left, _ := os.ReadDir(filepath.Join(in.Dir, "taking")); len(left) != 0 {
				t.Fatalf("claim left in taking/: %d", len(left))
			}
		})
	}
}

// A drain while a spend is in flight does nothing.
func TestInboxBusy(t *testing.T) {
	in := producer.Inbox{Dir: t.TempDir(), Busy: func() bool { return true }}
	id, b := payment(t, 5)
	if err := in.Put(id, b); err != nil {
		t.Fatal(err)
	}
	if n, errs := in.Drain(context.Background(), func(context.Context, string, []byte) error {
		t.Fatal("imported during a spend")
		return nil
	}); n != 0 || len(errs) != 1 || !errors.Is(errs[0], producer.ErrInboxBusy) {
		t.Fatalf("%d %v", n, errs)
	}
}

// A take that failed after it added the payment's outputs, which were spent
// since, is not taken again: a retry needs Unspent's word.
func TestInboxRetryAfterAddNeedsUnspent(t *testing.T) {
	for _, c := range []struct {
		name    string
		unspent func(context.Context, string, []byte) (bool, error)
	}{
		{"no check", nil},
		{"spent since", func(context.Context, string, []byte) (bool, error) { return false, nil }},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := producer.Inbox{Dir: t.TempDir(), Unspent: c.unspent}
			id, b := payment(t, 11)
			if err := in.Put(id, b); err != nil {
				t.Fatal(err)
			}
			credited := 0
			tk := func(context.Context, string, []byte) error {
				credited++                       // the outputs went into the pool...
				return errors.New("save failed") // ...and the run says it failed
			}
			in.Drain(context.Background(), tk)
			in.Drain(context.Background(), tk)
			if credited != 1 {
				t.Fatalf("credited %d times", credited)
			}
			if _, err := os.Stat(filepath.Join(in.Dir, "quarantine", id+".beef")); err != nil {
				t.Fatalf("not quarantined: %v", err)
			}
		})
	}
}

// A drain the caller cancels during a take does not count a try.
func TestInboxCancelIsNotATry(t *testing.T) {
	in := producer.Inbox{Dir: t.TempDir()}
	id, b := payment(t, 12)
	if err := in.Put(id, b); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	in.Drain(ctx, func(ctx context.Context, _ string, _ []byte) error {
		cancel()
		return ctx.Err()
	})
	if _, err := os.Stat(filepath.Join(in.Dir, id+".tries")); err == nil {
		t.Fatal("a cancelled take counted as a try")
	}
	var mu sync.Mutex
	taken := map[string]int{}
	if n, errs := in.Drain(context.Background(), take(taken, &mu)); n != 1 || len(errs) != 0 {
		t.Fatalf("after the cancel: %d taken, %v", n, errs)
	}
}

// A failed import whose try cannot be counted is quarantined, not retried
// for ever.
func TestInboxUncountedTryQuarantines(t *testing.T) {
	in := producer.Inbox{Dir: t.TempDir()}
	id, b := payment(t, 13)
	if err := in.Put(id, b); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(in.Dir, id+".tries"), 0o700); err != nil {
		t.Fatal(err)
	}
	in.Drain(context.Background(), func(context.Context, string, []byte) error { return errors.New("node did not answer") })
	if _, err := os.Stat(filepath.Join(in.Dir, "quarantine", id+".beef")); err != nil {
		t.Fatalf("not quarantined: %v", err)
	}
}
