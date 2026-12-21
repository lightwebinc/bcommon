package producer_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/lightwebinc/bcommon/producer"
)

func txidOf(i int) string { return fmt.Sprintf("%064x", i+1) }

// Fund commands put payments while the running producer drains: each is
// taken once, whole, and none is lost.
func TestInboxPutWhileDraining(t *testing.T) {
	in := producer.Inbox{Dir: filepath.Join(t.TempDir(), "fund-inbox")}
	const n = 200
	var mu sync.Mutex
	taken := map[string]int{}
	take := func(_ context.Context, txid string, beef []byte) error {
		if string(beef) != "beef:"+txid {
			return fmt.Errorf("partial or wrong payment %q", beef)
		}
		mu.Lock()
		taken[txid]++
		mu.Unlock()
		return nil
	}
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; i < n; i += 4 {
				if err := in.Put(txidOf(i), []byte("beef:"+txidOf(i))); err != nil {
					t.Error(err)
				}
			}
		}(w)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	drain := func() {
		if _, errs := in.Drain(context.Background(), take); len(errs) != 0 {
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
// another reason stays for the next drain.
func TestInboxRefusedAndRetried(t *testing.T) {
	in := producer.Inbox{Dir: t.TempDir()}
	bad, later := txidOf(1), txidOf(2)
	for _, id := range []string{bad, later} {
		if err := in.Put(id, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	fail := true
	take := func(_ context.Context, txid string, _ []byte) error {
		if txid == bad {
			return fmt.Errorf("does not pay this home: %w", producer.ErrInboxRefused)
		}
		if fail {
			return errors.New("node did not answer")
		}
		return nil
	}
	if n, errs := in.Drain(context.Background(), take); n != 0 || len(errs) != 2 {
		t.Fatalf("first drain: %d taken, %v", n, errs)
	}
	if _, err := os.Stat(filepath.Join(in.Dir, "refused", bad+".why")); err != nil {
		t.Fatal(err)
	}
	if left, _ := in.Pending(); len(left) != 1 || left[0] != later {
		t.Fatalf("pending %v, want only %s", left, later)
	}
	fail = false
	if n, errs := in.Drain(context.Background(), take); n != 1 || len(errs) != 0 {
		t.Fatalf("second drain: %d taken, %v", n, errs)
	}
	if err := in.Put("not-a-txid", []byte("x")); err == nil {
		t.Fatal("a name that is not a txid was put")
	}
}
