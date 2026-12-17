package headers

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
)

// The default answer is as it always was: a height the source holds no
// header at is (false, nil) from one upstream call, whatever its tip.
// Reached is the caller's own, separate asking: one tip call.
func TestReachedIsASeparateAsking(t *testing.T) {
	var roots, tips atomic.Int32
	srv := serve(t, map[string]func(w http.ResponseWriter){
		"/v1/root/101": func(w http.ResponseWriter) {
			roots.Add(1)
			w.WriteHeader(http.StatusNotFound)
		},
		"/v1/tip": func(w http.ResponseWriter) {
			tips.Add(1)
			_, _ = w.Write([]byte(`{"height":100,"hash":"` + strings.Repeat("00", 32) + `"}`))
		},
	})
	c := New(srv.URL)
	root, _ := chainhash.NewHashFromHex(strings.Repeat("ab", 32))
	if ok, err := c.IsValidRootForHeight(context.Background(), root, 101); ok || err != nil {
		t.Fatalf("a height above the tip: (%v, %v), want (false, nil) as before", ok, err)
	}
	if roots.Load() != 1 || tips.Load() != 0 {
		t.Fatalf("the default asking made %d root and %d tip calls, want 1 and 0", roots.Load(), tips.Load())
	}
	for height, want := range map[uint32]bool{99: true, 100: true, 101: false} {
		tips.Store(0)
		got, err := Reached(context.Background(), c, height)
		if err != nil || got != want {
			t.Fatalf("Reached(%d) with the tip at 100: (%v, %v), want %v", height, got, err, want)
		}
		if roots.Load() != 1 || tips.Load() != 1 {
			t.Fatalf("Reached made %d tip calls and %d more root calls, want 1 and 0", tips.Load(), roots.Load()-1)
		}
	}
	// A source that does not give its tip: nothing is known.
	noTip := serve(t, map[string]func(w http.ResponseWriter){})
	if got, err := Reached(context.Background(), New(noTip.URL), 101); got || err == nil {
		t.Fatalf("no tip: (%v, %v), want an error", got, err)
	}
}
