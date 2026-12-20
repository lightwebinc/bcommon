package wirewallet

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/wallet"
)

func TestCheckURLIsLoopbackOnly(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:3301", "http://localhost:3301", "http://[::1]:3301"} {
		if err := CheckURL(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://192.0.2.10:3301", "http://wallet.example.com", "unix:///tmp/w.sock", "ftp://127.0.0.1"} {
		if err := CheckURL(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// A wallet that answers with a redirect does not get the call's arguments
// sent on.
func TestDialDoesNotFollowRedirects(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		elsewhere.Add(1)
	}))
	defer other.Close()
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+r.URL.Path, code)
		}))
		w, err := Dial("test", srv.URL, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.GetPublicKey(context.Background(), wallet.GetPublicKeyArgs{IdentityKey: true}, "test"); err == nil {
			t.Errorf("%d: a redirect answered the call", code)
		}
		srv.Close()
	}
	if n := elsewhere.Load(); n != 0 {
		t.Fatalf("%d requests followed a redirect", n)
	}
}
