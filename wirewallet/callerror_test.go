package wirewallet

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/wallet"
)

type refusingWallet struct{ wallet.Interface }

func (refusingWallet) GetPublicKey(context.Context, wallet.GetPublicKeyArgs, string) (*wallet.GetPublicKeyResult, error) {
	return nil, errors.New("spend over the wallet's daily limit")
}

func (refusingWallet) CreateAction(context.Context, wallet.CreateActionArgs, string) (*wallet.CreateActionResult, error) {
	return nil, errors.New("broadcast failed after signing")
}

// A spending call's failure may come after the wallet spent: it is a 5xx,
// never the wallet's error frame, which a gate in front would refund.
func TestServeSpendFailureIsNotAWalletAnswer(t *testing.T) {
	srv := httptest.NewServer(Serve(refusingWallet{}))
	defer srv.Close()
	w, err := Dial("test", srv.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.CreateAction(context.Background(), wallet.CreateActionArgs{Description: "test spend"}, "test")
	var ce *CallError
	var we *wallet.Error
	if !errors.As(err, &ce) || ce.Status != http.StatusBadGateway || errors.As(err, &we) {
		t.Fatalf("want a 502 CallError, got %v", err)
	}
	if !strings.Contains(ce.Reason, "broadcast failed") {
		t.Fatalf("reason %q", ce.Reason)
	}
}

func identity(t *testing.T, url string) error {
	t.Helper()
	w, err := Dial("test", url, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.GetPublicKey(context.Background(), wallet.GetPublicKeyArgs{IdentityKey: true}, "test")
	return err
}

// The wallet's own refusal reaches the caller in its words, as the wire's
// error frame, not as a bare status.
func TestServeCarriesTheWalletsRefusal(t *testing.T) {
	srv := httptest.NewServer(Serve(refusingWallet{}))
	defer srv.Close()
	err := identity(t, srv.URL)
	if err == nil || !strings.Contains(err.Error(), "daily limit") {
		t.Fatalf("want the wallet's reason, got %v", err)
	}
	var ce *CallError
	if errors.As(err, &ce) {
		t.Fatalf("the wallet's answer came back as an HTTP status: %v", err)
	}
}

// A request the server cannot read is a 400 with its reason.
func TestServeBadRequestIsReasoned(t *testing.T) {
	srv := httptest.NewServer(Serve(refusingWallet{}))
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/createAction", "application/octet-stream", strings.NewReader("\xff\xff"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("undecodable arguments: %d, want 400", resp.StatusCode)
	}
}

// A status other than 200 keeps its body's reason, and its class.
func TestDialKeepsTheReason(t *testing.T) {
	for _, c := range []struct {
		status      int
		body        string
		policy, bad bool
	}{
		{http.StatusForbidden, "wallet gate: refused: not granted", true, false},
		{http.StatusUnauthorized, "wallet gate: refused: unauthenticated", true, false},
		{http.StatusBadRequest, "wallet gate: refused: arguments", false, true},
		{http.StatusServiceUnavailable, "wallet gate: the call could not be recorded", false, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, c.body, c.status)
		}))
		err := identity(t, srv.URL)
		srv.Close()
		var ce *CallError
		if !errors.As(err, &ce) || ce.Status != c.status || ce.Reason != c.body || ce.Call != "getPublicKey" {
			t.Errorf("%d: got %v", c.status, err)
			continue
		}
		if errors.Is(err, ErrPolicy) != c.policy || errors.Is(err, ErrBadRequest) != c.bad {
			t.Errorf("%d: policy %v bad %v", c.status, errors.Is(err, ErrPolicy), errors.Is(err, ErrBadRequest))
		}
	}
}
