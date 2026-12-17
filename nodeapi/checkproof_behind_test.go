package nodeapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/headers"
)

// A header source below the proof's height gives no verdict: CheckProof
// passes its error on and does not call the proof refused. The same source
// past that height, holding another root, refuses it.
func TestCheckProofTellsBehindFromRefused(t *testing.T) {
	txid := strings.Repeat("21", 32)
	h, err := chainhash.NewHashFromHex(txid)
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	// A block of one transaction: the root is the txid.
	mp := transaction.NewMerklePath(101, [][]*transaction.PathElement{{{Offset: 0, Hash: h, Txid: &yes}}})

	source := func(tip uint32, root string) *headers.Client {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/v1/tip":
				_, _ = fmt.Fprintf(w, `{"height":%d}`, tip)
			case r.URL.Path == "/v1/root/101" && root != "":
				_, _ = fmt.Fprintf(w, `{"height":101,"merkleRoot":%q}`, root)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)
		return headers.New(srv.URL)
	}

	err = CheckProof(context.Background(), mp, txid, source(100, ""))
	if !errors.Is(err, headers.ErrNotReached) || errors.Is(err, ErrProofRefused) {
		t.Fatalf("headers below the proof's height: %v, want ErrNotReached and no refusal", err)
	}
	if err := CheckProof(context.Background(), mp, txid, source(101, strings.Repeat("ab", 32))); !errors.Is(err, ErrProofRefused) {
		t.Fatalf("headers holding another root: %v, want ErrProofRefused", err)
	}
	if err := CheckProof(context.Background(), mp, txid, source(101, "")); !errors.Is(err, ErrProofRefused) {
		t.Fatalf("headers past the height with no header there: %v, want ErrProofRefused", err)
	}
	if err := CheckProof(context.Background(), mp, txid, source(101, txid)); err != nil {
		t.Fatalf("headers holding the proof's root: %v", err)
	}
}
