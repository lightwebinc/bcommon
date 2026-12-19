package testchain_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/bsv-blockchain/go-sdk/block"
	"github.com/bsv-blockchain/go-sdk/chainhash"

	"github.com/lightwebinc/bcommon/headers"
)

// ctHeader is go-chaintracks' BlockHeader (chaintracks/types.go, v1.4.9),
// which its HTTP client decodes every header answer into: the go-sdk
// header's fields, with the height and hash beside them.
type ctHeader struct {
	*block.Header
	Height uint32         `json:"height"`
	Hash   chainhash.Hash `json:"hash"`
}

func getJSON(t *testing.T, url string, out any) int {
	t.Helper()
	resp, err := http.Get(url) //nolint:gosec,noctx // a test server's URL
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if out != nil && resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("%s: %v", url, err)
		}
	}
	return resp.StatusCode
}

// The chain is a chaintracks v2 service, as a wallet-toolbox wallet on
// tstn reads it: the tip and each header carry their six fields, whose
// hash is the hash answered, the headers above the start chain, and a
// mined transaction's root is in its block's header.
func TestChaintracksServesTheChainsHeaders(t *testing.T) {
	r := newRig(t)
	c := r.chain
	tx := r.coin()
	if err := c.Send(tx); err != nil {
		t.Fatal(err)
	}
	mp, mined, ok := c.Proof(tx.TxID().String())
	if !ok {
		t.Fatal("not mined")
	}
	root, err := mp.ComputeRoot(tx.TxID())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(c)
	defer srv.Close()

	for _, base := range []string{srv.URL + "/chaintracks/v2", srv.URL + "/arcade/chaintracks/v2"} {
		var tip ctHeader
		if code := getJSON(t, base+"/tip", &tip); code != http.StatusOK {
			t.Fatalf("%s/tip: %d", base, code)
		}
		if tip.Height != c.Height() || tip.Height != mined || tip.Hash != tip.Header.Hash() {
			t.Fatalf("tip %d %s (fields hash to %s), chain at %d", tip.Height, tip.Hash, tip.Header.Hash(), c.Height())
		}
		if tip.MerkleRoot != *root {
			t.Fatalf("tip root %s, the proof computes %s", tip.MerkleRoot, root)
		}
		var prev ctHeader
		if code := getJSON(t, base+"/header/height/"+strconv.Itoa(int(mined-1)), &prev); code != http.StatusOK {
			t.Fatalf("header %d: %d", mined-1, code)
		}
		if tip.PrevHash != prev.Hash || prev.Hash != prev.Header.Hash() {
			t.Fatalf("tip names %s before it; the header below is %s", tip.PrevHash, prev.Hash)
		}
		var byHash ctHeader
		if code := getJSON(t, base+"/header/hash/"+prev.Hash.String(), &byHash); code != http.StatusOK || byHash.Height != mined-1 {
			t.Fatalf("header by hash: %d, height %d", code, byHash.Height)
		}
		// An empty block at or below the start has a header too, naming none.
		var low ctHeader
		if code := getJSON(t, base+"/header/height/10", &low); code != http.StatusOK || low.Hash != low.Header.Hash() || low.PrevHash != (chainhash.Hash{}) {
			t.Fatalf("header 10: %d %+v", code, low)
		}
		var height struct{ Height uint32 }
		if code := getJSON(t, base+"/height", &height); code != http.StatusOK || height.Height != mined {
			t.Fatalf("height: %d %d", code, height.Height)
		}
		for path, want := range map[string]int{
			"/header/height/" + strconv.Itoa(int(mined+1)): http.StatusNotFound,
			"/header/height/x":                          http.StatusBadRequest,
			"/header/hash/" + chainhash.Hash{}.String(): http.StatusNotFound,
			"/header/hash/00":                           http.StatusBadRequest,
			"/network":                                  http.StatusNotFound,
		} {
			if code := getJSON(t, base+path, nil); code != want {
				t.Fatalf("%s: %d, want %d", path, code, want)
			}
		}
	}

	// One hash per block on every route.
	var native struct{ Hash string }
	getJSON(t, srv.URL+"/v1/tip", &native)
	var st struct {
		BlockHash string `json:"blockHash"`
	}
	getJSON(t, srv.URL+"/arcade/tx/"+tx.TxID().String(), &st)
	var tip ctHeader
	getJSON(t, srv.URL+"/chaintracks/v2/tip", &tip)
	if native.Hash != tip.Hash.String() || st.BlockHash != tip.Hash.String() {
		t.Fatalf("tip hash %s, /v1/tip %s, arcade %s", tip.Hash, native.Hash, st.BlockHash)
	}
}

// bcommon's own chaintracks reader takes the chain's answers: each header
// passes its proof of work, and a mined root is valid at its height.
func TestChaintracksPassesTheHeadersClient(t *testing.T) {
	r := newRig(t)
	c := r.chain
	tx := r.coin()
	if err := c.Send(tx); err != nil {
		t.Fatal(err)
	}
	mp, mined, _ := c.Proof(tx.TxID().String())
	root, err := mp.ComputeRoot(tx.TxID())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(c)
	defer srv.Close()
	hc := headers.New("chaintracks:" + srv.URL + "/chaintracks/v2")
	hc.Network = headers.Regtest
	ctx := context.Background()
	if tip, err := hc.CurrentHeight(ctx); err != nil || tip != mined {
		t.Fatalf("tip %d, %v", tip, err)
	}
	if ok, err := hc.IsValidRootForHeight(ctx, root, mined); err != nil || !ok {
		t.Fatalf("root at %d: %v, %v", mined, ok, err)
	}
	if ok, err := hc.IsValidRootForHeight(ctx, root, mined-1); err != nil || ok {
		t.Fatalf("root at %d: %v, %v", mined-1, ok, err)
	}
}

// The headers are the same every run, so a journal replayed into a new
// chain answers the hashes a wallet already holds.
func TestHeadersAreTheSameEveryRun(t *testing.T) {
	a, b := newRig(t), newRig(t)
	for _, h := range []uint32{1, start, start + 1, a.chain.Height()} {
		sa, sb := httptest.NewServer(a.chain), httptest.NewServer(b.chain)
		var ha, hb ctHeader
		getJSON(t, sa.URL+"/chaintracks/v2/header/height/"+strconv.Itoa(int(h)), &ha)
		getJSON(t, sb.URL+"/chaintracks/v2/header/height/"+strconv.Itoa(int(h)), &hb)
		sa.Close()
		sb.Close()
		if ha.Hash != hb.Hash || ha.Hash == (chainhash.Hash{}) {
			t.Fatalf("height %d: %s and %s", h, ha.Hash, hb.Hash)
		}
	}
}

// An offset past the tip is not found, and a malformed one is refused:
// neither reaches a height below zero (which once recursed through four
// billion headers and ended the process).
func TestBlocksOffsetPastTheTip(t *testing.T) {
	r := newRig(t)
	srv := httptest.NewServer(r.chain)
	defer srv.Close()
	for q, want := range map[string]int{"0": 200, "100000": 404, "4294967295": 404, "x": 400} {
		if code := getJSON(t, srv.URL+"/api/v1/blocks?offset="+q, &map[string]any{}); code != want {
			t.Fatalf("offset %s: %d, want %d", q, code, want)
		}
	}
}

// A hash a client kept is known to a chain started afresh, before any
// route has asked for its height: an empty block below the start height
// included.
func TestKeptHashKnownAfterRestart(t *testing.T) {
	a, b := newRig(t), newRig(t)
	sa := httptest.NewServer(a.chain)
	var ha ctHeader
	getJSON(t, sa.URL+"/chaintracks/v2/header/height/1", &ha)
	sa.Close()
	sb := httptest.NewServer(b.chain)
	defer sb.Close()
	var hb ctHeader
	if code := getJSON(t, sb.URL+"/chaintracks/v2/header/hash/"+ha.Hash.String(), &hb); code != 200 || hb.Height != 1 {
		t.Fatalf("%d, height %d", code, hb.Height)
	}
}
