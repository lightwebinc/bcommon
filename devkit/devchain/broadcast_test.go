package devchain

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"

	"github.com/lightwebinc/bcommon/testchain"
)

// A transaction a wallet sent through the chain's broadcaster is in the
// journal once, as the same transaction sent by RPC, so a restarted chain
// holds what the wallet spent.
func TestTheJournalKeepsBroadcasts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	c1 := testchain.New(700)
	j1, err := Journaled(c1, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	// A coin of the chain's own (by RPC, so the replay mines it too).
	key, _ := ec.PrivateKeyFromBytes([]byte(strings.Repeat("\x42", 32)))
	addr, err := script.NewAddressFromPublicKey(key.PubKey(), false)
	if err != nil {
		t.Fatal(err)
	}
	if out := rpc(t, j1, `{"id":1,"method":"generatetoaddress","params":[101,"`+addr.AddressString+`"]}`); !strings.Contains(out, `"error":null`) {
		t.Fatal(out)
	}
	// The oldest coinbase, the one mature at this tip.
	cbid, low := "", ^uint32(0)
	for _, id := range c1.Txids() {
		if _, h, ok := c1.Proof(id); ok && h < low {
			cbid, low = id, h
		}
	}
	cb := c1.Tx(cbid)
	src, _ := chainhash.NewHashFromHex(cbid)
	tx := transaction.NewTransaction()
	tx.AddInput(&transaction.TransactionInput{SourceTXID: src, SourceTxOutIndex: 0, SequenceNumber: 0xffffffff, UnlockingScript: &script.Script{}})
	tx.Inputs[0].SetSourceTxOutput(cb.Outputs[0])
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: cb.Outputs[0].Satoshis - 100, LockingScript: cb.Outputs[0].LockingScript})
	unlock, err := p2pkh.Unlock(key, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx.Inputs[0].UnlockingScriptTemplate = unlock
	if err := tx.Sign(); err != nil {
		t.Fatal(err)
	}
	ef, err := tx.EF()
	if err != nil {
		t.Fatal(err)
	}
	id := tx.TxID().String()

	for range 2 { // the second POST is of a transaction the chain holds
		rec := httptest.NewRecorder()
		j1.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/arcade/tx", bytes.NewReader(ef)))
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "REJECTED") {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
	}
	// A body the broadcaster refuses is not journaled.
	rec := httptest.NewRecorder()
	j1.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/arcade/tx", strings.NewReader("not a transaction")))
	if rec.Code == http.StatusOK {
		t.Fatalf("a malformed body was accepted: %s", rec.Body)
	}
	raw, _ := os.ReadFile(path)
	if n := strings.Count(string(raw), "\n"); n != 2 || !strings.Contains(string(raw), `"sendrawtransaction"`) {
		t.Fatalf("journal:\n%s", raw)
	}

	c2 := testchain.New(700)
	j2, err := Journaled(c2, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	j2.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/arcade/tx/"+id, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("after a restart the chain does not hold %s: %d %s", id, rec.Code, rec.Body)
	}
}
