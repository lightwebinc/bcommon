package producer_test

import (
	"context"
	"strings"
	"testing"
)

// A leg that took a transaction but gave no verdict inside its bound has it
// in flight: Settle (Async) is not an error, says so, and leaves the proof
// or the refusal to be collected later.
func TestSettleUnresolvedIsInFlight(t *testing.T) {
	ctx := context.Background()
	l := newTestChain(t)
	l.verdict = "SENT_TO_NETWORK"
	pool := poolIn(t)
	own := signerOf(t, newKey(t))
	fund(t, pool, own, 5000, 0x71)
	n := &notes{}
	p := payerFor(l, pool, own, n)
	p.Async = true
	tx := paymentFrom(t, p, own)
	if _, _, err := p.Settle(ctx, "payment", tx); err != nil {
		t.Fatalf("no verdict: %v", err)
	}
	if !strings.Contains(n.String(), "no network verdict yet") {
		t.Fatalf("notes:\n%s", n)
	}
}

// A funding tree the leg holds with no verdict is adopted unmined, as one
// accepted is: its change held Unproven, its fee coin not given back.
func TestSpendAdoptsAnUnresolvedTree(t *testing.T) {
	tr, l, st, n := treesFor(t)
	l.verdict = "SENT_TO_NETWORK"
	tr.Payer.Async = true
	tree, _, err := tr.Spend(context.Background(), 2)
	if err != nil {
		t.Fatalf("%v\n%s", err, n)
	}
	if st.adopted != 1 || st.cur.Txid != tree.TxID().String() {
		t.Fatalf("adopted %d", st.adopted)
	}
	tr.Payer.GiveBack()
	held := tr.Payer.Pool.Outputs()
	if len(held) != 1 || held[0].TxID != tree.TxID().String() || !held[0].Unproven {
		t.Fatalf("pool: %+v", held)
	}
}
