package producer_test

import (
	"context"
	"errors"
	"testing"

	"github.com/lightwebinc/bcommon/producer"
	"github.com/lightwebinc/bcommon/publish"
)

// A leg that took a transaction but gave no verdict inside its bound has
// not sent it: Settle says so, distinctly, and the coin it spends stays out
// of the pool, since the transaction may still mine.
func TestSettleUnresolvedIsNotSent(t *testing.T) {
	ctx := context.Background()
	l := newTestChain(t)
	l.verdict = "SENT_TO_NETWORK"
	pool := poolIn(t)
	own := signerOf(t, newKey(t))
	fund(t, pool, own, 5000, 0x71)
	p := payerFor(l, pool, own, &notes{})
	p.Async = true
	tx := paymentFrom(t, p, own)
	_, _, err := p.Settle(ctx, "payment", tx)
	if !errors.Is(err, publish.ErrUnresolved) {
		t.Fatalf("no verdict: want ErrUnresolved, got %v", err)
	}
	if errors.Is(err, producer.ErrRefused) {
		t.Fatalf("no verdict read as a refusal: %v", err)
	}
	p.GiveBack()
	if n := len(pool.Outputs()); n != 0 {
		t.Fatalf("the unresolved payment's coin went back to the pool: %d outputs", n)
	}
}
