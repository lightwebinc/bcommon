package hoststamp

import (
	"testing"
	"time"

	"github.com/lightwebinc/bcommon/publish"
)

// A spender of ours is taken, the answer is lost, the run stops, and the
// wallet refuses a coin it has: taken once, and the rest still comes back.
func TestWalletSpenderAnswerLost(t *testing.T) {
	r, w, host := oddHost(t, 20_000)
	w.takeOnce = true
	leg := &failLeg{Settler: &publish.RPCSettler{RPC: r.rpc}}
	mut := func(c *Config) { c.Sats = 1000; c.Settler = leg }
	h := host(mut)
	first := closedSheet(r, h)
	leg.fail.Store(true)
	r.clock.set(time.Unix(h.state.FreeAt[first], 0).Add(DefaultReclaimMargin + time.Minute))
	h.Step(r.ctx)
	parts := h.state.due(r.clock.now().Unix(), false)
	parts[0].to = 1
	other, _, err := h.reclaimTx(r.ctx, parts)
	if err != nil {
		t.Fatal(err)
	}
	if err := (&publish.RPCSettler{RPC: r.rpc}).Submit(r.ctx, other); err != nil {
		t.Fatal(err)
	}
	r.mine(1)
	w.lose.Store(true)
	r.clock.add(time.Minute)
	h.Step(r.ctx)
	rec := h.state.reclaiming()
	if rec == nil || rec.Taking != other.TxID().String() {
		t.Fatalf("record %+v", rec)
	}
	leg.fail.Store(false)
	h = host(mut)
	for range 5 {
		r.clock.add(time.Hour)
		h.Step(r.ctx)
		r.mine(1)
	}
	if h.state.reclaiming() != nil || reclaimed(h, first)&partUsed == 0 || !h.state.isTaken(other.TxID().String()) {
		t.Fatalf("stuck\n%s", dump(r))
	}
}
