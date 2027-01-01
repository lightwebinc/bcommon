package hoststamp

import (
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/producer"
	"github.com/lightwebinc/bcommon/publish"
)

// closedSheet has a host use up its first sheet (two stamps, two topics)
// and move to a second, then want nothing more. It returns the first
// sheet's txid.
func closedSheet(r *rig, h *Host) string {
	r.t.Helper()
	h.Want([][32]byte{topic(1), topic(2)})
	h.Step(r.ctx)
	first := h.state.Current().Txid
	h.Want([][32]byte{topic(1), topic(2), topic(3)})
	r.clock.add(time.Minute)
	h.Step(r.ctx)
	if cur := h.state.Current(); cur == nil || cur.Txid == first {
		r.t.Fatal("no second sheet")
	}
	h.Want(nil)
	if err := h.trees.Wait(r.ctx); err != nil {
		r.t.Fatal(err)
	}
	return first
}

func reclaimed(h *Host, txid string) uint8 {
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	return h.state.Reclaimed[txid]
}

// A closed sheet's used stamps come back only after the last carrier's end
// and the margin, and the pool grows by them less the fee.
func TestReclaimAfterMargin(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.Sats = 1000 })
	first := closedSheet(r, h)
	free := h.state.FreeAt[first]
	if free == 0 {
		t.Fatal("no FreeAt for the used sheet")
	}
	pool := r.home.Pool.Balance()
	r.clock.set(time.Unix(free, 0).Add(DefaultReclaimMargin - time.Second))
	h.Step(r.ctx)
	if h.state.reclaiming() != nil || reclaimed(h, first) != 0 {
		t.Fatal("reclaimed before the margin was past")
	}
	r.clock.add(2 * time.Minute)
	h.Step(r.ctx)
	rec := h.state.reclaiming()
	if rec == nil {
		t.Fatal("no reclaim after the margin")
	}
	tx, err := transaction.NewTransactionFromHex(rec.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(tx.Inputs) != 2 || len(tx.Outputs) != 1 {
		t.Fatalf("%d inputs, %d outputs", len(tx.Inputs), len(tx.Outputs))
	}
	paid := 2000 - tx.Outputs[0].Satoshis
	if paid == 0 || paid > 1000 || rec.Sats != tx.Outputs[0].Satoshis {
		t.Fatalf("fee %d, recorded %d", paid, rec.Sats)
	}
	r.mine(1)
	r.clock.add(2 * time.Minute)
	h.Step(r.ctx)
	if h.state.reclaiming() != nil || reclaimed(h, first) != partUsed {
		t.Fatalf("not recorded as back: %d", reclaimed(h, first))
	}
	if got := r.home.Pool.Balance(); got != pool+2000-paid {
		t.Fatalf("pool %d, want %d + %d - %d", got, pool, 2000, paid)
	}
	// Nothing is reclaimed twice.
	r.clock.add(2 * time.Minute)
	h.Step(r.ctx)
	if h.state.reclaiming() != nil {
		t.Fatal("a second reclaim")
	}
}

// Nothing is reclaimed while the current sheet is short of MinConf.
func TestNoReclaimBeforeSuccessorMinConf(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.Sats = 1000; c.MinConf = 2 })
	h.Want([][32]byte{topic(1), topic(2)})
	h.Step(r.ctx)
	r.mine(1)
	r.clock.add(time.Minute)
	h.Step(r.ctx)
	first := h.state.Current().Txid
	if n := len(h.state.carriers()); n != 2 {
		t.Fatalf("%d carriers", n)
	}
	if err := h.trees.Wait(r.ctx); err != nil {
		t.Fatal(err)
	}
	h.Want([][32]byte{topic(1), topic(2), topic(3)})
	r.clock.add(time.Minute)
	h.Step(r.ctx) // switches to the next sheet
	h.Want(nil)
	cur := h.state.Current()
	if cur == nil || cur.Txid == first {
		t.Fatal("no second sheet")
	}
	if err := h.trees.Wait(r.ctx); err != nil {
		t.Fatal(err)
	}
	// The testchain mines each transaction in its own block, and the next
	// sheet is minted ahead in the background, so how many confirmations it
	// has by now varies: MinConf is set one above them.
	conf := uint32(0)
	if cur = h.state.Current(); cur.BumpHex != "" && cur.Height > 0 {
		conf = r.chain.Height() - cur.Height + 1
	}
	h.cfg.MinConf = max(conf+1, 2)
	r.clock.set(time.Unix(h.state.FreeAt[first], 0).Add(DefaultReclaimMargin + time.Minute))
	h.Step(r.ctx)
	if h.state.reclaiming() != nil {
		t.Fatalf("reclaimed while the current sheet has %d of %d confirmations", conf, h.cfg.MinConf)
	}
	r.mine(1)
	r.clock.add(2 * time.Minute)
	h.Step(r.ctx)
	if h.state.reclaiming() == nil && reclaimed(h, first) == 0 {
		t.Fatal("not reclaimed once the current sheet has MinConf")
	}
}

// A reclaim signed and not mined is found by the next run, not sent twice,
// and taken into the pool once it mines. A leg that does not take it leaves
// the record, sent again later.
func TestReclaimRestart(t *testing.T) {
	r := newRig(t)
	leg := &failLeg{Settler: &publish.RPCSettler{RPC: r.rpc}}
	h := r.host(func(c *Config) { c.Sats = 1000; c.Settler = leg })
	first := closedSheet(r, h)
	pool := r.home.Pool.Balance()
	leg.fail.Store(true)
	r.clock.set(time.Unix(h.state.FreeAt[first], 0).Add(DefaultReclaimMargin + time.Minute))
	h.Step(r.ctx)
	rec := h.state.reclaiming()
	if rec == nil || rec.Tries != 1 || leg.tries.Load() != 1 {
		t.Fatalf("record %+v, %d tries", rec, leg.tries.Load())
	}
	if r.home.Pool.Balance() != pool {
		t.Fatal("the pool moved on a reclaim not taken")
	}
	leg.fail.Store(false)

	h2 := r.host(func(c *Config) { c.Sats = 1000; c.Settler = leg })
	r.clock.add(time.Minute)
	h2.Step(r.ctx)
	again := h2.state.reclaiming()
	if again == nil || again.Raw != rec.Raw || again.Tries != 1 {
		t.Fatalf("after the restart: %+v", again)
	}
	r.clock.add(reclaimResend)
	h2.Step(r.ctx) // sent again: the leg takes it
	if again = h2.state.reclaiming(); again == nil || again.Tries != 2 || again.Raw != rec.Raw {
		t.Fatalf("not sent again: %+v", again)
	}
	r.mine(1)
	h3 := r.host(func(c *Config) { c.Sats = 1000; c.Settler = leg })
	r.clock.add(time.Minute)
	h3.Step(r.ctx)
	if h3.state.reclaiming() != nil || reclaimed(h3, first) != partUsed {
		t.Fatal("the mined reclaim is not recorded")
	}
	if got := r.home.Pool.Balance(); got != pool+rec.Sats {
		t.Fatalf("pool %d, want %d", got, pool+rec.Sats)
	}
}

// A reclaim the network refuses for a stamp spent elsewhere is dropped,
// that stamp is left out from then on, and the rest come back at once.
// The spender pays the home's fund script (a reclaim of ours), so its
// output is taken into the pool, once.
func TestReclaimRefused(t *testing.T) {
	r := newRig(t)
	leg := &failLeg{Settler: &publish.RPCSettler{RPC: r.rpc}}
	h := r.host(func(c *Config) { c.Sats = 1000; c.Settler = leg })
	first := closedSheet(r, h)
	pool := r.home.Pool.Balance()
	leg.fail.Store(true)
	r.clock.set(time.Unix(h.state.FreeAt[first], 0).Add(DefaultReclaimMargin + time.Minute))
	h.Step(r.ctx)
	if h.state.reclaiming() == nil {
		t.Fatal("no reclaim")
	}
	// Another transaction spends one of the stamps, and mines.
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
	r.clock.add(time.Minute)
	h.Step(r.ctx)
	if h.state.reclaiming() != nil {
		t.Fatal("a refused reclaim is kept")
	}
	if ex := h.state.excluded()[first]; len(ex) != 1 || ex[0] != 0 {
		t.Fatalf("excluded %v, want stamp 0", ex)
	}
	if !h.state.isTaken(other.TxID().String()) || !h.reclaimAfter.IsZero() {
		t.Fatalf("taken %v, wait %v", h.state.isTaken(other.TxID().String()), h.reclaimAfter)
	}
	back := pool + other.Outputs[0].Satoshis
	if got := r.home.Pool.Balance(); got != back {
		t.Fatalf("pool %d, want %d", got, back)
	}
	// Named again, the spender is not taken twice.
	h.spentElsewhere(r.ctx, other, &nodeapi.SpentError{Outpoint: first + ".0", By: other.TxID().String()}, outpoint{sheet: first})
	if got := r.home.Pool.Balance(); got != back {
		t.Fatalf("the spender was taken twice: pool %d, want %d", got, back)
	}
	// The rest of the batch comes back without the spent stamp.
	leg.fail.Store(false)
	r.clock.add(2 * time.Minute)
	h.Step(r.ctx)
	again := h.state.reclaiming()
	if again == nil {
		t.Fatal("the rest of the batch was not tried again")
	}
	tx, err := transaction.NewTransactionFromHex(again.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(tx.Inputs) != 1 || tx.Inputs[0].SourceTxOutIndex != 1 {
		t.Fatalf("%d inputs, want stamp 1 alone", len(tx.Inputs))
	}
}

// A mined reclaim seen twice is taken into the pool once.
func TestReclaimTakenOnce(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.Sats = 1000 })
	first := closedSheet(r, h)
	r.clock.set(time.Unix(h.state.FreeAt[first], 0).Add(DefaultReclaimMargin + time.Minute))
	h.Step(r.ctx)
	rec := h.state.reclaiming()
	if rec == nil {
		t.Fatal("no reclaim")
	}
	tx, err := h.reclaimTxOf(*rec)
	if err != nil {
		t.Fatal(err)
	}
	r.mine(1)
	r.clock.add(2 * time.Minute)
	h.Step(r.ctx)
	pool := r.home.Pool.Balance()
	if h.state.reclaiming() != nil || !h.state.isTaken(tx.TxID().String()) {
		t.Fatal("not recorded as taken")
	}
	mp, height, err := h.proofs.OfTx(r.ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	h.reclaimMined(r.ctx, tx, *rec, height, mp)
	if got := r.home.Pool.Balance(); got != pool {
		t.Fatalf("taken twice: pool %d, want %d", got, pool)
	}
}

// Refusals naming no stamp hold off the next try; after refuseSplit in a
// row the sheet is tried alone, and refused again it is abandoned.
func TestReclaimRefusedUnnamed(t *testing.T) {
	r := newRig(t)
	leg := &failLeg{Settler: &publish.RPCSettler{RPC: r.rpc}}
	h := r.host(func(c *Config) { c.Sats = 1000; c.Settler = leg })
	first := closedSheet(r, h)
	leg.fail.Store(true)
	r.clock.set(time.Unix(h.state.FreeAt[first], 0).Add(DefaultReclaimMargin + time.Minute))
	refuse := func() reclaimRecord {
		t.Helper()
		h.reclaimAfter = time.Time{}
		r.clock.add(2 * time.Minute)
		h.Step(r.ctx)
		rec := h.state.reclaiming()
		if rec == nil {
			t.Fatal("no reclaim")
		}
		tx, err := h.reclaimTxOf(*rec)
		if err != nil {
			t.Fatal(err)
		}
		h.reclaimRefused(r.ctx, tx, *rec, r.clock.now(), fmt.Errorf("%w: arcade said no", producer.ErrRefused))
		return *rec
	}
	for i := 1; i <= refuseSplit; i++ {
		if rec := refuse(); rec.Alone {
			t.Fatalf("try %d alone", i)
		}
		if h.reclaimAfter.IsZero() || h.state.refusals() != i {
			t.Fatalf("try %d: wait %v, refusals %d", i, h.reclaimAfter, h.state.refusals())
		}
	}
	if rec := refuse(); !rec.Alone {
		t.Fatal("not tried alone after refusals in a row")
	}
	if h.state.Abandoned[first] != partUsed || len(h.state.due(r.clock.now().Unix(), true)) != 0 {
		t.Fatalf("abandoned %d", h.state.Abandoned[first])
	}
	if len(r.notesWith("abandoned")) != 1 {
		t.Fatal("no warning for the abandoned sheet")
	}
}

// A displaced sheet takes the reclaim spending its stamps with it.
func TestDisplacedDropsReclaim(t *testing.T) {
	r := newRig(t)
	leg := &failLeg{Settler: &publish.RPCSettler{RPC: r.rpc}}
	h := r.host(func(c *Config) { c.Sats = 1000; c.Settler = leg })
	first := closedSheet(r, h)
	leg.fail.Store(true)
	r.clock.set(time.Unix(h.state.FreeAt[first], 0).Add(DefaultReclaimMargin + time.Minute))
	h.Step(r.ctx)
	if h.state.reclaiming() == nil {
		t.Fatal("no reclaim")
	}
	if err := h.state.displaced(h.state.Current().Txid); err != nil {
		t.Fatal(err)
	}
	if h.state.reclaiming() == nil {
		t.Fatal("a reclaim of another sheet was dropped")
	}
	if err := h.state.displaced(first); err != nil {
		t.Fatal(err)
	}
	if h.state.reclaiming() != nil {
		t.Fatal("the reclaim of a displaced sheet is kept")
	}
}

// RetireAll refuses while Run is active.
func TestRetireAllWhileRunning(t *testing.T) {
	r := newRig(t)
	h := r.host()
	h.running.Store(true)
	if _, err := h.RetireAll(r.ctx); !errors.Is(err, ErrRunning) {
		t.Fatalf("%v, want ErrRunning", err)
	}
}

// A running host leaves its current sheet alone, used up or not, while no
// next sheet is current.
func TestNoReclaimOfCurrent(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.Sats = 1000 })
	h.Want([][32]byte{topic(1), topic(2)})
	h.Step(r.ctx)
	h.Want(nil)
	if err := h.trees.Wait(r.ctx); err != nil {
		t.Fatal(err)
	}
	cur := h.state.Current()
	if cur.Remaining() != 0 {
		t.Fatal("the sheet is not used up")
	}
	r.clock.set(time.Unix(h.state.FreeAt[cur.Txid], 0).Add(DefaultReclaimMargin + time.Minute))
	h.Step(r.ctx)
	if h.state.reclaiming() != nil {
		t.Fatal("the current sheet was reclaimed")
	}
}

// RetireAll takes back the unused stamps of every sheet at once, and the
// used ones once their carriers' end and the margin are past.
func TestRetireAll(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.Sats = 1000; c.Stamps = 4; c.Ahead = 1 })
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	h.Want(nil)
	sheet := h.state.Current().Txid
	pool := r.home.Pool.Balance()

	h2 := r.host(func(c *Config) { c.Sats = 1000; c.Stamps = 4; c.Ahead = 1 })
	got, err := h2.RetireAll(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.Closed != 1 || len(got.Reclaims) != 1 || got.InFlight != "" || got.Back == 0 || got.Back >= 3000 {
		t.Fatalf("%+v", got)
	}
	if r.home.Pool.Balance() != pool+got.Back {
		t.Fatalf("pool %d, want %d", r.home.Pool.Balance(), pool+got.Back)
	}
	if len(got.Waiting) != 1 || got.Waiting[0].Sheet != sheet || got.Waiting[0].Sats != 1000 ||
		!got.Waiting[0].At.Equal(time.Unix(h2.state.FreeAt[sheet], 0).Add(DefaultReclaimMargin)) {
		t.Fatalf("waiting %+v", got.Waiting)
	}
	if reclaimed(h2, sheet) != partUnused {
		t.Fatal("the unused part is not recorded")
	}
	// Retired: a run takes no stamp of it.
	if c := h2.state.Current(); c.Remaining() != 0 {
		t.Fatal("the retired sheet has stamps to give")
	}

	r.clock.set(got.Waiting[0].At.Add(time.Second))
	again, err := h2.RetireAll(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again.Closed != 0 || len(again.Reclaims) != 1 || len(again.Waiting) != 0 || reclaimed(h2, sheet) != partUnused|partUsed {
		t.Fatalf("%+v", again)
	}
	if r.home.Pool.Balance() != pool+got.Back+again.Back {
		t.Fatal("the used stamp did not come back")
	}
}

// A state written before reclaims gets a FreeAt for each used sheet.
func TestLegacyFreeAt(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.Sats = 1000 })
	first := closedSheet(r, h)
	h.state.mu.Lock()
	h.state.FreeAt = nil
	h.state.Retired = map[string]int64{first: 1000}
	h.state.Carriers = nil // a live carrier would raise it
	if err := h.state.save(); err != nil {
		t.Fatal(err)
	}
	h.state.mu.Unlock()
	h2 := r.host(func(c *Config) { c.Sats = 1000 })
	if got := h2.state.FreeAt[first]; got != 1000+3600 {
		t.Fatalf("retired sheet free at %d", got)
	}
	cur := h2.state.Current().Txid
	if got := h2.state.FreeAt[cur]; got < r.clock.now().Add(time.Hour).Unix() {
		t.Fatalf("current sheet free at %d", got)
	}
	if _, err := os.Stat(h2.state.path); err != nil {
		t.Fatal(err)
	}
}

func (c *clock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

// A sheet neither retired nor used up has nothing due, even when it is
// not the current one.
func TestOpenSheetNotDue(t *testing.T) {
	s := &state{path: t.TempDir() + "/s.json"}
	s.Trees = []funding.Tree{{Txid: "aa", Count: 4, Next: 1}, {Txid: "bb", Count: 4, Next: 4}}
	s.FreeAt = map[string]int64{"aa": 10, "bb": 10}
	got := s.due(100, true)
	if len(got) != 1 || got[0].tree.Txid != "bb" || got[0].part != partUsed {
		t.Fatalf("%+v", got)
	}
}

// A RetireAll whose reclaim the leg does not take reports it in flight and
// gives the pool nothing; the next RetireAll sends it again and takes it in.
func TestRetireAllLegDown(t *testing.T) {
	r := newRig(t)
	leg := &failLeg{Settler: &publish.RPCSettler{RPC: r.rpc}}
	h := r.host(func(c *Config) { c.Sats = 1000; c.Stamps = 4; c.Ahead = 1; c.Settler = leg })
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	h.Want(nil)
	pool := r.home.Pool.Balance()
	leg.fail.Store(true)
	got, err := h.RetireAll(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.InFlight == "" || got.InFlightSats == 0 || got.Back != 0 || r.home.Pool.Balance() != pool {
		t.Fatalf("%+v", got)
	}
	leg.fail.Store(false)
	again, err := h.RetireAll(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again.InFlight != "" || len(again.Reclaims) != 1 || again.Reclaims[0] != got.InFlight || again.Back != got.InFlightSats {
		t.Fatalf("%+v", again)
	}
	if r.home.Pool.Balance() != pool+again.Back {
		t.Fatal("the pool did not grow")
	}
}
