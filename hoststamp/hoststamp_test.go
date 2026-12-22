package hoststamp

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/door"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/publish"
	"github.com/lightwebinc/bcommon/testchain"
)

var testProfile = bwallet.Profile{
	FundProtocol:   wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: "vector sample"},
	FundKeyID:      "coin",
	FundBasket:     "vector sample coin",
	Version:        "vector-sample-1",
	LegacyPoolFile: "hoststamp-test-pool.json",
}

type memSeen map[postage.Outpoint][32]byte

func (s memSeen) Lookup(o postage.Outpoint) ([32]byte, bool) { c, ok := s[o]; return c, ok }
func (s memSeen) Add(o postage.Outpoint, c [32]byte, _ uint32) error {
	s[o] = c
	return nil
}
func (memSeen) Sync() error   { return nil }
func (memSeen) Floor() uint32 { return 0 }

// clock is a test clock shared by the host and the door.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// rig is a local chain, a funded home and a door that records host
// evidence.
type rig struct {
	t     *testing.T
	ctx   context.Context
	chain *testchain.Chain
	rpc   *nodeapi.RPC
	asset *nodeapi.Asset
	home  *bwallet.Embedded
	dir   string
	clock *clock
	d     *door.Door
	notes []string
	nmu   sync.Mutex
}

func (r *rig) said(prefix string) int {
	r.nmu.Lock()
	defer r.nmu.Unlock()
	n := 0
	for _, l := range r.notes {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, ctx: context.Background(), chain: testchain.New(700), dir: t.TempDir(),
		clock: &clock{t: time.Now().Truncate(time.Second)}}
	srv := httptest.NewServer(r.chain)
	t.Cleanup(srv.Close)
	r.asset = &nodeapi.Asset{Base: srv.URL}
	r.rpc = &nodeapi.RPC{URL: srv.URL + "/rpc", ID: "t"}
	e, err := bwallet.Create(filepath.Join(r.dir, "home"), testProfile)
	if err != nil {
		t.Fatal(err)
	}
	e.Mainnet = false
	r.home = e
	if _, _, err := bwallet.FundFromCoinbase(r.ctx, e.Signer(), e.Pool, r.rpc, r.asset, 101, 0); err != nil {
		t.Fatal(err)
	}
	r.d = r.newDoor()
	return r
}

func (r *rig) newDoor(hostPolicy ...func(*postage.Verifier)) *door.Door {
	r.t.Helper()
	dk, _ := ec.NewPrivateKey()
	dw, err := wallet.NewCompletedProtoWallet(dk)
	if err != nil {
		r.t.Fatal(err)
	}
	v := &postage.Verifier{Headers: r.chain, Policy: postage.Policy{MinValue: 100, To: postage.WalletBinder(dw, "door.test"), Seen: memSeen{}}}
	hv := &postage.Verifier{Headers: r.chain, Policy: postage.Policy{MinValue: 100, Seen: memSeen{}}}
	for _, m := range hostPolicy {
		m(hv)
	}
	d, err := door.New(door.Config{Verifier: v, Hosts: hv, Door: dk.PubKey(), Period: time.Hour, Renew: 5 * time.Minute, Now: r.clock.now})
	if err != nil {
		r.t.Fatal(err)
	}
	return d
}

func (r *rig) host(mut ...func(*Config)) *Host {
	r.t.Helper()
	cfg := Config{Home: r.home, Signer: r.home.Signer(), State: filepath.Join(r.dir, "host-stamps.json"),
		Period: time.Hour, Renew: 5 * time.Minute, Stamps: 2, Ahead: 1, Sats: 100,
		Settler: &publish.RPCSettler{RPC: r.rpc}, Asset: r.asset, Tip: r.chain.Height, ProofWait: 30 * time.Second,
		Now: r.clock.now, Note: func(f string, a ...any) {
			r.nmu.Lock()
			r.notes = append(r.notes, fmt.Sprintf(f, a...))
			r.nmu.Unlock()
		}}
	for _, m := range mut {
		m(&cfg)
	}
	h, err := New(cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = h.trees.Wait(context.Background()) })
	return h
}

func topic(b byte) [32]byte {
	var t [32]byte
	copy(t[:], bytes.Repeat([]byte{b}, 32))
	return t
}

// present hands the host's evidence to a door and fails unless every
// sheet and every carrier is taken.
func (r *rig) present(d *door.Door, h *Host) map[[32]byte][]byte {
	r.t.Helper()
	sheets, carriers := h.Evidence()
	id := h.Identity()
	for i, s := range sheets {
		if got := d.Object("p", id[:], door.ObjectSheet, s); got != door.StatusOK {
			r.t.Fatalf("sheet %d: %#x", i, got)
		}
	}
	for t, c := range carriers {
		if got := d.Evidence("p", id[:], t, c); got != door.StatusOK {
			r.t.Fatalf("topic %x: %#x", t[:2], got)
		}
		if !d.HasHost("p", t) {
			r.t.Fatalf("topic %x not held", t[:2])
		}
	}
	return carriers
}

func payload(t *testing.T, raw []byte) postage.Host {
	t.Helper()
	pk, err := postage.PeekCarrier(raw, 0, postage.HostProfile())
	if err != nil {
		t.Fatal(err)
	}
	p, err := postage.ParseHost(pk.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A host mints a sheet, a carrier per topic across two sheets, and a door
// takes them all.
func TestEvidenceAtADoor(t *testing.T) {
	r := newRig(t)
	h := r.host()
	T := [][32]byte{topic(1), topic(2), topic(3)}
	h.Want(T)
	h.Step(r.ctx)
	sheets, carriers := h.Evidence()
	if len(carriers) != 3 || len(sheets) != 2 {
		t.Fatalf("%d carriers on %d sheets, want 3 on 2", len(carriers), len(sheets))
	}
	now := r.clock.now()
	for tp, c := range carriers {
		p := payload(t, c)
		end := time.Unix(int64(p.NotAfter), 0)
		if p.Topic != tp || p.Identity != h.Identity() || p.SheetKeyID != SheetKeyID(h.Identity()) {
			t.Fatalf("payload %+v", p)
		}
		if !end.After(now) || end.After(now.Add(time.Hour+5*time.Minute)) {
			t.Fatalf("NotAfter %v outside (now, now+period+renew]", end)
		}
	}
	r.present(r.d, h)

	// A dropped topic loses its carrier.
	h.Want(T[:2])
	if _, c := h.Evidence(); len(c) != 2 {
		t.Fatalf("%d carriers after a drop", len(c))
	}
}

// One stamp per topic per period: a carrier is renewed on a new stamp only
// once Renew or less is left.
func TestRenewal(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.Stamps = 8 })
	T := topic(7)
	h.Want([][32]byte{T})
	h.Step(r.ctx)
	first := r.present(r.d, h)[T]
	used := h.state.Current().Next

	for range 3 {
		h.Step(r.ctx)
	}
	r.clock.add(time.Hour - 5*time.Minute - time.Second)
	h.Step(r.ctx)
	if _, c := h.Evidence(); !bytes.Equal(c[T], first) || h.state.Current().Next != used {
		t.Fatal("a carrier was renewed before its renewal window")
	}

	r.clock.add(2 * time.Second)
	h.Step(r.ctx)
	_, c := h.Evidence()
	if bytes.Equal(c[T], first) || h.state.Current().Next != used+1 {
		t.Fatalf("not renewed on one new stamp: next %d, was %d", h.state.Current().Next, used)
	}
	if got := r.d.Evidence("p", idOf(h), T, c[T]); got != door.StatusOK {
		t.Fatalf("renewed carrier: %#x", got)
	}
}

// A restarted host keeps its carriers and mints none again.
func TestRestart(t *testing.T) {
	r := newRig(t)
	h := r.host()
	T := topic(9)
	h.Want([][32]byte{T})
	h.Step(r.ctx)
	_, before := h.Evidence()

	h2 := r.host()
	h2.Want([][32]byte{T})
	h2.Step(r.ctx)
	_, after := h2.Evidence()
	if !bytes.Equal(before[T], after[T]) {
		t.Fatal("a restart minted the carrier again")
	}
	r.present(r.newDoor(), h2)
}

// A run stopped while its sheet waited for a block: the next run adopts
// the sheet once it mines, and mints on it, not on a second sheet.
func TestRecoverSheet(t *testing.T) {
	r := newRig(t)
	r.chain.SetHold(true)
	h := r.host(func(c *Config) { c.ProofWait = 300 * time.Millisecond })
	T := topic(5)
	h.Want([][32]byte{T})
	h.Step(r.ctx)
	if _, c := h.Evidence(); len(c) != 0 {
		t.Fatal("a carrier on an unmined sheet")
	}
	pend := h.state.pending()
	if len(pend) != 1 {
		t.Fatalf("%d pending sheets", len(pend))
	}
	r.chain.SetHold(false)
	r.chain.Mine()

	h2 := r.host()
	h2.Want([][32]byte{T})
	h2.Step(r.ctx)
	sheets, c := h2.Evidence()
	if len(c) != 1 || len(sheets) != 1 {
		t.Fatalf("%d carriers, %d sheets", len(c), len(sheets))
	}
	pk, err := postage.PeekCarrier(c[T], 0, postage.HostProfile())
	if err != nil {
		t.Fatal(err)
	}
	if pk.Sheet.String() != pend[0].Tree.Txid {
		t.Fatalf("minted on %s, not the recovered %s", pk.Sheet, pend[0].Tree.Txid)
	}
	// A sheet minted ahead may be pending; the recovered one is not.
	for _, p := range h2.state.pending() {
		if p.Tree.Txid == pend[0].Tree.Txid {
			t.Fatal("the recovered sheet is still pending")
		}
	}
	r.present(r.newDoor(), h2)
}

func TestNewRefuses(t *testing.T) {
	r := newRig(t)
	for name, m := range map[string]func(*Config){
		"no home":   func(c *Config) { c.Home = nil },
		"no signer": func(c *Config) { c.Signer = nil },
		"no state":  func(c *Config) { c.State = "" },
		"no leg":    func(c *Config) { c.Settler = nil },
		"no chain":  func(c *Config) { c.Asset = nil },
		"too many":  func(c *Config) { c.Stamps = 5000 },
		"budget":    func(c *Config) { c.MaxTopics = 2; c.Sats = 100; c.MaxSatsPerPeriod = 399 },
		"no tip":    func(c *Config) { c.MaxAge = 100 },
		"young age": func(c *Config) { c.Tip = func() uint32 { return 0 }; c.MaxAge = 13 },
		"slow blocks": func(c *Config) {
			c.Tip = func() uint32 { return 0 }
			c.MaxAge = 20
			c.BlockInterval = time.Minute
		},
	} {
		cfg := Config{Home: r.home, Signer: r.home.Signer(), State: filepath.Join(r.dir, "s.json"),
			Settler: &publish.RPCSettler{RPC: r.rpc}, Asset: r.asset}
		m(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

func (r *rig) mine(n int) {
	r.t.Helper()
	if _, err := r.chain.Generate(n, "mzJ9Gi7vvp1NGw4fviWjyZaRjURQr4gRPv"); err != nil {
		r.t.Fatal(err)
	}
}

func idOf(h *Host) []byte { i := h.Identity(); return i[:] }

// Want keeps the first MaxTopics topics in byte order and says so.
func TestMaxTopics(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.MaxTopics = 2; c.Stamps = 8 })
	h.Want([][32]byte{topic(5), topic(3), topic(4), topic(3), topic(1)})
	h.Step(r.ctx)
	_, c := h.Evidence()
	if len(c) != 2 || c[topic(1)] == nil || c[topic(3)] == nil {
		t.Fatalf("%d carriers, want topics 1 and 3", len(c))
	}
	if r.said("HOSTSTAMP: 4 topics wanted") != 1 {
		t.Fatalf("the topics left out were not said: %q", r.notes)
	}
}

// A topic dropped and wanted again within its carrier's period costs no
// second stamp.
func TestFlap(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.Stamps = 8 })
	T := topic(4)
	h.Want([][32]byte{T})
	h.Step(r.ctx)
	_, first := h.Evidence()
	next := h.state.Current().Next
	h.Want(nil)
	if _, c := h.Evidence(); len(c) != 0 {
		t.Fatal("a dropped topic is still presented")
	}
	h.Step(r.ctx)
	h.Want([][32]byte{T})
	h.Step(r.ctx)
	if _, c := h.Evidence(); !bytes.Equal(c[T], first[T]) || h.state.Current().Next != next {
		t.Fatal("a topic wanted again took a new stamp")
	}
	// Once ended, the record goes.
	r.clock.add(time.Hour)
	h.Want(nil)
	h.Step(r.ctx)
	if len(h.state.carriers()) != 0 {
		t.Fatal("an ended carrier is kept")
	}
}

// A sheet with fewer than MinConf confirmations is not used yet.
func TestMinConf(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.Stamps = 8; c.MinConf = 3 })
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	if _, c := h.Evidence(); len(c) != 0 {
		t.Fatal("a carrier on a sheet of one confirmation")
	}
	r.mine(2)
	r.clock.add(time.Hour)
	h.Step(r.ctx)
	if _, c := h.Evidence(); len(c) != 1 {
		t.Fatal("no carrier once the sheet has its confirmations")
	}
}

// The wait after failures stays under half the renewal window while a
// carrier is near its end.
func TestBackoffNearEnd(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.Stamps = 8 })
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	r.clock.add(55 * time.Minute)
	for range 6 {
		h.fail(errors.New("down"))
	}
	if h.wait > 150*time.Second {
		t.Fatalf("wait %v with a carrier near its end", h.wait)
	}
	h.Want(nil)
	h.wait = 0
	for range 6 {
		h.fail(errors.New("down"))
	}
	if h.wait != retryLast {
		t.Fatalf("wait %v with no carrier wanted", h.wait)
	}
}

// No more stamp value than the bound is spent in a period, and renewals of
// live carriers go before first carriers.
func TestBudget(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.MaxTopics = 2; c.Stamps = 8 }) // 400 sats a period
	h.Want([][32]byte{topic(5)})
	h.Step(r.ctx)
	r.clock.add(10 * time.Minute)
	h.Want([][32]byte{topic(7), topic(8)})
	h.Step(r.ctx) // 300 spent
	r.clock.add(46 * time.Minute)
	// topic 5's carrier is live and due; topic 1 is new and sorts first.
	h.Want([][32]byte{topic(1), topic(5)})
	for range 3 {
		h.Step(r.ctx)
	}
	_, c := h.Evidence()
	if len(c) != 1 || c[topic(5)] == nil || payload(t, c[topic(5)]).NotAfter <= uint32(r.clock.now().Unix()+3000) { //nolint:gosec // a test clock
		t.Fatalf("%d carriers: the renewal did not go first", len(c))
	}
	if n := r.said("HOSTSTAMP: 400 sats of stamps spent"); n != 1 {
		t.Fatalf("over budget said %d times", n)
	}
	r.clock.add(15 * time.Minute)
	h.Step(r.ctx)
	if _, c := h.Evidence(); len(c) != 2 {
		t.Fatalf("%d carriers once the window moved", len(c))
	}
}

// Spends and ended carriers are forgotten by Step alone, the spends at the
// start of the budget's window.
func TestPrune(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.Stamps = 16 })
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	h.Want([][32]byte{topic(2)}) // topic 1's carrier is kept until it ends
	for range 6 {
		h.Step(r.ctx)
		r.clock.add(56 * time.Minute)
	}
	h.Step(r.ctx)
	h.state.mu.Lock()
	nc, ns := len(h.state.Carriers), len(h.state.Spent)
	h.state.mu.Unlock()
	if nc != 1 || ns > 2 {
		t.Fatalf("%d carriers, %d spends kept", nc, ns)
	}
}

// Across a retirement for MaxAge, every wanted topic always has a live
// carrier a door with that MaxAge and MinConf takes; the retired sheet
// keeps its record of stamps used.
func TestNoLapseAcrossRetirement(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.Stamps = 8; c.MaxAge = 20; c.MinConf = 2 })
	T := [][32]byte{topic(1), topic(2)}
	h.Want(T)
	h.Step(r.ctx) // the first sheet has one confirmation: no carrier yet
	r.mine(1)
	r.clock.add(10 * time.Minute)
	h.Step(r.ctx)
	sheets := map[string]bool{}
	var first string
	for i := range 40 {
		_, c := h.Evidence()
		if len(c) != len(T) {
			t.Fatalf("step %d: %d carriers", i, len(c))
		}
		d := r.newDoor(func(v *postage.Verifier) { v.Policy.MaxAge, v.Policy.MinConf = 20, 2 })
		r.present(d, h)
		for _, raw := range c {
			pk, _ := postage.PeekCarrier(raw, 0, postage.HostProfile())
			sheets[pk.Sheet.String()] = true
			if first == "" {
				first = pk.Sheet.String()
			}
		}
		r.mine(1)
		r.clock.add(10 * time.Minute)
		h.Step(r.ctx)
	}
	if len(sheets) < 3 {
		t.Fatalf("carriers on %d sheets: no retirement", len(sheets))
	}
	r.nmu.Lock()
	ready, forced := 0, 0
	for _, l := range r.notes {
		switch {
		case strings.Contains(l, "retired") && strings.HasSuffix(l, "ready: true)"):
			ready++
		case strings.Contains(l, "retired"):
			forced++
		}
	}
	r.nmu.Unlock()
	if ready == 0 || forced != 0 {
		t.Fatalf("retirements: %d with the next sheet ready, %d without", ready, forced)
	}
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	if _, ok := h.state.Retired[first]; !ok {
		t.Fatal("the first sheet is not recorded as retired")
	}
	for _, tr := range h.state.Trees {
		if tr.Txid == first && tr.Next >= tr.Count {
			t.Fatalf("the retired sheet shows all %d stamps used", tr.Count)
		}
	}
}

// The next sheet minted ahead is not switched to before it has MinConf.
func TestNoSwitchBeforeMinConf(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.Stamps = 8; c.MaxAge = 20; c.MinConf = 3 })
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	r.mine(2)
	r.clock.add(time.Minute)
	h.Step(r.ctx)
	if _, c := h.Evidence(); len(c) != 1 {
		t.Fatal("no first carrier")
	}
	r.mine(7) // past the early age (5), short of the hard age (12)
	h.Step(r.ctx)
	if err := h.trees.Wait(r.ctx); err != nil {
		t.Fatal(err)
	}
	h.Step(r.ctx) // the sheet minted ahead is held, at one confirmation
	if len(h.trees.Held()) != 1 {
		t.Fatalf("%d sheets held, want the one minted ahead", len(h.trees.Held()))
	}
	h.state.mu.Lock()
	n := len(h.state.Retired)
	h.state.mu.Unlock()
	if n != 0 {
		t.Fatal("switched to a sheet short of MinConf")
	}
	r.mine(2)
	h.Step(r.ctx)
	h.state.mu.Lock()
	n = len(h.state.Retired)
	h.state.mu.Unlock()
	if n != 1 {
		t.Fatal("not switched once the next sheet has MinConf")
	}
	if h.rotateWait != 0 || !h.rotateAfter.IsZero() {
		t.Fatalf("the wait between tries was not reset by the switch: %v", h.rotateWait)
	}
}

// failLeg refuses every transaction while fail is set.
type failLeg struct {
	publish.Settler
	fail  atomic.Bool
	tries atomic.Int32
	// pending, when set, is asked at each refused try; most is the most
	// it answered.
	pending func() int
	most    atomic.Int32
}

func (l *failLeg) Submit(ctx context.Context, tx *transaction.Transaction) error {
	if l.fail.Load() {
		l.tries.Add(1)
		if l.pending != nil {
			if n := int32(l.pending()); n > l.most.Load() { //nolint:gosec // a few records
				l.most.Store(n)
			}
		}
		return errors.New("leg down")
	}
	return l.Settler.Submit(ctx, tx)
}

// A mint ahead that fails, which Trees never tries again for the sheet,
// still leads to no lapse: the next sheet is minted in the foreground.
func TestNoLapseAfterFailedMintAhead(t *testing.T) {
	r := newRig(t)
	leg := &failLeg{Settler: &publish.RPCSettler{RPC: r.rpc}}
	h := r.host(func(c *Config) { c.Stamps = 8; c.MaxAge = 20; c.MinConf = 2; c.Settler = leg })
	T := [][32]byte{topic(1), topic(2)}
	h.Want(T)
	h.Step(r.ctx)
	r.mine(1)
	r.clock.add(10 * time.Minute)
	h.Step(r.ctx)
	failed := false
	for i := range 40 {
		_, c := h.Evidence()
		if len(c) != len(T) {
			t.Fatalf("step %d: %d carriers\n%s", i, len(c), strings.Join(r.notes, "\n"))
		}
		r.present(r.newDoor(func(v *postage.Verifier) { v.Policy.MaxAge, v.Policy.MinConf = 20, 2 }), h)
		r.mine(1)
		r.clock.add(10 * time.Minute)
		ahead := r.said("hoststamp: funding tree")
		if !failed {
			leg.fail.Store(true)
		}
		h.Step(r.ctx)
		if !failed && r.said("hoststamp: funding tree") > ahead {
			// The mint ahead started on this step, and its settlement fails.
			_ = h.trees.Wait(r.ctx)
			failed = true
		}
		leg.fail.Store(false)
	}
	if !failed || r.said("HOSTSTAMP: the next sheet of host stamps was not minted ahead") == 0 || len(r.notesWith("past the hard age")) != 0 {
		t.Fatalf("no failed mint ahead was met: failed %v, notes %q", failed, r.notes)
	}
}

// A held sheet too old for MaxAge is not the next sheet: the next is
// minted now.
func TestHeldTooOldIsNotReady(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.Stamps = 8; c.MaxAge = 20 })
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	a := h.state.Current()
	if err := h.state.retire(a.Txid, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.trees.Spend(r.ctx, 1); err != nil {
		t.Fatal(err)
	}
	b := h.state.Current()
	if b.Txid == a.Txid {
		t.Fatal("no second sheet")
	}
	if err := h.trees.Hold(*a); err != nil {
		t.Fatal(err)
	}
	r.mine(int(12 - (r.chain.Height() - b.Height)))
	if age := r.chain.Height() - a.Height; age <= 12 {
		t.Fatalf("held sheet age %d, want over the hard age", age)
	}
	h.Step(r.ctx)
	h.state.mu.Lock()
	_, retired := h.state.Retired[b.Txid]
	h.state.mu.Unlock()
	if retired || len(r.notesWith("ready: true")) != 0 {
		t.Fatalf("a held sheet too old was taken as ready: %q", r.notes)
	}
}

func (r *rig) notesWith(sub string) []string {
	r.nmu.Lock()
	defer r.nmu.Unlock()
	var out []string
	for _, l := range r.notes {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return out
}

// While the next sheet cannot be minted, it is tried one at a time, and
// longer apart each time.
func TestRotationBackoff(t *testing.T) {
	r := newRig(t)
	leg := &failLeg{Settler: &publish.RPCSettler{RPC: r.rpc}}
	h := r.host(func(c *Config) { c.Stamps = 8; c.MaxAge = 60; c.Settler = leg })
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	r.mine(50) // past the early age (47), short of the hard age (52)
	leg.pending = func() int { return len(h.state.pending()) }
	leg.fail.Store(true)
	for range 60 {
		h.Step(r.ctx)
		_ = h.trees.Wait(r.ctx)
		r.clock.add(31 * time.Second)
	}
	// 30 s, then doubling to 10 min: tries at 0, 30, 90, 210, 450, 930 and
	// 1530 s.
	if n := leg.tries.Load(); n != 7 {
		t.Fatalf("%d tries in 31 minutes, want 7", n)
	}
	if m := leg.most.Load(); m != 1 {
		t.Fatalf("%d sheets pending at a try, want only the one tried", m)
	}
	// Past the hard age with nothing ready, the topics whose renewals wait
	// are named.
	r.mine(3)
	h.Step(r.ctx)
	T := topic(1)
	if l := r.notesWith("past the hard age"); len(l) != 1 || !strings.Contains(l[0], hex.EncodeToString(T[:])) {
		t.Fatalf("hard age notes: %q", l)
	}
}

// A held sheet not yet mined is on its way: no other is started.
func TestUnprovenHeldIsComing(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.Stamps = 8; c.MaxAge = 20 })
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	a := *h.state.Current()
	atx, err := h.trees.Payer.Kept.Tx(a.Txid)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.state.retire(a.Txid, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.trees.Spend(r.ctx, 1); err != nil {
		t.Fatal(err)
	}
	unmined := atx.ShallowClone()
	unmined.MerklePath = nil
	for _, in := range unmined.Inputs {
		parent := r.chain.Tx(in.SourceTXID.String()).ShallowClone()
		mp, _, ok := r.chain.Proof(in.SourceTXID.String())
		if !ok {
			t.Fatal("no proof of the parent")
		}
		parent.MerklePath = mp
		in.SourceTransaction = parent
	}
	beef, err := funding.KeepBEEF(unmined, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.BumpHex, a.Height, a.BeefHex = "", 0, beef
	if err := h.trees.Hold(a); err != nil {
		t.Fatal(err)
	}
	r.mine(8) // past the early age (7)
	h.Step(r.ctx)
	if h.rotateWait != 0 {
		t.Fatal("another sheet was started while one held was on its way")
	}
}

// A proven coin the pool never held ends the waits after failures; an
// unproven one, none, or a coin taken and handed back leaves them (R225).
func TestNewCoinEndsWait(t *testing.T) {
	r := newRig(t)
	h := r.host()
	h.newCoin()
	wait := func() {
		for range 6 {
			h.fail(errors.New("no coin"))
		}
		h.rotateWait, h.rotateAfter = retryLast, r.clock.now().Add(retryLast)
	}
	waiting := func() bool { return h.wait > 0 && !h.after.IsZero() && h.rotateWait > 0 && !h.rotateAfter.IsZero() }
	wait()
	h.newCoin()
	if !waiting() {
		t.Fatal("waits ended with no new coin")
	}
	// Taken for a mint, a Step while it is out, then handed back.
	o, err := r.home.Pool.Take(r.chain.Height())
	if err != nil {
		t.Fatal(err)
	}
	h.newCoin()
	if err := r.home.Pool.Return(o); err != nil {
		t.Fatal(err)
	}
	h.newCoin()
	if !waiting() {
		t.Fatal("waits ended for a coin handed back")
	}
	if _, err := r.home.Pool.Add(bwallet.Output{TxID: strings.Repeat("ab", 32), Satoshis: 5000, Unproven: true}); err != nil {
		t.Fatal(err)
	}
	h.newCoin()
	if !waiting() {
		t.Fatal("waits ended for an unproven coin")
	}
	if _, err := r.home.Pool.Add(bwallet.Output{TxID: strings.Repeat("cd", 32), Satoshis: 5000}); err != nil {
		t.Fatal(err)
	}
	h.newCoin()
	if h.wait != 0 || !h.after.IsZero() || h.rotateWait != 0 || !h.rotateAfter.IsZero() {
		t.Fatalf("waits kept after a new coin: %v %v %v %v", h.wait, h.after, h.rotateWait, h.rotateAfter)
	}
	// Seen now: a new wait is kept.
	wait()
	h.newCoin()
	if !waiting() {
		t.Fatal("waits ended for a coin already seen")
	}
}
