package hoststamp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/door"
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

func (r *rig) newDoor() *door.Door {
	r.t.Helper()
	dk, _ := ec.NewPrivateKey()
	dw, err := wallet.NewCompletedProtoWallet(dk)
	if err != nil {
		r.t.Fatal(err)
	}
	v := &postage.Verifier{Headers: r.chain, Policy: postage.Policy{MinValue: 100, To: postage.WalletBinder(dw, "door.test"), Seen: memSeen{}}}
	hv := &postage.Verifier{Headers: r.chain, Policy: postage.Policy{MinValue: 100, Seen: memSeen{}}}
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

// No more stamp value than the bound is spent in a period.
func TestBudget(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.MaxSatsPerPeriod = 200; c.Stamps = 8 })
	h.Want([][32]byte{topic(1), topic(2), topic(3)})
	for range 3 {
		h.Step(r.ctx)
	}
	if _, c := h.Evidence(); len(c) != 2 || h.state.Current().Next != 2 {
		t.Fatalf("%d carriers, next %d, over a budget of two stamps", len(c), h.state.Current().Next)
	}
	if n := r.said("HOSTSTAMP: 200 sats of stamps spent"); n != 1 {
		t.Fatalf("over budget said %d times", n)
	}
	r.clock.add(time.Hour + time.Second)
	h.Step(r.ctx)
	if _, c := h.Evidence(); len(c) != 2 {
		t.Fatalf("%d carriers in the next period", len(c))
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
	if len(h.state.carriers()) != 0 {
		t.Fatal("an ended carrier is kept")
	}
}

// A sheet too old for a door's MaxAge within a period is retired; the
// carrier lands on a new sheet that the door takes.
func TestMaxAge(t *testing.T) {
	r := newRig(t)
	h := r.host(func(c *Config) { c.Stamps = 8; c.MaxAge = 10 })
	h.Want([][32]byte{topic(1)})
	h.Step(r.ctx)
	_, c := h.Evidence()
	old, _ := postage.PeekCarrier(c[topic(1)], 0, postage.HostProfile())
	r.mine(3)
	r.clock.add(time.Hour - 4*time.Minute)
	h.Step(r.ctx)
	_, c = h.Evidence()
	now, _ := postage.PeekCarrier(c[topic(1)], 0, postage.HostProfile())
	if now.Sheet == old.Sheet {
		t.Fatal("a carrier landed on a sheet too old for MaxAge")
	}
	d := r.newDoor()
	r.present(d, h)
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
