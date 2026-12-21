package door_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/door"
	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/postage"
)

// withHosts gives the door a host verifier on the door's headers.
func withHosts(c *door.Config) {
	c.Hosts = &postage.Verifier{Headers: c.Verifier.Headers, Policy: postage.Policy{MinValue: 100, Seen: memSeen{}}}
}

// hostSheet mints a sheet of n open host stamps from w, proven at height.
func (r *rig) hostSheet(w wallet.Interface, id byte, n int, height uint32) (*transaction.Transaction, []byte, [16]byte) {
	r.t.Helper()
	var kid [16]byte
	copy(kid[:], bytes.Repeat([]byte{id}, 16))
	lock, err := carrier.FundingLock(r.ctx, w, orig, postage.HostParams(kid))
	if err != nil {
		r.t.Fatal(err)
	}
	nowhere := chainhash.Hash(bytes.Repeat([]byte{id}, 32))
	tx := transaction.NewTransaction()
	tx.AddInput(&transaction.TransactionInput{SourceTXID: &nowhere, UnlockingScript: &script.Script{},
		SequenceNumber: transaction.MaxTxInSequenceNum})
	for range n {
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: hostSats, LockingScript: lock})
	}
	goldentest.Proven(tx, height)
	r.tracker.Roots[height] = tx.TxID().String()
	b, err := tx.AtomicBEEF(false)
	if err != nil {
		r.t.Fatal(err)
	}
	return tx, b, kid
}

// hostSats is a host stamp's face value: under the door's floor of 100 in
// the R218 tests (cheapHosts), so only the host policy admits the sheet.
var hostSats uint64 = 500

// cheapHosts sets the host policy's floor to 1 and mints host stamps of 10
// sat, under the door's floor of 100.
func cheapHosts(t *testing.T) func(*door.Config) {
	hostSats = 10
	t.Cleanup(func() { hostSats = 500 })
	return func(c *door.Config) { c.Hosts.Policy.MinValue = 1 }
}

// noEnd mints a carrier that names no end.
const noEnd = ^uint32(0)

// hostCarrier is host evidence on stamp vout of sheet for topic, ending at
// notAfter: 0 is 50 minutes from the rig's clock, noEnd names no end.
func (r *rig) hostCarrier(w wallet.Interface, identity *ec.PublicKey, sheet *transaction.Transaction, kid [16]byte, vout uint32, topic [32]byte, notAfter uint32) []byte {
	r.t.Helper()
	switch notAfter {
	case 0:
		notAfter = uint32(r.clock.Add(50 * time.Minute).Unix()) //nolint:gosec // a test clock
	case noEnd:
		notAfter = 0
	}
	h := postage.Host{Topic: topic, SheetKeyID: kid, NotAfter: notAfter}
	copy(h.Identity[:], identity.Compressed())
	c, err := carrier.Mint(r.ctx, w, orig, postage.HostParams(kid), h.Bytes(), sheet, vout)
	if err != nil {
		r.t.Fatal(err)
	}
	return c.Bytes()
}

func TestEvidenceOff(t *testing.T) {
	r := newRig(t, 0)
	if got := r.d.Evidence("p", r.minter.PubKey().Compressed(), topicOf(1), []byte{1}); got != door.StatusUnsupported {
		t.Fatalf("no host verifier: %#x", got)
	}
}

func TestNewRefusesHostVerifier(t *testing.T) {
	r := newRig(t, 0)
	for name, v := range map[string]*postage.Verifier{
		"made out": {Headers: r.tracker, Policy: postage.Policy{To: postage.WalletBinder(walletOf(t, r.doorKey), orig), Seen: memSeen{}}},
		"no seen":  {Headers: r.tracker},
	} {
		cfg := door.Config{Verifier: &postage.Verifier{Headers: r.tracker, Policy: postage.Policy{
			To: postage.WalletBinder(walletOf(t, r.doorKey), orig), Seen: memSeen{}}}, Door: r.doorKey.PubKey(), Hosts: v}
		if _, err := door.New(cfg); err == nil {
			t.Errorf("%s: a host verifier was taken", name)
		}
	}
}

func TestEvidence(t *testing.T) {
	r := newRig(t, 0, withHosts)
	h1k, h2k, relay := key(0x61), key(0x62), key(0x63)
	h1, h2 := walletOf(t, h1k), walletOf(t, h2k)
	T := topicOf(0x7)
	s1, p1, kid1 := r.hostSheet(h1, 1, 4, 290)
	s2, p2, kid2 := r.hostSheet(h2, 2, 2, 291)
	e1 := r.hostCarrier(h1, h1k.PubKey(), s1, kid1, 0, T, 0)
	h1b := h1k.PubKey().Compressed()

	if got := r.d.Evidence("p", h1b, T, e1); got != door.StatusProofUnknown {
		t.Fatalf("sheet not held: %#x", got)
	}
	if got := r.d.Object("p", h1b, door.ObjectSheet, p1); got != door.StatusOK {
		t.Fatalf("host sheet: %#x", got)
	}
	// The carrier that came before its sheet was taken when the sheet came.
	if !r.d.HasHost("p", T) {
		t.Fatal("evidence waiting for its sheet was not taken")
	}
	for _, c := range []struct {
		name  string
		key   []byte
		topic [32]byte
		raw   []byte
	}{
		{"unsigned sender", nil, T, e1},
		{"another topic", h1b, topicOf(0x8), e1},
		{"junk", h1b, T, []byte("junk")},
		{"a carrier naming another topic", h1b, T, r.hostCarrier(h1, h1k.PubKey(), s1, kid1, 1, topicOf(0x8), 0)},
	} {
		if got := r.d.Evidence("p", c.key, c.topic, c.raw); got != door.StatusProofRefused {
			t.Errorf("%s: %#x, want refused", c.name, got)
		}
	}
	if got := r.d.Evidence("p", h1b, T, e1); got != door.StatusOK || !r.d.HasHost("p", T) {
		t.Fatalf("host 1: %#x", got)
	}
	if got := r.d.Evidence("p", h1b, T, e1); got != door.StatusOK {
		t.Fatalf("host 1 again: %#x", got)
	}
	// A carrier the door holds does not stand for another topic.
	if got := r.d.Evidence("q", relay.PubKey().Compressed(), topicOf(0x8), e1); got != door.StatusProofRefused {
		t.Fatalf("a held carrier for another topic: %#x", got)
	}
	// A relay passes the same host's evidence: taken with no second check.
	if got := r.d.Evidence("q", relay.PubKey().Compressed(), T, e1); got != door.StatusOK || !r.d.HasHost("q", T) {
		t.Fatalf("passed by a relay: %#x", got)
	}
	if got := r.d.Hosts(T, 0); len(got) != 1 || !bytes.Equal(got[0], e1) {
		t.Fatalf("one host on two paths: %d", len(got))
	}

	// A second host on the same topic stands beside the first.
	r.d.Object("p", h2k.PubKey().Compressed(), door.ObjectSheet, p2)
	e2 := r.hostCarrier(h2, h2k.PubKey(), s2, kid2, 0, T, 0)
	if got := r.d.Evidence("p", h2k.PubKey().Compressed(), T, e2); got != door.StatusOK {
		t.Fatalf("host 2: %#x", got)
	}
	if got := r.d.Hosts(T, 0); len(got) != 2 {
		t.Fatalf("two hosts: %d", len(got))
	}
	if got := r.d.Hosts(T, 1); len(got) != 1 {
		t.Fatalf("a bound of one: %d", len(got))
	}

	// Host 1 leaves the sender p: the topic stands on host 2 there, and
	// host 1 still stands through q.
	r.d.Forget("p", T, h1b)
	if !r.d.HasHost("p", T) || len(r.d.Hosts(T, 0)) != 2 {
		t.Fatal("host 1 leaving p took more than its own evidence")
	}
	r.d.Forget("q", T, nil)
	if r.d.HasHost("q", T) {
		t.Fatal("q still holds evidence")
	}
	if got := r.d.Hosts(T, 0); len(got) != 1 || !bytes.Equal(got[0], e2) {
		t.Fatalf("after both leave: %d", len(got))
	}

	// Host 1's evidence again, after it left: the stamp is recorded as used,
	// and the carrier the door checked is still taken.
	if got := r.d.Evidence("p", h1b, T, e1); got != door.StatusOK {
		t.Fatalf("host 1 back: %#x", got)
	}
	// Another carrier on the same stamp is a fork.
	fork := r.hostCarrier(h1, h1k.PubKey(), s1, kid1, 0, T, uint32(r.clock.Add(55*time.Minute).Unix())) //nolint:gosec // a test clock
	if got := r.d.Evidence("p", h1b, T, fork); got != door.StatusProofRefused {
		t.Fatalf("a second carrier on one stamp: %#x", got)
	}
	// A newer carrier of host 1 on another stamp replaces its older one;
	// an older one does not replace a newer.
	r.clock = r.clock.Add(time.Minute)
	e1b := r.hostCarrier(h1, h1k.PubKey(), s1, kid1, 2, T, 0)
	if got := r.d.Evidence("p", h1b, T, e1b); got != door.StatusOK {
		t.Fatalf("host 1 renewed: %#x", got)
	}
	found := false
	for _, b := range r.d.Hosts(T, 0) {
		if bytes.Equal(b, e1) {
			t.Fatal("the replaced carrier is still presented")
		}
		found = found || bytes.Equal(b, e1b)
	}
	if !found {
		t.Fatal("the newer carrier is not presented")
	}
	older := r.hostCarrier(h1, h1k.PubKey(), s1, kid1, 1, T, uint32(r.clock.Add(10*time.Minute).Unix())) //nolint:gosec // a test clock
	r.d.Evidence("p", h1b, T, older)
	for _, b := range r.d.Hosts(T, 0) {
		if bytes.Equal(b, older) {
			t.Fatal("an older carrier replaced a newer one")
		}
	}
	// No end, or an end past one period and the renewal window: refused.
	for name, end := range map[string]uint32{"no end": noEnd, "too far": uint32(r.clock.Add(66 * time.Minute).Unix())} { //nolint:gosec // a test clock
		if got := r.d.Evidence("p", h1b, topicOf(0xa), r.hostCarrier(h1, h1k.PubKey(), s1, kid1, 3, topicOf(0xa), end)); got != door.StatusProofRefused {
			t.Fatalf("%s: %#x", name, got)
		}
	}

	// Not after its end, and the period ends it.
	ended := r.hostCarrier(h1, h1k.PubKey(), s1, kid1, 3, topicOf(0x9), uint32(r.clock.Add(-time.Second).Unix())) //nolint:gosec // a test clock
	if got := r.d.Evidence("p", h1b, topicOf(0x9), ended); got != door.StatusProofRefused {
		t.Fatalf("ended: %#x", got)
	}
	r.clock = r.clock.Add(2 * time.Hour)
	if r.d.HasHost("p", T) || len(r.d.Hosts(T, 0)) != 0 {
		t.Fatal("evidence outlived its period")
	}
}

// Evidence and stamps that buy topics do not stand in for each other.
func TestEvidenceIsNotPostage(t *testing.T) {
	r := newRig(t, 0, withHosts)
	sheet, proof, kid := r.sheet(1, 2, 290)
	k := r.minter.PubKey()
	kb := k.Compressed()
	r.d.Object("p", kb, door.ObjectSheet, proof)
	paid := r.stamp(sheet, kid, 0, 0xa, r.doorKey.PubKey(), k, 0)
	if got := r.d.Evidence("p", kb, topicOf(0xa), paid[1:]); got != door.StatusProofRefused {
		t.Fatalf("a paid carrier as evidence: %#x", got)
	}

	hs, hp, hkid := r.hostSheet(r.mw, 3, 1, 291)
	r.d.Object("p", kb, door.ObjectSheet, hp)
	ev := r.hostCarrier(r.mw, k, hs, hkid, 0, topicOf(0xb), 0)
	if got := r.d.Admit("p", kb, topicOf(0xb), append([]byte{door.ProofCarrier}, ev...)); got != door.StatusProofRefused {
		t.Fatalf("evidence as a paid carrier: %#x", got)
	}
}

func TestEvidenceBounds(t *testing.T) {
	r := newRig(t, 0, withHosts, func(c *door.Config) { c.MaxHosts = 1 })
	T := topicOf(0x7)
	h1k, h2k := key(0x61), key(0x62)
	h1, h2 := walletOf(t, h1k), walletOf(t, h2k)
	s1, p1, kid1 := r.hostSheet(h1, 1, 1, 290)
	s2, p2, kid2 := r.hostSheet(h2, 2, 1, 291)
	r.d.Object("p", h1k.PubKey().Compressed(), door.ObjectSheet, p1)
	r.d.Object("p", h2k.PubKey().Compressed(), door.ObjectSheet, p2)
	e1 := r.hostCarrier(h1, h1k.PubKey(), s1, kid1, 0, T, 0)
	e2 := r.hostCarrier(h2, h2k.PubKey(), s2, kid2, 0, T, 0)
	if got := r.d.Evidence("p", h1k.PubKey().Compressed(), T, e1); got != door.StatusOK {
		t.Fatalf("host 1: %#x", got)
	}
	if got := r.d.Evidence("p", h2k.PubKey().Compressed(), T, e2); got != door.StatusProofUnknown {
		t.Fatalf("full: %#x", got)
	}
	// Another sender has room of its own.
	if got := r.d.Evidence("q", h2k.PubKey().Compressed(), T, e2); got != door.StatusOK {
		t.Fatalf("another sender: %#x", got)
	}
}

func TestRecheck(t *testing.T) {
	var v *postage.Verifier
	r := newRig(t, 0, owned, withHosts, func(c *door.Config) { v = c.Verifier })
	k := r.minter.PubKey()
	kb := k.Compressed()
	kept, keptProof, keptKid := r.sheet(1, 2, 290)
	moved, movedProof, movedKid := r.sheet(2, 2, 291)
	hs, hp, hkid := r.hostSheet(r.mw, 3, 1, 292)
	tKept, tMoved := postage.TopicID(*kept.TxID(), 0), postage.TopicID(*moved.TxID(), 0)
	for i, o := range []struct {
		kind byte
		obj  []byte
	}{
		{door.ObjectSheet, keptProof}, {door.ObjectSheet, movedProof}, {door.ObjectSheet, hp},
		{door.ObjectTopic, r.owner(kept, keptKid, 0, 0)}, {door.ObjectTopic, r.owner(moved, movedKid, 0, 0)},
	} {
		if got := r.d.Object("p", kb, o.kind, o.obj); got != door.StatusOK {
			t.Fatalf("object %d: %#x", i, got)
		}
	}
	T := topicOf(0x7)
	if got := r.d.Evidence("p", kb, T, r.hostCarrier(r.mw, k, hs, hkid, 0, T, 0)); got != door.StatusOK {
		t.Fatalf("evidence: %#x", got)
	}
	if n, err := r.d.Recheck(r.ctx); n != 0 || err != nil {
		t.Fatalf("nothing moved: %d, %v", n, err)
	}

	// A reorg takes blocks 291 and 292.
	r.tracker.Roots[291] = chainhash.Hash{1}.String()
	r.tracker.Roots[292] = chainhash.Hash{2}.String()
	n, err := r.d.Recheck(r.ctx)
	if err != nil || n != 3 {
		t.Fatalf("recheck: %d, %v", n, err)
	}
	if !r.d.Owns(kb, tKept) || r.d.Owns(kb, tMoved) {
		t.Fatal("ownership on the block a reorg took is still held, or the other was dropped")
	}
	if r.d.HasHost("p", T) {
		t.Fatal("evidence on a sheet a reorg took is still held")
	}
	if got := r.d.Admit("p", kb, tMoved, r.stampFor(kept, keptKid, 1, tMoved, k)); got != door.StatusProofRefused {
		t.Fatalf("a topic whose ownership was dropped: %#x", got)
	}

	// A header source that cannot answer keeps what it held.
	v.Headers = failing{}
	if _, err := r.d.Recheck(r.ctx); !errors.Is(err, door.ErrRecheck) || !r.d.Owns(kb, tKept) {
		t.Fatalf("failing source: %v", err)
	}
}

type failing struct{}

func (failing) IsValidRootForHeight(context.Context, *chainhash.Hash, uint32) (bool, error) {
	return false, errors.New("down")
}
func (failing) CurrentHeight(context.Context) (uint32, error) { return 0, errors.New("down") }

func TestEvidenceTotal(t *testing.T) {
	r := newRig(t, 0, withHosts, func(c *door.Config) { c.MaxEvidence = 1 })
	T := topicOf(0x7)
	h1k, h2k := key(0x61), key(0x62)
	h1, h2 := walletOf(t, h1k), walletOf(t, h2k)
	s1, p1, kid1 := r.hostSheet(h1, 1, 1, 290)
	s2, p2, kid2 := r.hostSheet(h2, 2, 1, 291)
	r.d.Object("p", h1k.PubKey().Compressed(), door.ObjectSheet, p1)
	r.d.Object("q", h2k.PubKey().Compressed(), door.ObjectSheet, p2)
	if got := r.d.Evidence("p", h1k.PubKey().Compressed(), T, r.hostCarrier(h1, h1k.PubKey(), s1, kid1, 0, T, 0)); got != door.StatusOK {
		t.Fatalf("first: %#x", got)
	}
	e2 := r.hostCarrier(h2, h2k.PubKey(), s2, kid2, 0, T, 0)
	if got := r.d.Evidence("q", h2k.PubKey().Compressed(), T, e2); got != door.StatusProofUnknown {
		t.Fatalf("the door is full: %#x", got)
	}
	// Refused for room: it is taken once there is room.
	r.d.Forget("p", T, nil)
	if got := r.d.Evidence("q", h2k.PubKey().Compressed(), T, e2); got != door.StatusOK {
		t.Fatalf("room again: %#x", got)
	}
}

// The same carrier comes back after a restart, from a second path at once,
// and after Forget: taken again, until its own end.
func TestEvidenceAgain(t *testing.T) {
	seen := memSeen{}
	var mu sync.Mutex
	hostsOn := func(c *door.Config) {
		c.Hosts = &postage.Verifier{Headers: c.Verifier.Headers, Policy: postage.Policy{MinValue: 100, Seen: lockedSeen{seen, &mu}}}
	}
	r := newRig(t, 0, hostsOn)
	hk := key(0x61)
	hw := walletOf(t, hk)
	hb := hk.PubKey().Compressed()
	T := topicOf(0x7)
	s1, p1, kid := r.hostSheet(hw, 1, 2, 290)
	r.d.Object("p", hb, door.ObjectSheet, p1)
	e := r.hostCarrier(hw, hk.PubKey(), s1, kid, 0, T, 0)
	if got := r.d.Evidence("p", hb, T, e); got != door.StatusOK {
		t.Fatalf("first: %#x", got)
	}
	r.d.Forget("p", T, nil)
	if got := r.d.Evidence("p", hb, T, e); got != door.StatusOK {
		t.Fatalf("after Forget: %#x", got)
	}

	// A restart: a new door, the record of stamps used kept.
	r2 := newRig(t, 0, hostsOn)
	r2.tracker.Roots[290] = r.tracker.Roots[290]
	r2.d.Object("p", hb, door.ObjectSheet, p1)
	if got := r2.d.Evidence("p", hb, T, e); got != door.StatusOK {
		t.Fatalf("after a restart: %#x", got)
	}
	// Its end holds: past it, refused.
	r2.clock = r2.clock.Add(51 * time.Minute)
	if got := r2.d.Evidence("q", hb, T, e); got != door.StatusProofRefused {
		t.Fatalf("past its end: %#x", got)
	}

	// Two paths at once, on a door that has not seen it.
	r3 := newRig(t, 0, withHosts)
	r3.tracker.Roots[290] = r.tracker.Roots[290]
	r3.d.Object("p", hb, door.ObjectSheet, p1)
	e2 := r.hostCarrier(hw, hk.PubKey(), s1, kid, 1, T, 0)
	var wg sync.WaitGroup
	got := make([]door.Status, 8)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i] = r3.d.Evidence(string(rune('a'+i)), key(byte(0x70+i)).PubKey().Compressed(), T, e2)
		}()
	}
	wg.Wait()
	for i, st := range got {
		if st != door.StatusOK {
			t.Fatalf("path %d: %#x", i, st)
		}
	}
	if n := len(r3.d.Hosts(T, 0)); n != 1 {
		t.Fatalf("one host on eight paths: %d", n)
	}
}

type lockedSeen struct {
	s  memSeen
	mu *sync.Mutex
}

func (l lockedSeen) Lookup(o postage.Outpoint) ([32]byte, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.s.Lookup(o)
}
func (l lockedSeen) Add(o postage.Outpoint, c [32]byte, h uint32) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.s.Add(o, c, h)
}
func (lockedSeen) Sync() error   { return nil }
func (lockedSeen) Floor() uint32 { return 0 }

func TestEvidencePerSender(t *testing.T) {
	r := newRig(t, 0, withHosts, func(c *door.Config) { c.MaxSenderEvidence = 1 })
	hk := key(0x61)
	hw := walletOf(t, hk)
	hb := hk.PubKey().Compressed()
	s1, p1, kid := r.hostSheet(hw, 1, 2, 290)
	r.d.Object("x", hb, door.ObjectSheet, p1)
	if got := r.d.Evidence("x", hb, topicOf(1), r.hostCarrier(hw, hk.PubKey(), s1, kid, 0, topicOf(1), 0)); got != door.StatusOK {
		t.Fatalf("first: %#x", got)
	}
	e2 := r.hostCarrier(hw, hk.PubKey(), s1, kid, 1, topicOf(2), 0)
	if got := r.d.Evidence("x", hb, topicOf(2), e2); got != door.StatusProofUnknown {
		t.Fatalf("the sender is full: %#x", got)
	}
	if got := r.d.Evidence("y", hb, topicOf(2), e2); got != door.StatusOK {
		t.Fatalf("another sender: %#x", got)
	}
	r.d.Forget("x", topicOf(1), nil)
	if got := r.d.Evidence("x", hb, topicOf(2), e2); got != door.StatusOK {
		t.Fatalf("room again: %#x", got)
	}
}

// A host's sheet under the paid floor is taken under the host policy's.
func TestHostSheetUnderPaidFloor(t *testing.T) {
	r := newRig(t, 0, withHosts, func(c *door.Config) { c.Verifier.Policy.MinValue = 1000 })
	hk := key(0x61)
	hw := walletOf(t, hk)
	hb := hk.PubKey().Compressed()
	s1, p1, kid := r.hostSheet(hw, 1, 1, 290)
	if got := r.d.Object("p", hb, door.ObjectSheet, p1); got != door.StatusOK {
		t.Fatalf("host sheet: %#x", got)
	}
	if got := r.d.Evidence("p", hb, topicOf(1), r.hostCarrier(hw, hk.PubKey(), s1, kid, 0, topicOf(1), 0)); got != door.StatusOK {
		t.Fatalf("evidence: %#x", got)
	}
}

// Evidence whose sheet the door let go is still asked after by Recheck.
func TestRecheckEvidenceOnSheetLetGo(t *testing.T) {
	r := newRig(t, 1, withHosts)
	hk := key(0x61)
	hw := walletOf(t, hk)
	hb := hk.PubKey().Compressed()
	T := topicOf(0x7)
	s1, p1, kid := r.hostSheet(hw, 1, 1, 290)
	_, p2, _ := r.hostSheet(hw, 2, 1, 291)
	r.d.Object("p", hb, door.ObjectSheet, p1)
	if got := r.d.Evidence("p", hb, T, r.hostCarrier(hw, hk.PubKey(), s1, kid, 0, T, 0)); got != door.StatusOK {
		t.Fatalf("evidence: %#x", got)
	}
	// One sheet per key: the second lets the first go.
	r.d.Object("p", hb, door.ObjectSheet, p2)
	r.tracker.Roots[290] = chainhash.Hash{1}.String()
	if n, err := r.d.Recheck(r.ctx); err != nil || r.d.HasHost("p", T) {
		t.Fatalf("evidence on a block a reorg took is held: %d, %v", n, err)
	}
}

// TestEvidenceWaitingForgotten: evidence waiting for its sheet that the
// sender drops (Forget) is not taken when the sheet comes later.
func TestEvidenceWaitingForgotten(t *testing.T) {
	r := newRig(t, 0, withHosts)
	hk := key(0x61)
	h := walletOf(t, hk)
	T := topicOf(0x7)
	s, p, kid := r.hostSheet(h, 1, 4, 290)
	e := r.hostCarrier(h, hk.PubKey(), s, kid, 0, T, 0)
	hb := hk.PubKey().Compressed()
	if got := r.d.Evidence("p", hb, T, e); got != door.StatusProofUnknown {
		t.Fatalf("sheet not held: %#x", got)
	}
	r.d.Forget("p", T, nil)
	if got := r.d.Object("p", hb, door.ObjectSheet, p); got != door.StatusOK {
		t.Fatalf("sheet: %#x", got)
	}
	if r.d.HasHost("p", T) {
		t.Fatal("forgotten evidence came back with its sheet")
	}
}

// Host sheets are held in a pool of their own: however many come, a
// buyer's sheet stays held, and a full host pool whose sheets all hold
// evidence refuses for now (R218).
func TestHostSheetsApart(t *testing.T) {
	r := newRig(t, 0, withHosts, cheapHosts(t), func(c *door.Config) {
		c.MaxSheetsTotal, c.MaxHostSheetsTotal = 1, 2
	})
	s1, p1, k1 := r.sheet(1, 1, 290)
	kb := r.minter.PubKey().Compressed()
	if got := r.d.Object("p", kb, door.ObjectSheet, p1); got != door.StatusOK {
		t.Fatalf("buyer sheet: %#x", got)
	}
	// Host sheets from many keys, with evidence on the first two.
	for i := range 6 {
		hk := key(byte(0x61 + i))
		hw := walletOf(t, hk)
		s, p, kid := r.hostSheet(hw, byte(10+i), 1, 291)
		got := r.d.Object("h", hk.PubKey().Compressed(), door.ObjectSheet, p)
		switch {
		case i < 2 && got != door.StatusOK:
			t.Fatalf("host sheet %d: %#x", i, got)
		case i >= 2 && got != door.StatusProofUnknown:
			t.Fatalf("host sheet %d into a full pool in use: %#x", i, got)
		}
		if i < 2 {
			if ev := r.d.Evidence("h", hk.PubKey().Compressed(), topicOf(byte(i+1)), r.hostCarrier(hw, hk.PubKey(), s, kid, 0, topicOf(byte(i+1)), 0)); ev != door.StatusOK {
				t.Fatalf("evidence %d: %#x", i, ev)
			}
		}
	}
	// The buyer's sheet was never let go.
	if got := r.d.Admit("p", kb, topicOf(9), r.stamp(s1, k1, 0, 9, r.doorKey.PubKey(), r.minter.PubKey(), 0)); got != door.StatusOK {
		t.Fatalf("buyer after host sheets: %#x", got)
	}
}

// Past a key's own host cap, the oldest of its host sheets is let go,
// never a buyer's sheet of the same key.
func TestHostSheetsPerKey(t *testing.T) {
	r := newRig(t, 0, withHosts, cheapHosts(t), func(c *door.Config) { c.MaxSheets, c.MaxHostSheets = 1, 1 })
	s1, p1, k1 := r.sheet(1, 1, 290)
	kb := r.minter.PubKey().Compressed()
	r.d.Object("p", kb, door.ObjectSheet, p1)
	for i := range 3 {
		_, p, _ := r.hostSheet(r.mw, byte(20+i), 1, 291)
		if got := r.d.Object("p", kb, door.ObjectSheet, p); got != door.StatusOK {
			t.Fatalf("host sheet %d: %#x", i, got)
		}
	}
	if got := r.d.Admit("p", kb, topicOf(9), r.stamp(s1, k1, 0, 9, r.doorKey.PubKey(), r.minter.PubKey(), 0)); got != door.StatusOK {
		t.Fatalf("buyer after host sheets of its own key: %#x", got)
	}
}

// A host sheet handed over again once it passes the door's own policy
// moves to the buyers' pool; with no room there it stays a host sheet.
func TestHostSheetUpgrade(t *testing.T) {
	var v *postage.Verifier
	r := newRig(t, 0, withHosts, cheapHosts(t), func(c *door.Config) {
		c.MaxSheetsTotal, c.MaxHostSheetsTotal = 1, 1
		v = c.Verifier
	})
	hk := key(0x61)
	hw := walletOf(t, hk)
	hb := hk.PubKey().Compressed()
	s1, p1, kid1 := r.hostSheet(hw, 30, 1, 291)
	_, p2, _ := r.hostSheet(hw, 31, 1, 292)
	if got := r.d.Object("h", hb, door.ObjectSheet, p1); got != door.StatusOK {
		t.Fatalf("host sheet: %#x", got)
	}
	// Evidence rests on p1, so the host pool of one cannot let it go.
	if got := r.d.Evidence("h", hb, topicOf(1), r.hostCarrier(hw, hk.PubKey(), s1, kid1, 0, topicOf(1), 0)); got != door.StatusOK {
		t.Fatalf("evidence: %#x", got)
	}
	if got := r.d.Object("h", hb, door.ObjectSheet, p2); got != door.StatusProofUnknown {
		t.Fatalf("full host pool in use: %#x", got)
	}
	// The door's floor drops under the host stamps': p1 resent moves to the
	// buyers' pool, so p2 fits the host pool of one beside it.
	v.Policy.MinValue = 1
	if got := r.d.Object("h", hb, door.ObjectSheet, p1); got != door.StatusOK {
		t.Fatalf("resent: %#x", got)
	}
	v.Policy.MinValue = 100
	if got := r.d.Object("h", hb, door.ObjectSheet, p2); got != door.StatusOK {
		t.Fatalf("host pool after the move: %#x", got)
	}
	// Both pools now hold one sheet each. p1, moved, holds evidence, so the
	// buyers' pool of one refuses for now; p2 is never let go for it.
	_, p3, _ := r.sheet(3, 1, 293)
	if got := r.d.Object("p", r.minter.PubKey().Compressed(), door.ObjectSheet, p3); got != door.StatusProofUnknown {
		t.Fatalf("buyer sheet beside a moved sheet in use: %#x", got)
	}
	_, p4, _ := r.hostSheet(hw, 32, 1, 294)
	if got := r.d.Object("h", hb, door.ObjectSheet, p4); got != door.StatusOK {
		t.Fatalf("host sheet in place of p2 (no evidence on it): %#x", got)
	}
}
