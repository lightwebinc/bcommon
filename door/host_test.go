package door_test

import (
	"bytes"
	"context"
	"errors"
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
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: 500, LockingScript: lock})
	}
	goldentest.Proven(tx, height)
	r.tracker.Roots[height] = tx.TxID().String()
	b, err := tx.AtomicBEEF(false)
	if err != nil {
		r.t.Fatal(err)
	}
	return tx, b, kid
}

// hostCarrier is host evidence on stamp vout of sheet for topic.
func (r *rig) hostCarrier(w wallet.Interface, identity *ec.PublicKey, sheet *transaction.Transaction, kid [16]byte, vout uint32, topic [32]byte, notAfter uint32) []byte {
	r.t.Helper()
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
	fork := r.hostCarrier(h1, h1k.PubKey(), s1, kid1, 0, T, 1)
	if got := r.d.Evidence("p", h1b, T, fork); got != door.StatusProofRefused {
		t.Fatalf("a second carrier on one stamp: %#x", got)
	}
	// A newer carrier of host 1 on another stamp replaces its older one.
	e1b := r.hostCarrier(h1, h1k.PubKey(), s1, kid1, 2, T, 0)
	r.clock = r.clock.Add(time.Minute)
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

	// Not after its end, and the period ends it.
	ended := r.hostCarrier(h1, h1k.PubKey(), s1, kid1, 3, topicOf(0x9), uint32(r.clock.Unix())) //nolint:gosec // a test clock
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
	// Refused for room before its stamp was recorded: it is taken once
	// there is room.
	r.clock = r.clock.Add(2 * time.Hour)
	if got := r.d.Evidence("q", h2k.PubKey().Compressed(), T, e2); got != door.StatusOK {
		t.Fatalf("room again: %#x", got)
	}
}
