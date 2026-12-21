package door_test

import (
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/door"
	"github.com/lightwebinc/bcommon/postage"
)

// stampFor is a carrier on output vout of sheet buying topic for identity.
func (r *rig) stampFor(sheet *transaction.Transaction, kid [16]byte, vout uint32, topic [32]byte, identity *ec.PublicKey) []byte {
	r.t.Helper()
	in := postage.Interest{SheetKeyID: kid, Topic: topic}
	copy(in.Identity[:], identity.Compressed())
	copy(in.Door[:], r.doorKey.PubKey().Compressed())
	c, err := carrier.Mint(r.ctx, r.mw, orig, postage.InterestParams(kid, r.doorKey.PubKey()), in.Bytes(), sheet, vout)
	if err != nil {
		r.t.Fatal(err)
	}
	return append([]byte{door.ProofCarrier}, c.Bytes()...)
}

// owner is the ownership proof of topic n of sheet, on stamp vout.
func (r *rig) owner(sheet *transaction.Transaction, kid [16]byte, vout, n uint32) []byte {
	r.t.Helper()
	b, err := postage.MintOwner(r.ctx, r.mw, orig, kid, r.doorKey.PubKey(), sheet, vout, n)
	if err != nil {
		r.t.Fatal(err)
	}
	return b
}

func owned(c *door.Config) { c.OwnedTopic = true }

func TestOwnedTopic(t *testing.T) {
	r := newRig(t, 0, owned)
	terms, err := door.ParseTerms(r.d.Terms(""))
	if err != nil || terms.Flags&door.FlagOwnedTopic == 0 || terms.Flags&door.FlagMadeOut == 0 {
		t.Fatalf("terms %+v, %v", terms, err)
	}
	sheet, proof, kid := r.sheet(1, 4, 290)
	k := r.minter.PubKey()
	kb := k.Compressed()
	if got := r.d.Object("p", kb, door.ObjectSheet, proof); got != door.StatusOK {
		t.Fatalf("sheet: %#x", got)
	}
	t0, t1 := postage.TopicID(*sheet.TxID(), 0), postage.TopicID(*sheet.TxID(), 1)

	c0 := r.stampFor(sheet, kid, 0, t0, k)
	if got := r.d.Admit("p", kb, t0, c0); got != door.StatusProofRefused || r.synced != 0 {
		t.Fatalf("not yet owned: %#x, synced %d", got, r.synced)
	}

	o0 := r.owner(sheet, kid, 3, 0)
	for _, c := range []struct {
		name string
		key  []byte
		obj  []byte
		want door.Status
	}{
		{"unsigned sender", nil, o0, door.StatusProofRefused},
		{"another sender", key(0x50).PubKey().Compressed(), o0, door.StatusProofRefused},
		{"not a proof", kb, []byte("junk"), door.StatusProofRefused},
		{"a sheet as a topic", kb, proof, door.StatusProofRefused},
	} {
		if got := r.d.Object("p", c.key, door.ObjectTopic, c.obj); got != c.want {
			t.Errorf("%s: %#x, want %#x", c.name, got, c.want)
		}
	}
	if r.d.Owns(kb, t0) || r.d.Owns(key(0x50).PubKey().Compressed(), t0) {
		t.Fatal("owned before the owner's proof")
	}
	if got := r.d.Object("p", kb, door.ObjectTopic, o0); got != door.StatusOK || !r.d.Owns(kb, t0) {
		t.Fatalf("owner's proof: %#x", got)
	}
	// The stamp refused above was not spent: the same carrier buys now.
	if got := r.d.Admit("p", kb, t0, c0); got != door.StatusOK || r.synced != 1 {
		t.Fatalf("owned: %#x, synced %d", got, r.synced)
	}
	if got := r.d.Admit("p", kb, t0, nil); got != door.StatusOK {
		t.Fatalf("refresh: %#x", got)
	}

	// Topic 1 is not owned yet. Its proof rests on the used stamp 0.
	c1 := r.stampFor(sheet, kid, 1, t1, k)
	if got := r.d.Admit("p", kb, t1, c1); got != door.StatusProofRefused {
		t.Fatalf("topic 1 not owned: %#x", got)
	}
	if got := r.d.Object("p", kb, door.ObjectTopic, r.owner(sheet, kid, 0, 1)); got != door.StatusOK {
		t.Fatalf("proof on a used stamp: %#x", got)
	}
	if got := r.d.Admit("p", kb, t1, c1); got != door.StatusOK {
		t.Fatalf("topic 1 owned: %#x", got)
	}

	// Another sheet's topic, owned by the minter, bought with this sheet.
	sheet2, _, kid2 := r.sheet(2, 1, 291)
	t2 := postage.TopicID(*sheet2.TxID(), 0)
	if got := r.d.Object("p", kb, door.ObjectTopic, r.owner(sheet2, kid2, 0, 0)); got != door.StatusOK {
		t.Fatalf("sheet 2 proof: %#x", got)
	}
	if got := r.d.Admit("p", kb, t2, r.stampFor(sheet, kid, 2, t2, k)); got != door.StatusOK {
		t.Fatalf("topic of sheet 2: %#x", got)
	}
}

func TestOwnedTopicOff(t *testing.T) {
	r := newRig(t, 0)
	terms, _ := door.ParseTerms(r.d.Terms(""))
	if terms.Flags&door.FlagOwnedTopic != 0 {
		t.Fatal("policy flag set with the policy off")
	}
	sheet, proof, kid := r.sheet(1, 2, 290)
	k := r.minter.PubKey()
	kb := k.Compressed()
	r.d.Object("p", kb, door.ObjectSheet, proof)
	var top [32]byte
	top[0] = 7
	if got := r.d.Admit("p", kb, top, r.stampFor(sheet, kid, 0, top, k)); got != door.StatusOK {
		t.Fatalf("policy off: %#x", got)
	}
	if got := r.d.Object("p", kb, door.ObjectTopic, r.owner(sheet, kid, 1, 0)); got != door.StatusOK {
		t.Fatalf("proof with the policy off: %#x", got)
	}
}

func TestOwnedTopicLimits(t *testing.T) {
	r := newRig(t, 0, owned, func(c *door.Config) { c.MaxTopics = 2; c.MaxTopicsTotal = 3 })
	sheet, _, kid := r.sheet(1, 1, 290)
	kb := r.minter.PubKey().Compressed()
	id := func(n uint32) [32]byte { return postage.TopicID(*sheet.TxID(), n) }
	for n := range uint32(3) {
		r.clock = r.clock.Add(1)
		if got := r.d.Object("p", kb, door.ObjectTopic, r.owner(sheet, kid, 0, n)); got != door.StatusOK {
			t.Fatalf("proof %d: %#x", n, got)
		}
	}
	if r.d.Owns(kb, id(0)) || !r.d.Owns(kb, id(1)) || !r.d.Owns(kb, id(2)) {
		t.Fatal("the key's oldest topic was not let go")
	}
	// The same proof again refreshes its time and holds no second entry.
	r.clock = r.clock.Add(1)
	r.d.Object("p", kb, door.ObjectTopic, r.owner(sheet, kid, 0, 1))
	r.clock = r.clock.Add(1)
	r.d.Object("p", kb, door.ObjectTopic, r.owner(sheet, kid, 0, 3))
	if !r.d.Owns(kb, id(1)) || r.d.Owns(kb, id(2)) || !r.d.Owns(kb, id(3)) {
		t.Fatal("a refreshed topic was let go")
	}

	// The total bound lets go of the oldest of any key.
	other := key(0x51)
	r.mw = walletOf(t, other)
	s2, _, kid2 := r.sheet(2, 1, 291)
	ob := other.PubKey().Compressed()
	for n := range uint32(2) {
		r.clock = r.clock.Add(1)
		if got := r.d.Object("q", ob, door.ObjectTopic, r.owner(s2, kid2, 0, n)); got != door.StatusOK {
			t.Fatalf("other proof %d: %#x", n, got)
		}
	}
	if r.d.Owns(kb, id(1)) || !r.d.Owns(kb, id(3)) {
		t.Fatal("the total bound did not let go of the oldest")
	}
}

// A flood of proofs from other keys never lets go of an ownership a live
// grant rests on.
func TestOwnedTopicFlood(t *testing.T) {
	r := newRig(t, 0, owned, func(c *door.Config) { c.MaxTopicsTotal = 2 })
	sheet, proof, kid := r.sheet(1, 2, 290)
	k := r.minter.PubKey()
	kb := k.Compressed()
	r.d.Object("p", kb, door.ObjectSheet, proof)
	t0 := postage.TopicID(*sheet.TxID(), 0)
	r.d.Object("p", kb, door.ObjectTopic, r.owner(sheet, kid, 0, 0))
	if got := r.d.Admit("p", kb, t0, r.stampFor(sheet, kid, 1, t0, k)); got != door.StatusOK {
		t.Fatalf("buy: %#x", got)
	}
	r.mw = walletOf(t, key(0x52))
	s2, _, kid2 := r.sheet(2, 1, 291)
	ob := key(0x52).PubKey().Compressed()
	for n := range uint32(3) {
		r.clock = r.clock.Add(1)
		got := r.d.Object("q", ob, door.ObjectTopic, r.owner(s2, kid2, 0, n))
		if n == 0 && got != door.StatusOK {
			t.Fatalf("flood %d: %#x", n, got)
		}
	}
	if !r.d.Owns(kb, t0) {
		t.Fatal("a flood let go of an ownership a grant rests on")
	}
	// With the grant's period over, it can be let go.
	r.clock = r.clock.Add(2 * time.Hour)
	r.d.Object("q", ob, door.ObjectTopic, r.owner(s2, kid2, 0, 9))
	if r.d.Owns(kb, t0) {
		t.Fatal("an ended grant still pins its ownership")
	}
}
