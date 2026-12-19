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

const orig = "door.test"

type memSeen map[postage.Outpoint][32]byte

func (s memSeen) Lookup(o postage.Outpoint) ([32]byte, bool) { c, ok := s[o]; return c, ok }
func (s memSeen) Add(o postage.Outpoint, c [32]byte, _ uint32) error {
	s[o] = c
	return nil
}
func (memSeen) Sync() error   { return nil }
func (memSeen) Floor() uint32 { return 0 }

func key(b byte) *ec.PrivateKey {
	k, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{b}, 32))
	return k
}

func walletOf(t *testing.T, k *ec.PrivateKey) wallet.Interface {
	t.Helper()
	w, err := wallet.NewCompletedProtoWallet(k)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// rig is a door and a minter with sheets of stamps made out to it.
type rig struct {
	t       *testing.T
	ctx     context.Context
	minter  *ec.PrivateKey
	mw      wallet.Interface
	doorKey *ec.PrivateKey
	tracker *goldentest.Tracker
	clock   time.Time
	d       *door.Door
	synced  int
	syncErr error
}

func newRig(t *testing.T, maxSheets int, opts ...func(*door.Config)) *rig {
	r := &rig{t: t, ctx: context.Background(), minter: goldentest.FixedKey(), doorKey: key(0x43),
		tracker: &goldentest.Tracker{Roots: map[uint32]string{}, Tip: 300}, clock: time.Unix(1_800_000_000, 0)}
	r.mw = walletOf(t, r.minter)
	v := &postage.Verifier{Headers: r.tracker, Policy: postage.Policy{MinValue: 100, To: postage.WalletBinder(walletOf(t, r.doorKey), orig),
		Seen: memSeen{}}}
	cfg := door.Config{Verifier: v, Door: r.doorKey.PubKey(), Period: time.Hour, Renew: 5 * time.Minute,
		MaxSheets: maxSheets, Now: func() time.Time { return r.clock },
		Sync: func() error { r.synced++; return r.syncErr }}
	for _, o := range opts {
		o(&cfg)
	}
	d, err := door.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.d = d
	return r
}

// sheet mints a sheet of n stamps under sheetKeyID, proven at height, and
// returns it with its Atomic BEEF.
func (r *rig) sheet(id byte, n int, height uint32) (*transaction.Transaction, []byte, [16]byte) {
	r.t.Helper()
	return r.sheetOf(r.mw, id, n, height)
}

func (r *rig) sheetOf(mw wallet.Interface, id byte, n int, height uint32) (*transaction.Transaction, []byte, [16]byte) {
	r.t.Helper()
	var kid [16]byte
	copy(kid[:], bytes.Repeat([]byte{id}, 16))
	lock, err := carrier.FundingLock(r.ctx, mw, orig, postage.InterestParams(kid, r.doorKey.PubKey()))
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

// stamp signs a carrier on output vout of sheet for topic, naming door
// and identity, as the proof extension's value.
func (r *rig) stamp(sheet *transaction.Transaction, kid [16]byte, vout uint32, topic byte, doorKey, identity *ec.PublicKey, notAfter uint32) []byte {
	r.t.Helper()
	return r.stampOf(r.mw, sheet, kid, vout, topic, doorKey, identity, notAfter)
}

func (r *rig) stampOf(mw wallet.Interface, sheet *transaction.Transaction, kid [16]byte, vout uint32, topic byte, doorKey, identity *ec.PublicKey, notAfter uint32) []byte {
	r.t.Helper()
	in := postage.Interest{SheetKeyID: kid, NotAfter: notAfter}
	copy(in.Topic[:], bytes.Repeat([]byte{topic}, 32))
	copy(in.Identity[:], identity.Compressed())
	copy(in.Door[:], doorKey.Compressed())
	c, err := carrier.Mint(r.ctx, mw, orig, postage.InterestParams(kid, r.doorKey.PubKey()), in.Bytes(), sheet, vout)
	if err != nil {
		r.t.Fatal(err)
	}
	return append([]byte{door.ProofCarrier}, c.Bytes()...)
}

func topicOf(b byte) [32]byte {
	var t [32]byte
	copy(t[:], bytes.Repeat([]byte{b}, 32))
	return t
}

func TestTerms(t *testing.T) {
	r := newRig(t, 0)
	got, err := door.ParseTerms(r.d.Terms(""))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Door[:], r.doorKey.PubKey().Compressed()) || got.Period != 3600 || got.Floor != 100 ||
		got.Flags&door.FlagMadeOut == 0 || got.Accepts&(door.ModePostage|door.ModeSigned) != door.ModePostage|door.ModeSigned ||
		got.Requires != 0 || got.MaxObject != door.DefaultMaxObject {
		t.Fatalf("terms %+v", got)
	}
	if len(r.d.Terms("")) != door.TermsLen {
		t.Fatalf("terms are %d bytes, want %d", len(r.d.Terms("")), door.TermsLen)
	}
	if _, err := door.ParseTerms(make([]byte, door.TermsLen-1)); !errors.Is(err, door.ErrTerms) {
		t.Fatal("a short terms value parsed")
	}
}

func TestObject(t *testing.T) {
	r := newRig(t, 0)
	_, proof, _ := r.sheet(1, 2, 290)
	k := r.minter.PubKey().Compressed()
	for _, c := range []struct {
		name string
		key  []byte
		kind byte
		obj  []byte
		want door.Status
	}{
		{"unknown kind", k, 2, proof, door.StatusUnsupported},
		{"unsigned sender", nil, door.ObjectSheet, proof, door.StatusProofRefused},
		{"not a sheet", k, door.ObjectSheet, []byte("junk"), door.StatusProofRefused},
		{"sheet", k, door.ObjectSheet, proof, door.StatusOK},
		{"the same sheet again", k, door.ObjectSheet, proof, door.StatusOK},
		{"the same sheet from another key", key(0x50).PubKey().Compressed(), door.ObjectSheet, proof, door.StatusOK},
	} {
		if got := r.d.Object("p", c.key, c.kind, c.obj); got != c.want {
			t.Errorf("%s: %#x, want %#x", c.name, got, c.want)
		}
	}
}

func TestAdmit(t *testing.T) {
	r := newRig(t, 0)
	sheet, proof, kid := r.sheet(1, 6, 290)
	other, _, okid := r.sheet(2, 1, 291) // never handed over
	k := r.minter.PubKey()
	kb := k.Compressed()
	if got := r.d.Object("p", kb, door.ObjectSheet, proof); got != door.StatusOK {
		t.Fatalf("Object: %#x", got)
	}
	dk := r.doorKey.PubKey()
	A, B := topicOf(0xa), topicOf(0xb)

	if got := r.d.Admit("p", kb, A, nil); got != door.StatusProofRequired {
		t.Fatalf("no proof: %#x", got)
	}
	pa := r.stamp(sheet, kid, 0, 0xa, dk, k, 0)
	if got := r.d.Admit("p", kb, A, pa); got != door.StatusOK || r.synced != 1 {
		t.Fatalf("stamp: %#x, synced %d", got, r.synced)
	}
	if r.d.Live("p") != 1 || r.d.Live("q") != 0 {
		t.Fatalf("live %d", r.d.Live("p"))
	}
	if got := r.d.Admit("p", kb, A, nil); got != door.StatusOK {
		t.Fatalf("refresh: %#x", got)
	}
	if got := r.d.Admit("p", kb, A, pa); got != door.StatusOK {
		t.Fatalf("the same carrier again: %#x", got)
	}
	if got := r.d.Admit("q", kb, A, pa); got != door.StatusProofRefused {
		t.Fatalf("the same stamp for another principal: %#x", got)
	}

	for _, c := range []struct {
		name  string
		key   []byte
		topic [32]byte
		proof []byte
		want  door.Status
	}{
		{"names another topic", kb, B, r.stamp(sheet, kid, 1, 0xa, dk, k, 0), door.StatusProofRefused},
		{"names another door", kb, B, r.stamp(sheet, kid, 2, 0xb, key(0x44).PubKey(), k, 0), door.StatusProofRefused},
		{"signed by another key", key(0x50).PubKey().Compressed(), B, r.stamp(sheet, kid, 3, 0xb, dk, k, 0), door.StatusProofRefused},
		{"unsigned", nil, B, r.stamp(sheet, kid, 3, 0xb, dk, k, 0), door.StatusProofRefused},
		{"ended", kb, B, r.stamp(sheet, kid, 3, 0xb, dk, k, uint32(r.clock.Unix()-1)), door.StatusProofRefused},
		{"sheet not held", kb, B, r.stamp(other, okid, 0, 0xb, dk, k, 0), door.StatusProofUnknown},
		{"unknown proof kind", kb, B, append([]byte{9}, r.stamp(sheet, kid, 4, 0xb, dk, k, 0)[1:]...), door.StatusUnsupported},
	} {
		if got := r.d.Admit("p", c.key, c.topic, c.proof); got != c.want {
			t.Errorf("%s: %#x, want %#x", c.name, got, c.want)
		}
	}
	// A carrier refused for what it names does not spend its stamp.
	if got := r.d.Admit("p", kb, B, r.stamp(sheet, kid, 1, 0xb, dk, k, 0)); got != door.StatusOK {
		t.Fatalf("a stamp refused for another topic, then used for its own: %#x", got)
	}
	topicC := topicOf(0xc)
	if got := r.d.Admit("p", kb, topicC, r.stamp(sheet, kid, 1, 0xc, dk, k, 0)); got != door.StatusProofRefused {
		t.Fatalf("a used stamp for another topic: %#x", got)
	}

	// The period: held, then renew, then gone.
	r.clock = r.clock.Add(56 * time.Minute)
	if got := r.d.Admit("p", kb, A, nil); got != door.StatusProofEnding {
		t.Fatalf("near the end: %#x", got)
	}
	r.clock = r.clock.Add(5 * time.Minute)
	if got := r.d.Admit("p", kb, A, nil); got != door.StatusProofRequired || r.d.Live("p") != 0 {
		t.Fatalf("after the end: %#x, live %d", got, r.d.Live("p"))
	}
	// A fresh stamp holds it again; NotAfter shortens the period.
	end := uint32(r.clock.Add(2 * time.Minute).Unix())
	if got := r.d.Admit("p", kb, A, r.stamp(sheet, kid, 5, 0xa, dk, k, end)); got != door.StatusProofEnding {
		t.Fatalf("a stamp that ends in two minutes: %#x", got)
	}
}

func TestSyncFailureGrantsNothing(t *testing.T) {
	r := newRig(t, 0)
	sheet, proof, kid := r.sheet(1, 1, 290)
	kb := r.minter.PubKey().Compressed()
	r.d.Object("p", kb, door.ObjectSheet, proof)
	c := r.stamp(sheet, kid, 0, 1, r.doorKey.PubKey(), r.minter.PubKey(), 0)
	r.syncErr = errors.New("disk")
	if got := r.d.Admit("p", kb, topicOf(1), c); got != door.StatusProofUnknown {
		t.Fatalf("%#x, want %#x", got, door.StatusProofUnknown)
	}
	if r.d.Live("p") != 0 {
		t.Fatal("a stamp that could not be recorded holds a topic")
	}
	if got := r.d.Admit("p", kb, topicOf(1), c); got != door.StatusProofUnknown {
		t.Fatalf("a retry while the disk still fails: %#x", got)
	}
	// Another principal cannot take the pending stamp.
	if got := r.d.Admit("q", kb, topicOf(1), c); got != door.StatusProofRefused {
		t.Fatalf("the pending stamp for another principal: %#x", got)
	}
	r.syncErr = nil
	if got := r.d.Admit("p", kb, topicOf(1), c); got != door.StatusOK || r.d.Live("p") != 1 {
		t.Fatalf("the retry once the disk is back: %#x, live %d", got, r.d.Live("p"))
	}
}

// TestSheetHandedOverByAnother: a sheet another key handed over first
// still serves its own minter.
func TestSheetHandedOverByAnother(t *testing.T) {
	r := newRig(t, 0)
	sheet, proof, kid := r.sheet(1, 1, 290)
	if got := r.d.Object("x", key(0x50).PubKey().Compressed(), door.ObjectSheet, proof); got != door.StatusOK {
		t.Fatalf("Object: %#x", got)
	}
	kb := r.minter.PubKey().Compressed()
	if got := r.d.Admit("p", kb, topicOf(1), r.stamp(sheet, kid, 0, 1, r.doorKey.PubKey(), r.minter.PubKey(), 0)); got != door.StatusOK {
		t.Fatalf("%#x", got)
	}
}

// TestStampSeenUnderAnotherKey: a carrier someone else replays under their
// own key is refused without spending its stamp.
func TestStampSeenUnderAnotherKey(t *testing.T) {
	r := newRig(t, 0)
	sheet, proof, kid := r.sheet(1, 1, 290)
	kb := r.minter.PubKey().Compressed()
	r.d.Object("p", kb, door.ObjectSheet, proof)
	c := r.stamp(sheet, kid, 0, 1, r.doorKey.PubKey(), r.minter.PubKey(), 0)
	if got := r.d.Admit("x", key(0x50).PubKey().Compressed(), topicOf(1), c); got != door.StatusProofRefused {
		t.Fatalf("replayed: %#x", got)
	}
	if got := r.d.Admit("p", kb, topicOf(1), c); got != door.StatusOK {
		t.Fatalf("its sender, after: %#x", got)
	}
}

func TestSheetTotal(t *testing.T) {
	r := newRig(t, 0, func(c *door.Config) { c.MaxSheetsTotal = 1 })
	s1, p1, k1 := r.sheet(1, 1, 290)
	_, p2, _ := r.sheet(2, 1, 291)
	kb := r.minter.PubKey().Compressed()
	r.d.Object("p", kb, door.ObjectSheet, p1)
	if got := r.d.Admit("p", kb, topicOf(1), r.stamp(s1, k1, 0, 1, r.doorKey.PubKey(), r.minter.PubKey(), 0)); got != door.StatusOK {
		t.Fatalf("Admit: %#x", got)
	}
	if got := r.d.Object("q", key(0x50).PubKey().Compressed(), door.ObjectSheet, p2); got != door.StatusProofUnknown {
		t.Fatalf("full of sheets grants rest on: %#x", got)
	}
	r.clock = r.clock.Add(2 * time.Hour)
	if got := r.d.Object("q", key(0x50).PubKey().Compressed(), door.ObjectSheet, p2); got != door.StatusOK {
		t.Fatalf("after the grant ended: %#x", got)
	}
}

func TestSheetLimitAndExpire(t *testing.T) {
	r := newRig(t, 1)
	s1, p1, k1 := r.sheet(1, 1, 290)
	s2, p2, k2 := r.sheet(2, 1, 291)
	kb := r.minter.PubKey().Compressed()
	dk, k := r.doorKey.PubKey(), r.minter.PubKey()
	r.d.Object("p", kb, door.ObjectSheet, p1)
	r.clock = r.clock.Add(time.Second)
	r.d.Object("p", kb, door.ObjectSheet, p2)
	if got := r.d.Admit("p", kb, topicOf(1), r.stamp(s1, k1, 0, 1, dk, k, 0)); got != door.StatusProofUnknown {
		t.Fatalf("the sheet let go: %#x", got)
	}
	if got := r.d.Admit("p", kb, topicOf(2), r.stamp(s2, k2, 0, 2, dk, k, 0)); got != door.StatusOK {
		t.Fatalf("the sheet kept: %#x", got)
	}
	r.clock = r.clock.Add(2 * time.Hour)
	r.d.Expire(time.Hour)
	if r.d.Live("p") != 0 {
		t.Fatal("an ended grant survived Expire")
	}
	if got := r.d.Object("p", kb, door.ObjectSheet, p1); got != door.StatusOK {
		t.Fatalf("room for a sheet after Expire: %#x", got)
	}
}

func TestNew(t *testing.T) {
	if _, err := door.New(door.Config{Verifier: &postage.Verifier{}, Door: key(1).PubKey()}); err == nil {
		t.Fatal("a door whose stamps need not be made out to it")
	}
	to := postage.WalletBinder(walletOf(t, key(1)), orig)
	if _, err := door.New(door.Config{Verifier: &postage.Verifier{Policy: postage.Policy{To: to}}, Door: key(1).PubKey()}); err == nil {
		t.Fatal("a door with no record of stamps used")
	}
}

// TestStampOfAnotherIdentity: a sender who hands over a sheet of someone
// else's stamps cannot buy a topic with them; the carrier names its own
// identity, not the sender's.
func TestStampOfAnotherIdentity(t *testing.T) {
	r := newRig(t, 0)
	lKey := key(0x51)
	lw := walletOf(t, lKey)
	sheet, proof, kid := r.sheetOf(lw, 7, 1, 290)
	kb := r.minter.PubKey().Compressed()
	if got := r.d.Object("p", kb, door.ObjectSheet, proof); got != door.StatusOK {
		t.Fatalf("Object: %#x", got)
	}
	c := r.stampOf(lw, sheet, kid, 0, 1, r.doorKey.PubKey(), lKey.PubKey(), 0)
	if got := r.d.Admit("p", kb, topicOf(1), c); got != door.StatusProofRefused {
		t.Fatalf("%#x, want %#x", got, door.StatusProofRefused)
	}
}
