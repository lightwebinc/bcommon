package door_test

import (
	"sync"
	"testing"
	"time"

	"github.com/lightwebinc/bcommon/door"
	"github.com/lightwebinc/bcommon/postage"
)

// chanSource is a channel source: an answer per (key, channel).
// A pair it was not told of is answered unknown, made at fresh (an agent
// that is up and has no such channel).
type chanSource struct {
	mu    sync.Mutex
	m     map[[65]byte]door.ChannelAnswer
	fresh time.Time
}

func ck(key [33]byte, ch [32]byte) [65]byte {
	var k [65]byte
	copy(k[:33], key[:])
	copy(k[33:], ch[:])
	return k
}

func (s *chanSource) set(key []byte, ch [32]byte, a door.ChannelAnswer) {
	var k [33]byte
	copy(k[:], key)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[[65]byte]door.ChannelAnswer{}
	}
	s.m[ck(k, ch)] = a
}

func (s *chanSource) Channel(key [33]byte, ch [32]byte) door.ChannelAnswer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.m[ck(key, ch)]; ok {
		return a
	}
	return door.ChannelAnswer{State: door.ChannelUnknown, At: s.fresh}
}

func chanID(b byte) [32]byte {
	var c [32]byte
	for i := range c {
		c[i] = b
	}
	return c
}

func chanProof(c [32]byte) []byte { return append([]byte{door.ProofChannel}, c[:]...) }

// chanRig is a door of channels alone, its source and its clock.
type chanRig struct {
	src   *chanSource
	clock time.Time
	d     *door.Door
}

func newChanRig(t *testing.T, opts ...func(*door.Config)) *chanRig {
	t.Helper()
	r := &chanRig{clock: time.Unix(1_800_000_000, 0)}
	r.src = &chanSource{fresh: r.clock}
	cfg := door.Config{Channels: r.src, Door: key(0x43).PubKey(), Period: time.Hour, Renew: 5 * time.Second,
		ChannelMaxAge: time.Minute, Now: func() time.Time { return r.clock }}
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

func TestChannelNew(t *testing.T) {
	src := &chanSource{}
	dk := key(0x43).PubKey()
	if _, err := door.New(door.Config{Door: dk}); err == nil {
		t.Fatal("a door with neither a verifier nor a channel source")
	}
	if _, err := door.New(door.Config{Door: dk, Channels: src, OwnedTopic: true}); err == nil {
		t.Fatal("the owned-topic policy with no verifier")
	}
	if _, err := door.New(door.Config{Door: dk, Channels: src, Hosts: &postage.Verifier{Policy: postage.Policy{Seen: memSeen{}}}}); err == nil {
		t.Fatal("host evidence with no verifier")
	}
	if _, err := door.New(door.Config{Door: dk, Channels: src}); err != nil {
		t.Fatalf("a door of channels alone: %v", err)
	}
	d, err := door.New(door.Config{Channels: src})
	if err != nil {
		t.Fatalf("a door of channels alone, no key: %v", err)
	}
	if tm, _ := door.ParseTerms(d.Terms("")); tm.Door != ([33]byte{}) {
		t.Fatal("terms name a door")
	}
}

func TestChannelTerms(t *testing.T) {
	r := newChanRig(t)
	tm, err := door.ParseTerms(r.d.Terms(""))
	if err != nil {
		t.Fatal(err)
	}
	if tm.Accepts != door.ModeSigned|door.ModeChannel || tm.Flags != 0 || tm.Floor != 0 {
		t.Fatalf("terms of a door of channels alone: %+v", tm)
	}
	// A postage door with a channel source accepts both.
	pr := newRig(t, 4, func(c *door.Config) { c.Channels = &chanSource{}; c.Terms.LanePort = 7000 })
	tm, _ = door.ParseTerms(pr.d.Terms(""))
	if tm.Accepts != door.ModeSigned|door.ModePostage|door.ModeChannel || tm.Flags&door.FlagMadeOut == 0 || tm.LanePort != 7000 {
		t.Fatalf("terms: %+v", tm)
	}
	// Without a source, no channel mode.
	tm, _ = door.ParseTerms(newRig(t, 4).d.Terms(""))
	if tm.Accepts&door.ModeChannel != 0 {
		t.Fatal("channel mode with no source")
	}
}

func TestAdmitChannel(t *testing.T) {
	r := newChanRig(t)
	payer := key(0x51).PubKey().Compressed()
	other := key(0x52).PubKey().Compressed()
	ch := chanID(0xab)
	at := r.clock.Add(-10 * time.Second)

	r.src.set(payer, ch, door.ChannelAnswer{State: door.ChannelFunded, Remaining: 900, At: at, Window: 30 * time.Second})
	g, st := r.d.AdmitChannel("p", payer, ch)
	if st != door.StatusOK || g.Kind != door.ProofChannel || g.Channel != ch || g.Slow || g.Remaining != 900 ||
		!g.Until.Equal(at.Add(30*time.Second)) {
		t.Fatalf("funded: %v %+v", st, g)
	}
	// One registration: the channel admits only its payer's key.
	if _, st := r.d.AdmitChannel("p", other, ch); st != door.StatusProofRefused {
		t.Fatalf("another key: %v", st)
	}
	if _, st := r.d.AdmitChannel("p", payer, chanID(0xcd)); st != door.StatusProofRefused {
		t.Fatalf("unknown channel: %v", st)
	}
	if _, st := r.d.AdmitChannel("p", payer[:32], ch); st != door.StatusProofRefused {
		t.Fatalf("short key: %v", st)
	}

	cases := []struct {
		name string
		a    door.ChannelAnswer
		want door.Status
		slow bool
	}{
		{"lapsed", door.ChannelAnswer{State: door.ChannelLapsed, At: at, Window: 30 * time.Second}, door.StatusProofEnding, true},
		{"stopped", door.ChannelAnswer{State: door.ChannelStopped, At: at, Window: 30 * time.Second}, door.StatusProofRefused, false},
		{"unknown", door.ChannelAnswer{State: door.ChannelUnknown, At: at}, door.StatusProofRefused, false},
		{"no answer", door.ChannelAnswer{State: door.ChannelFunded}, door.StatusProofUnknown, false},
		{"older than its window", door.ChannelAnswer{State: door.ChannelFunded, At: at, Window: 10 * time.Second}, door.StatusProofUnknown, false},
		{"older than the door's bound", door.ChannelAnswer{State: door.ChannelFunded, At: r.clock.Add(-time.Minute), Window: time.Hour}, door.StatusProofUnknown, false},
		{"made in the future", door.ChannelAnswer{State: door.ChannelFunded, At: r.clock.Add(2 * time.Second)}, door.StatusProofUnknown, false},
		{"within the skew", door.ChannelAnswer{State: door.ChannelFunded, At: r.clock.Add(time.Second)}, door.StatusOK, false},
		{"ending soon", door.ChannelAnswer{State: door.ChannelFunded, At: at, Window: 14 * time.Second}, door.StatusProofEnding, false},
		{"invalid state", door.ChannelAnswer{State: 9, At: at}, door.StatusProofRefused, false},
	}
	for _, c := range cases {
		r.src.set(payer, ch, c.a)
		g, st := r.d.AdmitChannel("p", payer, ch)
		if st != c.want || g.Slow != c.slow {
			t.Errorf("%s: %v slow %v, want %v slow %v", c.name, st, g.Slow, c.want, c.slow)
		}
	}

	// A window past the door's bound is held to it; no window takes it.
	r.src.set(payer, ch, door.ChannelAnswer{State: door.ChannelFunded, At: at, Window: time.Hour})
	if g, _ := r.d.AdmitChannel("p", payer, ch); !g.Until.Equal(at.Add(time.Minute)) {
		t.Fatalf("until %v", g.Until)
	}
	r.src.set(payer, ch, door.ChannelAnswer{State: door.ChannelFunded, At: at})
	if g, _ := r.d.AdmitChannel("p", payer, ch); !g.Until.Equal(at.Add(time.Minute)) {
		t.Fatalf("until %v", g.Until)
	}

	// No source: unsupported.
	if _, st := newRig(t, 4).d.AdmitChannel("p", payer, ch); st != door.StatusUnsupported {
		t.Fatalf("no source: %v", st)
	}
}

func TestAdmitChannelPeriodBound(t *testing.T) {
	r := newChanRig(t, func(c *door.Config) { c.Period = 20 * time.Second; c.ChannelMaxAge = time.Hour })
	payer := key(0x51).PubKey().Compressed()
	ch := chanID(1)
	r.src.set(payer, ch, door.ChannelAnswer{State: door.ChannelFunded, At: r.clock, Window: time.Hour})
	if g, st := r.d.AdmitChannel("p", payer, ch); st != door.StatusOK || !g.Until.Equal(r.clock.Add(20*time.Second)) {
		t.Fatalf("%v %v", st, g.Until)
	}
}

func TestAdmitTopicByChannel(t *testing.T) {
	r := newChanRig(t)
	payer := key(0x51).PubKey().Compressed()
	ch := chanID(0xab)
	topic := topicOf(1)
	fresh := func(s door.ChannelState) {
		r.src.set(payer, ch, door.ChannelAnswer{State: s, Remaining: 5, At: r.clock, Window: 30 * time.Second})
	}

	if st := r.d.Admit("p", payer, topic, nil); st != door.StatusProofRequired {
		t.Fatalf("no proof: %v", st)
	}
	fresh(door.ChannelFunded)
	if st := r.d.Admit("p", payer, topic, chanProof(ch)[:20]); st != door.StatusProofRefused {
		t.Fatalf("short channel id: %v", st)
	}
	if st := r.d.Admit("p", payer, topic, append(chanProof(ch), 0)); st != door.StatusProofRefused {
		t.Fatalf("long channel id: %v", st)
	}
	if st := r.d.Admit("p", payer, topic, chanProof(ch)); st != door.StatusOK {
		t.Fatalf("funded: %v", st)
	}
	if n := r.d.Live("p"); n != 1 {
		t.Fatalf("live %d", n)
	}
	// A refresh asks after the channel again.
	r.clock = r.clock.Add(10 * time.Second)
	fresh(door.ChannelFunded)
	if st := r.d.Admit("p", payer, topic, nil); st != door.StatusOK {
		t.Fatalf("refresh: %v", st)
	}
	// Another key's refresh is not held by this channel.
	if st := r.d.Admit("p", key(0x52).PubKey().Compressed(), topic, nil); st != door.StatusProofRequired {
		t.Fatalf("another key: %v", st)
	}
	// Lapsed: held, ending.
	fresh(door.ChannelLapsed)
	if st := r.d.Admit("p", payer, topic, nil); st != door.StatusProofEnding {
		t.Fatalf("lapsed: %v", st)
	}
	// The agent goes quiet: once its last answer is older than its window
	// the door refuses (fail closed) and lets the topic go.
	r.clock = r.clock.Add(31 * time.Second)
	if st := r.d.Admit("p", payer, topic, nil); st != door.StatusProofUnknown {
		t.Fatalf("stale: %v", st)
	}
	if n := r.d.Live("p"); n != 0 {
		t.Fatalf("live after stale %d", n)
	}
	if st := r.d.Admit("p", payer, topic, nil); st != door.StatusProofRequired {
		t.Fatalf("let go: %v", st)
	}
	// Stopped, then paid.
	fresh(door.ChannelStopped)
	if st := r.d.Admit("p", payer, topic, chanProof(ch)); st != door.StatusProofRefused {
		t.Fatalf("stopped: %v", st)
	}
	fresh(door.ChannelFunded)
	if st := r.d.Admit("p", payer, topic, chanProof(ch)); st != door.StatusOK {
		t.Fatalf("paid: %v", st)
	}
	// Ended grants are dropped by Expire.
	r.clock = r.clock.Add(time.Minute)
	if n := r.d.Live("p"); n != 0 {
		t.Fatalf("live after end %d", n)
	}
	r.d.Expire(0)
	if st := r.d.Admit("p", payer, topic, nil); st != door.StatusProofRequired {
		t.Fatalf("expired: %v", st)
	}
}

func TestChannelDoorTakesNoStamps(t *testing.T) {
	r := newChanRig(t)
	payer := key(0x51).PubKey().Compressed()
	if st := r.d.Admit("p", payer, topicOf(1), []byte{door.ProofCarrier, 1, 2, 3}); st != door.StatusUnsupported {
		t.Fatalf("carrier: %v", st)
	}
	if st := r.d.Object("p", payer, door.ObjectSheet, []byte{1}); st != door.StatusUnsupported {
		t.Fatalf("sheet: %v", st)
	}
	if st := r.d.Object("p", payer, door.ObjectTopic, []byte{1}); st != door.StatusUnsupported {
		t.Fatalf("topic proof: %v", st)
	}
	if n, err := r.d.Recheck(t.Context()); n != 0 || err != nil {
		t.Fatalf("recheck %d %v", n, err)
	}
}

// A topic held by a stamp and by a channel counts once; a stamp's grant
// answers a refresh before the channel is asked.
func TestChannelBesideStamp(t *testing.T) {
	src := &chanSource{}
	r := newRig(t, 0, func(c *door.Config) { c.Channels = src; c.ChannelMaxAge = time.Hour })
	sheet, proof, kid := r.sheet(1, 2, 290)
	k := r.minter.PubKey()
	kb := k.Compressed()
	if st := r.d.Object("p", kb, door.ObjectSheet, proof); st != door.StatusOK {
		t.Fatalf("object: %v", st)
	}
	A, B := topicOf(0xa), topicOf(0xb)
	ch := chanID(7)
	src.set(kb, ch, door.ChannelAnswer{State: door.ChannelFunded, At: r.clock, Window: time.Hour})
	if st := r.d.Admit("p", kb, A, chanProof(ch)); st != door.StatusOK {
		t.Fatalf("channel: %v", st)
	}
	if st := r.d.Admit("p", kb, A, r.stamp(sheet, kid, 0, 0xa, r.doorKey.PubKey(), k, 0)); st != door.StatusOK {
		t.Fatalf("stamp: %v", st)
	}
	if st := r.d.Admit("p", kb, B, chanProof(ch)); st != door.StatusOK {
		t.Fatalf("channel B: %v", st)
	}
	if n := r.d.Live("p"); n != 2 {
		t.Fatalf("live %d, want 2", n)
	}
	// The channel stops: A stays held by its stamp, B is let go.
	src.set(kb, ch, door.ChannelAnswer{State: door.ChannelStopped, At: r.clock, Window: time.Minute})
	if st := r.d.Admit("p", kb, A, nil); st != door.StatusOK {
		t.Fatalf("A by its stamp: %v", st)
	}
	if st := r.d.Admit("p", kb, B, nil); st != door.StatusProofRefused {
		t.Fatalf("B stopped: %v", st)
	}
	if n := r.d.Live("p"); n != 1 {
		t.Fatalf("live %d, want 1", n)
	}
}

// With every default, a funded channel whose answer is fresh is OK: the
// stamp's renewal window (a tenth of an hour) is longer than an answer
// stands (a minute) and plays no part.
func TestAdmitChannelDefaults(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	src := &chanSource{fresh: now}
	d, err := door.New(door.Config{Channels: src, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	payer := key(0x51).PubKey().Compressed()
	ch := chanID(3)
	src.set(payer, ch, door.ChannelAnswer{State: door.ChannelFunded, At: now})
	if g, st := d.AdmitChannel("p", payer, ch); st != door.StatusOK || !g.Until.Equal(now.Add(door.DefaultChannelMaxAge)) {
		t.Fatalf("defaults: %v %v", st, g.Until)
	}
	if st := d.Admit("p", payer, topicOf(1), chanProof(ch)); st != door.StatusOK {
		t.Fatalf("topic with defaults: %v", st)
	}
}

// Ending begins once half the answer's standing time has passed: at half,
// not a moment before.
func TestAdmitChannelEndingBoundary(t *testing.T) {
	r := newChanRig(t)
	payer := key(0x51).PubKey().Compressed()
	ch := chanID(4)
	at := r.clock
	r.src.set(payer, ch, door.ChannelAnswer{State: door.ChannelFunded, At: at, Window: 20 * time.Second})
	r.clock = at.Add(10*time.Second - time.Nanosecond)
	if _, st := r.d.AdmitChannel("p", payer, ch); st != door.StatusOK {
		t.Fatalf("before half: %v", st)
	}
	r.clock = at.Add(10 * time.Second)
	if _, st := r.d.AdmitChannel("p", payer, ch); st != door.StatusProofEnding {
		t.Fatalf("at half: %v", st)
	}
	r.clock = at.Add(20*time.Second - time.Nanosecond)
	if _, st := r.d.AdmitChannel("p", payer, ch); st != door.StatusProofEnding {
		t.Fatalf("just before the end: %v", st)
	}
	r.clock = at.Add(20 * time.Second)
	if _, st := r.d.AdmitChannel("p", payer, ch); st != door.StatusProofUnknown {
		t.Fatalf("at the end: %v", st)
	}
}

// Ending is judged on the grant left after the period's cap, not on the
// answer's age alone: with a period shorter than the answer stands, a grant
// capped to the period that has less than half of its span left is ending
// although the answer is not yet half its age.
func TestAdmitChannelEndingAfterPeriodCap(t *testing.T) {
	r := newChanRig(t, func(c *door.Config) { c.Period = 20 * time.Second; c.ChannelMaxAge = time.Hour })
	payer := key(0x51).PubKey().Compressed()
	ch := chanID(5)
	at := r.clock
	r.src.set(payer, ch, door.ChannelAnswer{State: door.ChannelFunded, At: at, Window: time.Hour})
	if g, st := r.d.AdmitChannel("p", payer, ch); st != door.StatusOK || !g.Until.Equal(at.Add(20*time.Second)) {
		t.Fatalf("fresh: %v %v", st, g.Until)
	}
	// 25 minutes on: the answer stands 35 more, but the grant is capped to
	// 20 s of a 25 min 20 s span.
	r.clock = at.Add(25 * time.Minute)
	if g, st := r.d.AdmitChannel("p", payer, ch); st != door.StatusProofEnding || !g.Until.Equal(r.clock.Add(20*time.Second)) {
		t.Fatalf("capped: %v %v", st, g.Until)
	}
}
