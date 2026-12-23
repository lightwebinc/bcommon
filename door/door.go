// Package door is a hop's side of topic interest postage (BRC-223 wire
// version 1): the sheets senders handed over, the stamps each topic was
// bought with, and the hop's terms. It answers the questions of
// shard-common's interest.Authorizer (Object, Admit, Terms) in BRC-223's
// own status values, so a relay or an edge adapts it with a cast; message
// signatures are interestsig's, not the door's.
//
// One stamp buys one topic at one door for one period. A topic inside the
// free bound needs none (the receiver never asks). A sender hands the door
// a sheet once (Object); then, for each topic, a carrier on an unused stamp
// of it, naming the topic, the door and the sender's own key (Admit). The
// door checks the carrier against the sheet it holds, with no question to
// its header source, and the topic is held until the period ends, however
// often it is refreshed. A withdrawal frees the topic, not the stamp.
//
// A sender may instead fund a payment channel with the hop (Config.Channels,
// ProofChannel): a topic is then held while the hop's channel source vouches
// that the channel is funded for the sender's key, asked again on every
// refresh (channel.go).
//
// Under the owned-topic policy (Config.OwnedTopic) a bought topic must be
// a provable topic (postage.TopicName) the sender owns: the sender hands
// the door its ownership proof (ObjectTopic) before its first carrier for
// the topic.
package door

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/verify"
)

// Status is a BRC-223 status: the same values as shard-common's
// interest.Status.
type Status byte

// The statuses a door answers.
const (
	StatusOK            Status = 0x00
	StatusUnsupported   Status = 0x05
	StatusProofRequired Status = 0x07 // refused: this topic needs a stamp
	StatusProofUnknown  Status = 0x08 // refused for now: the sheet is not held, or the door could not decide
	StatusProofRefused  Status = 0x09 // refused: the stamp does not admit the topic
	StatusProofEnding   Status = 0x83 // held; the stamp's period ends soon, present a fresh one
)

// Proof and object kinds the door takes.
const (
	// ProofCarrier is the proof extension's kind 1: a raw carrier.
	ProofCarrier byte = 1
	// ObjectSheet is the PROOF message's kind 1: a sheet as Atomic BEEF
	// with its own Merkle path.
	ObjectSheet byte = 1
	// ObjectTopic is the PROOF message's kind 5: a provable topic's
	// ownership proof (postage.Verifier.ProveTopic), handed over by its
	// owner.
	ObjectTopic byte = 5
)

// Defaults.
const (
	DefaultPeriod         = time.Hour
	DefaultMaxSheets      = 16
	DefaultMaxSheetsTotal = 4096
	// A relay hands over the sheets of all its hosts under its own key, up
	// to 64 (interest-relay's MaxKept), so a key's host sheets are many.
	DefaultMaxHostSheets      = 64
	DefaultMaxHostSheetsTotal = 1024
	// DefaultMaxObject is the largest proof object the terms offer: the
	// receiver's own bound on a PROOF object.
	DefaultMaxObject         = 64 << 10
	DefaultMaxTopics         = 64
	DefaultMaxTopicsTotal    = 4096
	DefaultMaxHosts          = 16
	DefaultMaxEvidence       = 16384
	DefaultMaxSenderEvidence = 1024
	// proveWait bounds the header query of an ownership proof.
	proveWait = 10 * time.Second
)

// Config is a door's.
type Config struct {
	// Verifier checks sheets and carriers. Its Policy.To must be set: a
	// topic interest stamp is made out to the door. Its Policy.Seen must be
	// set: it is what makes a stamp single use. For a door that must not
	// let a stamp be used twice across a restart, it is a postage.Log,
	// synced by Sync. Any other Seen must refuse, inside Add, a height below
	// its floor (postage.ErrBelowFloor), or a prune can admit a stamp
	// twice. Admit is called with the receiver's lock held, so its header
	// source should answer the tip from memory.
	Verifier *postage.Verifier
	// Door is the door's identity key, D. A door of channels alone (no
	// Verifier) may have none: its terms then name no door.
	Door *ec.PublicKey
	// Period is how long one stamp holds a topic; 0 is DefaultPeriod.
	Period time.Duration
	// Renew is how long before the period ends the door answers
	// StatusProofEnding; 0 is a tenth of the period.
	Renew time.Duration
	// MaxSheets is how many sheets the door holds from one sender's key;
	// 0 is DefaultMaxSheets.
	MaxSheets int
	// MaxSheetsTotal is how many sheets the door holds in all; 0 is
	// DefaultMaxSheetsTotal.
	MaxSheetsTotal int
	// MaxHostSheets and MaxHostSheetsTotal are the same for host sheets:
	// a sheet that only the Hosts policy admits (its stamps are under the
	// door's floor, or its age past the door's). Host sheets are held apart
	// from the others and never let one go, so sheets that cost a host
	// little cannot push out a buyer's sheet. 0 is DefaultMaxHostSheets and
	// DefaultMaxHostSheetsTotal.
	MaxHostSheets, MaxHostSheetsTotal int
	// Terms is what the door offers. Door, Period, Floor, MaxAge and
	// MaxObject are filled from the rest of the config when zero; the
	// made-out flag and the signed and postage modes are always set.
	Terms Terms
	// Sync, when set, makes the record of stamps used durable before a
	// stamp is granted (postage.Log.Sync).
	Sync func() error
	// Grants, when set, is a file that keeps the grants across a restart:
	// rewritten whole, and replaced, on each new grant, and read by New,
	// which keeps the grants whose period has not ended. Without it a
	// restart forgets the grants, and a sender pays a fresh stamp for each
	// topic it bought, since its carrier's stamp is recorded as used.
	// Each door needs its own file. A file that does not parse stops New:
	// an operator looks, rather than every sender paying again. A save
	// costs a rewrite and two fsyncs per new grant, on the Admit call,
	// as Sync does.
	Grants string
	// OnGrantsError, when set, hears each failed save of Grants: the grant
	// holds, but a restart would forget it and its sender would pay again.
	OnGrantsError func(error)
	// OwnedTopic is the owned-topic policy: a bought topic must be a
	// provable topic the sender owns, proven by an ObjectTopic the sender
	// handed over. The terms carry FlagOwnedTopic. Ownership is held in
	// memory only: after a restart a buyer that is refused hands its proof
	// over again.
	OwnedTopic bool
	// MaxTopics is how many owned topics the door holds for one sender's
	// key, the oldest let go for a new one; 0 is DefaultMaxTopics.
	MaxTopics int
	// MaxTopicsTotal is how many owned topics the door holds in all, the
	// oldest let go for a new one; 0 is DefaultMaxTopicsTotal.
	MaxTopicsTotal int
	// Hosts, when set, takes host stamps (postage.HostProfile): a host's
	// evidence that it tied coin to a topic it wants, checked from headers
	// and held per sender, topic and host (Evidence). Its Policy.To must be
	// nil, since a host stamp is made out to no door, and its Policy.Seen
	// set: one carrier per stamp here. Its Seen may be the Verifier's when
	// that record does its own locking, as postage.Log does. Its policy
	// (floor, age) also admits a host's sheet the Verifier's would refuse.
	// The record is synced with the next grant's Sync, not on each
	// carrier: a carrier taken again after a restart ends when it would
	// have (Evidence). Its header source should be the Verifier's, which
	// Recheck asks. Nil takes none.
	Hosts *postage.Verifier
	// MaxHosts is how many hosts' evidence the door holds for one sender
	// and topic; 0 is DefaultMaxHosts.
	MaxHosts int
	// MaxEvidence is how many carriers of host evidence the door holds in
	// all; 0 is DefaultMaxEvidence.
	MaxEvidence int
	// MaxSenderEvidence is how many hosts' evidence the door holds for one
	// sender over all its topics, so no sender fills the door; 0 is
	// DefaultMaxSenderEvidence.
	MaxSenderEvidence int
	// Channels, when set, takes channel proofs (ProofChannel): a sender
	// that funds a payment channel with this hop, answered by the hop's
	// channel agent through this source. The terms carry ModeChannel. Nil
	// takes none.
	Channels ChannelSource
	// ChannelMaxAge bounds how long a source's answer stands (the answer's
	// own window, when shorter, is taken); 0 is DefaultChannelMaxAge. An
	// older answer is refused for now (PROOF-UNKNOWN).
	ChannelMaxAge time.Duration
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// ownKey is an owned topic: the owner's key and the TopicID.
type ownKey struct {
	key   string
	topic [32]byte
}

// ownHeld is an ownership held: when it was proven, and the block of its
// sheet, which Recheck asks after.
type ownHeld struct {
	at     time.Time
	root   chainhash.Hash
	height uint32
}

type heldSheet struct {
	s     *postage.Sheet
	key   string // who handed it over first: whose count it is in
	added time.Time
	host  bool // admitted only by the Hosts policy: counted apart
}

type grantKey struct {
	principal string
	topic     [32]byte
}

type grant struct {
	key     string
	carrier [32]byte
	sheet   chainhash.Hash
	until   time.Time
}

// pending is a stamp that passed but could not be made durable: a retry
// with the same carrier syncs again and grants, since the stamp is already
// recorded as used.
type pending struct {
	gk grantKey
	g  grant
}

// Door holds a hop's sheets and grants. It is safe for concurrent use.
//
// Grants are held in memory, and in Config.Grants when set. Without that
// file, after a restart a sender presents a fresh stamp for each topic it
// buys, since the record of stamps used survives (a postage.Log) and the
// grants do not.
type Door struct {
	cfg     Config
	profile postage.Profile
	door    [33]byte
	terms   []byte

	mu     sync.Mutex
	sheets map[chainhash.Hash]*heldSheet
	perKey map[string]int
	// perKeyHost and hostSheets count the host sheets apart (heldSheet.host).
	perKeyHost map[string]int
	hostSheets int
	grants     map[grantKey]grant
	chanGrants map[grantKey]chanGrant // topics channels hold
	pending    map[[32]byte]pending
	owned      map[ownKey]ownHeld
	ownedBy    map[string]int
	// evidence is, for each sender and topic, the hosts whose evidence the
	// door holds, by carrier; carriers is each carrier checked.
	evidence map[evKey]map[string][32]byte
	carriers map[[32]byte]*hostEvidence
	bySender map[string]int // hosts held per sender, over all its topics
	// waiting is host evidence on a sheet not yet held, by sheet: it is
	// taken when the sheet is handed over (Object), since a relay may pass
	// the evidence up before the sheet.
	waiting   map[chainhash.Hash][]waitingEvidence
	nWaiting  int
	waitingBy map[string]int
	saveErr   error  // the last save of Config.Grants, nil once one works
	gen       uint64 // grants changed: a save of an older one is skipped

	saveMu sync.Mutex // one save at a time, outside mu
	saved  uint64     // the gen last written
}

// New is a door under cfg.
func New(cfg Config) (*Door, error) {
	switch {
	case cfg.Verifier == nil && cfg.Channels == nil:
		return nil, errors.New("door: a verifier whose stamps are made out to the door, or a channel source, is required")
	case cfg.Verifier == nil && (cfg.Hosts != nil || cfg.OwnedTopic):
		return nil, errors.New("door: host evidence and the owned-topic policy need a verifier")
	case cfg.Verifier != nil && cfg.Verifier.Policy.To == nil:
		return nil, errors.New("door: a verifier whose stamps are made out to the door is required")
	case cfg.Verifier != nil && cfg.Verifier.Policy.Seen == nil:
		return nil, errors.New("door: a verifier with a record of stamps used (Policy.Seen) is required")
	}
	if cfg.Door == nil && cfg.Verifier != nil {
		return nil, errors.New("door: the door's key is required")
	}
	if cfg.Hosts != nil && (cfg.Hosts.Policy.To != nil || cfg.Hosts.Policy.Seen == nil) {
		return nil, errors.New("door: the host verifier must take stamps made out to no door (Policy.To nil) and keep a record of stamps used (Policy.Seen)")
	}
	if cfg.MaxHosts <= 0 {
		cfg.MaxHosts = DefaultMaxHosts
	}
	if cfg.MaxEvidence <= 0 {
		cfg.MaxEvidence = DefaultMaxEvidence
	}
	if cfg.MaxSenderEvidence <= 0 {
		cfg.MaxSenderEvidence = DefaultMaxSenderEvidence
	}
	if cfg.Period <= 0 {
		cfg.Period = DefaultPeriod
	}
	if cfg.Renew <= 0 || cfg.Renew >= cfg.Period {
		cfg.Renew = cfg.Period / 10
	}
	if cfg.MaxSheets <= 0 {
		cfg.MaxSheets = DefaultMaxSheets
	}
	if cfg.MaxSheetsTotal <= 0 {
		cfg.MaxSheetsTotal = DefaultMaxSheetsTotal
	}
	if cfg.MaxHostSheets <= 0 {
		cfg.MaxHostSheets = DefaultMaxHostSheets
	}
	if cfg.MaxHostSheetsTotal <= 0 {
		cfg.MaxHostSheetsTotal = DefaultMaxHostSheetsTotal
	}
	if cfg.MaxTopics <= 0 {
		cfg.MaxTopics = DefaultMaxTopics
	}
	if cfg.MaxTopicsTotal <= 0 {
		cfg.MaxTopicsTotal = DefaultMaxTopicsTotal
	}
	if cfg.ChannelMaxAge <= 0 {
		cfg.ChannelMaxAge = DefaultChannelMaxAge
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	d := &Door{chanGrants: map[grantKey]chanGrant{}, cfg: cfg, profile: postage.InterestProfile(), sheets: map[chainhash.Hash]*heldSheet{},
		perKey: map[string]int{}, perKeyHost: map[string]int{}, grants: map[grantKey]grant{}, pending: map[[32]byte]pending{},
		owned: map[ownKey]ownHeld{}, ownedBy: map[string]int{},
		evidence: map[evKey]map[string][32]byte{}, carriers: map[[32]byte]*hostEvidence{}, bySender: map[string]int{},
		waiting: map[chainhash.Hash][]waitingEvidence{}, waitingBy: map[string]int{}}
	if cfg.Door != nil {
		copy(d.door[:], cfg.Door.Compressed())
	}
	if cfg.Grants != "" {
		gs, err := loadGrants(cfg.Grants, cfg.Now(), cfg.Period)
		if err != nil {
			return nil, err
		}
		d.grants = gs
	}
	t := cfg.Terms
	if t.Door == ([33]byte{}) {
		t.Door = d.door
	}
	if t.Period == 0 {
		t.Period = uint32(cfg.Period / time.Second) //nolint:gosec // a period in seconds
	}
	if t.MaxObject == 0 {
		t.MaxObject = DefaultMaxObject
	}
	if v := cfg.Verifier; v != nil {
		if t.Floor == 0 {
			t.Floor = v.Policy.MinValue
		}
		if t.MaxAge == 0 {
			t.MaxAge = v.Policy.MaxAge
		}
		t.Flags |= FlagMadeOut
		t.Accepts |= ModePostage
	}
	if cfg.OwnedTopic {
		t.Flags |= FlagOwnedTopic
	}
	if cfg.Channels != nil {
		t.Accepts |= ModeChannel
	}
	// A stamp or a channel admits a topic for the key that signed the
	// message, so the door takes signed messages; it does not require
	// them, because a topic inside the free bound needs neither.
	t.Accepts |= ModeSigned
	d.terms = t.Bytes()
	return d, nil
}

// Terms is the terms value the door offers every sender.
func (d *Door) Terms(string) []byte { return d.terms }

// Object takes a proof object a sender handed over. A sheet is checked
// once (postage.Verifier.AddSheet) and held for whoever presents its
// stamps: it is counted against the key that handed it over first, up to
// MaxSheets a key, and the oldest of that key's is let go for a new one.
// When the door holds MaxSheetsTotal, the oldest sheet no grant rests on
// is let go; when every one holds a grant, the sheet is refused for now.
// An unsigned sender (key nil) hands over nothing.
//
// An ownership proof (ObjectTopic) is checked (postage.Verifier.ProveTopic)
// and held for its owner, who must be the sender: another sender's proof is
// refused. It is taken whether the owned-topic policy is on or not.
func (d *Door) Object(_ string, key []byte, kind byte, object []byte) Status {
	if kind == ObjectTopic {
		return d.ownTopic(key, object)
	}
	if kind != ObjectSheet || d.cfg.Verifier == nil {
		return StatusUnsupported
	}
	if len(key) == 0 {
		return StatusProofRefused
	}
	s, code, _ := d.cfg.Verifier.AddSheet(context.Background(), object, d.profile)
	host := false
	if h := d.cfg.Hosts; h != nil && code != verify.Verified && code != verify.Error {
		// A host's sheet, under the host policy's own floor and age.
		s, code, _ = h.AddSheet(context.Background(), object, d.profile)
		host = true
	}
	switch {
	case code == verify.Error:
		return StatusProofUnknown
	case code != verify.Verified:
		return StatusProofRefused
	}
	st, ws := d.holdSheet(s, string(key), host)
	for _, w := range ws {
		d.Evidence(w.principal, w.key, w.topic, w.raw)
	}
	return st
}

// holdSheet holds a checked sheet and returns the evidence waiting on it.
// A host sheet (host) is held in its own pool: it lets go only of host
// sheets, and is let go only for one. A sheet held as a host sheet that
// is handed over again and passes the door's own policy moves to the
// other pool.
func (d *Door) holdSheet(s *postage.Sheet, k string, host bool) (Status, []waitingEvidence) {
	now := d.cfg.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if h, ok := d.sheets[s.ID()]; ok {
		if !h.host || host {
			return StatusOK, d.takeWaitingLocked(s.ID())
		}
		// It now passes the door's own policy: hold it as such, or keep it
		// where it is when there is no room.
		if st := d.sheetRoomLocked(h.key, false, now); st != StatusOK {
			return StatusOK, d.takeWaitingLocked(s.ID())
		}
		added, first := h.added, h.key
		d.drop(s.ID())
		d.addLocked(s, first, false, added)
		return StatusOK, d.takeWaitingLocked(s.ID())
	}
	if st := d.sheetRoomLocked(k, host, now); st != StatusOK {
		return st, nil
	}
	d.addLocked(s, k, host, now)
	return StatusOK, d.takeWaitingLocked(s.ID())
}

// sheetRoomLocked makes room in a pool for one more sheet from key k: the
// oldest of k's is let go past its own cap, and past the pool's total the
// oldest no grant or evidence rests on. PROOF-UNKNOWN when every one in a
// full pool is in use. The caller holds d.mu.
func (d *Door) sheetRoomLocked(k string, host bool, now time.Time) Status {
	perKey, maxKey, maxTotal, total := d.perKey, d.cfg.MaxSheets, d.cfg.MaxSheetsTotal, len(d.sheets)-d.hostSheets
	if host {
		perKey, maxKey, maxTotal, total = d.perKeyHost, d.cfg.MaxHostSheets, d.cfg.MaxHostSheetsTotal, d.hostSheets
	}
	if perKey[k] >= maxKey {
		if d.dropOldest(func(h *heldSheet) bool { return h.host == host && h.key == k }, nil) {
			total--
		}
	}
	if total >= maxTotal {
		used := d.usedSheets(now)
		if !d.dropOldest(func(h *heldSheet) bool { return h.host == host }, used) {
			return StatusProofUnknown
		}
	}
	return StatusOK
}

// addLocked holds a sheet in its pool. The caller holds d.mu.
func (d *Door) addLocked(s *postage.Sheet, k string, host bool, added time.Time) {
	d.sheets[s.ID()] = &heldSheet{s: s, key: k, added: added, host: host}
	if host {
		d.perKeyHost[k]++
		d.hostSheets++
		return
	}
	d.perKey[k]++
}

// ownTopic takes an ownership proof from the sender whose key is key.
func (d *Door) ownTopic(key, object []byte) Status {
	if d.cfg.Verifier == nil {
		return StatusUnsupported
	}
	if len(key) != 33 {
		return StatusProofRefused
	}
	ctx, cancel := context.WithTimeout(context.Background(), proveWait)
	defer cancel()
	tp, code, _ := d.cfg.Verifier.ProveTopic(ctx, object, nil)
	switch {
	case code == verify.Error:
		return StatusProofUnknown
	case code != verify.Verified:
		return StatusProofRefused
	}
	if !bytes.Equal(tp.Owner[:], key) {
		return StatusProofRefused
	}
	ok := ownKey{key: string(key), topic: tp.ID}
	now := d.cfg.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	held := ownHeld{at: now, root: tp.Root, height: tp.Height}
	if _, ok2 := d.owned[ok]; ok2 {
		d.owned[ok] = held
		return StatusOK
	}
	// An ownership a live grant rests on is never let go: a flood of
	// proofs from throwaway keys cannot cost an owner its renewals.
	live := d.liveOwned(now)
	if d.ownedBy[ok.key] >= d.cfg.MaxTopics &&
		!d.dropOwned(func(k ownKey) bool { return k.key == ok.key }, live) {
		return StatusProofUnknown
	}
	if len(d.owned) >= d.cfg.MaxTopicsTotal && !d.dropOwned(func(ownKey) bool { return true }, live) {
		return StatusProofUnknown
	}
	d.owned[ok] = held
	d.ownedBy[ok.key]++
	return StatusOK
}

// liveOwned names the owned topics a grant in its period rests on. The
// caller holds d.mu.
func (d *Door) liveOwned(now time.Time) map[ownKey]bool {
	live := map[ownKey]bool{}
	for gk, g := range d.grants {
		if now.Before(g.until) {
			live[ownKey{key: g.key, topic: gk.topic}] = true
		}
	}
	return live
}

// dropOwned lets go of the oldest owned topic match takes that no live
// grant rests on, and reports whether it let one go. The caller holds d.mu.
func (d *Door) dropOwned(match func(ownKey) bool, live map[ownKey]bool) bool {
	var oldest ownKey
	var at time.Time
	for k, h := range d.owned {
		if match(k) && !live[k] && (at.IsZero() || h.at.Before(at)) {
			oldest, at = k, h.at
		}
	}
	if at.IsZero() {
		return false
	}
	delete(d.owned, oldest)
	d.ownedBy[oldest.key]--
	if d.ownedBy[oldest.key] <= 0 {
		delete(d.ownedBy, oldest.key)
	}
	return true
}

// Owns reports whether the door holds the sender key's ownership of topic.
func (d *Door) Owns(key []byte, topic [32]byte) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.owned[ownKey{key: string(key), topic: topic}]
	return ok
}

// dropOldest lets go of the oldest sheet that match takes and no grant in
// used rests on. The caller holds d.mu.
func (d *Door) dropOldest(match func(*heldSheet) bool, used map[chainhash.Hash]bool) bool {
	var oldest chainhash.Hash
	var at time.Time
	for id, h := range d.sheets {
		if match(h) && !used[id] && (at.IsZero() || h.added.Before(at)) {
			oldest, at = id, h.added
		}
	}
	if at.IsZero() {
		return false
	}
	d.drop(oldest)
	return true
}

func (d *Door) drop(id chainhash.Hash) {
	h := d.sheets[id]
	delete(d.sheets, id)
	perKey := d.perKey
	if h.host {
		perKey = d.perKeyHost
		d.hostSheets--
	}
	perKey[h.key]--
	if perKey[h.key] <= 0 {
		delete(perKey, h.key)
	}
}

// usedSheets drops the grants that have ended and names the sheets the
// rest rest on. The caller holds d.mu.
func (d *Door) usedSheets(now time.Time) map[chainhash.Hash]bool {
	used := map[chainhash.Hash]bool{}
	for gk, g := range d.grants {
		if !now.Before(g.until) {
			delete(d.grants, gk)
			continue
		}
		used[g.sheet] = true
	}
	for _, e := range d.carriers {
		if now.Before(e.until) {
			used[e.sheet] = true
		}
	}
	return used
}

// Admit decides a topic the receiver's bound counts against the quota.
// proof is the record's proof extension value (its kind, then the
// carrier or the channel id), or nil on a refresh. A channel proof
// (ProofChannel) is answered by AdmitChannel, and a refresh of a topic a
// channel holds asks after the channel again. The carrier must name this topic, this
// door and the key that signed the message, on a stamp of a sheet the
// door holds; an unsigned sender buys nothing. A carrier that names
// anything else is refused before its stamp is checked, so the stamp is
// not spent.
//
// The receiver calls Admit with its lock held. A carrier costs one script
// check (postage.Verifier.CheckOn) and, when Sync is set, one sync of the
// record of stamps used; a refresh costs a map lookup.
func (d *Door) Admit(principal string, key []byte, topic [32]byte, proof []byte) Status {
	now := d.cfg.Now()
	gk := grantKey{principal: principal, topic: topic}
	d.mu.Lock()
	g, held := d.grants[gk]
	if held && !now.Before(g.until) {
		delete(d.grants, gk)
		held = false
	}
	d.mu.Unlock()

	if len(proof) == 0 {
		if held && g.key == string(key) {
			return d.standing(g, now)
		}
		if st, ok := d.channelRefresh(gk, key); ok {
			return st
		}
		return StatusProofRequired
	}
	if proof[0] == ProofChannel {
		return d.admitChannel(gk, key, proof[1:])
	}
	if proof[0] != ProofCarrier || d.cfg.Verifier == nil {
		return StatusUnsupported
	}
	if len(key) != 33 {
		return StatusProofRefused
	}
	raw := proof[1:]
	txid := sha256d(raw)
	if held && g.carrier == txid && g.key == string(key) {
		// The same carrier again, as a refresh resends it.
		return d.standing(g, now)
	}
	if st, ok := d.retry(gk, txid, string(key), now); ok {
		return st
	}

	// What the carrier claims, before its stamp is spent.
	pk, err := postage.PeekCarrier(raw, d.cfg.Verifier.MaxBytes, d.profile)
	if err != nil {
		return StatusProofRefused
	}
	in, err := postage.ParseInterest(pk.Payload)
	if err != nil || in.Topic != topic || in.Door != d.door || !bytes.Equal(in.Identity[:], key) {
		return StatusProofRefused
	}
	if d.cfg.OwnedTopic && !d.Owns(key, topic) {
		// Not PROOF-UNKNOWN: an old buyer answers that with its sheet
		// again, and would loop. A buyer under the policy hands over its
		// ownership proof and retries once.
		return StatusProofRefused
	}
	until := now.Add(d.cfg.Period)
	if in.NotAfter != 0 {
		end := time.Unix(int64(in.NotAfter), 0)
		if !now.Before(end) {
			return StatusProofRefused
		}
		if end.Before(until) {
			until = end
		}
	}
	d.mu.Lock()
	h := d.sheets[pk.Sheet]
	d.mu.Unlock()
	if h == nil {
		return StatusProofUnknown
	}

	st, code, _ := d.cfg.Verifier.CheckOn(context.Background(), h.s, raw, d.profile)
	switch {
	case code == verify.Error:
		return StatusProofUnknown
	case code != verify.Verified:
		return StatusProofRefused
	}
	if !bytes.Equal(st.Payload, pk.Payload) {
		// CheckOn read the same bytes; this is a guard, not a path.
		return StatusProofRefused
	}
	ng := grant{key: string(key), carrier: txid, sheet: st.Outpoint.Txid, until: until}
	if d.cfg.Sync != nil {
		if err := d.cfg.Sync(); err != nil {
			// The stamp is recorded as used but not yet durable: hold it so
			// the sender's retry with this carrier completes.
			d.mu.Lock()
			d.pending[txid] = pending{gk: gk, g: ng}
			d.mu.Unlock()
			return StatusProofUnknown
		}
	}
	d.mu.Lock()
	d.grants[gk] = ng
	snap := d.snapshot()
	d.mu.Unlock()
	d.save(snap)
	return d.standing(ng, now)
}

// retry completes a carrier whose stamp passed but whose sync failed.
func (d *Door) retry(gk grantKey, txid [32]byte, key string, now time.Time) (Status, bool) {
	d.mu.Lock()
	p, ok := d.pending[txid]
	d.mu.Unlock()
	if !ok || p.gk != gk || p.g.key != key {
		return 0, false
	}
	if !now.Before(p.g.until) {
		d.mu.Lock()
		delete(d.pending, txid)
		d.mu.Unlock()
		return StatusProofRefused, true
	}
	if d.cfg.Sync != nil {
		if err := d.cfg.Sync(); err != nil {
			return StatusProofUnknown, true
		}
	}
	d.mu.Lock()
	delete(d.pending, txid)
	d.grants[gk] = p.g
	snap := d.snapshot()
	d.mu.Unlock()
	d.save(snap)
	return d.standing(p.g, now), true
}

func (d *Door) standing(g grant, now time.Time) Status {
	if g.until.Sub(now) <= d.cfg.Renew {
		return StatusProofEnding
	}
	return StatusOK
}

// Live is how many topics stamps and channels hold for the principal now:
// what the receiver's quota adds to the slots granted by hand. A topic the
// sender withdrew still counts until its period ends, as the stamp was
// bought for the period (a channel's, until its grant ends); every topic
// past the quota still needs its own grant.
func (d *Door) Live(principal string) int {
	now := d.cfg.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for gk, g := range d.grants {
		if gk.principal == principal && now.Before(g.until) {
			n++
		}
	}
	return n + d.liveChannelTopics(principal, now)
}

// Expire drops the grants whose period has ended, the channel grants that
// have ended, the pending stamps whose
// period has ended, and the sheets no grant rests on that were handed over
// longer ago than keep. A hop calls it now and then; Admit and Object drop
// what they meet ended in any case.
func (d *Door) Expire(keep time.Duration) {
	now := d.cfg.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	used := d.usedSheets(now)
	for id, p := range d.pending {
		if !now.Before(p.g.until) {
			delete(d.pending, id)
		}
	}
	for id, h := range d.sheets {
		if !used[id] && now.Sub(h.added) > keep {
			d.drop(id)
		}
	}
	d.expireEvidence(now)
	d.expireChannels(now)
}

func sha256d(b []byte) [32]byte {
	first := sha256.Sum256(b)
	return sha256.Sum256(first[:])
}
