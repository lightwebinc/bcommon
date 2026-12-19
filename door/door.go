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
)

// Defaults.
const (
	DefaultPeriod    = time.Hour
	DefaultMaxSheets = 16
)

// Config is a door's.
type Config struct {
	// Verifier checks sheets and carriers. Its Policy.To must be set: a
	// topic interest stamp is made out to the door. Its Policy.Seen, for a
	// door that must not let a stamp be used twice across a restart, is a
	// postage.Log, synced by Sync. Admit is called with the receiver's lock
	// held, so its header source should answer the tip from memory.
	Verifier *postage.Verifier
	// Door is the door's identity key, D.
	Door *ec.PublicKey
	// Period is how long one stamp holds a topic; 0 is DefaultPeriod.
	Period time.Duration
	// Renew is how long before the period ends the door answers
	// StatusProofEnding; 0 is a tenth of the period.
	Renew time.Duration
	// MaxSheets is how many sheets the door holds for one sender's key;
	// 0 is DefaultMaxSheets.
	MaxSheets int
	// Terms is what the door offers. Door, Period, Floor and the made-out
	// flag are filled from the rest of the config when zero.
	Terms Terms
	// Sync, when set, makes the record of stamps used durable before a
	// stamp is granted (postage.Log.Sync).
	Sync func() error
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

type heldSheet struct {
	s     *postage.Sheet
	key   string
	added time.Time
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

// Door holds a hop's sheets and grants. It is safe for concurrent use.
type Door struct {
	cfg     Config
	profile postage.Profile
	door    [33]byte
	terms   []byte

	mu     sync.Mutex
	sheets map[chainhash.Hash]*heldSheet
	perKey map[string]int
	grants map[grantKey]grant
}

// New is a door under cfg.
func New(cfg Config) (*Door, error) {
	if cfg.Verifier == nil || cfg.Verifier.Policy.To == nil {
		return nil, errors.New("door: a verifier whose stamps are made out to the door is required")
	}
	if cfg.Door == nil {
		return nil, errors.New("door: the door's key is required")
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
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	d := &Door{cfg: cfg, profile: postage.InterestProfile(), sheets: map[chainhash.Hash]*heldSheet{},
		perKey: map[string]int{}, grants: map[grantKey]grant{}}
	copy(d.door[:], cfg.Door.Compressed())
	t := cfg.Terms
	if t.Door == ([33]byte{}) {
		t.Door = d.door
	}
	if t.Period == 0 {
		t.Period = uint32(cfg.Period / time.Second) //nolint:gosec // a period in seconds
	}
	if t.Floor == 0 {
		t.Floor = cfg.Verifier.Policy.MinValue
	}
	if t.MaxAge == 0 {
		t.MaxAge = cfg.Verifier.Policy.MaxAge
	}
	t.Flags |= FlagMadeOut
	t.Accepts |= ModePostage
	d.terms = t.Bytes()
	return d, nil
}

// Terms is the terms value the door offers every sender.
func (d *Door) Terms(string) []byte { return d.terms }

// Object takes a proof object a sender handed over. A sheet is checked
// once (postage.Verifier.AddSheet) and held for the sender's key, up to
// MaxSheets a key; the oldest is let go for a new one. An unsigned sender
// (key nil) hands over nothing.
func (d *Door) Object(_ string, key []byte, kind byte, object []byte) Status {
	if kind != ObjectSheet {
		return StatusUnsupported
	}
	if len(key) == 0 {
		return StatusProofRefused
	}
	s, code, _ := d.cfg.Verifier.AddSheet(context.Background(), object, d.profile)
	switch {
	case code == verify.Error:
		return StatusProofUnknown
	case code != verify.Verified:
		return StatusProofRefused
	}
	k := string(key)
	d.mu.Lock()
	defer d.mu.Unlock()
	if h, ok := d.sheets[s.ID()]; ok {
		if h.key != k {
			// One sheet, one sender: whoever first handed it over.
			return StatusProofRefused
		}
		return StatusOK
	}
	if d.perKey[k] >= d.cfg.MaxSheets {
		var oldest chainhash.Hash
		var at time.Time
		for id, h := range d.sheets {
			if h.key == k && (at.IsZero() || h.added.Before(at)) {
				oldest, at = id, h.added
			}
		}
		delete(d.sheets, oldest)
		d.perKey[k]--
	}
	d.sheets[s.ID()] = &heldSheet{s: s, key: k, added: d.cfg.Now()}
	d.perKey[k]++
	return StatusOK
}

// Admit decides a topic the receiver's bound counts against the quota.
// proof is the record's proof extension value (its kind, then the
// carrier), or nil on a refresh. The carrier must name this topic, this
// door and the key that signed the message, on a stamp of a sheet the
// door holds; an unsigned sender buys nothing.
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
		return StatusProofRequired
	}
	if proof[0] != ProofCarrier {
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
	sheetID, _, err := postage.SheetOf(raw, d.cfg.Verifier.MaxBytes)
	if err != nil {
		return StatusProofRefused
	}
	d.mu.Lock()
	h := d.sheets[sheetID]
	d.mu.Unlock()
	if h == nil {
		return StatusProofUnknown
	}
	if h.key != string(key) {
		return StatusProofRefused
	}
	st, code, _ := d.cfg.Verifier.CheckOn(context.Background(), h.s, raw, d.profile)
	switch {
	case code == verify.Error:
		return StatusProofUnknown
	case code != verify.Verified:
		return StatusProofRefused
	}
	in, err := postage.ParseInterest(st.Payload)
	if err != nil || in.Topic != topic || in.Door != d.door || !bytes.Equal(in.Identity[:], key) {
		// Stamps are used when they pass, so one that names something else
		// is spent on nothing: the sender signed it so.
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
	if d.cfg.Sync != nil {
		if err := d.cfg.Sync(); err != nil {
			return StatusProofUnknown
		}
	}
	ng := grant{key: string(key), carrier: txid, sheet: st.Outpoint.Txid, until: until}
	d.mu.Lock()
	d.grants[gk] = ng
	d.mu.Unlock()
	return d.standing(ng, now)
}

func (d *Door) standing(g grant, now time.Time) Status {
	if g.until.Sub(now) <= d.cfg.Renew {
		return StatusProofEnding
	}
	return StatusOK
}

// Live is how many topics stamps hold for the principal now: what the
// receiver's quota adds to the slots granted by hand.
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
	return n
}

// Expire drops the grants whose period has ended and the sheets no
// grant rests on that were handed over longer ago than keep. A hop calls
// it now and then; Admit drops a grant it meets ended in any case.
func (d *Door) Expire(keep time.Duration) {
	now := d.cfg.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	for gk, g := range d.grants {
		if !now.Before(g.until) {
			delete(d.grants, gk)
		}
	}
	used := map[chainhash.Hash]bool{}
	for _, g := range d.grants {
		used[g.sheet] = true
	}
	for id, h := range d.sheets {
		if !used[id] && now.Sub(h.added) > keep {
			delete(d.sheets, id)
			d.perKey[h.key]--
			if d.perKey[h.key] <= 0 {
				delete(d.perKey, h.key)
			}
		}
	}
}

func sha256d(b []byte) [32]byte {
	first := sha256.Sum256(b)
	return sha256.Sum256(first[:])
}
