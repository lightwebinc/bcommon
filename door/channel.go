package door

import (
	"time"
)

// The channel: a proof of the proof extension's kind 2, the 32-byte id of
// a payment channel the sender funds with this hop. A stamp buys a topic
// for one period; a channel pays as it goes, so the door asks after it on
// every new topic and every refresh, and holds a topic only while its
// source's answer stands. The door does not speak the channel's protocol:
// a ChannelSource answers from what the hop's channel agent last reported,
// and the door refuses whatever the source cannot vouch for now.
//
// The key that signs the sender's messages is the channel's payer key: one
// registration. A channel funded by another key admits nothing.
//
// A topic has no slow tier: a lapsed channel's topic is held, answered
// PROOF-ENDING, until its source reports the channel stopped. Only a hop
// that admits per sender (AdmitChannel, Grant.Slow) can serve a lapsed
// sender below its full rate.

// ProofChannel is the proof extension's kind 2: the id of a funded payment
// channel with this hop, 32 bytes.
const ProofChannel byte = 2

// ChannelIDLen is the length of a channel id.
const ChannelIDLen = 32

// DefaultChannelMaxAge bounds how long a source's answer stands when the
// answer names no window of its own.
const DefaultChannelMaxAge = time.Minute

// ChannelSkew is how far ahead of the door's clock an answer may be made
// (a source that rounds its time to the second): past it the answer is not
// taken.
const ChannelSkew = time.Second

// ChannelState is a channel's standing for one payer key, as its source
// last saw it.
type ChannelState byte

// Channel states.
const (
	// ChannelUnknown: the source knows no such channel for this key.
	ChannelUnknown ChannelState = iota
	// ChannelFunded: paid ahead as the channel's terms ask.
	ChannelFunded
	// ChannelLapsed: behind on payment. The door admits, with Grant.Slow
	// set and the status PROOF-ENDING: the hop serves the sender slowly
	// until it pays.
	ChannelLapsed
	// ChannelStopped: not to be served (delinquent or closed).
	ChannelStopped
)

func (s ChannelState) String() string {
	switch s {
	case ChannelUnknown:
		return "unknown"
	case ChannelFunded:
		return "funded"
	case ChannelLapsed:
		return "lapsed"
	case ChannelStopped:
		return "stopped"
	}
	return "invalid"
}

// ChannelAnswer is a source's answer about one channel for one key.
type ChannelAnswer struct {
	State ChannelState
	// Remaining is the satoshis paid ahead past what is owed, when the
	// source says; 0 when it does not. The door passes it on in the grant.
	Remaining uint64
	// At is when the answer was made at the source (not when the hop read
	// it). A zero At is no answer.
	At time.Time
	// Window is how long the answer stands with no newer one: the
	// channel's credit window. 0 takes Config.ChannelMaxAge, which also
	// bounds it.
	Window time.Duration
}

// ChannelSource answers whether a channel is funded for a payer key. The
// door asks it with the receiver's lock held, so it answers from memory,
// never from the network: a hop polls its channel agent apart and keeps the
// last answer. An answer that cannot be vouched for (no answer yet, an
// outage) carries the At of the last good one, and the door refuses it
// once it is older than its window.
type ChannelSource interface {
	Channel(key [33]byte, channel [32]byte) ChannelAnswer
}

// Grant is what a proof admits: until when, and how.
type Grant struct {
	// Kind is the proof's kind (ProofChannel).
	Kind byte
	// Channel is the channel id of a channel grant.
	Channel [32]byte
	// Until is when the grant ends unless it is asked after again.
	Until time.Time
	// Slow is a lapsed channel: the hop serves the sender below its full
	// rate until it pays.
	Slow bool
	// Remaining is the source's ChannelAnswer.Remaining.
	Remaining uint64
}

// chanGrant is a topic held by a channel.
type chanGrant struct {
	key     string
	channel [32]byte
	until   time.Time
}

// AdmitChannel asks the door's channel source whether channel is funded for
// the sender whose key is key, and returns the grant it admits. A hop that
// admits per sender rather than per topic asks it per sender; a topic's
// Admit with a proof of kind ProofChannel asks it too.
//
// The answers: OK, funded, the grant ends when the source's answer stops
// standing (its At plus its window, at most ChannelMaxAge and one period
// ahead); PROOF-ENDING, admitted but no more than half the grant is left,
// measured from the answer's time to the grant's end after the period's
// cap (a source that has gone quiet; the stamp's renewal window,
// Config.Renew, plays no part), or the channel is lapsed (Grant.Slow); PROOF-REFUSED, no such
// channel for this key, or a stopped one, or a key that is not 33 bytes;
// PROOF-UNKNOWN, the source's answer is too old or made in the future, so
// the door cannot decide now (refused, as every answer but OK and
// PROOF-ENDING is); UNSUPPORTED, the door has no channel source.
func (d *Door) AdmitChannel(_ string, key []byte, channel [32]byte) (Grant, Status) {
	g := Grant{Kind: ProofChannel, Channel: channel}
	if d.cfg.Channels == nil {
		return g, StatusUnsupported
	}
	if len(key) != 33 {
		return g, StatusProofRefused
	}
	var k [33]byte
	copy(k[:], key)
	a := d.cfg.Channels.Channel(k, channel)
	now := d.cfg.Now()
	if a.At.IsZero() {
		return g, StatusProofUnknown
	}
	stand := d.cfg.ChannelMaxAge
	if a.Window > 0 && a.Window < stand {
		stand = a.Window
	}
	age := now.Sub(a.At)
	if age < -ChannelSkew || age >= stand {
		return g, StatusProofUnknown
	}
	switch a.State {
	case ChannelFunded, ChannelLapsed:
	default:
		return g, StatusProofRefused
	}
	g.Until = a.At.Add(stand)
	if limit := now.Add(d.cfg.Period); g.Until.After(limit) {
		g.Until = limit
	}
	g.Remaining = a.Remaining
	if a.State == ChannelLapsed {
		g.Slow = true
		return g, StatusProofEnding
	}
	if 2*g.Until.Sub(now) <= g.Until.Sub(a.At) {
		// No more than half the grant is left: the grant as given, from
		// the answer's time to its end after the period's cap.
		return g, StatusProofEnding
	}
	return g, StatusOK
}

// admitChannel answers a topic's Admit on a channel proof (value: the
// channel id), and holds the topic for the grant.
func (d *Door) admitChannel(gk grantKey, key, value []byte) Status {
	if len(value) != ChannelIDLen {
		return StatusProofRefused
	}
	var ch [32]byte
	copy(ch[:], value)
	return d.channelTopic(gk, key, ch)
}

// channelTopic asks after a channel for a topic and holds or lets go of
// the topic by the answer.
func (d *Door) channelTopic(gk grantKey, key []byte, ch [32]byte) Status {
	g, st := d.AdmitChannel(gk.principal, key, ch)
	d.mu.Lock()
	defer d.mu.Unlock()
	if st != StatusOK && st != StatusProofEnding {
		if cg, ok := d.chanGrants[gk]; ok && cg.channel == ch && cg.key == string(key) {
			delete(d.chanGrants, gk)
		}
		return st
	}
	d.chanGrants[gk] = chanGrant{key: string(key), channel: ch, until: g.Until}
	return st
}

// channelRefresh answers a refresh (no proof) of a topic a channel holds:
// the channel is asked after again. ok is false when no channel holds the
// topic for key.
// A grant that ended but was not yet expired is asked after too, so a
// sender that paid is held again on its next refresh.
func (d *Door) channelRefresh(gk grantKey, key []byte) (Status, bool) {
	d.mu.Lock()
	cg, ok := d.chanGrants[gk]
	d.mu.Unlock()
	if !ok || cg.key != string(key) || d.cfg.Channels == nil {
		return 0, false
	}
	return d.channelTopic(gk, key, cg.channel), true
}

// liveChannelTopics counts the principal's topics a channel holds now that
// no stamp holds. The caller holds d.mu.
func (d *Door) liveChannelTopics(principal string, now time.Time) int {
	n := 0
	for gk, cg := range d.chanGrants {
		if gk.principal != principal || !now.Before(cg.until) {
			continue
		}
		if g, ok := d.grants[gk]; ok && now.Before(g.until) {
			continue
		}
		n++
	}
	return n
}

// expireChannels drops the channel grants that have ended. The caller
// holds d.mu.
func (d *Door) expireChannels(now time.Time) {
	for gk, cg := range d.chanGrants {
		if !now.Before(cg.until) {
			delete(d.chanGrants, gk)
		}
	}
}
