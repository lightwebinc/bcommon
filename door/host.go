package door

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"

	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/verify"
)

// Host evidence (1bsv-ops docs/design/service/host-stamps.md): a host that
// wants a topic shows, with an open stamp, that it tied coin to the chain
// for it. The door checks the carrier against a sheet it holds and keeps it
// per sender, topic and host. Evidence buys nothing: whether a topic needs
// it is the hop's policy, which asks HasHost. Many hosts may want one
// topic: each host's evidence stands on its own, and none claims the topic.

// evKey is a sender's topic.
type evKey struct {
	principal string
	topic     [32]byte
}

// hostEvidence is a host's carrier the door checked.
type hostEvidence struct {
	host  string // the host's identity key
	topic [32]byte
	sheet chainhash.Hash
	until time.Time
	raw   []byte
	refs  int // the senders' topics that hold it
}

// A checked carrier is kept until its time ends, held or not: its stamp is
// recorded as used here, so the same carrier sent again, after a refusal
// for room or from another sender, is taken without a check.

// Evidence takes a host's evidence for topic from the sender whose key is
// key: a raw carrier of postage.HostProfile on a stamp of a sheet the door
// holds (Object, ObjectSheet). The host it names need not be the sender:
// a relay passes its hosts' evidence upward. A carrier the door already
// checked, from this sender or another, is taken with no check, so the
// same host's evidence that reaches the door by two paths stands on both.
// A newer carrier of a host replaces its older one for the sender's topic.
//
// The answers: OK, held; PROOF-UNKNOWN, the sheet is not held (hand it
// over), the header source could not answer, or the sender's topic or the
// door is full; PROOF-REFUSED, the carrier does not admit the topic;
// UNSUPPORTED, the door takes no host evidence (Config.Hosts nil).
func (d *Door) Evidence(principal string, key []byte, topic [32]byte, raw []byte) Status {
	v := d.cfg.Hosts
	if v == nil {
		return StatusUnsupported
	}
	if len(key) != 33 || len(raw) == 0 {
		return StatusProofRefused
	}
	now := d.cfg.Now()
	txid := sha256d(raw)
	k := evKey{principal: principal, topic: topic}

	d.mu.Lock()
	if e := d.carriers[txid]; e != nil && now.Before(e.until) {
		if e.topic != topic {
			d.mu.Unlock()
			return StatusProofRefused
		}
		st := d.holdLocked(k, txid, e, now)
		d.mu.Unlock()
		return st
	}
	d.mu.Unlock()

	pk, err := postage.PeekCarrier(raw, v.MaxBytes, postage.HostProfile())
	if err != nil {
		return StatusProofRefused
	}
	h, err := postage.ParseHost(pk.Payload)
	if err != nil || h.Topic != topic {
		return StatusProofRefused
	}
	until := now.Add(d.cfg.Period)
	if h.NotAfter != 0 {
		end := time.Unix(int64(h.NotAfter), 0)
		if !now.Before(end) {
			return StatusProofRefused
		}
		if end.Before(until) {
			until = end
		}
	}
	d.mu.Lock()
	held := d.sheets[pk.Sheet]
	full := !d.roomLocked(k, string(h.Identity[:]), txid, now)
	d.mu.Unlock()
	if held == nil {
		return StatusProofUnknown
	}
	if full {
		// Refused for now, before the stamp is recorded as used.
		return StatusProofUnknown
	}
	st, code, _ := v.CheckOn(context.Background(), held.s, raw, postage.HostProfile())
	switch {
	case code == verify.Error:
		return StatusProofUnknown
	case code != verify.Verified:
		return StatusProofRefused
	}
	if !bytes.Equal(st.Payload, pk.Payload) {
		return StatusProofRefused
	}
	e := &hostEvidence{host: string(h.Identity[:]), topic: topic, sheet: st.Outpoint.Txid, until: until, raw: bytes.Clone(raw)}
	d.mu.Lock()
	defer d.mu.Unlock()
	if prior := d.carriers[txid]; prior != nil {
		// Another call checked it first.
		e = prior
	} else {
		d.carriers[txid] = e
	}
	if !d.roomLocked(k, e.host, txid, now) {
		return StatusProofUnknown
	}
	return d.holdLocked(k, txid, e, now)
}

// roomLocked reports whether the sender's topic and the door have room for
// the host's evidence on carrier txid, after dropping what has ended. A
// carrier the door keeps already takes no more room. The caller holds d.mu.
func (d *Door) roomLocked(k evKey, host string, txid [32]byte, now time.Time) bool {
	d.expireEvidence(now)
	hosts := d.evidence[k]
	if _, ok := hosts[host]; !ok && len(hosts) >= d.cfg.MaxHosts {
		return false
	}
	return d.carriers[txid] != nil || len(d.carriers) < d.cfg.MaxEvidence
}

// holdLocked holds the checked carrier txid as the host's evidence for the
// sender's topic. The caller holds d.mu.
func (d *Door) holdLocked(k evKey, txid [32]byte, e *hostEvidence, now time.Time) Status {
	hosts := d.evidence[k]
	if hosts == nil {
		hosts = map[string][32]byte{}
		d.evidence[k] = hosts
	}
	if old, ok := hosts[e.host]; ok {
		if old == txid {
			return d.standingUntil(e.until, now)
		}
		d.release(old)
	} else if len(hosts) >= d.cfg.MaxHosts {
		return StatusProofUnknown
	}
	hosts[e.host] = txid
	e.refs++
	return d.standingUntil(e.until, now)
}

func (d *Door) standingUntil(until, now time.Time) Status {
	if until.Sub(now) <= d.cfg.Renew {
		return StatusProofEnding
	}
	return StatusOK
}

// release drops one hold of a carrier; the carrier is kept until its time
// ends. The caller holds d.mu.
func (d *Door) release(txid [32]byte) {
	if e := d.carriers[txid]; e != nil && e.refs > 0 {
		e.refs--
	}
}

// expireEvidence drops the evidence whose time has ended. The caller holds
// d.mu.
func (d *Door) expireEvidence(now time.Time) {
	for k, hosts := range d.evidence {
		for host, txid := range hosts {
			if e := d.carriers[txid]; e == nil || !now.Before(e.until) {
				delete(hosts, host)
				d.release(txid)
			}
		}
		if len(hosts) == 0 {
			delete(d.evidence, k)
		}
	}
	for txid, e := range d.carriers {
		if !now.Before(e.until) {
			delete(d.carriers, txid)
		}
	}
}

// HasHost reports whether the door holds live evidence of any host for the
// sender's topic.
func (d *Door) HasHost(principal string, topic [32]byte) bool {
	now := d.cfg.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, txid := range d.evidence[evKey{principal: principal, topic: topic}] {
		if e := d.carriers[txid]; e != nil && now.Before(e.until) {
			return true
		}
	}
	return false
}

// Hosts is up to n raw carriers of live host evidence for topic, from every
// sender, one per host, the longest to live first: what a hop presents
// above it with the topic. n below 1 is every one.
func (d *Door) Hosts(topic [32]byte, n int) [][]byte {
	now := d.cfg.Now()
	d.mu.Lock()
	best := map[string]*hostEvidence{}
	for k, hosts := range d.evidence {
		if k.topic != topic {
			continue
		}
		for host, txid := range hosts {
			e := d.carriers[txid]
			if e == nil || !now.Before(e.until) {
				continue
			}
			if b := best[host]; b == nil || e.until.After(b.until) {
				best[host] = e
			}
		}
	}
	list := make([]*hostEvidence, 0, len(best))
	for _, e := range best {
		list = append(list, e)
	}
	d.mu.Unlock()
	slices.SortFunc(list, func(a, b *hostEvidence) int {
		if c := b.until.Compare(a.until); c != 0 {
			return c
		}
		return bytes.Compare([]byte(a.host), []byte(b.host))
	})
	if n > 0 && len(list) > n {
		list = list[:n]
	}
	out := make([][]byte, len(list))
	for i, e := range list {
		out[i] = bytes.Clone(e.raw)
	}
	return out
}

// Forget drops a host's evidence for the sender's topic, when the host's
// interest lapses below; host nil drops every host's for it.
func (d *Door) Forget(principal string, topic [32]byte, host []byte) {
	k := evKey{principal: principal, topic: topic}
	d.mu.Lock()
	defer d.mu.Unlock()
	hosts := d.evidence[k]
	for h, txid := range hosts {
		if host == nil || h == string(host) {
			delete(hosts, h)
			d.release(txid)
		}
	}
	if len(hosts) == 0 {
		delete(d.evidence, k)
	}
}

// ErrRecheck is Recheck that could not ask about every block it holds:
// what it could not ask about is kept.
var ErrRecheck = errors.New("door: the header source could not answer for every block held")

// Recheck asks the header source about the block of every sheet and every
// ownership the door holds, and drops those a reorg took, with the host
// evidence that rests on a dropped sheet. A hop calls it when its header
// source reports a reorg. Grants are kept: a stamp bought a period, and
// its sheet is mined again in most reorgs. The header source is asked
// once per block, outside the door's lock.
func (d *Door) Recheck(ctx context.Context) (int, error) {
	type block struct {
		root   chainhash.Hash
		height uint32
	}
	d.mu.Lock()
	blocks := map[block]bool{}
	for _, h := range d.sheets {
		blocks[block{h.s.Root(), h.s.Height()}] = true
	}
	for _, o := range d.owned {
		blocks[block{o.root, o.height}] = true
	}
	d.mu.Unlock()

	gone := map[block]bool{}
	var failed bool
	for b := range blocks {
		code, _ := d.cfg.Verifier.OnChain(ctx, b.root, b.height)
		switch code {
		case verify.Verified:
		case verify.RefusedBump:
			gone[b] = true
		default:
			failed = true
		}
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	dropped := 0
	for id, h := range d.sheets {
		if !gone[block{h.s.Root(), h.s.Height()}] {
			continue
		}
		d.drop(id)
		dropped++
		for txid, e := range d.carriers {
			if e.sheet == id {
				d.dropCarrierLocked(txid)
			}
		}
	}
	for k, o := range d.owned {
		if !gone[block{o.root, o.height}] {
			continue
		}
		delete(d.owned, k)
		d.ownedBy[k.key]--
		if d.ownedBy[k.key] <= 0 {
			delete(d.ownedBy, k.key)
		}
		dropped++
	}
	if failed {
		return dropped, ErrRecheck
	}
	return dropped, nil
}

// dropCarrierLocked drops a carrier and every hold of it. The caller holds
// d.mu.
func (d *Door) dropCarrierLocked(txid [32]byte) {
	for k, hosts := range d.evidence {
		for h, t := range hosts {
			if t == txid {
				delete(hosts, h)
			}
		}
		if len(hosts) == 0 {
			delete(d.evidence, k)
		}
	}
	delete(d.carriers, txid)
}
