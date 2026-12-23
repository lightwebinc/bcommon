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

// hostEvidence is a host's carrier the door checked. It lives until the
// carrier's own NotAfter, which the door held to at most one period ahead
// when it first checked it. So the same carrier, sent again after a
// restart, a reorg or from a second path at once, is taken again (its
// stamp is recorded as used by this very carrier) and still ends when it
// would have: no state need outlive the door, and one stamp never buys
// more than one period.
type hostEvidence struct {
	host   string // the host's identity key
	topic  [32]byte
	sheet  chainhash.Hash
	root   chainhash.Hash
	height uint32
	until  time.Time
	raw    []byte
	refs   int // the senders' topics that hold it; at 0 it is let go
}

// Evidence takes a host's evidence for topic from the sender whose key is
// key: a raw carrier of postage.HostProfile on a stamp of a sheet the door
// holds (Object, ObjectSheet). The host it names need not be the sender:
// a relay passes its hosts' evidence upward. The carrier must name an end
// (NotAfter) after now and no more than one period and the renewal window
// ahead. The same carrier from another sender, or again, is taken with no
// second check, so a host's evidence that reaches the door by two paths
// stands on both. Of two carriers of one host for the sender's topic, the
// one that ends later is held.
//
// The answers: OK, held; PROOF-ENDING, held and ending within the renewal
// window; PROOF-UNKNOWN, the sheet is not held (hand it over: the carrier
// waits for it, bounded, and is taken when it comes), the header
// source could not answer, or the sender's topic, the sender or the door
// is full; PROOF-REFUSED, the carrier does not admit the topic;
// UNSUPPORTED, the door takes no host evidence (Config.Hosts nil).
//
// Evidence may be called concurrently. A carrier costs one script check
// (postage.Verifier.CheckOn); a carrier already held costs a map lookup.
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
		st := StatusProofRefused
		if e.topic == topic {
			st = d.holdLocked(k, txid, e, now)
		}
		d.mu.Unlock()
		return st
	}
	d.mu.Unlock()

	pk, err := postage.PeekCarrier(raw, v.MaxBytes, postage.HostProfile())
	if err != nil {
		return StatusProofRefused
	}
	h, err := postage.ParseHost(pk.Payload)
	if err != nil || h.Topic != topic || h.NotAfter == 0 {
		return StatusProofRefused
	}
	until := time.Unix(int64(h.NotAfter), 0)
	if !now.Before(until) || until.After(now.Add(d.cfg.Period+d.cfg.Renew)) {
		return StatusProofRefused
	}
	host := string(h.Identity[:])
	d.mu.Lock()
	held := d.sheets[pk.Sheet]
	room := d.roomLocked(k, host, txid, now)
	d.mu.Unlock()
	if held == nil {
		if d.wait(waitingEvidence{principal: principal, key: key, topic: topic, raw: raw,
			until: until, txid: txid, host: host}, pk.Sheet, now) {
			// The sheet came between the two looks: start again with it.
			return d.Evidence(principal, key, topic, raw)
		}
		return StatusProofUnknown
	}
	if !room {
		return StatusProofUnknown
	}
	_, code, _ := v.CheckOn(context.Background(), held.s, raw, postage.HostProfile())
	switch code {
	case verify.Verified:
	case verify.RefusedReplay:
		// This very carrier passed here before, under the rule above, and
		// its bytes are the ones checked then: it is taken again until its
		// own end. A restart, a reorg or a second path brings it back.
	case verify.Error:
		return StatusProofUnknown
	default:
		return StatusProofRefused
	}
	e := &hostEvidence{host: host, topic: topic, sheet: pk.Sheet, root: held.s.Root(), height: held.s.Height(),
		until: until, raw: bytes.Clone(raw)}
	d.mu.Lock()
	defer d.mu.Unlock()
	if prior := d.carriers[txid]; prior != nil {
		// Another call took it first.
		return d.holdLocked(k, txid, prior, now)
	}
	if !d.roomLocked(k, host, txid, now) {
		return StatusProofUnknown
	}
	d.carriers[txid] = e
	st := d.holdLocked(k, txid, e, now)
	if e.refs == 0 {
		delete(d.carriers, txid)
	}
	return st
}

// roomLocked reports whether the sender's topic, the sender and the door
// have room for the host's evidence on carrier txid, after dropping what
// has ended. A carrier the door holds already takes no more of the door's
// room. The caller holds d.mu.
func (d *Door) roomLocked(k evKey, host string, txid [32]byte, now time.Time) bool {
	d.expireEvidence(now)
	if _, ok := d.evidence[k][host]; !ok {
		if len(d.evidence[k]) >= d.cfg.MaxHosts || d.bySender[k.principal] >= d.cfg.MaxSenderEvidence {
			return false
		}
	}
	return d.carriers[txid] != nil || len(d.carriers) < d.cfg.MaxEvidence
}

// holdLocked holds carrier txid as the host's evidence for the sender's
// topic, unless the sender's topic holds a carrier of the host that ends
// later. The caller holds d.mu.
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
		if o := d.carriers[old]; o != nil && !o.until.Before(e.until) {
			return d.standingUntil(o.until, now)
		}
		d.release(old)
	} else {
		if len(hosts) >= d.cfg.MaxHosts || d.bySender[k.principal] >= d.cfg.MaxSenderEvidence {
			if len(hosts) == 0 {
				delete(d.evidence, k)
			}
			return StatusProofUnknown
		}
		d.bySender[k.principal]++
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

// release drops one hold of a carrier, and the carrier when nothing holds
// it: sent again, it is taken again until its own end. The caller holds
// d.mu.
func (d *Door) release(txid [32]byte) {
	e := d.carriers[txid]
	if e == nil {
		return
	}
	if e.refs--; e.refs <= 0 {
		delete(d.carriers, txid)
	}
}

// unhold drops the sender's hold of a host. The caller holds d.mu.
func (d *Door) unhold(k evKey, host string) {
	hosts := d.evidence[k]
	txid, ok := hosts[host]
	if !ok {
		return
	}
	delete(hosts, host)
	if len(hosts) == 0 {
		delete(d.evidence, k)
	}
	if d.bySender[k.principal]--; d.bySender[k.principal] <= 0 {
		delete(d.bySender, k.principal)
	}
	d.release(txid)
}

// expireEvidence drops the evidence whose time has ended. The caller holds
// d.mu.
func (d *Door) expireEvidence(now time.Time) {
	for txid, e := range d.carriers {
		if now.Before(e.until) {
			continue
		}
		d.dropCarrierLocked(txid)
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
	for h := range d.evidence[k] {
		if host == nil || h == string(host) {
			d.unhold(k, h)
		}
	}
	// And what waits for its sheet, so a sheet handed over later does not
	// bring back what was forgotten.
	for sh, ws := range d.waiting {
		kept := ws[:0]
		for _, w := range ws {
			if w.principal == principal && w.topic == topic && (host == nil || w.host == string(host)) {
				d.unwaitLocked(w)
			} else {
				kept = append(kept, w)
			}
		}
		if len(kept) == 0 {
			delete(d.waiting, sh)
		} else {
			d.waiting[sh] = kept
		}
	}
}

// ErrRecheck is Recheck that could not ask about every block it holds:
// what it could not ask about is kept.
var ErrRecheck = errors.New("door: the header source could not answer for every block held")

// Recheck asks the header source (the Verifier's) about the block of every
// sheet, ownership and host evidence the door holds, and drops those a
// reorg took. A hop calls it when its header source reports a reorg. Host
// evidence dropped is taken again, the same carrier, once its sheet is
// mined again and handed over. Grants are kept: a stamp bought a period, and
// its sheet is mined again in most reorgs. The header source is asked
// once per block, outside the door's lock.
func (d *Door) Recheck(ctx context.Context) (int, error) {
	if d.cfg.Verifier == nil {
		return 0, nil // a door of channels alone holds no blocks
	}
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
	for _, e := range d.carriers {
		blocks[block{e.root, e.height}] = true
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
	}
	for txid, e := range d.carriers {
		if gone[block{e.root, e.height}] {
			d.dropCarrierLocked(txid)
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
	e := d.carriers[txid]
	if e == nil {
		return
	}
	for k, hosts := range d.evidence {
		if k.topic == e.topic && hosts[e.host] == txid {
			d.unhold(k, e.host)
		}
	}
	delete(d.carriers, txid)
}

// Bounds on host evidence waiting for its sheet.
const (
	maxWaiting       = 1024
	maxWaitingSender = 64
	// maxWaitingBytes is the largest carrier kept waiting. A host carrier
	// is a small transaction; a larger one is answered as before, and its
	// sender hands it over again with its sheet.
	maxWaitingBytes = 16 << 10
)

// waitingEvidence is a carrier whose sheet the door does not hold yet.
type waitingEvidence struct {
	principal string
	key       []byte
	topic     [32]byte
	raw       []byte
	until     time.Time
	txid      [32]byte
	host      string
}

// wait holds a carrier until its sheet is handed over, or its end, and
// reports whether the sheet is held after all (it came since the caller
// looked). Past the bounds, what has ended is let go first; a carrier with
// no room, or too large, is not held, and its sender hears PROOF-UNKNOWN as
// it would anyway.
func (d *Door) wait(w waitingEvidence, sheet chainhash.Hash, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sheets[sheet] != nil {
		return true
	}
	if len(w.raw) > maxWaitingBytes {
		return false
	}
	for _, x := range d.waiting[sheet] {
		if x.txid == w.txid && x.principal == w.principal {
			return false
		}
	}
	if d.nWaiting >= maxWaiting || d.waitingBy[w.principal] >= maxWaitingSender {
		d.expireWaitingLocked(now)
	}
	if d.nWaiting >= maxWaiting || d.waitingBy[w.principal] >= maxWaitingSender {
		return false
	}
	w.key, w.raw = bytes.Clone(w.key), bytes.Clone(w.raw)
	d.waiting[sheet] = append(d.waiting[sheet], w)
	d.nWaiting++
	d.waitingBy[w.principal]++
	return false
}

func (d *Door) expireWaitingLocked(now time.Time) {
	for sh, ws := range d.waiting {
		kept := ws[:0]
		for _, w := range ws {
			if now.Before(w.until) {
				kept = append(kept, w)
			} else {
				d.unwaitLocked(w)
			}
		}
		if len(kept) == 0 {
			delete(d.waiting, sh)
		} else {
			d.waiting[sh] = kept
		}
	}
}

func (d *Door) unwaitLocked(w waitingEvidence) {
	d.nWaiting--
	if n := d.waitingBy[w.principal] - 1; n > 0 {
		d.waitingBy[w.principal] = n
	} else {
		delete(d.waitingBy, w.principal)
	}
}

// takeWaitingLocked removes and returns the evidence waiting on sheet.
func (d *Door) takeWaitingLocked(sheet chainhash.Hash) []waitingEvidence {
	ws := d.waiting[sheet]
	delete(d.waiting, sheet)
	for _, w := range ws {
		d.unwaitLocked(w)
	}
	return ws
}
