package hoststamp

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/producer"
	"github.com/lightwebinc/bcommon/publish"
)

// The coin of a sheet's stamps comes back to the pool once the sheet is
// closed: retired (rotation, or RetireAll), or with every stamp used. Its
// unused stamps back nothing and come back at once; its used stamps come
// back once the last carrier minted on the sheet has ended (FreeAt) and
// the margin is past, since a hop may still hold a topic by one before
// that. One transaction (carrier.Reclaim) spends them to the home's fund
// script through the Settler; once it has mined, its output is in the pool
// (producer.Payer.Change).
//
// The reclaim is recorded before it is first sent and asked about until it
// mines, so a stop at any point neither loses it nor sends a second one
// over the same stamps. A reclaim the leg does not take is sent again,
// longer apart each time; one the network refuses (a stamp spent by
// another transaction) is dropped, and its stamps are tried again after a
// wait. While Run keeps a sheet current, nothing is reclaimed while the
// current sheet is short of MinConf: the sheet before it is the one a
// rotation would fall back on.

// DefaultReclaimMargin is how long after a sheet's last carrier ends its
// used stamps are reclaimed, for Config.ReclaimMargin 0.
const DefaultReclaimMargin = 30 * time.Minute

// reclaimEvery is how often Step looks after reclaims; reclaimResend is the
// first wait before a reclaim that has not mined is sent again, doubling
// up to reclaimHold; reclaimInputs is the most stamps one reclaim spends.
const (
	reclaimEvery  = time.Minute
	reclaimResend = 10 * time.Minute
	reclaimHold   = time.Hour
	reclaimInputs = 1000
)

// reclaimWhat names a reclaim in the Payer's notes and errors.
const reclaimWhat = "reclaim of host stamps"

// duePart is a part of a sheet whose coin can come back now.
type duePart struct {
	tree     funding.Tree
	part     uint8
	from, to uint32 // the stamps' output indexes, to exclusive
}

// reclaimStep moves the recorded reclaim along, or starts one, at most
// once every reclaimEvery. Called from Step.
func (h *Host) reclaimStep(ctx context.Context) {
	h.rmu.Lock()
	defer h.rmu.Unlock()
	now := h.cfg.Now()
	if now.Before(h.reclaimAt) {
		return
	}
	h.reclaimAt = now.Add(reclaimEvery)
	if r := h.state.reclaiming(); r != nil {
		h.settleReclaim(ctx, *r, now)
		return
	}
	if now.Before(h.reclaimAfter) || !h.successorReady() {
		return
	}
	h.startReclaim(ctx, now, true)
}

// successorReady reports whether the current sheet has MinConf, or there
// is no MinConf to have.
func (h *Host) successorReady() bool {
	cur := h.state.Current()
	if cur == nil || h.cfg.MinConf <= 1 {
		return true
	}
	a, ok := h.age(cur.Height)
	return !ok || a+1 >= h.cfg.MinConf
}

// startReclaim builds, records and sends a reclaim of the parts due now. A
// running host (running) leaves the current sheet alone. It returns the
// record, or nil when none was recorded.
func (h *Host) startReclaim(ctx context.Context, now time.Time, running bool) (*reclaimRecord, bool) {
	parts := h.state.due(now.Add(-h.cfg.ReclaimMargin).Unix(), running)
	if len(parts) == 0 {
		return nil, false
	}
	tx, sats, err := h.reclaimTx(ctx, parts)
	if errors.Is(err, carrier.ErrTooLittle) {
		if err := h.state.endReclaim(partsOf(parts), true); err != nil {
			h.reclaimFailed(now, err)
			return nil, false
		}
		h.note("hoststamp: stamps of %d sheet part(s) left on the chain: they hold too little to pay for their reclaim (%v)", len(parts), err)
		return nil, false
	}
	if err != nil {
		h.reclaimFailed(now, err)
		return nil, false
	}
	r := reclaimRecord{Raw: tx.Hex(), Parts: partsOf(parts), Sats: sats}
	if err := h.state.startReclaim(r); err != nil {
		h.reclaimFailed(now, err)
		return nil, false
	}
	return h.sendReclaim(ctx, tx, r, now)
}

func partsOf(parts []duePart) []sheetPart {
	out := make([]sheetPart, len(parts))
	for i, p := range parts {
		out[i] = sheetPart{Sheet: p.tree.Txid, Part: p.part}
	}
	return out
}

// reclaimTx spends the stamps of parts, as many as fit in reclaimInputs, to
// the home's fund script.
func (h *Host) reclaimTx(ctx context.Context, parts []duePart) (*transaction.Transaction, uint64, error) {
	to, err := h.cfg.Signer.FundScript()
	if err != nil {
		return nil, 0, err
	}
	var stamps []carrier.Stamp
	for _, p := range parts {
		tx, err := funding.Rebuild(p.tree.RawHex, p.tree.BumpHex, p.tree.BeefHex)
		if err != nil {
			return nil, 0, fmt.Errorf("sheet %s: %w", p.tree.Txid, err)
		}
		if tx.TxID().String() != p.tree.Txid || int(p.to) > len(tx.Outputs) {
			return nil, 0, fmt.Errorf("sheet %s: the record does not match its transaction", p.tree.Txid)
		}
		for v := p.from; v < p.to; v++ {
			stamps = append(stamps, carrier.Stamp{Tree: tx, Vout: v})
		}
	}
	sg := h.cfg.Signer
	return carrier.Reclaim(ctx, sg, sg.Originator, h.params, stamps, to, h.cfg.Fees)
}

// sendReclaim sends a recorded reclaim to the settlement leg, and reports
// whether the leg took it. A leg that does not take it leaves the record,
// sent again later: what it was not seen to take may still mine.
func (h *Host) sendReclaim(ctx context.Context, tx *transaction.Transaction, r reclaimRecord, now time.Time) (*reclaimRecord, bool) {
	r.Sent, r.Tries = now.Unix(), r.Tries+1
	if err := h.state.updateReclaim(r); err != nil {
		h.reclaimFailed(now, err)
		return &r, false
	}
	if err := h.cfg.Settler.Submit(ctx, tx); err != nil && !errors.Is(err, publish.ErrUnresolved) {
		h.note("HOSTSTAMP: the %s %s (%d sat) was not taken, try %d; sent again later: %v", reclaimWhat, tx.TxID(), r.Sats, r.Tries, err)
		return &r, false
	}
	h.note("hoststamp: %s %s sent: %d sat back in the pool once it mines", reclaimWhat, tx.TxID(), r.Sats)
	return &r, true
}

// parseRaw parses a recorded transaction, through the guard.
func parseRaw(h string) (*transaction.Transaction, error) {
	b, err := hex.DecodeString(h)
	if err != nil {
		return nil, err
	}
	return guard.ParseTransaction(b, len(b))
}

// reclaimTxOf is a recorded reclaim with its sheets as the inputs' source
// transactions, the ancestry a leg asks for.
func (h *Host) reclaimTxOf(r reclaimRecord) (*transaction.Transaction, error) {
	tx, err := parseRaw(r.Raw)
	if err != nil {
		return nil, err
	}
	for _, in := range tx.Inputs {
		t := h.state.tree(in.SourceTXID.String())
		if t == nil {
			return nil, fmt.Errorf("sheet %s is not recorded", in.SourceTXID)
		}
		src, err := funding.Rebuild(t.RawHex, t.BumpHex, t.BeefHex)
		if err != nil {
			return nil, err
		}
		in.SourceTransaction = src
	}
	return tx, nil
}

// settleReclaim asks whether the recorded reclaim has mined, takes its coin
// into the pool when it has, drops it when the network refused it, and
// sends it again when it is due.
func (h *Host) settleReclaim(ctx context.Context, r reclaimRecord, now time.Time) {
	tx, err := h.reclaimTxOf(r)
	if err != nil {
		// Kept: a record that cannot be read is not given up, since what
		// it spent may still mine. Asked again after the hold.
		h.reclaimAt = now.Add(reclaimHold)
		h.note("HOSTSTAMP: the recorded %s cannot be read; asked again in %v: %v", reclaimWhat, reclaimHold, err)
		return
	}
	mp, height, err := h.proofs.OfTx(ctx, tx)
	if err == nil && mp != nil {
		h.reclaimMined(tx, r, height, mp)
		return
	}
	if errors.Is(err, producer.ErrRefused) {
		h.reclaimRefused(tx, r, now, err)
		return
	}
	wait := reclaimResend << min(max(r.Tries-1, 0), 4)
	if wait > reclaimHold {
		wait = reclaimHold
	}
	if now.Sub(time.Unix(r.Sent, 0)) < wait {
		return
	}
	h.sendReclaim(ctx, tx, r, now)
}

// reclaimMined takes a mined reclaim's output into the pool and records its
// parts as back.
func (h *Host) reclaimMined(tx *transaction.Transaction, r reclaimRecord, height uint32, mp *transaction.MerklePath) {
	tx.MerklePath = mp
	h.trees.Payer.Change(tx, height, mp)
	if err := h.state.endReclaim(r.Parts, true); err != nil {
		h.note("HOSTSTAMP: cannot record the %s %s as mined: %v", reclaimWhat, tx.TxID(), err)
		return
	}
	h.reclaimWait, h.reclaimAfter = 0, time.Time{}
	h.note("hoststamp: %s %s mined at height %d: %d sat back in the pool", reclaimWhat, tx.TxID(), height, r.Sats)
}

// reclaimRefused drops a reclaim the network will never mine: its stamps
// stay the sheets', tried again after a wait.
func (h *Host) reclaimRefused(tx *transaction.Transaction, r reclaimRecord, now time.Time, err error) {
	if e := h.state.endReclaim(r.Parts, false); e != nil {
		h.note("HOSTSTAMP: cannot drop the refused %s %s: %v", reclaimWhat, tx.TxID(), e)
		return
	}
	h.reclaimFailed(now, fmt.Errorf("the %s %s was refused: %w", reclaimWhat, tx.TxID(), err))
}

// reclaimFailed holds off the next reclaim, longer each time.
func (h *Host) reclaimFailed(now time.Time, err error) {
	h.reclaimWait = min(max(2*h.reclaimWait, retryFirst), retryLast)
	h.reclaimAfter = now.Add(h.reclaimWait)
	h.note("HOSTSTAMP: cannot reclaim the coin of host stamps, tried again in %v: %v", h.reclaimWait, err)
}

// Retirement is what RetireAll did and what is left.
type Retirement struct {
	// Closed is how many sheets RetireAll retired; the others were closed
	// already.
	Closed int
	// Back is the value of the reclaims that mined in this call, now in
	// the pool, and Reclaims their txids.
	Back     uint64
	Reclaims []string
	// InFlight is a reclaim sent and not seen mined when RetireAll
	// returned: a later run or RetireAll takes its coin into the pool.
	InFlight     string
	InFlightSats uint64
	// Waiting are the closed sheets whose used stamps cannot come back
	// yet: a carrier on one may still be held by a hop.
	Waiting []Waiting
	// Unsettled are sheets signed earlier whose fate the chain view could
	// not tell; their coin is neither in the pool nor in a sheet RetireAll
	// knows.
	Unsettled []string
}

// Waiting is a closed sheet's used stamps, which can come back at At.
type Waiting struct {
	Sheet string
	Sats  uint64
	At    time.Time
}

// RetireAll closes every sheet of the home and takes back what coin of
// their stamps can come back now: the unused stamps of every sheet, and the
// used stamps of each sheet whose last carrier ended the margin ago. Each
// reclaim is waited for, up to ProofWait or ctx. It is for a withdrawal:
// call it with Run stopped, then pay out the pool; a later Run mints a new
// sheet. Called again later, it takes what was waiting.
func (h *Host) RetireAll(ctx context.Context) (Retirement, error) {
	h.rmu.Lock()
	defer h.rmu.Unlock()
	var out Retirement
	held, unsettled := h.settlePending(ctx)
	out.Unsettled = unsettled
	n, err := h.state.retireAll(held, h.cfg.Now().Unix())
	if err != nil {
		return out, err
	}
	out.Closed = n
	for ctx.Err() == nil {
		now := h.cfg.Now()
		r, taken := h.state.reclaiming(), false
		if r == nil {
			if r, taken = h.startReclaim(ctx, now, false); r == nil {
				break
			}
		}
		tx, err := h.reclaimTxOf(*r)
		if err != nil {
			return out, fmt.Errorf("the recorded %s: %w", reclaimWhat, err)
		}
		// One recorded by an earlier run is sent again before the wait: it
		// may never have reached the leg. The same transaction twice is no
		// harm.
		if !taken {
			r, taken = h.sendReclaim(ctx, tx, *r, now)
		}
		if !taken {
			if mp, height, err := h.proofs.OfTx(ctx, tx); err == nil && mp != nil {
				h.reclaimMined(tx, *r, height, mp)
				out.Back += r.Sats
				out.Reclaims = append(out.Reclaims, tx.TxID().String())
				continue
			}
			break
		}
		mp, height, err := h.trees.Payer.Await(ctx, reclaimWhat, tx)
		if errors.Is(err, producer.ErrRefused) {
			h.reclaimRefused(tx, *r, now, err)
			break
		}
		if err != nil {
			out.InFlight, out.InFlightSats = tx.TxID().String(), r.Sats
			break
		}
		h.reclaimMined(tx, *r, height, mp)
		out.Back += r.Sats
		out.Reclaims = append(out.Reclaims, tx.TxID().String())
	}
	if r := h.state.reclaiming(); r != nil && out.InFlight == "" {
		if tx, err := parseRaw(r.Raw); err == nil {
			out.InFlight, out.InFlightSats = tx.TxID().String(), r.Sats
		}
	}
	out.Waiting = h.state.waiting(h.cfg.Now().Add(-h.cfg.ReclaimMargin).Unix(), h.cfg.ReclaimMargin)
	return out, ctx.Err()
}

// settlePending settles the sheets signed earlier and not adopted, as
// recover does, and returns the mined ones held for a switch, which only
// the pending records name, and the ones whose fate is unknown.
func (h *Host) settlePending(ctx context.Context) (held []funding.Tree, unsettled []string) {
	for _, p := range h.state.pending() {
		r, err := h.trees.Recover(ctx, p.Tree, p.Coin)
		if errors.Is(err, producer.ErrPublish) {
			err = nil
		}
		if err != nil {
			h.note("HOSTSTAMP: sheet %s, signed earlier, is not settled: %v", p.Tree.Txid, err)
			unsettled = append(unsettled, p.Tree.Txid)
			continue
		}
		switch r.Outcome {
		case producer.TreeHeld:
			held = append(held, r.Tree)
		case producer.TreeAdopted:
			// Now the current sheet: retired with the rest.
		case producer.CoinSpent:
			_ = h.state.dropPending(p.Tree.Txid)
		case producer.CoinReturned:
			_ = h.state.returned(p.Tree.Txid)
		}
	}
	return held, unsettled
}

// fillFreeAt gives each sheet with used stamps and no FreeAt, written
// before reclaims, one: the end of a period after it was retired, or after
// now when it was not, or a live carrier's end on it when later.
func (s *state) fillFreeAt(now int64, period time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, t := range s.sheetsLocked() {
		if _, ok := s.FreeAt[t.Txid]; ok || t.Next == 0 || s.Reclaimed[t.Txid]&partUsed != 0 {
			continue
		}
		at := now + int64(period/time.Second)
		if r, ok := s.Retired[t.Txid]; ok {
			at = r + int64(period/time.Second)
		}
		for _, c := range s.Carriers {
			if c.Sheet == t.Txid {
				at = max(at, c.NotAfter)
			}
		}
		if s.FreeAt == nil {
			s.FreeAt = map[string]int64{}
		}
		s.FreeAt[t.Txid] = at
		changed = true
	}
	if !changed {
		return nil
	}
	return s.save()
}

// sheetsLocked is every adopted sheet, the current one as it stands.
func (s *state) sheetsLocked() []funding.Tree {
	out := slices.Clone(s.Trees)
	if s.Cur != nil {
		out = producer.Index(out, s.Cur)
	}
	return out
}

// closedLocked reports whether no stamp of t is taken any more.
func (s *state) closedLocked(t funding.Tree) bool {
	_, retired := s.Retired[t.Txid]
	return retired || t.Next >= t.Count
}

// due are the parts of closed sheets whose coin can come back: unused
// stamps at once, used ones once FreeAt is at or before by. With running,
// the current sheet is left out. At most reclaimInputs stamps.
func (s *state) due(by int64, running bool) []duePart {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []duePart
	n := uint32(0)
	add := func(p duePart) bool {
		if k := p.to - p.from; n > 0 && n+k > reclaimInputs {
			return false
		}
		n += p.to - p.from
		out = append(out, p)
		return true
	}
	for _, t := range s.sheetsLocked() {
		if t.Count == 0 || !s.closedLocked(t) || (running && s.Cur != nil && s.Cur.Txid == t.Txid) {
			continue
		}
		done := s.Reclaimed[t.Txid]
		if t.Next < t.Count && done&partUnused == 0 {
			if !add(duePart{tree: t, part: partUnused, from: t.Next, to: t.Count}) {
				break
			}
		}
		if t.Next > 0 && done&partUsed == 0 && s.FreeAt[t.Txid] <= by {
			if !add(duePart{tree: t, part: partUsed, from: 0, to: min(t.Next, t.Count)}) {
				break
			}
		}
	}
	return out
}

// waiting are the closed sheets whose used stamps are not back and not
// due by by, in no reclaim.
func (s *state) waiting(by int64, margin time.Duration) []Waiting {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Waiting
	for _, t := range s.sheetsLocked() {
		if t.Count == 0 || t.Next == 0 || !s.closedLocked(t) || s.Reclaimed[t.Txid]&partUsed != 0 || s.FreeAt[t.Txid] <= by {
			continue
		}
		if s.Reclaim != nil && slices.Contains(s.Reclaim.Parts, sheetPart{Sheet: t.Txid, Part: partUsed}) {
			continue
		}
		out = append(out, Waiting{Sheet: t.Txid, Sats: uint64(min(t.Next, t.Count)) * t.Sats, At: time.Unix(s.FreeAt[t.Txid], 0).Add(margin)})
	}
	return out
}

// retireAll indexes held among the sheets, drops their pending records, and
// retires every sheet. It returns how many it retired.
func (s *state) retireAll(held []funding.Tree, at int64) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range held {
		t := held[i]
		s.Trees = producer.Index(s.Trees, &t)
		s.Pending = slices.DeleteFunc(s.Pending, func(p pendingTree) bool { return p.Tree.Txid == t.Txid })
	}
	if s.Retired == nil {
		s.Retired = map[string]int64{}
	}
	n := 0
	for _, t := range s.sheetsLocked() {
		if _, ok := s.Retired[t.Txid]; !ok {
			s.Retired[t.Txid] = at
			n++
		}
	}
	return n, s.save()
}

func (s *state) reclaiming() *reclaimRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Reclaim == nil {
		return nil
	}
	r := *s.Reclaim
	r.Parts = slices.Clone(r.Parts)
	return &r
}

func (s *state) startReclaim(r reclaimRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Reclaim != nil {
		return errors.New("hoststamp: a reclaim is already recorded")
	}
	s.Reclaim = &r
	if err := s.save(); err != nil {
		s.Reclaim = nil
		return err
	}
	return nil
}

func (s *state) updateReclaim(r reclaimRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Reclaim == nil {
		return errors.New("hoststamp: no reclaim recorded")
	}
	*s.Reclaim = r
	return s.save()
}

// endReclaim drops the recorded reclaim, if any, and records parts as back
// when done.
func (s *state) endReclaim(parts []sheetPart, done bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if done {
		if s.Reclaimed == nil {
			s.Reclaimed = map[string]uint8{}
		}
		for _, p := range parts {
			s.Reclaimed[p.Sheet] |= p.Part
		}
	}
	s.Reclaim = nil
	return s.save()
}
