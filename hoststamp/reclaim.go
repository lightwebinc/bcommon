package hoststamp

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/nodeapi"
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
// longer apart each time. One the network refuses is dropped. When the
// refusal names a stamp spent by another transaction, that stamp is left
// out of every later reclaim and the rest come back at once; when that
// transaction pays the home's fund script (a reclaim of ours that mined),
// its output is taken into the pool, once. A refusal that names nothing
// holds off the next try, longer each time; after refuseSplit of them in a
// row each sheet is tried alone, and a sheet refused alone is abandoned,
// with a warning. While Run keeps a sheet current, nothing is reclaimed
// while the current sheet is short of MinConf: the sheet before it is the
// one a rotation would fall back on.
//
// Stamps whose value cannot pay a reclaim's fee and leave an output at the
// dust threshold (carrier.ErrTooLittle) are left on the chain and recorded
// as back: what is lost is under the fee floor plus the dust threshold for
// each reclaim that would have been built, a few hundred sat at most.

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
	refuseSplit   = 5
)

// errNoStamps is a reclaim whose every stamp is excluded.
var errNoStamps = errors.New("hoststamp: every stamp of the reclaim is excluded")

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
// is no MinConf to have. A current sheet not yet mined has none.
func (h *Host) successorReady() bool {
	cur := h.state.Current()
	if cur == nil || h.cfg.MinConf <= 1 {
		return true
	}
	// Not mined yet (no proof, Height 0): no confirmation at all, not an
	// old sheet.
	if cur.BumpHex == "" || cur.Height == 0 {
		return false
	}
	a, ok := h.age(cur.Height)
	return !ok || a+1 >= h.cfg.MinConf
}

// startReclaim builds, records and sends a reclaim of the parts due now. A
// running host (running) leaves the current sheet alone. It returns the
// record, or nil when none was recorded.
func (h *Host) startReclaim(ctx context.Context, now time.Time, running bool) (*reclaimRecord, bool) {
	parts := h.state.due(now.Add(-h.cfg.ReclaimMargin).Unix(), running)
	alone := h.state.refusals() >= refuseSplit
	if alone && len(parts) == 0 {
		// Every sheet was tried alone: whole batches again.
		_ = h.state.setRefusals(0)
	}
	if len(parts) == 0 {
		return nil, false
	}
	if alone {
		sheet := parts[0].tree.Txid
		parts = slices.DeleteFunc(parts, func(p duePart) bool { return p.tree.Txid != sheet })
	}
	tx, sats, err := h.reclaimTx(ctx, parts)
	if errors.Is(err, errNoStamps) {
		if err := h.state.abandon(partsOf(parts)); err != nil {
			h.reclaimFailed(now, err)
		}
		return nil, false
	}
	// Abandoned, a loss bounded by the fee floor plus the dust threshold:
	// what cannot pay for its own reclaim is worth less than that.
	if errors.Is(err, carrier.ErrTooLittle) {
		if err := h.state.endReclaim(partsOf(parts), true, ""); err != nil {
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
	r := reclaimRecord{Raw: tx.Hex(), Parts: partsOf(parts), Sats: sats, Alone: alone}
	if h.wallet != nil {
		r.Compartment = h.cfg.Maker.Compartment.Name
	}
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
	to, err := h.back(ctx)
	if err != nil {
		return nil, 0, err
	}
	var stamps []carrier.Stamp
	excluded := h.state.excluded()
	for _, p := range parts {
		tx, err := funding.Rebuild(p.tree.RawHex, p.tree.BumpHex, p.tree.BeefHex)
		if err != nil {
			return nil, 0, fmt.Errorf("sheet %s: %w", p.tree.Txid, err)
		}
		if tx.TxID().String() != p.tree.Txid || int(p.to) > len(tx.Outputs) {
			return nil, 0, fmt.Errorf("sheet %s: the record does not match its transaction", p.tree.Txid)
		}
		for v := p.from; v < p.to; v++ {
			if !slices.Contains(excluded[p.tree.Txid], v) {
				stamps = append(stamps, carrier.Stamp{Tree: tx, Vout: v})
			}
		}
	}
	if len(stamps) == 0 {
		return nil, 0, errNoStamps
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
	h.note("hoststamp: %s %s sent: %d sat back in the %s once it mines", reclaimWhat, tx.TxID(), r.Sats, h.purse())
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
		h.reclaimMined(ctx, tx, r, height, mp)
		return
	}
	if errors.Is(err, producer.ErrRefused) {
		h.reclaimRefused(ctx, tx, r, now, err)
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

// back is the script reclaimed coin is paid to: the home's fund script, or a
// lock of the wallet's for the compartment.
func (h *Host) back(ctx context.Context) (*script.Script, error) {
	if h.wallet == nil {
		return h.cfg.Signer.FundScript()
	}
	if h.backLock != nil {
		return h.backLock, nil
	}
	ctx, cancel := context.WithTimeout(ctx, settleLook)
	defer cancel()
	s, err := h.cfg.Maker.BackScript(ctx, h.backKey())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errWallet, err)
	}
	h.backLock = s
	return s, nil
}

// errWallet is coin that is not moved for want of the wallet's answer.
var errWallet = errors.New("the wallet did not answer")

// walletAway notes that a mined transaction's coin waits for the wallet. Its
// record is kept and asked about each minute; the note comes less often.
func (h *Host) walletAway(err error) {
	h.walletErr = err
	if now := h.cfg.Now(); h.awayNoted.IsZero() || now.Sub(h.awayNoted) >= retryLast {
		h.awayNoted = now
		h.note("HOSTSTAMP: %v; asked again each minute", err)
	}
}

func (h *Host) backKey() string { return h.cfg.Maker.Compartment.Name + " back" }

// take gives a mined transaction's output that pays back to the pool, or to
// the wallet, which can be out of reach. That the wallet is about to be given
// it is recorded first. When it was before, the answer may have been lost, and
// the wallet is asked whether it has it: it is never given a coin twice. The
// question reads the compartment's whole history, so it is not asked else.
func (h *Host) take(ctx context.Context, tx *transaction.Transaction, height uint32, mp *transaction.MerklePath) error {
	tx.MerklePath = mp
	if h.wallet == nil {
		h.trees.Payer.Change(tx, height, mp)
		return nil
	}
	to, err := h.back(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(tx.Outputs, func(o *transaction.TransactionOutput) bool {
		return o.LockingScript != nil && o.LockingScript.Equals(to)
	})
	if i < 0 {
		return fmt.Errorf("no output of %s pays the compartment %q", tx.TxID(), h.cfg.Maker.Compartment.Name)
	}
	again, err := h.state.taking(tx.TxID().String())
	if err != nil {
		return err
	}
	if again {
		actx, cancel := context.WithTimeout(ctx, listLook)
		defer cancel()
		if had, err := h.cfg.Maker.Took(actx, *tx.TxID()); err != nil || had {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, takeLook)
	defer cancel()
	return h.cfg.Maker.Take(ctx, tx, uint32(i), h.backKey()) //nolint:gosec // an output index
}

// reclaimMined takes a mined reclaim's output into the pool, unless taken
// already, and records its parts as back with the txid as taken. It reports
// whether it did: a wallet out of reach leaves the record, taken later.
func (h *Host) reclaimMined(ctx context.Context, tx *transaction.Transaction, r reclaimRecord, height uint32, mp *transaction.MerklePath) bool {
	txid := tx.TxID().String()
	if !h.state.isTaken(txid) {
		if err := h.take(ctx, tx, height, mp); err != nil {
			h.walletAway(fmt.Errorf("the %s %s mined, and the wallet did not take its coin: %w", reclaimWhat, txid, err))
			return false
		}
	}
	if err := h.state.endReclaim(r.Parts, true, txid); err != nil {
		h.note("HOSTSTAMP: cannot record the %s %s as mined: %v", reclaimWhat, tx.TxID(), err)
		return false
	}
	h.reclaimWait, h.reclaimAfter = 0, time.Time{}
	h.note("hoststamp: %s %s mined at height %d: %d sat back in the %s", reclaimWhat, tx.TxID(), height, r.Sats, h.purse())
	return true
}

// reclaimRefused drops a reclaim the network will never mine. A stamp the
// refusal names as spent elsewhere is left out from then on, and the rest
// come back at the next look; when the spender pays the home's fund
// script, its output is taken into the pool, once. A refusal naming
// nothing holds off the next try; a sheet tried alone and refused so is
// abandoned.
func (h *Host) reclaimRefused(ctx context.Context, tx *transaction.Transaction, r reclaimRecord, now time.Time, err error) {
	var se *nodeapi.SpentError
	if errors.As(err, &se) {
		if out, ok := parseOutpoint(se.Outpoint); ok {
			h.spentElsewhere(ctx, tx, se, out)
			return
		}
	}
	n, e := h.state.refused(r.Parts, r.Alone)
	if e != nil {
		h.note("HOSTSTAMP: cannot drop the refused %s %s: %v", reclaimWhat, tx.TxID(), e)
		return
	}
	if r.Alone {
		h.note("HOSTSTAMP: WARNING: the %s %s, of one sheet, was refused again with no spent stamp named: its stamps are abandoned: %v", reclaimWhat, tx.TxID(), err)
		return
	}
	h.reclaimFailed(now, fmt.Errorf("the %s %s was refused (%d in a row): %w", reclaimWhat, tx.TxID(), n, err))
}

// outpoint is a sheet's stamp.
type outpoint struct {
	sheet string
	vout  uint32
}

// parseOutpoint reads txid.vout.
func parseOutpoint(s string) (outpoint, bool) {
	i := strings.LastIndexByte(s, '.')
	if i < 0 {
		return outpoint{}, false
	}
	v, err := strconv.ParseUint(s[i+1:], 10, 32)
	if err != nil {
		return outpoint{}, false
	}
	return outpoint{sheet: s[:i], vout: uint32(v)}, true
}

// spentElsewhere leaves out of later reclaims the stamp se names and,
// when the spender has mined and pays the home's fund script, every stamp
// it spends, taking its output into the pool unless taken already.
func (h *Host) spentElsewhere(ctx context.Context, tx *transaction.Transaction, se *nodeapi.SpentError, out outpoint) {
	stamps := []outpoint{out}
	taken := ""
	by, height, mp := h.spender(ctx, se.By)
	ours := false
	if by != nil {
		var err error
		if ours, err = h.paysFund(ctx, by); err != nil {
			// Not known whether it is the compartment's: the record stays.
			h.walletAway(fmt.Errorf("the %s %s was refused, and whether %s, which spent a stamp of it, pays the compartment is not known: %w", reclaimWhat, tx.TxID(), se.By, err))
			return
		}
	}
	if ours {
		for _, in := range by.Inputs {
			if in.SourceTXID != nil && h.state.tree(in.SourceTXID.String()) != nil {
				stamps = append(stamps, outpoint{sheet: in.SourceTXID.String(), vout: in.SourceTxOutIndex})
			}
		}
		if !h.state.isTaken(se.By) {
			if err := h.take(ctx, by, height, mp); err != nil {
				h.walletAway(fmt.Errorf("the wallet did not take the coin of %s: %w", se.By, err))
				return
			}
			h.note("hoststamp: %s's stamp %s was spent by %s, which pays the %s: taken into it", reclaimWhat, se.Outpoint, se.By, h.purse())
		}
		taken = se.By
	}
	if err := h.state.exclude(stamps, taken); err != nil {
		h.note("HOSTSTAMP: cannot drop the refused %s %s: %v", reclaimWhat, tx.TxID(), err)
		return
	}
	h.note("HOSTSTAMP: the %s %s was refused: stamp %s is spent by %s; left out, the rest tried again", reclaimWhat, tx.TxID(), se.Outpoint, se.By)
}

// spender is a mined transaction, or nil when it cannot be read or has not
// mined.
func (h *Host) spender(ctx context.Context, txid string) (*transaction.Transaction, uint32, *transaction.MerklePath) {
	type rawSource interface {
		TxRaw(ctx context.Context, txid string) ([]byte, error)
	}
	var src rawSource
	if h.cfg.Asset != nil {
		src = h.cfg.Asset
	} else if s, ok := h.cfg.Chain.(rawSource); ok {
		src = s
	}
	if src == nil {
		return nil, 0, nil
	}
	b, err := src.TxRaw(ctx, txid)
	if err != nil {
		return nil, 0, nil
	}
	tx, err := guard.ParseTransaction(b, len(b))
	if err != nil || tx.TxID().String() != txid {
		return nil, 0, nil
	}
	mp, height, err := h.proofs.OfTx(ctx, tx)
	if err != nil || mp == nil {
		return nil, 0, nil
	}
	return tx, height, mp
}

// paysFund reports whether an output of tx pays the home's fund script, or the
// compartment. The error is the wallet's, which has to say.
func (h *Host) paysFund(ctx context.Context, tx *transaction.Transaction) (bool, error) {
	to, err := h.back(ctx)
	if errors.Is(err, errWallet) {
		return false, err
	}
	if err != nil {
		return false, nil
	}
	for _, o := range tx.Outputs {
		if o.LockingScript != nil && o.LockingScript.Equals(to) {
			return true, nil
		}
	}
	return false, nil
}

// reclaimFailed holds off the next reclaim, longer each time.
func (h *Host) reclaimFailed(now time.Time, err error) {
	h.reclaimWait = min(max(2*h.reclaimWait, retryFirst), retryLast)
	h.reclaimAfter = now.Add(h.reclaimWait)
	if errors.Is(err, errWallet) {
		h.walletErr = err
	}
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
//
// The caller must stop Run first: RetireAll retires the sheet Run takes
// stamps from. While Run is active it returns ErrRunning. With a Maker, an
// error also says that the wallet could not be asked, or that a sheet was
// still being made: coin may then be left that Retirement does not name, and
// RetireAll is called again.
func (h *Host) RetireAll(ctx context.Context) (Retirement, error) {
	if h.running.Load() {
		return Retirement{}, ErrRunning
	}
	h.rmu.Lock()
	defer h.rmu.Unlock()
	var out Retirement
	h.walletErr = nil
	if h.wallet != nil {
		// A sheet being made ahead is on no record until the wallet signed
		// it.
		wctx, cancel := context.WithTimeout(ctx, h.cfg.ProofWait)
		_ = h.trees.Wait(wctx) // a mint that failed is Note's
		cancel()
		if minting(ctx, h.trees) {
			return out, errors.New("hoststamp: a sheet is still being made at the wallet")
		}
		if err := h.abortUnrecorded(ctx); err != nil {
			h.walletErr = fmt.Errorf("sheets a stopped run may have left at the wallet: %w", err)
		}
	}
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
				if !h.reclaimMined(ctx, tx, *r, height, mp) {
					break
				}
				out.Back += r.Sats
				out.Reclaims = append(out.Reclaims, tx.TxID().String())
				continue
			}
			break
		}
		mp, height, err := h.trees.Payer.Await(ctx, reclaimWhat, tx)
		if errors.Is(err, producer.ErrRefused) {
			h.reclaimRefused(ctx, tx, *r, now, err)
			break
		}
		if err != nil {
			out.InFlight, out.InFlightSats = tx.TxID().String(), r.Sats
			break
		}
		if !h.reclaimMined(ctx, tx, *r, height, mp) {
			break
		}
		out.Back += r.Sats
		out.Reclaims = append(out.Reclaims, tx.TxID().String())
	}
	if r := h.state.reclaiming(); r != nil && out.InFlight == "" {
		if tx, err := parseRaw(r.Raw); err == nil {
			out.InFlight, out.InFlightSats = tx.TxID().String(), r.Sats
		}
	}
	out.Waiting = h.state.waiting(h.cfg.Now().Add(-h.cfg.ReclaimMargin).Unix(), h.cfg.ReclaimMargin)
	if h.walletErr != nil {
		return out, errors.Join(ctx.Err(), fmt.Errorf("hoststamp: %w", h.walletErr))
	}
	return out, ctx.Err()
}

// settlePending settles the sheets signed earlier and not adopted, as
// recover does, and returns the mined ones held for a switch, which only
// the pending records name, and the ones whose fate is unknown.
func (h *Host) settlePending(ctx context.Context) (held []funding.Tree, unsettled []string) {
	for _, p := range h.state.pending() {
		r, err := h.settle(ctx, p, settleLook)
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
		done := s.Reclaimed[t.Txid] | s.Abandoned[t.Txid]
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
		if t.Count == 0 || t.Next == 0 || !s.closedLocked(t) || (s.Reclaimed[t.Txid]|s.Abandoned[t.Txid])&partUsed != 0 || s.FreeAt[t.Txid] <= by {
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

// taking records that the wallet is about to be given the coin of txid, and
// reports whether that was recorded before.
func (s *state) taking(txid string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Reclaim == nil {
		return false, errors.New("hoststamp: no reclaim recorded")
	}
	if s.Reclaim.Taking == txid {
		return true, nil
	}
	old := s.Reclaim.Taking
	s.Reclaim.Taking = txid
	if err := s.save(); err != nil {
		s.Reclaim.Taking = old
		return false, err
	}
	return false, nil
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

// endReclaim drops the recorded reclaim, if any, records parts as back
// when done, and records taken, when set, as taken into the pool.
func (s *state) endReclaim(parts []sheetPart, done bool, taken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if done {
		if s.Reclaimed == nil {
			s.Reclaimed = map[string]uint8{}
		}
		for _, p := range parts {
			s.Reclaimed[p.Sheet] |= p.Part
		}
		s.Refusals = 0
	}
	s.takeLocked(taken)
	s.Reclaim = nil
	return s.save()
}

func (s *state) takeLocked(txid string) {
	if txid == "" || slices.Contains(s.Taken, txid) {
		return
	}
	s.Taken = append(s.Taken, txid)
	if n := len(s.Taken) - takenKeep; n > 0 {
		s.Taken = slices.Delete(s.Taken, 0, n)
	}
}

func (s *state) isTaken(txid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.Taken, txid)
}

// excluded is a copy of the stamps left out, by sheet.
func (s *state) excluded() map[string][]uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string][]uint32, len(s.Excluded))
	for k, v := range s.Excluded {
		out[k] = slices.Clone(v)
	}
	return out
}

// exclude drops the recorded reclaim, leaves stamps out of later ones,
// and records taken, when set, as taken into the pool.
func (s *state) exclude(stamps []outpoint, taken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Excluded == nil {
		s.Excluded = map[string][]uint32{}
	}
	for _, o := range stamps {
		if !slices.Contains(s.Excluded[o.sheet], o.vout) {
			s.Excluded[o.sheet] = append(s.Excluded[o.sheet], o.vout)
		}
	}
	s.takeLocked(taken)
	s.Reclaim = nil
	s.Refusals = 0
	return s.save()
}

// refused drops the recorded reclaim, refused with nothing named. Alone,
// its parts are abandoned; otherwise it counts one more refusal in a row,
// and returns the count.
func (s *state) refused(parts []sheetPart, alone bool) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if alone {
		s.abandonLocked(parts)
	} else {
		s.Refusals++
	}
	s.Reclaim = nil
	return s.Refusals, s.save()
}

func (s *state) abandonLocked(parts []sheetPart) {
	if s.Abandoned == nil {
		s.Abandoned = map[string]uint8{}
	}
	for _, p := range parts {
		s.Abandoned[p.Sheet] |= p.Part
	}
}

// abandon gives parts up whole.
func (s *state) abandon(parts []sheetPart) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.abandonLocked(parts)
	return s.save()
}

func (s *state) refusals() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Refusals
}

func (s *state) setRefusals(n int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Refusals == n {
		return nil
	}
	s.Refusals = n
	return s.save()
}
