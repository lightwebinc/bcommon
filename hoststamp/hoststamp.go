// Package hoststamp keeps an application server's host stamps: an open sheet
// of stamps minted from the server's own funded home, and for each topic the
// server wants, a live carrier that names the topic, the server's identity
// and an end (postage.Host). A hop checks the sheet once (door
// Object(ObjectSheet)) and each carrier from headers (door Evidence).
//
// The coin is either a bwallet.Embedded home's, which the operator funds from
// a BRC-100 wallet (walletfund), or stays in the wallet: a walletsheet.Maker
// has the wallet pay for each sheet from one compartment's coins, and what a
// reclaim brings back goes to that compartment. Run mints sheets in the
// background through producer.Trees, one ahead of need, and settles after a
// restart the sheets a stopped run signed. Want names the topics; Evidence
// is what a hop is handed.
//
// One stamp serves one topic for one period. A carrier ends (NotAfter) one
// Period after it is minted, which is within what a door takes: after now
// and no more than Period and Renew ahead. It is renewed, on a new stamp,
// once Renew or less is left.
//
// The coin of a closed sheet's stamps comes back to the pool: Step
// reclaims a sheet once it is retired or used up and its last carrier has
// ended, and RetireAll closes every sheet for a withdrawal (see reclaim.go).
package hoststamp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/producer"
	"github.com/lightwebinc/bcommon/publish"
	"github.com/lightwebinc/bcommon/purse"
	"github.com/lightwebinc/bcommon/unicast"
	"github.com/lightwebinc/bcommon/walletsheet"
)

// Defaults for the zero values of Config.
const (
	DefaultStamps = 32
	DefaultSats   = 1
	DefaultPeriod = time.Hour
	DefaultEvery  = 5 * time.Second
	// DefaultProofWait bounds a wait for a new sheet's block.
	DefaultProofWait = time.Hour
	DefaultMaxTopics = 64
)

// DefaultBlockInterval is the block interval a period is counted in
// blocks by, for MaxAge. ageMargin is the blocks added to a period, and
// aheadMargin the blocks the next sheet is given to mine and confirm.
const (
	DefaultBlockInterval = 10 * time.Minute
	ageMargin            = 2
	aheadMargin          = 3
)

// Retry waits after a failure, doubling from the first to the last.
const (
	retryFirst = 30 * time.Second
	retryLast  = 10 * time.Minute
)

// recoverEvery is how often a sheet signed and not settled is asked about.
const recoverEvery = time.Minute

// Config is a Host's. Home or Maker, Signer, State, and Chain or Asset are
// required.
type Config struct {
	// Home is the funded home: its Pool pays for each sheet.
	Home *bwallet.Embedded
	// Maker, in place of Home, has a BRC-100 wallet pay for each sheet and
	// keep the coin. The compartment is this Host's alone: a sheet held
	// unsent in it that State does not name is one a stopped run left, and is
	// aborted. A coin put in the compartment while a mint waited for want of
	// it is used at the next try, within ten minutes. A State with a sheet or
	// a reclaim under way is not moved between a Home and a Maker, or between
	// compartments: New refuses it, and RetireAll under the old one settles
	// it. When the old wallet or home is gone for good so is that coin, and
	// its "pending" and "reclaim" entries are taken out of the file by hand;
	// the rest of the file is kept, for the coin of closed sheets.
	// Its Journal must last: the key id of each sheet's change is there and
	// nowhere else, should the wallet ever lose sight of a sheet that landed.
	Maker *walletsheet.Maker
	// Signer is the home's signer (Home.Signer()), or with a Maker any
	// wallet.Interface with its Identity and Originator. Its identity is the
	// host's: it locks the stamps and signs the carriers.
	Signer *bwallet.Signer
	// State is the file the sheets and carriers are kept in.
	State string
	// Period and Renew are the door's: a carrier ends Period after it is
	// minted and is renewed once Renew or less is left. Period 0 is
	// DefaultPeriod; Renew 0, or not below Period, is Period/10, as a door
	// takes it.
	Period, Renew time.Duration
	// Stamps is how many stamps a sheet has; 0 is DefaultStamps, at most
	// mint.MaxFundingOutputs. Ahead is how many stamps left start the next
	// sheet in the background; 0 is half of Stamps.
	Stamps int
	Ahead  uint32
	// Sats is each stamp's value; 0 is DefaultSats (1 satoshi). A hop
	// refuses a sheet whose stamps are below its floor, so an operator whose
	// path charges more sets it to at least the highest floor on the path.
	// A change takes effect with the next sheet.
	Sats uint64
	// Settler is the settlement leg a sheet is sent on.
	Settler publish.Settler
	// Chain, or else Asset, is where proofs and spends are asked: what
	// producer.Payer takes.
	Chain nodeapi.Chain
	Asset *nodeapi.Asset
	// Tip, when set, answers the chain's height: what MaxAge and MinConf
	// are judged at. producer.Payer also judges coinbase maturity by it,
	// which only a regtest chain has: on mainnet the true tip changes
	// nothing there.
	Tip func() uint32
	// Fees is the fee policy of a sheet; the zero value is
	// mint.DefaultFees. ProofWait bounds a wait for a sheet's block; 0 is
	// DefaultProofWait.
	Fees      mint.Fees
	ProofWait time.Duration
	// MaxTopics is how many topics Want keeps, the first in byte order; 0
	// is DefaultMaxTopics. MaxSatsPerPeriod is the most stamp value spent
	// on carriers in any one Period; 0 is 2 * MaxTopics * Sats. Over it, no
	// carrier is minted until the period's spending falls, and renewals of
	// live carriers go before first carriers. It may not be under
	// 2 * MaxTopics * Sats: a topic renewed once Renew is left takes up to
	// two stamps in one period's window.
	MaxTopics        int
	MaxSatsPerPeriod uint64
	// MaxAge and MinConf are the strictest door's host policy
	// (postage.Policy): set both to match it. A sheet more than MaxAge less
	// the Period in blocks (and a margin) below the tip is retired, so no
	// carrier lands on a sheet a door refuses as too old within its period;
	// a sheet with fewer than MinConf confirmations is not used yet. 0 is
	// no limit. Either needs Tip. The next sheet is minted ahead early
	// enough to mine and confirm before the current one is retired, and is
	// switched to once it has MinConf. BlockInterval is how long a block
	// takes, to count Period and Renew in blocks; 0 is DefaultBlockInterval.
	MaxAge, MinConf uint32
	BlockInterval   time.Duration
	// ReclaimMargin is how long after the last carrier on a closed sheet
	// ends its used stamps are reclaimed; 0 is DefaultReclaimMargin.
	ReclaimMargin time.Duration
	// Every is how often Run looks; 0 is DefaultEvery.
	Every time.Duration
	// Note receives each line of what happens; a line that starts
	// "HOSTSTAMP:" is a warning. Nil discards them. Now is the clock; nil is
	// time.Now.
	Note func(format string, args ...any)
	Now  func() time.Time
}

// Host keeps the host stamps of one home. It is safe for concurrent use.
type Host struct {
	cfg      Config
	note     func(format string, args ...any)
	identity [33]byte
	kid      [16]byte
	params   carrier.Params
	state    *state
	trees    *producer.Trees
	// wallet pays for the sheets when Config.Maker is set. noSheet has it
	// make none, while a sheet signed earlier is not settled.
	wallet  *walletsheet.Trees
	noSheet atomic.Bool

	mu     sync.Mutex
	want   map[[32]byte]bool
	kick   chan struct{}
	after  time.Time // no mint before this, after a failure
	wait   time.Duration
	failed string
	failAt time.Time

	// Step's own, never touched by another goroutine.
	recovered   time.Time
	settled     bool
	overBudget  bool
	swept       bool // no sheet of a stopped or failed mint is left unsent
	sweepAfter  time.Time
	rotateAfter time.Time
	rotateWait  time.Duration
	// The proven coins the pool has held, by outpoint: one not seen before
	// ends the waits after failures, which were most likely for want of it.
	// A coin taken for a mint and handed back is not new.
	seen map[string]bool

	// The reclaim's: Step's and RetireAll's, one at a time.
	rmu          sync.Mutex
	proofs       producer.Proofs
	reclaimAt    time.Time
	reclaimAfter time.Time
	reclaimWait  time.Duration
	backLock     *script.Script // the compartment's, once asked for
	walletErr    error          // the last failure of the wallet's own
	awayNoted    time.Time
	running      atomic.Bool
}

// ErrRunning is RetireAll called while Run is active.
var ErrRunning = errors.New("hoststamp: RetireAll needs Run stopped")

// SheetKeyID is what a host's stamp keys derive from: the first 16 bytes of
// SHA-256("host stamp sheet" || identity). One per home, so every sheet of
// the home has one lock.
func SheetKeyID(identity [33]byte) [16]byte {
	h := sha256.New()
	h.Write([]byte("host stamp sheet"))
	h.Write(identity[:])
	var k [16]byte
	copy(k[:], h.Sum(nil))
	return k
}

// New opens the state file and builds the Host. Nothing is minted before
// Run.
func New(cfg Config) (*Host, error) {
	switch {
	case cfg.Maker != nil && cfg.Home != nil:
		return nil, errors.New("hoststamp: a home and a Maker: the coin is one's or the other's")
	case cfg.Maker == nil && (cfg.Home == nil || cfg.Home.Pool == nil):
		return nil, errors.New("hoststamp: no home")
	case cfg.Signer == nil || cfg.Signer.Identity == nil:
		return nil, errors.New("hoststamp: no signer")
	case cfg.State == "":
		return nil, errors.New("hoststamp: no state file")
	case cfg.Settler == nil:
		return nil, errors.New("hoststamp: no settlement leg")
	case cfg.Chain == nil && cfg.Asset == nil:
		return nil, errors.New("hoststamp: no chain view")
	case (cfg.MaxAge > 0 || cfg.MinConf > 1) && cfg.Tip == nil:
		return nil, errors.New("hoststamp: MaxAge or MinConf with no Tip")
	case cfg.Period < 0 || cfg.Renew < 0 || cfg.MaxTopics < 0 || cfg.ReclaimMargin < 0:
		return nil, errors.New("hoststamp: a negative period")
	}
	if cfg.Period == 0 {
		cfg.Period = DefaultPeriod
	}
	if cfg.Renew == 0 || cfg.Renew >= cfg.Period {
		cfg.Renew = cfg.Period / 10
	}
	if cfg.Stamps == 0 {
		cfg.Stamps = DefaultStamps
	}
	if cfg.Stamps < 1 || cfg.Stamps > mint.MaxFundingOutputs {
		return nil, fmt.Errorf("hoststamp: %d stamps a sheet, want 1 to %d", cfg.Stamps, mint.MaxFundingOutputs)
	}
	if cfg.Ahead == 0 {
		cfg.Ahead = uint32(max(cfg.Stamps/2, 1)) //nolint:gosec // at most MaxFundingOutputs
	}
	if cfg.Sats == 0 {
		cfg.Sats = DefaultSats
	}
	if cfg.MaxTopics == 0 {
		cfg.MaxTopics = DefaultMaxTopics
	}
	least := 2 * uint64(cfg.MaxTopics) * cfg.Sats //nolint:gosec // positive
	if cfg.MaxSatsPerPeriod == 0 {
		cfg.MaxSatsPerPeriod = least
	}
	if cfg.MaxSatsPerPeriod < least {
		return nil, fmt.Errorf("hoststamp: MaxSatsPerPeriod %d is under 2 * MaxTopics * Sats, %d: a topic may renew twice in one period", cfg.MaxSatsPerPeriod, least)
	}
	if cfg.BlockInterval <= 0 {
		cfg.BlockInterval = DefaultBlockInterval
	}
	if cfg.MaxAge > 0 {
		if need := cfg.earlyBlocks() + 1; cfg.MaxAge <= need {
			return nil, fmt.Errorf("hoststamp: MaxAge %d leaves no time to mint the next sheet ahead: it must be above %d", cfg.MaxAge, need)
		}
	}
	if cfg.Fees == (mint.Fees{}) {
		cfg.Fees = mint.DefaultFees
	}
	if cfg.ProofWait == 0 {
		cfg.ProofWait = DefaultProofWait
	}
	if cfg.ReclaimMargin == 0 {
		cfg.ReclaimMargin = DefaultReclaimMargin
	}
	if cfg.Every == 0 {
		cfg.Every = DefaultEvery
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	say := cfg.Note
	if say == nil {
		say = func(string, ...any) {}
	}
	st, err := loadState(cfg.State)
	if err != nil {
		return nil, err
	}
	if err := st.fillFreeAt(cfg.Now().Unix(), cfg.Period); err != nil {
		return nil, fmt.Errorf("hoststamp: %w", err)
	}
	h := &Host{cfg: cfg, note: say, state: st, want: map[[32]byte]bool{}, kick: make(chan struct{}, 1),
		proofs: producer.Proofs{Asset: cfg.Asset}}
	if cfg.Chain != nil {
		h.proofs = producer.Proofs{Source: cfg.Chain, Spends: cfg.Chain}
	}
	copy(h.identity[:], cfg.Signer.Identity.Compressed())
	h.kid = SheetKeyID(h.identity)
	h.params = postage.HostParams(h.kid)

	name := ""
	if cfg.Maker != nil {
		name = cfg.Maker.Compartment.Name
	}
	if err := st.openFor(name); err != nil {
		return nil, err
	}

	sg := cfg.Signer
	note := func(format string, args ...any) {
		// A sheet is never published on the plane: that it was not is no
		// news.
		if msg := fmt.Sprintf(format, args...); !bytes.HasPrefix([]byte(msg), []byte("funding tree published")) {
			say("hoststamp: %s", msg)
		}
	}
	kept := &producer.Kept{Load: func(txid string) (*transaction.Transaction, error) {
		if t := st.tree(txid); t != nil {
			return funding.Rebuild(t.RawHex, t.BumpHex, t.BeefHex)
		}
		return nil, fmt.Errorf("transaction %s is not a sheet this home keeps", txid)
	}}
	payer := &producer.Payer{
		Keys: map[string]*bwallet.Signer{sg.IdentityHex(): sg}, Kept: kept,
		Settler: cfg.Settler, Chain: cfg.Chain, Asset: cfg.Asset, Fees: cfg.Fees, Timeout: cfg.ProofWait,
		TipFunc: cfg.Tip, Note: note,
	}
	if cfg.Home != nil {
		payer.Pool = cfg.Home.Pool
	}
	params := h.params
	h.trees = &producer.Trees{
		Payer: payer, State: st, Identity: sg.IdentityHex(),
		Count: cfg.Stamps, Sats: cfg.Sats, Funder: "pool", Ahead: cfg.Ahead,
		Lock: func(ctx context.Context) (*script.Script, error) {
			return carrier.FundingLock(ctx, sg, sg.Originator, params)
		},
		Change: sg.FundScript,
		// A sheet goes to the hops, never onto the overlay plane.
		Facade: unicast.Kept(), Topic: "tm_host_stamp",
		Prepare: st.prepare,
		Displaced: func(tree funding.Tree, by string) {
			say("HOSTSTAMP: sheet %s never mines and is replaced; its coin was spent by %s", tree.Txid, by)
			_ = st.displaced(tree.Txid)
		},
	}
	if cfg.Maker != nil {
		h.wallet = &walletsheet.Trees{
			Maker: cfg.Maker, Identity: sg.IdentityHex(), Funder: "wallet", Sats: cfg.Sats, Lock: h.trees.Lock, Named: true,
			Record: func(t funding.Tree) error {
				return st.addPending(pendingTree{Tree: t, Compartment: cfg.Maker.Compartment.Name})
			},
			Proofs: h.proofsFrom(), Spends: h.proofsFrom(),
		}
		h.trees.Funder = "wallet"
		h.trees.Fund = func(ctx context.Context, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
			if h.noSheet.Load() {
				return nil, nil, 0, errNoSheet
			}
			ctx, cancel := context.WithTimeout(ctx, cfg.ProofWait)
			defer cancel()
			return h.wallet.Fund(ctx, count)
		}
	}
	return h, nil
}

// errNoSheet is a sheet asked for while one signed earlier is not settled.
var errNoSheet = errors.New("no new sheet while one signed earlier is not settled")

// proofsFrom is where proofs and spends are asked.
func (h *Host) proofsFrom() nodeapi.Chain {
	if h.cfg.Chain != nil {
		return h.cfg.Chain
	}
	return h.cfg.Asset
}

// Identity is the host's identity key, compressed.
func (h *Host) Identity() [33]byte { return h.identity }

// Want sets the topics the host wants evidence for. A topic dropped loses
// its carrier at once; a topic added gets one at Run's next look.
func (h *Host) Want(topics [][32]byte) {
	sorted := slices.Clone(topics)
	slices.SortFunc(sorted, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	sorted = slices.Compact(sorted)
	if n := len(sorted) - h.cfg.MaxTopics; n > 0 {
		h.note("HOSTSTAMP: %d topics wanted, over the most of %d: the last %d in byte order get no evidence", len(sorted), h.cfg.MaxTopics, n)
		sorted = sorted[:h.cfg.MaxTopics]
	}
	h.mu.Lock()
	h.want = make(map[[32]byte]bool, len(sorted))
	for _, t := range sorted {
		h.want[t] = true
	}
	h.mu.Unlock()
	// A dropped topic's carrier is kept until it ends, left out of
	// Evidence, so a topic dropped and wanted again costs no second stamp.
	select {
	case h.kick <- struct{}{}:
	default:
	}
}

// Evidence is what a hop is handed: each sheet a live carrier stands on, as
// Atomic BEEF holding the sheet and its own Merkle path (door
// Object(ObjectSheet), postage.Verifier.AddSheet), and each wanted topic's
// live carrier, the raw transaction door Evidence takes. A carrier whose
// end has passed is left out.
func (h *Host) Evidence() (sheets [][]byte, carriers map[[32]byte][]byte) {
	now := h.cfg.Now()
	h.mu.Lock()
	want := make(map[[32]byte]bool, len(h.want))
	for t := range h.want {
		want[t] = true
	}
	h.mu.Unlock()
	carriers = map[[32]byte][]byte{}
	var ids []string
	for k, c := range h.state.carriers() {
		var t [32]byte
		b, err := hex.DecodeString(k)
		if err != nil || len(b) != 32 {
			continue
		}
		copy(t[:], b)
		if !want[t] || !now.Before(time.Unix(c.NotAfter, 0)) {
			continue
		}
		raw, err := hex.DecodeString(c.Raw)
		if err != nil {
			continue
		}
		carriers[t] = raw
		if !slices.Contains(ids, c.Sheet) {
			ids = append(ids, c.Sheet)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		tx, err := h.trees.Payer.Kept.Tx(id)
		if err != nil || tx.MerklePath == nil {
			h.note("HOSTSTAMP: sheet %s, which a carrier stands on, is not kept: %v", id, err)
			continue
		}
		b, err := tx.AtomicBEEF(false)
		if err != nil {
			h.note("HOSTSTAMP: sheet %s does not encode: %v", id, err)
			continue
		}
		sheets = append(sheets, b)
	}
	return sheets, carriers
}

// Run keeps a carrier live for each wanted topic until ctx is done.
func (h *Host) Run(ctx context.Context) {
	h.running.Store(true)
	defer h.running.Store(false)
	t := time.NewTicker(h.cfg.Every)
	defer t.Stop()
	for {
		h.Step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-h.kick:
		}
	}
}

// Step looks once: it moves the reclaim of closed sheets along (see
// RetireAll), settles the sheets a stopped run signed, then mints a
// carrier for each wanted topic that has none or whose carrier is due for
// renewal. Run calls it; a caller that does not Run may call it, from one
// goroutine at a time. Run and Step must not be mixed.
func (h *Host) Step(ctx context.Context) {
	// The coin of closed sheets comes back whatever minting does.
	h.reclaimStep(ctx)
	settled := h.recover(ctx)
	if !settled && h.wallet == nil {
		return
	}
	if settled && !h.swept {
		h.sweep(ctx)
	}
	h.newCoin()
	now := h.cfg.Now()
	h.mu.Lock()
	if now.Before(h.after) {
		h.mu.Unlock()
		return
	}
	h.mu.Unlock()
	if err := h.state.dropEnded(now.Unix(), now.Add(-h.cfg.Period).Unix()); err != nil {
		h.note("HOSTSTAMP: cannot forget the carriers that ended: %v", err)
	}
	// A rotation that fails does not hold off renewals: the current sheet
	// is still young enough for them. It is tried again after a wait.
	if !settled {
		// The wallet may be out of reach for long. The current sheet's own
		// stamps need nothing of it, so they go on, and no sheet is made.
		// Ahead is set here as rotate sets it, with no mint in flight.
		h.noSheet.Store(true)
		ahead := h.trees.Ahead
		h.trees.Ahead = 0
		defer func() { h.trees.Ahead = ahead; h.noSheet.Store(false) }()
	} else if err := h.rotate(ctx); err != nil {
		h.note("HOSTSTAMP: cannot start the next sheet of host stamps: %v", err)
	}
	for _, t := range h.due(now) {
		if ctx.Err() != nil {
			return
		}
		if spent := h.state.spentSince(now.Add(-h.cfg.Period).Unix()); spent+h.cfg.Sats > h.cfg.MaxSatsPerPeriod {
			if !h.overBudget {
				h.note("HOSTSTAMP: %d sats of stamps spent in the last period; another would pass the most of %d: no carrier until it falls", spent, h.cfg.MaxSatsPerPeriod)
			}
			h.overBudget = true
			return
		}
		h.overBudget = false
		if !settled && !h.ready() {
			return
		}
		if err := h.mintFor(ctx, t); err != nil {
			h.swept = false // it may have left a sheet unsent
			h.fail(err)
			return
		}
	}
	h.mu.Lock()
	h.wait = 0
	h.mu.Unlock()
}

// due are the wanted topics with no carrier, or one with Renew or less
// left, in topic order.
func (h *Host) due(now time.Time) [][32]byte {
	cs := h.state.carriers()
	h.mu.Lock()
	defer h.mu.Unlock()
	var renew, first [][32]byte
	for t := range h.want {
		c, ok := cs[hex.EncodeToString(t[:])]
		switch {
		case ok && now.Before(time.Unix(c.NotAfter, 0).Add(-h.cfg.Renew)):
		case ok && now.Before(time.Unix(c.NotAfter, 0)):
			renew = append(renew, t)
		default:
			first = append(first, t)
		}
	}
	// Renewals of live carriers go first: under the spending bound a topic
	// held is kept before a new one is taken.
	cmp := func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) }
	slices.SortFunc(renew, cmp)
	slices.SortFunc(first, cmp)
	return append(renew, first...)
}

// mintFor takes the next stamp, records it used, and mints the topic's
// carrier on it.
func (h *Host) mintFor(ctx context.Context, topic [32]byte) error {
	tx, vout, err := h.trees.Spend(ctx, 1)
	if err != nil {
		var nc *producer.NoCoinError
		if errors.As(err, &nc) {
			addr, _ := h.cfg.Home.FundAddress(h.cfg.Home.Mainnet)
			return fmt.Errorf("no coin for a sheet of host stamps: fund the home (%s): %w", addr, err)
		}
		if errors.Is(err, walletsheet.ErrCoinShort) {
			return fmt.Errorf("no coin for a sheet of host stamps: fund the compartment %q from the wallet: %w", h.cfg.Maker.Compartment.Name, err)
		}
		return fmt.Errorf("a sheet of host stamps: %w", err)
	}
	if tx.MerklePath == nil {
		return fmt.Errorf("the sheet %s is not mined yet", tx.TxID())
	}
	txid := tx.TxID().String()
	if age, ok := h.age(tx.MerklePath.BlockHeight); ok {
		if h.cfg.MaxAge > 0 && age > h.hardAge() {
			// rotate retires such a sheet before a spend; a sheet that got
			// here anyway (the tip moved) is not used.
			if err := h.state.retire(txid, h.cfg.Now().Unix()); err != nil {
				return err
			}
			return fmt.Errorf("the sheet %s is %d blocks old, too old for a door's MaxAge of %d; retired", txid, age, h.cfg.MaxAge)
		}
		if h.cfg.MinConf > 1 && age+1 < h.cfg.MinConf {
			return fmt.Errorf("the sheet %s has %d confirmation(s), under %d", txid, age+1, h.cfg.MinConf)
		}
	}
	// The stamp's end is recorded with the claim: the sheet's used stamps
	// are not reclaimed before it.
	now := h.cfg.Now()
	end := now.Add(h.cfg.Period)
	if err := h.state.claim(txid, vout+1, now.Unix(), end.Unix()); err != nil {
		return err
	}
	p := postage.Host{Topic: topic, Identity: h.identity, SheetKeyID: h.kid, NotAfter: uint32(end.Unix())} //nolint:gosec // unix seconds until 2106
	sg := h.cfg.Signer
	c, err := carrier.Mint(ctx, sg, sg.Originator, h.params, p.Bytes(), tx, vout)
	if err != nil {
		return fmt.Errorf("a host carrier: %w", err)
	}
	rec := carrierRecord{Raw: hex.EncodeToString(c.Bytes()), Sheet: txid, Stamp: vout, NotAfter: end.Unix(), At: now.Unix()}
	if err := h.state.setCarrier(hex.EncodeToString(topic[:]), rec); err != nil {
		return fmt.Errorf("record a host carrier: %w", err)
	}
	h.note("hoststamp: carrier minted for topic %x on stamp %d of sheet %s, until %d", topic[:], vout, txid, end.Unix())
	return nil
}

// recover settles the sheets a stopped run signed and did not adopt, at
// most once a minute. It reports whether minting may go on: a sheet whose
// fate the chain view could not tell holds off a new one, which would spend
// coin on a second sheet while the first may still mine. Nothing is asked
// while a sheet is being minted ahead: it is the Trees' own.
func (h *Host) recover(ctx context.Context) bool {
	pend := h.state.pending()
	if len(pend) == 0 {
		return true
	}
	if minting(ctx, h.trees) {
		return true
	}
	now := h.cfg.Now()
	if !h.recovered.IsZero() && now.Sub(h.recovered) < recoverEvery {
		return h.settled
	}
	h.recovered = now
	settled := true
	for _, p := range pend {
		look := max(settleLook/time.Duration(len(pend)), time.Second)
		if h.wallet != nil && !h.ready() {
			// Nothing can be renewed meanwhile, and a wallet that is slow to
			// send drops the sending when it is not waited for. Asked for
			// each: one just settled may be ready.
			look = min(h.cfg.ProofWait, longLook)
		}
		r, err := h.settle(ctx, p, look)
		if errors.Is(err, producer.ErrPublish) {
			err = nil
		}
		if err != nil {
			h.note("hoststamp: sheet %s, signed earlier, is not settled; asked again in a minute: %v", p.Tree.Txid, err)
			settled = false
			continue
		}
		switch r.Outcome {
		case producer.TreeAdopted, producer.TreeHeld:
			h.note("hoststamp: sheet %s, signed earlier, is mined (%s)", p.Tree.Txid, r.Outcome)
			if r.Outcome == producer.TreeHeld {
				// Held for a switch: Adopt drops its record then.
				continue
			}
		case producer.CoinSpent:
			_ = h.state.dropPending(p.Tree.Txid)
			h.note("hoststamp: sheet %s, signed earlier, never mined; its coin was spent by %s", p.Tree.Txid, r.By)
		case producer.CoinReturned:
			_ = h.state.returned(p.Tree.Txid)
			h.note("hoststamp: sheet %s, signed earlier, did not reach the chain; its coin is back in the %s", p.Tree.Txid, h.purse())
		}
	}
	h.settled = settled
	return settled
}

const (
	// settleLook bounds one look at the sheets the wallet signed, and each
	// short question to the wallet: Step has carriers to renew, and asks
	// again in a minute. A wallet may take a call and never answer.
	settleLook = 5 * time.Second
	// longLook is for a sheet when there is no stamp to renew with.
	longLook = 5 * time.Minute
	// takeLook bounds the wallet's taking of a coin, and listLook the
	// reading of the compartment's whole history, asked for after a fault
	// only. Each page of it has a bound of its own.
	takeLook = 10 * time.Second
	listLook = 2 * time.Minute
)

// ready reports whether there is a stamp to take without a new sheet: on the
// current one, or on one mined and held for the switch.
func (h *Host) ready() bool {
	if cur := h.state.Current(); cur != nil && cur.Remaining() > 0 {
		return true
	}
	return len(h.trees.Held()) > 0
}

// purse names where the coin is kept, for the log.
func (h *Host) purse() string {
	if h.wallet != nil {
		return "wallet"
	}
	return "pool"
}

// sweep aborts the sheets the wallet holds unsent that the state does not
// name: a run stopped, or a mint failed, between the wallet's signature and
// the record, and the compartment's coin is tied up in them. Called with no
// mint in flight. What fails is tried again in a minute.
func (h *Host) sweep(ctx context.Context) {
	if h.wallet == nil {
		h.swept = true
		return
	}
	now := h.cfg.Now()
	if now.Before(h.sweepAfter) || minting(ctx, h.trees) {
		return
	}
	h.sweepAfter = now.Add(recoverEvery)
	if err := h.abortUnrecorded(ctx); err != nil {
		h.note("HOSTSTAMP: cannot look for sheets a stopped run left at the wallet; tried again in a minute: %v", err)
		return
	}
	h.swept = true
}

func (h *Host) abortUnrecorded(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, listLook)
	defer cancel()
	ids, err := h.cfg.Maker.UnsentSheets(ctx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		txid := id.String()
		if h.state.tree(txid) != nil || slices.ContainsFunc(h.state.pending(), func(p pendingTree) bool { return p.Tree.Txid == txid }) {
			continue
		}
		if err := h.cfg.Maker.Abort(ctx, id); err != nil && !errors.Is(err, walletsheet.ErrNotHeld) {
			return err
		}
		h.note("hoststamp: sheet %s, signed and never recorded or sent, is aborted: its coin is back in the wallet", txid)
	}
	return nil
}

// settle settles one sheet signed and not adopted, in one look of at most
// wait when the wallet has to be asked.
func (h *Host) settle(ctx context.Context, p pendingTree, wait time.Duration) (producer.Recovery, error) {
	if h.wallet == nil {
		return h.trees.Recover(ctx, p.Tree, p.Coin)
	}
	if cur := h.state.Current(); cur != nil && cur.Txid == p.Tree.Txid {
		return producer.Recovery{Outcome: producer.TreeAdopted, Tree: *cur}, nil
	}
	for _, t := range h.trees.Held() {
		if t.Txid == p.Tree.Txid {
			return producer.Recovery{Outcome: producer.TreeHeld, Tree: t}, nil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	rec, err := h.wallet.Look(ctx, p.Tree)
	var se *nodeapi.SpentError
	if errors.As(err, &se) {
		return producer.Recovery{Outcome: producer.CoinSpent, By: se.By}, nil
	}
	if errors.Is(err, purse.ErrSendFailed) {
		// The wallet dropped it, so its coins are the compartment's again.
		return producer.Recovery{Outcome: producer.CoinReturned}, nil
	}
	if err != nil {
		return producer.Recovery{}, err
	}
	return producer.Recovery{Outcome: producer.TreeHeld, Tree: rec}, h.trees.Hold(rec)
}

// minting reports whether tr is minting a sheet ahead.
func minting(ctx context.Context, tr *producer.Trees) bool {
	wctx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	return tr.Wait(wctx) == context.DeadlineExceeded //nolint:errorlint // the value itself: see producer.Trees.Wait
}

// newCoin ends the waits after failures when the pool holds a proven coin
// it has not held at any Step before: a coin funded, or one that mined,
// while a mint waited for want of it is used at once. The first Step only
// learns the pool.
func (h *Host) newCoin() {
	if h.cfg.Home == nil {
		return // the wallet is asked when a sheet is due, not at every Step
	}
	// The first Step, and a record past maxSeen, only learn the pool.
	first := h.seen == nil || len(h.seen) > maxSeen
	if first {
		h.seen = map[string]bool{}
	}
	grew := false
	for _, o := range h.cfg.Home.Pool.Outputs() {
		if o.Unproven {
			continue
		}
		k := o.TxID + ":" + strconv.FormatUint(uint64(o.Vout), 10)
		if !h.seen[k] {
			h.seen[k] = true
			grew = !first
		}
	}
	if !grew {
		return
	}
	h.rotateWait, h.rotateAfter = 0, time.Time{}
	h.mu.Lock()
	h.wait, h.after = 0, time.Time{}
	h.mu.Unlock()
}

// maxSeen bounds the record of coins seen; past it the record starts again
// from the pool as it is, ending no wait.
const maxSeen = 4096

// fail holds off the next mint, longer each time, and logs a new failure
// at once and the same one at most once a minute.
func (h *Host) fail(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.wait = min(max(2*h.wait, retryFirst), retryLast)
	// A carrier near its end is not left to lapse behind a long wait.
	now := h.cfg.Now()
	for t := range h.want {
		if end, ok := h.state.endOf(t); ok && end.Sub(now) <= h.wait+h.cfg.Renew {
			h.wait = min(h.wait, h.cfg.Renew/2)
			break
		}
	}
	h.after = h.cfg.Now().Add(h.wait)
	msg := err.Error()
	if msg == h.failed && now.Sub(h.failAt) < time.Minute {
		return
	}
	h.failed, h.failAt = msg, now
	h.note("HOSTSTAMP: cannot keep host evidence, tried again in %v: %v", h.wait, err)
}

// blocks is d in blocks, rounded up.
func (c Config) blocks(d time.Duration) uint32 {
	return uint32((d + c.BlockInterval - 1) / c.BlockInterval) //nolint:gosec // a period in blocks
}

// earlyBlocks is how far below MaxAge a sheet starts the next one ahead:
// a period and a margin (hardAge), the renewal window, the confirmations
// the next sheet needs, and the blocks to mine it.
func (c Config) earlyBlocks() uint32 {
	return c.blocks(c.Period) + ageMargin + c.blocks(c.Renew) + max(c.MinConf, 1) + aheadMargin
}

// hardAge is the most a sheet's age may be when a carrier is minted on it:
// the carrier then ends before any door with MaxAge refuses the sheet.
func (h *Host) hardAge() uint32 { return h.cfg.MaxAge - h.cfg.blocks(h.cfg.Period) - ageMargin }

// age is how many blocks below the tip height is, when Tip is set and a
// limit asks it.
func (h *Host) age(height uint32) (uint32, bool) {
	if h.cfg.Tip == nil || (h.cfg.MaxAge == 0 && h.cfg.MinConf <= 1) {
		return 0, false
	}
	if tip := h.cfg.Tip(); tip > height {
		return tip - height, true
	}
	return 0, true
}

// rotate keeps the current sheet young enough for MaxAge with no gap. Once
// it is past the early age it has the next sheet minted ahead (Trees'
// mint-ahead, by a spend of no stamp); once that sheet is mined with
// MinConf, or the current one passes the hard age, the current one is
// retired, so the next spend switches. Nothing is done before the first
// sheet or without MaxAge.
func (h *Host) rotate(ctx context.Context) error {
	if h.cfg.MaxAge == 0 || !h.wanting() {
		return nil
	}
	cur := h.state.Current()
	if cur == nil || cur.Remaining() == 0 {
		return nil
	}
	age, ok := h.age(cur.Height)
	if !ok || age <= h.cfg.MaxAge-h.cfg.earlyBlocks() {
		return nil
	}
	now := h.cfg.Now()
	// Whether a mint is in flight, asked first: the wait takes in mints
	// that are done, so Held below answers them.
	inFlight := minting(ctx, h.trees)
	ready, coming := h.nextSheet()
	if !ready && !coming && !inFlight && !now.Before(h.rotateAfter) && len(h.state.pending()) == 0 {
		if h.rotateWait > 0 {
			h.note("HOSTSTAMP: the next sheet of host stamps was not minted ahead from sheet %s; it is tried again", cur.Txid)
		}
		// One try at a time, longer apart each time, until a sheet is
		// ready. A failed mint ahead is not tried again by Trees itself.
		h.rotateWait = min(max(2*h.rotateWait, retryFirst), retryLast)
		h.rotateAfter = now.Add(h.rotateWait)
		h.trees.RetryAhead()
		// A spend of no stamp starts the mint ahead in the background, with
		// Ahead raised to what the current sheet has left. Ahead is read
		// only inside Spend, under the Trees' lock, and only Step's one
		// goroutine spends: so raising it here, around one Spend, races
		// with nothing. Run and Step must not be mixed for that reason too.
		ahead := h.trees.Ahead
		h.trees.Ahead = max(ahead, cur.Remaining())
		_, _, err := h.trees.Spend(ctx, 0)
		h.trees.Ahead = ahead
		if err != nil {
			return fmt.Errorf("the next sheet of host stamps: %w", err)
		}
		ready, _ = h.nextSheet()
	}
	switch {
	case ready:
		if err := h.state.retire(cur.Txid, now.Unix()); err != nil {
			return err
		}
		h.rotateWait, h.rotateAfter = 0, time.Time{}
		h.note("hoststamp: sheet %s, %d blocks old, retired with %d stamp(s) unused (next sheet ready: true)", cur.Txid, age, cur.Remaining())
	case age > h.hardAge():
		// Nothing worked in time: no carrier may land on the sheet. Each
		// renewal mints the next sheet itself, and waits for its block.
		if err := h.state.retire(cur.Txid, now.Unix()); err != nil {
			return err
		}
		h.note("HOSTSTAMP: sheet %s, %d blocks old, retired past the hard age with no next sheet ready: renewals of %s wait for a new sheet to be mined", cur.Txid, age, h.wantedHex())
	}
	return nil
}

// nextSheet reports whether a held sheet is ready to switch to (mined, with
// MinConf, young enough), and whether one is coming (held, mined or not,
// and not too old).
func (h *Host) nextSheet() (ready, coming bool) {
	for _, t := range h.trees.Held() {
		if t.Remaining() == 0 {
			continue
		}
		if t.BumpHex == "" {
			coming = true
			continue
		}
		a, _ := h.age(t.Height)
		if a > h.hardAge() {
			continue
		}
		coming = true
		if h.cfg.MinConf <= 1 || a+1 >= h.cfg.MinConf {
			return true, true
		}
	}
	return false, coming
}

// wantedHex names the wanted topics, for a note.
func (h *Host) wantedHex() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for t := range h.want {
		out = append(out, hex.EncodeToString(t[:]))
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

// wanting reports whether any topic is wanted.
func (h *Host) wanting() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.want) > 0
}
