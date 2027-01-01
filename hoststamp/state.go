package hoststamp

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/producer"
)

// state is the home's record of its host sheets and carriers, kept in one
// file and rewritten whole on each change. It is producer.TreeState.
type state struct {
	path string
	mu   sync.Mutex

	// Cur is the sheet stamps are taken from; Trees is every sheet
	// adopted, for a later reclaim of its coin.
	Cur   *funding.Tree  `json:"current,omitempty"`
	Trees []funding.Tree `json:"trees,omitempty"`
	// Pending are sheets signed for a pool coin and not yet adopted.
	Pending []pendingTree `json:"pending,omitempty"`
	// Carriers is the live carrier of each topic, by topic in hex.
	Carriers map[string]carrierRecord `json:"carriers,omitempty"`
	// Spent is each stamp used for a carrier: when, and its value, kept
	// for one period at least, for the spending bound.
	Spent []spentRecord `json:"spent,omitempty"`
	// Retired is each sheet no stamp is taken from any more, too old for a
	// door, and when (unix seconds). Its Next is kept, so a reclaim finds
	// the stamps never used.
	Retired map[string]int64 `json:"retired,omitempty"`
	// FreeAt is, for each sheet, when the period of the last carrier
	// minted on it ends (unix seconds): its used stamps' coin is taken back
	// once that and the margin are past.
	FreeAt map[string]int64 `json:"freeAt,omitempty"`
	// Reclaim is the transaction taking stamps' coin back, recorded before
	// it is first sent and kept until it mines or is refused. Reclaimed is,
	// for each sheet, the parts whose coin is back (partUnused, partUsed).
	Reclaim   *reclaimRecord   `json:"reclaim,omitempty"`
	Reclaimed map[string]uint8 `json:"reclaimed,omitempty"`
	// Excluded is, for each sheet, the stamps (output indexes) a reclaim
	// leaves out: spent by another transaction, or abandoned after
	// refusals no answer explained. Abandoned is, for each sheet, the
	// parts given up whole.
	Excluded  map[string][]uint32 `json:"excluded,omitempty"`
	Abandoned map[string]uint8    `json:"abandoned,omitempty"`
	// Taken are the txids, latest last, whose output Payer.Change took
	// into the pool, so none is taken twice.
	Taken []string `json:"taken,omitempty"`
	// Refusals counts the reclaims refused in a row with no spent stamp
	// named; at refuseSplit, each sheet is tried alone.
	Refusals int `json:"refusals,omitempty"`
}

// takenKeep is how many txids Taken keeps.
const takenKeep = 64

// The parts of a closed sheet: its unused stamps (Next to Count), whose coin
// can come back at once, and its used ones (0 to Next), once FreeAt and the
// margin are past.
const (
	partUnused uint8 = 1
	partUsed   uint8 = 2
)

// sheetPart is one part of one sheet.
type sheetPart struct {
	Sheet string `json:"sheet"`
	Part  uint8  `json:"part"`
}

// reclaimRecord is a reclaim, recorded before it is first sent.
type reclaimRecord struct {
	Raw   string      `json:"raw"`
	Parts []sheetPart `json:"parts"`
	Sats  uint64      `json:"sats"`
	Sent  int64       `json:"sent,omitempty"` // when last sent, unix seconds
	Tries int         `json:"tries,omitempty"`
	// Alone is a reclaim of one sheet, tried after refusals in a row:
	// refused again with nothing named, its parts are abandoned.
	Alone bool `json:"alone,omitempty"`
	// Compartment is the wallet compartment the coin goes back to, "" for
	// the home. Taking is the transaction whose coin the wallet was asked to
	// take, recorded before it is.
	Compartment string `json:"compartment,omitempty"`
	Taking      string `json:"taking,omitempty"`
}

type spentRecord struct {
	At   int64  `json:"at"`
	Sats uint64 `json:"sats"`
}

// pendingTree is a sheet producer.Trees signed for a pool coin, recorded
// before it reached the settlement leg.
type pendingTree struct {
	Tree  funding.Tree   `json:"tree"`
	Coin  bwallet.Output `json:"coin"`
	Asked int            `json:"asked,omitempty"`
	// Compartment is the wallet compartment that paid, "" for the home.
	Compartment string `json:"compartment,omitempty"`
}

// openFor refuses a state with a sheet or a reclaim under way that belongs
// to other coin than name's (a compartment, or "" for the home): only the
// one that started it can finish it, and its coin would be lost here.
func (s *state) openFor(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	who := func(n string) string {
		if n == "" {
			return "the home"
		}
		return fmt.Sprintf("the compartment %q", n)
	}
	for _, p := range s.Pending {
		if p.Compartment != name {
			return fmt.Errorf("hoststamp: %s: sheet %s is not settled and was paid for by %s, not by %s: settle it there first (RetireAll)", s.path, p.Tree.Txid, who(p.Compartment), who(name))
		}
	}
	if s.Reclaim != nil && s.Reclaim.Compartment != name {
		return fmt.Errorf("hoststamp: %s: a reclaim under way pays %s, not %s: finish it there first (RetireAll)", s.path, who(s.Reclaim.Compartment), who(name))
	}
	return nil
}

// carrierRecord is one topic's carrier.
type carrierRecord struct {
	Raw      string `json:"raw"`      // the carrier transaction, hex
	Sheet    string `json:"sheet"`    // the sheet's txid
	Stamp    uint32 `json:"stamp"`    // the stamp's output index
	NotAfter int64  `json:"notAfter"` // unix seconds
	At       int64  `json:"at"`       // when it was minted, unix seconds
}

func loadState(path string) (*state, error) {
	s := &state{path: path}
	raw, err := os.ReadFile(path) //nolint:gosec // the application's home
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("hoststamp: %w", err)
	}
	if err := json.Unmarshal(raw, s); err != nil {
		return nil, fmt.Errorf("hoststamp: %s: %w", path, err)
	}
	return s, nil
}

// save writes the state whole and replaces the file. Called locked.
func (s *state) save() error {
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // the application's home
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	// The rename is durable only once the directory is.
	d, err := os.Open(filepath.Dir(s.path))
	if err != nil {
		return err
	}
	serr := d.Sync()
	if cerr := d.Close(); serr == nil {
		serr = cerr
	}
	return serr
}

// Current is producer.TreeState's.
func (s *state) Current() *funding.Tree {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Cur == nil {
		return nil
	}
	t := *s.Cur
	if _, ok := s.Retired[t.Txid]; ok {
		// To Trees a retired sheet has no stamp left, so it switches.
		t.Next = t.Count
	}
	return &t
}

// Adopt is producer.TreeState's.
func (s *state) Adopt(t funding.Tree) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Cur = &t
	s.Trees = producer.Index(s.Trees, &t)
	s.Pending = slices.DeleteFunc(s.Pending, func(p pendingTree) bool { return p.Tree.Txid == t.Txid })
	return s.save()
}

// tree is a recorded sheet.
func (s *state) tree(txid string) *funding.Tree {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Cur != nil && s.Cur.Txid == txid {
		t := *s.Cur
		return &t
	}
	for i := range s.Trees {
		if s.Trees[i].Txid == txid {
			t := s.Trees[i]
			return &t
		}
	}
	return nil
}

func (s *state) pending() []pendingTree {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.Pending)
}

func (s *state) prepare(tree funding.Tree, coin bwallet.Output) error {
	return s.addPending(pendingTree{Tree: tree, Coin: coin})
}

func (s *state) addPending(p pendingTree) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Pending = append(s.Pending, p)
	if err := s.save(); err != nil {
		s.Pending = s.Pending[:len(s.Pending)-1]
		return err
	}
	return nil
}

func (s *state) dropPending(txid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Pending = slices.DeleteFunc(s.Pending, func(p pendingTree) bool { return p.Tree.Txid == txid })
	return s.save()
}

// returned counts a recovery that found a sheet's coin back in the pool,
// and forgets the record at the second: a sheet handed over an instant
// before a stop can still land.
func (s *state) returned(txid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.Pending {
		if s.Pending[i].Tree.Txid == txid {
			if s.Pending[i].Asked++; s.Pending[i].Asked >= 2 {
				s.Pending = slices.Delete(s.Pending, i, i+1)
			}
			break
		}
	}
	return s.save()
}

func (s *state) displaced(txid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Trees = slices.DeleteFunc(s.Trees, func(t funding.Tree) bool { return t.Txid == txid })
	if s.Cur != nil && s.Cur.Txid == txid {
		s.Cur = nil
	}
	delete(s.FreeAt, txid)
	delete(s.Retired, txid)
	delete(s.Excluded, txid)
	delete(s.Abandoned, txid)
	// A reclaim spending a displaced sheet's stamps can never mine.
	if s.Reclaim != nil && slices.ContainsFunc(s.Reclaim.Parts, func(p sheetPart) bool { return p.Sheet == txid }) {
		s.Reclaim = nil
	}
	return s.save()
}

// claim records that the stamps of the current sheet below next are used.
// It is called before the carrier is made: a stamp used twice is refused
// at every hop, and a stamp skipped costs only its face value.
func (s *state) claim(txid string, next uint32, at, until int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Cur == nil || s.Cur.Txid != txid {
		return fmt.Errorf("hoststamp: sheet %s is not the current one", txid)
	}
	if _, ok := s.Retired[txid]; ok {
		return fmt.Errorf("hoststamp: sheet %s is retired", txid)
	}
	if next <= s.Cur.Next {
		return fmt.Errorf("hoststamp: stamp %d of sheet %s is already used", next-1, txid)
	}
	s.Cur.Next = next
	if s.FreeAt == nil {
		s.FreeAt = map[string]int64{}
	}
	s.FreeAt[txid] = max(s.FreeAt[txid], until)
	s.Spent = append(s.Spent, spentRecord{At: at, Sats: s.Cur.Sats})
	s.Trees = producer.Index(s.Trees, s.Cur)
	return s.save()
}

func (s *state) setCarrier(topic string, c carrierRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Carriers == nil {
		s.Carriers = map[string]carrierRecord{}
	}
	old, had := s.Carriers[topic]
	s.Carriers[topic] = c
	if err := s.save(); err != nil {
		if had {
			s.Carriers[topic] = old
		} else {
			delete(s.Carriers, topic)
		}
		return err
	}
	return nil
}

func (s *state) carriers() map[string]carrierRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]carrierRecord, len(s.Carriers))
	for k, v := range s.Carriers {
		out[k] = v
	}
	return out
}

// dropEnded forgets the carriers that ended by now, and the spends before
// since, the start of the budget's window.
func (s *state) dropEnded(now, since int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, m := len(s.Carriers), len(s.Spent)
	for k, c := range s.Carriers {
		if c.NotAfter <= now {
			delete(s.Carriers, k)
		}
	}
	s.Spent = slices.DeleteFunc(s.Spent, func(r spentRecord) bool { return r.At < since })
	if len(s.Carriers) == n && len(s.Spent) == m {
		return nil
	}
	return s.save()
}

// spentSince is the stamp value spent on carriers at or after since.
func (s *state) spentSince(since int64) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n uint64
	for _, r := range s.Spent {
		if r.At >= since {
			n += r.Sats
		}
	}
	return n
}

// endOf is when a topic's carrier ends.
func (s *state) endOf(topic [32]byte) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.Carriers[hex.EncodeToString(topic[:])]
	return time.Unix(c.NotAfter, 0), ok
}

// retire records that no stamp of the current sheet is to be used, at
// at. Its Next is kept.
func (s *state) retire(txid string, at int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Cur == nil || s.Cur.Txid != txid {
		return fmt.Errorf("hoststamp: sheet %s is not the current one", txid)
	}
	if s.Retired == nil {
		s.Retired = map[string]int64{}
	}
	if _, ok := s.Retired[txid]; !ok {
		s.Retired[txid] = at
	}
	return s.save()
}
