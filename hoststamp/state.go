package hoststamp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"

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
}

// pendingTree is a sheet producer.Trees signed for a pool coin, recorded
// before it reached the settlement leg.
type pendingTree struct {
	Tree  funding.Tree   `json:"tree"`
	Coin  bwallet.Output `json:"coin"`
	Asked int            `json:"asked,omitempty"`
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
	return os.Rename(tmp, s.path)
}

// Current is producer.TreeState's.
func (s *state) Current() *funding.Tree {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Cur == nil {
		return nil
	}
	t := *s.Cur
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
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Pending = append(s.Pending, pendingTree{Tree: tree, Coin: coin})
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
	return s.save()
}

// claim records that the stamps of the current sheet below next are used.
// It is called before the carrier is made: a stamp used twice is refused
// at every hop, and a stamp skipped costs only its face value.
func (s *state) claim(txid string, next uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Cur == nil || s.Cur.Txid != txid {
		return fmt.Errorf("hoststamp: sheet %s is not the current one", txid)
	}
	if next <= s.Cur.Next {
		return fmt.Errorf("hoststamp: stamp %d of sheet %s is already used", next-1, txid)
	}
	s.Cur.Next = next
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

// keepCarriers forgets the carriers of topics keep does not hold.
func (s *state) keepCarriers(keep func(topic string) bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.Carriers)
	for k := range s.Carriers {
		if !keep(k) {
			delete(s.Carriers, k)
		}
	}
	if len(s.Carriers) == n {
		return nil
	}
	return s.save()
}
