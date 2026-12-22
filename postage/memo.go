package postage

import (
	"sync"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/pushdrop"
)

// memoMax bounds what one sheet remembers. A sheet has one minter, one
// record derivation and, in every profile so far, one stamp key or a few;
// past the bound nothing more is kept and the keys are derived each time.
const memoMax = 8

// memoKey is everything a derived key depends on: the identity's bytes and
// the derivation. A derivation that names a counterparty has no memo key:
// ExpectedLockingKey refuses it, and memoKeyOf says so.
type memoKey struct {
	identity [33]byte
	protocol wallet.Protocol
	keyID    string
}

// memoKeyOf is the memo key of identity under d, and whether there is one:
// only a 33-byte identity and a derivation with no counterparty have.
func memoKeyOf(identity []byte, d pushdrop.Derivation) (memoKey, bool) {
	if len(identity) != 33 || d.Counterparty != nil {
		return memoKey{}, false
	}
	k := memoKey{protocol: d.Protocol, keyID: d.KeyID}
	copy(k.identity[:], identity)
	return k, true
}

// memoEntry is a key derived under a memoKey and, for a record derivation,
// the parsed identity it was derived from. Both are read only.
type memoEntry struct {
	identity *ec.PublicKey
	key      *ec.PublicKey
}

// memo is a held sheet's remembered keys. The zero value is ready, a nil
// memo remembers nothing, and it is safe for concurrent use.
type memo struct {
	mu sync.RWMutex
	m  map[memoKey]memoEntry
}

func (m *memo) get(k memoKey, ok bool) (memoEntry, bool) {
	if m == nil || !ok {
		return memoEntry{}, false
	}
	m.mu.RLock()
	e, found := m.m[k]
	m.mu.RUnlock()
	return e, found
}

// record is the parsed identity and its record key under k, or nils.
func (m *memo) record(k memoKey, ok bool) (identity, key *ec.PublicKey) {
	e, found := m.get(k, ok)
	if !found || e.identity == nil {
		return nil, nil
	}
	return e.identity, e.key
}

// stamp is the stamp key under k, or nil.
func (m *memo) stamp(k memoKey, ok bool) *ec.PublicKey {
	e, _ := m.get(k, ok)
	return e.key
}

// keep remembers key (and identity, for a record derivation) under k, if
// there is room. An entry that has the identity is not replaced by one
// that has not: a record derivation and a stamp derivation that are the
// same derivation share a key, and the record's entry serves both.
func (m *memo) keep(k memoKey, identity, key *ec.PublicKey) {
	if m == nil || key == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.m[k]; ok {
		if e.identity == nil && identity != nil {
			m.m[k] = memoEntry{identity, key}
		}
		return
	}
	if len(m.m) >= memoMax {
		return
	}
	if m.m == nil {
		m.m = make(map[memoKey]memoEntry, 2)
	}
	m.m[k] = memoEntry{identity, key}
}
