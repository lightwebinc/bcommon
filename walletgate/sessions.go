package walletgate

import (
	"errors"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/auth"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

// ErrSessionsFull is a handshake refused because the gate holds as many
// sessions as it keeps, for the caller or in all.
var ErrSessionsFull = errors.New("walletgate: too many sessions")

// ErrSessionCaller is a handshake refused because its identity key is not
// a caller the gate's policy lists.
var ErrSessionCaller = errors.New("walletgate: a session for a caller not listed")

// Session bounds.
const (
	// MaxSessionsPerIdentity is the confirmed sessions one identity key
	// holds at once; a handshake past it is refused.
	MaxSessionsPerIdentity = 8
	// MaxPendingPerIdentity is the sessions one identity key holds that
	// no signed message has confirmed yet; a new one past it ends that
	// key's oldest pending session.
	MaxPendingPerIdentity = 2
	// PendingTTL is how long a session waits for its first signed message.
	PendingTTL = 30 * time.Second
)

// Sessions is a gate's BRC-103 session store: go-sdk's, with bounds.
//
// BRC-103's initial request is not signed: go-sdk keeps a session for the
// identity key it claims before anything proves the key. So a new session
// here is pending until the peer's first message whose signature verified
// claims its nonce (ClaimMessageNonce, which go-sdk calls only after
// verifying); then it is confirmed. A pending session ends after
// PendingTTL. Only pending sessions are ever ended to make room: someone
// who knows a listed key but not its private half can make pending
// sessions for it and can never end a confirmed one.
//
// A handshake from a key the policy does not list is refused before a
// session or a nonce is kept for it. Sweep ends confirmed sessions idle
// longer than idle, and pending ones past PendingTTL, and with them the
// nonces they claimed.
type Sessions struct {
	inner   *auth.DefaultSessionManager
	callers Callers
	max     int
	idle    time.Duration
	now     func() time.Time

	mu   sync.Mutex
	held map[string]*held
}

type held struct {
	p         *auth.PeerSession
	key       string
	added     time.Time
	confirmed bool
}

var (
	_ auth.SessionManager = (*Sessions)(nil)
	_ auth.NonceClaimer   = (*Sessions)(nil)
)

// NewSessions holds sessions for the callers listed, at most limit in all,
// and ends a confirmed one idle longer than idle.
func NewSessions(callers Callers, limit int, idle time.Duration) *Sessions {
	return &Sessions{inner: auth.NewSessionManager(), callers: callers, max: limit, idle: idle, now: time.Now, held: map[string]*held{}}
}

func (s *Sessions) listed(k *ec.PublicKey) bool {
	return k != nil && s.callers != nil && s.callers.Known(k)
}

// AddSession adds a pending session for a listed caller. Room is made by
// ending pending sessions only: the caller's oldest past
// MaxPendingPerIdentity, the oldest anyone's past the overall bound. A
// caller at MaxSessionsPerIdentity confirmed sessions, or a store full of
// confirmed ones, is refused (ErrSessionsFull).
func (s *Sessions) AddSession(p *auth.PeerSession) error {
	if p == nil || !s.listed(p.PeerIdentityKey) {
		return ErrSessionCaller
	}
	key := string(p.PeerIdentityKey.Compressed())
	now := s.now()
	s.mu.Lock()
	if h, ok := s.held[p.SessionNonce]; ok {
		h.p = p
		s.mu.Unlock()
		return s.inner.AddSession(p)
	}
	var ended []*auth.PeerSession
	s.expireLocked(now, &ended)
	confirmed, pending := 0, []*held{}
	for _, h := range s.held {
		if h.key != key {
			continue
		}
		if h.confirmed {
			confirmed++
		} else {
			pending = append(pending, h)
		}
	}
	if confirmed >= MaxSessionsPerIdentity {
		s.mu.Unlock()
		s.removeInner(ended)
		return ErrSessionsFull
	}
	if len(pending) >= MaxPendingPerIdentity {
		s.endLocked(oldest(pending), &ended)
	}
	if len(s.held) >= s.max {
		var all []*held
		for _, h := range s.held {
			if !h.confirmed {
				all = append(all, h)
			}
		}
		if len(all) == 0 {
			s.mu.Unlock()
			s.removeInner(ended)
			return ErrSessionsFull
		}
		s.endLocked(oldest(all), &ended)
	}
	s.held[p.SessionNonce] = &held{p: p, key: key, added: now}
	s.mu.Unlock()
	s.removeInner(ended)
	return s.inner.AddSession(p)
}

func oldest(hs []*held) *held {
	o := hs[0]
	for _, h := range hs[1:] {
		if h.added.Before(o.added) {
			o = h
		}
	}
	return o
}

func (s *Sessions) endLocked(h *held, ended *[]*auth.PeerSession) {
	delete(s.held, h.p.SessionNonce)
	*ended = append(*ended, h.p)
}

// expireLocked ends pending sessions past PendingTTL and confirmed ones
// idle past the idle time.
func (s *Sessions) expireLocked(now time.Time, ended *[]*auth.PeerSession) {
	cutoff := now.Add(-s.idle).UnixMilli()
	for _, h := range s.held {
		if (!h.confirmed && now.Sub(h.added) > PendingTTL) || (h.confirmed && h.p.LoadLastUpdate() < cutoff) {
			s.endLocked(h, ended)
		}
	}
}

func (s *Sessions) removeInner(ended []*auth.PeerSession) {
	for _, p := range ended {
		s.inner.RemoveSession(p)
	}
}

// UpdateSession updates a session it holds.
func (s *Sessions) UpdateSession(p *auth.PeerSession) {
	s.mu.Lock()
	_, ok := s.held[p.SessionNonce]
	s.mu.Unlock()
	if ok {
		s.inner.UpdateSession(p)
	}
}

// GetSession answers a session this store holds, by its nonce or by an
// identity key. By key it answers the most recently used confirmed session,
// and a pending one only when the key has none confirmed, so a pending
// session someone made by claiming the key is never chosen over the
// caller's own.
func (s *Sessions) GetSession(id string) (*auth.PeerSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h, ok := s.held[id]; ok {
		return h.p, nil
	}
	k, err := ec.PublicKeyFromString(id)
	if err != nil {
		return nil, auth.ErrSessionNotFound
	}
	key := string(k.Compressed())
	var best *held
	for _, h := range s.held {
		if h.key != key {
			continue
		}
		if best == nil || (h.confirmed && !best.confirmed) ||
			(h.confirmed == best.confirmed && h.p.LoadLastUpdate() > best.p.LoadLastUpdate()) {
			best = h
		}
	}
	if best == nil {
		return nil, auth.ErrSessionNotFound
	}
	return best.p, nil
}

// HasSession is go-sdk's, for a session this store holds.
func (s *Sessions) HasSession(id string) bool {
	_, err := s.GetSession(id)
	return err == nil
}

// RemoveSession removes a session.
func (s *Sessions) RemoveSession(p *auth.PeerSession) {
	s.mu.Lock()
	delete(s.held, p.SessionNonce)
	s.mu.Unlock()
	s.inner.RemoveSession(p)
}

// ClaimMessageNonce is go-sdk's replay check, which go-sdk asks only after
// a message's signature verified: the first claim on a pending session
// confirms it. A session this store does not hold, or one whose caller
// already holds MaxSessionsPerIdentity confirmed sessions, claims nothing.
func (s *Sessions) ClaimMessageNonce(session, nonce string) bool {
	s.mu.Lock()
	h, ok := s.held[session]
	if !ok {
		s.mu.Unlock()
		return false
	}
	if !h.confirmed {
		n := 0
		for _, o := range s.held {
			if o.confirmed && o.key == h.key {
				n++
			}
		}
		if n >= MaxSessionsPerIdentity {
			delete(s.held, session)
			s.mu.Unlock()
			s.inner.RemoveSession(h.p)
			return false
		}
	}
	s.mu.Unlock()
	if !s.inner.ClaimMessageNonce(session, nonce) {
		return false
	}
	s.mu.Lock()
	if h, ok := s.held[session]; ok {
		h.confirmed = true
	}
	s.mu.Unlock()
	return true
}

// ClaimInitialRequestNonce is go-sdk's replay check of a handshake. A
// handshake from a key the policy does not list is refused here, before
// its nonce is kept.
func (s *Sessions) ClaimInitialRequestNonce(key, nonce string) bool {
	k, err := ec.PublicKeyFromString(key)
	if err != nil || !s.listed(k) {
		return false
	}
	return s.inner.ClaimInitialRequestNonce(key, nonce)
}

// Len is how many sessions are held, pending and confirmed.
func (s *Sessions) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.held)
}

// Sweep ends confirmed sessions idle since before now less the idle time,
// and pending ones older than PendingTTL. A gate calls it every minute or
// so.
func (s *Sessions) Sweep(now time.Time) {
	var ended []*auth.PeerSession
	s.mu.Lock()
	s.expireLocked(now, &ended)
	s.mu.Unlock()
	s.removeInner(ended)
}
