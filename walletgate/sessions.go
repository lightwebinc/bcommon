package walletgate

import (
	"errors"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/auth"
)

// ErrSessionsFull is a handshake refused because the gate holds as many
// sessions as it keeps.
var ErrSessionsFull = errors.New("walletgate: too many sessions")

// Sessions is a gate's BRC-103 session store: go-sdk's, with a bound on how
// many sessions it holds and an end to a session left idle. A handshake
// past the bound is refused; Sweep ends idle sessions, and with them the
// nonces they claimed, so a request replayed on one finds no session.
type Sessions struct {
	inner *auth.DefaultSessionManager
	max   int
	idle  time.Duration

	mu   sync.Mutex
	held map[string]*auth.PeerSession
}

var (
	_ auth.SessionManager = (*Sessions)(nil)
	_ auth.NonceClaimer   = (*Sessions)(nil)
)

// NewSessions holds at most limit sessions and ends one idle longer than idle.
func NewSessions(limit int, idle time.Duration) *Sessions {
	return &Sessions{inner: auth.NewSessionManager(), max: limit, idle: idle, held: map[string]*auth.PeerSession{}}
}

// AddSession adds a session, refusing a new one past the bound once idle
// ones are swept.
func (s *Sessions) AddSession(p *auth.PeerSession) error {
	s.mu.Lock()
	if _, ok := s.held[p.SessionNonce]; !ok && len(s.held) >= s.max {
		s.mu.Unlock()
		s.Sweep(time.Now())
		s.mu.Lock()
		if len(s.held) >= s.max {
			s.mu.Unlock()
			return ErrSessionsFull
		}
	}
	s.held[p.SessionNonce] = p
	s.mu.Unlock()
	return s.inner.AddSession(p)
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

// GetSession is go-sdk's.
func (s *Sessions) GetSession(id string) (*auth.PeerSession, error) { return s.inner.GetSession(id) }

// HasSession is go-sdk's.
func (s *Sessions) HasSession(id string) bool { return s.inner.HasSession(id) }

// RemoveSession removes a session.
func (s *Sessions) RemoveSession(p *auth.PeerSession) {
	s.mu.Lock()
	delete(s.held, p.SessionNonce)
	s.mu.Unlock()
	s.inner.RemoveSession(p)
}

// ClaimMessageNonce is go-sdk's replay check.
func (s *Sessions) ClaimMessageNonce(session, nonce string) bool {
	return s.inner.ClaimMessageNonce(session, nonce)
}

// ClaimInitialRequestNonce is go-sdk's replay check of a handshake.
func (s *Sessions) ClaimInitialRequestNonce(key, nonce string) bool {
	return s.inner.ClaimInitialRequestNonce(key, nonce)
}

// Len is how many sessions are held.
func (s *Sessions) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.held)
}

// Sweep ends the sessions idle since before now less the idle time. A gate
// calls it every minute or so.
func (s *Sessions) Sweep(now time.Time) {
	cutoff := now.Add(-s.idle).UnixMilli()
	s.mu.Lock()
	var stale []*auth.PeerSession
	for n, p := range s.held {
		if p.LoadLastUpdate() < cutoff {
			stale = append(stale, p)
			delete(s.held, n)
		}
	}
	s.mu.Unlock()
	for _, p := range stale {
		s.inner.RemoveSession(p)
	}
}
