package workertoken

import (
	"crypto/subtle"
	"errors"
	"sync"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
)

// ProcessAlive reports whether a bound worker process is still running.
type ProcessAlive interface {
	Exited() bool
}

// Store manages per-session scoped abw_ bearer tokens for Hub workers.
type Store struct {
	mu        sync.Mutex
	scopes    map[string]string // sha256(token) -> session_id
	processes map[string]ProcessAlive
	active    map[string]bool
	closed    bool
	onRevoke  func(sessionID string)
}

func NewStore() *Store {
	return &Store{
		scopes:    map[string]string{},
		processes: map[string]ProcessAlive{},
		active:    map[string]bool{},
	}
}

// SetOnRevoke registers a callback invoked (outside internal locks) whenever a worker
// session's token is revoked or the store closes.
func (s *Store) SetOnRevoke(fn func(sessionID string)) {
	s.mu.Lock()
	s.onRevoke = fn
	s.mu.Unlock()
}

func (s *Store) SetActive(sessionID string, active bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if active {
		s.active[sessionID] = true
	} else {
		delete(s.active, sessionID)
	}
}

func (s *Store) BindProcess(sessionID string, proc ProcessAlive) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if proc == nil {
		delete(s.processes, sessionID)
	} else {
		s.processes[sessionID] = proc
	}
}

func (s *Store) ProcessExitedOrMissing(sessionID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.processes[sessionID]
	return !ok || p == nil || p.Exited()
}

func (s *Store) Issue(sessionID string) (string, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return "", errors.New("hub shutting down")
	}
	hadPrev := s.revokeLocked(sessionID)
	tok, err := secrets.GenerateToken("abw_")
	if err != nil {
		s.mu.Unlock()
		return "", err
	}
	secrets.Remember(tok)
	s.scopes[secrets.SHA256Hex(tok)] = sessionID
	cb := s.onRevoke
	s.mu.Unlock()
	if hadPrev && cb != nil {
		cb(sessionID)
	}
	return tok, nil
}

func (s *Store) Authenticate(token string) (string, bool) {
	if token == "" {
		return "", false
	}
	digest := secrets.SHA256Hex(token)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return "", false
	}
	var sessionID string
	var matched bool
	for k, sid := range s.scopes {
		if subtle.ConstantTimeCompare([]byte(k), []byte(digest)) == 1 {
			sessionID = sid
			matched = true
		}
	}
	if !matched {
		s.mu.Unlock()
		return "", false
	}
	if proc, ok := s.processes[sessionID]; ok && proc != nil && proc.Exited() {
		s.revokeLocked(sessionID)
		cb := s.onRevoke
		s.mu.Unlock()
		if cb != nil {
			cb(sessionID)
		}
		return "", false
	}
	if !s.active[sessionID] {
		s.mu.Unlock()
		return "", false
	}
	s.mu.Unlock()
	return sessionID, true
}

func (s *Store) Revoke(sessionID string) {
	s.mu.Lock()
	s.revokeLocked(sessionID)
	cb := s.onRevoke
	s.mu.Unlock()
	if cb != nil {
		cb(sessionID)
	}
}

func (s *Store) revokeLocked(sessionID string) bool {
	removed := false
	for digest, sid := range s.scopes {
		if sid == sessionID {
			delete(s.scopes, digest)
			removed = true
		}
	}
	delete(s.processes, sessionID)
	return removed
}

func (s *Store) Close() {
	s.mu.Lock()
	s.closed = true
	seen := map[string]struct{}{}
	for _, sid := range s.scopes {
		seen[sid] = struct{}{}
	}
	clear(s.scopes)
	clear(s.processes)
	clear(s.active)
	cb := s.onRevoke
	s.mu.Unlock()
	if cb != nil {
		for sid := range seen {
			cb(sid)
		}
	}
}
