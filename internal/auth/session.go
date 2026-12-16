// Package auth implements in-memory dashboard sessions and unlock rate limiting.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"
)

const (
	// SessionCookieName is the HttpOnly session cookie.
	SessionCookieName = "relaycat_session"
	// SessionAbsoluteTTL bounds a dashboard session lifetime.
	SessionAbsoluteTTL = 12 * time.Hour
)

// Session is an authenticated dashboard session. Only the SHA-256 hash of the
// cookie token is stored server-side; CSRF token is returned to the frontend in
// memory and required on every mutating request.
type Session struct {
	TokenHash [32]byte
	CSRF      string
	CreatedAt time.Time
	LastSeen  time.Time
}

// SessionStore is an in-memory, concurrency-safe session table. Restarting or
// locking the Vault clears all sessions.
type SessionStore struct {
	mu       sync.Mutex
	sessions map[[32]byte]*Session
	now      func() time.Time
	ttl      time.Duration
}

// NewSessionStore creates an empty session table.
func NewSessionStore(now func() time.Time) *SessionStore {
	if now == nil {
		now = time.Now
	}
	return &SessionStore{sessions: map[[32]byte]*Session{}, now: now, ttl: SessionAbsoluteTTL}
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Create issues a new session with 256-bit cookie token and 256-bit CSRF token.
func (s *SessionStore) Create() (token string, sess *Session, err error) {
	token, err = randomToken(32)
	if err != nil {
		return "", nil, err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return "", nil, err
	}
	now := s.now()
	hash := sha256.Sum256([]byte(token))
	sess = &Session{TokenHash: hash, CSRF: csrf, CreatedAt: now, LastSeen: now}
	s.mu.Lock()
	s.sessions[hash] = sess
	s.mu.Unlock()
	return token, sess, nil
}

// Lookup validates a cookie token and refreshes LastSeen. Expired sessions are removed.
func (s *SessionStore) Lookup(token string) (*Session, bool) {
	if token == "" || len(token) > 128 {
		return nil, false
	}
	hash := sha256.Sum256([]byte(token))
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[hash]
	if !ok {
		return nil, false
	}
	if now.Sub(sess.CreatedAt) > s.ttl {
		delete(s.sessions, hash)
		return nil, false
	}
	sess.LastSeen = now
	// Return a shallow copy to avoid data races on CSRF/CreatedAt reads.
	cp := *sess
	return &cp, true
}

// Delete invalidates one session.
func (s *SessionStore) Delete(token string) {
	if token == "" {
		return
	}
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	delete(s.sessions, hash)
	s.mu.Unlock()
}

// Clear invalidates all sessions (Vault lock, password change, shutdown).
func (s *SessionStore) Clear() {
	s.mu.Lock()
	s.sessions = map[[32]byte]*Session{}
	s.mu.Unlock()
}

// Count returns the number of active sessions.
func (s *SessionStore) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}
