package web

import (
	"sync"
	"time"

	"github.com/caddy-panel/caddy-panel/internal/auth"
)

const (
	mfaCookie      = "berth_2fa"
	mfaTTL         = 5 * time.Minute
	mfaMaxAttempts = 5
)

// mfaState holds logins waiting for their second factor and the last TOTP
// step each user spent (a code works once). It lives in memory: a restart
// only asks people in the middle of a login to type the password again.
type mfaState struct {
	mu      sync.Mutex
	pending map[string]*mfaPending // sha256(cookie) → login
	steps   map[int64]int64
}

type mfaPending struct {
	userID   int64
	ip       string
	expires  time.Time
	attempts int
}

func newMFA() *mfaState {
	return &mfaState{pending: map[string]*mfaPending{}, steps: map[int64]int64{}}
}

func (m *mfaState) start(uid int64, ip string) string {
	tok := auth.Token()
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for k, p := range m.pending {
		if now.After(p.expires) {
			delete(m.pending, k)
		}
	}
	m.pending[auth.HashToken(tok)] = &mfaPending{userID: uid, ip: ip, expires: now.Add(mfaTTL)}
	return tok
}

func (m *mfaState) get(tok string) *mfaPending {
	p := m.pending[auth.HashToken(tok)]
	if p == nil || time.Now().After(p.expires) {
		return nil
	}
	return p
}

func (m *mfaState) valid(tok string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.get(tok) != nil
}

func (m *mfaState) user(tok string) (int64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p := m.get(tok); p != nil {
		return p.userID, true
	}
	return 0, false
}

// fail counts a wrong code; true means the login is over.
func (m *mfaState) fail(tok string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.get(tok)
	if p == nil {
		return true
	}
	p.attempts++
	if p.attempts >= mfaMaxAttempts {
		delete(m.pending, auth.HashToken(tok))
		return true
	}
	return false
}

func (m *mfaState) done(tok string) {
	m.mu.Lock()
	delete(m.pending, auth.HashToken(tok))
	m.mu.Unlock()
}

func (m *mfaState) lastStep(uid int64) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.steps[uid]
}

func (m *mfaState) used(uid, step int64) {
	m.mu.Lock()
	m.steps[uid] = step
	m.mu.Unlock()
}
