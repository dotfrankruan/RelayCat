package auth

import (
	"sync"
	"time"
)

// UnlockLimiter throttles password/hardware unlock attempts with escalating
// lockouts. After MaxFailures failures a block of BaseBlock is applied; each
// subsequent batch of failures doubles the block up to MaxBlock.
type UnlockLimiter struct {
	mu          sync.Mutex
	failures    int
	block       time.Duration
	lockedUntil time.Time
	now         func() time.Time

	MaxFailures int
	BaseBlock   time.Duration
	MaxBlock    time.Duration
}

// NewUnlockLimiter returns a limiter with secure defaults.
func NewUnlockLimiter(now func() time.Time) *UnlockLimiter {
	if now == nil {
		now = time.Now
	}
	return &UnlockLimiter{
		now:         now,
		MaxFailures: 5,
		BaseBlock:   30 * time.Second,
		MaxBlock:    5 * time.Minute,
	}
}

// Allow reports whether an attempt may proceed. If blocked, retryAfter is the
// remaining lockout duration.
func (l *UnlockLimiter) Allow() (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Before(l.lockedUntil) {
		return false, l.lockedUntil.Sub(now)
	}
	return true, 0
}

// Fail records a failed attempt and applies a block when the threshold is hit.
func (l *UnlockLimiter) Fail() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.failures++
	if l.failures < l.MaxFailures {
		return
	}
	if l.block == 0 {
		l.block = l.BaseBlock
	} else {
		l.block *= 2
		if l.block > l.MaxBlock {
			l.block = l.MaxBlock
		}
	}
	l.lockedUntil = l.now().Add(l.block)
	l.failures = 0
}

// Reset clears failures and escalation after a successful unlock.
func (l *UnlockLimiter) Reset() {
	l.mu.Lock()
	l.failures = 0
	l.block = 0
	l.lockedUntil = time.Time{}
	l.mu.Unlock()
}
