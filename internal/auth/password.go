// Package auth provides password hashing and login throttling for the admin
// panel.
package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Hash returns a bcrypt hash of the plaintext password.
func Hash(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Check reports whether password matches the stored value. The stored value
// may be a bcrypt hash or, for legacy configs, a plaintext password.
func Check(stored, password string) bool {
	if stored == "" {
		return false
	}
	if isBcrypt(stored) {
		return bcrypt.CompareHashAndPassword([]byte(stored), []byte(password)) == nil
	}
	// Legacy plaintext fallback; callers should migrate to a hash.
	return constantTimeEqual(stored, password)
}

// IsHashed reports whether s is already a bcrypt hash.
func IsHashed(s string) bool { return isBcrypt(s) }

func isBcrypt(s string) bool {
	return len(s) == 60 && (s[:4] == "$2a$" || s[:4] == "$2b$" || s[:4] == "$2y$")
}

func constantTimeEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// Throttle limits failed login attempts per client key.
type Throttle struct {
	mu       sync.Mutex
	max      int
	window   time.Duration
	failures map[string][]time.Time
}

// NewThrottle allows max failed attempts per window per key.
func NewThrottle(max int, window time.Duration) *Throttle {
	if max <= 0 {
		max = 5
	}
	if window <= 0 {
		window = time.Minute
	}
	return &Throttle{max: max, window: window, failures: map[string][]time.Time{}}
}

// Blocked reports whether key has exceeded the failure budget.
func (t *Throttle) Blocked(key string) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	cutoff := time.Now().Add(-t.window)
	kept := t.failures[key][:0]
	for _, at := range t.failures[key] {
		if at.After(cutoff) {
			kept = append(kept, at)
		}
	}
	if len(kept) == 0 {
		delete(t.failures, key)
		return false
	}
	t.failures[key] = kept
	return len(kept) >= t.max
}

// Fail records a failed attempt for key.
func (t *Throttle) Fail(key string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.failures[key] = append(t.failures[key], time.Now())
	t.mu.Unlock()
}

// Reset clears failures for key (after a successful login).
func (t *Throttle) Reset(key string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	delete(t.failures, key)
	t.mu.Unlock()
}
