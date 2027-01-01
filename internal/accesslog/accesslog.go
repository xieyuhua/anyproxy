// Package accesslog keeps an in-memory ring of connection access logs.
package accesslog

import (
	"sync"
	"time"
)

// Entry is a single connection access log record.
type Entry struct {
	Time     time.Time `json:"time"`
	Remote   string    `json:"remote"`
	Listener string    `json:"listener"`
	Target   string    `json:"target,omitempty"`
	Rule     string    `json:"rule,omitempty"`
	Proto    string    `json:"proto,omitempty"`
	Action   string    `json:"action"`
	BytesIn  int64     `json:"bytesIn"`
	BytesOut int64     `json:"bytesOut"`
	Duration float64   `json:"durationMs"`
	Error    string    `json:"error,omitempty"`
}

// BytesIn and BytesOut are updated atomically by the forwarder while the
// connection is active; the ring is only appended to when the session ends.

// Log is a fixed-capacity ring buffer safe for concurrent use.
type Log struct {
	mu      sync.RWMutex
	cap     int
	entries []Entry
	next    int
	full    bool
	total   uint64
}

// New creates a ring log with the given capacity.
func New(capacity int) *Log {
	if capacity <= 0 {
		capacity = 1000
	}
	return &Log{cap: capacity}
}

// Add appends an entry. Returns the assigned sequence number.
func (l *Log) Add(e Entry) uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) < l.cap {
		l.entries = append(l.entries, e)
	} else {
		l.entries[l.next] = e
		l.next = (l.next + 1) % l.cap
		l.full = true
	}
	l.total++
	return l.total
}

// List returns up to limit entries, newest first, skipping the newest `after`
// entries when afterSeq is used. If afterSeq > 0 only entries with a sequence
// number greater than afterSeq are returned.
func (l *Log) List(limit int, afterSeq uint64) []Entry {
	l.mu.RLock()
	defer l.mu.RUnlock()
	n := len(l.entries)
	if n == 0 {
		return nil
	}
	if limit <= 0 || limit > n {
		limit = n
	}
	res := make([]Entry, 0, limit)
	// Walk backwards from the newest entry.
	for i := 0; i < n && len(res) < limit; i++ {
		idx := l.rawIndex(n - 1 - i)
		e := l.entries[idx]
		// Position from newest: newest has seq l.total, previous l.total-1.
		seq := l.total - uint64(i)
		if afterSeq > 0 && seq <= afterSeq {
			break
		}
		res = append(res, e)
	}
	return res
}

func (l *Log) rawIndex(pos int) int {
	if !l.full {
		return pos
	}
	return (l.next + pos) % l.cap
}

// CountAction returns how many stored entries have the given action
// ("allow", "deny", "error").
func (l *Log) CountAction(action string) int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	n := 0
	for i := range l.entries {
		if l.entries[i].Action == action {
			n++
		}
	}
	return n
}

// Len returns the number of stored entries.
func (l *Log) Len() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.entries)
}

// Total returns the total number of entries ever added.
func (l *Log) Total() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.total
}

// Clear removes all stored entries.
func (l *Log) Clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = nil
	l.next = 0
	l.full = false
}
