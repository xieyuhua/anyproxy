// Package actives tracks currently open proxy and forward connections so the
// admin overview can show live connections and port mappings.
package actives

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Conn is a snapshot of one active connection.
type Conn struct {
	ID       uint64    `json:"id"`
	Kind     string    `json:"kind"` // "proxy" or "forward"
	Proto    string    `json:"proto"`
	Remote   string    `json:"remote"`
	Listen   string    `json:"listen"`
	Target   string    `json:"target"`
	Rule     string    `json:"rule,omitempty"`
	Since    time.Time `json:"since"`
	Duration float64   `json:"durationMs"`
	BytesIn  int64     `json:"bytesIn"`
	BytesOut int64     `json:"bytesOut"`
}

type entry struct {
	Conn
	in  atomic.Int64
	out atomic.Int64
}

// Tracker is a concurrency-safe registry of live connections.
type Tracker struct {
	mu    sync.RWMutex
	next  atomic.Uint64
	conns map[uint64]*entry
}

// New creates a Tracker.
func New() *Tracker {
	return &Tracker{conns: map[uint64]*entry{}}
}

// Add registers a live connection and returns its handle. Call Close when the
// connection ends. A nil Tracker accepts everything as a no-op.
func (t *Tracker) Add(c Conn) *Handle {
	if t == nil {
		return &Handle{}
	}
	id := t.next.Add(1)
	c.ID = id
	c.Since = time.Now()
	e := &entry{Conn: c}
	t.mu.Lock()
	t.conns[id] = e
	t.mu.Unlock()
	return &Handle{tracker: t, id: id}
}

// Handle refers to a registered connection and carries live byte counters.
type Handle struct {
	tracker *Tracker
	id      uint64
}

// AddIn adds client->target bytes.
func (h *Handle) AddIn(n int64) {
	if h == nil || h.tracker == nil {
		return
	}
	h.tracker.addBytes(h.id, n, 0)
}

// AddOut adds target->client bytes.
func (h *Handle) AddOut(n int64) {
	if h == nil || h.tracker == nil {
		return
	}
	h.tracker.addBytes(h.id, 0, n)
}

// Close removes the connection from the tracker.
func (h *Handle) Close() {
	if h == nil || h.tracker == nil {
		return
	}
	h.tracker.mu.Lock()
	delete(h.tracker.conns, h.id)
	h.tracker.mu.Unlock()
}

func (t *Tracker) addBytes(id uint64, in, out int64) {
	t.mu.RLock()
	e := t.conns[id]
	t.mu.RUnlock()
	if e == nil {
		return
	}
	if in != 0 {
		e.in.Add(in)
	}
	if out != 0 {
		e.out.Add(out)
	}
}

// List returns snapshots of all live connections, newest first.
func (t *Tracker) List() []Conn {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	out := make([]Conn, 0, len(t.conns))
	now := time.Now()
	for _, e := range t.conns {
		c := e.Conn
		c.Duration = float64(now.Sub(c.Since).Microseconds()) / 1000
		c.BytesIn = e.in.Load()
		c.BytesOut = e.out.Load()
		out = append(out, c)
	}
	t.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out
}

// Count returns the number of live connections.
func (t *Tracker) Count() int {
	if t == nil {
		return 0
	}
	t.mu.RLock()
	n := len(t.conns)
	t.mu.RUnlock()
	return n
}
