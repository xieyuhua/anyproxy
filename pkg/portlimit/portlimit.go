// Package portlimit resolves per-port connection rate limits from config.
// Rules are keyed by listen port so a limit can differ per listening port.
package portlimit

import (
	"sync"

	"github.com/wzshiming/anyproxy/internal/config"
)

// Table is a concurrency-safe map of listen port -> limit (KB/s).
type Table struct {
	mu     sync.RWMutex
	global int
	ports  map[string]int
	gen    uint64
}

// New creates a table from the given config values.
func New(globalKBps int, rules []config.PortRateLimit) *Table {
	t := &Table{}
	t.Set(globalKBps, rules)
	return t
}

// Set replaces the table contents.
func (t *Table) Set(globalKBps int, rules []config.PortRateLimit) {
	next := make(map[string]int, len(rules))
	for _, r := range rules {
		_, port, err := config.ParseListenPort(r.Listen)
		if err != nil {
			continue
		}
		next[port] = r.RateLimitKBps
	}
	t.mu.Lock()
	t.global = globalKBps
	t.ports = next
	t.gen++
	t.mu.Unlock()
}

// Gen returns a generation number that increments on every Set.
func (t *Table) Gen() uint64 {
	if t == nil {
		return 0
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.gen
}

// ForPort returns the effective per-connection limit (KB/s) for a listen
// port. A per-port rule wins over the global limit; 0 means unlimited.
func (t *Table) ForPort(port string) int {
	if t == nil {
		return 0
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if v, ok := t.ports[port]; ok {
		return v
	}
	return t.global
}

// HasPort reports whether an explicit per-port rule exists.
func (t *Table) HasPort(port string) bool {
	if t == nil {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	_, ok := t.ports[port]
	return ok
}

// Port extracts the port part from any listen address.
func Port(listen string) string {
	_, port, err := config.ParseListenPort(listen)
	if err != nil {
		return ""
	}
	return port
}
