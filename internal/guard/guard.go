// Package guard enforces IP whitelists and per-IP connection limits.
package guard

import (
	"net"
	"strings"
	"sync"

	"github.com/wzshiming/anyproxy/internal/forward"
)

// Guard is a concurrency-safe IP guard.
type Guard struct {
	mu       sync.RWMutex
	matcher  *forward.IPMatcher
	maxPerIP int
	conns    map[string]int
}

// New creates a guard. Invalid patterns are ignored; use NewChecked when
// validation matters.
func New(allow, deny []string, maxPerIP int) (*Guard, error) {
	g := &Guard{maxPerIP: maxPerIP}
	if err := g.Update(allow, deny, maxPerIP); err != nil {
		return nil, err
	}
	return g, nil
}

// Update replaces the rules atomically.
func (g *Guard) Update(allow, deny []string, maxPerIP int) error {
	m, err := forward.NewIPMatcher(allow, deny)
	if err != nil {
		return err
	}
	g.mu.Lock()
	g.matcher = m
	g.maxPerIP = maxPerIP
	g.mu.Unlock()
	return nil
}

// Allowed reports whether the IP may connect.
func (g *Guard) Allowed(ip net.IP) bool {
	g.mu.RLock()
	m := g.matcher
	g.mu.RUnlock()
	return m.Allowed(ip)
}

// Acquire checks the whitelist and the per-IP connection limit, and reserves
// a slot on success. The caller must call Release for an acquired IP.
func (g *Guard) Acquire(addr net.Addr) (bool, net.IP) {
	ip := remoteIP(addr)
	if !g.Allowed(ip) {
		return false, ip
	}
	if !g.AcquireIP(ip) {
		return false, ip
	}
	return true, ip
}

// AcquireIP reserves a per-IP connection slot without checking the whitelist.
// Only the global maxConnsPerIP limit is enforced; it is shared with forward
// rules so both listeners count against the same per-IP budget. It reports
// true when ip is nil (no slot was taken); Release must be called only for a
// successful AcquireIP with a non-nil ip.
func (g *Guard) AcquireIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.maxPerIP <= 0 {
		return true
	}
	key := ip.String()
	if g.conns == nil {
		g.conns = map[string]int{}
	}
	if g.conns[key] >= g.maxPerIP {
		return false
	}
	g.conns[key]++
	return true
}

// Release frees a connection slot.
func (g *Guard) Release(ip net.IP) {
	if ip == nil {
		return
	}
	g.mu.Lock()
	if g.conns != nil {
		key := ip.String()
		if n := g.conns[key] - 1; n <= 0 {
			delete(g.conns, key)
		} else {
			g.conns[key] = n
		}
	}
	g.mu.Unlock()
}

// Active returns the number of tracked connections.
func (g *Guard) Active() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	n := 0
	for _, c := range g.conns {
		n += c
	}
	return n
}

func remoteIP(addr net.Addr) net.IP {
	if addr == nil {
		return nil
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.IP
	case *net.UDPAddr:
		return a.IP
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = strings.Trim(addr.String(), "[]")
	}
	return net.ParseIP(host)
}
