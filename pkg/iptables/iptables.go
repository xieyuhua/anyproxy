// Package iptables manages a dedicated ipset + iptables INPUT chain used to
// whitelist and block (拦截) clients of the proxy ports on Linux. On other
// platforms the operations are unavailable and return an error.
package iptables

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

const (
	// Chain is the name of the dedicated iptables chain.
	Chain = "ANYPROXY"
	// SetName is the name of the ipset holding blocked IPs/CIDRs.
	SetName = "anyproxy_block"
	// SetMaxElem is the ipset capacity.
	SetMaxElem = 1048576
)

// ErrUnavailable is returned when iptables/ipset is not usable.
var ErrUnavailable = errors.New("iptables/ipset not available on this platform")

// Manager applies iptables/ipset rules for the protected TCP ports.
type Manager struct {
	mu sync.Mutex
	// ports are the ports protected by the chain (proxy, admin, forwards).
	ports []int
}

// Entry is one member of the block ipset.
type Entry struct {
	Entry   string `json:"entry"`
	Timeout int    `json:"timeout,omitempty"`
}

// Available reports whether iptables/ipset can be used on this host.
func Available() bool {
	if _, err := exec.LookPath("iptables"); err != nil {
		return false
	}
	_, err := exec.LookPath("ipset")
	return err == nil
}

// New creates a manager for the given TCP ports.
func New(ports ...int) *Manager {
	unique := map[int]bool{}
	m := &Manager{}
	for _, p := range ports {
		if p > 0 && !unique[p] {
			unique[p] = true
			m.ports = append(m.ports, p)
		}
	}
	return m
}

// Apply installs the chain and block set so that:
//   - entries in the ipset are dropped (拦截),
//   - whitelisted CIDRs are accepted,
//   - everything else is dropped when a whitelist is configured.
//
// The ipset is rebuilt from the blocked list.
func (m *Manager) Apply(whitelist, blocked []string) error {
	if !Available() {
		return ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensureLocked(); err != nil {
		return err
	}
	if err := run("iptables", "-F", Chain); err != nil {
		return err
	}
	// Blocked set wins over everything else.
	if err := run("iptables", "-A", Chain, "-m", "set", "--match-set", SetName, "src", "-j", "DROP"); err != nil {
		return err
	}
	if err := run("iptables", "-A", Chain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"); err != nil {
		return err
	}
	white := cleanList(whitelist)
	for _, cidr := range white {
		if err := run("iptables", "-A", Chain, "-s", cidr, "-j", "ACCEPT"); err != nil {
			return err
		}
	}
	if len(white) > 0 {
		if err := run("iptables", "-A", Chain, "-j", "DROP"); err != nil {
			return err
		}
	}
	if err := run("ipset", "flush", SetName); err != nil {
		return err
	}
	for _, e := range cleanList(blocked) {
		if err := run("ipset", "add", SetName, e, "-exist"); err != nil {
			return err
		}
	}
	return nil
}

// Block adds an IP/CIDR to the block ipset. timeoutSec > 0 auto-expires the
// entry after that many seconds.
func (m *Manager) Block(entry string, timeoutSec int) error {
	entry = strings.TrimSpace(entry)
	if err := ValidateEntry(entry); err != nil {
		return err
	}
	if !Available() {
		return ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensureLocked(); err != nil {
		return err
	}
	args := []string{"add", SetName, entry}
	if timeoutSec > 0 {
		args = append(args, "timeout", strconv.Itoa(timeoutSec))
	}
	args = append(args, "-exist")
	if err := run("ipset", args...); err != nil {
		return err
	}
	return m.ensureSetRuleLocked()
}

// Unblock removes an IP/CIDR from the block ipset. Removing an entry that is
// not present is not an error.
func (m *Manager) Unblock(entry string) error {
	entry = strings.TrimSpace(entry)
	if err := ValidateEntry(entry); err != nil {
		return err
	}
	if !Available() {
		return ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := output("ipset", "test", SetName, entry); err != nil {
		return nil // not blocked
	}
	if err := run("ipset", "del", SetName, entry); err != nil {
		return err
	}
	return nil
}

// UnblockAll flushes the block ipset.
func (m *Manager) UnblockAll() error {
	if !Available() {
		return ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensureLocked(); err != nil {
		return err
	}
	return run("ipset", "flush", SetName)
}

// ListBlocked returns the current members of the block ipset.
func (m *Manager) ListBlocked() ([]Entry, error) {
	if !Available() {
		return nil, ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out, err := output("ipset", "save", SetName)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "not exist") ||
			strings.Contains(strings.ToLower(err.Error()), "does not exist") {
			return nil, nil
		}
		return nil, err
	}
	return parseSave(out), nil
}

// Reset removes the jump rules, flushes and deletes the chain and block set.
func (m *Manager) Reset() error {
	if !Available() {
		return ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.ports {
		_ = run("iptables", "-D", "INPUT", "-p", "tcp", "--dport", strconv.Itoa(p), "-j", Chain)
	}
	_ = run("iptables", "-F", Chain)
	_ = run("iptables", "-X", Chain)
	_ = run("ipset", "flush", SetName)
	_ = run("ipset", "destroy", SetName)
	return nil
}

// Status returns a readable dump of the chain rules and the block ipset.
func (m *Manager) Status() (string, error) {
	if !Available() {
		return "", ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var parts []string
	if out, err := output("iptables", "-S", Chain); err == nil {
		parts = append(parts, strings.TrimSpace(out))
	}
	if out, err := output("ipset", "list", SetName); err == nil {
		parts = append(parts, strings.TrimSpace(out))
	}
	return strings.Join(parts, "\n\n"), nil
}

// ValidateEntry validates an IP or CIDR string for ipset hash:net.
func ValidateEntry(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return errors.New("entry is required")
	}
	if strings.Contains(s, "/") {
		if _, _, err := net.ParseCIDR(s); err != nil {
			return fmt.Errorf("invalid CIDR %q", s)
		}
		return nil
	}
	if net.ParseIP(s) == nil {
		return fmt.Errorf("invalid IP %q", s)
	}
	return nil
}

// ensureLocked creates the ipset and chain and hook rules if missing.
func (m *Manager) ensureLocked() error {
	if err := run("ipset", "create", SetName, "hash:net", "family", "inet",
		"hashsize", "1024", "maxelem", strconv.Itoa(SetMaxElem), "-exist"); err != nil {
		return err
	}
	if err := run("iptables", "-N", Chain); err != nil {
		if _, e := output("iptables", "-S", Chain); e != nil {
			return err
		}
	}
	for _, p := range m.ports {
		port := strconv.Itoa(p)
		if _, err := output("iptables", "-C", "INPUT", "-p", "tcp", "--dport", port, "-j", Chain); err == nil {
			continue
		}
		if err := run("iptables", "-I", "INPUT", "-p", "tcp", "--dport", port, "-j", Chain); err != nil {
			return err
		}
	}
	return nil
}

// ensureSetRuleLocked makes sure the chain has the ipset DROP rule.
func (m *Manager) ensureSetRuleLocked() error {
	if _, err := output("iptables", "-C", Chain, "-m", "set", "--match-set", SetName, "src", "-j", "DROP"); err == nil {
		return nil
	}
	return run("iptables", "-I", Chain, "1", "-m", "set", "--match-set", SetName, "src", "-j", "DROP")
}

func parseSave(out string) []Entry {
	var entries []Entry
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "add" || fields[1] != SetName {
			continue
		}
		e := Entry{Entry: fields[2]}
		for i := 3; i+1 < len(fields); i++ {
			if fields[i] == "timeout" {
				if n, err := strconv.Atoi(fields[i+1]); err == nil {
					e.Timeout = n
				}
			}
		}
		entries = append(entries, e)
	}
	return entries
}

func cleanList(list []string) []string {
	var out []string
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func run(name string, args ...string) error {
	_, err := output(name, args...)
	return err
}

func output(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("%s %s: %s", name, strings.Join(args, " "), msg)
	}
	return string(out), nil
}
