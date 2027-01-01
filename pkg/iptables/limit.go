package iptables

import (
	"fmt"
	"strings"

	"github.com/wzshiming/anyproxy/internal/config"
)

// LimitChain is the dedicated chain holding port limit rules, mirroring the
// HAProxy admin project's HAPROXY_ADMIN_LIMIT chain. It is hooked from INPUT
// so system rules stay untouched.
const LimitChain = "ANYPROXY_LIMIT"

// RenderLimitRules returns the iptables argument lines (without "-A CHAIN")
// for one HAProxy-style port limit rule.
//
//   - rate: global packet rate; unmatched/under-limit packets RETURN, excess
//     is dropped/rejected (two rules, same as HAProxy's `-m limit`).
//   - hashlimit: per-source-IP packet rate.
//   - connlimit: per-source-IP concurrent connection cap.
func RenderLimitRules(r config.PortLimit) []string {
	config.NormalizePortLimit(&r)
	proto := r.Protocol
	if proto == "" {
		proto = "tcp"
	}
	action := strings.ToUpper(r.Action)
	if action != "REJECT" {
		action = "DROP"
	}
	base := fmt.Sprintf("-p %s --dport %d", proto, r.Port)
	switch r.Mode {
	case "connlimit":
		return []string{fmt.Sprintf("%s -m connlimit --connlimit-above %d --connlimit-mask 32 -j %s",
			base, r.ConnLimit, action)}
	case "hashlimit":
		burst := r.Burst
		if burst <= 0 {
			burst = r.Rate * 2
		}
		return []string{fmt.Sprintf("%s -m hashlimit --hashlimit-above %d/sec --hashlimit-burst %d --hashlimit-mode srcip --hashlimit-name anyproxy_%d_%s -j %s",
			base, r.Rate, burst, r.Port, proto, action)}
	default: // rate
		burst := r.Burst
		if burst <= 0 {
			burst = r.Rate * 2
		}
		return []string{
			fmt.Sprintf("%s -m limit --limit %d/sec --limit-burst %d -j RETURN", base, r.Rate, burst),
			fmt.Sprintf("%s -j %s", base, action),
		}
	}
}

// RenderLimitScript renders all enabled limit rules as an iptables-restore
// script (same format the HAProxy project previews).
func RenderLimitScript(list []config.PortLimit, includeJump bool) string {
	var b strings.Builder
	b.WriteString("*filter\n")
	b.WriteString(":" + LimitChain + " - [0:0]\n")
	if includeJump {
		b.WriteString("-A INPUT -j " + LimitChain + "\n")
	}
	enabled := 0
	for i := range list {
		r := list[i]
		if !r.Enabled {
			continue
		}
		enabled++
		for _, line := range RenderLimitRules(r) {
			b.WriteString("-A " + LimitChain + " " + line + "\n")
		}
	}
	_ = enabled
	b.WriteString("COMMIT\n")
	return b.String()
}

// ApplyLimits writes the enabled port limit rules into the dedicated
// LimitChain, hooked from INPUT. When no rule is enabled the chain and jump
// are removed. Returns the number of iptables rule lines written.
func (m *Manager) ApplyLimits(list []config.PortLimit) (int, error) {
	if !Available() {
		return 0, ErrUnavailable
	}
	if err := config.ValidatePortLimits(list); err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	var enabled []config.PortLimit
	for i := range list {
		r := list[i]
		if r.Enabled {
			enabled = append(enabled, r)
		}
	}
	if len(enabled) == 0 {
		return 0, m.removeLimitChainLocked()
	}
	if err := m.ensureLimitChainLocked(); err != nil {
		return 0, err
	}
	if err := run("iptables", "-F", LimitChain); err != nil {
		return 0, err
	}
	count := 0
	for _, r := range enabled {
		for _, line := range RenderLimitRules(r) {
			args := append([]string{"-A", LimitChain}, strings.Fields(line)...)
			if err := run("iptables", args...); err != nil {
				return count, fmt.Errorf("添加限流规则「%s」失败: %w", r.Name, err)
			}
			count++
		}
	}
	return count, nil
}

// ListLimitRules returns the raw iptables -S lines of the limit chain.
func (m *Manager) ListLimitRules() ([]string, error) {
	if !Available() {
		return nil, ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out, err := output("iptables", "-S", LimitChain)
	if err != nil {
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "no chain") || strings.Contains(low, "does not exist") {
			return []string{}, nil
		}
		return nil, err
	}
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

// ClearLimits removes all port limit rules (chain and jump) without touching
// the block/whitelist chain.
func (m *Manager) ClearLimits() error {
	if !Available() {
		return ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.removeLimitChainLocked()
}

func (m *Manager) ensureLimitChainLocked() error {
	if err := run("iptables", "-N", LimitChain); err != nil {
		if _, e := output("iptables", "-S", LimitChain); e != nil {
			return err
		}
	}
	if _, err := output("iptables", "-C", "INPUT", "-j", LimitChain); err == nil {
		return nil
	}
	return run("iptables", "-I", "INPUT", "1", "-j", LimitChain)
}

func (m *Manager) removeLimitChainLocked() error {
	for {
		if err := run("iptables", "-D", "INPUT", "-j", LimitChain); err != nil {
			break
		}
	}
	_ = run("iptables", "-F", LimitChain)
	if err := run("iptables", "-X", LimitChain); err != nil {
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "no chain") || strings.Contains(low, "does not exist") ||
			strings.Contains(low, "does not exist") {
			return nil
		}
		return err
	}
	return nil
}
