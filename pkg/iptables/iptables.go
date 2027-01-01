// Package iptables manages a dedicated ipset + iptables INPUT chain used to
// whitelist and block (拦截) clients of the proxy ports on Linux. On other
// platforms the operations are unavailable and return an error.
//
// 包 iptables 在 Linux 上维护专用的 ipset（anyproxy_block）与 iptables
// INPUT 链（ANYPROXY）：转发到 INPUT 的受保护端口流量先经过该链，命中
// ipset 的源地址被 DROP 拦截，白名单 CIDR 被 ACCEPT 放行；非 Linux 平台
// 或缺少 iptables/ipset 时相关操作返回 ErrUnavailable。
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
	// Chain 是专用 iptables 链的名称（ANYPROXY）。
	Chain = "ANYPROXY"
	// SetName is the name of the ipset holding blocked IPs/CIDRs.
	// SetName 是保存被拦截 IP/CIDR 的 ipset 名称（anyproxy_block）。
	SetName = "anyproxy_block"
	// SetMaxElem is the ipset capacity.
	// SetMaxElem 是 ipset 的最大条目容量。
	SetMaxElem = 1048576
)

// ErrUnavailable is returned when iptables/ipset is not usable.
// ErrUnavailable 表示当前平台或主机无法使用 iptables/ipset。
var ErrUnavailable = errors.New("iptables/ipset not available on this platform")

// Manager applies iptables/ipset rules for the protected TCP ports.
// Manager 负责为受保护的 TCP 端口下发并维护 iptables/ipset 规则。
type Manager struct {
	mu sync.Mutex
	// ports are the ports protected by the chain (proxy, admin, forwards).
	// ports 是受该链保护的端口（代理、管理端口、转发端口）。
	ports []int
}

// Entry is one member of the block ipset.
// Entry 表示拦截 ipset 中的一条记录，Timeout 为可选的自动过期秒数。
type Entry struct {
	Entry   string `json:"entry"`
	Timeout int    `json:"timeout,omitempty"`
}

// Available reports whether iptables/ipset can be used on this host.
// Available 检查当前主机是否同时存在 iptables 与 ipset 命令。
func Available() bool {
	if _, err := exec.LookPath("iptables"); err != nil {
		return false
	}
	_, err := exec.LookPath("ipset")
	return err == nil
}

// New creates a manager for the given TCP ports.
// New 为给定的 TCP 端口创建管理器，并自动去重、忽略非法（<=0）端口。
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
//
// 实现方式：确保 ipset（hash:net）与 ANYPROXY 链及 INPUT 跳转存在后，
// 清空并重建 ANYPROXY 链，规则顺序依次为：命中 anyproxy_block 的源地址
// 直接 DROP（优先级最高）→ 放行 ESTABLISHED,RELATED 已有连接 → 逐条
// ACCEPT 白名单 CIDR → 若配置了白名单则最后追加默认 DROP，从而实现
// “白名单 + 黑名单”式访问控制；随后 flush ipset 并按 blocked 重建条目。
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
// Block 将单个 IP/CIDR 加入拦截 ipset；timeoutSec>0 时使用 ipset 的
// timeout 选项使其到期自动失效，-exist 保证重复添加不报错。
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
// Unblock 从拦截 ipset 中删除条目；先 ipset test 探测，条目不存在视为
// 成功（并不触发错误）。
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
// UnblockAll 清空拦截 ipset 中的全部条目（不影响链与跳转规则）。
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
// ListBlocked 读取 ipset save 输出并解析出当前被拦截条目；集合尚未创建
// 时返回空列表而非错误。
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
// Reset 删除所有 INPUT 跳转规则，并 flush、销毁 ANYPROXY 链与拦截 ipset；
// 各步骤错误被忽略，尽力完成清理。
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
// Status 返回 ANYPROXY 链规则（iptables -S）与拦截 ipset 列表的文本快照，
// 供管理界面展示；单项读取失败时忽略该项。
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
// ValidateEntry 校验条目是否为合法的单 IP 或 CIDR（适配 ipset hash:net）。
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
// ensureLocked 幂等地创建 hash:net 类型的 anyproxy_block ipset、ANYPROXY
// 链，并为每个受保护端口在 INPUT 头部插入 `-p tcp --dport <port> -j ANYPROXY`
// 跳转规则（已存在则跳过）。调用方必须持有 m.mu。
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
// ensureSetRuleLocked 确保 ANYPROXY 链中存在基于 ipset 的 DROP 规则；
// 若缺失则插入到链首（位置 1），保证拦截优先级最高。调用方必须持有 m.mu。
func (m *Manager) ensureSetRuleLocked() error {
	if _, err := output("iptables", "-C", Chain, "-m", "set", "--match-set", SetName, "src", "-j", "DROP"); err == nil {
		return nil
	}
	return run("iptables", "-I", Chain, "1", "-m", "set", "--match-set", SetName, "src", "-j", "DROP")
}

// parseSave 解析 `ipset save <set>` 输出，提取形如
// `add <set> <entry> [timeout <sec>]` 的行并转为 Entry 列表。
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

// cleanList 去除列表元素首尾空白并丢弃空字符串，避免生成非法规则。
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

// run 执行外部命令并只返回错误，等价于忽略标准输出。
func run(name string, args ...string) error {
	_, err := output(name, args...)
	return err
}

// output 以 argv 数组方式直接 exec 外部命令（不经过 shell），因此参数
// 天然免受 shell 解释/注入影响，无需额外转义；失败时把 stderr 拼入错误。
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
