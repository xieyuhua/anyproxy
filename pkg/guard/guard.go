// Package guard enforces IP whitelists and per-IP connection limits.
//
// 包 guard 负责 IP 访问控制与每 IP 并发连接数限制：复用 pkg/forward 的
// IPMatcher 进行 IP/CIDR 黑白名单匹配（黑名单优先，白名单为空表示放行
// 全部；条目支持 "IP/CIDR 备注" 或 "#备注" 形式，备注在解析时由
// forward.SplitEntry 剥离、不参与匹配），并按源 IP 统计并发连接数，
// 供代理监听与端口转发共享同一份每 IP 并发额度。
package guard

import (
	"net"
	"strings"
	"sync"

	"github.com/wzshiming/anyproxy/pkg/forward"
)

// Guard is a concurrency-safe IP guard.
// Guard 是并发安全的 IP 防护器，持有匹配器与每个 IP 的活跃连接计数。
type Guard struct {
	mu       sync.RWMutex
	matcher  *forward.IPMatcher
	maxPerIP int
	conns    map[string]int
}

// New creates a guard. Invalid patterns are ignored; use NewChecked when
// validation matters.
// New 创建 Guard：allow/deny 为 IP/CIDR 白名单与黑名单规则，maxPerIP 为
// 每个 IP 的最大并发连接数（0 表示不限）；规则非法时返回错误。
func New(allow, deny []string, maxPerIP int) (*Guard, error) {
	g := &Guard{maxPerIP: maxPerIP}
	if err := g.Update(allow, deny, maxPerIP); err != nil {
		return nil, err
	}
	return g, nil
}

// Update replaces the rules atomically.
// Update 原子替换黑白名单与每 IP 并发上限：先构建新的匹配器，解析失败时
// 保留旧规则不做任何修改，成功后整体切换。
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
// Allowed 判断该 IP 是否通过黑白名单校验（黑名单优先于白名单）。
func (g *Guard) Allowed(ip net.IP) bool {
	g.mu.RLock()
	m := g.matcher
	g.mu.RUnlock()
	return m.Allowed(ip)
}

// Acquire checks the whitelist and the per-IP connection limit, and reserves
// a slot on success. The caller must call Release for an acquired IP.
// Acquire 依次执行黑白名单校验与每 IP 并发槽位占用；任一环节失败返回
// false。成功返回 true 及解析出的客户端 IP，调用方必须在连接结束时调用
// Release(ip) 归还槽位。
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
// AcquireIP 只占用每 IP 并发槽位、不校验白名单，使代理与转发规则共享
// 同一份每 IP 并发预算；maxPerIP<=0 表示不限，ip 为 nil 时不占槽位直接
// 返回 true。超过上限则返回 false。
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
// Release 归还一个连接槽位：计数减到 0 时从 map 中删除该键，避免内存残留；
// ip 为 nil 时不做任何事。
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
// Active 返回当前所有 IP 被追踪的活跃连接总数。
func (g *Guard) Active() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	n := 0
	for _, c := range g.conns {
		n += c
	}
	return n
}

// remoteIP 从 net.Addr 解析客户端 IP：TCP/UDP 地址直接取 IP 字段，其他
// 类型兜底按 host:port 解析并去掉 IPv6 方括号；无法解析时返回 nil。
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
