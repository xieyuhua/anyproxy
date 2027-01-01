// Package forward implements a high performance TCP port forwarder with
// per-rule whitelists and load balancing strategies.
// Package forward 实现高性能 TCP 端口转发器，支持按规则配置白名单以及多种负载均衡策略。
package forward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/anyproxy/internal/accesslog"
	"github.com/wzshiming/anyproxy/internal/actives"
	"github.com/wzshiming/anyproxy/internal/config"
	"github.com/wzshiming/anyproxy/pkg/portlimit"
	"github.com/wzshiming/anyproxy/pkg/ratelimit"
)

// IPMatcher matches client IPs against allow/deny lists of IPs and CIDRs.
// IPMatcher 用于根据 IP/CIDR 黑白名单匹配客户端 IP。
type IPMatcher struct {
	allow []*net.IPNet
	deny  []*net.IPNet
}

// NewIPMatcher parses the lists. Invalid entries are returned as errors.
// NewIPMatcher 解析白名单与黑名单，遇到非法条目时返回错误。
func NewIPMatcher(allow, deny []string) (*IPMatcher, error) {
	m := &IPMatcher{}
	for _, s := range allow {
		n, err := ParseIPOrCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("whitelist: %w", err)
		}
		if n != nil {
			m.allow = append(m.allow, n)
		}
	}
	for _, s := range deny {
		n, err := ParseIPOrCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("blocked list: %w", err)
		}
		if n != nil {
			m.deny = append(m.deny, n)
		}
	}
	return m, nil
}

// SplitEntry splits a list entry of the form "IP/CIDR  remark" (or with a
// "#" separator) into the address part and the optional remark.
// SplitEntry 将形如 "IP/CIDR  备注"（或以 "#" 分隔）的条目拆分为地址与可选备注。
func SplitEntry(s string) (addr, remark string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	if i := strings.IndexAny(s, "#	 "); i >= 0 {
		return strings.TrimSpace(s[:i]), strings.TrimSpace(strings.TrimLeft(s[i:], "#	 "))
	}
	return s, ""
}

// ParseIPOrCIDR parses an IP or CIDR. An empty string returns (nil, nil).
// Any trailing remark after whitespace or "#" is ignored.
// ParseIPOrCIDR 解析单个 IP 或 CIDR，空字符串返回 (nil, nil)，空白或 "#" 之后的备注会被忽略。
func ParseIPOrCIDR(s string) (*net.IPNet, error) {
	s, _ = SplitEntry(s)
	if s == "" {
		return nil, nil
	}
	if strings.Contains(s, "/") {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", s, err)
		}
		return n, nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP %q", s)
	}
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}, nil
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}, nil
}

// Allowed reports whether ip passes the matcher. Deny wins over allow; an
// empty allow list allows everyone.
// Allowed 判断 IP 是否通过匹配器：黑名单优先于白名单，白名单为空时默认全部放行。
func (m *IPMatcher) Allowed(ip net.IP) bool {
	if m == nil {
		return true
	}
	if ip == nil {
		return true
	}
	for _, n := range m.deny {
		if n.Contains(ip) {
			return false
		}
	}
	if len(m.allow) == 0 {
		return true
	}
	for _, n := range m.allow {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// RemoteIP extracts the IP from a net.Addr.
// RemoteIP 从 net.Addr 中提取客户端 IP。
func RemoteIP(addr net.Addr) net.IP {
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.IP
	case *net.UDPAddr:
		return a.IP
	}
	if addr == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return net.ParseIP(addr.String())
	}
	return net.ParseIP(host)
}

// target is one load balancing endpoint with passive + active health state.
// target 表示一个负载均衡后端节点，包含被动健康检查与主动探测状态。
type target struct {
	addr       string
	conns      atomic.Int64
	fails      atomic.Int32 // consecutive failures // 连续失败次数
	markedDown atomic.Bool
	downUntil  atomic.Int64 // unix nanos; cooldown before half-open probing // 冷却截止时间（Unix 纳秒），到期后进入半开探测
	totalFails atomic.Int64
	totalOKs   atomic.Int64
	lastErr    atomic.Pointer[string]
}

// isDown reports whether the target is inside its failure cooldown. Once the
// cooldown expires the target is half-open: it may be picked again and the
// next success heals it, the next failure re-arms the cooldown.
// isDown 判断节点是否仍处于失败冷却期内；冷却结束后进入半开状态：
// 可再次被选中，下次成功即恢复，下次失败则重新触发冷却。
func (t *target) isDown(now time.Time) bool {
	return t.markedDown.Load() && now.UnixNano() < t.downUntil.Load()
}

// recordFail counts a failed attempt and marks the target down once the
// threshold is reached. It reports whether the target transitioned to down.
// recordFail 记录一次失败，达到阈值后将节点标记为下线并返回是否发生了状态转换。
func (t *target) recordFail(threshold int, timeout time.Duration, err error) (becameDown bool) {
	if err != nil {
		s := err.Error()
		t.lastErr.Store(&s)
	}
	t.totalFails.Add(1)
	if int(t.fails.Add(1)) >= threshold {
		t.downUntil.Store(time.Now().Add(timeout).UnixNano())
		becameDown = !t.markedDown.Swap(true)
	}
	return becameDown
}

// recordSuccess clears the failure state. It reports whether the target
// recovered from a down state.
// recordSuccess 清除失败状态，并返回节点是否从下线状态恢复。
func (t *target) recordSuccess() (becameUp bool) {
	t.fails.Store(0)
	t.totalOKs.Add(1)
	return t.markedDown.Swap(false)
}

// ConnLimiter enforces the per-client-IP connection limit shared with the
// proxy listener (implemented by guard.Guard).
// ConnLimiter 定义按客户端 IP 统计的并发连接限制器，与代理监听器共享（由 guard.Guard 实现）。
type ConnLimiter interface {
	// AcquireIP 尝试为该 IP 占用一个连接配额，超出限制时返回 false。
	AcquireIP(ip net.IP) bool
	// Release 归还该 IP 的连接配额。
	Release(ip net.IP)
}

// Rule is a compiled forward rule.
// Rule 表示编译完成的一条转发规则。
type Rule struct {
	Name          string
	Listen        string
	Strategy      string
	Matcher       *IPMatcher
	RateLimitKBps int
	HealthCheck   bool
	CheckInterval time.Duration
	FailThreshold int
	FailTimeout   time.Duration
	targets       []*target
	rr            atomic.Uint64
}

// Manager owns all running forwarders and the shared access log/matcher.
// Manager 管理所有运行中的转发器，以及共享的访问日志与 IP 匹配器。
type Manager struct {
	dialTimeout time.Duration
	matcher     *IPMatcher
	limiter     ConnLimiter
	log         *accesslog.Log
	actives     *actives.Tracker
	logger      *log.Logger

	mu             sync.Mutex
	globalRateKBps int
	portLimit      *portlimit.Table
	rules          map[string]*runningRule
}

type runningRule struct {
	cfg      config.ForwardRule
	listener net.Listener
	rule     *Rule
	rateGen  uint64
	maxConns int
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	active   atomic.Int64
	bytesIn  atomic.Int64
	bytesOut atomic.Int64
	accepted atomic.Int64
	rejected atomic.Int64
	limited  atomic.Int64
}

// NewManager creates a forward manager.
// NewManager 创建一个转发管理器，dialTimeout 非正数时默认 5 秒。
func NewManager(matcher *IPMatcher, lg *accesslog.Log, tracker *actives.Tracker, logger *log.Logger, dialTimeout time.Duration) *Manager {
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &Manager{
		dialTimeout: dialTimeout,
		matcher:     matcher,
		log:         lg,
		actives:     tracker,
		portLimit:   portlimit.New(0, nil),
		logger:      logger,
		rules:       map[string]*runningRule{},
	}
}

// SetGlobalMatcher replaces the global IP matcher at runtime.
// SetGlobalMatcher 在运行时替换全局 IP 匹配器。
func (m *Manager) SetGlobalMatcher(matcher *IPMatcher) {
	m.mu.Lock()
	m.matcher = matcher
	m.mu.Unlock()
}

// SetGlobalRateLimitKBps sets the per-connection rate limit inherited by
// rules without their own limit.
// SetGlobalRateLimitKBps 设置全局每连接限速（KB/s），未单独配置限速的规则将继承该值。
func (m *Manager) SetGlobalRateLimitKBps(kbps int) {
	m.mu.Lock()
	m.globalRateKBps = kbps
	m.mu.Unlock()
}

// SetPortRateLimits installs the per-port limit table. It takes effect for
// new connections without restarting rules.
// SetPortRateLimits 安装按端口限速表，对新连接生效而无需重启规则。
func (m *Manager) SetPortRateLimits(t *portlimit.Table) {
	m.mu.Lock()
	m.portLimit = t
	m.mu.Unlock()
}

// SetLimiter installs the per-client-IP connection limiter shared with the
// proxy listener (the global maxConnsPerIP guard).
// SetLimiter 安装与代理监听器共享的按客户端 IP 并发连接限制器（即全局 maxConnsPerIP 防护）。
func (m *Manager) SetLimiter(l ConnLimiter) {
	m.mu.Lock()
	m.limiter = l
	m.mu.Unlock()
}

// rateGen 读取当前按端口限速表的版本号，用于判断规则是否需要重启以应用新表。
func (m *Manager) rateGen() uint64 {
	m.mu.Lock()
	t := m.portLimit
	m.mu.Unlock()
	return t.Gen()
}

// StartRule validates and starts a single rule. If a rule with the same
// listen address already runs, it is replaced.
// StartRule 校验并启动单条规则；若相同监听地址已有规则在运行，则先停止旧规则再替换。
func (m *Manager) StartRule(rc config.ForwardRule) error {
	if err := rc.Validate(); err != nil {
		return err
	}
	if !rc.IsEnabled() {
		return nil
	}
	rc.Normalize()
	m.mu.Lock()
	plan := m.portLimit
	grate := m.globalRateKBps
	m.mu.Unlock()
	rule, err := compileRule(rc, grate, plan)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", rc.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", rc.Listen, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	rr := &runningRule{
		cfg:      rc,
		listener: ln,
		rule:     rule,
		rateGen:  m.rateGen(),
		maxConns: rc.MaxConns,
		cancel:   cancel,
	}
	m.mu.Lock()
	if old, ok := m.rules[rc.Listen]; ok {
		m.mu.Unlock()
		old.stop()
		m.mu.Lock()
	}
	m.rules[rc.Listen] = rr
	m.mu.Unlock()

	rr.wg.Add(1)
	go m.acceptLoop(ctx, rr)
	if rule.HealthCheck {
		rr.wg.Add(1)
		go m.healthLoop(ctx, rr)
	}
	return nil
}

// Apply reconciles the running rules with the given configuration. Rules
// that are removed or disabled are stopped; new or changed rules are
// (re)started. Returns an error if any enabled rule fails to start, while
// still applying all others.
// Apply 将运行中的规则与给定配置对齐：移除或禁用的规则停止，新增或变更的规则（重）启动。
// 若某条启用规则启动失败则返回错误，但仍会继续应用其余规则。
func (m *Manager) Apply(rules []config.ForwardRule) error {
	desired := map[string]config.ForwardRule{}
	for _, r := range rules {
		if !r.IsEnabled() {
			continue
		}
		if err := r.Validate(); err != nil {
			return err
		}
		desired[r.Listen] = r
	}
	m.mu.Lock()
	for listen, rr := range m.rules {
		if _, ok := desired[listen]; !ok {
			m.mu.Unlock()
			rr.stop()
			m.mu.Lock()
			delete(m.rules, listen)
			continue
		}
		if !rulesEqual(rr.cfg, desired[listen]) || rr.rateGen != m.rateGen() {
			m.mu.Unlock()
			rr.stop()
			m.mu.Lock()
			delete(m.rules, listen)
		}
	}
	m.mu.Unlock()

	var errs []string
	for listen, r := range desired {
		m.mu.Lock()
		_, running := m.rules[listen]
		m.mu.Unlock()
		if running {
			continue
		}
		if err := m.StartRule(r); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// rulesEqual 比较两条规则配置是否等价，用于 Apply 时判断是否需要重启规则。
func rulesEqual(a, b config.ForwardRule) bool {
	if a.Name != b.Name || a.StrategyOrDefault() != b.StrategyOrDefault() || a.RateLimitKBps != b.RateLimitKBps {
		return false
	}
	if a.MaxConns != b.MaxConns || a.HealthCheck != b.HealthCheck || a.CheckIntervalSec != b.CheckIntervalSec ||
		a.FailThreshold != b.FailThreshold || a.FailTimeoutSec != b.FailTimeoutSec {
		return false
	}
	if len(a.Targets) != len(b.Targets) || len(a.Whitelist) != len(b.Whitelist) {
		return false
	}
	for i := range a.Targets {
		if a.Targets[i] != b.Targets[i] {
			return false
		}
	}
	for i := range a.Whitelist {
		if a.Whitelist[i] != b.Whitelist[i] {
			return false
		}
	}
	return true
}

// compileRule 将配置编译为运行时 Rule，解析白名单、限速优先级与健康检查默认值。
func compileRule(rc config.ForwardRule, globalRateKBps int, portLimits *portlimit.Table) (*Rule, error) {
	matcher, err := NewIPMatcher(rc.Whitelist, nil)
	if err != nil {
		return nil, err
	}
	// 限速优先级：规则自身配置 > 按端口限速表 > 全局默认限速。
	rate := rc.RateLimitKBps
	if rate == 0 {
		rate = portLimits.ForPort(portlimit.Port(rc.Listen))
	}
	if rate == 0 {
		rate = globalRateKBps
	}
	rc.RateLimitKBps = rate
	r := &Rule{
		Name:          rc.Name,
		Listen:        rc.Listen,
		Strategy:      rc.StrategyOrDefault(),
		Matcher:       matcher,
		RateLimitKBps: rate,
		HealthCheck:   rc.HealthCheck,
		CheckInterval: time.Duration(rc.CheckIntervalSec) * time.Second,
		FailThreshold: rc.FailThreshold,
		FailTimeout:   time.Duration(rc.FailTimeoutSec) * time.Second,
	}
	if r.CheckInterval <= 0 {
		r.CheckInterval = 5 * time.Second
	}
	if r.FailThreshold <= 0 {
		r.FailThreshold = 2
	}
	if r.FailTimeout <= 0 {
		r.FailTimeout = 10 * time.Second
	}
	for _, t := range rc.Targets {
		r.targets = append(r.targets, &target{addr: strings.TrimSpace(t)})
	}
	return r, nil
}

// acceptLoop 接受监听器上的连接，并为每个连接启动处理协程。
func (m *Manager) acceptLoop(ctx context.Context, rr *runningRule) {
	defer rr.wg.Done()
	var backoff time.Duration
	for {
		conn, err := rr.listener.Accept()
		if err != nil {
			// 上下文取消或监听器已关闭时正常退出，其余临时错误记录日志后继续接受连接。
			select {
			case <-ctx.Done():
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// 对临时错误做指数退避（上限 1 秒），避免如 EMFILE 时忙循环。
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else if backoff *= 2; backoff > time.Second {
				backoff = time.Second
			}
			m.logger.Printf("forward %s: accept: %v (retry in %v)", rr.cfg.Listen, err, backoff)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			continue
		}
		backoff = 0
		go m.handleConn(ctx, rr, conn)
	}
}

// handleConn 处理单个客户端连接：白名单校验、连接数限制、选择后端、双向转发并记录访问日志。
func (m *Manager) handleConn(ctx context.Context, rr *runningRule, client net.Conn) {
	start := time.Now()
	rr.accepted.Add(1)
	remote := client.RemoteAddr().String()
	entry := accesslog.Entry{
		Time:     start,
		Remote:   remote,
		Listener: rr.cfg.Listen,
		Rule:     rr.cfg.Name,
		Proto:    "tcp",
	}
	deny := func(action, reason string) {
		rr.rejected.Add(1)
		entry.Action = action
		entry.Error = reason
		entry.Duration = float64(time.Since(start).Microseconds()) / 1000
		client.Close()
		if m.log != nil {
			m.log.Add(entry)
		}
	}

	ip := RemoteIP(client.RemoteAddr())
	m.mu.Lock()
	global := m.matcher
	limiter := m.limiter
	m.mu.Unlock()
	if !global.Allowed(ip) || !rr.rule.Matcher.Allowed(ip) {
		deny("deny", "not in whitelist")
		return
	}
	// Per-rule concurrent connection cap (all clients together).
	// 单条规则的并发连接上限（所有客户端合计）。
	if rr.maxConns > 0 && rr.active.Load() >= int64(rr.maxConns) {
		rr.limited.Add(1)
		deny("deny", "rule connection limit exceeded")
		return
	}
	// Per-client-IP limit shared with the proxy listener.
	// 与代理监听器共享的按客户端 IP 并发连接限制。
	if limiter != nil && !limiter.AcquireIP(ip) {
		rr.limited.Add(1)
		deny("deny", "connection limit exceeded")
		return
	}
	releaseLimiter := func() {
		if limiter != nil {
			limiter.Release(ip)
		}
	}

	upstream, t, err := m.dial(rr, ctx)
	if err != nil {
		releaseLimiter()
		deny("error", err.Error())
		return
	}
	entry.Target = t.addr
	rr.active.Add(1)
	t.conns.Add(1)
	defer func() {
		rr.active.Add(-1)
		t.conns.Add(-1)
		releaseLimiter()
	}()
	entry.Action = "allow"

	m.mu.Lock()
	tracker := m.actives
	m.mu.Unlock()
	var ah *actives.Handle
	if tracker != nil {
		ah = tracker.Add(actives.Conn{
			Kind:   "forward",
			Proto:  "tcp",
			Remote: remote,
			Listen: rr.cfg.Listen,
			Target: t.addr,
			Rule:   rr.cfg.Name,
		})
		defer ah.Close()
	}

	var rl *ratelimit.Limiter
	if rate := m.effectiveRateFor(rr); rate > 0 {
		rl = ratelimit.New(int64(rate) * 1024)
	}
	in, out, err := pipeCore(ctx, client, upstream, rl, ah)
	entry.BytesIn = in
	entry.BytesOut = out
	entry.Duration = float64(time.Since(start).Microseconds()) / 1000
	if err != nil && !isClosedConnErr(err) {
		entry.Error = err.Error()
	}
	rr.bytesIn.Add(in)
	rr.bytesOut.Add(out)
	if m.log != nil {
		m.log.Add(entry)
	}
}

// dial picks a healthy target and connects to it, failing over across the
// remaining targets when a dial fails. Dial failures feed the passive health
// check; a successful dial clears the target's failure state.
// dial 按策略挑选健康节点并建立连接；拨号失败时依次故障转移到其余节点。
// 拨号失败会记入被动健康检查，拨号成功则清除该节点的失败状态。
func (m *Manager) dial(rr *runningRule, ctx context.Context) (net.Conn, *target, error) {
	n := len(rr.rule.targets)
	if n == 0 {
		return nil, nil, errors.New("no target")
	}
	tried := make(map[*target]bool, n)
	var lastErr error
	skippedDown := false
	for attempt := 0; attempt < n; attempt++ {
		t := rr.rule.pick(rr.cfg.Listen)
		if t == nil {
			break
		}
		// The strategy may return the same target (e.g. leastconn keeps
		// picking the idle one); rotate to the next untried target.
		// 策略可能重复返回同一节点（例如 leastconn 总是挑最空闲的那个），因此顺延到下一个未尝试的节点。
		for i := 0; t != nil && tried[t] && i < n; i++ {
			t = rr.rule.nextTarget(t)
		}
		if t == nil || tried[t] {
			break
		}
		tried[t] = true
		if t.isDown(time.Now()) {
			skippedDown = true
			continue
		}
		dialer := &net.Dialer{Timeout: m.dialTimeout}
		conn, err := dialer.DialContext(ctx, "tcp", t.addr)
		if err == nil {
			if t.recordSuccess() {
				m.logger.Printf("forward %s: target %s recovered", rr.cfg.Listen, t.addr)
			}
			return conn, t, nil
		}
		lastErr = err
		if t.recordFail(rr.rule.FailThreshold, rr.rule.FailTimeout, err) {
			m.logger.Printf("forward %s: target %s marked down after dial failure: %v", rr.cfg.Listen, t.addr, err)
		}
	}
	if lastErr != nil {
		return nil, nil, lastErr
	}
	if skippedDown {
		return nil, nil, errors.New("no healthy target available")
	}
	return nil, nil, errors.New("no target")
}

// pick selects a target according to the strategy.
// pick 根据负载均衡策略挑选目标节点：leastconn 选当前连接数最少者，random 随机选择，
// 默认 roundrobin 原子自增轮询。
func (r *Rule) pick(seed string) *target {
	n := len(r.targets)
	if n == 0 {
		return nil
	}
	if n == 1 {
		return r.targets[0]
	}
	switch r.Strategy {
	case "leastconn":
		// 最少连接策略：遍历选择当前活跃连接数最少的节点。
		best := r.targets[0]
		bestConns := best.conns.Load()
		for _, t := range r.targets[1:] {
			if c := t.conns.Load(); c < bestConns {
				best, bestConns = t, c
			}
		}
		return best
	case "random":
		return r.targets[rand.Intn(n)]
	default: // roundrobin
		idx := r.rr.Add(1) - 1
		return r.targets[idx%uint64(n)]
	}
}

// nextTarget returns the target following cur in rule order.
// nextTarget 按规则中的顺序返回 cur 的下一个目标节点。
func (r *Rule) nextTarget(cur *target) *target {
	n := len(r.targets)
	for i, t := range r.targets {
		if t == cur {
			return r.targets[(i+1)%n]
		}
	}
	return nil
}

// healthLoop actively probes down targets every CheckInterval. A successful
// probe lets the target rejoin immediately; a failed probe renews its
// cooldown so clients do not hit it. Healthy targets are checked passively by
// the dial path.
// healthLoop 每隔 CheckInterval 主动 TCP 探测已下线节点：探测成功立即恢复上线，
// 探测失败则延长冷却时间避免客户端命中；健康节点由拨号路径被动检查。
func (m *Manager) healthLoop(ctx context.Context, rr *runningRule) {
	defer rr.wg.Done()
	ticker := time.NewTicker(rr.rule.CheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, t := range rr.rule.targets {
				if !t.markedDown.Load() {
					continue
				}
				// 对下线节点发起 TCP 拨号探测。
				d := net.Dialer{Timeout: m.dialTimeout}
				conn, err := d.DialContext(ctx, "tcp", t.addr)
				if err != nil {
					if !t.isDown(time.Now()) {
						t.downUntil.Store(time.Now().Add(rr.rule.FailTimeout).UnixNano())
					}
					continue
				}
				conn.Close()
				if t.recordSuccess() {
					m.logger.Printf("forward %s: target %s recovered (health check)", rr.cfg.Listen, t.addr)
				}
			}
		}
	}
}

// stop 取消规则上下文、关闭监听器并等待其协程退出。
func (rr *runningRule) stop() {
	rr.cancel()
	rr.listener.Close()
	rr.wg.Wait()
}

// Stop stops all running rules.
// Stop 停止所有正在运行的规则。
func (m *Manager) Stop() {
	m.mu.Lock()
	rules := make([]*runningRule, 0, len(m.rules))
	for _, rr := range m.rules {
		rules = append(rules, rr)
	}
	m.rules = map[string]*runningRule{}
	m.mu.Unlock()
	for _, rr := range rules {
		rr.stop()
	}
}

// TargetStatus is the health snapshot of one load balancing target.
// TargetStatus 表示单个负载均衡节点的健康状态快照。
type TargetStatus struct {
	Addr       string `json:"addr"`
	Healthy    bool   `json:"healthy"`
	Conns      int64  `json:"conns"`
	Fails      int    `json:"fails"`
	TotalFails int64  `json:"totalFails"`
	TotalOKs   int64  `json:"totalOKs"`
	LastError  string `json:"lastError,omitempty"`
}

// Stats is a snapshot of a running rule.
// Stats 表示一条运行中规则的统计快照。
type Stats struct {
	Name          string         `json:"name"`
	Listen        string         `json:"listen"`
	Targets       []string       `json:"targets"`
	TargetStatus  []TargetStatus `json:"targetStatus,omitempty"`
	Strategy      string         `json:"strategy"`
	RateLimitKBps int            `json:"rateLimitKBps"`
	Active        int64          `json:"active"`
	Accepted      int64          `json:"accepted"`
	Rejected      int64          `json:"rejected"`
	Limited       int64          `json:"limited"`
	BytesIn       int64          `json:"bytesIn"`
	BytesOut      int64          `json:"bytesOut"`
}

// Stats returns snapshots for all running rules in the order of cfg.Forwards,
// followed by any extra running rules not in cfg.
// Stats 返回所有运行中规则的快照：先按传入规则的顺序输出，再追加其余未列出的规则。
func (m *Manager) Stats(rules []config.ForwardRule) []Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := map[string]bool{}
	out := make([]Stats, 0, len(m.rules))
	add := func(rr *runningRule) {
		if seen[rr.cfg.Listen] {
			return
		}
		seen[rr.cfg.Listen] = true
		now := time.Now()
		targets := make([]string, 0, len(rr.rule.targets))
		status := make([]TargetStatus, 0, len(rr.rule.targets))
		for _, t := range rr.rule.targets {
			targets = append(targets, t.addr)
			ts := TargetStatus{
				Addr:       t.addr,
				Healthy:    !t.isDown(now),
				Conns:      t.conns.Load(),
				Fails:      int(t.fails.Load()),
				TotalFails: t.totalFails.Load(),
				TotalOKs:   t.totalOKs.Load(),
			}
			if e := t.lastErr.Load(); e != nil {
				ts.LastError = *e
			}
			status = append(status, ts)
		}
		out = append(out, Stats{
			Name:          rr.cfg.Name,
			Listen:        rr.cfg.Listen,
			Targets:       targets,
			TargetStatus:  status,
			Strategy:      rr.rule.Strategy,
			RateLimitKBps: m.effectiveRateFor(rr),
			Active:        rr.active.Load(),
			Accepted:      rr.accepted.Load(),
			Rejected:      rr.rejected.Load(),
			Limited:       rr.limited.Load(),
			BytesIn:       rr.bytesIn.Load(),
			BytesOut:      rr.bytesOut.Load(),
		})
	}
	for _, r := range rules {
		if rr, ok := m.rules[r.Listen]; ok {
			add(rr)
		}
	}
	for _, rr := range m.rules {
		add(rr)
	}
	return out
}

// countingWriter updates live connection byte counters.
// countingWriter 在写入的同时更新活跃连接的实时字节计数。
type countingWriter struct {
	w  io.Writer
	ah *actives.Handle
	in bool
}

// Write 写入数据并按方向累计 in/out 字节计数。
func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if n > 0 && c.ah != nil {
		if c.in {
			c.ah.AddIn(int64(n))
		} else {
			c.ah.AddOut(int64(n))
		}
	}
	return n, err
}

// effectiveRateFor resolves the current limit for a running rule: an explicit
// rule limit wins, otherwise the per-port table, otherwise the rule's snapshot.
// effectiveRateFor 计算规则的当前限速：规则显式配置优先，其次按端口限速表，最后回退到规则快照值。
func (m *Manager) effectiveRateFor(rr *runningRule) int {
	if rr.cfg.RateLimitKBps > 0 {
		return rr.cfg.RateLimitKBps
	}
	if m.portLimit != nil {
		if v := m.portLimit.ForPort(portlimit.Port(rr.cfg.Listen)); v > 0 {
			return v
		}
	}
	return rr.rule.RateLimitKBps
}

// Pipe copies data in both directions with pooled buffers and half-close
// propagation. Returns bytes copied client->upstream and upstream->client.
// Pipe 使用对象池缓冲双向复制数据并传递半关闭；返回 client->upstream 与 upstream->client 的字节数。
func Pipe(client, upstream net.Conn) (in, out int64, err error) {
	return pipeCore(context.Background(), client, upstream, nil, nil)
}

// pipeCore 是双向复制的核心实现，可选地叠加限速与活跃连接统计。
func pipeCore(ctx context.Context, client, upstream net.Conn, lim *ratelimit.Limiter, ah *actives.Handle) (in, out int64, err error) {
	// 从对象池取两块 32KB 缓冲，分别用于两个方向的复制。
	bufA := bufPool.Get().(*[]byte)
	bufB := bufPool.Get().(*[]byte)
	defer bufPool.Put(bufA)
	defer bufPool.Put(bufB)

	var wg sync.WaitGroup
	wg.Add(2)
	var errOnce sync.Once
	var firstErr error
	record := func(e error) {
		errOnce.Do(func() { firstErr = e })
	}
	copyDir := func(dst, src net.Conn, buf []byte, incoming bool) int64 {
		var w io.Writer = dst
		if lim != nil {
			w = ratelimit.NewWriter(ctx, dst, lim)
		}
		if ah != nil {
			w = &countingWriter{w: w, ah: ah, in: incoming}
		}
		n, e := io.CopyBuffer(w, src, buf)
		// 单向复制结束后传播半关闭（CloseWrite），让对端感知 EOF。
		closeWrite(dst)
		if e != nil {
			record(e)
			src.Close()
		}
		return n
	}
	go func() {
		defer wg.Done()
		in = copyDir(upstream, client, *bufA, true)
	}()
	go func() {
		defer wg.Done()
		out = copyDir(client, upstream, *bufB, false)
	}()
	wg.Wait()
	client.Close()
	upstream.Close()
	return in, out, firstErr
}

// closeWrite 在底层连接支持 CloseWrite 时发送 FIN 实现半关闭。
func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// isClosedConnErr 判断错误是否属于连接正常关闭/重置类错误，这类错误不计入访问日志的错误字段。
func isClosedConnErr(err error) bool {
	if err == nil {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "use of closed") || strings.Contains(s, "closed network connection") ||
		strings.Contains(s, "connection reset") || strings.Contains(s, "broken pipe") ||
		errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed)
}

// bufPool 是 32KB 读写缓冲的对象池，供双向复制复用，减少内存分配。
var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}
