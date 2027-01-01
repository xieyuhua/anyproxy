// Package forward implements a high performance TCP port forwarder with
// per-rule whitelists and load balancing strategies.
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
	"github.com/wzshiming/anyproxy/internal/portlimit"
	"github.com/wzshiming/anyproxy/internal/ratelimit"
)

// IPMatcher matches client IPs against allow/deny lists of IPs and CIDRs.
type IPMatcher struct {
	allow []*net.IPNet
	deny  []*net.IPNet
}

// NewIPMatcher parses the lists. Invalid entries are returned as errors.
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

// target is one load balancing endpoint.
type target struct {
	addr  string
	conns atomic.Int64
	fails atomic.Int64
}

// Rule is a compiled forward rule.
type Rule struct {
	Name          string
	Listen        string
	Strategy      string
	Matcher       *IPMatcher
	RateLimitKBps int
	targets       []*target
	rr            atomic.Uint64
}

// Manager owns all running forwarders and the shared access log/matcher.
type Manager struct {
	dialTimeout time.Duration
	matcher     *IPMatcher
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
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	active   atomic.Int64
	total    atomic.Int64
	bytesIn  atomic.Int64
	bytesOut atomic.Int64
	accepted atomic.Int64
	rejected atomic.Int64
}

// NewManager creates a forward manager.
func NewManager(matcher *IPMatcher, lg *accesslog.Log, logger *log.Logger, dialTimeout time.Duration) *Manager {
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
		actives:     actives.New(),
		portLimit:   portlimit.New(0, nil),
		logger:      logger,
		rules:       map[string]*runningRule{},
	}
}

// SetActives sets the tracker used to expose live connections.
func (m *Manager) SetActives(t *actives.Tracker) {
	m.mu.Lock()
	m.actives = t
	m.mu.Unlock()
}

// ActiveConns returns snapshots of live forward connections.
func (m *Manager) ActiveConns() []actives.Conn {
	m.mu.Lock()
	t := m.actives
	m.mu.Unlock()
	if t == nil {
		return nil
	}
	return t.List()
}

// SetGlobalMatcher replaces the global IP matcher at runtime.
func (m *Manager) SetGlobalMatcher(matcher *IPMatcher) {
	m.mu.Lock()
	m.matcher = matcher
	m.mu.Unlock()
}

// SetGlobalRateLimitKBps sets the per-connection rate limit inherited by
// rules without their own limit.
func (m *Manager) SetGlobalRateLimitKBps(kbps int) {
	m.mu.Lock()
	m.globalRateKBps = kbps
	m.mu.Unlock()
}

// SetPortRateLimits installs the per-port limit table. It takes effect for
// new connections without restarting rules.
func (m *Manager) SetPortRateLimits(t *portlimit.Table) {
	m.mu.Lock()
	m.portLimit = t
	m.mu.Unlock()
}

func (m *Manager) rateGen() uint64 {
	m.mu.Lock()
	t := m.portLimit
	m.mu.Unlock()
	return t.Gen()
}

func (m *Manager) globalRateLimitKBps() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.globalRateKBps
}

// StartRule validates and starts a single rule. If a rule with the same
// listen address already runs, it is replaced.
func (m *Manager) StartRule(rc config.ForwardRule) error {
	if err := rc.Validate(); err != nil {
		return err
	}
	if !rc.IsEnabled() {
		return nil
	}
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
	return nil
}

// Apply reconciles the running rules with the given configuration. Rules
// that are removed or disabled are stopped; new or changed rules are
// (re)started. Returns an error if any enabled rule fails to start, while
// still applying all others.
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

func rulesEqual(a, b config.ForwardRule) bool {
	if a.Name != b.Name || a.StrategyOrDefault() != b.StrategyOrDefault() || a.RateLimitKBps != b.RateLimitKBps {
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

func compileRule(rc config.ForwardRule, globalRateKBps int, portLimits *portlimit.Table) (*Rule, error) {
	matcher, err := NewIPMatcher(rc.Whitelist, nil)
	if err != nil {
		return nil, err
	}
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
	}
	for _, t := range rc.Targets {
		r.targets = append(r.targets, &target{addr: strings.TrimSpace(t)})
	}
	return r, nil
}

func (m *Manager) acceptLoop(ctx context.Context, rr *runningRule) {
	defer rr.wg.Done()
	for {
		conn, err := rr.listener.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			m.logger.Printf("forward %s: accept: %v", rr.cfg.Listen, err)
			continue
		}
		go m.handleConn(ctx, rr, conn)
	}
}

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
	ip := RemoteIP(client.RemoteAddr())
	m.mu.Lock()
	global := m.matcher
	m.mu.Unlock()
	if !global.Allowed(ip) || !rr.rule.Matcher.Allowed(ip) {
		rr.rejected.Add(1)
		entry.Action = "deny"
		entry.Error = "not in whitelist"
		entry.Duration = float64(time.Since(start).Microseconds()) / 1000
		client.Close()
		if m.log != nil {
			m.log.Add(entry)
		}
		return
	}
	t := rr.rule.pick(rr.cfg.Listen)
	if t == nil {
		rr.rejected.Add(1)
		entry.Action = "error"
		entry.Error = "no target"
		entry.Duration = float64(time.Since(start).Microseconds()) / 1000
		client.Close()
		if m.log != nil {
			m.log.Add(entry)
		}
		return
	}
	entry.Target = t.addr
	rr.active.Add(1)
	t.conns.Add(1)
	defer func() {
		rr.active.Add(-1)
		t.conns.Add(-1)
	}()

	dialer := &net.Dialer{Timeout: m.dialTimeout}
	upstream, err := dialer.DialContext(ctx, "tcp", t.addr)
	if err != nil {
		t.fails.Add(1)
		rr.rejected.Add(1)
		entry.Action = "error"
		entry.Error = err.Error()
		entry.Duration = float64(time.Since(start).Microseconds()) / 1000
		client.Close()
		if m.log != nil {
			m.log.Add(entry)
		}
		return
	}
	entry.Action = "allow"

	m.mu.Lock()
	tracker := m.actives
	m.mu.Unlock()
	ah := tracker.Add(actives.Conn{
		Kind:   "forward",
		Proto:  "tcp",
		Remote: remote,
		Listen: rr.cfg.Listen,
		Target: t.addr,
		Rule:   rr.cfg.Name,
	})
	defer ah.Close()

	limiter := ratelimit.New(int64(rr.rule.RateLimitKBps) * 1024)
	in, out, err := pipeCore(ctx, client, upstream, limiter, ah)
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

// pick selects a target according to the strategy.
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
		best := r.targets[0]
		bestConns := best.conns.Load()
		for _, t := range r.targets[1:] {
			if c := t.conns.Load(); c < bestConns {
				best, bestConns = t, c
			}
		}
		return best
	case "random":
		// Deterministic fallback when no RNG needed; use math/rand.
		return r.targets[rand.Intn(n)]
	default: // roundrobin
		idx := r.rr.Add(1) - 1
		return r.targets[idx%uint64(n)]
	}
}

func (rr *runningRule) stop() {
	rr.cancel()
	rr.listener.Close()
	rr.wg.Wait()
}

// Stop stops all running rules.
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

// Stats is a snapshot of a running rule.
type Stats struct {
	Name          string   `json:"name"`
	Listen        string   `json:"listen"`
	Targets       []string `json:"targets"`
	Strategy      string   `json:"strategy"`
	RateLimitKBps int      `json:"rateLimitKBps"`
	Active        int64    `json:"active"`
	Accepted      int64    `json:"accepted"`
	Rejected      int64    `json:"rejected"`
	BytesIn       int64    `json:"bytesIn"`
	BytesOut      int64    `json:"bytesOut"`
}

// Stats returns snapshots for all running rules in the order of cfg.Forwards,
// followed by any extra running rules not in cfg.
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
		targets := make([]string, 0, len(rr.rule.targets))
		for _, t := range rr.rule.targets {
			targets = append(targets, t.addr)
		}
		out = append(out, Stats{
			Name:          rr.cfg.Name,
			Listen:        rr.cfg.Listen,
			Targets:       targets,
			Strategy:      rr.rule.Strategy,
			RateLimitKBps: m.effectiveRateFor(rr),
			Active:        rr.active.Load(),
			Accepted:      rr.accepted.Load(),
			Rejected:      rr.rejected.Load(),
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
type countingWriter struct {
	w  io.Writer
	ah *actives.Handle
	in bool
}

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
func Pipe(client, upstream net.Conn) (in, out int64, err error) {
	return pipeCore(context.Background(), client, upstream, nil, nil)
}

func pipeCore(ctx context.Context, client, upstream net.Conn, lim *ratelimit.Limiter, ah *actives.Handle) (in, out int64, err error) {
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
			w = &limitedWriter{ctx: ctx, w: dst, lim: lim}
		}
		if ah != nil {
			w = &countingWriter{w: w, ah: ah, in: incoming}
		}
		n, e := io.CopyBuffer(w, src, buf)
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

// limitedWriter throttles writes to the given rate.
type limitedWriter struct {
	ctx context.Context
	w   io.Writer
	lim *ratelimit.Limiter
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if err := w.lim.Wait(w.ctx, int64(len(p))); err != nil {
		return 0, err
	}
	return w.w.Write(p)
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func isClosedConnErr(err error) bool {
	if err == nil {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "use of closed") || strings.Contains(s, "closed network connection") ||
		strings.Contains(s, "connection reset") || strings.Contains(s, "broken pipe") ||
		errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed)
}

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}
