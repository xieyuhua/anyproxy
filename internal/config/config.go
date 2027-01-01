// Package config defines the runtime configuration of anyproxy and its
// JSON persistence.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/wzshiming/anyproxy/internal/auth"
)

// Config is the complete configuration of the proxy, admin panel and
// forwarding rules. It is persisted as JSON.
type Config struct {
	// ProxyURL is the address the proxy listens on. It accepts the same
	// forms as the -a flag, e.g. ":1080" or "user:pass@0.0.0.0:1080".
	ProxyURL string `json:"proxyURL"`

	Admin AdminConfig `json:"admin"`

	Forwards []ForwardRule `json:"forwards"`

	// Whitelist restricts which client IPs/CIDRs may use the proxy and the
	// forwarders. Empty means allow everyone.
	Whitelist []string `json:"whitelist"`
	// Blocked always wins over Whitelist.
	Blocked []string `json:"blocked"`
	// MaxConnsPerIP limits concurrent connections per client IP. 0 = unlimited.
	MaxConnsPerIP int `json:"maxConnsPerIP"`
	// AccessLogCapacity is the number of access log entries kept in memory.
	AccessLogCapacity int `json:"accessLogCapacity"`
	// DialTimeoutMs is the timeout when dialing a forward target.
	DialTimeoutMs int `json:"dialTimeoutMs"`
	// RateLimitKBps limits each connection of the proxy listener and any
	// forward rule without its own limit. 0 = unlimited.
	RateLimitKBps int `json:"rateLimitKBps"`
	// PortRateLimits applies a per-connection rate limit to a specific
	// listen port (proxy or forward). A rule overrides RateLimitKBps for
	// that port; a forward rule's own rateLimitKBps still wins.
	PortRateLimits []PortRateLimit `json:"portRateLimits,omitempty"`
	// PortLimits is the HAProxy-style packet/connection level port limit
	// rules applied through the dedicated iptables chain (Linux).
	PortLimits []PortLimit `json:"portLimits,omitempty"`
	// NTunnel configures the built-in Navicat HTTP tunnel endpoints
	// (/ntunnel_mysql.php, /ntunnel_pgsql.php, /ntunnel_sqlite.php and the
	// anyproxy Oracle extension /ntunnel_ora.php).
	NTunnel NTunnelConfig `json:"ntunnel"`
}

// NTunnelConfig configures the Navicat HTTP tunnel endpoints that let a
// Navicat client reach MySQL / PostgreSQL / SQLite (and, through the
// anyproxy extension endpoint, Oracle) via the admin HTTP listener.
type NTunnelConfig struct {
	// Enabled toggles the tunnel endpoints. Missing enabled means true.
	Enabled *bool `json:"enabled,omitempty"`
	// AllowedHosts restricts which database hosts a tunnel request may
	// connect to. Entries may be IPs, CIDRs, hostnames or "*.suffix"
	// wildcards. Empty means no restriction.
	AllowedHosts []string `json:"allowedHosts,omitempty"`
	// SQLiteDir, when non-empty, restricts Navicat SQLite database files to
	// this directory (server-side path).
	SQLiteDir string `json:"sqliteDir,omitempty"`
	// TimeoutSec is the per-request query timeout in seconds (default 600).
	TimeoutSec int `json:"timeoutSec,omitempty"`
	// ConnectTimeoutSec is the database connect timeout in seconds (default 15).
	ConnectTimeoutSec int `json:"connectTimeoutSec,omitempty"`
}

// IsEnabled reports whether the tunnel endpoints are enabled. Missing
// enabled means true.
func (n NTunnelConfig) IsEnabled() bool {
	return n.Enabled == nil || *n.Enabled
}

// Normalize fills the tunnel defaults and trims the list fields. Negative
// timeouts are left untouched so Validate can reject them.
func (n *NTunnelConfig) Normalize() {
	if n.TimeoutSec == 0 {
		n.TimeoutSec = 600
	}
	if n.ConnectTimeoutSec == 0 {
		n.ConnectTimeoutSec = 15
	}
	n.SQLiteDir = strings.TrimSpace(n.SQLiteDir)
	if len(n.AllowedHosts) > 0 {
		var out []string
		for _, h := range n.AllowedHosts {
			if h = strings.TrimSpace(h); h != "" {
				out = append(out, h)
			}
		}
		n.AllowedHosts = out
	}
}

// Validate checks the tunnel settings.
func (n NTunnelConfig) Validate() error {
	if n.TimeoutSec < 0 {
		return errors.New("ntunnel.timeoutSec must be >= 0")
	}
	if n.ConnectTimeoutSec < 0 {
		return errors.New("ntunnel.connectTimeoutSec must be >= 0")
	}
	for _, p := range n.AllowedHosts {
		if err := validateHostPattern(strings.TrimSpace(p)); err != nil {
			return fmt.Errorf("ntunnel.allowedHosts: %w", err)
		}
	}
	return nil
}

func validateHostPattern(p string) error {
	if p == "" {
		return errors.New("empty host pattern")
	}
	if p == "*" {
		return nil
	}
	if strings.HasPrefix(p, "*.") {
		rest := p[2:]
		if rest == "" || strings.ContainsAny(rest, " \t\r\n/*:") || !validHostname(rest) {
			return fmt.Errorf("invalid host pattern %q", p)
		}
		return nil
	}
	if strings.Contains(p, "/") {
		if _, _, err := net.ParseCIDR(p); err != nil {
			return fmt.Errorf("invalid CIDR %q", p)
		}
		return nil
	}
	if net.ParseIP(p) != nil {
		return nil
	}
	if strings.ContainsAny(p, " \t\r\n/:") || !validHostname(p) {
		return fmt.Errorf("invalid host pattern %q", p)
	}
	return nil
}

func validHostname(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// HostAllowed reports whether a tunnel request may connect to host. An empty
// AllowedHosts list allows every host. Hostnames are matched
// case-insensitively; IPs also match CIDR entries.
func (n NTunnelConfig) HostAllowed(host string) bool {
	if len(n.AllowedHosts) == 0 {
		return true
	}
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "" {
		return false
	}
	ip := net.ParseIP(h)
	lower := strings.ToLower(strings.TrimSuffix(h, "."))
	for _, raw := range n.AllowedHosts {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if p == "*" {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			base := strings.ToLower(strings.TrimSuffix(p[2:], "."))
			if lower == base || strings.HasSuffix(lower, "."+base) {
				return true
			}
			continue
		}
		if ip != nil {
			if strings.Contains(p, "/") {
				if _, nw, err := net.ParseCIDR(p); err == nil && nw.Contains(ip) {
					return true
				}
				continue
			}
			if pip := net.ParseIP(p); pip != nil && pip.Equal(ip) {
				return true
			}
			continue
		}
		if lower == strings.ToLower(strings.TrimSuffix(p, ".")) {
			return true
		}
	}
	return false
}

// CheckSQLitePath verifies that a Navicat SQLite database file path stays
// inside SQLiteDir when configured. Empty SQLiteDir allows every path.
func (n NTunnelConfig) CheckSQLitePath(file string) error {
	dir := strings.TrimSpace(n.SQLiteDir)
	if dir == "" {
		return nil
	}
	if strings.TrimSpace(file) == "" {
		return errors.New("sqlite file path is empty")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("invalid sqliteDir %q: %w", dir, err)
	}
	absFile, err := filepath.Abs(file)
	if err != nil {
		return fmt.Errorf("invalid sqlite file path %q: %w", file, err)
	}
	rel, err := filepath.Rel(absDir, absFile)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("sqlite file %q is outside sqliteDir %q", file, dir)
	}
	return nil
}

// PortRateLimit binds a per-connection rate limit (KB/s) to a listen port.
// Listen accepts "1080", ":1080", "0.0.0.0:1080" or "127.0.0.1:1080".
type PortRateLimit struct {
	Listen        string `json:"listen"`
	RateLimitKBps int    `json:"rateLimitKBps"`
}

// AdminConfig configures the embedded web management panel.
type AdminConfig struct {
	Listen   string `json:"listen"`
	Username string `json:"username"`
	// Password is write-only: accepted on input (API/UI) and hashed into
	// PasswordHash during Normalize; it is never persisted or returned.
	Password string `json:"password,omitempty"`
	// PasswordHash is the persisted bcrypt hash of the admin password.
	PasswordHash string   `json:"passwordHash,omitempty"`
	Token        string   `json:"token,omitempty"`
	AllowedIP    []string `json:"allowedIP,omitempty"`
}

// ForwardRule describes a TCP port forwarder with load balancing.
type ForwardRule struct {
	Name     string   `json:"name"`
	Listen   string   `json:"listen"`
	Targets  []string `json:"targets"`
	Strategy string   `json:"strategy"`
	Enabled  *bool    `json:"enabled,omitempty"`
	// Whitelist restricts this rule to the given IPs/CIDRs in addition to
	// the global whitelist.
	Whitelist []string `json:"whitelist,omitempty"`
	// RateLimitKBps limits each connection of this rule in KB/s. 0 = inherit
	// the global rateLimitKBps.
	RateLimitKBps int `json:"rateLimitKBps,omitempty"`
	// MaxConns caps the concurrent connections accepted by this rule (all
	// clients together). 0 = unlimited; the global maxConnsPerIP still applies.
	MaxConns int `json:"maxConns,omitempty"`
	// HealthCheck enables active TCP probing of the targets. Targets that fail
	// are drained regardless of this flag (passive check).
	HealthCheck bool `json:"healthCheck,omitempty"`
	// CheckIntervalSec is the active probe interval in seconds (default 5).
	CheckIntervalSec int `json:"checkIntervalSec,omitempty"`
	// FailThreshold is the number of consecutive failures before a target is
	// removed (default 2).
	FailThreshold int `json:"failThreshold,omitempty"`
	// FailTimeoutSec is the cooldown in seconds before a removed target is
	// probed again (default 10).
	FailTimeoutSec int `json:"failTimeoutSec,omitempty"`
}

// IsEnabled reports whether the rule should run. Missing enabled means true.
func (r ForwardRule) IsEnabled() bool {
	return r.Enabled == nil || *r.Enabled
}

// BoolPtr is a helper for setting the Enabled field.
func BoolPtr(b bool) *bool { return &b }

// StrategyOrDefault returns the balancing strategy, defaulting to roundrobin.
func (r ForwardRule) StrategyOrDefault() string {
	switch s := strings.ToLower(strings.TrimSpace(r.Strategy)); s {
	case "", "roundrobin", "round-robin", "rr":
		return "roundrobin"
	case "leastconn", "least-conn":
		return "leastconn"
	case "random":
		return "random"
	default:
		return s
	}
}

// Normalize fills the health check defaults of the rule.
func (r *ForwardRule) Normalize() {
	if r.CheckIntervalSec <= 0 {
		r.CheckIntervalSec = 5
	}
	if r.FailThreshold <= 0 {
		r.FailThreshold = 2
	}
	if r.FailTimeoutSec <= 0 {
		r.FailTimeoutSec = 10
	}
}

// Validate checks the rule for basic correctness.
func (r ForwardRule) Validate() error {
	if strings.TrimSpace(r.Listen) == "" {
		return errors.New("listen address is required")
	}
	if _, _, err := net.SplitHostPort(r.Listen); err != nil {
		return fmt.Errorf("invalid listen address %q: %w", r.Listen, err)
	}
	if len(r.Targets) == 0 {
		return errors.New("at least one target is required")
	}
	for _, t := range r.Targets {
		host, port, err := net.SplitHostPort(strings.TrimSpace(t))
		if err != nil || host == "" || port == "" {
			return fmt.Errorf("invalid target %q", t)
		}
	}
	switch r.StrategyOrDefault() {
	case "roundrobin", "leastconn", "random":
	default:
		return fmt.Errorf("unsupported strategy %q", r.Strategy)
	}
	if r.RateLimitKBps < 0 {
		return errors.New("rateLimitKBps must be >= 0")
	}
	if r.MaxConns < 0 {
		return errors.New("maxConns must be >= 0")
	}
	if r.CheckIntervalSec < 0 || r.FailThreshold < 0 || r.FailTimeoutSec < 0 {
		return errors.New("health check settings must be >= 0")
	}
	return nil
}

// ParseListenPort extracts the port and host from a listen specification.
// Host is empty for ":1080"/"1080" forms.
func ParseListenPort(listen string) (host, port string, err error) {
	s := strings.TrimSpace(listen)
	if s == "" {
		return "", "", errors.New("listen port is required")
	}
	if !strings.Contains(s, ":") {
		s = ":" + s
	}
	host, port, err = net.SplitHostPort(s)
	if err != nil {
		return "", "", fmt.Errorf("invalid listen %q: %w", listen, err)
	}
	if port == "" {
		return "", "", fmt.Errorf("missing port in %q", listen)
	}
	n, err := net.LookupPort("tcp", port)
	if err != nil {
		return "", "", fmt.Errorf("invalid port %q in %q", port, listen)
	}
	return host, fmt.Sprintf("%d", n), nil
}

// Validate checks the per-port rate limit rules.
func (c *Config) Validate() error {
	if c.RateLimitKBps < 0 || c.MaxConnsPerIP < 0 {
		return errors.New("rateLimitKBps and maxConnsPerIP must be >= 0")
	}
	for i, r := range c.PortRateLimits {
		if _, _, err := ParseListenPort(r.Listen); err != nil {
			return fmt.Errorf("portRateLimits[%d]: %w", i, err)
		}
		if r.RateLimitKBps < 0 {
			return fmt.Errorf("portRateLimits[%d]: rateLimitKBps must be >= 0", i)
		}
	}
	if err := c.NTunnel.Validate(); err != nil {
		return err
	}
	if err := ValidatePortLimits(c.PortLimits); err != nil {
		return err
	}
	return nil
}

// Default returns the default configuration.
func Default() *Config {
	return &Config{
		ProxyURL: ":1080",
		Admin: AdminConfig{
			Listen:   "0.0.0.0:2323",
			Username: "admin",
		},
		AccessLogCapacity: 2000,
		DialTimeoutMs:     5000,
		NTunnel:           NTunnelConfig{TimeoutSec: 600, ConnectTimeoutSec: 15},
	}
}

// Normalize fills unset fields with defaults.
func (c *Config) Normalize() {
	def := Default()
	if strings.TrimSpace(c.ProxyURL) == "" {
		c.ProxyURL = def.ProxyURL
	}
	if strings.TrimSpace(c.Admin.Listen) == "" {
		c.Admin.Listen = def.Admin.Listen
	}
	// Admin panel must be reachable by everyone.
	if c.Admin.Listen == "" || c.Admin.Listen == "127.0.0.1:8081" {
		c.Admin.Listen = def.Admin.Listen
	}
	if c.Admin.Username == "" && c.Admin.Password == "" && c.Admin.PasswordHash == "" && c.Admin.Token == "" {
		c.Admin.Username = def.Admin.Username
	}
	// Hash a plaintext password on input; keep an existing hash untouched.
	if c.Admin.Password != "" {
		if h, err := auth.Hash(c.Admin.Password); err == nil {
			c.Admin.PasswordHash = h
		}
		c.Admin.Password = ""
	}
	if c.Admin.PasswordHash == "" && c.Admin.Token == "" {
		c.Admin.PasswordHash = defaultAdminHash()
	}
	if c.AccessLogCapacity <= 0 {
		c.AccessLogCapacity = def.AccessLogCapacity
	}
	if c.DialTimeoutMs <= 0 {
		c.DialTimeoutMs = def.DialTimeoutMs
	}
	c.NTunnel.Normalize()
	for i := range c.Forwards {
		c.Forwards[i].Name = strings.TrimSpace(c.Forwards[i].Name)
		c.Forwards[i].Listen = strings.TrimSpace(c.Forwards[i].Listen)
		c.Forwards[i].Strategy = c.Forwards[i].StrategyOrDefault()
		c.Forwards[i].Normalize()
	}
	for i := range c.PortRateLimits {
		c.PortRateLimits[i].Listen = strings.TrimSpace(c.PortRateLimits[i].Listen)
	}
	for i := range c.PortLimits {
		NormalizePortLimit(&c.PortLimits[i])
	}
	// Drop duplicate port rules, keeping the last one.
	if len(c.PortRateLimits) > 1 {
		seen := map[string]int{}
		var out []PortRateLimit
		for i := len(c.PortRateLimits) - 1; i >= 0; i-- {
			key := c.PortRateLimits[i].Listen
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = i
			out = append(out, c.PortRateLimits[i])
		}
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
		c.PortRateLimits = out
	}
}

var (
	defaultHashOnce sync.Once
	defaultHashVal  string
)

// defaultAdminHash returns the bcrypt hash of the default "admin" password,
// computed once lazily.
func defaultAdminHash() string {
	defaultHashOnce.Do(func() {
		h, err := auth.Hash("admin")
		if err == nil {
			defaultHashVal = h
		}
	})
	return defaultHashVal
}

// Sanitized returns a copy safe to expose to API clients: plaintext password
// and hash are cleared.
func (c *Config) Sanitized() *Config {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Admin.Password = ""
	cp.Admin.PasswordHash = ""
	cp.Forwards = append([]ForwardRule(nil), c.Forwards...)
	cp.Whitelist = append([]string(nil), c.Whitelist...)
	cp.Blocked = append([]string(nil), c.Blocked...)
	cp.PortRateLimits = append([]PortRateLimit(nil), c.PortRateLimits...)
	cp.PortLimits = append([]PortLimit(nil), c.PortLimits...)
	cp.NTunnel.AllowedHosts = append([]string(nil), c.NTunnel.AllowedHosts...)
	return &cp
}

// DefaultPath resolves the config file path.
func DefaultPath() string {
	if p := os.Getenv("ANYPROXY_CONFIG"); p != "" {
		return p
	}
	return "config.json"
}

// Load reads the config file. If the file does not exist it returns the
// default config and existed=false. needsRewrite reports that the file on
// disk still carries a plaintext admin password and should be saved again
// (hashed) by the caller.
func Load(path string) (cfg *Config, existed, needsRewrite bool, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), false, false, nil
	}
	if err != nil {
		return nil, false, false, err
	}
	cfg = &Config{}
	if err := json.Unmarshal(b, cfg); err != nil {
		return nil, true, false, fmt.Errorf("parse config %s: %w", path, err)
	}
	needsRewrite = cfg.Admin.Password != ""
	cfg.Normalize()
	return cfg, true, needsRewrite, nil
}

// Save writes the config atomically with indentation.
func Save(path string, cfg *Config) error {
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".anyproxy-config-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		// Windows does not overwrite on rename; fall back to a direct write.
		if werr := os.WriteFile(path, b, 0o600); werr != nil {
			os.Remove(tmpName)
			return err
		}
		os.Remove(tmpName)
	}
	return nil
}

// PortLimit 描述一条基于 iptables 的端口限流规则（与 HAProxy 管理台同一模型）。
// Mode: rate（全局限速）| hashlimit（按源 IP 限速）| connlimit（按源 IP 并发连接数）。
// Action: drop | reject，超出限制时的动作。
type PortLimit struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Protocol  string `json:"protocol"` // tcp | udp
	Port      int    `json:"port"`
	Mode      string `json:"mode"`
	Rate      int    `json:"rate,omitempty"`      // 每秒允许的包数（rate / hashlimit）
	Burst     int    `json:"burst,omitempty"`     // 突发包数（rate / hashlimit），0 表示默认 2×rate
	ConnLimit int    `json:"connLimit,omitempty"` // 每源 IP 最大并发连接数（connlimit）
	Action    string `json:"action"`              // drop | reject
	Enabled   bool   `json:"enabled"`
}

// NormalizePortLimit 补齐默认值。
func NormalizePortLimit(r *PortLimit) {
	r.Name = strings.TrimSpace(r.Name)
	r.Protocol = strings.ToLower(strings.TrimSpace(r.Protocol))
	if r.Protocol == "" {
		r.Protocol = "tcp"
	}
	r.Mode = strings.ToLower(strings.TrimSpace(r.Mode))
	if r.Mode == "" {
		r.Mode = "rate"
	}
	r.Action = strings.ToLower(strings.TrimSpace(r.Action))
	if r.Action == "" {
		r.Action = "drop"
	}
}

// ValidatePortLimits 校验限流规则集合（与 HAProxy 项目规则一致）。
func ValidatePortLimits(list []PortLimit) error {
	seen := make(map[string]string)
	for i := range list {
		r := &list[i]
		NormalizePortLimit(r)
		label := r.Name
		if label == "" {
			label = fmt.Sprintf("第 %d 条", i+1)
		}
		for _, ch := range r.Name {
			if ch < 0x20 || ch == 0x7f {
				return errors.New("规则名称不能包含换行或控制字符")
			}
		}
		if r.Port < 1 || r.Port > 65535 {
			return fmt.Errorf("规则「%s」端口不合法 (1-65535)", label)
		}
		if r.Protocol != "tcp" && r.Protocol != "udp" {
			return fmt.Errorf("规则「%s」协议只能是 tcp 或 udp", label)
		}
		switch r.Mode {
		case "rate", "hashlimit":
			if r.Rate < 1 || r.Rate > 1000000 {
				return fmt.Errorf("规则「%s」限速值需在 1-1000000 包/秒之间", label)
			}
			if r.Burst < 0 || r.Burst > 1000000 {
				return fmt.Errorf("规则「%s」突发值需在 0-1000000 之间", label)
			}
		case "connlimit":
			if r.ConnLimit < 1 || r.ConnLimit > 1000000 {
				return fmt.Errorf("规则「%s」并发连接数需在 1-1000000 之间", label)
			}
		default:
			return fmt.Errorf("规则「%s」限流方式不合法", label)
		}
		if r.Action != "drop" && r.Action != "reject" {
			return fmt.Errorf("规则「%s」动作只能是 drop 或 reject", label)
		}
		key := fmt.Sprintf("%s:%d", r.Protocol, r.Port)
		if other, ok := seen[key]; ok {
			return fmt.Errorf("规则「%s」与「%s」重复：同一端口同一协议只能配置一条限流规则", label, other)
		}
		seen[key] = label
	}
	return nil
}

// SplitProxyURL splits "user:pass@host:port" (or a scheme-qualified form)
// into listen address and optional credentials.
func SplitProxyURL(raw string) (listen, user, pass string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", ""
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		cred := s[:i]
		s = s[i+1:]
		if j := strings.Index(cred, ":"); j >= 0 {
			user, pass = cred[:j], cred[j+1:]
		} else {
			user = cred
		}
	}
	return s, user, pass
}

// BuildProxyURL assembles "user:pass@listen" (empty parts omitted) and
// escapes credentials for URL syntax.
func BuildProxyURL(listen, user, pass string) string {
	listen = strings.TrimSpace(listen)
	user = strings.TrimSpace(user)
	if user == "" && pass == "" {
		return listen
	}
	var cred string
	if user == "" {
		cred = url.PathEscape(pass)
	} else if pass == "" {
		cred = url.PathEscape(user)
	} else {
		cred = url.PathEscape(user) + ":" + url.PathEscape(pass)
	}
	if listen == "" {
		return cred
	}
	return cred + "@" + listen
}
