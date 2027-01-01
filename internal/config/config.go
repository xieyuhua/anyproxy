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
}

// PortRateLimit binds a per-connection rate limit (KB/s) to a listen port.
// Listen accepts "1080", ":1080", "0.0.0.0:1080" or "127.0.0.1:1080".
type PortRateLimit struct {
	Listen        string `json:"listen"`
	RateLimitKBps int    `json:"rateLimitKBps"`
}

// AdminConfig configures the embedded web management panel.
type AdminConfig struct {
	Listen    string   `json:"listen"`
	Username  string   `json:"username"`
	Password  string   `json:"password"`
	Token     string   `json:"token,omitempty"`
	AllowedIP []string `json:"allowedIP,omitempty"`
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
	return nil
}

// Default returns the default configuration.
func Default() *Config {
	return &Config{
		ProxyURL: ":1080",
		Admin: AdminConfig{
			Listen:   "0.0.0.0:2323",
			Username: "admin",
			Password: "admin",
		},
		AccessLogCapacity: 2000,
		DialTimeoutMs:     5000,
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
	if c.Admin.Username == "" && c.Admin.Password == "" && c.Admin.Token == "" {
		c.Admin.Username = def.Admin.Username
		c.Admin.Password = def.Admin.Password
	}
	// Admin panel must be reachable by everyone.
	if c.Admin.Listen == "" || c.Admin.Listen == "127.0.0.1:8081" {
		c.Admin.Listen = def.Admin.Listen
	}
	if c.AccessLogCapacity <= 0 {
		c.AccessLogCapacity = def.AccessLogCapacity
	}
	if c.DialTimeoutMs <= 0 {
		c.DialTimeoutMs = def.DialTimeoutMs
	}
	for i := range c.Forwards {
		c.Forwards[i].Name = strings.TrimSpace(c.Forwards[i].Name)
		c.Forwards[i].Listen = strings.TrimSpace(c.Forwards[i].Listen)
		c.Forwards[i].Strategy = c.Forwards[i].StrategyOrDefault()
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

// DefaultPath resolves the config file path.
func DefaultPath() string {
	if p := os.Getenv("ANYPROXY_CONFIG"); p != "" {
		return p
	}
	return "config.json"
}

// Load reads the config file. If the file does not exist it returns the
// default config and existed=false.
func Load(path string) (*Config, bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		cfg := Default()
		return cfg, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	cfg := &Config{}
	if err := json.Unmarshal(b, cfg); err != nil {
		return nil, true, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.Normalize()
	return cfg, true, nil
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
