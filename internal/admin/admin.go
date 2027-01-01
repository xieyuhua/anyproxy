// Package admin implements the embedded web management panel and its REST
// API: configuration, forwarding rules, access logs, whitelist and
// iptables control.
package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/wzshiming/anyproxy/internal/accesslog"
	"github.com/wzshiming/anyproxy/internal/actives"
	"github.com/wzshiming/anyproxy/internal/auth"
	"github.com/wzshiming/anyproxy/internal/config"
	"github.com/wzshiming/anyproxy/pkg/forward"
	"github.com/wzshiming/anyproxy/pkg/guard"
	"github.com/wzshiming/anyproxy/pkg/iptables"
	"github.com/wzshiming/anyproxy/pkg/ntunnel"
	"github.com/wzshiming/anyproxy/pkg/portlimit"
)

// Server is the admin HTTP server.
type Server struct {
	mu         sync.Mutex
	cfg        *config.Config
	cfgPath    string
	forwards   *forward.Manager
	logs       *accesslog.Log
	guard      *guard.Guard
	actives    *actives.Tracker
	portLimits *portlimit.Table
	logger     *log.Logger
	started    time.Time
	server     *http.Server

	sessionsMu sync.Mutex
	sessions   map[string]time.Time
	throttle   *auth.Throttle
}

// Options configures the admin server.
type Options struct {
	Config     *config.Config
	ConfigPath string
	Forwards   *forward.Manager
	Logs       *accesslog.Log
	Guard      *guard.Guard
	Actives    *actives.Tracker
	PortLimits *portlimit.Table
	Logger     *log.Logger
}

// New creates the admin server. Call Run or ListenAndServe to start it.
func New(opts Options) *Server {
	if opts.Logger == nil {
		opts.Logger = log.New(log.Writer(), "[admin] ", log.LstdFlags)
	}
	if opts.Config != nil {
		// Hash a plaintext password supplied by embedders.
		c := *opts.Config
		if c.Admin.Password != "" {
			c.Normalize()
			opts.Config = &c
		}
	}
	return &Server{
		cfg:        opts.Config,
		cfgPath:    opts.ConfigPath,
		forwards:   opts.Forwards,
		logs:       opts.Logs,
		guard:      opts.Guard,
		actives:    opts.Actives,
		portLimits: opts.PortLimits,
		logger:     opts.Logger,
		started:    time.Now(),
		sessions:   map[string]time.Time{},
		throttle:   auth.NewThrottle(5, time.Minute),
	}
}

// Run starts the admin listener until ctx is cancelled or the server is shut
// down through Shutdown.
func (s *Server) Run(ctx context.Context) error {
	addr := s.Config().Admin.Listen
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Serve serves on the given listener.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	mux := http.NewServeMux()
	s.routes(mux)
	srv := &http.Server{
		Handler:           s.handler(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute,
		WriteTimeout:      30 * time.Minute,
		IdleTimeout:       120 * time.Second,
	}
	s.mu.Lock()
	s.server = srv
	s.mu.Unlock()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown stops the admin server.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	srv := s.server
	s.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

// Config returns a deep copy of the current config.
func (s *Server) Config() *config.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneConfig(s.cfg)
}

// cloneConfig returns a deep copy of cfg so callers cannot mutate the
// server's live configuration through shared slices.
func cloneConfig(src *config.Config) *config.Config {
	c := *src
	c.Forwards = make([]config.ForwardRule, len(src.Forwards))
	for i, r := range src.Forwards {
		c.Forwards[i] = r
		c.Forwards[i].Targets = append([]string(nil), r.Targets...)
		c.Forwards[i].Whitelist = append([]string(nil), r.Whitelist...)
		if r.Enabled != nil {
			b := *r.Enabled
			c.Forwards[i].Enabled = &b
		}
	}
	c.Whitelist = append([]string(nil), src.Whitelist...)
	c.Blocked = append([]string(nil), src.Blocked...)
	c.PortRateLimits = append([]config.PortRateLimit(nil), src.PortRateLimits...)
	c.PortLimits = append([]config.PortLimit(nil), src.PortLimits...)
	c.NTunnel.AllowedHosts = append([]string(nil), src.NTunnel.AllowedHosts...)
	if src.NTunnel.Enabled != nil {
		b := *src.NTunnel.Enabled
		c.NTunnel.Enabled = &b
	}
	c.Admin.AllowedIP = append([]string(nil), src.Admin.AllowedIP...)
	return &c
}

// UpdateConfig replaces and persists the config, then applies forwarding
// rules and the whitelist guard. Listener changes (proxy/admin addresses)
// take effect after restart and are reported in RestartRequired.
func (s *Server) UpdateConfig(newCfg *config.Config) (restartRequired bool, err error) {
	newCfg.Normalize()
	for _, r := range newCfg.Forwards {
		if err := r.Validate(); err != nil {
			return false, fmt.Errorf("rule %q: %w", r.Name, err)
		}
	}
	if err := newCfg.Validate(); err != nil {
		return false, err
	}
	if _, err := forward.NewIPMatcher(newCfg.Whitelist, newCfg.Blocked); err != nil {
		return false, err
	}
	s.mu.Lock()
	old := s.cfg
	s.cfg = newCfg
	s.mu.Unlock()

	if err := s.applyLocked(); err != nil {
		// Roll back config state on apply failure.
		s.mu.Lock()
		s.cfg = old
		s.mu.Unlock()
		return false, err
	}
	if err := config.Save(s.cfgPath, newCfg); err != nil {
		// Persisting failed: roll back the live configuration and re-apply the
		// previous one so memory and disk stay consistent.
		s.mu.Lock()
		s.cfg = old
		s.mu.Unlock()
		_ = s.applyLocked()
		return false, err
	}
	_, oldProxyUser, oldProxyPass := config.SplitProxyURL(old.ProxyURL)
	_, newProxyUser, newProxyPass := config.SplitProxyURL(newCfg.ProxyURL)
	credChanged := old.Admin.Username != newCfg.Admin.Username || old.Admin.PasswordHash != newCfg.Admin.PasswordHash
	restartRequired = old.ProxyURL != newCfg.ProxyURL || old.Admin.Listen != newCfg.Admin.Listen ||
		credChanged || oldProxyUser != newProxyUser || oldProxyPass != newProxyPass
	// Invalidate existing sessions when credentials change.
	if credChanged {
		s.sessionsMu.Lock()
		s.sessions = map[string]time.Time{}
		s.sessionsMu.Unlock()
	}
	return restartRequired, nil
}

// applyLocked applies forwards and whitelist from the current config.
func (s *Server) applyLocked() error {
	cfg := s.Config()
	if s.forwards != nil {
		if m, err := forward.NewIPMatcher(cfg.Whitelist, cfg.Blocked); err == nil {
			s.forwards.SetGlobalMatcher(m)
		}
		s.forwards.SetGlobalRateLimitKBps(cfg.RateLimitKBps)
		if s.portLimits != nil {
			s.portLimits.Set(cfg.RateLimitKBps, cfg.PortRateLimits)
			s.forwards.SetPortRateLimits(s.portLimits)
		} else {
			s.forwards.SetPortRateLimits(portlimit.New(cfg.RateLimitKBps, cfg.PortRateLimits))
		}
		if err := s.forwards.Apply(cfg.Forwards); err != nil {
			return err
		}
		if s.guard != nil {
			s.forwards.SetLimiter(s.guard)
		}
	}
	if s.guard != nil {
		if err := s.guard.Update(cfg.Whitelist, cfg.Blocked, cfg.MaxConnsPerIP); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) routes(mux *http.ServeMux) {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	fileServer := http.FileServer(http.FS(sub))

	mux.HandleFunc("/api/login", s.handleLogin)
	mux.HandleFunc("/api/logout", s.handleLogout)
	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/api/metrics", s.handleMetrics)
	mux.HandleFunc("/api/config", s.handleConfig)
	mux.HandleFunc("/api/forwards", s.handleForwards)
	mux.HandleFunc("/api/forwards/", s.handleForwardItem)
	mux.HandleFunc("/api/logs", s.handleLogs)
	mux.HandleFunc("/api/iptables", s.handleIptables)
	mux.HandleFunc("/api/iptables/apply", s.handleIptablesApply)
	mux.HandleFunc("/api/iptables/reset", s.handleIptablesReset)
	mux.HandleFunc("/api/iptables/block", s.handleIptablesBlock)
	mux.HandleFunc("/api/iptables/unblock", s.handleIptablesUnblock)
	mux.HandleFunc("/api/iptables/clear", s.handleIptablesClear)
	mux.HandleFunc("/api/portlimits", s.handlePortLimits)
	mux.HandleFunc("/api/portlimits/preview", s.handlePortLimitsPreview)
	mux.HandleFunc("/api/portlimits/apply", s.handlePortLimitsApply)
	mux.HandleFunc("/api/portlimits/active", s.handlePortLimitsActive)

	tunnelOpts := ntunnel.Options{
		Config: func() *config.NTunnelConfig {
			cfg := s.Config()
			return &cfg.NTunnel
		},
		Logger: s.logger,
	}
	mux.Handle("/ntunnel_mysql.php", ntunnel.NewHTTPHandler(ntunnel.MySQL, tunnelOpts))
	mux.Handle("/ntunnel_pgsql.php", ntunnel.NewHTTPHandler(ntunnel.Pgsql, tunnelOpts))
	mux.Handle("/ntunnel_sqlite.php", ntunnel.NewHTTPHandler(ntunnel.SQLite, tunnelOpts))
	// Oracle is an anyproxy extension (Navicat has no Oracle HTTP tunnel).
	mux.Handle("/ntunnel_ora.php", ntunnel.NewHTTPHandler(ntunnel.Oracle, tunnelOpts))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			index, err := fs.ReadFile(sub, "index.html")
			if err != nil {
				http.Error(w, "index not found", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(index)
			return
		}
		fileServer.ServeHTTP(w, r)
	})
}

// handler builds the full HTTP handler chain (security headers + auth).
func (s *Server) handler(mux http.Handler) http.Handler {
	return securityHeaders(s.authMiddleware(mux))
}

// securityHeaders adds conservative browser hardening headers.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'")
		next.ServeHTTP(w, r)
	})
}

// authMiddleware enforces allowed IPs and session/auth credentials for API
// calls. The index page and static assets are public so the login form can
// load.
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := s.Config()
		ip := clientIP(r)
		if len(cfg.Admin.AllowedIP) > 0 {
			m, err := forward.NewIPMatcher(cfg.Admin.AllowedIP, nil)
			if err == nil && !m.Allowed(ip) {
				writeError(w, http.StatusForbidden, "admin access denied for this IP")
				return
			}
		}

		path := r.URL.Path
		if path == "/" || path == "/index.html" || strings.HasPrefix(path, "/assets/") ||
			path == "/favicon.ico" || path == "/api/login" || path == "/api/logout" {
			next.ServeHTTP(w, r)
			return
		}
		if !s.authorized(r, cfg) {
			if strings.HasPrefix(path, "/ntunnel_") {
				// Navicat's HTTP tunnel asks for credentials via Basic auth.
				w.Header().Set("WWW-Authenticate", `Basic realm="anyproxy"`)
			}
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authorized(r *http.Request, cfg *config.Config) bool {
	// Bearer/static token.
	token := cfg.Admin.Token
	if token == "" {
		token = s.staticToken()
	}
	if h := r.Header.Get("Authorization"); h != "" {
		if strings.HasPrefix(h, "Bearer ") {
			if subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(h, "Bearer ")), []byte(token)) == 1 {
				return true
			}
		} else if u, p, ok := r.BasicAuth(); ok {
			if u == cfg.Admin.Username && auth.Check(cfg.Admin.PasswordHash, p) {
				return true
			}
		}
	}
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.sessionsMu.Lock()
		exp, ok := s.sessions[c.Value]
		s.sessionsMu.Unlock()
		if ok && time.Now().Before(exp) {
			return true
		}
	}
	return false
}

const sessionCookie = "anyproxy_session"

var staticTokenValue = randomHex(16)

func (s *Server) staticToken() string { return staticTokenValue }

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	key := clientIP(r).String()
	if s.throttle.Blocked(key) {
		writeError(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	cfg := s.Config()
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if req.Username != cfg.Admin.Username || !auth.Check(cfg.Admin.PasswordHash, req.Password) {
		s.throttle.Fail(key)
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	s.throttle.Reset(key)
	tok := randomHex(24)
	s.sessionsMu.Lock()
	s.sweepSessionsLocked()
	s.sessions[tok] = time.Now().Add(24 * time.Hour)
	s.sessionsMu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	})
	writeJSON(w, map[string]any{"ok": true})
}

// sweepSessionsLocked removes expired sessions; caller holds sessionsMu.
func (s *Server) sweepSessionsLocked() {
	now := time.Now()
	for tok, exp := range s.sessions {
		if now.After(exp) {
			delete(s.sessions, tok)
		}
	}
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.sessionsMu.Lock()
		delete(s.sessions, c.Value)
		s.sessionsMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	cfg := s.Config()
	stats := []forward.Stats{}
	if s.forwards != nil {
		stats = s.forwards.Stats(cfg.Forwards)
	}
	active := 0
	if s.guard != nil {
		active = s.guard.Active()
	}
	iptAvail := iptables.Available()
	live := []actives.Conn{}
	if s.actives != nil {
		live = s.actives.List()
	}
	writeJSON(w, map[string]any{
		"config":         cfg.Sanitized(),
		"forwardStats":   stats,
		"activeList":     live,
		"portMap":        s.portMappings(cfg),
		"accessLogTotal": s.logTotal(),
		"activeConns":    active,
		"iptablesAvail":  iptAvail,
		"goos":           runtimeGOOS(),
		"uptimeSeconds":  int(time.Since(s.started).Seconds()),
		"listenPorts":    listenPorts(cfg),
	})
}

// handleMetrics exposes runtime counters in Prometheus text exposition
// format (version 0.0.4) for scraping.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	cfg := s.Config()
	var b strings.Builder
	// header declares a metric family once (bare name) before its samples.
	header := func(name, typ, help string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
	}
	sample := func(format string, args ...any) {
		fmt.Fprintf(&b, format+"\n", args...)
	}
	header("anyproxy_uptime_seconds", "gauge", "Seconds since the admin server started.")
	sample("anyproxy_uptime_seconds %d", int64(time.Since(s.started).Seconds()))
	header("anyproxy_active_connections", "gauge", "Proxy connections currently tracked by the guard.")
	active := 0
	if s.guard != nil {
		active = s.guard.Active()
	}
	sample("anyproxy_active_connections %d", active)
	header("anyproxy_access_log_total", "counter", "Access log entries recorded since start.")
	sample("anyproxy_access_log_total %d", s.logTotal())
	if s.logs != nil {
		header("anyproxy_access_log_entries", "gauge", "Access log entries kept in memory by action.")
		for _, action := range []string{"allow", "deny", "error"} {
			sample("anyproxy_access_log_entries{action=%q} %d", action, s.logs.CountAction(action))
		}
	}

	if s.forwards != nil {
		stats := s.forwards.Stats(cfg.Forwards)
		header("anyproxy_forward_rule_active", "gauge", "Active connections per forward rule.")
		for _, st := range stats {
			sample("anyproxy_forward_rule_active{listen=%q} %d", st.Listen, st.Active)
		}
		header("anyproxy_forward_rule_accepted_total", "counter", "Accepted connections per forward rule.")
		for _, st := range stats {
			sample("anyproxy_forward_rule_accepted_total{listen=%q} %d", st.Listen, st.Accepted)
		}
		header("anyproxy_forward_rule_rejected_total", "counter", "Rejected connections per forward rule.")
		for _, st := range stats {
			sample("anyproxy_forward_rule_rejected_total{listen=%q} %d", st.Listen, st.Rejected)
		}
		header("anyproxy_forward_rule_limited_total", "counter", "Connections rejected by connection limits per forward rule.")
		for _, st := range stats {
			sample("anyproxy_forward_rule_limited_total{listen=%q} %d", st.Listen, st.Limited)
		}
		header("anyproxy_forward_rule_bytes_in_total", "counter", "Bytes copied client->upstream per forward rule.")
		for _, st := range stats {
			sample("anyproxy_forward_rule_bytes_in_total{listen=%q} %d", st.Listen, st.BytesIn)
		}
		header("anyproxy_forward_rule_bytes_out_total", "counter", "Bytes copied upstream->client per forward rule.")
		for _, st := range stats {
			sample("anyproxy_forward_rule_bytes_out_total{listen=%q} %d", st.Listen, st.BytesOut)
		}
		header("anyproxy_forward_target_healthy", "gauge", "Whether a forward target is currently healthy (1) or drained (0).")
		for _, st := range stats {
			for _, ts := range st.TargetStatus {
				up := 0
				if ts.Healthy {
					up = 1
				}
				sample("anyproxy_forward_target_healthy{listen=%q,target=%q} %d", st.Listen, ts.Addr, up)
			}
		}
		header("anyproxy_forward_target_conns", "gauge", "Active connections per forward target.")
		for _, st := range stats {
			for _, ts := range st.TargetStatus {
				sample("anyproxy_forward_target_conns{listen=%q,target=%q} %d", st.Listen, ts.Addr, ts.Conns)
			}
		}
		header("anyproxy_forward_target_fails_total", "counter", "Failed dials per forward target.")
		for _, st := range stats {
			for _, ts := range st.TargetStatus {
				sample("anyproxy_forward_target_fails_total{listen=%q,target=%q} %d", st.Listen, ts.Addr, ts.TotalFails)
			}
		}
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(b.String()))
}

// PortMapping describes one listening port and where it forwards to.
type PortMapping struct {
	Kind          string   `json:"kind"` // proxy | forward | admin
	Name          string   `json:"name,omitempty"`
	Listen        string   `json:"listen"`
	Targets       []string `json:"targets,omitempty"`
	Strategy      string   `json:"strategy,omitempty"`
	RateLimitKBps int      `json:"rateLimitKBps"`
	Enabled       bool     `json:"enabled"`
	Whitelist     []string `json:"whitelist,omitempty"`
}

// portMappings builds the listening-port to target mapping for the overview.
func (s *Server) portMappings(cfg *config.Config) []PortMapping {
	out := []PortMapping{}
	if cfg.ProxyURL != "" {
		// Hide credentials from the mapping display.
		listen := cfg.ProxyURL
		if i := strings.LastIndex(listen, "@"); i >= 0 {
			listen = listen[i+1:]
		}
		out = append(out, PortMapping{
			Kind:          "proxy",
			Name:          "multi-protocol proxy (http/socks4/socks5/ssh/ss)",
			Listen:        listen,
			RateLimitKBps: effectivePortRate(cfg, listen, 0),
			Enabled:       true,
			Whitelist:     cfg.Whitelist,
		})
	}
	for _, f := range cfg.Forwards {
		out = append(out, PortMapping{
			Kind:          "forward",
			Name:          f.Name,
			Listen:        f.Listen,
			Targets:       f.Targets,
			Strategy:      f.StrategyOrDefault(),
			RateLimitKBps: effectivePortRate(cfg, f.Listen, f.RateLimitKBps),
			Enabled:       f.IsEnabled(),
			Whitelist:     f.Whitelist,
		})
	}
	if cfg.Admin.Listen != "" {
		out = append(out, PortMapping{
			Kind:    "admin",
			Name:    "admin panel",
			Listen:  cfg.Admin.Listen,
			Enabled: true,
		})
	}
	return out
}

// effectivePortRate resolves the displayed limit for a port: rule limit >
// per-port rule > global limit.
func effectivePortRate(cfg *config.Config, listen string, own int) int {
	if own > 0 {
		return own
	}
	port := portlimit.Port(listen)
	for _, r := range cfg.PortRateLimits {
		if portlimit.Port(r.Listen) == port && port != "" {
			return r.RateLimitKBps
		}
	}
	return cfg.RateLimitKBps
}

func (s *Server) logTotal() uint64 {
	if s.logs == nil {
		return 0
	}
	return s.logs.Total()
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, s.Config().Sanitized())
	case http.MethodPut, http.MethodPost:
		var c config.Config
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			writeError(w, http.StatusBadRequest, "invalid config: "+err.Error())
			return
		}
		// Keep the stored hash when the client did not supply a new password.
		if c.Admin.Password == "" && c.Admin.PasswordHash == "" {
			c.Admin.PasswordHash = s.Config().Admin.PasswordHash
		}
		restart, err := s.UpdateConfig(&c)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, map[string]any{"ok": true, "restartRequired": restart})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleForwards(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, s.Config().Forwards)
	case http.MethodPost:
		var rule config.ForwardRule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			writeError(w, http.StatusBadRequest, "invalid rule: "+err.Error())
			return
		}
		if err := rule.Validate(); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg := s.Config()
		for i, existing := range cfg.Forwards {
			if existing.Listen == rule.Listen {
				cfg.Forwards[i] = rule
				goto save
			}
		}
		cfg.Forwards = append(cfg.Forwards, rule)
	save:
		if _, err := s.UpdateConfig(cfg); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, map[string]any{"ok": true, "forwards": cfg.Forwards})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleForwardItem(w http.ResponseWriter, r *http.Request) {
	listen := strings.TrimPrefix(r.URL.Path, "/api/forwards/")
	cfg := s.Config()
	idx := -1
	for i, rule := range cfg.Forwards {
		if rule.Listen == listen || rule.Name == listen {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeError(w, http.StatusNotFound, "rule not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, cfg.Forwards[idx])
	case http.MethodPut, http.MethodPost:
		var rule config.ForwardRule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			writeError(w, http.StatusBadRequest, "invalid rule: "+err.Error())
			return
		}
		if err := rule.Validate(); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg.Forwards[idx] = rule
		if _, err := s.UpdateConfig(cfg); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	case http.MethodDelete:
		cfg.Forwards = append(cfg.Forwards[:idx], cfg.Forwards[idx+1:]...)
		if _, err := s.UpdateConfig(cfg); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if s.logs == nil {
		writeJSON(w, []accesslog.Entry{})
		return
	}
	switch r.Method {
	case http.MethodGet:
		limit := parseInt(r.URL.Query().Get("limit"), 200)
		after := parseUint(r.URL.Query().Get("after"))
		writeJSON(w, map[string]any{
			"entries": s.logs.List(limit, after),
			"total":   s.logs.Total(),
		})
	case http.MethodDelete:
		s.logs.Clear()
		writeJSON(w, map[string]any{"ok": true})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleIptables(w http.ResponseWriter, r *http.Request) {
	if !iptables.Available() {
		writeJSON(w, map[string]any{"available": false, "status": "", "blocked": []iptables.Entry{}})
		return
	}
	mgr := iptables.New(listenPorts(s.Config())...)
	out, err := mgr.Status()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	blocked, err := mgr.ListBlocked()
	if err != nil {
		// Non-fatal: chain status is still useful.
		blocked = []iptables.Entry{}
	}
	writeJSON(w, map[string]any{"available": true, "status": out, "blocked": blocked})
}

func (s *Server) handleIptablesApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	cfg := s.Config()
	ports := listenPorts(cfg)
	mgr := iptables.New(ports...)
	if err := mgr.Apply(cfg.Whitelist, cfg.Blocked); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "ports": ports})
}

func (s *Server) handleIptablesReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	cfg := s.Config()
	mgr := iptables.New(listenPorts(cfg)...)
	if err := mgr.Reset(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

// handlePortLimits returns the saved HAProxy-style port limit rules.
func (s *Server) handlePortLimits(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list := s.Config().PortLimits
		if list == nil {
			list = []config.PortLimit{}
		}
		writeJSON(w, list)
	case http.MethodPut, http.MethodPost:
		var req struct {
			Limits []config.PortLimit `json:"limits"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			// Accept a bare array as well.
			writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
			return
		}
		if err := config.ValidatePortLimits(req.Limits); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg := s.Config()
		cfg.PortLimits = req.Limits
		if _, err := s.UpdateConfig(cfg); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, map[string]any{"ok": true, "limits": req.Limits})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// handlePortLimitsPreview renders the iptables-restore script for the given
// rules without touching the system.
func (s *Server) handlePortLimitsPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Limits []config.PortLimit `json:"limits"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if err := config.ValidatePortLimits(req.Limits); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := 0
	for _, l := range req.Limits {
		if l.Enabled {
			enabled++
		}
	}
	writeJSON(w, map[string]any{
		"script":  iptables.RenderLimitScript(req.Limits, enabled > 0),
		"enabled": enabled,
		"chain":   iptables.LimitChain,
	})
}

// handlePortLimitsApply persists the rules and writes them to the dedicated
// iptables limit chain.
func (s *Server) handlePortLimitsApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Limits []config.PortLimit `json:"limits"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if err := config.ValidatePortLimits(req.Limits); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg := s.Config()
	cfg.PortLimits = req.Limits
	if _, err := s.UpdateConfig(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	mgr := iptables.New(listenPorts(cfg)...)
	count, err := mgr.ApplyLimits(req.Limits)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	active, _ := mgr.ListLimitRules()
	if active == nil {
		active = []string{}
	}
	writeJSON(w, map[string]any{"ok": true, "applied": count, "active": active, "chain": iptables.LimitChain})
}

// handlePortLimitsActive lists the rules currently present in the limit chain.
func (s *Server) handlePortLimitsActive(w http.ResponseWriter, r *http.Request) {
	mgr := iptables.New(listenPorts(s.Config())...)
	lines, err := mgr.ListLimitRules()
	if err != nil {
		writeJSON(w, map[string]any{"available": false, "rules": []string{}, "chain": iptables.LimitChain, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"available": true, "rules": lines, "chain": iptables.LimitChain})
}

// handleIptablesBlock blocks an IP/CIDR at runtime (ipset) and persists it in
// the config blocked list. Optional "timeoutSec" auto-expires the entry.
func (s *Server) handleIptablesBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		IP         string `json:"ip"`
		TimeoutSec int    `json:"timeoutSec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	ip := strings.TrimSpace(req.IP)
	if err := iptables.ValidateEntry(ip); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg := s.Config()
	mgr := iptables.New(listenPorts(cfg)...)
	if iptables.Available() {
		if err := mgr.Block(ip, req.TimeoutSec); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	// Persist in config (temporary blocks with timeout are not persisted).
	if req.TimeoutSec <= 0 && !containsString(cfg.Blocked, ip) {
		cfg.Blocked = append(cfg.Blocked, ip)
		if _, err := s.UpdateConfig(cfg); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, map[string]any{"ok": true, "blocked": cfg.Blocked, "iptables": iptables.Available()})
}

// handleIptablesUnblock removes an IP/CIDR from the block ipset and config.
func (s *Server) handleIptablesUnblock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		IP string `json:"ip"`
	}
	if r.Method == http.MethodDelete {
		req.IP = r.URL.Query().Get("ip")
	} else if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	ip := strings.TrimSpace(req.IP)
	if err := iptables.ValidateEntry(ip); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg := s.Config()
	if iptables.Available() {
		mgr := iptables.New(listenPorts(cfg)...)
		if err := mgr.Unblock(ip); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if containsString(cfg.Blocked, ip) {
		var next []string
		for _, v := range cfg.Blocked {
			if v != ip {
				next = append(next, v)
			}
		}
		cfg.Blocked = next
		if _, err := s.UpdateConfig(cfg); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, map[string]any{"ok": true, "blocked": cfg.Blocked})
}

// handleIptablesClear flushes the block ipset and clears the config block list.
func (s *Server) handleIptablesClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	cfg := s.Config()
	if iptables.Available() {
		mgr := iptables.New(listenPorts(cfg)...)
		if err := mgr.UnblockAll(); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	cfg.Blocked = nil
	if _, err := s.UpdateConfig(cfg); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func listenPorts(cfg *config.Config) []int {
	seen := map[int]bool{}
	var ports []int
	add := func(addr string) {
		_, p, err := net.SplitHostPort(addr)
		if err != nil {
			return
		}
		var n int
		fmt.Sscanf(p, "%d", &n)
		if n > 0 && !seen[n] {
			seen[n] = true
			ports = append(ports, n)
		}
	}
	if cfg.Admin.Listen != "" {
		add(cfg.Admin.Listen)
	}
	// ProxyURL may be "user:pass@host:port" or scheme-qualified.
	u := cfg.ProxyURL
	if i := strings.LastIndex(u, "@"); i >= 0 {
		u = u[i+1:]
	}
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	add(u)
	for _, f := range cfg.Forwards {
		if f.IsEnabled() {
			add(f.Listen)
		}
	}
	return ports
}

func clientIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return net.ParseIP(host)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": msg})
}

func parseInt(s string, def int) int {
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil {
		return def
	}
	return n
}

func parseUint(s string) uint64 {
	var n uint64
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil {
		return 0
	}
	return n
}
