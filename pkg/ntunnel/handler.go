package ntunnel

import (
	"context"
	"log"
	"net/http"
	"runtime/debug"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/wzshiming/anyproxy/internal/config"
)

// Backend identifies which Navicat tunnel endpoint is being served.
type Backend int

const (
	MySQL Backend = iota
	Pgsql
	SQLite
	Oracle
)

func (b Backend) version() uint16 {
	switch b {
	case MySQL:
		return versionMySQL
	case Pgsql:
		return versionPgsql
	case Oracle:
		return versionOracle
	default:
		return versionSQLite
	}
}

// Options configures a tunnel handler.
type Options struct {
	// Config returns the current tunnel configuration. It is queried on every
	// request so admin panel edits take effect immediately. When nil, the
	// default config is used.
	Config func() *config.NTunnelConfig
	// Logger receives per-request diagnostics. When nil, log.Default() is used.
	Logger *log.Logger
}

// Handler serves one Navicat HTTP tunnel endpoint (mysql, pgsql, sqlite or
// oracle).
type Handler struct {
	backend Backend
	opts    Options
	seq     uint64
	page    *testPage
}

// NewHTTPHandler wraps a Handler as an http.Handler.
func NewHTTPHandler(b Backend, opts Options) http.Handler {
	if opts.Config == nil {
		opts.Config = func() *config.NTunnelConfig {
			def := config.NTunnelConfig{TimeoutSec: 600, ConnectTimeoutSec: 15}
			return &def
		}
	}
	if opts.Logger == nil {
		opts.Logger = log.Default()
	}
	return &Handler{backend: b, opts: opts, page: buildTestPage(b)}
}

func (h *Handler) cfg() *config.NTunnelConfig {
	c := h.opts.Config()
	if c == nil {
		c = &config.NTunnelConfig{}
	}
	cp := *c
	if cp.TimeoutSec <= 0 {
		cp.TimeoutSec = 600
	}
	if cp.ConnectTimeoutSec <= 0 {
		cp.ConnectTimeoutSec = 15
	}
	return &cp
}

// ServeHTTP handles one tunnel request. The whole response is buffered in
// memory so Content-Length is known and the binary payload is written in one
// shot; panics are recovered and turned into a protocol error response.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := atomic.AddUint64(&h.seq, 1)
	logger := log.New(h.opts.Logger.Writer(), h.opts.Logger.Prefix()+logBackend(h.backend)+" [#"+strconv.FormatUint(reqID, 10)+"] ", log.LstdFlags)
	start := time.Now()
	cfg := h.cfg()

	if !cfg.IsEnabled() {
		http.Error(w, "Navicat HTTP tunnel is disabled", http.StatusNotFound)
		return
	}

	p := newProtoWriter()
	contentType := "text/plain; charset=x-user-defined"
	isHTML := false

	defer func() {
		if rec := recover(); rec != nil {
			logger.Printf("panic: %v\n%s", rec, debug.Stack())
			if p.Len() == 0 {
				p.errorResponse(h.backend.version(), 202, "internal error")
			}
		}
		if isHTML {
			// The test page carries inline script/style; relax the admin
			// CSP just enough for it to work while keeping other hardening.
			w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'")
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Length", strconv.Itoa(p.Len()))
		logger.Printf("%s %s from %s -> %d bytes (%s)", r.Method, r.URL.Path, r.RemoteAddr, p.Len(), time.Since(start).Round(time.Microsecond))
		if err := p.writeTo(w); err != nil {
			logger.Printf("write response: %v", err)
		}
	}()

	if r.Method != http.MethodPost {
		contentType = "text/html; charset=utf-8"
		isHTML = true
		p.w.WriteString(h.page.render())
		return
	}

	if err := parseForm(r); err != nil {
		logger.Printf("parse form: %v", err)
		contentType = "text/html; charset=utf-8"
		isHTML = true
		p.w.WriteString(h.page.render())
		return
	}

	expected := []string{"actn", "dbfile"}
	if h.backend != SQLite {
		expected = []string{"actn", "host", "port", "login"}
	}
	if missingFormField(r.PostForm, expected) {
		contentType = "text/html; charset=utf-8"
		isHTML = true
		p.w.WriteString(h.page.render())
		return
	}

	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	switch h.backend {
	case MySQL:
		handleMySQL(ctx, p, logger, r.PostForm, cfg)
	case Pgsql:
		handlePgsql(ctx, p, logger, r.PostForm, cfg)
	case Oracle:
		handleOracle(ctx, p, logger, r.PostForm, cfg)
	default:
		handleSQLite(ctx, p, logger, r.PostForm, cfg)
	}
}

func logBackend(b Backend) string {
	switch b {
	case MySQL:
		return "ntunnel-mysql"
	case Pgsql:
		return "ntunnel-pgsql"
	case Oracle:
		return "ntunnel-ora"
	default:
		return "ntunnel-sqlite"
	}
}

func missingFormField(form map[string][]string, keys []string) bool {
	for _, k := range keys {
		if _, ok := form[k]; !ok {
			return true
		}
	}
	return false
}
