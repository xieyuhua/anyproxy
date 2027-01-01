// Package ntunnel 实现 Navicat HTTP 隧道协议，挂载在管理 HTTP 监听器之上，
// 兼容 Navicat 自带的服务器脚本（ntunnel_mysql.php、ntunnel_pgsql.php 与
// ntunnel_sqlite.php），并额外提供 anyproxy 专有的 Oracle 端点
// (/ntunnel_ora.php)，复用同一套线格式。
//
// Package ntunnel implements Navicat's HTTP tunnel protocol on top of the
// admin HTTP listener, compatible with Navicat's own server scripts
// (ntunnel_mysql.php, ntunnel_pgsql.php and ntunnel_sqlite.php) plus an
// anyproxy-specific Oracle endpoint (/ntunnel_ora.php) that reuses the same
// wire format.
//
// 协议中所有整数均为大端。响应以 16 字节头部开始（u32 魔数 1111、u16 隧道
// 脚本版本、u32 errno、6 字节保留），随后是长度前缀的 block；当 actn=Q 时
// 每个查询对应一个 resultset。
//
// All integers in the protocol are big-endian. A response starts with a
// 16-byte header (u32 magic 1111, u16 tunnel script version, u32 errno,
// 6 reserved bytes) followed by length-prefixed blocks and, for actn=Q,
// one resultset per query.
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

// Backend 标识当前服务的 Navicat 隧道端点（mysql、pgsql、sqlite 或 oracle）。
// Backend identifies which Navicat tunnel endpoint is being served.
type Backend int

const (
	// MySQL 是 MySQL 后端，对应 Navicat 的 ntunnel_mysql.php（版本 206）。
	MySQL Backend = iota
	// Pgsql 是 PostgreSQL 后端，对应 ntunnel_pgsql.php（版本 203）。
	Pgsql
	// SQLite 是 SQLite 后端，对应 ntunnel_sqlite.php（版本 203）。
	SQLite
	// Oracle 是 anyproxy 扩展的 Oracle 后端，对应 /ntunnel_ora.php（版本 203）。
	Oracle
)

// version 返回该后端在隧道响应头中上报的脚本版本号：
// MySQL 为 206，Pgsql/SQLite/Oracle 均为 203。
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

// Options 配置一个隧道 Handler。
// Options configures a tunnel handler.
type Options struct {
	// Config 返回当前隧道配置。每次请求都会重新调用，因此管理面板的修改
	// 立即生效；为 nil 时使用默认配置（超时 600s、连接超时 15s）。
	// Config returns the current tunnel configuration. It is queried on every
	// request so admin panel edits take effect immediately. When nil, the
	// default config is used.
	Config func() *config.NTunnelConfig
	// Logger 接收每个请求的诊断日志；为 nil 时使用 log.Default()。
	// Logger receives per-request diagnostics. When nil, log.Default() is used.
	Logger *log.Logger
}

// Handler 服务单个 Navicat HTTP 隧道端点（mysql、pgsql、sqlite 或 oracle）。
// Handler serves one Navicat HTTP tunnel endpoint (mysql, pgsql, sqlite or
// oracle).
type Handler struct {
	backend Backend
	opts    Options
	seq     uint64
	page    *testPage
}

// NewHTTPHandler 把指定后端的 Handler 包装为 http.Handler。
// Config 为 nil 时使用默认配置（查询超时 600s、连接超时 15s），
// Logger 为 nil 时使用 log.Default()，并预先构建该后端的自检测试页。
// NewHTTPHandler wraps a Handler as an http.Handler.
func NewHTTPHandler(b Backend, opts Options) http.Handler {
	// 未提供配置时回退到默认超时：查询 600s、连接 15s。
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

// cfg 复制一份当前请求生效的配置并补齐默认值（查询超时 600s、连接超时 15s），
// 避免直接修改共享配置。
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

// ServeHTTP 处理单个隧道请求。整个响应先在内存中缓冲，以便预先得到
// Content-Length 并一次性写出二进制负载；panic 会被恢复并转换为协议错误响应。
// ServeHTTP handles one tunnel request. The whole response is buffered in
// memory so Content-Length is known and the binary payload is written in one
// shot; panics are recovered and turned into a protocol error response.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := atomic.AddUint64(&h.seq, 1)
	logger := log.New(h.opts.Logger.Writer(), h.opts.Logger.Prefix()+logBackend(h.backend)+" [#"+strconv.FormatUint(reqID, 10)+"] ", log.LstdFlags)
	start := time.Now()
	cfg := h.cfg()

	// 隧道在配置中关闭时统一返回 404。
	if !cfg.IsEnabled() {
		http.Error(w, "Navicat HTTP tunnel is disabled", http.StatusNotFound)
		return
	}

	// 默认以 Navicat 期望的二进制内容类型返回；自检页会切换为 text/html。
	p := newProtoWriter()
	contentType := "text/plain; charset=x-user-defined"
	isHTML := false

	defer func() {
		if rec := recover(); rec != nil {
			logger.Printf("panic: %v\n%s", rec, debug.Stack())
			// 仅在尚未写出任何内容时补一个协议错误响应。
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

	// 非 POST 请求（如浏览器直接访问）返回自检测试页。
	if r.Method != http.MethodPost {
		contentType = "text/html; charset=utf-8"
		isHTML = true
		p.w.WriteString(h.page.render())
		return
	}

	// 表单解析失败时同样退回自检页，便于在浏览器中排查。
	if err := parseForm(r); err != nil {
		logger.Printf("parse form: %v", err)
		contentType = "text/html; charset=utf-8"
		isHTML = true
		p.w.WriteString(h.page.render())
		return
	}

	// 校验各后端必需的 POST 字段：SQLite 需要 actn 与 dbfile，
	// 其余后端需要 actn、host、port、login。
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

	// 查询总超时取自配置 TimeoutSec（默认 600s）。
	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	// 按后端分派到具体的处理器。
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

// logBackend 返回该后端在日志前缀中使用的名称。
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

// missingFormField 报告表单中是否缺少 keys 里的任一字段。
func missingFormField(form map[string][]string, keys []string) bool {
	for _, k := range keys {
		if _, ok := form[k]; !ok {
			return true
		}
	}
	return false
}
