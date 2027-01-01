// Package connlog wraps accepted proxy connections to enforce the guard
// (whitelist and per-IP limits) and per-connection rate limit, register live
// connections in the actives tracker and write the access log on close.
package connlog

import (
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/wzshiming/anyproxy/internal/accesslog"
	"github.com/wzshiming/anyproxy/internal/actives"
	"github.com/wzshiming/anyproxy/internal/guard"
	"github.com/wzshiming/anyproxy/internal/portlimit"
	"github.com/wzshiming/anyproxy/internal/ratelimit"
)

// Options configures the proxy connection wrapper.
type Options struct {
	Guard    *guard.Guard
	Log      *accesslog.Log
	Actives  *actives.Tracker
	Listener string
	// PortLimits resolves the per-connection rate limit for the proxy listen
	// port. It is consulted when each connection starts, so config changes
	// apply to subsequent connections.
	PortLimits   *portlimit.Table
	RateLimitKBs int
}

// rateFor resolves the effective KB/s limit for the listener port.
func (o Options) rateFor() int {
	if o.PortLimits != nil {
		if p := portlimit.Port(o.Listener); p != "" {
			if v := o.PortLimits.ForPort(p); v > 0 {
				return v
			}
			if o.PortLimits.HasPort(p) {
				// Explicit 0 means unlimited for this port.
				return 0
			}
		}
	}
	return o.RateLimitKBs
}

// Wrap returns a function suitable for anyproxy.Config.WrapConn.
func Wrap(opts Options) func(net.Conn) (net.Conn, error) {
	return func(c net.Conn) (net.Conn, error) {
		start := time.Now()
		var ip net.IP
		if opts.Guard != nil {
			ok, resolved := opts.Guard.Acquire(c.RemoteAddr())
			ip = resolved
			if !ok {
				if opts.Log != nil {
					opts.Log.Add(accesslog.Entry{
						Time:     start,
						Remote:   c.RemoteAddr().String(),
						Listener: opts.Listener,
						Proto:    "proxy",
						Action:   "deny",
						Error:    "not in whitelist or connection limit exceeded",
					})
				}
				return nil, errDenied
			}
		}
		if rate := opts.rateFor(); rate > 0 {
			c = ratelimit.NewConn(c, ratelimit.New(int64(rate)*1024))
		}
		ah := opts.Actives.Add(actives.Conn{
			Kind:   "proxy",
			Proto:  "proxy",
			Remote: c.RemoteAddr().String(),
			Listen: opts.Listener,
		})
		wc := &loggedConn{
			Conn:     c,
			start:    start,
			remote:   c.RemoteAddr().String(),
			listener: opts.Listener,
			log:      opts.Log,
			guard:    opts.Guard,
			ip:       ip,
			ah:       ah,
		}
		return wc, nil
	}
}

var errDenied = errDeniedType{}

type errDeniedType struct{}

func (errDeniedType) Error() string { return "connection denied" }

type loggedConn struct {
	net.Conn
	start    time.Time
	remote   string
	listener string
	log      *accesslog.Log
	guard    *guard.Guard
	ip       net.IP
	ah       *actives.Handle
	in       atomic.Int64
	out      atomic.Int64
	closed   atomic.Bool
}

func (c *loggedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.in.Add(int64(n))
		c.ah.AddIn(int64(n))
	}
	return n, err
}

func (c *loggedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.out.Add(int64(n))
		c.ah.AddOut(int64(n))
	}
	return n, err
}

func (c *loggedConn) Close() error {
	err := c.Conn.Close()
	if c.closed.CompareAndSwap(false, true) {
		c.ah.Close()
		if c.guard != nil {
			c.guard.Release(c.ip)
		}
		if c.log != nil {
			c.log.Add(accesslog.Entry{
				Time:     c.start,
				Remote:   c.remote,
				Listener: c.listener,
				Proto:    "proxy",
				Action:   "allow",
				BytesIn:  c.in.Load(),
				BytesOut: c.out.Load(),
				Duration: float64(time.Since(c.start).Microseconds()) / 1000,
			})
		}
	}
	return err
}

// CloseWrite forwards half-close to the underlying connection when possible.
func (c *loggedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

var _ io.ReadWriteCloser = (*loggedConn)(nil)
