// Package ratelimit implements HAProxy-style token bucket shaping: a shared
// bucket per rule/port with rate (bytes/sec) and burst, plus a per-connection
// wrapper used by the proxy and forwarders.
package ratelimit

import (
	"context"
	"io"
	"net"
	"sync"
	"time"
)

// Limiter is a token bucket shared by all connections of a rule/port. It
// mirrors HAProxy's `rate`/`burst` model: `rate` is a sustained rate and
// `burst` is the bucket size that absorbs short spikes.
//
// A nil Limiter is unlimited.
type Limiter struct {
	rate   int64 // bytes per second, 0 = unlimited
	burst  int64 // bucket capacity in bytes
	tokens int64
	last   time.Time
	mu     sync.Mutex
}

// New creates a limiter for the given bytes per second. rate <= 0 returns
// nil (unlimited). burst <= 0 defaults to 2*rate (HAProxy's default burst).
func New(bytesPerSecond int64) *Limiter {
	return NewWithBurst(bytesPerSecond, 0)
}

// NewWithBurst creates a limiter with an explicit burst in bytes. A burst
// <= 0 defaults to 2*rate, matching HAProxy's `rate * 2` default.
func NewWithBurst(bytesPerSecond, burst int64) *Limiter {
	if bytesPerSecond <= 0 {
		return nil
	}
	if burst <= 0 {
		burst = bytesPerSecond * 2
	}
	return &Limiter{
		rate:   bytesPerSecond,
		burst:  burst,
		tokens: burst,
		last:   time.Now(),
	}
}

// Rate returns the configured bytes per second (0 if unlimited).
func (l *Limiter) Rate() int64 {
	if l == nil {
		return 0
	}
	return l.rate
}

// Burst returns the bucket size in bytes.
func (l *Limiter) Burst() int64 {
	if l == nil {
		return 0
	}
	return l.burst
}

// Wait blocks until n bytes are allowed or ctx is cancelled.
func (l *Limiter) Wait(ctx context.Context, n int64) error {
	if l == nil || l.rate <= 0 || n <= 0 {
		return ctx.Err()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for n > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now()
		elapsed := now.Sub(l.last)
		l.last = now
		l.tokens += int64(float64(l.rate) * elapsed.Seconds())
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		if l.tokens >= n {
			l.tokens -= n
			return nil
		}
		if l.tokens > 0 {
			n -= l.tokens
			l.tokens = 0
		}
		wait := time.Duration(float64(n) / float64(l.rate) * float64(time.Second))
		l.mu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			l.mu.Lock()
			return ctx.Err()
		case <-timer.C:
		}
		l.mu.Lock()
	}
	return nil
}

// Conn wraps a net.Conn and rate-limits both directions.
type Conn struct {
	net.Conn
	limiter *Limiter
	ctx     context.Context
}

// NewConn wraps conn; limiter may be nil for no limit.
func NewConn(conn net.Conn, limiter *Limiter) net.Conn {
	return WrapConn(context.Background(), conn, limiter)
}

// WrapConn wraps conn with a limiter clamped to the connection context.
func WrapConn(ctx context.Context, conn net.Conn, limiter *Limiter) net.Conn {
	if limiter == nil {
		return conn
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return &Conn{Conn: conn, limiter: limiter, ctx: ctx}
}

func (c *Conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if werr := c.limiter.Wait(c.ctx, int64(n)); werr != nil {
			return n, werr
		}
	}
	return n, err
}

func (c *Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.limiter.Wait(c.ctx, int64(len(p))); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}

// CloseWrite forwards half-close when supported.
func (c *Conn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// CopyBuffer copies src to dst through a limiter (used by the forwarder).
func CopyBuffer(ctx context.Context, dst io.Writer, src io.Reader, buf []byte, lim *Limiter) (int64, error) {
	if lim == nil {
		return io.CopyBuffer(dst, src, buf)
	}
	return io.CopyBuffer(&limitedWriter{ctx: ctx, w: dst, lim: lim}, src, buf)
}

type limitedWriter struct {
	ctx context.Context
	w   io.Writer
	lim *Limiter
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if err := w.lim.Wait(w.ctx, int64(len(p))); err != nil {
		return 0, err
	}
	return w.w.Write(p)
}
