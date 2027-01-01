// Package ratelimit implements HAProxy-style token bucket shaping: a shared
// bucket per rule/port with rate (bytes/sec) and burst, plus a per-connection
// wrapper used by the proxy and forwarders.
//
// 包 ratelimit 实现类似 HAProxy 的令牌桶限速：每条规则/端口共享一个令牌桶
// （参数为持续速率 rate 与桶容量 burst，单位字节），并提供连接级包装器
// （Conn）与会话上下文感知的写入包装器（NewWriter），供代理与转发链路使用。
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
//
// nil 的 Limiter 表示不限速；Limiter 本身通过互斥锁保护令牌状态，可安全
// 被多个连接并发共享（对应“每条规则/端口一个共享桶”）。
type Limiter struct {
	rate   int64     // bytes per second, 0 = unlimited; 每秒字节数，0 表示不限速
	burst  int64     // bucket capacity in bytes; 桶容量（字节）
	tokens int64     // 当前可用令牌数（字节）
	last   time.Time // 上次令牌补充时间，用于按经过时间线性补充
	mu     sync.Mutex
}

// New creates a limiter for the given bytes per second. rate <= 0 returns
// nil (unlimited). burst <= 0 defaults to 2*rate (HAProxy's default burst).
// New 按字节每秒创建限流器；rate<=0 返回 nil（不限速），burst 采用默认值 2*rate。
func New(bytesPerSecond int64) *Limiter {
	return NewWithBurst(bytesPerSecond, 0)
}

// NewWithBurst creates a limiter with an explicit burst in bytes. A burst
// <= 0 defaults to 2*rate, matching HAProxy's `rate * 2` default.
// NewWithBurst 创建带显式 burst（字节）的限流器；rate<=0 返回 nil，
// burst<=0 时回退为 2*rate（与 HAProxy 默认一致），初始令牌满桶。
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
// Rate 返回配置的每秒字节数；nil 或未限速时返回 0。
func (l *Limiter) Rate() int64 {
	if l == nil {
		return 0
	}
	return l.rate
}

// Burst returns the bucket size in bytes.
// Burst 返回桶容量（字节）；nil 时返回 0。
func (l *Limiter) Burst() int64 {
	if l == nil {
		return 0
	}
	return l.burst
}

// Wait blocks until n bytes are allowed or ctx is cancelled.
//
// Wait 阻塞直到可获取 n 个字节的令牌，或 ctx 被取消（返回 ctx.Err()）。
// 语义：nil/不限速/ n<=0 时立即返回 ctx.Err()（通常为 nil）；持锁期间先按
// 距上次补充的经过时间线性补充令牌并封顶到 burst，若足够则扣除并返回；
// 不足时先消耗已有令牌，计算剩余字节所需等待时长后释放锁等待定时器，
// 从而避免长时间持锁阻塞其他连接；等待期间监听 ctx.Done()，被取消时
// 停止定时器并返回 ctx.Err()，否则重新加锁进入下一轮循环。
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
// Conn 包装 net.Conn，对读、写两个方向都进行限速（共享同一 Limiter）。
type Conn struct {
	net.Conn
	limiter *Limiter
	ctx     context.Context
}

// NewConn wraps conn; limiter may be nil for no limit.
// NewConn 包装 conn；limiter 为 nil 时表示不限速。
func NewConn(conn net.Conn, limiter *Limiter) net.Conn {
	return WrapConn(context.Background(), conn, limiter)
}

// WrapConn wraps conn with a limiter clamped to the connection context.
// WrapConn 用限流器包装 conn，并把限速等待绑定到 ctx（取消即返回）；
// limiter 为 nil 时直接原样返回 conn。
func WrapConn(ctx context.Context, conn net.Conn, limiter *Limiter) net.Conn {
	if limiter == nil {
		return conn
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return &Conn{Conn: conn, limiter: limiter, ctx: ctx}
}

// Read 从底层连接读取后按实际读到的字节数扣减令牌（读方向限速）。
func (c *Conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if werr := c.limiter.Wait(c.ctx, int64(n)); werr != nil {
			return n, werr
		}
	}
	return n, err
}

// Write 先按待写入字节数等待令牌（写方向限速），再写入底层连接。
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
// CloseWrite 在底层连接支持半关闭时转发半关闭调用，否则忽略。
func (c *Conn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// NewWriter wraps dst so writes are throttled by lim. A nil limiter returns
// dst unchanged.
// NewWriter 用 lim 对写入 dst 的数据限速；lim 为 nil 时直接返回 dst，
// ctx 用于在等待令牌时支持取消。
func NewWriter(ctx context.Context, dst io.Writer, lim *Limiter) io.Writer {
	if lim == nil {
		return dst
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return &limitedWriter{ctx: ctx, w: dst, lim: lim}
}

type limitedWriter struct {
	ctx context.Context
	w   io.Writer
	lim *Limiter
}

// Write 先等待对应字节数的令牌再写入底层 Writer，实现写入限速。
func (w *limitedWriter) Write(p []byte) (int, error) {
	if err := w.lim.Wait(w.ctx, int64(len(p))); err != nil {
		return 0, err
	}
	return w.w.Write(p)
}
