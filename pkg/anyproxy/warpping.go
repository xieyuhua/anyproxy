package anyproxy

import (
	"errors"
	"net"
	"net/http"
	"sync"

	"github.com/wzshiming/httpproxy"
)

// ErrNetClosing 在单连接监听器已关闭、无法再接受连接时返回，
// 对应 net.ErrClosed 语义（"use of closed network connection"）。
var ErrNetClosing = errors.New("use of closed network connection")

// singleConnListener 把单条已建立的连接适配成 net.Listener，
// 供 http.Server 这类只接受 Listener 的服务使用；只能 Accept 一次。
type singleConnListener struct {
	addr net.Addr
	ch   chan net.Conn
	once sync.Once
}

// newSingleConnListener 用一条连接创建单连接监听器。
func newSingleConnListener(conn net.Conn) net.Listener {
	ch := make(chan net.Conn, 1)
	ch <- conn
	return &singleConnListener{
		addr: conn.LocalAddr(),
		ch:   ch,
	}
}

// Accept 取出唯一的一条连接（包装为 connCloser 以便关闭时联动关闭监听器）；
// 监听器已关闭或连接已被取走时返回 ErrNetClosing。
func (l *singleConnListener) Accept() (net.Conn, error) {
	conn, ok := <-l.ch
	if !ok || conn == nil {
		return nil, ErrNetClosing
	}
	return &connCloser{
		l:    l,
		Conn: conn,
	}, nil
}

// shutdown 关闭通道，使后续 Accept 立即返回 ErrNetClosing（只执行一次）。
func (l *singleConnListener) shutdown() error {
	l.once.Do(func() {
		close(l.ch)
	})
	return nil
}

// Close 不关闭底层连接，仅表示停止接受（连接由 connCloser.Close 关闭）。
func (l *singleConnListener) Close() error {
	return nil
}

// Addr 返回连接的本地地址。
func (l *singleConnListener) Addr() net.Addr {
	return l.addr
}

// connCloser 在关闭连接时同时关闭其所属的单连接监听器，
// 从而使 http.Server 感知到监听结束。
type connCloser struct {
	l *singleConnListener
	net.Conn
}

// Close 先关闭监听器再关闭底层连接。
func (c *connCloser) Close() error {
	c.l.shutdown()
	return c.Conn.Close()
}

// httpServeConn 把标准 *http.Server 适配为 anyproxy.ServeConn。
type httpServeConn struct {
	*http.Server
}

// NewHttpServeConn 将 *http.Server 包装为 ServeConn，
// 供 pprof 及 HTTP 协议等基于 net/http 的服务接入连接分发。
func NewHttpServeConn(s *http.Server) ServeConn {
	return &httpServeConn{s}
}

// ServeConn 用兼容性 ReadDeadline 包装连接（适配被包装/复用的连接），
// 再借助单连接监听器把这条连接交给 http.Server 处理。
func (w httpServeConn) ServeConn(conn net.Conn) {
	conn = httpproxy.NewConnCompatibilityReadDeadline(conn)
	listener := newSingleConnListener(conn)
	w.Serve(listener)
}
