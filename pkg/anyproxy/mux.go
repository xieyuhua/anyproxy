package anyproxy

import (
	"net"
	"strings"
)

// patternMux dispatches a connection to a handler by matching the leading
// bytes of the stream against registered prefixes. Unlike a naive trie
// lookup it tolerates protocols whose handshake is split across several TCP
// segments: it keeps reading until a prefix is fully matched, or until no
// registered prefix can possibly match the bytes seen so far.
//
// patternMux 通过匹配流开头的字节与已注册的协议前缀，把连接分发给对应处理器。
// 与朴素的字典树查找不同，它容忍握手指令被拆到多个 TCP 分段的情况：
// 会持续读取，直到某个前缀被完整匹配，或已读取的字节不可能再匹配任何前缀为止。
type patternMux struct {
	routes   map[string]ServeConn
	maxDepth int
	fallback ServeConn
}

// newPatternMux 创建一个空的协议多路复用器。
func newPatternMux() *patternMux {
	return &patternMux{routes: map[string]ServeConn{}}
}

// handlePrefix 为 handler 注册一个或多个协议前缀，并记录最长前缀长度。
func (m *patternMux) handlePrefix(handler ServeConn, prefixes ...string) {
	for _, p := range prefixes {
		if p == "" {
			continue
		}
		m.routes[p] = handler
		if len(p) > m.maxDepth {
			m.maxDepth = len(p)
		}
	}
}

// notFound 设置没有前缀匹配（或未注册任何前缀）时使用的兜底处理器。
func (m *patternMux) notFound(handler ServeConn) {
	m.fallback = handler
}

// ServeConn reads just enough bytes to pick a handler, puts the consumed
// bytes back in front of the stream and runs the handler.
//
// ServeConn 只读取刚好足以选择处理器的字节（容忍握手分多次到达），
// 然后把已消费的前缀字节放回连接流头部再交给处理器；若读完 maxDepth
// 或读取失败仍未确定处理器，则使用兜底处理器，兜底也不存在时关闭连接。
func (m *patternMux) ServeConn(conn net.Conn) {
	if len(m.routes) == 0 {
		if m.fallback != nil {
			m.fallback.ServeConn(conn)
			return
		}
		_ = conn.Close()
		return
	}
	prefix := make([]byte, 0, m.maxDepth)
	buf := make([]byte, m.maxDepth)
	var handler ServeConn
	// 循环读取并累积前缀，直到匹配到处理器、确定不可能匹配，或读满 maxDepth。
	for len(prefix) < m.maxDepth {
		n, err := conn.Read(buf)
		if n > 0 {
			prefix = append(prefix, buf[:n]...)
			handler = m.match(prefix)
			if handler != nil {
				break
			}
			if !m.couldMatch(prefix) {
				break
			}
		}
		if err != nil {
			break
		}
	}
	if handler == nil {
		if m.fallback == nil {
			_ = conn.Close()
			return
		}
		handler = m.fallback
	}
	// 回放已消费的前缀字节，保证处理器看到完整的协议流。
	conn = newUnreadConn(conn, prefix)
	handler.ServeConn(conn)
}

// match returns the handler for the longest registered prefix that fully
// matches the data read so far.
//
// match 返回与当前已读取数据完全匹配的最长已注册前缀所对应的处理器。
func (m *patternMux) match(data []byte) ServeConn {
	var best ServeConn
	bestLen := -1
	s := string(data)
	for p, h := range m.routes {
		if len(p) > bestLen && strings.HasPrefix(s, p) {
			best, bestLen = h, len(p)
		}
	}
	return best
}

// couldMatch reports whether any registered prefix starts with data.
//
// couldMatch 判断是否仍存在以当前已读取数据为前缀的已注册前缀，
// 用于在握手尚未完整时决定是否继续读取。
func (m *patternMux) couldMatch(data []byte) bool {
	s := string(data)
	for p := range m.routes {
		if strings.HasPrefix(p, s) {
			return true
		}
	}
	return false
}

// unreadConn replays the buffered prefix before reading from the underlying
// connection.
//
// prefixConn 在读取底层连接之前，先把缓冲的前缀字节回放给调用方。
type prefixConn struct {
	net.Conn
	prefix []byte
}

// newUnreadConn 用已消费的前缀字节包装连接，前缀为空时直接返回原连接。
func newUnreadConn(conn net.Conn, prefix []byte) net.Conn {
	if len(prefix) == 0 {
		return conn
	}
	return &prefixConn{Conn: conn, prefix: prefix}
}

// Read 先返回尚未回放的前缀字节，回放完后再读取底层连接。
func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) == 0 {
		return c.Conn.Read(p)
	}
	n := copy(p, c.prefix)
	c.prefix = c.prefix[n:]
	return n, nil
}
