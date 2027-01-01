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
type patternMux struct {
	routes   map[string]ServeConn
	maxDepth int
	fallback ServeConn
}

func newPatternMux() *patternMux {
	return &patternMux{routes: map[string]ServeConn{}}
}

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

func (m *patternMux) notFound(handler ServeConn) {
	m.fallback = handler
}

// ServeConn reads just enough bytes to pick a handler, puts the consumed
// bytes back in front of the stream and runs the handler.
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
	conn = newUnreadConn(conn, prefix)
	handler.ServeConn(conn)
}

// match returns the handler for the longest registered prefix that fully
// matches the data read so far.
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
type prefixConn struct {
	net.Conn
	prefix []byte
}

func newUnreadConn(conn net.Conn, prefix []byte) net.Conn {
	if len(prefix) == 0 {
		return conn
	}
	return &prefixConn{Conn: conn, prefix: prefix}
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) == 0 {
		return c.Conn.Read(p)
	}
	n := copy(p, c.prefix)
	c.prefix = c.prefix[n:]
	return n, nil
}
