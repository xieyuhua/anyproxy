package socks4

import (
	"github.com/wzshiming/anyproxy/pkg/anyproxy"
)

func init() {
	anyproxy.Register("socks4", NewServeConn)
	anyproxy.Register("socks4a", NewServeConn)
}
