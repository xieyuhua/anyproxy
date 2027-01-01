package socks4

import (
	"github.com/wzshiming/anyproxy/pkg/anyproxy"
)

// init 向 anyproxy 注册 "socks4" 与 "socks4a" 两个 scheme。
func init() {
	anyproxy.Register("socks4", NewServeConn)
	anyproxy.Register("socks4a", NewServeConn)
}
