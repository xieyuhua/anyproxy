package socks5

import (
	"github.com/wzshiming/anyproxy/pkg/anyproxy"
)

// init 向 anyproxy 注册 "socks5" 与 "socks5h" 两个 scheme。
func init() {
	anyproxy.Register("socks5", NewServeConn)
	anyproxy.Register("socks5h", NewServeConn)
}
