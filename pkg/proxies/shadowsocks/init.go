package shadowsocks

import (
	"github.com/wzshiming/anyproxy/pkg/anyproxy"
)

// init 向 anyproxy 注册 "shadowsocks" 与 "ss" 两个 scheme。
func init() {
	anyproxy.Register("shadowsocks", NewServeConn)
	anyproxy.Register("ss", NewServeConn)
}
