package pprof

import (
	"github.com/wzshiming/anyproxy/pkg/anyproxy"
)

// init 向 anyproxy 注册 "pprof" scheme 的构造函数。
func init() {
	anyproxy.Register("pprof", NewServeConn)
}
