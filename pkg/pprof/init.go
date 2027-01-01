package pprof

import (
	"github.com/wzshiming/anyproxy/pkg/anyproxy"
)

func init() {
	anyproxy.Register("pprof", NewServeConn)
}
