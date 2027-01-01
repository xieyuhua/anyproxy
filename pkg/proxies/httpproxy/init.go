package httpproxy

import (
	"github.com/wzshiming/anyproxy/pkg/anyproxy"
)

func init() {
	anyproxy.Register("http", NewServeConn)
}
