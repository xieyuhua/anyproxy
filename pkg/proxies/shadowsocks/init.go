package shadowsocks

import (
	"github.com/wzshiming/anyproxy/pkg/anyproxy"
)

func init() {
	anyproxy.Register("shadowsocks", NewServeConn)
	anyproxy.Register("ss", NewServeConn)
}
