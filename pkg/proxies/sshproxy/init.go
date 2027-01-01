package sshproxy

import (
	"github.com/wzshiming/anyproxy/pkg/anyproxy"
)

// init 向 anyproxy 注册 "ssh" scheme。
func init() {
	anyproxy.Register("ssh", NewServeConn)
}
