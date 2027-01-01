package sshproxy

import (
	"github.com/wzshiming/anyproxy/pkg/anyproxy"
)

func init() {
	anyproxy.Register("ssh", NewServeConn)
}
