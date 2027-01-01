// Package httpproxy 实现 HTTP 代理（支持普通代理与 CONNECT），
// 通过 init() 向 anyproxy 注册 "http" scheme；认证方式为 URL 中的
// user:password（Basic 认证），未提供用户信息时不启用认证。
package httpproxy

import (
	"context"
	"net"

	"github.com/wzshiming/anyproxy/pkg/anyproxy"
	"github.com/wzshiming/cmux/pattern"
	"github.com/wzshiming/httpproxy"
)

// patterns 是用于多路复用识别 HTTP/1.x 与 HTTP/2 握手特征的协议前缀。
var patterns = append(pattern.Pattern[pattern.HTTP], pattern.Pattern[pattern.HTTP2]...)

// NewServeConn 基于 httpproxy 创建 HTTP 代理处理器。
// 若配置了用户，则启用 Basic 认证，userinfo 格式为 user:password。
// 返回值中的 patterns 为 HTTP/HTTP2 的握手前缀，用于多路复用匹配。
func NewServeConn(ctx context.Context, scheme string, address string, conf *anyproxy.Config) (anyproxy.ServeConn, []string, error) {
	s, err := httpproxy.NewSimpleServer(scheme + "://" + address)
	if err != nil {
		return nil, nil, err
	}
	s.Server.BaseContext = func(listener net.Listener) context.Context {
		return ctx
	}
	if conf.Users != nil {
		// 收集用户名->密码映射，用于 Basic 认证校验。
		auth := map[string]string{}
		for _, user := range conf.Users {
			password, _ := user.Password()
			auth[user.Username()] = password
		}
		s.Authentication = httpproxy.BasicAuthFunc(func(username, password string) bool {
			return auth[username] == password
		})
	}
	s.Logger = conf.Logger
	if conf.Dialer != nil {
		s.ProxyDial = conf.Dialer.DialContext
	}
	s.BytesPool = conf.BytesPool
	// 把内部 http.Server 适配为 anyproxy.ServeConn 接入多路复用。
	return anyproxy.NewHttpServeConn(&s.Server), patterns, nil
}
