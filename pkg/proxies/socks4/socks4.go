// Package socks4 实现 SOCKS4/SOCKS4a 代理，通过 init() 向 anyproxy 注册
// "socks4" 与 "socks4a" scheme。认证方式为 URL 中的 userinfo（仅校验用户名，
// SOCKS4 协议本身不携带密码）；未提供用户信息时不启用认证。
package socks4

import (
	"context"

	"github.com/wzshiming/anyproxy/pkg/anyproxy"
	"github.com/wzshiming/cmux/pattern"
	"github.com/wzshiming/socks4"
)

// patterns 是用于多路复用识别 SOCKS4 握手特征的协议前缀。
var patterns = pattern.Pattern[pattern.SOCKS4]

// NewServeConn 基于 socks4 库创建 SOCKS4/4a 代理处理器。
// 若配置了用户，则按用户名白名单校验（socks4a 域名解析由库处理）；
// 返回的 patterns 为 SOCKS4 握手前缀，用于多路复用匹配。
func NewServeConn(ctx context.Context, scheme string, address string, conf *anyproxy.Config) (anyproxy.ServeConn, []string, error) {
	s, err := socks4.NewSimpleServer(scheme + "://" + address)
	if err != nil {
		return nil, nil, err
	}
	if conf.Users != nil {
		// 收集允许的用户名集合，用于 SOCKS4 请求中的用户名校验。
		auth := map[string]struct{}{}
		for _, user := range conf.Users {
			auth[user.Username()] = struct{}{}
		}
		s.Authentication = socks4.AuthenticationFunc(func(cmd socks4.Command, username string) bool {
			_, ok := auth[username]
			return ok
		})
	}
	s.Context = ctx
	s.Logger = conf.Logger
	if conf.Dialer != nil {
		s.ProxyDial = conf.Dialer.DialContext
	}
	s.BytesPool = conf.BytesPool
	return s, patterns, nil
}
