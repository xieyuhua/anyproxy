// Package socks5 实现 SOCKS5 代理，通过 init() 向 anyproxy 注册
// "socks5" 与 "socks5h" scheme。支持用户名/密码认证（URL userinfo 格式为
// user:password）、UDP ASSOCIATE（通过 Config.UDPListenPacket 提供 UDP 监听）
// 以及自定义 ListenConfig。
package socks5

import (
	"context"

	"github.com/wzshiming/anyproxy/pkg/anyproxy"
	"github.com/wzshiming/cmux/pattern"
	"github.com/wzshiming/socks5"
)

// patterns 是用于多路复用识别 SOCKS5 握手特征的协议前缀。
var patterns = pattern.Pattern[pattern.SOCKS5]

// NewServeConn 基于 socks5 库创建 SOCKS5 处理器。
// 若配置了用户，则按用户名/密码校验（userinfo 格式 user:password）；
// 支持 SOCKS5 的 UDP ASSOCIATE（注入 UDPListenPacket）以及监听/拨号抽象。
// 返回的 patterns 为 SOCKS5 握手前缀，用于多路复用匹配。
func NewServeConn(ctx context.Context, scheme string, address string, conf *anyproxy.Config) (anyproxy.ServeConn, []string, error) {
	s, err := socks5.NewSimpleServer(scheme + "://" + address)
	if err != nil {
		return nil, nil, err
	}
	if conf.Users != nil {
		// 收集用户名->密码映射，用于 SOCKS5 用户名/密码子协商认证。
		auth := map[string]string{}
		for _, user := range conf.Users {
			password, _ := user.Password()
			auth[user.Username()] = password
		}
		s.Authentication = socks5.AuthenticationFunc(func(cmd socks5.Command, username, password string) bool {
			return auth[username] == password
		})
	}
	s.Context = ctx
	s.Logger = conf.Logger
	if conf.Dialer != nil {
		s.ProxyDial = conf.Dialer.DialContext
	}
	if conf.ListenConfig != nil {
		s.ProxyListen = conf.ListenConfig.Listen
	}
	if conf.UDPListenPacket != nil {
		s.ProxyListenPacket = conf.UDPListenPacket
	}
	s.BytesPool = conf.BytesPool
	return s, patterns, nil
}
