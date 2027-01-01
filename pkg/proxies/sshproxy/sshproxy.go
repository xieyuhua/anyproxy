// Package sshproxy 实现 SSH 代理，通过 init() 向 anyproxy 注册 "ssh" scheme；
// 基于 sshproxy 库提供 SSH 服务端入口（TCP 转发 / direct-tcp 等），
// 使用 URL userinfo 中的 username:password 做密码认证，URL 的 raw query
// 会透传给底层 SSH 服务端作为参数。空白导入的 sshd 子包用于注册对应的
// 通道处理（direct-tcp、direct-streamlocal、tcpforward、streamlocalforward）。
package sshproxy

import (
	"context"
	"fmt"
	"strings"

	_ "github.com/wzshiming/sshd/directstreamlocal"
	_ "github.com/wzshiming/sshd/directtcp"
	_ "github.com/wzshiming/sshd/streamlocalforward"
	_ "github.com/wzshiming/sshd/tcpforward"

	"github.com/wzshiming/anyproxy/pkg/anyproxy"
	"github.com/wzshiming/cmux/pattern"
	"github.com/wzshiming/sshproxy"
	"golang.org/x/crypto/ssh"
)

// patterns 是用于多路复用识别 SSH 握手特征的协议前缀。
var patterns = pattern.Pattern[pattern.SSH]

// NewServeConn 基于 sshproxy 库创建 SSH 代理处理器。
// raw query 会拼接后透传给底层服务端；若配置了用户，则启用密码认证
// （userinfo 格式 username:password）；返回的 patterns 为 SSH 握手前缀。
func NewServeConn(ctx context.Context, scheme string, address string, conf *anyproxy.Config) (anyproxy.ServeConn, []string, error) {
	s, err := sshproxy.NewSimpleServer(scheme + "://" + address + "?" + strings.Join(conf.RawQueries, "&"))
	if err != nil {
		return nil, nil, err
	}
	if conf.Users != nil {
		// 收集用户名->密码映射，用于 SSH 密码认证回调校验。
		auth := map[string]string{}
		for _, user := range conf.Users {
			password, _ := user.Password()
			auth[user.Username()] = password
		}
		s.ServerConfig.PasswordCallback = func(conn ssh.ConnMetadata, pwd []byte) (*ssh.Permissions, error) {
			if p, ok := auth[conn.User()]; ok && p == string(pwd) {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		}
		// 配置了认证时必须禁止无密码登录。
		s.ServerConfig.NoClientAuth = false
	}
	s.Context = ctx
	s.Logger = conf.Logger
	if conf.Dialer != nil {
		s.ProxyDial = conf.Dialer.DialContext
	}
	if conf.ListenConfig != nil {
		s.ProxyListen = conf.ListenConfig.Listen
	}
	s.BytesPool = conf.BytesPool
	return s, patterns, nil
}
