// Package shadowsocks 实现 Shadowsocks 代理：向 anyproxy 注册 "shadowsocks"
// 与 "ss" scheme（TCP 由核心多路复用分发），并提供独立的 UDP 中继 StartUDP。
// userinfo 需包含加密方式与密码，格式为 cipher:password（如 aes-256-gcm:secret），
// 或使用其 base64 形式，可用 ValidateUser 提前校验。
package shadowsocks

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/wzshiming/anyproxy/pkg/anyproxy"
	"github.com/wzshiming/shadowsocks"
)

// NewServeConn builds a Shadowsocks TCP server. The userinfo must contain a
// cipher and password, e.g. "aes-256-gcm:secret" or the base64 form.
//
// Shadowsocks also supports a UDP relay on the same port. Because the core
// proxy dispatches only TCP connections, the UDP relay is started through
// StartUDP and wired in cmd/anyproxy.
//
// NewServeConn 创建 Shadowsocks TCP 服务器；userinfo 必须包含加密方式与密码，
// 例如 "aes-256-gcm:secret" 或其 base64 形式。
// 由于核心只分发 TCP 连接，同端口 UDP 中继需通过 StartUDP 单独启动（见 cmd/anyproxy）。
// 返回的匹配前缀为 nil，表示作为该 host 的兜底处理器。
func NewServeConn(ctx context.Context, scheme string, address string, conf *anyproxy.Config) (anyproxy.ServeConn, []string, error) {
	addr, err := buildAddr(scheme, address, conf)
	if err != nil {
		return nil, nil, err
	}
	s, err := shadowsocks.NewSimpleServer(addr)
	if err != nil {
		return nil, nil, err
	}
	s.Context = ctx
	s.Logger = conf.Logger
	if conf.Dialer != nil {
		s.ProxyDial = conf.Dialer.DialContext
	}
	s.BytesPool = conf.BytesPool
	return s, nil, nil
}

// UDPRelay is a running Shadowsocks UDP relay.
//
// UDPRelay 表示一个运行中的 Shadowsocks UDP 中继。
type UDPRelay struct {
	s *shadowsocks.SimplePacketServer
}

// Close stops the relay.
//
// Close 停止 UDP 中继；对 nil 接收者安全。
func (r *UDPRelay) Close() error {
	if r == nil || r.s == nil {
		return nil
	}
	return r.s.Close()
}

// StartUDP binds the Shadowsocks UDP relay for scheme/address/credentials
// and starts serving encrypted UDP packets. The caller owns the returned
// relay and must Close it on shutdown.
//
// StartUDP 根据 scheme、地址与 userinfo 凭据绑定 Shadowsocks UDP 监听并开始
// 处理加密的 UDP 数据包。若配置了 UDPListenPacket，则使用自定义的 PacketConn。
// 调用方拥有返回的中继，关闭时必须调用 Close。
func StartUDP(ctx context.Context, scheme string, address string, conf *anyproxy.Config) (*UDPRelay, error) {
	addr, err := buildAddr(scheme, address, conf)
	if err != nil {
		return nil, err
	}
	p, err := shadowsocks.NewSimplePacketServer(addr)
	if err != nil {
		return nil, err
	}
	p.Context = ctx
	p.Logger = conf.Logger
	if conf.BytesPool != nil {
		p.BytesPool = conf.BytesPool
	}
	if conf.UDPListenPacket != nil {
		pc, err := conf.UDPListenPacket(ctx, "udp", address)
		if err != nil {
			return nil, err
		}
		p.Network = "udp"
		p.PacketConn = pc
	}
	if err := p.Start(ctx); err != nil {
		return nil, err
	}
	return &UDPRelay{s: p}, nil
}

// ValidateUser checks that a userinfo string (cipher:password or base64)
// is usable. It is exported so callers can validate config early.
//
// ValidateUser 校验 userinfo（cipher:password 或 base64 形式）是否可用：
// 加密方式必须被支持且密码不能为空；导出以便调用方尽早校验配置。
func ValidateUser(user *url.Userinfo) error {
	if user == nil {
		return fmt.Errorf("shadowsocks credentials are required")
	}
	cipherName, password, err := shadowsocks.GetCipherAndPasswordFromUserinfo(user)
	if err != nil {
		return err
	}
	if !shadowsocks.IsCipher(strings.ToLower(cipherName)) {
		return fmt.Errorf("shadowsocks: unsupported cipher %q", cipherName)
	}
	if password == "" {
		return fmt.Errorf("shadowsocks: password is required")
	}
	return nil
}

// buildAddr 校验仅允许单个认证方式并组合成 scheme://userinfo@address 形式的地址。
func buildAddr(scheme, address string, conf *anyproxy.Config) (string, error) {
	if len(conf.Users) != 1 {
		return "", fmt.Errorf("shadowsocks only supports a single authentication method")
	}
	if err := ValidateUser(conf.Users[0]); err != nil {
		return "", err
	}
	return scheme + "://" + conf.Users[0].String() + "@" + address, nil
}

// ensure net is referenced for the PacketConn listener type in StartUDP.
//
// 确保 net 包被引用（对应 StartUDP 中的 PacketConn 监听类型）。
var _ net.PacketConn
