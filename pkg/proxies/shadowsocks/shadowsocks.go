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
type UDPRelay struct {
	s *shadowsocks.SimplePacketServer
}

// Close stops the relay.
func (r *UDPRelay) Close() error {
	if r == nil || r.s == nil {
		return nil
	}
	return r.s.Close()
}

// StartUDP binds the Shadowsocks UDP relay for scheme/address/credentials
// and starts serving encrypted UDP packets. The caller owns the returned
// relay and must Close it on shutdown.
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
var _ net.PacketConn
