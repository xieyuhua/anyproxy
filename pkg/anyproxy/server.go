package anyproxy

import (
	"context"
	"fmt"
	"net"
	"net/url"

	_ "github.com/wzshiming/shadowsocks/init"
)

// BytesPool is an interface for getting and returning temporary
// bytes for use by io.CopyBuffer.
type BytesPool interface {
	Get() []byte
	Put([]byte)
}

var schemeMap = map[string]SchemeFunc{}

func Register(scheme string, fun SchemeFunc) {
	schemeMap[scheme] = fun
}

type Config struct {
	RawQueries   []string
	Users        []*url.Userinfo
	Dialer       Dialer
	ListenConfig ListenConfig
	Logger       Logger
	BytesPool    BytesPool
	// UDPListenPacket, when set, is used by protocols that accept UDP
	// traffic (SOCKS5 UDP ASSOCIATE, Shadowsocks UDP). It defaults to
	// net.ListenConfig.ListenPacket.
	UDPListenPacket func(ctx context.Context, network, address string) (net.PacketConn, error)
	// WrapConn, when set, is called for every accepted proxy connection.
	// It may return a wrapped connection or an error to reject the client.
	WrapConn func(net.Conn) (net.Conn, error)
}

type SchemeFunc func(ctx context.Context, scheme string, address string, conf *Config) (ServeConn, []string, error)

type ServeConn interface {
	ServeConn(conn net.Conn)
}

type proxyURLs interface {
	ProxyURLs() []string
}

type proxyURL interface {
	ProxyURL() string
}

func NewServeConn(ctx context.Context, scheme string, address string, conf *Config) (ServeConn, []string, error) {
	sch, ok := schemeMap[scheme]
	if !ok || sch == nil {
		return nil, nil, fmt.Errorf("can't support scheme %q", scheme)
	}
	return sch(ctx, scheme, address, conf)
}
