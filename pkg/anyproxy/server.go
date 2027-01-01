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
//
// BytesPool 用于获取和归还临时缓冲区，供 io.CopyBuffer 等复用，以减少内存分配。
type BytesPool interface {
	Get() []byte
	Put([]byte)
}

// schemeMap 保存 scheme 到协议构造函数的映射，由 Register 填充。
var schemeMap = map[string]SchemeFunc{}

// Register 按 scheme 注册协议构造函数（通常在协议子包的 init() 中调用）。
func Register(scheme string, fun SchemeFunc) {
	schemeMap[scheme] = fun
}

// Config 是传给各协议的共享配置，包含认证用户、拨号/监听抽象、日志与缓冲区池等。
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
	//
	// 设置后供接受 UDP 流量的协议（如 SOCKS5 UDP ASSOCIATE、Shadowsocks UDP）使用，
	// 默认使用 net.ListenConfig.ListenPacket。
	UDPListenPacket func(ctx context.Context, network, address string) (net.PacketConn, error)
	// WrapConn, when set, is called for every accepted proxy connection.
	// It may return a wrapped connection or an error to reject the client.
	//
	// 设置后会对每个被接受的代理连接调用，可返回包装后的连接或返回错误以拒绝客户端。
	WrapConn func(net.Conn) (net.Conn, error)
}

// SchemeFunc 是协议构造函数：根据 scheme、监听地址与配置创建 ServeConn，
// 并返回用于多路复用匹配的协议前缀列表（返回 nil 表示作为兜底处理器）。
type SchemeFunc func(ctx context.Context, scheme string, address string, conf *Config) (ServeConn, []string, error)

// ServeConn 是协议处理器接口，负责处理一条已完成分发的连接。
type ServeConn interface {
	ServeConn(conn net.Conn)
}

// proxyURLs 由能暴露多个代理 URL 的处理器实现。
type proxyURLs interface {
	ProxyURLs() []string
}

// proxyURL 由能暴露单个代理 URL 的处理器实现。
type proxyURL interface {
	ProxyURL() string
}

// NewServeConn 按 scheme 查找已注册的协议构造函数并创建处理器；
// 若该 scheme 未注册则返回错误。
func NewServeConn(ctx context.Context, scheme string, address string, conf *Config) (ServeConn, []string, error) {
	sch, ok := schemeMap[scheme]
	if !ok || sch == nil {
		return nil, nil, fmt.Errorf("can't support scheme %q", scheme)
	}
	return sch(ctx, scheme, address, conf)
}
