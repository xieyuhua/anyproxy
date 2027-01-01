// Package anyproxy 实现代理核心：按 URL scheme 注册代理协议，并把多个协议
// 复用（多路复用）在同一个监听地址上，统一管理监听、连接分发与优雅退出。
//
// 该包只负责协议复用与监听调度，不包含具体协议语义；具体协议由
// pkg/proxies/* 通过 init() 调用 Register 注册。
package anyproxy

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"

	"golang.org/x/sync/errgroup"
)

// Dialer 是拨号抽象（通常由 *net.Dialer 实现），供各协议向外发起连接使用。
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// ListenConfig 是监听抽象（通常由 *net.ListenConfig 实现），供各协议按需创建监听。
type ListenConfig interface {
	Listen(ctx context.Context, network, address string) (net.Listener, error)
}

// AnyProxy 是代理核心实例，保存按 host 分组的处理器以及全局配置。
type AnyProxy struct {
	proxies map[string]*Host
	conf    *Config
}

// Logger 是日志抽象，*log.Logger 等均满足该接口。
type Logger interface {
	Println(v ...interface{})
}

// NewAnyProxy 根据地址列表（形如 scheme://[user:pass@]host:port?rawquery）创建代理。
// 相同 host 的多个地址会被合并到同一个 Host，并按协议前缀把连接复用到同一端口。
// 组合式地址（如 ss://cipher:password@host、http://user:pass@host）中的用户信息和
// raw query 会被收集到该 host 的 Config 中，供各协议做认证或透传参数。
func NewAnyProxy(ctx context.Context, addrs []string, conf *Config) (*AnyProxy, error) {
	if conf == nil {
		conf = &Config{}
	} else {
		c := *conf
		conf = &c
	}
	if conf.ListenConfig == nil {
		conf.ListenConfig = &net.ListenConfig{}
	}

	proxies := map[string]*Host{}
	// 按 host 收集用户信息：若某个地址未指定用户（u.User == nil），
	// 则把 users[unique] 置为 nil，表示该地址不启用认证。
	users := map[string][]*url.Userinfo{}
	for _, addr := range addrs {
		u, err := url.Parse(addr)
		if err != nil {
			return nil, err
		}

		unique := fmt.Sprintf("%s://%s", u.Scheme, u.Host)
		if u.User == nil {
			users[unique] = nil
		} else {
			if user, ok := users[unique]; !ok || user != nil {
				users[unique] = append(users[unique], u.User)
			}
		}
		// 复制一份配置，把当前地址的 raw query 和已收集的用户信息追加进去。
		hostconf := *conf
		hostconf.RawQueries = append(hostconf.RawQueries, u.RawQuery)
		hostconf.Users = append(users[unique], hostconf.Users...)

		// 按 scheme 找到对应协议构造函数并创建处理器及其匹配前缀。
		s, patterns, err := NewServeConn(ctx, u.Scheme, u.Host, &hostconf)
		if err != nil {
			return nil, err
		}
		mux, ok := proxies[u.Host]
		if !ok {
			mux = &Host{
				mux:  newPatternMux(),
				conf: conf,
			}
		}

		// 记录该协议对外暴露的代理 URL，便于调用方查询。
		if p, ok := s.(proxyURLs); ok {
			mux.proxies = append(mux.proxies, p.ProxyURLs()...)
		} else if p, ok := s.(proxyURL); ok {
			mux.proxies = append(mux.proxies, p.ProxyURL())
		}
		// 有匹配前缀则注册到多路复用器，否则作为该 host 的兜底处理器。
		if patterns == nil {
			mux.mux.notFound(s)
		} else {
			mux.mux.handlePrefix(s, patterns...)
		}
		proxies[u.Host] = mux
	}
	proxy := &AnyProxy{
		conf:    conf,
		proxies: proxies,
	}
	return proxy, nil
}

// Match 返回指定 host:port 对应的 Host，不存在时返回 nil。
func (a *AnyProxy) Match(addr string) *Host {
	return a.proxies[addr]
}

// Hosts 返回所有已注册的 host:port，按字典序排序。
func (a *AnyProxy) Hosts() []string {
	hosts := make([]string, 0, len(a.proxies))
	for proxy := range a.proxies {
		hosts = append(hosts, proxy)
	}
	sort.Strings(hosts)
	return hosts
}

// ListenAndServe 在指定地址上监听并服务，仅处理与 address 完全匹配的 host。
func (a *AnyProxy) ListenAndServe(network, address string) error {
	host := a.Match(address)
	if host == nil {
		return fmt.Errorf("not match address %q", address)
	}
	return host.ListenAndServe(network, address)
}

// Run 为每个 host 启动监听并并发服务。ctx 取消时会优雅关闭所有监听：
// context.AfterFunc 在 ctx 结束时关闭监听以解除 Accept 阻塞，
// Accept 因 ctx 取消而失败时返回 nil 而非错误；若某个监听创建失败，
// 会先关闭已创建的监听再返回错误。
func (a *AnyProxy) Run(ctx context.Context) error {
	group, ctx := errgroup.WithContext(ctx)
	var listeners []net.Listener
	for _, address := range a.Hosts() {
		address := address
		host := a.Match(address)
		if host == nil {
			return fmt.Errorf("not match address %q", address)
		}
		listener, err := a.conf.ListenConfig.Listen(ctx, "tcp", address)
		if err != nil {
			for _, l := range listeners {
				_ = l.Close()
			}
			return err
		}
		listeners = append(listeners, listener)
		group.Go(func() error {
			for {
				conn, err := listener.Accept()
				if err != nil {
					if ctx.Err() != nil {
						return nil
					}
					return err
				}
				if a.conf.WrapConn != nil {
					// WrapConn 可用于包装连接或返回错误以拒绝客户端。
					wrapped, werr := a.conf.WrapConn(conn)
					if werr != nil {
						_ = conn.Close()
						continue
					}
					if wrapped != nil {
						conn = wrapped
					}
				}
				go host.ServeConn(conn)
			}
		})
	}
	// 在 ctx 取消时关闭所有监听，避免 Accept 永久阻塞导致无法退出。
	stop := context.AfterFunc(ctx, func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	})
	defer stop()
	return group.Wait()
}

// Host 对应一个 host:port，内部持有多路复用器与配置，负责把连接分发到具体协议。
type Host struct {
	mux     *patternMux
	proxies []string
	conf    *Config
}

// ProxyURLs 返回该 host 上各协议对外暴露的代理 URL 列表。
func (h *Host) ProxyURLs() []string {
	return h.proxies
}

// ServeConn 把连接交给多路复用器，按协议前缀分发。
func (h *Host) ServeConn(conn net.Conn) {
	h.mux.ServeConn(conn)
}

// ListenAndServe 在指定地址上创建监听并开始服务。
func (h *Host) ListenAndServe(network, address string) error {
	listener, err := h.conf.ListenConfig.Listen(context.Background(), network, address)
	if err != nil {
		return err
	}
	return h.Serve(listener)
}

// Serve 循环接受连接并为每个连接启动单独的 serving goroutine。
func (h *Host) Serve(listener net.Listener) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go h.ServeConn(conn)
	}
}
