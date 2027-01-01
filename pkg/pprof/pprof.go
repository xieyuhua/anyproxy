// Package pprof 通过代理多路复用暴露标准 net/http/pprof 调试端点：
// 向 anyproxy 注册 "pprof" scheme，仅当连接以 HTTP 握手加 /debug/pprof/
// 前缀开头时才由本处理器接管，因此可与同端口的其他代理协议共存。
package pprof

import (
	"context"
	"net"
	"net/http"
	"net/http/pprof"

	"github.com/wzshiming/anyproxy/pkg/anyproxy"
	"github.com/wzshiming/cmux/pattern"
)

// prefix 是 pprof 调试端点的路径前缀。
const prefix = "/debug/pprof/"

// NewServeConn 创建一个提供 pprof 端点的 HTTP 处理器，并返回用于多路复用的
// 协议前缀（HTTP/HTTP2 握手前缀 + "/debug/"）。注意 pprof 会向访问者暴露
// 运行时信息，应仅在受信环境或配合访问控制时启用。
func NewServeConn(ctx context.Context, scheme string, address string, conf *anyproxy.Config) (anyproxy.ServeConn, []string, error) {
	// 注册 /debug/pprof/ 下的标准调试端点。
	mux := http.NewServeMux()
	mux.HandleFunc(prefix+"", pprof.Index)
	mux.HandleFunc(prefix+"cmdline", pprof.Cmdline)
	mux.HandleFunc(prefix+"profile", pprof.Profile)
	mux.HandleFunc(prefix+"symbol", pprof.Symbol)
	mux.HandleFunc(prefix+"trace", pprof.Trace)

	var patterns []string

	// 多路复用前缀：在 HTTP/HTTP2 握手特征后拼接 "/debug/"，
	// 使只有调试请求才进入 pprof，其余流量继续交由其他协议处理。
	tmp := pattern.Pattern[pattern.HTTP]
	patterns = make([]string, 0, len(tmp)+1)
	for _, t := range tmp {
		patterns = append(patterns, t+"/debug/")
	}
	s := http.Server{
		BaseContext: func(listener net.Listener) context.Context {
			return ctx
		},
		Handler: mux,
	}
	return anyproxy.NewHttpServeConn(&s), patterns, nil
}
