# pkg/anyproxy

代理核心：把多个代理协议复用（cmux 多路复用）在同一个监听地址上，并统一管理监听、连接调度与优雅退出。

## 主要能力

- 协议注册表：通过 `Register(scheme, fn)` 按 URL scheme 注册代理实现，`NewServeConn` 按 scheme 创建处理器。
- 多协议复用：`patternMux` 读取连接首字节匹配已注册的协议前缀（如 HTTP、SOCKS4/5、SSH 握手特征），把前缀字节回放给对应处理器；读取容忍握手指令被拆到多个 TCP 段的情况。
- 监听与调度：`AnyProxy.Run(ctx)` 为每个 host 起监听，`WrapConn` 可在 accept 后包装/拒绝连接；`Host.ServeConn` 按协议分发。
- HTTP 服务适配：`NewHttpServeConn(*http.Server)` 把标准 `http.Server` 包装成 `ServeConn`，供 `pprof` 及 HTTP 协议使用。
- 配置注入：`Config` 提供 `Dialer`、`ListenConfig`、`Logger`、`BytesPool`、`UDPListenPacket`（SOCKS5 UDP、Shadowsocks UDP）与 `WrapConn`。

## 典型用法

```go
import (
    "context"
    "github.com/wzshiming/anyproxy/pkg/anyproxy"
    _ "github.com/wzshiming/anyproxy/pkg/proxies" // 注册 http/socks4/socks5/ssh/shadowsocks
)

conf := &anyproxy.Config{}
p, err := anyproxy.NewAnyProxy(ctx, []string{"socks5://0.0.0.0:1080"}, conf)
if err != nil {
    return err
}
err = p.Run(ctx) // 同时复用 socks5:// 上的多条协议
```

## 主要类型/接口

- `AnyProxy`：`NewAnyProxy`、`Run`、`ListenAndServe`、`Match`、`Hosts`。
- `Host`：`ServeConn`、`Serve`、`ProxyURLs`。
- `Config`、`ServeConn`、`SchemeFunc`、`Register`、`NewServeConn`、`NewHttpServeConn`。
- `Dialer`、`ListenConfig`、`Logger`、`BytesPool`。

## 说明

- 该包只负责协议复用与监听调度，不包含具体协议语义；具体协议由 `pkg/proxies/*` 通过 `init()` 注册。
