# pkg/proxies

代理协议实现与注册表：每个协议子包通过 `init()` 调用 `anyproxy.Register(scheme, NewServeConn)` 注册，导入 `pkg/proxies` 即可启用全部协议。

## 子包

| 子包 | scheme | 说明 |
|------|--------|------|
| `httpproxy/` | `http` | HTTP 代理（支持普通代理与 CONNECT，兼容 HTTP/1.1 与 HTTP/2 握手特征），支持 Basic 认证。 |
| `socks4/` | `socks4`、`socks4a` | SOCKS4/4a 代理，支持用户名校验。 |
| `socks5/` | `socks5`、`socks5h` | SOCKS5 代理，支持用户名/密码认证；支持 `ListenConfig` 与 `UDPListenPacket`（UDP ASSOCIATE）。 |
| `sshproxy/` | `ssh` | SSH 代理（基于 sshproxy 库提供 SSH 服务端入口并转发/代理 TCP），支持密码认证与连接参数透传（`RawQueries`）。 |
| `shadowsocks/` | `shadowsocks`、`ss` | Shadowsocks 代理（TCP 由核心复用，UDP 中继通过 `StartUDP` 单独启动），提供 `ValidateUser` 校验用户格式。 |

## 注册机制

```go
// pkg/proxies/register.go（导入即注册全部协议）
import (
    _ "github.com/wzshiming/anyproxy/pkg/proxies/httpproxy"
    _ "github.com/wzshiming/anyproxy/pkg/proxies/shadowsocks"
    _ "github.com/wzshiming/anyproxy/pkg/proxies/socks4"
    _ "github.com/wzshiming/anyproxy/pkg/proxies/socks5"
    _ "github.com/wzshiming/anyproxy/pkg/proxies/sshproxy"
)
```

每个子包的 `init.go` 只做一行注册，核心逻辑在同名 `.go` 文件中；`NewServeConn` 接收 `*anyproxy.Config` 并注入 `Dialer`、`Logger`、`BytesPool`、认证用户等。

## Shadowsocks UDP

核心代理只分发 TCP 连接；Shadowsocks 的 UDP 中继需在入口处调用 `shadowsocks.StartUDP(ctx, scheme, address, conf)` 单独启动，返回的 `*UDPRelay` 可通过 `Close()` 关闭。

## 测试

`pkg/proxies/proxy_test.go` 通过 `anyproxy.NewAnyProxy` 端到端验证各协议的转发。
