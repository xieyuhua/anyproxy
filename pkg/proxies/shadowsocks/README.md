# pkg/proxies/shadowsocks

Shadowsocks 代理协议实现，向核心注册 `shadowsocks` 与 `ss` scheme。

## 能力

- 用户信息（userinfo）需包含加密方式与密码，例如 `aes-256-gcm:secret`，或使用 base64 形式；`ValidateUser` 可提前校验。
- `NewServeConn` 提供 TCP 服务并接入多协议复用（无前缀分流，作为该监听的默认处理器）。
- `StartUDP(ctx, scheme, address, conf)` 启动同端口 UDP 中继（核心只分发 TCP），返回 `*UDPRelay`，退出时调用 `Close()`。
- 支持 `anyproxy.Config.Dialer`、`UDPListenPacket`（自定义 UDP 监听）、`Logger`、`BytesPool`。

## 注册

```go
func init() {
    anyproxy.Register("shadowsocks", NewServeConn)
    anyproxy.Register("ss", NewServeConn)
}
```

## 用法

```text
ss://aes-256-gcm:secret@0.0.0.0:1080
```

程序入口 `cmd/anyproxy` 会在启动时对 shadowsocks 地址额外调用 `StartUDP` 启用 UDP 中继。
