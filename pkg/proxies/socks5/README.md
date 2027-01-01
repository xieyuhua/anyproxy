# pkg/proxies/socks5

SOCKS5 代理协议实现，向核心注册 `socks5` 与 `socks5h` scheme。

## 能力

- 支持用户名/密码认证（`anyproxy.Config.Users`），支持普通 SOCKS5 与远程域名解析（`socks5h`）。
- 通过 `pattern.SOCKS5` 前缀接入多协议复用。
- 支持 `anyproxy.Config.ListenConfig`（上游拨号监听配置）与 `UDPListenPacket`（SOCKS5 UDP ASSOCIATE）。
- 注入 `Dialer`、`Logger`、`BytesPool`。

## 注册

```go
func init() {
    anyproxy.Register("socks5", NewServeConn)
    anyproxy.Register("socks5h", NewServeConn)
}
```

## 用法

```text
socks5://user:pass@0.0.0.0:1080
socks5h://user:pass@0.0.0.0:1080
```

`pkg/proxies/register.go` 导入本包后自动注册。
