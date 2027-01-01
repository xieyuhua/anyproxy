# pkg/proxies/socks4

SOCKS4 / SOCKS4a 代理协议实现，向核心注册 `socks4` 与 `socks4a` scheme。

## 能力

- 通过 `github.com/wzshiming/cmux/pattern` 的 `pattern.SOCKS4` 前缀接入多协议复用。
- 支持用户名认证：配置的 `anyproxy.Config.Users` 中，用户名匹配即通过（SOCKS4 无密码）。
- 注入 `Dialer`、`Logger`、`BytesPool`。

## 注册

```go
func init() {
    anyproxy.Register("socks4", NewServeConn)
    anyproxy.Register("socks4a", NewServeConn)
}
```

## 用法

```text
socks4://user@0.0.0.0:1080
socks4a://0.0.0.0:1080
```

`pkg/proxies/register.go` 导入本包后自动注册。
