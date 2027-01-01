# pkg/proxies/sshproxy

SSH 代理协议实现，向核心注册 `ssh` scheme。

## 能力

- 基于 `github.com/wzshiming/sshproxy` 提供 SSH 服务端入口，支持 TCP 转发（direct-tcpip / tcp-forward / streamlocal 等由导入的 `sshd/*` 扩展启用）。
- 支持用户/密码认证：`anyproxy.Config.Users` 中匹配的用户名密码可通过。
- URL 查询参数通过 `anyproxy.Config.RawQueries` 原样透传给 SSH 服务端配置。
- 通过 `pattern.SSH` 前缀接入多协议复用；注入 `Dialer`、`ListenConfig`、`Logger`、`BytesPool`。

## 注册

```go
func init() {
    anyproxy.Register("ssh", NewServeConn)
}
```

## 用法

```text
ssh://user:pass@0.0.0.0:1080
```

`pkg/proxies/register.go` 导入本包后自动注册。
