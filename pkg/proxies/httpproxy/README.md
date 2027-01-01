# pkg/proxies/httpproxy

HTTP 代理协议实现，向核心注册 `http` scheme。

## 能力

- 支持普通 HTTP 代理与 HTTPS CONNECT 隧道，兼容 HTTP/1.1 与 HTTP/2 握手特征（`pattern.HTTP` + `pattern.HTTP2`）。
- 支持 Basic 认证：`anyproxy.Config.Users` 中配置的用户名/密码会被校验。
- 注入 `Dialer`（上游拨号）、`Logger`、`BytesPool` 与 `BaseContext`。
- 基于 `anyproxy.NewHttpServeConn(&http.Server)` 适配到多协议复用框架。

## 注册

```go
func init() {
    anyproxy.Register("http", NewServeConn)
}
```

## 用法

在代理 URL 中直接使用 `http://` scheme 即可：

```text
http://user:pass@0.0.0.0:1080
```

`pkg/proxies/register.go` 导入本包后自动注册，无需手动调用。
