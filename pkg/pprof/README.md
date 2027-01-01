# pkg/pprof

通过代理多路复用暴露标准 `net/http/pprof` 调试端点。

## 能力

- 注册 `pprof` scheme（`init.go` 中 `anyproxy.Register("pprof", NewServeConn)`），可在代理地址后以 `pprof://` 形式复用同一端口。
- 仅当连接路径以 `/debug/pprof/` 开头时才由本处理器接管（其余流量继续走其他协议），因此不会影响同端口的正常代理。
- 暴露端点：`/debug/pprof/`、`cmdline`、`profile`、`symbol`、`trace`。

## 用法

```go
import (
    _ "github.com/wzshiming/anyproxy/pkg/pprof"
    "github.com/wzshiming/anyproxy/pkg/anyproxy"
)

// 在代理地址列表中加入 pprof:// 地址即可复用同一监听端口
p, _ := anyproxy.NewAnyProxy(ctx, []string{
    "socks5://0.0.0.0:1080",
    "pprof://0.0.0.0:1080",
}, conf)
```

程序入口 `cmd/anyproxy` 会在启用管理面板时以 `pprof://` 形式挂载该端点。

## 注意

pprof 会把运行时信息暴露给访问者，请仅在受信环境或配合访问控制/认证时启用。
