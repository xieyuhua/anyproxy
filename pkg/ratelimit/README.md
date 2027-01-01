# pkg/ratelimit

HAProxy 风格的令牌桶限速：按规则/端口共享的桶（rate + burst），以及连接和 Writer 的包装器。

## 主要能力

- `Limiter`：共享令牌桶，`rate` 为持续速率（字节/秒），`burst` 为桶容量（吸收短时突发）。nil 表示不限速。
  - `New(bytesPerSecond)`、`NewWithBurst(bytesPerSecond, burst)`：`rate <= 0` 返回 nil；`burst <= 0` 默认 `2 * rate`（与 HAProxy 默认一致）。
  - `Rate()`、`Burst()`：读取配置。
  - `Wait(ctx, n)`：等待直到获得 n 字节额度或 ctx 取消。
- `Conn`：包装 `net.Conn`，对读、写两个方向都施加限速；`NewConn(conn, limiter)`、`WrapConn(ctx, conn, limiter)`；`CloseWrite()` 透传半关闭。
- `NewWriter(ctx, dst, lim)`：包装 `io.Writer`，写操作受限速约束（nil limiter 原样返回）。

## 用法

```go
lim := ratelimit.NewWithBurst(1024*1024, 2*1024*1024) // 1 MB/s，突发 2 MB
conn = ratelimit.WrapConn(ctx, conn, lim)
```

## 说明

- 桶是共享的：同一规则/端口的多条连接共用一个 `Limiter`，符合 HAProxy `rate`/`burst` 的语义。
- 多个传输方向各自创建桶即可实现上下行分别限速。
