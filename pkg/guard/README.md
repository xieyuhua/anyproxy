# pkg/guard

IP 白名单/黑名单校验与每 IP 并发连接限制，供代理监听与端口转发共享同一份每 IP 额度。

## 主要能力

- `Guard` 维护一个 `IPMatcher`（白名单/黑名单，黑名单优先，白名单为空表示放行全部）以及每个 IP 的并发连接计数。
- `Acquire(addr)`：校验白名单并占用一个并发槽位（同时受 `maxPerIP` 限制），返回 `(ok, ip)`；调用方必须在连接结束后 `Release(ip)`。
- `AcquireIP(ip)`：只占并发槽位不校验白名单，供 `pkg/forward` 的 `ConnLimiter` 接口使用，使代理与转发规则共享每 IP 并发预算；`ip == nil` 时返回 true。
- `Update(allow, deny, maxPerIP)`：运行时热替换规则与上限，原子生效。
- `Allowed(ip)`、`Active()`：查询放行结果与当前追踪的连接数。

## 用法

```go
g, err := guard.New(
    []string{"10.0.0.0/8", "*.example.com"}, // allow
    []string{"10.0.0.99"},                    // deny（优先）
    64,                                       // 每 IP 最大并发，0 表示不限
)
if err != nil { return err }

ok, ip := g.Acquire(conn.RemoteAddr())
if !ok { conn.Close(); return }
defer g.Release(ip)
```

## 依赖

标准库 + `pkg/forward`（复用 `forward.IPMatcher` / `forward.ParseIPOrCIDR` 的 IP/CIDR 解析与匹配规则）。
