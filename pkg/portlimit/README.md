# pkg/portlimit

按监听端口解析每个连接的限速表（端口 → KB/s），供代理连接包装与端口转发共用。

## 主要能力

- `Table`：并发安全的限速表，保存全局默认限速和各监听端口的独立限速。
  - `New(globalKBps, rules)`：创建并填充。
  - `Set(globalKBps, rules)`：整体替换，并递增代次 `Gen()`（便于连接侧判断是否需要重建限速器）。
  - `ForPort(port)`：返回某个监听端口的有效限速，端口规则优先于全局，0 表示不限。
  - `HasPort(port)`：是否存在该端口的显式规则。
- `Port(listen)`：从 `"1080"`、`":1080"`、`"0.0.0.0:1080"` 等监听地址中提取端口。
- 规则类型 `PortRateLimit` 与监听解析 `ParseListenPort` 来自 `internal/config`。

## 用法

```go
table := portlimit.New(0, []config.PortRateLimit{
    {Listen: "0.0.0.0:1080", RateLimitKBps: 512},
})
lim := table.ForPort("1080") // 512
```
