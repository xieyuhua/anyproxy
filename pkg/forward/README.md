# pkg/forward

高性能 TCP 端口转发器，支持多目标负载均衡、健康检查、客户端 IP 白名单、限速与连接统计。

## 主要能力

- **规则管理**：`ForwardRule`（`internal/config`）描述监听地址、目标列表、策略等；`Manager.Apply(rules)` 热应用（增删改规则无需重启），`StartRule` 单条启停替换，`Stop` 停止全部。
- **负载均衡**：`roundrobin`（默认）、`leastconn`、`random`，目标故障时自动摘除并重试。
- **健康检查**：主动 TCP 探测（`HealthCheck`、`CheckIntervalSec`、`FailThreshold`、`FailTimeoutSec`）；被动失败的目标也会被摘除。
- **访问控制**：`IPMatcher`（IP/CIDR 白名单 + 黑名单，黑名单优先）配合 `SetGlobalMatcher`、单规则 `Whitelist`；`ConnLimiter` 接口（通常由 `pkg/guard` 实现）限制每 IP 并发，规则配置项 `MaxConns` 限制单规则总并发。
- **限速**：`SetGlobalRateLimitKBps`、`SetPortRateLimits(*portlimit.Table)` 与单规则 `RateLimitKBps`，优先级：规则自身 > 按端口 > 全局。
- **统计与日志**：`Stats(rules)` 返回每条规则/目标的健康状态、活跃连接数、收发字节数、接受/拒绝/限速计数；连接写入 `internal/accesslog` 与 `internal/actives`。
- **连接管道**：导出的 `Pipe(client, upstream)` 双向转发并返回收发字节数。

## 主要类型/接口

- `Manager`：`NewManager`、`Apply`、`StartRule`、`Stop`、`SetGlobalMatcher`、`SetGlobalRateLimitKBps`、`SetPortRateLimits`、`SetLimiter`、`Stats`。
- `IPMatcher`：`NewIPMatcher`、`Allowed`、`ParseIPOrCIDR`、`SplitEntry`（支持 `IP 备注` / `IP #备注` 形式）、`RemoteIP`。
- `Rule`、`Stats`、`TargetStatus`、`ConnLimiter`、`Pipe`。

## 依赖

标准库 + `pkg/portlimit`、`pkg/ratelimit`、`internal/config`、`internal/accesslog`、`internal/actives`。
