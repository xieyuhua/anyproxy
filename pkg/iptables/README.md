# pkg/iptables

在 Linux 上管理独立的 ipset + iptables INPUT 链，用于代理/转发端口的 IP 封禁与白名单；并支持独立的端口限流链（rate / hashlimit / connlimit）。其他平台返回 `ErrUnavailable`。

## 主要能力

- **拦截链**：`Manager`（`New(ports...)` 指定受保护端口）维护专用链 `ANYPROXY` 与 ipset `anyproxy_block`：
  - `Apply(whitelist, blocked)`：应用白名单/黑名单规则（白名单为空表示不限制来源）；
  - `Block(entry, timeoutSec)` / `Unblock(entry)` / `UnblockAll()`：封禁（支持 IP 或 CIDR、可选超时自动解封）、解封单个/全部；
  - `ListBlocked()`、`Status()`、`Reset()`：查看 ipset 成员、链规则输出、清理链；
  - `Available()`：检测系统是否具备 `iptables` 与 `ipset`；`ValidateEntry` 校验 IP/CIDR 输入。
- **端口限流链**：独立链 `LimitChain = "ANYPROXY_LIMIT"`，从 INPUT 第 1 条跳转接入，不影响系统规则：
  - `RenderLimitRules(PortLimit)`：渲染单条规则的 iptables 参数（`rate` 全局限速、`hashlimit` 按源 IP 限速、`connlimit` 按源 IP 并发上限；动作为 DROP/REJECT）；
  - `RenderLimitScript(list, includeJump)`：渲染 `iptables-restore` 脚本预览；
  - `Manager.ApplyLimits(list)` / `ListLimitRules()` / `ClearLimits()`：写入、查看、清空规则链。

## 说明

- 所有操作通过 `iptables`/`ipset` 命令行执行；在 Windows/macOS 上 `Available()` 返回 false，管理接口仍可保存配置。
- 规则结构 `PortLimit` 定义在 `internal/config`（JSON 配置模型），本包负责渲染与执行。
