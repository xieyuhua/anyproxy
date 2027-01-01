# pkg/ 目录说明

可被外部复用的公共包。每个子包职责单一，彼此通过接口解耦。

| 包 | 说明 |
|----|------|
| [`anyproxy/`](anyproxy/README.md) | 代理核心：协议注册表、按首字节分流的多协议复用（cmux）、连接调度与优雅退出。 |
| [`proxies/`](proxies/README.md) | 协议实现与注册：http / socks4 / socks5 / ssh / shadowsocks。 |
| [`pprof/`](pprof/README.md) | 通过代理多路复用暴露的标准 `net/http/pprof` 调试端点。 |
| [`forward/`](forward/README.md) | 高性能 TCP 端口转发：负载均衡、健康检查、白名单、限速与连接统计。 |
| [`guard/`](guard/README.md) | IP 白名单/黑名单校验与每 IP 并发连接限制（与转发规则共享额度）。 |
| [`iptables/`](iptables/README.md) | Linux 下的 iptables/ipset 拦截链与独立链端口限流（rate / hashlimit / connlimit）。 |
| [`ntunnel/`](ntunnel/README.md) | Navicat HTTP 隧道协议实现：MySQL / PostgreSQL / SQLite 兼容，另含 Oracle 扩展端点。 |
| [`portlimit/`](portlimit/README.md) | 按监听端口解析连接限速表（端口 → KB/s），供转发与代理连接共用。 |
| [`ratelimit/`](ratelimit/README.md) | HAProxy 风格令牌桶限速：共享桶（rate + burst）、连接包装与限速 Writer。 |
| [`service/`](service/README.md) | 开机自启安装/卸载：systemd、launchd、Windows SCM。 |

## 包间依赖

```
anyproxy  ←  proxies、pprof            （协议通过 init() 注册到 anyproxy）
proxies   →  anyproxy
pprof     →  anyproxy
forward   →  portlimit、ratelimit、internal/config、internal/accesslog、internal/actives
guard     →  forward（复用 IPMatcher）
iptables  →  internal/config（PortLimit 类型）
ntunnel   →  internal/config（NTunnelConfig 类型）
portlimit →  internal/config（PortRateLimit / ParseListenPort）
ratelimit →  （仅标准库）
service   →  （仅标准库）
```

> 说明：`forward`、`iptables`、`ntunnel`、`portlimit` 目前仍引用 `internal/config` 中的配置类型；
> `anyproxy`、`proxies`、`pprof`、`guard`、`ratelimit`、`service` 不依赖 `internal/`。

## 相关

- 程序入口在 `cmd/anyproxy/`，管理面板与运行时能力在 `internal/`。
- 顶层使用说明见仓库根目录 [README.md](../README.md) 与 [docs_ARCHITECTURE.md](../docs_ARCHITECTURE.md)。
