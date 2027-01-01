# 目录结构与架构说明

```
anyproxy/
├── cmd/anyproxy/          # 程序入口（flag、信号处理、服务启动编排）
├── pkg/                   # 可被外部复用的公共包（每个子包均有 README，见 pkg/README.md）
│   ├── anyproxy/          # 代理核心：多协议复用（cmux）、连接调度、优雅退出
│   ├── forward/           # 高性能 TCP 端口转发 + 负载均衡
│   ├── guard/             # IP 白名单/黑名单/每 IP 并发限制
│   ├── iptables/          # iptables + ipset 拦截、查看、解封与独立链端口限流
│   ├── ntunnel/           # Navicat HTTP 隧道（MySQL / PostgreSQL / SQLite 协议兼容，另含 Oracle 扩展）
│   ├── portlimit/         # 按端口限速解析（端口→KB/s）
│   ├── proxies/           # 协议实现（http / socks4 / socks5 / ssh / shadowsocks）及注册表
│   ├── pprof/             # pprof 调试协议
│   ├── ratelimit/         # 令牌桶限速（rate + burst）
│   └── service/           # 开机自启（systemd / launchd / Windows SCM）
├── internal/              # 仅本项目可用（Go internal 约束）
│   ├── auth/              # 管理员密码 bcrypt 哈希与登录限流
│   ├── accesslog/         # 内存环形访问日志（代理 + 转发连接）
│   ├── actives/           # 活跃连接追踪（总览实时连接与端口映射）
│   ├── admin/             # 内嵌 Web 管理面板 + REST API + 静态资源
│   ├── config/            # 配置模型、校验、JSON 持久化
│   └── connlog/           # 代理连接包装：白名单/限流/访问日志
├── web/                   # Vue 3 + Vite 管理前端（构建产物写入 internal/admin/static）
├── configs/               # 配置模板（config.json）
├── scripts/               # build.sh / install.sh
├── deploy/                # 部署资产：systemd、launchd、docker
├── Makefile               # 企业级开发/构建目标
├── go.mod / go.sum
└── README.md
```

## 分层

- `cmd/anyproxy`：只做参数解析与生命周期编排，不包含业务逻辑。
- `web/`：Vue 3 单页管理面板，`npm run build` 输出到 `internal/admin/static` 后由 Go embed 打进二进制。
- `pkg/*`：稳定的公共能力：`pkg/anyproxy` 是代理核心，`pkg/proxies` 通过 `init()` 注册协议；
  `pkg/forward`（TCP 转发 + 负载均衡）、`pkg/guard`（IP 白名单/黑名单/并发限制）、
  `pkg/iptables`（拦截与端口限流）、`pkg/ntunnel`（Navicat HTTP 隧道）、`pkg/portlimit`
  （按端口限速）、`pkg/ratelimit`（令牌桶限速）、`pkg/service`（开机自启）可被独立复用。
- `internal/*`：仅服务本程序的管理与运行时能力（管理面板、配置、访问日志、活跃连接、连接包装），
  模块之间单向依赖：`admin` → `pkg/forward`/`pkg/guard`/`pkg/iptables`/`pkg/ntunnel`/`pkg/portlimit`/`internal/config`；
  `pkg/forward` → `pkg/ratelimit`/`pkg/portlimit`/`internal/config`；`pkg/guard` → `pkg/forward`；
  `pkg/ntunnel` → `internal/config`。

## 常用命令

```bash
make build        # 构建本机二进制
make test         # 运行全部测试
make build-all    # 多平台构建
make install      # 生成配置并安装开机自启服务
./scripts/build.sh all
```
