# pkg/ntunnel

Navicat HTTP 隧道协议实现，供管理面板 HTTP 监听器挂载，使 Navicat 客户端可以通过 HTTP 访问数据库。

## 端点与后端

| Backend | 路由 | 说明 |
|---------|------|------|
| `MySQL` | `/ntunnel_mysql.php` | Navicat 官方 MySQL 隧道脚本协议（version 206）。 |
| `Pgsql` | `/ntunnel_pgsql.php` | Navicat 官方 PostgreSQL 隧道脚本协议（version 203）。 |
| `SQLite` | `/ntunnel_sqlite.php` | Navicat 官方 SQLite 隧道脚本协议（version 203）。 |
| `Oracle` | `/ntunnel_ora.php` | **anyproxy 扩展**：Navicat 无官方 Oracle 隧道脚本，复用同一二进制协议（version 203），驱动使用纯 Go 的 `sijms/go-ora`。 |

## 协议格式

所有整数大端：响应以 16 字节头开始（u32 magic `1111`、u16 隧道脚本版本、u32 errno、6 字节保留），随后是长度前缀的 block；`actn=Q` 时为每个查询返回 resultset（errno、影响行数、insertID、字段数、行数、字段定义、数据行）。`actn=C` 返回连接信息（主机:端口、协议版本、数据库版本 banner）。未知 action 返回空头。

## 处理器用法

```go
h := ntunnel.NewHTTPHandler(ntunnel.MySQL, ntunnel.Options{
    Config: func() *config.NTunnelConfig { return &cfg.NTunnel }, // 每次请求读取，面板修改即时生效
    Logger: log.Default(),
})
mux.Handle("/ntunnel_mysql.php", h)
```

`Options.Config` 为 nil 时使用默认配置（超时 600s、连接超时 15s）；`Logger` 为 nil 时用 `log.Default()`。

## 配置项（`internal/config.NTunnelConfig`）

- `Enabled`：关闭时所有端点返回 404（缺省开启）。
- `AllowedHosts`：允许连接的数据库主机（IP、CIDR、主机名、`*.suffix` 通配，空表示不限制）。
- `SQLiteDir`：限制 SQLite 文件只能位于该目录内（服务端路径）。
- `TimeoutSec` / `ConnectTimeoutSec`：查询超时与连接超时（秒）。

Oracle 的 `db` 字段填 Service Name，或 `sid:<SID>` 按 SID 连接；默认端口 1521。HTTP 认证、IP 白名单由挂载它的 HTTP 监听器负责（管理面板的 Basic 认证）。

## 测试

`ntunnel_test.go` 覆盖协议编解码、各后端类型映射、主机白名单、SQLite 目录限制、Oracle DSN/类型/值转换/错误码，以及 SQLite 端到端查询。

## 依赖

标准库 + `github.com/go-sql-driver/mysql`、`github.com/lib/pq`、`github.com/sijms/go-ora/v2`、`modernc.org/sqlite`（纯 Go，无需 cgo）；配置类型来自 `internal/config`。
