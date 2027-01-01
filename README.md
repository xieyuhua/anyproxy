# anyproxy

### 异地组网  p2p 打洞代理服务器端口1080，到本地端口8010，实现异地网络访问，代理本地端口

Proxy server supporting http/ssh/socks4/socks5/shadowsocks on port, with an
embedded web admin panel, high-performance port forwarding with load
balancing, access logs and IP whitelist.

## Features

- HTTP / SSH / SOCKS4 / SOCKS5 / Shadowsocks proxy in one listener (cmux)
  - SOCKS5 auth, CONNECT, BIND, UDP ASSOCIATE
  - Shadowsocks AEAD/stream ciphers over TCP + UDP relay
  - fragmented protocol handshakes handled by a streaming pattern mux
- **One-click multi-platform build** via `./build.sh`
- **Autostart service** (`-service install|uninstall`, systemd / launchd / Windows SCM)
- **Web admin panel** (default `http://0.0.0.0:2323`, login from config)
- **High-performance TCP port forwarding with load balancing**
  - strategies: `roundrobin`, `leastconn`, `random`
  - passive health check: failed dials drain a target after `failThreshold`
    failures, cooldown `failTimeoutSec`, automatic recovery and failover to
    the remaining targets; optional active TCP probing (`healthCheck`)
  - per-rule `maxConns` cap and the global `maxConnsPerIP` limit shared with
    the proxy listener
  - pooled 32KB copy buffers, half-close propagation
- **Access logs** (in-memory ring, live view, per-connection bytes/duration/action)
  covering both proxy and forward connections
- **Live overview**: active connections (source, listener, target, bytes, age)
  and port mappings (proxy / forwards / admin)
- **HAProxy-style port shaping**: `portLimits` (rate/hashlimit/connlimit,
  applied through the dedicated iptables chain `ANYPROXY_LIMIT`) and
  `portRateLimits` (per listen port KB/s; precedence: forward rule
  `rateLimitKBps` > per-port rule > global `rateLimitKBps`)
- Whitelist/blacklist entries may carry remarks, e.g. `192.168.1.0/24 公司内网`
- **IP whitelist / blacklist / per-IP connection limit** (IP or CIDR)
- **iptables / ipset 拦截** (Linux): blocked IPs/CIDRs go into ipset
  `anyproxy_block` + `ANYPROXY` INPUT chain; panel can block, unblock, list
  and clear (optional timeout-based temporary blocks)
- **Web admin panel listens on `0.0.0.0:2323`** (reachable from any host) and
  uses account/password login (session cookie, bcrypt-hashed password, failed
  login throttling) plus HTTP Basic / Bearer token.
  The panel settings let you configure the proxy account/password
  separately from the listen address (saved as `user:pass@host:port`).
- **Navicat HTTP Tunnel** (MySQL / PostgreSQL / SQLite, plus an Oracle
  extension): Navicat's HTTP channel can reach databases through the admin
  listener at `/ntunnel_mysql.php`, `/ntunnel_pgsql.php` and
  `/ntunnel_sqlite.php` using HTTP Basic auth with the admin credentials;
  `/ntunnel_ora.php` is an anyproxy extension that speaks the same protocol for
  Oracle (Navicat has no official Oracle HTTP tunnel). Backend host allowlist,
  SQLite directory and query timeouts are configurable in the panel (`ntunnel`
  config section)
- JSON config (`config.json`), hot-reload of forward rules and whitelist

## Project layout

```
cmd/anyproxy/        entrypoint (flags, signals, lifecycle)
pkg/                 reusable packages (per-package docs in pkg/README.md)
  anyproxy/          proxy core: cmux protocol multiplexing, graceful shutdown
  proxies/           http / socks4 / socks5 / ssh / shadowsocks + registry
  pprof/             pprof protocol
  forward/           high-performance TCP forwarding + load balancing
  guard/             IP whitelist/blocklist + per-IP connection limit
  iptables/          iptables/ipset block, list, unblock + port limit chain
  ntunnel/           Navicat HTTP tunnel (MySQL / PostgreSQL / SQLite / Oracle extension)
  portlimit/         per-listen-port connection rate limits
  ratelimit/         token-bucket rate limiting (rate + burst)
  service/           autostart: systemd / launchd / Windows SCM
internal/accesslog/  in-memory access log ring
internal/admin/      embedded web panel + REST API + static assets
internal/config/     config model, validation, JSON persistence
internal/connlog/    proxy conn wrapper: whitelist/limit/access log
web/                 Vue 3 + Vite admin frontend (builds into internal/admin/static)
configs/             config template
scripts/             build.sh, install.sh
deploy/              systemd, launchd, docker assets
```

See `docs_ARCHITECTURE.md` for details.

## Quick start

```bash
# build current platform
make build            # or: go build -o anyproxy ./cmd/anyproxy

# first run writes a default config.json
./dist/anyproxy -config config.json
# proxy listens on :1080, admin panel on http://0.0.0.0:2323 (admin/admin)
```

Override on the command line:

```bash
./anyproxy -a "user:pass@0.0.0.0:1080" -config config.json
```

## Flags

```
-a string        listen on the address (overrides config proxyURL)
-admin string    admin panel listen address (overrides config)
-config string   path to the JSON config file (default "config.json")
-no-admin        disable the admin panel
-service string  service management: install | uninstall
-version         print version and exit
```

## Configuration (`config.json`)

See [`config.example.json`](config.example.json). Key parts:

```json
{
  "proxyURL": "user:pass@0.0.0.0:1080",
  "admin": { "listen": "0.0.0.0:2323", "username": "admin", "password": "change-me" },
  "whitelist": ["127.0.0.1 本地", "192.168.0.0/16 内网"],
  "blocked": ["10.0.0.5"],
  "maxConnsPerIP": 0,
  "rateLimitKBps": 0,
  "ntunnel": {
    "enabled": true,
    "allowedHosts": ["127.0.0.1", "10.0.0.0/8", "*.example.com"],
    "sqliteDir": "",
    "timeoutSec": 600,
    "connectTimeoutSec": 15
  },
  "portRateLimits": [
    { "listen": "1080", "rateLimitKBps": 512 },
    { "listen": "0.0.0.0:9000", "rateLimitKBps": 2048 }
  ],
  "forwards": [
    {
      "name": "web-lb",
      "listen": "0.0.0.0:9000",
      "targets": ["127.0.0.1:8080", "127.0.0.1:8081"],
      "strategy": "leastconn",
      "whitelist": ["192.168.0.0/16"],
      "maxConns": 500,
      "healthCheck": true,
      "checkIntervalSec": 5,
      "failThreshold": 2,
      "failTimeoutSec": 10
    }
  ]
}
```

- `whitelist` empty means allow all; `blocked` always wins.
- `maxConnsPerIP: 0` means unlimited.
- Forward rules and whitelist edits in the panel take effect immediately;
  changing `proxyURL`, admin listen or credentials requires a restart.
- `ntunnel`: `enabled` defaults to `true`; `allowedHosts` empty means any
  database host, otherwise accepts IP, CIDR, hostname or `*.suffix` wildcard;
  `sqliteDir` confines SQLite files to that directory; `timeoutSec` /
  `connectTimeoutSec` bound queries and dials.

## Navicat HTTP Tunnel

The admin listener also serves Navicat's HTTP tunnel endpoints, so Navicat
can reach MySQL / PostgreSQL / SQLite databases through HTTP without direct
network access to the database ports. In Navicat's connection settings enable
the HTTP channel and set:

| Database | URL |
|----------|-----|
| MySQL | `http://<admin-host>:2323/ntunnel_mysql.php` |
| PostgreSQL | `http://<admin-host>:2323/ntunnel_pgsql.php` |
| SQLite | `http://<admin-host>:2323/ntunnel_sqlite.php` |
| Oracle (extension) | `http://<admin-host>:2323/ntunnel_ora.php` |

HTTP authentication uses the admin username/password (Basic auth). The
endpoints share the admin listen address and its IP allowlist; if the tunnel
is disabled (`ntunnel.enabled: false`) they return 404. Browsing any endpoint
with valid credentials shows a small test page.

Navicat's official HTTP tunneling supports only MySQL / PostgreSQL / SQLite /
MariaDB. The Oracle endpoint is an anyproxy extension that reuses the same
wire protocol and Basic auth: `db` takes an Oracle Service Name (or `sid:<SID>`
to connect by SID), the default port is 1521, and it uses the pure-Go
`sijms/go-ora` driver (no Oracle Instant Client needed).

## Build

```bash
./scripts/build.sh                  # default targets
./scripts/build.sh all              # all targets
./scripts/build.sh linux/amd64      # specific target(s)
VERSION=v1.0.0 ./scripts/build.sh   # version injected via -ldflags
make build-all                      # same via Makefile
```

Artifacts and checksums go to `dist/`.

## Autostart service

```bash
./scripts/install.sh        # build (if needed) + create config + install & start service
./scripts/build.sh uninstall
# or directly:
./anyproxy -service install -config /abs/path/config.json
```

Platforms: systemd (Linux), launchd (macOS), sc.exe / Windows SCM (Windows).

## Admin API (summary)

| Method | Path | Description |
|--------|------|-------------|
| POST | `/api/login` | login, sets session cookie |
| GET | `/api/state` | config, forward stats, active conns, ports |
| GET | `/api/metrics` | Prometheus text metrics (auth required) |
| GET/PUT | `/api/config` | read/replace config and apply |
| GET/POST | `/api/forwards` | list / add or update rule |
| GET/PUT/DELETE | `/api/forwards/{listen}` | manage one rule |
| GET/DELETE | `/api/logs` | access log entries / clear |
| GET | `/api/iptables` | chain rules and blocked ipset entries |
| POST | `/api/iptables/apply` \| `/reset` | apply whitelist/blocked / remove chain |
| POST | `/api/iptables/block` | `{ip, timeoutSec}` block an IP/CIDR |
| POST | `/api/iptables/unblock` | `{ip}` unblock (解封) an IP/CIDR |
| POST | `/api/iptables/clear` | unblock all |

Auth: session cookie from `/api/login`, or HTTP Basic with the admin
credentials, or `Authorization: Bearer <token>` (`admin.token` in config).

---

Proxy server supporting http/ssh/socks4/socks5/shadowsocks on port

> 浏览器->端口穿透->局域网代理（http/ssh/socks4/socks5/shadowsocks）->目标服务器

```
git clone -c http.proxy="192.167.1.124:7890" https://github.com/haishanh/yacd.git
```


```
[root@WebSever proxy]# ./anyproxy -a "xieyuhua:xieyuhua@0.0.0.0:1080"
[any proxy] 2024/07/24 11:15:17 listen [
  http://xieyuhua:xieyuhua@0.0.0.0:1080 
  socks4://xieyuhua:xieyuhua@0.0.0.0:1080 
  socks5://xieyuhua:xieyuhua@0.0.0.0:1080 
  ssh://xieyuhua:xieyuhua@0.0.0.0:1080 
  pprof://xieyuhua:xieyuhua@0.0.0.0:1080
]
```



