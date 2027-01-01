# pkg/service

为当前平台安装/卸载开机自启服务。

## 主要能力

- `Options`：`Name`（默认 `anyproxy`）、`Executable`（默认当前可执行文件）、`Args`（默认 `-config <ConfigPath>`）、`ConfigPath`（默认 `config.json`）。
- `Install(opts)`：按平台安装并启动服务：
  - Linux：写 `/etc/systemd/system/<name>.service`（`Restart=always`、`LimitNOFILE=1048576`），`systemctl daemon-reload` + `enable --now`；
  - macOS：安装 launchd plist 并加载；
  - Windows：`sc.exe create`（自动启动）并 `sc.exe start`。
- `Uninstall(opts)`：停止并移除对应平台的服务定义。

## 用法

```go
service.Install(service.Options{
    Name:       "anyproxy",
    Executable: "/usr/local/bin/anyproxy",
    Args:       []string{"-config", "/etc/anyproxy/config.json"},
})
```

程序入口提供 `-service install | uninstall` 命令行入口，`scripts/install.sh` 会自动构建并调用。

## 平台

- `service_unix.go`：systemd（Linux）与 launchd（macOS）。
- `service_windows.go`：Windows SCM（`sc.exe`）。
