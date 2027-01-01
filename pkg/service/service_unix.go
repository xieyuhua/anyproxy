//go:build !windows

package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// execCommand 用于执行外部命令，抽成变量便于测试替换。
var execCommand = exec.Command

// systemdUnit 生成 Linux systemd 的 unit 文件内容（Restart=always、LimitNOFILE=1048576，
// 并附带与 deploy/systemd/anyproxy.service 一致的权限加固：仅保留 NET_ADMIN/NET_BIND_SERVICE
// 能力、NoNewPrivileges、ProtectSystem/ProtectHome/PrivateTmp）。
func systemdUnit(opts Options) string {
	execStart := opts.Executable
	for _, a := range opts.Args {
		execStart += " " + quoteArg(a)
	}
	return fmt.Sprintf(`[Unit]
Description=anyproxy multi-protocol proxy and port forwarder
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=always
RestartSec=3
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
`, execStart)
}

// quoteArg 为包含空白或引号的参数加上双引号，供 systemd ExecStart 使用。
func quoteArg(s string) string {
	if strings.ContainsAny(s, " \t\"'") {
		return fmt.Sprintf("%q", s)
	}
	return s
}

// installSystemd 写入 /etc/systemd/system/<name>.service，并 daemon-reload + enable --now。
func installSystemd(opts Options) error {
	unit := systemdUnit(opts)
	path := filepath.Join("/etc/systemd/system", opts.Name+".service")
	if err := os.WriteFile(path, []byte(unit), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := run("systemctl", "enable", "--now", opts.Name+".service"); err != nil {
		return err
	}
	return nil
}

// uninstallSystemd 停止并禁用服务，删除 unit 文件后重新加载 systemd。
func uninstallSystemd(opts Options) error {
	_ = run("systemctl", "disable", "--now", opts.Name+".service")
	path := filepath.Join("/etc/systemd/system", opts.Name+".service")
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	_ = run("systemctl", "daemon-reload")
	return nil
}

// launchdPlist 生成 macOS launchd 的 plist 定义（RunAtLoad/KeepAlive，
// 日志写入 /tmp/<name>.{out,err}.log）。
func launchdPlist(opts Options) string {
	args := []string{`<string>` + opts.Executable + `</string>`}
	for _, a := range opts.Args {
		args = append(args, `<string>`+a+`</string>`)
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.anyproxy.%s</string>
	<key>ProgramArguments</key>
	<array>
		%s
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardErrorPath</key>
	<string>/tmp/%s.err.log</string>
	<key>StandardOutPath</key>
	<string>/tmp/%s.out.log</string>
</dict>
</plist>
`, opts.Name, strings.Join(args, "\n\t\t"), opts.Name, opts.Name)
}

// launchdPath 返回 launchd plist 的安装路径：~/Library/LaunchAgents/com.anyproxy.<name>.plist。
func launchdPath(opts Options) string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", "com.anyproxy."+opts.Name+".plist")
}

// installLaunchd 写入 plist 并通过 launchctl 加载（-w 表示开机自启）。
func installLaunchd(opts Options) error {
	path := launchdPath(opts)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(launchdPlist(opts)), 0o644); err != nil {
		return err
	}
	_ = run("launchctl", "unload", path)
	return run("launchctl", "load", "-w", path)
}

// uninstallLaunchd 卸载 launchctl 任务并删除 plist 文件。
func uninstallLaunchd(opts Options) error {
	path := launchdPath(opts)
	_ = run("launchctl", "unload", "-w", path)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Stubs so the runtime switch compiles on Unix; never reached there.
//
// 以下为 Windows 分支的占位实现，保证运行时 switch 在 Unix 上可编译；
// 在 Unix 上不会被调用。
func installWindows(Options) error   { return fmt.Errorf("windows service only available on Windows") }
func uninstallWindows(Options) error { return fmt.Errorf("windows service only available on Windows") }
