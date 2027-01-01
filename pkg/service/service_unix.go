//go:build !windows

package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

var execCommand = exec.Command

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

[Install]
WantedBy=multi-user.target
`, execStart)
}

func quoteArg(s string) string {
	if strings.ContainsAny(s, " \t\"'") {
		return fmt.Sprintf("%q", s)
	}
	return s
}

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

func uninstallSystemd(opts Options) error {
	_ = run("systemctl", "disable", "--now", opts.Name+".service")
	path := filepath.Join("/etc/systemd/system", opts.Name+".service")
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	_ = run("systemctl", "daemon-reload")
	return nil
}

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

func launchdPath(opts Options) string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", "com.anyproxy."+opts.Name+".plist")
}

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

func uninstallLaunchd(opts Options) error {
	path := launchdPath(opts)
	_ = run("launchctl", "unload", "-w", path)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Stubs so the runtime switch compiles on Unix; never reached there.
func installWindows(Options) error   { return fmt.Errorf("windows service only available on Windows") }
func uninstallWindows(Options) error { return fmt.Errorf("windows service only available on Windows") }
