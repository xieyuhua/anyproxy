// Package service provides autostart installation for the current platform.
//
// Package service 负责为当前平台安装/卸载开机自启服务：
// Linux 使用 systemd unit，macOS 使用 launchd plist，Windows 使用 sc.exe。
package service

import (
	"fmt"
	"os"
	"runtime"
)

// Options describes the service to install.
//
// Options 描述要安装的服务：名称、可执行文件路径、启动参数与配置文件路径。
type Options struct {
	// Name is the service name. Defaults to "anyproxy".
	//
	// Name 为服务名，默认 "anyproxy"。
	Name string
	// Executable is the absolute path of the anyproxy binary.
	//
	// Executable 为 anyproxy 可执行文件的绝对路径，默认为当前可执行文件。
	Executable string
	// Args are passed to the binary (e.g. -config /path/config.json).
	//
	// Args 为传给可执行文件的参数（如 -config /path/config.json）。
	Args []string
	// ConfigPath is embedded into the service definition for reference.
	//
	// ConfigPath 为配置文件路径，写入服务定义中并在默认参数中引用。
	ConfigPath string
}

// normalize 填充 Options 的默认值（名称、可执行文件、配置路径与默认参数）。
func (o *Options) normalize() error {
	if o.Name == "" {
		o.Name = "anyproxy"
	}
	if o.Executable == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		o.Executable = exe
	}
	if o.ConfigPath == "" {
		o.ConfigPath = "config.json"
	}
	if len(o.Args) == 0 {
		o.Args = []string{"-config", o.ConfigPath}
	}
	return nil
}

// Install installs and starts the service for the current platform.
//
// Install 按当前平台（linux/darwin/windows）安装并启动自启动服务，
// 不支持的平台返回错误。
func Install(opts Options) error {
	if err := opts.normalize(); err != nil {
		return err
	}
	switch runtime.GOOS {
	case "linux":
		return installSystemd(opts)
	case "darwin":
		return installLaunchd(opts)
	case "windows":
		return installWindows(opts)
	default:
		return fmt.Errorf("autostart install is not supported on %s", runtime.GOOS)
	}
}

// Uninstall stops and removes the service.
//
// Uninstall 按当前平台停止并移除自启动服务，不支持的平台返回错误。
func Uninstall(opts Options) error {
	if err := opts.normalize(); err != nil {
		return err
	}
	switch runtime.GOOS {
	case "linux":
		return uninstallSystemd(opts)
	case "darwin":
		return uninstallLaunchd(opts)
	case "windows":
		return uninstallWindows(opts)
	default:
		return fmt.Errorf("autostart uninstall is not supported on %s", runtime.GOOS)
	}
}

// run 执行外部命令（systemctl/launchctl/sc.exe 等），失败时附带命令输出返回错误。
func run(name string, args ...string) error {
	cmd := execCommand(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %v: %s", name, args, err, string(out))
	}
	return nil
}
