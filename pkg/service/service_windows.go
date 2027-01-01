//go:build windows

package service

import (
	"fmt"
	"os/exec"
	"strings"
)

// execCommand 用于执行外部命令，抽成变量便于测试替换。
var execCommand = exec.Command

// installWindows 通过 sc.exe 创建自动启动的 Windows 服务并启动，
// binPath 中的可执行文件路径始终加引号，含空白的参数也加引号。
func installWindows(opts Options) error {
	binPath := `"` + opts.Executable + `"`
	for _, a := range opts.Args {
		if strings.ContainsAny(a, " \t") {
			binPath += ` "` + a + `"`
		} else {
			binPath += " " + a
		}
	}
	if err := run("sc.exe", "create", opts.Name, "binPath=", binPath, "start=", "auto", "DisplayName=", "anyproxy"); err != nil {
		return err
	}
	return run("sc.exe", "start", opts.Name)
}

// uninstallWindows 通过 sc.exe 停止并删除 Windows 服务。
func uninstallWindows(opts Options) error {
	_ = run("sc.exe", "stop", opts.Name)
	return run("sc.exe", "delete", opts.Name)
}

// Stubs so the runtime switch compiles on Windows; these are never reached.
//
// 以下为 Linux/macOS 分支的占位实现，保证运行时 switch 在 Windows 上可编译；
// 在 Windows 上不会被调用。
func installSystemd(Options) error   { return fmt.Errorf("systemd only available on Linux") }
func uninstallSystemd(Options) error { return fmt.Errorf("systemd only available on Linux") }
func installLaunchd(Options) error   { return fmt.Errorf("launchd only available on macOS") }
func uninstallLaunchd(Options) error { return fmt.Errorf("launchd only available on macOS") }
