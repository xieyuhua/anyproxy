//go:build windows

package service

import (
	"fmt"
	"os/exec"
	"strings"
)

var execCommand = exec.Command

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

func uninstallWindows(opts Options) error {
	_ = run("sc.exe", "stop", opts.Name)
	return run("sc.exe", "delete", opts.Name)
}

// Stubs so the runtime switch compiles on Windows; these are never reached.
func installSystemd(Options) error   { return fmt.Errorf("systemd only available on Linux") }
func uninstallSystemd(Options) error { return fmt.Errorf("systemd only available on Linux") }
func installLaunchd(Options) error   { return fmt.Errorf("launchd only available on macOS") }
func uninstallLaunchd(Options) error { return fmt.Errorf("launchd only available on macOS") }

// WindowsServiceName is exported for the SCM integration in the main binary.
func WindowsServiceName() string { return "anyproxy" }

// ServiceArgs is a helper to build the service command line.
func ServiceArgs(configPath string) []string {
	return []string{"-config", configPath}
}

var _ = fmt.Sprintf
