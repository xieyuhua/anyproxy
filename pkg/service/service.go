// Package service provides autostart installation for the current platform.
package service

import (
	"fmt"
	"os"
	"runtime"
)

// Options describes the service to install.
type Options struct {
	// Name is the service name. Defaults to "anyproxy".
	Name string
	// Executable is the absolute path of the anyproxy binary.
	Executable string
	// Args are passed to the binary (e.g. -config /path/config.json).
	Args []string
	// ConfigPath is embedded into the service definition for reference.
	ConfigPath string
}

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

func run(name string, args ...string) error {
	cmd := execCommand(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %v: %s", name, args, err, string(out))
	}
	return nil
}
