package sandbox

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Config controls OS-level process sandboxing for local stdio MCP server subprocesses.
type Config struct {
	Enabled        bool
	Backend        string   // "auto" (default) | "bwrap" | "none"
	ReadOnlyPaths  []string // Additional host paths bound read-only
	ReadWritePaths []string // Host paths bound read-write (e.g. workspace directory)
	DenyNetwork    bool     // Unshare network namespace (--unshare-net)
	WorkDir        string
}

// WrapCommand wraps (bin, args) with an OS-level sandbox (Bubblewrap on Linux) when cfg.Enabled is true.
// Fails closed if cfg.Enabled is true and no supported sandbox backend is installed on the host.
func WrapCommand(cfg Config, bin string, args []string) (wrappedBin string, wrappedArgs []string, backend string, err error) {
	if !cfg.Enabled || strings.EqualFold(cfg.Backend, "none") {
		return bin, args, "none", nil
	}
	if runtime.GOOS != "linux" {
		return "", nil, "", fmt.Errorf("OS process sandbox currently requires Linux (got %s)", runtime.GOOS)
	}

	bwrapPath, lookErr := exec.LookPath("bwrap")
	if lookErr != nil {
		return "", nil, "", errors.New("sandbox enabled but 'bwrap' (bubblewrap) not found in PATH; install bubblewrap or disable --sandbox")
	}

	bArgs := buildBwrapArgs(cfg, bin, args)
	return bwrapPath, bArgs, "bwrap", nil
}

func buildBwrapArgs(cfg Config, bin string, args []string) []string {
	bArgs := []string{
		"--unshare-user-try",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--die-with-parent",
		"--new-session",
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
	}
	if cfg.DenyNetwork {
		bArgs = append(bArgs, "--unshare-net")
	}

	// Bind standard system read-only roots needed to run binaries/interpreters
	for _, sysDir := range []string{"/usr", "/bin", "/lib", "/lib64", "/sbin", "/etc/alternatives", "/etc/ssl", "/etc/ca-certificates"} {
		if _, err := os.Stat(sysDir); err == nil {
			bArgs = append(bArgs, "--ro-bind", sysDir, sysDir)
		}
	}
	if !cfg.DenyNetwork {
		for _, netFile := range []string{"/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"} {
			if _, err := os.Stat(netFile); err == nil {
				bArgs = append(bArgs, "--ro-bind", netFile, netFile)
			}
		}
	}

	// Ensure the target executable itself is accessible read-only if located outside /usr
	if resolvedBin, err := exec.LookPath(bin); err == nil {
		if absBin, aErr := filepath.Abs(resolvedBin); aErr == nil {
			if !strings.HasPrefix(absBin, "/usr/") && !strings.HasPrefix(absBin, "/bin/") {
				bArgs = append(bArgs, "--ro-bind", absBin, absBin)
			}
		}
	}

	for _, ro := range cfg.ReadOnlyPaths {
		ro = strings.TrimSpace(ro)
		if ro == "" {
			continue
		}
		if abs, err := filepath.Abs(ro); err == nil {
			bArgs = append(bArgs, "--ro-bind", abs, abs)
		}
	}
	for _, rw := range cfg.ReadWritePaths {
		rw = strings.TrimSpace(rw)
		if rw == "" {
			continue
		}
		if abs, err := filepath.Abs(rw); err == nil {
			bArgs = append(bArgs, "--bind", abs, abs)
		}
	}

	if cfg.WorkDir != "" {
		if absWD, err := filepath.Abs(cfg.WorkDir); err == nil {
			bArgs = append(bArgs, "--chdir", absWD)
		}
	}

	bArgs = append(bArgs, "--", bin)
	bArgs = append(bArgs, args...)
	return bArgs
}
