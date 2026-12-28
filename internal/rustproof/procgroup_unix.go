//go:build unix

package rustproof

import (
	"errors"
	"os/exec"
	"syscall"
)

func setupProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		proc := cmd.Process
		if proc == nil || proc.Pid <= 0 {
			return nil
		}
		killErr := syscall.Kill(-proc.Pid, syscall.SIGTERM)
		if errors.Is(killErr, syscall.ESRCH) {
			return nil
		}
		return killErr
	}
}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if proc := cmd.Process; proc != nil && proc.Pid > 0 {
		// Ensure solver/rustc/cbmc descendants spawned by verus or kani terminate cleanly.
		_ = syscall.Kill(-proc.Pid, syscall.SIGKILL)
	}
}
