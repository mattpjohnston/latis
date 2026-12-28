//go:build unix

package quintgate

import (
	"errors"
	"os/exec"
	"syscall"
)

func configureCmdProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil || cmd.Process.Pid <= 0 {
			return nil
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	}
}

func reapCmdProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return
	}
	// Guarantee child processes (for example Apalache spawned by quint) cannot survive exit or timeout.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
