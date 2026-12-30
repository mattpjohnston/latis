//go:build unix

package smtcert

import (
	"errors"
	"os/exec"
	"syscall"
)

// procGroup runs a checker in its own process group so descendants cannot
// outlive it and keep its output pipes open.
type procGroup struct{}

func (procGroup) configure(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	}
}

// reap must run after cmd.Run returns: it kills whatever is left in the group.
func (procGroup) reap(cmd *exec.Cmd) {
	if cmd.Process != nil && cmd.Process.Pid > 0 {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
