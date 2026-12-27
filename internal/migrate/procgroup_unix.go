//go:build unix

package migrate

import (
	"errors"
	"os/exec"
	"syscall"
	"time"
)

const procGroupTermGrace = 250 * time.Millisecond

func setAgentProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killAgentProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return
	}
	pgid := -cmd.Process.Pid
	if err := syscall.Kill(pgid, 0); errors.Is(err, syscall.ESRCH) {
		return
	}
	_ = syscall.Kill(pgid, syscall.SIGTERM)
	deadline := time.Now().Add(procGroupTermGrace)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pgid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	_ = syscall.Kill(pgid, syscall.SIGKILL)
}
