//go:build !unix

package rustproof

import "os/exec"

func setupProcessGroup(*exec.Cmd) {}

// On non-Unix platforms (such as Windows), timeout cleanup terminates only the
// direct child process; descendant solver processes are not reaped via a process
// group (Unix platforms use process-group termination in procgroup_unix.go).
func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if proc := cmd.Process; proc != nil {
		_ = proc.Kill()
	}
}
