//go:build !unix

package migrate

import "os/exec"

func setAgentProcessGroup(*exec.Cmd) {}

func killAgentProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}
