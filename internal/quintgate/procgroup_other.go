//go:build !unix

package quintgate

import "os/exec"

func configureCmdProcessGroup(*exec.Cmd) {}

func reapCmdProcessGroup(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
