//go:build !unix

package rustproof

import "os/exec"

func setupProcessGroup(*exec.Cmd) {}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if proc := cmd.Process; proc != nil {
		_ = proc.Kill()
	}
}
