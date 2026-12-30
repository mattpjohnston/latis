//go:build !unix

package lean4

import "os/exec"

// procGroup is a no-op without Unix process groups: a timeout kills only the
// checker itself, and WaitDelay bounds the wait on pipes its descendants hold.
type procGroup struct{}

func (procGroup) configure(*exec.Cmd) {}

func (procGroup) reap(*exec.Cmd) {}
