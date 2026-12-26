//go:build unix

// Package testutil provides shared helpers imported exclusively by *_test.go suites.
package testutil

import (
	"os"
	"syscall"
)

// WriteExecutableFile holds syscall.ForkLock across executable script creation
// so concurrent t.Parallel() fork/exec calls cannot inherit a writable FD and
// trigger Linux ETXTBSY (Go issue #22315).
func WriteExecutableFile(path string, data []byte, perm os.FileMode) error {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	return os.WriteFile(path, data, perm)
}
