//go:build !unix

// Package testutil provides shared helpers imported exclusively by *_test.go suites.
package testutil

import "os"

// WriteExecutableFile writes an executable file directly on platforms where
// concurrent fork/exec calls do not inherit writable FDs to trigger ETXTBSY.
func WriteExecutableFile(path string, data []byte, perm os.FileMode) error {
	return os.WriteFile(path, data, perm)
}
