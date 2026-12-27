//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package policy

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func acquireLedgerLock(root *os.Root, relPath string) (func(), error) {
	if info, statErr := root.Lstat(relPath); statErr == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s must be a regular file (symlinks are not allowed)", relPath)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, fmt.Errorf("stat ledger lock %s: %w", relPath, statErr)
	}

	f, err := root.OpenFile(relPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open ledger lock %s: %w", relPath, err)
	}
	if info, statErr := f.Stat(); statErr != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s must be a regular file", relPath)
	}

	for {
		flockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if flockErr == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if errors.Is(flockErr, syscall.EINTR) {
			continue
		}
		_ = f.Close()
		return nil, fmt.Errorf("acquire ledger lock %s: %w", relPath, flockErr)
	}
}
