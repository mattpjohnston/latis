//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package policy

import (
	"errors"
	"fmt"
	"os"
	"time"
)

const ledgerFallbackLockTimeout = 30 * time.Second

func acquireLedgerLock(root *os.Root, relPath string) (func(), error) {
	deadline := time.Now().Add(ledgerFallbackLockTimeout)
	for {
		f, openErr := root.OpenFile(relPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if openErr == nil {
			_, _ = fmt.Fprintf(f, "pid=%d\n", os.Getpid())
			_ = f.Close()
			return func() {
				_ = root.Remove(relPath)
			}, nil
		}
		if !errors.Is(openErr, os.ErrExist) {
			return nil, fmt.Errorf("acquire ledger lock %s: %w", relPath, openErr)
		}
		if info, statErr := root.Lstat(relPath); statErr == nil && !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s must be a regular file (symlinks are not allowed)", relPath)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("ledger lock %s remained busy for %s", relPath, ledgerFallbackLockTimeout)
		}
		time.Sleep(15 * time.Millisecond)
	}
}
