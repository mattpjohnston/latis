//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package fleet

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

const fallbackLockAcquireMax = 30 * time.Second

// acquireStateDirLock acquires the short-transaction checkpoint lockfile inside absStateDir.
func acquireStateDirLock(ctx context.Context, absStateDir string) (func(), error) {
	return acquireNamedStateDirLock(ctx, absStateDir, stateDirLockRelPath)
}

// acquireStateDirRunLock acquires the orchestrator run-serialization lockfile inside absStateDir.
func acquireStateDirRunLock(ctx context.Context, absStateDir string) (func(), error) {
	return acquireNamedStateDirLock(ctx, absStateDir, stateDirRunLockRelPath)
}

// acquireNamedStateDirLock acquires a confined lockfile on platforms without Flock or LockFileEx,
// failing fast after fallbackLockAcquireMax rather than waiting indefinitely on a stale file.
func acquireNamedStateDirLock(ctx context.Context, absStateDir, relPath string) (func(), error) {
	root, err := openConfinedRootNoFollow(absStateDir, true)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(fallbackLockAcquireMax)
	for {
		f, openErr := root.OpenFile(relPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if openErr == nil {
			_, _ = fmt.Fprintf(f, "pid=%d\ntime=%s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339Nano))
			_ = f.Close()
			return func() {
				_ = root.Remove(relPath)
				_ = root.Close()
			}, nil
		}
		if !errors.Is(openErr, os.ErrExist) {
			_ = root.Close()
			return nil, fmt.Errorf("lock fleet state dir %s (%s): %w", absStateDir, relPath, openErr)
		}
		if info, statErr := root.Lstat(relPath); statErr == nil && !info.Mode().IsRegular() {
			_ = root.Close()
			return nil, fmt.Errorf("fleet state lock %s must be a regular file (symlinks are not allowed)", relPath)
		}
		if time.Now().After(deadline) {
			_ = root.Close()
			return nil, fmt.Errorf("fleet state dir %s lock %s remained busy for %s (remove stale lock file if no fleet run is active)", absStateDir, relPath, fallbackLockAcquireMax)
		}
		timer := time.NewTimer(15 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = root.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}
