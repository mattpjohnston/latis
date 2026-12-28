//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package fleet

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// acquireStateDirLock acquires an exclusive advisory lock on the short-transaction
// checkpoint lockfile inside absStateDir.
func acquireStateDirLock(ctx context.Context, absStateDir string) (func(), error) {
	return acquireNamedStateDirLock(ctx, absStateDir, stateDirLockRelPath)
}

// acquireStateDirRunLock acquires an exclusive advisory lock serializing full
// fleet orchestrator runs (fleet.Run and fleet.VerifyRollout) without blocking
// external lease commands on stateDirLockRelPath.
func acquireStateDirRunLock(ctx context.Context, absStateDir string) (func(), error) {
	return acquireNamedStateDirLock(ctx, absStateDir, stateDirRunLockRelPath)
}

// acquireNamedStateDirLock acquires an exclusive advisory lock on a confined lockfile
// inside absStateDir. Callers holding both locks must always acquire stateDirRunLockRelPath
// before stateDirLockRelPath.
func acquireNamedStateDirLock(ctx context.Context, absStateDir, relPath string) (func(), error) {
	root, err := openConfinedRootNoFollow(absStateDir, true)
	if err != nil {
		return nil, err
	}
	if info, statErr := root.Lstat(relPath); statErr == nil {
		if !info.Mode().IsRegular() {
			_ = root.Close()
			return nil, fmt.Errorf("fleet state lock %s must be a regular file (symlinks are not allowed)", relPath)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		_ = root.Close()
		return nil, fmt.Errorf("stat fleet state lock %s: %w", relPath, statErr)
	}

	f, err := root.OpenFile(relPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("open fleet state lock %s: %w", relPath, err)
	}
	info, statErr := f.Stat()
	if statErr != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		_ = root.Close()
		return nil, fmt.Errorf("fleet state lock %s must be a regular file", relPath)
	}
	otherRel := stateDirRunLockRelPath
	if relPath == stateDirRunLockRelPath {
		otherRel = stateDirLockRelPath
	}
	if otherInfo, otherErr := root.Lstat(otherRel); otherErr == nil && os.SameFile(info, otherInfo) {
		_ = f.Close()
		_ = root.Close()
		return nil, fmt.Errorf("fleet state locks %s and %s must not be hard-linked to the same file", relPath, otherRel)
	}

	for {
		flockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if flockErr == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
				_ = root.Close()
			}, nil
		}
		if errors.Is(flockErr, syscall.EINTR) {
			continue
		}
		if !errors.Is(flockErr, syscall.EWOULDBLOCK) && !errors.Is(flockErr, syscall.EAGAIN) {
			_ = f.Close()
			_ = root.Close()
			return nil, fmt.Errorf("lock fleet state dir %s (%s): %w", absStateDir, relPath, flockErr)
		}
		timer := time.NewTimer(15 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = f.Close()
			_ = root.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}
