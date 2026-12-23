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

const stateDirLockRelPath = ".latis-fleet.lock"

// acquireStateDirLock acquires an exclusive advisory lock on a confined lockfile
// inside absStateDir, preventing overlapping fleet runs from racing on checkpoint
// reads/writes or exceeding cumulative --max-open-prs budgets.
func acquireStateDirLock(ctx context.Context, absStateDir string) (func(), error) {
	root, err := openConfinedRootNoFollow(absStateDir, true)
	if err != nil {
		return nil, err
	}
	if info, statErr := root.Lstat(stateDirLockRelPath); statErr == nil {
		if !info.Mode().IsRegular() {
			_ = root.Close()
			return nil, fmt.Errorf("fleet state lock %s must be a regular file (symlinks are not allowed)", stateDirLockRelPath)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		_ = root.Close()
		return nil, fmt.Errorf("stat fleet state lock: %w", statErr)
	}

	f, err := root.OpenFile(stateDirLockRelPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("open fleet state lock: %w", err)
	}
	if info, statErr := f.Stat(); statErr != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		_ = root.Close()
		return nil, fmt.Errorf("fleet state lock %s must be a regular file", stateDirLockRelPath)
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
			return nil, fmt.Errorf("lock fleet state dir %s: %w", absStateDir, flockErr)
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
