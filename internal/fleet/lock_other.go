//go:build !unix

package fleet

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

const stateDirLockRelPath = ".latis-fleet.lock"

// acquireStateDirLock acquires an exclusive lockfile inside absStateDir on non-Unix platforms.
func acquireStateDirLock(ctx context.Context, absStateDir string) (func(), error) {
	root, err := openConfinedRootNoFollow(absStateDir, true)
	if err != nil {
		return nil, err
	}
	for {
		f, openErr := root.OpenFile(stateDirLockRelPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if openErr == nil {
			_ = f.Close()
			return func() {
				_ = root.Remove(stateDirLockRelPath)
				_ = root.Close()
			}, nil
		}
		if !errors.Is(openErr, os.ErrExist) {
			_ = root.Close()
			return nil, fmt.Errorf("lock fleet state dir %s: %w", absStateDir, openErr)
		}
		if info, statErr := root.Lstat(stateDirLockRelPath); statErr == nil && !info.Mode().IsRegular() {
			_ = root.Close()
			return nil, fmt.Errorf("fleet state lock %s must be a regular file (symlinks are not allowed)", stateDirLockRelPath)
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
