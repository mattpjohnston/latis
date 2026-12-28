//go:build windows

package fleet

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"
)

const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
	errLockViolation        = syscall.Errno(33) // ERROR_LOCK_VIOLATION
)

var (
	modKernel32      = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = modKernel32.NewProc("LockFileEx")
	procUnlockFileEx = modKernel32.NewProc("UnlockFileEx")
)

// acquireStateDirLock acquires a kernel-owned exclusive file lock on the short-transaction
// checkpoint lockfile inside absStateDir.
func acquireStateDirLock(ctx context.Context, absStateDir string) (func(), error) {
	return acquireNamedStateDirLock(ctx, absStateDir, stateDirLockRelPath)
}

// acquireStateDirRunLock acquires a kernel-owned exclusive file lock serializing full
// fleet orchestrator runs (fleet.Run and fleet.VerifyRollout) without blocking external
// lease commands on stateDirLockRelPath.
func acquireStateDirRunLock(ctx context.Context, absStateDir string) (func(), error) {
	return acquireNamedStateDirLock(ctx, absStateDir, stateDirRunLockRelPath)
}

// acquireNamedStateDirLock acquires a kernel-owned exclusive file lock on a confined
// lockfile inside absStateDir via LockFileEx so Windows automatically releases the lock
// if a process terminates unexpectedly.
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
		var ov syscall.Overlapped
		r1, _, callErr := procLockFileEx.Call(
			f.Fd(),
			lockfileExclusiveLock|lockfileFailImmediately,
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&ov)),
		)
		if r1 != 0 {
			return func() {
				var unlockOv syscall.Overlapped
				_, _, _ = procUnlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&unlockOv)))
				_ = f.Close()
				_ = root.Close()
			}, nil
		}
		if !errors.Is(callErr, errLockViolation) {
			_ = f.Close()
			_ = root.Close()
			return nil, fmt.Errorf("lock fleet state dir %s (%s): %w", absStateDir, relPath, callErr)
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
