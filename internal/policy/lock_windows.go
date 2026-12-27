//go:build windows

package policy

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

const ledgerLockExclusive = 0x00000002

var (
	ledgerKernel32 = syscall.NewLazyDLL("kernel32.dll")
	ledgerLockEx   = ledgerKernel32.NewProc("LockFileEx")
	ledgerUnlockEx = ledgerKernel32.NewProc("UnlockFileEx")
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

	var ov syscall.Overlapped
	r1, _, callErr := ledgerLockEx.Call(
		f.Fd(),
		ledgerLockExclusive,
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ov)),
	)
	if r1 == 0 {
		_ = f.Close()
		return nil, fmt.Errorf("acquire ledger lock %s: %w", relPath, callErr)
	}
	return func() {
		var unlockOv syscall.Overlapped
		_, _, _ = ledgerUnlockEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&unlockOv)))
		_ = f.Close()
	}, nil
}
