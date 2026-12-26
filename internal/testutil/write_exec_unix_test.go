//go:build unix

package testutil_test

import (
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/mattpjohnston/latis/internal/testutil"
)

func TestWriteExecutableFileNoETXTBSY(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	ctx := t.Context()
	done := make(chan struct{})
	var forkWG sync.WaitGroup
	for range 2 {
		forkWG.Add(1)
		go func() {
			defer forkWG.Done()
			for {
				select {
				case <-done:
					return
				default:
					cmd := exec.CommandContext(ctx, "sh", "-c", ":")
					_ = cmd.Run()
				}
			}
		}()
	}

	const iterations = 40
	errCh := make(chan error, iterations)
	var execWG sync.WaitGroup
	for i := range iterations {
		execWG.Add(1)
		go func(idx int) {
			defer execWG.Done()
			script := filepath.Join(dir, "script-"+strconv.Itoa(idx))
			if err := testutil.WriteExecutableFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
				errCh <- err
				return
			}
			cmd := exec.CommandContext(ctx, script)
			if err := cmd.Run(); err != nil {
				errCh <- err
			}
		}(i)
	}
	execWG.Wait()
	close(done)
	forkWG.Wait()
	close(errCh)

	for err := range errCh {
		t.Errorf("concurrent WriteExecutableFile + exec failed: %v", err)
	}
}
