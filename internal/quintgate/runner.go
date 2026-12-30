package quintgate

import (
	"context"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"
)

// cancelWaitDelay is how long a canceled checker gets to exit after SIGTERM
// before os/exec kills it.
const cancelWaitDelay = 250 * time.Millisecond

// supervisedRunner drains a checker's output itself. os/exec stops watching ctx
// once the direct child exits, so a descendant holding the output pipes could
// otherwise keep the run going past its deadline or a cancellation.
type supervisedRunner struct{}

// run returns ctx.Err() if ctx ended before both streams reached EOF, and
// exec.ErrWaitDelay if the checker exited 0 but its output is incomplete.
func (supervisedRunner) run(ctx context.Context, cmd *exec.Cmd, stdout, stderr io.Writer) error {
	outR, outW, err := os.Pipe()
	if err != nil {
		return err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = outR.Close()
		_ = outW.Close()
		return err
	}
	closeReaders := func() {
		_ = outR.Close()
		_ = errR.Close()
	}

	// Real files keep os/exec from starting its own copy goroutines, so Wait
	// returns as soon as the direct child exits.
	cmd.Stdout = outW
	cmd.Stderr = errW
	cmd.WaitDelay = cancelWaitDelay
	startErr := cmd.Start()
	_ = outW.Close()
	_ = errW.Close()
	if startErr != nil {
		closeReaders()
		return startErr
	}

	var readers sync.WaitGroup
	var outErr, errErr error
	readers.Go(func() { _, outErr = io.Copy(stdout, outR) })
	readers.Go(func() { _, errErr = io.Copy(stderr, errR) })
	ioDone := make(chan struct{})
	go func() {
		readers.Wait()
		close(ioDone)
	}()

	waitErr := cmd.Wait()
	heldOpen := false
	drainTimer := time.NewTimer(cmdWaitDelay)
	defer drainTimer.Stop()
	select {
	case <-ioDone:
	case <-ctx.Done():
	case <-drainTimer.C:
		heldOpen = true
	}
	// Closing the read ends unblocks both readers even if a descendant left the
	// process group and survived the reap.
	reapCmdProcessGroup(cmd)
	closeReaders()
	<-ioDone

	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if waitErr == nil && (heldOpen || outErr != nil || errErr != nil) {
		return exec.ErrWaitDelay
	}
	return waitErr
}
