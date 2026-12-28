//go:build unix

package quintgate_test

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/quintgate"
)

func TestVerifyProjectFakeQuintProcessGroupCleanupOnTimeout(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "Spec.qnt", "module Spec { var count: int val safetyInv = count >= 0 action step = count' = count + 1 }")

	pidFile := filepath.Join(t.TempDir(), "child.pid")
	slowBin := writeFakeQuint(t, "sleep 30 &\necho $! > \""+pidFile+"\"\nwait\n")
	slowRes := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: dir,
		Invariants: []string{"safetyInv"},
		Timeout:    200 * time.Millisecond,
		LookPath:   func(string) (string, error) { return slowBin, nil },
	})
	if slowRes.Outcome != model.OutcomeUnknown || slowRes.ReasonCode != model.ReasonSolverBudgetExhausted {
		t.Fatalf("expected solver_budget_exhausted via slow script, got %+v", slowRes)
	}
	rawPID, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("expected background child pid file to be written: %v", err)
	}
	childPID, convErr := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if convErr != nil || childPID <= 0 {
		t.Fatalf("invalid child pid %q: %v", string(rawPID), convErr)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if errors.Is(syscall.Kill(childPID, 0), syscall.ESRCH) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = syscall.Kill(childPID, syscall.SIGKILL)
	t.Fatalf("expected child pid %d to be terminated with process group", childPID)
}
