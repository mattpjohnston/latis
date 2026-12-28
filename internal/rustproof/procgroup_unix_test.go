//go:build unix

package rustproof_test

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
	"github.com/mattpjohnston/latis/internal/rustproof"
)

func TestVerifyProjectFakeVerusReapsProcessGroupOnTimeout(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeRustFile(t, dir, "src/lib.rs", "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n")

	pidFile := filepath.Join(t.TempDir(), "solver.pid")
	scriptPath := filepath.Join(t.TempDir(), "fake-verus")
	script := "#!/bin/sh\nsleep 30 &\necho $! > \"" + pidFile + "\"\nwait\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake verus: %v", err)
	}

	res := rustproof.VerifyProject(t.Context(), rustproof.Options{
		Mode:       rustproof.ModeVerus,
		ProjectDir: dir,
		Timeout:    200 * time.Millisecond,
		LookPath:   func(string) (string, error) { return scriptPath, nil },
	})
	if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonSolverBudgetExhausted {
		t.Fatalf("expected solver_budget_exhausted on timeout, got %+v", res)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read solver pid file: %v", err)
	}
	pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw)))
	if convErr != nil || pid <= 0 {
		t.Fatalf("invalid solver pid %q: %v", string(raw), convErr)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Fatalf("expected descendant pid %d to be terminated with process group", pid)
}
