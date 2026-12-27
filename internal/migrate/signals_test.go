//go:build unix

package migrate_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/migrate"
)

func waitForPIDFile(t *testing.T, pidPath string, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(pidPath)
		if err == nil {
			s := strings.TrimSpace(string(raw))
			if s != "" {
				pid, convErr := strconv.Atoi(s)
				if convErr == nil && pid > 0 {
					return pid
				}
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for child PID file %s", pidPath)
	return 0
}

func waitForProcessGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return true
		}
		time.Sleep(15 * time.Millisecond)
	}
	return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
}

func TestMigrateCancelKillsChildProcessGroupAndCleansWorktree(t *testing.T) {
	t.Parallel()

	repo := initGitRepo(t, map[string]string{
		"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})

	coordDir := t.TempDir()
	pidFile := filepath.Join(coordDir, "sleep.pid")
	wtPathFile := filepath.Join(coordDir, "worktree.path")
	promptPathFile := filepath.Join(coordDir, "prompt.path")

	agentCmd := fmt.Sprintf(
		`pwd > '%s'; printf '%%s' "$LATIS_PROMPT_FILE" > '%s'; sleep 30 & child=$!; printf '%%s' "$child" > '%s'; wait "$child"`,
		wtPathFile, promptPathFile, pidFile,
	)

	var eventBuf bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	type runOut struct {
		rep *migrate.Report
		err error
	}
	done := make(chan runOut, 1)
	go func() {
		rep, err := migrate.Run(ctx, migrate.Options{
			RepoRoot:     repo,
			Policy:       defaultPolicy(t),
			BaseBranch:   "main",
			StepID:       "w2-tls-proxy",
			MaxRetries:   0,
			AgentTimeout: 30 * time.Second,
			AgentCmd:     agentCmd,
			Emitter:      migrate.NewEventEmitter(&eventBuf, "test-cancel-run"),
		})
		done <- runOut{rep: rep, err: err}
	}()

	childPID := waitForPIDFile(t, pidFile, 10*time.Second)

	cancel()

	var res runOut
	select {
	case res = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("migrate.Run did not stop promptly after context cancellation")
	}

	if !errors.Is(res.err, context.Canceled) {
		t.Fatalf("expected context.Canceled error from migrate.Run, got %v", res.err)
	}
	if !waitForProcessGone(childPID, 5*time.Second) {
		_ = syscall.Kill(childPID, syscall.SIGKILL)
		t.Fatalf("child sleep process %d survived context cancellation", childPID)
	}

	wtDirRaw, err := os.ReadFile(wtPathFile)
	if err != nil {
		t.Fatalf("read recorded worktree path: %v", err)
	}
	wtDir := strings.TrimSpace(string(wtDirRaw))
	if wtDir == "" {
		t.Fatal("recorded worktree path was empty")
	}
	if _, statErr := os.Stat(wtDir); !os.IsNotExist(statErr) {
		t.Fatalf("temp worktree %s was not removed after cancel (statErr=%v)", wtDir, statErr)
	}

	promptRaw, err := os.ReadFile(promptPathFile)
	if err != nil {
		t.Fatalf("read recorded prompt path: %v", err)
	}
	promptPath := strings.TrimSpace(string(promptRaw))
	if promptPath != "" {
		if _, statErr := os.Stat(promptPath); !os.IsNotExist(statErr) {
			t.Fatalf("temp prompt brief %s was not removed after cancel (statErr=%v)", promptPath, statErr)
		}
	}

	wtList := mustGit(t, repo, "worktree", "list", "--porcelain")
	if strings.Contains(wtList, "latis-wt-") {
		t.Fatalf("leaked temp worktree registration in git worktree list:\n%s", wtList)
	}

	// Verify run_completed NDJSON event was emitted with status=canceled.
	sawCanceled := false
	for _, line := range strings.Split(strings.TrimSpace(eventBuf.String()), "\n") {
		if line == "" {
			continue
		}
		var ev struct {
			Event   string         `json:"event"`
			Payload map[string]any `json:"payload"`
		}
		if uErr := json.Unmarshal([]byte(line), &ev); uErr != nil {
			t.Fatalf("invalid NDJSON event line %q: %v", line, uErr)
		}
		if ev.Event == "run_completed" && ev.Payload["status"] == "canceled" && ev.Payload["stream_complete"] == true {
			sawCanceled = true
		}
	}
	if !sawCanceled {
		t.Fatalf("expected run_completed event with status=canceled and stream_complete=true, got:\n%s", eventBuf.String())
	}
}

func TestMigrateStaleWorktreeErrorReportsFullErrorAndRecoveryCommand(t *testing.T) {
	t.Parallel()

	for _, removeDirFirst := range []bool{false, true} {
		name := "existing_worktree"
		if removeDirFirst {
			name = "prunable_deleted_worktree"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			repo := initGitRepo(t, map[string]string{
				"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
			})

			staleDir := filepath.Join(t.TempDir(), "stale-wt")
			mustGit(t, repo, "worktree", "add", "-B", "pqc/w2-tls-proxy", staleDir, "main")
			if removeDirFirst {
				if err := os.RemoveAll(staleDir); err != nil {
					t.Fatal(err)
				}
			}

			var progress bytes.Buffer
			rep, err := migrate.Run(t.Context(), migrate.Options{
				RepoRoot:   repo,
				Policy:     defaultPolicy(t),
				BaseBranch: "main",
				StepID:     "w2-tls-proxy",
				MaxRetries: 0,
				AgentCmd:   "true",
				Progress:   &progress,
			})
			if err != nil {
				t.Fatalf("expected step setup failure in report rather than fatal error, got: %v", err)
			}
			if rep == nil || len(rep.Steps) != 1 || len(rep.Steps[0].Attempts) != 1 {
				t.Fatalf("unexpected report shape: %+v", rep)
			}
			if rep.Steps[0].Status != migrate.StatusFailed {
				t.Fatalf("step status = %q, want failed", rep.Steps[0].Status)
			}

			errText := rep.Steps[0].Attempts[0].Checks[0].Error
			if removeDirFirst {
				wantRecovery := "git worktree remove --force "
				if !strings.Contains(errText, wantRecovery) || !strings.Contains(errText, "stale-wt") {
					t.Fatalf("expected --force recovery command for prunable stale-wt in error, got:\n%s", errText)
				}
				if !strings.Contains(errText, "git worktree prune") {
					t.Fatalf("expected git worktree prune hint for prunable worktree, got:\n%s", errText)
				}
				if !strings.Contains(progress.String(), wantRecovery) {
					t.Fatalf("expected untruncated recovery command on progress stderr, got:\n%s", progress.String())
				}
			} else {
				wantSafeRecovery := "git worktree remove "
				if !strings.Contains(errText, wantSafeRecovery) || !strings.Contains(errText, "stale-wt") {
					t.Fatalf("expected safe git worktree remove command referencing stale-wt in error, got:\n%s", errText)
				}
				if !strings.Contains(errText, "switching branches") {
					t.Fatalf("expected switching branches recovery hint for live worktree, got:\n%s", errText)
				}
				hintPrefix, _, _ := strings.Cut(errText, " — ")
				if strings.Contains(hintPrefix, "--force") || strings.Contains(errText, "worktree remove --force") {
					t.Fatalf("live worktree recovery hint must NOT suggest --force, got:\n%s", errText)
				}
				if strings.Contains(progress.String(), "worktree remove --force") {
					t.Fatalf("progress stderr for live worktree must NOT suggest --force, got:\n%s", progress.String())
				}
				if !strings.Contains(progress.String(), wantSafeRecovery) {
					t.Fatalf("expected safe recovery command on progress stderr, got:\n%s", progress.String())
				}
			}
			if !strings.Contains(errText, "pqc/w2-tls-proxy") {
				t.Fatalf("expected full untruncated git error mentioning branch in error, got:\n%s", errText)
			}
		})
	}
}
