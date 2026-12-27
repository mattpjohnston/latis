//go:build unix

package main_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCLIMigrateSIGTERMGracefulCleanup(t *testing.T) {
	t.Parallel()

	workDir := t.TempDir()
	repo := filepath.Join(workDir, "sig-repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "base")

	pidFile := filepath.Join(workDir, "child.pid")
	wtFile := filepath.Join(workDir, "wt.path")
	agentCmd := fmt.Sprintf(`pwd > '%s'; sleep 30 & child=$!; printf '%%s' "$child" > '%s'; wait "$child"`, wtFile, pidFile)

	cmd := exec.CommandContext(t.Context(), latisBin,
		"migrate", repo,
		"--step", "w2-tls-proxy",
		"--max-retries", "0",
		"--events", "ndjson",
		"--agent-cmd", agentCmd,
	)
	cmd.Dir = workDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start latis migrate: %v", err)
	}

	var childPID int
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(pidFile); err == nil {
			if pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw))); convErr == nil && pid > 0 {
				childPID = pid
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if childPID <= 0 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("timed out waiting for agent child PID; stderr:\n%s", stderr.String())
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM to latis migrate: %v", err)
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()
	var waitErr error
	select {
	case waitErr = <-waitDone:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("latis migrate did not exit cleanly after SIGTERM")
	}

	if waitErr == nil {
		t.Fatal("expected non-zero exit after SIGTERM cancellation")
	}
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("expected clean exit code 1 after caught SIGTERM, got err=%v", waitErr)
	}

	goneDeadline := time.Now().Add(5 * time.Second)
	childAlive := true
	for time.Now().Before(goneDeadline) {
		if errors.Is(syscall.Kill(childPID, 0), syscall.ESRCH) {
			childAlive = false
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if childAlive {
		_ = syscall.Kill(childPID, syscall.SIGKILL)
		t.Fatalf("child sleep process %d was leaked after SIGTERM to latis migrate", childPID)
	}

	if wtRaw, err := os.ReadFile(wtFile); err == nil {
		wtDir := strings.TrimSpace(string(wtRaw))
		if wtDir != "" {
			if _, statErr := os.Stat(wtDir); !os.IsNotExist(statErr) {
				t.Fatalf("temp worktree %s was not removed on SIGTERM (statErr=%v)", wtDir, statErr)
			}
		}
	}

	sawCanceled := false
	for _, line := range strings.Split(strings.TrimSpace(stderr.String()), "\n") {
		if line == "" {
			continue
		}
		var ev struct {
			Event   string         `json:"event"`
			Payload map[string]any `json:"payload"`
		}
		if uErr := json.Unmarshal([]byte(line), &ev); uErr != nil {
			t.Fatalf("non-JSON line on stderr %q: %v", line, uErr)
		}
		if ev.Event == "run_completed" && ev.Payload["status"] == "canceled" && ev.Payload["stream_complete"] == true {
			sawCanceled = true
		}
	}
	if !sawCanceled {
		t.Fatalf("expected run_completed status=canceled on stderr, got:\n%s", stderr.String())
	}
}
