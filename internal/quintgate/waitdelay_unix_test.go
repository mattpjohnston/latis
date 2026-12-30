//go:build unix

package quintgate_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/quintgate"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func TestVerifyProjectQuintOutputCaptureIsCompleteOrFailsClosed(t *testing.T) {
	t.Parallel()

	const (
		success = "echo '[ok] No violation found'\n"
		// Colored the way a terminal-aware checker prints it, including a charset reset.
		ansiError = "printf '\\033[31m\\033(Berror:\\033[0m solver failed\\n'"
		// Exceeds the 4 MiB capture limit without any disqualifying text.
		flood = "yes 'benign progress line' | head -n 250000\n"
	)
	incomplete := []string{"incomplete_checker_output"}
	truncated := []string{"truncated_checker_output"}
	cases := []struct {
		name            string
		typecheck       string
		verify          string
		wantOutcome     model.CheckOutcome
		wantReason      model.ReasonCode
		wantUnsupported []string
	}{
		{"slow teardown reaches EOF", "sleep 0.7 &\n", success + "sleep 0.7 &\n", model.OutcomeProven, model.ReasonNone, nil},
		{"delayed violation after success marker", "", success + "(sleep 0.9; echo '[violation] Found an issue') &\n", model.OutcomeDisproven, model.ReasonCounterexampleFound, nil},
		{"benign phrases do not mask success", "", "echo 'No deadlock reached, 0 counterexamples, 0 errors: ok'\n" + success, model.OutcomeProven, model.ReasonNone, nil},
		{"delayed typecheck error", "(sleep 0.9; echo 'error: QNT000 type mismatch') &\n", success, model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"delayed typecheck error after progress text", "printf 'checking... '\n(sleep 0.9; echo 'error: solver failed') &\n", success, model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"delayed verify error after progress text", "", success + "printf 'checking...'\n(sleep 0.9; echo 'error: solver failed') &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"delayed typecheck error after Unicode ellipsis", "printf 'checking…'\n(sleep 0.9; echo 'error: solver failed') &\n", success, model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"delayed verify error after Unicode ellipsis", "", success + "printf 'checking…'\n(sleep 0.9; echo 'error: solver failed') &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"delayed colored typecheck error", "(sleep 0.9; " + ansiError + ") &\n", success, model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"delayed colored verify error", "", success + "(sleep 0.9; " + ansiError + ") &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"typecheck error then non-zero exit past capture limit", "echo 'error: solver failed'\n" + flood + "sleep 7 &\nexit 3\n", success, model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verify error then non-zero exit past capture limit", "", "echo 'error: solver failed'\n" + flood + "sleep 7 &\nexit 3\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"delayed verify error after success marker", "", success + "(sleep 0.9; echo 'error: solver failed') &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"stderr error after unterminated stdout", "", "printf '[ok] No violation found'\necho 'error: solver failed' >&2\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"violation after carriage return", "", "printf '[ok] No violation found\\r[violation] Found an issue\\n'\n", model.OutcomeDisproven, model.ReasonCounterexampleFound, nil},
		{"violation on the success line", "", "echo '[ok] No violation found [violation] Found an issue'\n", model.OutcomeDisproven, model.ReasonCounterexampleFound, nil},
		{"deadlock beside benign deadlock phrase", "", "echo 'no deadlock in init; step reached a deadlock'\n" + success, model.OutcomeDisproven, model.ReasonCounterexampleFound, nil},
		{"verify pipe held after captured error", "", success + "echo '[error] solver failed'\nsleep 7 &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"typecheck pipe held past wait delay", "sleep 7 &\n", success, model.OutcomeUnknown, model.ReasonIncompleteInputs, incomplete},
		{"verify pipe held past wait delay", "", success + "sleep 7 &\n", model.OutcomeUnknown, model.ReasonIncompleteInputs, incomplete},
		{"verify pipe held after captured violation", "", "echo '[violation] Found an issue'\nsleep 7 &\n", model.OutcomeDisproven, model.ReasonCounterexampleFound, nil},
		{"non-zero exit with held pipe", "", success + "sleep 7 &\nexit 3\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"non-zero exit with held pipe past capture limit", "", success + flood + "sleep 7 &\nexit 3\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"typecheck error past capture limit", flood + "echo 'error: type mismatch'\n", success, model.OutcomeUnknown, model.ReasonIncompleteInputs, truncated},
		{"verify violation past capture limit", "", success + flood + "echo '[violation] Found an issue'\n", model.OutcomeUnknown, model.ReasonIncompleteInputs, truncated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, dir, "Spec.qnt", "module Spec { var count: int val safetyInv = count >= 0 action step = count' = count + 1 }")
			quintBin := filepath.Join(t.TempDir(), "quint")
			script := "#!/bin/sh\nif [ \"$1\" = typecheck ]; then\n" + tc.typecheck + "exit 0\nfi\n" + tc.verify
			if err := testutil.WriteExecutableFile(quintBin, []byte(script), 0o700); err != nil {
				t.Fatalf("write fake quint: %v", err)
			}

			res := quintgate.VerifyProject(t.Context(), quintgate.Options{
				ProjectDir: dir,
				Invariants: []string{"safetyInv"},
				LookPath:   func(string) (string, error) { return quintBin, nil },
			})
			if res.Outcome != tc.wantOutcome || res.ReasonCode != tc.wantReason {
				t.Fatalf("got %s (%s), want %s (%s): %s", res.Outcome, res.ReasonCode, tc.wantOutcome, tc.wantReason, res.Summary)
			}
			if strings.Contains(tc.typecheck+tc.verify, "exit 3") && !strings.Contains(res.Summary, "exit status 3") {
				t.Fatalf("summary %q hides the checker's exit status", res.Summary)
			}
			cov := res.Obligation.Coverage
			if cov.CompleteForScope != (tc.wantOutcome == model.OutcomeProven) || !slices.Equal(cov.Unsupported, tc.wantUnsupported) {
				t.Fatalf("got coverage %+v, want unsupported %v", cov, tc.wantUnsupported)
			}
		})
	}
}

func TestVerifyProjectQuintHeldPipeEndsWithContext(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		ending      string
		timeout     time.Duration
		cancelAfter time.Duration
		wantOutcome model.CheckOutcome
		wantReason  model.ReasonCode
	}{
		{"checker waits on child until deadline", "wait\n", 200 * time.Millisecond, 0, model.OutcomeUnknown, model.ReasonSolverBudgetExhausted},
		{"checker exits long before deadline", "echo '[ok] No violation found'\n", 200 * time.Millisecond, 0, model.OutcomeUnknown, model.ReasonSolverBudgetExhausted},
		{"checker exits shortly before deadline", "echo '[ok] No violation found'\nsleep 0.7\n", time.Second, 0, model.OutcomeUnknown, model.ReasonSolverBudgetExhausted},
		{"canceled after checker exits", "echo '[ok] No violation found'\nsleep 0.1\n", time.Minute, 350 * time.Millisecond, model.OutcomeError, model.ReasonIncompleteInputs},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, dir, "Spec.qnt", "module Spec { var count: int val safetyInv = count >= 0 action step = count' = count + 1 }")
			quintBin := filepath.Join(t.TempDir(), "quint")
			script := "#!/bin/sh\nif [ \"$1\" = typecheck ]; then exit 0; fi\nsleep 30 &\necho $! >\"$0.pid\"\n" + tc.ending
			if err := testutil.WriteExecutableFile(quintBin, []byte(script), 0o700); err != nil {
				t.Fatalf("write fake quint: %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancelAfter > 0 {
				defer time.AfterFunc(tc.cancelAfter, cancel).Stop()
			}
			start := time.Now()
			res := quintgate.VerifyProject(ctx, quintgate.Options{
				ProjectDir: dir,
				Invariants: []string{"safetyInv"},
				Timeout:    tc.timeout,
				LookPath:   func(string) (string, error) { return quintBin, nil },
			})
			if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
				t.Errorf("verification took %s (timeout %s, canceled after %s)", elapsed, tc.timeout, tc.cancelAfter)
			}
			if res.Outcome != tc.wantOutcome || res.ReasonCode != tc.wantReason {
				t.Fatalf("got %s (%s), want %s (%s): %s", res.Outcome, res.ReasonCode, tc.wantOutcome, tc.wantReason, res.Summary)
			}
			raw, err := os.ReadFile(quintBin + ".pid")
			if err != nil {
				t.Fatalf("read child pid: %v", err)
			}
			pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
			if err != nil || pid <= 1 {
				t.Fatalf("invalid child pid %q: %v", raw, err)
			}
			for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
				if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
					return
				}
			}
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("child pid %d survived the quint process group", pid)
		})
	}
}
