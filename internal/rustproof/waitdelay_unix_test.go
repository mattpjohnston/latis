//go:build unix

package rustproof_test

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
	"github.com/mattpjohnston/latis/internal/rustproof"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func TestVerifyProjectRustCheckerOutputCaptureIsCompleteOrFailsClosed(t *testing.T) {
	t.Parallel()

	const (
		verusOK             = "echo 'verification results:: 1 verified, 0 errors'\n"
		kaniOK              = "echo 'VERIFICATION:- SUCCESSFUL'\n"
		kaniCleanSummary    = "echo 'Complete - 1 successfully verified harnesses, 0 failures, 1 total.'\n"
		kaniFailingSummary  = "echo 'Complete - 1 successfully verified harnesses, 1 failures, 2 total.'"
		kaniSingularFailure = "echo 'Complete - 1 successfully verified harness, 1 failure, 2 total.'"
		// Colored the way a terminal-aware checker prints it, including a charset reset.
		ansiError = "printf '\\033[31m\\033(Berror:\\033[0m solver failed\\n'"
		// Exceeds the 4 MiB capture limit without any disqualifying text.
		// Long lines keep the per-line output scans cheaper under the race detector.
		flood = "yes \"$(printf 'progress%4000s' .)\" | head -n 1100\n"
	)
	incomplete := []string{"incomplete_checker_output"}
	truncated := []string{"truncated_checker_output"}
	cases := []struct {
		name            string
		mode            rustproof.Mode
		script          string
		wantOutcome     model.CheckOutcome
		wantReason      model.ReasonCode
		wantUnsupported []string
	}{
		{"verus slow teardown reaches EOF", rustproof.ModeVerus, verusOK + "sleep 0.7 &\n", model.OutcomeProven, model.ReasonNone, nil},
		{"verus delayed error after summary", rustproof.ModeVerus, verusOK + "(sleep 0.9; echo 'error: postcondition not satisfied') &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus delayed stderr error after carriage return", rustproof.ModeVerus, "printf 'verification results:: 1 verified, 0 errors\\r'\n(sleep 0.9; echo 'error: postcondition not satisfied' >&2) &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus delayed stderr error after unterminated stdout", rustproof.ModeVerus, verusOK + "printf 'checking crate'\n(sleep 0.9; echo 'error: postcondition not satisfied' >&2) &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus failing summary after carriage return", rustproof.ModeVerus, "printf '1 verified, 0 errors\\r0 verified, 1 error\\n'\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus failing summary on the next line", rustproof.ModeVerus, "printf '1 verified, 0 errors\\n0 verified, 1 error\\n'\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus failing summary on the same line", rustproof.ModeVerus, "echo '1 verified, 0 errors 0 verified, 1 error'\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus delayed failing stderr summary after unterminated stdout", rustproof.ModeVerus, "printf '1 verified, 0 errors'\n(sleep 0.9; echo '0 verified, 1 error' >&2) &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus wrapped failing summary", rustproof.ModeVerus, verusOK + "printf 'verification results:: 0 verified,\\n  1 error\\n'\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus delayed wrapped failing summary", rustproof.ModeVerus, verusOK + "(sleep 0.9; printf 'verification results:: 0 verified,\\n  1 error\\n') &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus delayed error after progress text", rustproof.ModeVerus, verusOK + "printf 'checking... '\n(sleep 0.9; echo 'error: solver failed') &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus delayed error after Unicode ellipsis", rustproof.ModeVerus, verusOK + "printf 'checking…'\n(sleep 0.9; echo 'error: solver failed') &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus delayed colored error", rustproof.ModeVerus, verusOK + "(sleep 0.9; " + ansiError + ") &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus warning quoting an error field", rustproof.ModeVerus, "echo 'warning: unused variable: x'\necho '12 | let x = Result { error: None };'\necho '   |     ^ error: field is never read'\n" + verusOK, model.OutcomeProven, model.ReasonNone, nil},
		{"verus failure after gutter-like progress text", rustproof.ModeVerus, verusOK + "printf '| checking… '\necho 'verification failed'\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus delayed failure after gutter-like progress text", rustproof.ModeVerus, verusOK + "printf '| checking… '\n(sleep 0.9; echo 'verification failed') &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus panic on a gutter-like line", rustproof.ModeVerus, verusOK + "echo '| thread main panicked at src/lib.rs:1'\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus external_body in a source excerpt", rustproof.ModeVerus, verusOK + "echo '12 | #[verifier::external_body]'\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus assume in a source excerpt", rustproof.ModeVerus, verusOK + "echo '12 | assume(false);'\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus negative count is not a summary", rustproof.ModeVerus, "echo '-1 verified, 0 errors'\n", model.OutcomeUnknown, model.ReasonIncompleteInputs, nil},
		{"verus pipe held past wait delay", rustproof.ModeVerus, verusOK + "sleep 7 &\n", model.OutcomeUnknown, model.ReasonIncompleteInputs, incomplete},
		{"verus pipe held before any summary", rustproof.ModeVerus, "sleep 7 &\n", model.OutcomeUnknown, model.ReasonIncompleteInputs, incomplete},
		{"verus pipe held after captured error count", rustproof.ModeVerus, "echo 'verification results:: 1 verified, 1 errors'\nsleep 7 &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus non-zero exit with held pipe", rustproof.ModeVerus, verusOK + "sleep 7 &\nexit 3\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus non-zero exit with held pipe past capture limit", rustproof.ModeVerus, verusOK + flood + "sleep 7 &\nexit 3\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"kani non-zero exit with held pipe past capture limit", rustproof.ModeKani, kaniOK + flood + "sleep 7 &\nexit 3\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"verus error past capture limit", rustproof.ModeVerus, verusOK + flood + "echo 'error: postcondition not satisfied'\n", model.OutcomeUnknown, model.ReasonIncompleteInputs, truncated},
		{"verus error before capture limit", rustproof.ModeVerus, "echo 'error: postcondition not satisfied'\n" + verusOK + flood, model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"kani slow teardown reaches EOF", rustproof.ModeKani, kaniOK + "sleep 0.7 &\n", model.OutcomeProven, model.ReasonNone, nil},
		{"kani delayed failure after success banner", rustproof.ModeKani, kaniOK + "(sleep 0.9; echo 'VERIFICATION:- FAILED') &\n", model.OutcomeDisproven, model.ReasonCounterexampleFound, nil},
		{"kani delayed failing summary after clean summary", rustproof.ModeKani, kaniOK + kaniCleanSummary + "(sleep 0.9; " + kaniFailingSummary + ") &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"kani empty summary after clean summary", rustproof.ModeKani, kaniOK + kaniCleanSummary + "echo 'Complete - 0 successfully verified harnesses, 0 failures, 0 total.'\n", model.OutcomeUnknown, model.ReasonIncompleteInputs, nil},
		{"kani pipe held after captured failing summary", rustproof.ModeKani, kaniOK + kaniFailingSummary + "\nsleep 7 &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"kani failing summary before capture limit", rustproof.ModeKani, kaniOK + kaniFailingSummary + "\n" + flood, model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"kani colored failure", rustproof.ModeKani, kaniOK + "printf 'VERIFICATION:- \\033[31mFAILED\\033[0m\\n'\n", model.OutcomeDisproven, model.ReasonCounterexampleFound, nil},
		{"kani delayed singular failing summary", rustproof.ModeKani, kaniOK + "(sleep 0.9; " + kaniSingularFailure + ") &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"kani pipe held after captured singular failing summary", rustproof.ModeKani, kaniOK + kaniSingularFailure + "\nsleep 7 &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"kani singular failing summary before capture limit", rustproof.ModeKani, kaniOK + kaniSingularFailure + "\n" + flood, model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"kani pipe held past wait delay", rustproof.ModeKani, kaniOK + "sleep 7 &\n", model.OutcomeUnknown, model.ReasonIncompleteInputs, incomplete},
		{"kani pipe held after captured failure", rustproof.ModeKani, "echo 'VERIFICATION:- FAILED'\nsleep 7 &\n", model.OutcomeDisproven, model.ReasonCounterexampleFound, nil},
		{"kani pipe held after captured bad status", rustproof.ModeKani, kaniOK + "echo 'harness check_ok FAILED'\nsleep 7 &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil},
		{"kani failure past capture limit", rustproof.ModeKani, kaniOK + flood + "echo 'VERIFICATION:- FAILED'\n", model.OutcomeUnknown, model.ReasonIncompleteInputs, truncated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			crateDir := t.TempDir()
			source := "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n"
			if tc.mode == rustproof.ModeKani {
				source = "#[kani::proof]\nfn check_ok() { let x: u8 = kani::any(); kani::assume(x < 10); kani::assert(x < 10, \"ok\"); }\n"
			}
			writeRustFile(t, crateDir, "src/lib.rs", source)
			checkerBin := filepath.Join(t.TempDir(), "checker")
			if err := testutil.WriteExecutableFile(checkerBin, []byte("#!/bin/sh\n"+tc.script), 0o700); err != nil {
				t.Fatalf("write fake checker: %v", err)
			}

			res := rustproof.VerifyProject(t.Context(), rustproof.Options{
				Mode:       tc.mode,
				ProjectDir: crateDir,
				LookPath:   func(string) (string, error) { return checkerBin, nil },
			})
			if res.Outcome != tc.wantOutcome || res.ReasonCode != tc.wantReason {
				t.Fatalf("got %s (%s), want %s (%s): %s", res.Outcome, res.ReasonCode, tc.wantOutcome, tc.wantReason, res.Summary)
			}
			if strings.Contains(tc.script, "exit 3") && !strings.Contains(res.Summary, "exit status 3") {
				t.Fatalf("summary %q hides the checker's exit status", res.Summary)
			}
			cov := res.Obligation.Coverage
			if cov.CompleteForScope != (tc.wantOutcome == model.OutcomeProven) || !slices.Equal(cov.Unsupported, tc.wantUnsupported) {
				t.Fatalf("got coverage %+v, want unsupported %v", cov, tc.wantUnsupported)
			}
		})
	}
}

func TestVerifyProjectVerusHeldPipeEndsWithContext(t *testing.T) {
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
		{"checker exits long before deadline", "echo '1 verified, 0 errors'\n", 200 * time.Millisecond, 0, model.OutcomeUnknown, model.ReasonSolverBudgetExhausted},
		{"checker exits shortly before deadline", "echo '1 verified, 0 errors'\nsleep 0.7\n", time.Second, 0, model.OutcomeUnknown, model.ReasonSolverBudgetExhausted},
		{"canceled after checker exits", "echo '1 verified, 0 errors'\nsleep 0.1\n", time.Minute, 350 * time.Millisecond, model.OutcomeError, model.ReasonIncompleteInputs},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			crateDir := t.TempDir()
			writeRustFile(t, crateDir, "src/lib.rs", "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n")
			verusBin := filepath.Join(t.TempDir(), "verus")
			if err := testutil.WriteExecutableFile(verusBin, []byte("#!/bin/sh\nsleep 30 &\necho $! >\"$0.pid\"\n"+tc.ending), 0o700); err != nil {
				t.Fatalf("write fake verus: %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancelAfter > 0 {
				defer time.AfterFunc(tc.cancelAfter, cancel).Stop()
			}
			start := time.Now()
			res := rustproof.VerifyProject(ctx, rustproof.Options{
				Mode:       rustproof.ModeVerus,
				ProjectDir: crateDir,
				Timeout:    tc.timeout,
				LookPath:   func(string) (string, error) { return verusBin, nil },
			})
			if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
				t.Errorf("verification took %s (timeout %s, canceled after %s)", elapsed, tc.timeout, tc.cancelAfter)
			}
			if res.Outcome != tc.wantOutcome || res.ReasonCode != tc.wantReason {
				t.Fatalf("got %s (%s), want %s (%s): %s", res.Outcome, res.ReasonCode, tc.wantOutcome, tc.wantReason, res.Summary)
			}
			raw, err := os.ReadFile(verusBin + ".pid")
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
			t.Fatalf("child pid %d survived the verus process group", pid)
		})
	}
}
