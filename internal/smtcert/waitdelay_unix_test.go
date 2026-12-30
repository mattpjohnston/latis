//go:build unix

package smtcert_test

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
	"github.com/mattpjohnston/latis/internal/smtcert"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func TestVerifyCheckerOutputCaptureIsCompleteOrFailsClosed(t *testing.T) {
	t.Parallel()

	const (
		version = "echo 'carcara 1.2.3'\n"
		// Each flood exceeds the 4 MiB capture limit without any disqualifying text.
		blankFlood = "yes '' | head -n 4200000\n"
		textFlood  = "yes 'benign progress line' | head -n 250000\n"
	)
	incomplete := []string{"incomplete_checker_output"}
	cases := []struct {
		name            string
		version         string
		check           string
		wantOutcome     model.CheckOutcome
		wantReason      model.ReasonCode
		wantUnsupported []string
		wantVersion     string
	}{
		{"slow teardown reaches EOF", version, "echo valid\nsleep 0.7 &\n", model.OutcomeProven, model.ReasonNone, nil, "carcara 1.2.3"},
		{"delayed suffix turns confirmation into failure", version, "printf valid\n(sleep 0.9; echo 'ation failed') &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, ""},
		{"pipe held past wait delay", version, "echo valid\nsleep 7 &\n", model.OutcomeUnknown, model.ReasonIncompleteInputs, incomplete, ""},
		{"pipe held after captured rejection", version, "echo invalid\nsleep 7 &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, ""},
		{"pipe held after captured negation", version, "echo 'not valid'\nsleep 7 &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, ""},
		{"non-zero exit with held pipe", version, "echo valid\nsleep 7 &\nexit 3\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, ""},
		{"split version is captured whole", "printf 'carcara 1'\n(sleep 0.7; echo '.2.3') &\n", "echo valid\n", model.OutcomeProven, model.ReasonNone, nil, "carcara 1.2.3"},
		{"partial version is dropped when pipe is held", "printf 'carcara 1'\nsleep 7 &\n", "echo valid\n", model.OutcomeProven, model.ReasonNone, nil, ""},
		{"non-zero exit with held pipe past capture limit", version, "echo valid\n" + textFlood + "sleep 7 &\nexit 3\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, ""},
		{"stdout rejection past capture limit", version, "echo valid\n" + blankFlood + "echo invalid\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, ""},
		{"stderr rejection past capture limit", version, "echo valid\n(" + textFlood + "echo 'error: invalid step') >&2\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			carcaraBin := filepath.Join(t.TempDir(), "carcara")
			script := "#!/bin/sh\nif [ \"$1\" = --version ]; then\n" + tc.version + "exit 0\nfi\n" + tc.check
			if err := testutil.WriteExecutableFile(carcaraBin, []byte(script), 0o700); err != nil {
				t.Fatalf("write fake carcara: %v", err)
			}

			res := smtcert.VerifyBytes([]byte(validProblem), []byte(validAletheProof), smtcert.VerifyOptions{
				Context:  t.Context(),
				LookPath: func(string) (string, error) { return carcaraBin, nil },
			})
			if res.Outcome != tc.wantOutcome || res.ReasonCode != tc.wantReason || res.CheckerVersion != tc.wantVersion {
				t.Fatalf("got %s (%s) version %q, want %s (%s) version %q: %s",
					res.Outcome, res.ReasonCode, res.CheckerVersion, tc.wantOutcome, tc.wantReason, tc.wantVersion, res.Summary)
			}
			if strings.Contains(tc.check, "exit 3") && !strings.Contains(res.Summary, "exit status 3") {
				t.Fatalf("summary %q hides the checker's exit status", res.Summary)
			}
			cov := res.Obligation.Coverage
			if cov.CompleteForScope != (tc.wantOutcome == model.OutcomeProven) || !slices.Equal(cov.Unsupported, tc.wantUnsupported) {
				t.Fatalf("got coverage %+v, want unsupported %v", cov, tc.wantUnsupported)
			}
		})
	}
}

func TestVerifyCheckerHeldPipeEndsWithContext(t *testing.T) {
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
		{"checker exits long before deadline", "echo valid\n", 200 * time.Millisecond, 0, model.OutcomeUnknown, model.ReasonSolverBudgetExhausted},
		{"checker exits shortly before deadline", "echo valid\nsleep 0.7\n", time.Second, 0, model.OutcomeUnknown, model.ReasonSolverBudgetExhausted},
		{"canceled after checker exits", "echo valid\nsleep 0.1\n", time.Minute, 350 * time.Millisecond, model.OutcomeError, model.ReasonIncompleteInputs},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			carcaraBin := filepath.Join(t.TempDir(), "carcara")
			if err := testutil.WriteExecutableFile(carcaraBin, []byte("#!/bin/sh\nsleep 30 &\necho $! >\"$0.pid\"\n"+tc.ending), 0o700); err != nil {
				t.Fatalf("write fake carcara: %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancelAfter > 0 {
				defer time.AfterFunc(tc.cancelAfter, cancel).Stop()
			}
			start := time.Now()
			res := smtcert.VerifyBytes([]byte(validProblem), []byte(validAletheProof), smtcert.VerifyOptions{
				Context:  ctx,
				Timeout:  tc.timeout,
				LookPath: func(string) (string, error) { return carcaraBin, nil },
			})
			if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
				t.Errorf("verification took %s (timeout %s, canceled after %s)", elapsed, tc.timeout, tc.cancelAfter)
			}
			if res.Outcome != tc.wantOutcome || res.ReasonCode != tc.wantReason {
				t.Fatalf("got %s (%s), want %s (%s): %s", res.Outcome, res.ReasonCode, tc.wantOutcome, tc.wantReason, res.Summary)
			}
			raw, err := os.ReadFile(carcaraBin + ".pid")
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
			t.Fatalf("child pid %d survived the carcara process group", pid)
		})
	}
}
