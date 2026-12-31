//go:build unix

package lean4_test

import (
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/lean4"
	"github.com/mattpjohnston/latis/internal/model"
)

func TestVerifyProjectLakeOutputCaptureIsCompleteOrFailsClosed(t *testing.T) {
	t.Parallel()

	const (
		axioms      = "echo \"'demo_ok' does not depend on any axioms\"\n"
		auditAxioms = "echo \"'demo_ok' does not depend on any axioms\"\nif echo \"$stdin_data\" | grep -q collectAxioms; then echo 'latis-audit-complete: modules=1 declarations=1'; fi\n"
		// Colored the way a terminal-aware checker prints it, including a charset reset.
		ansiError = "printf '\\033[31m\\033(Berror:\\033[0m solver failed\\n'"
		// Exceeds the 4 MiB capture limit without any disqualifying text.
		flood = "yes 'benign progress line' | head -n 250000\n"
	)
	incomplete := []string{"incomplete_checker_output"}
	cases := []struct {
		name            string
		build           string
		axiomCheck      string
		wantOutcome     model.CheckOutcome
		wantReason      model.ReasonCode
		wantUnsupported []string
		wantSummary     string
	}{
		{"slow teardown reaches EOF", "sleep 0.7 &\n", auditAxioms + "sleep 0.7 &\n", model.OutcomeProven, model.ReasonNone, nil, "verified 1 theorem"},
		{"build delayed sorry warning", "(sleep 0.9; echo \"warning: declaration uses 'sorry'\") &\n", axioms, model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "uses 'sorry'"},
		{"axiom check delayed stderr error", "", axioms + "(sleep 0.9; echo 'error: kernel rejected proof' >&2) &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "lean axiom check output reported an error"},
		{"build delayed error", "(sleep 0.9; echo 'error: Demo.lean:1:0: type mismatch') &\n", axioms, model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "lake build output reported an error"},
		{"build delayed error after progress text", "printf 'checking... '\n(sleep 0.9; echo 'error: solver failed') &\n", axioms, model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "lake build output reported an error"},
		{"build delayed error after Unicode ellipsis", "printf 'checking…'\n(sleep 0.9; echo 'error: solver failed') &\n", axioms, model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "lake build output reported an error"},
		{"build error after info progress text", "printf 'info: checking… '\necho 'error: solver failed'\n", axioms, model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "lake build output reported an error"},
		{"build delayed colored error", "(sleep 0.9; " + ansiError + ") &\n", axioms, model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "lake build output reported an error: error: solver failed"},
		{"build error then non-zero exit", "echo 'error: solver failed'\nexit 3\n", axioms, model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "lake build failed (exit status 3): output reported an error"},
		{"axiom check error then non-zero exit", "", "echo 'error: solver failed'\nexit 3\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "lean axiom check failed (exit status 3): output reported an error"},
		{"build stderr error after unterminated stdout", "printf 'Building Demo'\necho 'error: Demo.lean:1:0: type mismatch' >&2\n", axioms, model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "lake build output reported an error"},
		{"build error after carriage return", "printf 'Building Demo\\rerror: Demo.lean:1:0: type mismatch\\n'\n", axioms, model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "lake build output reported an error"},
		{"axiom check pipe held after captured stdout error", "", "echo 'error: kernel rejected proof'\nsleep 7 &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "lean axiom check output reported an error"},
		{"build pipe held past wait delay", "sleep 7 &\n", axioms, model.OutcomeUnknown, model.ReasonIncompleteInputs, incomplete, "lake build exited 0 but output pipes remained open"},
		{"build pipe held after captured sorry", "echo \"warning: declaration uses 'sorry'\"\nsleep 7 &\n", axioms, model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "uses 'sorry'"},
		{"build pipe held after captured error", "echo 'error: Demo.lean:1:0: type mismatch'\nsleep 7 &\n", axioms, model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "reported an error"},
		{"axiom check pipe held past wait delay", "", axioms + "sleep 7 &\n", model.OutcomeUnknown, model.ReasonIncompleteInputs, incomplete, "axiom check exited 0 but output pipes remained open"},
		{"axiom check pipe held after captured error", "", axioms + "echo 'error: kernel rejected proof' >&2\nsleep 7 &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "lean axiom check output reported an error"},
		{"axiom check pipe held after captured sorry axiom", "", "echo \"'demo_ok' depends on axioms: [propext, sorryAx]\"\nsleep 7 &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "forbidden axiom \"sorryAx\""},
		{"axiom check pipe held after captured unapproved axiom", "", "echo \"'demo_ok' depends on axioms: [Lean.ofReduceBool]\"\nsleep 7 &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "unapproved axiom \"Lean.ofReduceBool\""},
		{"axiom check pipe held inside wrapped axiom list", "", "printf \"'demo_ok' depends on axioms: [propext,\\n sorryAx,\\n\"\nsleep 7 &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "forbidden axiom \"sorryAx\""},
		{"axiom check pipe held after approved axioms only", "", "echo \"'demo_ok' depends on axioms: [propext]\"\nsleep 7 &\n", model.OutcomeUnknown, model.ReasonIncompleteInputs, incomplete, "axiom check exited 0 but output pipes remained open"},
		{"axiom check pipe held after closed list without newline", "", "printf \"'demo_ok' depends on axioms: [propext, sorryAx]\"\nsleep 7 &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "forbidden axiom \"sorryAx\""},
		{"axiom check pipe held after closed wrapped list without newline", "", "printf \"'demo_ok' depends on axioms: [propext,\\n Lean.ofReduceBool]\"\nsleep 7 &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "unapproved axiom \"Lean.ofReduceBool\""},
		{"axiom check pipe held after comma-terminated sorry axiom", "", "printf \"'demo_ok' depends on axioms: [sorryAx, Classical.cho\"\nsleep 7 &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "forbidden axiom \"sorryAx\""},
		{"axiom check stderr held after stdout closes without newline", "", "printf \"'demo_ok' depends on axioms: [propext, sorryAx]\"\nsleep 7 >/dev/null &\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "forbidden axiom \"sorryAx\""},
		{"axiom check pipe held after unfinished axiom name", "", "printf \"'demo_ok' depends on axioms: [propext, sor\"\nsleep 7 &\n", model.OutcomeUnknown, model.ReasonIncompleteInputs, incomplete, "axiom check exited 0 but output pipes remained open"},
		{"axiom check pipe held after unterminated line", "", "printf \"'demo_ok' depends on axioms: [propext, Classical.cho\"\nsleep 7 &\n", model.OutcomeUnknown, model.ReasonIncompleteInputs, incomplete, "axiom check exited 0 but output pipes remained open"},
		{"non-zero build exit with held pipe", "sleep 7 &\nexit 3\n", axioms, model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "lake build failed: exit status 3"},
		{"build error past capture limit", flood + "echo 'error: Demo.lean:1:0: type mismatch'\n", axioms, model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "lake build output exceeded max capture size"},
		{"axiom stdout error past capture limit", "", axioms + flood + "echo 'error: kernel rejected proof'\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "#print axioms output exceeded max capture size"},
		{"axiom stderr error past capture limit", "", axioms + "(" + flood + "echo 'error: kernel rejected proof') >&2\n", model.OutcomeFailed, model.ReasonCertificateInvalid, nil, "#print axioms output exceeded max capture size"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			projDir := writeLeanProjectFixture(t, map[string]string{
				"lean-toolchain": "leanprover/lean4:v4.14.0\n",
				"lakefile.lean":  "import Lake\nopen Lake DSL\npackage demo\n",
				"Demo.lean":      "theorem demo_ok : True := trivial\n",
			})
			lakeBin := writeFakeLake(t, "if [ \"$1\" = build ]; then\n"+tc.build+"exit 0\nfi\nstdin_data=$(cat)\n"+tc.axiomCheck)

			res := lean4.VerifyProject(t.Context(), lean4.Options{
				ProjectDir: projDir,
				LookPath:   func(string) (string, error) { return lakeBin, nil },
			})
			if res.Outcome != tc.wantOutcome || res.ReasonCode != tc.wantReason || !strings.Contains(res.Summary, tc.wantSummary) {
				t.Fatalf("got %s (%s) %q, want %s (%s) containing %q",
					res.Outcome, res.ReasonCode, res.Summary, tc.wantOutcome, tc.wantReason, tc.wantSummary)
			}
			cov := res.Obligation.Coverage
			if cov.CompleteForScope != (tc.wantOutcome == model.OutcomeProven) || !slices.Equal(cov.Unsupported, tc.wantUnsupported) {
				t.Fatalf("got coverage %+v, want unsupported %v", cov, tc.wantUnsupported)
			}
		})
	}
}

func TestVerifyProjectLakeHeldPipeAfterPartialAxiomReport(t *testing.T) {
	t.Parallel()
	projDir := writeLeanProjectFixture(t, map[string]string{
		"lean-toolchain": "leanprover/lean4:v4.14.0\n",
		"lakefile.lean":  "import Lake\nopen Lake DSL\npackage demo\n",
		"Demo.lean":      "theorem demo_ok : True := trivial\ntheorem demo_two : True := trivial\n",
	})
	lakeBin := writeFakeLake(t, "if [ \"$1\" = build ]; then exit 0; fi\necho \"'demo_ok' depends on axioms: [propext]\"\nsleep 7 &\n")

	res := lean4.VerifyProject(t.Context(), lean4.Options{
		ProjectDir: projDir,
		LookPath:   func(string) (string, error) { return lakeBin, nil },
	})
	if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs || len(res.AxiomViolations) != 0 {
		t.Fatalf("got %s (%s) %q violations %+v, want unknown (incomplete_inputs) without violations",
			res.Outcome, res.ReasonCode, res.Summary, res.AxiomViolations)
	}
}

func TestVerifyProjectLakeInfoNamingErrorTheoremsIsNotADiagnostic(t *testing.T) {
	t.Parallel()
	projDir := writeLeanProjectFixture(t, map[string]string{
		"lean-toolchain": "leanprover/lean4:v4.14.0\n",
		"lakefile.lean":  "import Lake\nopen Lake DSL\npackage demo\n",
		"Demo.lean":      "theorem fatal : True := trivial\ntheorem Foo.error : True := trivial\n",
	})
	lakeBin := writeFakeLake(t, `if [ "$1" = build ]; then
  echo 'info: Demo.lean:2:0: fatal : True'
  echo 'info: Demo.lean:2:0: Foo.error : True'
  exit 0
fi
stdin_data=$(cat)
echo "'fatal' does not depend on any axioms"
echo "'Foo.error' does not depend on any axioms"
if echo "$stdin_data" | grep -q collectAxioms; then
  echo "latis-audit-complete: modules=1 declarations=2"
fi
`)

	res := lean4.VerifyProject(t.Context(), lean4.Options{
		ProjectDir: projDir,
		LookPath:   func(string) (string, error) { return lakeBin, nil },
	})
	if res.Outcome != model.OutcomeProven {
		t.Fatalf("got %s (%s) %q, want proven", res.Outcome, res.ReasonCode, res.Summary)
	}
}

func TestVerifyProjectLakeErrorSummaryIsCapped(t *testing.T) {
	t.Parallel()
	projDir := writeLeanProjectFixture(t, map[string]string{
		"lean-toolchain": "leanprover/lean4:v4.14.0\n",
		"lakefile.lean":  "import Lake\nopen Lake DSL\npackage demo\n",
		"Demo.lean":      "theorem demo_ok : True := trivial\n",
	})
	lakeBin := writeFakeLake(t, "echo 'error: "+strings.Repeat("x", 2000)+"'\n")

	res := lean4.VerifyProject(t.Context(), lean4.Options{
		ProjectDir: projDir,
		LookPath:   func(string) (string, error) { return lakeBin, nil },
	})
	snippet, found := strings.CutPrefix(res.Summary, "lake build output reported an error: ")
	if !found || len(snippet) != 512 || !strings.HasSuffix(snippet, "...") {
		t.Fatalf("got a %d-byte error snippet, want 512 bytes ending in an ellipsis: %q", len(snippet), res.Summary)
	}
}

func TestVerifyProjectLakeHeldPipeEndsWithContext(t *testing.T) {
	t.Parallel()

	const (
		hold   = "sleep 30 &\necho $! >\"$0.pid\"\n"
		axioms = "echo \"'demo_ok' does not depend on any axioms\"\n"
	)
	timedOut, canceled := model.ReasonSolverBudgetExhausted, model.ReasonIncompleteInputs
	cases := []struct {
		name        string
		build       string
		axiomCheck  string
		timeout     time.Duration
		cancelAfter time.Duration
		wantOutcome model.CheckOutcome
		wantReason  model.ReasonCode
		wantSummary string
	}{
		{"build waits on child until deadline", hold + "wait\n", axioms, 200 * time.Millisecond, 0, model.OutcomeUnknown, timedOut, "lake build timed out"},
		{"build exits long before deadline", hold, axioms, 200 * time.Millisecond, 0, model.OutcomeUnknown, timedOut, "lake build timed out"},
		{"build exits shortly before deadline", hold + "sleep 0.7\n", axioms, time.Second, 0, model.OutcomeUnknown, timedOut, "lake build timed out"},
		{"build canceled after lake exits", hold + "sleep 0.1\n", axioms, time.Minute, 350 * time.Millisecond, model.OutcomeError, canceled, "canceled"},
		{"axiom check exits long before deadline", "", hold + axioms, 200 * time.Millisecond, 0, model.OutcomeUnknown, timedOut, "axiom check timed out"},
		{"axiom check exits shortly before deadline", "", hold + axioms + "sleep 0.7\n", time.Second, 0, model.OutcomeUnknown, timedOut, "axiom check timed out"},
		{"axiom check canceled after lake exits", "", hold + axioms + "sleep 0.1\n", time.Minute, 350 * time.Millisecond, model.OutcomeError, canceled, "canceled during axiom check"},
		{"axiom report arrives after deadline", "", "(sleep 0.9; " + strings.TrimSpace(axioms) + ") &\necho $! >\"$0.pid\"\n", 200 * time.Millisecond, 0, model.OutcomeUnknown, timedOut, "axiom check timed out"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			projDir := writeLeanProjectFixture(t, map[string]string{
				"lean-toolchain": "leanprover/lean4:v4.14.0\n",
				"lakefile.lean":  "import Lake\nopen Lake DSL\npackage demo\n",
				"Demo.lean":      "theorem demo_ok : True := trivial\n",
			})
			lakeBin := writeFakeLake(t, "if [ \"$1\" = build ]; then\n"+tc.build+"exit 0\nfi\n"+tc.axiomCheck)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancelAfter > 0 {
				defer time.AfterFunc(tc.cancelAfter, cancel).Stop()
			}
			start := time.Now()
			res := lean4.VerifyProject(ctx, lean4.Options{
				ProjectDir: projDir,
				Timeout:    tc.timeout,
				LookPath:   func(string) (string, error) { return lakeBin, nil },
			})
			if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
				t.Errorf("verification took %s (timeout %s, canceled after %s)", elapsed, tc.timeout, tc.cancelAfter)
			}
			if res.Outcome != tc.wantOutcome || res.ReasonCode != tc.wantReason || !strings.Contains(res.Summary, tc.wantSummary) {
				t.Fatalf("got %s (%s), want %s (%s): %q", res.Outcome, res.ReasonCode, tc.wantOutcome, tc.wantReason, res.Summary)
			}
			raw, err := os.ReadFile(lakeBin + ".pid")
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
			t.Fatalf("child pid %d survived the lake process group", pid)
		})
	}
}

func TestVerifyProjectLakeEnvProbeHeldPipeReturnsIncompleteInputs(t *testing.T) {
	t.Parallel()
	projDir := writeLeanProjectFixture(t, map[string]string{
		"lean-toolchain": "leanprover/lean4:v4.14.0\n",
		"lakefile.lean":  "import Lake\nopen Lake DSL\npackage demo\n",
		"Demo.lean":      "theorem demo_ok : True := trivial\n",
	})
	lakeBin := writeRawFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
if [ "$1" = "env" ]; then
  echo "/tmp/fake-lib"
  sleep 20 &
  exit 0
fi
exit 1
`)
	res := lean4.VerifyProject(t.Context(), lean4.Options{
		ProjectDir: projDir,
		LookPath:   func(string) (string, error) { return lakeBin, nil },
	})
	if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs ||
		!strings.Contains(res.Summary, "exited 0 but output pipes remained open past wait delay") {
		t.Fatalf("got %s (%s) %q, want unknown (incomplete_inputs) wait-delay summary",
			res.Outcome, res.ReasonCode, res.Summary)
	}
	if res.Obligation.Coverage.CompleteForScope || !slices.Equal(res.Obligation.Coverage.Unsupported, []string{"incomplete_checker_output"}) {
		t.Fatalf("got coverage %+v, want incomplete_checker_output", res.Obligation.Coverage)
	}
}
