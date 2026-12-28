package migrate_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/receipt"
)

func TestRenderVerifyStepMarkdownPassiveAndFailed(t *testing.T) {
	t.Parallel()
	passive := &migrate.VerifyStepReport{
		SchemaVersion: migrate.VerifyStepSchemaVersion,
		Verdict:       model.VerifyVerdictReviewRequired,
		ExecutionMode: "passive",
		Policy:        string(policy.ProfileNSAHybrid2026),
		Pack:          model.PackPQC,
		Repo:          "/repo/acme-edge",
		StepID:        "w2-ssh-kex",
		BaseRef:       "main",
		HeadRef:       "HEAD",
		BaseSHA:       "f6a6037000000000000000000000000000000001",
		HeadCommitSHA: "4c8def9a00000000000000000000000000000002",
		HeadTreeSHA:   "9f8e7d6c00000000000000000000000000000003",
		ChangedFiles:  []string{"ssh/sshd_config", "ssh/sshd_config.pqc"},
		Checks: []migrate.CheckResult{
			{
				Name:           "scope-check",
				Passed:         true,
				Outcome:        model.OutcomePassed,
				EvidenceMethod: model.MethodDeterministicGitTree,
			},
			{
				Name:           "sshd-effective-config",
				Command:        "latis verify --sshd-config ssh/sshd_config",
				Passed:         false,
				Outcome:        model.OutcomeUnknown,
				ReasonCode:     model.ReasonExecDisabled,
				EvidenceMethod: model.MethodWorkingDirCommand,
				Output:         "skipped in passive mode",
			},
			{
				Name:           "sshd-effective-config",
				Command:        "latis verify --sshd-config ssh/sshd_config.pqc",
				Passed:         false,
				Outcome:        model.OutcomeUnknown,
				ReasonCode:     model.ReasonExecDisabled,
				EvidenceMethod: model.MethodWorkingDirCommand,
				Output:         "skipped in passive mode",
			},
		},
	}

	md := migrate.RenderVerifyStepMarkdown(passive)
	if strings.Contains(md, "``") {
		t.Fatalf("verify-step markdown contains empty code span ``:\n%s", md)
	}
	if strings.Contains(md, "\x1b[") {
		t.Fatalf("verify-step markdown contains ANSI escape sequence")
	}
	for _, want := range []string{
		"# Latis Step Verification: review_required (1 passed, 0 failed, 2 pending)",
		"- Target: `/repo/acme-edge`",
		"- Step: `w2-ssh-kex`",
		"- Base: `main` (`f6a6037000000000000000000000000000000001`)",
		"- Head: `HEAD` (`4c8def9a00000000000000000000000000000002`)\n- Head tree: `9f8e7d6c00000000000000000000000000000003`\n",
		"`ssh/sshd_config`",
		"`ssh/sshd_config.pqc`",
		"| `scope-check` | `passed` | - | `deterministic_git_tree` |",
		"## Check details",
		"Command: `latis verify --sshd-config ssh/sshd_config`",
		"Command: `latis verify --sshd-config ssh/sshd_config.pqc`",
		"re-run without `--no-exec` in an authorized environment to execute them: `latis verify-step /repo/acme-edge --step w2-ssh-kex --base main --head HEAD`",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("passive verify-step markdown missing %q:\n%s", want, md)
		}
	}

	failed := &migrate.VerifyStepReport{
		SchemaVersion: migrate.VerifyStepSchemaVersion,
		Verdict:       model.VerifyVerdictFailed,
		ExecutionMode: "exec_enabled",
		Policy:        string(policy.ProfileNSAHybrid2026),
		Pack:          model.PackHardening,
		Repo:          "/repo/acme-edge",
		BaseRef:       "main",
		HeadRef:       "fix",
		BaseSHA:       "1111111111111111111111111111111111111111",
		HeadCommitSHA: "2222222222222222222222222222222222222222",
		HeadTreeSHA:   "3333333333333333333333333333333333333333",
		ChangedFiles:  []string{"infra/sg.tf"},
		Checks: []migrate.CheckResult{
			{
				Name:           "target-findings",
				Passed:         false,
				Outcome:        model.OutcomeFailed,
				FailureCode:    model.FailureFindingUnresolved,
				EvidenceMethod: model.MethodDeterministicGitTree,
				Error:          "1 finding remains",
				Findings: []model.Finding{
					{
						Fingerprint: "latis-99990000aaaa1111",
						RuleID:      policy.RuleHardeningAccess,
						File:        "infra/sg.tf",
						Line:        0,
						Message:     "Ingress still open to 0.0.0.0/0",
						Remediation: "Restrict CIDR block to internal subnet.",
					},
				},
			},
		},
		Challenger: &migrate.ChallengerResult{
			Runner:  "stub-challenger",
			Model:   "model-x",
			Verdict: migrate.VerdictRejected,
			Summary: "Ingress rule still overly broad",
			Issues: []migrate.ChallengerFinding{
				{File: "infra/sg.tf", Line: 4, Issue: "CIDR too wide", Evidence: "0.0.0.0/0"},
			},
		},
	}

	failMD := migrate.RenderVerifyStepMarkdown(failed)
	if strings.Contains(failMD, "``") {
		t.Fatalf("failed verify-step markdown contains empty code span ``:\n%s", failMD)
	}
	if strings.Contains(failMD, "infra/sg.tf:0") {
		t.Fatalf("failed verify-step markdown should omit :0 for line 0:\n%s", failMD)
	}
	for _, want := range []string{
		"# Latis Step Verification: failed (0 passed, 1 failed, 0 pending)",
		"Finding: `LATIS-HARD-002` `infra/sg.tf` (`latis-99990000aaaa1111`): Ingress still open to 0.0.0.0/0",
		"Next: Restrict CIDR block to internal subnet.",
		"## Challenger review",
		"- Runner: `stub-challenger`",
		"- Model: `model-x`",
		"- Verdict: `rejected`",
		"- `infra/sg.tf:4`: CIDR too wide",
		"- Evidence: 0.0.0.0/0",
	} {
		if !strings.Contains(failMD, want) {
			t.Errorf("failed verify-step markdown missing %q:\n%s", want, failMD)
		}
	}
}

func TestMigrateRenderMarkdownPackTitlesAndEvidence(t *testing.T) {
	t.Parallel()
	hardRep := &migrate.Report{
		Repo:       "/repo/acme",
		Policy:     string(policy.ProfileNSAHybrid2026),
		Pack:       model.PackHardening,
		BaseBranch: "main",
		Runner:     "stub",
		DryRun:     false,
		MaxRetries: 1,
		Summary:    migrate.ReportSummary{Total: 1, Failed: 1},
		Steps: []migrate.StepReport{
			{
				ID:              "w1-harden-access",
				Wave:            1,
				Scope:           plan.ScopeRepoHardening,
				Branch:          "harden/w1-access-controls",
				BaseBranch:      "main",
				DependsOn:       []string{"prereq-step"},
				Files:           []string{"infra/sg.tf"},
				Status:          migrate.StatusFailed,
				CommitSHA:       "abcdef0123456789abcdef0123456789abcdef01",
				VerifiedTreeSHA: "1234567890abcdef1234567890abcdef12345678",
				Attempts: []migrate.AttemptTrace{
					{
						Attempt:            1,
						FailureFingerprint: "fp-1",
						Checks: []migrate.CheckResult{
							{
								Name:   "target-findings",
								Passed: false,
								Error:  "open ingress",
								Findings: []model.Finding{
									{
										Fingerprint: "latis-1122334455667788",
										RuleID:      policy.RuleHardeningAccess,
										File:        "infra/sg.tf",
										Line:        0,
										Message:     "0.0.0.0/0 ingress",
										Remediation: "Limit CIDR range.",
									},
								},
							},
						},
					},
				},
			},
		},
	}

	hardMD := migrate.RenderMarkdown(hardRep)
	if strings.Contains(hardMD, "``") || strings.Contains(hardMD, "infra/sg.tf:0") {
		t.Fatalf("unexpected empty code span or :0 in hardening migrate markdown:\n%s", hardMD)
	}
	for _, want := range []string{
		"# Latis Security Hardening Migration Report (execute)",
		"Status: 0 verified, 1 failed, 0 plateau, 0 dry-run, 0 skipped (1 total)",
		"| Wave | Step | Status | Attempts | Revision / PR |",
		"| 1 | `w1-harden-access` | `failed` | 1 | `abcdef012345` |",
		"## Step Details",
		"- Branch: `harden/w1-access-controls` (base: `main`)",
		"- Depends on: `prereq-step`",
		"- Targets: `infra/sg.tf`",
		"- Commit: `abcdef0123456789abcdef0123456789abcdef01`",
		"- Verified tree: `1234567890abcdef1234567890abcdef12345678`",
		"`[LATIS-HARD-002]` `infra/sg.tf` (`latis-1122334455667788`): 0.0.0.0/0 ingress",
		"Next: Limit CIDR range.",
	} {
		if !strings.Contains(hardMD, want) {
			t.Errorf("hardening migrate markdown missing %q:\n%s", want, hardMD)
		}
	}

	allRep := &migrate.Report{
		Repo:       "/repo/acme",
		Policy:     string(policy.ProfileNSAHybrid2026),
		Pack:       model.PackAll,
		BaseBranch: "main",
		Runner:     "dry-run",
		DryRun:     true,
	}
	allMD := migrate.RenderMarkdown(allRep)
	if !strings.Contains(allMD, "# Latis PQC & Hardening Migration Report (dry-run)") {
		t.Fatalf("expected combined pack title in migrate markdown:\n%s", allMD)
	}
}

func TestVerifyStepTruncationAndEscapingAndUTF8(t *testing.T) {
	t.Parallel()
	files := make([]string, 12)
	findings := make([]model.Finding, 12)
	for i := range 12 {
		files[i] = fmt.Sprintf("dir/file-%02d.conf", i+1)
		findings[i] = model.Finding{
			Fingerprint: model.Fingerprint(fmt.Sprintf("latis-%02d", i+1)),
			RuleID:      policy.RuleHardeningWAF,
			File:        files[i],
			Line:        i + 1,
			Message:     strings.Repeat("é", 190),
		}
	}
	files[0] = "dir/a`b|c\nd.conf"

	rep := &migrate.VerifyStepReport{
		SchemaVersion: migrate.VerifyStepSchemaVersion,
		Verdict:       model.VerifyVerdictFailed,
		ExecutionMode: "exec_enabled",
		Policy:        string(policy.ProfileNSAHybrid2026),
		Pack:          model.PackHardening,
		Repo:          "/repo/a`b\nc",
		BaseRef:       "main",
		HeadRef:       "fix",
		BaseSHA:       "1111111111111111111111111111111111111111",
		HeadCommitSHA: "2222222222222222222222222222222222222222",
		HeadTreeSHA:   "3333333333333333333333333333333333333333",
		ChangedFiles:  files,
		Checks: []migrate.CheckResult{
			{
				Name:           "check`1|x\ny",
				Command:        "cmd `arg`\nnext",
				Passed:         false,
				Outcome:        model.OutcomeFailed,
				FailureCode:    model.FailureFindingUnresolved,
				EvidenceMethod: model.MethodDeterministicGitTree,
				Error:          strings.Repeat("日", 250),
				Findings:       findings,
			},
			{
				Name:           "check-multiline",
				Passed:         false,
				Outcome:        model.OutcomeFailed,
				FailureCode:    model.FailureFindingUnresolved,
				EvidenceMethod: model.MethodDeterministicGitTree,
				Output:         "FAIL a\n\tb\x1b[31m\n",
			},
		},
	}

	md := migrate.RenderVerifyStepMarkdown(rep)
	if !utf8.ValidString(md) {
		t.Fatalf("verify-step markdown produced invalid UTF-8 after truncation")
	}
	for _, want := range []string{
		"- Target: ``/repo/a`b\\nc``",
		"- ``dir/a`b|c\\nd.conf``",
		"- ... and 2 more file(s)",
		"| ``check`1\\|x\\ny`` | `failed` | `finding_unresolved` | `deterministic_git_tree` |",
		"- Command: ``cmd `arg`\\nnext``",
		`- Detail: FAIL a b\x1b[31m`,
		"- ... and 2 more finding(s)",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("verify-step markdown missing %q:\n%s", want, md)
		}
	}
}

func TestVerifyStepNonDefaultPolicyDiffLabelAndANSIEscaping(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@latis.sh")
	runGit("config", "commit.gpgsign", "false")

	sgPath := filepath.Join(dir, "sg.tf")
	if err := os.WriteFile(sgPath, []byte(`resource "aws_security_group" "api" {
  name = "api-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "sg.tf")
	runGit("commit", "-m", "base")

	runGit("checkout", "-b", "fix")
	if err := os.WriteFile(sgPath, []byte(`resource "aws_security_group" "api" {
  name = "api-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "sg.tf")
	runGit("commit", "-m", "restrict ingress")

	pol, err := policy.Default(string(policy.ProfileCNSA20))
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackHardening

	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		StepID:   "w1-harden-access",
		BaseRef:  "main",
		HeadRef:  "fix",
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep: %v", err)
	}
	if rep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected Verdict=passed (step-scoped verify-step cmd skipped natively), got %s: %+v", rep.Verdict, rep.Checks)
	}
	sawDiff := false
	for _, chk := range rep.Checks {
		if chk.Name == "latis-diff" {
			sawDiff = true
			if !strings.Contains(chk.Command, "--policy cnsa-2.0") {
				t.Fatalf("expected latis-diff command label to include --policy cnsa-2.0, got %q", chk.Command)
			}
		}
	}
	if !sawDiff {
		t.Fatalf("expected latis-diff check in report: %+v", rep.Checks)
	}

	rep.Repo = "/repo/\x1b[2Jspoof"
	md := migrate.RenderVerifyStepMarkdown(rep)
	if strings.ContainsRune(md, '\x1b') || !strings.Contains(md, `/repo/\x1b[2Jspoof`) {
		t.Fatalf("expected RenderVerifyStepMarkdown to visibly escape ESC, got:\n%s", md)
	}
}

func TestMigrateRenderMarkdownEscapesANSIAndNewlines(t *testing.T) {
	t.Parallel()
	rep := &migrate.Report{
		Repo:       "/repo/\x1b[2Jrepo\ninject",
		Policy:     string(policy.ProfileNSAHybrid2026),
		Pack:       model.PackPQC,
		BaseBranch: "main\x1b[31m",
		Runner:     "custom\x1b[0m",
		Summary:    migrate.ReportSummary{Total: 1, Failed: 1},
		Steps: []migrate.StepReport{
			{
				ID:            "w1-step\x1b[31m",
				Wave:          1,
				Branch:        "pqc/w1\x1b[31m",
				BaseBranch:    "main",
				Files:         []string{"nginx/\x1b[2Jsite.conf"},
				Status:        migrate.StatusFailed,
				PRURL:         "https://example.invalid/pr/1\x1b[32m\nFAKE",
				SkipReason:    "skip\x1b[33m\nline",
				PlateauReason: "plateau\x1b[35m\nline",
				Attempts: []migrate.AttemptTrace{
					{
						Attempt:            1,
						FailureFingerprint: "fp-\x1b[31m1",
						AgentError:         "agent stderr\x1b[2J\x1b[H\nStatus: 1 verified",
						FailureSummary:     "summary\x1b[31m\nfake",
						Checks: []migrate.CheckResult{
							{
								Name:   "diff-\x1b[31mcheck",
								Passed: false,
								Error:  "check err\x1b[31m\nspoof",
								Findings: []model.Finding{
									{
										Fingerprint: "latis-\x1b[31m1",
										RuleID:      policy.RuleTLSKEX,
										File:        "nginx/\x1b[31msite.conf",
										Line:        3,
										Message:     "weak curve\x1b[31m\nspoof",
										Remediation: "fix\x1b[32m\nnow",
									},
								},
							},
						},
					},
				},
			},
		},
	}

	md := migrate.RenderMarkdown(rep)
	if strings.ContainsRune(md, '\x1b') {
		t.Fatalf("RenderMarkdown emitted raw ESC byte:\n%s", md)
	}
	for _, want := range []string{
		`/repo/\x1b[2Jrepo\ninject`,
		`agent stderr\x1b[2J\x1b[H Status: 1 verified`,
		`check err\x1b[31m spoof`,
		`plateau\x1b[35m\nline`,
		`https://example.invalid/pr/1\x1b[32m\nFAKE`,
		`weak curve\x1b[31m spoof`,
	} {
		if !strings.Contains(md, want) {
			t.Errorf("RenderMarkdown missing escaped sequence %q:\n%s", want, md)
		}
	}
}

func TestRenderVerifyStepMarkdownReceiptContinuityResolvedAndAuditProvenance(t *testing.T) {
	t.Parallel()
	rep := &migrate.VerifyStepReport{
		SchemaVersion: migrate.VerifyStepSchemaVersion,
		Verdict:       model.VerifyVerdictPassed,
		ExecutionMode: "exec_enabled",
		Policy:        string(policy.ProfileNSAHybrid2026),
		Pack:          model.PackHardening,
		Repo:          "/repo/edge",
		StepID:        "w1-harden-waf",
		ReceiptID:     "sha256:" + strings.Repeat("a", 64),
		ReceiptPath:   "/tmp/out/w1.receipt.json",
		BaseRef:       "main",
		HeadRef:       "fix",
		BaseSHA:       strings.Repeat("1", 40),
		HeadCommitSHA: strings.Repeat("2", 40),
		HeadTreeSHA:   strings.Repeat("3", 40),
		ChangedFiles:  []string{"nginx.conf"},
		StepFindings: []receipt.FindingRef{
			{
				OccurrenceID:   "occ-abc123",
				Fingerprint:    "latis-1111222233334444",
				RuleID:         policy.RuleHardeningWAF,
				Severity:       model.SeverityError,
				Message:        "Missing limit_req on server block",
				File:           "nginx.conf",
				Line:           3,
				AuditStatus:    model.AuditConfirmed,
				EvidenceSource: model.EvidenceRuntime,
			},
		},
		Checks: []migrate.CheckResult{
			{
				Name:           "target-findings",
				Passed:         true,
				Outcome:        model.OutcomePassed,
				EvidenceMethod: model.MethodDeterministicGitTree,
			},
			{
				Name:           "latis-diff",
				Passed:         false,
				Outcome:        model.OutcomeFailed,
				FailureCode:    model.FailureDiffRegression,
				EvidenceMethod: model.MethodDeterministicGitTree,
				Findings: []model.Finding{
					{
						Fingerprint:       "latis-gate-9999",
						SourceFingerprint: "latis-src-5555",
						RuleID:            policy.RuleGateHardeningRegression,
						File:              "nginx.conf",
						Line:              7,
						Message:           "Rate limit removed",
						AuditStatus:       model.AuditNeedsValidation,
						EvidenceSource:    model.EvidenceStatic,
					},
				},
			},
		},
	}

	md := migrate.RenderVerifyStepMarkdown(rep)
	for _, want := range []string{
		"- Receipt: `/tmp/out/w1.receipt.json` (`sha256:" + strings.Repeat("a", 64) + "`)",
		"## Resolved findings",
		"- `LATIS-HARD-001` `nginx.conf:3` (`latis-1111222233334444`, occurrence `occ-abc123`): Missing limit_req on server block",
		"  - Audit: `confirmed` (`runtime`)",
		"    - Source finding: `latis-src-5555`",
		"    - Audit: `needs_validation` (`static`)",
		"Next: `latis receipt verify /tmp/out/w1.receipt.json --repo /repo/edge --replay --require-verified`",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("verify-step markdown missing %q:\n%s", want, md)
		}
	}

	// Environmental checks include --allow-exec in the receipt verify Next hint.
	rep.Checks = append(rep.Checks, migrate.CheckResult{
		Name:           "latis-verify-sshd",
		Passed:         true,
		Outcome:        model.OutcomePassed,
		EvidenceMethod: model.MethodWorkingDirCommand,
	})
	envMD := migrate.RenderVerifyStepMarkdown(rep)
	wantEnvNext := "Next: `latis receipt verify /tmp/out/w1.receipt.json --repo /repo/edge --replay --allow-exec --require-verified`"
	if !strings.Contains(envMD, wantEnvNext) {
		t.Errorf("verify-step markdown with environmental check missing %q:\n%s", wantEnvNext, envMD)
	}
}

func TestVerifyStepAgentPolicyCounterexampleAndMalformedBaseGuidance(t *testing.T) {
	t.Parallel()
	initRepo := func(t *testing.T, basePolicy, headPolicy string) string {
		t.Helper()
		dir := t.TempDir()
		runGit := func(args ...string) {
			t.Helper()
			cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
			cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, out)
			}
		}
		runGit("init", "-b", "main")
		runGit("config", "user.name", "Test")
		runGit("config", "user.email", "test@latis.sh")
		runGit("config", "commit.gpgsign", "false")
		polDir := filepath.Join(dir, ".latis")
		if err := os.MkdirAll(polDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(polDir, "agent-policy.json"), []byte(basePolicy), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit("add", ".latis/agent-policy.json")
		runGit("commit", "-m", "base policy")
		runGit("checkout", "-b", "head-branch")
		if err := os.WriteFile(filepath.Join(polDir, "agent-policy.json"), []byte(headPolicy), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit("add", ".latis/agent-policy.json")
		runGit("commit", "-m", "head policy")
		runGit("checkout", "main")
		return dir
	}

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackAgentSec

	t.Run("disproven_policy_renders_enforcement_and_structured_counterexample", func(t *testing.T) {
		t.Parallel()
		basePol := `{"schema":"latis-agent-policy/v1","read_only":false,"allowed_tools":["read_file","write_file"],"write_globs":["internal/**"],"max_file_bytes":4096,"max_tool_calls":16}`
		headPol := `{"schema":"latis-agent-policy/v1","read_only":false,"allowed_tools":["read_file","write_file"],"write_globs":["internal/**","secrets/**"],"max_file_bytes":4096,"max_tool_calls":16}`
		dir := initRepo(t, basePol, headPol)
		rcptPath := filepath.Join(t.TempDir(), "disproven.receipt.json")

		rep, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:    dir,
			Policy:      pol,
			BaseRef:     "main",
			HeadRef:     "head-branch",
			NoExec:      true,
			ReceiptPath: rcptPath,
		})
		if runErr != nil {
			t.Fatalf("RunVerifyStep: %v", runErr)
		}
		if rep.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("verdict = %q, want failed", rep.Verdict)
		}

		sawEval := false
		for _, chk := range rep.Checks {
			if chk.Name == "agent-policy-diff" {
				if chk.Enforcement != "evaluated" {
					t.Fatalf("agent-policy-diff Enforcement = %q, want evaluated", chk.Enforcement)
				}
				sawEval = true
			}
		}
		if !sawEval {
			t.Fatal("missing agent-policy-diff check")
		}

		rawRcpt, readErr := os.ReadFile(rcptPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		rcpt, parseErr := receipt.ParseReceipt(rawRcpt)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		if len(rcpt.Obligations) != 1 || rcpt.Obligations[0].Enforcement != "evaluated" {
			t.Fatalf("expected obligation enforcement=evaluated, got %+v", rcpt.Obligations)
		}

		md := migrate.RenderVerifyStepMarkdown(rep)
		for _, want := range []string{
			"  - Enforcement: `evaluated`",
			"  - Counterexample (`agent.policy.non_expansion`):",
			"    - Tool: `write_file`",
			"    - Path: `",
			"    - Input: `{\"approved\":true,\"bytes\":0,\"call_index\":1,\"path\":\"secrets/b\",\"tool\":\"write_file\"}`",
			"    - Result: `deny -> allow`",
			"    - Reproducible: `true`",
		} {
			if !strings.Contains(md, want) {
				t.Errorf("disproven agent-policy-diff markdown missing %q:\n%s", want, md)
			}
		}
	})

	t.Run("malformed_base_policy_repair_stays_review_required_with_manual_merge_guidance", func(t *testing.T) {
		t.Parallel()
		badBase := `{"schema":"latis-agent-policy/v1","bogus":1}`
		goodHead := `{"schema":"latis-agent-policy/v1","read_only":true,"allowed_tools":["read_file"],"max_file_bytes":4096,"max_tool_calls":16}`
		dir := initRepo(t, badBase, goodHead)

		rep, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: dir,
			Policy:   pol,
			BaseRef:  "main",
			HeadRef:  "head-branch",
			NoExec:   true,
		})
		if runErr != nil {
			t.Fatalf("RunVerifyStep malformed base: %v", runErr)
		}
		if rep.Verdict != model.VerifyVerdictReviewRequired {
			t.Fatalf("expected Verdict=review_required for malformed base repair, got %q (checks=%+v)", rep.Verdict, rep.Checks)
		}
		for _, chk := range rep.Checks {
			if chk.Name == "latis-diff" || chk.Name == "agent-policy-diff" {
				if chk.Outcome != model.OutcomeUnknown || chk.ReasonCode != model.ReasonIncompleteInputs {
					t.Fatalf("expected %s to be unknown/incomplete_inputs, got %+v", chk.Name, chk)
				}
			}
		}

		md := migrate.RenderVerifyStepMarkdown(rep)
		for _, want := range []string{
			"# Latis Step Verification: review_required",
			"human review and manual merge",
			"merge manually",
		} {
			if !strings.Contains(md, want) {
				t.Errorf("malformed-base markdown missing %q:\n%s", want, md)
			}
		}
		if strings.Contains(md, "Enforcement: `evaluated`") {
			t.Errorf("malformed-base review_required must not claim Enforcement: evaluated:\n%s", md)
		}
		if strings.Contains(md, "without `--no-exec`") {
			t.Errorf("malformed-base review_required should not mislead with --no-exec hint:\n%s", md)
		}
	})
}

func TestBuildStepBriefOmitsQuantumVulnerableOnNonPQCRulesAndNotesEnforcement(t *testing.T) {
	t.Parallel()
	step := plan.Step{
		ID:         "w1-agent-sec",
		Wave:       1,
		Scope:      plan.ScopeRepoAgentSec,
		Title:      "Harden coding-agent boundaries",
		Branch:     "agent-sec/w1",
		BaseBranch: "main",
		Files:      []string{".mcp.json", "nginx.conf"},
		Findings: []model.Finding{
			{
				Fingerprint: "latis-agent-1",
				RuleID:      policy.RuleAgentSecRemoteTransport,
				File:        ".mcp.json",
				Line:        2,
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Message:     "Unpinned npx server",
			},
			{
				Fingerprint: "latis-hard-1",
				RuleID:      policy.RuleHardeningWAF,
				File:        "nginx.conf",
				Line:        3,
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Message:     "Missing limit_req",
			},
		},
	}

	brief := migrate.BuildStepBrief(migrate.BriefInput{
		Step:              step,
		PolicyName:        string(policy.ProfileNSAHybrid2026),
		Pack:              model.PackAgentSec,
		PolicyEnforcement: "absent",
		Attempt:           1,
		MaxAttempts:       2,
	})
	if strings.Contains(brief, "quantum-vulnerable") {
		t.Fatalf("non-PQC brief must not mention quantum-vulnerable:\n%s", brief)
	}
	for _, want := range []string{
		"- Policy enforcement: `absent`",
		"- `.mcp.json:2` [LATIS-AGENT-001 / error] `latis-agent-1`: Unpinned npx server",
		"- `nginx.conf:3` [LATIS-HARD-001 / error] `latis-hard-1`: Missing limit_req",
	} {
		if !strings.Contains(brief, want) {
			t.Errorf("non-PQC brief missing %q:\n%s", want, brief)
		}
	}

	// PQC findings still retain quantum-vulnerable posture in PQC briefs.
	pqcStep := plan.Step{
		ID:         "w2-tls",
		Wave:       2,
		Scope:      plan.ScopeRepoKEX,
		Title:      "Upgrade TLS KEX",
		BaseBranch: "main",
		Branch:     "pqc/w2-tls",
		Files:      []string{"nginx.conf"},
		Findings: []model.Finding{{
			Fingerprint: "latis-pqc-1",
			RuleID:      policy.RuleTLSKEX,
			File:        "nginx.conf",
			Line:        5,
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Message:     "Classical TLS curve only",
		}},
	}
	pqcBrief := migrate.BuildStepBrief(migrate.BriefInput{
		Step:              pqcStep,
		PolicyName:        string(policy.ProfileNSAHybrid2026),
		Pack:              model.PackPQC,
		PolicyEnforcement: "declared",
	})
	if !strings.Contains(pqcBrief, "[LATIS-TLS-002 / error / quantum-vulnerable]") {
		t.Fatalf("PQC brief should preserve quantum-vulnerable posture:\n%s", pqcBrief)
	}
	if !strings.Contains(pqcBrief, "- Policy enforcement: `declared`") {
		t.Fatalf("PQC brief missing Policy enforcement header:\n%s", pqcBrief)
	}
}

func TestVerifyStepPassiveSSHDCommandsAndRetryHintPreserveOptions(t *testing.T) {
	t.Parallel()
	pol := defaultPolicy(t)
	pol.Pack = model.PackPQC
	dir := initGitRepo(t, map[string]string{
		"ssh/sshd_config":     "KexAlgorithms curve25519-sha256\n",
		"ssh/alt sshd_config": "KexAlgorithms curve25519-sha256\n",
	})
	commitFile(t, dir, "fix", "ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256\n", "upgrade kex")
	commitFile(t, dir, "fix", "ssh/alt sshd_config", "KexAlgorithms mlkem768x25519-sha256\n", "upgrade alt kex")
	mustGit(t, dir, "checkout", "main")

	planPath := filepath.Join(t.TempDir(), "plan.json")
	raw, err := json.Marshal(plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackPQC,
		Steps: []plan.Step{{
			ID: "w2-ssh-kex", Wave: 2, Scope: plan.ScopeRepoKEX, BaseBranch: "main", Branch: "fix",
			Files:      []string{"ssh/sshd_config", "ssh/alt sshd_config"},
			Rules:      []model.RuleID{policy.RuleSSHKEX},
			VerifyCmds: []string{"latis verify --sshd-config ssh/sshd_config"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if wErr := os.WriteFile(planPath, raw, 0o600); wErr != nil {
		t.Fatal(wErr)
	}

	t.Run("plan_bound_step", func(t *testing.T) {
		t.Parallel()
		rcptPath := filepath.Join(t.TempDir(), "step.receipt.json")
		// StepID is omitted: a single-step plan selects its step, and the hint must name it.
		rep, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: dir, Policy: pol, PlanPath: planPath, HeadRef: "fix",
			NoExec: true, SSHDSemanticDiff: true, ReceiptPath: rcptPath,
		})
		if runErr != nil {
			t.Fatal(runErr)
		}
		commands := map[string]bool{}
		for _, chk := range rep.Checks {
			if strings.Contains(chk.Command, "sshd -T") {
				t.Errorf("passive check %s advertises bare sshd -T: %q", chk.Name, chk.Command)
			}
			commands[chk.Command] = true
		}
		for _, want := range []string{
			"latis verify --sshd-config ssh/sshd_config",
			"latis verify --sshd-config 'ssh/alt sshd_config'",
		} {
			if !commands[want] {
				t.Errorf("missing passive command %q in %+v", want, rep.Checks)
			}
		}
		want := "latis verify-step " + dir + " --plan " + planPath +
			" --step w2-ssh-kex --base main --head fix --sshd-semantic-diff --receipt " + rcptPath
		if rep.RetryCommand != want {
			t.Errorf("RetryCommand = %q, want %q", rep.RetryCommand, want)
		}
		if md := migrate.RenderVerifyStepMarkdown(rep); !strings.Contains(md, "`"+want+"`") {
			t.Errorf("markdown missing retry command %q:\n%s", want, md)
		}
	})

	t.Run("ad_hoc_change_keeps_policy_pack_and_scope", func(t *testing.T) {
		t.Parallel()
		cnsa, polErr := policy.Default(string(policy.ProfileCNSA20))
		if polErr != nil {
			t.Fatal(polErr)
		}
		cnsa.Pack = model.PackAll
		rep, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: dir, Policy: cnsa, BaseRef: "main", HeadRef: "fix", NoExec: true,
			Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX},
		})
		if runErr != nil {
			t.Fatal(runErr)
		}
		want := "latis verify-step " + dir + " --base main --head fix --policy cnsa-2.0 --pack all --targets ssh/ --rules " + string(policy.RuleSSHKEX)
		if rep.RetryCommand != want {
			t.Errorf("RetryCommand = %q, want %q", rep.RetryCommand, want)
		}
	})
}

func TestMigrateRenderMarkdownShowsFailedCommandAndOutputTail(t *testing.T) {
	t.Parallel()
	md := migrate.RenderMarkdown(&migrate.Report{
		Steps: []migrate.StepReport{{
			ID: "w2-tls-go", Status: migrate.StatusPlateau,
			Attempts: []migrate.AttemptTrace{{
				Attempt: 1,
				Checks: []migrate.CheckResult{
					{Name: "passing", Command: "go vet ./...", Passed: true, Output: "quiet"},
					{
						Name: "build-test", Command: "go test ./...", Error: "exit status 1",
						Output: "line-1\nline-2\nline-3\n\nline-4\n\x1b[31mline-5\x1b[0m\nline-6 " + strings.Repeat("x", 400) + "\nFAIL\n",
					},
				},
			}},
		}},
	})
	for _, want := range []string{
		"  - `build-test`: exit status 1\n    - Command: `go test ./...`\n    - Output (last lines):\n      - `line-3`\n      - `line-4`\n",
		"      - `FAIL`\n",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("migrate markdown missing %q:\n%s", want, md)
		}
	}
	for _, reject := range []string{"line-2", "\x1b", strings.Repeat("x", 201), "go vet"} {
		if strings.Contains(md, reject) {
			t.Errorf("migrate markdown must not contain %q:\n%s", reject, md)
		}
	}
}

func TestRenderVerifyStepMarkdownStructuredCounterexampleInput(t *testing.T) {
	t.Parallel()

	rep := &migrate.VerifyStepReport{
		Verdict: model.VerifyVerdictFailed,
		Checks: []migrate.CheckResult{
			{
				Name:           "policy-diff",
				Passed:         false,
				Outcome:        model.OutcomeDisproven,
				FailureCode:    model.FailureDiffRegression,
				ReasonCode:     model.ReasonCounterexampleFound,
				EvidenceMethod: model.MethodSymbolicContainment,
				Counterexample: &model.Counterexample{
					ObligationID:            "policydiff.containment",
					Summary:                 "head allows root",
					BaseResult:              "deny",
					HeadResult:              "allow",
					ReproducibleInEvaluator: true,
					Input: map[string]any{
						"input": map[string]any{
							"user": "root",
							"role": "guest",
						},
					},
				},
			},
			{
				Name:           "policy-diff-large",
				Passed:         false,
				Outcome:        model.OutcomeDisproven,
				FailureCode:    model.FailureDiffRegression,
				ReasonCode:     model.ReasonCounterexampleFound,
				EvidenceMethod: model.MethodSymbolicContainment,
				Counterexample: &model.Counterexample{
					ObligationID:            "policydiff.containment",
					Summary:                 "large input",
					BaseResult:              "deny",
					HeadResult:              "not_denied",
					ReproducibleInEvaluator: true,
					Input: map[string]any{
						"a_val": "<missing>",
						"z_val": strings.Repeat("v", model.MaxCounterexampleInputJSONBytes+64),
					},
				},
			},
		},
	}

	md := migrate.RenderVerifyStepMarkdown(rep)
	for _, want := range []string{
		"    - Input: `{\"input\":{\"role\":\"guest\",\"user\":\"root\"}}`",
		"    - Input: `{\"a_val\":\"<missing>\",\"z_val\":\"",
		"...`",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("verify-step markdown missing %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, `\u003c`) {
		t.Errorf("verify-step markdown unexpectedly HTML-escaped JSON:\n%s", md)
	}
	if strings.Contains(md, strings.Repeat("v", model.MaxCounterexampleInputJSONBytes+1)) {
		t.Errorf("verify-step markdown did not bound oversized counterexample JSON:\n%s", md)
	}

	toolPathOnly := &migrate.VerifyStepReport{
		Verdict: model.VerifyVerdictFailed,
		Checks: []migrate.CheckResult{
			{
				Name:           "agent-policy-diff",
				Passed:         false,
				Outcome:        model.OutcomeDisproven,
				FailureCode:    model.FailureDiffRegression,
				ReasonCode:     model.ReasonCounterexampleFound,
				EvidenceMethod: model.MethodSymbolicContainment,
				Counterexample: &model.Counterexample{
					ObligationID:            "agent.policy.non_expansion",
					Summary:                 "tool path only",
					BaseResult:              "deny",
					HeadResult:              "allow",
					ReproducibleInEvaluator: true,
					Input: map[string]any{
						"tool": "write_file",
						"path": "secrets/a",
					},
				},
			},
		},
	}
	tpMD := migrate.RenderVerifyStepMarkdown(toolPathOnly)
	if strings.Contains(tpMD, "    - Input:") {
		t.Errorf("tool/path-only counterexample must not emit Input JSON:\n%s", tpMD)
	}
}
