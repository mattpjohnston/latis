package migrate_test

import (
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
				Command:        "sshd -T -f ssh/sshd_config",
				Passed:         false,
				Outcome:        model.OutcomeUnknown,
				ReasonCode:     model.ReasonExecDisabled,
				EvidenceMethod: model.MethodWorkingDirCommand,
				Output:         "skipped in passive mode",
			},
			{
				Name:           "sshd-effective-config",
				Command:        "sshd -T -f ssh/sshd_config.pqc",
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
		"- Head: `HEAD` (`4c8def9a00000000000000000000000000000002`, tree `9f8e7d6c00000000000000000000000000000003`)",
		"`ssh/sshd_config`",
		"`ssh/sshd_config.pqc`",
		"| `scope-check` | `passed` | - | `deterministic_git_tree` |",
		"## Check details",
		"Command: `sshd -T -f ssh/sshd_config`",
		"Command: `sshd -T -f ssh/sshd_config.pqc`",
		"re-run `latis verify-step` without `--no-exec`",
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
