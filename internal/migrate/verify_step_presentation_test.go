package migrate_test

import (
	"fmt"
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
		},
	}

	md := migrate.RenderVerifyStepMarkdown(rep)
	if !utf8.ValidString(md) {
		t.Fatalf("verify-step markdown produced invalid UTF-8 after truncation")
	}
	for _, want := range []string{
		"- Target: ``/repo/a`b c``",
		"- ``dir/a`b|c d.conf``",
		"- ... and 2 more file(s)",
		"| ``check`1\\|x y`` | `failed` | `finding_unresolved` | `deterministic_git_tree` |",
		"- Command: ``cmd `arg` next``",
		"- ... and 2 more finding(s)",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("verify-step markdown missing %q:\n%s", want, md)
		}
	}
}
