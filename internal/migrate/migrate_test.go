package migrate_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
)

type funcRunner struct {
	name string
	fn   func(ctx context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error)
}

func (f funcRunner) Name() string { return f.name }
func (f funcRunner) Run(ctx context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
	return f.fn(ctx, req)
}

func initGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o750); err != nil {
		t.Fatal(err)
	}
	for rel, content := range files {
		writeRepoFile(t, repo, rel, content)
	}
	mustGit(t, repo, "init", "-b", "main")
	mustGit(t, repo, "config", "user.name", "Latis Test")
	mustGit(t, repo, "config", "user.email", "test@latis.invalid")
	mustGit(t, repo, "config", "commit.gpgsign", "false")
	mustGit(t, repo, "add", ".")
	mustGit(t, repo, "commit", "-m", "initial commit")
	return repo
}

func writeRepoFile(t *testing.T, repo, rel, content string) {
	t.Helper()
	full := filepath.Join(repo, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustGit(t *testing.T, repo string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", repo}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func defaultPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	return pol
}

func TestMigrateStackedBranchesWave1ToWave2(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		"deploy/Dockerfile.legacy": "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n",
		"nginx/nginx-pqc.conf":     "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
		"nginx/legacy.conf":        "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})

	runner := funcRunner{
		name: "fake-stacked",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			switch req.Step.ID {
			case "w1-runtime-floors":
				writeRepoFile(t, req.RepoRoot, "deploy/Dockerfile.legacy", "FROM alpine:3.22\nRUN apk add openssl=3.5.0-r0\n")
				return migrate.AgentResponse{Output: "upgraded Dockerfile to OpenSSL 3.5"}, nil
			case "w2-tls-proxy":
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "upgraded nginx/legacy.conf"}, nil
			default:
				t.Fatalf("unexpected step %s", req.Step.ID)
				return migrate.AgentResponse{}, nil
			}
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		MaxRetries: 2,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if rep.HasFailures() {
		t.Fatalf("expected zero failures, got %+v", rep.Summary)
	}
	if rep.Summary.Verified != 2 || len(rep.Steps) != 2 {
		t.Fatalf("expected 2 verified steps, got summary=%+v", rep.Summary)
	}

	mainSHA := mustGit(t, repo, "rev-parse", "main")
	w1SHA := mustGit(t, repo, "rev-parse", "pqc/w1-runtime-floors")
	w1Parent := mustGit(t, repo, "rev-parse", "pqc/w1-runtime-floors^")
	w2Parent := mustGit(t, repo, "rev-parse", "pqc/w2-tls-proxy^")

	if w1Parent != mainSHA {
		t.Fatalf("pqc/w1-runtime-floors parent = %s, want main (%s)", w1Parent, mainSHA)
	}
	if w2Parent != w1SHA {
		t.Fatalf("pqc/w2-tls-proxy parent = %s, want pqc/w1-runtime-floors (%s)", w2Parent, w1SHA)
	}
	if cur := mustGit(t, repo, "symbolic-ref", "--short", "HEAD"); cur != "main" {
		t.Fatalf("expected checkout restored to main, got %q", cur)
	}
}

func TestMigrateRetrySelfRepairAfterFailedGate(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})

	var sawPriorTrace bool
	runner := funcRunner{
		name: "fake-repair",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			if req.Attempt == 1 {
				// Partial fix: updates TLS version, leaves classical curve so target-findings fails.
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve prime256v1;\n}\n")
				return migrate.AgentResponse{Output: "partial fix"}, nil
			}
			if strings.Contains(req.Prompt, "Prior attempt deterministic failure trace") && strings.Contains(req.Prompt, "LATIS-TLS-002") {
				sawPriorTrace = true
			}
			writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
			return migrate.AgentResponse{Output: "complete fix"}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		MaxRetries: 2,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if !sawPriorTrace {
		t.Fatal("expected attempt 2 prompt to include deterministic failure trace from attempt 1")
	}
	if rep.Summary.Verified != 1 || len(rep.Steps) != 1 {
		t.Fatalf("expected 1 verified step, got %+v", rep.Summary)
	}
	step := rep.Steps[0]
	if !step.Verified || step.Status != migrate.StatusVerified {
		t.Fatalf("expected verified step, got %+v", step)
	}
	if len(step.Attempts) != 2 || step.Attempts[0].Passed || !step.Attempts[1].Passed {
		t.Fatalf("expected attempt 1 fail + attempt 2 pass, got %+v", step.Attempts)
	}
}

func TestMigrateEarlyPlateauAbortOnRepeatedFingerprint(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		"deploy/Dockerfile.legacy": "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n",
		"nginx/legacy.conf":        "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})

	var calls int
	runner := funcRunner{
		name: "fake-stuck",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			calls++
			// Leaves finding unresolved identically across consecutive attempts.
			writeRepoFile(t, req.RepoRoot, "deploy/Dockerfile.legacy", "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n# comment\n")
			return migrate.AgentResponse{Output: "attempt ran at 19:01:0" + string(rune('0'+calls))}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		MaxRetries: 3, // Allows up to 4 attempts; plateau must abort early at attempt 2!
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if !rep.HasFailures() {
		t.Fatal("expected report to report failures on plateau")
	}
	if calls != 2 {
		t.Fatalf("expected early plateau abort at 2 attempts (before max-retries=3), got %d calls", calls)
	}

	w1 := rep.Steps[0]
	if w1.Status != migrate.StatusPlateau || !w1.Plateaued || w1.Verified {
		t.Fatalf("expected w1 plateaued and never verified, got %+v", w1)
	}
	if len(w1.Attempts) != 2 || w1.Attempts[0].FailureFingerprint == "" || w1.Attempts[0].FailureFingerprint != w1.Attempts[1].FailureFingerprint {
		t.Fatalf("expected matching failure fingerprints across attempts 1 and 2, got %+v", w1.Attempts)
	}

	// Wave 2 depends on Wave 1 and must be skipped.
	if len(rep.Steps) < 2 || rep.Steps[1].Status != migrate.StatusSkipped || rep.Steps[1].Verified {
		t.Fatalf("expected dependent step skipped, got %+v", rep.Steps)
	}
}

func TestMigrateExhaustsMaxRetriesOnDistinctFailures(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})

	runner := funcRunner{
		name: "fake-churning",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			switch req.Attempt {
			case 1:
				// Still fails TLSv1.2 + prime256v1.
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve secp384r1;\n}\n")
			case 2:
				// Fixes protocol, still classical curve.
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve prime256v1;\n}\n")
			default:
				// Introduces masking exemption on final attempt.
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve prime256v1; # pqc-exempt: fake\n}\n")
			}
			return migrate.AgentResponse{Output: "churn"}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		MaxRetries: 2, // 1 initial + 2 retries = 3 attempts
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Summary.Plateau != 1 {
		t.Fatalf("expected plateau after exhausting retries, got %+v", rep.Summary)
	}
	if len(rep.Steps[0].Attempts) != 3 {
		t.Fatalf("expected 3 attempts, got %d", len(rep.Steps[0].Attempts))
	}
	if !strings.Contains(rep.Steps[0].PlateauReason, "exhausted max retries") {
		t.Fatalf("unexpected plateau reason: %q", rep.Steps[0].PlateauReason)
	}
}

func TestMigrateRejectsMaskingExemptions(t *testing.T) {
	t.Run("inline_pqc_exempt_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "mask-inline",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf",
					"server {\n  ssl_protocols TLSv1.2; # pqc-exempt: hide failure\n  ssl_ecdh_curve prime256v1; # pqc-exempt: hide failure\n}\n")
				return migrate.AgentResponse{Output: "masked"}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("expected masking exemption rejected, got %+v", rep.Steps[0])
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "masking exemptions are rejected") {
			t.Fatalf("expected masking rejection in failure summary, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
	})

	t.Run("feedback_ledger_waiver_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "mask-ledger",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				writeRepoFile(t, req.RepoRoot, ".latis/feedback.json", `{"version":"1","entries":[]}`)
				return migrate.AgentResponse{Output: "wrote feedback"}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("expected .latis/feedback.json modification rejected, got %+v", rep.Steps[0])
		}
	})
}

func TestMigrateOpenPRsOnlyOnVerifiedSteps(t *testing.T) {
	t.Run("opens_pr_on_verified_step", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		ghBinDir := t.TempDir()
		ghLog := filepath.Join(t.TempDir(), "gh.log")
		writeFakeExecutable(t, ghBinDir, "gh",
			"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'https://github.com/example/repo/pull/42'\n")
		t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))

		runner := funcRunner{
			name: "fix-ok",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 1,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if rep.Summary.PRsOpened != 1 || rep.Steps[0].PRURL != "https://github.com/example/repo/pull/42" {
			t.Fatalf("expected 1 PR opened, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		logged, err := os.ReadFile(ghLog)
		if err != nil {
			t.Fatalf("read gh.log: %v", err)
		}
		if !strings.Contains(string(logged), "pr create --base main --head pqc/w2-tls-proxy") {
			t.Fatalf("unexpected gh invocation: %s", string(logged))
		}
	})

	t.Run("never_calls_gh_on_failed_step", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		ghBinDir := t.TempDir()
		ghLog := filepath.Join(t.TempDir(), "gh-never.log")
		writeFakeExecutable(t, ghBinDir, "gh",
			"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'SHOULD_NOT_RUN'\nexit 1\n")
		t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))

		runner := funcRunner{
			name: "always-fails",
			fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
				return migrate.AgentResponse{Output: "no changes"}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 1,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.PRsOpened != 0 || rep.Steps[0].PRURL != "" {
			t.Fatalf("expected no PRs opened for failed step, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if _, statErr := os.Stat(ghLog); !os.IsNotExist(statErr) {
			t.Fatalf("gh must never be invoked for unverified steps, but %s exists", ghLog)
		}
	})
}

func TestMigratePromptLayeringAndFactualBrief(t *testing.T) {
	repo := t.TempDir()
	writeRepoFile(t, repo, "nginx/nginx-pqc.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	writeRepoFile(t, repo, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	writeRepoFile(t, repo, ".latis/prompts/remediate.md", "REPO-LAYER-INSTRUCTION: preserve nginx upstream blocks.")

	explicitPrompt := filepath.Join(t.TempDir(), "custom-prompt.md")
	if err := os.WriteFile(explicitPrompt, []byte("FILE-LAYER-INSTRUCTION: keep minimal diffs."), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		DryRun:     true,
		MaxRetries: 2,
		PromptFile: explicitPrompt,
	})
	if err != nil {
		t.Fatalf("migrate.Run dry-run: %v", err)
	}
	if len(rep.Steps) != 1 || rep.Steps[0].Status != migrate.StatusDryRun {
		t.Fatalf("expected 1 dry-run step, got %+v", rep.Steps)
	}

	brief := rep.Steps[0].PromptPreview
	factsIdx := strings.Index(brief, "## 1. Hard observed findings")
	controlIdx := strings.Index(brief, "nginx/nginx-pqc.conf")
	skillIdx := strings.Index(brief, "## 6. Embedded remediation skill")
	repoIdx := strings.Index(brief, "REPO-LAYER-INSTRUCTION")
	fileIdx := strings.Index(brief, "FILE-LAYER-INSTRUCTION")

	if factsIdx < 0 || controlIdx < 0 || skillIdx < 0 || repoIdx < 0 || fileIdx < 0 {
		t.Fatalf("brief missing expected sections:\n%s", brief)
	}
	if factsIdx >= controlIdx || controlIdx >= skillIdx || skillIdx >= repoIdx || repoIdx >= fileIdx {
		t.Fatalf("expected factual-tier -> control-case -> skill -> repo prompt -> file prompt ordering")
	}

	// Missing --prompt-file must fail at the boundary.
	if _, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		DryRun:     true,
		PromptFile: filepath.Join(t.TempDir(), "missing.md"),
	}); err == nil {
		t.Fatal("expected error for missing --prompt-file")
	}
}

func TestMigrateFiltersWaveStepTargetsAndCustomPlan(t *testing.T) {
	repo := t.TempDir()
	writeRepoFile(t, repo, "deploy/Dockerfile.legacy", "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n")
	writeRepoFile(t, repo, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	writeRepoFile(t, repo, "ssh/sshd_config", "KexAlgorithms curve25519-sha256\n")

	pol := defaultPolicy(t)

	t.Run("wave_filter", func(t *testing.T) {
		rep, err := migrate.Run(t.Context(), migrate.Options{RepoRoot: repo, Policy: pol, DryRun: true, Wave: 2})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Steps) != 2 {
			t.Fatalf("expected 2 wave-2 steps, got %d", len(rep.Steps))
		}
		for _, s := range rep.Steps {
			if s.Wave != 2 {
				t.Fatalf("unexpected wave %d in step %s", s.Wave, s.ID)
			}
		}
	})

	t.Run("step_filter", func(t *testing.T) {
		rep, err := migrate.Run(t.Context(), migrate.Options{RepoRoot: repo, Policy: pol, DryRun: true, StepID: "w2-ssh-kex"})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Steps) != 1 || rep.Steps[0].ID != "w2-ssh-kex" {
			t.Fatalf("expected only w2-ssh-kex, got %+v", rep.Steps)
		}
	})

	t.Run("targets_filter", func(t *testing.T) {
		rep, err := migrate.Run(t.Context(), migrate.Options{RepoRoot: repo, Policy: pol, DryRun: true, Targets: []string{"nginx/"}})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Steps) != 1 || rep.Steps[0].ID != "w2-tls-proxy" {
			t.Fatalf("expected only w2-tls-proxy for targets=nginx/, got %+v", rep.Steps)
		}
	})

	t.Run("custom_plan_json", func(t *testing.T) {
		custom := plan.Plan{
			Repo:       repo,
			Policy:     string(pol.Profile),
			BaseBranch: "main",
			Steps: []plan.Step{
				{
					ID:    "custom-nginx",
					Wave:  2,
					Scope: plan.ScopeRepoKEX,
					Title: "Custom nginx step",
					Files: []string{"nginx/legacy.conf"},
				},
			},
		}
		raw, err := json.Marshal(custom)
		if err != nil {
			t.Fatal(err)
		}
		planPath := filepath.Join(t.TempDir(), "plan.json")
		if writeErr := os.WriteFile(planPath, raw, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{RepoRoot: repo, Policy: pol, DryRun: true, PlanPath: planPath})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Steps) != 1 || rep.Steps[0].Branch != "pqc/w2-custom-nginx" || rep.Steps[0].BaseBranch != "main" {
			t.Fatalf("expected default pqc/w2-* branch on custom plan step, got %+v", rep.Steps)
		}
	})

	t.Run("unknown_step_errors", func(t *testing.T) {
		if _, err := migrate.Run(t.Context(), migrate.Options{RepoRoot: repo, Policy: pol, DryRun: true, StepID: "does-not-exist"}); err == nil {
			t.Fatal("expected error for unknown --step")
		}
	})
}

func TestMigrateInstallGate(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		"nginx/pqc.conf": "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
	})

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:    repo,
		Policy:      defaultPolicy(t),
		BaseBranch:  "main",
		InstallGate: true,
	})
	if err != nil {
		t.Fatalf("migrate.Run --install-gate: %v", err)
	}
	if rep.InstallGateBranch != "pqc/install-gate" || len(rep.InstallGateFiles) == 0 {
		t.Fatalf("expected install gate files on pqc/install-gate, got branch=%q files=%v", rep.InstallGateBranch, rep.InstallGateFiles)
	}
	content := mustGit(t, repo, "show", "pqc/install-gate:.github/workflows/latis-pqc-gate.yml")
	if !strings.Contains(content, "latis") {
		t.Fatalf("expected latis workflow content, got:\n%s", content)
	}
}

func TestMigrateEndToEndWithBYOKServer(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})

	var turns atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if turns.Add(1) == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{
					map[string]any{
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{
								map[string]any{
									"id":   "c1",
									"type": "function",
									"function": map[string]any{
										"name":      "write_file",
										"arguments": `{"path":"nginx/legacy.conf","content":"server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n"}`,
									},
								},
							},
						},
					},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{
				map[string]any{
					"message": map[string]any{
						"role":    "assistant",
						"content": "Upgraded nginx/legacy.conf via BYOK.",
					},
				},
			},
		})
	}))
	defer srv.Close()

	t.Setenv("OPENAI_API_KEY", "dummy-byok-key")
	t.Setenv("LATIS_LLM_BASE_URL", srv.URL)
	t.Setenv("LATIS_LLM_MODEL", "dummy-model")

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		MaxRetries: 1,
		Agent:      "byok",
		LookPath:   func(string) (string, error) { return "", os.ErrNotExist },
	})
	if err != nil {
		t.Fatalf("end-to-end BYOK migrate.Run: %v", err)
	}
	if rep.Runner != "byok-openai" || rep.Summary.Verified != 1 || rep.HasFailures() {
		t.Fatalf("expected verified BYOK migration, got runner=%q summary=%+v", rep.Runner, rep.Summary)
	}
}

func TestMigrateWaveAbortSkipsRemainingWaveSteps(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		"ssh/sshd_config":   "KexAlgorithms curve25519-sha256\n",
	})

	var stepsInvoked []string
	runner := funcRunner{
		name: "fail-first-wave2",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			stepsInvoked = append(stepsInvoked, req.Step.ID)
			return migrate.AgentResponse{Output: "did nothing"}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		MaxRetries: 2,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if len(rep.Steps) != 2 {
		t.Fatalf("expected 2 wave-2 steps, got %d", len(rep.Steps))
	}
	if rep.Steps[0].ID != "w2-tls-proxy" || rep.Steps[0].Status != migrate.StatusPlateau {
		t.Fatalf("expected w2-tls-proxy plateau, got %+v", rep.Steps[0])
	}
	if rep.Steps[1].ID != "w2-ssh-kex" || rep.Steps[1].Status != migrate.StatusSkipped || !strings.Contains(rep.Steps[1].SkipReason, "wave 2 aborted") {
		t.Fatalf("expected w2-ssh-kex skipped due to wave 2 abort, got %+v", rep.Steps[1])
	}
	for _, id := range stepsInvoked {
		if id == "w2-ssh-kex" {
			t.Fatalf("runner must not be called for w2-ssh-kex after wave 2 aborted")
		}
	}
}

func TestMigrateGoStepRunsBuildTestAndLoopbackVerify(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		"go.mod": "module example.com/pqcapp\n\ngo 1.24\n",
		"server.go": `package pqcapp

import "crypto/tls"

func ServerTLS() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
}
`,
		"server_test.go": `package pqcapp

import (
	"crypto/tls"
	"testing"
)

func TestServerTLS(t *testing.T) {
	cfg := ServerTLS()
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %#x, want TLS 1.3", cfg.MinVersion)
	}
}
`,
	})

	runner := funcRunner{
		name: "go-fixer",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			if req.Attempt == 1 {
				// Introduce a compile error on attempt 1 to prove real `go build`/`go test` runs and catches it.
				writeRepoFile(t, req.RepoRoot, "server.go", "package pqcapp\nfunc ServerTLS() { broken_syntax\n")
				return migrate.AgentResponse{Output: "broken edit"}, nil
			}
			writeRepoFile(t, req.RepoRoot, "server.go", `package pqcapp

import "crypto/tls"

func ServerTLS() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
}
`)
			return migrate.AgentResponse{Output: "fixed Go TLS config"}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		MaxRetries: 2,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if rep.HasFailures() || rep.Summary.Verified != 1 {
		t.Fatalf("expected verified w2-tls-go step, got %+v", rep.Summary)
	}
	step := rep.Steps[0]
	if len(step.Attempts) != 2 || step.Attempts[0].Passed || !step.Attempts[1].Passed {
		t.Fatalf("expected build fail on attempt 1 and pass on attempt 2, got %+v", step.Attempts)
	}
	var sawBuild, sawLoopback bool
	for _, chk := range step.Attempts[1].Checks {
		if chk.Name == "build-test" && chk.Passed {
			sawBuild = true
		}
		if chk.Name == "latis-verify-loopback" && chk.Passed {
			sawLoopback = true
		}
	}
	if !sawBuild || !sawLoopback {
		t.Fatalf("expected build-test and latis-verify-loopback checks passed, got %+v", step.Attempts[1].Checks)
	}
}
