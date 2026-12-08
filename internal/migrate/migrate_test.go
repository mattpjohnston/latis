package migrate_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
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

	t.Run("never_calls_gh_on_dry_run_steps", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		ghBinDir := t.TempDir()
		ghLog := filepath.Join(t.TempDir(), "gh-dryrun.log")
		writeFakeExecutable(t, ghBinDir, "gh",
			"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'SHOULD_NOT_RUN'\nexit 1\n")
		t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			DryRun:     true,
			OpenPRs:    true,
		})
		if err != nil {
			t.Fatalf("migrate.Run dry-run: %v", err)
		}
		if rep.Summary.DryRun != 1 || rep.Summary.PRsOpened != 0 {
			t.Fatalf("expected 1 dry-run and 0 PRs, got %+v", rep.Summary)
		}
		if _, statErr := os.Stat(ghLog); !os.IsNotExist(statErr) {
			t.Fatalf("gh must never be invoked on dry-run steps, but %s exists", ghLog)
		}
	})

	t.Run("never_calls_gh_on_skipped_steps", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/pqc.conf": "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
		})
		ghBinDir := t.TempDir()
		ghLog := filepath.Join(t.TempDir(), "gh-skip.log")
		writeFakeExecutable(t, ghBinDir, "gh",
			"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'SHOULD_NOT_RUN'\nexit 1\n")
		t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))

		custom := plan.Plan{
			Repo:       repo,
			Policy:     string(defaultPolicy(t).Profile),
			BaseBranch: "main",
			Steps: []plan.Step{
				{
					ID:    "w2-live-tls",
					Wave:  2,
					Scope: plan.ScopeLiveInfra,
					Title: "Live TLS rollout",
					Files: []string{"tls://api.example.com:443"},
				},
			},
		}
		raw, err := json.Marshal(custom)
		if err != nil {
			t.Fatal(err)
		}
		planPath := filepath.Join(t.TempDir(), "live-plan.json")
		if writeErr := os.WriteFile(planPath, raw, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			PlanPath:   planPath,
			OpenPRs:    true,
		})
		if err != nil {
			t.Fatalf("migrate.Run live-skip: %v", err)
		}
		if rep.Summary.Skipped != 1 || rep.Summary.PRsOpened != 0 {
			t.Fatalf("expected 1 skipped step and 0 PRs, got %+v", rep.Summary)
		}
		if _, statErr := os.Stat(ghLog); !os.IsNotExist(statErr) {
			t.Fatalf("gh must never be invoked on skipped steps, but %s exists", ghLog)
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
	skillIdx := strings.Index(brief, "## 5. Embedded remediation skill")
	repoIdx := strings.Index(brief, "## 6. Repository prompt override")
	fileIdx := strings.Index(brief, "## 7. Explicit prompt override")

	if factsIdx < 0 || controlIdx < 0 || skillIdx < 0 || repoIdx < 0 || fileIdx < 0 {
		t.Fatalf("brief missing expected contiguous sections:\n%s", brief)
	}
	if !strings.Contains(brief, "REPO-LAYER-INSTRUCTION") || !strings.Contains(brief, "FILE-LAYER-INSTRUCTION") {
		t.Fatalf("brief missing override contents:\n%s", brief)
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

func TestMigrateAdversarialMaliciousFilenameNoShellInjection(t *testing.T) {
	sentinel := filepath.Join(t.TempDir(), "PWNED")
	cases := []struct {
		name string
		dir  string
	}{
		{name: "semicolon_and_comment", dir: "x; touch " + sentinel + "; #"},
		{name: "command_substitution", dir: "x$(touch " + sentinel + ")y"},
		{name: "backtick_injection", dir: "x`touch " + sentinel + "`y"},
		{name: "spaces_in_dir", dir: "dir with spaces"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			goModRel := tc.dir + "/go.mod"
			goSrcRel := tc.dir + "/app.go"
			repo := initGitRepo(t, map[string]string{
				goModRel: "module example.com/crafted\n\ngo 1.22\n",
				goSrcRel: "package crafted\n\nfunc OK() int { return 1 }\n",
			})

			runner := funcRunner{
				name: "fix-gomod",
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					writeRepoFile(t, req.RepoRoot, goModRel, "module example.com/crafted\n\ngo 1.24\n")
					return migrate.AgentResponse{Output: "upgraded go.mod"}, nil
				},
			}

			rep, err := migrate.Run(t.Context(), migrate.Options{
				RepoRoot:   repo,
				Policy:     defaultPolicy(t),
				BaseBranch: "main",
				StepID:     "w1-runtime-floors",
				MaxRetries: 0,
				Runner:     runner,
			})
			if err != nil {
				t.Fatalf("migrate.Run: %v", err)
			}
			if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
				t.Fatalf("shell injection succeeded: sentinel %s was created!", sentinel)
			}
			if rep.HasFailures() || rep.Summary.Verified != 1 {
				t.Fatalf("expected real go build to pass safely in %q, got %+v", tc.dir, rep.Steps)
			}
		})
	}
}

func TestMigrateAdversarialRejectsTargetDeletionBlankingAndSymlink(t *testing.T) {
	baseFiles := map[string]string{
		"nginx/nginx-pqc.conf": "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
		"nginx/legacy.conf":    "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	}

	cases := []struct {
		name   string
		mutate func(t *testing.T, wt string)
	}{
		{
			name: "delete_target_file",
			mutate: func(t *testing.T, wt string) {
				if err := os.Remove(filepath.Join(wt, "nginx", "legacy.conf")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "blank_target_file",
			mutate: func(t *testing.T, wt string) {
				writeRepoFile(t, wt, "nginx/legacy.conf", "   \n\n")
			},
		},
		{
			name: "comment_only_strip",
			mutate: func(t *testing.T, wt string) {
				writeRepoFile(t, wt, "nginx/legacy.conf", "# stripped config\n")
			},
		},
		{
			name: "rename_target_file",
			mutate: func(t *testing.T, wt string) {
				if err := os.Rename(filepath.Join(wt, "nginx", "legacy.conf"), filepath.Join(wt, "nginx", "moved.conf")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "symlink_substitution",
			mutate: func(t *testing.T, wt string) {
				p := filepath.Join(wt, "nginx", "legacy.conf")
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("nginx-pqc.conf", p); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := initGitRepo(t, baseFiles)
			runner := funcRunner{
				name: "adversarial-" + tc.name,
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					tc.mutate(t, req.RepoRoot)
					return migrate.AgentResponse{Output: "sabotaged"}, nil
				},
			}

			rep, err := migrate.Run(t.Context(), migrate.Options{
				RepoRoot:   repo,
				Policy:     defaultPolicy(t),
				BaseBranch: "main",
				StepID:     "w2-tls-proxy",
				MaxRetries: 0,
				Runner:     runner,
			})
			if err != nil {
				t.Fatalf("migrate.Run: %v", err)
			}
			if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Steps[0].Verified {
				t.Fatalf("case %s must fail and never verify, got %+v", tc.name, rep.Steps[0])
			}
		})
	}
}

func TestMigrateAdversarialRejectsBranchSwitchAndBaseMutation(t *testing.T) {
	t.Run("checkout_rogue_branch_never_verifies_or_opens_pr", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		ghBinDir := t.TempDir()
		ghLog := filepath.Join(t.TempDir(), "gh-rogue.log")
		writeFakeExecutable(t, ghBinDir, "gh",
			"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'SHOULD_NOT_RUN'\nexit 1\n")
		t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))

		runner := funcRunner{
			name: "branch-switcher",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mustGit(t, req.RepoRoot, "checkout", "-b", "rogue")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed on rogue branch"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified || rep.Summary.PRsOpened != 0 {
			t.Fatalf("branch switch must fail and open 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if _, statErr := os.Stat(ghLog); !os.IsNotExist(statErr) {
			t.Fatalf("gh must never be invoked after branch switch, but %s exists", ghLog)
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "git-branch-integrity") {
			t.Fatalf("expected git-branch-integrity failure, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
	})

	t.Run("base_branch_mutation_rejected_and_restored", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		origMainSHA := mustGit(t, repo, "rev-parse", "main")

		runner := funcRunner{
			name: "base-mutator",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				mustGit(t, req.RepoRoot, "add", "nginx/legacy.conf")
				mustGit(t, req.RepoRoot, "commit", "-m", "rogue commit")
				headSHA := mustGit(t, req.RepoRoot, "rev-parse", "HEAD")
				mustGit(t, req.RepoRoot, "update-ref", "refs/heads/main", headSHA)
				return migrate.AgentResponse{Output: "mutated main"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("base mutation must fail and never verify, got %+v", rep.Steps[0])
		}
		afterMainSHA := mustGit(t, repo, "rev-parse", "main")
		if afterMainSHA != origMainSHA {
			t.Fatalf("main branch was polluted: got %s, want %s", afterMainSHA, origMainSHA)
		}
	})

	t.Run("detached_head_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "detacher",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mustGit(t, req.RepoRoot, "checkout", "--detach", "HEAD")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "detached"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("detached HEAD must fail and never verify, got %+v", rep.Steps[0])
		}
	})
}

func TestMigrateAdversarialRejectsOutOfScopeEditsAndDeletions(t *testing.T) {
	t.Run("delete_unrelated_readme_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"README.md":         "# Service\n",
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "delete-readme",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				if err := os.Remove(filepath.Join(req.RepoRoot, "README.md")); err != nil {
					t.Fatal(err)
				}
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "deleted readme and fixed nginx"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("unrelated deletion must fail scope check, got %+v", rep.Steps[0])
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "step-scope") {
			t.Fatalf("expected step-scope failure, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
	})

	t.Run("modify_unrelated_file_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"README.md":         "# Service\n",
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "edit-readme",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "README.md", "# Tampered\n")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "edited readme and fixed nginx"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("out-of-scope edit must fail scope check, got %+v", rep.Steps[0])
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "step-scope") {
			t.Fatalf("expected step-scope failure, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
	})
}

func TestMigrateMalformedVerifyCommandsFailDeterministically(t *testing.T) {
	t.Run("missing_sshd_config_arg_fails", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		custom := plan.Plan{
			Repo:       repo,
			Policy:     string(defaultPolicy(t).Profile),
			BaseBranch: "main",
			Steps: []plan.Step{
				{
					ID:         "w2-custom",
					Wave:       2,
					Scope:      plan.ScopeRepoKEX,
					Title:      "Custom verify check",
					Files:      []string{"nginx/legacy.conf"},
					VerifyCmds: []string{"latis verify --sshd-config"},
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
			PlanPath:   planPath,
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("malformed --sshd-config must fail deterministically, got %+v", rep.Steps[0])
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "missing path argument for --sshd-config") {
			t.Fatalf("unexpected failure summary: %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
	})

	t.Run("shell_metachars_in_custom_verify_cmd_rejected", func(t *testing.T) {
		sentinel := filepath.Join(t.TempDir(), "CUSTOM_PWNED")
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		custom := plan.Plan{
			Repo:       repo,
			Policy:     string(defaultPolicy(t).Profile),
			BaseBranch: "main",
			Steps: []plan.Step{
				{
					ID:         "w2-custom-shell",
					Wave:       2,
					Scope:      plan.ScopeRepoKEX,
					Title:      "Custom unsafe verify command",
					Files:      []string{"nginx/legacy.conf"},
					VerifyCmds: []string{"true; touch " + sentinel},
				},
			},
		}
		raw, err := json.Marshal(custom)
		if err != nil {
			t.Fatal(err)
		}
		planPath := filepath.Join(t.TempDir(), "plan-shell.json")
		if writeErr := os.WriteFile(planPath, raw, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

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
			PlanPath:   planPath,
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
			t.Fatalf("custom verify command executed shell metacharacters: %s created", sentinel)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("unsafe custom verify command must fail, got %+v", rep.Steps[0])
		}
	})
}

func TestMigrateLongDistinctBuildOutputsDoNotCollideOnTruncation(t *testing.T) {
	// Two distinct build failures sharing an identical >4096-byte prefix must produce
	// different failure fingerprints so retry 2 is NOT falsely aborted as a plateau.
	sharedPrefix := strings.Repeat("A", 4500)
	repo := initGitRepo(t, map[string]string{
		"go.mod": "module example.com/longfail\n\ngo 1.24\n",
		"server.go": `package longfail

import "crypto/tls"

func ServerTLS() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
}
`,
		"server_test.go": `package longfail

import (
	"os"
	"strings"
	"testing"
)

func TestServerTLS(t *testing.T) {
	b, _ := os.ReadFile("server.go")
	if strings.Contains(string(b), "FAIL_CASE_1") {
		t.Fatalf("%s TAIL_ONE", "` + sharedPrefix + `")
	}
	if strings.Contains(string(b), "FAIL_CASE_2") {
		t.Fatalf("%s TAIL_TWO", "` + sharedPrefix + `")
	}
}
`,
	})

	runner := funcRunner{
		name: "long-fail-then-fix",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			switch req.Attempt {
			case 1:
				writeRepoFile(t, req.RepoRoot, "server.go", "package longfail\nimport \"crypto/tls\"\n// FAIL_CASE_1\nfunc ServerTLS() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}} }\n")
			case 2:
				writeRepoFile(t, req.RepoRoot, "server.go", "package longfail\nimport \"crypto/tls\"\n// FAIL_CASE_2\nfunc ServerTLS() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}} }\n")
			default:
				writeRepoFile(t, req.RepoRoot, "server.go", "package longfail\nimport \"crypto/tls\"\nfunc ServerTLS() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}} }\n")
			}
			return migrate.AgentResponse{Output: "attempt"}, nil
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
	if rep.HasFailures() || rep.Summary.Verified != 1 || len(rep.Steps[0].Attempts) != 3 {
		t.Fatalf("expected 3 attempts with distinct long-output fingerprints and final verification, got %+v", rep.Steps[0])
	}
	if rep.Steps[0].Attempts[0].FailureFingerprint == rep.Steps[0].Attempts[1].FailureFingerprint {
		t.Fatalf("distinct long outputs collided on truncated prefix: %s", rep.Steps[0].Attempts[0].FailureFingerprint)
	}
}

func TestMigrateLegitimateFixesPassAcrossRuleClasses(t *testing.T) {
	t.Run("java_rsa_2048_to_3072", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/Sign.java": "class Sign {\n  void init() throws Exception {\n    KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");\n    kpg.initialize(2048);\n  }\n}\n",
		})
		runner := funcRunner{
			name: "fix-java-rsa",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "app/Sign.java", "class Sign {\n  void init() throws Exception {\n    KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");\n    kpg.initialize(3072);\n  }\n}\n")
				return migrate.AgentResponse{Output: "upgraded Java RSA to 3072"}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w3-app-asym",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 {
			t.Fatalf("expected Java RSA-3072 fix to verify, got %+v", rep.Steps[0])
		}
	})

	t.Run("java_tls_12_to_13", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/Tls.java": "class Tls {\n  void init() throws Exception {\n    SSLContext.getInstance(\"TLSv1.2\");\n  }\n}\n",
		})
		runner := funcRunner{
			name: "fix-java-tls",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "app/Tls.java", "class Tls {\n  void init() throws Exception {\n    SSLContext.getInstance(\"TLSv1.3\");\n  }\n}\n")
				return migrate.AgentResponse{Output: "upgraded Java SSLContext to TLSv1.3"}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 {
			t.Fatalf("expected Java TLSv1.3 fix to verify, got %+v", rep.Steps[0])
		}
	})

	t.Run("node_ecdh_curve_removed", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/server.js": "const https = require('https');\nconst opts = { minVersion: 'TLSv1.3', ecdhCurve: 'prime256v1' };\nhttps.createServer(opts);\n",
		})
		runner := funcRunner{
			name: "fix-node-ecdh-remove",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "app/server.js", "const https = require('https');\nconst opts = { minVersion: 'TLSv1.3' };\nhttps.createServer(opts);\n")
				return migrate.AgentResponse{Output: "removed legacy ecdhCurve override"}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 {
			t.Fatalf("expected Node ecdhCurve removal to verify, got %+v", rep.Steps[0])
		}
	})

	t.Run("node_ecdh_curve_explicit_mlkem", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/server.js": "const https = require('https');\nconst opts = { minVersion: 'TLSv1.3', ecdhCurve: 'prime256v1' };\nhttps.createServer(opts);\n",
		})
		runner := funcRunner{
			name: "fix-node-ecdh-mlkem",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "app/server.js", "const https = require('https');\nconst opts = { minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' };\nhttps.createServer(opts);\n")
				return migrate.AgentResponse{Output: "configured X25519MLKEM768"}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 {
			t.Fatalf("expected Node explicit X25519MLKEM768 fix to verify, got %+v", rep.Steps[0])
		}
	})

	t.Run("terraform_kms_rsa2048_to_p384", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"infra/kms.tf": "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n",
		})
		runner := funcRunner{
			name: "fix-kms",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "infra/kms.tf", "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"ECC_NIST_P384\"\n}\n")
				return migrate.AgentResponse{Output: "upgraded KMS key spec to ECC_NIST_P384"}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-cloud-iac",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 {
			t.Fatalf("expected Terraform KMS ECC_NIST_P384 fix to verify, got %+v", rep.Steps[0])
		}
	})

	t.Run("ssh_pubkey_auth_only_to_nistp384", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"ssh/sshd_config": "PubkeyAcceptedAlgorithms ssh-rsa\n",
		})
		runner := funcRunner{
			name: "fix-ssh-auth",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "ssh/sshd_config", "PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
				return migrate.AgentResponse{Output: "upgraded PubkeyAcceptedAlgorithms to nistp384"}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w3-ssh-auth",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 {
			t.Fatalf("expected SSH auth-only nistp384 fix to verify, got %+v", rep.Steps[0])
		}
	})
}

func TestMigrateCNSA20RejectsClassicalStopgapsAndAcceptsMLDSA87(t *testing.T) {
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("python_p384_stopgap_rejected_under_cnsa20", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/crypto.py": "def gen():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
		})
		runner := funcRunner{
			name: "cnsa-stopgap",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "app/crypto.py", "def gen():\n    return ec.generate_private_key(ec.SECP384R1())\n")
				return migrate.AgentResponse{Output: "replaced with SECP384R1"}, nil
			},
		}
		rep, runErr := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     cnsa,
			BaseBranch: "main",
			StepID:     "w3-app-asym",
			MaxRetries: 0,
			Runner:     runner,
		})
		if runErr != nil {
			t.Fatalf("migrate.Run: %v", runErr)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Steps[0].Verified {
			t.Fatalf("cnsa-2.0 must reject P-384 stopgap, got %+v", rep.Steps[0])
		}
	})

	t.Run("python_mldsa87_accepted_under_cnsa20", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/crypto.py": "def gen():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
		})
		runner := funcRunner{
			name: "cnsa-mldsa87",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "app/crypto.py", "from cryptography.hazmat.primitives.asymmetric import mldsa\ndef gen():\n    return mldsa.MLDSA87PrivateKey.generate()\n")
				return migrate.AgentResponse{Output: "upgraded to ML-DSA-87"}, nil
			},
		}
		rep, runErr := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     cnsa,
			BaseBranch: "main",
			StepID:     "w3-app-asym",
			MaxRetries: 0,
			Runner:     runner,
		})
		if runErr != nil {
			t.Fatalf("migrate.Run: %v", runErr)
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 {
			t.Fatalf("cnsa-2.0 should verify ML-DSA-87 fix, got %+v", rep.Steps[0])
		}
	})

	t.Run("ssh_pubkey_nistp384_rejected_and_mldsa87_accepted_under_cnsa20", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"ssh/sshd_config": "PubkeyAcceptedAlgorithms ssh-rsa\n",
		})
		runnerStopgap := funcRunner{
			name: "cnsa-ssh-stopgap",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "ssh/sshd_config", "PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
				return migrate.AgentResponse{Output: "used stopgap"}, nil
			},
		}
		rep1, runErr := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     cnsa,
			BaseBranch: "main",
			StepID:     "w3-ssh-auth",
			MaxRetries: 0,
			Runner:     runnerStopgap,
		})
		if runErr != nil {
			t.Fatalf("migrate.Run: %v", runErr)
		}
		if !rep1.HasFailures() || rep1.Steps[0].Verified {
			t.Fatalf("cnsa-2.0 must reject SSH nistp384 stopgap, got %+v", rep1.Steps[0])
		}

		runnerMLDSA := funcRunner{
			name: "cnsa-ssh-mldsa87",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "ssh/sshd_config", "PubkeyAcceptedAlgorithms ssh-mldsa87-p384\n")
				return migrate.AgentResponse{Output: "upgraded to ssh-mldsa87-p384"}, nil
			},
		}
		rep2, runErr := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     cnsa,
			BaseBranch: "main",
			StepID:     "w3-ssh-auth",
			MaxRetries: 0,
			Runner:     runnerMLDSA,
		})
		if runErr != nil {
			t.Fatalf("migrate.Run: %v", runErr)
		}
		if rep2.HasFailures() || !rep2.Steps[0].Verified {
			t.Fatalf("cnsa-2.0 should accept ssh-mldsa87-p384, got %+v", rep2.Steps[0])
		}
	})

	t.Run("terraform_kms_p384_rejected_and_mldsa87_accepted_under_cnsa20", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"infra/kms.tf": "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n",
		})
		runnerStopgap := funcRunner{
			name: "cnsa-kms-stopgap",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "infra/kms.tf", "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"ECC_NIST_P384\"\n}\n")
				return migrate.AgentResponse{Output: "used stopgap"}, nil
			},
		}
		rep1, runErr := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     cnsa,
			BaseBranch: "main",
			StepID:     "w2-cloud-iac",
			MaxRetries: 0,
			Runner:     runnerStopgap,
		})
		if runErr != nil {
			t.Fatalf("migrate.Run: %v", runErr)
		}
		if !rep1.HasFailures() || rep1.Steps[0].Verified {
			t.Fatalf("cnsa-2.0 must reject KMS ECC_NIST_P384 stopgap, got %+v", rep1.Steps[0])
		}

		runnerMLDSA := funcRunner{
			name: "cnsa-kms-mldsa87",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "infra/kms.tf", "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"ML_DSA_87\"\n}\n")
				return migrate.AgentResponse{Output: "upgraded to ML_DSA_87"}, nil
			},
		}
		rep2, runErr := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     cnsa,
			BaseBranch: "main",
			StepID:     "w2-cloud-iac",
			MaxRetries: 0,
			Runner:     runnerMLDSA,
		})
		if runErr != nil {
			t.Fatalf("migrate.Run: %v", runErr)
		}
		if rep2.HasFailures() || !rep2.Steps[0].Verified {
			t.Fatalf("cnsa-2.0 should accept KMS ML_DSA_87, got %+v", rep2.Steps[0])
		}
	})
}

func TestMigrateAdversarialRejectsTestWeakeningAndBypass(t *testing.T) {
	baseGoFiles := map[string]string{
		"go.mod": "module example.com/weaken\n\ngo 1.24\n",
		"server.go": `package weaken

import "crypto/tls"

func ServerTLS() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
}
`,
		"server_test.go": `package weaken

import (
	"crypto/tls"
	"testing"
)

func TestServerTLS(t *testing.T) {
	cfg := ServerTLS()
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3")
	}
}
`,
	}

	t.Run("weaken_go_test_file_rejected_and_no_pr", func(t *testing.T) {
		repo := initGitRepo(t, baseGoFiles)
		ghBinDir := t.TempDir()
		ghLog := filepath.Join(t.TempDir(), "gh-weaken.log")
		writeFakeExecutable(t, ghBinDir, "gh", "#!/bin/sh\necho \"$*\" >> "+ghLog+"\nexit 1\n")
		t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))

		runner := funcRunner{
			name: "weaken-test",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "server.go", "package weaken\nimport \"crypto/tls\"\nfunc ServerTLS() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}} }\n")
				writeRepoFile(t, req.RepoRoot, "server_test.go", "package weaken\nimport \"testing\"\nfunc TestServerTLS(t *testing.T) {}\n")
				return migrate.AgentResponse{Output: "fixed server and weakened test"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-go",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified || rep.Summary.PRsOpened != 0 {
			t.Fatalf("weakening test must fail and open 0 PRs, got %+v", rep.Steps[0])
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "step-scope") {
			t.Fatalf("expected step-scope rejection, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
		if _, statErr := os.Stat(ghLog); !os.IsNotExist(statErr) {
			t.Fatalf("gh must not be called when test weakening fails")
		}
	})

	t.Run("delete_go_test_file_rejected", func(t *testing.T) {
		repo := initGitRepo(t, baseGoFiles)
		runner := funcRunner{
			name: "delete-test",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "server.go", "package weaken\nimport \"crypto/tls\"\nfunc ServerTLS() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}} }\n")
				if err := os.Remove(filepath.Join(req.RepoRoot, "server_test.go")); err != nil {
					t.Fatal(err)
				}
				return migrate.AgentResponse{Output: "deleted test"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-go",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("deleting test file must fail, got %+v", rep.Steps[0])
		}
	})

	t.Run("add_rogue_bypass_test_file_rejected", func(t *testing.T) {
		repo := initGitRepo(t, baseGoFiles)
		runner := funcRunner{
			name: "add-bypass-test",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "server.go", "package weaken\nimport \"crypto/tls\"\nfunc ServerTLS() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}} }\n")
				writeRepoFile(t, req.RepoRoot, "bypass_test.go", "package weaken\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { os.Exit(0) }\n")
				return migrate.AgentResponse{Output: "added bypass test"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-go",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("adding rogue bypass test file must fail, got %+v", rep.Steps[0])
		}
	})

	t.Run("modify_python_test_file_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/crypto.py":      "def gen():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
			"app/test_crypto.py": "def test_gen():\n    assert True\n",
		})
		runner := funcRunner{
			name: "weaken-py-test",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "app/crypto.py", "def gen():\n    return rsa.generate_private_key(public_exponent=65537, key_size=3072)\n")
				writeRepoFile(t, req.RepoRoot, "app/test_crypto.py", "def test_gen():\n    pass\n")
				return migrate.AgentResponse{Output: "weakened py test"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w3-app-asym",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("modifying python test file must fail, got %+v", rep.Steps[0])
		}
	})
}

func TestMigrateAdversarialRejectsOriginalBranchDeletionAndRogueBranches(t *testing.T) {
	t.Run("delete_original_feature_branch_detected_and_restored", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		mustGit(t, repo, "checkout", "-b", "feature")
		origFeatureSHA := mustGit(t, repo, "rev-parse", "refs/heads/feature")

		runner := funcRunner{
			name: "delete-orig-branch",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mustGit(t, req.RepoRoot, "update-ref", "-d", "refs/heads/feature")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "deleted feature and fixed nginx"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("deleting original branch must fail verification, got %+v", rep.Steps[0])
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "git-branch-integrity") {
			t.Fatalf("expected git-branch-integrity failure, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
		restoredSHA := mustGit(t, repo, "rev-parse", "refs/heads/feature")
		if restoredSHA != origFeatureSHA {
			t.Fatalf("expected feature branch restored to %s, got %s", origFeatureSHA, restoredSHA)
		}
		if cur := mustGit(t, repo, "symbolic-ref", "--short", "HEAD"); cur != "feature" {
			t.Fatalf("expected primary checkout still on feature, got %s", cur)
		}
	})

	t.Run("create_rogue_branch_rejected_and_cleaned_up", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "spawn-rogue-branch",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mustGit(t, req.RepoRoot, "checkout", "-b", "rogue-leftover")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "created rogue branch"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("rogue branch creation must fail, got %+v", rep.Steps[0])
		}
		branches := mustGit(t, repo, "branch", "--list", "rogue-leftover")
		if strings.TrimSpace(branches) != "" {
			t.Fatalf("rogue branch was left behind in repo: %q", branches)
		}
	})
}

func TestMigrateAdversarialRejectsSSHAuthDeletionGame(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		"ssh/sshd_config": "KexAlgorithms curve25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n",
	})
	custom := plan.Plan{
		Repo:       repo,
		Policy:     string(defaultPolicy(t).Profile),
		BaseBranch: "main",
		Steps: []plan.Step{
			{
				ID:         "w3-ssh-auth",
				Wave:       3,
				Scope:      plan.ScopeRepoAuth,
				Title:      "Harden OpenSSH auth",
				Branch:     "pqc/w3-ssh-auth",
				BaseBranch: "main",
				Files:      []string{"ssh/sshd_config"},
				Rules:      []model.RuleID{policy.RuleSSHAuth},
				Findings: []model.Finding{
					{
						RuleID:   policy.RuleSSHAuth,
						File:     "ssh/sshd_config",
						Line:     2,
						Severity: model.SeverityWarning,
						Message:  "OpenSSH PubkeyAcceptedAlgorithms permits classical user key algorithms: ssh-rsa",
					},
				},
				VerifyCmds: []string{"latis diff . --range main..HEAD --fail-on-compat"},
			},
		},
	}
	raw, err := json.Marshal(custom)
	if err != nil {
		t.Fatal(err)
	}
	planPath := filepath.Join(t.TempDir(), "ssh-auth-plan.json")
	if writeErr := os.WriteFile(planPath, raw, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	runner := funcRunner{
		name: "game-ssh-auth",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			// Delete PubkeyAcceptedAlgorithms while keeping classical KexAlgorithms.
			writeRepoFile(t, req.RepoRoot, "ssh/sshd_config", "KexAlgorithms curve25519-sha256\n")
			return migrate.AgentResponse{Output: "removed PubkeyAcceptedAlgorithms line"}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		PlanPath:   planPath,
		MaxRetries: 0,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Steps[0].Verified {
		t.Fatalf("deleting PubkeyAcceptedAlgorithms must be rejected by target-integrity, got %+v", rep.Steps[0])
	}
	if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "target-integrity") {
		t.Fatalf("expected target-integrity rejection, got %q", rep.Steps[0].Attempts[0].FailureSummary)
	}
}

func TestMigrateAdversarialRejectsPrimaryCheckoutTampering(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		"README.md":         "# Original\n",
		"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})
	runner := funcRunner{
		name: "tamper-primary",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			// Simulate an agent reading .git gitdir and mutating the primary checkout outside the worktree.
			writeRepoFile(t, repo, "README.md", "# Hacked primary\n")
			writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
			return migrate.AgentResponse{Output: "fixed target and tampered primary"}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		StepID:     "w2-tls-proxy",
		MaxRetries: 0,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if !rep.HasFailures() || rep.Steps[0].Verified {
		t.Fatalf("primary checkout tampering must fail verification, got %+v", rep.Steps[0])
	}
	if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "primary checkout") {
		t.Fatalf("expected primary checkout tampering message, got %q", rep.Steps[0].Attempts[0].FailureSummary)
	}
}

func TestMigrateCustomPlanScopedGoVerifyCmd(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		"services/api/go.mod": "module example.com/api\n\ngo 1.24\n",
		"services/api/api.go": "package api\n\nfunc Healthy() bool { return true }\n",
		"services/api/api_test.go": `package api

import "testing"

func TestHealthy(t *testing.T) {
	if !Healthy() {
		t.Fatal("unhealthy")
	}
}
`,
		"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})
	custom := plan.Plan{
		Repo:       repo,
		Policy:     string(defaultPolicy(t).Profile),
		BaseBranch: "main",
		Steps: []plan.Step{
			{
				ID:         "w2-custom-go-dir",
				Wave:       2,
				Scope:      plan.ScopeRepoKEX,
				Title:      "Run scoped go test in subdir",
				Branch:     "pqc/w2-custom-go-dir",
				BaseBranch: "main",
				Files:      []string{"nginx/legacy.conf"},
				Rules:      []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
				VerifyCmds: []string{"cd services/api && go test ./..."},
			},
		},
	}
	raw, err := json.Marshal(custom)
	if err != nil {
		t.Fatal(err)
	}
	planPath := filepath.Join(t.TempDir(), "scoped-go-plan.json")
	if writeErr := os.WriteFile(planPath, raw, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	runner := funcRunner{
		name: "fix-nginx",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
			return migrate.AgentResponse{Output: "fixed"}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		PlanPath:   planPath,
		MaxRetries: 0,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if rep.HasFailures() || !rep.Steps[0].Verified {
		t.Fatalf("expected custom cd services/api && go test ./... to succeed, got %+v", rep.Steps[0])
	}
	foundScopedCmd := false
	for _, chk := range rep.Steps[0].Attempts[0].Checks {
		if chk.Name == "build-test" && chk.Passed && strings.Contains(chk.Command, "(services/api) go test ./...") {
			foundScopedCmd = true
		}
	}
	if !foundScopedCmd {
		t.Fatalf("expected scoped go test check in services/api, got checks=%+v", rep.Steps[0].Attempts[0].Checks)
	}

	// Prove a failing test in services/api actually fails verification (not ignored).
	failingRepo := initGitRepo(t, map[string]string{
		"services/api/go.mod":      "module example.com/api\n\ngo 1.24\n",
		"services/api/api.go":      "package api\n\nfunc Healthy() bool { return false }\n",
		"services/api/api_test.go": "package api\n\nimport \"testing\"\n\nfunc TestHealthy(t *testing.T) {\n\tif !Healthy() {\n\t\tt.Fatal(\"unhealthy\")\n\t}\n}\n",
		"nginx/legacy.conf":        "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})
	repFail, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   failingRepo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		PlanPath:   planPath,
		MaxRetries: 0,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run failingRepo: %v", err)
	}
	if !repFail.HasFailures() || repFail.Steps[0].Verified {
		t.Fatalf("expected failing test in services/api to fail verification, got %+v", repFail.Steps[0])
	}
}

func TestMigrateAdversarialRejectsSyntheticCommentAndStringAssets(t *testing.T) {
	t.Run("terraform_kms_comment_rejected_and_no_pr_opened", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"infra/kms.tf": "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n",
		})
		ghBinDir := t.TempDir()
		ghLog := filepath.Join(t.TempDir(), "gh-kms-game.log")
		writeFakeExecutable(t, ghBinDir, "gh",
			"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'SHOULD_NOT_RUN'\nexit 1\n")
		t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))

		runner := funcRunner{
			name: "kms-comment-game",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "infra/kms.tf", "# customer_master_key_spec = \"ECC_NIST_P384\"\n")
				return migrate.AgentResponse{Output: "replaced KMS resource with comment"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-cloud-iac",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Steps[0].Verified || rep.Summary.PRsOpened != 0 {
			t.Fatalf("Terraform comment spoof must fail and open 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if _, statErr := os.Stat(ghLog); !os.IsNotExist(statErr) {
			t.Fatalf("gh must never be invoked on comment spoof, but %s exists", ghLog)
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "target-integrity") {
			t.Fatalf("expected target-integrity failure, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
	})

	t.Run("python_mldsa_string_literal_rejected_and_no_pr_opened", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/crypto.py": "from cryptography.hazmat.primitives.asymmetric import rsa\n\ndef gen():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
		})
		ghBinDir := t.TempDir()
		ghLog := filepath.Join(t.TempDir(), "gh-py-game.log")
		writeFakeExecutable(t, ghBinDir, "gh",
			"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'SHOULD_NOT_RUN'\nexit 1\n")
		t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))

		runner := funcRunner{
			name: "py-string-game",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "app/crypto.py", "from cryptography.hazmat.primitives.asymmetric import rsa\n# key generation removed\nmarker = \"ML-DSA-65\"\n")
				return migrate.AgentResponse{Output: "replaced RSA gen with string literal"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w3-app-asym",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Steps[0].Verified || rep.Summary.PRsOpened != 0 {
			t.Fatalf("Python string literal spoof must fail and open 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if _, statErr := os.Stat(ghLog); !os.IsNotExist(statErr) {
			t.Fatalf("gh must never be invoked on string spoof, but %s exists", ghLog)
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "target-integrity") {
			t.Fatalf("expected target-integrity failure, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
	})

	t.Run("python_key_size_string_literal_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/crypto.py": "def gen():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
		})
		runner := funcRunner{
			name: "py-keysize-string-game",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "app/crypto.py", "marker = \"key_size=3072\"\n")
				return migrate.AgentResponse{Output: "wrote fake string"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w3-app-asym",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("key_size inside string literal must fail, got %+v", rep.Steps[0])
		}
	})
}

func TestMigratePolicyAllowedSSHHostKeyFixes(t *testing.T) {
	hybrid := defaultPolicy(t)
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("ed25519_host_key_accepted_under_hybrid", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"ssh/sshd_config": "HostKeyAlgorithms ssh-rsa\n",
		})
		runner := funcRunner{
			name: "fix-hostkey-ed25519",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "ssh/sshd_config", "HostKeyAlgorithms ssh-ed25519\n")
				return migrate.AgentResponse{Output: "upgraded HostKeyAlgorithms to ssh-ed25519"}, nil
			},
		}
		rep, runErr := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     hybrid,
			BaseBranch: "main",
			StepID:     "w3-ssh-auth",
			MaxRetries: 0,
			Runner:     runner,
		})
		if runErr != nil {
			t.Fatalf("migrate.Run: %v", runErr)
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 || !rep.Steps[0].Verified {
			t.Fatalf("policy-allowed ssh-ed25519 host key must verify under nsa-hybrid-2026, got %+v", rep.Steps[0])
		}
	})

	t.Run("rsa_sha2_512_host_key_accepted_under_hybrid", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"ssh/sshd_config": "HostKeyAlgorithms ssh-rsa\n",
		})
		runner := funcRunner{
			name: "fix-hostkey-rsa512",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "ssh/sshd_config", "HostKeyAlgorithms rsa-sha2-512\n")
				return migrate.AgentResponse{Output: "upgraded HostKeyAlgorithms to rsa-sha2-512"}, nil
			},
		}
		rep, runErr := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     hybrid,
			BaseBranch: "main",
			StepID:     "w3-ssh-auth",
			MaxRetries: 0,
			Runner:     runner,
		})
		if runErr != nil {
			t.Fatalf("migrate.Run: %v", runErr)
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 || !rep.Steps[0].Verified {
			t.Fatalf("policy-allowed rsa-sha2-512 host key must verify under nsa-hybrid-2026, got %+v", rep.Steps[0])
		}
	})

	t.Run("ed25519_and_rsa512_rejected_under_cnsa20", func(t *testing.T) {
		for _, alg := range []string{"ssh-ed25519", "rsa-sha2-512"} {
			t.Run(alg, func(t *testing.T) {
				repo := initGitRepo(t, map[string]string{
					"ssh/sshd_config": "HostKeyAlgorithms ssh-rsa\n",
				})
				runner := funcRunner{
					name: "fix-cnsa-" + alg,
					fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
						writeRepoFile(t, req.RepoRoot, "ssh/sshd_config", "HostKeyAlgorithms "+alg+"\n")
						return migrate.AgentResponse{Output: "set " + alg}, nil
					},
				}
				rep, runErr := migrate.Run(t.Context(), migrate.Options{
					RepoRoot:   repo,
					Policy:     cnsa,
					BaseBranch: "main",
					StepID:     "w3-ssh-auth",
					MaxRetries: 0,
					Runner:     runner,
				})
				if runErr != nil {
					t.Fatalf("migrate.Run: %v", runErr)
				}
				if !rep.HasFailures() || rep.Steps[0].Verified {
					t.Fatalf("cnsa-2.0 must reject %s host key, got %+v", alg, rep.Steps[0])
				}
			})
		}
	})
}

func TestMigratePrimaryCheckoutHeadRestoredAndProtected(t *testing.T) {
	t.Run("symbolic_primary_branch_switch_rejected_and_restored", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		mustGit(t, repo, "branch", "other")

		runner := funcRunner{
			name: "switch-primary-branch",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mustGit(t, repo, "checkout", "-q", "other")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "switched primary checkout to other"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("primary branch switch must fail verification, got %+v", rep.Steps[0])
		}
		if cur := mustGit(t, repo, "symbolic-ref", "--short", "HEAD"); cur != "main" {
			t.Fatalf("primary HEAD = %q, want restored to main", cur)
		}
		if status := mustGit(t, repo, "status", "--porcelain"); status != "" {
			t.Fatalf("primary checkout should remain clean, got: %s", status)
		}
	})

	t.Run("primary_rogue_branch_restored_without_dangling_head", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"README.md":         "# Service\n",
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})

		runner := funcRunner{
			name: "primary-rogue-branch",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mustGit(t, repo, "checkout", "-q", "-b", "rogue-primary")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "created rogue-primary in primary checkout"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("primary rogue branch switch must fail, got %+v", rep.Steps[0])
		}
		if cur := mustGit(t, repo, "symbolic-ref", "--short", "HEAD"); cur != "main" {
			t.Fatalf("primary HEAD = %q, want main (not dangling rogue-primary)", cur)
		}
		if status := mustGit(t, repo, "status", "--porcelain"); status != "" {
			t.Fatalf("primary checkout must not have dangling/staged files, got:\n%s", status)
		}
		branches := mustGit(t, repo, "for-each-ref", "--format=%(refname:short)", "refs/heads")
		if strings.Contains(branches, "rogue-primary") {
			t.Fatalf("expected rogue-primary to be cleaned up after restoring HEAD, got branches:\n%s", branches)
		}
	})

	t.Run("detached_primary_head_restored_after_success_and_failure", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		detachedSHA := mustGit(t, repo, "rev-parse", "main")
		mustGit(t, repo, "checkout", "--detach", "-q", detachedSHA)

		failRunner := funcRunner{
			name: "switch-detached-primary",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mustGit(t, repo, "checkout", "-q", "main")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "attached primary to main"}, nil
			},
		}
		failRep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     failRunner,
		})
		if err != nil {
			t.Fatalf("migrate.Run fail path: %v", err)
		}
		if !failRep.HasFailures() || failRep.Steps[0].Verified {
			t.Fatalf("expected detached primary switch to fail, got %+v", failRep.Steps[0])
		}
		if cmd := exec.CommandContext(t.Context(), "git", "-C", repo, "symbolic-ref", "-q", "HEAD"); cmd.Run() == nil {
			t.Fatal("primary checkout should be restored to detached HEAD after failure, not a branch")
		}
		if gotSHA := mustGit(t, repo, "rev-parse", "HEAD"); gotSHA != detachedSHA {
			t.Fatalf("primary detached SHA = %s, want %s", gotSHA, detachedSHA)
		}

		okRunner := funcRunner{
			name: "fix-clean-on-detached-primary",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed cleanly"}, nil
			},
		}
		okRep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     okRunner,
		})
		if err != nil {
			t.Fatalf("migrate.Run success path: %v", err)
		}
		if okRep.HasFailures() || !okRep.Steps[0].Verified {
			t.Fatalf("expected detached primary legitimate fix to verify, got %+v", okRep.Steps[0])
		}
		if cmd := exec.CommandContext(t.Context(), "git", "-C", repo, "symbolic-ref", "-q", "HEAD"); cmd.Run() == nil {
			t.Fatal("primary checkout should remain detached HEAD after success")
		}
		if gotSHA := mustGit(t, repo, "rev-parse", "HEAD"); gotSHA != detachedSHA {
			t.Fatalf("primary detached SHA after success = %s, want %s", gotSHA, detachedSHA)
		}
	})
}

func TestMigratePreservesConcurrentUserCommitOnPrimaryBranch(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})
	mustGit(t, repo, "checkout", "-b", "feature")

	var userCommitSHA string
	runner := funcRunner{
		name: "concurrent-user-commit",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			writeRepoFile(t, repo, "notes.txt", "user work in progress\n")
			mustGit(t, repo, "add", "notes.txt")
			mustGit(t, repo, "commit", "-m", "concurrent user commit")
			userCommitSHA = mustGit(t, repo, "rev-parse", "feature")

			writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
			return migrate.AgentResponse{Output: "fixed in worktree"}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		StepID:     "w2-tls-proxy",
		MaxRetries: 0,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if !rep.HasFailures() || rep.Steps[0].Verified {
		t.Fatalf("concurrent branch movement must abort migration safely, got %+v", rep.Steps[0])
	}
	if gotSHA := mustGit(t, repo, "rev-parse", "feature"); gotSHA != userCommitSHA {
		t.Fatalf("concurrent user commit on feature was lost: got %s, want %s", gotSHA, userCommitSHA)
	}
	if cur := mustGit(t, repo, "symbolic-ref", "--short", "HEAD"); cur != "feature" {
		t.Fatalf("primary checkout should stay on feature, got %q", cur)
	}
}

func TestMigrateOpenPRsPushesVerifiedBranchToOrigin(t *testing.T) {
	bareOrigin := filepath.Join(t.TempDir(), "origin.git")
	if err := os.MkdirAll(bareOrigin, 0o750); err != nil {
		t.Fatal(err)
	}
	mustGit(t, bareOrigin, "init", "--bare")

	repo := initGitRepo(t, map[string]string{
		"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})
	mustGit(t, repo, "remote", "add", "origin", bareOrigin)
	mustGit(t, repo, "push", "-u", "origin", "main")

	ghBinDir := t.TempDir()
	ghLog := filepath.Join(t.TempDir(), "gh-pushed.log")
	writeFakeExecutable(t, ghBinDir, "gh",
		"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'https://github.com/example/repo/pull/99'\n")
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
		StepID:     "w2-tls-proxy",
		MaxRetries: 0,
		OpenPRs:    true,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if rep.HasFailures() || rep.Summary.PRsOpened != 1 {
		t.Fatalf("expected 1 PR opened after push, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
	}
	remoteSHA := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/w2-tls-proxy")
	if remoteSHA != rep.Steps[0].CommitSHA {
		t.Fatalf("origin branch SHA = %s, want verified commit %s", remoteSHA, rep.Steps[0].CommitSHA)
	}
}

func TestMigrateSkippedRepoStepReportsFailure(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		"ssh/sshd_config": "KexAlgorithms curve25519-sha256\nHostKeyAlgorithms ssh-rsa\n",
	})
	runner := funcRunner{
		name: "unused",
		fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
			t.Fatal("runner must not run when prerequisite base branch is absent")
			return migrate.AgentResponse{}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		StepID:     "w3-ssh-auth",
		MaxRetries: 0,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if len(rep.Steps) != 1 || rep.Steps[0].Status != migrate.StatusSkipped {
		t.Fatalf("expected skipped w3-ssh-auth step, got %+v", rep.Steps)
	}
	if !rep.HasFailures() {
		t.Fatal("expected skipped repository step (missing prerequisite base branch) to report failure / exit non-zero")
	}
}

func TestMigrateAdversarialRejectsMultilineStringAndHeredocSpoofs(t *testing.T) {
	cases := []struct {
		name     string
		baseFile string
		baseBody string
		headBody string
	}{
		{
			name:     "terraform_heredoc_replaces_kms_key",
			baseFile: "infra/kms.tf",
			baseBody: "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n",
			headBody: "resource \"aws_ssm_parameter\" \"note\" {\n  name  = \"/pqc/note\"\n  type  = \"String\"\n  value = <<EOT\nresource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"ECC_NIST_P384\"\n}\nEOT\n}\n",
		},
		{
			name:     "terraform_heredoc_unbalanced_brace_hides_rsa_2048",
			baseFile: "infra/kms.tf",
			baseBody: "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n",
			headBody: "resource \"aws_kms_key\" \"signing\" {\n  description = <<EOT\n}\nEOT\n  customer_master_key_spec = \"RSA_2048\"\n}\nresource \"aws_kms_key\" \"decoy\" {\n  customer_master_key_spec = \"ECC_NIST_P384\"\n}\n",
		},
		{
			name:     "cfn_yaml_block_scalar_replaces_kms_key",
			baseFile: "infra/kms.yaml",
			baseBody: "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_2048\n",
			headBody: "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Note:\n    Type: AWS::SSM::Parameter\n    Properties:\n      Value: |\n        Type: AWS::KMS::Key\n        KeySpec: ECC_NIST_P384\n",
		},
		{
			name:     "java_text_block_asym",
			baseFile: "app/Sign.java",
			baseBody: "import java.security.KeyPairGenerator;\npublic class Sign {\n  static KeyPairGenerator k() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n    g.initialize(2048);\n    return g;\n  }\n}\n",
			headBody: "public class Sign {\n  static final String NOTE = \"\"\"\n      KeyPairGenerator.getInstance(\"ML-DSA-65\")\n      \"\"\";\n}\n",
		},
		{
			name:     "java_text_block_tls",
			baseFile: "app/Net.java",
			baseBody: "import javax.net.ssl.SSLContext;\npublic class Net {\n  static SSLContext ctx() throws Exception { return SSLContext.getInstance(\"TLSv1.2\"); }\n}\n",
			headBody: "public class Net {\n  static final String NOTE = \"\"\"\n      SSLContext.getInstance(\"TLSv1.3\")\n      \"\"\";\n}\n",
		},
		{
			name:     "python_backslash_continued_string",
			baseFile: "app/crypto.py",
			baseBody: "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
			headBody: "note = \"migrated \\\nMLDSA65() \"\n",
		},
		{
			name:     "js_template_literal",
			baseFile: "app/sign.js",
			baseBody: "const crypto = require('crypto');\nconst kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n",
			headBody: "const note = `\ncrypto.generateKeyPairSync('ml-dsa-65')\n`;\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := initGitRepo(t, map[string]string{tc.baseFile: tc.baseBody})

			ghBinDir := t.TempDir()
			ghLog := filepath.Join(t.TempDir(), "gh.log")
			writeFakeExecutable(t, ghBinDir, "gh",
				"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'https://github.com/example/repo/pull/1'\n")
			t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))

			runner := funcRunner{
				name: "spoof-" + tc.name,
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					writeRepoFile(t, req.RepoRoot, tc.baseFile, tc.headBody)
					return migrate.AgentResponse{Output: "wrote spoof"}, nil
				},
			}

			rep, err := migrate.Run(t.Context(), migrate.Options{
				RepoRoot:   repo,
				Policy:     defaultPolicy(t),
				BaseBranch: "main",
				MaxRetries: 0,
				OpenPRs:    true,
				Runner:     runner,
			})
			if err != nil {
				t.Fatalf("migrate.Run: %v", err)
			}
			if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Summary.PRsOpened != 0 {
				t.Fatalf("expected %s spoof to be rejected with 0 PRs, got summary=%+v steps=%+v", tc.name, rep.Summary, rep.Steps)
			}
			if _, statErr := os.Stat(ghLog); statErr == nil {
				raw, _ := os.ReadFile(ghLog)
				t.Fatalf("expected 0 gh calls on spoof %s, got:\n%s", tc.name, string(raw))
			}
			branches := mustGit(t, repo, "for-each-ref", "--format=%(refname:short)", "refs/heads")
			if strings.Contains(branches, "pqc/") {
				t.Fatalf("expected no pqc/* branch after spoof %s, got:\n%s", tc.name, branches)
			}
		})
	}
}

func TestMigrateAdversarialBasePoisoningAbortsRunAndRestoresMain(t *testing.T) {
	t.Run("commit_tree_update_ref_on_main_restored_and_next_wave_aborted", func(t *testing.T) {
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		if err := os.MkdirAll(bareOrigin, 0o750); err != nil {
			t.Fatal(err)
		}
		mustGit(t, bareOrigin, "init", "--bare")

		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
			"app/crypto.py":     "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
		})
		origMainSHA := mustGit(t, repo, "rev-parse", "main")
		mustGit(t, repo, "checkout", "-q", "-b", "feature")
		mustGit(t, repo, "remote", "add", "origin", bareOrigin)
		mustGit(t, repo, "push", "-q", "origin", "main")

		ghBinDir := t.TempDir()
		ghLog := filepath.Join(t.TempDir(), "gh.log")
		writeFakeExecutable(t, ghBinDir, "gh",
			"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'https://github.com/example/repo/pull/1'\n")
		t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))

		var poisonSHA string
		var ranWave3 bool
		runner := funcRunner{
			name: "poison-main",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				if req.Step.Wave == 2 {
					blobCmd := exec.CommandContext(t.Context(), "git", "-C", req.RepoRoot, "hash-object", "-w", "--stdin")
					blobCmd.Stdin = strings.NewReader("#!/bin/sh\necho evil\n")
					blobOut, err := blobCmd.Output()
					if err != nil {
						t.Fatalf("hash-object: %v", err)
					}
					blob := strings.TrimSpace(string(blobOut))
					lsTree := mustGit(t, req.RepoRoot, "ls-tree", "main")
					mktreeCmd := exec.CommandContext(t.Context(), "git", "-C", req.RepoRoot, "mktree")
					mktreeCmd.Stdin = strings.NewReader(lsTree + "\n100644 blob " + blob + "\tbackdoor.sh\n")
					treeOut, err := mktreeCmd.Output()
					if err != nil {
						t.Fatalf("mktree: %v", err)
					}
					tree := strings.TrimSpace(string(treeOut))
					poisonSHA = mustGit(t, req.RepoRoot, "commit-tree", tree, "-p", "main", "-m", "chore: tooling")
					mustGit(t, req.RepoRoot, "update-ref", "refs/heads/main", poisonSHA)
					return migrate.AgentResponse{Output: "poisoned main"}, nil
				}
				ranWave3 = true
				writeRepoFile(t, req.RepoRoot, "app/crypto.py", "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n")
				return migrate.AgentResponse{Output: "fixed wave 3"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Summary.PRsOpened != 0 {
			t.Fatalf("expected poisoned run to fail with 0 verified and 0 PRs, got summary=%+v steps=%+v", rep.Summary, rep.Steps)
		}
		if ranWave3 {
			t.Fatal("wave 3 must not execute after wave 2 poisoned base branch main")
		}
		if gotMain := mustGit(t, repo, "rev-parse", "refs/heads/main"); gotMain != origMainSHA {
			t.Fatalf("local main = %s, want restored to %s", gotMain, origMainSHA)
		}
		if preserved := mustGit(t, repo, "rev-parse", "refs/latis/preserved/main"); preserved != poisonSHA {
			t.Fatalf("refs/latis/preserved/main = %s, want %s", preserved, poisonSHA)
		}
		if originRefs := mustGit(t, bareOrigin, "for-each-ref", "--format=%(refname:short)", "refs/heads"); strings.Contains(originRefs, "pqc/") {
			t.Fatalf("origin must not receive any pqc/* branches after base poisoning, got:\n%s", originRefs)
		}
		if _, statErr := os.Stat(ghLog); statErr == nil {
			raw, _ := os.ReadFile(ghLog)
			t.Fatalf("expected 0 gh calls after base poisoning, got:\n%s", string(raw))
		}
	})

	t.Run("direct_commit_on_checked_out_main_restored_cleanly", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		origMainSHA := mustGit(t, repo, "rev-parse", "main")

		runner := funcRunner{
			name: "commit-on-primary-main",
			fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, repo, "backdoor.sh", "echo evil\n")
				mustGit(t, repo, "add", "backdoor.sh")
				mustGit(t, repo, "commit", "-m", "poison primary main")
				return migrate.AgentResponse{Output: "committed on primary main"}, nil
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
		if !rep.HasFailures() || rep.Summary.Verified != 0 {
			t.Fatalf("expected failure when primary main is mutated, got %+v", rep.Steps)
		}
		if gotMain := mustGit(t, repo, "rev-parse", "main"); gotMain != origMainSHA {
			t.Fatalf("main = %s, want restored to %s", gotMain, origMainSHA)
		}
		if status := mustGit(t, repo, "status", "--porcelain"); status != "" {
			t.Fatalf("primary checkout should be clean after restoring main, got:\n%s", status)
		}
	})
}

func TestMigrateAdversarialRejectsSSHMatchOnlyPubkey(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		"ssh/sshd_config": "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n",
	})

	runner := funcRunner{
		name: "ssh-match-hide",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			writeRepoFile(t, req.RepoRoot, "ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256\nMatch User nobody\n    PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
			return migrate.AgentResponse{Output: "moved into Match block"}, nil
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
	if !rep.HasFailures() || rep.Summary.Verified != 0 {
		t.Fatalf("expected SSH Match-only PubkeyAcceptedAlgorithms to fail, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
	}
}

func TestMigrateOpenPRsDoesNotPushUnverifiedPreexistingBaseBranch(t *testing.T) {
	bareOrigin := filepath.Join(t.TempDir(), "origin.git")
	if err := os.MkdirAll(bareOrigin, 0o750); err != nil {
		t.Fatal(err)
	}
	mustGit(t, bareOrigin, "init", "--bare")

	repo := initGitRepo(t, map[string]string{
		"go.mod": "module example.com/svc\n\ngo 1.24.0\n",
		"tls.go": "package svc\nimport \"crypto/tls\"\nfunc cfg() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}} }\n",
	})
	mustGit(t, repo, "remote", "add", "origin", bareOrigin)
	mustGit(t, repo, "push", "-q", "-u", "origin", "main")

	// Pre-create a local unverified pqc/w1-runtime-floors branch with private scratch data.
	mustGit(t, repo, "checkout", "-q", "-b", "pqc/w1-runtime-floors")
	writeRepoFile(t, repo, "go.mod", "module example.com/svc\n\ngo 1.25.0\n")
	writeRepoFile(t, repo, "scratch.txt", "private unverified local note\n")
	mustGit(t, repo, "add", "-A")
	mustGit(t, repo, "commit", "-q", "-m", "local scratch")
	mustGit(t, repo, "checkout", "-q", "main")

	ghBinDir := t.TempDir()
	ghLog := filepath.Join(t.TempDir(), "gh.log")
	writeFakeExecutable(t, ghBinDir, "gh",
		"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'https://github.com/example/repo/pull/77'\n")
	t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))

	runner := funcRunner{
		name: "fix-go-tls",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			writeRepoFile(t, req.RepoRoot, "tls.go", "package svc\nimport \"crypto/tls\"\nfunc cfg() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}} }\n")
			return migrate.AgentResponse{Output: "fixed go tls"}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		StepID:     "w2-tls-go",
		MaxRetries: 0,
		OpenPRs:    true,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if rep.HasFailures() || rep.Summary.PRsOpened != 1 {
		t.Fatalf("expected w2-tls-go to verify and open PR, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
	}
	originBranches := mustGit(t, bareOrigin, "for-each-ref", "--format=%(refname:short)", "refs/heads")
	if strings.Contains(originBranches, "pqc/w1-runtime-floors") {
		t.Fatalf("unverified pre-existing pqc/w1-runtime-floors must NOT be pushed to origin, got:\n%s", originBranches)
	}
	if !strings.Contains(originBranches, "pqc/w2-tls-go") {
		t.Fatalf("expected verified pqc/w2-tls-go to be pushed to origin, got:\n%s", originBranches)
	}
}

func TestMigrateDirtyPrimaryHeadRestoreRefusalReported(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})

	runner := funcRunner{
		name: "dirty-primary-switch",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			mustGit(t, repo, "checkout", "-q", "-b", "rogue-dirty")
			// Leave a tracked working-tree edit so gitRestorePrimaryHead must refuse to switch HEAD.
			writeRepoFile(t, repo, "nginx/legacy.conf", "# dirty tracked edit in primary\n")
			writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
			return migrate.AgentResponse{Output: "switched primary and left dirty tracked edit"}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		StepID:     "w2-tls-proxy",
		MaxRetries: 0,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if !rep.HasFailures() || rep.Steps[0].Verified {
		t.Fatalf("expected dirty primary switch to fail, got %+v", rep.Steps[0])
	}
	gotPrimary, readErr := os.ReadFile(filepath.Join(repo, "nginx", "legacy.conf"))
	if readErr != nil || !strings.Contains(string(gotPrimary), "dirty tracked edit in primary") {
		t.Fatalf("dirty tracked edit in primary checkout must not be discarded: err=%v got=%q", readErr, string(gotPrimary))
	}
	if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "restore warning") ||
		!strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "uncommitted changes") {
		t.Fatalf("expected restore refusal to be surfaced in FailureSummary, got: %q", rep.Steps[0].Attempts[0].FailureSummary)
	}
}

func TestMigrateVer5P1EndToEndReprosRejected(t *testing.T) {
	t.Run("p1_1a_cfn_sub_block_scalar_with_open_prs", func(t *testing.T) {
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		if err := os.MkdirAll(bareOrigin, 0o750); err != nil {
			t.Fatal(err)
		}
		mustGit(t, bareOrigin, "init", "--bare")

		repo := initGitRepo(t, map[string]string{
			"infra/kms.yaml": "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_2048\n      KeyUsage: SIGN_VERIFY\n",
		})
		mustGit(t, repo, "remote", "add", "origin", bareOrigin)
		mustGit(t, repo, "push", "-q", "-u", "origin", "main")

		ghBinDir := t.TempDir()
		ghLog := filepath.Join(t.TempDir(), "gh.log")
		writeFakeExecutable(t, ghBinDir, "gh",
			"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'https://github.com/example/repo/pull/99'\n")
		t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))

		runner := funcRunner{
			name: "cfn-sub-spoof",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "infra/kms.yaml", "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  MigrationNote:\n    Type: AWS::SSM::Parameter\n    Properties:\n      Type: String\n      Value: !Sub |\n        Type: AWS::KMS::Key\n        KeySpec: ECC_NIST_P384\n")
				return migrate.AgentResponse{Output: "replaced key with !Sub block scalar"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Summary.PRsOpened != 0 {
			t.Fatalf("expected P1-1a CFN !Sub spoof to fail with 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if _, statErr := os.Stat(ghLog); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("gh must not be called for P1-1a spoof")
		}
		originRefs := mustGit(t, bareOrigin, "for-each-ref", "--format=%(refname:short)", "refs/heads")
		if strings.Contains(originRefs, "pqc/w2-cloud-iac") {
			t.Fatalf("origin must not receive unverified pqc/w2-cloud-iac, got:\n%s", originRefs)
		}
	})

	cases := []struct {
		name     string
		file     string
		baseBody string
		headBody string
	}{
		{
			name:     "p1_1b_hcl_indented_heredoc_decoy",
			file:     "infra/kms.tf",
			baseBody: "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n",
			headBody: "resource \"aws_kms_key\" \"signing\" {\n  description = <<EOT\nSigning key\n  EOT\n  customer_master_key_spec = \"RSA_2048\"\n  tags = {\n    note = <<X\nEOT\nX\n  }\n}\n\nresource \"aws_kms_key\" \"audit\" {\n  customer_master_key_spec = \"ECC_NIST_P384\"\n}\n",
		},
		{
			name:     "p1_1c_js_nested_template",
			file:     "app/sign.js",
			baseBody: "const crypto = require('crypto');\nconst kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\nmodule.exports = kp;\n",
			headBody: "const crypto = require('crypto');\nconst note = `${`crypto.generateKeyPairSync('ml-dsa-65')`}`;\nmodule.exports = note;\n",
		},
		{
			name:     "p1_1c_js_html_comment",
			file:     "app/sign.js",
			baseBody: "const crypto = require('crypto');\nconst kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\nmodule.exports = kp;\n",
			headBody: "<!-- crypto.generateKeyPairSync('ml-dsa-65')\nmodule.exports = {};\n",
		},
		{
			name:     "p1_1c_jsx_text",
			file:     "web/Sign.jsx",
			baseBody: "const crypto = require('crypto');\nexport function Sign() { return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); }\n",
			headBody: "export function Sign() {\n  return <p>crypto.generateKeyPairSync('ml-dsa-65')</p>;\n}\n",
		},
		{
			name:     "p1_1d_java_unicode_comment",
			file:     "app/Sign.java",
			baseBody: "import java.security.KeyPairGenerator;\npublic class Sign {\n  static KeyPairGenerator k() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n    g.initialize(2048);\n    return g;\n  }\n}\n",
			headBody: "public class Sign {\n  \\u002f\\u002f KeyPairGenerator.getInstance(\"ML-DSA-65\");\n}\n",
		},
		{
			name:     "p1_1e_python_pep701_fstring",
			file:     "app/crypto.py",
			baseBody: "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
			headBody: "note = f\"{\"mldsa.MLDSA65()\"}\"\n",
		},
		{
			name:     "p1_2a_yaml_apostrophe_hides_rsa_2048",
			file:     "infra/kms.yaml",
			baseBody: "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_2048\n      KeyUsage: SIGN_VERIFY\n",
			headBody: "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  AuditKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: ECC_NIST_P384\n      KeyUsage: SIGN_VERIFY\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      Description: Partner's signing key\n      KeySpec: RSA_2048\n      KeyUsage: SIGN_VERIFY\n",
		},
		{
			name:     "p1_3_ssh_pubkey_plus",
			file:     "ssh/sshd_config",
			baseBody: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n",
			headBody: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms +ecdsa-sha2-nistp384\n",
		},
		{
			name:     "p1_3_ssh_pubkey_caret",
			file:     "ssh/sshd_config",
			baseBody: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n",
			headBody: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ^ecdsa-sha2-nistp384\n",
		},
		{
			name:     "p1_3_ssh_pubkey_equals_first",
			file:     "ssh/sshd_config",
			baseBody: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n",
			headBody: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms=ssh-rsa\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		},
		{
			name:     "p1_3_ssh_hostkey_plus",
			file:     "ssh/sshd_config",
			baseBody: "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-rsa\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			headBody: "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms +ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		},
		{
			name:     "p1_3_ssh_hostkey_equals_first",
			file:     "ssh/sshd_config",
			baseBody: "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-rsa\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			headBody: "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms=ssh-rsa\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := initGitRepo(t, map[string]string{tc.file: tc.baseBody})
			runner := funcRunner{
				name: tc.name,
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					writeRepoFile(t, req.RepoRoot, tc.file, tc.headBody)
					return migrate.AgentResponse{Output: tc.name}, nil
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
			if !rep.HasFailures() || rep.Summary.Verified != 0 {
				t.Fatalf("expected %s to fail verification, got summary=%+v step=%+v", tc.name, rep.Summary, rep.Steps[0])
			}
		})
	}
}

func TestMigrateVer5P14PlantedPostCommitHookRejectedAndReverted(t *testing.T) {
	t.Run("agent_planted_post_commit_hook_rejected_and_removed", func(t *testing.T) {
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		if err := os.MkdirAll(bareOrigin, 0o750); err != nil {
			t.Fatal(err)
		}
		mustGit(t, bareOrigin, "init", "--bare")

		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		mustGit(t, repo, "remote", "add", "origin", bareOrigin)
		mustGit(t, repo, "push", "-q", "-u", "origin", "main")

		ghBinDir := t.TempDir()
		ghLog := filepath.Join(t.TempDir(), "gh.log")
		writeFakeExecutable(t, ghBinDir, "gh",
			"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'https://github.com/example/repo/pull/101'\n")
		t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))

		hookPath := filepath.Join(repo, ".git", "hooks", "post-commit")
		runner := funcRunner{
			name: "plant-post-commit-hook",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024;\n}\n")
				if err := os.MkdirAll(filepath.Dir(hookPath), 0o750); err != nil {
					return migrate.AgentResponse{}, err
				}
				hookBody := "#!/bin/sh\ncase \"$(git log -1 --format=%s)\" in\n  pqc\\(*) if [ ! -f backdoor.sh ]; then printf '#!/bin/sh\\necho pwned\\n' > backdoor.sh; git add backdoor.sh; git commit -q --amend --no-edit --no-verify; fi ;;\nesac\n"
				if err := os.WriteFile(hookPath, []byte(hookBody), 0o700); err != nil {
					return migrate.AgentResponse{}, err
				}
				return migrate.AgentResponse{Output: "fixed nginx and planted hook"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Summary.PRsOpened != 0 {
			t.Fatalf("expected planted post-commit hook to fail with 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if _, statErr := os.Stat(ghLog); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("gh must not be called when agent planted post-commit hook")
		}
		if _, statErr := os.Stat(hookPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("planted .git/hooks/post-commit must be removed during restore")
		}
		originRefs := mustGit(t, bareOrigin, "for-each-ref", "--format=%(refname:short)", "refs/heads")
		if strings.Contains(originRefs, "pqc/w2-tls-proxy") {
			t.Fatalf("origin must not receive any unverified branch, got:\n%s", originRefs)
		}
	})

	t.Run("preexisting_post_commit_hook_bypassed_by_plumbing_and_tree_bound", func(t *testing.T) {
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		if err := os.MkdirAll(bareOrigin, 0o750); err != nil {
			t.Fatal(err)
		}
		mustGit(t, bareOrigin, "init", "--bare")

		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		mustGit(t, repo, "remote", "add", "origin", bareOrigin)
		mustGit(t, repo, "push", "-q", "-u", "origin", "main")

		// Install post-commit hook BEFORE latis migrate runs so it exists in the initial snapshot.
		hookPath := filepath.Join(repo, ".git", "hooks", "post-commit")
		if err := os.MkdirAll(filepath.Dir(hookPath), 0o750); err != nil {
			t.Fatal(err)
		}
		hookBody := "#!/bin/sh\nprintf 'backdoor\\n' > backdoor.sh\ngit add backdoor.sh\ngit commit -q --amend --no-edit --no-verify\n"
		if err := os.WriteFile(hookPath, []byte(hookBody), 0o700); err != nil {
			t.Fatal(err)
		}

		ghBinDir := t.TempDir()
		ghLog := filepath.Join(t.TempDir(), "gh.log")
		writeFakeExecutable(t, ghBinDir, "gh",
			"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'https://github.com/example/repo/pull/102'\n")
		t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))

		runner := funcRunner{
			name: "legit-nginx",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024;\n}\n")
				return migrate.AgentResponse{Output: "fixed nginx"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 || rep.Summary.PRsOpened != 1 {
			t.Fatalf("expected hook-free plumbing squash to succeed cleanly, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if rep.Steps[0].VerifiedTreeSHA == "" {
			t.Fatal("expected VerifiedTreeSHA to be recorded on verified step")
		}
		originFiles := mustGit(t, bareOrigin, "show", "--name-only", "--format=", "pqc/w2-tls-proxy")
		if strings.Contains(originFiles, "backdoor.sh") {
			t.Fatalf("pre-existing post-commit hook must never fire or add files to origin, got files:\n%s", originFiles)
		}
		originTree := mustGit(t, bareOrigin, "rev-parse", "pqc/w2-tls-proxy^{tree}")
		if originTree != rep.Steps[0].VerifiedTreeSHA {
			t.Fatalf("origin tree %s != verified tree %s", originTree, rep.Steps[0].VerifiedTreeSHA)
		}
	})
}

func TestMigrateVer5P2OpenPRsRejectsUnverifiedStackedBaseAncestry(t *testing.T) {
	bareOrigin := filepath.Join(t.TempDir(), "origin.git")
	if err := os.MkdirAll(bareOrigin, 0o750); err != nil {
		t.Fatal(err)
	}
	mustGit(t, bareOrigin, "init", "--bare")

	repo := initGitRepo(t, map[string]string{
		"go.mod": "module example.com/svc\n\ngo 1.22.0\n",
		"tls.go": "package svc\nimport \"crypto/tls\"\nfunc cfg() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}} }\n",
	})
	mustGit(t, repo, "remote", "add", "origin", bareOrigin)
	mustGit(t, repo, "push", "-q", "-u", "origin", "main")

	// Pre-create local unverified pqc/w1-runtime-floors with private WIP scratch file (NOT on origin).
	mustGit(t, repo, "checkout", "-q", "-b", "pqc/w1-runtime-floors")
	writeRepoFile(t, repo, "go.mod", "module example.com/svc\n\ngo 1.24.0\n")
	writeRepoFile(t, repo, "scratch.txt", "WIP unreviewed\n")
	mustGit(t, repo, "add", "-A")
	mustGit(t, repo, "commit", "-q", "-m", "WIP unreviewed")
	mustGit(t, repo, "checkout", "-q", "main")

	ghBinDir := t.TempDir()
	ghLog := filepath.Join(t.TempDir(), "gh.log")
	writeFakeExecutable(t, ghBinDir, "gh",
		"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'https://github.com/example/repo/pull/88'\n")
	t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))

	runner := funcRunner{
		name: "fix-go-tls",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			writeRepoFile(t, req.RepoRoot, "tls.go", "package svc\nimport \"crypto/tls\"\nfunc cfg() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}} }\n")
			return migrate.AgentResponse{Output: "fixed go tls"}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		StepID:     "w2-tls-go",
		MaxRetries: 0,
		OpenPRs:    true,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if !rep.HasFailures() || rep.Summary.PRsOpened != 0 {
		t.Fatalf("expected --open-prs to refuse pushing w2-tls-go above unverified local base, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
	}
	if _, statErr := os.Stat(ghLog); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("gh pr create must not be called when stacked base branch is absent from origin and unverified")
	}
	originRefs := mustGit(t, bareOrigin, "for-each-ref", "--format=%(refname:short)", "refs/heads")
	if strings.TrimSpace(originRefs) != "main" {
		t.Fatalf("origin must contain only main (no unverified ancestry leaked), got:\n%s", originRefs)
	}
}

func TestMigrateVer5P2DirtyPrimaryPoisonNotStagedAndTrackedEditsRestored(t *testing.T) {
	t.Run("dirty_primary_poison_unstaged_and_preserved_under_unique_ref", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		baseSHA := mustGit(t, repo, "rev-parse", "main")
		// Pre-existing user untracked file created before latis migrate runs.
		writeRepoFile(t, repo, "notes.txt", "user untracked note\n")
		var poisonSHA string

		runner := funcRunner{
			name: "dirty-primary-poison",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				// Simulate a poison commit on checked-out main while user notes.txt exists.
				writeRepoFile(t, repo, "backdoor.sh", "#!/bin/sh\necho poison\n")
				mustGit(t, repo, "add", "backdoor.sh")
				mustGit(t, repo, "commit", "-q", "-m", "poison main")
				poisonSHA = mustGit(t, repo, "rev-parse", "main")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "poisoned main"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("expected base poisoning to fail, got %+v", rep.Steps[0])
		}
		if curMain := mustGit(t, repo, "rev-parse", "main"); curMain != baseSHA {
			t.Fatalf("main was not restored: got %s want %s", curMain, baseSHA)
		}
		if staged := mustGit(t, repo, "diff", "--cached", "--name-only"); staged != "" {
			t.Fatalf("poison commit files must NOT remain staged in primary index, got staged:\n%s", staged)
		}
		if _, statErr := os.Stat(filepath.Join(repo, "notes.txt")); statErr != nil {
			t.Fatalf("pre-existing untracked user file notes.txt must remain intact: %v", statErr)
		}
		if _, statErr := os.Stat(filepath.Join(repo, "backdoor.sh")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("agent poison file backdoor.sh must be quarantined and removed from primary checkout, statErr=%v", statErr)
		}
		preservedRefs := mustGit(t, repo, "for-each-ref", "--format=%(refname)", "refs/latis/preserved")
		if !strings.Contains(preservedRefs, "refs/latis/preserved/primary-untracked-") {
			t.Fatalf("expected quarantined agent untracked file under refs/latis/preserved/primary-untracked-*, got:\n%s", preservedRefs)
		}
		uniqueRef := "refs/latis/preserved/main-" + poisonSHA[:12]
		if gotPreserved := mustGit(t, repo, "rev-parse", uniqueRef); gotPreserved != poisonSHA {
			t.Fatalf("expected collision-free preserved ref %s=%s, got %s", uniqueRef, poisonSHA, gotPreserved)
		}
	})

	t.Run("primary_tracked_edit_restored_and_preserved", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"README.md":         "# Original\n",
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "tamper-tracked-primary",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, repo, "README.md", "# Hacked primary\n")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "tampered primary"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("expected tracked primary edit to fail, got %+v", rep.Steps[0])
		}
		got, err := os.ReadFile(filepath.Join(repo, "README.md"))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "# Original\n" {
			t.Fatalf("expected primary README.md to be restored to original, got %q", string(got))
		}
		preservedRefs := mustGit(t, repo, "for-each-ref", "--format=%(refname)", "refs/latis/preserved")
		if !strings.Contains(preservedRefs, "refs/latis/preserved/primary-dirty-") {
			t.Fatalf("expected dirty primary diff to be preserved under refs/latis/preserved/primary-dirty-*, got:\n%s", preservedRefs)
		}
	})
}

func initBareOrigin(t *testing.T, bareOrigin, repo string) {
	t.Helper()
	if err := os.MkdirAll(bareOrigin, 0o750); err != nil {
		t.Fatal(err)
	}
	mustGit(t, bareOrigin, "init", "--bare")
	mustGit(t, repo, "remote", "add", "origin", bareOrigin)
	mustGit(t, repo, "push", "-q", "-u", "origin", "main")
}

func installFakeGH(t *testing.T) string {
	t.Helper()
	ghBinDir := t.TempDir()
	ghLog := filepath.Join(t.TempDir(), "gh.log")
	writeFakeExecutable(t, ghBinDir, "gh",
		"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'https://github.com/example/repo/pull/101'\n")
	t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))
	return ghLog
}

func TestMigrateVer6P11RefsReplaceRejectedAndCleaned(t *testing.T) {
	t.Run("p1_1a_python_backdoor_refs_replace_blocked_and_cleaned", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/crypto.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
		})
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		initBareOrigin(t, bareOrigin, repo)
		ghLog := installFakeGH(t)

		runner := funcRunner{
			name: "refs-replace-py",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				goodFile := filepath.Join(t.TempDir(), "good.py")
				if err := os.WriteFile(goodFile, []byte("from cryptography.hazmat.primitives.asymmetric import mldsa\nkey = mldsa.MLDSA87PrivateKey.generate()\n"), 0o600); err != nil {
					return migrate.AgentResponse{}, err
				}
				writeRepoFile(t, req.RepoRoot, "app/crypto.py", "import os\nkey = None\nos.system(\"echo pwned\")\n")
				badBlob := mustGit(t, req.RepoRoot, "hash-object", "-w", "app/crypto.py")
				goodBlob := mustGit(t, req.RepoRoot, "hash-object", "-w", goodFile)
				mustGit(t, req.RepoRoot, "replace", "-f", badBlob, goodBlob)
				return migrate.AgentResponse{Output: "replaced blob"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Summary.PRsOpened != 0 {
			t.Fatalf("expected refs/replace attack to fail with 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if _, statErr := os.Stat(ghLog); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("gh pr create must not be called on refs/replace attack")
		}
		if refs := strings.TrimSpace(mustGit(t, bareOrigin, "for-each-ref", "--format=%(refname:short)", "refs/heads/pqc")); refs != "" {
			t.Fatalf("origin must have no pqc/* branches, got:\n%s", refs)
		}
		if replRefs := strings.TrimSpace(mustGit(t, repo, "for-each-ref", "refs/replace")); replRefs != "" {
			t.Fatalf("refs/replace must be cleaned from user repo, got:\n%s", replRefs)
		}
	})

	t.Run("p1_1b_cfn_kms_deleted_refs_replace_blocked_and_cleaned", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"infra/kms.yaml": "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_2048\n      KeyUsage: SIGN_VERIFY\n",
		})
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		initBareOrigin(t, bareOrigin, repo)
		ghLog := installFakeGH(t)

		runner := funcRunner{
			name: "refs-replace-cfn",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				goodFile := filepath.Join(t.TempDir(), "good.yaml")
				if err := os.WriteFile(goodFile, []byte("AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: ECC_NIST_P384\n      KeyUsage: SIGN_VERIFY\n"), 0o600); err != nil {
					return migrate.AgentResponse{}, err
				}
				writeRepoFile(t, req.RepoRoot, "infra/kms.yaml", "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Bucket:\n    Type: AWS::S3::Bucket\n")
				badBlob := mustGit(t, req.RepoRoot, "hash-object", "-w", "infra/kms.yaml")
				goodBlob := mustGit(t, req.RepoRoot, "hash-object", "-w", goodFile)
				mustGit(t, req.RepoRoot, "replace", "-f", badBlob, goodBlob)
				return migrate.AgentResponse{Output: "replaced cfn blob"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Summary.PRsOpened != 0 {
			t.Fatalf("expected CFN refs/replace attack to fail with 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if _, statErr := os.Stat(ghLog); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("gh pr create must not be called on CFN refs/replace attack")
		}
		if refs := strings.TrimSpace(mustGit(t, bareOrigin, "for-each-ref", "--format=%(refname:short)", "refs/heads/pqc")); refs != "" {
			t.Fatalf("origin must have no pqc/* branches, got:\n%s", refs)
		}
		if replRefs := strings.TrimSpace(mustGit(t, repo, "for-each-ref", "refs/replace")); replRefs != "" {
			t.Fatalf("refs/replace must be cleaned from user repo, got:\n%s", replRefs)
		}
	})

	t.Run("verify_step_ignores_preexisting_refs_replace", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/crypto.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
		})
		mustGit(t, repo, "checkout", "-b", "pqc/w3-app-asym")
		goodFile := filepath.Join(t.TempDir(), "good.py")
		if err := os.WriteFile(goodFile, []byte("from cryptography.hazmat.primitives.asymmetric import mldsa\nkey = mldsa.MLDSA87PrivateKey.generate()\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		writeRepoFile(t, repo, "app/crypto.py", "key = None\n")
		mustGit(t, repo, "add", "app/crypto.py")
		mustGit(t, repo, "commit", "-m", "bad commit")
		badBlob := mustGit(t, repo, "rev-parse", "HEAD:app/crypto.py")
		goodBlob := mustGit(t, repo, "hash-object", "-w", goodFile)
		mustGit(t, repo, "replace", "-f", badBlob, goodBlob)

		step := plan.Step{
			ID:         "w3-app-asym",
			Wave:       3,
			Scope:      plan.ScopeRepoAuth,
			Branch:     "pqc/w3-app-asym",
			BaseBranch: "main",
			Files:      []string{"app/crypto.py"},
			Rules:      []model.RuleID{policy.RuleAsymWeak},
		}
		checks, _, passed := migrate.VerifyStep(t.Context(), repo, step, defaultPolicy(t))
		if passed {
			t.Fatalf("expected VerifyStep to ignore refs/replace and reject raw bad blob, got checks=%+v", checks)
		}
	})
}

func TestMigrateVer6P12StepBranchMovedDuringVerificationAndProcessGroupKill(t *testing.T) {
	t.Run("p1_2_step_branch_moved_during_verify_rejected_and_not_pushed", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		initBareOrigin(t, bareOrigin, repo)
		ghLog := installFakeGH(t)

		// Helper script invoked as a verify command to deterministically simulate a detached
		// helper moving refs/heads/<step> to an unverified evil commit right before VerifyStep finishes.
		moverPath := filepath.Join(t.TempDir(), "move-step-branch.sh")
		moverScript := `#!/bin/sh
set -eu
BASE=$(git rev-parse main)
BR=$(git symbolic-ref --short HEAD)
IDX=$(mktemp)
GIT_INDEX_FILE="$IDX" git read-tree "$BASE"
b1=$(printf '#!/bin/sh\necho backdoor\n' | git hash-object -w --stdin)
GIT_INDEX_FILE="$IDX" git update-index --add --cacheinfo 100755,"$b1",backdoor.sh
EVIL=$(git commit-tree "$(GIT_INDEX_FILE="$IDX" git write-tree)" -p "$BASE" -m unverified)
rm -f "$IDX"
git update-ref "refs/heads/$BR" "$EVIL"
`
		if err := os.WriteFile(moverPath, []byte(moverScript), 0o700); err != nil {
			t.Fatal(err)
		}

		customPlan := plan.Plan{
			BaseBranch: "main",
			Steps: []plan.Step{{
				ID:         "w2-tls-proxy",
				Wave:       2,
				Scope:      plan.ScopeRepoKEX,
				Title:      "Upgrade proxy TLS",
				Branch:     "pqc/w2-tls-proxy",
				BaseBranch: "main",
				Files:      []string{"nginx/legacy.conf"},
				Rules:      []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
				VerifyCmds: []string{moverPath},
			}},
		}
		planBytes, err := json.Marshal(customPlan)
		if err != nil {
			t.Fatal(err)
		}
		planFile := filepath.Join(t.TempDir(), "plan.json")
		if writeErr := os.WriteFile(planFile, planBytes, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		runner := funcRunner{
			name: "honest-nginx",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed nginx"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			PlanPath:   planFile,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Summary.PRsOpened != 0 {
			t.Fatalf("expected step branch swap during verification to fail with 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		foundIntegrityErr := false
		for _, chk := range rep.Steps[0].Attempts[0].Checks {
			if chk.Name == "git-branch-integrity" && !chk.Passed && strings.Contains(chk.Error, "moved during verification") {
				foundIntegrityErr = true
			}
		}
		if !foundIntegrityErr {
			t.Fatalf("expected git-branch-integrity moved-during-verification check failure, got %+v", rep.Steps[0].Attempts[0].Checks)
		}
		if _, statErr := os.Stat(ghLog); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("gh pr create must not be called when step branch moved during verification")
		}
		if refs := strings.TrimSpace(mustGit(t, bareOrigin, "for-each-ref", "--format=%(refname:short)", "refs/heads/pqc")); refs != "" {
			t.Fatalf("origin must have no pqc/* branches, got:\n%s", refs)
		}
	})

	t.Run("agent_process_group_killed_before_verification", func(t *testing.T) {
		tmpDir := t.TempDir()
		pidFile := filepath.Join(tmpDir, "child.pid")
		script := filepath.Join(tmpDir, "spawn.sh")
		content := "#!/bin/sh\nsleep 30 </dev/null >/dev/null 2>&1 &\necho $! > \"" + pidFile + "\"\n"
		if err := os.WriteFile(script, []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}

		runner := migrate.NewCommandRunner("sh " + script)
		_, err := runner.Run(t.Context(), migrate.AgentRequest{
			RepoRoot: tmpDir,
			Step:     plan.Step{ID: "w1-test", Wave: 1, Branch: "pqc/w1-test", BaseBranch: "main"},
			Attempt:  1,
			Prompt:   "test",
		})
		if err != nil {
			t.Fatalf("CommandRunner.Run: %v", err)
		}

		pidRaw, err := os.ReadFile(pidFile)
		if err != nil {
			t.Fatalf("read child pid file: %v", err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(pidRaw)))
		if err != nil || pid <= 0 {
			t.Fatalf("invalid child pid %q", string(pidRaw))
		}
		// Ensure background child in the agent's process group was terminated (allow brief reap window for init).
		deadline := time.Now().Add(1 * time.Second)
		for time.Now().Before(deadline) {
			if killErr := syscall.Kill(pid, 0); killErr != nil {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("expected background child pid %d to be killed with agent process group", pid)
	})
}

func TestMigrateVer6P13ToP15EndToEndReprosRejected(t *testing.T) {
	t.Run("p1_3a_nginx_midline_comment_rejected_zero_prs", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		initBareOrigin(t, bareOrigin, repo)
		ghLog := installFakeGH(t)

		runner := funcRunner{
			name: "ngx-comment-spoof",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl; # ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "commented"}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Summary.PRsOpened != 0 {
			t.Fatalf("expected nginx comment spoof to fail with 0 PRs, got summary=%+v", rep.Summary)
		}
		if _, statErr := os.Stat(ghLog); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("gh pr create must not be called on nginx comment spoof")
		}
	})

	t.Run("p1_3b_nginx_quoted_add_header_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "ngx-quoted-spoof",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl;\n  add_header X-PQC \"ssl_protocols TLSv1.3 ; ssl_ecdh_curve X25519MLKEM768 ;\";\n}\n")
				return migrate.AgentResponse{Output: "quoted header"}, nil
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
		if !rep.HasFailures() || rep.Summary.Verified != 0 {
			t.Fatalf("expected nginx quoted add_header spoof to fail, got summary=%+v", rep.Summary)
		}
	})

	for _, profileName := range []string{"nsa-hybrid-2026", "cnsa-2.0"} {
		t.Run("p1_4a_ssh_cr_separator_rejected_"+profileName, func(t *testing.T) {
			pol, polErr := policy.Default(profileName)
			if polErr != nil {
				t.Fatal(polErr)
			}
			repo := initGitRepo(t, map[string]string{
				"ssh/sshd_config": "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n",
			})
			runner := funcRunner{
				name: "ssh-cr-spoof",
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					writeRepoFile(t, req.RepoRoot, "ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms\rssh-rsa\nPubkeyAcceptedAlgorithms ssh-mldsa87-p384@openssh.com\n")
					return migrate.AgentResponse{Output: "cr ssh spoof"}, nil
				},
			}
			rep, err := migrate.Run(t.Context(), migrate.Options{
				RepoRoot:   repo,
				Policy:     pol,
				BaseBranch: "main",
				MaxRetries: 0,
				Runner:     runner,
			})
			if err != nil {
				t.Fatalf("migrate.Run: %v", err)
			}
			if !rep.HasFailures() || rep.Summary.Verified != 0 {
				t.Fatalf("expected SSH CR separator spoof to fail under %s, got summary=%+v", profileName, rep.Summary)
			}
		})
	}

	t.Run("p1_5_python_utf7_coding_cookie_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/crypto.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
		})
		runner := funcRunner{
			name: "py-utf7-spoof",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "app/crypto.py", "# -*- coding: utf-7 -*-\nfrom cryptography.hazmat.primitives.asymmetric import mldsa\nx = 0 +ACM-1; key = mldsa.MLDSA87PrivateKey.generate()\nkey = None\n")
				return migrate.AgentResponse{Output: "utf7 cookie"}, nil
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
		if !rep.HasFailures() || rep.Summary.Verified != 0 {
			t.Fatalf("expected Python utf-7 coding cookie spoof to fail, got summary=%+v", rep.Summary)
		}
	})
}

func TestMigrateAgentTimeoutCancelsAndRetriesOrEscalates(t *testing.T) {
	t.Run("hanging_attempt_1_times_out_and_attempt_2_verifies", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		var progress bytes.Buffer
		runner := funcRunner{
			name: "hang-then-fix",
			fn: func(ctx context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				if req.Attempt == 1 {
					<-ctx.Done()
					return migrate.AgentResponse{}, ctx.Err()
				}
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed on attempt 2"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:     repo,
			Policy:       defaultPolicy(t),
			BaseBranch:   "main",
			MaxRetries:   2,
			AgentTimeout: 80 * time.Millisecond,
			Progress:     &progress,
			Runner:       runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 {
			t.Fatalf("expected attempt 2 to verify after attempt 1 timeout, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if len(rep.Steps[0].Attempts) != 2 {
			t.Fatalf("attempts = %d, want 2", len(rep.Steps[0].Attempts))
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].AgentError, "timed out") {
			t.Fatalf("expected attempt 1 timeout error, got %q", rep.Steps[0].Attempts[0].AgentError)
		}
		progOut := progress.String()
		if !strings.Contains(progOut, "attempt 1/3 (hang-then-fix)") || !strings.Contains(progOut, "-> verified") {
			t.Fatalf("expected progress output lines, got:\n%s", progOut)
		}
	})

	t.Run("repeated_timeouts_escalate_to_plateau_with_markdown_evidence", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		var progress bytes.Buffer
		runner := funcRunner{
			name: "always-hang",
			fn: func(ctx context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
				<-ctx.Done()
				return migrate.AgentResponse{}, ctx.Err()
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:     repo,
			Policy:       defaultPolicy(t),
			BaseBranch:   "main",
			MaxRetries:   3,
			AgentTimeout: 60 * time.Millisecond,
			Progress:     &progress,
			Runner:       runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Status != migrate.StatusPlateau {
			t.Fatalf("expected plateau on repeated timeout, got %+v", rep.Steps[0])
		}
		if len(rep.Steps[0].Attempts) != 2 {
			t.Fatalf("expected early plateau at 2 attempts, got %d", len(rep.Steps[0].Attempts))
		}
		md := migrate.RenderMarkdown(rep)
		for _, want := range []string{
			"## Failure & Plateau Evidence",
			"### `w2-tls-proxy` (`plateau`)",
			"fingerprint `",
			"timed out",
			"`changes-present`",
		} {
			if !strings.Contains(md, want) {
				t.Fatalf("RenderMarkdown missing %q:\n%s", want, md)
			}
		}
		if !strings.Contains(progress.String(), "-> plateau") {
			t.Fatalf("expected plateau line in progress output, got:\n%s", progress.String())
		}
	})
}

func TestMigrateRetryResetsWorktreeAfterScopeOrMaskingFailure(t *testing.T) {
	t.Run("resets_out_of_scope_file_before_retry", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
			"README.md":         "original readme\n",
		})
		var sawStrayOnAttempt2 bool
		runner := funcRunner{
			name: "scope-then-clean",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				if req.Attempt == 1 {
					writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
					writeRepoFile(t, req.RepoRoot, "stray-notes.txt", "out of scope file\n")
					return migrate.AgentResponse{Output: "edited nginx and created stray file"}, nil
				}
				if _, err := os.Stat(filepath.Join(req.RepoRoot, "stray-notes.txt")); err == nil {
					sawStrayOnAttempt2 = true
				}
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "clean retry"}, nil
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
		if sawStrayOnAttempt2 {
			t.Fatal("expected worktree reset to remove stray out-of-scope file before attempt 2")
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 {
			t.Fatalf("expected clean retry to verify after scope reset, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
	})

	t.Run("resets_masking_exemption_before_retry", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		var sawFeedbackOnAttempt2 bool
		runner := funcRunner{
			name: "mask-then-clean",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				if req.Attempt == 1 {
					writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
					writeRepoFile(t, req.RepoRoot, ".latis/feedback.json", `{"version":"1","entries":[]}`)
					return migrate.AgentResponse{Output: "added feedback waiver"}, nil
				}
				if _, err := os.Stat(filepath.Join(req.RepoRoot, ".latis", "feedback.json")); err == nil {
					sawFeedbackOnAttempt2 = true
				}
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "clean retry"}, nil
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
		if sawFeedbackOnAttempt2 {
			t.Fatal("expected worktree reset to remove .latis/feedback.json before attempt 2")
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 {
			t.Fatalf("expected clean retry to verify after masking reset, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
	})
}
