package migrate_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestMigrateStackedBranchesWave1ToWave2(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

func TestMigratePromptLayeringAndFactualBrief(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

func TestMigrateLongDistinctBuildOutputsDoNotCollideOnTruncation(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

func TestMigrateCustomPlanScopedGoVerifyCmd(t *testing.T) {
	t.Parallel()
	repo := initGitRepo(t, map[string]string{
		"services/api/go.mod": "module example.com/api\n\ngo 1.24\n",
		"services/api/api.go": "package api\n\nfunc Healthy() bool { return true }\n",
		"services/api/api_test.go": `package api

import "testing"

func TestHealthy(t *testing.T) {
	t.Parallel()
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

func TestMigratePolicyAllowedSSHHostKeyFixes(t *testing.T) {
	t.Parallel()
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

func TestMigrateSkippedRepoStepReportsFailure(t *testing.T) {
	t.Parallel()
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

func TestMigrateAgentTimeoutCancelsAndRetriesOrEscalates(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
