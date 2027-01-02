package migrate_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func TestMigrateOpenPRsOnlyOnVerifiedSteps(t *testing.T) {
	t.Parallel()
	t.Run("opens_pr_on_verified_step", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		ghLog := installFakeGH(t, repo)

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
		if rep.Summary.PRsOpened != 1 || rep.Steps[0].PRURL != "https://github.com/example/repo/pull/101" {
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
		ghLog := installFakeGH(t, repo)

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
		ghLog := installFakeGH(t, repo)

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
		ghLog := installFakeGH(t, repo)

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
		if rep.Summary.AwaitingRollout != 1 || rep.Summary.Skipped != 0 || rep.Summary.PRsOpened != 0 {
			t.Fatalf("expected 1 awaiting_rollout step, 0 skipped, and 0 PRs, got %+v", rep.Summary)
		}
		if rep.Steps[0].Status != migrate.StatusAwaitingRollout || !rep.HasPendingRollout() || rep.HasFailures() {
			t.Fatalf("expected awaiting_rollout without default failure, got step=%+v pending=%v failed=%v", rep.Steps[0], rep.HasPendingRollout(), rep.HasFailures())
		}
		if _, statErr := os.Stat(ghLog); !os.IsNotExist(statErr) {
			t.Fatalf("gh must never be invoked on awaiting_rollout steps, but %s exists", ghLog)
		}

		// With RequireRuntimeVerified=true, pending rollout must block success cleanly.
		strictRep, strictErr := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:               repo,
			Policy:                 defaultPolicy(t),
			BaseBranch:             "main",
			PlanPath:               planPath,
			RequireRuntimeVerified: true,
		})
		if strictErr != nil {
			t.Fatalf("migrate.Run strict live-rollout: %v", strictErr)
		}
		if !strictRep.HasPendingRollout() || !strictRep.HasFailures() {
			t.Fatalf("expected RequireRuntimeVerified=true to fail on pending rollout, got %+v", strictRep)
		}
		if md := migrate.RenderMarkdown(strictRep); !strings.Contains(md, "1 awaiting rollout") || !strings.Contains(md, "`awaiting_rollout`") {
			t.Fatalf("expected markdown to surface awaiting_rollout state, got:\n%s", md)
		}

		// Combining --dry-run with --require-runtime-verified must fail closed as an invalid option.
		if _, dryStrictErr := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:               repo,
			Policy:                 defaultPolicy(t),
			BaseBranch:             "main",
			PlanPath:               planPath,
			DryRun:                 true,
			RequireRuntimeVerified: true,
		}); !errors.Is(dryStrictErr, migrate.ErrInvalidOption) {
			t.Fatalf("expected ErrInvalidOption for DryRun+RequireRuntimeVerified, got %v", dryStrictErr)
		}
	})
}

func TestMigrateOpenPRsPushesVerifiedBranchToOrigin(t *testing.T) {
	t.Parallel()
	bareOrigin := filepath.Join(t.TempDir(), "origin.git")
	repo := initGitRepo(t, map[string]string{
		"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})
	initBareOrigin(t, bareOrigin, repo)
	_ = installFakeGH(t, repo)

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

func TestMigrateOpenPRsDoesNotPushUnverifiedPreexistingBaseBranch(t *testing.T) {
	t.Parallel()
	bareOrigin := filepath.Join(t.TempDir(), "origin.git")
	repo := initGitRepo(t, map[string]string{
		"go.mod": "module example.com/svc\n\ngo 1.24.0\n",
		"tls.go": "package svc\nimport \"crypto/tls\"\nfunc cfg() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}} }\n",
	})
	initBareOrigin(t, bareOrigin, repo)

	// Pre-create a local unverified pqc/w1-runtime-floors branch with private scratch data.
	mustGit(t, repo, "checkout", "-q", "-b", "pqc/w1-runtime-floors")
	writeRepoFile(t, repo, "go.mod", "module example.com/svc\n\ngo 1.25.0\n")
	writeRepoFile(t, repo, "scratch.txt", "private unverified local note\n")
	mustGit(t, repo, "add", "-A")
	mustGit(t, repo, "commit", "-q", "-m", "local scratch")
	mustGit(t, repo, "checkout", "-q", "main")

	_ = installFakeGH(t, repo)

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

func TestMigrateOpenPRsRejectsUnverifiedStackedBaseAncestry(t *testing.T) {
	t.Parallel()
	bareOrigin := filepath.Join(t.TempDir(), "origin.git")
	repo := initGitRepo(t, map[string]string{
		"go.mod": "module example.com/svc\n\ngo 1.22.0\n",
		"tls.go": "package svc\nimport \"crypto/tls\"\nfunc cfg() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}} }\n",
	})
	initBareOrigin(t, bareOrigin, repo)

	// Pre-create local unverified pqc/w1-runtime-floors with private WIP scratch file (NOT on origin).
	mustGit(t, repo, "checkout", "-q", "-b", "pqc/w1-runtime-floors")
	writeRepoFile(t, repo, "go.mod", "module example.com/svc\n\ngo 1.24.0\n")
	writeRepoFile(t, repo, "scratch.txt", "WIP unreviewed\n")
	mustGit(t, repo, "add", "-A")
	mustGit(t, repo, "commit", "-q", "-m", "WIP unreviewed")
	mustGit(t, repo, "checkout", "-q", "main")

	ghLog := installFakeGH(t, repo)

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

func TestMigrateOpenPRsRedactsGHErrorCredentials(t *testing.T) {
	t.Parallel()

	apiKeySecret := "demoHeader123"
	basicSecret := "demoBasic123"
	urlKeySecret := "signed-url-012345"
	pctKeySecret := "demoSigned123"
	ghTokenSecret := "ghp" + "_SynthToken012345"
	hookSecret := "demoPush123"
	badURLSecret := "bad-url-secret-999"
	secrets := []string{apiKeySecret, basicSecret, urlKeySecret, pctKeySecret, ghTokenSecret, hookSecret, badURLSecret}

	failingScript := "#!/bin/sh\nprintf '%s\\n' " +
		"'Post https://api.example.invalid/up?key=" + urlKeySecret + "&%6Bey=" + pctKeySecret + "&exp=1: connection refused' " +
		"'gh: X-API-Key: " + apiKeySecret + "' 'gh: Authorization: Basic " + basicSecret + "' 'auth " + ghTokenSecret + "' >&2\nexit 1\n"
	unknownScript := "#!/bin/sh\nprintf 'gh: X-API-Key: " + apiKeySecret + "\\nproxy rejected payload\\n' >&2\nexit 1\n"
	badURLScript := "#!/bin/sh\necho 'not-a-url?%6Bey=" + badURLSecret + "'\n"

	assertSanitized := func(t *testing.T, label, text, wantReason string) {
		t.Helper()
		for _, secret := range secrets {
			if strings.Contains(text, secret) {
				t.Errorf("%s leaked credential %q:\n%s", label, secret, text)
			}
		}
		if wantReason != "" && !strings.Contains(text, wantReason) {
			t.Errorf("%s lost expected reason %q:\n%s", label, wantReason, text)
		}
	}
	newVulnRepo := func(t *testing.T) string {
		t.Helper()
		return initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
	}
	fixNginxRunner := funcRunner{
		name: "fix-ok",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
			return migrate.AgentResponse{Output: "fixed"}, nil
		},
	}

	ghCases := []struct {
		name, script, wantJSON, wantMD string
		resume, installGateOnly        bool
	}{
		{"gh_pr_create_failure", failingScript, "connection refused", "connection refused", false, false},
		{"gh_pr_list_resume_failure", failingScript, "connection refused", "connection refused", true, false},
		{"install_gate_gh_pr_create_failure", failingScript, "", "connection refused", false, true},
		{"unrecognized_gh_error", unknownScript, `gh pr create for w2-tls-proxy (pqc/w2-tls-proxy -\u003e main) failed: exit status 1 (helper output omitted because it can contain credentials; run \"gh auth status\" to inspect)`, `gh pr create for w2-tls-proxy (pqc/w2-tls-proxy -> main) failed: exit status 1 (helper output omitted because it can contain credentials; run "gh auth status" to inspect)`, false, false},
		{"malformed_pr_url", badURLScript, "returned malformed PR URL", "returned malformed PR URL", false, false},
	}
	for _, tc := range ghCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := newVulnRepo(t)
			installFakeGHScript(t, repo, tc.script)
			reportFile := filepath.Join(t.TempDir(), "report.json")
			opts := migrate.Options{
				RepoRoot:        repo,
				Policy:          defaultPolicy(t),
				BaseBranch:      "main",
				MaxRetries:      0,
				Resume:          tc.resume,
				InstallGate:     tc.installGateOnly,
				InstallGateOnly: tc.installGateOnly,
				OpenPRs:         true,
				ReportPath:      reportFile,
				Runner:          fixNginxRunner,
			}
			rep, err := migrate.Run(t.Context(), opts)
			if tc.installGateOnly {
				if err == nil {
					t.Fatal("expected install-gate gh pr create failure, got nil")
				}
				assertSanitized(t, "install-gate error", err.Error(), tc.wantMD)
				return
			}
			if err != nil {
				t.Fatalf("migrate.Run: %v", err)
			}
			if !rep.HasFailures() || rep.Summary.PRsOpened != 0 {
				t.Fatalf("expected failed step with 0 PRs opened, got summary=%+v", rep.Summary)
			}
			rawJSON, err := os.ReadFile(reportFile)
			if err != nil {
				t.Fatalf("read JSON report: %v", err)
			}
			assertSanitized(t, tc.name+" JSON", string(rawJSON), tc.wantJSON)
			assertSanitized(t, tc.name+" Markdown", migrate.RenderMarkdown(rep), tc.wantMD)
		})
	}

	t.Run("local_git_push_hook_rejection_drops_remote_secret", func(t *testing.T) {
		t.Parallel()
		repo := newVulnRepo(t)
		bareOrigin := filepath.Join(t.TempDir(), "forbidden.git")
		mustGit(t, t.TempDir(), "init", "--bare", bareOrigin)
		mustGit(t, repo, "remote", "add", "origin", bareOrigin)
		mustGit(t, repo, "push", "-u", "origin", "main")
		hookScript := "#!/bin/sh\necho 'X-API-Key: " + hookSecret + "' >&2\necho 'docs/pypi-publishing-guide.md requires approval' >&2\nexit 1\n"
		if err := testutil.WriteExecutableFile(filepath.Join(bareOrigin, "hooks", "pre-receive"), []byte(hookScript), 0o700); err != nil {
			t.Fatal(err)
		}
		installFakeGH(t, repo)
		reportFile := filepath.Join(t.TempDir(), "hook-report.json")
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			OpenPRs:    true,
			ReportPath: reportFile,
			Runner:     fixNginxRunner,
		})
		if err != nil {
			t.Fatalf("migrate.Run(hook): %v", err)
		}
		if !rep.HasFailures() || rep.Summary.PRsOpened != 0 {
			t.Fatalf("expected failed step on hook rejection, got summary=%+v", rep.Summary)
		}
		rawJSON, err := os.ReadFile(reportFile)
		if err != nil {
			t.Fatalf("read hook JSON report: %v", err)
		}
		assertSanitized(t, "hook JSON", string(rawJSON), "blocked by a hook or branch rule")
		assertSanitized(t, "hook Markdown", migrate.RenderMarkdown(rep), "blocked by a hook or branch rule")
		if strings.Contains(string(rawJSON), "no permission") {
			t.Fatalf("forbidden.git remote path misclassified hook rejection as no permission:\n%s", string(rawJSON))
		}
	})

	t.Run("local_ref_lock_conflict", func(t *testing.T) {
		t.Parallel()
		repo := newVulnRepo(t)
		// Branch "pqc" conflicts with creating worktree branch "pqc/w2-tls-proxy".
		mustGit(t, repo, "branch", "pqc")
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			Runner:     fixNginxRunner,
		})
		if err != nil {
			t.Fatalf("migrate.Run(ref lock): %v", err)
		}
		if !rep.HasFailures() {
			t.Fatal("expected failed step on local ref lock conflict")
		}
		md := migrate.RenderMarkdown(rep)
		if !strings.Contains(md, "ref lock conflict") || strings.Contains(md, "rejected as not up to date") {
			t.Fatalf("unexpected ref lock diagnosis:\n%s", md)
		}
	})

	t.Run("remote_ref_lock_conflict", func(t *testing.T) {
		t.Parallel()
		repo := newVulnRepo(t)
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		mustGit(t, t.TempDir(), "init", "--bare", bareOrigin)
		mustGit(t, repo, "remote", "add", "origin", bareOrigin)
		mustGit(t, repo, "push", "-u", "origin", "main")
		mustGit(t, repo, "push", "origin", "HEAD:refs/heads/pqc")
		installFakeGH(t, repo)
		reportFile := filepath.Join(t.TempDir(), "remote-ref-lock.json")
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			OpenPRs:    true,
			ReportPath: reportFile,
			Runner:     fixNginxRunner,
		})
		if err != nil {
			t.Fatalf("migrate.Run(remote ref lock): %v", err)
		}
		if !rep.HasFailures() || rep.Summary.PRsOpened != 0 {
			t.Fatalf("expected failed step on remote ref lock conflict, got summary=%+v", rep.Summary)
		}
		rawJSON, err := os.ReadFile(reportFile)
		if err != nil {
			t.Fatalf("read remote ref lock JSON report: %v", err)
		}
		md := migrate.RenderMarkdown(rep)
		for label, text := range map[string]string{"JSON": string(rawJSON), "Markdown": md} {
			if !strings.Contains(text, "ref lock conflict") || strings.Contains(text, "blocked by a hook or branch rule") {
				t.Fatalf("unexpected remote ref lock diagnosis in %s:\n%s", label, text)
			}
		}
	})
}
