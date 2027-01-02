package fleet_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
)

func TestFleetRedactsGHErrorCredentials(t *testing.T) {
	t.Parallel()

	apiKeySecret := "synth-header-secret-9876543210"
	urlKeySecret := "signed-url-secret-0123456789abcdef"
	ghTokenSecret := "ghp" + "_SyntheticTokenValue0123456789abcdef"
	secrets := []string{apiKeySecret, urlKeySecret, ghTokenSecret}
	stderrLines := strings.Join([]string{
		"Post https://uploads.example.invalid/asset?key=" + urlKeySecret + "&exp=1700000000: dial tcp: connection refused",
		"X-API-Key: " + apiKeySecret,
		"failed authenticating with " + ghTokenSecret,
	}, "\n")

	assertRedacted := func(t *testing.T, label, text string) {
		t.Helper()
		for _, secret := range secrets {
			if strings.Contains(text, secret) {
				t.Errorf("%s leaked credential %q:\n%s", label, secret, text)
			}
		}
		if !strings.Contains(text, "connection refused") {
			t.Errorf("%s lost readable error context 'connection refused':\n%s", label, text)
		}
	}

	const vulnNginx = "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n"
	const fixedNginx = "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n"

	fixNginxRunner := funcRunner{
		name: "fix-nginx",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", fixedNginx)
			return migrate.AgentResponse{Output: "fixed nginx"}, nil
		},
	}

	t.Run("gh_pr_create_failure_report_console_and_checkpoint", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		reportPath := filepath.Join(root, "fleet-report.json")
		repo := initGitRepo(t, filepath.Join(root, "svc-a"), map[string]string{
			"nginx/legacy.conf": vulnNginx,
		})
		installFailingFakeGH(t, root, stderrLines)

		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			ReportPath: reportPath,
			Pack:       model.PackPQC,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 0,
			Runner:     fixNginxRunner,
			Now:        fixedClock(5),
		})
		if err != nil {
			t.Fatalf("fleet.Run: %v", err)
		}
		rc := findRepoCheckpoint(t, rep.Repos, "svc-a")
		if rc.Status != fleet.RepoFailed {
			t.Fatalf("expected RepoFailed, got %+v", rc)
		}

		assertRedacted(t, "fleet RepoCheckpoint.Error", rc.Error)
		assertRedacted(t, "fleet Markdown output", fleet.RenderMarkdown(rep))

		rawReport, err := os.ReadFile(reportPath)
		if err != nil {
			t.Fatalf("read fleet JSON report: %v", err)
		}
		assertRedacted(t, "fleet JSON report", string(rawReport))

		rawCkpt, err := os.ReadFile(filepath.Join(stateDir, "checkpoint.json"))
		if err != nil {
			t.Fatalf("read checkpoint.json: %v", err)
		}
		assertRedacted(t, "fleet checkpoint.json", string(rawCkpt))

		if rc.Migrate != nil && rc.Migrate.ReportPath != "" {
			rawStepReport, err := os.ReadFile(filepath.Join(stateDir, filepath.FromSlash(rc.Migrate.ReportPath)))
			if err != nil {
				t.Fatalf("read repo migrate report: %v", err)
			}
			assertRedacted(t, "fleet per-repo migrate report", string(rawStepReport))
		}
	})

	t.Run("gh_pr_view_reconcile_failure", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-view")
		flagFile := filepath.Join(root, "fail-gh-view")
		repo := initGitRepo(t, filepath.Join(root, "svc-view"), map[string]string{
			"nginx/legacy.conf": vulnNginx,
		})
		escapedErr := strings.ReplaceAll(stderrLines, "'", "'\\''")
		script := "#!/bin/sh\n" +
			"if [ \"$1\" = \"pr\" ] && [ \"$2\" = \"view\" ] && [ -f '" + flagFile + "' ]; then\n" +
			"  printf '%s\\n' '" + escapedErr + "' >&2\n" +
			"  exit 1\n" +
			"fi\n" +
			"if [ \"$1\" = \"pr\" ] && [ \"$2\" = \"list\" ]; then\n" +
			"  echo '[]'\n" +
			"  exit 0\n" +
			"fi\n" +
			"echo 'https://github.com/example/fleet/pull/1'\n"
		registerFleetGHHook(t, root, script)

		repInit, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Pack:       model.PackPQC,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 0,
			Runner:     fixNginxRunner,
			Now:        fixedClock(5),
		})
		if err != nil || repInit.Summary.OpenedPRs != 1 {
			t.Fatalf("pass 1 setup failed: err=%v summary=%+v", err, repInit.Summary)
		}
		if writeErr := os.WriteFile(flagFile, []byte("1"), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		_, err = fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackPQC,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 0,
			Runner:     fixNginxRunner,
			Now:        fixedClock(5),
		})
		if err == nil {
			t.Fatal("expected gh pr view reconcile failure, got nil")
		}
		assertRedacted(t, "gh pr view reconcile error", err.Error())
	})

	t.Run("gh_pr_list_preflight_failure", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-list")
		bareOrigin := filepath.Join(root, "origin.git")
		initBareOriginDir(t, bareOrigin)
		repo := initGitRepo(t, filepath.Join(root, "svc-list"), map[string]string{
			"nginx/legacy.conf": vulnNginx,
		})
		mustGit(t, repo, "remote", "add", "origin", bareOrigin)
		mustGit(t, repo, "push", "-u", "origin", "main")
		installFailingFakeGH(t, root, stderrLines)

		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Pack:       model.PackPQC,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 0,
			Runner:     fixNginxRunner,
			Now:        fixedClock(5),
		})
		if err != nil {
			t.Fatalf("fleet.Run: %v", err)
		}
		rc := findRepoCheckpoint(t, rep.Repos, "svc-list")
		if rc.Status != fleet.RepoFailed {
			t.Fatalf("expected RepoFailed on gh pr list failure, got %+v", rc)
		}
		assertRedacted(t, "gh pr list preflight RepoCheckpoint.Error", rc.Error)
		rawCkpt, err := os.ReadFile(filepath.Join(stateDir, "checkpoint.json"))
		if err != nil {
			t.Fatalf("read checkpoint.json: %v", err)
		}
		assertRedacted(t, "gh pr list preflight checkpoint.json", string(rawCkpt))
	})
}
