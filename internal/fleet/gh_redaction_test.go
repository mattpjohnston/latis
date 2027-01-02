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
	"github.com/mattpjohnston/latis/internal/testutil"
)

func TestFleetRedactsGHErrorCredentials(t *testing.T) {
	t.Parallel()

	apiKeySecret := "demoHeader123"
	basicSecret := "demoBasic123"
	urlKeySecret := "signed-url-secret-0123456789abcdef"
	pctKeySecret := "demoSigned123"
	ghTokenSecret := "ghp" + "_SyntheticTokenValue0123456789abcdef"
	hookSecret := "demoPush123"
	jsonSecret := "ghp" + "_RawJSONSecret0123456789abcdef"
	secrets := []string{apiKeySecret, basicSecret, urlKeySecret, pctKeySecret, ghTokenSecret, hookSecret, jsonSecret}
	stderrLines := strings.Join([]string{
		"Post https://uploads.example.invalid/asset?key=" + urlKeySecret + "&%6Bey=" + pctKeySecret + "&exp=1700000000: dial tcp: connection refused",
		"gh: X-API-Key: " + apiKeySecret,
		"gh: Authorization: Basic " + basicSecret,
		"failed authenticating with " + ghTokenSecret,
	}, "\n")

	const vulnNginx = "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n"
	const fixedNginx = "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n"
	fixNginxRunner := funcRunner{
		name: "fix-nginx",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", fixedNginx)
			return migrate.AgentResponse{Output: "fixed nginx"}, nil
		},
	}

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
	runFleet := func(t *testing.T, repo, stateDir, reportPath string, resume bool) (*fleet.Report, error) {
		t.Helper()
		return fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			ReportPath: reportPath,
			Resume:     resume,
			Pack:       model.PackPQC,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 0,
			Runner:     fixNginxRunner,
			Now:        fixedClock(5),
		})
	}
	assertFleetArtifacts := func(t *testing.T, rep *fleet.Report, rc fleet.RepoCheckpoint, stateDir, reportPath, wantReason string) {
		t.Helper()
		assertSanitized(t, "RepoCheckpoint.Error", rc.Error, wantReason)
		assertSanitized(t, "Markdown output", fleet.RenderMarkdown(rep), wantReason)
		for label, path := range map[string]string{
			"fleet JSON report": reportPath,
			"checkpoint.json":   filepath.Join(stateDir, "checkpoint.json"),
		} {
			if path == "" {
				continue
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", label, err)
			}
			assertSanitized(t, label, string(raw), wantReason)
		}
		if rc.Migrate != nil && rc.Migrate.ReportPath != "" {
			raw, err := os.ReadFile(filepath.Join(stateDir, filepath.FromSlash(rc.Migrate.ReportPath)))
			if err != nil {
				t.Fatalf("read repo migrate report: %v", err)
			}
			assertSanitized(t, "per-repo migrate report", string(raw), wantReason)
		}
	}

	t.Run("gh_pr_create_failure_report_console_and_checkpoint", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir, reportPath := filepath.Join(root, "state"), filepath.Join(root, "fleet-report.json")
		repo := initGitRepo(t, filepath.Join(root, "svc-a"), map[string]string{"nginx/legacy.conf": vulnNginx})
		installFailingFakeGH(t, root, stderrLines)
		rep, err := runFleet(t, repo, stateDir, reportPath, false)
		if err != nil {
			t.Fatalf("fleet.Run: %v", err)
		}
		rc := findRepoCheckpoint(t, rep.Repos, "svc-a")
		if rc.Status != fleet.RepoFailed {
			t.Fatalf("expected RepoFailed, got %+v", rc)
		}
		assertFleetArtifacts(t, rep, rc, stateDir, reportPath, "connection refused")
	})

	t.Run("gh_pr_view_reconcile_failure_and_invalid_json", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir, modeFile := filepath.Join(root, "state-view"), filepath.Join(root, "gh-view-mode")
		repo := initGitRepo(t, filepath.Join(root, "svc-view"), map[string]string{"nginx/legacy.conf": vulnNginx})
		escapedErr := strings.ReplaceAll(stderrLines, "'", "'\\''")
		script := "#!/bin/sh\n" +
			"if [ \"$1\" = \"pr\" ] && [ \"$2\" = \"view\" ] && [ -f '" + modeFile + "' ]; then\n" +
			"  case \"$(cat '" + modeFile + "')\" in\n" +
			"    fail) printf '%s\\n' '" + escapedErr + "' >&2; exit 1 ;;\n" +
			"    badjson) printf '{\"token\":\"%s\"' '" + jsonSecret + "'; exit 0 ;;\n" +
			"  esac\n" +
			"fi\n" +
			"if [ \"$1\" = \"pr\" ] && [ \"$2\" = \"list\" ]; then echo '[]'; exit 0; fi\n" +
			"echo 'https://github.com/example/fleet/pull/1'\n"
		registerFleetGHHook(t, root, script)
		if repInit, err := runFleet(t, repo, stateDir, "", false); err != nil || repInit.Summary.OpenedPRs != 1 {
			t.Fatalf("pass 1 setup failed: err=%v summary=%+v", err, repInit.Summary)
		}
		for _, step := range []struct{ mode, want string }{{"fail", "connection refused"}, {"badjson", "invalid JSON"}} {
			if err := os.WriteFile(modeFile, []byte(step.mode), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := runFleet(t, repo, stateDir, "", true)
			if err == nil {
				t.Fatalf("expected gh pr view %s failure, got nil", step.mode)
			}
			assertSanitized(t, "gh pr view "+step.mode, err.Error(), step.want)
		}
	})

	t.Run("gh_pr_list_preflight_and_hook_rejection", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name, wantReason string
			useHook          bool
		}{
			{"gh_pr_list_preflight_failure", "connection refused", false},
			{"local_git_push_hook_rejection", "blocked by a hook or branch rule", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				root := t.TempDir()
				stateDir, reportPath := filepath.Join(root, "state"), filepath.Join(root, "report.json")
				bareOrigin := filepath.Join(root, "forbidden.git")
				initBareOriginDir(t, bareOrigin)
				repo := initGitRepo(t, filepath.Join(root, "svc"), map[string]string{"nginx/legacy.conf": vulnNginx})
				mustGit(t, repo, "remote", "add", "origin", bareOrigin)
				mustGit(t, repo, "push", "-u", "origin", "main")
				if tc.useHook {
					hook := "#!/bin/sh\necho 'X-API-Key: " + hookSecret + "' >&2\nexit 1\n"
					if err := testutil.WriteExecutableFile(filepath.Join(bareOrigin, "hooks", "pre-receive"), []byte(hook), 0o700); err != nil {
						t.Fatal(err)
					}
					installFakeGH(t, root)
				} else {
					installFailingFakeGH(t, root, stderrLines)
				}
				rep, err := runFleet(t, repo, stateDir, reportPath, false)
				if err != nil {
					t.Fatalf("fleet.Run: %v", err)
				}
				rc := findRepoCheckpoint(t, rep.Repos, "svc")
				if rc.Status != fleet.RepoFailed {
					t.Fatalf("expected RepoFailed, got %+v", rc)
				}
				assertFleetArtifacts(t, rep, rc, stateDir, reportPath, tc.wantReason)
			})
		}
	})
}
