package fleet_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/policy"
)

const (
	rsWeakNginx  = "server {\n  listen 443 ssl;\n  server_name edge.example.com;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n"
	rsFixedNginx = "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n"
	rsWeakSSH    = "KexAlgorithms curve25519-sha256\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n"
	rsFixedSSH   = "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n"
)

func installDupRefusingGH(t *testing.T, root string) string {
	t.Helper()
	tmpDir := t.TempDir()
	openedFile := filepath.Join(tmpDir, "opened-prs")
	metaFile := filepath.Join(tmpDir, "opened-prs.meta")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  pr_num="${3##*/}"
  line=$(grep "^${pr_num}|" %q 2>/dev/null | tail -n 1)
  if [ -n "$line" ]; then
    head=$(printf '%%s' "$line" | cut -d'|' -f2)
    base=$(printf '%%s' "$line" | cut -d'|' -f3)
    printf '{"state":"OPEN","headRefName":"%%s","baseRefName":"%%s"}\n' "$head" "$base"
    exit 0
  fi
  echo '{"state":"OPEN"}'
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  echo '[]'
  exit 0
fi
head=""
base=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--head" ]; then head="$2"; fi
  if [ "$1" = "--base" ]; then base="$2"; fi
  shift
done
key="$(pwd)|$head"
touch %q
if grep -qxF "$key" %q; then
  echo "a pull request for branch \"$head\" into branch \"main\" already exists" >&2
  exit 1
fi
echo "$key" >> %q
n=$(wc -l < %q | tr -d ' ')
echo "$n|$head|$base" >> %q
echo "https://github.com/example/fleet/pull/$n"
`, metaFile, openedFile, openedFile, openedFile, openedFile, metaFile)
	registerFleetGHHook(t, root, script)
	return openedFile
}

// F1: --resume must never serve a cached scan when the working tree is dirty
// (untracked files, unstaged edits, gitignored scannable files, or a dirty Pass 1
// later cleaned at the same HEAD).
func TestFleetResumeRescansDirtyWorktree(t *testing.T) {
	t.Run("untracked_weak_config", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "repo"), map[string]string{
			"main.go": "package main\n\nfunc main() {}\n",
		})

		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Now:       fixedClock(1),
		})
		if err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		rc1 := findRepoCheckpoint(t, rep1.Repos, "repo")
		if rc1.Scan == nil || rc1.Scan.ActiveFindings != 0 {
			t.Fatalf("pass 1 expected 0 findings on clean repo, got %+v", rc1.Scan)
		}

		// Add an untracked vulnerable sshd_config without advancing HEAD.
		writeRepoFile(t, repo, "sshd_config", "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\nCiphers aes128-cbc\n")

		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Resume:    true,
			Now:       fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "repo")
		if rc2.ResumedFromCache {
			t.Fatalf("dirty worktree must not resume from cache: %+v", rc2)
		}
		if rc2.Scan == nil || rc2.Scan.ActiveFindings != 2 || rc2.Scan.ErrorFindings != 1 {
			t.Fatalf("dirty worktree resume expected 2 active findings (1 error), got %+v", rc2.Scan)
		}
	})

	t.Run("modified_tracked_file", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "web"), map[string]string{
			"nginx/site.conf": rsFixedNginx,
		})

		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Now:       fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1: %v", err)
		}

		writeRepoFile(t, repo, "nginx/site.conf", rsWeakNginx)

		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Resume:    true,
			Now:       fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "web")
		if rc2.ResumedFromCache || rc2.Scan == nil || rc2.Scan.ActiveFindings == 0 {
			t.Fatalf("modified tracked file must rescan and report findings, got cached=%v scan=%+v", rc2.ResumedFromCache, rc2.Scan)
		}
	})

	t.Run("dirty_pass1_cleaned_before_pass2", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "repo"), map[string]string{
			"main.go": "package main\n\nfunc main() {}\n",
		})
		writeRepoFile(t, repo, "sshd_config", "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\nCiphers aes128-cbc\n")

		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Now:       fixedClock(1),
		})
		if err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		if rc1 := findRepoCheckpoint(t, rep1.Repos, "repo"); rc1.Scan == nil || rc1.Scan.ActiveFindings != 2 {
			t.Fatalf("pass 1 expected 2 findings on dirty tree, got %+v", rc1.Scan)
		}

		if rmErr := os.Remove(filepath.Join(repo, "sshd_config")); rmErr != nil {
			t.Fatal(rmErr)
		}

		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Resume:    true,
			Now:       fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "repo")
		if rc2.ResumedFromCache || rc2.Scan == nil || rc2.Scan.ActiveFindings != 0 {
			t.Fatalf("cleaned repo after dirty pass 1 must rescan and report 0 findings, got cached=%v scan=%+v", rc2.ResumedFromCache, rc2.Scan)
		}
	})

	t.Run("gitignored_scannable_file", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "ignored-svc"), map[string]string{
			".gitignore": "sshd_config\n",
			"main.go":    "package main\n\nfunc main() {}\n",
		})

		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Now:       fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1: %v", err)
		}

		writeRepoFile(t, repo, "sshd_config", "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\nCiphers aes128-cbc\n")

		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Resume:    true,
			Now:       fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "ignored-svc")
		if rc2.ResumedFromCache || rc2.Scan == nil || rc2.Scan.ActiveFindings != 2 {
			t.Fatalf("gitignored scannable config must invalidate cache, got cached=%v scan=%+v", rc2.ResumedFromCache, rc2.Scan)
		}
	})
}

// F2: --resume must invalidate cached repo completion whenever manifest targets,
// --include-tests, --discover, or --probe-live change.
func TestFleetResumeInvalidatesOnTargetsAndOptionChanges(t *testing.T) {
	t.Run("widened_manifest_targets", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "svc"), map[string]string{
			"nginx/site.conf":     rsWeakNginx,
			"etc/ssh/sshd_config": rsWeakSSH,
		})
		manifest := filepath.Join(root, "fleet.json")
		writeManifest := func(targets []string) {
			t.Helper()
			m := fleet.Manifest{
				Version: fleet.ManifestVersion,
				Repos:   []fleet.RepoTarget{{ID: "svc", Path: repo, Targets: targets}},
			}
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(manifest, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}

		var mu sync.Mutex
		calls := map[string]int{}
		runner := funcRunner{
			name: "targets-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mu.Lock()
				calls[req.Step.ID]++
				mu.Unlock()
				switch req.Step.ID {
				case "w2-tls-proxy":
					writeRepoFile(t, req.RepoRoot, "nginx/site.conf", rsFixedNginx)
				case "w2-ssh-kex":
					writeRepoFile(t, req.RepoRoot, "etc/ssh/sshd_config", rsFixedSSH)
				}
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		writeManifest([]string{"nginx/"})
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifest,
			StateDir:     stateDir,
			Migrate:      true,
			MaxRetries:   1,
			Runner:       runner,
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		if rc1 := findRepoCheckpoint(t, rep1.Repos, "svc"); rc1.Status != fleet.RepoCompleted || rc1.PlanSteps != 1 {
			t.Fatalf("pass 1 expected completed with 1 plan step, got %+v", rc1)
		}

		// Widen manifest scope by removing targets filter.
		writeManifest(nil)
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifest,
			StateDir:     stateDir,
			Resume:       true,
			Migrate:      true,
			MaxRetries:   1,
			Runner:       runner,
			Now:          fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "svc")
		if rc2.ResumedFromCache {
			t.Fatalf("widened manifest targets must not resume from cache: %+v", rc2)
		}
		if rc2.PlanSteps != 2 || calls["w2-ssh-kex"] != 1 {
			t.Fatalf("expected 2 plan steps and w2-ssh-kex migrated once, got plan_steps=%d calls=%v", rc2.PlanSteps, calls)
		}
		if got := mustGit(t, repo, "rev-parse", "--verify", "refs/heads/pqc/w2-ssh-kex"); got == "" {
			t.Fatal("expected pqc/w2-ssh-kex branch to exist after widened target resume")
		}
	})

	t.Run("include_tests_and_discover_changes", func(t *testing.T) {
		root := t.TempDir()
		repo := initGitRepo(t, filepath.Join(root, "svc"), map[string]string{
			"nginx/edge.conf":         rsWeakNginx,
			"tests/nginx/legacy.conf": rsWeakNginx,
		})
		stateDir := filepath.Join(root, "state")
		ctrlDir := filepath.Join(root, "ctrl")

		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Now:       fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			Resume:            true,
			IncludeTests:      true,
			DiscoverEndpoints: true,
			Now:               fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		ctrl, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          ctrlDir,
			IncludeTests:      true,
			DiscoverEndpoints: true,
			Now:               fixedClock(2),
		})
		if err != nil {
			t.Fatalf("control: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "svc")
		if rc2.ResumedFromCache {
			t.Fatalf("changing --include-tests/--discover must not resume from cache: %+v", rc2)
		}
		if rep2.Summary.TotalFindings != ctrl.Summary.TotalFindings || rep2.Summary.EndpointsDiscovered != ctrl.Summary.EndpointsDiscovered {
			t.Fatalf("resumed run findings=%d endpoints=%d, want fresh control findings=%d endpoints=%d",
				rep2.Summary.TotalFindings, rep2.Summary.EndpointsDiscovered, ctrl.Summary.TotalFindings, ctrl.Summary.EndpointsDiscovered)
		}
	})

	t.Run("probe_live_toggle", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "probe-svc"), map[string]string{
			"main.go": "package main\n\nfunc main() {}\n",
		})
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			DiscoverEndpoints: true,
			ProbeLive:         false,
			Now:               fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			Resume:            true,
			DiscoverEndpoints: true,
			ProbeLive:         true,
			ProbeTimeout:      100 * time.Millisecond,
			ProbeConcurrency:  2,
			Now:               fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		if rc2 := findRepoCheckpoint(t, rep2.Repos, "probe-svc"); rc2.ResumedFromCache {
			t.Fatalf("enabling --probe-live on --resume must not skip from cache: %+v", rc2)
		}
	})

	t.Run("interrupted_artifact_overwrite_or_missing_sarif_invalidates_cache", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "art-svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})

		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			PolicyName: string(policy.ProfileNSAHybrid2026),
			Now:        fixedClock(1),
		})
		if err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		rc1 := findRepoCheckpoint(t, rep1.Repos, "art-svc")
		if rc1.Scan == nil || rc1.Scan.CBOMSHA256 == "" || rc1.Scan.SARIFSHA256 == "" {
			t.Fatalf("pass 1 must persist CBOM and SARIF digests, got %+v", rc1.Scan)
		}

		// Simulate an interrupted run with a different policy that overwrote the CBOM on disk
		// before saving checkpoint.json; resuming Policy A MUST NOT accept the replaced CBOM!
		stubCBOM := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}` + "\n"
		if writeErr := os.WriteFile(filepath.Join(stateDir, rc1.Scan.CBOMPath), []byte(stubCBOM), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			PolicyName: string(policy.ProfileNSAHybrid2026),
			Now:        fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "art-svc")
		if rc2.ResumedFromCache {
			t.Fatalf("overwritten CBOM artifact must invalidate cache hit, got %+v", rc2)
		}
		restoredCBOM, err := os.ReadFile(filepath.Join(stateDir, rc2.Scan.CBOMPath))
		if err != nil {
			t.Fatal(err)
		}
		if string(restoredCBOM) == stubCBOM || !strings.Contains(string(restoredCBOM), "nginx/site.conf") {
			t.Fatalf("expected Policy A CBOM to be regenerated after cache invalidation, got:\n%s", string(restoredCBOM))
		}

		// Removing SARIF while leaving CBOM intact MUST also invalidate cache and regenerate SARIF!
		sarifAbs := filepath.Join(stateDir, rc2.Scan.SARIFPath)
		if rmErr := os.Remove(sarifAbs); rmErr != nil {
			t.Fatal(rmErr)
		}
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			PolicyName: string(policy.ProfileNSAHybrid2026),
			Now:        fixedClock(3),
		})
		if err != nil {
			t.Fatalf("pass 3: %v", err)
		}
		if rc3 := findRepoCheckpoint(t, rep3.Repos, "art-svc"); rc3.ResumedFromCache {
			t.Fatalf("missing SARIF artifact must invalidate cache hit, got %+v", rc3)
		}
		if _, statErr := os.Stat(sarifAbs); statErr != nil {
			t.Fatalf("expected SARIF artifact regenerated after cache invalidation: %v", statErr)
		}
	})

	t.Run("damaged_migrate_report_invalidates_and_rebuilds_cleanly", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "rep-svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		calls := 0
		runner := funcRunner{
			name: "report-check-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				calls++
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", rsFixedNginx)
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		rc1 := findRepoCheckpoint(t, rep1.Repos, "rep-svc")
		if rc1.Migrate == nil || rc1.Migrate.ReportPath == "" || rc1.Migrate.ReportSHA256 == "" {
			t.Fatalf("pass 1 must persist migrate report path & digest, got %+v", rc1.Migrate)
		}

		// Corrupt the persisted migrate report while keeping the verified remediation branch intact.
		if writeErr := os.WriteFile(filepath.Join(stateDir, rc1.Migrate.ReportPath), []byte("corrupted\n"), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 failed: err=%v rep=%+v", err, rep2)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "rep-svc")
		if rc2.ResumedFromCache {
			t.Fatalf("corrupted migrate report must invalidate cache hit, got %+v", rc2)
		}
		if calls != 1 {
			t.Fatalf("expected verified branch reuse without re-running agent (calls=1), got %d", calls)
		}
		if rc2.Migrate == nil || rc2.Migrate.ReportPath != "" || rc2.Migrate.ReportSHA256 != "" {
			t.Fatalf("rebuilt MigrateSummary must clear damaged report reference, got %+v", rc2.Migrate)
		}

		// Pass 3 must now resume cleanly from cache without repeatedly invalidating.
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(3),
		})
		if err != nil || rep3.HasFailures() {
			t.Fatalf("pass 3 failed: err=%v rep=%+v", err, rep3)
		}
		if rc3 := findRepoCheckpoint(t, rep3.Repos, "rep-svc"); !rc3.ResumedFromCache {
			t.Fatalf("pass 3 expected clean cache hit after rebuilding summary, got %+v", rc3)
		}
	})
}

// F3: --resume must invalidate cached repo scans when the Latis tool version changes
// or when resuming a legacy v1 checkpoint written without a tool-versioned resume key.
func TestFleetResumeInvalidatesOnToolVersionChange(t *testing.T) {
	crlfSSHConfig := "Host bastion\r\n    KexAlgorithms mlkem768x25519-sha256\r\nHost *\r\n    KexAlgorithms curve25519-sha256\r\n"

	t.Run("version_string_upgrade", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "ssh-repo"), map[string]string{
			"ssh_config": crlfSSHConfig,
		})

		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Version:   "0.1.0",
			Now:       fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1: %v", err)
		}

		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Resume:    true,
			Version:   "0.2.0",
			Now:       fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "ssh-repo")
		if rc2.ResumedFromCache {
			t.Fatalf("tool version change 0.1.0 -> 0.2.0 must invalidate resume cache: %+v", rc2)
		}
		if rc2.Scan == nil || rc2.Scan.ActiveFindings != 1 || rc2.Scan.ErrorFindings != 1 {
			t.Fatalf("expected 1 finding (1 error) on CRLF ssh_config, got %+v", rc2.Scan)
		}
	})

	t.Run("legacy_checkpoint_without_resume_key_rescans", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "ssh-repo"), map[string]string{
			"ssh_config": crlfSSHConfig,
		})
		headSHA := mustGit(t, repo, "rev-parse", "HEAD")

		// Seed a legacy v1 checkpoint mirroring de2138b's fail-open scan (0 findings, no resume_key).
		if err := os.MkdirAll(filepath.Join(stateDir, "cboms"), 0o750); err != nil {
			t.Fatal(err)
		}
		emptyCBOM := `{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"metadata":{"component":{"type":"application","name":"ssh-repo"}},"components":[]}`
		if err := os.WriteFile(filepath.Join(stateDir, "cboms", "ssh-repo.cbom.json"), []byte(emptyCBOM), 0o600); err != nil {
			t.Fatal(err)
		}
		legacyCkpt := map[string]any{
			"version":    "1",
			"fleet_name": "latis-fleet",
			"policy":     string(policy.ProfileNSAHybrid2026),
			"state_dir":  stateDir,
			"created_at": "2026-12-14T00:00:00Z",
			"updated_at": "2026-12-14T00:00:00Z",
			"budget":     map[string]any{},
			"usage":      map[string]any{},
			"repos": map[string]any{
				"ssh-repo": map[string]any{
					"repo_id":     "ssh-repo",
					"repo_path":   repo,
					"base_branch": "main",
					"policy":      string(policy.ProfileNSAHybrid2026),
					"head_sha":    headSHA,
					"status":      "completed",
					"scan": map[string]any{
						"files_scanned":   1,
						"active_findings": 0,
						"error_findings":  0,
						"assets_count":    0,
						"cbom_path":       "cboms/ssh-repo.cbom.json",
					},
					"plan_steps": 0,
					"updated_at": "2026-12-14T00:00:00Z",
				},
			},
			"prs": map[string]any{},
		}
		raw, err := json.MarshalIndent(legacyCkpt, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if writeErr := os.WriteFile(filepath.Join(stateDir, "checkpoint.json"), raw, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Resume:    true,
			Now:       fixedClock(2),
		})
		if err != nil {
			t.Fatalf("resume over legacy checkpoint: %v", err)
		}
		rc := findRepoCheckpoint(t, rep.Repos, "ssh-repo")
		if rc.ResumedFromCache {
			t.Fatalf("legacy checkpoint without tool version must not skip on --resume: %+v", rc)
		}
		if rc.Scan == nil || rc.Scan.ActiveFindings != 1 || rc.Scan.ErrorFindings != 1 {
			t.Fatalf("expected rescan to catch CRLF ssh_config (1 finding, 1 error), got %+v", rc.Scan)
		}
	})
}

// F4: Default runs without --resume must preserve the centralized PR tracker and
// enforce cumulative --max-open-prs across runs.
func TestFleetNonResumePreservesPRTrackerAndOpenPRBudget(t *testing.T) {
	nginxFixer := funcRunner{
		name: "f4-fixer",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			writeRepoFile(t, req.RepoRoot, "nginx/site.conf", rsFixedNginx)
			return migrate.AgentResponse{Output: "fixed"}, nil
		},
	}

	t.Run("rerun_without_resume_enforces_max_open_prs", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		openedFile := installDupRefusingGH(t, root)
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})

		opts := fleet.Options{
			RepoPaths:  []string{repoA, repoB},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     nginxFixer,
			Now:        fixedClock(1),
		}

		rep1, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("run 1: %v", err)
		}
		if rep1.Summary.OpenedPRs != 1 || findRepoCheckpoint(t, rep1.Repos, "a-svc").Status != fleet.RepoCompleted ||
			findRepoCheckpoint(t, rep1.Repos, "b-svc").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("unexpected run 1 state: summary=%+v repos=%+v", rep1.Summary, rep1.Repos)
		}

		// Run 2: exact same invocation without --resume.
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("run 2: %v", err)
		}
		raw, err := os.ReadFile(openedFile)
		if err != nil {
			t.Fatalf("read opened PR log: %v", err)
		}
		realPRs := len(strings.Fields(string(raw)))
		if realPRs != 1 {
			t.Fatalf("expected exactly 1 PR opened across two runs with --max-open-prs 1, got %d:\n%s", realPRs, string(raw))
		}
		if rep2.HasFailures() {
			t.Fatalf("run 2 should not fail on already-opened PR: repos=%+v", rep2.Repos)
		}
		if rep2.Summary.OpenedPRs != 1 || rep2.Summary.TotalTrackedPRs != 1 {
			t.Fatalf("expected checkpoint to retain 1 opened PR, got summary=%+v", rep2.Summary)
		}
		if got := findRepoCheckpoint(t, rep2.Repos, "b-svc").Status; got != fleet.RepoBudgetDeferred {
			t.Fatalf("b-svc should stay budget_deferred under --max-open-prs 1, got %s", got)
		}
	})

	t.Run("inventory_without_resume_preserves_tracked_prs", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "r1"), map[string]string{"nginx/site.conf": rsWeakNginx})

		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			MaxRetries: 1,
			Runner:     nginxFixer,
			Now:        fixedClock(1),
		}); err != nil {
			t.Fatalf("migrate run: %v", err)
		}
		before, err := fleet.ListPRs(stateDir, "all")
		if err != nil {
			t.Fatalf("ListPRs before: %v", err)
		}
		if len(before) != 1 {
			t.Fatalf("expected 1 tracked PR before inventory run, got %d", len(before))
		}

		// Plain inventory run without --resume must not erase tracked PRs.
		if _, invErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Now:       fixedClock(2),
		}); invErr != nil {
			t.Fatalf("inventory run: %v", invErr)
		}
		after, err := fleet.ListPRs(stateDir, "all")
		if err != nil {
			t.Fatalf("ListPRs after: %v", err)
		}
		if len(after) != len(before) || after[0].Key != before[0].Key || after[0].CommitSHA != before[0].CommitSHA {
			t.Fatalf("inventory run without --resume lost tracked PRs: before=%+v after=%+v", before, after)
		}
	})
}

// F5 (and Codex b): --resume must verify remediation branch CommitSHA and VerifiedTreeSHA
// on both completed repos and deferred repos, re-running any reset or missing branch.
func TestFleetResumeReverifiesResetRemediationBranch(t *testing.T) {
	t.Run("completed_repo_local_branch_reset", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "done-svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		calls := 0
		runner := funcRunner{
			name: "f5-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				calls++
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", rsFixedNginx)
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		opts := fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}
		if _, err := fleet.Run(t.Context(), opts); err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		mainSHA := mustGit(t, repo, "rev-parse", "main")
		mustGit(t, repo, "branch", "-f", "pqc/w2-tls-proxy", "main")

		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "done-svc")
		if rc2.ResumedFromCache {
			t.Fatalf("completed repo with reset remediation branch must not skip from cache: %+v", rc2)
		}
		if calls != 2 {
			t.Fatalf("expected remediation step to re-run (calls=2), got calls=%d", calls)
		}
		branchNow := mustGit(t, repo, "rev-parse", "pqc/w2-tls-proxy")
		if branchNow == mainSHA {
			t.Fatalf("pqc/w2-tls-proxy still points at unremediated main %s", mainSHA)
		}
		if len(rep2.PRs) != 1 || rep2.PRs[0].CommitSHA != branchNow {
			t.Fatalf("expected tracked PR commit %s, got %+v", branchNow, rep2.PRs)
		}
		if preserved := mustGit(t, repo, "for-each-ref", "--format=%(refname)", "refs/latis/preserved"); preserved != "" {
			t.Fatalf("reset-to-base branch must not create bogus preservation refs, got:\n%s", preserved)
		}
	})

	t.Run("completed_repo_opened_pr_branch_reset", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		installFakeGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "open-svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		calls := 0
		runner := funcRunner{
			name: "f5-open-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				calls++
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", rsFixedNginx)
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		opts := fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}
		if _, err := fleet.Run(t.Context(), opts); err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		mainSHA := mustGit(t, repo, "rev-parse", "main")
		mustGit(t, repo, "branch", "-f", "pqc/w2-tls-proxy", "main")

		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		if rc2 := findRepoCheckpoint(t, rep2.Repos, "open-svc"); rc2.ResumedFromCache || calls != 2 {
			t.Fatalf("expected re-verification on reset opened-PR branch, got cached=%v calls=%d", rc2.ResumedFromCache, calls)
		}
		if got := mustGit(t, repo, "rev-parse", "pqc/w2-tls-proxy"); got == mainSHA {
			t.Fatalf("pqc/w2-tls-proxy still points at unremediated main %s", mainSHA)
		}
	})

	t.Run("deferred_repo_prereq_branch_reset", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "stack-svc"), map[string]string{
			"deploy/Dockerfile": "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n",
			"nginx/site.conf":   rsWeakNginx,
		})
		var mu sync.Mutex
		var calls []string
		runner := funcRunner{
			name: "codexb-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mu.Lock()
				calls = append(calls, req.Step.ID)
				mu.Unlock()
				switch req.Step.ID {
				case "w1-runtime-floors":
					writeRepoFile(t, req.RepoRoot, "deploy/Dockerfile", "FROM alpine:3.22\nRUN apk add openssl=3.5.0-r0\n")
				case "w2-tls-proxy":
					writeRepoFile(t, req.RepoRoot, "nginx/site.conf", rsFixedNginx)
				}
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			Budget:     fleet.Budget{MaxWave: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		})
		if err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		if got := findRepoCheckpoint(t, rep1.Repos, "stack-svc").Status; got != fleet.RepoBudgetDeferred {
			t.Fatalf("pass 1 status = %s, want budget_deferred", got)
		}

		mustGit(t, repo, "branch", "-f", "pqc/w1-runtime-floors", "main")
		calls = nil

		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			Budget:     fleet.Budget{MaxWave: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		}); err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		if len(calls) != 2 || calls[0] != "w1-runtime-floors" || calls[1] != "w2-tls-proxy" {
			t.Fatalf("expected w1-runtime-floors re-run before w2-tls-proxy, got calls=%v", calls)
		}
		w1 := mustGit(t, repo, "rev-parse", "pqc/w1-runtime-floors")
		if w1 == mustGit(t, repo, "rev-parse", "main") {
			t.Fatal("pqc/w1-runtime-floors still points at unremediated main")
		}
		if parent := mustGit(t, repo, "rev-parse", "pqc/w2-tls-proxy^"); parent != w1 {
			t.Fatalf("w2 stacked on %s, want re-verified w1 %s", parent, w1)
		}
	})

	t.Run("unpushed_developer_commit_preserved_under_latis_preserved_ref", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "dev-svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		calls := 0
		runner := funcRunner{
			name: "preserve-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				calls++
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", rsFixedNginx)
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		opts := fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}
		if rep1, err := fleet.Run(t.Context(), opts); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}

		// Developer checks out the verified remediation branch, adds an unpushed commit, and returns to main.
		mustGit(t, repo, "checkout", "-q", "pqc/w2-tls-proxy")
		writeRepoFile(t, repo, "REVIEW_NOTE.txt", "important developer note\n")
		mustGit(t, repo, "add", "REVIEW_NOTE.txt")
		mustGit(t, repo, "commit", "-qm", "unpushed developer tweak")
		devSHA := mustGit(t, repo, "rev-parse", "HEAD")
		mustGit(t, repo, "checkout", "-q", "main")

		// Pass 2 invalidates verification because branch SHA drifted, re-verifies the branch,
		// AND preserves the developer's unpushed commit under refs/latis/preserved/<branch>-<shortSHA>.
		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 failed: err=%v rep=%+v", err, rep2)
		}
		if rc2 := findRepoCheckpoint(t, rep2.Repos, "dev-svc"); rc2.ResumedFromCache || calls != 2 {
			t.Fatalf("expected reverification on drifted branch, got cached=%v calls=%d", rc2.ResumedFromCache, calls)
		}
		preservedRef := "refs/latis/preserved/pqc/w2-tls-proxy-" + devSHA[:12]
		if gotPreserved := mustGit(t, repo, "rev-parse", "--verify", preservedRef); gotPreserved != devSHA {
			t.Fatalf("expected %s to point at developer commit %s, got %s", preservedRef, devSHA, gotPreserved)
		}
		if gotNote := mustGit(t, repo, "show", preservedRef+":REVIEW_NOTE.txt"); gotNote != "important developer note" {
			t.Fatalf("expected preserved commit file content, got %q", gotNote)
		}
	})
}
