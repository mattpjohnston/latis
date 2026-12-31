package fleet_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/probe"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func initOriginRemote(t *testing.T, repoDir string) string {
	t.Helper()
	bareDir := filepath.Join(t.TempDir(), "origin.git")
	cmd := exec.CommandContext(t.Context(), "git", "init", "-q", "--bare", bareDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init --bare: %v (%s)", err, string(out))
	}
	mustGit(t, repoDir, "remote", "add", "origin", bareDir)
	mustGit(t, repoDir, "push", "-q", "origin", "main")
	return bareDir
}

func buildLatisCLI(t *testing.T, outPath string, extraArgs ...string) {
	t.Helper()
	args := []string{
		"build",
		"-tags=grammar_subset,grammar_subset_python,grammar_subset_java,grammar_subset_kotlin,grammar_subset_rust,grammar_subset_javascript,grammar_subset_typescript,grammar_subset_tsx,grammar_subset_hcl,nethttpomithttp2",
		"-gcflags=github.com/mattpjohnston/latis/...=-l",
	}
	args = append(args, extraArgs...)
	args = append(args, "-o", outPath, "../../cmd/latis")
	cmd := exec.CommandContext(t.Context(), "go", args...)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go %v: %v\n%s", args, err, string(out))
	}
}

func runLatisCLICmd(t *testing.T, bin string, args ...string) (string, string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), bin, args...)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// V1: Untracked files, gitignored editor/state files, and in-repo .latis-fleet must not
// cause --resume to forget finished migration steps or mask prior plateaus.
func TestFleetResumeUntrackedFilesDoNotLivelockOrMaskPlateau(t *testing.T) {
	t.Run("untracked_file_completes_across_passes", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "svc"), map[string]string{
			"nginx/site.conf":     rsWeakNginx,
			"etc/ssh/sshd_config": rsWeakSSH,
		})
		writeRepoFile(t, repo, "notes.txt", "scratch notes\n")

		var mu sync.Mutex
		var calls []string
		runner := funcRunner{
			name: "v1-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mu.Lock()
				calls = append(calls, req.Step.ID)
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

		opts := fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			Budget:     fleet.Budget{MaxSteps: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}
		rep1, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		if got := findRepoCheckpoint(t, rep1.Repos, "svc").Status; got != fleet.RepoBudgetDeferred {
			t.Fatalf("pass 1 status = %s, want budget_deferred", got)
		}

		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		if got := findRepoCheckpoint(t, rep2.Repos, "svc").Status; got != fleet.RepoCompleted {
			t.Fatalf("pass 2 status = %s, want completed (calls=%v)", got, calls)
		}

		opts.Now = fixedClock(3)
		rep3, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 3: %v", err)
		}
		rc3 := findRepoCheckpoint(t, rep3.Repos, "svc")
		if rc3.Status != fleet.RepoCompleted || !rc3.ResumedFromCache {
			t.Fatalf("pass 3 expected completed+cached, got status=%s cached=%v", rc3.Status, rc3.ResumedFromCache)
		}
		if len(calls) != 2 {
			t.Fatalf("expected exactly 2 agent calls across 3 passes, got %v", calls)
		}
		for _, br := range []string{"refs/heads/pqc/w2-ssh-kex", "refs/heads/pqc/w2-tls-proxy"} {
			if mustGit(t, repo, "rev-parse", "--verify", br) == "" {
				t.Fatalf("expected branch %s to exist", br)
			}
		}
	})

	t.Run("gitignored_state_dir_in_repo_root", func(t *testing.T) {
		root := t.TempDir()
		openedFile := installDupRefusingGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "app"), map[string]string{
			".gitignore":      ".latis-fleet/\n",
			"nginx/site.conf": rsWeakNginx,
		})
		stateDir := filepath.Join(repo, fleet.DefaultStateDir)

		calls := 0
		runner := funcRunner{
			name: "v1-state-fixer",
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
		rep1, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		if rep1.HasFailures() || findRepoCheckpoint(t, rep1.Repos, "app").Status != fleet.RepoCompleted {
			t.Fatalf("pass 1 expected completed without failures, got %+v", rep1.Repos)
		}

		opts.Resume = true
		for pass := 2; pass <= 3; pass++ {
			opts.Now = fixedClock(pass)
			rep, runErr := fleet.Run(t.Context(), opts)
			if runErr != nil {
				t.Fatalf("pass %d: %v", pass, runErr)
			}
			rc := findRepoCheckpoint(t, rep.Repos, "app")
			if rep.HasFailures() || rc.Status != fleet.RepoCompleted || !rc.ResumedFromCache {
				t.Fatalf("pass %d expected completed+cached, got status=%s cached=%v err=%q", pass, rc.Status, rc.ResumedFromCache, rc.Error)
			}
		}
		if calls != 1 {
			t.Fatalf("expected 1 agent call across 3 passes, got %d", calls)
		}
		raw, _ := os.ReadFile(openedFile)
		if got := len(strings.Fields(string(raw))); got != 1 {
			t.Fatalf("expected 1 real PR created, got %d", got)
		}
	})

	t.Run("plateau_not_masked_to_budget_deferred_with_untracked_file", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		repoZ := initGitRepo(t, filepath.Join(root, "z-svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		writeRepoFile(t, repoA, "notes.txt", "local notes\n")

		manifestPath := filepath.Join(root, "fleet.json")
		writeManifest := func(repos []fleet.RepoTarget) {
			t.Helper()
			b, err := json.Marshal(fleet.Manifest{Version: fleet.ManifestVersion, Repos: repos})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(manifestPath, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}

		noFix := funcRunner{
			name: "v1-nofix",
			fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
				return migrate.AgentResponse{Output: "no-op"}, nil
			},
		}
		goodFix := funcRunner{
			name: "v1-fix",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", rsFixedNginx)
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		writeManifest([]fleet.RepoTarget{{ID: "a-svc", Path: repoA}})
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Migrate:      true,
			Budget:       fleet.Budget{MaxRepos: 1},
			MaxRetries:   0,
			Runner:       noFix,
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		if !rep1.HasFailures() || findRepoCheckpoint(t, rep1.Repos, "a-svc").Status != fleet.RepoPlateau {
			t.Fatalf("pass 1 expected a-svc plateau, got %+v", rep1.Repos)
		}

		writeManifest([]fleet.RepoTarget{
			{ID: "a-svc", Path: repoA},
			{ID: "z-svc", Path: repoZ, Priority: 10},
		})
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       true,
			Migrate:      true,
			Budget:       fleet.Budget{MaxRepos: 1},
			MaxRetries:   0,
			Runner:       goodFix,
			Now:          fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		if !rep2.HasFailures() || findRepoCheckpoint(t, rep2.Repos, "a-svc").Status != fleet.RepoPlateau {
			t.Fatalf("pass 2 must keep a-svc plateau (not mask as budget_deferred), got hasFailures=%v repos=%+v", rep2.HasFailures(), rep2.Repos)
		}
		if findRepoCheckpoint(t, rep2.Repos, "z-svc").Status != fleet.RepoCompleted {
			t.Fatalf("pass 2 expected z-svc completed, got %+v", rep2.Repos)
		}
	})
}

// V2: Upgrading over a 05676e4 checkpoint or resetting an open-PR branch with a real
// origin remote and dup-refusing gh must converge cleanly across repeated --resume passes.
func TestFleetResumeOpenPRUpgradeAndResetWithOrigin(t *testing.T) {
	t.Run("upgrade_over_legacy_05676e4_checkpoint_with_origin", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		openedFile := installDupRefusingGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		bareOrigin := initOriginRemote(t, repo)

		calls := 0
		runner := funcRunner{
			name: "v2-upgrade-fixer",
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
		rep1, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		if rep1.HasFailures() || findRepoCheckpoint(t, rep1.Repos, "svc").Status != fleet.RepoCompleted {
			t.Fatalf("pass 1 failed: %+v", rep1.Repos)
		}
		origCommit := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/w2-tls-proxy")

		// Strip resume_key, plan_step_branches, and verified_inputs from checkpoint.json to match 05676e4's schema.
		ckptPath := filepath.Join(stateDir, "checkpoint.json")
		rawCkpt, err := os.ReadFile(ckptPath)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if unmarshalErr := json.Unmarshal(rawCkpt, &doc); unmarshalErr != nil {
			t.Fatal(unmarshalErr)
		}
		reposMap := doc["repos"].(map[string]any)
		svcEntry := reposMap["svc"].(map[string]any)
		delete(svcEntry, "resume_key")
		delete(svcEntry, "plan_step_branches")
		prsMap := doc["prs"].(map[string]any)
		prEntry := prsMap["svc/w2-tls-proxy"].(map[string]any)
		delete(prEntry, "verified_inputs")
		stripped, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if writeErr := os.WriteFile(ckptPath, stripped, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		// Pass 2: upgrade resume cannot trust a legacy PR without verified_inputs (W2 fail-closed),
		// so it re-verifies the step once under the new binary's rules, updates origin via
		// --force-with-lease, and reuses the existing open PR without creating a duplicate.
		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "svc")
		if rep2.HasFailures() || rc2.Status != fleet.RepoCompleted || rc2.ResumedFromCache {
			t.Fatalf("pass 2 expected completed (not cached), got hasFailures=%v status=%s cached=%v err=%q",
				rep2.HasFailures(), rc2.Status, rc2.ResumedFromCache, rc2.Error)
		}

		// Pass 3: steady-state resume hits cache cleanly with zero extra agent or gh calls.
		opts.Now = fixedClock(3)
		rep3, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 3: %v", err)
		}
		rc3 := findRepoCheckpoint(t, rep3.Repos, "svc")
		if rep3.HasFailures() || rc3.Status != fleet.RepoCompleted || !rc3.ResumedFromCache {
			t.Fatalf("pass 3 expected completed+cached, got status=%s cached=%v", rc3.Status, rc3.ResumedFromCache)
		}

		newLocal := mustGit(t, repo, "rev-parse", "refs/heads/pqc/w2-tls-proxy")
		newOrigin := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/w2-tls-proxy")
		if newLocal == "" || newLocal != newOrigin {
			t.Fatalf("expected synchronized local and origin commits after upgrade lease update: local=%s origin=%s (orig=%s)", newLocal, newOrigin, origCommit)
		}
		if len(rep3.PRs) != 1 || rep3.PRs[0].CommitSHA != newLocal || rep3.PRs[0].Status != fleet.PRStatusOpened {
			t.Fatalf("expected tracked open PR updated to %s, got %+v", newLocal, rep3.PRs)
		}
		if calls != 2 {
			t.Fatalf("expected 2 agent calls (pass 1 + pass 2 fail-closed upgrade re-verify), got %d", calls)
		}
		openedRaw, _ := os.ReadFile(openedFile)
		if got := len(strings.Fields(string(openedRaw))); got != 1 {
			t.Fatalf("expected 1 real PR created, got %d", got)
		}
	})

	t.Run("branch_reset_with_open_prs_and_origin_converges", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		openedFile := installDupRefusingGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		bareOrigin := initOriginRemote(t, repo)

		calls := 0
		runner := funcRunner{
			name: "v2-reset-fixer",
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

		// Pass 2: re-verifies branch, updates origin via --force-with-lease, preserves existing open PR URL.
		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "svc")
		if rep2.HasFailures() || rc2.Status != fleet.RepoCompleted || rc2.ResumedFromCache {
			t.Fatalf("pass 2 expected re-verified completion, got hasFailures=%v status=%s cached=%v err=%q",
				rep2.HasFailures(), rc2.Status, rc2.ResumedFromCache, rc2.Error)
		}
		newLocal := mustGit(t, repo, "rev-parse", "refs/heads/pqc/w2-tls-proxy")
		newOrigin := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/w2-tls-proxy")
		if newLocal == mainSHA || newLocal != newOrigin {
			t.Fatalf("expected local and origin updated off main: main=%s local=%s origin=%s", mainSHA, newLocal, newOrigin)
		}
		if len(rep2.PRs) != 1 || rep2.PRs[0].CommitSHA != newLocal || rep2.PRs[0].Status != fleet.PRStatusOpened {
			t.Fatalf("expected tracked open PR updated to %s, got %+v", newLocal, rep2.PRs)
		}

		// Passes 3 and 4: converge to cached completion with zero extra agent or gh calls.
		for pass := 3; pass <= 4; pass++ {
			opts.Now = fixedClock(pass)
			rep, runErr := fleet.Run(t.Context(), opts)
			if runErr != nil {
				t.Fatalf("pass %d: %v", pass, runErr)
			}
			rc := findRepoCheckpoint(t, rep.Repos, "svc")
			if rep.HasFailures() || rc.Status != fleet.RepoCompleted || !rc.ResumedFromCache {
				t.Fatalf("pass %d expected completed+cached, got status=%s cached=%v", pass, rc.Status, rc.ResumedFromCache)
			}
		}
		if calls != 2 {
			t.Fatalf("expected 2 agent calls (pass 1 + pass 2 re-verify), got %d", calls)
		}
		openedRaw, _ := os.ReadFile(openedFile)
		if got := len(strings.Fields(string(openedRaw))); got != 1 {
			t.Fatalf("expected 1 real PR created (no duplicate gh pr create), got %d", got)
		}
	})

	t.Run("base_branch_moved_updates_existing_open_pr_with_origin", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		openedFile := installDupRefusingGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		bareOrigin := initOriginRemote(t, repo)

		calls := 0
		runner := funcRunner{
			name: "v2-move-fixer",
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
		writeRepoFile(t, repo, "README.md", "docs update\n")
		mustGit(t, repo, "add", "README.md")
		mustGit(t, repo, "commit", "-m", "docs")
		mustGit(t, repo, "push", "-q", "origin", "main")
		newMain := mustGit(t, repo, "rev-parse", "main")

		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		if rep2.HasFailures() || findRepoCheckpoint(t, rep2.Repos, "svc").Status != fleet.RepoCompleted {
			t.Fatalf("pass 2 failed after main moved: %+v", rep2.Repos)
		}
		if parent := mustGit(t, repo, "rev-parse", "refs/heads/pqc/w2-tls-proxy^"); parent != newMain {
			t.Fatalf("expected updated PR branch parent=%s, got %s", newMain, parent)
		}
		if got := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/w2-tls-proxy"); got != mustGit(t, repo, "rev-parse", "refs/heads/pqc/w2-tls-proxy") {
			t.Fatalf("expected origin PR branch synced to local commit")
		}
		opts.Now = fixedClock(3)
		rep3, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 3: %v", err)
		}
		if !findRepoCheckpoint(t, rep3.Repos, "svc").ResumedFromCache || calls != 2 {
			t.Fatalf("pass 3 expected cached with 2 total calls, got cached=%v calls=%d", findRepoCheckpoint(t, rep3.Repos, "svc").ResumedFromCache, calls)
		}
		openedRaw, _ := os.ReadFile(openedFile)
		if got := len(strings.Fields(string(openedRaw))); got != 1 {
			t.Fatalf("expected 1 real PR created, got %d", got)
		}
	})
}

// V3 (rest of F1): Uncommitted edits missed by git status / ShouldScanPath prediction
// (gitignored SSH Include, extensionless drop-in, --assume-unchanged/--skip-worktree,
// submodule-gitignored file, and repo nested below a "build" directory) must rescan.
func TestFleetResumeCatchesAllUncommittedContentEdits(t *testing.T) {
	t.Run("gitignored_ssh_include", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			".gitignore": "ssh.d/\n",
			"ssh_config": "Include ssh.d/*\nHost *\n  KexAlgorithms mlkem768x25519-sha256\n",
		})
		if _, err := fleet.Run(t.Context(), fleet.Options{RepoPaths: []string{repo}, StateDir: stateDir, Now: fixedClock(1)}); err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		writeRepoFile(t, repo, "ssh.d/00-legacy", "Host *\n  KexAlgorithms curve25519-sha256\n")
		rep2, err := fleet.Run(t.Context(), fleet.Options{RepoPaths: []string{repo}, StateDir: stateDir, Resume: true, Now: fixedClock(2)})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc := findRepoCheckpoint(t, rep2.Repos, "r")
		if rc.ResumedFromCache || rc.Scan == nil || rc.Scan.ErrorFindings != 1 {
			t.Fatalf("gitignored SSH Include edit must invalidate cache and report 1 error, got cached=%v scan=%+v", rc.ResumedFromCache, rc.Scan)
		}
	})

	t.Run("gitignored_sshd_dropin_no_ext", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			".gitignore":  "sshd_config.d/\n",
			"sshd_config": "Include sshd_config.d/*\nKexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		})
		if _, err := fleet.Run(t.Context(), fleet.Options{RepoPaths: []string{repo}, StateDir: stateDir, Now: fixedClock(1)}); err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		writeRepoFile(t, repo, "sshd_config.d/00-local", "KexAlgorithms curve25519-sha256\n")
		rep2, err := fleet.Run(t.Context(), fleet.Options{RepoPaths: []string{repo}, StateDir: stateDir, Resume: true, Now: fixedClock(2)})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc := findRepoCheckpoint(t, rep2.Repos, "r")
		if rc.ResumedFromCache || rc.Scan == nil || rc.Scan.ErrorFindings != 1 {
			t.Fatalf("gitignored sshd drop-in must invalidate cache and report 1 error, got cached=%v scan=%+v", rc.ResumedFromCache, rc.Scan)
		}
	})

	t.Run("assume_unchanged_and_skip_worktree_edit", func(t *testing.T) {
		for _, flag := range []string{"--assume-unchanged", "--skip-worktree"} {
			t.Run(strings.TrimPrefix(flag, "--"), func(t *testing.T) {
				root := t.TempDir()
				stateDir := filepath.Join(root, "state")
				repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
					"sshd_config": rsFixedSSH,
				})
				if _, err := fleet.Run(t.Context(), fleet.Options{RepoPaths: []string{repo}, StateDir: stateDir, Now: fixedClock(1)}); err != nil {
					t.Fatalf("pass 1: %v", err)
				}
				mustGit(t, repo, "update-index", flag, "sshd_config")
				writeRepoFile(t, repo, "sshd_config", rsWeakSSH)
				rep2, err := fleet.Run(t.Context(), fleet.Options{RepoPaths: []string{repo}, StateDir: stateDir, Resume: true, Now: fixedClock(2)})
				if err != nil {
					t.Fatalf("pass 2: %v", err)
				}
				rc := findRepoCheckpoint(t, rep2.Repos, "r")
				if rc.ResumedFromCache || rc.Scan == nil || rc.Scan.ErrorFindings != 1 {
					t.Fatalf("%s edit must invalidate cache and report 1 error, got cached=%v scan=%+v", flag, rc.ResumedFromCache, rc.Scan)
				}
			})
		}
	})

	t.Run("submodule_gitignored_weak_config", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		subSrc := initGitRepo(t, filepath.Join(root, "subsrc"), map[string]string{
			".gitignore": "sshd_config\n",
			"README.md":  "sub\n",
		})
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"main.go": "package main\n\nfunc main() {}\n",
		})
		cmd := exec.CommandContext(t.Context(), "git", "-c", "protocol.file.allow=always", "-c", "commit.gpgsign=false", "-C", repo, "submodule", "add", "-q", subSrc, "sub")
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t.invalid")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git submodule add: %v (%s)", err, string(out))
		}
		mustGit(t, repo, "commit", "-m", "add submodule")

		if _, err := fleet.Run(t.Context(), fleet.Options{RepoPaths: []string{repo}, StateDir: stateDir, Now: fixedClock(1)}); err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		writeRepoFile(t, repo, "sub/sshd_config", "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\nCiphers aes128-cbc\n")
		rep2, err := fleet.Run(t.Context(), fleet.Options{RepoPaths: []string{repo}, StateDir: stateDir, Resume: true, Now: fixedClock(2)})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc := findRepoCheckpoint(t, rep2.Repos, "r")
		if rc.ResumedFromCache || rc.Scan == nil || rc.Scan.ActiveFindings != 2 || rc.Scan.ErrorFindings != 1 {
			t.Fatalf("submodule-ignored weak config must invalidate cache, got cached=%v scan=%+v", rc.ResumedFromCache, rc.Scan)
		}
	})

	t.Run("repo_under_build_parent_dir", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		mono := initGitRepo(t, filepath.Join(root, "mono"), map[string]string{
			".gitignore":        "sshd_config\n",
			"build/svc/main.go": "package main\n\nfunc main() {}\n",
		})
		svcDir := filepath.Join(mono, "build", "svc")
		if _, err := fleet.Run(t.Context(), fleet.Options{RepoPaths: []string{svcDir}, StateDir: stateDir, Now: fixedClock(1)}); err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		writeRepoFile(t, svcDir, "sshd_config", "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\nCiphers aes128-cbc\n")
		rep2, err := fleet.Run(t.Context(), fleet.Options{RepoPaths: []string{svcDir}, StateDir: stateDir, Resume: true, Now: fixedClock(2)})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc := findRepoCheckpoint(t, rep2.Repos, "svc")
		if rc.ResumedFromCache || rc.Scan == nil || rc.Scan.ActiveFindings != 2 || rc.Scan.ErrorFindings != 1 {
			t.Fatalf("repo under mono/build/svc must catch ignored weak sshd_config, got cached=%v scan=%+v", rc.ResumedFromCache, rc.Scan)
		}
	})
}

// V4 (rest of F3): Two distinct -buildvcs=false binaries with the same default version string
// and rule catalog must produce distinct tool identities so --resume rescans on upgrade.
func TestFleetResumeBuildVCSFalseDetectsChangedBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping CLI binary build test in -short mode")
	}
	root := t.TempDir()
	binA := filepath.Join(root, "latis-novcs-a")
	binB := filepath.Join(root, "latis-novcs-b")
	buildLatisCLI(t, binA, "-buildvcs=false")
	buildLatisCLI(t, binB, "-buildvcs=false", "-ldflags=-s -w")

	repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
		"main.go": "package main\n\nfunc main() {}\n",
	})
	stateDir := filepath.Join(root, "state")

	out1, err1, runErr1 := runLatisCLICmd(t, binA, "fleet", "run", "--repos", repo, "--state-dir", stateDir, "--discover=false")
	if runErr1 != nil {
		t.Fatalf("pass 1 (binA): %v\nstderr=%s\nstdout=%s", runErr1, err1, out1)
	}
	ckpt1, err := fleet.LoadCheckpoint(stateDir)
	if err != nil {
		t.Fatalf("load ckpt1: %v", err)
	}
	tvA := ""
	if ckpt1.Repos["r"].ResumeKey != nil {
		tvA = ckpt1.Repos["r"].ResumeKey.ToolVersion
	}

	out2, err2, runErr2 := runLatisCLICmd(t, binB, "fleet", "run", "--repos", repo, "--state-dir", stateDir, "--discover=false", "--resume")
	if runErr2 != nil {
		t.Fatalf("pass 2 (binB): %v\nstderr=%s\nstdout=%s", runErr2, err2, out2)
	}
	var rep2 struct {
		Repos []struct {
			ResumedFromCache bool `json:"resumed_from_cache"`
		} `json:"repos"`
	}
	if unmarshalErr := json.Unmarshal([]byte(out2), &rep2); unmarshalErr != nil {
		t.Fatalf("parse pass 2 JSON: %v\n%s", unmarshalErr, out2)
	}
	if len(rep2.Repos) != 1 || rep2.Repos[0].ResumedFromCache {
		t.Fatalf("different -buildvcs=false binary must invalidate cache (tvA=%q), got %s", tvA, out2)
	}

	out3, err3, runErr3 := runLatisCLICmd(t, binB, "fleet", "run", "--repos", repo, "--state-dir", stateDir, "--discover=false", "--resume")
	if runErr3 != nil {
		t.Fatalf("pass 3 (binB): %v\nstderr=%s\nstdout=%s", runErr3, err3, out3)
	}
	var rep3 struct {
		Repos []struct {
			ResumedFromCache bool `json:"resumed_from_cache"`
		} `json:"repos"`
	}
	if unmarshalErr := json.Unmarshal([]byte(out3), &rep3); unmarshalErr != nil {
		t.Fatalf("parse pass 3 JSON: %v\n%s", unmarshalErr, out3)
	}
	if len(rep3.Repos) != 1 || !rep3.Repos[0].ResumedFromCache {
		t.Fatalf("same -buildvcs=false binary on pass 3 should hit cache, got %s", out3)
	}
}

// V7 (plus V5 and V10): Isolate every remaining guard so deleting any one fails a repo test.
func TestFleetResumeIsolatedGuardsAndOptions(t *testing.T) {
	t.Run("discover_only_change_invalidates_cache", func(t *testing.T) {
		root := t.TempDir()
		repo := initGitRepo(t, filepath.Join(root, "svc"), map[string]string{
			"nginx/edge.conf": rsWeakNginx,
		})
		stateDir := filepath.Join(root, "state")
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			IncludeTests:      false,
			DiscoverEndpoints: false,
			Now:               fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			Resume:            true,
			IncludeTests:      false,
			DiscoverEndpoints: true,
			Now:               fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc := findRepoCheckpoint(t, rep2.Repos, "svc")
		if rc.ResumedFromCache || rep2.Summary.EndpointsDiscovered != 1 {
			t.Fatalf("isolating --discover false->true must rescan and discover 1 endpoint, got cached=%v eps=%d", rc.ResumedFromCache, rep2.Summary.EndpointsDiscovered)
		}
	})

	t.Run("include_tests_only_change_invalidates_cache", func(t *testing.T) {
		root := t.TempDir()
		repo := initGitRepo(t, filepath.Join(root, "svc"), map[string]string{
			"nginx/edge.conf":         rsWeakNginx,
			"tests/nginx/legacy.conf": rsWeakNginx,
		})
		stateDir := filepath.Join(root, "state")
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			IncludeTests:      false,
			DiscoverEndpoints: false,
			Now:               fixedClock(1),
		})
		if err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			Resume:            true,
			IncludeTests:      true,
			DiscoverEndpoints: false,
			Now:               fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc := findRepoCheckpoint(t, rep2.Repos, "svc")
		if rc.ResumedFromCache || rep2.Summary.TotalFindings <= rep1.Summary.TotalFindings {
			t.Fatalf("isolating --include-tests false->true must rescan and increase findings, got cached=%v before=%d after=%d",
				rc.ResumedFromCache, rep1.Summary.TotalFindings, rep2.Summary.TotalFindings)
		}
	})

	t.Run("vcs_revision_embedded_in_tool_identity", func(t *testing.T) {
		if testing.Short() {
			t.Skip("skipping CLI binary build test in -short mode")
		}
		root := t.TempDir()
		bin := filepath.Join(root, "latis-vcs")
		buildLatisCLI(t, bin)
		verOut, err := exec.CommandContext(t.Context(), "go", "version", "-m", bin).CombinedOutput()
		if err != nil {
			t.Fatalf("go version -m: %v (%s)", err, string(verOut))
		}
		vcsRev := ""
		for _, line := range strings.Split(string(verOut), "\n") {
			if idx := strings.Index(line, "vcs.revision="); idx >= 0 {
				vcsRev = strings.TrimSpace(line[idx+len("vcs.revision="):])
			}
		}
		if vcsRev == "" {
			t.Skip("built binary has no vcs.revision (e.g. gitless temp copy)")
		}
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"main.go": "package main\n\nfunc main() {}\n",
		})
		stateDir := filepath.Join(root, "state")
		if out, stderr, runErr := runLatisCLICmd(t, bin, "fleet", "run", "--repos", repo, "--state-dir", stateDir, "--discover=false"); runErr != nil {
			t.Fatalf("fleet run: %v\nstderr=%s\nstdout=%s", runErr, stderr, out)
		}
		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatalf("LoadCheckpoint: %v", loadErr)
		}
		rk := ckpt.Repos["r"].ResumeKey
		if rk == nil || !strings.Contains(rk.ToolVersion, "+vcs."+vcsRev) {
			t.Fatalf("expected resume_key.tool_version to include +vcs.%s, got %+v", vcsRev, rk)
		}
	})

	t.Run("feedback_waiver_change_and_expiry_invalidate_cache", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"sshd_config": "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\nCiphers aes128-cbc\n",
		})
		pol, err := policy.Default("")
		if err != nil {
			t.Fatal(err)
		}
		scanRes, err := scanner.ScanRepo(t.Context(), repo, pol)
		if err != nil {
			t.Fatal(err)
		}
		if len(scanRes.ActiveFindings) == 0 {
			t.Fatal("expected findings on weak sshd_config")
		}

		// Pass 1 without waiver.
		rep1, err := fleet.Run(t.Context(), fleet.Options{RepoPaths: []string{repo}, StateDir: stateDir, Now: fixedClock(1)})
		if err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		if rep1.Summary.TotalFindings == 0 {
			t.Fatal("pass 1 expected findings")
		}

		saveWaivers := func(expiry time.Time) {
			t.Helper()
			ledger := &policy.FeedbackLedger{}
			expStr := expiry.UTC().Format(time.RFC3339)
			for _, f := range scanRes.ActiveFindings {
				if addErr := ledger.Upsert(policy.FeedbackEntry{
					Fingerprint: f.Fingerprint,
					Status:      model.FeedbackFalsePos,
					Reason:      "temporary waiver",
					ExpiresAt:   expStr,
				}); addErr != nil {
					t.Fatal(addErr)
				}
			}
			if saveErr := ledger.Save(repo); saveErr != nil {
				t.Fatal(saveErr)
			}
		}

		// Add an active waiver well in the future so Pass 2 cannot flake under heavy host load.
		activeExpiry := time.Now().UTC().Truncate(time.Second).Add(time.Hour)
		saveWaivers(activeExpiry)

		// Pass 2 while waiver is active: must invalidate cache and suppress findings.
		rep2, err := fleet.Run(t.Context(), fleet.Options{RepoPaths: []string{repo}, StateDir: stateDir, Resume: true})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "r")
		if rc2.ResumedFromCache || rep2.Summary.TotalFindings != 0 {
			t.Fatalf("adding active .latis/feedback.json waiver must invalidate cache and drop findings to 0, got cached=%v findings=%d", rc2.ResumedFromCache, rep2.Summary.TotalFindings)
		}

		// Pass 2b while waiver remains active: unchanged feedback must hit cache.
		rep2b, err := fleet.Run(t.Context(), fleet.Options{RepoPaths: []string{repo}, StateDir: stateDir, Resume: true})
		if err != nil {
			t.Fatalf("pass 2b: %v", err)
		}
		rc2b := findRepoCheckpoint(t, rep2b.Repos, "r")
		if !rc2b.ResumedFromCache || rep2b.Summary.TotalFindings != 0 {
			t.Fatalf("unchanged active waiver should hit cache with 0 findings, got cached=%v findings=%d", rc2b.ResumedFromCache, rep2b.Summary.TotalFindings)
		}

		// Pass 3 past waiver expiry via controlled clock: must invalidate cache even though feedback.json bytes did not change.
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Resume:    true,
			Now:       func() time.Time { return activeExpiry.Add(time.Minute) },
		})
		if err != nil {
			t.Fatalf("pass 3: %v", err)
		}
		rc3 := findRepoCheckpoint(t, rep3.Repos, "r")
		if rc3.ResumedFromCache {
			t.Fatalf("advancing clock past waiver expiry must invalidate cache even with unchanged feedback.json")
		}

		// Verify end-to-end expiry with unchanged bytes under default wall clock:
		// seed checkpoint before an already-past expiry, then resume at real time.Now()
		// so both fleet cache invalidation and scanner expiry restoration run without sleeping.
		pastExpiry := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
		saveWaivers(pastExpiry)
		rep4a, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Resume:    true,
			Now:       func() time.Time { return pastExpiry.Add(-time.Minute) },
		})
		if err != nil {
			t.Fatalf("pass 4a: %v", err)
		}
		if findRepoCheckpoint(t, rep4a.Repos, "r").ResumedFromCache {
			t.Fatalf("changing feedback.json expiry must invalidate cache")
		}
		rep4b, err := fleet.Run(t.Context(), fleet.Options{RepoPaths: []string{repo}, StateDir: stateDir, Resume: true})
		if err != nil {
			t.Fatalf("pass 4b: %v", err)
		}
		rc4b := findRepoCheckpoint(t, rep4b.Repos, "r")
		if rc4b.ResumedFromCache || rep4b.Summary.TotalFindings != rep1.Summary.TotalFindings {
			t.Fatalf("expired waiver must invalidate cache and restore %d findings, got cached=%v findings=%d",
				rep1.Summary.TotalFindings, rc4b.ResumedFromCache, rep4b.Summary.TotalFindings)
		}
	})

	t.Run("audit_state_flag_and_save_audit_state_cache", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			".gitignore": ".latis/\n",
			"main.go":    "package main\n\nfunc main() {}\n",
		})
		// Pass 1: --save-audit-state writes .latis/audit-state.json.
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:      []string{repo},
			StateDir:       stateDir,
			SaveAuditState: true,
			Now:            fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		// Pass 2: identical --save-audit-state --resume hits cache (V10).
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:      []string{repo},
			StateDir:       stateDir,
			Resume:         true,
			SaveAuditState: true,
			Now:            fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		if !findRepoCheckpoint(t, rep2.Repos, "r").ResumedFromCache {
			t.Fatal("pass 2 with unchanged --save-audit-state should hit cache")
		}
		// Pass 3: toggling --use-audit-state invalidates cache (V7).
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:      []string{repo},
			StateDir:       stateDir,
			Resume:         true,
			SaveAuditState: true,
			UseAuditState:  true,
			Now:            fixedClock(3),
		})
		if err != nil {
			t.Fatalf("pass 3: %v", err)
		}
		if findRepoCheckpoint(t, rep3.Repos, "r").ResumedFromCache {
			t.Fatal("toggling --use-audit-state must invalidate cache")
		}
		// Pass 4: mutating .latis/audit-state.json invalidates cache (V7).
		writeRepoFile(t, repo, ".latis/audit-state.json", "{\"version\":\"1\",\"files\":{},\"findings\":{}}\n")
		rep4, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:      []string{repo},
			StateDir:       stateDir,
			Resume:         true,
			SaveAuditState: true,
			UseAuditState:  true,
			Now:            fixedClock(4),
		})
		if err != nil {
			t.Fatalf("pass 4: %v", err)
		}
		if findRepoCheckpoint(t, rep4.Repos, "r").ResumedFromCache {
			t.Fatal("mutating .latis/audit-state.json must invalidate cache")
		}
	})

	t.Run("probe_insecure_and_probe_timeout_invalidate_cache", func(t *testing.T) {
		host, port, cleanup := startDiscoverableTLSServer(t)
		defer cleanup()

		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": "server {\n  listen 127.0.0.1:" + port + " ssl;\n  server_name " + host + ";\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
		})
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			DiscoverEndpoints: true,
			ProbeLive:         true,
			ProbeInsecure:     false,
			ProbeVantage:      probe.VantageExternal,
			ProbeTimeout:      2 * time.Second,
			ProbeConcurrency:  2,
			Now:               fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("load ckpt1: %v", err)
		}
		rk1 := ckpt1.Repos["r"].ResumeKey
		if rk1 == nil {
			t.Fatal("expected persisted ResumeKey after pass 1")
		}
		if !rk1.ProbeLive || rk1.ProbeInsecure || rk1.ProbeTimeoutNS != (2*time.Second).Nanoseconds() || rk1.ProbeVantage != probe.VantageExternal {
			t.Fatalf("unexpected persisted probe resume key: %+v", rk1)
		}
		// Live probe error leaves repo awaiting_rollout, which must never be skipped from cache.
		if ckpt1.Repos["r"].Status != fleet.RepoAwaitingRollout {
			t.Fatalf("expected failed live probe repo status=%s, got %+v", fleet.RepoAwaitingRollout, ckpt1.Repos["r"])
		}
		if ckpt1.CanSkipRepo("r", stateDir, *rk1, false) {
			t.Fatal("awaiting_rollout repo must never satisfy Checkpoint.CanSkipRepo")
		}
		// Once a repo is completed, exact key matches CanSkipRepo at checkpoint layer; mutating any probe option must fail CanSkipRepo.
		completedCkpt := *ckpt1
		completedCkpt.Repos = map[string]fleet.RepoCheckpoint{}
		rcDone := ckpt1.Repos["r"]
		rcDone.Status = fleet.RepoCompleted
		rcDone.AwaitingRolloutSteps = nil
		rcDone.LivePlanSteps = 0
		completedCkpt.Repos["r"] = rcDone
		if !completedCkpt.CanSkipRepo("r", stateDir, *rk1, false) {
			t.Fatal("exact persisted key should satisfy Checkpoint.CanSkipRepo")
		}
		insecKey := *rk1
		insecKey.ProbeInsecure = true
		if completedCkpt.CanSkipRepo("r", stateDir, insecKey, false) {
			t.Fatal("flipping ProbeInsecure must fail Checkpoint.CanSkipRepo")
		}
		timeoutKey := *rk1
		timeoutKey.ProbeTimeoutNS = (5 * time.Second).Nanoseconds()
		if completedCkpt.CanSkipRepo("r", stateDir, timeoutKey, false) {
			t.Fatal("changing ProbeTimeoutNS must fail Checkpoint.CanSkipRepo")
		}
		vantageKey := *rk1
		vantageKey.ProbeVantage = probe.VantageInternal
		if completedCkpt.CanSkipRepo("r", stateDir, vantageKey, false) {
			t.Fatal("changing ProbeVantage must fail Checkpoint.CanSkipRepo")
		}

		// Live freshness: fleet.Run with ProbeLive=true never skips even on identical options.
		repSame, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			Resume:            true,
			DiscoverEndpoints: true,
			ProbeLive:         true,
			ProbeInsecure:     false,
			ProbeVantage:      probe.VantageExternal,
			ProbeTimeout:      2 * time.Second,
			ProbeConcurrency:  2,
			Now:               fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2 (same live probe options): %v", err)
		}
		if findRepoCheckpoint(t, repSame.Repos, "r").ResumedFromCache {
			t.Fatal("live probe run must never skip from cache even with identical options")
		}
	})

	t.Run("corrupt_checkpoint_fails_non_resume_run", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"main.go": "package main\n\nfunc main() {}\n",
		})
		if err := os.MkdirAll(stateDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stateDir, "checkpoint.json"), []byte("{corrupt json"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Resume:    false,
			Now:       fixedClock(1),
		}); err == nil {
			t.Fatal("expected non-resume run to fail closed on corrupt checkpoint.json")
		}
	})

	t.Run("reset_prereq_on_completed_stacked_repo_rebuilds_dependent", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "stack-svc"), map[string]string{
			"deploy/Dockerfile": "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n",
			"nginx/site.conf":   rsWeakNginx,
		})
		var mu sync.Mutex
		var calls []string
		runner := funcRunner{
			name: "v7-stack-fixer",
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
		// Reset ONLY w1 while leaving w2 untouched at its old commit.
		mustGit(t, repo, "branch", "-f", "pqc/w1-runtime-floors", "main")
		calls = nil

		opts.Resume = true
		opts.Now = fixedClock(2)
		if _, err := fleet.Run(t.Context(), opts); err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		if len(calls) != 2 || calls[0] != "w1-runtime-floors" || calls[1] != "w2-tls-proxy" {
			t.Fatalf("resetting w1 on completed stacked repo must rebuild both w1 and w2, got calls=%v", calls)
		}
		w1Now := mustGit(t, repo, "rev-parse", "refs/heads/pqc/w1-runtime-floors")
		w2Parent := mustGit(t, repo, "rev-parse", "refs/heads/pqc/w2-tls-proxy^")
		if w2Parent != w1Now {
			t.Fatalf("w2 parent=%s does not match rebuilt w1=%s", w2Parent, w1Now)
		}
	})

	t.Run("base_branch_advanced_on_other_checkout_invalidates_cache", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		mustGit(t, repo, "checkout", "-q", "-b", "dev")
		writeRepoFile(t, repo, "dev.txt", "dev commit\n")
		mustGit(t, repo, "add", "dev.txt")
		mustGit(t, repo, "commit", "-m", "dev")
		devSHA := mustGit(t, repo, "rev-parse", "HEAD")

		calls := 0
		runner := funcRunner{
			name: "v5-base-fixer",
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
		// Advance main to dev while checkout stays on dev.
		mustGit(t, repo, "branch", "-f", "main", "dev")

		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		if findRepoCheckpoint(t, rep2.Repos, "r").ResumedFromCache || calls != 2 {
			t.Fatalf("advancing main while checked out on dev must invalidate cache, got cached=%v calls=%d",
				findRepoCheckpoint(t, rep2.Repos, "r").ResumedFromCache, calls)
		}
		if parent := mustGit(t, repo, "rev-parse", "refs/heads/pqc/w2-tls-proxy^"); parent != devSHA {
			t.Fatalf("expected pqc/w2-tls-proxy^=%s (new main), got %s", devSHA, parent)
		}
	})
}
