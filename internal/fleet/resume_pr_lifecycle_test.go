package fleet_test

import (
	"context"
	"fmt"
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
	"github.com/mattpjohnston/latis/internal/scanner"
)

// installStatefulGH installs a fake `gh` CLI that tracks PR lifecycle state (OPEN, MERGED, CLOSED)
// per (repo cwd, head branch), refusing duplicate `gh pr create` only while an OPEN PR exists for
// that branch, matching real GitHub CLI behavior.
func installStatefulGH(t *testing.T, root string) (prsFile, callsFile string) {
	t.Helper()
	dbDir := t.TempDir()
	prsFile = filepath.Join(dbDir, "prs.db")
	callsFile = filepath.Join(dbDir, "gh-calls.log")
	script := fmt.Sprintf(`#!/bin/sh
echo "$1 $2" >> %q
head=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--head" ]; then head="$2"; fi
  shift
done
key="$(pwd)|$head"
touch %q
if grep -qF "|$key|OPEN" %q; then
  echo "a pull request for branch \"$head\" into branch \"main\" already exists" >&2
  exit 1
fi
n=$(( $(wc -l < %q | tr -d ' ') + 1 ))
echo "$n|$key|OPEN" >> %q
echo "https://github.com/example/fleet/pull/$n"
`, callsFile, prsFile, prsFile, prsFile, prsFile)
	registerFleetGHHook(t, root, script)
	return prsFile, callsFile
}

func setStatefulPRState(t *testing.T, prsFile string, prNum int, newState string) {
	t.Helper()
	raw, err := os.ReadFile(prsFile)
	if err != nil {
		t.Fatalf("read stateful PRs: %v", err)
	}
	prefix := fmt.Sprintf("%d|", prNum)
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	updated := false
	for i, line := range lines {
		if strings.HasPrefix(line, prefix) && strings.HasSuffix(line, "|OPEN") {
			lines[i] = strings.TrimSuffix(line, "|OPEN") + "|" + newState
			updated = true
		}
	}
	if !updated {
		t.Fatalf("PR #%d not found in OPEN state in %q", prNum, string(raw))
	}
	if writeErr := os.WriteFile(prsFile, []byte(strings.Join(lines, "\n")+"\n"), 0o600); writeErr != nil {
		t.Fatalf("write stateful PRs: %v", writeErr)
	}
}

func readStatefulPRLines(t *testing.T, prsFile string) []string {
	t.Helper()
	raw, err := os.ReadFile(prsFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read stateful PRs: %v", err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func fixAllNginxRunner(name string, calls *int, mu *sync.Mutex) migrate.AgentRunner {
	return funcRunner{
		name: name,
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			if mu != nil {
				mu.Lock()
				*calls++
				mu.Unlock()
			} else if calls != nil {
				*calls++
			}
			walkErr := filepath.WalkDir(req.RepoRoot, func(p string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() && d.Name() == ".git" {
					return filepath.SkipDir
				}
				if !d.IsDir() && strings.HasSuffix(d.Name(), ".conf") && strings.Contains(filepath.ToSlash(p), "nginx/") {
					return os.WriteFile(p, []byte(rsFixedNginx), 0o600)
				}
				return nil
			})
			if walkErr != nil {
				return migrate.AgentResponse{}, walkErr
			}
			return migrate.AgentResponse{Output: "fixed all nginx configs"}, nil
		},
	}
}

// W1: After a tracked PR is merged or closed on GitHub (or when another repo shares the same
// repo_id under a different repo_path), latis must open a real new PR instead of reusing the
// stale URL without calling gh pr create.
func TestFleetMergedAndClosedPROpensNewPR(t *testing.T) {
	t.Run("merged_pr_branch_deleted_opens_new_pr_across_passes", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		bareOrigin := initOriginRemote(t, repo)

		calls := 0
		opts := fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     fixAllNginxRunner("w1-m1-fixer", &calls, nil),
			Now:        fixedClock(1),
		}

		// Pass 1: open PR #1.
		rep1, err := fleet.Run(t.Context(), opts)
		if err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v repos=%+v", err, rep1.Repos)
		}
		if len(rep1.PRs) != 1 || rep1.PRs[0].PRURL != "https://github.com/example/fleet/pull/1" {
			t.Fatalf("pass 1 expected PR #1, got %+v", rep1.PRs)
		}

		// Merge PR #1 into main, delete remote and local PR branch, mark PR #1 MERGED, land weak nginx/new.conf.
		mustGit(t, repo, "merge", "-q", "--no-ff", "-m", "Merge PR 1", "pqc/w2-tls-proxy")
		mustGit(t, repo, "push", "-q", "origin", "main")
		mustGit(t, repo, "push", "-q", "origin", ":pqc/w2-tls-proxy")
		mustGit(t, repo, "branch", "-q", "-D", "pqc/w2-tls-proxy")
		setStatefulPRState(t, prsFile, 1, "MERGED")
		writeRepoFile(t, repo, "nginx/new.conf", rsWeakNginx)
		mustGit(t, repo, "add", "-A")
		mustGit(t, repo, "commit", "-qm", "add weak nginx/new.conf")
		mustGit(t, repo, "push", "-q", "origin", "main")

		// Pass 2: --resume must open a REAL PR #2 and record its URL.
		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 failed: err=%v repos=%+v", err, rep2.Repos)
		}
		if len(rep2.PRs) != 1 || rep2.PRs[0].PRURL != "https://github.com/example/fleet/pull/2" {
			t.Fatalf("pass 2 must open PR #2 after PR #1 merged, got %+v", rep2.PRs)
		}
		prLines := readStatefulPRLines(t, prsFile)
		if len(prLines) != 2 || !strings.HasSuffix(prLines[1], "|OPEN") {
			t.Fatalf("expected 2 PRs on GitHub (1 MERGED, 2 OPEN), got %v", prLines)
		}
		localSHA := mustGit(t, repo, "rev-parse", "refs/heads/pqc/w2-tls-proxy")
		originSHA := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/w2-tls-proxy")
		if localSHA != originSHA || rep2.PRs[0].CommitSHA != localSHA {
			t.Fatalf("expected synced commit local=%s origin=%s tracked=%s", localSHA, originSHA, rep2.PRs[0].CommitSHA)
		}

		// Pass 3: --resume hits cache without opening PR #3.
		opts.Now = fixedClock(3)
		rep3, err := fleet.Run(t.Context(), opts)
		if err != nil || rep3.HasFailures() {
			t.Fatalf("pass 3 failed: err=%v repos=%+v", err, rep3.Repos)
		}
		if rc3 := findRepoCheckpoint(t, rep3.Repos, "r"); !rc3.ResumedFromCache {
			t.Fatalf("pass 3 expected cached=true, got %+v", rc3)
		}
		if got := len(readStatefulPRLines(t, prsFile)); got != 2 {
			t.Fatalf("pass 3 must not open another PR, got %d", got)
		}

		// Pass 4: non-resume rerun rescans but keeps verified open PR #2 without opening PR #3.
		opts.Resume = false
		opts.Now = fixedClock(4)
		rep4, err := fleet.Run(t.Context(), opts)
		if err != nil || rep4.HasFailures() {
			t.Fatalf("pass 4 failed: err=%v repos=%+v", err, rep4.Repos)
		}
		if got := len(readStatefulPRLines(t, prsFile)); got != 2 {
			t.Fatalf("pass 4 must keep 2 PRs total, got %d", got)
		}
		if calls != 2 {
			t.Fatalf("expected 2 agent calls across 4 passes, got %d", calls)
		}
	})

	t.Run("merged_pr_branch_kept_opens_new_pr_across_passes", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		bareOrigin := initOriginRemote(t, repo)

		calls := 0
		opts := fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     fixAllNginxRunner("w1-m1b-fixer", &calls, nil),
			Now:        fixedClock(1),
		}
		if rep1, err := fleet.Run(t.Context(), opts); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v", err)
		}

		// Merge PR #1 but keep the branch on origin and locally.
		mustGit(t, repo, "merge", "-q", "--no-ff", "-m", "Merge PR 1", "pqc/w2-tls-proxy")
		mustGit(t, repo, "push", "-q", "origin", "main")
		setStatefulPRState(t, prsFile, 1, "MERGED")
		writeRepoFile(t, repo, "nginx/new.conf", rsWeakNginx)
		mustGit(t, repo, "add", "-A")
		mustGit(t, repo, "commit", "-qm", "add weak nginx/new.conf")
		mustGit(t, repo, "push", "-q", "origin", "main")

		// Pass 2: --resume updates kept branch via lease and opens real PR #2.
		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 failed: err=%v repos=%+v", err, rep2.Repos)
		}
		if len(rep2.PRs) != 1 || rep2.PRs[0].PRURL != "https://github.com/example/fleet/pull/2" {
			t.Fatalf("pass 2 must open PR #2 when merged branch was kept, got %+v", rep2.PRs)
		}
		if prLines := readStatefulPRLines(t, prsFile); len(prLines) != 2 || !strings.HasSuffix(prLines[1], "|OPEN") {
			t.Fatalf("expected 2 PRs (1 MERGED, 2 OPEN), got %v", prLines)
		}
		if localSHA, originSHA := mustGit(t, repo, "rev-parse", "refs/heads/pqc/w2-tls-proxy"), mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/w2-tls-proxy"); localSHA != originSHA {
			t.Fatalf("expected synced local=%s origin=%s", localSHA, originSHA)
		}

		// Pass 3: --resume hits cache cleanly.
		opts.Now = fixedClock(3)
		rep3, err := fleet.Run(t.Context(), opts)
		if err != nil || rep3.HasFailures() || !findRepoCheckpoint(t, rep3.Repos, "r").ResumedFromCache {
			t.Fatalf("pass 3 expected cached completion, got err=%v repos=%+v", err, rep3.Repos)
		}
	})

	t.Run("closed_pr_opens_new_pr", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		_ = initOriginRemote(t, repo)

		calls := 0
		opts := fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     fixAllNginxRunner("w1-m2-fixer", &calls, nil),
			Now:        fixedClock(1),
		}
		if rep1, err := fleet.Run(t.Context(), opts); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v", err)
		}

		// Close PR #1 unmerged, delete remote branch, advance main.
		setStatefulPRState(t, prsFile, 1, "CLOSED")
		mustGit(t, repo, "push", "-q", "origin", ":pqc/w2-tls-proxy")
		writeRepoFile(t, repo, "README.md", "docs\n")
		mustGit(t, repo, "add", "-A")
		mustGit(t, repo, "commit", "-qm", "docs")
		mustGit(t, repo, "push", "-q", "origin", "main")

		// Pass 2: --resume must open a real PR #2.
		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 failed: err=%v repos=%+v", err, rep2.Repos)
		}
		if len(rep2.PRs) != 1 || rep2.PRs[0].PRURL != "https://github.com/example/fleet/pull/2" {
			t.Fatalf("pass 2 must open PR #2 after PR #1 closed, got %+v", rep2.PRs)
		}
		if prLines := readStatefulPRLines(t, prsFile); len(prLines) != 2 || !strings.HasSuffix(prLines[1], "|OPEN") {
			t.Fatalf("expected 2 PRs (1 CLOSED, 2 OPEN), got %v", prLines)
		}

		// Pass 3: --resume hits cache cleanly.
		opts.Now = fixedClock(3)
		rep3, err := fleet.Run(t.Context(), opts)
		if err != nil || rep3.HasFailures() || !findRepoCheckpoint(t, rep3.Repos, "r").ResumedFromCache {
			t.Fatalf("pass 3 expected cached completion, got err=%v repos=%+v", err, rep3.Repos)
		}
	})

	t.Run("same_repo_id_different_repo_path_opens_distinct_pr", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repoX := initGitRepo(t, filepath.Join(root, "x", "svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		repoY := initGitRepo(t, filepath.Join(root, "y", "svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		_ = initOriginRemote(t, repoX)
		_ = initOriginRemote(t, repoY)

		calls := 0
		runner := fixAllNginxRunner("w1-m13-fixer", &calls, nil)
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoX},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("run 1 failed: err=%v repos=%+v", err, rep1.Repos)
		}
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoY},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("run 2 failed: err=%v repos=%+v", err, rep2.Repos)
		}
		prLines := readStatefulPRLines(t, prsFile)
		if len(prLines) != 2 {
			t.Fatalf("expected 2 distinct PRs (one for x/svc, one for y/svc), got %v", prLines)
		}
		if len(rep2.PRs) != 1 || rep2.PRs[0].PRURL != "https://github.com/example/fleet/pull/2" || rep2.PRs[0].RepoPath != repoY {
			t.Fatalf("y/svc must not reuse x/svc PR URL #1, got %+v", rep2.PRs)
		}
	})
}

// W2: After an upgrade, a new --include-tests flag, or a removed waiver, --resume --open-prs
// must never keep a stale PR that the current scanner/policy rejects or did not verify.
func TestFleetStaleOpenPRNotKeptAfterInputOrToolChange(t *testing.T) {
	t.Run("upgrade_rejects_unverified_legacy_pr", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		_, _ = installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"ssh_config": "Host *\n    KexAlgorithms curve25519-sha256\n",
		})
		bareOrigin := initOriginRemote(t, repo)

		// Simulate a legacy pre-#14 binary that created a CRLF Host bastion / Host * weak branch
		// and wrote a checkpoint without resume_key or verified_inputs.
		crlfWeak := "Host bastion\r\n    KexAlgorithms mlkem768x25519-sha256\r\nHost *\r\n    KexAlgorithms curve25519-sha256\r\n"
		mustGit(t, repo, "checkout", "-q", "-b", "pqc/w2-ssh-kex")
		writeRepoFile(t, repo, "ssh_config", crlfWeak)
		mustGit(t, repo, "add", "-A")
		mustGit(t, repo, "commit", "-qm", "legacy pre-14 fix")
		legacyCommit := mustGit(t, repo, "rev-parse", "HEAD")
		legacyTree := mustGit(t, repo, "rev-parse", "HEAD^{tree}")
		mustGit(t, repo, "push", "-q", "origin", "pqc/w2-ssh-kex")
		mustGit(t, repo, "checkout", "-q", "main")
		mainSHA := mustGit(t, repo, "rev-parse", "main")

		// Seed a valid legacy 05676e4-style checkpoint (no resume_key, no verified_inputs).
		if mkErr := os.MkdirAll(filepath.Join(stateDir, "cboms"), 0o750); mkErr != nil {
			t.Fatal(mkErr)
		}
		if writeErr := os.WriteFile(filepath.Join(stateDir, "cboms", "r.cbom.json"), []byte("{}\n"), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		legacyCkpt := &fleet.Checkpoint{
			Version:        fleet.CheckpointVersion,
			FleetName:      "legacy",
			Policy:         string(policy.ProfileNSAHybrid2026),
			StateDir:       stateDir,
			MigrateEnabled: true,
			CreatedAt:      fixedClock(1)().UTC().Format(time.RFC3339),
			UpdatedAt:      fixedClock(1)().UTC().Format(time.RFC3339),
			Repos: map[string]fleet.RepoCheckpoint{
				"r": {
					RepoID:     "r",
					RepoPath:   repo,
					BaseBranch: "main",
					Policy:     string(policy.ProfileNSAHybrid2026),
					HeadSHA:    mainSHA,
					Status:     fleet.RepoCompleted,
					Scan:       &fleet.ScanSummary{FilesScanned: 1, ActiveFindings: 1, ErrorFindings: 1, CBOMPath: "cboms/r.cbom.json"},
					PlanSteps:  1,
					Migrate:    &fleet.MigrateSummary{StepsTotal: 1, StepsVerified: 1},
					UpdatedAt:  fixedClock(1)().UTC().Format(time.RFC3339),
				},
			},
			PRs: map[string]fleet.TrackedPR{
				fleet.PRKey("r", "w2-ssh-kex"): {
					Key:             fleet.PRKey("r", "w2-ssh-kex"),
					RepoID:          "r",
					RepoPath:        repo,
					StepID:          "w2-ssh-kex",
					Wave:            2,
					Branch:          "pqc/w2-ssh-kex",
					BaseBranch:      "main",
					CommitSHA:       legacyCommit,
					VerifiedTreeSHA: legacyTree,
					PRURL:           "https://github.com/example/fleet/pull/1",
					Status:          fleet.PRStatusOpened,
					UpdatedAt:       fixedClock(1)().UTC().Format(time.RFC3339),
				},
			},
		}
		if saveErr := legacyCkpt.Save(stateDir); saveErr != nil {
			t.Fatalf("save legacy checkpoint: %v", saveErr)
		}

		// Agent continues writing the CRLF config that current scanner rules reject.
		crlfRunner := funcRunner{
			name: "w2-crlf-agent",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "ssh_config", crlfWeak)
				return migrate.AgentResponse{Output: "wrote crlf"}, nil
			},
		}
		opts := fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     crlfRunner,
		}

		// Passes 2 and 3 must both plateau (never report completed for a scanner-rejected PR).
		for pass := 2; pass <= 3; pass++ {
			opts.Now = fixedClock(pass)
			rep, err := fleet.Run(t.Context(), opts)
			if err != nil {
				t.Fatalf("pass %d: %v", pass, err)
			}
			rc := findRepoCheckpoint(t, rep.Repos, "r")
			if !rep.HasFailures() || rc.Status != fleet.RepoPlateau {
				t.Fatalf("pass %d must reject unverified legacy PR with plateau, got hasFailures=%v status=%s cached=%v",
					pass, rep.HasFailures(), rc.Status, rc.ResumedFromCache)
			}
		}
		if got := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/w2-ssh-kex"); got != legacyCommit {
			t.Fatalf("origin branch unexpectedly modified during plateau: got %s want %s", got, legacyCommit)
		}
	})

	t.Run("include_tests_added_updates_open_pr", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf":       rsWeakNginx,
			"tests/nginx/edge.conf": rsWeakNginx,
		})
		bareOrigin := initOriginRemote(t, repo)

		// Pass 1 without --include-tests fixes only nginx/site.conf.
		oneFix := funcRunner{
			name: "w2-site-only",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", rsFixedNginx)
				return migrate.AgentResponse{Output: "fixed site.conf only"}, nil
			},
		}
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     oneFix,
			Now:        fixedClock(1),
		}); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v", err)
		}

		// Pass 2 adds --include-tests: must re-run, fix tests/nginx/edge.conf, update PR #1 via lease.
		calls := 0
		opts := fleet.Options{
			RepoPaths:    []string{repo},
			StateDir:     stateDir,
			Resume:       true,
			IncludeTests: true,
			Migrate:      true,
			OpenPRs:      true,
			MaxRetries:   1,
			Runner:       fixAllNginxRunner("w2-all-fixer", &calls, nil),
			Now:          fixedClock(2),
		}
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 failed: err=%v repos=%+v", err, rep2.Repos)
		}
		if calls != 1 {
			t.Fatalf("pass 2 must re-run agent when --include-tests is added, got calls=%d", calls)
		}
		edgeContent := mustGit(t, repo, "show", "pqc/w2-tls-proxy:tests/nginx/edge.conf")
		if !strings.Contains(edgeContent, "TLSv1.3") {
			t.Fatalf("tests/nginx/edge.conf on PR branch was not remediated:\n%s", edgeContent)
		}
		if localSHA, originSHA := mustGit(t, repo, "rev-parse", "refs/heads/pqc/w2-tls-proxy"), mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/w2-tls-proxy"); localSHA != originSHA {
			t.Fatalf("origin not updated to remediated commit: local=%s origin=%s", localSHA, originSHA)
		}
		if got := len(readStatefulPRLines(t, prsFile)); got != 1 {
			t.Fatalf("expected existing open PR #1 reused (1 PR total), got %d", got)
		}

		// Pass 3 converges to cache.
		opts.Now = fixedClock(3)
		rep3, err := fleet.Run(t.Context(), opts)
		if err != nil || rep3.HasFailures() || !findRepoCheckpoint(t, rep3.Repos, "r").ResumedFromCache {
			t.Fatalf("pass 3 expected cached completion, got err=%v repos=%+v", err, rep3.Repos)
		}
	})

	t.Run("waiver_removed_updates_open_pr", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf":  rsWeakNginx,
			"nginx/admin.conf": rsWeakNginx,
			".gitignore":       ".latis/\n",
		})
		_ = initOriginRemote(t, repo)

		pol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
		if err != nil {
			t.Fatal(err)
		}
		scanRes, err := scanner.ScanRepo(t.Context(), repo, pol)
		if err != nil {
			t.Fatal(err)
		}
		ledger := &policy.FeedbackLedger{}
		exp := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
		for _, f := range scanRes.ActiveFindings {
			if f.File == "nginx/admin.conf" {
				if addErr := ledger.Upsert(policy.FeedbackEntry{
					Fingerprint: f.Fingerprint,
					Status:      model.FeedbackFalsePos,
					Reason:      "temp waiver",
					ExpiresAt:   exp,
				}); addErr != nil {
					t.Fatal(addErr)
				}
			}
		}
		if saveErr := ledger.Save(repo); saveErr != nil {
			t.Fatal(saveErr)
		}

		// Pass 1 with admin.conf waived fixes only site.conf.
		oneFix := funcRunner{
			name: "w2-waived-site-only",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", rsFixedNginx)
				return migrate.AgentResponse{Output: "fixed site.conf"}, nil
			},
		}
		if rep1, runErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     oneFix,
			Now:        fixedClock(1),
		}); runErr != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v", runErr)
		}

		// Remove waiver file.
		if rmErr := os.Remove(filepath.Join(repo, ".latis", "feedback.json")); rmErr != nil {
			t.Fatal(rmErr)
		}

		// Pass 2: --resume must re-run, fix nginx/admin.conf, and reuse PR #1.
		calls := 0
		opts := fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     fixAllNginxRunner("w2-unwaived-fixer", &calls, nil),
			Now:        fixedClock(2),
		}
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 failed: err=%v repos=%+v", err, rep2.Repos)
		}
		if calls != 1 {
			t.Fatalf("pass 2 must re-run agent after waiver removed, got calls=%d", calls)
		}
		adminContent := mustGit(t, repo, "show", "pqc/w2-tls-proxy:nginx/admin.conf")
		if !strings.Contains(adminContent, "TLSv1.3") {
			t.Fatalf("nginx/admin.conf on PR branch was not remediated after waiver removal:\n%s", adminContent)
		}
		if got := len(readStatefulPRLines(t, prsFile)); got != 1 {
			t.Fatalf("expected 1 PR total (reused PR #1), got %d", got)
		}

		// Pass 3 hits cache.
		opts.Now = fixedClock(3)
		rep3, err := fleet.Run(t.Context(), opts)
		if err != nil || rep3.HasFailures() || !findRepoCheckpoint(t, rep3.Repos, "r").ResumedFromCache {
			t.Fatalf("pass 3 expected cached completion, got err=%v repos=%+v", err, rep3.Repos)
		}
	})
}

// W3: A step that plateaus on a new main commit must remain RepoPlateau across pass 2, pass 3,
// and pass 4 --resume (never trusting the stale commit verified against an older main).
func TestFleetPlateauNeverTurnsGreenOnRepeatedResume(t *testing.T) {
	runPlateauCase := func(t *testing.T, openPRs bool) {
		t.Helper()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		if openPRs {
			_, _ = installStatefulGH(t, root)
		}
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		if openPRs {
			_ = initOriginRemote(t, repo)
		}

		// Pass 1: agent fixes site.conf -> completed.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    openPRs,
			MaxRetries: 1,
			Runner:     fixAllNginxRunner("w3-pass1", nil, nil),
			Now:        fixedClock(1),
		})
		if err != nil || rep1.HasFailures() || findRepoCheckpoint(t, rep1.Repos, "r").Status != fleet.RepoCompleted {
			t.Fatalf("pass 1 failed: err=%v repos=%+v", err, rep1.Repos)
		}

		// Land a new weak config on main; from now on agent makes no changes (plateaus).
		writeRepoFile(t, repo, "nginx/new.conf", rsWeakNginx)
		mustGit(t, repo, "add", "-A")
		mustGit(t, repo, "commit", "-qm", "add weak nginx/new.conf")
		if openPRs {
			mustGit(t, repo, "push", "-q", "origin", "main")
		}

		noop := funcRunner{
			name: "w3-noop",
			fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
				return migrate.AgentResponse{Output: "no changes"}, nil
			},
		}
		opts := fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    openPRs,
			MaxRetries: 1,
			Runner:     noop,
		}

		// Passes 2, 3, and 4 must ALL report RepoPlateau with HasFailures() == true.
		for pass := 2; pass <= 4; pass++ {
			opts.Now = fixedClock(pass)
			rep, runErr := fleet.Run(t.Context(), opts)
			if runErr != nil {
				t.Fatalf("pass %d error: %v", pass, runErr)
			}
			rc := findRepoCheckpoint(t, rep.Repos, "r")
			if !rep.HasFailures() || rc.Status != fleet.RepoPlateau || rc.ResumedFromCache {
				t.Fatalf("pass %d must stay plateau (not false green), got hasFailures=%v status=%s cached=%v",
					pass, rep.HasFailures(), rc.Status, rc.ResumedFromCache)
			}
		}
	}

	t.Run("open_prs_plateau_stays_plateau_across_passes", func(t *testing.T) {
		runPlateauCase(t, true)
	})
	t.Run("local_branch_plateau_stays_plateau_across_passes", func(t *testing.T) {
		runPlateauCase(t, false)
	})
}

// W6 guard 1: Compare-and-swap --force-with-lease must refuse to overwrite a reviewer's commit
// pushed to origin on the open PR branch. Replacing the lease with plain --force must fail this test.
func TestFleetLeaseProtectsReviewerCommitOnOrigin(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	_, _ = installStatefulGH(t, root)
	repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
		"nginx/site.conf": rsWeakNginx,
	})
	bareOrigin := initOriginRemote(t, repo)

	calls := 0
	opts := fleet.Options{
		RepoPaths:  []string{repo},
		StateDir:   stateDir,
		Migrate:    true,
		OpenPRs:    true,
		MaxRetries: 1,
		Runner:     fixAllNginxRunner("w6-lease-fixer", &calls, nil),
		Now:        fixedClock(1),
	}
	if rep1, err := fleet.Run(t.Context(), opts); err != nil || rep1.HasFailures() {
		t.Fatalf("pass 1 failed: err=%v", err)
	}

	// Reviewer clones origin's PR branch, commits a tweak, and pushes it to origin.
	revDir := filepath.Join(root, "reviewer")
	cloneCmd := exec.CommandContext(t.Context(), "git", "clone", "-q", "-b", "pqc/w2-tls-proxy", bareOrigin, revDir)
	if out, err := cloneCmd.CombinedOutput(); err != nil {
		t.Fatalf("git clone reviewer: %v (%s)", err, string(out))
	}
	writeRepoFile(t, revDir, "nginx/site.conf", rsFixedNginx+"# reviewer tweak\n")
	mustGit(t, revDir, "config", "user.name", "Reviewer")
	mustGit(t, revDir, "config", "user.email", "reviewer@latis.invalid")
	mustGit(t, revDir, "commit", "-qam", "reviewer tweak")
	mustGit(t, revDir, "push", "-q", "origin", "HEAD")
	reviewerSHA := mustGit(t, revDir, "rev-parse", "HEAD")

	// Advance main on primary repo and push to origin so pass 2 re-runs the step.
	writeRepoFile(t, repo, "README.md", "docs update\n")
	mustGit(t, repo, "add", "-A")
	mustGit(t, repo, "commit", "-qm", "docs update")
	mustGit(t, repo, "push", "-q", "origin", "main")

	opts.Resume = true
	for pass := 2; pass <= 3; pass++ {
		opts.Now = fixedClock(pass)
		rep, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
		rc := findRepoCheckpoint(t, rep.Repos, "r")
		if !rep.HasFailures() || rc.Status != fleet.RepoFailed {
			t.Fatalf("pass %d must refuse to overwrite reviewer commit on origin (got hasFailures=%v status=%s)",
				pass, rep.HasFailures(), rc.Status)
		}
		ancCmd := exec.CommandContext(t.Context(), "git", "-C", bareOrigin, "merge-base", "--is-ancestor", reviewerSHA, "refs/heads/pqc/w2-tls-proxy")
		if ancErr := ancCmd.Run(); ancErr != nil {
			t.Fatalf("pass %d overwrote reviewer commit %s on origin!", pass, reviewerSHA)
		}
	}
}

// W6 guard 2: Trusting a tracked PR commit requires that the step's current base branch is an
// ancestor of the PR's CommitSHA. Deleting the gitIsAncestor check must fail this test.
func TestFleetBaseAncestorCheckRejectsOrphanPRCommit(t *testing.T) {
	runOrphanCase := func(t *testing.T, initialStatus fleet.RepoStatus) {
		t.Helper()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		_, _ = installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		bareOrigin := initOriginRemote(t, repo)

		calls := 0
		opts := fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     fixAllNginxRunner("w6-anc-fixer", &calls, nil),
			Now:        fixedClock(1),
		}
		if rep1, err := fleet.Run(t.Context(), opts); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v", err)
		}

		// Create an orphan commit with the exact same verified tree (zero parents -> main is NOT an ancestor).
		verifiedTree := mustGit(t, repo, "rev-parse", "refs/heads/pqc/w2-tls-proxy^{tree}")
		orphanSHA := mustGit(t, repo, "commit-tree", verifiedTree, "-m", "orphan non-descendant commit")
		mustGit(t, repo, "update-ref", "refs/heads/pqc/w2-tls-proxy", orphanSHA)
		mustGit(t, repo, "push", "-q", "--force", "origin", orphanSHA+":refs/heads/pqc/w2-tls-proxy")

		// Point checkpoint PR record at orphanSHA while keeping VerifiedTreeSHA and VerifiedInputs valid.
		ckpt, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		rc := ckpt.Repos["r"]
		rc.Status = initialStatus
		ckpt.Repos["r"] = rc
		prKey := fleet.PRKey("r", "w2-tls-proxy")
		pr := ckpt.PRs[prKey]
		pr.CommitSHA = orphanSHA
		pr.OriginCommitSHA = orphanSHA
		pr.VerifiedTreeSHA = verifiedTree
		ckpt.PRs[prKey] = pr
		if saveErr := ckpt.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}

		// Pass 2: every check except gitIsAncestor(main, orphanSHA) passes; latis MUST reject orphanSHA
		// and re-verify a proper commit descending from main.
		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 failed: err=%v repos=%+v", err, rep2.Repos)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "r")
		if rc2.ResumedFromCache {
			t.Fatalf("orphan PR commit must not be served from cache")
		}
		if calls != 2 {
			t.Fatalf("expected agent re-run to replace orphan commit (calls=2), got calls=%d", calls)
		}
		newSHA := mustGit(t, repo, "rev-parse", "refs/heads/pqc/w2-tls-proxy")
		if newSHA == orphanSHA {
			t.Fatalf("pqc/w2-tls-proxy still points at orphan commit %s", orphanSHA)
		}
		if originSHA := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/w2-tls-proxy"); originSHA != newSHA {
			t.Fatalf("origin not updated from orphan commit: origin=%s local=%s", originSHA, newSHA)
		}
		ancCmd := exec.CommandContext(t.Context(), "git", "-C", repo, "merge-base", "--is-ancestor", "main", "refs/heads/pqc/w2-tls-proxy")
		if ancErr := ancCmd.Run(); ancErr != nil {
			t.Fatalf("re-verified branch %s does not descend from main: %v", newSHA, ancErr)
		}
	}

	t.Run("completed_repo_rejects_orphan_pr_commit", func(t *testing.T) {
		runOrphanCase(t, fleet.RepoCompleted)
	})
	t.Run("deferred_repo_rejects_orphan_pr_commit", func(t *testing.T) {
		runOrphanCase(t, fleet.RepoBudgetDeferred)
	})
}

// W5 (rest of F1) and V5 timeout precision: symlinks into skipped directories, >2 MiB files edited
// with identical byte length, and sub-millisecond vs second probe timeouts must invalidate cache.
func TestFleetResumeSymlinkLargeFileAndTimeoutSoundness(t *testing.T) {
	t.Run("symlink_into_skipped_dir_invalidates_cache", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"ssh_config":      "Include ssh.d/*\nHost *\n    KexAlgorithms mlkem768x25519-sha256\n",
			"build/site.conf": "KexAlgorithms mlkem768x25519-sha256\n",
			".gitignore":      "build/\n",
		})
		if mkErr := os.MkdirAll(filepath.Join(repo, "ssh.d"), 0o750); mkErr != nil {
			t.Fatal(mkErr)
		}
		if symErr := os.Symlink("../build/site.conf", filepath.Join(repo, "ssh.d", "10-site.conf")); symErr != nil {
			t.Fatal(symErr)
		}
		mustGit(t, repo, "add", "-A")
		mustGit(t, repo, "commit", "-qm", "add symlink")

		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Now:       fixedClock(1),
		})
		if err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		if rc1 := findRepoCheckpoint(t, rep1.Repos, "r"); rc1.Scan == nil || rc1.Scan.ActiveFindings != 0 {
			t.Fatalf("pass 1 expected 0 findings, got %+v", rc1.Scan)
		}

		// Mutate symlink target inside skipped build/ directory.
		writeRepoFile(t, repo, "build/site.conf", "KexAlgorithms diffie-hellman-group14-sha1\n")

		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Resume:    true,
			Now:       fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "r")
		if rc2.ResumedFromCache {
			t.Fatalf("symlink target edit inside build/ must invalidate resume cache, got cached=%v scan=%+v",
				rc2.ResumedFromCache, rc2.Scan)
		}
	})

	t.Run("symlink_into_in_tree_dir_invalidates_cache_and_rescans", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"ssh_config":       "Include ssh.d/*\nHost *\n    KexAlgorithms mlkem768x25519-sha256\n",
			"shared/site.conf": "KexAlgorithms mlkem768x25519-sha256\n",
		})
		if mkErr := os.MkdirAll(filepath.Join(repo, "ssh.d"), 0o750); mkErr != nil {
			t.Fatal(mkErr)
		}
		if symErr := os.Symlink("../shared/site.conf", filepath.Join(repo, "ssh.d", "10-site.conf")); symErr != nil {
			t.Fatal(symErr)
		}
		mustGit(t, repo, "add", "-A")
		mustGit(t, repo, "commit", "-qm", "add in-tree symlink")

		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Now:       fixedClock(1),
		})
		if err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		if rc1 := findRepoCheckpoint(t, rep1.Repos, "r"); rc1.Scan == nil || rc1.Scan.ActiveFindings != 0 {
			t.Fatalf("pass 1 expected 0 findings, got %+v", rc1.Scan)
		}

		// Mutate symlink target inside shared/ directory.
		writeRepoFile(t, repo, "shared/site.conf", "KexAlgorithms diffie-hellman-group14-sha1\n")

		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Resume:    true,
			Now:       fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "r")
		if rc2.ResumedFromCache || rc2.Scan == nil || rc2.Scan.ErrorFindings != 1 {
			t.Fatalf("symlink target edit inside shared/ must invalidate cache and find 1 error, got cached=%v scan=%+v",
				rc2.ResumedFromCache, rc2.Scan)
		}
	})

	t.Run("large_file_over_2mb_same_size_edit_invalidates_cache", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		padding := strings.Repeat("\n", 2200000)
		makeBig := func(line string) string {
			return fmt.Sprintf("%-60s\n", line) + padding
		}
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"ssh_config":        "Include ssh.d/*\nHost *\n    KexAlgorithms mlkem768x25519-sha256\n",
			"ssh.d/00-big.conf": makeBig("KexAlgorithms mlkem768x25519-sha256"),
		})

		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Now:       fixedClock(1),
		})
		if err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		if rc1 := findRepoCheckpoint(t, rep1.Repos, "r"); rc1.Scan == nil || rc1.Scan.ActiveFindings != 0 {
			t.Fatalf("pass 1 expected 0 findings, got %+v", rc1.Scan)
		}

		// Overwrite with exact same byte length (> 2 MiB) containing weak KEX.
		writeRepoFile(t, repo, "ssh.d/00-big.conf", makeBig("KexAlgorithms diffie-hellman-group14-sha1"))

		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Resume:    true,
			Now:       fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "r")
		if rc2.ResumedFromCache || rc2.Scan == nil || rc2.Scan.ErrorFindings != 1 {
			t.Fatalf("same-size edit in >2 MiB file must invalidate cache and find 1 error, got cached=%v scan=%+v",
				rc2.ResumedFromCache, rc2.Scan)
		}
	})

	t.Run("probe_timeout_1us_vs_1s_does_not_collide", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": "server {\n  listen 192.0.2.1:8443 ssl;\n  server_name 192.0.2.1;\n  ssl_protocols TLSv1.3;\n}\n",
		})

		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			DiscoverEndpoints: true,
			ProbeLive:         true,
			ProbeInsecure:     true,
			ProbeTimeout:      time.Microsecond,
			Now:               fixedClock(1),
		})
		if err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		if rc1 := findRepoCheckpoint(t, rep1.Repos, "r"); rc1.Probe == nil || rc1.Probe.TargetsProbed != 1 {
			t.Fatalf("pass 1 expected 1 probed target, got %+v", rc1.Probe)
		}

		// 1us (1000ns) must not collide with 1s (1000ms) on --resume.
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			Resume:            true,
			DiscoverEndpoints: true,
			ProbeLive:         true,
			ProbeInsecure:     true,
			ProbeTimeout:      time.Second,
			Now:               fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "r")
		if rc2.ResumedFromCache {
			t.Fatalf("changing --probe-timeout from 1us to 1s must invalidate resume cache")
		}
	})
}
