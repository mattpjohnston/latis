package fleet_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
	"github.com/mattpjohnston/latis/internal/testutil"
)

// installStatefulGH installs a fake `gh` CLI that tracks PR lifecycle state (OPEN, MERGED, CLOSED),
// head/base branches, and head commit OIDs per (repo cwd, head branch), matching real GitHub CLI
// behavior across `gh pr create`, `gh pr view`, and `gh pr list`.
func installStatefulGH(t *testing.T, root string) (prsFile, callsFile string) {
	t.Helper()
	return installStatefulGHWithFaults(t, root, "", "")
}

func installStatefulGHWithFaults(t *testing.T, root, failBeforeCreateMarker, failAfterCreateMarker string) (prsFile, callsFile string) {
	t.Helper()
	dbDir := t.TempDir()
	prsFile = filepath.Join(dbDir, "prs.db")
	callsFile = filepath.Join(dbDir, "gh-calls.log")
	script := fmt.Sprintf(`#!/bin/sh
echo "$1 $2" >> %q
if [ -n "${GH_DEBUG:-}" ]; then
  echo "[gh-debug] $1 $2 stderr diagnostic" >&2
fi
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  pr_num="${3##*/}"
  line=$(grep "^${pr_num}|" %q 2>/dev/null | tail -n 1)
  if [ -z "$line" ]; then
    echo "pull request $3 not found" >&2
    exit 1
  fi
  head=$(printf '%%s' "$line" | cut -d'|' -f3)
  base=$(printf '%%s' "$line" | cut -d'|' -f4)
  state=$(printf '%%s' "$line" | cut -d'|' -f6)
  printf '{"state":"%%s","headRefName":"%%s","baseRefName":"%%s"}\n' "$state" "$head" "$base"
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  if [ -n "${GH_REPO:-}" ]; then
    echo "GH_REPO_LEAK=$GH_REPO" >> %q
    echo "[]"
    exit 0
  fi
  head=""
  base=""
  state="open"
  while [ $# -gt 0 ]; do
    if [ "$1" = "--head" ]; then head="$2"; fi
    if [ "$1" = "--base" ]; then base="$2"; fi
    if [ "$1" = "--state" ]; then state="$2"; fi
    shift
  done
  cwd="$(pwd)"
  out="["
  first=1
  if [ -f %q ]; then
    while IFS='|' read -r num pdir phead pbase poid pstate; do
      state_ok=0
      if [ "$state" = "all" ]; then
        state_ok=1
      elif [ "$state" = "open" ] && [ "$pstate" = "OPEN" ]; then
        state_ok=1
      elif [ "$state" = "closed" ] && [ "$pstate" = "CLOSED" ]; then
        state_ok=1
      elif [ "$state" = "merged" ] && [ "$pstate" = "MERGED" ]; then
        state_ok=1
      fi
      if [ "$pdir" = "$cwd" ] && [ "$phead" = "$head" ] && { [ -z "$base" ] || [ "$pbase" = "$base" ]; } && [ "$state_ok" -eq 1 ]; then
        if [ "$first" -eq 0 ]; then out="$out,"; fi
        first=0
        out="$out{\"url\":\"https://github.com/example/fleet/pull/$num\",\"state\":\"$pstate\",\"headRefName\":\"$phead\",\"baseRefName\":\"$pbase\",\"headRefOid\":\"$poid\"}"
      fi
    done < %q
  fi
  printf '%%s]\n' "$out"
  exit 0
fi
if [ -n "${GH_REPO:-}" ]; then
  echo "GH_REPO_LEAK=$GH_REPO" >> %q
  echo "unexpected inherited GH_REPO=$GH_REPO" >&2
  exit 1
fi
if [ -n %q ] && [ -f %q ]; then
  rm -f %q
  echo "HTTP 502 Bad Gateway (simulated transient GitHub outage)" >&2
  exit 1
fi
head=""
base=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--head" ]; then head="$2"; fi
  if [ "$1" = "--base" ]; then base="$2"; fi
  shift
done
cwd="$(pwd)"
touch %q
if grep -qE "^[0-9]+\|${cwd}\|${head}\|${base}\|[^|]+\|OPEN$" %q; then
  echo "a pull request for branch \"$head\" into branch \"$base\" already exists" >&2
  exit 1
fi
oid=$(git rev-parse --verify --quiet "refs/heads/$head" 2>/dev/null || true)
n=$(( $(wc -l < %q | tr -d ' ') + 1 ))
echo "$n|$cwd|$head|$base|$oid|OPEN" >> %q
if [ -n %q ] && [ -f %q ]; then
  rm -f %q
  echo "unexpected EOF reading GitHub response after PR creation" >&2
  exit 1
fi
echo "https://github.com/example/fleet/pull/$n"
`, callsFile, prsFile, callsFile, prsFile, prsFile, callsFile, failBeforeCreateMarker, failBeforeCreateMarker, failBeforeCreateMarker, prsFile, prsFile, prsFile, prsFile, failAfterCreateMarker, failAfterCreateMarker, failAfterCreateMarker)
	registerFleetGHHook(t, root, script)
	return prsFile, callsFile
}

func updateStatefulPRField(t *testing.T, prsFile string, prNum, fieldIdx int, newVal string) {
	t.Helper()
	raw, err := os.ReadFile(prsFile)
	if err != nil {
		t.Fatalf("read stateful PRs: %v", err)
	}
	prefix := fmt.Sprintf("%d|", prNum)
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	updated := false
	for i, line := range lines {
		if strings.HasPrefix(line, prefix) {
			parts := strings.Split(line, "|")
			if len(parts) == 6 {
				parts[fieldIdx] = newVal
				lines[i] = strings.Join(parts, "|")
				updated = true
			}
		}
	}
	if !updated {
		t.Fatalf("PR #%d not found in %q", prNum, string(raw))
	}
	if writeErr := os.WriteFile(prsFile, []byte(strings.Join(lines, "\n")+"\n"), 0o600); writeErr != nil {
		t.Fatalf("write stateful PRs: %v", writeErr)
	}
}

func setStatefulPRState(t *testing.T, prsFile string, prNum int, newState string) {
	t.Helper()
	updateStatefulPRField(t, prsFile, prNum, 5, newState)
}

func setStatefulPRBase(t *testing.T, prsFile string, prNum int, newBase string) {
	t.Helper()
	updateStatefulPRField(t, prsFile, prNum, 3, newBase)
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

	t.Run("reused_repo_id_different_path_fails_closed_preserving_budget", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repoX := initGitRepo(t, filepath.Join(root, "x", "svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		repoY := initGitRepo(t, filepath.Join(root, "y", "svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		repoZ := initGitRepo(t, filepath.Join(root, "z", "third"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		_ = initOriginRemote(t, repoX)
		_ = initOriginRemote(t, repoY)
		_ = initOriginRemote(t, repoZ)

		calls := 0
		runner := fixAllNginxRunner("repo-id-collision-fixer", &calls, nil)
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoX},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("run 1 failed: err=%v repos=%+v", err, rep1.Repos)
		}
		// Reusing the same derived repo_id ("svc") for a different path while PR #1 is still OPEN must fail closed.
		if _, collisionErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoY},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		}); collisionErr == nil {
			t.Fatal("expected colliding repo_id with different repo_path to fail closed while PR is opened")
		}
		if prLines := readStatefulPRLines(t, prsFile); len(prLines) != 1 {
			t.Fatalf("collision failure must not open a second PR, got %v", prLines)
		}
		ckptAfterErr, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil || ckptAfterErr.CountOpenedPRs() != 1 {
			t.Fatalf("expected x/svc PR receipt preserved (count=1), got err=%v prs=%+v", loadErr, ckptAfterErr.PRs)
		}

		// Assigning distinct manifest repo IDs opens PR #2 for y/svc, keeps both receipts, and enforces MaxOpenPRs=2 against z/third.
		manifestPath := filepath.Join(root, "fleet.json")
		mBytes, err := json.Marshal(fleet.Manifest{
			Version: fleet.ManifestVersion,
			Repos: []fleet.RepoTarget{
				{ID: "svc", Path: repoX},
				{ID: "y-svc", Path: repoY},
				{ID: "z-third", Path: repoZ},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if writeErr := os.WriteFile(manifestPath, mBytes, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       true,
			Migrate:      true,
			OpenPRs:      true,
			Budget:       fleet.Budget{MaxOpenPRs: 2},
			MaxRetries:   1,
			Runner:       runner,
			Now:          fixedClock(3),
		})
		if err != nil || rep3.HasFailures() {
			t.Fatalf("run 3 failed: err=%v rep=%+v", err, rep3)
		}
		if prLines := readStatefulPRLines(t, prsFile); len(prLines) != 2 {
			t.Fatalf("expected exactly 2 PRs (svc + y-svc, z-third deferred by MaxOpenPRs=2), got %v", prLines)
		}
		if rep3.Summary.OpenedPRs != 2 || findRepoCheckpoint(t, rep3.Repos, "z-third").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("expected 2 opened PRs and z-third deferred, got summary=%+v repos=%+v", rep3.Summary, rep3.Repos)
		}
	})

	t.Run("closed_pr_branch_kept_reconciles_and_opens_new_pr", func(t *testing.T) {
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
			Runner:     fixAllNginxRunner("closed-kept-fixer", &calls, nil),
			Now:        fixedClock(1),
		}
		if rep1, err := fleet.Run(t.Context(), opts); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v", err)
		}

		// Close PR #1 on GitHub WITHOUT deleting remote/local branches and WITHOUT moving main.
		setStatefulPRState(t, prsFile, 1, "CLOSED")

		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 failed: err=%v rep=%+v", err, rep2)
		}
		if rc2 := findRepoCheckpoint(t, rep2.Repos, "r"); rc2.ResumedFromCache {
			t.Fatalf("remotely closed PR with kept branch must not be served from cache")
		}
		if len(rep2.PRs) != 1 || rep2.PRs[0].PRURL != "https://github.com/example/fleet/pull/2" || rep2.Usage.PRsOpened != 1 {
			t.Fatalf("expected replacement PR #2 counted in Usage.PRsOpened=1, got usage=%+v prs=%+v", rep2.Usage, rep2.PRs)
		}
		if localSHA, originSHA := mustGit(t, repo, "rev-parse", "refs/heads/pqc/w2-tls-proxy"), mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/w2-tls-proxy"); localSHA != originSHA {
			t.Fatalf("expected synced local=%s origin=%s", localSHA, originSHA)
		}
	})

	t.Run("squash_merged_pr_branch_kept_reconciles_and_opens_new_pr", func(t *testing.T) {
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
			Runner:     fixAllNginxRunner("squash-kept-fixer", &calls, nil),
			Now:        fixedClock(1),
		}
		if rep1, err := fleet.Run(t.Context(), opts); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v", err)
		}

		// Simulate a GitHub squash-merge (new commit on main with NO merge parent to PR #1) while keeping origin branch.
		writeRepoFile(t, repo, "nginx/site.conf", rsFixedNginx)
		writeRepoFile(t, repo, "nginx/new.conf", rsWeakNginx)
		mustGit(t, repo, "add", "-A")
		mustGit(t, repo, "commit", "-qm", "squash merge PR #1 + new weak config")
		mustGit(t, repo, "push", "-q", "origin", "main")
		setStatefulPRState(t, prsFile, 1, "MERGED")

		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 failed: err=%v rep=%+v", err, rep2)
		}
		if len(rep2.PRs) != 1 || rep2.PRs[0].PRURL != "https://github.com/example/fleet/pull/2" || rep2.Usage.PRsOpened != 1 {
			t.Fatalf("expected replacement PR #2 after squash merge with kept branch, got usage=%+v prs=%+v", rep2.Usage, rep2.PRs)
		}
		if localSHA, originSHA := mustGit(t, repo, "rev-parse", "refs/heads/pqc/w2-tls-proxy"), mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/w2-tls-proxy"); localSHA != originSHA {
			t.Fatalf("expected synced local=%s origin=%s", localSHA, originSHA)
		}
	})

	t.Run("merged_pr_removing_step_frees_max_open_prs_budget", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repoA)
		_ = initOriginRemote(t, repoB)

		calls := 0
		opts := fleet.Options{
			RepoPaths:  []string{repoA, repoB},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     fixAllNginxRunner("budget-free-fixer", &calls, nil),
			Now:        fixedClock(1),
		}
		rep1, err := fleet.Run(t.Context(), opts)
		if err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		if findRepoCheckpoint(t, rep1.Repos, "b-svc").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("pass 1 expected b-svc deferred, got %+v", rep1.Repos)
		}

		// Merge PR #1 on a-svc so a-svc now has 0 findings and 0 plan steps.
		mustGit(t, repoA, "merge", "-q", "--no-ff", "-m", "Merge PR 1", "pqc/w2-tls-proxy")
		mustGit(t, repoA, "push", "-q", "origin", "main")
		mustGit(t, repoA, "push", "-q", "origin", ":pqc/w2-tls-proxy")
		setStatefulPRState(t, prsFile, 1, "MERGED")

		// Pass 2 (non-resume): reconciliation marks a-svc PR merged BEFORE budget checks, unblocking b-svc!
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 failed: err=%v rep=%+v", err, rep2)
		}
		if findRepoCheckpoint(t, rep2.Repos, "b-svc").Status != fleet.RepoCompleted {
			t.Fatalf("pass 2 expected b-svc unblocked and completed after a-svc PR merged, got %+v", rep2.Repos)
		}
		if rep2.Summary.OpenedPRs != 1 || rep2.Summary.MergedPRs != 1 {
			t.Fatalf("expected 1 opened (b-svc) and 1 merged (a-svc), got summary=%+v", rep2.Summary)
		}
	})

	t.Run("replacement_prs_enforce_per_run_max_open_prs", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repoA)
		_ = initOriginRemote(t, repoB)

		calls := 0
		runner := fixAllNginxRunner("replacement-budget-fixer", &calls, nil)
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA, repoB},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		})
		if err != nil || rep1.HasFailures() || rep1.Summary.OpenedPRs != 2 {
			t.Fatalf("pass 1 expected 2 opened PRs: err=%v summary=%+v", err, rep1.Summary)
		}

		// Close both PRs on GitHub.
		setStatefulPRState(t, prsFile, 1, "CLOSED")
		setStatefulPRState(t, prsFile, 2, "CLOSED")

		// Pass 2 with lowered MaxOpenPRs=1 must open at most ONE replacement PR and defer the second repo.
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA, repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 failed: err=%v rep=%+v", err, rep2)
		}
		if rep2.Usage.PRsOpened != 1 || rep2.Summary.OpenedPRs != 1 {
			t.Fatalf("replacement pass with MaxOpenPRs=1 must open exactly 1 PR, got usage=%+v summary=%+v", rep2.Usage, rep2.Summary)
		}
		if got := findRepoCheckpoint(t, rep2.Repos, "b-svc").Status; got != fleet.RepoBudgetDeferred {
			t.Fatalf("expected b-svc deferred on replacement pass under MaxOpenPRs=1, got %s", got)
		}
		if prLines := readStatefulPRLines(t, prsFile); len(prLines) != 3 {
			t.Fatalf("expected 3 total PRs (2 closed + 1 new replacement), got %v", prLines)
		}
	})
}

// W2: After an upgrade, a new --include-tests flag, or a removed waiver, --resume --open-prs
// must never keep a stale PR that the current scanner/policy rejects or did not verify.
func TestFleetStaleOpenPRNotKeptAfterInputOrToolChange(t *testing.T) {
	t.Run("upgrade_rejects_unverified_legacy_pr", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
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
		if seedErr := os.WriteFile(prsFile, []byte(fmt.Sprintf("1|%s|pqc/w2-ssh-kex|main|%s|OPEN\n", repo, legacyCommit)), 0o600); seedErr != nil {
			t.Fatal(seedErr)
		}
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
		host, port, cleanup := startDiscoverableTLSServer(t)
		defer cleanup()

		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": "server {\n  listen 127.0.0.1:" + port + " ssl;\n  server_name " + host + ";\n  ssl_protocols TLSv1.3;\n}\n",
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
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("load ckpt1: %v", err)
		}
		rk1 := ckpt1.Repos["r"].ResumeKey
		if rk1 == nil || rk1.ProbeTimeoutNS != time.Microsecond.Nanoseconds() {
			t.Fatalf("expected persisted ProbeTimeoutNS=1000, got %+v", rk1)
		}
		// 1us (1000ns) must not collide with 1s (1000000000ns) at the checkpoint key layer.
		key1s := *rk1
		key1s.ProbeTimeoutNS = time.Second.Nanoseconds()
		if ckpt1.CanSkipRepo("r", stateDir, key1s, false) {
			t.Fatalf("1us and 1s probe timeouts collided in Checkpoint.CanSkipRepo")
		}
	})
}

func TestFleetInPlaceUpdateRefusesUnpublishedLocalBase(t *testing.T) {
	t.Run("step_pr_update_rejects_unpushed_main", func(t *testing.T) {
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
			Runner:     fixAllNginxRunner("unpushed-base-fixer", &calls, nil),
			Now:        fixedClock(1),
		}
		if rep1, err := fleet.Run(t.Context(), opts); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v", err)
		}
		origOriginPR := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/w2-tls-proxy")
		origLocalPR := mustGit(t, repo, "rev-parse", "refs/heads/pqc/w2-tls-proxy")

		// Advance local main WITHOUT pushing to origin.
		writeRepoFile(t, repo, "README.md", "unpublished local commit\n")
		mustGit(t, repo, "add", "README.md")
		mustGit(t, repo, "commit", "-qm", "unpublished local commit")

		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 2 unexpected top-level error: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "r")
		if !rep2.HasFailures() || rc2.Status != fleet.RepoFailed {
			t.Fatalf("expected RepoFailed when local main is unpublished on origin, got %+v", rc2)
		}
		if gotOrigin := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/w2-tls-proxy"); gotOrigin != origOriginPR {
			t.Fatalf("unpublished local main was pushed to origin: origin=%s want %s", gotOrigin, origOriginPR)
		}
		if gotLocal := mustGit(t, repo, "rev-parse", "refs/heads/pqc/w2-tls-proxy"); gotLocal != origLocalPR {
			t.Fatalf("local PR branch was not CAS-restored on origin-base failure: got=%s want=%s", gotLocal, origLocalPR)
		}
	})

	t.Run("install_gate_rejects_unpushed_main", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		_, _ = installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		bareOrigin := initOriginRemote(t, repo)

		// Advance local main WITHOUT pushing to origin before installing gate PR.
		writeRepoFile(t, repo, "README.md", "unpublished local commit\n")
		mustGit(t, repo, "add", "README.md")
		mustGit(t, repo, "commit", "-qm", "unpublished local commit")

		calls := 0
		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			MaxRetries:  1,
			Runner:      fixAllNginxRunner("gate-unpushed-fixer", &calls, nil),
			Now:         fixedClock(1),
		})
		if err != nil {
			t.Fatalf("unexpected top-level error: %v", err)
		}
		if !rep.HasFailures() || findRepoCheckpoint(t, rep.Repos, "r").Status != fleet.RepoFailed {
			t.Fatalf("expected gate PR to fail closed on unpublished local main, got %+v", rep.Repos)
		}
		if out := exec.CommandContext(t.Context(), "git", "-C", bareOrigin, "rev-parse", "--verify", "--quiet", "refs/heads/pqc/install-gate").Run(); out == nil {
			t.Fatal("unpublished local main was pushed via gate branch to origin")
		}
	})
}

func TestFleetNewlyEnabledChallengerNotBypassedOnResumeOrRerun(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	_, _ = installStatefulGH(t, root)
	repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
		"nginx/site.conf": rsWeakNginx,
	})
	_ = initOriginRemote(t, repo)

	calls := 0
	runner := fixAllNginxRunner("challenger-test-fixer", &calls, nil)

	// Pass 1: verify & open PR without a challenger.
	rep1, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:  []string{repo},
		StateDir:   stateDir,
		Migrate:    true,
		OpenPRs:    true,
		MaxRetries: 1,
		Runner:     runner,
		Now:        fixedClock(1),
	})
	if err != nil || rep1.HasFailures() {
		t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
	}

	chalCalls := 0
	rejectingChallenger := funcRunner{
		name: "rejecting-challenger",
		fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
			chalCalls++
			return migrate.AgentResponse{
				Output: `{"verdict":"rejected","summary":"insufficient cipher suite review","issues":["missing cipher review"]}`,
			}, nil
		},
	}

	// Pass 2: --resume enabling a challenger must NOT skip or reuse unchallenged PR.
	rep2, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:        []string{repo},
		StateDir:         stateDir,
		Resume:           true,
		Migrate:          true,
		OpenPRs:          true,
		MaxRetries:       0,
		Runner:           runner,
		ChallengerRunner: rejectingChallenger,
		Now:              fixedClock(2),
	})
	if err != nil {
		t.Fatalf("pass 2 error: %v", err)
	}
	rc2 := findRepoCheckpoint(t, rep2.Repos, "r")
	if !rep2.HasFailures() || rc2.ResumedFromCache || rc2.Status != fleet.RepoPlateau || chalCalls == 0 {
		t.Fatalf("pass 2 (--resume + challenger) must run challenger and plateau, got cached=%v status=%s chalCalls=%d",
			rc2.ResumedFromCache, rc2.Status, chalCalls)
	}

	// Pass 3: non-resume --open-prs with challenger must also NOT reuse unchallenged PR.
	chalCallsBefore := chalCalls
	rep3, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:        []string{repo},
		StateDir:         stateDir,
		Resume:           false,
		Migrate:          true,
		OpenPRs:          true,
		MaxRetries:       0,
		Runner:           runner,
		ChallengerRunner: rejectingChallenger,
		Now:              fixedClock(3),
	})
	if err != nil {
		t.Fatalf("pass 3 error: %v", err)
	}
	rc3 := findRepoCheckpoint(t, rep3.Repos, "r")
	if !rep3.HasFailures() || rc3.Status != fleet.RepoPlateau || chalCalls <= chalCallsBefore {
		t.Fatalf("pass 3 (non-resume + challenger) must run challenger and plateau, got status=%s chalCalls=%d->%d",
			rc3.Status, chalCallsBefore, chalCalls)
	}
}

func TestFleetChangedStepScopeRejectsUncommittedAndReusesUnrelatedScratch(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
		"nginx/site.conf": rsWeakNginx,
	})

	calls := 0
	opts := fleet.Options{
		RepoPaths:  []string{repo},
		StateDir:   stateDir,
		Migrate:    true,
		MaxRetries: 1,
		Runner:     fixAllNginxRunner("scope-fixer", &calls, nil),
		Now:        fixedClock(1),
	}
	if rep1, err := fleet.Run(t.Context(), opts); err != nil || rep1.HasFailures() {
		t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
	}
	if calls != 1 {
		t.Fatalf("pass 1 expected 1 call, got %d", calls)
	}

	// Adding an unrelated scratch file triggers rescan, but verified step w2-tls-proxy is reused with 0 new calls.
	writeRepoFile(t, repo, "notes.txt", "scratch\n")
	opts.Resume = true
	opts.Now = fixedClock(2)
	rep2, err := fleet.Run(t.Context(), opts)
	if err != nil || rep2.HasFailures() || findRepoCheckpoint(t, rep2.Repos, "r").Status != fleet.RepoCompleted {
		t.Fatalf("pass 2 (unrelated scratch) expected completed, got err=%v repos=%+v", err, rep2.Repos)
	}
	if calls != 1 {
		t.Fatalf("unrelated scratch file should preserve verified step reuse (calls=1), got %d", calls)
	}

	// Adding an untracked weak nginx config expands w2-tls-proxy without advancing HEAD: must fail closed!
	writeRepoFile(t, repo, "nginx/extra.conf", rsWeakNginx)
	opts.Now = fixedClock(3)
	rep3, err := fleet.Run(t.Context(), opts)
	if err != nil {
		t.Fatalf("pass 3 top-level error: %v", err)
	}
	rc3 := findRepoCheckpoint(t, rep3.Repos, "r")
	if !rep3.HasFailures() || rc3.Status != fleet.RepoFailed || rc3.ResumedFromCache {
		t.Fatalf("uncommitted weak config expanding step scope must fail closed, got %+v", rc3)
	}
}

func TestFleetPartialPushFailureRecoversOnRetry(t *testing.T) {
	t.Run("transient_error_before_create_recovers_on_retry", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failBeforeMarker := filepath.Join(t.TempDir(), "fail-before-create")
		prsFile, _ := installStatefulGHWithFaults(t, root, failBeforeMarker, "")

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
			Runner:     fixAllNginxRunner("partial-push-fixer", &calls, nil),
			Now:        fixedClock(1),
		}
		if rep1, err := fleet.Run(t.Context(), opts); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}

		// Merge PR #1 (keeping origin branch), add new weak config, push main.
		mustGit(t, repo, "merge", "-q", "--no-ff", "-m", "Merge PR 1", "pqc/w2-tls-proxy")
		mustGit(t, repo, "push", "-q", "origin", "main")
		setStatefulPRState(t, prsFile, 1, "MERGED")
		writeRepoFile(t, repo, "nginx/new.conf", rsWeakNginx)
		mustGit(t, repo, "add", "-A")
		mustGit(t, repo, "commit", "-qm", "add weak nginx/new.conf")
		mustGit(t, repo, "push", "-q", "origin", "main")

		// Reconcile merged PR #1, then run an intervening local-only migration on an alternate base
		// ("release", same head branch & origin) which clears PRURL while preserving BOTH
		// OriginCommitSHA and LastRemotePRNum=1 so returning to main + hitting transient 502
		// recognizes historical merged PR #1 instead of failing as ambiguousTerminal!
		reconcileOpts := opts
		reconcileOpts.Resume = true
		reconcileOpts.Budget = fleet.Budget{MaxWave: 1}
		reconcileOpts.Now = fixedClock(2)
		if _, recErr := fleet.Run(t.Context(), reconcileOpts); recErr != nil {
			t.Fatalf("pass 1b reconcile merged PR #1 error: %v", recErr)
		}
		mustGit(t, repo, "branch", "release", "main")
		localOpts := opts
		localOpts.Resume = true
		localOpts.BaseBranch = "release"
		localOpts.OpenPRs = false
		localOpts.Now = fixedClock(3)
		if repLocal, locErr := fleet.Run(t.Context(), localOpts); locErr != nil || repLocal.HasFailures() {
			t.Fatalf("pass 1c intervening local-only release migration failed: err=%v rep=%+v", locErr, repLocal)
		}
		if err := os.WriteFile(failBeforeMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		// Pass 2: pushes replacement branch to origin, then fails gh pr create -> persists pushed SHA for recovery.
		opts.Resume = true
		opts.Now = fixedClock(4)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 2 top-level error: %v", err)
		}
		if !rep2.HasFailures() || findRepoCheckpoint(t, rep2.Repos, "r").Status != fleet.RepoFailed {
			t.Fatalf("pass 2 expected RepoFailed on simulated gh 502, got %+v", rep2.Repos)
		}
		pushedSHA := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/w2-tls-proxy")
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		pr2 := ckpt2.PRs[fleet.PRKey("r", "w2-tls-proxy")]
		if pr2.OriginCommitSHA != pushedSHA || pr2.PendingCreateSHA != pushedSHA || pr2.Status == fleet.PRStatusOpened || pr2.LastRemotePRNum != 1 {
			t.Fatalf("expected persisted OriginCommitSHA/PendingCreateSHA=%s and LastRemotePRNum=1 after push+gh failure, got %+v", pushedSHA, pr2)
		}

		// Pass 3: retry recovers cleanly using the persisted pushed SHA + LastRemotePRNum=1 and opens PR #2!
		opts.Now = fixedClock(5)
		rep3, err := fleet.Run(t.Context(), opts)
		if err != nil || rep3.HasFailures() {
			t.Fatalf("pass 3 retry failed to recover: err=%v rep=%+v", err, rep3)
		}
		if len(rep3.PRs) != 1 || rep3.PRs[0].Status != fleet.PRStatusOpened || rep3.PRs[0].PRURL != "https://github.com/example/fleet/pull/2" || rep3.PRs[0].PendingCreateSHA != "" {
			t.Fatalf("pass 3 expected recovered PR #2 with cleared PendingCreateSHA, got %+v", rep3.PRs)
		}
	})

	t.Run("lost_response_after_pr_created_adopted_on_retry", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failAfterMarker := filepath.Join(t.TempDir(), "fail-after-create")
		prsFile, _ := installStatefulGHWithFaults(t, root, "", failAfterMarker)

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
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     fixAllNginxRunner("lost-response-fixer", &calls, nil),
			Now:        fixedClock(1),
		}
		if rep1, err := fleet.Run(t.Context(), opts); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}

		// Merge PR #1, land new weak config, and arm lost-response failure AFTER GitHub creates PR #2.
		mustGit(t, repo, "merge", "-q", "--no-ff", "-m", "Merge PR 1", "pqc/w2-tls-proxy")
		mustGit(t, repo, "push", "-q", "origin", "main")
		setStatefulPRState(t, prsFile, 1, "MERGED")
		writeRepoFile(t, repo, "nginx/new.conf", rsWeakNginx)
		mustGit(t, repo, "add", "-A")
		mustGit(t, repo, "commit", "-qm", "add weak nginx/new.conf")
		mustGit(t, repo, "push", "-q", "origin", "main")
		if err := os.WriteFile(failAfterMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 2 top-level error: %v", err)
		}
		if !rep2.HasFailures() || findRepoCheckpoint(t, rep2.Repos, "r").Status != fleet.RepoFailed {
			t.Fatalf("pass 2 expected RepoFailed on lost HTTP response, got %+v", rep2.Repos)
		}
		if got := len(readStatefulPRLines(t, prsFile)); got != 2 {
			t.Fatalf("expected GitHub to have created PR #2 before response dropped, got %d PRs", got)
		}

		// Pass 3: reconcile adopts PR #2 matching PendingCreateSHA with 0 extra agent calls and 0 duplicate PRs!
		callsBefore := calls
		opts.Now = fixedClock(3)
		rep3, err := fleet.Run(t.Context(), opts)
		if err != nil || rep3.HasFailures() {
			t.Fatalf("pass 3 failed to adopt created PR #2: err=%v rep=%+v", err, rep3)
		}
		if len(rep3.PRs) != 1 || rep3.PRs[0].Status != fleet.PRStatusOpened || rep3.PRs[0].PRURL != "https://github.com/example/fleet/pull/2" || rep3.PRs[0].PendingCreateSHA != "" {
			t.Fatalf("pass 3 expected adopted PR #2, got %+v", rep3.PRs)
		}
		if calls != callsBefore || len(readStatefulPRLines(t, prsFile)) != 2 {
			t.Fatalf("expected zero extra agent runs or PR creates after adopting PR #2 (calls %d->%d, prs=%d)",
				callsBefore, calls, len(readStatefulPRLines(t, prsFile)))
		}
		rc3 := findRepoCheckpoint(t, rep3.Repos, "r")
		if rc3.Status != fleet.RepoCompleted || rc3.Migrate == nil || rc3.Migrate.StepsFailed != 0 || rc3.Migrate.StepsPlateau != 0 || rc3.Migrate.StepsVerified != 1 || rc3.Migrate.ReportPath != "" {
			t.Fatalf("pass 3 expected clean completed MigrateSummary without stale failed ReportPath after adopting PR #2, got status=%s migrate=%+v", rc3.Status, rc3.Migrate)
		}
	})

	t.Run("lost_response_reserves_same_run_budget_against_next_repo", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failAfterMarker := filepath.Join(t.TempDir(), "fail-after-create")
		prsFile, _ := installStatefulGHWithFaults(t, root, "", failAfterMarker)
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repoA)
		_ = initOriginRemote(t, repoB)
		if err := os.WriteFile(failAfterMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		calls := 0
		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA, repoB},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     fixAllNginxRunner("same-run-reserve-fixer", &calls, nil),
			Now:        fixedClock(1),
		})
		if err != nil {
			t.Fatalf("unexpected top-level error: %v", err)
		}
		if got := len(readStatefulPRLines(t, prsFile)); got != 1 {
			t.Fatalf("lost creation response on a-svc must reserve MaxOpenPRs=1 so b-svc does not open PR #2 in same run; got %d PRs", got)
		}
		if findRepoCheckpoint(t, rep.Repos, "a-svc").Status != fleet.RepoFailed || findRepoCheckpoint(t, rep.Repos, "b-svc").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("expected a-svc failed (pending) and b-svc deferred, got %+v", rep.Repos)
		}
	})

	t.Run("retargeted_pending_pr_fails_closed_during_reconciliation", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failAfterMarker := filepath.Join(t.TempDir(), "fail-after-create")
		prsFile, _ := installStatefulGHWithFaults(t, root, "", failAfterMarker)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repo)
		if err := os.WriteFile(failAfterMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		calls := 0
		opts := fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     fixAllNginxRunner("retarget-pending-fixer", &calls, nil),
			Now:        fixedClock(1),
		}
		rep1, err := fleet.Run(t.Context(), opts)
		if err != nil || !rep1.HasFailures() {
			t.Fatalf("pass 1 expected lost-response failure, got err=%v rep=%+v", err, rep1)
		}
		// Maintainer retargets the pending PR on GitHub to release before retry runs.
		setStatefulPRBase(t, prsFile, 1, "release")

		opts.Resume = true
		opts.Now = fixedClock(2)
		if _, recErr := fleet.Run(t.Context(), opts); recErr == nil || !strings.Contains(recErr.Error(), "retargeted") {
			t.Fatalf("expected retargeted pending PR reconciliation to fail closed, got %v", recErr)
		}
	})

	t.Run("local_only_migration_preserves_pending_and_closed_pr_metadata", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failAfterMarker := filepath.Join(t.TempDir(), "fail-after-create")
		prsFile, _ := installStatefulGHWithFaults(t, root, "", failAfterMarker)
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repoA)
		_ = initOriginRemote(t, repoB)

		calls := 0
		runner := fixAllNginxRunner("local-preserve-fixer", &calls, nil)
		// Open PR #1 on a-svc, close it on GitHub, and reconcile it to CLOSED.
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		setStatefulPRState(t, prsFile, 1, "CLOSED")
		// Run repoB with armed lost-response failure (reconciling repoA to CLOSED and leaving repoB PendingCreateSHA).
		if err := os.WriteFile(failAfterMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		}); err != nil {
			t.Fatalf("pass 2 unexpected error: %v", err)
		}

		// Local-only migration across both repos MUST preserve repoA's closed PRURL and repoB's PendingCreateSHA.
		if rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA, repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    false,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(3),
		}); err != nil || rep3.HasFailures() {
			t.Fatalf("pass 3 local-only failed: err=%v rep=%+v", err, rep3)
		}
		ckpt3, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		prA := ckpt3.PRs[fleet.PRKey("a-svc", "w2-tls-proxy")]
		prB := ckpt3.PRs[fleet.PRKey("b-svc", "w2-tls-proxy")]
		if prA.Status != fleet.PRStatusClosed || prA.PRURL != "https://github.com/example/fleet/pull/1" {
			t.Fatalf("local-only run lost closed PRURL on a-svc: %+v", prA)
		}
		if prB.PendingCreateSHA == "" {
			t.Fatalf("local-only run lost PendingCreateSHA on b-svc: %+v", prB)
		}

		// Reopen PR #1 on GitHub; next --open-prs run must restore PR #1 AND adopt PR #2!
		setStatefulPRState(t, prsFile, 1, "OPEN")
		rep4, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA, repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(4),
		})
		if err != nil || rep4.HasFailures() {
			t.Fatalf("pass 4 reconcile failed: err=%v rep=%+v", err, rep4)
		}
		if rep4.Summary.OpenedPRs != 2 || len(readStatefulPRLines(t, prsFile)) != 2 {
			t.Fatalf("expected reopened PR #1 and adopted PR #2 both tracked as opened (total 2), got summary=%+v prs=%v",
				rep4.Summary, readStatefulPRLines(t, prsFile))
		}
	})

	t.Run("missing_repo_checkout_fails_pending_reconciliation_preserving_reservation", func(t *testing.T) {
		root := t.TempDir()
		// Place repoA nested inside unrelatedRepo sharing the EXACT SAME origin URL as repoA so
		// removing repoA/.git proves canonical worktree-root verification fails closed independently
		// of origin URL matching!
		unrelatedRepo := initGitRepo(t, filepath.Join(root, "unrelated"), map[string]string{"main.go": "package main\n"})
		stateDir := filepath.Join(unrelatedRepo, ".latis-fleet")
		failAfterMarker := filepath.Join(t.TempDir(), "fail-after-create")
		_, _ = installStatefulGHWithFaults(t, root, "", failAfterMarker)
		repoA := initGitRepo(t, filepath.Join(unrelatedRepo, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		bareOriginA := initOriginRemote(t, repoA)
		mustGit(t, unrelatedRepo, "remote", "add", "origin", bareOriginA)
		_ = initOriginRemote(t, repoB)
		if err := os.WriteFile(failAfterMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		calls := 0
		runner := fixAllNginxRunner("missing-checkout-fixer", &calls, nil)
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1 unexpected top-level error: %v", err)
		}
		// Remove nested repoA's .git while parent unrelatedRepo shares the exact same origin URL:
		// reconciliation MUST require canonical worktree root == repoA and fail closed!
		if rmErr := os.RemoveAll(filepath.Join(repoA, ".git")); rmErr != nil {
			t.Fatal(rmErr)
		}
		if _, recErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		}); recErr == nil || !strings.Contains(recErr.Error(), "worktree root") {
			t.Fatalf("expected nested checkout stripped of .git inside same-origin parent repo to fail worktree root check, got %v", recErr)
		}
		// Re-init repoA as a standalone git repo pointing at a DIFFERENT origin remote:
		// reconciliation MUST fail origin identity check!
		otherOrigin := filepath.Join(root, "other-origin.git")
		initBareOriginDir(t, otherOrigin)
		mustGit(t, repoA, "init", "-q", "-b", "main")
		mustGit(t, repoA, "remote", "add", "origin", otherOrigin)
		if _, recErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(3),
		}); recErr == nil || !strings.Contains(recErr.Error(), "origin") {
			t.Fatalf("expected replaced repo checkout with different origin to fail origin check, got %v", recErr)
		}
		// Also verify complete removal of repoA fails closed as unavailable.
		if rmErr := os.RemoveAll(repoA); rmErr != nil {
			t.Fatal(rmErr)
		}
		if _, recErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(4),
		}); recErr == nil || !strings.Contains(recErr.Error(), "unavailable") {
			t.Fatalf("expected missing checkout during pending PR reconciliation to fail closed, got %v", recErr)
		}
		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil || ckpt.CountActiveBudgetPRs() != 1 {
			t.Fatalf("pending PR reservation must remain intact after checkout identity/missing errors, got err=%v count=%d", loadErr, ckpt.CountActiveBudgetPRs())
		}
	})

	t.Run("inherited_gh_repo_cannot_redirect_create_or_pending_reconciliation", func(t *testing.T) {
		t.Setenv("GH_REPO", "attacker/unrelated-repo")
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failAfterMarker := filepath.Join(t.TempDir(), "fail-after-create")
		prsFile, callsFile := installStatefulGHWithFaults(t, root, "", failAfterMarker)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repo)
		if err := os.WriteFile(failAfterMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		calls := 0
		runner := fixAllNginxRunner("gh-repo-strip-fixer", &calls, nil)
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1 unexpected top-level error: %v", err)
		}
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		})
		if err != nil || rep2.HasFailures() || len(readStatefulPRLines(t, prsFile)) != 1 {
			t.Fatalf("pass 2 reconciliation failed under inherited GH_REPO: err=%v rep=%+v prs=%v", err, rep2, readStatefulPRLines(t, prsFile))
		}
		if rawCalls, rErr := os.ReadFile(callsFile); rErr != nil || strings.Contains(string(rawCalls), "GH_REPO_LEAK") {
			t.Fatalf("inherited GH_REPO leaked to gh subprocess: err=%v log=%q", rErr, string(rawCalls))
		}
	})

	t.Run("local_base_switch_preserves_pending_and_closed_receipt_bases_and_origin_lease", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failBeforeMarker := filepath.Join(t.TempDir(), "fail-before-create")
		failAfterMarker := filepath.Join(t.TempDir(), "fail-after-create")
		prsFile, _ := installStatefulGHWithFaults(t, root, failBeforeMarker, failAfterMarker)
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		bareOriginA := initOriginRemote(t, repoA)
		bareOriginB := initOriginRemote(t, repoB)

		calls := 0
		runner := fixAllNginxRunner("local-base-preserve-fixer", &calls, nil)
		// Arm lost response on repoA (PendingCreateSHA against main) and transient 502 on repoB.
		if err := os.WriteFile(failAfterMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}); err != nil {
			t.Fatalf("repoA pass 1 error: %v", err)
		}
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		origPendingA := ckpt1.PRs[fleet.PRKey("a-svc", "w2-tls-proxy")].PendingCreateSHA
		if origPendingA == "" {
			t.Fatalf("expected PendingCreateSHA on repoA after pass 1, got %+v", ckpt1.PRs)
		}
		// Switch repoA to local --base release WHILE PendingCreateSHA is still unreconciled!
		// Must preserve PendingCreateSHA, OriginRemoteURL, BaseBranch="main", and active reservation count.
		mustGit(t, repoA, "branch", "release", "main")
		if rep2, runErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA},
			StateDir:   stateDir,
			BaseBranch: "release",
			Migrate:    true,
			OpenPRs:    false,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		}); runErr != nil || rep2.HasFailures() {
			t.Fatalf("repoA local-only release pass 2 failed: err=%v rep=%+v", runErr, rep2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		prA2 := ckpt2.PRs[fleet.PRKey("a-svc", "w2-tls-proxy")]
		if prA2.PendingCreateSHA != origPendingA || prA2.BaseBranch != "main" || prA2.OriginRemoteURL != bareOriginA || ckpt2.CountActiveBudgetPRs() != 1 {
			t.Fatalf("repoA local-only release run corrupted unreconciled pending receipt: pr=%+v count=%d", prA2, ckpt2.CountActiveBudgetPRs())
		}
		// Now run repoB with transient 502 (PendingCreateSHA cleared on reconcile, OriginCommitSHA retained).
		if writeErr := os.WriteFile(failBeforeMarker, []byte("1\n"), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		if _, runErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(3),
		}); runErr != nil {
			t.Fatalf("repoB pass 3 error: %v", runErr)
		}
		// Reconcile repoB's cleared pending while MaxWave=1 defers wave-2 step execution.
		if _, runErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxWave: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(4),
		}); runErr != nil {
			t.Fatalf("repoB reconcile pass 4 error: %v", runErr)
		}
		// Local-only CHANGED-BASE run on repoB (--base release, same head branch) must ALSO preserve
		// both OriginCommitSHA recovery lease and OriginRemoteURL identity across base switches!
		mustGit(t, repoB, "branch", "release", "main")
		if rep5, runErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			BaseBranch: "release",
			Migrate:    true,
			OpenPRs:    false,
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-14T15:00:00Z"),
			Now:        fixedClock(5),
		}); runErr != nil || rep5.HasFailures() {
			t.Fatalf("repoB local-only release pass 5 failed: err=%v rep=%+v", runErr, rep5)
		}
		ckpt5, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if prB := ckpt5.PRs[fleet.PRKey("b-svc", "w2-tls-proxy")]; prB.OriginCommitSHA == "" || prB.OriginRemoteURL != bareOriginB {
			t.Fatalf("repoB local-only changed-base run discarded OriginCommitSHA/OriginRemoteURL recovery lease: got %+v want origin=%q", prB, bareOriginB)
		}
		// Retry repoB with --open-prs and a distinct commit timestamp MUST succeed using the preserved lease!
		rep6, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			BaseBranch: "main",
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-14T16:00:00Z"),
			Now:        fixedClock(6),
		})
		if err != nil || rep6.HasFailures() || len(readStatefulPRLines(t, prsFile)) != 2 {
			t.Fatalf("repoB retry with preserved lease failed: err=%v rep=%+v prs=%v", err, rep6, readStatefulPRLines(t, prsFile))
		}
	})

	t.Run("failed_gate_creation_charges_max_repos_budget", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failAfterMarker := filepath.Join(t.TempDir(), "fail-after-create")
		_, _ = installStatefulGHWithFaults(t, root, "", failAfterMarker)
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repoA)
		_ = initOriginRemote(t, repoB)
		if err := os.WriteFile(failAfterMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		calls := 0
		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repoA, repoB},
			StateDir:    stateDir,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxRepos: 1, MaxOpenPRs: 2},
			MaxRetries:  1,
			Runner:      fixAllNginxRunner("gate-max-repos-fixer", &calls, nil),
			Now:         fixedClock(1),
		})
		if err != nil {
			t.Fatalf("unexpected top-level error: %v", err)
		}
		if rep.Usage.ReposMigrated != 1 {
			t.Fatalf("failed gate creation must charge ReposMigrated=1, got usage=%+v", rep.Usage)
		}
		if findRepoCheckpoint(t, rep.Repos, "a-svc").Status != fleet.RepoFailed {
			t.Fatalf("expected a-svc RepoFailed, got %+v", rep.Repos)
		}
		if findRepoCheckpoint(t, rep.Repos, "b-svc").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("expected b-svc RepoBudgetDeferred under MaxRepos=1, got %+v", rep.Repos)
		}
		if calls != 0 {
			t.Fatalf("expected 0 agent calls on b-svc after gate exhausted MaxRepos=1, got %d", calls)
		}
	})

	t.Run("pending_replacement_on_new_base_does_not_inherit_closed_pr_url", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failBeforeMarker := filepath.Join(t.TempDir(), "fail-before-create")
		prsFile, _ := installStatefulGHWithFaults(t, root, failBeforeMarker, "")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repo)

		calls := 0
		runner := fixAllNginxRunner("new-base-pending-fixer", &calls, nil)
		// Pass 1: open PR #1 against main with fixed timestamp T1.
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			BaseBranch: "main",
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-14T12:00:00Z"),
			Now:        fixedClock(1),
		}); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		// Close PR #1 on GitHub, create release branch on origin, then fail gh pr create on release
		// with a DISTINCT commit timestamp T2 (forcing a different commit SHA so push requires the
		// retained same-head --force-with-lease across the base switch!).
		setStatefulPRState(t, prsFile, 1, "CLOSED")
		mustGit(t, repo, "branch", "release", "main")
		mustGit(t, repo, "push", "-q", "origin", "release")
		if err := os.WriteFile(failBeforeMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			BaseBranch: "release",
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-14T13:00:00Z"),
			Now:        fixedClock(2),
		}); err != nil {
			t.Fatalf("pass 2 unexpected top-level error: %v", err)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		pr := ckpt2.PRs[fleet.PRKey("r", "w2-tls-proxy")]
		if pr.BaseBranch != "release" || pr.PendingCreateSHA == "" || pr.PRURL != "" || pr.Status != fleet.PRStatusLocalBranch || pr.PriorClosedPRURL != "https://github.com/example/fleet/pull/1" || pr.PriorClosedBaseBranch != "main" {
			t.Fatalf("pending replacement on release must preserve prior closed main PR separately without attaching URL, got %+v", pr)
		}
		// Maintainer reopens PR #1 on main BEFORE the first reconciliation after failed release replacement:
		// reconciliation MUST NOT falsely reject PR #1 as retargeted; it must confirm absence of any
		// release PR, restore PR #1 on main as PRStatusOpened, and enforce MaxOpenPRs=1 against repoB!
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repoB)
		setStatefulPRState(t, prsFile, 1, "OPEN")
		repReopen, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(3),
		})
		if err != nil || repReopen.HasFailures() || findRepoCheckpoint(t, repReopen.Repos, "b-svc").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("reopened PR #1 before first reconciliation must restore opened PR #1 and enforce MaxOpenPRs=1 against repoB: err=%v rep=%+v", err, repReopen)
		}
		ckptReopen, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if restored := ckptReopen.PRs[fleet.PRKey("r", "w2-tls-proxy")]; restored.Status != fleet.PRStatusOpened || restored.BaseBranch != "main" || restored.PRURL != "https://github.com/example/fleet/pull/1" || restored.PendingCreateSHA != "" {
			t.Fatalf("expected restored opened main PR #1 after reopen-before-reconciliation, got %+v", restored)
		}
		// Close PR #1 again and retry release with a third distinct timestamp T3 -> succeeds via retained head lease!
		setStatefulPRState(t, prsFile, 1, "CLOSED")
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			BaseBranch: "release",
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-14T14:00:00Z"),
			Now:        fixedClock(4),
		})
		if err != nil || rep3.HasFailures() || len(readStatefulPRLines(t, prsFile)) != 2 {
			t.Fatalf("pass 3 replacement on release failed: err=%v rep=%+v prs=%v", err, rep3, readStatefulPRLines(t, prsFile))
		}
	})

	t.Run("reopened_prior_pr_with_closed_replacement_fails_closed_preserving_budget", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failAfterMarker := filepath.Join(t.TempDir(), "fail-after-create")
		prsFile, _ := installStatefulGHWithFaults(t, root, "", failAfterMarker)
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repoA)
		_ = initOriginRemote(t, repoB)

		calls := 0
		runner := fixAllNginxRunner("reopen-conflict-fixer", &calls, nil)
		// Pass 1 opens PR #1 on main, then maintainer closes PR #1.
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA},
			StateDir:   stateDir,
			BaseBranch: "main",
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-14T12:00:00Z"),
			Now:        fixedClock(1),
		}); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		setStatefulPRState(t, prsFile, 1, "CLOSED")
		mustGit(t, repoA, "branch", "release", "main")
		mustGit(t, repoA, "push", "-q", "origin", "release")

		// Pass 2: replacement on release creates PR #2 on GitHub, then drops the response.
		if err := os.WriteFile(failAfterMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA},
			StateDir:   stateDir,
			BaseBranch: "release",
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-14T13:00:00Z"),
			Now:        fixedClock(2),
		}); err != nil {
			t.Fatalf("pass 2 unexpected top-level error: %v", err)
		}
		// Before reconciliation, verify BOTH newest-first both-open conflict (PR #2 listed BEFORE PR #1,
		// matching GitHub CLI newest-first order) AND closed-replacement + reopened-prior conflict fail closed!
		setStatefulPRState(t, prsFile, 1, "OPEN")
		// Reverse prsFile lines so PR #2 (OPEN replacement) appears BEFORE PR #1 (OPEN reopened prior)!
		lines := readStatefulPRLines(t, prsFile)
		if len(lines) != 2 {
			t.Fatalf("expected 2 PR lines, got %v", lines)
		}
		if wErr := os.WriteFile(prsFile, []byte(lines[1]+"\n"+lines[0]+"\n"), 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		if _, recErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(3),
		}); recErr == nil || !strings.Contains(recErr.Error(), "was reopened while replacement PR") {
			t.Fatalf("expected newest-first both-open replacement + reopened prior PR conflict to fail closed, got %v", recErr)
		}
		ckpt3a, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if got3a := ckpt3a.PRs[fleet.PRKey("a-svc", "w2-tls-proxy")]; got3a.PendingCreateSHA == "" || got3a.PriorClosedPRURL != "https://github.com/example/fleet/pull/1" || ckpt3a.CountActiveBudgetPRs() != 1 {
			t.Fatalf("both-open conflict must preserve PendingCreateSHA, PriorClosedPRURL, and budget reservation, got %+v count=%d", got3a, ckpt3a.CountActiveBudgetPRs())
		}

		// Now close replacement PR #2 while PR #1 stays OPEN -> MUST also fail closed preserving reservation!
		setStatefulPRState(t, prsFile, 2, "CLOSED")
		if _, recErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(4),
		}); recErr == nil || !strings.Contains(recErr.Error(), "was reopened while replacement PR") {
			t.Fatalf("expected reopened prior PR + closed replacement PR conflict to fail closed, got %v", recErr)
		}
		ckpt3, err := fleet.LoadCheckpoint(stateDir)
		if err != nil || ckpt3.CountActiveBudgetPRs() != 1 {
			t.Fatalf("conflicting reopened prior PR + closed replacement must preserve active budget reservation, got err=%v count=%d", err, ckpt3.CountActiveBudgetPRs())
		}
	})

	t.Run("same_base_pending_replacement_reopened_prior_with_closed_replacement_fails_closed", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failAfterMarker := filepath.Join(t.TempDir(), "fail-after-create")
		prsFile, _ := installStatefulGHWithFaults(t, root, "", failAfterMarker)
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repoA)
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repoB)

		calls := 0
		runner := fixAllNginxRunner("same-base-reopen-fixer", &calls, nil)

		// Pass 1: Repo A opens PR #1 against main.
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-16T03:00:00Z"),
			Now:        fixedClock(1),
		}); err != nil || rep1.HasFailures() || len(readStatefulPRLines(t, prsFile)) != 1 {
			t.Fatalf("pass 1 failed: err=%v rep=%+v prs=%v", err, rep1, readStatefulPRLines(t, prsFile))
		}

		// Close PR #1, then start a SAME-BASE replacement on main where PR #2 is created but response is lost.
		setStatefulPRState(t, prsFile, 1, "CLOSED")
		if err := os.WriteFile(failAfterMarker, []byte("fail\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-16T04:00:00Z"),
			Now:        fixedClock(2),
		}); err != nil {
			t.Fatalf("pass 2 unexpected top-level error: %v", err)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		pendingSHA := ckpt2.PRs[fleet.PRKey("a-svc", "w2-tls-proxy")].PendingCreateSHA
		if pendingSHA == "" {
			t.Fatalf("expected PendingCreateSHA on pass 2, got %+v", ckpt2.PRs[fleet.PRKey("a-svc", "w2-tls-proxy")])
		}

		// Mirror GitHub: both PR #1 and PR #2 share the same head branch at pendingSHA;
		// maintainer CLOSES replacement PR #2 AND REOPENS original PR #1!
		lines := readStatefulPRLines(t, prsFile)
		if len(lines) != 2 {
			t.Fatalf("expected 2 PR lines, got %v", lines)
		}
		parts1 := strings.Split(lines[0], "|")
		parts1[4] = pendingSHA
		parts1[5] = "OPEN"
		parts2 := strings.Split(lines[1], "|")
		parts2[5] = "CLOSED"
		if wErr := os.WriteFile(prsFile, []byte(strings.Join(parts1, "|")+"\n"+strings.Join(parts2, "|")+"\n"), 0o600); wErr != nil {
			t.Fatal(wErr)
		}

		// Pass 3 MUST fail closed (NOT silently adopt PR #1 while dropping closed PR #2!).
		if _, recErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(3),
		}); recErr == nil || !strings.Contains(recErr.Error(), "was reopened while replacement PR") {
			t.Fatalf("expected same-base reopened prior PR #1 + closed replacement PR #2 conflict to fail closed, got %v", recErr)
		}
		ckpt3, err := fleet.LoadCheckpoint(stateDir)
		if err != nil || ckpt3.CountActiveBudgetPRs() != 1 || ckpt3.PRs[fleet.PRKey("a-svc", "w2-tls-proxy")].PendingCreateSHA == "" {
			t.Fatalf("same-base conflict must preserve PendingCreateSHA and active budget reservation, got err=%v pr=%+v", err, ckpt3.PRs[fleet.PRKey("a-svc", "w2-tls-proxy")])
		}
	})

	t.Run("same_sha_historical_closed_pr_on_main_does_not_block_release_recovery", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failBeforeMarker := filepath.Join(t.TempDir(), "fail-before-create")
		prsFile, _ := installStatefulGHWithFaults(t, root, failBeforeMarker, "")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repo)

		calls := 0
		runner := fixAllNginxRunner("same-sha-base-switch-fixer", &calls, nil)
		sameTS := gitDateGetenv("2026-12-14T12:00:00Z")
		// Pass 1: open PR #1 against main with fixed timestamp T1.
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			BaseBranch: "main",
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     sameTS,
			Now:        fixedClock(1),
		}); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		// Close PR #1 on main, branch release from the exact same base commit, and hit transient 502
		// on release with the EXACT SAME commit timestamp T1 (producing an identical commit SHA!).
		setStatefulPRState(t, prsFile, 1, "CLOSED")
		mustGit(t, repo, "branch", "release", "main")
		mustGit(t, repo, "push", "-q", "origin", "release")
		if err := os.WriteFile(failBeforeMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			BaseBranch: "release",
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     sameTS,
			Now:        fixedClock(2),
		}); err != nil {
			t.Fatalf("pass 2 unexpected top-level error: %v", err)
		}
		// Pass 3: retry on release MUST exclude known historical PR #1 (LastRemotePRNum=1) instead of
		// falsely flagging it as retargeted, and open PR #2 cleanly!
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			BaseBranch: "release",
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     sameTS,
			Now:        fixedClock(3),
		})
		if err != nil || rep3.HasFailures() || len(readStatefulPRLines(t, prsFile)) != 2 {
			t.Fatalf("pass 3 same-SHA release recovery failed: err=%v rep=%+v prs=%v", err, rep3, readStatefulPRLines(t, prsFile))
		}
	})

	t.Run("closed_before_reconciliation_pr_retains_url_for_reopen_tracking", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failAfterMarker := filepath.Join(t.TempDir(), "fail-after-create")
		prsFile, _ := installStatefulGHWithFaults(t, root, "", failAfterMarker)
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repoA)
		_ = initOriginRemote(t, repoB)
		if err := os.WriteFile(failAfterMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		calls := 0
		runner := fixAllNginxRunner("closed-before-reconcile-fixer", &calls, nil)
		// Pass 1: GitHub creates PR #1 on repoA, response drops -> PendingCreateSHA stored.
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1 unexpected error: %v", err)
		}
		// Maintainer closes PR #1 BEFORE fleet reconciles the lost response.
		setStatefulPRState(t, prsFile, 1, "CLOSED")
		// Pass 2: reconcile across all states via repoB run (MaxWave=1 so repoB defers without opening).
		if rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxWave: 1, MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		}); err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 reconcile failed: err=%v rep=%+v", err, rep2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		prA := ckpt2.PRs[fleet.PRKey("a-svc", "w2-tls-proxy")]
		if prA.Status != fleet.PRStatusClosed || prA.PRURL != "https://github.com/example/fleet/pull/1" || prA.PendingCreateSHA != "" {
			t.Fatalf("closed-before-reconciliation PR must record PRStatusClosed and URL, got %+v", prA)
		}
		// Maintainer later REOPENS PR #1: Pass 3 MUST detect reopen and defer repoB under MaxOpenPRs=1!
		setStatefulPRState(t, prsFile, 1, "OPEN")
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(3),
		})
		if err != nil || rep3.HasFailures() {
			t.Fatalf("pass 3 reopen check failed: err=%v rep=%+v", err, rep3)
		}
		if findRepoCheckpoint(t, rep3.Repos, "b-svc").Status != fleet.RepoBudgetDeferred || len(readStatefulPRLines(t, prsFile)) != 1 {
			t.Fatalf("reopened PR #1 must enforce MaxOpenPRs=1 against repoB, got repos=%+v prs=%v", rep3.Repos, readStatefulPRLines(t, prsFile))
		}
	})

	t.Run("ambiguous_updated_closed_pr_preserves_pending_reservation", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failAfterMarker := filepath.Join(t.TempDir(), "fail-after-create")
		prsFile, _ := installStatefulGHWithFaults(t, root, "", failAfterMarker)
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repoA)
		_ = initOriginRemote(t, repoB)
		if err := os.WriteFile(failAfterMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		calls := 0
		runner := fixAllNginxRunner("ambiguous-closed-fixer", &calls, nil)
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1 unexpected error: %v", err)
		}
		// Simulate maintainer updating the PR branch OID and closing PR #1 before reconciliation.
		updateStatefulPRField(t, prsFile, 1, 4, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
		setStatefulPRState(t, prsFile, 1, "CLOSED")

		if _, recErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		}); recErr == nil || !strings.Contains(recErr.Error(), "cannot safely confirm absence") {
			t.Fatalf("expected ambiguous updated-and-closed PR to fail closed instead of clearing pending reservation, got %v", recErr)
		}
		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil || ckpt.CountActiveBudgetPRs() != 1 {
			t.Fatalf("pending reservation must remain active after ambiguous terminal PR error, got err=%v count=%d", loadErr, ckpt.CountActiveBudgetPRs())
		}
	})

	t.Run("retargeted_closed_pr_matching_pending_sha_preserves_reservation", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failAfterMarker := filepath.Join(t.TempDir(), "fail-after-create")
		prsFile, _ := installStatefulGHWithFaults(t, root, "", failAfterMarker)
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repoA)
		_ = initOriginRemote(t, repoB)
		if err := os.WriteFile(failAfterMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		calls := 0
		runner := fixAllNginxRunner("retargeted-closed-fixer", &calls, nil)
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1 unexpected error: %v", err)
		}
		// PR #1 matches PendingCreateSHA exactly, but was retargeted to "release" and closed before reconciliation!
		setStatefulPRBase(t, prsFile, 1, "release")
		setStatefulPRState(t, prsFile, 1, "CLOSED")

		if _, recErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		}); recErr == nil || !strings.Contains(recErr.Error(), "retargeted") {
			t.Fatalf("expected retargeted closed PR matching pending SHA to fail closed, got %v", recErr)
		}
		// Also verify a PR that was BOTH updated (different SHA) AND retargeted to "release" AND closed
		// before reconciliation STILL fails closed instead of clearing the pending reservation!
		updateStatefulPRField(t, prsFile, 1, 4, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
		if _, recErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(3),
		}); recErr == nil || !strings.Contains(recErr.Error(), "cannot safely confirm absence") {
			t.Fatalf("expected updated+retargeted+closed PR to fail closed instead of clearing pending reservation, got %v", recErr)
		}
		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil || ckpt.CountActiveBudgetPRs() != 1 {
			t.Fatalf("pending reservation must remain active after retargeted/updated terminal PR errors, got err=%v count=%d", loadErr, ckpt.CountActiveBudgetPRs())
		}
	})

	t.Run("pending_reconciliation_ignores_cross_repository_fork_prs", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repo)

		dbDir := t.TempDir()
		failBeforeMarker := filepath.Join(dbDir, "fail-before")
		prsFile := filepath.Join(dbDir, "prs.db")
		if err := os.WriteFile(failBeforeMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Fake `gh pr list` always includes TWO cross-repository fork PRs on the exact same
		// head branch name ("pqc/w2-tls-proxy") -> base ("main"): one with the exact pushed SHA
		// and one with a different SHA! Both carry isCrossRepository=true and MUST be ignored.
		script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  head=""
  while [ $# -gt 0 ]; do
    if [ "$1" = "--head" ]; then head="$2"; fi
    shift
  done
  oid=$(git rev-parse --verify --quiet "refs/heads/$head" 2>/dev/null || echo "0000000000000000000000000000000000000000")
  printf '[{"url":"https://github.com/example/fleet/pull/901","state":"OPEN","headRefName":"%%s","baseRefName":"main","headRefOid":"%%s","isCrossRepository":true},{"url":"https://github.com/example/fleet/pull/902","state":"OPEN","headRefName":"%%s","baseRefName":"main","headRefOid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","isCrossRepository":true}]\n' "$head" "$oid" "$head"
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  echo '{"state":"OPEN","headRefName":"pqc/w2-tls-proxy","baseRefName":"main"}'
  exit 0
fi
if [ -f %q ]; then
  rm -f %q
  echo "HTTP 502 transient error" >&2
  exit 1
fi
echo "created" >> %q
echo "https://github.com/example/fleet/pull/1"
`, failBeforeMarker, failBeforeMarker, prsFile)
		registerFleetGHHook(t, root, script)

		calls := 0
		runner := fixAllNginxRunner("fork-pr-ignore-fixer", &calls, nil)
		// Pass 1 pushes branch and fails gh pr create (transient 502) -> records PendingCreateSHA.
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-14T12:00:00Z"),
			Now:        fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1 unexpected top-level error: %v", err)
		}
		// Pass 2 reconciles pending PR: MUST ignore both cross-repository fork PRs (#901 same SHA,
		// #902 different SHA) instead of adopting #901 or failing on #902, then create real PR #1!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-14T13:00:00Z"),
			Now:        fixedClock(2),
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 failed when cross-repository fork PRs were present: err=%v rep=%+v", err, rep2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		got := ckpt2.PRs[fleet.PRKey("r", "w2-tls-proxy")]
		if got.Status != fleet.PRStatusOpened || got.PRURL != "https://github.com/example/fleet/pull/1" {
			t.Fatalf("expected real upstream PR #1 (not cross-repo fork PR #901), got %+v", got)
		}
	})

	t.Run("interrupted_in_place_update_recovers_recorded_sha_while_rejecting_reviewer_commits", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		_, _ = installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{"nginx/site.conf": rsWeakNginx})
		bareOrigin := initOriginRemote(t, repo)

		calls := 0
		runner := fixAllNginxRunner("inplace-recovery-fixer", &calls, nil)
		challengerCalls := 0
		chalRunner := funcRunner{
			name: "stub-challenger",
			fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
				challengerCalls++
				return migrate.AgentResponse{Output: `{"verdict":"confirmed","summary":"verified","issues":[]}`}, nil
			},
		}
		// Pass 1 opens PR #1 on pqc/w2-tls-proxy WITH challenger enabled so Pass 1 and Pass 2 share
		// the EXACT SAME ChallengerKey (isolating metadata invalidation on pending-update adoption!).
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:        []string{repo},
			StateDir:         stateDir,
			Migrate:          true,
			OpenPRs:          true,
			Challenger:       "codex",
			ChallengerRunner: chalRunner,
			MaxRetries:       1,
			Runner:           runner,
			Now:              fixedClock(1),
		}); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		prKey := fleet.PRKey("r", "w2-tls-proxy")
		pr1 := ckpt1.PRs[prKey]

		// Simulate an in-place force-with-lease push that landed commit C2 on origin right before
		// process termination AND before local git updated refs/remotes/origin/<branch> (stale tracking ref!).
		mustGit(t, repo, "checkout", "-q", pr1.Branch)
		writeRepoFile(t, repo, "nginx/site.conf", rsFixedNginx+"\n# updated\n")
		mustGit(t, repo, "add", "nginx/site.conf")
		mustGit(t, repo, "commit", "-qm", "simulated pushed in-place update C2")
		pushedC2 := mustGit(t, repo, "rev-parse", "HEAD")
		mustGit(t, repo, "push", "-q", "origin", pr1.Branch)
		mustGit(t, repo, "checkout", "-q", "main")
		// Rewind local remote-tracking ref back to C1 to simulate lost push response!
		mustGit(t, repo, "update-ref", "refs/remotes/origin/"+pr1.Branch, pr1.OriginCommitSHA)

		pr1.PendingUpdateSHA = pushedC2
		ckpt1.PRs[prKey] = pr1
		if saveErr := ckpt1.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}

		// Reset challengerCalls to 0 and run Pass 2 with the IDENTICAL ChallengerKey: ONLY clearing
		// VerifiedInputs/StepScopeDigest during C2 adoption forces challenger re-review!
		challengerCalls = 0
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:        []string{repo},
			StateDir:         stateDir,
			Resume:           true,
			Migrate:          true,
			OpenPRs:          true,
			Challenger:       "codex",
			ChallengerRunner: chalRunner,
			MaxRetries:       1,
			Runner:           runner,
			Getenv:           gitDateGetenv("2026-12-15T01:00:00Z"),
			Now:              fixedClock(2),
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("expected recovery of interrupted in-place update C2 (with stale tracking ref) to succeed: err=%v rep=%+v", err, rep2)
		}
		if challengerCalls == 0 {
			t.Fatal("expected challenger to re-verify after adopting interrupted pending update with identical ChallengerKey")
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		pr2 := ckpt2.PRs[prKey]
		if pr2.PendingUpdateSHA != "" || pr2.OriginCommitSHA == "" || pr2.OriginCommitSHA == pr1.OriginCommitSHA {
			t.Fatalf("expected recovered/updated OriginCommitSHA with cleared PendingUpdateSHA, got %+v", pr2)
		}

		// Now simulate an UNRELATED reviewer commit pushed to origin while PendingUpdateSHA points elsewhere:
		// recovery MUST NOT adopt the reviewer commit and MUST still fail with lease mismatch!
		reviewerClone := filepath.Join(root, "reviewer-clone")
		mustGit(t, root, "clone", "-q", bareOrigin, reviewerClone)
		mustGit(t, reviewerClone, "config", "user.name", "Reviewer")
		mustGit(t, reviewerClone, "config", "user.email", "reviewer@latis.invalid")
		mustGit(t, reviewerClone, "config", "commit.gpgsign", "false")
		mustGit(t, reviewerClone, "checkout", "-q", pr1.Branch)
		writeRepoFile(t, reviewerClone, "nginx/site.conf", rsFixedNginx+"\n# reviewer edit\n")
		mustGit(t, reviewerClone, "add", "nginx/site.conf")
		mustGit(t, reviewerClone, "commit", "-qm", "unrelated reviewer commit")
		mustGit(t, reviewerClone, "push", "-q", "origin", pr1.Branch)

		pr2.PendingUpdateSHA = "1111111111111111111111111111111111111111"
		ckpt2.PRs[prKey] = pr2
		if saveErr := ckpt2.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(3),
		})
		if err != nil {
			t.Fatalf("pass 3 unexpected top-level error: %v", err)
		}
		rc3 := findRepoCheckpoint(t, rep3.Repos, "r")
		if rc3.Status != fleet.RepoFailed || !strings.Contains(rc3.Error, "lease mismatch") {
			t.Fatalf("unrelated reviewer commit must still fail closed with lease mismatch, got status=%s err=%q", rc3.Status, rc3.Error)
		}
	})

	t.Run("closed_interrupted_update_recovers_lease_for_replacement_pr", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repo)

		calls := 0
		runner := fixAllNginxRunner("closed-update-lease-fixer", &calls, nil)
		// Pass 1 opens PR #1 at C1.
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-14T12:00:00Z"),
			Now:        fixedClock(1),
		}); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		prKey := fleet.PRKey("r", "w2-tls-proxy")
		pr1 := ckpt1.PRs[prKey]

		// Simulate interrupted in-place push of C2 followed by maintainer CLOSING PR #1 before recovery.
		mustGit(t, repo, "checkout", "-q", pr1.Branch)
		writeRepoFile(t, repo, "nginx/site.conf", rsFixedNginx+"\n# update before close\n")
		mustGit(t, repo, "add", "nginx/site.conf")
		mustGit(t, repo, "commit", "-qm", "interrupted update C2 before close")
		pushedC2 := mustGit(t, repo, "rev-parse", "HEAD")
		mustGit(t, repo, "push", "-q", "origin", pr1.Branch)
		mustGit(t, repo, "checkout", "-q", "main")
		pr1.PendingUpdateSHA = pushedC2
		ckpt1.PRs[prKey] = pr1
		if saveErr := ckpt1.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}
		setStatefulPRState(t, prsFile, 1, "CLOSED")

		// Pass 2 reconciles CLOSED PR #1, MUST recover OriginCommitSHA=C2 before clearing PendingUpdateSHA,
		// and push replacement commit C3 via --force-with-lease=C2 to open PR #2!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-14T15:00:00Z"),
			Now:        fixedClock(2),
		})
		if err != nil || rep2.HasFailures() || len(readStatefulPRLines(t, prsFile)) != 2 {
			t.Fatalf("expected closed interrupted update to recover C2 lease and open replacement PR #2: err=%v rep=%+v prs=%v",
				err, rep2, readStatefulPRLines(t, prsFile))
		}
	})

	t.Run("interrupted_after_push_before_gh_create_recovers_lease_on_retry", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		dbDir := t.TempDir()
		prsFile := filepath.Join(dbDir, "prs.db")
		repo := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		bareOrigin := initOriginRemote(t, repo)

		// Child process persists pending intent BEFORE push, pushes to origin, then dies via SIGKILL
		// inside fake `gh pr create` BEFORE creating any PR on GitHub!
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestFleetSubprocessInterruptHelper$")
		cmd.Env = append(os.Environ(),
			"LATIS_SUBPROCESS_INTERRUPT=1",
			"LATIS_SUBPROCESS_MODE=kill_before_create",
			"LATIS_SUBPROCESS_ROOT="+root,
			"LATIS_SUBPROCESS_STATE="+stateDir,
			"LATIS_SUBPROCESS_REPO="+repo,
			"LATIS_SUBPROCESS_PRS="+prsFile,
			"LATIS_SUBPROCESS_GATE=false",
		)
		if out, runErr := cmd.CombinedOutput(); runErr == nil {
			t.Fatalf("expected SIGKILLed subprocess to exit non-zero, output:\n%s", string(out))
		}
		if got := len(readStatefulPRLines(t, prsFile)); got != 0 {
			t.Fatalf("expected 0 PRs created before SIGKILL in kill_before_create mode, got %d", got)
		}
		pushedSHA := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/w2-tls-proxy")
		ckptAfterKill, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatalf("LoadCheckpoint after SIGKILL: %v", loadErr)
		}
		if pr := ckptAfterKill.PRs[fleet.PRKey("a-svc", "w2-tls-proxy")]; pr.PendingCreateSHA != pushedSHA {
			t.Fatalf("expected pre-push durable PendingCreateSHA=%s after SIGKILL, got %+v", pushedSHA, pr)
		}

		// Recovery runs after the SIGKILLed child worker's 5-minute lease expires so fleet.Run
		// reaps the crashed lease while preserving PendingCreateSHA, reconciles
		// origin/pqc/w2-tls-proxy == pushedSHA into OriginCommitSHA, force-with-lease pushes,
		// and opens PR #1 cleanly.
		prsFile2, _ := installStatefulGH(t, root)
		calls := 0
		recoveryBase := time.Date(2026, 12, 13, 12, 10, 0, 0, time.UTC)
		var recoveryTick atomic.Int64
		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     fixAllNginxRunner("post-push-kill-recovery-fixer", &calls, nil),
			Getenv:     gitDateGetenv("2026-12-15T00:00:00Z"),
			Now:        func() time.Time { return recoveryBase.Add(time.Duration(recoveryTick.Add(2)) * time.Second) },
		})
		if err != nil || rep.HasFailures() || len(readStatefulPRLines(t, prsFile2)) != 1 {
			t.Fatalf("recovery after push-then-SIGKILL failed: err=%v rep=%+v prs=%v", err, rep, readStatefulPRLines(t, prsFile2))
		}
	})

	t.Run("interrupted_pr_creation_preserves_durable_reservation_and_budget", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			installGate bool
			wantKey     string
		}{
			{name: "remediation_pr", installGate: false, wantKey: fleet.PRKey("a-svc", "w2-tls-proxy")},
			{name: "gate_pr", installGate: true, wantKey: fleet.PRKey("a-svc", "install-gate")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				stateDir := filepath.Join(root, "state")
				dbDir := t.TempDir()
				prsFile := filepath.Join(dbDir, "prs.db")
				repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
				repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
				_ = initOriginRemote(t, repoA)
				_ = initOriginRemote(t, repoB)

				// Run a child test process whose fake `gh pr create` creates PR #1 in prsFile and
				// immediately SIGKILLs the child Go process before any post-create Go code can run.
				cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestFleetSubprocessInterruptHelper$")
				cmd.Env = append(os.Environ(),
					"LATIS_SUBPROCESS_INTERRUPT=1",
					"LATIS_SUBPROCESS_ROOT="+root,
					"LATIS_SUBPROCESS_STATE="+stateDir,
					"LATIS_SUBPROCESS_REPO="+repoA,
					"LATIS_SUBPROCESS_PRS="+prsFile,
					fmt.Sprintf("LATIS_SUBPROCESS_GATE=%t", tc.installGate),
				)
				if out, runErr := cmd.CombinedOutput(); runErr == nil {
					t.Fatalf("expected SIGKILLed subprocess to exit non-zero, output:\n%s", string(out))
				}
				if got := len(readStatefulPRLines(t, prsFile)); got != 1 {
					t.Fatalf("expected subprocess fake gh to have created PR #1 before SIGKILL, got %d PRs", got)
				}
				ckptAfterKill, loadErr := fleet.LoadCheckpoint(stateDir)
				if loadErr != nil {
					t.Fatalf("LoadCheckpoint after SIGKILL: %v", loadErr)
				}
				pendingPR, ok := ckptAfterKill.PRs[tc.wantKey]
				if !ok || pendingPR.PendingCreateSHA == "" || ckptAfterKill.CountActiveBudgetPRs() != 1 {
					t.Fatalf("expected durable pre-create reservation for %s after SIGKILL, got ok=%v pr=%+v count=%d",
						tc.wantKey, ok, pendingPR, ckptAfterKill.CountActiveBudgetPRs())
				}

				// Install stateful gh backed by the exact same prsFile for parent recovery run.
				hookScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  pr_num="${3##*/}"
  line=$(grep "^${pr_num}|" %q 2>/dev/null | tail -n 1)
  head=$(printf '%%s' "$line" | cut -d'|' -f3)
  base=$(printf '%%s' "$line" | cut -d'|' -f4)
  state=$(printf '%%s' "$line" | cut -d'|' -f6)
  printf '{"state":"%%s","headRefName":"%%s","baseRefName":"%%s"}\n' "$state" "$head" "$base"
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  head=""
  while [ $# -gt 0 ]; do
    if [ "$1" = "--head" ]; then head="$2"; fi
    shift
  done
  cwd="$(pwd)"
  out="["
  first=1
  while IFS='|' read -r num pdir phead pbase poid pstate; do
    if [ "$pdir" = "$cwd" ] && [ "$phead" = "$head" ]; then
      if [ "$first" -eq 0 ]; then out="$out,"; fi
      first=0
      out="$out{\"url\":\"https://github.com/example/fleet/pull/$num\",\"state\":\"$pstate\",\"headRefName\":\"$phead\",\"baseRefName\":\"$pbase\",\"headRefOid\":\"$poid\"}"
    fi
  done < %q
  printf '%%s]\n' "$out"
  exit 0
fi
echo "unexpected gh pr create after SIGKILL recovery" >&2
exit 1
`, prsFile, prsFile)
				registerFleetGHHook(t, root, hookScript)

				// Advance clock past the SIGKILLed worker's 5-minute lease TTL so recovery reaps
				// the crashed lease while keeping the durable PendingCreateSHA reservation.
				calls := 0
				recoveryBase := time.Date(2026, 12, 13, 12, 10, 0, 0, time.UTC)
				var recoveryTick atomic.Int64
				rep, err := fleet.Run(t.Context(), fleet.Options{
					RepoPaths:   []string{repoA, repoB},
					StateDir:    stateDir,
					Resume:      true,
					Migrate:     true,
					InstallGate: tc.installGate,
					OpenPRs:     true,
					Budget:      fleet.Budget{MaxOpenPRs: 1},
					MaxRetries:  1,
					Runner:      fixAllNginxRunner("recovery-fixer", &calls, nil),
					Now:         func() time.Time { return recoveryBase.Add(time.Duration(recoveryTick.Add(2)) * time.Second) },
				})
				if err != nil || rep.HasFailures() {
					t.Fatalf("recovery run failed: err=%v rep=%+v", err, rep)
				}
				if findRepoCheckpoint(t, rep.Repos, "b-svc").Status != fleet.RepoBudgetDeferred {
					t.Fatalf("expected repoB deferred under MaxOpenPRs=1 after adopting interrupted PR #1, got %+v", rep.Repos)
				}
				if len(readStatefulPRLines(t, prsFile)) != 1 {
					t.Fatalf("expected zero duplicate PRs after recovery, got %v", readStatefulPRLines(t, prsFile))
				}
			})
		}
	})
}

func TestFleetSubprocessInterruptHelper(t *testing.T) {
	if os.Getenv("LATIS_SUBPROCESS_INTERRUPT") != "1" {
		return
	}
	root := os.Getenv("LATIS_SUBPROCESS_ROOT")
	stateDir := os.Getenv("LATIS_SUBPROCESS_STATE")
	repo := os.Getenv("LATIS_SUBPROCESS_REPO")
	prsFile := os.Getenv("LATIS_SUBPROCESS_PRS")
	installGate := os.Getenv("LATIS_SUBPROCESS_GATE") == "true"

	mode := os.Getenv("LATIS_SUBPROCESS_MODE")
	var script string
	if mode == "kill_before_create" {
		script = fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"pr\" ] && [ \"$2\" = \"list\" ]; then\n  echo '[]'\n  exit 0\nfi\nkill -KILL %d\nexit 137\n", os.Getpid())
	} else {
		script = fmt.Sprintf(`#!/bin/sh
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
cwd="$(pwd)"
oid=$(git rev-parse --verify --quiet "refs/heads/$head" 2>/dev/null || true)
echo "1|$cwd|$head|$base|$oid|OPEN" >> %q
kill -KILL %d
exit 137
`, prsFile, os.Getpid())
	}
	registerFleetGHHook(t, root, script)

	calls := 0
	_, _ = fleet.Run(t.Context(), fleet.Options{
		RepoPaths:   []string{repo},
		StateDir:    stateDir,
		Migrate:     true,
		InstallGate: installGate,
		OpenPRs:     true,
		Budget:      fleet.Budget{MaxOpenPRs: 1},
		MaxRetries:  1,
		Runner:      fixAllNginxRunner("subprocess-interrupt-fixer", &calls, nil),
		Getenv:      gitDateGetenv("2026-12-14T12:00:00Z"),
		Now:         fixedClock(1),
	})
}

func TestFleetRemoteLifecycleAndBaseIntegrityGuards(t *testing.T) {
	t.Run("open_gate_pr_preserves_budget_when_workflow_lands_independently", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		bareOrigin := initOriginRemote(t, repo)

		calls := 0
		opts := fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      fixAllNginxRunner("gate-budget-fixer", &calls, nil),
			Now:         fixedClock(1),
		}
		// Pass 1 opens gate PR #1 and defers w2-tls-proxy under MaxOpenPRs=1.
		rep1, err := fleet.Run(t.Context(), opts)
		if err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		if findRepoCheckpoint(t, rep1.Repos, "r").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("pass 1 expected deferred after gate PR #1, got %+v", rep1.Repos)
		}
		origOriginGate := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/install-gate")

		// Independently commit the EXACT workflow blob bytes (preserving trailing newline) onto main
		// WITHOUT merging gate PR #1 (GitHub still says PR #1 OPEN).
		rawWF, wfErr := exec.CommandContext(t.Context(), "git", "-C", repo, "show", "refs/heads/pqc/install-gate:.github/workflows/latis-pqc-gate.yml").Output()
		if wfErr != nil {
			t.Fatalf("read exact gate workflow blob: %v", wfErr)
		}
		writeRepoFile(t, repo, ".github/workflows/latis-pqc-gate.yml", string(rawWF))
		mustGit(t, repo, "add", ".github/workflows/latis-pqc-gate.yml")
		mustGit(t, repo, "commit", "-qm", "independently add gate workflow")
		mustGit(t, repo, "push", "-q", "origin", "main")

		// Pass 2: gate PR #1 is still OPEN on GitHub, so status MUST remain opened, origin gate SHA
		// MUST remain unchanged, and w2-tls-proxy MUST remain deferred!
		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 failed: err=%v rep=%+v", err, rep2)
		}
		if rep2.Summary.OpenedPRs != 1 || len(readStatefulPRLines(t, prsFile)) != 1 {
			t.Fatalf("open gate PR must still consume MaxOpenPRs=1 when workflow landed independently, got summary=%+v prs=%v",
				rep2.Summary, readStatefulPRLines(t, prsFile))
		}
		if gotOriginGate := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/install-gate"); gotOriginGate != origOriginGate {
			t.Fatalf("origin gate branch unexpectedly modified: got %s want %s", gotOriginGate, origOriginGate)
		}
		if findRepoCheckpoint(t, rep2.Repos, "r").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("expected w2-tls-proxy deferred while gate PR #1 remains open, got %+v", rep2.Repos)
		}
	})

	t.Run("unpublished_local_gate_merge_preserves_open_gate_receipt", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		_ = initOriginRemote(t, repo)

		calls := 0
		runner := fixAllNginxRunner("unpub-gate-merge-fixer", &calls, nil)
		// Pass 1 opens gate PR #1 under MaxOpenPRs=1.
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(1),
		}); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}

		// Merge pqc/install-gate into LOCAL main WITHOUT pushing to origin (GitHub PR #1 is still OPEN!).
		mustGit(t, repo, "merge", "-q", "--no-ff", "-m", "local unpublished merge of gate", "pqc/install-gate")

		// Pass 2: local-only --install-gate MUST NOT mark gate PR #1 as merged.
		if rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     false,
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(2),
		}); err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 local-only failed: err=%v rep=%+v", err, rep2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		gatePR := ckpt2.PRs[fleet.PRKey("r", "install-gate")]
		if gatePR.Status != fleet.PRStatusOpened || ckpt2.CountOpenedPRs() != 1 || len(readStatefulPRLines(t, prsFile)) != 1 {
			t.Fatalf("unpublished local gate merge must keep gate PR opened, got %+v count=%d", gatePR, ckpt2.CountOpenedPRs())
		}

		// Removing origin remote must also NEVER allow --open-prs to infer a gate merge from local ancestry.
		mustGit(t, repo, "remote", "remove", "origin")
		if rep3, runErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(3),
		}); runErr != nil || rep3.HasFailures() {
			t.Fatalf("pass 3 (no origin) failed: err=%v rep=%+v", runErr, rep3)
		}
		ckpt3, ckpt3Err := fleet.LoadCheckpoint(stateDir)
		if ckpt3Err != nil {
			t.Fatal(ckpt3Err)
		}
		if g3 := ckpt3.PRs[fleet.PRKey("r", "install-gate")]; g3.Status != fleet.PRStatusOpened || ckpt3.CountOpenedPRs() != 1 {
			t.Fatalf("missing origin must not mark opened gate PR merged, got %+v", g3)
		}

		// Closing gate PR #1 on GitHub while workflow is already on base MUST keep PRStatusClosed (never PRStatusMerged)
		// so a subsequent reopen on GitHub is still detected! Leave MaxWave unbounded so wave-2 exists and the
		// gate installation and receipt-preservation path actually executes (noopRunner avoids creating extra step PRs).
		noopRunner := funcRunner{
			name: "noop-gate-check",
			fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
				return migrate.AgentResponse{Output: "noop"}, nil
			},
		}
		setStatefulPRState(t, prsFile, 1, "CLOSED")
		rep4, runErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  0,
			Runner:      noopRunner,
			Now:         fixedClock(4),
		})
		if runErr != nil || rep4.Usage.ReposMigrated != 1 {
			t.Fatalf("pass 4 (closed gate on satisfied base) expected gate execution (ReposMigrated=1): err=%v usage=%+v", runErr, rep4.Usage)
		}
		ckpt4, ckpt4Err := fleet.LoadCheckpoint(stateDir)
		if ckpt4Err != nil {
			t.Fatal(ckpt4Err)
		}
		g4 := ckpt4.PRs[fleet.PRKey("r", "install-gate")]
		if g4.Status != fleet.PRStatusClosed || g4.PRURL == "" || g4.BaseBranch != "main" {
			t.Fatalf("closed gate PR on satisfied base must retain PRStatusClosed, URL, and base=main, got %+v", g4)
		}
		// Running --open-prs --install-gate --base release where release already has the workflow
		// MUST execute the gate path (ReposMigrated=1) AND keep the closed gate receipt's original base ("main").
		mustGit(t, repo, "branch", "release", "main")
		rep4b, runErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			BaseBranch:  "release",
			Resume:      true,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  0,
			Runner:      noopRunner,
			Now:         fixedClock(5),
		})
		if runErr != nil || rep4b.Usage.ReposMigrated != 1 {
			t.Fatalf("pass 4b (closed gate satisfied on release base) expected gate execution (ReposMigrated=1): err=%v usage=%+v", runErr, rep4b.Usage)
		}
		ckpt4b, ckpt4bErr := fleet.LoadCheckpoint(stateDir)
		if ckpt4bErr != nil {
			t.Fatal(ckpt4bErr)
		}
		if g4b := ckpt4b.PRs[fleet.PRKey("r", "install-gate")]; g4b.Status != fleet.PRStatusClosed || g4b.BaseBranch != "main" || g4b.PRURL != g4.PRURL {
			t.Fatalf("closed gate PR satisfied on release base must preserve original base=main and URL, got %+v", g4b)
		}
		setStatefulPRState(t, prsFile, 1, "OPEN")
		if rep5, runErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			BaseBranch:  "main",
			Resume:      true,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(6),
		}); runErr != nil || rep5.HasFailures() {
			t.Fatalf("pass 5 (reopened gate) failed: err=%v rep=%+v", runErr, rep5)
		}
		ckpt5, ckpt5Err := fleet.LoadCheckpoint(stateDir)
		if ckpt5Err != nil {
			t.Fatal(ckpt5Err)
		}
		if g5 := ckpt5.PRs[fleet.PRKey("r", "install-gate")]; g5.Status != fleet.PRStatusOpened || ckpt5.CountOpenedPRs() != 1 {
			t.Fatalf("reopened gate PR must be restored to PRStatusOpened and enforce MaxOpenPRs=1, got %+v", g5)
		}
	})

	t.Run("pending_gate_on_satisfied_base_stays_local_branch_in_local_only_run", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failAfterMarker := filepath.Join(t.TempDir(), "fail-after-create")
		_, _ = installStatefulGHWithFaults(t, root, "", failAfterMarker)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		bareOrigin := initOriginRemote(t, repo)
		if err := os.WriteFile(failAfterMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		calls := 0
		runner := fixAllNginxRunner("pending-gate-local-fixer", &calls, nil)
		// Pass 1: gate push succeeds, gh pr create response drops -> PendingCreateSHA recorded.
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1 unexpected top-level error: %v", err)
		}
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		origGate := ckpt1.PRs[fleet.PRKey("r", "install-gate")]
		if origGate.PendingCreateSHA == "" || origGate.OriginRemoteURL != bareOrigin {
			t.Fatalf("expected pending gate receipt after pass 1, got %+v", origGate)
		}

		// Commit exact workflow onto local main so gateSatisfiedOnBase==true during local-only run.
		rawWF, wfErr := exec.CommandContext(t.Context(), "git", "-C", repo, "show", "refs/heads/pqc/install-gate:.github/workflows/latis-pqc-gate.yml").Output()
		if wfErr != nil {
			t.Fatalf("read gate workflow blob: %v", wfErr)
		}
		writeRepoFile(t, repo, ".github/workflows/latis-pqc-gate.yml", string(rawWF))
		mustGit(t, repo, "add", ".github/workflows/latis-pqc-gate.yml")
		mustGit(t, repo, "commit", "-qm", "locally add gate workflow")

		// Pass 2: local-only run (OpenPRs=false) MUST keep PRStatusLocalBranch + PendingCreateSHA + OriginRemoteURL + base=main.
		if rep2, runErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     false,
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(2),
		}); runErr != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 local-only run failed: err=%v rep=%+v", runErr, rep2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		g2 := ckpt2.PRs[fleet.PRKey("r", "install-gate")]
		if g2.Status != fleet.PRStatusLocalBranch || g2.PendingCreateSHA != origGate.PendingCreateSHA || g2.OriginRemoteURL != bareOrigin || g2.BaseBranch != "main" || ckpt2.CountActiveBudgetPRs() != 1 {
			t.Fatalf("pending gate on satisfied base must stay PRStatusLocalBranch with full metadata, got %+v count=%d", g2, ckpt2.CountActiveBudgetPRs())
		}
	})

	t.Run("missing_origin_under_open_prs_fails_closed_on_opened_pr_update", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		_, _ = installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		bareOrigin := initOriginRemote(t, repo)

		calls := 0
		runner := fixAllNginxRunner("missing-origin-update-fixer", &calls, nil)
		// Pass 1 opens PR #1 backed by origin.
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		origPR := ckpt1.PRs[fleet.PRKey("r", "w2-tls-proxy")]
		if origPR.OriginCommitSHA == "" || origPR.OriginRemoteURL != bareOrigin {
			t.Fatalf("pass 1 expected origin metadata on opened PR, got %+v", origPR)
		}

		// Commit a new finding on main and remove origin remote so --open-prs cannot push the new commit.
		writeRepoFile(t, repo, "nginx/extra.conf", rsWeakNginx)
		mustGit(t, repo, "add", "nginx/extra.conf")
		mustGit(t, repo, "commit", "-qm", "add second weak nginx config")
		mustGit(t, repo, "remote", "remove", "origin")

		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2 unexpected top-level error: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "r")
		if rc2.Status != fleet.RepoFailed || !strings.Contains(rc2.Error, "origin") {
			t.Fatalf("expected missing origin under --open-prs update to fail closed, got status=%s err=%q", rc2.Status, rc2.Error)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		gotPR := ckpt2.PRs[fleet.PRKey("r", "w2-tls-proxy")]
		if gotPR.Status != fleet.PRStatusOpened || gotPR.CommitSHA != origPR.CommitSHA || gotPR.OriginCommitSHA != origPR.OriginCommitSHA || gotPR.OriginRemoteURL != bareOrigin {
			t.Fatalf("failed update with missing origin must preserve previous receipt, got %+v want %+v", gotPR, origPR)
		}
		if gotBranchSHA := mustGit(t, repo, "rev-parse", "refs/heads/"+origPR.Branch); gotBranchSHA != origPR.CommitSHA {
			t.Fatalf("failed update with missing origin must restore local branch %s to %s, got %s", origPR.Branch, origPR.CommitSHA, gotBranchSHA)
		}
	})

	t.Run("switched_origin_to_fork_fails_closed_on_reuse_and_update", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		originA := initOriginRemote(t, repo)

		calls := 0
		runner := fixAllNginxRunner("fork-origin-fixer", &calls, nil)
		// Pass 1 opens PR #1 against originA.
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		origPR := ckpt1.PRs[fleet.PRKey("r", "w2-tls-proxy")]

		// Clone originA into a separate bare fork with IDENTICAL refs/SHAs and switch origin to the fork.
		originFork := filepath.Join(root, "origin-fork.git")
		initBareOriginDir(t, originFork)
		mustGit(t, repo, "remote", "add", "fork", originFork)
		mustGit(t, repo, "push", "-q", "fork", "main", origPR.Branch)
		mustGit(t, repo, "remote", "remove", "fork")
		mustGit(t, repo, "remote", "set-url", "origin", originFork)

		// Intervening non-resume local-only migration (OpenPRs=false) MUST NOT rebind recorded OriginRemoteURL to fork!
		if repLocal, localErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     false,
			Migrate:    true,
			OpenPRs:    false,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		}); localErr != nil || repLocal.HasFailures() {
			t.Fatalf("intervening local-only pass failed: err=%v rep=%+v", localErr, repLocal)
		}
		ckptAfterLocal, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if gotLocal := ckptAfterLocal.PRs[fleet.PRKey("r", "w2-tls-proxy")]; gotLocal.OriginRemoteURL != originA {
			t.Fatalf("local-only run rebound OriginRemoteURL to fork: got %q want %q", gotLocal.OriginRemoteURL, originA)
		}

		// Pass 2: even with identical refs/SHAs on fork and after intervening local-only run,
		// reuse MUST NOT skip and update MUST fail closed!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(3),
		})
		if err != nil {
			t.Fatalf("pass 2 unexpected top-level error: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "r")
		if rc2.ResumedFromCache || rc2.Status != fleet.RepoFailed || !strings.Contains(rc2.Error, "recorded PR origin") {
			t.Fatalf("switched origin to fork must fail closed without cache reuse, got resumed=%v status=%s err=%q",
				rc2.ResumedFromCache, rc2.Status, rc2.Error)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if gotPR := ckpt2.PRs[fleet.PRKey("r", "w2-tls-proxy")]; gotPR.OriginRemoteURL != originA || gotPR.CommitSHA != origPR.CommitSHA {
			t.Fatalf("fork mismatch must preserve original PR receipt, got %+v want origin=%q sha=%s", gotPR, originA, origPR.CommitSHA)
		}

		// Restore fetch URL to originA but configure a split --push URL pointing to originFork:
		// must ALSO fail closed!
		mustGit(t, repo, "remote", "set-url", "origin", originA)
		mustGit(t, repo, "remote", "set-url", "--push", "origin", originFork)
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(4),
		})
		if err != nil {
			t.Fatalf("pass 3 unexpected top-level error: %v", err)
		}
		rc3 := findRepoCheckpoint(t, rep3.Repos, "r")
		if rc3.ResumedFromCache || rc3.Status != fleet.RepoFailed || !strings.Contains(rc3.Error, "push URL") {
			t.Fatalf("split fetch/push origin URL must fail closed, got resumed=%v status=%s err=%q",
				rc3.ResumedFromCache, rc3.Status, rc3.Error)
		}

		// Also verify two consecutive replacement attempts on a CLOSED upstream PR after switching
		// origin to an identical-ref fork BOTH fail closed without transferring origin or lease to fork!
		mustGit(t, repo, "remote", "set-url", "origin", originFork)
		mustGit(t, repo, "remote", "set-url", "--push", "origin", originFork)
		setStatefulPRState(t, prsFile, 1, "CLOSED")
		for pass := 4; pass <= 5; pass++ {
			repRepl, replErr := fleet.Run(t.Context(), fleet.Options{
				RepoPaths:  []string{repo},
				StateDir:   stateDir,
				Resume:     true,
				Migrate:    true,
				OpenPRs:    true,
				MaxRetries: 1,
				Runner:     runner,
				Getenv:     gitDateGetenv(fmt.Sprintf("2026-12-15T0%d:00:00Z", pass)),
				Now:        fixedClock(pass),
			})
			if replErr != nil {
				t.Fatalf("fork replacement pass %d unexpected top-level error: %v", pass, replErr)
			}
			rcRepl := findRepoCheckpoint(t, repRepl.Repos, "r")
			if rcRepl.Status != fleet.RepoFailed || !strings.Contains(rcRepl.Error, "tracked PR origin") {
				t.Fatalf("fork replacement pass %d must fail closed on tracked PR origin mismatch, got status=%s err=%q", pass, rcRepl.Status, rcRepl.Error)
			}
			ckptAfter, loadErr := fleet.LoadCheckpoint(stateDir)
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			if gotPR := ckptAfter.PRs[fleet.PRKey("r", "w2-tls-proxy")]; gotPR.OriginRemoteURL != originA || gotPR.OriginCommitSHA != origPR.OriginCommitSHA {
				t.Fatalf("fork replacement pass %d transferred origin/lease to fork: got %+v want origin=%q sha=%s",
					pass, gotPR, originA, origPR.OriginCommitSHA)
			}
		}

		// Renaming origin -> upstream (leaving no "origin" remote) on a CLOSED origin-bound PR
		// MUST ALSO fail closed before pushing or calling gh pr create!
		mustGit(t, repo, "remote", "set-url", "origin", originA)
		mustGit(t, repo, "remote", "set-url", "--push", "origin", originA)
		mustGit(t, repo, "remote", "rename", "origin", "upstream")
		prsBeforeRename := len(readStatefulPRLines(t, prsFile))
		repRenamed, renErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-15T06:00:00Z"),
			Now:        fixedClock(6),
		})
		if renErr != nil {
			t.Fatalf("renamed-origin replacement unexpected top-level error: %v", renErr)
		}
		rcRen := findRepoCheckpoint(t, repRenamed.Repos, "r")
		if rcRen.Status != fleet.RepoFailed || !strings.Contains(rcRen.Error, "origin") {
			t.Fatalf("renamed origin (missing origin remote) on closed origin-bound PR must fail closed, got status=%s err=%q", rcRen.Status, rcRen.Error)
		}
		if gotPRs := len(readStatefulPRLines(t, prsFile)); gotPRs != prsBeforeRename {
			t.Fatalf("renamed origin replacement must not invoke gh pr create: prs=%d want %d", gotPRs, prsBeforeRename)
		}
	})

	t.Run("fresh_repo_without_origin_does_not_strand_fleet_reservation", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failNoRemote := filepath.Join(t.TempDir(), "fail-no-remote")
		prsFile, _ := installStatefulGHWithFaults(t, root, failNoRemote, "")
		// repoNoOrigin has ZERO git remotes; repoHealthy has a valid origin remote.
		repoNoOrigin := initGitRepo(t, filepath.Join(root, "a-no-origin"), map[string]string{"nginx/site.conf": rsWeakNginx})
		repoHealthy := initGitRepo(t, filepath.Join(root, "b-healthy"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repoHealthy)
		if err := os.WriteFile(failNoRemote, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		calls := 0
		runner := fixAllNginxRunner("no-origin-fleet-fixer", &calls, nil)
		// Pass 1 fails gh pr create on repoNoOrigin (no git remotes -> must NOT persist a stranded pending reservation).
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoNoOrigin},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1 unexpected top-level error: %v", err)
		}
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if ckpt1.CountActiveBudgetPRs() != 0 {
			t.Fatalf("fresh remoteless repo failure must not strand pending PR reservation, got count=%d prs=%+v", ckpt1.CountActiveBudgetPRs(), ckpt1.PRs)
		}
		// Pass 2 targeting unrelated healthy repoB MUST succeed cleanly under MaxOpenPRs=1!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoHealthy},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		})
		if err != nil || rep2.HasFailures() || len(readStatefulPRLines(t, prsFile)) != 1 {
			t.Fatalf("unrelated healthy repo must not be blocked by remoteless repo failure: err=%v rep=%+v prs=%v", err, rep2, readStatefulPRLines(t, prsFile))
		}
	})

	t.Run("gate_merge_inference_rejects_unrelated_fork_origin", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		_, _ = installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repo)

		calls := 0
		runner := fixAllNginxRunner("fork-gate-merge-fixer", &calls, nil)
		// Pass 1 opens gate PR #1 against original origin under MaxOpenPRs=1.
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(1),
		}); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		// Merge pqc/install-gate locally into main and push main ONLY to an unrelated fork
		// (which lacks pqc/install-gate), while GitHub still reports upstream gate PR #1 OPEN.
		mustGit(t, repo, "merge", "-q", "--no-ff", "-m", "merge gate onto fork main", "pqc/install-gate")
		forkOrigin := filepath.Join(root, "fork-origin.git")
		initBareOriginDir(t, forkOrigin)
		mustGit(t, repo, "remote", "set-url", "origin", forkOrigin)
		mustGit(t, repo, "push", "-q", "origin", "main")

		// Pass 2: fork origin does NOT match recorded OriginRemoteURL, so gate PR #1 MUST stay
		// PRStatusOpened and preserve MaxOpenPRs=1 (not inferred merged from unrelated fork!).
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(2),
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 failed: err=%v rep=%+v", err, rep2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		g2 := ckpt2.PRs[fleet.PRKey("r", "install-gate")]
		if g2.Status != fleet.PRStatusOpened || ckpt2.CountOpenedPRs() != 1 {
			t.Fatalf("unrelated fork must not infer gate merge while upstream PR #1 is OPEN, got %+v count=%d", g2, ckpt2.CountOpenedPRs())
		}

		// Legacy checkpoint (empty OriginRemoteURL) MUST ALSO reject unrelated fork merge inference!
		g2.OriginRemoteURL = ""
		ckpt2.PRs[fleet.PRKey("r", "install-gate")] = g2
		if saveErr := ckpt2.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(3),
		})
		if err != nil || rep3.HasFailures() {
			t.Fatalf("pass 3 legacy checkpoint failed: err=%v rep=%+v", err, rep3)
		}
		ckpt3, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if g3 := ckpt3.PRs[fleet.PRKey("r", "install-gate")]; g3.Status != fleet.PRStatusOpened || ckpt3.CountOpenedPRs() != 1 {
			t.Fatalf("legacy checkpoint without OriginRemoteURL must fail closed against unrelated fork merge inference, got %+v count=%d", g3, ckpt3.CountOpenedPRs())
		}
	})

	t.Run("preinstalled_gate_workflow_removed_and_reinstalled_opens_pr", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repo)

		// First generate the exact workflow bytes on a scratch repo so our preinstalled workflow
		// matches latis init byte-for-byte without any prior PR in stateDir.
		seedDir := t.TempDir()
		seedRepo := initGitRepo(t, filepath.Join(seedDir, "seed"), map[string]string{"nginx/site.conf": rsWeakNginx})
		calls := 0
		runner := fixAllNginxRunner("preinstalled-gate-fixer", &calls, nil)
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{seedRepo},
			StateDir:    filepath.Join(seedDir, "state"),
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     false,
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(1),
		}); err != nil {
			t.Fatalf("seed gate generation failed: %v", err)
		}
		rawWF, wfErr := exec.CommandContext(t.Context(), "git", "-C", seedRepo, "show", "refs/heads/pqc/install-gate:.github/workflows/latis-pqc-gate.yml").Output()
		if wfErr != nil {
			t.Fatalf("read seed gate workflow: %v", wfErr)
		}
		writeRepoFile(t, repo, ".github/workflows/latis-pqc-gate.yml", string(rawWF))
		mustGit(t, repo, "add", ".github/workflows/latis-pqc-gate.yml")
		mustGit(t, repo, "commit", "-qm", "preinstall gate workflow on main")
		mustGit(t, repo, "push", "-q", "origin", "main")

		// Pass 1: workflow is already on main -> fleet records synthetic locally-satisfied PRStatusMerged
		// (empty PRURL, empty OriginRemoteURL) and opens PR #1 for w2-tls-proxy.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(1),
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if g1 := ckpt1.PRs[fleet.PRKey("r", "install-gate")]; g1.Status != fleet.PRStatusMerged || g1.PRURL != "" {
			t.Fatalf("pass 1 expected locally-satisfied PRStatusMerged with empty PRURL, got %+v", g1)
		}

		// Remove the preinstalled workflow from main and push to origin.
		if rmErr := os.Remove(filepath.Join(repo, ".github", "workflows", "latis-pqc-gate.yml")); rmErr != nil {
			t.Fatal(rmErr)
		}
		mustGit(t, repo, "add", "-A")
		mustGit(t, repo, "commit", "-qm", "remove preinstalled gate workflow")
		mustGit(t, repo, "push", "-q", "origin", "main")

		// Pass 2: reinstalling the removed gate workflow under --open-prs MUST succeed and open a gate PR!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(2),
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 (reinstall removed preinstalled gate) failed: err=%v rep=%+v", err, rep2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		g2 := ckpt2.PRs[fleet.PRKey("r", "install-gate")]
		if g2.Status != fleet.PRStatusOpened || g2.PRURL == "" || len(readStatefulPRLines(t, prsFile)) != 2 {
			t.Fatalf("expected reinstalled gate PR opened cleanly, got gate=%+v prs=%v", g2, readStatefulPRLines(t, prsFile))
		}
	})

	t.Run("gate_satisfied_on_alternate_base_preserves_origin_lease_for_reinstall", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failBeforeMarker := filepath.Join(t.TempDir(), "fail-before")
		prsFile, _ := installStatefulGHWithFaults(t, root, failBeforeMarker, "")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{"nginx/site.conf": rsWeakNginx})
		bareOrigin := initOriginRemote(t, repo)

		calls := 0
		runner := fixAllNginxRunner("gate-alt-base-lease-fixer", &calls, nil)
		// Pass 1: gate push succeeds to origin/pqc/install-gate, gh pr create fails (502) ->
		// PendingCreateSHA + OriginCommitSHA + OriginRemoteURL persisted.
		if err := os.WriteFile(failBeforeMarker, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			BaseBranch:  "main",
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Getenv:      gitDateGetenv("2026-12-14T12:00:00Z"),
			Now:         fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1 unexpected top-level error: %v", err)
		}
		pushedGateSHA := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/install-gate")

		// Create branch "release" WITH the exact gate workflow already installed, push release to origin.
		rawWF, wfErr := exec.CommandContext(t.Context(), "git", "-C", repo, "show", "refs/heads/pqc/install-gate:.github/workflows/latis-pqc-gate.yml").Output()
		if wfErr != nil {
			t.Fatalf("read gate workflow blob: %v", wfErr)
		}
		mustGit(t, repo, "checkout", "-q", "-b", "release", "main")
		writeRepoFile(t, repo, ".github/workflows/latis-pqc-gate.yml", string(rawWF))
		mustGit(t, repo, "add", ".github/workflows/latis-pqc-gate.yml")
		mustGit(t, repo, "commit", "-qm", "gate already installed on release")
		mustGit(t, repo, "push", "-q", "origin", "release")
		mustGit(t, repo, "checkout", "-q", "main")

		// Pass 2: --open-prs --base release --install-gate reconciles confirmed absence of PR #1,
		// sees workflow already on release (gateSatisfiedOnBase=true -> PRStatusMerged), and MUST
		// preserve OriginCommitSHA + OriginRemoteURL on the same head branch!
		noopRunner := funcRunner{
			name: "noop-gate-only",
			fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
				return migrate.AgentResponse{Output: "noop"}, nil
			},
		}
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			BaseBranch:  "release",
			Resume:      true,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			MaxRetries:  0,
			Runner:      noopRunner,
			Now:         fixedClock(2),
		}); err != nil {
			t.Fatalf("pass 2 unexpected top-level error: %v", err)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		g2 := ckpt2.PRs[fleet.PRKey("r", "install-gate")]
		if g2.OriginCommitSHA != pushedGateSHA || g2.OriginRemoteURL != bareOrigin {
			t.Fatalf("pass 2 (gate satisfied on release) lost origin lease/identity: got %+v want sha=%s origin=%q", g2, pushedGateSHA, bareOrigin)
		}

		// Pass 3: return to --base main with a distinct timestamp (producing a new gate commit SHA):
		// MUST succeed using the preserved --force-with-lease against origin/pqc/install-gate!
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			BaseBranch:  "main",
			Resume:      true,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Getenv:      gitDateGetenv("2026-12-14T15:00:00Z"),
			Now:         fixedClock(3),
		})
		if err != nil || rep3.HasFailures() || len(readStatefulPRLines(t, prsFile)) != 1 {
			t.Fatalf("pass 3 gate reinstall on main using preserved lease failed: err=%v rep=%+v prs=%v", err, rep3, readStatefulPRLines(t, prsFile))
		}
	})

	t.Run("legacy_merged_pr_preserves_origin_identity_across_local_only_run", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repo)

		calls := 0
		runner := fixAllNginxRunner("legacy-merged-identity-fixer", &calls, nil)
		// Pass 1 opens PR #1 -> https://github.com/example/fleet/pull/1.
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		// Convert checkpoint receipt to a legacy origin/main merged PR (OriginCommitSHA + PRURL, empty OriginRemoteURL).
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		prKey := fleet.PRKey("r", "w2-tls-proxy")
		legacy := ckpt1.PRs[prKey]
		legacy.Status = fleet.PRStatusMerged
		legacy.OriginRemoteURL = ""
		ckpt1.PRs[prKey] = legacy
		if saveErr := ckpt1.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}
		setStatefulPRState(t, prsFile, 1, "MERGED")

		// Case A: checkout origin cannot positively match legacy PRURL (local bare path) ->
		// local-only run MUST preserve the original legacy receipt (PRURL + OriginCommitSHA intact).
		if repA, runErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    false,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		}); runErr != nil || repA.HasFailures() {
			t.Fatalf("case A local-only run failed: err=%v rep=%+v", runErr, repA)
		}
		ckptA, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if gotA := ckptA.PRs[prKey]; gotA.PRURL != legacy.PRURL || gotA.OriginCommitSHA != legacy.OriginCommitSHA {
			t.Fatalf("case A local-only run stranded legacy merged receipt: got %+v want PRURL=%q lease=%s", gotA, legacy.PRURL, legacy.OriginCommitSHA)
		}

		// Case B: checkout origin positively matches legacy PRURL (https://github.com/example/fleet.git) ->
		// local-only run upgrades OriginRemoteURL while preserving OriginCommitSHA cleanly!
		mustGit(t, repo, "remote", "set-url", "origin", "https://github.com/example/fleet.git")
		if repB, runErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    false,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(3),
		}); runErr != nil || repB.HasFailures() {
			t.Fatalf("case B local-only run failed: err=%v rep=%+v", runErr, repB)
		}
		ckptB, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if gotB := ckptB.PRs[prKey]; gotB.OriginRemoteURL != "https://github.com/example/fleet.git" || gotB.OriginCommitSHA != legacy.OriginCommitSHA {
			t.Fatalf("case B local-only run did not upgrade OriginRemoteURL while preserving OriginCommitSHA: got %+v", gotB)
		}
	})

	t.Run("base_branch_switch_preserves_open_pr_locally_and_fails_closed_for_open_prs", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		_ = initOriginRemote(t, repo)
		_ = initOriginRemote(t, repoB)

		calls := 0
		runner := fixAllNginxRunner("base-switch-fixer", &calls, nil)
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			BaseBranch: "main",
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		mustGit(t, repo, "branch", "release", "main")

		// Local-only migration switching --base to release runs cleanly WITHOUT dropping the opened main PR.
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			BaseBranch: "release",
			Migrate:    true,
			OpenPRs:    false,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("local-only --base switch failed: err=%v rep=%+v", err, rep2)
		}
		ckpt2, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil || ckpt2.CountOpenedPRs() != 1 || ckpt2.PRs[fleet.PRKey("r", "w2-tls-proxy")].BaseBranch != "main" {
			t.Fatalf("local-only --base switch must preserve opened PR against main (count=1), got err=%v prs=%+v", loadErr, ckpt2.PRs)
		}

		// Subsequent --open-prs run on another repo under MaxOpenPRs=1 must still respect the preserved open PR!
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(3),
		})
		if err != nil || rep3.HasFailures() || findRepoCheckpoint(t, rep3.Repos, "b-svc").Status != fleet.RepoBudgetDeferred || len(readStatefulPRLines(t, prsFile)) != 1 {
			t.Fatalf("expected b-svc deferred by preserved open PR under MaxOpenPRs=1, got err=%v repos=%+v prs=%v", err, rep3.Repos, readStatefulPRLines(t, prsFile))
		}

		// Switching --base to release WITH --open-prs while PR against main is still OPEN must fail closed.
		if _, openErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			BaseBranch: "release",
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(4),
		}); openErr == nil {
			t.Fatal("expected switching --base with --open-prs while PR is open to fail closed")
		}

		// Returning to --base main WITH --open-prs MUST succeed because the preserved open PR targets main!
		rep5, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			BaseBranch: "main",
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(5),
		})
		if err != nil || rep5.HasFailures() {
			t.Fatalf("returning to original --base main with --open-prs should succeed, got err=%v rep=%+v", err, rep5)
		}
	})

	t.Run("reopened_pr_restored_during_reconciliation_enforces_budget", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repoA)
		_ = initOriginRemote(t, repoB)

		manifestPath := filepath.Join(root, "fleet.json")
		mBytes, err := json.Marshal(fleet.Manifest{
			Version: fleet.ManifestVersion,
			Repos: []fleet.RepoTarget{
				{ID: "a-svc", Path: repoA, Tags: []string{"a"}},
				{ID: "b-svc", Path: repoB, Tags: []string{"b"}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if writeErr := os.WriteFile(manifestPath, mBytes, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		calls := 0
		runner := fixAllNginxRunner("reopen-fixer", &calls, nil)
		// Pass 1: open PR #1 on a-svc.
		if rep1, runErr := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			Tags:         []string{"a"},
			StateDir:     stateDir,
			Migrate:      true,
			OpenPRs:      true,
			Budget:       fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:   1,
			Runner:       runner,
			Now:          fixedClock(1),
		}); runErr != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", runErr, rep1)
		}

		// Close PR #1, run with MaxSteps=0 / MaxRepos=1? Reconcile it to CLOSED via a tag run that doesn't touch a-svc (MaxRepos=1 on b-svc? No, defer b-svc with MaxWave=1 first).
		setStatefulPRState(t, prsFile, 1, "CLOSED")
		if rep2, runErr := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			Tags:         []string{"b"},
			StateDir:     stateDir,
			Resume:       true,
			Migrate:      true,
			OpenPRs:      true,
			Budget:       fleet.Budget{MaxWave: 1, MaxOpenPRs: 1},
			MaxRetries:   1,
			Runner:       runner,
			Now:          fixedClock(2),
		}); runErr != nil || rep2.HasFailures() {
			t.Fatalf("pass 2 failed: err=%v rep=%+v", runErr, rep2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil || ckpt2.PRs[fleet.PRKey("a-svc", "w2-tls-proxy")].Status != fleet.PRStatusClosed {
			t.Fatalf("pass 2 expected a-svc PR reconciled to closed, got err=%v prs=%+v", err, ckpt2.PRs)
		}

		// Reopen PR #1 on GitHub! Pass 3 targeting b-svc under MaxOpenPRs=1 must restore a-svc to OPEN and defer b-svc.
		setStatefulPRState(t, prsFile, 1, "OPEN")
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			Tags:         []string{"b"},
			StateDir:     stateDir,
			Resume:       true,
			Migrate:      true,
			OpenPRs:      true,
			Budget:       fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:   1,
			Runner:       runner,
			Now:          fixedClock(3),
		})
		if err != nil || rep3.HasFailures() {
			t.Fatalf("pass 3 failed: err=%v rep=%+v", err, rep3)
		}
		if findRepoCheckpoint(t, rep3.Repos, "b-svc").Status != fleet.RepoBudgetDeferred || len(readStatefulPRLines(t, prsFile)) != 1 {
			t.Fatalf("reopened a-svc PR #1 must consume MaxOpenPRs=1 and defer b-svc, got repos=%+v prs=%v",
				rep3.Repos, readStatefulPRLines(t, prsFile))
		}
	})

	t.Run("retargeted_pr_on_github_fails_closed", func(t *testing.T) {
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
			Runner:     fixAllNginxRunner("retarget-fixer", &calls, nil),
			Now:        fixedClock(1),
		}
		if rep1, err := fleet.Run(t.Context(), opts); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}

		// Retarget PR #1's base branch on GitHub from main -> release.
		setStatefulPRBase(t, prsFile, 1, "release")

		opts.Resume = true
		opts.Now = fixedClock(2)
		if _, err := fleet.Run(t.Context(), opts); err == nil || !strings.Contains(err.Error(), "retargeted") {
			t.Fatalf("expected retargeted PR reconciliation to fail closed, got %v", err)
		}
	})

	t.Run("byok_challenger_model_change_invalidates_cache_and_runs_new_model", func(t *testing.T) {
		var mu sync.Mutex
		var seenModels []string
		verdict := "confirmed"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var reqBody struct {
				Model string `json:"model"`
			}
			_ = json.NewDecoder(r.Body).Decode(&reqBody)
			mu.Lock()
			seenModels = append(seenModels, reqBody.Model)
			curVerdict := verdict
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"choices":[{"message":{"role":"assistant","content":"{\"verdict\":\"%s\",\"summary\":\"review\"}"}}]}`, curVerdict)
		}))
		defer srv.Close()

		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})

		curModel := "model-alpha"
		getenv := func(k string) string {
			switch k {
			case "OPENAI_API_KEY":
				return "sk-test-byok-key"
			case "LATIS_LLM_BASE_URL":
				return srv.URL
			case "LATIS_LLM_MODEL":
				return curModel
			default:
				return os.Getenv(k)
			}
		}

		calls := 0
		runner := fixAllNginxRunner("byok-chal-fixer", &calls, nil)
		opts := fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			Challenger: "byok",
			MaxRetries: 0,
			Runner:     runner,
			Getenv:     getenv,
			Now:        fixedClock(1),
		}
		rep1, err := fleet.Run(t.Context(), opts)
		if err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}

		// Switch LATIS_LLM_MODEL (keeping --challenger byok identical) and reject on the new model.
		curModel = "model-beta"
		mu.Lock()
		verdict = "rejected"
		mu.Unlock()
		opts.Resume = true
		opts.Now = fixedClock(2)
		rep2, err := fleet.Run(t.Context(), opts)
		if err != nil {
			t.Fatalf("pass 2 error: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "r")
		if !rep2.HasFailures() || rc2.ResumedFromCache || rc2.Status != fleet.RepoPlateau {
			t.Fatalf("changing LATIS_LLM_MODEL on --challenger byok must invalidate cache and run new model, got %+v", rc2)
		}
		mu.Lock()
		modelsCopy := append([]string(nil), seenModels...)
		mu.Unlock()
		if len(modelsCopy) < 2 || modelsCopy[0] != "model-alpha" || modelsCopy[len(modelsCopy)-1] != "model-beta" {
			t.Fatalf("expected both model-alpha and model-beta invoked, got %v", modelsCopy)
		}

		// Embedded userinfo credentials in endpoint URLs must be stripped from ChallengerIdentity.
		r1, err := migrate.NewBYOKRunner(migrate.BYOKConfig{
			Provider: "openai",
			BaseURL:  "https://alice:secret1@gateway.example.invalid/v1",
			APIKey:   "sk-1",
			Model:    "model-alpha",
		})
		if err != nil {
			t.Fatal(err)
		}
		r2, err := migrate.NewBYOKRunner(migrate.BYOKConfig{
			Provider: "openai",
			BaseURL:  "https://bob:secret2@gateway.example.invalid/v1",
			APIKey:   "sk-2",
			Model:    "model-alpha",
		})
		if err != nil {
			t.Fatal(err)
		}
		id1 := migrate.ChallengerIdentity(r1, migrate.Options{Challenger: "byok"})
		id2 := migrate.ChallengerIdentity(r2, migrate.Options{Challenger: "byok"})
		if id1 != id2 || strings.Contains(id1, "secret") || strings.Contains(id1, "alice") {
			t.Fatalf("ChallengerIdentity must strip URL credentials and stay stable across credential rotation: id1=%q id2=%q", id1, id2)
		}
	})

	t.Run("clean_autocrlf_checkout_passes_step_file_check", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		mustGit(t, repo, "config", "core.autocrlf", "true")
		// Produce a genuine core.autocrlf=true CRLF working-tree checkout matching the committed LF blob.
		siteConf := filepath.Join(repo, "nginx", "site.conf")
		if err := os.Remove(siteConf); err != nil {
			t.Fatal(err)
		}
		mustGit(t, repo, "checkout", "--", "nginx/site.conf")
		onDisk, err := os.ReadFile(siteConf)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(onDisk), "\r\n") {
			t.Fatalf("expected core.autocrlf=true checkout to contain CRLF, got %q", string(onDisk))
		}

		calls := 0
		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			MaxRetries: 1,
			Runner:     fixAllNginxRunner("crlf-fixer", &calls, nil),
			Now:        fixedClock(1),
		})
		if err != nil || rep.HasFailures() {
			t.Fatalf("clean core.autocrlf=true CRLF checkout should pass step file check, got err=%v repos=%+v", err, rep.Repos)
		}
		if findRepoCheckpoint(t, rep.Repos, "r").Status != fleet.RepoCompleted {
			t.Fatalf("expected RepoCompleted on clean CRLF checkout, got %+v", rep.Repos)
		}
	})

	t.Run("reopening_historical_pr_after_successful_replacement_consumes_budget_and_blocks_conflict", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		_ = initOriginRemote(t, repoA)
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		_ = initOriginRemote(t, repoB)

		calls := 0
		runner := fixAllNginxRunner("hist-pr-fixer", &calls, nil)

		// Pass 1: Repo A opens PR #1 against main.
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-16T01:00:00Z"),
			Now:        fixedClock(1),
		}); err != nil || rep1.HasFailures() || len(readStatefulPRLines(t, prsFile)) != 1 {
			t.Fatalf("pass 1 failed: err=%v rep=%+v prs=%v", err, rep1, readStatefulPRLines(t, prsFile))
		}

		// Maintainer closes PR #1 and fleet creates replacement PR #2 against release.
		setStatefulPRState(t, prsFile, 1, "CLOSED")
		mustGit(t, repoA, "checkout", "-q", "-b", "release")
		mustGit(t, repoA, "push", "-q", "-u", "origin", "release")
		if rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA},
			StateDir:   stateDir,
			BaseBranch: "release",
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-16T02:00:00Z"),
			Now:        fixedClock(2),
		}); err != nil || rep2.HasFailures() || len(readStatefulPRLines(t, prsFile)) != 2 {
			t.Fatalf("pass 2 replacement PR #2 failed: err=%v rep=%+v prs=%v", err, rep2, readStatefulPRLines(t, prsFile))
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		prA2 := ckpt2.PRs[fleet.PRKey("a-svc", "w2-tls-proxy")]
		if prA2.PRURL != "https://github.com/example/fleet/pull/2" || len(prA2.HistoricalPRs) != 1 || prA2.HistoricalPRs[0].URL != "https://github.com/example/fleet/pull/1" {
			t.Fatalf("expected PR #2 active with PR #1 retained in HistoricalPRs, got %+v", prA2)
		}

		// Subcase A: Reopening PR #1 while PR #2 is STILL OPEN must fail closed on conflict.
		setStatefulPRState(t, prsFile, 1, "OPEN")
		if _, recErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(3),
		}); recErr == nil || !strings.Contains(recErr.Error(), "was reopened while current PR") {
			t.Fatalf("expected conflict error when historical PR #1 and current PR #2 are both OPEN, got %v", recErr)
		}

		// Subcase B: Closing PR #2 while PR #1 remains OPEN must promote PR #1 back to opened,
		// occupy MaxOpenPRs=1, and defer Repo B (never opening a 2nd concurrent PR!).
		setStatefulPRState(t, prsFile, 2, "CLOSED")
		rep4, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(4),
		})
		if err != nil || rep4.HasFailures() {
			t.Fatalf("pass 4 failed: err=%v rep=%+v", err, rep4)
		}
		if rcB := findRepoCheckpoint(t, rep4.Repos, "b-svc"); rcB.Status != fleet.RepoBudgetDeferred {
			t.Fatalf("repo B must be deferred when historical PR #1 reopened under MaxOpenPRs=1, got %+v", rcB)
		}
		if len(readStatefulPRLines(t, prsFile)) != 2 {
			t.Fatalf("budget exceeded: expected still 2 total PRs, got %v", readStatefulPRLines(t, prsFile))
		}
		ckpt4, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		prA4 := ckpt4.PRs[fleet.PRKey("a-svc", "w2-tls-proxy")]
		if prA4.Status != fleet.PRStatusOpened || prA4.PRURL != "https://github.com/example/fleet/pull/1" || prA4.BaseBranch != "main" || ckpt4.CountActiveBudgetPRs() != 1 {
			t.Fatalf("expected PR #1 restored as active opened PR on main, got %+v count=%d", prA4, ckpt4.CountActiveBudgetPRs())
		}
		if len(prA4.HistoricalPRs) != 1 || prA4.HistoricalPRs[0].URL != "https://github.com/example/fleet/pull/2" {
			t.Fatalf("expected closed PR #2 retained in HistoricalPRs after promoting PR #1, got %+v", prA4.HistoricalPRs)
		}

		// Subcase C: Merging PR #1 while PR #2 is reopened must also fail closed on conflict.
		setStatefulPRState(t, prsFile, 1, "MERGED")
		setStatefulPRState(t, prsFile, 2, "OPEN")
		if _, recErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(5),
		}); recErr == nil || !strings.Contains(recErr.Error(), "was reopened after replacement PR") {
			t.Fatalf("expected conflict error when historical PR #2 is reopened after PR #1 merged, got %v", recErr)
		}

		// Subcase D: Close PR #2 so PR #1 (MERGED) reconciles cleanly, then run a local-only
		// migration for the same repo ID from a relocated checkout path; historical PRs #1 and #2
		// must survive the relocation so reopening PR #2 is still caught on the next --open-prs run!
		setStatefulPRState(t, prsFile, 2, "CLOSED")
		if _, p6Err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxWave: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(6),
		}); p6Err != nil {
			t.Fatalf("pass 6 reconcile merged PR #1 failed: %v", p6Err)
		}
		movedRepoA := initGitRepo(t, filepath.Join(root, "moved", "a-svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		if rep7, p7Err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{movedRepoA},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    false,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(7),
		}); p7Err != nil || rep7.HasFailures() {
			t.Fatalf("pass 7 local-only run from relocated checkout failed: err=%v rep=%+v", p7Err, rep7)
		}
		ckpt7, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		prA7 := ckpt7.PRs[fleet.PRKey("a-svc", "w2-tls-proxy")]
		if len(prA7.HistoricalPRs) != 2 {
			t.Fatalf("expected both historical PRs retained across checkout relocation, got %+v", prA7)
		}
		setStatefulPRState(t, prsFile, 2, "OPEN")
		if _, recErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoB},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(8),
		}); recErr == nil || !strings.Contains(recErr.Error(), "was reopened after replacement PR") {
			t.Fatalf("expected reopened PR #2 after checkout relocation to fail closed against merged PR #1, got %v", recErr)
		}
	})

	t.Run("relocated_checkout_retains_remote_lease_for_replacement_pr", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		bareOrigin := initOriginRemote(t, repoA)

		calls := 0
		runner := fixAllNginxRunner("reloc-lease-fixer", &calls, nil)
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoA},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-17T01:00:00Z"),
			Now:        fixedClock(1),
		}); err != nil || rep1.HasFailures() || len(readStatefulPRLines(t, prsFile)) != 1 {
			t.Fatalf("pass 1 failed: err=%v rep=%+v prs=%v", err, rep1, readStatefulPRLines(t, prsFile))
		}

		// Close PR #1 WITHOUT deleting origin/pqc/w2-tls-proxy, then relocate checkout to a new path
		// with the same repo ID ("a-svc") and identical origin remote!
		setStatefulPRState(t, prsFile, 1, "CLOSED")
		movedParent := filepath.Join(root, "moved")
		if err := os.MkdirAll(movedParent, 0o750); err != nil {
			t.Fatal(err)
		}
		movedRepoA := filepath.Join(movedParent, "a-svc")
		mustGit(t, root, "clone", "-q", "-b", "main", bareOrigin, movedRepoA)
		mustGit(t, movedRepoA, "config", "user.name", "Latis Test")
		mustGit(t, movedRepoA, "config", "user.email", "latis-test@example.invalid")
		mustGit(t, movedRepoA, "config", "commit.gpgsign", "false")

		// Replacement with a different commit timestamp must reuse the recorded origin lease via --force-with-lease!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{movedRepoA},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Getenv:     gitDateGetenv("2026-12-17T02:00:00Z"),
			Now:        fixedClock(2),
		})
		if err != nil || rep2.HasFailures() || len(readStatefulPRLines(t, prsFile)) != 2 {
			t.Fatalf("relocated checkout replacement PR failed: err=%v rep=%+v prs=%v", err, rep2, readStatefulPRLines(t, prsFile))
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		pr2 := ckpt2.PRs[fleet.PRKey("a-svc", "w2-tls-proxy")]
		if pr2.PRURL != "https://github.com/example/fleet/pull/2" || len(pr2.HistoricalPRs) != 1 || pr2.HistoricalPRs[0].URL != "https://github.com/example/fleet/pull/1" {
			t.Fatalf("expected PR #2 active with PR #1 preserved after relocation, got %+v", pr2)
		}
	})

	t.Run("remote_base_drift_invalidates_completed_cache_and_step_reuse", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		_, _ = installStatefulGH(t, root)
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		bareOrigin := initOriginRemote(t, repo)

		calls := 0
		runner := fixAllNginxRunner("base-drift-fixer", &calls, nil)
		if rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}); err != nil || rep1.HasFailures() {
			t.Fatalf("pass 1 failed: err=%v rep=%+v", err, rep1)
		}

		// Advance origin/main from another checkout WITHOUT updating local main; PR head stays unchanged.
		otherClone := filepath.Join(root, "other")
		mustGit(t, root, "clone", "-q", "-b", "main", bareOrigin, otherClone)
		mustGit(t, otherClone, "config", "user.name", "Maintainer")
		mustGit(t, otherClone, "config", "user.email", "maintainer@latis.invalid")
		mustGit(t, otherClone, "config", "commit.gpgsign", "false")
		writeRepoFile(t, otherClone, "UPSTREAM.txt", "upstream main advanced\n")
		mustGit(t, otherClone, "add", "UPSTREAM.txt")
		mustGit(t, otherClone, "commit", "-qm", "advance origin main")
		mustGit(t, otherClone, "push", "-q", "origin", "main")

		// Pass 2 must NOT serve a cached completion or reuse the opened PR step against drifted origin/main!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2 unexpected top-level error: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "r")
		if rc2.ResumedFromCache || rc2.Status != fleet.RepoFailed || !strings.Contains(rc2.Error, "not present on origin at the same commit") {
			t.Fatalf("expected remote base drift to invalidate cache & fail closed, got %+v", rc2)
		}
	})

	t.Run("subdirectory_target_rejected_before_gate_or_step_publication", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		parentRepo := initGitRepo(t, filepath.Join(root, "parent"), map[string]string{
			"services/api/nginx/site.conf": rsWeakNginx,
		})
		bareOrigin := initOriginRemote(t, parentRepo)
		subDir := filepath.Join(parentRepo, "services", "api")

		calls := 0
		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{subDir},
			StateDir:    stateDir,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			MaxRetries:  1,
			Runner:      fixAllNginxRunner("subdir-fixer", &calls, nil),
			Now:         fixedClock(1),
		})
		if err != nil {
			t.Fatalf("unexpected top-level error: %v", err)
		}
		rc := findRepoCheckpoint(t, rep.Repos, "api")
		if rc.Status != fleet.RepoFailed || !strings.Contains(rc.Error, "worktree root") {
			t.Fatalf("expected subdirectory target to fail closed on worktree root check, got %+v", rc)
		}
		if calls != 0 {
			t.Fatalf("subdirectory target must fail before invoking agent (calls=0), got %d", calls)
		}
		if len(readStatefulPRLines(t, prsFile)) != 0 {
			t.Fatalf("subdirectory target must not open any PR, got %v", readStatefulPRLines(t, prsFile))
		}
		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil || len(ckpt.PRs) != 0 {
			t.Fatalf("subdirectory target must not strand any pending PR reservation, got err=%v prs=%+v", loadErr, ckpt.PRs)
		}
		if gotRefs := mustGit(t, bareOrigin, "for-each-ref", "--format=%(refname)", "refs/heads/pqc"); gotRefs != "" {
			t.Fatalf("subdirectory target must not push any pqc/* branch to origin, got:\n%s", gotRefs)
		}
	})

	t.Run("gh_stderr_diagnostics_and_preexisting_merged_pr_baseline", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		failBeforeMarker := filepath.Join(t.TempDir(), "fail-before")
		prsFile, _ := installStatefulGHWithFaults(t, root, failBeforeMarker, "")
		t.Setenv("GH_DEBUG", "1")
		repo := initGitRepo(t, filepath.Join(root, "r"), map[string]string{
			"nginx/site.conf": rsWeakNginx,
		})
		_ = initOriginRemote(t, repo)

		// Seed a pre-existing MERGED PR #1 on pqc/w2-tls-proxy at an older SHA BEFORE this
		// fresh state directory has ever seen the repo!
		if wErr := os.WriteFile(prsFile, []byte(fmt.Sprintf("1|%s|pqc/w2-tls-proxy|main|1111111111111111111111111111111111111111|MERGED\n", repo)), 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		// Fail gh pr create BEFORE creating PR #2 -> PendingCreateSHA persisted with LastRemotePRNum=1 baseline.
		if wErr := os.WriteFile(failBeforeMarker, []byte("fail\n"), 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		calls := 0
		runner := fixAllNginxRunner("baseline-fixer", &calls, nil)
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		}); err != nil {
			t.Fatalf("pass 1 unexpected top-level error: %v", err)
		}
		// Retry under GH_DEBUG=1 (one-shot fail-before marker was already consumed in pass 1):
		// 1. Pre-existing MERGED PR #1 must NOT deadlock recovery as ambiguousTerminal.
		// 2. GH_DEBUG stderr output must NOT corrupt stored PRURL or break gh pr list/view JSON parsing.
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		})
		if err != nil || rep2.HasFailures() || len(readStatefulPRLines(t, prsFile)) != 2 {
			t.Fatalf("expected recovery past pre-existing merged PR #1 under GH_DEBUG=1 to open PR #2: err=%v rep=%+v prs=%v", err, rep2, readStatefulPRLines(t, prsFile))
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if gotURL := ckpt2.PRs[fleet.PRKey("r", "w2-tls-proxy")].PRURL; gotURL != "https://github.com/example/fleet/pull/2" {
			t.Fatalf("GH_DEBUG stderr polluted persisted PRURL: got %q", gotURL)
		}
		// Pass 3 exercises gh pr view under GH_DEBUG=1 on the stored clean URL!
		if rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(3),
		}); err != nil || rep3.HasFailures() {
			t.Fatalf("pass 3 gh pr view under GH_DEBUG=1 failed: err=%v rep=%+v", err, rep3)
		}
	})
}

func TestFleetConcurrentRunsSerializeWithStateDirLock(t *testing.T) {
	t.Run("two_goroutines_shared_max_open_prs_one", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		prsFile, _ := installStatefulGH(t, root)
		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repoA)
		_ = initOriginRemote(t, repoB)

		enteredFirst := make(chan struct{}, 2)
		slowFixer := funcRunner{
			name: "concurrent-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				select {
				case enteredFirst <- struct{}{}:
				default:
				}
				time.Sleep(120 * time.Millisecond)
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", rsFixedNginx)
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		var wg sync.WaitGroup
		errs := make([]error, 2)
		reps := make([]*fleet.Report, 2)
		runOne := func(idx int, repoPath string) {
			defer wg.Done()
			reps[idx], errs[idx] = fleet.Run(t.Context(), fleet.Options{
				RepoPaths:  []string{repoPath},
				StateDir:   stateDir,
				Migrate:    true,
				OpenPRs:    true,
				Budget:     fleet.Budget{MaxOpenPRs: 1},
				MaxRetries: 1,
				Runner:     slowFixer,
				Now:        fixedClock(1),
			})
		}

		wg.Add(2)
		go runOne(0, repoA)
		<-enteredFirst
		go runOne(1, repoB)
		wg.Wait()

		for i, err := range errs {
			if err != nil {
				t.Fatalf("concurrent run %d returned error: %v", i, err)
			}
			if reps[i].HasFailures() {
				t.Fatalf("concurrent run %d had failures: %+v", i, reps[i].Repos)
			}
		}
		prLines := readStatefulPRLines(t, prsFile)
		if len(prLines) != 1 {
			t.Fatalf("expected exclusive state-dir lock to enforce MaxOpenPRs=1 across concurrent runs, got %d PRs: %v", len(prLines), prLines)
		}
		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil || ckpt.CountOpenedPRs() != 1 {
			t.Fatalf("expected 1 persisted opened PR in checkpoint, got err=%v prs=%+v", loadErr, ckpt.PRs)
		}
	})

	t.Run("two_processes_shared_max_open_prs_one", func(t *testing.T) {
		if testing.Short() {
			t.Skip("skipping CLI subprocess concurrency test in -short mode")
		}
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		bin := filepath.Join(root, "latis-lock-test")
		buildLatisCLI(t, bin)

		repoA := initGitRepo(t, filepath.Join(root, "a-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		repoB := initGitRepo(t, filepath.Join(root, "b-svc"), map[string]string{"nginx/site.conf": rsWeakNginx})
		_ = initOriginRemote(t, repoA)
		_ = initOriginRemote(t, repoB)

		ghBinDir := filepath.Join(root, "gh-bin")
		if err := os.MkdirAll(ghBinDir, 0o750); err != nil {
			t.Fatal(err)
		}
		prsFile := filepath.Join(root, "proc-prs.db")
		ghScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  pr_num="${3##*/}"
  line=$(grep "^${pr_num}|" %q 2>/dev/null | tail -n 1)
  head=$(printf '%%s' "$line" | cut -d'|' -f3)
  base=$(printf '%%s' "$line" | cut -d'|' -f4)
  printf '{"state":"OPEN","headRefName":"%%s","baseRefName":"%%s"}\n' "$head" "$base"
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
touch %q
n=$(( $(wc -l < %q | tr -d ' ') + 1 ))
echo "$n|$(pwd)|$head|$base|OPEN" >> %q
echo "https://github.com/example/fleet/pull/$n"
`, prsFile, prsFile, prsFile, prsFile)
		if err := testutil.WriteExecutableFile(filepath.Join(ghBinDir, "gh"), []byte(ghScript), 0o700); err != nil {
			t.Fatal(err)
		}

		agentScript := filepath.Join(root, "agent.sh")
		agentBody := fmt.Sprintf(`#!/bin/sh
sleep 0.15
cat <<'EOF' > nginx/site.conf
%sEOF
`, rsFixedNginx)
		if err := testutil.WriteExecutableFile(agentScript, []byte(agentBody), 0o700); err != nil {
			t.Fatal(err)
		}

		env := append(os.Environ(), "PATH="+ghBinDir+":"+os.Getenv("PATH"))
		runProc := func(repoPath string) (string, error) {
			cmd := exec.CommandContext(t.Context(), bin, "fleet", "run",
				"--repos", repoPath,
				"--state-dir", stateDir,
				"--discover=false",
				"--migrate",
				"--open-prs",
				"--max-open-prs", "1",
				"--max-retries", "1",
				"--agent-cmd", agentScript,
			)
			cmd.Env = env
			out, err := cmd.CombinedOutput()
			return string(out), err
		}

		var wg sync.WaitGroup
		outs := make([]string, 2)
		errs := make([]error, 2)
		wg.Add(2)
		go func() { defer wg.Done(); outs[0], errs[0] = runProc(repoA) }()
		go func() { defer wg.Done(); outs[1], errs[1] = runProc(repoB) }()
		wg.Wait()

		for i, err := range errs {
			if err != nil {
				t.Fatalf("subprocess %d failed: %v\n%s", i, err, outs[i])
			}
		}
		prLines := readStatefulPRLines(t, prsFile)
		if len(prLines) != 1 {
			t.Fatalf("expected 1 PR across two concurrent processes under --max-open-prs 1, got %d: %v", len(prLines), prLines)
		}
		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil || ckpt.CountOpenedPRs() != 1 {
			t.Fatalf("expected 1 persisted opened PR in checkpoint, got err=%v prs=%+v", loadErr, ckpt.PRs)
		}
	})
}
