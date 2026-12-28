package fleet_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/testutil"
)

type funcRunner struct {
	name string
	fn   func(ctx context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error)
}

func (f funcRunner) Name() string { return f.name }

func (f funcRunner) Run(ctx context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
	return f.fn(ctx, req)
}

var (
	fleetFixtureRoot   string
	fleetGHHooksDir    string
	fleetGHHookCounter atomic.Uint64

	fleetBaseGitOnce sync.Once
	fleetBaseGitDir  string
	fleetBaseGitErr  error

	fleetBareGitOnce sync.Once
	fleetBareGitDir  string
	fleetBareGitErr  error

	fleetCommitCacheMu sync.Mutex
	fleetCommitCache   = map[string]*fleetCommittedFixture{}
)

type fleetCommittedFixture struct {
	once sync.Once
	dir  string
	err  error
}

func TestMain(m *testing.M) {
	root, err := os.MkdirTemp("", "latis-fleet-fixtures-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mktemp fleet fixtures: %v\n", err)
		os.Exit(1)
	}
	fleetFixtureRoot = root

	// Install a process-wide gh dispatcher shim once before any tests run so per-test
	// installFakeGH hooks stay isolated to each test's root directory and t.Parallel()-safe.
	// Dispatch is restricted strictly to registered test-owned roots and fails closed
	// (never falling back to a developer's real gh CLI).
	shimDir := filepath.Join(root, "gh-shim")
	hooksDir := filepath.Join(root, "gh-hooks")
	if err := os.MkdirAll(shimDir, 0o750); err != nil {
		_ = os.RemoveAll(root)
		fmt.Fprintf(os.Stderr, "mkdir gh shim: %v\n", err)
		os.Exit(1)
	}
	if err := os.MkdirAll(hooksDir, 0o750); err != nil {
		_ = os.RemoveAll(root)
		fmt.Fprintf(os.Stderr, "mkdir gh hooks: %v\n", err)
		os.Exit(1)
	}
	fleetGHHooksDir = hooksDir
	origPath := os.Getenv("PATH")
	escapedHooksDir := strings.ReplaceAll(hooksDir, "'", "'\\''")
	shimScript := fmt.Sprintf(`#!/bin/sh
cur=$(pwd -P)
for rf in '%s'/*.root; do
  [ -f "$rf" ] || continue
  root=$(cat "$rf" 2>/dev/null || true)
  [ -n "$root" ] || continue
  case "$cur" in
    "$root"|"$root"/*)
      hook="${rf%%.root}.sh"
      if [ -x "$hook" ]; then
        exec "$hook" "$@"
      fi
      ;;
  esac
done
echo "latis test gh shim: no registered fake gh hook for $cur" >&2
exit 127
`, escapedHooksDir)
	if err := testutil.WriteExecutableFile(filepath.Join(shimDir, "gh"), []byte(shimScript), 0o700); err != nil {
		_ = os.RemoveAll(root)
		fmt.Fprintf(os.Stderr, "write gh shim: %v\n", err)
		os.Exit(1)
	}
	if err := os.Setenv("PATH", shimDir+string(os.PathListSeparator)+origPath); err != nil {
		_ = os.RemoveAll(root)
		fmt.Fprintf(os.Stderr, "set PATH for gh shim: %v\n", err)
		os.Exit(1)
	}

	code := m.Run()
	_ = os.RemoveAll(root)
	os.Exit(code)
}

func runFleetGitNoT(repo string, args ...string) error {
	cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", repo}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git %v: %w\n%s", args, err, string(out))
	}
	return nil
}

func ensureFleetBaseGitSkeleton() (string, error) {
	fleetBaseGitOnce.Do(func() {
		dir := filepath.Join(fleetFixtureRoot, "base-skeleton")
		if err := os.MkdirAll(dir, 0o750); err != nil {
			fleetBaseGitErr = err
			return
		}
		for _, args := range [][]string{
			{"init", "-b", "main"},
			{"config", "user.name", "Latis Fleet Test"},
			{"config", "user.email", "fleet-test@latis.invalid"},
			{"config", "commit.gpgsign", "false"},
			{"config", "maintenance.auto", "false"},
			{"config", "gc.auto", "0"},
		} {
			if err := runFleetGitNoT(dir, args...); err != nil {
				fleetBaseGitErr = err
				return
			}
		}
		fleetBaseGitDir = dir
	})
	return fleetBaseGitDir, fleetBaseGitErr
}

func ensureFleetBareGitSkeleton() (string, error) {
	fleetBareGitOnce.Do(func() {
		dir := filepath.Join(fleetFixtureRoot, "bare-skeleton")
		if err := os.MkdirAll(dir, 0o750); err != nil {
			fleetBareGitErr = err
			return
		}
		if err := runFleetGitNoT(dir, "init", "--bare"); err != nil {
			fleetBareGitErr = err
			return
		}
		fleetBareGitDir = dir
	})
	return fleetBareGitDir, fleetBareGitErr
}

func copyFleetDirTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			linkTarget, linkErr := os.Readlink(path)
			if linkErr != nil {
				return linkErr
			}
			return os.Symlink(linkTarget, target)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		perm := info.Mode().Perm()
		if perm == 0 {
			perm = 0o600
		}
		return os.WriteFile(target, data, perm)
	})
}

func fleetFilesFixtureKey(files map[string]string) string {
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%d:%s=%d:", len(k), k, len(files[k]))
		_, _ = h.Write([]byte(files[k]))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func ensureFleetCommittedFixture(files map[string]string) (string, error) {
	key := fleetFilesFixtureKey(files)
	fleetCommitCacheMu.Lock()
	entry := fleetCommitCache[key]
	if entry == nil {
		entry = &fleetCommittedFixture{}
		fleetCommitCache[key] = entry
	}
	fleetCommitCacheMu.Unlock()

	entry.once.Do(func() {
		skel, err := ensureFleetBaseGitSkeleton()
		if err != nil {
			entry.err = err
			return
		}
		dir := filepath.Join(fleetFixtureRoot, "repo-"+key)
		if err := copyFleetDirTree(skel, dir); err != nil {
			entry.err = err
			return
		}
		for rel, content := range files {
			full := filepath.Join(dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
				entry.err = err
				return
			}
			if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
				entry.err = err
				return
			}
		}
		if err := runFleetGitNoT(dir, "add", "."); err != nil {
			entry.err = err
			return
		}
		if err := runFleetGitNoT(dir, "commit", "-m", "initial commit"); err != nil {
			entry.err = err
			return
		}
		entry.dir = dir
	})
	return entry.dir, entry.err
}

func writeRepoFile(t *testing.T, repo, rel, content string) string {
	t.Helper()
	full := filepath.Join(repo, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(full), err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
	return full
}

func mustGit(t *testing.T, repo string, args ...string) string {
	t.Helper()
	return mustGitWithEnv(t, repo, nil, args...)
}

func mustGitWithEnv(t *testing.T, repo string, extraEnv []string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", repo}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if len(extraEnv) > 0 {
		cmd.Env = append(cmd.Env, extraEnv...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, repo, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func mustGitWithDate(t *testing.T, repo, ts string, args ...string) string {
	t.Helper()
	return mustGitWithEnv(t, repo, []string{
		"GIT_AUTHOR_DATE=" + ts,
		"GIT_COMMITTER_DATE=" + ts,
	}, args...)
}

func gitDateGetenv(ts string) func(string) string {
	return func(key string) string {
		switch key {
		case "GIT_AUTHOR_DATE", "GIT_COMMITTER_DATE":
			return ts
		default:
			return os.Getenv(key)
		}
	}
}

func initBareOriginDir(t *testing.T, bareOrigin string) {
	t.Helper()
	skel, err := ensureFleetBareGitSkeleton()
	if err != nil {
		t.Fatalf("build cached bare origin skeleton: %v", err)
	}
	if err := copyFleetDirTree(skel, bareOrigin); err != nil {
		t.Fatalf("copy bare origin skeleton: %v", err)
	}
}

func initGitRepo(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	src, err := ensureFleetCommittedFixture(files)
	if err != nil {
		t.Fatalf("build cached git fixture: %v", err)
	}
	if err := copyFleetDirTree(src, dir); err != nil {
		t.Fatalf("copy cached git fixture to %s: %v", dir, err)
	}
	return dir
}

func registerFleetGHHook(t *testing.T, root, script string) {
	t.Helper()
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		realRoot, err = filepath.Abs(root)
		if err != nil {
			t.Fatalf("resolve root for fake gh: %v", err)
		}
	}
	id := fleetGHHookCounter.Add(1)
	hookScript := filepath.Join(fleetGHHooksDir, fmt.Sprintf("%d.sh", id))
	rootTmp := filepath.Join(fleetGHHooksDir, fmt.Sprintf("%d.root.tmp", id))
	rootFile := filepath.Join(fleetGHHooksDir, fmt.Sprintf("%d.root", id))
	if err := testutil.WriteExecutableFile(hookScript, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake gh hook: %v", err)
	}
	if err := os.WriteFile(rootTmp, []byte(realRoot), 0o600); err != nil {
		t.Fatalf("write fake gh root tmp: %v", err)
	}
	if err := os.Rename(rootTmp, rootFile); err != nil {
		t.Fatalf("register fake gh root: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Remove(rootFile)
		_ = os.Remove(hookScript)
	})
}

func installFakeGH(t *testing.T, root string) (counterFile, logFile string) {
	t.Helper()
	tmpDir := t.TempDir()
	counterFile = filepath.Join(tmpDir, "gh-counter")
	logFile = filepath.Join(tmpDir, "gh.log")
	metaFile := filepath.Join(tmpDir, "gh-prs.meta")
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
n=0
if [ -f %q ]; then
  n=$(cat %q)
fi
n=$((n + 1))
printf '%%s' "$n" > %q
echo "$*" >> %q
head=""
base=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--head" ]; then head="$2"; fi
  if [ "$1" = "--base" ]; then base="$2"; fi
  shift
done
echo "$n|$head|$base" >> %q
echo "https://github.com/example/fleet/pull/$n"
`, metaFile, counterFile, counterFile, counterFile, logFile, metaFile)
	registerFleetGHHook(t, root, script)
	return counterFile, logFile
}

func installFailingFakeGH(t *testing.T, root, stderrMsg string) {
	t.Helper()
	escaped := strings.ReplaceAll(stderrMsg, "'", "'\\''")
	script := fmt.Sprintf("#!/bin/sh\necho '%s' >&2\nexit 1\n", escaped)
	registerFleetGHHook(t, root, script)
}

func fixedClock(stepSeconds int) func() time.Time {
	base := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	tick := 0
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		ts := base.Add(time.Duration(tick*stepSeconds) * time.Second)
		tick++
		return ts
	}
}

func findRepoCheckpoint(t *testing.T, repos []fleet.RepoCheckpoint, id string) fleet.RepoCheckpoint {
	t.Helper()
	for _, rc := range repos {
		if rc.RepoID == id {
			return rc
		}
	}
	t.Fatalf("repo %q not found in report (%d repos)", id, len(repos))
	return fleet.RepoCheckpoint{}
}

func TestManifestAndDiscoveryResolution(t *testing.T) {
	t.Parallel()
	t.Run("valid_manifest_tags_and_overrides", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		repoAlpha := initGitRepo(t, filepath.Join(root, "repos", "alpha"), map[string]string{
			"README.md": "alpha\n",
		})
		repoBeta := initGitRepo(t, filepath.Join(root, "repos", "beta-svc"), map[string]string{
			"README.md": "beta\n",
		})

		manifestPath := filepath.Join(root, "fleet.json")
		manifestJSON := `{
  "version": "1",
  "name": "payments-fleet",
  "policy": "nsa-hybrid-2026",
  "base_branch": "main",
  "repos": [
    {
      "id": "alpha-edge",
      "path": "./repos/alpha",
      "priority": 10,
      "tags": [" Edge ", "tier-1", "edge"],
      "policy": "quantum-leap-2027",
      "wave": 2,
      "targets": ["nginx/"]
    },
    {
      "path": "repos/beta-svc",
      "priority": 1,
      "tags": ["backend"]
    }
  ]
}`
		if err := os.WriteFile(manifestPath, []byte(manifestJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		m, err := fleet.LoadManifest(manifestPath)
		if err != nil {
			t.Fatalf("LoadManifest: %v", err)
		}
		if m.Version != fleet.ManifestVersion || m.Name != "payments-fleet" || len(m.Repos) != 2 {
			t.Fatalf("unexpected manifest: %+v", m)
		}
		if m.Repos[0].Path != repoAlpha || m.Repos[1].Path != repoBeta {
			t.Fatalf("relative paths not resolved: got %q, %q", m.Repos[0].Path, m.Repos[1].Path)
		}
		if m.Repos[1].ID != "beta-svc" {
			t.Fatalf("expected implicit ID beta-svc, got %q", m.Repos[1].ID)
		}
		if len(m.Repos[0].Tags) != 2 || m.Repos[0].Tags[0] != "edge" || m.Repos[0].Tags[1] != "tier-1" {
			t.Fatalf("expected normalized deduplicated tags [edge tier-1], got %v", m.Repos[0].Tags)
		}

		// Resolve all targets + verify per-repo policy override preserved.
		name, polName, targets, err := fleet.ResolveTargets(fleet.Options{ManifestPath: manifestPath})
		if err != nil {
			t.Fatalf("ResolveTargets: %v", err)
		}
		if name != "payments-fleet" || polName != string(policy.ProfileNSAHybrid2026) || len(targets) != 2 {
			t.Fatalf("unexpected ResolveTargets output: name=%q pol=%q len=%d", name, polName, len(targets))
		}
		if targets[0].Policy != string(policy.ProfileQuantumLeap2027) || targets[1].Policy != string(policy.ProfileNSAHybrid2026) {
			t.Fatalf("unexpected per-repo policies: %+v", targets)
		}

		// --tags filter matches only matching repos.
		_, _, edgeOnly, err := fleet.ResolveTargets(fleet.Options{
			ManifestPath: manifestPath,
			Tags:         []string{"EDGE"},
		})
		if err != nil {
			t.Fatalf("ResolveTargets(tags=EDGE): %v", err)
		}
		if len(edgeOnly) != 1 || edgeOnly[0].ID != "alpha-edge" {
			t.Fatalf("expected only alpha-edge, got %+v", edgeOnly)
		}

		// Non-matching tag returns error.
		if _, _, _, err := fleet.ResolveTargets(fleet.Options{
			ManifestPath: manifestPath,
			Tags:         []string{"nonexistent-tag"},
		}); err == nil {
			t.Fatal("expected error when no repos match tag filter")
		}
	})

	t.Run("repos_dir_discovery_and_explicit_repos_dedup", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		reposDir := filepath.Join(root, "estate")
		svcB := initGitRepo(t, filepath.Join(reposDir, "svc-b"), map[string]string{"README.md": "b\n"})
		svcA := initGitRepo(t, filepath.Join(reposDir, "svc-a"), map[string]string{"README.md": "a\n"})
		// Dot-prefixed git repo and plain non-git dir and regular file must all be skipped.
		initGitRepo(t, filepath.Join(reposDir, ".hidden-repo"), map[string]string{"README.md": "hidden\n"})
		if err := os.MkdirAll(filepath.Join(reposDir, "not-a-repo"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(reposDir, "README.txt"), []byte("ignore\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		extraRepo := initGitRepo(t, filepath.Join(root, "standalone", "svc-c"), map[string]string{"README.md": "c\n"})

		discovered, err := fleet.DiscoverReposDir(reposDir)
		if err != nil {
			t.Fatalf("DiscoverReposDir: %v", err)
		}
		if len(discovered) != 2 || discovered[0].ID != "svc-a" || discovered[1].ID != "svc-b" {
			t.Fatalf("expected sorted [svc-a svc-b], got %+v", discovered)
		}

		// Combine --repos-dir and --repos with an overlapping path (svc-a) -> deduplicated cleanly.
		fleetName, polName, targets, err := fleet.ResolveTargets(fleet.Options{
			ReposDir:  reposDir,
			RepoPaths: []string{svcA, extraRepo, "   "},
		})
		if err != nil {
			t.Fatalf("ResolveTargets combined: %v", err)
		}
		if fleetName != "latis-fleet" || polName != string(policy.ProfileNSAHybrid2026) {
			t.Fatalf("unexpected defaults: name=%q policy=%q", fleetName, polName)
		}
		if len(targets) != 3 || targets[0].Path != svcA || targets[1].Path != svcB || targets[2].Path != extraRepo {
			t.Fatalf("unexpected resolved targets: %+v", targets)
		}

		// Two distinct directories with identical basename trigger duplicate repo ID error.
		dupC := initGitRepo(t, filepath.Join(root, "other", "svc-c"), map[string]string{"README.md": "dup\n"})
		if _, _, _, dupErr := fleet.ResolveTargets(fleet.Options{
			RepoPaths: []string{extraRepo, dupC},
		}); dupErr == nil {
			t.Fatal("expected duplicate repository id error across distinct paths with same basename")
		}
	})

	t.Run("boundary_rejections", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		validRepo := initGitRepo(t, filepath.Join(root, "ok-repo"), map[string]string{"README.md": "ok\n"})

		writeManifest := func(name, body string) string {
			p := filepath.Join(root, name)
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			return p
		}

		manifestCases := []struct {
			name string
			json string
		}{
			{"unsupported_version", fmt.Sprintf(`{"version":"99","repos":[{"id":"ok","path":%q}]}`, validRepo)},
			{"duplicate_ids", fmt.Sprintf(`{"version":"1","repos":[{"id":"dup","path":%q},{"id":"dup","path":%q}]}`, validRepo, validRepo)},
			{"traversal_id_parent", fmt.Sprintf(`{"version":"1","repos":[{"id":"../evil","path":%q}]}`, validRepo)},
			{"traversal_id_slash", fmt.Sprintf(`{"version":"1","repos":[{"id":"a/b","path":%q}]}`, validRepo)},
			{"invalid_manifest_policy", fmt.Sprintf(`{"version":"1","policy":"bogus-policy","repos":[{"id":"ok","path":%q}]}`, validRepo)},
			{"invalid_repo_policy", fmt.Sprintf(`{"version":"1","repos":[{"id":"ok","path":%q,"policy":"bogus-policy"}]}`, validRepo)},
			{"invalid_wave_4", fmt.Sprintf(`{"version":"1","repos":[{"id":"ok","path":%q,"wave":4}]}`, validRepo)},
			{"invalid_wave_negative", fmt.Sprintf(`{"version":"1","repos":[{"id":"ok","path":%q,"wave":-1}]}`, validRepo)},
			{"empty_path", `{"version":"1","repos":[{"id":"ok","path":"   "}]}`},
		}
		for _, tc := range manifestCases {
			t.Run(tc.name, func(t *testing.T) {
				p := writeManifest(tc.name+".json", tc.json)
				if _, err := fleet.LoadManifest(p); err == nil {
					t.Fatalf("LoadManifest(%s): expected error, got nil", tc.name)
				}
			})
		}

		// Directory passed as manifest path must fail (non-regular file).
		if _, err := fleet.LoadManifest(root); err == nil {
			t.Fatal("expected error when manifest path is a directory")
		}

		// Non-existent repo dir in manifest fails in ResolveTargets.
		missingManifest := writeManifest("missing-dir.json", `{"version":"1","repos":[{"id":"missing","path":"./does-not-exist"}]}`)
		if _, _, _, err := fleet.ResolveTargets(fleet.Options{ManifestPath: missingManifest}); err == nil {
			t.Fatal("expected error for non-existent repo directory")
		}

		// Missing --repos-dir fails cleanly.
		if _, err := fleet.DiscoverReposDir(filepath.Join(root, "no-such-dir")); err == nil {
			t.Fatal("expected error for missing repos-dir")
		}

		// Empty inputs fail cleanly.
		if _, _, _, err := fleet.ResolveTargets(fleet.Options{}); err == nil {
			t.Fatal("expected error when no repos are specified")
		}
	})
}

func TestFleetInventoryDiscoverAndDuckDBRollup(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	stateDir := filepath.Join(root, "fleet-state")

	// Repo 1: Clean PQC-ready repository.
	cleanRepo := initGitRepo(t, filepath.Join(root, "clean-pqc"), map[string]string{
		"nginx/pqc.conf": "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
	})

	// Repo 2: Legacy nginx TLS 1.2 + discovered external TLS endpoint.
	edgeRepo := initGitRepo(t, filepath.Join(root, "edge-nginx"), map[string]string{
		"nginx/edge.conf": strings.Join([]string{
			"server {",
			"  listen 443 ssl;",
			"  server_name api.example.com;",
			"  ssl_protocols TLSv1.2;",
			"  ssl_ecdh_curve prime256v1;",
			"}",
			"",
		}, "\n"),
	})

	// Repo 3: Legacy Go TLS 1.2 + Dockerfile OpenSSL 3.0 pin.
	goRepo := initGitRepo(t, filepath.Join(root, "app-go-runtime"), map[string]string{
		"deploy/Dockerfile": "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n",
		"go.mod":            "module example.com/app\n\ngo 1.26\n",
		"cmd/server/main.go": strings.Join([]string{
			"package main",
			"",
			"import \"crypto/tls\"",
			"",
			"func tlsConfig() *tls.Config {",
			"\treturn &tls.Config{MinVersion: tls.VersionTLS12}",
			"}",
			"",
		}, "\n"),
	})

	var progress bytes.Buffer
	rep, err := fleet.Run(t.Context(), fleet.Options{
		FleetName:         "acme-estate",
		RepoPaths:         []string{cleanRepo, edgeRepo, goRepo},
		StateDir:          stateDir,
		DiscoverEndpoints: true,
		Version:           "0.2.0-test",
		Progress:          &progress,
		Now:               fixedClock(1),
	})
	if err != nil {
		t.Fatalf("fleet.Run: %v", err)
	}
	if rep.HasFailures() {
		t.Fatalf("expected no failures in inventory run, got summary=%+v", rep.Summary)
	}
	if rep.Summary.TotalRepos != 3 || rep.Summary.Completed != 3 {
		t.Fatalf("expected 3 completed repos, got %+v", rep.Summary)
	}
	if rep.Summary.EndpointsDiscovered < 1 {
		t.Fatalf("expected at least 1 discovered endpoint (api.example.com), got %d", rep.Summary.EndpointsDiscovered)
	}
	if rep.Summary.TotalFindings == 0 {
		t.Fatalf("expected active findings across legacy repos, got %+v", rep.Summary)
	}

	// Verify per-repo CBOMs and SARIFs exist and are valid JSON.
	for _, id := range []string{"clean-pqc", "edge-nginx", "app-go-runtime"} {
		rc := findRepoCheckpoint(t, rep.Repos, id)
		if rc.Scan == nil {
			t.Fatalf("repo %s missing ScanSummary", id)
		}
		cbomPath := filepath.Join(stateDir, "cboms", id+".cbom.json")
		cbomRaw, readErr := os.ReadFile(cbomPath)
		if readErr != nil {
			t.Fatalf("read CBOM %s: %v", cbomPath, readErr)
		}
		var cbomDoc struct {
			BOMFormat string `json:"bomFormat"`
		}
		if unmarshalErr := json.Unmarshal(cbomRaw, &cbomDoc); unmarshalErr != nil || cbomDoc.BOMFormat != "CycloneDX" {
			t.Fatalf("invalid CBOM %s: err=%v format=%q", cbomPath, unmarshalErr, cbomDoc.BOMFormat)
		}

		sarifPath := filepath.Join(stateDir, "sarif", id+".sarif")
		sarifRaw, sarifReadErr := os.ReadFile(sarifPath)
		if sarifReadErr != nil {
			t.Fatalf("read SARIF %s: %v", sarifPath, sarifReadErr)
		}
		var sarifDoc map[string]any
		if unmarshalErr := json.Unmarshal(sarifRaw, &sarifDoc); unmarshalErr != nil {
			t.Fatalf("invalid SARIF %s: %v", sarifPath, unmarshalErr)
		}
	}

	cleanRC := findRepoCheckpoint(t, rep.Repos, "clean-pqc")
	if cleanRC.Scan.ActiveFindings != 0 || cleanRC.PlanSteps != 0 {
		t.Fatalf("expected clean-pqc to have 0 findings and 0 plan steps, got scan=%+v steps=%d", cleanRC.Scan, cleanRC.PlanSteps)
	}
	edgeRC := findRepoCheckpoint(t, rep.Repos, "edge-nginx")
	if edgeRC.Probe == nil || edgeRC.Probe.EndpointsDiscovered < 1 {
		t.Fatalf("expected edge-nginx discovered endpoints >= 1, got %+v", edgeRC.Probe)
	}
	goRC := findRepoCheckpoint(t, rep.Repos, "app-go-runtime")
	if goRC.PlanSteps < 2 || goRC.WaveCounts[1] < 1 || goRC.WaveCounts[2] < 1 {
		t.Fatalf("expected app-go-runtime to plan Wave 1 and Wave 2 steps, got steps=%d waves=%v", goRC.PlanSteps, goRC.WaveCounts)
	}

	// Verify DuckDB estate rollup artifacts and summary.
	if rep.Rollup == nil || rep.Rollup.Summary == nil {
		t.Fatalf("expected non-nil estate rollup, got %+v", rep.Rollup)
	}
	if rep.Rollup.Summary.TotalRepos != 3 {
		t.Fatalf("rep.Rollup.Summary.TotalRepos = %d, want 3", rep.Rollup.Summary.TotalRepos)
	}
	if rep.Rollup.Summary.TotalAssets == 0 || len(rep.Rollup.CBOMFiles) != 3 {
		t.Fatalf("unexpected rollup totals: assets=%d cboms=%v", rep.Rollup.Summary.TotalAssets, rep.Rollup.CBOMFiles)
	}
	ndjsonBytes, err := os.ReadFile(filepath.Join(stateDir, "estate-assets.ndjson"))
	if err != nil || len(bytes.TrimSpace(ndjsonBytes)) == 0 {
		t.Fatalf("expected non-empty estate-assets.ndjson: err=%v len=%d", err, len(ndjsonBytes))
	}
	sqlBytes, err := os.ReadFile(filepath.Join(stateDir, "estate.sql"))
	if err != nil || !strings.Contains(string(sqlBytes), "estate-assets.ndjson") {
		t.Fatalf("expected DuckDB estate.sql referencing estate-assets.ndjson: err=%v content=%s", err, string(sqlBytes))
	}
	summaryBytes, err := os.ReadFile(filepath.Join(stateDir, "estate-summary.json"))
	if err != nil {
		t.Fatalf("read estate-summary.json: %v", err)
	}
	var diskSummary struct {
		TotalRepos  int `json:"total_repos"`
		TotalAssets int `json:"total_assets"`
	}
	if unmarshalErr := json.Unmarshal(summaryBytes, &diskSummary); unmarshalErr != nil {
		t.Fatalf("parse estate-summary.json: %v", unmarshalErr)
	}
	if diskSummary.TotalRepos != 3 || diskSummary.TotalAssets != rep.Rollup.Summary.TotalAssets {
		t.Fatalf("disk estate-summary.json mismatch: disk=%+v report=%+v", diskSummary, rep.Rollup.Summary)
	}

	// Status(stateDir) must match Run summary and rollup.
	statusRep, err := fleet.Status(stateDir)
	if err != nil {
		t.Fatalf("fleet.Status: %v", err)
	}
	if statusRep.FleetName != rep.FleetName ||
		statusRep.Summary.TotalRepos != rep.Summary.TotalRepos ||
		statusRep.Summary.Completed != rep.Summary.Completed ||
		statusRep.Summary.TotalFindings != rep.Summary.TotalFindings ||
		statusRep.Summary.EndpointsDiscovered != rep.Summary.EndpointsDiscovered ||
		statusRep.Rollup == nil || statusRep.Rollup.Summary == nil ||
		statusRep.Rollup.Summary.TotalRepos != 3 {
		t.Fatalf("Status mismatch vs Run:\nstatus=%+v\nrun=%+v", statusRep.Summary, rep.Summary)
	}

	// RenderMarkdown and RenderPRsMarkdown output assertions.
	md := fleet.RenderMarkdown(rep)
	for _, want := range []string{
		"# Latis Fleet Report (inventory)",
		"acme-estate",
		"DuckDB estate SQL",
		"estate.sql",
		"`clean-pqc`",
		"`edge-nginx`",
		"`app-go-runtime`",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("RenderMarkdown missing %q:\n%s", want, md)
		}
	}
	if emptyPRMD := fleet.RenderPRsMarkdown(nil); !strings.Contains(emptyPRMD, "No tracked branches or pull requests.") {
		t.Fatalf("unexpected empty RenderPRsMarkdown: %q", emptyPRMD)
	}
	prMD := fleet.RenderPRsMarkdown([]fleet.TrackedPR{
		{
			Key:        "edge-nginx/w2-tls-proxy",
			RepoID:     "edge-nginx",
			StepID:     "w2-tls-proxy",
			Wave:       2,
			Branch:     "pqc/w2-tls-proxy",
			BaseBranch: "main",
			CommitSHA:  "0123456789abcdef",
			Status:     fleet.PRStatusLocalBranch,
		},
		{
			Key:        "app-go-runtime/w1-runtime-floors",
			RepoID:     "app-go-runtime",
			StepID:     "w1-runtime-floors",
			Wave:       1,
			Branch:     "pqc/w1-runtime-floors",
			BaseBranch: "main",
			PRURL:      "https://github.com/example/fleet/pull/42",
			Status:     fleet.PRStatusOpened,
		},
	})
	for _, want := range []string{
		"| Repo | Wave | Step | Branch -> Base | Status | PR / Commit |",
		"`app-go-runtime`",
		"https://github.com/example/fleet/pull/42",
		"`01234567`",
	} {
		if !strings.Contains(prMD, want) {
			t.Fatalf("RenderPRsMarkdown missing %q:\n%s", want, prMD)
		}
	}
	if strings.Index(prMD, "`app-go-runtime`") > strings.Index(prMD, "`edge-nginx`") {
		t.Fatalf("expected RenderPRsMarkdown sorted by RepoID:\n%s", prMD)
	}
}

func TestFleetWaveBudgetDeferralAndResumableCheckpoints(t *testing.T) {
	t.Parallel()
	t.Run("priority_wave_step_budget_resume_and_head_invalidation", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")

		repoA := initGitRepo(t, filepath.Join(root, "repo-a"), map[string]string{
			"deploy/Dockerfile": "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n",
			"nginx/site.conf":   "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		repoB := initGitRepo(t, filepath.Join(root, "repo-b"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		repoC := initGitRepo(t, filepath.Join(root, "repo-c"), map[string]string{
			"etc/ssh/sshd_config": strings.Join([]string{
				"KexAlgorithms curve25519-sha256",
				"HostKeyAlgorithms ecdsa-sha2-nistp384",
				"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384",
				"",
			}, "\n"),
		})

		manifestPath := filepath.Join(root, "fleet.json")
		manifest := fleet.Manifest{
			Version:    fleet.ManifestVersion,
			Name:       "wave-budget-fleet",
			Policy:     string(policy.ProfileNSAHybrid2026),
			BaseBranch: "main",
			Repos: []fleet.RepoTarget{
				{ID: "repo-a", Path: repoA, Priority: 0},
				{ID: "repo-b", Path: repoB, Priority: 10},
				{ID: "repo-c", Path: repoC, Priority: 0},
			},
		}
		rawManifest, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if writeErr := os.WriteFile(manifestPath, rawManifest, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		var mu sync.Mutex
		calls := []string{}
		resetCalls := func() []string {
			mu.Lock()
			defer mu.Unlock()
			out := append([]string{}, calls...)
			calls = nil
			return out
		}

		runner := funcRunner{
			name: "fake-fleet-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mu.Lock()
				calls = append(calls, req.Step.ID)
				mu.Unlock()
				switch req.Step.ID {
				case "w1-runtime-floors":
					writeRepoFile(t, req.RepoRoot, "deploy/Dockerfile", "FROM alpine:3.22\nRUN apk add openssl=3.5.0-r0\n")
				case "w2-tls-proxy":
					writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				case "w2-ssh-kex":
					writeRepoFile(t, req.RepoRoot, "etc/ssh/sshd_config", strings.Join([]string{
						"KexAlgorithms mlkem768x25519-sha256",
						"HostKeyAlgorithms ecdsa-sha2-nistp384",
						"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384",
						"",
					}, "\n"))
				default:
					return migrate.AgentResponse{}, fmt.Errorf("unexpected step %q", req.Step.ID)
				}
				return migrate.AgentResponse{Output: "fixed " + req.Step.ID}, nil
			},
		}

		// Pass 1: MaxSteps=1 -> Priority=10 repo-b executes first and completes; repo-a and repo-c are budget-deferred.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Migrate:      true,
			Budget:       fleet.Budget{MaxSteps: 1},
			MaxRetries:   1,
			Runner:       runner,
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("Pass 1 fleet.Run: %v", err)
		}
		if rep1.HasFailures() {
			t.Fatalf("Pass 1 budget deferral must not be treated as failure: %+v", rep1.Summary)
		}
		if rep1.Usage.StepsExecuted != 1 || rep1.Usage.ReposMigrated != 1 || rep1.Usage.ReposDeferred != 2 {
			t.Fatalf("Pass 1 unexpected budget usage: %+v", rep1.Usage)
		}
		if findRepoCheckpoint(t, rep1.Repos, "repo-b").Status != fleet.RepoCompleted {
			t.Fatalf("Pass 1 expected Priority=10 repo-b completed, got %+v", rep1.Repos)
		}
		if findRepoCheckpoint(t, rep1.Repos, "repo-a").Status != fleet.RepoBudgetDeferred ||
			findRepoCheckpoint(t, rep1.Repos, "repo-c").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("Pass 1 expected repo-a and repo-c budget_deferred, got %+v", rep1.Repos)
		}
		if gotCalls := resetCalls(); len(gotCalls) != 1 || gotCalls[0] != "w2-tls-proxy" {
			t.Fatalf("Pass 1 fixer calls = %v, want [w2-tls-proxy]", gotCalls)
		}

		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("Pass 1 LoadCheckpoint: %v", err)
		}
		if invErr := ckpt1.ValidateInvariants(); invErr != nil {
			t.Fatalf("Pass 1 ValidateInvariants: %v", invErr)
		}
		prB, ok := ckpt1.PRs[fleet.PRKey("repo-b", "w2-tls-proxy")]
		if !ok || prB.Status != fleet.PRStatusLocalBranch || prB.CommitSHA == "" || prB.VerifiedTreeSHA == "" {
			t.Fatalf("Pass 1 expected tracked local_branch PR for repo-b, got ok=%v pr=%+v", ok, prB)
		}

		// Pass 2: Resume with MaxWave=1, MaxSteps=2 -> repo-b skipped from cache, repo-a runs Wave 1 and defers Wave 2, repo-c defers Wave 2.
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       true,
			Migrate:      true,
			Budget:       fleet.Budget{MaxWave: 1, MaxSteps: 2},
			MaxRetries:   1,
			Runner:       runner,
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("Pass 2 fleet.Run: %v", err)
		}
		if rep2.HasFailures() || !rep2.Resumed {
			t.Fatalf("Pass 2 unexpected failure/resume state: resumed=%v summary=%+v", rep2.Resumed, rep2.Summary)
		}
		rcB2 := findRepoCheckpoint(t, rep2.Repos, "repo-b")
		if !rcB2.ResumedFromCache || rcB2.Status != fleet.RepoCompleted {
			t.Fatalf("Pass 2 expected repo-b ResumedFromCache=true, got %+v", rcB2)
		}
		rcA2 := findRepoCheckpoint(t, rep2.Repos, "repo-a")
		if rcA2.Status != fleet.RepoBudgetDeferred || rcA2.Migrate == nil || rcA2.Migrate.StepsVerified != 1 {
			t.Fatalf("Pass 2 expected repo-a Wave 1 verified and Wave 2 deferred, got %+v", rcA2)
		}
		if findRepoCheckpoint(t, rep2.Repos, "repo-c").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("Pass 2 expected repo-c deferred under MaxWave=1, got %+v", rep2.Repos)
		}
		if gotCalls := resetCalls(); len(gotCalls) != 1 || gotCalls[0] != "w1-runtime-floors" {
			t.Fatalf("Pass 2 expected ONLY repo-a w1-runtime-floors call (repo-b must not re-run), got %v", gotCalls)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("Pass 2 LoadCheckpoint: %v", err)
		}
		if invErr := ckpt2.ValidateInvariants(); invErr != nil {
			t.Fatalf("Pass 2 ValidateInvariants: %v", invErr)
		}
		if _, hasW1 := ckpt2.PRs[fleet.PRKey("repo-a", "w1-runtime-floors")]; !hasW1 {
			t.Fatalf("Pass 2 expected tracked PR for repo-a/w1-runtime-floors, got %+v", ckpt2.PRs)
		}

		// Pass 3: Resume with MaxWave=2 -> repo-b cached, repo-a skips already-verified Wave 1 and stacks Wave 2 on top, repo-c completes Wave 2.
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       true,
			Migrate:      true,
			Budget:       fleet.Budget{MaxWave: 2},
			MaxRetries:   1,
			Runner:       runner,
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("Pass 3 fleet.Run: %v", err)
		}
		if rep3.HasFailures() || rep3.Summary.Completed != 3 || rep3.Summary.BudgetDeferred != 0 {
			t.Fatalf("Pass 3 expected all 3 repos completed, got %+v", rep3.Summary)
		}
		if gotCalls := resetCalls(); len(gotCalls) != 2 {
			t.Fatalf("Pass 3 expected exactly 2 fixer calls (repo-a w2-tls-proxy + repo-c w2-ssh-kex, skipping repo-a w1 and repo-b), got %v", gotCalls)
		} else {
			for _, stepCalled := range gotCalls {
				if stepCalled == "w1-runtime-floors" {
					t.Fatalf("Pass 3 re-ran already-verified Wave 1 step: %v", gotCalls)
				}
			}
		}

		// Verify git stacking in repo-a: pqc/w2-tls-proxy parent commit MUST equal pqc/w1-runtime-floors.
		w1SHA := mustGit(t, repoA, "rev-parse", "pqc/w1-runtime-floors")
		w2ParentSHA := mustGit(t, repoA, "rev-parse", "pqc/w2-tls-proxy^")
		if w1SHA != w2ParentSHA {
			t.Fatalf("repo-a Wave 2 branch not stacked cleanly on Wave 1: w1=%s w2^=%s", w1SHA, w2ParentSHA)
		}
		if len(rep3.PRs) != 4 {
			t.Fatalf("Pass 3 expected 4 tracked PRs total, got %d (%+v)", len(rep3.PRs), rep3.PRs)
		}
		ckpt3, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("Pass 3 LoadCheckpoint: %v", err)
		}
		if invErr := ckpt3.ValidateInvariants(); invErr != nil {
			t.Fatalf("Pass 3 ValidateInvariants: %v", invErr)
		}

		// Pass 4: Advancing git HEAD on repo-b invalidates CanSkipRepo on --resume.
		oldHeadB := mustGit(t, repoB, "rev-parse", "HEAD")
		writeRepoFile(t, repoB, "README.md", "updated docs\n")
		mustGit(t, repoB, "add", "README.md")
		mustGit(t, repoB, "commit", "-m", "docs update")
		newHeadB := mustGit(t, repoB, "rev-parse", "HEAD")
		if newHeadB == oldHeadB {
			t.Fatal("expected repo-b HEAD to advance")
		}
		if ckpt3.Repos["repo-b"].ResumeKey == nil {
			t.Fatal("expected Pass 3 repo-b ResumeKey to be persisted")
		}
		baseKeyB := *ckpt3.Repos["repo-b"].ResumeKey
		movedKeyB := baseKeyB
		movedKeyB.HeadSHA = newHeadB
		movedKeyB.TreeSHA = mustGit(t, repoB, "rev-parse", "HEAD^{tree}")
		if ckpt3.CanSkipRepo("repo-b", stateDir, movedKeyB, true) {
			t.Fatal("CanSkipRepo must return false when git HEAD changed")
		}
		if !ckpt3.CanSkipRepo("repo-b", stateDir, baseKeyB, true) {
			t.Fatal("CanSkipRepo should return true for matching unchanged HEAD")
		}
		polChangedKeyB := baseKeyB
		polChangedKeyB.Policy = string(policy.ProfileQuantumLeap2027)
		if ckpt3.CanSkipRepo("repo-b", stateDir, polChangedKeyB, true) {
			t.Fatal("CanSkipRepo must return false when policy changed")
		}

		rep4, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       true,
			Migrate:      true,
			MaxRetries:   1,
			Runner:       runner,
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("Pass 4 fleet.Run: %v", err)
		}
		if findRepoCheckpoint(t, rep4.Repos, "repo-b").ResumedFromCache {
			t.Fatal("Pass 4 expected repo-b ResumedFromCache=false after HEAD change")
		}
		if findRepoCheckpoint(t, rep4.Repos, "repo-b").HeadSHA != newHeadB {
			t.Fatalf("Pass 4 expected repo-b HeadSHA updated to %s, got %s", newHeadB, findRepoCheckpoint(t, rep4.Repos, "repo-b").HeadSHA)
		}
		if !findRepoCheckpoint(t, rep4.Repos, "repo-a").ResumedFromCache || !findRepoCheckpoint(t, rep4.Repos, "repo-c").ResumedFromCache {
			t.Fatalf("Pass 4 expected unchanged repo-a and repo-c resumed from cache: %+v", rep4.Repos)
		}
		if gotCalls := resetCalls(); len(gotCalls) != 1 || gotCalls[0] != "w2-tls-proxy" {
			t.Fatalf("Pass 4 expected runner re-invoked for repo-b w2-tls-proxy after HEAD advance, got %v", gotCalls)
		}
	})

	t.Run("max_repos_deferral", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo1 := initGitRepo(t, filepath.Join(root, "svc-1"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		repo2 := initGitRepo(t, filepath.Join(root, "svc-2"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})

		runner := funcRunner{
			name: "nginx-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo1, repo2},
			StateDir:   stateDir,
			Migrate:    true,
			Budget:     fleet.Budget{MaxRepos: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		})
		if err != nil {
			t.Fatalf("fleet.Run(MaxRepos=1): %v", err)
		}
		if rep.HasFailures() {
			t.Fatalf("MaxRepos deferral must not fail run: %+v", rep.Summary)
		}
		if rep.Usage.ReposMigrated != 1 || rep.Usage.ReposDeferred != 1 || rep.Summary.Completed != 1 || rep.Summary.BudgetDeferred != 1 {
			t.Fatalf("unexpected MaxRepos summary/usage: summary=%+v usage=%+v", rep.Summary, rep.Usage)
		}
	})

	t.Run("max_open_prs_deferral_and_lowered_budget_on_resume", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		ghCounter, ghLog := installFakeGH(t, root)

		repo1 := initGitRepo(t, filepath.Join(root, "pr-repo-1"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		repo2 := initGitRepo(t, filepath.Join(root, "pr-repo-2"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		repo3 := initGitRepo(t, filepath.Join(root, "pr-repo-3"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})

		runner := funcRunner{
			name: "pr-nginx-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		// Pass 1: OpenPRs with MaxOpenPRs=2 across 2 repos -> both open PRs (CountOpenedPRs == 2).
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo1, repo2},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		})
		if err != nil {
			t.Fatalf("Pass 1 OpenPRs: %v", err)
		}
		if rep1.HasFailures() || rep1.Usage.PRsOpened != 2 || rep1.Summary.OpenedPRs != 2 {
			t.Fatalf("Pass 1 expected 2 opened PRs, got usage=%+v summary=%+v", rep1.Usage, rep1.Summary)
		}

		// Pass 2: Resume with 3rd repo AND lowered MaxOpenPRs=1 (below existing 2 tracked opened PRs).
		// Cumulative CountOpenedPRs()==2 >= MaxOpenPRs(1) MUST defer pr-repo-3 immediately without opening a 3rd PR!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo1, repo2, repo3},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		})
		if err != nil {
			t.Fatalf("Pass 2 lowered MaxOpenPRs resume: %v", err)
		}
		if rep2.HasFailures() {
			t.Fatalf("Pass 2 deferral must not fail run: %+v", rep2.Summary)
		}
		if rep2.Usage.PRsOpened != 0 || rep2.Summary.OpenedPRs != 2 || rep2.Summary.BudgetDeferred != 1 {
			t.Fatalf("Pass 2 expected 0 newly opened PRs and 1 deferred repo, got usage=%+v summary=%+v", rep2.Usage, rep2.Summary)
		}
		if findRepoCheckpoint(t, rep2.Repos, "pr-repo-3").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("expected pr-repo-3 deferred by lowered MaxOpenPRs, got %+v", findRepoCheckpoint(t, rep2.Repos, "pr-repo-3"))
		}

		ckpt, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("LoadCheckpoint after lowered MaxOpenPRs: %v", err)
		}
		if invErr := ckpt.ValidateInvariants(); invErr != nil {
			t.Fatalf("ValidateInvariants after lowered MaxOpenPRs: %v", invErr)
		}
		if ckpt.CountOpenedPRs() != 2 {
			t.Fatalf("CountOpenedPRs = %d, want 2", ckpt.CountOpenedPRs())
		}

		// Verify fake gh was invoked exactly twice total (never for deferred pr-repo-3).
		counterRaw, err := os.ReadFile(ghCounter)
		if err != nil {
			t.Fatalf("read gh-counter: %v", err)
		}
		if strings.TrimSpace(string(counterRaw)) != "2" {
			t.Fatalf("expected exactly 2 gh invocations, got counter=%q", strings.TrimSpace(string(counterRaw)))
		}
		ghLogRaw, err := os.ReadFile(ghLog)
		if err != nil {
			t.Fatalf("read gh.log: %v", err)
		}
		if got := strings.Count(string(ghLogRaw), "pr create --base main --head pqc/w2-tls-proxy"); got != 2 {
			t.Fatalf("expected 2 gh pr create entries in gh.log, got %d:\n%s", got, string(ghLogRaw))
		}
	})
}

func TestFleetCheckpointSymlinkConfinementAndInvariants(t *testing.T) {
	t.Parallel()
	t.Run("symlinked_state_dir_rejected", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		outsideDir := t.TempDir()
		realInWorkspace := filepath.Join(root, "real-state")
		if err := os.MkdirAll(realInWorkspace, 0o750); err != nil {
			t.Fatal(err)
		}
		repo := initGitRepo(t, filepath.Join(root, "repo"), map[string]string{
			"README.md": "hello\n",
		})

		ckpt := fleet.NewCheckpoint("sym-test", string(policy.ProfileNSAHybrid2026), "", fleet.Budget{}, time.Now())

		for _, tc := range []struct {
			name   string
			target string
		}{
			{"outside_dir_symlink", outsideDir},
			{"in_workspace_symlink", realInWorkspace},
		} {
			t.Run(tc.name, func(t *testing.T) {
				linkStateDir := filepath.Join(root, tc.name)
				if err := os.Symlink(tc.target, linkStateDir); err != nil {
					t.Fatalf("symlink %s: %v", linkStateDir, err)
				}
				if _, err := fleet.LoadCheckpoint(linkStateDir); err == nil {
					t.Fatalf("LoadCheckpoint(%s): expected symlink rejection", tc.name)
				}
				if err := ckpt.Save(linkStateDir); err == nil {
					t.Fatalf("Save(%s): expected symlink rejection", tc.name)
				}
				if _, err := fleet.Run(t.Context(), fleet.Options{
					RepoPaths: []string{repo},
					StateDir:  linkStateDir,
				}); err == nil {
					t.Fatalf("Run(%s): expected symlink rejection", tc.name)
				}
			})
		}
	})

	t.Run("symlinked_checkpoint_json_in_dir_and_outside_rejected", func(t *testing.T) {
		validCkpt := fleet.NewCheckpoint("sym-ckpt", string(policy.ProfileNSAHybrid2026), "", fleet.Budget{}, time.Now())

		// Case 1: In-dir symlink checkpoint.json -> other.json (strictly exercises root.Lstat + Mode().IsRegular()).
		inDirState := filepath.Join(t.TempDir(), "state")
		if err := validCkpt.Save(inDirState); err != nil {
			t.Fatalf("seed Save: %v", err)
		}
		origPath := filepath.Join(inDirState, "checkpoint.json")
		otherPath := filepath.Join(inDirState, "other.json")
		if err := os.Rename(origPath, otherPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("other.json", origPath); err != nil {
			t.Fatal(err)
		}
		if _, err := fleet.LoadCheckpoint(inDirState); err == nil {
			t.Fatal("LoadCheckpoint must reject in-dir symlink checkpoint.json -> other.json")
		}
		if err := validCkpt.Save(inDirState); err == nil {
			t.Fatal("Save must reject in-dir symlink checkpoint.json -> other.json")
		}

		// Case 2: Outside-dir symlink checkpoint.json -> outside/checkpoint.json.
		outsideDir := t.TempDir()
		if err := validCkpt.Save(outsideDir); err != nil {
			t.Fatalf("seed outside Save: %v", err)
		}
		outState := filepath.Join(t.TempDir(), "state-out")
		if err := os.MkdirAll(outState, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outsideDir, "checkpoint.json"), filepath.Join(outState, "checkpoint.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := fleet.LoadCheckpoint(outState); err == nil {
			t.Fatal("LoadCheckpoint must reject outside symlink checkpoint.json")
		}
		if err := validCkpt.Save(outState); err == nil {
			t.Fatal("Save must reject outside symlink checkpoint.json")
		}
	})

	t.Run("symlinked_cboms_subdir_rejected_by_run", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		repo := initGitRepo(t, filepath.Join(root, "repo"), map[string]string{
			"nginx/pqc.conf": "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
		})
		for _, tc := range []struct {
			name        string
			inStateLink bool
		}{
			{"cboms_symlink_outside", false},
			{"cboms_symlink_inside", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				stateDir := filepath.Join(root, "state-"+tc.name)
				if err := os.MkdirAll(stateDir, 0o750); err != nil {
					t.Fatal(err)
				}
				targetDir := t.TempDir()
				if tc.inStateLink {
					targetDir = filepath.Join(stateDir, "real-cboms")
					if err := os.MkdirAll(targetDir, 0o750); err != nil {
						t.Fatal(err)
					}
					targetDir = "real-cboms"
				}
				if err := os.Symlink(targetDir, filepath.Join(stateDir, "cboms")); err != nil {
					t.Fatal(err)
				}
				if _, err := fleet.Run(t.Context(), fleet.Options{
					RepoPaths: []string{repo},
					StateDir:  stateDir,
				}); err == nil {
					t.Fatalf("Run(%s): expected symlinked cboms subdir to be rejected", tc.name)
				}
			})
		}
	})

	t.Run("missing_checkpoint_returns_err_not_exist", func(t *testing.T) {
		missingDir := filepath.Join(t.TempDir(), "does-not-exist")
		if _, err := fleet.LoadCheckpoint(missingDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("LoadCheckpoint(missing dir) err = %v, want os.ErrNotExist", err)
		}
		emptyDir := t.TempDir()
		if _, err := fleet.LoadCheckpoint(emptyDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("LoadCheckpoint(empty dir) err = %v, want os.ErrNotExist", err)
		}
	})

	t.Run("validators_and_invariants_exhaustive", func(t *testing.T) {
		// RepoStatus.IsValid
		for _, st := range []fleet.RepoStatus{
			fleet.RepoPending, fleet.RepoCompleted, fleet.RepoBudgetDeferred, fleet.RepoPlateau, fleet.RepoFailed,
			fleet.RepoAwaitingRollout, fleet.RepoRuntimeVerified,
		} {
			if !st.IsValid() {
				t.Fatalf("expected valid RepoStatus %q", st)
			}
		}
		if fleet.RepoStatus("").IsValid() || fleet.RepoStatus("unknown").IsValid() {
			t.Fatal("expected invalid RepoStatus to return false")
		}

		// PRStatus.IsValid
		for _, st := range []fleet.PRStatus{
			fleet.PRStatusLocalBranch, fleet.PRStatusOpened, fleet.PRStatusMerged, fleet.PRStatusClosed,
		} {
			if !st.IsValid() {
				t.Fatalf("expected valid PRStatus %q", st)
			}
		}
		if fleet.PRStatus("").IsValid() || fleet.PRStatus("draft").IsValid() {
			t.Fatal("expected invalid PRStatus to return false")
		}

		// Budget.Validate
		if err := (fleet.Budget{MaxWave: 0, MaxRepos: 0, MaxSteps: 0, MaxOpenPRs: 0}).Validate(); err != nil {
			t.Fatalf("zero budget should be valid: %v", err)
		}
		if err := (fleet.Budget{MaxWave: 3, MaxRepos: 2, MaxSteps: 5, MaxOpenPRs: 1}).Validate(); err != nil {
			t.Fatalf("bounded budget should be valid: %v", err)
		}
		for _, bad := range []fleet.Budget{
			{MaxWave: -1},
			{MaxWave: 4},
			{MaxRepos: -1},
			{MaxSteps: -1},
			{MaxOpenPRs: -1},
		} {
			if err := bad.Validate(); err == nil {
				t.Fatalf("expected Budget %+v to fail validation", bad)
			}
		}

		// ValidateRepoID
		for _, good := range []string{"a", "svc-api_01.prod", "Repo_2.0"} {
			if err := fleet.ValidateRepoID(good); err != nil {
				t.Fatalf("ValidateRepoID(%q) unexpected error: %v", good, err)
			}
		}
		for _, bad := range []string{"", " ", " a", "a ", ".", "..", "a..b", "../evil", "a/b", `a\b`, "a\x00b"} {
			if err := fleet.ValidateRepoID(bad); err == nil {
				t.Fatalf("ValidateRepoID(%q) expected error, got nil", bad)
			}
		}

		// Checkpoint.ValidateInvariants negative cases.
		var nilCkpt *fleet.Checkpoint
		if err := nilCkpt.ValidateInvariants(); err == nil {
			t.Fatal("nil Checkpoint must fail ValidateInvariants")
		}

		baseCkpt := func() *fleet.Checkpoint {
			c := fleet.NewCheckpoint("inv", string(policy.ProfileNSAHybrid2026), "/tmp/state", fleet.Budget{MaxWave: 3, MaxRepos: 2, MaxSteps: 2, MaxOpenPRs: 2}, time.Now())
			c.Repos["svc-a"] = fleet.RepoCheckpoint{
				RepoID: "svc-a",
				Status: fleet.RepoCompleted,
				Scan:   &fleet.ScanSummary{FilesScanned: 2, ActiveFindings: 1, ErrorFindings: 1, AssetsCount: 1},
				Probe:  &fleet.ProbeSummary{EndpointsDiscovered: 1},
				Migrate: &fleet.MigrateSummary{
					StepsTotal:    1,
					StepsVerified: 1,
				},
			}
			c.PRs["svc-a/w2-tls-proxy"] = fleet.TrackedPR{
				Key:    "svc-a/w2-tls-proxy",
				RepoID: "svc-a",
				StepID: "w2-tls-proxy",
				Wave:   2,
				Status: fleet.PRStatusLocalBranch,
			}
			return c
		}
		if err := baseCkpt().ValidateInvariants(); err != nil {
			t.Fatalf("valid base checkpoint failed ValidateInvariants: %v", err)
		}

		mutations := []struct {
			name   string
			mutate func(*fleet.Checkpoint)
		}{
			{"bad_version", func(c *fleet.Checkpoint) { c.Version = "99" }},
			{"bad_budget", func(c *fleet.Checkpoint) { c.Budget.MaxWave = 4 }},
			{"neg_usage", func(c *fleet.Checkpoint) { c.Usage.StepsExecuted = -1 }},
			{"exceed_max_repos", func(c *fleet.Checkpoint) { c.Usage.ReposMigrated = 3 }},
			{"exceed_max_steps", func(c *fleet.Checkpoint) { c.Usage.StepsExecuted = 3 }},
			{"exceed_max_open_prs", func(c *fleet.Checkpoint) { c.Usage.PRsOpened = 3 }},
			{"bad_repo_key", func(c *fleet.Checkpoint) { c.Repos["../bad"] = fleet.RepoCheckpoint{Status: fleet.RepoPending} }},
			{"mismatched_repo_id", func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.RepoID = "svc-other"
				c.Repos["svc-a"] = rc
			}},
			{"bad_repo_status", func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.Status = "invalid"
				c.Repos["svc-a"] = rc
			}},
			{"neg_plan_steps", func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.PlanSteps = -1
				c.Repos["svc-a"] = rc
			}},
			{"error_exceeds_active", func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.Scan = &fleet.ScanSummary{ActiveFindings: 1, ErrorFindings: 2}
				c.Repos["svc-a"] = rc
			}},
			{"neg_scan_counter", func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.Scan = &fleet.ScanSummary{FilesScanned: -1}
				c.Repos["svc-a"] = rc
			}},
			{"neg_probe_counter", func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.Probe = &fleet.ProbeSummary{Unreachable: -1}
				c.Repos["svc-a"] = rc
			}},
			{"neg_migrate_counter", func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.Migrate = &fleet.MigrateSummary{StepsFailed: -1}
				c.Repos["svc-a"] = rc
			}},
			{"untrimmed_pr_key", func(c *fleet.Checkpoint) {
				c.PRs[" svc-a/w2-tls-proxy "] = c.PRs["svc-a/w2-tls-proxy"]
			}},
			{"mismatched_pr_map_key", func(c *fleet.Checkpoint) {
				c.PRs["wrong/w2-tls-proxy"] = c.PRs["svc-a/w2-tls-proxy"]
			}},
			{"mismatched_pr_entry_key", func(c *fleet.Checkpoint) {
				pr := c.PRs["svc-a/w2-tls-proxy"]
				pr.Key = "other/key"
				c.PRs["svc-a/w2-tls-proxy"] = pr
			}},
			{"invalid_pr_wave", func(c *fleet.Checkpoint) {
				pr := c.PRs["svc-a/w2-tls-proxy"]
				pr.Wave = 4
				c.PRs["svc-a/w2-tls-proxy"] = pr
			}},
			{"invalid_pr_status", func(c *fleet.Checkpoint) {
				pr := c.PRs["svc-a/w2-tls-proxy"]
				pr.Status = "bogus"
				c.PRs["svc-a/w2-tls-proxy"] = pr
			}},
			{"opened_without_url", func(c *fleet.Checkpoint) {
				pr := c.PRs["svc-a/w2-tls-proxy"]
				pr.Status = fleet.PRStatusOpened
				pr.PRURL = ""
				c.PRs["svc-a/w2-tls-proxy"] = pr
			}},
		}
		for _, tc := range mutations {
			t.Run("invariant_"+tc.name, func(t *testing.T) {
				c := baseCkpt()
				tc.mutate(c)
				if err := c.ValidateInvariants(); err == nil {
					t.Fatalf("mutation %s: expected ValidateInvariants error, got nil", tc.name)
				}
			})
		}
	})

	t.Run("list_prs_filtering", func(t *testing.T) {
		stateDir := filepath.Join(t.TempDir(), "state")
		ckpt := fleet.NewCheckpoint("pr-list", string(policy.ProfileNSAHybrid2026), stateDir, fleet.Budget{}, time.Now())
		entries := []fleet.TrackedPR{
			{RepoID: "repo-b", StepID: "w2-tls-proxy", Wave: 2, Branch: "pqc/w2-tls-proxy", BaseBranch: "main", Status: fleet.PRStatusLocalBranch},
			{RepoID: "repo-a", StepID: "w1-runtime-floors", Wave: 1, Branch: "pqc/w1-runtime-floors", BaseBranch: "main", PRURL: "https://github.com/ex/a/pull/1", Status: fleet.PRStatusOpened},
			{RepoID: "repo-a", StepID: "w2-tls-proxy", Wave: 2, Branch: "pqc/w2-tls-proxy", BaseBranch: "pqc/w1-runtime-floors", PRURL: "https://github.com/ex/a/pull/2", Status: fleet.PRStatusMerged},
			{RepoID: "repo-c", StepID: "w2-ssh-kex", Wave: 2, Branch: "pqc/w2-ssh-kex", BaseBranch: "main", Status: fleet.PRStatusClosed},
		}
		for _, e := range entries {
			if _, err := ckpt.UpsertPR(e); err != nil {
				t.Fatalf("UpsertPR(%+v): %v", e, err)
			}
		}
		if err := ckpt.Save(stateDir); err != nil {
			t.Fatalf("Save: %v", err)
		}

		allPRs, err := fleet.ListPRs(stateDir, "all")
		if err != nil || len(allPRs) != 4 {
			t.Fatalf("ListPRs(all): err=%v len=%d", err, len(allPRs))
		}
		if allPRs[0].RepoID != "repo-a" || allPRs[0].Wave != 1 || allPRs[3].RepoID != "repo-c" {
			t.Fatalf("ListPRs(all) not sorted deterministically: %+v", allPRs)
		}

		localPRs, err := fleet.ListPRs(stateDir, "local_branch")
		if err != nil || len(localPRs) != 1 || localPRs[0].RepoID != "repo-b" {
			t.Fatalf("ListPRs(local_branch): err=%v prs=%+v", err, localPRs)
		}
		openedPRs, err := fleet.ListPRs(stateDir, "opened")
		if err != nil || len(openedPRs) != 1 || openedPRs[0].StepID != "w1-runtime-floors" {
			t.Fatalf("ListPRs(opened): err=%v prs=%+v", err, openedPRs)
		}
		mergedPRs, err := fleet.ListPRs(stateDir, "merged")
		if err != nil || len(mergedPRs) != 1 || mergedPRs[0].StepID != "w2-tls-proxy" {
			t.Fatalf("ListPRs(merged): err=%v prs=%+v", err, mergedPRs)
		}
		closedPRs, err := fleet.ListPRs(stateDir, "closed")
		if err != nil || len(closedPRs) != 1 || closedPRs[0].RepoID != "repo-c" {
			t.Fatalf("ListPRs(closed): err=%v prs=%+v", err, closedPRs)
		}
		if _, err := fleet.ListPRs(stateDir, "bogus"); err == nil {
			t.Fatal("ListPRs(bogus): expected error, got nil")
		}
	})
}

func TestFleetFailureAndPlateauIsolation(t *testing.T) {
	t.Parallel()
	setupRepos := func(t *testing.T) (string, string, func(context.Context, migrate.AgentRequest) (migrate.AgentResponse, error), *[]string) {
		t.Helper()
		root := t.TempDir()
		brokenRepo := initGitRepo(t, filepath.Join(root, "alpha-broken"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		goodRepo := initGitRepo(t, filepath.Join(root, "beta-good"), map[string]string{
			"etc/ssh/sshd_config": strings.Join([]string{
				"KexAlgorithms curve25519-sha256",
				"HostKeyAlgorithms ecdsa-sha2-nistp384",
				"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384",
				"",
			}, "\n"),
		})
		manifestPath := filepath.Join(root, "fleet.json")
		m := fleet.Manifest{
			Version:    fleet.ManifestVersion,
			Name:       "isolation-fleet",
			BaseBranch: "main",
			Repos: []fleet.RepoTarget{
				{ID: "alpha-broken", Path: brokenRepo, Priority: 10},
				{ID: "beta-good", Path: goodRepo, Priority: 1},
			},
		}
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(manifestPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		var called []string
		fn := func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			called = append(called, req.Step.ID)
			switch req.Step.ID {
			case "w2-tls-proxy":
				// Stubborn fixer leaves legacy TLS 1.2 untouched -> triggers deterministic plateau.
				return migrate.AgentResponse{Output: "no-op"}, nil
			case "w2-ssh-kex":
				writeRepoFile(t, req.RepoRoot, "etc/ssh/sshd_config", strings.Join([]string{
					"KexAlgorithms mlkem768x25519-sha256",
					"HostKeyAlgorithms ecdsa-sha2-nistp384",
					"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384",
					"",
				}, "\n"))
				return migrate.AgentResponse{Output: "fixed ssh"}, nil
			default:
				return migrate.AgentResponse{}, fmt.Errorf("unexpected step %q", req.Step.ID)
			}
		}
		return manifestPath, filepath.Join(root, "state"), fn, &called
	}

	t.Run("isolates_plateau_and_completes_sibling", func(t *testing.T) {
		manifestPath, stateDir, fn, _ := setupRepos(t)
		rep, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Migrate:      true,
			FailFast:     false,
			MaxRetries:   1,
			Runner:       funcRunner{name: "partial-fixer", fn: fn},
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("fleet.Run: %v", err)
		}
		if !rep.HasFailures() {
			t.Fatalf("expected HasFailures()=true when one repo plateaus: %+v", rep.Summary)
		}
		if rep.Summary.Plateau != 1 || rep.Summary.Completed != 1 {
			t.Fatalf("expected 1 plateau and 1 completed, got %+v", rep.Summary)
		}
		alpha := findRepoCheckpoint(t, rep.Repos, "alpha-broken")
		beta := findRepoCheckpoint(t, rep.Repos, "beta-good")
		if alpha.Status != fleet.RepoPlateau || alpha.Migrate == nil || alpha.Migrate.StepsPlateau != 1 {
			t.Fatalf("expected alpha-broken RepoPlateau, got %+v", alpha)
		}
		if beta.Status != fleet.RepoCompleted || beta.Migrate == nil || beta.Migrate.StepsVerified != 1 {
			t.Fatalf("expected beta-good RepoCompleted, got %+v", beta)
		}
		if len(rep.PRs) != 1 || rep.PRs[0].RepoID != "beta-good" {
			t.Fatalf("expected only beta-good tracked PR, got %+v", rep.PRs)
		}
		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatalf("LoadCheckpoint: %v", loadErr)
		}
		if invErr := ckpt.ValidateInvariants(); invErr != nil {
			t.Fatalf("ValidateInvariants: %v", invErr)
		}
	})

	t.Run("fail_fast_stops_after_first_plateau", func(t *testing.T) {
		manifestPath, stateDir, fn, called := setupRepos(t)
		rep, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Migrate:      true,
			FailFast:     true,
			MaxRetries:   1,
			Runner:       funcRunner{name: "fail-fast-fixer", fn: fn},
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("fleet.Run(FailFast=true): %v", err)
		}
		if !rep.HasFailures() {
			t.Fatalf("expected HasFailures()=true, got %+v", rep.Summary)
		}
		if rep.Summary.Plateau != 1 || rep.Summary.Pending != 1 || rep.Summary.Completed != 0 {
			t.Fatalf("expected FailFast to leave beta-good pending, got %+v", rep.Summary)
		}
		if findRepoCheckpoint(t, rep.Repos, "beta-good").Status != fleet.RepoPending {
			t.Fatalf("expected beta-good still pending after FailFast, got %+v", rep.Repos)
		}
		for _, stepID := range *called {
			if stepID == "w2-ssh-kex" {
				t.Fatalf("FailFast must not invoke fixer on sibling beta-good: calls=%v", *called)
			}
		}
	})

	t.Run("stalled_high_priority_repo_does_not_starve_deferred_sibling_on_resume", func(t *testing.T) {
		manifestPath, stateDir, fn, _ := setupRepos(t)

		// Pass 1 (MaxSteps=1): alpha-plateau (Priority=10) runs first and plateaus; beta-good (Priority=1) is deferred.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Migrate:      true,
			Budget:       fleet.Budget{MaxSteps: 1},
			MaxRetries:   1,
			Runner:       funcRunner{name: "starve-fixer", fn: fn},
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("pass 1 fleet.Run: %v", err)
		}
		if findRepoCheckpoint(t, rep1.Repos, "alpha-broken").Status != fleet.RepoPlateau {
			t.Fatalf("pass 1 expected alpha-broken=plateau, got %+v", rep1.Repos)
		}
		if findRepoCheckpoint(t, rep1.Repos, "beta-good").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("pass 1 expected beta-good=budget_deferred, got %+v", rep1.Repos)
		}

		// Pass 2 (Resume=true, MaxSteps=1): unchanged alpha-plateau yields priority so healthy beta-good completes.
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       true,
			Migrate:      true,
			Budget:       fleet.Budget{MaxSteps: 1},
			MaxRetries:   1,
			Runner:       funcRunner{name: "starve-fixer", fn: fn},
			Now:          fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2 fleet.Run: %v", err)
		}
		if findRepoCheckpoint(t, rep2.Repos, "beta-good").Status != fleet.RepoCompleted {
			t.Fatalf("pass 2 expected healthy beta-good to complete without starvation, got %+v", rep2.Repos)
		}
	})

	t.Run("run_option_boundary_rejections", func(t *testing.T) {
		repo := initGitRepo(t, filepath.Join(t.TempDir(), "r"), map[string]string{"README.md": "ok\n"})
		cases := []struct {
			name string
			opts fleet.Options
		}{
			{"negative_retries", fleet.Options{RepoPaths: []string{repo}, MaxRetries: -1}},
			{"save_audit_with_migrate", fleet.Options{RepoPaths: []string{repo}, SaveAuditState: true, Migrate: true}},
			{"challenger_and_cmd", fleet.Options{RepoPaths: []string{repo}, Challenger: "agy", ChallengerCmd: "cat"}},
			{"challenger_model_alone", fleet.Options{RepoPaths: []string{repo}, ChallengerModel: "m1"}},
			{"invalid_budget_wave", fleet.Options{RepoPaths: []string{repo}, Budget: fleet.Budget{MaxWave: 4}}},
			{"negative_probe_timeout", fleet.Options{RepoPaths: []string{repo}, ProbeTimeout: -time.Second}},
			{"negative_probe_concurrency", fleet.Options{RepoPaths: []string{repo}, ProbeConcurrency: -1}},
			{"probe_live_without_discover", fleet.Options{RepoPaths: []string{repo}, DiscoverEndpoints: false, ProbeLive: true}},
			{"probe_insecure_without_live", fleet.Options{RepoPaths: []string{repo}, ProbeInsecure: true}},
			{"open_prs_without_migrate", fleet.Options{RepoPaths: []string{repo}, OpenPRs: true}},
			{"install_gate_without_migrate", fleet.Options{RepoPaths: []string{repo}, InstallGate: true}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := fleet.Run(t.Context(), tc.opts); err == nil {
					t.Fatalf("fleet.Run(%s): expected error, got nil", tc.name)
				}
			})
		}
	})
}

func TestFleetReviewHardeningRegressions(t *testing.T) {
	t.Parallel()
	t.Run("install_gate_open_prs_respects_max_open_prs_1_and_skips_reinstall_on_resume", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		ghCounter, ghLog := installFakeGH(t, root)

		repo := initGitRepo(t, filepath.Join(root, "gate-svc"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})

		var runnerCalls int
		runner := funcRunner{
			name: "gate-nginx-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				runnerCalls++
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		// Pass 1: MaxOpenPRs=1 with InstallGate+OpenPRs opens ONLY the gate PR (1 PR total) and defers the step PR.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Migrate:     true,
			OpenPRs:     true,
			InstallGate: true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(1),
		})
		if err != nil {
			t.Fatalf("Pass 1 InstallGate+OpenPRs: %v", err)
		}
		if rep1.HasFailures() {
			t.Fatalf("Pass 1 expected deferral without failure: %+v", rep1.Summary)
		}
		if rep1.Usage.PRsOpened != 1 || rep1.Summary.OpenedPRs != 1 || rep1.Summary.BudgetDeferred != 1 {
			t.Fatalf("Pass 1 expected 1 opened gate PR and 1 deferred repo, got usage=%+v summary=%+v", rep1.Usage, rep1.Summary)
		}
		if runnerCalls != 0 {
			t.Fatalf("Pass 1 expected 0 step runner calls (step PR deferred), got %d", runnerCalls)
		}
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("Pass 1 LoadCheckpoint: %v", err)
		}
		gatePR, ok := ckpt1.PRs[fleet.PRKey("gate-svc", "install-gate")]
		if !ok || gatePR.Status != fleet.PRStatusOpened || gatePR.Branch != "pqc/install-gate" || gatePR.PRURL == "" || gatePR.CommitSHA == "" {
			t.Fatalf("Pass 1 expected centrally tracked opened install-gate PR, got %+v", ckpt1.PRs)
		}
		if raw, readErr := os.ReadFile(ghCounter); readErr != nil || strings.TrimSpace(string(raw)) != "1" {
			t.Fatalf("Pass 1 expected exactly 1 gh pr create invocation, got raw=%q err=%v", strings.TrimSpace(string(raw)), readErr)
		}

		// Pass 2: Resume with MaxOpenPRs=2 skips reinstalling gate and opens only the deferred step PR.
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Migrate:     true,
			OpenPRs:     true,
			InstallGate: true,
			Budget:      fleet.Budget{MaxOpenPRs: 2},
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(2),
		})
		if err != nil {
			t.Fatalf("Pass 2 resume InstallGate+OpenPRs: %v", err)
		}
		if rep2.HasFailures() || rep2.Summary.Completed != 1 || rep2.Usage.PRsOpened != 1 || rep2.Summary.OpenedPRs != 2 {
			t.Fatalf("Pass 2 expected completed with 1 newly opened step PR (2 total), got usage=%+v summary=%+v", rep2.Usage, rep2.Summary)
		}
		if runnerCalls != 1 {
			t.Fatalf("Pass 2 expected exactly 1 step runner call, got %d", runnerCalls)
		}
		if raw, readErr := os.ReadFile(ghCounter); readErr != nil || strings.TrimSpace(string(raw)) != "2" {
			t.Fatalf("Pass 2 expected 2 total gh pr create invocations (no duplicate gate PR), got raw=%q err=%v", strings.TrimSpace(string(raw)), readErr)
		}
		if logRaw, readErr := os.ReadFile(ghLog); readErr != nil || strings.Count(string(logRaw), "--head pqc/install-gate") != 1 {
			t.Fatalf("expected pqc/install-gate PR created exactly once, log:\n%s", string(logRaw))
		}
	})

	t.Run("policy_change_closed_pr_and_drifted_branch_reinvoke_runner", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "policy-svc"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})

		var calls int
		runner := funcRunner{
			name: "policy-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				calls++
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		// Pass 1: Complete under nsa-hybrid-2026.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			PolicyName: string(policy.ProfileNSAHybrid2026),
			Migrate:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		})
		if err != nil || rep1.HasFailures() || calls != 1 {
			t.Fatalf("Pass 1 failed: err=%v summary=%+v calls=%d", err, rep1.Summary, calls)
		}

		// Pass 2: Policy change to quantum-leap-2027 MUST re-invoke runner (not skip via stale branch).
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			PolicyName: string(policy.ProfileQuantumLeap2027),
			Migrate:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(2),
		})
		if err != nil || rep2.HasFailures() || calls != 2 {
			t.Fatalf("Pass 2 expected runner re-invoked on policy change: err=%v calls=%d", err, calls)
		}

		// Pass 3: Marking tracked PR closed + resetting repo to pending MUST re-invoke runner.
		ckpt, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		rc := ckpt.Repos["policy-svc"]
		rc.Status = fleet.RepoBudgetDeferred
		ckpt.Repos["policy-svc"] = rc
		pr := ckpt.PRs[fleet.PRKey("policy-svc", "w2-tls-proxy")]
		pr.Status = fleet.PRStatusClosed
		ckpt.PRs[fleet.PRKey("policy-svc", "w2-tls-proxy")] = pr
		if saveErr := ckpt.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			PolicyName: string(policy.ProfileQuantumLeap2027),
			Migrate:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(3),
		})
		if err != nil || rep3.HasFailures() || calls != 3 {
			t.Fatalf("Pass 3 expected closed PR to re-invoke runner: err=%v calls=%d", err, calls)
		}

		// Pass 4: Tampered branch name ("main") or drifted CommitSHA MUST NOT skip step.
		ckpt, err = fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		rc = ckpt.Repos["policy-svc"]
		rc.Status = fleet.RepoBudgetDeferred
		ckpt.Repos["policy-svc"] = rc
		pr = ckpt.PRs[fleet.PRKey("policy-svc", "w2-tls-proxy")]
		pr.Branch = "main"
		pr.CommitSHA = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
		ckpt.PRs[fleet.PRKey("policy-svc", "w2-tls-proxy")] = pr
		if saveErr := ckpt.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}
		rep4, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			PolicyName: string(policy.ProfileQuantumLeap2027),
			Migrate:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(4),
		})
		if err != nil || rep4.HasFailures() || calls != 4 {
			t.Fatalf("Pass 4 expected tampered branch/drifted SHA to re-invoke runner: err=%v calls=%d", err, calls)
		}
	})

	t.Run("skipped_repo_step_fails_cleanly_and_stage1_target_filters_align", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "stacked-svc"), map[string]string{
			"deploy/Dockerfile": "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n",
			"nginx/site.conf":   "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		// Filter only basename "site.conf" (matching migrate.stepMatchesTargets basename globbing),
		// excluding Wave 1 so Wave 2's stacked prerequisite branch pqc/w1-runtime-floors is missing.
		manifestPath := filepath.Join(root, "fleet.json")
		raw, err := json.Marshal(fleet.Manifest{
			Version:    fleet.ManifestVersion,
			Name:       "skip-fail-fleet",
			BaseBranch: "main",
			Repos: []fleet.RepoTarget{
				{ID: "stacked-svc", Path: repo, Targets: []string{"site.conf"}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if writeErr := os.WriteFile(manifestPath, raw, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		rep, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Migrate:      true,
			MaxRetries:   1,
			Runner: funcRunner{
				name: "noop-fixer",
				fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
					return migrate.AgentResponse{Output: "should not run"}, nil
				},
			},
			Now: fixedClock(1),
		})
		if err != nil {
			t.Fatalf("fleet.Run: %v", err)
		}
		if !rep.HasFailures() {
			t.Fatalf("expected HasFailures()=true when repo step is skipped due to missing prerequisite branch: %+v", rep.Summary)
		}
		rc := findRepoCheckpoint(t, rep.Repos, "stacked-svc")
		if rc.PlanSteps != 1 {
			t.Fatalf("expected Stage 1 PlanSteps=1 (filtered by basename target), got %d", rc.PlanSteps)
		}
		if rc.Status != fleet.RepoFailed || rc.Migrate == nil || rc.Migrate.StepsSkipped != 1 || !strings.Contains(rc.Error, "skipped") {
			t.Fatalf("expected RepoFailed with skipped step reason, got %+v", rc)
		}
	})

	t.Run("three_repo_prior_stalled_preserves_failure_without_oscillation", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")

		alpha := initGitRepo(t, filepath.Join(root, "alpha-broken"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		beta := initGitRepo(t, filepath.Join(root, "beta-good"), map[string]string{
			"etc/ssh/sshd_config": "KexAlgorithms curve25519-sha256\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		})
		gamma := initGitRepo(t, filepath.Join(root, "gamma-good"), map[string]string{
			"etc/ssh/sshd_config": "KexAlgorithms curve25519-sha256\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		})

		manifestPath := filepath.Join(root, "fleet.json")
		raw, err := json.Marshal(fleet.Manifest{
			Version:    fleet.ManifestVersion,
			Name:       "three-repo-stalled",
			BaseBranch: "main",
			Repos: []fleet.RepoTarget{
				{ID: "alpha-broken", Path: alpha, Priority: 10},
				{ID: "beta-good", Path: beta, Priority: 1},
				{ID: "gamma-good", Path: gamma, Priority: 1},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if writeErr := os.WriteFile(manifestPath, raw, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		var alphaAttempts int
		runner := funcRunner{
			name: "three-repo-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				if req.Step.ID == "w2-tls-proxy" {
					alphaAttempts++
					return migrate.AgentResponse{Output: "plateau"}, nil
				}
				writeRepoFile(t, req.RepoRoot, "etc/ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
				return migrate.AgentResponse{Output: "fixed ssh"}, nil
			},
		}

		// Pass 1 (MaxSteps=1): alpha-broken runs and plateaus; beta-good and gamma-good deferred.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Migrate:      true,
			Budget:       fleet.Budget{MaxSteps: 1},
			MaxRetries:   0,
			Runner:       runner,
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("Pass 1: %v", err)
		}
		if !rep1.HasFailures() || findRepoCheckpoint(t, rep1.Repos, "alpha-broken").Status != fleet.RepoPlateau {
			t.Fatalf("Pass 1 expected alpha-broken plateau and HasFailures=true: %+v", rep1.Repos)
		}
		if alphaAttempts != 1 {
			t.Fatalf("Pass 1 expected alphaAttempts=1, got %d", alphaAttempts)
		}

		// Pass 2 (Resume, MaxSteps=1): beta-good completes; alpha-broken STAYS RepoPlateau (no false green!).
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       true,
			Migrate:      true,
			Budget:       fleet.Budget{MaxSteps: 1},
			MaxRetries:   0,
			Runner:       runner,
			Now:          fixedClock(2),
		})
		if err != nil {
			t.Fatalf("Pass 2: %v", err)
		}
		if !rep2.HasFailures() {
			t.Fatalf("Pass 2 must NOT return false-green HasFailures()=false while alpha-broken is still plateaued: %+v", rep2.Summary)
		}
		if findRepoCheckpoint(t, rep2.Repos, "beta-good").Status != fleet.RepoCompleted {
			t.Fatalf("Pass 2 expected beta-good completed: %+v", rep2.Repos)
		}
		if findRepoCheckpoint(t, rep2.Repos, "alpha-broken").Status != fleet.RepoPlateau {
			t.Fatalf("Pass 2 expected alpha-broken to stay RepoPlateau (not overwritten to budget_deferred): %+v", rep2.Repos)
		}
		if alphaAttempts != 1 {
			t.Fatalf("Pass 2 must not waste step budget re-running stalled alpha-broken: alphaAttempts=%d", alphaAttempts)
		}

		// Pass 3 (Resume, MaxSteps=1): gamma-good completes with ZERO oscillation back to alpha-broken!
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       true,
			Migrate:      true,
			Budget:       fleet.Budget{MaxSteps: 1},
			MaxRetries:   0,
			Runner:       runner,
			Now:          fixedClock(3),
		})
		if err != nil {
			t.Fatalf("Pass 3: %v", err)
		}
		if !rep3.HasFailures() {
			t.Fatalf("Pass 3 must keep HasFailures()=true while alpha-broken remains plateaued: %+v", rep3.Summary)
		}
		if findRepoCheckpoint(t, rep3.Repos, "gamma-good").Status != fleet.RepoCompleted {
			t.Fatalf("Pass 3 expected gamma-good completed without oscillation: %+v", rep3.Repos)
		}
		if findRepoCheckpoint(t, rep3.Repos, "alpha-broken").Status != fleet.RepoPlateau {
			t.Fatalf("Pass 3 expected alpha-broken still RepoPlateau: %+v", rep3.Repos)
		}
		if alphaAttempts != 1 {
			t.Fatalf("Pass 3 must not oscillate back to alpha-broken before gamma-good finishes: alphaAttempts=%d", alphaAttempts)
		}
	})

	t.Run("removed_repo_pruned_from_rollup_and_failures", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		badRepo := initGitRepo(t, filepath.Join(root, "bad-svc"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		goodRepo := initGitRepo(t, filepath.Join(root, "good-svc"), map[string]string{
			"nginx/pqc.conf": "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
		})

		manifestPath := filepath.Join(root, "fleet.json")
		writeManifest := func(repos []fleet.RepoTarget) {
			raw, mErr := json.Marshal(fleet.Manifest{
				Version:    fleet.ManifestVersion,
				Name:       "prune-fleet",
				BaseBranch: "main",
				Repos:      repos,
			})
			if mErr != nil {
				t.Fatal(mErr)
			}
			if wErr := os.WriteFile(manifestPath, raw, 0o600); wErr != nil {
				t.Fatal(wErr)
			}
		}

		// Pass 1: bad-svc plateaus (HasFailures=true), rollup covers 2 repos.
		writeManifest([]fleet.RepoTarget{
			{ID: "bad-svc", Path: badRepo},
			{ID: "good-svc", Path: goodRepo},
		})
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Migrate:      true,
			MaxRetries:   0,
			Runner: funcRunner{
				name: "stubborn",
				fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
					return migrate.AgentResponse{Output: "plateau"}, nil
				},
			},
			Now: fixedClock(1),
		})
		if err != nil {
			t.Fatalf("Pass 1: %v", err)
		}
		if !rep1.HasFailures() || rep1.Rollup == nil || rep1.Rollup.Summary.TotalRepos != 2 {
			t.Fatalf("Pass 1 expected HasFailures=true and 2 rollup repos, got hasFail=%v rollup=%+v", rep1.HasFailures(), rep1.Rollup)
		}

		// Pass 2: Remove bad-svc from manifest and --resume -> pruned from checkpoint, rollup, and HasFailures().
		writeManifest([]fleet.RepoTarget{
			{ID: "good-svc", Path: goodRepo},
		})
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       true,
			Now:          fixedClock(2),
		})
		if err != nil {
			t.Fatalf("Pass 2: %v", err)
		}
		if rep2.HasFailures() || len(rep2.Repos) != 1 || rep2.Rollup == nil || rep2.Rollup.Summary.TotalRepos != 1 {
			t.Fatalf("Pass 2 expected removed bad-svc pruned from report/rollup/failures: hasFail=%v repos=%+v rollup=%+v",
				rep2.HasFailures(), rep2.Repos, rep2.Rollup)
		}
	})

	t.Run("upsert_pr_non_downgrade_and_dry_run_resume_from_inventory", func(t *testing.T) {
		// 1. UpsertPR non-downgrade and metadata preservation.
		ckpt := fleet.NewCheckpoint("pr-non-downgrade", string(policy.ProfileNSAHybrid2026), "/tmp/s", fleet.Budget{}, time.Now())
		newly1, err := ckpt.UpsertPR(fleet.TrackedPR{
			RepoID:          "svc-a",
			RepoPath:        "/tmp/a",
			StepID:          "w2-tls-proxy",
			Wave:            2,
			Branch:          "pqc/w2-tls-proxy",
			BaseBranch:      "main",
			CommitSHA:       "1111111111111111111111111111111111111111",
			VerifiedTreeSHA: "2222222222222222222222222222222222222222",
			PRURL:           "https://github.com/ex/a/pull/7",
			Status:          fleet.PRStatusOpened,
		})
		if err != nil || !newly1 || ckpt.CountOpenedPRs() != 1 {
			t.Fatalf("initial UpsertPR(opened): newly=%v err=%v opened=%d", newly1, err, ckpt.CountOpenedPRs())
		}
		// Re-verify locally without --open-prs: MUST NOT downgrade opened -> local_branch or blank metadata.
		newly2, err := ckpt.UpsertPR(fleet.TrackedPR{
			RepoID: "svc-a",
			StepID: "w2-tls-proxy",
			Status: fleet.PRStatusLocalBranch,
		})
		if err != nil || newly2 || ckpt.CountOpenedPRs() != 1 {
			t.Fatalf("local_branch re-upsert must preserve opened: newly=%v err=%v opened=%d", newly2, err, ckpt.CountOpenedPRs())
		}
		got := ckpt.PRs[fleet.PRKey("svc-a", "w2-tls-proxy")]
		if got.Status != fleet.PRStatusOpened || got.PRURL == "" || got.CommitSHA == "" || got.VerifiedTreeSHA == "" || got.Branch == "" {
			t.Fatalf("expected opened status and metadata preserved, got %+v", got)
		}
		// Subsequent --open-prs re-upsert must NOT double-count.
		newly3, err := ckpt.UpsertPR(fleet.TrackedPR{
			RepoID: "svc-a",
			StepID: "w2-tls-proxy",
			PRURL:  "https://github.com/ex/a/pull/7",
			Status: fleet.PRStatusOpened,
		})
		if err != nil || newly3 || ckpt.CountOpenedPRs() != 1 {
			t.Fatalf("second opened upsert must not double-count: newly=%v err=%v opened=%d", newly3, err, ckpt.CountOpenedPRs())
		}

		// 2. Inventory-only run followed by --resume --migrate --dry-run must NOT skip repo!
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "inv-svc"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		if _, invErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Now:       fixedClock(1),
		}); invErr != nil {
			t.Fatalf("inventory Run: %v", invErr)
		}
		dryRep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Resume:    true,
			Migrate:   true,
			DryRun:    true,
			Now:       fixedClock(2),
		})
		if err != nil {
			t.Fatalf("resume migrate dry-run: %v", err)
		}
		rc := findRepoCheckpoint(t, dryRep.Repos, "inv-svc")
		if rc.ResumedFromCache || rc.Migrate == nil || !rc.Migrate.DryRun || rc.Migrate.StepsDryRun == 0 {
			t.Fatalf("expected --resume --migrate --dry-run to emit dry-run briefs instead of skipping inventory repo: %+v", rc)
		}
		statusRep, err := fleet.Status(stateDir)
		if err != nil {
			t.Fatalf("Status after dry-run: %v", err)
		}
		if !statusRep.MigrateEnabled || !statusRep.DryRun {
			t.Fatalf("expected Status to preserve MigrateEnabled=true DryRun=true, got %+v", statusRep)
		}
	})

	t.Run("symlinked_parent_dir_in_root_cbom_symlink_and_fifo_manifest_rejected", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		outside := t.TempDir()
		repo := initGitRepo(t, filepath.Join(root, "sec-svc"), map[string]string{
			"nginx/pqc.conf": "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
		})

		// 1. Symlinked parent directory (root/sym-parent/state) rejected before creation.
		symParent := filepath.Join(root, "sym-parent")
		if err := os.Symlink(outside, symParent); err != nil {
			t.Fatal(err)
		}
		nestedState := filepath.Join(symParent, "state")
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  nestedState,
		}); err == nil {
			t.Fatal("expected fleet.Run to reject stateDir inside symlinked parent")
		}
		if _, statErr := os.Stat(filepath.Join(outside, "state")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("symlinked parent must not have created outside/state (err=%v)", statErr)
		}

		// 2. Replacing cboms/ with an in-root symlink before --resume rollup must be rejected.
		stateDir := filepath.Join(root, "good-state")
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Now:       fixedClock(1),
		}); err != nil {
			t.Fatalf("initial clean Run: %v", err)
		}
		if err := os.Rename(filepath.Join(stateDir, "cboms"), filepath.Join(stateDir, "real-cboms")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("real-cboms", filepath.Join(stateDir, "cboms")); err != nil {
			t.Fatal(err)
		}
		ckpt, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("LoadCheckpoint: %v", err)
		}
		if ckpt.Repos["sec-svc"].ResumeKey == nil {
			t.Fatal("expected sec-svc ResumeKey to be persisted")
		}
		secKey := *ckpt.Repos["sec-svc"].ResumeKey
		secKey.HeadSHA = mustGit(t, repo, "rev-parse", "HEAD")
		if ckpt.CanSkipRepo("sec-svc", stateDir, secKey, false) {
			t.Fatal("CanSkipRepo must return false when cboms/ is an in-root symlink")
		}
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Resume:    true,
			Now:       fixedClock(2),
		}); err == nil {
			t.Fatal("expected resumed Run to reject in-root cboms symlink")
		}

		// 3. FIFO manifest rejected immediately without hanging.
		if mkfifoPath, lookErr := exec.LookPath("mkfifo"); lookErr == nil {
			fifoPath := filepath.Join(root, "manifest.fifo")
			if out, mkErr := exec.CommandContext(t.Context(), mkfifoPath, fifoPath).CombinedOutput(); mkErr != nil {
				t.Fatalf("mkfifo failed: %v (%s)", mkErr, string(out))
			}
			if _, loadErr := fleet.LoadManifest(fifoPath); loadErr == nil {
				t.Fatal("LoadManifest must reject FIFO without blocking")
			}
		}

		// 4. Artifact path, branch, wave_counts, and probe sum invariants.
		badPathCkpt := fleet.NewCheckpoint("bad", string(policy.ProfileNSAHybrid2026), stateDir, fleet.Budget{}, time.Now())
		badPathCkpt.Repos["svc"] = fleet.RepoCheckpoint{
			RepoID: "svc",
			Status: fleet.RepoCompleted,
			Scan:   &fleet.ScanSummary{CBOMPath: "C:cboms/svc.cbom.json"},
		}
		if err := badPathCkpt.ValidateInvariants(); err == nil {
			t.Fatal("expected Windows drive prefix in CBOMPath to fail ValidateInvariants")
		}
		badBranchCkpt := fleet.NewCheckpoint("bad", string(policy.ProfileNSAHybrid2026), stateDir, fleet.Budget{}, time.Now())
		badBranchCkpt.PRs["svc/s1"] = fleet.TrackedPR{
			Key:    "svc/s1",
			RepoID: "svc",
			StepID: "s1",
			Branch: "-invalid",
			Status: fleet.PRStatusLocalBranch,
		}
		if err := badBranchCkpt.ValidateInvariants(); err == nil {
			t.Fatal("expected leading-dash branch name to fail ValidateInvariants")
		}
		if _, err := badBranchCkpt.UpsertPR(fleet.TrackedPR{
			RepoID: "svc",
			StepID: "s2",
			Wave:   4,
			Status: fleet.PRStatusLocalBranch,
		}); err == nil {
			t.Fatal("UpsertPR must reject out-of-range wave")
		}
	})

	t.Run("resume_adding_install_gate_open_prs_or_base_change_does_not_skip", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		ghCounter, _ := installFakeGH(t, root)

		repo := initGitRepo(t, filepath.Join(root, "upgrade-svc"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		// Create a sibling base branch pointing at the exact same HEAD commit.
		mustGit(t, repo, "branch", "release", "main")

		var calls int
		runner := funcRunner{
			name: "upgrade-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				calls++
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		// Pass 1: --migrate without --install-gate or --open-prs -> completes with local_branch.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			BaseBranch: "main",
			Migrate:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		})
		if err != nil || rep1.HasFailures() || rep1.Summary.Completed != 1 || calls != 1 {
			t.Fatalf("Pass 1 failed: err=%v summary=%+v calls=%d", err, rep1.Summary, calls)
		}

		// Pass 2: --resume --migrate --install-gate MUST NOT skip; installs pqc/install-gate without re-running step fixer.
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			BaseBranch:  "main",
			Resume:      true,
			Migrate:     true,
			InstallGate: true,
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(2),
		})
		if err != nil || rep2.HasFailures() || rep2.Summary.Completed != 1 {
			t.Fatalf("Pass 2 (--install-gate on resume) failed: err=%v summary=%+v", err, rep2.Summary)
		}
		if findRepoCheckpoint(t, rep2.Repos, "upgrade-svc").ResumedFromCache {
			t.Fatal("Pass 2 must not skip repo when --install-gate was added")
		}
		if calls != 1 {
			t.Fatalf("Pass 2 should skip already-verified step while installing gate; calls=%d want 1", calls)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if _, hasGate := ckpt2.PRs[fleet.PRKey("upgrade-svc", "install-gate")]; !hasGate {
			t.Fatalf("Pass 2 expected install-gate tracked in checkpoint, got %+v", ckpt2.PRs)
		}

		// Pass 3: --resume --migrate --install-gate --open-prs MUST NOT skip; opens both gate and step PRs.
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			BaseBranch:  "main",
			Resume:      true,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(3),
		})
		if err != nil || rep3.HasFailures() || rep3.Summary.OpenedPRs != 2 {
			t.Fatalf("Pass 3 (--open-prs on resume) expected 2 opened PRs: err=%v summary=%+v", err, rep3.Summary)
		}
		if raw, rErr := os.ReadFile(ghCounter); rErr != nil || strings.TrimSpace(string(raw)) != "2" {
			t.Fatalf("Pass 3 expected 2 gh pr create calls, got raw=%q err=%v", strings.TrimSpace(string(raw)), rErr)
		}

		// Pass 4: --resume with same flags skips cleanly from cache (0 new gh calls, 0 new runner calls).
		callsBeforePass4 := calls
		rep4, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			BaseBranch:  "main",
			Resume:      true,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			MaxRetries:  1,
			Runner:      runner,
			Now:         fixedClock(4),
		})
		if err != nil || !findRepoCheckpoint(t, rep4.Repos, "upgrade-svc").ResumedFromCache || calls != callsBeforePass4 {
			t.Fatalf("Pass 4 expected cache hit after gate+PRs opened: err=%v calls=%d/%d repos=%+v", err, calls, callsBeforePass4, rep4.Repos)
		}

		// Pass 5: Changing --base to "release" (same HEAD SHA) MUST NOT skip from cache.
		rep5, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			BaseBranch: "release",
			Resume:     true,
			Migrate:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(5),
		})
		if err != nil || rep5.HasFailures() {
			t.Fatalf("Pass 5 (--base change) failed: err=%v summary=%+v", err, rep5.Summary)
		}
		if findRepoCheckpoint(t, rep5.Repos, "upgrade-svc").ResumedFromCache || calls <= callsBeforePass4 {
			t.Fatalf("Pass 5 expected --base change to invalidate cache and re-run fixer: calls=%d/%d repos=%+v", calls, callsBeforePass4, rep5.Repos)
		}
	})

	t.Run("prior_stalled_preserves_plateau_when_install_gate_exhausts_max_open_prs", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		_, _ = installFakeGH(t, root)

		repo := initGitRepo(t, filepath.Join(root, "stalled-gate-svc"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		stubborn := funcRunner{
			name: "stubborn-fixer",
			fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
				return migrate.AgentResponse{Output: "plateau"}, nil
			},
		}

		// Pass 1: Repo plateaus without --install-gate.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Migrate:    true,
			MaxRetries: 0,
			Runner:     stubborn,
			Now:        fixedClock(1),
		})
		if err != nil || !rep1.HasFailures() || findRepoCheckpoint(t, rep1.Repos, "stalled-gate-svc").Status != fleet.RepoPlateau {
			t.Fatalf("Pass 1 expected RepoPlateau: err=%v repos=%+v", err, rep1.Repos)
		}

		// Pass 2: Resume with --install-gate --open-prs --max-open-prs 1.
		// Gate opens PR #1, then the stalled step is immediately deferred by MaxOpenPRs (0 steps retried).
		// Repo MUST retain RepoPlateau + StalledHeadSHA and HasFailures()==true (no false green!).
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  0,
			Runner:      stubborn,
			Now:         fixedClock(2),
		})
		if err != nil {
			t.Fatalf("Pass 2: %v", err)
		}
		if !rep2.HasFailures() {
			t.Fatalf("Pass 2 must NOT return false-green when gate PR exhausted budget before stalled step ran: %+v", rep2.Summary)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "stalled-gate-svc")
		if rc2.Status != fleet.RepoPlateau || rc2.StalledHeadSHA == "" {
			t.Fatalf("Pass 2 expected RepoPlateau and StalledHeadSHA preserved, got %+v", rc2)
		}
	})

	t.Run("blank_and_comma_only_targets_behave_as_unfiltered", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo := initGitRepo(t, filepath.Join(root, "blank-targets-svc"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		manifestPath := filepath.Join(root, "fleet.json")
		raw, err := json.Marshal(fleet.Manifest{
			Version:    fleet.ManifestVersion,
			Name:       "blank-targets-fleet",
			BaseBranch: "main",
			Repos: []fleet.RepoTarget{
				{ID: "blank-targets-svc", Path: repo, Targets: []string{"", " , "}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if writeErr := os.WriteFile(manifestPath, raw, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		rep, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("fleet.Run: %v", err)
		}
		if rc := findRepoCheckpoint(t, rep.Repos, "blank-targets-svc"); rc.PlanSteps != 1 {
			t.Fatalf("expected blank/comma-only Targets to match migrate unfiltered (PlanSteps=1), got %+v", rc)
		}
	})
}
