package migrate_test

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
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
	"unicode/utf16"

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
	testFixtureRoot string
	ghHooksDir      string
	ghHookCounter   atomic.Uint64

	baseGitOnce sync.Once
	baseGitDir  string
	baseGitErr  error

	bareGitOnce sync.Once
	bareGitDir  string
	bareGitErr  error

	committedCacheMu sync.Mutex
	committedCache   = map[string]*committedFixture{}
)

type committedFixture struct {
	once sync.Once
	dir  string
	err  error
}

func TestMain(m *testing.M) {
	root, err := os.MkdirTemp("", "latis-migrate-fixtures-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mktemp migrate fixtures: %v\n", err)
		os.Exit(1)
	}
	testFixtureRoot = root

	// Install a process-wide gh dispatcher shim once before any tests run so per-test
	// installFakeGH hooks never mutate process-global PATH and stay t.Parallel()-safe.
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
	ghHooksDir = hooksDir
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

func runGitNoT(repo string, args ...string) error {
	cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", repo}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git %v: %w\n%s", args, err, string(out))
	}
	return nil
}

func ensureBaseGitSkeleton() (string, error) {
	baseGitOnce.Do(func() {
		dir := filepath.Join(testFixtureRoot, "base-skeleton")
		if err := os.MkdirAll(dir, 0o750); err != nil {
			baseGitErr = err
			return
		}
		for _, args := range [][]string{
			{"init", "-b", "main"},
			{"config", "user.name", "Latis Test"},
			{"config", "user.email", "test@latis.invalid"},
			{"config", "commit.gpgsign", "false"},
			{"config", "maintenance.auto", "false"},
			{"config", "gc.auto", "0"},
		} {
			if err := runGitNoT(dir, args...); err != nil {
				baseGitErr = err
				return
			}
		}
		baseGitDir = dir
	})
	return baseGitDir, baseGitErr
}

func ensureBareGitSkeleton() (string, error) {
	bareGitOnce.Do(func() {
		dir := filepath.Join(testFixtureRoot, "bare-skeleton")
		if err := os.MkdirAll(dir, 0o750); err != nil {
			bareGitErr = err
			return
		}
		if err := runGitNoT(dir, "init", "--bare"); err != nil {
			bareGitErr = err
			return
		}
		bareGitDir = dir
	})
	return bareGitDir, bareGitErr
}

func copyDirTree(src, dst string) error {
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

func filesFixtureKey(files map[string]string) string {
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

func ensureCommittedFixture(files map[string]string) (string, error) {
	key := filesFixtureKey(files)
	committedCacheMu.Lock()
	entry := committedCache[key]
	if entry == nil {
		entry = &committedFixture{}
		committedCache[key] = entry
	}
	committedCacheMu.Unlock()

	entry.once.Do(func() {
		skel, err := ensureBaseGitSkeleton()
		if err != nil {
			entry.err = err
			return
		}
		dir := filepath.Join(testFixtureRoot, "repo-"+key)
		if err := copyDirTree(skel, dir); err != nil {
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
		if err := runGitNoT(dir, "add", "."); err != nil {
			entry.err = err
			return
		}
		if err := runGitNoT(dir, "commit", "-m", "initial commit"); err != nil {
			entry.err = err
			return
		}
		entry.dir = dir
	})
	return entry.dir, entry.err
}

func initGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	src, err := ensureCommittedFixture(files)
	if err != nil {
		t.Fatalf("build cached git fixture: %v", err)
	}
	if err := copyDirTree(src, repo); err != nil {
		t.Fatalf("copy cached git fixture: %v", err)
	}
	return repo
}

func initBareOrigin(t *testing.T, bareOrigin, repo string) {
	t.Helper()
	skel, err := ensureBareGitSkeleton()
	if err != nil {
		t.Fatalf("build cached bare origin skeleton: %v", err)
	}
	if err := copyDirTree(skel, bareOrigin); err != nil {
		t.Fatalf("copy bare origin skeleton: %v", err)
	}
	mustGit(t, repo, "remote", "add", "origin", bareOrigin)
	mustGit(t, repo, "push", "-q", "-u", "origin", "main")
}

func installFakeGH(t *testing.T, repo string) string {
	t.Helper()
	ghLog := filepath.Join(t.TempDir(), "gh.log")
	escapedLog := strings.ReplaceAll(ghLog, "'", "'\\''")
	script := fmt.Sprintf("#!/bin/sh\necho \"$*\" >> '%s'\necho 'https://github.com/example/repo/pull/101'\n", escapedLog)
	installFakeGHScript(t, repo, script)
	return ghLog
}

func installFakeGHScript(t *testing.T, repo, script string) {
	t.Helper()
	realRoot, err := filepath.EvalSymlinks(repo)
	if err != nil {
		realRoot, err = filepath.Abs(repo)
		if err != nil {
			t.Fatalf("resolve repo root for fake gh: %v", err)
		}
	}
	id := ghHookCounter.Add(1)
	hookScript := filepath.Join(ghHooksDir, fmt.Sprintf("%d.sh", id))
	rootTmp := filepath.Join(ghHooksDir, fmt.Sprintf("%d.root.tmp", id))
	rootFile := filepath.Join(ghHooksDir, fmt.Sprintf("%d.root", id))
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

func encodeUTF16LEWithBOM(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 2+len(units)*2)
	out[0], out[1] = 0xFF, 0xFE
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[2+i*2:4+i*2], u)
	}
	return out
}
