package migrate_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	testFixtureRoot string

	baseGitOnce sync.Once
	baseGitDir  string
	baseGitErr  error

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

const (
	vulnHardeningSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
	fixedHardeningSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`
	vulnHardeningNginx = `http {
  server {
    listen 443 ssl;
    server_name api.example.com;
    location / {
      proxy_pass http://backend;
    }
  }
}
`
	fixedHardeningNginx = `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    server_name api.example.com;
    location / {
      limit_req zone=api burst=20 nodelay;
      proxy_pass http://backend;
    }
  }
}
`
)

func defaultPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	return pol
}

func hardeningPolicy(t *testing.T, pack model.PackID) policy.Policy {
	t.Helper()
	pol := defaultPolicy(t)
	pol.Pack = pack
	return pol
}
