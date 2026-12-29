package migrate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/gitutil"
)

func TestReadGitBoundedRegularBlobRejectsSubdirectory(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := gitutil.Command(t.Context(), repo, args...)
		cmd.Env = append(cmd.Env, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@latis.invalid")
	runGit("config", "commit.gpgsign", "false")

	if err := os.MkdirAll(filepath.Join(repo, "services", "a", "policies"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "policies"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "policies", "x.rego"), []byte("package root\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "services", "a", "policies", "x.rego"), []byte("package sub\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-qm", "init")

	subDir := filepath.Join(repo, "services", "a")
	if _, _, err := readGitBoundedRegularBlob(t.Context(), subDir, "HEAD", "policies/x.rego", 1024); err == nil || !strings.Contains(err.Error(), "subdirectory") {
		t.Fatalf("readGitBoundedRegularBlob(subdir) error = %v, want subdirectory rejection", err)
	}
	data, present, err := readGitBoundedRegularBlob(t.Context(), repo, "HEAD", "policies/x.rego", 1024)
	if err != nil || !present || string(data) != "package root\n" {
		t.Fatalf("readGitBoundedRegularBlob(root) = (%q, %v, %v), want (\"package root\\n\", true, nil)", string(data), present, err)
	}
}
