package migrate

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/testutil"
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

func TestReadGitBoundedRegularBlobDropsRawLSTreeStderr(t *testing.T) {
	repo := t.TempDir()
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.name", "Test"},
		{"config", "user.email", "test@latis.invalid"},
		{"config", "commit.gpgsign", "false"},
	} {
		cmd := gitutil.Command(t.Context(), repo, args...)
		cmd.Env = append(cmd.Env, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	script := "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = \"ls-tree\" ] && { printf 'X-API-Key: demoTree123\\nfatal: Not a valid object name missingref\\n' >&2; exit 128; }; done\nexec '" + strings.ReplaceAll(gitBin, "'", "'\\''") + "' \"$@\"\n"
	if writeErr := testutil.WriteExecutableFile(filepath.Join(binDir, "git"), []byte(script), 0o700); writeErr != nil {
		t.Fatal(writeErr)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	_, _, err = readGitBoundedRegularBlob(t.Context(), repo, "missingref", ".latis/required.json", 1024)
	if err == nil || strings.Contains(err.Error(), "demoTree123") || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("readGitBoundedRegularBlob(missingref) err = %v, want 'not found' without raw stderr", err)
	}
}
