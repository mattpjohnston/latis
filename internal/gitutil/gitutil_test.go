package gitutil_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestShortSHA(t *testing.T) {
	if got := gitutil.ShortSHA("0123456789abcdef0123456789"); got != "0123456789ab" {
		t.Fatalf("ShortSHA long = %q, want 0123456789ab", got)
	}
	if got := gitutil.ShortSHA("main"); got != "main" {
		t.Fatalf("ShortSHA short = %q, want main", got)
	}
	if got := gitutil.ShortSHA(""); got != "" {
		t.Fatalf("ShortSHA empty = %q, want empty", got)
	}
}

func TestCommandDisablesHooksAndReplaceObjects(t *testing.T) {
	cmd := gitutil.Command(t.Context(), "/tmp/repo", "status")
	if !slices.Contains(cmd.Args, "--no-replace-objects") {
		t.Fatalf("missing --no-replace-objects in %v", cmd.Args)
	}
	if !slices.Contains(cmd.Args, "core.hooksPath=/dev/null") {
		t.Fatalf("missing core.hooksPath=/dev/null in %v", cmd.Args)
	}
	if !slices.Contains(cmd.Env, "GIT_NO_REPLACE_OBJECTS=1") {
		t.Fatalf("missing GIT_NO_REPLACE_OBJECTS=1 in env")
	}
}

func TestShowFileAndSSHTreePreservesRawSymlinkTarget(t *testing.T) {
	repo := t.TempDir()
	mustGit := func(args ...string) string {
		t.Helper()
		cmd := gitutil.Command(t.Context(), repo, args...)
		cmd.Env = append(cmd.Env, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	mustGit("init", "-b", "main")
	mustGit("config", "user.name", "Test")
	mustGit("config", "user.email", "test@latis.invalid")
	mustGit("config", "commit.gpgsign", "false")

	sshDir := filepath.Join(repo, "ssh", "sshd_config.d")
	if err := os.MkdirAll(sshDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "ssh", "sshd_config"), []byte("Include sshd_config.d/*.conf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "target .conf "), []byte("KexAlgorithms mlkem768x25519-sha256\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rawTarget := "target .conf "
	if err := os.Symlink(rawTarget, filepath.Join(sshDir, "link.conf")); err != nil {
		t.Fatal(err)
	}
	mustGit("add", ".")
	mustGit("commit", "-m", "init")

	data, ok := gitutil.ShowFile(t.Context(), repo, "HEAD", "ssh/sshd_config")
	if !ok || string(data) != "Include sshd_config.d/*.conf\n" {
		t.Fatalf("ShowFile = (%q, %v)", string(data), ok)
	}
	if _, ok := gitutil.ShowFile(t.Context(), repo, "HEAD", "missing.conf"); ok {
		t.Fatal("expected ShowFile to return false for missing path")
	}

	var tree scanner.SSHFileTree = gitutil.NewSSHTree(t.Context(), repo, "HEAD")
	paths, err := tree.ListPaths()
	if err != nil {
		t.Fatalf("ListPaths: %v", err)
	}
	wantPaths := []string{"ssh/sshd_config", "ssh/sshd_config.d/link.conf", "ssh/sshd_config.d/target .conf "}
	if !slices.Equal(paths, wantPaths) {
		t.Fatalf("ListPaths = %q, want %q", paths, wantPaths)
	}

	_, isLink, target, err := tree.ReadEntry("ssh/sshd_config.d/link.conf")
	if err != nil || !isLink || target != rawTarget {
		t.Fatalf("ReadEntry(symlink) = (isLink=%v, target=%q, err=%v), want (true, %q, nil)", isLink, target, err, rawTarget)
	}

	gotBytes, isLink, _, err := tree.ReadEntry("ssh/sshd_config")
	if err != nil || isLink || string(gotBytes) != "Include sshd_config.d/*.conf\n" {
		t.Fatalf("ReadEntry(regular) = (%q, %v, %v)", string(gotBytes), isLink, err)
	}
}
