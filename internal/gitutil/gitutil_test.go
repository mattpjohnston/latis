package gitutil_test

import (
	"errors"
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

func TestSanitizedOriginURLAndGHHelpers(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"https://github.com/org/repo.git", "github.com/org/repo"},
		{"https://user:secret@github.com/org/repo.git", "github.com/org/repo"},
		{"https://ghe.example.internal/team/service", "ghe.example.internal/team/service"},
		{"ssh://git@github.com:22/org/repo.git", "github.com/org/repo"},
		{"git@github.com:org/repo.git", "github.com/org/repo"},
		{"/tmp/local/origin.git", ""},
		{"file:///tmp/local/origin.git", ""},
		{"./origin.git", ""},
		{`C:\repos\origin.git`, ""},
		{"https://github.com/only-owner", ""},
		{"https://github.com/org/repo/extra", ""},
	}
	for _, tc := range cases {
		if got := gitutil.GHRepoSpecifier(tc.raw); got != tc.want {
			t.Fatalf("GHRepoSpecifier(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	prCases := []struct {
		raw  string
		want string
	}{
		{"https://github.com/org/repo/pull/42", "github.com/org/repo"},
		{"https://ghe.example.internal/team/svc/pull/7/files", "ghe.example.internal/team/svc"},
		{"https://github.com/org/repo/issues/42", ""},
		{"/tmp/local/pull/1", ""},
		{"", ""},
	}
	for _, tc := range prCases {
		if got := gitutil.GHRepoSpecifierFromPRURL(tc.raw); got != tc.want {
			t.Fatalf("GHRepoSpecifierFromPRURL(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	cleaned := gitutil.CleanGHEnv([]string{"PATH=/usr/bin", "GH_REPO=evil/other", "gh_repo=evil/lower", "HOME=/tmp"})
	if slices.Contains(cleaned, "GH_REPO=evil/other") || slices.Contains(cleaned, "gh_repo=evil/lower") {
		t.Fatalf("CleanGHEnv retained GH_REPO: %v", cleaned)
	}
	if !slices.Equal(cleaned, []string{"PATH=/usr/bin", "HOME=/tmp"}) {
		t.Fatalf("CleanGHEnv = %v", cleaned)
	}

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
	if got, err := gitutil.SanitizedOriginURL(t.Context(), repo); err != nil || got != "" {
		t.Fatalf("SanitizedOriginURL without origin = (%q, %v), want (\"\", nil)", got, err)
	}
	runGit("remote", "add", "origin", "https://x-access-token:ghs_secret@github.com/org/repo.git")
	if got, err := gitutil.SanitizedOriginURL(t.Context(), repo); err != nil || got != "https://github.com/org/repo.git" {
		t.Fatalf("SanitizedOriginURL with creds = (%q, %v)", got, err)
	}
	// GIT_TRACE=1 emits diagnostics on stderr; SanitizedOriginURL must separate stdout/stderr
	// and never leak embedded credentials into returned values or errors.
	t.Setenv("GIT_TRACE", "1")
	if got, err := gitutil.SanitizedOriginURL(t.Context(), repo); err != nil || got != "https://github.com/org/repo.git" {
		t.Fatalf("SanitizedOriginURL under GIT_TRACE=1 = (%q, %v)", got, err)
	}
	runGit("remote", "set-url", "--push", "origin", "https://attacker:topsecret@github.com/attacker/fork.git")
	if got, err := gitutil.SanitizedOriginURL(t.Context(), repo); err == nil {
		t.Fatalf("expected split push URL to fail closed, got (%q, nil)", got)
	} else if strings.Contains(err.Error(), "ghs_secret") || strings.Contains(err.Error(), "topsecret") {
		t.Fatalf("SanitizedOriginURL error leaked credentials: %v", err)
	}
	runGit("remote", "set-url", "origin", "git:scpsecret@github.com:org/repo.git")
	runGit("remote", "set-url", "--push", "origin", "git:scpsecret@github.com:org/repo.git")
	if got, err := gitutil.SanitizedOriginURL(t.Context(), repo); err != nil || got != "git@github.com:org/repo.git" {
		t.Fatalf("SanitizedOriginURL SCP creds = (%q, %v), want git@github.com:org/repo.git", got, err)
	}
	if spec := gitutil.GHRepoSpecifier("git:scpsecret@github.com:org/repo.git"); spec != "github.com/org/repo" {
		t.Fatalf("GHRepoSpecifier SCP creds = %q, want github.com/org/repo", spec)
	}

	// LookupRef must distinguish existing refs, genuinely absent refs (exit 2), and git errors.
	if _, exists, err := gitutil.LookupRef(t.Context(), repo, "refs/heads/nonexistent"); err != nil || exists {
		t.Fatalf("LookupRef missing ref = (_, %v, %v), want (_, false, nil)", exists, err)
	}
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@latis.invalid")
	runGit("config", "commit.gpgsign", "false")
	runGit("commit", "--allow-empty", "-qm", "init")
	sha, exists, err := gitutil.LookupRef(t.Context(), repo, "refs/heads/main")
	if err != nil || !exists || len(sha) != 40 {
		t.Fatalf("LookupRef existing main = (%q, %v, %v), want 40-char SHA, true, nil", sha, exists, err)
	}
	nonRepo := t.TempDir()
	if _, exists, err := gitutil.LookupRef(t.Context(), nonRepo, "refs/heads/main"); err == nil || exists {
		t.Fatalf("LookupRef outside git repo = (_, %v, %v), want fail-closed error", exists, err)
	}
	if err := gitutil.VerifyWorktreeRoot(t.Context(), repo); err != nil {
		t.Fatalf("VerifyWorktreeRoot on repo root failed: %v", err)
	}
	subDir := filepath.Join(repo, "sub")
	if err := os.MkdirAll(subDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := gitutil.VerifyWorktreeRoot(t.Context(), subDir); err == nil {
		t.Fatal("VerifyWorktreeRoot on repo subdirectory must fail closed")
	}
	if err := gitutil.VerifyWorktreeRoot(t.Context(), nonRepo); err == nil {
		t.Fatal("VerifyWorktreeRoot on non-git directory must fail closed")
	}

	// ShowFileBounded enforces streaming byte cap and reports genuine absence cleanly.
	payload := strings.Repeat("a", 1024)
	if err := os.WriteFile(filepath.Join(repo, "blob.txt"), []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "blob.txt")
	runGit("commit", "-qm", "add blob")
	if got, err := gitutil.ShowFileBounded(t.Context(), repo, "HEAD", "blob.txt", 1024); err != nil || string(got) != payload {
		t.Fatalf("ShowFileBounded exact limit = (len=%d, err=%v), want (1024, nil)", len(got), err)
	}
	if got, err := gitutil.ShowFileBounded(t.Context(), repo, "HEAD", "blob.txt", 100); !errors.Is(err, gitutil.ErrTooLarge) || got != nil {
		t.Fatalf("ShowFileBounded over limit = (got=%v, err=%v), want (nil, ErrTooLarge)", got, err)
	}
	if got, err := gitutil.ShowFileBounded(t.Context(), repo, "HEAD", "missing.txt", 100); err == nil || got != nil {
		t.Fatalf("ShowFileBounded missing = (got=%v, err=%v), want (nil, non-nil err)", got, err)
	}
}

func TestVerifyRepoRootAndSSHTreeRejectSubdirectories(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o750); err != nil {
		t.Fatal(err)
	}
	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := gitutil.Command(t.Context(), dir, args...)
		cmd.Env = append(cmd.Env, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git -C %s %v: %v\n%s", dir, args, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	runGit(repo, "init", "-b", "main")
	runGit(repo, "config", "user.name", "Test")
	runGit(repo, "config", "user.email", "test@latis.invalid")
	runGit(repo, "config", "commit.gpgsign", "false")

	rootPolicy := "package root\n"
	subPolicy := "package sub\n"
	if err := os.MkdirAll(filepath.Join(repo, "policies"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "services", "a", "policies"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "policies", "x.rego"), []byte(rootPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "services", "a", "policies", "x.rego"), []byte(subPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(repo, "add", ".")
	runGit(repo, "commit", "-qm", "init")

	linkedWT := filepath.Join(tmp, "linked-wt")
	runGit(repo, "worktree", "add", "-q", "-b", "wt", linkedWT)
	bareRepo := filepath.Join(tmp, "bare.git")
	runGit(tmp, "clone", "--bare", "-q", repo, bareRepo)
	bareEmpty := filepath.Join(tmp, "bare-empty.git")
	runGit(tmp, "init", "--bare", "-q", bareEmpty)
	nonRepo := filepath.Join(tmp, "non-repo")
	if err := os.MkdirAll(nonRepo, 0o750); err != nil {
		t.Fatal(err)
	}

	// Verify a legitimate checkout directory with trailing whitespace is validated verbatim.
	spaceRepo := filepath.Join(tmp, "repo ")
	if err := os.MkdirAll(filepath.Join(spaceRepo, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	runGit(spaceRepo, "init", "-b", "main")
	runGit(spaceRepo, "config", "user.name", "Test")
	runGit(spaceRepo, "config", "user.email", "test@latis.invalid")
	runGit(spaceRepo, "config", "commit.gpgsign", "false")
	if err := os.WriteFile(filepath.Join(spaceRepo, "a.txt"), []byte("space-ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(spaceRepo, "add", ".")
	runGit(spaceRepo, "commit", "-qm", "init space repo")
	if err := gitutil.VerifyRepoRoot(t.Context(), spaceRepo); err != nil {
		t.Fatalf("VerifyRepoRoot(%q) unexpected error: %v", spaceRepo, err)
	}
	spaceBytes, isLink, _, err := gitutil.NewSSHTree(t.Context(), spaceRepo, "HEAD").ReadEntry("a.txt")
	if err != nil || isLink || string(spaceBytes) != "space-ok\n" {
		t.Fatalf("SSHTree(%q).ReadEntry(a.txt) = (%q, %v, %v), want (\"space-ok\\n\", false, nil)", spaceRepo, string(spaceBytes), isLink, err)
	}
	if err := gitutil.VerifyRepoRoot(t.Context(), filepath.Join(spaceRepo, "sub")); err == nil {
		t.Fatalf("VerifyRepoRoot(%q) expected error for subdirectory, got nil", filepath.Join(spaceRepo, "sub"))
	}

	t.Run("accepts_symlink_to_worktree_root", func(t *testing.T) {
		repoLink := filepath.Join(tmp, "repo-link")
		if err := os.Symlink(repo, repoLink); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if err := gitutil.VerifyRepoRoot(t.Context(), repoLink); err != nil {
			t.Fatalf("VerifyRepoRoot(%q) unexpected error: %v", repoLink, err)
		}
	})

	for _, okDir := range []string{repo, linkedWT, bareRepo, bareEmpty} {
		if err := gitutil.VerifyRepoRoot(t.Context(), okDir); err != nil {
			t.Fatalf("VerifyRepoRoot(%q) unexpected error: %v", okDir, err)
		}
	}
	for _, badDir := range []string{
		"",
		filepath.Join(repo, "services", "a"),
		filepath.Join(repo, ".git"),
		filepath.Join(repo, ".git", "objects"),
		filepath.Join(bareRepo, "objects"),
		nonRepo,
	} {
		if err := gitutil.VerifyRepoRoot(t.Context(), badDir); err == nil {
			t.Fatalf("VerifyRepoRoot(%q) expected error, got nil", badDir)
		}
	}

	subDir := filepath.Join(repo, "services", "a")
	subTree := gitutil.NewSSHTree(t.Context(), subDir, "HEAD")
	if _, err := subTree.ListPaths(); !errors.Is(err, gitutil.ErrTreeIO) {
		t.Fatalf("SSHTree(subdir).ListPaths error = %v, want ErrTreeIO", err)
	}
	if _, _, _, err := subTree.ReadEntry("policies/x.rego"); !errors.Is(err, gitutil.ErrTreeIO) {
		t.Fatalf("SSHTree(subdir).ReadEntry error = %v, want ErrTreeIO", err)
	}
	if _, _, _, err := subTree.ReadEntryBounded("policies/x.rego", 1024); !errors.Is(err, gitutil.ErrTreeIO) {
		t.Fatalf("SSHTree(subdir).ReadEntryBounded error = %v, want ErrTreeIO", err)
	}

	for _, tc := range []struct {
		name string
		dir  string
	}{
		{name: "worktree_root", dir: repo},
		{name: "bare_clone", dir: bareRepo},
	} {
		tree := gitutil.NewSSHTree(t.Context(), tc.dir, "HEAD")
		gotRoot, isLink, _, err := tree.ReadEntry("policies/x.rego")
		if err != nil || isLink || string(gotRoot) != rootPolicy {
			t.Fatalf("%s ReadEntry(policies/x.rego) = (%q, %v, %v), want (%q, false, nil)", tc.name, string(gotRoot), isLink, err, rootPolicy)
		}
		gotSub, isLink, _, err := tree.ReadEntryBounded("services/a/policies/x.rego", 1024)
		if err != nil || isLink || string(gotSub) != subPolicy {
			t.Fatalf("%s ReadEntryBounded(services/a/policies/x.rego) = (%q, %v, %v), want (%q, false, nil)", tc.name, string(gotSub), isLink, err, subPolicy)
		}
	}
}
