package gitutil_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func TestFormatHelperErrorClassifiesCauses(t *testing.T) {
	t.Parallel()

	baseErr := errors.New("exit status 1")
	ghToken := "ghp" + "_SyntheticTokenValue0123456789abcdef"
	secrets := []string{"demoHeader123", "demoBasic123", "demoPush123", "demoSigned123", "demoTree123", ghToken}

	cases := []struct {
		name, op, raw, readOnlyHint, wantReason, forbid string
		wantSentinel                                    error
	}{
		{"pr_exists", "gh pr create for w2 failed", "gh: X-API-Key: demoHeader123\na pull request for branch \"a\" into branch \"main\" already exists: https://github.com/o/r/pull/1?%6Bey=demoSigned123", "gh auth status", "pull request already exists", "", gitutil.ErrPRAlreadyExists},
		{"worktree_race", "git worktree add", "fatal: failed to read '/repo/.git/worktrees/other/commondir': No such file or directory", "git status", "concurrent worktree metadata race", "", gitutil.ErrWorktreeMetadataRace},
		{"worktree_race_undefined_err", "git worktree add", "failed to read .git/worktrees/x/commondir: Undefined error: 0", "git status", "concurrent worktree metadata race", "", gitutil.ErrWorktreeMetadataRace},
		{"worktree_race_success", "git worktree add", "failed to read .git/worktrees/x/commondir: Success", "git status", "concurrent worktree metadata race", "", gitutil.ErrWorktreeMetadataRace},
		{"worktree_mkdir_race", "git worktree add", "fatal: could not create directory of '.git/worktrees/checkout': No such file or directory", "git status", "concurrent worktree metadata race", "", gitutil.ErrWorktreeMetadataRace},
		{"not_signed_in", "gh pr create for w2 failed", "gh: Authorization: Basic demoBasic123\nHTTP 401: Bad credentials " + ghToken, "gh auth status", "not signed in", "", nil},
		{"no_permission", "gh pr create for w2 failed", "gh: X-API-Key: demoHeader123\nHTTP 403 Forbidden: Resource not accessible by integration", "gh auth status", "no permission", "", nil},
		{"rate_limited", "gh pr list failed", "HTTP 403: API rate limit exceeded\ngh: X-API-Key: demoHeader123", "gh auth status", "rate limited", "", nil},
		{"not_found_ls_tree", "git ls-tree abc123456789 docs/pypi-publishing-guide.md", "X-API-Key: demoTree123\nfatal: Not a valid object name abc123456789", "", "not found", "", nil},
		{"not_up_to_date", "git push", "remote: X-API-Key: demoPush123\n! [rejected] fix/sk-token-rotation -> fix/sk-token-rotation (non-fast-forward)", "git status", "rejected as not up to date", "", nil},
		{"ref_lock_stale_file", "git worktree add", "fatal: cannot lock ref 'refs/heads/main': Unable to create '/repo/.git/refs/heads/main.lock': File exists.", "git status", "ref lock conflict", "rejected as not up to date", nil},
		{"ref_lock_child_conflict", "git worktree add", "fatal: cannot lock ref 'refs/heads/pqc/w2': 'refs/heads/pqc' exists; cannot create 'refs/heads/pqc/w2'", "git status", "ref lock conflict", "rejected as not up to date", nil},
		{"remote_ref_lock_conflict", "git push", "To /tmp/origin.git\n ! [remote rejected] pqc/w2-tls-proxy -> pqc/w2-tls-proxy (cannot lock ref 'refs/heads/pqc/w2-tls-proxy': 'refs/heads/pqc' exists; cannot create 'refs/heads/pqc/w2-tls-proxy')\nerror: failed to push some refs to '/tmp/origin.git'", "git status", "ref lock conflict", "blocked by a hook or branch rule", nil},
		{"hook_blocked_forbidden_dir", "git push", "remote: X-API-Key: demoPush123\nremote: docs/pypi-publishing-guide.md requires approval\n! [remote rejected] pqc/w2 -> pqc/w2 (pre-receive hook declined)\nerror: failed to push some refs to '/tmp/forbidden.git'", "git status", "blocked by a hook or branch rule", "no permission", nil},
		{"host_unreachable", "git ls-remote origin refs/heads/main", "fatal: unable to access 'https://uploads.example.invalid/x?%6Bey=demoSigned123': Could not resolve host: github.com", "", "host not reachable", "", nil},
		{"conn_refused", "gh pr view failed", "Post https://uploads.example.invalid/asset?%6Bey=demoSigned123: dial tcp 127.0.0.1:443: connect: connection refused\ngh: X-API-Key: demoHeader123", "gh auth status", "connection refused", "", nil},
		{"conn_refused_git_curl", "git push", "fatal: unable to access 'https://example.invalid/repo.git/': Failed to connect to example.invalid port 443: Could not connect to server", "git status", "connection refused", "", nil},
		{"unrecognized_with_hint", "gh pr create for w2 failed", "gh: X-API-Key: demoHeader123\nremote: X-API-Key: demoPush123\n?%6Bey=demoSigned123 " + ghToken, "gh auth status", `helper output omitted because it can contain credentials; run "gh auth status" to inspect`, "", nil},
		{"unrecognized_no_hint", "git ls-tree abc123 docs/a.md", "X-API-Key: demoTree123\nunknown helper text", "", "helper output omitted because it can contain credentials", `run "`, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := gitutil.FormatHelperError(tc.op, baseErr, tc.raw, tc.readOnlyHint)
			if !errors.Is(got, baseErr) {
				t.Fatalf("did not wrap base error: %v", got)
			}
			if tc.wantSentinel != nil && !errors.Is(got, tc.wantSentinel) {
				t.Fatalf("missing sentinel %v in %v", tc.wantSentinel, got)
			}
			if tc.wantSentinel == nil && (errors.Is(got, gitutil.ErrPRAlreadyExists) || errors.Is(got, gitutil.ErrWorktreeMetadataRace)) {
				t.Fatalf("unexpected sentinel in %v", got)
			}
			msg := got.Error()
			if !strings.Contains(msg, tc.op) || !strings.Contains(msg, tc.wantReason) {
				t.Errorf("error %q missing op %q or reason %q", msg, tc.op, tc.wantReason)
			}
			if tc.forbid != "" && strings.Contains(msg, tc.forbid) {
				t.Errorf("error %q unexpectedly contained %q", msg, tc.forbid)
			}
			for _, secret := range secrets {
				if strings.Contains(msg, secret) {
					t.Errorf("error leaked secret %q: %s", secret, msg)
				}
			}
		})
	}
}

func TestRunGHClassifiesErrorsAndOmitsRawOutput(t *testing.T) {
	binDir := t.TempDir()
	workDir := t.TempDir()
	token := "ghp" + "_RunGHFallbackSecret0123456789"
	script := "#!/bin/sh\n" +
		"if [ -n \"${GH_REPO:-}\" ]; then echo \"unexpected GH_REPO=$GH_REPO\" >&2; exit 2; fi\n" +
		"case \"$1\" in\n" +
		"  ok) echo 'https://github.com/example/repo/pull/7'; exit 0 ;;\n" +
		"  exists) echo 'a pull request for branch \"a\" into branch \"main\" already exists' >&2; exit 1 ;;\n" +
		"  stdout-fail) echo \"https://api.example.invalid/x?%6Bey=out-secret-1: connection refused " + token + "\"; exit 1 ;;\n" +
		"  unknown) printf 'gh: X-API-Key: hdr-secret-2\\ngateway glitch\\n' >&2; exit 1 ;;\n" +
		"esac\n"
	if err := testutil.WriteExecutableFile(filepath.Join(binDir, "gh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GH_REPO", "evil/override")

	if out, err := gitutil.RunGH(t.Context(), workDir, "ok"); err != nil || strings.TrimSpace(string(out)) != "https://github.com/example/repo/pull/7" {
		t.Fatalf("RunGH(ok) = (%q, %v)", string(out), err)
	}
	if _, err := gitutil.RunGH(t.Context(), workDir, "exists"); !errors.Is(err, gitutil.ErrPRAlreadyExists) {
		t.Fatalf("RunGH(exists) = %v, want ErrPRAlreadyExists", err)
	}
	if _, err := gitutil.RunGH(t.Context(), workDir, "stdout-fail"); err == nil || strings.Contains(err.Error(), "out-secret-1") || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("RunGH(stdout-fail) = %v", err)
	}
	_, err := gitutil.RunGH(t.Context(), workDir, "unknown", "--base", "bug#123", "--head", "team's-patch", "--body", "secret-body", "https://u:urlpass@github.com/org/repo/pull/7?%6Bey=urlkey")
	if err == nil {
		t.Fatal("expected unknown failure")
	}
	for _, forbidden := range []string{"hdr-secret-2", "gateway glitch", "secret-body", "urlpass", "urlkey", "bug#123", "team's-patch", "gh unknown"} {
		if strings.Contains(err.Error(), forbidden) {
			t.Fatalf("RunGH(unknown) unexpectedly contained %q: %s", forbidden, err)
		}
	}
	if !strings.Contains(err.Error(), `helper output omitted because it can contain credentials; run "gh auth status" to inspect`) {
		t.Fatalf("RunGH(unknown) missing fixed read-only hint: %s", err)
	}
}
