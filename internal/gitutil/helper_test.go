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

func TestFormatHelperErrorAndSafeCommands(t *testing.T) {
	t.Parallel()

	baseErr := errors.New("exit status 1")
	ghToken := "ghp" + "_SyntheticTokenValue0123456789abcdef"
	secrets := []string{"demoHeader123", "demoBasic123", "demoPush123", "demoSigned123", "demoTree123", ghToken}

	cases := []struct {
		name, op, raw, manualCmd, wantReason string
		wantSentinel                         error
	}{
		{"pr_exists", "gh pr create for w2 failed", "gh: X-API-Key: demoHeader123\na pull request for branch \"a\" into branch \"main\" already exists: https://github.com/o/r/pull/1?%6Bey=demoSigned123", "gh pr create --base main --head a", "pull request already exists", gitutil.ErrPRAlreadyExists},
		{"worktree_race", "git worktree add --detach wt abc123", "fatal: failed to read '/repo/.git/worktrees/other/commondir': No such file or directory", "git worktree add --detach wt abc123", "concurrent worktree metadata race", gitutil.ErrWorktreeMetadataRace},
		{"not_signed_in", "gh pr create for w2 failed", "gh: Authorization: Basic demoBasic123\nHTTP 401: Bad credentials " + ghToken, "gh pr create", "not signed in", nil},
		{"no_permission", "gh pr create for w2 failed", "gh: X-API-Key: demoHeader123\nGraphQL: Resource not accessible by integration", "gh pr create", "no permission", nil},
		{"rate_limited", "gh pr list failed", "HTTP 403: API rate limit exceeded\ngh: X-API-Key: demoHeader123", "gh pr list", "rate limited", nil},
		{"not_found_ls_tree", "git ls-tree abc123456789 docs/pypi-publishing-guide.md", "X-API-Key: demoTree123\nfatal: Not a valid object name abc123456789", "git ls-tree --full-tree abc123456789 -- docs/pypi-publishing-guide.md", "not found", nil},
		{"not_up_to_date", "git push -u origin fix/sk-token-rotation", "remote: X-API-Key: demoPush123\n! [rejected] fix/sk-token-rotation -> fix/sk-token-rotation (non-fast-forward)", "git push -u origin fix/sk-token-rotation", "rejected as not up to date", nil},
		{"hook_blocked", "git push -u origin pqc/w2", "remote: X-API-Key: demoPush123\nremote: docs/pypi-publishing-guide.md requires approval\n! [remote rejected] pqc/w2 -> pqc/w2 (pre-receive hook declined)", "git push -u origin pqc/w2", "blocked by a hook or branch rule", nil},
		{"host_unreachable", "git ls-remote origin refs/heads/main", "fatal: unable to access 'https://uploads.example.invalid/x?%6Bey=demoSigned123': Could not resolve host: github.com", "git ls-remote --heads origin refs/heads/main", "host not reachable", nil},
		{"conn_refused", "gh pr view failed", "Post https://uploads.example.invalid/asset?%6Bey=demoSigned123: dial tcp 127.0.0.1:443: connect: connection refused\ngh: X-API-Key: demoHeader123", "gh pr view https://github.com/o/r/pull/1", "connection refused", nil},
		{"unrecognized", "gh pr create for w2 failed", "gh: X-API-Key: demoHeader123\nremote: X-API-Key: demoPush123\n?%6Bey=demoSigned123 " + ghToken, "gh pr create --base main --head pqc/w2", `unrecognized error; run "gh pr create --base main --head pqc/w2" to see full output`, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := gitutil.FormatHelperError(tc.op, baseErr, tc.raw, tc.manualCmd)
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
			for _, secret := range secrets {
				if strings.Contains(msg, secret) {
					t.Errorf("error leaked secret %q: %s", secret, msg)
				}
			}
		})
	}

	cmd := gitutil.SafeGitCommand("-c", "http.extraHeader=Authorization: Bearer supersecret", "push", "-u", "https://u:ghs_secret999@github.com/org/repo.git?%6Bey=demoSigned123", "fix/sk-token-rotation")
	if cmd != "git push -u https://github.com/org/repo.git fix/sk-token-rotation" {
		t.Fatalf("SafeGitCommand(push) = %q", cmd)
	}
	if tree := gitutil.SafeGitCommand("ls-tree", "--full-tree", "abc123", "--", "docs/pypi-publishing-guide.md"); tree != "git ls-tree --full-tree abc123 -- docs/pypi-publishing-guide.md" {
		t.Fatalf("SafeGitCommand(ls-tree) = %q", tree)
	}
}

func TestRunGHClassifiesErrorsAndBuildsSafeHint(t *testing.T) {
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
	_, err := gitutil.RunGH(t.Context(), workDir, "unknown", "--repo", "github.com/org/repo", "--body", "secret-body", "https://u:urlpass@github.com/org/repo/pull/7?%6Bey=urlkey")
	if err == nil {
		t.Fatal("expected unknown failure")
	}
	for _, secret := range []string{"hdr-secret-2", "gateway glitch", "secret-body", "urlpass", "urlkey"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("RunGH(unknown) leaked %q: %s", secret, err)
		}
	}
	if !strings.Contains(err.Error(), `unrecognized error; run "gh unknown --repo github.com/org/repo https://github.com/org/repo/pull/7" to see full output`) {
		t.Fatalf("RunGH(unknown) missing safe manual hint: %s", err)
	}
}
