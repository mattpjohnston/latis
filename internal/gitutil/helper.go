package gitutil

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// ErrPRAlreadyExists indicates gh reported an existing pull request for the branch.
var ErrPRAlreadyExists = errors.New("pull request already exists")

// ErrWorktreeMetadataRace indicates a transient race in .git/worktrees metadata
// while concurrent processes add or remove worktrees.
var ErrWorktreeMetadataRace = errors.New("concurrent worktree metadata race")

var knownHelperCauses = []struct {
	reason  string
	needles []string
}{
	{"rate limited", []string{"rate limit", "http 429", "too many requests", "abuse detection"}},
	{"not signed in", []string{"not logged into", "gh auth login", "http 401", "bad credentials", "requires authentication", "authentication failed", "could not read username", "could not read password", "terminal prompts disabled"}},
	{"no permission", []string{"http 403", "403 forbidden", "permission denied", "resource not accessible", "must have push access", "not authorized", "insufficient permissions", "returned error: 403", "write access to repository not granted"}},
	{"blocked by a hook or branch rule", []string{"hook declined", "remote rejected", "protected branch", "branch protection", "repository rule violations", "gh006:", "gh013:", "push declined"}},
	{"rejected as not up to date", []string{"(non-fast-forward)", "(fetch first)", "(stale info)", "updates were rejected"}},
	{"ref lock conflict", []string{"cannot lock ref"}},
	{"connection refused", []string{"connection refused"}},
	{"host not reachable", []string{"could not resolve host", "no such host", "name or service not known", "temporary failure in name resolution", "network is unreachable", "no route to host", "i/o timeout", "timed out", "tls handshake timeout", "error connecting to", "dial tcp"}},
	{"not found", []string{"http 404", "repository not found", "could not resolve to a", "no pull requests found", "not a git repository", "does not appear to be a git repository", "couldn't find remote ref", "unknown revision", "needed a single revision", "does not match any", "no such remote", "not a valid object name", "not found"}},
}

// RunGH executes the gh CLI in dir with GH_REPO stripped from the environment.
// On failure, raw output is classified into a fixed cause or replaced by an
// omission note with a fixed read-only diagnostic hint, never echoed verbatim.
func RunGH(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "gh", args...)
	cmd.Dir = dir
	cmd.Env = CleanGHEnv(os.Environ())
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		raw := stderr.String()
		if strings.TrimSpace(raw) == "" {
			raw = stdout.String()
		}
		return nil, FormatHelperError("", err, raw, "gh auth status")
	}
	return stdout.Bytes(), nil
}

// FormatHelperError builds an error from Latis-owned context (operation, exit
// status, and either a fixed known cause or an omission notice with an optional
// fixed read-only diagnostic hint). Raw helper output is never copied.
func FormatHelperError(op string, err error, rawOutput, readOnlyHint string) error {
	if err == nil {
		return nil
	}
	prefix := ""
	if op != "" {
		prefix = op + ": "
	}
	if reason, sentinel := classifyHelperFailure(rawOutput); sentinel != nil {
		return fmt.Errorf("%s%w (%w)", prefix, err, sentinel)
	} else if reason != "" {
		return fmt.Errorf("%s%w (%s)", prefix, err, reason)
	}
	if readOnlyHint != "" {
		return fmt.Errorf("%s%w (helper output omitted because it can contain credentials; run %q to inspect)", prefix, err, readOnlyHint)
	}
	return fmt.Errorf("%s%w (helper output omitted because it can contain credentials)", prefix, err)
}

func classifyHelperFailure(raw string) (string, error) {
	lower := strings.ToLower(raw)
	if lower == "" {
		return "", nil
	}
	if strings.Contains(lower, "pull request") && strings.Contains(lower, "already exists") {
		return ErrPRAlreadyExists.Error(), ErrPRAlreadyExists
	}
	if strings.Contains(lower, "worktrees/") && strings.Contains(lower, "no such file or directory") &&
		((strings.Contains(lower, "failed to read") && strings.Contains(lower, "commondir")) ||
			strings.Contains(lower, "could not create directory of")) {
		return ErrWorktreeMetadataRace.Error(), ErrWorktreeMetadataRace
	}
	for _, c := range knownHelperCauses {
		for _, needle := range c.needles {
			if strings.Contains(lower, needle) {
				return c.reason, nil
			}
		}
	}
	return "", nil
}
