package gitutil

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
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
	{"no permission", []string{"http 403", "permission denied", "resource not accessible", "must have push access", "not authorized", "insufficient permissions", "returned error: 403", "write access to repository not granted", "forbidden"}},
	{"blocked by a hook or branch rule", []string{"hook declined", "remote rejected", "protected branch", "branch protection", "repository rule violations", "gh006", "gh013", "push declined"}},
	{"rejected as not up to date", []string{"non-fast-forward", "fetch first", "stale info", "cannot lock ref", "updates were rejected"}},
	{"connection refused", []string{"connection refused"}},
	{"host not reachable", []string{"could not resolve host", "no such host", "name or service not known", "temporary failure in name resolution", "network is unreachable", "no route to host", "i/o timeout", "timed out", "tls handshake timeout", "error connecting to", "dial tcp"}},
	{"not found", []string{"http 404", "repository not found", "could not resolve to a", "no pull requests found", "not a git repository", "does not appear to be a git repository", "couldn't find remote ref", "unknown revision", "needed a single revision", "does not match any", "no such remote", "not a valid object name", "not found"}},
}

// RunGH executes the gh CLI in dir with GH_REPO stripped from the environment.
// On failure, raw output is classified into a fixed cause or a safe manual
// command hint and is never copied into the returned error.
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
		return nil, FormatHelperError("", err, raw, safeGHCommand(args...))
	}
	return stdout.Bytes(), nil
}

// FormatHelperError builds an error from Latis-owned context (operation, exit
// status, and either a fixed known cause or a safe manual command hint). Raw
// helper output is never copied into the returned error.
func FormatHelperError(op string, err error, rawOutput, manualCmd string) error {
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
	if manualCmd != "" {
		return fmt.Errorf("%s%w (unrecognized error; run %q to see full output)", prefix, err, manualCmd)
	}
	return fmt.Errorf("%s%w (unrecognized error)", prefix, err)
}

func classifyHelperFailure(raw string) (string, error) {
	lower := strings.ToLower(raw)
	if lower == "" {
		return "", nil
	}
	if strings.Contains(lower, "pull request") && strings.Contains(lower, "already exists") {
		return ErrPRAlreadyExists.Error(), ErrPRAlreadyExists
	}
	if strings.Contains(lower, "worktrees") &&
		(strings.Contains(lower, "commondir") ||
			(strings.Contains(lower, "could not create directory of") && strings.Contains(lower, "no such file or directory"))) {
		return ErrWorktreeMetadataRace.Error(), ErrWorktreeMetadataRace
	}
	for _, c := range knownHelperCauses {
		for _, needle := range c.needles {
			if strings.Contains(lower, needle) {
				return c.reason, nil
			}
		}
	}
	if strings.Contains(lower, "is at ") && strings.Contains(lower, "but expected ") {
		return "rejected as not up to date", nil
	}
	return "", nil
}

// SafeGitCommand formats a credential-free git command string for error labels
// and manual troubleshooting hints.
func SafeGitCommand(args ...string) string {
	out := []string{"git"}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "-c", "--config-env", "-m", "--message", "-F", "--file":
			i++
			continue
		}
		if (strings.HasPrefix(arg, "-c") && len(arg) > 2) ||
			strings.HasPrefix(arg, "--config-env=") || strings.HasPrefix(arg, "--message=") || strings.HasPrefix(arg, "--file=") {
			continue
		}
		if strings.HasPrefix(arg, "-") {
			if strings.Contains(arg, "=") && !isSafeGitFlagValue(arg) {
				continue
			}
			if !containsControlOrWhitespace(arg) {
				out = append(out, arg)
			}
			continue
		}
		if clean, ok := sanitizeHintArg(arg); ok {
			out = append(out, clean)
		}
	}
	return strings.Join(out, " ")
}

func isSafeGitFlagValue(arg string) bool {
	if containsControlOrWhitespace(arg) || strings.ContainsAny(arg, "?#") || strings.Contains(arg, "://") {
		return false
	}
	for _, p := range []string{"--force-with-lease=", "--unified=", "--untracked-files=", "--format="} {
		if strings.HasPrefix(arg, p) {
			return true
		}
	}
	return false
}

func safeGHCommand(args ...string) string {
	out := []string{"gh"}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--repo", "-R", "--base", "-B", "--head", "--state", "-s":
			if i+1 < len(args) {
				if clean, ok := sanitizeHintArg(args[i+1]); ok {
					out = append(out, arg, clean)
				}
				i++
			}
		case "--title", "-t", "--body", "-b", "--body-file", "-F", "--json", "--jq", "--template", "--limit", "-L", "-H", "--header", "-f", "--raw-field", "--field":
			i++
		default:
			if strings.HasPrefix(arg, "-") {
				if name, val, hasEq := strings.Cut(arg, "="); hasEq {
					switch name {
					case "--repo", "-R", "--base", "-B", "--head", "--state", "-s":
						if clean, ok := sanitizeHintArg(val); ok {
							out = append(out, name+"="+clean)
						}
					}
				}
			} else if clean, ok := sanitizeHintArg(arg); ok {
				out = append(out, clean)
			}
		}
	}
	return strings.Join(out, " ")
}

func sanitizeHintArg(arg string) (string, bool) {
	if arg == "" || containsControlOrWhitespace(arg) {
		return "", false
	}
	if strings.Contains(arg, "://") {
		u, err := url.Parse(arg)
		if err != nil || u.Scheme == "" || (!strings.EqualFold(u.Scheme, "file") && u.Host == "") {
			return "", false
		}
		u.User, u.RawQuery, u.Fragment = nil, "", ""
		return u.String(), true
	}
	if strings.ContainsAny(arg, "?#") {
		return "", false
	}
	if clean, err := sanitizeRemoteURL(arg); err == nil && clean != "" {
		return clean, true
	}
	return "", false
}
