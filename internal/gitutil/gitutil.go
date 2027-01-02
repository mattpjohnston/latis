// Package gitutil provides hook-free, replace-object-free git plumbing helpers shared across Latis packages.
package gitutil

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// ErrTreeIO indicates a git plumbing I/O failure while reading or listing an immutable tree.
var ErrTreeIO = errors.New("git tree I/O error")

// ErrNotFound indicates a requested path does not exist in the bound immutable git tree.
var ErrNotFound = errors.New("path not found in git tree")

// ErrTooLarge indicates a git blob exceeded the caller's streaming byte limit.
var ErrTooLarge = errors.New("git blob exceeds max size")

// Command builds an exec.Cmd for git rooted at dir with repository hooks,
// fsmonitor hooks, and replace objects disabled.
func Command(ctx context.Context, dir string, args ...string) *exec.Cmd {
	fullArgs := make([]string, 0, len(args)+7)
	fullArgs = append(fullArgs, "--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-C", dir)
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Env = append(os.Environ(), "GIT_NO_REPLACE_OBJECTS=1")
	return cmd
}

// WorkingTreeDirtyChecked reports whether dir has tracked or untracked working-tree
// changes (excluding excludeRelPaths) while disabling hooks, fsmonitor,
// attribute filters (including names containing '=' and required=true filters),
// textconv commands, and nested submodule dirty checks.
// Returns (false, false) when git status cannot run or fails (e.g. non-git dir).
func WorkingTreeDirtyChecked(ctx context.Context, dir string, excludeRelPaths ...string) (dirty bool, ok bool) {
	type cfgPair struct{ key, val string }
	pairs := []cfgPair{
		{"core.hooksPath", "/dev/null"},
		{"core.fsmonitor", "false"},
		{"core.untrackedCache", "false"},
		{"core.attributesFile", "/dev/null"},
	}
	cfgCmd := Command(ctx, dir, "config", "--null", "--list")
	cfgOut, cfgErr := cfgCmd.Output()
	if cfgErr != nil {
		return false, false
	}
	for _, entry := range bytes.Split(cfgOut, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		k, _, _ := bytes.Cut(entry, []byte{'\n'})
		keyRaw := string(k)
		if keyRaw == "" {
			continue
		}
		key := strings.ToLower(keyRaw)
		switch {
		case strings.HasPrefix(key, "filter.") &&
			(strings.HasSuffix(key, ".clean") || strings.HasSuffix(key, ".smudge") || strings.HasSuffix(key, ".process")):
			pairs = append(pairs, cfgPair{key: keyRaw, val: ""})
		case strings.HasPrefix(key, "filter.") && strings.HasSuffix(key, ".required"):
			pairs = append(pairs, cfgPair{key: keyRaw, val: "false"})
		case strings.HasPrefix(key, "diff.") && strings.HasSuffix(key, ".textconv"):
			pairs = append(pairs, cfgPair{key: keyRaw, val: ""})
		}
	}
	args := []string{"--no-optional-locks", "--no-replace-objects", "-C", dir, "status", "--porcelain", "--untracked-files=normal", "--ignore-submodules=dirty", "--", "."}
	for _, ex := range excludeRelPaths {
		if norm := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(ex)), "./"); norm != "" {
			args = append(args, ":(exclude)"+norm)
		}
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	env := make([]string, 0, len(os.Environ())+2+len(pairs)*2)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GIT_CONFIG_COUNT=") ||
			strings.HasPrefix(kv, "GIT_CONFIG_KEY_") ||
			strings.HasPrefix(kv, "GIT_CONFIG_VALUE_") ||
			strings.HasPrefix(kv, "GIT_CONFIG_PARAMETERS=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "GIT_NO_REPLACE_OBJECTS=1", fmt.Sprintf("GIT_CONFIG_COUNT=%d", len(pairs)))
	for i, p := range pairs {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, p.key), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, p.val))
	}
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		return false, false
	}
	return strings.TrimSpace(string(out)) != "", true
}

// WorkingTreeDirty reports whether dir has tracked or untracked working-tree
// changes (excluding excludeRelPaths) using hardened git configuration overrides.
func WorkingTreeDirty(ctx context.Context, dir string, excludeRelPaths ...string) bool {
	dirty, ok := WorkingTreeDirtyChecked(ctx, dir, excludeRelPaths...)
	return ok && dirty
}

// ShowFile reads raw blob bytes at ref:relPath from repoRoot via git show.
// relPath is resolved relative to the repository root, and repoRoot must be a git repository root.
func ShowFile(ctx context.Context, repoRoot, ref, relPath string) ([]byte, bool) {
	cmd := Command(ctx, repoRoot, "show", ref+":"+filepath.ToSlash(relPath))
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, false
	}
	return stdout.Bytes(), true
}

// ShowFileBounded streams raw blob bytes at ref:relPath from repoRoot via git show,
// aborting immediately if output exceeds maxBytes so unbounded blobs are never buffered.
// relPath is resolved relative to the repository root, and repoRoot must be a git repository root.
func ShowFileBounded(ctx context.Context, repoRoot, ref, relPath string, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 {
		return nil, errors.New("maxBytes must be non-negative")
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := Command(runCtx, repoRoot, "show", ref+":"+filepath.ToSlash(relPath))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("%w: pipe git show %s:%s: %w", ErrTreeIO, ShortSHA(ref), filepath.ToSlash(relPath), err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("%w: start git show %s:%s: %w", ErrTreeIO, ShortSHA(ref), filepath.ToSlash(relPath), err)
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, maxBytes+1))
	if int64(len(data)) > maxBytes {
		cancel()
		_ = cmd.Wait()
		return nil, fmt.Errorf("%w: git blob %s at %s exceeds max size of %d bytes", ErrTooLarge, filepath.ToSlash(relPath), ShortSHA(ref), maxBytes)
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		return nil, fmt.Errorf("%w: read git show %s:%s: %w", ErrTreeIO, ShortSHA(ref), filepath.ToSlash(relPath), readErr)
	}
	if waitErr != nil {
		return nil, fmt.Errorf("%w: unable to read %s from git ref %s: %w", ErrTreeIO, filepath.ToSlash(relPath), ShortSHA(ref), waitErr)
	}
	return data, nil
}

// ResolveCommitRef validates rawRef and resolves it to a commit SHA inside repoRoot.
func ResolveCommitRef(ctx context.Context, repoRoot, rawRef string) (string, error) {
	ref := strings.TrimSpace(rawRef)
	if ref == "" {
		return "", errors.New("git revision is empty")
	}
	if strings.HasPrefix(ref, "-") {
		return "", fmt.Errorf("invalid git revision %q", rawRef)
	}
	for _, r := range ref {
		if r <= 0x20 || r == 0x7f {
			return "", fmt.Errorf("invalid git revision %q", rawRef)
		}
	}
	out, err := Command(ctx, repoRoot, "rev-parse", "--verify", "--quiet", ref+"^{commit}").Output()
	if err != nil {
		return "", fmt.Errorf("resolve git commit %q: %w", ref, err)
	}
	sha := strings.TrimSpace(string(out))
	if sha == "" {
		return "", fmt.Errorf("git commit %q resolved to empty SHA", ref)
	}
	return sha, nil
}

// ShortSHA truncates a git SHA to at most 12 characters.
func ShortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// LookupRef resolves the commit SHA of a full git ref name (e.g. "refs/heads/main").
// It returns ("", false, nil) only when git show-ref --exists confirms genuine absence
// (exit code 2); permission, I/O, or context errors are returned fail-closed.
func LookupRef(ctx context.Context, repoRoot, ref string) (sha string, exists bool, err error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", false, ctxErr
	}
	cmd := Command(ctx, repoRoot, "show-ref", "--verify", "--hash", ref)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmdErr := cmd.Run()
	if cmdErr == nil {
		return strings.TrimSpace(stdout.String()), true, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", false, ctxErr
	}
	// Distinguish genuine ref absence (git show-ref --exists exit code 2) from permission/I/O
	// failures (exit code 1 or other non-2 errors) so unreadable refs never masquerade as absent.
	existsOut, existsErr := Command(ctx, repoRoot, "show-ref", "--exists", ref).CombinedOutput()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", false, ctxErr
	}
	if existsErr == nil {
		return "", true, fmt.Errorf("lookup git ref %s: ref exists but hash lookup failed: %w (%s)", ref, cmdErr, RedactHelperOutput(strings.TrimSpace(stderr.String())))
	}
	var exitErr *exec.ExitError
	if errors.As(existsErr, &exitErr) && exitErr.ExitCode() == 2 {
		return "", false, nil
	}
	return "", false, fmt.Errorf("lookup git ref %s: %w (%s)", ref, existsErr, RedactHelperOutput(strings.TrimSpace(string(existsOut))))
}

// VerifyWorktreeRoot verifies that dir is an existing directory equal to the canonical
// git worktree top-level directory (rejecting non-git dirs and repository subdirectories).
func VerifyWorktreeRoot(ctx context.Context, dir string) error {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return errors.New("repository checkout path is empty")
	}
	info, statErr := os.Stat(cleanDir)
	if statErr != nil || !info.IsDir() {
		return fmt.Errorf("repository checkout %q is unavailable", cleanDir)
	}
	topOut, topErr := Command(ctx, cleanDir, "rev-parse", "--show-toplevel").Output()
	if topErr != nil {
		return fmt.Errorf("repository checkout %q is not a git repository", cleanDir)
	}
	topPath := strings.TrimSpace(string(topOut))
	realDir, pErr := filepath.EvalSymlinks(cleanDir)
	if pErr != nil {
		realDir, _ = filepath.Abs(cleanDir)
	}
	realTop, tErr := filepath.EvalSymlinks(topPath)
	if tErr != nil {
		realTop, _ = filepath.Abs(topPath)
	}
	if realDir != realTop {
		return fmt.Errorf("repository checkout %q is not a git worktree root (top-level is %q)", cleanDir, topPath)
	}
	return nil
}

// SSHTree implements scanner.SSHFileTree over an immutable git tree or commit reference
// without reading the mutable working tree or host filesystem.
type SSHTree struct {
	ctx        context.Context
	repoRoot   string
	treeRef    string
	loaded     bool
	modes      map[string]string
	submodules map[string]string
	paths      []string
}

// NewSSHTree creates a read-only SSHTree bound to treeRef inside repoRoot.
func NewSSHTree(ctx context.Context, repoRoot, treeRef string) *SSHTree {
	return &SSHTree{
		ctx:      ctx,
		repoRoot: repoRoot,
		treeRef:  treeRef,
	}
}

// VerifyRepoRoot verifies that dir is an existing directory equal to either a git
// worktree top-level directory or a bare git repository root. Worktree subdirectories,
// bare repository subdirectories, .git metadata directories, and non-git directories fail closed.
// The supplied dir path is preserved verbatim so legitimate trailing/leading whitespace in
// directory names is not altered between validation and subsequent git invocations.
func VerifyRepoRoot(ctx context.Context, dir string) error {
	if dir == "" {
		return errors.New("repository path is empty")
	}
	info, statErr := os.Stat(dir)
	if statErr != nil || !info.IsDir() {
		return fmt.Errorf("repository path %q is unavailable", dir)
	}
	cmd := Command(ctx, dir, "rev-parse", "--is-bare-repository", "--is-inside-work-tree", "--show-prefix", "--git-dir")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		detail := RedactHelperOutput(strings.TrimSpace(stderr.String()))
		if detail != "" {
			return fmt.Errorf("repository path %q is not a git repository: %w (%s)", dir, err, detail)
		}
		return fmt.Errorf("repository path %q is not a git repository: %w", dir, err)
	}
	normOut := strings.ReplaceAll(stdout.String(), "\r\n", "\n")
	normOut = strings.TrimSuffix(normOut, "\n")
	lines := strings.Split(normOut, "\n")
	if len(lines) != 4 {
		return fmt.Errorf("repository path %q returned unexpected git rev-parse output (%d lines)", dir, len(lines))
	}
	isBare, isInsideWT, prefix, gitDir := lines[0], lines[1], lines[2], lines[3]
	switch {
	case isInsideWT == "true":
		if prefix != "" {
			return fmt.Errorf("repository path %q is a subdirectory (%q) of a git worktree; pass the repository root", dir, prefix)
		}
		return nil
	case isBare == "true":
		absGitDir := gitDir
		if !filepath.IsAbs(absGitDir) {
			absGitDir = filepath.Join(dir, absGitDir)
		}
		realDir, pErr := filepath.EvalSymlinks(dir)
		if pErr != nil {
			realDir, _ = filepath.Abs(dir)
		}
		realGitDir, gErr := filepath.EvalSymlinks(absGitDir)
		if gErr != nil {
			realGitDir, _ = filepath.Abs(absGitDir)
		}
		if realDir != realGitDir {
			return fmt.Errorf("repository path %q is a subdirectory of bare git repository %q; pass the repository root", dir, absGitDir)
		}
		return nil
	default:
		return fmt.Errorf("repository path %q is inside a .git metadata directory; pass the repository root", dir)
	}
}

func (g *SSHTree) load() error {
	if g.loaded {
		return nil
	}
	if err := VerifyRepoRoot(g.ctx, g.repoRoot); err != nil {
		return fmt.Errorf("%w: %w", ErrTreeIO, err)
	}
	cmd := Command(g.ctx, g.repoRoot, "ls-tree", "-r", "--full-tree", "-z", g.treeRef)
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("%w: git ls-tree %s: %w", ErrTreeIO, ShortSHA(g.treeRef), err)
	}
	g.modes = map[string]string{}
	g.submodules = map[string]string{}
	g.paths = nil
	for _, entry := range bytes.Split(out, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		tabIdx := bytes.IndexByte(entry, '\t')
		if tabIdx <= 0 || tabIdx+1 >= len(entry) {
			continue
		}
		meta := strings.Fields(string(entry[:tabIdx]))
		if len(meta) >= 3 && meta[0] == "160000" && meta[1] == "commit" {
			rel := strings.TrimPrefix(filepath.ToSlash(string(entry[tabIdx+1:])), "./")
			if rel != "" {
				g.submodules[rel] = meta[2]
			}
			continue
		}
		if len(meta) < 2 || meta[1] != "blob" {
			continue
		}
		rel := strings.TrimPrefix(filepath.ToSlash(string(entry[tabIdx+1:])), "./")
		if rel == "" {
			continue
		}
		g.modes[rel] = meta[0]
		g.paths = append(g.paths, rel)
	}
	slices.Sort(g.paths)
	g.loaded = true
	return nil
}

// ListPaths returns sorted slash-normalized relative paths of blobs and symlinks in the tree.
func (g *SSHTree) ListPaths() ([]string, error) {
	if err := g.load(); err != nil {
		return nil, err
	}
	return g.paths, nil
}

// SubmodulePaths returns a map of slash-normalized gitlink (mode 160000) paths to commit SHAs.
func (g *SSHTree) SubmodulePaths() (map[string]string, error) {
	if err := g.load(); err != nil {
		return nil, err
	}
	return maps.Clone(g.submodules), nil
}

// ReadEntry inspects rel inside the bound git tree, preserving raw symlink target bytes for mode 120000.
func (g *SSHTree) ReadEntry(rel string) ([]byte, bool, string, error) {
	if err := g.load(); err != nil {
		return nil, false, "", err
	}
	norm := strings.TrimPrefix(filepath.ToSlash(rel), "./")
	mode, ok := g.modes[norm]
	if !ok {
		return nil, false, "", fmt.Errorf("%w: %s in git ref %s", ErrNotFound, norm, ShortSHA(g.treeRef))
	}
	data, showOK := ShowFile(g.ctx, g.repoRoot, g.treeRef, norm)
	if !showOK {
		return nil, false, "", fmt.Errorf("%w: unable to read %s from git ref %s", ErrTreeIO, norm, ShortSHA(g.treeRef))
	}
	if mode == "120000" {
		return nil, true, string(data), nil
	}
	if mode != "100644" && mode != "100755" {
		return nil, false, "", fmt.Errorf("unsupported git mode %s for %s", mode, norm)
	}
	return data, false, "", nil
}

// ReadEntryBounded inspects rel inside the bound git tree using a streaming byte limit.
func (g *SSHTree) ReadEntryBounded(rel string, maxBytes int64) ([]byte, bool, string, error) {
	if err := g.load(); err != nil {
		return nil, false, "", err
	}
	norm := strings.TrimPrefix(filepath.ToSlash(rel), "./")
	mode, ok := g.modes[norm]
	if !ok {
		return nil, false, "", fmt.Errorf("%w: %s in git ref %s", ErrNotFound, norm, ShortSHA(g.treeRef))
	}
	data, showErr := ShowFileBounded(g.ctx, g.repoRoot, g.treeRef, norm, maxBytes)
	if showErr != nil {
		return nil, false, "", showErr
	}
	if mode == "120000" {
		return nil, true, string(data), nil
	}
	if mode != "100644" && mode != "100755" {
		return nil, false, "", fmt.Errorf("unsupported git mode %s for %s", mode, norm)
	}
	return data, false, "", nil
}

func containsControlOrWhitespace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func sanitizeRemoteURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if containsControlOrWhitespace(trimmed) {
		return "", errors.New("malformed remote URL output (contains whitespace or control characters)")
	}
	if strings.Contains(trimmed, "://") {
		u, parseErr := url.Parse(trimmed)
		if parseErr != nil || u.Scheme == "" {
			return "", errors.New("malformed remote URL (failed to parse scheme URL)")
		}
		u.User = nil
		return u.String(), nil
	}
	// Strip any embedded password from SCP-style user:pass@host:path URLs without echoing credentials.
	if at := strings.IndexByte(trimmed, '@'); at > 0 {
		slash := strings.IndexByte(trimmed, '/')
		if slash < 0 || at < slash {
			afterAt := trimmed[at+1:]
			if colon := strings.IndexByte(afterAt, ':'); colon > 0 {
				afterSlash := strings.IndexByte(afterAt, '/')
				if afterSlash < 0 || colon < afterSlash {
					userInfo := trimmed[:at]
					if userColon := strings.IndexByte(userInfo, ':'); userColon >= 0 {
						trimmed = userInfo[:userColon] + "@" + afterAt
					}
				}
			}
		}
	}
	return trimmed, nil
}

// SanitizedOriginURL returns the repository's origin remote URL with URL userinfo credentials removed.
// It returns ("", nil) only when the repository has no "origin" remote; context cancellation, git
// execution errors, malformed URL output, or split/multiple push URLs differing from the fetch URL
// are returned fail-closed without ever interpolating unsanitized credentials into errors.
func SanitizedOriginURL(ctx context.Context, repoRoot string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	cmd := Command(ctx, repoRoot, "remote", "get-url", "origin")
	var fetchOut, fetchErrBuf bytes.Buffer
	cmd.Stdout = &fetchOut
	cmd.Stderr = &fetchErrBuf
	if err := cmd.Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		msg := strings.TrimSpace(fetchErrBuf.String())
		if strings.Contains(strings.ToLower(msg), "no such remote") {
			return "", nil
		}
		return "", fmt.Errorf("git remote get-url origin: %w", err)
	}
	fetchURL, sanitizeErr := sanitizeRemoteURL(fetchOut.String())
	if sanitizeErr != nil {
		return "", fmt.Errorf("git remote get-url origin: %w", sanitizeErr)
	}
	if fetchURL == "" {
		return "", nil
	}
	pushCmd := Command(ctx, repoRoot, "remote", "get-url", "--push", "--all", "origin")
	var pushOut, pushErrBuf bytes.Buffer
	pushCmd.Stdout = &pushOut
	pushCmd.Stderr = &pushErrBuf
	if pushErr := pushCmd.Run(); pushErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		return "", fmt.Errorf("git remote get-url --push --all origin: %w", pushErr)
	}
	var pushURLs []string
	for _, line := range strings.Split(strings.TrimSpace(pushOut.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		clean, lineErr := sanitizeRemoteURL(line)
		if lineErr != nil {
			return "", fmt.Errorf("git remote get-url --push --all origin: %w", lineErr)
		}
		pushURLs = append(pushURLs, clean)
	}
	if len(pushURLs) == 0 {
		return "", fmt.Errorf("origin remote has empty push URL (fetch URL %q)", fetchURL)
	}
	for _, p := range pushURLs {
		if p != fetchURL {
			return "", fmt.Errorf("origin remote push URL %q does not match fetch URL %q", p, fetchURL)
		}
	}
	return fetchURL, nil
}

// GHRepoSpecifier extracts a canonical "HOST/OWNER/REPO" repository selector suitable for
// `gh --repo` from an HTTPS, SSH, or SCP-style git remote URL. Local filesystem paths and
// unrecognized URLs return "".
func GHRepoSpecifier(rawOriginURL string) string {
	raw := strings.TrimSpace(rawOriginURL)
	if raw == "" {
		return ""
	}
	var host, repoPath string
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "ssh", "git":
			host = strings.TrimSpace(u.Hostname())
			repoPath = u.Path
		default:
			return ""
		}
	} else {
		rest := raw
		if at := strings.IndexByte(rest, '@'); at > 0 {
			if slash := strings.IndexByte(rest, '/'); slash < 0 || at < slash {
				rest = rest[at+1:]
			}
		}
		colon := strings.IndexByte(rest, ':')
		slash := strings.IndexByte(rest, '/')
		if colon <= 0 || (slash >= 0 && slash < colon) {
			return ""
		}
		host = strings.TrimSpace(rest[:colon])
		// Reject Windows drive letters such as C:\path\repo.git.
		if len(host) <= 1 {
			return ""
		}
		repoPath = rest[colon+1:]
	}
	if host == "" {
		return ""
	}
	cleanPath := strings.Trim(strings.TrimSuffix(strings.TrimSpace(repoPath), ".git"), "/")
	parts := strings.Split(cleanPath, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return host + "/" + parts[0] + "/" + parts[1]
}

// GHRepoSpecifierFromPRURL extracts a canonical "HOST/OWNER/REPO" repository selector from a
// GitHub/GitHub Enterprise pull request URL (e.g. "https://github.com/org/repo/pull/42").
// Returns "" for invalid or non-PR URLs.
func GHRepoSpecifierFromPRURL(prURL string) string {
	raw := strings.TrimSpace(prURL)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return ""
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 4 || parts[0] == "" || parts[1] == "" || parts[2] != "pull" || parts[3] == "" {
		return ""
	}
	return host + "/" + parts[0] + "/" + parts[1]
}

// CleanGHEnv returns a copy of env with GH_REPO removed so ambient environment overrides
// cannot redirect `gh` CLI invocations away from the target repository checkout.
func CleanGHEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		key, _, hasEq := strings.Cut(entry, "=")
		if hasEq && strings.EqualFold(key, "GH_REPO") {
			continue
		}
		out = append(out, entry)
	}
	return out
}
