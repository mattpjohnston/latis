package migrate

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mattpjohnston/latis/internal/gitutil"
)

type gitFileChange struct {
	Status string // A, M, D, T, etc.
	Path   string
}

func runGit(ctx context.Context, repoRoot string, args ...string) (string, error) {
	cmd := gitutil.Command(ctx, repoRoot, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", gitutil.FormatHelperError(gitOpLabel(args), err, string(out), gitReadOnlyHint(args))
	}
	return strings.TrimSpace(string(out)), nil
}

func gitOpLabel(args []string) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "-c" || arg == "--config-env" {
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if (arg == "worktree" || arg == "remote") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			return "git " + arg + " " + args[i+1]
		}
		return "git " + arg
	}
	return "git"
}

func gitReadOnlyHint(args []string) string {
	switch gitOpLabel(args) {
	case "git push", "git commit", "git add", "git checkout", "git reset", "git branch", "git worktree add", "git worktree remove":
		return "git status"
	default:
		return ""
	}
}

func gitRevParse(ctx context.Context, repoRoot, ref string) (string, error) {
	return runGit(ctx, repoRoot, "rev-parse", "--verify", ref)
}

func gitWorkingTreeMatchesCommit(ctx context.Context, repoRoot, sha string) bool {
	if sha == "" {
		return false
	}
	if _, err := runGit(ctx, repoRoot, "diff-index", "--quiet", sha); err != nil {
		return false
	}
	if _, err := runGit(ctx, repoRoot, "diff-index", "--cached", "--quiet", sha); err != nil {
		return false
	}
	untracked, err := runGit(ctx, repoRoot, "ls-files", "--others", "--exclude-standard")
	return err == nil && untracked == ""
}

func gitRemoveWorktree(ctx context.Context, repoRoot, wtDir string) {
	if _, err := runGit(ctx, repoRoot, "worktree", "remove", "--force", wtDir); err == nil {
		return
	}
	// Never run repository-wide `git worktree prune`; remove only the admin entry
	// owned by wtDir so unrelated moved/prunable worktrees stay registered.
	removeOwnedWorktreeAdminEntry(ctx, repoRoot, wtDir)
	_ = os.RemoveAll(wtDir)
}

func removeOwnedWorktreeAdminEntry(ctx context.Context, repoRoot, wtDir string) {
	commonDir, err := runGit(ctx, repoRoot, "rev-parse", "--git-common-dir")
	if err != nil || commonDir == "" {
		return
	}
	if !filepath.IsAbs(commonDir) {
		commonDir = filepath.Join(repoRoot, commonDir)
	}
	worktreesDir := filepath.Join(commonDir, "worktrees")
	entries, readErr := os.ReadDir(worktreesDir)
	if readErr != nil {
		return
	}
	absWT, absErr := filepath.Abs(wtDir)
	if absErr != nil {
		absWT = wtDir
	}
	want := filepath.Clean(filepath.Join(absWT, ".git"))
	wantEval := ""
	if resolved, evalErr := filepath.EvalSymlinks(absWT); evalErr == nil {
		wantEval = filepath.Clean(filepath.Join(resolved, ".git"))
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		entryDir := filepath.Join(worktreesDir, entry.Name())
		raw, gErr := os.ReadFile(filepath.Join(entryDir, "gitdir"))
		if gErr != nil {
			continue
		}
		got := strings.TrimSpace(string(raw))
		if got == "" {
			continue
		}
		if !filepath.IsAbs(got) {
			got = filepath.Join(entryDir, got)
		}
		gotClean := filepath.Clean(got)
		gotEval := ""
		if resolved, evalErr := filepath.EvalSymlinks(filepath.Dir(gotClean)); evalErr == nil {
			gotEval = filepath.Clean(filepath.Join(resolved, filepath.Base(gotClean)))
		}
		if gotClean == want || (wantEval != "" && gotClean == wantEval) || (gotEval != "" && (gotEval == want || (wantEval != "" && gotEval == wantEval))) {
			_ = os.RemoveAll(entryDir)
			return
		}
	}
}

func gitDiffNameStatus(ctx context.Context, repoRoot, baseRef, headRef string) ([]gitFileChange, error) {
	// -z and --no-renames give unambiguous NUL-delimited status and raw paths (including paths with spaces/metacharacters).
	cmd := gitutil.Command(ctx, repoRoot, "diff", "--name-status", "--no-renames", "-z", baseRef+".."+headRef)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git diff --name-status %s..%s: %w", baseRef, headRef, err)
	}
	if len(out) == 0 {
		return []gitFileChange{}, nil
	}
	parts := bytes.Split(out, []byte{0})
	changes := []gitFileChange{}
	for i := 0; i+1 < len(parts); i += 2 {
		status := strings.TrimSpace(string(parts[i]))
		path := filepath.ToSlash(string(parts[i+1]))
		if status == "" || path == "" {
			continue
		}
		changes = append(changes, gitFileChange{Status: status, Path: path})
	}
	return changes, nil
}

func gitTreeEntryMode(ctx context.Context, repoRoot, ref, relPath string) (string, bool) {
	cmd := gitutil.Command(ctx, repoRoot, "--literal-pathspecs", "ls-tree", "--full-tree", "-z", ref, "--", filepath.ToSlash(relPath))
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return "", false
	}
	entry := bytes.SplitN(out, []byte{0}, 2)[0]
	tabIdx := bytes.IndexByte(entry, '\t')
	if tabIdx <= 0 {
		return "", false
	}
	meta := strings.Fields(string(entry[:tabIdx]))
	if len(meta) < 1 {
		return "", false
	}
	return meta[0], true
}

func gitDiffUnifiedZero(ctx context.Context, repoRoot, baseRef, headRef string) (string, error) {
	return runGit(ctx, repoRoot, "diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", baseRef+".."+headRef)
}

func gitDiffBinaryFiles(ctx context.Context, repoRoot, baseRef, headRef string) ([]string, error) {
	cmd := gitutil.Command(ctx, repoRoot, "diff", "--numstat", "--no-renames", "--no-ext-diff", "--no-textconv", "-z", baseRef+".."+headRef)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git diff --numstat %s..%s: %w", baseRef, headRef, err)
	}
	var binaries []string
	for _, raw := range bytes.Split(out, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		entry := string(raw)
		if !strings.HasPrefix(entry, "-\t-\t") {
			continue
		}
		rel := strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(entry, "-\t-\t")), "./")
		if rel != "" {
			binaries = append(binaries, rel)
		}
	}
	sort.Strings(binaries)
	return binaries, nil
}
