package migrate

import (
	"bytes"
	"context"
	"errors"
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
	return runGitWithEnv(ctx, repoRoot, nil, args...)
}

func runGitWithEnv(ctx context.Context, repoRoot string, extraEnv []string, args ...string) (string, error) {
	cmd := gitutil.Command(ctx, repoRoot, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(cmd.Env, extraEnv...)
	}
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

func gitCommitDateEnv(getenv func(string) string) []string {
	if getenv == nil {
		return nil
	}
	var env []string
	if v := getenv("GIT_AUTHOR_DATE"); v != "" {
		env = append(env, "GIT_AUTHOR_DATE="+v)
	}
	if v := getenv("GIT_COMMITTER_DATE"); v != "" {
		env = append(env, "GIT_COMMITTER_DATE="+v)
	}
	return env
}

func gitCommitIdentityArgs(ctx context.Context, repoRoot string) []string {
	args := []string{"-c", "commit.gpgsign=false"}
	if name, _ := runGit(ctx, repoRoot, "config", "user.name"); name == "" {
		args = append(args, "-c", "user.name=Latis")
	}
	if email, _ := runGit(ctx, repoRoot, "config", "user.email"); email == "" {
		args = append(args, "-c", "user.email=latis@local")
	}
	return args
}

func runGitStdout(ctx context.Context, repoRoot string, args ...string) (string, error) {
	cmd := gitutil.Command(ctx, repoRoot, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", gitutil.FormatHelperError(gitOpLabel(args), err, stderr.String(), gitReadOnlyHint(args))
	}
	return strings.TrimSpace(stdout.String()), nil
}

func gitStatusPorcelain(ctx context.Context, repoRoot string) (string, error) {
	return runGitStdout(ctx, repoRoot, "status", "--porcelain")
}

func gitStatusTrackedPorcelain(ctx context.Context, repoRoot string) (string, error) {
	return runGitStdout(ctx, repoRoot, "status", "--porcelain", "--untracked-files=no")
}

// gitListUntrackedFiles returns slash-normalized paths of non-ignored untracked files
// in repoRoot using NUL-delimited plumbing output.
func gitListUntrackedFiles(ctx context.Context, repoRoot string) (map[string]bool, error) {
	cmd := gitutil.Command(ctx, repoRoot, "ls-files", "--others", "--exclude-standard", "-z")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files --others: %w", err)
	}
	files := map[string]bool{}
	for _, raw := range bytes.Split(out, []byte{0}) {
		rel := strings.TrimPrefix(filepath.ToSlash(string(raw)), "./")
		if rel != "" {
			files[rel] = true
		}
	}
	return files, nil
}

func diffNewUntracked(current, initial map[string]bool) []string {
	var added []string
	for rel := range current {
		if !initial[rel] {
			added = append(added, rel)
		}
	}
	sort.Strings(added)
	return added
}

func gitVerifyRepoClean(ctx context.Context, repoRoot string) error {
	if _, err := runGit(ctx, repoRoot, "rev-parse", "--is-inside-work-tree"); err != nil {
		return fmt.Errorf("repository %s is not a git work tree: %w", repoRoot, err)
	}
	status, err := gitStatusTrackedPorcelain(ctx, repoRoot)
	if err != nil {
		return err
	}
	if status != "" {
		return fmt.Errorf("git working tree in %s is dirty; commit or stash tracked changes before running latis migrate", repoRoot)
	}
	return nil
}

func gitListRefs(ctx context.Context, repoRoot, format, prefix string) (map[string]string, error) {
	cmd := gitutil.Command(ctx, repoRoot, "for-each-ref", "--format="+format, prefix)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git for-each-ref %s: %w", prefix, err)
	}
	refs := map[string]string{}
	parts := bytes.Split(out, []byte{0})
	for i := 0; i+1 < len(parts); i += 2 {
		name := strings.TrimSpace(string(parts[i]))
		sha := strings.TrimSpace(string(parts[i+1]))
		if name != "" && sha != "" {
			refs[name] = sha
		}
	}
	return refs, nil
}

// gitListLocalBranches returns a map of short branch name -> commit SHA for all refs/heads/*.
func gitListLocalBranches(ctx context.Context, repoRoot string) (map[string]string, error) {
	return gitListRefs(ctx, repoRoot, "%(refname:short)%00%(objectname)%00", "refs/heads")
}

// gitListReplaceRefs returns a map of full ref name -> object SHA for all refs/replace/*.
func gitListReplaceRefs(ctx context.Context, repoRoot string) (map[string]string, error) {
	return gitListRefs(ctx, repoRoot, "%(refname)%00%(objectname)%00", "refs/replace")
}

func gitCommonDir(ctx context.Context, repoRoot string) (string, error) {
	raw, err := runGit(ctx, repoRoot, "rev-parse", "--git-common-dir")
	if err != nil {
		return "", err
	}
	if filepath.IsAbs(raw) {
		return filepath.Clean(raw), nil
	}
	return filepath.Clean(filepath.Join(repoRoot, raw)), nil
}

func gitHashObjectBytes(ctx context.Context, repoRoot string, data []byte) (string, error) {
	cmd := gitutil.Command(ctx, repoRoot, "hash-object", "-w", "--stdin")
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", gitutil.FormatHelperError("git hash-object", err, string(out), "")
	}
	return strings.TrimSpace(string(out)), nil
}

func gitHasRemote(ctx context.Context, repoRoot, remote string) bool {
	_, err := runGit(ctx, repoRoot, "remote", "get-url", remote)
	return err == nil
}

func gitHasAnyRemote(ctx context.Context, repoRoot string) bool {
	out, err := runGit(ctx, repoRoot, "remote")
	return err == nil && strings.TrimSpace(out) != ""
}

func gitLSRemoteBranch(ctx context.Context, repoRoot, remote, branch string) (string, bool, error) {
	ref := "refs/heads/" + branch
	out, err := runGit(ctx, repoRoot, "ls-remote", "--heads", remote, ref)
	if err != nil {
		return "", false, err
	}
	if out == "" {
		return "", false, nil
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == ref {
			return fields[0], true, nil
		}
	}
	return "", false, nil
}

// gitPushCommitRef pushes an exact verified commit SHA to refs/heads/<branch> on remote.
func gitPushCommitRef(ctx context.Context, repoRoot, remote, commitSHA, branch string) error {
	if commitSHA == "" || branch == "" {
		return errors.New("commit SHA and branch name are required for push")
	}
	_, err := runGit(ctx, repoRoot, "push", "-u", remote, commitSHA+":refs/heads/"+branch)
	return err
}

// gitPushCommitRefWithLease updates refs/heads/<branch> on remote only if it still points at expectedRemoteSHA.
func gitPushCommitRefWithLease(ctx context.Context, repoRoot, remote, commitSHA, branch, expectedRemoteSHA string) error {
	if commitSHA == "" || branch == "" || expectedRemoteSHA == "" {
		return errors.New("commit SHA, branch name, and expected remote SHA are required for lease push")
	}
	lease := fmt.Sprintf("--force-with-lease=refs/heads/%s:%s", branch, expectedRemoteSHA)
	_, err := runGit(ctx, repoRoot, "push", lease, "-u", remote, commitSHA+":refs/heads/"+branch)
	return err
}

// gitPushCommitRefIfAbsent creates refs/heads/<branch> on remote using an empty-expectation lease
// so concurrent remote creation cannot bypass expected-lease checks.
func gitPushCommitRefIfAbsent(ctx context.Context, repoRoot, remote, commitSHA, branch string) error {
	if commitSHA == "" || branch == "" {
		return errors.New("commit SHA and branch name are required for absent-lease push")
	}
	lease := fmt.Sprintf("--force-with-lease=refs/heads/%s:", branch)
	_, err := runGit(ctx, repoRoot, "push", lease, "-u", remote, commitSHA+":refs/heads/"+branch)
	return err
}

func gitDeleteBranchRef(ctx context.Context, repoRoot, branch string) {
	if branch == "" {
		return
	}
	// Never delete a branch that primary checkout HEAD currently points at.
	if curBranch, isSym := gitCurrentBranch(ctx, repoRoot); isSym && curBranch == branch {
		return
	}
	_, _ = runGit(ctx, repoRoot, "update-ref", "-d", "refs/heads/"+branch)
}

// gitCurrentBranch returns the checked-out local branch name and true, or ("", false) on detached HEAD.
func gitCurrentBranch(ctx context.Context, repoRoot string) (string, bool) {
	branch, err := runGit(ctx, repoRoot, "symbolic-ref", "--short", "HEAD")
	if err != nil || branch == "" {
		return "", false
	}
	return branch, true
}

func gitRefExists(ctx context.Context, repoRoot, ref string) bool {
	_, err := runGit(ctx, repoRoot, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	return err == nil
}

func gitRevParse(ctx context.Context, repoRoot, ref string) (string, error) {
	return runGit(ctx, repoRoot, "rev-parse", "--verify", ref)
}

func gitIsAncestor(ctx context.Context, repoRoot, ancestor, descendant string) bool {
	_, err := runGit(ctx, repoRoot, "merge-base", "--is-ancestor", ancestor, descendant)
	return err == nil
}

func gitForceBranch(ctx context.Context, repoRoot, branch, sha string) error {
	if branch == "" || sha == "" {
		return nil
	}
	_, err := runGit(ctx, repoRoot, "update-ref", "refs/heads/"+branch, sha)
	return err
}

// gitSavePreservedRef saves sha at both refs/latis/preserved/<branch> (latest) and a unique
// collision-free refs/latis/preserved/<branch>-<shortSHA> so later runs never overwrite earlier user commits.
func gitSavePreservedRef(ctx context.Context, repoRoot, branch, sha string) string {
	if branch == "" || sha == "" {
		return ""
	}
	_, _ = runGit(ctx, repoRoot, "update-ref", "refs/latis/preserved/"+branch, sha)
	uniqueRef := "refs/latis/preserved/" + branch + "-" + gitutil.ShortSHA(sha)
	_, _ = runGit(ctx, repoRoot, "update-ref", uniqueRef, sha)
	return uniqueRef
}

// gitSavePreservedRefChecked writes the collision-free preservation ref
// refs/latis/preserved/<branch>-<shortSHA>, verifies it resolves to sha, and fails closed on error.
func gitSavePreservedRefChecked(ctx context.Context, repoRoot, branch, sha string) (string, error) {
	if branch == "" || sha == "" {
		return "", nil
	}
	uniqueRef := "refs/latis/preserved/" + branch + "-" + gitutil.ShortSHA(sha)
	if _, err := runGit(ctx, repoRoot, "update-ref", uniqueRef, sha); err != nil {
		return "", err
	}
	gotSHA, revErr := gitRevParse(ctx, repoRoot, uniqueRef)
	if revErr != nil {
		return "", fmt.Errorf("verify preserved ref %s: %w", uniqueRef, revErr)
	}
	if gotSHA != sha {
		return "", fmt.Errorf("verify preserved ref %s: got %q want %q", uniqueRef, gotSHA, sha)
	}
	_, _ = runGit(ctx, repoRoot, "update-ref", "refs/latis/preserved/"+branch, sha)
	return uniqueRef, nil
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

func gitCommitTouchesPaths(ctx context.Context, repoRoot, wantSHA, gotSHA string, paths map[string]bool) bool {
	if len(paths) == 0 || gotSHA == "" || gotSHA == wantSHA {
		return false
	}
	changes, err := gitDiffNameStatus(ctx, repoRoot, wantSHA, gotSHA)
	if err != nil {
		// Fail safe: if the diff cannot be inspected, assume it may touch pre-existing
		// untracked paths so reset --mixed is used instead of reset --hard.
		return true
	}
	for _, ch := range changes {
		if paths[filepath.ToSlash(ch.Path)] {
			return true
		}
	}
	return false
}

func gitRestoreProtectedBranch(ctx context.Context, repoRoot, branch, wantSHA, gotSHA string, initialPrimaryUntracked map[string]bool) error {
	if branch == "" || wantSHA == "" {
		return nil
	}
	uniqueRef := ""
	if gotSHA != "" && gotSHA != wantSHA {
		uniqueRef = gitSavePreservedRef(ctx, repoRoot, branch, gotSHA)
	}
	curBranch, curSym := gitCurrentBranch(ctx, repoRoot)
	if !curSym || curBranch != branch {
		return gitForceBranch(ctx, repoRoot, branch, wantSHA)
	}
	// Primary checkout is currently on this protected base branch.
	if gitWorkingTreeMatchesCommit(ctx, repoRoot, wantSHA) {
		return gitForceBranch(ctx, repoRoot, branch, wantSHA)
	}
	status, err := gitStatusPorcelain(ctx, repoRoot)
	if err != nil {
		return err
	}
	touchesUserUntracked := gitCommitTouchesPaths(ctx, repoRoot, wantSHA, gotSHA, initialPrimaryUntracked)
	if status == "" && !touchesUserUntracked {
		_, err = runGit(ctx, repoRoot, "reset", "--hard", "-q", wantSHA)
		return err
	}
	// Primary checkout has uncommitted changes OR gotSHA committed a pre-existing user
	// untracked file: use mixed reset so refs/heads/<branch> AND the index return to wantSHA
	// (never leaving poisoned files staged in the index) without deleting working-tree files.
	if _, err := runGit(ctx, repoRoot, "reset", "--mixed", "-q", wantSHA); err != nil {
		return err
	}
	if uniqueRef == "" {
		uniqueRef = "refs/latis/preserved/" + branch
	}
	return fmt.Errorf("restored ref and index of %s to %s (preserved %s at %s) without deleting dirty primary working-tree files", branch, gitutil.ShortSHA(wantSHA), gitutil.ShortSHA(gotSHA), uniqueRef)
}

func gitAddWorktree(ctx context.Context, repoRoot, wtDir, branch, baseRef string) error {
	_, err := runGit(ctx, repoRoot, "worktree", "add", "--force", "-B", branch, wtDir, baseRef)
	return err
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

func gitResetWorktreeToBranch(ctx context.Context, wtDir, branch, sha string) {
	_, _ = runGit(ctx, wtDir, "reset", "--hard")
	_, _ = runGit(ctx, wtDir, "clean", "-fd")
	if branch != "" && sha != "" {
		_, _ = runGit(ctx, wtDir, "checkout", "-B", branch, sha)
	}
}

func gitRestoreOrDeleteBranch(ctx context.Context, repoRoot, branch, priorBranchSHA string) {
	if branch == "" {
		return
	}
	if priorBranchSHA != "" {
		_, _ = runGit(ctx, repoRoot, "update-ref", "refs/heads/"+branch, priorBranchSHA)
	} else {
		_, _ = runGit(ctx, repoRoot, "branch", "-D", branch)
	}
}

func gitCommitWorkingTree(ctx context.Context, repoRoot, message string, getenv func(string) string) (bool, error) {
	status, err := runGit(ctx, repoRoot, "status", "--porcelain")
	if err != nil {
		return false, err
	}
	if status == "" {
		return false, nil
	}
	if _, err := runGit(ctx, repoRoot, "add", "-A"); err != nil {
		return false, err
	}
	commitArgs := append(gitCommitIdentityArgs(ctx, repoRoot), "commit", "--no-verify", "-m", message)
	if _, err := runGitWithEnv(ctx, repoRoot, gitCommitDateEnv(getenv), commitArgs...); err != nil {
		return false, err
	}
	return true, nil
}

// gitSquashOntoBasePlumbing builds the squashed commit directly from the pre-verified
// verifiedTreeSHA using hook-free git plumbing (commit-tree + atomic compare-and-swap update-ref)
// against expectedStepSHA and asserts tree equality throughout.
func gitSquashOntoBasePlumbing(ctx context.Context, repoRoot, wtDir, branch, baseSHA, expectedStepSHA, verifiedTreeSHA, message string, getenv func(string) string) (string, error) {
	if expectedStepSHA == "" || verifiedTreeSHA == "" {
		return "", errors.New("verified commit SHA and tree SHA are required before squash")
	}
	if expectedStepSHA == baseSHA {
		return "", errors.New("no commits above base branch to squash")
	}
	headSHA, err := gitRevParse(ctx, wtDir, "HEAD")
	if err != nil {
		return "", err
	}
	if headSHA != expectedStepSHA {
		return "", fmt.Errorf("worktree HEAD %s drifted from verified commit %s before squash", headSHA, expectedStepSHA)
	}
	branchSHA, err := gitRevParse(ctx, repoRoot, "refs/heads/"+branch)
	if err != nil {
		return "", err
	}
	if branchSHA != expectedStepSHA {
		return "", fmt.Errorf("step branch %s moved from verified commit %s to %s before squash", branch, expectedStepSHA, branchSHA)
	}
	curTree, err := gitRevParse(ctx, wtDir, expectedStepSHA+"^{tree}")
	if err != nil {
		return "", err
	}
	if curTree != verifiedTreeSHA {
		return "", fmt.Errorf("verified commit %s tree %s drifted from expected tree %s before squash", expectedStepSHA, curTree, verifiedTreeSHA)
	}

	commitArgs := append(gitCommitIdentityArgs(ctx, repoRoot), "commit-tree", verifiedTreeSHA, "-p", baseSHA, "-m", message)
	newSHA, err := runGitWithEnv(ctx, repoRoot, gitCommitDateEnv(getenv), commitArgs...)
	if err != nil {
		return "", err
	}

	squashedTree, err := gitRevParse(ctx, repoRoot, newSHA+"^{tree}")
	if err != nil {
		return "", err
	}
	if squashedTree != verifiedTreeSHA {
		return "", fmt.Errorf("squashed commit %s has tree %s, expected verified tree %s", newSHA, squashedTree, verifiedTreeSHA)
	}

	// Compare-and-swap update-ref refuses to overwrite refs/heads/<branch> if anything moved it
	// off expectedStepSHA between verification and squash.
	if _, err := runGit(ctx, repoRoot, "update-ref", "refs/heads/"+branch, newSHA, expectedStepSHA); err != nil {
		return "", fmt.Errorf("atomic branch update for %s failed (ref moved off %s): %w", branch, gitutil.ShortSHA(expectedStepSHA), err)
	}
	_, _ = runGit(ctx, wtDir, "reset", "--hard", "-q", newSHA)
	return newSHA, nil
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
