package migrate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/mattpjohnston/latis/internal/plan"
)

type gitFileChange struct {
	Status string // A, M, D, T, etc.
	Path   string
}

func runGit(ctx context.Context, repoRoot string, args ...string) (string, error) {
	fullArgs := append([]string{"-C", repoRoot}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return strings.TrimSpace(string(out)), fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func gitStatusPorcelain(ctx context.Context, repoRoot string) (string, error) {
	return runGit(ctx, repoRoot, "status", "--porcelain")
}

func gitVerifyRepoClean(ctx context.Context, repoRoot string) error {
	if _, err := runGit(ctx, repoRoot, "rev-parse", "--is-inside-work-tree"); err != nil {
		return fmt.Errorf("repository %s is not a git work tree: %w", repoRoot, err)
	}
	status, err := gitStatusPorcelain(ctx, repoRoot)
	if err != nil {
		return err
	}
	if status != "" {
		return fmt.Errorf("git working tree in %s is dirty; commit or stash changes before running latis migrate", repoRoot)
	}
	return nil
}

// gitListLocalBranches returns a map of short branch name -> commit SHA for all refs/heads/*.
func gitListLocalBranches(ctx context.Context, repoRoot string) (map[string]string, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", repoRoot, "for-each-ref", "--format=%(refname:short)%00%(objectname)%00", "refs/heads")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git for-each-ref refs/heads: %w", err)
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

// primaryHeadState captures whether the primary checkout HEAD is symbolic or detached
// along with its resolved commit SHA.
type primaryHeadState struct {
	symbolicBranch string // local branch name when symbolic; "" when detached
	commitSHA      string
}

func (p primaryHeadState) describe() string {
	short := p.commitSHA
	if len(short) > 12 {
		short = short[:12]
	}
	if p.symbolicBranch != "" {
		if short == "" {
			return fmt.Sprintf("unborn branch %s", p.symbolicBranch)
		}
		return fmt.Sprintf("branch %s (%s)", p.symbolicBranch, short)
	}
	if short == "" {
		return "detached HEAD (unknown)"
	}
	return fmt.Sprintf("detached HEAD (%s)", short)
}

func gitCapturePrimaryHead(ctx context.Context, repoRoot string) primaryHeadState {
	branch, isSym := gitCurrentBranch(ctx, repoRoot)
	sha, _ := gitRevParse(ctx, repoRoot, "HEAD")
	if !isSym {
		branch = ""
	}
	return primaryHeadState{
		symbolicBranch: branch,
		commitSHA:      sha,
	}
}

func gitRestorePrimaryHead(ctx context.Context, repoRoot string, want primaryHeadState) error {
	cur := gitCapturePrimaryHead(ctx, repoRoot)
	if cur.symbolicBranch == want.symbolicBranch && cur.commitSHA == want.commitSHA {
		return nil
	}
	// Fail closed if primary working tree has dirty uncommitted changes so we never discard user work.
	status, err := gitStatusPorcelain(ctx, repoRoot)
	if err != nil {
		return err
	}
	if status != "" {
		return fmt.Errorf("primary checkout has uncommitted changes; refusing to switch HEAD from %s to %s", cur.describe(), want.describe())
	}
	if want.symbolicBranch != "" {
		_, err = runGit(ctx, repoRoot, "checkout", "-q", want.symbolicBranch)
		return err
	}
	if want.commitSHA != "" {
		_, err = runGit(ctx, repoRoot, "checkout", "--detach", "-q", want.commitSHA)
		return err
	}
	return nil
}

func gitHasRemote(ctx context.Context, repoRoot, remote string) bool {
	_, err := runGit(ctx, repoRoot, "remote", "get-url", remote)
	return err == nil
}

func gitPushBranch(ctx context.Context, repoRoot, remote, branch string) error {
	_, err := runGit(ctx, repoRoot, "push", "-u", remote, branch)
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

func gitSavePreservedRef(ctx context.Context, repoRoot, branch, sha string) {
	if branch == "" || sha == "" {
		return
	}
	_, _ = runGit(ctx, repoRoot, "update-ref", "refs/latis/preserved/"+branch, sha)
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

func gitRestoreProtectedBranch(ctx context.Context, repoRoot, branch, wantSHA, gotSHA string) error {
	if branch == "" || wantSHA == "" {
		return nil
	}
	if gotSHA != "" && gotSHA != wantSHA {
		gitSavePreservedRef(ctx, repoRoot, branch, gotSHA)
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
	if status == "" {
		_, err = runGit(ctx, repoRoot, "reset", "--hard", "-q", wantSHA)
		return err
	}
	// Primary checkout has uncommitted changes that do not match wantSHA:
	// restore the branch ref without discarding working-tree files and report the warning.
	if err := gitForceBranch(ctx, repoRoot, branch, wantSHA); err != nil {
		return err
	}
	return fmt.Errorf("restored ref %s to %s (preserved %s at refs/latis/preserved/%s) without resetting dirty primary working tree", branch, shortSHA(wantSHA), shortSHA(gotSHA), branch)
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

func gitAddWorktree(ctx context.Context, repoRoot, wtDir, branch, baseRef string) error {
	_, err := runGit(ctx, repoRoot, "worktree", "add", "--force", "-B", branch, wtDir, baseRef)
	return err
}

func gitRemoveWorktree(ctx context.Context, repoRoot, wtDir string) {
	_, _ = runGit(ctx, repoRoot, "worktree", "remove", "--force", wtDir)
	_, _ = runGit(ctx, repoRoot, "worktree", "prune")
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

func gitCommitWorkingTree(ctx context.Context, repoRoot, message string) (bool, error) {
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
	commitArgs := []string{"-c", "commit.gpgsign=false"}
	if name, _ := runGit(ctx, repoRoot, "config", "user.name"); name == "" {
		commitArgs = append(commitArgs, "-c", "user.name=Latis")
	}
	if email, _ := runGit(ctx, repoRoot, "config", "user.email"); email == "" {
		commitArgs = append(commitArgs, "-c", "user.email=latis@local")
	}
	commitArgs = append(commitArgs, "commit", "-m", message)
	if _, err := runGit(ctx, repoRoot, commitArgs...); err != nil {
		return false, err
	}
	return true, nil
}

func gitSquashOntoBase(ctx context.Context, repoRoot, baseSHA, message string) (string, error) {
	headSHA, err := gitRevParse(ctx, repoRoot, "HEAD")
	if err != nil {
		return "", err
	}
	if headSHA == baseSHA {
		return "", errors.New("no commits above base branch to squash")
	}
	if _, err := runGit(ctx, repoRoot, "reset", "--soft", baseSHA); err != nil {
		return "", err
	}
	commitArgs := []string{"-c", "commit.gpgsign=false"}
	if name, _ := runGit(ctx, repoRoot, "config", "user.name"); name == "" {
		commitArgs = append(commitArgs, "-c", "user.name=Latis")
	}
	if email, _ := runGit(ctx, repoRoot, "config", "user.email"); email == "" {
		commitArgs = append(commitArgs, "-c", "user.email=latis@local")
	}
	commitArgs = append(commitArgs, "commit", "-m", message)
	if _, err := runGit(ctx, repoRoot, commitArgs...); err != nil {
		return "", err
	}
	return gitRevParse(ctx, repoRoot, "HEAD")
}

func gitDiffNameStatus(ctx context.Context, repoRoot, baseRef, headRef string) ([]gitFileChange, error) {
	// -z and --no-renames give unambiguous NUL-delimited status and raw paths (including paths with spaces/metacharacters).
	cmd := exec.CommandContext(ctx, "git", "-C", repoRoot, "diff", "--name-status", "--no-renames", "-z", baseRef+".."+headRef)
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
	cmd := exec.CommandContext(ctx, "git", "-C", repoRoot, "ls-tree", "-z", ref, "--", filepath.ToSlash(relPath))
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

func gitShowFileBytes(ctx context.Context, repoRoot, ref, relPath string) ([]byte, bool) {
	cmd := exec.CommandContext(ctx, "git", "-C", repoRoot, "show", ref+":"+filepath.ToSlash(relPath))
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, false
	}
	return stdout.Bytes(), true
}

func gitDiffUnifiedZero(ctx context.Context, repoRoot, baseRef, headRef string) (string, error) {
	return runGit(ctx, repoRoot, "diff", "--unified=0", "--no-color", baseRef+".."+headRef)
}

// openPullRequest enforces that pull requests are only opened for deterministically verified steps
// whose committed fix actually lives on step.Branch above step.BaseBranch.
// pushBase must only be true when step.BaseBranch was verified by this run.
func openPullRequest(ctx context.Context, repoRoot string, step plan.Step, rep StepReport, pushBase bool) (string, error) {
	if rep.Status != StatusVerified || !rep.Verified || rep.CommitSHA == "" {
		return "", fmt.Errorf("refusing to open PR for unverified step %s (status=%s)", step.ID, rep.Status)
	}
	if step.Branch == "" || step.BaseBranch == "" {
		return "", fmt.Errorf("step %s has no git branch metadata for PR creation", step.ID)
	}
	if len(rep.Attempts) == 0 || !rep.Attempts[len(rep.Attempts)-1].Passed {
		return "", fmt.Errorf("refusing to open PR for step %s: latest attempt did not pass", step.ID)
	}
	lastAttempt := rep.Attempts[len(rep.Attempts)-1]
	for _, chk := range lastAttempt.Checks {
		if !chk.Passed {
			return "", fmt.Errorf("refusing to open PR for step %s: check %s failed", step.ID, chk.Name)
		}
	}

	branchSHA, err := gitRevParse(ctx, repoRoot, "refs/heads/"+step.Branch)
	if err != nil {
		return "", fmt.Errorf("refusing to open PR for step %s: branch %s missing (%w)", step.ID, step.Branch, err)
	}
	if branchSHA != rep.CommitSHA {
		return "", fmt.Errorf("refusing to open PR for step %s: branch %s is at %s, expected verified commit %s", step.ID, step.Branch, branchSHA, rep.CommitSHA)
	}
	baseSHA, err := gitRevParse(ctx, repoRoot, step.BaseBranch)
	if err != nil {
		return "", fmt.Errorf("refusing to open PR for step %s: base branch %s missing (%w)", step.ID, step.BaseBranch, err)
	}
	if branchSHA == baseSHA || !gitIsAncestor(ctx, repoRoot, baseSHA, branchSHA) {
		return "", fmt.Errorf("refusing to open PR for step %s: branch %s does not advance %s", step.ID, step.Branch, step.BaseBranch)
	}

	if gitHasRemote(ctx, repoRoot, "origin") {
		if pushBase && strings.HasPrefix(step.BaseBranch, "pqc/") && gitRefExists(ctx, repoRoot, "refs/heads/"+step.BaseBranch) {
			if pushErr := gitPushBranch(ctx, repoRoot, "origin", step.BaseBranch); pushErr != nil {
				return "", fmt.Errorf("push base branch %s before gh pr create: %w", step.BaseBranch, pushErr)
			}
		}
		if pushErr := gitPushBranch(ctx, repoRoot, "origin", step.Branch); pushErr != nil {
			return "", fmt.Errorf("push step branch %s before gh pr create: %w", step.Branch, pushErr)
		}
	}

	var body strings.Builder
	fmt.Fprintf(&body, "## Summary\n\n")
	fmt.Fprintf(&body, "Autonomous Latis post-quantum remediation for wave %d step `%s`.\n\n", step.Wave, step.ID)
	fmt.Fprintf(&body, "- Branch: `%s`\n", step.Branch)
	fmt.Fprintf(&body, "- Base branch: `%s`\n", step.BaseBranch)
	fmt.Fprintf(&body, "- Verified commit: `%s`\n", rep.CommitSHA)
	fmt.Fprintf(&body, "- Target files: %s\n\n", strings.Join(step.Files, ", "))
	body.WriteString("## Deterministic verification\n\n")
	for _, chk := range lastAttempt.Checks {
		verdict := "failed"
		if chk.Passed {
			verdict = "passed"
		}
		fmt.Fprintf(&body, "- `%s`: %s\n", chk.Name, verdict)
	}

	title := fmt.Sprintf("pqc(wave-%d): %s", step.Wave, step.Title)
	cmd := exec.CommandContext(ctx, "gh", "pr", "create",
		"--base", step.BaseBranch,
		"--head", step.Branch,
		"--title", title,
		"--body", body.String(),
	)
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("gh pr create for %s failed: %w (%s)", step.ID, err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func openGatePullRequest(ctx context.Context, repoRoot, baseBranch, gateBranch string, files []string) (string, error) {
	if gitHasRemote(ctx, repoRoot, "origin") {
		if pushErr := gitPushBranch(ctx, repoRoot, "origin", gateBranch); pushErr != nil {
			return "", fmt.Errorf("push gate branch %s before gh pr create: %w", gateBranch, pushErr)
		}
	}
	body := fmt.Sprintf("Installs the Latis post-quantum PR downgrade gate via `latis init`.\n\nFiles:\n- %s\n", strings.Join(files, "\n- "))
	cmd := exec.CommandContext(ctx, "gh", "pr", "create",
		"--base", baseBranch,
		"--head", gateBranch,
		"--title", "ci: install Latis PQC downgrade gate",
		"--body", body,
	)
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("gh pr create for %s failed: %w (%s)", gateBranch, err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}
