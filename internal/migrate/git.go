package migrate

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/mattpjohnston/latis/internal/plan"
)

func runGit(ctx context.Context, repoRoot string, args ...string) (string, error) {
	fullArgs := append([]string{"-C", repoRoot}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return strings.TrimSpace(string(out)), fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func gitVerifyRepoClean(ctx context.Context, repoRoot string) error {
	if _, err := runGit(ctx, repoRoot, "rev-parse", "--is-inside-work-tree"); err != nil {
		return fmt.Errorf("repository %s is not a git work tree: %w", repoRoot, err)
	}
	status, err := runGit(ctx, repoRoot, "status", "--porcelain")
	if err != nil {
		return err
	}
	if status != "" {
		return fmt.Errorf("git working tree in %s is dirty; commit or stash changes before running latis migrate", repoRoot)
	}
	return nil
}

func gitCurrentRef(ctx context.Context, repoRoot string) (string, error) {
	branch, err := runGit(ctx, repoRoot, "symbolic-ref", "--short", "HEAD")
	if err == nil && branch != "" {
		return branch, nil
	}
	return runGit(ctx, repoRoot, "rev-parse", "HEAD")
}

func gitRefExists(ctx context.Context, repoRoot, ref string) bool {
	_, err := runGit(ctx, repoRoot, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	return err == nil
}

func gitRevParse(ctx context.Context, repoRoot, ref string) (string, error) {
	return runGit(ctx, repoRoot, "rev-parse", "--verify", ref)
}

func gitCheckoutNewBranch(ctx context.Context, repoRoot, branch, baseRef string) error {
	_, err := runGit(ctx, repoRoot, "checkout", "-B", branch, baseRef)
	return err
}

func gitCheckoutRef(ctx context.Context, repoRoot, ref string) error {
	_, err := runGit(ctx, repoRoot, "checkout", ref)
	return err
}

func gitDiscardAndCleanupBranch(ctx context.Context, repoRoot, origRef, branch, priorBranchSHA string) {
	_, _ = runGit(ctx, repoRoot, "reset", "--hard")
	_, _ = runGit(ctx, repoRoot, "clean", "-fd")
	if origRef != "" {
		_, _ = runGit(ctx, repoRoot, "checkout", origRef)
	}
	if branch == "" || branch == origRef {
		return
	}
	if priorBranchSHA != "" {
		_, _ = runGit(ctx, repoRoot, "branch", "-f", branch, priorBranchSHA)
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

func gitChangedFilesRange(ctx context.Context, repoRoot, baseRef, headRef string) ([]string, error) {
	out, err := runGit(ctx, repoRoot, "diff", "--name-only", baseRef+".."+headRef)
	if err != nil {
		return nil, err
	}
	if out == "" {
		return []string{}, nil
	}
	files := []string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			files = append(files, line)
		}
	}
	return files, nil
}

func gitDiffUnifiedZero(ctx context.Context, repoRoot, baseRef, headRef string) (string, error) {
	return runGit(ctx, repoRoot, "diff", "--unified=0", "--no-color", baseRef+".."+headRef)
}

// openPullRequest enforces that pull requests are only opened for deterministically verified steps.
func openPullRequest(ctx context.Context, repoRoot string, step plan.Step, rep StepReport) (string, error) {
	if rep.Status != StatusVerified || !rep.Verified || rep.CommitSHA == "" {
		return "", fmt.Errorf("refusing to open PR for unverified step %s (status=%s)", step.ID, rep.Status)
	}
	if step.Branch == "" || step.BaseBranch == "" {
		return "", fmt.Errorf("step %s has no git branch metadata for PR creation", step.ID)
	}

	var body strings.Builder
	fmt.Fprintf(&body, "## Summary\n\n")
	fmt.Fprintf(&body, "Autonomous Latis post-quantum remediation for wave %d step `%s`.\n\n", step.Wave, step.ID)
	fmt.Fprintf(&body, "- Branch: `%s`\n", step.Branch)
	fmt.Fprintf(&body, "- Base branch: `%s`\n", step.BaseBranch)
	fmt.Fprintf(&body, "- Verified commit: `%s`\n", rep.CommitSHA)
	fmt.Fprintf(&body, "- Target files: %s\n\n", strings.Join(step.Files, ", "))
	body.WriteString("## Deterministic verification\n\n")
	if len(rep.Attempts) > 0 {
		last := rep.Attempts[len(rep.Attempts)-1]
		for _, chk := range last.Checks {
			fmt.Fprintf(&body, "- `%s`: passed\n", chk.Name)
		}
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
