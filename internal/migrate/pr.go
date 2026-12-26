package migrate

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
)

// openPullRequest enforces that pull requests are only opened for deterministically verified steps
// whose exact verified commit and tree live on step.Branch above a verified or origin-matched base.
// verifiedBaseSHA is non-empty only when step.BaseBranch was verified in this run.
// When existing carries PRURL or ExpectedRemoteSHA, an existing remote branch is updated safely
// via --force-with-lease against ExpectedRemoteSHA (or skipped if already at rep.CommitSHA).
// pushedSHA returns the commit SHA pushed to origin when push succeeded, even if gh pr create
// subsequently fails, so callers can persist a recoverable origin lease SHA.
func openPullRequest(
	ctx context.Context,
	repoRoot string,
	step plan.Step,
	rep StepReport,
	verifiedBaseSHA string,
	existing ExistingPR,
	beforePRCreate func(context.Context, PendingPRInfo) error,
) (prURL, pushedSHA string, err error) {
	if rep.Status != StatusVerified || !rep.Verified || rep.CommitSHA == "" || rep.VerifiedTreeSHA == "" {
		return "", "", fmt.Errorf("refusing to open PR for unverified step %s (status=%s)", step.ID, rep.Status)
	}
	if step.Branch == "" || step.BaseBranch == "" {
		return "", "", fmt.Errorf("step %s has no git branch metadata for PR creation", step.ID)
	}
	if len(rep.Attempts) == 0 || !rep.Attempts[len(rep.Attempts)-1].Passed {
		return "", "", fmt.Errorf("refusing to open PR for step %s: latest attempt did not pass", step.ID)
	}
	lastAttempt := rep.Attempts[len(rep.Attempts)-1]
	for _, chk := range lastAttempt.Checks {
		if !chk.Passed {
			return "", "", fmt.Errorf("refusing to open PR for step %s: check %s failed", step.ID, chk.Name)
		}
	}

	branchSHA, err := gitRevParse(ctx, repoRoot, "refs/heads/"+step.Branch)
	if err != nil {
		return "", "", fmt.Errorf("refusing to open PR for step %s: branch %s missing (%w)", step.ID, step.Branch, err)
	}
	if branchSHA != rep.CommitSHA {
		return "", "", fmt.Errorf("refusing to open PR for step %s: branch %s is at %s, expected verified commit %s", step.ID, step.Branch, branchSHA, rep.CommitSHA)
	}
	branchTreeSHA, err := gitRevParse(ctx, repoRoot, branchSHA+"^{tree}")
	if err != nil || branchTreeSHA != rep.VerifiedTreeSHA {
		return "", "", fmt.Errorf("refusing to open PR for step %s: commit %s tree %s does not match verified tree %s", step.ID, branchSHA, branchTreeSHA, rep.VerifiedTreeSHA)
	}
	baseSHA, err := gitRevParse(ctx, repoRoot, step.BaseBranch)
	if err != nil {
		return "", "", fmt.Errorf("refusing to open PR for step %s: base branch %s missing (%w)", step.ID, step.BaseBranch, err)
	}
	if branchSHA == baseSHA || !gitIsAncestor(ctx, repoRoot, baseSHA, branchSHA) {
		return "", "", fmt.Errorf("refusing to open PR for step %s: branch %s does not advance %s", step.ID, step.Branch, step.BaseBranch)
	}

	originURL, originErr := gitutil.SanitizedOriginURL(ctx, repoRoot)
	if originErr != nil {
		return "", "", fmt.Errorf("resolve origin remote before opening PR for %s: %w", step.ID, originErr)
	}
	hasOrigin := gitHasRemote(ctx, repoRoot, "origin")
	if !hasOrigin && gitHasAnyRemote(ctx, repoRoot) {
		return "", "", fmt.Errorf("refusing to open PR for %s: git remote \"origin\" is missing (cannot push verified branch to non-origin remotes)", step.ID)
	}
	if hasOrigin {
		if originURL == "" {
			return "", "", fmt.Errorf("refusing to open PR for %s: origin remote URL is empty", step.ID)
		}
		if verifiedBaseSHA != "" {
			if baseSHA != verifiedBaseSHA {
				return "", "", fmt.Errorf("refusing to push %s: verified base branch %s drifted from %s to %s", step.Branch, step.BaseBranch, gitutil.ShortSHA(verifiedBaseSHA), gitutil.ShortSHA(baseSHA))
			}
		} else {
			// Refuse to push any step whose base branch was neither verified this run nor already
			// present on origin at the exact same commit (prevents unverified local commits from
			// reaching origin as ancestors of step.Branch).
			originBaseSHA, exists, lsErr := gitLSRemoteBranch(ctx, repoRoot, "origin", step.BaseBranch)
			if lsErr != nil {
				return "", "", fmt.Errorf("inspect origin/%s before pushing %s: %w", step.BaseBranch, step.Branch, lsErr)
			}
			if !exists || originBaseSHA != baseSHA {
				return "", "", fmt.Errorf("refusing to push %s: base branch %s (%s) was neither verified in this run nor present on origin at the same commit", step.Branch, step.BaseBranch, gitutil.ShortSHA(baseSHA))
			}
		}
	}

	// Persist durable pending reservation BEFORE any remote git push or gh pr create when the
	// caller supplies a hook (fleet passes it when origin is configured or a prior receipt was origin-bound).
	if beforePRCreate != nil {
		if hookErr := beforePRCreate(ctx, PendingPRInfo{
			StepID:          step.ID,
			Wave:            step.Wave,
			Branch:          step.Branch,
			BaseBranch:      step.BaseBranch,
			CommitSHA:       rep.CommitSHA,
			VerifiedTreeSHA: rep.VerifiedTreeSHA,
			OriginRemoteURL: originURL,
		}); hookErr != nil {
			return "", "", fmt.Errorf("persist pending PR reservation for %s before push/create: %w", step.ID, hookErr)
		}
	}

	if hasOrigin {
		if verifiedBaseSHA != "" {
			if pushErr := gitPushCommitRef(ctx, repoRoot, "origin", verifiedBaseSHA, step.BaseBranch); pushErr != nil {
				return "", "", fmt.Errorf("push base branch %s before gh pr create: %w", step.BaseBranch, pushErr)
			}
		}
		if pushErr := pushBranchForPR(ctx, repoRoot, rep.CommitSHA, step.Branch, existing); pushErr != nil {
			return "", "", fmt.Errorf("push step branch %s before gh pr create: %w", step.Branch, pushErr)
		}
		pushedSHA = rep.CommitSHA
	}

	titlePrefix, remediationLabel := prCopyForStep(step)

	var body strings.Builder
	fmt.Fprintf(&body, "## Summary\n\n")
	fmt.Fprintf(&body, "Autonomous Latis %s for wave %d step `%s`.\n\n", remediationLabel, step.Wave, step.ID)
	fmt.Fprintf(&body, "- Branch: `%s`\n", step.Branch)
	fmt.Fprintf(&body, "- Base branch: `%s`\n", step.BaseBranch)
	fmt.Fprintf(&body, "- Verified commit: `%s`\n", rep.CommitSHA)
	fmt.Fprintf(&body, "- Verified tree: `%s`\n", rep.VerifiedTreeSHA)
	fmt.Fprintf(&body, "- Target files: %s\n\n", strings.Join(step.Files, ", "))
	body.WriteString("## Deterministic verification\n\n")
	for _, chk := range lastAttempt.Checks {
		verdict := "failed"
		if chk.Passed {
			verdict = "passed"
		}
		fmt.Fprintf(&body, "- `%s`: %s\n", chk.Name, verdict)
	}

	title := fmt.Sprintf("%s(wave-%d): %s", titlePrefix, step.Wave, step.Title)
	url, err := runGHPRCreate(ctx, repoRoot, originURL, step.BaseBranch, step.Branch, title, body.String(), step.ID)
	if err != nil {
		if existingURL := strings.TrimSpace(existing.PRURL); existingURL != "" && isGHPRAlreadyExistsError(err) {
			return existingURL, pushedSHA, nil
		}
		return "", pushedSHA, err
	}
	return url, pushedSHA, nil
}

func pushBranchForPR(ctx context.Context, repoRoot, commitSHA, branch string, existing ExistingPR) error {
	if strings.TrimSpace(existing.PRURL) != "" || strings.TrimSpace(existing.ExpectedRemoteSHA) != "" {
		originSHA, exists, lsErr := gitLSRemoteBranch(ctx, repoRoot, "origin", branch)
		if lsErr != nil {
			return fmt.Errorf("inspect origin/%s before pushing replacement branch: %w", branch, lsErr)
		}
		if exists && originSHA == commitSHA {
			return nil
		}
		if exists {
			expectedSHA := strings.TrimSpace(existing.ExpectedRemoteSHA)
			if expectedSHA == "" {
				return fmt.Errorf("refusing to overwrite existing origin/%s without a recorded expected remote SHA", branch)
			}
			if originSHA != expectedSHA {
				return fmt.Errorf("refusing to update origin/%s: lease mismatch (origin at %s, expected %s)", branch, gitutil.ShortSHA(originSHA), gitutil.ShortSHA(expectedSHA))
			}
			return gitPushCommitRefWithLease(ctx, repoRoot, "origin", commitSHA, branch, expectedSHA)
		}
		// Confirmed absent on origin: use empty-expectation lease so concurrent branch creation cannot bypass expected lease.
		return gitPushCommitRefIfAbsent(ctx, repoRoot, "origin", commitSHA, branch)
	}
	return gitPushCommitRef(ctx, repoRoot, "origin", commitSHA, branch)
}

func prCopyForStep(step plan.Step) (titlePrefix, remediationLabel string) {
	pack := prPackForStep(step)
	switch pack {
	case model.PackHardening:
		return "harden", "security hardening remediation"
	case model.PackAgentSec:
		return "agent-sec", "agent security remediation"
	case model.PackAll:
		return "security", "post-quantum and security hardening remediation"
	default:
		return "pqc", "post-quantum remediation"
	}
}

func prPackForStep(step plan.Step) model.PackID {
	needPQC, needHardening, needAgentSec := stepRequiredPacks(step)
	count := 0
	if needPQC {
		count++
	}
	if needHardening {
		count++
	}
	if needAgentSec {
		count++
	}
	switch {
	case count > 1:
		return model.PackAll
	case needAgentSec:
		return model.PackAgentSec
	case needHardening:
		return model.PackHardening
	case needPQC:
		return model.PackPQC
	}
	switch {
	case strings.HasPrefix(step.Branch, "agent-sec/"):
		return model.PackAgentSec
	case strings.HasPrefix(step.Branch, "harden/"):
		return model.PackHardening
	case strings.HasPrefix(step.Branch, "security/"):
		return model.PackAll
	default:
		return model.PackPQC
	}
}

func openGatePullRequest(
	ctx context.Context,
	repoRoot, baseBranch, gateBranch, gateStepID, gateCommitSHA, title string,
	files []string,
	existing ExistingPR,
	beforePRCreate func(context.Context, PendingPRInfo) error,
) (prURL, pushedSHA string, err error) {
	originURL, originErr := gitutil.SanitizedOriginURL(ctx, repoRoot)
	if originErr != nil {
		return "", "", fmt.Errorf("resolve origin remote before opening gate PR %s: %w", gateBranch, originErr)
	}
	hasOrigin := gitHasRemote(ctx, repoRoot, "origin")
	if !hasOrigin && gitHasAnyRemote(ctx, repoRoot) {
		return "", "", fmt.Errorf("refusing to open gate PR %s: git remote \"origin\" is missing (cannot push verified gate branch to non-origin remotes)", gateBranch)
	}
	if hasOrigin {
		if originURL == "" {
			return "", "", fmt.Errorf("refusing to open gate PR %s: origin remote URL is empty", gateBranch)
		}
		baseSHA, baseErr := gitRevParse(ctx, repoRoot, baseBranch)
		if baseErr != nil {
			return "", "", fmt.Errorf("refusing to push gate branch %s: base branch %s missing (%w)", gateBranch, baseBranch, baseErr)
		}
		originBaseSHA, exists, lsErr := gitLSRemoteBranch(ctx, repoRoot, "origin", baseBranch)
		if lsErr != nil {
			return "", "", fmt.Errorf("inspect origin/%s before pushing gate branch %s: %w", baseBranch, gateBranch, lsErr)
		}
		if !exists || originBaseSHA != baseSHA {
			return "", "", fmt.Errorf("refusing to push gate branch %s: base branch %s (%s) is not present on origin at the same commit", gateBranch, baseBranch, gitutil.ShortSHA(baseSHA))
		}
	}
	if beforePRCreate != nil {
		gateTreeSHA, _ := gitRevParse(ctx, repoRoot, gateCommitSHA+"^{tree}")
		if hookErr := beforePRCreate(ctx, PendingPRInfo{
			StepID:          gateStepID,
			Wave:            0,
			Branch:          gateBranch,
			BaseBranch:      baseBranch,
			CommitSHA:       gateCommitSHA,
			VerifiedTreeSHA: gateTreeSHA,
			OriginRemoteURL: originURL,
		}); hookErr != nil {
			return "", "", fmt.Errorf("persist pending gate PR reservation for %s before push/create: %w", gateBranch, hookErr)
		}
	}
	if hasOrigin {
		if pushErr := pushBranchForPR(ctx, repoRoot, gateCommitSHA, gateBranch, existing); pushErr != nil {
			return "", "", fmt.Errorf("push gate branch %s before gh pr create: %w", gateBranch, pushErr)
		}
		pushedSHA = gateCommitSHA
	}
	if strings.TrimSpace(title) == "" {
		title = "ci: install Latis PQC downgrade gate"
	}
	body := fmt.Sprintf("Installs the Latis PR downgrade gate via `latis init`.\n\nFiles:\n- %s\n", strings.Join(files, "\n- "))
	url, err := runGHPRCreate(ctx, repoRoot, originURL, baseBranch, gateBranch, title, body, gateBranch)
	if err != nil {
		if existingURL := strings.TrimSpace(existing.PRURL); existingURL != "" && isGHPRAlreadyExistsError(err) {
			return existingURL, pushedSHA, nil
		}
		return "", pushedSHA, err
	}
	return url, pushedSHA, nil
}

func isGHPRAlreadyExistsError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "pull request") && strings.Contains(msg, "already exists")
}

func runGHPRCreate(ctx context.Context, repoRoot, originURL, base, head, title, body, label string) (string, error) {
	args := []string{"pr", "create"}
	if repoSpec := gitutil.GHRepoSpecifier(originURL); repoSpec != "" {
		args = append(args, "--repo", repoSpec)
	}
	args = append(args,
		"--base", base,
		"--head", head,
		"--title", title,
		"--body", body,
	)
	cmd := exec.CommandContext(ctx, "gh", args...)
	cmd.Dir = repoRoot
	cmd.Env = gitutil.CleanGHEnv(os.Environ())
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errDetail := strings.TrimSpace(stderr.String())
		if errDetail == "" {
			errDetail = strings.TrimSpace(stdout.String())
		}
		return "", fmt.Errorf("gh pr create for %s failed: %w (%s)", label, err, errDetail)
	}
	prURL := strings.TrimSpace(stdout.String())
	if prURL == "" || strings.ContainsAny(prURL, " \t\r\n") {
		return "", fmt.Errorf("gh pr create for %s returned invalid PR URL %q", label, prURL)
	}
	parsed, parseErr := url.Parse(prURL)
	if parseErr != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("gh pr create for %s returned malformed PR URL %q", label, prURL)
	}
	return prURL, nil
}
