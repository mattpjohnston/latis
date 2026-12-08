package migrate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/adapters"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

// Run executes the deterministic factual-tier planner, filters steps, and runs either
// a zero-mutation dry-run or the closed-loop stacked-branch remediation engine.
func Run(ctx context.Context, opts Options) (*Report, error) {
	start := time.Now()

	if opts.Wave < 0 || opts.Wave > 3 {
		return nil, fmt.Errorf("invalid --wave %d (valid: 1, 2, 3)", opts.Wave)
	}
	if opts.MaxRetries < 0 {
		opts.MaxRetries = DefaultMaxRetries
	}
	if opts.AgentTimeout <= 0 {
		opts.AgentTimeout = DefaultAgentTimeout
	}
	if strings.TrimSpace(opts.RepoRoot) == "" {
		opts.RepoRoot = "."
	}
	absRepo, err := filepath.Abs(opts.RepoRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve repo root: %w", err)
	}
	opts.RepoRoot = absRepo

	if opts.Policy.Profile == "" {
		pol, polErr := policy.Default("")
		if polErr != nil {
			return nil, polErr
		}
		opts.Policy = pol
	}
	if strings.TrimSpace(opts.BaseBranch) == "" {
		opts.BaseBranch = "main"
	}

	prompts, err := LoadPromptLayers(opts.RepoRoot, opts.PromptFile)
	if err != nil {
		return nil, err
	}

	remPlan, scanRes, err := loadOrBuildPlan(ctx, opts)
	if err != nil {
		return nil, err
	}
	if remPlan.BaseBranch != "" {
		opts.BaseBranch = remPlan.BaseBranch
	}

	steps, err := filterPlanSteps(remPlan.Steps, opts.Wave, opts.StepID, opts.Targets)
	if err != nil {
		return nil, err
	}

	report := &Report{
		Repo:       opts.RepoRoot,
		Policy:     string(opts.Policy.Profile),
		BaseBranch: opts.BaseBranch,
		DryRun:     opts.DryRun,
		MaxRetries: opts.MaxRetries,
		Steps:      make([]StepReport, 0, len(steps)),
	}

	if opts.DryRun {
		report.Runner = "dry-run"
		maxAttempts := 1 + opts.MaxRetries
		for _, step := range steps {
			brief := BuildStepBrief(BriefInput{
				Step:        step,
				Scan:        scanRes,
				PolicyName:  string(opts.Policy.Profile),
				Attempt:     1,
				MaxAttempts: maxAttempts,
				Prompts:     prompts,
			})
			report.Steps = append(report.Steps, StepReport{
				ID:            step.ID,
				Wave:          step.Wave,
				Scope:         step.Scope,
				Title:         step.Title,
				Branch:        step.Branch,
				BaseBranch:    step.BaseBranch,
				DependsOn:     step.DependsOn,
				Files:         step.Files,
				VerifyCmds:    step.VerifyCmds,
				Status:        StatusDryRun,
				Verified:      false,
				PromptPreview: brief,
			})
		}
		report.Summary = summarizeSteps(report.Steps)
		report.ElapsedMS = elapsedMS(start)
		return report, nil
	}

	// Non-dry-run: require clean git repository and resolvable runner before touching branches.
	if cleanErr := gitVerifyRepoClean(ctx, opts.RepoRoot); cleanErr != nil {
		return nil, cleanErr
	}
	if !gitRefExists(ctx, opts.RepoRoot, opts.BaseBranch) {
		return nil, fmt.Errorf("base branch %q does not exist in %s (pass --base <branch>)", opts.BaseBranch, opts.RepoRoot)
	}

	primaryHead := gitCapturePrimaryHead(ctx, opts.RepoRoot)
	defer func() {
		_ = gitRestorePrimaryHead(context.Background(), opts.RepoRoot, primaryHead)
	}()

	initialPrimaryUntracked, untrackedErr := gitListUntrackedFiles(ctx, opts.RepoRoot)
	if untrackedErr != nil {
		return nil, fmt.Errorf("snapshot pre-run untracked files: %w", untrackedErr)
	}

	var runner AgentRunner
	if hasExecutableRepoSteps(steps) {
		runner, err = ResolveRunner(opts)
		if err != nil {
			return nil, err
		}
		report.Runner = runner.Name()
	} else {
		report.Runner = "none"
	}

	if opts.InstallGate {
		if err := runInstallGate(ctx, opts, report); err != nil {
			return nil, err
		}
	}

	abortedWave := map[int]string{}
	statusByID := map[string]StepStatus{}
	protectedBaseBranches := map[string]bool{
		opts.BaseBranch: true,
	}
	for _, step := range steps {
		if step.BaseBranch != "" {
			protectedBaseBranches[step.BaseBranch] = true
		}
	}
	runBaseSHAs := map[string]string{}
	for branch := range protectedBaseBranches {
		if sha, revErr := gitRevParse(ctx, opts.RepoRoot, branch); revErr == nil && sha != "" {
			runBaseSHAs[branch] = sha
		}
	}
	verifiedBranches := map[string]bool{}
	verifiedCommits := map[string]string{}
	var abortRunReason string
	maxAttempts := 1 + opts.MaxRetries

	for _, step := range steps {
		sRep := StepReport{
			ID:         step.ID,
			Wave:       step.Wave,
			Scope:      step.Scope,
			Title:      step.Title,
			Branch:     step.Branch,
			BaseBranch: step.BaseBranch,
			DependsOn:  step.DependsOn,
			Files:      step.Files,
			VerifyCmds: step.VerifyCmds,
		}

		if step.Scope == plan.ScopeLiveInfra || step.Branch == "" {
			sRep.Status = StatusSkipped
			sRep.SkipReason = "live-infra steps require operator rollout and latis probe verification"
			statusByID[step.ID] = sRep.Status
			logProgress(opts.Progress, "latis migrate: step %s -> skipped (%s)", step.ID, sRep.SkipReason)
			report.Steps = append(report.Steps, sRep)
			continue
		}

		if abortRunReason != "" {
			sRep.Status = StatusSkipped
			sRep.SkipReason = abortRunReason
			statusByID[step.ID] = sRep.Status
			logProgress(opts.Progress, "latis migrate: step %s -> skipped (%s)", step.ID, sRep.SkipReason)
			report.Steps = append(report.Steps, sRep)
			continue
		}

		if culprit, aborted := abortedWave[step.Wave]; aborted {
			sRep.Status = StatusSkipped
			sRep.SkipReason = fmt.Sprintf("wave %d aborted after %s", step.Wave, culprit)
			statusByID[step.ID] = sRep.Status
			logProgress(opts.Progress, "latis migrate: step %s -> skipped (%s)", step.ID, sRep.SkipReason)
			report.Steps = append(report.Steps, sRep)
			continue
		}

		if unmetDep := findUnmetDependency(step.DependsOn, statusByID); unmetDep != "" {
			sRep.Status = StatusSkipped
			sRep.SkipReason = fmt.Sprintf("dependency %s did not verify (%s)", unmetDep, statusByID[unmetDep])
			statusByID[step.ID] = sRep.Status
			logProgress(opts.Progress, "latis migrate: step %s -> skipped (%s)", step.ID, sRep.SkipReason)
			report.Steps = append(report.Steps, sRep)
			continue
		}

		if !gitRefExists(ctx, opts.RepoRoot, step.BaseBranch) {
			sRep.Status = StatusSkipped
			sRep.SkipReason = fmt.Sprintf("base branch %s does not exist in git", step.BaseBranch)
			statusByID[step.ID] = sRep.Status
			logProgress(opts.Progress, "latis migrate: step %s -> skipped (%s)", step.ID, sRep.SkipReason)
			report.Steps = append(report.Steps, sRep)
			continue
		}

		wantBaseSHA := verifiedCommits[step.BaseBranch]
		if wantBaseSHA == "" {
			wantBaseSHA = runBaseSHAs[step.BaseBranch]
		}
		if wantBaseSHA != "" {
			curBaseSHA, revErr := gitRevParse(ctx, opts.RepoRoot, step.BaseBranch)
			if revErr != nil || curBaseSHA != wantBaseSHA {
				abortRunReason = fmt.Sprintf("run aborted: base branch %s drifted from expected %s (now %s)", step.BaseBranch, shortSHA(wantBaseSHA), shortSHA(curBaseSHA))
				sRep.Status = StatusSkipped
				sRep.SkipReason = abortRunReason
				statusByID[step.ID] = sRep.Status
				report.Steps = append(report.Steps, sRep)
				continue
			}
		}

		executed := executeStep(ctx, opts, runner, step, scanRes, prompts, maxAttempts, primaryHead, protectedBaseBranches, initialPrimaryUntracked)
		statusByID[step.ID] = executed.Status
		if executed.Status == StatusPlateau || executed.Status == StatusFailed {
			abortedWave[step.Wave] = step.ID
		}
		if hasBranchIntegrityFailure(executed) {
			abortRunReason = fmt.Sprintf("run aborted after git branch integrity violation in step %s", step.ID)
		}
		if executed.Status == StatusVerified && executed.Verified {
			verifiedBranches[step.Branch] = true
			verifiedCommits[step.Branch] = executed.CommitSHA
		}

		if opts.OpenPRs && executed.Status == StatusVerified && executed.Verified {
			verifiedBaseSHA := ""
			if verifiedBranches[step.BaseBranch] {
				verifiedBaseSHA = verifiedCommits[step.BaseBranch]
			}
			prURL, prErr := openPullRequest(ctx, opts.RepoRoot, step, executed, verifiedBaseSHA)
			if prErr != nil {
				executed.Status = StatusFailed
				executed.Verified = false
				delete(verifiedBranches, step.Branch)
				delete(verifiedCommits, step.Branch)
				executed.Attempts = append(executed.Attempts, AttemptTrace{
					Attempt: len(executed.Attempts) + 1,
					Checks: []CheckResult{{
						Name:   "gh-pr-create",
						Passed: false,
						Error:  prErr.Error(),
					}},
					FailureSummary: prErr.Error(),
					Passed:         false,
				})
				statusByID[step.ID] = executed.Status
				abortedWave[step.Wave] = step.ID
			} else {
				executed.PRURL = prURL
			}
		}

		report.Steps = append(report.Steps, executed)
	}

	report.Summary = summarizeSteps(report.Steps)
	if report.InstallGatePRURL != "" {
		report.Summary.PRsOpened++
	}
	report.ElapsedMS = elapsedMS(start)
	return report, nil
}

type repoRefSnapshot struct {
	primaryHead             primaryHeadState
	origBranch              string // local branch checked out in primary repo, "" if detached HEAD
	origBranchSHA           string
	baseBranch              string
	baseIsLocalRef          bool
	baseSHA                 string
	stepBranch              string
	priorStepSHA            string
	initialLocalRefs        map[string]string
	protectedBaseBranches   map[string]bool
	initialPrimaryUntracked map[string]bool
	gitMeta                 gitMetaSnapshot
}

func hasBranchIntegrityFailure(rep StepReport) bool {
	for _, att := range rep.Attempts {
		for _, chk := range att.Checks {
			if chk.Name == "git-branch-integrity" && !chk.Passed {
				return true
			}
		}
	}
	return false
}

func executeStep(
	ctx context.Context,
	opts Options,
	runner AgentRunner,
	step plan.Step,
	initialScan *model.ScanResult,
	prompts PromptLayers,
	maxAttempts int,
	primaryHead primaryHeadState,
	protectedBaseBranches map[string]bool,
	initialPrimaryUntracked map[string]bool,
) StepReport {
	sRep := StepReport{
		ID:         step.ID,
		Wave:       step.Wave,
		Scope:      step.Scope,
		Title:      step.Title,
		Branch:     step.Branch,
		BaseBranch: step.BaseBranch,
		DependsOn:  step.DependsOn,
		Files:      step.Files,
		VerifyCmds: step.VerifyCmds,
		Attempts:   []AttemptTrace{},
	}

	origBranch := primaryHead.symbolicBranch
	if origBranch != "" && origBranch == step.Branch {
		errMsg := fmt.Sprintf("cannot run step %s while primary worktree is checked out on %s; checkout %s first", step.ID, step.Branch, opts.BaseBranch)
		sRep.Status = StatusFailed
		sRep.Attempts = append(sRep.Attempts, AttemptTrace{
			Attempt:        1,
			Checks:         []CheckResult{{Name: "git-branch-integrity", Passed: false, Error: errMsg}},
			FailureSummary: errMsg,
		})
		return sRep
	}

	initialLocalRefs, listErr := gitListLocalBranches(ctx, opts.RepoRoot)
	if listErr != nil {
		sRep.Status = StatusFailed
		sRep.Attempts = append(sRep.Attempts, AttemptTrace{
			Attempt:        1,
			Checks:         []CheckResult{{Name: "git-base", Passed: false, Error: listErr.Error()}},
			FailureSummary: listErr.Error(),
		})
		return sRep
	}

	baseSHA, err := gitRevParse(ctx, opts.RepoRoot, step.BaseBranch)
	if err != nil {
		sRep.Status = StatusFailed
		sRep.Attempts = append(sRep.Attempts, AttemptTrace{
			Attempt:        1,
			Checks:         []CheckResult{{Name: "git-base", Passed: false, Error: err.Error()}},
			FailureSummary: err.Error(),
		})
		return sRep
	}

	gitMeta, metaErr := captureGitMetaSnapshot(ctx, opts.RepoRoot)
	if metaErr != nil {
		sRep.Status = StatusFailed
		sRep.Attempts = append(sRep.Attempts, AttemptTrace{
			Attempt:        1,
			Checks:         []CheckResult{{Name: "git-base", Passed: false, Error: metaErr.Error()}},
			FailureSummary: metaErr.Error(),
		})
		return sRep
	}

	snap := repoRefSnapshot{
		primaryHead:             primaryHead,
		origBranch:              origBranch,
		origBranchSHA:           initialLocalRefs[origBranch],
		baseBranch:              step.BaseBranch,
		baseIsLocalRef:          initialLocalRefs[step.BaseBranch] != "",
		baseSHA:                 baseSHA,
		stepBranch:              step.Branch,
		priorStepSHA:            initialLocalRefs[step.Branch],
		initialLocalRefs:        initialLocalRefs,
		protectedBaseBranches:   protectedBaseBranches,
		initialPrimaryUntracked: initialPrimaryUntracked,
		gitMeta:                 gitMeta,
	}

	wtParent, err := os.MkdirTemp("", "latis-wt-*")
	if err != nil {
		sRep.Status = StatusFailed
		sRep.Attempts = append(sRep.Attempts, AttemptTrace{
			Attempt:        1,
			Checks:         []CheckResult{{Name: "git-worktree", Passed: false, Error: err.Error()}},
			FailureSummary: err.Error(),
		})
		return sRep
	}
	wtDir := filepath.Join(wtParent, "checkout")
	var lastWtHeadSHA string
	defer func() {
		if h, hErr := gitRevParse(context.Background(), wtDir, "HEAD"); hErr == nil && h != "" {
			lastWtHeadSHA = h
		}
		gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
		restoreProtectedRefs(context.Background(), opts.RepoRoot, snap, lastWtHeadSHA)
		_ = os.RemoveAll(wtParent)
	}()

	if err := gitAddWorktree(ctx, opts.RepoRoot, wtDir, step.Branch, step.BaseBranch); err != nil {
		sRep.Status = StatusFailed
		sRep.Attempts = append(sRep.Attempts, AttemptTrace{
			Attempt:        1,
			Checks:         []CheckResult{{Name: "git-worktree", Passed: false, Error: err.Error()}},
			FailureSummary: err.Error(),
		})
		return sRep
	}

	// Refresh factual-tier scan on the actual base branch so stacked steps see Wave 1 upgrades.
	stepScan := initialScan
	if refreshed, scanErr := scanner.ScanRepo(ctx, wtDir, opts.Policy); scanErr == nil {
		stepScan = refreshed
	}

	cleanupFailedStep := func() string {
		if h, hErr := gitRevParse(context.Background(), wtDir, "HEAD"); hErr == nil && h != "" {
			lastWtHeadSHA = h
		}
		gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
		restoreErr := restoreProtectedRefs(context.Background(), opts.RepoRoot, snap, lastWtHeadSHA)
		gitRestoreOrDeleteBranch(context.Background(), opts.RepoRoot, step.Branch, snap.priorStepSHA)
		return restoreErr
	}

	var prevFP string
	var priorTrace *AttemptTrace

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		preAttemptSHA, _ := gitRevParse(ctx, wtDir, "HEAD")

		brief := BuildStepBrief(BriefInput{
			Step:        step,
			Scan:        stepScan,
			PolicyName:  string(opts.Policy.Profile),
			Attempt:     attempt,
			MaxAttempts: maxAttempts,
			PriorTrace:  priorTrace,
			Prompts:     prompts,
		})

		logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d (%s)...", step.ID, attempt, maxAttempts, runner.Name())

		attemptCtx, attemptCancel := context.WithTimeout(ctx, opts.AgentTimeout)
		resp, agentErr := runner.Run(attemptCtx, AgentRequest{
			RepoRoot: wtDir,
			Step:     step,
			Attempt:  attempt,
			Prompt:   brief,
			Model:    opts.Model,
		})
		timedOut := errors.Is(attemptCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
		attemptCancel()
		if timedOut {
			if agentErr != nil {
				agentErr = fmt.Errorf("agent attempt timed out after %s: %w", opts.AgentTimeout, agentErr)
			} else {
				agentErr = fmt.Errorf("agent attempt timed out after %s", opts.AgentTimeout)
			}
		}

		trace := AttemptTrace{
			Attempt:     attempt,
			AgentOutput: truncateText(resp.Output, 4096),
		}
		if agentErr != nil {
			trace.AgentError = agentErr.Error()
		}

		// Verify strict branch binding, ref integrity, primary HEAD, and primary checkout cleanliness BEFORE committing.
		// Any git-branch-integrity violation aborts the step immediately without granting retries.
		if branchViolation := checkBranchBinding(ctx, opts.RepoRoot, wtDir, snap, "", ""); branchViolation != "" {
			wtHead, _ := gitRevParse(ctx, wtDir, "HEAD")
			if wtHead != "" {
				lastWtHeadSHA = wtHead
			}
			gitResetWorktreeToBranch(ctx, wtDir, step.Branch, preAttemptSHA)
			if restoreErr := cleanupFailedStep(); restoreErr != "" {
				branchViolation += "; restore warning: " + restoreErr
			}

			trace.Checks = []CheckResult{{
				Name:   "git-branch-integrity",
				Passed: false,
				Error:  branchViolation,
			}}
			trace.FailureFingerprint = ComputeFailureFingerprint(wtDir, trace.Checks, agentErr)
			trace.FailureSummary = SummarizeFailure(trace.Checks, agentErr)
			logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d -> failed: %s", step.ID, attempt, maxAttempts, compactEvidenceLine(trace.FailureSummary, 160))
			sRep.Attempts = append(sRep.Attempts, trace)
			sRep.Status = StatusFailed
			return sRep
		}

		// Commit working-tree edits on step.Branch, then pin the exact commit SHA and tree SHA
		// BEFORE any deterministic verification check runs.
		if _, commitErr := gitCommitWorkingTree(ctx, wtDir, fmt.Sprintf("latis(migrate): %s attempt %d", step.ID, attempt)); commitErr != nil {
			trace.Checks = []CheckResult{{
				Name:   "git-commit",
				Passed: false,
				Error:  commitErr.Error(),
			}}
			trace.FailureFingerprint = ComputeFailureFingerprint(wtDir, trace.Checks, agentErr)
			trace.FailureSummary = SummarizeFailure(trace.Checks, agentErr)
			logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d -> failed: %s", step.ID, attempt, maxAttempts, compactEvidenceLine(trace.FailureSummary, 160))
			sRep.Attempts = append(sRep.Attempts, trace)
			sRep.Status = StatusFailed
			cleanupFailedStep()
			return sRep
		}

		attemptCommitSHA, revErr := gitRevParse(ctx, wtDir, "HEAD")
		attemptTreeSHA, treeErr := gitRevParse(ctx, wtDir, attemptCommitSHA+"^{tree}")
		stepRefSHA, refErr := gitRevParse(ctx, opts.RepoRoot, "refs/heads/"+step.Branch)
		if revErr != nil || treeErr != nil || refErr != nil || attemptCommitSHA == "" || attemptTreeSHA == "" || stepRefSHA != attemptCommitSHA {
			errMsg := fmt.Sprintf("bind attempt commit/tree before verification failed (head=%s ref=%s tree=%s)", shortSHA(attemptCommitSHA), shortSHA(stepRefSHA), shortSHA(attemptTreeSHA))
			if restoreErr := cleanupFailedStep(); restoreErr != "" {
				errMsg += "; restore warning: " + restoreErr
			}
			trace.Checks = []CheckResult{{
				Name:   "git-branch-integrity",
				Passed: false,
				Error:  errMsg,
			}}
			trace.FailureFingerprint = ComputeFailureFingerprint(wtDir, trace.Checks, agentErr)
			trace.FailureSummary = SummarizeFailure(trace.Checks, agentErr)
			logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d -> failed: %s", step.ID, attempt, maxAttempts, compactEvidenceLine(trace.FailureSummary, 160))
			sRep.Attempts = append(sRep.Attempts, trace)
			sRep.Status = StatusFailed
			return sRep
		}

		checks, changed, allPassed := verifyStepAtCommit(ctx, wtDir, step, opts.Policy, baseSHA, attemptCommitSHA, attemptTreeSHA)
		trace.ChangedFiles = changed
		trace.Checks = checks
		trace.Passed = agentErr == nil && allPassed

		// Re-check branch binding (including that refs/heads/<step.Branch> and worktree HEAD/tree
		// did not move off attemptCommitSHA/attemptTreeSHA during verification) unconditionally.
		if branchViolation := checkBranchBinding(ctx, opts.RepoRoot, wtDir, snap, attemptCommitSHA, attemptTreeSHA); branchViolation != "" {
			if restoreErr := cleanupFailedStep(); restoreErr != "" {
				branchViolation += "; restore warning: " + restoreErr
			}
			trace.Passed = false
			trace.Checks = append(trace.Checks, CheckResult{
				Name:   "git-branch-integrity",
				Passed: false,
				Error:  branchViolation,
			})
			trace.FailureFingerprint = ComputeFailureFingerprint(wtDir, trace.Checks, agentErr)
			trace.FailureSummary = SummarizeFailure(trace.Checks, agentErr)
			logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d -> failed: %s", step.ID, attempt, maxAttempts, compactEvidenceLine(trace.FailureSummary, 160))
			sRep.Attempts = append(sRep.Attempts, trace)
			sRep.Status = StatusFailed
			return sRep
		}

		if trace.Passed {
			commitMsg := fmt.Sprintf("pqc(%s): %s", step.ID, step.Title)
			sha, squashErr := gitSquashOntoBasePlumbing(ctx, opts.RepoRoot, wtDir, step.Branch, baseSHA, attemptCommitSHA, attemptTreeSHA, commitMsg)
			if squashErr != nil {
				trace.Passed = false
				trace.Checks = append(trace.Checks, CheckResult{
					Name:   "git-squash",
					Passed: false,
					Error:  squashErr.Error(),
				})
				trace.FailureFingerprint = ComputeFailureFingerprint(wtDir, trace.Checks, nil)
				trace.FailureSummary = SummarizeFailure(trace.Checks, nil)
				logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d -> failed: %s", step.ID, attempt, maxAttempts, compactEvidenceLine(trace.FailureSummary, 160))
				sRep.Attempts = append(sRep.Attempts, trace)
				sRep.Status = StatusFailed
				cleanupFailedStep()
				return sRep
			}

			stepBranchSHA, revErr := gitRevParse(ctx, opts.RepoRoot, "refs/heads/"+step.Branch)
			stepTreeSHA, stepTreeErr := gitRevParse(ctx, opts.RepoRoot, stepBranchSHA+"^{tree}")
			if revErr != nil || stepTreeErr != nil || stepBranchSHA != sha || stepBranchSHA == baseSHA || stepTreeSHA != attemptTreeSHA {
				errMsg := fmt.Sprintf("verified commit %s (tree %s) is not anchored on %s (branch=%s, tree=%s, base=%s)", sha, attemptTreeSHA, step.Branch, stepBranchSHA, stepTreeSHA, baseSHA)
				trace.Passed = false
				trace.Checks = append(trace.Checks, CheckResult{
					Name:   "git-branch-integrity",
					Passed: false,
					Error:  errMsg,
				})
				trace.FailureFingerprint = ComputeFailureFingerprint(wtDir, trace.Checks, nil)
				trace.FailureSummary = SummarizeFailure(trace.Checks, nil)
				logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d -> failed: %s", step.ID, attempt, maxAttempts, compactEvidenceLine(trace.FailureSummary, 160))
				sRep.Attempts = append(sRep.Attempts, trace)
				sRep.Status = StatusFailed
				cleanupFailedStep()
				return sRep
			}

			logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d -> verified (%s)", step.ID, attempt, maxAttempts, shortSHA(sha))
			sRep.Attempts = append(sRep.Attempts, trace)
			sRep.Status = StatusVerified
			sRep.Verified = true
			sRep.CommitSHA = sha
			sRep.VerifiedTreeSHA = attemptTreeSHA
			return sRep
		}

		fp := ComputeFailureFingerprint(wtDir, checks, agentErr)
		trace.FailureFingerprint = fp
		trace.FailureSummary = SummarizeFailure(checks, agentErr)
		sRep.Attempts = append(sRep.Attempts, trace)
		last := sRep.Attempts[len(sRep.Attempts)-1]
		priorTrace = &last

		if prevFP != "" && fp == prevFP {
			sRep.Status = StatusPlateau
			sRep.Plateaued = true
			sRep.PlateauReason = fmt.Sprintf("repeated identical failure fingerprint %s across attempts %d and %d", fp, attempt-1, attempt)
			logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d -> plateau (%s)", step.ID, attempt, maxAttempts, sRep.PlateauReason)
			cleanupFailedStep()
			return sRep
		}
		prevFP = fp

		if attempt == maxAttempts {
			sRep.Status = StatusPlateau
			sRep.Plateaued = true
			sRep.PlateauReason = fmt.Sprintf("exhausted max retries (%d) after %d attempt(s); last failure fingerprint %s", opts.MaxRetries, attempt, fp)
			logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d -> plateau (%s)", step.ID, attempt, maxAttempts, sRep.PlateauReason)
			cleanupFailedStep()
			return sRep
		}

		logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d -> failed: %s", step.ID, attempt, maxAttempts, compactEvidenceLine(trace.FailureSummary, 160))
		if shouldResetWorktreeForRetry(checks) {
			gitResetWorktreeToBranch(ctx, wtDir, step.Branch, baseSHA)
		}
	}

	sRep.Status = StatusFailed
	cleanupFailedStep()
	return sRep
}

func checkBranchBinding(ctx context.Context, repoRoot, wtDir string, snap repoRefSnapshot, expectedStepSHA, expectedTreeSHA string) string {
	curBranch, isSymbolic := gitCurrentBranch(ctx, wtDir)
	if !isSymbolic {
		return fmt.Sprintf("agent detached HEAD instead of staying on step branch %s", snap.stepBranch)
	}
	if curBranch != snap.stepBranch {
		return fmt.Sprintf("agent switched HEAD from step branch %s to %s", snap.stepBranch, curBranch)
	}
	if expectedStepSHA != "" {
		curStepRefSHA, refErr := gitRevParse(ctx, repoRoot, "refs/heads/"+snap.stepBranch)
		if refErr != nil || curStepRefSHA != expectedStepSHA {
			return fmt.Sprintf("step branch %s moved during verification (expected %s, now %s)", snap.stepBranch, shortSHA(expectedStepSHA), shortSHA(curStepRefSHA))
		}
		curWtHead, headErr := gitRevParse(ctx, wtDir, "HEAD")
		if headErr != nil || curWtHead != expectedStepSHA {
			return fmt.Sprintf("step worktree HEAD moved during verification (expected %s, now %s)", shortSHA(expectedStepSHA), shortSHA(curWtHead))
		}
		if expectedTreeSHA != "" {
			curTreeSHA, treeErr := gitRevParse(ctx, wtDir, curWtHead+"^{tree}")
			if treeErr != nil || curTreeSHA != expectedTreeSHA {
				return fmt.Sprintf("step worktree tree drifted during verification (expected %s, now %s)", shortSHA(expectedTreeSHA), shortSHA(curTreeSHA))
			}
		}
		if !gitWorkingTreeMatchesCommit(ctx, wtDir, expectedStepSHA) {
			return fmt.Sprintf("step worktree files changed during verification (expected clean %s)", shortSHA(expectedStepSHA))
		}
	}

	baseRef := snap.baseBranch
	if snap.baseIsLocalRef {
		baseRef = "refs/heads/" + snap.baseBranch
	}
	curBaseSHA, baseErr := gitRevParse(ctx, repoRoot, baseRef)
	if baseErr != nil {
		return fmt.Sprintf("agent deleted base branch %s (was %s)", snap.baseBranch, snap.baseSHA)
	}
	if curBaseSHA != snap.baseSHA {
		return fmt.Sprintf("agent mutated base branch %s (was %s, now %s)", snap.baseBranch, snap.baseSHA, curBaseSHA)
	}

	if snap.origBranch != "" && snap.origBranch != snap.stepBranch && snap.origBranch != snap.baseBranch && snap.origBranchSHA != "" {
		curOrigSHA, origErr := gitRevParse(ctx, repoRoot, "refs/heads/"+snap.origBranch)
		if origErr != nil {
			return fmt.Sprintf("agent deleted original branch %s (was %s)", snap.origBranch, snap.origBranchSHA)
		}
		if curOrigSHA != snap.origBranchSHA {
			return fmt.Sprintf("agent mutated original branch %s (was %s, now %s)", snap.origBranch, snap.origBranchSHA, curOrigSHA)
		}
	}

	currentRefs, listErr := gitListLocalBranches(ctx, repoRoot)
	if listErr != nil {
		return fmt.Sprintf("inspect local branches: %v", listErr)
	}
	var initialNames []string
	for name := range snap.initialLocalRefs {
		if name == snap.stepBranch {
			continue
		}
		initialNames = append(initialNames, name)
	}
	sort.Strings(initialNames)
	for _, name := range initialNames {
		wantSHA := snap.initialLocalRefs[name]
		gotSHA, ok := currentRefs[name]
		if !ok {
			return fmt.Sprintf("agent deleted branch %s (was %s)", name, wantSHA)
		}
		if gotSHA != wantSHA {
			return fmt.Sprintf("agent mutated branch %s (was %s, now %s)", name, wantSHA, gotSHA)
		}
	}

	var rogueNames []string
	for name := range currentRefs {
		if name == snap.stepBranch {
			continue
		}
		if _, existed := snap.initialLocalRefs[name]; !existed {
			rogueNames = append(rogueNames, name)
		}
	}
	sort.Strings(rogueNames)
	if len(rogueNames) > 0 {
		return fmt.Sprintf("agent created unexpected branch(es): %s", strings.Join(rogueNames, ", "))
	}

	if !gitIsAncestor(ctx, wtDir, snap.baseSHA, "HEAD") {
		return fmt.Sprintf("step branch %s history no longer descends from base commit %s", snap.stepBranch, snap.baseSHA)
	}

	curPrimaryHead := gitCapturePrimaryHead(ctx, repoRoot)
	if curPrimaryHead.symbolicBranch != snap.primaryHead.symbolicBranch || curPrimaryHead.commitSHA != snap.primaryHead.commitSHA {
		return fmt.Sprintf("agent changed primary checkout HEAD (was %s, now %s)", snap.primaryHead.describe(), curPrimaryHead.describe())
	}

	if metaViolation := checkGitMetaSnapshot(ctx, repoRoot, snap.gitMeta); metaViolation != "" {
		return metaViolation
	}

	if trackedStatus, statusErr := gitStatusTrackedPorcelain(ctx, repoRoot); statusErr != nil {
		return fmt.Sprintf("inspect primary checkout tracked status: %v", statusErr)
	} else if trackedStatus != "" {
		return fmt.Sprintf("agent modified primary checkout outside step worktree: %s", strings.ReplaceAll(trackedStatus, "\n", "; "))
	}
	if curUntracked, uErr := gitListUntrackedFiles(ctx, repoRoot); uErr != nil {
		return fmt.Sprintf("inspect primary checkout untracked files: %v", uErr)
	} else if added := diffNewUntracked(curUntracked, snap.initialPrimaryUntracked); len(added) > 0 {
		return fmt.Sprintf("agent left untracked file(s) in primary checkout: %s", strings.Join(added, ", "))
	}

	return ""
}

// restoreProtectedRefs recreates deleted branches, unconditionally restores any protected
// plan base branch (preserving its foreign tip at refs/latis/preserved/<branch> so no commit
// is lost), preserves concurrent user fast-forward commits on unrelated non-base branches,
// restores primary checkout HEAD first, and only then deletes rogue branches (never deleting
// the branch primary HEAD points at). Any restore refusal/error is returned so callers surface it.
func restoreProtectedRefs(ctx context.Context, repoRoot string, snap repoRefSnapshot, wtHeadSHA string) string {
	currentRefs, listErr := gitListLocalBranches(ctx, repoRoot)
	if listErr != nil {
		currentRefs = map[string]string{}
	}

	var errs []string
	handled := map[string]bool{}
	restoreOne := func(name, wantSHA string) {
		if name == "" || name == snap.stepBranch || wantSHA == "" || handled[name] {
			return
		}
		handled[name] = true
		gotSHA, exists := currentRefs[name]
		if !exists {
			if err := gitForceBranch(ctx, repoRoot, name, wantSHA); err != nil {
				errs = append(errs, err.Error())
			}
			return
		}
		if gotSHA == wantSHA {
			return
		}
		// Plan base branches (e.g. main or stacked pqc/* bases) MUST always be restored so a
		// failing or malicious step can never poison subsequent waves or pushes.
		if snap.protectedBaseBranches[name] || name == snap.baseBranch {
			if err := gitRestoreProtectedBranch(ctx, repoRoot, name, wantSHA, gotSHA, snap.initialPrimaryUntracked); err != nil {
				errs = append(errs, err.Error())
			}
			return
		}
		// Preserve concurrent user fast-forward commits on unrelated non-base branches when the
		// new tip is not part of the step worktree's commit history.
		isFastForward := gitIsAncestor(ctx, repoRoot, wantSHA, gotSHA)
		fromStepWorktree := wtHeadSHA != "" && gitIsAncestor(ctx, repoRoot, gotSHA, wtHeadSHA)
		if isFastForward && !fromStepWorktree {
			return
		}
		if err := gitForceBranch(ctx, repoRoot, name, wantSHA); err != nil {
			errs = append(errs, err.Error())
		}
	}

	if snap.baseIsLocalRef {
		restoreOne(snap.baseBranch, snap.baseSHA)
	}
	if snap.origBranch != "" {
		restoreOne(snap.origBranch, snap.origBranchSHA)
	}
	var names []string
	for name := range snap.initialLocalRefs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		restoreOne(name, snap.initialLocalRefs[name])
	}

	// Restore shared .git/config, .git/hooks, and refs/replace first so planted hooks or replace refs never persist.
	if err := restoreGitMetaSnapshot(ctx, repoRoot, snap.gitMeta); err != nil {
		errs = append(errs, err.Error())
	}

	// Restore primary checkout HEAD BEFORE removing any rogue branch so primary HEAD never dangles.
	if err := gitRestorePrimaryHead(ctx, repoRoot, snap.primaryHead); err != nil {
		errs = append(errs, err.Error())
	}
	if note := gitRestorePrimaryTrackedEdits(ctx, repoRoot, snap.primaryHead); note != "" {
		errs = append(errs, note)
	}
	if note := gitPreserveAndCleanPrimaryUntracked(ctx, repoRoot, snap.primaryHead, snap.initialPrimaryUntracked); note != "" {
		errs = append(errs, note)
	}

	// Refresh primary HEAD state before deleting rogue branches; gitDeleteBranchRef also refuses
	// to delete whatever branch primary HEAD currently points at.
	curPrimaryBranch, curPrimarySym := gitCurrentBranch(ctx, repoRoot)
	if refreshedRefs, err := gitListLocalBranches(ctx, repoRoot); err == nil {
		for name := range refreshedRefs {
			if name == snap.stepBranch {
				continue
			}
			if curPrimarySym && curPrimaryBranch == name {
				continue
			}
			if _, existed := snap.initialLocalRefs[name]; !existed {
				gitDeleteBranchRef(ctx, repoRoot, name)
			}
		}
	}

	return strings.Join(errs, "; ")
}

func runInstallGate(ctx context.Context, opts Options, report *Report) error {
	const gateBranch = "pqc/install-gate"
	var priorSHA string
	if gitRefExists(ctx, opts.RepoRoot, gateBranch) {
		priorSHA, _ = gitRevParse(ctx, opts.RepoRoot, gateBranch)
	}

	wtParent, err := os.MkdirTemp("", "latis-gate-wt-*")
	if err != nil {
		return fmt.Errorf("create gate worktree temp dir: %w", err)
	}
	wtDir := filepath.Join(wtParent, "checkout")
	defer func() {
		gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
		_ = os.RemoveAll(wtParent)
	}()

	if addErr := gitAddWorktree(ctx, opts.RepoRoot, wtDir, gateBranch, opts.BaseBranch); addErr != nil {
		return fmt.Errorf("create worktree for %s: %w", gateBranch, addErr)
	}

	written, err := adapters.Init(wtDir, "github-actions")
	if err != nil {
		gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
		gitRestoreOrDeleteBranch(context.Background(), opts.RepoRoot, gateBranch, priorSHA)
		return fmt.Errorf("install gate via latis init: %w", err)
	}

	committed, err := gitCommitWorkingTree(ctx, wtDir, "ci: install Latis PQC downgrade gate")
	if err != nil {
		gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
		gitRestoreOrDeleteBranch(context.Background(), opts.RepoRoot, gateBranch, priorSHA)
		return fmt.Errorf("commit installed gate: %w", err)
	}

	report.InstallGateBranch = gateBranch
	report.InstallGateFiles = written

	if committed && opts.OpenPRs {
		gateBaseSHA, baseErr := gitRevParse(ctx, wtDir, opts.BaseBranch)
		if baseErr != nil {
			return fmt.Errorf("resolve gate base branch %s: %w", opts.BaseBranch, baseErr)
		}
		gateCommitSHA, revErr := gitRevParse(ctx, wtDir, "HEAD")
		if revErr != nil {
			return fmt.Errorf("resolve installed gate commit SHA: %w", revErr)
		}
		diffChk := checkDiffGateAtCommit(ctx, wtDir, gateBaseSHA, gateCommitSHA, opts.Policy)
		if !diffChk.Passed {
			gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
			gitRestoreOrDeleteBranch(context.Background(), opts.RepoRoot, gateBranch, priorSHA)
			return fmt.Errorf("installed gate failed diff check: %s", diffChk.Error)
		}
		prURL, prErr := openGatePullRequest(ctx, opts.RepoRoot, opts.BaseBranch, gateBranch, gateCommitSHA, written)
		if prErr != nil {
			return prErr
		}
		report.InstallGatePRURL = prURL
	}

	return nil
}

func loadOrBuildPlan(ctx context.Context, opts Options) (*plan.Plan, *model.ScanResult, error) {
	scanRes, scanErr := scanner.ScanRepo(ctx, opts.RepoRoot, opts.Policy)
	if opts.PlanPath == "" {
		if scanErr != nil {
			return nil, nil, fmt.Errorf("scan repository: %w", scanErr)
		}
		return plan.Build(scanRes, opts.BaseBranch), scanRes, nil
	}

	raw, err := os.ReadFile(opts.PlanPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read --plan %s: %w", opts.PlanPath, err)
	}
	var loaded plan.Plan
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, nil, fmt.Errorf("parse --plan %s: %w", opts.PlanPath, err)
	}
	if loaded.Steps == nil {
		return nil, nil, fmt.Errorf("plan file %s is missing a steps array", opts.PlanPath)
	}
	if strings.TrimSpace(loaded.BaseBranch) == "" {
		loaded.BaseBranch = opts.BaseBranch
	}
	for i := range loaded.Steps {
		s := &loaded.Steps[i]
		if s.Scope != plan.ScopeLiveInfra {
			if strings.TrimSpace(s.BaseBranch) == "" {
				s.BaseBranch = loaded.BaseBranch
			}
			if strings.TrimSpace(s.Branch) == "" {
				s.Branch = defaultStepBranch(s.Wave, s.ID)
			}
		}
		if s.DependsOn == nil {
			s.DependsOn = []string{}
		}
	}
	return &loaded, scanRes, nil
}

func defaultStepBranch(wave int, id string) string {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		cleanID = "step"
	}
	if strings.HasPrefix(cleanID, "pqc/") {
		return cleanID
	}
	prefix := fmt.Sprintf("w%d-", wave)
	if strings.HasPrefix(cleanID, prefix) {
		return "pqc/" + cleanID
	}
	if wave > 0 {
		return fmt.Sprintf("pqc/w%d-%s", wave, cleanID)
	}
	return "pqc/" + cleanID
}

func filterPlanSteps(all []plan.Step, wave int, stepID string, targets []string) ([]plan.Step, error) {
	cleanTargets := normalizeTargets(targets)
	filtered := make([]plan.Step, 0, len(all))
	for _, s := range all {
		if wave > 0 && s.Wave != wave {
			continue
		}
		if stepID != "" && s.ID != stepID {
			continue
		}
		if len(cleanTargets) > 0 && !stepMatchesTargets(s.Files, cleanTargets) {
			continue
		}
		filtered = append(filtered, s)
	}
	if stepID != "" && len(filtered) == 0 {
		return nil, fmt.Errorf("step %q not found in remediation plan", stepID)
	}
	return filtered, nil
}

func normalizeTargets(raw []string) []string {
	out := []string{}
	for _, item := range raw {
		for _, tok := range strings.Split(item, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			tok = strings.TrimPrefix(filepath.ToSlash(tok), "./")
			out = append(out, tok)
		}
	}
	return out
}

func stepMatchesTargets(stepFiles, targets []string) bool {
	for _, f := range stepFiles {
		normFile := strings.TrimPrefix(filepath.ToSlash(f), "./")
		base := path.Base(normFile)
		for _, t := range targets {
			trimmed := strings.TrimSuffix(t, "/")
			if normFile == trimmed || strings.HasPrefix(normFile, trimmed+"/") {
				return true
			}
			if ok, _ := path.Match(t, normFile); ok {
				return true
			}
			if ok, _ := path.Match(t, base); ok {
				return true
			}
		}
	}
	return false
}

func hasExecutableRepoSteps(steps []plan.Step) bool {
	for _, s := range steps {
		if s.Scope != plan.ScopeLiveInfra && s.Branch != "" {
			return true
		}
	}
	return false
}

func findUnmetDependency(deps []string, statusByID map[string]StepStatus) string {
	for _, d := range deps {
		st, seen := statusByID[d]
		if seen && st != StatusVerified {
			return d
		}
	}
	return ""
}

func summarizeSteps(steps []StepReport) ReportSummary {
	sum := ReportSummary{Total: len(steps)}
	for _, s := range steps {
		switch s.Status {
		case StatusVerified:
			sum.Verified++
		case StatusDryRun:
			sum.DryRun++
		case StatusPlateau:
			sum.Plateau++
		case StatusFailed:
			sum.Failed++
		case StatusSkipped:
			sum.Skipped++
		}
		if s.PRURL != "" {
			sum.PRsOpened++
		}
	}
	return sum
}

func logProgress(w io.Writer, format string, args ...any) {
	if w == nil {
		return
	}
	_, _ = fmt.Fprintf(w, format+"\n", args...)
}

func shouldResetWorktreeForRetry(checks []CheckResult) bool {
	for _, chk := range checks {
		if !chk.Passed && (chk.Name == "step-scope" || chk.Name == "masking-exemption-guard") {
			return true
		}
	}
	return false
}

func elapsedMS(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000.0
}
