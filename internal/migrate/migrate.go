package migrate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/adapters"
	"github.com/mattpjohnston/latis/internal/agentpolicy"
	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/receipt"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func eventRepoIdentity(opts Options) string {
	if strings.TrimSpace(opts.EventRepo) != "" {
		return opts.EventRepo
	}
	return opts.RepoRoot
}

// Run executes the deterministic factual-tier planner, filters steps, and runs either
// a zero-mutation dry-run or the closed-loop stacked-branch remediation engine.
func Run(ctx context.Context, opts Options) (report *Report, runErr error) {
	start := time.Now()
	emitter := opts.Emitter
	if emitter == nil {
		emitter = NewEventEmitter(opts.EventWriter, opts.RunID)
	}
	defer func() {
		if runErr == nil && report != nil && opts.ReportPath != "" {
			if strings.TrimSpace(opts.ReportPath) == "" {
				runErr = errors.New("invalid --report path: must not be whitespace-only")
			} else {
				b, marshalErr := json.MarshalIndent(report, "", "  ")
				if marshalErr != nil {
					runErr = fmt.Errorf("marshal migration report: %w", marshalErr)
				} else {
					b = append(b, '\n')
					if writeErr := os.WriteFile(opts.ReportPath, b, 0o600); writeErr != nil {
						runErr = writeErr
					}
				}
			}
		}
		if emitter == nil {
			return
		}
		status := "ok"
		errMsg := ""
		if runErr != nil {
			if errors.Is(runErr, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				status = "canceled"
			} else {
				status = "error"
			}
			errMsg = runErr.Error()
		} else if report != nil && report.HasFailures() {
			status = "failed"
		}
		payload := map[string]any{
			"scope":           "migrate",
			"nested":          opts.Nested,
			"status":          status,
			"elapsed_ms":      elapsedMS(start),
			"stream_complete": !opts.Nested,
		}
		if errMsg != "" {
			payload["error"] = errMsg
		}
		if report != nil {
			payload["summary"] = report.Summary
		}
		emitter.Emit(EventRunCompleted, eventRepoIdentity(opts), "", 0, payload)
	}()

	if opts.Wave < 0 || opts.Wave > 3 {
		return nil, fmt.Errorf("invalid --wave %d (valid: 1, 2, 3)", opts.Wave)
	}
	if opts.DryRun && opts.RequireRuntimeVerified {
		return nil, fmt.Errorf("%w: --require-runtime-verified cannot be combined with --dry-run", ErrInvalidOption)
	}
	if opts.ReportPath != "" && strings.TrimSpace(opts.ReportPath) == "" {
		return nil, errors.New("invalid --report path: must not be whitespace-only")
	}
	if opts.ReceiptDir != "" && strings.TrimSpace(opts.ReceiptDir) == "" {
		return nil, errors.New("invalid --receipt-dir path: must not be whitespace-only")
	}
	if opts.RequiredManifestPath != "" && strings.TrimSpace(opts.RequiredManifestPath) == "" {
		return nil, errors.New("invalid --required-manifest path: must not be whitespace-only")
	}
	if opts.Runner == nil && strings.TrimSpace(opts.AgentCmd) == "" {
		if agentErr := ValidateAgentName(opts.Agent); agentErr != nil {
			return nil, agentErr
		}
	}
	var (
		explicitManifest       *receipt.RequiredManifest
		requiredManifestDigest string
	)
	if opts.RequiredManifestPath != "" {
		var manifestErr error
		explicitManifest, requiredManifestDigest, manifestErr = loadRequiredManifestFile(opts.RequiredManifestPath)
		if manifestErr != nil {
			return nil, manifestErr
		}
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

	if opts.Policy.Pack != "" && !opts.Policy.Pack.IsValid() {
		return nil, fmt.Errorf("invalid policy pack %q", opts.Policy.Pack)
	}
	if opts.Policy.Profile == "" {
		pack := opts.Policy.Pack
		pol, polErr := policy.Default("")
		if polErr != nil {
			return nil, polErr
		}
		pol.Pack = pack
		opts.Policy = pol
	}
	if strings.TrimSpace(opts.BaseBranch) == "" {
		opts.BaseBranch = "main"
	}

	if opts.InstallGateOnly {
		if opts.LoadedPlan != nil || opts.PlanPath != "" {
			var (
				planMeta *plan.Plan
				planErr  error
			)
			if opts.LoadedPlan != nil {
				planMeta, planErr = validateLoadedPlan(opts.LoadedPlan, opts.PlanPath)
				if errors.Is(planErr, plan.ErrInvalidPlan) {
					planErr = fmt.Errorf("%w: %w", ErrInvalidOption, planErr)
				}
			} else {
				planMeta, planErr = loadPlanMetadata(opts.PlanPath)
			}
			if planErr != nil {
				return nil, planErr
			}
			if strings.TrimSpace(planMeta.BaseBranch) != "" {
				opts.BaseBranch = planMeta.BaseBranch
			}
			resolvedPack, packErr := reconcilePolicyPackWithPlan(opts.Policy.Pack, planMeta)
			if packErr != nil {
				return nil, packErr
			}
			opts.Policy.Pack = resolvedPack
		}
		report = &Report{
			Repo:                   opts.RepoRoot,
			Policy:                 string(opts.Policy.Profile),
			Pack:                   opts.Policy.EffectivePack(),
			BaseBranch:             opts.BaseBranch,
			DryRun:                 opts.DryRun,
			RequireRuntimeVerified: opts.RequireRuntimeVerified,
			MaxRetries:             opts.MaxRetries,
			Runner:                 "none",
			Steps:                  []StepReport{},
		}
		emitter.Emit(EventRunStarted, eventRepoIdentity(opts), "", 0, map[string]any{
			"scope":             "migrate",
			"nested":            opts.Nested,
			"policy":            report.Policy,
			"pack":              report.Pack,
			"base_branch":       report.BaseBranch,
			"dry_run":           report.DryRun,
			"install_gate_only": true,
			"step_count":        0,
		})
		if opts.DryRun {
			if baseErr := validateDryRunBase(ctx, opts); baseErr != nil {
				return nil, baseErr
			}
			report.Runner = "dry-run"
			report.ElapsedMS = elapsedMS(start)
			return report, nil
		}
		if rootErr := gitutil.VerifyWorktreeRoot(ctx, opts.RepoRoot); rootErr != nil {
			return nil, rootErr
		}
		if cleanErr := gitVerifyRepoClean(ctx, opts.RepoRoot); cleanErr != nil {
			return nil, cleanErr
		}
		if baseErr := requireBaseBranch(ctx, opts); baseErr != nil {
			return nil, baseErr
		}
		primaryHead := gitCapturePrimaryHead(ctx, opts.RepoRoot)
		defer func() {
			_ = gitRestorePrimaryHead(context.Background(), opts.RepoRoot, primaryHead)
		}()
		if gateErr := runInstallGate(ctx, opts, report); gateErr != nil {
			return report, gateErr
		}
		if report.InstallGatePRURL != "" && !report.InstallGatePRReused {
			report.Summary.PRsOpened++
		}
		report.ElapsedMS = elapsedMS(start)
		return report, nil
	}

	remPlan, scanRes, err := loadOrBuildPlan(ctx, opts)
	if err != nil {
		return nil, err
	}
	if remPlan.BaseBranch != "" {
		opts.BaseBranch = remPlan.BaseBranch
	}
	if opts.LoadedPlan != nil || opts.PlanPath != "" {
		resolvedPack, packErr := reconcilePolicyPackWithPlan(opts.Policy.Pack, remPlan)
		if packErr != nil {
			return nil, packErr
		}
		if resolvedPack != opts.Policy.Pack {
			opts.Policy.Pack = resolvedPack
			if remPlan.Pack == "" && resolvedPack != "" && resolvedPack != model.PackPQC {
				if refreshed, sErr := scanner.ScanRepo(ctx, opts.RepoRoot, opts.Policy); sErr == nil {
					scanRes = refreshed
				}
			}
		}
	}

	prompts, err := loadPromptLayersForPack(opts.RepoRoot, opts.PromptFile, opts.Policy.EffectivePack())
	if err != nil {
		return nil, err
	}

	steps, err := filterPlanSteps(remPlan.Steps, opts.Wave, opts.StepID, opts.Targets)
	if err != nil {
		return nil, err
	}
	for _, step := range steps {
		if packErr := validateStepPackCompatibility(step, opts.Policy); packErr != nil {
			return nil, packErr
		}
	}

	challengerRunner, err := ResolveChallengerRunner(opts)
	if err != nil {
		return nil, err
	}
	if opts.DryRun {
		if baseErr := validateDryRunBase(ctx, opts); baseErr != nil {
			return nil, baseErr
		}
	}

	report = &Report{
		Repo:                   opts.RepoRoot,
		Policy:                 string(opts.Policy.Profile),
		Pack:                   opts.Policy.EffectivePack(),
		BaseBranch:             opts.BaseBranch,
		DryRun:                 opts.DryRun,
		RequireRuntimeVerified: opts.RequireRuntimeVerified,
		MaxRetries:             opts.MaxRetries,
		Steps:                  make([]StepReport, 0, len(steps)),
	}
	if challengerRunner != nil {
		report.Challenger = challengerRunner.Name()
	}
	emitter.Emit(EventRunStarted, eventRepoIdentity(opts), "", 0, map[string]any{
		"scope":       "migrate",
		"nested":      opts.Nested,
		"policy":      report.Policy,
		"pack":        report.Pack,
		"base_branch": report.BaseBranch,
		"dry_run":     report.DryRun,
		"step_count":  len(steps),
	})

	if opts.DryRun {
		report.Runner = "dry-run"
		report.PolicyEnforcement = dryRunPolicyEnforcement(opts.RepoRoot, opts.Policy.EffectivePack())
		maxAttempts := 1 + opts.MaxRetries
		for _, step := range steps {
			brief := BuildStepBrief(BriefInput{
				Step:              step,
				Scan:              scanRes,
				PolicyName:        string(opts.Policy.Profile),
				Pack:              opts.Policy.EffectivePack(),
				PolicyEnforcement: report.PolicyEnforcement,
				Attempt:           1,
				MaxAttempts:       maxAttempts,
				Prompts:           prompts,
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

	// Non-dry-run: require canonical git worktree root, clean repository, and resolvable runner before touching branches.
	if rootErr := gitutil.VerifyWorktreeRoot(ctx, opts.RepoRoot); rootErr != nil {
		return nil, rootErr
	}
	if cleanErr := gitVerifyRepoClean(ctx, opts.RepoRoot); cleanErr != nil {
		return nil, cleanErr
	}
	if baseErr := requireBaseBranch(ctx, opts); baseErr != nil {
		return nil, baseErr
	}

	primaryHead := gitCapturePrimaryHead(ctx, opts.RepoRoot)
	defer func() {
		_ = gitRestorePrimaryHead(context.Background(), opts.RepoRoot, primaryHead)
	}()

	initialPrimaryUntracked, untrackedErr := gitListUntrackedFiles(ctx, opts.RepoRoot)
	if untrackedErr != nil {
		return nil, fmt.Errorf("snapshot pre-run untracked files: %w", untrackedErr)
	}

	if opts.ReceiptDir != "" {
		for _, step := range steps {
			if step.Scope == plan.ScopeLiveInfra || step.Branch == "" {
				continue
			}
			destPath, nameErr := safeReceiptDestPath(opts.ReceiptDir, step.ID)
			if nameErr != nil {
				return nil, nameErr
			}
			if rel, inside := relativePathInsideRepo(opts.RepoRoot, destPath); inside {
				if _, trackedErr := runGit(ctx, opts.RepoRoot, "ls-files", "--error-unmatch", "--", rel); trackedErr == nil {
					return nil, fmt.Errorf("--receipt-dir target %q is tracked in git; write receipts outside tracked files (e.g. a gitignored directory or outside the repository)", rel)
				}
			}
		}
	}

	var runner AgentRunner
	var resolveRunner func() (AgentRunner, error)
	if hasExecutableRepoSteps(steps) {
		if opts.Runner == nil && strings.TrimSpace(opts.AgentCmd) == "" {
			if err = ValidateAgentName(opts.Agent); err != nil {
				return nil, err
			}
		}
		if opts.Resume {
			// Resolve lazily so a fully verified stack can resume without a coding agent installed.
			report.Runner = "none"
			resolveRunner = func() (AgentRunner, error) {
				if runner != nil {
					return runner, nil
				}
				r, rErr := ResolveRunner(opts)
				if rErr != nil {
					return nil, rErr
				}
				runner = r
				report.Runner = r.Name()
				return r, nil
			}
		} else {
			runner, err = ResolveRunner(opts)
			if err != nil {
				return nil, err
			}
			report.Runner = runner.Name()
		}
	} else {
		report.Runner = "none"
	}

	if opts.InstallGate {
		if gateErr := runInstallGate(ctx, opts, report); gateErr != nil {
			return report, gateErr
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
		if ctx.Err() != nil {
			report.Summary = summarizeSteps(report.Steps)
			if report.InstallGatePRURL != "" && !report.InstallGatePRReused {
				report.Summary.PRsOpened++
			}
			report.ElapsedMS = elapsedMS(start)
			return report, fmt.Errorf("migration canceled: %w", ctx.Err())
		}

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

		if step.Scope == plan.ScopeLiveInfra {
			sRep.Status = StatusAwaitingRollout
			sRep.SkipReason = "live-infra steps require operator rollout and fresh latis probe / fleet verify-rollout verification"
			statusByID[step.ID] = sRep.Status
			logProgress(opts.Progress, "latis migrate: step %s -> awaiting_rollout (%s)", step.ID, sRep.SkipReason)
			emitter.Emit(EventStepCompleted, eventRepoIdentity(opts), step.ID, 0, map[string]any{"status": sRep.Status, "skip_reason": sRep.SkipReason})
			report.Steps = append(report.Steps, sRep)
			continue
		}
		if step.Branch == "" {
			sRep.Status = StatusSkipped
			sRep.SkipReason = "step has no target branch"
			statusByID[step.ID] = sRep.Status
			logProgress(opts.Progress, "latis migrate: step %s -> skipped (%s)", step.ID, sRep.SkipReason)
			emitter.Emit(EventStepCompleted, eventRepoIdentity(opts), step.ID, 0, map[string]any{"status": sRep.Status, "skip_reason": sRep.SkipReason})
			report.Steps = append(report.Steps, sRep)
			continue
		}

		if abortRunReason != "" {
			sRep.Status = StatusSkipped
			sRep.SkipReason = abortRunReason
			statusByID[step.ID] = sRep.Status
			logProgress(opts.Progress, "latis migrate: step %s -> skipped (%s)", step.ID, sRep.SkipReason)
			emitter.Emit(EventStepCompleted, eventRepoIdentity(opts), step.ID, 0, map[string]any{"status": sRep.Status, "skip_reason": sRep.SkipReason})
			report.Steps = append(report.Steps, sRep)
			continue
		}

		if culprit, aborted := abortedWave[step.Wave]; aborted {
			sRep.Status = StatusSkipped
			sRep.SkipReason = fmt.Sprintf("wave %d aborted after %s", step.Wave, culprit)
			statusByID[step.ID] = sRep.Status
			logProgress(opts.Progress, "latis migrate: step %s -> skipped (%s)", step.ID, sRep.SkipReason)
			emitter.Emit(EventStepCompleted, eventRepoIdentity(opts), step.ID, 0, map[string]any{"status": sRep.Status, "skip_reason": sRep.SkipReason})
			report.Steps = append(report.Steps, sRep)
			continue
		}

		if unmetDep := findUnmetDependency(step.DependsOn, statusByID); unmetDep != "" {
			sRep.Status = StatusSkipped
			sRep.SkipReason = fmt.Sprintf("dependency %s did not verify (%s)", unmetDep, statusByID[unmetDep])
			statusByID[step.ID] = sRep.Status
			logProgress(opts.Progress, "latis migrate: step %s -> skipped (%s)", step.ID, sRep.SkipReason)
			emitter.Emit(EventStepCompleted, eventRepoIdentity(opts), step.ID, 0, map[string]any{"status": sRep.Status, "skip_reason": sRep.SkipReason})
			report.Steps = append(report.Steps, sRep)
			continue
		}

		if !gitRefExists(ctx, opts.RepoRoot, step.BaseBranch) {
			sRep.Status = StatusSkipped
			sRep.SkipReason = fmt.Sprintf("base branch %s does not exist in git", step.BaseBranch)
			statusByID[step.ID] = sRep.Status
			logProgress(opts.Progress, "latis migrate: step %s -> skipped (%s)", step.ID, sRep.SkipReason)
			emitter.Emit(EventStepCompleted, eventRepoIdentity(opts), step.ID, 0, map[string]any{"status": sRep.Status, "skip_reason": sRep.SkipReason})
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
				abortRunReason = fmt.Sprintf("run aborted: base branch %s drifted from expected %s (now %s)", step.BaseBranch, gitutil.ShortSHA(wantBaseSHA), gitutil.ShortSHA(curBaseSHA))
				sRep.Status = StatusSkipped
				sRep.SkipReason = abortRunReason
				statusByID[step.ID] = sRep.Status
				report.Steps = append(report.Steps, sRep)
				continue
			}
		}

		emitter.Emit(EventStepStarted, eventRepoIdentity(opts), step.ID, 0, map[string]any{"wave": step.Wave, "scope": step.Scope, "branch": step.Branch, "base_branch": step.BaseBranch})
		executed, pendingRcpt, runnerErr := executeStep(ctx, opts, emitter, runner, resolveRunner, challengerRunner, step, scanRes, prompts, maxAttempts, primaryHead, protectedBaseBranches, initialPrimaryUntracked, explicitManifest, requiredManifestDigest)
		if runnerErr != nil {
			report.Summary = summarizeSteps(report.Steps)
			if report.InstallGatePRURL != "" && !report.InstallGatePRReused {
				report.Summary.PRsOpened++
			}
			report.ElapsedMS = elapsedMS(start)
			return report, runnerErr
		}
		if ctx.Err() != nil {
			emitter.Emit(EventStepCompleted, eventRepoIdentity(opts), step.ID, len(executed.Attempts), map[string]any{
				"status":         executed.Status,
				"verified":       false,
				"commit_sha":     "",
				"plateau_reason": executed.PlateauReason,
			})
			report.Steps = append(report.Steps, executed)
			report.Summary = summarizeSteps(report.Steps)
			if report.InstallGatePRURL != "" && !report.InstallGatePRReused {
				report.Summary.PRsOpened++
			}
			report.ElapsedMS = elapsedMS(start)
			return report, fmt.Errorf("migration canceled: %w", ctx.Err())
		}
		if pendingRcpt != nil {
			if writeErr := WriteReceiptAtomic(pendingRcpt.destPath, pendingRcpt.rcpt); writeErr != nil {
				gitRestoreOrDeleteBranch(context.Background(), opts.RepoRoot, step.Branch, pendingRcpt.priorStepSHA)
				executed.Status = StatusFailed
				executed.Verified = false
				executed.CommitSHA = ""
				executed.VerifiedTreeSHA = ""
				errChk := CheckResult{
					Name:           "receipt-write",
					Passed:         false,
					Outcome:        model.OutcomeError,
					EvidenceMethod: model.MethodDeterministicGitTree,
					Error:          writeErr.Error(),
				}
				if len(executed.Attempts) > 0 {
					last := &executed.Attempts[len(executed.Attempts)-1]
					last.Passed = false
					last.Checks = append(last.Checks, errChk)
					last.FailureSummary = writeErr.Error()
				} else {
					executed.Attempts = append(executed.Attempts, AttemptTrace{
						Attempt:        1,
						Checks:         []CheckResult{errChk},
						FailureSummary: writeErr.Error(),
					})
				}
			} else {
				if rel, inside := relativePathInsideRepo(opts.RepoRoot, pendingRcpt.destPath); inside {
					initialPrimaryUntracked[rel] = true
				}
				emitter.Emit(EventReceiptWritten, eventRepoIdentity(opts), step.ID, pendingRcpt.attempt, map[string]any{
					"receipt_id": pendingRcpt.rcpt.ReceiptID,
					"path":       pendingRcpt.destPath,
					"verdict":    pendingRcpt.rcpt.Verdict,
					"step_id":    step.ID,
				})
			}
		}
		emitter.Emit(EventStepCompleted, eventRepoIdentity(opts), step.ID, len(executed.Attempts), map[string]any{
			"status":         executed.Status,
			"verified":       executed.Verified,
			"commit_sha":     executed.CommitSHA,
			"plateau_reason": executed.PlateauReason,
		})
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
			var existingPR ExistingPR
			if opts.ExistingOpenPRs != nil {
				existingPR = opts.ExistingOpenPRs[step.ID]
			}
			prURL, pushedSHA, prReused, prErr := openPullRequest(ctx, opts.RepoRoot, step, executed, verifiedBaseSHA, existingPR, opts.Resume, opts.BeforePRCreate)
			executed.PushedCommitSHA = pushedSHA
			executed.PRReused = prReused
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
	if report.InstallGatePRURL != "" && !report.InstallGatePRReused {
		report.Summary.PRsOpened++
	}
	report.ElapsedMS = elapsedMS(start)
	return report, nil
}

func requireBaseBranch(ctx context.Context, opts Options) error {
	if gitRefExists(ctx, opts.RepoRoot, opts.BaseBranch) {
		return nil
	}
	return fmt.Errorf("base branch %q does not exist in %s (pass --base <branch>)", opts.BaseBranch, opts.RepoRoot)
}

// validateDryRunBase rejects a missing base branch so a dry run cannot preview steps that a
// real run would refuse. Directories outside git have no branches to check and still get briefs.
func validateDryRunBase(ctx context.Context, opts Options) error {
	if commonDir, _ := gitCommonDir(ctx, opts.RepoRoot); commonDir == "" {
		return nil
	}
	return requireBaseBranch(ctx, opts)
}

type pendingStepReceipt struct {
	destPath     string
	attempt      int
	priorStepSHA string
	rcpt         *receipt.Receipt
}

func executeStep(
	ctx context.Context,
	opts Options,
	emitter *EventEmitter,
	runner AgentRunner,
	resolveRunner func() (AgentRunner, error),
	challengerRunner AgentRunner,
	step plan.Step,
	initialScan *model.ScanResult,
	prompts PromptLayers,
	maxAttempts int,
	primaryHead primaryHeadState,
	protectedBaseBranches map[string]bool,
	initialPrimaryUntracked map[string]bool,
	explicitManifest *receipt.RequiredManifest,
	requiredManifestDigest string,
) (StepReport, *pendingStepReceipt, error) {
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

	failStepSetup := func(checkName, errMsg string) (StepReport, *pendingStepReceipt, error) {
		logProgress(opts.Progress, "latis migrate: step %s -> failed (%s): %s", step.ID, checkName, errMsg)
		sRep.Status = StatusFailed
		sRep.Attempts = append(sRep.Attempts, AttemptTrace{
			Attempt:        1,
			Checks:         []CheckResult{{Name: checkName, Passed: false, Error: errMsg}},
			FailureSummary: errMsg,
		})
		return sRep, nil, nil
	}

	origBranch := primaryHead.symbolicBranch
	if origBranch != "" && origBranch == step.Branch {
		return failStepSetup("git-branch-integrity",
			fmt.Sprintf("cannot run step %s while primary worktree is checked out on %s; checkout %s first", step.ID, step.Branch, opts.BaseBranch))
	}

	initialLocalRefs, listErr := gitListLocalBranches(ctx, opts.RepoRoot)
	if listErr != nil {
		return failStepSetup("git-base", listErr.Error())
	}

	baseSHA, err := gitRevParse(ctx, opts.RepoRoot, step.BaseBranch)
	if err != nil {
		return failStepSetup("git-base", err.Error())
	}

	gitMeta, metaErr := captureGitMetaSnapshot(ctx, opts.RepoRoot)
	if metaErr != nil {
		return failStepSetup("git-base", metaErr.Error())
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
		return failStepSetup("git-worktree", err.Error())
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

	cleanupFailedStep := func() string {
		if h, hErr := gitRevParse(context.Background(), wtDir, "HEAD"); hErr == nil && h != "" {
			lastWtHeadSHA = h
		}
		gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
		restoreErr := restoreProtectedRefs(context.Background(), opts.RepoRoot, snap, lastWtHeadSHA)
		gitRestoreOrDeleteBranch(context.Background(), opts.RepoRoot, step.Branch, snap.priorStepSHA)
		return restoreErr
	}

	failStepAttempt := func(trace AttemptTrace, checkName, errMsg string, appendCheck, includeRestoreWarning bool, errForFP error) (StepReport, *pendingStepReceipt, error) {
		if includeRestoreWarning {
			if restoreErr := cleanupFailedStep(); restoreErr != "" {
				errMsg += "; restore warning: " + restoreErr
			}
		}
		chk := CheckResult{
			Name:   checkName,
			Passed: false,
			Error:  errMsg,
		}
		trace.Passed = false
		if appendCheck {
			trace.Checks = append(trace.Checks, chk)
		} else {
			trace.Checks = []CheckResult{chk}
		}
		trace.FailureFingerprint = ComputeFailureFingerprint(wtDir, trace.Checks, errForFP)
		trace.FailureSummary = SummarizeFailure(trace.Checks, errForFP)
		logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d -> failed: %s", step.ID, trace.Attempt, maxAttempts, compactEvidenceLine(trace.FailureSummary, 160))
		sRep.Attempts = append(sRep.Attempts, trace)
		sRep.Status = StatusFailed
		if !includeRestoreWarning {
			cleanupFailedStep()
		}
		return sRep, nil, nil
	}

	baseAgentPol := loadBaseAgentPolicyAtCommit(ctx, opts.RepoRoot, baseSHA)

	cancelStep := func(trace AttemptTrace) (StepReport, *pendingStepReceipt, error) {
		trace.Passed = false
		trace.FailureSummary = fmt.Sprintf("migration canceled: %v", ctx.Err())
		sRep.Attempts = append(sRep.Attempts, trace)
		sRep.Status = StatusFailed
		cleanupFailedStep()
		return sRep, nil, nil
	}

	type commitVerification struct {
		evalNow         time.Time
		branchViolation string
	}
	// verifyCommit runs every deterministic check plus the optional challenger against an
	// immutable commit and records the outcome on trace. Agent attempts and resumed branches
	// share it so --resume can never accept less evidence than a fresh attempt.
	verifyCommit := func(trace *AttemptTrace, commitSHA, treeSHA string, resp AgentResponse, agentErr error) commitVerification {
		res := commitVerification{evalNow: time.Now().UTC()}
		checks, changed, allPassed := verifyStepAtCommitWithOptions(ctx, wtDir, step, opts.Policy, baseSHA, commitSHA, treeSHA, verifyStepOptions{
			evalNow:          res.evalNow,
			requiredManifest: explicitManifest,
		})
		for _, chk := range checks {
			emitter.Emit(EventCheckResult, eventRepoIdentity(opts), step.ID, trace.Attempt, chk)
		}
		trace.ChangedFiles = changed
		trace.Checks = checks
		trace.AgentActions = resolveAttemptAgentActions(runner, resp, wtDir, checks)
		trace.Passed = agentErr == nil && allPassed

		// Re-check branch binding (including that refs/heads/<step.Branch> and worktree HEAD/tree
		// did not move off commitSHA/treeSHA during verification) unconditionally.
		if res.branchViolation = checkBranchBinding(ctx, opts.RepoRoot, wtDir, snap, commitSHA, treeSHA); res.branchViolation != "" {
			return res
		}
		if !trace.Passed || challengerRunner == nil {
			return res
		}

		logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d -> challenger review (%s)...", step.ID, trace.Attempt, maxAttempts, challengerRunner.Name())
		chalRes, chalCheck := runChallengerAtCommit(ctx, opts, challengerRunner, step, trace.Attempt, baseSHA, commitSHA, checks, baseAgentPol)
		emitter.Emit(EventChallengerResult, eventRepoIdentity(opts), step.ID, trace.Attempt, map[string]any{
			"runner":  chalRes.Runner,
			"model":   chalRes.Model,
			"verdict": chalRes.Verdict,
			"summary": chalRes.Summary,
			"error":   chalRes.Error,
		})
		emitter.Emit(EventCheckResult, eventRepoIdentity(opts), step.ID, trace.Attempt, chalCheck)
		trace.Challenger = &chalRes
		trace.Checks = append(trace.Checks, chalCheck)
		trace.Passed = chalCheck.Passed
		if ctx.Err() == nil {
			// Re-verify branch binding unconditionally after challenger execution.
			res.branchViolation = checkBranchBinding(ctx, opts.RepoRoot, wtDir, snap, commitSHA, treeSHA)
		}
		return res
	}

	buildPendingReceipt := func(trace AttemptTrace, commitSHA, treeSHA string, evalNow time.Time) (*pendingStepReceipt, error) {
		if opts.ReceiptDir == "" {
			return nil, nil
		}
		destPath, nameErr := safeReceiptDestPath(opts.ReceiptDir, step.ID)
		if nameErr != nil {
			return nil, nameErr
		}
		manifestDigest := requiredManifestDigest
		if manifestDigest == "" {
			if baseRaw, present, readErr := readGitRegularBlob(ctx, opts.RepoRoot, baseSHA, receipt.DefaultManifestRelPath); readErr == nil && present {
				if _, parseErr := receipt.ParseRequiredManifest(baseRaw); parseErr == nil {
					manifestDigest = receipt.SHA256Digest(baseRaw)
				}
			}
		}
		rcpt, buildErr := BuildReceiptFromVerifyStep(&VerifyStepReport{
			SchemaVersion:    VerifyStepSchemaVersion,
			Verdict:          computeVerifyVerdict(trace.Checks),
			ExecutionMode:    "exec_enabled",
			Policy:           string(opts.Policy.Profile),
			Pack:             opts.Policy.EffectivePack(),
			Repo:             opts.RepoRoot,
			BaseRef:          step.BaseBranch,
			HeadRef:          step.Branch,
			BaseSHA:          baseSHA,
			HeadCommitSHA:    commitSHA,
			HeadTreeSHA:      treeSHA,
			StepID:           step.ID,
			Scope:            step.Scope,
			Rules:            slices.Clone(step.Rules),
			VerifyCmds:       slices.Clone(step.VerifyCmds),
			StepFindings:     toFindingRefs(step.Findings),
			ApprovedTargets:  slices.Clone(step.Files),
			EffectiveTargets: slices.Clone(step.Files),
			ChangedFiles:     slices.Clone(trace.ChangedFiles),
			Checks:           trace.Checks,
			Challenger:       trace.Challenger,
			AgentActions:     toReceiptAgentActions(trace.AgentActions),
		}, opts.Policy, opts.LatisVersion, evalNow, manifestDigest)
		if buildErr != nil {
			return nil, buildErr
		}
		return &pendingStepReceipt{
			destPath:     destPath,
			attempt:      trace.Attempt,
			priorStepSHA: snap.priorStepSHA,
			rcpt:         rcpt,
		}, nil
	}

	// A resumable branch must already contain the current base tip; a diverged branch would be
	// verified against a base it was never built on, so it takes the normal preserve-and-rerun path.
	if opts.Resume && snap.priorStepSHA != "" && snap.priorStepSHA != baseSHA && gitIsAncestor(ctx, opts.RepoRoot, baseSHA, snap.priorStepSHA) {
		logProgress(opts.Progress, "latis migrate: step %s -> resuming existing branch %s (%s)...", step.ID, step.Branch, gitutil.ShortSHA(snap.priorStepSHA))
		if err := gitAddWorktree(ctx, opts.RepoRoot, wtDir, step.Branch, snap.priorStepSHA); err != nil {
			return failStepSetup("git-worktree", formatWorktreeAddError(opts.RepoRoot, step.Branch, err))
		}
		treeSHA, treeErr := gitRevParse(ctx, wtDir, snap.priorStepSHA+"^{tree}")
		if treeErr != nil {
			return failStepSetup("git-worktree", treeErr.Error())
		}
		trace := AttemptTrace{Attempt: 1}
		verified := verifyCommit(&trace, snap.priorStepSHA, treeSHA, AgentResponse{}, nil)
		if verified.branchViolation != "" {
			return failStepAttempt(trace, "git-branch-integrity", verified.branchViolation, true, true, nil)
		}
		if ctx.Err() != nil {
			return cancelStep(trace)
		}
		if trace.Passed {
			pending, rcptErr := buildPendingReceipt(trace, snap.priorStepSHA, treeSHA, verified.evalNow)
			if rcptErr != nil {
				return failStepAttempt(trace, "receipt-write", rcptErr.Error(), true, false, nil)
			}
			logProgress(opts.Progress, "latis migrate: step %s -> verified existing branch (%s); agent not invoked", step.ID, gitutil.ShortSHA(snap.priorStepSHA))
			sRep.Attempts = append(sRep.Attempts, trace)
			sRep.Status = StatusVerified
			sRep.Verified = true
			sRep.Resumed = true
			sRep.CommitSHA = snap.priorStepSHA
			sRep.VerifiedTreeSHA = treeSHA
			return sRep, pending, nil
		}
		logProgress(opts.Progress, "latis migrate: step %s -> existing branch %s did not verify (%s); invoking agent", step.ID, step.Branch, compactEvidenceLine(SummarizeFailure(trace.Checks, nil), 160))
		gitRemoveWorktree(ctx, opts.RepoRoot, wtDir)
	}

	if runner == nil && resolveRunner != nil {
		var rErr error
		runner, rErr = resolveRunner()
		if rErr != nil {
			return sRep, nil, rErr
		}
	}

	if snap.priorStepSHA != "" && snap.priorStepSHA != baseSHA && !gitIsAncestor(ctx, opts.RepoRoot, snap.priorStepSHA, baseSHA) {
		preservedRef, presErr := gitSavePreservedRefChecked(ctx, opts.RepoRoot, step.Branch, snap.priorStepSHA)
		if presErr != nil {
			return failStepSetup("git-worktree", fmt.Sprintf("preserve existing branch %s (%s): %v", step.Branch, gitutil.ShortSHA(snap.priorStepSHA), presErr))
		}
		logProgress(opts.Progress, "latis migrate: preserved prior %s commit %s at %s", step.Branch, gitutil.ShortSHA(snap.priorStepSHA), preservedRef)
	}

	if err := gitAddWorktree(ctx, opts.RepoRoot, wtDir, step.Branch, step.BaseBranch); err != nil {
		return failStepSetup("git-worktree", formatWorktreeAddError(opts.RepoRoot, step.Branch, err))
	}

	// Refresh factual-tier scan on the actual base branch so stacked steps see Wave 1 upgrades.
	stepScan := initialScan
	if refreshed, scanErr := scanner.ScanRepo(ctx, wtDir, opts.Policy); scanErr == nil {
		stepScan = refreshed
	}

	var prevFP string
	var priorTrace *AttemptTrace

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			sRep.Status = StatusFailed
			cleanupFailedStep()
			return sRep, nil, nil
		}

		preAttemptSHA, _ := gitRevParse(ctx, wtDir, "HEAD")

		brief := BuildStepBrief(BriefInput{
			Step:        step,
			Scan:        stepScan,
			PolicyName:  string(opts.Policy.Profile),
			Pack:        opts.Policy.EffectivePack(),
			Attempt:     attempt,
			MaxAttempts: maxAttempts,
			PriorTrace:  priorTrace,
			Prompts:     prompts,
		})

		logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d (%s)...", step.ID, attempt, maxAttempts, runner.Name())
		emitter.Emit(EventAttemptStarted, eventRepoIdentity(opts), step.ID, attempt, map[string]any{"runner": runner.Name(), "max_attempts": maxAttempts})

		attemptCtx, attemptCancel := context.WithTimeout(ctx, opts.AgentTimeout)
		resp, agentErr := runner.Run(attemptCtx, AgentRequest{
			RepoRoot:                wtDir,
			Step:                    step,
			Attempt:                 attempt,
			Prompt:                  brief,
			Model:                   opts.Model,
			BaseAgentPolicyResolved: baseAgentPol.resolved,
			BaseAgentPolicyPresent:  baseAgentPol.present,
			BaseAgentPolicy:         baseAgentPol.policy,
			BaseAgentPolicyErr:      baseAgentPol.err,
		})
		timedOut := errors.Is(attemptCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
		attemptCancel()
		if ctx.Err() != nil {
			cancelErr := fmt.Errorf("migration canceled: %w", ctx.Err())
			trace := AttemptTrace{
				Attempt:        attempt,
				AgentOutput:    truncateText(resp.Output, 4096),
				AgentError:     cancelErr.Error(),
				Checks:         []CheckResult{{Name: "signal-cancel", Passed: false, Error: cancelErr.Error()}},
				FailureSummary: cancelErr.Error(),
			}
			logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d -> canceled: %s", step.ID, attempt, maxAttempts, cancelErr.Error())
			sRep.Attempts = append(sRep.Attempts, trace)
			sRep.Status = StatusFailed
			cleanupFailedStep()
			return sRep, nil, nil
		}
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
			return failStepAttempt(trace, "git-branch-integrity", branchViolation, false, true, agentErr)
		}

		// Commit working-tree edits on step.Branch, then pin the exact commit SHA and tree SHA
		// BEFORE any deterministic verification check runs.
		if _, commitErr := gitCommitWorkingTree(ctx, wtDir, fmt.Sprintf("latis(migrate): %s attempt %d", step.ID, attempt), opts.Getenv); commitErr != nil {
			return failStepAttempt(trace, "git-commit", commitErr.Error(), false, false, agentErr)
		}

		attemptCommitSHA, revErr := gitRevParse(ctx, wtDir, "HEAD")
		attemptTreeSHA, treeErr := gitRevParse(ctx, wtDir, attemptCommitSHA+"^{tree}")
		stepRefSHA, refErr := gitRevParse(ctx, opts.RepoRoot, "refs/heads/"+step.Branch)
		if revErr != nil || treeErr != nil || refErr != nil || attemptCommitSHA == "" || attemptTreeSHA == "" || stepRefSHA != attemptCommitSHA {
			errMsg := fmt.Sprintf("bind attempt commit/tree before verification failed (head=%s ref=%s tree=%s)", gitutil.ShortSHA(attemptCommitSHA), gitutil.ShortSHA(stepRefSHA), gitutil.ShortSHA(attemptTreeSHA))
			return failStepAttempt(trace, "git-branch-integrity", errMsg, false, true, agentErr)
		}

		verified := verifyCommit(&trace, attemptCommitSHA, attemptTreeSHA, resp, agentErr)
		if verified.branchViolation != "" {
			return failStepAttempt(trace, "git-branch-integrity", verified.branchViolation, true, true, agentErr)
		}
		if ctx.Err() != nil {
			return cancelStep(trace)
		}
		checks := trace.Checks

		if trace.Passed {
			commitMsg := fmt.Sprintf("pqc(%s): %s", step.ID, step.Title)
			switch step.Scope {
			case plan.ScopeRepoHardening:
				commitMsg = fmt.Sprintf("harden(%s): %s", step.ID, step.Title)
			case plan.ScopeRepoAgentSec:
				commitMsg = fmt.Sprintf("agent-sec(%s): %s", step.ID, step.Title)
			default:
			}
			sha, squashErr := gitSquashOntoBasePlumbing(ctx, opts.RepoRoot, wtDir, step.Branch, baseSHA, attemptCommitSHA, attemptTreeSHA, commitMsg, opts.Getenv)
			if squashErr != nil {
				return failStepAttempt(trace, "git-squash", squashErr.Error(), true, false, nil)
			}

			stepBranchSHA, revErr := gitRevParse(ctx, opts.RepoRoot, "refs/heads/"+step.Branch)
			stepTreeSHA, stepTreeErr := gitRevParse(ctx, opts.RepoRoot, stepBranchSHA+"^{tree}")
			if revErr != nil || stepTreeErr != nil || stepBranchSHA != sha || stepBranchSHA == baseSHA || stepTreeSHA != attemptTreeSHA {
				errMsg := fmt.Sprintf("verified commit %s (tree %s) is not anchored on %s (branch=%s, tree=%s, base=%s)", sha, attemptTreeSHA, step.Branch, stepBranchSHA, stepTreeSHA, baseSHA)
				return failStepAttempt(trace, "git-branch-integrity", errMsg, true, false, nil)
			}

			pending, rcptErr := buildPendingReceipt(trace, sha, attemptTreeSHA, verified.evalNow)
			if rcptErr != nil {
				return failStepAttempt(trace, "receipt-write", rcptErr.Error(), true, false, nil)
			}

			logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d -> verified (%s)", step.ID, attempt, maxAttempts, gitutil.ShortSHA(sha))
			sRep.Attempts = append(sRep.Attempts, trace)
			sRep.Status = StatusVerified
			sRep.Verified = true
			sRep.CommitSHA = sha
			sRep.VerifiedTreeSHA = attemptTreeSHA
			return sRep, pending, nil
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
			return sRep, nil, nil
		}
		prevFP = fp

		if attempt == maxAttempts {
			sRep.Status = StatusPlateau
			sRep.Plateaued = true
			sRep.PlateauReason = fmt.Sprintf("exhausted max retries (%d) after %d attempt(s); last failure fingerprint %s", opts.MaxRetries, attempt, fp)
			logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d -> plateau (%s)", step.ID, attempt, maxAttempts, sRep.PlateauReason)
			cleanupFailedStep()
			return sRep, nil, nil
		}

		logProgress(opts.Progress, "latis migrate: step %s attempt %d/%d -> failed: %s", step.ID, attempt, maxAttempts, compactEvidenceLine(trace.FailureSummary, 160))
		if shouldResetWorktreeForRetry(checks) {
			gitResetWorktreeToBranch(ctx, wtDir, step.Branch, baseSHA)
		}
	}

	sRep.Status = StatusFailed
	cleanupFailedStep()
	return sRep, nil, nil
}

func resolveAttemptAgentActions(runner AgentRunner, resp AgentResponse, wtDir string, checks []CheckResult) *agentpolicy.ActionSummary {
	if _, isBYOK := runner.(*BYOKRunner); isBYOK && resp.AgentActions != nil {
		cp := *resp.AgentActions
		cp.EnforcementLevel = agentpolicy.EnforcementActivelyEnforced
		return &cp
	}
	if !hasRepoAgentPolicyFile(wtDir) {
		return nil
	}
	level := agentpolicy.EnforcementDeclared
	for _, chk := range checks {
		if chk.Name == "agent-policy-diff" {
			level = agentpolicy.EnforcementEvaluated
			break
		}
	}
	return &agentpolicy.ActionSummary{
		EnforcementLevel: level,
		Count:            0,
		DeniedCount:      0,
	}
}

func hasRepoAgentPolicyFile(repoDir string) bool {
	if strings.TrimSpace(repoDir) == "" {
		return false
	}
	info, err := os.Lstat(filepath.Join(repoDir, filepath.FromSlash(agentpolicy.DefaultRelPath)))
	return err == nil && info != nil
}

func dryRunPolicyEnforcement(repoRoot string, pack model.PackID) string {
	if hasRepoAgentPolicyFile(repoRoot) {
		if pack.Includes(model.PackAgentSec) {
			return string(agentpolicy.EnforcementEvaluated)
		}
		return string(agentpolicy.EnforcementDeclared)
	}
	if pack.Includes(model.PackAgentSec) {
		return "absent"
	}
	return ""
}

func toReceiptAgentActions(summary *agentpolicy.ActionSummary) *receipt.AgentActionsEntry {
	if summary == nil {
		return nil
	}
	return &receipt.AgentActionsEntry{
		EnforcementLevel: string(summary.EnforcementLevel),
		Digest:           summary.Digest,
		Count:            summary.Count,
		DeniedCount:      summary.DeniedCount,
	}
}

func installGateBranchForPack(pack model.PackID) string {
	switch pack {
	case model.PackHardening:
		return "harden/install-gate"
	case model.PackAgentSec:
		return "agent-sec/install-gate"
	case model.PackAll:
		return "security/install-gate"
	default:
		return "pqc/install-gate"
	}
}

func installGateCommitTitle(pack model.PackID) string {
	switch pack {
	case model.PackHardening:
		return "ci: install Latis hardening downgrade gate"
	case model.PackAgentSec:
		return "ci: install Latis agent security downgrade gate"
	case model.PackAll:
		return "ci: install Latis PQC & hardening downgrade gate"
	default:
		return "ci: install Latis PQC downgrade gate"
	}
}

func runInstallGate(ctx context.Context, opts Options, report *Report) error {
	pack := opts.Policy.EffectivePack()
	gateBranch := installGateBranchForPack(pack)
	priorSHA, priorExists, lookupErr := gitutil.LookupRef(ctx, opts.RepoRoot, "refs/heads/"+gateBranch)
	if lookupErr != nil {
		return fmt.Errorf("inspect existing gate branch %s: %w", gateBranch, lookupErr)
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

	if priorExists && priorSHA != "" {
		gateBaseRefSHA, baseRevErr := gitRevParse(ctx, opts.RepoRoot, opts.BaseBranch)
		if baseRevErr != nil {
			return fmt.Errorf("resolve gate base branch %s: %w", opts.BaseBranch, baseRevErr)
		}
		if priorSHA != gateBaseRefSHA && !gitIsAncestor(ctx, opts.RepoRoot, priorSHA, gateBaseRefSHA) {
			preservedRef, presErr := gitSavePreservedRefChecked(ctx, opts.RepoRoot, gateBranch, priorSHA)
			if presErr != nil {
				return fmt.Errorf("preserve existing gate branch %s (%s): %w", gateBranch, gitutil.ShortSHA(priorSHA), presErr)
			}
			logProgress(opts.Progress, "latis migrate: preserved prior %s commit %s at %s", gateBranch, gitutil.ShortSHA(priorSHA), preservedRef)
		}
	}

	if addErr := gitAddWorktree(ctx, opts.RepoRoot, wtDir, gateBranch, opts.BaseBranch); addErr != nil {
		return fmt.Errorf("create worktree for %s: %s", gateBranch, formatWorktreeAddError(opts.RepoRoot, gateBranch, addErr))
	}

	initRes, err := adapters.InitWithResult(wtDir, "github-actions", adapters.InitOptions{
		Pack:               string(pack),
		ReleaseVersion:     opts.GateReleaseVersion,
		ReleaseVersionFlag: "--gate-release-version",
		Force:              true,
	})
	if err != nil {
		gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
		gitRestoreOrDeleteBranch(context.Background(), opts.RepoRoot, gateBranch, priorSHA)
		return fmt.Errorf("install gate via latis init: %w", err)
	}

	commitTitle := installGateCommitTitle(pack)
	committed, err := gitCommitWorkingTree(ctx, wtDir, commitTitle, opts.Getenv)
	if err != nil {
		gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
		gitRestoreOrDeleteBranch(context.Background(), opts.RepoRoot, gateBranch, priorSHA)
		return fmt.Errorf("commit installed gate: %w", err)
	}

	report.InstallGateBranch = gateBranch
	report.InstallGateFiles = initRes.WrittenFiles
	if gateSHA, revErr := gitRevParse(ctx, wtDir, "HEAD"); revErr == nil {
		report.InstallGateCommitSHA = gateSHA
	}

	if !committed {
		gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
		gitRestoreOrDeleteBranch(context.Background(), opts.RepoRoot, gateBranch, priorSHA)
		return nil
	}

	gateBaseSHA, baseErr := gitRevParse(ctx, wtDir, opts.BaseBranch)
	if baseErr != nil {
		gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
		gitRestoreOrDeleteBranch(context.Background(), opts.RepoRoot, gateBranch, priorSHA)
		return fmt.Errorf("resolve gate base branch %s: %w", opts.BaseBranch, baseErr)
	}
	gateCommitSHA, revErr := gitRevParse(ctx, wtDir, "HEAD")
	if revErr != nil {
		gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
		gitRestoreOrDeleteBranch(context.Background(), opts.RepoRoot, gateBranch, priorSHA)
		return fmt.Errorf("resolve installed gate commit SHA: %w", revErr)
	}
	gateDiffPol := opts.Policy
	gateDiffPol.Pack = opts.Policy.EffectivePack()
	gateDiffPol.ExtraPacks = slices.Clone(opts.Policy.ExtraPacks)
	if !gateDiffPol.IncludesPack(model.PackPQC) {
		gateDiffPol.ExtraPacks = append(gateDiffPol.ExtraPacks, model.PackPQC)
	}
	var gatePreCompat map[model.Fingerprint]bool
	if pack == model.PackHardening || pack == model.PackAgentSec {
		gatePreCompat = baseCompatFingerprints(ctx, wtDir, gateBaseSHA, gateDiffPol)
	}
	diffChk := checkDiffGateAtCommit(ctx, wtDir, gateBaseSHA, gateCommitSHA, gateDiffPol, gatePreCompat, time.Now().UTC())
	if !diffChk.Passed {
		gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
		gitRestoreOrDeleteBranch(context.Background(), opts.RepoRoot, gateBranch, priorSHA)
		return fmt.Errorf("installed gate failed diff check: %s", diffChk.Error)
	}
	if opts.Resume && priorExists && priorSHA != "" && priorSHA != gateBaseSHA && gitIsAncestor(ctx, opts.RepoRoot, gateBaseSHA, priorSHA) {
		priorTreeSHA, priorTreeErr := gitRevParse(ctx, opts.RepoRoot, priorSHA+"^{tree}")
		gateTreeSHA, gateTreeErr := gitRevParse(ctx, opts.RepoRoot, gateCommitSHA+"^{tree}")
		if priorTreeErr == nil && gateTreeErr == nil && priorTreeSHA == gateTreeSHA {
			if _, resetErr := runGit(ctx, wtDir, "checkout", "-B", gateBranch, priorSHA); resetErr != nil {
				gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
				gitRestoreOrDeleteBranch(context.Background(), opts.RepoRoot, gateBranch, priorSHA)
				return fmt.Errorf("restore prior gate branch %s (%s): %w", gateBranch, gitutil.ShortSHA(priorSHA), resetErr)
			}
			gotSHA, tipErr := gitRevParse(ctx, opts.RepoRoot, "refs/heads/"+gateBranch)
			if tipErr != nil || gotSHA != priorSHA {
				gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
				gitRestoreOrDeleteBranch(context.Background(), opts.RepoRoot, gateBranch, priorSHA)
				return fmt.Errorf("verify restored gate branch %s tip: got %s, want %s", gateBranch, gitutil.ShortSHA(gotSHA), gitutil.ShortSHA(priorSHA))
			}
			gateCommitSHA = priorSHA
			report.InstallGateCommitSHA = priorSHA
		}
	}
	if opts.OpenPRs {
		gateStepID := "install-gate"
		if pack == model.PackHardening || pack == model.PackAgentSec || pack == model.PackAll {
			gateStepID = "install-gate:" + string(pack)
		}
		var existingGatePR ExistingPR
		if opts.ExistingOpenPRs != nil {
			if ep, ok := opts.ExistingOpenPRs[gateStepID]; ok {
				existingGatePR = ep
			} else {
				existingGatePR = opts.ExistingOpenPRs["install-gate"]
			}
		}
		prURL, pushedSHA, prReused, prErr := openGatePullRequest(ctx, opts.RepoRoot, opts.BaseBranch, gateBranch, gateStepID, gateCommitSHA, commitTitle, initRes.WrittenFiles, existingGatePR, opts.Resume, opts.BeforePRCreate)
		report.InstallGatePushedSHA = pushedSHA
		report.InstallGatePRReused = prReused
		if prErr != nil {
			return prErr
		}
		report.InstallGatePRURL = prURL
	}

	return nil
}

func loadPlanMetadata(planPath string) (*plan.Plan, error) {
	loaded, err := plan.LoadFile(planPath)
	if err != nil {
		if errors.Is(err, plan.ErrInvalidPlan) {
			return nil, fmt.Errorf("%w: %w", ErrInvalidOption, err)
		}
		return nil, err
	}
	return loaded, nil
}

func inferPlanPack(p *plan.Plan) model.PackID {
	if p == nil {
		return ""
	}
	if p.Pack != "" {
		return p.Pack
	}
	var needPQC, needHardening, needAgentSec bool
	for _, s := range p.Steps {
		sPQC, sHard, sAgent := stepRequiredPacks(s)
		needPQC = needPQC || sPQC
		needHardening = needHardening || sHard
		needAgentSec = needAgentSec || sAgent
	}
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
	default:
		return ""
	}
}

func reconcilePolicyPackWithPlan(policyPack model.PackID, p *plan.Plan) (model.PackID, error) {
	if p == nil {
		return policyPack, nil
	}
	planPack := inferPlanPack(p)
	if policyPack == "" {
		return planPack, nil
	}
	if p.Pack != "" && !policyPack.Includes(p.Pack) {
		return "", fmt.Errorf("policy pack %q conflicts with plan pack %q (omit --pack or pass --pack %s)", policyPack, p.Pack, p.Pack)
	}
	if p.Pack == "" && planPack != "" && !policyPack.Includes(planPack) {
		return "", fmt.Errorf("policy pack %q conflicts with plan steps requiring pack %q (omit --pack or pass --pack %s)", policyPack, planPack, planPack)
	}
	return policyPack, nil
}

func logProgress(w io.Writer, format string, args ...any) {
	if w == nil {
		return
	}
	_, _ = fmt.Fprintf(w, format+"\n", args...)
}

func shouldResetWorktreeForRetry(checks []CheckResult) bool {
	for _, chk := range checks {
		if !chk.Passed && (chk.Name == "step-scope" || chk.Name == "masking-exemption-guard" || chk.Name == "spec-anti-drift" || chk.Name == "agent-policy-diff") {
			return true
		}
	}
	return false
}

func elapsedMS(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000.0
}

func formatWorktreeAddError(repoRoot, branch string, addErr error) string {
	if addErr == nil {
		return ""
	}
	raw := addErr.Error()
	if branch != "" {
		if wtPath, prunable, found := findRegisteredBranchWorktree(repoRoot, branch); found {
			quotedPath := shellQuoteWorktreeArg(wtPath)
			if prunable {
				return fmt.Sprintf("stale worktree for branch %s registered at %s; recover with: git worktree remove --force %s (or git worktree prune) — %s", branch, wtPath, quotedPath, raw)
			}
			return fmt.Sprintf("branch %s is already checked out in live worktree %s; recover by switching branches there or running: git worktree remove %s — %s", branch, wtPath, quotedPath, raw)
		}
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "worktree") || strings.Contains(lower, "already checked out") || strings.Contains(lower, "already used") {
		return fmt.Sprintf("git worktree conflict for branch %s; recover with: git worktree prune (or switch branches / run git worktree remove <path>) — %s", branch, raw)
	}
	return raw
}

func findRegisteredBranchWorktree(repoRoot, branch string) (wtPath string, prunable, found bool) {
	out, err := runGit(context.Background(), repoRoot, "worktree", "list", "--porcelain")
	if err != nil || out == "" {
		return "", false, false
	}
	wantBranch := "refs/heads/" + branch
	var curPath, curBranch string
	var curPrunable bool
	flush := func() bool {
		if curPath != "" && curBranch == wantBranch {
			wtPath = curPath
			prunable = curPrunable
			found = true
			return true
		}
		curPath = ""
		curBranch = ""
		curPrunable = false
		return false
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			if flush() {
				return wtPath, prunable, true
			}
			continue
		}
		switch {
		case strings.HasPrefix(line, "worktree "):
			if curPath != "" && flush() {
				return wtPath, prunable, true
			}
			curPath = strings.TrimSpace(strings.TrimPrefix(line, "worktree "))
		case strings.HasPrefix(line, "branch "):
			curBranch = strings.TrimSpace(strings.TrimPrefix(line, "branch "))
		case line == "prunable" || strings.HasPrefix(line, "prunable "):
			curPrunable = true
		}
	}
	flush()
	return wtPath, prunable, found
}

func shellQuoteWorktreeArg(p string) string {
	if p == "" {
		return "''"
	}
	if !strings.ContainsAny(p, " \t\n\r'\"\\$`!&;|<>()*?[]{}~#") {
		return p
	}
	return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
}
