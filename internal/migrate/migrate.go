package migrate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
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

	origRef, err := gitCurrentRef(ctx, opts.RepoRoot)
	if err != nil {
		return nil, fmt.Errorf("determine current git ref: %w", err)
	}
	defer func() {
		_ = gitCheckoutRef(context.Background(), opts.RepoRoot, origRef)
	}()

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
		if err := runInstallGate(ctx, opts, report, origRef); err != nil {
			return nil, err
		}
	}

	abortedWave := map[int]string{}
	statusByID := map[string]StepStatus{}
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
			report.Steps = append(report.Steps, sRep)
			continue
		}

		if culprit, aborted := abortedWave[step.Wave]; aborted {
			sRep.Status = StatusSkipped
			sRep.SkipReason = fmt.Sprintf("wave %d aborted after %s", step.Wave, culprit)
			statusByID[step.ID] = sRep.Status
			report.Steps = append(report.Steps, sRep)
			continue
		}

		if unmetDep := findUnmetDependency(step.DependsOn, statusByID); unmetDep != "" {
			sRep.Status = StatusSkipped
			sRep.SkipReason = fmt.Sprintf("dependency %s did not verify (%s)", unmetDep, statusByID[unmetDep])
			statusByID[step.ID] = sRep.Status
			report.Steps = append(report.Steps, sRep)
			continue
		}

		if !gitRefExists(ctx, opts.RepoRoot, step.BaseBranch) {
			sRep.Status = StatusSkipped
			sRep.SkipReason = fmt.Sprintf("base branch %s does not exist in git", step.BaseBranch)
			statusByID[step.ID] = sRep.Status
			report.Steps = append(report.Steps, sRep)
			continue
		}

		executed := executeStep(ctx, opts, runner, step, scanRes, prompts, maxAttempts, origRef)
		statusByID[step.ID] = executed.Status
		if executed.Status == StatusPlateau || executed.Status == StatusFailed {
			abortedWave[step.Wave] = step.ID
		}

		if opts.OpenPRs && executed.Status == StatusVerified && executed.Verified {
			prURL, prErr := openPullRequest(ctx, opts.RepoRoot, step, executed)
			if prErr != nil {
				executed.Status = StatusFailed
				executed.Verified = false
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

func executeStep(
	ctx context.Context,
	opts Options,
	runner AgentRunner,
	step plan.Step,
	initialScan *model.ScanResult,
	prompts PromptLayers,
	maxAttempts int,
	origRef string,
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

	var priorBranchSHA string
	if gitRefExists(ctx, opts.RepoRoot, step.Branch) {
		priorBranchSHA, _ = gitRevParse(ctx, opts.RepoRoot, step.Branch)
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

	if err := gitCheckoutNewBranch(ctx, opts.RepoRoot, step.Branch, step.BaseBranch); err != nil {
		sRep.Status = StatusFailed
		sRep.Attempts = append(sRep.Attempts, AttemptTrace{
			Attempt:        1,
			Checks:         []CheckResult{{Name: "git-branch", Passed: false, Error: err.Error()}},
			FailureSummary: err.Error(),
		})
		return sRep
	}

	// Refresh factual-tier scan on the actual base branch so stacked steps see Wave 1 upgrades.
	stepScan := initialScan
	if refreshed, scanErr := scanner.ScanRepo(ctx, opts.RepoRoot, opts.Policy); scanErr == nil {
		stepScan = refreshed
	}

	var prevFP string
	var priorTrace *AttemptTrace

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		brief := BuildStepBrief(BriefInput{
			Step:        step,
			Scan:        stepScan,
			PolicyName:  string(opts.Policy.Profile),
			Attempt:     attempt,
			MaxAttempts: maxAttempts,
			PriorTrace:  priorTrace,
			Prompts:     prompts,
		})

		resp, agentErr := runner.Run(ctx, AgentRequest{
			RepoRoot: opts.RepoRoot,
			Step:     step,
			Attempt:  attempt,
			Prompt:   brief,
			Model:    opts.Model,
		})

		trace := AttemptTrace{
			Attempt:     attempt,
			AgentOutput: truncateText(resp.Output, 4096),
		}
		if agentErr != nil {
			trace.AgentError = agentErr.Error()
		}

		// Commit any working-tree edits so deterministic diffgate and scanner checks inspect HEAD.
		if _, commitErr := gitCommitWorkingTree(ctx, opts.RepoRoot, fmt.Sprintf("latis(migrate): %s attempt %d", step.ID, attempt)); commitErr != nil {
			trace.Checks = []CheckResult{{
				Name:   "git-commit",
				Passed: false,
				Error:  commitErr.Error(),
			}}
			trace.FailureFingerprint = ComputeFailureFingerprint(opts.RepoRoot, trace.Checks, agentErr)
			trace.FailureSummary = SummarizeFailure(trace.Checks, agentErr)
			sRep.Attempts = append(sRep.Attempts, trace)
			sRep.Status = StatusFailed
			gitDiscardAndCleanupBranch(ctx, opts.RepoRoot, origRef, step.Branch, priorBranchSHA)
			return sRep
		}

		checks, changed, allPassed := VerifyStep(ctx, opts.RepoRoot, step, opts.Policy)
		trace.ChangedFiles = changed
		trace.Checks = checks
		trace.Passed = agentErr == nil && allPassed

		if trace.Passed {
			commitMsg := fmt.Sprintf("pqc(%s): %s", step.ID, step.Title)
			sha, squashErr := gitSquashOntoBase(ctx, opts.RepoRoot, baseSHA, commitMsg)
			if squashErr != nil {
				trace.Passed = false
				trace.Checks = append(trace.Checks, CheckResult{
					Name:   "git-squash",
					Passed: false,
					Error:  squashErr.Error(),
				})
				trace.FailureFingerprint = ComputeFailureFingerprint(opts.RepoRoot, trace.Checks, nil)
				trace.FailureSummary = SummarizeFailure(trace.Checks, nil)
				sRep.Attempts = append(sRep.Attempts, trace)
				sRep.Status = StatusFailed
				gitDiscardAndCleanupBranch(ctx, opts.RepoRoot, origRef, step.Branch, priorBranchSHA)
				return sRep
			}

			sRep.Attempts = append(sRep.Attempts, trace)
			sRep.Status = StatusVerified
			sRep.Verified = true
			sRep.CommitSHA = sha
			return sRep
		}

		fp := ComputeFailureFingerprint(opts.RepoRoot, checks, agentErr)
		trace.FailureFingerprint = fp
		trace.FailureSummary = SummarizeFailure(checks, agentErr)
		sRep.Attempts = append(sRep.Attempts, trace)
		last := sRep.Attempts[len(sRep.Attempts)-1]
		priorTrace = &last

		if prevFP != "" && fp == prevFP {
			sRep.Status = StatusPlateau
			sRep.Plateaued = true
			sRep.PlateauReason = fmt.Sprintf("repeated identical failure fingerprint %s across attempts %d and %d", fp, attempt-1, attempt)
			gitDiscardAndCleanupBranch(ctx, opts.RepoRoot, origRef, step.Branch, priorBranchSHA)
			return sRep
		}
		prevFP = fp

		if attempt == maxAttempts {
			sRep.Status = StatusPlateau
			sRep.Plateaued = true
			sRep.PlateauReason = fmt.Sprintf("exhausted max retries (%d) after %d attempt(s); last failure fingerprint %s", opts.MaxRetries, attempt, fp)
			gitDiscardAndCleanupBranch(ctx, opts.RepoRoot, origRef, step.Branch, priorBranchSHA)
			return sRep
		}
	}

	sRep.Status = StatusFailed
	gitDiscardAndCleanupBranch(ctx, opts.RepoRoot, origRef, step.Branch, priorBranchSHA)
	return sRep
}

func runInstallGate(ctx context.Context, opts Options, report *Report, origRef string) error {
	const gateBranch = "pqc/install-gate"
	var priorSHA string
	if gitRefExists(ctx, opts.RepoRoot, gateBranch) {
		priorSHA, _ = gitRevParse(ctx, opts.RepoRoot, gateBranch)
	}
	if err := gitCheckoutNewBranch(ctx, opts.RepoRoot, gateBranch, opts.BaseBranch); err != nil {
		return fmt.Errorf("checkout %s: %w", gateBranch, err)
	}

	written, err := adapters.Init(opts.RepoRoot, "github-actions")
	if err != nil {
		gitDiscardAndCleanupBranch(ctx, opts.RepoRoot, origRef, gateBranch, priorSHA)
		return fmt.Errorf("install gate via latis init: %w", err)
	}

	committed, err := gitCommitWorkingTree(ctx, opts.RepoRoot, "ci: install Latis PQC downgrade gate")
	if err != nil {
		gitDiscardAndCleanupBranch(ctx, opts.RepoRoot, origRef, gateBranch, priorSHA)
		return fmt.Errorf("commit installed gate: %w", err)
	}

	report.InstallGateBranch = gateBranch
	report.InstallGateFiles = written

	if committed && opts.OpenPRs {
		diffChk := checkDiffGate(ctx, opts.RepoRoot, opts.BaseBranch, opts.Policy)
		if !diffChk.Passed {
			gitDiscardAndCleanupBranch(ctx, opts.RepoRoot, origRef, gateBranch, priorSHA)
			return fmt.Errorf("installed gate failed diff check: %s", diffChk.Error)
		}
		prURL, prErr := openGatePullRequest(ctx, opts.RepoRoot, opts.BaseBranch, gateBranch, written)
		if prErr != nil {
			return prErr
		}
		report.InstallGatePRURL = prURL
	}

	return gitCheckoutRef(ctx, opts.RepoRoot, origRef)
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

func elapsedMS(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000.0
}
