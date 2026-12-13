package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/output"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/probe"
	"github.com/mattpjohnston/latis/internal/rollup"
	"github.com/mattpjohnston/latis/internal/scanner"
)

// Run orchestrates multi-repository scanning, endpoint discovery/probing, CycloneDX/DuckDB
// estate rollup, optional wave-budgeted remediation, resumable checkpointing, and centralized PR tracking.
func Run(ctx context.Context, opts Options) (*Report, error) {
	start := time.Now()
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	if err := opts.Budget.Validate(); err != nil {
		return nil, err
	}
	if opts.MaxRetries < 0 {
		return nil, fmt.Errorf("invalid --max-retries %d (must be >= 0)", opts.MaxRetries)
	}
	if opts.SaveAuditState && opts.Migrate && !opts.DryRun {
		return nil, errors.New("--save-audit-state cannot be combined with non-dry-run --migrate (writing .latis/audit-state.json dirties target git checkouts before remediation)")
	}
	if strings.TrimSpace(opts.Challenger) != "" && strings.TrimSpace(opts.ChallengerCmd) != "" {
		return nil, errors.New("--challenger and --challenger-cmd are mutually exclusive")
	}
	if strings.TrimSpace(opts.ChallengerModel) != "" && strings.TrimSpace(opts.Challenger) == "" && strings.TrimSpace(opts.ChallengerCmd) == "" {
		return nil, errors.New("--challenger-model requires --challenger or --challenger-cmd")
	}

	fleetName, defaultPolicyName, targets, err := ResolveTargets(opts)
	if err != nil {
		return nil, err
	}

	stateDir := strings.TrimSpace(opts.StateDir)
	if stateDir == "" {
		stateDir = DefaultStateDir
	}
	absStateDir, err := filepath.Abs(stateDir)
	if err != nil {
		return nil, fmt.Errorf("resolve state dir: %w", err)
	}
	if root, rootErr := openConfinedStateRoot(absStateDir); rootErr != nil {
		return nil, rootErr
	} else {
		_ = root.Close()
	}

	version := strings.TrimSpace(opts.Version)
	if version == "" {
		version = "0.1.0-dev"
	}

	// Load prior checkpoint when --resume is set; otherwise initialize fresh checkpoint.
	var ckpt *Checkpoint
	resumed := false
	if opts.Resume {
		loaded, loadErr := LoadCheckpoint(absStateDir)
		if loadErr == nil {
			ckpt = loaded
			ckpt.FleetName = fleetName
			ckpt.Policy = defaultPolicyName
			ckpt.StateDir = absStateDir
			ckpt.Budget = opts.Budget
			// Reset per-run budget usage counters; cumulative opened PRs are tracked via ckpt.CountOpenedPRs().
			ckpt.Usage = BudgetUsage{}
			resumed = true
		} else if !errors.Is(loadErr, os.ErrNotExist) {
			return nil, fmt.Errorf("resume fleet checkpoint: %w", loadErr)
		}
	}
	if ckpt == nil {
		ckpt = NewCheckpoint(fleetName, defaultPolicyName, absStateDir, opts.Budget, nowFn())
	}

	// Validate runner & challenger configuration up front before mutating any repositories.
	if opts.Migrate && !opts.DryRun {
		probeOpts := migrate.Options{
			Agent:            opts.Agent,
			AgentCmd:         opts.AgentCmd,
			Model:            opts.Model,
			Challenger:       opts.Challenger,
			ChallengerCmd:    opts.ChallengerCmd,
			ChallengerModel:  opts.ChallengerModel,
			Runner:           opts.Runner,
			ChallengerRunner: opts.ChallengerRunner,
			LookPath:         opts.LookPath,
			Getenv:           opts.Getenv,
		}
		if _, rErr := migrate.ResolveRunner(probeOpts); rErr != nil {
			return nil, rErr
		}
		if _, cErr := migrate.ResolveChallengerRunner(probeOpts); cErr != nil {
			return nil, cErr
		}
	}

	// Stage 1: Factual tier (scan + CBOM/SARIF + probe --discover / optional live probe + plan).
	type repoWork struct {
		target       RepoTarget
		pol          policy.Policy
		headSHA      string
		scanRes      *model.ScanResult
		remPlan      *plan.Plan
		skipped      bool
		hasError     bool
		priorStalled bool
	}
	works := make([]repoWork, 0, len(targets))

	for _, tgt := range targets {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		pol, polErr := policy.Default(tgt.Policy)
		if polErr != nil {
			return nil, fmt.Errorf("repo %s policy: %w", tgt.ID, polErr)
		}
		pol.FlagTestFiles = opts.IncludeTests
		headSHA := gitHeadSHA(ctx, tgt.Path)

		if resumed && ckpt.CanSkipRepo(tgt.ID, headSHA, tgt.Policy, absStateDir, opts.Migrate && !opts.DryRun) {
			prev := ckpt.Repos[tgt.ID]
			prev.ResumedFromCache = true
			prev.Priority = tgt.Priority
			prev.Tags = tgt.Tags
			ckpt.Repos[tgt.ID] = prev
			logFleetProgress(opts.Progress, "latis fleet: [%s] resumed from checkpoint (%s)", tgt.ID, prev.Status)
			works = append(works, repoWork{
				target:  tgt,
				pol:     pol,
				headSHA: headSHA,
				skipped: true,
			})
			continue
		}

		priorStalled := false
		if resumed {
			if prev, ok := ckpt.Repos[tgt.ID]; ok &&
				headSHA != "" && prev.HeadSHA == headSHA &&
				(prev.Status == RepoPlateau || prev.Status == RepoFailed) {
				priorStalled = true
			}
		}

		logFleetProgress(opts.Progress, "latis fleet: [%s] scanning %s (policy=%s)", tgt.ID, tgt.Path, tgt.Policy)
		rc := RepoCheckpoint{
			RepoID:     tgt.ID,
			RepoPath:   tgt.Path,
			BaseBranch: tgt.BaseBranch,
			Policy:     tgt.Policy,
			Priority:   tgt.Priority,
			Tags:       tgt.Tags,
			HeadSHA:    headSHA,
			Status:     RepoPending,
			UpdatedAt:  nowFn().UTC().Format(time.RFC3339),
		}

		scanRes, scanErr := scanner.ScanRepoWithOptions(ctx, tgt.Path, pol, scanner.ScanOptions{
			UseAuditState:  opts.UseAuditState,
			SaveAuditState: opts.SaveAuditState,
		})
		if scanErr != nil {
			rc.Status = RepoFailed
			rc.Error = fmt.Sprintf("scan failed: %v", scanErr)
			rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
			ckpt.Repos[tgt.ID] = rc
			ckpt.UpdatedAt = rc.UpdatedAt
			if saveErr := ckpt.Save(absStateDir); saveErr != nil {
				return nil, saveErr
			}
			works = append(works, repoWork{target: tgt, pol: pol, headSHA: headSHA, hasError: true})
			if opts.FailFast {
				break
			}
			continue
		}
		// Ensure CycloneDX metadata carries the canonical fleet repo ID so rollup groups cleanly.
		scanRes.Repo = tgt.ID

		cbomRel := path.Join("cboms", tgt.ID+".cbom.json")
		cbomBytes, cbomErr := output.RenderCBOM(scanRes, version)
		if cbomErr != nil {
			rc.Status = RepoFailed
			rc.Error = fmt.Sprintf("render CBOM: %v", cbomErr)
			rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
			ckpt.Repos[tgt.ID] = rc
			ckpt.UpdatedAt = rc.UpdatedAt
			if saveErr := ckpt.Save(absStateDir); saveErr != nil {
				return nil, saveErr
			}
			works = append(works, repoWork{target: tgt, pol: pol, headSHA: headSHA, hasError: true})
			if opts.FailFast {
				break
			}
			continue
		}
		if err := writeConfinedArtifact(absStateDir, cbomRel, cbomBytes); err != nil {
			return nil, fmt.Errorf("write repo %s CBOM: %w", tgt.ID, err)
		}

		sarifRel := path.Join("sarif", tgt.ID+".sarif")
		sarifBytes, sarifErr := output.RenderSARIF(scanRes.ActiveFindings, version)
		if sarifErr != nil {
			return nil, fmt.Errorf("render repo %s SARIF: %w", tgt.ID, sarifErr)
		}
		if err := writeConfinedArtifact(absStateDir, sarifRel, sarifBytes); err != nil {
			return nil, fmt.Errorf("write repo %s SARIF: %w", tgt.ID, err)
		}

		errCount := 0
		for _, f := range scanRes.ActiveFindings {
			if f.Severity == model.SeverityError {
				errCount++
			}
		}
		rc.Scan = &ScanSummary{
			FilesScanned:   scanRes.FilesScanned,
			ActiveFindings: len(scanRes.ActiveFindings),
			ErrorFindings:  errCount,
			AuditSkipped:   scanRes.AuditSkipped,
			AssetsCount:    len(scanRes.Assets),
			CBOMPath:       cbomRel,
			SARIFPath:      sarifRel,
		}

		if opts.DiscoverEndpoints {
			discovered, discErr := probe.Discover(tgt.Path)
			if discErr != nil {
				rc.Status = RepoFailed
				rc.Error = fmt.Sprintf("endpoint discovery failed: %v", discErr)
				rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
				ckpt.Repos[tgt.ID] = rc
				ckpt.UpdatedAt = rc.UpdatedAt
				if saveErr := ckpt.Save(absStateDir); saveErr != nil {
					return nil, saveErr
				}
				works = append(works, repoWork{target: tgt, pol: pol, headSHA: headSHA, hasError: true})
				if opts.FailFast {
					break
				}
				continue
			}
			ps := &ProbeSummary{EndpointsDiscovered: len(discovered)}
			if opts.ProbeLive && len(discovered) > 0 {
				probeTargets := make([]probe.Target, 0, len(discovered))
				for _, d := range discovered {
					probeTargets = append(probeTargets, d.Target)
				}
				pRep, pErr := probe.Run(ctx, probeTargets, probe.Options{
					Name:               tgt.ID + "-live",
					InsecureSkipVerify: opts.ProbeInsecure,
					Timeout:            opts.ProbeTimeout,
					Concurrency:        opts.ProbeConcurrency,
				}, pol)
				if pErr != nil {
					rc.Status = RepoFailed
					rc.Error = fmt.Sprintf("live probe failed: %v", pErr)
					rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
					ckpt.Repos[tgt.ID] = rc
					ckpt.UpdatedAt = rc.UpdatedAt
					if saveErr := ckpt.Save(absStateDir); saveErr != nil {
						return nil, saveErr
					}
					works = append(works, repoWork{target: tgt, pol: pol, headSHA: headSHA, hasError: true})
					if opts.FailFast {
						break
					}
					continue
				}
				ps.TargetsProbed = pRep.TargetsProbed
				ps.Reachable = pRep.Reachable
				ps.Unreachable = pRep.Unreachable
				if pRep.Scan != nil {
					liveCBOMRel := path.Join("cboms", tgt.ID+"-live.cbom.json")
					liveBytes, lErr := output.RenderCBOM(pRep.Scan, version)
					if lErr != nil {
						return nil, fmt.Errorf("render repo %s live CBOM: %w", tgt.ID, lErr)
					}
					if err := writeConfinedArtifact(absStateDir, liveCBOMRel, liveBytes); err != nil {
						return nil, fmt.Errorf("write repo %s live CBOM: %w", tgt.ID, err)
					}
					ps.CBOMPath = liveCBOMRel
				}
			}
			rc.Probe = ps
		}

		remPlan := plan.Build(scanRes, tgt.BaseBranch)
		waveCounts := map[int]int{}
		repoStepCount := 0
		for _, s := range remPlan.Steps {
			if s.Scope == plan.ScopeLiveInfra || s.Branch == "" {
				continue
			}
			repoStepCount++
			waveCounts[s.Wave]++
		}
		rc.PlanSteps = repoStepCount
		if len(waveCounts) > 0 {
			rc.WaveCounts = waveCounts
		}
		if !opts.Migrate || repoStepCount == 0 {
			rc.Status = RepoCompleted
		}
		rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
		ckpt.Repos[tgt.ID] = rc
		ckpt.UpdatedAt = rc.UpdatedAt
		if saveErr := ckpt.Save(absStateDir); saveErr != nil {
			return nil, saveErr
		}

		works = append(works, repoWork{
			target:       tgt,
			pol:          pol,
			headSHA:      headSHA,
			scanRes:      scanRes,
			remPlan:      remPlan,
			priorStalled: priorStalled,
		})
	}

	// Stage 2: Multi-repo estate CycloneDX CBOM rollup + DuckDB SQL generation.
	if err := buildAndWriteEstateRollup(absStateDir, ckpt); err != nil {
		return nil, err
	}
	ckpt.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
	if err := ckpt.Save(absStateDir); err != nil {
		return nil, err
	}

	// Stage 3: Wave-budgeted multi-repo remediation & centralized PR tracking.
	if opts.Migrate {
		// Sort candidate repos deterministically so healthy pending/deferred repos run
		// before previously stalled (plateau/failed at same HEAD) repos to prevent starvation
		// under tight step/repo budgets, then by Priority DESC -> ErrorFindings DESC -> ActiveFindings DESC -> RepoID ASC.
		candidates := make([]repoWork, 0, len(works))
		for _, w := range works {
			if w.skipped || w.hasError || w.remPlan == nil {
				continue
			}
			candidates = append(candidates, w)
		}
		sort.SliceStable(candidates, func(i, j int) bool {
			if candidates[i].priorStalled != candidates[j].priorStalled {
				return !candidates[i].priorStalled
			}
			return compareRepoPriority(ckpt.Repos[candidates[i].target.ID], ckpt.Repos[candidates[j].target.ID])
		})

		for _, w := range candidates {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			rc := ckpt.Repos[w.target.ID]
			repoSteps := executableRepoSteps(w.remPlan.Steps, w.target.Targets)
			if len(repoSteps) == 0 {
				rc.Status = RepoCompleted
				rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
				ckpt.Repos[w.target.ID] = rc
				ckpt.UpdatedAt = rc.UpdatedAt
				if saveErr := ckpt.Save(absStateDir); saveErr != nil {
					return nil, saveErr
				}
				continue
			}

			// Enforce fleet-wide MaxRepos budget before starting migration on this repo.
			if opts.Budget.MaxRepos > 0 && ckpt.Usage.ReposMigrated >= opts.Budget.MaxRepos {
				rc.Status = RepoBudgetDeferred
				rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
				ckpt.Repos[w.target.ID] = rc
				ckpt.Usage.ReposDeferred++
				ckpt.UpdatedAt = rc.UpdatedAt
				logFleetProgress(opts.Progress, "latis fleet: [%s] deferred (max_repos=%d reached)", w.target.ID, opts.Budget.MaxRepos)
				if saveErr := ckpt.Save(absStateDir); saveErr != nil {
					return nil, saveErr
				}
				continue
			}

			// Enforce fleet-wide MaxSteps or MaxOpenPRs before starting a repo.
			if opts.Budget.MaxSteps > 0 && ckpt.Usage.StepsExecuted >= opts.Budget.MaxSteps {
				rc.Status = RepoBudgetDeferred
				rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
				ckpt.Repos[w.target.ID] = rc
				ckpt.Usage.ReposDeferred++
				ckpt.UpdatedAt = rc.UpdatedAt
				logFleetProgress(opts.Progress, "latis fleet: [%s] deferred (max_steps=%d reached)", w.target.ID, opts.Budget.MaxSteps)
				if saveErr := ckpt.Save(absStateDir); saveErr != nil {
					return nil, saveErr
				}
				continue
			}

			effMaxWave := effectiveMaxWave(opts.Budget.MaxWave, w.target.Wave)
			migSum, finalStatus, migErr := executeBudgetedRepoMigration(ctx, opts, absStateDir, ckpt, w.target, w.pol, repoSteps, effMaxWave, nowFn)
			if migSum != nil {
				rc.Migrate = migSum
			}
			if migErr != nil {
				rc.Status = RepoFailed
				rc.Error = migErr.Error()
			} else {
				rc.Status = finalStatus
			}
			if rc.Status == RepoBudgetDeferred {
				ckpt.Usage.ReposDeferred++
			}
			rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
			ckpt.Repos[w.target.ID] = rc
			ckpt.UpdatedAt = rc.UpdatedAt
			if saveErr := ckpt.Save(absStateDir); saveErr != nil {
				return nil, saveErr
			}
			if opts.FailFast && (rc.Status == RepoFailed || rc.Status == RepoPlateau) {
				break
			}
		}
	}

	elapsedMS := float64(time.Since(start).Microseconds()) / 1000.0
	return ckpt.BuildReport(resumed, opts.Migrate, opts.DryRun, elapsedMS), nil
}

// Status loads the persisted checkpoint from stateDir and builds a deterministic status report.
func Status(stateDir string) (*Report, error) {
	ckpt, err := LoadCheckpoint(stateDir)
	if err != nil {
		return nil, err
	}
	migrateEnabled := ckpt.Usage.ReposMigrated > 0 || ckpt.Usage.StepsExecuted > 0 || len(ckpt.PRs) > 0
	return ckpt.BuildReport(true, migrateEnabled, false, 0), nil
}

// ListPRs loads the centralized PR tracker from stateDir, optionally filtered by status.
func ListPRs(stateDir, statusFilter string) ([]TrackedPR, error) {
	filter := strings.ToLower(strings.TrimSpace(statusFilter))
	if filter != "" && filter != "all" && !PRStatus(filter).IsValid() {
		return nil, fmt.Errorf("invalid PR status filter %q (valid: all, local_branch, opened, merged, closed)", statusFilter)
	}
	ckpt, err := LoadCheckpoint(stateDir)
	if err != nil {
		return nil, err
	}
	return ckpt.SortedPRs(filter), nil
}

func compareRepoPriority(a, b RepoCheckpoint) bool {
	if a.Priority != b.Priority {
		return a.Priority > b.Priority
	}
	aErr, bErr := 0, 0
	aAct, bAct := 0, 0
	if a.Scan != nil {
		aErr = a.Scan.ErrorFindings
		aAct = a.Scan.ActiveFindings
	}
	if b.Scan != nil {
		bErr = b.Scan.ErrorFindings
		bAct = b.Scan.ActiveFindings
	}
	if aErr != bErr {
		return aErr > bErr
	}
	if aAct != bAct {
		return aAct > bAct
	}
	return a.RepoID < b.RepoID
}

func executableRepoSteps(steps []plan.Step, targetFilters []string) []plan.Step {
	out := make([]plan.Step, 0, len(steps))
	for _, s := range steps {
		if s.Scope == plan.ScopeLiveInfra || s.Branch == "" {
			continue
		}
		if len(targetFilters) > 0 && !stepMatchesTargetFilters(s.Files, targetFilters) {
			continue
		}
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Wave != out[j].Wave {
			return out[i].Wave < out[j].Wave
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func stepMatchesTargetFilters(files, filters []string) bool {
	for _, f := range files {
		norm := filepath.ToSlash(f)
		for _, raw := range filters {
			pat := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(raw)), "./")
			if pat == "" {
				continue
			}
			if norm == pat || strings.HasPrefix(norm, strings.TrimSuffix(pat, "/")+"/") {
				return true
			}
			if matched, err := path.Match(pat, norm); err == nil && matched {
				return true
			}
		}
	}
	return false
}

func effectiveMaxWave(fleetMaxWave, repoWave int) int {
	switch {
	case fleetMaxWave > 0 && repoWave > 0:
		return min(fleetMaxWave, repoWave)
	case fleetMaxWave > 0:
		return fleetMaxWave
	case repoWave > 0:
		return repoWave
	default:
		return 3
	}
}

func executeBudgetedRepoMigration(
	ctx context.Context,
	opts Options,
	absStateDir string,
	ckpt *Checkpoint,
	tgt RepoTarget,
	pol policy.Policy,
	repoSteps []plan.Step,
	effMaxWave int,
	nowFn func() time.Time,
) (*MigrateSummary, RepoStatus, error) {
	var (
		stepReports   []migrate.StepReport
		runnerName    string
		chalName      string
		deferredAny   bool
		sawPlateau    bool
		sawFailed     bool
		executedInRun int
		failedStepIDs = map[string]bool{}
		verifiedIDs   = map[string]bool{}
	)

	// Pre-populate already-verified steps from checkpoint when their branch still exists in git.
	for _, step := range repoSteps {
		key := PRKey(tgt.ID, step.ID)
		if prevPR, ok := ckpt.PRs[key]; ok && !opts.DryRun && gitRefExists(ctx, tgt.Path, prevPR.Branch) {
			verifiedIDs[step.ID] = true
		}
	}

	for _, step := range repoSteps {
		if step.Wave > effMaxWave {
			deferredAny = true
			continue
		}
		if verifiedIDs[step.ID] {
			continue
		}
		// Never run a step whose prerequisite wave failed or plateaued.
		depBlocked := false
		for _, dep := range step.DependsOn {
			if failedStepIDs[dep] {
				depBlocked = true
				break
			}
		}
		if depBlocked {
			continue
		}

		// Check step budget strictly before invoking migrate.Run.
		if opts.Budget.MaxSteps > 0 && ckpt.Usage.StepsExecuted >= opts.Budget.MaxSteps {
			deferredAny = true
			break
		}
		// Check cumulative and per-run open PR budgets strictly when --open-prs is active.
		if opts.OpenPRs && !opts.DryRun && opts.Budget.MaxOpenPRs > 0 {
			key := PRKey(tgt.ID, step.ID)
			prev, existed := ckpt.PRs[key]
			alreadyOpened := existed && prev.Status == PRStatusOpened
			if !alreadyOpened && (ckpt.CountOpenedPRs() >= opts.Budget.MaxOpenPRs || ckpt.Usage.PRsOpened >= opts.Budget.MaxOpenPRs) {
				deferredAny = true
				break
			}
		}

		logFleetProgress(opts.Progress, "latis fleet: [%s] migrating step %s (wave %d)", tgt.ID, step.ID, step.Wave)
		migRep, migErr := migrate.Run(ctx, migrate.Options{
			RepoRoot:         tgt.Path,
			Policy:           pol,
			BaseBranch:       tgt.BaseBranch,
			StepID:           step.ID,
			Targets:          tgt.Targets,
			DryRun:           opts.DryRun,
			MaxRetries:       opts.MaxRetries,
			AgentTimeout:     opts.AgentTimeout,
			OpenPRs:          opts.OpenPRs,
			InstallGate:      opts.InstallGate && executedInRun == 0,
			Agent:            opts.Agent,
			AgentCmd:         opts.AgentCmd,
			Model:            opts.Model,
			Challenger:       opts.Challenger,
			ChallengerCmd:    opts.ChallengerCmd,
			ChallengerModel:  opts.ChallengerModel,
			PromptFile:       opts.PromptFile,
			Progress:         opts.Progress,
			Runner:           opts.Runner,
			ChallengerRunner: opts.ChallengerRunner,
			LookPath:         opts.LookPath,
			Getenv:           opts.Getenv,
		})
		if migErr != nil {
			return nil, RepoFailed, fmt.Errorf("migrate step %s failed: %w", step.ID, migErr)
		}

		if executedInRun == 0 {
			ckpt.Usage.ReposMigrated++
		}
		executedInRun++
		ckpt.Usage.StepsExecuted++

		if migRep.Runner != "" {
			runnerName = migRep.Runner
		}
		if migRep.Challenger != "" {
			chalName = migRep.Challenger
		}

		for _, sr := range migRep.Steps {
			stepReports = append(stepReports, sr)
			switch sr.Status {
			case migrate.StatusVerified:
				verifiedIDs[sr.ID] = true
				prStatus := PRStatusLocalBranch
				if strings.TrimSpace(sr.PRURL) != "" {
					prStatus = PRStatusOpened
				}
				newlyOpened, upErr := ckpt.UpsertPR(TrackedPR{
					RepoID:          tgt.ID,
					RepoPath:        tgt.Path,
					StepID:          sr.ID,
					Wave:            sr.Wave,
					Branch:          sr.Branch,
					BaseBranch:      sr.BaseBranch,
					CommitSHA:       sr.CommitSHA,
					VerifiedTreeSHA: sr.VerifiedTreeSHA,
					PRURL:           sr.PRURL,
					Status:          prStatus,
					UpdatedAt:       nowFn().UTC().Format(time.RFC3339),
				})
				if upErr != nil {
					return nil, RepoFailed, upErr
				}
				if newlyOpened {
					ckpt.Usage.PRsOpened++
				}
			case migrate.StatusPlateau:
				sawPlateau = true
				failedStepIDs[sr.ID] = true
			case migrate.StatusFailed:
				sawFailed = true
				failedStepIDs[sr.ID] = true
			case migrate.StatusDryRun, migrate.StatusSkipped:
			}
		}

		// Save checkpoint after every step so mid-repo crashes resume without losing progress.
		ckpt.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
		if saveErr := ckpt.Save(absStateDir); saveErr != nil {
			return nil, RepoFailed, saveErr
		}
	}

	sum := &MigrateSummary{
		Runner:     runnerName,
		Challenger: chalName,
		DryRun:     opts.DryRun,
		StepsTotal: len(stepReports),
	}
	for _, sr := range stepReports {
		switch sr.Status {
		case migrate.StatusVerified:
			sum.StepsVerified++
		case migrate.StatusDryRun:
			sum.StepsDryRun++
		case migrate.StatusPlateau:
			sum.StepsPlateau++
		case migrate.StatusFailed:
			sum.StepsFailed++
		case migrate.StatusSkipped:
			sum.StepsSkipped++
		}
	}

	if len(stepReports) > 0 {
		reportRel := path.Join("reports", tgt.ID+"-migrate.json")
		reportPayload, mErr := json.MarshalIndent(stepReports, "", "  ")
		if mErr != nil {
			return sum, RepoFailed, fmt.Errorf("marshal migrate step reports: %w", mErr)
		}
		reportPayload = append(reportPayload, '\n')
		if wErr := writeConfinedArtifact(absStateDir, reportRel, reportPayload); wErr != nil {
			return sum, RepoFailed, wErr
		}
		sum.ReportPath = reportRel
	}

	switch {
	case sawFailed:
		return sum, RepoFailed, nil
	case sawPlateau:
		return sum, RepoPlateau, nil
	case deferredAny:
		return sum, RepoBudgetDeferred, nil
	default:
		return sum, RepoCompleted, nil
	}
}

func buildAndWriteEstateRollup(absStateDir string, ckpt *Checkpoint) error {
	cbomPaths := make([]string, 0, len(ckpt.Repos))
	cbomRels := make([]string, 0, len(ckpt.Repos))
	seenRel := map[string]bool{}

	for _, rc := range ckpt.SortedRepos() {
		if rc.Scan != nil && rc.Scan.CBOMPath != "" && confinedArtifactExists(absStateDir, rc.Scan.CBOMPath) {
			if !seenRel[rc.Scan.CBOMPath] {
				seenRel[rc.Scan.CBOMPath] = true
				cbomRels = append(cbomRels, rc.Scan.CBOMPath)
				cbomPaths = append(cbomPaths, filepath.Join(absStateDir, filepath.FromSlash(rc.Scan.CBOMPath)))
			}
		}
		if rc.Probe != nil && rc.Probe.CBOMPath != "" && confinedArtifactExists(absStateDir, rc.Probe.CBOMPath) {
			if !seenRel[rc.Probe.CBOMPath] {
				seenRel[rc.Probe.CBOMPath] = true
				cbomRels = append(cbomRels, rc.Probe.CBOMPath)
				cbomPaths = append(cbomPaths, filepath.Join(absStateDir, filepath.FromSlash(rc.Probe.CBOMPath)))
			}
		}
	}

	if len(cbomPaths) == 0 {
		ckpt.Rollup = nil
		return nil
	}

	agg, err := rollup.AggregateFiles(cbomPaths)
	if err != nil {
		return fmt.Errorf("aggregate fleet CBOM rollup: %w", err)
	}
	ndjsonBytes, err := rollup.RenderNDJSON(agg.Assets)
	if err != nil {
		return fmt.Errorf("render fleet estate NDJSON: %w", err)
	}
	const (
		ndjsonRel  = "estate-assets.ndjson"
		sqlRel     = "estate.sql"
		summaryRel = "estate-summary.json"
	)
	if writeErr := writeConfinedArtifact(absStateDir, ndjsonRel, ndjsonBytes); writeErr != nil {
		return fmt.Errorf("write fleet estate NDJSON: %w", writeErr)
	}
	sqlText := rollup.RenderDuckDBSQL(ndjsonRel)
	if writeErr := writeConfinedArtifact(absStateDir, sqlRel, []byte(sqlText)); writeErr != nil {
		return fmt.Errorf("write fleet DuckDB SQL: %w", writeErr)
	}
	summaryBytes, err := json.MarshalIndent(agg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal fleet estate summary: %w", err)
	}
	summaryBytes = append(summaryBytes, '\n')
	if writeErr := writeConfinedArtifact(absStateDir, summaryRel, summaryBytes); writeErr != nil {
		return fmt.Errorf("write fleet estate summary: %w", writeErr)
	}

	ckpt.Rollup = &RollupArtifacts{
		Summary:     agg,
		NDJSONPath:  ndjsonRel,
		SQLPath:     sqlRel,
		SummaryPath: summaryRel,
		CBOMFiles:   cbomRels,
	}
	return nil
}

func gitHeadSHA(ctx context.Context, repoRoot string) string {
	cmd := exec.CommandContext(ctx, "git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-C", repoRoot, "rev-parse", "HEAD")
	cmd.Env = append(os.Environ(), "GIT_NO_REPLACE_OBJECTS=1")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func gitRefExists(ctx context.Context, repoRoot, ref string) bool {
	if strings.TrimSpace(ref) == "" {
		return false
	}
	cmd := exec.CommandContext(ctx, "git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-C", repoRoot, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	cmd.Env = append(os.Environ(), "GIT_NO_REPLACE_OBJECTS=1")
	return cmd.Run() == nil
}

func logFleetProgress(w io.Writer, format string, args ...any) {
	if w == nil {
		return
	}
	_, _ = fmt.Fprintf(w, format+"\n", args...)
}
