package fleet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/output"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/probe"
	"github.com/mattpjohnston/latis/internal/rollup"
	"github.com/mattpjohnston/latis/internal/scanner"
)

const (
	installGateStepID       = "install-gate"
	installGateBranch       = "pqc/install-gate"
	maxRepoContentFileBytes = 64 * 1024 * 1024
)

var (
	repoContentSkipDirs = map[string]bool{
		".git":         true,
		"node_modules": true,
		"vendor":       true,
		".venv":        true,
		"dist":         true,
		"build":        true,
		"target":       true,
		".latis":       true,
		".latis-fleet": true,
	}

	exeDigestOnce  sync.Once
	exeDigestValue string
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
	if opts.ProbeTimeout < 0 {
		return nil, fmt.Errorf("invalid --probe-timeout %s (must be >= 0)", opts.ProbeTimeout)
	}
	if opts.ProbeConcurrency < 0 {
		return nil, fmt.Errorf("invalid --probe-concurrency %d (must be >= 0)", opts.ProbeConcurrency)
	}
	if opts.ProbeLive && !opts.DiscoverEndpoints {
		return nil, errors.New("--probe-live requires --discover=true")
	}
	if opts.ProbeInsecure && !opts.ProbeLive {
		return nil, errors.New("--probe-insecure requires --probe-live")
	}
	if (opts.OpenPRs || opts.InstallGate) && !opts.Migrate {
		return nil, errors.New("--open-prs and --install-gate require --migrate")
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
	if root, rootErr := openConfinedRootNoFollow(absStateDir, true); rootErr != nil {
		return nil, rootErr
	} else {
		_ = root.Close()
	}

	version := strings.TrimSpace(opts.Version)
	if version == "" {
		version = "0.1.0-dev"
	}
	toolID := toolIdentity(version)

	// Always load any existing checkpoint in stateDir so centralized PR tracking and
	// cumulative --max-open-prs bounds survive default (non-resume) runs.
	// Fail closed if an existing checkpoint cannot be parsed or fails invariant checks.
	var (
		ckpt       *Checkpoint
		priorRepos = map[string]RepoCheckpoint{}
		resumed    bool
	)
	loaded, loadErr := LoadCheckpoint(absStateDir)
	if loadErr == nil {
		for id, rc := range loaded.Repos {
			priorRepos[id] = rc
		}
		if opts.Resume {
			ckpt = loaded
			ckpt.FleetName = fleetName
			ckpt.Policy = defaultPolicyName
			ckpt.StateDir = absStateDir
			ckpt.Budget = opts.Budget
			// Reset per-run budget usage counters; cumulative opened PRs are tracked via ckpt.CountOpenedPRs().
			ckpt.Usage = BudgetUsage{}
			resumed = true
		} else {
			ckpt = NewCheckpoint(fleetName, defaultPolicyName, absStateDir, opts.Budget, nowFn())
			if loaded.CreatedAt != "" {
				ckpt.CreatedAt = loaded.CreatedAt
			}
			for key, pr := range loaded.PRs {
				ckpt.PRs[key] = pr
			}
		}
	} else if !errors.Is(loadErr, os.ErrNotExist) {
		if opts.Resume {
			return nil, fmt.Errorf("resume fleet checkpoint: %w", loadErr)
		}
		return nil, fmt.Errorf("load existing fleet checkpoint: %w", loadErr)
	}
	if ckpt == nil {
		ckpt = NewCheckpoint(fleetName, defaultPolicyName, absStateDir, opts.Budget, nowFn())
	}
	ckpt.MigrateEnabled = opts.Migrate
	ckpt.DryRun = opts.DryRun

	activeIDs := make(map[string]bool, len(targets))
	for _, tgt := range targets {
		activeIDs[tgt.ID] = true
	}
	// When no tag subset filter is active, prune repositories removed from the fleet definition
	// so stale CBOMs and historical failures never pollute estate rollups or HasFailures().
	if resumed && len(opts.Tags) == 0 {
		for id := range ckpt.Repos {
			if !activeIDs[id] {
				delete(ckpt.Repos, id)
			}
		}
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
		migKey       MigrationInputKey
		scanRes      *model.ScanResult
		remPlan      *plan.Plan
		repoSteps    []plan.Step
		skipped      bool
		hasError     bool
		priorStalled bool
	}
	works := make([]repoWork, 0, len(targets))
	stage1Failed := false

	for _, tgt := range targets {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		pol, polErr := policy.Default(tgt.Policy)
		if polErr != nil {
			return nil, fmt.Errorf("repo %s policy: %w", tgt.ID, polErr)
		}
		pol.FlagTestFiles = opts.IncludeTests
		wt := inspectRepoWorktree(ctx, tgt.Path, tgt.BaseBranch, nowFn())
		headSHA := wt.HeadSHA
		curKey := buildRepoResumeKey(tgt, pol, wt, toolID, opts)

		if resumed && canSkipRepoForRun(ctx, ckpt, tgt, curKey, absStateDir, opts) {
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

		priorRC, hadPrior := priorRepos[tgt.ID]
		priorMatchedMigration := hadPrior && priorRC.ResumeKey != nil && priorRC.ResumeKey.MatchesMigrationInputs(curKey)
		priorMatchedContext := resumed && priorMatchedMigration
		priorStalled := resumed && priorMatchedMigration &&
			(priorRC.StalledHeadSHA == headSHA || priorRC.Status == RepoPlateau || priorRC.Status == RepoFailed)

		logFleetProgress(opts.Progress, "latis fleet: [%s] scanning %s (policy=%s)", tgt.ID, tgt.Path, tgt.Policy)
		keyCopy := curKey
		rc := RepoCheckpoint{
			RepoID:     tgt.ID,
			RepoPath:   tgt.Path,
			BaseBranch: tgt.BaseBranch,
			Policy:     tgt.Policy,
			Priority:   tgt.Priority,
			Tags:       tgt.Tags,
			HeadSHA:    headSHA,
			ResumeKey:  &keyCopy,
			Status:     RepoPending,
			UpdatedAt:  nowFn().UTC().Format(time.RFC3339),
		}

		scanRes, scanErr := scanner.ScanRepoWithOptions(ctx, tgt.Path, pol, scanner.ScanOptions{
			UseAuditState:  opts.UseAuditState,
			SaveAuditState: opts.SaveAuditState,
		})
		if scanErr != nil {
			rc.Status = RepoFailed
			rc.StalledHeadSHA = headSHA
			rc.Error = fmt.Sprintf("scan failed: %v", scanErr)
			rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
			ckpt.Repos[tgt.ID] = rc
			ckpt.UpdatedAt = rc.UpdatedAt
			if saveErr := ckpt.Save(absStateDir); saveErr != nil {
				return nil, saveErr
			}
			works = append(works, repoWork{target: tgt, pol: pol, headSHA: headSHA, hasError: true})
			stage1Failed = true
			if opts.FailFast {
				break
			}
			continue
		}
		// Ensure CycloneDX metadata carries the canonical fleet repo ID so rollup groups cleanly.
		scanRes.Repo = tgt.ID
		if opts.SaveAuditState && rc.ResumeKey != nil {
			postAuditHash, auditOK := hashConfinedRepoFile(tgt.Path, ".latis/audit-state.json")
			if auditOK {
				rc.ResumeKey.AuditStateHash = postAuditHash
			} else {
				rc.ResumeKey.ContentDigest = ""
			}
		}

		cbomRel := path.Join("cboms", tgt.ID+".cbom.json")
		cbomBytes, cbomErr := output.RenderCBOM(scanRes, version)
		if cbomErr != nil {
			rc.Status = RepoFailed
			rc.StalledHeadSHA = headSHA
			rc.Error = fmt.Sprintf("render CBOM: %v", cbomErr)
			rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
			ckpt.Repos[tgt.ID] = rc
			ckpt.UpdatedAt = rc.UpdatedAt
			if saveErr := ckpt.Save(absStateDir); saveErr != nil {
				return nil, saveErr
			}
			works = append(works, repoWork{target: tgt, pol: pol, headSHA: headSHA, hasError: true})
			stage1Failed = true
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
				rc.StalledHeadSHA = headSHA
				rc.Error = fmt.Sprintf("endpoint discovery failed: %v", discErr)
				rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
				ckpt.Repos[tgt.ID] = rc
				ckpt.UpdatedAt = rc.UpdatedAt
				if saveErr := ckpt.Save(absStateDir); saveErr != nil {
					return nil, saveErr
				}
				works = append(works, repoWork{target: tgt, pol: pol, headSHA: headSHA, hasError: true})
				stage1Failed = true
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
					rc.StalledHeadSHA = headSHA
					rc.Error = fmt.Sprintf("live probe failed: %v", pErr)
					rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
					ckpt.Repos[tgt.ID] = rc
					ckpt.UpdatedAt = rc.UpdatedAt
					if saveErr := ckpt.Save(absStateDir); saveErr != nil {
						return nil, saveErr
					}
					works = append(works, repoWork{target: tgt, pol: pol, headSHA: headSHA, hasError: true})
					stage1Failed = true
					if opts.FailFast {
						break
					}
					continue
				}
				ps.TargetsProbed = pRep.TargetsProbed
				ps.Reachable = pRep.Reachable
				ps.Unreachable = pRep.Unreachable
				if pRep.Scan != nil {
					liveCBOMRel := path.Join("cboms", "live", tgt.ID+".cbom.json")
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
		repoSteps := executableRepoSteps(remPlan.Steps, tgt.Targets)
		waveCounts := map[int]int{}
		planBranches := make(map[string]string, len(repoSteps))
		for _, s := range repoSteps {
			waveCounts[s.Wave]++
			planBranches[s.ID] = s.Branch
		}
		rc.PlanSteps = len(repoSteps)
		if len(planBranches) > 0 {
			rc.PlanStepBranches = planBranches
		}
		if len(waveCounts) > 0 {
			rc.WaveCounts = waveCounts
		}
		switch {
		case !opts.Migrate || len(repoSteps) == 0:
			rc.Status = RepoCompleted
			rc.StalledHeadSHA = ""
			rc.Error = ""
		case priorStalled:
			// Preserve prior stalled status/error/migrate until Stage 3 actually retries this repo,
			// preventing false-green exits or starvation oscillation across resumed passes.
			rc.StalledHeadSHA = headSHA
			if priorRC.Status == RepoPlateau || priorRC.Status == RepoFailed {
				rc.Status = priorRC.Status
			} else {
				rc.Status = RepoPlateau
			}
			rc.Error = priorRC.Error
			rc.Migrate = priorRC.Migrate
		case priorMatchedContext:
			if priorRC.Status == RepoBudgetDeferred || priorRC.Status == RepoPending {
				rc.Status = priorRC.Status
			} else {
				rc.Status = RepoPending
			}
			rc.Migrate = priorRC.Migrate
		default:
			rc.Status = RepoPending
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
			migKey:       curKey.MigrationInputs(),
			scanRes:      scanRes,
			remPlan:      remPlan,
			repoSteps:    repoSteps,
			priorStalled: priorStalled,
		})
	}

	// Stage 2: Multi-repo estate CycloneDX CBOM rollup + DuckDB SQL generation.
	if err := buildAndWriteEstateRollup(absStateDir, ckpt, activeIDs); err != nil {
		return nil, err
	}
	ckpt.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
	if err := ckpt.Save(absStateDir); err != nil {
		return nil, err
	}

	// Stage 3: Wave-budgeted multi-repo remediation & centralized PR tracking.
	if opts.Migrate && (!opts.FailFast || !stage1Failed) {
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
			repoSteps := w.repoSteps
			if len(repoSteps) == 0 {
				rc.Status = RepoCompleted
				rc.StalledHeadSHA = ""
				rc.Error = ""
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
				if !w.priorStalled {
					rc.Status = RepoBudgetDeferred
					ckpt.Usage.ReposDeferred++
				}
				rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
				ckpt.Repos[w.target.ID] = rc
				ckpt.UpdatedAt = rc.UpdatedAt
				logFleetProgress(opts.Progress, "latis fleet: [%s] deferred (max_repos=%d reached)", w.target.ID, opts.Budget.MaxRepos)
				if saveErr := ckpt.Save(absStateDir); saveErr != nil {
					return nil, saveErr
				}
				continue
			}

			// Enforce fleet-wide MaxSteps before starting a repo.
			if opts.Budget.MaxSteps > 0 && ckpt.Usage.StepsExecuted >= opts.Budget.MaxSteps {
				if !w.priorStalled {
					rc.Status = RepoBudgetDeferred
					ckpt.Usage.ReposDeferred++
				}
				rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
				ckpt.Repos[w.target.ID] = rc
				ckpt.UpdatedAt = rc.UpdatedAt
				logFleetProgress(opts.Progress, "latis fleet: [%s] deferred (max_steps=%d reached)", w.target.ID, opts.Budget.MaxSteps)
				if saveErr := ckpt.Save(absStateDir); saveErr != nil {
					return nil, saveErr
				}
				continue
			}

			effMaxWave := effectiveMaxWave(opts.Budget.MaxWave, w.target.Wave)
			migSum, finalStatus, ranStep, detailMsg, migErr := executeBudgetedRepoMigration(
				ctx, opts, absStateDir, ckpt, w.target, w.pol, repoSteps, effMaxWave,
				w.migKey,
				resumed,
				nowFn,
			)
			if w.priorStalled && !ranStep && migErr == nil && finalStatus == RepoBudgetDeferred {
				// Budget ran out before any migration step on this stalled repo could be retried
				// (e.g. MaxOpenPRs exhausted by a sibling or by installing the gate PR);
				// keep its persisted RepoPlateau/RepoFailed status and StalledHeadSHA intact.
				rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
				ckpt.Repos[w.target.ID] = rc
				ckpt.UpdatedAt = rc.UpdatedAt
				if saveErr := ckpt.Save(absStateDir); saveErr != nil {
					return nil, saveErr
				}
				continue
			}
			if migSum != nil {
				rc.Migrate = migSum
			} else if migErr == nil && finalStatus == RepoCompleted && !opts.DryRun && len(repoSteps) > 0 && rc.Migrate == nil {
				if priorRC, hadPrior := priorRepos[w.target.ID]; hadPrior && priorRC.Migrate != nil && !priorRC.Migrate.DryRun {
					rc.Migrate = priorRC.Migrate
				} else {
					rc.Migrate = &MigrateSummary{
						StepsTotal:    len(repoSteps),
						StepsVerified: len(repoSteps),
					}
				}
			}
			if migErr != nil {
				rc.Status = RepoFailed
				rc.Error = migErr.Error()
				rc.StalledHeadSHA = w.headSHA
			} else {
				rc.Status = finalStatus
				switch finalStatus {
				case RepoFailed, RepoPlateau:
					rc.StalledHeadSHA = w.headSHA
					rc.Error = detailMsg
				case RepoBudgetDeferred:
					rc.StalledHeadSHA = ""
					rc.Error = ""
					ckpt.Usage.ReposDeferred++
				default:
					rc.StalledHeadSHA = ""
					rc.Error = ""
				}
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
	if len(opts.Tags) > 0 {
		return ckpt.buildReportForRepos(resumed, opts.Migrate, opts.DryRun, elapsedMS, activeIDs), nil
	}
	return ckpt.BuildReport(resumed, opts.Migrate, opts.DryRun, elapsedMS), nil
}

// Status loads the persisted checkpoint from stateDir and builds a deterministic status report.
func Status(stateDir string) (*Report, error) {
	ckpt, err := LoadCheckpoint(stateDir)
	if err != nil {
		return nil, err
	}
	migrateEnabled := ckpt.MigrateEnabled || ckpt.Usage.ReposMigrated > 0 || ckpt.Usage.StepsExecuted > 0 || ckpt.Usage.ReposDeferred > 0 || len(ckpt.PRs) > 0
	return ckpt.BuildReport(true, migrateEnabled, ckpt.DryRun, 0), nil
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

// canSkipRepoForRun layers run-mode checks (base branch, verified remediation branches,
// --open-prs upgrade, and --install-gate) over Checkpoint.CanSkipRepo.
func canSkipRepoForRun(ctx context.Context, ckpt *Checkpoint, tgt RepoTarget, curKey RepoResumeKey, absStateDir string, opts Options) bool {
	if !ckpt.CanSkipRepo(tgt.ID, absStateDir, curKey, opts.Migrate) {
		return false
	}
	prev := ckpt.Repos[tgt.ID]
	if prev.BaseBranch != tgt.BaseBranch {
		return false
	}
	if opts.Migrate && !opts.DryRun && prev.PlanSteps > 0 {
		if len(prev.PlanStepBranches) != prev.PlanSteps {
			return false
		}
		curMigKey := curKey.MigrationInputs()
		for stepID, wantBranch := range prev.PlanStepBranches {
			pr, ok := ckpt.PRs[PRKey(tgt.ID, stepID)]
			if !ok || !trackedBranchVerified(ctx, tgt.Path, pr, wantBranch, opts.OpenPRs, true) {
				return false
			}
			if !trackedPRMatchesInputs(ctx, tgt.Path, pr, pr.BaseBranch, curMigKey) {
				return false
			}
		}
		if opts.InstallGate {
			gateKey := PRKey(tgt.ID, installGateStepID)
			prevGate, ok := ckpt.PRs[gateKey]
			if !ok || !trackedBranchVerified(ctx, tgt.Path, prevGate, installGateBranch, opts.OpenPRs, false) {
				return false
			}
			if !trackedPRMatchesInputs(ctx, tgt.Path, prevGate, tgt.BaseBranch, curMigKey) {
				return false
			}
		}
	}
	return true
}

func trackedBranchVerified(ctx context.Context, repoRoot string, pr TrackedPR, wantBranch string, requireOpened, requireTreeSHA bool) bool {
	if pr.RepoPath != "" && pr.RepoPath != repoRoot {
		return false
	}
	if pr.Branch == "" || (wantBranch != "" && pr.Branch != wantBranch) {
		return false
	}
	if pr.Status == PRStatusClosed {
		return false
	}
	if requireOpened && pr.Status == PRStatusLocalBranch {
		return false
	}
	if strings.TrimSpace(pr.CommitSHA) == "" {
		return false
	}
	if requireTreeSHA && strings.TrimSpace(pr.VerifiedTreeSHA) == "" {
		return false
	}
	if !gitBranchMatchesCommit(ctx, repoRoot, pr.Branch, pr.CommitSHA, pr.VerifiedTreeSHA) {
		return false
	}
	if requireOpened && gitHasRemote(ctx, repoRoot, "origin") {
		remoteSHA, exists := gitLSRemoteBranch(ctx, repoRoot, "origin", pr.Branch)
		if !exists || remoteSHA != pr.CommitSHA {
			return false
		}
	}
	return true
}

func trackedPRMatchesInputs(ctx context.Context, repoRoot string, pr TrackedPR, baseBranch string, want MigrationInputKey) bool {
	if pr.RepoPath != "" && pr.RepoPath != repoRoot {
		return false
	}
	if pr.VerifiedInputs == nil || !pr.VerifiedInputs.Matches(want) {
		return false
	}
	if strings.TrimSpace(baseBranch) == "" {
		baseBranch = pr.BaseBranch
	}
	baseSHA := gitRevParse(ctx, repoRoot, baseBranch+"^{commit}")
	if baseSHA == "" || !gitIsAncestor(ctx, repoRoot, baseSHA, pr.CommitSHA) {
		return false
	}
	return true
}

func executableRepoSteps(steps []plan.Step, targetFilters []string) []plan.Step {
	cleanFilters := normalizeTargetFilters(targetFilters)
	out := make([]plan.Step, 0, len(steps))
	for _, s := range steps {
		if s.Scope == plan.ScopeLiveInfra || s.Branch == "" {
			continue
		}
		if len(cleanFilters) > 0 && !stepMatchesTargetFilters(s.Files, cleanFilters) {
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

func normalizeTargetFilters(raw []string) []string {
	out := make([]string, 0, len(raw))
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

func stepMatchesTargetFilters(files, cleanFilters []string) bool {
	for _, f := range files {
		norm := strings.TrimPrefix(filepath.ToSlash(f), "./")
		base := path.Base(norm)
		for _, pat := range cleanFilters {
			trimmed := strings.TrimSuffix(pat, "/")
			if norm == trimmed || strings.HasPrefix(norm, trimmed+"/") {
				return true
			}
			if matched, err := path.Match(pat, norm); err == nil && matched {
				return true
			}
			if matched, err := path.Match(pat, base); err == nil && matched {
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

func finalizeMigrateSummary(
	runnerName, chalName string,
	dryRun bool,
	stepReports []migrate.StepReport,
	absStateDir, repoID string,
) (*MigrateSummary, error) {
	if len(stepReports) == 0 && runnerName == "" && chalName == "" {
		return nil, nil
	}
	sum := &MigrateSummary{
		Runner:     runnerName,
		Challenger: chalName,
		DryRun:     dryRun,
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
		reportRel := path.Join("reports", repoID+"-migrate.json")
		reportPayload, mErr := json.MarshalIndent(stepReports, "", "  ")
		if mErr != nil {
			return sum, fmt.Errorf("marshal migrate step reports: %w", mErr)
		}
		reportPayload = append(reportPayload, '\n')
		if wErr := writeConfinedArtifact(absStateDir, reportRel, reportPayload); wErr != nil {
			return sum, wErr
		}
		sum.ReportPath = reportRel
	}
	return sum, nil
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
	curMigKey MigrationInputKey,
	resumed bool,
	nowFn func() time.Time,
) (*MigrateSummary, RepoStatus, bool, string, error) {
	var (
		stepReports       []migrate.StepReport
		runnerName        string
		chalName          string
		deferredAny       bool
		sawPlateau        bool
		sawFailed         bool
		touchedRepo       bool
		ranStep           bool
		gateHandled       bool
		stepFailureReason string
		failedStepIDs     = map[string]bool{}
		verifiedIDs       = map[string]bool{}
	)

	// Pre-populate already-verified steps only when the tracked PR itself records the exact
	// matching migration inputs for this repo, descends from the step's current base branch,
	// and matches both the local branch (commit + verified tree) and origin (under --open-prs).
	// On non-resume --open-prs reruns, reuse only already-opened PRs that satisfy all of those
	// checks so cumulative --max-open-prs bounds hold without duplicating PRs.
	if !opts.DryRun && (resumed || opts.OpenPRs) {
		plannedIDs := make(map[string]bool, len(repoSteps))
		for _, s := range repoSteps {
			plannedIDs[s.ID] = true
		}
		for _, step := range repoSteps {
			depsOK := true
			for _, dep := range step.DependsOn {
				if plannedIDs[dep] && !verifiedIDs[dep] {
					depsOK = false
					break
				}
			}
			if !depsOK {
				continue
			}
			key := PRKey(tgt.ID, step.ID)
			prevPR, ok := ckpt.PRs[key]
			if !ok {
				continue
			}
			if !resumed && (prevPR.Status != PRStatusOpened || strings.TrimSpace(prevPR.PRURL) == "") {
				continue
			}
			if !trackedPRMatchesInputs(ctx, tgt.Path, prevPR, step.BaseBranch, curMigKey) {
				continue
			}
			if trackedBranchVerified(ctx, tgt.Path, prevPR, step.Branch, opts.OpenPRs, true) {
				verifiedIDs[step.ID] = true
			}
		}
	}

	gateKey := PRKey(tgt.ID, installGateStepID)
	if !opts.InstallGate || opts.DryRun {
		gateHandled = true
	} else if resumed || opts.OpenPRs {
		if prevGate, ok := ckpt.PRs[gateKey]; ok {
			gateEligible := resumed || (prevGate.Status == PRStatusOpened && strings.TrimSpace(prevGate.PRURL) != "")
			if gateEligible &&
				trackedPRMatchesInputs(ctx, tgt.Path, prevGate, tgt.BaseBranch, curMigKey) &&
				trackedBranchVerified(ctx, tgt.Path, prevGate, installGateBranch, opts.OpenPRs, false) {
				gateHandled = true
			}
		}
	}

	// Install the Latis PR downgrade gate as its own 1-PR budgeted action whenever this repo
	// has at least one in-wave step (including already-verified repos adding --install-gate on --resume).
	hasInWaveStep := false
	for _, step := range repoSteps {
		if step.Wave <= effMaxWave {
			hasInWaveStep = true
			break
		}
	}
	if !gateHandled && hasInWaveStep {
		if opts.OpenPRs && opts.Budget.MaxOpenPRs > 0 {
			prevGate, existed := ckpt.PRs[gateKey]
			alreadyOpened := existed && prevGate.Status == PRStatusOpened && prevGate.RepoPath == tgt.Path
			if !alreadyOpened && (ckpt.CountOpenedPRs() >= opts.Budget.MaxOpenPRs || ckpt.Usage.PRsOpened >= opts.Budget.MaxOpenPRs) {
				return nil, RepoBudgetDeferred, false, "", nil
			}
		}
		var existingGatePRs map[string]migrate.ExistingPR
		if opts.OpenPRs {
			if prevGate, existed := ckpt.PRs[gateKey]; existed &&
				prevGate.RepoPath == tgt.Path &&
				prevGate.Status == PRStatusOpened &&
				strings.TrimSpace(prevGate.PRURL) != "" &&
				prevGate.Branch == installGateBranch {
				existingGatePRs = map[string]migrate.ExistingPR{
					installGateStepID: {
						PRURL:             prevGate.PRURL,
						ExpectedRemoteSHA: prevGate.CommitSHA,
					},
				}
			}
		}
		logFleetProgress(opts.Progress, "latis fleet: [%s] installing PQC downgrade gate (%s)", tgt.ID, installGateBranch)
		gateRep, gateErr := migrate.Run(ctx, migrate.Options{
			RepoRoot:        tgt.Path,
			Policy:          pol,
			BaseBranch:      tgt.BaseBranch,
			OpenPRs:         opts.OpenPRs,
			ExistingOpenPRs: existingGatePRs,
			InstallGate:     true,
			InstallGateOnly: true,
			Progress:        opts.Progress,
			LookPath:        opts.LookPath,
			Getenv:          opts.Getenv,
		})
		if gateErr != nil {
			partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
			return partialSum, RepoFailed, ranStep, "", fmt.Errorf("install gate failed: %w", gateErr)
		}
		if !touchedRepo {
			ckpt.Usage.ReposMigrated++
			touchedRepo = true
		}

		gateBranch := gateRep.InstallGateBranch
		if gateBranch == "" {
			gateBranch = installGateBranch
		}
		gateStatus := PRStatusLocalBranch
		if strings.TrimSpace(gateRep.InstallGatePRURL) != "" {
			gateStatus = PRStatusOpened
		} else if prevGate, existed := ckpt.PRs[gateKey]; existed && prevGate.Status == PRStatusOpened && prevGate.RepoPath == tgt.Path {
			gateStatus = PRStatusOpened
		}
		gateTreeSHA := gitRevParse(ctx, tgt.Path, "refs/heads/"+gateBranch+"^{tree}")
		gateInputs := curMigKey
		newlyOpened, upErr := ckpt.UpsertPR(TrackedPR{
			RepoID:          tgt.ID,
			RepoPath:        tgt.Path,
			StepID:          installGateStepID,
			Wave:            0,
			Branch:          gateBranch,
			BaseBranch:      tgt.BaseBranch,
			CommitSHA:       gateRep.InstallGateCommitSHA,
			VerifiedTreeSHA: gateTreeSHA,
			VerifiedInputs:  &gateInputs,
			PRURL:           gateRep.InstallGatePRURL,
			Status:          gateStatus,
			UpdatedAt:       nowFn().UTC().Format(time.RFC3339),
		})
		if upErr != nil {
			partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
			return partialSum, RepoFailed, ranStep, "", upErr
		}
		if newlyOpened {
			ckpt.Usage.PRsOpened++
		}
		ckpt.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
		if saveErr := ckpt.Save(absStateDir); saveErr != nil {
			partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
			return partialSum, RepoFailed, ranStep, "", saveErr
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
			alreadyOpened := existed && prev.Status == PRStatusOpened && prev.RepoPath == tgt.Path
			if !alreadyOpened && (ckpt.CountOpenedPRs() >= opts.Budget.MaxOpenPRs || ckpt.Usage.PRsOpened >= opts.Budget.MaxOpenPRs) {
				deferredAny = true
				break
			}
		}

		var existingOpenPRs map[string]migrate.ExistingPR
		if opts.OpenPRs && !opts.DryRun {
			key := PRKey(tgt.ID, step.ID)
			if prevPR, existed := ckpt.PRs[key]; existed &&
				prevPR.RepoPath == tgt.Path &&
				prevPR.Status == PRStatusOpened &&
				strings.TrimSpace(prevPR.PRURL) != "" &&
				prevPR.Branch == step.Branch {
				existingOpenPRs = map[string]migrate.ExistingPR{
					step.ID: {
						PRURL:             prevPR.PRURL,
						ExpectedRemoteSHA: prevPR.CommitSHA,
					},
				}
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
			ExistingOpenPRs:  existingOpenPRs,
			InstallGate:      false,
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
			partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
			return partialSum, RepoFailed, ranStep, "", fmt.Errorf("migrate step %s failed: %w", step.ID, migErr)
		}

		if !touchedRepo {
			ckpt.Usage.ReposMigrated++
			touchedRepo = true
		}
		ranStep = true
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
				key := PRKey(tgt.ID, sr.ID)
				prStatus := PRStatusLocalBranch
				if strings.TrimSpace(sr.PRURL) != "" {
					prStatus = PRStatusOpened
				} else if prev, existed := ckpt.PRs[key]; existed && prev.Status == PRStatusOpened && prev.RepoPath == tgt.Path {
					prStatus = PRStatusOpened
				}
				stepInputs := curMigKey
				newlyOpened, upErr := ckpt.UpsertPR(TrackedPR{
					RepoID:          tgt.ID,
					RepoPath:        tgt.Path,
					StepID:          sr.ID,
					Wave:            sr.Wave,
					Branch:          sr.Branch,
					BaseBranch:      sr.BaseBranch,
					CommitSHA:       sr.CommitSHA,
					VerifiedTreeSHA: sr.VerifiedTreeSHA,
					VerifiedInputs:  &stepInputs,
					PRURL:           sr.PRURL,
					Status:          prStatus,
					UpdatedAt:       nowFn().UTC().Format(time.RFC3339),
				})
				if upErr != nil {
					partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
					return partialSum, RepoFailed, ranStep, "", upErr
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
			case migrate.StatusSkipped:
				// Non-live-infra skipped steps (e.g. missing stacked prerequisite branch)
				// must fail the repository rather than silently caching RepoCompleted.
				if sr.Scope != plan.ScopeLiveInfra {
					sawFailed = true
					failedStepIDs[sr.ID] = true
					if stepFailureReason == "" {
						reason := strings.TrimSpace(sr.SkipReason)
						if reason == "" {
							reason = "step skipped without verification"
						}
						stepFailureReason = fmt.Sprintf("step %s skipped: %s", sr.ID, reason)
					}
				}
			case migrate.StatusDryRun:
			}
		}

		// Save checkpoint after every step so mid-repo crashes resume without losing progress.
		ckpt.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
		if saveErr := ckpt.Save(absStateDir); saveErr != nil {
			partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
			return partialSum, RepoFailed, ranStep, "", saveErr
		}
	}

	sum, sumErr := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
	if sumErr != nil {
		return sum, RepoFailed, ranStep, "", sumErr
	}

	switch {
	case sawFailed:
		return sum, RepoFailed, ranStep, stepFailureReason, nil
	case sawPlateau:
		return sum, RepoPlateau, ranStep, stepFailureReason, nil
	case deferredAny:
		return sum, RepoBudgetDeferred, ranStep, "", nil
	default:
		return sum, RepoCompleted, ranStep, "", nil
	}
}

func buildAndWriteEstateRollup(absStateDir string, ckpt *Checkpoint, activeIDs map[string]bool) error {
	docs := make([]rollup.Document, 0, len(ckpt.Repos))
	cbomRels := make([]string, 0, len(ckpt.Repos))
	seenRel := map[string]bool{}

	appendConfinedCBOM := func(rawRel string) error {
		if rawRel == "" {
			return nil
		}
		cleanRel, err := validateArtifactRelPath(rawRel)
		if err != nil {
			return fmt.Errorf("invalid fleet CBOM path %q: %w", rawRel, err)
		}
		if seenRel[cleanRel] {
			return nil
		}
		data, readErr := readConfinedArtifact(absStateDir, cleanRel, maxCheckpointBytes)
		if errors.Is(readErr, os.ErrNotExist) {
			return nil
		}
		if readErr != nil {
			return fmt.Errorf("read confined fleet CBOM %s: %w", cleanRel, readErr)
		}
		seenRel[cleanRel] = true
		cbomRels = append(cbomRels, cleanRel)
		docs = append(docs, rollup.Document{
			Name: path.Base(cleanRel),
			Data: data,
		})
		return nil
	}

	for _, rc := range ckpt.SortedRepos() {
		if len(activeIDs) > 0 && !activeIDs[rc.RepoID] {
			continue
		}
		if rc.Scan != nil {
			if err := appendConfinedCBOM(rc.Scan.CBOMPath); err != nil {
				return err
			}
		}
		if rc.Probe != nil {
			if err := appendConfinedCBOM(rc.Probe.CBOMPath); err != nil {
				return err
			}
		}
	}

	if len(docs) == 0 {
		ckpt.Rollup = nil
		return nil
	}

	agg, err := rollup.AggregateDocuments(docs)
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

type repoWorktreeState struct {
	HeadSHA        string
	TreeSHA        string
	BaseBranchSHA  string
	ContentDigest  string
	FeedbackHash   string
	AuditStateHash string
}

func buildRepoResumeKey(tgt RepoTarget, pol policy.Policy, wt repoWorktreeState, toolID string, opts Options) RepoResumeKey {
	var probeTimeoutNS int64
	if opts.ProbeLive {
		probeTimeoutNS = opts.ProbeTimeout.Nanoseconds()
	}
	return RepoResumeKey{
		RepoPath:          tgt.Path,
		BaseBranch:        tgt.BaseBranch,
		BaseBranchSHA:     wt.BaseBranchSHA,
		Policy:            tgt.Policy,
		PolicyDigest:      policyDigest(pol),
		HeadSHA:           wt.HeadSHA,
		TreeSHA:           wt.TreeSHA,
		ContentDigest:     wt.ContentDigest,
		ToolVersion:       toolID,
		IncludeTests:      opts.IncludeTests,
		UseAuditState:     opts.UseAuditState,
		SaveAuditState:    opts.SaveAuditState,
		DiscoverEndpoints: opts.DiscoverEndpoints,
		ProbeLive:         opts.ProbeLive,
		ProbeInsecure:     opts.ProbeInsecure,
		ProbeTimeoutNS:    probeTimeoutNS,
		Targets:           canonicalTargetFilters(tgt.Targets),
		FeedbackHash:      wt.FeedbackHash,
		AuditStateHash:    wt.AuditStateHash,
	}
}

func toolIdentity(rawVersion string) string {
	ver := strings.TrimSpace(rawVersion)
	if ver == "" {
		ver = "0.1.0-dev"
	}
	var modVer string
	var vcsRev string
	var vcsModified bool
	if bi, ok := debug.ReadBuildInfo(); ok && bi != nil {
		if mv := strings.TrimSpace(bi.Main.Version); mv != "" && mv != "(devel)" {
			modVer = mv
		}
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				vcsRev = strings.TrimSpace(s.Value)
			case "vcs.modified":
				vcsModified = strings.TrimSpace(s.Value) == "true"
			}
		}
	}
	var b strings.Builder
	b.WriteString(ver)
	if modVer != "" {
		b.WriteString("+mod.")
		b.WriteString(modVer)
	}
	if vcsRev != "" {
		b.WriteString("+vcs.")
		b.WriteString(vcsRev)
		if vcsModified {
			b.WriteString(".dirty")
		}
	}
	if vcsRev == "" || vcsModified {
		exeHash := cachedExecutableDigest()
		if exeHash != "" {
			b.WriteString("+bin.")
			b.WriteString(exeHash)
		} else if modVer == "" && ver == "0.1.0-dev" {
			return ""
		}
	}
	b.WriteString("+rules.")
	b.WriteString(policyRulesDigest())
	return b.String()
}

func cachedExecutableDigest() string {
	exeDigestOnce.Do(func() {
		exePath, err := os.Executable()
		if err != nil || strings.TrimSpace(exePath) == "" {
			return
		}
		f, err := os.Open(exePath)
		if err != nil {
			return
		}
		defer func() { _ = f.Close() }()
		h := sha256.New()
		if _, copyErr := io.Copy(h, f); copyErr != nil {
			return
		}
		exeDigestValue = hex.EncodeToString(h.Sum(nil))
	})
	return exeDigestValue
}

func policyRulesDigest() string {
	rules := policy.Rules()
	sorted := make([]model.RuleMeta, len(rules))
	copy(sorted, rules)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ID < sorted[j].ID
	})
	h := sha256.New()
	for _, r := range sorted {
		_, _ = io.WriteString(h, string(r.ID))
		_, _ = io.WriteString(h, "\x00")
		_, _ = io.WriteString(h, string(r.DefaultSeverity))
		_, _ = io.WriteString(h, "\x00")
		_, _ = io.WriteString(h, r.Name)
		_, _ = io.WriteString(h, "\n")
	}
	return hex.EncodeToString(h.Sum(nil))
}

func policyDigest(pol policy.Policy) string {
	b, err := json.Marshal(pol)
	if err != nil {
		b = []byte(fmt.Sprintf("%+v", pol))
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func gitRevParse(ctx context.Context, repoRoot, rev string) string {
	out, err := gitutil.Command(ctx, repoRoot, "rev-parse", "--verify", "--quiet", rev).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func gitIsAncestor(ctx context.Context, repoRoot, ancestor, descendant string) bool {
	if strings.TrimSpace(ancestor) == "" || strings.TrimSpace(descendant) == "" {
		return false
	}
	return gitutil.Command(ctx, repoRoot, "merge-base", "--is-ancestor", ancestor, descendant).Run() == nil
}

func gitHasRemote(ctx context.Context, repoRoot, remote string) bool {
	return gitutil.Command(ctx, repoRoot, "remote", "get-url", remote).Run() == nil
}

func gitLSRemoteBranch(ctx context.Context, repoRoot, remote, branch string) (string, bool) {
	if err := validateBranchName(branch); err != nil {
		return "", false
	}
	ref := "refs/heads/" + branch
	out, err := gitutil.Command(ctx, repoRoot, "ls-remote", "--heads", remote, ref).Output()
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == ref {
			return fields[0], true
		}
	}
	return "", false
}

func inspectRepoWorktree(ctx context.Context, repoRoot, baseBranch string, now time.Time) repoWorktreeState {
	headSHA := gitRevParse(ctx, repoRoot, "HEAD^{commit}")
	treeSHA := gitRevParse(ctx, repoRoot, "HEAD^{tree}")
	baseBranchSHA := ""
	if strings.TrimSpace(baseBranch) != "" {
		baseBranchSHA = gitRevParse(ctx, repoRoot, baseBranch+"^{commit}")
	}
	contentDigest, contentOK := computeRepoContentDigest(repoRoot)
	feedbackHash, fbOK := hashConfinedFeedback(repoRoot, now)
	auditHash, auditOK := hashConfinedRepoFile(repoRoot, ".latis/audit-state.json")
	if !contentOK || !fbOK || !auditOK {
		contentDigest = ""
	}
	return repoWorktreeState{
		HeadSHA:        headSHA,
		TreeSHA:        treeSHA,
		BaseBranchSHA:  baseBranchSHA,
		ContentDigest:  contentDigest,
		FeedbackHash:   feedbackHash,
		AuditStateHash: auditHash,
	}
}

func computeRepoContentDigest(repoRoot string) (string, bool) {
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", false
	}
	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return "", false
	}
	defer func() { _ = root.Close() }()

	type contentEntry struct {
		rel       string
		isSymlink bool
	}
	var entries []contentEntry
	walkErr := filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, inErr error) error {
		if inErr != nil {
			return inErr
		}
		if d.IsDir() {
			if p != absRoot && repoContentSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, relErr := filepath.Rel(absRoot, p)
		if relErr != nil {
			return relErr
		}
		entries = append(entries, contentEntry{
			rel:       filepath.ToSlash(rel),
			isSymlink: d.Type()&os.ModeSymlink != 0,
		})
		return nil
	})
	if walkErr != nil {
		return "", false
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].rel < entries[j].rel
	})

	absRootReal, realErr := filepath.EvalSymlinks(absRoot)
	if realErr != nil {
		absRootReal = absRoot
	}
	realRoot, realRootErr := os.OpenRoot(absRootReal)
	if realRootErr != nil {
		return "", false
	}
	defer func() { _ = realRoot.Close() }()

	h := sha256.New()
	for _, e := range entries {
		_, _ = io.WriteString(h, e.rel)
		_, _ = io.WriteString(h, "\x00")
		if e.isSymlink {
			linkFull := filepath.Join(absRoot, filepath.FromSlash(e.rel))
			target, linkErr := os.Readlink(linkFull)
			if linkErr != nil {
				return "", false
			}
			_, _ = io.WriteString(h, "L\x00")
			_, _ = io.WriteString(h, target)
			_, _ = io.WriteString(h, "\x00")
			resolved, evalErr := filepath.EvalSymlinks(linkFull)
			if errors.Is(evalErr, os.ErrNotExist) {
				_, _ = io.WriteString(h, "LB\x00")
				continue
			}
			if evalErr != nil {
				return "", false
			}
			relTarget, relErr := filepath.Rel(absRootReal, resolved)
			if relErr != nil || relTarget == ".." || strings.HasPrefix(relTarget, ".."+string(filepath.Separator)) {
				return "", false
			}
			relTargetSlash := filepath.ToSlash(relTarget)
			if relTargetSlash == "." {
				return "", false
			}
			targetInfo, statErr := realRoot.Lstat(relTargetSlash)
			if statErr != nil || !targetInfo.Mode().IsRegular() {
				return "", false
			}
			if !hashConfinedRegularStream(h, realRoot, relTargetSlash, targetInfo.Size(), "LT") {
				return "", false
			}
			continue
		}
		info, statErr := root.Lstat(e.rel)
		if statErr != nil || !info.Mode().IsRegular() {
			return "", false
		}
		if !hashConfinedRegularStream(h, root, e.rel, info.Size(), "F") {
			return "", false
		}
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

func hashConfinedRegularStream(h io.Writer, root *os.Root, rel string, expectedSize int64, tag string) bool {
	if expectedSize < 0 || expectedSize > maxRepoContentFileBytes {
		return false
	}
	f, err := root.Open(rel)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	_, _ = fmt.Fprintf(h, "%s\x00%d\x00", tag, expectedSize)
	n, copyErr := io.Copy(h, io.LimitReader(f, maxRepoContentFileBytes+1))
	if copyErr != nil || n != expectedSize {
		return false
	}
	_, _ = io.WriteString(h, "\x00")
	return true
}

func hashConfinedFeedback(repoRoot string, now time.Time) (string, bool) {
	rawHash, ok := hashConfinedRepoFile(repoRoot, ".latis/feedback.json")
	if !ok || rawHash == "" {
		return rawHash, ok
	}
	ledger, err := policy.LoadFeedback(repoRoot)
	if err != nil {
		return "", false
	}
	entries := append([]policy.FeedbackEntry(nil), ledger.Entries...)
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Fingerprint < entries[j].Fingerprint
	})
	h := sha256.New()
	_, _ = io.WriteString(h, rawHash)
	_, _ = io.WriteString(h, "\x00")
	for _, e := range entries {
		_, active := ledger.Lookup(e.Fingerprint, now)
		_, _ = fmt.Fprintf(h, "%s\x00%s\x00%t\n", e.Fingerprint, e.Status, active)
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

func hashConfinedRepoFile(repoRoot, relPath string) (string, bool) {
	cleanRel, err := validateArtifactRelPath(relPath)
	if err != nil {
		return "", false
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return "", false
	}
	defer func() { _ = root.Close() }()

	if dirErr := validateIntermediateDirsNoFollow(root, cleanRel); dirErr != nil {
		if errors.Is(dirErr, os.ErrNotExist) {
			return "", true
		}
		return "", false
	}
	lstatInfo, err := root.Lstat(cleanRel)
	if errors.Is(err, os.ErrNotExist) {
		return "", true
	}
	if err != nil || !lstatInfo.Mode().IsRegular() {
		return "", false
	}
	f, err := root.Open(cleanRel)
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	openedInfo, err := f.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(lstatInfo, openedInfo) {
		return "", false
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCheckpointBytes+1))
	if err != nil || int64(len(data)) > maxCheckpointBytes {
		return "", false
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), true
}

func gitBranchMatchesCommit(ctx context.Context, repoRoot, branch, wantCommitSHA, wantTreeSHA string) bool {
	if err := validateBranchName(branch); err != nil || strings.TrimSpace(wantCommitSHA) == "" {
		return false
	}
	fullRef := "refs/heads/" + branch
	commitOut, err := gitutil.Command(ctx, repoRoot, "rev-parse", "--verify", "--quiet", fullRef+"^{commit}").Output()
	if err != nil {
		return false
	}
	if strings.TrimSpace(string(commitOut)) != strings.TrimSpace(wantCommitSHA) {
		return false
	}
	if strings.TrimSpace(wantTreeSHA) != "" {
		treeOut, treeErr := gitutil.Command(ctx, repoRoot, "rev-parse", "--verify", "--quiet", fullRef+"^{tree}").Output()
		if treeErr != nil || strings.TrimSpace(string(treeOut)) != strings.TrimSpace(wantTreeSHA) {
			return false
		}
	}
	return true
}

func logFleetProgress(w io.Writer, format string, args ...any) {
	if w == nil {
		return
	}
	_, _ = fmt.Fprintf(w, format+"\n", args...)
}
