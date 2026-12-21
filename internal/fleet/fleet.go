package fleet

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

const installGateStepID = "install-gate"

func installGateStepIDForPack(pack model.PackID) string {
	switch effectivePack(pack) {
	case model.PackHardening, model.PackAll:
		return installGateStepID + ":" + string(effectivePack(pack))
	default:
		return installGateStepID
	}
}

func isInstallGateStepID(stepID string) bool {
	return stepID == installGateStepID || strings.HasPrefix(stepID, installGateStepID+":")
}

func installGatePRKey(repoID string, pack model.PackID) string {
	return PRKey(repoID, installGateStepIDForPack(pack))
}

func installGateBranchForPack(pack model.PackID) string {
	switch effectivePack(pack) {
	case model.PackHardening:
		return "harden/install-gate"
	case model.PackAll:
		return "security/install-gate"
	default:
		return "pqc/install-gate"
	}
}

// Run orchestrates multi-repository scanning, endpoint discovery/probing, CycloneDX/DuckDB
// estate rollup, optional wave-budgeted remediation, resumable checkpointing, and centralized PR tracking.
func Run(ctx context.Context, opts Options) (report *Report, runErr error) {
	start := time.Now()
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	emitter := opts.Emitter
	if emitter == nil {
		emitter = migrate.NewEventEmitter(opts.EventWriter, opts.RunID)
	}
	defer func() {
		if runErr == nil && report != nil && opts.ReportPath != "" {
			if strings.TrimSpace(opts.ReportPath) == "" {
				runErr = errors.New("invalid --report path: must not be whitespace-only")
			} else {
				b, marshalErr := json.MarshalIndent(report, "", "  ")
				if marshalErr != nil {
					runErr = fmt.Errorf("marshal fleet report: %w", marshalErr)
				} else {
					b = append(b, '\n')
					if writeErr := os.WriteFile(opts.ReportPath, b, 0o600); writeErr != nil {
						runErr = writeErr
					}
				}
			}
		}
		status := "ok"
		errMsg := ""
		if runErr != nil {
			status = "error"
			errMsg = runErr.Error()
		} else if report != nil && report.HasFailures() {
			status = "failed"
		}
		payload := map[string]any{
			"scope":      "fleet",
			"status":     status,
			"elapsed_ms": float64(time.Since(start).Microseconds()) / 1000.0,
		}
		if errMsg != "" {
			payload["error"] = errMsg
		}
		if report != nil {
			payload["summary"] = report.Summary
		}
		emitter.Emit(migrate.EventRunCompleted, "", "", 0, payload)
	}()

	if err := opts.Budget.Validate(); err != nil {
		return nil, err
	}
	if opts.ReportPath != "" && strings.TrimSpace(opts.ReportPath) == "" {
		return nil, errors.New("invalid --report path: must not be whitespace-only")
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
	if opts.ProbeVantage != "" && !opts.ProbeVantage.IsValid() {
		return nil, fmt.Errorf("invalid --probe-vantage %q (valid: external, internal)", opts.ProbeVantage)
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
	if opts.Pack != "" {
		if _, packErr := policy.ParsePack(string(opts.Pack)); packErr != nil {
			return nil, packErr
		}
	}

	fleetName, defaultPolicyName, defaultPack, targets, err := resolveTargetsWithPack(opts)
	if err != nil {
		return nil, err
	}
	emitter.Emit(migrate.EventRunStarted, "", "", 0, map[string]any{
		"scope":  "fleet",
		"fleet":  fleetName,
		"policy": defaultPolicyName,
		"pack":   defaultPack,
		"repos":  len(targets),
	})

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
	ckpt.Pack = effectivePack(defaultPack)
	ckpt.MigrateEnabled = opts.Migrate
	ckpt.DryRun = opts.DryRun

	activeIDs := make(map[string]bool, len(targets))
	for _, tgt := range targets {
		activeIDs[tgt.ID] = true
	}
	priorRepos := make(map[string]RepoCheckpoint, len(ckpt.Repos))
	for id, rc := range ckpt.Repos {
		priorRepos[id] = rc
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
		target              RepoTarget
		pol                 policy.Policy
		headSHA             string
		scanRes             *model.ScanResult
		remPlan             *plan.Plan
		repoSteps           []plan.Step
		skipped             bool
		hasError            bool
		priorStalled        bool
		priorMatchedContext bool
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
		pol.Pack = effectivePack(tgt.Pack)
		pol.FlagTestFiles = opts.IncludeTests
		headSHA := gitHeadSHA(ctx, tgt.Path)

		if resumed && canSkipRepoForRun(ctx, ckpt, tgt, headSHA, absStateDir, opts) {
			prev := ckpt.Repos[tgt.ID]
			prev.ResumedFromCache = true
			prev.Pack = pol.Pack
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
		priorSameHead := resumed && hadPrior && headSHA != "" && priorRC.HeadSHA == headSHA
		priorSamePack := effectivePack(priorRC.Pack) == effectivePack(tgt.Pack)
		priorMatchedContext := priorSameHead && priorRC.Policy == tgt.Policy && priorRC.BaseBranch == tgt.BaseBranch && priorSamePack
		priorStalled := priorSameHead && priorSamePack &&
			(priorRC.StalledHeadSHA == headSHA || priorRC.Status == RepoPlateau || priorRC.Status == RepoFailed)

		logFleetProgress(opts.Progress, "latis fleet: [%s] scanning %s (policy=%s pack=%s)", tgt.ID, tgt.Path, tgt.Policy, pol.Pack)
		rc := RepoCheckpoint{
			RepoID:     tgt.ID,
			RepoPath:   tgt.Path,
			BaseBranch: tgt.BaseBranch,
			Policy:     tgt.Policy,
			Pack:       pol.Pack,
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
		sarifBytes, sarifErr := output.RenderSARIFForPack(scanRes.ActiveFindings, version, pol.EffectivePack())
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
			discovered, discErr := (probe.DiscoverOptions{Pack: pol.EffectivePack()}).Discover(tgt.Path)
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
					Discovered:         discovered,
					Vantage:            opts.ProbeVantage,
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
					for _, f := range pRep.Scan.ActiveFindings {
						if f.RuleID == policy.RuleHardeningExposureDrift {
							ps.DriftFindings++
						}
					}
					liveCBOMRel := path.Join("cboms", "live", tgt.ID+".cbom.json")
					liveBytes, lErr := output.RenderCBOM(pRep.Scan, version)
					if lErr != nil {
						return nil, fmt.Errorf("render repo %s live CBOM: %w", tgt.ID, lErr)
					}
					if err := writeConfinedArtifact(absStateDir, liveCBOMRel, liveBytes); err != nil {
						return nil, fmt.Errorf("write repo %s live CBOM: %w", tgt.ID, err)
					}
					ps.CBOMPath = liveCBOMRel

					liveSARIFRel := path.Join("sarif", "live", tgt.ID+".sarif")
					liveSARIFBytes, sErr := output.RenderSARIFForPack(pRep.Scan.ActiveFindings, version, pol.EffectivePack())
					if sErr != nil {
						return nil, fmt.Errorf("render repo %s live SARIF: %w", tgt.ID, sErr)
					}
					if err := writeConfinedArtifact(absStateDir, liveSARIFRel, liveSARIFBytes); err != nil {
						return nil, fmt.Errorf("write repo %s live SARIF: %w", tgt.ID, err)
					}
					ps.SARIFPath = liveSARIFRel
				}
			}
			rc.Probe = ps
		}

		remPlan := plan.Build(scanRes, tgt.BaseBranch)
		repoSteps := executableRepoSteps(remPlan.Steps, tgt.Targets)
		waveCounts := map[int]int{}
		for _, s := range repoSteps {
			waveCounts[s.Wave]++
		}
		rc.PlanSteps = len(repoSteps)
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
			target:              tgt,
			pol:                 pol,
			headSHA:             headSHA,
			scanRes:             scanRes,
			remPlan:             remPlan,
			repoSteps:           repoSteps,
			priorStalled:        priorStalled,
			priorMatchedContext: priorMatchedContext,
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
				ctx, opts, emitter, absStateDir, ckpt, w.target, w.pol, w.headSHA, repoSteps, effMaxWave, resumed, nowFn,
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

func effectivePack(p model.PackID) model.PackID {
	if p == "" {
		return model.PackPQC
	}
	return p
}

func trackedPRMatchesContext(pr TrackedPR, wantPolicy string, wantPack model.PackID, wantHeadSHA string) bool {
	return pr.Pack != "" &&
		effectivePack(pr.Pack) == effectivePack(wantPack) &&
		pr.Policy == wantPolicy &&
		wantHeadSHA != "" &&
		pr.BaseCommitSHA == wantHeadSHA
}

// canSkipRepoForRun layers run-mode checks (live probe freshness, endpoint discovery,
// base branch, pack, --open-prs upgrade, and --install-gate) over Checkpoint.CanSkipRepo
// without altering CanSkipRepo's exported contract.
func canSkipRepoForRun(ctx context.Context, ckpt *Checkpoint, tgt RepoTarget, headSHA, absStateDir string, opts Options) bool {
	// Live network reachability and exposure drift cannot be proven from any cached past run.
	if opts.ProbeLive {
		return false
	}
	if !ckpt.CanSkipRepo(tgt.ID, headSHA, tgt.Policy, absStateDir, opts.Migrate) {
		return false
	}
	prev := ckpt.Repos[tgt.ID]
	if opts.DiscoverEndpoints && prev.Probe == nil {
		return false
	}
	if prev.BaseBranch != tgt.BaseBranch {
		return false
	}
	wantPack := effectivePack(tgt.Pack)
	if effectivePack(prev.Pack) != wantPack {
		return false
	}
	if opts.Migrate && !opts.DryRun && prev.PlanSteps > 0 {
		hasOrigin := opts.OpenPRs && gitHasRemote(ctx, tgt.Path, "origin")
		matchingPRs := make([]TrackedPR, 0, len(ckpt.PRs))
		for _, pr := range ckpt.PRs {
			if pr.RepoID != tgt.ID || isInstallGateStepID(pr.StepID) {
				continue
			}
			if !trackedPRMatchesContext(pr, tgt.Policy, wantPack, headSHA) {
				continue
			}
			matchingPRs = append(matchingPRs, pr)
		}
		sort.Slice(matchingPRs, func(i, j int) bool {
			if matchingPRs[i].Wave != matchingPRs[j].Wave {
				return matchingPRs[i].Wave < matchingPRs[j].Wave
			}
			return matchingPRs[i].StepID < matchingPRs[j].StepID
		})
		verifiedBranches := map[string]bool{tgt.BaseBranch: true}
		checked := make([]bool, len(matchingPRs))
		matchingNonGatePRs := 0
		for matchingNonGatePRs < len(matchingPRs) {
			progressed := false
			for i, pr := range matchingPRs {
				if checked[i] {
					continue
				}
				if pr.BaseBranch == "" || !verifiedBranches[pr.BaseBranch] {
					continue
				}
				if pr.Status == PRStatusClosed || (opts.OpenPRs && pr.Status == PRStatusLocalBranch) {
					return false
				}
				if pr.CommitSHA == "" || !gitBranchMatchesCommit(ctx, tgt.Path, pr.Branch, pr.CommitSHA, pr.VerifiedTreeSHA) {
					return false
				}
				if !gitIsAncestor(ctx, tgt.Path, pr.BaseBranch, pr.Branch) {
					return false
				}
				if hasOrigin && pr.Status == PRStatusOpened && !gitOriginMatchesTrackedPR(ctx, tgt.Path, pr) {
					return false
				}
				checked[i] = true
				verifiedBranches[pr.Branch] = true
				matchingNonGatePRs++
				progressed = true
			}
			if !progressed {
				return false
			}
		}
		if matchingNonGatePRs < prev.PlanSteps {
			return false
		}
		if prev.Migrate != nil && prev.Migrate.StepsVerified > 0 && matchingNonGatePRs < prev.Migrate.StepsVerified {
			return false
		}
		if opts.InstallGate {
			gateKey := installGatePRKey(tgt.ID, wantPack)
			wantGateBranch := installGateBranchForPack(wantPack)
			prevGate, ok := ckpt.PRs[gateKey]
			if !ok || !trackedGateSatisfied(ctx, tgt.Path, tgt.BaseBranch, tgt.Policy, wantPack, wantGateBranch, headSHA, opts.OpenPRs, hasOrigin, prevGate) {
				return false
			}
		}
	}
	return true
}

func trackedGateSatisfied(
	ctx context.Context,
	repoRoot string,
	baseBranch string,
	policyName string,
	wantPack model.PackID,
	wantGateBranch string,
	headSHA string,
	openPRs bool,
	hasOrigin bool,
	prevGate TrackedPR,
) bool {
	if prevGate.Branch != wantGateBranch ||
		prevGate.BaseBranch != baseBranch ||
		!trackedPRMatchesContext(prevGate, policyName, wantPack, headSHA) ||
		prevGate.Status == PRStatusClosed ||
		(openPRs && prevGate.Status == PRStatusLocalBranch) ||
		prevGate.CommitSHA == "" {
		return false
	}
	if prevGate.Status == PRStatusMerged {
		gateBaseSHA := gitBranchCommitSHA(ctx, repoRoot, baseBranch)
		if gateBaseSHA == "" {
			gateBaseSHA = headSHA
		}
		return prevGate.CommitSHA == gateBaseSHA
	}
	if !gitBranchMatchesCommit(ctx, repoRoot, wantGateBranch, prevGate.CommitSHA, "") {
		return false
	}
	if !gitIsAncestor(ctx, repoRoot, baseBranch, wantGateBranch) {
		return false
	}
	if hasOrigin && prevGate.Status == PRStatusOpened && !gitOriginMatchesTrackedPR(ctx, repoRoot, prevGate) {
		return false
	}
	return true
}

func topologicalOrderSteps(steps []plan.Step) []plan.Step {
	if len(steps) <= 1 {
		return append([]plan.Step{}, steps...)
	}
	indexByID := make(map[string]int, len(steps))
	idByBranch := make(map[string]string, len(steps))
	for i, s := range steps {
		indexByID[s.ID] = i
		if s.Branch != "" {
			idByBranch[s.Branch] = s.ID
		}
	}
	deps := make([]map[int]bool, len(steps))
	for i, s := range steps {
		deps[i] = map[int]bool{}
		for _, depID := range s.DependsOn {
			if di, ok := indexByID[depID]; ok && di != i {
				deps[i][di] = true
			}
		}
		if parentID, ok := idByBranch[s.BaseBranch]; ok {
			if pi, ok := indexByID[parentID]; ok && pi != i {
				deps[i][pi] = true
			}
		}
	}
	placed := make([]bool, len(steps))
	out := make([]plan.Step, 0, len(steps))
	for len(out) < len(steps) {
		picked := -1
		for i := range steps {
			if placed[i] {
				continue
			}
			ready := true
			for di := range deps[i] {
				if !placed[di] {
					ready = false
					break
				}
			}
			if ready {
				picked = i
				break
			}
		}
		if picked < 0 {
			for i, s := range steps {
				if !placed[i] {
					placed[i] = true
					out = append(out, s)
				}
			}
			break
		}
		placed[picked] = true
		out = append(out, steps[picked])
	}
	return out
}

func evictDownstreamVerified(steps []plan.Step, verifiedIDs map[string]bool, changedStepID, changedBranch string) {
	if len(verifiedIDs) == 0 {
		return
	}
	evictedIDs := map[string]bool{changedStepID: true}
	evictedBranches := map[string]bool{}
	if changedBranch != "" {
		evictedBranches[changedBranch] = true
	}
	for {
		progressed := false
		for _, s := range steps {
			if evictedIDs[s.ID] {
				continue
			}
			dependsOnEvicted := s.BaseBranch != "" && evictedBranches[s.BaseBranch]
			if !dependsOnEvicted {
				for _, dep := range s.DependsOn {
					if evictedIDs[dep] {
						dependsOnEvicted = true
						break
					}
				}
			}
			if dependsOnEvicted {
				evictedIDs[s.ID] = true
				if s.Branch != "" {
					evictedBranches[s.Branch] = true
				}
				delete(verifiedIDs, s.ID)
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}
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
	emitter *migrate.EventEmitter,
	absStateDir string,
	ckpt *Checkpoint,
	tgt RepoTarget,
	pol policy.Policy,
	headSHA string,
	repoSteps []plan.Step,
	effMaxWave int,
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
		stepPlateauReason string
		failedStepIDs     = map[string]bool{}
		verifiedIDs       = map[string]bool{}
	)

	wantPack := pol.EffectivePack()
	wantGateBranch := installGateBranchForPack(wantPack)
	hasOrigin := opts.OpenPRs && !opts.DryRun && gitHasRemote(ctx, tgt.Path, "origin")
	orderedSteps := topologicalOrderSteps(repoSteps)
	planStepByBranch := make(map[string]string, len(orderedSteps))
	for _, s := range orderedSteps {
		if s.Branch != "" {
			planStepByBranch[s.Branch] = s.ID
		}
	}

	// Pre-populate already-verified steps ONLY on --resume by validating each TrackedPR
	// receipt in topological order (policy, pack, base HEAD SHA, prerequisites verified,
	// branch/base branch ancestry, non-closed status, --open-prs upgrade requirement,
	// and live git ref/tree match — plus origin parity when --open-prs is active on a
	// repo with an origin remote).
	if resumed && !opts.DryRun {
		for _, step := range orderedSteps {
			prereqsVerified := true
			for _, depID := range step.DependsOn {
				if !verifiedIDs[depID] {
					prereqsVerified = false
					break
				}
			}
			if prereqsVerified {
				if parentID, ok := planStepByBranch[step.BaseBranch]; ok && parentID != step.ID && !verifiedIDs[parentID] {
					prereqsVerified = false
				}
			}
			if !prereqsVerified {
				continue
			}
			key := PRKey(tgt.ID, step.ID)
			prevPR, ok := ckpt.PRs[key]
			if !ok {
				continue
			}
			if !trackedPRMatchesContext(prevPR, tgt.Policy, wantPack, headSHA) {
				continue
			}
			if prevPR.Branch != step.Branch || prevPR.BaseBranch != step.BaseBranch || prevPR.Status == PRStatusClosed {
				continue
			}
			if opts.OpenPRs && prevPR.Status == PRStatusLocalBranch {
				continue
			}
			if prevPR.CommitSHA == "" {
				continue
			}
			if !gitBranchMatchesCommit(ctx, tgt.Path, step.Branch, prevPR.CommitSHA, prevPR.VerifiedTreeSHA) {
				continue
			}
			if !gitIsAncestor(ctx, tgt.Path, step.BaseBranch, step.Branch) {
				continue
			}
			if hasOrigin && prevPR.Status == PRStatusOpened && !gitOriginMatchesTrackedPR(ctx, tgt.Path, prevPR) {
				continue
			}
			verifiedIDs[step.ID] = true
		}
	}

	gateKey := installGatePRKey(tgt.ID, wantPack)
	if !opts.InstallGate || opts.DryRun {
		gateHandled = true
	} else if resumed {
		if prevGate, ok := ckpt.PRs[gateKey]; ok &&
			trackedGateSatisfied(ctx, tgt.Path, tgt.BaseBranch, tgt.Policy, wantPack, wantGateBranch, headSHA, opts.OpenPRs, hasOrigin, prevGate) {
			gateHandled = true
		}
	}

	// Install the Latis PR downgrade gate as its own 1-PR budgeted action whenever this repo
	// has at least one in-wave step (including already-verified repos adding --install-gate on --resume).
	hasInWaveStep := false
	for _, step := range orderedSteps {
		if step.Wave <= effMaxWave {
			hasInWaveStep = true
			break
		}
	}
	if !gateHandled && hasInWaveStep {
		prevGate, gateExisted := ckpt.PRs[gateKey]
		gateAlreadyOpened := gateExisted && prevGate.Status == PRStatusOpened &&
			prevGate.Branch == wantGateBranch &&
			(prevGate.BaseBranch == "" || prevGate.BaseBranch == tgt.BaseBranch)
		if opts.OpenPRs && opts.Budget.MaxOpenPRs > 0 {
			if !gateAlreadyOpened && (ckpt.CountOpenedPRs() >= opts.Budget.MaxOpenPRs || ckpt.Usage.PRsOpened >= opts.Budget.MaxOpenPRs) {
				return nil, RepoBudgetDeferred, false, "", nil
			}
		}
		priorGateLocalSHA := gitBranchCommitSHA(ctx, tgt.Path, wantGateBranch)
		logFleetProgress(opts.Progress, "latis fleet: [%s] installing downgrade gate (%s, pack=%s)", tgt.ID, wantGateBranch, wantPack)
		gateRep, gateErr := migrate.Run(ctx, migrate.Options{
			RepoRoot:        tgt.Path,
			Policy:          pol,
			BaseBranch:      tgt.BaseBranch,
			OpenPRs:         opts.OpenPRs && !gateAlreadyOpened,
			InstallGate:     true,
			InstallGateOnly: true,
			Progress:        opts.Progress,
			Emitter:         emitter,
			Nested:          true,
			RunID:           opts.RunID,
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
			gateBranch = wantGateBranch
		}
		gateCommitSHA := gateRep.InstallGateCommitSHA
		gateBaseSHA := gitBranchCommitSHA(ctx, tgt.Path, tgt.BaseBranch)
		if gateBaseSHA == "" {
			gateBaseSHA = headSHA
		}
		gateSatisfiedOnBase := gateCommitSHA != "" && gateCommitSHA == gateBaseSHA
		gatePreservedOpened := gateExisted && prevGate.Status == PRStatusOpened && prevGate.Branch == gateBranch && (prevGate.BaseBranch == "" || prevGate.BaseBranch == tgt.BaseBranch)
		gateStatus := PRStatusLocalBranch
		gateOriginCommitSHA := ""
		switch {
		case gateSatisfiedOnBase:
			// Gate workflow is already present on tgt.BaseBranch (nothing committed):
			// never push tgt.BaseBranch onto gateBranch or keep an already-merged gate PR open.
			gateStatus = PRStatusMerged
		case strings.TrimSpace(gateRep.InstallGatePRURL) != "":
			gateStatus = PRStatusOpened
			gateOriginCommitSHA = gateCommitSHA
		case gatePreservedOpened:
			gateStatus = PRStatusOpened
			syncedSHA, syncedOriginSHA, syncErr := syncAlreadyOpenedBranchWithOrigin(ctx, tgt.Path, gateBranch, prevGate, priorGateLocalSHA, headSHA, gateCommitSHA, "", opts.OpenPRs)
			if syncErr != nil {
				partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
				return partialSum, RepoFailed, ranStep, "", fmt.Errorf("sync opened gate branch %s with origin: %w", gateBranch, syncErr)
			}
			gateCommitSHA = syncedSHA
			gateOriginCommitSHA = syncedOriginSHA
		}
		newlyOpened, upErr := ckpt.UpsertPR(TrackedPR{
			RepoID:          tgt.ID,
			RepoPath:        tgt.Path,
			Policy:          tgt.Policy,
			Pack:            wantPack,
			BaseCommitSHA:   headSHA,
			StepID:          installGateStepIDForPack(wantPack),
			Wave:            0,
			Branch:          gateBranch,
			BaseBranch:      tgt.BaseBranch,
			CommitSHA:       gateCommitSHA,
			OriginCommitSHA: gateOriginCommitSHA,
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

	for _, step := range orderedSteps {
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
		if !depBlocked {
			if parentID, ok := planStepByBranch[step.BaseBranch]; ok && parentID != step.ID && failedStepIDs[parentID] {
				depBlocked = true
			}
		}
		if depBlocked {
			failedStepIDs[step.ID] = true
			continue
		}

		// Check step budget strictly before invoking migrate.Run.
		if opts.Budget.MaxSteps > 0 && ckpt.Usage.StepsExecuted >= opts.Budget.MaxSteps {
			deferredAny = true
			break
		}

		stepKey := PRKey(tgt.ID, step.ID)
		prevStepPR, stepExisted := ckpt.PRs[stepKey]
		stepAlreadyOpened := stepExisted && prevStepPR.Status == PRStatusOpened &&
			prevStepPR.Branch == step.Branch &&
			(prevStepPR.BaseBranch == "" || prevStepPR.BaseBranch == step.BaseBranch)

		// Check cumulative and per-run open PR budgets strictly when --open-prs is active.
		if opts.OpenPRs && !opts.DryRun && opts.Budget.MaxOpenPRs > 0 {
			if !stepAlreadyOpened && (ckpt.CountOpenedPRs() >= opts.Budget.MaxOpenPRs || ckpt.Usage.PRsOpened >= opts.Budget.MaxOpenPRs) {
				deferredAny = true
				break
			}
		}

		priorStepLocalSHA := gitBranchCommitSHA(ctx, tgt.Path, step.Branch)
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
			OpenPRs:          opts.OpenPRs && !stepAlreadyOpened,
			InstallGate:      false,
			Agent:            opts.Agent,
			AgentCmd:         opts.AgentCmd,
			Model:            opts.Model,
			Challenger:       opts.Challenger,
			ChallengerCmd:    opts.ChallengerCmd,
			ChallengerModel:  opts.ChallengerModel,
			PromptFile:       opts.PromptFile,
			Progress:         opts.Progress,
			Emitter:          emitter,
			Nested:           true,
			RunID:            opts.RunID,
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
			switch sr.Status {
			case migrate.StatusVerified:
				key := PRKey(tgt.ID, sr.ID)
				prev, existed := ckpt.PRs[key]
				prevCommitSHA := ""
				if existed {
					prevCommitSHA = strings.TrimSpace(prev.CommitSHA)
				}
				alreadyOpened := existed && prev.Status == PRStatusOpened && prev.Branch == sr.Branch && (prev.BaseBranch == "" || prev.BaseBranch == sr.BaseBranch)
				prStatus := PRStatusLocalBranch
				originCommitSHA := ""
				if strings.TrimSpace(sr.PRURL) != "" {
					prStatus = PRStatusOpened
					originCommitSHA = sr.CommitSHA
				} else if alreadyOpened {
					prStatus = PRStatusOpened
					syncedSHA, syncedOriginSHA, syncErr := syncAlreadyOpenedBranchWithOrigin(ctx, tgt.Path, sr.Branch, prev, priorStepLocalSHA, headSHA, sr.CommitSHA, sr.VerifiedTreeSHA, opts.OpenPRs)
					if syncErr != nil {
						sr.Status = migrate.StatusFailed
						sr.Verified = false
						stepReports = append(stepReports, sr)
						partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
						return partialSum, RepoFailed, ranStep, "", fmt.Errorf("sync opened step branch %s with origin: %w", sr.Branch, syncErr)
					}
					sr.CommitSHA = syncedSHA
					originCommitSHA = syncedOriginSHA
				}
				stepReports = append(stepReports, sr)
				if prevCommitSHA == "" || sr.CommitSHA != prevCommitSHA {
					evictDownstreamVerified(orderedSteps, verifiedIDs, sr.ID, sr.Branch)
				}
				verifiedIDs[sr.ID] = true
				newlyOpened, upErr := ckpt.UpsertPR(TrackedPR{
					RepoID:          tgt.ID,
					RepoPath:        tgt.Path,
					Policy:          tgt.Policy,
					Pack:            wantPack,
					BaseCommitSHA:   headSHA,
					StepID:          sr.ID,
					Wave:            sr.Wave,
					Branch:          sr.Branch,
					BaseBranch:      sr.BaseBranch,
					CommitSHA:       sr.CommitSHA,
					OriginCommitSHA: originCommitSHA,
					VerifiedTreeSHA: sr.VerifiedTreeSHA,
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
				stepReports = append(stepReports, sr)
				sawPlateau = true
				failedStepIDs[sr.ID] = true
				if stepPlateauReason == "" {
					stepPlateauReason = stepReportFailureDetail(sr)
				}
			case migrate.StatusFailed:
				stepReports = append(stepReports, sr)
				sawFailed = true
				failedStepIDs[sr.ID] = true
				if stepFailureReason == "" {
					stepFailureReason = stepReportFailureDetail(sr)
				}
			case migrate.StatusSkipped:
				stepReports = append(stepReports, sr)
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
			default:
				stepReports = append(stepReports, sr)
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
		return sum, RepoPlateau, ranStep, stepPlateauReason, nil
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

func gitHeadSHA(ctx context.Context, repoRoot string) string {
	out, err := gitutil.Command(ctx, repoRoot, "rev-parse", "HEAD").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func gitHasRemote(ctx context.Context, repoRoot, remote string) bool {
	return gitutil.Command(ctx, repoRoot, "remote", "get-url", remote).Run() == nil
}

func gitLSRemoteBranch(ctx context.Context, repoRoot, remote, branch string) (string, bool, error) {
	if err := validateBranchName(branch); err != nil {
		return "", false, err
	}
	ref := "refs/heads/" + branch
	out, err := gitutil.Command(ctx, repoRoot, "ls-remote", "--heads", remote, ref).CombinedOutput()
	if err != nil {
		return "", false, fmt.Errorf("git ls-remote %s %s: %w (%s)", remote, ref, err, strings.TrimSpace(string(out)))
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == ref {
			return fields[0], true, nil
		}
	}
	return "", false, nil
}

func gitRemoteTrackingSHA(ctx context.Context, repoRoot, remote, branch string) string {
	if err := validateBranchName(branch); err != nil {
		return ""
	}
	out, err := gitutil.Command(ctx, repoRoot, "rev-parse", "--verify", "--quiet", "refs/remotes/"+remote+"/"+branch+"^{commit}").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func gitBranchCommitSHA(ctx context.Context, repoRoot, branch string) string {
	if err := validateBranchName(branch); err != nil {
		return ""
	}
	out, err := gitutil.Command(ctx, repoRoot, "rev-parse", "--verify", "--quiet", "refs/heads/"+branch+"^{commit}").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func gitIsAncestor(ctx context.Context, repoRoot, ancestorBranch, descendantBranch string) bool {
	if err := validateBranchName(ancestorBranch); err != nil {
		return false
	}
	if err := validateBranchName(descendantBranch); err != nil {
		return false
	}
	return gitutil.Command(ctx, repoRoot, "merge-base", "--is-ancestor", "refs/heads/"+ancestorBranch, "refs/heads/"+descendantBranch).Run() == nil
}

func gitOriginBranchMatchesCommit(ctx context.Context, repoRoot, branch, wantCommitSHA string) bool {
	if strings.TrimSpace(wantCommitSHA) == "" {
		return false
	}
	originSHA, exists, err := gitLSRemoteBranch(ctx, repoRoot, "origin", branch)
	return err == nil && exists && originSHA == strings.TrimSpace(wantCommitSHA)
}

func gitOriginMatchesTrackedPR(ctx context.Context, repoRoot string, pr TrackedPR) bool {
	if pr.OriginCommitSHA != "" && strings.TrimSpace(pr.OriginCommitSHA) != strings.TrimSpace(pr.CommitSHA) {
		return false
	}
	return gitOriginBranchMatchesCommit(ctx, repoRoot, pr.Branch, pr.CommitSHA)
}

func gitCommitTreeSHA(ctx context.Context, repoRoot, commitSHA string) string {
	commitSHA = strings.TrimSpace(commitSHA)
	if commitSHA == "" {
		return ""
	}
	out, err := gitutil.Command(ctx, repoRoot, "rev-parse", "--verify", "--quiet", commitSHA+"^{tree}").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func gitCommitSingleParent(ctx context.Context, repoRoot, commitSHA string) string {
	commitSHA = strings.TrimSpace(commitSHA)
	if commitSHA == "" {
		return ""
	}
	out, err := gitutil.Command(ctx, repoRoot, "rev-list", "--parents", "-n", "1", commitSHA).Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(strings.TrimSpace(string(out)))
	if len(fields) != 2 || fields[0] != commitSHA {
		return ""
	}
	return fields[1]
}

func gitCompareAndSwapBranchRef(ctx context.Context, repoRoot, branch, wantSHA, oldSHA string) error {
	if err := validateBranchName(branch); err != nil {
		return err
	}
	out, err := gitutil.Command(ctx, repoRoot, "update-ref", "refs/heads/"+branch, wantSHA, oldSHA).CombinedOutput()
	if err != nil {
		return fmt.Errorf("restore local branch %s to %s: %w (%s)", branch, gitutil.ShortSHA(wantSHA), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// gitCurrentBranch returns the checked-out local branch name and true, or ("", false) on detached HEAD.
func gitCurrentBranch(ctx context.Context, repoRoot string) (string, bool) {
	out, err := gitutil.Command(ctx, repoRoot, "symbolic-ref", "-q", "HEAD").Output()
	if err != nil {
		return "", false
	}
	ref := strings.TrimSpace(string(out))
	const headsPrefix = "refs/heads/"
	if !strings.HasPrefix(ref, headsPrefix) {
		return "", false
	}
	branch := strings.TrimPrefix(ref, headsPrefix)
	if branch == "" {
		return "", false
	}
	return branch, true
}

func gitCompareAndDeleteBranchRef(ctx context.Context, repoRoot, branch, oldSHA string) error {
	if err := validateBranchName(branch); err != nil {
		return err
	}
	// Never delete a branch that primary checkout HEAD currently points at.
	if curBranch, isSym := gitCurrentBranch(ctx, repoRoot); isSym && curBranch == branch {
		return fmt.Errorf("refuse to delete currently checked-out branch %s", branch)
	}
	out, err := gitutil.Command(ctx, repoRoot, "update-ref", "-d", "refs/heads/"+branch, oldSHA).CombinedOutput()
	if err != nil {
		return fmt.Errorf("delete local branch %s at %s: %w (%s)", branch, gitutil.ShortSHA(oldSHA), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func gitPushForceWithLease(ctx context.Context, repoRoot, remote, branch, expectedOriginSHA, newCommitSHA string) error {
	if err := validateBranchName(branch); err != nil {
		return err
	}
	expectedOriginSHA = strings.TrimSpace(expectedOriginSHA)
	if expectedOriginSHA == "" {
		return errors.New("expected origin commit SHA is required for force-with-lease push")
	}
	newCommitSHA = strings.TrimSpace(newCommitSHA)
	if newCommitSHA == "" {
		return errors.New("commit SHA is required for push")
	}
	leaseArg := fmt.Sprintf("--force-with-lease=refs/heads/%s:%s", branch, expectedOriginSHA)
	refspec := fmt.Sprintf("%s:refs/heads/%s", newCommitSHA, branch)
	out, err := gitutil.Command(ctx, repoRoot, "push", "-u", leaseArg, remote, refspec).CombinedOutput()
	if err != nil {
		return fmt.Errorf("push updated branch %s to %s with lease: %w (%s)", branch, remote, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func canFastRestoreCommit(
	ctx context.Context,
	repoRoot string,
	candidateCommitSHA string,
	prevPR TrackedPR,
	newBaseCommitSHA string,
	newCommitSHA string,
	newTreeSHA string,
) bool {
	candidateCommitSHA = strings.TrimSpace(candidateCommitSHA)
	if candidateCommitSHA == "" || newCommitSHA == "" || candidateCommitSHA == newCommitSHA {
		return false
	}
	if prevPR.BaseCommitSHA != "" && prevPR.BaseCommitSHA != newBaseCommitSHA {
		return false
	}
	if strings.TrimSpace(newTreeSHA) == "" {
		return false
	}
	if candidateCommitSHA == strings.TrimSpace(prevPR.CommitSHA) &&
		prevPR.VerifiedTreeSHA != "" && prevPR.VerifiedTreeSHA != newTreeSHA {
		return false
	}
	if gitCommitTreeSHA(ctx, repoRoot, candidateCommitSHA) != newTreeSHA {
		return false
	}
	prevParent := gitCommitSingleParent(ctx, repoRoot, candidateCommitSHA)
	newParent := gitCommitSingleParent(ctx, repoRoot, newCommitSHA)
	return prevParent != "" && prevParent == newParent
}

// syncAlreadyOpenedBranchWithOrigin keeps a re-verified local branch synchronized with origin
// when a PR for branch is already open (e.g. during cross-pack or legacy-checkpoint --resume).
// The force-with-lease expectation is anchored strictly to prevPR.OriginCommitSHA (falling back
// to prevPR.CommitSHA only for legacy checkpoints lacking OriginCommitSHA), failing closed on
// missing recorded origin SHA, deleted remote branches, remote drift, or remote-tracking mismatch,
// and CAS-restoring the local branch to priorLocalSHA (or CAS-deleting it when previously absent)
// on any sync error.
func syncAlreadyOpenedBranchWithOrigin(
	ctx context.Context,
	repoRoot string,
	branch string,
	prevPR TrackedPR,
	priorLocalSHA string,
	newBaseCommitSHA string,
	newCommitSHA string,
	newTreeSHA string,
	openPRs bool,
) (syncedSHA, syncedOriginSHA string, err error) {
	if err = validateBranchName(branch); err != nil {
		return "", "", err
	}
	newCommitSHA = strings.TrimSpace(newCommitSHA)
	if newCommitSHA == "" {
		return "", "", fmt.Errorf("cannot sync already-opened branch %s: empty commit SHA", branch)
	}
	priorLocalSHA = strings.TrimSpace(priorLocalSHA)
	defer func() {
		if err == nil {
			return
		}
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if priorLocalSHA != "" {
			if priorLocalSHA != newCommitSHA {
				_ = gitCompareAndSwapBranchRef(restoreCtx, repoRoot, branch, priorLocalSHA, newCommitSHA)
			}
			return
		}
		_ = gitCompareAndDeleteBranchRef(restoreCtx, repoRoot, branch, newCommitSHA)
	}()
	newTreeSHA = strings.TrimSpace(newTreeSHA)
	if newTreeSHA == "" {
		newTreeSHA = gitCommitTreeSHA(ctx, repoRoot, newCommitSHA)
	}

	hasOrigin := gitHasRemote(ctx, repoRoot, "origin")
	if !openPRs || !hasOrigin {
		// Purely local fast-restore when re-verification produced a byte-identical tree
		// on the exact same parent commit, avoiding needless commit-SHA drift.
		prevCommitSHA := strings.TrimSpace(prevPR.CommitSHA)
		if canFastRestoreCommit(ctx, repoRoot, prevCommitSHA, prevPR, newBaseCommitSHA, newCommitSHA, newTreeSHA) {
			if casErr := gitCompareAndSwapBranchRef(ctx, repoRoot, branch, prevCommitSHA, newCommitSHA); casErr == nil {
				return prevCommitSHA, "", nil
			}
		}
		return newCommitSHA, "", nil
	}

	expectedLeaseSHA := strings.TrimSpace(prevPR.OriginCommitSHA)
	if expectedLeaseSHA == "" {
		expectedLeaseSHA = strings.TrimSpace(prevPR.CommitSHA)
	}
	if expectedLeaseSHA == "" {
		return "", "", fmt.Errorf("refusing to push already-opened branch %q to origin without a recorded origin commit SHA (lease unavailable)", branch)
	}

	originSHA, exists, lsErr := gitLSRemoteBranch(ctx, repoRoot, "origin", branch)
	if lsErr != nil {
		return "", "", fmt.Errorf("inspect origin/%s before updating opened PR: %w", branch, lsErr)
	}
	if !exists {
		return "", "", fmt.Errorf("refusing to resurrect deleted remote branch %q on origin", branch)
	}
	if originSHA != expectedLeaseSHA {
		return "", "", fmt.Errorf("refusing to update origin/%s: lease mismatch (origin at %s, expected recorded origin commit %s)", branch, gitutil.ShortSHA(originSHA), gitutil.ShortSHA(expectedLeaseSHA))
	}
	if trackingSHA := gitRemoteTrackingSHA(ctx, repoRoot, "origin", branch); trackingSHA != "" && trackingSHA != expectedLeaseSHA {
		return "", "", fmt.Errorf("refusing to update origin/%s: local remote-tracking ref at %s does not match expected recorded origin commit %s (lease mismatch)", branch, gitutil.ShortSHA(trackingSHA), gitutil.ShortSHA(expectedLeaseSHA))
	}

	if originSHA == newCommitSHA {
		return newCommitSHA, newCommitSHA, nil
	}

	if canFastRestoreCommit(ctx, repoRoot, expectedLeaseSHA, prevPR, newBaseCommitSHA, newCommitSHA, newTreeSHA) {
		if casErr := gitCompareAndSwapBranchRef(ctx, repoRoot, branch, expectedLeaseSHA, newCommitSHA); casErr != nil {
			return "", "", casErr
		}
		if !gitBranchMatchesCommit(ctx, repoRoot, branch, expectedLeaseSHA, newTreeSHA) {
			return "", "", fmt.Errorf("restored branch %s did not match expected commit %s", branch, gitutil.ShortSHA(expectedLeaseSHA))
		}
		return expectedLeaseSHA, expectedLeaseSHA, nil
	}

	if pushErr := gitPushForceWithLease(ctx, repoRoot, "origin", branch, expectedLeaseSHA, newCommitSHA); pushErr != nil {
		return "", "", pushErr
	}
	return newCommitSHA, newCommitSHA, nil
}

func compactReason(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func lastAttemptFailureDetail(attempts []migrate.AttemptTrace) string {
	for i := len(attempts) - 1; i >= 0; i-- {
		att := attempts[i]
		if att.Passed {
			continue
		}
		if summary := compactReason(att.FailureSummary); summary != "" {
			return summary
		}
		for _, chk := range att.Checks {
			if chk.Passed {
				continue
			}
			if errMsg := compactReason(chk.Error); errMsg != "" {
				return fmt.Sprintf("%s: %s", chk.Name, errMsg)
			}
			if outMsg := compactReason(chk.Output); outMsg != "" {
				return fmt.Sprintf("%s: %s", chk.Name, outMsg)
			}
		}
		if agentErr := compactReason(att.AgentError); agentErr != "" {
			return agentErr
		}
	}
	return ""
}

func stepReportFailureDetail(sr migrate.StepReport) string {
	attemptDetail := lastAttemptFailureDetail(sr.Attempts)
	switch sr.Status {
	case migrate.StatusPlateau:
		reason := compactReason(sr.PlateauReason)
		switch {
		case reason != "" && attemptDetail != "":
			return fmt.Sprintf("step %s plateaued: %s (%s)", sr.ID, reason, attemptDetail)
		case reason != "":
			return fmt.Sprintf("step %s plateaued: %s", sr.ID, reason)
		case attemptDetail != "":
			return fmt.Sprintf("step %s plateaued: %s", sr.ID, attemptDetail)
		default:
			return fmt.Sprintf("step %s plateaued without verification", sr.ID)
		}
	case migrate.StatusFailed:
		if attemptDetail != "" {
			return fmt.Sprintf("step %s failed: %s", sr.ID, attemptDetail)
		}
		return fmt.Sprintf("step %s failed without verification", sr.ID)
	default:
		return ""
	}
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
