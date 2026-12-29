package fleet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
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
	// pendingPRListLimit bounds `gh pr list --state all` during pending PR reconciliation;
	// hitting the limit without a match fails closed because truncation prevents confirming absence.
	pendingPRListLimit      = 100
	installGateStepID       = "install-gate"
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

func installGateStepIDForPack(pack model.PackID) string {
	switch effectivePack(pack) {
	case model.PackPQC:
		return installGateStepID
	case model.PackHardening, model.PackAgentSec, model.PackSupplyChain, model.PackAll:
		return installGateStepID + ":" + string(effectivePack(pack))
	default:
		return installGateStepID
	}
}

func installGatePRKey(repoID string, pack model.PackID) string {
	return PRKey(repoID, installGateStepIDForPack(pack))
}

func installGateBranchForPack(pack model.PackID) string {
	switch effectivePack(pack) {
	case model.PackPQC:
		return "pqc/install-gate"
	case model.PackHardening:
		return "harden/install-gate"
	case model.PackAgentSec:
		return "agent-sec/install-gate"
	case model.PackSupplyChain:
		return "supply-chain/install-gate"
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
			"scope":           "fleet",
			"status":          status,
			"elapsed_ms":      float64(time.Since(start).Microseconds()) / 1000.0,
			"stream_complete": true,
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
	if opts.Concurrency < 0 || opts.Concurrency > MaxConcurrency {
		return nil, fmt.Errorf("invalid --concurrency %d (valid: 1..%d)", opts.Concurrency, MaxConcurrency)
	}
	concurrency := opts.Concurrency
	if concurrency == 0 {
		concurrency = 1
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
	releaseRunLock, lockErr := acquireStateDirRunLock(ctx, absStateDir)
	if lockErr != nil {
		return nil, lockErr
	}
	defer releaseRunLock()

	// Validate runner & challenger configuration up front before mutating checkpoints or repositories.
	var resolvedChallenger migrate.AgentRunner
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
	if opts.Migrate {
		if !opts.DryRun {
			if _, rErr := migrate.ResolveRunner(probeOpts); rErr != nil {
				return nil, rErr
			}
			var cErr error
			resolvedChallenger, cErr = migrate.ResolveChallengerRunner(probeOpts)
			if cErr != nil {
				return nil, cErr
			}
		} else if c, cErr := migrate.ResolveChallengerRunner(probeOpts); cErr == nil {
			resolvedChallenger = c
		}
	}
	challengerKey := computeChallengerKey(resolvedChallenger, probeOpts, opts.Migrate)

	version := strings.TrimSpace(opts.Version)
	if version == "" {
		version = "0.1.0-dev"
	}
	toolID := toolIdentity(version)

	// Always load any existing checkpoint in stateDir so centralized PR tracking and
	// cumulative --max-open-prs bounds survive default (non-resume) runs.
	// Fail closed if an existing checkpoint cannot be parsed or fails invariant checks.
	var (
		ckpt          *Checkpoint
		lastDiskUsage BudgetUsage
		priorRepos    = map[string]RepoCheckpoint{}
		resumed       bool
	)
	releaseInitLock, initLockErr := acquireStateDirLock(ctx, absStateDir)
	if initLockErr != nil {
		return nil, initLockErr
	}
	loaded, loadErr := LoadCheckpoint(absStateDir)
	if loadErr == nil {
		// Holding stateDirRunLockRelPath proves no other fleet.Run process is alive,
		// so reap stale fleet-internal worker leases immediately before resuming or validating budgets.
		if reapedInternal := loaded.reapInternalLeases(nowFn()); len(reapedInternal) > 0 {
			if saveErr := loaded.Save(absStateDir); saveErr != nil {
				releaseInitLock()
				return nil, saveErr
			}
		}
	}
	releaseInitLock()
	if loadErr == nil {
		lastDiskUsage = loaded.Usage
		for id, rc := range loaded.Repos {
			priorRepos[id] = rc
		}
		if opts.Resume {
			ckpt = loaded
			ckpt.FleetName = fleetName
			ckpt.Policy = defaultPolicyName
			ckpt.StateDir = absStateDir
			ckpt.Budget = opts.Budget
			// Reset per-run budget usage counters; cumulative opened PRs are tracked via ckpt.CountOpenedPRs()
			// and cumulative standalone lease PRs via ckpt.StandalonePRsOpened.
			ckpt.Usage = BudgetUsage{}
			ckpt.ReapExpiredLeases(nowFn())
			resumed = true
		} else {
			ckpt = NewCheckpoint(fleetName, defaultPolicyName, absStateDir, opts.Budget, nowFn())
			if loaded.CreatedAt != "" {
				ckpt.CreatedAt = loaded.CreatedAt
			}
			for key, pr := range loaded.PRs {
				ckpt.PRs[key] = pr
			}
			// Preserve unresolved pending-rollout records before the first Stage 1 save so
			// --fail-fast, cancellation, crashes, or --tags subsets never drop sibling rollout obligations.
			for id, rc := range loaded.Repos {
				if rc.hasPendingRollout() {
					ckpt.Repos[id] = rc
				}
			}
			// Preserve monotonic fencing counter, cumulative standalone PRs, and unexpired active leases
			// across non-resume runs so fencing tokens are never reissued, live workers cannot be
			// double-claimed, and standalone PR reservations remain bounded.
			ckpt.StandalonePRsOpened = loaded.StandalonePRsOpened
			ckpt.NextFencingToken = loaded.NextFencingToken
			for key, lease := range loaded.Leases {
				ckpt.Leases[key] = lease
			}
			ckpt.ReapExpiredLeases(nowFn())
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
	if err := validateBudgetAgainstReservations(ckpt, nowFn().UTC()); err != nil {
		return nil, err
	}
	ckpt.Pack = effectivePack(defaultPack)
	ckpt.MigrateEnabled = opts.Migrate
	ckpt.DryRun = opts.DryRun
	tx := &fleetCheckpointTx{
		absStateDir:   absStateDir,
		ckpt:          ckpt,
		lastDiskUsage: lastDiskUsage,
		nowFn:         nowFn,
	}

	// Reconcile previously opened, closed (potentially reopened), and pending-create PRs
	// against live GitHub PR state before calculating available --max-open-prs budget or trusting receipts.
	if opts.OpenPRs && !opts.DryRun {
		if recErr := reconcileRemotePRStates(ctx, absStateDir, ckpt, targets, nowFn, tx); recErr != nil {
			return nil, recErr
		}
	}

	// Reject colliding repo IDs targeting a different repository path while an existing PR
	// for that repo ID is still opened. When --open-prs is active, also reject switching
	// repo base branch while PRs remain open (validated against each opened PR's root base,
	// not the latest local-only repo checkpoint base).
	for _, tgt := range targets {
		prByBranch := make(map[string]TrackedPR)
		for _, other := range ckpt.PRs {
			if other.RepoID == tgt.ID && other.Branch != "" {
				prByBranch[other.Branch] = other
			}
		}
		for _, pr := range ckpt.PRs {
			if pr.RepoID != tgt.ID || pr.Status != PRStatusOpened {
				continue
			}
			if pr.RepoPath != "" && pr.RepoPath != tgt.Path {
				return nil, fmt.Errorf("repo id %q (%s) conflicts with already-opened PR %q tracked for different repo path %q; assign distinct repo IDs in a manifest or use a separate --state-dir", tgt.ID, tgt.Path, pr.Key, pr.RepoPath)
			}
			if opts.Migrate && opts.OpenPRs && !opts.DryRun {
				rootBase := pr.BaseBranch
				for steps := 0; steps < len(prByBranch) && rootBase != ""; steps++ {
					parent, ok := prByBranch[rootBase]
					if !ok || parent.BaseBranch == "" || parent.BaseBranch == rootBase {
						break
					}
					rootBase = parent.BaseBranch
				}
				if rootBase != "" && rootBase != tgt.BaseBranch {
					return nil, fmt.Errorf("repo %q has already-opened PR %q targeting base %q (cannot switch --base to %q while PRs remain open under --open-prs; close/merge open PRs or use a separate --state-dir)", tgt.ID, pr.Key, rootBase, tgt.BaseBranch)
				}
			}
		}
	}

	activeIDs := make(map[string]bool, len(targets))
	for _, tgt := range targets {
		activeIDs[tgt.ID] = true
	}
	// When no tag subset filter is active, prune repositories removed from the fleet definition
	// so stale CBOMs and historical failures never pollute estate rollups or HasFailures().
	if len(opts.Tags) == 0 {
		for id := range ckpt.Repos {
			if !activeIDs[id] {
				delete(ckpt.Repos, id)
			}
		}
	}

	// Stage 1: Factual tier (scan + CBOM/SARIF + probe --discover / optional live probe + plan).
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
		wt := inspectRepoWorktree(ctx, tgt.Path, tgt.BaseBranch, nowFn())
		headSHA := wt.HeadSHA
		curKey := buildRepoResumeKey(tgt, pol, wt, toolID, challengerKey, opts)

		if resumed && canSkipRepoForRun(ctx, ckpt, tgt, curKey, absStateDir, opts) {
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
		priorSamePack := effectivePack(priorRC.Pack) == effectivePack(tgt.Pack)
		priorMatchedMigration := hadPrior && priorSamePack && priorRC.ResumeKey != nil && priorRC.ResumeKey.MatchesMigrationInputs(curKey)
		priorMatchedContext := resumed && priorMatchedMigration
		priorStalled := resumed && priorMatchedMigration &&
			(priorRC.StalledHeadSHA == headSHA || priorRC.Status == RepoPlateau || priorRC.Status == RepoFailed)

		logFleetProgress(opts.Progress, "latis fleet: [%s] scanning %s (policy=%s pack=%s)", tgt.ID, tgt.Path, tgt.Policy, pol.Pack)
		keyCopy := curKey
		rc := RepoCheckpoint{
			RepoID:     tgt.ID,
			RepoPath:   tgt.Path,
			BaseBranch: tgt.BaseBranch,
			Policy:     tgt.Policy,
			Pack:       pol.Pack,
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
			preservePriorRolloutMetadata(&rc, priorRC, hadPrior, priorSamePack)
			rc.Error = fmt.Sprintf("scan failed: %v", scanErr)
			rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
			if saveErr := tx.withLock(ctx, func(c *Checkpoint) error {
				c.Repos[tgt.ID] = rc
				c.UpdatedAt = rc.UpdatedAt
				return nil
			}); saveErr != nil {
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
			preservePriorRolloutMetadata(&rc, priorRC, hadPrior, priorSamePack)
			rc.Error = fmt.Sprintf("render CBOM: %v", cbomErr)
			rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
			if saveErr := tx.withLock(ctx, func(c *Checkpoint) error {
				c.Repos[tgt.ID] = rc
				c.UpdatedAt = rc.UpdatedAt
				return nil
			}); saveErr != nil {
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
			CBOMSHA256:     sha256HexBytes(cbomBytes),
			SARIFPath:      sarifRel,
			SARIFSHA256:    sha256HexBytes(sarifBytes),
		}

		var liveFindings []model.Finding
		if opts.DiscoverEndpoints {
			discovered, discErr := (probe.DiscoverOptions{Pack: pol.EffectivePack()}).Discover(tgt.Path)
			if discErr != nil {
				rc.Status = RepoFailed
				rc.StalledHeadSHA = headSHA
				preservePriorRolloutMetadata(&rc, priorRC, hadPrior, priorSamePack)
				rc.Error = fmt.Sprintf("endpoint discovery failed: %v", discErr)
				rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
				if saveErr := tx.withLock(ctx, func(c *Checkpoint) error {
					c.Repos[tgt.ID] = rc
					c.UpdatedAt = rc.UpdatedAt
					return nil
				}); saveErr != nil {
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
			if opts.ProbeLive {
				// Union persisted TargetSpecs with newly discovered targets BEFORE probing so
				// removing an endpoint from working-tree config cannot silently skip re-probing it.
				targetBySpec := make(map[string]probe.Target, len(discovered))
				if hadPrior && priorSamePack && priorRC.Probe != nil {
					var parseErr error
					for _, spec := range priorRC.Probe.TargetSpecs {
						t, tErr := probe.ParseTarget(spec)
						if tErr != nil {
							parseErr = tErr
							break
						}
						targetBySpec[t.String()] = t
					}
					if parseErr != nil {
						rc.Status = RepoFailed
						rc.StalledHeadSHA = headSHA
						rc.Probe = priorRC.Probe
						rc.RolloutPending = priorRC.hasPendingRollout()
						rc.RolloutVerification = priorRC.RolloutVerification
						rc.LivePlanSteps = priorRC.LivePlanSteps
						rc.AwaitingRolloutSteps = slices.Clone(priorRC.AwaitingRolloutSteps)
						rc.RuntimeVerifiedSteps = slices.Clone(priorRC.RuntimeVerifiedSteps)
						rc.Error = fmt.Sprintf("invalid recorded probe target spec: %v", parseErr)
						rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
						ckpt.Repos[tgt.ID] = rc
						ckpt.UpdatedAt = rc.UpdatedAt
						if saveErr := tx.withLock(ctx, func(c *Checkpoint) error {
							c.Repos[tgt.ID] = rc
							c.UpdatedAt = rc.UpdatedAt
							return nil
						}); saveErr != nil {
							return nil, saveErr
						}
						works = append(works, repoWork{target: tgt, pol: pol, headSHA: headSHA, hasError: true})
						stage1Failed = true
						if opts.FailFast {
							break
						}
						continue
					}
				}
				for _, d := range discovered {
					targetBySpec[d.Target.String()] = d.Target
				}
				if len(targetBySpec) > 0 {
					targetSpecs := make([]string, 0, len(targetBySpec))
					for spec := range targetBySpec {
						targetSpecs = append(targetSpecs, spec)
					}
					sort.Strings(targetSpecs)
					probeTargets := make([]probe.Target, 0, len(targetSpecs))
					for _, spec := range targetSpecs {
						probeTargets = append(probeTargets, targetBySpec[spec])
					}
					observedAt := nowFn().UTC()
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
						preservePriorRolloutMetadata(&rc, priorRC, hadPrior, priorSamePack)
						rc.Error = fmt.Sprintf("live probe failed: %v", pErr)
						rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
						if saveErr := tx.withLock(ctx, func(c *Checkpoint) error {
							c.Repos[tgt.ID] = rc
							c.UpdatedAt = rc.UpdatedAt
							return nil
						}); saveErr != nil {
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
					ps.ObservedAt = observedAt.Format(time.RFC3339Nano)
					ps.ObservationMaxAgeSeconds = int64(DefaultObservationMaxAge / time.Second)
					ps.Stale = false
					ps.InsecureSkipVerify = opts.ProbeInsecure
					ps.Vantage = string(opts.ProbeVantage.Effective())
					ps.TargetSpecs = targetSpecs
					if pRep.Scan != nil {
						ps.ActiveFindings = len(pRep.Scan.ActiveFindings)
						ruleSet := make(map[string]bool)
						liveFindings = make([]model.Finding, 0, len(pRep.Scan.ActiveFindings))
						for _, f := range pRep.Scan.ActiveFindings {
							if f.RuleID == policy.RuleHardeningExposureDrift {
								ps.DriftFindings++
							}
							if f.RuleID != "" {
								ruleSet[string(f.RuleID)] = true
							}
							cf := f
							cf.EvidenceSource = model.EvidenceWire
							liveFindings = append(liveFindings, cf)
						}
						if len(ruleSet) > 0 {
							ps.FindingRules = make([]string, 0, len(ruleSet))
							for r := range ruleSet {
								ps.FindingRules = append(ps.FindingRules, r)
							}
							sort.Strings(ps.FindingRules)
						}
						liveCBOMRel, liveCBOMSHA, liveSARIFRel, liveSARIFSHA, artErr := writeLiveArtifactPair(absStateDir, tgt.ID, pRep, pol, version)
						if artErr != nil {
							return nil, artErr
						}
						ps.CBOMPath = liveCBOMRel
						ps.CBOMSHA256 = liveCBOMSHA
						ps.SARIFPath = liveSARIFRel
						ps.SARIFSHA256 = liveSARIFSHA
					}
				}
			}
			rc.Probe = ps
		}

		// Merge wire-evidenced live findings into a shallow copy of scanRes solely for planning
		// so static scan CBOM/SARIF outputs and rc.Scan stay unpolluted.
		planScan := scanRes
		if len(liveFindings) > 0 {
			merged := *scanRes
			merged.ActiveFindings = make([]model.Finding, 0, len(scanRes.ActiveFindings)+len(liveFindings))
			merged.ActiveFindings = append(merged.ActiveFindings, scanRes.ActiveFindings...)
			merged.ActiveFindings = append(merged.ActiveFindings, liveFindings...)
			planScan = &merged
		}
		remPlan := plan.Build(planScan, tgt.BaseBranch)
		repoSteps := executableRepoSteps(remPlan.Steps, tgt.Targets)
		liveSteps := liveInfraSteps(remPlan.Steps)
		preservePriorRollout := !opts.ProbeLive && hadPrior && priorSamePack && priorRC.hasPendingRollout()
		if preservePriorRollout {
			preservePriorRolloutMetadata(&rc, priorRC, hadPrior, priorSamePack)
			rc.LivePlanSteps = max(rc.LivePlanSteps, len(liveSteps))
			if len(liveSteps) > 0 {
				mergedAwait := make(map[string]bool, len(rc.AwaitingRolloutSteps)+len(liveSteps))
				for _, sid := range rc.AwaitingRolloutSteps {
					mergedAwait[sid] = true
				}
				for _, s := range liveSteps {
					mergedAwait[s.ID] = true
				}
				awaitIDs := make([]string, 0, len(mergedAwait))
				for sid := range mergedAwait {
					awaitIDs = append(awaitIDs, sid)
				}
				sort.Strings(awaitIDs)
				rc.AwaitingRolloutSteps = awaitIDs
			}
		}
		unreachableRollout := opts.ProbeLive && rc.Probe != nil && rc.Probe.TargetsProbed > 0 &&
			(rc.Probe.Unreachable > 0 || rc.Probe.Reachable < rc.Probe.TargetsProbed)
		rolloutPending := len(liveSteps) > 0 || unreachableRollout || preservePriorRollout
		rc.RolloutPending = rolloutPending
		waveCounts := map[int]int{}
		planBranches := make(map[string]string, len(repoSteps))
		for _, s := range repoSteps {
			waveCounts[s.Wave]++
			planBranches[s.ID] = s.Branch
		}
		rc.PlanSteps = len(repoSteps)
		if !preservePriorRollout {
			rc.LivePlanSteps = len(liveSteps)
		}
		if len(liveSteps) > 0 && !preservePriorRollout {
			awaitIDs := make([]string, 0, len(liveSteps))
			for _, s := range liveSteps {
				awaitIDs = append(awaitIDs, s.ID)
			}
			rc.AwaitingRolloutSteps = awaitIDs
			rc.RuntimeVerifiedSteps = nil
			rc.RolloutVerification = nil
		} else if unreachableRollout {
			rc.RuntimeVerifiedSteps = nil
			rc.RolloutVerification = nil
		}
		if len(planBranches) > 0 {
			rc.PlanStepBranches = planBranches
		}
		if len(waveCounts) > 0 {
			rc.WaveCounts = waveCounts
		}
		switch {
		case !opts.Migrate || len(repoSteps) == 0:
			if rolloutPending {
				rc.Status = RepoAwaitingRollout
				switch {
				case unreachableRollout && len(liveSteps) == 0:
					rc.Error = fmt.Sprintf("%d of %d live endpoint(s) unreachable", rc.Probe.Unreachable, rc.Probe.TargetsProbed)
				case preservePriorRollout:
					rc.Error = priorRC.Error
				default:
					rc.Error = ""
				}
			} else {
				rc.Status = RepoCompleted
				rc.Error = ""
			}
			rc.StalledHeadSHA = ""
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
			switch priorRC.Status {
			case RepoBudgetDeferred, RepoPending:
				rc.Status = priorRC.Status
			default:
				rc.Status = RepoPending
			}
			if rolloutPending {
				switch {
				case unreachableRollout && len(liveSteps) == 0:
					rc.Error = fmt.Sprintf("%d of %d live endpoint(s) unreachable", rc.Probe.Unreachable, rc.Probe.TargetsProbed)
				case preservePriorRollout:
					rc.Error = priorRC.Error
				default:
					rc.Error = ""
				}
			}
			rc.Migrate = priorRC.Migrate
		default:
			rc.Status = RepoPending
			if rolloutPending {
				switch {
				case unreachableRollout && len(liveSteps) == 0:
					rc.Error = fmt.Sprintf("%d of %d live endpoint(s) unreachable", rc.Probe.Unreachable, rc.Probe.TargetsProbed)
				case preservePriorRollout:
					rc.Error = priorRC.Error
				default:
					rc.Error = ""
				}
			}
		}
		rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
		if saveErr := tx.withLock(ctx, func(c *Checkpoint) error {
			c.Repos[tgt.ID] = rc
			c.UpdatedAt = rc.UpdatedAt
			return nil
		}); saveErr != nil {
			return nil, saveErr
		}

		works = append(works, repoWork{
			target:         tgt,
			pol:            pol,
			headSHA:        headSHA,
			migKey:         curKey.MigrationInputs(),
			scanRes:        scanRes,
			remPlan:        remPlan,
			repoSteps:      repoSteps,
			liveSteps:      liveSteps,
			rolloutPending: rolloutPending,
			priorStalled:   priorStalled,
		})
	}

	// Stage 2: Build estate CycloneDX CBOM rollup + DuckDB SQL outside the short checkpoint lock,
	// then reload and publish the rollup metadata atomically under lock.
	rollupArt, rollupErr := buildAndWriteEstateRollupArtifacts(absStateDir, ckpt, activeIDs)
	if rollupErr != nil {
		return nil, rollupErr
	}
	if err := tx.withLock(ctx, func(c *Checkpoint) error {
		c.Rollup = rollupArt
		c.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
		return nil
	}); err != nil {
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

		useWorktree := concurrency > 1 && !opts.DryRun
		if concErr := runConcurrentMigrations(ctx, opts, emitter, tx, candidates, priorRepos, resumed, concurrency, useWorktree, nowFn); concErr != nil {
			return nil, concErr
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
// base branch, pack, verified remediation branches, --open-prs upgrade, and --install-gate)
// over Checkpoint.CanSkipRepo.
func canSkipRepoForRun(ctx context.Context, ckpt *Checkpoint, tgt RepoTarget, curKey RepoResumeKey, absStateDir string, opts Options) bool {
	// Live network reachability and exposure drift cannot be proven from any cached past run.
	if opts.ProbeLive {
		return false
	}
	if !ckpt.CanSkipRepo(tgt.ID, absStateDir, curKey, opts.Migrate) {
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
		if len(prev.PlanStepBranches) != prev.PlanSteps {
			return false
		}
		hasOrigin := opts.OpenPRs && gitHasOriginRemote(ctx, tgt.Path)
		curMigKey := curKey.MigrationInputs()
		matchingPRs := make([]TrackedPR, 0, len(prev.PlanStepBranches))
		for stepID, wantBranch := range prev.PlanStepBranches {
			pr, ok := ckpt.PRs[PRKey(tgt.ID, stepID)]
			if !ok || !trackedBranchVerified(ctx, tgt.Path, pr, wantBranch, opts.OpenPRs, true) {
				return false
			}
			if strings.TrimSpace(pr.StepScopeDigest) == "" {
				return false
			}
			if !trackedPRMatchesContext(pr, tgt.Policy, wantPack, curKey.HeadSHA) {
				return false
			}
			if !trackedPRMatchesInputs(ctx, tgt.Path, pr, pr.BaseBranch, curMigKey) {
				return false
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
				if !gitIsBranchAncestor(ctx, tgt.Path, pr.BaseBranch, pr.Branch) {
					return false
				}
				if pr.Status == PRStatusOpened {
					if hasOrigin {
						if !gitOriginMatchesTrackedPR(ctx, tgt.Path, pr) {
							return false
						}
					} else if opts.OpenPRs && (strings.TrimSpace(pr.OriginRemoteURL) != "" || strings.TrimSpace(pr.OriginCommitSHA) != "") {
						return false
					}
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
			if !ok ||
				!trackedGateSatisfied(ctx, tgt.Path, tgt.BaseBranch, tgt.Policy, wantPack, wantGateBranch, opts.GateReleaseVersion, curKey.HeadSHA, opts.OpenPRs, hasOrigin, prevGate) ||
				!trackedPRMatchesInputs(ctx, tgt.Path, prevGate, tgt.BaseBranch, curMigKey) {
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
	if pr.Status == PRStatusClosed || pr.Status == PRStatusMerged {
		return false
	}
	if requireOpened && (pr.Status == PRStatusLocalBranch || strings.TrimSpace(pr.PendingUpdateSHA) != "") {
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
	if requireOpened {
		if gitHasOriginRemote(ctx, repoRoot) {
			if !gitOriginMatchesTrackedPR(ctx, repoRoot, pr) {
				return false
			}
		} else if strings.TrimSpace(pr.OriginRemoteURL) != "" || strings.TrimSpace(pr.OriginCommitSHA) != "" {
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
	if baseSHA == "" || !gitIsCommitAncestor(ctx, repoRoot, baseSHA, pr.CommitSHA) {
		return false
	}
	return true
}

func normalizeGateReleaseVersion(raw string) string {
	return strings.TrimPrefix(strings.TrimSpace(raw), "v")
}

func trackedGateSatisfied(
	ctx context.Context,
	repoRoot string,
	baseBranch string,
	policyName string,
	wantPack model.PackID,
	wantGateBranch string,
	wantGateReleaseVersion string,
	headSHA string,
	openPRs bool,
	hasOrigin bool,
	prevGate TrackedPR,
) bool {
	if (prevGate.RepoPath != "" && prevGate.RepoPath != repoRoot) ||
		prevGate.Branch != wantGateBranch ||
		prevGate.BaseBranch != baseBranch ||
		normalizeGateReleaseVersion(prevGate.GateReleaseVersion) != normalizeGateReleaseVersion(wantGateReleaseVersion) ||
		!trackedPRMatchesContext(prevGate, policyName, wantPack, headSHA) ||
		prevGate.Status == PRStatusClosed ||
		(openPRs && (prevGate.Status == PRStatusLocalBranch || strings.TrimSpace(prevGate.PendingUpdateSHA) != "")) ||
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
	if !gitIsBranchAncestor(ctx, repoRoot, baseBranch, wantGateBranch) {
		return false
	}
	if prevGate.Status == PRStatusOpened {
		if hasOrigin {
			if !gitOriginMatchesTrackedPR(ctx, repoRoot, prevGate) {
				return false
			}
		} else if openPRs && (strings.TrimSpace(prevGate.OriginRemoteURL) != "" || strings.TrimSpace(prevGate.OriginCommitSHA) != "") {
			return false
		}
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

func liveInfraSteps(steps []plan.Step) []plan.Step {
	var out []plan.Step
	for _, s := range steps {
		if s.Scope == plan.ScopeLiveInfra {
			out = append(out, s)
		}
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
		case migrate.StatusAwaitingRollout, migrate.StatusRuntimeVerified:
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
		sum.ReportSHA256 = sha256HexBytes(reportPayload)
	}
	return sum, nil
}

type remotePRView struct {
	URL               string `json:"url"`
	State             string `json:"state"`
	BaseRefName       string `json:"baseRefName"`
	HeadRefName       string `json:"headRefName"`
	HeadRefOid        string `json:"headRefOid"`
	IsCrossRepository bool   `json:"isCrossRepository"`
}

func preservePriorRolloutMetadata(rc *RepoCheckpoint, priorRC RepoCheckpoint, hadPrior, priorSamePack bool) {
	if !hadPrior || !priorSamePack || !priorRC.hasPendingRollout() {
		return
	}
	rc.RolloutPending = true
	if priorRC.Probe != nil {
		copiedProbe := *priorRC.Probe
		copiedProbe.FindingRules = slices.Clone(priorRC.Probe.FindingRules)
		copiedProbe.TargetSpecs = slices.Clone(priorRC.Probe.TargetSpecs)
		if rc.Probe != nil && rc.Probe.EndpointsDiscovered > copiedProbe.EndpointsDiscovered {
			copiedProbe.EndpointsDiscovered = rc.Probe.EndpointsDiscovered
		}
		rc.Probe = &copiedProbe
	}
	rc.LivePlanSteps = max(rc.LivePlanSteps, priorRC.LivePlanSteps)
	if len(priorRC.AwaitingRolloutSteps) > 0 {
		mergedAwait := make(map[string]bool, len(rc.AwaitingRolloutSteps)+len(priorRC.AwaitingRolloutSteps))
		for _, sid := range rc.AwaitingRolloutSteps {
			mergedAwait[sid] = true
		}
		for _, sid := range priorRC.AwaitingRolloutSteps {
			mergedAwait[sid] = true
		}
		awaitIDs := make([]string, 0, len(mergedAwait))
		for sid := range mergedAwait {
			awaitIDs = append(awaitIDs, sid)
		}
		sort.Strings(awaitIDs)
		rc.AwaitingRolloutSteps = awaitIDs
	}
	rc.RuntimeVerifiedSteps = nil
	rc.RolloutVerification = nil
}

func reconcileRemotePRStates(
	ctx context.Context,
	absStateDir string,
	ckpt *Checkpoint,
	targets []RepoTarget,
	nowFn func() time.Time,
	tx *fleetCheckpointTx,
) error {
	if ckpt == nil || len(ckpt.PRs) == 0 {
		return nil
	}
	targetPathByID := make(map[string]string, len(targets))
	for _, tgt := range targets {
		targetPathByID[tgt.ID] = tgt.Path
	}
	keys := make([]string, 0, len(ckpt.PRs))
	for k, pr := range ckpt.PRs {
		if pr.Status == PRStatusOpened ||
			(pr.Status == PRStatusClosed && strings.TrimSpace(pr.PRURL) != "") ||
			len(pr.HistoricalPRs) > 0 ||
			strings.TrimSpace(pr.PendingCreateSHA) != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return nil
	}
	changed := false
	for _, key := range keys {
		pr := ckpt.PRs[key]
		workDir := strings.TrimSpace(pr.RepoPath)
		if workDir == "" {
			workDir = targetPathByID[pr.RepoID]
		}
		if workDir != "" {
			if info, statErr := os.Stat(workDir); statErr != nil || !info.IsDir() {
				workDir = absStateDir
			}
		} else {
			workDir = absStateDir
		}

		// Reconcile pending PR creations where git push succeeded or gh pr create was attempted
		// before process interruption or response loss. Verify canonical worktree root and sanitized
		// origin URL (never falling back to absStateDir or a parent git repo) and query across all
		// PR states without filtering by base so retargeted open PRs and closed-before-reconciliation
		// PRs are both captured accurately.
		if pendingSHA := strings.TrimSpace(pr.PendingCreateSHA); pendingSHA != "" {
			pendingRepoDir := strings.TrimSpace(pr.RepoPath)
			if pendingRepoDir == "" {
				pendingRepoDir = targetPathByID[pr.RepoID]
			}
			gotOriginURL, idErr := verifyPendingCheckoutIdentity(ctx, pendingRepoDir, pr.OriginRemoteURL, pr.OriginCommitSHA)
			if idErr != nil {
				return fmt.Errorf("reconcile pending PR %s: %w", key, idErr)
			}
			remoteList, listErr := queryRemotePRsForBranch(ctx, pendingRepoDir, gotOriginURL, pr.Branch)
			if listErr != nil {
				return fmt.Errorf("reconcile pending PR creation for %s (%s -> %s): %w", key, pr.Branch, pr.BaseBranch, listErr)
			}
			var matchedOpen *remotePRView
			var matchedTerminal *remotePRView
			var ambiguousTerminal *remotePRView
			var reopenedPrior *remotePRView
			trackedURL := strings.TrimSpace(pr.PRURL)
			priorClosedURL := strings.TrimSpace(pr.PriorClosedPRURL)
			priorClosedBase := strings.TrimSpace(pr.PriorClosedBaseBranch)
			priorTrackedClosedURL := ""
			priorTrackedClosedBase := ""
			if pr.Status == PRStatusClosed && trackedURL != "" {
				priorTrackedClosedURL = trackedURL
				priorTrackedClosedBase = strings.TrimSpace(pr.BaseBranch)
			}
			trackedNum := pr.LastRemotePRNum
			if n, ok := parsePRNumber(trackedURL); ok && n > trackedNum {
				trackedNum = n
			}
			hasTrackedNum := trackedNum > 0
			for i := range remoteList {
				cand := &remoteList[i]
				if cand.IsCrossRepository || cand.HeadRefName != pr.Branch {
					continue
				}
				if cand.State == "OPEN" {
					// If this is a known prior closed/historical PR (including same-base closed pr.PRURL)
					// reopened while a replacement was pending, verify its base branch and record it so
					// we fail closed if a replacement PR also exists, or restore it cleanly on absence.
					if matchedPrior, baseMismatch, wantPriorBase := matchTrackedPriorPR(
						cand.URL, cand.BaseRefName,
						priorClosedURL, priorClosedBase,
						priorTrackedClosedURL, priorTrackedClosedBase,
						pr.HistoricalPRs,
					); matchedPrior {
						if baseMismatch {
							return fmt.Errorf("reconcile pending PR %s: prior PR %s for %s was reopened targeting base %q (expected %q; PR retargeted on GitHub)",
								key, cand.URL, pr.Branch, cand.BaseRefName, wantPriorBase)
						}
						if reopenedPrior != nil {
							return fmt.Errorf("reconcile pending PR %s: multiple prior PRs (%s and %s) were reopened on GitHub; resolve conflicting PRs before retrying",
								key, reopenedPrior.URL, cand.URL)
						}
						reopenedPrior = cand
						continue
					}
					if pr.BaseBranch != "" && cand.BaseRefName != pr.BaseBranch {
						return fmt.Errorf("reconcile pending PR %s: remote open PR %s for %s targets base %q (expected %q; PR retargeted on GitHub)",
							key, cand.URL, pr.Branch, cand.BaseRefName, pr.BaseBranch)
					}
					if strings.TrimSpace(cand.HeadRefOid) == pendingSHA {
						if matchedOpen != nil {
							return fmt.Errorf("reconcile pending PR %s: multiple remote open PRs (%s and %s) match %s -> %s at commit %s",
								key, matchedOpen.URL, cand.URL, pr.Branch, pr.BaseBranch, gitutil.ShortSHA(pendingSHA))
						}
						matchedOpen = cand
						continue
					}
					return fmt.Errorf("reconcile pending PR %s: remote already has open PR %s for %s -> %s at commit %s (expected pushed commit %s)",
						key, cand.URL, pr.Branch, pr.BaseBranch, gitutil.ShortSHA(cand.HeadRefOid), gitutil.ShortSHA(pendingSHA))
				}
				if cand.State == "MERGED" || cand.State == "CLOSED" {
					candNum, hasCandNum := parsePRNumber(cand.URL)
					isKnownHistorical := cand.URL == trackedURL ||
						cand.URL == priorClosedURL ||
						hasHistoricalPRURL(pr.HistoricalPRs, cand.URL) ||
						(hasTrackedNum && hasCandNum && candNum <= trackedNum)
					if isKnownHistorical {
						continue
					}
					if strings.TrimSpace(cand.HeadRefOid) == pendingSHA {
						if pr.BaseBranch != "" && cand.BaseRefName != pr.BaseBranch {
							return fmt.Errorf("reconcile pending PR %s: remote %s PR %s for %s targets base %q (expected %q; PR retargeted on GitHub before %s)",
								key, cand.State, cand.URL, pr.Branch, cand.BaseRefName, pr.BaseBranch, strings.ToLower(cand.State))
						}
						// Prefer MERGED over CLOSED; if multiple closed PRs share the exact SHA,
						// prefer the newest URL not already tracked as an older receipt.
						if matchedTerminal == nil ||
							(matchedTerminal.State != "MERGED" && cand.State == "MERGED") ||
							(cand.State == matchedTerminal.State && cand.URL != trackedURL) {
							matchedTerminal = cand
						}
						continue
					}
					// Any newer unrecognized same-repo, same-head terminal PR (regardless of base,
					// in case it was updated AND retargeted before closing) makes absence ambiguous.
					if ambiguousTerminal == nil {
						ambiguousTerminal = cand
					}
				}
			}
			if reopenedPrior != nil && (matchedOpen != nil || matchedTerminal != nil) {
				repl := matchedOpen
				if repl == nil {
					repl = matchedTerminal
				}
				return fmt.Errorf("reconcile pending PR %s: prior PR %s (%s) was reopened while replacement PR %s (%s, state=%s) also exists; resolve conflicting PRs on GitHub before retrying",
					key, reopenedPrior.URL, reopenedPrior.BaseRefName, repl.URL, repl.BaseRefName, repl.State)
			}
			if matchedOpen != nil && matchedTerminal != nil {
				return fmt.Errorf("reconcile pending PR %s: conflicting remote PRs (%s OPEN and %s %s) both match %s -> %s at commit %s; resolve conflicting PRs on GitHub before retrying",
					key, matchedOpen.URL, matchedTerminal.URL, matchedTerminal.State, pr.Branch, pr.BaseBranch, gitutil.ShortSHA(pendingSHA))
			}
			if matchedOpen != nil {
				if strings.TrimSpace(matchedOpen.URL) == "" {
					return fmt.Errorf("reconcile pending PR %s: matched open PR missing URL", key)
				}
				newURL := strings.TrimSpace(matchedOpen.URL)
				var extraHist []HistoricalPR
				if trackedURL != "" && trackedURL != newURL {
					extraHist = append(extraHist, HistoricalPR{URL: trackedURL, BaseBranch: strings.TrimSpace(pr.BaseBranch)})
				}
				if priorClosedURL != "" && priorClosedURL != newURL {
					extraHist = append(extraHist, HistoricalPR{URL: priorClosedURL, BaseBranch: priorClosedBase})
				}
				pr.HistoricalPRs = mergeHistoricalPRs(pr.HistoricalPRs, extraHist, newURL)
				pr.Status = PRStatusOpened
				pr.PRURL = newURL
				if n, ok := parsePRNumber(pr.PRURL); ok && n > pr.LastRemotePRNum {
					pr.LastRemotePRNum = n
				}
				pr.CommitSHA = pendingSHA
				if gotOriginURL != "" {
					pr.OriginCommitSHA = pendingSHA
					pr.OriginRemoteURL = gotOriginURL
				}
				pr.PendingCreateSHA = ""
				pr.PriorClosedPRURL = ""
				pr.PriorClosedBaseBranch = ""
				pr.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
				ckpt.PRs[key] = pr
				changed = true
				continue
			}
			if matchedTerminal != nil {
				if strings.TrimSpace(matchedTerminal.URL) == "" {
					return fmt.Errorf("reconcile pending PR %s: matched %s PR missing URL", key, matchedTerminal.State)
				}
				newURL := strings.TrimSpace(matchedTerminal.URL)
				var extraHist []HistoricalPR
				if trackedURL != "" && trackedURL != newURL {
					extraHist = append(extraHist, HistoricalPR{URL: trackedURL, BaseBranch: strings.TrimSpace(pr.BaseBranch)})
				}
				if priorClosedURL != "" && priorClosedURL != newURL {
					extraHist = append(extraHist, HistoricalPR{URL: priorClosedURL, BaseBranch: priorClosedBase})
				}
				pr.HistoricalPRs = mergeHistoricalPRs(pr.HistoricalPRs, extraHist, newURL)
				if matchedTerminal.State == "MERGED" {
					pr.Status = PRStatusMerged
				} else {
					pr.Status = PRStatusClosed
				}
				pr.PRURL = newURL
				if n, ok := parsePRNumber(pr.PRURL); ok && n > pr.LastRemotePRNum {
					pr.LastRemotePRNum = n
				}
				pr.CommitSHA = pendingSHA
				if gotOriginURL != "" {
					pr.OriginCommitSHA = pendingSHA
					pr.OriginRemoteURL = gotOriginURL
				}
				pr.PendingCreateSHA = ""
				pr.PriorClosedPRURL = ""
				pr.PriorClosedBaseBranch = ""
				pr.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
				ckpt.PRs[key] = pr
				changed = true
				continue
			}
			if ambiguousTerminal != nil {
				return fmt.Errorf("reconcile pending PR %s: found %s PR %s for %s -> %s at commit %s (expected pushed commit %s); cannot safely confirm absence or clear pending reservation",
					key, ambiguousTerminal.State, ambiguousTerminal.URL, pr.Branch, pr.BaseBranch, gitutil.ShortSHA(ambiguousTerminal.HeadRefOid), gitutil.ShortSHA(pendingSHA))
			}
			if len(remoteList) >= pendingPRListLimit {
				return fmt.Errorf("reconcile pending PR %s: gh pr list returned %d PRs (limit %d); cannot safely confirm absence of pending PR creation",
					key, len(remoteList), pendingPRListLimit)
			}
			// Reconcile actual remote branch state before clearing PendingCreateSHA so an interrupted
			// push-before-gh-create recovers its exact OriginCommitSHA lease on the next retry.
			if gotOriginURL != "" {
				originSHA, exists, lsErr := gitLSRemoteOriginBranch(ctx, pendingRepoDir, pr.Branch)
				if lsErr != nil {
					return fmt.Errorf("reconcile pending PR %s: inspect origin/%s before clearing pending reservation: %w", key, pr.Branch, lsErr)
				}
				if exists && originSHA == pendingSHA {
					prevLease := strings.TrimSpace(pr.OriginCommitSHA)
					if prevLease == "" {
						prevLease = strings.TrimSpace(pr.CommitSHA)
					}
					if prevLease != "" && prevLease != pendingSHA {
						if casErr := gitCompareAndSwapRemoteTrackingRef(ctx, pendingRepoDir, "origin", pr.Branch, pendingSHA, prevLease); casErr != nil {
							return fmt.Errorf("reconcile pending PR %s: advance stale tracking ref: %w", key, casErr)
						}
					}
					pr.OriginCommitSHA = pendingSHA
				}
			}
			// Confirmed no PR in any state was created for pendingSHA on GitHub: release the pending
			// budget reservation while keeping OriginCommitSHA so retry can lease-update safely.
			// If this failed attempt was a cross-base replacement for a prior closed PR, restore the
			// prior closed PR URL & base so subsequent reopens on GitHub remain tracked!
			pr.PendingCreateSHA = ""
			if priorURL := strings.TrimSpace(pr.PriorClosedPRURL); priorURL != "" {
				pr.Status = PRStatusClosed
				pr.PRURL = priorURL
				if priorBase := strings.TrimSpace(pr.PriorClosedBaseBranch); priorBase != "" {
					pr.BaseBranch = priorBase
				}
				pr.PriorClosedPRURL = ""
				pr.PriorClosedBaseBranch = ""
			}
			pr.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
			pr.HistoricalPRs = mergeHistoricalPRs(pr.HistoricalPRs, nil, pr.PRURL)
			ckpt.PRs[key] = pr
			changed = true
			if (pr.Status != PRStatusClosed || strings.TrimSpace(pr.PRURL) == "") && len(pr.HistoricalPRs) == 0 {
				continue
			}
		}

		prURL := strings.TrimSpace(pr.PRURL)
		if pr.Status == PRStatusOpened && prURL == "" {
			return fmt.Errorf("reconcile opened PR %q: missing pr_url", key)
		}
		if prURL != "" {
			view, viewErr := queryRemotePRView(ctx, workDir, prURL)
			if viewErr != nil {
				return fmt.Errorf("reconcile remote PR state for %s (%s): %w", key, prURL, viewErr)
			}
			switch view.State {
			case "OPEN":
				if pr.BaseBranch != "" && view.BaseRefName != pr.BaseBranch {
					return fmt.Errorf("reconcile remote PR %s (%s): remote base branch %q does not match tracked base branch %q (PR retargeted on GitHub)", key, prURL, view.BaseRefName, pr.BaseBranch)
				}
				if pr.Branch != "" && view.HeadRefName != pr.Branch {
					return fmt.Errorf("reconcile remote PR %s (%s): remote head branch %q does not match tracked head branch %q", key, prURL, view.HeadRefName, pr.Branch)
				}
				if pr.Status != PRStatusOpened {
					pr.Status = PRStatusOpened
					pr.PendingCreateSHA = ""
					pr.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
					ckpt.PRs[key] = pr
					changed = true
				}
				if strings.TrimSpace(pr.PendingUpdateSHA) != "" {
					if recErr := reconcilePendingUpdateLease(ctx, key, &pr, targetPathByID, nowFn); recErr != nil {
						return recErr
					}
					ckpt.PRs[key] = pr
					changed = true
				}
			case "MERGED":
				if strings.TrimSpace(pr.PendingUpdateSHA) != "" {
					if recErr := reconcilePendingUpdateLease(ctx, key, &pr, targetPathByID, nowFn); recErr != nil {
						return recErr
					}
					pr.Status = PRStatusMerged
					ckpt.PRs[key] = pr
					changed = true
				} else if pr.Status != PRStatusMerged {
					pr.Status = PRStatusMerged
					pr.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
					ckpt.PRs[key] = pr
					changed = true
				}
			case "CLOSED":
				if strings.TrimSpace(pr.PendingUpdateSHA) != "" {
					if recErr := reconcilePendingUpdateLease(ctx, key, &pr, targetPathByID, nowFn); recErr != nil {
						return recErr
					}
					pr.Status = PRStatusClosed
					ckpt.PRs[key] = pr
					changed = true
				} else if pr.Status != PRStatusClosed {
					pr.Status = PRStatusClosed
					pr.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
					ckpt.PRs[key] = pr
					changed = true
				}
			default:
				return fmt.Errorf("reconcile remote PR state for %s (%s): unexpected state %q", key, prURL, view.State)
			}
		}

		// Reconcile historical replaced PRs so reopening an older PR after closing or merging
		// its replacement still consumes --max-open-prs capacity (or fails closed on conflict).
		if len(pr.HistoricalPRs) > 0 {
			var reopenedHist *HistoricalPR
			var reopenedView remotePRView
			var mergedHist *HistoricalPR
			for i := range pr.HistoricalPRs {
				hist := pr.HistoricalPRs[i]
				hURL := strings.TrimSpace(hist.URL)
				if hURL == "" || hURL == strings.TrimSpace(pr.PRURL) {
					continue
				}
				hView, hErr := queryRemotePRView(ctx, workDir, hURL)
				if hErr != nil {
					return fmt.Errorf("reconcile historical PR state for %s (%s): %w", key, hURL, hErr)
				}
				if hView.State == "MERGED" {
					if mergedHist == nil {
						hCopy := hist
						mergedHist = &hCopy
					}
					continue
				}
				if hView.State != "OPEN" {
					continue
				}
				if hist.BaseBranch != "" && hView.BaseRefName != hist.BaseBranch {
					return fmt.Errorf("reconcile historical PR %s (%s): remote base branch %q does not match tracked base branch %q (PR retargeted on GitHub)", key, hURL, hView.BaseRefName, hist.BaseBranch)
				}
				if pr.Branch != "" && hView.HeadRefName != pr.Branch {
					return fmt.Errorf("reconcile historical PR %s (%s): remote head branch %q does not match tracked head branch %q", key, hURL, hView.HeadRefName, pr.Branch)
				}
				if pr.Status == PRStatusOpened {
					return fmt.Errorf("reconcile historical PR %s: prior PR %s (%s) was reopened while current PR %s (%s) is still OPEN on GitHub; resolve conflicting PRs before retrying",
						key, hURL, hView.BaseRefName, pr.PRURL, pr.BaseBranch)
				}
				if pr.Status == PRStatusMerged {
					return fmt.Errorf("reconcile historical PR %s: prior PR %s (%s) was reopened after replacement PR %s (%s) was MERGED on GitHub; resolve conflicting PRs before retrying",
						key, hURL, hView.BaseRefName, pr.PRURL, pr.BaseBranch)
				}
				if reopenedHist != nil {
					return fmt.Errorf("reconcile historical PR %s: multiple prior PRs (%s and %s) were reopened on GitHub; resolve conflicting PRs before retrying",
						key, reopenedHist.URL, hURL)
				}
				hCopy := hist
				reopenedHist = &hCopy
				reopenedView = hView
			}
			if reopenedHist != nil && mergedHist != nil {
				return fmt.Errorf("reconcile historical PR %s: prior PR %s (%s) was reopened after replacement PR %s (%s) was MERGED on GitHub; resolve conflicting PRs before retrying",
					key, reopenedHist.URL, reopenedView.BaseRefName, mergedHist.URL, mergedHist.BaseBranch)
			}
			if reopenedHist != nil {
				var extraHist []HistoricalPR
				if oldURL := strings.TrimSpace(pr.PRURL); oldURL != "" && oldURL != reopenedHist.URL {
					extraHist = append(extraHist, HistoricalPR{
						URL:        oldURL,
						BaseBranch: strings.TrimSpace(pr.BaseBranch),
					})
				}
				pr.HistoricalPRs = mergeHistoricalPRs(pr.HistoricalPRs, extraHist, reopenedHist.URL)
				pr.PRURL = reopenedHist.URL
				if reopenedHist.BaseBranch != "" {
					pr.BaseBranch = reopenedHist.BaseBranch
				} else if reopenedView.BaseRefName != "" {
					pr.BaseBranch = reopenedView.BaseRefName
				}
				if n, ok := parsePRNumber(pr.PRURL); ok && n > pr.LastRemotePRNum {
					pr.LastRemotePRNum = n
				}
				pr.Status = PRStatusOpened
				pr.PendingCreateSHA = ""
				pr.VerifiedTreeSHA = ""
				pr.StepScopeDigest = ""
				pr.VerifiedInputs = nil
				pr.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
				ckpt.PRs[key] = pr
				changed = true
			}
		}
	}
	if changed {
		if tx != nil {
			if saveErr := tx.withLock(ctx, func(c *Checkpoint) error {
				c.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
				return nil
			}); saveErr != nil {
				return saveErr
			}
		} else {
			ckpt.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
			if saveErr := ckpt.Save(absStateDir); saveErr != nil {
				return saveErr
			}
		}
	}
	return nil
}

func queryRemotePRView(ctx context.Context, workDir, prURL string) (remotePRView, error) {
	cmd := exec.CommandContext(ctx, "gh", "pr", "view", prURL, "--json", "state,baseRefName,headRefName")
	cmd.Dir = workDir
	cmd.Env = gitutil.CleanGHEnv(os.Environ())
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errDetail := strings.TrimSpace(stderr.String())
		if errDetail == "" {
			errDetail = strings.TrimSpace(stdout.String())
		}
		return remotePRView{}, fmt.Errorf("gh pr view failed: %w (%s)", err, errDetail)
	}
	out := bytes.TrimSpace(stdout.Bytes())
	var payload remotePRView
	if unmarshalErr := json.Unmarshal(out, &payload); unmarshalErr != nil {
		return remotePRView{}, fmt.Errorf("parse gh pr view JSON: %w (%s)", unmarshalErr, string(out))
	}
	payload.State = strings.ToUpper(strings.TrimSpace(payload.State))
	payload.BaseRefName = strings.TrimSpace(payload.BaseRefName)
	payload.HeadRefName = strings.TrimSpace(payload.HeadRefName)
	if payload.State == "" {
		return remotePRView{}, fmt.Errorf("empty PR state from gh pr view (%s)", string(out))
	}
	return payload, nil
}

func queryRemotePRsForBranch(ctx context.Context, workDir, originURL, headBranch string) ([]remotePRView, error) {
	args := []string{"pr", "list"}
	if repoSpec := gitutil.GHRepoSpecifier(originURL); repoSpec != "" {
		args = append(args, "--repo", repoSpec)
	}
	args = append(args,
		"--head", headBranch,
		"--state", "all",
		"--limit", strconv.Itoa(pendingPRListLimit),
		"--json", "url,state,headRefName,baseRefName,headRefOid,isCrossRepository",
	)
	cmd := exec.CommandContext(ctx, "gh", args...)
	cmd.Dir = workDir
	cmd.Env = gitutil.CleanGHEnv(os.Environ())
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errDetail := strings.TrimSpace(stderr.String())
		if errDetail == "" {
			errDetail = strings.TrimSpace(stdout.String())
		}
		return nil, fmt.Errorf("gh pr list failed: %w (%s)", err, errDetail)
	}
	out := bytes.TrimSpace(stdout.Bytes())
	var items []remotePRView
	if unmarshalErr := json.Unmarshal(out, &items); unmarshalErr != nil {
		return nil, fmt.Errorf("parse gh pr list JSON: %w (%s)", unmarshalErr, string(out))
	}
	for i := range items {
		items[i].State = strings.ToUpper(strings.TrimSpace(items[i].State))
		items[i].BaseRefName = strings.TrimSpace(items[i].BaseRefName)
		items[i].HeadRefName = strings.TrimSpace(items[i].HeadRefName)
		items[i].HeadRefOid = strings.TrimSpace(items[i].HeadRefOid)
		items[i].URL = strings.TrimSpace(items[i].URL)
	}
	return items, nil
}

func computeStepScopeDigest(step plan.Step, scanRes *model.ScanResult) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "id=%s\x00wave=%d\x00branch=%s\x00base=%s\x00", step.ID, step.Wave, step.Branch, step.BaseBranch)
	deps := append([]string(nil), step.DependsOn...)
	sort.Strings(deps)
	for _, d := range deps {
		_, _ = io.WriteString(h, "dep="+d+"\x00")
	}
	files := make([]string, 0, len(step.Files))
	fileSet := make(map[string]bool, len(step.Files))
	for _, f := range step.Files {
		norm := strings.TrimPrefix(filepath.ToSlash(f), "./")
		files = append(files, norm)
		fileSet[norm] = true
	}
	sort.Strings(files)
	for _, f := range files {
		_, _ = io.WriteString(h, "file="+f+"\x00")
	}
	rules := make([]string, 0, len(step.Rules))
	ruleSet := make(map[model.RuleID]bool, len(step.Rules))
	for _, r := range step.Rules {
		rules = append(rules, string(r))
		ruleSet[r] = true
	}
	sort.Strings(rules)
	for _, r := range rules {
		_, _ = io.WriteString(h, "rule="+r+"\x00")
	}
	var findingKeys []string
	sourceFindings := step.Findings
	if len(sourceFindings) == 0 && scanRes != nil {
		sourceFindings = scanRes.ActiveFindings
	}
	for _, f := range sourceFindings {
		normFile := strings.TrimPrefix(filepath.ToSlash(f.File), "./")
		if len(fileSet) > 0 && !fileSet[normFile] {
			continue
		}
		if len(ruleSet) > 0 && !ruleSet[f.RuleID] {
			continue
		}
		findingKeys = append(findingKeys, fmt.Sprintf("%s\x1f%d\x1f%s\x1f%s\x1f%s", normFile, f.Line, f.RuleID, f.Severity, f.Fingerprint))
	}
	sort.Strings(findingKeys)
	for _, fk := range findingKeys {
		_, _ = io.WriteString(h, "finding="+fk+"\x00")
	}
	return hex.EncodeToString(h.Sum(nil))
}

func stepFilesMatchCommittedBase(ctx context.Context, repoRoot, baseBranch string, stepFiles []string) error {
	if len(stepFiles) == 0 {
		return nil
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return fmt.Errorf("open repo root %s: %w", repoRoot, err)
	}
	defer func() { _ = root.Close() }()

	files := append([]string(nil), stepFiles...)
	sort.Strings(files)
	for _, raw := range files {
		cleanRel, relErr := validateArtifactRelPath(strings.TrimPrefix(filepath.ToSlash(raw), "./"))
		if relErr != nil {
			return fmt.Errorf("invalid step target path %q: %w", raw, relErr)
		}
		lstatInfo, statErr := root.Lstat(cleanRel)
		if statErr != nil || !lstatInfo.Mode().IsRegular() {
			return fmt.Errorf("step target file %q is missing or not a regular file in working tree", cleanRel)
		}
		f, openErr := root.Open(cleanRel)
		if openErr != nil {
			return fmt.Errorf("read working tree file %q: %w", cleanRel, openErr)
		}
		wtBytes, readErr := io.ReadAll(io.LimitReader(f, maxRepoContentFileBytes+1))
		_ = f.Close()
		if readErr != nil || int64(len(wtBytes)) > maxRepoContentFileBytes {
			return fmt.Errorf("read working tree file %q failed or exceeded limit", cleanRel)
		}
		baseBlobOID := gitRevParse(ctx, repoRoot, baseBranch+":"+cleanRel)
		if baseBlobOID == "" {
			return fmt.Errorf("step target file %q is not committed on base branch %s (commit or stash working-tree changes before --migrate)", cleanRel, baseBranch)
		}
		// Hash the confined working-tree bytes using Git's own clean filters/core.autocrlf
		// rules so clean CRLF checkouts match their committed LF blob OID identically.
		hashCmd := gitutil.Command(ctx, repoRoot, "hash-object", "--stdin", "--path", cleanRel)
		hashCmd.Stdin = bytes.NewReader(wtBytes)
		wtBlobOut, hashErr := hashCmd.Output()
		if hashErr != nil {
			return fmt.Errorf("hash working tree file %q against git filters: %w", cleanRel, hashErr)
		}
		if strings.TrimSpace(string(wtBlobOut)) != baseBlobOID {
			return fmt.Errorf("step target file %q has uncommitted working-tree changes differing from base branch %s (commit or stash changes before --migrate)", cleanRel, baseBranch)
		}
	}
	return nil
}

func computeChallengerKey(resolved migrate.AgentRunner, probeOpts migrate.Options, migrateEnabled bool) string {
	if !migrateEnabled {
		return ""
	}
	id := migrate.ChallengerIdentity(resolved, probeOpts)
	if id == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

func hasUnreconciledRemoteReceipt(pr TrackedPR) bool {
	return pr.Status == PRStatusOpened ||
		strings.TrimSpace(pr.PendingCreateSHA) != "" ||
		(pr.Status == PRStatusClosed && strings.TrimSpace(pr.PRURL) != "")
}

func executeBudgetedRepoMigrationWithSync(
	ctx context.Context,
	opts Options,
	emitter *migrate.EventEmitter,
	absStateDir string,
	ckpt *Checkpoint,
	sharedSync *sharedCheckpointSync,
	tgt RepoTarget,
	pol policy.Policy,
	headSHA string,
	scanRes *model.ScanResult,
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
		syncedSteps       int
		syncedRepos       int
		gateHandled       bool
		stepFailureReason string
		stepPlateauReason string
		failedStepIDs     = map[string]bool{}
		deferredStepIDs   = map[string]bool{}
		verifiedIDs       = map[string]bool{}
	)

	eventRepo := tgt.Path
	if sharedSync != nil && strings.TrimSpace(sharedSync.canonicalPath) != "" {
		eventRepo = sharedSync.canonicalPath
	}
	wantPack := pol.EffectivePack()
	wantGateBranch := installGateBranchForPack(wantPack)
	if !opts.DryRun {
		if rootErr := gitutil.VerifyWorktreeRoot(ctx, tgt.Path); rootErr != nil {
			return nil, RepoFailed, false, "", fmt.Errorf("cannot migrate %s: %w", tgt.ID, rootErr)
		}
	}
	hasOrigin := opts.OpenPRs && !opts.DryRun && gitHasOriginRemote(ctx, tgt.Path)
	orderedSteps := topologicalOrderSteps(repoSteps)
	planStepByBranch := make(map[string]string, len(orderedSteps))
	stepDigests := make(map[string]string, len(orderedSteps))
	for _, s := range orderedSteps {
		if s.Branch != "" {
			planStepByBranch[s.Branch] = s.ID
		}
		stepDigests[s.ID] = computeStepScopeDigest(s, scanRes)
	}

	// Pre-populate already-verified steps in topological order only when the tracked PR
	// matches policy/pack/head context, records matching VerifiedInputs and StepScopeDigest
	// for this repo, descends from the step's current base branch, and matches both the local
	// branch (commit + verified tree) and origin (under --open-prs). On non-resume --open-prs
	// reruns, reuse only already-opened PRs satisfying all checks so cumulative
	// --max-open-prs bounds hold without duplicating PRs.
	if !opts.DryRun && (resumed || opts.OpenPRs) {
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
			if !resumed && (prevPR.Status != PRStatusOpened || strings.TrimSpace(prevPR.PRURL) == "") {
				continue
			}
			if !trackedPRMatchesContext(prevPR, tgt.Policy, wantPack, headSHA) {
				continue
			}
			if prevPR.Branch != step.Branch || prevPR.BaseBranch != step.BaseBranch || prevPR.Status == PRStatusClosed || prevPR.Status == PRStatusMerged {
				continue
			}
			if prevPR.StepScopeDigest == "" || prevPR.StepScopeDigest != stepDigests[step.ID] {
				continue
			}
			if !trackedPRMatchesInputs(ctx, tgt.Path, prevPR, step.BaseBranch, curMigKey) {
				continue
			}
			if !trackedBranchVerified(ctx, tgt.Path, prevPR, step.Branch, opts.OpenPRs, true) {
				continue
			}
			if !gitIsBranchAncestor(ctx, tgt.Path, step.BaseBranch, step.Branch) {
				continue
			}
			if prevPR.Status == PRStatusOpened {
				if hasOrigin {
					if !gitOriginMatchesTrackedPR(ctx, tgt.Path, prevPR) {
						continue
					}
				} else if opts.OpenPRs && (strings.TrimSpace(prevPR.OriginRemoteURL) != "" || strings.TrimSpace(prevPR.OriginCommitSHA) != "") {
					continue
				}
			}
			verifiedIDs[step.ID] = true
		}
	}

	gateKey := installGatePRKey(tgt.ID, wantPack)
	if !opts.InstallGate || opts.DryRun {
		gateHandled = true
	} else if resumed || opts.OpenPRs {
		if prevGate, ok := ckpt.PRs[gateKey]; ok {
			gateEligible := resumed || (prevGate.Status == PRStatusOpened && strings.TrimSpace(prevGate.PRURL) != "")
			if gateEligible &&
				trackedGateSatisfied(ctx, tgt.Path, tgt.BaseBranch, tgt.Policy, wantPack, wantGateBranch, opts.GateReleaseVersion, headSHA, opts.OpenPRs, hasOrigin, prevGate) &&
				trackedPRMatchesInputs(ctx, tgt.Path, prevGate, tgt.BaseBranch, curMigKey) {
				gateHandled = true
			}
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
		gateConflictsOpened := gateExisted && prevGate.Status == PRStatusOpened &&
			((prevGate.Branch != "" && prevGate.Branch != wantGateBranch) ||
				(prevGate.BaseBranch != "" && prevGate.BaseBranch != tgt.BaseBranch))
		if gateConflictsOpened && opts.OpenPRs {
			partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
			return partialSum, RepoFailed, ranStep, "", fmt.Errorf("gate PR %q is already opened on %s -> %s (cannot reassign to %s -> %s while open under --open-prs)", gateKey, prevGate.Branch, prevGate.BaseBranch, wantGateBranch, tgt.BaseBranch)
		}
		gateSameRepoHead := gateExisted &&
			(prevGate.RepoPath == "" || prevGate.RepoPath == tgt.Path) &&
			prevGate.Branch == wantGateBranch
		gateSameRepoBranch := gateSameRepoHead &&
			(prevGate.BaseBranch == "" || prevGate.BaseBranch == tgt.BaseBranch)
		gateUpdateInPlace := gateSameRepoBranch && prevGate.Status == PRStatusOpened
		if opts.OpenPRs && opts.Budget.MaxOpenPRs > 0 {
			var resPRs int
			if sharedSync == nil {
				now := nowFn()
				ckpt.ReapExpiredLeases(now)
				var sumErr error
				_, _, resPRs, sumErr = ckpt.sumLeaseReservations("", now)
				if sumErr != nil {
					return nil, RepoFailed, ranStep, "", sumErr
				}
			}
			if !gateUpdateInPlace &&
				(addSumExceeds(ckpt.activePRBudgetUsed(), resPRs, 1, opts.Budget.MaxOpenPRs) ||
					addSumExceeds(ckpt.Usage.PRsOpened, resPRs, 1, opts.Budget.MaxOpenPRs)) {
				return nil, RepoBudgetDeferred, false, "", nil
			}
		}
		var existingGatePRs map[string]migrate.ExistingPR
		if opts.OpenPRs && !gateUpdateInPlace && gateExisted && prevGate.Branch == wantGateBranch && hasTrackedRemoteIdentity(prevGate) {
			curOriginURL, originErr := gitutil.SanitizedOriginURL(ctx, tgt.Path)
			originCompatible := originErr == nil && curOriginURL != "" && originMatchesTrackedPR(prevGate, curOriginURL)
			if originCompatible && (gateSameRepoHead || hasPositiveOriginIdentity(prevGate, curOriginURL)) {
				expectedRemoteSHA := strings.TrimSpace(prevGate.OriginCommitSHA)
				if expectedRemoteSHA == "" && (prevGate.Status == PRStatusMerged || prevGate.Status == PRStatusClosed) {
					expectedRemoteSHA = strings.TrimSpace(prevGate.CommitSHA)
				}
				if expectedRemoteSHA != "" {
					existingGatePRs = map[string]migrate.ExistingPR{
						installGateStepIDForPack(wantPack): {
							ExpectedRemoteSHA: expectedRemoteSHA,
						},
					}
				}
			}
		}
		priorGateLocalSHA := gitBranchCommitSHA(ctx, tgt.Path, wantGateBranch)
		gateReservedBudget := false
		var gateBeforePRCreate func(context.Context, migrate.PendingPRInfo) error
		if opts.OpenPRs && !gateUpdateInPlace {
			gateBeforePRCreate = func(hookCtx context.Context, info migrate.PendingPRInfo) error {
				prevTouched := touchedRepo
				prevReposMigrated := ckpt.Usage.ReposMigrated
				if !touchedRepo {
					ckpt.Usage.ReposMigrated++
					touchedRepo = true
				}
				gateInputs := curMigKey
				reserved, perr := persistPendingPushedPR(
					hookCtx, ckpt, sharedSync, absStateDir, tgt, wantPack, normalizeGateReleaseVersion(opts.GateReleaseVersion), headSHA,
					installGateStepIDForPack(wantPack), 0,
					info.Branch, info.BaseBranch, info.CommitSHA, info.PushedCommitSHA,
					info.VerifiedTreeSHA, "", info.OriginRemoteURL, &gateInputs, nowFn,
				)
				if perr != nil {
					touchedRepo = prevTouched
					ckpt.Usage.ReposMigrated = prevReposMigrated
					return perr
				}
				if reserved {
					gateReservedBudget = true
				}
				return nil
			}
		}
		logFleetProgress(opts.Progress, "latis fleet: [%s] installing downgrade gate (%s, pack=%s)", tgt.ID, wantGateBranch, wantPack)
		gateRep, gateErr := migrate.Run(ctx, migrate.Options{
			RepoRoot:           tgt.Path,
			Policy:             pol,
			BaseBranch:         tgt.BaseBranch,
			OpenPRs:            opts.OpenPRs && !gateUpdateInPlace,
			ExistingOpenPRs:    existingGatePRs,
			BeforePRCreate:     gateBeforePRCreate,
			InstallGate:        true,
			InstallGateOnly:    true,
			GateReleaseVersion: opts.GateReleaseVersion,
			Progress:           opts.Progress,
			Emitter:            emitter,
			EventRepo:          eventRepo,
			Nested:             true,
			RunID:              opts.RunID,
			LookPath:           opts.LookPath,
			Getenv:             opts.Getenv,
		})
		if !touchedRepo {
			ckpt.Usage.ReposMigrated++
			touchedRepo = true
		}
		if gateErr != nil {
			if gateRep != nil && strings.TrimSpace(gateRep.InstallGatePushedSHA) != "" {
				if cur, ok := ckpt.PRs[gateKey]; ok && cur.PendingCreateSHA != "" {
					cur.OriginCommitSHA = strings.TrimSpace(gateRep.InstallGatePushedSHA)
					cur.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
					ckpt.PRs[gateKey] = cur
				}
				sharedSync.recordPushedOriginSHA(gateKey, gateRep.InstallGatePushedSHA, nowFn)
			}
			ckpt.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
			_ = ckpt.Save(absStateDir)
			partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
			return partialSum, RepoFailed, ranStep, "", fmt.Errorf("install gate failed: %w", gateErr)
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
		gatePreservedOpened := gateExisted && prevGate.Status == PRStatusOpened &&
			(prevGate.RepoPath == "" || prevGate.RepoPath == tgt.Path) &&
			prevGate.Branch == gateBranch &&
			(prevGate.BaseBranch == "" || prevGate.BaseBranch == tgt.BaseBranch)
		gateStatus := PRStatusLocalBranch
		gateOriginCommitSHA := ""
		gateOriginRemoteURL := ""
		gatePendingCreateSHA := ""
		gatePendingUpdateSHA := ""
		gatePriorClosedURL := ""
		gatePriorClosedBase := ""
		gateMergedOnOrigin := false
		gatePRURL := gateRep.InstallGatePRURL
		switch {
		case gateSatisfiedOnBase:
			// Gate workflow is already present on tgt.BaseBranch (nothing committed):
			// never push tgt.BaseBranch onto gateBranch. Only mark an existing opened gate PR
			// as merged when --open-prs is active AND the recorded origin confirms both base
			// ancestry and remote gate branch deletion (never on unrelated fork, missing origin,
			// unpublished local merge, local-only run, or independently-landed workflow while
			// GitHub reports OPEN).
			switch {
			case gatePreservedOpened:
				if opts.OpenPRs && prevGate.CommitSHA != "" &&
					gitIsCommitAncestor(ctx, tgt.Path, prevGate.CommitSHA, gateBaseSHA) &&
					gitHasOriginRemote(ctx, tgt.Path) {
					gotOrigin, originErr := gitutil.SanitizedOriginURL(ctx, tgt.Path)
					if originErr == nil && originMatchesTrackedPR(prevGate, gotOrigin) {
						originBaseSHA, baseExists, baseErr := gitLSRemoteOriginBranch(ctx, tgt.Path, tgt.BaseBranch)
						_, remoteGateExists, gateLSErr := gitLSRemoteOriginBranch(ctx, tgt.Path, gateBranch)
						gateMergedOnOrigin = baseErr == nil && baseExists &&
							gitIsCommitAncestor(ctx, tgt.Path, prevGate.CommitSHA, originBaseSHA) &&
							gateLSErr == nil && !remoteGateExists
					}
				}
				if gateMergedOnOrigin {
					gateStatus = PRStatusMerged
				} else {
					gateStatus = PRStatusOpened
					gateCommitSHA = prevGate.CommitSHA
					gateOriginCommitSHA = prevGate.OriginCommitSHA
					gateOriginRemoteURL = prevGate.OriginRemoteURL
				}
			case gateSameRepoBranch && prevGate.Status == PRStatusClosed && strings.TrimSpace(prevGate.PRURL) != "":
				// Preserve closed remote gate PR metadata so a later reopen on GitHub is still reconciled.
				gateStatus = PRStatusClosed
				gatePRURL = prevGate.PRURL
				gateOriginCommitSHA = prevGate.OriginCommitSHA
				gateOriginRemoteURL = prevGate.OriginRemoteURL
			case !opts.OpenPRs && gateSameRepoBranch && strings.TrimSpace(prevGate.PendingCreateSHA) != "":
				// Preserve unconfirmed pending gate PR creation as local_branch during local-only runs.
				gateStatus = PRStatusLocalBranch
				gateCommitSHA = prevGate.CommitSHA
				gateOriginCommitSHA = prevGate.OriginCommitSHA
				gateOriginRemoteURL = prevGate.OriginRemoteURL
			default:
				gateStatus = PRStatusMerged
			}
		case strings.TrimSpace(gatePRURL) != "":
			gateStatus = PRStatusOpened
			gateOriginCommitSHA = strings.TrimSpace(gateRep.InstallGatePushedSHA)
			if originURL, uErr := gitutil.SanitizedOriginURL(ctx, tgt.Path); uErr == nil && originURL != "" {
				gateOriginRemoteURL = originURL
			}
		case gatePreservedOpened:
			gateStatus = PRStatusOpened
			var beforeGatePush func(string) error
			if opts.OpenPRs {
				beforeGatePush = func(targetSHA string) error {
					return persistPendingUpdateSHA(ctx, ckpt, sharedSync, absStateDir, gateKey, targetSHA, nowFn)
				}
			}
			syncedSHA, syncedOriginSHA, syncErr := syncAlreadyOpenedBranchWithOrigin(ctx, tgt.Path, gateBranch, tgt.BaseBranch, prevGate, priorGateLocalSHA, headSHA, gateCommitSHA, "", opts.OpenPRs, beforeGatePush)
			if syncErr != nil {
				partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
				return partialSum, RepoFailed, ranStep, "", fmt.Errorf("sync opened gate branch %s with origin: %w", gateBranch, syncErr)
			}
			gateCommitSHA = syncedSHA
			gateOriginCommitSHA = syncedOriginSHA
			if opts.OpenPRs {
				if originURL, uErr := gitutil.SanitizedOriginURL(ctx, tgt.Path); uErr == nil && originURL != "" {
					gateOriginRemoteURL = originURL
				} else {
					gateOriginRemoteURL = prevGate.OriginRemoteURL
				}
			} else {
				gateOriginRemoteURL = prevGate.OriginRemoteURL
			}
		}
		preserveConflictingGateRemote := gateExisted && hasUnreconciledRemoteReceipt(prevGate) && !gateSameRepoBranch && (!opts.OpenPRs || gateSatisfiedOnBase)
		preserveLegacyGateReceipt := false
		gateSameHead := gateExisted && prevGate.Branch == gateBranch
		if (!opts.OpenPRs || (gateSatisfiedOnBase && !gateMergedOnOrigin)) && gateSameHead {
			leaseSHA, leaseOrigin, keepLegacy := resolvePreservedOriginLease(ctx, tgt.Path, prevGate, gateOriginCommitSHA, gateOriginRemoteURL)
			gateOriginCommitSHA = leaseSHA
			gateOriginRemoteURL = leaseOrigin
			if keepLegacy && strings.TrimSpace(gatePRURL) == "" {
				preserveLegacyGateReceipt = true
			}
		}
		if !opts.OpenPRs && gateSameRepoBranch {
			if strings.TrimSpace(prevGate.PendingCreateSHA) != "" {
				gatePendingCreateSHA = prevGate.PendingCreateSHA
				gatePriorClosedURL = prevGate.PriorClosedPRURL
				gatePriorClosedBase = prevGate.PriorClosedBaseBranch
				if gateOriginRemoteURL == "" {
					gateOriginRemoteURL = prevGate.OriginRemoteURL
				}
			}
			if strings.TrimSpace(prevGate.PendingUpdateSHA) != "" {
				gatePendingUpdateSHA = prevGate.PendingUpdateSHA
			}
			if prevGate.Status == PRStatusClosed && strings.TrimSpace(prevGate.PRURL) != "" && gateStatus != PRStatusOpened {
				gateStatus = PRStatusClosed
				gatePRURL = prevGate.PRURL
			}
		}
		var (
			gatePRsToSync   []TrackedPR
			gateNewlyOpened int
		)
		// Preserve any unreconciled remote gate receipt (opened, pending creation, or closed with URL)
		// targeting a different repo/base/head during local-only or already-satisfied base runs,
		// as well as legacy receipts whose PRURL identity could not be upgraded to OriginRemoteURL.
		if !gateConflictsOpened && !preserveConflictingGateRemote && !preserveLegacyGateReceipt {
			gateTreeSHA := gitRevParse(ctx, tgt.Path, "refs/heads/"+gateBranch+"^{tree}")
			gateInputs := curMigKey
			newlyOpened, upErr := ckpt.UpsertPR(TrackedPR{
				RepoID:                tgt.ID,
				RepoPath:              tgt.Path,
				Policy:                tgt.Policy,
				Pack:                  wantPack,
				GateReleaseVersion:    normalizeGateReleaseVersion(opts.GateReleaseVersion),
				BaseCommitSHA:         headSHA,
				StepID:                installGateStepIDForPack(wantPack),
				Wave:                  0,
				Branch:                gateBranch,
				BaseBranch:            tgt.BaseBranch,
				CommitSHA:             gateCommitSHA,
				OriginCommitSHA:       gateOriginCommitSHA,
				OriginRemoteURL:       gateOriginRemoteURL,
				PendingCreateSHA:      gatePendingCreateSHA,
				PendingUpdateSHA:      gatePendingUpdateSHA,
				PriorClosedPRURL:      gatePriorClosedURL,
				PriorClosedBaseBranch: gatePriorClosedBase,
				VerifiedTreeSHA:       gateTreeSHA,
				VerifiedInputs:        &gateInputs,
				PRURL:                 gatePRURL,
				Status:                gateStatus,
				UpdatedAt:             nowFn().UTC().Format(time.RFC3339),
			})
			if upErr != nil {
				partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
				return partialSum, RepoFailed, ranStep, "", upErr
			}
			if newlyOpened && !gateReservedBudget {
				ckpt.Usage.PRsOpened++
				gateNewlyOpened = 1
			}
			gatePRsToSync = []TrackedPR{ckpt.PRs[gateKey]}
			ckpt.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
			if saveErr := ckpt.Save(absStateDir); saveErr != nil {
				partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
				return partialSum, RepoFailed, ranStep, "", saveErr
			}
		}
		// Persist gate PR state (when upserted) and any usage deltas (even when PR upsert was skipped)
		// to the shared checkpoint so freed MaxOpenPRs slots and usage survive crashes.
		if sharedSync != nil {
			reposDelta := ckpt.Usage.ReposMigrated - syncedRepos
			stepsDelta := ckpt.Usage.StepsExecuted - syncedSteps
			if len(gatePRsToSync) > 0 || gateNewlyOpened > 0 || stepsDelta > 0 || reposDelta > 0 {
				if syncErr := sharedSync.persistStepProgressCtx(ctx, gatePRsToSync, gateNewlyOpened, stepsDelta, reposDelta, nowFn); syncErr != nil {
					partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
					return partialSum, RepoFailed, ranStep, "", syncErr
				}
				syncedRepos = ckpt.Usage.ReposMigrated
				syncedSteps = ckpt.Usage.StepsExecuted
			}
		}
	}

	for _, step := range orderedSteps {
		if step.Wave > effMaxWave {
			deferredAny = true
			continue
		}
		if !opts.DryRun {
			if dirtyErr := stepFilesMatchCommittedBase(ctx, tgt.Path, tgt.BaseBranch, step.Files); dirtyErr != nil {
				sawFailed = true
				failedStepIDs[step.ID] = true
				if stepFailureReason == "" {
					stepFailureReason = fmt.Sprintf("step %s failed: %v", step.ID, dirtyErr)
				}
				continue
			}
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
		depDeferred := false
		for _, dep := range step.DependsOn {
			if deferredStepIDs[dep] {
				depDeferred = true
				break
			}
		}
		if !depDeferred {
			if parentID, ok := planStepByBranch[step.BaseBranch]; ok && parentID != step.ID && deferredStepIDs[parentID] {
				depDeferred = true
			}
		}
		if depDeferred {
			deferredStepIDs[step.ID] = true
			deferredAny = true
			continue
		}

		var resSteps, resPRs int
		if sharedSync == nil {
			now := nowFn()
			ckpt.ReapExpiredLeases(now)
			var sumErr error
			_, resSteps, resPRs, sumErr = ckpt.sumLeaseReservations("", now)
			if sumErr != nil {
				partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
				return partialSum, RepoFailed, ranStep, "", sumErr
			}
		}

		// Check step budget strictly before invoking migrate.Run (including active lease reservations).
		if opts.Budget.MaxSteps > 0 && addSumExceeds(ckpt.Usage.StepsExecuted, resSteps, 1, opts.Budget.MaxSteps) {
			deferredAny = true
			break
		}

		stepKey := PRKey(tgt.ID, step.ID)
		prevStepPR, stepExisted := ckpt.PRs[stepKey]
		stepConflictsOpened := stepExisted && prevStepPR.Status == PRStatusOpened && !opts.DryRun &&
			((prevStepPR.Branch != "" && prevStepPR.Branch != step.Branch) ||
				(prevStepPR.BaseBranch != "" && prevStepPR.BaseBranch != step.BaseBranch))
		if stepConflictsOpened && opts.OpenPRs {
			sawFailed = true
			failedStepIDs[step.ID] = true
			if stepFailureReason == "" {
				stepFailureReason = fmt.Sprintf("step %s failed: PR %q is already opened on %s -> %s (cannot reassign to %s -> %s while open under --open-prs)", step.ID, stepKey, prevStepPR.Branch, prevStepPR.BaseBranch, step.Branch, step.BaseBranch)
			}
			continue
		}
		stepSameRepoHead := stepExisted &&
			(prevStepPR.RepoPath == "" || prevStepPR.RepoPath == tgt.Path) &&
			prevStepPR.Branch == step.Branch
		stepSameRepoBranch := stepSameRepoHead &&
			(prevStepPR.BaseBranch == "" || prevStepPR.BaseBranch == step.BaseBranch)
		stepUpdateInPlace := stepSameRepoBranch && prevStepPR.Status == PRStatusOpened

		// Check cumulative and per-run open PR budgets strictly when --open-prs is active
		// (including standalone lease PRs and active lease reservations).
		// Defer only the new-PR step (and its dependents) so independent in-place PR updates continue.
		if opts.OpenPRs && !opts.DryRun && opts.Budget.MaxOpenPRs > 0 {
			if !stepUpdateInPlace &&
				(addSumExceeds(ckpt.activePRBudgetUsed(), resPRs, 1, opts.Budget.MaxOpenPRs) ||
					addSumExceeds(ckpt.Usage.PRsOpened, resPRs, 1, opts.Budget.MaxOpenPRs)) {
				deferredAny = true
				deferredStepIDs[step.ID] = true
				continue
			}
		}

		var existingOpenPRs map[string]migrate.ExistingPR
		if opts.OpenPRs && !opts.DryRun && !stepUpdateInPlace && stepExisted && prevStepPR.Branch == step.Branch && hasTrackedRemoteIdentity(prevStepPR) {
			curOriginURL, originErr := gitutil.SanitizedOriginURL(ctx, tgt.Path)
			originCompatible := originErr == nil && curOriginURL != "" && originMatchesTrackedPR(prevStepPR, curOriginURL)
			if originCompatible && (stepSameRepoHead || hasPositiveOriginIdentity(prevStepPR, curOriginURL)) {
				expectedRemoteSHA := strings.TrimSpace(prevStepPR.OriginCommitSHA)
				if expectedRemoteSHA == "" && (prevStepPR.Status == PRStatusMerged || prevStepPR.Status == PRStatusClosed) {
					expectedRemoteSHA = strings.TrimSpace(prevStepPR.CommitSHA)
				}
				if expectedRemoteSHA != "" {
					existingOpenPRs = map[string]migrate.ExistingPR{
						step.ID: {
							ExpectedRemoteSHA: expectedRemoteSHA,
						},
					}
				}
			}
		}

		priorStepLocalSHA := gitBranchCommitSHA(ctx, tgt.Path, step.Branch)
		stepReservedBudget := false
		var stepBeforePRCreate func(context.Context, migrate.PendingPRInfo) error
		if opts.OpenPRs && !opts.DryRun && !stepUpdateInPlace {
			stepBeforePRCreate = func(hookCtx context.Context, info migrate.PendingPRInfo) error {
				prevTouched := touchedRepo
				prevReposMigrated := ckpt.Usage.ReposMigrated
				if !touchedRepo {
					ckpt.Usage.ReposMigrated++
					touchedRepo = true
				}
				stepInputs := curMigKey
				reserved, perr := persistPendingPushedPR(
					hookCtx, ckpt, sharedSync, absStateDir, tgt, wantPack, "", headSHA,
					info.StepID, info.Wave,
					info.Branch, info.BaseBranch, info.CommitSHA, info.PushedCommitSHA,
					info.VerifiedTreeSHA, stepDigests[info.StepID], info.OriginRemoteURL, &stepInputs, nowFn,
				)
				if perr != nil {
					touchedRepo = prevTouched
					ckpt.Usage.ReposMigrated = prevReposMigrated
					return perr
				}
				if reserved {
					stepReservedBudget = true
				}
				return nil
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
			OpenPRs:          opts.OpenPRs && !stepUpdateInPlace,
			ExistingOpenPRs:  existingOpenPRs,
			BeforePRCreate:   stepBeforePRCreate,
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
			EventRepo:        eventRepo,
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

		var stepPRsToSync []TrackedPR
		stepNewlyOpened := 0
		for _, sr := range migRep.Steps {
			switch sr.Status {
			case migrate.StatusVerified:
				key := PRKey(tgt.ID, sr.ID)
				var prev TrackedPR
				var existed bool
				if sr.ID == step.ID {
					prev = prevStepPR
					existed = stepExisted
				} else {
					prev, existed = ckpt.PRs[key]
				}
				prevCommitSHA := ""
				if existed {
					prevCommitSHA = strings.TrimSpace(prev.CommitSHA)
				}
				sameRepoHead := existed &&
					(prev.RepoPath == "" || prev.RepoPath == tgt.Path) &&
					prev.Branch == sr.Branch
				sameRepoBranch := sameRepoHead &&
					(prev.BaseBranch == "" || prev.BaseBranch == sr.BaseBranch)
				alreadyOpened := sameRepoBranch && prev.Status == PRStatusOpened
				prStatus := PRStatusLocalBranch
				originCommitSHA := ""
				originRemoteURL := ""
				pendingCreateSHA := ""
				pendingUpdateSHA := ""
				priorClosedURL := ""
				priorClosedBase := ""
				prURL := sr.PRURL
				if strings.TrimSpace(prURL) != "" {
					prStatus = PRStatusOpened
					originCommitSHA = strings.TrimSpace(sr.PushedCommitSHA)
					if originURL, uErr := gitutil.SanitizedOriginURL(ctx, tgt.Path); uErr == nil && originURL != "" {
						originRemoteURL = originURL
					}
				} else if alreadyOpened {
					prStatus = PRStatusOpened
					var beforeStepPush func(string) error
					if opts.OpenPRs {
						beforeStepPush = func(targetSHA string) error {
							return persistPendingUpdateSHA(ctx, ckpt, sharedSync, absStateDir, key, targetSHA, nowFn)
						}
					}
					syncedSHA, syncedOriginSHA, syncErr := syncAlreadyOpenedBranchWithOrigin(ctx, tgt.Path, sr.Branch, sr.BaseBranch, prev, priorStepLocalSHA, headSHA, sr.CommitSHA, sr.VerifiedTreeSHA, opts.OpenPRs, beforeStepPush)
					if syncErr != nil {
						sr.Status = migrate.StatusFailed
						sr.Verified = false
						stepReports = append(stepReports, sr)
						partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
						return partialSum, RepoFailed, ranStep, "", fmt.Errorf("sync opened step branch %s with origin: %w", sr.Branch, syncErr)
					}
					sr.CommitSHA = syncedSHA
					originCommitSHA = syncedOriginSHA
					if opts.OpenPRs {
						if originURL, uErr := gitutil.SanitizedOriginURL(ctx, tgt.Path); uErr == nil && originURL != "" {
							originRemoteURL = originURL
						} else {
							originRemoteURL = prev.OriginRemoteURL
						}
					} else {
						originRemoteURL = prev.OriginRemoteURL
					}
				}
				// Local-only runs must never erase unreconciled remote lifecycle metadata
				// (pending PR creations/updates, closed remote PR URLs, or recorded origin leases/identity),
				// including preserving same-head origin lease & identity across local-only base switches.
				preserveLegacyReceipt := false
				stepSameHead := existed && prev.Branch == sr.Branch
				if !opts.OpenPRs && stepSameHead {
					leaseSHA, leaseOrigin, keepLegacy := resolvePreservedOriginLease(ctx, tgt.Path, prev, originCommitSHA, originRemoteURL)
					originCommitSHA = leaseSHA
					originRemoteURL = leaseOrigin
					if keepLegacy && strings.TrimSpace(prURL) == "" {
						preserveLegacyReceipt = true
					}
				}
				if !opts.OpenPRs && sameRepoBranch {
					if strings.TrimSpace(prev.PendingCreateSHA) != "" {
						pendingCreateSHA = prev.PendingCreateSHA
						priorClosedURL = prev.PriorClosedPRURL
						priorClosedBase = prev.PriorClosedBaseBranch
						if originRemoteURL == "" {
							originRemoteURL = prev.OriginRemoteURL
						}
					}
					if strings.TrimSpace(prev.PendingUpdateSHA) != "" {
						pendingUpdateSHA = prev.PendingUpdateSHA
					}
					if prev.Status == PRStatusClosed && strings.TrimSpace(prev.PRURL) != "" && prStatus == PRStatusLocalBranch {
						prStatus = PRStatusClosed
						prURL = prev.PRURL
					}
				}
				stepReports = append(stepReports, sr)
				if prevCommitSHA == "" || sr.CommitSHA != prevCommitSHA {
					evictDownstreamVerified(orderedSteps, verifiedIDs, sr.ID, sr.Branch)
				}
				verifiedIDs[sr.ID] = true
				// Preserve any unreconciled remote PR receipt (opened, pending creation, or closed with URL)
				// targeting a different repo/base/head during local-only runs, as well as legacy receipts
				// whose PRURL identity could not be positively upgraded to OriginRemoteURL.
				preserveConflictingRemote := !opts.OpenPRs && existed && hasUnreconciledRemoteReceipt(prev) && !sameRepoBranch
				if !preserveConflictingRemote && !preserveLegacyReceipt {
					stepInputs := curMigKey
					newlyOpened, upErr := ckpt.UpsertPR(TrackedPR{
						RepoID:                tgt.ID,
						RepoPath:              tgt.Path,
						Policy:                tgt.Policy,
						Pack:                  wantPack,
						BaseCommitSHA:         headSHA,
						StepID:                sr.ID,
						Wave:                  sr.Wave,
						Branch:                sr.Branch,
						BaseBranch:            sr.BaseBranch,
						CommitSHA:             sr.CommitSHA,
						OriginCommitSHA:       originCommitSHA,
						OriginRemoteURL:       originRemoteURL,
						PendingCreateSHA:      pendingCreateSHA,
						PendingUpdateSHA:      pendingUpdateSHA,
						PriorClosedPRURL:      priorClosedURL,
						PriorClosedBaseBranch: priorClosedBase,
						VerifiedTreeSHA:       sr.VerifiedTreeSHA,
						StepScopeDigest:       stepDigests[sr.ID],
						VerifiedInputs:        &stepInputs,
						PRURL:                 prURL,
						Status:                prStatus,
						UpdatedAt:             nowFn().UTC().Format(time.RFC3339),
					})
					if upErr != nil {
						partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
						return partialSum, RepoFailed, ranStep, "", upErr
					}
					if newlyOpened && !stepReservedBudget {
						ckpt.Usage.PRsOpened++
						stepNewlyOpened++
					}
					stepPRsToSync = append(stepPRsToSync, ckpt.PRs[key])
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
				if pushed := strings.TrimSpace(sr.PushedCommitSHA); pushed != "" {
					k := PRKey(tgt.ID, sr.ID)
					if cur, ok := ckpt.PRs[k]; ok && cur.PendingCreateSHA != "" {
						cur.OriginCommitSHA = pushed
						cur.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
						ckpt.PRs[k] = cur
					}
					sharedSync.recordPushedOriginSHA(k, pushed, nowFn)
				}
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
			case migrate.StatusAwaitingRollout, migrate.StatusRuntimeVerified:
				stepReports = append(stepReports, sr)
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
		if sharedSync != nil {
			reposDelta := ckpt.Usage.ReposMigrated - syncedRepos
			stepsDelta := ckpt.Usage.StepsExecuted - syncedSteps
			if len(stepPRsToSync) > 0 || stepNewlyOpened > 0 || stepsDelta > 0 || reposDelta > 0 {
				if syncErr := sharedSync.persistStepProgressCtx(ctx, stepPRsToSync, stepNewlyOpened, stepsDelta, reposDelta, nowFn); syncErr != nil {
					partialSum, _ := finalizeMigrateSummary(runnerName, chalName, opts.DryRun, stepReports, absStateDir, tgt.ID)
					return partialSum, RepoFailed, ranStep, "", syncErr
				}
				syncedRepos = ckpt.Usage.ReposMigrated
				syncedSteps = ckpt.Usage.StepsExecuted
			}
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

func buildAndWriteEstateRollupArtifacts(absStateDir string, ckpt *Checkpoint, activeIDs map[string]bool) (*RollupArtifacts, error) {
	docs := make([]rollup.Document, 0, len(ckpt.Repos))
	cbomRels := make([]string, 0, len(ckpt.Repos))
	seenRel := map[string]bool{}

	appendConfinedCBOM := func(rawRel, wantSHA256 string) error {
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
		if want := strings.TrimSpace(wantSHA256); want != "" && sha256HexBytes(data) != want {
			return fmt.Errorf("confined fleet CBOM %s digest mismatch (expected %s; artifact changed outside checkpoint)", cleanRel, want)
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
			if err := appendConfinedCBOM(rc.Scan.CBOMPath, rc.Scan.CBOMSHA256); err != nil {
				return nil, err
			}
		}
		if rc.Probe != nil {
			if err := appendConfinedCBOM(rc.Probe.CBOMPath, rc.Probe.CBOMSHA256); err != nil {
				return nil, err
			}
		}
	}

	if len(docs) == 0 {
		return nil, nil
	}

	agg, err := rollup.AggregateDocuments(docs)
	if err != nil {
		return nil, fmt.Errorf("aggregate fleet CBOM rollup: %w", err)
	}
	ndjsonBytes, err := rollup.RenderNDJSON(agg.Assets)
	if err != nil {
		return nil, fmt.Errorf("render fleet estate NDJSON: %w", err)
	}
	const (
		ndjsonRel  = "estate-assets.ndjson"
		sqlRel     = "estate.sql"
		summaryRel = "estate-summary.json"
	)
	if writeErr := writeConfinedArtifact(absStateDir, ndjsonRel, ndjsonBytes); writeErr != nil {
		return nil, fmt.Errorf("write fleet estate NDJSON: %w", writeErr)
	}
	sqlText := rollup.RenderDuckDBSQL(ndjsonRel)
	if writeErr := writeConfinedArtifact(absStateDir, sqlRel, []byte(sqlText)); writeErr != nil {
		return nil, fmt.Errorf("write fleet DuckDB SQL: %w", writeErr)
	}
	summaryBytes, err := json.MarshalIndent(agg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal fleet estate summary: %w", err)
	}
	summaryBytes = append(summaryBytes, '\n')
	if writeErr := writeConfinedArtifact(absStateDir, summaryRel, summaryBytes); writeErr != nil {
		return nil, fmt.Errorf("write fleet estate summary: %w", writeErr)
	}

	return &RollupArtifacts{
		Summary:     agg,
		NDJSONPath:  ndjsonRel,
		SQLPath:     sqlRel,
		SummaryPath: summaryRel,
		CBOMFiles:   cbomRels,
	}, nil
}

type repoWorktreeState struct {
	HeadSHA        string
	TreeSHA        string
	BaseBranchSHA  string
	ContentDigest  string
	FeedbackHash   string
	AuditStateHash string
}

func buildRepoResumeKey(tgt RepoTarget, pol policy.Policy, wt repoWorktreeState, toolID, challengerKey string, opts Options) RepoResumeKey {
	var probeTimeoutNS int64
	var probeVantage probe.Vantage
	if opts.ProbeLive {
		probeTimeoutNS = opts.ProbeTimeout.Nanoseconds()
		probeVantage = opts.ProbeVantage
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
		ProbeVantage:      probeVantage,
		ProbeTimeoutNS:    probeTimeoutNS,
		Targets:           canonicalTargetFilters(tgt.Targets),
		FeedbackHash:      wt.FeedbackHash,
		AuditStateHash:    wt.AuditStateHash,
		ChallengerKey:     challengerKey,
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
	// Pack isolation is owned explicitly by RepoCheckpoint.Pack and TrackedPR.Pack.
	pol.Pack = ""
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

func gitIsCommitAncestor(ctx context.Context, repoRoot, ancestor, descendant string) bool {
	if strings.TrimSpace(ancestor) == "" || strings.TrimSpace(descendant) == "" {
		return false
	}
	return gitutil.Command(ctx, repoRoot, "merge-base", "--is-ancestor", ancestor, descendant).Run() == nil
}

func gitHasOriginRemote(ctx context.Context, repoRoot string) bool {
	return gitutil.Command(ctx, repoRoot, "remote", "get-url", "origin").Run() == nil
}

func gitLSRemoteOriginBranch(ctx context.Context, repoRoot, branch string) (string, bool, error) {
	if err := validateBranchName(branch); err != nil {
		return "", false, err
	}
	ref := "refs/heads/" + branch
	cmd := gitutil.Command(ctx, repoRoot, "ls-remote", "--heads", "origin", ref)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// Never echo raw git stderr (which under GIT_TRACE=1 can contain credential-bearing remote URLs).
		return "", false, fmt.Errorf("git ls-remote origin %s: %w", ref, err)
	}
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == ref {
			return fields[0], true, nil
		}
	}
	return "", false, nil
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

func gitIsBranchAncestor(ctx context.Context, repoRoot, ancestorBranch, descendantBranch string) bool {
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
	originSHA, exists, err := gitLSRemoteOriginBranch(ctx, repoRoot, branch)
	return err == nil && exists && originSHA == strings.TrimSpace(wantCommitSHA)
}

// resolvePreservedOriginLease preserves prev.OriginCommitSHA and prev.OriginRemoteURL across
// same-head local-only or already-satisfied gate updates. For legacy receipts that carry PRURL
// and OriginCommitSHA without OriginRemoteURL, it upgrades OriginRemoteURL only after positively
// matching the current checkout's origin against prev.PRURL; otherwise it signals preserveOriginal
// so the caller retains the legacy receipt instead of discarding PRURL and stranding the lease.
func resolvePreservedOriginLease(
	ctx context.Context,
	repoRoot string,
	prev TrackedPR,
	curOriginCommitSHA string,
	curOriginRemoteURL string,
) (originCommitSHA, originRemoteURL string, preserveOriginal bool) {
	originCommitSHA = strings.TrimSpace(curOriginCommitSHA)
	if originCommitSHA == "" {
		originCommitSHA = strings.TrimSpace(prev.OriginCommitSHA)
	}
	originRemoteURL = strings.TrimSpace(curOriginRemoteURL)
	if originRemoteURL == "" {
		originRemoteURL = strings.TrimSpace(prev.OriginRemoteURL)
	}
	if originCommitSHA != "" && originRemoteURL == "" && strings.TrimSpace(prev.PRURL) != "" {
		gotOrigin, err := gitutil.SanitizedOriginURL(ctx, repoRoot)
		if err == nil && originMatchesTrackedPR(prev, gotOrigin) {
			originRemoteURL = gotOrigin
		} else {
			return originCommitSHA, "", true
		}
	}
	return originCommitSHA, originRemoteURL, false
}

// hasTrackedRemoteIdentity reports whether pr represents a real tracked remote PR or push
// (as opposed to a synthetic locally-satisfied gate PRStatusMerged with empty PRURL/OriginRemoteURL/OriginCommitSHA).
func hasTrackedRemoteIdentity(pr TrackedPR) bool {
	return pr.Status == PRStatusOpened ||
		strings.TrimSpace(pr.PRURL) != "" ||
		strings.TrimSpace(pr.OriginRemoteURL) != "" ||
		strings.TrimSpace(pr.OriginCommitSHA) != ""
}

func originMatchesTrackedPR(pr TrackedPR, gotOriginURL string) bool {
	gotOrigin := strings.TrimSpace(gotOriginURL)
	if gotOrigin == "" {
		return false
	}
	if wantOrigin := strings.TrimSpace(pr.OriginRemoteURL); wantOrigin != "" {
		return gotOrigin == wantOrigin
	}
	// Legacy checkpoints lacking OriginRemoteURL must positively establish identity by matching
	// the canonical GitHub/GHE host/owner/repo derived from both origin and PRURL (or archived
	// HistoricalPRs URLs); fail closed otherwise.
	originSpec := gitutil.GHRepoSpecifier(gotOrigin)
	if originSpec == "" {
		return false
	}
	if prSpec := gitutil.GHRepoSpecifierFromPRURL(pr.PRURL); prSpec != "" {
		return strings.EqualFold(originSpec, prSpec)
	}
	for _, h := range pr.HistoricalPRs {
		if hSpec := gitutil.GHRepoSpecifierFromPRURL(h.URL); hSpec != "" && strings.EqualFold(originSpec, hSpec) {
			return true
		}
	}
	return false
}

func gitCompareAndSwapRemoteTrackingRef(ctx context.Context, repoRoot, remote, branch, wantSHA, oldSHA string) error {
	if err := validateBranchName(branch); err != nil {
		return err
	}
	wantSHA = strings.TrimSpace(wantSHA)
	oldSHA = strings.TrimSpace(oldSHA)
	if wantSHA == "" || oldSHA == "" {
		return nil
	}
	ref := "refs/remotes/" + remote + "/" + branch
	curSHA, exists, lookupErr := gitutil.LookupRef(ctx, repoRoot, ref)
	if lookupErr != nil {
		return lookupErr
	}
	if !exists || curSHA != oldSHA {
		return nil
	}
	cmd := gitutil.Command(ctx, repoRoot, "update-ref", ref, wantSHA, oldSHA)
	if out, err := cmd.CombinedOutput(); err != nil {
		// Accept a concurrent update only if a fresh error-checked read confirms the tracking ref already reached wantSHA.
		latestSHA, latestExists, latestErr := gitutil.LookupRef(ctx, repoRoot, ref)
		if latestErr == nil && latestExists && latestSHA == wantSHA {
			return nil
		}
		return fmt.Errorf("update remote-tracking ref %s: %w (%s)", ref, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func reconcilePendingUpdateLease(
	ctx context.Context,
	key string,
	pr *TrackedPR,
	targetPathByID map[string]string,
	nowFn func() time.Time,
) error {
	pendingUpd := strings.TrimSpace(pr.PendingUpdateSHA)
	if pendingUpd == "" {
		return nil
	}
	pendingRepoDir := strings.TrimSpace(pr.RepoPath)
	if pendingRepoDir == "" {
		pendingRepoDir = targetPathByID[pr.RepoID]
	}
	gotOriginURL, idErr := verifyPendingCheckoutIdentity(ctx, pendingRepoDir, pr.OriginRemoteURL, pr.OriginCommitSHA)
	if idErr != nil {
		return fmt.Errorf("reconcile pending PR update %s: %w", key, idErr)
	}
	if gotOriginURL != "" {
		if !originMatchesTrackedPR(*pr, gotOriginURL) {
			return fmt.Errorf("reconcile pending PR update %s: repository checkout %q origin %q does not match tracked PR identity", key, pendingRepoDir, gotOriginURL)
		}
		originSHA, exists, lsErr := gitLSRemoteOriginBranch(ctx, pendingRepoDir, pr.Branch)
		if lsErr != nil {
			return fmt.Errorf("reconcile pending PR update %s: inspect origin/%s: %w", key, pr.Branch, lsErr)
		}
		if exists && originSHA == pendingUpd {
			prevLease := strings.TrimSpace(pr.OriginCommitSHA)
			if prevLease == "" {
				prevLease = strings.TrimSpace(pr.CommitSHA)
			}
			if prevLease != "" && prevLease != pendingUpd {
				if casErr := gitCompareAndSwapRemoteTrackingRef(ctx, pendingRepoDir, "origin", pr.Branch, pendingUpd, prevLease); casErr != nil {
					return fmt.Errorf("reconcile pending PR update %s: advance stale tracking ref: %w", key, casErr)
				}
			}
			if strings.TrimSpace(pr.CommitSHA) != pendingUpd {
				// Never inherit prior commit's VerifiedInputs / challenger approval or StepScopeDigest
				// onto a newly adopted interrupted-push commit; force deterministic re-verification.
				pr.VerifiedInputs = nil
				pr.StepScopeDigest = ""
			}
			pr.OriginCommitSHA = pendingUpd
			pr.CommitSHA = pendingUpd
			if treeSHA := gitCommitTreeSHA(ctx, pendingRepoDir, pendingUpd); treeSHA != "" {
				pr.VerifiedTreeSHA = treeSHA
			}
		}
	}
	pr.PendingUpdateSHA = ""
	pr.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
	return nil
}

func gitOriginMatchesTrackedPR(ctx context.Context, repoRoot string, pr TrackedPR) bool {
	if pr.OriginCommitSHA != "" && strings.TrimSpace(pr.OriginCommitSHA) != strings.TrimSpace(pr.CommitSHA) {
		return false
	}
	gotOrigin, err := gitutil.SanitizedOriginURL(ctx, repoRoot)
	if err != nil || !originMatchesTrackedPR(pr, gotOrigin) {
		return false
	}
	if !gitOriginBranchMatchesCommit(ctx, repoRoot, pr.Branch, pr.CommitSHA) {
		return false
	}
	baseBranch := strings.TrimSpace(pr.BaseBranch)
	if baseBranch == "" {
		return false
	}
	localBaseSHA := gitBranchCommitSHA(ctx, repoRoot, baseBranch)
	if localBaseSHA == "" {
		return false
	}
	return gitOriginBranchMatchesCommit(ctx, repoRoot, baseBranch, localBaseSHA)
}

func hasPositiveOriginIdentity(pr TrackedPR, curOriginURL string) bool {
	cur := strings.TrimSpace(curOriginURL)
	if cur == "" {
		return false
	}
	if rec := strings.TrimSpace(pr.OriginRemoteURL); rec != "" {
		return rec == cur
	}
	curSpec := gitutil.GHRepoSpecifier(cur)
	if curSpec == "" {
		return false
	}
	if prSpec := gitutil.GHRepoSpecifierFromPRURL(pr.PRURL); prSpec != "" {
		return curSpec == prSpec
	}
	return false
}

func parsePRNumber(prURL string) (int, bool) {
	u := strings.TrimSpace(prURL)
	idx := strings.LastIndex(u, "/pull/")
	if idx < 0 {
		return 0, false
	}
	rest := u[idx+len("/pull/"):]
	for i := 0; i < len(rest); i++ {
		if rest[i] < '0' || rest[i] > '9' {
			rest = rest[:i]
			break
		}
	}
	if rest == "" {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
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
func verifyPendingCheckoutIdentity(ctx context.Context, pendingRepoDir, wantOriginURL, originCommitSHA string) (string, error) {
	if pendingRepoDir == "" {
		return "", fmt.Errorf("repository checkout %q is unavailable; cannot safely verify pending PR creation", pendingRepoDir)
	}
	if rootErr := gitutil.VerifyWorktreeRoot(ctx, pendingRepoDir); rootErr != nil {
		return "", fmt.Errorf("%w; cannot safely verify pending PR creation", rootErr)
	}
	gotOriginURL, originErr := gitutil.SanitizedOriginURL(ctx, pendingRepoDir)
	if originErr != nil {
		return "", fmt.Errorf("repository checkout %q origin lookup failed: %w; cannot safely verify pending PR creation", pendingRepoDir, originErr)
	}
	wantOrigin := strings.TrimSpace(wantOriginURL)
	if wantOrigin != "" && gotOriginURL != wantOrigin {
		return "", fmt.Errorf("repository checkout %q origin %q does not match recorded origin %q; cannot safely verify pending PR creation", pendingRepoDir, gotOriginURL, wantOrigin)
	}
	if wantOrigin == "" && strings.TrimSpace(originCommitSHA) != "" && gotOriginURL == "" {
		return "", fmt.Errorf("repository checkout %q has no origin remote matching pushed commit %s; cannot safely verify pending PR creation", pendingRepoDir, gitutil.ShortSHA(originCommitSHA))
	}
	return gotOriginURL, nil
}

func matchTrackedPriorPR(
	candURL, candBase string,
	priorClosedURL, priorClosedBase string,
	priorTrackedClosedURL, priorTrackedClosedBase string,
	historical []HistoricalPR,
) (matched bool, baseMismatch bool, expectedBase string) {
	u := strings.TrimSpace(candURL)
	if u == "" {
		return false, false, ""
	}
	if priorClosedURL != "" && u == priorClosedURL {
		if priorClosedBase != "" && candBase != priorClosedBase {
			return true, true, priorClosedBase
		}
		return true, false, priorClosedBase
	}
	if priorTrackedClosedURL != "" && u == priorTrackedClosedURL {
		if priorTrackedClosedBase != "" && candBase != priorTrackedClosedBase {
			return true, true, priorTrackedClosedBase
		}
		return true, false, priorTrackedClosedBase
	}
	for _, h := range historical {
		if strings.TrimSpace(h.URL) == u {
			if h.BaseBranch != "" && candBase != h.BaseBranch {
				return true, true, h.BaseBranch
			}
			return true, false, h.BaseBranch
		}
	}
	return false, false, ""
}

func hasHistoricalPRURL(historical []HistoricalPR, candURL string) bool {
	u := strings.TrimSpace(candURL)
	if u == "" {
		return false
	}
	for _, h := range historical {
		if strings.TrimSpace(h.URL) == u {
			return true
		}
	}
	return false
}

func persistPendingPushedPR(
	ctx context.Context,
	ckpt *Checkpoint,
	sharedSync *sharedCheckpointSync,
	absStateDir string,
	tgt RepoTarget,
	wantPack model.PackID,
	gateReleaseVersion string,
	headSHA string,
	stepID string,
	wave int,
	branch string,
	baseBranch string,
	commitSHA string,
	pushedSHA string,
	treeSHA string,
	stepScopeDigest string,
	originRemoteURL string,
	verifiedInputs *MigrationInputKey,
	nowFn func() time.Time,
) (bool, error) {
	cleanPushed := strings.TrimSpace(pushedSHA)
	pendingSHA := cleanPushed
	if pendingSHA == "" {
		pendingSHA = strings.TrimSpace(commitSHA)
	}
	if ckpt == nil || pendingSHA == "" || strings.TrimSpace(branch) == "" {
		return false, nil
	}
	originRemoteURL = strings.TrimSpace(originRemoteURL)
	if originRemoteURL == "" && cleanPushed != "" {
		gotOrigin, originErr := gitutil.SanitizedOriginURL(ctx, tgt.Path)
		if originErr != nil {
			return false, fmt.Errorf("resolve origin remote before persisting pending PR %s: %w", stepID, originErr)
		}
		if gotOrigin == "" {
			return false, fmt.Errorf("refusing to persist pending PR %s without origin remote identity", stepID)
		}
		originRemoteURL = gotOrigin
	}
	key := PRKey(tgt.ID, stepID)
	prev, existed := ckpt.PRs[key]
	prevPRsOpened := ckpt.Usage.PRsOpened
	prevUpdatedAt := ckpt.UpdatedAt
	sameRepoHead := existed &&
		(prev.RepoPath == "" || prev.RepoPath == tgt.Path) &&
		prev.Branch == branch
	sameRepoBranch := sameRepoHead &&
		(prev.BaseBranch == "" || prev.BaseBranch == baseBranch)
	hasTrackedRemote := existed && hasTrackedRemoteIdentity(prev)
	wasOriginBound := existed && (strings.TrimSpace(prev.OriginRemoteURL) != "" || strings.TrimSpace(prev.OriginCommitSHA) != "")
	if hasTrackedRemote && (originRemoteURL != "" || wasOriginBound) && !originMatchesTrackedPR(prev, originRemoteURL) {
		return false, fmt.Errorf("refusing to persist pending PR %s: origin %q does not match tracked PR origin %q", key, originRemoteURL, prev.OriginRemoteURL)
	}
	// Decide whether to persist a reservation at callback time using the current origin identity:
	// a genuinely remoteless repository (empty origin, not pushed, and not previously origin-bound)
	// cannot create a GitHub PR, so skipping reservation prevents stranding fleet checkpoints even
	// if origin was removed mid-migration.
	if originRemoteURL == "" && cleanPushed == "" && !wasOriginBound {
		return false, nil
	}
	status := PRStatusLocalBranch
	prURL := ""
	priorClosedURL := ""
	priorClosedBase := ""
	if sameRepoBranch && hasTrackedRemote && (prev.Status == PRStatusMerged || prev.Status == PRStatusClosed) {
		status = prev.Status
		prURL = prev.PRURL
	} else if !sameRepoBranch && hasTrackedRemote && prev.Status == PRStatusClosed && strings.TrimSpace(prev.PRURL) != "" {
		// Retain prior closed PR URL & base separately across a cross-base replacement attempt
		// so confirmed absence restores reopen tracking instead of stranding the closed receipt.
		priorClosedURL = strings.TrimSpace(prev.PRURL)
		priorClosedBase = strings.TrimSpace(prev.BaseBranch)
	}
	originLeaseSHA := cleanPushed
	sameHeadOrVerifiedRelocation := sameRepoHead ||
		(existed && prev.Branch == branch && hasPositiveOriginIdentity(prev, originRemoteURL))
	if originLeaseSHA == "" && sameHeadOrVerifiedRelocation && hasTrackedRemote && originRemoteURL != "" && originMatchesTrackedPR(prev, originRemoteURL) {
		originLeaseSHA = strings.TrimSpace(prev.OriginCommitSHA)
		if originLeaseSHA == "" && (prev.Status == PRStatusMerged || prev.Status == PRStatusClosed) {
			originLeaseSHA = strings.TrimSpace(prev.CommitSHA)
		}
	}
	baselinePRNum := 0
	if originRemoteURL != "" && cleanPushed == "" && (!existed || prev.LastRemotePRNum == 0) {
		preList, listErr := queryRemotePRsForBranch(ctx, tgt.Path, originRemoteURL, branch)
		if listErr != nil {
			return false, fmt.Errorf("inspect existing remote PRs for %s before creating PR: %w", branch, listErr)
		}
		for i := range preList {
			cand := &preList[i]
			if cand.IsCrossRepository || cand.HeadRefName != branch {
				continue
			}
			if cand.State == "MERGED" || cand.State == "CLOSED" {
				if n, ok := parsePRNumber(cand.URL); ok && n > baselinePRNum {
					baselinePRNum = n
				}
			}
		}
	}
	hadPending := existed && (prev.Status == PRStatusOpened || strings.TrimSpace(prev.PendingCreateSHA) != "")
	if _, err := ckpt.UpsertPR(TrackedPR{
		RepoID:                tgt.ID,
		RepoPath:              tgt.Path,
		Policy:                tgt.Policy,
		Pack:                  wantPack,
		GateReleaseVersion:    gateReleaseVersion,
		BaseCommitSHA:         headSHA,
		StepID:                stepID,
		Wave:                  wave,
		Branch:                branch,
		BaseBranch:            baseBranch,
		CommitSHA:             commitSHA,
		OriginCommitSHA:       originLeaseSHA,
		OriginRemoteURL:       originRemoteURL,
		PendingCreateSHA:      pendingSHA,
		PriorClosedPRURL:      priorClosedURL,
		PriorClosedBaseBranch: priorClosedBase,
		LastRemotePRNum:       baselinePRNum,
		VerifiedTreeSHA:       treeSHA,
		StepScopeDigest:       stepScopeDigest,
		VerifiedInputs:        verifiedInputs,
		PRURL:                 prURL,
		Status:                status,
		UpdatedAt:             nowFn().UTC().Format(time.RFC3339),
	}); err != nil {
		return false, err
	}
	reservedBudget := false
	if !hadPending {
		if ckpt.Budget.MaxOpenPRs > 0 {
			var resPRs int
			if sharedSync == nil {
				now := nowFn()
				ckpt.ReapExpiredLeases(now)
				var sumErr error
				_, _, resPRs, sumErr = ckpt.sumLeaseReservations("", now)
				if sumErr != nil {
					if existed {
						ckpt.PRs[key] = prev
					} else {
						delete(ckpt.PRs, key)
					}
					return false, sumErr
				}
			}
			activeNeed := 1
			if status == PRStatusOpened || strings.TrimSpace(pendingSHA) != "" {
				activeNeed = 0
			}
			if addSumExceeds(ckpt.activePRBudgetUsed(), resPRs, activeNeed, ckpt.Budget.MaxOpenPRs) ||
				addSumExceeds(ckpt.Usage.PRsOpened, resPRs, 1, ckpt.Budget.MaxOpenPRs) {
				if existed {
					ckpt.PRs[key] = prev
				} else {
					delete(ckpt.PRs, key)
				}
				return false, fmt.Errorf("max_open_prs budget (%d) exhausted before creating PR %s", ckpt.Budget.MaxOpenPRs, stepID)
			}
		}
		ckpt.Usage.PRsOpened++
		reservedBudget = true
	}
	ckpt.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
	if saveErr := ckpt.Save(absStateDir); saveErr != nil {
		if existed {
			ckpt.PRs[key] = prev
		} else {
			delete(ckpt.PRs, key)
		}
		ckpt.Usage.PRsOpened = prevPRsOpened
		ckpt.UpdatedAt = prevUpdatedAt
		return false, saveErr
	}
	if sharedSync != nil {
		if syncErr := sharedSync.persistPendingPRCtx(ctx, key, ckpt.PRs[key], hadPending, nowFn); syncErr != nil {
			if existed {
				ckpt.PRs[key] = prev
			} else {
				delete(ckpt.PRs, key)
			}
			ckpt.Usage.PRsOpened = prevPRsOpened
			ckpt.UpdatedAt = prevUpdatedAt
			_ = ckpt.Save(absStateDir)
			return false, syncErr
		}
	}
	return reservedBudget, nil
}

func persistPendingUpdateSHA(ctx context.Context, ckpt *Checkpoint, sharedSync *sharedCheckpointSync, absStateDir, key, targetSHA string, nowFn func() time.Time) error {
	if ckpt == nil || strings.TrimSpace(targetSHA) == "" {
		return nil
	}
	prev, ok := ckpt.PRs[key]
	if !ok {
		return nil
	}
	prevUpdatedAt := ckpt.UpdatedAt
	next := prev
	next.PendingUpdateSHA = strings.TrimSpace(targetSHA)
	next.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
	ckpt.PRs[key] = next
	ckpt.UpdatedAt = next.UpdatedAt
	if err := ckpt.Save(absStateDir); err != nil {
		ckpt.PRs[key] = prev
		ckpt.UpdatedAt = prevUpdatedAt
		return err
	}
	if sharedSync != nil {
		if syncErr := sharedSync.persistPendingUpdateCtx(ctx, key, targetSHA, next, true, nowFn); syncErr != nil {
			ckpt.PRs[key] = prev
			ckpt.UpdatedAt = prevUpdatedAt
			_ = ckpt.Save(absStateDir)
			return syncErr
		}
	}
	return nil
}

func syncAlreadyOpenedBranchWithOrigin(
	ctx context.Context,
	repoRoot string,
	branch string,
	baseBranch string,
	prevPR TrackedPR,
	priorLocalSHA string,
	newBaseCommitSHA string,
	newCommitSHA string,
	newTreeSHA string,
	openPRs bool,
	beforePush func(targetSHA string) error,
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

	hasOrigin := gitHasOriginRemote(ctx, repoRoot)
	if !openPRs {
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
	if !hasOrigin {
		prevCommitSHA := strings.TrimSpace(prevPR.CommitSHA)
		if strings.TrimSpace(prevPR.OriginRemoteURL) != "" || strings.TrimSpace(prevPR.OriginCommitSHA) != "" {
			return "", "", fmt.Errorf("refusing to update already-opened PR branch %q under --open-prs: git remote \"origin\" is missing (cannot verify or publish commit %s)", branch, gitutil.ShortSHA(newCommitSHA))
		}
		if canFastRestoreCommit(ctx, repoRoot, prevCommitSHA, prevPR, newBaseCommitSHA, newCommitSHA, newTreeSHA) {
			if casErr := gitCompareAndSwapBranchRef(ctx, repoRoot, branch, prevCommitSHA, newCommitSHA); casErr == nil {
				return prevCommitSHA, "", nil
			}
		}
		if prevCommitSHA != "" && newCommitSHA == prevCommitSHA {
			return prevCommitSHA, "", nil
		}
		return "", "", fmt.Errorf("refusing to publish changed commit %s for already-opened PR branch %q under --open-prs without git remote \"origin\"", gitutil.ShortSHA(newCommitSHA), branch)
	}

	gotOriginURL, originErr := gitutil.SanitizedOriginURL(ctx, repoRoot)
	if originErr != nil {
		return "", "", fmt.Errorf("refusing to update already-opened PR branch %q: resolve origin remote: %w", branch, originErr)
	}
	if !originMatchesTrackedPR(prevPR, gotOriginURL) {
		return "", "", fmt.Errorf("refusing to update already-opened PR branch %q: origin %q does not match recorded PR origin %q", branch, gotOriginURL, prevPR.OriginRemoteURL)
	}

	expectedLeaseSHA := strings.TrimSpace(prevPR.OriginCommitSHA)
	if expectedLeaseSHA == "" {
		expectedLeaseSHA = strings.TrimSpace(prevPR.CommitSHA)
	}
	if expectedLeaseSHA == "" {
		return "", "", fmt.Errorf("refusing to push already-opened branch %q to origin without a recorded origin commit SHA (lease unavailable)", branch)
	}

	originSHA, exists, lsErr := gitLSRemoteOriginBranch(ctx, repoRoot, branch)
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
	baseBranch = strings.TrimSpace(baseBranch)
	if baseBranch == "" {
		return "", "", fmt.Errorf("refusing to update origin/%s: missing base branch for origin-base verification", branch)
	}
	localBaseSHA := gitBranchCommitSHA(ctx, repoRoot, baseBranch)
	if localBaseSHA == "" {
		return "", "", fmt.Errorf("refusing to update origin/%s: local base branch %s missing", branch, baseBranch)
	}
	originBaseSHA, baseExists, baseLSErr := gitLSRemoteOriginBranch(ctx, repoRoot, baseBranch)
	if baseLSErr != nil {
		return "", "", fmt.Errorf("inspect origin/%s before updating opened PR %s: %w", baseBranch, branch, baseLSErr)
	}
	if !baseExists || originBaseSHA != localBaseSHA {
		return "", "", fmt.Errorf("refusing to push %s: base branch %s (%s) is not present on origin at the same commit", branch, baseBranch, gitutil.ShortSHA(localBaseSHA))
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

	if beforePush != nil {
		if hookErr := beforePush(newCommitSHA); hookErr != nil {
			return "", "", fmt.Errorf("persist pending update reservation for %s before force-with-lease push: %w", branch, hookErr)
		}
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
