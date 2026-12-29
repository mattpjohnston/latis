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
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/output"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/probe"
)

// DefaultObservationMaxAge is the default maximum allowed age for live probe observations
// during rollout verification.
const DefaultObservationMaxAge = 15 * time.Minute

var errRolloutFreshnessChanged = errors.New("observation freshness changed before checkpoint commit")

// ProbeObservation bundles a live probe report with the timestamp when the observation began.
type ProbeObservation struct {
	Report     *probe.Report
	ObservedAt time.Time
}

// ProbeFunc executes (or injects in hermetic tests) live endpoint probes for rollout verification.
type ProbeFunc func(ctx context.Context, targets []probe.Target, opts probe.Options, pol policy.Policy) (*ProbeObservation, error)

// VerifyRolloutOptions configures `fleet.VerifyRollout`.
type VerifyRolloutOptions struct {
	StateDir    string
	RepoID      string
	MaxAge      time.Duration
	Insecure    bool
	Timeout     time.Duration
	Concurrency int
	Vantage     probe.Vantage
	Version     string
	Progress    io.Writer
	EventWriter io.Writer
	Emitter     *migrate.EventEmitter
	RunID       string

	// Optional dependency hooks for hermetic testing. Nil uses standard OS defaults.
	ProbeFunc ProbeFunc
	Now       func() time.Time
}

// RolloutRepoOutcome records the fail-closed verification decision for one repository.
type RolloutRepoOutcome struct {
	RepoID                    string     `json:"repo_id"`
	PreviousStatus            RepoStatus `json:"previous_status"`
	Status                    RepoStatus `json:"status"`
	Verified                  bool       `json:"verified"`
	Reason                    string     `json:"reason,omitempty"`
	ObservedAt                string     `json:"observed_at,omitempty"`
	ObservationAgeSeconds     *int64     `json:"observation_age_seconds,omitempty"`
	ObservationStale          bool       `json:"observation_stale,omitempty"`
	RepoCommitTime            string     `json:"repo_commit_time,omitempty"`
	TargetsProbed             int        `json:"targets_probed,omitempty"`
	Reachable                 int        `json:"reachable,omitempty"`
	Unreachable               int        `json:"unreachable,omitempty"`
	RemainingFindings         int        `json:"remaining_findings,omitempty"`
	RemainingRules            []string   `json:"remaining_rules,omitempty"`
	VerifiedObservationDigest string     `json:"verified_observation_digest,omitempty"`
}

// RolloutReport is the structured result of `latis fleet verify-rollout`.
type RolloutReport struct {
	FleetName       string               `json:"fleet_name"`
	StateDir        string               `json:"state_dir"`
	MaxAgeSeconds   int64                `json:"max_age_seconds"`
	ReposChecked    int                  `json:"repos_checked"`
	ReposVerified   int                  `json:"repos_verified"`
	ReposUnverified int                  `json:"repos_unverified"`
	Outcomes        []RolloutRepoOutcome `json:"outcomes"`
	ElapsedMS       float64              `json:"elapsed_ms"`
}

// HasFailures reports whether any checked repository failed rollout verification.
func (r *RolloutReport) HasFailures() bool {
	if r == nil {
		return false
	}
	return r.ReposUnverified > 0
}

// ObservationDigest computes the canonical SHA-256 hex digest of a ProbeSummary's
// observable probe facts, binding finding counts, rules, targets, timestamps, and artifact digests.
func ObservationDigest(ps *ProbeSummary) string {
	if ps == nil {
		return ""
	}
	rules := slices.Clone(ps.FindingRules)
	sort.Strings(rules)
	targets := slices.Clone(ps.TargetSpecs)
	sort.Strings(targets)
	payload := struct {
		EndpointsDiscovered      int      `json:"endpoints_discovered"`
		TargetsProbed            int      `json:"targets_probed"`
		Reachable                int      `json:"reachable"`
		Unreachable              int      `json:"unreachable"`
		DriftFindings            int      `json:"drift_findings"`
		ActiveFindings           int      `json:"active_findings"`
		FindingRules             []string `json:"finding_rules,omitempty"`
		ObservedAt               string   `json:"observed_at,omitempty"`
		ObservationMaxAgeSeconds int64    `json:"observation_max_age_seconds,omitempty"`
		Stale                    bool     `json:"stale"`
		InsecureSkipVerify       bool     `json:"insecure_skip_verify"`
		Vantage                  string   `json:"vantage,omitempty"`
		TargetSpecs              []string `json:"target_specs,omitempty"`
		CBOMSHA256               string   `json:"cbom_sha256,omitempty"`
		SARIFSHA256              string   `json:"sarif_sha256,omitempty"`
	}{
		EndpointsDiscovered:      ps.EndpointsDiscovered,
		TargetsProbed:            ps.TargetsProbed,
		Reachable:                ps.Reachable,
		Unreachable:              ps.Unreachable,
		DriftFindings:            ps.DriftFindings,
		ActiveFindings:           ps.ActiveFindings,
		FindingRules:             rules,
		ObservedAt:               ps.ObservedAt,
		ObservationMaxAgeSeconds: ps.ObservationMaxAgeSeconds,
		Stale:                    ps.Stale,
		InsecureSkipVerify:       ps.InsecureSkipVerify,
		Vantage:                  ps.Vantage,
		TargetSpecs:              targets,
		CBOMSHA256:               ps.CBOMSHA256,
		SARIFSHA256:              ps.SARIFSHA256,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	return sha256HexBytes(b)
}

func writeLiveArtifactPair(absStateDir, repoID string, pRep *probe.Report, pol policy.Policy, version string) (cbomRel, cbomSHA, sarifRel, sarifSHA string, err error) {
	if pRep == nil || pRep.Scan == nil {
		return "", "", "", "", nil
	}
	if pRep.Scan.Repo == "" {
		pRep.Scan.Repo = repoID
	}
	liveBytes, lErr := output.RenderCBOM(pRep.Scan, version)
	if lErr != nil {
		return "", "", "", "", fmt.Errorf("render repo %s live CBOM: %w", repoID, lErr)
	}
	cbomSHA = sha256HexBytes(liveBytes)
	cbomRel = path.Join("cboms", "live", repoID+"."+cbomSHA[:16]+".cbom.json")

	liveSARIFBytes, sErr := output.RenderSARIFForPack(pRep.Scan.ActiveFindings, version, pol.EffectivePack())
	if sErr != nil {
		return "", "", "", "", fmt.Errorf("render repo %s live SARIF: %w", repoID, sErr)
	}
	sarifSHA = sha256HexBytes(liveSARIFBytes)
	sarifRel = path.Join("sarif", "live", repoID+"."+sarifSHA[:16]+".sarif")

	createdCBOM := !confinedArtifactExists(absStateDir, cbomRel)
	if wErr := writeConfinedArtifact(absStateDir, cbomRel, liveBytes); wErr != nil {
		return "", "", "", "", fmt.Errorf("write repo %s live CBOM: %w", repoID, wErr)
	}
	if wErr := writeConfinedArtifact(absStateDir, sarifRel, liveSARIFBytes); wErr != nil {
		if createdCBOM {
			removeConfinedArtifactBestEffort(absStateDir, cbomRel)
		}
		return "", "", "", "", fmt.Errorf("write repo %s live SARIF: %w", repoID, wErr)
	}
	return cbomRel, cbomSHA, sarifRel, sarifSHA, nil
}

func confinedArtifactExists(stateDir, relPath string) bool {
	cleanRel, err := validateArtifactRelPath(relPath)
	if err != nil {
		return false
	}
	root, err := openConfinedRootNoFollow(stateDir, false)
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()
	_, statErr := root.Lstat(cleanRel)
	return statErr == nil
}

func removeConfinedArtifactBestEffort(stateDir, relPath string) {
	cleanRel, err := validateArtifactRelPath(relPath)
	if err != nil {
		return
	}
	root, err := openConfinedRootNoFollow(stateDir, false)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()
	_ = root.Remove(cleanRel)
}

// VerifyRollout re-probes awaiting-rollout (or explicitly selected) repositories and promotes
// awaiting_rollout -> runtime_verified ONLY when the live probe observation is valid, fresh
// (<= maxAge measured from probe start), not predating the repo's commit timestamp, bound to
// an unchanged HEAD and matching vantage, covers the union of persisted and newly discovered
// targets, is fully reachable, and is finding-free.
func VerifyRollout(ctx context.Context, opts VerifyRolloutOptions) (report *RolloutReport, runErr error) {
	return verifyRolloutWithRollupBuilder(ctx, opts, buildAndWriteEstateRollupArtifacts)
}

func verifyRolloutWithRollupBuilder(
	ctx context.Context,
	opts VerifyRolloutOptions,
	buildRollup func(string, *Checkpoint, map[string]bool) (*RollupArtifacts, error),
) (report *RolloutReport, runErr error) {
	if buildRollup == nil {
		buildRollup = buildAndWriteEstateRollupArtifacts
	}
	if ctx == nil {
		ctx = context.Background()
	}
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
		status := "ok"
		errMsg := ""
		if runErr != nil {
			status = "error"
			errMsg = runErr.Error()
		} else if report != nil && report.HasFailures() {
			status = "failed"
		}
		payload := map[string]any{
			"scope":           "fleet-verify-rollout",
			"status":          status,
			"elapsed_ms":      float64(time.Since(start).Microseconds()) / 1000.0,
			"stream_complete": true,
		}
		if errMsg != "" {
			payload["error"] = errMsg
		}
		if report != nil {
			payload["repos_checked"] = report.ReposChecked
			payload["repos_verified"] = report.ReposVerified
			payload["repos_unverified"] = report.ReposUnverified
		}
		emitter.Emit(migrate.EventRunCompleted, "", "", 0, payload)
	}()

	maxAge := opts.MaxAge
	if maxAge < 0 {
		return nil, fmt.Errorf("invalid --max-age %s (must be >= 1s)", maxAge)
	}
	if maxAge == 0 {
		maxAge = DefaultObservationMaxAge
	}
	if maxAge < time.Second {
		return nil, fmt.Errorf("invalid --max-age %s (must be >= 1s)", maxAge)
	}
	if maxAge%time.Second != 0 {
		return nil, fmt.Errorf("invalid --max-age %s (must be a whole number of seconds)", maxAge)
	}
	maxAgeSeconds := int64(maxAge / time.Second)
	if opts.Timeout < 0 {
		return nil, fmt.Errorf("invalid --timeout %s (must be >= 0)", opts.Timeout)
	}
	if opts.Concurrency < 0 {
		return nil, fmt.Errorf("invalid --concurrency %d (must be >= 0)", opts.Concurrency)
	}
	if opts.Vantage != "" && !opts.Vantage.IsValid() {
		return nil, fmt.Errorf("invalid --vantage %q (valid: external, internal)", opts.Vantage)
	}
	repoFilter := strings.TrimSpace(opts.RepoID)
	if repoFilter != "" {
		if err := ValidateRepoID(repoFilter); err != nil {
			return nil, fmt.Errorf("invalid --repo: %w", err)
		}
	}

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

	releaseInitLock, initLockErr := acquireStateDirLock(ctx, absStateDir)
	if initLockErr != nil {
		return nil, initLockErr
	}
	ckpt, loadErr := LoadCheckpoint(absStateDir)
	releaseInitLock()
	if loadErr != nil {
		return nil, loadErr
	}

	var candidates []RepoCheckpoint
	if repoFilter != "" {
		rc, ok := ckpt.Repos[repoFilter]
		if !ok {
			return nil, fmt.Errorf("repo %q not found in fleet checkpoint %s", repoFilter, absStateDir)
		}
		candidates = append(candidates, rc)
	} else {
		for _, rc := range ckpt.SortedRepos() {
			if rc.hasPendingRollout() || rc.Status == RepoRuntimeVerified {
				candidates = append(candidates, rc)
			}
		}
	}

	emitter.Emit(migrate.EventRunStarted, "", "", 0, map[string]any{
		"scope":           "fleet-verify-rollout",
		"fleet":           ckpt.FleetName,
		"repos":           len(candidates),
		"max_age_seconds": maxAgeSeconds,
	})

	version := strings.TrimSpace(opts.Version)
	if version == "" {
		version = "0.1.0-dev"
	}
	probeFn := opts.ProbeFunc
	if probeFn == nil {
		probeFn = func(pCtx context.Context, targets []probe.Target, pOpts probe.Options, pol policy.Policy) (*ProbeObservation, error) {
			// Record observation timestamp BEFORE running probes so batch freshness checks
			// conservatively bound the oldest probe in the batch.
			observedAt := nowFn().UTC()
			pRep, pErr := probe.Run(pCtx, targets, pOpts, pol)
			if pErr != nil {
				return nil, pErr
			}
			return &ProbeObservation{
				Report:     pRep,
				ObservedAt: observedAt,
			}, nil
		}
	}

	rep := &RolloutReport{
		FleetName:     ckpt.FleetName,
		StateDir:      absStateDir,
		MaxAgeSeconds: maxAgeSeconds,
		Outcomes:      make([]RolloutRepoOutcome, 0, len(candidates)),
	}

	for _, rc := range candidates {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		rep.ReposChecked++
		origHeadSHA := rc.HeadSHA
		origStatus := rc.Status
		prevStatus := rc.Status
		outcome := RolloutRepoOutcome{
			RepoID:         rc.RepoID,
			PreviousStatus: prevStatus,
			Status:         prevStatus,
		}
		var nextProbe *ProbeSummary

		commitRepoLocked := func(applyFn func(diskRC *RepoCheckpoint, now time.Time) error) (RepoStatus, error) {
			var (
				updatedStatus RepoStatus
				probeChanged  bool
				snapshotCkpt  *Checkpoint
			)
			if err := func() error {
				releaseTxLock, txLockErr := acquireStateDirLock(ctx, absStateDir)
				if txLockErr != nil {
					return txLockErr
				}
				defer releaseTxLock()
				diskCkpt, reloadErr := LoadCheckpoint(absStateDir)
				if reloadErr != nil {
					return reloadErr
				}
				diskRC, ok := diskCkpt.Repos[rc.RepoID]
				if !ok {
					return fmt.Errorf("repo %q was removed from fleet checkpoint during rollout verification", rc.RepoID)
				}
				if diskRC.HeadSHA != origHeadSHA || diskRC.Status != origStatus {
					return fmt.Errorf("repo %q changed in fleet checkpoint during rollout verification (head %s -> %s, status %s -> %s)",
						rc.RepoID, gitutil.ShortSHA(origHeadSHA), gitutil.ShortSHA(diskRC.HeadSHA), origStatus, diskRC.Status)
				}
				priorProbe := diskRC.Probe
				if err := applyFn(&diskRC, nowFn().UTC()); err != nil {
					return err
				}
				probeChanged = !reflect.DeepEqual(priorProbe, diskRC.Probe)
				diskCkpt.Repos[rc.RepoID] = diskRC
				diskCkpt.UpdatedAt = diskRC.UpdatedAt
				if probeChanged {
					// Invalidate the prior rollup atomically with the repo update so a crash or
					// failed rebuild never leaves stale estate readiness beside a changed probe.
					diskCkpt.Rollup = nil
				}
				// Persist status transitions (including runtime_verified -> awaiting_rollout downgrades)
				// BEFORE rebuilding the estate rollup so an unrelated CBOM error never leaves a failing repo promoted.
				if saveErr := diskCkpt.Save(absStateDir); saveErr != nil {
					return saveErr
				}
				updatedStatus = diskRC.Status
				if probeChanged {
					snapshotCkpt = diskCkpt
				}
				return nil
			}(); err != nil {
				return "", err
			}
			if !probeChanged || snapshotCkpt == nil {
				return updatedStatus, nil
			}
			// Build rollup artifacts outside the short checkpoint lock so large estates never stall lease renewals.
			rollupArt, rollupErr := buildRollup(absStateDir, snapshotCkpt, nil)
			if rollupErr != nil {
				return updatedStatus, rollupErr
			}
			publishErr := func() error {
				releaseTxLock, txLockErr := acquireStateDirLock(ctx, absStateDir)
				if txLockErr != nil {
					return txLockErr
				}
				defer releaseTxLock()
				diskCkpt, reloadErr := LoadCheckpoint(absStateDir)
				if reloadErr != nil {
					return reloadErr
				}
				diskCkpt.Rollup = rollupArt
				diskCkpt.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
				return diskCkpt.Save(absStateDir)
			}()
			if publishErr != nil {
				return updatedStatus, publishErr
			}
			return updatedStatus, nil
		}

		failOutcome := func(reason string, markStale bool, obsTime time.Time) error {
			outcome.Verified = false
			outcome.Reason = reason
			outcome.ObservationStale = markStale
			if !obsTime.IsZero() {
				outcome.ObservedAt = obsTime.UTC().Format(time.RFC3339Nano)
			}
			updatedStatus, saveErr := commitRepoLocked(func(diskRC *RepoCheckpoint, now time.Time) error {
				// Never overwrite an unresolved repo-code failure/plateau/deferral status or its probe metadata.
				if diskRC.Status == RepoRuntimeVerified || diskRC.Status == RepoAwaitingRollout {
					if diskRC.Status == RepoRuntimeVerified && len(diskRC.AwaitingRolloutSteps) == 0 && len(diskRC.RuntimeVerifiedSteps) > 0 {
						diskRC.AwaitingRolloutSteps = slices.Clone(diskRC.RuntimeVerifiedSteps)
						diskRC.RuntimeVerifiedSteps = nil
					}
					diskRC.Status = RepoAwaitingRollout
					diskRC.RolloutPending = true
					diskRC.Error = reason
					diskRC.RolloutVerification = nil
					if nextProbe != nil {
						copiedProbe := *nextProbe
						copiedProbe.FindingRules = slices.Clone(nextProbe.FindingRules)
						copiedProbe.TargetSpecs = slices.Clone(nextProbe.TargetSpecs)
						copiedProbe.Stale = markStale
						copiedProbe.ObservationMaxAgeSeconds = maxAgeSeconds
						diskRC.Probe = &copiedProbe
					} else if diskRC.Probe != nil {
						copiedProbe := *diskRC.Probe
						copiedProbe.FindingRules = slices.Clone(diskRC.Probe.FindingRules)
						copiedProbe.TargetSpecs = slices.Clone(diskRC.Probe.TargetSpecs)
						copiedProbe.Stale = markStale
						copiedProbe.ObservationMaxAgeSeconds = maxAgeSeconds
						diskRC.Probe = &copiedProbe
					}
				}
				diskRC.UpdatedAt = now.Format(time.RFC3339)
				return nil
			})
			if saveErr != nil {
				return saveErr
			}
			outcome.Status = updatedStatus
			rep.ReposUnverified++
			rep.Outcomes = append(rep.Outcomes, outcome)
			logFleetProgress(opts.Progress, "latis fleet verify-rollout: [%s] unverified (%s)", rc.RepoID, reason)
			return nil
		}

		// Never probe or overwrite rc.Probe for an unresolved repo-code failure/plateau/pending/deferred repo;
		// doing so would erase unreachable-probe evidence before the repo finishes migrating.
		if rc.Status != RepoAwaitingRollout && rc.Status != RepoRuntimeVerified {
			if saveErr := failOutcome(fmt.Sprintf("repo status %q cannot transition to runtime_verified", rc.Status), false, time.Time{}); saveErr != nil {
				return nil, saveErr
			}
			continue
		}

		polName := rc.Policy
		if polName == "" {
			polName = ckpt.Policy
		}
		pol, polErr := policy.Default(polName)
		if polErr != nil {
			if saveErr := failOutcome(fmt.Sprintf("invalid repo policy %q: %v", polName, polErr), false, time.Time{}); saveErr != nil {
				return nil, saveErr
			}
			continue
		}
		pol.Pack = effectivePack(rc.Pack)

		var discovered []probe.DiscoveredTarget
		if info, statErr := os.Stat(rc.RepoPath); statErr == nil && info.IsDir() {
			disc, discErr := (probe.DiscoverOptions{Pack: pol.EffectivePack()}).Discover(rc.RepoPath)
			if discErr != nil {
				if saveErr := failOutcome(fmt.Sprintf("endpoint discovery failed: %v", discErr), false, time.Time{}); saveErr != nil {
					return nil, saveErr
				}
				continue
			}
			discovered = disc
		}

		// Always probe the UNION of persisted targets and newly discovered targets so removing
		// an endpoint from working-tree config never silently clears an unresolved rollout obligation.
		targetBySpec := make(map[string]probe.Target)
		if rc.Probe != nil {
			var parseErr error
			for _, spec := range rc.Probe.TargetSpecs {
				t, err := probe.ParseTarget(spec)
				if err != nil {
					parseErr = err
					break
				}
				targetBySpec[t.String()] = t
			}
			if parseErr != nil {
				if saveErr := failOutcome(fmt.Sprintf("invalid recorded target spec: %v", parseErr), false, time.Time{}); saveErr != nil {
					return nil, saveErr
				}
				continue
			}
		}
		for _, d := range discovered {
			targetBySpec[d.Target.String()] = d.Target
		}
		if len(targetBySpec) == 0 {
			if saveErr := failOutcome("no discovered or recorded probe targets to verify rollout", false, time.Time{}); saveErr != nil {
				return nil, saveErr
			}
			continue
		}
		targetSpecs := make([]string, 0, len(targetBySpec))
		for spec := range targetBySpec {
			targetSpecs = append(targetSpecs, spec)
		}
		sort.Strings(targetSpecs)
		targets := make([]probe.Target, 0, len(targetSpecs))
		for _, spec := range targetSpecs {
			targets = append(targets, targetBySpec[spec])
		}

		// Fail closed if checkpoint head_sha is missing, HEAD cannot be resolved, or HEAD drifted.
		if strings.TrimSpace(rc.HeadSHA) == "" {
			if saveErr := failOutcome("checkpoint is missing repo head_sha; re-run latis fleet run before verify-rollout", false, time.Time{}); saveErr != nil {
				return nil, saveErr
			}
			continue
		}
		curHead := gitRevParse(ctx, rc.RepoPath, "HEAD^{commit}")
		if curHead == "" {
			if saveErr := failOutcome("unable to resolve repo HEAD commit; re-run latis fleet run before verify-rollout", false, time.Time{}); saveErr != nil {
				return nil, saveErr
			}
			continue
		}
		if curHead != rc.HeadSHA {
			if saveErr := failOutcome(
				fmt.Sprintf("repo HEAD moved from %s to %s; re-run latis fleet run before verify-rollout", gitutil.ShortSHA(rc.HeadSHA), gitutil.ShortSHA(curHead)),
				false,
				time.Time{},
			); saveErr != nil {
				return nil, saveErr
			}
			continue
		}
		repoCommitTime, ctErr := gitCommitTime(ctx, rc.RepoPath, rc.HeadSHA)
		if ctErr != nil {
			if saveErr := failOutcome(fmt.Sprintf("unable to verify repo commit timestamp: %v", ctErr), false, time.Time{}); saveErr != nil {
				return nil, saveErr
			}
			continue
		}
		outcome.RepoCommitTime = repoCommitTime.UTC().Format(time.RFC3339Nano)

		// Fail closed if caller vantage differs from the vantage that observed the prior rollout state.
		var priorVantage probe.Vantage
		if rc.Probe != nil && strings.TrimSpace(rc.Probe.Vantage) != "" {
			cand := probe.Vantage(strings.ToLower(strings.TrimSpace(rc.Probe.Vantage)))
			if !cand.IsValid() {
				if saveErr := failOutcome(fmt.Sprintf("invalid recorded probe vantage %q", rc.Probe.Vantage), false, time.Time{}); saveErr != nil {
					return nil, saveErr
				}
				continue
			}
			priorVantage = cand
		}
		vantage := opts.Vantage
		if priorVantage != "" {
			if vantage != "" && vantage != priorVantage {
				if saveErr := failOutcome(
					fmt.Sprintf("probe vantage %q does not match prior observation vantage %q; re-run latis fleet run with --probe-vantage %s or pass --vantage %s", vantage, priorVantage, vantage, priorVantage),
					false,
					time.Time{},
				); saveErr != nil {
					return nil, saveErr
				}
				continue
			}
			vantage = priorVantage
		} else {
			vantage = vantage.Effective()
		}

		obs, probeErr := probeFn(ctx, targets, probe.Options{
			Name:               rc.RepoID + "-rollout-verify",
			InsecureSkipVerify: opts.Insecure,
			Timeout:            opts.Timeout,
			Concurrency:        opts.Concurrency,
			Discovered:         discovered,
			Vantage:            vantage,
		}, pol)
		now := nowFn().UTC()

		if probeErr != nil || obs == nil || obs.Report == nil || obs.Report.Scan == nil {
			reason := "live probe returned empty report"
			if probeErr != nil {
				reason = fmt.Sprintf("live probe failed: %v", probeErr)
			}
			if saveErr := failOutcome(reason, false, time.Time{}); saveErr != nil {
				return nil, saveErr
			}
			continue
		}

		// Re-verify HEAD immediately after probing so concurrent checkout movement cannot pass.
		postHead := gitRevParse(ctx, rc.RepoPath, "HEAD^{commit}")
		if postHead == "" || postHead != rc.HeadSHA {
			if saveErr := failOutcome(
				fmt.Sprintf("repo HEAD changed during rollout verification (expected %s, got %s)", gitutil.ShortSHA(rc.HeadSHA), gitutil.ShortSHA(postHead)),
				false,
				obs.ObservedAt,
			); saveErr != nil {
				return nil, saveErr
			}
			continue
		}

		pRep := obs.Report
		driftCount := 0
		ruleSet := map[string]bool{}
		for _, f := range pRep.Scan.ActiveFindings {
			if f.RuleID == policy.RuleHardeningExposureDrift {
				driftCount++
			}
			if f.RuleID != "" {
				ruleSet[string(f.RuleID)] = true
			}
		}
		var rules []string
		for r := range ruleSet {
			rules = append(rules, r)
		}
		sort.Strings(rules)

		prevDiscovered := 0
		if rc.Probe != nil {
			prevDiscovered = rc.Probe.EndpointsDiscovered
		}
		nextProbe = &ProbeSummary{
			EndpointsDiscovered:      max(prevDiscovered, len(discovered)),
			TargetsProbed:            pRep.TargetsProbed,
			Reachable:                pRep.Reachable,
			Unreachable:              pRep.Unreachable,
			DriftFindings:            driftCount,
			ActiveFindings:           len(pRep.Scan.ActiveFindings),
			FindingRules:             rules,
			ObservationMaxAgeSeconds: maxAgeSeconds,
			InsecureSkipVerify:       opts.Insecure,
			Vantage:                  string(vantage),
			TargetSpecs:              targetSpecs,
		}
		if !obs.ObservedAt.IsZero() {
			nextProbe.ObservedAt = obs.ObservedAt.UTC().Format(time.RFC3339Nano)
		}

		// Persist matching live CBOM/SARIF to content-addressed paths before updating disk checkpoint
		// so a write error never corrupts or mismatches prior checkpoint artifacts.
		cbomRel, cbomSHA, sarifRel, sarifSHA, artErr := writeLiveArtifactPair(absStateDir, rc.RepoID, pRep, pol, version)
		if artErr != nil {
			return nil, artErr
		}
		nextProbe.CBOMPath = cbomRel
		nextProbe.CBOMSHA256 = cbomSHA
		nextProbe.SARIFPath = sarifRel
		nextProbe.SARIFSHA256 = sarifSHA

		outcome.TargetsProbed = pRep.TargetsProbed
		outcome.Reachable = pRep.Reachable
		outcome.Unreachable = pRep.Unreachable
		outcome.RemainingFindings = len(pRep.Scan.ActiveFindings)
		outcome.RemainingRules = rules

		// Guard 1: missing/invalid observation timestamp.
		if obs.ObservedAt.IsZero() {
			if saveErr := failOutcome("missing or invalid observation timestamp", false, time.Time{}); saveErr != nil {
				return nil, saveErr
			}
			continue
		}
		obsTime := obs.ObservedAt.UTC()
		outcome.ObservedAt = obsTime.Format(time.RFC3339Nano)
		nextProbe.ObservedAt = outcome.ObservedAt

		// Guard 2: future observation timestamp cannot bypass freshness bounds.
		if obsTime.After(now) {
			if saveErr := failOutcome(fmt.Sprintf("observation timestamp %s is in the future relative to %s", obsTime.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)), false, obsTime); saveErr != nil {
				return nil, saveErr
			}
			continue
		}

		// Guard 3: stale observation (now - observedAt > maxAge).
		age := now.Sub(obsTime)
		ageSec := int64(age / time.Second)
		outcome.ObservationAgeSeconds = &ageSec
		if age > maxAge {
			if saveErr := failOutcome(fmt.Sprintf("stale observation: age %s exceeds max-age %s", age.Truncate(time.Second), maxAge), true, obsTime); saveErr != nil {
				return nil, saveErr
			}
			continue
		}

		// Guard 4: observation must not predate the repository's commit timestamp.
		if obsTime.Before(repoCommitTime) {
			if saveErr := failOutcome(fmt.Sprintf("observation timestamp %s predates repo commit timestamp %s", obsTime.Format(time.RFC3339Nano), repoCommitTime.Format(time.RFC3339Nano)), false, obsTime); saveErr != nil {
				return nil, saveErr
			}
			continue
		}

		// Guard 5: zero targets or any unreachable endpoint fails closed.
		if pRep.TargetsProbed <= 0 {
			if saveErr := failOutcome("no live endpoints were probed", false, obsTime); saveErr != nil {
				return nil, saveErr
			}
			continue
		}
		if pRep.Unreachable > 0 || pRep.Reachable < pRep.TargetsProbed {
			if saveErr := failOutcome(fmt.Sprintf("%d of %d live endpoint(s) unreachable", pRep.Unreachable, pRep.TargetsProbed), false, obsTime); saveErr != nil {
				return nil, saveErr
			}
			continue
		}

		// Guard 6: any remaining live finding for the repo's policy/pack fails closed.
		if len(pRep.Scan.ActiveFindings) > 0 {
			reason := fmt.Sprintf("%d live finding(s) remain", len(pRep.Scan.ActiveFindings))
			if len(rules) > 0 {
				reason += fmt.Sprintf(" (%s)", strings.Join(rules, ", "))
			}
			if saveErr := failOutcome(reason, false, obsTime); saveErr != nil {
				return nil, saveErr
			}
			continue
		}

		nextProbe.Stale = false
		type lockFreshnessError struct {
			reason     string
			markStale  bool
			ageSeconds *int64
		}
		var (
			verifiedAt      string
			verifiedSteps   []string
			digest          string
			freshnessReject *lockFreshnessError
		)
		if _, saveErr := commitRepoLocked(func(diskRC *RepoCheckpoint, saveNow time.Time) error {
			// Re-verify observation freshness against the clock sampled inside the checkpoint lock.
			if obsTime.After(saveNow) {
				freshnessReject = &lockFreshnessError{
					reason: fmt.Sprintf("observation timestamp %s is in the future relative to %s", obsTime.Format(time.RFC3339Nano), saveNow.Format(time.RFC3339Nano)),
				}
				return errRolloutFreshnessChanged
			}
			if lockAge := saveNow.Sub(obsTime); lockAge > maxAge {
				lockAgeSec := int64(lockAge / time.Second)
				freshnessReject = &lockFreshnessError{
					reason:     fmt.Sprintf("stale observation: age %s exceeds max-age %s", lockAge.Truncate(time.Second), maxAge),
					markStale:  true,
					ageSeconds: &lockAgeSec,
				}
				return errRolloutFreshnessChanged
			}
			copiedProbe := *nextProbe
			copiedProbe.FindingRules = slices.Clone(nextProbe.FindingRules)
			copiedProbe.TargetSpecs = slices.Clone(nextProbe.TargetSpecs)
			diskRC.Probe = &copiedProbe
			verifiedStepSet := map[string]bool{}
			for _, sid := range diskRC.RuntimeVerifiedSteps {
				verifiedStepSet[sid] = true
			}
			for _, sid := range diskRC.AwaitingRolloutSteps {
				verifiedStepSet[sid] = true
			}
			verifiedSteps = make([]string, 0, len(verifiedStepSet))
			for sid := range verifiedStepSet {
				verifiedSteps = append(verifiedSteps, sid)
			}
			sort.Strings(verifiedSteps)

			digest = ObservationDigest(diskRC.Probe)
			verifiedAt = saveNow.Format(time.RFC3339Nano)
			diskRC.Status = RepoRuntimeVerified
			diskRC.RolloutPending = false
			diskRC.Error = ""
			diskRC.AwaitingRolloutSteps = nil
			diskRC.RuntimeVerifiedSteps = verifiedSteps
			diskRC.RolloutVerification = &RolloutVerification{
				VerifiedAt:                verifiedAt,
				ObservedAt:                outcome.ObservedAt,
				VerifiedForHeadSHA:        diskRC.HeadSHA,
				RepoCommitTime:            outcome.RepoCommitTime,
				Vantage:                   string(vantage),
				MaxAgeSeconds:             maxAgeSeconds,
				TargetsProbed:             pRep.TargetsProbed,
				Reachable:                 pRep.Reachable,
				InsecureSkipVerify:        opts.Insecure,
				VerifiedSteps:             verifiedSteps,
				VerifiedObservationDigest: digest,
			}
			diskRC.UpdatedAt = saveNow.Format(time.RFC3339)
			return nil
		}); saveErr != nil {
			if errors.Is(saveErr, errRolloutFreshnessChanged) && freshnessReject != nil {
				outcome.ObservationAgeSeconds = freshnessReject.ageSeconds
				if failErr := failOutcome(freshnessReject.reason, freshnessReject.markStale, obsTime); failErr != nil {
					return nil, failErr
				}
				continue
			}
			return nil, saveErr
		}

		outcome.Status = RepoRuntimeVerified
		outcome.Verified = true
		outcome.VerifiedObservationDigest = digest
		rep.ReposVerified++
		rep.Outcomes = append(rep.Outcomes, outcome)
		logFleetProgress(opts.Progress, "latis fleet verify-rollout: [%s] runtime_verified (digest=%s)", rc.RepoID, digest)
		emitter.Emit(migrate.EventRolloutVerified, rc.RepoID, "", 0, map[string]any{
			"verified_at":                 verifiedAt,
			"observed_at":                 outcome.ObservedAt,
			"verified_for_head_sha":       rc.HeadSHA,
			"vantage":                     string(vantage),
			"targets_probed":              pRep.TargetsProbed,
			"reachable":                   pRep.Reachable,
			"verified_steps":              verifiedSteps,
			"verified_observation_digest": digest,
		})
	}

	rep.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
	return rep, nil
}

// RenderRolloutMarkdown formats a RolloutReport as concise native Markdown.
func RenderRolloutMarkdown(r *RolloutReport) string {
	if r == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Latis Fleet Rollout Verification\n\n")
	fmt.Fprintf(&b, "Summary: %d verified, %d unverified (%d checked, max-age %ds)\n\n",
		r.ReposVerified, r.ReposUnverified, r.ReposChecked, r.MaxAgeSeconds)
	if len(r.Outcomes) == 0 {
		b.WriteString("No repositories required rollout verification.\n")
		return b.String()
	}
	b.WriteString("| Repo | Transition | Reachable | Remaining Findings | Observation | Result |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	for _, o := range r.Outcomes {
		transition := fmt.Sprintf("%s -> %s", o.PreviousStatus, o.Status)
		reach := fmt.Sprintf("%d/%d", o.Reachable, o.TargetsProbed)
		obs := "-"
		if o.ObservedAt != "" {
			obs = o.ObservedAt
			if o.ObservationAgeSeconds != nil {
				obs += fmt.Sprintf(" (age %ds)", *o.ObservationAgeSeconds)
			}
			if o.ObservationStale {
				obs += " [stale]"
			}
		}
		res := o.Reason
		if o.Verified && o.VerifiedObservationDigest != "" {
			res = "digest " + o.VerifiedObservationDigest
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %s | %s |\n",
			safeFleetTableSpan(o.RepoID),
			safeFleetTableSpan(transition),
			reach,
			o.RemainingFindings,
			safeFleetTableSpan(obs),
			safeFleetTableText(res),
		)
	}
	return b.String()
}

func gitCommitTime(ctx context.Context, repoRoot, rev string) (time.Time, error) {
	if strings.TrimSpace(rev) == "" {
		rev = "HEAD"
	}
	out, err := gitutil.Command(ctx, repoRoot, "show", "-s", "--format=%cI", rev).Output()
	if err != nil {
		return time.Time{}, fmt.Errorf("read commit timestamp for %s: %w", rev, err)
	}
	raw := strings.TrimSpace(string(out))
	if raw == "" {
		return time.Time{}, fmt.Errorf("empty commit timestamp for %s", rev)
	}
	ts, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse commit timestamp %q for %s: %w", raw, rev, err)
	}
	if ts.IsZero() {
		return time.Time{}, fmt.Errorf("zero commit timestamp for %s", rev)
	}
	return ts.UTC(), nil
}
