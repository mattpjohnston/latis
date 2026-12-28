package fleet

import (
	"errors"
	"fmt"
	"math"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ValidateRepoID checks that a fleet repository identifier is a canonical, traversal-free slug.
func ValidateRepoID(id string) error {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" || trimmed != id {
		return fmt.Errorf("repo id %q must be non-empty and trimmed", id)
	}
	if trimmed == "." || trimmed == ".." || strings.Contains(trimmed, "..") {
		return fmt.Errorf("repo id %q must not contain traversal segments", id)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		isAllowedPunct := c == '-' || c == '_' || c == '.'
		if !isAlphaNum && !isAllowedPunct {
			return fmt.Errorf("repo id %q contains disallowed character %q (allowed: [a-zA-Z0-9._-])", id, c)
		}
	}
	return nil
}

func hasWindowsDrivePrefix(s string) bool {
	if len(s) < 2 || s[1] != ':' {
		return false
	}
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// validateArtifactRelPath validates that a state-dir-relative artifact path is canonical,
// free of NUL bytes, Windows drive letters, backslashes, or traversal segments.
func validateArtifactRelPath(raw string) (string, error) {
	if strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("artifact path %q contains NUL byte", raw)
	}
	if strings.TrimSpace(raw) != raw || raw == "" {
		return "", fmt.Errorf("artifact path %q must be non-empty and trimmed", raw)
	}
	if strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("artifact path %q must use forward slashes", raw)
	}
	if hasWindowsDrivePrefix(raw) || filepath.VolumeName(raw) != "" {
		return "", fmt.Errorf("artifact path %q must not contain volume or drive prefix", raw)
	}
	clean := path.Clean(raw)
	if clean != raw || clean == "." || clean == ".." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", fmt.Errorf("artifact path %q must be a canonical relative path", raw)
	}
	return clean, nil
}

// validateBranchName checks that a tracked git branch name is safe for refs/heads/<branch>.
func validateBranchName(branch string) error {
	if strings.TrimSpace(branch) != branch || branch == "" {
		return fmt.Errorf("branch name %q must be non-empty and trimmed", branch)
	}
	if strings.HasPrefix(branch, "-") || strings.HasPrefix(branch, "/") || strings.HasSuffix(branch, "/") {
		return fmt.Errorf("branch name %q has invalid prefix or suffix", branch)
	}
	if strings.Contains(branch, "..") || strings.Contains(branch, "//") || strings.Contains(branch, "@{") || strings.HasSuffix(branch, ".lock") {
		return fmt.Errorf("branch name %q contains disallowed git ref sequence", branch)
	}
	for i := 0; i < len(branch); i++ {
		c := branch[i]
		if c <= 0x20 || c == 0x7f || c == '~' || c == '^' || c == ':' || c == '?' || c == '*' || c == '[' || c == '\\' {
			return fmt.Errorf("branch name %q contains disallowed character %q", branch, c)
		}
	}
	return nil
}

// ValidateInvariants enforces domain, confinement-path, and budget invariants on a fleet Checkpoint.
func (c *Checkpoint) ValidateInvariants() error {
	if c == nil {
		return errors.New("fleet checkpoint invariant violated: nil Checkpoint")
	}
	if c.Version != "" && c.Version != CheckpointVersion {
		return fmt.Errorf("fleet checkpoint invariant violated: unsupported version %q", c.Version)
	}
	if c.Pack != "" && !c.Pack.IsValid() {
		return fmt.Errorf("fleet checkpoint invariant violated: invalid pack %q", c.Pack)
	}
	if err := c.Budget.Validate(); err != nil {
		return fmt.Errorf("fleet checkpoint invariant violated: %w", err)
	}
	if c.Usage.ReposMigrated < 0 || c.Usage.StepsExecuted < 0 || c.Usage.PRsOpened < 0 || c.Usage.ReposDeferred < 0 || c.StandalonePRsOpened < 0 {
		return errors.New("fleet checkpoint invariant violated: negative budget usage counter")
	}
	if c.Budget.MaxRepos > 0 && c.Usage.ReposMigrated > c.Budget.MaxRepos {
		return fmt.Errorf("fleet checkpoint invariant violated: repos_migrated (%d) exceeds max_repos (%d)", c.Usage.ReposMigrated, c.Budget.MaxRepos)
	}
	if c.Budget.MaxSteps > 0 && c.Usage.StepsExecuted > c.Budget.MaxSteps {
		return fmt.Errorf("fleet checkpoint invariant violated: steps_executed (%d) exceeds max_steps (%d)", c.Usage.StepsExecuted, c.Budget.MaxSteps)
	}
	if c.Budget.MaxOpenPRs > 0 && c.Usage.PRsOpened > c.Budget.MaxOpenPRs {
		return fmt.Errorf("fleet checkpoint invariant violated: prs_opened (%d) exceeds max_open_prs (%d)", c.Usage.PRsOpened, c.Budget.MaxOpenPRs)
	}

	for id, rc := range c.Repos {
		if err := ValidateRepoID(id); err != nil {
			return fmt.Errorf("fleet checkpoint repo %q: %w", id, err)
		}
		if rc.RepoID != "" && rc.RepoID != id {
			return fmt.Errorf("fleet checkpoint repo key %q mismatches repo_id %q", id, rc.RepoID)
		}
		if !rc.Status.IsValid() {
			return fmt.Errorf("fleet checkpoint repo %q: invalid status %q", id, rc.Status)
		}
		if rc.Pack != "" && !rc.Pack.IsValid() {
			return fmt.Errorf("fleet checkpoint repo %q: invalid pack %q", id, rc.Pack)
		}
		if rc.PlanSteps < 0 {
			return fmt.Errorf("fleet checkpoint repo %q: negative plan_steps %d", id, rc.PlanSteps)
		}
		if rc.LivePlanSteps < 0 {
			return fmt.Errorf("fleet checkpoint repo %q: negative live_plan_steps %d", id, rc.LivePlanSteps)
		}
		awaitSet := make(map[string]bool, len(rc.AwaitingRolloutSteps))
		for _, sid := range rc.AwaitingRolloutSteps {
			if strings.TrimSpace(sid) == "" || strings.TrimSpace(sid) != sid {
				return fmt.Errorf("fleet checkpoint repo %q: invalid awaiting_rollout_steps entry %q", id, sid)
			}
			if awaitSet[sid] {
				return fmt.Errorf("fleet checkpoint repo %q: duplicate awaiting_rollout_steps entry %q", id, sid)
			}
			awaitSet[sid] = true
		}
		verifiedSet := make(map[string]bool, len(rc.RuntimeVerifiedSteps))
		for _, sid := range rc.RuntimeVerifiedSteps {
			if strings.TrimSpace(sid) == "" || strings.TrimSpace(sid) != sid {
				return fmt.Errorf("fleet checkpoint repo %q: invalid runtime_verified_steps entry %q", id, sid)
			}
			if verifiedSet[sid] {
				return fmt.Errorf("fleet checkpoint repo %q: duplicate runtime_verified_steps entry %q", id, sid)
			}
			if awaitSet[sid] {
				return fmt.Errorf("fleet checkpoint repo %q: step %q cannot be both awaiting_rollout and runtime_verified", id, sid)
			}
			verifiedSet[sid] = true
		}
		if rc.Status == RepoCompleted && len(rc.AwaitingRolloutSteps) > 0 {
			return fmt.Errorf("fleet checkpoint repo %q: status=completed conflicts with %d unresolved awaiting_rollout_steps", id, len(rc.AwaitingRolloutSteps))
		}
		if len(rc.PlanStepBranches) > rc.PlanSteps {
			return fmt.Errorf("fleet checkpoint repo %q: plan_step_branches count (%d) exceeds plan_steps (%d)", id, len(rc.PlanStepBranches), rc.PlanSteps)
		}
		for stepID, branch := range rc.PlanStepBranches {
			if strings.TrimSpace(stepID) == "" || strings.TrimSpace(stepID) != stepID {
				return fmt.Errorf("fleet checkpoint repo %q: invalid plan_step_branches step_id %q", id, stepID)
			}
			if branchErr := validateBranchName(branch); branchErr != nil {
				return fmt.Errorf("fleet checkpoint repo %q plan_step_branches[%q]: %w", id, stepID, branchErr)
			}
		}
		if rc.ResumeKey != nil {
			if rc.ResumeKey.Policy != "" && rc.Policy != "" && rc.ResumeKey.Policy != rc.Policy {
				return fmt.Errorf("fleet checkpoint repo %q: resume_key.policy %q mismatches policy %q", id, rc.ResumeKey.Policy, rc.Policy)
			}
			if rc.ResumeKey.HeadSHA != "" && rc.HeadSHA != "" && rc.ResumeKey.HeadSHA != rc.HeadSHA {
				return fmt.Errorf("fleet checkpoint repo %q: resume_key.head_sha %q mismatches head_sha %q", id, rc.ResumeKey.HeadSHA, rc.HeadSHA)
			}
			if rc.ResumeKey.BaseBranch != "" && rc.BaseBranch != "" && rc.ResumeKey.BaseBranch != rc.BaseBranch {
				return fmt.Errorf("fleet checkpoint repo %q: resume_key.base_branch %q mismatches base_branch %q", id, rc.ResumeKey.BaseBranch, rc.BaseBranch)
			}
		}
		for wave, count := range rc.WaveCounts {
			if wave < 1 || wave > 3 || count < 0 {
				return fmt.Errorf("fleet checkpoint repo %q: invalid wave_counts[%d]=%d", id, wave, count)
			}
		}
		if rc.Scan != nil {
			if rc.Scan.FilesScanned < 0 || rc.Scan.ActiveFindings < 0 || rc.Scan.ErrorFindings < 0 || rc.Scan.AuditSkipped < 0 || rc.Scan.AssetsCount < 0 {
				return fmt.Errorf("fleet checkpoint repo %q: negative scan summary counter", id)
			}
			if rc.Scan.ErrorFindings > rc.Scan.ActiveFindings {
				return fmt.Errorf("fleet checkpoint repo %q: error_findings (%d) exceeds active_findings (%d)", id, rc.Scan.ErrorFindings, rc.Scan.ActiveFindings)
			}
			if rc.Scan.CBOMPath != "" {
				if _, err := validateArtifactRelPath(rc.Scan.CBOMPath); err != nil {
					return fmt.Errorf("fleet checkpoint repo %q scan.cbom_path: %w", id, err)
				}
			}
			if rc.Scan.SARIFPath != "" {
				if _, err := validateArtifactRelPath(rc.Scan.SARIFPath); err != nil {
					return fmt.Errorf("fleet checkpoint repo %q scan.sarif_path: %w", id, err)
				}
			}
		}
		if rc.Probe != nil {
			if rc.Probe.EndpointsDiscovered < 0 || rc.Probe.TargetsProbed < 0 || rc.Probe.Reachable < 0 || rc.Probe.Unreachable < 0 || rc.Probe.DriftFindings < 0 || rc.Probe.ActiveFindings < 0 {
				return fmt.Errorf("fleet checkpoint repo %q: negative probe summary counter", id)
			}
			if rc.Probe.ObservationMaxAgeSeconds < 0 {
				return fmt.Errorf("fleet checkpoint repo %q: negative probe.observation_max_age_seconds %d", id, rc.Probe.ObservationMaxAgeSeconds)
			}
			if rc.Probe.ObservedAt != "" {
				if _, err := time.Parse(time.RFC3339Nano, rc.Probe.ObservedAt); err != nil {
					return fmt.Errorf("fleet checkpoint repo %q: invalid probe.observed_at %q: %w", id, rc.Probe.ObservedAt, err)
				}
			}
			if rc.Probe.Reachable+rc.Probe.Unreachable > rc.Probe.TargetsProbed {
				return fmt.Errorf("fleet checkpoint repo %q: reachable+unreachable (%d) exceeds targets_probed (%d)", id, rc.Probe.Reachable+rc.Probe.Unreachable, rc.Probe.TargetsProbed)
			}
			if rc.Probe.CBOMPath != "" {
				if _, err := validateArtifactRelPath(rc.Probe.CBOMPath); err != nil {
					return fmt.Errorf("fleet checkpoint repo %q probe.cbom_path: %w", id, err)
				}
			}
			if rc.Probe.SARIFPath != "" {
				if _, err := validateArtifactRelPath(rc.Probe.SARIFPath); err != nil {
					return fmt.Errorf("fleet checkpoint repo %q probe.sarif_path: %w", id, err)
				}
			}
		}
		if rc.RolloutVerification != nil {
			rv := rc.RolloutVerification
			if !isSHA256Hex(rv.VerifiedObservationDigest) {
				return fmt.Errorf("fleet checkpoint repo %q: rollout_verification.verified_observation_digest must be 64-char lowercase hex SHA-256", id)
			}
			if strings.TrimSpace(rv.VerifiedForHeadSHA) == "" {
				return fmt.Errorf("fleet checkpoint repo %q: rollout_verification.verified_for_head_sha is required", id)
			}
			if rv.MaxAgeSeconds <= 0 {
				return fmt.Errorf("fleet checkpoint repo %q: rollout_verification.max_age_seconds must be > 0", id)
			}
			if rv.TargetsProbed <= 0 || rv.Reachable != rv.TargetsProbed {
				return fmt.Errorf("fleet checkpoint repo %q: rollout_verification requires targets_probed > 0 and reachable == targets_probed (got %d/%d)", id, rv.Reachable, rv.TargetsProbed)
			}
			obsTS, obsErr := time.Parse(time.RFC3339Nano, rv.ObservedAt)
			if obsErr != nil {
				return fmt.Errorf("fleet checkpoint repo %q: invalid rollout_verification.observed_at %q: %w", id, rv.ObservedAt, obsErr)
			}
			verTS, verErr := time.Parse(time.RFC3339Nano, rv.VerifiedAt)
			if verErr != nil {
				return fmt.Errorf("fleet checkpoint repo %q: invalid rollout_verification.verified_at %q: %w", id, rv.VerifiedAt, verErr)
			}
			if obsTS.After(verTS) || verTS.Sub(obsTS) > time.Duration(rv.MaxAgeSeconds)*time.Second {
				return fmt.Errorf("fleet checkpoint repo %q: rollout_verification observation %s is stale or future relative to %s (max_age=%ds)", id, rv.ObservedAt, rv.VerifiedAt, rv.MaxAgeSeconds)
			}
			if rv.RepoCommitTime != "" {
				commitTS, commitErr := time.Parse(time.RFC3339Nano, rv.RepoCommitTime)
				if commitErr != nil {
					return fmt.Errorf("fleet checkpoint repo %q: invalid rollout_verification.repo_commit_time %q: %w", id, rv.RepoCommitTime, commitErr)
				}
				if obsTS.Before(commitTS) {
					return fmt.Errorf("fleet checkpoint repo %q: rollout_verification observation %s predates repo commit %s", id, rv.ObservedAt, rv.RepoCommitTime)
				}
			}
			if rc.Probe == nil {
				return fmt.Errorf("fleet checkpoint repo %q: rollout_verification requires matching probe summary", id)
			}
			if rv.ObservedAt != rc.Probe.ObservedAt ||
				rv.TargetsProbed != rc.Probe.TargetsProbed ||
				rv.Reachable != rc.Probe.Reachable ||
				rv.MaxAgeSeconds != rc.Probe.ObservationMaxAgeSeconds {
				return fmt.Errorf("fleet checkpoint repo %q: rollout_verification metadata mismatches probe summary", id)
			}
			if rv.Vantage != "" && rv.Vantage != rc.Probe.Vantage {
				return fmt.Errorf("fleet checkpoint repo %q: rollout_verification.vantage %q mismatches probe.vantage %q", id, rv.Vantage, rc.Probe.Vantage)
			}
			if wantDigest := ObservationDigest(rc.Probe); wantDigest == "" || rv.VerifiedObservationDigest != wantDigest {
				return fmt.Errorf("fleet checkpoint repo %q: rollout_verification.verified_observation_digest %q does not match probe observation digest %q", id, rv.VerifiedObservationDigest, wantDigest)
			}
		}
		if rc.Status == RepoRuntimeVerified {
			if len(rc.AwaitingRolloutSteps) > 0 {
				return fmt.Errorf("fleet checkpoint repo %q: status=runtime_verified conflicts with %d unresolved awaiting_rollout_steps", id, len(rc.AwaitingRolloutSteps))
			}
			if rc.RolloutVerification == nil {
				return fmt.Errorf("fleet checkpoint repo %q: status=runtime_verified requires rollout_verification", id)
			}
			if rc.Probe == nil || rc.Probe.Stale || rc.Probe.Unreachable > 0 || rc.Probe.ActiveFindings > 0 || rc.Probe.TargetsProbed <= 0 || rc.Probe.Reachable != rc.Probe.TargetsProbed {
				return fmt.Errorf("fleet checkpoint repo %q: status=runtime_verified requires fresh, reachable, zero-finding probe summary", id)
			}
			if strings.TrimSpace(rc.HeadSHA) == "" || rc.RolloutVerification.VerifiedForHeadSHA != rc.HeadSHA {
				return fmt.Errorf("fleet checkpoint repo %q: status=runtime_verified requires matching head_sha %q and rollout_verification.verified_for_head_sha %q", id, rc.HeadSHA, rc.RolloutVerification.VerifiedForHeadSHA)
			}
		}
		if rc.Migrate != nil {
			if rc.Migrate.StepsTotal < 0 || rc.Migrate.StepsVerified < 0 || rc.Migrate.StepsDryRun < 0 || rc.Migrate.StepsPlateau < 0 || rc.Migrate.StepsFailed < 0 || rc.Migrate.StepsSkipped < 0 {
				return fmt.Errorf("fleet checkpoint repo %q: negative migrate summary counter", id)
			}
			if rc.Migrate.ReportPath != "" {
				if _, err := validateArtifactRelPath(rc.Migrate.ReportPath); err != nil {
					return fmt.Errorf("fleet checkpoint repo %q migrate.report_path: %w", id, err)
				}
			}
		}
	}

	if c.Rollup != nil {
		for _, p := range []string{c.Rollup.NDJSONPath, c.Rollup.SQLPath, c.Rollup.SummaryPath} {
			if p != "" {
				if _, err := validateArtifactRelPath(p); err != nil {
					return fmt.Errorf("fleet checkpoint rollup path: %w", err)
				}
			}
		}
		for _, cb := range c.Rollup.CBOMFiles {
			if _, err := validateArtifactRelPath(cb); err != nil {
				return fmt.Errorf("fleet checkpoint rollup cbom_files entry: %w", err)
			}
		}
	}

	type repoBranch struct {
		repoID string
		branch string
	}
	seenBranches := make(map[repoBranch]string, len(c.PRs))
	prKeys := make([]string, 0, len(c.PRs))
	for key := range c.PRs {
		prKeys = append(prKeys, key)
	}
	sort.Strings(prKeys)

	for _, key := range prKeys {
		pr := c.PRs[key]
		if strings.TrimSpace(key) == "" || strings.TrimSpace(key) != key {
			return fmt.Errorf("fleet checkpoint PR key %q is empty or untrimmed", key)
		}
		if err := ValidateRepoID(pr.RepoID); err != nil {
			return fmt.Errorf("fleet checkpoint PR %q: %w", key, err)
		}
		if strings.TrimSpace(pr.StepID) == "" {
			return fmt.Errorf("fleet checkpoint PR %q: step_id is required", key)
		}
		wantKey := PRKey(pr.RepoID, pr.StepID)
		if key != wantKey {
			return fmt.Errorf("fleet checkpoint PR key %q must equal %q", key, wantKey)
		}
		if pr.Key != "" && pr.Key != key {
			return fmt.Errorf("fleet checkpoint PR %q mismatches entry key %q", key, pr.Key)
		}
		if pr.Wave < 0 || pr.Wave > 3 {
			return fmt.Errorf("fleet checkpoint PR %q: invalid wave %d", key, pr.Wave)
		}
		if pr.Pack != "" && !pr.Pack.IsValid() {
			return fmt.Errorf("fleet checkpoint PR %q: invalid pack %q", key, pr.Pack)
		}
		if pr.Branch != "" {
			if err := validateBranchName(pr.Branch); err != nil {
				return fmt.Errorf("fleet checkpoint PR %q: %w", key, err)
			}
			rb := repoBranch{repoID: pr.RepoID, branch: pr.Branch}
			if otherKey, dup := seenBranches[rb]; dup {
				return fmt.Errorf("fleet checkpoint PR %q shares branch %q on repo %q with PR %q", key, pr.Branch, pr.RepoID, otherKey)
			}
			seenBranches[rb] = key
		}
		if !pr.Status.IsValid() {
			return fmt.Errorf("fleet checkpoint PR %q: invalid status %q", key, pr.Status)
		}
		if pr.Status == PRStatusOpened && strings.TrimSpace(pr.PRURL) == "" {
			return fmt.Errorf("fleet checkpoint PR %q: status=opened requires non-empty pr_url", key)
		}
		for i, hist := range pr.HistoricalPRs {
			u := strings.TrimSpace(hist.URL)
			if u == "" || u != hist.URL || strings.ContainsAny(u, " \t\r\n") {
				return fmt.Errorf("fleet checkpoint PR %q: historical_prs[%d] has invalid url %q", key, i, hist.URL)
			}
			if hist.BaseBranch != "" {
				if err := validateBranchName(hist.BaseBranch); err != nil {
					return fmt.Errorf("fleet checkpoint PR %q: historical_prs[%d] base_branch: %w", key, i, err)
				}
			}
		}
	}

	leaseKeys := make([]string, 0, len(c.Leases))
	for key := range c.Leases {
		leaseKeys = append(leaseKeys, key)
	}
	sort.Strings(leaseKeys)
	seenLeaseTokens := make(map[uint64]string, len(c.Leases))
	var resRepos, resSteps, resPRs int
	for _, key := range leaseKeys {
		lease := c.Leases[key]
		if strings.TrimSpace(key) == "" || strings.TrimSpace(key) != key {
			return fmt.Errorf("fleet checkpoint lease key %q is empty or untrimmed", key)
		}
		if err := ValidateRepoID(lease.RepoID); err != nil {
			return fmt.Errorf("fleet checkpoint lease %q: %w", key, err)
		}
		if err := validateLeaseStepID(lease.StepID); err != nil {
			return fmt.Errorf("fleet checkpoint lease %q: %w", key, err)
		}
		wantTaskID := PRKey(lease.RepoID, lease.StepID)
		if key != wantTaskID {
			return fmt.Errorf("fleet checkpoint lease key %q must equal %q", key, wantTaskID)
		}
		if lease.TaskID != "" && lease.TaskID != key {
			return fmt.Errorf("fleet checkpoint lease %q mismatches task_id %q", key, lease.TaskID)
		}
		if err := validateLeaseOwnerID(lease.OwnerID); err != nil {
			return fmt.Errorf("fleet checkpoint lease %q: %w", key, err)
		}
		if lease.FencingToken == 0 || lease.FencingToken > c.NextFencingToken {
			return fmt.Errorf("fleet checkpoint lease %q: fencing_token %d out of bounds (1..%d)", key, lease.FencingToken, c.NextFencingToken)
		}
		if otherKey, dup := seenLeaseTokens[lease.FencingToken]; dup {
			return fmt.Errorf("fleet checkpoint lease %q shares fencing_token %d with lease %q", key, lease.FencingToken, otherKey)
		}
		seenLeaseTokens[lease.FencingToken] = key
		acqTime, acqErr := time.Parse(time.RFC3339Nano, lease.AcquiredAt)
		if acqErr != nil {
			return fmt.Errorf("fleet checkpoint lease %q: invalid acquired_at %q: %w", key, lease.AcquiredAt, acqErr)
		}
		expTime, expErr := time.Parse(time.RFC3339Nano, lease.ExpiresAt)
		if expErr != nil {
			return fmt.Errorf("fleet checkpoint lease %q: invalid expires_at %q: %w", key, lease.ExpiresAt, expErr)
		}
		if !expTime.After(acqTime) {
			return fmt.Errorf("fleet checkpoint lease %q: expires_at (%s) must be after acquired_at (%s)", key, lease.ExpiresAt, lease.AcquiredAt)
		}
		if lease.ReservedRepos < 0 || lease.ReservedSteps < 0 || lease.ReservedPRs < 0 {
			return fmt.Errorf("fleet checkpoint lease %q: negative budget reservation", key)
		}
		if err := validateLeaseWorktreePath(lease.WorktreePath); err != nil {
			return fmt.Errorf("fleet checkpoint lease %q: %w", key, err)
		}
		if err := checkBoundedSum("max_repos", c.Budget.MaxRepos, c.Usage.ReposMigrated, resRepos, lease.ReservedRepos); err != nil {
			return fmt.Errorf("fleet checkpoint invariant violated: %w", err)
		}
		if err := checkBoundedSum("max_steps", c.Budget.MaxSteps, c.Usage.StepsExecuted, resSteps, lease.ReservedSteps); err != nil {
			return fmt.Errorf("fleet checkpoint invariant violated: %w", err)
		}
		prBase := c.Usage.PRsOpened
		if resPRs > 0 || lease.ReservedPRs > 0 {
			prBase = c.activePRBudgetUsed()
		}
		if err := checkBoundedSum("max_open_prs", c.Budget.MaxOpenPRs, prBase, resPRs, lease.ReservedPRs); err != nil {
			return fmt.Errorf("fleet checkpoint invariant violated: %w", err)
		}
		if addSumExceeds(0, resRepos, lease.ReservedRepos, math.MaxInt) ||
			addSumExceeds(0, resSteps, lease.ReservedSteps, math.MaxInt) ||
			addSumExceeds(0, resPRs, lease.ReservedPRs, math.MaxInt) {
			return fmt.Errorf("fleet checkpoint invariant violated: lease reservation counter overflow")
		}
		resRepos += lease.ReservedRepos
		resSteps += lease.ReservedSteps
		resPRs += lease.ReservedPRs
	}
	return nil
}

// PRKey returns the canonical centralized PR tracking key for (repoID, stepID).
func PRKey(repoID, stepID string) string {
	return repoID + "/" + strings.TrimSpace(stepID)
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return false
		}
	}
	return true
}
