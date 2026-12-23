package fleet

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"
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
	if c.Usage.ReposMigrated < 0 || c.Usage.StepsExecuted < 0 || c.Usage.PRsOpened < 0 || c.Usage.ReposDeferred < 0 {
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
			if rc.Probe.EndpointsDiscovered < 0 || rc.Probe.TargetsProbed < 0 || rc.Probe.Reachable < 0 || rc.Probe.Unreachable < 0 || rc.Probe.DriftFindings < 0 {
				return fmt.Errorf("fleet checkpoint repo %q: negative probe summary counter", id)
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
	return nil
}

// PRKey returns the canonical centralized PR tracking key for (repoID, stepID).
func PRKey(repoID, stepID string) string {
	return repoID + "/" + strings.TrimSpace(stepID)
}
