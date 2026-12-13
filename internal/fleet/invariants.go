package fleet

import (
	"errors"
	"fmt"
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

// ValidateInvariants enforces domain and budget invariants on a fleet Checkpoint.
func (c *Checkpoint) ValidateInvariants() error {
	if c == nil {
		return errors.New("fleet checkpoint invariant violated: nil Checkpoint")
	}
	if c.Version != "" && c.Version != CheckpointVersion {
		return fmt.Errorf("fleet checkpoint invariant violated: unsupported version %q", c.Version)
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
		if rc.PlanSteps < 0 {
			return fmt.Errorf("fleet checkpoint repo %q: negative plan_steps %d", id, rc.PlanSteps)
		}
		if rc.Scan != nil {
			if rc.Scan.FilesScanned < 0 || rc.Scan.ActiveFindings < 0 || rc.Scan.ErrorFindings < 0 || rc.Scan.AuditSkipped < 0 || rc.Scan.AssetsCount < 0 {
				return fmt.Errorf("fleet checkpoint repo %q: negative scan summary counter", id)
			}
			if rc.Scan.ErrorFindings > rc.Scan.ActiveFindings {
				return fmt.Errorf("fleet checkpoint repo %q: error_findings (%d) exceeds active_findings (%d)", id, rc.Scan.ErrorFindings, rc.Scan.ActiveFindings)
			}
		}
		if rc.Probe != nil {
			if rc.Probe.EndpointsDiscovered < 0 || rc.Probe.TargetsProbed < 0 || rc.Probe.Reachable < 0 || rc.Probe.Unreachable < 0 {
				return fmt.Errorf("fleet checkpoint repo %q: negative probe summary counter", id)
			}
		}
		if rc.Migrate != nil {
			if rc.Migrate.StepsTotal < 0 || rc.Migrate.StepsVerified < 0 || rc.Migrate.StepsDryRun < 0 || rc.Migrate.StepsPlateau < 0 || rc.Migrate.StepsFailed < 0 || rc.Migrate.StepsSkipped < 0 {
				return fmt.Errorf("fleet checkpoint repo %q: negative migrate summary counter", id)
			}
		}
	}

	for key, pr := range c.PRs {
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
		if !pr.Status.IsValid() {
			return fmt.Errorf("fleet checkpoint PR %q: invalid status %q", key, pr.Status)
		}
		if pr.Status == PRStatusOpened && strings.TrimSpace(pr.PRURL) == "" {
			return fmt.Errorf("fleet checkpoint PR %q: status=opened requires non-empty pr_url", key)
		}
	}
	return nil
}

// PRKey returns the canonical centralized PR tracking key for (repoID, stepID).
func PRKey(repoID, stepID string) string {
	return repoID + "/" + strings.TrimSpace(stepID)
}
