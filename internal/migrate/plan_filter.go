package migrate

import (
	"context"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func loadOrBuildPlan(ctx context.Context, opts Options) (*plan.Plan, *model.ScanResult, error) {
	if opts.LoadedPlan == nil && opts.PlanPath == "" {
		scanRes, scanErr := scanner.ScanRepo(ctx, opts.RepoRoot, opts.Policy)
		if scanErr != nil {
			return nil, nil, fmt.Errorf("scan repository: %w", scanErr)
		}
		return plan.Build(scanRes, opts.BaseBranch), scanRes, nil
	}

	var (
		loadedPtr *plan.Plan
		loadErr   error
	)
	if opts.LoadedPlan != nil {
		loadedPtr, loadErr = validateLoadedPlan(opts.LoadedPlan, opts.PlanPath)
	} else {
		loadedPtr, loadErr = plan.LoadFile(opts.PlanPath)
	}
	if loadErr != nil {
		if errors.Is(loadErr, plan.ErrInvalidPlan) {
			return nil, nil, fmt.Errorf("%w: %w", ErrInvalidOption, loadErr)
		}
		return nil, nil, loadErr
	}
	loaded := *loadedPtr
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
				s.Branch = defaultStepBranch(s.Wave, s.ID, s.Scope)
			}
		}
		if s.DependsOn == nil {
			s.DependsOn = []string{}
		}
		if ruleErr := normalizeAndValidateStepRules(s); ruleErr != nil {
			return nil, nil, fmt.Errorf("plan file %s step %q: %w", planSourceLabel(opts.PlanPath), s.ID, ruleErr)
		}
	}

	scanPol := opts.Policy
	if scanPol.Pack == "" && loaded.Pack != "" {
		scanPol.Pack = loaded.Pack
	}
	scanRes, _ := scanner.ScanRepo(ctx, opts.RepoRoot, scanPol)
	return &loaded, scanRes, nil
}

func planSourceLabel(planPath string) string {
	if planPath == "" {
		return "<in-memory plan>"
	}
	return planPath
}

func validateLoadedPlan(src *plan.Plan, planPath string) (*plan.Plan, error) {
	cloned := src.Clone()
	label := planSourceLabel(planPath)
	if cloned.Steps == nil {
		return nil, fmt.Errorf("%w: plan file %s is missing a steps array", plan.ErrInvalidPlan, label)
	}
	if cloned.Pack != "" && !cloned.Pack.IsValid() {
		return nil, fmt.Errorf("%w: plan file %s has invalid pack %q", plan.ErrInvalidPlan, label, cloned.Pack)
	}
	if err := plan.ValidatePlan(cloned); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", plan.ErrInvalidPlan, label, err)
	}
	return cloned, nil
}

func defaultStepBranch(wave int, id string, scope plan.Scope) string {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		cleanID = "step"
	}
	ns := "pqc/"
	switch scope {
	case plan.ScopeRepoHardening:
		ns = "harden/"
	case plan.ScopeRepoSupplyChain:
		ns = "supply-chain/"
	default:
	}
	if strings.HasPrefix(cleanID, ns) {
		return cleanID
	}
	prefix := fmt.Sprintf("w%d-", wave)
	if strings.HasPrefix(cleanID, prefix) {
		return ns + cleanID
	}
	if wave > 0 {
		return fmt.Sprintf("%sw%d-%s", ns, wave, cleanID)
	}
	return ns + cleanID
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
		case StatusAwaitingRollout:
			sum.AwaitingRollout++
		case StatusRuntimeVerified:
			sum.RuntimeVerified++
		}
		if s.PRURL != "" && !s.PRReused {
			sum.PRsOpened++
		}
	}
	return sum
}
