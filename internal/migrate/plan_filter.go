package migrate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func loadOrBuildPlan(ctx context.Context, opts Options) (*plan.Plan, *model.ScanResult, error) {
	if opts.PlanPath == "" {
		scanRes, scanErr := scanner.ScanRepo(ctx, opts.RepoRoot, opts.Policy)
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
	if loaded.Pack != "" && !loaded.Pack.IsValid() {
		return nil, nil, fmt.Errorf("plan file %s has invalid pack %q", opts.PlanPath, loaded.Pack)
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
				s.Branch = defaultStepBranch(s.Wave, s.ID, s.Scope)
			}
		}
		if s.DependsOn == nil {
			s.DependsOn = []string{}
		}
		if ruleErr := normalizeAndValidateStepRules(s); ruleErr != nil {
			return nil, nil, fmt.Errorf("plan file %s step %q: %w", opts.PlanPath, s.ID, ruleErr)
		}
	}

	scanPol := opts.Policy
	if scanPol.Pack == "" && loaded.Pack != "" {
		scanPol.Pack = loaded.Pack
	}
	scanRes, _ := scanner.ScanRepo(ctx, opts.RepoRoot, scanPol)
	return &loaded, scanRes, nil
}

func defaultStepBranch(wave int, id string, scope plan.Scope) string {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		cleanID = "step"
	}
	ns := "pqc/"
	if scope == plan.ScopeRepoHardening {
		ns = "harden/"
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
		}
		if s.PRURL != "" {
			sum.PRsOpened++
		}
	}
	return sum
}
