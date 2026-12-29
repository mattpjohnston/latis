package plan

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// ErrInvalidPlan marks structurally invalid or malformed plan content loaded from disk.
var ErrInvalidPlan = errors.New("invalid plan")

// LoadFile reads, decodes, and structurally validates a plan JSON file.
func LoadFile(planPath string) (*Plan, error) {
	raw, err := os.ReadFile(planPath)
	if err != nil {
		return nil, fmt.Errorf("read --plan %s: %w", planPath, err)
	}
	var loaded Plan
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, fmt.Errorf("parse --plan %s: %w", planPath, err)
	}
	if loaded.Steps == nil {
		return nil, fmt.Errorf("%w: plan file %s is missing a steps array", ErrInvalidPlan, planPath)
	}
	if loaded.Pack != "" && !loaded.Pack.IsValid() {
		return nil, fmt.Errorf("%w: plan file %s has invalid pack %q", ErrInvalidPlan, planPath, loaded.Pack)
	}
	if err := ValidatePlan(&loaded); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidPlan, planPath, err)
	}
	return &loaded, nil
}

// Clone returns a deep copy of p, preserving nil vs empty slices so callers can safely
// apply defaults without mutating the original plan.
func (p *Plan) Clone() *Plan {
	if p == nil {
		return nil
	}
	cp := *p
	cp.SizeSkippedFiles = slices.Clone(p.SizeSkippedFiles)
	if p.Steps != nil {
		cp.Steps = make([]Step, len(p.Steps))
		for i, s := range p.Steps {
			s.DependsOn = slices.Clone(s.DependsOn)
			s.Files = slices.Clone(s.Files)
			s.Rules = slices.Clone(s.Rules)
			s.Findings = slices.Clone(s.Findings)
			s.VerifyCmds = slices.Clone(s.VerifyCmds)
			cp.Steps[i] = s
		}
	}
	return &cp
}

// ValidatePlan rejects structurally unsafe plans loaded from disk: duplicate step IDs,
// dependencies on steps the plan does not contain, and targets outside the repository.
func ValidatePlan(p *Plan) error {
	if p == nil {
		return errors.New("plan is empty")
	}
	ids := make(map[string]bool, len(p.Steps))
	for _, s := range p.Steps {
		if ids[s.ID] {
			return fmt.Errorf("duplicate step ID %q", s.ID)
		}
		ids[s.ID] = true
	}
	for _, s := range p.Steps {
		for _, dep := range s.DependsOn {
			if !ids[dep] {
				return fmt.Errorf("step %q depends on unknown step %q", s.ID, dep)
			}
		}
		for _, f := range s.Files {
			if err := validateStepTarget(f); err != nil {
				return fmt.Errorf("step %q: %w", s.ID, err)
			}
		}
	}
	return nil
}

var windowsDrivePrefix = regexp.MustCompile(`^[A-Za-z]:`)

func validateStepTarget(target string) error {
	if strings.TrimSpace(target) == "" {
		return errors.New("empty target file")
	}
	if strings.ContainsRune(target, 0) {
		return fmt.Errorf("target file %q contains a NUL byte", target)
	}
	// Backslashes and drive letters are separators on Windows, so treat them as such everywhere.
	slashed := strings.ReplaceAll(target, `\`, "/")
	if policy.IsLiveWireFileRef(target) {
		// A live endpoint is not a file, but a traversal segment would still escape if joined to a path.
		for _, seg := range strings.Split(slashed, "/") {
			if seg == ".." {
				return fmt.Errorf("target %q contains a path traversal segment", target)
			}
		}
		return nil
	}
	clean := path.Clean(slashed)
	if strings.HasPrefix(slashed, "/") || windowsDrivePrefix.MatchString(slashed) || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("target file %q escapes the repository root", target)
	}
	return nil
}

// newViolationRule extracts the scan rule that diff-gate messages name for newly introduced findings.
var newViolationRule = regexp.MustCompile(`^New [^(]*\((LATIS-[A-Z]+-[0-9]{3})\): `)

// StepIDForGateFinding returns the remediation step a diff-gate finding maps to, or "" when
// the finding alone does not determine one.
func StepIDForGateFinding(f model.Finding) string {
	if f.PlanStepID != "" {
		return f.PlanStepID
	}
	switch f.RuleID {
	case policy.RuleCompatMismatch:
		// Build routes every finding of this rule to the runtime wave once any is present.
		return classifyFinding(f, true)
	case policy.RuleGateTLSDowngrade:
		f.RuleID = policy.RuleTLSKEX
		return classifyFinding(f, false)
	case policy.RuleGateSSHDowngrade:
		if f.SourceFingerprint == "" {
			return ""
		}
		f.RuleID = policy.RuleSSHKEX
		return classifyFinding(f, false)
	case policy.RuleGateSupplyChainRegression:
		return classifyFinding(f, false)
	case policy.RuleGateNewClassical, policy.RuleGateHardeningRegression, policy.RuleGateAgentSecRegression:
		m := newViolationRule.FindStringSubmatch(f.Message)
		if m == nil {
			return ""
		}
		f.RuleID = model.RuleID(m[1])
		return classifyFinding(f, false)
	default:
		return ""
	}
}
