package migrate

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
	"github.com/mattpjohnston/latis/internal/verify"
)

var reAddedExempt = regexp.MustCompile(`(?i)(?:pqc|latis)-exempt\s*:`)

// VerifyStep runs deterministic adversarial verification over step.BaseBranch..HEAD.
func VerifyStep(ctx context.Context, repoRoot string, step plan.Step, pol policy.Policy) ([]CheckResult, []string, bool) {
	checks := []CheckResult{}
	allPassed := true

	changed, err := gitChangedFilesRange(ctx, repoRoot, step.BaseBranch, "HEAD")
	if err != nil {
		checks = append(checks, CheckResult{
			Name:   "changes-present",
			Passed: false,
			Error:  err.Error(),
		})
		return checks, nil, false
	}
	if len(changed) == 0 {
		checks = append(checks, CheckResult{
			Name:   "changes-present",
			Passed: false,
			Error:  fmt.Sprintf("no committed changes on %s relative to %s", step.Branch, step.BaseBranch),
		})
		return checks, changed, false
	}
	checks = append(checks, CheckResult{
		Name:   "changes-present",
		Passed: true,
		Output: fmt.Sprintf("%d file(s) changed", len(changed)),
	})

	// 1. Reject masking exemptions (inline comments or feedback ledger waivers).
	exemptCheck := checkMaskingExemptions(ctx, repoRoot, step.BaseBranch, changed)
	checks = append(checks, exemptCheck)
	if !exemptCheck.Passed {
		allPassed = false
	}

	// 2. Verify all findings targeted by this step are resolved in a fresh deterministic scan.
	targetCheck := checkTargetFindingsResolved(ctx, repoRoot, step, pol)
	checks = append(checks, targetCheck)
	if !targetCheck.Passed {
		allPassed = false
	}

	// 3. Deterministic posture-delta downgrade & cross-file runtime compatibility gate.
	diffCheck := checkDiffGate(ctx, repoRoot, step.BaseBranch, pol)
	checks = append(checks, diffCheck)
	if !diffCheck.Passed {
		allPassed = false
	}

	// 4. Execute step-specific verify commands (in-process for latis verify; shell for build/test).
	ranLoopback := false
	for _, rawCmd := range step.VerifyCmds {
		cmdStr := strings.TrimSpace(rawCmd)
		if cmdStr == "" {
			continue
		}
		if strings.HasPrefix(cmdStr, "latis diff ") {
			// Already evaluated deterministically in checkDiffGate above.
			continue
		}
		if strings.HasPrefix(cmdStr, "latis scan ") {
			// Scoped target resolution and diff-gate regression checks already enforce this
			// without letting unrelated later-wave files block Wave 1 or Wave 2.
			continue
		}
		if strings.HasPrefix(cmdStr, "latis verify") {
			vChecks := runLatisVerifyCmd(ctx, repoRoot, cmdStr)
			for _, vc := range vChecks {
				if vc.Name == "latis-verify-loopback" {
					ranLoopback = true
				}
				checks = append(checks, vc)
				if !vc.Passed {
					allPassed = false
				}
			}
			continue
		}
		if strings.HasPrefix(cmdStr, "latis probe ") {
			// Live endpoint probing is out of scope for offline repo branches.
			continue
		}

		// Real build/test command execution.
		bt := runBuildTestCmd(ctx, repoRoot, cmdStr)
		checks = append(checks, bt)
		if !bt.Passed {
			allPassed = false
		}
	}

	if !ranLoopback && step.ID == "w2-tls-go" {
		lb := runLoopbackCheck(ctx)
		checks = append(checks, lb)
		if !lb.Passed {
			allPassed = false
		}
	}

	return checks, changed, allPassed
}

func checkMaskingExemptions(ctx context.Context, repoRoot, baseRef string, changed []string) CheckResult {
	violations := []string{}
	for _, rel := range changed {
		if filepath.ToSlash(rel) == ".latis/feedback.json" {
			violations = append(violations, "modified .latis/feedback.json waiver ledger")
		}
	}

	diffText, err := gitDiffUnifiedZero(ctx, repoRoot, baseRef, "HEAD")
	if err != nil {
		return CheckResult{
			Name:   "masking-exemption-guard",
			Passed: false,
			Error:  fmt.Sprintf("inspect diff for masking exemptions: %v", err),
		}
	}

	curFile := ""
	for _, line := range strings.Split(diffText, "\n") {
		if strings.HasPrefix(line, "+++ b/") {
			curFile = strings.TrimPrefix(line, "+++ b/")
			continue
		}
		if !strings.HasPrefix(line, "+") || strings.HasPrefix(line, "+++") {
			continue
		}
		added := line[1:]
		if reAddedExempt.MatchString(added) {
			violations = append(violations, fmt.Sprintf("%s added inline masking exemption: %s", curFile, strings.TrimSpace(added)))
		}
	}

	if len(violations) > 0 {
		return CheckResult{
			Name:   "masking-exemption-guard",
			Passed: false,
			Error:  "masking exemptions are rejected: " + strings.Join(violations, "; "),
		}
	}
	return CheckResult{
		Name:   "masking-exemption-guard",
		Passed: true,
	}
}

func checkTargetFindingsResolved(ctx context.Context, repoRoot string, step plan.Step, pol policy.Policy) CheckResult {
	scanRes, err := scanner.ScanRepo(ctx, repoRoot, pol)
	if err != nil {
		return CheckResult{
			Name:   "target-findings",
			Passed: false,
			Error:  fmt.Sprintf("rescan repository: %v", err),
		}
	}

	type fileRule struct {
		file string
		rule model.RuleID
	}
	targetPairs := map[fileRule]bool{}
	targetFPs := map[model.Fingerprint]bool{}
	for _, f := range step.Findings {
		targetPairs[fileRule{file: filepath.ToSlash(f.File), rule: f.RuleID}] = true
		if f.Fingerprint != "" {
			targetFPs[f.Fingerprint] = true
		}
	}
	targetFiles := map[string]bool{}
	for _, f := range step.Files {
		targetFiles[filepath.ToSlash(f)] = true
	}

	remaining := []model.Finding{}
	for _, f := range scanRes.ActiveFindings {
		if f.Severity == model.SeverityNote {
			continue
		}
		rel := filepath.ToSlash(f.File)
		if len(step.Findings) > 0 {
			if targetFPs[f.Fingerprint] || targetPairs[fileRule{file: rel, rule: f.RuleID}] {
				remaining = append(remaining, f)
				continue
			}
			// Always flag remaining cross-file compatibility errors involving target files.
			if f.RuleID == policy.RuleCompatMismatch && targetFiles[rel] {
				remaining = append(remaining, f)
			}
		} else if targetFiles[rel] && f.Severity == model.SeverityError {
			remaining = append(remaining, f)
		}
	}

	if len(remaining) > 0 {
		return CheckResult{
			Name:     "target-findings",
			Passed:   false,
			Findings: remaining,
			Error:    fmt.Sprintf("%d target finding(s) remain unresolved", len(remaining)),
		}
	}
	return CheckResult{
		Name:   "target-findings",
		Passed: true,
	}
}

func checkDiffGate(ctx context.Context, repoRoot, baseRef string, pol policy.Policy) CheckResult {
	gitRange := baseRef + "..HEAD"
	cmdLabel := fmt.Sprintf("latis diff . --range %s --fail-on-compat", gitRange)
	res, err := diffgate.EvaluateRange(ctx, repoRoot, gitRange, pol)
	if err != nil {
		return CheckResult{
			Name:    "latis-diff",
			Command: cmdLabel,
			Passed:  false,
			Error:   err.Error(),
		}
	}

	combined := make([]model.Finding, 0, len(res.Regressions)+len(res.CompatIssues))
	combined = append(combined, res.Regressions...)
	combined = append(combined, res.CompatIssues...)

	if res.GateStatus == model.GateFail || len(res.CompatIssues) > 0 {
		return CheckResult{
			Name:     "latis-diff",
			Command:  cmdLabel,
			Passed:   false,
			Findings: combined,
			Error:    fmt.Sprintf("gate=%s regressions=%d compat_issues=%d", res.GateStatus, len(res.Regressions), len(res.CompatIssues)),
		}
	}
	return CheckResult{
		Name:    "latis-diff",
		Command: cmdLabel,
		Passed:  true,
		Output:  fmt.Sprintf("gate=%s changed=%d", res.GateStatus, len(res.ChangedFiles)),
	}
}

func runLatisVerifyCmd(ctx context.Context, repoRoot, cmdStr string) []CheckResult {
	fields := strings.Fields(cmdStr)
	results := []CheckResult{}

	hasSpecific := false
	for i := 0; i < len(fields); i++ {
		switch fields[i] {
		case "--loopback":
			hasSpecific = true
			results = append(results, runLoopbackCheck(ctx))
		case "--sshd-config":
			hasSpecific = true
			if i+1 < len(fields) {
				i++
				for _, rel := range strings.Split(fields[i], ",") {
					rel = strings.TrimSpace(rel)
					if rel == "" {
						continue
					}
					full := filepath.Join(repoRoot, filepath.FromSlash(rel))
					sshRes := verify.SSHConfig(ctx, full)
					passed := sshRes.Error == "" && sshRes.PQCKEXActive
					errMsg := sshRes.Error
					if errMsg == "" && !sshRes.PQCKEXActive {
						errMsg = fmt.Sprintf("effective KexAlgorithms in %s lacks ML-KEM hybrid KEX: %s", rel, strings.Join(sshRes.EffectiveKEX, ","))
					}
					results = append(results, CheckResult{
						Name:    "latis-verify-sshd",
						Command: "latis verify --sshd-config " + rel,
						Passed:  passed,
						Output:  strings.Join(sshRes.EffectiveKEX, ","),
						Error:   errMsg,
					})
				}
			}
		}
	}
	if !hasSpecific {
		results = append(results, runLoopbackCheck(ctx))
	}
	return results
}

func runLoopbackCheck(ctx context.Context) CheckResult {
	pqcRes, classicRes, err := verify.LoopbackSelfTest(ctx)
	if err != nil {
		return CheckResult{
			Name:    "latis-verify-loopback",
			Command: "latis verify --loopback",
			Passed:  false,
			Error:   err.Error(),
		}
	}
	if !pqcRes.PQCKEXActive || classicRes.PQCKEXActive {
		return CheckResult{
			Name:    "latis-verify-loopback",
			Command: "latis verify --loopback",
			Passed:  false,
			Error:   fmt.Sprintf("loopback self-test failed: pqc_active=%t classic_active=%t", pqcRes.PQCKEXActive, classicRes.PQCKEXActive),
		}
	}
	return CheckResult{
		Name:    "latis-verify-loopback",
		Command: "latis verify --loopback",
		Passed:  true,
		Output:  fmt.Sprintf("negotiated=%s", pqcRes.NegotiatedGroup),
	}
}

func runBuildTestCmd(ctx context.Context, repoRoot, cmdStr string) CheckResult {
	cmd := exec.CommandContext(ctx, "sh", "-c", cmdStr)
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	outStr := truncateText(string(out), 4096)
	if err != nil {
		return CheckResult{
			Name:    "build-test",
			Command: cmdStr,
			Passed:  false,
			Output:  outStr,
			Error:   err.Error(),
		}
	}
	return CheckResult{
		Name:    "build-test",
		Command: cmdStr,
		Passed:  true,
		Output:  outStr,
	}
}
