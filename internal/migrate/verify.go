package migrate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
	"github.com/mattpjohnston/latis/internal/verify"
)

var (
	reGoModModuleLine = regexp.MustCompile(`(?m)^\s*module\s+\S+`)
	reGoModGoVersion  = regexp.MustCompile(`(?m)^\s*go\s+\d+\.\d+`)
	reDockerFromLine  = regexp.MustCompile(`(?im)^\s*FROM\s+\S+`)
)

// VerifyStep runs deterministic adversarial verification over step.BaseBranch..HEAD
// inside repoRoot without ever invoking a shell on repository-controlled paths.
func VerifyStep(ctx context.Context, repoRoot string, step plan.Step, pol policy.Policy) ([]CheckResult, []string, bool) {
	checks := []CheckResult{}
	allPassed := true

	changes, err := gitDiffNameStatus(ctx, repoRoot, step.BaseBranch, "HEAD")
	if err != nil {
		checks = append(checks, CheckResult{
			Name:   "changes-present",
			Passed: false,
			Error:  err.Error(),
		})
		return checks, nil, false
	}
	changed := make([]string, 0, len(changes))
	for _, ch := range changes {
		changed = append(changed, ch.Path)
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

	// 1. Enforce step file scope (reject unrelated edits and any file deletions).
	scopeCheck := checkStepScope(step, changes)
	checks = append(checks, scopeCheck)
	if !scopeCheck.Passed {
		allPassed = false
	}

	// 2. Enforce target file integrity and positive post-quantum/stopgap posture.
	integrityCheck := checkTargetIntegrity(ctx, repoRoot, step, pol)
	checks = append(checks, integrityCheck)
	if !integrityCheck.Passed {
		allPassed = false
	}

	// 3. Reject masking exemptions using canonical scanner detection and feedback ledger guard.
	exemptCheck := checkMaskingExemptions(ctx, repoRoot, step.BaseBranch, changed)
	checks = append(checks, exemptCheck)
	if !exemptCheck.Passed {
		allPassed = false
	}

	// 4. Verify all findings targeted by this step are resolved in a fresh deterministic scan.
	targetCheck := checkTargetFindingsResolved(ctx, repoRoot, step, pol)
	checks = append(checks, targetCheck)
	if !targetCheck.Passed {
		allPassed = false
	}

	// 5. Deterministic posture-delta downgrade and cross-file runtime compatibility gate.
	diffCheck := checkDiffGate(ctx, repoRoot, step.BaseBranch, pol)
	checks = append(checks, diffCheck)
	if !diffCheck.Passed {
		allPassed = false
	}

	// 6. Execute step-specific verify checks with zero shell interpolation.
	ranLoopback := false
	ranGoBuild := false
	ranGoTest := false

	for _, rawCmd := range step.VerifyCmds {
		cmdStr := strings.TrimSpace(rawCmd)
		if cmdStr == "" {
			continue
		}
		if strings.HasPrefix(cmdStr, "latis diff ") {
			continue
		}
		if strings.HasPrefix(cmdStr, "latis scan ") {
			continue
		}
		if strings.HasPrefix(cmdStr, "latis probe ") {
			continue
		}
		if cmdStr == "latis verify" || strings.HasPrefix(cmdStr, "latis verify ") {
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

		// Handle plan-generated Go build/test commands directly via exec.CommandContext + cmd.Dir
		// so repository paths never enter a shell interpreter.
		if isGeneratedGoVerifyCmd(cmdStr) {
			goChecks := runStepGoVerify(ctx, repoRoot, step, strings.Contains(cmdStr, "go test"))
			for _, gc := range goChecks {
				if strings.Contains(gc.Command, "go build") {
					ranGoBuild = true
				}
				if strings.Contains(gc.Command, "go test") {
					ranGoTest = true
				}
				checks = append(checks, gc)
				if !gc.Passed {
					allPassed = false
				}
			}
			continue
		}

		// Custom verify commands from user-supplied --plan JSON execute directly without a shell.
		custom := runDirectVerifyCmd(ctx, repoRoot, cmdStr)
		checks = append(checks, custom)
		if !custom.Passed {
			allPassed = false
		}
	}

	// Always enforce structured Go build/test for Go steps even if custom plan omitted verify_cmds.
	if step.ID == "w1-runtime-floors" && !ranGoBuild && hasGoModInStep(step.Files) {
		for _, gc := range runStepGoVerify(ctx, repoRoot, step, false) {
			checks = append(checks, gc)
			if !gc.Passed {
				allPassed = false
			}
		}
	}
	if step.ID == "w2-tls-go" && (!ranGoBuild || !ranGoTest) {
		for _, gc := range runStepGoVerify(ctx, repoRoot, step, true) {
			if ranGoBuild && strings.Contains(gc.Command, "go build") {
				continue
			}
			if ranGoTest && strings.Contains(gc.Command, "go test") {
				continue
			}
			checks = append(checks, gc)
			if !gc.Passed {
				allPassed = false
			}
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

func checkStepScope(step plan.Step, changes []gitFileChange) CheckResult {
	targetSet := map[string]bool{}
	targetDirs := map[string]bool{}
	for _, f := range step.Files {
		norm := filepath.ToSlash(f)
		targetSet[norm] = true
		targetDirs[path.Dir(norm)] = true
	}

	violations := []string{}
	for _, ch := range changes {
		norm := filepath.ToSlash(ch.Path)
		if strings.HasPrefix(ch.Status, "D") {
			violations = append(violations, fmt.Sprintf("deleted file %s is not permitted", norm))
			continue
		}
		if targetSet[norm] {
			continue
		}
		if isAllowedPairedFile(step, norm, targetSet, targetDirs) {
			continue
		}
		violations = append(violations, fmt.Sprintf("out-of-scope change (%s) to %s", ch.Status, norm))
	}

	if len(violations) > 0 {
		return CheckResult{
			Name:   "step-scope",
			Passed: false,
			Error:  "scope violation: " + strings.Join(violations, "; "),
		}
	}
	return CheckResult{
		Name:   "step-scope",
		Passed: true,
	}
}

func isAllowedPairedFile(step plan.Step, candidate string, targetSet, targetDirs map[string]bool) bool {
	dir := path.Dir(candidate)
	base := path.Base(candidate)
	lowerBase := strings.ToLower(base)

	switch step.Scope {
	case plan.ScopeRepoRuntime:
		switch lowerBase {
		case "go.sum":
			return hasFileInDir(targetSet, dir, "go.mod")
		case "package-lock.json", "pnpm-lock.yaml", "yarn.lock":
			return hasFileInDir(targetSet, dir, "package.json")
		case "cargo.lock":
			return hasFileInDir(targetSet, dir, "cargo.toml")
		case "poetry.lock", "uv.lock":
			return hasFileInDir(targetSet, dir, "pyproject.toml")
		}
		return false
	case plan.ScopeRepoKEX:
		if step.ID == "w2-tls-go" && targetDirs[dir] && strings.HasSuffix(lowerBase, "_test.go") {
			return true
		}
		return false
	case plan.ScopeRepoAuth:
		if step.ID == "w3-app-asym" && targetDirs[dir] && isPairedTestFile(lowerBase) {
			return true
		}
		return false
	default:
		return false
	}
}

func hasFileInDir(targetSet map[string]bool, dir, lowerName string) bool {
	for f := range targetSet {
		if path.Dir(f) == dir && strings.ToLower(path.Base(f)) == lowerName {
			return true
		}
	}
	return false
}

func isPairedTestFile(lowerBase string) bool {
	return strings.HasSuffix(lowerBase, "_test.go") ||
		strings.HasPrefix(lowerBase, "test_") && strings.HasSuffix(lowerBase, ".py") ||
		strings.HasSuffix(lowerBase, "_test.py") ||
		strings.HasSuffix(lowerBase, ".test.ts") ||
		strings.HasSuffix(lowerBase, ".spec.ts") ||
		strings.HasSuffix(lowerBase, ".test.js") ||
		strings.HasSuffix(lowerBase, ".spec.js")
}

func checkTargetIntegrity(ctx context.Context, repoRoot string, step plan.Step, pol policy.Policy) CheckResult {
	rulesByFile := map[string]map[model.RuleID]bool{}
	for _, f := range step.Findings {
		rel := filepath.ToSlash(f.File)
		if rulesByFile[rel] == nil {
			rulesByFile[rel] = map[model.RuleID]bool{}
		}
		rulesByFile[rel][f.RuleID] = true
	}

	violations := []string{}
	for _, rawFile := range step.Files {
		rel := filepath.ToSlash(rawFile)
		_, existedAtBase := gitTreeEntryMode(ctx, repoRoot, step.BaseBranch, rel)
		if !existedAtBase {
			continue
		}

		headMode, existsAtHead := gitTreeEntryMode(ctx, repoRoot, "HEAD", rel)
		if !existsAtHead {
			violations = append(violations, fmt.Sprintf("%s was deleted or renamed", rel))
			continue
		}
		if headMode == "120000" {
			violations = append(violations, fmt.Sprintf("%s was replaced with a symlink", rel))
			continue
		}

		fullPath := filepath.Join(repoRoot, filepath.FromSlash(rel))
		if info, statErr := os.Lstat(fullPath); statErr != nil {
			violations = append(violations, fmt.Sprintf("%s missing from working tree: %v", rel, statErr))
			continue
		} else if info.Mode()&os.ModeSymlink != 0 {
			violations = append(violations, fmt.Sprintf("%s is a symlink in working tree", rel))
			continue
		}

		headBytes, ok := gitShowFileBytes(ctx, repoRoot, "HEAD", rel)
		if !ok {
			violations = append(violations, fmt.Sprintf("unable to read %s at HEAD", rel))
			continue
		}
		if len(bytes.TrimSpace(headBytes)) == 0 {
			violations = append(violations, fmt.Sprintf("%s was blanked or emptied", rel))
			continue
		}

		var headAssets []model.Asset
		headPosture, headCerts := scanner.ScanFileBytes(rel, headBytes, pol, &headAssets)

		var baseAssets []model.Asset
		if baseBytes, baseOK := gitShowFileBytes(ctx, repoRoot, step.BaseBranch, rel); baseOK {
			_, _ = scanner.ScanFileBytes(rel, baseBytes, pol, &baseAssets)
		}

		rules := rulesByFile[rel]
		if msg := verifyPositivePosture(rel, headBytes, headPosture, headAssets, headCerts, len(baseAssets), rules, pol); msg != "" {
			violations = append(violations, msg)
		}
	}

	if len(violations) > 0 {
		return CheckResult{
			Name:   "target-integrity",
			Passed: false,
			Error:  "target integrity check failed: " + strings.Join(violations, "; "),
		}
	}
	return CheckResult{
		Name:   "target-integrity",
		Passed: true,
	}
}

func verifyPositivePosture(
	rel string,
	headBytes []byte,
	headPosture model.FilePosture,
	headAssets []model.Asset,
	headCerts int,
	baseAssetCount int,
	rules map[model.RuleID]bool,
	pol policy.Policy,
) string {
	isGo := strings.HasSuffix(strings.ToLower(rel), ".go")

	if rules[policy.RuleTLSVersion] {
		if !headPosture.TLS.HasTLS13 || headPosture.TLS.HasLegacyTLS {
			return fmt.Sprintf("%s lacks positive TLS 1.3 posture after remediation", rel)
		}
	}
	if rules[policy.RuleTLSKEX] {
		validGoDefault := isGo && !pol.WarnNilGoCurvePrefs && headPosture.TLS.HasTLS13 && !headPosture.TLS.HasClassicalOnlyKEX
		if (!headPosture.TLS.HasHybridKEX || headPosture.TLS.HasClassicalOnlyKEX) && !validGoDefault {
			return fmt.Sprintf("%s lacks positive hybrid ML-KEM TLS key-exchange posture after remediation", rel)
		}
	}
	if rules[policy.RuleSSHKEX] {
		if !headPosture.SSH.HasMLKEMKEX || headPosture.SSH.HasClassicalOnlyKEX {
			return fmt.Sprintf("%s lacks positive ML-KEM OpenSSH KexAlgorithms posture after remediation", rel)
		}
	}
	if rules[policy.RuleSSHAuth] {
		if len(headAssets) == 0 {
			return fmt.Sprintf("%s retains no SSH cryptographic configuration after remediation", rel)
		}
	}
	if rules[policy.RuleCertWeak] {
		if headCerts == 0 || !hasCompliantAsset(headAssets) {
			return fmt.Sprintf("%s lacks a valid compliant certificate after remediation", rel)
		}
	}
	if rules[policy.RuleIaCWeak] {
		if !hasCompliantAsset(headAssets) {
			return fmt.Sprintf("%s lacks a compliant IaC TLS policy asset after remediation", rel)
		}
	}
	if rules[policy.RuleAsymWeak] {
		if !hasCompliantAsset(headAssets) {
			return fmt.Sprintf("%s lacks positive compliant asymmetric cryptography after remediation", rel)
		}
	}
	if rules[policy.RuleDepFloor] {
		if msg := verifyManifestStructure(rel, headBytes); msg != "" {
			return msg
		}
	}
	if len(rules) == 0 && baseAssetCount > 0 && len(headAssets) == 0 {
		return fmt.Sprintf("%s stripped all previously inventoried cryptographic configuration", rel)
	}
	return ""
}

func hasCompliantAsset(assets []model.Asset) bool {
	for _, a := range assets {
		if a.Posture == model.PosturePQCReady || a.Posture == model.PostureStopgap || a.Posture == model.PostureQuantumSafe {
			return true
		}
	}
	return false
}

func verifyManifestStructure(rel string, data []byte) string {
	base := strings.ToLower(path.Base(rel))
	switch {
	case base == "go.mod":
		if !reGoModModuleLine.Match(data) || !reGoModGoVersion.Match(data) {
			return fmt.Sprintf("%s is missing required module or go version directives", rel)
		}
	case strings.HasPrefix(base, "dockerfile"):
		if !reDockerFromLine.Match(data) {
			return fmt.Sprintf("%s is missing a FROM instruction", rel)
		}
	case base == "package.json":
		var obj map[string]any
		if err := json.Unmarshal(data, &obj); err != nil || len(obj) == 0 {
			return fmt.Sprintf("%s is not a valid non-empty JSON object", rel)
		}
	case base == "cargo.toml":
		if !bytes.Contains(data, []byte("[")) {
			return fmt.Sprintf("%s is missing TOML sections", rel)
		}
	}
	return ""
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
		if scanner.HasExemptionMarker(added) {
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
	fields, parseErr := splitCommandArgs(cmdStr)
	if parseErr != nil {
		return []CheckResult{{
			Name:    "latis-verify",
			Command: cmdStr,
			Passed:  false,
			Error:   fmt.Sprintf("invalid latis verify command: %v", parseErr),
		}}
	}

	results := []CheckResult{}
	hasSpecific := false
	for i := 2; i < len(fields); i++ {
		switch fields[i] {
		case "--loopback":
			hasSpecific = true
			results = append(results, runLoopbackCheck(ctx))
		case "--sshd-config":
			hasSpecific = true
			if i+1 >= len(fields) || strings.HasPrefix(fields[i+1], "-") {
				results = append(results, CheckResult{
					Name:    "latis-verify-sshd",
					Command: cmdStr,
					Passed:  false,
					Error:   "missing path argument for --sshd-config",
				})
				continue
			}
			i++
			added := 0
			for _, rel := range strings.Split(fields[i], ",") {
				rel = strings.TrimSpace(rel)
				if rel == "" {
					continue
				}
				added++
				safeRel, relErr := sanitizeRepoRelPath(rel)
				if relErr != nil {
					results = append(results, CheckResult{
						Name:    "latis-verify-sshd",
						Command: "latis verify --sshd-config " + rel,
						Passed:  false,
						Error:   relErr.Error(),
					})
					continue
				}
				full := filepath.Join(repoRoot, safeRel)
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
			if added == 0 {
				results = append(results, CheckResult{
					Name:    "latis-verify-sshd",
					Command: cmdStr,
					Passed:  false,
					Error:   "empty path argument for --sshd-config",
				})
			}
		default:
			hasSpecific = true
			results = append(results, CheckResult{
				Name:    "latis-verify",
				Command: cmdStr,
				Passed:  false,
				Error:   fmt.Sprintf("unsupported latis verify flag %q in offline migration verification", fields[i]),
			})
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

func isGeneratedGoVerifyCmd(cmdStr string) bool {
	return cmdStr == "go build ./..." ||
		cmdStr == "go build ./... && go test ./..." ||
		(strings.HasPrefix(cmdStr, "cd ") && strings.Contains(cmdStr, "go build ./..."))
}

func hasGoModInStep(files []string) bool {
	for _, f := range files {
		if strings.ToLower(path.Base(filepath.ToSlash(f))) == "go.mod" {
			return true
		}
	}
	return false
}

func runStepGoVerify(ctx context.Context, repoRoot string, step plan.Step, includeTest bool) []CheckResult {
	dirs := resolveStepGoDirs(step)
	if len(dirs) == 0 {
		dirs = []string{"."}
	}

	results := make([]CheckResult, 0, len(dirs)*2)
	for _, relDir := range dirs {
		workDir, err := resolveSafeSubdir(repoRoot, relDir)
		if err != nil {
			results = append(results, CheckResult{
				Name:    "build-test",
				Command: "go build ./...",
				Passed:  false,
				Error:   err.Error(),
			})
			continue
		}
		results = append(results, execDirectCmd(ctx, workDir, formatGoCmdLabel(relDir, "go build ./..."), "go", "build", "./..."))
		if includeTest {
			results = append(results, execDirectCmd(ctx, workDir, formatGoCmdLabel(relDir, "go test ./..."), "go", "test", "./..."))
		}
	}
	return results
}

func resolveStepGoDirs(step plan.Step) []string {
	dirs := []string{}
	for _, f := range step.Files {
		norm := filepath.ToSlash(f)
		if strings.ToLower(path.Base(norm)) == "go.mod" {
			d := path.Dir(norm)
			if !slices.Contains(dirs, d) {
				dirs = append(dirs, d)
			}
		}
	}
	if len(dirs) > 0 {
		return dirs
	}
	goDirs := []string{}
	for _, f := range step.Files {
		norm := filepath.ToSlash(f)
		if strings.HasSuffix(strings.ToLower(norm), ".go") {
			d := path.Dir(norm)
			if !slices.Contains(goDirs, d) {
				goDirs = append(goDirs, d)
			}
		}
	}
	if len(goDirs) == 1 {
		return goDirs
	}
	return []string{"."}
}

func resolveSafeSubdir(repoRoot, relDir string) (string, error) {
	if relDir == "" || relDir == "." {
		return repoRoot, nil
	}
	safeRel, err := sanitizeRepoRelPath(relDir)
	if err != nil {
		return "", err
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", err
	}
	target := filepath.Join(absRoot, safeRel)
	relCheck, err := filepath.Rel(absRoot, target)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("directory %q escapes repository root", relDir)
	}
	return target, nil
}

func formatGoCmdLabel(relDir, goCmd string) string {
	if relDir == "" || relDir == "." {
		return goCmd
	}
	return fmt.Sprintf("(%s) %s", relDir, goCmd)
}

func runDirectVerifyCmd(ctx context.Context, repoRoot, cmdStr string) CheckResult {
	if hasUnsafeShellMeta(cmdStr) {
		return CheckResult{
			Name:    "build-test",
			Command: cmdStr,
			Passed:  false,
			Error:   "refusing verify command containing shell metacharacters; provide direct executable arguments",
		}
	}
	argv, err := splitCommandArgs(cmdStr)
	if err != nil || len(argv) == 0 {
		msg := "empty verify command"
		if err != nil {
			msg = err.Error()
		}
		return CheckResult{
			Name:    "build-test",
			Command: cmdStr,
			Passed:  false,
			Error:   msg,
		}
	}
	return execDirectCmd(ctx, repoRoot, cmdStr, argv[0], argv[1:]...)
}

func execDirectCmd(ctx context.Context, workDir, label, name string, args ...string) CheckResult {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = workDir
	out, err := cmd.CombinedOutput()
	raw := string(out)
	outStr := truncateText(raw, 4096)
	if err != nil {
		return CheckResult{
			Name:      "build-test",
			Command:   label,
			Passed:    false,
			Output:    outStr,
			rawOutput: raw,
			Error:     err.Error(),
		}
	}
	return CheckResult{
		Name:      "build-test",
		Command:   label,
		Passed:    true,
		Output:    outStr,
		rawOutput: raw,
	}
}

func hasUnsafeShellMeta(s string) bool {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle {
			continue
		}
		switch c {
		case ';', '|', '&', '$', '`', '<', '>', '(', ')', '\n', '\r':
			return true
		}
	}
	return false
}

func splitCommandArgs(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	inToken := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
		case inDouble:
			switch {
			case c == '\\' && i+1 < len(s):
				i++
				cur.WriteByte(s[i])
			case c == '"':
				inDouble = false
			default:
				cur.WriteByte(c)
			}
		default:
			switch c {
			case ' ', '\t', '\n', '\r':
				if inToken {
					args = append(args, cur.String())
					cur.Reset()
					inToken = false
				}
			case '\'':
				inSingle = true
				inToken = true
			case '"':
				inDouble = true
				inToken = true
			case '\\':
				if i+1 >= len(s) {
					return nil, errors.New("trailing backslash in verify command")
				}
				i++
				cur.WriteByte(s[i])
				inToken = true
			default:
				cur.WriteByte(c)
				inToken = true
			}
		}
	}
	if inSingle || inDouble {
		return nil, errors.New("unterminated quote in verify command")
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}
