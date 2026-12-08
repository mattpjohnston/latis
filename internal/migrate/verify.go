package migrate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
	"github.com/mattpjohnston/latis/internal/verify"
)

// VerifyStep runs deterministic adversarial verification over step.BaseBranch..HEAD
// inside repoRoot without ever invoking a shell on repository-controlled paths.
func VerifyStep(ctx context.Context, repoRoot string, step plan.Step, pol policy.Policy) ([]CheckResult, []string, bool) {
	baseSHA, err := gitRevParse(ctx, repoRoot, step.BaseBranch)
	if err != nil {
		return []CheckResult{{
			Name:   "changes-present",
			Passed: false,
			Error:  fmt.Sprintf("resolve base branch %s: %v", step.BaseBranch, err),
		}}, nil, false
	}
	headCommitSHA, err := gitRevParse(ctx, repoRoot, "HEAD")
	if err != nil {
		return []CheckResult{{
			Name:   "changes-present",
			Passed: false,
			Error:  fmt.Sprintf("resolve HEAD commit: %v", err),
		}}, nil, false
	}
	headTreeSHA, err := gitRevParse(ctx, repoRoot, headCommitSHA+"^{tree}")
	if err != nil {
		return []CheckResult{{
			Name:   "changes-present",
			Passed: false,
			Error:  fmt.Sprintf("resolve HEAD tree: %v", err),
		}}, nil, false
	}
	return verifyStepAtCommit(ctx, repoRoot, step, pol, baseSHA, headCommitSHA, headTreeSHA)
}

// verifyStepAtCommit binds every deterministic verification check to exact immutable
// baseSHA, headCommitSHA, and headTreeSHA objects captured before any check runs.
func verifyStepAtCommit(ctx context.Context, repoRoot string, step plan.Step, pol policy.Policy, baseSHA, headCommitSHA, headTreeSHA string) ([]CheckResult, []string, bool) {
	checks := []CheckResult{}
	allPassed := true

	changes, err := gitDiffNameStatus(ctx, repoRoot, baseSHA, headCommitSHA)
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

	// 2. Enforce target file integrity and positive post-quantum/stopgap posture against the bound tree SHA.
	integrityCheck := checkTargetIntegrityAtTree(ctx, repoRoot, step, pol, baseSHA, headTreeSHA)
	checks = append(checks, integrityCheck)
	if !integrityCheck.Passed {
		allPassed = false
	}

	// 3. Reject masking exemptions using canonical scanner detection and feedback ledger guard.
	exemptCheck := checkMaskingExemptionsAtCommit(ctx, repoRoot, baseSHA, headCommitSHA, changed)
	checks = append(checks, exemptCheck)
	if !exemptCheck.Passed {
		allPassed = false
	}

	// 4. Verify all findings targeted by this step are resolved in a fresh deterministic scan.
	targetCheck := checkTargetFindingsResolvedAtCommit(ctx, repoRoot, step, pol, headCommitSHA)
	checks = append(checks, targetCheck)
	if !targetCheck.Passed {
		allPassed = false
	}

	// 5. Deterministic posture-delta downgrade and cross-file runtime compatibility gate.
	diffCheck := checkDiffGateAtCommit(ctx, repoRoot, baseSHA, headCommitSHA, pol)
	checks = append(checks, diffCheck)
	if !diffCheck.Passed {
		allPassed = false
	}

	// 6. Execute step-specific verify checks with zero shell interpolation.
	ranLoopback := false
	ranGoBuild := false
	ranGoTest := false
	checkedSSHD := map[string]bool{}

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
			vChecks := runLatisVerifyCmd(ctx, repoRoot, cmdStr, step, pol, headTreeSHA, checkedSSHD)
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

		// Handle structured Go build/test verify commands (including `cd <dir> && go build/test ./...`)
		// directly via exec.CommandContext + cmd.Dir so repository paths never enter a shell interpreter.
		if goDir, doBuild, doTest, ok := parseGoVerifyCmd(cmdStr); ok {
			goChecks := runGoVerifyInDir(ctx, repoRoot, goDir, doBuild, doTest)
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

	// Ensure sshd -T effective-config verification always runs on sshd_config targets
	// for SSH KEX and SSH auth steps even when a custom plan omits verify_cmds.
	if step.ID == "w2-ssh-kex" || step.ID == "w3-ssh-auth" || slices.Contains(step.Rules, policy.RuleSSHKEX) || slices.Contains(step.Rules, policy.RuleSSHAuth) {
		for _, f := range step.Files {
			norm := filepath.ToSlash(f)
			if strings.Contains(strings.ToLower(path.Base(norm)), "sshd_config") && !checkedSSHD[norm] {
				checkedSSHD[norm] = true
				sc := verifySSHDConfigCheckAtTree(ctx, repoRoot, norm, step, pol, headTreeSHA)
				checks = append(checks, sc)
				if !sc.Passed {
					allPassed = false
				}
			}
		}
	}

	return checks, changed, allPassed
}

func checkStepScope(step plan.Step, changes []gitFileChange) CheckResult {
	targetSet := map[string]bool{}
	for _, f := range step.Files {
		norm := filepath.ToSlash(f)
		targetSet[norm] = true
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
		if isAllowedPairedLockfile(step, norm, targetSet) {
			continue
		}
		if isTestFilePath(norm) {
			violations = append(violations, fmt.Sprintf("test file modification (%s) to %s is not permitted", ch.Status, norm))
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

func isAllowedPairedLockfile(step plan.Step, candidate string, targetSet map[string]bool) bool {
	if step.Scope != plan.ScopeRepoRuntime {
		return false
	}
	dir := path.Dir(candidate)
	lowerBase := strings.ToLower(path.Base(candidate))
	switch lowerBase {
	case "go.sum":
		return hasFileInDir(targetSet, dir, "go.mod")
	case "package-lock.json", "pnpm-lock.yaml", "yarn.lock":
		return hasFileInDir(targetSet, dir, "package.json")
	case "cargo.lock":
		return hasFileInDir(targetSet, dir, "cargo.toml")
	case "poetry.lock", "uv.lock":
		return hasFileInDir(targetSet, dir, "pyproject.toml")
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

func isTestFilePath(rel string) bool {
	lower := strings.ToLower(filepath.ToSlash(rel))
	base := path.Base(lower)
	return strings.HasPrefix(lower, "test/") ||
		strings.HasPrefix(lower, "tests/") ||
		strings.Contains(lower, "/test/") ||
		strings.Contains(lower, "/tests/") ||
		strings.HasSuffix(base, "_test.go") ||
		(strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py")) ||
		strings.HasSuffix(base, "_test.py") ||
		strings.HasSuffix(base, ".test.ts") ||
		strings.HasSuffix(base, ".spec.ts") ||
		strings.HasSuffix(base, ".test.js") ||
		strings.HasSuffix(base, ".spec.js")
}

func checkTargetIntegrityAtTree(ctx context.Context, repoRoot string, step plan.Step, pol policy.Policy, baseSHA, headTreeSHA string) CheckResult {
	rulesByFile := map[string][]model.RuleID{}
	for _, f := range step.Findings {
		rel := filepath.ToSlash(f.File)
		if !slices.Contains(rulesByFile[rel], f.RuleID) {
			rulesByFile[rel] = append(rulesByFile[rel], f.RuleID)
		}
	}

	var sshTree *gitSSHTree
	violations := []string{}
	for _, rawFile := range step.Files {
		rel := filepath.ToSlash(rawFile)
		_, existedAtBase := gitTreeEntryMode(ctx, repoRoot, baseSHA, rel)
		if !existedAtBase {
			continue
		}

		headMode, existsAtHead := gitTreeEntryMode(ctx, repoRoot, headTreeSHA, rel)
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

		headBytes, ok := gitShowFileBytes(ctx, repoRoot, headTreeSHA, rel)
		if !ok {
			violations = append(violations, fmt.Sprintf("unable to read %s at verified tree %s", rel, shortSHA(headTreeSHA)))
			continue
		}
		if diskBytes, readErr := os.ReadFile(fullPath); readErr != nil || !bytes.Equal(diskBytes, headBytes) {
			violations = append(violations, fmt.Sprintf("%s working tree contents do not match committed tree %s", rel, shortSHA(headTreeSHA)))
			continue
		}

		baseBytes, _ := gitShowFileBytes(ctx, repoRoot, baseSHA, rel)
		targetRules := rulesByFile[rel]
		if len(targetRules) == 0 && len(step.Rules) > 0 {
			targetRules = step.Rules
		}

		if sshTree == nil {
			sshTree = newGitSSHTree(ctx, repoRoot, headTreeSHA)
		}
		if msg := scanner.VerifyFileRemediationWithTree(rel, baseBytes, headBytes, targetRules, pol, sshTree); msg != "" {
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

func isExpectedBinaryExt(rel string) bool {
	switch strings.ToLower(path.Ext(filepath.ToSlash(rel))) {
	case ".der", ".p12", ".pfx", ".jks", ".keystore", ".bks":
		return true
	default:
		return false
	}
}

func extractBinaryDiffPath(line string) (string, bool) {
	if !strings.HasPrefix(line, "Binary files ") || !strings.HasSuffix(line, " differ") {
		return "", false
	}
	body := strings.TrimSuffix(strings.TrimPrefix(line, "Binary files "), " differ")
	idx := strings.LastIndex(body, " and ")
	if idx < 0 {
		return "", true
	}
	right := strings.TrimSpace(body[idx+len(" and "):])
	left := strings.TrimSpace(body[:idx])
	for _, side := range []string{right, left} {
		side = strings.Trim(side, `"`)
		if strings.HasPrefix(side, "b/") {
			return filepath.ToSlash(strings.TrimPrefix(side, "b/")), true
		}
		if strings.HasPrefix(side, "a/") {
			return filepath.ToSlash(strings.TrimPrefix(side, "a/")), true
		}
	}
	return "", true
}

func checkMaskingExemptionsAtCommit(ctx context.Context, repoRoot, baseSHA, headCommitSHA string, changed []string) CheckResult {
	violations := []string{}
	for _, rel := range changed {
		if filepath.ToSlash(rel) == ".latis/feedback.json" {
			violations = append(violations, "modified .latis/feedback.json waiver ledger")
		}
	}

	binaryReported := map[string]bool{}
	binaryFiles, binErr := gitDiffBinaryFiles(ctx, repoRoot, baseSHA, headCommitSHA)
	if binErr != nil {
		return CheckResult{
			Name:   "masking-exemption-guard",
			Passed: false,
			Error:  fmt.Sprintf("inspect diff for binary files: %v", binErr),
		}
	}
	for _, rel := range binaryFiles {
		norm := filepath.ToSlash(rel)
		if isExpectedBinaryExt(norm) {
			continue
		}
		binaryReported[norm] = true
		violations = append(violations, fmt.Sprintf("refused binary diff for text file %s (cannot inspect for inline masking exemptions)", norm))
	}

	diffText, err := gitDiffUnifiedZero(ctx, repoRoot, baseSHA, headCommitSHA)
	if err != nil {
		return CheckResult{
			Name:   "masking-exemption-guard",
			Passed: false,
			Error:  fmt.Sprintf("inspect diff for masking exemptions: %v", err),
		}
	}

	curFile := ""
	for _, line := range strings.Split(diffText, "\n") {
		if binPath, isBin := extractBinaryDiffPath(line); isBin {
			target := binPath
			if target == "" {
				target = curFile
			}
			if target == "" {
				if !binaryReported["<unknown>"] {
					binaryReported["<unknown>"] = true
					violations = append(violations, "refused binary diff for text file (cannot inspect for inline masking exemptions)")
				}
				continue
			}
			if !isExpectedBinaryExt(target) && !binaryReported[target] {
				binaryReported[target] = true
				violations = append(violations, fmt.Sprintf("refused binary diff for text file %s (cannot inspect for inline masking exemptions)", target))
			}
			continue
		}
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

func checkTargetFindingsResolvedAtCommit(ctx context.Context, repoRoot string, step plan.Step, pol policy.Policy, headCommitSHA string) CheckResult {
	if !gitWorkingTreeMatchesCommit(ctx, repoRoot, headCommitSHA) {
		return CheckResult{
			Name:   "target-findings",
			Passed: false,
			Error:  fmt.Sprintf("working tree drifted from bound commit %s before scan", shortSHA(headCommitSHA)),
		}
	}
	scanRes, err := scanner.ScanRepo(ctx, repoRoot, pol)
	if err != nil {
		return CheckResult{
			Name:   "target-findings",
			Passed: false,
			Error:  fmt.Sprintf("rescan repository: %v", err),
		}
	}
	if !gitWorkingTreeMatchesCommit(ctx, repoRoot, headCommitSHA) {
		return CheckResult{
			Name:   "target-findings",
			Passed: false,
			Error:  fmt.Sprintf("working tree drifted from bound commit %s during scan", shortSHA(headCommitSHA)),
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

func checkDiffGateAtCommit(ctx context.Context, repoRoot, baseSHA, headCommitSHA string, pol policy.Policy) CheckResult {
	gitRange := baseSHA + ".." + headCommitSHA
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

func runLatisVerifyCmd(ctx context.Context, repoRoot, cmdStr string, step plan.Step, pol policy.Policy, headTreeSHA string, checkedSSHD map[string]bool) []CheckResult {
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
				norm := filepath.ToSlash(rel)
				if checkedSSHD != nil {
					checkedSSHD[norm] = true
				}
				results = append(results, verifySSHDConfigCheckAtTree(ctx, repoRoot, rel, step, pol, headTreeSHA))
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

// gitSSHTree implements scanner.SSHFileTree strictly over an immutable git tree SHA
// using --no-replace-objects so SSH Include resolution never reads the host filesystem
// or mutable working tree.
type gitSSHTree struct {
	ctx      context.Context
	repoRoot string
	treeSHA  string
	loaded   bool
	modes    map[string]string
	paths    []string
}

func newGitSSHTree(ctx context.Context, repoRoot, treeSHA string) *gitSSHTree {
	return &gitSSHTree{
		ctx:      ctx,
		repoRoot: repoRoot,
		treeSHA:  treeSHA,
	}
}

func (g *gitSSHTree) load() error {
	if g.loaded {
		return nil
	}
	cmd := gitCommand(g.ctx, g.repoRoot, "ls-tree", "-r", "-z", g.treeSHA)
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("git ls-tree %s: %w", shortSHA(g.treeSHA), err)
	}
	g.modes = map[string]string{}
	g.paths = nil
	for _, entry := range bytes.Split(out, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		tabIdx := bytes.IndexByte(entry, '\t')
		if tabIdx <= 0 || tabIdx+1 >= len(entry) {
			continue
		}
		meta := strings.Fields(string(entry[:tabIdx]))
		if len(meta) < 2 {
			continue
		}
		mode := meta[0]
		objType := meta[1]
		rel := strings.TrimPrefix(filepath.ToSlash(string(entry[tabIdx+1:])), "./")
		if rel == "" || objType != "blob" {
			continue
		}
		g.modes[rel] = mode
		g.paths = append(g.paths, rel)
	}
	slices.Sort(g.paths)
	g.loaded = true
	return nil
}

func (g *gitSSHTree) ListPaths() ([]string, error) {
	if err := g.load(); err != nil {
		return nil, err
	}
	return g.paths, nil
}

func (g *gitSSHTree) ReadEntry(rel string) ([]byte, bool, string, error) {
	if err := g.load(); err != nil {
		return nil, false, "", err
	}
	norm := strings.TrimPrefix(filepath.ToSlash(rel), "./")
	mode, ok := g.modes[norm]
	if !ok {
		return nil, false, "", fmt.Errorf("file %s does not exist in bound tree %s", norm, shortSHA(g.treeSHA))
	}
	data, showOK := gitShowFileBytes(g.ctx, g.repoRoot, g.treeSHA, norm)
	if !showOK {
		return nil, false, "", fmt.Errorf("unable to read %s from bound tree %s", norm, shortSHA(g.treeSHA))
	}
	if mode == "120000" {
		return nil, true, string(data), nil
	}
	if mode != "100644" && mode != "100755" {
		return nil, false, "", fmt.Errorf("unsupported git mode %s for SSH include %s", mode, norm)
	}
	return data, false, "", nil
}

func verifySSHDConfigCheckAtTree(ctx context.Context, repoRoot, rel string, step plan.Step, pol policy.Policy, headTreeSHA string) CheckResult {
	safeRel, relErr := sanitizeRepoRelPath(rel)
	if relErr != nil {
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   relErr.Error(),
		}
	}
	norm := filepath.ToSlash(safeRel)

	// Read and resolve the exact committed sshd_config (and any tree-confined Include files)
	// from headTreeSHA so sshd -T inspects only the immutable bound tree snapshot.
	data, ok := gitShowFileBytes(ctx, repoRoot, headTreeSHA, norm)
	if !ok {
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   fmt.Sprintf("unable to read %s from bound tree %s", norm, shortSHA(headTreeSHA)),
		}
	}

	sshTree := newGitSSHTree(ctx, repoRoot, headTreeSHA)
	resolved, resErr := scanner.ResolveSSHConfig(norm, data, sshTree)
	if resErr != nil {
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   fmt.Sprintf("%s failed SSH Include resolution: %v", rel, resErr),
		}
	}

	var effAssets []model.Asset
	effFP := scanner.ScanResolvedSSHConfig(resolved, pol, &effAssets)
	if effFP.SSH.HasControlChar {
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   fmt.Sprintf("%s (or an included file) contains unsafe control characters in SSH directives", rel),
		}
	}

	resolvedPaths := map[string]bool{norm: true}
	collectResolvedSSHPaths(resolved, resolvedPaths)
	sshRoot := path.Dir(norm)

	needKEX := step.ID == "w2-ssh-kex" || slices.Contains(step.Rules, policy.RuleSSHKEX)
	needHostKey := false
	needPubkey := false
	for _, f := range step.Findings {
		fRel := strings.TrimPrefix(filepath.ToSlash(f.File), "./")
		matchesConfig := fRel == norm || resolvedPaths[fRel] ||
			(sshRoot != "." && strings.HasPrefix(fRel, sshRoot+"/")) ||
			(sshRoot == "." && strings.HasPrefix(fRel, "sshd_config.d/"))
		if !matchesConfig {
			continue
		}
		if f.RuleID == policy.RuleSSHKEX {
			needKEX = true
		}
		if f.RuleID == policy.RuleSSHAuth && f.Severity != model.SeverityNote {
			if strings.Contains(f.Message, "HostKeyAlgorithms") {
				needHostKey = true
			}
			if strings.Contains(f.Message, "PubkeyAcceptedAlgorithms") {
				needPubkey = true
			}
		}
	}
	if (step.ID == "w3-ssh-auth" || slices.Contains(step.Rules, policy.RuleSSHAuth)) && !needHostKey && !needPubkey {
		needPubkey = true
	}
	if !needKEX && !needHostKey && !needPubkey {
		needKEX = true
	}

	if needKEX && effFP.SSH.HasClassicalOnlyKEX {
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   fmt.Sprintf("%s (or an included file) contains classical-only KexAlgorithms", rel),
		}
	}
	if (needHostKey || needPubkey) && effFP.SSH.HasWeakAuth {
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   fmt.Sprintf("%s (or an included file) permits non-compliant SSH authentication algorithms under %s", rel, pol.Profile),
		}
	}

	tmpDir, tmpErr := os.MkdirTemp("", "latis-sshd-tree-*")
	if tmpErr != nil {
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   fmt.Sprintf("create temp sshd_config dir: %v", tmpErr),
		}
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	tmpPath, matErr := resolved.Materialize(tmpDir)
	if matErr != nil {
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   fmt.Sprintf("materialize sshd_config snapshot: %v", matErr),
		}
	}

	sshRes := verify.SSHConfig(ctx, tmpPath)
	if sshRes.Error != "" {
		// Older OpenSSH (< 10.6) rejects composite ML-DSA key types such as ssh-mldsa87-p384@openssh.com
		// with "Bad key types". And hosts without openssh-server lack the sshd binary altogether.
		// For SSH auth steps, fall back to our resolved static OpenSSH parser (which enforces '=',
		// first-value-wins, '+'/'^'/'-' modifiers, Match scoping, tree-confined Includes, and no
		// control characters) only in those two cases.
		if !needKEX && (isFutureMLDSASSHDError(sshRes.Error) || isSSHDUnavailableError(sshRes.Error)) {
			hostOK := !needHostKey || effFP.SSH.HasCompliantHostKey
			pubOK := !needPubkey || (effFP.SSH.HasCompliantPubkey && !effFP.SSH.PubkeyOmitted)
			if !effFP.SSH.HasWeakAuth && !effFP.SSH.HasControlChar && hostOK && pubOK && (isSSHDUnavailableError(sshRes.Error) || hasMLDSASSHAsset(effAssets)) {
				return CheckResult{
					Name:    "latis-verify-sshd",
					Command: "latis verify --sshd-config " + rel,
					Passed:  true,
					Output:  "validated via static OpenSSH parser (sshd -T unavailable or predates ML-DSA key types)",
				}
			}
		}
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   sshRes.Error,
		}
	}

	var failures []string
	var outputs []string
	if needKEX {
		outputs = append(outputs, "kex="+strings.Join(sshRes.EffectiveKEX, ","))
		if !sshRes.PQCKEXActive {
			failures = append(failures, fmt.Sprintf("effective KexAlgorithms in %s lacks ML-KEM hybrid KEX: %s", rel, strings.Join(sshRes.EffectiveKEX, ",")))
		}
	}
	if needHostKey {
		hkJoined := strings.Join(sshRes.EffectiveHostKey, ",")
		outputs = append(outputs, "hostkey="+hkJoined)
		d := pol.EvaluateSSHHostKey(hkJoined)
		if d.Reason != "" || !pol.IsCompliantPosture(d.Posture) {
			reason := d.Reason
			if reason == "" {
				reason = fmt.Sprintf("non-compliant effective HostKeyAlgorithms under %s: %s", pol.Profile, hkJoined)
			}
			failures = append(failures, fmt.Sprintf("effective HostKeyAlgorithms in %s failed policy: %s", rel, reason))
		}
	}
	if needPubkey {
		pkJoined := strings.Join(sshRes.EffectivePubkey, ",")
		outputs = append(outputs, "pubkey="+pkJoined)
		d := pol.EvaluateSSHPubkey(pkJoined)
		if d.Reason != "" || !pol.IsCompliantPosture(d.Posture) {
			reason := d.Reason
			if reason == "" {
				reason = fmt.Sprintf("non-compliant effective PubkeyAcceptedAlgorithms under %s: %s", pol.Profile, pkJoined)
			}
			failures = append(failures, fmt.Sprintf("effective PubkeyAcceptedAlgorithms in %s failed policy: %s", rel, reason))
		}
	}

	return CheckResult{
		Name:    "latis-verify-sshd",
		Command: "latis verify --sshd-config " + rel,
		Passed:  len(failures) == 0,
		Output:  strings.Join(outputs, "; "),
		Error:   strings.Join(failures, "; "),
	}
}

func collectResolvedSSHPaths(node *scanner.ResolvedSSHFile, out map[string]bool) {
	if node == nil {
		return
	}
	if node.RelPath != "" {
		out[strings.TrimPrefix(filepath.ToSlash(node.RelPath), "./")] = true
	}
	for _, group := range node.Includes {
		for _, child := range group {
			collectResolvedSSHPaths(child, out)
		}
	}
}

func isFutureMLDSASSHDError(errMsg string) bool {
	lower := strings.ToLower(errMsg)
	return strings.Contains(lower, "bad key types") && strings.Contains(lower, "mldsa")
}

func isSSHDUnavailableError(errMsg string) bool {
	lower := strings.ToLower(errMsg)
	return strings.Contains(lower, "executable file not found") || strings.Contains(lower, "no such file or directory")
}

func hasMLDSASSHAsset(assets []model.Asset) bool {
	for _, a := range assets {
		if (strings.HasSuffix(a.BomRef, ":ssh-hostkey") || strings.HasSuffix(a.BomRef, ":ssh-pubkey")) &&
			strings.Contains(strings.ToLower(a.Name), "mldsa") {
			return true
		}
	}
	return false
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

// parseGoVerifyCmd parses structured shell-free Go build/test commands:
//   - "go build ./..."
//   - "go test ./..."
//   - "go build ./... && go test ./..."
//   - "cd <dir> && go build ./..."
//   - "cd <dir> && go test ./..."
//   - "cd <dir> && go build ./... && go test ./..."
func parseGoVerifyCmd(cmdStr string) (dir string, runBuild bool, runTest bool, ok bool) {
	segments, splitOK := splitShellAndSegments(cmdStr)
	if !splitOK || len(segments) == 0 || len(segments) > 3 {
		return "", false, false, false
	}

	dir = "."
	idx := 0
	firstArgs, err := splitCommandArgs(segments[0])
	if err != nil || len(firstArgs) == 0 {
		return "", false, false, false
	}
	if firstArgs[0] == "cd" {
		if len(firstArgs) != 2 || strings.TrimSpace(firstArgs[1]) == "" {
			return "", false, false, false
		}
		dir = firstArgs[1]
		idx = 1
	}
	if idx >= len(segments) {
		return "", false, false, false
	}

	for ; idx < len(segments); idx++ {
		args, parseErr := splitCommandArgs(segments[idx])
		if parseErr != nil || len(args) != 3 || args[0] != "go" || args[2] != "./..." {
			return "", false, false, false
		}
		switch args[1] {
		case "build":
			if runBuild {
				return "", false, false, false
			}
			runBuild = true
		case "test":
			if runTest {
				return "", false, false, false
			}
			runTest = true
		default:
			return "", false, false, false
		}
	}
	return dir, runBuild, runTest, runBuild || runTest
}

// splitShellAndSegments splits s on unquoted "&&" tokens without invoking a shell.
func splitShellAndSegments(s string) ([]string, bool) {
	var segments []string
	var cur strings.Builder
	inSingle := false
	inDouble := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			}
			cur.WriteByte(c)
		case inDouble:
			if c == '\\' && i+1 < len(s) {
				cur.WriteByte(c)
				i++
				cur.WriteByte(s[i])
				continue
			}
			if c == '"' {
				inDouble = false
			}
			cur.WriteByte(c)
		default:
			if c == '\'' {
				inSingle = true
				cur.WriteByte(c)
				continue
			}
			if c == '"' {
				inDouble = true
				cur.WriteByte(c)
				continue
			}
			if c == '\\' && i+1 < len(s) {
				cur.WriteByte(c)
				i++
				cur.WriteByte(s[i])
				continue
			}
			if c == '&' && i+1 < len(s) && s[i+1] == '&' {
				seg := strings.TrimSpace(cur.String())
				if seg == "" {
					return nil, false
				}
				segments = append(segments, seg)
				cur.Reset()
				i++
				continue
			}
			cur.WriteByte(c)
		}
	}
	if inSingle || inDouble {
		return nil, false
	}
	last := strings.TrimSpace(cur.String())
	if last == "" {
		return nil, false
	}
	segments = append(segments, last)
	return segments, true
}

func runGoVerifyInDir(ctx context.Context, repoRoot, relDir string, runBuild, runTest bool) []CheckResult {
	workDir, err := resolveSafeSubdir(repoRoot, relDir)
	if err != nil {
		return []CheckResult{{
			Name:    "build-test",
			Command: formatGoCmdLabel(relDir, "go build ./..."),
			Passed:  false,
			Error:   err.Error(),
		}}
	}
	results := make([]CheckResult, 0, 2)
	if runBuild {
		results = append(results, execDirectCmd(ctx, workDir, formatGoCmdLabel(relDir, "go build ./..."), "go", "build", "./..."))
	}
	if runTest {
		results = append(results, execDirectCmd(ctx, workDir, formatGoCmdLabel(relDir, "go test ./..."), "go", "test", "./..."))
	}
	return results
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
		results = append(results, runGoVerifyInDir(ctx, repoRoot, relDir, true, includeTest)...)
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
			Error:   "refusing verify command containing shell metacharacters; provide direct executable arguments (or 'cd <dir> && go build/test ./...')",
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
