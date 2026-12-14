package diffgate

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

var reHardeningExemptMarker = regexp.MustCompile(`(?i)(?:pqc|latis)-exempt\s*:`)

// EvaluateRange runs deterministic posture-delta PR downgrade gating across base..head.
func EvaluateRange(ctx context.Context, repoRoot, gitRange string, pol policy.Policy) (*model.DiffResult, error) {
	start := time.Now()
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, err
	}

	baseRef, headRef, err := splitRange(gitRange)
	if err != nil {
		return nil, err
	}

	pack := pol.EffectivePack()
	runPQC := pack.Includes(model.PackPQC)
	runHardening := pack.Includes(model.PackHardening)

	var pqcLedger *policy.FeedbackLedger
	if runPQC {
		pqcLedger, err = policy.LoadFeedback(absRoot)
		if err != nil {
			return nil, err
		}
	}

	changed, renamedTo, err := gitChangedFilesWithRenames(ctx, absRoot, baseRef, headRef)
	if err != nil {
		return nil, err
	}

	var hardeningLedger *policy.FeedbackLedger
	if runHardening {
		hardeningLedger, err = loadBaseRefFeedbackLedger(ctx, absRoot, baseRef)
		if err != nil {
			return nil, err
		}
	}

	regressions := []model.Finding{}
	now := time.Now().UTC()
	baseTree := gitutil.NewSSHTree(ctx, absRoot, baseRef)
	headTree := gitutil.NewSSHTree(ctx, absRoot, headRef)

	evalTargets := slices.Clone(changed)
	if runPQC {
		evalTargets = append(evalTargets, discoverAffectedSSHParents(changed, baseTree, headTree)...)
	}

	removedPillars := map[string]hardeningRemovedPillars{}

	for _, rel := range evalTargets {
		rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
		baseBytes, baseExists := gitutil.ShowFile(ctx, absRoot, baseRef, rel)
		headBytes, headExists := gitutil.ShowFile(ctx, absRoot, headRef, rel)
		if !headExists && (!runHardening || !baseExists) {
			continue
		}

		var baseAssets, headAssets []model.Asset
		var baseP, headP model.FilePosture
		if baseExists {
			baseP, _ = scanner.ScanFileBytesWithTree(rel, baseBytes, pol, &baseAssets, baseTree)
		}
		if headExists {
			headP, _ = scanner.ScanFileBytesWithTree(rel, headBytes, pol, &headAssets, headTree)
		}

		tfPath := isTerraformHardeningPath(rel)

		if !headExists {
			if runHardening && baseExists && !tfPath {
				compareHeadP := headP
				newPath, isRenamed := renamedTo[rel]
				if isRenamed {
					if renamedBytes, ok := gitutil.ShowFile(ctx, absRoot, headRef, newPath); ok {
						var renamedAssets []model.Asset
						compareHeadP, _ = scanner.ScanFileBytesWithTree(newPath, renamedBytes, pol, &renamedAssets, headTree)
					}
				}
				removed, pillarRegs := evaluateHardeningPostureRemoval(rel, baseP, compareHeadP)
				if removed != (hardeningRemovedPillars{}) {
					removedPillars[rel] = mergeRemovedPillars(removedPillars[rel], removed)
					if isRenamed {
						removedPillars[newPath] = mergeRemovedPillars(removedPillars[newPath], removed)
					}
				}
				regressions = append(regressions, pillarRegs...)
			}
			continue
		}

		if runPQC {
			if baseP.TLS.HasHybridKEX && !headP.TLS.HasHybridKEX {
				regressions = append(regressions, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleGateTLSDowngrade, rel, "tls-pqc-removed"),
					RuleID:      policy.RuleGateTLSDowngrade,
					File:        rel,
					Line:        firstFindingLine(headP.Findings, 1),
					Message:     fmt.Sprintf("PQC TLS key exchange (ML-KEM hybrid) removed in %s", rel),
					Remediation: "Preserve `X25519MLKEM768` (and/or `SecP384r1MLKEM1024`) as the preferred group; if legacy compatibility is required, append classical fallback rather than deleting hybrid groups.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
				})
			} else if baseP.TLS.HasTLS13 && !baseP.TLS.HasLegacyTLS && headP.TLS.HasLegacyTLS {
				regressions = append(regressions, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleGateTLSDowngrade, rel, "tls-version-downgrade"),
					RuleID:      policy.RuleGateTLSDowngrade,
					File:        rel,
					Line:        firstFindingLine(headP.Findings, 1),
					Message:     fmt.Sprintf("TLS protocol downgraded to allow classical TLS < 1.3 in %s", rel),
					Remediation: "Keep TLS 1.3 minimum on upgraded endpoints.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
				})
			}

			if baseP.SSH.HasMLKEMKEX && !headP.SSH.HasMLKEMKEX {
				regressions = append(regressions, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleGateSSHDowngrade, rel, "ssh-pqc-removed"),
					RuleID:      policy.RuleGateSSHDowngrade,
					File:        rel,
					Line:        firstFindingLine(headP.Findings, 1),
					Message:     fmt.Sprintf("OpenSSH PQC KexAlgorithms removed/downgraded to classical-only in %s", rel),
					Remediation: "Keep `mlkem768x25519-sha256` first in `KexAlgorithms` (append classical compatibility only if strictly required and waived).",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
				})
			}
		}

		if runHardening && baseExists && !tfPath {
			removed, pillarRegs := evaluateHardeningPostureRemoval(rel, baseP, headP)
			if removed != (hardeningRemovedPillars{}) {
				removedPillars[rel] = mergeRemovedPillars(removedPillars[rel], removed)
			}
			regressions = append(regressions, pillarRegs...)
		}

		baseFPs := map[model.Fingerprint]bool{}
		baseExemptedFPs := map[model.Fingerprint]bool{}
		for _, f := range baseP.Findings {
			if f.IsTest && !pol.FlagTestFiles {
				continue
			}
			if f.Exempted {
				if isHardeningRule(f.RuleID) {
					baseExemptedFPs[f.Fingerprint] = true
				}
				continue
			}
			baseFPs[f.Fingerprint] = true
		}
		alreadyGatedTLSOrSSH := runPQC && ((baseP.TLS.HasHybridKEX && !headP.TLS.HasHybridKEX) || (baseP.SSH.HasMLKEMKEX && !headP.SSH.HasMLKEMKEX))

		for _, f := range headP.Findings {
			if (f.IsTest && !pol.FlagTestFiles) || f.Severity == model.SeverityNote {
				continue
			}
			if f.Exempted {
				if runHardening && !tfPath && isHardeningRule(f.RuleID) && !baseExemptedFPs[f.Fingerprint] {
					regressions = append(regressions, newHardeningExemptionRegression(f))
				}
				continue
			}
			if isHardeningRule(f.RuleID) {
				// Terraform hardening findings are evaluated across affected directories
				// via evaluateTerraformHardeningDelta so cross-file WAFv2 associations stay accurate.
				if !runHardening || tfPath {
					continue
				}
				if isSuppressedByHardeningPostureRemoval(removedPillars[rel], f.RuleID) {
					continue
				}
				if baseFPs[f.Fingerprint] || isWaivedInLedger(hardeningLedger, f.Fingerprint, now) {
					continue
				}
				regressions = append(regressions, newHardeningFindingRegression(f))
				continue
			}
			if !runPQC {
				continue
			}
			if alreadyGatedTLSOrSSH && policy.IsSuppressedByKEXDowngradeGate(f.RuleID, f.Subkind) {
				continue
			}
			if baseFPs[f.Fingerprint] || isWaivedInLedger(pqcLedger, f.Fingerprint, now) {
				continue
			}
			regressions = append(regressions, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleGateNewClassical, rel, string(f.Fingerprint)),
				RuleID:      policy.RuleGateNewClassical,
				File:        rel,
				Line:        f.Line,
				Message:     fmt.Sprintf("New classical/vulnerable crypto introduced (%s): %s", f.RuleID, f.Message),
				Remediation: f.Remediation,
				Severity:    model.SeverityError,
				Posture:     f.Posture,
			})
		}
	}

	if runHardening {
		tfRegs, tfErr := evaluateTerraformHardeningDelta(absRoot, changed, pol, hardeningLedger, now, baseTree, headTree)
		if tfErr != nil {
			return nil, tfErr
		}
		regressions = append(regressions, tfRegs...)
	}

	regressions = dedupeRegressions(regressions)

	compatIssues := []model.Finding{}
	if runPQC {
		pqcPol := pol
		pqcPol.Pack = model.PackPQC
		compatIssues = evaluateCrossFileDelta(ctx, absRoot, baseRef, headRef, changed, pqcPol, baseTree, headTree)
	}

	status := model.GatePass
	if len(regressions) > 0 {
		status = model.GateFail
	}

	return &model.DiffResult{
		Repo:         absRoot,
		Policy:       string(pol.Profile),
		Pack:         pack,
		Range:        gitRange,
		ElapsedMS:    float64(time.Since(start).Microseconds()) / 1000.0,
		GateStatus:   status,
		Regressions:  regressions,
		CompatIssues: compatIssues,
		ChangedFiles: changed,
	}, nil
}

type hardeningRemovedPillars struct {
	waf       bool
	access    bool
	apiSchema bool
}

func mergeRemovedPillars(a, b hardeningRemovedPillars) hardeningRemovedPillars {
	return hardeningRemovedPillars{
		waf:       a.waf || b.waf,
		access:    a.access || b.access,
		apiSchema: a.apiSchema || b.apiSchema,
	}
}

func loadBaseRefFeedbackLedger(ctx context.Context, repoRoot, baseRef string) (*policy.FeedbackLedger, error) {
	data, ok := gitutil.ShowFile(ctx, repoRoot, baseRef, ".latis/feedback.json")
	if !ok {
		return &policy.FeedbackLedger{Version: "1", Entries: []policy.FeedbackEntry{}}, nil
	}
	ledger, err := policy.ParseFeedback(data)
	if err != nil {
		return nil, fmt.Errorf("base-ref feedback ledger (%s:.latis/feedback.json): %w", baseRef, err)
	}
	return ledger, nil
}

func isHardeningRule(rule model.RuleID) bool {
	switch rule {
	case policy.RuleHardeningWAF,
		policy.RuleHardeningAccess,
		policy.RuleHardeningAPISchema,
		policy.RuleHardeningExposureDrift:
		return true
	default:
		return false
	}
}

func isTerraformHardeningPath(rel string) bool {
	ext := strings.ToLower(path.Ext(filepath.ToSlash(rel)))
	return ext == ".tf" || ext == ".hcl"
}

func isSuppressedByHardeningPostureRemoval(removed hardeningRemovedPillars, rule model.RuleID) bool {
	switch rule {
	case policy.RuleHardeningWAF:
		return removed.waf
	case policy.RuleHardeningAccess:
		return removed.access
	case policy.RuleHardeningAPISchema:
		return removed.apiSchema
	default:
		return false
	}
}

func isWaivedInLedger(ledger *policy.FeedbackLedger, fp model.Fingerprint, now time.Time) bool {
	if ledger == nil {
		return false
	}
	fb, ok := ledger.Lookup(fp, now)
	return ok && (fb.Status == model.FeedbackFalsePos || fb.Status == model.FeedbackUnimportant)
}

func evaluateHardeningPostureRemoval(rel string, baseP, headP model.FilePosture) (hardeningRemovedPillars, []model.Finding) {
	var removed hardeningRemovedPillars
	var regs []model.Finding

	if baseP.Hardening.HasWAFOrRateLimit && !headP.Hardening.HasWAFOrRateLimit {
		removed.waf = true
		regs = append(regs, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleGateHardeningRegression, rel, "hardening-waf-removed"),
			RuleID:      policy.RuleGateHardeningRegression,
			File:        rel,
			Line:        firstRuleFindingLine(headP.Findings, policy.RuleHardeningWAF, 1),
			Message:     fmt.Sprintf("WAF or rate-limiting hardening control removed in %s", rel),
			Remediation: "Preserve WAF attachment or explicit request rate-limiting controls on internet-facing listeners and gateways.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
		})
	}

	if baseP.Hardening.HasStrictAuthOrMTLS && !headP.Hardening.HasStrictAuthOrMTLS {
		removed.access = true
		regs = append(regs, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleGateHardeningRegression, rel, "hardening-access-removed"),
			RuleID:      policy.RuleGateHardeningRegression,
			File:        rel,
			Line:        firstRuleFindingLine(headP.Findings, policy.RuleHardeningAccess, 1),
			Message:     fmt.Sprintf("Strict access control, mTLS, or restricted ingress hardening removed in %s", rel),
			Remediation: "Preserve strict mTLS/identity authentication, least-privilege IAM policies, and restricted ingress CIDRs.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
		})
	}

	if baseP.Hardening.HasStrictAPISchema && !headP.Hardening.HasStrictAPISchema {
		removed.apiSchema = true
		regs = append(regs, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleGateHardeningRegression, rel, "hardening-api-schema-removed"),
			RuleID:      policy.RuleGateHardeningRegression,
			File:        rel,
			Line:        firstRuleFindingLine(headP.Findings, policy.RuleHardeningAPISchema, 1),
			Message:     fmt.Sprintf("Strict API schema, authentication, or HTTPS transport hardening removed in %s", rel),
			Remediation: "Preserve explicit API security schemes, strict request body schemas (with additionalProperties: false), and HTTPS server URLs.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
		})
	}

	return removed, regs
}

func newHardeningFindingRegression(f model.Finding) model.Finding {
	posture := f.Posture
	if !posture.IsValid() {
		posture = model.PostureQuantumVulnerable
	}
	return model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleGateHardeningRegression, f.File, string(f.Fingerprint)),
		RuleID:      policy.RuleGateHardeningRegression,
		File:        f.File,
		Line:        f.Line,
		Message:     fmt.Sprintf("New hardening violation introduced (%s): %s", f.RuleID, f.Message),
		Remediation: f.Remediation,
		Severity:    model.SeverityError,
		Posture:     posture,
	}
}

func newHardeningExemptionRegression(f model.Finding) model.Finding {
	posture := f.Posture
	if !posture.IsValid() {
		posture = model.PostureQuantumVulnerable
	}
	return model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleGateHardeningRegression, f.File, "hardening-new-exemption:"+string(f.Fingerprint)),
		RuleID:      policy.RuleGateHardeningRegression,
		File:        f.File,
		Line:        f.Line,
		Message:     fmt.Sprintf("New inline hardening exemption added without base approval (%s): %s", f.RuleID, f.Message),
		Remediation: "Remove the inline `# latis-exempt:` / `# pqc-exempt:` comment and remediate the hardening control, or commit a time-bounded waiver in `.latis/feedback.json` on the base branch.",
		Severity:    model.SeverityError,
		Posture:     posture,
	}
}

func newHardeningPostureRemovalFinding(file, key string, line int, msg, remediation string) model.Finding {
	return model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleGateHardeningRegression, file, key),
		RuleID:      policy.RuleGateHardeningRegression,
		File:        file,
		Line:        line,
		Message:     msg,
		Remediation: remediation,
		Severity:    model.SeverityError,
		Posture:     model.PostureQuantumVulnerable,
	}
}

type tfModulePosture struct {
	waf            bool
	access         bool
	apiSchema      bool
	wafFiles       []string
	accessFiles    []string
	apiSchemaFiles []string
}

func evaluateTerraformModulePosture(files map[string][]byte, tfPol policy.Policy, resNoLedger *model.ScanResult) tfModulePosture {
	var mod tfModulePosture
	if len(files) == 0 {
		return mod
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	activeNoLedger := map[model.Fingerprint]bool{}
	if resNoLedger != nil {
		for _, f := range resNoLedger.ActiveFindings {
			activeNoLedger[f.Fingerprint] = true
		}
	}

	for _, p := range paths {
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes(p, files[p], tfPol, &assets)
		hasWAF := fp.Hardening.HasWAFOrRateLimit
		if !hasWAF {
			// If a standalone ScanFileBytes WAF finding disappeared under cross-file EvaluateFiles
			// (with nil ledger, non-exempted, non-test), a sibling file in this module protected it
			// (e.g. aws_api_gateway_method_settings or aws_api_gateway_usage_plan throttling).
			for _, f := range fp.Findings {
				if f.RuleID == policy.RuleHardeningWAF && !f.Exempted && (!f.IsTest || tfPol.FlagTestFiles) && !activeNoLedger[f.Fingerprint] {
					hasWAF = true
					break
				}
			}
		}
		if hasWAF {
			mod.waf = true
			mod.wafFiles = append(mod.wafFiles, p)
		}
		if fp.Hardening.HasStrictAuthOrMTLS {
			mod.access = true
			mod.accessFiles = append(mod.accessFiles, p)
		}
		if fp.Hardening.HasStrictAPISchema {
			mod.apiSchema = true
			mod.apiSchemaFiles = append(mod.apiSchemaFiles, p)
		}
	}
	return mod
}

func collectTerraformExemptedHardeningFindings(repoRoot string, files map[string][]byte, tfPol policy.Policy, resNoLedger *model.ScanResult, now time.Time) []model.Finding {
	if len(files) == 0 || resNoLedger == nil || resNoLedger.ExemptedCount == 0 {
		return nil
	}
	unexemptedFiles := make(map[string][]byte, len(files))
	for p, data := range files {
		if reHardeningExemptMarker.Match(data) {
			unexemptedFiles[p] = reHardeningExemptMarker.ReplaceAll(data, []byte("latis-exempt-checked:"))
		} else {
			unexemptedFiles[p] = data
		}
	}
	unexemptedRes := scanner.EvaluateFiles(repoRoot, unexemptedFiles, tfPol, nil, now)
	type locKey struct {
		fp   model.Fingerprint
		file string
		line int
	}
	activeNoLedger := make(map[locKey]bool, len(resNoLedger.ActiveFindings))
	for _, f := range resNoLedger.ActiveFindings {
		activeNoLedger[locKey{fp: f.Fingerprint, file: f.File, line: f.Line}] = true
	}
	var exempted []model.Finding
	for _, f := range unexemptedRes.ActiveFindings {
		if f.Severity == model.SeverityNote || !isHardeningRule(f.RuleID) {
			continue
		}
		if !activeNoLedger[locKey{fp: f.Fingerprint, file: f.File, line: f.Line}] {
			exempted = append(exempted, f)
		}
	}
	return exempted
}

func pickTerraformPillarFile(dir string, pillarFiles []string, changedSet map[string]bool) string {
	for _, p := range pillarFiles {
		if changedSet[p] {
			return p
		}
	}
	if len(pillarFiles) > 0 {
		return pillarFiles[0]
	}
	if dir == "" {
		return "."
	}
	return dir
}

// evaluateTerraformHardeningDelta evaluates affected Terraform directories in a single unified
// per-module scope across base vs head so cross-file WAFv2/throttling associations, intra-module
// refactors, cross-module renames, inline exemptions, and module-level posture removals are exact.
func evaluateTerraformHardeningDelta(
	repoRoot string,
	changed []string,
	pol policy.Policy,
	hardeningLedger *policy.FeedbackLedger,
	now time.Time,
	baseTree, headTree *gitutil.SSHTree,
) ([]model.Finding, error) {
	changedSet := make(map[string]bool, len(changed))
	dirSet := map[string]bool{}
	for _, c := range changed {
		norm := strings.TrimPrefix(filepath.ToSlash(c), "./")
		changedSet[norm] = true
		if isTerraformHardeningPath(norm) {
			dirSet[path.Dir(norm)] = true
		}
	}
	if len(dirSet) == 0 {
		return nil, nil
	}

	basePaths, err := baseTree.ListPaths()
	if err != nil {
		return nil, fmt.Errorf("list base git tree for terraform hardening delta: %w", err)
	}
	headPaths, err := headTree.ListPaths()
	if err != nil {
		return nil, fmt.Errorf("list head git tree for terraform hardening delta: %w", err)
	}

	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	tfPol := pol
	tfPol.Pack = model.PackHardening

	var regs []model.Finding
	for _, dir := range dirs {
		baseFiles, bErr := collectTerraformDirFiles(dir, basePaths, baseTree)
		if bErr != nil {
			return nil, bErr
		}
		headFiles, hErr := collectTerraformDirFiles(dir, headPaths, headTree)
		if hErr != nil {
			return nil, hErr
		}

		baseRes := scanner.EvaluateFiles(repoRoot, baseFiles, tfPol, nil, now)
		headRes := scanner.EvaluateFiles(repoRoot, headFiles, tfPol, nil, now)

		baseFPs := make(map[model.Fingerprint]bool, len(baseRes.ActiveFindings))
		for _, f := range baseRes.ActiveFindings {
			baseFPs[f.Fingerprint] = true
		}

		var hasNewWAF, hasNewAccess, hasNewAPI bool
		for _, f := range headRes.ActiveFindings {
			if f.Severity == model.SeverityNote || !isHardeningRule(f.RuleID) {
				continue
			}
			if baseFPs[f.Fingerprint] || isWaivedInLedger(hardeningLedger, f.Fingerprint, now) {
				continue
			}
			switch f.RuleID {
			case policy.RuleHardeningWAF:
				hasNewWAF = true
			case policy.RuleHardeningAccess:
				hasNewAccess = true
			case policy.RuleHardeningAPISchema:
				hasNewAPI = true
			}
			regs = append(regs, newHardeningFindingRegression(f))
		}

		baseExempted := collectTerraformExemptedHardeningFindings(repoRoot, baseFiles, tfPol, baseRes, now)
		baseExemptedFPs := make(map[model.Fingerprint]bool, len(baseExempted))
		for _, f := range baseExempted {
			baseExemptedFPs[f.Fingerprint] = true
		}
		headExempted := collectTerraformExemptedHardeningFindings(repoRoot, headFiles, tfPol, headRes, now)
		for _, f := range headExempted {
			if f.Severity == model.SeverityNote || !isHardeningRule(f.RuleID) {
				continue
			}
			if !baseExemptedFPs[f.Fingerprint] {
				regs = append(regs, newHardeningExemptionRegression(f))
			}
		}

		baseMod := evaluateTerraformModulePosture(baseFiles, tfPol, baseRes)
		headMod := evaluateTerraformModulePosture(headFiles, tfPol, headRes)

		if baseMod.waf && !headMod.waf && !hasNewWAF {
			target := pickTerraformPillarFile(dir, baseMod.wafFiles, changedSet)
			regs = append(regs, newHardeningPostureRemovalFinding(
				target, "hardening-waf-removed", 1,
				fmt.Sprintf("WAF or rate-limiting hardening control removed in %s", target),
				"Preserve WAF attachment or explicit request rate-limiting controls on internet-facing listeners and gateways.",
			))
		}
		if baseMod.access && !headMod.access && !hasNewAccess {
			target := pickTerraformPillarFile(dir, baseMod.accessFiles, changedSet)
			regs = append(regs, newHardeningPostureRemovalFinding(
				target, "hardening-access-removed", 1,
				fmt.Sprintf("Strict access control, mTLS, or restricted ingress hardening removed in %s", target),
				"Preserve strict mTLS/identity authentication, least-privilege IAM policies, and restricted ingress CIDRs.",
			))
		}
		if baseMod.apiSchema && !headMod.apiSchema && !hasNewAPI {
			target := pickTerraformPillarFile(dir, baseMod.apiSchemaFiles, changedSet)
			regs = append(regs, newHardeningPostureRemovalFinding(
				target, "hardening-api-schema-removed", 1,
				fmt.Sprintf("Strict API schema, authentication, or HTTPS transport hardening removed in %s", target),
				"Preserve explicit API security schemes, strict request body schemas (with additionalProperties: false), and HTTPS server URLs.",
			))
		}
	}
	return regs, nil
}

func collectTerraformDirFiles(dir string, paths []string, tree *gitutil.SSHTree) (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, p := range paths {
		if !isTerraformHardeningPath(p) || path.Dir(p) != dir {
			continue
		}
		data, isSymlink, _, err := tree.ReadEntry(p)
		if err != nil {
			return nil, fmt.Errorf("read terraform file %s from git tree: %w", p, err)
		}
		if isSymlink {
			continue
		}
		out[p] = data
	}
	return out, nil
}

type regressionKey struct {
	ruleID model.RuleID
	file   string
	fp     model.Fingerprint
}

func dedupeRegressions(in []model.Finding) []model.Finding {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[regressionKey]bool, len(in))
	out := make([]model.Finding, 0, len(in))
	for _, f := range in {
		k := regressionKey{ruleID: f.RuleID, file: f.File, fp: f.Fingerprint}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

func firstRuleFindingLine(findings []model.Finding, rule model.RuleID, fallback int) int {
	for _, f := range findings {
		if f.RuleID == rule && f.Line > 0 {
			return f.Line
		}
	}
	return fallback
}

func isSSHParentConfigName(rel string) bool {
	base := strings.ToLower(path.Base(filepath.ToSlash(rel)))
	return strings.HasPrefix(base, "sshd_config") || strings.HasPrefix(base, "ssh_config")
}

func isSSHDropInCandidate(rel string) bool {
	lower := strings.ToLower(filepath.ToSlash(rel))
	return strings.HasPrefix(lower, "ssh/") ||
		strings.Contains(lower, "/ssh/") ||
		strings.HasPrefix(lower, "sshd_config.d/") ||
		strings.Contains(lower, "/sshd_config.d/") ||
		strings.HasPrefix(lower, "ssh_config.d/") ||
		strings.Contains(lower, "/ssh_config.d/") ||
		strings.HasSuffix(lower, ".conf")
}

// discoverAffectedSSHParents finds parent sshd_config/ssh_config files in baseTree or headTree
// whose directory encloses any modified, added, or deleted SSH drop-in file in changed, so
// drop-in regressions (including deletions or newly added higher-precedence drop-ins) cannot
// bypass diffgate when the parent config itself was not edited.
func discoverAffectedSSHParents(changed []string, baseTree, headTree *gitutil.SSHTree) []string {
	changedSet := make(map[string]bool, len(changed))
	var sshChanges []string
	for _, c := range changed {
		norm := strings.TrimPrefix(filepath.ToSlash(c), "./")
		changedSet[norm] = true
		if isSSHDropInCandidate(norm) {
			sshChanges = append(sshChanges, norm)
		}
	}
	if len(sshChanges) == 0 {
		return nil
	}

	candidates := map[string]bool{}
	for _, tree := range []*gitutil.SSHTree{baseTree, headTree} {
		if tree == nil {
			continue
		}
		paths, err := tree.ListPaths()
		if err != nil {
			continue
		}
		for _, p := range paths {
			if changedSet[p] || !isSSHParentConfigName(p) {
				continue
			}
			parentDir := path.Dir(p)
			for _, c := range sshChanges {
				if parentDir == "." {
					lower := strings.ToLower(c)
					if strings.HasPrefix(lower, "sshd_config.d/") || strings.HasPrefix(lower, "ssh_config.d/") {
						candidates[p] = true
						break
					}
					continue
				}
				if strings.HasPrefix(c, parentDir+"/") {
					candidates[p] = true
					break
				}
			}
		}
	}

	if len(candidates) == 0 {
		return nil
	}
	out := make([]string, 0, len(candidates))
	for p := range candidates {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func evaluateCrossFileDelta(ctx context.Context, repoRoot, baseRef, headRef string, changed []string, pol policy.Policy, baseTree, headTree *gitutil.SSHTree) []model.Finding {
	headTreeFiles, err := headTree.ListPaths()
	if err != nil {
		return []model.Finding{}
	}
	baseTreeFiles, err := baseTree.ListPaths()
	if err != nil {
		return []model.Finding{}
	}

	changedSet := map[string]bool{}
	for _, c := range changed {
		changedSet[filepath.ToSlash(c)] = true
	}

	scanTree := func(ref string, files []string, tree *gitutil.SSHTree) []model.FilePosture {
		var postures []model.FilePosture
		var dummyAssets []model.Asset
		for _, f := range files {
			if !scanner.ShouldScanPath(f) {
				continue
			}
			b, ok := gitutil.ShowFile(ctx, repoRoot, ref, f)
			if !ok {
				continue
			}
			p, _ := scanner.ScanFileBytesWithTree(f, b, pol, &dummyAssets, tree)
			postures = append(postures, p)
		}
		return postures
	}

	basePostures := scanTree(baseRef, baseTreeFiles, baseTree)
	headPostures := scanTree(headRef, headTreeFiles, headTree)

	baseIssues := map[model.Fingerprint]bool{}
	for _, i := range scanner.CheckCrossFileCompat(basePostures) {
		baseIssues[i.Fingerprint] = true
	}

	out := []model.Finding{}
	for _, i := range scanner.CheckCrossFileCompat(headPostures) {
		if !baseIssues[i.Fingerprint] || changedSet[i.File] {
			out = append(out, i)
		}
	}
	return out
}

func splitRange(r string) (string, string, error) {
	if strings.Contains(r, "...") {
		parts := strings.SplitN(r, "...", 2)
		return parts[0], parts[1], nil
	}
	if strings.Contains(r, "..") {
		parts := strings.SplitN(r, "..", 2)
		return parts[0], parts[1], nil
	}
	return "", "", fmt.Errorf("invalid git range %q (expected base..head or base...head)", r)
}

func gitChangedFilesWithRenames(ctx context.Context, repoRoot, baseRef, headRef string) ([]string, map[string]string, error) {
	cmd := gitutil.Command(ctx, repoRoot, "diff", "--name-status", "-z", "-M", baseRef+".."+headRef)
	out, err := cmd.Output()
	if err != nil {
		return nil, nil, fmt.Errorf("git diff --name-status -z -M %s..%s: %w", baseRef, headRef, err)
	}
	if len(out) == 0 {
		return []string{}, map[string]string{}, nil
	}
	parts := bytes.Split(out, []byte{0})
	seen := map[string]bool{}
	files := []string{}
	renamedTo := map[string]string{}
	addPath := func(raw []byte) string {
		p := strings.TrimPrefix(filepath.ToSlash(string(raw)), "./")
		if p == "" {
			return ""
		}
		if !seen[p] {
			seen[p] = true
			files = append(files, p)
		}
		return p
	}
	for i := 0; i < len(parts); {
		status := string(parts[i])
		i++
		if status == "" {
			continue
		}
		if strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C") {
			if i+1 >= len(parts) {
				break
			}
			oldPath := addPath(parts[i])
			newPath := addPath(parts[i+1])
			if strings.HasPrefix(status, "R") && oldPath != "" && newPath != "" {
				renamedTo[oldPath] = newPath
			}
			i += 2
			continue
		}
		if i >= len(parts) {
			break
		}
		addPath(parts[i])
		i++
	}
	return files, renamedTo, nil
}

func firstFindingLine(findings []model.Finding, fallback int) int {
	for _, f := range findings {
		if f.Line > 0 {
			return f.Line
		}
	}
	return fallback
}
