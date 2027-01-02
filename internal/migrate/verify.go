package migrate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/agentpolicy"
	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/lean4"
	"github.com/mattpjohnston/latis/internal/lrat"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/policydiff"
	"github.com/mattpjohnston/latis/internal/quintgate"
	"github.com/mattpjohnston/latis/internal/receipt"
	"github.com/mattpjohnston/latis/internal/rustproof"
	"github.com/mattpjohnston/latis/internal/scanner"
	"github.com/mattpjohnston/latis/internal/smtcert"
	"github.com/mattpjohnston/latis/internal/sshdiff"
	"github.com/mattpjohnston/latis/internal/tofudiff"
)

var canonicalRulePacks = func() map[model.RuleID]model.PackID {
	rules := policy.Rules()
	m := make(map[model.RuleID]model.PackID, len(rules))
	for _, r := range rules {
		m[r.ID] = r.Pack
	}
	return m
}()

// Order also determines which missing pack is reported first.
var atomicStepPacks = [...]model.PackID{model.PackHardening, model.PackAgentSec, model.PackSupplyChain, model.PackPQC}

func stepRequiredPacks(step plan.Step) map[model.PackID]bool {
	required := make(map[model.PackID]bool)
	add := func(pack model.PackID) {
		if pack != "" {
			for _, atomic := range atomicStepPacks {
				if pack.Includes(atomic) {
					required[atomic] = true
				}
			}
		}
	}
	switch step.Scope {
	case plan.ScopeRepoHardening:
		add(model.PackHardening)
	case plan.ScopeRepoAgentSec:
		add(model.PackAgentSec)
	case plan.ScopeRepoSupplyChain:
		add(model.PackSupplyChain)
	case plan.ScopeRepoRuntime, plan.ScopeRepoKEX, plan.ScopeCloudIaC, plan.ScopeRepoAuth:
		add(model.PackPQC)
	case plan.ScopeLiveInfra:
		// Live infrastructure steps infer required packs from their rules.
	}
	for _, rule := range step.Rules {
		add(canonicalRulePacks[rule])
	}
	for _, f := range step.Findings {
		add(canonicalRulePacks[f.RuleID])
	}
	return required
}

func joinRequiredPacks(required map[model.PackID]bool) model.PackID {
	if len(required) > 1 {
		return model.PackAll
	}
	for pack := range required {
		return pack
	}
	return ""
}

func validateCanonicalRuleIDs(rules []model.RuleID) ([]model.RuleID, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	seen := make(map[model.RuleID]bool, len(rules))
	out := make([]model.RuleID, 0, len(rules))
	for _, raw := range rules {
		trimmed := model.RuleID(strings.TrimSpace(string(raw)))
		if trimmed == "" {
			return nil, fmt.Errorf("unknown rule ID %q (must be a canonical Latis rule ID such as LATIS-TLS-001 or LATIS-HARD-001)", raw)
		}
		if _, ok := canonicalRulePacks[trimmed]; !ok {
			return nil, fmt.Errorf("unknown rule ID %q (must be a canonical Latis rule ID such as LATIS-TLS-001 or LATIS-HARD-001)", raw)
		}
		if seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	return out, nil
}

func normalizeAndValidateStepRules(step *plan.Step) error {
	canonRules, err := validateCanonicalRuleIDs(step.Rules)
	if err != nil {
		return err
	}
	step.Rules = canonRules
	for i := range step.Findings {
		canon, fErr := validateCanonicalRuleIDs([]model.RuleID{step.Findings[i].RuleID})
		if fErr != nil {
			return fmt.Errorf("finding %s: %w", step.Findings[i].File, fErr)
		}
		step.Findings[i].RuleID = canon[0]
	}
	return nil
}

func validateStepPackCompatibility(step plan.Step, pol policy.Policy) error {
	if pol.Pack != "" && !pol.Pack.IsValid() {
		return fmt.Errorf("invalid policy pack %q", pol.Pack)
	}
	if err := normalizeAndValidateStepRules(&step); err != nil {
		return err
	}
	runPack := pol.EffectivePack()
	required := stepRequiredPacks(step)
	for _, pack := range atomicStepPacks {
		if required[pack] && !runPack.Includes(pack) {
			return fmt.Errorf("step %q requires rule pack %q, which is excluded by run pack %q (pass --pack %s or --pack all)", step.ID, pack, runPack, pack)
		}
	}
	return nil
}

func isNonPQCOnlyStep(step plan.Step, runPol policy.Policy) bool {
	required := stepRequiredPacks(step)
	return !required[model.PackPQC] && (len(required) > 0 || isNonPQCAtomicPack(runPol.EffectivePack()))
}

func isNonPQCAtomicPack(pack model.PackID) bool {
	return pack == model.PackHardening || pack == model.PackAgentSec || pack == model.PackSupplyChain
}

func targetPackForStep(step plan.Step, runPol policy.Policy) model.PackID {
	if pack := joinRequiredPacks(stepRequiredPacks(step)); pack != "" {
		return pack
	}
	return runPol.EffectivePack()
}

func ruleMatchesPack(ruleID model.RuleID, targetPack model.PackID) bool {
	if targetPack == model.PackAll {
		return true
	}
	rulePack, ok := canonicalRulePacks[ruleID]
	if !ok || rulePack == "" {
		return targetPack.Includes(model.PackPQC)
	}
	if rulePack == model.PackAll {
		return true
	}
	return targetPack.Includes(rulePack)
}

func baseCompatFingerprints(ctx context.Context, repoRoot, baseSHA string, pol policy.Policy) map[model.Fingerprint]bool {
	baseTree := gitutil.NewSSHTree(ctx, repoRoot, baseSHA)
	baseFiles, err := baseTree.ListPaths()
	if err != nil {
		return map[model.Fingerprint]bool{}
	}
	pqcPol := pol
	pqcPol.Pack = model.PackPQC
	pqcPol.ExtraPacks = nil
	var postures []model.FilePosture
	var dummyAssets []model.Asset
	for _, f := range baseFiles {
		if scanner.IsIgnoredPathForPack(f, model.PackPQC) || !scanner.ShouldScanPath(f) {
			continue
		}
		b, isSymlink, _, readErr := baseTree.ReadEntry(f)
		if readErr != nil || isSymlink {
			continue
		}
		p, _ := scanner.ScanFileBytesWithTree(f, b, pqcPol, &dummyAssets, baseTree)
		postures = append(postures, p)
	}
	issues := scanner.CheckCrossFileCompat(postures)
	fps := make(map[model.Fingerprint]bool, len(issues))
	for _, iss := range issues {
		fps[iss.Fingerprint] = true
	}
	return fps
}

// verificationPolicyForStep preserves pol.EffectivePack() while adding model.PackPQC
// (always preserving PQC downgrade protection) and any pack implied by step.Rules,
// step.Findings, or step.Scope via ExtraPacks without enabling unrelated packs.
func verificationPolicyForStep(pol policy.Policy, step plan.Step) policy.Policy {
	verifyPol := pol
	verifyPol.Pack = pol.EffectivePack()
	verifyPol.ExtraPacks = slices.Clone(pol.ExtraPacks)
	required := stepRequiredPacks(step)
	for _, pack := range atomicStepPacks {
		if (pack == model.PackPQC || required[pack]) && !verifyPol.IncludesPack(pack) {
			verifyPol.ExtraPacks = append(verifyPol.ExtraPacks, pack)
		}
	}
	return verifyPol
}

// VerifyStep runs deterministic adversarial verification over step.BaseBranch..HEAD
// inside repoRoot without ever invoking a shell on repository-controlled paths.
func VerifyStep(ctx context.Context, repoRoot string, step plan.Step, pol policy.Policy) ([]CheckResult, []string, bool) {
	if packErr := validateStepPackCompatibility(step, pol); packErr != nil {
		return []CheckResult{{
			Name:   "step-pack",
			Passed: false,
			Error:  packErr.Error(),
		}}, nil, false
	}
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

type verifyStepOptions struct {
	noExec              bool
	approveModelChanges bool
	evalNow             time.Time
	requiredManifest    *receipt.RequiredManifest
	proofConfig         *receipt.ProofConfig
	latisVersion        string
	lookPath            func(string) (string, error)
}

// verifyStepAtCommit binds every deterministic verification check to exact immutable
// baseSHA, headCommitSHA, and headTreeSHA objects captured before any check runs.
func verifyStepAtCommit(ctx context.Context, repoRoot string, step plan.Step, pol policy.Policy, baseSHA, headCommitSHA, headTreeSHA string) ([]CheckResult, []string, bool) {
	return verifyStepAtCommitWithMode(ctx, repoRoot, step, pol, baseSHA, headCommitSHA, headTreeSHA, false)
}

func verifyStepAtCommitWithMode(ctx context.Context, repoRoot string, step plan.Step, pol policy.Policy, baseSHA, headCommitSHA, headTreeSHA string, noExec bool) ([]CheckResult, []string, bool) {
	return verifyStepAtCommitWithOptions(ctx, repoRoot, step, pol, baseSHA, headCommitSHA, headTreeSHA, verifyStepOptions{noExec: noExec})
}

func verifyStepAtCommitWithOptions(ctx context.Context, repoRoot string, step plan.Step, pol policy.Policy, baseSHA, headCommitSHA, headTreeSHA string, vopts verifyStepOptions) ([]CheckResult, []string, bool) {
	if ruleErr := normalizeAndValidateStepRules(&step); ruleErr != nil {
		return []CheckResult{{
			Name:           "step-rules",
			Passed:         false,
			Outcome:        model.OutcomeFailed,
			FailureCode:    model.FailureStepPackMismatch,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Error:          ruleErr.Error(),
		}}, nil, false
	}
	if packErr := validateStepPackCompatibility(step, pol); packErr != nil {
		return []CheckResult{{
			Name:           "step-pack",
			Passed:         false,
			Outcome:        model.OutcomeFailed,
			FailureCode:    model.FailureStepPackMismatch,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Error:          packErr.Error(),
		}}, nil, false
	}

	evalNow := vopts.evalNow
	if evalNow.IsZero() {
		evalNow = time.Now().UTC()
	} else {
		evalNow = evalNow.UTC()
	}

	verifyPol := verificationPolicyForStep(pol, step)
	nonPQCOnly := isNonPQCOnlyStep(step, pol)
	var preExistingCompat map[model.Fingerprint]bool
	if nonPQCOnly {
		preExistingCompat = baseCompatFingerprints(ctx, repoRoot, baseSHA, verifyPol)
	}
	checks := []CheckResult{}
	allPassed := true

	changes, err := gitDiffNameStatus(ctx, repoRoot, baseSHA, headCommitSHA)
	if err != nil {
		checks = append(checks, CheckResult{
			Name:           "changes-present",
			Passed:         false,
			Outcome:        model.OutcomeError,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Error:          err.Error(),
		})
		return checks, nil, false
	}
	changed := make([]string, 0, len(changes))
	for _, ch := range changes {
		changed = append(changed, ch.Path)
	}
	if len(changed) == 0 {
		checks = append(checks, CheckResult{
			Name:           "changes-present",
			Passed:         false,
			Outcome:        model.OutcomeFailed,
			FailureCode:    model.FailureNoChanges,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Error:          fmt.Sprintf("no committed changes on %s relative to %s", step.Branch, step.BaseBranch),
		})
		return checks, changed, false
	}
	checks = append(checks, CheckResult{
		Name:           "changes-present",
		Passed:         true,
		Outcome:        model.OutcomePassed,
		EvidenceMethod: model.MethodDeterministicGitTree,
		Output:         fmt.Sprintf("%d file(s) changed", len(changed)),
	})

	coreChecks := []CheckResult{
		checkStepScope(step, changes),
		checkTargetIntegrityAtTree(ctx, repoRoot, step, verifyPol, baseSHA, headTreeSHA),
		checkMaskingExemptionsAtCommit(ctx, repoRoot, baseSHA, headCommitSHA, changed),
		checkTargetFindingsResolvedAtCommit(ctx, repoRoot, step, pol, verifyPol, baseSHA, headCommitSHA, nonPQCOnly, preExistingCompat, evalNow),
		checkDiffGateAtCommit(ctx, repoRoot, baseSHA, headCommitSHA, verifyPol, preExistingCompat, evalNow),
		checkSpecAntiDriftAtCommit(ctx, repoRoot, baseSHA, headCommitSHA, changed, vopts.requiredManifest),
	}
	for _, chk := range coreChecks {
		checks = append(checks, chk)
		if !chk.Passed {
			allPassed = false
		}
	}
	if verifyPol.IncludesPack(model.PackAgentSec) {
		if polChk, hasPol := checkAgentPolicyDiffAtCommit(ctx, repoRoot, baseSHA, headCommitSHA); hasPol {
			checks = append(checks, polChk)
			if !polChk.Passed {
				allPassed = false
			}
		}
	}

	sshParents, sshParentErr := discoverSSHParentsForStep(ctx, repoRoot, baseSHA, headTreeSHA, step, changes)
	if sshParentErr != nil {
		checks = append(checks, CheckResult{
			Name:           "sshd-parent-discovery",
			Passed:         false,
			Outcome:        model.OutcomeError,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Error:          sshParentErr.Error(),
		})
		allPassed = false
	}
	var cmdChecks []CheckResult
	var cmdPassed bool
	if vopts.noExec {
		cmdChecks = collectPendingVerifyCommands(step, sshParents)
		cmdPassed = len(cmdChecks) == 0
	} else {
		cmdChecks, cmdPassed = runStepVerifyCommands(ctx, repoRoot, step, verifyPol, headTreeSHA, sshParents)
		for i := range cmdChecks {
			cmdChecks[i] = classifyCommandCheck(cmdChecks[i])
		}
	}
	checks = append(checks, cmdChecks...)
	if !cmdPassed {
		allPassed = false
	}

	if vopts.proofConfig != nil {
		proofChecks := runProofChecksAtCommit(ctx, repoRoot, step, verifyPol, baseSHA, headCommitSHA, headTreeSHA, changes, sshParents, vopts)
		for _, chk := range proofChecks {
			checks = append(checks, chk)
			if !chk.Passed {
				allPassed = false
			}
		}
	}
	if (vopts.proofConfig == nil || vopts.proofConfig.PolicyDiffPath == "") && hasChangedPolicySource(changes) {
		chk := missingPolicyDiffCheck(verifyPol.CanonicalDigest(), vopts.latisVersion)
		checks = append(checks, chk)
		allPassed = false
	}

	return checks, changed, allPassed
}

func runProofChecksAtCommit(
	ctx context.Context,
	repoRoot string,
	step plan.Step,
	verifyPol policy.Policy,
	baseSHA, headCommitSHA, headTreeSHA string,
	changes []gitFileChange,
	sshParents []string,
	vopts verifyStepOptions,
) []CheckResult {
	cfg := vopts.proofConfig
	if cfg == nil {
		return nil
	}
	var checks []CheckResult

	if cfg.LRATCNFPath != "" && cfg.LRATProofPath != "" {
		checks = append(checks, checkLRATProofAtTree(ctx, repoRoot, headTreeSHA, cfg, verifyPol.CanonicalDigest(), vopts.latisVersion, vopts.noExec))
	}

	if cfg.SMTProblemPath != "" && cfg.SMTProofPath != "" {
		checks = append(checks, checkSMTCertAtCommit(ctx, repoRoot, baseSHA, headTreeSHA, cfg, verifyPol.CanonicalDigest(), vopts.latisVersion, vopts.noExec))
	}

	if cfg.LeanDir != "" {
		checks = append(checks, checkLean4GateAtCommit(ctx, repoRoot, baseSHA, headCommitSHA, cfg, vopts.latisVersion, vopts.noExec, vopts.approveModelChanges, vopts.lookPath))
	}

	if cfg.QuintDir != "" {
		checks = append(checks, checkQuintGateAtCommit(ctx, repoRoot, baseSHA, headCommitSHA, cfg, vopts.latisVersion, vopts.noExec, vopts.approveModelChanges, vopts.lookPath))
	}

	if cfg.VerusDir != "" {
		checks = append(checks, checkRustProofGateAtCommit(ctx, repoRoot, baseSHA, headCommitSHA, rustproof.ModeVerus, cfg.VerusDir, cfg.VerusEntries, nil, "verus-gate", vopts.latisVersion, vopts.noExec))
	}

	if cfg.KaniDir != "" {
		checks = append(checks, checkRustProofGateAtCommit(ctx, repoRoot, baseSHA, headCommitSHA, rustproof.ModeKani, cfg.KaniDir, nil, cfg.KaniHarnesses, "kani-gate", vopts.latisVersion, vopts.noExec))
	}

	if cfg.SSHDSemanticDiff {
		sshdChecks := checkSSHDSemanticDiffAtCommit(ctx, repoRoot, step, verifyPol, baseSHA, headCommitSHA, headTreeSHA, changes, sshParents, cfg, vopts.latisVersion, vopts.noExec)
		checks = append(checks, sshdChecks...)
	}

	if cfg.TofuPlanPath != "" {
		checks = append(checks, checkTofuDiffAtCommit(ctx, repoRoot, baseSHA, headTreeSHA, changes, cfg, verifyPol.CanonicalDigest(), vopts.latisVersion, vopts.noExec))
	}

	if cfg.PolicyDiffPath != "" {
		checks = append(checks, checkPolicyDiffAtCommit(ctx, repoRoot, baseSHA, headCommitSHA, changes, cfg, verifyPol.CanonicalDigest(), vopts.latisVersion))
	}

	return checks
}

func checkLRATProofAtTree(
	ctx context.Context,
	repoRoot, headTreeSHA string,
	cfg *receipt.ProofConfig,
	policyDigest, latisVersion string,
	noExec bool,
) CheckResult {
	if cfg.LRATExternal {
		if noExec {
			return CheckResult{
				Name:           "lrat-proof",
				Passed:         false,
				Outcome:        model.OutcomeUnknown,
				ReasonCode:     model.ReasonExecDisabled,
				EvidenceMethod: model.MethodWorkingDirCommand,
				Output:         "external LRAT proof verification disabled in passive mode (--no-exec)",
			}
		}
		res, err := lrat.VerifyFiles(cfg.LRATCNFPath, cfg.LRATProofPath, lrat.VerifyOptions{
			Context:      ctx,
			ObligationID: cfg.LRATObligationID,
			LatisVersion: latisVersion,
		})
		if err != nil {
			return CheckResult{
				Name:           "lrat-proof",
				Passed:         false,
				Outcome:        model.OutcomeFailed,
				ReasonCode:     model.ReasonIncompleteInputs,
				EvidenceMethod: model.MethodWorkingDirCommand,
				Error:          err.Error(),
			}
		}
		ob := res.Obligation
		ob.Method = model.MethodWorkingDirCommand
		ob.PolicyDigest = policyDigest
		ob.Assumptions = sortedUniqueStrings(append(slices.Clone(ob.Assumptions), "external_lrat_files"))
		return buildLRATCheckResult(res, ob, model.MethodWorkingDirCommand)
	}

	cnfBytes, cnfFail := readCommittedLRATBlob(ctx, repoRoot, headTreeSHA, cfg.LRATCNFPath, lrat.MaxCNFBytes, "CNF")
	if cnfFail != nil {
		return *cnfFail
	}
	proofBytes, proofFail := readCommittedLRATBlob(ctx, repoRoot, headTreeSHA, cfg.LRATProofPath, lrat.MaxProofBytes, "proof")
	if proofFail != nil {
		return *proofFail
	}

	res := lrat.VerifyBytes(cnfBytes, proofBytes, lrat.VerifyOptions{
		Context:      ctx,
		ObligationID: cfg.LRATObligationID,
		LatisVersion: latisVersion,
	})
	ob := res.Obligation
	ob.PolicyDigest = policyDigest
	return buildLRATCheckResult(res, ob, model.MethodSATSMT)
}

func readCommittedLRATBlob(
	ctx context.Context,
	repoRoot, headTreeSHA, relPath string,
	maxBytes int64,
	label string,
) ([]byte, *CheckResult) {
	data, present, err := readGitBoundedRegularBlob(ctx, repoRoot, headTreeSHA, relPath, maxBytes)
	if err != nil {
		outcome := model.OutcomeFailed
		reason := model.ReasonIncompleteInputs
		if strings.Contains(err.Error(), "exceeds max size") {
			outcome = model.OutcomeUnknown
			reason = model.ReasonSolverBudgetExhausted
		}
		return nil, &CheckResult{
			Name:           "lrat-proof",
			Passed:         false,
			Outcome:        outcome,
			ReasonCode:     reason,
			EvidenceMethod: model.MethodSATSMT,
			Error:          fmt.Sprintf("read committed LRAT %s %s: %v", label, relPath, err),
		}
	}
	if !present {
		return nil, &CheckResult{
			Name:           "lrat-proof",
			Passed:         false,
			Outcome:        model.OutcomeFailed,
			ReasonCode:     model.ReasonIncompleteInputs,
			EvidenceMethod: model.MethodSATSMT,
			Error:          fmt.Sprintf("committed LRAT %s %s not found at tree %s", label, relPath, gitutil.ShortSHA(headTreeSHA)),
		}
	}
	return data, nil
}

func buildLRATCheckResult(res lrat.Result, ob receipt.ObligationEntry, method model.EvidenceMethod) CheckResult {
	chk := CheckResult{
		Name:           "lrat-proof",
		Passed:         res.Outcome == model.OutcomeProven,
		Outcome:        res.Outcome,
		ReasonCode:     res.ReasonCode,
		EvidenceMethod: method,
		obligation:     &ob,
	}
	if chk.Passed {
		chk.Output = res.Summary
	} else {
		chk.Error = res.Summary
	}
	return chk
}

func checkSMTCertAtCommit(
	ctx context.Context,
	repoRoot, baseSHA, headTreeSHA string,
	cfg *receipt.ProofConfig,
	policyDigest, latisVersion string,
	noExec bool,
) CheckResult {
	if cfg.SMTExternal {
		if noExec {
			return CheckResult{
				Name:           "smt-cert",
				Passed:         false,
				Outcome:        model.OutcomeUnknown,
				ReasonCode:     model.ReasonExecDisabled,
				EvidenceMethod: model.MethodWorkingDirCommand,
				Output:         "external SMT proof verification disabled in passive mode (--no-exec)",
			}
		}
		res, err := smtcert.VerifyFiles(cfg.SMTProblemPath, cfg.SMTProofPath, smtcert.VerifyOptions{
			Context:      ctx,
			Format:       smtcert.Format(cfg.SMTFormat),
			ObligationID: cfg.SMTObligationID,
			ProblemPath:  cfg.SMTProblemPath,
			LatisVersion: latisVersion,
		})
		if err != nil {
			return CheckResult{
				Name:           "smt-cert",
				Passed:         false,
				Outcome:        model.OutcomeFailed,
				ReasonCode:     model.ReasonIncompleteInputs,
				EvidenceMethod: model.MethodWorkingDirCommand,
				Error:          err.Error(),
			}
		}
		ob := res.Obligation
		ob.Method = model.MethodWorkingDirCommand
		ob.PolicyDigest = policyDigest
		ob.Assumptions = sortedUniqueStrings(append(slices.Clone(ob.Assumptions), "external_smt_files"))
		return buildSMTCertCheckResult(res, ob)
	}

	problemBytes, probFail := readCommittedSMTBlob(ctx, repoRoot, headTreeSHA, cfg.SMTProblemPath, smtcert.MaxProblemBytes, "problem", true)
	if probFail != nil {
		return *probFail
	}
	proofBytes, proofFail := readCommittedSMTBlob(ctx, repoRoot, headTreeSHA, cfg.SMTProofPath, smtcert.MaxProofBytes, "proof", true)
	if proofFail != nil {
		return *proofFail
	}
	baseProblemBytes, baseFail := readCommittedSMTBlob(ctx, repoRoot, baseSHA, cfg.SMTProblemPath, smtcert.MaxProblemBytes, "base problem", false)
	if baseFail != nil {
		return *baseFail
	}

	res := smtcert.VerifyBytes(problemBytes, proofBytes, smtcert.VerifyOptions{
		Context:      ctx,
		Format:       smtcert.Format(cfg.SMTFormat),
		ObligationID: cfg.SMTObligationID,
		ProblemPath:  cfg.SMTProblemPath,
		BaseProblem:  baseProblemBytes,
		NoExec:       noExec,
		LatisVersion: latisVersion,
	})
	ob := res.Obligation
	ob.PolicyDigest = policyDigest
	return buildSMTCertCheckResult(res, ob)
}

func readCommittedSMTBlob(
	ctx context.Context,
	repoRoot, ref, relPath string,
	maxBytes int64,
	label string,
	required bool,
) ([]byte, *CheckResult) {
	data, present, err := readGitBoundedRegularBlob(ctx, repoRoot, ref, relPath, maxBytes)
	if err != nil {
		outcome := model.OutcomeFailed
		reason := model.ReasonIncompleteInputs
		if !required {
			outcome = model.OutcomeError
		}
		if strings.Contains(err.Error(), "exceeds max size") {
			outcome = model.OutcomeUnknown
			reason = model.ReasonSolverBudgetExhausted
		}
		return nil, &CheckResult{
			Name:           "smt-cert",
			Passed:         false,
			Outcome:        outcome,
			ReasonCode:     reason,
			EvidenceMethod: model.MethodWorkingDirCommand,
			Error:          fmt.Sprintf("read committed SMT %s %s: %v", label, relPath, err),
		}
	}
	if !present {
		if !required {
			return nil, nil
		}
		return nil, &CheckResult{
			Name:           "smt-cert",
			Passed:         false,
			Outcome:        model.OutcomeFailed,
			ReasonCode:     model.ReasonIncompleteInputs,
			EvidenceMethod: model.MethodWorkingDirCommand,
			Error:          fmt.Sprintf("committed SMT %s %s not found at %s", label, relPath, gitutil.ShortSHA(ref)),
		}
	}
	return data, nil
}

func buildSMTCertCheckResult(res smtcert.Result, ob receipt.ObligationEntry) CheckResult {
	chk := CheckResult{
		Name:           "smt-cert",
		Passed:         res.Outcome == model.OutcomeProven,
		Outcome:        res.Outcome,
		ReasonCode:     res.ReasonCode,
		EvidenceMethod: model.MethodWorkingDirCommand,
		Counterexample: res.Counterexample,
		obligation:     &ob,
	}
	if res.Outcome == model.OutcomeDisproven && res.ReasonCode == model.ReasonSpecWeakened {
		chk.FailureCode = model.FailureSpecDrift
	}
	if chk.Passed || res.Outcome == model.OutcomeUnknown {
		chk.Output = res.Summary
	} else {
		chk.Error = res.Summary
	}
	return chk
}

func checkLean4GateAtCommit(
	ctx context.Context,
	repoRoot, baseSHA, headCommitSHA string,
	cfg *receipt.ProofConfig,
	latisVersion string,
	noExec bool,
	approveModelChanges bool,
	lookPath func(string) (string, error),
) CheckResult {
	leanRelDir := cfg.LeanDir
	if leanRelDir == "." {
		leanRelDir = ""
	}
	projectDir := repoRoot
	if leanRelDir != "" {
		projectDir = filepath.Join(repoRoot, filepath.FromSlash(leanRelDir))
	}
	res := lean4.VerifyProject(ctx, lean4.Options{
		ProjectDir:     projectDir,
		RepoRoot:       repoRoot,
		RelDir:         leanRelDir,
		BaseSHA:        baseSHA,
		HeadSHA:        headCommitSHA,
		ApprovedAxioms: slices.Clone(cfg.LeanApprovedAxioms),
		NoExec:         noExec,
		LatisVersion:   latisVersion,
		LookPath:       lookPath,
	})
	ob := res.Obligation
	var modelChangesRaw []byte
	if len(res.ModelChanges) > 0 {
		if raw, err := receipt.CanonicalJSON(res.ModelChanges); err == nil {
			modelChangesRaw = raw
		}
		if !approveModelChanges && (res.Outcome == model.OutcomeProven || res.Outcome == model.OutcomeUnknown) {
			ob.Coverage.CompleteForScope = false
			ob.Coverage.Unsupported = sortedUniqueStrings(append(slices.Clone(ob.Coverage.Unsupported), receipt.ModelChangedAssumption))
			countLabel := model.FormatCount(len(res.ModelChanges), "model change", "model changes")
			if res.Outcome == model.OutcomeProven {
				res.Outcome = model.OutcomeUnknown
				res.ReasonCode = model.ReasonIncompleteInputs
				res.Summary = "lean4 model changed since base (" + countLabel + "); head model verified, but owner review and explicit --approve-model-changes are required"
				ob.Outcome = model.OutcomeUnknown
				ob.ReasonCode = model.ReasonIncompleteInputs
			} else {
				res.Summary += " (" + countLabel + " since base require owner review)"
			}
		}
	}
	chk := CheckResult{
		Name:           "lean4-gate",
		Passed:         res.Outcome == model.OutcomeProven,
		Outcome:        res.Outcome,
		ReasonCode:     res.ReasonCode,
		EvidenceMethod: model.MethodWorkingDirCommand,
		Counterexample: res.Counterexample,
		obligation:     &ob,
		modelChanges:   modelChangesRaw,
	}
	if res.Outcome == model.OutcomeDisproven && res.ReasonCode == model.ReasonSpecWeakened {
		chk.FailureCode = model.FailureSpecDrift
	}
	if chk.Passed || res.Outcome == model.OutcomeUnknown {
		chk.Output = res.Summary
	} else {
		chk.Error = res.Summary
	}
	return chk
}

func hasChangedPolicySource(changes []gitFileChange) bool {
	for _, ch := range changes {
		if policydiff.IsPolicySourcePath(ch.Path) {
			return true
		}
	}
	return false
}

func policyDiffCoversRelPath(diffPath, diffFormat, file string) bool {
	if diffPath == "" {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(file))
	if diffFormat == "cedar" && !strings.HasSuffix(lower, ".cedar") {
		return false
	}
	if diffFormat == "rego" && !strings.HasSuffix(lower, ".rego") {
		return false
	}
	if diffPath == "." {
		return true
	}
	return file == diffPath || strings.HasPrefix(file, diffPath+"/")
}

func uncoveredPolicyChanges(changes []gitFileChange, diffPath, diffFormat string) []string {
	var out []string
	for _, ch := range changes {
		if policydiff.IsPolicySourcePath(ch.Path) && !policyDiffCoversRelPath(diffPath, diffFormat, ch.Path) {
			out = append(out, ch.Path)
		}
	}
	return sortedUniqueStrings(out)
}

func buildUnknownPolicyDiffCheck(obID, policyDigest, latisVersion, summary string, unsupported []string) CheckResult {
	if obID == "" {
		obID = policydiff.DefaultObligationID
	}
	ob := receipt.ObligationEntry{
		ID:              obID,
		Version:         1,
		ProvenanceClass: model.ProvenanceIndependentlyVerified,
		Method:          model.MethodSymbolicContainment,
		Outcome:         model.OutcomeUnknown,
		ReasonCode:      model.ReasonIncompleteInputs,
		Scope:           policydiff.ObligationScope,
		PolicyDigest:    policyDigest,
		SemanticsDigest: receipt.SHA256Digest([]byte(policydiff.ObligationScope)),
		Engine: receipt.ObligationEngine{
			Name:    policydiff.EngineName,
			Version: strings.TrimSpace(latisVersion),
		},
		Coverage: receipt.ObligationCoverage{
			CompleteForScope: false,
			Unsupported:      unsupported,
		},
		Evidence: receipt.ObligationEvidence{
			Kind: model.EvidenceReplayableObligation,
		},
	}
	return CheckResult{
		Name:           "policy-diff",
		Passed:         false,
		Outcome:        model.OutcomeUnknown,
		ReasonCode:     model.ReasonIncompleteInputs,
		EvidenceMethod: model.MethodSymbolicContainment,
		Output:         summary,
		obligation:     &ob,
	}
}

func missingPolicyDiffCheck(policyDigest, latisVersion string) CheckResult {
	return buildUnknownPolicyDiffCheck(
		policydiff.DefaultObligationID,
		policyDigest,
		latisVersion,
		"changed .cedar/.rego policy files require --policy-diff-path verification",
		[]string{"uncovered_policy_source_changes"},
	)
}

func checkPolicyDiffAtCommit(
	ctx context.Context,
	repoRoot, baseSHA, headCommitSHA string,
	changes []gitFileChange,
	cfg *receipt.ProofConfig,
	policyDigest, latisVersion string,
) CheckResult {
	if uncovered := uncoveredPolicyChanges(changes, cfg.PolicyDiffPath, cfg.PolicyDiffFormat); len(uncovered) > 0 {
		unsupported := make([]string, len(uncovered))
		for i, rel := range uncovered {
			unsupported[i] = "uncovered_policy_source_change:" + rel
		}
		return buildUnknownPolicyDiffCheck(
			cfg.PolicyDiffObligationID,
			policyDigest,
			latisVersion,
			fmt.Sprintf("changed .cedar/.rego policy file(s) not covered by --policy-diff-path %s: %s", cfg.PolicyDiffPath, strings.Join(uncovered, ", ")),
			unsupported,
		)
	}

	format, fmtErr := policydiff.ParseFormat(cfg.PolicyDiffFormat)
	if fmtErr != nil {
		return buildUnknownPolicyDiffCheck(cfg.PolicyDiffObligationID, policyDigest, latisVersion, fmtErr.Error(), []string{"invalid_policy_diff_format"})
	}

	res := policydiff.EvaluateGitRange(ctx, policydiff.RangeOptions{
		RepoRoot:     repoRoot,
		RelPath:      cfg.PolicyDiffPath,
		Format:       format,
		BaseSHA:      baseSHA,
		HeadSHA:      headCommitSHA,
		ObligationID: cfg.PolicyDiffObligationID,
		LatisVersion: latisVersion,
	})
	ob := res.Obligation
	ob.PolicyDigest = policyDigest
	chk := CheckResult{
		Name:           "policy-diff",
		Passed:         res.Outcome == model.OutcomeProven,
		Outcome:        res.Outcome,
		ReasonCode:     res.ReasonCode,
		EvidenceMethod: model.MethodSymbolicContainment,
		Counterexample: res.Counterexample,
		obligation:     &ob,
	}
	if res.Outcome == model.OutcomeDisproven {
		chk.FailureCode = model.FailureDiffRegression
	}
	if chk.Passed || res.Outcome == model.OutcomeUnknown {
		chk.Output = res.Summary
	} else {
		switch {
		case res.Error != "" && res.Summary != "":
			chk.Error = res.Summary + ": " + res.Error
		case res.Error != "":
			chk.Error = res.Error
		default:
			chk.Error = res.Summary
		}
	}
	return chk
}

func hasChangedIaCSource(changes []gitFileChange) bool {
	for _, ch := range changes {
		if tofudiff.IsIaCSourcePath(ch.Path) {
			return true
		}
	}
	return false
}

func checkTofuDiffAtCommit(
	ctx context.Context,
	repoRoot, baseSHA, headTreeSHA string,
	changes []gitFileChange,
	cfg *receipt.ProofConfig,
	policyDigest, latisVersion string,
	noExec bool,
) CheckResult {
	opts := tofudiff.Options{
		Context:      ctx,
		ObligationID: cfg.TofuObligationID,
		LatisVersion: latisVersion,
		NoExec:       noExec,
	}
	if cfg.TofuExternal {
		if noExec {
			return CheckResult{
				Name:           "tofu-diff",
				Passed:         false,
				Outcome:        model.OutcomeUnknown,
				ReasonCode:     model.ReasonExecDisabled,
				EvidenceMethod: model.MethodWorkingDirCommand,
				Output:         "external OpenTofu plan verification disabled in passive mode (--no-exec)",
			}
		}
		var res tofudiff.Result
		if cfg.TofuBasePlanPath != "" {
			res = tofudiff.CompareTwoPlanFiles(cfg.TofuBasePlanPath, cfg.TofuPlanPath, opts)
		} else {
			res = tofudiff.ComparePlanFile(cfg.TofuPlanPath, opts)
		}
		ob := res.Obligation
		ob.Method = model.MethodWorkingDirCommand
		ob.PolicyDigest = policyDigest
		ob.Assumptions = sortedUniqueStrings(append(slices.Clone(ob.Assumptions), "external_tofu_plan_files"))
		return buildTofuDiffCheckResult(res, ob, model.MethodWorkingDirCommand)
	}

	if hasChangedIaCSource(changes) {
		obID := cfg.TofuObligationID
		if obID == "" {
			obID = tofudiff.DefaultObligationID
		}
		unsupported := []string{"committed_plan_unverified_against_iac_source_changes"}
		ob := receipt.ObligationEntry{
			ID:              obID,
			Version:         1,
			ProvenanceClass: model.ProvenanceIndependentlyVerified,
			Method:          model.MethodSymbolicContainment,
			Outcome:         model.OutcomeUnknown,
			ReasonCode:      model.ReasonIncompleteInputs,
			Scope:           tofudiff.ObligationScope,
			PolicyDigest:    policyDigest,
			SemanticsDigest: receipt.SHA256Digest([]byte(tofudiff.ObligationScope)),
			Engine: receipt.ObligationEngine{
				Name:    tofudiff.EngineName,
				Version: strings.TrimSpace(latisVersion),
			},
			Coverage: receipt.ObligationCoverage{
				CompleteForScope: false,
				Unsupported:      unsupported,
			},
			Assumptions: []string{"caller_supplied_rendered_plan"},
			Evidence: receipt.ObligationEvidence{
				Kind: model.EvidenceReplayableObligation,
			},
		}
		return CheckResult{
			Name:           "tofu-diff",
			Passed:         false,
			Outcome:        model.OutcomeUnknown,
			ReasonCode:     model.ReasonIncompleteInputs,
			EvidenceMethod: model.MethodSymbolicContainment,
			Output:         "committed OpenTofu plan cannot prove safety for modified .tf/.tofu/.tfvars source files in this commit range",
			obligation:     &ob,
		}
	}

	if planDir := path.Dir(cfg.TofuPlanPath); planDir != "" {
		candDir := repoRoot
		if planDir != "." {
			candDir = filepath.Join(repoRoot, filepath.FromSlash(planDir))
		}
		if info, statErr := os.Stat(candDir); statErr == nil && info.IsDir() {
			if candDir == repoRoot {
				opts.WorkDir = candDir
			} else if _, inside := relativePathInsideRepo(repoRoot, candDir); inside {
				opts.WorkDir = candDir
			}
		}
	}

	headBytes, headFail := readCommittedTofuBlob(ctx, repoRoot, headTreeSHA, cfg.TofuPlanPath, "plan")
	if headFail != nil {
		return *headFail
	}
	var res tofudiff.Result
	if cfg.TofuBasePlanPath != "" {
		baseBytes, baseFail := readCommittedTofuBlob(ctx, repoRoot, baseSHA, cfg.TofuBasePlanPath, "base plan")
		if baseFail != nil {
			return *baseFail
		}
		res = tofudiff.CompareTwoPlanBytes(baseBytes, headBytes, opts)
	} else {
		// If the committed file exists at baseSHA, compare baseSHA vs headTreeSHA;
		// fail closed if baseSHA holds a symlink or oversized blob.
		baseBytes, basePresent, baseErr := readGitBoundedRegularBlob(ctx, repoRoot, baseSHA, cfg.TofuPlanPath, tofudiff.MaxPlanBytes)
		if baseErr != nil {
			outcome := model.OutcomeUnknown
			reason := model.ReasonIncompleteInputs
			if strings.Contains(baseErr.Error(), "exceeds max size") {
				reason = model.ReasonSolverBudgetExhausted
			}
			return CheckResult{
				Name:           "tofu-diff",
				Passed:         false,
				Outcome:        outcome,
				ReasonCode:     reason,
				EvidenceMethod: model.MethodSymbolicContainment,
				Error:          fmt.Sprintf("read base OpenTofu plan %s: %v", cfg.TofuPlanPath, baseErr),
			}
		}
		if basePresent {
			res = tofudiff.CompareTwoPlanBytes(baseBytes, headBytes, opts)
		} else {
			res = tofudiff.ComparePlanBytes(headBytes, opts)
		}
	}
	method := model.MethodSymbolicContainment
	if res.UsedExec || res.ReasonCode == model.ReasonExecDisabled || res.ReasonCode == model.ReasonCheckerUnavailable {
		method = model.MethodWorkingDirCommand
	}
	ob := res.Obligation
	ob.Method = method
	ob.PolicyDigest = policyDigest
	return buildTofuDiffCheckResult(res, ob, method)
}

func readCommittedTofuBlob(
	ctx context.Context,
	repoRoot, treeSHA, relPath, label string,
) ([]byte, *CheckResult) {
	data, present, err := readGitBoundedRegularBlob(ctx, repoRoot, treeSHA, relPath, tofudiff.MaxPlanBytes)
	if err != nil {
		outcome := model.OutcomeFailed
		reason := model.ReasonIncompleteInputs
		if strings.Contains(err.Error(), "exceeds max size") {
			outcome = model.OutcomeUnknown
			reason = model.ReasonSolverBudgetExhausted
		}
		return nil, &CheckResult{
			Name:           "tofu-diff",
			Passed:         false,
			Outcome:        outcome,
			ReasonCode:     reason,
			EvidenceMethod: model.MethodSymbolicContainment,
			Error:          fmt.Sprintf("read committed OpenTofu %s %s: %v", label, relPath, err),
		}
	}
	if !present {
		return nil, &CheckResult{
			Name:           "tofu-diff",
			Passed:         false,
			Outcome:        model.OutcomeFailed,
			ReasonCode:     model.ReasonIncompleteInputs,
			EvidenceMethod: model.MethodSymbolicContainment,
			Error:          fmt.Sprintf("committed OpenTofu %s %s not found at tree %s", label, relPath, gitutil.ShortSHA(treeSHA)),
		}
	}
	return data, nil
}

func buildTofuDiffCheckResult(res tofudiff.Result, ob receipt.ObligationEntry, method model.EvidenceMethod) CheckResult {
	chk := CheckResult{
		Name:           "tofu-diff",
		Passed:         res.Outcome == model.OutcomeProven,
		Outcome:        res.Outcome,
		ReasonCode:     res.ReasonCode,
		EvidenceMethod: method,
		Counterexample: res.Counterexample,
		obligation:     &ob,
	}
	if res.Outcome == model.OutcomeDisproven {
		chk.FailureCode = model.FailureDiffRegression
	}
	if chk.Passed || res.Outcome == model.OutcomeUnknown {
		chk.Output = res.Summary
	} else {
		switch {
		case res.Error != "" && res.Summary != "":
			chk.Error = res.Summary + ": " + res.Error
		case res.Error != "":
			chk.Error = res.Error
		default:
			chk.Error = res.Summary
		}
	}
	return chk
}

func checkQuintGateAtCommit(
	ctx context.Context,
	repoRoot, baseSHA, headCommitSHA string,
	cfg *receipt.ProofConfig,
	latisVersion string,
	noExec bool,
	approveModelChanges bool,
	lookPath func(string) (string, error),
) CheckResult {
	quintRelDir := cfg.QuintDir
	if quintRelDir == "." {
		quintRelDir = ""
	}
	projectDir := repoRoot
	if quintRelDir != "" {
		projectDir = filepath.Join(repoRoot, filepath.FromSlash(quintRelDir))
	}
	res := quintgate.VerifyProject(ctx, quintgate.Options{
		ProjectDir:         projectDir,
		RepoRoot:           repoRoot,
		RelDir:             quintRelDir,
		BaseSHA:            baseSHA,
		HeadSHA:            headCommitSHA,
		Invariants:         slices.Clone(cfg.QuintInvariants),
		MaxSteps:           cfg.QuintMaxSteps,
		InductiveInvariant: cfg.QuintInductiveInvariant,
		NoExec:             noExec,
		LatisVersion:       latisVersion,
		LookPath:           lookPath,
	})
	ob := res.Obligation
	var modelChangesRaw []byte
	if len(res.ModelChanges) > 0 {
		if raw, err := receipt.CanonicalJSON(res.ModelChanges); err == nil {
			modelChangesRaw = raw
		}
		if !approveModelChanges && (res.Outcome == model.OutcomeProven || res.Outcome == model.OutcomeUnknown) {
			ob.Coverage.CompleteForScope = false
			ob.Coverage.Unsupported = sortedUniqueStrings(append(slices.Clone(ob.Coverage.Unsupported), receipt.ModelChangedAssumption))
			countLabel := model.FormatCount(len(res.ModelChanges), "model change", "model changes")
			if res.Outcome == model.OutcomeProven {
				res.Outcome = model.OutcomeUnknown
				res.ReasonCode = model.ReasonIncompleteInputs
				res.Summary = "quint model changed since base (" + countLabel + "); head model verified, but owner review and explicit --approve-model-changes are required"
				ob.Outcome = model.OutcomeUnknown
				ob.ReasonCode = model.ReasonIncompleteInputs
			} else {
				res.Summary += " (" + countLabel + " since base require owner review)"
			}
		}
	}
	chk := CheckResult{
		Name:           "quint-gate",
		Passed:         res.Outcome == model.OutcomeProven,
		Outcome:        res.Outcome,
		ReasonCode:     res.ReasonCode,
		EvidenceMethod: ob.Method,
		Counterexample: res.Counterexample,
		obligation:     &ob,
		modelChanges:   modelChangesRaw,
	}
	if res.Outcome == model.OutcomeDisproven && res.ReasonCode == model.ReasonSpecWeakened {
		chk.FailureCode = model.FailureSpecDrift
	}
	if chk.Passed || res.Outcome == model.OutcomeUnknown {
		chk.Output = res.Summary
	} else {
		chk.Error = res.Summary
	}
	return chk
}

func checkRustProofGateAtCommit(
	ctx context.Context,
	repoRoot, baseSHA, headCommitSHA string,
	mode rustproof.Mode,
	dirCfg string,
	entries, harnesses []string,
	checkName, latisVersion string,
	noExec bool,
) CheckResult {
	relDir := dirCfg
	if relDir == "." {
		relDir = ""
	}
	projectDir := repoRoot
	if relDir != "" {
		projectDir = filepath.Join(repoRoot, filepath.FromSlash(relDir))
	}
	res := rustproof.VerifyProject(ctx, rustproof.Options{
		Mode:         mode,
		ProjectDir:   projectDir,
		RepoRoot:     repoRoot,
		RelDir:       relDir,
		BaseSHA:      baseSHA,
		HeadSHA:      headCommitSHA,
		Entries:      slices.Clone(entries),
		Harnesses:    slices.Clone(harnesses),
		NoExec:       noExec,
		LatisVersion: latisVersion,
	})
	ob := res.Obligation
	chk := CheckResult{
		Name:           checkName,
		Passed:         res.Outcome == model.OutcomeProven,
		Outcome:        res.Outcome,
		ReasonCode:     res.ReasonCode,
		EvidenceMethod: res.Obligation.Method,
		Counterexample: res.Counterexample,
		obligation:     &ob,
	}
	if res.Outcome == model.OutcomeDisproven && res.ReasonCode == model.ReasonSpecWeakened {
		chk.FailureCode = model.FailureSpecDrift
	}
	if chk.Passed || res.Outcome == model.OutcomeUnknown {
		chk.Output = res.Summary
	} else {
		chk.Error = res.Summary
	}
	return chk
}

func isSSHDSemanticDiffPath(p string) bool {
	lower := strings.ToLower(p)
	if strings.HasPrefix(lower, "sshd_config.d/") || strings.Contains(lower, "/sshd_config.d/") {
		return false
	}
	return strings.Contains(path.Base(lower), "sshd_config")
}

func discoverSSHDSemanticDiffConfigs(
	ctx context.Context,
	repoRoot, baseSHA, headTreeSHA string,
	step plan.Step,
	changes []gitFileChange,
	sshParents, configured []string,
) ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		norm := normalizeGitTreePath(raw)
		if norm == "" || seen[norm] {
			return
		}
		seen[norm] = true
		out = append(out, norm)
	}

	for _, rel := range configured {
		add(rel)
	}
	for _, ch := range changes {
		norm := normalizeGitTreePath(ch.Path)
		if isSSHDSemanticDiffPath(norm) {
			add(norm)
		}
	}
	for _, parent := range sshParents {
		norm := normalizeGitTreePath(parent)
		if isSSHDSemanticDiffPath(norm) {
			add(norm)
		}
	}
	if !requiresSSHVerification(step) {
		extraParents, err := discoverSSHParents(ctx, repoRoot, baseSHA, headTreeSHA, step, changes)
		if err != nil {
			return nil, err
		}
		for _, parent := range extraParents {
			norm := normalizeGitTreePath(parent)
			if isSSHDSemanticDiffPath(norm) {
				add(norm)
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

func checkSSHDSemanticDiffAtCommit(
	ctx context.Context,
	repoRoot string,
	step plan.Step,
	verifyPol policy.Policy,
	baseSHA, headCommitSHA, headTreeSHA string,
	changes []gitFileChange,
	sshParents []string,
	cfg *receipt.ProofConfig,
	latisVersion string,
	noExec bool,
) []CheckResult {
	targets, err := discoverSSHDSemanticDiffConfigs(ctx, repoRoot, baseSHA, headTreeSHA, step, changes, sshParents, cfg.SSHDConfigs)
	if err != nil {
		return []CheckResult{{
			Name:           "sshd-semantic-diff",
			Passed:         false,
			Outcome:        model.OutcomeError,
			EvidenceMethod: model.MethodWorkingDirCommand,
			Error:          err.Error(),
		}}
	}
	if len(targets) == 0 {
		return []CheckResult{{
			Name:           "sshd-semantic-diff",
			Passed:         false,
			Outcome:        model.OutcomeUnknown,
			ReasonCode:     model.ReasonIncompleteInputs,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Output:         "sshd semantic diff enabled but no target sshd_config files were discovered",
		}}
	}
	checks := make([]CheckResult, 0, len(targets))
	for _, rel := range targets {
		name := "sshd-semantic-diff:" + rel
		cmdLabel := sshdSemanticDiffCommand(rel, baseSHA, headCommitSHA, verifyPol.Profile, cfg)
		if noExec {
			checks = append(checks, CheckResult{
				Name:           name,
				Command:        cmdLabel,
				Passed:         false,
				Outcome:        model.OutcomeUnknown,
				ReasonCode:     model.ReasonExecDisabled,
				EvidenceMethod: model.MethodWorkingDirCommand,
				Output:         "sshd -T semantic diff disabled in passive mode (--no-exec)",
			})
			continue
		}
		res := sshdiff.EvaluateGitRange(ctx, sshdiff.RangeOptions{
			RepoRoot:              repoRoot,
			RelPath:               rel,
			BaseSHA:               baseSHA,
			HeadSHA:               headCommitSHA,
			Policy:                verifyPol,
			MatchContext:          cfg.SSHDMatchContext,
			StrictAlgorithmSubset: cfg.SSHDStrictAlgSubset,
			ObligationID:          sshdiff.DefaultObligationID + ":" + rel,
			LatisVersion:          latisVersion,
		})
		ob := res.Obligation
		chk := CheckResult{
			Name:           name,
			Command:        cmdLabel,
			Passed:         res.Outcome == model.OutcomeProven,
			Outcome:        res.Outcome,
			ReasonCode:     res.ReasonCode,
			EvidenceMethod: model.MethodWorkingDirCommand,
			Counterexample: res.Counterexample,
			obligation:     &ob,
		}
		if res.Outcome == model.OutcomeDisproven {
			chk.FailureCode = model.FailureDiffRegression
		}
		if chk.Passed || res.Outcome == model.OutcomeUnknown {
			chk.Output = res.Summary
		} else {
			switch {
			case res.Error != "" && res.Summary != "":
				chk.Error = res.Summary + ": " + res.Error
			case res.Error != "":
				chk.Error = res.Error
			default:
				chk.Error = res.Summary
			}
		}
		checks = append(checks, chk)
	}
	return checks
}

func classifyCommandCheck(chk CheckResult) CheckResult {
	if chk.EvidenceMethod == "" {
		chk.EvidenceMethod = model.MethodWorkingDirCommand
	}
	if chk.Outcome == "" {
		if chk.Passed {
			chk.Outcome = model.OutcomePassed
		} else {
			chk.Outcome = model.OutcomeFailed
			if chk.FailureCode == model.FailureNone {
				chk.FailureCode = model.FailureVerifyCmdFailed
			}
		}
	}
	return chk
}

func isSSHParentConfigPath(p string) bool {
	lower := strings.ToLower(p)
	if strings.HasPrefix(lower, "sshd_config.d/") || strings.Contains(lower, "/sshd_config.d/") {
		return false
	}
	return strings.HasPrefix(path.Base(lower), "sshd_config")
}

func isRelevantToAnySSHTarget(normParent string, targetSet map[string]bool) bool {
	parentDir := path.Dir(normParent)
	if parentDir == "." {
		return len(targetSet) > 0
	}
	for f := range targetSet {
		if strings.HasPrefix(f, parentDir+"/") {
			return true
		}
	}
	return false
}

func requiresSSHVerification(step plan.Step) bool {
	if step.ID == "w2-ssh-kex" || step.ID == "w3-ssh-auth" {
		return true
	}
	if slices.Contains(step.Rules, policy.RuleSSHKEX) || slices.Contains(step.Rules, policy.RuleSSHAuth) {
		return true
	}
	for _, f := range step.Findings {
		if f.RuleID == policy.RuleSSHKEX || f.RuleID == policy.RuleSSHAuth {
			return true
		}
	}
	return false
}

func collectTreeDirs(paths []string) map[string]bool {
	dirs := map[string]bool{}
	for _, p := range paths {
		cur := strings.TrimPrefix(path.Clean(p), "./")
		if cur == "" || cur == "." {
			continue
		}
		for {
			d := path.Dir(cur)
			if d == "." || d == "" {
				break
			}
			if dirs[d] {
				break
			}
			dirs[d] = true
			cur = d
		}
	}
	return dirs
}

func discoverSSHParentsForStep(ctx context.Context, repoRoot, baseSHA, headTreeSHA string, step plan.Step, changes []gitFileChange) ([]string, error) {
	if !requiresSSHVerification(step) {
		return nil, nil
	}
	return discoverSSHParents(ctx, repoRoot, baseSHA, headTreeSHA, step, changes)
}

func discoverSSHParents(ctx context.Context, repoRoot, baseSHA, headTreeSHA string, step plan.Step, changes []gitFileChange) ([]string, error) {
	targetSet := make(map[string]bool, len(step.Files))
	for _, f := range step.Files {
		norm := normalizeGitTreePath(f)
		if norm != "" {
			targetSet[norm] = true
		}
	}
	deletedSet := map[string]bool{}
	for _, ch := range changes {
		if strings.HasPrefix(ch.Status, "D") {
			norm := normalizeGitTreePath(ch.Path)
			if norm != "" {
				deletedSet[norm] = true
			}
		}
	}
	if len(targetSet) == 0 && len(deletedSet) == 0 {
		return nil, nil
	}
	relevantSet := make(map[string]bool, len(targetSet)+len(deletedSet))
	for f := range targetSet {
		relevantSet[f] = true
	}
	for f := range deletedSet {
		relevantSet[f] = true
	}

	baseTree := gitutil.NewSSHTree(ctx, repoRoot, baseSHA)
	basePaths, err := baseTree.ListPaths()
	if err != nil {
		return nil, fmt.Errorf("discover SSH parent configs at base %s: %w", gitutil.ShortSHA(baseSHA), err)
	}
	headTree := gitutil.NewSSHTree(ctx, repoRoot, headTreeSHA)
	paths, err := headTree.ListPaths()
	if err != nil {
		return nil, fmt.Errorf("discover SSH parent configs at %s: %w", gitutil.ShortSHA(headTreeSHA), err)
	}
	baseDirs := collectTreeDirs(basePaths)
	headDirs := collectTreeDirs(paths)
	createdDirs := map[string]bool{}
	deletedDirs := map[string]bool{}
	for d := range baseDirs {
		if !headDirs[d] {
			deletedDirs[d] = true
		}
	}
	for d := range headDirs {
		if !baseDirs[d] {
			createdDirs[d] = true
		}
	}
	basePathSet := make(map[string]bool, len(basePaths))
	for _, p := range basePaths {
		basePathSet[normalizeGitTreePath(p)] = true
	}

	seen := map[string]bool{}
	var parents []string
	for _, p := range paths {
		normP := normalizeGitTreePath(p)
		if !isSSHParentConfigPath(normP) || targetSet[normP] || seen[normP] {
			continue
		}
		graph := scanner.InspectSSHIncludeGraph(normP, headTree)
		if graph.ParentErr != nil {
			if errors.Is(graph.ParentErr, gitutil.ErrTreeIO) || isRelevantToAnySSHTarget(normP, relevantSet) {
				return nil, fmt.Errorf("resolve SSH parent %s at %s: %w", normP, gitutil.ShortSHA(headTreeSHA), graph.ParentErr)
			}
			continue
		}
		for _, bErr := range graph.BranchErrors {
			if errors.Is(bErr, gitutil.ErrTreeIO) {
				return nil, fmt.Errorf("resolve SSH parent %s at %s: %w", normP, gitutil.ShortSHA(headTreeSHA), bErr)
			}
		}
		matchedTarget := false
		for f := range relevantSet {
			if f == normP {
				continue
			}
			if graph.IncludedPaths[f] {
				matchedTarget = true
				break
			}
		}
		if !matchedTarget {
			for d := range graph.DirDeps {
				if createdDirs[d] || deletedDirs[d] {
					matchedTarget = true
					break
				}
			}
		}
		if !matchedTarget && basePathSet[normP] && (len(deletedDirs) > 0 || isRelevantToAnySSHTarget(normP, relevantSet)) {
			baseGraph := scanner.InspectSSHIncludeGraph(normP, baseTree)
			if baseGraph.ParentErr != nil && errors.Is(baseGraph.ParentErr, gitutil.ErrTreeIO) {
				return nil, fmt.Errorf("resolve SSH parent %s at base %s: %w", normP, gitutil.ShortSHA(baseSHA), baseGraph.ParentErr)
			}
			for _, bErr := range baseGraph.BranchErrors {
				if errors.Is(bErr, gitutil.ErrTreeIO) {
					return nil, fmt.Errorf("resolve SSH parent %s at base %s: %w", normP, gitutil.ShortSHA(baseSHA), bErr)
				}
			}
			for f := range relevantSet {
				if f != normP && baseGraph.IncludedPaths[f] {
					matchedTarget = true
					break
				}
			}
			if !matchedTarget && len(deletedDirs) > 0 {
				for d := range baseGraph.DirDeps {
					if deletedDirs[d] {
						matchedTarget = true
						break
					}
				}
			}
		}
		if matchedTarget || (graph.Indeterminate && isRelevantToAnySSHTarget(normP, relevantSet)) {
			seen[normP] = true
			parents = append(parents, normP)
		}
	}
	slices.Sort(parents)
	return parents, nil
}

func collectPendingVerifyCommands(step plan.Step, extraSSHParents []string) []CheckResult {
	var checks []CheckResult
	pending := func(name, cmdLabel string) {
		checks = append(checks, CheckResult{
			Name:           name,
			Command:        cmdLabel,
			Passed:         false,
			Outcome:        model.OutcomeUnknown,
			ReasonCode:     model.ReasonExecDisabled,
			EvidenceMethod: model.MethodWorkingDirCommand,
			Output:         "command execution disabled in passive mode (--no-exec)",
		})
	}

	sawLoopback := false
	sawGoBuild := false
	sawGoTest := false
	checkedSSHD := map[string]bool{}

	for _, rawCmd := range step.VerifyCmds {
		cmdStr := strings.TrimSpace(rawCmd)
		if cmdStr == "" ||
			strings.HasPrefix(cmdStr, "latis diff ") ||
			strings.HasPrefix(cmdStr, "latis scan ") ||
			strings.HasPrefix(cmdStr, "latis verify-step ") {
			continue
		}
		if cmdStr == "latis probe" || strings.HasPrefix(cmdStr, "latis probe ") {
			checks = append(checks, CheckResult{
				Name:           "latis-probe",
				Command:        cmdStr,
				Passed:         false,
				Outcome:        model.OutcomeUnknown,
				ReasonCode:     model.ReasonExecDisabled,
				EvidenceMethod: model.MethodLiveProbe,
				Output:         "live probe execution disabled in passive mode (--no-exec)",
			})
			continue
		}
		if cmdStr == "latis verify" || strings.HasPrefix(cmdStr, "latis verify ") {
			for _, act := range parseLatisVerifyCmd(cmdStr) {
				switch act.kind {
				case latisVerifyActionLoopback:
					sawLoopback = true
					pending(act.name, act.cmdLabel)
				case latisVerifyActionSSHD:
					if checkedSSHD[act.normPath] {
						continue
					}
					checkedSSHD[act.normPath] = true
					pending(act.name, act.cmdLabel)
				case latisVerifyActionError:
					checks = append(checks, CheckResult{
						Name:           act.name,
						Command:        act.cmdLabel,
						Passed:         false,
						Outcome:        model.OutcomeFailed,
						FailureCode:    model.FailureVerifyCmdFailed,
						EvidenceMethod: model.MethodWorkingDirCommand,
						Error:          act.errMsg,
					})
				}
			}
			continue
		}
		if goDir, doBuild, doTest, ok := parseGoVerifyCmd(cmdStr); ok {
			if doBuild {
				sawGoBuild = true
				pending("build-test", formatGoCmdLabel(goDir, "go build ./..."))
			}
			if doTest {
				sawGoTest = true
				pending("build-test", formatGoCmdLabel(goDir, "go test ./..."))
			}
			continue
		}
		pending("build-test", cmdStr)
	}

	if step.ID == "w1-runtime-floors" && !sawGoBuild && hasGoModInStep(step.Files) {
		dirs := resolveStepGoDirs(step)
		for _, relDir := range dirs {
			pending("build-test", formatGoCmdLabel(relDir, "go build ./..."))
		}
	}
	if step.ID == "w2-tls-go" && (!sawGoBuild || !sawGoTest) {
		dirs := resolveStepGoDirs(step)
		for _, relDir := range dirs {
			if !sawGoBuild {
				pending("build-test", formatGoCmdLabel(relDir, "go build ./..."))
			}
			if !sawGoTest {
				pending("build-test", formatGoCmdLabel(relDir, "go test ./..."))
			}
		}
	}
	if !sawLoopback && step.ID == "w2-tls-go" {
		pending("latis-verify-loopback", "latis verify --loopback")
	}
	if requiresSSHVerification(step) {
		for _, f := range step.Files {
			norm := normalizeGitTreePath(f)
			if strings.Contains(strings.ToLower(path.Base(norm)), "sshd_config") && !checkedSSHD[norm] {
				checkedSSHD[norm] = true
				pending("sshd-effective-config", sshdVerifyCommand(norm))
			}
		}
		for _, norm := range extraSSHParents {
			if !checkedSSHD[norm] {
				checkedSSHD[norm] = true
				pending("sshd-effective-config", sshdVerifyCommand(norm))
			}
		}
	}

	return checks
}

func runStepVerifyCommands(ctx context.Context, repoRoot string, step plan.Step, pol policy.Policy, headTreeSHA string, extraSSHParents []string) ([]CheckResult, bool) {
	var checks []CheckResult
	allPassed := true
	record := func(chk CheckResult) {
		checks = append(checks, chk)
		if !chk.Passed {
			allPassed = false
		}
	}

	ranLoopback := false
	ranGoBuild := false
	ranGoTest := false
	checkedSSHD := map[string]bool{}

	for _, rawCmd := range step.VerifyCmds {
		cmdStr := strings.TrimSpace(rawCmd)
		if cmdStr == "" ||
			strings.HasPrefix(cmdStr, "latis diff ") ||
			strings.HasPrefix(cmdStr, "latis scan ") ||
			strings.HasPrefix(cmdStr, "latis verify-step ") {
			continue
		}
		if cmdStr == "latis probe" || strings.HasPrefix(cmdStr, "latis probe ") {
			record(CheckResult{
				Name:           "latis-probe",
				Command:        cmdStr,
				Passed:         false,
				Outcome:        model.OutcomeUnknown,
				ReasonCode:     model.ReasonCheckerUnavailable,
				EvidenceMethod: model.MethodLiveProbe,
				Output:         "live probe verification requires external network or operator execution",
			})
			continue
		}
		if cmdStr == "latis verify" || strings.HasPrefix(cmdStr, "latis verify ") {
			for _, vc := range runLatisVerifyCmd(ctx, repoRoot, cmdStr, step, pol, headTreeSHA, checkedSSHD) {
				if vc.Name == "latis-verify-loopback" {
					ranLoopback = true
				}
				record(vc)
			}
			continue
		}

		// Handle structured Go build/test verify commands (including `cd <dir> && go build/test ./...`)
		// directly via exec.CommandContext + cmd.Dir so repository paths never enter a shell interpreter.
		if goDir, doBuild, doTest, ok := parseGoVerifyCmd(cmdStr); ok {
			for _, gc := range runGoVerifyInDir(ctx, repoRoot, goDir, doBuild, doTest) {
				if strings.Contains(gc.Command, "go build") {
					ranGoBuild = true
				}
				if strings.Contains(gc.Command, "go test") {
					ranGoTest = true
				}
				record(gc)
			}
			continue
		}

		// Custom verify commands from user-supplied --plan JSON execute directly without a shell.
		record(runDirectVerifyCmd(ctx, repoRoot, cmdStr))
	}

	// Always enforce structured Go build/test for Go steps even if custom plan omitted verify_cmds.
	if step.ID == "w1-runtime-floors" && !ranGoBuild && hasGoModInStep(step.Files) {
		for _, gc := range runStepGoVerify(ctx, repoRoot, step, false) {
			record(gc)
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
			record(gc)
		}
	}

	if !ranLoopback && step.ID == "w2-tls-go" {
		record(runLoopbackCheck(ctx))
	}

	// Ensure sshd -T effective-config verification always runs on sshd_config targets
	// for SSH KEX and SSH auth steps even when a custom plan omits verify_cmds.
	if requiresSSHVerification(step) {
		for _, f := range step.Files {
			norm := normalizeGitTreePath(f)
			if strings.Contains(strings.ToLower(path.Base(norm)), "sshd_config") && !checkedSSHD[norm] {
				checkedSSHD[norm] = true
				record(verifySSHDConfigCheckAtTree(ctx, repoRoot, norm, step, pol, headTreeSHA))
			}
		}
		for _, norm := range extraSSHParents {
			if !checkedSSHD[norm] {
				checkedSSHD[norm] = true
				record(verifySSHDConfigCheckAtTree(ctx, repoRoot, norm, step, pol, headTreeSHA))
			}
		}
	}

	return checks, allPassed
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
			Name:           "step-scope",
			Passed:         false,
			Outcome:        model.OutcomeFailed,
			FailureCode:    model.FailureScopeViolation,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Error:          "scope violation: " + strings.Join(violations, "; "),
		}
	}
	return CheckResult{
		Name:           "step-scope",
		Passed:         true,
		Outcome:        model.OutcomePassed,
		EvidenceMethod: model.MethodDeterministicGitTree,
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

	var baseTree, headTree scanner.SSHFileTree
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

		headBytes, ok := gitutil.ShowFile(ctx, repoRoot, headTreeSHA, rel)
		if !ok {
			violations = append(violations, fmt.Sprintf("unable to read %s at verified tree %s", rel, gitutil.ShortSHA(headTreeSHA)))
			continue
		}
		if diskBytes, readErr := os.ReadFile(fullPath); readErr != nil || !bytes.Equal(diskBytes, headBytes) {
			violations = append(violations, fmt.Sprintf("%s working tree contents do not match committed tree %s", rel, gitutil.ShortSHA(headTreeSHA)))
			continue
		}

		baseBytes, _ := gitutil.ShowFile(ctx, repoRoot, baseSHA, rel)
		targetRules := rulesByFile[rel]
		if len(targetRules) == 0 && len(step.Rules) > 0 {
			targetRules = step.Rules
		}

		if baseTree == nil {
			baseTree = scanner.WrapTreeWithActionsLockCache(gitutil.NewSSHTree(ctx, repoRoot, baseSHA))
		}
		if headTree == nil {
			headTree = scanner.WrapTreeWithActionsLockCache(gitutil.NewSSHTree(ctx, repoRoot, headTreeSHA))
		}
		if msg := scanner.VerifyFileRemediationWithTrees(rel, baseBytes, headBytes, targetRules, pol, baseTree, headTree); msg != "" {
			violations = append(violations, msg)
		}
	}

	if len(violations) > 0 {
		return CheckResult{
			Name:           "target-integrity",
			Passed:         false,
			Outcome:        model.OutcomeFailed,
			FailureCode:    model.FailureTargetIntegrity,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Error:          "target integrity check failed: " + strings.Join(violations, "; "),
		}
	}
	return CheckResult{
		Name:           "target-integrity",
		Passed:         true,
		Outcome:        model.OutcomePassed,
		EvidenceMethod: model.MethodDeterministicGitTree,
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
		switch strings.ToLower(strings.TrimPrefix(filepath.ToSlash(rel), "./")) {
		case ".latis/feedback.json":
			violations = append(violations, "modified .latis/feedback.json waiver ledger")
		case ".latis/audit-state.json":
			violations = append(violations, "modified .latis/audit-state.json coverage ledger")
		}
	}

	binaryReported := map[string]bool{}
	binaryFiles, binErr := gitDiffBinaryFiles(ctx, repoRoot, baseSHA, headCommitSHA)
	if binErr != nil {
		return CheckResult{
			Name:           "masking-exemption-guard",
			Passed:         false,
			Outcome:        model.OutcomeError,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Error:          fmt.Sprintf("inspect diff for binary files: %v", binErr),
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
			Name:           "masking-exemption-guard",
			Passed:         false,
			Outcome:        model.OutcomeError,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Error:          fmt.Sprintf("inspect diff for masking exemptions: %v", err),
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
		if scanner.HasExemptionMarker(line[1:]) {
			// A credential can share the line with an exemption comment.
			violations = append(violations, fmt.Sprintf("%s added inline masking exemption", curFile))
		}
	}

	if len(violations) > 0 {
		return CheckResult{
			Name:           "masking-exemption-guard",
			Passed:         false,
			Outcome:        model.OutcomeFailed,
			FailureCode:    model.FailureMaskingExemption,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Error:          "masking exemptions are rejected: " + strings.Join(violations, "; "),
		}
	}
	return CheckResult{
		Name:           "masking-exemption-guard",
		Passed:         true,
		Outcome:        model.OutcomePassed,
		EvidenceMethod: model.MethodDeterministicGitTree,
	}
}

func isFeedbackWaivedAt(ledger *policy.FeedbackLedger, fp model.Fingerprint, at time.Time) bool {
	fb, ok := ledger.Lookup(fp, at)
	return ok && (fb.Status == model.FeedbackFalsePos || fb.Status == model.FeedbackUnimportant)
}

func scanTreeAtEvalNow(ctx context.Context, repoRoot, headCommitSHA string, pol policy.Policy, ledger *policy.FeedbackLedger, evalNow time.Time) (*model.ScanResult, error) {
	headTree := gitutil.NewSSHTree(ctx, repoRoot, headCommitSHA)
	treePaths, err := headTree.ListPaths()
	if err != nil {
		return nil, err
	}
	ignorePack := pol.EffectivePack()
	if !ignorePack.Includes(model.PackAgentSec) && pol.IncludesPack(model.PackAgentSec) {
		ignorePack = model.PackAgentSec
	}
	files := make(map[string][]byte, len(treePaths))
	for _, rel := range treePaths {
		if scanner.IsIgnoredPathForPack(rel, ignorePack) || !scanner.ShouldScanPathForPolicy(rel, pol) {
			continue
		}
		data, isSymlink, _, readErr := headTree.ReadEntry(rel)
		if readErr != nil || isSymlink || len(data) > 2*1024*1024 {
			continue
		}
		files[rel] = data
	}
	res := scanner.EvaluateFiles(repoRoot, files, pol, ledger, evalNow)
	res.CommitSHA = headCommitSHA
	policy.AssignOccurrenceIDs(headCommitSHA, res.ActiveFindings)
	return res, nil
}

func validateStaticTarget(ctx context.Context, repoRoot, baseSHA, headCommitSHA, file string) error {
	if clean, err := receipt.ValidateConfinedRelPath(file); err != nil || clean != file {
		return fmt.Errorf("target %q must be a canonical repository-relative path", file)
	}
	for _, ref := range []string{headCommitSHA, baseSHA} {
		if mode, ok := gitTreeEntryMode(ctx, repoRoot, ref, file); ok && (mode == "100644" || mode == "100755") {
			return nil
		}
	}
	return fmt.Errorf("target %q is not a regular file at either the base or head commit", file)
}

func checkTargetFindingsResolvedAtCommit(ctx context.Context, repoRoot string, step plan.Step, runPol, verifyPol policy.Policy, baseSHA, headCommitSHA string, hardeningOnly bool, preExistingCompat map[model.Fingerprint]bool, evalNow time.Time) CheckResult {
	if !gitWorkingTreeMatchesCommit(ctx, repoRoot, headCommitSHA) {
		return CheckResult{
			Name:           "target-findings",
			Passed:         false,
			Outcome:        model.OutcomeError,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Error:          fmt.Sprintf("working tree drifted from bound commit %s before scan", gitutil.ShortSHA(headCommitSHA)),
		}
	}

	var baseLedger *policy.FeedbackLedger
	needEvalAtCustomNow := false
	if !evalNow.IsZero() {
		wallNow := time.Now().UTC()
		if raw, ok, readErr := readGitRegularBlob(ctx, repoRoot, baseSHA, ".latis/feedback.json"); readErr == nil && ok {
			if parsed, parseErr := policy.ParseFeedback(raw); parseErr == nil {
				baseLedger = parsed
			}
		}
		if headLedger, lErr := policy.LoadFeedback(repoRoot); lErr == nil && headLedger != nil {
			for _, entry := range headLedger.Entries {
				if isFeedbackWaivedAt(headLedger, entry.Fingerprint, wallNow) &&
					!isFeedbackWaivedAt(baseLedger, entry.Fingerprint, evalNow) {
					needEvalAtCustomNow = true
					break
				}
			}
		}
	}

	var (
		scanRes *model.ScanResult
		err     error
	)
	if needEvalAtCustomNow {
		scanRes, err = scanTreeAtEvalNow(ctx, repoRoot, headCommitSHA, verifyPol, baseLedger, evalNow)
	} else {
		scanRes, err = scanner.ScanRepo(ctx, repoRoot, verifyPol)
	}
	if err != nil {
		return CheckResult{
			Name:           "target-findings",
			Passed:         false,
			Outcome:        model.OutcomeError,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Error:          fmt.Sprintf("rescan repository: %v", err),
		}
	}
	if !gitWorkingTreeMatchesCommit(ctx, repoRoot, headCommitSHA) {
		return CheckResult{
			Name:           "target-findings",
			Passed:         false,
			Outcome:        model.OutcomeError,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Error:          fmt.Sprintf("working tree drifted from bound commit %s during scan", gitutil.ShortSHA(headCommitSHA)),
		}
	}

	type fileRule struct {
		file string
		rule model.RuleID
	}
	targetPairs := map[fileRule]bool{}
	targetFPs := map[model.Fingerprint]bool{}
	validated := map[string]bool{}
	for _, f := range step.Findings {
		if !validated[f.File] && f.EvidenceSource != model.EvidenceWire && !strings.Contains(f.File, "://") {
			if err := validateStaticTarget(ctx, repoRoot, baseSHA, headCommitSHA, f.File); err != nil {
				return CheckResult{
					Name:           "target-findings",
					Passed:         false,
					Outcome:        model.OutcomeFailed,
					FailureCode:    model.FailureTargetIntegrity,
					EvidenceMethod: model.MethodDeterministicGitTree,
					Error:          err.Error(),
				}
			}
			validated[f.File] = true
		}
		targetPairs[fileRule{file: filepath.ToSlash(f.File), rule: f.RuleID}] = true
		if f.Fingerprint != "" {
			targetFPs[f.Fingerprint] = true
		}
	}
	targetFiles := map[string]bool{}
	for _, f := range step.Files {
		targetFiles[filepath.ToSlash(f)] = true
	}

	stepPack := targetPackForStep(step, runPol)
	remaining := []model.Finding{}
	for _, f := range scanRes.ActiveFindings {
		if f.Severity == model.SeverityNote {
			continue
		}
		if !needEvalAtCustomNow && baseLedger != nil && !evalNow.IsZero() && isFeedbackWaivedAt(baseLedger, f.Fingerprint, evalNow) {
			continue
		}
		rel := filepath.ToSlash(f.File)
		if len(step.Findings) > 0 {
			if targetFPs[f.Fingerprint] || targetPairs[fileRule{file: rel, rule: f.RuleID}] {
				remaining = append(remaining, f)
				continue
			}
			if f.RuleID == policy.RuleCompatMismatch && targetFiles[rel] {
				if !hardeningOnly || !preExistingCompat[f.Fingerprint] {
					remaining = append(remaining, f)
				}
			}
		} else if targetFiles[rel] && f.Severity == model.SeverityError {
			if f.RuleID == policy.RuleCompatMismatch {
				if slices.Contains(step.Rules, policy.RuleCompatMismatch) || !hardeningOnly || !preExistingCompat[f.Fingerprint] {
					remaining = append(remaining, f)
				}
				continue
			}
			if len(step.Rules) > 0 {
				if slices.Contains(step.Rules, f.RuleID) {
					remaining = append(remaining, f)
				}
			} else if ruleMatchesPack(f.RuleID, stepPack) {
				remaining = append(remaining, f)
			}
		}
	}

	if len(remaining) > 0 {
		return CheckResult{
			Name:           "target-findings",
			Passed:         false,
			Outcome:        model.OutcomeFailed,
			FailureCode:    model.FailureFindingUnresolved,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Findings:       remaining,
			Error:          fmt.Sprintf("%d target finding(s) remain unresolved", len(remaining)),
		}
	}
	return CheckResult{
		Name:           "target-findings",
		Passed:         true,
		Outcome:        model.OutcomePassed,
		EvidenceMethod: model.MethodDeterministicGitTree,
	}
}

func checkDiffGateAtCommit(ctx context.Context, repoRoot, baseSHA, headCommitSHA string, pol policy.Policy, preExistingCompat map[model.Fingerprint]bool, evalNow time.Time) CheckResult {
	gitRange := baseSHA + ".." + headCommitSHA
	pack := pol.EffectivePack()
	policyArg := ""
	if pol.Profile != "" && pol.Profile != policy.ProfileNSAHybrid2026 {
		policyArg = " --policy " + string(pol.Profile)
	}
	diffCmd := "latis diff . --range " + gitRange + policyArg
	cmdLabel := diffCmd
	if pack != model.PackPQC {
		cmdLabel += " --pack " + string(pack)
	}
	if pol.IncludesPack(model.PackPQC) {
		cmdLabel += " --fail-on-compat"
	}
	res, err := diffgate.EvaluateRangeWithOptions(ctx, repoRoot, gitRange, pol, model.DiffEvalOptions{
		FailOnCompat:     true,
		CheckMCPManifest: true,
		Now:              evalNow,
	})
	if err != nil {
		return CheckResult{
			Name:           "latis-diff",
			Command:        cmdLabel,
			Passed:         false,
			Outcome:        model.OutcomeError,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Error:          err.Error(),
		}
	}

	compatIssues := res.CompatIssues
	if preExistingCompat != nil && len(compatIssues) > 0 {
		filtered := make([]model.Finding, 0, len(compatIssues))
		for _, iss := range compatIssues {
			if !preExistingCompat[iss.Fingerprint] {
				filtered = append(filtered, iss)
			}
		}
		compatIssues = filtered
	}

	combined := make([]model.Finding, 0, len(res.Regressions)+len(compatIssues))
	combined = append(combined, res.Regressions...)
	combined = append(combined, compatIssues...)

	// Standalone diff only checks manifests under agent-sec or all. Preserve
	// the other failing checks when suggesting a command to reproduce them.
	if res.MCPManifestDiff != nil && pack != model.PackAll {
		manifestFailures := 0
		for _, f := range res.Regressions {
			if f.File == agentpolicy.MCPManifestPath {
				manifestFailures++
			}
		}
		switch {
		case manifestFailures > 0 && (manifestFailures < len(combined) || res.SizeSkipped > 0):
			cmdLabel = diffCmd + " --pack all --fail-on-compat"
		case manifestFailures > 0 && pack != model.PackAgentSec:
			cmdLabel = diffCmd + " --pack agent-sec"
		}
	}

	if isMalformedBaseAgentPolicyOnlyFailure(res, compatIssues) {
		detail := fmt.Sprintf("agent policy non-expansion returned unknown (%s); human review required", res.AgentPolicyDiff.ReasonCode)
		if res.AgentPolicyDiff.ReasonCode == model.ReasonIncompleteInputs && res.AgentPolicyDiff.BaseDigest == "" {
			detail = fmt.Sprintf("malformed base %s requires human review", agentpolicy.DefaultRelPath)
		}
		return CheckResult{
			Name:           "latis-diff",
			Command:        cmdLabel,
			Passed:         false,
			Outcome:        model.OutcomeUnknown,
			ReasonCode:     res.AgentPolicyDiff.ReasonCode,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Findings:       combined,
			Error:          fmt.Sprintf("gate=%s regressions=%d compat_issues=%d (%s)", res.GateStatus, len(res.Regressions), len(compatIssues), detail),
		}
	}

	if res.GateStatus == model.GateFail || len(compatIssues) > 0 || res.SizeSkipped > 0 {
		errMsg := fmt.Sprintf("gate=%s regressions=%d compat_issues=%d", res.GateStatus, len(res.Regressions), len(compatIssues))
		if res.SizeSkipped > 0 {
			errMsg = fmt.Sprintf("%s size_skipped=%d", errMsg, res.SizeSkipped)
		}
		return CheckResult{
			Name:           "latis-diff",
			Command:        cmdLabel,
			Passed:         false,
			Outcome:        model.OutcomeFailed,
			FailureCode:    model.FailureDiffRegression,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Findings:       combined,
			Error:          errMsg,
		}
	}
	return CheckResult{
		Name:           "latis-diff",
		Command:        cmdLabel,
		Passed:         true,
		Outcome:        model.OutcomePassed,
		EvidenceMethod: model.MethodDeterministicGitTree,
		Output:         fmt.Sprintf("gate=%s changed=%d", res.GateStatus, len(res.ChangedFiles)),
	}
}

func isMalformedBaseAgentPolicyOnlyFailure(res *model.DiffResult, compatIssues []model.Finding) bool {
	if res == nil || res.AgentPolicyDiff == nil || len(compatIssues) > 0 || res.SizeSkipped > 0 {
		return false
	}
	if res.AgentPolicyDiff.Outcome != model.OutcomeUnknown || res.AgentPolicyDiff.HeadDigest == "" {
		return false
	}
	if len(res.Regressions) != 1 {
		return false
	}
	return res.Regressions[0].RuleID == policy.RuleGateAgentSecRegression
}

func readGitRegularBlob(ctx context.Context, repoRoot, ref, relPath string) ([]byte, bool, error) {
	return readGitBoundedRegularBlob(ctx, repoRoot, ref, relPath, receipt.MaxManifestBytes)
}

func readGitBoundedRegularBlob(ctx context.Context, repoRoot, ref, relPath string, maxBytes int64) ([]byte, bool, error) {
	if err := gitutil.VerifyRepoRoot(ctx, repoRoot); err != nil {
		return nil, false, err
	}
	norm := filepath.ToSlash(relPath)
	cmd := gitutil.Command(ctx, repoRoot, "ls-tree", "--full-tree", "-z", ref, "--", norm)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, false, gitutil.FormatHelperError(fmt.Sprintf("git ls-tree %s %s", gitutil.ShortSHA(ref), norm), err, stderr.String(), gitutil.SafeGitCommand("ls-tree", "--full-tree", ref, "--", norm))
	}
	out := stdout.Bytes()
	if len(out) == 0 {
		return nil, false, nil
	}
	entry := bytes.SplitN(out, []byte{0}, 2)[0]
	tabIdx := bytes.IndexByte(entry, '\t')
	if tabIdx <= 0 {
		return nil, true, fmt.Errorf("malformed git ls-tree entry for %s at %s", norm, gitutil.ShortSHA(ref))
	}
	meta := strings.Fields(string(entry[:tabIdx]))
	if len(meta) < 2 || meta[1] != "blob" || (meta[0] != "100644" && meta[0] != "100755") {
		mode := ""
		if len(meta) > 0 {
			mode = meta[0]
		}
		return nil, true, fmt.Errorf("git entry %s at %s is not a regular file blob (mode=%q)", norm, gitutil.ShortSHA(ref), mode)
	}
	data, showErr := gitutil.ShowFileBounded(ctx, repoRoot, ref, norm, maxBytes)
	if showErr != nil {
		return nil, true, showErr
	}
	return data, true, nil
}

func checkAgentPolicyDiffAtCommit(ctx context.Context, repoRoot, baseSHA, headCommitSHA string) (CheckResult, bool) {
	const evaluated = string(agentpolicy.EnforcementEvaluated)
	baseRaw, basePresent, baseReadErr := readGitBoundedRegularBlob(ctx, repoRoot, baseSHA, agentpolicy.DefaultRelPath, agentpolicy.MaxPolicyBytes)
	if !basePresent && baseReadErr != nil {
		return CheckResult{
			Name:           "agent-policy-diff",
			Passed:         false,
			Outcome:        model.OutcomeError,
			EvidenceMethod: model.MethodSymbolicContainment,
			Error:          baseReadErr.Error(),
		}, true
	}
	headRaw, headPresent, headReadErr := readGitBoundedRegularBlob(ctx, repoRoot, headCommitSHA, agentpolicy.DefaultRelPath, agentpolicy.MaxPolicyBytes)
	if !headPresent && headReadErr != nil {
		return CheckResult{
			Name:           "agent-policy-diff",
			Passed:         false,
			Outcome:        model.OutcomeError,
			EvidenceMethod: model.MethodSymbolicContainment,
			Error:          headReadErr.Error(),
		}, true
	}
	if !basePresent && !headPresent {
		return CheckResult{}, false
	}

	baseDigest := "absent"
	if basePresent {
		if len(baseRaw) > 0 {
			baseDigest = receipt.SHA256Digest(baseRaw)
		} else {
			baseDigest = "invalid"
		}
	}
	headDigest := "absent"
	if headPresent {
		if len(headRaw) > 0 {
			headDigest = receipt.SHA256Digest(headRaw)
		} else {
			headDigest = "invalid"
		}
	}

	if basePresent && !headPresent {
		if baseReadErr == nil {
			if bp, err := agentpolicy.ParseStrict(baseRaw); err == nil {
				baseDigest = bp.CanonicalDigest()
			}
		}
		return CheckResult{
			Name:             "agent-policy-diff",
			Passed:           false,
			Outcome:          model.OutcomeFailed,
			FailureCode:      model.FailureFindingUnresolved,
			EvidenceMethod:   model.MethodSymbolicContainment,
			Error:            fmt.Sprintf("%s was deleted in head", agentpolicy.DefaultRelPath),
			basePolicyDigest: baseDigest,
			headPolicyDigest: headDigest,
		}, true
	}

	var headPol agentpolicy.Policy
	headErr := headReadErr
	if headErr == nil {
		headPol, headErr = agentpolicy.ParseStrict(headRaw)
	}
	if headErr != nil {
		if basePresent && baseReadErr == nil {
			if bp, err := agentpolicy.ParseStrict(baseRaw); err == nil {
				baseDigest = bp.CanonicalDigest()
			}
		}
		return CheckResult{
			Name:             "agent-policy-diff",
			Passed:           false,
			Outcome:          model.OutcomeFailed,
			FailureCode:      model.FailureFindingUnresolved,
			EvidenceMethod:   model.MethodSymbolicContainment,
			Error:            fmt.Sprintf("head %s is invalid: %v", agentpolicy.DefaultRelPath, headErr),
			basePolicyDigest: baseDigest,
			headPolicyDigest: headDigest,
		}, true
	}
	headDigest = headPol.CanonicalDigest()

	if !basePresent {
		return CheckResult{
			Name:             "agent-policy-diff",
			Passed:           true,
			Outcome:          model.OutcomeProven,
			EvidenceMethod:   model.MethodSymbolicContainment,
			Enforcement:      evaluated,
			Output:           fmt.Sprintf("new valid agent policy introduced (%s)", headDigest),
			basePolicyDigest: baseDigest,
			headPolicyDigest: headDigest,
		}, true
	}

	var basePol agentpolicy.Policy
	baseErr := baseReadErr
	if baseErr == nil {
		basePol, baseErr = agentpolicy.ParseStrict(baseRaw)
	}
	if baseErr != nil {
		return CheckResult{
			Name:             "agent-policy-diff",
			Passed:           false,
			Outcome:          model.OutcomeUnknown,
			ReasonCode:       model.ReasonIncompleteInputs,
			EvidenceMethod:   model.MethodSymbolicContainment,
			Error:            fmt.Sprintf("base %s is invalid (fail closed): %v", agentpolicy.DefaultRelPath, baseErr),
			basePolicyDigest: baseDigest,
			headPolicyDigest: headDigest,
		}, true
	}
	baseDigest = basePol.CanonicalDigest()

	diffRes := agentpolicy.ComparePolicies(basePol, headPol)
	switch diffRes.Outcome {
	case model.OutcomeProven:
		return CheckResult{
			Name:             "agent-policy-diff",
			Passed:           true,
			Outcome:          model.OutcomeProven,
			EvidenceMethod:   model.MethodSymbolicContainment,
			Enforcement:      evaluated,
			Output:           diffRes.Summary,
			basePolicyDigest: baseDigest,
			headPolicyDigest: headDigest,
		}, true
	case model.OutcomeDisproven:
		return CheckResult{
			Name:             "agent-policy-diff",
			Passed:           false,
			Outcome:          model.OutcomeDisproven,
			FailureCode:      model.FailureDiffRegression,
			ReasonCode:       model.ReasonCounterexampleFound,
			EvidenceMethod:   model.MethodSymbolicContainment,
			Enforcement:      evaluated,
			Counterexample:   diffRes.Counterexample,
			Error:            diffRes.Summary,
			basePolicyDigest: baseDigest,
			headPolicyDigest: headDigest,
		}, true
	case model.OutcomeUnknown:
		return CheckResult{
			Name:             "agent-policy-diff",
			Passed:           false,
			Outcome:          model.OutcomeUnknown,
			ReasonCode:       diffRes.ReasonCode,
			EvidenceMethod:   model.MethodSymbolicContainment,
			Enforcement:      evaluated,
			Error:            diffRes.Summary,
			basePolicyDigest: baseDigest,
			headPolicyDigest: headDigest,
		}, true
	default:
		return CheckResult{
			Name:             "agent-policy-diff",
			Passed:           false,
			Outcome:          model.OutcomeError,
			EvidenceMethod:   model.MethodSymbolicContainment,
			Error:            diffRes.Summary,
			basePolicyDigest: baseDigest,
			headPolicyDigest: headDigest,
		}, true
	}
}

func dedupeSpecDriftViolations(in []receipt.SpecDriftViolation) []receipt.SpecDriftViolation {
	if len(in) == 0 {
		return nil
	}
	type violationKey struct {
		kind   string
		path   string
		id     string
		detail string
	}
	seen := make(map[violationKey]bool, len(in))
	out := make([]receipt.SpecDriftViolation, 0, len(in))
	for _, v := range in {
		key := violationKey{kind: v.Kind, path: v.Path, id: v.ID, detail: v.Detail}
		if v.Kind == "protected_spec_modified" {
			key.detail = ""
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, v)
	}
	return out
}

func evaluateSpecAntiDriftAtCommit(
	ctx context.Context,
	repoRoot, baseSHA, headCommitSHA string,
	changed []string,
	explicitManifest *receipt.RequiredManifest,
) (violations []receipt.SpecDriftViolation, baseManifest *receipt.RequiredManifest, baseManifestPresent bool, err error) {
	baseRaw, basePresent, baseReadErr := readGitRegularBlob(ctx, repoRoot, baseSHA, receipt.DefaultManifestRelPath)
	if !basePresent && baseReadErr != nil {
		return nil, nil, false, baseReadErr
	}
	if basePresent {
		if baseReadErr != nil {
			violations = append(violations, receipt.SpecDriftViolation{
				Kind:   "base_manifest_invalid",
				Path:   receipt.DefaultManifestRelPath,
				Detail: fmt.Sprintf("base required-checks manifest invalid: %v", baseReadErr),
			})
		} else {
			parsed, parseErr := receipt.ParseRequiredManifest(baseRaw)
			if parseErr != nil {
				violations = append(violations, receipt.SpecDriftViolation{
					Kind:   "base_manifest_invalid",
					Path:   receipt.DefaultManifestRelPath,
					Detail: fmt.Sprintf("base required-checks manifest failed to parse: %v", parseErr),
				})
			} else {
				baseManifest = parsed
			}
		}
	}

	headRaw, headPresent, headReadErr := readGitRegularBlob(ctx, repoRoot, headCommitSHA, receipt.DefaultManifestRelPath)
	if !headPresent && headReadErr != nil {
		return nil, baseManifest, basePresent, headReadErr
	}
	var headManifest *receipt.RequiredManifest
	headParseErr := headReadErr
	if headPresent && headParseErr == nil {
		headManifest, headParseErr = receipt.ParseRequiredManifest(headRaw)
	}
	violations = append(violations, receipt.CompareRequiredManifests(baseManifest, headManifest, basePresent, headPresent, headParseErr)...)

	baseTSV, baseTSVPresent, baseTSVErr := readGitRegularBlob(ctx, repoRoot, baseSHA, receipt.DefaultFormalObligationsRelPath)
	if !baseTSVPresent && baseTSVErr != nil {
		return nil, baseManifest, basePresent, baseTSVErr
	}
	if baseTSVPresent && baseTSVErr != nil {
		violations = append(violations, receipt.SpecDriftViolation{
			Kind:   "base_formal_obligations_invalid",
			Path:   receipt.DefaultFormalObligationsRelPath,
			Detail: fmt.Sprintf("base formal obligations inventory invalid: %v", baseTSVErr),
		})
	}
	headTSV, headTSVPresent, headTSVErr := readGitRegularBlob(ctx, repoRoot, headCommitSHA, receipt.DefaultFormalObligationsRelPath)
	if !headTSVPresent && headTSVErr != nil {
		return nil, baseManifest, basePresent, headTSVErr
	}
	if headTSVPresent && headTSVErr != nil {
		violations = append(violations, receipt.SpecDriftViolation{
			Kind:   "formal_obligations_invalid",
			Path:   receipt.DefaultFormalObligationsRelPath,
			Detail: fmt.Sprintf("head formal obligations inventory invalid: %v", headTSVErr),
		})
	} else {
		violations = append(violations, receipt.CompareFormalObligationsTSV(baseTSV, headTSV, baseTSVPresent, headTSVPresent)...)
	}

	if explicitManifest != nil {
		violations = append(violations, receipt.CheckProtectedSpecPaths(explicitManifest, changed)...)
	}
	if baseManifest != nil {
		violations = append(violations, receipt.CheckProtectedSpecPaths(baseManifest, changed)...)
	}

	return dedupeSpecDriftViolations(violations), baseManifest, basePresent, nil
}

func checkSpecAntiDriftAtCommit(
	ctx context.Context,
	repoRoot, baseSHA, headCommitSHA string,
	changed []string,
	explicitManifest *receipt.RequiredManifest,
) CheckResult {
	violations, _, basePresent, err := evaluateSpecAntiDriftAtCommit(ctx, repoRoot, baseSHA, headCommitSHA, changed, explicitManifest)
	if err != nil {
		return CheckResult{
			Name:           "spec-anti-drift",
			Passed:         false,
			Outcome:        model.OutcomeError,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Error:          err.Error(),
		}
	}
	if len(violations) > 0 {
		details := make([]string, 0, len(violations))
		for _, v := range violations {
			details = append(details, v.Detail)
		}
		summary := fmt.Sprintf("spec anti-drift detected %d violation(s): %s", len(violations), strings.Join(details, "; "))
		return CheckResult{
			Name:           "spec-anti-drift",
			Passed:         false,
			Outcome:        model.OutcomeDisproven,
			FailureCode:    model.FailureSpecDrift,
			ReasonCode:     model.ReasonSpecWeakened,
			EvidenceMethod: model.MethodDeterministicGitTree,
			Counterexample: &model.Counterexample{
				ObligationID:            "spec.anti_drift",
				Summary:                 summary,
				Input:                   map[string]any{"violations": violations},
				ReproducibleInEvaluator: true,
			},
			Error: summary,
		}
	}
	out := "no spec drift detected"
	if basePresent {
		out = "no spec drift detected (base required-checks manifest verified)"
	}
	return CheckResult{
		Name:           "spec-anti-drift",
		Passed:         true,
		Outcome:        model.OutcomePassed,
		EvidenceMethod: model.MethodDeterministicGitTree,
		Output:         out,
	}
}
