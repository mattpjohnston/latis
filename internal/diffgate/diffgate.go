package diffgate

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/agentpolicy"
	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

// EvaluateRangeWithOptions runs deterministic posture-delta PR downgrade gating across
// base..head and computes the effective Decision using opts.
func EvaluateRangeWithOptions(ctx context.Context, repoRoot, gitRange string, pol policy.Policy, opts model.DiffEvalOptions) (*model.DiffResult, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if pol.Pack != "" && !pol.Pack.IsValid() {
		return nil, fmt.Errorf("unknown rule pack %q (valid: %s, %s, %s, %s, %s)", pol.Pack, model.PackPQC, model.PackHardening, model.PackAgentSec, model.PackSupplyChain, model.PackAll)
	}
	start := time.Now()
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, err
	}

	baseRef, headRef, threeDot, err := splitRange(gitRange)
	if err != nil {
		return nil, err
	}

	var baseSHA, headSHA, baseTreeTarget, headTreeTarget string
	if threeDot {
		// Resolve both endpoints once to immutable commit SHAs before computing
		// the merge base so a moving ref cannot produce an inconsistent pair.
		baseEndpointSHA, baseErr := resolveCommitSHA(ctx, absRoot, baseRef)
		if baseErr != nil {
			return nil, fmt.Errorf("resolve base commit %q: %w", baseRef, baseErr)
		}
		headSHA, err = resolveCommitSHA(ctx, absRoot, headRef)
		if err != nil {
			return nil, fmt.Errorf("resolve head commit %q: %w", headRef, err)
		}
		baseSHA, err = resolveMergeBaseCommitSHA(ctx, absRoot, baseEndpointSHA, headSHA)
		if err != nil {
			return nil, fmt.Errorf("resolve merge-base for %q: %w", gitRange, err)
		}
		baseTreeTarget = baseSHA
		headTreeTarget = headSHA
	} else {
		baseSHA = resolveOptionalCommitSHA(ctx, absRoot, baseRef)
		baseTreeTarget = baseRef
		if baseSHA != "" {
			baseTreeTarget = baseSHA
		}
		headSHA = resolveOptionalCommitSHA(ctx, absRoot, headRef)
		headTreeTarget = headRef
		if headSHA != "" {
			headTreeTarget = headSHA
		}
	}
	baseTreeID, err := resolveImmutableTreeID(ctx, absRoot, baseTreeTarget)
	if err != nil {
		return nil, fmt.Errorf("resolve base tree %q: %w", baseRef, err)
	}
	headTreeID, err := resolveImmutableTreeID(ctx, absRoot, headTreeTarget)
	if err != nil {
		return nil, fmt.Errorf("resolve head tree %q: %w", headRef, err)
	}

	pack := pol.EffectivePack()
	runPQC := pol.IncludesPack(model.PackPQC)
	runHardening := pol.IncludesPack(model.PackHardening)
	runAgentSec := pol.IncludesPack(model.PackAgentSec)
	runSupplyChain := pol.IncludesPack(model.PackSupplyChain)

	changed, renamedTo, renamedFrom, err := gitChangedFilesWithRenames(ctx, absRoot, baseTreeID, headTreeID)
	if err != nil {
		return nil, err
	}

	baseTree := gitutil.NewSSHTree(ctx, absRoot, baseTreeID)
	headTree := gitutil.NewSSHTree(ctx, absRoot, headTreeID)
	if _, listErr := baseTree.ListPaths(); listErr != nil {
		return nil, fmt.Errorf("list base git tree %s: %w", baseRef, listErr)
	}
	if _, listErr := headTree.ListPaths(); listErr != nil {
		return nil, fmt.Errorf("list head git tree %s: %w", headRef, listErr)
	}
	baseTreeForScan := scanner.WrapTreeWithActionsLockCache(baseTree)
	headTreeForScan := scanner.WrapTreeWithActionsLockCache(headTree)
	baseTreeForRenamedFPs := baseTreeForScan
	if len(renamedTo) > 0 {
		baseTreeForRenamedFPs = scanner.WrapTreeWithActionsLockCache(&renamedBaseSSHTree{
			base:      baseTree,
			renamedTo: renamedTo,
		})
	}

	resultChanged := changed
	if !runHardening && len(renamedTo) > 0 {
		resultChanged = make([]string, 0, len(changed))
		for _, p := range changed {
			if renamedTo[p] != "" {
				if _, existsInHead, isLink, _ := readTreeFileBounded(headTree, p); !existsInHead && !isLink {
					continue
				}
			}
			resultChanged = append(resultChanged, p)
		}
	}

	// Trust only waivers already committed in the immutable base ref ledger across
	// PQC, hardening, and combined packs so unstaged or PR-added self-waivers cannot pass.
	baseLedger, err := loadBaseRefFeedbackLedger(baseTree, baseRef)
	if err != nil {
		return nil, err
	}

	regressions := []model.Finding{}

	evalTargets := slices.Clone(changed)
	if runPQC {
		evalTargets = append(evalTargets, discoverAffectedSSHParents(changed, baseTree, headTree)...)
	}
	if runSupplyChain {
		evalTargets = append(evalTargets, discoverAffectedWorkflowsForActionsLock(changed, baseTree, headTree)...)
	}

	removedPillars := map[string]hardeningRemovedPillars{}
	var sizeSkippedPaths []string
	var parseErrorPaths []string

	for _, rel := range evalTargets {
		rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
		if rel == agentpolicy.MCPManifestPath {
			continue // The bounded comparison below also covers unchanged manifests.
		}
		baseBytes, baseExists, _, baseTooLarge := readTreeFileBounded(baseTree, rel)
		headBytes, headExists, headIsSymlink, headTooLarge := readTreeFileBounded(headTree, rel)

		// If rel was renamed away and no longer exists in head, evaluate the rename
		// uniformly when processing newPath = renamedTo[rel] to avoid double reporting —
		// unless newPath already existed in base (e.g. `git mv -f` overwrite) or is
		// handled separately as a manifest, in which case rel must be evaluated as deleted.
		if !headExists && !headIsSymlink && renamedTo[rel] != "" && renamedTo[rel] != agentpolicy.MCPManifestPath {
			if _, destExistedInBase, _, _ := readTreeFileBounded(baseTree, renamedTo[rel]); !destExistedInBase {
				continue
			}
		}

		oldPath := ""
		isRenamedDest := false
		if (headExists || headIsSymlink) && !baseExists {
			if srcPath, isRenamed := renamedFrom[rel]; isRenamed {
				oldPath = srcPath
				isRenamedDest = true
				baseBytes, baseExists, _, baseTooLarge = readTreeFileBounded(baseTree, oldPath)
			}
		}

		if !headExists && !headIsSymlink && (!runHardening || !baseExists) {
			continue
		}
		if !headExists && !baseExists {
			continue
		}

		basePath := rel
		if isRenamedDest {
			basePath = oldPath
		}
		ignorePack := pack
		if runAgentSec {
			ignorePack = model.PackAgentSec
		}
		baseIgnored := scanner.IsIgnoredPathForPack(basePath, ignorePack)
		headIgnored := scanner.IsIgnoredPathForPack(rel, ignorePack)
		baseTestSuppressed := !pol.FlagTestFiles && scanner.IsTestPath(basePath)
		headTestSuppressed := !pol.FlagTestFiles && scanner.IsTestPath(rel)

		headOversized := headExists && !headIgnored && !headTestSuppressed && (headTooLarge || len(headBytes) > scanner.MaxFileBytes) &&
			isScannableDiffPath(rel, pol)
		baseOversized := baseExists && !baseIgnored && !baseTestSuppressed && (baseTooLarge || len(baseBytes) > scanner.MaxFileBytes) &&
			isScannableDiffPath(basePath, pol)
		if headOversized || baseOversized {
			sizeSkippedPaths = append(sizeSkippedPaths, rel)
			continue
		}

		var baseAssets, headAssets []model.Asset
		var baseP, basePForFPs, headP model.FilePosture
		if baseExists && !baseIgnored && !baseTooLarge && len(baseBytes) <= scanner.MaxFileBytes {
			if isRenamedDest {
				// Scan at oldPath for true base posture and at rel so finding fingerprints match 1:1.
				baseP, _ = scanner.ScanFileBytesWithTree(oldPath, baseBytes, pol, &baseAssets, baseTreeForScan)
				if headExists && !headIgnored {
					var mappedAssets []model.Asset
					basePForFPs, _ = scanner.ScanFileBytesWithTree(rel, baseBytes, pol, &mappedAssets, baseTreeForRenamedFPs)
				}
			} else {
				baseP, _ = scanner.ScanFileBytesWithTree(rel, baseBytes, pol, &baseAssets, baseTreeForScan)
				basePForFPs = baseP
			}
			if baseTestSuppressed {
				baseP.Hardening = model.HardeningState{}
			}
		}
		if headExists && !headIgnored && !headTooLarge {
			if headTestSuppressed && !baseTestSuppressed {
				// Moving a non-test file into a suppressed test path removes it from active
				// production coverage under !pol.FlagTestFiles; treat head posture as empty.
				headP = model.FilePosture{}
			} else {
				headP, _ = scanner.ScanFileBytesWithTree(rel, headBytes, pol, &headAssets, headTreeForScan)
				if headTestSuppressed {
					headP.Hardening = model.HardeningState{}
				} else if headP.HasParseError {
					parseErrorPaths = append(parseErrorPaths, rel)
				}
			}
		}

		tfPath := isTerraformHardeningPath(rel)
		baseWasTF := isTerraformHardeningPath(basePath)

		if !headExists && !headIsSymlink {
			if runHardening && baseExists && !tfPath {
				removed, pillarRegs := evaluateHardeningPostureRemoval(rel, baseP, headP)
				if removed != (hardeningRemovedPillars{}) {
					removedPillars[rel] = mergeRemovedPillars(removedPillars[rel], removed)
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
					Fingerprint:       policy.Fingerprint(policy.RuleGateSSHDowngrade, rel, "ssh-pqc-removed"),
					SourceFingerprint: sshDowngradeSourceFingerprint(rel, headP.Findings, pol.FlagTestFiles),
					RuleID:            policy.RuleGateSSHDowngrade,
					File:              rel,
					Line:              firstFindingLine(headP.Findings, 1),
					Message:           fmt.Sprintf("OpenSSH PQC KexAlgorithms removed/downgraded to classical-only in %s", rel),
					Remediation:       "Keep `mlkem768x25519-sha256` first in `KexAlgorithms` (append classical compatibility only if strictly required and waived).",
					Severity:          model.SeverityError,
					Posture:           model.PostureQuantumVulnerable,
				})
			}
		}

		if runHardening && baseExists && !baseWasTF {
			if tfPath {
				// Non-Terraform hardened file renamed to .tf: evaluate removal of all base
				// non-TF controls against an empty head posture (the new .tf file is evaluated
				// independently in evaluateTerraformHardeningDelta).
				removed, pillarRegs := evaluateHardeningPostureRemoval(oldPath, baseP, model.FilePosture{})
				if removed != (hardeningRemovedPillars{}) {
					removedPillars[oldPath] = mergeRemovedPillars(removedPillars[oldPath], removed)
				}
				regressions = append(regressions, pillarRegs...)
			} else {
				targetPath := rel
				if isRenamedDest && (headIgnored || headIsSymlink || (headTestSuppressed && !baseTestSuppressed)) {
					targetPath = oldPath
				}
				removed, pillarRegs := evaluateHardeningPostureRemoval(targetPath, baseP, headP)
				if removed != (hardeningRemovedPillars{}) {
					removedPillars[rel] = mergeRemovedPillars(removedPillars[rel], removed)
				}
				regressions = append(regressions, pillarRegs...)
			}
		}

		type findingLineKey struct {
			fp   model.Fingerprint
			line int
		}
		baseFPCounts := map[model.Fingerprint]int{}
		baseExemptedCounts := map[model.Fingerprint]int{}
		baseLocCounts := map[findingLineKey]int{}
		baseExemptedLocCounts := map[findingLineKey]int{}
		if isRenamedDest {
			// Match only exact pre-existing findings from oldPath so newly exposed
			// findings (e.g., an sshd_config directive previously overridden by a
			// drop-in in oldPath's directory) sharing the same RuleID cannot be
			// smuggled into baseFPCounts or baseExemptedCounts.
			type renamedFindingIdentity struct {
				file    string
				ruleID  model.RuleID
				line    int
				subkind model.FindingSubkind
				message string
			}
			activeOnBase := map[renamedFindingIdentity]int{}
			exemptOnBase := map[renamedFindingIdentity]int{}
			for _, f := range baseP.Findings {
				if (f.IsTest && !pol.FlagTestFiles) || f.Severity == model.SeverityNote || policy.IsSupplyChainRule(f.RuleID) {
					continue
				}
				fFile := strings.TrimPrefix(filepath.ToSlash(f.File), "./")
				if fFile == oldPath {
					fFile = rel
				} else if newDropIn := renamedTo[fFile]; newDropIn != "" && newDropIn != rel {
					if _, existsInBase, isLinkInBase := readTreeFileOrSymlink(baseTree, newDropIn); !existsInBase && !isLinkInBase {
						fFile = newDropIn
					}
				}
				id := renamedFindingIdentity{
					file:    fFile,
					ruleID:  f.RuleID,
					line:    f.Line,
					subkind: f.Subkind,
					message: f.Message,
				}
				if f.Exempted {
					exemptOnBase[id]++
					continue
				}
				activeOnBase[id]++
			}
			for _, f := range basePForFPs.Findings {
				if (f.IsTest && !pol.FlagTestFiles) || f.Severity == model.SeverityNote || policy.IsSupplyChainRule(f.RuleID) {
					continue
				}
				fFile := strings.TrimPrefix(filepath.ToSlash(f.File), "./")
				id := renamedFindingIdentity{
					file:    fFile,
					ruleID:  f.RuleID,
					line:    f.Line,
					subkind: f.Subkind,
					message: f.Message,
				}
				if f.Exempted {
					if exemptOnBase[id] > 0 {
						exemptOnBase[id]--
						baseExemptedCounts[f.Fingerprint]++
						if fFile == rel && f.Line > 0 {
							baseExemptedLocCounts[findingLineKey{fp: f.Fingerprint, line: f.Line}]++
						}
					}
					continue
				}
				if activeOnBase[id] > 0 {
					activeOnBase[id]--
					baseFPCounts[f.Fingerprint]++
					if fFile == rel && f.Line > 0 {
						baseLocCounts[findingLineKey{fp: f.Fingerprint, line: f.Line}]++
					}
				}
			}
		} else {
			for _, f := range baseP.Findings {
				if (f.IsTest && !pol.FlagTestFiles) || f.Severity == model.SeverityNote || policy.IsSupplyChainRule(f.RuleID) {
					continue
				}
				fFile := strings.TrimPrefix(filepath.ToSlash(f.File), "./")
				if f.Exempted {
					baseExemptedCounts[f.Fingerprint]++
					if fFile == rel && f.Line > 0 {
						baseExemptedLocCounts[findingLineKey{fp: f.Fingerprint, line: f.Line}]++
					}
					continue
				}
				baseFPCounts[f.Fingerprint]++
				if fFile == rel && f.Line > 0 {
					baseLocCounts[findingLineKey{fp: f.Fingerprint, line: f.Line}]++
				}
			}
		}
		if runSupplyChain && !headTestSuppressed {
			regressions = append(regressions, evaluateSupplyChainDelta(rel, baseP, basePForFPs, headP, baseLedger, now, pol.FlagTestFiles)...)
			if !baseTestSuppressed {
				regressions = append(regressions, evaluateSupplyChainPermissionWidening(rel, baseP.WorkflowPermissions, headP.WorkflowPermissions, baseLedger, now)...)
			}
		}
		alreadyGatedTLSOrSSH := runPQC && ((baseP.TLS.HasHybridKEX && !headP.TLS.HasHybridKEX) || (baseP.SSH.HasMLKEMKEX && !headP.SSH.HasMLKEMKEX))

		// Pass 1: consume baseline matches on unchanged source lines first so
		// inserting or downgrading a duplicate finding earlier in the file
		// reports the newly introduced occurrence instead of the unchanged one.
		matchedHead := make([]bool, len(headP.Findings))
		if baseExists && headExists && len(headP.Findings) > 0 && (len(baseLocCounts) > 0 || len(baseExemptedLocCounts) > 0) {
			headToBaseLine := mapUnchangedHeadToBaseLines(baseBytes, headBytes)
			for i, f := range headP.Findings {
				if (f.IsTest && !pol.FlagTestFiles) || f.Severity == model.SeverityNote || policy.IsSupplyChainRule(f.RuleID) {
					continue
				}
				if strings.TrimPrefix(filepath.ToSlash(f.File), "./") != rel || f.Line <= 0 {
					continue
				}
				baseLine, unchanged := headToBaseLine[f.Line]
				if !unchanged {
					continue
				}
				loc := findingLineKey{fp: f.Fingerprint, line: baseLine}
				if f.Exempted {
					if baseExemptedLocCounts[loc] > 0 && baseExemptedCounts[f.Fingerprint] > 0 {
						baseExemptedLocCounts[loc]--
						baseExemptedCounts[f.Fingerprint]--
						matchedHead[i] = true
					}
					continue
				}
				if baseLocCounts[loc] > 0 && baseFPCounts[f.Fingerprint] > 0 {
					baseLocCounts[loc]--
					baseFPCounts[f.Fingerprint]--
					matchedHead[i] = true
				}
			}
		}

		for i, f := range headP.Findings {
			if matchedHead[i] || (f.IsTest && !pol.FlagTestFiles) || f.Severity == model.SeverityNote || policy.IsSupplyChainRule(f.RuleID) {
				continue
			}
			if f.Exempted {
				if baseExemptedCounts[f.Fingerprint] > 0 {
					baseExemptedCounts[f.Fingerprint]--
					continue
				}
				if runHardening && !tfPath && isHardeningRule(f.RuleID) {
					regressions = append(regressions, newHardeningExemptionRegression(f))
				}
				if runAgentSec && policy.IsAgentSecRule(f.RuleID) {
					regressions = append(regressions, newAgentSecExemptionRegression(f))
				}
				if runPQC && !isHardeningRule(f.RuleID) && !policy.IsAgentSecRule(f.RuleID) {
					if !alreadyGatedTLSOrSSH || !policy.IsSuppressedByKEXDowngradeGate(f.RuleID, f.Subkind) {
						regressions = append(regressions, newPQCExemptionRegression(rel, f))
					}
				}
				continue
			}
			if policy.IsAgentSecRule(f.RuleID) {
				if !runAgentSec {
					continue
				}
				if f.RuleID == policy.RuleAgentSecPolicyInvalid && rel == agentpolicy.DefaultRelPath {
					continue
				}
				if baseFPCounts[f.Fingerprint] > 0 {
					baseFPCounts[f.Fingerprint]--
					continue
				}
				if isWaivedInLedger(baseLedger, f.Fingerprint, now) {
					continue
				}
				regressions = append(regressions, newAgentSecFindingRegression(f))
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
				if baseFPCounts[f.Fingerprint] > 0 {
					baseFPCounts[f.Fingerprint]--
					continue
				}
				if isWaivedInLedger(baseLedger, f.Fingerprint, now) {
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
			if baseFPCounts[f.Fingerprint] > 0 {
				baseFPCounts[f.Fingerprint]--
				continue
			}
			if isWaivedInLedger(baseLedger, f.Fingerprint, now) {
				continue
			}
			regressions = append(regressions, model.Finding{
				Fingerprint:       policy.Fingerprint(policy.RuleGateNewClassical, rel, string(f.Fingerprint)),
				SourceFingerprint: f.Fingerprint,
				RuleID:            policy.RuleGateNewClassical,
				File:              rel,
				Line:              f.Line,
				Message:           fmt.Sprintf("New classical/vulnerable crypto introduced (%s): %s", f.RuleID, f.Message),
				Remediation:       f.Remediation,
				Severity:          model.SeverityError,
				Posture:           f.Posture,
			})
		}
	}

	if runHardening {
		tfRegs, tfSkipped, tfErr := evaluateTerraformHardeningDelta(absRoot, changed, renamedTo, renamedFrom, pol, baseLedger, now, baseTree, headTree)
		if tfErr != nil {
			return nil, tfErr
		}
		regressions = append(regressions, tfRegs...)
		sizeSkippedPaths = append(sizeSkippedPaths, tfSkipped...)
	}

	cmd := policy.DiffCommand(absRoot, string(pol.Profile), pack, gitRange)
	if opts.FailOnCompat {
		cmd += " --fail-on-compat"
	}
	var agentPolicyDiff *model.AgentPolicyDiffSummary
	if runAgentSec {
		var policyRegs []model.Finding
		agentPolicyDiff, policyRegs = evaluateAgentPolicyDiff(baseTree, headTree)
		for i := range policyRegs {
			if agentPolicyDiff.Triage == "" {
				agentPolicyDiff.Triage = model.TriageSolverUnknown
				if agentPolicyDiff.ReasonCode == model.ReasonSpecWeakened {
					agentPolicyDiff.Triage = model.TriageSpecWeakened
				}
				agentPolicyDiff.Fix = policyRegs[i].Remediation
				agentPolicyDiff.Breaks = "Agents may lose access to tools or files."
			}
			agentPolicyDiff.Verify = cmd
			policyRegs[i].DriftDetails = &model.DriftDetails{RepairHints: agentPolicyDiff.RepairHints}
		}
		regressions = append(regressions, policyRegs...)
	}
	var manifestDiff *model.MCPManifestDiff
	if runAgentSec || opts.CheckMCPManifest {
		var manifestRegs []model.Finding
		baseTarget, headTarget := cmp.Or(baseSHA, baseTreeID), cmp.Or(headSHA, headTreeID)
		manifestDiff, manifestRegs = evaluateMCPManifest(baseTree, headTree, baseTarget, headTarget)
		regressions = append(regressions, manifestRegs...)
	}

	regressions = dedupeRegressions(regressions)

	compatIssues := []model.Finding{}
	if runPQC {
		pqcPol := pol
		pqcPol.Pack = model.PackPQC
		pqcPol.ExtraPacks = nil
		compatIssues = evaluateCrossFileDelta(resultChanged, pqcPol, baseTree, headTree)
	}

	status := model.GatePass
	if len(regressions) > 0 {
		status = model.GateFail
	}
	policy.AssignOccurrenceIDs(headSHA, regressions)
	policy.AssignOccurrenceIDs(headSHA, compatIssues)
	sizeSkipped, sizeSkippedFiles := model.CapDisclosedPaths(sizeSkippedPaths)
	parseErrors, parseErrorFiles := model.CapDisclosedPaths(parseErrorPaths)

	res := &model.DiffResult{
		Repo:             absRoot,
		Policy:           string(pol.Profile),
		Pack:             pack,
		Range:            gitRange,
		BaseSHA:          baseSHA,
		HeadSHA:          headSHA,
		ElapsedMS:        float64(time.Since(start).Microseconds()) / 1000.0,
		GateStatus:       status,
		AgentPolicyDiff:  agentPolicyDiff,
		MCPManifestDiff:  manifestDiff,
		SizeSkipped:      sizeSkipped,
		SizeSkippedFiles: sizeSkippedFiles,
		ParseErrors:      parseErrors,
		ParseErrorFiles:  parseErrorFiles,
		Regressions:      regressions,
		CompatIssues:     compatIssues,
		ChangedFiles:     resultChanged,
	}
	res.ComputeDecision(opts.FailOnCompat)
	addRepairHints(regressions, cmd)
	addRepairHints(compatIssues, cmd)
	return res, nil
}

func addRepairHints(findings []model.Finding, cmd string) {
	for i := range findings {
		f := &findings[i]
		if f.DriftDetails != nil {
			continue // Policy and manifest comparisons supply their own diagnostics.
		}
		h := model.RepairHints{
			Fix:    cmp.Or(f.Remediation, "Restore the base configuration for this finding."),
			Verify: cmd, Triage: model.TriageReachableViolation,
			Breaks: "Older clients may need an upgrade.",
		}
		switch f.RuleID {
		case policy.RuleCompatMismatch:
			h.Breaks = "Upgrading the runtime may require rebuilding deployment images."
		case policy.RuleGateHardeningRegression:
			h.Breaks = "Restored controls may reject previously accepted requests."
		case policy.RuleGateSupplyChainRegression:
			h.Breaks = "CI jobs may need new pins or narrower permissions."
		case policy.RuleGateAgentSecRegression:
			h.Breaks = "Agents may lose access to tools or files."
		}
		f.DriftDetails = &model.DriftDetails{RepairHints: h}
	}
}

// EvaluateRange runs deterministic posture-delta PR downgrade gating across base..head.
func EvaluateRange(ctx context.Context, repoRoot, gitRange string, pol policy.Policy) (*model.DiffResult, error) {
	return EvaluateRangeWithOptions(ctx, repoRoot, gitRange, pol, model.DiffEvalOptions{})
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

func readTreeFileBounded(tree *gitutil.SSHTree, rel string) (data []byte, exists, isSymlink, tooLarge bool) {
	if tree == nil {
		return nil, false, false, false
	}
	data, isSymlink, _, err := tree.ReadEntryBounded(rel, scanner.MaxFileBytes)
	if errors.Is(err, gitutil.ErrTooLarge) {
		return nil, true, false, true
	}
	if err != nil {
		return nil, false, false, false
	}
	if isSymlink {
		return nil, false, true, false
	}
	return data, true, false, false
}

func readTreeFileOrSymlink(tree *gitutil.SSHTree, rel string) ([]byte, bool, bool) {
	if tree == nil {
		return nil, false, false
	}
	data, isSymlink, _, err := tree.ReadEntry(rel)
	if err != nil {
		return nil, false, false
	}
	if isSymlink {
		return nil, false, true
	}
	return data, true, false
}

func readRegularTreeFile(tree *gitutil.SSHTree, rel string) ([]byte, bool) {
	data, ok, _ := readTreeFileOrSymlink(tree, rel)
	return data, ok
}

// renamedBaseSSHTree projects baseTree with non-overwriting renames mapped to their
// head locations while preserving base contents, so ScanFileBytesWithTree produces
// 1:1 head-path fingerprints for pre-existing findings in co-renamed SSH drop-ins.
type renamedBaseSSHTree struct {
	base      *gitutil.SSHTree
	renamedTo map[string]string
	loaded    bool
	paths     []string
	destToSrc map[string]string
}

func (r *renamedBaseSSHTree) load() error {
	if r.loaded {
		return nil
	}
	basePaths, err := r.base.ListPaths()
	if err != nil {
		return err
	}
	baseSet := make(map[string]bool, len(basePaths))
	for _, p := range basePaths {
		baseSet[p] = true
	}
	r.destToSrc = make(map[string]string, len(basePaths))
	out := make([]string, 0, len(basePaths))
	for _, p := range basePaths {
		mapped := p
		if dst := r.renamedTo[p]; dst != "" && !baseSet[dst] {
			mapped = dst
		}
		if _, exists := r.destToSrc[mapped]; !exists {
			r.destToSrc[mapped] = p
			out = append(out, mapped)
		}
	}
	sort.Strings(out)
	r.paths = out
	r.loaded = true
	return nil
}

func (r *renamedBaseSSHTree) ListPaths() ([]string, error) {
	if err := r.load(); err != nil {
		return nil, err
	}
	return r.paths, nil
}

func (r *renamedBaseSSHTree) ReadEntry(rel string) ([]byte, bool, string, error) {
	if err := r.load(); err != nil {
		return nil, false, "", err
	}
	norm := strings.TrimPrefix(filepath.ToSlash(rel), "./")
	src, ok := r.destToSrc[norm]
	if !ok {
		return nil, false, "", fmt.Errorf("file %s does not exist in remapped base tree", norm)
	}
	return r.base.ReadEntry(src)
}

func (r *renamedBaseSSHTree) ReadEntryBounded(rel string, maxBytes int64) ([]byte, bool, string, error) {
	if err := r.load(); err != nil {
		return nil, false, "", err
	}
	norm := strings.TrimPrefix(filepath.ToSlash(rel), "./")
	src, ok := r.destToSrc[norm]
	if !ok {
		return nil, false, "", fmt.Errorf("file %s does not exist in remapped base tree", norm)
	}
	return r.base.ReadEntryBounded(src, maxBytes)
}

func loadBaseRefFeedbackLedger(baseTree *gitutil.SSHTree, baseRef string) (*policy.FeedbackLedger, error) {
	data, ok := readRegularTreeFile(baseTree, ".latis/feedback.json")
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

func isScannableDiffPath(rel string, pol policy.Policy) bool {
	cleaned := path.Clean(strings.TrimPrefix(filepath.ToSlash(rel), "./"))
	return scanner.ShouldScanPathForPolicy(cleaned, pol) || (pol.IncludesPack(model.PackAgentSec) && cleaned == agentpolicy.DefaultRelPath)
}

func isTerraformHardeningPath(rel string) bool {
	ext := strings.ToLower(path.Ext(filepath.ToSlash(rel)))
	return ext == ".tf"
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

func stringSliceSet(items []string) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, s := range items {
		out[s] = true
	}
	return out
}

func sortedMissingControlKeys(baseKeys []string, headSet map[string]bool) []string {
	seen := make(map[string]bool, len(baseKeys))
	var missing []string
	for _, k := range baseKeys {
		if k == "" || headSet[k] || seen[k] {
			continue
		}
		seen[k] = true
		missing = append(missing, k)
	}
	sort.Strings(missing)
	return missing
}

func sortedMissingControlMapKeys(baseMap, headMap map[string]string) []string {
	var missing []string
	for k := range baseMap {
		if _, ok := headMap[k]; !ok {
			missing = append(missing, k)
		}
	}
	sort.Strings(missing)
	return missing
}

func evaluateHardeningPostureRemoval(rel string, baseP, headP model.FilePosture) (hardeningRemovedPillars, []model.Finding) {
	var removed hardeningRemovedPillars
	var regs []model.Finding

	if baseP.Hardening.HasWAFOrRateLimit && !headP.Hardening.HasWAFOrRateLimit {
		removed.waf = true
	}
	if len(baseP.Hardening.WAFControls) > 0 {
		headWAF := stringSliceSet(headP.Hardening.WAFControls)
		for _, key := range sortedMissingControlKeys(baseP.Hardening.WAFControls, headWAF) {
			regs = append(regs, newHardeningPostureRemovalFinding(
				rel, "hardening-waf-removed:"+key,
				firstRuleFindingLine(headP.Findings, policy.RuleHardeningWAF),
				fmt.Sprintf("WAF or rate-limiting hardening control %q removed in %s", key, rel),
				"Preserve WAF attachment or explicit request rate-limiting controls on internet-facing listeners and gateways.",
			))
		}
	} else if removed.waf {
		regs = append(regs, newHardeningPostureRemovalFinding(
			rel, "hardening-waf-removed",
			firstRuleFindingLine(headP.Findings, policy.RuleHardeningWAF),
			fmt.Sprintf("WAF or rate-limiting hardening control removed in %s", rel),
			"Preserve WAF attachment or explicit request rate-limiting controls on internet-facing listeners and gateways.",
		))
	}

	if baseP.Hardening.HasStrictAuthOrMTLS && !headP.Hardening.HasStrictAuthOrMTLS {
		removed.access = true
	}
	if len(baseP.Hardening.AuthControls) > 0 {
		headAuth := stringSliceSet(headP.Hardening.AuthControls)
		for _, key := range sortedMissingControlKeys(baseP.Hardening.AuthControls, headAuth) {
			regs = append(regs, newHardeningPostureRemovalFinding(
				rel, "hardening-access-removed:"+key,
				firstRuleFindingLine(headP.Findings, policy.RuleHardeningAccess),
				fmt.Sprintf("Strict access control, mTLS, or restricted ingress hardening %q removed in %s", key, rel),
				"Preserve strict mTLS/identity authentication, least-privilege IAM policies, and restricted ingress CIDRs.",
			))
		}
	} else if removed.access {
		regs = append(regs, newHardeningPostureRemovalFinding(
			rel, "hardening-access-removed",
			firstRuleFindingLine(headP.Findings, policy.RuleHardeningAccess),
			fmt.Sprintf("Strict access control, mTLS, or restricted ingress hardening removed in %s", rel),
			"Preserve strict mTLS/identity authentication, least-privilege IAM policies, and restricted ingress CIDRs.",
		))
	}

	if baseP.Hardening.HasStrictAPISchema && !headP.Hardening.HasStrictAPISchema {
		removed.apiSchema = true
	}
	if len(baseP.Hardening.APISchemaControls) > 0 {
		headAPI := stringSliceSet(headP.Hardening.APISchemaControls)
		for _, key := range sortedMissingControlKeys(baseP.Hardening.APISchemaControls, headAPI) {
			regs = append(regs, newHardeningPostureRemovalFinding(
				rel, "hardening-api-schema-removed:"+key,
				firstRuleFindingLine(headP.Findings, policy.RuleHardeningAPISchema),
				fmt.Sprintf("Strict API schema, authentication, or HTTPS transport hardening %q removed in %s", key, rel),
				"Preserve explicit API security schemes, strict request body schemas (with additionalProperties: false), and HTTPS server URLs.",
			))
		}
	} else if removed.apiSchema {
		regs = append(regs, newHardeningPostureRemovalFinding(
			rel, "hardening-api-schema-removed",
			firstRuleFindingLine(headP.Findings, policy.RuleHardeningAPISchema),
			fmt.Sprintf("Strict API schema, authentication, or HTTPS transport hardening removed in %s", rel),
			"Preserve explicit API security schemes, strict request body schemas (with additionalProperties: false), and HTTPS server URLs.",
		))
	}

	return removed, regs
}

func newPackFindingRegression(gateRule model.RuleID, label string, f model.Finding) model.Finding {
	return model.Finding{
		Fingerprint:       policy.Fingerprint(gateRule, f.File, string(f.Fingerprint)),
		SourceFingerprint: f.Fingerprint,
		RuleID:            gateRule,
		File:              f.File,
		Line:              f.Line,
		Message:           fmt.Sprintf("New %s violation introduced (%s): %s", label, f.RuleID, f.Message),
		Remediation:       f.Remediation,
		Severity:          model.SeverityError,
		Posture:           model.PostureNonCompliant,
	}
}

func newHardeningFindingRegression(f model.Finding) model.Finding {
	return newPackFindingRegression(policy.RuleGateHardeningRegression, "hardening", f)
}

func newAgentSecFindingRegression(f model.Finding) model.Finding {
	return newPackFindingRegression(policy.RuleGateAgentSecRegression, "agent-security", f)
}

func newPackExemptionRegression(gateRule model.RuleID, keyPrefix, label, remediation string, f model.Finding) model.Finding {
	return model.Finding{
		Fingerprint:       policy.Fingerprint(gateRule, f.File, keyPrefix+string(f.Fingerprint)),
		SourceFingerprint: f.Fingerprint,
		RuleID:            gateRule,
		File:              f.File,
		Line:              f.Line,
		Message:           fmt.Sprintf("New inline %s exemption added without base approval (%s): %s", label, f.RuleID, f.Message),
		Remediation:       remediation,
		Severity:          model.SeverityError,
		Posture:           model.PostureNonCompliant,
	}
}

func newHardeningExemptionRegression(f model.Finding) model.Finding {
	return newPackExemptionRegression(
		policy.RuleGateHardeningRegression,
		"hardening-new-exemption:",
		"hardening",
		"Remove the inline `# latis-exempt:` / `# pqc-exempt:` comment and remediate the hardening control (or remove the inline comment and commit a time-bounded waiver in `.latis/feedback.json` on the base branch).",
		f,
	)
}

func newAgentSecExemptionRegression(f model.Finding) model.Finding {
	return newPackExemptionRegression(
		policy.RuleGateAgentSecRegression,
		"agent-sec-new-exemption:",
		"agent-security",
		"Remove the inline `latis-exempt:` marker and remediate the agent-security configuration (or commit a time-bounded waiver in `.latis/feedback.json` on the base branch).",
		f,
	)
}

func newPQCExemptionRegression(rel string, f model.Finding) model.Finding {
	reg := newPackExemptionRegression(
		policy.RuleGateNewClassical,
		"pqc-new-exemption:",
		"PQC",
		"Remove the inline `# latis-exempt:` / `# pqc-exempt:` comment and remediate the classical cryptography finding (or remove the inline comment and commit a time-bounded waiver in `.latis/feedback.json` on the base branch).",
		f,
	)
	reg.File = rel
	reg.Fingerprint = policy.Fingerprint(policy.RuleGateNewClassical, rel, "pqc-new-exemption:"+string(f.Fingerprint))
	return reg
}

func newAgentPolicyRegression(key, msg, remediation string) model.Finding {
	return model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleGateAgentSecRegression, agentpolicy.DefaultRelPath, key),
		RuleID:      policy.RuleGateAgentSecRegression,
		File:        agentpolicy.DefaultRelPath,
		Line:        1,
		Message:     msg,
		Remediation: remediation,
		Severity:    model.SeverityError,
		Posture:     model.PostureNonCompliant,
	}
}

func evaluateAgentPolicyDiff(baseTree, headTree *gitutil.SSHTree) (*model.AgentPolicyDiffSummary, []model.Finding) {
	const rel = agentpolicy.DefaultRelPath
	baseBytes, baseExists, baseIsSymlink := readTreeFileOrSymlink(baseTree, rel)
	headBytes, headExists, headIsSymlink := readTreeFileOrSymlink(headTree, rel)

	if !baseExists && !baseIsSymlink && !headExists && !headIsSymlink {
		return nil, nil
	}

	if headIsSymlink {
		summary := &model.AgentPolicyDiffSummary{
			Outcome:    model.OutcomeFailed,
			ReasonCode: model.ReasonIncompleteInputs,
			Summary:    fmt.Sprintf("%s in head is a symlink and cannot be verified", rel),
		}
		return summary, []model.Finding{newAgentPolicyRegression(
			"agent-policy-head-symlink",
			summary.Summary,
			"Store .latis/agent-policy.json as a regular JSON file, not a symlink.",
		)}
	}

	if (baseExists || baseIsSymlink) && !headExists {
		baseDigest := ""
		if baseExists {
			if basePol, err := agentpolicy.ParseStrict(baseBytes); err == nil {
				baseDigest = basePol.CanonicalDigest()
			}
		}
		summary := &model.AgentPolicyDiffSummary{
			Outcome:    model.OutcomeFailed,
			ReasonCode: model.ReasonSpecWeakened,
			Summary:    fmt.Sprintf("%s was deleted in head", rel),
			BaseDigest: baseDigest,
		}
		return summary, []model.Finding{newAgentPolicyRegression(
			"agent-policy-deleted",
			fmt.Sprintf("Agent execution policy %s was deleted in head", rel),
			"Restore .latis/agent-policy.json and preserve or narrow its execution boundary instead of removing it.",
		)}
	}

	headPol, headErr := agentpolicy.ParseStrict(headBytes)
	if !baseExists && !baseIsSymlink {
		if headErr != nil {
			outcome, reason := model.OutcomeFailed, model.ReasonIncompleteInputs
			if errors.Is(headErr, agentpolicy.ErrUnsupportedGlob) {
				outcome, reason = model.OutcomeUnknown, model.ReasonUnsupportedSemantics
			}
			summary := &model.AgentPolicyDiffSummary{
				Outcome:    outcome,
				ReasonCode: reason,
				Summary:    fmt.Sprintf("new %s fails strict validation: %v", rel, headErr),
			}
			return summary, []model.Finding{newAgentPolicyRegression(
				"agent-policy-head-invalid",
				summary.Summary,
				"Fix .latis/agent-policy.json to conform to latis-agent-policy/v1 strict schema and supported glob syntax.",
			)}
		}
		return &model.AgentPolicyDiffSummary{
			Outcome:    model.OutcomePassed,
			Summary:    fmt.Sprintf("new %s satisfies strict policy validation", rel),
			HeadDigest: headPol.CanonicalDigest(),
		}, nil
	}

	var (
		basePol agentpolicy.Policy
		baseErr error
	)
	if baseIsSymlink {
		baseErr = fmt.Errorf("base %s is a symlink", rel)
	} else {
		basePol, baseErr = agentpolicy.ParseStrict(baseBytes)
	}

	if headErr != nil {
		outcome, reason := model.OutcomeFailed, model.ReasonIncompleteInputs
		if errors.Is(headErr, agentpolicy.ErrUnsupportedGlob) {
			outcome, reason = model.OutcomeUnknown, model.ReasonUnsupportedSemantics
		}
		baseDigest := ""
		if baseErr == nil {
			baseDigest = basePol.CanonicalDigest()
		}
		summary := &model.AgentPolicyDiffSummary{
			Outcome:    outcome,
			ReasonCode: reason,
			Summary:    fmt.Sprintf("head %s fails strict validation: %v", rel, headErr),
			BaseDigest: baseDigest,
		}
		return summary, []model.Finding{newAgentPolicyRegression(
			"agent-policy-head-invalid",
			summary.Summary,
			"Fix .latis/agent-policy.json to satisfy latis-agent-policy/v1 strict schema and supported glob syntax.",
		)}
	}

	if baseErr != nil {
		reason := model.ReasonIncompleteInputs
		if errors.Is(baseErr, agentpolicy.ErrUnsupportedGlob) {
			reason = model.ReasonUnsupportedSemantics
		}
		summary := &model.AgentPolicyDiffSummary{
			Outcome:    model.OutcomeUnknown,
			ReasonCode: reason,
			Summary:    fmt.Sprintf("base %s fails strict validation; non-expansion cannot be proven: %v", rel, baseErr),
			HeadDigest: headPol.CanonicalDigest(),
		}
		return summary, []model.Finding{newAgentPolicyRegression(
			"agent-policy-base-invalid",
			summary.Summary,
			"Repair the base branch .latis/agent-policy.json before evaluating non-expansion diffs.",
		)}
	}

	diffRes := agentpolicy.ComparePolicies(basePol, headPol)
	summary := &diffRes
	switch diffRes.Outcome {
	case model.OutcomeProven:
		return summary, nil
	case model.OutcomeDisproven:
		detail := diffRes.Summary
		if diffRes.Counterexample != nil && strings.TrimSpace(diffRes.Counterexample.Summary) != "" {
			detail = diffRes.Counterexample.Summary
		}
		return summary, []model.Finding{newAgentPolicyRegression(
			"agent-policy-expanded",
			fmt.Sprintf("Agent execution policy %s expanded permitted actions: %s", rel, detail),
			diffRes.Fix,
		)}
	default:
		return summary, []model.Finding{newAgentPolicyRegression(
			"agent-policy-unknown",
			fmt.Sprintf("Agent execution policy %s non-expansion verification returned %s (%s): %s", rel, diffRes.Outcome, diffRes.ReasonCode, diffRes.Summary),
			diffRes.Fix,
		)}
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
		Posture:     model.PostureNonCompliant,
	}
}

type tfModulePosture struct {
	waf               bool
	access            bool
	apiSchema         bool
	wafFiles          []string
	accessFiles       []string
	apiSchemaFiles    []string
	wafControls       map[string]string
	accessControls    map[string]string
	apiSchemaControls map[string]string
}

func evaluateTerraformModulePosture(files map[string][]byte, tfPol policy.Policy, resNoLedger *model.ScanResult) tfModulePosture {
	mod := tfModulePosture{
		wafControls:       map[string]string{},
		accessControls:    map[string]string{},
		apiSchemaControls: map[string]string{},
	}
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

	postures := scanner.ScanModuleFiles(files, tfPol)

	for _, p := range paths {
		if scanner.IsIgnoredPath(p) || (!tfPol.FlagTestFiles && scanner.IsTestPath(p)) {
			continue
		}
		fp := postures[p]
		hasWAF := fp.Hardening.HasWAFOrRateLimit
		for _, k := range fp.Hardening.WAFControls {
			if _, exists := mod.wafControls[k]; !exists {
				mod.wafControls[k] = p
			}
		}
		// Record cross-file protected WAF targets (where a standalone ScanFileBytes WAF finding
		// disappeared under cross-file EvaluateFiles with nil ledger, non-exempted, non-test).
		for _, f := range fp.Findings {
			if f.RuleID == policy.RuleHardeningWAF && !f.Exempted && (!f.IsTest || tfPol.FlagTestFiles) && !activeNoLedger[f.Fingerprint] {
				hasWAF = true
				crossKey := tfCrossFileWAFControlKey(f)
				if _, exists := mod.wafControls[crossKey]; !exists {
					mod.wafControls[crossKey] = p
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
		for _, k := range fp.Hardening.AuthControls {
			if _, exists := mod.accessControls[k]; !exists {
				mod.accessControls[k] = p
			}
		}
		if fp.Hardening.HasStrictAPISchema {
			mod.apiSchema = true
			mod.apiSchemaFiles = append(mod.apiSchemaFiles, p)
		}
		for _, k := range fp.Hardening.APISchemaControls {
			if _, exists := mod.apiSchemaControls[k]; !exists {
				mod.apiSchemaControls[k] = p
			}
		}
	}
	return mod
}

func tfCrossFileWAFControlKey(f model.Finding) string {
	for _, prefix := range []string{
		"External AWS ALB ",
		"AWS API Gateway stage ",
	} {
		if strings.HasPrefix(f.Message, prefix) {
			rest := strings.TrimPrefix(f.Message, prefix)
			if target, _, ok := strings.Cut(rest, " "); ok && strings.Contains(target, ".") {
				return "tf-waf:" + target
			}
		}
	}
	return "tf-crossfile-waf:" + string(f.Fingerprint)
}

func collectTerraformExemptedHardeningFindings(repoRoot string, files map[string][]byte, tfPol policy.Policy, resNoLedger *model.ScanResult, now time.Time) []model.Finding {
	if len(files) == 0 || resNoLedger == nil || resNoLedger.ExemptedCount == 0 {
		return nil
	}
	unexemptedFiles := make(map[string][]byte, len(files))
	for p, data := range files {
		neutralized, _ := scanner.NeutralizeExemptionMarkers(data)
		unexemptedFiles[p] = neutralized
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
// refactors, cross-module renames, inline exemptions, and per-control posture removals are exact.
func evaluateTerraformHardeningDelta(
	repoRoot string,
	changed []string,
	renamedTo map[string]string,
	renamedFrom map[string]string,
	pol policy.Policy,
	hardeningLedger *policy.FeedbackLedger,
	now time.Time,
	baseTree, headTree *gitutil.SSHTree,
) ([]model.Finding, []string, error) {
	changedSet := make(map[string]bool, len(changed))
	dirSet := map[string]bool{}
	for _, c := range changed {
		norm := strings.TrimPrefix(filepath.ToSlash(c), "./")
		changedSet[norm] = true
		if isTerraformHardeningPath(norm) && !scanner.IsIgnoredPath(norm) {
			dirSet[path.Dir(norm)] = true
		}
	}
	if len(dirSet) == 0 {
		return nil, nil, nil
	}

	basePaths, err := baseTree.ListPaths()
	if err != nil {
		return nil, nil, fmt.Errorf("list base git tree for terraform hardening delta: %w", err)
	}
	headPaths, err := headTree.ListPaths()
	if err != nil {
		return nil, nil, fmt.Errorf("list head git tree for terraform hardening delta: %w", err)
	}

	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	tfPol := pol
	tfPol.Pack = model.PackHardening
	tfPol.ExtraPacks = nil

	var regs []model.Finding
	var tfSizeSkipped []string
	for _, dir := range dirs {
		baseFiles, baseSkipped, bErr := collectTerraformDirFiles(dir, basePaths, baseTree, tfPol.FlagTestFiles)
		if bErr != nil {
			return nil, nil, bErr
		}
		headFiles, headSkipped, hErr := collectTerraformDirFiles(dir, headPaths, headTree, tfPol.FlagTestFiles)
		if hErr != nil {
			return nil, nil, hErr
		}
		tfSizeSkipped = append(tfSizeSkipped, baseSkipped...)
		tfSizeSkipped = append(tfSizeSkipped, headSkipped...)

		// Remap intra-directory renamed base files to their new path so pure `git mv` within
		// a module aligns fingerprints and cross-file keys 1:1 with head.
		// Never remap across the test/non-test boundary when !tfPol.FlagTestFiles.
		remapIntraDir := func(oldP string) (string, bool) {
			newP, ok := renamedTo[oldP]
			if !ok || !isTerraformHardeningPath(newP) || path.Dir(newP) != dir || scanner.IsIgnoredPath(newP) {
				return "", false
			}
			if _, existsInBase := baseFiles[newP]; existsInBase {
				return "", false
			}
			if !tfPol.FlagTestFiles && scanner.IsTestPath(oldP) != scanner.IsTestPath(newP) {
				return "", false
			}
			return newP, true
		}
		baseFilesForDelta := baseFiles
		hasIntraDirRename := false
		for oldP := range baseFiles {
			if _, ok := remapIntraDir(oldP); ok {
				hasIntraDirRename = true
				break
			}
		}
		if hasIntraDirRename {
			baseFilesForDelta = make(map[string][]byte, len(baseFiles))
			for p, data := range baseFiles {
				if newP, ok := remapIntraDir(p); ok {
					baseFilesForDelta[newP] = data
					continue
				}
				baseFilesForDelta[p] = data
			}
		}

		baseRes := scanner.EvaluateFiles(repoRoot, baseFilesForDelta, tfPol, nil, now)
		headRes := scanner.EvaluateFiles(repoRoot, headFiles, tfPol, nil, now)

		baseFPs := make(map[model.Fingerprint]bool, len(baseRes.ActiveFindings))
		for _, f := range baseRes.ActiveFindings {
			baseFPs[f.Fingerprint] = true
		}

		baseExempted := collectTerraformExemptedHardeningFindings(repoRoot, baseFilesForDelta, tfPol, baseRes, now)
		baseExemptedFPs := make(map[model.Fingerprint]bool, len(baseExempted))
		for _, f := range baseExempted {
			baseExemptedFPs[f.Fingerprint] = true
		}

		// For cross-directory pure renames into dir (oldPath in another module -> newPath in dir),
		// align ONLY exact pre-existing findings that were ALREADY active/exempted on oldPath in
		// its base module so newly exposed resources (e.g. an ALB previously protected by a sibling
		// WAF association in oldPath's module) cannot be smuggled into baseFPs.
		type tfFindingIdentity struct {
			ruleID  model.RuleID
			line    int
			message string
		}
		headPathsSorted := make([]string, 0, len(headFiles))
		for p := range headFiles {
			headPathsSorted = append(headPathsSorted, p)
		}
		sort.Strings(headPathsSorted)
		for _, newP := range headPathsSorted {
			if _, existsInBase := baseFilesForDelta[newP]; existsInBase {
				continue
			}
			oldP, isRenamed := renamedFrom[newP]
			if !isRenamed || !isTerraformHardeningPath(oldP) || path.Dir(oldP) == dir {
				continue
			}
			oldDirFiles, _, oldErr := collectTerraformDirFiles(path.Dir(oldP), basePaths, baseTree, tfPol.FlagTestFiles)
			if oldErr != nil || len(oldDirFiles) == 0 {
				continue
			}
			if _, okOld := oldDirFiles[oldP]; !okOld {
				continue
			}
			oldDirRes := scanner.EvaluateFiles(repoRoot, oldDirFiles, tfPol, nil, now)
			activeOld := map[tfFindingIdentity]bool{}
			for _, f := range oldDirRes.ActiveFindings {
				if f.File == oldP {
					activeOld[tfFindingIdentity{ruleID: f.RuleID, line: f.Line, message: f.Message}] = true
				}
			}
			exemptOld := map[tfFindingIdentity]bool{}
			for _, f := range collectTerraformExemptedHardeningFindings(repoRoot, oldDirFiles, tfPol, oldDirRes, now) {
				if f.File == oldP {
					exemptOld[tfFindingIdentity{ruleID: f.RuleID, line: f.Line, message: f.Message}] = true
				}
			}
			if len(activeOld) == 0 && len(exemptOld) == 0 {
				continue
			}
			remappedOldDir := remapTerraformModuleFiles(oldDirFiles, oldP, newP)
			var mappedAssets []model.Asset
			mappedFP, _ := scanner.ScanFileBytesInModule(newP, remappedOldDir, tfPol, &mappedAssets)
			for _, f := range mappedFP.Findings {
				if f.IsTest && !tfPol.FlagTestFiles {
					continue
				}
				id := tfFindingIdentity{ruleID: f.RuleID, line: f.Line, message: f.Message}
				if f.Exempted {
					if exemptOld[id] {
						baseExemptedFPs[f.Fingerprint] = true
					}
					continue
				}
				if activeOld[id] {
					baseFPs[f.Fingerprint] = true
				}
			}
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

		headExempted := collectTerraformExemptedHardeningFindings(repoRoot, headFiles, tfPol, headRes, now)
		for _, f := range headExempted {
			if f.Severity == model.SeverityNote || !isHardeningRule(f.RuleID) {
				continue
			}
			if !baseExemptedFPs[f.Fingerprint] {
				regs = append(regs, newHardeningExemptionRegression(f))
			}
		}

		baseMod := evaluateTerraformModulePosture(baseFilesForDelta, tfPol, baseRes)
		headMod := evaluateTerraformModulePosture(headFiles, tfPol, headRes)

		if !hasNewWAF {
			if len(baseMod.wafControls) > 0 {
				for _, k := range sortedMissingControlMapKeys(baseMod.wafControls, headMod.wafControls) {
					target := baseMod.wafControls[k]
					if target == "" {
						target = pickTerraformPillarFile(dir, baseMod.wafFiles, changedSet)
					}
					regs = append(regs, newHardeningPostureRemovalFinding(
						target, "hardening-waf-removed:"+k, 1,
						fmt.Sprintf("WAF or rate-limiting hardening control %q removed in %s", k, target),
						"Preserve WAF attachment or explicit request rate-limiting controls on internet-facing listeners and gateways.",
					))
				}
			} else if baseMod.waf && !headMod.waf {
				target := pickTerraformPillarFile(dir, baseMod.wafFiles, changedSet)
				regs = append(regs, newHardeningPostureRemovalFinding(
					target, "hardening-waf-removed", 1,
					fmt.Sprintf("WAF or rate-limiting hardening control removed in %s", target),
					"Preserve WAF attachment or explicit request rate-limiting controls on internet-facing listeners and gateways.",
				))
			}
		}
		if !hasNewAccess {
			if len(baseMod.accessControls) > 0 {
				for _, k := range sortedMissingControlMapKeys(baseMod.accessControls, headMod.accessControls) {
					target := baseMod.accessControls[k]
					if target == "" {
						target = pickTerraformPillarFile(dir, baseMod.accessFiles, changedSet)
					}
					regs = append(regs, newHardeningPostureRemovalFinding(
						target, "hardening-access-removed:"+k, 1,
						fmt.Sprintf("Strict access control, mTLS, or restricted ingress hardening %q removed in %s", k, target),
						"Preserve strict mTLS/identity authentication, least-privilege IAM policies, and restricted ingress CIDRs.",
					))
				}
			} else if baseMod.access && !headMod.access {
				target := pickTerraformPillarFile(dir, baseMod.accessFiles, changedSet)
				regs = append(regs, newHardeningPostureRemovalFinding(
					target, "hardening-access-removed", 1,
					fmt.Sprintf("Strict access control, mTLS, or restricted ingress hardening removed in %s", target),
					"Preserve strict mTLS/identity authentication, least-privilege IAM policies, and restricted ingress CIDRs.",
				))
			}
		}
		if !hasNewAPI {
			if len(baseMod.apiSchemaControls) > 0 {
				for _, k := range sortedMissingControlMapKeys(baseMod.apiSchemaControls, headMod.apiSchemaControls) {
					target := baseMod.apiSchemaControls[k]
					if target == "" {
						target = pickTerraformPillarFile(dir, baseMod.apiSchemaFiles, changedSet)
					}
					regs = append(regs, newHardeningPostureRemovalFinding(
						target, "hardening-api-schema-removed:"+k, 1,
						fmt.Sprintf("Strict API schema, authentication, or HTTPS transport hardening %q removed in %s", k, target),
						"Preserve explicit API security schemes, strict request body schemas (with additionalProperties: false), and HTTPS server URLs.",
					))
				}
			} else if baseMod.apiSchema && !headMod.apiSchema {
				target := pickTerraformPillarFile(dir, baseMod.apiSchemaFiles, changedSet)
				regs = append(regs, newHardeningPostureRemovalFinding(
					target, "hardening-api-schema-removed", 1,
					fmt.Sprintf("Strict API schema, authentication, or HTTPS transport hardening removed in %s", target),
					"Preserve explicit API security schemes, strict request body schemas (with additionalProperties: false), and HTTPS server URLs.",
				))
			}
		}
	}
	return regs, tfSizeSkipped, nil
}

func remapTerraformModuleFiles(oldDirFiles map[string][]byte, oldP, newP string) map[string][]byte {
	targetDir := path.Dir(newP)
	out := make(map[string][]byte, len(oldDirFiles))
	out[newP] = oldDirFiles[oldP]
	sibPaths := make([]string, 0, len(oldDirFiles))
	for p := range oldDirFiles {
		if p != oldP {
			sibPaths = append(sibPaths, p)
		}
	}
	sort.Strings(sibPaths)
	synthIdx := 0
	for _, sibP := range sibPaths {
		cand := path.Join(targetDir, path.Base(sibP))
		for {
			if _, exists := out[cand]; !exists {
				break
			}
			cand = path.Join(targetDir, fmt.Sprintf("__latis_base_sib_%d.tf", synthIdx))
			synthIdx++
		}
		out[cand] = oldDirFiles[sibP]
	}
	return out
}

func collectTerraformDirFiles(dir string, paths []string, tree *gitutil.SSHTree, flagTestFiles bool) (map[string][]byte, []string, error) {
	out := map[string][]byte{}
	var skipped []string
	for _, p := range paths {
		if !isTerraformHardeningPath(p) || path.Dir(p) != dir || scanner.IsIgnoredPath(p) {
			continue
		}
		data, isSymlink, _, err := tree.ReadEntry(p)
		if err != nil {
			return nil, nil, fmt.Errorf("read terraform file %s from git tree: %w", p, err)
		}
		if isSymlink {
			continue
		}
		if len(data) > scanner.MaxFileBytes {
			if flagTestFiles || !scanner.IsTestPath(p) {
				skipped = append(skipped, p)
			}
			continue
		}
		out[p] = data
	}
	return out, skipped, nil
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
		if f.RuleID != policy.RuleGateHardeningRegression && f.RuleID != policy.RuleGateAgentSecRegression {
			out = append(out, f)
			continue
		}
		k := regressionKey{ruleID: f.RuleID, file: f.File, fp: f.Fingerprint}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

func firstRuleFindingLine(findings []model.Finding, rule model.RuleID) int {
	for _, f := range findings {
		if f.RuleID == rule && f.Line > 0 {
			return f.Line
		}
	}
	return 1
}

func sshDowngradeSourceFingerprint(rel string, findings []model.Finding, flagTestFiles bool) model.Fingerprint {
	var fallback, exemptFallback model.Fingerprint
	for _, f := range findings {
		if f.RuleID != policy.RuleSSHKEX || f.Subkind == model.SubkindSSHWarnWeakCrypto {
			continue
		}
		if f.IsTest && !flagTestFiles {
			continue
		}
		if f.Exempted {
			if exemptFallback == "" {
				exemptFallback = f.Fingerprint
			}
			continue
		}
		if f.File == rel {
			return f.Fingerprint
		}
		if fallback == "" {
			fallback = f.Fingerprint
		}
	}
	if fallback != "" {
		return fallback
	}
	return exemptFallback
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
func discoverAffectedWorkflowsForActionsLock(changed []string, baseTree, headTree *gitutil.SSHTree) []string {
	lockChanged := false
	seen := make(map[string]bool, len(changed))
	for _, c := range changed {
		norm := strings.TrimPrefix(filepath.ToSlash(c), "./")
		seen[norm] = true
		if scanner.IsActionsLockPath(norm) {
			lockChanged = true
		}
	}
	if !lockChanged {
		return nil
	}
	var out []string
	for _, tree := range []*gitutil.SSHTree{baseTree, headTree} {
		if tree == nil {
			continue
		}
		paths, err := tree.ListPaths()
		if err != nil {
			continue
		}
		for _, p := range paths {
			lower := strings.ToLower(p)
			if !seen[p] && path.Dir(lower) == ".github/workflows" && (strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")) {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Strings(out)
	return out
}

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

func evaluateCrossFileDelta(changed []string, pol policy.Policy, baseTree, headTree *gitutil.SSHTree) []model.Finding {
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

	scanTree := func(files []string, tree *gitutil.SSHTree) []model.FilePosture {
		var postures []model.FilePosture
		var dummyAssets []model.Asset
		for _, f := range files {
			if scanner.IsIgnoredPathForPack(f, pol.EffectivePack()) || !scanner.ShouldScanPath(f) {
				continue
			}
			b, ok := readRegularTreeFile(tree, f)
			if !ok || len(b) > scanner.MaxFileBytes {
				continue
			}
			p, _ := scanner.ScanFileBytesWithTree(f, b, pol, &dummyAssets, tree)
			postures = append(postures, p)
		}
		return postures
	}

	basePostures := scanTree(baseTreeFiles, baseTree)
	headPostures := scanTree(headTreeFiles, headTree)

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

func mapUnchangedHeadToBaseLines(baseBytes, headBytes []byte) map[int]int {
	splitNorm := func(b []byte) []string {
		s := strings.ReplaceAll(string(b), "\r\n", "\n")
		return strings.Split(s, "\n")
	}
	baseLines := splitNorm(baseBytes)
	headLines := splitNorm(headBytes)
	mapping := make(map[int]int, min(len(baseLines), len(headLines)))
	var hashIdx *lineHashIndex
	budget := maxLongestBlockProbeOps
	mapUnchangedRange(baseLines, headLines, 0, len(baseLines), 0, len(headLines), mapping, &hashIdx, &budget)
	return mapping
}

// mapUnchangedRange aligns unchanged lines in baseLines[bStart:bEnd] and
// headLines[hStart:hEnd] using prefix/suffix trimming, Patience unique-line LIS
// anchors, a bounded Myers shortest-edit-script diff, and bounded recursive
// longest-contiguous-block matching so large files with modified headers/footers
// and high edit counts still attribute duplicate findings to the new line.
func mapUnchangedRange(baseLines, headLines []string, bStart, bEnd, hStart, hEnd int, mapping map[int]int, hashIdx **lineHashIndex, budget *int) {
	for bStart < bEnd && hStart < hEnd && baseLines[bStart] == headLines[hStart] {
		mapping[hStart+1] = bStart + 1
		bStart++
		hStart++
	}
	for bEnd > bStart && hEnd > hStart && baseLines[bEnd-1] == headLines[hEnd-1] {
		mapping[hEnd] = bEnd
		bEnd--
		hEnd--
	}
	if bStart >= bEnd || hStart >= hEnd {
		return
	}

	if anchors := findPatienceAnchors(baseLines, headLines, bStart, bEnd, hStart, hEnd); len(anchors) > 0 {
		prevB, prevH := bStart, hStart
		for _, a := range anchors {
			mapUnchangedRange(baseLines, headLines, prevB, a.baseIdx, prevH, a.headIdx, mapping, hashIdx, budget)
			mapping[a.headIdx+1] = a.baseIdx + 1
			prevB = a.baseIdx + 1
			prevH = a.headIdx + 1
		}
		mapUnchangedRange(baseLines, headLines, prevB, bEnd, prevH, hEnd, mapping, hashIdx, budget)
		return
	}

	if mapUnchangedMyers(baseLines[bStart:bEnd], headLines[hStart:hEnd], bStart, hStart, mapping) {
		return
	}

	if *budget <= 0 {
		return
	}
	if *hashIdx == nil {
		*hashIdx = newLineHashIndex(baseLines, headLines)
	}
	bi, hj, blockLen := (*hashIdx).findLongestMatchingBlock(bStart, bEnd, hStart, hEnd, budget)
	if blockLen < 2 {
		return
	}
	for k := 0; k < blockLen; k++ {
		mapping[hj+k+1] = bi + k + 1
	}
	mapUnchangedRange(baseLines, headLines, bStart, bi, hStart, hj, mapping, hashIdx, budget)
	mapUnchangedRange(baseLines, headLines, bi+blockLen, bEnd, hj+blockLen, hEnd, mapping, hashIdx, budget)
}

const (
	maxLongestBlockProbeOps        = 4_000_000
	rollingLineHashBase1    uint64 = 0x9e3779b185ebca87
	rollingLineHashBase2    uint64 = 0xc2b2ae3d27d4eb4f
)

type lineHashPair struct {
	h1 uint64
	h2 uint64
}

type lineHashIndex struct {
	bIDs []uint64
	hIDs []uint64
	bH1  []uint64
	bH2  []uint64
	hH1  []uint64
	hH2  []uint64
	pow1 []uint64
	pow2 []uint64
}

func newLineHashIndex(baseLines, headLines []string) *lineHashIndex {
	intern := make(map[string]uint64, len(baseLines))
	nextID := uint64(1)
	idOf := func(s string) uint64 {
		if id, ok := intern[s]; ok {
			return id
		}
		id := nextID
		nextID++
		intern[s] = id
		return id
	}
	mix2 := func(id uint64) uint64 {
		return (id * 0xbf58476d1ce4e5b9) ^ (id >> 31) ^ 0x94d049bb133111eb
	}

	bIDs := make([]uint64, len(baseLines))
	bH1 := make([]uint64, len(baseLines)+1)
	bH2 := make([]uint64, len(baseLines)+1)
	for i, line := range baseLines {
		id := idOf(line)
		bIDs[i] = id
		bH1[i+1] = bH1[i]*rollingLineHashBase1 + id
		bH2[i+1] = bH2[i]*rollingLineHashBase2 + mix2(id)
	}

	hIDs := make([]uint64, len(headLines))
	hH1 := make([]uint64, len(headLines)+1)
	hH2 := make([]uint64, len(headLines)+1)
	for i, line := range headLines {
		id := idOf(line)
		hIDs[i] = id
		hH1[i+1] = hH1[i]*rollingLineHashBase1 + id
		hH2[i+1] = hH2[i]*rollingLineHashBase2 + mix2(id)
	}

	maxPow := min(len(baseLines), len(headLines))
	pow1 := make([]uint64, maxPow+1)
	pow2 := make([]uint64, maxPow+1)
	pow1[0] = 1
	pow2[0] = 1
	for i := 1; i <= maxPow; i++ {
		pow1[i] = pow1[i-1] * rollingLineHashBase1
		pow2[i] = pow2[i-1] * rollingLineHashBase2
	}

	return &lineHashIndex{
		bIDs: bIDs,
		hIDs: hIDs,
		bH1:  bH1,
		bH2:  bH2,
		hH1:  hH1,
		hH2:  hH2,
		pow1: pow1,
		pow2: pow2,
	}
}

func (idx *lineHashIndex) baseHash(start, length int) lineHashPair {
	return lineHashPair{
		h1: idx.bH1[start+length] - idx.bH1[start]*idx.pow1[length],
		h2: idx.bH2[start+length] - idx.bH2[start]*idx.pow2[length],
	}
}

func (idx *lineHashIndex) headHash(start, length int) lineHashPair {
	return lineHashPair{
		h1: idx.hH1[start+length] - idx.hH1[start]*idx.pow1[length],
		h2: idx.hH2[start+length] - idx.hH2[start]*idx.pow2[length],
	}
}

// findLongestMatchingBlock locates the longest contiguous identical line slice
// shared between baseLines[bStart:bEnd] and headLines[hStart:hEnd] using binary
// search over rolling 128-bit hashes with exact line-ID slice verification.
func (idx *lineHashIndex) findLongestMatchingBlock(bStart, bEnd, hStart, hEnd int, budget *int) (int, int, int) {
	maxL := min(bEnd-bStart, hEnd-hStart)
	if maxL < 2 || *budget <= 0 {
		return 0, 0, 0
	}

	hasMatch := func(length int) (int, int, bool, bool) {
		bCount := bEnd - bStart - length + 1
		hCount := hEnd - hStart - length + 1
		if bCount <= 0 || hCount <= 0 {
			return 0, 0, false, false
		}
		if bCount <= hCount {
			if *budget < bCount {
				*budget = 0
				return 0, 0, false, true
			}
			*budget -= bCount
			seen := make(map[lineHashPair]int, bCount)
			for bi := bStart; bi <= bEnd-length; bi++ {
				hp := idx.baseHash(bi, length)
				if _, ok := seen[hp]; !ok {
					seen[hp] = bi
				}
			}
			for hj := hStart; hj <= hEnd-length; hj++ {
				if *budget <= 0 {
					return 0, 0, false, true
				}
				*budget--
				if bi, ok := seen[idx.headHash(hj, length)]; ok && slices.Equal(idx.bIDs[bi:bi+length], idx.hIDs[hj:hj+length]) {
					return bi, hj, true, false
				}
			}
			return 0, 0, false, false
		}

		if *budget < hCount {
			*budget = 0
			return 0, 0, false, true
		}
		*budget -= hCount
		seen := make(map[lineHashPair]int, hCount)
		for hj := hStart; hj <= hEnd-length; hj++ {
			hp := idx.headHash(hj, length)
			if _, ok := seen[hp]; !ok {
				seen[hp] = hj
			}
		}
		for bi := bStart; bi <= bEnd-length; bi++ {
			if *budget <= 0 {
				return 0, 0, false, true
			}
			*budget--
			if hj, ok := seen[idx.baseHash(bi, length)]; ok && slices.Equal(idx.bIDs[bi:bi+length], idx.hIDs[hj:hj+length]) {
				return bi, hj, true, false
			}
		}
		return 0, 0, false, false
	}

	lo, hi := 2, maxL
	bestB, bestH, bestL := 0, 0, 0
	for lo <= hi {
		mid := lo + (hi-lo)/2
		bi, hj, ok, exhausted := hasMatch(mid)
		if exhausted {
			break
		}
		if ok {
			bestB, bestH, bestL = bi, hj, mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return bestB, bestH, bestL
}

type lineAnchor struct {
	baseIdx int
	headIdx int
}

func findPatienceAnchors(baseLines, headLines []string, bStart, bEnd, hStart, hEnd int) []lineAnchor {
	type occ struct {
		idx   int
		count int
	}
	bOcc := make(map[string]occ, bEnd-bStart)
	for i := bStart; i < bEnd; i++ {
		o := bOcc[baseLines[i]]
		o.idx = i
		o.count++
		bOcc[baseLines[i]] = o
	}
	hOcc := make(map[string]occ, hEnd-hStart)
	for j := hStart; j < hEnd; j++ {
		o := hOcc[headLines[j]]
		o.idx = j
		o.count++
		hOcc[headLines[j]] = o
	}
	var pairs []lineAnchor
	for j := hStart; j < hEnd; j++ {
		line := headLines[j]
		if hOcc[line].count != 1 {
			continue
		}
		if bo, ok := bOcc[line]; ok && bo.count == 1 {
			pairs = append(pairs, lineAnchor{baseIdx: bo.idx, headIdx: j})
		}
	}
	if len(pairs) <= 1 {
		return pairs
	}

	// Longest Increasing Subsequence over baseIdx in O(k log k).
	tails := make([]int, 0, len(pairs))
	prev := make([]int, len(pairs))
	for i, p := range pairs {
		lo, hi := 0, len(tails)
		for lo < hi {
			mid := (lo + hi) / 2
			if pairs[tails[mid]].baseIdx < p.baseIdx {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		if lo > 0 {
			prev[i] = tails[lo-1]
		} else {
			prev[i] = -1
		}
		if lo == len(tails) {
			tails = append(tails, i)
		} else {
			tails[lo] = i
		}
	}
	lisLen := len(tails)
	out := make([]lineAnchor, lisLen)
	for k, idx := lisLen-1, tails[lisLen-1]; idx >= 0; k, idx = k-1, prev[idx] {
		out[k] = pairs[idx]
	}
	return out
}

// mapUnchangedMyers computes the exact shortest-edit-script unchanged line mapping
// up to maxMyersEditDistance edits, keeping memory bounded even on large files.
func mapUnchangedMyers(baseLines, headLines []string, bOffset, hOffset int, mapping map[int]int) bool {
	const maxMyersEditDistance = 1024
	n, m := len(baseLines), len(headLines)
	if n-m > maxMyersEditDistance || m-n > maxMyersEditDistance {
		return false
	}
	maxD := min(n+m, maxMyersEditDistance)
	offset := maxD
	v := make([]int, 2*maxD+1)
	trace := make([][]int, 0, min(maxD+1, 64))

	foundD := -1
	for d := 0; d <= maxD; d++ {
		snap := make([]int, 2*d+1)
		copy(snap, v[offset-d:offset+d+1])
		trace = append(trace, snap)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[offset+k-1] < v[offset+k+1]) {
				x = v[offset+k+1]
			} else {
				x = v[offset+k-1] + 1
			}
			y := x - k
			for x < n && y < m && baseLines[x] == headLines[y] {
				x++
				y++
			}
			v[offset+k] = x
			if x >= n && y >= m {
				foundD = d
				break
			}
		}
		if foundD >= 0 {
			break
		}
	}
	if foundD < 0 {
		return false
	}

	x, y := n, m
	for d := foundD; d > 0; d-- {
		snap := trace[d]
		k := x - y
		var prevK int
		if k == -d || (k != d && snap[d+k-1] < snap[d+k+1]) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevX := snap[d+prevK]
		prevY := prevX - prevK
		for x > prevX && y > prevY {
			mapping[hOffset+y] = bOffset + x
			x--
			y--
		}
		x, y = prevX, prevY
	}
	for x > 0 && y > 0 {
		mapping[hOffset+y] = bOffset + x
		x--
		y--
	}
	return true
}

func splitRange(r string) (string, string, bool, error) {
	if strings.Contains(r, "...") {
		parts := strings.SplitN(r, "...", 2)
		return parts[0], parts[1], true, nil
	}
	if strings.Contains(r, "..") {
		parts := strings.SplitN(r, "..", 2)
		return parts[0], parts[1], false, nil
	}
	return "", "", false, fmt.Errorf("invalid git range %q (expected base..head or base...head)", r)
}

func resolveCommitSHA(ctx context.Context, repoRoot, ref string) (string, error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("invalid git ref %q", ref)
	}
	cmd := gitutil.Command(ctx, repoRoot, "rev-parse", "--verify", trimmed+"^{commit}")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", gitutil.FormatHelperError("git rev-parse", err, stderr.String(), "")
	}
	sha := strings.TrimSpace(stdout.String())
	if sha == "" {
		return "", fmt.Errorf("empty commit SHA for ref %q", ref)
	}
	return sha, nil
}

func resolveMergeBaseCommitSHA(ctx context.Context, repoRoot, baseSHA, headSHA string) (string, error) {
	baseTrimmed := strings.TrimSpace(baseSHA)
	headTrimmed := strings.TrimSpace(headSHA)
	if baseTrimmed == "" || strings.HasPrefix(baseTrimmed, "-") {
		return "", fmt.Errorf("invalid git ref %q", baseSHA)
	}
	if headTrimmed == "" || strings.HasPrefix(headTrimmed, "-") {
		return "", fmt.Errorf("invalid git ref %q", headSHA)
	}
	cmd := gitutil.Command(ctx, repoRoot, "merge-base", baseTrimmed, headTrimmed)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", gitutil.FormatHelperError("git merge-base", err, stderr.String(), "")
	}
	sha := strings.TrimSpace(stdout.String())
	if sha == "" {
		return "", fmt.Errorf("empty merge-base commit for %s...%s", gitutil.ShortSHA(baseTrimmed), gitutil.ShortSHA(headTrimmed))
	}
	return sha, nil
}

func resolveOptionalCommitSHA(ctx context.Context, repoRoot, ref string) string {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") {
		return ""
	}
	cmd := gitutil.Command(ctx, repoRoot, "rev-parse", "--verify", "--quiet", trimmed+"^{commit}")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func resolveImmutableTreeID(ctx context.Context, repoRoot, ref string) (string, error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("invalid git ref %q", ref)
	}
	cmd := gitutil.Command(ctx, repoRoot, "rev-parse", "--verify", trimmed+"^{tree}")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git rev-parse --verify %s^{tree}: %w", trimmed, err)
	}
	treeID := strings.TrimSpace(string(out))
	if treeID == "" {
		return "", fmt.Errorf("empty tree object ID for ref %q", ref)
	}
	return treeID, nil
}

func gitChangedFilesWithRenames(ctx context.Context, repoRoot, baseTreeID, headTreeID string) ([]string, map[string]string, map[string]string, error) {
	cmd := gitutil.Command(ctx, repoRoot, "diff", "--name-status", "-z", "-M", baseTreeID, headTreeID, "--")
	out, err := cmd.Output()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("git diff --name-status -z -M %s %s: %w", gitutil.ShortSHA(baseTreeID), gitutil.ShortSHA(headTreeID), err)
	}
	if len(out) == 0 {
		return []string{}, map[string]string{}, map[string]string{}, nil
	}
	parts := bytes.Split(out, []byte{0})
	seen := map[string]bool{}
	files := []string{}
	renamedTo := map[string]string{}
	renamedFrom := map[string]string{}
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
			if strings.HasPrefix(status, "R") {
				oldPath := addPath(parts[i])
				newPath := addPath(parts[i+1])
				if oldPath != "" && newPath != "" {
					renamedTo[oldPath] = newPath
					renamedFrom[newPath] = oldPath
				}
			} else {
				addPath(parts[i+1])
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
	return files, renamedTo, renamedFrom, nil
}

func firstFindingLine(findings []model.Finding, fallback int) int {
	for _, f := range findings {
		if f.Line > 0 {
			return f.Line
		}
	}
	return fallback
}
