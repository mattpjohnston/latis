package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/mattpjohnston/latis/internal/agentpolicy"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	reGoModModuleLine = regexp.MustCompile(`(?m)^\s*module\s+\S+`)
	reGoModGoVersion  = regexp.MustCompile(`(?m)^\s*go\s+\d+\.\d+`)
	reDockerFromLine  = regexp.MustCompile(`(?im)^\s*FROM\s+\S+`)
)

// VerifyFileRemediation checks that headBytes preserves valid structure and satisfies
// policy-compliant positive posture for every rule targeted on relPath.
// It returns a non-empty violation message on failure, or "" when satisfied.
func VerifyFileRemediation(
	relPath string,
	baseBytes []byte,
	headBytes []byte,
	targetRules []model.RuleID,
	pol policy.Policy,
) string {
	return VerifyFileRemediationWithTree(relPath, baseBytes, headBytes, targetRules, pol, nil)
}

// VerifyFileRemediationWithTree checks that headBytes preserves valid structure and satisfies
// policy-compliant positive posture for every rule targeted on relPath, resolving OpenSSH
// Include directives strictly within sshTree when provided.
func VerifyFileRemediationWithTree(
	relPath string,
	baseBytes []byte,
	headBytes []byte,
	targetRules []model.RuleID,
	pol policy.Policy,
	sshTree SSHFileTree,
) string {
	return VerifyFileRemediationWithTrees(relPath, baseBytes, headBytes, targetRules, pol, nil, sshTree)
}

// VerifyFileRemediationWithTrees checks that headBytes preserves valid structure and satisfies
// policy-compliant positive posture for every rule targeted on relPath, using baseTree for
// pre-remediation module context and headTree for post-remediation module and SSH Include context.
func VerifyFileRemediationWithTrees(
	relPath string,
	baseBytes []byte,
	headBytes []byte,
	targetRules []model.RuleID,
	pol policy.Policy,
	baseTree SSHFileTree,
	headTree SSHFileTree,
) string {
	rel := strings.TrimPrefix(filepath.ToSlash(relPath), "./")
	if len(bytes.TrimSpace(headBytes)) == 0 {
		return fmt.Sprintf("%s was blanked or emptied", rel)
	}

	scanPol := pol
	scanPol.Pack = pol.EffectivePack()
	scanPol.ExtraPacks = slices.Clone(pol.ExtraPacks)
	if hasHardeningTargetRule(targetRules) && !scanPol.IncludesPack(model.PackHardening) {
		scanPol.ExtraPacks = append(scanPol.ExtraPacks, model.PackHardening)
	}
	if hasAgentSecTargetRule(targetRules) && !scanPol.IncludesPack(model.PackAgentSec) {
		scanPol.ExtraPacks = append(scanPol.ExtraPacks, model.PackAgentSec)
	}

	supplyChain := slices.ContainsFunc(targetRules, policy.IsSupplyChainRule)
	if supplyChain && !scanPol.IncludesPack(model.PackSupplyChain) {
		scanPol.ExtraPacks = append(scanPol.ExtraPacks, model.PackSupplyChain)
	}

	var baseWAFIdx, headWAFIdx *hardeningWAFIndex
	if strings.EqualFold(filepath.Ext(rel), ".tf") && scanPol.IncludesPack(model.PackHardening) {
		if len(baseBytes) > 0 && baseTree != nil {
			baseSiblings := collectTFModuleSiblingsFromTree(rel, baseTree)
			if len(baseSiblings) > 0 {
				baseFiles := make(map[string][]byte, len(baseSiblings)+1)
				for k, v := range baseSiblings {
					baseFiles[k] = v
				}
				baseFiles[rel] = baseBytes
				baseWAFIdx, _ = collectRepoWAFAssociations(context.Background(), baseFiles)
			}
		}
		if headTree != nil {
			headSiblings := collectTFModuleSiblingsFromTree(rel, headTree)
			if len(headSiblings) > 0 {
				headFiles := make(map[string][]byte, len(headSiblings)+1)
				for k, v := range headSiblings {
					headFiles[k] = v
				}
				headFiles[rel] = headBytes
				headWAFIdx, _ = collectRepoWAFAssociations(context.Background(), headFiles)
			}
		}
	}

	var baseLock, headLock *actionsLockIndex
	if scanPol.IncludesPack(model.PackSupplyChain) &&
		((isCIWorkflowPath(rel) && strings.HasPrefix(strings.ToLower(path.Clean(rel)), ".github/")) || IsActionsLockPath(rel)) {
		baseLock = loadActionsLockFromTree(baseTree)
		headLock = loadActionsLockFromTree(headTree)
	}

	var baseAssets []model.Asset
	var basePosture model.FilePosture
	if len(baseBytes) > 0 {
		basePosture, _ = scanFileBytesWithContext(rel, baseBytes, scanPol, &baseAssets, nil, baseWAFIdx, baseLock)
	}

	var headAssets []model.Asset
	headPosture, headCerts := scanFileBytesWithContext(rel, headBytes, scanPol, &headAssets, nil, headWAFIdx, headLock)

	if isSSHConfigPath(rel) && headPosture.SSH.HasInclude && headTree != nil {
		resolved, resErr := ResolveSSHConfig(rel, headBytes, headTree)
		if resErr != nil {
			return fmt.Sprintf("%s failed SSH Include resolution: %v", rel, resErr)
		}
		var resolvedAssets []model.Asset
		effPosture := ScanResolvedSSHConfig(resolved, pol, &resolvedAssets)
		headPosture.SSH = effPosture.SSH
		mergedFindings := make([]model.Finding, 0, len(headPosture.Findings)+len(effPosture.Findings))
		for _, f := range headPosture.Findings {
			if f.RuleID != policy.RuleSSHKEX && f.RuleID != policy.RuleSSHAuth {
				mergedFindings = append(mergedFindings, f)
			}
		}
		mergedFindings = append(mergedFindings, effPosture.Findings...)
		headPosture.Findings = mergedFindings
		mergedAssets := make([]model.Asset, 0, len(headAssets)+len(resolvedAssets))
		for _, a := range headAssets {
			if !strings.Contains(a.BomRef, ":ssh-") {
				mergedAssets = append(mergedAssets, a)
			}
		}
		mergedAssets = append(mergedAssets, resolvedAssets...)
		headAssets = mergedAssets
	}

	ruleSet := make(map[model.RuleID]bool, len(targetRules))
	for _, r := range targetRules {
		ruleSet[r] = true
	}

	ext := strings.ToLower(path.Ext(rel))
	if ext == ".py" {
		if _, decErr := decodePythonSource(headBytes); decErr != nil {
			return fmt.Sprintf("%s failed PEP 263 Python decoding and cannot be positively verified: %v", rel, decErr)
		}
	}
	if !isValidStructuredIaC(rel, headBytes) || !isValidProxyConfig(rel, headBytes) || !isValidHardeningConfig(rel, headBytes) || !isValidAppAST(ext, headBytes) {
		return fmt.Sprintf("%s has syntax errors and cannot be positively verified", rel)
	}

	if ruleSet[policy.RuleTLSVersion] {
		if !headPosture.TLS.HasTLS13 || headPosture.TLS.HasLegacyTLS {
			return fmt.Sprintf("%s lacks positive TLS 1.3 posture after remediation", rel)
		}
	}

	if ruleSet[policy.RuleTLSKEX] {
		if msg := verifyTLSKEXRemediation(rel, ext, basePosture, baseAssets, headBytes, headPosture, pol); msg != "" {
			return msg
		}
	}

	if ruleSet[policy.RuleSSHKEX] {
		if headPosture.SSH.HasControlChar {
			return fmt.Sprintf("%s contains unsafe control characters in SSH directives", rel)
		}
		if headPosture.SSH.HasInclude {
			return fmt.Sprintf("%s uses an SSH Include directive whose deploy-host effective config cannot be proven statically", rel)
		}
		if headPosture.SSH.HasWarnWeakCryptoDisabled {
			return fmt.Sprintf("%s still disables OpenSSH WarnWeakCrypto after remediation", rel)
		}
		if headPosture.SSH.HasClassicalOnlyKEX {
			return fmt.Sprintf("%s still restricts OpenSSH KexAlgorithms to classical-only algorithms", rel)
		}
		if basePosture.SSH.HasCompliantHostKey && !headPosture.SSH.HasCompliantHostKey {
			return fmt.Sprintf("%s dropped compliant OpenSSH HostKeyAlgorithms posture during remediation", rel)
		}
		if basePosture.SSH.HasCompliantPubkey && !headPosture.SSH.HasCompliantPubkey {
			return fmt.Sprintf("%s dropped compliant OpenSSH PubkeyAcceptedAlgorithms posture during remediation", rel)
		}
		requireMLKEM := basePosture.SSH.HasClassicalOnlyKEX || !basePosture.SSH.HasWarnWeakCryptoDisabled || basePosture.SSH.HasMLKEMKEX || basePosture.SSH.HasInclude
		if requireMLKEM && !headPosture.SSH.HasMLKEMKEX {
			return fmt.Sprintf("%s lacks positive ML-KEM OpenSSH KexAlgorithms posture after remediation", rel)
		}
		if !requireMLKEM && len(baseAssets) > 0 && len(headAssets) == 0 {
			return fmt.Sprintf("%s stripped previously inventoried SSH cryptographic directives during remediation", rel)
		}
	}

	if ruleSet[policy.RuleSSHAuth] {
		if msg := verifySSHAuthRemediation(rel, basePosture, headPosture, pol); msg != "" {
			return msg
		}
	}

	if ruleSet[policy.RuleCertWeak] {
		if headCerts == 0 || !hasAllCompliantCertAssets(headAssets, pol) {
			return fmt.Sprintf("%s lacks a valid %s-compliant certificate after remediation", rel, pol.Profile)
		}
	}

	if ruleSet[policy.RuleIaCWeak] {
		if msg := verifyIaCRemediation(rel, basePosture, headPosture, headAssets, pol); msg != "" {
			return msg
		}
	}

	if ruleSet[policy.RuleAsymWeak] {
		if msg := verifyAsymRemediation(rel, basePosture, headPosture, headAssets, pol); msg != "" {
			return msg
		}
	}

	if ruleSet[policy.RuleDepFloor] {
		if msg := verifyManifestStructure(rel, headBytes); msg != "" {
			return msg
		}
	}

	if msg := verifyHardeningRemediation(rel, baseBytes, headBytes, basePosture, headPosture, ruleSet, scanPol, baseWAFIdx, headWAFIdx); msg != "" {
		return msg
	}

	if supplyChain {
		if headPosture.HasParseError {
			return fmt.Sprintf("%s cannot be parsed for supply-chain verification", rel)
		}
		if isSupplyDockerfile(strings.ToLower(path.Base(rel))) && !isCIWorkflowPath(rel) && !reDockerFromLine.Match(headBytes) {
			return fmt.Sprintf("%s lacks a FROM instruction after remediation", rel)
		}
		for _, f := range headPosture.Findings {
			if policy.IsSupplyChainRule(f.RuleID) && ruleSet[f.RuleID] && !f.Exempted {
				return fmt.Sprintf("%s still violates %s after remediation: %s", rel, f.RuleID, f.Message)
			}
		}
	}

	if msg := verifyAgentSecRemediation(rel, headBytes, headPosture, ruleSet); msg != "" {
		return msg
	}

	if len(ruleSet) == 0 && len(baseAssets) > 0 && len(headAssets) == 0 {
		overrideRemoval := isOverrideRemovalExt(ext) &&
			basePosture.TLS.HasClassicalOnlyKEX &&
			!headPosture.TLS.HasClassicalOnlyKEX &&
			hasOverrideRemovalContext(ext, headBytes)
		if !overrideRemoval {
			return fmt.Sprintf("%s stripped all previously inventoried cryptographic configuration", rel)
		}
	}

	return ""
}

func collectTFModuleSiblingsFromTree(rel string, tree SSHFileTree) map[string][]byte {
	if tree == nil {
		return nil
	}
	paths, err := tree.ListPaths()
	if err != nil {
		return nil
	}
	wantDir := tfModuleDir(rel)
	siblings := map[string][]byte{}
	for _, p := range paths {
		pSlash := strings.TrimPrefix(filepath.ToSlash(p), "./")
		if pSlash == rel || !strings.EqualFold(filepath.Ext(pSlash), ".tf") || tfModuleDir(pSlash) != wantDir {
			continue
		}
		data, isSym, _, readErr := tree.ReadEntry(pSlash)
		if readErr != nil || isSym {
			continue
		}
		siblings[pSlash] = data
	}
	return siblings
}

func verifyTLSKEXRemediation(
	rel, ext string,
	basePosture model.FilePosture,
	baseAssets []model.Asset,
	headBytes []byte,
	headPosture model.FilePosture,
	pol policy.Policy,
) string {
	if headPosture.TLS.HasClassicalOnlyKEX {
		return fmt.Sprintf("%s still restricts TLS key exchange to classical-only algorithms", rel)
	}
	if headPosture.TLS.HasHybridKEX {
		return ""
	}

	base := strings.ToLower(path.Base(rel))
	if base == "go.mod" || strings.HasPrefix(base, "dockerfile") {
		// Removing a GODEBUG ML-KEM disablement from go.mod or Dockerfile only
		// needs valid manifest structure without an effective disablement.
		return verifyManifestStructure(rel, headBytes)
	}

	switch ext {
	case ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx":
		// Removing a legacy ecdhCurve override lets OpenSSL 3.5's ML-KEM default take effect,
		// provided the file still retains its TLS/HTTPS server or client context.
		if hasOverrideRemovalContext(ext, headBytes) {
			return ""
		}
		return fmt.Sprintf("%s retains no TLS/HTTPS configuration context after removing ecdhCurve override", rel)
	case ".rs":
		if hasOverrideRemovalContext(ext, headBytes) {
			return ""
		}
		return fmt.Sprintf("%s retains no rustls TLS context after removing ring provider override", rel)
	case ".go":
		hadExplicitCurves := hasAssetSuffix(baseAssets, ":go-kex")
		hadNilCurveWarning := hasFindingKey(basePosture.Findings, policy.RuleTLSKEX, "CurvePreferences nil")
		if hadExplicitCurves || hadNilCurveWarning {
			if !pol.WarnNilGoCurvePrefs && headPosture.TLS.HasTLS13 {
				return ""
			}
			return fmt.Sprintf("%s lacks positive hybrid ML-KEM TLS key-exchange posture after remediation", rel)
		}
		// GODEBUG=tlsmlkem=0 removal only needs valid Go source without the override.
		if isValidGoSource(rel, headBytes) {
			return ""
		}
		return fmt.Sprintf("%s is not valid Go source after remediation", rel)
	default:
		return fmt.Sprintf("%s lacks positive hybrid ML-KEM TLS key-exchange posture after remediation", rel)
	}
}

func verifySSHAuthRemediation(rel string, basePosture, headPosture model.FilePosture, pol policy.Policy) string {
	if headPosture.SSH.HasControlChar {
		return fmt.Sprintf("%s contains unsafe control characters in SSH directives", rel)
	}
	if headPosture.SSH.HasInclude {
		return fmt.Sprintf("%s uses an SSH Include directive whose deploy-host effective config cannot be proven statically", rel)
	}
	if headPosture.SSH.HasWarnWeakCryptoDisabled {
		return fmt.Sprintf("%s disables OpenSSH WarnWeakCrypto after remediation", rel)
	}
	if headPosture.SSH.HasWeakAuth {
		return fmt.Sprintf("%s still permits non-compliant SSH authentication algorithms under %s", rel, pol.Profile)
	}

	var hadHostKey, hadPubkey bool
	for _, f := range basePosture.Findings {
		if f.RuleID != policy.RuleSSHAuth || f.Severity == model.SeverityNote {
			continue
		}
		if strings.Contains(f.Message, "HostKeyAlgorithms") {
			hadHostKey = true
		}
		if strings.Contains(f.Message, "PubkeyAcceptedAlgorithms") {
			hadPubkey = true
		}
	}

	if hadHostKey && !headPosture.SSH.HasCompliantHostKey {
		return fmt.Sprintf("%s lacks %s-compliant HostKeyAlgorithms after remediation", rel, pol.Profile)
	}
	if hadPubkey && (!headPosture.SSH.HasCompliantPubkey || headPosture.SSH.PubkeyOmitted) {
		return fmt.Sprintf("%s lacks %s-compliant PubkeyAcceptedAlgorithms after remediation (omitting it defaults to classical algorithms)", rel, pol.Profile)
	}
	if !hadHostKey && !hadPubkey {
		if (!headPosture.SSH.HasCompliantHostKey && !headPosture.SSH.HasCompliantPubkey) || headPosture.SSH.PubkeyOmitted {
			return fmt.Sprintf("%s lacks %s-compliant SSH authentication configuration after remediation", rel, pol.Profile)
		}
	}
	return ""
}

type iacKindSpec struct {
	name           string
	matchesFinding func(lowerMsg string) bool
	matchesAsset   func(a model.Asset) bool
	cfnUncondLost  func(base, head model.IaCState) bool
	cfnUncondLabel string
}

var iacRemediationKinds = []iacKindSpec{
	{
		name: "AWS CloudFront TLS policy",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "cloudfront")
		},
		matchesAsset: func(a model.Asset) bool {
			return a.AssetType == "protocol" && (strings.Contains(a.BomRef, ":cloudfront-") || strings.Contains(a.BomRef, ":cfn-cloudfront-"))
		},
		cfnUncondLost: func(base, head model.IaCState) bool {
			return base.HasUnconditionalCFNCloudFront && !head.HasCompliantUnconditionalCFNCloudFront
		},
		cfnUncondLabel: "CloudFormation CloudFront distribution",
	},
	{
		name: "AWS API Gateway v2 TLS policy",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "api gateway v2")
		},
		matchesAsset: func(a model.Asset) bool {
			return a.AssetType == "protocol" && (strings.Contains(a.BomRef, ":apigwv2-") || strings.Contains(a.BomRef, ":cfn-apigwv2-"))
		},
		cfnUncondLost: func(base, head model.IaCState) bool {
			return base.HasUnconditionalCFNAPIGWV2 && !head.HasCompliantUnconditionalCFNAPIGWV2
		},
		cfnUncondLabel: "CloudFormation API Gateway v2 domain",
	},
	{
		name: "AWS API Gateway TLS policy",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "api gateway") && !strings.Contains(lower, "api gateway v2")
		},
		matchesAsset: func(a model.Asset) bool {
			return a.AssetType == "protocol" && (strings.Contains(a.BomRef, ":apigw-") || strings.Contains(a.BomRef, ":cfn-apigw-"))
		},
		cfnUncondLost: func(base, head model.IaCState) bool {
			return base.HasUnconditionalCFNAPIGW && !head.HasCompliantUnconditionalCFNAPIGW
		},
		cfnUncondLabel: "CloudFormation API Gateway domain",
	},
	{
		name: "AWS Transfer security policy",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "aws transfer") || strings.Contains(lower, "aws::transfer::server")
		},
		matchesAsset: func(a model.Asset) bool {
			return a.AssetType == "protocol" && (strings.Contains(a.BomRef, ":transfer-") || strings.Contains(a.BomRef, ":cfn-transfer-"))
		},
		cfnUncondLost: func(base, head model.IaCState) bool {
			return base.HasUnconditionalCFNTransfer && !head.HasCompliantUnconditionalCFNTransfer
		},
		cfnUncondLabel: "CloudFormation Transfer server",
	},
	{
		name: "AWS OpenSearch TLS policy",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "opensearch")
		},
		matchesAsset: func(a model.Asset) bool {
			return a.AssetType == "protocol" && strings.Contains(a.BomRef, ":opensearch-")
		},
	},
	{
		name: "Azure Application Gateway TLS policy",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "azure application gateway")
		},
		matchesAsset: func(a model.Asset) bool {
			return a.AssetType == "protocol" && strings.Contains(a.BomRef, ":az-appgw-")
		},
	},
	{
		name: "Azure Front Door TLS policy",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "azure front door")
		},
		matchesAsset: func(a model.Asset) bool {
			return a.AssetType == "protocol" && strings.Contains(a.BomRef, ":az-frontdoor-")
		},
	},
	{
		name: "GCP Compute SSL policy",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "gcp compute ssl policy")
		},
		matchesAsset: func(a model.Asset) bool {
			return a.AssetType == "protocol" && strings.Contains(a.BomRef, ":gcp-ssl-")
		},
	},
	{
		name: "IaC TLS listener policy",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "listener") || strings.Contains(lower, "ssl_policy") || strings.Contains(lower, "sslpolicy")
		},
		matchesAsset: func(a model.Asset) bool {
			return a.AssetType == "protocol" && (strings.Contains(a.BomRef, ":alb-") || strings.Contains(a.BomRef, ":cfn-alb"))
		},
		cfnUncondLost: func(base, head model.IaCState) bool {
			return base.HasUnconditionalCFNALB && !head.HasCompliantUnconditionalCFNALB
		},
		cfnUncondLabel: "CloudFormation ELB listener",
	},
	{
		name: "IaC KMS key specification",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "kms")
		},
		matchesAsset: func(a model.Asset) bool {
			return a.AssetType == "algorithm" && (strings.Contains(a.BomRef, ":tf-kms-") || strings.Contains(a.BomRef, ":cfn-kms-"))
		},
		cfnUncondLost: func(base, head model.IaCState) bool {
			return base.HasUnconditionalCFNKMS && !head.HasCompliantUnconditionalCFNKMS
		},
		cfnUncondLabel: "CloudFormation KMS key",
	},
}

func verifyIaCRemediation(rel string, basePosture, headPosture model.FilePosture, headAssets []model.Asset, pol policy.Policy) string {
	matched := make([]bool, len(iacRemediationKinds))
	matchedAny := false
	for _, f := range basePosture.Findings {
		if f.RuleID != policy.RuleIaCWeak {
			continue
		}
		lower := strings.ToLower(f.Message)
		for i, kind := range iacRemediationKinds {
			if kind.matchesFinding(lower) {
				matched[i] = true
				matchedAny = true
				break
			}
		}
	}
	for i, kind := range iacRemediationKinds {
		if !matched[i] {
			continue
		}
		if !hasCompliantAssetMatching(headAssets, pol, kind.matchesAsset) {
			return fmt.Sprintf("%s lacks a %s-compliant %s after remediation", rel, pol.Profile, kind.name)
		}
		if kind.cfnUncondLost != nil && kind.cfnUncondLost(basePosture.IaC, headPosture.IaC) {
			return fmt.Sprintf("%s gates a previously unconditional %s behind a parameter-driven Condition and cannot be proven compliant from the template alone", rel, kind.cfnUncondLabel)
		}
	}
	if basePosture.IaC.HasUnconditionalCFNTLS && !headPosture.IaC.HasCompliantUnconditionalCFNTLS {
		return fmt.Sprintf("%s gates a previously unconditional CloudFormation TLS resource behind a parameter-driven Condition and cannot be proven compliant from the template alone", rel)
	}
	if !matchedAny && !hasCompliantAsset(headAssets, pol) {
		return fmt.Sprintf("%s lacks a %s-compliant IaC cryptographic asset after remediation", rel, pol.Profile)
	}
	return ""
}

type cloudAsymKindSpec struct {
	name           string
	matchesFinding func(lowerMsg string) bool
	bomRefMarker   string
}

var cloudAsymRemediationKinds = []cloudAsymKindSpec{
	{
		name: "AWS ACM PCA",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "aws acm pca")
		},
		bomRefMarker: ":acmpca-",
	},
	{
		name: "AWS ACM certificate",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "aws acm certificate")
		},
		bomRefMarker: ":acm-",
	},
	{
		name: "Azure Key Vault",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "azure key vault")
		},
		bomRefMarker: ":az-kv-",
	},
	{
		name: "GCP Cloud KMS",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "gcp cloud kms")
		},
		bomRefMarker: ":gcp-kms-",
	},
	{
		name: "GCP PrivateCA",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "gcp privateca")
		},
		bomRefMarker: ":gcp-privateca-",
	},
	{
		name: "cert-manager",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "cert-manager")
		},
		bomRefMarker: ":cert-manager-",
	},
	{
		name: "Vault PKI",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "vault pki")
		},
		bomRefMarker: ":vault-pki-",
	},
	{
		name: "SPIRE Server CA",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "spire server")
		},
		bomRefMarker: ":spire-ca-",
	},
	{
		name: "Istio CA",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "istio ca")
		},
		bomRefMarker: ":istio-ca-",
	},
	{
		name: "container/code signing digest",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "signing") &&
				(strings.Contains(lower, "digest") || strings.Contains(lower, "hashalgorithm"))
		},
		bomRefMarker: ":signing-digest-",
	},
	{
		name: "container/code signing key",
		matchesFinding: func(lower string) bool {
			return strings.Contains(lower, "signing") &&
				!strings.Contains(lower, "digest") && !strings.Contains(lower, "hashalgorithm") &&
				(strings.Contains(lower, "cosign") || strings.Contains(lower, "sigstore") ||
					strings.Contains(lower, "kyverno") || strings.Contains(lower, "gpg"))
		},
		bomRefMarker: ":signing-key-",
	},
}

func verifyAsymRemediation(rel string, basePosture, headPosture model.FilePosture, headAssets []model.Asset, pol policy.Policy) string {
	for _, f := range headPosture.Findings {
		if f.RuleID == policy.RuleAsymWeak && !f.Exempted {
			return fmt.Sprintf("%s still has active asymmetric cryptography finding after remediation: %s", rel, f.Message)
		}
	}
	var hadJWT, hadOtherAsym, hadAnyCloudAsym bool
	matchedCloud := make([]bool, len(cloudAsymRemediationKinds))
	for _, f := range basePosture.Findings {
		if f.RuleID != policy.RuleAsymWeak {
			continue
		}
		lower := strings.ToLower(f.Message)
		if strings.Contains(lower, "jwt") {
			hadJWT = true
			continue
		}
		matchedKind := false
		for i, kind := range cloudAsymRemediationKinds {
			if kind.matchesFinding(lower) {
				matchedCloud[i] = true
				hadAnyCloudAsym = true
				matchedKind = true
				break
			}
		}
		if !matchedKind {
			hadOtherAsym = true
		}
	}
	if hadJWT && !hasCompliantAssetMatching(headAssets, pol, func(a model.Asset) bool {
		return a.AssetType == "algorithm" && (strings.Contains(a.BomRef, ":jwt-") || strings.HasPrefix(a.Name, "ML-DSA"))
	}) {
		return fmt.Sprintf("%s lacks a %s-compliant JWT signing algorithm after remediation", rel, pol.Profile)
	}
	for i, kind := range cloudAsymRemediationKinds {
		if !matchedCloud[i] {
			continue
		}
		marker := kind.bomRefMarker
		if !hasCompliantAssetMatching(headAssets, pol, func(a model.Asset) bool {
			return a.AssetType == "algorithm" && strings.Contains(a.BomRef, marker)
		}) {
			return fmt.Sprintf("%s lacks a %s-compliant %s key algorithm after remediation", rel, pol.Profile, kind.name)
		}
	}
	if hadOtherAsym && !hasCompliantAssetMatching(headAssets, pol, func(a model.Asset) bool {
		if a.AssetType != "algorithm" || strings.Contains(a.BomRef, ":jwt-") {
			return false
		}
		return a.Primitive == "signature" || a.Primitive == "pke" || a.Primitive == "kem"
	}) {
		return fmt.Sprintf("%s lacks positive %s-compliant asymmetric cryptography after remediation", rel, pol.Profile)
	}
	if !hadJWT && !hadAnyCloudAsym && !hadOtherAsym && !hasCompliantAsymmetricAsset(headAssets, pol) {
		return fmt.Sprintf("%s lacks positive %s-compliant asymmetric cryptography after remediation", rel, pol.Profile)
	}
	return ""
}

func hasCompliantAssetMatching(assets []model.Asset, pol policy.Policy, match func(model.Asset) bool) bool {
	for _, a := range assets {
		if match(a) && pol.IsCompliantPosture(a.Posture) {
			return true
		}
	}
	return false
}

func hasCompliantAsset(assets []model.Asset, pol policy.Policy) bool {
	for _, a := range assets {
		if pol.IsCompliantPosture(a.Posture) {
			return true
		}
	}
	return false
}

func hasAllCompliantCertAssets(assets []model.Asset, pol policy.Policy) bool {
	seenCert := false
	for _, a := range assets {
		if a.AssetType != "certificate" {
			continue
		}
		seenCert = true
		if !pol.IsCompliantPosture(a.Posture) {
			return false
		}
	}
	return seenCert
}

func hasCompliantAsymmetricAsset(assets []model.Asset, pol policy.Policy) bool {
	for _, a := range assets {
		if a.AssetType != "algorithm" {
			continue
		}
		switch a.Primitive {
		case "signature", "pke", "kem":
			if pol.IsCompliantPosture(a.Posture) {
				return true
			}
		}
	}
	return false
}

func hasAssetSuffix(assets []model.Asset, suffix string) bool {
	for _, a := range assets {
		if strings.HasSuffix(a.BomRef, suffix) {
			return true
		}
	}
	return false
}

func hasFindingKey(findings []model.Finding, rule model.RuleID, needle string) bool {
	for _, f := range findings {
		if f.RuleID == rule && strings.Contains(f.Message, needle) {
			return true
		}
	}
	return false
}

func isOverrideRemovalExt(ext string) bool {
	switch ext {
	case ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".rs":
		return true
	default:
		return false
	}
}

func hasOverrideRemovalContext(ext string, data []byte) bool {
	switch ext {
	case ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx":
		return hasNodeTLSContextAST(ext, data)
	case ".rs":
		return hasRustTLSContextAST(data)
	default:
		return false
	}
}

func isValidGoSource(rel string, data []byte) bool {
	fset := token.NewFileSet()
	_, err := parser.ParseFile(fset, rel, data, 0)
	return err == nil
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
		if err := json.Unmarshal(stripUTF8BOM(data), &obj); err != nil || len(obj) == 0 {
			return fmt.Sprintf("%s is not a valid non-empty JSON object", rel)
		}
	case base == "cargo.toml":
		if !bytes.Contains(data, []byte("[")) {
			return fmt.Sprintf("%s is missing TOML sections", rel)
		}
	}
	return ""
}

func hasAgentSecTargetRule(targetRules []model.RuleID) bool {
	for _, r := range targetRules {
		if policy.IsAgentSecRule(r) {
			return true
		}
	}
	return false
}

func verifyAgentSecRemediation(rel string, headBytes []byte, headPosture model.FilePosture, ruleSet map[model.RuleID]bool) string {
	hasTargeted := false
	for r := range ruleSet {
		if policy.IsAgentSecRule(r) {
			hasTargeted = true
			break
		}
	}
	if !hasTargeted {
		return ""
	}
	norm := normalizeAgentSecRelPath(rel)
	if norm == agentpolicy.DefaultRelPath {
		if _, err := agentpolicy.ParseStrict(headBytes); err != nil {
			return fmt.Sprintf("%s still fails strict agent policy validation after remediation: %v", rel, err)
		}
	}
	if isCodexConfigPath(norm) {
		if _, ok := parseSimpleTOML(headBytes); !ok {
			return fmt.Sprintf("%s has TOML syntax errors and cannot be positively verified", rel)
		}
	}
	for _, f := range headPosture.Findings {
		if policy.IsAgentSecRule(f.RuleID) && ruleSet[f.RuleID] && !f.Exempted {
			return fmt.Sprintf("%s still has active agent-security finding (%s) after remediation: %s", rel, f.RuleID, f.Message)
		}
	}
	return ""
}
