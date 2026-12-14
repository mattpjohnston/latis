package scanner

import (
	"fmt"
	"path"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func hasHardeningTargetRule(targetRules []model.RuleID) bool {
	for _, r := range targetRules {
		switch r {
		case policy.RuleHardeningWAF, policy.RuleHardeningAccess, policy.RuleHardeningAPISchema:
			return true
		}
	}
	return false
}

func isValidHardeningConfig(relPath string, data []byte) bool {
	ext := strings.ToLower(path.Ext(relPath))
	if ext == ".json" {
		return isValidJSONBytes(data)
	}
	if isTraefikHardeningTOML(relPath, data) {
		_, ok := parseTraefikHardeningTOML(data)
		return ok
	}
	return true
}

func verifyHardeningRemediation(
	rel string,
	headBytes []byte,
	basePosture, headPosture model.FilePosture,
	ruleSet map[model.RuleID]bool,
	pol policy.Policy,
) string {
	if ruleSet[policy.RuleHardeningWAF] {
		if headPosture.Hardening.HasMissingWAFOrRateLimit || hasActiveRuleFinding(headPosture.Findings, policy.RuleHardeningWAF) {
			return fmt.Sprintf("%s still lacks WAF or rate-limiting enforcement after remediation", rel)
		}
		if !headPosture.Hardening.HasWAFOrRateLimit {
			return fmt.Sprintf("%s lacks positive WAF or rate-limiting posture after remediation", rel)
		}
	}

	if ruleSet[policy.RuleHardeningAccess] {
		if headPosture.Hardening.HasWeakAccessControl || headPosture.Hardening.HasPermissiveIngress || hasActiveRuleFinding(headPosture.Findings, policy.RuleHardeningAccess) {
			return fmt.Sprintf("%s still has weak access control or permissive ingress after remediation", rel)
		}
		if !headPosture.Hardening.HasStrictAuthOrMTLS {
			return fmt.Sprintf("%s lacks positive strict access control, mTLS, or restricted ingress posture after remediation", rel)
		}
	}

	if ruleSet[policy.RuleHardeningAPISchema] {
		if headPosture.Hardening.HasWeakAPISchema || hasActiveRuleFinding(headPosture.Findings, policy.RuleHardeningAPISchema) {
			return fmt.Sprintf("%s still has weak API schema, missing auth, or cleartext transport after remediation", rel)
		}
		if !headPosture.Hardening.HasStrictAPISchema {
			return fmt.Sprintf("%s lacks positive strict API schema posture after remediation", rel)
		}
		if hadOpenAPIRequestBodyFinding(basePosture.Findings) && !openAPIHasRequestBodySchema(headBytes) {
			return fmt.Sprintf("%s dropped request body schema definition instead of constraining it during remediation", rel)
		}
	}

	if len(ruleSet) == 0 && pol.EffectivePack().Includes(model.PackHardening) {
		if basePosture.Hardening.HasWAFOrRateLimit && !headPosture.Hardening.HasWAFOrRateLimit {
			return fmt.Sprintf("%s stripped previously verified WAF or rate-limiting posture", rel)
		}
		if basePosture.Hardening.HasStrictAuthOrMTLS && !headPosture.Hardening.HasStrictAuthOrMTLS {
			return fmt.Sprintf("%s stripped previously verified strict access control or mTLS posture", rel)
		}
		if basePosture.Hardening.HasStrictAPISchema && !headPosture.Hardening.HasStrictAPISchema {
			return fmt.Sprintf("%s stripped previously verified strict API schema posture", rel)
		}
	}

	return ""
}

func hasActiveRuleFinding(findings []model.Finding, rule model.RuleID) bool {
	for _, f := range findings {
		if f.RuleID == rule && !f.Exempted {
			return true
		}
	}
	return false
}

func hadOpenAPIRequestBodyFinding(findings []model.Finding) bool {
	for _, f := range findings {
		if f.RuleID != policy.RuleHardeningAPISchema {
			continue
		}
		lower := strings.ToLower(f.Message)
		if strings.Contains(lower, "request body") || strings.Contains(lower, "body parameter") {
			return true
		}
	}
	return false
}
