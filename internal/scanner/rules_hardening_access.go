package scanner

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	crossplane "github.com/nginxinc/nginx-go-crossplane"
	"github.com/odvcencio/gotreesitter"
	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	hardeningSensitivePorts = []int{22, 3389, 5432, 3306, 6379, 27017, 9200, 2379, 6443}
	hardeningSensitivePaths = []string{"/admin", "/internal", "/metrics", "/debug"}
)

func isPublicCIDR(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "0.0.0.0/0", "::/0", "*", "any", "internet":
		return true
	default:
		return false
	}
}

func portRangeExposesSensitive(fromPort, toPort int, hasRange bool, proto string) (string, bool) {
	pLower := strings.ToLower(strings.TrimSpace(proto))
	if pLower == "-1" || pLower == "all" || pLower == "*" {
		return "all ports (protocol " + proto + ")", true
	}
	if !hasRange {
		return "", false
	}
	if fromPort > toPort {
		fromPort, toPort = toPort, fromPort
	}
	if fromPort <= 0 && toPort >= 65535 {
		return fmt.Sprintf("all ports (%d-%d)", fromPort, toPort), true
	}
	if fromPort == 1 && toPort >= 65535 {
		return fmt.Sprintf("all ports (%d-%d)", fromPort, toPort), true
	}
	for _, sp := range hardeningSensitivePorts {
		if fromPort <= sp && sp <= toPort {
			return fmt.Sprintf("port %d", sp), true
		}
	}
	return "", false
}

func portSpecExposesSensitive(spec string) (string, bool) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return "", false
	}
	if s == "*" || strings.EqualFold(s, "all") {
		return "all ports (*)", true
	}
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		lo, errLo := strconv.Atoi(strings.TrimSpace(s[:dash]))
		hi, errHi := strconv.Atoi(strings.TrimSpace(s[dash+1:]))
		if errLo == nil && errHi == nil {
			return portRangeExposesSensitive(lo, hi, true, "tcp")
		}
		return "", false
	}
	p, err := strconv.Atoi(s)
	if err != nil {
		return "", false
	}
	return portRangeExposesSensitive(p, p, true, "tcp")
}

func isSensitiveEndpointPath(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return false
	}
	// Strip leading regex anchors such as "^" in nginx regex locations (e.g. `~* ^/admin`).
	s = strings.TrimLeft(s, "^")
	if idx := strings.IndexAny(s, "?$"); idx >= 0 {
		s = s[:idx]
	}
	for _, prefix := range hardeningSensitivePaths {
		if s == prefix || strings.HasPrefix(s, prefix+"/") || strings.HasPrefix(s, prefix+"(") || strings.HasPrefix(s, prefix+".") {
			return true
		}
	}
	return false
}

// --- Terraform Pillar 4: Security Groups, Firewalls & Wildcard Cloud IAM ---

func scanTerraformAccessHardening(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkBody == nil || len(labels) < 2 {
			continue
		}
		resType, resName := labels[0], labels[1]
		startLine := int(blk.StartPoint().Row) + 1
		blockAllowPositive := allowPositive && !hclBodyCountIsZero(blkBody, lang, src)

		if blkType == "data" && resType == "aws_iam_policy_document" {
			scanTFIAMPolicyDocumentData(relPath, resName, startLine, blkBody, lang, src, exempts, fp, isTest, blockAllowPositive)
			continue
		}
		if blkType != "resource" {
			continue
		}

		switch resType {
		case "aws_security_group":
			scanTFAWSSecurityGroup(relPath, resName, startLine, blkBody, lang, src, exempts, fp, isTest, blockAllowPositive)
		case "aws_security_group_rule":
			scanTFAWSSecurityGroupRule(relPath, resName, startLine, blkBody, lang, src, exempts, fp, isTest, blockAllowPositive)
		case "aws_vpc_security_group_ingress_rule":
			scanTFAWSVPCSGIngressRule(relPath, resName, startLine, blkBody, lang, src, exempts, fp, isTest, blockAllowPositive)
		case "azurerm_network_security_group":
			scanTFAzureNSG(relPath, resName, startLine, blkBody, lang, src, exempts, fp, isTest, blockAllowPositive)
		case "azurerm_network_security_rule":
			scanTFAzureNSGRule(relPath, resName, startLine, blkBody, lang, src, exempts, fp, isTest, blockAllowPositive)
		case "google_compute_firewall":
			scanTFGCPFirewall(relPath, resName, startLine, blkBody, lang, src, exempts, fp, isTest, blockAllowPositive)
		case "aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy",
			"aws_s3_bucket_policy", "aws_sqs_queue_policy", "aws_sns_topic_policy", "aws_kms_key":
			scanTFIAMPolicyAttr(relPath, resType, resName, startLine, blkBody, "policy", lang, src, exempts, fp, isTest, blockAllowPositive)
		case "aws_iam_role":
			scanTFIAMPolicyAttr(relPath, resType, resName, startLine, blkBody, "assume_role_policy", lang, src, exempts, fp, isTest, blockAllowPositive)
			for _, sub := range hclSubBlocks(blkBody, lang, src, "inline_policy") {
				_, _, subBody := hclBlockHeader(sub, lang, src)
				scanTFIAMPolicyAttr(relPath, resType, resName, int(sub.StartPoint().Row)+1, subBody, "policy", lang, src, exempts, fp, isTest, blockAllowPositive)
			}
		}
	}
}

func scanTFAWSSecurityGroup(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	for idx, ing := range hclSubBlocks(blkBody, lang, src, "ingress") {
		_, _, ingBody := hclBlockHeader(ing, lang, src)
		if ingBody == nil {
			continue
		}
		ingLine := int(ing.StartPoint().Row) + 1
		evalTFAWSIngressBody(relPath, fmt.Sprintf("aws_security_group.%s[%d]", resName, idx), ingLine, startLine, ingBody, lang, src, exempts, fp, isTest, allowPositive)
	}
}

func scanTFAWSSecurityGroupRule(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	ruleType, ok := hclBodyFirstStaticString(blkBody, lang, src, "type")
	if !ok || !strings.EqualFold(ruleType, "ingress") {
		return
	}
	evalTFAWSIngressBody(relPath, "aws_security_group_rule."+resName, startLine, startLine, blkBody, lang, src, exempts, fp, isTest, allowPositive)
}

func scanTFAWSVPCSGIngressRule(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	evalTFAWSIngressBody(relPath, "aws_vpc_security_group_ingress_rule."+resName, startLine, startLine, blkBody, lang, src, exempts, fp, isTest, allowPositive)
}

func evalTFAWSIngressBody(relPath, label string, lineNo, parentLine int, body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	var cidrs []string
	for _, attrName := range []string{"cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"} {
		for _, a := range hclBodyAttrs(body, lang, src, attrName) {
			if vals, ok := hclExprStaticStrings(a.expr, lang, src); ok {
				cidrs = append(cidrs, vals...)
			}
		}
	}
	hasSourceSG := hclBodyHasNonEmptyAttr(body, lang, src, "security_groups") ||
		hclBodyHasNonEmptyAttr(body, lang, src, "source_security_group_id") ||
		hclBodyHasNonEmptyAttr(body, lang, src, "referenced_security_group_id")
	hasSelf, selfOK := hclBodyFirstStaticBool(body, lang, src, "self")
	if selfOK && hasSelf {
		hasSourceSG = true
	}

	proto, _ := hclBodyFirstStaticString(body, lang, src, "protocol")
	if proto == "" {
		proto, _ = hclBodyFirstStaticString(body, lang, src, "ip_protocol")
	}
	fromPort, hasFrom := hclBodyFirstStaticInt(body, lang, src, "from_port")
	toPort, hasTo := hclBodyFirstStaticInt(body, lang, src, "to_port")
	hasRange := hasFrom && hasTo

	var publicMatched []string
	hasRestrictedCIDR := false
	for _, c := range cidrs {
		if isPublicCIDR(c) {
			publicMatched = append(publicMatched, c)
		} else if strings.TrimSpace(c) != "" {
			hasRestrictedCIDR = true
		}
	}

	if len(publicMatched) > 0 {
		if portDesc, exposed := portRangeExposesSensitive(fromPort, toPort, hasRange, proto); exposed {
			fp.Hardening.HasPermissiveIngress = true
			fp.Hardening.HasWeakAccessControl = true
			exempt, exemptNote := lookupExemptionLines(exempts, lineNo, parentLine)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("tf-sg-ingress:%s:%s:%s", label, strings.Join(publicMatched, ","), portDesc)),
				RuleID:      policy.RuleHardeningAccess,
				File:        relPath,
				Line:        lineNo,
				Message:     fmt.Sprintf("Permissive security group ingress on %s allows %s to %s", label, strings.Join(publicMatched, ", "), portDesc),
				Remediation: "Restrict ingress CIDRs to RFC1918/explicit corporate ranges, a bastion/VPN security group, or AWS SSM Session Manager / zero-trust identity proxy.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})
			return
		}
		return
	}

	if (hasRestrictedCIDR || hasSourceSG) && allowPositive {
		fp.Hardening.HasStrictAuthOrMTLS = true
	}
}

func scanTFAzureNSG(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	for idx, sub := range hclSubBlocks(blkBody, lang, src, "security_rule") {
		_, _, subBody := hclBlockHeader(sub, lang, src)
		if subBody == nil {
			continue
		}
		ruleLine := int(sub.StartPoint().Row) + 1
		ruleLabel := fmt.Sprintf("azurerm_network_security_group.%s[%d]", resName, idx)
		if rName, ok := hclBodyFirstStaticString(subBody, lang, src, "name"); ok && rName != "" {
			ruleLabel = fmt.Sprintf("azurerm_network_security_group.%s.%s", resName, rName)
		}
		evalTFAzureNSGRuleBody(relPath, ruleLabel, ruleLine, startLine, subBody, lang, src, exempts, fp, isTest, allowPositive)
	}
}

func scanTFAzureNSGRule(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	evalTFAzureNSGRuleBody(relPath, "azurerm_network_security_rule."+resName, startLine, startLine, blkBody, lang, src, exempts, fp, isTest, allowPositive)
}

func evalTFAzureNSGRuleBody(relPath, label string, lineNo, parentLine int, body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	dir, _ := hclBodyFirstStaticString(body, lang, src, "direction")
	access, _ := hclBodyFirstStaticString(body, lang, src, "access")
	if !strings.EqualFold(dir, "Inbound") || !strings.EqualFold(access, "Allow") {
		return
	}

	var sources []string
	for _, attrName := range []string{"source_address_prefix", "source_address_prefixes"} {
		for _, a := range hclBodyAttrs(body, lang, src, attrName) {
			if vals, ok := hclExprStaticStrings(a.expr, lang, src); ok {
				sources = append(sources, vals...)
			}
		}
	}

	var publicMatched []string
	hasRestricted := false
	for _, s := range sources {
		if isPublicCIDR(s) {
			publicMatched = append(publicMatched, s)
		} else if strings.TrimSpace(s) != "" {
			hasRestricted = true
		}
	}

	var portSpecs []string
	for _, attrName := range []string{"destination_port_range", "destination_port_ranges"} {
		for _, a := range hclBodyAttrs(body, lang, src, attrName) {
			if vals, ok := hclExprStaticStrings(a.expr, lang, src); ok {
				portSpecs = append(portSpecs, vals...)
			}
		}
	}

	if len(publicMatched) > 0 {
		for _, ps := range portSpecs {
			if portDesc, exposed := portSpecExposesSensitive(ps); exposed {
				fp.Hardening.HasPermissiveIngress = true
				fp.Hardening.HasWeakAccessControl = true
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, parentLine)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("tf-az-nsg:%s:%s:%s", label, strings.Join(publicMatched, ","), portDesc)),
					RuleID:      policy.RuleHardeningAccess,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Permissive Azure NSG inbound rule %s allows %s to %s", label, strings.Join(publicMatched, ", "), portDesc),
					Remediation: "Restrict `source_address_prefix` / `source_address_prefixes` to private VNet/RFC1918 CIDRs or explicit trusted IP ranges.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
				return
			}
		}
		return
	}

	if hasRestricted && allowPositive {
		fp.Hardening.HasStrictAuthOrMTLS = true
	}
}

func scanTFGCPFirewall(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	if disabled, ok := hclBodyFirstStaticBool(blkBody, lang, src, "disabled"); ok && disabled {
		return
	}
	if dir, ok := hclBodyFirstStaticString(blkBody, lang, src, "direction"); ok && strings.EqualFold(dir, "EGRESS") {
		return
	}
	allowBlocks := hclSubBlocks(blkBody, lang, src, "allow")
	if len(allowBlocks) == 0 {
		return
	}

	var sources []string
	for _, a := range hclBodyAttrs(blkBody, lang, src, "source_ranges") {
		if vals, ok := hclExprStaticStrings(a.expr, lang, src); ok {
			sources = append(sources, vals...)
		}
	}
	var publicMatched []string
	hasRestricted := false
	for _, s := range sources {
		if isPublicCIDR(s) {
			publicMatched = append(publicMatched, s)
		} else if strings.TrimSpace(s) != "" {
			hasRestricted = true
		}
	}
	if hclBodyHasNonEmptyAttr(blkBody, lang, src, "source_tags") || hclBodyHasNonEmptyAttr(blkBody, lang, src, "source_service_accounts") {
		hasRestricted = true
	}

	if len(publicMatched) > 0 {
		for _, ab := range allowBlocks {
			_, _, abBody := hclBlockHeader(ab, lang, src)
			if abBody == nil {
				continue
			}
			proto, _ := hclBodyFirstStaticString(abBody, lang, src, "protocol")
			var ports []string
			for _, a := range hclBodyAttrs(abBody, lang, src, "ports") {
				if vals, ok := hclExprStaticStrings(a.expr, lang, src); ok {
					ports = append(ports, vals...)
				}
			}
			exposedDesc := ""
			if strings.EqualFold(proto, "all") || len(ports) == 0 {
				exposedDesc = fmt.Sprintf("all ports (protocol %s)", proto)
			} else {
				for _, ps := range ports {
					if desc, ok := portSpecExposesSensitive(ps); ok {
						exposedDesc = desc
						break
					}
				}
			}
			if exposedDesc != "" {
				fp.Hardening.HasPermissiveIngress = true
				fp.Hardening.HasWeakAccessControl = true
				lineNo := int(ab.StartPoint().Row) + 1
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, startLine)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("tf-gcp-fw:%s:%s:%s", resName, strings.Join(publicMatched, ","), exposedDesc)),
					RuleID:      policy.RuleHardeningAccess,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Permissive GCP firewall %q allows %s to %s", resName, strings.Join(publicMatched, ", "), exposedDesc),
					Remediation: "Restrict `source_ranges` to RFC1918/IAP (`35.235.240.0/20`) ranges or `source_service_accounts`.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
				return
			}
		}
		return
	}

	if hasRestricted && allowPositive {
		fp.Hardening.HasStrictAuthOrMTLS = true
	}
}

// --- Terraform IAM Policy Document & JSON/jsonencode IAM Policies ---

func scanTFIAMPolicyDocumentData(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	stmts := hclSubBlocks(blkBody, lang, src, "statement")
	if len(stmts) == 0 {
		return
	}
	hadViolation := false
	for idx, st := range stmts {
		_, _, stBody := hclBlockHeader(st, lang, src)
		if stBody == nil {
			continue
		}
		stLine := int(st.StartPoint().Row) + 1
		effect, hasEffect := hclBodyFirstStaticString(stBody, lang, src, "effect")
		if hasEffect && !strings.EqualFold(effect, "Allow") {
			continue
		}

		var actions, resources []string
		for _, a := range hclBodyAttrs(stBody, lang, src, "actions") {
			if vals, ok := hclExprStaticStrings(a.expr, lang, src); ok {
				actions = append(actions, vals...)
			}
		}
		for _, a := range hclBodyAttrs(stBody, lang, src, "resources") {
			if vals, ok := hclExprStaticStrings(a.expr, lang, src); ok {
				resources = append(resources, vals...)
			}
		}

		hasWildcardPrincipal := false
		for _, pBlk := range hclSubBlocks(stBody, lang, src, "principals") {
			_, _, pBody := hclBlockHeader(pBlk, lang, src)
			if pBody == nil {
				continue
			}
			pType, _ := hclBodyFirstStaticString(pBody, lang, src, "type")
			for _, a := range hclBodyAttrs(pBody, lang, src, "identifiers") {
				if vals, ok := hclExprStaticStrings(a.expr, lang, src); ok {
					for _, id := range vals {
						if strings.TrimSpace(id) == "*" && (pType == "" || pType == "*" || strings.EqualFold(pType, "AWS")) {
							hasWildcardPrincipal = true
						}
					}
				}
			}
		}
		hasCondition := len(hclSubBlocks(stBody, lang, src, "condition")) > 0

		if sliceContainsStar(actions) && sliceContainsStar(resources) {
			hadViolation = true
			emitIAMWildcardFinding(relPath, fmt.Sprintf("data.aws_iam_policy_document.%s[%d]", resName, idx), "action-resource", stLine, startLine,
				fmt.Sprintf("IAM policy document %q statement #%d grants wildcard `Effect: Allow` with `Action: \"*\"` and `Resource: \"*\"`", resName, idx+1),
				exempts, fp, isTest)
		}
		if hasWildcardPrincipal && !hasCondition {
			hadViolation = true
			emitIAMWildcardFinding(relPath, fmt.Sprintf("data.aws_iam_policy_document.%s[%d]", resName, idx), "principal", stLine, startLine,
				fmt.Sprintf("IAM policy document %q statement #%d grants `Principal: \"*\"` without a `Condition` constraint", resName, idx+1),
				exempts, fp, isTest)
		}
	}
	if !hadViolation && allowPositive {
		fp.Hardening.HasStrictAuthOrMTLS = true
	}
}

func scanTFIAMPolicyAttr(relPath, resType, resName string, startLine int, blkBody *gotreesitter.Node, attrName string, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	for _, a := range hclBodyAttrs(blkBody, lang, src, attrName) {
		if rawJSON, ok := hclExprStaticString(a.expr, lang, src); ok {
			var doc any
			if err := json.Unmarshal([]byte(rawJSON), &doc); err == nil {
				evalIAMPolicyDoc(relPath, resType+"."+resName, a.lineNo, startLine, doc, exempts, fp, isTest, allowPositive)
			}
			continue
		}
		if val, ok := hclExprToAny(a.expr, lang, src, 0); ok {
			evalIAMPolicyDoc(relPath, resType+"."+resName, a.lineNo, startLine, val, exempts, fp, isTest, allowPositive)
		}
	}
}

func evalIAMPolicyDoc(relPath, label string, lineNo, parentLine int, doc any, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	m, ok := doc.(map[string]any)
	if !ok {
		return
	}
	rawStmts, ok := jsonMapLookup(m, "Statement")
	if !ok {
		return
	}
	var stmts []map[string]any
	switch v := rawStmts.(type) {
	case []any:
		for _, elem := range v {
			if sm, okM := elem.(map[string]any); okM {
				stmts = append(stmts, sm)
			}
		}
	case map[string]any:
		stmts = append(stmts, v)
	}
	if len(stmts) == 0 {
		return
	}

	hadViolation := false
	for idx, st := range stmts {
		effRaw, hasEff := jsonMapLookup(st, "Effect")
		if hasEff {
			if effStr, okStr := effRaw.(string); okStr && !strings.EqualFold(strings.TrimSpace(effStr), "Allow") {
				continue
			}
		}

		actions := extractAnyStringSlice(st, "Action")
		resources := extractAnyStringSlice(st, "Resource")
		hasWildcardPrincipal := iamPrincipalIsWildcard(st)
		hasCondition := iamHasCondition(st)

		if sliceContainsStar(actions) && sliceContainsStar(resources) {
			hadViolation = true
			emitIAMWildcardFinding(relPath, fmt.Sprintf("%s[%d]", label, idx), "action-resource", lineNo, parentLine,
				fmt.Sprintf("IAM policy %q statement #%d grants wildcard `Effect: Allow` with `Action: \"*\"` and `Resource: \"*\"`", label, idx+1),
				exempts, fp, isTest)
		}
		if hasWildcardPrincipal && !hasCondition {
			hadViolation = true
			emitIAMWildcardFinding(relPath, fmt.Sprintf("%s[%d]", label, idx), "principal", lineNo, parentLine,
				fmt.Sprintf("IAM policy %q statement #%d grants `Principal: \"*\"` without a `Condition` constraint", label, idx+1),
				exempts, fp, isTest)
		}
	}
	if !hadViolation && allowPositive {
		fp.Hardening.HasStrictAuthOrMTLS = true
	}
}

func emitIAMWildcardFinding(relPath, label, kind string, lineNo, parentLine int, msg string, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	fp.Hardening.HasWeakAccessControl = true
	exempt, exemptNote := lookupExemptionLines(exempts, lineNo, parentLine)
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("iam-wildcard:%s:%s", label, kind)),
		RuleID:      policy.RuleHardeningAccess,
		File:        relPath,
		Line:        maxLine(lineNo, 1),
		Message:     msg,
		Remediation: "Apply least-privilege IAM permissions with explicit actions, scoped resource ARNs, and explicit principals or strict `Condition` keys (e.g. `aws:PrincipalOrgID`, `aws:SourceArn`).",
		Severity:    model.SeverityError,
		Posture:     model.PostureQuantumVulnerable,
		Exempted:    exempt,
		ExemptNote:  exemptNote,
		IsTest:      isTest,
	})
}

func extractAnyStringSlice(m map[string]any, key string) []string {
	raw, ok := jsonMapLookup(m, key)
	if !ok || raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, elem := range v {
			if s, okS := elem.(string); okS {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func iamPrincipalIsWildcard(st map[string]any) bool {
	raw, ok := jsonMapLookup(st, "Principal")
	if !ok || raw == nil {
		return false
	}
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v) == "*"
	case map[string]any:
		for k, pv := range v {
			kl := strings.ToLower(strings.TrimSpace(k))
			if kl != "aws" && kl != "*" {
				continue
			}
			switch inner := pv.(type) {
			case string:
				if strings.TrimSpace(inner) == "*" {
					return true
				}
			case []any:
				for _, elem := range inner {
					if s, okS := elem.(string); okS && strings.TrimSpace(s) == "*" {
						return true
					}
				}
			}
		}
	}
	return false
}

func iamHasCondition(st map[string]any) bool {
	raw, ok := jsonMapLookup(st, "Condition")
	if !ok || raw == nil {
		return false
	}
	if cm, okM := raw.(map[string]any); okM {
		return len(cm) > 0
	}
	return false
}

func sliceContainsStar(items []string) bool {
	for _, s := range items {
		if strings.TrimSpace(s) == "*" {
			return true
		}
	}
	return false
}

func hclBodyFirstStaticInt(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string) (int, bool) {
	for _, a := range hclBodyAttrs(body, lang, src, name) {
		if v, ok := hclEvalStaticNumber(a.expr, lang, src); ok {
			return int(v), true
		}
	}
	return 0, false
}

// --- CloudFormation Pillar 4: Security Groups & Wildcard Cloud IAM (YAML & JSON) ---

func scanCFNYAMLAccessHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		docAllowPositive := !yamlNodeHasDuplicateKeys(root)
		resNode := yamlMappingValue(root, "Resources")
		if resNode == nil || resNode.Kind != yaml.MappingNode {
			continue
		}

		for i := 0; i+1 < len(resNode.Content); i += 2 {
			resKeyNode := resolveYAMLAlias(resNode.Content[i])
			resName := ""
			if resKeyNode != nil {
				resName = strings.TrimSpace(resKeyNode.Value)
			}
			resBody := resolveYAMLAlias(resNode.Content[i+1])
			if resBody == nil || resBody.Kind != yaml.MappingNode {
				continue
			}
			typeNode := yamlMappingValue(resBody, "Type")
			typeVal, ok := yamlPlainStringScalar(typeNode)
			if !ok {
				continue
			}
			props := resolveYAMLAlias(yamlMappingValue(resBody, "Properties"))
			if props == nil || props.Kind != yaml.MappingNode {
				continue
			}
			condState := evalCFNYAMLResourceCondition(root, resBody)
			allowPositive := docAllowPositive && cfnCondAllowsPositive(condState)
			parentLine := maxLine(typeNode.Line, resBody.Line)

			switch {
			case strings.EqualFold(typeVal, "AWS::EC2::SecurityGroup"):
				if ing := yamlMappingValue(props, "SecurityGroupIngress"); ing != nil && ing.Kind == yaml.SequenceNode {
					for idx, elem := range ing.Content {
						rule := resolveYAMLAlias(elem)
						if rule != nil && rule.Kind == yaml.MappingNode {
							evalCFNSGIngressRule(relPath, fmt.Sprintf("%s[%d]", resName, idx), maxLine(rule.Line, parentLine), parentLine, rule, exempts, fp, isTest, allowPositive)
						}
					}
				}
			case strings.EqualFold(typeVal, "AWS::EC2::SecurityGroupIngress"):
				evalCFNSGIngressRule(relPath, resName, parentLine, parentLine, props, exempts, fp, isTest, allowPositive)
			case strings.EqualFold(typeVal, "AWS::IAM::Policy"),
				strings.EqualFold(typeVal, "AWS::IAM::ManagedPolicy"),
				strings.EqualFold(typeVal, "AWS::S3::BucketPolicy"),
				strings.EqualFold(typeVal, "AWS::SQS::QueuePolicy"),
				strings.EqualFold(typeVal, "AWS::SNS::TopicPolicy"):
				evalCFNYAMLIAMPolicyNode(relPath, resName, parentLine, yamlMappingValue(props, "PolicyDocument"), exempts, fp, isTest, allowPositive)
			case strings.EqualFold(typeVal, "AWS::KMS::Key"):
				evalCFNYAMLIAMPolicyNode(relPath, resName, parentLine, yamlMappingValue(props, "KeyPolicy"), exempts, fp, isTest, allowPositive)
			case strings.EqualFold(typeVal, "AWS::IAM::Role"),
				strings.EqualFold(typeVal, "AWS::IAM::User"),
				strings.EqualFold(typeVal, "AWS::IAM::Group"):
				if assume := yamlMappingValue(props, "AssumeRolePolicyDocument"); assume != nil {
					evalCFNYAMLIAMPolicyNode(relPath, resName+".AssumeRolePolicyDocument", parentLine, assume, exempts, fp, isTest, allowPositive)
				}
				if pols := yamlMappingValue(props, "Policies"); pols != nil && pols.Kind == yaml.SequenceNode {
					for idx, elem := range pols.Content {
						pm := resolveYAMLAlias(elem)
						if pm != nil && pm.Kind == yaml.MappingNode {
							evalCFNYAMLIAMPolicyNode(relPath, fmt.Sprintf("%s.Policies[%d]", resName, idx), maxLine(pm.Line, parentLine), yamlMappingValue(pm, "PolicyDocument"), exempts, fp, isTest, allowPositive)
						}
					}
				}
			}
		}
	}
}

func evalCFNSGIngressRule(relPath, label string, lineNo, parentLine int, rule *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	var cidrs []string
	if v, ok := yamlPlainStringScalar(yamlMappingValue(rule, "CidrIp")); ok && v != "" {
		cidrs = append(cidrs, v)
	}
	if v, ok := yamlPlainStringScalar(yamlMappingValue(rule, "CidrIpv6")); ok && v != "" {
		cidrs = append(cidrs, v)
	}
	hasSourceSG := yamlHasNonEmptyValue(yamlMappingValue(rule, "SourceSecurityGroupId")) ||
		yamlHasNonEmptyValue(yamlMappingValue(rule, "SourceSecurityGroupName"))

	proto, _ := yamlPlainStringScalar(yamlMappingValue(rule, "IpProtocol"))
	fromPort, hasFrom := yamlPlainIntScalar(yamlMappingValue(rule, "FromPort"))
	toPort, hasTo := yamlPlainIntScalar(yamlMappingValue(rule, "ToPort"))

	var publicMatched []string
	hasRestricted := false
	for _, c := range cidrs {
		if isPublicCIDR(c) {
			publicMatched = append(publicMatched, c)
		} else {
			hasRestricted = true
		}
	}

	if len(publicMatched) > 0 {
		if portDesc, exposed := portRangeExposesSensitive(fromPort, toPort, hasFrom && hasTo, proto); exposed {
			fp.Hardening.HasPermissiveIngress = true
			fp.Hardening.HasWeakAccessControl = true
			exempt, exemptNote := lookupExemptionLines(exempts, lineNo, parentLine)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("cfn-sg-ingress:%s:%s:%s", label, strings.Join(publicMatched, ","), portDesc)),
				RuleID:      policy.RuleHardeningAccess,
				File:        relPath,
				Line:        lineNo,
				Message:     fmt.Sprintf("Permissive CloudFormation security group ingress %q allows %s to %s", label, strings.Join(publicMatched, ", "), portDesc),
				Remediation: "Restrict `CidrIp` / `CidrIpv6` to private/trusted CIDRs or reference a `SourceSecurityGroupId`.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})
			return
		}
		return
	}

	if (hasRestricted || hasSourceSG) && allowPositive {
		fp.Hardening.HasStrictAuthOrMTLS = true
	}
}

func evalCFNYAMLIAMPolicyNode(relPath, label string, parentLine int, polNode *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	polNode = resolveYAMLAlias(polNode)
	if polNode == nil {
		return
	}
	if polNode.Kind == yaml.ScalarNode {
		if raw, ok := yamlPlainStringScalar(polNode); ok {
			var doc any
			if err := json.Unmarshal([]byte(raw), &doc); err == nil {
				evalIAMPolicyDoc(relPath, label, maxLine(polNode.Line, parentLine), parentLine, doc, exempts, fp, isTest, allowPositive)
			}
		}
		return
	}
	if doc := yamlNodeToAny(polNode, make(map[*yaml.Node]bool), 0); doc != nil {
		evalIAMPolicyDoc(relPath, label, maxLine(polNode.Line, parentLine), parentLine, doc, exempts, fp, isTest, allowPositive)
	}
}

func yamlNodeToAny(node *yaml.Node, active map[*yaml.Node]bool, depth int) any {
	if node == nil || depth > maxHardeningYAMLDepth {
		return nil
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return nil
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		return yamlNodeToAny(node.Alias, active, depth+1)
	}
	switch node.Kind {
	case yaml.DocumentNode:
		if len(node.Content) > 0 {
			return yamlNodeToAny(node.Content[0], active, depth+1)
		}
		return nil
	case yaml.MappingNode:
		out := make(map[string]any, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			if k == nil || k.Kind != yaml.ScalarNode {
				continue
			}
			out[k.Value] = yamlNodeToAny(node.Content[i+1], active, depth+1)
		}
		return out
	case yaml.SequenceNode:
		out := make([]any, 0, len(node.Content))
		for _, ch := range node.Content {
			out = append(out, yamlNodeToAny(ch, active, depth+1))
		}
		return out
	case yaml.ScalarNode:
		if node.Tag == "!!null" {
			return nil
		}
		if b, ok := yamlPlainBoolScalar(node); ok {
			return b
		}
		return node.Value
	default:
		return nil
	}
}

// --- Istio PeerAuthentication Pillar 4 ---

func scanIstioPeerAuthAccessHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		apiVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "apiVersion"))
		kindVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "kind"))
		if !strings.Contains(strings.ToLower(apiVal), "istio.io/") || !strings.EqualFold(kindVal, "PeerAuthentication") {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		spec := yamlMappingValue(root, "spec")
		if spec == nil || spec.Kind != yaml.MappingNode {
			continue
		}
		resName := k8sMetadataName(root, "peerauthentication")

		if mtls := yamlMappingValue(spec, "mtls"); mtls != nil && mtls.Kind == yaml.MappingNode {
			if modeNode := yamlMappingValue(mtls, "mode"); modeNode != nil {
				if mode, ok := yamlPlainStringScalar(modeNode); ok {
					evalIstioHardeningMTLSMode(relPath, resName, "", modeNode.Line, mtls.Line, mode, exempts, fp, isTest, allowPositive)
				}
			}
		}
		if portMap := yamlMappingValue(spec, "portLevelMtls"); portMap != nil && portMap.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(portMap.Content); i += 2 {
				portKey := resolveYAMLAlias(portMap.Content[i])
				portVal := resolveYAMLAlias(portMap.Content[i+1])
				portLabel := ""
				if portKey != nil {
					portLabel = strings.TrimSpace(portKey.Value)
				}
				if modeNode := yamlMappingValue(portVal, "mode"); modeNode != nil {
					if mode, ok := yamlPlainStringScalar(modeNode); ok {
						evalIstioHardeningMTLSMode(relPath, resName, portLabel, modeNode.Line, portVal.Line, mode, exempts, fp, isTest, allowPositive)
					}
				}
			}
		}
	}
}

func evalIstioHardeningMTLSMode(relPath, resName, portLabel string, lineNo, parentLine int, mode string, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	upper := strings.ToUpper(strings.TrimSpace(mode))
	switch upper {
	case "STRICT":
		if allowPositive {
			fp.Hardening.HasStrictAuthOrMTLS = true
		}
	case "PERMISSIVE", "DISABLE":
		fp.Hardening.HasWeakAccessControl = true
		exempt, exemptNote := lookupExemptionLines(exempts, lineNo, parentLine)
		target := resName
		if portLabel != "" {
			target = resName + ":" + portLabel
		}
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("istio-mtls:%s:%s", target, upper)),
			RuleID:      policy.RuleHardeningAccess,
			File:        relPath,
			Line:        maxLine(lineNo, 1),
			Message:     fmt.Sprintf("Istio PeerAuthentication %q sets mTLS mode to %s (allows unauthenticated plaintext traffic)", target, upper),
			Remediation: "Set `spec.mtls.mode: STRICT` (and remove `PERMISSIVE` / `DISABLE` port-level overrides) to enforce mutual TLS.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

// --- Nginx Pillar 4: mTLS & Sensitive Location Auth ---

func scanNginxAccessHardening(relPath string, rootDirs crossplane.Directives, parseOK bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	var walk func(list crossplane.Directives, inheritedAuth bool)
	walk = func(list crossplane.Directives, inheritedAuth bool) {
		scopeAuth := inheritedAuth || nginxScopeHasAuth(list)
		for _, d := range list {
			if d == nil || d.IsComment() {
				continue
			}
			name := strings.ToLower(d.Directive)
			if !d.IsBlock() {
				switch name {
				case "ssl_verify_client":
					if len(d.Args) == 0 {
						continue
					}
					val := strings.ToLower(strings.TrimSpace(d.Args[0]))
					switch val {
					case "on":
						if parseOK {
							fp.Hardening.HasStrictAuthOrMTLS = true
						}
					case "off", "optional_no_ca":
						fp.Hardening.HasWeakAccessControl = true
						exempt, exemptNote := exempts.lookup(d.Line)
						fp.Findings = append(fp.Findings, model.Finding{
							Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("nginx-ssl-verify-client:%d:%s", d.Line, val)),
							RuleID:      policy.RuleHardeningAccess,
							File:        relPath,
							Line:        maxLine(d.Line, 1),
							Message:     fmt.Sprintf("Nginx sets `ssl_verify_client %s` (client certificate authentication disabled or unverified)", val),
							Remediation: "Set `ssl_verify_client on;` with a trusted `ssl_client_certificate` CA bundle for mTLS endpoints.",
							Severity:    model.SeverityError,
							Posture:     model.PostureQuantumVulnerable,
							Exempted:    exempt,
							ExemptNote:  exemptNote,
							IsTest:      isTest,
						})
					}
				case "auth_request":
					if len(d.Args) > 0 && !strings.EqualFold(strings.TrimSpace(d.Args[0]), "off") {
						if parseOK {
							fp.Hardening.HasStrictAuthOrMTLS = true
						}
					}
				}
				continue
			}

			switch name {
			case "location":
				locPath := extractNginxLocationPath(d.Args)
				locProtected := scopeAuth || nginxScopeHasAuth(d.Block)
				if isSensitiveEndpointPath(locPath) {
					if locProtected {
						if parseOK {
							fp.Hardening.HasStrictAuthOrMTLS = true
						}
					} else {
						fp.Hardening.HasWeakAccessControl = true
						exempt, exemptNote := exempts.lookup(d.Line)
						fp.Findings = append(fp.Findings, model.Finding{
							Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("nginx-sensitive-loc:%d:%s", d.Line, locPath)),
							RuleID:      policy.RuleHardeningAccess,
							File:        relPath,
							Line:        maxLine(d.Line, 1),
							Message:     fmt.Sprintf("Nginx sensitive location %q lacks identity authentication (`auth_request`, `auth_basic`, `ssl_verify_client on`, or `deny all`)", locPath),
							Remediation: "Protect sensitive locations with `auth_request`, `auth_basic`, `ssl_verify_client on;`, or `allow <trusted-cidr>; deny all;`.",
							Severity:    model.SeverityError,
							Posture:     model.PostureQuantumVulnerable,
							Exempted:    exempt,
							ExemptNote:  exemptNote,
							IsTest:      isTest,
						})
					}
				}
				walk(d.Block, locProtected)
			default:
				walk(d.Block, scopeAuth)
			}
		}
	}
	walk(rootDirs, false)
}

func extractNginxLocationPath(args []string) string {
	switch len(args) {
	case 0:
		return ""
	case 1:
		return args[0]
	default:
		// First arg may be modifier: =, ~, ~*, ^~
		switch args[0] {
		case "=", "~", "~*", "^~":
			return args[1]
		default:
			return args[0]
		}
	}
}

func nginxScopeHasAuth(list crossplane.Directives) bool {
	for _, d := range list {
		if d == nil || d.IsComment() || d.IsBlock() || len(d.Args) == 0 {
			continue
		}
		arg0 := strings.ToLower(strings.TrimSpace(d.Args[0]))
		switch strings.ToLower(d.Directive) {
		case "auth_request":
			if arg0 != "" && arg0 != "off" {
				return true
			}
		case "auth_basic":
			if arg0 != "" && arg0 != "off" {
				return true
			}
		case "ssl_verify_client":
			if arg0 == "on" {
				return true
			}
		case "deny":
			if arg0 == "all" {
				return true
			}
		}
	}
	return false
}

// --- Envoy Pillar 4: DownstreamTlsContext mTLS & jwt_authn / ext_authz ---

func scanEnvoyAccessHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		active := make(map[*yaml.Node]bool)
		ctxIdx := 0
		walkEnvoyAccessNode(relPath, root, 0, active, &ctxIdx, exempts, fp, isTest, allowPositive)
	}
}

func walkEnvoyAccessNode(relPath string, node *yaml.Node, depth int, active map[*yaml.Node]bool, ctxIdx *int, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	if node == nil || depth > maxHardeningYAMLDepth {
		return
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		walkEnvoyAccessNode(relPath, node.Alias, depth+1, active, ctxIdx, exempts, fp, isTest, allowPositive)
		return
	}

	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			walkEnvoyAccessNode(relPath, ch, depth+1, active, ctxIdx, exempts, fp, isTest, allowPositive)
		}
	case yaml.MappingNode:
		// Detect Envoy jwt_authn or ext_authz HTTP filters.
		if isEnvoyAuthFilter(node) && allowPositive {
			fp.Hardening.HasStrictAuthOrMTLS = true
		}

		// Inspect DownstreamTlsContext require_client_certificate.
		if reqNode := findEnvoyRequireClientCert(node); reqNode != nil {
			*ctxIdx++
			if reqVal, ok := extractEnvoyBoolValue(reqNode); ok {
				if reqVal {
					if allowPositive {
						fp.Hardening.HasStrictAuthOrMTLS = true
					}
				} else {
					fp.Hardening.HasWeakAccessControl = true
					lineNo := maxLine(reqNode.Line, node.Line)
					exempt, exemptNote := lookupExemptionLines(exempts, lineNo, node.Line)
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("envoy-mtls:%d:false", *ctxIdx)),
						RuleID:      policy.RuleHardeningAccess,
						File:        relPath,
						Line:        lineNo,
						Message:     fmt.Sprintf("Envoy DownstreamTlsContext #%d sets `require_client_certificate: false` (mTLS disabled)", *ctxIdx),
						Remediation: "Set `require_client_certificate: true` with a trusted `validation_context` (or enforce `envoy.filters.http.jwt_authn` / `ext_authz`).",
						Severity:    model.SeverityError,
						Posture:     model.PostureQuantumVulnerable,
						Exempted:    exempt,
						ExemptNote:  exemptNote,
						IsTest:      isTest,
					})
				}
			}
		}

		for i := 0; i+1 < len(node.Content); i += 2 {
			walkEnvoyAccessNode(relPath, node.Content[i+1], depth+1, active, ctxIdx, exempts, fp, isTest, allowPositive)
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
}

func findEnvoyRequireClientCert(m *yaml.Node) *yaml.Node {
	if req := yamlMappingValue(m, "require_client_certificate"); req != nil {
		return req
	}
	return yamlMappingValue(m, "requireClientCertificate")
}

func extractEnvoyBoolValue(node *yaml.Node) (bool, bool) {
	node = resolveYAMLAlias(node)
	if node == nil {
		return false, false
	}
	if b, ok := yamlPlainBoolScalar(node); ok {
		return b, true
	}
	if node.Kind == yaml.MappingNode {
		return yamlPlainBoolScalar(yamlMappingValue(node, "value"))
	}
	return false, false
}

func isEnvoyAuthFilter(m *yaml.Node) bool {
	checkToken := func(s string) bool {
		l := strings.ToLower(strings.TrimSpace(s))
		return strings.Contains(l, "jwt_authn") || strings.Contains(l, "ext_authz")
	}
	if name, ok := yamlPlainStringScalar(yamlMappingValue(m, "name")); ok && checkToken(name) {
		return true
	}
	for _, k := range []string{"typed_config", "typedConfig"} {
		if tc := yamlMappingValue(m, k); tc != nil && tc.Kind == yaml.MappingNode {
			if t, ok := yamlPlainStringScalar(yamlMappingValue(tc, "@type")); ok && checkToken(t) {
				return true
			}
		}
	}
	return false
}

// --- Kubernetes Ingress Pillar 4: Sensitive Paths Auth Annotations ---

func scanK8sIngressAccessHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		kindNode := yamlMappingValue(root, "kind")
		kindVal, ok := yamlPlainStringScalar(kindNode)
		if !ok || !strings.EqualFold(kindVal, "Ingress") {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		meta := yamlMappingValue(root, "metadata")
		anns := yamlMappingValue(meta, "annotations")
		name := k8sMetadataName(root, "ingress")

		hasAuthAnn := false
		if anns != nil && anns.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(anns.Content); i += 2 {
				k := resolveYAMLAlias(anns.Content[i])
				v := resolveYAMLAlias(anns.Content[i+1])
				if k == nil || k.Kind != yaml.ScalarNode {
					continue
				}
				val, hasVal := yamlPlainStringScalar(v)
				if !hasVal || strings.TrimSpace(val) == "" || strings.EqualFold(val, "none") || strings.EqualFold(val, "off") {
					continue
				}
				keySuffix := strings.ToLower(strings.TrimSpace(k.Value))
				if slash := strings.LastIndexByte(keySuffix, '/'); slash >= 0 {
					keySuffix = keySuffix[slash+1:]
				}
				switch keySuffix {
				case "auth-url", "auth-type", "auth-tls-secret", "auth-signin":
					hasAuthAnn = true
				}
			}
		}

		if hasAuthAnn && allowPositive {
			fp.Hardening.HasStrictAuthOrMTLS = true
		}

		spec := yamlMappingValue(root, "spec")
		rules := yamlMappingValue(spec, "rules")
		if rules == nil || rules.Kind != yaml.SequenceNode {
			continue
		}
		for _, ruleElem := range rules.Content {
			ruleMap := resolveYAMLAlias(ruleElem)
			httpNode := yamlMappingValue(ruleMap, "http")
			pathsNode := yamlMappingValue(httpNode, "paths")
			if pathsNode == nil || pathsNode.Kind != yaml.SequenceNode {
				continue
			}
			for _, pElem := range pathsNode.Content {
				pMap := resolveYAMLAlias(pElem)
				pNode := yamlMappingValue(pMap, "path")
				pVal, okP := yamlPlainStringScalar(pNode)
				if !okP || !isSensitiveEndpointPath(pVal) {
					continue
				}
				if hasAuthAnn {
					continue
				}
				fp.Hardening.HasWeakAccessControl = true
				lineNo := maxLine(pNode.Line, kindNode.Line)
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, kindNode.Line)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("k8s-ingress-auth:%s:%s", name, pVal)),
					RuleID:      policy.RuleHardeningAccess,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Kubernetes Ingress %q exposes sensitive path %q without authentication annotations", name, pVal),
					Remediation: "Configure ingress authentication annotations (`auth-url`, `auth-type`, `auth-tls-secret`, or `auth-signin`) or remove sensitive paths from external Ingress exposure.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}
		}
	}
}
