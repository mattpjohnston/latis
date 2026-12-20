package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/odvcencio/gotreesitter"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

type sgPortCIDRAggregator struct {
	cidrsByPort   map[int][]string
	flaggedByPort map[int]bool
}

func newSGPortCIDRAggregator() *sgPortCIDRAggregator {
	return &sgPortCIDRAggregator{
		cidrsByPort:   make(map[int][]string),
		flaggedByPort: make(map[int]bool),
	}
}

func (a *sgPortCIDRAggregator) record(ports []int, cidrs []string, flagged bool) {
	if a == nil || len(ports) == 0 {
		return
	}
	for _, sp := range ports {
		if flagged {
			a.flaggedByPort[sp] = true
			continue
		}
		if len(cidrs) > 0 {
			a.cidrsByPort[sp] = append(a.cidrsByPort[sp], cidrs...)
		}
	}
}

func (a *sgPortCIDRAggregator) firstUnflaggedInternetCoveredPort(pol policy.Policy) (int, []string, bool) {
	if a == nil {
		return 0, nil, false
	}
	for _, sp := range pol.EffectiveHardeningSensitivePorts() {
		if a.flaggedByPort[sp] {
			continue
		}
		if cs := a.cidrsByPort[sp]; len(cs) > 0 && policy.CIDRListCoversInternet(cs) {
			return sp, cs, true
		}
	}
	return 0, nil, false
}

// --- Terraform Pillar 4: Security Groups, Firewalls & Wildcard Cloud IAM ---

type tfIAMPolicyDocRef struct {
	body      *gotreesitter.Node
	startLine int
}

func collectTFIAMPolicyDocBodies(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) map[string]tfIAMPolicyDocRef {
	if root == nil {
		return nil
	}
	var docs map[string]tfIAMPolicyDocRef
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkType != "data" || len(labels) < 2 || labels[0] != "aws_iam_policy_document" || blkBody == nil {
			continue
		}
		if docs == nil {
			docs = make(map[string]tfIAMPolicyDocRef)
		}
		docs[labels[1]] = tfIAMPolicyDocRef{
			body:      blkBody,
			startLine: int(blk.StartPoint().Row) + 1,
		}
	}
	return docs
}

func scanTerraformAccessHardening(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	locals, localsBudgetExceeded := collectTFFileLocalsWithBudget(root, lang, src)
	if localsBudgetExceeded {
		allowPositive = false
		fp.Hardening.HasWeakAccessControl = true
		lineNo := 1
		if root != nil {
			lineNo = maxLine(int(root.StartPoint().Row)+1, 1)
		}
		exempt, exemptNote := lookupExemptionLines(exempts, lineNo, 1)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, "tf-access:locals-budget-exceeded"),
			RuleID:      policy.RuleHardeningAccess,
			File:        relPath,
			Line:        lineNo,
			Message:     fmt.Sprintf("Terraform locals evaluation exceeded the maximum node visit budget (%d) during IAM/access analysis (possible multiplicative local DAG); failing closed", maxScannerYAMLNodeVisits),
			Remediation: "Simplify deeply nested or multiplicative Terraform `locals` DAGs / `jsonencode(...)` expressions so access controls can be verified deterministically.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
	scope := hclEvalScope{locals: locals}
	docBodies := collectTFIAMPolicyDocBodies(root, lang, src)
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkBody == nil || len(labels) < 2 {
			continue
		}
		resType, resName := labels[0], labels[1]
		startLine := int(blk.StartPoint().Row) + 1
		blockAllowPositive := allowPositive && !hclBodyCountIsZero(blkBody, lang, src)

		if blkType == "data" && resType == "aws_iam_policy_document" {
			scanTFIAMPolicyDocumentDataWithDocs(relPath, resName, startLine, blkBody, lang, src, scope, docBodies, nil, pol, exempts, fp, isTest, blockAllowPositive)
			continue
		}
		if blkType != "resource" {
			continue
		}

		switch resType {
		case "aws_security_group":
			scanTFAWSSecurityGroup(relPath, resName, startLine, blkBody, lang, src, scope, pol, exempts, fp, isTest, blockAllowPositive)
		case "aws_security_group_rule":
			scanTFAWSSecurityGroupRule(relPath, resName, startLine, blkBody, lang, src, scope, pol, exempts, fp, isTest, blockAllowPositive)
		case "aws_vpc_security_group_ingress_rule":
			scanTFAWSVPCSGIngressRule(relPath, resName, startLine, blkBody, lang, src, scope, pol, exempts, fp, isTest, blockAllowPositive)
		case "azurerm_network_security_group":
			scanTFAzureNSG(relPath, resName, startLine, blkBody, lang, src, scope, pol, exempts, fp, isTest, blockAllowPositive)
		case "azurerm_network_security_rule":
			scanTFAzureNSGRule(relPath, resName, startLine, blkBody, lang, src, scope, pol, exempts, fp, isTest, blockAllowPositive)
		case "google_compute_firewall":
			scanTFGCPFirewall(relPath, resName, startLine, blkBody, lang, src, scope, pol, exempts, fp, isTest, blockAllowPositive)
		case "aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy",
			"aws_s3_bucket_policy", "aws_sqs_queue_policy", "aws_sns_topic_policy", "aws_kms_key":
			scanTFIAMPolicyAttr(relPath, resType+"."+resName, "tf-iam-strict:"+resType+"."+resName, startLine, blkBody, "policy", lang, src, scope, pol, exempts, fp, isTest, blockAllowPositive)
		case "aws_iam_role":
			scanTFAWSIAMRole(relPath, resType, resName, startLine, blkBody, lang, src, scope, pol, exempts, fp, isTest, blockAllowPositive)
		}
	}
}

func hclExprIsIAMPolicyDocJSONRef(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	parts, ok := hclExtractAttrPath(expr, lang, src)
	return ok && len(parts) == 4 && parts[0] == "data" && parts[1] == "aws_iam_policy_document" && parts[3] == "json"
}

func scanTFAWSIAMRole(relPath, resType, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest, blockAllowPositive bool) {
	var dynFP model.FilePosture
	dynUnresolved := false

	for dynIdx, dyn := range hclSubBlocks(blkBody, lang, src, "dynamic") {
		_, dynLabels, dynBody := hclBlockHeader(dyn, lang, src)
		if dynBody == nil || len(dynLabels) == 0 || dynLabels[0] != "inline_policy" {
			continue
		}
		contents := hclSubBlocks(dynBody, lang, src, "content")
		if len(contents) == 0 {
			dynUnresolved = true
			continue
		}
		iterName := "inline_policy"
		iterUnresolved := false
		if customIter, present, resolved := hclBodyDynamicIteratorName(dynBody, lang, src, scope); present {
			if resolved && customIter != "" {
				iterName = customIter
			} else {
				iterUnresolved = true
				dynUnresolved = true
			}
		}
		forEachAttrs := hclBodyAttrs(dynBody, lang, src, "for_each")
		if !iterUnresolved && len(forEachAttrs) > 0 {
			if items, forEachResolved, ok := hclExprResolveForEachDetailed(forEachAttrs[0].expr, lang, src, scope); ok {
				if !forEachResolved {
					dynUnresolved = true
				}
				itemAllowPositive := blockAllowPositive && forEachResolved
				seenOpaqueUnresolved := false
				for _, item := range items {
					if item.unresolved && item.val.isUnresolved {
						if seenOpaqueUnresolved {
							continue
						}
						seenOpaqueUnresolved = true
					}
					parentScope := scope
					iterScope := hclEvalScope{
						parent:     &parentScope,
						locals:     scope.locals,
						iterName:   iterName,
						hasIterVal: true,
						iterKey:    item.key,
						iterVal:    item.val,
					}
					for _, contentBlk := range contents {
						_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
						if contentBody == nil {
							dynUnresolved = true
							continue
						}
						inlineKey := fmt.Sprintf("inline_policy.dynamic[%d][%s]", dynIdx, item.key)
						if inName, present, resolved := hclBodyFirstStaticStringInScope(contentBody, lang, src, "name", iterScope); present && resolved && inName != "" {
							inlineKey = fmt.Sprintf("inline_policy.dynamic[%d].%s", dynIdx, inName)
						}
						cLine := int(contentBlk.StartPoint().Row) + 1
						policyAttrs := hclBodyAttrs(contentBody, lang, src, "policy")
						if len(policyAttrs) == 0 {
							dynUnresolved = true
							continue
						}
						var itemFP model.FilePosture
						scanTFIAMPolicyAttr(relPath, resType+"."+resName+"."+inlineKey, "tf-iam-strict:"+resType+"."+resName+"."+inlineKey, cLine, contentBody, "policy", lang, src, iterScope, pol, exempts, &itemFP, isTest, itemAllowPositive)
						if len(itemFP.Findings) > 0 {
							dynFP.Findings = append(dynFP.Findings, itemFP.Findings...)
						}
						if itemFP.Hardening.HasWeakAccessControl {
							dynFP.Hardening.HasWeakAccessControl = true
						}
						for _, ctrl := range itemFP.Hardening.AuthControls {
							dynFP.Hardening.AddAuthControl(ctrl)
						}
						if !itemFP.Hardening.HasStrictAuthOrMTLS && len(itemFP.Findings) == 0 && !itemFP.Hardening.HasWeakAccessControl {
							allDocRefs := true
							for _, pa := range policyAttrs {
								if !hclExprIsIAMPolicyDocJSONRef(pa.expr, lang, src) {
									allDocRefs = false
									break
								}
							}
							if !allDocRefs {
								dynUnresolved = true
							}
						}
					}
				}
				continue
			}
		}
		// Unresolved or omitted for_each: still inspect content.policy for static wildcards,
		// and fail closed by withholding tf-iam-strict across the aws_iam_role.
		dynUnresolved = true
		for _, contentBlk := range contents {
			_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
			if contentBody == nil {
				continue
			}
			inlineKey := fmt.Sprintf("inline_policy.dynamic[%d]", dynIdx)
			if inName, present, resolved := hclBodyFirstStaticStringInScope(contentBody, lang, src, "name", scope); present && resolved && inName != "" {
				inlineKey = fmt.Sprintf("inline_policy.dynamic[%d].%s", dynIdx, inName)
			}
			cLine := int(contentBlk.StartPoint().Row) + 1
			scanTFIAMPolicyAttr(relPath, resType+"."+resName+"."+inlineKey, "tf-iam-strict:"+resType+"."+resName+"."+inlineKey, cLine, contentBody, "policy", lang, src, scope, pol, exempts, &dynFP, isTest, false)
		}
	}

	roleAllowPositive := blockAllowPositive && !dynUnresolved
	scanTFIAMPolicyAttr(relPath, resType+"."+resName, "tf-iam-strict:"+resType+"."+resName+".assume_role_policy", startLine, blkBody, "assume_role_policy", lang, src, scope, pol, exempts, fp, isTest, roleAllowPositive)
	for subIdx, sub := range hclSubBlocks(blkBody, lang, src, "inline_policy") {
		_, _, subBody := hclBlockHeader(sub, lang, src)
		inlineKey := fmt.Sprintf("inline_policy[%d]", subIdx)
		if inName, ok := hclBodyFirstStaticString(subBody, lang, src, "name"); ok && inName != "" {
			inlineKey = "inline_policy." + inName
		}
		scanTFIAMPolicyAttr(relPath, resType+"."+resName+"."+inlineKey, "tf-iam-strict:"+resType+"."+resName+"."+inlineKey, int(sub.StartPoint().Row)+1, subBody, "policy", lang, src, scope, pol, exempts, fp, isTest, roleAllowPositive)
	}
	if len(dynFP.Findings) > 0 {
		fp.Findings = append(fp.Findings, dynFP.Findings...)
	}
	if dynFP.Hardening.HasWeakAccessControl {
		fp.Hardening.HasWeakAccessControl = true
	}
	if roleAllowPositive {
		for _, ctrl := range dynFP.Hardening.AuthControls {
			fp.Hardening.AddAuthControl(ctrl)
		}
	}
}

type sgRuleEvalOutcome struct {
	restricted  bool
	violation   bool
	unresolved  bool
	overlyBroad bool
}

func scanTFAWSSecurityGroup(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	agg := newSGPortCIDRAggregator()
	var sgOutcome sgRuleEvalOutcome
	mergeOutcome := func(o sgRuleEvalOutcome) {
		sgOutcome.restricted = sgOutcome.restricted || o.restricted
		sgOutcome.violation = sgOutcome.violation || o.violation
		sgOutcome.unresolved = sgOutcome.unresolved || o.unresolved
		sgOutcome.overlyBroad = sgOutcome.overlyBroad || o.overlyBroad
	}
	for idx, ing := range hclSubBlocks(blkBody, lang, src, "ingress") {
		_, _, ingBody := hclBlockHeader(ing, lang, src)
		if ingBody == nil {
			continue
		}
		ingLine := int(ing.StartPoint().Row) + 1
		mergeOutcome(evalTFAWSIngressBody(relPath, fmt.Sprintf("aws_security_group.%s[%d]", resName, idx), ingLine, startLine, ingBody, lang, src, scope, pol, agg, exempts, fp, isTest, allowPositive, false))
	}
	for dynIdx, dyn := range hclSubBlocks(blkBody, lang, src, "dynamic") {
		_, dynLabels, dynBody := hclBlockHeader(dyn, lang, src)
		if dynBody == nil || len(dynLabels) == 0 || dynLabels[0] != "ingress" {
			continue
		}
		contents := hclSubBlocks(dynBody, lang, src, "content")
		if len(contents) == 0 {
			continue
		}
		iterName := "ingress"
		iterUnresolved := false
		if customIter, present, resolved := hclBodyDynamicIteratorName(dynBody, lang, src, scope); present {
			if resolved && customIter != "" {
				iterName = customIter
			} else {
				iterUnresolved = true
			}
		}
		forEachAttrs := hclBodyAttrs(dynBody, lang, src, "for_each")
		if !iterUnresolved && len(forEachAttrs) > 0 {
			if items, forEachResolved, ok := hclExprResolveForEachDetailed(forEachAttrs[0].expr, lang, src, scope); ok {
				if !forEachResolved {
					sgOutcome.unresolved = true
				}
				itemAllowPositive := allowPositive && forEachResolved
				seenOpaqueUnresolved := false
				for _, item := range items {
					if item.unresolved && item.val.isUnresolved {
						if seenOpaqueUnresolved {
							continue
						}
						seenOpaqueUnresolved = true
					}
					parentScope := scope
					iterScope := hclEvalScope{
						parent:     &parentScope,
						locals:     scope.locals,
						iterName:   iterName,
						hasIterVal: true,
						iterKey:    item.key,
						iterVal:    item.val,
					}
					for _, contentBlk := range contents {
						_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
						if contentBody == nil {
							continue
						}
						cLine := int(contentBlk.StartPoint().Row) + 1
						mergeOutcome(evalTFAWSIngressBody(relPath, fmt.Sprintf("aws_security_group.%s.dynamic[%d][%s]", resName, dynIdx, item.key), cLine, startLine, contentBody, lang, src, iterScope, pol, agg, exempts, fp, isTest, itemAllowPositive, false))
					}
				}
				continue
			}
		}
		// Unresolved or omitted for_each: still inspect content for static permissive ingress,
		// but never credit HasStrictAuthOrMTLS from an unresolved dynamic block.
		sgOutcome.unresolved = true
		for _, contentBlk := range contents {
			_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
			if contentBody == nil {
				continue
			}
			cLine := int(contentBlk.StartPoint().Row) + 1
			mergeOutcome(evalTFAWSIngressBody(relPath, fmt.Sprintf("aws_security_group.%s.dynamic[%d]", resName, dynIdx), cLine, startLine, contentBody, lang, src, scope, pol, agg, exempts, fp, isTest, false, false))
		}
	}
	if sp, cs, ok := agg.firstUnflaggedInternetCoveredPort(pol); ok {
		sgOutcome.violation = true
		portDesc := fmt.Sprintf("port %d", sp)
		fp.Hardening.HasPermissiveIngress = true
		fp.Hardening.HasWeakAccessControl = true
		exempt, exemptNote := lookupExemptionLines(exempts, startLine, startLine)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("tf-sg-ingress:aws_security_group.%s:split:%s", resName, portDesc)),
			RuleID:      policy.RuleHardeningAccess,
			File:        relPath,
			Line:        startLine,
			Message:     fmt.Sprintf("Permissive security group ingress on aws_security_group.%s covers full internet via combined CIDRs (%s) to %s", resName, strings.Join(cs, ", "), portDesc),
			Remediation: "Restrict ingress CIDRs to RFC1918/explicit corporate ranges, a bastion/VPN security group, or AWS SSM Session Manager / zero-trust identity proxy.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
	if sgOutcome.restricted && !sgOutcome.violation && !sgOutcome.unresolved && !sgOutcome.overlyBroad && allowPositive {
		fp.Hardening.AddAuthControl("tf-sg-restricted:aws_security_group." + resName)
	}
}

func scanTFAWSSecurityGroupRule(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	ruleType, present, resolved := hclBodyFirstStaticStringInScope(blkBody, lang, src, "type", scope)
	if !present || !resolved || !strings.EqualFold(ruleType, "ingress") {
		return
	}
	evalTFAWSIngressBody(relPath, "aws_security_group_rule."+resName, startLine, startLine, blkBody, lang, src, scope, pol, nil, exempts, fp, isTest, allowPositive, true)
}

func scanTFAWSVPCSGIngressRule(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	evalTFAWSIngressBody(relPath, "aws_vpc_security_group_ingress_rule."+resName, startLine, startLine, blkBody, lang, src, scope, pol, nil, exempts, fp, isTest, allowPositive, true)
}

func evalTFAWSIngressBody(relPath, label string, lineNo, parentLine int, body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, pol policy.Policy, agg *sgPortCIDRAggregator, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive, emitControl bool) sgRuleEvalOutcome {
	var cidrs []string
	hasUnresolved := false
	for _, attrName := range []string{"cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"} {
		for _, a := range hclBodyAttrs(body, lang, src, attrName) {
			vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
			cidrs = append(cidrs, vals...)
			if !resolved {
				hasUnresolved = true
			}
		}
	}
	hasSourceSG := hclBodyHasUnconditionalNonEmptyAttr(body, lang, src, "security_groups") ||
		hclBodyHasUnconditionalNonEmptyAttr(body, lang, src, "source_security_group_id") ||
		hclBodyHasUnconditionalNonEmptyAttr(body, lang, src, "referenced_security_group_id")
	hasSelf, selfOK := hclBodyFirstStaticBool(body, lang, src, "self")
	if selfOK && hasSelf {
		hasSourceSG = true
	}

	proto, protoPresent, protoResolved := hclBodyFirstStaticStringInScope(body, lang, src, "protocol", scope)
	if !protoPresent {
		proto, protoPresent, protoResolved = hclBodyFirstStaticStringInScope(body, lang, src, "ip_protocol", scope)
	}
	if protoPresent && !protoResolved {
		if protoNum, _, numOK := hclBodyFirstStaticIntInScope(body, lang, src, "protocol", scope); numOK {
			proto = strconv.Itoa(protoNum)
		} else if protoNum, _, numOK := hclBodyFirstStaticIntInScope(body, lang, src, "ip_protocol", scope); numOK {
			proto = strconv.Itoa(protoNum)
		} else {
			hasUnresolved = true
		}
	}

	fromPort, fromPresent, hasFrom := hclBodyFirstStaticIntInScope(body, lang, src, "from_port", scope)
	if fromPresent && !hasFrom {
		hasUnresolved = true
	}
	toPort, toPresent, hasTo := hclBodyFirstStaticIntInScope(body, lang, src, "to_port", scope)
	if toPresent && !hasTo {
		hasUnresolved = true
	}
	hasRange := hasFrom && hasTo
	exposedPorts := pol.SensitivePortsExposedByRange(fromPort, toPort, hasRange, proto)

	var publicMatched []string
	hasRestrictedCIDR := false
	hasOverlyBroadCIDR := false
	for _, c := range cidrs {
		if policy.IsPublicCIDR(c) {
			publicMatched = append(publicMatched, c)
		} else if t := strings.TrimSpace(c); t != "" {
			if _, err := netip.ParsePrefix(t); err != nil {
				hasUnresolved = true
			} else if pol.IsOverlyBroadCIDR(t) {
				hasOverlyBroadCIDR = true
			} else {
				hasRestrictedCIDR = true
			}
		}
	}
	if len(publicMatched) == 0 && policy.CIDRListCoversInternet(cidrs) {
		for _, c := range cidrs {
			if t := strings.TrimSpace(c); t != "" {
				publicMatched = append(publicMatched, t)
			}
		}
	}

	if len(publicMatched) > 0 {
		if portDesc, exposed := pol.PortRangeExposesSensitive(fromPort, toPort, hasRange, proto); exposed {
			agg.record(exposedPorts, cidrs, true)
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
			return sgRuleEvalOutcome{violation: true, unresolved: hasUnresolved}
		}
		return sgRuleEvalOutcome{unresolved: hasUnresolved}
	}

	agg.record(exposedPorts, cidrs, false)

	restricted := ((hasRestrictedCIDR || hasSourceSG) && !hasOverlyBroadCIDR) && !hasUnresolved
	if restricted && allowPositive && emitControl {
		fp.Hardening.AddAuthControl("tf-sg-restricted:" + label)
	}
	return sgRuleEvalOutcome{
		restricted:  restricted,
		unresolved:  hasUnresolved,
		overlyBroad: hasOverlyBroadCIDR,
	}
}

func scanTFAzureNSG(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	agg := newSGPortCIDRAggregator()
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
		evalTFAzureNSGRuleBody(relPath, ruleLabel, ruleLine, startLine, subBody, lang, src, scope, pol, agg, exempts, fp, isTest, allowPositive)
	}
	if sp, cs, ok := agg.firstUnflaggedInternetCoveredPort(pol); ok {
		portDesc := fmt.Sprintf("port %d", sp)
		fp.Hardening.HasPermissiveIngress = true
		fp.Hardening.HasWeakAccessControl = true
		exempt, exemptNote := lookupExemptionLines(exempts, startLine, startLine)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("tf-az-nsg:azurerm_network_security_group.%s:split:%s", resName, portDesc)),
			RuleID:      policy.RuleHardeningAccess,
			File:        relPath,
			Line:        startLine,
			Message:     fmt.Sprintf("Permissive Azure NSG azurerm_network_security_group.%s covers full internet via combined prefixes (%s) to %s", resName, strings.Join(cs, ", "), portDesc),
			Remediation: "Restrict `source_address_prefix` / `source_address_prefixes` to private VNet/RFC1918 CIDRs or explicit trusted IP ranges.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

func scanTFAzureNSGRule(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	evalTFAzureNSGRuleBody(relPath, "azurerm_network_security_rule."+resName, startLine, startLine, blkBody, lang, src, scope, pol, nil, exempts, fp, isTest, allowPositive)
}

func evalTFAzureNSGRuleBody(relPath, label string, lineNo, parentLine int, body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, pol policy.Policy, agg *sgPortCIDRAggregator, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	dir, _, _ := hclBodyFirstStaticStringInScope(body, lang, src, "direction", scope)
	access, _, _ := hclBodyFirstStaticStringInScope(body, lang, src, "access", scope)
	if !strings.EqualFold(dir, "Inbound") || !strings.EqualFold(access, "Allow") {
		return
	}

	var sources []string
	hasUnresolved := false
	for _, attrName := range []string{"source_address_prefix", "source_address_prefixes"} {
		for _, a := range hclBodyAttrs(body, lang, src, attrName) {
			vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
			sources = append(sources, vals...)
			if !resolved {
				hasUnresolved = true
			}
		}
	}

	var publicMatched []string
	hasRestricted := false
	hasOverlyBroad := false
	for _, s := range sources {
		if policy.IsPublicCIDR(s) {
			publicMatched = append(publicMatched, s)
		} else if t := strings.TrimSpace(s); t != "" {
			if _, err := netip.ParsePrefix(t); err == nil {
				if pol.IsOverlyBroadCIDR(t) {
					hasOverlyBroad = true
				} else {
					hasRestricted = true
				}
			} else if addr, errAddr := netip.ParseAddr(t); (errAddr == nil && !addr.IsUnspecified()) ||
				strings.EqualFold(t, "VirtualNetwork") || strings.EqualFold(t, "AzureLoadBalancer") {
				hasRestricted = true
			} else {
				hasUnresolved = true
			}
		}
	}
	if len(publicMatched) == 0 && policy.CIDRListCoversInternet(sources) {
		for _, s := range sources {
			if t := strings.TrimSpace(s); t != "" {
				publicMatched = append(publicMatched, t)
			}
		}
	}

	var portSpecs []string
	for _, attrName := range []string{"destination_port_range", "destination_port_ranges"} {
		for _, a := range hclBodyAttrs(body, lang, src, attrName) {
			vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
			portSpecs = append(portSpecs, vals...)
			if !resolved {
				hasUnresolved = true
			}
		}
	}

	var exposedPorts []int
	for _, ps := range portSpecs {
		exposedPorts = append(exposedPorts, pol.SensitivePortsExposedBySpec(ps)...)
	}

	if len(publicMatched) > 0 {
		for _, ps := range portSpecs {
			if portDesc, exposed := pol.PortSpecExposesSensitive(ps); exposed {
				agg.record(exposedPorts, sources, true)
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

	agg.record(exposedPorts, sources, false)

	if hasRestricted && !hasOverlyBroad && !hasUnresolved && allowPositive {
		fp.Hardening.AddAuthControl("azure-nsg-restricted:" + label)
	}
}

func scanTFGCPFirewall(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	if disabled, ok := hclBodyFirstStaticBool(blkBody, lang, src, "disabled"); ok && disabled {
		return
	}
	if dir, _, resolved := hclBodyFirstStaticStringInScope(blkBody, lang, src, "direction", scope); resolved && strings.EqualFold(dir, "EGRESS") {
		return
	}
	allowBlocks := hclSubBlocks(blkBody, lang, src, "allow")
	if len(allowBlocks) == 0 {
		return
	}

	var sources []string
	hasUnresolved := false
	for _, a := range hclBodyAttrs(blkBody, lang, src, "source_ranges") {
		vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
		sources = append(sources, vals...)
		if !resolved {
			hasUnresolved = true
		}
	}
	var publicMatched []string
	hasRestricted := false
	hasOverlyBroad := false
	for _, s := range sources {
		if policy.IsPublicCIDR(s) {
			publicMatched = append(publicMatched, s)
		} else if t := strings.TrimSpace(s); t != "" {
			if _, err := netip.ParsePrefix(t); err != nil {
				hasUnresolved = true
			} else if pol.IsOverlyBroadCIDR(t) {
				hasOverlyBroad = true
			} else {
				hasRestricted = true
			}
		}
	}
	if len(publicMatched) == 0 && policy.CIDRListCoversInternet(sources) {
		for _, s := range sources {
			if t := strings.TrimSpace(s); t != "" {
				publicMatched = append(publicMatched, t)
			}
		}
	}
	if hclBodyHasUnconditionalNonEmptyAttr(blkBody, lang, src, "source_tags") || hclBodyHasUnconditionalNonEmptyAttr(blkBody, lang, src, "source_service_accounts") {
		hasRestricted = true
	}

	if len(publicMatched) > 0 {
		for _, ab := range allowBlocks {
			_, _, abBody := hclBlockHeader(ab, lang, src)
			if abBody == nil {
				continue
			}
			proto, _, _ := hclBodyFirstStaticStringInScope(abBody, lang, src, "protocol", scope)
			var ports []string
			for _, a := range hclBodyAttrs(abBody, lang, src, "ports") {
				vals, _ := hclExprResolveStringsInScope(a.expr, lang, src, scope)
				ports = append(ports, vals...)
			}
			exposedDesc := ""
			if isGCPICMPProtocol(proto) && len(ports) == 0 {
				continue
			}
			if strings.EqualFold(proto, "all") || len(ports) == 0 {
				exposedDesc = fmt.Sprintf("all ports (protocol %s)", proto)
			} else {
				for _, ps := range ports {
					if desc, ok := pol.PortSpecExposesSensitive(ps); ok {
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

	if hasRestricted && !hasOverlyBroad && !hasUnresolved && allowPositive {
		fp.Hardening.AddAuthControl("gcp-fw-restricted:" + resName)
	}
}

func isGCPICMPProtocol(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "icmp", "ipv6-icmp", "icmpv6", "1", "58":
		return true
	default:
		return false
	}
}

// --- Terraform IAM Policy Document & JSON/jsonencode IAM Policies ---

func scanTFIAMPolicyDocumentDataWithDocs(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, docBodies map[string]tfIAMPolicyDocRef, visited map[string]bool, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	stmts := hclSubBlocks(blkBody, lang, src, "statement")
	dynBlks := hclSubBlocks(blkBody, lang, src, "dynamic")
	hasPolicyDocAttrs := false
	for _, attrName := range []string{"override_policy_documents", "source_policy_documents", "override_json", "source_json"} {
		if len(hclBodyAttrs(blkBody, lang, src, attrName)) > 0 {
			hasPolicyDocAttrs = true
			break
		}
	}
	if len(stmts) == 0 && len(dynBlks) == 0 && !hasPolicyDocAttrs {
		return
	}

	hadViolation := false
	hasUnresolved := false
	hadNotResource := false
	hasAnyPolicyContent := len(stmts) > 0

	for idx, st := range stmts {
		_, _, stBody := hclBlockHeader(st, lang, src)
		if stBody == nil {
			continue
		}
		stLine := int(st.StartPoint().Row) + 1
		v, u, nr := evalTFIAMStatementBody(relPath, resName, fmt.Sprintf("data.aws_iam_policy_document.%s[%d]", resName, idx), idx+1, stLine, startLine, stBody, lang, src, scope, pol, exempts, fp, isTest)
		hadViolation = hadViolation || v
		hasUnresolved = hasUnresolved || u
		hadNotResource = hadNotResource || nr
	}

	for dynIdx, dyn := range dynBlks {
		_, dynLabels, dynBody := hclBlockHeader(dyn, lang, src)
		if dynBody == nil || len(dynLabels) == 0 {
			hasUnresolved = true
			continue
		}
		if dynLabels[0] != "statement" {
			hasUnresolved = true
			continue
		}
		contents := hclSubBlocks(dynBody, lang, src, "content")
		if len(contents) == 0 {
			hasUnresolved = true
			continue
		}
		iterName := "statement"
		iterUnresolved := false
		if customIter, present, resolved := hclBodyDynamicIteratorName(dynBody, lang, src, scope); present {
			if resolved && customIter != "" {
				iterName = customIter
			} else {
				iterUnresolved = true
			}
		}
		forEachAttrs := hclBodyAttrs(dynBody, lang, src, "for_each")
		if !iterUnresolved && len(forEachAttrs) > 0 {
			if items, forEachResolved, ok := hclExprResolveForEachDetailed(forEachAttrs[0].expr, lang, src, scope); ok {
				if !forEachResolved {
					hasUnresolved = true
				}
				seenOpaqueUnresolved := false
				for itemIdx, item := range items {
					if item.unresolved && item.val.isUnresolved {
						if seenOpaqueUnresolved {
							continue
						}
						seenOpaqueUnresolved = true
					}
					hasAnyPolicyContent = true
					parentScope := scope
					iterScope := hclEvalScope{
						parent:     &parentScope,
						locals:     scope.locals,
						iterName:   iterName,
						hasIterVal: true,
						iterKey:    item.key,
						iterVal:    item.val,
					}
					for _, contentBlk := range contents {
						_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
						if contentBody == nil {
							continue
						}
						cLine := int(contentBlk.StartPoint().Row) + 1
						v, u, nr := evalTFIAMStatementBody(relPath, resName, fmt.Sprintf("data.aws_iam_policy_document.%s.dynamic[%d][%s]", resName, dynIdx, item.key), len(stmts)+itemIdx+1, cLine, startLine, contentBody, lang, src, iterScope, pol, exempts, fp, isTest)
						hadViolation = hadViolation || v
						hasUnresolved = hasUnresolved || u
						hadNotResource = hadNotResource || nr
					}
				}
				continue
			}
		}
		// Unresolved dynamic "statement": still walk content for static wildcards/violations,
		// and withhold tf-iam-strict credit.
		hasUnresolved = true
		for _, contentBlk := range contents {
			_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
			if contentBody == nil {
				continue
			}
			cLine := int(contentBlk.StartPoint().Row) + 1
			v, _, nr := evalTFIAMStatementBody(relPath, resName, fmt.Sprintf("data.aws_iam_policy_document.%s.dynamic[%d]", resName, dynIdx), len(stmts)+dynIdx+1, cLine, startLine, contentBody, lang, src, scope, pol, exempts, fp, isTest)
			hadViolation = hadViolation || v
			hadNotResource = hadNotResource || nr
		}
	}

	if hasPolicyDocAttrs {
		if visited == nil {
			visited = make(map[string]bool)
		}
		visited[resName] = true
		defer delete(visited, resName)
		for _, attrName := range []string{"override_policy_documents", "source_policy_documents", "override_json", "source_json"} {
			isListAttr := attrName == "override_policy_documents" || attrName == "source_policy_documents"
			for _, a := range hclBodyAttrs(blkBody, lang, src, attrName) {
				subHasContent, subViol, subUnres := evalTFIAMDocPolicyAttr(relPath, resName, attrName, isListAttr, a, startLine, lang, src, scope, docBodies, visited, pol, exempts, fp, isTest)
				hasAnyPolicyContent = hasAnyPolicyContent || subHasContent
				hadViolation = hadViolation || subViol
				hasUnresolved = hasUnresolved || subUnres
			}
		}
	}

	if hasAnyPolicyContent && !hadViolation && !hasUnresolved && !hadNotResource && allowPositive {
		fp.Hardening.AddAuthControl("tf-iam-strict:data.aws_iam_policy_document." + resName)
	}
}

func evalTFIAMDocPolicyAttr(relPath, resName, attrName string, isListAttr bool, a hclAttrMatch, startLine int, lang *gotreesitter.Language, src []byte, scope hclEvalScope, docBodies map[string]tfIAMPolicyDocRef, visited map[string]bool, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) (hasContent, hadViolation, hasUnresolved bool) {
	if a.expr == nil || a.expr.HasError() {
		return true, false, true
	}
	if hclExprIsNull(a.expr, lang, src) {
		return false, false, false
	}
	n := hclUnwrapExpr(a.expr, lang)
	if n == nil || n.HasError() {
		return true, false, true
	}
	if n.Type(lang) == "function_call" {
		var fnName string
		var argsNode *gotreesitter.Node
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			switch ch.Type(lang) {
			case "identifier":
				if fnName == "" {
					fnName = strings.TrimSpace(ch.Text(src))
				}
			case "function_arguments":
				argsNode = ch
			}
		}
		if (strings.EqualFold(fnName, "toset") || strings.EqualFold(fnName, "tolist")) && argsNode != nil && argsNode.NamedChildCount() == 1 {
			return evalTFIAMDocPolicyAttr(relPath, resName, attrName, isListAttr, hclAttrMatch{expr: argsNode.NamedChild(0), lineNo: a.lineNo}, startLine, lang, src, scope, docBodies, visited, pol, exempts, fp, isTest)
		}
	}
	if n.Type(lang) == "collection_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	if isListAttr && n.Type(lang) == "tuple" {
		elemIdx := 0
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			t := ch.Type(lang)
			if t == "tuple_start" || t == "tuple_end" {
				continue
			}
			hc, v, u := evalTFIAMDocPolicyRefElem(relPath, resName, attrName, elemIdx, ch, int(ch.StartPoint().Row)+1, startLine, lang, src, scope, docBodies, visited, pol, exempts, fp, isTest)
			hasContent = hasContent || hc
			hadViolation = hadViolation || v
			hasUnresolved = hasUnresolved || u
			elemIdx++
		}
		return hasContent, hadViolation, hasUnresolved
	}
	if isListAttr {
		if lv, ok := hclEvalLocalExpr(a.expr, lang, src, scope, 0); ok {
			if lv.isEmptyList && !lv.hasRawAny && len(lv.rawAnyVariants) == 0 && !lv.unverifiedBranches {
				return false, false, !lv.fullyResolved
			}
			seen := make(map[hardeningVariantFindingKey]int)
			evalRawOrSliceVariant := func(raw any, dupKeys, allowPos bool) (hc, v, u bool) {
				if slice, isSlice := raw.([]any); isSlice {
					for elemIdx, item := range slice {
						subLabel := fmt.Sprintf("data.aws_iam_policy_document.%s.%s[%d]", resName, attrName, elemIdx)
						var itemFP model.FilePosture
						ihc, iv, iu := evalTFIAMRawAnyPolicyDoc(relPath, subLabel, a.lineNo, startLine, item, dupKeys, allowPos, pol, exempts, &itemFP, isTest)
						mergeVariantHardeningFindings(fp, &itemFP, seen)
						hc = hc || ihc
						v = v || iv
						u = u || iu
					}
					return hc, v, u
				}
				subLabel := fmt.Sprintf("data.aws_iam_policy_document.%s.%s", resName, attrName)
				var altFP model.FilePosture
				hc, v, u = evalTFIAMRawAnyPolicyDoc(relPath, subLabel, a.lineNo, startLine, raw, dupKeys, allowPos, pol, exempts, &altFP, isTest)
				mergeVariantHardeningFindings(fp, &altFP, seen)
				return hc, v, u
			}
			if len(lv.listVals) > 0 {
				hasUnresolved = !lv.fullyResolved || lv.hasDupKeys || lv.hadDirective || lv.unverifiedBranches || len(lv.rawAnyVariants) > 0
				for elemIdx, item := range lv.listVals {
					subLabel := fmt.Sprintf("data.aws_iam_policy_document.%s.%s[%d]", resName, attrName, elemIdx)
					var itemFP model.FilePosture
					hc, v, u := evalTFIAMLocalPolicyDoc(relPath, subLabel, a.lineNo, startLine, item, pol, exempts, &itemFP, isTest)
					mergeVariantHardeningFindings(fp, &itemFP, seen)
					hasContent = hasContent || hc
					hadViolation = hadViolation || v
					hasUnresolved = hasUnresolved || u
				}
				if lv.hasRawAny {
					if _, isSlice := lv.rawAny.([]any); !isSlice {
						hc, v, u := evalRawOrSliceVariant(lv.rawAny, true, false)
						hasContent = hasContent || hc
						hadViolation = hadViolation || v
						hasUnresolved = hasUnresolved || u
					}
				}
				for _, extra := range lv.rawAnyVariants {
					ehc, ev, eu := evalRawOrSliceVariant(extra.doc, true, false)
					hasContent = hasContent || ehc
					hadViolation = hadViolation || ev
					hasUnresolved = hasUnresolved || eu
				}
				if lv.unverifiedBranches && !hadViolation {
					emitTFIAMTemplateBranchLimitFinding(relPath, fmt.Sprintf("data.aws_iam_policy_document.%s.%s", resName, attrName), a.lineNo, startLine, exempts, fp, isTest)
					hasContent = true
					hadViolation = true
					hasUnresolved = true
				}
				return hasContent, hadViolation, hasUnresolved
			}
			if lv.hasRawAny || len(lv.rawAnyVariants) > 0 {
				hasUnresolved = !lv.fullyResolved || lv.hasDupKeys || lv.hadDirective || lv.unverifiedBranches || len(lv.rawAnyVariants) > 0
				allowPos := !lv.hasDupKeys && !lv.hadDirective && !lv.unverifiedBranches && len(lv.rawAnyVariants) == 0
				if lv.hasRawAny {
					hc, v, u := evalRawOrSliceVariant(lv.rawAny, lv.hasDupKeys, allowPos)
					hasContent = hasContent || hc
					hadViolation = hadViolation || v
					hasUnresolved = hasUnresolved || u
				}
				for _, extra := range lv.rawAnyVariants {
					ehc, ev, eu := evalRawOrSliceVariant(extra.doc, true, false)
					hasContent = hasContent || ehc
					hadViolation = hadViolation || ev
					hasUnresolved = hasUnresolved || eu
				}
				if lv.unverifiedBranches && !hadViolation {
					emitTFIAMTemplateBranchLimitFinding(relPath, fmt.Sprintf("data.aws_iam_policy_document.%s.%s", resName, attrName), a.lineNo, startLine, exempts, fp, isTest)
					hasContent = true
					hadViolation = true
					hasUnresolved = true
				}
				return hasContent, hadViolation, hasUnresolved
			}
			if lv.unverifiedBranches {
				emitTFIAMTemplateBranchLimitFinding(relPath, fmt.Sprintf("data.aws_iam_policy_document.%s.%s", resName, attrName), a.lineNo, startLine, exempts, fp, isTest)
				return true, true, true
			}
		}
		if vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope); resolved {
			if len(vals) == 0 {
				return false, false, false
			}
			for elemIdx, rawJSON := range vals {
				hc, v, u := evalTFIAMInlineDocJSON(relPath, fmt.Sprintf("data.aws_iam_policy_document.%s.%s[%d]", resName, attrName, elemIdx), a.lineNo, startLine, rawJSON, true, pol, exempts, fp, isTest)
				hasContent = hasContent || hc
				hadViolation = hadViolation || v
				hasUnresolved = hasUnresolved || u
			}
			return hasContent, hadViolation, hasUnresolved
		}
		return true, false, true
	}
	return evalTFIAMDocPolicyRefElem(relPath, resName, attrName, 0, a.expr, a.lineNo, startLine, lang, src, scope, docBodies, visited, pol, exempts, fp, isTest)
}

type hardeningVariantFindingKey struct {
	ruleID model.RuleID
	file   string
	line   int
	msg    string
}

func normalizeVariantFindingMsg(msg string) string {
	const marker = " statement #"
	idx := strings.Index(msg, marker)
	if idx < 0 {
		return msg
	}
	rest := msg[idx+len(marker):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return msg
	}
	return msg[:idx+len(marker)] + rest[end:]
}

func mergeVariantHardeningFindings(dst *model.FilePosture, src *model.FilePosture, maxSeen map[hardeningVariantFindingKey]int) {
	if src.Hardening.HasWeakAccessControl {
		dst.Hardening.HasWeakAccessControl = true
	}
	if src.Hardening.HasPermissiveIngress {
		dst.Hardening.HasPermissiveIngress = true
	}
	curCount := make(map[hardeningVariantFindingKey]int, len(src.Findings))
	for _, f := range src.Findings {
		k := hardeningVariantFindingKey{
			ruleID: f.RuleID,
			file:   f.File,
			line:   f.Line,
			msg:    normalizeVariantFindingMsg(f.Message),
		}
		curCount[k]++
		if curCount[k] > maxSeen[k] {
			maxSeen[k] = curCount[k]
			dst.Findings = append(dst.Findings, f)
		}
	}
}

func evalTFIAMLocalPolicyDoc(relPath, label string, lineNo, startLine int, lv hclLocalVal, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) (hasContent, hadViolation, hasUnresolved bool) {
	switch {
	case lv.hasRawAny:
		seen := make(map[hardeningVariantFindingKey]int)
		var baseFP model.FilePosture
		hc, v, u := evalTFIAMRawAnyPolicyDoc(relPath, label, lineNo, startLine, lv.rawAny, lv.hasDupKeys, !lv.hadDirective && !lv.unverifiedBranches, pol, exempts, &baseFP, isTest)
		mergeVariantHardeningFindings(fp, &baseFP, seen)
		for _, extra := range lv.rawAnyVariants {
			var extraFP model.FilePosture
			ehc, ev, eu := evalTFIAMRawAnyPolicyDoc(relPath, label, lineNo, startLine, extra.doc, extra.hasDupKeys, false, pol, exempts, &extraFP, isTest)
			mergeVariantHardeningFindings(fp, &extraFP, seen)
			hc = hc || ehc
			v = v || ev
			u = u || eu
		}
		if lv.unverifiedBranches && !v {
			emitTFIAMTemplateBranchLimitFinding(relPath, label, lineNo, startLine, exempts, fp, isTest)
			hc = true
			v = true
			u = true
		}
		return hc, v, u || !lv.fullyResolved
	case lv.hasStr:
		seen := make(map[hardeningVariantFindingKey]int)
		var baseFP model.FilePosture
		hc, v, u := evalTFIAMInlineDocJSON(relPath, label, lineNo, startLine, lv.str, !lv.hasDupKeys && !lv.hadDirective && !lv.unverifiedBranches && len(lv.rawAnyVariants) == 0, pol, exempts, &baseFP, isTest)
		mergeVariantHardeningFindings(fp, &baseFP, seen)
		for _, extra := range lv.rawAnyVariants {
			var extraFP model.FilePosture
			ehc, ev, eu := evalTFIAMRawAnyPolicyDoc(relPath, label, lineNo, startLine, extra.doc, extra.hasDupKeys, false, pol, exempts, &extraFP, isTest)
			mergeVariantHardeningFindings(fp, &extraFP, seen)
			hc = hc || ehc
			v = v || ev
			u = u || eu
		}
		if lv.unverifiedBranches && !v {
			emitTFIAMTemplateBranchLimitFinding(relPath, label, lineNo, startLine, exempts, fp, isTest)
			return true, true, true
		}
		return hc, v, u || !lv.fullyResolved
	case lv.objVal != nil:
		var meta hclAnyMeta
		visits := 0
		anyVal, resolved, ok := hclLocalValToAnyWithMeta(lv, 0, &visits, &meta)
		unverified := lv.unverifiedBranches || meta.unverifiedBranches
		if !ok {
			if unverified {
				emitTFIAMTemplateBranchLimitFinding(relPath, label, lineNo, startLine, exempts, fp, isTest)
				return true, true, true
			}
			return true, false, true
		}
		seen := make(map[hardeningVariantFindingKey]int)
		var baseFP model.FilePosture
		hc, v, u := evalTFIAMRawAnyPolicyDoc(relPath, label, lineNo, startLine, anyVal, lv.hasDupKeys || meta.hasDupKeys, !lv.hadDirective && !meta.hadDirective && !unverified, pol, exempts, &baseFP, isTest)
		mergeVariantHardeningFindings(fp, &baseFP, seen)
		for _, extra := range meta.extraDocs {
			var extraFP model.FilePosture
			ehc, ev, eu := evalTFIAMRawAnyPolicyDoc(relPath, label, lineNo, startLine, extra.doc, extra.hasDupKeys, false, pol, exempts, &extraFP, isTest)
			mergeVariantHardeningFindings(fp, &extraFP, seen)
			hc = hc || ehc
			v = v || ev
			u = u || eu
		}
		if unverified && !v {
			emitTFIAMTemplateBranchLimitFinding(relPath, label, lineNo, startLine, exempts, fp, isTest)
			return true, true, true
		}
		return hc, v, u || !resolved
	default:
		if lv.unverifiedBranches {
			emitTFIAMTemplateBranchLimitFinding(relPath, label, lineNo, startLine, exempts, fp, isTest)
			return true, true, true
		}
		return true, false, true
	}
}

func evalTFIAMRawAnyPolicyDoc(relPath, label string, lineNo, startLine int, raw any, dupKeys, allowPositive bool, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) (hasContent, hadViolation, hasUnresolved bool) {
	switch v := raw.(type) {
	case string:
		return evalTFIAMInlineDocJSON(relPath, label, lineNo, startLine, v, allowPositive, pol, exempts, fp, isTest)
	case map[string]any:
		var subFP model.FilePosture
		evalIAMPolicyDocWithDupKeys(relPath, label, "tf-iam-sub-strict:"+label, lineNo, startLine, v, pol, exempts, &subFP, isTest, allowPositive, dupKeys)
		if len(subFP.Findings) > 0 {
			fp.Findings = append(fp.Findings, subFP.Findings...)
		}
		if subFP.Hardening.HasWeakAccessControl {
			fp.Hardening.HasWeakAccessControl = true
		}
		return true, len(subFP.Findings) > 0 || subFP.Hardening.HasWeakAccessControl, !subFP.Hardening.HasStrictAuthOrMTLS
	default:
		return true, false, true
	}
}

func evalTFIAMInlineDocJSON(relPath, label string, lineNo, startLine int, rawJSON string, allowPositive bool, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) (hasContent, hadViolation, hasUnresolved bool) {
	var doc any
	if err := json.Unmarshal([]byte(rawJSON), &doc); err != nil {
		return true, false, true
	}
	dupKeys := jsonBytesHasDuplicateCIKeys([]byte(rawJSON))
	var subFP model.FilePosture
	evalIAMPolicyDocWithDupKeys(relPath, label, "tf-iam-sub-strict:"+label, lineNo, startLine, doc, pol, exempts, &subFP, isTest, allowPositive, dupKeys)
	if len(subFP.Findings) > 0 {
		fp.Findings = append(fp.Findings, subFP.Findings...)
	}
	if subFP.Hardening.HasWeakAccessControl {
		fp.Hardening.HasWeakAccessControl = true
	}
	return true, len(subFP.Findings) > 0 || subFP.Hardening.HasWeakAccessControl, !subFP.Hardening.HasStrictAuthOrMTLS
}

func evalTFIAMDocPolicyRefElem(relPath, resName, attrName string, elemIdx int, expr *gotreesitter.Node, lineNo, startLine int, lang *gotreesitter.Language, src []byte, scope hclEvalScope, docBodies map[string]tfIAMPolicyDocRef, visited map[string]bool, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) (hasContent, hadViolation, hasUnresolved bool) {
	if expr == nil || expr.HasError() {
		return true, false, true
	}
	if hclExprIsNull(expr, lang, src) {
		return false, false, false
	}
	subLabel := fmt.Sprintf("data.aws_iam_policy_document.%s.%s[%d]", resName, attrName, elemIdx)
	if parts, ok := hclExtractAttrPath(expr, lang, src); ok && len(parts) == 4 &&
		parts[0] == "data" && parts[1] == "aws_iam_policy_document" && parts[3] == "json" {
		targetName := parts[2]
		ref, found := docBodies[targetName]
		if !found || ref.body == nil || visited[targetName] {
			return true, false, true
		}
		var checkFP model.FilePosture
		emptyExempts := newFileExemptionCache(nil)
		targetAllowPos := !hclBodyCountIsZero(ref.body, lang, src)
		scanTFIAMPolicyDocumentDataWithDocs(relPath, targetName, ref.startLine, ref.body, lang, src, scope, docBodies, visited, pol, emptyExempts, &checkFP, isTest, targetAllowPos)
		if len(checkFP.Findings) > 0 || checkFP.Hardening.HasWeakAccessControl {
			return true, true, false
		}
		if !checkFP.Hardening.HasStrictAuthOrMTLS {
			return true, false, true
		}
		return true, false, false
	}
	if rawJSON, ok := hclExprResolveStringInScope(expr, lang, src, scope); ok {
		return evalTFIAMInlineDocJSON(relPath, subLabel, lineNo, startLine, rawJSON, true, pol, exempts, fp, isTest)
	}
	if _, delegates := hclSingleInterpDelegatesToAny(expr, lang, src, scope); !delegates {
		if variants, _, hadDirective, unverifiedBranches, ok := hclRenderTemplateJSONVariantsInScope(expr, lang, src, scope); ok {
			seen := make(map[hardeningVariantFindingKey]int)
			anyContent := false
			anyViol := false
			anyUnres := hadDirective || unverifiedBranches
			for _, renderedJSON := range variants {
				var varFP model.FilePosture
				hc, v, u := evalTFIAMInlineDocJSON(relPath, subLabel, lineNo, startLine, renderedJSON, !hadDirective && !unverifiedBranches, pol, exempts, &varFP, isTest)
				mergeVariantHardeningFindings(fp, &varFP, seen)
				anyContent = anyContent || hc
				anyViol = anyViol || v
				anyUnres = anyUnres || u
			}
			if unverifiedBranches && !anyViol {
				emitTFIAMTemplateBranchLimitFinding(relPath, subLabel, lineNo, startLine, exempts, fp, isTest)
				anyContent = true
				anyViol = true
				anyUnres = true
			}
			return anyContent, anyViol, anyUnres
		}
	}
	var meta hclAnyMeta
	if val, _, ok := hclExprToAnyInScopeWithDup(expr, lang, src, scope, 0, &meta); ok {
		if rawStr, isStr := val.(string); isStr {
			var doc any
			if err := json.Unmarshal([]byte(rawStr), &doc); err == nil {
				if m, isMap := doc.(map[string]any); isMap {
					val = m
					if jsonBytesHasDuplicateCIKeys([]byte(rawStr)) {
						meta.hasDupKeys = true
					}
				}
			}
		}
		if _, isMap := val.(map[string]any); isMap {
			seen := make(map[hardeningVariantFindingKey]int)
			var baseFP model.FilePosture
			hc, v, u := evalTFIAMRawAnyPolicyDoc(relPath, subLabel, lineNo, startLine, val, meta.hasDupKeys, !meta.hadDirective && !meta.unverifiedBranches, pol, exempts, &baseFP, isTest)
			mergeVariantHardeningFindings(fp, &baseFP, seen)
			for _, extra := range meta.extraDocs {
				var extraFP model.FilePosture
				ehc, ev, eu := evalTFIAMRawAnyPolicyDoc(relPath, subLabel, lineNo, startLine, extra.doc, extra.hasDupKeys, false, pol, exempts, &extraFP, isTest)
				mergeVariantHardeningFindings(fp, &extraFP, seen)
				hc = hc || ehc
				v = v || ev
				u = u || eu
			}
			if meta.unverifiedBranches && !v {
				emitTFIAMTemplateBranchLimitFinding(relPath, subLabel, lineNo, startLine, exempts, fp, isTest)
				hc = true
				v = true
				u = true
			}
			return hc, v, u
		}
		if meta.unverifiedBranches {
			emitTFIAMTemplateBranchLimitFinding(relPath, subLabel, lineNo, startLine, exempts, fp, isTest)
			return true, true, true
		}
	} else if meta.unverifiedBranches {
		emitTFIAMTemplateBranchLimitFinding(relPath, subLabel, lineNo, startLine, exempts, fp, isTest)
		return true, true, true
	}
	return true, false, true
}

func evalTFIAMStatementBody(relPath, resName, stmtLabel string, stmtNum, stLine, startLine int, stBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) (hadViolation, hasUnresolved, hadNotResource bool) {
	// Terraform defaults aws_iam_policy_document statement effect to "Allow" when omitted.
	effect, hasEffectAttr, effectResolved := hclBodyFirstStaticStringInScope(stBody, lang, src, "effect", scope)
	if hasEffectAttr {
		switch {
		case !effectResolved:
			hasUnresolved = true
		case strings.EqualFold(effect, "Deny"):
			return false, false, false
		case !strings.EqualFold(effect, "Allow"):
			// Unrecognized Effect string: fail closed instead of silently skipping.
			hasUnresolved = true
		}
	}

	var actions, notActions, resources, notResources []string
	hasUnresolvedNotActions := false
	hasUnresolvedNotResources := false
	for _, a := range hclBodyAttrs(stBody, lang, src, "actions") {
		vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
		actions = append(actions, vals...)
		if !resolved {
			hasUnresolved = true
		}
	}
	for _, a := range hclBodyAttrs(stBody, lang, src, "not_actions") {
		vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
		notActions = append(notActions, vals...)
		if !resolved && hclExprHasNonEmptyValue(a.expr, lang, src) {
			hasUnresolved = true
			hasUnresolvedNotActions = true
		}
	}
	for _, a := range hclBodyAttrs(stBody, lang, src, "resources") {
		vals, validForStrict := hclExprResolveIAMResourcesInScope(a.expr, lang, src, scope)
		resources = append(resources, vals...)
		if !validForStrict {
			hasUnresolved = true
		}
	}
	for _, a := range hclBodyAttrs(stBody, lang, src, "not_resources") {
		vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
		notResources = append(notResources, vals...)
		if !resolved && hclExprHasNonEmptyValue(a.expr, lang, src) {
			hasUnresolved = true
			hasUnresolvedNotResources = true
		}
	}

	hasWildcardPrincipal := false
	inspectPrincipalsBody := func(pBody *gotreesitter.Node, pScope hclEvalScope) {
		if pBody == nil {
			return
		}
		pType, typePresent, typeResolved := hclBodyFirstStaticStringInScope(pBody, lang, src, "type", pScope)
		if typePresent && !typeResolved {
			hasUnresolved = true
		}
		for _, a := range hclBodyAttrs(pBody, lang, src, "identifiers") {
			vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, pScope)
			if !resolved {
				hasUnresolved = true
			}
			for _, id := range vals {
				if strings.TrimSpace(id) == "*" && (pType == "" || pType == "*" || strings.EqualFold(pType, "AWS")) {
					hasWildcardPrincipal = true
				}
			}
		}
	}
	for _, pBlk := range hclSubBlocks(stBody, lang, src, "principals") {
		_, _, pBody := hclBlockHeader(pBlk, lang, src)
		inspectPrincipalsBody(pBody, scope)
	}

	hasNotPrincipal := false
	inspectNotPrincipalsBody := func(npBody *gotreesitter.Node, npScope hclEvalScope) {
		if npBody == nil {
			return
		}
		for _, a := range hclBodyAttrs(npBody, lang, src, "identifiers") {
			vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, npScope)
			if !resolved {
				hasUnresolved = true
				if hclExprHasNonEmptyValue(a.expr, lang, src) {
					hasNotPrincipal = true
				}
			}
			for _, id := range vals {
				if strings.TrimSpace(id) != "" {
					hasNotPrincipal = true
				}
			}
		}
	}
	for _, npBlk := range hclSubBlocks(stBody, lang, src, "not_principals") {
		_, _, npBody := hclBlockHeader(npBlk, lang, src)
		inspectNotPrincipalsBody(npBody, scope)
	}

	type tfCondKey struct {
		test     string
		variable string
	}
	type tfCondGroup struct {
		test     string
		variable string
		values   []string
		tainted  bool
	}
	condGroups := make(map[tfCondKey]*tfCondGroup)
	hasUnknownDynCond := false
	inspectConditionBody := func(cBody *gotreesitter.Node, cScope hclEvalScope, fromUnresolvedDynamic bool) {
		if cBody == nil {
			if fromUnresolvedDynamic {
				hasUnknownDynCond = true
			}
			return
		}
		testOp, _, testOK := hclBodyFirstStaticStringInScope(cBody, lang, src, "test", cScope)
		varName, _, varOK := hclBodyFirstStaticStringInScope(cBody, lang, src, "variable", cScope)
		if !testOK || !varOK {
			hasUnresolved = true
			if fromUnresolvedDynamic {
				hasUnknownDynCond = true
			}
			return
		}
		k := tfCondKey{
			test:     strings.ToLower(strings.TrimSpace(testOp)),
			variable: strings.ToLower(strings.TrimSpace(varName)),
		}
		grp, exists := condGroups[k]
		if !exists {
			grp = &tfCondGroup{test: testOp, variable: varName}
			condGroups[k] = grp
		}
		if fromUnresolvedDynamic {
			grp.tainted = true
		}
		for _, a := range hclBodyAttrs(cBody, lang, src, "values") {
			vs, resolved := hclExprResolveStringsInScope(a.expr, lang, src, cScope)
			grp.values = append(grp.values, vs...)
			if !resolved {
				grp.tainted = true
				hasUnresolved = true
			}
		}
	}
	for _, cBlk := range hclSubBlocks(stBody, lang, src, "condition") {
		_, _, cBody := hclBlockHeader(cBlk, lang, src)
		inspectConditionBody(cBody, scope, false)
	}

	for _, dyn := range hclSubBlocks(stBody, lang, src, "dynamic") {
		_, dynLabels, dynBody := hclBlockHeader(dyn, lang, src)
		if dynBody == nil || len(dynLabels) == 0 {
			hasUnresolved = true
			continue
		}
		dynType := dynLabels[0]
		contents := hclSubBlocks(dynBody, lang, src, "content")
		if len(contents) == 0 {
			hasUnresolved = true
			if dynType == "condition" {
				hasUnknownDynCond = true
			}
			continue
		}
		iterName := dynType
		iterUnresolved := false
		if customIter, present, resolved := hclBodyDynamicIteratorName(dynBody, lang, src, scope); present {
			if resolved && customIter != "" {
				iterName = customIter
			} else {
				iterUnresolved = true
			}
		}
		forEachAttrs := hclBodyAttrs(dynBody, lang, src, "for_each")
		resolvedForEach := false
		forEachFullyResolved := false
		var items []hclIterItem
		if !iterUnresolved && len(forEachAttrs) > 0 {
			items, forEachFullyResolved, resolvedForEach = hclExprResolveForEachDetailed(forEachAttrs[0].expr, lang, src, scope)
		}
		if !resolvedForEach || !forEachFullyResolved {
			hasUnresolved = true
		}

		runContent := func(cBody *gotreesitter.Node, cScope hclEvalScope, unresolvedDyn bool) {
			switch dynType {
			case "principals":
				inspectPrincipalsBody(cBody, cScope)
			case "not_principals":
				inspectNotPrincipalsBody(cBody, cScope)
			case "condition":
				inspectConditionBody(cBody, cScope, unresolvedDyn)
			default:
				hasUnresolved = true
			}
		}

		if resolvedForEach {
			seenOpaqueUnresolved := false
			for _, item := range items {
				if item.unresolved && item.val.isUnresolved {
					if seenOpaqueUnresolved {
						continue
					}
					seenOpaqueUnresolved = true
				}
				parentScope := scope
				iterScope := hclEvalScope{
					parent:     &parentScope,
					locals:     scope.locals,
					iterName:   iterName,
					hasIterVal: true,
					iterKey:    item.key,
					iterVal:    item.val,
				}
				for _, contentBlk := range contents {
					_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
					runContent(contentBody, iterScope, !forEachFullyResolved)
				}
			}
		} else {
			for _, contentBlk := range contents {
				_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
				runContent(contentBody, scope, true)
			}
		}
	}

	hasCallerConstraint := false
	if !hasUnknownDynCond {
		for _, grp := range condGroups {
			if !grp.tainted && iamConditionConstrainsCaller(grp.test, grp.variable, grp.values, pol) {
				hasCallerConstraint = true
				break
			}
		}
	}

	hasNotAction := len(notActions) > 0 || hasUnresolvedNotActions
	hasNotResource := len(notResources) > 0 || hasUnresolvedNotResources

	if hasNotAction {
		hadViolation = true
		emitIAMWildcardFinding(relPath, stmtLabel, "not-action", stLine, startLine,
			fmt.Sprintf("IAM policy document %q statement #%d uses `Effect: Allow` with `not_actions` (implicitly grants all unlisted AWS actions)", resName, stmtNum),
			exempts, fp, isTest)
	}
	if hasNotResource {
		hadNotResource = true
		if sliceHasBroadIAMAction(actions) || hasNotAction {
			hadViolation = true
			emitIAMWildcardFinding(relPath, stmtLabel, "not-resource", stLine, startLine,
				fmt.Sprintf("IAM policy document %q statement #%d uses `Effect: Allow` with `not_resources` and broad/wildcard actions", resName, stmtNum),
				exempts, fp, isTest)
		}
	}
	for _, r := range resources {
		rt := strings.TrimSpace(r)
		if !iamResourceElemIsAnalyzable(rt) {
			hasUnresolved = true
		}
		if sliceContainsStar(actions) && (isTFInterpString(rt) || isWildcardAllResourcesARN(rt) || strings.HasSuffix(rt, "*")) {
			hasUnresolved = true
		}
	}
	if sliceContainsStar(actions) && (sliceContainsStar(resources) || sliceContainsWildcardAllResourcesARN(resources)) {
		hadViolation = true
		msg := fmt.Sprintf("IAM policy document %q statement #%d grants wildcard `Effect: Allow` with `Action: \"*\"` and `Resource: \"*\"`", resName, stmtNum)
		if !sliceContainsStar(resources) {
			msg = fmt.Sprintf("IAM policy document %q statement #%d grants wildcard `Effect: Allow` with `Action: \"*\"` and broad wildcard `Resource` ARN", resName, stmtNum)
		}
		emitIAMWildcardFinding(relPath, stmtLabel, "action-resource", stLine, startLine, msg, exempts, fp, isTest)
	}
	if hasNotPrincipal {
		hadViolation = true
		emitIAMWildcardFinding(relPath, stmtLabel, "not-principal", stLine, startLine,
			fmt.Sprintf("IAM policy document %q statement #%d uses `Effect: Allow` with `not_principals` (grants access to all unlisted principals including anonymous callers)", resName, stmtNum),
			exempts, fp, isTest)
	}
	if hasWildcardPrincipal && !hasCallerConstraint {
		hadViolation = true
		emitIAMWildcardFinding(relPath, stmtLabel, "principal", stLine, startLine,
			fmt.Sprintf("IAM policy document %q statement #%d grants `Principal: \"*\"` without a caller-constraining `Condition` (e.g. `aws:PrincipalOrgID`, `aws:SourceArn`, `aws:SourceIp`)", resName, stmtNum),
			exempts, fp, isTest)
	}
	return hadViolation, hasUnresolved, hadNotResource
}

func jsonBytesHasDuplicateCIKeys(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	type frame struct {
		isObj     bool
		expectKey bool
		seen      map[string]bool
	}
	var stack []frame
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{':
				if len(stack) > 0 && stack[len(stack)-1].isObj && !stack[len(stack)-1].expectKey {
					stack[len(stack)-1].expectKey = true
				}
				stack = append(stack, frame{isObj: true, expectKey: true, seen: make(map[string]bool)})
			case '}':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			case '[':
				if len(stack) > 0 && stack[len(stack)-1].isObj && !stack[len(stack)-1].expectKey {
					stack[len(stack)-1].expectKey = true
				}
				stack = append(stack, frame{isObj: false})
			case ']':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			}
			continue
		}
		if len(stack) == 0 {
			continue
		}
		top := &stack[len(stack)-1]
		if top.isObj {
			if top.expectKey {
				if s, ok := tok.(string); ok {
					kl := strings.ToLower(strings.TrimSpace(s))
					if top.seen[kl] {
						return true
					}
					top.seen[kl] = true
				}
				top.expectKey = false
			} else {
				top.expectKey = true
			}
		}
	}
}

func mapHasDuplicateCIKeys(m map[string]any) bool {
	if len(m) < 2 {
		return false
	}
	seen := make(map[string]bool, len(m))
	for k := range m {
		kl := strings.ToLower(strings.TrimSpace(k))
		if seen[kl] {
			return true
		}
		seen[kl] = true
	}
	return false
}

func scanTFIAMPolicyAttr(relPath, label, controlKey string, startLine int, blkBody *gotreesitter.Node, attrName string, lang *gotreesitter.Language, src []byte, scope hclEvalScope, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	for _, a := range hclBodyAttrs(blkBody, lang, src, attrName) {
		if rawJSON, ok := hclExprResolveStringInScope(a.expr, lang, src, scope); ok {
			var doc any
			if err := json.Unmarshal([]byte(rawJSON), &doc); err == nil {
				evalIAMPolicyDocWithDupKeys(relPath, label, controlKey, a.lineNo, startLine, doc, pol, exempts, fp, isTest, allowPositive, jsonBytesHasDuplicateCIKeys([]byte(rawJSON)))
			}
			continue
		}
		if _, delegates := hclSingleInterpDelegatesToAny(a.expr, lang, src, scope); !delegates {
			if variants, _, hadDirective, unverifiedBranches, ok := hclRenderTemplateJSONVariantsInScope(a.expr, lang, src, scope); ok {
				seen := make(map[hardeningVariantFindingKey]int)
				hadFinding := false
				for _, renderedJSON := range variants {
					var doc any
					if err := json.Unmarshal([]byte(renderedJSON), &doc); err == nil {
						var varFP model.FilePosture
						evalIAMPolicyDocWithDupKeys(relPath, label, controlKey, a.lineNo, startLine, doc, pol, exempts, &varFP, isTest, allowPositive && !hadDirective && !unverifiedBranches, jsonBytesHasDuplicateCIKeys([]byte(renderedJSON)))
						if len(varFP.Findings) > 0 || varFP.Hardening.HasWeakAccessControl {
							hadFinding = true
						}
						mergeVariantHardeningFindings(fp, &varFP, seen)
						if allowPositive && !hadDirective && !unverifiedBranches {
							for _, ctrl := range varFP.Hardening.AuthControls {
								fp.Hardening.AddAuthControl(ctrl)
							}
						}
					}
				}
				if unverifiedBranches && !hadFinding {
					emitTFIAMTemplateBranchLimitFinding(relPath, label, a.lineNo, startLine, exempts, fp, isTest)
				}
				continue
			}
		}
		var meta hclAnyMeta
		if val, _, ok := hclExprToAnyInScopeWithDup(a.expr, lang, src, scope, 0, &meta); ok {
			if rawStr, isStr := val.(string); isStr {
				var doc any
				if err := json.Unmarshal([]byte(rawStr), &doc); err == nil {
					if m, isMap := doc.(map[string]any); isMap {
						val = m
						if jsonBytesHasDuplicateCIKeys([]byte(rawStr)) {
							meta.hasDupKeys = true
						}
					}
				}
			}
			seen := make(map[hardeningVariantFindingKey]int)
			hadFinding := false
			var baseFP model.FilePosture
			evalIAMPolicyDocWithDupKeys(relPath, label, controlKey, a.lineNo, startLine, val, pol, exempts, &baseFP, isTest, allowPositive && !meta.hadDirective && !meta.unverifiedBranches, meta.hasDupKeys)
			if len(baseFP.Findings) > 0 || baseFP.Hardening.HasWeakAccessControl {
				hadFinding = true
			}
			mergeVariantHardeningFindings(fp, &baseFP, seen)
			if allowPositive && !meta.hadDirective && !meta.unverifiedBranches {
				for _, ctrl := range baseFP.Hardening.AuthControls {
					fp.Hardening.AddAuthControl(ctrl)
				}
			}
			for _, extra := range meta.extraDocs {
				var extraFP model.FilePosture
				evalIAMPolicyDocWithDupKeys(relPath, label, controlKey, a.lineNo, startLine, extra.doc, pol, exempts, &extraFP, isTest, false, extra.hasDupKeys)
				if len(extraFP.Findings) > 0 || extraFP.Hardening.HasWeakAccessControl {
					hadFinding = true
				}
				mergeVariantHardeningFindings(fp, &extraFP, seen)
			}
			if meta.unverifiedBranches && !hadFinding {
				emitTFIAMTemplateBranchLimitFinding(relPath, label, a.lineNo, startLine, exempts, fp, isTest)
			}
		} else if meta.unverifiedBranches {
			emitTFIAMTemplateBranchLimitFinding(relPath, label, a.lineNo, startLine, exempts, fp, isTest)
		}
	}
}

func hasIAMFieldTaint(raw any) bool {
	switch v := raw.(type) {
	case nil:
		return false
	case cfnIntrinsicMarker:
		return true
	case string:
		return isTFInterpString(v)
	case []any:
		for _, elem := range v {
			if hasIAMFieldTaint(elem) {
				return true
			}
		}
		return false
	case map[string]any:
		for k, mv := range v {
			if isTFInterpString(k) || hasIAMFieldTaint(mv) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func iamFieldIsStaticStrings(raw any) bool {
	switch v := raw.(type) {
	case string:
		return !isTFInterpString(v)
	case []any:
		if len(v) == 0 {
			return false
		}
		for _, elem := range v {
			s, ok := elem.(string)
			if !ok || isTFInterpString(s) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func iamResourceElemIsAnalyzable(raw any) bool {
	switch v := raw.(type) {
	case string:
		if isTFInterpString(v) {
			return isScopedTFOrARNResource(v)
		}
		trimmed := strings.TrimSpace(v)
		if trimmed == "" || !strings.HasPrefix(strings.ToLower(trimmed), "arn:") || isWildcardAllResourcesARN(trimmed) {
			return false
		}
		return true
	case cfnIntrinsicMarker:
		return v.kind == "Sub" && isScopedInterpolatedARN(v.template)
	default:
		return false
	}
}

func iamResourceHasWildcardSuffixOrInterp(raw any) bool {
	switch v := raw.(type) {
	case cfnIntrinsicMarker:
		return true
	case string:
		trimmed := strings.TrimSpace(v)
		return isTFInterpString(trimmed) || isWildcardAllResourcesARN(trimmed) || strings.HasSuffix(trimmed, "*")
	case []any:
		for _, elem := range v {
			if iamResourceHasWildcardSuffixOrInterp(elem) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func sliceContainsWildcardAllResourcesARN(items []string) bool {
	for _, s := range items {
		if isWildcardAllResourcesARN(s) {
			return true
		}
	}
	return false
}

func iamResourceFieldIsAnalyzable(raw any) bool {
	switch v := raw.(type) {
	case []any:
		if len(v) == 0 {
			return false
		}
		for _, elem := range v {
			if !iamResourceElemIsAnalyzable(elem) {
				return false
			}
		}
		return true
	default:
		return iamResourceElemIsAnalyzable(raw)
	}
}

func evalIAMPolicyDocWithDupKeys(relPath, label, controlKey string, lineNo, parentLine int, doc any, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive, policyHasDupKeys bool) {
	m, ok := doc.(map[string]any)
	if !ok {
		return
	}
	if mapHasDuplicateCIKeys(m) {
		policyHasDupKeys = true
	}
	rawStmts, ok := jsonMapLookup(m, "Statement")
	if !ok {
		return
	}
	var stmts []map[string]any
	hasUnanalyzable := policyHasDupKeys
	for k := range m {
		if isTFInterpString(k) {
			hasUnanalyzable = true
			break
		}
	}
	switch v := rawStmts.(type) {
	case []any:
		for _, elem := range v {
			if sm, okM := elem.(map[string]any); okM {
				stmts = append(stmts, sm)
			} else {
				hasUnanalyzable = true
			}
		}
	case map[string]any:
		stmts = append(stmts, v)
	}
	if len(stmts) == 0 {
		return
	}

	hadViolation := false
	hadNotResource := false
	for idx, st := range stmts {
		stmtDupKeys := policyHasDupKeys || mapHasDuplicateCIKeys(st)
		if stmtDupKeys {
			hasUnanalyzable = true
		}
		effFound := false
		effIsCleanDeny := true
		for k, v := range st {
			if isTFInterpString(k) {
				hasUnanalyzable = true
			}
			if !strings.EqualFold(strings.TrimSpace(k), "Effect") {
				continue
			}
			effFound = true
			effStr, okStr := v.(string)
			if !okStr || isTFInterpString(effStr) {
				hasUnanalyzable = true
				effIsCleanDeny = false
				continue
			}
			trimmedEff := strings.TrimSpace(effStr)
			switch {
			case strings.EqualFold(trimmedEff, "Deny"):
				// Valid explicit Deny statement.
			case strings.EqualFold(trimmedEff, "Allow"):
				effIsCleanDeny = false
			default:
				// Unrecognized Effect value (e.g. typo/bogus string): fail closed.
				hasUnanalyzable = true
				effIsCleanDeny = false
			}
		}
		if effFound && effIsCleanDeny && !stmtDupKeys {
			continue
		}
		if !effFound {
			hasUnanalyzable = true
		}

		actions := extractAnyStringSlice(st, "Action")
		notActions := extractAnyStringSlice(st, "NotAction")
		resources := extractAnyStringSlice(st, "Resource")
		notResources := extractAnyStringSlice(st, "NotResource")
		rawAction, hasRawAction := jsonMapLookup(st, "Action")
		rawNotAction, hasRawNotAction := jsonMapLookup(st, "NotAction")
		rawRes, hasRawRes := jsonMapLookup(st, "Resource")
		rawNotResource, hasRawNotResource := jsonMapLookup(st, "NotResource")
		rawPrincipal, hasRawPrincipal := jsonMapLookup(st, "Principal")
		rawNotPrincipal, hasRawNotPrincipal := jsonMapLookup(st, "NotPrincipal")
		rawCond, hasRawCond := jsonMapLookup(st, "Condition")

		hasNotAction := len(notActions) > 0 || (hasRawNotAction && rawAnyIsNonEmpty(rawNotAction))
		hasNotResource := len(notResources) > 0 || (hasRawNotResource && rawAnyIsNonEmpty(rawNotResource))

		if len(actions) == 0 && !hasNotAction {
			hasUnanalyzable = true
		}
		if hasRawAction && !iamFieldIsStaticStrings(rawAction) {
			hasUnanalyzable = true
		}
		if hasRawNotAction && hasIAMFieldTaint(rawNotAction) {
			hasUnanalyzable = true
		}
		if hasRawPrincipal {
			if hasIAMFieldTaint(rawPrincipal) {
				hasUnanalyzable = true
			}
			if pm, okPM := rawPrincipal.(map[string]any); okPM && mapHasDuplicateCIKeys(pm) {
				hasUnanalyzable = true
			}
		}
		if hasRawNotPrincipal && hasIAMFieldTaint(rawNotPrincipal) {
			hasUnanalyzable = true
		}
		if hasRawCond && hasIAMFieldTaint(rawCond) {
			hasUnanalyzable = true
		}
		if hasRawNotResource && hasIAMFieldTaint(rawNotResource) {
			hasUnanalyzable = true
		}
		if hasRawRes && !iamResourceFieldIsAnalyzable(rawRes) {
			hasUnanalyzable = true
		}
		if sliceContainsStar(actions) && hasRawRes && iamResourceHasWildcardSuffixOrInterp(rawRes) {
			hasUnanalyzable = true
		}

		hasWildcardPrincipal := iamPrincipalIsWildcard(st)
		hasNotPrincipal := iamHasNonEmptyNotPrincipal(st)
		hasCallerConstraint, condTainted := iamHasCallerConstrainingCondition(st, pol)
		if condTainted {
			hasUnanalyzable = true
		}
		if stmtDupKeys {
			hasCallerConstraint = false
		}

		if hasNotAction {
			hadViolation = true
			emitIAMWildcardFinding(relPath, fmt.Sprintf("%s[%d]", label, idx), "not-action", lineNo, parentLine,
				fmt.Sprintf("IAM policy %q statement #%d uses `Effect: Allow` with `NotAction` (implicitly grants all unlisted AWS actions)", label, idx+1),
				exempts, fp, isTest)
		}
		if hasNotResource {
			hadNotResource = true
			if sliceHasBroadIAMAction(actions) || hasNotAction {
				hadViolation = true
				emitIAMWildcardFinding(relPath, fmt.Sprintf("%s[%d]", label, idx), "not-resource", lineNo, parentLine,
					fmt.Sprintf("IAM policy %q statement #%d uses `Effect: Allow` with `NotResource` and broad/wildcard actions", label, idx+1),
					exempts, fp, isTest)
			}
		}
		if sliceContainsStar(actions) && (sliceContainsStar(resources) || sliceContainsWildcardAllResourcesARN(resources)) {
			hadViolation = true
			msg := fmt.Sprintf("IAM policy %q statement #%d grants wildcard `Effect: Allow` with `Action: \"*\"` and `Resource: \"*\"`", label, idx+1)
			if !sliceContainsStar(resources) {
				msg = fmt.Sprintf("IAM policy %q statement #%d grants wildcard `Effect: Allow` with `Action: \"*\"` and broad wildcard `Resource` ARN", label, idx+1)
			}
			emitIAMWildcardFinding(relPath, fmt.Sprintf("%s[%d]", label, idx), "action-resource", lineNo, parentLine, msg, exempts, fp, isTest)
		}
		if hasNotPrincipal {
			hadViolation = true
			emitIAMWildcardFinding(relPath, fmt.Sprintf("%s[%d]", label, idx), "not-principal", lineNo, parentLine,
				fmt.Sprintf("IAM policy %q statement #%d uses `Effect: Allow` with `NotPrincipal` (grants access to all unlisted principals including anonymous callers)", label, idx+1),
				exempts, fp, isTest)
		}
		if hasWildcardPrincipal && !hasCallerConstraint {
			hadViolation = true
			emitIAMWildcardFinding(relPath, fmt.Sprintf("%s[%d]", label, idx), "principal", lineNo, parentLine,
				fmt.Sprintf("IAM policy %q statement #%d grants `Principal: \"*\"` without a caller-constraining `Condition` (e.g. `aws:PrincipalOrgID`, `aws:SourceArn`, `aws:SourceIp`)", label, idx+1),
				exempts, fp, isTest)
		}
	}
	if !hadViolation && !hadNotResource && !hasUnanalyzable && allowPositive {
		fp.Hardening.AddAuthControl(controlKey)
	}
}

func emitTFIAMTemplateBranchLimitFinding(relPath, label string, lineNo, parentLine int, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	emitIAMWildcardFinding(relPath, label, "template-if-limit", lineNo, parentLine,
		fmt.Sprintf("IAM policy %q contains too many dynamic Terraform `%%{if}` template branches to exhaustively verify for wildcard grants; failing closed", label),
		exempts, fp, isTest)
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
		Remediation: "Apply least-privilege IAM permissions with explicit actions (avoiding `Allow` + `NotAction`/`NotResource`/`NotPrincipal`), scoped resource ARNs, and explicit principals or caller-constraining `Condition` keys (`aws:PrincipalOrgID`, `aws:PrincipalAccount`, `aws:SourceArn`, `aws:SourceIp`).",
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
	return anyToStringSlice(raw)
}

func anyToStringSlice(raw any) []string {
	switch v := raw.(type) {
	case string:
		return []string{v}
	case cfnIntrinsicMarker:
		if v.kind == "Sub" && v.template != "" {
			return []string{v.template}
		}
		return nil
	case []any:
		out := make([]string, 0, len(v))
		for _, elem := range v {
			switch e := elem.(type) {
			case string:
				out = append(out, e)
			case cfnIntrinsicMarker:
				if e.kind == "Sub" && e.template != "" {
					out = append(out, e.template)
				}
			}
		}
		return out
	default:
		return nil
	}
}

func rawAnyIsNonEmpty(raw any) bool {
	switch v := raw.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(v) != ""
	case []any:
		return len(v) > 0
	default:
		return true
	}
}

func iamPrincipalElemIsStar(raw any) bool {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v) == "*"
	case cfnIntrinsicMarker:
		return v.kind == "Sub" && strings.TrimSpace(v.template) == "*"
	default:
		return false
	}
}

func iamPrincipalIsWildcard(st map[string]any) bool {
	raw, ok := jsonMapLookup(st, "Principal")
	if !ok || raw == nil {
		return false
	}
	switch v := raw.(type) {
	case string, cfnIntrinsicMarker:
		return iamPrincipalElemIsStar(v)
	case []any:
		for _, elem := range v {
			if iamPrincipalElemIsStar(elem) {
				return true
			}
		}
	case map[string]any:
		for k, pv := range v {
			kl := strings.ToLower(strings.TrimSpace(k))
			if kl != "aws" && kl != "*" && !isTFInterpString(k) {
				continue
			}
			switch inner := pv.(type) {
			case string, cfnIntrinsicMarker:
				if iamPrincipalElemIsStar(inner) {
					return true
				}
			case []any:
				for _, elem := range inner {
					if iamPrincipalElemIsStar(elem) {
						return true
					}
				}
			}
		}
	}
	return false
}

func iamHasNonEmptyNotPrincipal(st map[string]any) bool {
	raw, ok := jsonMapLookup(st, "NotPrincipal")
	if !ok || raw == nil {
		return false
	}
	return iamPrincipalValIsNonEmpty(raw)
}

func iamPrincipalValIsNonEmpty(raw any) bool {
	switch v := raw.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(v) != ""
	case []any:
		for _, elem := range v {
			if iamPrincipalValIsNonEmpty(elem) {
				return true
			}
		}
		return false
	case map[string]any:
		for _, pv := range v {
			if iamPrincipalValIsNonEmpty(pv) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func isCallerConstrainingConditionKey(keyLower string) bool {
	// aws:username and aws:PrincipalTag/* are NOT standalone cross-account boundaries:
	// any AWS account can create a user named "deploy" or tag its own principal.
	// They are accepted only when the same statement's Condition block ALSO enforces a true
	// cross-account boundary key (e.g. aws:PrincipalOrgID, aws:PrincipalAccount, aws:PrincipalArn).
	switch keyLower {
	case "aws:principalorgid",
		"aws:principalorgpaths",
		"aws:principalaccount",
		"aws:principalarn",
		"aws:sourceaccount",
		"aws:sourcearn",
		"aws:sourcevpce",
		"aws:sourcevpc",
		"aws:sourceip",
		"aws:userid",
		"aws:vpcsourceip":
		return true
	default:
		return false
	}
}

func iamConditionConstrainsCaller(op, key string, values []string, pol policy.Policy) bool {
	opLower := strings.ToLower(strings.TrimSpace(op))
	if opLower == "" || strings.Contains(opLower, "ifexists") || strings.HasPrefix(opLower, "forallvalues:") {
		return false
	}
	opLower = strings.TrimPrefix(opLower, "foranyvalue:")
	if opLower == "null" || strings.Contains(opLower, "not") {
		return false
	}
	switch opLower {
	case "stringequals", "stringequalsignorecase", "stringlike", "stringlikeignorecase", "arnequals", "arnlike", "ipaddress":
	default:
		return false
	}

	keyLower := strings.ToLower(strings.TrimSpace(key))
	if !isCallerConstrainingConditionKey(keyLower) {
		return false
	}
	if len(values) == 0 {
		return false
	}
	// Glob/wildcard operators (and ArnEquals, which AWS evaluates identically to ArnLike)
	// must never credit wildcard-bearing values as strict caller constraints.
	isGlobOp := strings.HasSuffix(opLower, "like") || strings.HasSuffix(opLower, "likeignorecase") || opLower == "arnequals"
	isSourceIPKey := keyLower == "aws:sourceip" || keyLower == "aws:vpcsourceip"
	if opLower == "ipaddress" && !isSourceIPKey {
		return false
	}
	if isSourceIPKey && policy.CIDRListCoversInternet(values) {
		return false
	}
	for _, rawVal := range values {
		v := strings.TrimSpace(rawVal)
		if v == "" || v == "*" || strings.Trim(v, "*?") == "" || isTFInterpString(v) {
			return false
		}
		if isGlobOp && strings.ContainsAny(v, "*?") {
			return false
		}
		if isSourceIPKey {
			if policy.IsPublicCIDR(v) || pol.IsOverlyBroadCIDR(v) {
				return false
			}
			if _, errP := netip.ParsePrefix(v); errP != nil {
				if _, errA := netip.ParseAddr(v); errA != nil {
					return false
				}
			}
		}
	}
	return true
}

func anyToExactStringSlice(raw any) ([]string, bool) {
	switch v := raw.(type) {
	case string:
		return []string{v}, true
	case []any:
		out := make([]string, 0, len(v))
		for _, elem := range v {
			s, okS := elem.(string)
			if !okS {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func iamHasCallerConstrainingCondition(st map[string]any, pol policy.Policy) (constrained bool, tainted bool) {
	raw, ok := jsonMapLookup(st, "Condition")
	if !ok || raw == nil {
		return false, false
	}
	cm, okM := raw.(map[string]any)
	if !okM || len(cm) == 0 {
		return false, hasIAMFieldTaint(raw)
	}
	if mapHasDuplicateCIKeys(cm) {
		return false, true
	}
	for op, condObj := range cm {
		if isTFInterpString(op) {
			return false, true
		}
		kvMap, okKV := condObj.(map[string]any)
		if !okKV {
			tainted = true
			continue
		}
		if mapHasDuplicateCIKeys(kvMap) {
			return false, true
		}
		for key, valRaw := range kvMap {
			if isTFInterpString(key) {
				return false, true
			}
			vals, exact := anyToExactStringSlice(valRaw)
			if !exact {
				if hasIAMFieldTaint(valRaw) {
					tainted = true
				}
				continue
			}
			if iamConditionConstrainsCaller(op, key, vals, pol) {
				constrained = true
			}
		}
	}
	return constrained, tainted
}

func sliceContainsStar(items []string) bool {
	for _, s := range items {
		t := strings.TrimSpace(s)
		if strings.Contains(t, "*") && strings.Trim(t, "*?:") == "" {
			return true
		}
	}
	return false
}

func sliceHasBroadIAMAction(items []string) bool {
	for _, s := range items {
		t := strings.TrimSpace(s)
		if t == "*" || t == "*:*" || strings.Contains(t, "*") {
			return true
		}
	}
	return false
}
