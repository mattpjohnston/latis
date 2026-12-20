package scanner

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// --- CloudFormation Pillar 4: Security Groups & Wildcard Cloud IAM (YAML & JSON) ---

func evalCFNYAMLResourceConditionWithEval(resBody *yaml.Node, condEval *cfnYAMLEval) cfnCondVal {
	if resBody != nil && resBody.Kind == yaml.MappingNode {
		condMatches := 0
		var condNode *yaml.Node
		for i := 0; i+1 < len(resBody.Content); i += 2 {
			k := resolveYAMLAlias(resBody.Content[i])
			if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "Condition") {
				condMatches++
				condNode = resolveYAMLAlias(resBody.Content[i+1])
			}
		}
		if condMatches > 1 {
			return cfnCondInvalid
		}
		if condNode == nil {
			return cfnCondTrue
		}
		condName, ok := yamlPlainStringScalar(condNode)
		if !ok || condName == "" {
			return cfnCondInvalid
		}
		return condEval.evalNamed(condName)
	}
	return cfnCondTrue
}

func scanCFNYAMLAccessHardening(relPath string, docs []*yaml.Node, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	type docResult struct {
		findings       []model.Finding
		controls       []string
		hasWeak        bool
		hasPermIngress bool
	}
	var results []docResult
	anyBudgetExceeded := false

	for docIdx, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		docAllowPositive := !yamlNodeHasDuplicateKeys(root)
		resNode := yamlMappingValue(root, "Resources")
		if resNode == nil || resNode.Kind != yaml.MappingNode {
			continue
		}

		var docFP model.FilePosture
		ifVisits := 0
		condEval := newCFNYAMLEval(root, &ifVisits)

		for i := 0; i+1 < len(resNode.Content); i += 2 {
			if ifVisits > maxScannerYAMLNodeVisits {
				break
			}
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
			condState := evalCFNYAMLResourceConditionWithEval(resBody, condEval)
			if ifVisits > maxScannerYAMLNodeVisits {
				break
			}
			allowPositive := docAllowPositive && cfnCondAllowsPositive(condState)
			parentLine := maxLine(typeNode.Line, resBody.Line)

			switch {
			case strings.EqualFold(typeVal, "AWS::EC2::SecurityGroup"):
				if ing := yamlMappingValue(props, "SecurityGroupIngress"); ing != nil && ing.Kind == yaml.SequenceNode {
					agg := newSGPortCIDRAggregator()
					var sgOutcome sgRuleEvalOutcome
					for idx, elem := range ing.Content {
						rule := resolveYAMLAlias(elem)
						if rule != nil && rule.Kind == yaml.MappingNode {
							o := evalCFNSGIngressRule(relPath, fmt.Sprintf("%s[%d]", resName, idx), maxLine(rule.Line, parentLine), parentLine, rule, pol, agg, exempts, &docFP, isTest, allowPositive, false)
							sgOutcome.restricted = sgOutcome.restricted || o.restricted
							sgOutcome.violation = sgOutcome.violation || o.violation
							sgOutcome.unresolved = sgOutcome.unresolved || o.unresolved
							sgOutcome.overlyBroad = sgOutcome.overlyBroad || o.overlyBroad
						}
					}
					if sp, cs, ok := agg.firstUnflaggedInternetCoveredPort(pol); ok {
						sgOutcome.violation = true
						portDesc := fmt.Sprintf("port %d", sp)
						docFP.Hardening.HasPermissiveIngress = true
						docFP.Hardening.HasWeakAccessControl = true
						exempt, exemptNote := lookupExemptionLines(exempts, parentLine, resKeyNode.Line)
						docFP.Findings = append(docFP.Findings, model.Finding{
							Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("cfn-sg-ingress:%s:split:%s", resName, portDesc)),
							RuleID:      policy.RuleHardeningAccess,
							File:        relPath,
							Line:        parentLine,
							Message:     fmt.Sprintf("Permissive CloudFormation security group %q covers full internet via combined CIDRs (%s) to %s", resName, strings.Join(cs, ", "), portDesc),
							Remediation: "Restrict `CidrIp` / `CidrIpv6` to private/trusted CIDRs or reference a `SourceSecurityGroupId`.",
							Severity:    model.SeverityError,
							Posture:     model.PostureQuantumVulnerable,
							Exempted:    exempt,
							ExemptNote:  exemptNote,
							IsTest:      isTest,
						})
					}
					if sgOutcome.restricted && !sgOutcome.violation && !sgOutcome.unresolved && !sgOutcome.overlyBroad && allowPositive {
						docFP.Hardening.AddAuthControl("cfn-sg-restricted:" + resName)
					}
				}
			case strings.EqualFold(typeVal, "AWS::EC2::SecurityGroupIngress"):
				evalCFNSGIngressRule(relPath, resName, parentLine, parentLine, props, pol, nil, exempts, &docFP, isTest, allowPositive, true)
			case strings.EqualFold(typeVal, "AWS::IAM::Policy"),
				strings.EqualFold(typeVal, "AWS::IAM::ManagedPolicy"),
				strings.EqualFold(typeVal, "AWS::S3::BucketPolicy"),
				strings.EqualFold(typeVal, "AWS::SQS::QueuePolicy"),
				strings.EqualFold(typeVal, "AWS::SNS::TopicPolicy"):
				evalCFNYAMLIAMPolicyNodeWithEval(relPath, resName, parentLine, root, yamlMappingValue(props, "PolicyDocument"), pol, exempts, &docFP, isTest, allowPositive, &ifVisits, condEval)
			case strings.EqualFold(typeVal, "AWS::KMS::Key"):
				evalCFNYAMLIAMPolicyNodeWithEval(relPath, resName, parentLine, root, yamlMappingValue(props, "KeyPolicy"), pol, exempts, &docFP, isTest, allowPositive, &ifVisits, condEval)
			case strings.EqualFold(typeVal, "AWS::IAM::Role"),
				strings.EqualFold(typeVal, "AWS::IAM::User"),
				strings.EqualFold(typeVal, "AWS::IAM::Group"):
				var roleFP model.FilePosture
				inlineHadFinding := false
				roleHasUnresolvedPolicyList := false
				inlineDocUnresolved := false
				inlineOpaqueDoc := false
				assumeOpaqueDoc := false
				if pols := yamlMappingValue(props, "Policies"); pols != nil {
					polLists, polListsResolved, polListsNoVal, polListsInv := expandCFNYAMLIfNodesDetailed(root, pols, make(map[*yaml.Node]bool), 0, &ifVisits, condEval)
					if ifVisits > maxScannerYAMLNodeVisits {
						break
					}
					if polListsNoVal || polListsInv || (!polListsResolved && len(polLists) == 0) {
						roleHasUnresolvedPolicyList = true
					}
					for listIdx, polListNode := range polLists {
						if ifVisits > maxScannerYAMLNodeVisits {
							break
						}
						polListNode = resolveYAMLAlias(polListNode)
						if polListNode == nil || polListNode.Kind != yaml.SequenceNode || isCFNIntrinsicTag(polListNode.Tag) {
							roleHasUnresolvedPolicyList = true
							continue
						}
						if len(polListNode.Content) == 0 && !polListsResolved {
							roleHasUnresolvedPolicyList = true
						}
						for idx, elem := range polListNode.Content {
							if ifVisits > maxScannerYAMLNodeVisits {
								break
							}
							entries, entryResolved, entryNoVal, entryInv := expandCFNYAMLIfNodesDetailed(root, elem, make(map[*yaml.Node]bool), 1, &ifVisits, condEval)
							if ifVisits > maxScannerYAMLNodeVisits {
								break
							}
							if entryNoVal || entryInv || (!entryResolved && len(entries) == 0) {
								roleHasUnresolvedPolicyList = true
							}
							for eIdx, entry := range entries {
								if ifVisits > maxScannerYAMLNodeVisits {
									break
								}
								pm := resolveYAMLAlias(entry)
								if pm == nil || pm.Kind != yaml.MappingNode || isCFNIntrinsicTag(pm.Tag) || isCFNIntrinsicMapNode(pm) {
									roleHasUnresolvedPolicyList = true
									continue
								}
								entryLabel := fmt.Sprintf("%s.Policies[%d]", resName, idx)
								if len(polLists) > 1 {
									entryLabel = fmt.Sprintf("%s.Policies#b%d[%d]", resName, listIdx, idx)
								}
								if len(entries) > 1 {
									entryLabel = fmt.Sprintf("%s#b%d", entryLabel, eIdx)
								}
								hadF, unres, opaque := evalCFNYAMLIAMPolicyNodeDetailed(relPath, entryLabel, maxLine(pm.Line, parentLine), root, yamlMappingValue(pm, "PolicyDocument"), pol, exempts, &roleFP, isTest, allowPositive, &ifVisits, condEval)
								if hadF {
									inlineHadFinding = true
								}
								if unres {
									inlineDocUnresolved = true
								}
								if opaque {
									inlineOpaqueDoc = true
								}
								if ifVisits > maxScannerYAMLNodeVisits {
									break
								}
							}
						}
					}
				}
				if ifVisits > maxScannerYAMLNodeVisits {
					break
				}
				assumeAllowPositive := allowPositive && !roleHasUnresolvedPolicyList && !inlineDocUnresolved && !inlineOpaqueDoc && !inlineHadFinding
				if assume := yamlMappingValue(props, "AssumeRolePolicyDocument"); assume != nil {
					hadF, _, opaque := evalCFNYAMLIAMPolicyNodeDetailed(relPath, resName+".AssumeRolePolicyDocument", parentLine, root, assume, pol, exempts, &roleFP, isTest, assumeAllowPositive, &ifVisits, condEval)
					if hadF {
						inlineHadFinding = true
					}
					if opaque {
						assumeOpaqueDoc = true
					}
				}
				if ifVisits > maxScannerYAMLNodeVisits {
					break
				}
				docFP.Findings = append(docFP.Findings, roleFP.Findings...)
				if roleFP.Hardening.HasWeakAccessControl {
					docFP.Hardening.HasWeakAccessControl = true
				}
				if roleFP.Hardening.HasPermissiveIngress {
					docFP.Hardening.HasPermissiveIngress = true
				}
				if allowPositive && !roleHasUnresolvedPolicyList && !inlineOpaqueDoc && !assumeOpaqueDoc && !inlineHadFinding {
					for _, ctrl := range roleFP.Hardening.AuthControls {
						docFP.Hardening.AddAuthControl(ctrl)
					}
				}
			}
		}

		if ifVisits > maxScannerYAMLNodeVisits {
			anyBudgetExceeded = true
			lineNo := maxLine(root.Line, 1)
			exempt, exemptNote := lookupExemptionLines(exempts, lineNo, root.Line)
			results = append(results, docResult{
				hasWeak: true,
				findings: []model.Finding{{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("cfn-access:yaml-budget-exceeded:%d", docIdx)),
					RuleID:      policy.RuleHardeningAccess,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("CloudFormation YAML document #%d exceeded the maximum node visit budget (%d) during IAM access analysis (possible multiplicative !If or alias expansion); failing closed", docIdx+1, maxScannerYAMLNodeVisits),
					Remediation: "Simplify nested CloudFormation `!If` / `Fn::If` conditionals and YAML anchors/aliases in IAM policies so access controls can be verified deterministically.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				}},
			})
			continue
		}
		results = append(results, docResult{
			findings:       docFP.Findings,
			controls:       docFP.Hardening.AuthControls,
			hasWeak:        docFP.Hardening.HasWeakAccessControl,
			hasPermIngress: docFP.Hardening.HasPermissiveIngress,
		})
	}

	for _, r := range results {
		fp.Findings = append(fp.Findings, r.findings...)
		if r.hasWeak {
			fp.Hardening.HasWeakAccessControl = true
		}
		if r.hasPermIngress {
			fp.Hardening.HasPermissiveIngress = true
		}
		if !anyBudgetExceeded {
			for _, ctrl := range r.controls {
				fp.Hardening.AddAuthControl(ctrl)
			}
		}
	}
}

func evalCFNSGIngressRule(relPath, label string, lineNo, parentLine int, rule *yaml.Node, pol policy.Policy, agg *sgPortCIDRAggregator, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive, emitControl bool) sgRuleEvalOutcome {
	var cidrs []string
	hasUnresolved := false
	if cidrNode := yamlMappingValue(rule, "CidrIp"); cidrNode != nil {
		if v, ok := yamlPlainStringScalar(cidrNode); ok {
			if v != "" {
				cidrs = append(cidrs, v)
			}
		} else {
			hasUnresolved = true
		}
	}
	if cidr6Node := yamlMappingValue(rule, "CidrIpv6"); cidr6Node != nil {
		if v, ok := yamlPlainStringScalar(cidr6Node); ok {
			if v != "" {
				cidrs = append(cidrs, v)
			}
		} else {
			hasUnresolved = true
		}
	}
	hasSourceSG := yamlHasNonEmptyValue(yamlMappingValue(rule, "SourceSecurityGroupId")) ||
		yamlHasNonEmptyValue(yamlMappingValue(rule, "SourceSecurityGroupName"))

	protoNode := yamlMappingValue(rule, "IpProtocol")
	proto, hasProto := yamlPlainStringScalar(protoNode)
	if !hasProto && protoNode != nil {
		if protoNum, ok := yamlPlainIntScalar(protoNode); ok {
			proto = strconv.Itoa(protoNum)
		} else {
			hasUnresolved = true
		}
	}
	fromPortNode := yamlMappingValue(rule, "FromPort")
	fromPort, hasFrom := yamlPlainIntScalar(fromPortNode)
	if fromPortNode != nil && !hasFrom {
		hasUnresolved = true
	}
	toPortNode := yamlMappingValue(rule, "ToPort")
	toPort, hasTo := yamlPlainIntScalar(toPortNode)
	if toPortNode != nil && !hasTo {
		hasUnresolved = true
	}
	exposedPorts := pol.SensitivePortsExposedByRange(fromPort, toPort, hasFrom && hasTo, proto)

	var publicMatched []string
	hasRestricted := false
	hasOverlyBroad := false
	for _, c := range cidrs {
		if policy.IsPublicCIDR(c) {
			publicMatched = append(publicMatched, c)
		} else if t := strings.TrimSpace(c); t != "" {
			if _, err := netip.ParsePrefix(t); err != nil {
				hasUnresolved = true
			} else if pol.IsOverlyBroadCIDR(t) {
				hasOverlyBroad = true
			} else {
				hasRestricted = true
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
		if portDesc, exposed := pol.PortRangeExposesSensitive(fromPort, toPort, hasFrom && hasTo, proto); exposed {
			agg.record(exposedPorts, cidrs, true)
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
			return sgRuleEvalOutcome{violation: true, unresolved: hasUnresolved}
		}
		return sgRuleEvalOutcome{unresolved: hasUnresolved}
	}

	agg.record(exposedPorts, cidrs, false)

	restricted := ((hasRestricted || hasSourceSG) && !hasOverlyBroad) && !hasUnresolved
	if restricted && allowPositive && emitControl {
		fp.Hardening.AddAuthControl("cfn-sg-restricted:" + label)
	}
	return sgRuleEvalOutcome{
		restricted:  restricted,
		unresolved:  hasUnresolved,
		overlyBroad: hasOverlyBroad,
	}
}

type cfnIntrinsicMarker struct {
	kind          string
	template      string
	rawSubPattern string
}

func isCFNIntrinsicTag(tag string) bool {
	return strings.HasPrefix(tag, "!") && !strings.HasPrefix(tag, "!!")
}

func isCFNIntrinsicMapNode(node *yaml.Node) bool {
	if node == nil || node.Kind != yaml.MappingNode || len(node.Content) != 2 {
		return false
	}
	k := resolveYAMLAlias(node.Content[0])
	if k == nil || k.Kind != yaml.ScalarNode {
		return false
	}
	return k.Value == "Ref" || strings.HasPrefix(k.Value, "Fn::")
}

func substituteCFNSubVars(tmpl string, vars map[string]string) string {
	var out strings.Builder
	out.Grow(len(tmpl))
	for i := 0; i < len(tmpl); {
		if tmpl[i] == '$' && i+1 < len(tmpl) && tmpl[i+1] == '{' {
			end := strings.IndexByte(tmpl[i+2:], '}')
			if end >= 0 {
				token := tmpl[i+2 : i+2+end]
				if strings.HasPrefix(token, "!") {
					// Escaped literal ${!VarName} in CloudFormation Fn::Sub.
					out.WriteString(tmpl[i : i+2+end+1])
					i += 2 + end + 1
					continue
				}
				if repl, ok := vars[token]; ok {
					out.WriteString(repl)
					i += 2 + end + 1
					continue
				}
			}
		}
		out.WriteByte(tmpl[i])
		i++
	}
	return out.String()
}

func cfnSubVarIntrinsicIsRefOrGetAtt(node *yaml.Node) bool {
	node = resolveYAMLAlias(node)
	if node == nil || cfnYAMLAccessIsNoValue(node) {
		return false
	}
	if isCFNIntrinsicTag(node.Tag) {
		kind := strings.TrimPrefix(node.Tag, "!")
		return kind == "Ref" || kind == "GetAtt"
	}
	if isCFNIntrinsicMapNode(node) {
		k := resolveYAMLAlias(node.Content[0])
		if k != nil && k.Kind == yaml.ScalarNode {
			return k.Value == "Ref" || k.Value == "Fn::GetAtt"
		}
	}
	return false
}

func extractCFNSubTemplateDetailed(node *yaml.Node) (template, rawPattern string, ok bool) {
	node = resolveYAMLAlias(node)
	if node == nil {
		return "", "", false
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Tag == "!!null" {
			return "", "", false
		}
		return node.Value, "", true
	case yaml.SequenceNode:
		if len(node.Content) == 1 {
			first := resolveYAMLAlias(node.Content[0])
			if first != nil && first.Kind == yaml.ScalarNode && first.Tag != "!!null" {
				return first.Value, "", true
			}
			return "", "", false
		}
		if len(node.Content) != 2 {
			return "", "", false
		}
		first := resolveYAMLAlias(node.Content[0])
		varMapNode := resolveYAMLAlias(node.Content[1])
		if first == nil || first.Kind != yaml.ScalarNode || first.Tag == "!!null" {
			return "", "", false
		}
		if varMapNode == nil || varMapNode.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(varMapNode) {
			return "", "", false
		}
		vars := make(map[string]string, len(varMapNode.Content)/2)
		hasUnresolvedVar := false
		hasUnsafeUnresolvedVar := false
		for i := 0; i+1 < len(varMapNode.Content); i += 2 {
			kNode := resolveYAMLAlias(varMapNode.Content[i])
			vNode := resolveYAMLAlias(varMapNode.Content[i+1])
			if kNode == nil || kNode.Kind != yaml.ScalarNode || kNode.Tag == "!!null" {
				hasUnresolvedVar = true
				hasUnsafeUnresolvedVar = true
				continue
			}
			varName := strings.TrimSpace(kNode.Value)
			if varName == "" {
				hasUnresolvedVar = true
				hasUnsafeUnresolvedVar = true
				continue
			}
			if vNode == nil {
				hasUnresolvedVar = true
				hasUnsafeUnresolvedVar = true
				continue
			}
			if isCFNIntrinsicTag(vNode.Tag) || isCFNIntrinsicMapNode(vNode) {
				hasUnresolvedVar = true
				if !cfnSubVarIntrinsicIsRefOrGetAtt(vNode) {
					hasUnsafeUnresolvedVar = true
				}
				continue
			}
			if vNode.Kind != yaml.ScalarNode || (vNode.Tag != "" && vNode.Tag != "!!str") {
				hasUnresolvedVar = true
				hasUnsafeUnresolvedVar = true
				continue
			}
			vars[varName] = vNode.Value
		}
		substituted := substituteCFNSubVars(first.Value, vars)
		if hasUnresolvedVar {
			// If static variable substitution already yields an explicit wildcard, preserve it
			// so downstream IAM wildcard checks still fire; otherwise fail closed for positive
			// strict credit while preserving the scoped pattern for non-opaque sibling checks
			// when unresolved values are standard Ref/GetAtt intrinsics.
			if strings.TrimSpace(substituted) == "*" || isWildcardAllResourcesARN(substituted) {
				return substituted, "", true
			}
			if !hasUnsafeUnresolvedVar {
				return "", substituted, false
			}
			return "", "", false
		}
		return substituted, "", true
	case yaml.DocumentNode, yaml.MappingNode, yaml.AliasNode:
	}
	return "", "", false
}

func extractCFNIntrinsicMarker(node *yaml.Node) cfnIntrinsicMarker {
	if node == nil {
		return cfnIntrinsicMarker{}
	}
	if isCFNIntrinsicTag(node.Tag) {
		kind := strings.TrimPrefix(node.Tag, "!")
		if kind == "Sub" {
			tmpl, rawPat, ok := extractCFNSubTemplateDetailed(node)
			if ok {
				return cfnIntrinsicMarker{kind: "Sub", template: tmpl}
			}
			if rawPat != "" {
				return cfnIntrinsicMarker{kind: "Sub", rawSubPattern: rawPat}
			}
		}
		return cfnIntrinsicMarker{kind: kind}
	}
	if isCFNIntrinsicMapNode(node) {
		k := resolveYAMLAlias(node.Content[0])
		v := resolveYAMLAlias(node.Content[1])
		kind := strings.TrimPrefix(k.Value, "Fn::")
		if k.Value == "Fn::Sub" {
			tmpl, rawPat, ok := extractCFNSubTemplateDetailed(v)
			if ok {
				return cfnIntrinsicMarker{kind: "Sub", template: tmpl}
			}
			if rawPat != "" {
				return cfnIntrinsicMarker{kind: "Sub", rawSubPattern: rawPat}
			}
		}
		return cfnIntrinsicMarker{kind: kind}
	}
	return cfnIntrinsicMarker{}
}

func cfnYAMLAccessIsNoValue(node *yaml.Node) bool {
	node = resolveYAMLAlias(node)
	if node == nil {
		return false
	}
	if node.Tag == "!Ref" && node.Kind == yaml.ScalarNode && strings.TrimSpace(node.Value) == "AWS::NoValue" {
		return true
	}
	if node.Kind == yaml.MappingNode && len(node.Content) == 2 {
		k := resolveYAMLAlias(node.Content[0])
		v := resolveYAMLAlias(node.Content[1])
		if k != nil && k.Kind == yaml.ScalarNode && k.Value == "Ref" {
			if vs, ok := yamlPlainStringScalar(v); ok && strings.TrimSpace(vs) == "AWS::NoValue" {
				return true
			}
		}
	}
	return false
}

func cfnYAMLAccessExtractIf(node *yaml.Node) (condName string, trueBranch, falseBranch *yaml.Node, ok bool) {
	node = resolveYAMLAlias(node)
	if node == nil {
		return "", nil, nil, false
	}
	if node.Tag == "!If" {
		if node.Kind == yaml.SequenceNode && len(node.Content) == 3 {
			cn, _ := yamlPlainStringScalar(node.Content[0])
			return strings.TrimSpace(cn), node.Content[1], node.Content[2], true
		}
		return "", nil, nil, false
	}
	if node.Kind == yaml.MappingNode && len(node.Content) == 2 {
		k := resolveYAMLAlias(node.Content[0])
		if k != nil && k.Kind == yaml.ScalarNode && k.Value == "Fn::If" {
			seq := resolveYAMLAlias(node.Content[1])
			if seq != nil && seq.Kind == yaml.SequenceNode && len(seq.Content) == 3 {
				cn, _ := yamlPlainStringScalar(seq.Content[0])
				return strings.TrimSpace(cn), seq.Content[1], seq.Content[2], true
			}
		}
	}
	return "", nil, nil, false
}

func expandCFNYAMLIfNodesWithEval(root, node *yaml.Node, active map[*yaml.Node]bool, depth int, visits *int, condEval *cfnYAMLEval) (nodes []*yaml.Node, resolved, hasNoValue bool) {
	nodes, resolved, hasNoValue, _ = expandCFNYAMLIfNodesDetailed(root, node, active, depth, visits, condEval)
	return nodes, resolved, hasNoValue
}

func expandCFNYAMLIfNodesDetailed(root, node *yaml.Node, active map[*yaml.Node]bool, depth int, visits *int, condEval *cfnYAMLEval) (nodes []*yaml.Node, resolved, hasNoValue, hasInvalid bool) {
	if node == nil {
		return nil, true, false, false
	}
	if visits != nil {
		*visits++
		if *visits > maxScannerYAMLNodeVisits {
			return nil, false, false, true
		}
	}
	if depth > maxHardeningYAMLDepth {
		return nil, false, false, true
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return nil, false, false, true
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		return expandCFNYAMLIfNodesDetailed(root, node.Alias, active, depth+1, visits, condEval)
	}
	if cfnYAMLAccessIsNoValue(node) {
		return nil, true, true, false
	}
	if condName, trueBr, falseBr, isIf := cfnYAMLAccessExtractIf(node); isIf {
		if condEval == nil {
			condEval = newCFNYAMLEval(root, visits)
		}
		condVal := condEval.evalNamed(strings.TrimSpace(condName))
		switch condVal {
		case cfnCondTrue:
			return expandCFNYAMLIfNodesDetailed(root, trueBr, active, depth+1, visits, condEval)
		case cfnCondFalse:
			return expandCFNYAMLIfNodesDetailed(root, falseBr, active, depth+1, visits, condEval)
		default:
			condInvalid := condVal == cfnCondInvalid
			if visits != nil && *visits > maxScannerYAMLNodeVisits {
				return nil, false, false, true
			}
			tNodes, _, tNoVal, tInv := expandCFNYAMLIfNodesDetailed(root, trueBr, active, depth+1, visits, condEval)
			if visits != nil && *visits > maxScannerYAMLNodeVisits {
				return nil, false, false, true
			}
			fNodes, _, fNoVal, fInv := expandCFNYAMLIfNodesDetailed(root, falseBr, active, depth+1, visits, condEval)
			if visits != nil && *visits > maxScannerYAMLNodeVisits {
				return nil, false, false, true
			}
			if len(tNodes)+len(fNodes) > maxScannerYAMLNodeVisits {
				if visits != nil {
					*visits = maxScannerYAMLNodeVisits + 1
				}
				return nil, false, false, true
			}
			out := make([]*yaml.Node, 0, len(tNodes)+len(fNodes))
			out = append(out, tNodes...)
			out = append(out, fNodes...)
			return out, false, tNoVal || fNoVal, condInvalid || tInv || fInv
		}
	}
	return []*yaml.Node{node}, true, false, false
}

func cfnYAMLPolicyNodeHasIfStatement(stmtNode *yaml.Node) bool {
	stmtNode = resolveYAMLAlias(stmtNode)
	if stmtNode == nil {
		return false
	}
	if _, _, _, isIf := cfnYAMLAccessExtractIf(stmtNode); isIf || cfnYAMLAccessIsNoValue(stmtNode) {
		return true
	}
	if stmtNode.Kind == yaml.SequenceNode && !isCFNIntrinsicTag(stmtNode.Tag) {
		for _, elem := range stmtNode.Content {
			el := resolveYAMLAlias(elem)
			if el == nil {
				continue
			}
			if _, _, _, isIf := cfnYAMLAccessExtractIf(el); isIf || cfnYAMLAccessIsNoValue(el) {
				return true
			}
		}
	}
	return false
}

func evalCFNYAMLIAMPolicyNodeWithEval(relPath, label string, parentLine int, root, polNode *yaml.Node, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool, visits *int, condEval *cfnYAMLEval) (hadFinding, hasUnresolved bool) {
	hadFinding, hasUnresolved, _ = evalCFNYAMLIAMPolicyNodeDetailed(relPath, label, parentLine, root, polNode, pol, exempts, fp, isTest, allowPositive, visits, condEval)
	return hadFinding, hasUnresolved
}

func cfnIAMActionFieldIsOpaque(raw any) bool {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v) == "" || isTFInterpString(v)
	case []any:
		if len(v) == 0 {
			return true
		}
		for _, elem := range v {
			s, ok := elem.(string)
			if !ok || strings.TrimSpace(s) == "" || isTFInterpString(s) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func cfnIAMResourceElemIsOpaque(raw any) bool {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v) == "" || isTFInterpString(v)
	case cfnIntrinsicMarker:
		switch v.kind {
		case "GetAtt":
			return false
		case "Sub":
			if isScopedInterpolatedARN(v.template) {
				return false
			}
			return v.rawSubPattern == "" || !isScopedInterpolatedARN(v.rawSubPattern)
		default:
			return true
		}
	default:
		return true
	}
}

func cfnIAMResourceFieldIsOpaque(raw any) bool {
	switch v := raw.(type) {
	case []any:
		if len(v) == 0 {
			return true
		}
		for _, elem := range v {
			if cfnIAMResourceElemIsOpaque(elem) {
				return true
			}
		}
		return false
	default:
		return cfnIAMResourceElemIsOpaque(raw)
	}
}

func splitARNPartsOutsideInterp(s string) ([]string, bool) {
	var parts []string
	start := 0
	inInterp := false
	for i := 0; i < len(s); i++ {
		if inInterp {
			if s[i] == '}' {
				inInterp = false
			}
			continue
		}
		if s[i] == '$' && i+1 < len(s) && s[i+1] == '{' {
			inInterp = true
			i++
			continue
		}
		if s[i] == ':' {
			parts = append(parts, s[start:i])
			start = i + 1
			if len(parts) == 5 {
				parts = append(parts, s[start:])
				return parts, true
			}
		}
	}
	return nil, false
}

func cfnIAMPrincipalSubIsScopedARN(t, tl string) bool {
	if !strings.HasPrefix(tl, "arn:") {
		return false
	}
	parts, ok := splitARNPartsOutsideInterp(t)
	if !ok || len(parts) != 6 {
		return false
	}
	partLower := strings.ToLower(strings.TrimSpace(parts[1]))
	switch partLower {
	case "aws", "aws-cn", "aws-us-gov", "${aws::partition}":
	default:
		return false
	}
	svc := strings.ToLower(strings.TrimSpace(parts[2]))
	if svc == "" || strings.Contains(svc, "${") {
		return false
	}
	for i := 0; i < len(svc); i++ {
		c := svc[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return strings.TrimSpace(parts[5]) != ""
}

func cfnIAMPrincipalSubValidServicePrefix(prefix string) bool {
	if prefix == "" || strings.HasPrefix(prefix, ".") || strings.HasSuffix(prefix, ".") {
		return false
	}
	labelLen := 0
	for i := 0; i < len(prefix); {
		c := prefix[i]
		if c == '.' {
			if labelLen == 0 {
				return false
			}
			labelLen = 0
			i++
			continue
		}
		if c == '$' && i+1 < len(prefix) && prefix[i+1] == '{' {
			end := strings.IndexByte(prefix[i+2:], '}')
			if end <= 0 {
				return false
			}
			inner := prefix[i+2 : i+2+end]
			for j := 0; j < len(inner); j++ {
				ic := inner[j]
				if (ic < 'a' || ic > 'z') && (ic < '0' || ic > '9') && ic != '_' && ic != ':' && ic != '.' && ic != '-' {
					return false
				}
			}
			labelLen++
			i += 2 + end + 1
			continue
		}
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
		labelLen++
		i++
	}
	return labelLen > 0
}

func cfnIAMPrincipalSubIsScopedService(tl string) bool {
	for _, suffix := range []string{".amazonaws.com", ".amazonaws.com.cn", ".amazonaws-us-gov.com", ".${aws::urlsuffix}"} {
		if strings.HasSuffix(tl, suffix) {
			prefix := tl[:len(tl)-len(suffix)]
			if cfnIAMPrincipalSubValidServicePrefix(prefix) {
				return true
			}
		}
	}
	return false
}

func cfnIAMPrincipalSubIsScoped(principalKey, raw string) bool {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "*?") {
		return false
	}
	tl := strings.ToLower(raw)
	switch strings.ToLower(strings.TrimSpace(principalKey)) {
	case "aws":
		return cfnIAMPrincipalSubIsScopedARN(raw, tl)
	case "service":
		return cfnIAMPrincipalSubIsScopedService(tl)
	case "federated":
		return cfnIAMPrincipalSubIsScopedARN(raw, tl) || cfnIAMPrincipalSubIsScopedService(tl)
	case "canonicaluser":
		return false
	default:
		return false
	}
}

func cfnIAMPrincipalMapElemIsOpaque(principalKey string, raw any) bool {
	switch v := raw.(type) {
	case string:
		return v == "" || strings.TrimSpace(v) != v || isTFInterpString(v)
	case cfnIntrinsicMarker:
		switch v.kind {
		case "Ref", "GetAtt":
			return false
		case "Sub":
			rawSub := v.template
			if rawSub == "" {
				rawSub = v.rawSubPattern
			}
			return !cfnIAMPrincipalSubIsScoped(principalKey, rawSub)
		default:
			return true
		}
	default:
		return true
	}
}

func cfnIAMPrincipalFieldIsOpaque(raw any) bool {
	switch v := raw.(type) {
	case string:
		return v == "" || strings.TrimSpace(v) != v || isTFInterpString(v)
	case map[string]any:
		if len(v) == 0 {
			return true
		}
		for k, pv := range v {
			kl := strings.ToLower(strings.TrimSpace(k))
			switch kl {
			case "aws", "service", "federated", "canonicaluser":
			default:
				return true
			}
			switch elem := pv.(type) {
			case []any:
				if len(elem) == 0 {
					return true
				}
				for _, item := range elem {
					if cfnIAMPrincipalMapElemIsOpaque(kl, item) {
						return true
					}
				}
			default:
				if cfnIAMPrincipalMapElemIsOpaque(kl, pv) {
					return true
				}
			}
		}
		return false
	default:
		return true
	}
}

func cfnIAMStatementHasOpaqueFields(st map[string]any) bool {
	if len(st) == 0 {
		return true
	}
	effFound := false
	effAllDeny := true
	for k, v := range st {
		if !strings.EqualFold(strings.TrimSpace(k), "Effect") {
			continue
		}
		effFound = true
		effStr, okStr := v.(string)
		if !okStr || isTFInterpString(effStr) {
			return true
		}
		trimmed := strings.TrimSpace(effStr)
		switch {
		case strings.EqualFold(trimmed, "Deny"):
		case strings.EqualFold(trimmed, "Allow"):
			effAllDeny = false
		default:
			return true
		}
	}
	if !effFound {
		return true
	}
	if effAllDeny && !mapHasDuplicateCIKeys(st) {
		return false
	}

	rawAction, hasAction := jsonMapLookup(st, "Action")
	rawNotAction, hasNotAction := jsonMapLookup(st, "NotAction")
	if !hasAction && !hasNotAction {
		return true
	}
	if hasAction && cfnIAMActionFieldIsOpaque(rawAction) {
		return true
	}
	if hasNotAction && cfnIAMActionFieldIsOpaque(rawNotAction) {
		return true
	}

	rawRes, hasRes := jsonMapLookup(st, "Resource")
	rawNotRes, hasNotRes := jsonMapLookup(st, "NotResource")
	rawPrin, hasPrin := jsonMapLookup(st, "Principal")
	rawNotPrin, hasNotPrin := jsonMapLookup(st, "NotPrincipal")
	if !hasRes && !hasNotRes && !hasPrin && !hasNotPrin {
		return true
	}
	if hasRes && cfnIAMResourceFieldIsOpaque(rawRes) {
		return true
	}
	if hasNotRes && cfnIAMResourceFieldIsOpaque(rawNotRes) {
		return true
	}
	if hasPrin && cfnIAMPrincipalFieldIsOpaque(rawPrin) {
		return true
	}
	if hasNotPrin && cfnIAMPrincipalFieldIsOpaque(rawNotPrin) {
		return true
	}
	return false
}

func cfnIAMPolicyDocHasOpaqueStatement(docMap map[string]any) bool {
	rawStmt, hasStmt := jsonMapLookup(docMap, "Statement")
	if !hasStmt {
		return true
	}
	switch sv := rawStmt.(type) {
	case map[string]any:
		return cfnIAMStatementHasOpaqueFields(sv)
	case []any:
		if len(sv) == 0 {
			return true
		}
		for _, elem := range sv {
			sm, ok := elem.(map[string]any)
			if !ok || cfnIAMStatementHasOpaqueFields(sm) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func evalCFNYAMLIAMPolicyNodeDetailed(relPath, label string, parentLine int, root, polNode *yaml.Node, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool, visits *int, condEval *cfnYAMLEval) (hadFinding, hasUnresolved, hasOpaqueDoc bool) {
	if polNode == nil {
		return false, true, true
	}
	if visits == nil {
		localVisits := 0
		visits = &localVisits
	}
	if *visits > maxScannerYAMLNodeVisits {
		return false, true, true
	}
	if condEval == nil {
		condEval = newCFNYAMLEval(root, visits)
	}
	branches, branchesResolved, branchesHasNoValue, branchesInvalid := expandCFNYAMLIfNodesDetailed(root, polNode, make(map[*yaml.Node]bool), 0, visits, condEval)
	if *visits > maxScannerYAMLNodeVisits {
		return false, true, true
	}
	if branchesHasNoValue || branchesInvalid {
		hasUnresolved = true
		hasOpaqueDoc = true
	}
	if !branchesResolved && len(branches) == 0 {
		hasUnresolved = true
		hasOpaqueDoc = true
	}
	if len(branches) == 0 {
		return false, true, true
	}
	seen := make(map[hardeningVariantFindingKey]int)
	var candidateControls []string
	for bIdx, branch := range branches {
		if *visits > maxScannerYAMLNodeVisits {
			return hadFinding, true, true
		}
		pn := resolveYAMLAlias(branch)
		if pn == nil {
			hasUnresolved = true
			hasOpaqueDoc = true
			continue
		}
		branchLabel := label
		if len(branches) > 1 {
			branchLabel = fmt.Sprintf("%s#if%d", label, bIdx)
		}
		controlKey := "cfn-iam-strict:" + branchLabel

		if pn.Kind == yaml.ScalarNode {
			*visits++
			if *visits > maxScannerYAMLNodeVisits {
				return hadFinding, true, true
			}
			if isCFNIntrinsicTag(pn.Tag) {
				hasUnresolved = true
				hasOpaqueDoc = true
				continue
			}
			raw, ok := yamlPlainStringScalar(pn)
			if !ok {
				hasUnresolved = true
				hasOpaqueDoc = true
				continue
			}
			var doc any
			if err := json.Unmarshal([]byte(raw), &doc); err != nil {
				hasUnresolved = true
				hasOpaqueDoc = true
				continue
			}
			docMap, okMap := doc.(map[string]any)
			if !okMap {
				hasUnresolved = true
				hasOpaqueDoc = true
				continue
			}
			rawDupKeys := jsonBytesHasDuplicateCIKeys([]byte(raw))
			if rawDupKeys || cfnIAMPolicyDocHasOpaqueStatement(docMap) {
				hasOpaqueDoc = true
			}
			var subFP model.FilePosture
			evalIAMPolicyDocWithDupKeys(relPath, branchLabel, controlKey, maxLine(pn.Line, parentLine), parentLine, docMap, pol, exempts, &subFP, isTest, true, rawDupKeys)
			mergeVariantHardeningFindings(fp, &subFP, seen)
			subHadFinding := len(subFP.Findings) > 0 || subFP.Hardening.HasWeakAccessControl
			if subHadFinding {
				hadFinding = true
			}
			if !subHadFinding && !subFP.Hardening.HasStrictAuthOrMTLS {
				hasUnresolved = true
			}
			if !subHadFinding && subFP.Hardening.HasStrictAuthOrMTLS {
				candidateControls = append(candidateControls, subFP.Hardening.AuthControls...)
			}
			continue
		}

		if pn.Kind != yaml.MappingNode || isCFNIntrinsicTag(pn.Tag) || isCFNIntrinsicMapNode(pn) {
			hasUnresolved = true
			hasOpaqueDoc = true
			continue
		}

		hasIntrinsic := false
		yamlBudgetExceeded := false
		dupKeys := yamlNodeHasDuplicateKeys(pn)
		if dupKeys {
			hasOpaqueDoc = true
		}
		doc := yamlNodeToAnyWithBudget(pn, make(map[*yaml.Node]bool), 0, &hasIntrinsic, visits, &yamlBudgetExceeded)
		if yamlBudgetExceeded || *visits > maxScannerYAMLNodeVisits {
			return hadFinding, true, true
		}
		docMap, okMap := doc.(map[string]any)
		if !okMap {
			hasUnresolved = true
			hasOpaqueDoc = true
			continue
		}

		// Also unpack !If / Fn::If inside PolicyDocument.Statement (either as the Statement value
		// itself or as elements inside a Statement sequence). Scan all pairs rather than stopping on
		// the first match so duplicate Statement keys cannot bypass !If expansion on a later key.
		type cfnStmtEntry struct {
			key  string
			node *yaml.Node
		}
		var stmtEntries []cfnStmtEntry
		anyStmtHasIf := false
		for i := 0; i+1 < len(pn.Content); i += 2 {
			k := resolveYAMLAlias(pn.Content[i])
			if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "Statement") {
				val := pn.Content[i+1]
				stmtEntries = append(stmtEntries, cfnStmtEntry{key: k.Value, node: val})
				if cfnYAMLPolicyNodeHasIfStatement(val) {
					anyStmtHasIf = true
				}
			}
		}
		stmtBranchResolved := true
		stmtOpaque := false
		if len(stmtEntries) > 0 && (anyStmtHasIf || len(stmtEntries) > 1) {
			var expandedStmts []any
			for _, se := range stmtEntries {
				stmtNodes, topStmtRes, topStmtNoVal, topStmtInv := expandCFNYAMLIfNodesDetailed(root, se.node, make(map[*yaml.Node]bool), 1, visits, condEval)
				if *visits > maxScannerYAMLNodeVisits {
					return hadFinding, true, true
				}
				if !topStmtRes || topStmtNoVal || topStmtInv {
					stmtBranchResolved = false
				}
				if topStmtNoVal || topStmtInv || len(stmtNodes) == 0 {
					stmtOpaque = true
				}
				for _, sb := range stmtNodes {
					if yamlBudgetExceeded || *visits > maxScannerYAMLNodeVisits {
						return hadFinding, true, true
					}
					sb = resolveYAMLAlias(sb)
					if sb == nil {
						stmtBranchResolved = false
						stmtOpaque = true
						continue
					}
					if sb.Kind == yaml.SequenceNode && !isCFNIntrinsicTag(sb.Tag) {
						if len(sb.Content) == 0 {
							stmtOpaque = true
						}
						for _, elem := range sb.Content {
							if yamlBudgetExceeded || *visits > maxScannerYAMLNodeVisits {
								return hadFinding, true, true
							}
							elNodes, elRes, elNoVal, elInv := expandCFNYAMLIfNodesDetailed(root, elem, make(map[*yaml.Node]bool), 2, visits, condEval)
							if *visits > maxScannerYAMLNodeVisits {
								return hadFinding, true, true
							}
							if !elRes || elNoVal || elInv {
								stmtBranchResolved = false
							}
							if elInv || (!elNoVal && len(elNodes) == 0) {
								stmtOpaque = true
							}
							for _, en := range elNodes {
								expandedStmts = append(expandedStmts, yamlNodeToAnyWithBudget(en, make(map[*yaml.Node]bool), 0, &hasIntrinsic, visits, &yamlBudgetExceeded))
								if yamlBudgetExceeded || *visits > maxScannerYAMLNodeVisits {
									return hadFinding, true, true
								}
							}
						}
					} else {
						expandedStmts = append(expandedStmts, yamlNodeToAnyWithBudget(sb, make(map[*yaml.Node]bool), 0, &hasIntrinsic, visits, &yamlBudgetExceeded))
						if yamlBudgetExceeded || *visits > maxScannerYAMLNodeVisits {
							return hadFinding, true, true
						}
					}
				}
			}
			if len(expandedStmts) == 0 {
				stmtOpaque = true
			}
			for _, se := range stmtEntries {
				delete(docMap, se.key)
			}
			docMap[stmtEntries[len(stmtEntries)-1].key] = expandedStmts
			if !stmtBranchResolved || yamlBudgetExceeded {
				hasUnresolved = true
			}
			if stmtOpaque || yamlBudgetExceeded {
				hasOpaqueDoc = true
			}
		}
		if cfnIAMPolicyDocHasOpaqueStatement(docMap) {
			hasOpaqueDoc = true
		}

		var subFP model.FilePosture
		evalIAMPolicyDocWithDupKeys(relPath, branchLabel, controlKey, maxLine(pn.Line, parentLine), parentLine, docMap, pol, exempts, &subFP, isTest, true, dupKeys)
		mergeVariantHardeningFindings(fp, &subFP, seen)
		subHadFinding := len(subFP.Findings) > 0 || subFP.Hardening.HasWeakAccessControl
		if subHadFinding {
			hadFinding = true
		}
		if !subHadFinding && !subFP.Hardening.HasStrictAuthOrMTLS {
			hasUnresolved = true
		}
		if !subHadFinding && subFP.Hardening.HasStrictAuthOrMTLS && stmtBranchResolved {
			candidateControls = append(candidateControls, subFP.Hardening.AuthControls...)
		}
	}
	if allowPositive && !hadFinding && !hasUnresolved && !hasOpaqueDoc {
		for _, ctrl := range candidateControls {
			fp.Hardening.AddAuthControl(ctrl)
		}
	}
	return hadFinding, hasUnresolved, hasOpaqueDoc
}

func yamlNodeToAnyWithBudget(node *yaml.Node, active map[*yaml.Node]bool, depth int, hasIntrinsic *bool, visits *int, budgetExceeded *bool) any {
	if node == nil || depth > maxHardeningYAMLDepth {
		return nil
	}
	if !envoyAccessConsumeVisit(visits, budgetExceeded) {
		if hasIntrinsic != nil {
			*hasIntrinsic = true
		}
		return nil
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return nil
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		return yamlNodeToAnyWithBudget(node.Alias, active, depth+1, hasIntrinsic, visits, budgetExceeded)
	}
	if isCFNIntrinsicTag(node.Tag) || isCFNIntrinsicMapNode(node) {
		if hasIntrinsic != nil {
			*hasIntrinsic = true
		}
		return extractCFNIntrinsicMarker(node)
	}
	switch node.Kind {
	case yaml.DocumentNode:
		if len(node.Content) > 0 {
			return yamlNodeToAnyWithBudget(node.Content[0], active, depth+1, hasIntrinsic, visits, budgetExceeded)
		}
		return nil
	case yaml.MappingNode:
		out := make(map[string]any, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			if budgetExceeded != nil && *budgetExceeded {
				return nil
			}
			k := resolveYAMLAlias(node.Content[i])
			if k == nil || k.Kind != yaml.ScalarNode {
				continue
			}
			out[k.Value] = yamlNodeToAnyWithBudget(node.Content[i+1], active, depth+1, hasIntrinsic, visits, budgetExceeded)
		}
		return out
	case yaml.SequenceNode:
		out := make([]any, 0, len(node.Content))
		for _, ch := range node.Content {
			if budgetExceeded != nil && *budgetExceeded {
				return nil
			}
			out = append(out, yamlNodeToAnyWithBudget(ch, active, depth+1, hasIntrinsic, visits, budgetExceeded))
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

func k8sMetadataNamespace(root *yaml.Node) string {
	meta := yamlMappingValue(root, "metadata")
	if ns, ok := yamlPlainStringScalar(yamlMappingValue(meta, "namespace")); ok && strings.TrimSpace(ns) != "" {
		return strings.TrimSpace(ns)
	}
	return "default"
}
