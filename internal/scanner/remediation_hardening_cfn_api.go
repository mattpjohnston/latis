package scanner

import (
	"fmt"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// --- CloudFormation Per-Object Identity Preservation ---

type cfnResKey struct {
	logicalID string
	resType   string
}

type cfnIAMSubPolicyInfo struct {
	key                  string
	hasContent           bool
	hadAccessFinding     bool
	hasPositiveAccess    bool
	isConditionalNoValue bool
	isConditionalBranch  bool
	hasUnresolvedDoc     bool
	hasOpaqueDoc         bool
}

type cfnResInfo struct {
	logicalID             string
	resType               string
	hasCondition          bool
	isInternalLB          bool
	hadWAFFinding         bool
	hadAccessFind         bool
	hadAPIFind            bool
	hasAnyTargeted        bool
	hasPositiveWAF        bool
	hasPositiveAccess     bool
	hasPositiveAPI        bool
	subPolicies           map[string]cfnIAMSubPolicyInfo
	policyBranchSlots     [][]map[string]bool
	positionalPolicyCount int
	unresolvedPolicyCount int
	maxBranchUnresolved   int
	minBranchUnresolved   int
	ifBudgetExceeded      bool
}

func extractCFNHardeningResources(rel string, docs []*yaml.Node, ruleSet map[model.RuleID]bool, pol policy.Policy) map[cfnResKey]cfnResInfo {
	out := make(map[cfnResKey]cfnResInfo)
	emptyExempts := newFileExemptionCache(nil)

	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		ifVisits := 0
		docAllowPositive := !yamlNodeHasDuplicateKeys(root)
		resNode := yamlMappingValue(root, "Resources")
		if resNode == nil || resNode.Kind != yaml.MappingNode {
			continue
		}
		condEval := newCFNYAMLEval(root, &ifVisits)
		// Collect all top-level Conditions, Mappings, and Parameters entries preserving duplicate keys.
		var forwardedSections []*yaml.Node
		for idx := 0; idx+1 < len(root.Content); idx += 2 {
			k := resolveYAMLAlias(root.Content[idx])
			if k == nil || k.Kind != yaml.ScalarNode {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(k.Value)) {
			case "conditions", "mappings", "parameters":
				forwardedSections = append(forwardedSections, root.Content[idx], root.Content[idx+1])
			}
		}

		// Collect WAF associations, WebACLs, and all in-template resource types so isolated
		// evaluation preserves same-doc WAF protection, catches decoy WebACLs, and rejects
		// non-WAF in-template resource references (e.g. !GetAtt LogsBucket.Arn).
		var wafSupportIndices []int
		docResourceTypes := make(map[string]string, len(resNode.Content)/2)
		for i := 0; i+1 < len(resNode.Content); i += 2 {
			rk := resolveYAMLAlias(resNode.Content[i])
			rb := resolveYAMLAlias(resNode.Content[i+1])
			if tv, ok := yamlPlainStringScalar(yamlMappingValue(rb, "Type")); ok {
				if rk != nil && rk.Kind == yaml.ScalarNode {
					if id := strings.TrimSpace(rk.Value); id != "" {
						docResourceTypes[strings.ToLower(id)] = strings.TrimSpace(tv)
					}
				}
				if strings.EqualFold(tv, "AWS::WAFv2::WebACLAssociation") || strings.EqualFold(tv, "AWS::WAFv2::WebACL") {
					wafSupportIndices = append(wafSupportIndices, i)
				}
			}
		}

		for i := 0; i+1 < len(resNode.Content); i += 2 {
			resKeyNode := resolveYAMLAlias(resNode.Content[i])
			resBody := resolveYAMLAlias(resNode.Content[i+1])
			if resKeyNode == nil || resBody == nil || resBody.Kind != yaml.MappingNode {
				continue
			}
			resName := strings.TrimSpace(resKeyNode.Value)
			typeVal, ok := yamlPlainStringScalar(yamlMappingValue(resBody, "Type"))
			if !ok || resName == "" {
				continue
			}

			props := resolveYAMLAlias(yamlMappingValue(resBody, "Properties"))
			isInternalLB := false
			if strings.EqualFold(typeVal, "AWS::ElasticLoadBalancingV2::LoadBalancer") && props != nil {
				if lbType, hasT := yamlPlainStringScalar(yamlMappingValue(props, "Type")); hasT && !strings.EqualFold(lbType, "application") {
					isInternalLB = true
				}
				if scheme, hasS := yamlPlainStringScalar(yamlMappingValue(props, "Scheme")); hasS && strings.EqualFold(scheme, "internal") {
					isInternalLB = true
				}
			}

			// Evaluate this individual resource in isolation (preserving doc Conditions, Mappings, Parameters, same-doc WAF associations, WebACLs, and resource types).
			synthResContent := make([]*yaml.Node, 0, 2+2*len(wafSupportIndices))
			synthResContent = append(synthResContent, resNode.Content[i], resNode.Content[i+1])
			for _, supIdx := range wafSupportIndices {
				if supIdx == i {
					continue
				}
				synthResContent = append(synthResContent, resNode.Content[supIdx], resNode.Content[supIdx+1])
			}
			synthResMap := &yaml.Node{Kind: yaml.MappingNode, Content: synthResContent}
			synthRootContent := make([]*yaml.Node, 0, 2+len(forwardedSections))
			synthRootContent = append(synthRootContent,
				&yaml.Node{Kind: yaml.ScalarNode, Value: "Resources"},
				synthResMap,
			)
			synthRootContent = append(synthRootContent, forwardedSections...)
			synthDoc := &yaml.Node{
				Kind:    yaml.DocumentNode,
				Content: []*yaml.Node{{Kind: yaml.MappingNode, Content: synthRootContent}},
			}
			var tmpFP model.FilePosture
			if ruleSet[policy.RuleHardeningWAF] {
				scanCFNYAMLEdgeHardeningWithResourceTypes(rel, []*yaml.Node{synthDoc}, docResourceTypes, emptyExempts, &tmpFP, false)
			}
			if ruleSet[policy.RuleHardeningAccess] {
				scanCFNYAMLAccessHardening(rel, []*yaml.Node{synthDoc}, pol, emptyExempts, &tmpFP, false)
			}
			if ruleSet[policy.RuleHardeningAPISchema] {
				scanCFNYAMLAPIHardening(rel, []*yaml.Node{synthDoc}, emptyExempts, &tmpFP, false)
			}

			var subPolicies map[string]cfnIAMSubPolicyInfo
			var policyBranchSlots [][]map[string]bool
			positionalPolicyCount := 0
			unresolvedPolicyCount := 0
			maxBranchUnresolved := 0
			minBranchUnresolved := 0
			ifBudgetExceeded := false
			if ruleSet[policy.RuleHardeningAccess] && props != nil &&
				(strings.EqualFold(typeVal, "AWS::IAM::Role") ||
					strings.EqualFold(typeVal, "AWS::IAM::User") ||
					strings.EqualFold(typeVal, "AWS::IAM::Group")) {
				subPolicies = make(map[string]cfnIAMSubPolicyInfo)
				ifBudgetExceeded = ifVisits > maxScannerYAMLNodeVisits
				condState := evalCFNYAMLResourceConditionWithEval(resBody, condEval)
				if ifVisits > maxScannerYAMLNodeVisits {
					ifBudgetExceeded = true
				}
				resAllowPositive := docAllowPositive && !ifBudgetExceeded && cfnCondAllowsPositive(condState)
				parentLine := maxLine(resBody.Line, resKeyNode.Line)

				if assume := yamlMappingValue(props, "AssumeRolePolicyDocument"); assume != nil {
					assumeBranches, assumeResolved, assumeNoVal, assumeInv := expandCFNYAMLIfNodesDetailed(root, assume, make(map[*yaml.Node]bool), 0, &ifVisits, condEval)
					if ifVisits > maxScannerYAMLNodeVisits {
						ifBudgetExceeded = true
					}
					var subFP model.FilePosture
					_, assumeUnres, assumeOpaque := evalCFNYAMLIAMPolicyNodeDetailed(rel, resName+".AssumeRolePolicyDocument", parentLine, root, assume, pol, emptyExempts, &subFP, false, resAllowPositive, &ifVisits, condEval)
					if ifVisits > maxScannerYAMLNodeVisits {
						ifBudgetExceeded = true
					}
					subPolicies["AssumeRolePolicyDocument"] = cfnIAMSubPolicyInfo{
						key:                  "AssumeRolePolicyDocument",
						hasContent:           yamlHasNonEmptyValue(assume) && !cfnYAMLAccessIsNoValue(assume),
						hadAccessFinding:     len(subFP.Findings) > 0 || subFP.Hardening.HasWeakAccessControl,
						hasPositiveAccess:    resAllowPositive && !assumeUnres && !assumeOpaque && !assumeInv && !assumeNoVal && subFP.Hardening.HasStrictAuthOrMTLS && !subFP.Hardening.HasWeakAccessControl && len(subFP.Findings) == 0,
						isConditionalNoValue: assumeNoVal,
						isConditionalBranch:  assumeNoVal || (!assumeResolved && len(assumeBranches) > 1),
						hasUnresolvedDoc:     assumeUnres || assumeInv || assumeNoVal,
						hasOpaqueDoc:         assumeOpaque || assumeInv || assumeNoVal,
					}
				}
				if pols := yamlMappingValue(props, "Policies"); pols != nil {
					polLists, polListsResolved, polListsHasNoValue := expandCFNYAMLIfNodesWithEval(root, pols, make(map[*yaml.Node]bool), 0, &ifVisits, condEval)
					if ifVisits > maxScannerYAMLNodeVisits {
						ifBudgetExceeded = true
					}
					unresolvedTopBranches := 0
					if (!polListsResolved && len(polLists) == 0) || ifBudgetExceeded {
						unresolvedTopBranches = 1
					}
					polsSubPolicies := make(map[string]cfnIAMSubPolicyInfo)
					polsKeyBranchCount := make(map[string]int)
					polListsHasEmpty := false
					hasAnyBranchCount := false
					recordBranchUnresolved := func(branchMaxUnres, branchMinUnres int) {
						if !hasAnyBranchCount {
							maxBranchUnresolved = branchMaxUnres
							minBranchUnresolved = branchMinUnres
							hasAnyBranchCount = true
							return
						}
						if branchMaxUnres > maxBranchUnresolved {
							maxBranchUnresolved = branchMaxUnres
						}
						if branchMinUnres < minBranchUnresolved {
							minBranchUnresolved = branchMinUnres
						}
					}
					if polListsHasNoValue {
						recordBranchUnresolved(0, 0)
					}
					for listIdx, polListNode := range polLists {
						if ifVisits > maxScannerYAMLNodeVisits {
							ifBudgetExceeded = true
							unresolvedTopBranches++
							recordBranchUnresolved(1, 1)
							break
						}
						polListNode = resolveYAMLAlias(polListNode)
						if polListNode == nil || polListNode.Kind != yaml.SequenceNode || isCFNIntrinsicTag(polListNode.Tag) {
							unresolvedTopBranches++
							recordBranchUnresolved(1, 1)
							continue
						}
						if len(polListNode.Content) == 0 {
							polListsHasEmpty = true
						}
						listSubPolicies := make(map[string]cfnIAMSubPolicyInfo)
						listSlots := make([]map[string]bool, 0, len(polListNode.Content))
						listPositionalCount := 0
						listUnresolvedCount := 0
						listMaxUnresolvedSlots := 0
						listMinUnresolvedSlots := 0
						for idx, elem := range polListNode.Content {
							if ifVisits > maxScannerYAMLNodeVisits {
								ifBudgetExceeded = true
								listUnresolvedCount++
								listMaxUnresolvedSlots++
								listMinUnresolvedSlots++
								break
							}
							entries, entryResolved, entryHasNoValue := expandCFNYAMLIfNodesWithEval(root, elem, make(map[*yaml.Node]bool), 1, &ifVisits, condEval)
							if ifVisits > maxScannerYAMLNodeVisits {
								ifBudgetExceeded = true
								listUnresolvedCount++
								listMaxUnresolvedSlots++
								listMinUnresolvedSlots++
								break
							}
							slotSubPolicies := make(map[string]cfnIAMSubPolicyInfo)
							slotKeyBranchCount := make(map[string]int)
							slotHasPositional := false
							slotUnresolvedCount := 0
							if !entryResolved && len(entries) == 0 {
								slotUnresolvedCount = 1
							}
							for eIdx, entry := range entries {
								pm := resolveYAMLAlias(entry)
								if pm == nil || pm.Kind != yaml.MappingNode || isCFNIntrinsicTag(pm.Tag) || isCFNIntrinsicMapNode(pm) {
									slotUnresolvedCount++
									continue
								}
								subKey := fmt.Sprintf("Policies[%d]", idx)
								if pn, okPN := yamlPlainStringScalar(yamlMappingValue(pm, "PolicyName")); okPN && strings.TrimSpace(pn) != "" {
									subKey = "Policies." + strings.TrimSpace(pn)
								} else {
									slotHasPositional = true
								}
								slotKeyBranchCount[subKey]++
								entryLabel := fmt.Sprintf("%s.Policies[%d]", resName, idx)
								if len(polLists) > 1 {
									entryLabel = fmt.Sprintf("%s.Policies#b%d[%d]", resName, listIdx, idx)
								}
								if len(entries) > 1 {
									entryLabel = fmt.Sprintf("%s#b%d", entryLabel, eIdx)
								}
								pdoc := yamlMappingValue(pm, "PolicyDocument")
								var subFP model.FilePosture
								entryAllowPos := resAllowPositive
								_, pdocUnres, pdocOpaque := evalCFNYAMLIAMPolicyNodeDetailed(rel, entryLabel, maxLine(pm.Line, parentLine), root, pdoc, pol, emptyExempts, &subFP, false, entryAllowPos, &ifVisits, condEval)
								if ifVisits > maxScannerYAMLNodeVisits {
									ifBudgetExceeded = true
									slotUnresolvedCount++
									break
								}
								subInfo := cfnIAMSubPolicyInfo{
									key:                  subKey,
									hasContent:           yamlHasNonEmptyValue(pdoc) && !cfnYAMLAccessIsNoValue(pdoc),
									hadAccessFinding:     len(subFP.Findings) > 0 || subFP.Hardening.HasWeakAccessControl,
									hasPositiveAccess:    entryAllowPos && !pdocUnres && !pdocOpaque && subFP.Hardening.HasStrictAuthOrMTLS && !subFP.Hardening.HasWeakAccessControl && len(subFP.Findings) == 0,
									isConditionalNoValue: polListsHasNoValue || entryHasNoValue,
									hasUnresolvedDoc:     pdocUnres,
									hasOpaqueDoc:         pdocOpaque,
								}
								if existing, dup := slotSubPolicies[subKey]; dup {
									// Mutually exclusive !If branches sharing a key combine conservatively:
									// positive posture requires every branch to be strictly least-privilege.
									subInfo.hasContent = existing.hasContent || subInfo.hasContent
									subInfo.hadAccessFinding = existing.hadAccessFinding || subInfo.hadAccessFinding
									subInfo.hasPositiveAccess = existing.hasPositiveAccess && subInfo.hasPositiveAccess
									subInfo.isConditionalNoValue = existing.isConditionalNoValue || subInfo.isConditionalNoValue
									subInfo.isConditionalBranch = existing.isConditionalBranch || subInfo.isConditionalBranch
									subInfo.hasUnresolvedDoc = existing.hasUnresolvedDoc || subInfo.hasUnresolvedDoc
									subInfo.hasOpaqueDoc = existing.hasOpaqueDoc || subInfo.hasOpaqueDoc
								}
								slotSubPolicies[subKey] = subInfo
							}
							for subKey, subInfo := range slotSubPolicies {
								if slotUnresolvedCount > 0 {
									subInfo.hasPositiveAccess = false
								}
								if entryHasNoValue || (len(entries) > 1 && slotKeyBranchCount[subKey] < len(entries)) {
									subInfo.isConditionalBranch = true
								}
								slotSubPolicies[subKey] = subInfo
							}
							if len(slotSubPolicies) > 0 {
								slotKeys := make(map[string]bool, len(slotSubPolicies))
								for subKey := range slotSubPolicies {
									slotKeys[subKey] = true
								}
								listSlots = append(listSlots, slotKeys)
							}
							for subKey, subInfo := range slotSubPolicies {
								if existing, dup := listSubPolicies[subKey]; dup {
									// Duplicate PolicyName within the same concrete Policies list fails closed.
									subInfo.hasContent = existing.hasContent || subInfo.hasContent
									subInfo.hadAccessFinding = existing.hadAccessFinding || subInfo.hadAccessFinding
									subInfo.hasPositiveAccess = false
									subInfo.isConditionalNoValue = existing.isConditionalNoValue || subInfo.isConditionalNoValue
									subInfo.isConditionalBranch = existing.isConditionalBranch || subInfo.isConditionalBranch
									subInfo.hasUnresolvedDoc = existing.hasUnresolvedDoc || subInfo.hasUnresolvedDoc
									subInfo.hasOpaqueDoc = existing.hasOpaqueDoc || subInfo.hasOpaqueDoc
								}
								listSubPolicies[subKey] = subInfo
							}
							if slotHasPositional {
								listPositionalCount++
							}
							if slotUnresolvedCount > 0 {
								listMaxUnresolvedSlots++
								if len(slotSubPolicies) == 0 && !entryHasNoValue {
									listMinUnresolvedSlots++
								}
							}
							listUnresolvedCount += slotUnresolvedCount
						}
						policyBranchSlots = append(policyBranchSlots, listSlots)
						recordBranchUnresolved(listMaxUnresolvedSlots, listMinUnresolvedSlots)
						for subKey, subInfo := range listSubPolicies {
							polsKeyBranchCount[subKey]++
							if existing, dup := polsSubPolicies[subKey]; dup {
								// Mutually exclusive top-level !If Policies lists sharing a key:
								// positive posture requires every branch to be strictly least-privilege.
								subInfo.hasContent = existing.hasContent || subInfo.hasContent
								subInfo.hadAccessFinding = existing.hadAccessFinding || subInfo.hadAccessFinding
								subInfo.hasPositiveAccess = existing.hasPositiveAccess && subInfo.hasPositiveAccess
								subInfo.isConditionalNoValue = existing.isConditionalNoValue || subInfo.isConditionalNoValue
								subInfo.isConditionalBranch = existing.isConditionalBranch || subInfo.isConditionalBranch
								subInfo.hasUnresolvedDoc = existing.hasUnresolvedDoc || subInfo.hasUnresolvedDoc
								subInfo.hasOpaqueDoc = existing.hasOpaqueDoc || subInfo.hasOpaqueDoc
							}
							polsSubPolicies[subKey] = subInfo
						}
						if listPositionalCount > positionalPolicyCount {
							positionalPolicyCount = listPositionalCount
						}
						unresolvedPolicyCount += listUnresolvedCount
					}
					if !hasAnyBranchCount && unresolvedTopBranches > 0 {
						maxBranchUnresolved = 1
						minBranchUnresolved = 1
					}
					for subKey, subInfo := range polsSubPolicies {
						if unresolvedTopBranches > 0 {
							subInfo.hasPositiveAccess = false
						}
						if polListsHasEmpty {
							subInfo.isConditionalNoValue = true
						}
						if len(polLists) > 1 && polsKeyBranchCount[subKey] < len(polLists) {
							subInfo.isConditionalBranch = true
						}
						subInfo.isConditionalBranch = subInfo.isConditionalBranch || subInfo.isConditionalNoValue
						subPolicies[subKey] = subInfo
					}
					unresolvedPolicyCount += unresolvedTopBranches
				}
			}

			info := cfnResInfo{
				logicalID:             resName,
				resType:               typeVal,
				hasCondition:          yamlMappingValue(resBody, "Condition") != nil,
				isInternalLB:          isInternalLB,
				hasPositiveWAF:        docAllowPositive && tmpFP.Hardening.HasWAFOrRateLimit,
				hasPositiveAccess:     docAllowPositive && tmpFP.Hardening.HasStrictAuthOrMTLS,
				hasPositiveAPI:        docAllowPositive && tmpFP.Hardening.HasStrictAPISchema,
				subPolicies:           subPolicies,
				policyBranchSlots:     policyBranchSlots,
				positionalPolicyCount: positionalPolicyCount,
				unresolvedPolicyCount: unresolvedPolicyCount,
				maxBranchUnresolved:   maxBranchUnresolved,
				minBranchUnresolved:   minBranchUnresolved,
				ifBudgetExceeded:      ifBudgetExceeded,
			}
			for _, f := range tmpFP.Findings {
				switch f.RuleID {
				case policy.RuleHardeningWAF:
					info.hadWAFFinding = true
					info.hasAnyTargeted = true
				case policy.RuleHardeningAccess:
					info.hadAccessFind = true
					info.hasAnyTargeted = true
				case policy.RuleHardeningAPISchema:
					info.hadAPIFind = true
					info.hasAnyTargeted = true
				}
			}
			out[cfnResKey{
				logicalID: strings.ToLower(resName),
				resType:   strings.ToLower(typeVal),
			}] = info
		}
	}
	return out
}

func verifyCFNHardeningIdentity(rel string, baseDocs, headDocs []*yaml.Node, ruleSet map[model.RuleID]bool, pol policy.Policy) string {
	baseRes := extractCFNHardeningResources(rel, baseDocs, ruleSet, pol)
	if len(baseRes) == 0 {
		return ""
	}
	headRes := extractCFNHardeningResources(rel, headDocs, ruleSet, pol)

	keys := make([]cfnResKey, 0, len(baseRes))
	for k := range baseRes {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].logicalID != keys[j].logicalID {
			return keys[i].logicalID < keys[j].logicalID
		}
		return keys[i].resType < keys[j].resType
	})

	for _, k := range keys {
		bInfo := baseRes[k]
		if !bInfo.hasAnyTargeted {
			continue
		}
		hInfo, exists := headRes[k]
		if !exists {
			return fmt.Sprintf("%s deleted CloudFormation resource %s (%s) during remediation", rel, bInfo.logicalID, bInfo.resType)
		}
		if !bInfo.hasCondition && hInfo.hasCondition {
			return fmt.Sprintf("%s gated previously unconditional CloudFormation resource %s behind a Condition during remediation", rel, bInfo.logicalID)
		}
		if bInfo.hadWAFFinding {
			if strings.EqualFold(bInfo.resType, "AWS::ElasticLoadBalancingV2::LoadBalancer") && !bInfo.isInternalLB && hInfo.isInternalLB {
				return fmt.Sprintf("%s flipped internet-facing CloudFormation LoadBalancer %s to Scheme: internal instead of attaching WAFv2 during remediation", rel, bInfo.logicalID)
			}
			if !hInfo.hasPositiveWAF {
				return fmt.Sprintf("%s failed to establish positive WAF/throttling protection on CloudFormation resource %s during remediation", rel, bInfo.logicalID)
			}
		}
		if bInfo.hadAccessFind {
			if hInfo.ifBudgetExceeded {
				return fmt.Sprintf("%s exceeded CloudFormation !If expansion budget on resource %s during remediation", rel, bInfo.logicalID)
			}
			if hInfo.unresolvedPolicyCount > 0 {
				return fmt.Sprintf("%s retains or introduces unresolved CloudFormation IAM policy entry on %s during remediation", rel, bInfo.logicalID)
			}
			if hInfo.positionalPolicyCount < bInfo.positionalPolicyCount {
				return fmt.Sprintf("%s deleted positional CloudFormation IAM policy entry from %s during remediation (%d base vs %d head)", rel, bInfo.logicalID, bInfo.positionalPolicyCount, hInfo.positionalPolicyCount)
			}
			if bInfo.unresolvedPolicyCount > 0 {
				maxBranchNewStrict := 0
				minBranchNewStrict := 0
				for bIdx, slots := range hInfo.policyBranchSlots {
					branchNewStrict := 0
					for _, slotKeys := range slots {
						slotHasNewStrict := false
						for sk := range slotKeys {
							if sk == "AssumeRolePolicyDocument" {
								continue
							}
							if _, existedInBase := bInfo.subPolicies[sk]; existedInBase {
								continue
							}
							if hSub, ok := hInfo.subPolicies[sk]; ok && hSub.hasPositiveAccess && !hSub.isConditionalNoValue {
								slotHasNewStrict = true
								break
							}
						}
						if slotHasNewStrict {
							branchNewStrict++
						}
					}
					if bIdx == 0 || branchNewStrict > maxBranchNewStrict {
						maxBranchNewStrict = branchNewStrict
					}
					if bIdx == 0 || branchNewStrict < minBranchNewStrict {
						minBranchNewStrict = branchNewStrict
					}
				}
				reqMax := bInfo.maxBranchUnresolved
				if reqMax == 0 {
					reqMax = 1
				}
				if len(hInfo.policyBranchSlots) == 0 || maxBranchNewStrict < reqMax || minBranchNewStrict < bInfo.minBranchUnresolved {
					return fmt.Sprintf("%s deleted conditional or unresolved CloudFormation IAM policy entry from %s during remediation", rel, bInfo.logicalID)
				}
			}
			if len(bInfo.subPolicies) > 0 {
				subKeys := make([]string, 0, len(bInfo.subPolicies))
				for sk := range bInfo.subPolicies {
					subKeys = append(subKeys, sk)
				}
				sort.Strings(subKeys)
				for _, sk := range subKeys {
					bSub := bInfo.subPolicies[sk]
					hSub, subExists := hInfo.subPolicies[sk]
					if !subExists {
						return fmt.Sprintf("%s deleted CloudFormation IAM policy %s.%s during remediation", rel, bInfo.logicalID, sk)
					}
					if !bSub.isConditionalNoValue && hSub.isConditionalNoValue {
						return fmt.Sprintf("%s gated previously unconditional CloudFormation IAM policy %s.%s behind AWS::NoValue during remediation", rel, bInfo.logicalID, sk)
					}
					if !bSub.isConditionalBranch && hSub.isConditionalBranch {
						return fmt.Sprintf("%s gated previously unconditional CloudFormation IAM policy %s.%s behind conditional !If branch during remediation", rel, bInfo.logicalID, sk)
					}
					if bSub.hasContent && !hSub.hasContent {
						return fmt.Sprintf("%s stripped CloudFormation IAM policy document from %s.%s instead of applying least privilege during remediation", rel, bInfo.logicalID, sk)
					}
					if (bSub.hadAccessFinding || bSub.hasPositiveAccess) && !hSub.hasPositiveAccess {
						return fmt.Sprintf("%s failed to establish positive least-privilege IAM posture on CloudFormation %s.%s during remediation", rel, bInfo.logicalID, sk)
					}
				}
			}
			if len(hInfo.subPolicies) > 0 {
				headSubKeys := make([]string, 0, len(hInfo.subPolicies))
				for sk := range hInfo.subPolicies {
					headSubKeys = append(headSubKeys, sk)
				}
				sort.Strings(headSubKeys)
				for _, sk := range headSubKeys {
					hSub := hInfo.subPolicies[sk]
					bSub, existedInBase := bInfo.subPolicies[sk]
					if hSub.hasUnresolvedDoc && (!existedInBase || !bSub.hasUnresolvedDoc) {
						return fmt.Sprintf("%s introduced unresolved CloudFormation IAM PolicyDocument on %s.%s during remediation", rel, bInfo.logicalID, sk)
					}
					if hSub.hasOpaqueDoc && (!existedInBase || !bSub.hasOpaqueDoc) {
						return fmt.Sprintf("%s introduced opaque CloudFormation IAM PolicyDocument on %s.%s during remediation", rel, bInfo.logicalID, sk)
					}
				}
			}
			if !hInfo.hasPositiveAccess {
				return fmt.Sprintf("%s failed to establish positive access/ingress restriction on CloudFormation resource %s during remediation", rel, bInfo.logicalID)
			}
		}
		if bInfo.hadAPIFind && !hInfo.hasPositiveAPI {
			return fmt.Sprintf("%s failed to establish positive API request validation on CloudFormation resource %s during remediation", rel, bInfo.logicalID)
		}
	}
	return ""
}

// --- OpenAPI / Swagger Per-Operation Identity Preservation ---

func verifyOpenAPIHardeningIdentity(rel string, baseBytes, headBytes []byte) string {
	baseInv := extractOpenAPISpecInventory(baseBytes)
	if !baseInv.isOpenAPI {
		return ""
	}
	headInv := extractOpenAPISpecInventory(headBytes)
	if !headInv.isOpenAPI {
		return fmt.Sprintf("%s removed OpenAPI/Swagger specification structure during remediation", rel)
	}

	if len(baseInv.unresolvedPaths) > 0 {
		upKeys := make([]openAPIUnresolvedPathKey, 0, len(baseInv.unresolvedPaths))
		for k := range baseInv.unresolvedPaths {
			upKeys = append(upKeys, k)
		}
		sort.Slice(upKeys, func(i, j int) bool {
			if upKeys[i].isOpenAPI3 != upKeys[j].isOpenAPI3 {
				return !upKeys[i].isOpenAPI3
			}
			return upKeys[i].path < upKeys[j].path
		})
		for _, upKey := range upKeys {
			baseUnresCount := baseInv.unresolvedPaths[upKey]
			if baseUnresCount <= 0 {
				continue
			}
			if headInv.unresolvedPaths[upKey] > 0 {
				return fmt.Sprintf("%s still has unresolved `$ref` on OpenAPI path %q after remediation", rel, upKey.path)
			}
			if headInv.pathDocCounts[upKey] < baseInv.pathDocCounts[upKey] {
				return fmt.Sprintf("%s dropped OpenAPI path %q instead of resolving its `$ref` during remediation", rel, upKey.path)
			}
			baseOpsAtPath := 0
			for k, bOp := range baseInv.ops {
				if k.isOpenAPI3 == upKey.isOpenAPI3 && k.path == upKey.path {
					baseOpsAtPath += max(1, bOp.opCount)
				}
			}
			headOpsAtPath := 0
			for k, hOp := range headInv.ops {
				if k.isOpenAPI3 == upKey.isOpenAPI3 && k.path == upKey.path {
					headOpsAtPath += max(1, hOp.opCount)
				}
			}
			if headOpsAtPath < baseOpsAtPath+baseUnresCount {
				return fmt.Sprintf("%s dropped OpenAPI path %q instead of resolving its `$ref` during remediation", rel, upKey.path)
			}
		}
	}

	opKeys := make([]openAPIOpKey, 0, len(baseInv.ops))
	for k := range baseInv.ops {
		opKeys = append(opKeys, k)
	}
	sort.Slice(opKeys, func(i, j int) bool {
		if opKeys[i].isOpenAPI3 != opKeys[j].isOpenAPI3 {
			return !opKeys[i].isOpenAPI3
		}
		if opKeys[i].path != opKeys[j].path {
			return opKeys[i].path < opKeys[j].path
		}
		return opKeys[i].method < opKeys[j].method
	})

	hasPositiveCount := func(m map[string]int) bool {
		for _, c := range m {
			if c > 0 {
				return true
			}
		}
		return false
	}
	sortedPositiveCountKeys := func(m map[string]int) []string {
		keys := make([]string, 0, len(m))
		for k, c := range m {
			if c > 0 {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		return keys
	}

	type activeOpMeta struct {
		key                openAPIOpKey
		opLabel            string
		bOp                *openAPIOpInventory
		hOp                *openAPIOpInventory
		baseUnresolvedBody int
		baseUnresolvedPar  int
		baseHasWeakParams  bool
	}
	var activeOps []activeOpMeta

	for _, k := range opKeys {
		bOp := baseInv.ops[k]
		opIsOA3 := k.isOpenAPI3
		baseHasAnyBody := false
		for _, doc := range bOp.docProfiles {
			if doc.hasBody || doc.pathSwaggerBodies > 0 || doc.opSwaggerBodies > 0 {
				baseHasAnyBody = true
				break
			}
		}
		baseHasStrictBody := (opIsOA3 && len(bOp.mediaTypesWithSchema) > 0 && !bOp.hasBodyFinding) ||
			(!opIsOA3 && bOp.swaggerBodySchemas > 0 && !bOp.hasBodyFinding)
		baseUnresolvedBodies := bOp.unresolvedBodyCount
		baseUnresolvedParams := bOp.unresolvedParamCount
		baseHasWeakParams := hasPositiveCount(bOp.weakParamCounts)
		baseHasStrictParams := hasPositiveCount(bOp.strictParamCounts)
		if !bOp.hasAnyFinding && !baseInv.hasRootTransportFinding && !baseHasStrictBody && !baseHasAnyBody && !baseHasWeakParams && !baseHasStrictParams && baseUnresolvedParams == 0 && baseUnresolvedBodies == 0 {
			continue
		}
		opLabel := fmt.Sprintf("%s %s", strings.ToUpper(k.method), k.path)
		hOp, exists := headInv.ops[k]
		if !exists {
			if bOp.hasAnyFinding || baseInv.hasRootTransportFinding || baseHasWeakParams || baseUnresolvedParams > 0 || baseUnresolvedBodies > 0 {
				return fmt.Sprintf("%s dropped API operation %s during remediation", rel, opLabel)
			}
			if baseHasStrictBody || baseHasAnyBody {
				return fmt.Sprintf("%s dropped API operation %s with strict request body schema during remediation", rel, opLabel)
			}
			return fmt.Sprintf("%s dropped API operation %s with strict parameter schema during remediation", rel, opLabel)
		}
		baseOpCount := max(1, bOp.opCount)
		headOpCount := max(1, hOp.opCount)
		if headOpCount < baseOpCount {
			return fmt.Sprintf("%s dropped API operation %s during remediation (%d base vs %d head)", rel, opLabel, baseOpCount, headOpCount)
		}
		headUnresolvedBodies := hOp.unresolvedBodyCount
		headUnresolvedParams := hOp.unresolvedParamCount
		if bOp.hasBodyFinding || baseUnresolvedBodies > 0 {
			if opIsOA3 {
				for _, mt := range sortedMapKeys(bOp.weakMediaTypes) {
					reqCount := bOp.mediaTypeSchemaCounts[mt]
					if !hOp.mediaTypesWithSchema[mt] || hOp.weakMediaTypes[mt] || hOp.mediaTypeSchemaCounts[mt] < reqCount {
						return fmt.Sprintf("%s dropped request body schema (%s) on %s instead of constraining it during remediation", rel, mt, opLabel)
					}
				}
				for _, mt := range sortedPositiveCountKeys(bOp.mediaTypeSchemaCounts) {
					reqCount := bOp.mediaTypeSchemaCounts[mt]
					if !hOp.mediaTypesWithSchema[mt] || hOp.mediaTypeSchemaCounts[mt] < reqCount {
						if bOp.weakMediaTypes[mt] {
							return fmt.Sprintf("%s dropped request body schema (%s) on %s instead of constraining it during remediation", rel, mt, opLabel)
						}
						return fmt.Sprintf("%s dropped strict request body schema (%s) on %s during remediation", rel, mt, opLabel)
					}
				}
				if baseUnresolvedBodies > 0 {
					if headUnresolvedBodies > 0 {
						return fmt.Sprintf("%s still has unresolved request body on %s after remediation", rel, opLabel)
					}
					newStrictMediaSchemas := 0
					for _, mt := range sortedPositiveCountKeys(hOp.mediaTypeSchemaCounts) {
						if hOp.weakMediaTypes[mt] {
							continue
						}
						hCount := hOp.mediaTypeSchemaCounts[mt]
						bReq := bOp.mediaTypeSchemaCounts[mt]
						if hCount > bReq {
							newStrictMediaSchemas += hCount - bReq
						}
					}
					if newStrictMediaSchemas < baseUnresolvedBodies {
						return fmt.Sprintf("%s dropped request body schema on %s instead of resolving and constraining it during remediation", rel, opLabel)
					}
				}
			} else if hOp.swaggerBodySchemas == 0 || hOp.swaggerBodySchemas < bOp.swaggerBodySchemas {
				return fmt.Sprintf("%s dropped body parameter schema on %s instead of constraining it during remediation", rel, opLabel)
			}
		} else if baseHasStrictBody {
			if opIsOA3 {
				for _, mt := range sortedPositiveCountKeys(bOp.mediaTypeSchemaCounts) {
					if !hOp.mediaTypesWithSchema[mt] || hOp.mediaTypeSchemaCounts[mt] < bOp.mediaTypeSchemaCounts[mt] {
						return fmt.Sprintf("%s dropped strict request body schema (%s) on %s during remediation", rel, mt, opLabel)
					}
				}
			} else if hOp.swaggerBodySchemas == 0 || hOp.swaggerBodySchemas < bOp.swaggerBodySchemas {
				return fmt.Sprintf("%s dropped strict body parameter schema on %s during remediation", rel, opLabel)
			}
		}
		for _, pk := range sortedPositiveCountKeys(bOp.strictParamCounts) {
			reqCount := bOp.strictParamCounts[pk] + bOp.weakParamCounts[pk]
			if hOp.weakParamCounts[pk] > 0 || hOp.strictParamCounts[pk] < reqCount {
				if bOp.weakParamCounts[pk] > 0 {
					return fmt.Sprintf("%s dropped or failed to constrain parameter %q on %s during remediation", rel, pk, opLabel)
				}
				return fmt.Sprintf("%s dropped strict parameter %q on %s during remediation", rel, pk, opLabel)
			}
		}
		if baseHasWeakParams {
			for _, pk := range sortedPositiveCountKeys(bOp.weakParamCounts) {
				reqCount := bOp.strictParamCounts[pk] + bOp.weakParamCounts[pk]
				if hOp.weakParamCounts[pk] > 0 || hOp.strictParamCounts[pk] < reqCount {
					return fmt.Sprintf("%s dropped or failed to constrain parameter %q on %s during remediation", rel, pk, opLabel)
				}
			}
			if hasPositiveCount(hOp.weakParamCounts) || headUnresolvedParams > 0 {
				return fmt.Sprintf("%s still has unconstrained parameter(s) on %s after remediation", rel, opLabel)
			}
		}
		if baseUnresolvedParams > 0 {
			if headUnresolvedParams > 0 || hasPositiveCount(hOp.weakParamCounts) {
				return fmt.Sprintf("%s still has unresolved or unconstrained parameter(s) on %s after remediation", rel, opLabel)
			}
		}
		activeOps = append(activeOps, activeOpMeta{
			key:                k,
			opLabel:            opLabel,
			bOp:                bOp,
			hOp:                hOp,
			baseUnresolvedBody: baseUnresolvedBodies,
			baseUnresolvedPar:  baseUnresolvedParams,
			baseHasWeakParams:  baseHasWeakParams,
		})
	}

	// Run document-level matching FIRST so uniquely assignable documents (e.g., 65+ docs each
	// carrying a unique `/ordersN` plus a shared `GET /health`) resolve cleanly without hitting
	// false ambiguity on the shared operation. A valid injective document assignment guarantees
	// per-operation coverage across every operation, server identity, parameter, body, and
	// unresolved path; genuinely ambiguous multi-document components remain capped at 64.
	if matched, capExceeded := openAPIDocsMatch(baseInv.docs, headInv.docs); !matched {
		if capExceeded {
			return fmt.Sprintf("%s exceeds multi-document OpenAPI verification limit (%d base vs %d head documents)", rel, len(baseInv.docs), len(headInv.docs))
		}
		if len(baseInv.docs) <= maxOpenAPIDocProfilesPerOp && len(headInv.docs) <= maxOpenAPIDocProfilesPerOp {
			diagWorkLeft := maxOpenAPIDiagMatchWork
			for _, ao := range activeOps {
				opMatched, opCap := openAPIDocProfilesMatchWithBudget(ao.bOp.docProfiles, ao.hOp.docProfiles, ao.key.isOpenAPI3, &diagWorkLeft)
				if opCap {
					break
				}
				if !opMatched {
					if ao.baseUnresolvedPar > 0 {
						return fmt.Sprintf("%s dropped or migrated parameter(s) on %s instead of resolving and constraining them in place during remediation", rel, ao.opLabel)
					}
					if ao.bOp.hasBodyFinding || ao.baseUnresolvedBody > 0 || ao.baseHasWeakParams {
						return fmt.Sprintf("%s dropped or migrated request body or parameter schema on %s instead of constraining it in place during remediation", rel, ao.opLabel)
					}
					return fmt.Sprintf("%s dropped or migrated strict request body or parameter schema on %s during remediation", rel, ao.opLabel)
				}
			}
		}
		return fmt.Sprintf("%s migrated or dropped OpenAPI/Swagger operations or contracts across documents during remediation", rel)
	}
	return ""
}

const (
	maxOpenAPIDocProfilesPerOp = 64
	maxOpenAPIDocMatchWork     = 250000
	maxOpenAPIDiagMatchWork    = 16384
)

type openAPIServerKey struct {
	isOpenAPI3 bool
	serverID   string
}

func openAPIServerIdentityCompatible(bServer, hServer string, isOpenAPI3 bool, bOwnerID int, baseServerOwners map[openAPIServerKey]map[int]bool) bool {
	if bServer == "" {
		if hServer == "" || (isOpenAPI3 && hServer == "rel:/") {
			return true
		}
		owners := baseServerOwners[openAPIServerKey{isOpenAPI3: isOpenAPI3, serverID: hServer}]
		for ownerID := range owners {
			if ownerID != bOwnerID {
				return false
			}
		}
		return true
	}
	if isOpenAPI3 && bServer == "rel:/" {
		return hServer == "rel:/" || hServer == ""
	}
	return hServer == bServer
}

func openAPIDocProfileCoversWithServers(bDoc, hDoc openAPIDocOpProfile, isOpenAPI3 bool, bOwnerID int, baseServerOwners map[openAPIServerKey]map[int]bool) bool {
	if !openAPIServerIdentityCompatible(bDoc.serverIdentity, hDoc.serverIdentity, isOpenAPI3, bOwnerID, baseServerOwners) {
		return false
	}
	bUnresParams := bDoc.pathUnresolvedParams + bDoc.opUnresolvedParams
	hUnresParams := hDoc.pathUnresolvedParams + hDoc.opUnresolvedParams
	bNeedsCleanBody := bDoc.hasBody || bDoc.hasBodyFinding || bDoc.unresolvedBodyCount > 0 || bDoc.pathSwaggerBodies > 0 || bDoc.opSwaggerBodies > 0 || bDoc.effectiveSwaggerBodies > 0
	bNeedsCleanParams := len(bDoc.strictParams) > 0 || len(bDoc.weakParams) > 0 || bUnresParams > 0
	if bNeedsCleanBody && (hDoc.hasBodyFinding || hDoc.unresolvedBodyCount > 0 || len(hDoc.weakMediaTypes) > 0) {
		return false
	}
	if bNeedsCleanParams && (hUnresParams > 0 || len(hDoc.weakParams) > 0) {
		return false
	}

	for pk := range bDoc.strictParams {
		if !hDoc.strictParams[pk] || hDoc.weakParams[pk] {
			return false
		}
	}
	for pk := range bDoc.weakParams {
		if !hDoc.strictParams[pk] || hDoc.weakParams[pk] {
			return false
		}
	}
	extraStrictParams := 0
	for pk := range hDoc.strictParams {
		if !hDoc.weakParams[pk] && !bDoc.strictParams[pk] && !bDoc.weakParams[pk] {
			extraStrictParams++
		}
	}

	if isOpenAPI3 {
		for mt := range bDoc.strictMediaTypes {
			if !hDoc.strictMediaTypes[mt] || hDoc.weakMediaTypes[mt] {
				return false
			}
		}
		for mt := range bDoc.weakMediaTypes {
			if !hDoc.strictMediaTypes[mt] || hDoc.weakMediaTypes[mt] {
				return false
			}
		}
		if bDoc.hasBody && (!hDoc.hasBody || hDoc.hasBodyFinding || len(hDoc.strictMediaTypes) == 0) {
			return false
		}
		if bDoc.unresolvedBodyCount > 0 {
			extraStrictMediaTypes := 0
			for mt := range hDoc.strictMediaTypes {
				if !hDoc.weakMediaTypes[mt] && !bDoc.strictMediaTypes[mt] && !bDoc.weakMediaTypes[mt] {
					extraStrictMediaTypes++
				}
			}
			if extraStrictMediaTypes < bDoc.unresolvedBodyCount {
				return false
			}
		}
		if bUnresParams > 0 && extraStrictParams < bUnresParams {
			return false
		}
		return true
	}

	bEffectiveBodies := bDoc.effectiveSwaggerBodies
	if bEffectiveBodies == 0 && (bDoc.pathSwaggerBodies > 0 || bDoc.opSwaggerBodies > 0) {
		bEffectiveBodies = max(bDoc.pathSwaggerBodies, bDoc.opSwaggerBodies)
	}
	hEffectiveBodies := hDoc.effectiveStrictSwaggerBodies
	if hEffectiveBodies == 0 && !hDoc.hasBodyFinding && (hDoc.strictPathSwaggerBodies > 0 || hDoc.strictOpSwaggerBodies > 0) {
		hEffectiveBodies = max(hDoc.strictPathSwaggerBodies, hDoc.strictOpSwaggerBodies)
	}
	if hDoc.hasBodyFinding {
		hEffectiveBodies = 0
	}
	if bEffectiveBodies > 0 && hEffectiveBodies < bEffectiveBodies {
		return false
	}
	if bDoc.opSwaggerBodies >= 2 && (hDoc.hasBodyFinding || hDoc.strictOpSwaggerBodies < bDoc.opSwaggerBodies) {
		return false
	}
	if bDoc.hasBody && (!hDoc.hasBody || hDoc.hasBodyFinding || hEffectiveBodies == 0) {
		return false
	}
	for bk := range bDoc.recoverableWeakBodyKeys {
		if hDoc.hasBodyFinding || !hDoc.strictSwaggerBodyKeys[bk] {
			return false
		}
	}
	if bUnresParams > 0 {
		if hDoc.hasBodyFinding {
			return false
		}
		extraEffectiveBodies := max(0, hEffectiveBodies-bEffectiveBodies)
		if extraStrictParams+extraEffectiveBodies < bUnresParams {
			return false
		}
	}
	return true
}

func openAPIBipartiteMatch(adj [][]int, nHead int) bool {
	matchHead := make([]int, nHead)
	for i := range matchHead {
		matchHead[i] = -1
	}
	var augment func(bi int, visited []bool) bool
	augment = func(bi int, visited []bool) bool {
		for _, hi := range adj[bi] {
			if visited[hi] {
				continue
			}
			visited[hi] = true
			if matchHead[hi] == -1 || augment(matchHead[hi], visited) {
				matchHead[hi] = bi
				return true
			}
		}
		return false
	}
	for bi := range adj {
		visited := make([]bool, nHead)
		if !augment(bi, visited) {
			return false
		}
	}
	return true
}

// openAPIMatchBipartiteComponents solves injective bipartite matching by iteratively peeling
// forced matches (base nodes with exactly 1 available head candidate) and then partitioning
// the remaining ambiguous subgraph into connected components. Each ambiguous component is
// capped at maxOpenAPIDocProfilesPerOp (64) on both sides so independent documents scale
// cleanly while large ambiguous components fail closed.
func openAPIMatchBipartiteComponents(adj [][]int, nHead int) (matched bool, capExceeded bool) {
	nBase := len(adj)
	if nBase == 0 {
		return true, false
	}
	revAdj := make([][]int, nHead)
	deg := make([]int, nBase)
	queue := make([]int, 0, nBase)
	for bi, hs := range adj {
		if len(hs) == 0 {
			return false, false
		}
		deg[bi] = len(hs)
		for _, hi := range hs {
			revAdj[hi] = append(revAdj[hi], bi)
		}
		if len(hs) == 1 {
			queue = append(queue, bi)
		}
	}
	baseMatched := make([]bool, nBase)
	headMatched := make([]bool, nHead)
	for qHead := 0; qHead < len(queue); qHead++ {
		bi := queue[qHead]
		if baseMatched[bi] {
			continue
		}
		chosenH := -1
		for _, hi := range adj[bi] {
			if !headMatched[hi] {
				chosenH = hi
				break
			}
		}
		if chosenH < 0 {
			return false, false
		}
		baseMatched[bi] = true
		headMatched[chosenH] = true
		for _, otherB := range revAdj[chosenH] {
			if baseMatched[otherB] {
				continue
			}
			deg[otherB]--
			if deg[otherB] == 0 {
				return false, false
			}
			if deg[otherB] == 1 {
				queue = append(queue, otherB)
			}
		}
	}
	baseVisited := make([]bool, nBase)
	headVisited := make([]bool, nHead)
	for startB := 0; startB < nBase; startB++ {
		if baseMatched[startB] || baseVisited[startB] {
			continue
		}
		var compBase []int
		var compHead []int
		baseVisited[startB] = true
		compBase = append(compBase, startB)
		for i := 0; i < len(compBase); i++ {
			bi := compBase[i]
			for _, hi := range adj[bi] {
				if headMatched[hi] || headVisited[hi] {
					continue
				}
				headVisited[hi] = true
				compHead = append(compHead, hi)
				if len(compHead) > maxOpenAPIDocProfilesPerOp {
					return false, true
				}
				for _, nb := range revAdj[hi] {
					if baseMatched[nb] || baseVisited[nb] {
						continue
					}
					baseVisited[nb] = true
					compBase = append(compBase, nb)
					if len(compBase) > maxOpenAPIDocProfilesPerOp {
						return false, true
					}
				}
			}
		}
		if len(compHead) < len(compBase) {
			return false, false
		}
		headLocal := make(map[int]int, len(compHead))
		for localH, hi := range compHead {
			headLocal[hi] = localH
		}
		compAdj := make([][]int, len(compBase))
		for localB, bi := range compBase {
			for _, hi := range adj[bi] {
				if headMatched[hi] {
					continue
				}
				compAdj[localB] = append(compAdj[localB], headLocal[hi])
			}
			if len(compAdj[localB]) == 0 {
				return false, false
			}
		}
		if !openAPIBipartiteMatch(compAdj, len(compHead)) {
			return false, false
		}
	}
	return true, false
}

// openAPIDocProfilesMatch verifies an injective matching from every base document operation
// profile to a distinct head document operation profile using server-indexed candidate lookup,
// forced-match peeling, and per-component Kuhn augmenting-path matching bounded by
// maxOpenAPIDocProfilesPerOp (64) per ambiguous component and maxOpenAPIDocMatchWork overall.
func openAPIDocProfilesMatch(baseDocs, headDocs []openAPIDocOpProfile, isOpenAPI3 bool) (matched bool, capExceeded bool) {
	workLeft := maxOpenAPIDocMatchWork
	return openAPIDocProfilesMatchWithBudget(baseDocs, headDocs, isOpenAPI3, &workLeft)
}

func openAPIDocProfilesMatchWithBudget(baseDocs, headDocs []openAPIDocOpProfile, isOpenAPI3 bool, workLeft *int) (matched bool, capExceeded bool) {
	nBase := len(baseDocs)
	nHead := len(headDocs)
	if nBase == 0 {
		return true, false
	}
	if nHead < nBase {
		return false, false
	}
	baseServerOwners := make(map[openAPIServerKey]map[int]bool, nBase)
	for bi, bDoc := range baseDocs {
		if bDoc.serverIdentity == "" {
			continue
		}
		sk := openAPIServerKey{isOpenAPI3: isOpenAPI3, serverID: bDoc.serverIdentity}
		if baseServerOwners[sk] == nil {
			baseServerOwners[sk] = make(map[int]bool)
		}
		baseServerOwners[sk][bi] = true
	}
	if nBase == 1 && nHead == 1 {
		if *workLeft <= 0 {
			return false, true
		}
		*workLeft--
		return openAPIDocProfileCoversWithServers(baseDocs[0], headDocs[0], isOpenAPI3, 0, baseServerOwners), false
	}
	headByServer := make(map[string][]int, nHead)
	allHead := make([]int, nHead)
	for hi, hDoc := range headDocs {
		allHead[hi] = hi
		headByServer[hDoc.serverIdentity] = append(headByServer[hDoc.serverIdentity], hi)
		if isOpenAPI3 && hDoc.serverIdentity == "" {
			headByServer["rel:/"] = append(headByServer["rel:/"], hi)
		}
	}
	adj := make([][]int, nBase)
	for bi := 0; bi < nBase; bi++ {
		cands := allHead
		if baseDocs[bi].serverIdentity != "" {
			cands = headByServer[baseDocs[bi].serverIdentity]
		}
		if len(cands) == 0 {
			return false, false
		}
		if len(cands) > *workLeft {
			*workLeft = 0
			return false, true
		}
		for _, hi := range cands {
			*workLeft--
			if openAPIDocProfileCoversWithServers(baseDocs[bi], headDocs[hi], isOpenAPI3, bi, baseServerOwners) {
				adj[bi] = append(adj[bi], hi)
			}
		}
		if len(adj[bi]) == 0 {
			return false, false
		}
	}
	return openAPIMatchBipartiteComponents(adj, nHead)
}

func openAPIDocCovers(bDoc, hDoc openAPIDocInventory, bDocIdx int, baseServerOwners map[openAPIServerKey]map[int]bool) bool {
	if bDoc.isOpenAPI3 != hDoc.isOpenAPI3 {
		return false
	}
	if bDoc.hasRootFinding && hDoc.hasRootFinding {
		return false
	}
	if len(bDoc.ops) == 0 {
		if !openAPIServerIdentityCompatible(bDoc.rootServerID, hDoc.rootServerID, bDoc.isOpenAPI3, bDocIdx, baseServerOwners) {
			return false
		}
	}
	for pathName := range bDoc.unresolvedPaths {
		if hDoc.unresolvedPaths[pathName] {
			return false
		}
		expectedServerID := bDoc.rootServerID
		if srvID, ok := bDoc.unresolvedPathServers[pathName]; ok {
			expectedServerID = srvID
		}
		bOpsOnPath := 0
		for k := range bDoc.ops {
			if k.path == pathName {
				bOpsOnPath++
			}
		}
		hOpsOnPath := 0
		newCompatibleOps := 0
		for k, hOp := range hDoc.ops {
			if k.path != pathName {
				continue
			}
			hOpsOnPath++
			if _, existedInBase := bDoc.ops[k]; !existedInBase {
				if !openAPIServerIdentityCompatible(expectedServerID, hOp.serverIdentity, bDoc.isOpenAPI3, bDocIdx, baseServerOwners) {
					return false
				}
				newCompatibleOps++
			}
		}
		if hOpsOnPath < bOpsOnPath+1 || newCompatibleOps < 1 {
			return false
		}
	}
	for opKey, bOpProf := range bDoc.ops {
		hOpProf, exists := hDoc.ops[opKey]
		if !exists {
			return false
		}
		if !openAPIDocProfileCoversWithServers(bOpProf, hOpProf, bDoc.isOpenAPI3, bDocIdx, baseServerOwners) {
			return false
		}
	}
	return true
}

// openAPIDocsMatch verifies a single consistent injective document assignment from every
// non-empty base OpenAPI/Swagger document to a distinct head document across all operations,
// unresolved paths, and effective server identities. Document reordering is permitted while
// cross-document or cross-server contract migration is rejected. Uses inverted indexes on
// operations/paths/servers plus forced-match peeling and per-component matching so independent
// documents scale beyond 64 while ambiguous components remain capped at 64.
func openAPIDocsMatch(baseDocs, headDocs []openAPIDocInventory) (matched bool, capExceeded bool) {
	type indexedDoc struct {
		origIdx int
		doc     openAPIDocInventory
	}
	type openAPIOpServerKey struct {
		opKey    openAPIOpKey
		serverID string
	}
	relevantBase := make([]indexedDoc, 0, len(baseDocs))
	baseServerOwners := make(map[openAPIServerKey]map[int]bool)
	recordOwner := func(isOA3 bool, sid string, idx int) {
		if sid == "" {
			return
		}
		sk := openAPIServerKey{isOpenAPI3: isOA3, serverID: sid}
		if baseServerOwners[sk] == nil {
			baseServerOwners[sk] = make(map[int]bool)
		}
		baseServerOwners[sk][idx] = true
	}
	for i, bDoc := range baseDocs {
		recordOwner(bDoc.isOpenAPI3, bDoc.rootServerID, i)
		for _, srvID := range bDoc.unresolvedPathServers {
			recordOwner(bDoc.isOpenAPI3, srvID, i)
		}
		for _, opProf := range bDoc.ops {
			recordOwner(bDoc.isOpenAPI3, opProf.serverIdentity, i)
		}
		if len(bDoc.ops) == 0 && len(bDoc.unresolvedPaths) == 0 {
			continue
		}
		relevantBase = append(relevantBase, indexedDoc{origIdx: i, doc: bDoc})
	}
	nBase := len(relevantBase)
	nHead := len(headDocs)
	if nBase == 0 {
		return true, false
	}
	if nHead < nBase {
		return false, false
	}
	if nBase == 1 && nHead == 1 {
		return openAPIDocCovers(relevantBase[0].doc, headDocs[0], relevantBase[0].origIdx, baseServerOwners), false
	}

	headByOp := make(map[openAPIOpKey][]int)
	headByOpServer := make(map[openAPIOpServerKey][]int)
	headByPath := make(map[openAPIUnresolvedPathKey][]int)
	for hi, hDoc := range headDocs {
		seenPaths := make(map[openAPIUnresolvedPathKey]bool)
		for opKey, hOp := range hDoc.ops {
			headByOp[opKey] = append(headByOp[opKey], hi)
			if hOp.serverIdentity != "" {
				sk := openAPIOpServerKey{opKey: opKey, serverID: hOp.serverIdentity}
				headByOpServer[sk] = append(headByOpServer[sk], hi)
			} else if hDoc.isOpenAPI3 {
				sk := openAPIOpServerKey{opKey: opKey, serverID: "rel:/"}
				headByOpServer[sk] = append(headByOpServer[sk], hi)
			}
			pk := openAPIUnresolvedPathKey{isOpenAPI3: hDoc.isOpenAPI3, path: opKey.path}
			if !seenPaths[pk] {
				seenPaths[pk] = true
				headByPath[pk] = append(headByPath[pk], hi)
			}
		}
	}

	candsByBase := make([][]int, nBase)
	for bi, bEntry := range relevantBase {
		bDoc := bEntry.doc
		var cands []int
		hasCands := false
		chooseSmaller := func(list []int) {
			if !hasCands || len(list) < len(cands) {
				cands = list
				hasCands = true
			}
		}
		for opKey, bOpProf := range bDoc.ops {
			chooseSmaller(headByOp[opKey])
			if bOpProf.serverIdentity != "" {
				chooseSmaller(headByOpServer[openAPIOpServerKey{opKey: opKey, serverID: bOpProf.serverIdentity}])
			}
		}
		for pathName := range bDoc.unresolvedPaths {
			chooseSmaller(headByPath[openAPIUnresolvedPathKey{isOpenAPI3: bDoc.isOpenAPI3, path: pathName}])
		}
		if !hasCands || len(cands) == 0 {
			return false, false
		}
		candsByBase[bi] = cands
	}

	work := 0
	adj := make([][]int, nBase)
	for bi, bEntry := range relevantBase {
		bDoc := bEntry.doc
		for _, hi := range candsByBase[bi] {
			work++
			if work > maxOpenAPIDocMatchWork {
				return false, true
			}
			if openAPIDocCovers(bDoc, headDocs[hi], bEntry.origIdx, baseServerOwners) {
				adj[bi] = append(adj[bi], hi)
			}
		}
		if len(adj[bi]) == 0 {
			return false, false
		}
	}
	return openAPIMatchBipartiteComponents(adj, nHead)
}

func sortedMapKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedCountMapKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
