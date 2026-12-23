package scanner

import (
	"fmt"
	"math/big"
	"sort"
	"strings"

	"github.com/odvcencio/gotreesitter"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// --- Terraform Per-Object Identity Preservation ---

type tfIAMSubPolicyInfo struct {
	key                     string
	startLine               int
	endLine                 int
	hasContent              bool
	hasPositiveAccess       bool
	referencedIAMPolicyDocs map[string]bool
	isUnresolvedDynKey      bool
	dynGroupKey             string
	dynItemKey              string
	hasUnresolvedDynName    bool
}

type tfHardeningBlockInfo struct {
	addr                        string
	blkType                     string
	resType                     string
	resName                     string
	startLine                   int
	endLine                     int
	countIsZero                 bool
	unconditional               bool
	isInternalLB                bool
	isInternalGCPBackend        bool
	hasIngressRule              bool
	gcpEgressActive             bool
	gcpDirectionUnknownOnBudget bool
	hasIAMPolicyContent         bool
	isAccessBlock               bool
	hasPositiveWAF              bool
	hasPositiveAccess           bool
	hasPositiveAPI              bool
	referencedSGNames           map[string]bool
	referencedIAMPolicyDocs     map[string]bool
	rolePolicies                map[string]tfIAMSubPolicyInfo
	resolvedDynInlineItems      map[string][]tfIAMSubPolicyInfo
	unnamedInlinePolicyCount    int
	dynInlineCount              int
}

func hclExtractTFResourceRef(
	expr *gotreesitter.Node,
	lang *gotreesitter.Language,
	src []byte,
	localExprs map[string]tfLocalExprEntry,
	wantKind, wantType, wantAttr string,
	depth int,
) (string, bool) {
	if expr == nil || expr.HasError() || depth > 8 || hclExprHasConditional(expr, lang) {
		return "", false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return "", false
	}
	if _, isStr := hclExprStaticString(n, lang, src); isStr {
		return "", false
	}
	switch n.Type(lang) {
	case "template_expr", "quoted_template", "heredoc_template", "literal_value":
		return "", false
	}
	parts, ok := hclExtractAttrPath(n, lang, src)
	if !ok || len(parts) < 2 {
		return "", false
	}
	if parts[0] == "local" {
		if localExprs == nil {
			return "", false
		}
		entry, exists := localExprs[parts[1]]
		if !exists || entry.node == nil {
			return "", false
		}
		targetExpr, targetLang, targetSrc := entry.node, entry.lang, entry.src
		if len(parts) > 2 {
			nested, found := hclLookupObjectAttrExpr(targetExpr, targetLang, targetSrc, parts[2:])
			if !found {
				return "", false
			}
			targetExpr = nested
		}
		return hclExtractTFResourceRef(targetExpr, targetLang, targetSrc, localExprs, wantKind, wantType, wantAttr, depth+1)
	}
	switch wantKind {
	case "resource":
		if len(parts) == 3 && parts[0] == wantType && (wantAttr == "" || parts[2] == wantAttr) && parts[1] != "" {
			return parts[1], true
		}
	case "data":
		if len(parts) == 4 && parts[0] == "data" && parts[1] == wantType && (wantAttr == "" || parts[3] == wantAttr) && parts[2] != "" {
			return parts[2], true
		}
	}
	return "", false
}

func collectHCLExprTFRefs(
	expr *gotreesitter.Node,
	lang *gotreesitter.Language,
	src []byte,
	localExprs map[string]tfLocalExprEntry,
	wantKind, wantType, wantAttr string,
	depth int,
	dst map[string]bool,
) map[string]bool {
	if expr == nil || expr.HasError() || depth > 8 {
		return dst
	}
	if refName, ok := hclExtractTFResourceRef(expr, lang, src, localExprs, wantKind, wantType, wantAttr, depth); ok {
		if dst == nil {
			dst = make(map[string]bool)
		}
		dst[refName] = true
		return dst
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return dst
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
			return collectHCLExprTFRefs(argsNode.NamedChild(0), lang, src, localExprs, wantKind, wantType, wantAttr, depth+1, dst)
		}
		return dst
	}
	if n.Type(lang) == "collection_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	if n.Type(lang) == "tuple" {
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			t := ch.Type(lang)
			if t == "tuple_start" || t == "tuple_end" {
				continue
			}
			dst = collectHCLExprTFRefs(ch, lang, src, localExprs, wantKind, wantType, wantAttr, depth+1, dst)
		}
		return dst
	}
	if hclExprHasConditional(n, lang) {
		return dst
	}
	if parts, ok := hclExtractAttrPath(n, lang, src); ok && len(parts) >= 2 && parts[0] == "local" && localExprs != nil {
		if entry, exists := localExprs[parts[1]]; exists && entry.node != nil {
			targetExpr, targetLang, targetSrc := entry.node, entry.lang, entry.src
			if len(parts) > 2 {
				nested, found := hclLookupObjectAttrExpr(targetExpr, targetLang, targetSrc, parts[2:])
				if !found {
					return dst
				}
				targetExpr = nested
			}
			return collectHCLExprTFRefs(targetExpr, targetLang, targetSrc, localExprs, wantKind, wantType, wantAttr, depth+1, dst)
		}
	}
	return dst
}

func collectHCLAttrTFRefs(
	body *gotreesitter.Node,
	attrName string,
	lang *gotreesitter.Language,
	src []byte,
	localExprs map[string]tfLocalExprEntry,
	wantKind, wantType, wantAttr string,
	dst map[string]bool,
) map[string]bool {
	for _, a := range hclBodyAttrs(body, lang, src, attrName) {
		if refName, ok := hclExtractTFResourceRef(a.expr, lang, src, localExprs, wantKind, wantType, wantAttr, 0); ok {
			if dst == nil {
				dst = make(map[string]bool)
			}
			dst[refName] = true
		}
	}
	return dst
}

func tfIAMPolicyDocumentHasContent(blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if len(hclSubBlocks(blkBody, lang, src, "statement")) > 0 {
		return true
	}
	for _, dyn := range hclSubBlocks(blkBody, lang, src, "dynamic") {
		_, dLabels, _ := hclBlockHeader(dyn, lang, src)
		if len(dLabels) > 0 && dLabels[0] == "statement" {
			return true
		}
	}
	for _, attrName := range []string{"source_policy_documents", "override_policy_documents", "source_json", "override_json"} {
		if hclBodyHasNonEmptyAttr(blkBody, lang, src, attrName) {
			return true
		}
	}
	return false
}

func tfAzureNSGRuleMayBeInboundAllow(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) bool {
	if dir, _, resolved := hclBodyFirstStaticStringInScope(body, lang, src, "direction", scope); resolved && !strings.EqualFold(dir, "Inbound") {
		return false
	}
	if access, _, resolved := hclBodyFirstStaticStringInScope(body, lang, src, "access", scope); resolved && !strings.EqualFold(access, "Allow") {
		return false
	}
	return true
}

type tfTargetedLocalMap struct {
	exprs map[string]*gotreesitter.Node
	dups  map[string]bool
}

func collectTFTargetedLocalMap(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) *tfTargetedLocalMap {
	lm := &tfTargetedLocalMap{
		exprs: make(map[string]*gotreesitter.Node),
		dups:  make(map[string]bool),
	}
	if root == nil {
		return lm
	}
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkType != "locals" || len(labels) != 0 || blkBody == nil {
			continue
		}
		for i := 0; i < blkBody.ChildCount(); i++ {
			ch := blkBody.Child(i)
			if ch.Type(lang) != "attribute" {
				continue
			}
			var attrName string
			var exprNode *gotreesitter.Node
			for j := 0; j < ch.ChildCount(); j++ {
				part := ch.Child(j)
				switch part.Type(lang) {
				case "identifier":
					if attrName == "" {
						attrName = strings.TrimSpace(part.Text(src))
					}
				case "expression":
					exprNode = part
				}
			}
			if attrName == "" || exprNode == nil {
				continue
			}
			attrName = hclCanonicalObjectKey(attrName)
			if lm.dups[attrName] {
				continue
			}
			if _, exists := lm.exprs[attrName]; exists {
				delete(lm.exprs, attrName)
				lm.dups[attrName] = true
				continue
			}
			lm.exprs[attrName] = exprNode
		}
	}
	return lm
}

type tfTargetedStepKind uint8

const (
	tfStepAttr tfTargetedStepKind = iota
	tfStepLegacyIndex
	tfStepString
	tfStepNumber
	tfStepBool
)

type tfTargetedNumber struct {
	rat           *big.Rat
	negZero       bool
	fromArith     bool
	inexactBinary bool
}

type tfTargetedStep struct {
	kind    tfTargetedStepKind
	key     string
	index   int
	num     tfTargetedNumber
	boolVal bool
}

func extractTFHardeningBlocks(rel string, src []byte, pol policy.Policy, externalWAFIdx *hardeningWAFIndex) (map[string]tfHardeningBlockInfo, bool) {
	tree, lang := parseHCLTree(src)
	if tree == nil {
		return nil, false
	}
	root := tree.RootNode()
	locals, localsBudgetExceeded := collectTFFileLocalsWithBudget(root, lang, src)
	allowPositive := !root.HasError() && !hclTreeHasDuplicateAttrs(root, lang, src) && !localsBudgetExceeded
	scope := hclEvalScope{locals: locals}
	docBodies := collectTFIAMPolicyDocBodies(root, lang, src)
	wafIdx := externalWAFIdx
	if wafIdx == nil {
		wafIdx = newHardeningWAFIndex()
		collectTFWAFAssociationsFromRoot(rel, root, lang, src, wafIdx)
	}
	localExprs := wafIdx.moduleLocalExprs(rel, root, lang, src)
	fileVars := wafIdx.moduleVars(rel, root, lang, src)
	emptyExempts := newFileExemptionCache(nil)
	var targetedLocals *tfTargetedLocalMap

	out := make(map[string]tfHardeningBlockInfo)
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if (blkType != "resource" && blkType != "data") || len(labels) < 2 || blkBody == nil {
			continue
		}
		resType, resName := labels[0], labels[1]
		addr := fmt.Sprintf("%s.%s.%s", blkType, resType, resName)
		startLine := int(blk.StartPoint().Row) + 1
		blockAllowPositive := allowPositive && !hclBodyCountIsZero(blkBody, lang, src)

		info := tfHardeningBlockInfo{
			addr:          addr,
			blkType:       blkType,
			resType:       resType,
			resName:       resName,
			startLine:     startLine,
			endLine:       int(blk.EndPoint().Row) + 1,
			countIsZero:   hclBodyCountIsZero(blkBody, lang, src),
			unconditional: hclBodyIsUnconditionallyCreated(blkBody, lang, src),
		}

		var tmpFP model.FilePosture
		switch {
		case blkType == "resource" && (resType == "aws_lb" || resType == "aws_alb"):
			if isInternal, ok := hclBodyFirstStaticBool(blkBody, lang, src, "internal"); ok && isInternal {
				info.isInternalLB = true
			}
			if lbType, ok := hclBodyFirstStaticString(blkBody, lang, src, "load_balancer_type"); ok && !strings.EqualFold(lbType, "application") {
				info.isInternalLB = true
			}
			if !info.isInternalLB && wafIdx.isTFWAFProtected(rel, resType, resName) && blockAllowPositive {
				tmpFP.Hardening.HasWAFOrRateLimit = true
			}
		case blkType == "resource" && resType == "aws_cloudfront_distribution":
			if hclBodyHasUnconditionalWebACLIDAttr(blkBody, lang, src, rel, localExprs, fileVars, wafIdx) && blockAllowPositive {
				tmpFP.Hardening.HasWAFOrRateLimit = true
			}
		case blkType == "resource" && (resType == "aws_api_gateway_stage" || resType == "aws_apigatewayv2_stage"):
			hasInlineThrottle := tfStageHasInlineThrottle(blkBody, lang, src)
			hasInlineWAF := hclBodyHasUnconditionalWebACLARNAttr(blkBody, lang, src, rel, localExprs, fileVars, wafIdx) ||
				hclBodyHasUnconditionalWebACLIDAttr(blkBody, lang, src, rel, localExprs, fileVars, wafIdx)
			if (hasInlineThrottle || hasInlineWAF || wafIdx.isTFWAFProtected(rel, resType, resName) || wafIdx.isTFThrottleProtected(rel, resType, resName)) && blockAllowPositive {
				tmpFP.Hardening.HasWAFOrRateLimit = true
			}
		case blkType == "resource" && resType == "azurerm_application_gateway":
			hasFWPolicy := hclBodyHasUnconditionalAzureFirewallPolicyIDAttr(blkBody, lang, src, rel, localExprs, fileVars, wafIdx)
			hasEnabledWAF := tfAzureAppGWHasEnforcingWAFConfig(blkBody, lang, src)
			if (hasFWPolicy || hasEnabledWAF) && blockAllowPositive {
				tmpFP.Hardening.HasWAFOrRateLimit = true
			}
		case blkType == "resource" && resType == "google_compute_backend_service":
			if scheme, ok := hclBodyFirstStaticString(blkBody, lang, src, "load_balancing_scheme"); ok && strings.HasPrefix(strings.ToUpper(scheme), "INTERNAL") {
				info.isInternalGCPBackend = true
			}
			if !info.isInternalGCPBackend && (hclBodyHasUnconditionalGCPCloudArmorPolicyAttr(blkBody, lang, src, "security_policy", localExprs, fileVars) || hclBodyHasUnconditionalGCPCloudArmorPolicyAttr(blkBody, lang, src, "edge_security_policy", localExprs, fileVars)) && blockAllowPositive {
				tmpFP.Hardening.HasWAFOrRateLimit = true
			}
		case blkType == "resource" && resType == "cloudflare_zone_settings_override":
			scanTFCloudflareZoneWAF(rel, resName, startLine, blkBody, lang, src, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "aws_security_group":
			if len(hclSubBlocks(blkBody, lang, src, "ingress")) > 0 {
				info.hasIngressRule = true
			} else {
				for _, dyn := range hclSubBlocks(blkBody, lang, src, "dynamic") {
					_, dLabels, _ := hclBlockHeader(dyn, lang, src)
					if len(dLabels) > 0 && dLabels[0] == "ingress" {
						info.hasIngressRule = true
						break
					}
				}
			}
			info.isAccessBlock = info.hasIngressRule
			scanTFAWSSecurityGroup(rel, resName, startLine, blkBody, lang, src, scope, pol, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "aws_security_group_rule":
			rt, typePresent, typeResolved := hclBodyFirstStaticStringInScope(blkBody, lang, src, "type", scope)
			if typeResolved && strings.EqualFold(rt, "ingress") {
				info.hasIngressRule = true
			}
			info.isAccessBlock = info.hasIngressRule || (localsBudgetExceeded && (!typePresent || !typeResolved))
			info.referencedSGNames = collectHCLAttrTFRefs(blkBody, "security_group_id", lang, src, localExprs, "resource", "aws_security_group", "id", info.referencedSGNames)
			scanTFAWSSecurityGroupRule(rel, resName, startLine, blkBody, lang, src, scope, pol, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "aws_vpc_security_group_ingress_rule":
			info.hasIngressRule = true
			info.isAccessBlock = true
			info.referencedSGNames = collectHCLAttrTFRefs(blkBody, "security_group_id", lang, src, localExprs, "resource", "aws_security_group", "id", info.referencedSGNames)
			scanTFAWSVPCSGIngressRule(rel, resName, startLine, blkBody, lang, src, scope, pol, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "azurerm_network_security_group":
			secRules := hclSubBlocks(blkBody, lang, src, "security_rule")
			info.hasIngressRule = len(secRules) > 0
			for _, sr := range secRules {
				if _, _, srBody := hclBlockHeader(sr, lang, src); srBody != nil && tfAzureNSGRuleMayBeInboundAllow(srBody, lang, src, scope) {
					info.isAccessBlock = true
					break
				}
			}
			scanTFAzureNSG(rel, resName, startLine, blkBody, lang, src, scope, pol, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "azurerm_network_security_rule":
			info.hasIngressRule = true
			info.isAccessBlock = tfAzureNSGRuleMayBeInboundAllow(blkBody, lang, src, scope)
			scanTFAzureNSGRule(rel, resName, startLine, blkBody, lang, src, scope, pol, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "google_compute_firewall":
			disabled, disabledKnown := hclBodyFirstStaticBool(blkBody, lang, src, "disabled")
			disabledAttrPresent := len(hclBodyAttrs(blkBody, lang, src, "disabled")) > 0
			definitelyEnabled := !disabledAttrPresent || (disabledKnown && !disabled)
			dirAttrs := hclBodyAttrs(blkBody, lang, src, "direction")
			dir, dirPresent, dirResolved := hclBodyFirstStaticStringInScope(blkBody, lang, src, "direction", scope)
			targetedDirResolved := false
			targetedDirIsEgress := false
			targetedDirAmbiguous := false
			if !dirResolved && len(dirAttrs) == 1 && !root.HasError() {
				if targetedLocals == nil {
					targetedLocals = collectTFTargetedLocalMap(root, lang, src)
				}
				td, ok, amb := resolveTFTargetedLocalString(dirAttrs[0].expr, lang, src, targetedLocals)
				targetedDirAmbiguous = amb
				if ok {
					targetedDirResolved = true
					targetedDirIsEgress = strings.EqualFold(strings.TrimSpace(td), "EGRESS")
				}
			}
			hasAllow := len(hclSubBlocks(blkBody, lang, src, "allow")) > 0
			hasIngressOnlyAttrs := hclBodyHasNonEmptyAttr(blkBody, lang, src, "source_ranges") ||
				hclBodyHasNonEmptyAttr(blkBody, lang, src, "source_tags") ||
				hclBodyHasNonEmptyAttr(blkBody, lang, src, "source_service_accounts")
			hasEgressOnlyAttrs := hclBodyHasUnconditionalNonEmptyAttr(blkBody, lang, src, "destination_ranges")
			isStaticEgress := (dirResolved && strings.EqualFold(dir, "EGRESS")) ||
				(!localsBudgetExceeded && !hasIngressOnlyAttrs && !targetedDirAmbiguous && targetedDirResolved && targetedDirIsEgress)
			info.hasIngressRule = !disabled && !isStaticEgress && hasAllow
			info.gcpEgressActive = blockAllowPositive && definitelyEnabled && isStaticEgress && hasAllow
			// Under localsBudgetExceeded, only permit head to resolve a budget-obscured `direction`
			// to active EGRESS when either targeted O(1) resolution proves `direction == "EGRESS"`,
			// or `direction` remains unresolved (and unambiguous) with explicit `destination_ranges`
			// and zero ingress-only source attributes. Note: Google Cloud itself supports
			// `destination_ranges` on INGRESS rules, while the Terraform `google_compute_firewall`
			// provider separately requires an ingress source field (`source_ranges`, `source_tags`,
			// or `source_service_accounts`) for INGRESS rules (so a Terraform rule with
			// `destination_ranges` and none of those ingress source fields can only be valid as EGRESS).
			egressEvidenceOnBudget := targetedDirIsEgress || (!targetedDirResolved && !targetedDirAmbiguous && hasEgressOnlyAttrs)
			info.gcpDirectionUnknownOnBudget = localsBudgetExceeded && !disabled && hasAllow && dirPresent && len(dirAttrs) == 1 && !dirResolved && !hasIngressOnlyAttrs && egressEvidenceOnBudget
			info.isAccessBlock = info.hasIngressRule
			scanTFGCPFirewall(rel, resName, startLine, blkBody, lang, src, scope, pol, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "data" && resType == "aws_iam_policy_document":
			info.hasIAMPolicyContent = tfIAMPolicyDocumentHasContent(blkBody, lang, src)
			info.isAccessBlock = info.hasIAMPolicyContent
			for _, attrName := range []string{"source_policy_documents", "override_policy_documents", "source_json", "override_json"} {
				for _, a := range hclBodyAttrs(blkBody, lang, src, attrName) {
					info.referencedIAMPolicyDocs = collectHCLExprTFRefs(a.expr, lang, src, localExprs, "data", "aws_iam_policy_document", "json", 0, info.referencedIAMPolicyDocs)
				}
			}
			scanTFIAMPolicyDocumentDataWithDocs(rel, resName, startLine, blkBody, lang, src, scope, docBodies, nil, pol, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && (resType == "aws_iam_policy" || resType == "aws_iam_role_policy" || resType == "aws_iam_user_policy" || resType == "aws_iam_group_policy" || resType == "aws_s3_bucket_policy" || resType == "aws_sqs_queue_policy" || resType == "aws_sns_topic_policy" || resType == "aws_kms_key"):
			info.hasIAMPolicyContent = hclBodyHasNonEmptyAttr(blkBody, lang, src, "policy")
			info.isAccessBlock = info.hasIAMPolicyContent || resType != "aws_kms_key"
			info.referencedIAMPolicyDocs = collectHCLAttrTFRefs(blkBody, "policy", lang, src, localExprs, "data", "aws_iam_policy_document", "json", info.referencedIAMPolicyDocs)
			scanTFIAMPolicyAttr(rel, resType+"."+resName, "tf-iam-strict:"+resType+"."+resName, startLine, blkBody, "policy", lang, src, scope, pol, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "aws_iam_role":
			info.rolePolicies = make(map[string]tfIAMSubPolicyInfo)
			assumeAttrs := hclBodyAttrs(blkBody, lang, src, "assume_role_policy")
			inlineBlks := hclSubBlocks(blkBody, lang, src, "inline_policy")
			var dynInlineBlks []*gotreesitter.Node
			for _, dyn := range hclSubBlocks(blkBody, lang, src, "dynamic") {
				_, dynLabels, dynBody := hclBlockHeader(dyn, lang, src)
				if dynBody != nil && len(dynLabels) > 0 && dynLabels[0] == "inline_policy" {
					dynInlineBlks = append(dynInlineBlks, dyn)
				}
			}
			info.dynInlineCount = len(dynInlineBlks)
			info.hasIAMPolicyContent = hclBodyHasNonEmptyAttr(blkBody, lang, src, "assume_role_policy") || len(inlineBlks) > 0 || len(dynInlineBlks) > 0
			info.isAccessBlock = info.hasIAMPolicyContent
			info.referencedIAMPolicyDocs = collectHCLAttrTFRefs(blkBody, "assume_role_policy", lang, src, localExprs, "data", "aws_iam_policy_document", "json", info.referencedIAMPolicyDocs)

			// First evaluate dynamic "inline_policy" blocks so unresolved dynamic blocks withhold
			// positive credit on the role (matching scanTFAWSIAMRole) and cannot be deleted to cheat.
			dynUnresolved := false
			addRoleSubPolicy := func(fullSubKey string, subInfo tfIAMSubPolicyInfo) {
				if existing, dup := info.rolePolicies[fullSubKey]; dup {
					// Duplicate inline_policy name on the same role fails closed.
					if existing.startLine < subInfo.startLine {
						subInfo.startLine = existing.startLine
					}
					if existing.endLine > subInfo.endLine {
						subInfo.endLine = existing.endLine
					}
					subInfo.hasContent = existing.hasContent || subInfo.hasContent
					subInfo.hasPositiveAccess = false
					subInfo.referencedIAMPolicyDocs = nil
				}
				info.rolePolicies[fullSubKey] = subInfo
			}
			for dynIdx, dyn := range dynInlineBlks {
				_, _, dynBody := hclBlockHeader(dyn, lang, src)
				dynStart := int(dyn.StartPoint().Row) + 1
				dynEnd := int(dyn.EndPoint().Row) + 1
				dynKey := fmt.Sprintf("%s.%s.dynamic_inline_policy[%d]", resType, resName, dynIdx)
				contents := hclSubBlocks(dynBody, lang, src, "content")
				if len(contents) == 0 {
					dynUnresolved = true
					addRoleSubPolicy(dynKey, tfIAMSubPolicyInfo{
						key:       dynKey,
						startLine: dynStart,
						endLine:   dynEnd,
					})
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
						if len(items) == 0 && forEachResolved {
							// Empty for_each cannot establish positive posture for a remediated dynamic block.
							addRoleSubPolicy(dynKey, tfIAMSubPolicyInfo{
								key:       dynKey,
								startLine: dynStart,
								endLine:   dynEnd,
							})
							continue
						}
						if len(items) > 0 {
							itemAllowPositive := blockAllowPositive && forEachResolved
							var resolvedItems []tfIAMSubPolicyInfo
							unresIdx := 0
							for _, item := range items {
								itemHasUnresolvedKey := item.unresolved || isTFInterpString(item.key)
								if itemHasUnresolvedKey {
									dynUnresolved = true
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
									subRefs := collectHCLAttrTFRefs(contentBody, "policy", lang, src, localExprs, "data", "aws_iam_policy_document", "json", nil)
									for docName := range subRefs {
										if info.referencedIAMPolicyDocs == nil {
											info.referencedIAMPolicyDocs = make(map[string]bool)
										}
										info.referencedIAMPolicyDocs[docName] = true
									}
									inlineKey := fmt.Sprintf("dynamic_inline_policy[%d][%s]", dynIdx, item.key)
									isUnresolvedDynKey := false
									hasUnresolvedDynName := false
									dynItemKey := ""
									if !itemHasUnresolvedKey {
										dynItemKey = item.key
									}
									if inName, present, resolved := hclBodyFirstStaticStringInScope(contentBody, lang, src, "name", iterScope); present && resolved && inName != "" && !isTFInterpString(inName) {
										inlineKey = "inline_policy." + inName
									} else if itemHasUnresolvedKey {
										inlineKey = fmt.Sprintf("dynamic_inline_policy[%d][__unresolved__#%d]", dynIdx, unresIdx)
										unresIdx++
										isUnresolvedDynKey = true
									} else {
										hasUnresolvedDynName = true
									}
									policyAttrs := hclBodyAttrs(contentBody, lang, src, "policy")
									var inFP model.FilePosture
									if len(policyAttrs) == 0 {
										dynUnresolved = true
									} else {
										scanTFIAMPolicyAttr(rel, resType+"."+resName+"."+inlineKey, "tf-iam-strict:"+resType+"."+resName+"."+inlineKey, int(contentBlk.StartPoint().Row)+1, contentBody, "policy", lang, src, iterScope, pol, emptyExempts, &inFP, false, itemAllowPositive)
										if inFP.Hardening.HasStrictAuthOrMTLS && itemAllowPositive {
											tmpFP.Hardening.HasStrictAuthOrMTLS = true
										}
										if !inFP.Hardening.HasStrictAuthOrMTLS && len(inFP.Findings) == 0 && !inFP.Hardening.HasWeakAccessControl {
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
									fullSubKey := resType + "." + resName + "." + inlineKey
									subInfo := tfIAMSubPolicyInfo{
										key:                     fullSubKey,
										startLine:               dynStart,
										endLine:                 dynEnd,
										hasContent:              hclBodyHasNonEmptyAttr(contentBody, lang, src, "policy"),
										hasPositiveAccess:       itemAllowPositive && inFP.Hardening.HasStrictAuthOrMTLS && !inFP.Hardening.HasWeakAccessControl && len(inFP.Findings) == 0,
										referencedIAMPolicyDocs: subRefs,
										isUnresolvedDynKey:      isUnresolvedDynKey,
										dynGroupKey:             dynKey,
										dynItemKey:              dynItemKey,
										hasUnresolvedDynName:    hasUnresolvedDynName,
									}
									addRoleSubPolicy(fullSubKey, subInfo)
									if !isUnresolvedDynKey {
										resolvedItems = append(resolvedItems, subInfo)
									}
								}
							}
							if len(resolvedItems) > 0 && forEachResolved {
								if info.resolvedDynInlineItems == nil {
									info.resolvedDynInlineItems = make(map[string][]tfIAMSubPolicyInfo)
								}
								info.resolvedDynInlineItems[dynKey] = resolvedItems
							}
							continue
						}
					}
				}
				// Unresolved or omitted for_each: fail closed and track block so deleting it fails remediation.
				dynUnresolved = true
				hasDynContent := false
				for _, contentBlk := range contents {
					_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
					if contentBody != nil && hclBodyHasNonEmptyAttr(contentBody, lang, src, "policy") {
						hasDynContent = true
					}
				}
				addRoleSubPolicy(dynKey, tfIAMSubPolicyInfo{
					key:               dynKey,
					startLine:         dynStart,
					endLine:           dynEnd,
					hasContent:        hasDynContent,
					hasPositiveAccess: false,
				})
			}

			roleAllowPositive := blockAllowPositive && !dynUnresolved
			if dynUnresolved {
				tmpFP.Hardening.HasStrictAuthOrMTLS = false
			}

			if len(assumeAttrs) > 0 {
				var assumeFP model.FilePosture
				scanTFIAMPolicyAttr(rel, resType+"."+resName, "tf-iam-strict:"+resType+"."+resName+".assume_role_policy", startLine, blkBody, "assume_role_policy", lang, src, scope, pol, emptyExempts, &assumeFP, false, roleAllowPositive)
				if assumeFP.Hardening.HasStrictAuthOrMTLS {
					tmpFP.Hardening.HasStrictAuthOrMTLS = true
				}
				minLine, maxLineNo := assumeAttrs[0].lineNo, int(assumeAttrs[0].expr.EndPoint().Row)+1
				for _, a := range assumeAttrs[1:] {
					if a.lineNo < minLine {
						minLine = a.lineNo
					}
					if el := int(a.expr.EndPoint().Row) + 1; el > maxLineNo {
						maxLineNo = el
					}
				}
				assumeKey := resType + "." + resName + ".assume_role_policy"
				info.rolePolicies[assumeKey] = tfIAMSubPolicyInfo{
					key:                     assumeKey,
					startLine:               minLine,
					endLine:                 maxLineNo,
					hasContent:              hclBodyHasNonEmptyAttr(blkBody, lang, src, "assume_role_policy"),
					hasPositiveAccess:       assumeFP.Hardening.HasStrictAuthOrMTLS && !assumeFP.Hardening.HasWeakAccessControl && len(assumeFP.Findings) == 0,
					referencedIAMPolicyDocs: collectHCLAttrTFRefs(blkBody, "assume_role_policy", lang, src, localExprs, "data", "aws_iam_policy_document", "json", nil),
				}
			}

			for subIdx, sub := range inlineBlks {
				_, _, subBody := hclBlockHeader(sub, lang, src)
				subRefs := collectHCLAttrTFRefs(subBody, "policy", lang, src, localExprs, "data", "aws_iam_policy_document", "json", nil)
				for docName := range subRefs {
					if info.referencedIAMPolicyDocs == nil {
						info.referencedIAMPolicyDocs = make(map[string]bool)
					}
					info.referencedIAMPolicyDocs[docName] = true
				}
				inlineKey := fmt.Sprintf("inline_policy[%d]", subIdx)
				if inName, ok := hclBodyFirstStaticString(subBody, lang, src, "name"); ok && inName != "" {
					inlineKey = "inline_policy." + inName
				} else {
					info.unnamedInlinePolicyCount++
				}
				var inFP model.FilePosture
				scanTFIAMPolicyAttr(rel, resType+"."+resName+"."+inlineKey, "tf-iam-strict:"+resType+"."+resName+"."+inlineKey, int(sub.StartPoint().Row)+1, subBody, "policy", lang, src, scope, pol, emptyExempts, &inFP, false, roleAllowPositive)
				if inFP.Hardening.HasStrictAuthOrMTLS {
					tmpFP.Hardening.HasStrictAuthOrMTLS = true
				}
				fullSubKey := resType + "." + resName + "." + inlineKey
				subInfo := tfIAMSubPolicyInfo{
					key:                     fullSubKey,
					startLine:               int(sub.StartPoint().Row) + 1,
					endLine:                 int(sub.EndPoint().Row) + 1,
					hasContent:              hclBodyHasNonEmptyAttr(subBody, lang, src, "policy"),
					hasPositiveAccess:       inFP.Hardening.HasStrictAuthOrMTLS && !inFP.Hardening.HasWeakAccessControl && len(inFP.Findings) == 0,
					referencedIAMPolicyDocs: subRefs,
				}
				addRoleSubPolicy(fullSubKey, subInfo)
			}
		case blkType == "resource" && resType == "aws_api_gateway_request_validator":
			valBody, hasBody := hclBodyFirstStaticBool(blkBody, lang, src, "validate_request_body")
			valParams, hasParams := hclBodyFirstStaticBool(blkBody, lang, src, "validate_request_parameters")
			if hasBody && valBody && hasParams && valParams && blockAllowPositive {
				tmpFP.Hardening.HasStrictAPISchema = true
			}
		}

		info.hasPositiveWAF = tmpFP.Hardening.HasWAFOrRateLimit
		info.hasPositiveAccess = tmpFP.Hardening.HasStrictAuthOrMTLS
		info.hasPositiveAPI = tmpFP.Hardening.HasStrictAPISchema
		out[addr] = info
	}
	return out, localsBudgetExceeded
}

func tfIsStrictStandaloneIngressForSG(blk tfHardeningBlockInfo, sgName string) bool {
	return blk.blkType == "resource" &&
		(blk.resType == "aws_security_group_rule" || blk.resType == "aws_vpc_security_group_ingress_rule") &&
		blk.unconditional && !blk.countIsZero &&
		blk.hasIngressRule && blk.hasPositiveAccess &&
		blk.referencedSGNames[sgName]
}

func tfHasNewPositiveStandaloneIngressForSG(baseBlocks, headBlocks map[string]tfHardeningBlockInfo, sgName string) bool {
	baseCount := 0
	for _, blk := range baseBlocks {
		if tfIsStrictStandaloneIngressForSG(blk, sgName) {
			baseCount++
		}
	}
	headCount := 0
	hasNewlyAdded := false
	for addr, blk := range headBlocks {
		if !tfIsStrictStandaloneIngressForSG(blk, sgName) {
			continue
		}
		headCount++
		if _, existedInBase := baseBlocks[addr]; !existedInBase {
			hasNewlyAdded = true
		}
	}
	return hasNewlyAdded && headCount > baseCount
}

func tfReferencesStrictIAMPolicyDocNames(headBlocks map[string]tfHardeningBlockInfo, docNames map[string]bool) bool {
	for docName := range docNames {
		refBlk, ok := headBlocks["data.aws_iam_policy_document."+docName]
		if ok && refBlk.unconditional && !refBlk.countIsZero && refBlk.hasPositiveAccess {
			return true
		}
	}
	return false
}

func tfReferencesStrictIAMPolicyDoc(headBlocks map[string]tfHardeningBlockInfo, blk tfHardeningBlockInfo) bool {
	return tfReferencesStrictIAMPolicyDocNames(headBlocks, blk.referencedIAMPolicyDocs)
}

func tfSubPolicyNeedsReferencedDocPositive(docNames map[string]bool, baseBlocks map[string]tfHardeningBlockInfo, baseFindings []model.Finding) bool {
	visited := make(map[string]bool, len(docNames))
	var walk func(names map[string]bool) bool
	walk = func(names map[string]bool) bool {
		for docName := range names {
			if visited[docName] {
				continue
			}
			visited[docName] = true
			refBlk, ok := baseBlocks["data.aws_iam_policy_document."+docName]
			if !ok {
				continue
			}
			if refBlk.hasPositiveAccess || hasBaseAccessFindingInRange(baseFindings, refBlk.startLine, refBlk.endLine) {
				return true
			}
			if walk(refBlk.referencedIAMPolicyDocs) {
				return true
			}
		}
		return false
	}
	return walk(docNames)
}

func hasBaseAccessFindingInRange(findings []model.Finding, startLine, endLine int) bool {
	for _, f := range findings {
		if f.RuleID == policy.RuleHardeningAccess && !f.Exempted && f.Line >= startLine && f.Line <= endLine {
			return true
		}
	}
	return false
}

func hasTFLocalsBudgetFinding(rel string, findings []model.Finding) bool {
	relFP := policy.Fingerprint(policy.RuleHardeningAccess, rel, "tf-access:locals-budget-exceeded")
	for _, f := range findings {
		if f.RuleID != policy.RuleHardeningAccess {
			continue
		}
		if f.Fingerprint == relFP ||
			(f.File != "" && f.Fingerprint == policy.Fingerprint(policy.RuleHardeningAccess, f.File, "tf-access:locals-budget-exceeded")) ||
			strings.Contains(strings.ToLower(f.Message), "locals evaluation exceeded") {
			return true
		}
	}
	return false
}

func verifyTerraformHardeningIdentity(rel string, baseBytes, headBytes []byte, basePosture model.FilePosture, ruleSet map[model.RuleID]bool, pol policy.Policy, baseWAFIdx, headWAFIdx *hardeningWAFIndex) string {
	baseBlocks, baseLocalsBudgetExceeded := extractTFHardeningBlocks(rel, baseBytes, pol, baseWAFIdx)
	headBlocks, headLocalsBudgetExceeded := extractTFHardeningBlocks(rel, headBytes, pol, headWAFIdx)
	if headLocalsBudgetExceeded {
		return fmt.Sprintf("%s exceeded Terraform locals evaluation budget during remediation verification", rel)
	}
	if len(baseBlocks) == 0 {
		return ""
	}

	// Map every base finding for targeted hardening rules to its enclosing Terraform block address.
	affected := make(map[string]map[model.RuleID]bool)
	for _, f := range basePosture.Findings {
		if !ruleSet[f.RuleID] {
			continue
		}
		for addr, blk := range baseBlocks {
			if f.Line >= blk.startLine && f.Line <= blk.endLine {
				if affected[addr] == nil {
					affected[addr] = make(map[model.RuleID]bool)
				}
				affected[addr][f.RuleID] = true
			}
		}
	}
	baseHasLocalsBudget := baseLocalsBudgetExceeded || hasTFLocalsBudgetFinding(rel, basePosture.Findings)
	if ruleSet[policy.RuleHardeningAccess] && baseHasLocalsBudget {
		for addr, blk := range baseBlocks {
			if !blk.isAccessBlock || blk.countIsZero {
				continue
			}
			if affected[addr] == nil {
				affected[addr] = make(map[model.RuleID]bool)
			}
			affected[addr][policy.RuleHardeningAccess] = true
		}
	}

	addrs := make([]string, 0, len(affected))
	for addr := range affected {
		addrs = append(addrs, addr)
	}
	sort.Strings(addrs)

	for _, addr := range addrs {
		bBlk := baseBlocks[addr]
		rules := affected[addr]
		hBlk, exists := headBlocks[addr]
		if !exists {
			return fmt.Sprintf("%s deleted Terraform %s during remediation", rel, addr)
		}
		if !bBlk.countIsZero && hBlk.countIsZero {
			return fmt.Sprintf("%s disabled Terraform %s with `count = 0` during remediation", rel, addr)
		}
		if bBlk.unconditional && !hBlk.unconditional {
			return fmt.Sprintf("%s gated previously unconditional Terraform %s behind conditional `count`/`for_each` during remediation", rel, addr)
		}
		if rules[policy.RuleHardeningWAF] {
			if (bBlk.resType == "aws_lb" || bBlk.resType == "aws_alb") && !bBlk.isInternalLB && hBlk.isInternalLB {
				return fmt.Sprintf("%s flipped external Terraform %s to internal/non-ALB instead of attaching WAFv2 during remediation", rel, addr)
			}
			if bBlk.resType == "google_compute_backend_service" && !bBlk.isInternalGCPBackend && hBlk.isInternalGCPBackend {
				return fmt.Sprintf("%s flipped external Terraform %s to internal scheme instead of attaching Cloud Armor during remediation", rel, addr)
			}
			if !hBlk.hasPositiveWAF {
				return fmt.Sprintf("%s failed to establish positive WAF/throttling protection on Terraform %s during remediation", rel, addr)
			}
		}
		if rules[policy.RuleHardeningAccess] {
			gcpResolvedEgress := bBlk.resType == "google_compute_firewall" && bBlk.gcpDirectionUnknownOnBudget && hBlk.gcpEgressActive
			switch bBlk.resType {
			case "aws_security_group":
				if bBlk.hasIngressRule && !hBlk.hasIngressRule && !tfHasNewPositiveStandaloneIngressForSG(baseBlocks, headBlocks, bBlk.resName) {
					return fmt.Sprintf("%s stripped ingress rules from Terraform %s instead of restricting CIDRs during remediation", rel, addr)
				}
			case "aws_security_group_rule":
				if bBlk.hasIngressRule && !hBlk.hasIngressRule {
					return fmt.Sprintf("%s changed Terraform %s away from ingress instead of restricting CIDRs during remediation", rel, addr)
				}
			case "azurerm_network_security_group":
				if bBlk.hasIngressRule && !hBlk.hasIngressRule {
					return fmt.Sprintf("%s stripped security rules from Terraform %s instead of restricting prefixes during remediation", rel, addr)
				}
			case "google_compute_firewall":
				if bBlk.hasIngressRule && !hBlk.hasIngressRule && !gcpResolvedEgress {
					return fmt.Sprintf("%s disabled or emptied Terraform %s instead of restricting source_ranges during remediation", rel, addr)
				}
			}
			if bBlk.resType == "aws_iam_role" && len(bBlk.rolePolicies) > 0 {
				if hBlk.unnamedInlinePolicyCount < bBlk.unnamedInlinePolicyCount {
					return fmt.Sprintf("%s deleted unnamed inline_policy block(s) from Terraform %s during remediation (%d base vs %d head)", rel, addr, bBlk.unnamedInlinePolicyCount, hBlk.unnamedInlinePolicyCount)
				}
				if hBlk.dynInlineCount < bBlk.dynInlineCount {
					return fmt.Sprintf("%s deleted dynamic inline_policy block(s) from Terraform %s during remediation (%d base vs %d head)", rel, addr, bBlk.dynInlineCount, hBlk.dynInlineCount)
				}
				subKeys := make([]string, 0, len(bBlk.rolePolicies))
				for sk := range bBlk.rolePolicies {
					subKeys = append(subKeys, sk)
				}
				sort.Strings(subKeys)
				claimedHeadKeys := make(map[string]bool, len(hBlk.rolePolicies))
				var unmatchedKeys []string
				var unresolvedDynKeys []string
				// Pass 1: preserve existence/content for every static-keyed base sub-policy and claim its head key
				// so a shifted dynamic "inline_policy" cannot double-count to satisfy a deleted unresolved block.
				for _, sk := range subKeys {
					bSub := bBlk.rolePolicies[sk]
					if bSub.isUnresolvedDynKey {
						unresolvedDynKeys = append(unresolvedDynKeys, sk)
						continue
					}
					hSub, subExists := hBlk.rolePolicies[sk]
					if !subExists {
						unmatchedKeys = append(unmatchedKeys, sk)
						continue
					}
					claimedHeadKeys[sk] = true
					if bSub.hasContent && !hSub.hasContent {
						return fmt.Sprintf("%s stripped IAM policy statements from %s instead of applying least privilege during remediation", rel, sk)
					}
					subAffected := (baseHasLocalsBudget && bSub.hasContent) || hasBaseAccessFindingInRange(basePosture.Findings, bSub.startLine, bSub.endLine)
					needsPositive := subAffected || bSub.hasPositiveAccess || tfSubPolicyNeedsReferencedDocPositive(bSub.referencedIAMPolicyDocs, baseBlocks, basePosture.Findings)
					if needsPositive && !hSub.hasPositiveAccess && !tfReferencesStrictIAMPolicyDocNames(headBlocks, hSub.referencedIAMPolicyDocs) {
						return fmt.Sprintf("%s failed to establish positive least-privilege IAM posture on %s during remediation", rel, sk)
					}
				}
				// Pass 2a: match whole-block unresolved base dynamic_inline_policy[i] entries and
				// static-keyed dynamic_inline_policy[i][k] entries whose content.name was resolved in head,
				// only against UNCLAIMED head items.
				for _, sk := range unmatchedKeys {
					bSub := bBlk.rolePolicies[sk]
					subAffected := (baseHasLocalsBudget && bSub.hasContent) || hasBaseAccessFindingInRange(basePosture.Findings, bSub.startLine, bSub.endLine)
					needsPositive := subAffected || bSub.hasPositiveAccess || tfSubPolicyNeedsReferencedDocPositive(bSub.referencedIAMPolicyDocs, baseBlocks, basePosture.Findings)
					if bSub.hasUnresolvedDynName {
						matched := false
						var matchedItem tfIAMSubPolicyInfo
						for _, item := range hBlk.resolvedDynInlineItems[bSub.dynGroupKey] {
							if item.dynItemKey != bSub.dynItemKey || claimedHeadKeys[item.key] {
								continue
							}
							if cur, ok := hBlk.rolePolicies[item.key]; ok {
								item = cur
							}
							matchedItem = item
							matched = true
							break
						}
						if !matched && bSub.dynItemKey != "" {
							staticKey := addr + ".inline_policy." + bSub.dynItemKey
							if hSub, ok := hBlk.rolePolicies[staticKey]; ok && !claimedHeadKeys[staticKey] {
								matchedItem = hSub
								matched = true
							}
						}
						if !matched {
							return fmt.Sprintf("%s deleted IAM policy %s during remediation", rel, sk)
						}
						claimedHeadKeys[matchedItem.key] = true
						if bSub.hasContent && !matchedItem.hasContent {
							return fmt.Sprintf("%s stripped IAM policy statements from %s instead of applying least privilege during remediation", rel, sk)
						}
						if needsPositive && !matchedItem.hasPositiveAccess && !tfReferencesStrictIAMPolicyDocNames(headBlocks, matchedItem.referencedIAMPolicyDocs) {
							return fmt.Sprintf("%s failed to establish positive least-privilege IAM posture on %s during remediation", rel, sk)
						}
						continue
					}
					resolvedItems, hasResolved := hBlk.resolvedDynInlineItems[sk]
					if !hasResolved || len(resolvedItems) == 0 {
						return fmt.Sprintf("%s deleted IAM policy %s during remediation", rel, sk)
					}
					for _, item := range resolvedItems {
						if claimedHeadKeys[item.key] {
							return fmt.Sprintf("%s deleted IAM policy %s during remediation", rel, sk)
						}
					}
					for _, item := range resolvedItems {
						if cur, ok := hBlk.rolePolicies[item.key]; ok {
							item = cur
						}
						claimedHeadKeys[item.key] = true
						if bSub.hasContent && !item.hasContent {
							return fmt.Sprintf("%s stripped IAM policy statements from %s instead of applying least privilege during remediation", rel, sk)
						}
						if needsPositive && !item.hasPositiveAccess && !tfReferencesStrictIAMPolicyDocNames(headBlocks, item.referencedIAMPolicyDocs) {
							return fmt.Sprintf("%s failed to establish positive least-privilege IAM posture on %s during remediation", rel, sk)
						}
					}
				}
				// Pass 2b: match per-item unresolved dynamic_inline_policy entries to either an exact unclaimed
				// unresolved head entry (if cleanly preserved) or one unclaimed strict resolved head item.
				for _, sk := range unresolvedDynKeys {
					bSub := bBlk.rolePolicies[sk]
					subAffected := (baseHasLocalsBudget && bSub.hasContent) || hasBaseAccessFindingInRange(basePosture.Findings, bSub.startLine, bSub.endLine)
					needsPositive := subAffected || bSub.hasPositiveAccess || tfSubPolicyNeedsReferencedDocPositive(bSub.referencedIAMPolicyDocs, baseBlocks, basePosture.Findings)
					if hSub, ok := hBlk.rolePolicies[sk]; ok && hSub.isUnresolvedDynKey && !claimedHeadKeys[sk] {
						claimedHeadKeys[sk] = true
						if bSub.hasContent && !hSub.hasContent {
							return fmt.Sprintf("%s stripped IAM policy statements from %s instead of applying least privilege during remediation", rel, sk)
						}
						if needsPositive && !hSub.hasPositiveAccess && !tfReferencesStrictIAMPolicyDocNames(headBlocks, hSub.referencedIAMPolicyDocs) {
							return fmt.Sprintf("%s failed to establish positive least-privilege IAM posture on %s during remediation", rel, sk)
						}
						continue
					}
					resolvedItems := hBlk.resolvedDynInlineItems[bSub.dynGroupKey]
					matchedKey := ""
					sawUnclaimed := false
					sawMissingContent := false
					for _, item := range resolvedItems {
						if claimedHeadKeys[item.key] {
							continue
						}
						if cur, ok := hBlk.rolePolicies[item.key]; ok {
							item = cur
						}
						sawUnclaimed = true
						if bSub.hasContent && !item.hasContent {
							sawMissingContent = true
							continue
						}
						if needsPositive && !item.hasPositiveAccess && !tfReferencesStrictIAMPolicyDocNames(headBlocks, item.referencedIAMPolicyDocs) {
							continue
						}
						matchedKey = item.key
						break
					}
					if matchedKey != "" {
						claimedHeadKeys[matchedKey] = true
						continue
					}
					if !sawUnclaimed {
						return fmt.Sprintf("%s deleted IAM policy %s during remediation", rel, sk)
					}
					if sawMissingContent {
						return fmt.Sprintf("%s stripped IAM policy statements from %s instead of applying least privilege during remediation", rel, sk)
					}
					return fmt.Sprintf("%s failed to establish positive least-privilege IAM posture on %s during remediation", rel, sk)
				}
			}
			if bBlk.hasIAMPolicyContent && !hBlk.hasIAMPolicyContent {
				return fmt.Sprintf("%s stripped IAM policy statements from Terraform %s instead of applying least privilege during remediation", rel, addr)
			}
			if !hBlk.hasPositiveAccess {
				switch {
				case bBlk.resType == "aws_security_group" && tfHasNewPositiveStandaloneIngressForSG(baseBlocks, headBlocks, bBlk.resName):
					// Refactored inline ingress into a strictly restricted standalone SG rule in the same file.
				case bBlk.hasIAMPolicyContent && tfReferencesStrictIAMPolicyDoc(headBlocks, hBlk):
					// Refactored inline IAM JSON into a strictly scoped data.aws_iam_policy_document in the same file.
				case gcpResolvedEgress:
					// Egress firewall whose `direction` was unresolved under localsBudgetExceeded and now
					// statically resolves to EGRESS while remaining enabled with `allow` blocks.
				default:
					return fmt.Sprintf("%s failed to establish positive restricted ingress or least-privilege IAM posture on Terraform %s during remediation", rel, addr)
				}
			}
		}
		if rules[policy.RuleHardeningAPISchema] && !hBlk.hasPositiveAPI {
			return fmt.Sprintf("%s failed to establish strict API request validation on Terraform %s during remediation", rel, addr)
		}
	}
	return ""
}
