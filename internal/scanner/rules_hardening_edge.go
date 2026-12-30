package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/odvcencio/gotreesitter"
	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const maxHardeningYAMLDepth = 64

var (
	reCFNSubVar               = regexp.MustCompile(`\$\{([A-Za-z0-9_:-]+(?:\.[A-Za-z0-9_]+)?)\}`)
	reAWSWAFv2ACLARN          = regexp.MustCompile(`^arn:aws(?:-[a-z0-9-]+)?:wafv2:[a-z0-9-]+:[0-9]{12}:(?:regional|global)/webacl/[^/\s]+/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reAWSWAFClassicACLID      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reAzureAppGWWAFPolicyID   = regexp.MustCompile(`(?i)^/subscriptions/[^/\s]+/resourceGroups/[^/\s]+/providers/Microsoft\.Network/ApplicationGatewayWebApplicationFirewallPolicies/[^/\s]+$`)
	reGCPCloudArmorPolicyName = regexp.MustCompile(`^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$`)
	reGCPCloudArmorPolicyPath = regexp.MustCompile(`(?i)^(?:https://(?:www\.)?googleapis\.com/compute/[^/\s]+/)?(?:projects/[^/\s]+/)?(?:global|regions/[^/\s]+)/securityPolicies/([a-z](?:[-a-z0-9]{0,61}[a-z0-9])?)$`)
)

// sanitizeFindingText strips ASCII/Unicode control characters (including CR/LF/tabs)
// so untrusted config text cannot inject newlines or prompt-control sequences into
// finding messages.
func sanitizeFindingText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' || r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if r == ' ' {
			if lastSpace {
				continue
			}
			lastSpace = true
		} else {
			lastSpace = false
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func isValidAWSWAFv2ACLARN(raw string) bool {
	return reAWSWAFv2ACLARN.MatchString(strings.TrimSpace(raw))
}

func isValidAWSWAFClassicACLID(raw string) bool {
	return reAWSWAFClassicACLID.MatchString(strings.TrimSpace(raw))
}

func isValidAzureAppGWWAFPolicyID(raw string) bool {
	return reAzureAppGWWAFPolicyID.MatchString(strings.TrimSpace(raw))
}

func parseStrictlyPositiveInt(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	v, err := strconv.Atoi(s)
	return err == nil && v > 0
}

type tfModuleTargetKey struct {
	moduleDir string
	resType   string
	resName   string // case-sensitive Terraform resource identifier
}

type tfWAFACLKey struct {
	moduleDir string
	resName   string // case-sensitive Terraform resource identifier
}

type tfLocalExprEntry struct {
	tree *gotreesitter.Tree // keeps parsed AST alive across sibling files in a module
	node *gotreesitter.Node
	lang *gotreesitter.Language
	src  []byte
}

type tfModuleVarState struct {
	values map[string]string
	seen   map[string]bool
}

type tfModuleLocalState struct {
	entries map[string]tfLocalExprEntry
	seen    map[string]bool
}

// hardeningWAFIndex stores module-scoped Terraform WAFv2 ACL enforcement definitions,
// Azure WAF policies, WAFv2 associations, API Gateway throttling associations, and
// module-scoped variables/locals so external ALBs, CloudFront distributions, API Gateway
// stages, and Azure Application Gateways are accurately evaluated across sibling .tf files
// within the same Terraform module directory.
type hardeningWAFIndex struct {
	tfWAFACLs          map[tfWAFACLKey]bool           // (moduleDir, exactResName) -> hasEnforcement (>=1 rule or default_action.block)
	tfAzureWAFPolicies map[tfModuleTargetKey]bool     // (moduleDir, "azurerm_web_application_firewall_policy", exactResName) -> hasEnforcement
	tfWAFTargets       map[tfModuleTargetKey]bool     // (moduleDir, resType, exactResName)
	tfThrottleTargets  map[tfModuleTargetKey]bool     // (moduleDir, resType, exactResName) with method_settings/usage_plan throttling
	tfCrossFiles       map[string]bool                // .tf files participating in module-local WAF/throttling/vars/locals
	tfModuleVars       map[string]*tfModuleVarState   // moduleDir -> module-scoped variables
	tfModuleLocals     map[string]*tfModuleLocalState // moduleDir -> module-scoped locals
}

func newHardeningWAFIndex() *hardeningWAFIndex {
	return &hardeningWAFIndex{
		tfWAFACLs:          make(map[tfWAFACLKey]bool),
		tfAzureWAFPolicies: make(map[tfModuleTargetKey]bool),
		tfWAFTargets:       make(map[tfModuleTargetKey]bool),
		tfThrottleTargets:  make(map[tfModuleTargetKey]bool),
		tfCrossFiles:       make(map[string]bool),
		tfModuleVars:       make(map[string]*tfModuleVarState),
		tfModuleLocals:     make(map[string]*tfModuleLocalState),
	}
}

func tfModuleDir(relPath string) string {
	return path.Clean(path.Dir(filepath.ToSlash(relPath)))
}

func (idx *hardeningWAFIndex) fileHasCrossSignal(relPath string) bool {
	if idx == nil {
		return false
	}
	return idx.tfCrossFiles[filepath.ToSlash(relPath)]
}

func (idx *hardeningWAFIndex) isInModuleWAFACLDecoy(relPath, aclResName string) bool {
	if idx == nil || aclResName == "" {
		return false
	}
	enforcing, definedInModule := idx.tfWAFACLs[tfWAFACLKey{
		moduleDir: tfModuleDir(relPath),
		resName:   aclResName,
	}]
	return definedInModule && !enforcing
}

func (idx *hardeningWAFIndex) isInModuleAzureWAFPolicyDecoy(relPath, policyResName string) bool {
	if idx == nil || policyResName == "" {
		return false
	}
	enforcing, definedInModule := idx.tfAzureWAFPolicies[tfModuleTargetKey{
		moduleDir: tfModuleDir(relPath),
		resType:   "azurerm_web_application_firewall_policy",
		resName:   policyResName,
	}]
	return definedInModule && !enforcing
}

func (idx *hardeningWAFIndex) moduleLocalExprs(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) map[string]tfLocalExprEntry {
	if idx != nil {
		if st := idx.tfModuleLocals[tfModuleDir(relPath)]; st != nil {
			return st.entries
		}
	}
	return collectTFLocalExprEntries(nil, root, lang, src)
}

func (idx *hardeningWAFIndex) moduleVars(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) map[string]string {
	if idx != nil {
		if st := idx.tfModuleVars[tfModuleDir(relPath)]; st != nil {
			return st.values
		}
	}
	return collectTFFileVariables(root, lang, src)
}

func (idx *hardeningWAFIndex) isTFWAFProtected(relPath, resType, resName string) bool {
	if idx == nil {
		return false
	}
	modDir := tfModuleDir(relPath)
	rt := strings.ToLower(resType)
	if idx.tfWAFTargets[tfModuleTargetKey{moduleDir: modDir, resType: rt, resName: resName}] {
		return true
	}
	// aws_lb and aws_alb are aliases in Terraform's AWS provider (within the same module only).
	switch rt {
	case "aws_lb":
		return idx.tfWAFTargets[tfModuleTargetKey{moduleDir: modDir, resType: "aws_alb", resName: resName}]
	case "aws_alb":
		return idx.tfWAFTargets[tfModuleTargetKey{moduleDir: modDir, resType: "aws_lb", resName: resName}]
	}
	return false
}

func (idx *hardeningWAFIndex) isTFThrottleProtected(relPath, resType, resName string) bool {
	if idx == nil {
		return false
	}
	return idx.tfThrottleTargets[tfModuleTargetKey{
		moduleDir: tfModuleDir(relPath),
		resType:   strings.ToLower(resType),
		resName:   resName,
	}]
}

type parsedTFWAFFile struct {
	relSlash string
	tree     *gotreesitter.Tree
	root     *gotreesitter.Node
	lang     *gotreesitter.Language
	src      []byte
}

func collectRepoWAFAssociations(ctx context.Context, files map[string][]byte) (*hardeningWAFIndex, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	idx := newHardeningWAFIndex()
	keys := make([]string, 0, len(files))
	for rel := range files {
		keys = append(keys, rel)
	}
	sort.Strings(keys)
	var parsed []parsedTFWAFFile
	for _, rel := range keys {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data := files[rel]
		relSlash := filepath.ToSlash(rel)
		if strings.ToLower(filepath.Ext(relSlash)) != ".tf" {
			continue
		}
		stripped := stripUTF8BOM(data)
		tree, lang := parseHCLTree(stripped)
		if tree == nil {
			continue
		}
		parsed = append(parsed, parsedTFWAFFile{
			relSlash: relSlash,
			tree:     tree,
			root:     tree.RootNode(),
			lang:     lang,
			src:      stripped,
		})
	}
	// Pass 1: index all module-scoped variables/locals, aws_wafv2_web_acl, and
	// azurerm_web_application_firewall_policy definitions before resolving associations
	// so cross-file vars/locals and decoy ACLs/policies resolve regardless of file order.
	for _, pf := range parsed {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		collectTFModuleVarsAndLocalsFromRoot(pf.relSlash, pf.tree, pf.root, pf.lang, pf.src, idx)
		collectTFWAFACLsFromRoot(pf.relSlash, pf.root, pf.lang, pf.src, idx)
	}
	// Pass 2: index WAF associations and API Gateway throttling targets.
	for _, pf := range parsed {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		collectTFWAFAssociationsOnlyFromRoot(pf.relSlash, pf.root, pf.lang, pf.src, idx)
	}
	return idx, nil
}

func collectTFWAFAssociationsFromRoot(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, idx *hardeningWAFIndex) {
	if root == nil || idx == nil {
		return
	}
	collectTFModuleVarsAndLocalsFromRoot(relPath, nil, root, lang, src, idx)
	collectTFWAFACLsFromRoot(relPath, root, lang, src, idx)
	collectTFWAFAssociationsOnlyFromRoot(relPath, root, lang, src, idx)
}

func collectTFModuleVarsAndLocalsFromRoot(relPath string, tree *gotreesitter.Tree, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, idx *hardeningWAFIndex) {
	if root == nil || idx == nil {
		return
	}
	relSlash := filepath.ToSlash(relPath)
	modDir := tfModuleDir(relSlash)
	allowPositive := !root.HasError() && !hclTreeHasDuplicateAttrs(root, lang, src)
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkBody == nil {
			continue
		}
		switch {
		case blkType == "variable" && len(labels) == 1:
			varName := strings.TrimSpace(labels[0])
			if varName == "" {
				continue
			}
			idx.tfCrossFiles[relSlash] = true
			st := idx.tfModuleVars[modDir]
			if st == nil {
				st = &tfModuleVarState{
					values: make(map[string]string),
					seen:   make(map[string]bool),
				}
				idx.tfModuleVars[modDir] = st
			}
			if st.seen[varName] {
				// Duplicate variable declaration within a module fails closed.
				delete(st.values, varName)
				continue
			}
			st.seen[varName] = true
			if !allowPositive {
				continue
			}
			if val, ok := extractProvenTFVariableDefault(blkBody, lang, src); ok {
				st.values[varName] = val
			}
		case blkType == "locals" && len(labels) == 0:
			idx.tfCrossFiles[relSlash] = true
			st := idx.tfModuleLocals[modDir]
			if st == nil {
				st = &tfModuleLocalState{
					entries: make(map[string]tfLocalExprEntry),
					seen:    make(map[string]bool),
				}
				idx.tfModuleLocals[modDir] = st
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
				if st.seen[attrName] {
					// Duplicate local declaration within a module fails closed.
					delete(st.entries, attrName)
					continue
				}
				st.seen[attrName] = true
				if !allowPositive {
					continue
				}
				st.entries[attrName] = tfLocalExprEntry{
					tree: tree,
					node: exprNode,
					lang: lang,
					src:  src,
				}
			}
		}
	}
}

func tfWAFv2RuleIsEnforcing(ruleBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if ruleBody == nil {
		return false
	}
	hasOverrideNone := false
	for _, oa := range hclSubBlocks(ruleBody, lang, src, "override_action") {
		_, _, oaBody := hclBlockHeader(oa, lang, src)
		if oaBody == nil {
			continue
		}
		if len(hclSubBlocks(oaBody, lang, src, "count")) > 0 {
			return false
		}
		if len(hclSubBlocks(oaBody, lang, src, "none")) > 0 {
			hasOverrideNone = true
		}
	}
	if hasOverrideNone {
		return true
	}
	for _, act := range hclSubBlocks(ruleBody, lang, src, "action") {
		_, _, actBody := hclBlockHeader(act, lang, src)
		if actBody == nil {
			continue
		}
		if len(hclSubBlocks(actBody, lang, src, "count")) > 0 || len(hclSubBlocks(actBody, lang, src, "allow")) > 0 {
			continue
		}
		if len(hclSubBlocks(actBody, lang, src, "block")) > 0 ||
			len(hclSubBlocks(actBody, lang, src, "captcha")) > 0 ||
			len(hclSubBlocks(actBody, lang, src, "challenge")) > 0 {
			return true
		}
	}
	return false
}

func tfWAFv2WebACLHasEnforcement(blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if blkBody == nil || !hclBodyIsUnconditionallyCreated(blkBody, lang, src) {
		return false
	}
	for _, da := range hclSubBlocks(blkBody, lang, src, "default_action") {
		_, _, daBody := hclBlockHeader(da, lang, src)
		if daBody != nil && len(hclSubBlocks(daBody, lang, src, "block")) > 0 {
			return true
		}
	}
	for _, rule := range hclSubBlocks(blkBody, lang, src, "rule") {
		_, _, ruleBody := hclBlockHeader(rule, lang, src)
		if tfWAFv2RuleIsEnforcing(ruleBody, lang, src) {
			return true
		}
	}
	return false
}

func tfAzureWAFPolicyHasEnforcement(blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if blkBody == nil || !hclBodyIsUnconditionallyCreated(blkBody, lang, src) {
		return false
	}
	psBlocks := hclSubBlocks(blkBody, lang, src, "policy_settings")
	if len(psBlocks) != 1 {
		return false
	}
	_, _, psBody := hclBlockHeader(psBlocks[0], lang, src)
	if psBody == nil {
		return false
	}
	enabledAttrs := hclBodyAttrs(psBody, lang, src, "enabled")
	if len(enabledAttrs) > 1 {
		return false
	}
	if len(enabledAttrs) == 1 {
		enabled, okEnabled := hclExprStaticBool(enabledAttrs[0].expr, lang, src)
		if !okEnabled || !enabled {
			return false
		}
	}
	modeAttrs := hclBodyAttrs(psBody, lang, src, "mode")
	if len(modeAttrs) != 1 {
		return false
	}
	mode, okMode := hclExprStaticString(modeAttrs[0].expr, lang, src)
	if !okMode || !strings.EqualFold(strings.TrimSpace(mode), "prevention") {
		return false
	}
	return true
}

func collectTFWAFACLsFromRoot(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, idx *hardeningWAFIndex) {
	if root == nil || idx == nil {
		return
	}
	relSlash := filepath.ToSlash(relPath)
	modDir := tfModuleDir(relSlash)
	allowPositive := !root.HasError() && !hclTreeHasDuplicateAttrs(root, lang, src)
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkType != "resource" || len(labels) < 2 || blkBody == nil {
			continue
		}
		switch labels[0] {
		case "aws_wafv2_web_acl":
			idx.tfCrossFiles[relSlash] = true
			key := tfWAFACLKey{moduleDir: modDir, resName: labels[1]}
			enforcing := allowPositive && tfWAFv2WebACLHasEnforcement(blkBody, lang, src)
			if _, exists := idx.tfWAFACLs[key]; exists {
				// Duplicate resource definition in the same module fails closed.
				idx.tfWAFACLs[key] = false
			} else {
				idx.tfWAFACLs[key] = enforcing
			}
		case "azurerm_web_application_firewall_policy":
			idx.tfCrossFiles[relSlash] = true
			key := tfModuleTargetKey{
				moduleDir: modDir,
				resType:   "azurerm_web_application_firewall_policy",
				resName:   labels[1],
			}
			enforcing := allowPositive && tfAzureWAFPolicyHasEnforcement(blkBody, lang, src)
			if _, exists := idx.tfAzureWAFPolicies[key]; exists {
				idx.tfAzureWAFPolicies[key] = false
			} else {
				idx.tfAzureWAFPolicies[key] = enforcing
			}
		case "aws_cloudfront_distribution", "azurerm_application_gateway", "google_compute_backend_service":
			idx.tfCrossFiles[relSlash] = true
		}
	}
}

func collectTFWAFAssociationsOnlyFromRoot(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, idx *hardeningWAFIndex) {
	if root == nil || idx == nil {
		return
	}
	relSlash := filepath.ToSlash(relPath)
	modDir := tfModuleDir(relSlash)
	allowPositive := !root.HasError() && !hclTreeHasDuplicateAttrs(root, lang, src)
	localExprs := idx.moduleLocalExprs(relSlash, root, lang, src)
	fileVars := idx.moduleVars(relSlash, root, lang, src)
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkType != "resource" || len(labels) < 2 || blkBody == nil {
			continue
		}
		switch labels[0] {
		case "aws_lb", "aws_alb", "aws_api_gateway_stage", "aws_apigatewayv2_stage",
			"aws_wafv2_web_acl_association", "aws_api_gateway_method_settings", "aws_api_gateway_usage_plan":
			idx.tfCrossFiles[relSlash] = true
		default:
			continue
		}
		if !allowPositive || !hclBodyIsUnconditionallyCreated(blkBody, lang, src) {
			continue
		}
		switch labels[0] {
		case "aws_wafv2_web_acl_association":
			if !hclBodyHasUnconditionalWebACLARNAttr(blkBody, lang, src, relSlash, localExprs, fileVars, idx) {
				continue
			}
			for _, a := range hclBodyAttrs(blkBody, lang, src, "resource_arn") {
				if tType, tName, ok := extractUnconditionalTFResourceTarget(a.expr, lang, src, localExprs, isAllowedTFWAFTargetType, isExactARNAttr, 0); ok {
					idx.tfWAFTargets[tfModuleTargetKey{moduleDir: modDir, resType: tType, resName: tName}] = true
				}
			}
		case "aws_api_gateway_method_settings":
			hasThrottle := false
			for _, sub := range hclSubBlocks(blkBody, lang, src, "settings") {
				_, _, subBody := hclBlockHeader(sub, lang, src)
				if hclBodyHasPositiveNumberAttr(subBody, lang, src, "throttling_rate_limit") ||
					hclBodyHasPositiveNumberAttr(subBody, lang, src, "throttling_burst_limit") {
					hasThrottle = true
					break
				}
			}
			if !hasThrottle {
				continue
			}
			for _, a := range hclBodyAttrs(blkBody, lang, src, "stage_name") {
				if tType, tName, ok := extractUnconditionalTFResourceTarget(a.expr, lang, src, localExprs, isAllowedTFThrottleTargetType, isAPIGWStageNameAttr, 0); ok {
					idx.tfThrottleTargets[tfModuleTargetKey{moduleDir: modDir, resType: tType, resName: tName}] = true
				}
			}
		case "aws_api_gateway_usage_plan":
			hasThrottle := false
			for _, sub := range hclSubBlocks(blkBody, lang, src, "throttle_settings") {
				_, _, subBody := hclBlockHeader(sub, lang, src)
				if hclBodyHasPositiveNumberAttr(subBody, lang, src, "rate_limit") ||
					hclBodyHasPositiveNumberAttr(subBody, lang, src, "burst_limit") {
					hasThrottle = true
					break
				}
			}
			if !hasThrottle {
				continue
			}
			for _, sub := range hclSubBlocks(blkBody, lang, src, "api_stages") {
				_, _, subBody := hclBlockHeader(sub, lang, src)
				for _, a := range hclBodyAttrs(subBody, lang, src, "stage") {
					if tType, tName, ok := extractUnconditionalTFResourceTarget(a.expr, lang, src, localExprs, isAllowedTFThrottleTargetType, isAPIGWStageNameAttr, 0); ok {
						idx.tfThrottleTargets[tfModuleTargetKey{moduleDir: modDir, resType: tType, resName: tName}] = true
					}
				}
			}
		}
	}
}

func hclExprHasConditional(expr *gotreesitter.Node, lang *gotreesitter.Language) bool {
	if expr == nil {
		return false
	}
	found := false
	walkTS(expr, func(n *gotreesitter.Node) bool {
		if found {
			return false
		}
		if n.Type(lang) == "conditional" {
			found = true
			return false
		}
		return true
	})
	return found
}

func hclBodyIsUnconditionallyCreated(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if body == nil {
		return false
	}
	for _, attr := range hclBodyAttrs(body, lang, src, "count") {
		if hclExprHasConditional(attr.expr, lang) {
			return false
		}
		v, ok := hclEvalStaticInt(attr.expr, lang, src)
		if !ok || v < 1 {
			return false
		}
	}
	for _, attr := range hclBodyAttrs(body, lang, src, "for_each") {
		if hclExprHasConditional(attr.expr, lang) {
			return false
		}
		if !hclExprIsStaticNonEmptyCollection(attr.expr, lang, src) {
			return false
		}
	}
	return true
}

func hclExprIsStaticNonEmptyCollection(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return false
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
		if (strings.EqualFold(fnName, "toset") || strings.EqualFold(fnName, "tolist") || strings.EqualFold(fnName, "tomap")) &&
			argsNode != nil && argsNode.NamedChildCount() == 1 {
			return hclExprIsStaticNonEmptyCollection(argsNode.NamedChild(0), lang, src)
		}
		return false
	}
	if n.Type(lang) == "collection_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	switch n.Type(lang) {
	case "tuple":
		count := 0
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			t := ch.Type(lang)
			if t == "tuple_start" || t == "tuple_end" {
				continue
			}
			count++
		}
		return count > 0
	case "object":
		for i := 0; i < n.NamedChildCount(); i++ {
			if n.NamedChild(i).Type(lang) == "object_elem" {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func collectTFLocalExprEntries(tree *gotreesitter.Tree, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) map[string]tfLocalExprEntry {
	if root == nil {
		return nil
	}
	var out map[string]tfLocalExprEntry
	seen := make(map[string]bool)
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
			if attrName != "" && exprNode != nil {
				if seen[attrName] {
					delete(out, attrName)
					continue
				}
				seen[attrName] = true
				if out == nil {
					out = make(map[string]tfLocalExprEntry)
				}
				out[attrName] = tfLocalExprEntry{
					tree: tree,
					node: exprNode,
					lang: lang,
					src:  src,
				}
			}
		}
	}
	return out
}

func hclFunctionCallNameAndArgs(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, []*gotreesitter.Node, bool) {
	if n == nil || n.Type(lang) != "function_call" {
		return "", nil, false
	}
	var fnName string
	var argsNode *gotreesitter.Node
	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		switch ch.Type(lang) {
		case "identifier":
			if fnName == "" {
				fnName = strings.ToLower(strings.TrimSpace(ch.Text(src)))
			}
		case "function_arguments":
			argsNode = ch
		}
	}
	if fnName == "" {
		return "", nil, false
	}
	var args []*gotreesitter.Node
	if argsNode != nil {
		for i := 0; i < argsNode.NamedChildCount(); i++ {
			args = append(args, argsNode.NamedChild(i))
		}
	}
	return fnName, args, true
}

func extractProvenTFVariableDefault(blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	if typeAttrs := hclBodyAttrs(blkBody, lang, src, "type"); len(typeAttrs) > 0 {
		if len(typeAttrs) != 1 {
			return "", false
		}
		typeText := strings.Trim(strings.TrimSpace(typeAttrs[0].expr.Text(src)), `"`)
		if typeText != "string" && typeText != "any" {
			return "", false
		}
	}

	nullableAttrs := hclBodyAttrs(blkBody, lang, src, "nullable")
	if len(nullableAttrs) != 1 {
		return "", false
	}
	nullableVal, okNullable := hclExprStaticBool(nullableAttrs[0].expr, lang, src)
	if !okNullable || nullableVal {
		return "", false
	}

	defaultAttrs := hclBodyAttrs(blkBody, lang, src, "default")
	if len(defaultAttrs) != 1 {
		return "", false
	}
	defStr, okDef := hclExprStaticString(defaultAttrs[0].expr, lang, src)
	if !okDef {
		return "", false
	}
	trimmedDef := strings.TrimSpace(defStr)
	if trimmedDef == "" || strings.EqualFold(trimmedDef, "null") {
		return "", false
	}
	return trimmedDef, true
}

// collectTFFileVariables parses top-level `variable "<name>" { ... }` blocks and
// records each variable's proven non-null, non-empty string literal default ONLY when
// the declaration explicitly sets `nullable = false` AND a non-empty, non-"null" string `default`.
func collectTFFileVariables(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) map[string]string {
	if root == nil {
		return nil
	}
	var out map[string]string
	seen := make(map[string]bool)
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkType != "variable" || len(labels) != 1 || blkBody == nil {
			continue
		}
		varName := strings.TrimSpace(labels[0])
		if varName == "" {
			continue
		}
		if seen[varName] {
			delete(out, varName)
			continue
		}
		seen[varName] = true
		if trimmedDef, ok := extractProvenTFVariableDefault(blkBody, lang, src); ok {
			if out == nil {
				out = make(map[string]string)
			}
			out[varName] = trimmedDef
		}
	}
	return out
}

func isTFProviderResourceType(ident string) bool {
	if ident == "" {
		return false
	}
	switch ident {
	case "var", "local", "module", "data", "each", "count", "self", "path", "terraform":
		return false
	}
	idx := strings.IndexByte(ident, '_')
	return idx > 0 && idx < len(ident)-1
}

func hclLookupObjectAttrExpr(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, fields []string) (*gotreesitter.Node, bool) {
	cur := expr
	for _, field := range fields {
		n := hclUnwrapExpr(cur, lang)
		if n == nil || n.HasError() {
			return nil, false
		}
		if n.Type(lang) == "collection_value" && n.NamedChildCount() == 1 {
			n = n.NamedChild(0)
		}
		if n.Type(lang) != "object" {
			return nil, false
		}
		var next *gotreesitter.Node
		for i := 0; i < n.NamedChildCount(); i++ {
			elem := n.NamedChild(i)
			if elem.Type(lang) != "object_elem" || elem.NamedChildCount() < 2 {
				continue
			}
			keyNode := hclUnwrapExpr(elem.NamedChild(0), lang)
			var key string
			if s, ok := hclExprStaticString(keyNode, lang, src); ok {
				key = s
			} else if keyNode != nil {
				key = strings.Trim(strings.TrimSpace(keyNode.Text(src)), `"`)
			}
			if key == field {
				next = elem.NamedChild(1)
				break
			}
		}
		if next == nil {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func hclExprIsUnconditionalNonEmpty(
	expr *gotreesitter.Node,
	lang *gotreesitter.Language,
	src []byte,
	depth int,
) bool {
	if expr == nil || expr.HasError() || depth > 8 {
		return false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return false
	}
	if hclExprHasConditional(n, lang) {
		return false
	}
	if hclExprIsNull(n, lang, src) {
		return false
	}
	if _, ok := hclExprStaticBool(n, lang, src); ok {
		return false
	}
	if s, ok := hclExprStaticString(n, lang, src); ok {
		trimmed := strings.TrimSpace(s)
		return trimmed != "" && !strings.EqualFold(trimmed, "null")
	}
	switch n.Type(lang) {
	case "for_expr":
		return false
	case "collection_value":
		if n.NamedChildCount() == 1 {
			return hclExprIsUnconditionalNonEmpty(n.NamedChild(0), lang, src, depth+1)
		}
		return false
	case "tuple":
		validElems := 0
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			t := ch.Type(lang)
			if t == "tuple_start" || t == "tuple_end" {
				continue
			}
			if hclExprIsUnconditionalNonEmpty(ch, lang, src, depth+1) {
				validElems++
			}
		}
		return validElems > 0
	case "object":
		return hclExprIsStaticNonEmptyCollection(n, lang, src)
	case "function_call":
		fnName, args, ok := hclFunctionCallNameAndArgs(n, lang, src)
		if !ok {
			return false
		}
		switch fnName {
		case "toset", "tolist", "tomap":
			if len(args) != 1 {
				return false
			}
			return hclExprIsUnconditionalNonEmpty(args[0], lang, src, depth+1)
		case "try", "coalesce", "coalescelist":
			if len(args) == 0 {
				return false
			}
			for _, arg := range args {
				if !hclExprIsUnconditionalNonEmpty(arg, lang, src, depth+1) {
					return false
				}
			}
			return true
		default:
			// Reject one(...), lookup(...), and arbitrary unresolved function calls.
			return false
		}
	}

	if parts, ok := hclExtractAttrPath(n, lang, src); ok {
		switch parts[0] {
		case "local", "var":
			return false
		case "data":
			// Unconditional data source attribute reference: data.<type>.<name>.<attr>[...]
			return len(parts) >= 4 && isTFProviderResourceType(parts[1])
		default:
			// Unconditional Terraform resource attribute reference: <type>.<name>.<attr>[...]
			// Rejects module.*, each.*, count.*, self.*, path.*, terraform.*, and bare/unknown identifiers.
			return len(parts) >= 3 && isTFProviderResourceType(parts[0])
		}
	}
	return false
}

func hclBodyHasUnconditionalNonEmptyAttr(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string) bool {
	for _, a := range hclBodyAttrs(body, lang, src, name) {
		if hclExprIsUnconditionalNonEmpty(a.expr, lang, src, 0) {
			return true
		}
	}
	return false
}

func isAllowedTFWAFTargetType(resType string) bool {
	switch resType {
	case "aws_lb", "aws_alb", "aws_api_gateway_stage", "aws_apigatewayv2_stage":
		return true
	default:
		return false
	}
}

func isAllowedTFThrottleTargetType(resType string) bool {
	switch resType {
	case "aws_api_gateway_stage", "aws_apigatewayv2_stage":
		return true
	default:
		return false
	}
}

func isExactARNAttr(attr string) bool {
	return attr == "arn"
}

func isAPIGWStageNameAttr(attr string) bool {
	return attr == "stage_name" || attr == "name"
}

func hclExprIsValidWebACLAttr(
	expr *gotreesitter.Node,
	lang *gotreesitter.Language,
	src []byte,
	relPath string,
	localExprs map[string]tfLocalExprEntry,
	fileVars map[string]string,
	wafIdx *hardeningWAFIndex,
	allowClassicID bool,
	depth int,
) bool {
	if expr == nil || expr.HasError() || depth > 8 {
		return false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return false
	}
	if hclExprHasConditional(n, lang) || hclExprIsNull(n, lang, src) {
		return false
	}
	if _, ok := hclExprStaticBool(n, lang, src); ok {
		return false
	}
	validLiteral := func(raw string) bool {
		if isValidAWSWAFv2ACLARN(raw) {
			return true
		}
		return allowClassicID && isValidAWSWAFClassicACLID(raw)
	}
	if s, ok := hclExprStaticString(n, lang, src); ok {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || strings.EqualFold(trimmed, "null") {
			return false
		}
		return validLiteral(trimmed)
	}
	switch n.Type(lang) {
	case "for_expr", "collection_value", "tuple", "object":
		return false
	case "function_call":
		fnName, args, ok := hclFunctionCallNameAndArgs(n, lang, src)
		if !ok || len(args) == 0 {
			return false
		}
		switch fnName {
		case "try", "coalesce":
			for _, arg := range args {
				if !hclExprIsValidWebACLAttr(arg, lang, src, relPath, localExprs, fileVars, wafIdx, allowClassicID, depth+1) {
					return false
				}
			}
			return true
		default:
			return false
		}
	}
	if parts, ok := hclExtractAttrPath(n, lang, src); ok {
		switch parts[0] {
		case "local":
			if localExprs == nil || len(parts) < 2 {
				return false
			}
			entry, exists := localExprs[parts[1]]
			if !exists || entry.node == nil {
				return false
			}
			targetExpr, targetLang, targetSrc := entry.node, entry.lang, entry.src
			if len(parts) > 2 {
				nested, found := hclLookupObjectAttrExpr(targetExpr, targetLang, targetSrc, parts[2:])
				if !found {
					return false
				}
				targetExpr = nested
			}
			return hclExprIsValidWebACLAttr(targetExpr, targetLang, targetSrc, relPath, localExprs, fileVars, wafIdx, allowClassicID, depth+1)
		case "var":
			if len(parts) != 2 || fileVars == nil {
				return false
			}
			defVal, proven := fileVars[parts[1]]
			if !proven {
				return false
			}
			return validLiteral(defVal)
		case "data":
			if len(parts) != 4 {
				return false
			}
			switch parts[1] {
			case "aws_wafv2_web_acl":
				return parts[3] == "arn" || (allowClassicID && parts[3] == "id")
			case "aws_waf_web_acl", "aws_wafregional_web_acl":
				return allowClassicID && (parts[3] == "id" || parts[3] == "arn")
			default:
				return false
			}
		default:
			if len(parts) != 3 {
				return false
			}
			switch parts[0] {
			case "aws_wafv2_web_acl":
				if parts[2] != "arn" && (!allowClassicID || parts[2] != "id") {
					return false
				}
				if wafIdx != nil && wafIdx.isInModuleWAFACLDecoy(relPath, parts[1]) {
					return false
				}
				return true
			case "aws_waf_web_acl", "aws_wafregional_web_acl":
				return allowClassicID && (parts[2] == "id" || parts[2] == "arn")
			default:
				return false
			}
		}
	}
	return false
}

func hclBodyHasUnconditionalWebACLARNAttr(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, relPath string, localExprs map[string]tfLocalExprEntry, fileVars map[string]string, wafIdx *hardeningWAFIndex) bool {
	for _, a := range hclBodyAttrs(body, lang, src, "web_acl_arn") {
		if hclExprIsValidWebACLAttr(a.expr, lang, src, relPath, localExprs, fileVars, wafIdx, false, 0) {
			return true
		}
	}
	return false
}

func hclBodyHasUnconditionalWebACLIDAttr(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, relPath string, localExprs map[string]tfLocalExprEntry, fileVars map[string]string, wafIdx *hardeningWAFIndex) bool {
	for _, a := range hclBodyAttrs(body, lang, src, "web_acl_id") {
		if hclExprIsValidWebACLAttr(a.expr, lang, src, relPath, localExprs, fileVars, wafIdx, true, 0) {
			return true
		}
	}
	return false
}

func hclExprIsValidAzureFirewallPolicyIDAttr(
	expr *gotreesitter.Node,
	lang *gotreesitter.Language,
	src []byte,
	relPath string,
	localExprs map[string]tfLocalExprEntry,
	fileVars map[string]string,
	wafIdx *hardeningWAFIndex,
	depth int,
) bool {
	if expr == nil || expr.HasError() || depth > 8 {
		return false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return false
	}
	if hclExprHasConditional(n, lang) || hclExprIsNull(n, lang, src) {
		return false
	}
	if _, ok := hclExprStaticBool(n, lang, src); ok {
		return false
	}
	if s, ok := hclExprStaticString(n, lang, src); ok {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || strings.EqualFold(trimmed, "null") {
			return false
		}
		return isValidAzureAppGWWAFPolicyID(trimmed)
	}
	switch n.Type(lang) {
	case "for_expr", "collection_value", "tuple", "object":
		return false
	case "function_call":
		fnName, args, ok := hclFunctionCallNameAndArgs(n, lang, src)
		if !ok || len(args) == 0 {
			return false
		}
		switch fnName {
		case "try", "coalesce":
			for _, arg := range args {
				if !hclExprIsValidAzureFirewallPolicyIDAttr(arg, lang, src, relPath, localExprs, fileVars, wafIdx, depth+1) {
					return false
				}
			}
			return true
		default:
			return false
		}
	}
	if parts, ok := hclExtractAttrPath(n, lang, src); ok {
		switch parts[0] {
		case "local":
			if localExprs == nil || len(parts) < 2 {
				return false
			}
			entry, exists := localExprs[parts[1]]
			if !exists || entry.node == nil {
				return false
			}
			targetExpr, targetLang, targetSrc := entry.node, entry.lang, entry.src
			if len(parts) > 2 {
				nested, found := hclLookupObjectAttrExpr(targetExpr, targetLang, targetSrc, parts[2:])
				if !found {
					return false
				}
				targetExpr = nested
			}
			return hclExprIsValidAzureFirewallPolicyIDAttr(targetExpr, targetLang, targetSrc, relPath, localExprs, fileVars, wafIdx, depth+1)
		case "var":
			if len(parts) != 2 || fileVars == nil {
				return false
			}
			defVal, proven := fileVars[parts[1]]
			if !proven {
				return false
			}
			return isValidAzureAppGWWAFPolicyID(defVal)
		case "data":
			return len(parts) == 4 &&
				parts[1] == "azurerm_web_application_firewall_policy" &&
				parts[3] == "id"
		default:
			if len(parts) != 3 || parts[0] != "azurerm_web_application_firewall_policy" || parts[2] != "id" {
				return false
			}
			if wafIdx != nil && wafIdx.isInModuleAzureWAFPolicyDecoy(relPath, parts[1]) {
				return false
			}
			return true
		}
	}
	return false
}

func hclBodyHasUnconditionalAzureFirewallPolicyIDAttr(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, relPath string, localExprs map[string]tfLocalExprEntry, fileVars map[string]string, wafIdx *hardeningWAFIndex) bool {
	for _, a := range hclBodyAttrs(body, lang, src, "firewall_policy_id") {
		if hclExprIsValidAzureFirewallPolicyIDAttr(a.expr, lang, src, relPath, localExprs, fileVars, wafIdx, 0) {
			return true
		}
	}
	return false
}

func isBogusGCPCloudArmorPolicyName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "none", "disabled", "disable", "off", "false", "true", "null", "nil", "noop", "empty", "na", "todo", "tbd", "placeholder", "changeme":
		return true
	default:
		return false
	}
}

func isValidGCPCloudArmorPolicyLiteral(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || isBogusGCPCloudArmorPolicyName(trimmed) {
		return false
	}
	if strings.ContainsAny(trimmed, "/: \t\r\n") {
		m := reGCPCloudArmorPolicyPath.FindStringSubmatch(trimmed)
		return len(m) == 2 && !isBogusGCPCloudArmorPolicyName(m[1])
	}
	return reGCPCloudArmorPolicyName.MatchString(trimmed)
}

func hclExprIsValidGCPCloudArmorPolicyAttr(
	expr *gotreesitter.Node,
	lang *gotreesitter.Language,
	src []byte,
	localExprs map[string]tfLocalExprEntry,
	fileVars map[string]string,
	depth int,
) bool {
	if expr == nil || expr.HasError() || depth > 8 {
		return false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return false
	}
	if hclExprHasConditional(n, lang) || hclExprIsNull(n, lang, src) {
		return false
	}
	if _, ok := hclExprStaticBool(n, lang, src); ok {
		return false
	}
	if s, ok := hclExprStaticString(n, lang, src); ok {
		return isValidGCPCloudArmorPolicyLiteral(s)
	}
	switch n.Type(lang) {
	case "for_expr", "collection_value", "tuple", "object":
		return false
	case "function_call":
		fnName, args, ok := hclFunctionCallNameAndArgs(n, lang, src)
		if !ok || len(args) == 0 {
			return false
		}
		switch fnName {
		case "try", "coalesce":
			for _, arg := range args {
				if !hclExprIsValidGCPCloudArmorPolicyAttr(arg, lang, src, localExprs, fileVars, depth+1) {
					return false
				}
			}
			return true
		default:
			return false
		}
	}
	if parts, ok := hclExtractAttrPath(n, lang, src); ok {
		switch parts[0] {
		case "local":
			if localExprs == nil || len(parts) < 2 {
				return false
			}
			entry, exists := localExprs[parts[1]]
			if !exists || entry.node == nil {
				return false
			}
			targetExpr, targetLang, targetSrc := entry.node, entry.lang, entry.src
			if len(parts) > 2 {
				nested, found := hclLookupObjectAttrExpr(targetExpr, targetLang, targetSrc, parts[2:])
				if !found {
					return false
				}
				targetExpr = nested
			}
			return hclExprIsValidGCPCloudArmorPolicyAttr(targetExpr, targetLang, targetSrc, localExprs, fileVars, depth+1)
		case "var":
			if len(parts) != 2 || fileVars == nil {
				return false
			}
			defVal, proven := fileVars[parts[1]]
			if !proven {
				return false
			}
			return isValidGCPCloudArmorPolicyLiteral(defVal)
		case "data":
			if len(parts) != 4 {
				return false
			}
			switch parts[1] {
			case "google_compute_security_policy", "google_compute_region_security_policy":
				return parts[3] == "id" || parts[3] == "self_link" || parts[3] == "name"
			default:
				return false
			}
		default:
			if len(parts) != 3 {
				return false
			}
			switch parts[0] {
			case "google_compute_security_policy", "google_compute_region_security_policy":
				return parts[2] == "id" || parts[2] == "self_link" || parts[2] == "name"
			default:
				return false
			}
		}
	}
	return false
}

func hclBodyHasUnconditionalGCPCloudArmorPolicyAttr(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, attrName string, localExprs map[string]tfLocalExprEntry, fileVars map[string]string) bool {
	for _, a := range hclBodyAttrs(body, lang, src, attrName) {
		if hclExprIsValidGCPCloudArmorPolicyAttr(a.expr, lang, src, localExprs, fileVars, 0) {
			return true
		}
	}
	return false
}

func isAWSARNLiteral(raw string) bool {
	s := strings.TrimSpace(raw)
	return strings.HasPrefix(s, "arn:aws") && strings.Count(s, ":") >= 5
}

func hclExprNormalizedResourceARNTarget(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, localExprs map[string]tfLocalExprEntry, fileVars map[string]string, depth int) (string, bool) {
	if expr == nil || expr.HasError() || depth > 8 || hclExprHasConditional(expr, lang) {
		return "", false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() || hclExprIsNull(n, lang, src) {
		return "", false
	}
	if _, ok := hclExprStaticBool(n, lang, src); ok {
		return "", false
	}
	if s, ok := hclExprStaticString(n, lang, src); ok {
		if isAWSARNLiteral(s) {
			return strings.TrimSpace(s), true
		}
		return "", false
	}
	switch n.Type(lang) {
	case "for_expr", "collection_value", "tuple", "object", "function_call", "template_expr", "quoted_template", "heredoc_template":
		return "", false
	}
	parts, ok := hclExtractAttrPath(n, lang, src)
	if !ok || len(parts) < 2 {
		return "", false
	}
	switch parts[0] {
	case "local":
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
		return hclExprNormalizedResourceARNTarget(targetExpr, targetLang, targetSrc, localExprs, fileVars, depth+1)
	case "var":
		if len(parts) != 2 || fileVars == nil {
			return "", false
		}
		defVal, proven := fileVars[parts[1]]
		if proven && isAWSARNLiteral(defVal) {
			return "var." + parts[1] + "=" + defVal, true
		}
		return "", false
	case "data":
		if len(parts) >= 4 && isTFProviderResourceType(parts[1]) && parts[len(parts)-1] == "arn" {
			return strings.Join(parts, "."), true
		}
		return "", false
	default:
		if len(parts) >= 3 && isTFProviderResourceType(parts[0]) && parts[len(parts)-1] == "arn" {
			return strings.Join(parts, "."), true
		}
		return "", false
	}
}

func extractNormalizedTFResourceARNTarget(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, localExprs map[string]tfLocalExprEntry, fileVars map[string]string) (string, bool) {
	for _, a := range hclBodyAttrs(body, lang, src, "resource_arn") {
		if target, ok := hclExprNormalizedResourceARNTarget(a.expr, lang, src, localExprs, fileVars, 0); ok {
			return target, true
		}
	}
	return "", false
}

func extractUnconditionalTFResourceTarget(
	expr *gotreesitter.Node,
	lang *gotreesitter.Language,
	src []byte,
	localExprs map[string]tfLocalExprEntry,
	allowedType func(string) bool,
	allowedAttr func(string) bool,
	depth int,
) (string, string, bool) {
	if expr == nil || expr.HasError() || depth > 8 || hclExprHasConditional(expr, lang) {
		return "", "", false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return "", "", false
	}
	// Strictly reject string/template literals so text inside strings can never spoof a resource ref.
	if _, isStr := hclExprStaticString(n, lang, src); isStr {
		return "", "", false
	}
	switch n.Type(lang) {
	case "template_expr", "quoted_template", "heredoc_template", "literal_value":
		return "", "", false
	}
	parts, ok := hclExtractAttrPath(n, lang, src)
	if !ok || len(parts) < 2 {
		return "", "", false
	}
	if parts[0] == "local" {
		if localExprs == nil {
			return "", "", false
		}
		entry, exists := localExprs[parts[1]]
		if !exists || entry.node == nil {
			return "", "", false
		}
		targetExpr, targetLang, targetSrc := entry.node, entry.lang, entry.src
		if len(parts) > 2 {
			nested, found := hclLookupObjectAttrExpr(targetExpr, targetLang, targetSrc, parts[2:])
			if !found {
				return "", "", false
			}
			targetExpr = nested
		}
		return extractUnconditionalTFResourceTarget(targetExpr, targetLang, targetSrc, localExprs, allowedType, allowedAttr, depth+1)
	}
	// Never treat data sources (`data.<type>.<name>.<attr>`) or non-3-part paths as managed resource targets.
	if parts[0] == "data" || len(parts) != 3 {
		return "", "", false
	}
	if allowedType != nil && !allowedType(parts[0]) {
		return "", "", false
	}
	if allowedAttr != nil && !allowedAttr(parts[2]) {
		return "", "", false
	}
	// Preserve exact case of Terraform resource name (`parts[1]`).
	return parts[0], parts[1], parts[1] != ""
}

const (
	maxCFNEdgeStringBytes    = 64 * 1024
	maxCFNEdgeTemplatePieces = 4096
)

type cfnEdgeBudget struct {
	visits   int
	exceeded bool
	dupCache map[*yaml.Node]bool
}

func (b *cfnEdgeBudget) consume() bool {
	if b == nil {
		return true
	}
	if b.exceeded {
		return false
	}
	b.visits++
	if b.visits > maxScannerYAMLNodeVisits {
		b.exceeded = true
		return false
	}
	return true
}

func (b *cfnEdgeBudget) isExceeded() bool {
	return b != nil && b.exceeded
}

func (b *cfnEdgeBudget) fail() {
	if b != nil {
		b.exceeded = true
	}
}

func (b *cfnEdgeBudget) hasDupKeys(node *yaml.Node) bool {
	if node == nil {
		return false
	}
	if b != nil && b.dupCache != nil {
		if v, ok := b.dupCache[node]; ok {
			return v
		}
	}
	v := yamlNodeHasDuplicateKeys(node)
	if b != nil {
		if b.dupCache == nil {
			b.dupCache = make(map[*yaml.Node]bool)
		}
		b.dupCache[node] = v
	}
	return v
}

func cfnYAMLNodeHasNoValue(node *yaml.Node, depth int, budget *cfnEdgeBudget) bool {
	if node == nil {
		return false
	}
	if depth > maxHardeningYAMLDepth || !budget.consume() {
		return true
	}
	node = resolveYAMLAlias(node)
	if node == nil {
		return false
	}
	if node.Kind == yaml.ScalarNode && node.Tag == "!Ref" && strings.EqualFold(strings.TrimSpace(node.Value), "AWS::NoValue") {
		return true
	}
	switch node.Kind {
	case yaml.MappingNode:
		if len(node.Content) == 2 {
			k := resolveYAMLAlias(node.Content[0])
			v := resolveYAMLAlias(node.Content[1])
			if k != nil && k.Kind == yaml.ScalarNode && k.Value == "Ref" {
				if s, ok := yamlPlainStringScalar(v); ok && strings.EqualFold(strings.TrimSpace(s), "AWS::NoValue") {
					return true
				}
			}
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			if cfnYAMLNodeHasNoValue(node.Content[i+1], depth+1, budget) {
				return true
			}
		}
	case yaml.SequenceNode:
		for _, ch := range node.Content {
			if cfnYAMLNodeHasNoValue(ch, depth+1, budget) {
				return true
			}
		}
	case yaml.ScalarNode, yaml.DocumentNode, yaml.AliasNode:
	}
	return false
}

func yamlMappingHasActiveCFNKey(m *yaml.Node, key string, budget *cfnEdgeBudget) bool {
	if m == nil || m.Kind != yaml.MappingNode || budget.isExceeded() {
		return false
	}
	v := resolveYAMLAlias(yamlMappingValue(m, key))
	return v != nil && !isYAMLNullScalar(v) && !cfnYAMLNodeHasNoValue(v, 0, budget)
}

func cfnWAFv2RuleIsEnforcing(ruleMap *yaml.Node, budget *cfnEdgeBudget) bool {
	if !budget.consume() {
		return false
	}
	ruleMap = resolveYAMLAlias(ruleMap)
	if ruleMap == nil || ruleMap.Kind != yaml.MappingNode {
		return false
	}
	if oa := resolveYAMLAlias(yamlMappingValue(ruleMap, "OverrideAction")); oa != nil && oa.Kind == yaml.MappingNode {
		if yamlMappingHasActiveCFNKey(oa, "Count", budget) || budget.isExceeded() {
			return false
		}
		if yamlMappingHasActiveCFNKey(oa, "None", budget) && !budget.isExceeded() {
			return true
		}
	}
	if act := resolveYAMLAlias(yamlMappingValue(ruleMap, "Action")); act != nil && act.Kind == yaml.MappingNode {
		if yamlMappingHasActiveCFNKey(act, "Count", budget) || yamlMappingHasActiveCFNKey(act, "Allow", budget) || budget.isExceeded() {
			return false
		}
		if (yamlMappingHasActiveCFNKey(act, "Block", budget) ||
			yamlMappingHasActiveCFNKey(act, "Captcha", budget) ||
			yamlMappingHasActiveCFNKey(act, "Challenge", budget)) && !budget.isExceeded() {
			return true
		}
	}
	return false
}

func cfnWAFv2WebACLHasEnforcement(resBody *yaml.Node, budget *cfnEdgeBudget) bool {
	if !budget.consume() {
		return false
	}
	resBody = resolveYAMLAlias(resBody)
	if resBody == nil || resBody.Kind != yaml.MappingNode {
		return false
	}
	if yamlMappingValue(resBody, "Condition") != nil {
		return false
	}
	props := resolveYAMLAlias(yamlMappingValue(resBody, "Properties"))
	if props == nil || props.Kind != yaml.MappingNode {
		return false
	}
	if da := resolveYAMLAlias(yamlMappingValue(props, "DefaultAction")); da != nil && da.Kind == yaml.MappingNode {
		if yamlMappingHasActiveCFNKey(da, "Block", budget) && !budget.isExceeded() {
			return true
		}
		if budget.isExceeded() {
			return false
		}
	}
	if rules := resolveYAMLAlias(yamlMappingValue(props, "Rules")); rules != nil && rules.Kind == yaml.SequenceNode {
		for _, elem := range rules.Content {
			if cfnWAFv2RuleIsEnforcing(elem, budget) && !budget.isExceeded() {
				return true
			}
			if budget.isExceeded() {
				return false
			}
		}
	}
	return false
}

// scanHardeningFile dispatches Pillars 1 (WAF/rate-limit), 4 (Access/Zero-Trust/mTLS),
// and 5 (API Schema enforcement) over a single file's bytes.
func scanHardeningFile(relPath string, data []byte, lines []string, pol policy.Policy, fp *model.FilePosture, wafIdx *hardeningWAFIndex) {
	isTest := isTestPath(relPath)
	exempts := newFileExemptionCache(lines)
	ext := strings.ToLower(filepath.Ext(relPath))
	base := strings.ToLower(filepath.Base(relPath))
	stripped := stripUTF8BOM(data)

	switch {
	case ext == ".tf":
		tree, lang := parseHCLTree(stripped)
		if tree == nil {
			return
		}
		root := tree.RootNode()
		allowPositive := !root.HasError() && !hclTreeHasDuplicateAttrs(root, lang, stripped)
		localIdx := wafIdx
		if localIdx == nil {
			localIdx = newHardeningWAFIndex()
			collectTFWAFAssociationsFromRoot(relPath, root, lang, stripped, localIdx)
		}
		scanTerraformEdgeHardening(relPath, root, lang, stripped, exempts, fp, isTest, allowPositive, localIdx)
		scanTerraformAccessHardening(relPath, root, lang, stripped, pol, exempts, fp, isTest, allowPositive)
		scanTerraformAPIHardening(relPath, root, lang, stripped, exempts, fp, isTest, allowPositive)

	case ext == ".yaml" || ext == ".yml":
		docs, err := parseHardeningStructuredDocs(relPath, stripped)
		if err != nil {
			if payload, ok := extractValidJSONPayload(stripped); ok {
				emitUnverifiableJSONHardeningFindings(relPath, payload, exempts, fp, isTest)
				if jsonHasTopLevelOpenAPIKey(payload) || isMatchedOpenAPISpec(relPath, stripped) {
					fp.HasParseError = true
				}
			} else if isMatchedOpenAPISpec(relPath, stripped) {
				emitOpenAPIParseErrorFinding(relPath, err, exempts, fp, isTest)
			}
			return
		}
		scanCFNYAMLEdgeHardening(relPath, docs, exempts, fp, isTest)
		scanCFNYAMLAccessHardening(relPath, docs, pol, exempts, fp, isTest)
		scanCFNYAMLAPIHardening(relPath, docs, exempts, fp, isTest)
		scanEnvoyEdgeHardening(relPath, docs, exempts, fp, isTest)
		scanEnvoyAccessHardening(relPath, docs, pol, exempts, fp, isTest)
		scanTraefikYAMLEdgeHardening(relPath, docs, exempts, fp, isTest)
		scanK8sIngressEdgeHardening(relPath, docs, exempts, fp, isTest)
		scanK8sIngressAccessHardening(relPath, docs, pol, exempts, fp, isTest)
		scanIstioPeerAuthAccessHardening(relPath, docs, exempts, fp, isTest)
		scanOpenAPIHardeningDocs(relPath, docs, exempts, fp, isTest)

	case ext == ".json":
		if !json.Valid(stripped) {
			if isMatchedOpenAPISpec(relPath, stripped) {
				_, parseErr := parseJSONToYAMLNode(stripped)
				emitOpenAPIParseErrorFinding(relPath, parseErr, exempts, fp, isTest)
			}
			return
		}
		docs, err := parseHardeningStructuredDocs(relPath, stripped)
		if err != nil {
			emitUnverifiableJSONHardeningFindings(relPath, stripped, exempts, fp, isTest)
			if jsonHasTopLevelOpenAPIKey(stripped) || isMatchedOpenAPISpec(relPath, stripped) {
				fp.HasParseError = true
			}
			return
		}
		isCFN, isEnvoy, isOpenAPI := classifyHardeningJSONDocs(docs)
		if isCFN {
			scanCFNYAMLEdgeHardening(relPath, docs, exempts, fp, isTest)
			scanCFNYAMLAccessHardening(relPath, docs, pol, exempts, fp, isTest)
			scanCFNYAMLAPIHardening(relPath, docs, exempts, fp, isTest)
		}
		if isEnvoy {
			scanEnvoyEdgeHardening(relPath, docs, exempts, fp, isTest)
			scanEnvoyAccessHardening(relPath, docs, pol, exempts, fp, isTest)
		}
		if isOpenAPI {
			scanOpenAPIHardeningDocs(relPath, docs, exempts, fp, isTest)
		}

	case isProxyConfigPath(relPath) && !isSSHConfigPath(relPath):
		if ext == ".conf" && (base == "gpg.conf" || isSPIREServerContent(stripped)) {
			return
		}
		switch {
		case isNginxConfigPath(relPath):
			dirs, parseOK := parseNginxASTWithCrossplane(stripped)
			scanNginxEdgeHardening(relPath, dirs, parseOK, exempts, fp, isTest)
			scanNginxAccessHardening(relPath, dirs, parseOK, pol, exempts, fp, isTest)
		case isHAProxyConfig(relPath, stripped):
			scanHAProxyEdgeHardening(relPath, stripped, exempts, fp, isTest)
		case isTraefikHardeningTOML(relPath, stripped):
			scanTraefikTOMLEdgeHardening(relPath, stripped, exempts, fp, isTest)
		}
	}
}

func extractValidJSONPayload(stripped []byte) ([]byte, bool) {
	if json.Valid(stripped) {
		return stripped, true
	}
	if unwrapped, _ := stripLeadingYAMLCommentsAndDocMarker(stripped); len(unwrapped) > 0 && json.Valid(unwrapped) {
		return unwrapped, true
	}
	return nil, false
}

func emitUnverifiableJSONHardeningFindings(relPath string, stripped []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	exempt, exemptNote := exempts.lookup(1)
	fp.Hardening.HasMissingWAFOrRateLimit = true
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "json-yaml-ast-unverifiable"),
		RuleID:      policy.RuleHardeningWAF,
		File:        relPath,
		Line:        1,
		Message:     "valid JSON configuration could not be statically verified by YAML AST parser",
		Remediation: "Ensure the JSON configuration stays within static AST verification limits so Latis can verify WAF, rate-limiting, and access controls.",
		Severity:    model.SeverityError,
		Posture:     model.PostureNonCompliant,
		Exempted:    exempt,
		ExemptNote:  exemptNote,
		IsTest:      isTest,
	})
	if jsonHasTopLevelOpenAPIKey(stripped) {
		fp.Hardening.HasWeakAPISchema = true
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningAPISchema, relPath, "json-yaml-ast-unverifiable"),
			RuleID:      policy.RuleHardeningAPISchema,
			File:        relPath,
			Line:        1,
			Message:     "valid JSON configuration could not be statically verified by YAML AST parser",
			Remediation: "Ensure the OpenAPI JSON specification stays within static AST verification limits so Latis can verify authentication, transport, and schema constraints.",
			Severity:    model.SeverityError,
			Posture:     model.PostureNonCompliant,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

// jsonHasTopLevelOpenAPIKey scans top-level JSON object keys via encoding/json.Decoder
// without allocating a nested AST so deeply nested (>maxJSONToYAMLDepth) OpenAPI specs
// using \uXXXX-escaped keys are still identified for fail-closed HARD-003 reporting.
func jsonHasTopLevelOpenAPIKey(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return false
	}
	depth := 1
	expectKeyAtDepth1 := true
	const maxScanTokens = 200000
	for steps := 0; steps < maxScanTokens; steps++ {
		t, err := dec.Token()
		if err != nil {
			return false
		}
		if d, ok := t.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
				if depth == 2 {
					expectKeyAtDepth1 = false
				}
			case '}', ']':
				depth--
				if depth <= 0 {
					return false
				}
				if depth == 1 {
					expectKeyAtDepth1 = true
				}
			}
			continue
		}
		if depth == 1 {
			if expectKeyAtDepth1 {
				if keyStr, ok := t.(string); ok && (keyStr == "openapi" || keyStr == "swagger") {
					return true
				}
				expectKeyAtDepth1 = false
			} else {
				expectKeyAtDepth1 = true
			}
		}
	}
	// Fail closed on token-cap overflow so huge deeply nested JSON cannot evade HARD-003.
	return true
}

// classifyHardeningJSONDocs inspects decoded *yaml.Node ASTs (never raw byte substrings)
// so RFC 8259 \uXXXX-escaped JSON keys and values are classified accurately.
func classifyHardeningJSONDocs(docs []*yaml.Node) (isCFN, isEnvoy, isOpenAPI bool) {
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(root.Content); i += 2 {
			k := resolveYAMLAlias(root.Content[i])
			v := resolveYAMLAlias(root.Content[i+1])
			if k == nil || k.Kind != yaml.ScalarNode {
				continue
			}
			switch k.Value {
			case "AWSTemplateFormatVersion":
				isCFN = true
			case "Resources":
				if cfnResourcesMapHasAWSType(v) {
					isCFN = true
				}
			case "openapi", "swagger":
				isOpenAPI = true
			case "static_resources", "staticResources", "dynamic_resources", "dynamicResources", "admin":
				isEnvoy = true
			}
		}
		if !isEnvoy && yamlNodeHasEnvoyHardeningAST(root, 0) {
			isEnvoy = true
		}
	}
	return isCFN, isEnvoy, isOpenAPI
}

func cfnResourcesMapHasAWSType(resMap *yaml.Node) bool {
	if resMap == nil || resMap.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(resMap.Content); i += 2 {
		rb := resolveYAMLAlias(resMap.Content[i+1])
		if rb == nil || rb.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j+1 < len(rb.Content); j += 2 {
			rk := resolveYAMLAlias(rb.Content[j])
			rv := resolveYAMLAlias(rb.Content[j+1])
			if rk != nil && rk.Kind == yaml.ScalarNode && rk.Value == "Type" {
				if tv, ok := yamlPlainStringScalar(rv); ok && strings.HasPrefix(strings.ToLower(strings.TrimSpace(tv)), "aws::") {
					return true
				}
			}
		}
	}
	return false
}

func yamlNodeHasEnvoyHardeningAST(node *yaml.Node, depth int) bool {
	return yamlNodeHasEnvoyHardeningASTVisited(node, make(map[*yaml.Node]bool), depth)
}

func yamlNodeHasEnvoyHardeningASTVisited(node *yaml.Node, visited map[*yaml.Node]bool, depth int) bool {
	node = resolveYAMLAlias(node)
	if node == nil || depth > maxHardeningYAMLDepth || visited[node] {
		return false
	}
	visited[node] = true
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			if yamlNodeHasEnvoyHardeningASTVisited(ch, visited, depth+1) {
				return true
			}
		}
	case yaml.MappingNode:
		if isEnvoyHCMNode(node) {
			return true
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			v := resolveYAMLAlias(node.Content[i+1])
			if k != nil && k.Kind == yaml.ScalarNode {
				switch k.Value {
				case "filter_chains", "filterChains",
					"default_filter_chain", "defaultFilterChain",
					"http_filters", "httpFilters",
					"downstream_tls_context", "downstreamTlsContext",
					"common_tls_context", "commonTlsContext",
					"require_client_certificate", "requireClientCertificate":
					return true
				case "@type":
					if tv, ok := yamlPlainStringScalar(v); ok {
						tl := strings.ToLower(tv)
						if strings.Contains(tl, "envoy.extensions.") ||
							strings.Contains(tl, "httpconnectionmanager") ||
							strings.Contains(tl, "downstreamtlscontext") {
							return true
						}
					}
				}
			}
			if yamlNodeHasEnvoyHardeningASTVisited(v, visited, depth+1) {
				return true
			}
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
	return false
}

func yamlDocHasEnvoyEdgeAST(root *yaml.Node) bool {
	if root == nil || root.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k := resolveYAMLAlias(root.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		switch k.Value {
		case "static_resources", "staticResources", "dynamic_resources", "dynamicResources":
			return true
		}
	}
	return yamlNodeHasEnvoyHardeningASTVisited(root, make(map[*yaml.Node]bool), 0)
}

// --- Terraform Pillar 1: WAF & Rate-Limiting ---

func scanTerraformEdgeHardening(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool, wafIdx *hardeningWAFIndex) {
	localExprs := wafIdx.moduleLocalExprs(relPath, root, lang, src)
	fileVars := wafIdx.moduleVars(relPath, root, lang, src)
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkType != "resource" || len(labels) < 2 || blkBody == nil {
			continue
		}
		resType, resName := labels[0], labels[1]
		startLine := int(blk.StartPoint().Row) + 1
		blockAllowPositive := allowPositive && !hclBodyCountIsZero(blkBody, lang, src)

		switch resType {
		case "aws_wafv2_web_acl_association":
			if blockAllowPositive &&
				hclBodyIsUnconditionallyCreated(blkBody, lang, src) &&
				hclBodyHasUnconditionalWebACLARNAttr(blkBody, lang, src, relPath, localExprs, fileVars, wafIdx) {
				if target, ok := extractNormalizedTFResourceARNTarget(blkBody, lang, src, localExprs, fileVars); ok {
					fp.Hardening.AddWAFControl("tf-waf-assoc:" + resName + ":" + target)
				}
			}

		case "aws_lb", "aws_alb":
			// WAFv2 only applies to Application Load Balancers (default load_balancer_type is "application").
			if lbType, ok := hclBodyFirstStaticString(blkBody, lang, src, "load_balancer_type"); ok &&
				!strings.EqualFold(lbType, "application") {
				continue
			}
			if isInternal, ok := hclBodyFirstStaticBool(blkBody, lang, src, "internal"); ok && isInternal {
				continue
			}
			if wafIdx.isTFWAFProtected(relPath, resType, resName) {
				if blockAllowPositive {
					fp.Hardening.AddWAFControl(fmt.Sprintf("tf-waf:%s.%s", resType, resName))
				}
				continue
			}
			fp.Hardening.HasMissingWAFOrRateLimit = true
			exempt, exemptNote := exempts.lookup(startLine)
			safeRes := sanitizeFindingText(resName)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("tf-alb-waf:%s:%s", resType, resName)),
				RuleID:      policy.RuleHardeningWAF,
				File:        relPath,
				Line:        startLine,
				Message:     fmt.Sprintf("External AWS ALB %s.%s lacks an associated WAFv2 Web ACL (`aws_wafv2_web_acl_association`)", resType, safeRes),
				Remediation: "Associate an AWS WAFv2 Web ACL using `aws_wafv2_web_acl_association` with `resource_arn = " + resType + "." + safeRes + ".arn`, or set `internal = true` if private.",
				Severity:    model.SeverityError,
				Posture:     model.PostureNonCompliant,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})

		case "aws_cloudfront_distribution":
			if hclBodyHasUnconditionalWebACLIDAttr(blkBody, lang, src, relPath, localExprs, fileVars, wafIdx) {
				if blockAllowPositive {
					fp.Hardening.AddWAFControl("tf-cf-waf:" + resName)
				}
				continue
			}
			fp.Hardening.HasMissingWAFOrRateLimit = true
			exempt, exemptNote := exempts.lookup(startLine)
			safeRes := sanitizeFindingText(resName)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "tf-cloudfront-waf:"+resName),
				RuleID:      policy.RuleHardeningWAF,
				File:        relPath,
				Line:        startLine,
				Message:     fmt.Sprintf("AWS CloudFront distribution %q lacks `web_acl_id` WAF protection", safeRes),
				Remediation: "Attach an enforcing AWS WAFv2 Web ACL via `web_acl_id = aws_wafv2_web_acl.<name>.arn`.",
				Severity:    model.SeverityError,
				Posture:     model.PostureNonCompliant,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})

		case "aws_api_gateway_stage", "aws_apigatewayv2_stage":
			hasInlineThrottle := tfStageHasInlineThrottle(blkBody, lang, src)
			hasInlineWAF := hclBodyHasUnconditionalWebACLARNAttr(blkBody, lang, src, relPath, localExprs, fileVars, wafIdx) ||
				hclBodyHasUnconditionalWebACLIDAttr(blkBody, lang, src, relPath, localExprs, fileVars, wafIdx)
			if hasInlineThrottle || hasInlineWAF || wafIdx.isTFWAFProtected(relPath, resType, resName) || wafIdx.isTFThrottleProtected(relPath, resType, resName) {
				if blockAllowPositive {
					fp.Hardening.AddWAFControl(fmt.Sprintf("tf-waf:%s.%s", resType, resName))
				}
				continue
			}
			fp.Hardening.HasMissingWAFOrRateLimit = true
			exempt, exemptNote := exempts.lookup(startLine)
			safeRes := sanitizeFindingText(resName)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("tf-apigw-stage-waf:%s:%s", resType, resName)),
				RuleID:      policy.RuleHardeningWAF,
				File:        relPath,
				Line:        startLine,
				Message:     fmt.Sprintf("AWS API Gateway stage %s.%s lacks throttling settings or WAFv2 Web ACL association", resType, safeRes),
				Remediation: "Configure `default_route_settings` / `aws_api_gateway_method_settings` throttling limits or attach an `aws_wafv2_web_acl_association`.",
				Severity:    model.SeverityError,
				Posture:     model.PostureNonCompliant,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})

		case "azurerm_application_gateway":
			hasFWPolicy := hclBodyHasUnconditionalAzureFirewallPolicyIDAttr(blkBody, lang, src, relPath, localExprs, fileVars, wafIdx)
			hasEnabledWAFBlock := tfAzureAppGWHasEnforcingWAFConfig(blkBody, lang, src)
			if hasFWPolicy || hasEnabledWAFBlock {
				if blockAllowPositive {
					fp.Hardening.AddWAFControl("tf-waf:azurerm_application_gateway." + resName)
				}
				continue
			}
			fp.Hardening.HasMissingWAFOrRateLimit = true
			exempt, exemptNote := exempts.lookup(startLine)
			safeRes := sanitizeFindingText(resName)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "tf-az-appgw-waf:"+resName),
				RuleID:      policy.RuleHardeningWAF,
				File:        relPath,
				Line:        startLine,
				Message:     fmt.Sprintf("Azure Application Gateway %q lacks WAF protection (`waf_configuration` or `firewall_policy_id`)", safeRes),
				Remediation: "Attach `firewall_policy_id` (Azure WAF Policy) or enable `waf_configuration { enabled = true firewall_mode = \"Prevention\" }`.",
				Severity:    model.SeverityError,
				Posture:     model.PostureNonCompliant,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})

		case "google_compute_backend_service":
			if scheme, ok := hclBodyFirstStaticString(blkBody, lang, src, "load_balancing_scheme"); ok &&
				strings.HasPrefix(strings.ToUpper(scheme), "INTERNAL") {
				continue
			}
			if hclBodyHasUnconditionalGCPCloudArmorPolicyAttr(blkBody, lang, src, "security_policy", localExprs, fileVars) ||
				hclBodyHasUnconditionalGCPCloudArmorPolicyAttr(blkBody, lang, src, "edge_security_policy", localExprs, fileVars) {
				if blockAllowPositive {
					fp.Hardening.AddWAFControl("tf-waf:google_compute_backend_service." + resName)
				}
				continue
			}
			fp.Hardening.HasMissingWAFOrRateLimit = true
			exempt, exemptNote := exempts.lookup(startLine)
			safeRes := sanitizeFindingText(resName)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "tf-gcp-backend-waf:"+resName),
				RuleID:      policy.RuleHardeningWAF,
				File:        relPath,
				Line:        startLine,
				Message:     fmt.Sprintf("GCP Compute backend service %q lacks Cloud Armor `security_policy`", safeRes),
				Remediation: "Attach a Google Cloud Armor policy via `security_policy = google_compute_security_policy.<name>.id`.",
				Severity:    model.SeverityError,
				Posture:     model.PostureNonCompliant,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})

		case "cloudflare_zone_settings_override":
			scanTFCloudflareZoneWAF(relPath, resName, startLine, blkBody, lang, src, exempts, fp, isTest, blockAllowPositive)
		}
	}
}

func tfAzureAppGWHasEnforcingWAFConfig(blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	for _, sub := range hclSubBlocks(blkBody, lang, src, "waf_configuration") {
		_, _, subBody := hclBlockHeader(sub, lang, src)
		if subBody == nil {
			continue
		}
		enabledAttrs := hclBodyAttrs(subBody, lang, src, "enabled")
		if len(enabledAttrs) != 1 {
			continue
		}
		enabled, okEnabled := hclExprStaticBool(enabledAttrs[0].expr, lang, src)
		if !okEnabled || !enabled {
			continue
		}
		modeAttrs := hclBodyAttrs(subBody, lang, src, "firewall_mode")
		if len(modeAttrs) != 1 {
			continue
		}
		mode, okMode := hclExprStaticString(modeAttrs[0].expr, lang, src)
		if !okMode || !strings.EqualFold(strings.TrimSpace(mode), "prevention") {
			continue
		}
		return true
	}
	return false
}

func tfStageHasInlineThrottle(blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	for _, blockName := range []string{"default_route_settings", "route_settings", "throttle_settings"} {
		for _, sub := range hclSubBlocks(blkBody, lang, src, blockName) {
			_, _, subBody := hclBlockHeader(sub, lang, src)
			if hclBodyHasPositiveNumberAttr(subBody, lang, src, "throttling_rate_limit") ||
				hclBodyHasPositiveNumberAttr(subBody, lang, src, "throttling_burst_limit") ||
				hclBodyHasPositiveNumberAttr(subBody, lang, src, "rate_limit") ||
				hclBodyHasPositiveNumberAttr(subBody, lang, src, "burst_limit") {
				return true
			}
		}
	}
	return false
}

func scanTFCloudflareZoneWAF(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, blockAllowPositive bool) {
	bodies := []*gotreesitter.Node{blkBody}
	for _, sub := range hclSubBlocks(blkBody, lang, src, "settings") {
		_, _, subBody := hclBlockHeader(sub, lang, src)
		if subBody != nil {
			bodies = append(bodies, subBody)
		}
	}
	for _, b := range bodies {
		for _, a := range hclBodyAttrs(b, lang, src, "waf") {
			val, ok := hclExprStaticString(a.expr, lang, src)
			if !ok {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(val)) {
			case "off":
				fp.Hardening.HasMissingWAFOrRateLimit = true
				exempt, exemptNote := lookupExemptionLines(exempts, a.lineNo, startLine)
				safeRes := sanitizeFindingText(resName)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "tf-cloudflare-waf-off:"+resName),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        a.lineNo,
					Message:     fmt.Sprintf("Cloudflare zone settings %q explicitly disables WAF (`waf = \"off\"`)", safeRes),
					Remediation: "Enable Cloudflare WAF by setting `waf = \"on\"`.",
					Severity:    model.SeverityError,
					Posture:     model.PostureNonCompliant,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			case "on":
				if blockAllowPositive {
					fp.Hardening.AddWAFControl("tf-waf:cloudflare_zone_settings_override." + resName)
				}
			}
		}
	}
}

// --- Shared HCL & YAML helpers for hardening scanners ---

func hclBodyCountIsZero(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	for _, attr := range hclBodyAttrs(body, lang, src, "count") {
		if v, ok := hclEvalStaticNumber(attr.expr, lang, src); ok && v == 0 {
			return true
		}
	}
	return false
}

func skipTOMLWSAndComments(p *tomlParser) {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\r':
			p.pos++
		case '\n':
			p.pos++
			p.line++
		case '#':
			p.skipComment()
		default:
			return
		}
	}
}

func hclExprStaticBool(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (bool, bool) {
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return false, false
	}
	if n.Type(lang) == "literal_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	switch strings.ToLower(strings.TrimSpace(n.Text(src))) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func hclExprIsNull(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return false
	}
	if n.Type(lang) == "literal_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	return strings.EqualFold(strings.TrimSpace(n.Text(src)), "null")
}

func hclExprHasNonEmptyValue(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if expr == nil || expr.HasError() {
		return false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return false
	}
	if hclExprIsNull(n, lang, src) {
		return false
	}
	if b, ok := hclExprStaticBool(n, lang, src); ok && !b {
		return false
	}
	if s, ok := hclExprStaticString(n, lang, src); ok {
		return strings.TrimSpace(s) != ""
	}
	switch n.Type(lang) {
	case "collection_value", "tuple", "object":
		return hclExprIsStaticNonEmptyCollection(n, lang, src)
	}
	return strings.TrimSpace(n.Text(src)) != ""
}

func hclBodyHasNonEmptyAttr(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string) bool {
	for _, a := range hclBodyAttrs(body, lang, src, name) {
		if hclExprHasNonEmptyValue(a.expr, lang, src) {
			return true
		}
	}
	return false
}

func hclBodyFirstStaticString(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string) (string, bool) {
	for _, a := range hclBodyAttrs(body, lang, src, name) {
		if s, ok := hclExprStaticString(a.expr, lang, src); ok {
			return strings.TrimSpace(s), true
		}
	}
	return "", false
}

func hclBodyFirstStaticBool(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string) (bool, bool) {
	for _, a := range hclBodyAttrs(body, lang, src, name) {
		if b, ok := hclExprStaticBool(a.expr, lang, src); ok {
			return b, true
		}
	}
	return false, false
}

func hclBodyHasPositiveNumberAttr(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string) bool {
	for _, a := range hclBodyAttrs(body, lang, src, name) {
		if v, ok := hclEvalStaticNumber(a.expr, lang, src); ok && !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0 {
			return true
		}
	}
	return false
}

func yamlPlainBoolScalar(node *yaml.Node) (bool, bool) {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return false, false
	}
	if node.Tag != "" && node.Tag != "!!bool" {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(node.Value)) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func yamlPlainFloatScalar(node *yaml.Node) (float64, bool) {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return 0, false
	}
	if node.Tag != "" && node.Tag != "!!int" && node.Tag != "!!float" && node.Tag != "!!str" {
		return 0, false
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(node.Value), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	return v, true
}

func yamlHasNonEmptyValue(node *yaml.Node) bool {
	node = resolveYAMLAlias(node)
	if node == nil || isYAMLNullScalar(node) {
		return false
	}
	if node.Kind == yaml.ScalarNode {
		return strings.TrimSpace(node.Value) != ""
	}
	return len(node.Content) > 0
}
