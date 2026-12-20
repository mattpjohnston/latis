package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	crossplane "github.com/nginxinc/nginx-go-crossplane"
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

func collectRepoWAFAssociations(files map[string][]byte) *hardeningWAFIndex {
	idx := newHardeningWAFIndex()
	keys := make([]string, 0, len(files))
	for rel := range files {
		keys = append(keys, rel)
	}
	sort.Strings(keys)
	var parsed []parsedTFWAFFile
	for _, rel := range keys {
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
		collectTFModuleVarsAndLocalsFromRoot(pf.relSlash, pf.tree, pf.root, pf.lang, pf.src, idx)
		collectTFWAFACLsFromRoot(pf.relSlash, pf.root, pf.lang, pf.src, idx)
	}
	// Pass 2: index WAF associations and API Gateway throttling targets.
	for _, pf := range parsed {
		collectTFWAFAssociationsOnlyFromRoot(pf.relSlash, pf.root, pf.lang, pf.src, idx)
	}
	return idx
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

func collectCFNDocWAFACLs(root *yaml.Node, docAllow bool, budget *cfnEdgeBudget) map[string]bool {
	if root == nil || root.Kind != yaml.MappingNode || budget.isExceeded() {
		return nil
	}
	resNode := yamlMappingValue(root, "Resources")
	if resNode == nil || resNode.Kind != yaml.MappingNode {
		return nil
	}
	acls := make(map[string]bool)
	for i := 0; i+1 < len(resNode.Content); i += 2 {
		if !budget.consume() {
			return nil
		}
		rk := resolveYAMLAlias(resNode.Content[i])
		rb := resolveYAMLAlias(resNode.Content[i+1])
		if rk == nil || rb == nil || rb.Kind != yaml.MappingNode {
			continue
		}
		typeVal, ok := yamlPlainStringScalar(yamlMappingValue(rb, "Type"))
		if !ok || !strings.EqualFold(typeVal, "AWS::WAFv2::WebACL") {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(rk.Value))
		if key == "" {
			continue
		}
		enforcing := docAllow && cfnWAFv2WebACLHasEnforcement(rb, budget)
		if budget.isExceeded() {
			return nil
		}
		if _, exists := acls[key]; exists {
			acls[key] = false
		} else {
			acls[key] = enforcing
		}
	}
	return acls
}

func cfnIntrinsicOp(node *yaml.Node) (string, *yaml.Node, bool) {
	node = resolveYAMLAlias(node)
	if node == nil {
		return "", nil, false
	}
	if strings.HasPrefix(node.Tag, "!") && !strings.HasPrefix(node.Tag, "!!") {
		tag := strings.TrimSpace(node.Tag[1:])
		if tag == "" {
			return "", nil, false
		}
		if tag == "Ref" || strings.HasPrefix(tag, "Fn::") {
			return tag, node, true
		}
		return "Fn::" + tag, node, true
	}
	if node.Kind == yaml.MappingNode && len(node.Content) == 2 {
		k := resolveYAMLAlias(node.Content[0])
		v := resolveYAMLAlias(node.Content[1])
		if k != nil && k.Kind == yaml.ScalarNode && (k.Value == "Ref" || strings.HasPrefix(k.Value, "Fn::")) {
			return k.Value, v, true
		}
	}
	return "", nil, false
}

func cfnScalarString(node *yaml.Node) (string, bool) {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode || isYAMLNullScalar(node) {
		return "", false
	}
	if node.Tag == "" || node.Tag == "!!str" || (strings.HasPrefix(node.Tag, "!") && !strings.HasPrefix(node.Tag, "!!")) {
		return node.Value, true
	}
	return "", false
}

// collectAllCFNDescendantLogicalIDs recursively scans all descendants of a CloudFormation
// expression (inside !Select, !Split, !Join, !Sub, sequences, mappings, and nested intrinsics)
// for every referenced logical ID so non-enforcing decoy in-template AWS::WAFv2::WebACL
// resources cannot be smuggled through wrapper intrinsics.
func collectAllCFNDescendantLogicalIDs(node *yaml.Node, active map[*yaml.Node]bool, depth int, budget *cfnEdgeBudget) ([]string, bool) {
	if depth > maxHardeningYAMLDepth || !budget.consume() {
		return nil, false
	}
	if node == nil {
		return nil, true
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return nil, true
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		return collectAllCFNDescendantLogicalIDs(node.Alias, active, depth+1, budget)
	}

	var out []string
	extractSubTemplateIDs := func(tmpl string) bool {
		for _, m := range reCFNSubVar.FindAllStringSubmatch(tmpl, -1) {
			if !budget.consume() {
				return false
			}
			rawExpr := strings.TrimSpace(m[1])
			if rawExpr == "" || strings.HasPrefix(rawExpr, "AWS::") {
				continue
			}
			base := rawExpr
			if dot := strings.IndexByte(rawExpr, '.'); dot >= 0 {
				base = rawExpr[:dot]
			}
			if base != "" && !strings.HasPrefix(base, "AWS::") {
				out = append(out, base)
			}
		}
		return true
	}

	if op, arg, isIntr := cfnIntrinsicOp(node); isIntr && arg != nil {
		switch op {
		case "Ref":
			if s, ok := cfnScalarString(arg); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		case "Fn::GetAtt":
			if s, ok := cfnScalarString(arg); ok {
				parts := strings.SplitN(strings.TrimSpace(s), ".", 2)
				if len(parts) > 0 && parts[0] != "" {
					out = append(out, parts[0])
				}
			} else if arg.Kind == yaml.SequenceNode && len(arg.Content) > 0 {
				if s, ok := yamlPlainStringScalar(arg.Content[0]); ok && strings.TrimSpace(s) != "" {
					out = append(out, strings.TrimSpace(s))
				}
			}
		case "Fn::Sub":
			if s, ok := cfnScalarString(arg); ok {
				if !extractSubTemplateIDs(s) {
					return nil, false
				}
			} else if arg.Kind == yaml.SequenceNode && len(arg.Content) >= 1 {
				if s, ok := yamlPlainStringScalar(arg.Content[0]); ok {
					if !extractSubTemplateIDs(s) {
						return nil, false
					}
				}
			}
		}
	}

	switch node.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			childIDs, ok := collectAllCFNDescendantLogicalIDs(node.Content[i+1], active, depth+1, budget)
			if !ok {
				return nil, false
			}
			out = append(out, childIDs...)
		}
	case yaml.SequenceNode, yaml.DocumentNode:
		for _, ch := range node.Content {
			childIDs, ok := collectAllCFNDescendantLogicalIDs(ch, active, depth+1, budget)
			if !ok {
				return nil, false
			}
			out = append(out, childIDs...)
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
	return out, true
}

type cfnParamInfo struct {
	hasDefault      bool
	defaultScalar   string
	defaultIsScalar bool
	defaultIsNull   bool
}

type cfnDocMappings struct {
	hasDuplicateKeys     bool
	maps                 map[string]map[string]map[string]*yaml.Node
	mapDup               map[string]bool
	topDup               map[string]map[string]bool
	params               map[string]cfnParamInfo
	paramsHaveDupKeys    bool
	resourceTypes        map[string]string
	resourcesHaveDupKeys bool
}

func cfnIsAllowedWAFResourceType(resType string) bool {
	switch strings.ToLower(strings.TrimSpace(resType)) {
	case "aws::wafv2::webacl", "aws::waf::webacl", "aws::wafregional::webacl":
		return true
	default:
		return false
	}
}

func collectCFNDocMappingsWithExtraResources(root *yaml.Node, extraResTypes map[string]string, budget *cfnEdgeBudget) *cfnDocMappings {
	out := &cfnDocMappings{
		maps:          make(map[string]map[string]map[string]*yaml.Node),
		mapDup:        make(map[string]bool),
		topDup:        make(map[string]map[string]bool),
		params:        make(map[string]cfnParamInfo),
		resourceTypes: make(map[string]string),
	}
	for id, rt := range extraResTypes {
		out.resourceTypes[strings.ToLower(strings.TrimSpace(id))] = strings.TrimSpace(rt)
	}
	if root == nil || root.Kind != yaml.MappingNode || budget.isExceeded() {
		return out
	}
	var mappingsNode, paramsNode, resNode *yaml.Node
	mappingsCount, paramsCount, resCount := 0, 0, 0
	for i := 0; i+1 < len(root.Content); i += 2 {
		if !budget.consume() {
			return out
		}
		k := resolveYAMLAlias(root.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		switch k.Value {
		case "Mappings":
			mappingsCount++
			mappingsNode = resolveYAMLAlias(root.Content[i+1])
		case "Parameters":
			paramsCount++
			paramsNode = resolveYAMLAlias(root.Content[i+1])
		case "Resources":
			resCount++
			resNode = resolveYAMLAlias(root.Content[i+1])
		}
	}
	if paramsCount > 1 {
		out.paramsHaveDupKeys = true
	} else if paramsNode != nil && paramsNode.Kind == yaml.MappingNode {
		if budget.hasDupKeys(paramsNode) {
			out.paramsHaveDupKeys = true
		} else {
			for i := 0; i+1 < len(paramsNode.Content); i += 2 {
				if !budget.consume() {
					return out
				}
				pk := resolveYAMLAlias(paramsNode.Content[i])
				pv := resolveYAMLAlias(paramsNode.Content[i+1])
				if pk == nil || pk.Kind != yaml.ScalarNode {
					continue
				}
				name := strings.ToLower(strings.TrimSpace(pk.Value))
				if name == "" {
					continue
				}
				var pInfo cfnParamInfo
				if pv != nil && pv.Kind == yaml.MappingNode {
					for j := 0; j+1 < len(pv.Content); j += 2 {
						if !budget.consume() {
							return out
						}
						dk := resolveYAMLAlias(pv.Content[j])
						if dk == nil || dk.Kind != yaml.ScalarNode || dk.Value != "Default" {
							continue
						}
						dv := resolveYAMLAlias(pv.Content[j+1])
						pInfo.hasDefault = true
						if dv == nil || isYAMLNullScalar(dv) {
							pInfo.defaultIsNull = true
						} else if s, ok := yamlPlainStringScalar(dv); ok {
							pInfo.defaultIsScalar = true
							pInfo.defaultScalar = s
						}
					}
				}
				out.params[name] = pInfo
			}
		}
	}
	if resCount > 1 {
		out.resourcesHaveDupKeys = true
	} else if resNode != nil && resNode.Kind == yaml.MappingNode {
		if budget.hasDupKeys(resNode) {
			out.resourcesHaveDupKeys = true
		} else {
			for i := 0; i+1 < len(resNode.Content); i += 2 {
				if !budget.consume() {
					return out
				}
				rk := resolveYAMLAlias(resNode.Content[i])
				rv := resolveYAMLAlias(resNode.Content[i+1])
				if rk == nil || rk.Kind != yaml.ScalarNode || rv == nil || rv.Kind != yaml.MappingNode {
					continue
				}
				id := strings.ToLower(strings.TrimSpace(rk.Value))
				if id == "" {
					continue
				}
				if tv, ok := yamlPlainStringScalar(yamlMappingValue(rv, "Type")); ok {
					out.resourceTypes[id] = strings.TrimSpace(tv)
				}
			}
		}
	}
	if mappingsCount > 1 {
		out.hasDuplicateKeys = true
		return out
	}
	if mappingsNode == nil || mappingsNode.Kind != yaml.MappingNode {
		return out
	}
	if budget.hasDupKeys(mappingsNode) {
		out.hasDuplicateKeys = true
		return out
	}
	for i := 0; i+1 < len(mappingsNode.Content); i += 2 {
		if !budget.consume() {
			return out
		}
		mk := resolveYAMLAlias(mappingsNode.Content[i])
		mv := resolveYAMLAlias(mappingsNode.Content[i+1])
		if mk == nil || mk.Kind != yaml.ScalarNode {
			continue
		}
		mapName := mk.Value
		if mv == nil || mv.Kind != yaml.MappingNode {
			continue
		}
		if budget.hasDupKeys(mv) {
			out.mapDup[mapName] = true
			continue
		}
		topMap := make(map[string]map[string]*yaml.Node, len(mv.Content)/2)
		for j := 0; j+1 < len(mv.Content); j += 2 {
			if !budget.consume() {
				return out
			}
			tk := resolveYAMLAlias(mv.Content[j])
			tv := resolveYAMLAlias(mv.Content[j+1])
			if tk == nil || tk.Kind != yaml.ScalarNode || tv == nil || tv.Kind != yaml.MappingNode {
				continue
			}
			topKey := tk.Value
			if budget.hasDupKeys(tv) {
				if out.topDup[mapName] == nil {
					out.topDup[mapName] = make(map[string]bool)
				}
				out.topDup[mapName][topKey] = true
				continue
			}
			secMap := make(map[string]*yaml.Node, len(tv.Content)/2)
			for k := 0; k+1 < len(tv.Content); k += 2 {
				if !budget.consume() {
					return out
				}
				sk := resolveYAMLAlias(tv.Content[k])
				if sk == nil || sk.Kind != yaml.ScalarNode {
					continue
				}
				secMap[sk.Value] = resolveYAMLAlias(tv.Content[k+1])
			}
			topMap[topKey] = secMap
		}
		out.maps[mapName] = topMap
	}
	return out
}

func cfnFindInMapDefaultValueOpt(arg *yaml.Node, budget *cfnEdgeBudget) (defNode *yaml.Node, hasDefaultOpt bool, optInvalid bool) {
	if !budget.consume() {
		return nil, false, true
	}
	if arg == nil || arg.Kind != yaml.SequenceNode || len(arg.Content) < 4 {
		return nil, false, false
	}
	opt := resolveYAMLAlias(arg.Content[3])
	if opt == nil || opt.Kind != yaml.MappingNode || budget.hasDupKeys(opt) {
		return nil, false, true
	}
	for i := 0; i+1 < len(opt.Content); i += 2 {
		if !budget.consume() {
			return nil, false, true
		}
		k := resolveYAMLAlias(opt.Content[i])
		if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "DefaultValue") {
			hasDefaultOpt = true
			defNode = resolveYAMLAlias(opt.Content[i+1])
		}
	}
	return defNode, hasDefaultOpt, false
}

func cfnFindInMapDefaultValueNode(arg *yaml.Node, budget *cfnEdgeBudget) *yaml.Node {
	defNode, hasDef, invalid := cfnFindInMapDefaultValueOpt(arg, budget)
	if invalid || !hasDef {
		return nil
	}
	return defNode
}

func cfnIsValidWAFScalarValue(raw string) bool {
	s := strings.TrimSpace(raw)
	return isValidAWSWAFv2ACLARN(s) || isValidAWSWAFClassicACLID(s)
}

// cfnResolveFindInMapNode resolves a static Fn::FindInMap lookup against root.Mappings.
// Returns (node, true) when all 3 keys are statically resolved (node may be nil if missing/invalid),
// or (nil, false) when one or more keys are dynamic.
func cfnResolveFindInMapNode(arg *yaml.Node, docMappings *cfnDocMappings, depth int, budget *cfnEdgeBudget) (*yaml.Node, bool) {
	if depth > maxHardeningYAMLDepth || !budget.consume() {
		return nil, false
	}
	if arg == nil || arg.Kind != yaml.SequenceNode || len(arg.Content) < 3 {
		return nil, true
	}
	if docMappings == nil || docMappings.hasDuplicateKeys {
		return nil, true
	}
	mapName, okM := cfnEvalStaticString(arg.Content[0], docMappings, depth+1, budget)
	topKey, okT := cfnEvalStaticString(arg.Content[1], docMappings, depth+1, budget)
	secKey, okS := cfnEvalStaticString(arg.Content[2], docMappings, depth+1, budget)
	if !okM || !okT || !okS || budget.isExceeded() {
		return nil, false
	}
	if docMappings.mapDup[mapName] || (docMappings.topDup[mapName] != nil && docMappings.topDup[mapName][topKey]) {
		return nil, true
	}
	if topMap, ok := docMappings.maps[mapName]; ok {
		if secMap, ok := topMap[topKey]; ok {
			if valNode, ok := secMap[secKey]; ok {
				return valNode, true
			}
		}
	}
	if defNode := cfnFindInMapDefaultValueNode(arg, budget); defNode != nil {
		return defNode, true
	}
	if budget.isExceeded() {
		return nil, false
	}
	return nil, true
}

// cfnFindInMapCandidates resolves all candidate mapping nodes (including DefaultValue when present
// on dynamic-key lookups) that a Fn::FindInMap expression can return.
func cfnFindInMapCandidates(arg *yaml.Node, docMappings *cfnDocMappings, depth int, budget *cfnEdgeBudget) ([]*yaml.Node, bool) {
	if depth > maxHardeningYAMLDepth || !budget.consume() {
		return nil, false
	}
	if arg == nil || arg.Kind != yaml.SequenceNode || len(arg.Content) < 3 {
		return nil, false
	}
	if docMappings == nil || docMappings.hasDuplicateKeys {
		return nil, false
	}
	if !cfnWebACLArgNonEmpty(arg.Content[0], docMappings, depth+1, budget) ||
		!cfnWebACLArgNonEmpty(arg.Content[1], docMappings, depth+1, budget) ||
		!cfnWebACLArgNonEmpty(arg.Content[2], docMappings, depth+1, budget) {
		return nil, false
	}
	defNode, hasDefaultOpt, optInvalid := cfnFindInMapDefaultValueOpt(arg, budget)
	if optInvalid || budget.isExceeded() {
		return nil, false
	}
	mapName, okM := cfnEvalStaticString(arg.Content[0], docMappings, depth+1, budget)
	topKey, okT := cfnEvalStaticString(arg.Content[1], docMappings, depth+1, budget)
	secKey, okS := cfnEvalStaticString(arg.Content[2], docMappings, depth+1, budget)
	if budget.isExceeded() {
		return nil, false
	}
	if okM && okT && okS {
		valNode, _ := cfnResolveFindInMapNode(arg, docMappings, depth+1, budget)
		if valNode == nil || budget.isExceeded() {
			return nil, false
		}
		return []*yaml.Node{valNode}, true
	}

	var candidates []*yaml.Node
	if hasDefaultOpt {
		if defNode == nil || isYAMLNullScalar(defNode) {
			return nil, false
		}
		candidates = append(candidates, defNode)
	}

	if !okM {
		if len(docMappings.maps) == 0 {
			return candidates, hasDefaultOpt && len(candidates) > 0
		}
		matchedFromMaps := 0
		for mName, topMap := range docMappings.maps {
			if !budget.consume() {
				return nil, false
			}
			if docMappings.mapDup[mName] {
				return nil, false
			}
			switch {
			case okT && okS:
				if docMappings.topDup[mName] != nil && docMappings.topDup[mName][topKey] {
					return nil, false
				}
				if secMap, hasT := topMap[topKey]; hasT {
					if valNode, hasS := secMap[secKey]; hasS {
						candidates = append(candidates, valNode)
						matchedFromMaps++
					}
				}
			case !okT && okS:
				for tk, secMap := range topMap {
					if !budget.consume() {
						return nil, false
					}
					if docMappings.topDup[mName] != nil && docMappings.topDup[mName][tk] {
						return nil, false
					}
					if valNode, hasS := secMap[secKey]; hasS {
						candidates = append(candidates, valNode)
						matchedFromMaps++
					}
				}
			case okT && !okS:
				if docMappings.topDup[mName] != nil && docMappings.topDup[mName][topKey] {
					return nil, false
				}
				if secMap, hasT := topMap[topKey]; hasT {
					for _, valNode := range secMap {
						if !budget.consume() {
							return nil, false
						}
						candidates = append(candidates, valNode)
						matchedFromMaps++
					}
				}
			default:
				for tk, secMap := range topMap {
					if !budget.consume() {
						return nil, false
					}
					if docMappings.topDup[mName] != nil && docMappings.topDup[mName][tk] {
						return nil, false
					}
					for _, valNode := range secMap {
						if !budget.consume() {
							return nil, false
						}
						candidates = append(candidates, valNode)
						matchedFromMaps++
					}
				}
			}
		}
		if matchedFromMaps == 0 && !hasDefaultOpt {
			return nil, false
		}
		return candidates, len(candidates) > 0
	}

	if docMappings.mapDup[mapName] {
		return nil, false
	}
	topMap, exists := docMappings.maps[mapName]
	if !exists || len(topMap) == 0 {
		return candidates, hasDefaultOpt && len(candidates) > 0
	}
	if !okT && okS {
		for tk, secMap := range topMap {
			if !budget.consume() {
				return nil, false
			}
			if docMappings.topDup[mapName] != nil && docMappings.topDup[mapName][tk] {
				return nil, false
			}
			valNode, hasSec := secMap[secKey]
			if !hasSec {
				if !hasDefaultOpt {
					return nil, false
				}
				continue
			}
			candidates = append(candidates, valNode)
		}
		return candidates, len(candidates) > 0
	}
	if okT && !okS {
		if docMappings.topDup[mapName] != nil && docMappings.topDup[mapName][topKey] {
			return nil, false
		}
		secMap, hasTop := topMap[topKey]
		if !hasTop || len(secMap) == 0 {
			return candidates, hasDefaultOpt && len(candidates) > 0
		}
		for _, valNode := range secMap {
			if !budget.consume() {
				return nil, false
			}
			candidates = append(candidates, valNode)
		}
		return candidates, len(candidates) > 0
	}
	// Both topKey and secKey are dynamic: every entry in the named map is a candidate.
	for tk, secMap := range topMap {
		if !budget.consume() {
			return nil, false
		}
		if docMappings.topDup[mapName] != nil && docMappings.topDup[mapName][tk] {
			return nil, false
		}
		for _, valNode := range secMap {
			if !budget.consume() {
				return nil, false
			}
			candidates = append(candidates, valNode)
		}
	}
	return candidates, len(candidates) > 0
}

func cfnDynamicFindInMapValidWAF(arg *yaml.Node, docMappings *cfnDocMappings, depth int, requireWAFValue bool, budget *cfnEdgeBudget) bool {
	cands, ok := cfnFindInMapCandidates(arg, docMappings, depth, budget)
	if !ok || len(cands) == 0 || budget.isExceeded() {
		return false
	}
	for _, n := range cands {
		if !budget.consume() {
			return false
		}
		if n == nil {
			return false
		}
		s, okS := cfnEvalStaticString(n, docMappings, depth+1, budget)
		if !okS {
			return false
		}
		if requireWAFValue {
			if !cfnIsValidWAFScalarValue(s) {
				return false
			}
		} else if strings.TrimSpace(s) == "" {
			return false
		}
	}
	return true
}

type cfnTemplatePiece struct {
	isStatic   bool
	text       string
	pseudoName string // non-empty for known delimiter-free AWS pseudo-parameters
}

func isCFNDelimiterFreePseudoParam(name, delim string) bool {
	if delim == "" {
		return false
	}
	switch name {
	case "AWS::StackName", "AWS::Region", "AWS::AccountId", "AWS::Partition", "AWS::URLSuffix":
		// None of these pseudo-parameters can contain ',', ';', '|', '/', or whitespace.
		if strings.ContainsAny(delim, ",;|/ \t\n") {
			return true
		}
	}
	return false
}

type cfnTemplatePieceBuf struct {
	pieces           []cfnTemplatePiece
	totalStaticBytes int
}

func (b *cfnTemplatePieceBuf) appendPiece(p cfnTemplatePiece, budget *cfnEdgeBudget) bool {
	if !budget.consume() {
		return false
	}
	if p.isStatic {
		if len(p.text) > maxCFNEdgeStringBytes-b.totalStaticBytes {
			budget.fail()
			return false
		}
		b.totalStaticBytes += len(p.text)
		if len(b.pieces) > 0 && b.pieces[len(b.pieces)-1].isStatic {
			b.pieces[len(b.pieces)-1].text += p.text
			return true
		}
	}
	if len(b.pieces) >= maxCFNEdgeTemplatePieces {
		budget.fail()
		return false
	}
	b.pieces = append(b.pieces, p)
	return true
}

func parseCFNSubTemplatePieces(tmpl string, varMap map[string]*yaml.Node, docMappings *cfnDocMappings, depth int, budget *cfnEdgeBudget) ([]cfnTemplatePiece, bool) {
	if depth > maxHardeningYAMLDepth || !budget.consume() {
		return nil, false
	}
	if len(tmpl) > maxCFNEdgeStringBytes {
		budget.fail()
		return nil, false
	}
	var buf cfnTemplatePieceBuf
	var lit strings.Builder
	flushLit := func() bool {
		if lit.Len() > 0 {
			if !buf.appendPiece(cfnTemplatePiece{isStatic: true, text: lit.String()}, budget) {
				return false
			}
			lit.Reset()
		}
		return true
	}
	for i := 0; i < len(tmpl); {
		if tmpl[i] == '$' && i+1 < len(tmpl) && tmpl[i+1] == '{' {
			end := strings.IndexByte(tmpl[i+2:], '}')
			if end >= 0 {
				if !budget.consume() {
					return nil, false
				}
				token := tmpl[i+2 : i+2+end]
				if strings.HasPrefix(token, "!") {
					// CloudFormation escaped literal `${!Var}` evaluates to `${Var}`.
					lit.WriteString("${")
					lit.WriteString(token[1:])
					lit.WriteByte('}')
					i += 2 + end + 1
					continue
				}
				varName := strings.TrimSpace(token)
				if boundNode, hasBound := varMap[varName]; hasBound {
					if !flushLit() {
						return nil, false
					}
					subPieces, ok := cfnExtractTemplatePieces(boundNode, docMappings, depth+1, budget)
					if !ok {
						return nil, false
					}
					for _, sp := range subPieces {
						if !buf.appendPiece(sp, budget) {
							return nil, false
						}
					}
					i += 2 + end + 1
					continue
				}
				if !flushLit() {
					return nil, false
				}
				if !buf.appendPiece(cfnTemplatePiece{isStatic: false, pseudoName: varName}, budget) {
					return nil, false
				}
				i += 2 + end + 1
				continue
			}
		}
		lit.WriteByte(tmpl[i])
		i++
	}
	if !flushLit() {
		return nil, false
	}
	if len(buf.pieces) == 0 {
		buf.pieces = append(buf.pieces, cfnTemplatePiece{isStatic: true, text: ""})
	}
	return buf.pieces, true
}

func cfnExtractTemplatePieces(node *yaml.Node, docMappings *cfnDocMappings, depth int, budget *cfnEdgeBudget) ([]cfnTemplatePiece, bool) {
	if depth > maxHardeningYAMLDepth || !budget.consume() {
		return nil, false
	}
	node = resolveYAMLAlias(node)
	if node == nil || isYAMLNullScalar(node) {
		return nil, false
	}
	if s, ok := cfnEvalStaticString(node, docMappings, depth+1, budget); ok {
		if len(s) > maxCFNEdgeStringBytes {
			budget.fail()
			return nil, false
		}
		return []cfnTemplatePiece{{isStatic: true, text: s}}, true
	}
	if budget.isExceeded() {
		return nil, false
	}
	op, arg, isIntr := cfnIntrinsicOp(node)
	if !isIntr || arg == nil {
		return nil, false
	}
	switch op {
	case "Fn::Sub":
		if tmpl, okT := cfnScalarString(arg); okT {
			return parseCFNSubTemplatePieces(tmpl, nil, docMappings, depth+1, budget)
		}
		if arg.Kind == yaml.SequenceNode && len(arg.Content) == 2 {
			tmpl, okT := yamlPlainStringScalar(arg.Content[0])
			vm := resolveYAMLAlias(arg.Content[1])
			if !okT || vm == nil || vm.Kind != yaml.MappingNode || budget.hasDupKeys(vm) {
				return nil, false
			}
			varMap := make(map[string]*yaml.Node, len(vm.Content)/2)
			for i := 0; i+1 < len(vm.Content); i += 2 {
				if !budget.consume() {
					return nil, false
				}
				k := resolveYAMLAlias(vm.Content[i])
				if k != nil && k.Kind == yaml.ScalarNode {
					varMap[strings.TrimSpace(k.Value)] = vm.Content[i+1]
				}
			}
			return parseCFNSubTemplatePieces(tmpl, varMap, docMappings, depth+1, budget)
		}
		return nil, false
	case "Fn::Join":
		if arg.Kind != yaml.SequenceNode || len(arg.Content) != 2 {
			return nil, false
		}
		jDelim, okD := cfnEvalStaticString(arg.Content[0], docMappings, depth+1, budget)
		if budget.isExceeded() {
			return nil, false
		}
		list := resolveYAMLAlias(arg.Content[1])
		if okD && list != nil && list.Kind == yaml.SequenceNode {
			var buf cfnTemplatePieceBuf
			for i, el := range list.Content {
				if !budget.consume() {
					return nil, false
				}
				if i > 0 && jDelim != "" {
					if !buf.appendPiece(cfnTemplatePiece{isStatic: true, text: jDelim}, budget) {
						return nil, false
					}
				}
				elPieces, okEl := cfnExtractTemplatePieces(el, docMappings, depth+1, budget)
				if !okEl {
					return nil, false
				}
				for _, ep := range elPieces {
					if !buf.appendPiece(ep, budget) {
						return nil, false
					}
				}
			}
			if len(buf.pieces) == 0 {
				buf.pieces = append(buf.pieces, cfnTemplatePiece{isStatic: true, text: ""})
			}
			return buf.pieces, true
		}
		return []cfnTemplatePiece{{isStatic: false}}, true
	default:
		return []cfnTemplatePiece{{isStatic: false}}, true
	}
}

func cfnSelectSplitIsValid(idx int, splitArg *yaml.Node, docMappings *cfnDocMappings, depth int, budget *cfnEdgeBudget) bool {
	if depth > maxHardeningYAMLDepth || !budget.consume() || idx < 0 || splitArg == nil || splitArg.Kind != yaml.SequenceNode || len(splitArg.Content) != 2 {
		return false
	}
	delim, okD := cfnEvalStaticString(splitArg.Content[0], docMappings, depth+1, budget)
	if budget.isExceeded() {
		return false
	}
	if !okD {
		return cfnWebACLArgNonEmpty(splitArg.Content[0], docMappings, depth+1, budget) &&
			cfnWebACLArgNonEmpty(splitArg.Content[1], docMappings, depth+1, budget)
	}
	if delim == "" {
		return false
	}
	if !cfnWebACLArgNonEmpty(splitArg.Content[1], docMappings, depth+1, budget) {
		return false
	}
	pieces, okP := cfnExtractTemplatePieces(splitArg.Content[1], docMappings, depth+1, budget)
	if !okP || len(pieces) == 0 || budget.isExceeded() {
		return false
	}
	type splitSeg struct {
		text       string
		hasDynamic bool
	}
	segs := []splitSeg{{}}
	totalSegBytes := 0
	anyDynamic := false
	allDynamicDelimFree := true
	for _, p := range pieces {
		if !budget.consume() {
			return false
		}
		if !p.isStatic {
			anyDynamic = true
			if !isCFNDelimiterFreePseudoParam(p.pseudoName, delim) {
				allDynamicDelimFree = false
			}
			segs[len(segs)-1].hasDynamic = true
			continue
		}
		remaining := maxCFNEdgeTemplatePieces - len(segs)
		if remaining < 0 {
			budget.fail()
			return false
		}
		parts := strings.SplitN(p.text, delim, remaining+2)
		if len(parts) > remaining+1 {
			budget.fail()
			return false
		}
		if len(parts[0]) > maxCFNEdgeStringBytes-totalSegBytes {
			budget.fail()
			return false
		}
		totalSegBytes += len(parts[0])
		segs[len(segs)-1].text += parts[0]
		for k := 1; k < len(parts); k++ {
			if !budget.consume() {
				return false
			}
			if len(parts[k]) > maxCFNEdgeStringBytes-totalSegBytes {
				budget.fail()
				return false
			}
			totalSegBytes += len(parts[k])
			segs = append(segs, splitSeg{text: parts[k]})
		}
	}
	if !anyDynamic {
		if idx >= len(segs) {
			return false
		}
		return cfnIsValidWAFScalarValue(segs[idx].text)
	}
	if idx < len(segs) {
		if !segs[idx].hasDynamic {
			// Statically empty or static non-WAF segment (e.g., leading/adjacent/trailing delimiter).
			return cfnIsValidWAFScalarValue(segs[idx].text)
		}
		return true
	}
	// idx >= len(segs): only possible if a dynamic value itself can contain `delim`.
	return !allDynamicDelimFree
}

// cfnEvalSubTemplate statically evaluates a CloudFormation Fn::Sub template string,
// unescaping `${!Var}` literals to `${Var}` and substituting `${Var}` from staticVars.
func cfnEvalSubTemplate(tmpl string, staticVars map[string]string, budget *cfnEdgeBudget) (string, bool) {
	if len(tmpl) > maxCFNEdgeStringBytes {
		budget.fail()
		return "", false
	}
	var b strings.Builder
	for i := 0; i < len(tmpl); {
		if tmpl[i] == '$' && i+1 < len(tmpl) && tmpl[i+1] == '{' {
			end := strings.IndexByte(tmpl[i+2:], '}')
			if end >= 0 {
				if !budget.consume() {
					return "", false
				}
				token := tmpl[i+2 : i+2+end]
				if strings.HasPrefix(token, "!") {
					// CloudFormation escaped literal `${!Var}` evaluates to `${Var}`.
					unescapedLen := 2 + len(token) - 1 + 1
					if unescapedLen > maxCFNEdgeStringBytes-b.Len() {
						budget.fail()
						return "", false
					}
					b.WriteString("${")
					b.WriteString(token[1:])
					b.WriteByte('}')
					i += 2 + end + 1
					continue
				}
				varName := strings.TrimSpace(token)
				if staticVars == nil {
					return "", false
				}
				sv, okV := staticVars[varName]
				if !okV {
					return "", false
				}
				if len(sv) > maxCFNEdgeStringBytes-b.Len() {
					budget.fail()
					return "", false
				}
				b.WriteString(sv)
				i += 2 + end + 1
				continue
			}
		}
		if b.Len()+1 > maxCFNEdgeStringBytes {
			budget.fail()
			return "", false
		}
		b.WriteByte(tmpl[i])
		i++
	}
	return b.String(), true
}

// cfnEvalStaticString statically evaluates plain strings and pure-constant CloudFormation
// !Join / !Select / !Split / !Sub / !FindInMap expressions. Returns (value, true) when fully static.
func cfnEvalStaticString(node *yaml.Node, docMappings *cfnDocMappings, depth int, budget *cfnEdgeBudget) (string, bool) {
	if depth > maxHardeningYAMLDepth || !budget.consume() {
		return "", false
	}
	node = resolveYAMLAlias(node)
	if node == nil {
		return "", false
	}
	op, arg, isIntr := cfnIntrinsicOp(node)
	if !isIntr {
		if node.Kind == yaml.ScalarNode && (node.Tag == "" || node.Tag == "!!str") && !isYAMLNullScalar(node) {
			if len(node.Value) > maxCFNEdgeStringBytes {
				budget.fail()
				return "", false
			}
			return node.Value, true
		}
		return "", false
	}
	if arg == nil {
		return "", false
	}
	switch op {
	case "Fn::FindInMap":
		valNode, staticKeys := cfnResolveFindInMapNode(arg, docMappings, depth+1, budget)
		if !staticKeys || budget.isExceeded() {
			return "", false
		}
		if valNode == nil {
			// Missing mapping/key or duplicate keys: fails template evaluation.
			return "", false
		}
		if s, okS := cfnEvalStaticString(valNode, docMappings, depth+1, budget); okS {
			return s, true
		}
		if budget.isExceeded() {
			return "", false
		}
		// Non-string mapping entry (e.g. null/list/bool) cannot be a valid scalar string.
		return "", false

	case "Fn::Join":
		if arg.Kind != yaml.SequenceNode || len(arg.Content) != 2 {
			return "", false
		}
		delim, okD := cfnEvalStaticString(arg.Content[0], docMappings, depth+1, budget)
		if !okD {
			return "", false
		}
		list := resolveYAMLAlias(arg.Content[1])
		if list == nil {
			return "", false
		}
		if listOp, listArg, listIntr := cfnIntrinsicOp(list); listIntr {
			if listOp == "Fn::Split" && listArg != nil && listArg.Kind == yaml.SequenceNode && len(listArg.Content) == 2 {
				sDelim, okSD := cfnEvalStaticString(listArg.Content[0], docMappings, depth+1, budget)
				sSrc, okSS := cfnEvalStaticString(listArg.Content[1], docMappings, depth+1, budget)
				if okSD && okSS {
					if sDelim == "" {
						return "", false
					}
					parts := strings.SplitN(sSrc, sDelim, maxCFNEdgeTemplatePieces+1)
					if len(parts) > maxCFNEdgeTemplatePieces {
						budget.fail()
						return "", false
					}
					totalLen := 0
					for i, p := range parts {
						if i > 0 {
							totalLen += len(delim)
						}
						totalLen += len(p)
						if totalLen > maxCFNEdgeStringBytes {
							budget.fail()
							return "", false
						}
					}
					return strings.Join(parts, delim), true
				}
			}
			if listOp == "Fn::FindInMap" {
				if valNode, staticKeys := cfnResolveFindInMapNode(listArg, docMappings, depth+1, budget); staticKeys && !budget.isExceeded() {
					if valNode == nil || valNode.Kind != yaml.SequenceNode {
						return "", false
					}
					var parts []string
					totalLen := 0
					for i, el := range valNode.Content {
						part, okP := cfnEvalStaticString(el, docMappings, depth+1, budget)
						if !okP {
							return "", false
						}
						if i > 0 {
							totalLen += len(delim)
						}
						totalLen += len(part)
						if totalLen > maxCFNEdgeStringBytes {
							budget.fail()
							return "", false
						}
						parts = append(parts, part)
					}
					return strings.Join(parts, delim), true
				}
			}
			return "", false
		}
		if list.Kind != yaml.SequenceNode {
			return "", false
		}
		var parts []string
		totalLen := 0
		for i, el := range list.Content {
			part, okP := cfnEvalStaticString(el, docMappings, depth+1, budget)
			if !okP {
				return "", false
			}
			if i > 0 {
				totalLen += len(delim)
			}
			totalLen += len(part)
			if totalLen > maxCFNEdgeStringBytes {
				budget.fail()
				return "", false
			}
			parts = append(parts, part)
		}
		return strings.Join(parts, delim), true

	case "Fn::Select":
		if arg.Kind != yaml.SequenceNode || len(arg.Content) != 2 {
			return "", false
		}
		idx, okIdx := yamlPlainIntScalar(arg.Content[0])
		if !okIdx || idx < 0 {
			return "", false
		}
		list := resolveYAMLAlias(arg.Content[1])
		if list == nil {
			return "", false
		}
		if listOp, listArg, listIntr := cfnIntrinsicOp(list); listIntr {
			if listOp == "Fn::Split" && listArg != nil && listArg.Kind == yaml.SequenceNode && len(listArg.Content) == 2 {
				sDelim, okSD := cfnEvalStaticString(listArg.Content[0], docMappings, depth+1, budget)
				sSrc, okSS := cfnEvalStaticString(listArg.Content[1], docMappings, depth+1, budget)
				if okSD && okSS {
					if sDelim == "" {
						return "", false
					}
					parts := strings.SplitN(sSrc, sDelim, maxCFNEdgeTemplatePieces+1)
					if len(parts) > maxCFNEdgeTemplatePieces {
						budget.fail()
						return "", false
					}
					if idx >= len(parts) {
						return "", false
					}
					return parts[idx], true
				}
			}
			if listOp == "Fn::FindInMap" {
				if valNode, staticKeys := cfnResolveFindInMapNode(listArg, docMappings, depth+1, budget); staticKeys && !budget.isExceeded() {
					if valNode == nil || valNode.Kind != yaml.SequenceNode || idx >= len(valNode.Content) {
						return "", false
					}
					return cfnEvalStaticString(valNode.Content[idx], docMappings, depth+1, budget)
				}
			}
			return "", false
		}
		if list.Kind != yaml.SequenceNode {
			return "", false
		}
		if idx >= len(list.Content) {
			return "", false
		}
		return cfnEvalStaticString(list.Content[idx], docMappings, depth+1, budget)

	case "Fn::Sub":
		if tmpl, okT := cfnScalarString(arg); okT {
			return cfnEvalSubTemplate(tmpl, nil, budget)
		}
		if arg.Kind == yaml.SequenceNode && len(arg.Content) == 2 {
			tmpl, okT := yamlPlainStringScalar(arg.Content[0])
			if !okT {
				return "", false
			}
			if len(tmpl) > maxCFNEdgeStringBytes {
				budget.fail()
				return "", false
			}
			vm := resolveYAMLAlias(arg.Content[1])
			if vm == nil || vm.Kind != yaml.MappingNode || budget.hasDupKeys(vm) {
				return "", false
			}
			var staticVars map[string]string
			varBytes := 0
			for i := 0; i+1 < len(vm.Content); i += 2 {
				if !budget.consume() {
					return "", false
				}
				k := resolveYAMLAlias(vm.Content[i])
				if k == nil || k.Kind != yaml.ScalarNode {
					return "", false
				}
				keyName := strings.TrimSpace(k.Value)
				if keyName == "" {
					return "", false
				}
				valNode := resolveYAMLAlias(vm.Content[i+1])
				if valNode == nil || isYAMLNullScalar(valNode) {
					return "", false
				}
				sv, okV := cfnEvalStaticString(valNode, docMappings, depth+1, budget)
				if !okV {
					return "", false
				}
				entryBytes := len(keyName) + len(sv)
				if entryBytes > maxCFNEdgeStringBytes-varBytes {
					budget.fail()
					return "", false
				}
				varBytes += entryBytes
				if staticVars == nil {
					staticVars = make(map[string]string)
				}
				staticVars[keyName] = sv
			}
			return cfnEvalSubTemplate(tmpl, staticVars, budget)
		}
	}
	return "", false
}

func cfnRefNameIsValidWAF(refName string, docMappings *cfnDocMappings, requireWAFValue bool) bool {
	trimmed := strings.TrimSpace(refName)
	if trimmed == "" {
		return false
	}
	if requireWAFValue && strings.HasPrefix(trimmed, "AWS::") {
		return false
	}
	if docMappings == nil {
		return true
	}
	lower := strings.ToLower(trimmed)
	if requireWAFValue {
		if docMappings.resourcesHaveDupKeys || docMappings.paramsHaveDupKeys {
			return false
		}
		if resType, isRes := docMappings.resourceTypes[lower]; isRes {
			return cfnIsAllowedWAFResourceType(resType)
		}
	}
	if pInfo, isParam := docMappings.params[lower]; isParam {
		if docMappings.paramsHaveDupKeys {
			return false
		}
		if pInfo.hasDefault {
			if pInfo.defaultIsNull || !pInfo.defaultIsScalar {
				return false
			}
			if requireWAFValue {
				return cfnIsValidWAFScalarValue(pInfo.defaultScalar)
			}
			return strings.TrimSpace(pInfo.defaultScalar) != ""
		}
	}
	return true
}

func cfnGetAttResourceIsValidWAF(resID string, docMappings *cfnDocMappings, requireWAFValue bool) bool {
	trimmed := strings.TrimSpace(resID)
	if trimmed == "" {
		return false
	}
	if !requireWAFValue || docMappings == nil {
		return true
	}
	if docMappings.resourcesHaveDupKeys {
		return false
	}
	if resType, isRes := docMappings.resourceTypes[strings.ToLower(trimmed)]; isRes {
		return cfnIsAllowedWAFResourceType(resType)
	}
	return true
}

func cfnSubTemplateValidWAF(tmpl string, varMap map[string]*yaml.Node, docMappings *cfnDocMappings, depth int, requireWAFValue bool, budget *cfnEdgeBudget) bool {
	if depth > maxHardeningYAMLDepth || !budget.consume() {
		return false
	}
	trimmedTmpl := strings.TrimSpace(tmpl)
	if trimmedTmpl == "" {
		return false
	}
	// Validate every entry in Fn::Sub's variable map (rejecting null, empty strings, and non-scalar/non-intrinsic nodes).
	var staticVars map[string]string
	varBytes := 0
	for kName, vNode := range varMap {
		if !budget.consume() {
			return false
		}
		v := resolveYAMLAlias(vNode)
		if v == nil || isYAMLNullScalar(v) {
			return false
		}
		isSoleVar := trimmedTmpl == "${"+kName+"}"
		if sv, isStatic := cfnEvalStaticString(v, docMappings, depth+1, budget); isStatic {
			if strings.TrimSpace(sv) == "" {
				return false
			}
			if requireWAFValue && isSoleVar && !cfnIsValidWAFScalarValue(sv) {
				return false
			}
			entryBytes := len(kName) + len(sv)
			if entryBytes > maxCFNEdgeStringBytes-varBytes {
				budget.fail()
				return false
			}
			varBytes += entryBytes
			if staticVars == nil {
				staticVars = make(map[string]string)
			}
			staticVars[kName] = sv
			continue
		}
		if budget.isExceeded() {
			return false
		}
		if _, _, isIntr := cfnIntrinsicOp(v); !isIntr {
			return false
		}
		if requireWAFValue && isSoleVar {
			if !cfnWebACLIntrinsicValid(v, docMappings, depth+1, true, budget) {
				return false
			}
		} else if !cfnWebACLArgNonEmpty(v, docMappings, depth+1, budget) {
			return false
		}
	}
	// Validate unshadowed ${Var} / ${Res.Attr} references in the template string.
	allPlaceholdersStatic := true
	for _, m := range reCFNSubVar.FindAllStringSubmatch(tmpl, -1) {
		if !budget.consume() {
			return false
		}
		rawExpr := strings.TrimSpace(m[1])
		if rawExpr == "" || strings.HasPrefix(rawExpr, "!") {
			continue
		}
		if varMap != nil {
			if _, shadowed := varMap[rawExpr]; shadowed {
				if _, isStaticVar := staticVars[rawExpr]; !isStaticVar {
					allPlaceholdersStatic = false
				}
				continue
			}
		}
		allPlaceholdersStatic = false
		isSoleVar := trimmedTmpl == "${"+rawExpr+"}"
		if dot := strings.IndexByte(rawExpr, '.'); dot >= 0 {
			resID := strings.TrimSpace(rawExpr[:dot])
			if !cfnGetAttResourceIsValidWAF(resID, docMappings, requireWAFValue && isSoleVar) {
				return false
			}
			continue
		}
		if !cfnRefNameIsValidWAF(rawExpr, docMappings, requireWAFValue && isSoleVar) {
			return false
		}
	}
	if allPlaceholdersStatic {
		evaluated, okEval := cfnEvalSubTemplate(tmpl, staticVars, budget)
		if !okEval {
			return false
		}
		if requireWAFValue {
			return cfnIsValidWAFScalarValue(evaluated)
		}
		return strings.TrimSpace(evaluated) != ""
	}
	return true
}

func cfnJoinListCandidateValid(delim string, hasStaticDelim bool, list *yaml.Node, docMappings *cfnDocMappings, depth int, requireWAFValue bool, budget *cfnEdgeBudget) bool {
	if depth > maxHardeningYAMLDepth || !budget.consume() {
		return false
	}
	list = resolveYAMLAlias(list)
	if list == nil || list.Kind != yaml.SequenceNode || len(list.Content) == 0 {
		return false
	}
	if hasStaticDelim {
		allStatic := true
		var parts []string
		totalLen := 0
		for i, el := range list.Content {
			if s, ok := cfnEvalStaticString(el, docMappings, depth+1, budget); ok {
				if i > 0 {
					totalLen += len(delim)
				}
				totalLen += len(s)
				if totalLen > maxCFNEdgeStringBytes {
					budget.fail()
					return false
				}
				parts = append(parts, s)
			} else {
				if budget.isExceeded() {
					return false
				}
				allStatic = false
				break
			}
		}
		if allStatic {
			joined := strings.Join(parts, delim)
			if requireWAFValue {
				return cfnIsValidWAFScalarValue(joined)
			}
			return strings.TrimSpace(joined) != ""
		}
	}
	if len(list.Content) == 1 && requireWAFValue {
		el := list.Content[0]
		if s, isStatic := cfnEvalStaticString(el, docMappings, depth+1, budget); isStatic {
			return cfnIsValidWAFScalarValue(s)
		}
		if budget.isExceeded() {
			return false
		}
		return cfnWebACLIntrinsicValid(el, docMappings, depth+1, true, budget)
	}
	hasNonEmpty := false
	for _, elem := range list.Content {
		if !budget.consume() {
			return false
		}
		if s, isStatic := cfnEvalStaticString(elem, docMappings, depth+1, budget); isStatic {
			if strings.TrimSpace(s) != "" {
				hasNonEmpty = true
			}
			continue
		}
		if budget.isExceeded() {
			return false
		}
		if !cfnWebACLArgNonEmpty(elem, docMappings, depth+1, budget) {
			return false
		}
		hasNonEmpty = true
	}
	return hasNonEmpty
}

func cfnWebACLArgNonEmpty(node *yaml.Node, docMappings *cfnDocMappings, depth int, budget *cfnEdgeBudget) bool {
	if depth > maxHardeningYAMLDepth || !budget.consume() {
		return false
	}
	node = resolveYAMLAlias(node)
	if node == nil || isYAMLNullScalar(node) {
		return false
	}
	if s, isStatic := cfnEvalStaticString(node, docMappings, depth+1, budget); isStatic {
		return strings.TrimSpace(s) != ""
	}
	if budget.isExceeded() {
		return false
	}
	return cfnWebACLIntrinsicValid(node, docMappings, depth+1, false, budget)
}

func cfnWebACLListIntrinsicValid(listOp string, listArg *yaml.Node, docMappings *cfnDocMappings, depth int, budget *cfnEdgeBudget) bool {
	if depth > maxHardeningYAMLDepth || !budget.consume() || listArg == nil {
		return false
	}
	switch listOp {
	case "Fn::Split":
		if listArg.Kind != yaml.SequenceNode || len(listArg.Content) != 2 {
			return false
		}
		if d, okD := cfnEvalStaticString(listArg.Content[0], docMappings, depth+1, budget); okD {
			if d == "" {
				return false
			}
		} else if budget.isExceeded() || !cfnWebACLArgNonEmpty(listArg.Content[0], docMappings, depth+1, budget) {
			return false
		}
		return cfnWebACLArgNonEmpty(listArg.Content[1], docMappings, depth+1, budget)
	case "Ref":
		s, ok := cfnScalarString(listArg)
		return ok && cfnRefNameIsValidWAF(s, docMappings, false)
	case "Fn::GetAtt":
		if s, ok := cfnScalarString(listArg); ok {
			return strings.TrimSpace(s) != ""
		}
		return listArg.Kind == yaml.SequenceNode && len(listArg.Content) >= 2 &&
			cfnWebACLArgNonEmpty(listArg.Content[0], docMappings, depth+1, budget) &&
			cfnWebACLArgNonEmpty(listArg.Content[1], docMappings, depth+1, budget)
	case "Fn::ImportValue":
		return cfnWebACLArgNonEmpty(listArg, docMappings, depth+1, budget)
	case "Fn::FindInMap":
		cands, ok := cfnFindInMapCandidates(listArg, docMappings, depth+1, budget)
		if !ok || len(cands) == 0 || budget.isExceeded() {
			return false
		}
		for _, c := range cands {
			if !budget.consume() {
				return false
			}
			c = resolveYAMLAlias(c)
			if c == nil || c.Kind != yaml.SequenceNode || len(c.Content) == 0 {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func cfnWebACLIntrinsicValid(node *yaml.Node, docMappings *cfnDocMappings, depth int, requireWAFValue bool, budget *cfnEdgeBudget) bool {
	if depth > maxHardeningYAMLDepth || !budget.consume() {
		return false
	}
	node = resolveYAMLAlias(node)
	op, arg, ok := cfnIntrinsicOp(node)
	if !ok || arg == nil {
		return false
	}
	switch op {
	case "Ref":
		s, okS := cfnScalarString(arg)
		return okS && cfnRefNameIsValidWAF(s, docMappings, requireWAFValue)
	case "Fn::GetAtt":
		if s, okS := cfnScalarString(arg); okS {
			trimmed := strings.TrimSpace(s)
			if trimmed == "" {
				return false
			}
			resID := trimmed
			if dot := strings.IndexByte(trimmed, '.'); dot >= 0 {
				resID = trimmed[:dot]
			}
			return cfnGetAttResourceIsValidWAF(resID, docMappings, requireWAFValue)
		}
		if arg.Kind != yaml.SequenceNode || len(arg.Content) < 2 ||
			!cfnWebACLArgNonEmpty(arg.Content[0], docMappings, depth+1, budget) ||
			!cfnWebACLArgNonEmpty(arg.Content[1], docMappings, depth+1, budget) {
			return false
		}
		if resID, okID := cfnEvalStaticString(arg.Content[0], docMappings, depth+1, budget); okID {
			if !cfnGetAttResourceIsValidWAF(resID, docMappings, requireWAFValue) {
				return false
			}
		}
		return !budget.isExceeded()
	case "Fn::ImportValue":
		if s, okS := cfnScalarString(arg); okS {
			return strings.TrimSpace(s) != ""
		}
		return cfnWebACLArgNonEmpty(arg, docMappings, depth+1, budget)
	case "Fn::Sub":
		if s, okS := cfnScalarString(arg); okS {
			return cfnSubTemplateValidWAF(s, nil, docMappings, depth+1, requireWAFValue, budget)
		}
		if arg.Kind == yaml.SequenceNode && len(arg.Content) == 2 {
			tmpl, okT := yamlPlainStringScalar(arg.Content[0])
			vm := resolveYAMLAlias(arg.Content[1])
			if !okT || vm == nil || vm.Kind != yaml.MappingNode || budget.hasDupKeys(vm) {
				return false
			}
			varMap := make(map[string]*yaml.Node, len(vm.Content)/2)
			for i := 0; i+1 < len(vm.Content); i += 2 {
				if !budget.consume() {
					return false
				}
				k := resolveYAMLAlias(vm.Content[i])
				if k == nil || k.Kind != yaml.ScalarNode || strings.TrimSpace(k.Value) == "" {
					return false
				}
				varMap[strings.TrimSpace(k.Value)] = vm.Content[i+1]
			}
			return cfnSubTemplateValidWAF(tmpl, varMap, docMappings, depth+1, requireWAFValue, budget)
		}
		return false
	case "Fn::Join":
		if arg.Kind != yaml.SequenceNode || len(arg.Content) != 2 {
			return false
		}
		delim, okD := cfnEvalStaticString(arg.Content[0], docMappings, depth+1, budget)
		if budget.isExceeded() {
			return false
		}
		if !okD {
			if !cfnWebACLArgNonEmpty(arg.Content[0], docMappings, depth+1, budget) {
				return false
			}
		}
		list := resolveYAMLAlias(arg.Content[1])
		if list == nil {
			return false
		}
		if listOp, listArg, listIntr := cfnIntrinsicOp(list); listIntr {
			if listOp == "Fn::FindInMap" {
				cands, okC := cfnFindInMapCandidates(listArg, docMappings, depth+1, budget)
				if !okC || len(cands) == 0 || budget.isExceeded() {
					return false
				}
				for _, cand := range cands {
					if !cfnJoinListCandidateValid(delim, okD, cand, docMappings, depth+1, requireWAFValue, budget) {
						return false
					}
				}
				return true
			}
			return cfnWebACLListIntrinsicValid(listOp, listArg, docMappings, depth+1, budget)
		}
		return cfnJoinListCandidateValid(delim, okD, list, docMappings, depth+1, requireWAFValue, budget)
	case "Fn::Select":
		if arg.Kind != yaml.SequenceNode || len(arg.Content) != 2 {
			return false
		}
		idx, okIdx := yamlPlainIntScalar(arg.Content[0])
		if !okIdx || idx < 0 {
			return false
		}
		list := resolveYAMLAlias(arg.Content[1])
		if list == nil {
			return false
		}
		validateSelected := func(sel *yaml.Node) bool {
			if s, isStatic := cfnEvalStaticString(sel, docMappings, depth+1, budget); isStatic {
				if requireWAFValue {
					return cfnIsValidWAFScalarValue(s)
				}
				return strings.TrimSpace(s) != ""
			}
			if budget.isExceeded() {
				return false
			}
			return cfnWebACLIntrinsicValid(sel, docMappings, depth+1, requireWAFValue, budget)
		}
		if listOp, listArg, listIntr := cfnIntrinsicOp(list); listIntr {
			if listOp == "Fn::Split" {
				return cfnSelectSplitIsValid(idx, listArg, docMappings, depth+1, budget)
			}
			if listOp == "Fn::FindInMap" {
				cands, okC := cfnFindInMapCandidates(listArg, docMappings, depth+1, budget)
				if !okC || len(cands) == 0 || budget.isExceeded() {
					return false
				}
				for _, cand := range cands {
					if !budget.consume() {
						return false
					}
					cand = resolveYAMLAlias(cand)
					if cand == nil || cand.Kind != yaml.SequenceNode || idx >= len(cand.Content) {
						return false
					}
					if !validateSelected(cand.Content[idx]) {
						return false
					}
				}
				return true
			}
			return cfnWebACLListIntrinsicValid(listOp, listArg, docMappings, depth+1, budget)
		}
		if list.Kind != yaml.SequenceNode || idx >= len(list.Content) {
			return false
		}
		return validateSelected(list.Content[idx])
	case "Fn::FindInMap":
		return cfnDynamicFindInMapValidWAF(arg, docMappings, depth+1, requireWAFValue, budget)
	case "Fn::Split":
		// Fn::Split returns a list, not a scalar WebACL ARN/ID.
		return false
	default:
		return false
	}
}

func cfnHasValidWebACLNodeInDoc(node *yaml.Node, docWAFACLs map[string]bool, docMappings *cfnDocMappings, budget *cfnEdgeBudget) bool {
	if !budget.consume() {
		return false
	}
	node = resolveYAMLAlias(node)
	if !yamlHasNonEmptyValue(node) || cfnYAMLNodeHasIfIntrinsic(node, 0, budget) || cfnYAMLNodeHasNoValue(node, 0, budget) || budget.isExceeded() {
		return false
	}
	descIDs, okDepth := collectAllCFNDescendantLogicalIDs(node, make(map[*yaml.Node]bool), 0, budget)
	if !okDepth || budget.isExceeded() {
		return false
	}
	if len(docWAFACLs) > 0 {
		for _, ref := range descIDs {
			if enforcing, defined := docWAFACLs[strings.ToLower(ref)]; defined && !enforcing {
				return false
			}
		}
	}
	if staticVal, isStatic := cfnEvalStaticString(node, docMappings, 0, budget); isStatic {
		return !budget.isExceeded() && cfnIsValidWAFScalarValue(staticVal)
	}
	if budget.isExceeded() {
		return false
	}
	return cfnWebACLIntrinsicValid(node, docMappings, 0, true, budget)
}

func canonicalCFNYAMLNodeTarget(node *yaml.Node, depth int, budget *cfnEdgeBudget) string {
	if node == nil {
		return ""
	}
	if depth > maxHardeningYAMLDepth || !budget.consume() {
		budget.fail()
		return ""
	}
	node = resolveYAMLAlias(node)
	if node == nil {
		return ""
	}
	bounded := func(s string) string {
		if len(s) > maxCFNEdgeStringBytes {
			budget.fail()
			return ""
		}
		return s
	}
	switch node.Tag {
	case "!Ref":
		return bounded("ref(" + strings.TrimSpace(node.Value) + ")")
	case "!GetAtt":
		if node.Kind == yaml.ScalarNode {
			return bounded("getatt(" + strings.TrimSpace(node.Value) + ")")
		}
		if node.Kind == yaml.SequenceNode {
			parts := make([]string, 0, len(node.Content))
			for _, el := range node.Content {
				if !budget.consume() {
					return ""
				}
				if s, ok := yamlPlainStringScalar(el); ok {
					parts = append(parts, strings.TrimSpace(s))
				}
			}
			return bounded("getatt(" + strings.Join(parts, ".") + ")")
		}
	case "!ImportValue":
		inner := canonicalCFNYAMLNodeTarget(&yaml.Node{Kind: node.Kind, Value: node.Value, Content: node.Content}, depth+1, budget)
		if budget.isExceeded() {
			return ""
		}
		return bounded("import(" + inner + ")")
	case "!Sub":
		if node.Kind == yaml.ScalarNode {
			return bounded("sub(" + strings.TrimSpace(node.Value) + ")")
		}
		if node.Kind == yaml.SequenceNode && len(node.Content) == 2 {
			a := canonicalCFNYAMLNodeTarget(node.Content[0], depth+1, budget)
			if budget.isExceeded() {
				return ""
			}
			b := canonicalCFNYAMLNodeTarget(node.Content[1], depth+1, budget)
			if budget.isExceeded() {
				return ""
			}
			return bounded("sub(" + a + "," + b + ")")
		}
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if strings.HasPrefix(node.Tag, "!") && !strings.HasPrefix(node.Tag, "!!") {
			return bounded(node.Tag + "(" + strings.TrimSpace(node.Value) + ")")
		}
		return bounded(strings.TrimSpace(node.Value))
	case yaml.MappingNode:
		if len(node.Content) == 2 {
			k := resolveYAMLAlias(node.Content[0])
			v := resolveYAMLAlias(node.Content[1])
			if k != nil && k.Kind == yaml.ScalarNode && v != nil {
				switch k.Value {
				case "Ref":
					if s, ok := yamlPlainStringScalar(v); ok {
						return bounded("ref(" + strings.TrimSpace(s) + ")")
					}
				case "Fn::GetAtt":
					if s, ok := yamlPlainStringScalar(v); ok {
						return bounded("getatt(" + strings.TrimSpace(s) + ")")
					}
					if v.Kind == yaml.SequenceNode {
						parts := make([]string, 0, len(v.Content))
						for _, el := range v.Content {
							if !budget.consume() {
								return ""
							}
							if s, ok := yamlPlainStringScalar(el); ok {
								parts = append(parts, strings.TrimSpace(s))
							}
						}
						return bounded("getatt(" + strings.Join(parts, ".") + ")")
					}
				case "Fn::ImportValue":
					inner := canonicalCFNYAMLNodeTarget(v, depth+1, budget)
					if budget.isExceeded() {
						return ""
					}
					return bounded("import(" + inner + ")")
				case "Fn::Sub":
					if s, ok := yamlPlainStringScalar(v); ok {
						return bounded("sub(" + strings.TrimSpace(s) + ")")
					}
					if v.Kind == yaml.SequenceNode && len(v.Content) == 2 {
						a := canonicalCFNYAMLNodeTarget(v.Content[0], depth+1, budget)
						if budget.isExceeded() {
							return ""
						}
						b := canonicalCFNYAMLNodeTarget(v.Content[1], depth+1, budget)
						if budget.isExceeded() {
							return ""
						}
						return bounded("sub(" + a + "," + b + ")")
					}
				}
			}
		}
		pairs := make([]string, 0, len(node.Content)/2)
		totalLen := 2
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			kv := ""
			if k != nil {
				kv = strings.TrimSpace(k.Value)
			}
			valStr := canonicalCFNYAMLNodeTarget(node.Content[i+1], depth+1, budget)
			if budget.isExceeded() {
				return ""
			}
			pair := kv + "=" + valStr
			totalLen += len(pair) + 1
			if totalLen > maxCFNEdgeStringBytes {
				budget.fail()
				return ""
			}
			pairs = append(pairs, pair)
		}
		sort.Strings(pairs)
		return "{" + strings.Join(pairs, ",") + "}"
	case yaml.SequenceNode:
		elems := make([]string, 0, len(node.Content))
		prefix := ""
		if strings.HasPrefix(node.Tag, "!") && !strings.HasPrefix(node.Tag, "!!") {
			prefix = node.Tag
		}
		totalLen := len(prefix) + 2
		for _, ch := range node.Content {
			elStr := canonicalCFNYAMLNodeTarget(ch, depth+1, budget)
			if budget.isExceeded() {
				return ""
			}
			totalLen += len(elStr) + 1
			if totalLen > maxCFNEdgeStringBytes {
				budget.fail()
				return ""
			}
			elems = append(elems, elStr)
		}
		return prefix + "[" + strings.Join(elems, ",") + "]"
	case yaml.DocumentNode:
		if len(node.Content) > 0 {
			return canonicalCFNYAMLNodeTarget(node.Content[0], depth+1, budget)
		}
	case yaml.AliasNode:
	}
	return ""
}

// collectCFNDocWAFTargets collects unconditional AWS::WAFv2::WebACLAssociation targets
// strictly within a single CloudFormation YAML/JSON document. Associations that declare
// a Condition key, conditional Fn::If target, AWS::NoValue, invalid literal WebACLArn,
// or decoy in-template AWS::WAFv2::WebACL are never credited.
func collectCFNDocWAFTargets(root *yaml.Node, docAllow bool, docWAFACLs map[string]bool, docMappings *cfnDocMappings, budget *cfnEdgeBudget) map[string]bool {
	if root == nil || root.Kind != yaml.MappingNode || !docAllow || budget.isExceeded() {
		return nil
	}
	resNode := yamlMappingValue(root, "Resources")
	if resNode == nil || resNode.Kind != yaml.MappingNode {
		return nil
	}
	targets := make(map[string]bool)
	for i := 0; i+1 < len(resNode.Content); i += 2 {
		if !budget.consume() {
			return nil
		}
		resBody := resolveYAMLAlias(resNode.Content[i+1])
		if resBody == nil || resBody.Kind != yaml.MappingNode {
			continue
		}
		typeVal, ok := yamlPlainStringScalar(yamlMappingValue(resBody, "Type"))
		if !ok || !strings.EqualFold(typeVal, "AWS::WAFv2::WebACLAssociation") {
			continue
		}
		// Never credit an association resource gated behind any CloudFormation Condition.
		if yamlMappingValue(resBody, "Condition") != nil {
			continue
		}
		props := resolveYAMLAlias(yamlMappingValue(resBody, "Properties"))
		if props == nil || props.Kind != yaml.MappingNode {
			continue
		}
		webACL := yamlMappingValue(props, "WebACLArn")
		resArn := yamlMappingValue(props, "ResourceArn")
		if !cfnHasValidWebACLNodeInDoc(webACL, docWAFACLs, docMappings, budget) || !yamlHasNonEmptyValue(resArn) || cfnYAMLNodeHasNoValue(resArn, 0, budget) {
			if budget.isExceeded() {
				return nil
			}
			continue
		}
		if cfnYAMLNodeHasIfIntrinsic(resArn, 0, budget) {
			if budget.isExceeded() {
				return nil
			}
			continue
		}
		for _, target := range extractCFNReferencedLogicalIDs(resArn, 0, budget) {
			targets[strings.ToLower(target)] = true
		}
		if budget.isExceeded() {
			return nil
		}
	}
	return targets
}

func cfnYAMLNodeHasIfIntrinsic(node *yaml.Node, depth int, budget *cfnEdgeBudget) bool {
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
	if node.Tag == "!If" {
		return true
	}
	switch node.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			if k != nil && k.Kind == yaml.ScalarNode && k.Value == "Fn::If" {
				return true
			}
			if cfnYAMLNodeHasIfIntrinsic(node.Content[i+1], depth+1, budget) {
				return true
			}
		}
	case yaml.SequenceNode:
		for _, ch := range node.Content {
			if cfnYAMLNodeHasIfIntrinsic(ch, depth+1, budget) {
				return true
			}
		}
	case yaml.ScalarNode, yaml.DocumentNode, yaml.AliasNode:
	}
	return false
}

func extractCFNSubWithMapLogicalIDs(tmpl string, varMapNode *yaml.Node, depth int, budget *cfnEdgeBudget) []string {
	if depth > maxHardeningYAMLDepth || !budget.consume() {
		return nil
	}
	var localVars map[string]*yaml.Node
	if varMapNode != nil {
		vm := resolveYAMLAlias(varMapNode)
		if vm == nil || vm.Kind != yaml.MappingNode || budget.hasDupKeys(vm) {
			return nil
		}
		localVars = make(map[string]*yaml.Node, len(vm.Content)/2)
		for i := 0; i+1 < len(vm.Content); i += 2 {
			if !budget.consume() {
				return nil
			}
			k := resolveYAMLAlias(vm.Content[i])
			if k == nil || k.Kind != yaml.ScalarNode {
				continue
			}
			localVars[strings.TrimSpace(k.Value)] = vm.Content[i+1]
		}
	}

	var out []string
	for _, m := range reCFNSubVar.FindAllStringSubmatch(tmpl, -1) {
		if !budget.consume() {
			return nil
		}
		rawExpr := strings.TrimSpace(m[1])
		if rawExpr == "" || strings.HasPrefix(rawExpr, "AWS::") {
			continue
		}
		if localVars != nil {
			if boundNode, shadowed := localVars[rawExpr]; shadowed {
				// Shadowed local variable: only credit logical IDs referenced by the bound value,
				// NEVER the shadowed placeholder name itself, and ignore unreferenced map entries.
				out = append(out, extractCFNReferencedLogicalIDs(boundNode, depth+1, budget)...)
				if budget.isExceeded() {
					return nil
				}
				continue
			}
		}
		base := rawExpr
		if dot := strings.IndexByte(rawExpr, '.'); dot >= 0 {
			base = rawExpr[:dot]
		}
		if base != "" && !strings.HasPrefix(base, "AWS::") {
			out = append(out, base)
		}
	}
	return out
}

func extractCFNSelectLogicalIDs(seq []*yaml.Node, depth int, budget *cfnEdgeBudget) []string {
	if depth > maxHardeningYAMLDepth || !budget.consume() || len(seq) != 2 {
		return nil
	}
	idx, okIdx := yamlPlainIntScalar(seq[0])
	if !okIdx || idx < 0 {
		return nil
	}
	listNode := resolveYAMLAlias(seq[1])
	if listNode == nil || listNode.Kind != yaml.SequenceNode || idx >= len(listNode.Content) {
		return nil
	}
	return extractCFNReferencedLogicalIDs(listNode.Content[idx], depth+1, budget)
}

func extractCFNJoinLogicalIDs(seq []*yaml.Node, depth int, budget *cfnEdgeBudget) []string {
	if depth > maxHardeningYAMLDepth || !budget.consume() || len(seq) != 2 {
		return nil
	}
	listNode := resolveYAMLAlias(seq[1])
	if listNode == nil || listNode.Kind != yaml.SequenceNode {
		return nil
	}
	var out []string
	for _, elem := range listNode.Content {
		out = append(out, extractCFNReferencedLogicalIDs(elem, depth+1, budget)...)
		if budget.isExceeded() {
			return nil
		}
	}
	return out
}

func extractCFNReferencedLogicalIDs(node *yaml.Node, depth int, budget *cfnEdgeBudget) []string {
	if node == nil || depth > maxHardeningYAMLDepth || !budget.consume() {
		return nil
	}
	node = resolveYAMLAlias(node)
	if node == nil {
		return nil
	}
	var out []string
	switch node.Tag {
	case "!Ref":
		if node.Kind == yaml.ScalarNode {
			if v := strings.TrimSpace(node.Value); v != "" {
				out = append(out, v)
			}
		}
		return out
	case "!GetAtt":
		if node.Kind == yaml.ScalarNode {
			parts := strings.SplitN(strings.TrimSpace(node.Value), ".", 2)
			if len(parts) > 0 && parts[0] != "" {
				out = append(out, parts[0])
			}
		} else if node.Kind == yaml.SequenceNode && len(node.Content) > 0 {
			if s, ok := yamlPlainStringScalar(node.Content[0]); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case "!Sub":
		if node.Kind == yaml.ScalarNode {
			return extractCFNSubWithMapLogicalIDs(node.Value, nil, depth+1, budget)
		}
		if node.Kind == yaml.SequenceNode && len(node.Content) == 2 {
			if s, ok := yamlPlainStringScalar(node.Content[0]); ok {
				return extractCFNSubWithMapLogicalIDs(s, node.Content[1], depth+1, budget)
			}
		}
		return nil
	case "!Select":
		if node.Kind == yaml.SequenceNode {
			return extractCFNSelectLogicalIDs(node.Content, depth+1, budget)
		}
		return nil
	case "!Join":
		if node.Kind == yaml.SequenceNode {
			return extractCFNJoinLogicalIDs(node.Content, depth+1, budget)
		}
		return nil
	}

	if node.Kind != yaml.MappingNode || len(node.Content) != 2 {
		return nil
	}
	k := resolveYAMLAlias(node.Content[0])
	v := resolveYAMLAlias(node.Content[1])
	if k == nil || k.Kind != yaml.ScalarNode || v == nil {
		return nil
	}
	switch k.Value {
	case "Ref":
		if s, ok := yamlPlainStringScalar(v); ok && s != "" {
			out = append(out, s)
		}
	case "Fn::GetAtt":
		if s, ok := yamlPlainStringScalar(v); ok {
			parts := strings.SplitN(strings.TrimSpace(s), ".", 2)
			if len(parts) > 0 && parts[0] != "" {
				out = append(out, parts[0])
			}
		} else if v.Kind == yaml.SequenceNode && len(v.Content) > 0 {
			if s, ok := yamlPlainStringScalar(v.Content[0]); ok && s != "" {
				out = append(out, s)
			}
		}
	case "Fn::Sub":
		if s, ok := yamlPlainStringScalar(v); ok {
			return extractCFNSubWithMapLogicalIDs(s, nil, depth+1, budget)
		}
		if v.Kind == yaml.SequenceNode && len(v.Content) == 2 {
			if s, ok := yamlPlainStringScalar(v.Content[0]); ok {
				return extractCFNSubWithMapLogicalIDs(s, v.Content[1], depth+1, budget)
			}
		}
	case "Fn::Select":
		if v.Kind == yaml.SequenceNode {
			return extractCFNSelectLogicalIDs(v.Content, depth+1, budget)
		}
	case "Fn::Join":
		if v.Kind == yaml.SequenceNode {
			return extractCFNJoinLogicalIDs(v.Content, depth+1, budget)
		}
	}
	return out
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
			return
		}
		docs, err := parseHardeningStructuredDocs(relPath, stripped)
		if err != nil {
			emitUnverifiableJSONHardeningFindings(relPath, stripped, exempts, fp, isTest)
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
		Posture:     model.PostureQuantumVulnerable,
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
			Posture:     model.PostureQuantumVulnerable,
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

// --- Nginx Pillar 1: WAF & Rate-Limiting ---

func parseNginxASTWithCrossplane(data []byte) (crossplane.Directives, bool) {
	src := stripUTF8BOM(data)
	opts := &crossplane.ParseOptions{
		SingleFile:                true,
		StopParsingOnError:        false,
		SkipDirectiveContextCheck: true,
		Open: func(p string) (io.ReadCloser, error) {
			if p != virtualNginxFilename {
				return nil, os.ErrNotExist
			}
			return io.NopCloser(bytes.NewReader(src)), nil
		},
		Glob: func(string) ([]string, error) {
			return nil, os.ErrNotExist
		},
	}

	payload, err := crossplane.Parse(virtualNginxFilename, opts)
	if err != nil || payload == nil {
		return nil, false
	}

	parseOK := payload.Status == "ok" && len(payload.Errors) == 0 && len(payload.Config) > 0
	var combined crossplane.Directives
	for _, cfg := range payload.Config {
		if cfg.Status != "ok" || len(cfg.Errors) > 0 {
			parseOK = false
		}
		combined = append(combined, cfg.Parsed...)
	}
	if parseOK && !hasValidNginxTokenStructure(src) {
		parseOK = false
	}
	return combined, parseOK
}

func isLoopbackBindAddr(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if strings.Contains(s, ",") {
		parts := strings.Split(s, ",")
		sawAny := false
		for _, part := range parts {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			sawAny = true
			if !isSingleLoopbackBindAddr(p) {
				return false
			}
		}
		return sawAny
	}
	return isSingleLoopbackBindAddr(s)
}

func isSingleLoopbackBindAddr(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "unix:") || strings.HasPrefix(s, "unix@") || strings.HasPrefix(s, "abns@") || strings.HasPrefix(s, "/") {
		return true
	}
	// Strip HAProxy prefixes like ipv4@, ipv6@.
	s = strings.TrimPrefix(s, "ipv4@")
	s = strings.TrimPrefix(s, "ipv6@")
	if strings.HasPrefix(s, "localhost") && (len(s) == len("localhost") || s[len("localhost")] == ':') {
		return true
	}
	// Bare IP (IPv4 or IPv6, e.g. 127.0.0.1, ::1 — rejects non-loopback IPv6 literals like ::1:2).
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.IsLoopback()
	}
	// Bracketed IPv6 with or without port, e.g. [::1]:8080, [::1], or [::]:443.
	if strings.HasPrefix(s, "[") {
		if host, _, err := net.SplitHostPort(s); err == nil {
			if addr, err := netip.ParseAddr(host); err == nil {
				return addr.IsLoopback()
			}
			return false
		}
		if strings.HasSuffix(s, "]") {
			if addr, err := netip.ParseAddr(s[1 : len(s)-1]); err == nil {
				return addr.IsLoopback()
			}
		}
		return false
	}
	// IPv4 host:port (e.g. 127.0.0.1:8080).
	if host, _, err := net.SplitHostPort(s); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.IsLoopback()
		}
	}
	return false
}

func haproxyFirstPublicBindAddr(bindArg string) (string, bool) {
	s := strings.TrimSpace(bindArg)
	if s == "" {
		return "", false
	}
	for _, part := range strings.Split(s, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if !isSingleLoopbackBindAddr(p) {
			return p, true
		}
	}
	return "", false
}

type nginxDefinedLimitZones struct {
	reqZones  map[string]bool
	connZones map[string]bool
}

func parseNginxLimitZoneDecl(args []string, requireRate bool) (string, bool) {
	if len(args) < 2 {
		return "", false
	}
	keyArg := strings.TrimSpace(args[0])
	keyLower := strings.ToLower(keyArg)
	if keyArg == "" || strings.HasPrefix(keyLower, "zone=") || strings.HasPrefix(keyLower, "rate=") {
		return "", false
	}
	var zoneName string
	hasValidRate := false
	hasInvalidRate := false
	for _, rawArg := range args[1:] {
		arg := strings.TrimSpace(rawArg)
		lower := strings.ToLower(arg)
		if strings.HasPrefix(lower, "zone=") {
			spec := arg[len("zone="):]
			name, size, hasColon := strings.Cut(spec, ":")
			name = strings.TrimSpace(name)
			size = strings.TrimSpace(size)
			if name != "" && (!hasColon || size != "") {
				zoneName = name
			}
		} else if requireRate && strings.HasPrefix(lower, "rate=") {
			rateVal := strings.TrimSpace(lower[len("rate="):])
			var numPart string
			switch {
			case strings.HasSuffix(rateVal, "r/s"):
				numPart = strings.TrimSuffix(rateVal, "r/s")
			case strings.HasSuffix(rateVal, "r/m"):
				numPart = strings.TrimSuffix(rateVal, "r/m")
			}
			if parseStrictlyPositiveInt(numPart) {
				hasValidRate = true
			} else {
				hasInvalidRate = true
			}
		}
	}
	if zoneName == "" {
		return "", false
	}
	if requireRate && (!hasValidRate || hasInvalidRate) {
		return "", false
	}
	return zoneName, true
}

func collectNginxDefinedLimitZones(rootDirs crossplane.Directives) nginxDefinedLimitZones {
	zones := nginxDefinedLimitZones{
		reqZones:  make(map[string]bool),
		connZones: make(map[string]bool),
	}
	var walk func(list crossplane.Directives)
	walk = func(list crossplane.Directives) {
		for _, d := range list {
			if d == nil || d.IsComment() {
				continue
			}
			name := strings.ToLower(d.Directive)
			if d.IsBlock() {
				if name == "http" {
					walk(d.Block)
				}
				continue
			}
			switch name {
			case "limit_req_zone":
				if zn, ok := parseNginxLimitZoneDecl(d.Args, true); ok {
					zones.reqZones[zn] = true
				}
			case "limit_conn_zone":
				if zn, ok := parseNginxLimitZoneDecl(d.Args, false); ok {
					zones.connZones[zn] = true
				}
			}
		}
	}
	walk(rootDirs)
	return zones
}

func extractNginxLimitReqZoneArg(args []string) string {
	for _, rawArg := range args {
		arg := strings.TrimSpace(rawArg)
		if len(arg) > len("zone=") && strings.EqualFold(arg[:len("zone=")], "zone=") {
			return strings.TrimSpace(arg[len("zone="):])
		}
	}
	return ""
}

func evalModSecurityRulesText(snippet string, engineOn, hasRules, sawExplicitEngine bool) (bool, bool, bool) {
	for _, rawLine := range strings.Split(snippet, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "secruleengine":
			sawExplicitEngine = true
			if len(fields) >= 2 {
				mode := strings.Trim(fields[1], `"'`)
				engineOn = strings.EqualFold(mode, "on")
			} else {
				engineOn = false
			}
		case "secrule":
			if len(fields) >= 3 {
				hasRules = true
			}
		case "include", "includeoptional":
			if len(fields) >= 2 && strings.Trim(fields[1], `"'`) != "" {
				hasRules = true
			}
		}
	}
	return engineOn, hasRules, sawExplicitEngine
}

type nginxRateLimitState struct {
	hasLimitReq          bool
	limitReqDryRun       bool
	hasLimitConn         bool
	limitConnDryRun      bool
	modSecurityOn        bool
	modSecHasRulesFile   bool
	modSecExplicitEngine bool
	modSecEngineOn       bool
	modSecHasInlineRules bool
}

func (s nginxRateLimitState) applyScope(list crossplane.Directives, definedZones nginxDefinedLimitZones) nginxRateLimitState {
	out := s
	sawLimitReqInScope := false
	scopeHasValidLimitReq := false
	sawLimitConnInScope := false
	scopeHasValidLimitConn := false
	for _, d := range list {
		if d == nil || d.IsComment() || d.IsBlock() {
			continue
		}
		dir := strings.ToLower(d.Directive)
		if len(d.Args) == 0 {
			switch dir {
			case "limit_req":
				sawLimitReqInScope = true
			case "limit_conn":
				sawLimitConnInScope = true
			}
			continue
		}
		arg0 := strings.ToLower(strings.TrimSpace(d.Args[0]))
		switch dir {
		case "limit_req":
			sawLimitReqInScope = true
			zoneName := extractNginxLimitReqZoneArg(d.Args)
			if zoneName != "" && definedZones.reqZones[zoneName] {
				scopeHasValidLimitReq = true
			}
		case "limit_req_dry_run":
			switch arg0 {
			case "on":
				out.limitReqDryRun = true
			case "off":
				out.limitReqDryRun = false
			}
		case "limit_conn":
			sawLimitConnInScope = true
			zoneName := strings.TrimSpace(d.Args[0])
			if zoneName != "" && definedZones.connZones[zoneName] && len(d.Args) >= 2 && parseStrictlyPositiveInt(d.Args[1]) {
				scopeHasValidLimitConn = true
			}
		case "limit_conn_dry_run":
			switch arg0 {
			case "on":
				out.limitConnDryRun = true
			case "off":
				out.limitConnDryRun = false
			}
		case "modsecurity":
			switch arg0 {
			case "on":
				out.modSecurityOn = true
			case "off":
				out.modSecurityOn = false
			}
		case "modsecurity_rules_file":
			if strings.TrimSpace(d.Args[0]) != "" {
				out.modSecHasRulesFile = true
			}
		case "modsecurity_rules":
			out.modSecEngineOn, out.modSecHasInlineRules, out.modSecExplicitEngine = evalModSecurityRulesText(
				d.Args[0],
				out.modSecEngineOn,
				out.modSecHasInlineRules,
				out.modSecExplicitEngine,
			)
		}
	}
	// In Nginx, any child limit_req / limit_conn directive completely overrides inherited
	// parent directives of the same kind, even if it references an invalid or empty-key zone.
	if sawLimitReqInScope {
		out.hasLimitReq = scopeHasValidLimitReq
	}
	if sawLimitConnInScope {
		out.hasLimitConn = scopeHasValidLimitConn
	}
	return out
}

func (s nginxRateLimitState) modSecurityActive() bool {
	if !s.modSecurityOn {
		return false
	}
	if s.modSecExplicitEngine && !s.modSecEngineOn {
		return false
	}
	return s.modSecHasRulesFile || (s.modSecEngineOn && s.modSecHasInlineRules)
}

func (s nginxRateLimitState) isActive() bool {
	return (s.hasLimitReq && !s.limitReqDryRun) ||
		(s.hasLimitConn && !s.limitConnDryRun) ||
		s.modSecurityActive()
}

func isNginxCatchAllLocation(args []string) bool {
	switch len(args) {
	case 1:
		return strings.TrimSpace(args[0]) == "/"
	case 2:
		mod := strings.TrimSpace(args[0])
		return mod == "^~" && strings.TrimSpace(args[1]) == "/"
	default:
		return false
	}
}

func nginxLocationBlockStatus(list crossplane.Directives, inheritedDenyAll bool) (blockedOrInternal bool, effectiveDenyAll bool) {
	hasOwnAccessRule := false
	sawPublicAllow := false
	sawDenyAll := false
	var allowedCIDRs []string
	ownDenyAll := false
	ownBlockedByReturnOrInternal := false
	for _, d := range list {
		if d == nil || d.IsComment() || d.IsBlock() {
			continue
		}
		switch strings.ToLower(d.Directive) {
		case "internal":
			ownBlockedByReturnOrInternal = true
		case "return":
			if len(d.Args) > 0 {
				switch strings.TrimSpace(d.Args[0]) {
				case "403", "404", "444":
					ownBlockedByReturnOrInternal = true
				}
			}
		case "allow":
			hasOwnAccessRule = true
			if len(d.Args) > 0 && !sawDenyAll {
				arg0 := strings.TrimSpace(d.Args[0])
				if policy.IsPublicCIDR(arg0) || strings.EqualFold(arg0, "all") {
					sawPublicAllow = true
				} else if arg0 != "" {
					allowedCIDRs = append(allowedCIDRs, arg0)
				}
			}
		case "deny":
			hasOwnAccessRule = true
			if len(d.Args) > 0 && strings.EqualFold(strings.TrimSpace(d.Args[0]), "all") {
				if !sawPublicAllow && !policy.CIDRListCoversInternet(allowedCIDRs) {
					ownDenyAll = true
				}
				sawDenyAll = true
			}
		}
	}
	if hasOwnAccessRule {
		effectiveDenyAll = ownDenyAll
	} else {
		effectiveDenyAll = inheritedDenyAll
	}
	blockedOrInternal = ownBlockedByReturnOrInternal || effectiveDenyAll
	return blockedOrInternal, effectiveDenyAll
}

func nginxServerHasEffectiveRateLimit(serverBlock crossplane.Directives, serverState nginxRateLimitState, definedZones nginxDefinedLimitZones) bool {
	hasAnyLoc := false
	hasCatchAllLoc := false
	protectedReachable := 0
	unprotectedReachable := 0

	var inspectLocs func(list crossplane.Directives, parentState nginxRateLimitState, inheritedDenyAll bool, topLevel bool)
	inspectLocs = func(list crossplane.Directives, parentState nginxRateLimitState, inheritedDenyAll bool, topLevel bool) {
		for _, d := range list {
			if d == nil || d.IsComment() || !d.IsBlock() {
				continue
			}
			if strings.ToLower(d.Directive) != "location" {
				continue
			}
			hasAnyLoc = true
			if topLevel && isNginxCatchAllLocation(d.Args) {
				hasCatchAllLoc = true
			}
			locState := parentState.applyScope(d.Block, definedZones)
			blocked, effectiveDenyAll := nginxLocationBlockStatus(d.Block, inheritedDenyAll)
			if !blocked {
				if locState.isActive() {
					protectedReachable++
				} else {
					unprotectedReachable++
				}
			}
			// Always recurse into nested location blocks: Nginx does not inherit `return` or
			// `internal` into nested locations, and only inherits `deny all` when the child
			// defines no `allow`/`deny` directives of its own.
			inspectLocs(d.Block, locState, effectiveDenyAll, false)
		}
	}
	inspectLocs(serverBlock, serverState, false, true)

	if !hasAnyLoc {
		return serverState.isActive()
	}
	if unprotectedReachable > 0 {
		return false
	}
	if serverState.isActive() {
		return true
	}
	return hasCatchAllLoc && protectedReachable > 0
}

func scanNginxEdgeHardening(relPath string, rootDirs crossplane.Directives, parseOK bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	definedZones := collectNginxDefinedLimitZones(rootDirs)
	serverIdx := 0
	var inspectServers func(list crossplane.Directives, inheritedState nginxRateLimitState, inHTTP bool)
	inspectServers = func(list crossplane.Directives, inheritedState nginxRateLimitState, inHTTP bool) {
		for _, d := range list {
			if d == nil || d.IsComment() || !d.IsBlock() {
				continue
			}
			name := strings.ToLower(d.Directive)
			switch name {
			case "http":
				httpState := inheritedState.applyScope(d.Block, definedZones)
				inspectServers(d.Block, httpState, true)
			case "server":
				serverIdx++
				var hasAnyListen bool
				var publicListenLine int
				var publicListenAddr string
				var publicListenArg string
				var serverName string
				var hasServerName bool
				var hasLocation bool
				for _, child := range d.Block {
					if child == nil || child.IsComment() {
						continue
					}
					if child.IsBlock() {
						if strings.EqualFold(child.Directive, "location") {
							hasLocation = true
						}
						continue
					}
					switch strings.ToLower(child.Directive) {
					case "listen":
						hasAnyListen = true
						if len(child.Args) > 0 && !isLoopbackBindAddr(child.Args[0]) {
							if publicListenLine == 0 {
								publicListenLine = child.Line
								publicListenAddr = child.Args[0]
								publicListenArg = strings.Join(child.Args, " ")
							}
						}
					case "server_name":
						if len(child.Args) > 0 {
							hasServerName = true
							if serverName == "" {
								serverName = child.Args[0]
							}
						}
					}
				}
				// In Nginx, a server {} inside http {} (or any server {} with server_name or location blocks)
				// without an explicit listen directive implicitly listens publicly on port 80 (0.0.0.0:80).
				if !hasAnyListen && (inHTTP || hasServerName || hasLocation) {
					publicListenLine = maxLine(d.Line, 1)
					publicListenAddr = "80"
					publicListenArg = "implicit :80"
				}
				if publicListenLine == 0 {
					continue
				}

				serverState := inheritedState.applyScope(d.Block, definedZones)
				if nginxServerHasEffectiveRateLimit(d.Block, serverState, definedZones) {
					if parseOK {
						port := extractNginxListenPort(publicListenAddr)
						serverKey := fmt.Sprintf("nginx-limit-req:server#%d:%s", serverIdx, port)
						if trimmedName := strings.ToLower(strings.TrimSpace(serverName)); trimmedName != "" {
							serverKey = fmt.Sprintf("nginx-limit-req:%s:%s", trimmedName, port)
						}
						fp.Hardening.AddWAFControl(serverKey)
					}
					continue
				}

				fp.Hardening.HasMissingWAFOrRateLimit = true
				lineNo := maxLine(d.Line, publicListenLine)
				exempt, exemptNote := lookupExemptionLines(exempts, d.Line, publicListenLine)
				safeListen := sanitizeFindingText(publicListenArg)
				safeName := sanitizeFindingText(serverName)
				label := fmt.Sprintf("server#%d (%s)", serverIdx, safeListen)
				if safeName != "" {
					label = fmt.Sprintf("server %q (%s)", safeName, safeListen)
				}
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("nginx-ratelimit:%d:%s", serverIdx, safeListen)),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Public Nginx %s lacks effective rate-limiting or WAF enforcement (`limit_req` / `limit_conn` / `modsecurity on`)", label),
					Remediation: "Define a `limit_req_zone` in `http {}` and enforce active `limit_req zone=<name> burst=<n> nodelay;` (without `limit_req_dry_run on;`) across all reachable public `server`/`location` blocks (or configure `modsecurity on;` with `modsecurity_rules_file` / enforcing `SecRuleEngine On` rules).",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}
		}
	}
	inspectServers(rootDirs, nginxRateLimitState{}, false)
}

// --- HAProxy Pillar 1: WAF & Rate-Limiting ---

type haproxyTok struct {
	text string
}

type haproxySectionBlock struct {
	Kind        string
	Name        string
	Line        int
	Entries     []haproxyEntry
	EntryTokens [][]haproxyTok
}

type haproxyTrackEvent struct {
	slot      int
	tableName string // canonical: "" for current section
	trackKey  string // canonicalized track key
	rates     map[string]bool
}

type haproxyTableKey struct {
	tableName string
	trackKey  string
}

const (
	haproxyDomPath uint8 = 1 << iota
	haproxyDomQuery
	haproxyDomMethod
	haproxyDomHdr
	haproxyDomVar
	haproxyDomSrc
	haproxyDomDst
	haproxyDomGlobal
)

const (
	haproxyMaxCondWriteDepth         = 8
	haproxyMaxMutationEntries        = 16384
	haproxyMaxSectionMutationEntries = 65536
	haproxyMaxKnownHdrLines          = 8
)

type haproxyStickTableKeySpec struct {
	keyType string
	keyLen  int
}

func parseHAProxyStickTableKeySpec(args []string) haproxyStickTableKeySpec {
	var spec haproxyStickTableKeySpec
	for i := 0; i < len(args); i++ {
		tok := strings.ToLower(strings.TrimSpace(args[i]))
		switch tok {
		case "type":
			if i+1 < len(args) {
				i++
				spec.keyType = strings.ToLower(strings.TrimSpace(args[i]))
			}
		case "len":
			if i+1 < len(args) {
				i++
				if n, err := strconv.Atoi(strings.TrimSpace(args[i])); err == nil && n > 0 {
					spec.keyLen = n
				}
			}
		}
	}
	if (spec.keyType == "string" || spec.keyType == "binary") && spec.keyLen <= 0 {
		spec.keyLen = 32
	}
	return spec
}

func haproxySectionHasFilterDirective(blk haproxySectionBlock) bool {
	for _, e := range blk.Entries {
		if e.Directive == "filter" {
			return true
		}
	}
	return false
}

func isHAProxyTxnLocalVar(varName string) bool {
	return strings.HasPrefix(varName, "txn.") || strings.HasPrefix(varName, "req.") || strings.HasPrefix(varName, "res.")
}

func haproxySplitHeaderValues(line string) []string {
	// Match HAProxy header value splitting: commas outside double-quoted strings
	// separate occurrences, preserving empty items (e.g. "a," -> ["a", ""], "a,,b" -> ["a", "", "b"]).
	var out []string
	inQuotes := false
	escaped := false
	start := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuotes {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inQuotes = false
			}
			continue
		}
		switch c {
		case '"':
			inQuotes = true
		case ',':
			out = append(out, strings.Trim(line[start:i], " \t"))
			start = i + 1
		}
	}
	// HAProxy's http_find_hdr_value_end returns end-of-line on an unterminated quote,
	// preserving all previously split occurrences before the trailing segment.
	out = append(out, strings.Trim(line[start:], " \t"))
	return out
}

func haproxyHeaderCommaCount(line string) (int, bool) {
	return len(haproxySplitHeaderValues(line)), true
}

func haproxyLastHeaderCommaItem(line string) string {
	vals := haproxySplitHeaderValues(line)
	return vals[len(vals)-1]
}

func applyHAProxyAddHeader(prev haproxyKnownVal, hasPrev, isLit bool, litVal string) haproxyKnownVal {
	if !hasPrev {
		prev = haproxyKnownVal{}
	}
	if prev.deleted {
		if isLit {
			return haproxyKnownVal{hasVal: true, val: litVal}
		}
		return haproxyKnownVal{dynSingleLine: true}
	}
	prevHasExactLC := prev.hasExactLineCount()
	prevExactLC := prev.exactLineCount()
	prevHasExactVC := prev.hasExactValCount()
	prevExactVC := prev.exactValCount()
	litVC, litVCOK := 0, false
	if isLit {
		litVC, litVCOK = haproxyHeaderCommaCount(litVal)
	}
	if isLit && prev.hasExactLines() && len(prev.exactLines()) < haproxyMaxKnownHdrLines {
		prevLines := prev.exactLines()
		nextLines := make([]string, len(prevLines)+1)
		copy(nextLines, prevLines)
		nextLines[len(prevLines)] = litVal
		appended := nextLines
		if len(appended) > haproxyMaxKnownHdrLines {
			appended = appended[:haproxyMaxKnownHdrLines]
		}
		return haproxyKnownVal{
			hasVal: len(nextLines) == 1,
			val:    litVal,
			hdr: &haproxyKnownHdr{
				hasExactLines:     true,
				exactLines:        nextLines,
				appendedLines:     appended,
				hasLastLine:       true,
				lastLine:          litVal,
				minLineCount:      len(nextLines),
				minValCount:       prev.minValCount() + litVC,
				hasExactLineCount: true,
				exactLineCount:    len(nextLines),
				hasExactValCount:  prevHasExactVC && litVCOK,
				exactValCount:     prevExactVC + litVC,
			},
		}
	}
	var appended []string
	if prevApp := prev.appendedLines(); len(prevApp) > 0 {
		appended = make([]string, len(prevApp))
		copy(appended, prevApp)
	}
	if isLit && len(appended) < haproxyMaxKnownHdrLines {
		appended = append(appended, litVal)
	}
	minLines := max(prev.minLineCount(), 0) + 1
	minVals := max(prev.minValCount(), 0)
	if isLit {
		minVals += litVC
	} else {
		minVals++
	}
	prevAllExact := !hasPrev || prev.deleted || prev.hasExactLines() || (prev.hdr != nil && prev.hdr.allAddsExactVal)
	return haproxyKnownVal{
		hdr: &haproxyKnownHdr{
			appendedLines:     appended,
			hasLastLine:       isLit,
			lastLine:          litVal,
			minLineCount:      minLines,
			minValCount:       minVals,
			hasExactLineCount: prevHasExactLC,
			exactLineCount:    prevExactLC + 1,
			hasExactValCount:  prevHasExactVC && litVCOK,
			exactValCount:     prevExactVC + litVC,
			allAddsExactVal:   prevAllExact && isLit && litVCOK,
		},
	}
}

type haproxyFetchConstState uint8

const (
	haproxyFetchDynamic haproxyFetchConstState = iota
	haproxyFetchUnavailable
	haproxyFetchZero
	haproxyFetchCondZero
)

type haproxyKnownHdr struct {
	hasExactLines     bool
	exactLines        []string
	appendedLines     []string
	hasLastLine       bool
	lastLine          string
	minLineCount      int
	minValCount       int
	hasExactLineCount bool
	exactLineCount    int
	hasExactValCount  bool
	exactValCount     int
	allAddsExactVal   bool
}

type haproxySampleType uint8

const (
	haproxySampleUnknown haproxySampleType = iota
	haproxySampleStr
	haproxySampleInt
	haproxySampleBool
	haproxySampleNonIntScalar
	haproxySampleIP
)

func (st haproxySampleType) isNonEmptyScalar() bool {
	return st == haproxySampleInt || st == haproxySampleBool || st == haproxySampleNonIntScalar || st == haproxySampleIP
}

func (st haproxySampleType) isNonInt() bool {
	return st == haproxySampleStr || st == haproxySampleBool || st == haproxySampleNonIntScalar || st == haproxySampleIP
}

func (st haproxySampleType) hasStrDomain() bool {
	return st == haproxySampleInt || st == haproxySampleBool || st == haproxySampleIP
}

type haproxyKnownVal struct {
	deleted       bool
	hasVal        bool
	dynSingleLine bool
	dynPresent    bool
	existsUnset   bool
	sampleType    haproxySampleType
	val           string
	hdr           *haproxyKnownHdr
}

func (kv haproxyKnownVal) hasExactLines() bool {
	return kv.deleted || kv.hasVal || (kv.hdr != nil && kv.hdr.hasExactLines)
}

func (kv haproxyKnownVal) hasExactLineCount() bool {
	return kv.deleted || kv.hasVal || kv.dynSingleLine || (kv.hdr != nil && kv.hdr.hasExactLineCount)
}

func (kv haproxyKnownVal) exactLineCount() int {
	if kv.deleted {
		return 0
	}
	if kv.hdr != nil && kv.hdr.hasExactLineCount {
		return kv.hdr.exactLineCount
	}
	if kv.hasVal || kv.dynSingleLine {
		return 1
	}
	return 0
}

func (kv haproxyKnownVal) hasExactValCount() bool {
	if kv.deleted {
		return true
	}
	if kv.hdr != nil {
		return kv.hdr.hasExactValCount
	}
	if kv.hasVal {
		_, ok := haproxyHeaderCommaCount(kv.val)
		return ok
	}
	return false
}

func (kv haproxyKnownVal) exactValCount() int {
	if kv.deleted {
		return 0
	}
	if kv.hdr != nil && kv.hdr.hasExactValCount {
		return kv.hdr.exactValCount
	}
	if kv.hasVal {
		c, _ := haproxyHeaderCommaCount(kv.val)
		return c
	}
	return 0
}

func (kv haproxyKnownVal) exactLines() []string {
	if kv.hdr != nil && kv.hdr.hasExactLines {
		return kv.hdr.exactLines
	}
	if kv.hasVal {
		return []string{kv.val}
	}
	return nil
}

func (kv haproxyKnownVal) appendedLines() []string {
	if kv.hdr == nil {
		return nil
	}
	return kv.hdr.appendedLines
}

func (kv haproxyKnownVal) hasLastLine() bool {
	return kv.hasVal || (kv.hdr != nil && kv.hdr.hasLastLine)
}

func (kv haproxyKnownVal) lastLine() string {
	if kv.hdr != nil && kv.hdr.hasLastLine {
		return kv.hdr.lastLine
	}
	if kv.hasVal {
		return kv.val
	}
	return ""
}

func (kv haproxyKnownVal) minLineCount() int {
	if kv.hdr != nil {
		return kv.hdr.minLineCount
	}
	if kv.hasVal || kv.dynSingleLine {
		return 1
	}
	return 0
}

func (kv haproxyKnownVal) minValCount() int {
	if kv.hdr != nil {
		return kv.hdr.minValCount
	}
	if kv.hasVal {
		c, _ := haproxyHeaderCommaCount(kv.val)
		return c
	}
	if kv.dynSingleLine {
		return 1
	}
	return 0
}

func (kv haproxyKnownVal) isHdrPresent() bool {
	return kv.hasVal || kv.dynSingleLine || (kv.hdr != nil && (kv.hdr.minLineCount > 0 || kv.hdr.hasLastLine || len(kv.hdr.appendedLines) > 0))
}

type haproxyFieldHistoryEntry struct {
	pos           int
	epoch         int
	hasKnown      bool
	known         haproxyKnownVal
	cond          *haproxyCondWrite
	condExhausted bool
}

type haproxyFieldHistoryStore struct {
	parent        *haproxyFieldHistoryStore
	parentPos     int
	nextPos       int
	writes        int
	sectionWrites *int
	hdrByField    map[string][]haproxyFieldHistoryEntry
	varByField    map[string][]haproxyFieldHistoryEntry
}

type haproxyVarCondFlags uint8

const (
	haproxyVarCondIfExists haproxyVarCondFlags = 1 << iota
	haproxyVarCondIfNotExists
	haproxyVarCondIfSet
	haproxyVarCondIfNotSet
	haproxyVarCondIfEmpty
	haproxyVarCondIfNotEmpty
	haproxyVarCondIntCmp
	haproxyVarCondUnknown
)

type haproxyCondWrite struct {
	id                int
	depth             int
	prev              *haproxyCondWrite
	prevEpochs        haproxyMutationEpochs
	prevBinds         haproxySlotBindSnap
	ctx               *haproxyEvalContext
	fetchState        func(haproxyRateFetch) haproxyFetchConstState
	zeroCanonFetch    func(haproxyRateFetch) bool
	polarity          string
	condTokens        []string
	isLiteral         bool
	deleted           bool
	added             bool
	uncondAdd         bool
	sampleAlwaysAvail bool
	varCondFlags      haproxyVarCondFlags
	sampleType        haproxySampleType
	varName           string
	sampleSrcKey      string
	literalVal        string
	epoch             int
}

type haproxyMutationAction struct {
	dom               uint8
	condRest          []haproxyTok
	hdrName           string
	varName           string
	varCondFlags      haproxyVarCondFlags
	sampleType        haproxySampleType
	sampleAlwaysAvail bool
	sampleSrcKey      string
	setsPath          bool
	setsMethod        bool
	setsHdr           bool
	delsHdr           bool
	addsHdr           bool
	setsVar           bool
	delsVar           bool
	isLiteral         bool
	literalVal        string
	hasQueryPrefix    bool
	queryPrefix       string
}

type haproxyMutationEpochs struct {
	path   int
	query  int
	method int
	hdrAll int
	hdrAny int
	varAll int
	varAny int
	src    int
	dst    int
	global int

	hasKnownPath        bool
	knownPath           string
	hasQueryPrefix      bool
	queryPrefix         string
	queryPrefixLower    string
	hasKnownMethod      bool
	knownMethod         string
	pathCond            *haproxyCondWrite
	methodCond          *haproxyCondWrite
	pathCondExhausted   bool
	methodCondExhausted bool
	anyHdrCondExhausted bool
	anyVarCondExhausted bool

	// Shared append-only per-field history store; snapshotting copies only the
	// store pointer and monotonic positions in O(1) with zero heap allocations.
	store                  *haproxyFieldHistoryStore
	sectionWrites          *int
	histPos                int
	hdrClearPos            int
	varClearPos            int
	mutExhausted           bool
	txnVarsInitiallyAbsent bool
}

func newHAProxyMutationEpochs(sectionWrites *int) haproxyMutationEpochs {
	return haproxyMutationEpochs{sectionWrites: sectionWrites}
}

func (e *haproxyMutationEpochs) ensureStore() *haproxyFieldHistoryStore {
	if e.store == nil {
		e.store = &haproxyFieldHistoryStore{sectionWrites: e.sectionWrites}
	}
	return e.store
}

func (e haproxyMutationEpochs) fork() haproxyMutationEpochs {
	if e.store == nil {
		return e
	}
	child := &haproxyFieldHistoryStore{
		parent:        e.store,
		parentPos:     e.histPos,
		nextPos:       e.histPos,
		writes:        e.store.writes,
		sectionWrites: e.sectionWrites,
	}
	e.store = child
	return e
}

func lookupHAProxyFieldHistory(store *haproxyFieldHistoryStore, isVar bool, name string, pos int) (haproxyFieldHistoryEntry, bool) {
	for s := store; s != nil; s = s.parent {
		if pos <= 0 {
			return haproxyFieldHistoryEntry{}, false
		}
		var m map[string][]haproxyFieldHistoryEntry
		if isVar {
			m = s.varByField
		} else {
			m = s.hdrByField
		}
		if m != nil {
			if list := m[name]; len(list) > 0 {
				last := list[len(list)-1]
				if last.pos <= pos {
					return last, true
				}
				idx := sort.Search(len(list), func(i int) bool {
					return list[i].pos > pos
				})
				if idx > 0 {
					return list[idx-1], true
				}
			}
		}
		if s.parent != nil && pos > s.parentPos {
			pos = s.parentPos
		}
	}
	return haproxyFieldHistoryEntry{}, false
}

func (e haproxyMutationEpochs) hdrEpoch(name string) int {
	if e.store == nil || name == "" {
		return 0
	}
	if ent, ok := lookupHAProxyFieldHistory(e.store, false, name, e.histPos); ok {
		return ent.epoch
	}
	return 0
}

func (e haproxyMutationEpochs) varEpoch(name string) int {
	if e.store == nil || name == "" {
		return 0
	}
	if ent, ok := lookupHAProxyFieldHistory(e.store, true, name, e.histPos); ok {
		return ent.epoch
	}
	return 0
}

func (e haproxyMutationEpochs) knownHdr(name string) (haproxyKnownVal, bool) {
	if e.store == nil || name == "" {
		return haproxyKnownVal{}, false
	}
	ent, ok := lookupHAProxyFieldHistory(e.store, false, name, e.histPos)
	if !ok || ent.pos <= e.hdrClearPos || !ent.hasKnown {
		return haproxyKnownVal{}, false
	}
	return ent.known, true
}

func (e haproxyMutationEpochs) knownVar(name string) (haproxyKnownVal, bool) {
	if e.store == nil || name == "" {
		return haproxyKnownVal{}, false
	}
	ent, ok := lookupHAProxyFieldHistory(e.store, true, name, e.histPos)
	if !ok || ent.pos <= e.varClearPos || !ent.hasKnown {
		return haproxyKnownVal{}, false
	}
	return ent.known, true
}

func (e haproxyMutationEpochs) hdrCond(name string) *haproxyCondWrite {
	if e.store == nil || name == "" {
		return nil
	}
	ent, ok := lookupHAProxyFieldHistory(e.store, false, name, e.histPos)
	if !ok || ent.pos <= e.hdrClearPos {
		return nil
	}
	return ent.cond
}

func (e haproxyMutationEpochs) varCond(name string) *haproxyCondWrite {
	if e.store == nil || name == "" {
		return nil
	}
	ent, ok := lookupHAProxyFieldHistory(e.store, true, name, e.histPos)
	if !ok || ent.pos <= e.varClearPos {
		return nil
	}
	return ent.cond
}

func (e haproxyMutationEpochs) hdrCondExhausted(name string) bool {
	if e.store == nil || name == "" {
		return false
	}
	ent, ok := lookupHAProxyFieldHistory(e.store, false, name, e.histPos)
	if !ok {
		return false
	}
	return ent.condExhausted
}

func (e haproxyMutationEpochs) varCondExhausted(name string) bool {
	if e.store == nil || name == "" {
		return false
	}
	ent, ok := lookupHAProxyFieldHistory(e.store, true, name, e.histPos)
	if !ok {
		return false
	}
	return ent.condExhausted
}

func (e haproxyMutationEpochs) fieldCondExhausted(ff haproxyFetchField) bool {
	if e.mutExhausted {
		return true
	}
	if ff.dom&haproxyDomPath != 0 && e.pathCondExhausted {
		return true
	}
	if ff.dom&haproxyDomMethod != 0 && e.methodCondExhausted {
		return true
	}
	if ff.dom&haproxyDomHdr != 0 {
		if ff.hdrName != "" {
			if e.hdrCondExhausted(ff.hdrName) {
				return true
			}
		} else if e.anyHdrCondExhausted {
			return true
		}
	}
	if ff.dom&haproxyDomVar != 0 {
		if ff.varName != "" {
			if e.varCondExhausted(ff.varName) {
				return true
			}
		} else if e.anyVarCondExhausted {
			return true
		}
	}
	return false
}

func (e haproxyMutationEpochs) isUninitTxnVar(varName string) bool {
	return e.txnVarsInitiallyAbsent &&
		isHAProxyTxnLocalVar(varName) &&
		e.global == 0 &&
		e.varAll == 0 &&
		e.varEpoch(varName) == 0 &&
		e.varCond(varName) == nil &&
		!e.varCondExhausted(varName)
}

func (e haproxyMutationEpochs) fieldIsPureSymbolic(ff haproxyFetchField) bool {
	if e.mutExhausted || e.fieldCondExhausted(ff) {
		return false
	}
	if ff.dom&haproxyDomPath != 0 && (e.hasKnownPath || e.pathCond != nil) {
		return false
	}
	if ff.dom&haproxyDomQuery != 0 && e.hasQueryPrefix {
		return false
	}
	if ff.dom&haproxyDomMethod != 0 && (e.hasKnownMethod || e.methodCond != nil) {
		return false
	}
	if ff.dom&haproxyDomHdr != 0 {
		if ff.hdrName != "" {
			if e.hdrCond(ff.hdrName) != nil {
				return false
			}
			if _, ok := e.knownHdr(ff.hdrName); ok {
				return false
			}
		} else if e.store != nil {
			return false
		}
	}
	if ff.dom&haproxyDomVar != 0 {
		if ff.varName != "" {
			if e.varCond(ff.varName) != nil {
				return false
			}
			if _, ok := e.knownVar(ff.varName); ok {
				return false
			}
			if e.isUninitTxnVar(ff.varName) {
				return false
			}
		} else if e.store != nil {
			return false
		}
	}
	return true
}

func (e *haproxyMutationEpochs) appendField(isVar bool, name string, ent haproxyFieldHistoryEntry) {
	if e.mutExhausted {
		return
	}
	s := e.ensureStore()
	if s.writes >= haproxyMaxMutationEntries {
		e.mutExhausted = true
		return
	}
	if s.sectionWrites != nil && *s.sectionWrites >= haproxyMaxSectionMutationEntries {
		e.mutExhausted = true
		return
	}
	s.nextPos++
	s.writes++
	if s.sectionWrites != nil {
		*s.sectionWrites++
	}
	ent.pos = s.nextPos
	if isVar {
		if s.varByField == nil {
			s.varByField = make(map[string][]haproxyFieldHistoryEntry)
		}
		s.varByField[name] = append(s.varByField[name], ent)
	} else {
		if s.hdrByField == nil {
			s.hdrByField = make(map[string][]haproxyFieldHistoryEntry)
		}
		s.hdrByField[name] = append(s.hdrByField[name], ent)
	}
	e.histPos = ent.pos
}

func (e *haproxyMutationEpochs) clearAllFields(clearHdr, clearVar bool) {
	if e.store == nil {
		return
	}
	e.store.nextPos++
	e.histPos = e.store.nextPos
	if clearHdr {
		e.hdrClearPos = e.histPos
	}
	if clearVar {
		e.varClearPos = e.histPos
	}
}

func (e *haproxyMutationEpochs) applyOpaque(act haproxyMutationAction) {
	if act.dom&haproxyDomGlobal != 0 {
		e.global++
		e.hasKnownPath = false
		e.knownPath = ""
		e.hasQueryPrefix = false
		e.queryPrefix = ""
		e.queryPrefixLower = ""
		e.hasKnownMethod = false
		e.knownMethod = ""
		e.pathCond = nil
		e.methodCond = nil
		e.clearAllFields(true, true)
	}
	if act.dom&haproxyDomPath != 0 {
		e.path++
		e.hasKnownPath = false
		e.knownPath = ""
		e.pathCond = nil
	}
	if act.dom&haproxyDomQuery != 0 {
		e.query++
		e.hasQueryPrefix = false
		e.queryPrefix = ""
		e.queryPrefixLower = ""
	}
	if act.dom&haproxyDomMethod != 0 {
		e.method++
		e.hasKnownMethod = false
		e.knownMethod = ""
		e.methodCond = nil
	}
	if act.dom&haproxyDomHdr != 0 {
		e.hdrAny++
		if act.hdrName != "" {
			nextEp := e.hdrEpoch(act.hdrName) + 1
			prevExh := e.hdrCondExhausted(act.hdrName)
			e.appendField(false, act.hdrName, haproxyFieldHistoryEntry{
				epoch:         nextEp,
				condExhausted: prevExh,
			})
		} else {
			e.hdrAll++
			e.clearAllFields(true, false)
		}
	}
	if act.dom&haproxyDomVar != 0 {
		e.varAny++
		if act.varName != "" {
			nextEp := e.varEpoch(act.varName) + 1
			prevExh := e.varCondExhausted(act.varName)
			e.appendField(true, act.varName, haproxyFieldHistoryEntry{
				epoch:         nextEp,
				condExhausted: prevExh,
			})
		} else {
			e.varAll++
			e.clearAllFields(false, true)
		}
	}
	if act.dom&haproxyDomSrc != 0 {
		e.src++
	}
	if act.dom&haproxyDomDst != 0 {
		e.dst++
	}
}

func resolveHAProxyKnownSampleLiteral(rawKey string, ep haproxyMutationEpochs) (val string, st haproxySampleType, ok bool) {
	ff := haproxyParseFetchField(rawKey)
	if ff.hasConv || ff.hdrHasOcc {
		return "", haproxySampleUnknown, false
	}
	switch ff.fetchName {
	case "hdr", "req.hdr":
		if ff.hdrName == "" || ep.hdrCond(ff.hdrName) != nil || ep.hdrCondExhausted(ff.hdrName) {
			return "", haproxySampleUnknown, false
		}
		if kh, hasKH := ep.knownHdr(ff.hdrName); hasKH && !kh.deleted && (kh.hasVal || (kh.hdr != nil && kh.hdr.hasLastLine)) {
			return haproxyLastHeaderCommaItem(kh.lastLine()), haproxySampleStr, true
		}
	case "fhdr", "req.fhdr":
		if ff.hdrName == "" || ep.hdrCond(ff.hdrName) != nil || ep.hdrCondExhausted(ff.hdrName) {
			return "", haproxySampleUnknown, false
		}
		if kh, hasKH := ep.knownHdr(ff.hdrName); hasKH && !kh.deleted && (kh.hasVal || (kh.hdr != nil && kh.hdr.hasLastLine)) {
			return strings.Trim(kh.lastLine(), " \t"), haproxySampleStr, true
		}
	case "var":
		if ff.varName == "" || ep.varCond(ff.varName) != nil || ep.varCondExhausted(ff.varName) {
			return "", haproxySampleUnknown, false
		}
		if kv, hasKV := ep.knownVar(ff.varName); hasKV && kv.hasVal {
			return kv.val, kv.sampleType, true
		}
	}
	return "", haproxySampleUnknown, false
}

func resolveHAProxyKnownVarSampleType(rawKey string, ep haproxyMutationEpochs) haproxySampleType {
	ff := haproxyParseFetchField(rawKey)
	if ff.hasConv || ff.fetchName != "var" || ff.varName == "" || ep.varCond(ff.varName) != nil || ep.varCondExhausted(ff.varName) {
		return haproxySampleUnknown
	}
	if kv, hasKV := ep.knownVar(ff.varName); hasKV && !kv.deleted {
		return kv.sampleType
	}
	return haproxySampleUnknown
}

func (e *haproxyMutationEpochs) applyUncond(act haproxyMutationAction) {
	if act.dom&haproxyDomGlobal != 0 {
		e.applyOpaque(act)
		return
	}
	if act.dom&haproxyDomPath != 0 {
		e.path++
		e.pathCond = nil
		if act.setsPath {
			e.pathCondExhausted = false
		}
		if act.setsPath && act.isLiteral {
			e.hasKnownPath = true
			e.knownPath = act.literalVal
		} else {
			e.hasKnownPath = false
			e.knownPath = ""
		}
	}
	if act.dom&haproxyDomQuery != 0 {
		e.query++
		if act.hasQueryPrefix {
			e.hasQueryPrefix = true
			e.queryPrefix = act.queryPrefix
			e.queryPrefixLower = strings.ToLower(act.queryPrefix)
		} else {
			e.hasQueryPrefix = false
			e.queryPrefix = ""
			e.queryPrefixLower = ""
		}
	}
	if act.dom&haproxyDomMethod != 0 {
		e.method++
		e.methodCond = nil
		if act.setsMethod {
			e.methodCondExhausted = false
		}
		if act.setsMethod && act.isLiteral {
			e.hasKnownMethod = true
			e.knownMethod = act.literalVal
		} else {
			e.hasKnownMethod = false
			e.knownMethod = ""
		}
	}
	if act.dom&haproxyDomHdr != 0 {
		e.hdrAny++
		if act.hdrName != "" {
			nextEp := e.hdrEpoch(act.hdrName) + 1
			prevKH, hasPrevKH := e.knownHdr(act.hdrName)
			prevExh := e.hdrCondExhausted(act.hdrName)
			ent := haproxyFieldHistoryEntry{epoch: nextEp}
			switch {
			case act.delsHdr:
				ent.hasKnown = true
				ent.known = haproxyKnownVal{deleted: true}
			case act.setsHdr && act.isLiteral:
				ent.hasKnown = true
				ent.known = haproxyKnownVal{hasVal: true, val: act.literalVal}
			case act.setsHdr:
				// Unconditional dynamic overwrite resets prior conditional exhaustion while
				// still guaranteeing at least one header line exists.
				ent.hasKnown = true
				ent.known = haproxyKnownVal{dynSingleLine: true}
			case act.addsHdr:
				if prevCW := e.hdrCond(act.hdrName); prevCW != nil {
					prevExhHdr := e.hdrCondExhausted(act.hdrName)
					if !prevExhHdr && prevCW.depth < haproxyMaxCondWriteDepth {
						prevCopy := *e
						ent.cond = &haproxyCondWrite{
							depth:      prevCW.depth + 1,
							prev:       prevCW,
							prevEpochs: prevCopy,
							added:      true,
							uncondAdd:  true,
							isLiteral:  act.isLiteral,
							literalVal: act.literalVal,
							epoch:      nextEp,
						}
					} else {
						e.anyHdrCondExhausted = true
						ent.condExhausted = true
					}
				} else {
					ent.hasKnown = true
					ent.known = applyHAProxyAddHeader(prevKH, hasPrevKH, act.isLiteral, act.literalVal)
					ent.condExhausted = prevExh
				}
			default:
				ent.condExhausted = prevExh
			}
			e.appendField(false, act.hdrName, ent)
		} else {
			e.hdrAll++
			e.clearAllFields(true, false)
		}
	}
	if act.dom&haproxyDomVar != 0 {
		e.varAny++
		if act.varName != "" {
			if act.setsVar && act.sampleSrcKey != "" {
				if classifyHAProxyTrackKeyAvail(act.sampleSrcKey, *e) == haproxyKeyAlwaysAbsent {
					// HAProxy's action_store skips var_set completely when sample_process fails.
					goto doneVar
				}
				if !act.isLiteral {
					if lit, srcType, okLit := resolveHAProxyKnownSampleLiteral(act.sampleSrcKey, *e); okLit {
						act.isLiteral = true
						act.literalVal = lit
						act.sampleSrcKey = ""
						act.sampleAlwaysAvail = true
						if srcType != haproxySampleUnknown {
							act.sampleType = srcType
						}
						if srcType.isNonInt() {
							act.varCondFlags &^= haproxyVarCondIntCmp
						}
					} else if srcType := resolveHAProxyKnownVarSampleType(act.sampleSrcKey, *e); srcType != haproxySampleUnknown {
						act.sampleType = srcType
						if srcType.isNonInt() {
							act.varCondFlags &^= haproxyVarCondIntCmp
						}
					}
				}
			}
			sampleAlwaysAvail := act.sampleAlwaysAvail || (act.sampleSrcKey != "" && classifyHAProxyTrackKeyAvail(act.sampleSrcKey, *e) == haproxyKeyAlwaysPresent)
			nextEp := e.varEpoch(act.varName) + 1
			prevKV, hasPrevKV := e.knownVar(act.varName)
			prevCond := e.varCond(act.varName)
			prevExh := e.varCondExhausted(act.varName)
			ent := haproxyFieldHistoryEntry{epoch: nextEp}
			switch {
			case act.delsVar:
				ent.hasKnown = true
				ent.known = haproxyKnownVal{deleted: true}
			case act.setsVar && act.varCondFlags == 0 && sampleAlwaysAvail:
				st := act.sampleType
				if act.isLiteral {
					if st == haproxySampleUnknown {
						st = haproxySampleStr
					}
					ent.hasKnown = true
					ent.known = haproxyKnownVal{hasVal: true, val: act.literalVal, sampleType: st}
				} else {
					ent.hasKnown = true
					ent.known = haproxyKnownVal{dynPresent: true, sampleType: st}
				}
			case act.setsVar:
				flags := act.varCondFlags
				knownNotExists := prevCond == nil && !prevExh && ((hasPrevKV && prevKV.deleted && !prevKV.existsUnset) || e.isUninitTxnVar(act.varName))
				knownExists := prevCond == nil && !prevExh && hasPrevKV && (prevKV.hasVal || prevKV.dynPresent || prevKV.existsUnset)
				knownUnset := prevCond == nil && !prevExh && ((hasPrevKV && prevKV.deleted) || e.isUninitTxnVar(act.varName))
				knownSet := prevCond == nil && !prevExh && hasPrevKV && (prevKV.hasVal || prevKV.dynPresent)
				if prevCond == nil && !prevExh && flags&haproxyVarCondIntCmp != 0 && (knownUnset || (hasPrevKV && prevKV.sampleType.isNonInt())) {
					// HAProxy 3.2.0 src/vars.c:479 skips ifgt/iflt when previous_type != SMP_T_SINT.
					flags &^= haproxyVarCondIntCmp
				}
				sampleBlocked := (flags&haproxyVarCondIfEmpty != 0 && ((act.isLiteral && act.literalVal != "") || act.sampleType.isNonEmptyScalar())) ||
					(flags&haproxyVarCondIfNotEmpty != 0 && act.isLiteral && act.literalVal == "")
				sampleDynamic := !act.isLiteral && !act.sampleType.isNonEmptyScalar() && (flags&(haproxyVarCondIfEmpty|haproxyVarCondIfNotEmpty) != 0)
				if prevCond == nil && !prevExh {
					if (flags&haproxyVarCondIfExists != 0 && knownNotExists) || (flags&haproxyVarCondIfNotExists != 0 && knownExists) {
						goto doneVar
					}
					blocked := sampleBlocked || (flags&haproxyVarCondIfSet != 0 && knownUnset) || (flags&haproxyVarCondIfNotSet != 0 && knownSet)
					if blocked {
						if knownExists || flags&haproxyVarCondIfExists != 0 {
							goto doneVar
						}
						if knownNotExists && sampleAlwaysAvail {
							// HAProxy creates the SMP_T_ANY variable container before testing ifset/ifnotset/ifempty/ifnotempty.
							ent.hasKnown = true
							ent.known = haproxyKnownVal{deleted: true, existsUnset: true}
							e.appendField(true, act.varName, ent)
							goto doneVar
						}
					}
					guaranteed := sampleAlwaysAvail && flags&(haproxyVarCondUnknown|haproxyVarCondIntCmp) == 0 && !sampleDynamic && !sampleBlocked &&
						(flags&haproxyVarCondIfExists == 0 || knownExists) &&
						(flags&haproxyVarCondIfNotExists == 0 || knownNotExists) &&
						(flags&haproxyVarCondIfSet == 0 || knownSet) &&
						(flags&haproxyVarCondIfNotSet == 0 || knownUnset)
					if guaranteed {
						st := act.sampleType
						if act.isLiteral {
							if st == haproxySampleUnknown {
								st = haproxySampleStr
							}
							ent.hasKnown = true
							ent.known = haproxyKnownVal{hasVal: true, val: act.literalVal, sampleType: st}
						} else {
							ent.hasKnown = true
							ent.known = haproxyKnownVal{dynPresent: true, sampleType: st}
						}
						e.appendField(true, act.varName, ent)
						goto doneVar
					}
				}
				if !prevExh && (prevCond == nil || prevCond.depth < haproxyMaxCondWriteDepth) {
					prevCopy := *e
					depth := 1
					if prevCond != nil {
						depth = prevCond.depth + 1
					}
					ent.cond = &haproxyCondWrite{
						depth:             depth,
						prev:              prevCond,
						prevEpochs:        prevCopy,
						uncondAdd:         true,
						sampleAlwaysAvail: sampleAlwaysAvail,
						varCondFlags:      flags,
						sampleType:        act.sampleType,
						varName:           act.varName,
						sampleSrcKey:      act.sampleSrcKey,
						isLiteral:         act.isLiteral,
						literalVal:        act.literalVal,
						epoch:             nextEp,
					}
				} else {
					e.anyVarCondExhausted = true
					ent.condExhausted = true
				}
			default:
				ent.condExhausted = prevExh
			}
			e.appendField(true, act.varName, ent)
		} else {
			e.varAll++
			e.clearAllFields(false, true)
		}
	doneVar:
	}
	if act.dom&haproxyDomSrc != 0 {
		e.src++
	}
	if act.dom&haproxyDomDst != 0 {
		e.dst++
	}
}

func (e *haproxyMutationEpochs) applyCond(
	act haproxyMutationAction,
	cwID int,
	prevBinds haproxySlotBindSnap,
	ctx *haproxyEvalContext,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
	zeroCanonFetch func(haproxyRateFetch) bool,
	polarity string,
	condTokens []string,
) {
	prev := *e
	if act.dom&haproxyDomPath != 0 && act.setsPath && (act.dom & ^(haproxyDomPath|haproxyDomQuery)) == 0 {
		if act.dom == haproxyDomPath && act.isLiteral &&
			prev.hasKnownPath && prev.pathCond == nil && !prev.pathCondExhausted &&
			prev.knownPath == act.literalVal {
			return
		}
		if act.dom&haproxyDomQuery != 0 {
			e.query++
			e.hasQueryPrefix = false
			e.queryPrefix = ""
			e.queryPrefixLower = ""
		}
		e.path++
		e.hasKnownPath = false
		e.knownPath = ""
		if !prev.pathCondExhausted && (prev.pathCond == nil || prev.pathCond.depth < haproxyMaxCondWriteDepth) {
			depth := 1
			if prev.pathCond != nil {
				depth = prev.pathCond.depth + 1
			}
			e.pathCond = &haproxyCondWrite{
				id:             cwID,
				depth:          depth,
				prev:           prev.pathCond,
				prevEpochs:     prev,
				prevBinds:      prevBinds,
				ctx:            ctx,
				fetchState:     fetchState,
				zeroCanonFetch: zeroCanonFetch,
				polarity:       polarity,
				condTokens:     condTokens,
				isLiteral:      act.isLiteral,
				literalVal:     act.literalVal,
				epoch:          e.path,
			}
		} else {
			e.pathCond = nil
			e.pathCondExhausted = true
		}
		return
	}
	if act.dom == haproxyDomMethod && act.setsMethod {
		if act.isLiteral &&
			prev.hasKnownMethod && prev.methodCond == nil && !prev.methodCondExhausted &&
			prev.knownMethod == act.literalVal {
			return
		}
		e.method++
		e.hasKnownMethod = false
		e.knownMethod = ""
		if !prev.methodCondExhausted && (prev.methodCond == nil || prev.methodCond.depth < haproxyMaxCondWriteDepth) {
			depth := 1
			if prev.methodCond != nil {
				depth = prev.methodCond.depth + 1
			}
			e.methodCond = &haproxyCondWrite{
				id:             cwID,
				depth:          depth,
				prev:           prev.methodCond,
				prevEpochs:     prev,
				prevBinds:      prevBinds,
				ctx:            ctx,
				fetchState:     fetchState,
				zeroCanonFetch: zeroCanonFetch,
				polarity:       polarity,
				condTokens:     condTokens,
				isLiteral:      act.isLiteral,
				literalVal:     act.literalVal,
				epoch:          e.method,
			}
		} else {
			e.methodCond = nil
			e.methodCondExhausted = true
		}
		return
	}
	if act.dom == haproxyDomHdr && act.hdrName != "" && (act.setsHdr || act.delsHdr || act.addsHdr) {
		if prev.hdrCond(act.hdrName) == nil && !prev.hdrCondExhausted(act.hdrName) {
			if kh, ok := prev.knownHdr(act.hdrName); ok {
				if act.setsHdr && act.isLiteral && kh.hasExactLines() && len(kh.exactLines()) == 1 && kh.exactLines()[0] == act.literalVal {
					return
				}
				if act.delsHdr && kh.deleted {
					return
				}
			}
		}
		e.hdrAny++
		nextEp := prev.hdrEpoch(act.hdrName) + 1
		prevCW := prev.hdrCond(act.hdrName)
		prevExh := prev.hdrCondExhausted(act.hdrName)
		if !prevExh && (prevCW == nil || prevCW.depth < haproxyMaxCondWriteDepth) {
			depth := 1
			if prevCW != nil {
				depth = prevCW.depth + 1
			}
			e.appendField(false, act.hdrName, haproxyFieldHistoryEntry{
				epoch: nextEp,
				cond: &haproxyCondWrite{
					id:             cwID,
					depth:          depth,
					prev:           prevCW,
					prevEpochs:     prev,
					prevBinds:      prevBinds,
					ctx:            ctx,
					fetchState:     fetchState,
					zeroCanonFetch: zeroCanonFetch,
					polarity:       polarity,
					condTokens:     condTokens,
					isLiteral:      (act.setsHdr || act.addsHdr) && act.isLiteral,
					deleted:        act.delsHdr,
					added:          act.addsHdr,
					literalVal:     act.literalVal,
					epoch:          nextEp,
				},
			})
		} else {
			e.anyHdrCondExhausted = true
			e.appendField(false, act.hdrName, haproxyFieldHistoryEntry{
				epoch:         nextEp,
				condExhausted: true,
			})
		}
		return
	}
	if act.dom == haproxyDomVar && act.varName != "" && (act.setsVar || act.delsVar) {
		if act.setsVar && act.sampleSrcKey != "" {
			if classifyHAProxyTrackKeyAvail(act.sampleSrcKey, prev) == haproxyKeyAlwaysAbsent {
				return
			}
			if !act.isLiteral {
				if lit, srcType, okLit := resolveHAProxyKnownSampleLiteral(act.sampleSrcKey, prev); okLit {
					act.isLiteral = true
					act.literalVal = lit
					act.sampleSrcKey = ""
					act.sampleAlwaysAvail = true
					if srcType != haproxySampleUnknown {
						act.sampleType = srcType
					}
					if srcType.isNonInt() {
						act.varCondFlags &^= haproxyVarCondIntCmp
					}
				} else if srcType := resolveHAProxyKnownVarSampleType(act.sampleSrcKey, prev); srcType != haproxySampleUnknown {
					act.sampleType = srcType
					if srcType.isNonInt() {
						act.varCondFlags &^= haproxyVarCondIntCmp
					}
				}
			}
		}
		sampleAlwaysAvail := act.sampleAlwaysAvail || (act.sampleSrcKey != "" && classifyHAProxyTrackKeyAvail(act.sampleSrcKey, prev) == haproxyKeyAlwaysPresent)
		if prev.varCond(act.varName) == nil && !prev.varCondExhausted(act.varName) {
			prevKV, hasPrevKV := prev.knownVar(act.varName)
			knownNotExists := (hasPrevKV && prevKV.deleted && !prevKV.existsUnset) || prev.isUninitTxnVar(act.varName)
			knownExists := hasPrevKV && (prevKV.hasVal || prevKV.dynPresent || prevKV.existsUnset)
			knownUnset := (hasPrevKV && prevKV.deleted) || prev.isUninitTxnVar(act.varName)
			knownSet := hasPrevKV && (prevKV.hasVal || prevKV.dynPresent)
			if act.setsVar && act.varCondFlags != 0 {
				flags := act.varCondFlags
				if (flags&haproxyVarCondIfExists != 0 && knownNotExists) || (flags&haproxyVarCondIfNotExists != 0 && knownExists) {
					return
				}
				sampleBlocked := (flags&haproxyVarCondIfEmpty != 0 && ((act.isLiteral && act.literalVal != "") || act.sampleType.isNonEmptyScalar())) ||
					(flags&haproxyVarCondIfNotEmpty != 0 && act.isLiteral && act.literalVal == "")
				if knownExists && (sampleBlocked || (flags&haproxyVarCondIfSet != 0 && knownUnset) || (flags&haproxyVarCondIfNotSet != 0 && knownSet)) {
					return
				}
			}
			if act.setsVar && act.isLiteral && prevKV.hasVal && knownSet && prevKV.val == act.literalVal && act.sampleType != haproxySampleUnknown && prevKV.sampleType == act.sampleType {
				return
			}
			if act.delsVar && knownNotExists {
				return
			}
		}
		e.varAny++
		nextEp := prev.varEpoch(act.varName) + 1
		prevCW := prev.varCond(act.varName)
		prevExh := prev.varCondExhausted(act.varName)
		if !prevExh && (prevCW == nil || prevCW.depth < haproxyMaxCondWriteDepth) {
			depth := 1
			if prevCW != nil {
				depth = prevCW.depth + 1
			}
			e.appendField(true, act.varName, haproxyFieldHistoryEntry{
				epoch: nextEp,
				cond: &haproxyCondWrite{
					id:                cwID,
					depth:             depth,
					prev:              prevCW,
					prevEpochs:        prev,
					prevBinds:         prevBinds,
					ctx:               ctx,
					fetchState:        fetchState,
					zeroCanonFetch:    zeroCanonFetch,
					polarity:          polarity,
					condTokens:        condTokens,
					isLiteral:         act.setsVar && act.isLiteral,
					deleted:           act.delsVar,
					sampleAlwaysAvail: sampleAlwaysAvail,
					varCondFlags:      act.varCondFlags,
					sampleType:        act.sampleType,
					varName:           act.varName,
					sampleSrcKey:      act.sampleSrcKey,
					literalVal:        act.literalVal,
					epoch:             nextEp,
				},
			})
		} else {
			e.anyVarCondExhausted = true
			e.appendField(true, act.varName, haproxyFieldHistoryEntry{
				epoch:         nextEp,
				condExhausted: true,
			})
		}
		return
	}
	e.applyOpaque(act)
}

func parseHAProxyIntLiteralExpr(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 6 || !strings.EqualFold(s[:4], "int(") || s[len(s)-1] != ')' {
		return "", false
	}
	inner := strings.TrimSpace(s[4 : len(s)-1])
	n, err := strconv.ParseInt(inner, 10, 64)
	if err != nil {
		return "", false
	}
	return strconv.FormatInt(n, 10), true
}

func parseHAProxyStrLiteralExpr(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 5 {
		return "", false
	}
	if !strings.EqualFold(s[:4], "str(") || s[len(s)-1] != ')' {
		return "", false
	}
	depth := 1
	for i := 4; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 && i != len(s)-1 {
				return "", false
			}
		}
	}
	if depth != 0 {
		return "", false
	}
	return s[4 : len(s)-1], true
}

func parseHAProxyActionParenArg(lowerAction string) string {
	open := strings.IndexByte(lowerAction, '(')
	if open < 0 || !strings.HasSuffix(lowerAction, ")") {
		return ""
	}
	return strings.TrimSpace(lowerAction[open+1 : len(lowerAction)-1])
}

func parseHAProxyVarActionArg(lowerAction string) (varName string, condFlags haproxyVarCondFlags) {
	inner := parseHAProxyActionParenArg(lowerAction)
	name, modsStr, hasComma := strings.Cut(inner, ",")
	if !hasComma {
		return inner, 0
	}
	for _, rawMod := range strings.Split(modsStr, ",") {
		switch strings.TrimSpace(rawMod) {
		case "":
		case "ifexists":
			condFlags |= haproxyVarCondIfExists
		case "ifnotexists":
			condFlags |= haproxyVarCondIfNotExists
		case "ifset":
			condFlags |= haproxyVarCondIfSet
		case "ifnotset":
			condFlags |= haproxyVarCondIfNotSet
		case "ifempty":
			condFlags |= haproxyVarCondIfEmpty
		case "ifnotempty":
			condFlags |= haproxyVarCondIfNotEmpty
		case "ifgt", "iflt":
			condFlags |= haproxyVarCondIntCmp
		default:
			condFlags |= haproxyVarCondUnknown
		}
	}
	return strings.TrimSpace(name), condFlags
}

func haproxyActionMutationInfo(lowerAction string, rest []haproxyTok) (haproxyMutationAction, bool) {
	skipArgs := func(n int) []haproxyTok {
		if len(rest) <= n {
			return nil
		}
		return rest[n:]
	}
	isLitFmt := func(s string) bool {
		return !strings.Contains(s, "%")
	}
	switch lowerAction {
	case "set-path", "set-path-fmt":
		act := haproxyMutationAction{dom: haproxyDomPath, condRest: skipArgs(1), setsPath: true}
		switch {
		case len(rest) < 1, !isLitFmt(rest[0].text):
			act.dom |= haproxyDomQuery
		default:
			if qIdx := strings.IndexByte(rest[0].text, '?'); qIdx >= 0 {
				act.dom |= haproxyDomQuery
				act.hasQueryPrefix = true
				act.queryPrefix = rest[0].text[qIdx+1:]
				act.literalVal = rest[0].text[:qIdx]
			} else {
				act.literalVal = rest[0].text
			}
			act.isLiteral = true
		}
		return act, true
	case "set-pathq":
		act := haproxyMutationAction{dom: haproxyDomPath | haproxyDomQuery, condRest: skipArgs(1), setsPath: true}
		if len(rest) >= 1 && isLitFmt(rest[0].text) {
			act.isLiteral = true
			act.literalVal = strings.SplitN(rest[0].text, "?", 2)[0]
		}
		return act, true
	case "set-uri", "set-uri-fmt":
		act := haproxyMutationAction{dom: haproxyDomPath | haproxyDomQuery, condRest: skipArgs(1)}
		if len(rest) >= 1 && isLitFmt(rest[0].text) && strings.HasPrefix(rest[0].text, "/") {
			act.setsPath = true
			act.isLiteral = true
			act.literalVal = strings.SplitN(rest[0].text, "?", 2)[0]
		}
		return act, true
	case "set-query", "set-query-fmt":
		return haproxyMutationAction{dom: haproxyDomQuery, condRest: skipArgs(1)}, true
	case "replace-path":
		dom := haproxyDomPath
		if len(rest) < 2 || strings.ContainsAny(rest[1].text, "?%\\") {
			dom |= haproxyDomQuery
		}
		return haproxyMutationAction{dom: dom, condRest: skipArgs(2)}, true
	case "replace-pathq", "replace-uri":
		return haproxyMutationAction{dom: haproxyDomPath | haproxyDomQuery, condRest: skipArgs(2)}, true
	case "normalize-uri":
		n := 1
		if len(rest) >= 2 && strings.EqualFold(strings.TrimSpace(rest[1].text), "full") {
			n = 2
		}
		return haproxyMutationAction{dom: haproxyDomPath | haproxyDomQuery, condRest: skipArgs(n)}, true
	case "set-method":
		act := haproxyMutationAction{dom: haproxyDomMethod, condRest: skipArgs(1), setsMethod: true}
		if len(rest) >= 1 && isLitFmt(rest[0].text) {
			act.isLiteral = true
			act.literalVal = rest[0].text
		}
		return act, true
	case "set-header":
		act := haproxyMutationAction{dom: haproxyDomHdr, condRest: skipArgs(2), setsHdr: true}
		if len(rest) >= 1 {
			act.hdrName = strings.ToLower(strings.TrimSpace(rest[0].text))
		}
		if len(rest) >= 2 && isLitFmt(rest[1].text) {
			act.isLiteral = true
			act.literalVal = rest[1].text
		}
		return act, true
	case "add-header":
		act := haproxyMutationAction{dom: haproxyDomHdr, condRest: skipArgs(2), addsHdr: true}
		if len(rest) >= 1 {
			act.hdrName = strings.ToLower(strings.TrimSpace(rest[0].text))
		}
		if len(rest) >= 2 && isLitFmt(rest[1].text) {
			act.isLiteral = true
			act.literalVal = rest[1].text
		}
		return act, true
	case "early-hint":
		act := haproxyMutationAction{dom: haproxyDomHdr, condRest: skipArgs(2)}
		if len(rest) >= 1 {
			act.hdrName = strings.ToLower(strings.TrimSpace(rest[0].text))
		}
		return act, true
	case "replace-header", "replace-value":
		act := haproxyMutationAction{dom: haproxyDomHdr, condRest: skipArgs(3)}
		if len(rest) >= 1 {
			act.hdrName = strings.ToLower(strings.TrimSpace(rest[0].text))
		}
		return act, true
	case "del-header":
		if len(rest) >= 3 && strings.TrimSpace(rest[0].text) == "-m" {
			act := haproxyMutationAction{dom: haproxyDomHdr, condRest: skipArgs(3)}
			if strings.EqualFold(strings.TrimSpace(rest[1].text), "str") {
				act.hdrName = strings.ToLower(strings.TrimSpace(rest[2].text))
				act.delsHdr = true
			}
			return act, true
		}
		act := haproxyMutationAction{dom: haproxyDomHdr, condRest: skipArgs(1), delsHdr: true}
		if len(rest) >= 1 {
			act.hdrName = strings.ToLower(strings.TrimSpace(rest[0].text))
		}
		return act, true
	case "set-src", "set-src-port":
		return haproxyMutationAction{dom: haproxyDomSrc, condRest: skipArgs(1)}, true
	case "set-dst", "set-dst-port":
		return haproxyMutationAction{dom: haproxyDomDst, condRest: skipArgs(1)}, true
	case "send-spoe-group":
		return haproxyMutationAction{dom: haproxyDomVar, condRest: skipArgs(2)}, true
	case "set-var", "set-var-fmt":
		return haproxyMutationAction{dom: haproxyDomVar, condRest: skipArgs(1)}, true
	case "unset-var":
		return haproxyMutationAction{dom: haproxyDomVar, condRest: rest}, true
	case "set-map":
		return haproxyMutationAction{dom: haproxyDomGlobal, condRest: skipArgs(2)}, true
	case "del-map":
		return haproxyMutationAction{dom: haproxyDomGlobal, condRest: skipArgs(1)}, true
	}
	switch {
	case strings.HasPrefix(lowerAction, "set-var("):
		varName, condFlags := parseHAProxyVarActionArg(lowerAction)
		act := haproxyMutationAction{dom: haproxyDomVar, condRest: skipArgs(1), varName: varName, varCondFlags: condFlags, setsVar: true}
		if len(rest) >= 1 {
			if lit, okLit := parseHAProxyStrLiteralExpr(rest[0].text); okLit {
				act.isLiteral = true
				act.literalVal = lit
				act.sampleType = haproxySampleStr
				act.sampleAlwaysAvail = true
				// HAProxy 3.2.0 ignores ifgt/iflt for non-integer (SMP_T_STR) samples.
				act.varCondFlags &^= haproxyVarCondIntCmp
			} else if intLit, okInt := parseHAProxyIntLiteralExpr(rest[0].text); okInt {
				act.isLiteral = true
				act.literalVal = intLit
				act.sampleType = haproxySampleInt
				act.sampleAlwaysAvail = true
			} else {
				ff := haproxyParseFetchField(rest[0].text)
				if !ff.hasConv {
					switch ff.fetchName {
					case "hdr", "req.hdr", "fhdr", "req.fhdr", "path", "pathq", "url", "base", "unique-id", "uuid", "str":
						act.sampleType = haproxySampleStr
						act.varCondFlags &^= haproxyVarCondIntCmp
					case "method":
						act.sampleType = haproxySampleNonIntScalar
						act.varCondFlags &^= haproxyVarCondIntCmp
					case "bool":
						act.sampleType = haproxySampleBool
						act.varCondFlags &^= haproxyVarCondIntCmp
					case "ipv4", "ipv6", "src", "fc_src", "bc_src", "dst":
						act.sampleType = haproxySampleIP
						act.varCondFlags &^= haproxyVarCondIntCmp
					case "int", "src_port", "dst_port", "hdr_cnt", "req.hdr_cnt", "fhdr_cnt", "req.fhdr_cnt", "cook_cnt", "req.cook_cnt", "date", "rand":
						act.sampleType = haproxySampleInt
					}
					if (ff.isHdrValue && ff.hdrName != "" && (ff.fetchName == "hdr" || ff.fetchName == "req.hdr" || ff.fetchName == "fhdr" || ff.fetchName == "req.fhdr")) || (ff.isVarValue && ff.varName != "") {
						act.sampleSrcKey = rest[0].text
					} else if classifyHAProxyTrackKeyAvail(rest[0].text, haproxyMutationEpochs{}) == haproxyKeyAlwaysPresent {
						act.sampleAlwaysAvail = true
					}
				}
			}
		}
		return act, true
	case strings.HasPrefix(lowerAction, "set-var-fmt("):
		varName, condFlags := parseHAProxyVarActionArg(lowerAction)
		// HAProxy 3.2.0 src/vars.c:842 always formats set-var-fmt as SMP_T_STR and always calls var_set.
		act := haproxyMutationAction{
			dom:               haproxyDomVar,
			condRest:          skipArgs(1),
			varName:           varName,
			varCondFlags:      condFlags &^ haproxyVarCondIntCmp,
			sampleType:        haproxySampleStr,
			sampleAlwaysAvail: true,
			setsVar:           true,
		}
		if len(rest) >= 1 && isLitFmt(rest[0].text) {
			act.isLiteral = true
			act.literalVal = rest[0].text
		}
		return act, true
	case strings.HasPrefix(lowerAction, "unset-var("):
		varName, _ := parseHAProxyVarActionArg(lowerAction)
		return haproxyMutationAction{dom: haproxyDomVar, condRest: rest, varName: varName, delsVar: true}, true
	case strings.HasPrefix(lowerAction, "do-resolve("):
		return haproxyMutationAction{dom: haproxyDomVar, condRest: skipArgs(1)}, true
	case strings.HasPrefix(lowerAction, "sc-set-gpt"), strings.HasPrefix(lowerAction, "sc-add-gpc"),
		strings.HasPrefix(lowerAction, "sc-set-gpc"):
		return haproxyMutationAction{dom: haproxyDomVar, condRest: skipArgs(1)}, true
	case strings.HasPrefix(lowerAction, "set-map("):
		return haproxyMutationAction{dom: haproxyDomGlobal, condRest: skipArgs(2)}, true
	case strings.HasPrefix(lowerAction, "del-map("):
		return haproxyMutationAction{dom: haproxyDomGlobal, condRest: skipArgs(1)}, true
	case strings.HasPrefix(lowerAction, "lua."):
		// Lua actions take arbitrary arguments and can mutate any request field.
		return haproxyMutationAction{dom: haproxyDomGlobal}, true
	default:
		return haproxyMutationAction{}, false
	}
}

type haproxyFetchField struct {
	dom        uint8
	fetchName  string
	hdrName    string
	hdrHasOcc  bool
	varName    string
	hasConv    bool
	isHdrValue bool
	isVarValue bool
}

func haproxyParseFetchField(rawTok string) haproxyFetchField {
	tok := strings.TrimSpace(rawTok)
	if tok == "" {
		return haproxyFetchField{dom: haproxyDomGlobal}
	}
	tok = strings.TrimLeft(tok, "{!")
	tok = strings.TrimRight(tok, "}")
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return haproxyFetchField{dom: haproxyDomGlobal}
	}

	i := 0
	for i < len(tok) && tok[i] != '(' && tok[i] != ',' {
		i++
	}
	fetch := strings.ToLower(strings.TrimSpace(tok[:i]))
	var argBody string
	hasConv := false
	if i < len(tok) && tok[i] == '(' {
		argStart := i + 1
		depth := 1
		i++
		for i < len(tok) && depth > 0 {
			if tok[i] == '\\' && i+1 < len(tok) {
				i += 2
				continue
			}
			switch tok[i] {
			case '(':
				depth++
			case ')':
				depth--
			}
			if depth > 0 {
				i++
			}
		}
		if depth == 0 {
			argBody = tok[argStart:i]
			i++
		} else {
			argBody = tok[argStart:]
		}
	}
	if i < len(tok) && tok[i] == ',' {
		hasConv = true
	}

	ff := haproxyFetchField{fetchName: fetch, hasConv: hasConv}
	switch {
	case fetch == "base" || fetch == "base32" || strings.HasPrefix(fetch, "base_"):
		ff.dom = haproxyDomPath | haproxyDomQuery | haproxyDomHdr
		ff.hdrName = "host"
	case fetch == "base32+src":
		ff.dom = haproxyDomPath | haproxyDomQuery | haproxyDomHdr | haproxyDomSrc
		ff.hdrName = "host"
	case fetch == "url32+src":
		ff.dom = haproxyDomPath | haproxyDomQuery | haproxyDomSrc
	case fetch == "path" || strings.HasPrefix(fetch, "path_"):
		ff.dom = haproxyDomPath
	case fetch == "query" || fetch == "url_param" || fetch == "urlp" || strings.HasPrefix(fetch, "urlp_"):
		ff.dom = haproxyDomQuery
	case fetch == "pathq" || fetch == "url" || fetch == "url32" || fetch == "capture.req.uri" || strings.HasPrefix(fetch, "url_"):
		ff.dom = haproxyDomPath | haproxyDomQuery
	case fetch == "method" || fetch == "capture.req.method":
		ff.dom = haproxyDomMethod
	case fetch == "hdr" || fetch == "fhdr" || fetch == "req.hdr" || fetch == "req.fhdr" ||
		strings.HasPrefix(fetch, "hdr_") || strings.HasPrefix(fetch, "fhdr_") ||
		strings.HasPrefix(fetch, "req.hdr_") || strings.HasPrefix(fetch, "req.fhdr_"):
		ff.dom = haproxyDomHdr
		if argBody != "" {
			if comma := strings.IndexByte(argBody, ','); comma >= 0 {
				ff.hdrName = strings.ToLower(strings.TrimSpace(argBody[:comma]))
				ff.hdrHasOcc = true
			} else {
				ff.hdrName = strings.ToLower(strings.TrimSpace(argBody))
			}
		}
		ff.isHdrValue = ff.hdrName != "" && !strings.HasSuffix(fetch, "_cnt")
	case fetch == "cook" || fetch == "req.cook" || strings.HasPrefix(fetch, "cook_") || strings.HasPrefix(fetch, "req.cook_"):
		ff.dom = haproxyDomHdr
		ff.hdrName = "cookie"
	case fetch == "http_auth" || fetch == "http_auth_group" || fetch == "http_auth_bearer":
		ff.dom = haproxyDomHdr
		ff.hdrName = "authorization"
	case fetch == "shdr" || fetch == "sfhdr" || fetch == "scook" ||
		fetch == "res.hdr" || fetch == "res.fhdr" || fetch == "res.cook" ||
		strings.HasPrefix(fetch, "shdr_") || strings.HasPrefix(fetch, "sfhdr_") ||
		strings.HasPrefix(fetch, "res.hdr_") || strings.HasPrefix(fetch, "res.fhdr_") ||
		strings.HasPrefix(fetch, "scook_") || strings.HasPrefix(fetch, "res.cook_") ||
		strings.HasPrefix(fetch, "capture.req.hdr"):
		ff.dom = haproxyDomHdr
	case fetch == "var":
		ff.dom = haproxyDomVar
		if argBody != "" {
			ff.varName = strings.ToLower(strings.TrimSpace(argBody))
			ff.isVarValue = true
		}
	case strings.HasPrefix(fetch, "sc_get_gpt") || strings.HasPrefix(fetch, "sc0_get_gpt") ||
		strings.HasPrefix(fetch, "sc1_get_gpt") || strings.HasPrefix(fetch, "sc2_get_gpt") ||
		strings.HasPrefix(fetch, "sc_get_gpc") || strings.HasPrefix(fetch, "src_get_gpt") ||
		strings.HasPrefix(fetch, "table_get_gpt"):
		ff.dom = haproxyDomVar
	case fetch == "src" || fetch == "src_port" || fetch == "src_is_local" ||
		fetch == "fc_src" || fetch == "fc_src_port" || fetch == "bc_src" || fetch == "bc_src_port":
		ff.dom = haproxyDomSrc
	case fetch == "dst" || fetch == "dst_port" || fetch == "dst_is_local" ||
		fetch == "fc_dst" || fetch == "fc_dst_port" || fetch == "bc_dst" || fetch == "bc_dst_port":
		ff.dom = haproxyDomDst
	case strings.HasPrefix(fetch, "lua."):
		ff.dom = haproxyDomPath | haproxyDomQuery | haproxyDomMethod | haproxyDomHdr | haproxyDomVar | haproxyDomSrc | haproxyDomDst
	}
	return ff
}

func haproxyFetchDomainsForTokens(tokens []string) uint8 {
	if len(tokens) == 0 {
		return haproxyDomGlobal
	}
	return haproxyParseFetchField(tokens[0]).dom
}

func haproxyBuiltinACLTokens(aclName string) ([]string, bool) {
	switch strings.ToUpper(strings.TrimSpace(aclName)) {
	case "METH_CONNECT":
		return []string{"method", "CONNECT"}, true
	case "METH_DELETE":
		return []string{"method", "DELETE"}, true
	case "METH_GET":
		return []string{"method", "GET"}, true
	case "METH_HEAD":
		return []string{"method", "HEAD"}, true
	case "METH_OPTIONS":
		return []string{"method", "OPTIONS"}, true
	case "METH_POST":
		return []string{"method", "POST"}, true
	case "METH_PUT":
		return []string{"method", "PUT"}, true
	case "METH_TRACE":
		return []string{"method", "TRACE"}, true
	case "HTTP_URL_SLASH":
		return []string{"path_beg", "/"}, true
	case "HTTP_URL_STAR":
		return []string{"path", "*"}, true
	default:
		return nil, false
	}
}

func haproxyBuiltinACLDomains(aclName string) uint8 {
	switch strings.ToUpper(strings.TrimSpace(aclName)) {
	case "METH_CONNECT", "METH_DELETE", "METH_GET", "METH_HEAD", "METH_OPTIONS", "METH_POST", "METH_PUT", "METH_TRACE":
		return haproxyDomMethod
	case "HTTP_URL_ABS", "HTTP_URL_SLASH", "HTTP_URL_STAR":
		return haproxyDomPath
	case "HTTP_CONTENT":
		return haproxyDomHdr
	case "LOCALHOST":
		return haproxyDomSrc
	default:
		return 0
	}
}

func haproxyEpochAtomKey(baseKey string, ff haproxyFetchField, ep haproxyMutationEpochs) string {
	p, q, m, hA, hF, vA, vF, s, d, g := 0, 0, 0, 0, 0, 0, 0, 0, 0, ep.global
	if ff.dom&haproxyDomPath != 0 {
		p = ep.path
	}
	if ff.dom&haproxyDomQuery != 0 {
		q = ep.query
	}
	if ff.dom&haproxyDomMethod != 0 {
		m = ep.method
	}
	if ff.dom&haproxyDomHdr != 0 {
		hA = ep.hdrAll
		if ff.hdrName != "" {
			hF = ep.hdrEpoch(ff.hdrName)
		} else {
			hF = ep.hdrAny
		}
	}
	if ff.dom&haproxyDomVar != 0 {
		vA = ep.varAll
		if ff.varName != "" {
			vF = ep.varEpoch(ff.varName)
		} else {
			vF = ep.varAny
		}
	}
	if ff.dom&haproxyDomSrc != 0 {
		s = ep.src
	}
	if ff.dom&haproxyDomDst != 0 {
		d = ep.dst
	}
	if p == 0 && q == 0 && m == 0 && hA == 0 && hF == 0 && vA == 0 && vF == 0 && s == 0 && d == 0 && g == 0 {
		return baseKey
	}
	return fmt.Sprintf("%s@%d.%d,%d,%d.%d,%d.%d,%d,%d,%d", baseKey, p, q, m, hA, hF, vA, vF, s, d, g)
}

func haproxyMatchDirSegment(val, pat string) bool {
	if pat == "" {
		return false
	}
	start := 0
	for start <= len(val)-len(pat) {
		idx := strings.Index(val[start:], pat)
		if idx < 0 {
			return false
		}
		pos := start + idx
		leftOK := pos == 0 || val[pos-1] == '/'
		rightPos := pos + len(pat)
		rightOK := rightPos == len(val) || val[rightPos] == '/'
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
	return false
}

func isHAProxyDirectFoundPred(tokens []string) bool {
	if len(tokens) < 3 {
		return false
	}
	matchMethod := ""
	idx := 1
	for idx < len(tokens) {
		t := strings.TrimSpace(tokens[idx])
		if t == "--" {
			idx++
			break
		}
		if strings.HasPrefix(t, "-") {
			switch t {
			case "-i":
				idx++
			case "-m":
				if idx+1 >= len(tokens) {
					return false
				}
				matchMethod = strings.ToLower(strings.TrimSpace(tokens[idx+1]))
				idx += 2
			default:
				return false
			}
			continue
		}
		break
	}
	return matchMethod == "found" && idx == len(tokens)
}

func haproxyMatchDynScalarStr(tokens []string, st haproxySampleType) (matched, ok bool) {
	matchMethod := ""
	idx := 1
	for idx < len(tokens) {
		t := strings.TrimSpace(tokens[idx])
		if t == "--" {
			idx++
			break
		}
		if strings.HasPrefix(t, "-") {
			switch t {
			case "-i":
				idx++
			case "-m":
				if idx+1 >= len(tokens) {
					return false, false
				}
				matchMethod = strings.ToLower(strings.TrimSpace(tokens[idx+1]))
				idx += 2
			default:
				return false, false
			}
			continue
		}
		break
	}
	if matchMethod != "str" || idx >= len(tokens) {
		return false, false
	}
	for _, pat := range tokens[idx:] {
		switch st {
		case haproxySampleInt:
			if n, err := strconv.ParseInt(pat, 10, 64); err == nil && strconv.FormatInt(n, 10) == pat {
				return false, false
			}
		case haproxySampleBool:
			if pat == "0" || pat == "1" {
				return false, false
			}
		case haproxySampleIP:
			if _, err := netip.ParseAddr(pat); err == nil {
				return false, false
			}
		default:
			return false, false
		}
	}
	return false, true
}

func isHAProxyHdrCntFetch(fetchName string) bool {
	return fetchName == "hdr_cnt" || fetchName == "req.hdr_cnt" ||
		fetchName == "fhdr_cnt" || fetchName == "req.fhdr_cnt"
}

func haproxyMatchStaticLiteral(ff haproxyFetchField, tokens []string, kv haproxyKnownVal) (matched, ok bool) {
	if len(tokens) == 0 || ff.hasConv {
		return false, false
	}
	if isHAProxyHdrCntFetch(ff.fetchName) && ff.hdrName != "" && !ff.hdrHasOcc {
		if isHAProxyDirectFoundPred(tokens) {
			return true, true
		}
		ivs, okIvs := parseHAProxyIntIntervals(tokens[1:])
		if !okIvs {
			return false, false
		}
		if len(ivs) == 0 {
			return false, true
		}
		if haproxyIntervalsCoverAll(ivs) {
			return true, true
		}
		isFullLine := ff.fetchName == "fhdr_cnt" || ff.fetchName == "req.fhdr_cnt"
		if kv.deleted {
			return haproxyIntervalsContain(ivs, 0), true
		}
		if isFullLine && kv.hasExactLineCount() {
			return haproxyIntervalsContain(ivs, kv.exactLineCount()), true
		}
		if !isFullLine && kv.hasExactValCount() {
			return haproxyIntervalsContain(ivs, kv.exactValCount()), true
		}
		minCount := kv.minValCount()
		if isFullLine {
			minCount = kv.minLineCount()
		}
		if minCount > 0 {
			tail := []haproxyRateInterval{{lo: minCount, hi: math.MaxInt}}
			if len(ivs) > 0 && ivs[len(ivs)-1].hi == math.MaxInt {
				for _, iv := range ivs {
					if iv.lo <= minCount && iv.hi == math.MaxInt {
						return true, true
					}
				}
			}
			overlap := false
			for _, iv := range ivs {
				if iv.hi >= tail[0].lo && iv.lo <= tail[0].hi {
					overlap = true
					break
				}
			}
			if !overlap {
				return false, true
			}
		}
		return false, false
	}
	if kv.deleted {
		if ff.isHdrValue || ff.isVarValue {
			return false, true
		}
		return false, false
	}
	hasHeaderLines := ff.isHdrValue && (kv.hasExactLines() || len(kv.appendedLines()) > 0)
	if !kv.hasVal && !hasHeaderLines {
		if kv.dynPresent && kv.sampleType.hasStrDomain() {
			return haproxyMatchDynScalarStr(tokens, kv.sampleType)
		}
		return false, false
	}
	extractedOcc := false
	if ff.hdrHasOcc {
		if ff.fetchName != "hdr" && ff.fetchName != "req.hdr" && ff.fetchName != "fhdr" && ff.fetchName != "req.fhdr" {
			return false, false
		}
		occ, okOcc := parseHAProxyHdrOccIndex(tokens[0])
		if !okOcc {
			return false, false
		}
		if occ == math.MinInt {
			return false, true
		}
		if occ != 0 {
			if !kv.hasExactLines() {
				return false, false
			}
			isFullLine := ff.fetchName == "fhdr" || ff.fetchName == "req.fhdr"
			var items []string
			for _, line := range kv.exactLines() {
				if isFullLine {
					items = append(items, strings.Trim(line, " \t"))
				} else {
					items = append(items, haproxySplitHeaderValues(line)...)
				}
			}
			idx := occ - 1
			if occ < 0 {
				idx = len(items) + occ
			}
			if idx < 0 || idx >= len(items) {
				return false, true
			}
			kv = haproxyKnownVal{hasVal: true, val: items[idx]}
			hasHeaderLines = false
			extractedOcc = true
		}
	}

	caseInsensitive := false
	matchMethod := ""
	idx := 1
	for idx < len(tokens) {
		t := strings.TrimSpace(tokens[idx])
		if t == "--" {
			idx++
			break
		}
		if strings.HasPrefix(t, "-") {
			switch t {
			case "-i":
				caseInsensitive = true
				idx++
			case "-m":
				if idx+1 >= len(tokens) {
					return false, false
				}
				matchMethod = strings.ToLower(strings.TrimSpace(tokens[idx+1]))
				idx += 2
			default:
				return false, false
			}
			continue
		}
		break
	}

	if matchMethod == "found" {
		if !kv.hasVal && !kv.hasExactLines() && len(kv.appendedLines()) == 0 {
			return false, false
		}
		return true, true
	}

	if matchMethod == "" {
		switch ff.fetchName {
		case "path", "method", "hdr", "req.hdr", "fhdr", "req.fhdr":
			matchMethod = "str"
		case "path_beg", "hdr_beg", "req.hdr_beg":
			matchMethod = "beg"
		case "path_end", "hdr_end", "req.hdr_end":
			matchMethod = "end"
		case "path_sub", "hdr_sub", "req.hdr_sub":
			matchMethod = "sub"
		case "path_dir", "hdr_dir", "req.hdr_dir":
			matchMethod = "dir"
		default:
			return false, false
		}
	} else {
		switch ff.fetchName {
		case "path", "path_beg", "path_end", "path_sub", "path_dir",
			"method",
			"hdr", "req.hdr", "fhdr", "req.fhdr",
			"hdr_beg", "req.hdr_beg", "hdr_end", "req.hdr_end",
			"hdr_sub", "req.hdr_sub", "hdr_dir", "req.hdr_dir",
			"var":
		default:
			return false, false
		}
	}

	switch matchMethod {
	case "str", "beg", "end", "sub", "dir":
	default:
		return false, false
	}

	patterns := tokens[idx:]
	if len(patterns) == 0 {
		return false, false
	}

	lines := []string{kv.val}
	exactLines := true
	if hasHeaderLines {
		if kv.hasExactLines() {
			lines = kv.exactLines()
		} else {
			lines = kv.appendedLines()
			exactLines = false
		}
	}
	var vals []string
	if extractedOcc {
		vals = []string{kv.val}
	} else {
		switch ff.fetchName {
		case "hdr", "req.hdr", "hdr_beg", "req.hdr_beg", "hdr_end", "req.hdr_end",
			"hdr_sub", "req.hdr_sub", "hdr_dir", "req.hdr_dir":
			for _, line := range lines {
				vals = append(vals, haproxySplitHeaderValues(line)...)
			}
		case "fhdr", "req.fhdr":
			for _, line := range lines {
				vals = append(vals, strings.Trim(line, " \t"))
			}
		default:
			vals = lines
		}
	}

	for _, v := range vals {
		cmpVal := v
		if caseInsensitive {
			cmpVal = strings.ToLower(v)
		}
		for _, rawPat := range patterns {
			pat := rawPat
			if caseInsensitive {
				pat = strings.ToLower(pat)
			}
			switch matchMethod {
			case "str":
				if cmpVal == pat {
					return true, true
				}
			case "beg":
				if strings.HasPrefix(cmpVal, pat) {
					return true, true
				}
			case "end":
				if strings.HasSuffix(cmpVal, pat) {
					return true, true
				}
			case "sub":
				if strings.Contains(cmpVal, pat) {
					return true, true
				}
			case "dir":
				if haproxyMatchDirSegment(cmpVal, pat) {
					return true, true
				}
			}
		}
	}
	if !exactLines {
		return false, false
	}
	return false, true
}

// haproxyMatchQueryPrefix evaluates a `query` ACL predicate against a literal
// query prefix introduced by `set-path` (e.g., `set-path /x?a=b`), where HAProxy
// appends any retained incoming `?old_query` after the replacement so the runtime
// query is either `queryPrefix` or `queryPrefix + "?" + suffix`.
func haproxyMatchQueryPrefix(ff haproxyFetchField, tokens []string, queryPrefix, queryPrefixLower string) (matched, ok bool) {
	if len(tokens) == 0 || ff.hasConv || ff.fetchName != "query" {
		return false, false
	}
	caseInsensitive := false
	matchMethod := ""
	idx := 1
	for idx < len(tokens) {
		t := strings.TrimSpace(tokens[idx])
		if t == "--" {
			idx++
			break
		}
		if strings.HasPrefix(t, "-") {
			switch t {
			case "-i":
				caseInsensitive = true
				idx++
			case "-m":
				if idx+1 >= len(tokens) {
					return false, false
				}
				matchMethod = strings.ToLower(strings.TrimSpace(tokens[idx+1]))
				idx += 2
			default:
				return false, false
			}
			continue
		}
		break
	}
	if matchMethod == "found" {
		if queryPrefix != "" {
			return true, true
		}
		return false, false
	}
	if matchMethod == "" {
		matchMethod = "str"
	}
	patterns := tokens[idx:]
	if len(patterns) == 0 {
		return false, false
	}
	cmpPrefix := queryPrefix
	if caseInsensitive {
		cmpPrefix = queryPrefixLower
	}
	hasPrefixWithQ := func(pat string) bool {
		return len(pat) > len(cmpPrefix) && pat[len(cmpPrefix)] == '?' && strings.HasPrefix(pat, cmpPrefix)
	}
	switch matchMethod {
	case "str":
		for _, rawPat := range patterns {
			pat := rawPat
			if caseInsensitive {
				pat = strings.ToLower(pat)
			}
			if pat == cmpPrefix || hasPrefixWithQ(pat) {
				return false, false
			}
		}
		return false, true
	case "beg":
		canMatch := false
		for _, rawPat := range patterns {
			pat := rawPat
			if caseInsensitive {
				pat = strings.ToLower(pat)
			}
			if strings.HasPrefix(cmpPrefix, pat) {
				return true, true
			}
			if hasPrefixWithQ(pat) {
				canMatch = true
			}
		}
		if !canMatch {
			return false, true
		}
		return false, false
	case "sub":
		for _, rawPat := range patterns {
			pat := rawPat
			if caseInsensitive {
				pat = strings.ToLower(pat)
			}
			if strings.Contains(cmpPrefix, pat) {
				return true, true
			}
		}
		return false, false
	default:
		return false, false
	}
}

type haproxyExactStrPred struct {
	field           string
	caseInsensitive bool
	patterns        []string
}

type haproxyExactStrTheoryAtom struct {
	lit         int
	ci          bool
	rawPatterns []string
	inited      bool
	isSingle    bool
	single      string // exact if !ci, folded if ci
	set         map[string]struct{}
	ordered     []string
}

func (a *haproxyExactStrTheoryAtom) ensureInited(charge func() bool) bool {
	if a.inited {
		return true
	}
	if len(a.rawPatterns) == 1 {
		if a.ci {
			a.single = haproxyFoldStrKey(a.rawPatterns[0])
		} else {
			a.single = a.rawPatterns[0]
		}
		a.isSingle = true
		a.inited = true
		return true
	}
	a.set = make(map[string]struct{}, len(a.rawPatterns))
	a.ordered = make([]string, 0, len(a.rawPatterns))
	for _, p := range a.rawPatterns {
		if charge != nil && !charge() {
			a.set = nil
			a.ordered = nil
			return false
		}
		key := p
		if a.ci {
			key = haproxyFoldStrKey(p)
		}
		if _, dup := a.set[key]; dup {
			continue
		}
		a.set[key] = struct{}{}
		a.ordered = append(a.ordered, key)
	}
	if len(a.ordered) == 1 {
		a.single = a.ordered[0]
		a.isSingle = true
		a.set = nil
		a.ordered = nil
	}
	a.inited = true
	return true
}

func (a *haproxyExactStrTheoryAtom) size() int {
	if a.isSingle {
		return 1
	}
	return len(a.ordered)
}

func (a *haproxyExactStrTheoryAtom) rawSize() int {
	if a.inited {
		return a.size()
	}
	return len(a.rawPatterns)
}

func (a *haproxyExactStrTheoryAtom) contains(key string) bool {
	if a.isSingle {
		return a.single == key
	}
	_, ok := a.set[key]
	return ok
}

func (a *haproxyExactStrTheoryAtom) containsRaw(key string, charge func() bool) (found, ok bool) {
	if a.inited {
		if !charge() {
			return false, false
		}
		return a.contains(key), true
	}
	for _, p := range a.rawPatterns {
		if !charge() {
			return false, false
		}
		k := p
		if a.ci {
			k = haproxyFoldStrKey(p)
		}
		if k == key {
			return true, true
		}
	}
	return false, true
}

func (a *haproxyExactStrTheoryAtom) anyPattern(fn func(pat string) (match, ok bool)) (matched, ok bool) {
	if a.inited {
		if a.isSingle {
			return fn(a.single)
		}
		for _, p := range a.ordered {
			m, okStep := fn(p)
			if !okStep || m {
				return m, okStep
			}
		}
		return false, true
	}
	for _, p := range a.rawPatterns {
		k := p
		if a.ci {
			k = haproxyFoldStrKey(p)
		}
		m, okStep := fn(k)
		if !okStep || m {
			return m, okStep
		}
	}
	return false, true
}

type haproxyExactStrTheoryField struct {
	atoms []*haproxyExactStrTheoryAtom
}

// haproxyFoldClassSize returns the number of distinct strings folding to the
// canonical key `k` under unicode.SimpleFold, capped at 1<<20.
func haproxyFoldClassSize(k string) int {
	const maxSize = 1 << 20
	size := 1
	for _, r := range k {
		if r < 0x80 && (r < 'a' || r > 'z') {
			continue
		}
		cycle := 1
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			cycle++
		}
		if cycle > 1 {
			size *= cycle
			if size >= maxSize {
				return maxSize
			}
		}
	}
	return size
}

// haproxyFoldStrKey maps a string to its canonical Unicode SimpleFold key so that
// haproxyFoldStrKey(a) == haproxyFoldStrKey(b) iff strings.EqualFold(a, b).
func haproxyFoldStrKey(s string) string {
	hasUpper := false
	hasNonASCII := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			hasNonASCII = true
			break
		}
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	if !hasNonASCII {
		if !hasUpper {
			return s
		}
		buf := make([]byte, len(s))
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[i] = c
		}
		return string(buf)
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for _, r := range s {
		if r < 0x80 {
			if r >= 'A' && r <= 'Z' {
				r += 'a' - 'A'
			}
			sb.WriteRune(r)
			continue
		}
		best := r
		asciiMatch := rune(-1)
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < 0x80 {
				if f >= 'A' && f <= 'Z' {
					f += 'a' - 'A'
				}
				asciiMatch = f
				break
			}
			if f < best {
				best = f
			}
		}
		if asciiMatch >= 0 {
			sb.WriteRune(asciiMatch)
		} else {
			sb.WriteRune(best)
		}
	}
	return sb.String()
}

func parseHAProxyExactStrPred(tokens []string) (haproxyExactStrPred, bool) {
	if len(tokens) < 2 {
		return haproxyExactStrPred{}, false
	}
	ff := haproxyParseFetchField(tokens[0])
	if ff.hasConv || (ff.fetchName != "path" && ff.fetchName != "method" && ff.fetchName != "query") {
		return haproxyExactStrPred{}, false
	}
	caseInsensitive := false
	matchMethod := ""
	idx := 1
	for idx < len(tokens) {
		t := strings.TrimSpace(tokens[idx])
		if t == "--" {
			idx++
			break
		}
		if strings.HasPrefix(t, "-") {
			switch t {
			case "-i":
				caseInsensitive = true
				idx++
			case "-m":
				if idx+1 >= len(tokens) {
					return haproxyExactStrPred{}, false
				}
				matchMethod = strings.ToLower(strings.TrimSpace(tokens[idx+1]))
				idx += 2
			default:
				return haproxyExactStrPred{}, false
			}
			continue
		}
		break
	}
	if matchMethod != "" && matchMethod != "str" {
		return haproxyExactStrPred{}, false
	}
	patterns := tokens[idx:]
	if len(patterns) == 0 {
		return haproxyExactStrPred{}, false
	}
	return haproxyExactStrPred{
		field:           ff.fetchName,
		caseInsensitive: caseInsensitive,
		patterns:        patterns,
	}, true
}

type haproxyTrackKeyAvail uint8

const (
	haproxyKeyAlwaysPresent haproxyTrackKeyAvail = iota
	haproxyKeyAlwaysAbsent
	haproxyKeyOptional
)

func parseHAProxyHdrOccIndex(rawTok string) (occ int, hasOcc bool) {
	open := strings.IndexByte(rawTok, '(')
	if open < 0 {
		return 0, false
	}
	closeIdx := strings.LastIndexByte(rawTok, ')')
	if closeIdx <= open {
		return 0, false
	}
	inner := rawTok[open+1 : closeIdx]
	_, occStr, ok := strings.Cut(inner, ",")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(occStr))
	if err != nil {
		return 0, false
	}
	return n, true
}

func classifyHAProxyTrackKeyAvail(rawTrackKey string, ep haproxyMutationEpochs) haproxyTrackKeyAvail {
	ff := haproxyParseFetchField(rawTrackKey)
	switch ff.fetchName {
	case "src", "fc_src", "bc_src", "src_port", "dst", "dst_port",
		"str", "int", "bool", "ipv4", "ipv6", "bin",
		"path", "pathq", "url", "url32", "url32+src", "method",
		"base", "base32", "base32+src", "date", "rand", "uuid",
		"hdr_cnt", "req.hdr_cnt", "fhdr_cnt", "req.fhdr_cnt", "cook_cnt", "req.cook_cnt":
		return haproxyKeyAlwaysPresent
	}
	if ff.isHdrValue && ff.hdrName != "" {
		if ep.hdrCond(ff.hdrName) != nil || ep.hdrCondExhausted(ff.hdrName) {
			return haproxyKeyOptional
		}
		if kh, ok := ep.knownHdr(ff.hdrName); ok {
			if kh.deleted {
				return haproxyKeyAlwaysAbsent
			}
			if ff.hdrHasOcc {
				if occ, okOcc := parseHAProxyHdrOccIndex(rawTrackKey); okOcc {
					if occ == math.MinInt {
						return haproxyKeyAlwaysAbsent
					}
					isFullLine := ff.fetchName == "fhdr" || ff.fetchName == "req.fhdr"
					if occ == 0 {
						if kh.isHdrPresent() {
							return haproxyKeyAlwaysPresent
						}
					} else {
						absOcc := occ
						if absOcc < 0 {
							absOcc = -absOcc
						}
						if isFullLine && kh.hasExactLineCount() {
							if absOcc > kh.exactLineCount() {
								return haproxyKeyAlwaysAbsent
							}
							return haproxyKeyAlwaysPresent
						}
						if !isFullLine && kh.hasExactValCount() {
							if absOcc > kh.exactValCount() {
								return haproxyKeyAlwaysAbsent
							}
							return haproxyKeyAlwaysPresent
						}
						if (isFullLine && absOcc <= kh.minLineCount()) || (!isFullLine && absOcc <= kh.minValCount()) {
							return haproxyKeyAlwaysPresent
						}
					}
				}
			} else if kh.isHdrPresent() &&
				(ff.fetchName == "hdr" || ff.fetchName == "req.hdr" || ff.fetchName == "fhdr" || ff.fetchName == "req.fhdr") {
				return haproxyKeyAlwaysPresent
			}
		}
		return haproxyKeyOptional
	}
	if ff.isVarValue && ff.varName != "" {
		if ep.varCond(ff.varName) != nil || ep.varCondExhausted(ff.varName) {
			return haproxyKeyOptional
		}
		if ep.isUninitTxnVar(ff.varName) {
			return haproxyKeyAlwaysAbsent
		}
		if kv, ok := ep.knownVar(ff.varName); ok {
			if kv.deleted {
				return haproxyKeyAlwaysAbsent
			}
			if kv.hasVal || kv.dynPresent {
				return haproxyKeyAlwaysPresent
			}
		}
		return haproxyKeyOptional
	}
	return haproxyKeyOptional
}

func canonicalizeHAProxyTableTrackKey(trackKey string, spec haproxyStickTableKeySpec) string {
	val, ok := parseHAProxyStrLiteralExpr(trackKey)
	if !ok {
		return trackKey
	}
	switch spec.keyType {
	case "string":
		if nul := strings.IndexByte(val, 0); nul >= 0 {
			val = val[:nul]
		}
		if spec.keyLen > 0 && len(val) > spec.keyLen {
			val = val[:spec.keyLen]
		}
		return "str(" + val + ")"
	case "binary":
		if spec.keyLen > 0 && len(val) > spec.keyLen {
			val = val[:spec.keyLen]
		}
		return "str(" + val + ")"
	case "ip":
		if addr, err := netip.ParseAddr(strings.TrimSpace(val)); err == nil && addr.Is4() {
			return "ip(" + addr.String() + ")"
		}
	case "ipv6":
		if addr, err := netip.ParseAddr(strings.TrimSpace(val)); err == nil && !addr.Is4() {
			return "ipv6(" + addr.String() + ")"
		}
	}
	return trackKey
}

func resolveHAProxySrcTrackKey(ep haproxyMutationEpochs) string {
	return resolveHAProxyTrackKeyForTable("src", ep, haproxyStickTableKeySpec{})
}

func resolveHAProxyTrackKeyForTable(rawTrackKey string, ep haproxyMutationEpochs, tblSpec haproxyStickTableKeySpec) string {
	canonKey := canonicalizeHAProxyTrackKey(rawTrackKey)
	if canonKey == "" {
		return ""
	}
	if lit, okLit := parseHAProxyStrLiteralExpr(rawTrackKey); okLit {
		return canonicalizeHAProxyTableTrackKey("str("+lit+")", tblSpec)
	}
	ff := haproxyParseFetchField(rawTrackKey)
	if !ff.hasConv && !ff.hdrHasOcc {
		switch ff.fetchName {
		case "path":
			if ep.hasKnownPath && ep.pathCond == nil && !ep.pathCondExhausted {
				return canonicalizeHAProxyTableTrackKey("str("+ep.knownPath+")", tblSpec)
			}
		case "method":
			if ep.hasKnownMethod && ep.methodCond == nil && !ep.methodCondExhausted {
				return canonicalizeHAProxyTableTrackKey("str("+ep.knownMethod+")", tblSpec)
			}
		case "hdr", "req.hdr":
			if ff.hdrName != "" && ep.hdrCond(ff.hdrName) == nil && !ep.hdrCondExhausted(ff.hdrName) {
				if kh, ok := ep.knownHdr(ff.hdrName); ok {
					switch {
					case kh.hasLastLine():
						return canonicalizeHAProxyTableTrackKey("str("+haproxyLastHeaderCommaItem(kh.lastLine())+")", tblSpec)
					case kh.hasVal:
						return canonicalizeHAProxyTableTrackKey("str("+haproxyLastHeaderCommaItem(kh.val)+")", tblSpec)
					}
				}
			}
		case "fhdr", "req.fhdr":
			if ff.hdrName != "" && ep.hdrCond(ff.hdrName) == nil && !ep.hdrCondExhausted(ff.hdrName) {
				if kh, ok := ep.knownHdr(ff.hdrName); ok {
					switch {
					case kh.hasLastLine():
						return canonicalizeHAProxyTableTrackKey("str("+kh.lastLine()+")", tblSpec)
					case kh.hasVal:
						return canonicalizeHAProxyTableTrackKey("str("+kh.val+")", tblSpec)
					}
				}
			}
		case "var":
			if ff.varName != "" && ep.varCond(ff.varName) == nil && !ep.varCondExhausted(ff.varName) {
				if kv, ok := ep.knownVar(ff.varName); ok && kv.hasVal {
					return canonicalizeHAProxyTableTrackKey("str("+kv.val+")", tblSpec)
				}
			}
		}
	}
	return haproxyEpochAtomKey(canonKey, ff, ep)
}

type haproxyTrackKeyBranch struct {
	trackKey string
	absent   bool
	posCW    *haproxyCondWrite
	negCWs   []*haproxyCondWrite
}

func resolveHAProxyTrackKeyBranches(rawTrackKey string, ep haproxyMutationEpochs, tblSpec haproxyStickTableKeySpec) []haproxyTrackKeyBranch {
	ff := haproxyParseFetchField(rawTrackKey)
	if ff.hasConv || ff.hdrHasOcc {
		return []haproxyTrackKeyBranch{{trackKey: resolveHAProxyTrackKeyForTable(rawTrackKey, ep, tblSpec)}}
	}
	var headCW *haproxyCondWrite
	exhausted := false
	switch ff.fetchName {
	case "path":
		headCW = ep.pathCond
		exhausted = ep.pathCondExhausted
	case "method":
		headCW = ep.methodCond
		exhausted = ep.methodCondExhausted
	case "hdr", "req.hdr", "fhdr", "req.fhdr":
		if ff.hdrName != "" {
			headCW = ep.hdrCond(ff.hdrName)
			exhausted = ep.hdrCondExhausted(ff.hdrName)
		}
	case "var":
		if ff.varName != "" {
			headCW = ep.varCond(ff.varName)
			exhausted = ep.varCondExhausted(ff.varName)
		}
	}
	if headCW == nil || exhausted {
		if classifyHAProxyTrackKeyAvail(rawTrackKey, ep) == haproxyKeyAlwaysAbsent {
			return []haproxyTrackKeyBranch{{absent: true}}
		}
		return []haproxyTrackKeyBranch{{trackKey: resolveHAProxyTrackKeyForTable(rawTrackKey, ep, tblSpec)}}
	}

	canonKey := canonicalizeHAProxyTrackKey(rawTrackKey)
	var branches []haproxyTrackKeyBranch
	var negSoFar []*haproxyCondWrite
	cur := headCW
	var baseEp haproxyMutationEpochs
	for steps := 0; cur != nil && steps <= haproxyMaxCondWriteDepth; steps++ {
		negCopy := make([]*haproxyCondWrite, len(negSoFar))
		copy(negCopy, negSoFar)
		var br haproxyTrackKeyBranch
		br.posCW = cur
		br.negCWs = negCopy
		switch {
		case cur.deleted:
			br.absent = true
		case cur.isLiteral:
			rawVal := cur.literalVal
			if ff.fetchName == "hdr" || ff.fetchName == "req.hdr" {
				rawVal = haproxyLastHeaderCommaItem(rawVal)
			}
			br.trackKey = canonicalizeHAProxyTableTrackKey("str("+rawVal+")", tblSpec)
		default:
			epAt := ep
			switch ff.fetchName {
			case "path":
				epAt.path = cur.epoch
			case "method":
				epAt.method = cur.epoch
			case "hdr", "req.hdr", "fhdr", "req.fhdr":
				// Use epoch-tagged key unique to this conditional write branch.
				br.trackKey = fmt.Sprintf("%s@cw:%d", canonKey, cur.id)
			case "var":
				br.trackKey = fmt.Sprintf("%s@cw:%d", canonKey, cur.id)
			}
			if br.trackKey == "" {
				br.trackKey = haproxyEpochAtomKey(canonKey, ff, epAt)
			}
		}
		branches = append(branches, br)
		negSoFar = append(negSoFar, cur)
		baseEp = cur.prevEpochs
		cur = cur.prev
	}
	baseNeg := make([]*haproxyCondWrite, len(negSoFar))
	copy(baseNeg, negSoFar)
	if classifyHAProxyTrackKeyAvail(rawTrackKey, baseEp) == haproxyKeyAlwaysAbsent {
		branches = append(branches, haproxyTrackKeyBranch{absent: true, negCWs: baseNeg})
	} else {
		branches = append(branches, haproxyTrackKeyBranch{
			trackKey: resolveHAProxyTrackKeyForTable(rawTrackKey, baseEp, tblSpec),
			negCWs:   baseNeg,
		})
	}

	allPresent := true
	firstKey := ""
	allSame := true
	for _, br := range branches {
		if br.absent {
			allPresent = false
			allSame = false
			break
		}
		if firstKey == "" {
			firstKey = br.trackKey
		} else if br.trackKey != firstKey {
			allSame = false
		}
	}
	if allPresent && allSame && firstKey != "" {
		return []haproxyTrackKeyBranch{{trackKey: firstKey}}
	}
	return branches
}

func isHAProxyHeaderSampleFetch(lowerFetch string) bool {
	switch lowerFetch {
	case "hdr", "req.hdr", "fhdr", "req.fhdr",
		"hdr_val", "req.hdr_val", "fhdr_val", "req.fhdr_val",
		"hdr_ip", "req.hdr_ip",
		"hdr_cnt", "req.hdr_cnt", "fhdr_cnt", "req.fhdr_cnt",
		"shdr", "res.hdr", "sfhdr", "res.fhdr",
		"shdr_val", "res.hdr_val", "shdr_ip", "res.hdr_ip",
		"shdr_cnt", "res.hdr_cnt":
		return true
	default:
		return false
	}
}

// canonicalizeHAProxyTrackKey lowercases sample fetch and converter names (and HTTP
// header names inside hdr*/req.hdr*/fhdr* fetches per RFC 9110) while preserving exact
// case of case-sensitive sample arguments such as `str(Api)` vs `str(api)`.
func canonicalizeHAProxyTrackKey(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(s))
	i := 0
	isFirst := true
	for i < len(s) {
		nameStart := i
		for i < len(s) && s[i] != '(' && s[i] != ',' {
			i++
		}
		name := strings.ToLower(strings.TrimSpace(s[nameStart:i]))
		out.WriteString(name)
		if i < len(s) && s[i] == '(' {
			argStart := i + 1
			depth := 1
			i++
			for i < len(s) && depth > 0 {
				if s[i] == '\\' && i+1 < len(s) {
					i += 2
					continue
				}
				switch s[i] {
				case '(':
					depth++
				case ')':
					depth--
				}
				if depth > 0 {
					i++
				}
			}
			if depth != 0 {
				out.WriteByte('(')
				out.WriteString(s[argStart:])
				return out.String()
			}
			argBody := s[argStart:i]
			i++ // consume ')'
			out.WriteByte('(')
			if isFirst && isHAProxyHeaderSampleFetch(name) {
				if comma := strings.IndexByte(argBody, ','); comma >= 0 {
					out.WriteString(strings.ToLower(argBody[:comma]))
					out.WriteString(argBody[comma:])
				} else {
					out.WriteString(strings.ToLower(argBody))
				}
			} else {
				out.WriteString(argBody)
			}
			out.WriteByte(')')
		}
		isFirst = false
		if i < len(s) && s[i] == ',' {
			out.WriteByte(',')
			i++
		} else if i < len(s) {
			out.WriteString(s[i:])
			break
		}
	}
	return out.String()
}

type haproxyBackendInfo struct {
	blk               haproxySectionBlock
	defaultsACLs      map[string]haproxyNamedACL
	defaultsHasFilter bool
}

func tokenizeHAProxyLineWithQuotes(line string) ([]haproxyTok, bool) {
	var tokens []haproxyTok
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false

	for i := 0; i < len(line); i++ {
		c := line[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
				continue
			}
			cur.WriteByte(c)
			continue
		}
		if inDouble {
			if c == '\\' {
				if i+1 >= len(line) {
					return nil, false
				}
				i++
				cur.WriteByte(line[i])
				continue
			}
			if c == '"' {
				inDouble = false
				continue
			}
			cur.WriteByte(c)
			continue
		}

		switch c {
		case '#':
			if inToken {
				tokens = append(tokens, haproxyTok{text: cur.String()})
			}
			return tokens, true
		case ' ', '\t', '\r':
			if inToken {
				tokens = append(tokens, haproxyTok{text: cur.String()})
				cur.Reset()
				inToken = false
			}
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case '\\':
			inToken = true
			if i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
			} else {
				cur.WriteByte(c)
			}
		default:
			inToken = true
			cur.WriteByte(c)
		}
	}

	if inSingle || inDouble {
		return nil, false
	}
	if inToken {
		tokens = append(tokens, haproxyTok{text: cur.String()})
	}
	return tokens, true
}

func haproxyTokTexts(toks []haproxyTok) []string {
	out := make([]string, len(toks))
	for i, t := range toks {
		out[i] = t.text
	}
	return out
}

func haproxyOptionArgCount(lowerOpt string) (int, bool) {
	switch lowerOpt {
	case "hdr":
		return 2, true
	case "deny_status", "status", "content-type", "string", "lf-string",
		"file", "lf-file", "errorfile", "errorfiles", "table", "rst-ttl",
		"scheme", "location", "prefix", "code", "set-cookie", "clear-cookie":
		return 1, true
	case "default-errorfiles", "drop-query", "append-slash", "ignore-empty":
		return 0, true
	default:
		return 0, false
	}
}

func isHAProxyPhaseShortCircuit(phase int, lowerAction string) bool {
	if phase == 4 {
		return lowerAction == "allow" || lowerAction == "return" || lowerAction == "redirect"
	}
	return phase >= 1 && phase <= 3 && lowerAction == "accept"
}

func isHAProxyPhaseDenyAction(phase int, lowerAction string) bool {
	if phase == 4 {
		return lowerAction == "deny" || lowerAction == "tarpit" || lowerAction == "silent-drop" || lowerAction == "reject"
	}
	return phase >= 1 && phase <= 3 && (lowerAction == "reject" || lowerAction == "silent-drop")
}

func findHAProxyActionCondition(rest []haproxyTok) (polarity string, condTokens []string, hasCond bool) {
	for i := 0; i < len(rest); i++ {
		lower := strings.ToLower(strings.TrimSpace(rest[i].text))
		if lower == "if" || lower == "unless" {
			return lower, haproxyTokTexts(rest[i+1:]), true
		}
		if argCount, isOpt := haproxyOptionArgCount(lower); isOpt {
			if i+argCount >= len(rest) {
				return "", nil, false
			}
			i += argCount
		}
	}
	return "", nil, false
}

func haproxyPhaseOrder(directive string, args []string) (int, int, bool) {
	switch directive {
	case "tcp-request":
		if len(args) < 2 {
			return 0, 0, false
		}
		switch strings.ToLower(args[0]) {
		case "connection":
			return 1, 1, true
		case "session":
			return 2, 1, true
		case "content":
			return 3, 1, true
		default:
			return 0, 0, false
		}
	case "http-request":
		if len(args) < 1 {
			return 0, 0, false
		}
		return 4, 0, true
	default:
		return 0, 0, false
	}
}

func markHAProxyNestedBool[K comparable](m map[K]map[string]bool, k K, sub string) bool {
	if m[k] == nil {
		m[k] = make(map[string]bool)
	}
	if m[k][sub] {
		return false
	}
	m[k][sub] = true
	return true
}

type haproxyPhaseTableKey struct {
	phase int
	tk    haproxyTableKey
}

type haproxySlotEventRef struct {
	seqPos int
	slot   int
	idx    int
}

type haproxySlotBindStore struct {
	parent               *haproxySlotBindStore
	parentSnap           haproxySlotBindSnap
	seqLen               int
	curPhase             int
	bySlot               map[int][]haproxySlotBindEvent
	byTableKey           map[haproxyTableKey][]haproxySlotEventRef
	globalUncondEntryPos map[haproxyTableKey]int
	phaseUncondEntryPos  map[haproxyPhaseTableKey]int
}

type haproxySlotBindSnap struct {
	store  *haproxySlotBindStore
	seqLen int
	phase  int
}

func newHAProxySlotBindStore() *haproxySlotBindStore {
	return &haproxySlotBindStore{}
}

func (s *haproxySlotBindStore) fork(snap haproxySlotBindSnap) *haproxySlotBindStore {
	return &haproxySlotBindStore{parent: s, parentSnap: snap}
}

func (s *haproxySlotBindStore) setPhase(phase int) {
	s.curPhase = phase
}

func (s *haproxySlotBindStore) appendEvent(slot int, ev haproxySlotBindEvent) {
	ev.seqPos = s.seqLen
	s.seqLen++
	if s.bySlot == nil {
		s.bySlot = make(map[int][]haproxySlotBindEvent)
	}
	s.bySlot[slot] = append(s.bySlot[slot], ev)
}

func (s *haproxySlotBindStore) recordTableKeyEntry(slot int, tk haproxyTableKey) {
	if s.seqLen <= 0 || tk.trackKey == "" {
		return
	}
	evs := s.bySlot[slot]
	if len(evs) == 0 {
		return
	}
	if s.byTableKey == nil {
		s.byTableKey = make(map[haproxyTableKey][]haproxySlotEventRef)
	}
	s.byTableKey[tk] = append(s.byTableKey[tk], haproxySlotEventRef{
		seqPos: s.seqLen - 1,
		slot:   slot,
		idx:    len(evs) - 1,
	})
}

func (s *haproxySlotBindStore) recordUncondEntry(phase int, global bool, tk haproxyTableKey) {
	pos := s.seqLen
	if pos <= 0 {
		return
	}
	if global {
		if s.globalUncondEntryPos == nil {
			s.globalUncondEntryPos = make(map[haproxyTableKey]int)
		}
		if s.globalUncondEntryPos[tk] == 0 {
			s.globalUncondEntryPos[tk] = pos
		}
		return
	}
	if phase > 0 {
		if s.phaseUncondEntryPos == nil {
			s.phaseUncondEntryPos = make(map[haproxyPhaseTableKey]int)
		}
		ptk := haproxyPhaseTableKey{phase: phase, tk: tk}
		if s.phaseUncondEntryPos[ptk] == 0 {
			s.phaseUncondEntryPos[ptk] = pos
		}
	}
}

func (s *haproxySlotBindStore) snapshot() haproxySlotBindSnap {
	return haproxySlotBindSnap{store: s, seqLen: s.seqLen, phase: s.curPhase}
}

func (snap haproxySlotBindSnap) hasGlobalUncondEntry(tk haproxyTableKey) bool {
	if snap.store == nil {
		return false
	}
	if pos := snap.store.globalUncondEntryPos[tk]; pos > 0 && pos <= snap.seqLen {
		return true
	}
	if snap.store.parent != nil {
		return snap.store.parentSnap.hasGlobalUncondEntry(tk)
	}
	return false
}

func (snap haproxySlotBindSnap) hasUncondEntry(tk haproxyTableKey) bool {
	if snap.store == nil {
		return false
	}
	if pos := snap.store.globalUncondEntryPos[tk]; pos > 0 && pos <= snap.seqLen {
		return true
	}
	if snap.phase > 0 {
		if pos := snap.store.phaseUncondEntryPos[haproxyPhaseTableKey{phase: snap.phase, tk: tk}]; pos > 0 && pos <= snap.seqLen {
			return true
		}
	}
	if snap.store.parent != nil {
		return snap.store.parentSnap.hasGlobalUncondEntry(tk)
	}
	return false
}

func (snap haproxySlotBindSnap) tableKeyEvents(tk haproxyTableKey) []haproxySlotEventRef {
	if snap.store == nil || tk.trackKey == "" {
		return nil
	}
	var out []haproxySlotEventRef
	if snap.store.parent != nil {
		out = snap.store.parentSnap.tableKeyEvents(tk)
	}
	refs := snap.store.byTableKey[tk]
	for _, ref := range refs {
		if ref.seqPos >= snap.seqLen {
			break
		}
		globalIdx := ref.idx
		if snap.store.parent != nil {
			globalIdx += snap.store.parentSnap.len(ref.slot)
		}
		out = append(out, haproxySlotEventRef{seqPos: ref.seqPos, slot: ref.slot, idx: globalIdx})
	}
	return out
}

func (snap haproxySlotBindSnap) allEventsMatchTableKey(slot int, globalTbl, trackKey string) bool {
	n := snap.len(slot)
	for i := 0; i < n; i++ {
		ev := snap.at(slot, i)
		if ev.globalTable != globalTbl || ev.trackKey != trackKey {
			return false
		}
	}
	return true
}

func (snap haproxySlotBindSnap) localLen(slot int) int {
	if snap.store == nil || snap.seqLen == 0 || snap.store.bySlot == nil {
		return 0
	}
	evs := snap.store.bySlot[slot]
	n := len(evs)
	if n == 0 {
		return 0
	}
	if evs[n-1].seqPos < snap.seqLen {
		return n
	}
	return sort.Search(n, func(i int) bool {
		return evs[i].seqPos >= snap.seqLen
	})
}

func (snap haproxySlotBindSnap) len(slot int) int {
	if snap.store == nil {
		return 0
	}
	n := snap.localLen(slot)
	if snap.store.parent != nil {
		n += snap.store.parentSnap.len(slot)
	}
	return n
}

func (snap haproxySlotBindSnap) at(slot, idx int) haproxySlotBindEvent {
	s := snap.store
	if s.parent != nil {
		pLen := s.parentSnap.len(slot)
		if idx < pLen {
			return s.parentSnap.at(slot, idx)
		}
		idx -= pLen
	}
	return s.bySlot[slot][idx]
}

func (snap haproxySlotBindSnap) allEventsStoreRate(slot int, rateType string) bool {
	n := snap.len(slot)
	if n == 0 {
		return false
	}
	for i := 0; i < n; i++ {
		if !snap.at(slot, i).rates[rateType] {
			return false
		}
	}
	return true
}

type haproxySlotBindEvent struct {
	id              int
	seqPos          int
	slot            int
	tableName       string // canonical in ctx's section namespace
	globalTable     string // canonical in frontend's global table namespace
	rawTrackKey     string // original raw key expression for availability checks
	trackKey        string // resolved key identity at binding position
	rates           map[string]bool
	hasCond         bool
	polarity        string
	condTokens      []string
	priorShortCircs []haproxyPhase4Rule
	ctx             *haproxyEvalContext
	fetchState      func(haproxyRateFetch) haproxyFetchConstState
	scBaseState     func(haproxyRateFetch) haproxyFetchConstState
	zeroCanonFetch  func(haproxyRateFetch) bool
	epochs          haproxyMutationEpochs
	slotBinds       haproxySlotBindSnap
	keyPosCW        *haproxyCondWrite
	keyNegCWs       []*haproxyCondWrite
}

type haproxySlotBindAssert struct {
	binds       haproxySlotBindSnap
	slot        int
	targetTable string
	targetKey   string
}

func haproxyHasNonTerminalRule(rules []haproxyPhase4Rule) bool {
	for _, r := range rules {
		if !r.isTerminal {
			return true
		}
	}
	return false
}

func haproxyFreezePhase4Rules(rules []haproxyPhase4Rule) []haproxyPhase4Rule {
	if len(rules) == 0 {
		return nil
	}
	return rules[:len(rules):len(rules)]
}

type haproxyPhase4Rule struct {
	id             int
	isTerminal     bool
	rest           []haproxyTok
	hasNoCond      bool
	polarity       string
	parsedBranches [][]haproxyCondTerm
	epochs         haproxyMutationEpochs
	slotBinds      haproxySlotBindSnap
}

func preparseHAProxyPhase4Rule(r *haproxyPhase4Rule) {
	if r.hasNoCond || r.parsedBranches != nil {
		return
	}
	pol, condTokens, hasCond := findHAProxyActionCondition(r.rest)
	if !hasCond {
		r.hasNoCond = true
		return
	}
	r.polarity = pol
	r.parsedBranches = parseHAProxyCondBranches(condTokens)
}

type haproxyPhaseTrivialState struct {
	eligible   bool
	singletons map[string]bool
	byAnchor   map[string][][]string
	seenMulti  map[string]bool
}

func newHAProxyPhaseTrivialState() haproxyPhaseTrivialState {
	return haproxyPhaseTrivialState{eligible: true}
}

func haproxySimplePureSymbolicAtomKey(term haproxyCondTerm, ctx *haproxyEvalContext, ep haproxyMutationEpochs) (string, bool) {
	if ctx == nil || ep.mutExhausted {
		return "", false
	}
	if term.isAnon {
		if len(term.anonTokens) == 0 {
			return "", false
		}
		if len(term.anonTokens) == 1 {
			switch strings.ToLower(term.anonTokens[0]) {
			case "always_true", "always_false":
				return "", false
			}
		}
		if _, isRate := parseHAProxyRatePredicates(term.anonTokens); isRate {
			return "", false
		}
		if isHAProxyDirectFoundPred(term.anonTokens) {
			return "", false
		}
		baseKey := term.anonKey
		if baseKey == "" {
			baseKey = haproxyNormalizedAnonKey(term.anonTokens)
		}
		if baseKey == "" {
			return "", false
		}
		ff := haproxyParseFetchField(term.anonTokens[0])
		if isHAProxyHdrCntFetch(ff.fetchName) {
			return "", false
		}
		if !ep.fieldIsPureSymbolic(ff) {
			return "", false
		}
		return haproxyEpochAtomKey(baseKey, ff, ep), true
	}

	switch strings.ToUpper(term.aclName) {
	case "TRUE", "FALSE":
		return "", false
	}
	acl, ok := lookupHAProxyNamedACL(term.aclName, ctx.sectionACLs, ctx.defaultsACLs)
	if !ok || (len(acl.ratePreds) == 0 && len(acl.nonRateKeys) == 0 && !acl.alwaysTrue && !acl.alwaysFalse) {
		if !ok {
			if bToks, okB := haproxyBuiltinACLTokens(term.aclName); okB {
				baseKey := haproxyNormalizedAnonKey(bToks)
				if baseKey == "" {
					return "", false
				}
				ff := haproxyParseFetchField(bToks[0])
				if !ep.fieldIsPureSymbolic(ff) {
					return "", false
				}
				return haproxyEpochAtomKey(baseKey, ff, ep), true
			}
		}
		dom := haproxyBuiltinACLDomains(term.aclName)
		ff := haproxyFetchField{dom: dom}
		if ep.fieldCondExhausted(ff) {
			return "", false
		}
		return haproxyEpochAtomKey(ctx.aclScope+"acl:"+strings.TrimSpace(term.aclName), ff, ep), true
	}
	if acl.alwaysTrue || acl.alwaysFalse || len(acl.ratePreds) > 0 || !acl.hasNonRate || acl.nonRateCapped || len(acl.nonRateKeys) != 1 {
		return "", false
	}
	nk := acl.nonRateKeys[0]
	if len(nk.tokens) == 0 || nk.key == "" {
		return "", false
	}
	ff := haproxyParseFetchField(nk.tokens[0])
	if !ep.fieldIsPureSymbolic(ff) {
		return "", false
	}
	return haproxyEpochAtomKey(nk.key, ff, ep), true
}

func (t *haproxyPhaseTrivialState) addBlocker(sc haproxyPhase4Rule, ctx *haproxyEvalContext) {
	if !t.eligible {
		return
	}
	invalidate := func() {
		t.eligible = false
		t.singletons = nil
		t.byAnchor = nil
		t.seenMulti = nil
	}
	if sc.hasNoCond || sc.polarity != "if" || len(sc.parsedBranches) == 0 || sc.epochs.mutExhausted {
		invalidate()
		return
	}
	newBranches := make([][]string, 0, len(sc.parsedBranches))
	for _, br := range sc.parsedBranches {
		if len(br) == 0 {
			invalidate()
			return
		}
		var posAtoms []string
		for _, term := range br {
			key, ok := haproxySimplePureSymbolicAtomKey(term, ctx, sc.epochs)
			if !ok {
				invalidate()
				return
			}
			if !term.negated {
				posAtoms = append(posAtoms, key)
			}
		}
		if len(posAtoms) == 0 {
			invalidate()
			return
		}
		if len(posAtoms) > 1 {
			sort.Strings(posAtoms)
			w := 1
			for i := 1; i < len(posAtoms); i++ {
				if posAtoms[i] != posAtoms[w-1] {
					posAtoms[w] = posAtoms[i]
					w++
				}
			}
			posAtoms = posAtoms[:w]
		}
		newBranches = append(newBranches, posAtoms)
	}
	for _, posAtoms := range newBranches {
		if len(posAtoms) == 1 {
			if t.singletons == nil {
				t.singletons = make(map[string]bool)
			}
			t.singletons[posAtoms[0]] = true
			continue
		}
		subsumed := false
		for _, k := range posAtoms {
			if t.singletons[k] {
				subsumed = true
				break
			}
		}
		if subsumed {
			continue
		}
		var sb strings.Builder
		for _, k := range posAtoms {
			sb.WriteString(strconv.Itoa(len(k)))
			sb.WriteByte(':')
			sb.WriteString(k)
		}
		sig := sb.String()
		if t.seenMulti[sig] {
			continue
		}
		if t.seenMulti == nil {
			t.seenMulti = make(map[string]bool)
		}
		t.seenMulti[sig] = true
		if t.byAnchor == nil {
			t.byAnchor = make(map[string][][]string)
		}
		anchor := posAtoms[0]
		bestLen := len(t.byAnchor[anchor])
		for _, k := range posAtoms[1:] {
			if l := len(t.byAnchor[k]); l < bestLen {
				anchor = k
				bestLen = l
			}
		}
		t.byAnchor[anchor] = append(t.byAnchor[anchor], posAtoms)
	}
}

func (t *haproxyPhaseTrivialState) targetTriviallySAT(target haproxyRuleInput) bool {
	if !t.eligible || target.epochs.mutExhausted || target.ctx == nil {
		return false
	}
	polarity, branches, hasCond := haproxyRuleCondition(target)
	if !hasCond || len(branches) == 0 {
		return false
	}
	type resolvedTerm struct {
		key     string
		negated bool
	}
	resolved := make([][]resolvedTerm, len(branches))
	for i, br := range branches {
		if len(br) == 0 {
			return false
		}
		rbr := make([]resolvedTerm, len(br))
		for j, term := range br {
			key, ok := haproxySimplePureSymbolicAtomKey(term, target.ctx, target.epochs)
			if !ok {
				return false
			}
			rbr[j] = resolvedTerm{key: key, negated: term.negated}
		}
		resolved[i] = rbr
	}
	if polarity == "if" {
		for _, rbr := range resolved {
			pos := make(map[string]bool, len(rbr))
			neg := make(map[string]bool, len(rbr))
			branchOK := true
			for _, rt := range rbr {
				if !rt.negated {
					if t.singletons[rt.key] || neg[rt.key] {
						branchOK = false
						break
					}
					pos[rt.key] = true
				} else {
					if pos[rt.key] {
						branchOK = false
						break
					}
					neg[rt.key] = true
				}
			}
			if branchOK && len(pos) >= 2 && len(t.byAnchor) > 0 {
				for k := range pos {
					for _, bAtoms := range t.byAnchor[k] {
						if len(bAtoms) > len(pos) {
							continue
						}
						allInPos := true
						for _, ba := range bAtoms {
							if !pos[ba] {
								allInPos = false
								break
							}
						}
						if allInPos {
							branchOK = false
							break
						}
					}
					if !branchOK {
						break
					}
				}
			}
			if branchOK {
				return true
			}
		}
		return false
	}
	if polarity == "unless" {
		for _, rbr := range resolved {
			hasPos := false
			for _, rt := range rbr {
				if !rt.negated {
					hasPos = true
					break
				}
			}
			if !hasPos {
				return false
			}
		}
		return true
	}
	return false
}

type haproxyUseBackendRule struct {
	backendName string
	isDynamic   bool
	fromFormat  bool
	parts       []haproxyBackendExprPart
	rest        []haproxyTok
}

func remapHAProxyTableName(raw, fromSection, toSection string) string {
	actual := strings.TrimSpace(raw)
	if actual == "" {
		actual = strings.TrimSpace(fromSection)
	}
	if actual != "" && actual == strings.TrimSpace(toSection) {
		return ""
	}
	return actual
}

func haproxyApplyPhaseMutation(
	act haproxyMutationAction,
	phaseShortCircuits []haproxyPhase4Rule,
	phaseBlockerInputs []haproxyRuleInput,
	phaseTriv *haproxyPhaseTrivialState,
	phaseAllowedRates map[haproxyRateFetch][]haproxyRateInterval,
	ctx *haproxyEvalContext,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
	zeroCanonFetch func(haproxyRateFetch) bool,
	epochs *haproxyMutationEpochs,
	crossPhaseEpochs *haproxyMutationEpochs,
	slotBinds haproxySlotBindSnap,
	nextCWID *int,
	sectionPrepWork *int,
) {
	hasNonTerm := haproxyHasNonTerminalRule(phaseShortCircuits)
	if act.condRest == nil {
		epochs.applyUncond(act)
		if crossPhaseEpochs != nil {
			if !hasNonTerm {
				crossPhaseEpochs.applyUncond(act)
			} else {
				crossPhaseEpochs.applyOpaque(act)
			}
		}
		return
	}
	mPol, mCond, hasMCond := findHAProxyActionCondition(act.condRest)
	if !hasMCond {
		epochs.applyUncond(act)
		if crossPhaseEpochs != nil {
			if !hasNonTerm {
				crossPhaseEpochs.applyUncond(act)
			} else {
				crossPhaseEpochs.applyOpaque(act)
			}
		}
		return
	}
	if haproxyConditionIsAlwaysFalse(mPol, mCond, ctx.sectionACLs, ctx.defaultsACLs, ctx.canon, fetchState) ||
		haproxyConditionIsShadowed(mPol, mCond, ctx.sectionACLs, ctx.defaultsACLs, ctx.canon, phaseAllowedRates, fetchState) {
		return
	}
	target := haproxyRuleInput{
		hasParsedCond:  true,
		polarity:       mPol,
		condTokens:     mCond,
		ctx:            ctx,
		fetchState:     fetchState,
		zeroCanonFetch: zeroCanonFetch,
		epochs:         *epochs,
		slotBinds:      slotBinds,
	}
	if sectionPrepWork != nil && *sectionPrepWork > haproxyMaxSectionSATPrepWork {
		return
	}
	if phaseTriv == nil || !phaseTriv.targetTriviallySAT(target) {
		if haproxyEvalSinglePhaseRule(phaseBlockerInputs, &target, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork) == haproxySATFalse {
			return
		}
	}
	if haproxyConditionIsUnconditionallyTrue(mPol, mCond, ctx.sectionACLs, ctx.defaultsACLs, ctx.canon, fetchState) {
		epochs.applyUncond(act)
		if crossPhaseEpochs != nil {
			if !hasNonTerm {
				crossPhaseEpochs.applyUncond(act)
			} else {
				crossPhaseEpochs.applyOpaque(act)
			}
		}
		return
	}
	cwID := *nextCWID
	*nextCWID++
	epochs.applyCond(act, cwID, slotBinds, ctx, fetchState, zeroCanonFetch, mPol, mCond)
	if crossPhaseEpochs != nil {
		if !hasNonTerm {
			crossPhaseEpochs.applyCond(act, cwID, slotBinds, ctx, fetchState, zeroCanonFetch, mPol, mCond)
		} else {
			crossPhaseEpochs.applyOpaque(act)
		}
	}
}

func haproxyGPCIncCandidateKeys(slotBinds haproxySlotBindSnap, slot int, gpcRate string) []haproxyTableKey {
	var out []haproxyTableKey
	seen := make(map[haproxyTableKey]bool)
	n := slotBinds.len(slot)
	for i := 0; i < n; i++ {
		ev := slotBinds.at(slot, i)
		if !ev.rates[gpcRate] {
			continue
		}
		tk := haproxyTableKey{tableName: ev.globalTable, trackKey: ev.trackKey}
		if !seen[tk] {
			seen[tk] = true
			out = append(out, tk)
		}
	}
	return out
}

type haproxyStickWrite struct {
	tbl        string
	hasCond    bool
	polarity   string
	condTokens []string
}

func findHAProxyStickCondition(rest []haproxyTok) (polarity string, condTokens []string, hasCond bool) {
	// `stick <on|store-request|store-response> <pattern> [table <name>] [if|unless <cond>]`
	for i := 2; i < len(rest); i++ {
		lower := strings.ToLower(strings.TrimSpace(rest[i].text))
		if lower == "table" {
			i++
			continue
		}
		if lower == "if" || lower == "unless" {
			return lower, haproxyTokTexts(rest[i+1:]), true
		}
	}
	return "", nil, false
}

func collectHAProxyStickDirectives(blk haproxySectionBlock, hasLocal bool, namedStickTableExists map[string]bool) []haproxyStickWrite {
	var out []haproxyStickWrite
	for idx, e := range blk.Entries {
		if e.Directive != "stick" || len(e.Args) < 2 {
			continue
		}
		sub := strings.ToLower(strings.TrimSpace(e.Args[0]))
		if sub != "on" && sub != "store-request" && sub != "store-response" {
			continue
		}
		target := ""
		for i := 1; i+1 < len(e.Args); i++ {
			if strings.EqualFold(strings.TrimSpace(e.Args[i]), "table") {
				target = strings.TrimSpace(e.Args[i+1])
				break
			}
		}
		tbl := ""
		if target == "" {
			if !hasLocal {
				continue
			}
		} else {
			if !namedStickTableExists[target] {
				continue
			}
			if hasLocal && blk.Name != "" && target == blk.Name {
				tbl = ""
			} else {
				tbl = target
			}
		}
		pol, condToks, hasCond := findHAProxyStickCondition(blk.EntryTokens[idx])
		out = append(out, haproxyStickWrite{
			tbl:        tbl,
			hasCond:    hasCond,
			polarity:   pol,
			condTokens: condToks,
		})
	}
	return out
}

type haproxyBackendExprPart struct {
	isExpr bool
	text   string
}

func applyHAProxySimpleCaseConvs(val, convTail string) (string, bool) {
	tail := strings.TrimSpace(convTail)
	if tail == "" {
		return val, true
	}
	if !strings.HasPrefix(tail, ",") {
		return "", false
	}
	for _, conv := range strings.Split(tail[1:], ",") {
		switch strings.ToLower(strings.TrimSpace(conv)) {
		case "lower":
			val = strings.ToLower(val)
		case "upper":
			val = strings.ToUpper(val)
		default:
			return "", false
		}
	}
	return val, true
}

func evalHAProxyConstBackendSample(inner string) (string, bool) {
	s := strings.TrimSpace(inner)
	if len(s) < 5 || !strings.EqualFold(s[:4], "str(") {
		return "", false
	}
	depth := 1
	closeIdx := -1
	for i := 4; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				closeIdx = i
			}
		}
		if closeIdx >= 0 {
			break
		}
	}
	if closeIdx < 0 {
		return "", false
	}
	return applyHAProxySimpleCaseConvs(s[4:closeIdx], s[closeIdx+1:])
}

func parseHAProxyBackendExprParts(raw string) []haproxyBackendExprPart {
	var parts []haproxyBackendExprPart
	var litBuf strings.Builder
	flushLit := func() {
		if litBuf.Len() == 0 {
			return
		}
		parts = append(parts, haproxyBackendExprPart{isExpr: false, text: litBuf.String()})
		litBuf.Reset()
	}
	i := 0
	for i < len(raw) {
		pct := strings.IndexByte(raw[i:], '%')
		if pct < 0 {
			litBuf.WriteString(raw[i:])
			break
		}
		if pct > 0 {
			litBuf.WriteString(raw[i : i+pct])
		}
		i += pct
		if i+1 >= len(raw) {
			litBuf.WriteByte('%')
			break
		}
		if raw[i+1] == '%' {
			litBuf.WriteByte('%')
			i += 2
			continue
		}
		if raw[i+1] != '[' {
			flushLit()
			parts = append(parts, haproxyBackendExprPart{isExpr: true, text: raw[i : i+2]})
			i += 2
			continue
		}
		j := i + 2
		parenDepth := 0
		closed := false
		for j < len(raw) {
			if raw[j] == '\\' && j+1 < len(raw) {
				j += 2
				continue
			}
			switch raw[j] {
			case '(':
				parenDepth++
			case ')':
				if parenDepth > 0 {
					parenDepth--
				}
			case ']':
				if parenDepth == 0 {
					closed = true
				}
			}
			if closed {
				break
			}
			j++
		}
		if !closed {
			flushLit()
			parts = append(parts, haproxyBackendExprPart{isExpr: true, text: raw[i:]})
			break
		}
		inner := strings.TrimSpace(raw[i+2 : j])
		if lit, ok := evalHAProxyConstBackendSample(inner); ok {
			litBuf.WriteString(lit)
		} else {
			flushLit()
			parts = append(parts, haproxyBackendExprPart{isExpr: true, text: inner})
		}
		i = j + 1
	}
	flushLit()
	return parts
}

func resolveHAProxyStaticBackendExpr(raw string) (name string, isStatic, fromFormat bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, false
	}
	if !strings.Contains(s, "%") {
		return s, true, false
	}
	parts := parseHAProxyBackendExprParts(s)
	if len(parts) == 0 {
		return "", true, true
	}
	if len(parts) == 1 && !parts[0].isExpr {
		return strings.TrimSpace(parts[0].text), true, true
	}
	return "", false, true
}

func haproxyBackendPartsCanMatch(parts []haproxyBackendExprPart, beName string) bool {
	if beName == "" || len(parts) == 0 {
		return false
	}
	if len(parts) == 1 && !parts[0].isExpr {
		return parts[0].text == beName
	}
	rem := beName
	start := 0
	end := len(parts)
	if !parts[0].isExpr {
		if !strings.HasPrefix(rem, parts[0].text) {
			return false
		}
		rem = rem[len(parts[0].text):]
		start = 1
	}
	if end > start && !parts[end-1].isExpr {
		if !strings.HasSuffix(rem, parts[end-1].text) {
			return false
		}
		rem = rem[:len(rem)-len(parts[end-1].text)]
		end--
	}
	for k := start; k < end; k++ {
		if parts[k].isExpr {
			continue
		}
		idx := strings.Index(rem, parts[k].text)
		if idx < 0 {
			return false
		}
		rem = rem[idx+len(parts[k].text):]
	}
	return true
}

func resolveHAProxySampleAtEpochs(expr string, ep haproxyMutationEpochs) (val string, resolved bool) {
	s := strings.TrimSpace(expr)
	if s == "" || strings.HasPrefix(s, "%") {
		return "", false
	}
	// Split base sample fetch from optional trailing converters (e.g. req.hdr(X-Pool),lower).
	i := 0
	parenDepth := 0
	convIdx := -1
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) {
			i += 2
			continue
		}
		switch s[i] {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case ',':
			if parenDepth == 0 {
				convIdx = i
			}
		}
		if convIdx >= 0 {
			break
		}
		i++
	}
	baseExpr := s
	convTail := ""
	if convIdx >= 0 {
		baseExpr = strings.TrimSpace(s[:convIdx])
		convTail = s[convIdx:]
	}
	ff := haproxyParseFetchField(baseExpr)
	if ff.hasConv {
		return "", false
	}
	var rawVal string
	haveVal := false
	switch {
	case (ff.fetchName == "hdr" || ff.fetchName == "req.hdr") && ff.hdrName != "" && !ff.hdrHasOcc:
		if kh, ok := ep.knownHdr(ff.hdrName); ok {
			switch {
			case kh.deleted:
				rawVal = ""
				haveVal = true
			case kh.hasLastLine():
				rawVal = haproxyLastHeaderCommaItem(kh.lastLine())
				haveVal = true
			case kh.hasVal:
				rawVal = haproxyLastHeaderCommaItem(kh.val)
				haveVal = true
			}
		}
	case (ff.fetchName == "fhdr" || ff.fetchName == "req.fhdr") && ff.hdrName != "" && !ff.hdrHasOcc:
		if kh, ok := ep.knownHdr(ff.hdrName); ok {
			switch {
			case kh.deleted:
				rawVal = ""
				haveVal = true
			case kh.hasLastLine():
				rawVal = kh.lastLine()
				haveVal = true
			case kh.hasVal:
				rawVal = kh.val
				haveVal = true
			}
		}
	case ff.fetchName == "var" && ff.varName != "":
		if ep.isUninitTxnVar(ff.varName) {
			rawVal = ""
			haveVal = true
		} else if kv, ok := ep.knownVar(ff.varName); ok {
			switch {
			case kv.deleted:
				rawVal = ""
				haveVal = true
			case kv.hasVal:
				rawVal = kv.val
				haveVal = true
			}
		}
	case ff.fetchName == "path" && ep.hasKnownPath:
		rawVal = ep.knownPath
		haveVal = true
	case ff.fetchName == "method" && ep.hasKnownMethod:
		rawVal = ep.knownMethod
		haveVal = true
	}
	if !haveVal {
		return "", false
	}
	return applyHAProxySimpleCaseConvs(rawVal, convTail)
}

func resolveHAProxyBackendPartsAtEpochs(parsed []haproxyBackendExprPart, ep haproxyMutationEpochs, maxKnownLen int) (parts []haproxyBackendExprPart, allResolved bool, resolvedVal string) {
	var out []haproxyBackendExprPart
	var litBuf strings.Builder
	flushLit := func() {
		if litBuf.Len() == 0 {
			return
		}
		out = append(out, haproxyBackendExprPart{isExpr: false, text: litBuf.String()})
		litBuf.Reset()
	}
	knownBytes := 0
	hasExpr := false
	for _, p := range parsed {
		var lit string
		if !p.isExpr {
			lit = p.text
		} else if val, ok := resolveHAProxySampleAtEpochs(p.text, ep); ok {
			lit = val
		} else {
			flushLit()
			hasExpr = true
			out = append(out, p)
			continue
		}
		if lit == "" {
			continue
		}
		knownBytes += len(lit)
		if maxKnownLen > 0 && knownBytes > maxKnownLen {
			// Exceeds every known backend name in the config; guaranteed to resolve
			// to a missing backend name (triggering fallback to default_backend).
			return nil, true, ""
		}
		litBuf.WriteString(lit)
	}
	flushLit()
	if !hasExpr {
		if len(out) == 0 {
			return nil, true, ""
		}
		return out, true, strings.TrimSpace(out[0].text)
	}
	return out, false, ""
}

type haproxySimpleRoutingInfo struct {
	sig       string
	isDynamic bool
}

func haproxySimpleRoutingKey(blk haproxySectionBlock, defaultsGen int, namedStickTableExists map[string]bool) (haproxySimpleRoutingInfo, bool) {
	if blk.Name != "" && namedStickTableExists[blk.Name] {
		return haproxySimpleRoutingInfo{}, false
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "d%d", defaultsGen)
	var defaultBE string
	hasRoute := false
	isDyn := false
	for idx, e := range blk.Entries {
		if _, _, okPhase := haproxyPhaseOrder(e.Directive, e.Args); okPhase {
			return haproxySimpleRoutingInfo{}, false
		}
		switch e.Directive {
		case "stick-table", "acl", "stick":
			return haproxySimpleRoutingInfo{}, false
		case "default_backend":
			if len(e.Args) < 1 {
				return haproxySimpleRoutingInfo{}, false
			}
			defaultBE = strings.TrimSpace(e.Args[0])
			if defaultBE != "" {
				hasRoute = true
			}
		case "use_backend":
			if len(e.Args) < 1 {
				return haproxySimpleRoutingInfo{}, false
			}
			raw := strings.TrimSpace(e.Args[0])
			if raw == "" {
				continue
			}
			hasRoute = true
			if staticName, isStatic, fromFormat := resolveHAProxyStaticBackendExpr(raw); isStatic {
				if fromFormat {
					sb.WriteString("\x00uf:")
				} else {
					sb.WriteString("\x00us:")
				}
				sb.WriteString(staticName)
			} else {
				isDyn = true
				sb.WriteString("\x00ud:")
				sb.WriteString(raw)
			}
			for _, tok := range blk.EntryTokens[idx][1:] {
				sb.WriteByte('\x01')
				sb.WriteString(tok.text)
			}
		}
	}
	if !hasRoute {
		return haproxySimpleRoutingInfo{}, false
	}
	if defaultBE != "" {
		sb.WriteString("\x00def:")
		sb.WriteString(defaultBE)
	}
	return haproxySimpleRoutingInfo{sig: sb.String(), isDynamic: isDyn}, true
}

// collectHAProxySyntacticTableWriters performs a fast O(entries) phase-aware scan
// returning the existing named stick-tables that `blk` might populate directly,
// which of those are unconditional direct writes before any phase blocking rules,
// and whether an unconditional terminal denial kills all requests before routing.
func collectHAProxySyntacticTableWriters(blk haproxySectionBlock, namedStickTableExists map[string]bool) (writers []string, uncondDirect map[string]bool, reqDead bool) {
	hasLocal := false
	for _, e := range blk.Entries {
		if e.Directive == "stick-table" {
			hasLocal = true
			break
		}
	}
	var seen map[string]bool
	mark := func(tbl string, isUncond bool) {
		if tbl == "" || !namedStickTableExists[tbl] {
			return
		}
		if seen == nil {
			seen = make(map[string]bool)
		}
		if !seen[tbl] {
			seen[tbl] = true
			writers = append(writers, tbl)
		}
		if isUncond {
			if uncondDirect == nil {
				uncondDirect = make(map[string]bool)
			}
			uncondDirect[tbl] = true
		}
	}
	anyPriorBlocking := false
	for phase := 1; phase <= 4 && !reqDead; phase++ {
		phaseDead := false
		phaseHadNonTerm := false
		phaseHadBlocking := false
		for idx, e := range blk.Entries {
			p, actionIdx, okPhase := haproxyPhaseOrder(e.Directive, e.Args)
			if !okPhase || p != phase {
				continue
			}
			if phaseDead {
				break
			}
			action := strings.ToLower(e.Args[actionIdx])
			rest := blk.EntryTokens[idx][actionIdx+1:]
			isSC := isHAProxyPhaseShortCircuit(phase, action)
			isDeny := isHAProxyPhaseDenyAction(phase, action)
			if isSC || isDeny {
				phaseHadBlocking = true
				anyPriorBlocking = true
				isTerm := isDeny || (phase == 4 && (action == "return" || action == "redirect"))
				_, _, hasCond := findHAProxyActionCondition(rest)
				if !hasCond {
					phaseDead = true
					if isTerm && !phaseHadNonTerm {
						reqDead = true
					}
				} else if !isTerm {
					phaseHadNonTerm = true
				}
				continue
			}
			if _, okSlot := parseHAProxyTrackSCSlot(action); okSlot {
				rawKey, tbl, hasCond, _, _, okArgs := parseHAProxyTrackSCArgs(rest)
				if !okArgs {
					continue
				}
				isUncond := !anyPriorBlocking && !phaseHadBlocking && !hasCond &&
					classifyHAProxyTrackKeyAvail(rawKey, haproxyMutationEpochs{}) == haproxyKeyAlwaysPresent
				if tbl == "" {
					if hasLocal && blk.Name != "" {
						mark(blk.Name, isUncond)
					}
				} else {
					mark(tbl, isUncond)
				}
			}
		}
	}
	if !reqDead {
		for idx, e := range blk.Entries {
			if e.Directive != "stick" || len(e.Args) < 2 {
				continue
			}
			sub := strings.ToLower(strings.TrimSpace(e.Args[0]))
			if sub != "on" && sub != "store-request" && sub != "store-response" {
				continue
			}
			target := ""
			for i := 1; i+1 < len(e.Args); i++ {
				if strings.EqualFold(strings.TrimSpace(e.Args[i]), "table") {
					target = strings.TrimSpace(e.Args[i+1])
					break
				}
			}
			if target == "" && hasLocal && blk.Name != "" {
				target = blk.Name
			}
			_, _, hasCond := findHAProxyStickCondition(blk.EntryTokens[idx])
			mark(target, !anyPriorBlocking && !hasCond)
		}
	}
	return writers, uncondDirect, reqDead
}

func collectHAProxyReferencedTables(
	blk haproxySectionBlock,
	hasLocalStickTable bool,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	namedStickTableExists map[string]bool,
) map[string]bool {
	out := make(map[string]bool)
	add := func(tbl string) {
		if tbl != "" && namedStickTableExists[tbl] {
			out[tbl] = true
		}
	}
	if hasLocalStickTable && blk.Name != "" {
		add(blk.Name)
	}
	for _, acl := range sectionACLs {
		for _, p := range acl.ratePreds {
			add(p.fetch.tableName)
		}
	}
	for _, acl := range defaultsACLs {
		for _, p := range acl.ratePreds {
			add(p.fetch.tableName)
		}
	}
	for _, e := range blk.Entries {
		for i, a := range e.Args {
			if strings.EqualFold(strings.TrimSpace(a), "table") && i+1 < len(e.Args) {
				add(strings.TrimSpace(e.Args[i+1]))
			}
			open := strings.IndexByte(a, '(')
			closeIdx := strings.LastIndexByte(a, ')')
			if open >= 0 && closeIdx > open {
				inner := a[open+1 : closeIdx]
				if comma := strings.LastIndexByte(inner, ','); comma >= 0 {
					add(strings.TrimSpace(inner[comma+1:]))
				} else {
					add(strings.TrimSpace(inner))
				}
			}
		}
	}
	return out
}

func verifyHAProxySectionTableWriters(
	blkIdx int,
	blk haproxySectionBlock,
	defaultsACLs map[string]haproxyNamedACL,
	defaultsHasFilter bool,
	namedStickTables map[string]map[string]bool,
	namedStickTableExists map[string]bool,
	namedStickTableSpecs map[string]haproxyStickTableKeySpec,
	backendBlocks map[string][]haproxyBackendInfo,
	backendTargetExists map[string]bool,
	maxBackendNameLen int,
	backendSyntacticWriters map[string][]string,
	dynTargetBackends map[string]bool,
	hasExternalWriter func(curBlkIdx int, targetNamedTbl string, callerSkippedActive *bool, callerBudgetExhausted *bool, callerIncomplete *bool) bool,
	budget int,
) (written map[string]bool, depSkippedActive bool, sharedBudgetExhausted bool, candIncomplete bool, usedPrep int) {
	if budget <= 0 {
		return nil, false, true, false, 0
	}
	hasLocalStickTable := false
	localStoredRates := make(map[string]bool)
	var localStickTableSpec haproxyStickTableKeySpec
	sectionACLs := make(map[string]haproxyNamedACL)
	for _, e := range blk.Entries {
		switch e.Directive {
		case "stick-table":
			hasLocalStickTable = true
			localStickTableSpec = parseHAProxyStickTableKeySpec(e.Args)
			for r := range haproxyStickTableStoredRateTypes(e.Args) {
				localStoredRates[r] = true
			}
		case "acl":
			if len(e.Args) >= 2 {
				recordHAProxyNamedACL(sectionACLs, e.Args[0], e.Args[1:])
			}
		}
	}
	childBudgetExhausted := false
	childIncomplete := false
	externalHasEntry := func(globalTbl string) bool {
		if hasExternalWriter == nil {
			return false
		}
		targetTbl := globalTbl
		if targetTbl == "" {
			if !hasLocalStickTable || blk.Name == "" {
				return false
			}
			targetTbl = blk.Name
		}
		return hasExternalWriter(blkIdx, targetTbl, &depSkippedActive, &childBudgetExhausted, &childIncomplete)
	}
	initPrep := 0
	if budget < haproxyMaxSectionSATPrepWork {
		initPrep = haproxyMaxSectionSATPrepWork - budget
	}
	localPrepWork := initPrep
	mutWrites := 0
	secHadSATUnknown := false
	_, everTrackedEntryTables, _, _, secBudgetExhausted := collectHAProxySectionReachability(
		blk, hasLocalStickTable, localStoredRates, localStickTableSpec,
		sectionACLs, defaultsACLs, defaultsHasFilter,
		namedStickTables, namedStickTableExists, namedStickTableSpecs, externalHasEntry, backendBlocks,
		backendTargetExists, maxBackendNameLen, backendSyntacticWriters, dynTargetBackends,
		&localPrepWork, &mutWrites, &secHadSATUnknown,
	)
	usedPrep = (localPrepWork - initPrep) + mutWrites + 1
	sharedBudgetExhausted = secBudgetExhausted || childBudgetExhausted
	candIncomplete = secHadSATUnknown || childIncomplete
	if len(everTrackedEntryTables) == 0 {
		return nil, depSkippedActive, sharedBudgetExhausted, candIncomplete, usedPrep
	}
	written = make(map[string]bool, len(everTrackedEntryTables))
	for tbl := range everTrackedEntryTables {
		if tbl == "" {
			if hasLocalStickTable && blk.Name != "" {
				written[blk.Name] = true
			}
		} else {
			written[tbl] = true
		}
	}
	return written, depSkippedActive, sharedBudgetExhausted, candIncomplete, usedPrep
}

func collectHAProxySectionReachability(
	blk haproxySectionBlock,
	hasLocalStickTable bool,
	localStoredRates map[string]bool,
	localStickTableSpec haproxyStickTableKeySpec,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	defaultsHasFilter bool,
	namedStickTables map[string]map[string]bool,
	namedStickTableExists map[string]bool,
	namedStickTableSpecs map[string]haproxyStickTableKeySpec,
	externalTableHasEntry func(globalTbl string) bool,
	backendBlocks map[string][]haproxyBackendInfo,
	backendTargetExists map[string]bool,
	maxBackendNameLen int,
	backendSyntacticWriters map[string][]string,
	dynTargetBackends map[string]bool,
	sectionPrepWork *int,
	sectionMutWrites *int,
	hadSATUnknown *bool,
) (
	everTrackedTables map[string]map[string]bool,
	everTrackedEntryTables map[string]bool,
	everGPCIncTables map[string]map[string]bool,
	everGPCIncKeys map[haproxyTableKey]map[string]bool,
	budgetExhausted bool,
) {
	everTrackedTables = make(map[string]map[string]bool)
	everTrackedEntryTables = make(map[string]bool)
	everGPCIncSlots := make(map[int]map[string]bool)
	everGPCIncTables = make(map[string]map[string]bool)
	everGPCIncKeys = make(map[haproxyTableKey]map[string]bool)

	isSectionBudgetBlown := func() bool {
		return sectionPrepWork != nil && *sectionPrepWork > haproxyMaxSectionSATPrepWork
	}
	noteSATRes := func(res haproxySATResult) haproxySATResult {
		if res == haproxySATUnknown && hadSATUnknown != nil {
			*hadSATUnknown = true
		}
		return res
	}

	const unnamedFrontSentinel = "\x00unnamed_frontend"
	const unnamedBackSentinel = "\x00unnamed_backend"

	// Record `default_backend` first (HAProxy applies it regardless of line order),
	// then ordered `use_backend` rules in this section.
	var feUseBackends []haproxyUseBackendRule
	var feDefaultBackend string
	for _, e := range blk.Entries {
		if e.Directive == "default_backend" && len(e.Args) >= 1 {
			if name := strings.TrimSpace(e.Args[0]); name != "" {
				feDefaultBackend = name
			}
		}
	}
	refBackendsSet := make(map[string]bool)
	for idx, e := range blk.Entries {
		if e.Directive != "use_backend" || len(e.Args) < 1 {
			continue
		}
		rawName := strings.TrimSpace(e.Args[0])
		if rawName == "" {
			continue
		}
		if staticName, isStatic, fromFormat := resolveHAProxyStaticBackendExpr(rawName); isStatic {
			feUseBackends = append(feUseBackends, haproxyUseBackendRule{
				backendName: staticName,
				isDynamic:   false,
				fromFormat:  fromFormat,
				rest:        blk.EntryTokens[idx][1:],
			})
			if staticName != "" && (!fromFormat || backendTargetExists[staticName]) {
				refBackendsSet[staticName] = true
			}
		} else {
			parts := parseHAProxyBackendExprParts(rawName)
			feUseBackends = append(feUseBackends, haproxyUseBackendRule{
				backendName: rawName,
				isDynamic:   true,
				fromFormat:  true,
				parts:       parts,
				rest:        blk.EntryTokens[idx][1:],
			})
			if dynTargetBackends != nil {
				for beName := range dynTargetBackends {
					if haproxyBackendPartsCanMatch(parts, beName) {
						refBackendsSet[beName] = true
					}
				}
			} else {
				for beName := range backendSyntacticWriters {
					if haproxyBackendPartsCanMatch(parts, beName) {
						refBackendsSet[beName] = true
					}
				}
			}
		}
	}
	if feDefaultBackend != "" {
		refBackendsSet[feDefaultBackend] = true
	}
	refBackends := make([]string, 0, len(refBackendsSet))
	for name := range refBackendsSet {
		refBackends = append(refBackends, name)
	}
	sort.Strings(refBackends)
	feStickWrites := collectHAProxyStickDirectives(blk, hasLocalStickTable, namedStickTableExists)
	needPhaseHistory := len(refBackends) > 0 || len(feStickWrites) > 0

	for iter := 0; iter < 4; iter++ {
		changed := false
		globalBoundSlots := make(map[int]bool)
		uncondTrackedKeys := make(map[haproxyTableKey]bool)
		preCanon := newHAProxyFetchCanon(blk.Name)
		feTableStoresRate := func(rawTableName, rateType string) (bool, bool) {
			cTbl := preCanon.canonTable(rawTableName)
			if cTbl == "" {
				return hasLocalStickTable, localStoredRates[rateType]
			}
			return namedStickTableExists[cTbl], namedStickTables[cTbl][rateType]
		}
		trackedSlotsSoFar := make(map[int]map[string]bool)
		trackedTablesSoFar := make(map[string]map[string]bool)
		trackedEntryTablesSoFar := make(map[string]bool)
		feTableHasAnyEntry := func(globalTbl string) bool {
			return everTrackedEntryTables[globalTbl] || trackedEntryTablesSoFar[globalTbl] || (externalTableHasEntry != nil && externalTableHasEntry(globalTbl))
		}
		feTableKeySpec := func(globalTbl string) haproxyStickTableKeySpec {
			if globalTbl == "" {
				return localStickTableSpec
			}
			return namedStickTableSpecs[globalTbl]
		}
		feCtx := &haproxyEvalContext{
			sectionACLs:       sectionACLs,
			defaultsACLs:      defaultsACLs,
			canon:             preCanon,
			aclScope:          "fe:",
			tableStoresRate:   feTableStoresRate,
			tableKeySpec:      feTableKeySpec,
			tableHasAnyEntry:  feTableHasAnyEntry,
			knownBackend:      func(name string) bool { return backendTargetExists[name] },
			maxBackendNameLen: maxBackendNameLen,
		}
		feSlotBinds := newHAProxySlotBindStore()
		nextBindEventID := 1
		nextSCRuleID := 1
		nextCWID := 1
		feEpochs := newHAProxyMutationEpochs(sectionMutWrites)
		feCrossPhaseEpochs := newHAProxyMutationEpochs(sectionMutWrites)
		if (blk.Kind == "frontend" || blk.Kind == "listen") && !defaultsHasFilter && !haproxySectionHasFilterDirective(blk) {
			feEpochs.txnVarsInitiallyAbsent = true
			feCrossPhaseEpochs.txnVarsInitiallyAbsent = true
		}

		preZeroCanonFetch := func(cf haproxyRateFetch) bool {
			if !everTrackedTables[cf.tableName][cf.rateType] && !trackedTablesSoFar[cf.tableName][cf.rateType] {
				return true
			}
			if cf.rateType == "gpc0_rate" || cf.rateType == "gpc1_rate" {
				if cf.trackKey != "" {
					return !everGPCIncKeys[haproxyTableKey{tableName: cf.tableName, trackKey: cf.trackKey}][cf.rateType]
				}
				return !everGPCIncTables[cf.tableName][cf.rateType]
			}
			return false
		}
		preFetchState := func(raw haproxyRateFetch) haproxyFetchConstState {
			snap := feSlotBinds.snapshot()
			if st, ok := feCtx.unstoredFetchState(raw, snap, feEpochs); ok {
				return st
			}
			if raw.usesSlot {
				n := snap.len(raw.slot)
				if n == 0 {
					return haproxyFetchUnavailable
				}
				if raw.tableName == "" && !trackedSlotsSoFar[raw.slot][raw.rateType] {
					return haproxyFetchUnavailable
				}
				alwaysZeroWhenBound := false
				if raw.tableName != "" {
					cTbl := preCanon.canonTable(raw.tableName)
					if !everTrackedTables[cTbl][raw.rateType] && !trackedTablesSoFar[cTbl][raw.rateType] {
						alwaysZeroWhenBound = true
					} else if raw.rateType == "gpc0_rate" || raw.rateType == "gpc1_rate" {
						alwaysZeroWhenBound = true
						if len(everGPCIncKeys) > 0 {
							for i := 0; i < n; i++ {
								ev := snap.at(raw.slot, i)
								if everGPCIncKeys[haproxyTableKey{tableName: cTbl, trackKey: ev.trackKey}][raw.rateType] {
									alwaysZeroWhenBound = false
									break
								}
							}
						}
					}
				} else if raw.rateType == "gpc0_rate" || raw.rateType == "gpc1_rate" {
					alwaysZeroWhenBound = true
					if len(everGPCIncKeys) > 0 {
						for i := 0; i < n; i++ {
							ev := snap.at(raw.slot, i)
							if ev.rates[raw.rateType] && everGPCIncKeys[haproxyTableKey{tableName: ev.globalTable, trackKey: ev.trackKey}][raw.rateType] {
								alwaysZeroWhenBound = false
								break
							}
						}
					}
				}
				if alwaysZeroWhenBound {
					if preCanon.slotUncondBound[raw.slot] && (raw.tableName != "" || snap.allEventsStoreRate(raw.slot, raw.rateType)) {
						return haproxyFetchZero
					}
					return haproxyFetchCondZero
				}
				return haproxyFetchDynamic
			}
			if preZeroCanonFetch(preCanon.canonicalize(raw)) {
				return haproxyFetchZero
			}
			return haproxyFetchDynamic
		}

		var frontendEarlyChains [][]haproxyPhase4Rule
		var frontendPhase4Rules []haproxyPhase4Rule
		reqTerminated := false
		for phase := 1; phase <= 4 && !reqTerminated; phase++ {
			feSlotBinds.setPhase(phase)
			phaseStopped := false
			phaseBoundSlots := make(map[int]bool, len(globalBoundSlots))
			for s, v := range globalBoundSlots {
				if v {
					phaseBoundSlots[s] = true
				}
			}
			preCanon.syncUncondBound(phaseBoundSlots)
			phaseAllowedRates := make(map[haproxyRateFetch][]haproxyRateInterval)
			var phaseShortCircuits []haproxyPhase4Rule
			var phaseBlockerInputs []haproxyRuleInput
			phaseTriv := newHAProxyPhaseTrivialState()
			var phaseChain []haproxyPhase4Rule
			phaseChainHasTerminal := false
			checkedShortCircuitsLen := 0
			for idx, e := range blk.Entries {
				p, actionIdx, okPhase := haproxyPhaseOrder(e.Directive, e.Args)
				if !okPhase || p != phase {
					continue
				}
				if feEpochs.mutExhausted || feCrossPhaseEpochs.mutExhausted || isSectionBudgetBlown() {
					return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
				}
				action := strings.ToLower(e.Args[actionIdx])
				rest := blk.EntryTokens[idx][actionIdx+1:]
				if isHAProxyPhaseShortCircuit(phase, action) {
					scRule := haproxyPhase4Rule{
						id:         nextSCRuleID,
						isTerminal: phase == 4 && (action == "return" || action == "redirect"),
						rest:       rest,
						epochs:     feEpochs,
						slotBinds:  feSlotBinds.snapshot(),
					}
					preparseHAProxyPhase4Rule(&scRule)
					nextSCRuleID++
					if needPhaseHistory {
						if phase == 4 {
							frontendPhase4Rules = append(frontendPhase4Rules, scRule)
						} else {
							phaseChain = append(phaseChain, scRule)
						}
					}
					if phaseStopped {
						continue
					}
					phaseShortCircuits = append(phaseShortCircuits, scRule)
					phaseBlockerInputs = append(phaseBlockerInputs, makeHAProxySingleShortCircuitInput(scRule, feCtx, preFetchState, preZeroCanonFetch))
					phaseTriv.addBlocker(scRule, feCtx)
					if haproxyActionIsUnconditionallyTrue(rest, sectionACLs, defaultsACLs, preCanon, preFetchState) {
						phaseStopped = true
						continue
					}
					for cf, ivs := range haproxyAllowRuleMatchedIntervals(rest, sectionACLs, defaultsACLs, preCanon, preFetchState) {
						merged := haproxyNormalizeIntervals(append(phaseAllowedRates[cf], ivs...))
						phaseAllowedRates[cf] = merged
						if haproxyIntervalsCoverAll(merged) {
							phaseStopped = true
						}
					}
					continue
				}
				if isHAProxyPhaseDenyAction(phase, action) {
					if nonRateDeny, okNonRate := haproxyExtractNonRateDenyShortCircuit(rest, sectionACLs, defaultsACLs, preCanon, preFetchState); okNonRate {
						nonRateDeny.id = nextSCRuleID
						nextSCRuleID++
						nonRateDeny.epochs = feEpochs
						nonRateDeny.slotBinds = feSlotBinds.snapshot()
						wasUnparsed := nonRateDeny.parsedBranches == nil
						preparseHAProxyPhase4Rule(&nonRateDeny)
						if needPhaseHistory {
							if phase == 4 {
								frontendPhase4Rules = append(frontendPhase4Rules, nonRateDeny)
							} else {
								phaseChain = append(phaseChain, nonRateDeny)
								phaseChainHasTerminal = true
							}
						}
						if !phaseStopped {
							hadNonTerm := haproxyHasNonTerminalRule(phaseShortCircuits)
							phaseShortCircuits = append(phaseShortCircuits, nonRateDeny)
							phaseBlockerInputs = append(phaseBlockerInputs, makeHAProxySingleShortCircuitInput(nonRateDeny, feCtx, preFetchState, preZeroCanonFetch))
							phaseTriv.addBlocker(nonRateDeny, feCtx)
							if wasUnparsed {
								if haproxyActionIsUnconditionallyTrue(nonRateDeny.rest, sectionACLs, defaultsACLs, preCanon, preFetchState) {
									phaseStopped = true
									if !hadNonTerm {
										reqTerminated = true
									}
									continue
								}
								for cf, ivs := range haproxyAllowRuleMatchedIntervals(nonRateDeny.rest, sectionACLs, defaultsACLs, preCanon, preFetchState) {
									merged := haproxyNormalizeIntervals(append(phaseAllowedRates[cf], ivs...))
									phaseAllowedRates[cf] = merged
									if haproxyIntervalsCoverAll(merged) {
										phaseStopped = true
									}
								}
							} else if nonRateDeny.polarity == "if" && haproxyBranchesAreTautology(nonRateDeny.parsedBranches, sectionACLs, defaultsACLs, preCanon, preFetchState) {
								phaseStopped = true
								if !hadNonTerm {
									reqTerminated = true
								}
								continue
							}
						}
					}
					continue
				}
				if phaseStopped {
					continue
				}

				if mutAct, okMut := haproxyActionMutationInfo(action, rest); okMut {
					if len(phaseShortCircuits) >= 1 && len(phaseShortCircuits) != checkedShortCircuitsLen {
						checkedShortCircuitsLen = len(phaseShortCircuits)
						if !phaseTriv.eligible || feEpochs.mutExhausted || isSectionBudgetBlown() {
							if noteSATRes(haproxyEvalSinglePhaseRule(phaseBlockerInputs, nil, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork)) != haproxySATTrue {
								phaseStopped = true
								continue
							}
						}
					}
					var crossPhasePtr *haproxyMutationEpochs
					if len(refBackends) > 0 {
						crossPhasePtr = &feCrossPhaseEpochs
					}
					haproxyApplyPhaseMutation(
						mutAct, phaseShortCircuits, phaseBlockerInputs, &phaseTriv, phaseAllowedRates, feCtx,
						preFetchState, preZeroCanonFetch, &feEpochs, crossPhasePtr,
						feSlotBinds.snapshot(), &nextCWID, sectionPrepWork,
					)
					if feEpochs.mutExhausted || feCrossPhaseEpochs.mutExhausted || isSectionBudgetBlown() {
						return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
					}
					continue
				}

				slot, okSlot := parseHAProxyTrackSCSlot(action)
				gpcRate, gpcSlot, okGPC := parseHAProxyGPCIncAction(action)
				if !okSlot && !okGPC {
					continue
				}
				checkPhaseFallthrough := func() bool {
					if isSectionBudgetBlown() || feEpochs.mutExhausted {
						phaseStopped = true
						return false
					}
					if len(phaseShortCircuits) >= 1 && len(phaseShortCircuits) != checkedShortCircuitsLen {
						checkedShortCircuitsLen = len(phaseShortCircuits)
						if !phaseTriv.eligible {
							if noteSATRes(haproxyEvalSinglePhaseRule(phaseBlockerInputs, nil, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork)) != haproxySATTrue {
								phaseStopped = true
								return false
							}
						}
					}
					return true
				}

				if okSlot {
					if phaseBoundSlots[slot] {
						continue
					}
					rawTrackKey, rawTableName, hasCond, polarity, condTokens, okTrack := parseHAProxyTrackSCArgs(rest)
					if !okTrack {
						continue
					}
					keyAvail := classifyHAProxyTrackKeyAvail(rawTrackKey, feEpochs)
					if keyAvail == haproxyKeyAlwaysAbsent {
						continue
					}
					tbl := preCanon.canonTable(rawTableName)
					tblSpec := feTableKeySpec(tbl)
					branches := resolveHAProxyTrackKeyBranches(rawTrackKey, feEpochs, tblSpec)
					slotFetchState := func(raw haproxyRateFetch) haproxyFetchConstState {
						if raw.usesSlot && raw.slot == slot {
							return haproxyFetchUnavailable
						}
						return preFetchState(raw)
					}
					if hasCond && (haproxyConditionIsAlwaysFalse(polarity, condTokens, sectionACLs, defaultsACLs, preCanon, slotFetchState) ||
						haproxyConditionIsShadowed(polarity, condTokens, sectionACLs, defaultsACLs, preCanon, phaseAllowedRates, slotFetchState)) {
						continue
					}
					snapBinds := feSlotBinds.snapshot()
					condAlwaysTrue := !hasCond || haproxyConditionIsUnconditionallyTrue(polarity, condTokens, sectionACLs, defaultsACLs, preCanon, slotFetchState)
					singleUncond := len(branches) == 1 && !branches[0].absent && branches[0].posCW == nil && len(branches[0].negCWs) == 0
					hasAbsentBranch := false
					anyBound := false
					var stored map[string]bool
					if tbl != "" {
						stored = namedStickTables[tbl]
					} else {
						stored = localStoredRates
					}
					tblExists := (tbl == "" && hasLocalStickTable) || (tbl != "" && namedStickTableExists[tbl])
					reqKey := ""
					if keyAvail == haproxyKeyOptional {
						reqKey = rawTrackKey
					}
					for _, br := range branches {
						if br.absent {
							hasAbsentBranch = true
							continue
						}
						trackKey := br.trackKey
						needBranchSAT := hasCond || len(phaseShortCircuits) > 0 || br.posCW != nil || len(br.negCWs) > 0 || reqKey != ""
						if needBranchSAT {
							var targetPtr *haproxyRuleInput
							if hasCond || reqKey != "" || br.posCW != nil || len(br.negCWs) > 0 {
								t := haproxyRuleInput{
									hasNoCond:       !hasCond,
									hasParsedCond:   hasCond,
									polarity:        polarity,
									condTokens:      condTokens,
									ctx:             feCtx,
									fetchState:      slotFetchState,
									zeroCanonFetch:  preZeroCanonFetch,
									epochs:          feEpochs,
									slotBinds:       snapBinds,
									requireTrackKey: reqKey,
									keyPosCW:        br.posCW,
									keyNegCWs:       br.negCWs,
								}
								targetPtr = &t
							}
							needTail := true
							if hasCond || reqKey != "" || br.posCW != nil || len(br.negCWs) > 0 {
								canTriv := hasCond && reqKey == "" && br.posCW == nil && len(br.negCWs) == 0 && !isSectionBudgetBlown() && phaseTriv.targetTriviallySAT(*targetPtr)
								if canTriv {
									checkedShortCircuitsLen = len(phaseShortCircuits)
									needTail = false
								} else {
									resGen, hadRates := haproxyEvalSinglePhaseRuleWithMeta(phaseBlockerInputs, targetPtr, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork)
									noteSATRes(resGen)
									if isSectionBudgetBlown() {
										return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
									}
									if resGen != haproxySATTrue {
										if singleUncond {
											checkPhaseFallthrough()
										}
										continue
									}
									checkedShortCircuitsLen = len(phaseShortCircuits)
									needTail = hadRates
								}
							} else if !checkPhaseFallthrough() {
								continue
							}
							if needTail {
								targetKeys := map[haproxyTableKey]bool{{tableName: tbl, trackKey: trackKey}: true}
								tailInf := makeHAProxyTailInfCheck(targetKeys, uncondTrackedKeys)
								if noteSATRes(haproxyEvalSinglePhaseRule(phaseBlockerInputs, targetPtr, haproxyEvalTail, nil, tailInf, 0, nil, sectionPrepWork)) != haproxySATTrue {
									if isSectionBudgetBlown() {
										return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
									}
									continue
								}
							}
						}
						anyBound = true
						ev := haproxySlotBindEvent{
							id:              nextBindEventID,
							slot:            slot,
							tableName:       tbl,
							globalTable:     tbl,
							rawTrackKey:     rawTrackKey,
							trackKey:        trackKey,
							rates:           stored,
							hasCond:         hasCond && !condAlwaysTrue,
							polarity:        polarity,
							condTokens:      condTokens,
							priorShortCircs: haproxyFreezePhase4Rules(phaseShortCircuits),
							ctx:             feCtx,
							fetchState:      slotFetchState,
							scBaseState:     preFetchState,
							zeroCanonFetch:  preZeroCanonFetch,
							epochs:          feEpochs,
							slotBinds:       snapBinds,
							keyPosCW:        br.posCW,
							keyNegCWs:       br.negCWs,
						}
						nextBindEventID++
						feSlotBinds.appendEvent(slot, ev)
						preCanon.recordSlot(slot, tbl, trackKey)
						checkedShortCircuitsLen = 0
						if tblExists {
							trackedEntryTablesSoFar[tbl] = true
							if !everTrackedEntryTables[tbl] {
								everTrackedEntryTables[tbl] = true
								changed = true
							}
							feSlotBinds.recordTableKeyEntry(slot, haproxyTableKey{tableName: tbl, trackKey: trackKey})
							if singleUncond && condAlwaysTrue && keyAvail == haproxyKeyAlwaysPresent && snapBinds.allEventsMatchTableKey(slot, tbl, trackKey) {
								feSlotBinds.recordUncondEntry(phase, !haproxyHasNonTerminalRule(phaseShortCircuits), haproxyTableKey{tableName: tbl, trackKey: trackKey})
							}
						}
						if len(stored) == 0 {
							continue
						}
						if singleUncond && condAlwaysTrue && !haproxyHasNonTerminalRule(phaseShortCircuits) {
							uncondTrackedKeys[haproxyTableKey{tableName: tbl, trackKey: trackKey}] = true
						}
						for r := range stored {
							markHAProxyNestedBool(trackedSlotsSoFar, slot, r)
							markHAProxyNestedBool(trackedTablesSoFar, tbl, r)
							if markHAProxyNestedBool(everTrackedTables, tbl, r) {
								changed = true
							}
						}
					}
					if anyBound && condAlwaysTrue && !hasAbsentBranch && keyAvail == haproxyKeyAlwaysPresent {
						phaseBoundSlots[slot] = true
						preCanon.slotUncondBound[slot] = true
						if !haproxyHasNonTerminalRule(phaseShortCircuits) {
							globalBoundSlots[slot] = true
						}
					}
					continue
				}

				if okGPC {
					if !checkPhaseFallthrough() {
						continue
					}
					if !trackedSlotsSoFar[gpcSlot][gpcRate] {
						continue
					}
					if !haproxyActionCondIsReachable(rest, sectionACLs, defaultsACLs, preCanon, phaseAllowedRates, preFetchState) {
						continue
					}
					snapBinds := feSlotBinds.snapshot()
					for _, cand := range haproxyGPCIncCandidateKeys(snapBinds, gpcSlot, gpcRate) {
						bindReq := &haproxySlotBindAssert{
							binds:       snapBinds,
							slot:        gpcSlot,
							targetTable: cand.tableName,
							targetKey:   cand.trackKey,
						}
						if !haproxyGPCIncHasUnboundedTail(
							rest, cand.tableName, cand.trackKey, gpcRate, bindReq,
							phaseShortCircuits, feCtx, uncondTrackedKeys,
							preFetchState, preZeroCanonFetch, feEpochs, snapBinds,
							sectionPrepWork,
						) {
							if isSectionBudgetBlown() {
								return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
							}
							continue
						}
						if markHAProxyNestedBool(everGPCIncSlots, gpcSlot, gpcRate) {
							changed = true
						}
						if markHAProxyNestedBool(everGPCIncTables, cand.tableName, gpcRate) {
							changed = true
						}
						if markHAProxyNestedBool(everGPCIncKeys, cand, gpcRate) {
							changed = true
						}
					}
					continue
				}
			}
			if phase < 4 && phaseChainHasTerminal {
				frontendEarlyChains = append(frontendEarlyChains, phaseChain)
			}
		}

		if len(feStickWrites) > 0 && !reqTerminated {
			hasPhase4Terminal := false
			for _, r := range frontendPhase4Rules {
				if r.isTerminal {
					hasPhase4Terminal = true
					break
				}
			}
			var feEarlyInputs [][]haproxyRuleInput
			if len(frontendEarlyChains) > 0 {
				feEarlyInputs = make([][]haproxyRuleInput, 0, len(frontendEarlyChains))
				for _, ch := range frontendEarlyChains {
					feEarlyInputs = append(feEarlyInputs, makeHAProxyShortCircuitRuleInputs(ch, feCtx, preFetchState, preZeroCanonFetch))
				}
			}
			var p4Inputs []haproxyRuleInput
			if hasPhase4Terminal {
				p4Inputs = makeHAProxyShortCircuitRuleInputs(frontendPhase4Rules, feCtx, preFetchState, preZeroCanonFetch)
			}
			feSnap := feSlotBinds.snapshot()
			for _, sw := range feStickWrites {
				if everTrackedEntryTables[sw.tbl] {
					continue
				}
				if sw.hasCond && haproxyConditionIsAlwaysFalse(sw.polarity, sw.condTokens, sectionACLs, defaultsACLs, preCanon, preFetchState) {
					continue
				}
				var targetPtr *haproxyRuleInput
				if sw.hasCond {
					t := haproxyRuleInput{
						hasParsedCond:  true,
						polarity:       sw.polarity,
						condTokens:     sw.condTokens,
						ctx:            feCtx,
						fetchState:     preFetchState,
						zeroCanonFetch: preZeroCanonFetch,
						epochs:         feCrossPhaseEpochs,
						slotBinds:      feSnap,
					}
					targetPtr = &t
				}
				res := haproxySATTrue
				if len(feEarlyInputs) > 0 || len(p4Inputs) > 0 || targetPtr != nil {
					res = noteSATRes(haproxyEvalBackendPath(
						feEarlyInputs, p4Inputs, "", nil, "",
						feCtx, preFetchState, preZeroCanonFetch, feCrossPhaseEpochs, feSnap,
						nil, nil, targetPtr, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork,
					))
				}
				if isSectionBudgetBlown() {
					return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
				}
				if res == haproxySATTrue {
					everTrackedEntryTables[sw.tbl] = true
					changed = true
				}
			}
		}

		// Inspect reachable referenced backends (`default_backend` / `use_backend`) in a
		// single coupled frontend+routing+backend SAT model for `track-sc*` and `sc-inc-gpc*`.
		if len(refBackends) > 0 && !reqTerminated {
			preCanon.syncUncondBound(globalBoundSlots)
			feSlotBinds.setPhase(0)
			feEndSlotBinds := feSlotBinds.snapshot()
			feEarlyInputsGen := make([][]haproxyRuleInput, 0, len(frontendEarlyChains))
			for _, ch := range frontendEarlyChains {
				feEarlyInputsGen = append(feEarlyInputsGen, makeHAProxyShortCircuitRuleInputs(ch, feCtx, preFetchState, preZeroCanonFetch))
			}
			fePhase4InputsGen := makeHAProxyShortCircuitRuleInputs(frontendPhase4Rules, feCtx, preFetchState, preZeroCanonFetch)

			for _, beName := range refBackends {
				if len(backendBlocks[beName]) == 0 {
					continue
				}
				if isSectionBudgetBlown() {
					return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
				}
				if noteSATRes(haproxyEvalBackendPath(
					feEarlyInputsGen, fePhase4InputsGen, beName, feUseBackends, feDefaultBackend,
					feCtx, preFetchState, preZeroCanonFetch, feCrossPhaseEpochs, feEndSlotBinds,
					nil, nil, nil, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork,
				)) != haproxySATTrue {
					if isSectionBudgetBlown() {
						return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
					}
					continue
				}

				for _, beInfo := range backendBlocks[beName] {
					beBlk := beInfo.blk
					beHasLocalStickTable := false
					beLocalRates := make(map[string]bool)
					var beLocalStickTableSpec haproxyStickTableKeySpec
					beACLs := make(map[string]haproxyNamedACL)
					for _, e := range beBlk.Entries {
						switch e.Directive {
						case "stick-table":
							beHasLocalStickTable = true
							beLocalStickTableSpec = parseHAProxyStickTableKeySpec(e.Args)
							for r := range haproxyStickTableStoredRateTypes(e.Args) {
								beLocalRates[r] = true
							}
						case "acl":
							if len(e.Args) >= 2 {
								recordHAProxyNamedACL(beACLs, e.Args[0], e.Args[1:])
							}
						}
					}

					beGlobalBoundSlots := make(map[int]bool, len(globalBoundSlots))
					for s, b := range globalBoundSlots {
						if b {
							beGlobalBoundSlots[s] = true
						}
					}
					beTrackedSlots := make(map[int]map[string]bool, len(trackedSlotsSoFar))
					for s, rs := range trackedSlotsSoFar {
						for r := range rs {
							markHAProxyNestedBool(beTrackedSlots, s, r)
						}
					}
					beSlotBinds := feSlotBinds.fork(feEndSlotBinds)
					beEpochs := feCrossPhaseEpochs.fork()
					if beInfo.defaultsHasFilter || haproxySectionHasFilterDirective(beBlk) {
						beEpochs.txnVarsInitiallyAbsent = false
					}
					beCanon := newHAProxyFetchCanon(beBlk.Name)
					for s, tbl := range preCanon.slotTables {
						if preCanon.slotAmbiguous[s] {
							continue
						}
						remapped := remapHAProxyTableName(tbl, blk.Name, beBlk.Name)
						if tbl == "" && strings.TrimSpace(blk.Name) == "" {
							remapped = unnamedFrontSentinel
						}
						beCanon.recordSlot(s, remapped, preCanon.slotKeys[s])
					}
					for s := range preCanon.slotAmbiguous {
						beCanon.slotAmbiguous[s] = true
					}
					for s, tbls := range preCanon.slotCandidateTables {
						for tbl := range tbls {
							remapped := remapHAProxyTableName(tbl, blk.Name, beBlk.Name)
							if tbl == "" && strings.TrimSpace(blk.Name) == "" {
								remapped = unnamedFrontSentinel
							}
							markHAProxyNestedBool(beCanon.slotCandidateTables, s, remapped)
						}
					}
					beCanon.syncUncondBound(beGlobalBoundSlots)

					toFrontTable := func(beTbl string) (string, bool) {
						if beTbl == unnamedFrontSentinel {
							return "", true
						}
						if beTbl == "" && strings.TrimSpace(beBlk.Name) == "" {
							return "", false
						}
						return remapHAProxyTableName(beTbl, beBlk.Name, blk.Name), true
					}
					beTableStoresRate := func(rawTableName, rateType string) (bool, bool) {
						cTbl := beCanon.canonTable(rawTableName)
						if cTbl == "" {
							return beHasLocalStickTable, beLocalRates[rateType]
						}
						if feTbl, okFe := toFrontTable(cTbl); okFe && feTbl == "" {
							return hasLocalStickTable, localStoredRates[rateType]
						}
						return namedStickTableExists[cTbl], namedStickTables[cTbl][rateType]
					}
					beTrackedLocalEntry := false
					beTableHasAnyEntry := func(globalTbl string) bool {
						if globalTbl == unnamedBackSentinel {
							return beTrackedLocalEntry
						}
						return everTrackedEntryTables[globalTbl] || trackedEntryTablesSoFar[globalTbl] || (externalTableHasEntry != nil && externalTableHasEntry(globalTbl))
					}
					beTableKeySpec := func(globalTbl string) haproxyStickTableKeySpec {
						if globalTbl == unnamedBackSentinel {
							return beLocalStickTableSpec
						}
						return feTableKeySpec(globalTbl)
					}
					beCtx := &haproxyEvalContext{
						sectionACLs:      beACLs,
						defaultsACLs:     beInfo.defaultsACLs,
						canon:            beCanon,
						aclScope:         "be:",
						tableStoresRate:  beTableStoresRate,
						tableKeySpec:     beTableKeySpec,
						tableHasAnyEntry: beTableHasAnyEntry,
						mapFetch: func(cf haproxyRateFetch) haproxyRateFetch {
							if cf.usesSlot && cf.tableName == "" {
								return cf
							}
							if feTbl, okFe := toFrontTable(cf.tableName); okFe {
								cf.tableName = feTbl
							} else {
								cf.tableName = unnamedBackSentinel
							}
							return cf
						},
					}

					beZeroCanonFetch := func(cf haproxyRateFetch) bool {
						if cf.tableName == unnamedBackSentinel {
							if !beLocalRates[cf.rateType] {
								return true
							}
							return cf.rateType == "gpc0_rate" || cf.rateType == "gpc1_rate"
						}
						if !everTrackedTables[cf.tableName][cf.rateType] && !trackedTablesSoFar[cf.tableName][cf.rateType] {
							return true
						}
						if cf.rateType == "gpc0_rate" || cf.rateType == "gpc1_rate" {
							if cf.trackKey != "" {
								return !everGPCIncKeys[haproxyTableKey{tableName: cf.tableName, trackKey: cf.trackKey}][cf.rateType]
							}
							return !everGPCIncTables[cf.tableName][cf.rateType]
						}
						return false
					}
					beFetchState := func(raw haproxyRateFetch) haproxyFetchConstState {
						snap := beSlotBinds.snapshot()
						if st, ok := beCtx.unstoredFetchState(raw, snap, beEpochs); ok {
							return st
						}
						if raw.usesSlot {
							n := snap.len(raw.slot)
							if n == 0 {
								return haproxyFetchUnavailable
							}
							if raw.tableName == "" && !beTrackedSlots[raw.slot][raw.rateType] {
								return haproxyFetchUnavailable
							}
							alwaysZeroWhenBound := false
							if raw.tableName != "" {
								feTbl, ok := toFrontTable(beCanon.canonTable(raw.tableName))
								if !ok || !everTrackedTables[feTbl][raw.rateType] {
									alwaysZeroWhenBound = true
								} else if raw.rateType == "gpc0_rate" || raw.rateType == "gpc1_rate" {
									alwaysZeroWhenBound = true
									if len(everGPCIncKeys) > 0 {
										for i := 0; i < n; i++ {
											ev := snap.at(raw.slot, i)
											if everGPCIncKeys[haproxyTableKey{tableName: feTbl, trackKey: ev.trackKey}][raw.rateType] {
												alwaysZeroWhenBound = false
												break
											}
										}
									}
								}
							} else if raw.rateType == "gpc0_rate" || raw.rateType == "gpc1_rate" {
								alwaysZeroWhenBound = true
								if len(everGPCIncKeys) > 0 {
									for i := 0; i < n; i++ {
										ev := snap.at(raw.slot, i)
										if ev.rates[raw.rateType] && ev.globalTable != unnamedBackSentinel &&
											everGPCIncKeys[haproxyTableKey{tableName: ev.globalTable, trackKey: ev.trackKey}][raw.rateType] {
											alwaysZeroWhenBound = false
											break
										}
									}
								}
							}
							if alwaysZeroWhenBound {
								if beCanon.slotUncondBound[raw.slot] && (raw.tableName != "" || snap.allEventsStoreRate(raw.slot, raw.rateType)) {
									return haproxyFetchZero
								}
								return haproxyFetchCondZero
							}
							return haproxyFetchDynamic
						}
						if beZeroCanonFetch(beCtx.canonicalizeFetch(raw)) {
							return haproxyFetchZero
						}
						return haproxyFetchDynamic
					}

					// HAProxy only executes `tcp-request content` (phase 3) and `http-request`
					// (phase 4) in `backend` sections; `tcp-request connection`/`session` do not run there.
					beStickWrites := collectHAProxyStickDirectives(beBlk, beHasLocalStickTable, namedStickTableExists)
					var bePhase3Chain []haproxyPhase4Rule
					var bePhase4Chain []haproxyPhase4Rule
					bePhase3HasTerminal := false
					bePhase4HasTerminal := false
					for phase := 3; phase <= 4; phase++ {
						beSlotBinds.setPhase(phase)
						phaseStopped := false
						bePhaseBoundSlots := make(map[int]bool, len(beGlobalBoundSlots))
						for s, v := range beGlobalBoundSlots {
							if v {
								bePhaseBoundSlots[s] = true
							}
						}
						beCanon.syncUncondBound(bePhaseBoundSlots)
						phaseAllowedRates := make(map[haproxyRateFetch][]haproxyRateInterval)
						var bePhaseShortCircuits []haproxyPhase4Rule
						var bePhaseBlockerInputs []haproxyRuleInput
						bePhaseTriv := newHAProxyPhaseTrivialState()
						beCheckedShortCircuitsLen := 0
						for idx, e := range beBlk.Entries {
							p, actionIdx, okPhase := haproxyPhaseOrder(e.Directive, e.Args)
							if !okPhase || p != phase {
								continue
							}
							if beEpochs.mutExhausted || isSectionBudgetBlown() {
								return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
							}
							if phaseStopped {
								break
							}
							action := strings.ToLower(e.Args[actionIdx])
							rest := beBlk.EntryTokens[idx][actionIdx+1:]

							if isHAProxyPhaseShortCircuit(phase, action) {
								scRule := haproxyPhase4Rule{
									id:         nextSCRuleID,
									isTerminal: phase == 4 && (action == "return" || action == "redirect"),
									rest:       rest,
									epochs:     beEpochs,
									slotBinds:  beSlotBinds.snapshot(),
								}
								preparseHAProxyPhase4Rule(&scRule)
								nextSCRuleID++
								bePhaseShortCircuits = append(bePhaseShortCircuits, scRule)
								bePhaseBlockerInputs = append(bePhaseBlockerInputs, makeHAProxySingleShortCircuitInput(scRule, beCtx, beFetchState, beZeroCanonFetch))
								bePhaseTriv.addBlocker(scRule, beCtx)
								if phase == 3 {
									bePhase3Chain = append(bePhase3Chain, scRule)
								} else if len(beStickWrites) > 0 {
									bePhase4Chain = append(bePhase4Chain, scRule)
									if scRule.isTerminal {
										bePhase4HasTerminal = true
									}
								}
								if haproxyActionIsUnconditionallyTrue(rest, beACLs, beInfo.defaultsACLs, beCanon, beFetchState) {
									phaseStopped = true
									break
								}
								for cf, ivs := range haproxyAllowRuleMatchedIntervals(rest, beACLs, beInfo.defaultsACLs, beCanon, beFetchState) {
									merged := haproxyNormalizeIntervals(append(phaseAllowedRates[cf], ivs...))
									phaseAllowedRates[cf] = merged
									if haproxyIntervalsCoverAll(merged) {
										phaseStopped = true
									}
								}
								continue
							}
							if isHAProxyPhaseDenyAction(phase, action) {
								if nonRateDeny, okNonRate := haproxyExtractNonRateDenyShortCircuit(rest, beACLs, beInfo.defaultsACLs, beCanon, beFetchState); okNonRate {
									nonRateDeny.id = nextSCRuleID
									nextSCRuleID++
									nonRateDeny.epochs = beEpochs
									nonRateDeny.slotBinds = beSlotBinds.snapshot()
									wasUnparsed := nonRateDeny.parsedBranches == nil
									preparseHAProxyPhase4Rule(&nonRateDeny)
									bePhaseShortCircuits = append(bePhaseShortCircuits, nonRateDeny)
									bePhaseBlockerInputs = append(bePhaseBlockerInputs, makeHAProxySingleShortCircuitInput(nonRateDeny, beCtx, beFetchState, beZeroCanonFetch))
									bePhaseTriv.addBlocker(nonRateDeny, beCtx)
									if phase == 3 {
										bePhase3Chain = append(bePhase3Chain, nonRateDeny)
										bePhase3HasTerminal = true
									} else if len(beStickWrites) > 0 {
										bePhase4Chain = append(bePhase4Chain, nonRateDeny)
										bePhase4HasTerminal = true
									}
									if wasUnparsed {
										if haproxyActionIsUnconditionallyTrue(nonRateDeny.rest, beACLs, beInfo.defaultsACLs, beCanon, beFetchState) {
											phaseStopped = true
											break
										}
										for cf, ivs := range haproxyAllowRuleMatchedIntervals(nonRateDeny.rest, beACLs, beInfo.defaultsACLs, beCanon, beFetchState) {
											merged := haproxyNormalizeIntervals(append(phaseAllowedRates[cf], ivs...))
											phaseAllowedRates[cf] = merged
											if haproxyIntervalsCoverAll(merged) {
												phaseStopped = true
											}
										}
									} else if nonRateDeny.polarity == "if" && haproxyBranchesAreTautology(nonRateDeny.parsedBranches, beACLs, beInfo.defaultsACLs, beCanon, beFetchState) {
										phaseStopped = true
										break
									}
								}
								continue
							}

							if mutAct, okMut := haproxyActionMutationInfo(action, rest); okMut {
								if len(bePhaseShortCircuits) >= 1 && len(bePhaseShortCircuits) != beCheckedShortCircuitsLen {
									beCheckedShortCircuitsLen = len(bePhaseShortCircuits)
									if !bePhaseTriv.eligible || beEpochs.mutExhausted || isSectionBudgetBlown() {
										if noteSATRes(haproxyEvalSinglePhaseRule(bePhaseBlockerInputs, nil, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork)) != haproxySATTrue {
											phaseStopped = true
											break
										}
									}
								}
								haproxyApplyPhaseMutation(
									mutAct, bePhaseShortCircuits, bePhaseBlockerInputs, &bePhaseTriv, phaseAllowedRates, beCtx,
									beFetchState, beZeroCanonFetch, &beEpochs, nil,
									beSlotBinds.snapshot(), &nextCWID, sectionPrepWork,
								)
								if beEpochs.mutExhausted || isSectionBudgetBlown() {
									return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
								}
								continue
							}

							slot, okSlot := parseHAProxyTrackSCSlot(action)
							gpcRate, gpcSlot, okGPC := parseHAProxyGPCIncAction(action)
							if !okSlot && !okGPC {
								continue
							}
							if len(bePhaseShortCircuits) >= 1 && len(bePhaseShortCircuits) != beCheckedShortCircuitsLen {
								beCheckedShortCircuitsLen = len(bePhaseShortCircuits)
								if !bePhaseTriv.eligible || beEpochs.mutExhausted || isSectionBudgetBlown() {
									if noteSATRes(haproxyEvalSinglePhaseRule(bePhaseBlockerInputs, nil, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork)) != haproxySATTrue {
										phaseStopped = true
										break
									}
								}
							}

							if okSlot {
								if bePhaseBoundSlots[slot] {
									continue
								}
								rawTrackKey, rawTableName, hasCond, polarity, condTokens, okTrack := parseHAProxyTrackSCArgs(rest)
								if !okTrack {
									continue
								}
								keyAvail := classifyHAProxyTrackKeyAvail(rawTrackKey, beEpochs)
								if keyAvail == haproxyKeyAlwaysAbsent {
									continue
								}
								tbl := beCanon.canonTable(rawTableName)
								feTbl, okFe := toFrontTable(tbl)
								globalTbl := feTbl
								if !okFe {
									globalTbl = unnamedBackSentinel
								}
								tblSpec := beTableKeySpec(globalTbl)
								branches := resolveHAProxyTrackKeyBranches(rawTrackKey, beEpochs, tblSpec)
								slotFetchState := func(raw haproxyRateFetch) haproxyFetchConstState {
									if raw.usesSlot && raw.slot == slot {
										return haproxyFetchUnavailable
									}
									return beFetchState(raw)
								}
								if hasCond && (haproxyConditionIsAlwaysFalse(polarity, condTokens, beACLs, beInfo.defaultsACLs, beCanon, slotFetchState) ||
									haproxyConditionIsShadowed(polarity, condTokens, beACLs, beInfo.defaultsACLs, beCanon, phaseAllowedRates, slotFetchState)) {
									continue
								}
								var beEarlyChains [][]haproxyRuleInput
								if phase == 4 && bePhase3HasTerminal {
									beEarlyChains = append(beEarlyChains, makeHAProxyShortCircuitRuleInputs(bePhase3Chain, beCtx, beFetchState, beZeroCanonFetch))
								}
								snapBinds := beSlotBinds.snapshot()
								condAlwaysTrue := !hasCond || haproxyConditionIsUnconditionallyTrue(polarity, condTokens, beACLs, beInfo.defaultsACLs, beCanon, slotFetchState)
								singleUncond := len(branches) == 1 && !branches[0].absent && branches[0].posCW == nil && len(branches[0].negCWs) == 0
								hasAbsentBranch := false
								anyBound := false
								var stored map[string]bool
								if tbl != "" {
									stored = namedStickTables[tbl]
								} else {
									stored = beLocalRates
								}
								beTblExists := (tbl == "" && beHasLocalStickTable) || (tbl != "" && namedStickTableExists[tbl])
								reqKey := ""
								if keyAvail == haproxyKeyOptional {
									reqKey = rawTrackKey
								}
								for _, br := range branches {
									if br.absent {
										hasAbsentBranch = true
										continue
									}
									trackKey := br.trackKey
									var beTargetPtr *haproxyRuleInput
									if hasCond || reqKey != "" || br.posCW != nil || len(br.negCWs) > 0 {
										t := haproxyRuleInput{
											hasNoCond:       !hasCond,
											hasParsedCond:   hasCond,
											polarity:        polarity,
											condTokens:      condTokens,
											ctx:             beCtx,
											fetchState:      slotFetchState,
											zeroCanonFetch:  beZeroCanonFetch,
											epochs:          beEpochs,
											slotBinds:       snapBinds,
											requireTrackKey: reqKey,
											keyPosCW:        br.posCW,
											keyNegCWs:       br.negCWs,
										}
										beTargetPtr = &t
									}
									if noteSATRes(haproxyEvalBackendPath(
										feEarlyInputsGen, fePhase4InputsGen, beName, feUseBackends, feDefaultBackend,
										feCtx, preFetchState, preZeroCanonFetch, feCrossPhaseEpochs, feEndSlotBinds,
										beEarlyChains, bePhaseBlockerInputs, beTargetPtr,
										haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork,
									)) != haproxySATTrue {
										if isSectionBudgetBlown() {
											return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
										}
										continue
									}
									anyBound = true
									ev := haproxySlotBindEvent{
										id:              nextBindEventID,
										slot:            slot,
										tableName:       tbl,
										globalTable:     globalTbl,
										rawTrackKey:     rawTrackKey,
										trackKey:        trackKey,
										rates:           stored,
										hasCond:         hasCond && !condAlwaysTrue,
										polarity:        polarity,
										condTokens:      condTokens,
										priorShortCircs: haproxyFreezePhase4Rules(bePhaseShortCircuits),
										ctx:             beCtx,
										fetchState:      slotFetchState,
										scBaseState:     beFetchState,
										zeroCanonFetch:  beZeroCanonFetch,
										epochs:          beEpochs,
										slotBinds:       snapBinds,
										keyPosCW:        br.posCW,
										keyNegCWs:       br.negCWs,
									}
									nextBindEventID++
									beSlotBinds.appendEvent(slot, ev)
									beCanon.recordSlot(slot, tbl, trackKey)
									beCheckedShortCircuitsLen = 0
									if beTblExists {
										if okFe {
											if !everTrackedEntryTables[feTbl] {
												everTrackedEntryTables[feTbl] = true
												changed = true
											}
										} else {
											beTrackedLocalEntry = true
										}
										beSlotBinds.recordTableKeyEntry(slot, haproxyTableKey{tableName: globalTbl, trackKey: trackKey})
										if singleUncond && condAlwaysTrue && keyAvail == haproxyKeyAlwaysPresent && snapBinds.allEventsMatchTableKey(slot, globalTbl, trackKey) {
											beSlotBinds.recordUncondEntry(phase, !haproxyHasNonTerminalRule(bePhaseShortCircuits), haproxyTableKey{tableName: globalTbl, trackKey: trackKey})
										}
									}
									if len(stored) == 0 {
										continue
									}
									for r := range stored {
										markHAProxyNestedBool(beTrackedSlots, slot, r)
										if okFe && markHAProxyNestedBool(everTrackedTables, feTbl, r) {
											changed = true
										}
									}
								}
								if anyBound && condAlwaysTrue && !hasAbsentBranch && keyAvail == haproxyKeyAlwaysPresent {
									bePhaseBoundSlots[slot] = true
									beCanon.slotUncondBound[slot] = true
									if !haproxyHasNonTerminalRule(bePhaseShortCircuits) {
										beGlobalBoundSlots[slot] = true
									}
								}
								continue
							}

							if okGPC {
								if !beTrackedSlots[gpcSlot][gpcRate] {
									continue
								}
								if !haproxyActionCondIsReachable(rest, beACLs, beInfo.defaultsACLs, beCanon, phaseAllowedRates, beFetchState) {
									continue
								}
								var p3Chain []haproxyPhase4Rule
								if phase == 4 && bePhase3HasTerminal {
									p3Chain = bePhase3Chain
								}
								snapBinds := beSlotBinds.snapshot()
								for _, cand := range haproxyGPCIncCandidateKeys(snapBinds, gpcSlot, gpcRate) {
									bindReq := &haproxySlotBindAssert{
										binds:       snapBinds,
										slot:        gpcSlot,
										targetTable: cand.tableName,
										targetKey:   cand.trackKey,
									}
									if !haproxyBackendGPCIncHasUnboundedTail(
										frontendEarlyChains, frontendPhase4Rules,
										cand.tableName, cand.trackKey, gpcRate, bindReq,
										beName, feUseBackends, feDefaultBackend,
										feCtx, preFetchState, preZeroCanonFetch, feCrossPhaseEpochs, feEndSlotBinds,
										uncondTrackedKeys, p3Chain, bePhaseShortCircuits, rest,
										beCtx, beFetchState, beZeroCanonFetch, beEpochs, snapBinds,
										sectionPrepWork,
									) {
										if isSectionBudgetBlown() {
											return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
										}
										continue
									}
									if trackedSlotsSoFar[gpcSlot][gpcRate] {
										if markHAProxyNestedBool(everGPCIncSlots, gpcSlot, gpcRate) {
											changed = true
										}
									}
									if cand.tableName != unnamedBackSentinel {
										if markHAProxyNestedBool(everGPCIncTables, cand.tableName, gpcRate) {
											changed = true
										}
										if markHAProxyNestedBool(everGPCIncKeys, cand, gpcRate) {
											changed = true
										}
									}
								}
								continue
							}
						}
					}
					if len(beStickWrites) > 0 {
						var beEarlyChains [][]haproxyRuleInput
						if bePhase3HasTerminal {
							beEarlyChains = append(beEarlyChains, makeHAProxyShortCircuitRuleInputs(bePhase3Chain, beCtx, beFetchState, beZeroCanonFetch))
						}
						if bePhase4HasTerminal {
							beEarlyChains = append(beEarlyChains, makeHAProxyShortCircuitRuleInputs(bePhase4Chain, beCtx, beFetchState, beZeroCanonFetch))
						}
						beSnap := beSlotBinds.snapshot()
						for _, sw := range beStickWrites {
							feTbl, okFe := toFrontTable(sw.tbl)
							if !okFe || everTrackedEntryTables[feTbl] {
								continue
							}
							if sw.hasCond && haproxyConditionIsAlwaysFalse(sw.polarity, sw.condTokens, beACLs, beInfo.defaultsACLs, beCanon, beFetchState) {
								continue
							}
							var beTargetPtr *haproxyRuleInput
							if sw.hasCond {
								t := haproxyRuleInput{
									hasParsedCond:  true,
									polarity:       sw.polarity,
									condTokens:     sw.condTokens,
									ctx:            beCtx,
									fetchState:     beFetchState,
									zeroCanonFetch: beZeroCanonFetch,
									epochs:         beEpochs,
									slotBinds:      beSnap,
								}
								beTargetPtr = &t
							}
							if noteSATRes(haproxyEvalBackendPath(
								feEarlyInputsGen, fePhase4InputsGen, beName, feUseBackends, feDefaultBackend,
								feCtx, preFetchState, preZeroCanonFetch, feCrossPhaseEpochs, feEndSlotBinds,
								beEarlyChains, nil, beTargetPtr, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork,
							)) == haproxySATTrue {
								everTrackedEntryTables[feTbl] = true
								changed = true
							} else if isSectionBudgetBlown() {
								return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
							}
						}
					}
				}
			}
		}

		if !changed {
			break
		}
	}
	return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, false
}

func parseHAProxyBlocks(data []byte) ([]haproxySectionBlock, bool) {
	src := string(stripUTF8BOM(data))
	lines := strings.Split(src, "\n")

	var blocks []haproxySectionBlock
	curIdx := -1
	parseOK := true

	for i := 0; i < len(lines); i++ {
		startLine := i + 1
		combined := strings.TrimSuffix(lines[i], "\r")
		for hasHAProxyLineContinuation(combined) && i+1 < len(lines) {
			combined = strings.TrimSuffix(combined, `\`)
			i++
			combined += " " + strings.TrimSuffix(lines[i], "\r")
		}
		toks, lineOK := tokenizeHAProxyLineWithQuotes(combined)
		if !lineOK {
			parseOK = false
			continue
		}
		if len(toks) == 0 {
			continue
		}
		first := strings.ToLower(toks[0].text)
		if isHAProxySectionKeyword(first) {
			secName := ""
			if len(toks) > 1 {
				secName = toks[1].text
			}
			blocks = append(blocks, haproxySectionBlock{
				Kind: first,
				Name: secName,
				Line: startLine,
			})
			curIdx = len(blocks) - 1
			continue
		}
		if curIdx < 0 {
			continue
		}
		argToks := toks[1:]
		blocks[curIdx].Entries = append(blocks[curIdx].Entries, haproxyEntry{
			BlockID:   curIdx + 1,
			Section:   blocks[curIdx].Kind,
			Directive: first,
			Args:      haproxyTokTexts(argToks),
			Line:      startLine,
		})
		blocks[curIdx].EntryTokens = append(blocks[curIdx].EntryTokens, argToks)
	}
	return blocks, parseOK
}

func scanHAProxyEdgeHardening(relPath string, data []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	blocks, parseOK := parseHAProxyBlocks(data)

	// Index stick-tables with explicit `store *_rate(...)` counters by section name,
	// and index backend blocks alongside the `defaults` ACLs active at each section.
	namedStickTables := make(map[string]map[string]bool)
	namedStickTableExists := make(map[string]bool)
	namedStickTableSpecs := make(map[string]haproxyStickTableKeySpec)
	backendBlocks := make(map[string][]haproxyBackendInfo)
	backendTargetExists := make(map[string]bool)
	feDefaultsByIdx := make(map[int]map[string]haproxyNamedACL)
	feDefaultsHasFilterByIdx := make(map[int]bool)
	feDefaultsGenByIdx := make(map[int]int)
	beDefaultsACLs := make(map[string]haproxyNamedACL)
	beDefaultsHasFilter := false
	defaultsGen := 0
	for blkIdx, blk := range blocks {
		switch blk.Kind {
		case "defaults":
			defaultsGen++
			beDefaultsACLs = make(map[string]haproxyNamedACL)
			beDefaultsHasFilter = haproxySectionHasFilterDirective(blk)
			for _, e := range blk.Entries {
				if e.Directive == "acl" && len(e.Args) >= 2 {
					recordHAProxyNamedACL(beDefaultsACLs, e.Args[0], e.Args[1:])
				}
			}
		case "frontend":
			feDefaultsByIdx[blkIdx] = beDefaultsACLs
			feDefaultsHasFilterByIdx[blkIdx] = beDefaultsHasFilter
			feDefaultsGenByIdx[blkIdx] = defaultsGen
		case "listen":
			feDefaultsByIdx[blkIdx] = beDefaultsACLs
			feDefaultsHasFilterByIdx[blkIdx] = beDefaultsHasFilter
			feDefaultsGenByIdx[blkIdx] = defaultsGen
			if name := strings.TrimSpace(blk.Name); name != "" {
				backendTargetExists[name] = true
			}
		case "backend":
			if name := strings.TrimSpace(blk.Name); name != "" {
				backendTargetExists[name] = true
				backendBlocks[name] = append(backendBlocks[name], haproxyBackendInfo{
					blk:               blk,
					defaultsACLs:      beDefaultsACLs,
					defaultsHasFilter: beDefaultsHasFilter,
				})
			}
		}
		if blk.Name == "" {
			continue
		}
		for _, e := range blk.Entries {
			if e.Directive != "stick-table" {
				continue
			}
			namedStickTableExists[blk.Name] = true
			namedStickTableSpecs[blk.Name] = parseHAProxyStickTableKeySpec(e.Args)
			rates := haproxyStickTableStoredRateTypes(e.Args)
			if len(rates) == 0 {
				continue
			}
			if namedStickTables[blk.Name] == nil {
				namedStickTables[blk.Name] = make(map[string]bool)
			}
			for r := range rates {
				namedStickTables[blk.Name][r] = true
			}
		}
	}

	// Build strictly O(entries) phase-aware syntactic indices of candidate
	// frontend/listen sections that can reach writes (directly or via static
	// backends) to each named stick-table, plus a separate reverse table-to-backend
	// index and dynamic-frontend list resolved lazily only for queried tables.
	backendSyntacticWriters := make(map[string][]string, len(backendBlocks))
	backendUncondWriters := make(map[string]map[string]bool, len(backendBlocks))
	backendsWritingTable := make(map[string][]string)
	backendsUncondWritingTable := make(map[string][]string)
	maxBackendNameLen := 0
	for beName := range backendTargetExists {
		if len(beName) > maxBackendNameLen {
			maxBackendNameLen = len(beName)
		}
	}
	for beName, beList := range backendBlocks {
		var seen map[string]bool
		var seenUncond map[string]bool
		for _, beInfo := range beList {
			beWriters, beUncond, _ := collectHAProxySyntacticTableWriters(beInfo.blk, namedStickTableExists)
			for _, tbl := range beWriters {
				if seen == nil {
					seen = make(map[string]bool)
				}
				if !seen[tbl] {
					seen[tbl] = true
					backendSyntacticWriters[beName] = append(backendSyntacticWriters[beName], tbl)
					backendsWritingTable[tbl] = append(backendsWritingTable[tbl], beName)
				}
			}
			for tbl := range beUncond {
				if backendUncondWriters[beName] == nil {
					backendUncondWriters[beName] = make(map[string]bool)
				}
				backendUncondWriters[beName][tbl] = true
				if seenUncond == nil {
					seenUncond = make(map[string]bool)
				}
				if !seenUncond[tbl] {
					seenUncond[tbl] = true
					backendsUncondWritingTable[tbl] = append(backendsUncondWritingTable[tbl], beName)
				}
			}
		}
	}
	for tbl := range backendsWritingTable {
		sort.Strings(backendsWritingTable[tbl])
	}
	for tbl := range backendsUncondWritingTable {
		sort.Strings(backendsUncondWritingTable[tbl])
	}

	type haproxyDynamicRouteFront struct {
		blkIdx   int
		isSimple bool
		parts    [][]haproxyBackendExprPart
	}
	simpleRoutingSigByIdx := make(map[int]haproxySimpleRoutingInfo)
	hasDynamicRoute := make(map[int]bool)
	directUncondByTable := make(map[string][]int)
	routedSimpleByTable := make(map[string][]int)
	directOtherByTable := make(map[string][]int)
	routedOtherByTable := make(map[string][]int)
	var dynamicRouteFrontends []haproxyDynamicRouteFront
	var simpleDynRouteFrontends []haproxyDynamicRouteFront

	for blkIdx, blk := range blocks {
		if blk.Kind != "frontend" && blk.Kind != "listen" {
			continue
		}
		if sr, okSR := haproxySimpleRoutingKey(blk, feDefaultsGenByIdx[blkIdx], namedStickTableExists); okSR {
			simpleRoutingSigByIdx[blkIdx] = sr
		}
		// Track best (lowest) static tier per table for this frontend so it appears at most once:
		// 0 = unconditional direct (Class A), 1 = simple unconditional static route (Class A),
		// 2 = other direct (Class B), 3 = other static route (Class B).
		var bestTier map[string]uint8
		recordStaticTier := func(tbl string, tier uint8) {
			if bestTier == nil {
				bestTier = make(map[string]uint8)
			}
			if prev, ok := bestTier[tbl]; !ok || tier < prev {
				bestTier[tbl] = tier
			}
		}
		feWriters, feUncond, feDead := collectHAProxySyntacticTableWriters(blk, namedStickTableExists)
		for _, tbl := range feWriters {
			if feUncond[tbl] {
				recordStaticTier(tbl, 0)
			} else {
				recordStaticTier(tbl, 2)
			}
		}
		if !feDead {
			hasPhaseRules := false
			var defaultBE string
			for _, e := range blk.Entries {
				if !hasPhaseRules {
					if _, _, okPhase := haproxyPhaseOrder(e.Directive, e.Args); okPhase {
						hasPhaseRules = true
					}
				}
				if e.Directive == "default_backend" && len(e.Args) >= 1 {
					if name := strings.TrimSpace(e.Args[0]); name != "" {
						defaultBE = name
					}
				}
			}
			routeShadowed := false
			hadPriorCondUse := false
			hasSimpleDyn := false
			var dynExprParts [][]haproxyBackendExprPart
			var seenDynRaw map[string]bool
			for idx, e := range blk.Entries {
				if e.Directive != "use_backend" || routeShadowed || len(e.Args) < 1 {
					continue
				}
				rawName := strings.TrimSpace(e.Args[0])
				if rawName == "" {
					continue
				}
				_, _, hasCond := findHAProxyActionCondition(blk.EntryTokens[idx][1:])
				if staticName, isStatic, fromFormat := resolveHAProxyStaticBackendExpr(rawName); isStatic {
					effectiveName := staticName
					if fromFormat && (staticName == "" || !backendTargetExists[staticName]) {
						// HAProxy falls back directly to default_backend and stops
						// evaluating subsequent use_backend rules when a formatted
						// backend name resolves to a missing backend.
						effectiveName = defaultBE
					}
					isSimpleUncondRoute := !hasPhaseRules && !hasCond && !hadPriorCondUse
					if effectiveName != "" {
						for _, tbl := range backendSyntacticWriters[effectiveName] {
							if isSimpleUncondRoute && backendUncondWriters[effectiveName][tbl] {
								recordStaticTier(tbl, 1)
							} else {
								recordStaticTier(tbl, 3)
							}
						}
					}
					if !hasCond {
						routeShadowed = true
					} else {
						hadPriorCondUse = true
					}
				} else {
					if !hasPhaseRules && !hasCond && !hadPriorCondUse {
						hasSimpleDyn = true
					}
					hadPriorCondUse = true
					if seenDynRaw == nil {
						seenDynRaw = make(map[string]bool)
					}
					if !seenDynRaw[rawName] {
						seenDynRaw[rawName] = true
						if parsed := parseHAProxyBackendExprParts(rawName); len(parsed) > 0 {
							dynExprParts = append(dynExprParts, parsed)
						}
					}
				}
			}
			if !routeShadowed && defaultBE != "" {
				isSimpleUncondRoute := !hasPhaseRules && !hadPriorCondUse
				for _, tbl := range backendSyntacticWriters[defaultBE] {
					if isSimpleUncondRoute && backendUncondWriters[defaultBE][tbl] {
						recordStaticTier(tbl, 1)
					} else {
						recordStaticTier(tbl, 3)
					}
				}
			}
			if len(dynExprParts) > 0 {
				hasDynamicRoute[blkIdx] = true
				df := haproxyDynamicRouteFront{
					blkIdx:   blkIdx,
					isSimple: hasSimpleDyn,
					parts:    dynExprParts,
				}
				dynamicRouteFrontends = append(dynamicRouteFrontends, df)
				if hasSimpleDyn {
					simpleDynRouteFrontends = append(simpleDynRouteFrontends, df)
				}
			}
		}
		for tbl, tier := range bestTier {
			switch tier {
			case 0:
				directUncondByTable[tbl] = append(directUncondByTable[tbl], blkIdx)
			case 1:
				routedSimpleByTable[tbl] = append(routedSimpleByTable[tbl], blkIdx)
			case 2:
				directOtherByTable[tbl] = append(directOtherByTable[tbl], blkIdx)
			default:
				routedOtherByTable[tbl] = append(routedOtherByTable[tbl], blkIdx)
			}
		}
	}

	type haproxyVerifiedTableState struct {
		firstWriter int
		hasMultiple bool
		exhausted   bool
	}
	type haproxyDynTargetKey struct {
		blkIdx int
		tbl    string
	}
	type haproxySigTargetKey struct {
		sig string
		tbl string
	}
	knownWritersByTable := make(map[string]map[int]bool)
	knownWriteVersion := 0
	recordKnownWriter := func(tbl string, wIdx int) {
		m := knownWritersByTable[tbl]
		if m == nil {
			m = make(map[int]bool)
			knownWritersByTable[tbl] = m
		}
		if m[wIdx] {
			return
		}
		m[wIdx] = true
		knownWriteVersion++
	}
	verifiedSectionFinal := make(map[int]map[string]bool)
	verifiedRoutingSigFinal := make(map[string]map[string]bool)
	verifiedDynFinal := make(map[haproxyDynTargetKey]bool)
	verifiedRoutingSigDynFinal := make(map[haproxySigTargetKey]bool)
	verifiedDynPartialFinal := make(map[haproxyDynTargetKey]bool)
	verifiedRoutingSigDynPartialFinal := make(map[haproxySigTargetKey]bool)
	// Generation-stamped incomplete memoization (value = knownWriteVersion + 1) prevents
	// exponential re-traversal of unseeded cyclic dependencies within a single generation.
	attemptedSectionGen := make(map[int]int)
	attemptedDynGen := make(map[haproxyDynTargetKey]int)
	attemptedDynPartialGen := make(map[haproxyDynTargetKey]int)
	verifiedTableState := make(map[string]*haproxyVerifiedTableState)
	verifyingSection := make(map[int]bool)
	tablePrepWork := make(map[string]int)
	totalExtPrepWork := 0
	const haproxyMaxTotalExtPrepWork = haproxyMaxSATPrepWork * 4

	var hasVerifiedExternalTableWriter func(curBlkIdx int, targetNamedTbl string, callerSkippedActive *bool, callerBudgetExhausted *bool, callerIncomplete *bool) bool
	hasVerifiedExternalTableWriter = func(curBlkIdx int, targetNamedTbl string, callerSkippedActive *bool, callerBudgetExhausted *bool, callerIncomplete *bool) bool {
		if known := knownWritersByTable[targetNamedTbl]; len(known) > 1 || (len(known) == 1 && !known[curBlkIdx]) {
			return true
		}
		st := verifiedTableState[targetNamedTbl]
		if st == nil {
			st = &haproxyVerifiedTableState{firstWriter: -1}
			verifiedTableState[targetNamedTbl] = st
		}
		if st.hasMultiple || (st.firstWriter >= 0 && st.firstWriter != curBlkIdx) {
			return true
		}
		if st.exhausted {
			return false
		}
		t0 := directUncondByTable[targetNamedTbl]
		t1 := routedSimpleByTable[targetNamedTbl]
		t3 := directOtherByTable[targetNamedTbl]
		t4 := routedOtherByTable[targetNamedTbl]
		targetBEList := backendsWritingTable[targetNamedTbl]
		targetUncondBEList := backendsUncondWritingTable[targetNamedTbl]
		hasSimpleDynCands := len(targetUncondBEList) > 0 && len(simpleDynRouteFrontends) > 0
		hasDynCands := len(targetBEList) > 0 && len(dynamicRouteFrontends) > 0
		if len(t0)+len(t1)+len(t3)+len(t4) == 0 && !hasDynCands {
			st.exhausted = true
			return false
		}
		var targetBESet map[string]bool
		getTargetBESet := func() map[string]bool {
			if targetBESet == nil {
				targetBESet = make(map[string]bool, len(targetBEList))
				for _, be := range targetBEList {
					targetBESet[be] = true
				}
			}
			return targetBESet
		}
		var targetUncondBESet map[string]bool
		getTargetUncondBESet := func() map[string]bool {
			if targetUncondBESet == nil {
				targetUncondBESet = make(map[string]bool, len(targetUncondBEList))
				for _, be := range targetUncondBEList {
					targetUncondBESet[be] = true
				}
			}
			return targetUncondBESet
		}

		maxPasses := 1
		if callerSkippedActive == nil {
			maxPasses = 8
		}
		for pass := 0; pass < maxPasses; pass++ {
			startVer := knownWriteVersion
			passSkippedActive := false
			passSkippedSelfUnverified := false
			passBudgetExhausted := false
			passIncomplete := false

			recordWriterHit := func(wIdx int) {
				if st.firstWriter < 0 {
					st.firstWriter = wIdx
				} else if st.firstWriter != wIdx {
					st.hasMultiple = true
				}
			}
			recordAttempted := func(wIdx int, isDyn, coversAllDyn, isPartial bool, candStartVer int) {
				if !isDyn {
					attemptedSectionGen[wIdx] = candStartVer + 1
					return
				}
				dKey := haproxyDynTargetKey{blkIdx: wIdx, tbl: targetNamedTbl}
				switch {
				case coversAllDyn:
					attemptedDynGen[dKey] = candStartVer + 1
				case isPartial:
					attemptedDynPartialGen[dKey] = candStartVer + 1
				}
			}
			dynCacheSkip := func(blkIdx int, isPartial bool) bool {
				dKey := haproxyDynTargetKey{blkIdx: blkIdx, tbl: targetNamedTbl}
				if verifiedDynFinal[dKey] {
					return true
				}
				sr, hasSR := simpleRoutingSigByIdx[blkIdx]
				if hasSR && sr.isDynamic && verifiedRoutingSigDynFinal[haproxySigTargetKey{sig: sr.sig, tbl: targetNamedTbl}] {
					verifiedDynFinal[dKey] = true
					return true
				}
				if attemptedDynGen[dKey] == knownWriteVersion+1 {
					passSkippedActive = true
					return true
				}
				if isPartial {
					if verifiedDynPartialFinal[dKey] {
						return true
					}
					if hasSR && sr.isDynamic && verifiedRoutingSigDynPartialFinal[haproxySigTargetKey{sig: sr.sig, tbl: targetNamedTbl}] {
						verifiedDynPartialFinal[dKey] = true
						return true
					}
					if attemptedDynPartialGen[dKey] == knownWriteVersion+1 {
						passSkippedActive = true
						return true
					}
				}
				return false
			}

			// evalCand verifies a single candidate. Returns (proved, ranVerify).
			// When partialDynFilter != nil, dynamic verification checks only that subset
			// of backends unless coversAllForCand proves no excluded backend can match.
			evalCand := func(wIdx int, isTier0Direct bool, partialDynFilter map[string]bool, coversAllForCand bool, hasOtherCands bool) (proved, ranVerify bool) {
				isDyn := hasDynamicRoute[wIdx]
				coversAllDyn := !isDyn || partialDynFilter == nil || coversAllForCand
				isPartial := isDyn && partialDynFilter != nil && !coversAllDyn
				if wIdx == curBlkIdx {
					if isDyn {
						if !verifiedDynFinal[haproxyDynTargetKey{blkIdx: wIdx, tbl: targetNamedTbl}] {
							passSkippedSelfUnverified = true
						}
					} else if _, ok := verifiedSectionFinal[wIdx]; !ok {
						passSkippedSelfUnverified = true
					}
					return false, false
				}
				if knownWritersByTable[targetNamedTbl][wIdx] {
					recordWriterHit(wIdx)
					return true, false
				}
				if verifyingSection[wIdx] {
					passSkippedActive = true
					return false, false
				}
				if !isDyn {
					if written, isFinal := verifiedSectionFinal[wIdx]; isFinal {
						if written[targetNamedTbl] {
							recordWriterHit(wIdx)
							return true, false
						}
						return false, false
					}
					if sr, hasSR := simpleRoutingSigByIdx[wIdx]; hasSR && !sr.isDynamic {
						if bw, okSR := verifiedRoutingSigFinal[sr.sig]; okSR {
							verifiedSectionFinal[wIdx] = bw
							for tbl := range bw {
								recordKnownWriter(tbl, wIdx)
							}
							if bw[targetNamedTbl] {
								recordWriterHit(wIdx)
								return true, false
							}
							return false, false
						}
					}
					if attemptedSectionGen[wIdx] == knownWriteVersion+1 {
						passSkippedActive = true
						return false, false
					}
				} else if dynCacheSkip(wIdx, isPartial) {
					return false, false
				}

				var budget int
				if isTier0Direct {
					if totalExtPrepWork > haproxyMaxTotalExtPrepWork*2 {
						passBudgetExhausted = true
						return false, false
					}
					budget = haproxyMaxSATPrepWork
				} else {
					remTbl := haproxyMaxSATPrepWork - tablePrepWork[targetNamedTbl]
					remTotal := haproxyMaxTotalExtPrepWork - totalExtPrepWork
					budget = remTbl
					if remTotal < budget {
						budget = remTotal
					}
					if budget <= 0 {
						passBudgetExhausted = true
						return false, false
					}
				}
				const perCandLimit = haproxyMaxSATPrepWork / 4
				candCapped := false
				if hasOtherCands && budget > perCandLimit {
					budget = perCandLimit
					candCapped = true
				}

				var dynFilter map[string]bool
				if isDyn {
					if partialDynFilter != nil {
						dynFilter = partialDynFilter
					} else {
						dynFilter = getTargetBESet()
					}
				}
				candStartVer := knownWriteVersion
				verifyingSection[wIdx] = true
				written, childSkippedActive, childBudgetExhausted, childIncomplete, usedPrep := verifyHAProxySectionTableWriters(
					wIdx, blocks[wIdx], feDefaultsByIdx[wIdx], feDefaultsHasFilterByIdx[wIdx],
					namedStickTables, namedStickTableExists, namedStickTableSpecs, backendBlocks,
					backendTargetExists, maxBackendNameLen,
					backendSyntacticWriters, dynFilter, hasVerifiedExternalTableWriter, budget,
				)
				delete(verifyingSection, wIdx)
				tablePrepWork[targetNamedTbl] += usedPrep
				totalExtPrepWork += usedPrep
				for tbl := range written {
					recordKnownWriter(tbl, wIdx)
				}
				if childBudgetExhausted && candCapped &&
					tablePrepWork[targetNamedTbl] < haproxyMaxSATPrepWork &&
					totalExtPrepWork < haproxyMaxTotalExtPrepWork {
					childBudgetExhausted = false
					childIncomplete = true
				}
				switch {
				case childBudgetExhausted:
					passBudgetExhausted = true
				case childIncomplete:
					passIncomplete = true
					if childSkippedActive {
						passSkippedActive = true
					}
					recordAttempted(wIdx, isDyn, coversAllDyn, isPartial, candStartVer)
				case !childSkippedActive:
					if !isDyn {
						verifiedSectionFinal[wIdx] = written
						if sr, hasSR := simpleRoutingSigByIdx[wIdx]; hasSR && !sr.isDynamic {
							verifiedRoutingSigFinal[sr.sig] = written
						}
					} else if !written[targetNamedTbl] {
						dKey := haproxyDynTargetKey{blkIdx: wIdx, tbl: targetNamedTbl}
						sr, hasSR := simpleRoutingSigByIdx[wIdx]
						switch {
						case coversAllDyn:
							verifiedDynFinal[dKey] = true
							if hasSR && sr.isDynamic {
								verifiedRoutingSigDynFinal[haproxySigTargetKey{sig: sr.sig, tbl: targetNamedTbl}] = true
							}
						case isPartial:
							verifiedDynPartialFinal[dKey] = true
							if hasSR && sr.isDynamic {
								verifiedRoutingSigDynPartialFinal[haproxySigTargetKey{sig: sr.sig, tbl: targetNamedTbl}] = true
							}
						}
					}
				default:
					passSkippedActive = true
					recordAttempted(wIdx, isDyn, coversAllDyn, isPartial, candStartVer)
				}
				if written[targetNamedTbl] || knownWritersByTable[targetNamedTbl][wIdx] {
					recordWriterHit(wIdx)
					return true, true
				}
				return false, true
			}

			// Helper to step a static candidate list until 1 uncached verification executes.
			stepStaticList := func(list []int, cursor *int, isTier0Direct, hasOtherCands bool) (proved, ran bool) {
				for *cursor < len(list) {
					wIdx := list[*cursor]
					*cursor++
					p, r := evalCand(wIdx, isTier0Direct, nil, true, hasOtherCands || *cursor < len(list))
					if p {
						return true, true
					}
					if r || passBudgetExhausted {
						return false, r
					}
				}
				return false, false
			}

			// Helper to step a dynamic candidate list until 1 matching uncached verification executes.
			dynMatchChecks := 0
			stepDynList := func(list []haproxyDynamicRouteFront, cursor *int, beList []string, filter map[string]bool, hasOtherCands bool) (proved, ran bool) {
				isPartial := filter != nil && len(filter) < len(targetBEList)
				for *cursor < len(list) {
					df := list[*cursor]
					*cursor++
					if df.blkIdx == curBlkIdx {
						if !verifiedDynFinal[haproxyDynTargetKey{blkIdx: df.blkIdx, tbl: targetNamedTbl}] {
							passSkippedSelfUnverified = true
						}
						continue
					}
					if dynCacheSkip(df.blkIdx, isPartial) {
						continue
					}
					if tablePrepWork[targetNamedTbl] > haproxyMaxSATPrepWork || totalExtPrepWork > haproxyMaxTotalExtPrepWork {
						passBudgetExhausted = true
						return false, false
					}
					matched := false
					for _, parts := range df.parts {
						for _, beName := range beList {
							dynMatchChecks++
							if dynMatchChecks&15 == 0 {
								tablePrepWork[targetNamedTbl]++
								totalExtPrepWork++
							}
							if haproxyBackendPartsCanMatch(parts, beName) {
								matched = true
								break
							}
						}
						if matched {
							break
						}
					}
					if !matched {
						continue
					}
					coversAllForCand := !isPartial
					if isPartial {
						coversAllForCand = true
						for _, beName := range targetBEList {
							if filter[beName] {
								continue
							}
							for _, parts := range df.parts {
								dynMatchChecks++
								if dynMatchChecks&15 == 0 {
									tablePrepWork[targetNamedTbl]++
									totalExtPrepWork++
								}
								if haproxyBackendPartsCanMatch(parts, beName) {
									coversAllForCand = false
									break
								}
							}
							if !coversAllForCand {
								break
							}
						}
					}
					p, r := evalCand(df.blkIdx, false, filter, coversAllForCand, hasOtherCands || *cursor < len(list))
					if p {
						return true, true
					}
					if r || passBudgetExhausted {
						return false, r
					}
				}
				return false, false
			}

			// Interleaved 8:1 Class A (unconditional direct, simple static, simple dynamic)
			// vs Class B (conditional/complex static & dynamic) round-robin with per-candidate
			// budget caps so neither class nor single heavy candidates can starve reachable writers.
			i0, i1, i2, i3, i4, i5 := 0, 0, 0, 0, 0, 0
			var uncondDynFilter map[string]bool
			if hasSimpleDynCands {
				uncondDynFilter = getTargetUncondBESet()
			}
			hasMoreClassA := func() bool {
				return i0 < len(t0) || i1 < len(t1) || (hasSimpleDynCands && i2 < len(simpleDynRouteFrontends))
			}
			hasMoreClassB := func() bool {
				return i3 < len(t3) || i4 < len(t4) || (hasDynCands && i5 < len(dynamicRouteFrontends))
			}
			for (hasMoreClassA() || hasMoreClassB()) && !passBudgetExhausted {
				classARuns := 0
				burstStartPrep := tablePrepWork[targetNamedTbl]
				for classARuns < 8 && (tablePrepWork[targetNamedTbl]-burstStartPrep) < haproxyMaxSATPrepWork/8 && hasMoreClassA() && !passBudgetExhausted {
					progressed := false
					if i0 < len(t0) {
						hasOther := i1 < len(t1) || (hasSimpleDynCands && i2 < len(simpleDynRouteFrontends)) || hasMoreClassB()
						p, r := stepStaticList(t0, &i0, true, hasOther)
						if p {
							return true
						}
						if r {
							classARuns++
							progressed = true
						}
					}
					if classARuns < 8 && i1 < len(t1) && !passBudgetExhausted {
						hasOther := i0 < len(t0) || (hasSimpleDynCands && i2 < len(simpleDynRouteFrontends)) || hasMoreClassB()
						p, r := stepStaticList(t1, &i1, false, hasOther)
						if p {
							return true
						}
						if r {
							classARuns++
							progressed = true
						}
					}
					if classARuns < 8 && hasSimpleDynCands && i2 < len(simpleDynRouteFrontends) && !passBudgetExhausted {
						hasOther := i0 < len(t0) || i1 < len(t1) || hasMoreClassB()
						p, r := stepDynList(simpleDynRouteFrontends, &i2, targetUncondBEList, uncondDynFilter, hasOther)
						if p {
							return true
						}
						if r {
							classARuns++
							progressed = true
						}
					}
					if !progressed {
						break
					}
				}
				if i3 < len(t3) && !passBudgetExhausted {
					hasOther := hasMoreClassA() || i4 < len(t4) || (hasDynCands && i5 < len(dynamicRouteFrontends))
					if p, _ := stepStaticList(t3, &i3, false, hasOther); p {
						return true
					}
				}
				if i4 < len(t4) && !passBudgetExhausted {
					hasOther := hasMoreClassA() || i3 < len(t3) || (hasDynCands && i5 < len(dynamicRouteFrontends))
					if p, _ := stepStaticList(t4, &i4, false, hasOther); p {
						return true
					}
				}
				if hasDynCands && i5 < len(dynamicRouteFrontends) && !passBudgetExhausted {
					hasOther := hasMoreClassA() || i3 < len(t3) || i4 < len(t4)
					if p, _ := stepDynList(dynamicRouteFrontends, &i5, targetBEList, nil, hasOther); p {
						return true
					}
				}
			}

			if !passSkippedActive && !passBudgetExhausted && !passIncomplete {
				if !passSkippedSelfUnverified {
					st.exhausted = true
				}
				return false
			}
			if callerSkippedActive != nil {
				if passSkippedActive {
					*callerSkippedActive = true
				}
				if passBudgetExhausted && callerBudgetExhausted != nil {
					*callerBudgetExhausted = true
				}
				if passIncomplete && callerIncomplete != nil {
					*callerIncomplete = true
				}
				return false
			}
			if (passBudgetExhausted || passIncomplete) && !passSkippedActive {
				return false
			}
			if knownWriteVersion == startVer {
				return false
			}
		}
		return false
	}

	defaultsACLs := make(map[string]haproxyNamedACL)
	defaultsHasFilter := false
	for blkIdx, blk := range blocks {
		if blk.Kind == "defaults" {
			defaultsACLs = make(map[string]haproxyNamedACL)
			defaultsHasFilter = haproxySectionHasFilterDirective(blk)
			for _, e := range blk.Entries {
				if e.Directive == "acl" && len(e.Args) >= 2 {
					recordHAProxyNamedACL(defaultsACLs, e.Args[0], e.Args[1:])
				}
			}
			continue
		}
		if blk.Kind != "frontend" && blk.Kind != "listen" {
			continue
		}

		hasLocalStickTable := false
		localStoredRates := make(map[string]bool)
		var localStickTableSpec haproxyStickTableKeySpec
		sectionACLs := make(map[string]haproxyNamedACL)
		for _, e := range blk.Entries {
			switch e.Directive {
			case "stick-table":
				hasLocalStickTable = true
				localStickTableSpec = parseHAProxyStickTableKeySpec(e.Args)
				for r := range haproxyStickTableStoredRateTypes(e.Args) {
					localStoredRates[r] = true
				}
			case "acl":
				if len(e.Args) >= 2 {
					recordHAProxyNamedACL(sectionACLs, e.Args[0], e.Args[1:])
				}
			}
		}

		var publicBindLine int
		var publicBindAddr string
		for _, e := range blk.Entries {
			if e.Directive == "bind" && len(e.Args) > 0 {
				if pubAddr, hasPub := haproxyFirstPublicBindAddr(e.Args[0]); hasPub {
					publicBindLine = e.Line
					publicBindAddr = pubAddr
					break
				}
			}
		}
		if publicBindLine == 0 {
			continue
		}

		var trackEvents []haproxyTrackEvent
		type haproxyTrackEventKey struct {
			slot      int
			tableName string
			trackKey  string
		}
		seenTrackEvents := make(map[haproxyTrackEventKey]bool)

		// Execute phases 1..4 in HAProxy's runtime phase order, tracking per-slot sticky
		// counter bindings, per-phase short-circuits / rate-shadowing allow rules, gpc0/1
		// increments, request mutations, and active rate-enforcing deny/reject/tarpit rules.
		sectionPrepWork := 0
		sectionMutWrites := 0
		isSectionBudgetBlown := func() bool {
			return sectionPrepWork > haproxyMaxSectionSATPrepWork
		}
		globalBoundSlots := make(map[int]bool)
		uncondTrackedKeys := make(map[haproxyTableKey]bool)
		canon := newHAProxyFetchCanon(blk.Name)
		feTableStoresRate := func(rawTableName, rateType string) (bool, bool) {
			cTbl := canon.canonTable(rawTableName)
			if cTbl == "" {
				return hasLocalStickTable, localStoredRates[rateType]
			}
			return namedStickTableExists[cTbl], namedStickTables[cTbl][rateType]
		}
		trackedSlotsSoFar := make(map[int]map[string]bool)
		trackedTablesSoFar := make(map[string]map[string]bool)
		trackedEntryTablesSoFar := make(map[string]bool)
		gpcIncSlots := make(map[int]map[string]bool)
		gpcIncTables := make(map[string]map[string]bool)
		gpcIncKeys := make(map[haproxyTableKey]map[string]bool)
		slotBinds := newHAProxySlotBindStore()
		nextBindEventID := 1
		nextSCRuleID := 1
		nextCWID := 1
		curEpochs := newHAProxyMutationEpochs(&sectionMutWrites)
		if !defaultsHasFilter && !haproxySectionHasFilterDirective(blk) {
			curEpochs.txnVarsInitiallyAbsent = true
		}

		externalTableHasEntry := func(globalTbl string) bool {
			targetTbl := globalTbl
			if targetTbl == "" {
				if !hasLocalStickTable || blk.Name == "" {
					return false
				}
				targetTbl = blk.Name
			}
			return hasVerifiedExternalTableWriter(blkIdx, targetTbl, nil, nil, nil)
		}

		var pubDynTargetBackends map[string]bool
		if hasDynamicRoute[blkIdx] {
			pubDynTargetBackends = make(map[string]bool)
			for tbl := range collectHAProxyReferencedTables(blk, hasLocalStickTable, sectionACLs, defaultsACLs, namedStickTableExists) {
				for _, beName := range backendsWritingTable[tbl] {
					pubDynTargetBackends[beName] = true
				}
			}
		}

		everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, sectionBudgetExhausted := collectHAProxySectionReachability(
			blk, hasLocalStickTable, localStoredRates, localStickTableSpec,
			sectionACLs, defaultsACLs, defaultsHasFilter,
			namedStickTables, namedStickTableExists, namedStickTableSpecs, externalTableHasEntry, backendBlocks,
			backendTargetExists, maxBackendNameLen, backendSyntacticWriters, pubDynTargetBackends,
			&sectionPrepWork, &sectionMutWrites, nil,
		)
		feTableHasAnyEntry := func(globalTbl string) bool {
			return everTrackedEntryTables[globalTbl] || trackedEntryTablesSoFar[globalTbl] || externalTableHasEntry(globalTbl)
		}
		feTableKeySpec := func(globalTbl string) haproxyStickTableKeySpec {
			if globalTbl == "" {
				return localStickTableSpec
			}
			return namedStickTableSpecs[globalTbl]
		}
		feCtx := &haproxyEvalContext{
			sectionACLs:       sectionACLs,
			defaultsACLs:      defaultsACLs,
			canon:             canon,
			aclScope:          "fe:",
			tableStoresRate:   feTableStoresRate,
			tableKeySpec:      feTableKeySpec,
			tableHasAnyEntry:  feTableHasAnyEntry,
			knownBackend:      func(name string) bool { return backendTargetExists[name] },
			maxBackendNameLen: maxBackendNameLen,
		}

		// allowZeroCanonFetch / allowFetchState distinguish unavailable samples (unbound
		// slot or unstored counter -> fetch fails, every positive ACL match is FALSE) from
		// permanently numeric-zero fetches (src_* on untracked table, or bound slot storing
		// an unincremented gpc*_rate -> fetch succeeds with 0).
		allowZeroCanonFetch := func(cf haproxyRateFetch) bool {
			if !everTrackedTables[cf.tableName][cf.rateType] {
				return true
			}
			if cf.rateType == "gpc0_rate" || cf.rateType == "gpc1_rate" {
				if cf.trackKey != "" {
					tk := haproxyTableKey{tableName: cf.tableName, trackKey: cf.trackKey}
					return !everGPCIncKeys[tk][cf.rateType] && !gpcIncKeys[tk][cf.rateType]
				}
				return !everGPCIncTables[cf.tableName][cf.rateType] && !gpcIncTables[cf.tableName][cf.rateType]
			}
			return false
		}
		allowFetchState := func(raw haproxyRateFetch) haproxyFetchConstState {
			snap := slotBinds.snapshot()
			if st, ok := feCtx.unstoredFetchState(raw, snap, curEpochs); ok {
				return st
			}
			if raw.usesSlot {
				n := snap.len(raw.slot)
				if n == 0 {
					return haproxyFetchUnavailable
				}
				if raw.tableName == "" && !trackedSlotsSoFar[raw.slot][raw.rateType] {
					return haproxyFetchUnavailable
				}
				alwaysZeroWhenBound := false
				if raw.tableName != "" {
					canonTbl := canon.canonTable(raw.tableName)
					if !everTrackedTables[canonTbl][raw.rateType] {
						alwaysZeroWhenBound = true
					} else if raw.rateType == "gpc0_rate" || raw.rateType == "gpc1_rate" {
						alwaysZeroWhenBound = true
						if len(everGPCIncKeys) > 0 || len(gpcIncKeys) > 0 {
							for i := 0; i < n; i++ {
								ev := snap.at(raw.slot, i)
								tk := haproxyTableKey{tableName: canonTbl, trackKey: ev.trackKey}
								if everGPCIncKeys[tk][raw.rateType] || gpcIncKeys[tk][raw.rateType] {
									alwaysZeroWhenBound = false
									break
								}
							}
						}
					}
				} else if raw.rateType == "gpc0_rate" || raw.rateType == "gpc1_rate" {
					alwaysZeroWhenBound = true
					if len(everGPCIncKeys) > 0 || len(gpcIncKeys) > 0 {
						for i := 0; i < n; i++ {
							ev := snap.at(raw.slot, i)
							if ev.rates[raw.rateType] {
								tk := haproxyTableKey{tableName: ev.globalTable, trackKey: ev.trackKey}
								if everGPCIncKeys[tk][raw.rateType] || gpcIncKeys[tk][raw.rateType] {
									alwaysZeroWhenBound = false
									break
								}
							}
						}
					}
				}
				if alwaysZeroWhenBound {
					if canon.slotUncondBound[raw.slot] && (raw.tableName != "" || snap.allEventsStoreRate(raw.slot, raw.rateType)) {
						return haproxyFetchZero
					}
					return haproxyFetchCondZero
				}
				return haproxyFetchDynamic
			}
			if allowZeroCanonFetch(canon.canonicalize(raw)) {
				return haproxyFetchZero
			}
			return haproxyFetchDynamic
		}

		hasRateEnforcedRule := false
		for phase := 1; phase <= 4 && !hasRateEnforcedRule && !sectionBudgetExhausted; phase++ {
			slotBinds.setPhase(phase)
			phaseStopped := false
			phaseBoundSlots := make(map[int]bool, len(globalBoundSlots))
			for s, v := range globalBoundSlots {
				if v {
					phaseBoundSlots[s] = true
				}
			}
			canon.syncUncondBound(phaseBoundSlots)
			phaseAllowedRates := make(map[haproxyRateFetch][]haproxyRateInterval)
			var phaseShortCircuits []haproxyPhase4Rule
			var phaseBlockerInputs []haproxyRuleInput
			phaseTriv := newHAProxyPhaseTrivialState()
			checkedShortCircuitsLen := 0

			for entryIdx, e := range blk.Entries {
				p, actionIdx, okPhase := haproxyPhaseOrder(e.Directive, e.Args)
				if !okPhase || p != phase {
					continue
				}
				if curEpochs.mutExhausted || isSectionBudgetBlown() {
					sectionBudgetExhausted = true
					break
				}
				if phaseStopped {
					break
				}
				action := strings.ToLower(e.Args[actionIdx])
				rest := blk.EntryTokens[entryIdx][actionIdx+1:]

				if isHAProxyPhaseShortCircuit(phase, action) {
					scRule := haproxyPhase4Rule{
						id:         nextSCRuleID,
						isTerminal: phase == 4 && (action == "return" || action == "redirect"),
						rest:       rest,
						epochs:     curEpochs,
						slotBinds:  slotBinds.snapshot(),
					}
					preparseHAProxyPhase4Rule(&scRule)
					phaseShortCircuits = append(phaseShortCircuits, scRule)
					phaseBlockerInputs = append(phaseBlockerInputs, makeHAProxySingleShortCircuitInput(scRule, feCtx, allowFetchState, allowZeroCanonFetch))
					phaseTriv.addBlocker(scRule, feCtx)
					nextSCRuleID++
					if haproxyActionIsUnconditionallyTrue(rest, sectionACLs, defaultsACLs, canon, allowFetchState) {
						phaseStopped = true
						break
					}
					for cf, ivs := range haproxyAllowRuleMatchedIntervals(rest, sectionACLs, defaultsACLs, canon, allowFetchState) {
						merged := haproxyNormalizeIntervals(append(phaseAllowedRates[cf], ivs...))
						phaseAllowedRates[cf] = merged
						if haproxyIntervalsCoverAll(merged) {
							phaseStopped = true
						}
					}
					continue
				}

				if mutAct, okMut := haproxyActionMutationInfo(action, rest); okMut {
					if len(phaseShortCircuits) >= 1 && len(phaseShortCircuits) != checkedShortCircuitsLen {
						checkedShortCircuitsLen = len(phaseShortCircuits)
						if !phaseTriv.eligible || curEpochs.mutExhausted || isSectionBudgetBlown() {
							if haproxyEvalSinglePhaseRule(phaseBlockerInputs, nil, haproxyEvalGeneral, nil, nil, 0, nil, &sectionPrepWork) != haproxySATTrue {
								if isSectionBudgetBlown() {
									sectionBudgetExhausted = true
								}
								phaseStopped = true
								break
							}
						}
					}
					haproxyApplyPhaseMutation(
						mutAct, phaseShortCircuits, phaseBlockerInputs, &phaseTriv, phaseAllowedRates, feCtx,
						allowFetchState, allowZeroCanonFetch, &curEpochs, nil,
						slotBinds.snapshot(), &nextCWID, &sectionPrepWork,
					)
					if curEpochs.mutExhausted || isSectionBudgetBlown() {
						sectionBudgetExhausted = true
						break
					}
					continue
				}

				slot, okSlot := parseHAProxyTrackSCSlot(action)
				gpcRate, gpcSlot, okGPC := parseHAProxyGPCIncAction(action)
				isEnforceAction := isHAProxyPhaseDenyAction(phase, action)
				if !okSlot && !okGPC && !isEnforceAction {
					continue
				}
				checkPhaseFallthrough := func() bool {
					if isSectionBudgetBlown() || curEpochs.mutExhausted {
						sectionBudgetExhausted = true
						phaseStopped = true
						return false
					}
					if len(phaseShortCircuits) >= 1 && len(phaseShortCircuits) != checkedShortCircuitsLen {
						checkedShortCircuitsLen = len(phaseShortCircuits)
						if !phaseTriv.eligible {
							if haproxyEvalSinglePhaseRule(phaseBlockerInputs, nil, haproxyEvalGeneral, nil, nil, 0, nil, &sectionPrepWork) != haproxySATTrue {
								if isSectionBudgetBlown() {
									sectionBudgetExhausted = true
								}
								phaseStopped = true
								return false
							}
						}
					}
					return true
				}

				if okSlot {
					// HAProxy binds slot N on the first track-scN that executes and fetches a key;
					// any later track-scN for an unconditionally bound slot is a no-op even when
					// the earlier table stores no rate counters.
					if phaseBoundSlots[slot] {
						continue
					}
					rawTrackKey, rawTableName, hasCond, polarity, condTokens, okTrack := parseHAProxyTrackSCArgs(rest)
					if !okTrack {
						continue
					}
					keyAvail := classifyHAProxyTrackKeyAvail(rawTrackKey, curEpochs)
					if keyAvail == haproxyKeyAlwaysAbsent {
						continue
					}
					tbl := canon.canonTable(rawTableName)
					tblSpec := feTableKeySpec(tbl)
					branches := resolveHAProxyTrackKeyBranches(rawTrackKey, curEpochs, tblSpec)
					slotFetchState := func(raw haproxyRateFetch) haproxyFetchConstState {
						if raw.usesSlot && raw.slot == slot {
							return haproxyFetchUnavailable
						}
						return allowFetchState(raw)
					}
					if hasCond && (haproxyConditionIsAlwaysFalse(polarity, condTokens, sectionACLs, defaultsACLs, canon, slotFetchState) ||
						haproxyConditionIsShadowed(polarity, condTokens, sectionACLs, defaultsACLs, canon, phaseAllowedRates, slotFetchState)) {
						continue
					}
					snapBinds := slotBinds.snapshot()
					condAlwaysTrue := !hasCond || haproxyConditionIsUnconditionallyTrue(polarity, condTokens, sectionACLs, defaultsACLs, canon, slotFetchState)
					singleUncond := len(branches) == 1 && !branches[0].absent && branches[0].posCW == nil && len(branches[0].negCWs) == 0
					hasAbsentBranch := false
					anyBound := false
					var stored map[string]bool
					if tbl != "" {
						stored = namedStickTables[tbl]
					} else {
						stored = localStoredRates
					}
					tblExists := (tbl == "" && hasLocalStickTable) || (tbl != "" && namedStickTableExists[tbl])
					reqKey := ""
					if keyAvail == haproxyKeyOptional {
						reqKey = rawTrackKey
					}
					stoppedMidLoop := false
					for _, br := range branches {
						if br.absent {
							hasAbsentBranch = true
							continue
						}
						trackKey := br.trackKey
						needBranchSAT := hasCond || len(phaseShortCircuits) > 0 || br.posCW != nil || len(br.negCWs) > 0 || reqKey != ""
						if needBranchSAT {
							var targetPtr *haproxyRuleInput
							if hasCond || reqKey != "" || br.posCW != nil || len(br.negCWs) > 0 {
								t := haproxyRuleInput{
									hasNoCond:       !hasCond,
									hasParsedCond:   hasCond,
									polarity:        polarity,
									condTokens:      condTokens,
									ctx:             feCtx,
									fetchState:      slotFetchState,
									zeroCanonFetch:  allowZeroCanonFetch,
									epochs:          curEpochs,
									slotBinds:       snapBinds,
									requireTrackKey: reqKey,
									keyPosCW:        br.posCW,
									keyNegCWs:       br.negCWs,
								}
								targetPtr = &t
							}
							needTail := true
							if hasCond || reqKey != "" || br.posCW != nil || len(br.negCWs) > 0 {
								canTriv := hasCond && reqKey == "" && br.posCW == nil && len(br.negCWs) == 0 && !isSectionBudgetBlown() && phaseTriv.targetTriviallySAT(*targetPtr)
								if canTriv {
									checkedShortCircuitsLen = len(phaseShortCircuits)
									needTail = false
								} else {
									resGen, hadRates := haproxyEvalSinglePhaseRuleWithMeta(phaseBlockerInputs, targetPtr, haproxyEvalGeneral, nil, nil, 0, nil, &sectionPrepWork)
									if isSectionBudgetBlown() {
										sectionBudgetExhausted = true
										stoppedMidLoop = true
										break
									}
									if resGen != haproxySATTrue {
										if singleUncond && !checkPhaseFallthrough() {
											stoppedMidLoop = true
											break
										}
										continue
									}
									checkedShortCircuitsLen = len(phaseShortCircuits)
									needTail = hadRates
								}
							} else if !checkPhaseFallthrough() {
								stoppedMidLoop = true
								break
							}
							if needTail {
								targetKeys := map[haproxyTableKey]bool{{tableName: tbl, trackKey: trackKey}: true}
								tailInf := makeHAProxyTailInfCheck(targetKeys, uncondTrackedKeys)
								if haproxyEvalSinglePhaseRule(phaseBlockerInputs, targetPtr, haproxyEvalTail, nil, tailInf, 0, nil, &sectionPrepWork) != haproxySATTrue {
									if isSectionBudgetBlown() {
										sectionBudgetExhausted = true
										stoppedMidLoop = true
										break
									}
									continue
								}
							}
						}
						anyBound = true
						ev := haproxySlotBindEvent{
							id:              nextBindEventID,
							slot:            slot,
							tableName:       tbl,
							globalTable:     tbl,
							rawTrackKey:     rawTrackKey,
							trackKey:        trackKey,
							rates:           stored,
							hasCond:         hasCond && !condAlwaysTrue,
							polarity:        polarity,
							condTokens:      condTokens,
							priorShortCircs: haproxyFreezePhase4Rules(phaseShortCircuits),
							ctx:             feCtx,
							fetchState:      slotFetchState,
							scBaseState:     allowFetchState,
							zeroCanonFetch:  allowZeroCanonFetch,
							epochs:          curEpochs,
							slotBinds:       snapBinds,
							keyPosCW:        br.posCW,
							keyNegCWs:       br.negCWs,
						}
						nextBindEventID++
						slotBinds.appendEvent(slot, ev)
						canon.recordSlot(slot, tbl, trackKey)
						checkedShortCircuitsLen = 0
						if tblExists {
							trackedEntryTablesSoFar[tbl] = true
							slotBinds.recordTableKeyEntry(slot, haproxyTableKey{tableName: tbl, trackKey: trackKey})
							if singleUncond && condAlwaysTrue && keyAvail == haproxyKeyAlwaysPresent && snapBinds.allEventsMatchTableKey(slot, tbl, trackKey) {
								slotBinds.recordUncondEntry(phase, !haproxyHasNonTerminalRule(phaseShortCircuits), haproxyTableKey{tableName: tbl, trackKey: trackKey})
							}
						}
						if len(stored) == 0 {
							continue
						}
						if singleUncond && condAlwaysTrue && !haproxyHasNonTerminalRule(phaseShortCircuits) {
							uncondTrackedKeys[haproxyTableKey{tableName: tbl, trackKey: trackKey}] = true
						}
						teKey := haproxyTrackEventKey{slot: slot, tableName: tbl, trackKey: trackKey}
						if !seenTrackEvents[teKey] {
							seenTrackEvents[teKey] = true
							trackEvents = append(trackEvents, haproxyTrackEvent{
								slot:      slot,
								tableName: tbl,
								trackKey:  trackKey,
								rates:     stored,
							})
						}
						if trackedSlotsSoFar[slot] == nil {
							trackedSlotsSoFar[slot] = make(map[string]bool)
						}
						if trackedTablesSoFar[tbl] == nil {
							trackedTablesSoFar[tbl] = make(map[string]bool)
						}
						for r := range stored {
							trackedSlotsSoFar[slot][r] = true
							trackedTablesSoFar[tbl][r] = true
						}
					}
					if stoppedMidLoop {
						break
					}
					if anyBound && condAlwaysTrue && !hasAbsentBranch && keyAvail == haproxyKeyAlwaysPresent {
						phaseBoundSlots[slot] = true
						canon.slotUncondBound[slot] = true
						if !haproxyHasNonTerminalRule(phaseShortCircuits) {
							globalBoundSlots[slot] = true
						}
					}
					continue
				}

				if okGPC {
					if !checkPhaseFallthrough() {
						break
					}
					if !trackedSlotsSoFar[gpcSlot][gpcRate] {
						continue
					}
					if !haproxyActionCondIsReachable(rest, sectionACLs, defaultsACLs, canon, phaseAllowedRates, allowFetchState) {
						continue
					}
					snapBinds := slotBinds.snapshot()
					for _, cand := range haproxyGPCIncCandidateKeys(snapBinds, gpcSlot, gpcRate) {
						bindReq := &haproxySlotBindAssert{
							binds:       snapBinds,
							slot:        gpcSlot,
							targetTable: cand.tableName,
							targetKey:   cand.trackKey,
						}
						if !haproxyGPCIncHasUnboundedTail(
							rest, cand.tableName, cand.trackKey, gpcRate, bindReq,
							phaseShortCircuits, feCtx, uncondTrackedKeys,
							allowFetchState, allowZeroCanonFetch, curEpochs, snapBinds,
							&sectionPrepWork,
						) {
							if isSectionBudgetBlown() {
								sectionBudgetExhausted = true
								break
							}
							continue
						}
						markHAProxyNestedBool(gpcIncSlots, gpcSlot, gpcRate)
						markHAProxyNestedBool(gpcIncTables, cand.tableName, gpcRate)
						markHAProxyNestedBool(gpcIncKeys, cand, gpcRate)
					}
					if sectionBudgetExhausted {
						break
					}
					continue
				}

				if !isEnforceAction {
					continue
				}
				if !checkPhaseFallthrough() {
					break
				}

				if len(trackEvents) > 0 {
					trackedSlots := make(map[int]map[string]bool)
					trackedTables := make(map[string]map[string]bool)
					for _, ev := range trackEvents {
						for r := range ev.rates {
							if r == "gpc0_rate" || r == "gpc1_rate" {
								tk := haproxyTableKey{tableName: ev.tableName, trackKey: ev.trackKey}
								inc := gpcIncKeys[tk][r] || everGPCIncKeys[tk][r]
								if !inc {
									continue
								}
							}
							if trackedSlots[ev.slot] == nil {
								trackedSlots[ev.slot] = make(map[string]bool)
							}
							if trackedTables[ev.tableName] == nil {
								trackedTables[ev.tableName] = make(map[string]bool)
							}
							trackedSlots[ev.slot][r] = true
							trackedTables[ev.tableName][r] = true
							if ev.tableName == "" && blk.Name != "" {
								if trackedTables[blk.Name] == nil {
									trackedTables[blk.Name] = make(map[string]bool)
								}
								trackedTables[blk.Name][r] = true
							}
						}
					}
					if len(trackedSlots) > 0 {
						snapBinds := slotBinds.snapshot()
						enforceZeroCanonFetch := func(cf haproxyRateFetch) bool {
							if !trackedTablesSoFar[cf.tableName][cf.rateType] {
								return true
							}
							if cf.rateType == "gpc0_rate" || cf.rateType == "gpc1_rate" {
								if cf.trackKey != "" {
									tk := haproxyTableKey{tableName: cf.tableName, trackKey: cf.trackKey}
									return !gpcIncKeys[tk][cf.rateType] && !everGPCIncKeys[tk][cf.rateType]
								}
								return !gpcIncTables[cf.tableName][cf.rateType] && !everGPCIncTables[cf.tableName][cf.rateType]
							}
							return false
						}
						enforceFetchState := func(raw haproxyRateFetch) haproxyFetchConstState {
							if st, ok := feCtx.unstoredFetchState(raw, snapBinds, curEpochs); ok {
								return st
							}
							if raw.usesSlot {
								n := snapBinds.len(raw.slot)
								if n == 0 {
									return haproxyFetchUnavailable
								}
								if raw.tableName == "" && !trackedSlotsSoFar[raw.slot][raw.rateType] {
									return haproxyFetchUnavailable
								}
								alwaysZeroWhenBound := false
								if raw.tableName != "" {
									canonTbl := canon.canonTable(raw.tableName)
									if !trackedTablesSoFar[canonTbl][raw.rateType] {
										alwaysZeroWhenBound = true
									} else if raw.rateType == "gpc0_rate" || raw.rateType == "gpc1_rate" {
										alwaysZeroWhenBound = true
										if len(gpcIncKeys) > 0 || len(everGPCIncKeys) > 0 {
											for i := 0; i < n; i++ {
												ev := snapBinds.at(raw.slot, i)
												tk := haproxyTableKey{tableName: canonTbl, trackKey: ev.trackKey}
												if gpcIncKeys[tk][raw.rateType] || everGPCIncKeys[tk][raw.rateType] {
													alwaysZeroWhenBound = false
													break
												}
											}
										}
									}
								} else if raw.rateType == "gpc0_rate" || raw.rateType == "gpc1_rate" {
									alwaysZeroWhenBound = true
									if len(gpcIncKeys) > 0 || len(everGPCIncKeys) > 0 {
										for i := 0; i < n; i++ {
											ev := snapBinds.at(raw.slot, i)
											if ev.rates[raw.rateType] {
												tk := haproxyTableKey{tableName: ev.globalTable, trackKey: ev.trackKey}
												if gpcIncKeys[tk][raw.rateType] || everGPCIncKeys[tk][raw.rateType] {
													alwaysZeroWhenBound = false
													break
												}
											}
										}
									}
								}
								if alwaysZeroWhenBound {
									if canon.slotUncondBound[raw.slot] && (raw.tableName != "" || snapBinds.allEventsStoreRate(raw.slot, raw.rateType)) {
										return haproxyFetchZero
									}
									return haproxyFetchCondZero
								}
								return haproxyFetchDynamic
							}
							if enforceZeroCanonFetch(canon.canonicalize(raw)) {
								return haproxyFetchZero
							}
							return haproxyFetchDynamic
						}
						if haproxyRuleEnforcesRateLimit(
							rest, trackedSlots, trackedTables, sectionACLs, defaultsACLs, canon, feTableStoresRate, feTableHasAnyEntry,
							phaseAllowedRates, phaseShortCircuits, allowFetchState, allowZeroCanonFetch,
							uncondTrackedKeys, enforceFetchState, enforceZeroCanonFetch,
							curEpochs, snapBinds, &sectionPrepWork,
						) {
							hasRateEnforcedRule = true
							break
						}
						if isSectionBudgetBlown() {
							sectionBudgetExhausted = true
							break
						}
					}
				}

				// Non-rate-enforcing deny/tarpit/reject/silent-drop terminates matching traffic
				// before any subsequent rule in this phase can execute.
				if nonRateDeny, okNonRate := haproxyExtractNonRateDenyShortCircuit(rest, sectionACLs, defaultsACLs, canon, allowFetchState); okNonRate {
					nonRateDeny.id = nextSCRuleID
					nextSCRuleID++
					nonRateDeny.epochs = curEpochs
					nonRateDeny.slotBinds = slotBinds.snapshot()
					wasUnparsed := nonRateDeny.parsedBranches == nil
					preparseHAProxyPhase4Rule(&nonRateDeny)
					phaseShortCircuits = append(phaseShortCircuits, nonRateDeny)
					phaseBlockerInputs = append(phaseBlockerInputs, makeHAProxySingleShortCircuitInput(nonRateDeny, feCtx, allowFetchState, allowZeroCanonFetch))
					phaseTriv.addBlocker(nonRateDeny, feCtx)
					if wasUnparsed {
						if haproxyActionIsUnconditionallyTrue(nonRateDeny.rest, sectionACLs, defaultsACLs, canon, allowFetchState) {
							phaseStopped = true
							break
						}
						for cf, ivs := range haproxyAllowRuleMatchedIntervals(nonRateDeny.rest, sectionACLs, defaultsACLs, canon, allowFetchState) {
							merged := haproxyNormalizeIntervals(append(phaseAllowedRates[cf], ivs...))
							phaseAllowedRates[cf] = merged
							if haproxyIntervalsCoverAll(merged) {
								phaseStopped = true
							}
						}
					} else if nonRateDeny.polarity == "if" && haproxyBranchesAreTautology(nonRateDeny.parsedBranches, sectionACLs, defaultsACLs, canon, allowFetchState) {
						phaseStopped = true
						break
					}
				}
			}
		}

		name := blk.Name
		if name == "" {
			name = publicBindAddr
		}
		if hasRateEnforcedRule && !sectionBudgetExhausted {
			if parseOK {
				fp.Hardening.AddWAFControl(fmt.Sprintf("haproxy-rate-limit:%s:%s", blk.Kind, strings.ToLower(strings.TrimSpace(name))))
			}
			continue
		}

		fp.Hardening.HasMissingWAFOrRateLimit = true
		exempt, exemptNote := lookupExemptionLines(exempts, blk.Line, publicBindLine)
		safeName := sanitizeFindingText(name)
		safeBind := sanitizeFindingText(publicBindAddr)
		fpKey := "haproxy-ratelimit:" + safeName
		if blk.Kind != "frontend" {
			fpKey = fmt.Sprintf("haproxy-ratelimit:%s:%s", blk.Kind, safeName)
		}
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fpKey),
			RuleID:      policy.RuleHardeningWAF,
			File:        relPath,
			Line:        maxLine(blk.Line, publicBindLine),
			Message:     fmt.Sprintf("Public HAProxy %s %q (%s) lacks stick-table rate-limiting enforcement", blk.Kind, safeName, safeBind),
			Remediation: "Add `stick-table type ip size 100k expire 30s store http_req_rate(10s)`, `http-request track-sc0 src`, and `http-request deny deny_status 429 if { sc_http_req_rate(0) gt <limit> }` (or `tarpit`).",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

func isHAProxyPositiveDuration(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return false
	}
	numStr := s
	switch {
	case strings.HasSuffix(s, "us"), strings.HasSuffix(s, "ms"):
		numStr = s[:len(s)-2]
	case strings.HasSuffix(s, "s"), strings.HasSuffix(s, "m"), strings.HasSuffix(s, "h"), strings.HasSuffix(s, "d"):
		numStr = s[:len(s)-1]
	}
	if numStr == "" {
		return false
	}
	hasNonZero := false
	for i := 0; i < len(numStr); i++ {
		c := numStr[i]
		if c < '0' || c > '9' {
			return false
		}
		if c != '0' {
			hasNonZero = true
		}
	}
	return hasNonZero
}

func parseHAProxyStickTableStoreRate(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	open := strings.IndexByte(s, '(')
	if open <= 0 || !strings.HasSuffix(s, ")") {
		return ""
	}
	period := strings.TrimSpace(s[open+1 : len(s)-1])
	if !isHAProxyPositiveDuration(period) {
		return ""
	}
	name := strings.TrimSpace(s[:open])
	switch name {
	case "http_req_rate", "http_err_rate", "conn_rate", "sess_rate",
		"bytes_in_rate", "bytes_out_rate", "gpc0_rate", "gpc1_rate":
		return name
	default:
		return ""
	}
}

func parseHAProxyGPCIncAction(lowerAction string) (rateType string, slot int, ok bool) {
	open := strings.IndexByte(lowerAction, '(')
	if open <= 0 || !strings.HasSuffix(lowerAction, ")") {
		return "", 0, false
	}
	fn := lowerAction[:open]
	inner := strings.TrimSpace(lowerAction[open+1 : len(lowerAction)-1])
	switch fn {
	case "sc-inc-gpc0":
		v, err := strconv.Atoi(inner)
		if err != nil || v < 0 {
			return "", 0, false
		}
		return "gpc0_rate", v, true
	case "sc-inc-gpc1":
		v, err := strconv.Atoi(inner)
		if err != nil || v < 0 {
			return "", 0, false
		}
		return "gpc1_rate", v, true
	case "sc-inc-gpc":
		parts := strings.Split(inner, ",")
		if len(parts) != 2 {
			return "", 0, false
		}
		gpcIdx, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		scSlot, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || scSlot < 0 {
			return "", 0, false
		}
		switch gpcIdx {
		case 0:
			return "gpc0_rate", scSlot, true
		case 1:
			return "gpc1_rate", scSlot, true
		}
	}
	return "", 0, false
}

func haproxyStickTableStoredRateTypes(args []string) map[string]bool {
	var out map[string]bool
	for i := 0; i < len(args); i++ {
		if !strings.EqualFold(args[i], "store") || i+1 >= len(args) {
			continue
		}
		i++
		for _, part := range strings.Split(args[i], ",") {
			rateType := parseHAProxyStickTableStoreRate(part)
			if rateType == "" {
				continue
			}
			if out == nil {
				out = make(map[string]bool)
			}
			out[rateType] = true
		}
	}
	return out
}

func parseHAProxyTrackSCSlot(lowerAction string) (int, bool) {
	if !strings.HasPrefix(lowerAction, "track-sc") || len(lowerAction) <= len("track-sc") {
		return 0, false
	}
	suffix := lowerAction[len("track-sc"):]
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.Atoi(suffix)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

type haproxyRateFetch struct {
	usesSlot  bool
	isSrc     bool
	slot      int
	trackKey  string
	tableName string
	rateType  string
}

type haproxyFetchCanon struct {
	sectionName         string
	slotTables          map[int]string
	slotKeys            map[int]string
	slotAmbiguous       map[int]bool
	slotCandidateTables map[int]map[string]bool
	slotUncondBound     map[int]bool
}

func newHAProxyFetchCanon(sectionName string) haproxyFetchCanon {
	return haproxyFetchCanon{
		sectionName:         strings.TrimSpace(sectionName),
		slotTables:          make(map[int]string),
		slotKeys:            make(map[int]string),
		slotAmbiguous:       make(map[int]bool),
		slotCandidateTables: make(map[int]map[string]bool),
		slotUncondBound:     make(map[int]bool),
	}
}

func (c *haproxyFetchCanon) syncUncondBound(src map[int]bool) {
	for k := range c.slotUncondBound {
		delete(c.slotUncondBound, k)
	}
	for k, v := range src {
		if v {
			c.slotUncondBound[k] = true
		}
	}
}

func (c haproxyFetchCanon) canonTable(raw string) string {
	tbl := strings.TrimSpace(raw)
	if tbl != "" && c.sectionName != "" && tbl == c.sectionName {
		return ""
	}
	return tbl
}

func (c *haproxyFetchCanon) recordSlot(slot int, canonTbl, trackKey string) {
	markHAProxyNestedBool(c.slotCandidateTables, slot, canonTbl)
	if c.slotAmbiguous[slot] {
		return
	}
	if prevTbl, exists := c.slotTables[slot]; exists {
		if prevTbl != canonTbl || c.slotKeys[slot] != trackKey {
			c.slotAmbiguous[slot] = true
			delete(c.slotTables, slot)
			delete(c.slotKeys, slot)
		}
		return
	}
	c.slotTables[slot] = canonTbl
	c.slotKeys[slot] = trackKey
}

func (c haproxyFetchCanon) canonicalize(f haproxyRateFetch) haproxyRateFetch {
	out := f
	out.tableName = c.canonTable(out.tableName)
	if out.usesSlot {
		if boundTbl, hasSlot := c.slotTables[out.slot]; hasSlot && !c.slotAmbiguous[out.slot] {
			effTbl := out.tableName
			if effTbl == "" {
				effTbl = boundTbl
			}
			key := c.slotKeys[out.slot]
			if key != "" {
				return haproxyRateFetch{
					usesSlot:  false,
					isSrc:     key == "src",
					trackKey:  key,
					tableName: effTbl,
					rateType:  out.rateType,
				}
			}
			out.tableName = effTbl
		}
	} else if out.isSrc {
		out.trackKey = "src"
	}
	return out
}

func parseHAProxyRateFetch(rawToken string) (haproxyRateFetch, bool) {
	tok := strings.TrimSpace(rawToken)
	tok = strings.TrimLeft(tok, "{!")
	tok = strings.TrimRight(tok, "}")
	if tok == "" {
		return haproxyRateFetch{}, false
	}

	var namePart, argBody string
	if open := strings.IndexByte(tok, '('); open >= 0 {
		closeIdx := strings.IndexByte(tok[open:], ')')
		// Reject unclosed parens or trailing sample converters (e.g. `sc_http_req_rate(0),mul(0)`).
		if closeIdx < 0 || open+closeIdx != len(tok)-1 {
			return haproxyRateFetch{}, false
		}
		namePart = strings.ToLower(strings.TrimSpace(tok[:open]))
		argBody = tok[open+1 : open+closeIdx]
	} else {
		// Reject sample converters on paren-free fetches (e.g. `sc0_http_req_rate,neg`).
		if strings.IndexByte(tok, ',') >= 0 {
			return haproxyRateFetch{}, false
		}
		namePart = strings.ToLower(tok)
	}

	var argList []string
	if strings.TrimSpace(argBody) != "" {
		for _, p := range strings.Split(argBody, ",") {
			argList = append(argList, strings.TrimSpace(p))
		}
	}

	isKnownRate := func(r string) bool {
		switch r {
		case "http_req_rate", "http_err_rate", "conn_rate", "sess_rate",
			"bytes_in_rate", "bytes_out_rate", "gpc0_rate", "gpc1_rate":
			return true
		default:
			return false
		}
	}

	// sc_<rate>(<slot>[,<table>])
	if strings.HasPrefix(namePart, "sc_") {
		rt := namePart[len("sc_"):]
		if !isKnownRate(rt) || len(argList) == 0 || len(argList) > 2 {
			return haproxyRateFetch{}, false
		}
		slot, err := strconv.Atoi(argList[0])
		if err != nil || slot < 0 {
			return haproxyRateFetch{}, false
		}
		tbl := ""
		if len(argList) == 2 {
			tbl = argList[1]
		}
		return haproxyRateFetch{usesSlot: true, slot: slot, tableName: tbl, rateType: rt}, true
	}

	// sc<N>_<rate>([<table>])
	if strings.HasPrefix(namePart, "sc") {
		if us := strings.IndexByte(namePart, '_'); us > 2 {
			slotStr := namePart[2:us]
			rt := namePart[us+1:]
			if isKnownRate(rt) && len(argList) <= 1 {
				if slot, err := strconv.Atoi(slotStr); err == nil && slot >= 0 {
					tbl := ""
					if len(argList) == 1 {
						tbl = argList[0]
					}
					return haproxyRateFetch{usesSlot: true, slot: slot, tableName: tbl, rateType: rt}, true
				}
			}
		}
	}

	// src_<rate>([<table>]) or table_<rate>([<table>])
	for _, prefix := range []string{"src_", "table_"} {
		if strings.HasPrefix(namePart, prefix) {
			rt := namePart[len(prefix):]
			if isKnownRate(rt) && len(argList) <= 1 {
				tbl := ""
				if len(argList) == 1 {
					tbl = argList[0]
				}
				trackKey := ""
				if prefix == "src_" {
					trackKey = "src"
				}
				return haproxyRateFetch{usesSlot: false, isSrc: prefix == "src_", trackKey: trackKey, tableName: tbl, rateType: rt}, true
			}
		}
	}
	return haproxyRateFetch{}, false
}

func (f haproxyRateFetch) matchesTracked(trackedSlots map[int]map[string]bool, trackedTables map[string]map[string]bool) bool {
	if f.usesSlot {
		if !trackedSlots[f.slot][f.rateType] {
			return false
		}
		if f.tableName != "" && !trackedTables[f.tableName][f.rateType] {
			return false
		}
		return true
	}
	if f.tableName != "" {
		return trackedTables[f.tableName][f.rateType]
	}
	return trackedTables[""][f.rateType]
}

type haproxyRatePredicate struct {
	fetch haproxyRateFetch
	op    string // "gt", "ge", "lt", "le", "eq", "range", "empty"
	val   int
	hiVal int
}

func (p haproxyRatePredicate) isAlwaysTrue() bool {
	return (p.op == "ge" && p.val <= 0) || (p.op == "gt" && p.val < 0)
}

func (p haproxyRatePredicate) enforcesUpperBound(inverted bool) bool {
	if !inverted {
		return (p.op == "gt" && p.val >= 0) || (p.op == "ge" && p.val >= 1)
	}
	return (p.op == "lt" && p.val >= 1) ||
		(p.op == "le" && p.val >= 0) ||
		(p.op == "eq" && p.val >= 0) ||
		(p.op == "range" && p.hiVal >= 0)
}

func parseHAProxyIntIntervals(tokens []string) ([]haproxyRateInterval, bool) {
	preds, ok := parseHAProxyIntPredicates(haproxyRateFetch{}, tokens)
	if !ok {
		return nil, false
	}
	return haproxyIntervalsForPreds(preds), true
}

func parseHAProxyIntPredicates(fetch haproxyRateFetch, tokens []string) ([]haproxyRatePredicate, bool) {
	idx := 0
	for idx < len(tokens) {
		t := strings.TrimSpace(tokens[idx])
		if t == "--" {
			idx++
			break
		}
		if strings.HasPrefix(t, "-") {
			if len(t) > 1 && t[1] >= '0' && t[1] <= '9' {
				break
			}
			switch t {
			case "-f":
				// External pattern files cannot be statically verified.
				return nil, false
			case "-m":
				if idx+1 >= len(tokens) || !strings.EqualFold(strings.TrimSpace(tokens[idx+1]), "int") {
					return nil, false
				}
				idx += 2
			default:
				idx++
			}
			continue
		}
		break
	}
	if idx >= len(tokens) {
		return nil, false
	}
	var preds []haproxyRatePredicate
	for idx < len(tokens) {
		op := strings.ToLower(strings.TrimSpace(tokens[idx]))
		if op == "" {
			idx++
			continue
		}
		switch op {
		case "gt", "ge", "lt", "le", "eq":
			if idx+1 >= len(tokens) {
				return nil, false
			}
			v, err := strconv.Atoi(strings.TrimSpace(tokens[idx+1]))
			if err != nil {
				return nil, false
			}
			preds = append(preds, haproxyRatePredicate{fetch: fetch, op: op, val: v})
			idx += 2
		default:
			if loStr, hiStr, hasColon := strings.Cut(op, ":"); hasColon {
				loStr = strings.TrimSpace(loStr)
				hiStr = strings.TrimSpace(hiStr)
				switch {
				case hiStr == "" && loStr != "":
					lo, err := strconv.Atoi(loStr)
					if err != nil {
						return nil, false
					}
					preds = append(preds, haproxyRatePredicate{fetch: fetch, op: "ge", val: lo})
				case (loStr == "" || loStr == "0") && hiStr != "":
					hi, err := strconv.Atoi(hiStr)
					if err != nil {
						return nil, false
					}
					preds = append(preds, haproxyRatePredicate{fetch: fetch, op: "le", val: hi})
				case loStr != "" && hiStr != "":
					lo, errLo := strconv.Atoi(loStr)
					hi, errHi := strconv.Atoi(hiStr)
					if errLo != nil || errHi != nil {
						return nil, false
					}
					if lo > hi {
						preds = append(preds, haproxyRatePredicate{fetch: fetch, op: "empty"})
					} else {
						preds = append(preds, haproxyRatePredicate{fetch: fetch, op: "range", val: lo, hiVal: hi})
					}
				default:
					return nil, false
				}
				idx++
				continue
			}
			v, err := strconv.Atoi(op)
			if err != nil {
				return nil, false
			}
			preds = append(preds, haproxyRatePredicate{fetch: fetch, op: "eq", val: v})
			idx++
		}
	}
	if len(preds) == 0 {
		return nil, false
	}
	return preds, true
}

func parseHAProxyRatePredicates(tokens []string) ([]haproxyRatePredicate, bool) {
	if len(tokens) == 0 {
		return nil, false
	}
	fetch, ok := parseHAProxyRateFetch(tokens[0])
	if !ok {
		return nil, false
	}
	return parseHAProxyIntPredicates(fetch, tokens[1:])
}

const haproxyMaxNamedACLNonRateKeys = 64

type haproxyNamedACLKey struct {
	key    string
	dom    uint8
	tokens []string
}

type haproxyNamedACL struct {
	ratePreds      []haproxyRatePredicate
	nonRateKeys    []haproxyNamedACLKey
	nonRateDomains uint8
	nonRateCapped  bool
	hasNonRate     bool
	alwaysTrue     bool
	alwaysFalse    bool
}

func haproxyNormalizedAnonKey(tokens []string) string {
	parts := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if t := strings.TrimSpace(tok); t != "" {
			parts = append(parts, t)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "anon:" + strings.Join(parts, " ")
}

func recordHAProxyNamedACL(dst map[string]haproxyNamedACL, name string, exprTokens []string) {
	entry := dst[name]
	if len(exprTokens) == 1 {
		switch strings.ToLower(strings.TrimSpace(exprTokens[0])) {
		case "always_true":
			entry.alwaysTrue = true
			dst[name] = entry
			return
		case "always_false":
			entry.alwaysFalse = true
			dst[name] = entry
			return
		}
	}
	if preds, ok := parseHAProxyRatePredicates(exprTokens); ok {
		entry.ratePreds = append(entry.ratePreds, preds...)
	} else {
		entry.hasNonRate = true
		dom := haproxyFetchDomainsForTokens(exprTokens)
		entry.nonRateDomains |= dom
		if !entry.nonRateCapped {
			if key := haproxyNormalizedAnonKey(exprTokens); key != "" {
				dup := false
				for _, prev := range entry.nonRateKeys {
					if prev.key == key {
						dup = true
						break
					}
				}
				if !dup {
					if len(entry.nonRateKeys) >= haproxyMaxNamedACLNonRateKeys {
						entry.nonRateCapped = true
						entry.nonRateKeys = nil
					} else {
						tokCopy := make([]string, len(exprTokens))
						copy(tokCopy, exprTokens)
						entry.nonRateKeys = append(entry.nonRateKeys, haproxyNamedACLKey{key: key, dom: dom, tokens: tokCopy})
					}
				}
			}
		}
	}
	dst[name] = entry
}

type haproxyCondTerm struct {
	negated    bool
	isAnon     bool
	anonTokens []string
	anonKey    string
	aclName    string
}

func parseHAProxyCondBranches(condTokens []string) [][]haproxyCondTerm {
	var branches [][]haproxyCondTerm
	var cur []haproxyCondTerm
	pendingNeg := false

	for i := 0; i < len(condTokens); i++ {
		tok := strings.TrimSpace(condTokens[i])
		if tok == "" {
			continue
		}
		if tok == "||" || strings.EqualFold(tok, "or") {
			if len(cur) > 0 {
				branches = append(branches, cur)
				cur = nil
			}
			pendingNeg = false
			continue
		}
		if tok == "!" {
			pendingNeg = !pendingNeg
			continue
		}
		neg := pendingNeg
		pendingNeg = false
		if strings.HasPrefix(tok, "!") {
			neg = !neg
			tok = tok[1:]
		}
		if tok == "" {
			pendingNeg = neg
			continue
		}
		if strings.HasPrefix(tok, "{") {
			var inner []string
			rest := tok[1:]
			closed := false
			if strings.HasSuffix(rest, "}") {
				closed = true
				rest = strings.TrimSuffix(rest, "}")
			}
			if strings.TrimSpace(rest) != "" {
				inner = append(inner, strings.TrimSpace(rest))
			}
			for !closed && i+1 < len(condTokens) {
				i++
				nt := strings.TrimSpace(condTokens[i])
				if nt == "}" {
					closed = true
					break
				}
				if strings.HasSuffix(nt, "}") {
					closed = true
					nt = strings.TrimSuffix(nt, "}")
				}
				if nt != "" {
					inner = append(inner, nt)
				}
			}
			cur = append(cur, haproxyCondTerm{negated: neg, isAnon: true, anonTokens: inner, anonKey: haproxyNormalizedAnonKey(inner)})
			continue
		}
		cur = append(cur, haproxyCondTerm{negated: neg, aclName: tok})
	}
	if len(cur) > 0 {
		branches = append(branches, cur)
	}
	return branches
}

// haproxyTermConstEval returns (constVal, isConst) for a single condition term.
func haproxyTermConstEval(term haproxyCondTerm, sectionACLs, defaultsACLs map[string]haproxyNamedACL, canon haproxyFetchCanon, fetchState func(haproxyRateFetch) haproxyFetchConstState) (bool, bool) {
	if term.isAnon {
		if len(term.anonTokens) == 1 {
			switch strings.ToLower(term.anonTokens[0]) {
			case "always_true":
				return !term.negated, true
			case "always_false":
				return term.negated, true
			}
		}
		if preds, ok := parseHAProxyRatePredicates(term.anonTokens); ok && len(preds) > 0 {
			ivs := haproxyIntervalsForPreds(preds)
			st := haproxyFetchDynamic
			if fetchState != nil {
				st = fetchState(preds[0].fetch)
			}
			switch st {
			case haproxyFetchUnavailable:
				// Failed sample fetch makes the positive ACL match FALSE for every operator;
				// negation (`!` / `unless`) applies afterwards.
				return term.negated, true
			case haproxyFetchZero:
				matchesZero := haproxyIntervalsContainZero(ivs)
				return matchesZero != term.negated, true
			case haproxyFetchCondZero:
				if !haproxyIntervalsContainZero(ivs) {
					return term.negated, true
				}
				return false, false
			case haproxyFetchDynamic:
			}
			if len(ivs) == 0 {
				return term.negated, true
			}
			if haproxyIntervalsCoverAll(ivs) && (!preds[0].fetch.usesSlot || canon.slotUncondBound[preds[0].fetch.slot]) {
				return !term.negated, true
			}
		}
		return false, false
	}
	switch strings.ToUpper(term.aclName) {
	case "TRUE":
		return !term.negated, true
	case "FALSE":
		return term.negated, true
	}
	if acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs); ok {
		if acl.alwaysTrue {
			return !term.negated, true
		}
		if acl.alwaysFalse && !acl.hasNonRate && len(acl.ratePreds) == 0 {
			return term.negated, true
		}
		if len(acl.ratePreds) > 0 {
			byFetch := make(map[haproxyRateFetch][]haproxyRatePredicate)
			byFetchGuaranteedAvail := make(map[haproxyRateFetch]bool)
			anyZeroTrue := false
			hasNonConstCondZero := false
			for _, p := range acl.ratePreds {
				st := haproxyFetchDynamic
				if fetchState != nil {
					st = fetchState(p.fetch)
				}
				switch st {
				case haproxyFetchUnavailable:
					continue
				case haproxyFetchZero:
					if haproxyIntervalsContainZero(haproxyIntervalsForPreds([]haproxyRatePredicate{p})) {
						anyZeroTrue = true
					}
					continue
				case haproxyFetchCondZero:
					if haproxyIntervalsContainZero(haproxyIntervalsForPreds([]haproxyRatePredicate{p})) {
						hasNonConstCondZero = true
					}
					continue
				case haproxyFetchDynamic:
				}
				var cf haproxyRateFetch
				avail := !p.fetch.usesSlot || canon.slotUncondBound[p.fetch.slot]
				if p.fetch.usesSlot && !canon.slotUncondBound[p.fetch.slot] {
					cf = haproxyRateFetch{
						usesSlot:  true,
						slot:      p.fetch.slot,
						tableName: canon.canonTable(p.fetch.tableName),
						rateType:  p.fetch.rateType,
					}
				} else {
					cf = canon.canonicalize(p.fetch)
				}
				byFetch[cf] = append(byFetch[cf], p)
				if avail {
					byFetchGuaranteedAvail[cf] = true
				}
			}
			if anyZeroTrue {
				return !term.negated, true
			}
			anyAlwaysTrue := false
			allAlwaysFalse := !hasNonConstCondZero
			for cf, fPreds := range byFetch {
				ivs := haproxyIntervalsForPreds(fPreds)
				if haproxyIntervalsCoverAll(ivs) && byFetchGuaranteedAvail[cf] {
					anyAlwaysTrue = true
				}
				if len(ivs) > 0 {
					allAlwaysFalse = false
				}
			}
			if anyAlwaysTrue {
				return !term.negated, true
			}
			if !acl.hasNonRate && allAlwaysFalse {
				return term.negated, true
			}
		}
	}
	return false, false
}

func lookupHAProxyNamedACL(name string, sectionACLs, defaultsACLs map[string]haproxyNamedACL) (haproxyNamedACL, bool) {
	if a, ok := sectionACLs[name]; ok {
		return a, true
	}
	a, ok := defaultsACLs[name]
	return a, ok
}

type haproxyRateInterval struct {
	lo int
	hi int
}

func haproxyNormalizeIntervals(in []haproxyRateInterval) []haproxyRateInterval {
	if len(in) <= 1 {
		return in
	}
	sort.Slice(in, func(i, j int) bool {
		if in[i].lo != in[j].lo {
			return in[i].lo < in[j].lo
		}
		return in[i].hi < in[j].hi
	})
	out := make([]haproxyRateInterval, 0, len(in))
	cur := in[0]
	for _, iv := range in[1:] {
		if cur.hi == math.MaxInt || iv.lo <= cur.hi+1 {
			if iv.hi > cur.hi {
				cur.hi = iv.hi
			}
			continue
		}
		out = append(out, cur)
		cur = iv
	}
	out = append(out, cur)
	return out
}

func haproxyIntersectIntervals(a, b []haproxyRateInterval) []haproxyRateInterval {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	var out []haproxyRateInterval
	for _, ia := range a {
		for _, ib := range b {
			lo := ia.lo
			if ib.lo > lo {
				lo = ib.lo
			}
			hi := ia.hi
			if ib.hi < hi {
				hi = ib.hi
			}
			if lo <= hi {
				out = append(out, haproxyRateInterval{lo: lo, hi: hi})
			}
		}
	}
	return haproxyNormalizeIntervals(out)
}

func haproxyComplementIntervals(in []haproxyRateInterval) []haproxyRateInterval {
	norm := haproxyNormalizeIntervals(in)
	if len(norm) == 0 {
		return []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
	}
	var out []haproxyRateInterval
	cur := 0
	for _, iv := range norm {
		if cur < iv.lo {
			out = append(out, haproxyRateInterval{lo: cur, hi: iv.lo - 1})
		}
		if iv.hi == math.MaxInt {
			return out
		}
		cur = iv.hi + 1
	}
	out = append(out, haproxyRateInterval{lo: cur, hi: math.MaxInt})
	return out
}

func haproxyIntervalsForPreds(preds []haproxyRatePredicate) []haproxyRateInterval {
	var out []haproxyRateInterval
	for _, p := range preds {
		switch p.op {
		case "gt":
			if p.val < 0 {
				out = append(out, haproxyRateInterval{lo: 0, hi: math.MaxInt})
			} else if p.val < math.MaxInt {
				out = append(out, haproxyRateInterval{lo: p.val + 1, hi: math.MaxInt})
			}
		case "ge":
			lo := p.val
			if lo < 0 {
				lo = 0
			}
			out = append(out, haproxyRateInterval{lo: lo, hi: math.MaxInt})
		case "lt":
			if p.val > 0 {
				out = append(out, haproxyRateInterval{lo: 0, hi: p.val - 1})
			}
		case "le":
			if p.val >= 0 {
				out = append(out, haproxyRateInterval{lo: 0, hi: p.val})
			}
		case "eq":
			if p.val >= 0 {
				out = append(out, haproxyRateInterval{lo: p.val, hi: p.val})
			}
		case "range":
			lo := p.val
			if lo < 0 {
				lo = 0
			}
			if lo <= p.hiVal {
				out = append(out, haproxyRateInterval{lo: lo, hi: p.hiVal})
			}
		case "empty":
		}
	}
	return haproxyNormalizeIntervals(out)
}

func haproxyIntervalsCoverAll(in []haproxyRateInterval) bool {
	norm := haproxyNormalizeIntervals(in)
	return len(norm) == 1 && norm[0].lo == 0 && norm[0].hi == math.MaxInt
}

func haproxyIntervalsContainZero(in []haproxyRateInterval) bool {
	for _, iv := range in {
		if iv.lo <= 0 && iv.hi >= 0 {
			return true
		}
	}
	return false
}

func haproxyIntervalsUnboundedAbove(in []haproxyRateInterval) bool {
	return len(in) > 0 && in[len(in)-1].hi == math.MaxInt
}

func haproxyCondTermAtomKey(term haproxyCondTerm) string {
	if !term.isAnon {
		return "acl:" + strings.TrimSpace(term.aclName)
	}
	if term.anonKey != "" {
		return term.anonKey
	}
	return haproxyNormalizedAnonKey(term.anonTokens)
}

// haproxyAnalyzeAndBranch checks whether a conjunction of condition terms is unsatisfiable
// (constant false, direct positive/negated atom contradiction, or empty numeric rate bound
// intersection on any canonical rate fetch) and returns the narrowed feasible rate intervals per
// canonical fetch.
func haproxyAnalyzeAndBranch(
	br []haproxyCondTerm,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) (dead bool, bounds map[haproxyRateFetch][]haproxyRateInterval) {
	seenPos := make(map[string]bool, len(br))
	seenNeg := make(map[string]bool, len(br))
	bounds = make(map[haproxyRateFetch][]haproxyRateInterval)

	applyCanonConstraint := func(f haproxyRateFetch, allowed []haproxyRateInterval) bool {
		cur, exists := bounds[f]
		if !exists {
			cur = []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
		}
		next := haproxyIntersectIntervals(cur, allowed)
		bounds[f] = next
		return len(next) == 0
	}

	type haproxyExactStrDomain struct {
		hasCS     bool
		csAllowed map[string]struct{}
		hasCI     bool
		ciAllowed map[string]struct{}
	}
	var posMultiRateACLs []map[haproxyRateFetch][]haproxyRateInterval
	var exactDomains map[string]*haproxyExactStrDomain
	checkPosExact := func(tokens []string) bool {
		pred, ok := parseHAProxyExactStrPred(tokens)
		if !ok {
			return false
		}
		if exactDomains == nil {
			exactDomains = make(map[string]*haproxyExactStrDomain, 3)
		}
		dom := exactDomains[pred.field]
		if dom == nil {
			dom = &haproxyExactStrDomain{}
			exactDomains[pred.field] = dom
		}
		if !pred.caseInsensitive {
			if !dom.hasCS {
				dom.hasCS = true
				dom.csAllowed = make(map[string]struct{}, len(pred.patterns))
				for _, p := range pred.patterns {
					dom.csAllowed[p] = struct{}{}
				}
				return false
			}
			next := make(map[string]struct{})
			for _, p := range pred.patterns {
				if _, exists := dom.csAllowed[p]; exists {
					next[p] = struct{}{}
				}
			}
			dom.csAllowed = next
			return len(dom.csAllowed) == 0
		}
		if !dom.hasCI {
			dom.hasCI = true
			dom.ciAllowed = make(map[string]struct{}, len(pred.patterns))
			for _, p := range pred.patterns {
				dom.ciAllowed[haproxyFoldStrKey(p)] = struct{}{}
			}
			return false
		}
		next := make(map[string]struct{})
		for _, p := range pred.patterns {
			k := haproxyFoldStrKey(p)
			if _, exists := dom.ciAllowed[k]; exists {
				next[k] = struct{}{}
			}
		}
		dom.ciAllowed = next
		return len(dom.ciAllowed) == 0
	}

	for _, term := range br {
		if val, isConst := haproxyTermConstEval(term, sectionACLs, defaultsACLs, canon, fetchState); isConst {
			if !val {
				return true, bounds
			}
			continue
		}
		key := haproxyCondTermAtomKey(term)
		if key != "" {
			if term.negated {
				if seenPos[key] {
					return true, bounds
				}
				if seenNeg[key] {
					continue
				}
				seenNeg[key] = true
			} else {
				if seenNeg[key] {
					return true, bounds
				}
				if seenPos[key] {
					continue
				}
				seenPos[key] = true
			}
		}

		if term.isAnon {
			if !term.negated && checkPosExact(term.anonTokens) {
				return true, bounds
			}
			if preds, ok := parseHAProxyRatePredicates(term.anonTokens); ok && len(preds) > 0 {
				allowed := haproxyIntervalsForPreds(preds)
				if term.negated {
					allowed = haproxyComplementIntervals(allowed)
				}
				// An unbound conditionally bound slot fails its sample fetch (positive match
				// FALSE, negated match TRUE). Thus positive terms require the slot to be bound
				// and match `allowed`, whereas negated terms can pass while unbound without
				// constraining the underlying table counter.
				if !preds[0].fetch.usesSlot || canon.slotUncondBound[preds[0].fetch.slot] || !term.negated {
					if applyCanonConstraint(canon.canonicalize(preds[0].fetch), allowed) {
						return true, bounds
					}
				}
			}
			continue
		}

		if !term.negated {
			if bToks, okB := haproxyBuiltinACLTokens(term.aclName); okB {
				if checkPosExact(bToks) {
					return true, bounds
				}
			} else if acl, okACL := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs); okACL && len(acl.nonRateKeys) == 1 && !acl.nonRateCapped && len(acl.ratePreds) == 0 && !acl.alwaysTrue {
				if checkPosExact(acl.nonRateKeys[0].tokens) {
					return true, bounds
				}
			}
		}
		acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs)
		if !ok || len(acl.ratePreds) == 0 {
			continue
		}
		if term.negated {
			// Negated named ACL requires EVERY OR-line of the ACL to be false.
			// Conditionally bound slot lines already fail (evaluate FALSE) when unbound,
			// so only guaranteed-available fetches constrain the underlying counter.
			uncondByFetch := make(map[haproxyRateFetch][]haproxyRatePredicate)
			for _, p := range acl.ratePreds {
				if fetchState != nil && fetchState(p.fetch) != haproxyFetchDynamic {
					continue
				}
				if p.fetch.usesSlot && !canon.slotUncondBound[p.fetch.slot] {
					continue
				}
				cf := canon.canonicalize(p.fetch)
				uncondByFetch[cf] = append(uncondByFetch[cf], p)
			}
			for cf, fPreds := range uncondByFetch {
				if ivs := haproxyIntervalsForPreds(fPreds); len(ivs) > 0 {
					if applyCanonConstraint(cf, haproxyComplementIntervals(ivs)) {
						return true, bounds
					}
				}
			}
			continue
		}
		byFetch := make(map[haproxyRateFetch][]haproxyRatePredicate)
		hasCondZeroSat := false
		for _, p := range acl.ratePreds {
			st := haproxyFetchDynamic
			if fetchState != nil {
				st = fetchState(p.fetch)
			}
			if st == haproxyFetchUnavailable || st == haproxyFetchZero {
				continue
			}
			if st == haproxyFetchCondZero {
				if haproxyIntervalsContainZero(haproxyIntervalsForPreds([]haproxyRatePredicate{p})) {
					hasCondZeroSat = true
				}
				continue
			}
			cf := canon.canonicalize(p.fetch)
			byFetch[cf] = append(byFetch[cf], p)
		}
		if hasCondZeroSat {
			continue
		}
		nonEmptyByFetch := make(map[haproxyRateFetch][]haproxyRateInterval, len(byFetch))
		for cf, fPreds := range byFetch {
			if ivs := haproxyIntervalsForPreds(fPreds); len(ivs) > 0 {
				nonEmptyByFetch[cf] = ivs
			}
		}
		switch {
		case !acl.hasNonRate && len(nonEmptyByFetch) == 1:
			for cf, ivs := range nonEmptyByFetch {
				if applyCanonConstraint(cf, ivs) {
					return true, bounds
				}
			}
		default:
			if !acl.hasNonRate && len(nonEmptyByFetch) > 1 {
				posMultiRateACLs = append(posMultiRateACLs, nonEmptyByFetch)
			}
		}
	}
	for _, dom := range exactDomains {
		if dom.hasCS && dom.hasCI {
			matched := false
			for s := range dom.csAllowed {
				if _, ok := dom.ciAllowed[haproxyFoldStrKey(s)]; ok {
					matched = true
					break
				}
			}
			if !matched {
				return true, bounds
			}
		}
	}
	// Verify every positive pure-rate multi-fetch named ACL still has at least one OR-clause
	// compatible with the branch's narrowed bounds.
	for _, m := range posMultiRateACLs {
		anySatisfiable := false
		for cf, ivs := range m {
			cur, exists := bounds[cf]
			if !exists {
				cur = []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
			}
			if len(haproxyIntersectIntervals(cur, ivs)) > 0 {
				anySatisfiable = true
				break
			}
		}
		if !anySatisfiable {
			return true, bounds
		}
	}
	return false, bounds
}

// haproxyBranchGuaranteedIntervals returns, for each canonical rate fetch `cf`, the intervals I
// such that whenever `cf` is in I, the AND-branch `br` is guaranteed to evaluate true regardless
// of other fetches and non-rate predicates.
func haproxyBranchGuaranteedIntervals(
	br []haproxyCondTerm,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) map[haproxyRateFetch][]haproxyRateInterval {
	candidates := make(map[haproxyRateFetch]bool)
	for _, term := range br {
		if _, isConst := haproxyTermConstEval(term, sectionACLs, defaultsACLs, canon, fetchState); isConst {
			continue
		}
		if term.isAnon {
			if preds, ok := parseHAProxyRatePredicates(term.anonTokens); ok && len(preds) > 0 {
				if fetchState == nil || fetchState(preds[0].fetch) == haproxyFetchDynamic {
					candidates[canon.canonicalize(preds[0].fetch)] = true
				}
			}
			continue
		}
		if acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs); ok {
			for _, p := range acl.ratePreds {
				if fetchState != nil && fetchState(p.fetch) != haproxyFetchDynamic {
					continue
				}
				candidates[canon.canonicalize(p.fetch)] = true
			}
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	out := make(map[haproxyRateFetch][]haproxyRateInterval)
	for cf := range candidates {
		allowed := []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
		guaranteed := true
		for _, term := range br {
			if val, isConst := haproxyTermConstEval(term, sectionACLs, defaultsACLs, canon, fetchState); isConst {
				if !val {
					guaranteed = false
					break
				}
				continue
			}
			if term.isAnon {
				preds, ok := parseHAProxyRatePredicates(term.anonTokens)
				if !ok || len(preds) == 0 || canon.canonicalize(preds[0].fetch) != cf {
					guaranteed = false
					break
				}
				if preds[0].fetch.usesSlot && !canon.slotUncondBound[preds[0].fetch.slot] && !term.negated {
					// A positive predicate on a conditionally bound slot evaluates FALSE when
					// unbound, so no counter value can guarantee the branch fires.
					guaranteed = false
					break
				}
				ivs := haproxyIntervalsForPreds(preds)
				if term.negated {
					ivs = haproxyComplementIntervals(ivs)
				}
				allowed = haproxyIntersectIntervals(allowed, ivs)
			} else {
				acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs)
				if !ok || len(acl.ratePreds) == 0 {
					guaranteed = false
					break
				}
				byFetch := make(map[haproxyRateFetch][]haproxyRatePredicate)
				hasCondZeroSat := false
				for _, p := range acl.ratePreds {
					st := haproxyFetchDynamic
					if fetchState != nil {
						st = fetchState(p.fetch)
					}
					if st == haproxyFetchUnavailable || st == haproxyFetchZero {
						continue
					}
					if st == haproxyFetchCondZero {
						if haproxyIntervalsContainZero(haproxyIntervalsForPreds([]haproxyRatePredicate{p})) {
							hasCondZeroSat = true
						}
						continue
					}
					isCondSlot := p.fetch.usesSlot && !canon.slotUncondBound[p.fetch.slot]
					if !term.negated && isCondSlot {
						// Positive line on a conditionally bound slot fails when unbound.
						continue
					}
					pcf := canon.canonicalize(p.fetch)
					byFetch[pcf] = append(byFetch[pcf], p)
				}
				if !term.negated {
					// Positive named ACL ORs all its lines: matching `cf`'s rate predicates
					// guarantees the ACL is true regardless of `acl.hasNonRate` or other fetches.
					fPreds, hasCF := byFetch[cf]
					if !hasCF {
						guaranteed = false
						break
					}
					allowed = haproxyIntersectIntervals(allowed, haproxyIntervalsForPreds(fPreds))
				} else {
					// Negated named ACL ANDs the negation of every line: guaranteed from `cf` alone
					// only when there are no non-rate lines, no conditional-zero line that can fire
					// when bound, and no other fetch has a satisfiable line.
					if acl.hasNonRate || hasCondZeroSat {
						guaranteed = false
						break
					}
					nonEmpty := make(map[haproxyRateFetch][]haproxyRateInterval, len(byFetch))
					for pcf, fPreds := range byFetch {
						if ivs := haproxyIntervalsForPreds(fPreds); len(ivs) > 0 {
							nonEmpty[pcf] = ivs
						}
					}
					fIvs, hasCF := nonEmpty[cf]
					if !hasCF || len(nonEmpty) != 1 {
						guaranteed = false
						break
					}
					allowed = haproxyIntersectIntervals(allowed, haproxyComplementIntervals(fIvs))
				}
			}
			if len(allowed) == 0 {
				guaranteed = false
				break
			}
		}
		if guaranteed && len(allowed) > 0 {
			out[cf] = haproxyNormalizeIntervals(append(out[cf], allowed...))
		}
	}
	return out
}

// haproxyBranchesAreTautology detects whether a disjunction of AND-branches is always true
// via single always-true branch, propositional tautology (e.g. `A || !A`), or full `[0, +inf)`
// interval union across pure-rate branches on the same canonical fetch (e.g. `le 100 || gt 100`).
func haproxyBranchesAreTautology(
	branches [][]haproxyCondTerm,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	if len(branches) == 0 {
		return false
	}
	type lit struct {
		atomIdx int
		negated bool
	}
	atomIdxMap := make(map[string]int)
	var liveClauses [][]lit
	singlePos := make(map[string]bool)
	singleNeg := make(map[string]bool)
	unionByFetch := make(map[haproxyRateFetch][]haproxyRateInterval)

	for _, br := range branches {
		if len(br) == 0 {
			continue
		}
		dead, _ := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState)
		if dead {
			continue
		}
		var nonConst []haproxyCondTerm
		for _, term := range br {
			if val, isConst := haproxyTermConstEval(term, sectionACLs, defaultsACLs, canon, fetchState); isConst {
				if val {
					continue
				}
			}
			nonConst = append(nonConst, term)
		}
		if len(nonConst) == 0 {
			return true
		}
		for cf, ivs := range haproxyBranchGuaranteedIntervals(br, sectionACLs, defaultsACLs, canon, fetchState) {
			unionByFetch[cf] = append(unionByFetch[cf], ivs...)
		}
		if len(nonConst) == 1 {
			k := haproxyCondTermAtomKey(nonConst[0])
			if k != "" {
				if nonConst[0].negated {
					if singlePos[k] {
						return true
					}
					singleNeg[k] = true
				} else {
					if singleNeg[k] {
						return true
					}
					singlePos[k] = true
				}
			}
		}
		clause := make([]lit, 0, len(nonConst))
		validClause := true
		for _, term := range nonConst {
			k := haproxyCondTermAtomKey(term)
			if k == "" {
				validClause = false
				break
			}
			idx, exists := atomIdxMap[k]
			if !exists {
				idx = len(atomIdxMap)
				atomIdxMap[k] = idx
			}
			clause = append(clause, lit{atomIdx: idx, negated: term.negated})
		}
		if validClause {
			liveClauses = append(liveClauses, clause)
		}
	}

	for _, ivs := range unionByFetch {
		if haproxyIntervalsCoverAll(ivs) {
			return true
		}
	}

	// Propositional tautology check for small atom counts (sound: true under every valuation).
	numAtoms := len(atomIdxMap)
	if numAtoms > 0 && numAtoms <= 8 && len(liveClauses) > 1 {
		limit := 1 << numAtoms
		allSat := true
		for mask := 0; mask < limit; mask++ {
			anyClauseTrue := false
			for _, cl := range liveClauses {
				clauseTrue := true
				for _, l := range cl {
					bit := (mask>>l.atomIdx)&1 == 1
					if l.negated {
						bit = !bit
					}
					if !bit {
						clauseTrue = false
						break
					}
				}
				if clauseTrue {
					anyClauseTrue = true
					break
				}
			}
			if !anyClauseTrue {
				allSat = false
				break
			}
		}
		if allSat {
			return true
		}
	}
	return false
}

// haproxyAllowRuleMatchedIntervals returns the rate intervals per canonical fetch for which
// an `allow`/`accept` rule is guaranteed to fire regardless of non-rate predicates.
func haproxyAllowRuleMatchedIntervals(
	rest []haproxyTok,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) map[haproxyRateFetch][]haproxyRateInterval {
	polarity, condTokens, hasCond := findHAProxyActionCondition(rest)
	if !hasCond || len(condTokens) == 0 {
		return nil
	}
	branches := parseHAProxyCondBranches(condTokens)
	if len(branches) == 0 {
		return nil
	}
	out := make(map[haproxyRateFetch][]haproxyRateInterval)
	if polarity == "if" {
		for _, br := range branches {
			if dead, _ := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState); dead {
				continue
			}
			for cf, ivs := range haproxyBranchGuaranteedIntervals(br, sectionACLs, defaultsACLs, canon, fetchState) {
				out[cf] = haproxyNormalizeIntervals(append(out[cf], ivs...))
			}
		}
		return out
	}
	// polarity == "unless": rule fires when EVERY non-dead branch is false. If every non-dead
	// branch constrains canonical fetch `cf` to `I_i`, then whenever `cf` is in
	// `complement(union_i I_i)`, every branch is guaranteed false and the rule fires.
	var liveBounds []map[haproxyRateFetch][]haproxyRateInterval
	for _, br := range branches {
		dead, bounds := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState)
		if dead {
			continue
		}
		liveBounds = append(liveBounds, bounds)
	}
	if len(liveBounds) == 0 {
		return nil
	}
	for cf := range liveBounds[0] {
		allConstrain := true
		var unionIvs []haproxyRateInterval
		for _, b := range liveBounds {
			ivs, ok := b[cf]
			if !ok {
				allConstrain = false
				break
			}
			unionIvs = append(unionIvs, ivs...)
		}
		if allConstrain {
			if comp := haproxyComplementIntervals(unionIvs); len(comp) > 0 {
				out[cf] = comp
			}
		}
	}
	return out
}

func haproxyConditionIsAlwaysFalse(
	polarity string,
	condTokens []string,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	branches := parseHAProxyCondBranches(condTokens)
	if len(branches) == 0 {
		return true
	}
	if polarity == "if" {
		for _, br := range branches {
			if dead, _ := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState); !dead {
				return false
			}
		}
		return true
	}
	// polarity == "unless": rule never runs if `<cond>` is a tautology.
	return haproxyBranchesAreTautology(branches, sectionACLs, defaultsACLs, canon, fetchState)
}

func haproxyConditionIsUnconditionallyTrue(
	polarity string,
	condTokens []string,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	if len(condTokens) == 0 {
		return false
	}
	if polarity == "unless" {
		// `unless <cond>` is unconditionally true iff `<cond>` is always false.
		return haproxyConditionIsAlwaysFalse("if", condTokens, sectionACLs, defaultsACLs, canon, fetchState)
	}
	// `if <cond>` is unconditionally true iff `<cond>` is a tautology.
	branches := parseHAProxyCondBranches(condTokens)
	return haproxyBranchesAreTautology(branches, sectionACLs, defaultsACLs, canon, fetchState)
}

func haproxyActionIsUnconditionallyTrue(
	rest []haproxyTok,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	polarity, condTokens, hasCond := findHAProxyActionCondition(rest)
	if !hasCond {
		return true
	}
	return haproxyConditionIsUnconditionallyTrue(polarity, condTokens, sectionACLs, defaultsACLs, canon, fetchState)
}

func haproxyConditionIsShadowed(
	polarity string,
	condTokens []string,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	phaseAllowedRates map[haproxyRateFetch][]haproxyRateInterval,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	if len(phaseAllowedRates) == 0 {
		return false
	}
	branches := parseHAProxyCondBranches(condTokens)
	if len(branches) == 0 {
		return true
	}
	subtractAllowed := func(cf haproxyRateFetch, ivs []haproxyRateInterval) []haproxyRateInterval {
		if allowed, hasAllow := phaseAllowedRates[cf]; hasAllow && len(allowed) > 0 {
			return haproxyIntersectIntervals(ivs, haproxyComplementIntervals(allowed))
		}
		return ivs
	}
	if polarity == "if" {
		for _, br := range branches {
			dead, bounds := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState)
			if dead {
				continue
			}
			branchShadowed := false
			for cf, ivs := range bounds {
				if len(subtractAllowed(cf, ivs)) == 0 {
					branchShadowed = true
					break
				}
			}
			if branchShadowed {
				continue
			}
			for _, term := range br {
				if term.isAnon || term.negated {
					continue
				}
				acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs)
				if !ok || acl.hasNonRate || acl.alwaysTrue || len(acl.ratePreds) == 0 {
					continue
				}
				anyReachable := false
				for _, p := range acl.ratePreds {
					st := haproxyFetchDynamic
					if fetchState != nil {
						st = fetchState(p.fetch)
					}
					if st == haproxyFetchUnavailable {
						continue
					}
					if st == haproxyFetchZero || st == haproxyFetchCondZero {
						if haproxyIntervalsContainZero(haproxyIntervalsForPreds([]haproxyRatePredicate{p})) {
							anyReachable = true
							break
						}
						continue
					}
					cf := canon.canonicalize(p.fetch)
					cur, hasB := bounds[cf]
					if !hasB {
						cur = []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
					}
					pIvs := haproxyIntervalsForPreds([]haproxyRatePredicate{p})
					if len(subtractAllowed(cf, haproxyIntersectIntervals(cur, pIvs))) > 0 {
						anyReachable = true
						break
					}
				}
				if !anyReachable {
					branchShadowed = true
					break
				}
			}
			if !branchShadowed {
				return false
			}
		}
		return true
	}
	// polarity == "unless": rule executes only when every branch is false. If for some
	// canonical fetch `cf` the union of earlier `phaseAllowedRates[cf]` and the intervals
	// where some branch is guaranteed true covers `[0, +inf)`, no request can reach and trigger it.
	guaranteedByFetch := make(map[haproxyRateFetch][]haproxyRateInterval)
	for _, br := range branches {
		if dead, _ := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState); dead {
			continue
		}
		for cf, ivs := range haproxyBranchGuaranteedIntervals(br, sectionACLs, defaultsACLs, canon, fetchState) {
			guaranteedByFetch[cf] = haproxyNormalizeIntervals(append(guaranteedByFetch[cf], ivs...))
		}
	}
	for cf, allowed := range phaseAllowedRates {
		if len(allowed) == 0 {
			continue
		}
		if gIvs, ok := guaranteedByFetch[cf]; ok && len(gIvs) > 0 {
			combined := make([]haproxyRateInterval, 0, len(allowed)+len(gIvs))
			combined = append(combined, allowed...)
			combined = append(combined, gIvs...)
			if haproxyIntervalsCoverAll(combined) {
				return true
			}
		}
	}
	return false
}

func haproxyActionCondIsReachable(
	rest []haproxyTok,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	phaseAllowedRates map[haproxyRateFetch][]haproxyRateInterval,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	polarity, condTokens, hasCond := findHAProxyActionCondition(rest)
	if !hasCond {
		return true
	}
	if haproxyConditionIsAlwaysFalse(polarity, condTokens, sectionACLs, defaultsACLs, canon, fetchState) {
		return false
	}
	return !haproxyConditionIsShadowed(polarity, condTokens, sectionACLs, defaultsACLs, canon, phaseAllowedRates, fetchState)
}

const (
	haproxyMaxSATVars            = 4096
	haproxyMaxSATClauses         = 16384
	haproxyMaxSATSteps           = 4096
	haproxyMaxSATLiteralScans    = 262144
	haproxyMaxSATPrepWork        = 65536
	haproxyMaxSectionSATPrepWork = 262144
	haproxyMaxIntervalsPerFetch  = 64
)

type haproxySATResult int

const (
	haproxySATFalse haproxySATResult = iota
	haproxySATTrue
	haproxySATUnknown
)

type haproxyEvalMode int

const (
	haproxyEvalGeneral haproxyEvalMode = iota
	haproxyEvalTail
	haproxyEvalFixedTarget
)

type haproxyRuleKind int

const (
	haproxyRuleConstFalse haproxyRuleKind = iota
	haproxyRuleConstTrue
	haproxyRuleDNF
	haproxyRuleNotDNF
)

type haproxyEvalRule struct {
	kind     haproxyRuleKind
	branches [][]int
}

func (r haproxyEvalRule) negated() haproxyEvalRule {
	switch r.kind {
	case haproxyRuleConstFalse:
		return haproxyEvalRule{kind: haproxyRuleConstTrue}
	case haproxyRuleConstTrue:
		return haproxyEvalRule{kind: haproxyRuleConstFalse}
	case haproxyRuleDNF:
		return haproxyEvalRule{kind: haproxyRuleNotDNF, branches: r.branches}
	case haproxyRuleNotDNF:
		return haproxyEvalRule{kind: haproxyRuleDNF, branches: r.branches}
	default:
		return haproxyEvalRule{kind: haproxyRuleConstFalse}
	}
}

type haproxyTableEntryPresence uint8

const (
	haproxyEntryAbsent haproxyTableEntryPresence = iota
	haproxyEntryConditional
	haproxyEntryPresent
)

type haproxyEvalContext struct {
	sectionACLs       map[string]haproxyNamedACL
	defaultsACLs      map[string]haproxyNamedACL
	canon             haproxyFetchCanon
	aclScope          string
	mapFetch          func(haproxyRateFetch) haproxyRateFetch
	tableStoresRate   func(rawTableName, rateType string) (tableExists, storesRate bool)
	tableKeySpec      func(globalTableName string) haproxyStickTableKeySpec
	tableHasAnyEntry  func(globalTableName string) bool
	knownBackend      func(name string) bool
	maxBackendNameLen int
}

func (ctx *haproxyEvalContext) canonicalizeFetch(raw haproxyRateFetch) haproxyRateFetch {
	cf := ctx.canon.canonicalize(raw)
	if ctx.mapFetch != nil {
		cf = ctx.mapFetch(cf)
	}
	return cf
}

func (ctx *haproxyEvalContext) isUnstoredTableFetch(raw haproxyRateFetch) bool {
	if ctx == nil || ctx.tableStoresRate == nil {
		return false
	}
	if raw.usesSlot && raw.tableName == "" {
		return false
	}
	exists, stores := ctx.tableStoresRate(raw.tableName, raw.rateType)
	return exists && !stores
}

// unstoredTableEntryPresence classifies whether key `trackKey` in `globalTable`
// is guaranteed present, guaranteed absent, or conditionally tracked. In HAProxy
// (stick_table.c), looking up an unstored counter on an absent entry returns
// numeric 0, while looking up an unstored counter on an existing entry fails
// the sample fetch (positive ACL match evaluates FALSE).
func (ctx *haproxyEvalContext) unstoredTableEntryPresence(globalTable, trackKey string, snap haproxySlotBindSnap) haproxyTableEntryPresence {
	if trackKey != "" && snap.hasUncondEntry(haproxyTableKey{tableName: globalTable, trackKey: trackKey}) {
		return haproxyEntryPresent
	}
	if ctx != nil && ctx.tableHasAnyEntry != nil && ctx.tableHasAnyEntry(globalTable) {
		return haproxyEntryConditional
	}
	return haproxyEntryAbsent
}

func (ctx *haproxyEvalContext) unstoredFetchState(raw haproxyRateFetch, snap haproxySlotBindSnap, ep haproxyMutationEpochs) (haproxyFetchConstState, bool) {
	if !ctx.isUnstoredTableFetch(raw) {
		return haproxyFetchDynamic, false
	}
	if raw.usesSlot {
		n := snap.len(raw.slot)
		if n == 0 {
			return haproxyFetchUnavailable, true
		}
		globalTbl := ctx.canonicalizeFetch(haproxyRateFetch{tableName: raw.tableName}).tableName
		allPresent := true
		allAbsent := true
		for i := 0; i < n; i++ {
			ev := snap.at(raw.slot, i)
			if ev.globalTable == globalTbl {
				allAbsent = false
				continue
			}
			switch ctx.unstoredTableEntryPresence(globalTbl, ev.trackKey, snap) {
			case haproxyEntryPresent:
				allAbsent = false
			case haproxyEntryAbsent:
				allPresent = false
			default:
				allPresent = false
				allAbsent = false
			}
		}
		if allPresent {
			return haproxyFetchUnavailable, true
		}
		if allAbsent && ctx.canon.slotUncondBound[raw.slot] {
			return haproxyFetchZero, true
		}
		return haproxyFetchCondZero, true
	}
	cf := ctx.canonicalizeFetch(raw)
	if raw.isSrc && (ep.src > 0 || ep.global > 0) {
		cf.trackKey = resolveHAProxySrcTrackKey(ep)
	}
	switch ctx.unstoredTableEntryPresence(cf.tableName, cf.trackKey, snap) {
	case haproxyEntryPresent:
		return haproxyFetchUnavailable, true
	case haproxyEntryAbsent:
		return haproxyFetchZero, true
	default:
		return haproxyFetchCondZero, true
	}
}

type haproxyRuleInput struct {
	ruleID          int
	isTerminal      bool
	rest            []haproxyTok
	hasNoCond       bool
	hasParsedCond   bool
	polarity        string
	condTokens      []string
	parsedBranches  [][]haproxyCondTerm
	ctx             *haproxyEvalContext
	fetchState      func(haproxyRateFetch) haproxyFetchConstState
	zeroCanonFetch  func(haproxyRateFetch) bool
	epochs          haproxyMutationEpochs
	slotBinds       haproxySlotBindSnap
	requireTrackKey string
	keyPosCW        *haproxyCondWrite
	keyNegCWs       []*haproxyCondWrite
}

func (r haproxyRuleInput) isZeroCanon(cf, raw haproxyRateFetch) bool {
	if r.zeroCanonFetch != nil {
		return r.zeroCanonFetch(cf)
	}
	if r.fetchState != nil {
		return r.fetchState(raw) == haproxyFetchZero
	}
	return false
}

func resolveHAProxySlotFetch(raw haproxyRateFetch, ev haproxySlotBindEvent, ctx *haproxyEvalContext) haproxyRateFetch {
	if raw.tableName != "" && ctx != nil {
		cf := ctx.canonicalizeFetch(haproxyRateFetch{
			usesSlot:  false,
			isSrc:     ev.trackKey == "src",
			trackKey:  ev.trackKey,
			tableName: raw.tableName,
			rateType:  raw.rateType,
		})
		if ctx.tableKeySpec != nil {
			cf.trackKey = canonicalizeHAProxyTableTrackKey(cf.trackKey, ctx.tableKeySpec(cf.tableName))
		}
		return cf
	}
	return haproxyRateFetch{
		usesSlot:  false,
		isSrc:     ev.trackKey == "src",
		trackKey:  ev.trackKey,
		tableName: ev.globalTable,
		rateType:  raw.rateType,
	}
}

func haproxyRuleCondition(r haproxyRuleInput) (polarity string, branches [][]haproxyCondTerm, hasCond bool) {
	if r.hasNoCond {
		return "", nil, false
	}
	if r.parsedBranches != nil {
		return r.polarity, r.parsedBranches, true
	}
	if r.hasParsedCond {
		return r.polarity, parseHAProxyCondBranches(r.condTokens), true
	}
	pol, condTokens, ok := findHAProxyActionCondition(r.rest)
	if !ok {
		return "", nil, false
	}
	return pol, parseHAProxyCondBranches(condTokens), true
}

func haproxyIsFloodMonotonicRateType(rateType string) bool {
	switch rateType {
	case "http_req_rate", "conn_rate", "sess_rate", "bytes_in_rate", "bytes_out_rate":
		return true
	default:
		return false
	}
}

func makeHAProxyTailInfCheck(
	targetKeys map[haproxyTableKey]bool,
	uncondTrackedKeys map[haproxyTableKey]bool,
) func(haproxyRateFetch) bool {
	targetTrackKeys := make(map[string]bool, len(targetKeys))
	for tk := range targetKeys {
		if tk.trackKey != "" {
			targetTrackKeys[tk.trackKey] = true
		}
	}
	return func(cf haproxyRateFetch) bool {
		if !haproxyIsFloodMonotonicRateType(cf.rateType) {
			return false
		}
		if cf.usesSlot {
			return false
		}
		key := haproxyTableKey{tableName: cf.tableName, trackKey: cf.trackKey}
		if targetKeys[key] {
			return true
		}
		if cf.trackKey == "" {
			for tk := range targetKeys {
				if tk.tableName == cf.tableName {
					return true
				}
			}
			for uk := range uncondTrackedKeys {
				if uk.tableName == cf.tableName && targetTrackKeys[uk.trackKey] {
					return true
				}
			}
			return false
		}
		if uncondTrackedKeys[key] && targetTrackKeys[cf.trackKey] {
			return true
		}
		return false
	}
}

func haproxyTermHasRateUpperBound(
	term haproxyCondTerm,
	ruleInverted bool,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	if _, isConst := haproxyTermConstEval(term, sectionACLs, defaultsACLs, canon, fetchState); isConst {
		return false
	}
	effectiveInverted := ruleInverted != term.negated
	predsHaveUB := func(preds []haproxyRatePredicate) bool {
		if !effectiveInverted {
			for _, p := range preds {
				if fetchState != nil && fetchState(p.fetch) != haproxyFetchDynamic {
					continue
				}
				if p.enforcesUpperBound(false) {
					return true
				}
			}
			return false
		}
		hasDynamicUB := false
		for _, p := range preds {
			if fetchState != nil {
				switch fetchState(p.fetch) {
				case haproxyFetchUnavailable:
					continue
				case haproxyFetchZero, haproxyFetchCondZero:
					if haproxyIntervalsContainZero(haproxyIntervalsForPreds([]haproxyRatePredicate{p})) {
						return false
					}
					continue
				case haproxyFetchDynamic:
				}
			}
			if !p.enforcesUpperBound(true) {
				return false
			}
			hasDynamicUB = true
		}
		return hasDynamicUB
	}
	if term.isAnon {
		preds, ok := parseHAProxyRatePredicates(term.anonTokens)
		if !ok || len(preds) == 0 {
			return false
		}
		return predsHaveUB(preds)
	}
	acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs)
	if !ok || len(acl.ratePreds) == 0 || acl.alwaysTrue {
		return false
	}
	if effectiveInverted && acl.hasNonRate {
		return false
	}
	return predsHaveUB(acl.ratePreds)
}

func haproxyExtractNonRateDenyShortCircuit(
	rest []haproxyTok,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) (haproxyPhase4Rule, bool) {
	polarity, condTokens, hasCond := findHAProxyActionCondition(rest)
	if !hasCond {
		return haproxyPhase4Rule{
			isTerminal: true,
			rest:       rest,
		}, true
	}
	branches := parseHAProxyCondBranches(condTokens)
	if len(branches) == 0 {
		return haproxyPhase4Rule{}, false
	}
	if polarity == "unless" {
		hasLive := false
		allUpperBound := true
		for _, br := range branches {
			if dead, _ := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState); dead {
				continue
			}
			hasLive = true
			brHasUB := false
			for _, term := range br {
				if haproxyTermHasRateUpperBound(term, true, sectionACLs, defaultsACLs, canon, fetchState) {
					brHasUB = true
					break
				}
			}
			if !brHasUB {
				allUpperBound = false
				break
			}
		}
		if !hasLive {
			// Every branch of `unless <cond>` is identically false (e.g. an unbound slot check),
			// making this terminal deny unconditionally true for every request.
			return haproxyPhase4Rule{
				isTerminal: true,
			}, true
		}
		if allUpperBound {
			return haproxyPhase4Rule{}, false
		}
		return haproxyPhase4Rule{
			isTerminal: true,
			rest:       rest,
		}, true
	}
	var nonRateBranches [][]haproxyCondTerm
	for _, br := range branches {
		if dead, _ := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState); dead {
			continue
		}
		brHasUB := false
		for _, term := range br {
			if haproxyTermHasRateUpperBound(term, false, sectionACLs, defaultsACLs, canon, fetchState) {
				brHasUB = true
				break
			}
		}
		if !brHasUB {
			nonRateBranches = append(nonRateBranches, br)
		}
	}
	if len(nonRateBranches) == 0 {
		return haproxyPhase4Rule{}, false
	}
	if len(nonRateBranches) == len(branches) {
		return haproxyPhase4Rule{
			isTerminal: true,
			rest:       rest,
		}, true
	}
	return haproxyPhase4Rule{
		isTerminal:     true,
		polarity:       "if",
		parsedBranches: nonRateBranches,
	}, true
}

type haproxyFetchIntervalEnc struct {
	pts  []int
	vars []int
}

type haproxyFetchSubsetKey struct {
	fetch haproxyRateFetch
	mask  uint64
}

func haproxyIntervalsContain(ivs []haproxyRateInterval, v int) bool {
	for _, iv := range ivs {
		if v >= iv.lo && v <= iv.hi {
			return true
		}
	}
	return false
}

func haproxyCompareRateFetch(a, b haproxyRateFetch) int {
	if a.usesSlot != b.usesSlot {
		if !a.usesSlot {
			return -1
		}
		return 1
	}
	if a.isSrc != b.isSrc {
		if !a.isSrc {
			return -1
		}
		return 1
	}
	if a.slot != b.slot {
		if a.slot < b.slot {
			return -1
		}
		return 1
	}
	if a.trackKey != b.trackKey {
		return strings.Compare(a.trackKey, b.trackKey)
	}
	if a.tableName != b.tableName {
		return strings.Compare(a.tableName, b.tableName)
	}
	return strings.Compare(a.rateType, b.rateType)
}

func sortHAProxyRateFetchKeys[V any](m map[haproxyRateFetch]V) []haproxyRateFetch {
	keys := make([]haproxyRateFetch, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return haproxyCompareRateFetch(keys[i], keys[j]) < 0
	})
	return keys
}

func haproxyCollectFetchBreakpoints(
	rules []haproxyRuleInput,
	extraRule *haproxyRuleInput,
	bindAsserts []haproxySlotBindAssert,
	isTargetFetch func(haproxyRateFetch) bool,
	filter func(haproxyRateFetch) bool,
	prepWork *int,
	sectionPrepWork *int,
) (map[haproxyRateFetch][]int, bool) {
	type haproxySlotPrefixKey struct {
		store *haproxySlotBindStore
		slot  int
	}
	var ptsSet map[haproxyRateFetch]map[int]bool
	var seenEv map[int]bool
	var seenSC map[int]bool
	var seenCW map[int]bool
	var visitedSlotPrefix map[haproxySlotPrefixKey]int
	budgetOK := true

	charge := func() bool {
		if !budgetOK {
			return false
		}
		if prepWork != nil {
			*prepWork++
			if *prepWork > haproxyMaxSATPrepWork {
				budgetOK = false
				return false
			}
		}
		if sectionPrepWork != nil {
			*sectionPrepWork++
			if *sectionPrepWork > haproxyMaxSectionSATPrepWork {
				budgetOK = false
				return false
			}
		}
		return true
	}

	recordIntervals := func(cf haproxyRateFetch, ivs []haproxyRateInterval) {
		if filter != nil && !filter(cf) {
			return
		}
		if ptsSet == nil {
			ptsSet = make(map[haproxyRateFetch]map[int]bool)
		}
		pts := ptsSet[cf]
		if pts == nil {
			pts = map[int]bool{0: true}
			ptsSet[cf] = pts
		}
		for _, iv := range ivs {
			pts[iv.lo] = true
			if iv.hi < math.MaxInt {
				pts[iv.hi+1] = true
			}
		}
	}

	var collectRule func(r haproxyRuleInput)

	visitCondWrite := func(cw *haproxyCondWrite) {
		for cur := cw; cur != nil; cur = cur.prev {
			if !charge() {
				return
			}
			if cur.id != 0 {
				if seenCW[cur.id] {
					return
				}
				if seenCW == nil {
					seenCW = make(map[int]bool)
				}
				seenCW[cur.id] = true
			}
			collectRule(haproxyRuleInput{
				hasParsedCond:  true,
				polarity:       cur.polarity,
				condTokens:     cur.condTokens,
				ctx:            cur.ctx,
				fetchState:     cur.fetchState,
				zeroCanonFetch: cur.zeroCanonFetch,
				epochs:         cur.prevEpochs,
				slotBinds:      cur.prevBinds,
			})
			if !budgetOK {
				return
			}
		}
	}

	visitBindEvent := func(ev haproxySlotBindEvent) {
		if !charge() {
			return
		}
		if ev.id != 0 {
			if seenEv[ev.id] {
				return
			}
			if seenEv == nil {
				seenEv = make(map[int]bool)
			}
			seenEv[ev.id] = true
		}
		for j := len(ev.priorShortCircs) - 1; j >= 0; j-- {
			sc := ev.priorShortCircs[j]
			if sc.id != 0 && seenSC[sc.id] {
				// priorShortCircs is a prefix; if element j was already visited, all 0..j were too.
				break
			}
			if !charge() {
				return
			}
			if sc.id != 0 {
				if seenSC == nil {
					seenSC = make(map[int]bool)
				}
				seenSC[sc.id] = true
			}
			collectRule(haproxyRuleInput{
				ruleID:         sc.id,
				isTerminal:     sc.isTerminal,
				rest:           sc.rest,
				hasNoCond:      sc.hasNoCond,
				polarity:       sc.polarity,
				parsedBranches: sc.parsedBranches,
				ctx:            ev.ctx,
				fetchState:     ev.scBaseState,
				zeroCanonFetch: ev.zeroCanonFetch,
				epochs:         sc.epochs,
				slotBinds:      sc.slotBinds,
			})
			if !budgetOK {
				return
			}
		}
		if ev.hasCond {
			collectRule(haproxyRuleInput{
				hasParsedCond:  true,
				polarity:       ev.polarity,
				condTokens:     ev.condTokens,
				ctx:            ev.ctx,
				fetchState:     ev.fetchState,
				zeroCanonFetch: ev.zeroCanonFetch,
				epochs:         ev.epochs,
				slotBinds:      ev.slotBinds,
			})
		}
		if ff := haproxyParseFetchField(ev.rawTrackKey); ff.isHdrValue && ff.hdrName != "" {
			if cw := ev.epochs.hdrCond(ff.hdrName); cw != nil {
				visitCondWrite(cw)
			}
		} else if ff.isVarValue && ff.varName != "" {
			if cw := ev.epochs.varCond(ff.varName); cw != nil {
				visitCondWrite(cw)
			}
		}
	}

	visitSlotPrefix := func(snap haproxySlotBindSnap, slot, count int) {
		if count <= 0 || snap.store == nil {
			return
		}
		key := haproxySlotPrefixKey{store: snap.store, slot: slot}
		if visitedSlotPrefix == nil {
			visitedSlotPrefix = make(map[haproxySlotPrefixKey]int)
		}
		for {
			idx := visitedSlotPrefix[key]
			if idx >= count {
				return
			}
			visitedSlotPrefix[key] = idx + 1
			visitBindEvent(snap.at(slot, idx))
			if !budgetOK {
				return
			}
		}
	}

	visitTableKeyBinds := func(snap haproxySlotBindSnap, globalTable, trackKey string) {
		if trackKey == "" {
			return
		}
		refs := snap.tableKeyEvents(haproxyTableKey{tableName: globalTable, trackKey: trackKey})
		if len(refs) == 0 {
			return
		}
		var slots []int
		maxCountBySlot := make(map[int]int)
		for _, ref := range refs {
			c := ref.idx + 1
			if prev, exists := maxCountBySlot[ref.slot]; !exists {
				slots = append(slots, ref.slot)
				maxCountBySlot[ref.slot] = c
			} else if c > prev {
				maxCountBySlot[ref.slot] = c
			}
		}
		for _, slot := range slots {
			visitSlotPrefix(snap, slot, maxCountBySlot[slot])
			if !budgetOK {
				return
			}
		}
	}

	collectPreds := func(raw haproxyRateFetch, ivs []haproxyRateInterval, r haproxyRuleInput) {
		if !charge() {
			return
		}
		unstored := r.ctx != nil && r.ctx.isUnstoredTableFetch(raw)
		if raw.usesSlot {
			n := r.slotBinds.len(raw.slot)
			visitSlotPrefix(r.slotBinds, raw.slot, n)
			if !budgetOK {
				return
			}
			for i := 0; i < n; i++ {
				if !charge() {
					return
				}
				ev := r.slotBinds.at(raw.slot, i)
				if raw.tableName == "" && !ev.rates[raw.rateType] {
					continue
				}
				cf := resolveHAProxySlotFetch(raw, ev, r.ctx)
				if unstored {
					if ev.globalTable != cf.tableName &&
						r.ctx.unstoredTableEntryPresence(cf.tableName, cf.trackKey, r.slotBinds) == haproxyEntryConditional {
						visitTableKeyBinds(r.slotBinds, cf.tableName, cf.trackKey)
						if !budgetOK {
							return
						}
					}
					continue
				}
				if (isTargetFetch == nil || !isTargetFetch(cf)) && r.isZeroCanon(cf, raw) {
					continue
				}
				recordIntervals(cf, ivs)
			}
			return
		}
		cf := r.ctx.canonicalizeFetch(raw)
		if raw.isSrc && (r.epochs.src > 0 || r.epochs.global > 0) {
			cf.trackKey = resolveHAProxySrcTrackKey(r.epochs)
		}
		if unstored {
			if r.ctx.unstoredTableEntryPresence(cf.tableName, cf.trackKey, r.slotBinds) == haproxyEntryConditional {
				visitTableKeyBinds(r.slotBinds, cf.tableName, cf.trackKey)
			}
			return
		}
		if (isTargetFetch == nil || !isTargetFetch(cf)) && r.isZeroCanon(cf, raw) {
			return
		}
		recordIntervals(cf, ivs)
	}

	visitNonRateCondWrites := func(tokens []string, ep haproxyMutationEpochs) {
		if len(tokens) == 0 {
			return
		}
		ff := haproxyParseFetchField(tokens[0])
		if ff.dom&haproxyDomPath != 0 && ep.pathCond != nil {
			visitCondWrite(ep.pathCond)
		}
		if ff.dom&haproxyDomMethod != 0 && ep.methodCond != nil {
			visitCondWrite(ep.methodCond)
		}
		if ff.dom&haproxyDomHdr != 0 && ff.hdrName != "" {
			if cw := ep.hdrCond(ff.hdrName); cw != nil {
				visitCondWrite(cw)
			}
		}
		if ff.dom&haproxyDomVar != 0 && ff.varName != "" {
			if cw := ep.varCond(ff.varName); cw != nil {
				visitCondWrite(cw)
			}
		}
	}

	collectRule = func(r haproxyRuleInput) {
		if !charge() {
			return
		}
		_, branches, hasCond := haproxyRuleCondition(r)
		if !hasCond || r.ctx == nil {
			return
		}
		ctx := r.ctx
		for _, br := range branches {
			for _, term := range br {
				if !charge() {
					return
				}
				if term.isAnon {
					if preds, ok := parseHAProxyRatePredicates(term.anonTokens); ok && len(preds) > 0 {
						collectPreds(preds[0].fetch, haproxyIntervalsForPreds(preds), r)
						if !budgetOK {
							return
						}
						continue
					}
					visitNonRateCondWrites(term.anonTokens, r.epochs)
					if !budgetOK {
						return
					}
					continue
				}
				acl, ok := lookupHAProxyNamedACL(term.aclName, ctx.sectionACLs, ctx.defaultsACLs)
				if !ok {
					if bToks, okB := haproxyBuiltinACLTokens(term.aclName); okB {
						visitNonRateCondWrites(bToks, r.epochs)
					}
					continue
				}
				if len(acl.ratePreds) > 0 {
					slotPreds := make(map[haproxyRateFetch][]haproxyRatePredicate)
					nonSlotPreds := make(map[haproxyRateFetch][]haproxyRatePredicate)
					for _, p := range acl.ratePreds {
						if p.fetch.usesSlot {
							rk := haproxyRateFetch{
								usesSlot:  true,
								slot:      p.fetch.slot,
								tableName: p.fetch.tableName,
								rateType:  p.fetch.rateType,
							}
							slotPreds[rk] = append(slotPreds[rk], p)
						} else {
							cf := ctx.canonicalizeFetch(p.fetch)
							nonSlotPreds[cf] = append(nonSlotPreds[cf], p)
						}
					}
					for rk, fPreds := range slotPreds {
						collectPreds(rk, haproxyIntervalsForPreds(fPreds), r)
						if !budgetOK {
							return
						}
					}
					for _, fPreds := range nonSlotPreds {
						collectPreds(fPreds[0].fetch, haproxyIntervalsForPreds(fPreds), r)
						if !budgetOK {
							return
						}
					}
				}
				if acl.hasNonRate && !acl.nonRateCapped {
					for _, nk := range acl.nonRateKeys {
						visitNonRateCondWrites(nk.tokens, r.epochs)
						if !budgetOK {
							return
						}
					}
				}
			}
		}
	}

	for _, r := range rules {
		collectRule(r)
		if !budgetOK {
			return nil, false
		}
	}
	if extraRule != nil {
		collectRule(*extraRule)
		if !budgetOK {
			return nil, false
		}
	}
	for _, ba := range bindAsserts {
		visitSlotPrefix(ba.binds, ba.slot, ba.binds.len(ba.slot))
		if !budgetOK {
			return nil, false
		}
	}

	if len(ptsSet) == 0 {
		return nil, true
	}
	out := make(map[haproxyRateFetch][]int, len(ptsSet))
	for cf, pts := range ptsSet {
		sortedPts := make([]int, 0, len(pts))
		for p := range pts {
			sortedPts = append(sortedPts, p)
		}
		sort.Ints(sortedPts)
		out[cf] = sortedPts
	}
	return out, true
}

func haproxyCollectMergedTargetBreakpoints(
	rules []haproxyRuleInput,
	bindAsserts []haproxySlotBindAssert,
	isTargetFetch func(haproxyRateFetch) bool,
	sectionPrepWork *int,
) ([]int, bool) {
	if sectionPrepWork != nil && *sectionPrepWork > haproxyMaxSectionSATPrepWork {
		return nil, false
	}
	prepWork := 0
	ptsMap, ok := haproxyCollectFetchBreakpoints(rules, nil, bindAsserts, isTargetFetch, isTargetFetch, &prepWork, sectionPrepWork)
	if !ok {
		return nil, false
	}
	if len(ptsMap) == 0 {
		return nil, true
	}
	mergedSet := make(map[int]bool)
	for _, pts := range ptsMap {
		for _, p := range pts {
			mergedSet[p] = true
		}
	}
	// Separate initial bootstrap (`target == 0`, before the first increment when
	// request rate is still finite) from positive finite climbing states (`>= 1`,
	// where sustained-flood monotonic counters diverge to `+inf`).
	if len(mergedSet) >= 2 && mergedSet[0] && !mergedSet[1] {
		mergedSet[1] = true
	}
	if len(mergedSet) > haproxyMaxIntervalsPerFetch {
		return nil, false
	}
	merged := make([]int, 0, len(mergedSet))
	for p := range mergedSet {
		merged = append(merged, p)
	}
	sort.Ints(merged)
	return merged, true
}

type haproxySlotLit struct {
	lit      int
	constVal bool
	isConst  bool
}

type haproxyCNFBuilder struct {
	mode          haproxyEvalMode
	isTargetFetch func(haproxyRateFetch) bool
	isTailInf     func(haproxyRateFetch) bool
	fixedVal      int

	numVars           int
	prepWork          int
	sectionPrepWork   *int
	clauses           [][]int
	atomVars          map[string]int
	exactStrFields    map[string]*haproxyExactStrTheoryField
	exactStrFieldKeys []string
	orMemo            map[string]int
	or2Memo           map[[2]int]int
	fetchEnc          map[haproxyRateFetch]haproxyFetchIntervalEnc
	subsetVar         map[haproxyFetchSubsetKey]int
	bindFiredMemo     map[int]haproxySlotLit
	bindPrefixMemo    map[int]haproxySlotLit
	bindWonMemo       map[int]haproxySlotLit
	bindInProgress    map[int]bool
	scSurviveMemo     map[int]haproxySlotLit
	condWriteMemo     map[int]haproxySlotLit
	cwInProgress      map[int]bool
	hdrCntAtMostMemo  map[haproxyHdrCntMemoKey]haproxySlotLit
	hdrCntAtLeastMemo map[haproxyHdrCntMemoKey]haproxySlotLit
	hdrCntBounds      map[haproxyHdrCntEpochKey][]haproxyHdrCntBoundEntry
	varAvailMemo      map[haproxyVarMemoKey]haproxySlotLit
	varExistsMemo     map[haproxyVarMemoKey]haproxySlotLit
	varIsIntMemo      map[haproxyVarMemoKey]haproxySlotLit
	unsat             bool
	overflow          bool
}

type haproxyHdrCntEpochKey struct {
	hdrName  string
	hdrEpoch int
	hdrAll   int
	global   int
}

type haproxyHdrCntMemoKey struct {
	epoch      haproxyHdrCntEpochKey
	isFullLine bool
	bound      int
}

type haproxyHdrCntBoundEntry struct {
	isFullLine bool
	isGE       bool
	bound      int
	lit        int
}

type haproxyVarMemoKey struct {
	varName  string
	varEpoch int
	varAll   int
	global   int
}

func newHAProxyCNFBuilder(
	mode haproxyEvalMode,
	isTargetFetch func(haproxyRateFetch) bool,
	isTailInf func(haproxyRateFetch) bool,
	fixedVal int,
	sectionPrepWork *int,
) *haproxyCNFBuilder {
	b := &haproxyCNFBuilder{
		mode:            mode,
		isTargetFetch:   isTargetFetch,
		isTailInf:       isTailInf,
		fixedVal:        fixedVal,
		sectionPrepWork: sectionPrepWork,
	}
	if sectionPrepWork != nil && *sectionPrepWork > haproxyMaxSectionSATPrepWork {
		b.overflow = true
	}
	return b
}

func (b *haproxyCNFBuilder) chargePrep(n int) bool {
	if b.overflow {
		return false
	}
	b.prepWork += n
	if b.prepWork > haproxyMaxSATPrepWork {
		b.overflow = true
		return false
	}
	if b.sectionPrepWork != nil {
		*b.sectionPrepWork += n
		if *b.sectionPrepWork > haproxyMaxSectionSATPrepWork {
			b.overflow = true
			return false
		}
	}
	return true
}

func (b *haproxyCNFBuilder) newVar() int {
	if b.numVars >= haproxyMaxSATVars {
		b.overflow = true
		return 0
	}
	b.numVars++
	return b.numVars
}

func (b *haproxyCNFBuilder) internAtom(key string) int {
	if b.atomVars != nil {
		if v, ok := b.atomVars[key]; ok {
			return v
		}
	}
	v := b.newVar()
	if v != 0 {
		if b.atomVars == nil {
			b.atomVars = make(map[string]int)
		}
		b.atomVars[key] = v
	}
	return v
}

func haproxyDedupLits(lits []int) (uniq []int, tautology bool) {
	if len(lits) <= 16 {
		uniq = make([]int, 0, len(lits))
		for _, lit := range lits {
			if lit == 0 {
				continue
			}
			dup := false
			for _, prev := range uniq {
				if prev == lit {
					dup = true
					break
				}
				if prev == -lit {
					return nil, true
				}
			}
			if !dup {
				uniq = append(uniq, lit)
			}
		}
		return uniq, false
	}
	buf := make([]int, 0, len(lits))
	for _, lit := range lits {
		if lit != 0 {
			buf = append(buf, lit)
		}
	}
	if len(buf) <= 1 {
		return buf, false
	}
	sort.Slice(buf, func(i, j int) bool {
		ai, aj := buf[i], buf[j]
		if ai < 0 {
			ai = -ai
		}
		if aj < 0 {
			aj = -aj
		}
		if ai != aj {
			return ai < aj
		}
		return buf[i] < buf[j]
	})
	uniq = buf[:0]
	for _, lit := range buf {
		if len(uniq) > 0 {
			prev := uniq[len(uniq)-1]
			if prev == lit {
				continue
			}
			if prev == -lit {
				return nil, true
			}
		}
		uniq = append(uniq, lit)
	}
	return uniq, false
}

func (b *haproxyCNFBuilder) addClause(lits []int) {
	if b.unsat || b.overflow {
		return
	}
	if !b.chargePrep(len(lits) + 1) {
		return
	}
	if len(b.clauses) >= haproxyMaxSATClauses {
		b.overflow = true
		return
	}
	out, taut := haproxyDedupLits(lits)
	if taut {
		return
	}
	if len(out) == 0 {
		b.unsat = true
		return
	}
	b.clauses = append(b.clauses, out)
}

func (b *haproxyCNFBuilder) initFetchIntervals(ptsByFetch map[haproxyRateFetch][]int) {
	if len(ptsByFetch) == 0 {
		return
	}
	if b.fetchEnc == nil {
		b.fetchEnc = make(map[haproxyRateFetch]haproxyFetchIntervalEnc, len(ptsByFetch))
	}
	for _, cf := range sortHAProxyRateFetchKeys(ptsByFetch) {
		pts := ptsByFetch[cf]
		k := len(pts)
		if k > haproxyMaxIntervalsPerFetch {
			b.overflow = true
			return
		}
		if k <= 1 {
			b.fetchEnc[cf] = haproxyFetchIntervalEnc{pts: pts}
			continue
		}
		if k == 2 {
			p0 := b.newVar()
			if b.overflow {
				return
			}
			b.fetchEnc[cf] = haproxyFetchIntervalEnc{pts: pts, vars: []int{p0}}
			continue
		}
		pVars := make([]int, k)
		for j := 0; j < k; j++ {
			pVars[j] = b.newVar()
			if b.overflow {
				return
			}
		}
		b.addClause(pVars)
		if k <= 6 {
			for i := 0; i < k; i++ {
				for j := i + 1; j < k; j++ {
					b.addClause([]int{-pVars[i], -pVars[j]})
				}
			}
		} else {
			// Sinz sequential counter encoding for AtMostOne(pVars) in O(k) binary clauses.
			sVars := make([]int, k-1)
			for j := 0; j < k-1; j++ {
				sVars[j] = b.newVar()
				if b.overflow {
					return
				}
			}
			b.addClause([]int{-pVars[0], sVars[0]})
			for i := 1; i < k-1; i++ {
				b.addClause([]int{-pVars[i], sVars[i]})
				b.addClause([]int{-sVars[i-1], sVars[i]})
				b.addClause([]int{-pVars[i], -sVars[i-1]})
			}
			b.addClause([]int{-pVars[k-1], -sVars[k-2]})
		}
		b.fetchEnc[cf] = haproxyFetchIntervalEnc{pts: pts, vars: pVars}
	}
}

func (b *haproxyCNFBuilder) initIntervalsForRules(allRules []haproxyRuleInput, extraRule *haproxyRuleInput, bindAsserts []haproxySlotBindAssert) {
	var filter func(haproxyRateFetch) bool
	if b.mode == haproxyEvalTail || b.mode == haproxyEvalFixedTarget {
		filter = func(cf haproxyRateFetch) bool {
			return (b.isTargetFetch == nil || !b.isTargetFetch(cf)) && (b.isTailInf == nil || !b.isTailInf(cf))
		}
	}
	pts, ok := haproxyCollectFetchBreakpoints(allRules, extraRule, bindAsserts, b.isTargetFetch, filter, &b.prepWork, b.sectionPrepWork)
	if !ok {
		b.overflow = true
		return
	}
	b.initFetchIntervals(pts)
}

func (b *haproxyCNFBuilder) encodeRateInterval(cf haproxyRateFetch, ivs []haproxyRateInterval) (lit int, constVal, isConst bool) {
	enc, ok := b.fetchEnc[cf]
	if !ok || len(enc.pts) <= 1 {
		if len(ivs) == 0 {
			return 0, false, true
		}
		if haproxyIntervalsCoverAll(ivs) {
			return 0, true, true
		}
		return 0, false, true
	}
	k := len(enc.pts)
	var mask uint64
	bit := uint64(1)
	count := 0
	firstIn := -1
	firstOut := -1
	for j, v := range enc.pts {
		if haproxyIntervalsContain(ivs, v) {
			mask |= bit
			count++
			if firstIn < 0 {
				firstIn = j
			}
		} else if firstOut < 0 {
			firstOut = j
		}
		bit <<= 1
	}
	if count == 0 {
		return 0, false, true
	}
	if count == k {
		return 0, true, true
	}
	if k == 2 {
		if firstIn == 0 {
			return enc.vars[0], false, false
		}
		return -enc.vars[0], false, false
	}
	if count == 1 {
		return enc.vars[firstIn], false, false
	}
	if count == k-1 {
		return -enc.vars[firstOut], false, false
	}
	sk := haproxyFetchSubsetKey{fetch: cf, mask: mask}
	if b.subsetVar != nil {
		if v, exists := b.subsetVar[sk]; exists {
			return v, false, false
		}
	}
	v := b.newVar()
	if b.overflow {
		return 0, false, false
	}
	if b.subsetVar == nil {
		b.subsetVar = make(map[haproxyFetchSubsetKey]int)
	}
	b.subsetVar[sk] = v
	bit = uint64(1)
	for j := 0; j < k; j++ {
		if mask&bit != 0 {
			b.addClause([]int{-enc.vars[j], v})
		} else {
			b.addClause([]int{-enc.vars[j], -v})
		}
		bit <<= 1
	}
	return v, false, false
}

func (b *haproxyCNFBuilder) evalFetchIntervals(cf haproxyRateFetch, ivs []haproxyRateInterval) (lit int, constVal, isConst bool) {
	switch b.mode {
	case haproxyEvalTail:
		if (b.isTargetFetch != nil && b.isTargetFetch(cf)) || (b.isTailInf != nil && b.isTailInf(cf)) {
			return 0, haproxyIntervalsUnboundedAbove(ivs), true
		}
		return b.encodeRateInterval(cf, ivs)
	case haproxyEvalFixedTarget:
		if b.isTargetFetch != nil && b.isTargetFetch(cf) {
			return 0, haproxyIntervalsContain(ivs, b.fixedVal), true
		}
		if b.isTailInf != nil && b.isTailInf(cf) {
			return 0, haproxyIntervalsUnboundedAbove(ivs), true
		}
		return b.encodeRateInterval(cf, ivs)
	case haproxyEvalGeneral:
		return b.encodeRateInterval(cf, ivs)
	default:
		return 0, false, true
	}
}

func (b *haproxyCNFBuilder) internOr2(a, c int) (lit int, constVal, isConst bool) {
	if a == 0 && c == 0 {
		return 0, false, true
	}
	if a == 0 {
		return c, false, false
	}
	if c == 0 {
		return a, false, false
	}
	if a == c {
		return a, false, false
	}
	if a == -c {
		return 0, true, true
	}
	if a > c {
		a, c = c, a
	}
	key := [2]int{a, c}
	if b.or2Memo != nil {
		if x, ok := b.or2Memo[key]; ok {
			return x, false, false
		}
	}
	x := b.newVar()
	if b.overflow {
		return 0, false, false
	}
	if b.or2Memo == nil {
		b.or2Memo = make(map[[2]int]int)
	}
	b.or2Memo[key] = x
	b.addClause([]int{-x, a, c})
	b.addClause([]int{-a, x})
	b.addClause([]int{-c, x})
	return x, false, false
}

func (b *haproxyCNFBuilder) internAnd2(a, c int) (lit int, constVal, isConst bool) {
	l, cv, ic := b.internOr2(-a, -c)
	if ic {
		return 0, !cv, true
	}
	return -l, false, false
}

func (b *haproxyCNFBuilder) internDisj(lits []int) (lit int, constVal, isConst bool) {
	if !b.chargePrep(len(lits) + 1) {
		return 0, false, false
	}
	uniq, taut := haproxyDedupLits(lits)
	if taut {
		return 0, true, true
	}
	if len(uniq) == 0 {
		return 0, false, true
	}
	if len(uniq) == 1 {
		return uniq[0], false, false
	}
	if len(uniq) == 2 {
		return b.internOr2(uniq[0], uniq[1])
	}
	sort.Ints(uniq)
	var sb strings.Builder
	sb.WriteString("or:")
	for i, l := range uniq {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(strconv.Itoa(l))
	}
	key := sb.String()
	if b.orMemo != nil {
		if x, ok := b.orMemo[key]; ok {
			return x, false, false
		}
	}
	x := b.newVar()
	if b.overflow {
		return 0, false, false
	}
	if b.orMemo == nil {
		b.orMemo = make(map[string]int)
	}
	b.orMemo[key] = x
	fwd := make([]int, 0, len(uniq)+1)
	fwd = append(fwd, -x)
	fwd = append(fwd, uniq...)
	b.addClause(fwd)
	for _, l := range uniq {
		b.addClause([]int{-l, x})
	}
	return x, false, false
}

func (b *haproxyCNFBuilder) internConj(lits []int) (lit int, constVal, isConst bool) {
	if len(lits) == 2 && lits[0] != 0 && lits[1] != 0 {
		return b.internAnd2(lits[0], lits[1])
	}
	neg := make([]int, 0, len(lits))
	for _, l := range lits {
		if l != 0 {
			neg = append(neg, -l)
		}
	}
	l, cv, ic := b.internDisj(neg)
	if ic {
		return 0, !cv, true
	}
	return -l, false, false
}

func (b *haproxyCNFBuilder) evalRuleLit(er haproxyEvalRule) (lit int, constVal, isConst bool) {
	switch er.kind {
	case haproxyRuleConstTrue:
		return 0, true, true
	case haproxyRuleConstFalse:
		return 0, false, true
	case haproxyRuleDNF, haproxyRuleNotDNF:
		brLits := make([]int, 0, len(er.branches))
		for _, br := range er.branches {
			l, cv, ic := b.internConj(br)
			if b.overflow {
				return 0, false, false
			}
			if ic {
				if cv {
					return 0, er.kind == haproxyRuleDNF, true
				}
				continue
			}
			brLits = append(brLits, l)
		}
		l, cv, ic := b.internDisj(brLits)
		if b.overflow {
			return 0, false, false
		}
		if ic {
			if er.kind == haproxyRuleNotDNF {
				return 0, !cv, true
			}
			return 0, cv, true
		}
		if er.kind == haproxyRuleNotDNF {
			return -l, false, false
		}
		return l, false, false
	default:
		return 0, false, true
	}
}

func (b *haproxyCNFBuilder) evalSlotLitAnd(a, c haproxySlotLit) haproxySlotLit {
	if a.isConst {
		if !a.constVal {
			return haproxySlotLit{constVal: false, isConst: true}
		}
		return c
	}
	if c.isConst {
		if !c.constVal {
			return haproxySlotLit{constVal: false, isConst: true}
		}
		return a
	}
	l, cv, ic := b.internAnd2(a.lit, c.lit)
	return haproxySlotLit{lit: l, constVal: cv, isConst: ic}
}

func (b *haproxyCNFBuilder) evalSlotLitOr(a, c haproxySlotLit) haproxySlotLit {
	if a.isConst {
		if a.constVal {
			return haproxySlotLit{constVal: true, isConst: true}
		}
		return c
	}
	if c.isConst {
		if c.constVal {
			return haproxySlotLit{constVal: true, isConst: true}
		}
		return a
	}
	l, cv, ic := b.internOr2(a.lit, c.lit)
	return haproxySlotLit{lit: l, constVal: cv, isConst: ic}
}

func (b *haproxyCNFBuilder) evalSlotLitNot(a haproxySlotLit) haproxySlotLit {
	if a.isConst {
		return haproxySlotLit{constVal: !a.constVal, isConst: true}
	}
	return haproxySlotLit{lit: -a.lit}
}

func (b *haproxyCNFBuilder) evalSlotLitITE(cond, thenVal, elseVal haproxySlotLit) haproxySlotLit {
	if cond.isConst {
		if cond.constVal {
			return thenVal
		}
		return elseVal
	}
	if thenVal == elseVal {
		return thenVal
	}
	lhs := b.evalSlotLitAnd(cond, thenVal)
	if b.overflow {
		return haproxySlotLit{}
	}
	rhs := b.evalSlotLitAnd(b.evalSlotLitNot(cond), elseVal)
	if b.overflow {
		return haproxySlotLit{}
	}
	return b.evalSlotLitOr(lhs, rhs)
}

func (b *haproxyCNFBuilder) evalCondWriteTrigger(cw *haproxyCondWrite) haproxySlotLit {
	if cw == nil {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	if cw.uncondAdd {
		return haproxySlotLit{constVal: true, isConst: true}
	}
	if b.condWriteMemo != nil && cw.id != 0 {
		if cached, ok := b.condWriteMemo[cw.id]; ok {
			return cached
		}
	}
	if cw.id != 0 && b.cwInProgress[cw.id] {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	if !b.chargePrep(1) {
		return haproxySlotLit{}
	}
	if cw.id != 0 {
		if b.cwInProgress == nil {
			b.cwInProgress = make(map[int]bool)
		}
		b.cwInProgress[cw.id] = true
		defer delete(b.cwInProgress, cw.id)
	}
	er := b.evalRule(haproxyRuleInput{
		hasParsedCond:  true,
		polarity:       cw.polarity,
		condTokens:     cw.condTokens,
		ctx:            cw.ctx,
		fetchState:     cw.fetchState,
		zeroCanonFetch: cw.zeroCanonFetch,
		epochs:         cw.prevEpochs,
		slotBinds:      cw.prevBinds,
	})
	if b.overflow {
		return haproxySlotLit{}
	}
	l, cv, ic := b.evalRuleLit(er)
	res := haproxySlotLit{lit: l, constVal: cv, isConst: ic}
	if cw.id != 0 {
		if b.condWriteMemo == nil {
			b.condWriteMemo = make(map[int]haproxySlotLit)
		}
		b.condWriteMemo[cw.id] = res
	}
	return res
}

func addGeDelta(bound, delta int) (int, bool) {
	if bound > math.MaxInt-delta {
		return 0, false
	}
	return bound + delta, true
}

func (b *haproxyCNFBuilder) internHdrCntBoundAtom(hdrName string, isFullLine bool, ep haproxyMutationEpochs, isGE bool, bound int) haproxySlotLit {
	if !b.chargePrep(1) {
		return haproxySlotLit{}
	}
	var avail haproxySlotLit
	if bound >= 1 {
		avail = b.evalHdrAvail(hdrName, ep)
		if b.overflow {
			return haproxySlotLit{}
		}
		if avail.isConst && !avail.constVal {
			return haproxySlotLit{constVal: !isGE, isConst: true}
		}
	}
	ek := haproxyHdrCntEpochKey{
		hdrName:  hdrName,
		hdrEpoch: ep.hdrEpoch(hdrName),
		hdrAll:   ep.hdrAll,
		global:   ep.global,
	}
	prefix := "hdrcnt_le"
	if isGE {
		prefix = "hdrcnt_ge"
	}
	atomKey := fmt.Sprintf("%s:%s:%t:%d:%d:%d:%d", prefix, hdrName, isFullLine, ek.hdrEpoch, ek.hdrAll, ek.global, bound)
	_, existed := b.atomVars[atomKey]
	v := b.internAtom(atomKey)
	if b.overflow {
		return haproxySlotLit{}
	}
	if !existed {
		if bound >= 1 && !avail.isConst {
			if isGE {
				b.addClause([]int{-v, avail.lit})
			} else {
				b.addClause([]int{avail.lit, v})
			}
		}
		if b.hdrCntBounds == nil {
			b.hdrCntBounds = make(map[haproxyHdrCntEpochKey][]haproxyHdrCntBoundEntry)
		}
		entries := b.hdrCntBounds[ek]
		if len(entries) >= 512 {
			b.overflow = true
			return haproxySlotLit{}
		}
		delta := 0
		if ep.hdrCond(hdrName) == nil {
			if kh, ok := ep.knownHdr(hdrName); ok && !kh.deleted && !kh.hasExactLineCount() && kh.minValCount() > kh.minLineCount() {
				delta = kh.minValCount() - kh.minLineCount()
			}
		}
		var prevSame, nextSame *haproxyHdrCntBoundEntry
		var tightDisjoint, tightCover *haproxyHdrCntBoundEntry
		var bestCrossImpl, bestCrossDisjoint, bestCrossCover *haproxyHdrCntBoundEntry
		for i := range entries {
			other := &entries[i]
			if other.isFullLine != isFullLine {
				// In HAProxy every full header line contributes at least one comma-separated
				// occurrence, and exact-value unconditional adds shift the invariant to fhdr_cnt + delta <= hdr_cnt.
				switch {
				case isFullLine && isGE && !other.isGE:
					if s, okS := addGeDelta(bound, delta); !okS || s > other.bound {
						if bestCrossDisjoint == nil || other.bound > bestCrossDisjoint.bound {
							bestCrossDisjoint = other
						}
					}
				case !isFullLine && !isGE && other.isGE:
					if s, okS := addGeDelta(other.bound, delta); !okS || s > bound {
						if bestCrossDisjoint == nil || other.bound < bestCrossDisjoint.bound {
							bestCrossDisjoint = other
						}
					}
				case isFullLine && isGE && other.isGE:
					if s, okS := addGeDelta(bound, delta); !okS || s >= other.bound {
						if bestCrossImpl == nil || other.bound > bestCrossImpl.bound {
							bestCrossImpl = other
						}
					}
				case !isFullLine && isGE && other.isGE:
					if s, okS := addGeDelta(other.bound, delta); !okS || s >= bound {
						if bestCrossImpl == nil || other.bound < bestCrossImpl.bound {
							bestCrossImpl = other
						}
					}
				case !isFullLine && !isGE && !other.isGE:
					if s, okS := addGeDelta(other.bound, delta); okS && s >= bound {
						if bestCrossImpl == nil || other.bound < bestCrossImpl.bound {
							bestCrossImpl = other
						}
					}
				case isFullLine && !isGE && !other.isGE:
					if s, okS := addGeDelta(bound, delta); okS && s >= other.bound {
						if bestCrossImpl == nil || other.bound > bestCrossImpl.bound {
							bestCrossImpl = other
						}
					}
				case isFullLine && !isGE && other.isGE:
					if s, okS := addGeDelta(bound, delta); !okS || (s < math.MaxInt && other.bound <= s+1) {
						if bestCrossCover == nil || other.bound > bestCrossCover.bound {
							bestCrossCover = other
						}
					}
				case !isFullLine && isGE && !other.isGE:
					if s, okS := addGeDelta(other.bound, delta); !okS || (s < math.MaxInt && bound <= s+1) {
						if bestCrossCover == nil || other.bound < bestCrossCover.bound {
							bestCrossCover = other
						}
					}
				}
				continue
			}
			if other.isGE == isGE {
				if other.bound < bound && (prevSame == nil || other.bound > prevSame.bound) {
					prevSame = other
				}
				if other.bound > bound && (nextSame == nil || other.bound < nextSame.bound) {
					nextSame = other
				}
			} else {
				if isGE && other.bound < bound && (tightDisjoint == nil || other.bound > tightDisjoint.bound) {
					tightDisjoint = other
				}
				if !isGE && other.bound > bound && (tightDisjoint == nil || other.bound < tightDisjoint.bound) {
					tightDisjoint = other
				}
				if isGE && bound > math.MinInt && other.bound >= bound-1 && (tightCover == nil || other.bound < tightCover.bound) {
					tightCover = other
				}
				if !isGE && bound < math.MaxInt && other.bound <= bound+1 && (tightCover == nil || other.bound > tightCover.bound) {
					tightCover = other
				}
			}
		}
		if prevSame != nil {
			if isGE {
				b.addClause([]int{-v, prevSame.lit})
			} else {
				b.addClause([]int{-prevSame.lit, v})
			}
		}
		if nextSame != nil {
			if isGE {
				b.addClause([]int{-nextSame.lit, v})
			} else {
				b.addClause([]int{-v, nextSame.lit})
			}
		}
		if tightDisjoint != nil {
			b.addClause([]int{-v, -tightDisjoint.lit})
		}
		if tightCover != nil {
			b.addClause([]int{v, tightCover.lit})
		}
		if bestCrossImpl != nil {
			if (isFullLine && isGE) || (!isFullLine && !isGE) {
				b.addClause([]int{-v, bestCrossImpl.lit})
			} else {
				b.addClause([]int{-bestCrossImpl.lit, v})
			}
		}
		if bestCrossDisjoint != nil {
			b.addClause([]int{-v, -bestCrossDisjoint.lit})
		}
		if bestCrossCover != nil {
			b.addClause([]int{v, bestCrossCover.lit})
		}
		b.hdrCntBounds[ek] = append(entries, haproxyHdrCntBoundEntry{isFullLine: isFullLine, isGE: isGE, bound: bound, lit: v})
	}
	return haproxySlotLit{lit: v}
}

func (b *haproxyCNFBuilder) evalHdrCountMayBeAtMost(hdrName string, isFullLine bool, ep haproxyMutationEpochs, maxAllowed int) haproxySlotLit {
	if maxAllowed < 0 {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	if ep.mutExhausted || ep.hdrCondExhausted(hdrName) {
		b.overflow = true
		return haproxySlotLit{}
	}
	mk := haproxyHdrCntMemoKey{
		epoch:      haproxyHdrCntEpochKey{hdrName: hdrName, hdrEpoch: ep.hdrEpoch(hdrName), hdrAll: ep.hdrAll, global: ep.global},
		isFullLine: isFullLine,
		bound:      maxAllowed,
	}
	if b.hdrCntAtMostMemo != nil {
		if cached, ok := b.hdrCntAtMostMemo[mk]; ok {
			return cached
		}
	}
	var res haproxySlotLit
	if cw := ep.hdrCond(hdrName); cw != nil {
		cond := b.evalCondWriteTrigger(cw)
		if b.overflow {
			return haproxySlotLit{}
		}
		var thenRes haproxySlotLit
		switch {
		case cw.deleted:
			thenRes = haproxySlotLit{constVal: true, isConst: true}
		case cw.added:
			switch {
			case isFullLine:
				thenRes = b.evalHdrCountMayBeAtMost(hdrName, true, cw.prevEpochs, maxAllowed-1)
			case cw.isLiteral:
				minAdd := 1
				if vc, ok := haproxyHeaderCommaCount(cw.literalVal); ok && vc > minAdd {
					minAdd = vc
				}
				thenRes = b.evalHdrCountMayBeAtMost(hdrName, false, cw.prevEpochs, maxAllowed-minAdd)
			case maxAllowed <= 0:
				thenRes = haproxySlotLit{constVal: false, isConst: true}
			default:
				prevAtMost := b.evalHdrCountMayBeAtMost(hdrName, false, cw.prevEpochs, maxAllowed-1)
				if b.overflow {
					return haproxySlotLit{}
				}
				thenRes = b.evalSlotLitAnd(prevAtMost, b.internHdrCntBoundAtom(hdrName, false, ep, false, maxAllowed))
			}
		case cw.isLiteral:
			if isFullLine {
				thenRes = haproxySlotLit{constVal: 1 <= maxAllowed, isConst: true}
			} else if vc, ok := haproxyHeaderCommaCount(cw.literalVal); ok {
				thenRes = haproxySlotLit{constVal: vc <= maxAllowed, isConst: true}
			} else {
				thenRes = b.internHdrCntBoundAtom(hdrName, isFullLine, ep, false, maxAllowed)
			}
		default:
			if isFullLine || maxAllowed == 0 {
				thenRes = haproxySlotLit{constVal: 1 <= maxAllowed, isConst: true}
			} else {
				thenRes = b.internHdrCntBoundAtom(hdrName, isFullLine, ep, false, maxAllowed)
			}
		}
		if b.overflow {
			return haproxySlotLit{}
		}
		if cond.isConst && cond.constVal {
			res = thenRes
		} else {
			elseRes := b.evalHdrCountMayBeAtMost(hdrName, isFullLine, cw.prevEpochs, maxAllowed)
			if b.overflow {
				return haproxySlotLit{}
			}
			res = b.evalSlotLitITE(cond, thenRes, elseRes)
		}
	} else {
		if kh, ok := ep.knownHdr(hdrName); ok {
			if kh.deleted {
				res = haproxySlotLit{constVal: true, isConst: true}
				goto storeAtMost
			}
			if isFullLine && kh.hasExactLineCount() {
				res = haproxySlotLit{constVal: kh.exactLineCount() <= maxAllowed, isConst: true}
				goto storeAtMost
			}
			if !isFullLine && kh.hasExactValCount() {
				res = haproxySlotLit{constVal: kh.exactValCount() <= maxAllowed, isConst: true}
				goto storeAtMost
			}
			minCount := kh.minValCount()
			if isFullLine {
				minCount = kh.minLineCount()
			}
			if minCount > maxAllowed {
				res = haproxySlotLit{constVal: false, isConst: true}
				goto storeAtMost
			}
			if !kh.hasExactLineCount() && kh.hdr != nil && kh.hdr.allAddsExactVal && isFullLine && maxAllowed == kh.minLineCount() {
				res = b.evalHdrCountMayBeAtMost(hdrName, false, ep, kh.minValCount())
				goto storeAtMost
			}
		}
		if maxAllowed == 0 {
			res = b.evalSlotLitNot(b.evalHdrAvail(hdrName, ep))
		} else {
			res = b.internHdrCntBoundAtom(hdrName, isFullLine, ep, false, maxAllowed)
		}
	}
storeAtMost:
	if !b.overflow {
		if b.hdrCntAtMostMemo == nil {
			b.hdrCntAtMostMemo = make(map[haproxyHdrCntMemoKey]haproxySlotLit)
		}
		b.hdrCntAtMostMemo[mk] = res
	}
	return res
}

func (b *haproxyCNFBuilder) evalHdrCountMayBeAtLeast(hdrName string, isFullLine bool, ep haproxyMutationEpochs, minRequired int) haproxySlotLit {
	if minRequired <= 0 {
		return haproxySlotLit{constVal: true, isConst: true}
	}
	if ep.mutExhausted || ep.hdrCondExhausted(hdrName) {
		b.overflow = true
		return haproxySlotLit{}
	}
	mk := haproxyHdrCntMemoKey{
		epoch:      haproxyHdrCntEpochKey{hdrName: hdrName, hdrEpoch: ep.hdrEpoch(hdrName), hdrAll: ep.hdrAll, global: ep.global},
		isFullLine: isFullLine,
		bound:      minRequired,
	}
	if b.hdrCntAtLeastMemo != nil {
		if cached, ok := b.hdrCntAtLeastMemo[mk]; ok {
			return cached
		}
	}
	var res haproxySlotLit
	if cw := ep.hdrCond(hdrName); cw != nil {
		cond := b.evalCondWriteTrigger(cw)
		if b.overflow {
			return haproxySlotLit{}
		}
		var thenRes haproxySlotLit
		switch {
		case cw.deleted:
			thenRes = haproxySlotLit{constVal: false, isConst: true}
		case cw.added:
			switch {
			case isFullLine:
				thenRes = b.evalHdrCountMayBeAtLeast(hdrName, true, cw.prevEpochs, minRequired-1)
			case cw.isLiteral:
				maxAdd, ok := haproxyHeaderCommaCount(cw.literalVal)
				if !ok {
					maxAdd = 1
				}
				thenRes = b.evalHdrCountMayBeAtLeast(hdrName, false, cw.prevEpochs, minRequired-maxAdd)
			default:
				if minRequired <= 1 {
					thenRes = haproxySlotLit{constVal: true, isConst: true}
				} else {
					prevAtLeast := b.evalHdrCountMayBeAtLeast(hdrName, false, cw.prevEpochs, minRequired-1)
					if b.overflow {
						return haproxySlotLit{}
					}
					thenRes = b.evalSlotLitOr(prevAtLeast, b.internHdrCntBoundAtom(hdrName, false, ep, true, minRequired))
				}
			}
		case cw.isLiteral:
			if isFullLine {
				thenRes = haproxySlotLit{constVal: 1 >= minRequired, isConst: true}
			} else if vc, ok := haproxyHeaderCommaCount(cw.literalVal); ok {
				thenRes = haproxySlotLit{constVal: vc >= minRequired, isConst: true}
			} else if minRequired > 1 {
				thenRes = haproxySlotLit{constVal: false, isConst: true}
			} else {
				thenRes = b.internHdrCntBoundAtom(hdrName, false, ep, true, minRequired)
			}
		default:
			if isFullLine || minRequired == 1 {
				thenRes = haproxySlotLit{constVal: 1 >= minRequired, isConst: true}
			} else {
				thenRes = b.internHdrCntBoundAtom(hdrName, false, ep, true, minRequired)
			}
		}
		if b.overflow {
			return haproxySlotLit{}
		}
		if cond.isConst && cond.constVal {
			res = thenRes
		} else {
			elseRes := b.evalHdrCountMayBeAtLeast(hdrName, isFullLine, cw.prevEpochs, minRequired)
			if b.overflow {
				return haproxySlotLit{}
			}
			res = b.evalSlotLitITE(cond, thenRes, elseRes)
		}
	} else {
		if kh, ok := ep.knownHdr(hdrName); ok {
			if kh.deleted {
				res = haproxySlotLit{constVal: false, isConst: true}
				goto storeAtLeast
			}
			if isFullLine && kh.hasExactLineCount() {
				res = haproxySlotLit{constVal: kh.exactLineCount() >= minRequired, isConst: true}
				goto storeAtLeast
			}
			if !isFullLine && kh.hasExactValCount() {
				res = haproxySlotLit{constVal: kh.exactValCount() >= minRequired, isConst: true}
				goto storeAtLeast
			}
			minCount := kh.minValCount()
			if isFullLine {
				minCount = kh.minLineCount()
			}
			if minCount >= minRequired {
				res = haproxySlotLit{constVal: true, isConst: true}
				goto storeAtLeast
			}
			if !kh.hasExactLineCount() && kh.hdr != nil && kh.hdr.allAddsExactVal && isFullLine && minRequired == kh.minLineCount()+1 {
				res = b.evalHdrCountMayBeAtLeast(hdrName, false, ep, kh.minValCount()+1)
				goto storeAtLeast
			}
		}
		if minRequired == 1 {
			res = b.evalHdrAvail(hdrName, ep)
		} else {
			res = b.internHdrCntBoundAtom(hdrName, isFullLine, ep, true, minRequired)
		}
	}
storeAtLeast:
	if !b.overflow {
		if b.hdrCntAtLeastMemo == nil {
			b.hdrCntAtLeastMemo = make(map[haproxyHdrCntMemoKey]haproxySlotLit)
		}
		b.hdrCntAtLeastMemo[mk] = res
	}
	return res
}

func (b *haproxyCNFBuilder) evalHdrOccAvail(rawTok string, ff haproxyFetchField, ep haproxyMutationEpochs) haproxySlotLit {
	if !ff.hdrHasOcc {
		return b.evalHdrAvail(ff.hdrName, ep)
	}
	occ, okOcc := parseHAProxyHdrOccIndex(rawTok)
	if !okOcc || occ == 0 {
		return b.evalHdrAvail(ff.hdrName, ep)
	}
	if occ == math.MinInt {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	absOcc := occ
	if absOcc < 0 {
		absOcc = -absOcc
	}
	isFullLine := ff.fetchName == "fhdr" || ff.fetchName == "req.fhdr"
	return b.evalHdrCountMayBeAtLeast(ff.hdrName, isFullLine, ep, absOcc)
}

func (b *haproxyCNFBuilder) evalHdrAvail(hdrName string, ep haproxyMutationEpochs) haproxySlotLit {
	if ep.mutExhausted || ep.hdrCondExhausted(hdrName) {
		b.overflow = true
		return haproxySlotLit{}
	}
	if cw := ep.hdrCond(hdrName); cw != nil {
		cond := b.evalCondWriteTrigger(cw)
		if b.overflow {
			return haproxySlotLit{}
		}
		thenRes := haproxySlotLit{constVal: !cw.deleted, isConst: true}
		elseRes := b.evalHdrAvail(hdrName, cw.prevEpochs)
		if b.overflow {
			return haproxySlotLit{}
		}
		return b.evalSlotLitITE(cond, thenRes, elseRes)
	}
	if kh, ok := ep.knownHdr(hdrName); ok {
		if kh.deleted {
			return haproxySlotLit{constVal: false, isConst: true}
		}
		if kh.isHdrPresent() {
			return haproxySlotLit{constVal: true, isConst: true}
		}
	}
	ff := haproxyFetchField{dom: haproxyDomHdr, hdrName: hdrName}
	v := b.internAtom(haproxyEpochAtomKey("keyavail:hdr("+hdrName+")", ff, ep))
	return haproxySlotLit{lit: v}
}

func (b *haproxyCNFBuilder) evalVarExists(varName string, ep haproxyMutationEpochs) haproxySlotLit {
	if ep.mutExhausted || ep.varCondExhausted(varName) {
		b.overflow = true
		return haproxySlotLit{}
	}
	mk := haproxyVarMemoKey{varName: varName, varEpoch: ep.varEpoch(varName), varAll: ep.varAll, global: ep.global}
	if b.varExistsMemo != nil {
		if cached, ok := b.varExistsMemo[mk]; ok {
			return cached
		}
	}
	var res haproxySlotLit
	if cw := ep.varCond(varName); cw != nil {
		trig := b.evalCondWriteTrigger(cw)
		if b.overflow {
			return haproxySlotLit{}
		}
		if !cw.deleted && cw.sampleSrcKey != "" {
			trig = b.evalSlotLitAnd(trig, b.evalTrackKeyAvail(cw.sampleSrcKey, cw.prevEpochs))
			if b.overflow {
				return haproxySlotLit{}
			}
		}
		elseRes := b.evalVarExists(varName, cw.prevEpochs)
		if b.overflow {
			return haproxySlotLit{}
		}
		var thenRes haproxySlotLit
		switch {
		case cw.deleted:
			thenRes = haproxySlotLit{constVal: false, isConst: true}
		case cw.varCondFlags&haproxyVarCondIfExists != 0:
			thenRes = elseRes
		case cw.isLiteral || cw.sampleAlwaysAvail || cw.sampleSrcKey != "":
			thenRes = haproxySlotLit{constVal: true, isConst: true}
		default:
			ff := haproxyFetchField{dom: haproxyDomVar, varName: varName}
			v := b.internAtom(haproxyEpochAtomKey("varexists:var("+varName+")", ff, ep))
			thenRes = b.evalSlotLitOr(elseRes, haproxySlotLit{lit: v})
		}
		res = b.evalSlotLitITE(trig, thenRes, elseRes)
	} else if ep.isUninitTxnVar(varName) {
		res = haproxySlotLit{constVal: false, isConst: true}
	} else if kv, ok := ep.knownVar(varName); ok && (kv.hasVal || kv.dynPresent || kv.existsUnset) {
		res = haproxySlotLit{constVal: true, isConst: true}
	} else if ok && kv.deleted {
		res = haproxySlotLit{constVal: false, isConst: true}
	} else {
		ff := haproxyFetchField{dom: haproxyDomVar, varName: varName}
		v := b.internAtom(haproxyEpochAtomKey("varexists:var("+varName+")", ff, ep))
		if !b.overflow {
			avail := b.evalVarAvail(varName, ep)
			if !b.overflow && !avail.isConst {
				b.addClause([]int{-avail.lit, v})
			}
		}
		res = haproxySlotLit{lit: v}
	}
	if !b.overflow {
		if b.varExistsMemo == nil {
			b.varExistsMemo = make(map[haproxyVarMemoKey]haproxySlotLit)
		}
		b.varExistsMemo[mk] = res
	}
	return res
}

func (b *haproxyCNFBuilder) evalCondWriteEffective(cw *haproxyCondWrite) haproxySlotLit {
	if cw != nil && (cw.varCondFlags != 0 || cw.sampleSrcKey != "") && cw.varName != "" {
		return b.evalVarWriteEffectiveCond(cw.varName, cw)
	}
	return b.evalCondWriteTrigger(cw)
}

func (b *haproxyCNFBuilder) evalVarIsInt(varName string, ep haproxyMutationEpochs) haproxySlotLit {
	if ep.mutExhausted || ep.varCondExhausted(varName) {
		b.overflow = true
		return haproxySlotLit{}
	}
	mk := haproxyVarMemoKey{varName: varName, varEpoch: ep.varEpoch(varName), varAll: ep.varAll, global: ep.global}
	if b.varIsIntMemo != nil {
		if cached, ok := b.varIsIntMemo[mk]; ok {
			return cached
		}
	}
	var res haproxySlotLit
	if cw := ep.varCond(varName); cw != nil {
		cond := b.evalVarWriteEffectiveCond(varName, cw)
		if b.overflow {
			return haproxySlotLit{}
		}
		var thenRes haproxySlotLit
		switch {
		case cw.deleted:
			thenRes = haproxySlotLit{constVal: false, isConst: true}
		case cw.sampleType == haproxySampleInt:
			thenRes = haproxySlotLit{constVal: true, isConst: true}
		case cw.sampleType.isNonInt():
			thenRes = haproxySlotLit{constVal: false, isConst: true}
		default:
			if cw.sampleSrcKey != "" {
				srcFF := haproxyParseFetchField(cw.sampleSrcKey)
				if !srcFF.hasConv && srcFF.fetchName == "var" && srcFF.varName != "" {
					thenRes = b.evalVarIsInt(srcFF.varName, cw.prevEpochs)
					if b.overflow {
						return haproxySlotLit{}
					}
					break
				}
			}
			ff := haproxyFetchField{dom: haproxyDomVar, varName: varName}
			thenRes = haproxySlotLit{lit: b.internAtom(haproxyEpochAtomKey("varisint:var("+varName+")", ff, ep))}
		}
		elseRes := b.evalVarIsInt(varName, cw.prevEpochs)
		if b.overflow {
			return haproxySlotLit{}
		}
		res = b.evalSlotLitITE(cond, thenRes, elseRes)
	} else if ep.isUninitTxnVar(varName) {
		res = haproxySlotLit{constVal: false, isConst: true}
	} else if kv, ok := ep.knownVar(varName); ok {
		switch {
		case kv.deleted, kv.sampleType.isNonInt():
			res = haproxySlotLit{constVal: false, isConst: true}
		case kv.sampleType == haproxySampleInt:
			res = haproxySlotLit{constVal: true, isConst: true}
		default:
			ff := haproxyFetchField{dom: haproxyDomVar, varName: varName}
			res = haproxySlotLit{lit: b.internAtom(haproxyEpochAtomKey("varisint:var("+varName+")", ff, ep))}
		}
	} else {
		ff := haproxyFetchField{dom: haproxyDomVar, varName: varName}
		res = haproxySlotLit{lit: b.internAtom(haproxyEpochAtomKey("varisint:var("+varName+")", ff, ep))}
	}
	if !b.overflow {
		if b.varIsIntMemo == nil {
			b.varIsIntMemo = make(map[haproxyVarMemoKey]haproxySlotLit)
		}
		b.varIsIntMemo[mk] = res
	}
	return res
}

func (b *haproxyCNFBuilder) evalVarWriteEffectiveCond(varName string, cw *haproxyCondWrite) haproxySlotLit {
	c := b.evalCondWriteTrigger(cw)
	if b.overflow {
		return c
	}
	if !cw.deleted && cw.sampleSrcKey != "" {
		c = b.evalSlotLitAnd(c, b.evalTrackKeyAvail(cw.sampleSrcKey, cw.prevEpochs))
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if cw.varCondFlags == 0 {
		return c
	}
	flags := cw.varCondFlags
	if flags&haproxyVarCondIfEmpty != 0 && ((cw.isLiteral && cw.literalVal != "") || cw.sampleType.isNonEmptyScalar()) {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	if flags&haproxyVarCondIfNotEmpty != 0 && cw.isLiteral && cw.literalVal == "" {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	if flags&haproxyVarCondIfExists != 0 {
		c = b.evalSlotLitAnd(c, b.evalVarExists(varName, cw.prevEpochs))
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if flags&haproxyVarCondIfNotExists != 0 {
		c = b.evalSlotLitAnd(c, b.evalSlotLitNot(b.evalVarExists(varName, cw.prevEpochs)))
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if flags&haproxyVarCondIfSet != 0 {
		c = b.evalSlotLitAnd(c, b.evalVarAvail(varName, cw.prevEpochs))
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if flags&haproxyVarCondIfNotSet != 0 {
		c = b.evalSlotLitAnd(c, b.evalSlotLitNot(b.evalVarAvail(varName, cw.prevEpochs)))
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if flags&haproxyVarCondIntCmp != 0 {
		// HAProxy 3.2.0 src/vars.c:479 only enforces ifgt/iflt when the destination is already SMP_T_SINT.
		cmpAtom := haproxySlotLit{lit: b.internAtom(fmt.Sprintf("varcond_intcmp:%s:%d:%d", varName, cw.epoch, cw.id))}
		if b.overflow {
			return haproxySlotLit{}
		}
		prevNotInt := b.evalSlotLitNot(b.evalVarIsInt(varName, cw.prevEpochs))
		if b.overflow {
			return haproxySlotLit{}
		}
		c = b.evalSlotLitAnd(c, b.evalSlotLitOr(prevNotInt, cmpAtom))
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if flags&haproxyVarCondUnknown != 0 || (!cw.isLiteral && !cw.sampleType.isNonEmptyScalar() && flags&(haproxyVarCondIfEmpty|haproxyVarCondIfNotEmpty) != 0) {
		c = b.evalSlotLitAnd(c, haproxySlotLit{lit: b.internAtom(fmt.Sprintf("varcond:%s:%d:%d", varName, cw.epoch, cw.id))})
	}
	return c
}

func (b *haproxyCNFBuilder) evalVarAvail(varName string, ep haproxyMutationEpochs) haproxySlotLit {
	if ep.mutExhausted || ep.varCondExhausted(varName) {
		b.overflow = true
		return haproxySlotLit{}
	}
	mk := haproxyVarMemoKey{varName: varName, varEpoch: ep.varEpoch(varName), varAll: ep.varAll, global: ep.global}
	if b.varAvailMemo != nil {
		if cached, ok := b.varAvailMemo[mk]; ok {
			return cached
		}
	}
	var res haproxySlotLit
	if cw := ep.varCond(varName); cw != nil {
		cond := b.evalVarWriteEffectiveCond(varName, cw)
		if b.overflow {
			return haproxySlotLit{}
		}
		var thenRes haproxySlotLit
		switch {
		case cw.deleted:
			thenRes = haproxySlotLit{constVal: false, isConst: true}
		case cw.isLiteral || cw.sampleAlwaysAvail || cw.sampleSrcKey != "":
			thenRes = haproxySlotLit{constVal: true, isConst: true}
		default:
			ff := haproxyFetchField{dom: haproxyDomVar, varName: varName}
			v := b.internAtom(haproxyEpochAtomKey("keyavail:var("+varName+")", ff, ep))
			thenRes = haproxySlotLit{lit: v}
		}
		elseRes := b.evalVarAvail(varName, cw.prevEpochs)
		if b.overflow {
			return haproxySlotLit{}
		}
		res = b.evalSlotLitITE(cond, thenRes, elseRes)
	} else if ep.isUninitTxnVar(varName) {
		res = haproxySlotLit{constVal: false, isConst: true}
	} else if kv, ok := ep.knownVar(varName); ok && kv.deleted {
		res = haproxySlotLit{constVal: false, isConst: true}
	} else if ok && (kv.hasVal || kv.dynPresent) {
		res = haproxySlotLit{constVal: true, isConst: true}
	} else {
		ff := haproxyFetchField{dom: haproxyDomVar, varName: varName}
		v := b.internAtom(haproxyEpochAtomKey("keyavail:var("+varName+")", ff, ep))
		res = haproxySlotLit{lit: v}
	}
	if !b.overflow {
		if b.varAvailMemo == nil {
			b.varAvailMemo = make(map[haproxyVarMemoKey]haproxySlotLit)
		}
		b.varAvailMemo[mk] = res
	}
	return res
}

func (b *haproxyCNFBuilder) evalTrackKeyAvail(rawTrackKey string, ep haproxyMutationEpochs) haproxySlotLit {
	ff := haproxyParseFetchField(rawTrackKey)
	if ep.fieldCondExhausted(ff) {
		b.overflow = true
		return haproxySlotLit{}
	}
	avail := classifyHAProxyTrackKeyAvail(rawTrackKey, ep)
	switch avail {
	case haproxyKeyAlwaysPresent:
		return haproxySlotLit{constVal: true, isConst: true}
	case haproxyKeyAlwaysAbsent:
		return haproxySlotLit{constVal: false, isConst: true}
	case haproxyKeyOptional:
	}
	if ff.isHdrValue && ff.hdrName != "" &&
		(ff.fetchName == "hdr" || ff.fetchName == "req.hdr" || ff.fetchName == "fhdr" || ff.fetchName == "req.fhdr") {
		return b.evalHdrOccAvail(rawTrackKey, ff, ep)
	}
	if ff.isVarValue && ff.varName != "" {
		return b.evalVarAvail(ff.varName, ep)
	}
	canonKey := canonicalizeHAProxyTrackKey(rawTrackKey)
	v := b.internAtom(haproxyEpochAtomKey("keyavail:"+canonKey, ff, ep))
	return haproxySlotLit{lit: v}
}

func (b *haproxyCNFBuilder) evalNonRateTokens(tokens []string, cachedBaseKey string, ep haproxyMutationEpochs) (lit int, constVal, isConst bool) {
	if !b.chargePrep(1) {
		return 0, false, false
	}
	if ep.mutExhausted {
		b.overflow = true
		return 0, false, false
	}
	baseKey := cachedBaseKey
	if baseKey == "" {
		baseKey = haproxyNormalizedAnonKey(tokens)
	}
	if baseKey == "" {
		v := b.newVar()
		return v, false, false
	}
	ff := haproxyParseFetchField(tokens[0])
	if ep.fieldCondExhausted(ff) {
		b.overflow = true
		return 0, false, false
	}

	// Resolve direct `-m found` presence predicates to the exact availability literal
	// used by `track-sc*`, including mutation and conditional-write history.
	if isHAProxyDirectFoundPred(tokens) {
		avail := b.evalTrackKeyAvail(tokens[0], ep)
		return avail.lit, avail.constVal, avail.isConst
	}

	var occAvail haproxySlotLit
	hasOccAvail := false
	if ff.isHdrValue && ff.hdrName != "" && ff.hdrHasOcc {
		occAvail = b.evalHdrOccAvail(tokens[0], ff, ep)
		if b.overflow {
			return 0, false, false
		}
		if occAvail.isConst && !occAvail.constVal {
			return 0, false, true
		}
		hasOccAvail = true
	}

	// Check pending conditional writes for single-field predicates (`path`, `method`, `hdr(H)`, `var(V)`).
	var cw *haproxyCondWrite
	switch {
	case ff.dom == haproxyDomPath && ep.pathCond != nil:
		cw = ep.pathCond
	case ff.dom == haproxyDomMethod && ep.methodCond != nil:
		cw = ep.methodCond
	case ff.dom == haproxyDomHdr && ff.hdrName != "":
		cw = ep.hdrCond(ff.hdrName)
	case ff.dom == haproxyDomVar && ff.varName != "":
		cw = ep.varCond(ff.varName)
	}
	if ff.dom == haproxyDomHdr && ff.hdrName != "" && isHAProxyHdrCntFetch(ff.fetchName) && !ff.hasConv && !ff.hdrHasOcc {
		if cw == nil {
			if kh, okK := ep.knownHdr(ff.hdrName); okK {
				if matched, okM := haproxyMatchStaticLiteral(ff, tokens, kh); okM {
					return 0, matched, true
				}
			}
		}
		if ivs, okIvs := parseHAProxyIntIntervals(tokens[1:]); okIvs {
			if len(ivs) == 0 {
				return 0, false, true
			}
			if haproxyIntervalsCoverAll(ivs) {
				return 0, true, true
			}
			isFullLine := ff.fetchName == "fhdr_cnt" || ff.fetchName == "req.fhdr_cnt"
			disj := haproxySlotLit{constVal: false, isConst: true}
			for _, iv := range ivs {
				if !b.chargePrep(1) {
					return 0, false, false
				}
				ivLit := haproxySlotLit{constVal: true, isConst: true}
				if iv.lo > 0 {
					ivLit = b.evalSlotLitAnd(ivLit, b.evalHdrCountMayBeAtLeast(ff.hdrName, isFullLine, ep, iv.lo))
				}
				if !b.overflow && iv.hi < math.MaxInt {
					ivLit = b.evalSlotLitAnd(ivLit, b.evalHdrCountMayBeAtMost(ff.hdrName, isFullLine, ep, iv.hi))
				}
				if b.overflow {
					return 0, false, false
				}
				disj = b.evalSlotLitOr(disj, ivLit)
				if b.overflow {
					return 0, false, false
				}
				if disj.isConst && disj.constVal {
					return 0, true, true
				}
			}
			return disj.lit, disj.constVal, disj.isConst
		}
	}
	if cw != nil {
		var cond haproxySlotLit
		if ff.dom == haproxyDomVar && ff.varName != "" {
			cond = b.evalVarWriteEffectiveCond(ff.varName, cw)
		} else {
			cond = b.evalCondWriteTrigger(cw)
		}
		if b.overflow {
			return 0, false, false
		}
		el, ecv, eic := b.evalNonRateTokens(tokens, baseKey, cw.prevEpochs)
		if b.overflow {
			return 0, false, false
		}
		var thenRes haproxySlotLit
		switch {
		case cw.added:
			resolvedThen := false
			if cw.prevEpochs.hdrCond(ff.hdrName) == nil && !cw.prevEpochs.hdrCondExhausted(ff.hdrName) {
				prevKH, hasPrevKH := cw.prevEpochs.knownHdr(ff.hdrName)
				nextKH := applyHAProxyAddHeader(prevKH, hasPrevKH, cw.isLiteral, cw.literalVal)
				if matched, ok := haproxyMatchStaticLiteral(ff, tokens, nextKH); ok {
					thenRes = haproxySlotLit{constVal: matched, isConst: true}
					resolvedThen = true
				}
			}
			if !resolvedThen && cw.isLiteral && ff.isHdrValue && !ff.hdrHasOcc {
				if matched, ok := haproxyMatchStaticLiteral(ff, tokens, haproxyKnownVal{hdr: &haproxyKnownHdr{appendedLines: []string{cw.literalVal}}}); ok && matched {
					thenRes = haproxySlotLit{constVal: true, isConst: true}
					resolvedThen = true
				}
			}
			if !resolvedThen && ff.isHdrValue && !ff.hdrHasOcc && eic && ecv {
				// `add-header` never removes existing header lines, so a guaranteed prior match persists.
				thenRes = haproxySlotLit{constVal: true, isConst: true}
				resolvedThen = true
			}
			if !resolvedThen {
				v := b.internAtom(haproxyEpochAtomKey(baseKey, ff, ep))
				thenRes = haproxySlotLit{lit: v}
			}
		case cw.deleted || cw.isLiteral:
			var kv haproxyKnownVal
			if cw.deleted {
				kv = haproxyKnownVal{deleted: true}
			} else {
				kv = haproxyKnownVal{hasVal: true, val: cw.literalVal}
			}
			if matched, ok := haproxyMatchStaticLiteral(ff, tokens, kv); ok {
				thenRes = haproxySlotLit{constVal: matched, isConst: true}
			} else {
				v := b.internAtom(haproxyEpochAtomKey(baseKey, ff, ep))
				thenRes = haproxySlotLit{lit: v}
			}
		default:
			if !b.overflow && ff.isVarValue && ff.varName != "" && !cw.deleted && cw.sampleSrcKey != "" {
				if srcLit, okSrc := b.evalSampleSrcMatchesVarPred(cw.sampleSrcKey, cw.prevEpochs, ff, tokens, 0); okSrc {
					thenRes = srcLit
					break
				}
			}
			if !b.overflow && ff.isVarValue && ff.varName != "" && !cw.deleted && cw.sampleType.hasStrDomain() {
				if m, okM := haproxyMatchDynScalarStr(tokens, cw.sampleType); okM {
					thenRes = haproxySlotLit{constVal: m, isConst: true}
					break
				}
			}
			v := b.internAtom(haproxyEpochAtomKey(baseKey, ff, ep))
			thenRes = haproxySlotLit{lit: v}
			if !b.overflow && ff.isVarValue && ff.varName != "" {
				availFF := haproxyFetchField{dom: haproxyDomVar, varName: ff.varName}
				availV := b.internAtom(haproxyEpochAtomKey("keyavail:var("+ff.varName+")", availFF, ep))
				if !b.overflow {
					b.addClause([]int{-v, availV})
				}
			} else if !b.overflow && ff.isHdrValue && ff.hdrName != "" {
				availFF := haproxyFetchField{dom: haproxyDomHdr, hdrName: ff.hdrName}
				availV := b.internAtom(haproxyEpochAtomKey("keyavail:hdr("+ff.hdrName+")", availFF, ep))
				if !b.overflow {
					b.addClause([]int{-v, availV})
				}
			}
		}
		res := b.evalSlotLitITE(cond, thenRes, haproxySlotLit{lit: el, constVal: ecv, isConst: eic})
		if hasOccAvail {
			res = b.evalSlotLitAnd(res, occAvail)
		}
		return res.lit, res.constVal, res.isConst
	}

	// Evaluate against deterministically known request state when available.
	if ff.dom == haproxyDomPath && ep.hasKnownPath {
		if matched, ok := haproxyMatchStaticLiteral(ff, tokens, haproxyKnownVal{hasVal: true, val: ep.knownPath}); ok {
			return 0, matched, true
		}
	}
	if ff.dom == haproxyDomQuery && ep.hasQueryPrefix {
		if matched, ok := haproxyMatchQueryPrefix(ff, tokens, ep.queryPrefix, ep.queryPrefixLower); ok {
			return 0, matched, true
		}
	}
	if ff.dom == haproxyDomMethod && ep.hasKnownMethod {
		if matched, ok := haproxyMatchStaticLiteral(ff, tokens, haproxyKnownVal{hasVal: true, val: ep.knownMethod}); ok {
			return 0, matched, true
		}
	}
	if ff.dom == haproxyDomHdr && ff.hdrName != "" {
		if kh, okK := ep.knownHdr(ff.hdrName); okK {
			if matched, okM := haproxyMatchStaticLiteral(ff, tokens, kh); okM {
				return 0, matched, true
			}
		}
	}
	if ff.dom == haproxyDomVar && ff.varName != "" {
		if ep.isUninitTxnVar(ff.varName) {
			if matched, okM := haproxyMatchStaticLiteral(ff, tokens, haproxyKnownVal{deleted: true}); okM {
				return 0, matched, true
			}
		} else if kv, okK := ep.knownVar(ff.varName); okK {
			if matched, okM := haproxyMatchStaticLiteral(ff, tokens, kv); okM {
				return 0, matched, true
			}
		}
	}

	atomKey := haproxyEpochAtomKey(baseKey, ff, ep)
	_, existed := b.atomVars[atomKey]
	v := b.internAtom(atomKey)
	if b.overflow {
		return 0, false, false
	}
	if !existed {
		if pred, okP := parseHAProxyExactStrPred(tokens); okP {
			var fieldEp int
			switch pred.field {
			case "path":
				fieldEp = ep.path
			case "method":
				fieldEp = ep.method
			case "query":
				fieldEp = ep.query
			}
			feKey := fmt.Sprintf("%s:%d:%d", pred.field, ep.global, fieldEp)
			if b.exactStrFields == nil {
				b.exactStrFields = make(map[string]*haproxyExactStrTheoryField)
			}
			fld := b.exactStrFields[feKey]
			if fld == nil {
				fld = &haproxyExactStrTheoryField{}
				b.exactStrFields[feKey] = fld
				b.exactStrFieldKeys = append(b.exactStrFieldKeys, feKey)
			}
			fld.atoms = append(fld.atoms, &haproxyExactStrTheoryAtom{
				lit:         v,
				ci:          pred.caseInsensitive,
				rawPatterns: pred.patterns,
			})
		}
	}
	// Sound HAProxy axiom: a positive header/var value predicate implies the header/var (and requested occurrence) is present.
	if ff.isHdrValue && ff.hdrName != "" {
		avail := occAvail
		if !hasOccAvail {
			avail = b.evalHdrAvail(ff.hdrName, ep)
		}
		if !b.overflow {
			if avail.isConst && !avail.constVal {
				return 0, false, true
			}
			if !avail.isConst {
				b.addClause([]int{-v, avail.lit})
			}
		}
	} else if ff.isVarValue && ff.varName != "" {
		avail := b.evalVarAvail(ff.varName, ep)
		if !b.overflow {
			if avail.isConst && !avail.constVal {
				return 0, false, true
			}
			if !avail.isConst {
				b.addClause([]int{-v, avail.lit})
			}
		}
	}
	return v, false, false
}

func (b *haproxyCNFBuilder) evalSampleSrcMatchesVarPred(
	sampleSrcKey string,
	ep haproxyMutationEpochs,
	varFF haproxyFetchField,
	tokens []string,
	depth int,
) (haproxySlotLit, bool) {
	if depth > haproxyMaxCondWriteDepth {
		return haproxySlotLit{}, false
	}
	srcFF := haproxyParseFetchField(sampleSrcKey)
	if srcFF.hasConv || srcFF.hdrHasOcc {
		return haproxySlotLit{}, false
	}
	if (srcFF.fetchName == "hdr" || srcFF.fetchName == "req.hdr" || srcFF.fetchName == "fhdr" || srcFF.fetchName == "req.fhdr") && srcFF.hdrName != "" {
		if ep.hdrCondExhausted(srcFF.hdrName) {
			return haproxySlotLit{}, false
		}
		if hdrCW := ep.hdrCond(srcFF.hdrName); hdrCW != nil {
			var thenLit haproxySlotLit
			switch {
			case hdrCW.deleted:
				thenLit = haproxySlotLit{constVal: false, isConst: true}
			case hdrCW.isLiteral:
				lit := haproxyLastHeaderCommaItem(hdrCW.literalVal)
				if srcFF.fetchName == "fhdr" || srcFF.fetchName == "req.fhdr" {
					lit = strings.Trim(hdrCW.literalVal, " \t")
				}
				m, okM := haproxyMatchStaticLiteral(varFF, tokens, haproxyKnownVal{hasVal: true, val: lit})
				if !okM {
					return haproxySlotLit{}, false
				}
				thenLit = haproxySlotLit{constVal: m, isConst: true}
			default:
				return haproxySlotLit{}, false
			}
			elseLit, okE := b.evalSampleSrcMatchesVarPred(sampleSrcKey, hdrCW.prevEpochs, varFF, tokens, depth+1)
			if !okE {
				return haproxySlotLit{}, false
			}
			trig := b.evalCondWriteTrigger(hdrCW)
			if b.overflow {
				return haproxySlotLit{}, false
			}
			return b.evalSlotLitITE(trig, thenLit, elseLit), true
		}
		if classifyHAProxyTrackKeyAvail(sampleSrcKey, ep) == haproxyKeyAlwaysAbsent {
			return haproxySlotLit{constVal: false, isConst: true}, true
		}
		if lit, _, okLit := resolveHAProxyKnownSampleLiteral(sampleSrcKey, ep); okLit {
			if m, okM := haproxyMatchStaticLiteral(varFF, tokens, haproxyKnownVal{hasVal: true, val: lit}); okM {
				return haproxySlotLit{constVal: m, isConst: true}, true
			}
		}
	}
	if srcFF.fetchName == "var" && srcFF.varName != "" {
		if ep.varCondExhausted(srcFF.varName) {
			return haproxySlotLit{}, false
		}
		if varCW := ep.varCond(srcFF.varName); varCW != nil {
			var thenLit haproxySlotLit
			switch {
			case varCW.deleted:
				thenLit = haproxySlotLit{constVal: false, isConst: true}
			case varCW.isLiteral:
				m, okM := haproxyMatchStaticLiteral(varFF, tokens, haproxyKnownVal{hasVal: true, val: varCW.literalVal})
				if !okM {
					return haproxySlotLit{}, false
				}
				thenLit = haproxySlotLit{constVal: m, isConst: true}
			case varCW.sampleSrcKey != "":
				var okT bool
				thenLit, okT = b.evalSampleSrcMatchesVarPred(varCW.sampleSrcKey, varCW.prevEpochs, varFF, tokens, depth+1)
				if !okT {
					return haproxySlotLit{}, false
				}
			default:
				if varCW.sampleType.hasStrDomain() {
					if m, okM := haproxyMatchDynScalarStr(tokens, varCW.sampleType); okM {
						thenLit = haproxySlotLit{constVal: m, isConst: true}
						break
					}
				}
				return haproxySlotLit{}, false
			}
			elseLit, okE := b.evalSampleSrcMatchesVarPred(sampleSrcKey, varCW.prevEpochs, varFF, tokens, depth+1)
			if !okE {
				return haproxySlotLit{}, false
			}
			trig := b.evalVarWriteEffectiveCond(srcFF.varName, varCW)
			if b.overflow {
				return haproxySlotLit{}, false
			}
			return b.evalSlotLitITE(trig, thenLit, elseLit), true
		}
		if classifyHAProxyTrackKeyAvail(sampleSrcKey, ep) == haproxyKeyAlwaysAbsent {
			return haproxySlotLit{constVal: false, isConst: true}, true
		}
		if lit, _, okLit := resolveHAProxyKnownSampleLiteral(sampleSrcKey, ep); okLit {
			if m, okM := haproxyMatchStaticLiteral(varFF, tokens, haproxyKnownVal{hasVal: true, val: lit}); okM {
				return haproxySlotLit{constVal: m, isConst: true}, true
			}
		}
		if kv, okKV := ep.knownVar(srcFF.varName); okKV && kv.dynPresent && kv.sampleType.hasStrDomain() {
			if m, okM := haproxyMatchDynScalarStr(tokens, kv.sampleType); okM {
				return haproxySlotLit{constVal: m, isConst: true}, true
			}
		}
	}
	return haproxySlotLit{}, false
}

func (b *haproxyCNFBuilder) evalSurvivedShortCircuits(
	prior []haproxyPhase4Rule,
	ctx *haproxyEvalContext,
	scBaseState func(haproxyRateFetch) haproxyFetchConstState,
	zeroCanonFetch func(haproxyRateFetch) bool,
) haproxySlotLit {
	if len(prior) == 0 {
		return haproxySlotLit{constVal: true, isConst: true}
	}
	last := prior[len(prior)-1]
	if b.scSurviveMemo != nil && last.id != 0 {
		if cached, ok := b.scSurviveMemo[last.id]; ok {
			return cached
		}
	}
	start := -1
	if b.scSurviveMemo != nil {
		for j := len(prior) - 1; j >= 0; j-- {
			if prior[j].id != 0 {
				if _, ok := b.scSurviveMemo[prior[j].id]; ok {
					start = j
					break
				}
			}
		}
	}
	acc := haproxySlotLit{constVal: true, isConst: true}
	if start >= 0 {
		acc = b.scSurviveMemo[prior[start].id]
	}
	for j := start + 1; j < len(prior); j++ {
		sc := prior[j]
		if !b.chargePrep(1) {
			return haproxySlotLit{}
		}
		if acc.isConst && !acc.constVal {
			if sc.id != 0 {
				if b.scSurviveMemo == nil {
					b.scSurviveMemo = make(map[int]haproxySlotLit)
				}
				b.scSurviveMemo[sc.id] = acc
			}
			continue
		}
		scInput := haproxyRuleInput{
			ruleID:         sc.id,
			isTerminal:     sc.isTerminal,
			rest:           sc.rest,
			hasNoCond:      sc.hasNoCond,
			polarity:       sc.polarity,
			parsedBranches: sc.parsedBranches,
			ctx:            ctx,
			fetchState:     scBaseState,
			zeroCanonFetch: zeroCanonFetch,
			epochs:         sc.epochs,
			slotBinds:      sc.slotBinds,
		}
		er := b.evalRule(scInput)
		if b.overflow {
			return haproxySlotLit{}
		}
		l, cv, ic := b.evalRuleLit(er)
		if b.overflow {
			return haproxySlotLit{}
		}
		notFired := b.evalSlotLitNot(haproxySlotLit{lit: l, constVal: cv, isConst: ic})
		acc = b.evalSlotLitAnd(acc, notFired)
		if b.overflow {
			return haproxySlotLit{}
		}
		if sc.id != 0 {
			if b.scSurviveMemo == nil {
				b.scSurviveMemo = make(map[int]haproxySlotLit)
			}
			b.scSurviveMemo[sc.id] = acc
		}
	}
	return acc
}

func (b *haproxyCNFBuilder) evalBindEventFired(ev haproxySlotBindEvent) haproxySlotLit {
	if b.bindFiredMemo != nil {
		if cached, ok := b.bindFiredMemo[ev.id]; ok {
			return cached
		}
	}
	if b.bindInProgress != nil && b.bindInProgress[ev.id] {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	if !b.chargePrep(1) {
		return haproxySlotLit{}
	}
	if b.bindInProgress == nil {
		b.bindInProgress = make(map[int]bool)
	}
	b.bindInProgress[ev.id] = true
	defer delete(b.bindInProgress, ev.id)

	acc := b.evalSurvivedShortCircuits(ev.priorShortCircs, ev.ctx, ev.scBaseState, ev.zeroCanonFetch)
	if b.overflow {
		return haproxySlotLit{}
	}
	if !acc.isConst || acc.constVal {
		keyLit := b.evalTrackKeyAvail(ev.rawTrackKey, ev.epochs)
		if b.overflow {
			return haproxySlotLit{}
		}
		acc = b.evalSlotLitAnd(acc, keyLit)
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if (!acc.isConst || acc.constVal) && ev.keyPosCW != nil {
		posLit := b.evalCondWriteEffective(ev.keyPosCW)
		if b.overflow {
			return haproxySlotLit{}
		}
		acc = b.evalSlotLitAnd(acc, posLit)
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	for _, ncw := range ev.keyNegCWs {
		if acc.isConst && !acc.constVal {
			break
		}
		negLit := b.evalSlotLitNot(b.evalCondWriteEffective(ncw))
		if b.overflow {
			return haproxySlotLit{}
		}
		acc = b.evalSlotLitAnd(acc, negLit)
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if (!acc.isConst || acc.constVal) && ev.hasCond {
		condInput := haproxyRuleInput{
			hasParsedCond:  true,
			polarity:       ev.polarity,
			condTokens:     ev.condTokens,
			ctx:            ev.ctx,
			fetchState:     ev.fetchState,
			zeroCanonFetch: ev.zeroCanonFetch,
			epochs:         ev.epochs,
			slotBinds:      ev.slotBinds,
		}
		er := b.evalRule(condInput)
		if b.overflow {
			return haproxySlotLit{}
		}
		l, cv, ic := b.evalRuleLit(er)
		if b.overflow {
			return haproxySlotLit{}
		}
		acc = b.evalSlotLitAnd(acc, haproxySlotLit{lit: l, constVal: cv, isConst: ic})
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if b.bindFiredMemo == nil {
		b.bindFiredMemo = make(map[int]haproxySlotLit)
	}
	b.bindFiredMemo[ev.id] = acc
	return acc
}

// evalAnyPriorBound returns whether any binding event in `binds[slot][0..idx-1]` fired,
// computed incrementally in O(N) clauses using memoized prefix literals.
func (b *haproxyCNFBuilder) evalAnyPriorBound(binds haproxySlotBindSnap, slot, idx int) haproxySlotLit {
	if idx <= 0 {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	lastEv := binds.at(slot, idx-1)
	if b.bindPrefixMemo != nil {
		if cached, ok := b.bindPrefixMemo[lastEv.id]; ok {
			return cached
		}
	}
	start := -1
	if b.bindPrefixMemo != nil {
		for j := idx - 1; j >= 0; j-- {
			if _, ok := b.bindPrefixMemo[binds.at(slot, j).id]; ok {
				start = j
				break
			}
		}
	}
	acc := haproxySlotLit{constVal: false, isConst: true}
	if start >= 0 {
		acc = b.bindPrefixMemo[binds.at(slot, start).id]
	}
	for j := start + 1; j < idx; j++ {
		if !b.chargePrep(1) {
			return haproxySlotLit{}
		}
		ev := binds.at(slot, j)
		if !acc.isConst || !acc.constVal {
			f := b.evalBindEventFired(ev)
			if b.overflow {
				return haproxySlotLit{}
			}
			acc = b.evalSlotLitOr(acc, f)
			if b.overflow {
				return haproxySlotLit{}
			}
		}
		if b.bindPrefixMemo == nil {
			b.bindPrefixMemo = make(map[int]haproxySlotLit)
		}
		b.bindPrefixMemo[ev.id] = acc
	}
	return acc
}

func (b *haproxyCNFBuilder) evalBindEventWon(binds haproxySlotBindSnap, slot, idx int) haproxySlotLit {
	ev := binds.at(slot, idx)
	if b.bindWonMemo != nil {
		if cached, ok := b.bindWonMemo[ev.id]; ok {
			return cached
		}
	}
	prior := b.evalAnyPriorBound(binds, slot, idx)
	if b.overflow {
		return haproxySlotLit{}
	}
	if prior.isConst && prior.constVal {
		res := haproxySlotLit{constVal: false, isConst: true}
		if b.bindWonMemo == nil {
			b.bindWonMemo = make(map[int]haproxySlotLit)
		}
		b.bindWonMemo[ev.id] = res
		return res
	}
	f := b.evalBindEventFired(ev)
	if b.overflow {
		return haproxySlotLit{}
	}
	res := b.evalSlotLitAnd(f, b.evalSlotLitNot(prior))
	if b.overflow {
		return haproxySlotLit{}
	}
	if b.bindWonMemo == nil {
		b.bindWonMemo = make(map[int]haproxySlotLit)
	}
	b.bindWonMemo[ev.id] = res
	return res
}

func (b *haproxyCNFBuilder) evalSlotBoundToTarget(req haproxySlotBindAssert) haproxySlotLit {
	n := req.binds.len(req.slot)
	if n == 0 {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	// Fast path: if every event up to the last matching event binds the exact target
	// `(targetTable, targetKey)`, then `OR_i won(ev_i) == OR_i fired(ev_i)` without
	// allocating any incremental prefix/winner variables.
	lastMatch := -1
	allMatchUpToLast := true
	for i := 0; i < n; i++ {
		ev := req.binds.at(req.slot, i)
		if ev.globalTable == req.targetTable && ev.trackKey == req.targetKey {
			lastMatch = i
		}
	}
	if lastMatch < 0 {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	for i := 0; i < lastMatch; i++ {
		ev := req.binds.at(req.slot, i)
		if ev.globalTable != req.targetTable || ev.trackKey != req.targetKey {
			allMatchUpToLast = false
			break
		}
	}
	var winLits []int
	if allMatchUpToLast {
		for i := 0; i <= lastMatch; i++ {
			f := b.evalBindEventFired(req.binds.at(req.slot, i))
			if b.overflow {
				return haproxySlotLit{}
			}
			if f.isConst {
				if f.constVal {
					return haproxySlotLit{constVal: true, isConst: true}
				}
				continue
			}
			winLits = append(winLits, f.lit)
		}
	} else {
		for i := 0; i <= lastMatch; i++ {
			ev := req.binds.at(req.slot, i)
			if ev.globalTable != req.targetTable || ev.trackKey != req.targetKey {
				continue
			}
			w := b.evalBindEventWon(req.binds, req.slot, i)
			if b.overflow {
				return haproxySlotLit{}
			}
			if w.isConst {
				if w.constVal {
					return haproxySlotLit{constVal: true, isConst: true}
				}
				continue
			}
			winLits = append(winLits, w.lit)
		}
	}
	l, cv, ic := b.internDisj(winLits)
	return haproxySlotLit{lit: l, constVal: cv, isConst: ic}
}

func (b *haproxyCNFBuilder) assertAnySlotBound(reqs []haproxySlotBindAssert) {
	if len(reqs) == 0 || b.unsat || b.overflow {
		return
	}
	// Single-assertion fast path emits the disjunction clause directly without an extra Tseitin var.
	if len(reqs) == 1 {
		req := reqs[0]
		n := req.binds.len(req.slot)
		lastMatch := -1
		for i := 0; i < n; i++ {
			ev := req.binds.at(req.slot, i)
			if ev.globalTable == req.targetTable && ev.trackKey == req.targetKey {
				lastMatch = i
			}
		}
		if lastMatch < 0 {
			b.unsat = true
			return
		}
		allMatchUpToLast := true
		for i := 0; i < lastMatch; i++ {
			ev := req.binds.at(req.slot, i)
			if ev.globalTable != req.targetTable || ev.trackKey != req.targetKey {
				allMatchUpToLast = false
				break
			}
		}
		var winLits []int
		for i := 0; i <= lastMatch; i++ {
			ev := req.binds.at(req.slot, i)
			if ev.globalTable != req.targetTable || ev.trackKey != req.targetKey {
				continue
			}
			var w haproxySlotLit
			if allMatchUpToLast {
				w = b.evalBindEventFired(ev)
			} else {
				w = b.evalBindEventWon(req.binds, req.slot, i)
			}
			if b.overflow {
				return
			}
			if w.isConst {
				if w.constVal {
					return
				}
				continue
			}
			winLits = append(winLits, w.lit)
		}
		if len(winLits) == 0 {
			b.unsat = true
			return
		}
		b.addClause(winLits)
		return
	}
	var clauseLits []int
	for _, req := range reqs {
		res := b.evalSlotBoundToTarget(req)
		if b.overflow {
			return
		}
		if res.isConst {
			if res.constVal {
				return
			}
			continue
		}
		clauseLits = append(clauseLits, res.lit)
	}
	if len(clauseLits) == 0 {
		b.unsat = true
		return
	}
	b.addClause(clauseLits)
}

func (b *haproxyCNFBuilder) evalUnstoredTablePredicate(globalTable, trackKey string, zeroVal bool, r haproxyRuleInput) haproxySlotLit {
	if !zeroVal {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	switch r.ctx.unstoredTableEntryPresence(globalTable, trackKey, r.slotBinds) {
	case haproxyEntryPresent:
		return haproxySlotLit{constVal: false, isConst: true}
	case haproxyEntryAbsent:
		return haproxySlotLit{constVal: true, isConst: true}
	default:
		v := b.internAtom("entry_present:" + globalTable + ":" + trackKey)
		if b.overflow {
			return haproxySlotLit{}
		}
		refs := r.slotBinds.tableKeyEvents(haproxyTableKey{tableName: globalTable, trackKey: trackKey})
		if len(refs) == 0 {
			// Absent entry returns numeric 0 (matches zeroVal); present entry fails fetch (FALSE).
			return haproxySlotLit{lit: -v}
		}
		if !b.chargePrep(len(refs)) {
			return haproxySlotLit{}
		}
		presentLits := make([]int, 0, len(refs)+1)
		presentLits = append(presentLits, v)
		for _, ref := range refs {
			w := b.evalBindEventWon(r.slotBinds, ref.slot, ref.idx)
			if b.overflow {
				return haproxySlotLit{}
			}
			if w.isConst {
				if w.constVal {
					return haproxySlotLit{constVal: false, isConst: true}
				}
				continue
			}
			presentLits = append(presentLits, w.lit)
		}
		pl, pcv, pic := b.internDisj(presentLits)
		if b.overflow {
			return haproxySlotLit{}
		}
		if pic {
			return haproxySlotLit{constVal: !pcv, isConst: true}
		}
		return haproxySlotLit{lit: -pl}
	}
}

func (b *haproxyCNFBuilder) evalSlotRatePredicate(raw haproxyRateFetch, ivs []haproxyRateInterval, r haproxyRuleInput) (lit int, constVal, isConst bool) {
	if len(ivs) == 0 {
		return 0, false, true
	}
	unstored := r.ctx != nil && r.ctx.isUnstoredTableFetch(raw)
	zeroVal := haproxyIntervalsContainZero(ivs)
	if unstored && !zeroVal {
		return 0, false, true
	}
	n := r.slotBinds.len(raw.slot)
	if n == 0 {
		// Unbound slot fails its sample fetch: positive ACL match is ALWAYS FALSE
		// (even for `eq 0`, `le 5`, or `ge 0`).
		return 0, false, true
	}
	if !b.chargePrep(n) {
		return 0, false, false
	}

	evalEventVal := func(ev haproxySlotBindEvent) haproxySlotLit {
		if raw.tableName == "" && !ev.rates[raw.rateType] {
			// Counter not stored in bound table -> stktable_data_ptr returns NULL -> fetch fails (FALSE).
			return haproxySlotLit{constVal: false, isConst: true}
		}
		cf := resolveHAProxySlotFetch(raw, ev, r.ctx)
		if unstored {
			if ev.globalTable == cf.tableName {
				return haproxySlotLit{constVal: false, isConst: true}
			}
			return b.evalUnstoredTablePredicate(cf.tableName, cf.trackKey, zeroVal, r)
		}
		if (b.isTargetFetch == nil || !b.isTargetFetch(cf)) && r.isZeroCanon(cf, raw) {
			return haproxySlotLit{constVal: zeroVal, isConst: true}
		}
		vl, vcv, vic := b.evalFetchIntervals(cf, ivs)
		return haproxySlotLit{lit: vl, constVal: vcv, isConst: vic}
	}

	// Fast path: if every bind event on `raw.slot` produces the exact same rate value V,
	// then `OR_i (won_i AND V) == (OR_i won_i) AND V == (OR_i fired_i) AND V`, keeping
	// CNF size strictly O(N) with zero prefix/winner variables.
	firstVal := evalEventVal(r.slotBinds.at(raw.slot, 0))
	if b.overflow {
		return 0, false, false
	}
	allSameVal := true
	if n > 1 {
		for i := 1; i < n; i++ {
			v := evalEventVal(r.slotBinds.at(raw.slot, i))
			if b.overflow {
				return 0, false, false
			}
			if v != firstVal {
				allSameVal = false
				break
			}
		}
	}
	if allSameVal {
		if firstVal.isConst && !firstVal.constVal {
			return 0, false, true
		}
		var firedLits []int
		anyAlwaysFired := false
		for i := 0; i < n; i++ {
			f := b.evalBindEventFired(r.slotBinds.at(raw.slot, i))
			if b.overflow {
				return 0, false, false
			}
			if f.isConst {
				if f.constVal {
					anyAlwaysFired = true
					break
				}
				continue
			}
			firedLits = append(firedLits, f.lit)
		}
		var anyBound haproxySlotLit
		if anyAlwaysFired {
			anyBound = haproxySlotLit{constVal: true, isConst: true}
		} else {
			l, cv, ic := b.internDisj(firedLits)
			if b.overflow {
				return 0, false, false
			}
			anyBound = haproxySlotLit{lit: l, constVal: cv, isConst: ic}
		}
		res := b.evalSlotLitAnd(anyBound, firstVal)
		return res.lit, res.constVal, res.isConst
	}

	var disjLits []int
	for i := 0; i < n; i++ {
		ev := r.slotBinds.at(raw.slot, i)
		w := b.evalBindEventWon(r.slotBinds, raw.slot, i)
		if b.overflow {
			return 0, false, false
		}
		if w.isConst && !w.constVal {
			continue
		}
		val := evalEventVal(ev)
		if b.overflow {
			return 0, false, false
		}
		if w.isConst {
			return val.lit, val.constVal, val.isConst
		}
		if val.isConst {
			if val.constVal {
				disjLits = append(disjLits, w.lit)
			}
			continue
		}
		cl, ccv, cic := b.internAnd2(w.lit, val.lit)
		if b.overflow {
			return 0, false, false
		}
		if cic {
			if ccv {
				return 0, true, true
			}
			continue
		}
		disjLits = append(disjLits, cl)
	}
	return b.internDisj(disjLits)
}

func (b *haproxyCNFBuilder) evalTerm(term haproxyCondTerm, r haproxyRuleInput) (lit int, constVal, isConst bool) {
	if !b.chargePrep(1) {
		return 0, false, false
	}
	ctx := r.ctx
	if term.isAnon {
		if len(term.anonTokens) == 1 {
			switch strings.ToLower(term.anonTokens[0]) {
			case "always_true":
				return 0, !term.negated, true
			case "always_false":
				return 0, term.negated, true
			}
		}
		if preds, ok := parseHAProxyRatePredicates(term.anonTokens); ok && len(preds) > 0 {
			raw := preds[0].fetch
			ivs := haproxyIntervalsForPreds(preds)
			var l int
			var cv, ic bool
			switch {
			case raw.usesSlot:
				l, cv, ic = b.evalSlotRatePredicate(raw, ivs, r)
			case ctx != nil && ctx.isUnstoredTableFetch(raw):
				cf := ctx.canonicalizeFetch(raw)
				if raw.isSrc && (r.epochs.src > 0 || r.epochs.global > 0) {
					cf.trackKey = resolveHAProxySrcTrackKey(r.epochs)
				}
				res := b.evalUnstoredTablePredicate(cf.tableName, cf.trackKey, haproxyIntervalsContainZero(ivs), r)
				l, cv, ic = res.lit, res.constVal, res.isConst
			default:
				cf := ctx.canonicalizeFetch(raw)
				if raw.isSrc && (r.epochs.src > 0 || r.epochs.global > 0) {
					cf.trackKey = resolveHAProxySrcTrackKey(r.epochs)
				}
				if (b.isTargetFetch == nil || !b.isTargetFetch(cf)) && r.isZeroCanon(cf, raw) {
					cv, ic = haproxyIntervalsContainZero(ivs), true
				} else {
					l, cv, ic = b.evalFetchIntervals(cf, ivs)
				}
			}
			if b.overflow {
				return 0, false, false
			}
			if ic {
				return 0, cv != term.negated, true
			}
			if term.negated {
				l = -l
			}
			return l, false, false
		}
		l, cv, ic := b.evalNonRateTokens(term.anonTokens, term.anonKey, r.epochs)
		if b.overflow {
			return 0, false, false
		}
		if ic {
			return 0, cv != term.negated, true
		}
		if term.negated {
			l = -l
		}
		return l, false, false
	}

	switch strings.ToUpper(term.aclName) {
	case "TRUE":
		return 0, !term.negated, true
	case "FALSE":
		return 0, term.negated, true
	}

	acl, ok := lookupHAProxyNamedACL(term.aclName, ctx.sectionACLs, ctx.defaultsACLs)
	if !ok || (len(acl.ratePreds) == 0 && len(acl.nonRateKeys) == 0 && !acl.alwaysTrue && !acl.alwaysFalse) {
		if !ok {
			if bToks, okB := haproxyBuiltinACLTokens(term.aclName); okB {
				l, cv, ic := b.evalNonRateTokens(bToks, "", r.epochs)
				if b.overflow {
					return 0, false, false
				}
				if ic {
					return 0, cv != term.negated, true
				}
				if term.negated {
					l = -l
				}
				return l, false, false
			}
		}
		dom := haproxyBuiltinACLDomains(term.aclName)
		ff := haproxyFetchField{dom: dom}
		if r.epochs.fieldCondExhausted(ff) {
			b.overflow = true
			return 0, false, false
		}
		v := b.internAtom(haproxyEpochAtomKey(ctx.aclScope+"acl:"+strings.TrimSpace(term.aclName), ff, r.epochs))
		if term.negated {
			return -v, false, false
		}
		return v, false, false
	}
	if acl.alwaysTrue {
		return 0, !term.negated, true
	}
	if acl.alwaysFalse && !acl.hasNonRate && len(acl.ratePreds) == 0 {
		return 0, term.negated, true
	}

	slotPreds := make(map[haproxyRateFetch][]haproxyRatePredicate)
	nonSlotPreds := make(map[haproxyRateFetch][]haproxyRatePredicate)
	for _, p := range acl.ratePreds {
		if p.fetch.usesSlot {
			rk := haproxyRateFetch{
				usesSlot:  true,
				slot:      p.fetch.slot,
				tableName: p.fetch.tableName,
				rateType:  p.fetch.rateType,
			}
			slotPreds[rk] = append(slotPreds[rk], p)
		} else {
			cf := ctx.canonicalizeFetch(p.fetch)
			if p.fetch.isSrc && (r.epochs.src > 0 || r.epochs.global > 0) {
				cf.trackKey = resolveHAProxySrcTrackKey(r.epochs)
			}
			nonSlotPreds[cf] = append(nonSlotPreds[cf], p)
		}
	}
	var disjLits []int
	for _, rk := range sortHAProxyRateFetchKeys(slotPreds) {
		ivs := haproxyIntervalsForPreds(slotPreds[rk])
		if len(ivs) == 0 {
			continue
		}
		l, cv, ic := b.evalSlotRatePredicate(rk, ivs, r)
		if b.overflow {
			return 0, false, false
		}
		if ic {
			if cv {
				return 0, !term.negated, true
			}
			continue
		}
		disjLits = append(disjLits, l)
	}
	for _, cf := range sortHAProxyRateFetchKeys(nonSlotPreds) {
		fPreds := nonSlotPreds[cf]
		ivs := haproxyIntervalsForPreds(fPreds)
		if len(ivs) == 0 {
			continue
		}
		var l int
		var cv, ic bool
		switch {
		case ctx != nil && ctx.isUnstoredTableFetch(fPreds[0].fetch):
			res := b.evalUnstoredTablePredicate(cf.tableName, cf.trackKey, haproxyIntervalsContainZero(ivs), r)
			l, cv, ic = res.lit, res.constVal, res.isConst
		case (b.isTargetFetch == nil || !b.isTargetFetch(cf)) && r.isZeroCanon(cf, fPreds[0].fetch):
			cv, ic = haproxyIntervalsContainZero(ivs), true
		default:
			l, cv, ic = b.evalFetchIntervals(cf, ivs)
		}
		if b.overflow {
			return 0, false, false
		}
		if ic {
			if cv {
				return 0, !term.negated, true
			}
			continue
		}
		disjLits = append(disjLits, l)
	}
	if acl.hasNonRate {
		if !acl.nonRateCapped && len(acl.nonRateKeys) > 0 {
			for _, nk := range acl.nonRateKeys {
				l, cv, ic := b.evalNonRateTokens(nk.tokens, nk.key, r.epochs)
				if b.overflow {
					return 0, false, false
				}
				if ic {
					if cv {
						return 0, !term.negated, true
					}
					continue
				}
				disjLits = append(disjLits, l)
			}
		} else {
			ff := haproxyFetchField{dom: acl.nonRateDomains}
			if r.epochs.fieldCondExhausted(ff) {
				b.overflow = true
				return 0, false, false
			}
			disjLits = append(disjLits, b.internAtom(haproxyEpochAtomKey(ctx.aclScope+"acl:"+strings.TrimSpace(term.aclName), ff, r.epochs)))
		}
	}
	l, cv, ic := b.internDisj(disjLits)
	if ic {
		return 0, cv != term.negated, true
	}
	if term.negated {
		l = -l
	}
	return l, false, false
}

func (b *haproxyCNFBuilder) evalRule(r haproxyRuleInput) haproxyEvalRule {
	if !b.chargePrep(1) {
		return haproxyEvalRule{kind: haproxyRuleConstFalse}
	}
	if r.epochs.mutExhausted {
		b.overflow = true
		return haproxyEvalRule{kind: haproxyRuleConstFalse}
	}
	polarity, branches, hasCond := haproxyRuleCondition(r)
	if !hasCond {
		return haproxyEvalRule{kind: haproxyRuleConstTrue}
	}
	if len(branches) == 0 || r.ctx == nil {
		return haproxyEvalRule{kind: haproxyRuleConstFalse}
	}

	var liveBranches [][]int
	for _, br := range branches {
		if len(br) == 0 {
			continue
		}
		var brLits []int
		brDead := false
		for _, term := range br {
			l, cv, ic := b.evalTerm(term, r)
			if b.overflow {
				return haproxyEvalRule{kind: haproxyRuleConstFalse}
			}
			if ic {
				if !cv {
					brDead = true
					break
				}
				continue
			}
			dup := false
			for _, prev := range brLits {
				if prev == l {
					dup = true
					break
				}
				if prev == -l {
					brDead = true
					break
				}
			}
			if brDead {
				break
			}
			if !dup {
				brLits = append(brLits, l)
			}
		}
		if brDead {
			continue
		}
		if len(brLits) == 0 {
			if polarity == "if" {
				return haproxyEvalRule{kind: haproxyRuleConstTrue}
			}
			return haproxyEvalRule{kind: haproxyRuleConstFalse}
		}
		liveBranches = append(liveBranches, brLits)
	}
	if len(liveBranches) == 0 {
		if polarity == "if" {
			return haproxyEvalRule{kind: haproxyRuleConstFalse}
		}
		return haproxyEvalRule{kind: haproxyRuleConstTrue}
	}
	if polarity == "if" {
		return haproxyEvalRule{kind: haproxyRuleDNF, branches: liveBranches}
	}
	return haproxyEvalRule{kind: haproxyRuleNotDNF, branches: liveBranches}
}

func (b *haproxyCNFBuilder) assertRuleTrue(guard int, er haproxyEvalRule) {
	if b.unsat || b.overflow {
		return
	}
	switch er.kind {
	case haproxyRuleConstTrue:
		return
	case haproxyRuleConstFalse:
		if guard == 0 {
			b.unsat = true
		} else {
			b.addClause([]int{-guard})
		}
	case haproxyRuleNotDNF:
		// guard => NOT(B_1 || ... || B_p)  <=>  for every B_j: (NOT guard || OR_{l in B_j} -l)
		for _, br := range er.branches {
			cl := make([]int, 0, len(br)+1)
			if guard > 0 {
				cl = append(cl, -guard)
			}
			for _, l := range br {
				cl = append(cl, -l)
			}
			b.addClause(cl)
		}
	case haproxyRuleDNF:
		// guard => (B_1 || ... || B_p) via linear Tseitin encoding for multi-literal branches.
		if len(er.branches) == 1 {
			for _, l := range er.branches[0] {
				if guard > 0 {
					b.addClause([]int{-guard, l})
				} else {
					b.addClause([]int{l})
				}
			}
			return
		}
		top := make([]int, 0, len(er.branches)+1)
		if guard > 0 {
			top = append(top, -guard)
		}
		for _, br := range er.branches {
			if len(br) == 1 {
				top = append(top, br[0])
				continue
			}
			z := b.newVar()
			if b.overflow {
				return
			}
			top = append(top, z)
			for _, l := range br {
				b.addClause([]int{-z, l})
			}
		}
		b.addClause(top)
	}
}

func (b *haproxyCNFBuilder) assertRuleFalse(guard int, er haproxyEvalRule) {
	b.assertRuleTrue(guard, er.negated())
}

// encodePhaseChain asserts that a request survives a sequential phase chain of
// non-terminal `allow`/`accept` rules (which skip the rest of the phase) and
// terminal `return`/`redirect`/non-rate-`deny` rules (which terminate the request).
func (b *haproxyCNFBuilder) encodePhaseChain(rules []haproxyRuleInput) {
	if b.unsat || b.overflow {
		return
	}
	hasTerminal := false
	for _, r := range rules {
		if r.isTerminal {
			hasTerminal = true
			break
		}
	}
	if !hasTerminal {
		return
	}

	// uCur: 0 = unconditionally alive so far, >0 = survival variable, <0 = dead prefix.
	uCur := 0
	var allowWins []int
	for _, r := range rules {
		if uCur < 0 || b.unsat || b.overflow {
			break
		}
		er := b.evalRule(r)
		if b.overflow {
			return
		}
		if r.isTerminal {
			switch er.kind {
			case haproxyRuleConstFalse:
				continue
			case haproxyRuleConstTrue:
				uCur = -1
			default:
				uNext := b.newVar()
				if b.overflow {
					return
				}
				if uCur > 0 {
					b.addClause([]int{-uNext, uCur})
				}
				b.assertRuleFalse(uNext, er)
				uCur = uNext
			}
			continue
		}

		switch er.kind {
		case haproxyRuleConstFalse:
			continue
		case haproxyRuleConstTrue:
			if uCur == 0 {
				return
			}
			allowWins = append(allowWins, uCur)
			uCur = -1
		default:
			w := b.newVar()
			if b.overflow {
				return
			}
			if uCur > 0 {
				b.addClause([]int{-w, uCur})
			}
			b.assertRuleTrue(w, er)
			allowWins = append(allowWins, w)
		}
	}

	if uCur == 0 {
		return
	}
	winClause := make([]int, 0, len(allowWins)+1)
	winClause = append(winClause, allowWins...)
	if uCur > 0 {
		winClause = append(winClause, uCur)
	}
	if len(winClause) == 0 {
		b.unsat = true
		return
	}
	b.addClause(winClause)
}

// encodeRoutingToBackend asserts that HAProxy's ordered `use_backend` rules
// and `default_backend` fallback route the request to `targetBackend`.
func (b *haproxyCNFBuilder) encodeRoutingToBackend(
	targetBackend string,
	useRules []haproxyUseBackendRule,
	defaultBackend string,
	feCtx *haproxyEvalContext,
	feFetchState func(haproxyRateFetch) haproxyFetchConstState,
	feZeroCanonFetch func(haproxyRateFetch) bool,
	feEndEpochs haproxyMutationEpochs,
	feEndSlotBinds haproxySlotBindSnap,
) {
	if b.unsat || b.overflow {
		return
	}
	const noDefaultBackendSentinel = "\x00no_default_backend"
	maxKnownLen := len(targetBackend)
	if feCtx != nil && feCtx.maxBackendNameLen > maxKnownLen {
		maxKnownLen = feCtx.maxBackendNameLen
	}
	isKnownBE := func(name string) bool {
		return name != "" && feCtx != nil && feCtx.knownBackend != nil && feCtx.knownBackend(name)
	}
	effectiveFormattedTarget := func(resolvedName string) string {
		if resolvedName != "" && (resolvedName == targetBackend || isKnownBE(resolvedName)) {
			return resolvedName
		}
		// In HAProxy 3.2, a formatted use_backend resolving to an unavailable backend
		// stops processing subsequent use_backend rules and falls back directly to default_backend.
		if defaultBackend != "" {
			return defaultBackend
		}
		return noDefaultBackendSentinel
	}
	ruleParts := func(r haproxyUseBackendRule) []haproxyBackendExprPart {
		if r.parts != nil {
			return r.parts
		}
		return parseHAProxyBackendExprParts(strings.TrimSpace(r.backendName))
	}
	rCur := 0
	var routeWins []int
	ruleCanMatchTarget := func(r haproxyUseBackendRule) bool {
		if !r.isDynamic {
			if r.fromFormat {
				return effectiveFormattedTarget(r.backendName) == targetBackend
			}
			return r.backendName == targetBackend
		}
		parts, allRes, resVal := resolveHAProxyBackendPartsAtEpochs(ruleParts(r), feEndEpochs, maxKnownLen)
		if allRes {
			return effectiveFormattedTarget(resVal) == targetBackend
		}
		return haproxyBackendPartsCanMatch(parts, targetBackend)
	}
	for i, u := range useRules {
		if rCur < 0 || b.unsat || b.overflow {
			break
		}
		staticName := u.backendName
		isStaticRule := !u.isDynamic
		if !u.isDynamic && u.fromFormat {
			staticName = effectiveFormattedTarget(u.backendName)
		}
		if u.isDynamic {
			parts, allRes, resVal := resolveHAProxyBackendPartsAtEpochs(ruleParts(u), feEndEpochs, maxKnownLen)
			if allRes {
				staticName = effectiveFormattedTarget(resVal)
				isStaticRule = true
			} else {
				if !haproxyBackendPartsCanMatch(parts, targetBackend) {
					continue
				}
				// When the dynamic expression has exactly one simple fetch part with
				// literal prefix/suffix, constrain that fetch to equal the required
				// substring at feEndEpochs (handling conditional writes, denials, etc.).
				eqLit := 0
				exprCount := 0
				exprIdx := -1
				for pi, p := range parts {
					if p.isExpr {
						exprCount++
						exprIdx = pi
					}
				}
				if exprCount == 1 {
					prefix := ""
					if exprIdx > 0 && !parts[0].isExpr {
						prefix = parts[0].text
					}
					suffix := ""
					if exprIdx+1 < len(parts) && !parts[len(parts)-1].isExpr {
						suffix = parts[len(parts)-1].text
					}
					if len(prefix)+len(suffix) > len(targetBackend) {
						continue
					}
					wantVal := targetBackend[len(prefix) : len(targetBackend)-len(suffix)]
					if wantVal != "" {
						exprText := strings.TrimSpace(parts[exprIdx].text)
						ff := haproxyParseFetchField(exprText)
						if !ff.hasConv {
							isSimpleFetch := ((ff.fetchName == "hdr" || ff.fetchName == "req.hdr" || ff.fetchName == "fhdr" || ff.fetchName == "req.fhdr") && ff.hdrName != "" && !ff.hdrHasOcc) ||
								(ff.fetchName == "var" && ff.varName != "") ||
								ff.fetchName == "path" ||
								ff.fetchName == "method"
							if isSimpleFetch {
								var eqToks []string
								if ff.fetchName == "var" || strings.HasPrefix(wantVal, "-") {
									eqToks = []string{exprText, "-m", "str", "--", wantVal}
								} else {
									eqToks = []string{exprText, wantVal}
								}
								lit, constVal, isConst := b.evalNonRateTokens(eqToks, "", feEndEpochs)
								if b.overflow {
									return
								}
								if isConst {
									if !constVal {
										continue
									}
								} else {
									eqLit = lit
								}
							}
						}
					}
				}
				er := b.evalRule(haproxyRuleInput{
					rest:           u.rest,
					ctx:            feCtx,
					fetchState:     feFetchState,
					zeroCanonFetch: feZeroCanonFetch,
					epochs:         feEndEpochs,
					slotBinds:      feEndSlotBinds,
				})
				if b.overflow {
					return
				}
				switch er.kind {
				case haproxyRuleConstFalse:
					continue
				case haproxyRuleConstTrue:
					if eqLit == 0 {
						if rCur == 0 {
							return
						}
						routeWins = append(routeWins, rCur)
					} else {
						w := b.newVar()
						if b.overflow {
							return
						}
						if rCur > 0 {
							b.addClause([]int{-w, rCur})
						}
						b.addClause([]int{-w, eqLit})
						routeWins = append(routeWins, w)
					}
				default:
					w := b.newVar()
					if b.overflow {
						return
					}
					if rCur > 0 {
						b.addClause([]int{-w, rCur})
					}
					if eqLit > 0 {
						b.addClause([]int{-w, eqLit})
					}
					b.assertRuleTrue(w, er)
					routeWins = append(routeWins, w)
				}
				continue
			}
		}
		if !isStaticRule {
			continue
		}
		er := b.evalRule(haproxyRuleInput{
			rest:           u.rest,
			ctx:            feCtx,
			fetchState:     feFetchState,
			zeroCanonFetch: feZeroCanonFetch,
			epochs:         feEndEpochs,
			slotBinds:      feEndSlotBinds,
		})
		if b.overflow {
			return
		}
		if staticName == targetBackend {
			switch er.kind {
			case haproxyRuleConstFalse:
				continue
			case haproxyRuleConstTrue:
				if rCur == 0 {
					return
				}
				routeWins = append(routeWins, rCur)
				rCur = -1
			default:
				w := b.newVar()
				if b.overflow {
					return
				}
				if rCur > 0 {
					b.addClause([]int{-w, rCur})
				}
				b.assertRuleTrue(w, er)
				routeWins = append(routeWins, w)

				hasLaterTarget := defaultBackend == targetBackend
				if !hasLaterTarget {
					for k := i + 1; k < len(useRules); k++ {
						if ruleCanMatchTarget(useRules[k]) {
							hasLaterTarget = true
							break
						}
					}
				}
				if !hasLaterTarget {
					rCur = -1
					break
				}
				rNext := b.newVar()
				if b.overflow {
					return
				}
				if rCur > 0 {
					b.addClause([]int{-rNext, rCur})
				}
				b.assertRuleFalse(rNext, er)
				rCur = rNext
			}
			continue
		}

		// `use_backend` routes to a different backend when it matches.
		switch er.kind {
		case haproxyRuleConstFalse:
			continue
		case haproxyRuleConstTrue:
			rCur = -1
		default:
			rNext := b.newVar()
			if b.overflow {
				return
			}
			if rCur > 0 {
				b.addClause([]int{-rNext, rCur})
			}
			b.assertRuleFalse(rNext, er)
			rCur = rNext
		}
	}

	if defaultBackend == targetBackend {
		if rCur == 0 {
			return
		}
		if rCur > 0 {
			routeWins = append(routeWins, rCur)
		}
	}
	if len(routeWins) == 0 {
		b.unsat = true
		return
	}
	b.addClause(routeWins)
}

func (b *haproxyCNFBuilder) solve() haproxySATResult {
	if b.unsat {
		return haproxySATFalse
	}
	if b.overflow {
		return haproxySATUnknown
	}
	var theoryFields []*haproxyExactStrTheoryField
	for _, k := range b.exactStrFieldKeys {
		fld := b.exactStrFields[k]
		if len(fld.atoms) >= 2 {
			theoryFields = append(theoryFields, fld)
		}
	}
	return solveHAProxyCNF(b.numVars, b.clauses, theoryFields, b.sectionPrepWork)
}

type haproxyNegFoldCache struct {
	csAtomIdx     []int
	seenBlocked   map[string]int
	blockedByFold map[string]int
	ciAtomIdx     []int
	negCISet      map[string]int
}

func (c *haproxyNegFoldCache) resetCS() {
	c.csAtomIdx = nil
	c.seenBlocked = nil
	c.blockedByFold = nil
}

func (c *haproxyNegFoldCache) resetCI() {
	c.ciAtomIdx = nil
	c.negCISet = nil
}

func syncHAProxyNegAtomSet(
	cachedIdx *[]int,
	newIdx []int,
	atoms []*haproxyExactStrTheoryAtom,
	totalPats int,
	seenMap *map[string]int,
	foldMap *map[string]int,
	charge func() bool,
) bool {
	if *seenMap != nil && sameHAProxyAtomIdx(*cachedIdx, newIdx) {
		return true
	}
	if *seenMap == nil {
		*cachedIdx = (*cachedIdx)[:0]
		*seenMap = make(map[string]int, totalPats)
		if foldMap != nil {
			*foldMap = make(map[string]int)
		}
	}
	applyStr := func(s string, delta int) bool {
		if !charge() {
			return false
		}
		if delta > 0 {
			prev := (*seenMap)[s]
			(*seenMap)[s] = prev + 1
			if prev == 0 && foldMap != nil {
				(*foldMap)[haproxyFoldStrKey(s)]++
			}
			return true
		}
		next := (*seenMap)[s] - 1
		if next <= 0 {
			delete(*seenMap, s)
			if foldMap != nil {
				fk := haproxyFoldStrKey(s)
				if (*foldMap)[fk] <= 1 {
					delete(*foldMap, fk)
				} else {
					(*foldMap)[fk]--
				}
			}
		} else {
			(*seenMap)[s] = next
		}
		return true
	}
	applyAtom := func(a *haproxyExactStrTheoryAtom, delta int) bool {
		if !a.ensureInited(charge) {
			return false
		}
		if a.isSingle {
			return applyStr(a.single, delta)
		}
		for _, s := range a.ordered {
			if !applyStr(s, delta) {
				return false
			}
		}
		return true
	}
	oldIdx := *cachedIdx
	i, j := 0, 0
	for i < len(oldIdx) || j < len(newIdx) {
		switch {
		case i < len(oldIdx) && (j == len(newIdx) || oldIdx[i] < newIdx[j]):
			if !applyAtom(atoms[oldIdx[i]], -1) {
				return false
			}
			i++
		case j < len(newIdx) && (i == len(oldIdx) || newIdx[j] < oldIdx[i]):
			if !applyAtom(atoms[newIdx[j]], 1) {
				return false
			}
			j++
		default:
			i++
			j++
		}
	}
	*cachedIdx = append((*cachedIdx)[:0], newIdx...)
	return true
}

func sameHAProxyAtomIdx(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if a[k] != b[k] {
			return false
		}
	}
	return true
}

func solveHAProxyCNF(numVars int, clauses [][]int, theoryFields []*haproxyExactStrTheoryField, sectionPrepWork *int) haproxySATResult {
	if len(clauses) == 0 {
		return haproxySATTrue
	}
	if sectionPrepWork != nil && *sectionPrepWork > haproxyMaxSectionSATPrepWork {
		return haproxySATUnknown
	}
	var varToField []int
	var varToAtom []*haproxyExactStrTheoryAtom
	var fldPosCount []int
	var fldNegCount []int
	var fldDirty []bool
	var dirtyFields []int
	var fldHasCS []bool
	var fldHasCI []bool
	var fldHasSmallMulti []bool
	var fldDupCSState []uint8
	var fldDupCIState []uint8
	var negFoldCaches []haproxyNegFoldCache
	if len(theoryFields) > 0 {
		varToField = make([]int, numVars+1)
		varToAtom = make([]*haproxyExactStrTheoryAtom, numVars+1)
		fldPosCount = make([]int, len(theoryFields))
		fldNegCount = make([]int, len(theoryFields))
		fldDirty = make([]bool, len(theoryFields))
		fldHasCS = make([]bool, len(theoryFields))
		fldHasCI = make([]bool, len(theoryFields))
		fldHasSmallMulti = make([]bool, len(theoryFields))
		fldDupCSState = make([]uint8, len(theoryFields))
		fldDupCIState = make([]uint8, len(theoryFields))
		negFoldCaches = make([]haproxyNegFoldCache, len(theoryFields))
		for fIdx, fld := range theoryFields {
			for _, a := range fld.atoms {
				if a.lit > 0 && a.lit <= numVars {
					varToField[a.lit] = fIdx + 1
					varToAtom[a.lit] = a
				}
				if a.ci {
					fldHasCI[fIdx] = true
				} else {
					fldHasCS[fIdx] = true
				}
				if len(a.rawPatterns) >= 2 && len(a.rawPatterns) <= 64 {
					fldHasSmallMulti[fIdx] = true
				}
			}
		}
	}
	assign := make([]int8, numVars+1)
	trail := make([]int, 0, numVars)
	seen := make([]uint8, numVars+1)
	touched := make([]int, 0, numVars)
	steps := 0
	literalScans := 0
	scanOverflow := false

	chargeScan := func() bool {
		literalScans++
		if literalScans > haproxyMaxSATLiteralScans {
			scanOverflow = true
			return false
		}
		if sectionPrepWork != nil && literalScans&15 == 0 {
			*sectionPrepWork++
			if *sectionPrepWork > haproxyMaxSectionSATPrepWork {
				scanOverflow = true
				return false
			}
		}
		return true
	}

	markFieldDirty := func(fIdx int) {
		if !fldDirty[fIdx] {
			fldDirty[fIdx] = true
			dirtyFields = append(dirtyFields, fIdx)
		}
	}

	hasDupSingle := func(fIdx int, ci bool, state []uint8) bool {
		if state[fIdx] != 0 {
			return state[fIdx] == 2
		}
		var seenKeys map[string]struct{}
		for _, a := range theoryFields[fIdx].atoms {
			if a.ci != ci || len(a.rawPatterns) != 1 {
				continue
			}
			k := a.rawPatterns[0]
			if ci {
				k = haproxyFoldStrKey(k)
			}
			if seenKeys == nil {
				seenKeys = make(map[string]struct{}, 8)
			}
			if _, dup := seenKeys[k]; dup {
				state[fIdx] = 2
				return true
			}
			seenKeys[k] = struct{}{}
		}
		state[fIdx] = 1
		return false
	}

	assignLit := func(lit int, triggerTheory bool) bool {
		v := lit
		want := int8(1)
		if lit < 0 {
			v = -lit
			want = -1
		}
		if v <= 0 || v > numVars {
			return false
		}
		if assign[v] == want {
			return true
		}
		if assign[v] == -want {
			return false
		}
		assign[v] = want
		trail = append(trail, v)
		if len(varToField) > 0 {
			if fTag := varToField[v]; fTag > 0 {
				fIdx := fTag - 1
				if want == 1 {
					fldPosCount[fIdx]++
					if triggerTheory {
						markFieldDirty(fIdx)
					}
				} else {
					fldNegCount[fIdx]++
					if triggerTheory {
						if fldPosCount[fIdx] > 0 {
							markFieldDirty(fIdx)
						} else if a := varToAtom[v]; a != nil {
							canSubsume := len(a.rawPatterns) > 1 ||
								(a.ci && (fldHasCS[fIdx] || fldHasSmallMulti[fIdx] || hasDupSingle(fIdx, true, fldDupCIState))) ||
								(!a.ci && (fldHasCI[fIdx] || fldHasSmallMulti[fIdx] || hasDupSingle(fIdx, false, fldDupCSState)))
							if canSubsume {
								markFieldDirty(fIdx)
							}
						}
					}
				}
			}
		}
		return true
	}
	setLit := func(lit int) bool { return assignLit(lit, true) }
	setLitFromTheory := func(lit int) bool { return assignLit(lit, false) }

	undoTo := func(mark int) {
		for i := len(trail) - 1; i >= mark; i-- {
			v := trail[i]
			old := assign[v]
			assign[v] = 0
			if len(varToField) > 0 && old != 0 {
				if fTag := varToField[v]; fTag > 0 {
					if old == 1 {
						fldPosCount[fTag-1]--
					} else {
						fldNegCount[fTag-1]--
					}
				}
			}
		}
		trail = trail[:mark]
		for _, fIdx := range dirtyFields {
			fldDirty[fIdx] = false
		}
		dirtyFields = dirtyFields[:0]
	}

	checkAndPropagateField := func(fIdx int, propagate bool) (consistent bool, didProp bool) {
		fld := theoryFields[fIdx]
		var posCS, posCI, negCS, negCI []*haproxyExactStrTheoryAtom
		var negCSIdx, negCIIdx []int
		hasUnassigned := false
		for idx, a := range fld.atoms {
			av := assign[a.lit]
			if av == 0 {
				hasUnassigned = true
				continue
			}
			if av == 1 {
				if !a.ensureInited(chargeScan) {
					return false, false
				}
				if !a.ci {
					posCS = append(posCS, a)
				} else {
					posCI = append(posCI, a)
				}
				continue
			}
			if !a.ci {
				negCS = append(negCS, a)
				negCSIdx = append(negCSIdx, idx)
			} else {
				negCI = append(negCI, a)
				negCIIdx = append(negCIIdx, idx)
			}
		}
		if len(posCS) == 0 && len(posCI) == 0 {
			if !propagate || !hasUnassigned || (len(negCS) == 0 && len(negCI) == 0) {
				return true, false
			}
		}

		c := &negFoldCaches[fIdx]
		totalNegCS := 0
		for _, n := range negCS {
			totalNegCS += n.rawSize()
		}
		totalNegCI := 0
		for _, n := range negCI {
			totalNegCI += n.rawSize()
		}
		ensureCS := func(needFold bool) bool {
			var foldPtr *map[string]int
			if fldHasCI[fIdx] || needFold {
				foldPtr = &c.blockedByFold
			}
			if c.seenBlocked != nil && foldPtr != nil && *foldPtr == nil {
				c.resetCS()
			}
			if !syncHAProxyNegAtomSet(&c.csAtomIdx, negCSIdx, fld.atoms, totalNegCS, &c.seenBlocked, foldPtr, chargeScan) {
				c.resetCS()
				return false
			}
			return true
		}
		ensureCI := func() bool {
			if !syncHAProxyNegAtomSet(&c.ciAtomIdx, negCIIdx, fld.atoms, totalNegCI, &c.negCISet, nil, chargeScan) {
				c.resetCI()
				return false
			}
			return true
		}
		preferDirectNeg := false
		negAllowsCI := func(fk string) bool {
			if len(negCI) == 0 {
				return true
			}
			if c.negCISet != nil && sameHAProxyAtomIdx(c.ciAtomIdx, negCIIdx) {
				if !chargeScan() {
					return false
				}
				return c.negCISet[fk] == 0
			}
			if len(negCI) <= 8 || preferDirectNeg {
				for _, n := range negCI {
					if !preferDirectNeg && !n.inited && len(n.rawPatterns) > 16 {
						if !n.ensureInited(chargeScan) {
							return false
						}
					}
					found, ok := n.containsRaw(fk, chargeScan)
					if !ok || found {
						return false
					}
				}
				return true
			}
			if !ensureCI() || !chargeScan() {
				return false
			}
			return c.negCISet[fk] == 0
		}
		negAllowsCSExact := func(s string) bool {
			if len(negCS) == 0 {
				return true
			}
			if c.seenBlocked != nil && sameHAProxyAtomIdx(c.csAtomIdx, negCSIdx) {
				if !chargeScan() {
					return false
				}
				return c.seenBlocked[s] == 0
			}
			if len(negCS) <= 8 || preferDirectNeg {
				for _, n := range negCS {
					if !preferDirectNeg && !n.inited && len(n.rawPatterns) > 16 {
						if !n.ensureInited(chargeScan) {
							return false
						}
					}
					found, ok := n.containsRaw(s, chargeScan)
					if !ok || found {
						return false
					}
				}
				return true
			}
			if !ensureCS(false) || !chargeScan() {
				return false
			}
			return c.seenBlocked[s] == 0
		}
		witnessOKCS := func(s string, skipPos *haproxyExactStrTheoryAtom) bool {
			if !chargeScan() {
				return false
			}
			for _, p := range posCS {
				if p == skipPos {
					continue
				}
				if !chargeScan() || !p.contains(s) {
					return false
				}
			}
			if len(posCI) > 0 || len(negCI) > 0 {
				fk := haproxyFoldStrKey(s)
				for _, p := range posCI {
					if !chargeScan() || !p.contains(fk) {
						return false
					}
				}
				if !negAllowsCI(fk) {
					return false
				}
			}
			return negAllowsCSExact(s)
		}
		witnessOKCI := func(fk string, skipPos *haproxyExactStrTheoryAtom) bool {
			if !chargeScan() {
				return false
			}
			for _, p := range posCI {
				if p == skipPos {
					continue
				}
				if !chargeScan() || !p.contains(fk) {
					return false
				}
			}
			if !negAllowsCI(fk) {
				return false
			}
			if len(negCS) > 0 {
				need := haproxyFoldClassSize(fk)
				if need == 1 && !strings.ContainsRune(fk, unicode.ReplacementChar) && (len(negCS) <= 8 || preferDirectNeg) {
					return negAllowsCSExact(fk)
				}
				if totalNegCS >= need {
					if !ensureCS(true) || !chargeScan() {
						return false
					}
					if c.blockedByFold[fk] >= need {
						return false
					}
				}
			}
			return true
		}

		// Soft budget for optional forward propagation so wide disjunctions never
		// exhaust literalScans needed to verify an immediately feasible witness.
		const maxPropScansPerCall = haproxyMaxSATLiteralScans / 8
		propCap := literalScans + maxPropScansPerCall
		if half := haproxyMaxSATLiteralScans / 2; propCap > half {
			propCap = half
		}
		propBudgetOK := func() bool { return literalScans < propCap }

		propagateUnassigned := func(testAtom func(u *haproxyExactStrTheoryAtom) (canMatch, ok bool)) (bool, bool) {
			for _, u := range fld.atoms {
				if !propBudgetOK() {
					break
				}
				if assign[u.lit] != 0 || (!u.inited && len(u.rawPatterns) > 64) {
					continue
				}
				canMatch, ok := testAtom(u)
				if !ok {
					return false, false
				}
				if !canMatch && setLitFromTheory(-u.lit) {
					didProp = true
				}
			}
			return true, didProp
		}

		inSurvKeys := func(k string, keys []string, set *map[string]struct{}) (bool, bool) {
			if len(keys) <= 8 {
				for _, cand := range keys {
					if !chargeScan() {
						return false, false
					}
					if cand == k {
						return true, true
					}
				}
				return false, true
			}
			if *set == nil {
				m := make(map[string]struct{}, len(keys))
				for _, cand := range keys {
					m[cand] = struct{}{}
				}
				*set = m
			}
			if !chargeScan() {
				return false, false
			}
			_, ok := (*set)[k]
			return ok, true
		}

		matchAtomKeys := func(u *haproxyExactStrTheoryAtom, keys []string, set *map[string]struct{}) (bool, bool) {
			if u.inited && !u.isSingle && len(keys) < len(u.ordered) {
				for _, k := range keys {
					if !propBudgetOK() {
						return true, true
					}
					if !chargeScan() {
						return false, false
					}
					if u.contains(k) {
						return true, true
					}
				}
				return false, true
			}
			return u.anyPattern(func(k string) (bool, bool) {
				if !propBudgetOK() {
					return true, true
				}
				return inSurvKeys(k, keys, set)
			})
		}

		// Case 1: At least one positive case-sensitive predicate is active.
		if len(posCS) > 0 {
			smallest := posCS[0]
			for _, p := range posCS[1:] {
				if p.size() < smallest.size() {
					smallest = p
				}
			}
			if !propagate || !hasUnassigned || smallest.size() > 64 {
				preferDirectNeg = !propagate && smallest.size() <= 4
				consistent, ok := smallest.anyPattern(func(s string) (bool, bool) {
					return witnessOKCS(s, smallest), !scanOverflow
				})
				if !ok || !consistent {
					return false, false
				}
				if !propagate || !hasUnassigned {
					return true, false
				}
				var posCSFoldSet map[string]struct{}
				posCSFoldState := 0 // 0=unbuilt, 1=ready, 2=aborted
				ensurePosCSFoldSet := func() bool {
					switch posCSFoldState {
					case 1:
						return true
					case 2:
						return false
					}
					posCSFoldSet = make(map[string]struct{}, smallest.size())
					for _, s := range smallest.ordered {
						if !propBudgetOK() {
							posCSFoldState = 2
							return false
						}
						if witnessOKCS(s, smallest) {
							posCSFoldSet[haproxyFoldStrKey(s)] = struct{}{}
						} else if scanOverflow {
							return false
						}
					}
					posCSFoldState = 1
					return true
				}
				return propagateUnassigned(func(u *haproxyExactStrTheoryAtom) (bool, bool) {
					if !u.ci {
						return u.anyPattern(func(s string) (bool, bool) {
							if !propBudgetOK() {
								return true, true
							}
							return witnessOKCS(s, nil), !scanOverflow
						})
					}
					return u.anyPattern(func(fk string) (bool, bool) {
						if !propBudgetOK() {
							return true, true
						}
						if need := haproxyFoldClassSize(fk); need == 1 && !strings.ContainsRune(fk, unicode.ReplacementChar) {
							return witnessOKCS(fk, nil), !scanOverflow
						}
						if !ensurePosCSFoldSet() {
							return true, !scanOverflow
						}
						if !chargeScan() {
							return false, false
						}
						_, hit := posCSFoldSet[fk]
						return hit, true
					})
				})
			}
			survCS := make([]string, 0, smallest.size())
			_, ok := smallest.anyPattern(func(s string) (bool, bool) {
				if witnessOKCS(s, smallest) {
					survCS = append(survCS, s)
				} else if scanOverflow {
					return false, false
				}
				return false, true
			})
			if !ok || len(survCS) == 0 {
				return false, false
			}
			var survCSSet map[string]struct{}
			var survCSFold []string
			var survCSFoldSet map[string]struct{}
			return propagateUnassigned(func(u *haproxyExactStrTheoryAtom) (bool, bool) {
				if !u.ci {
					return matchAtomKeys(u, survCS, &survCSSet)
				}
				if survCSFold == nil {
					survCSFold = make([]string, 0, len(survCS))
					var dedup map[string]struct{}
					if len(survCS) > 8 {
						dedup = make(map[string]struct{}, len(survCS))
					}
					for _, s := range survCS {
						fk := haproxyFoldStrKey(s)
						if dedup != nil {
							if _, dup := dedup[fk]; dup {
								continue
							}
							dedup[fk] = struct{}{}
						}
						survCSFold = append(survCSFold, fk)
					}
					survCSFoldSet = dedup
				}
				return matchAtomKeys(u, survCSFold, &survCSFoldSet)
			})
		}

		// Case 2: Only positive case-insensitive predicates are active.
		if len(posCI) > 0 {
			smallest := posCI[0]
			for _, p := range posCI[1:] {
				if p.size() < smallest.size() {
					smallest = p
				}
			}
			if !propagate || !hasUnassigned || smallest.size() > 64 {
				preferDirectNeg = !propagate && smallest.size() <= 4
				consistent, ok := smallest.anyPattern(func(fk string) (bool, bool) {
					return witnessOKCI(fk, smallest), !scanOverflow
				})
				if !ok || !consistent {
					return false, false
				}
				if !propagate || !hasUnassigned {
					return true, false
				}
				return propagateUnassigned(func(u *haproxyExactStrTheoryAtom) (bool, bool) {
					return u.anyPattern(func(pat string) (bool, bool) {
						if !propBudgetOK() {
							return true, true
						}
						if u.ci {
							return witnessOKCI(pat, nil), !scanOverflow
						}
						return witnessOKCS(pat, nil), !scanOverflow
					})
				})
			}
			survCI := make([]string, 0, smallest.size())
			_, ok := smallest.anyPattern(func(fk string) (bool, bool) {
				if witnessOKCI(fk, smallest) {
					survCI = append(survCI, fk)
				} else if scanOverflow {
					return false, false
				}
				return false, true
			})
			if !ok || len(survCI) == 0 {
				return false, false
			}
			var survCISet map[string]struct{}
			return propagateUnassigned(func(u *haproxyExactStrTheoryAtom) (bool, bool) {
				if u.ci {
					return matchAtomKeys(u, survCI, &survCISet)
				}
				return u.anyPattern(func(s string) (bool, bool) {
					if !propBudgetOK() {
						return true, true
					}
					inSurv, scanOK := inSurvKeys(haproxyFoldStrKey(s), survCI, &survCISet)
					if !scanOK || !inSurv {
						return false, scanOK
					}
					return witnessOKCS(s, nil), !scanOverflow
				})
			})
		}

		// Case 3: No positive predicates yet, propagate unassigned atoms already subsumed by negatives.
		return propagateUnassigned(func(u *haproxyExactStrTheoryAtom) (bool, bool) {
			return u.anyPattern(func(pat string) (bool, bool) {
				if !propBudgetOK() {
					return true, true
				}
				if !u.ci {
					return witnessOKCS(pat, nil), !scanOverflow
				}
				return witnessOKCI(pat, nil), !scanOverflow
			})
		})
	}

	drainDirtyFields := func(propagate bool) (haproxySATResult, bool) {
		didProp := false
		for len(dirtyFields) > 0 {
			fIdx := dirtyFields[len(dirtyFields)-1]
			dirtyFields = dirtyFields[:len(dirtyFields)-1]
			fldDirty[fIdx] = false
			if !propagate && fldPosCount[fIdx] == 0 {
				continue
			}
			if propagate && fldPosCount[fIdx] == 0 && fldNegCount[fIdx] == 0 {
				continue
			}
			ok, p := checkAndPropagateField(fIdx, propagate)
			if !ok {
				if scanOverflow {
					return haproxySATUnknown, false
				}
				return haproxySATFalse, false
			}
			if p {
				didProp = true
			}
		}
		return haproxySATTrue, didProp
	}

	var dpll func() haproxySATResult
	dpll = func() haproxySATResult {
		savedMark := len(trail)
		for {
			propagated := true
			reverseScan := false
			for propagated {
				propagated = false
				allSat := true
				for step := 0; step < len(clauses); step++ {
					clIdx := step
					if reverseScan {
						clIdx = len(clauses) - 1 - step
					}
					cl := clauses[clIdx]
					sat := false
					unassignedCount := 0
					lastUnassigned := 0
					for _, lit := range cl {
						if !chargeScan() {
							undoTo(savedMark)
							return haproxySATUnknown
						}
						v := lit
						if v < 0 {
							v = -v
						}
						a := assign[v]
						if a == 0 {
							unassignedCount++
							lastUnassigned = lit
						} else if (lit > 0 && a == 1) || (lit < 0 && a == -1) {
							sat = true
							break
						}
					}
					if sat {
						continue
					}
					allSat = false
					if unassignedCount == 0 {
						undoTo(savedMark)
						return haproxySATFalse
					}
					if unassignedCount == 1 {
						if !setLit(lastUnassigned) {
							undoTo(savedMark)
							return haproxySATFalse
						}
						propagated = true
					}
				}
				reverseScan = !reverseScan
				if allSat {
					if tres, _ := drainDirtyFields(false); tres != haproxySATTrue {
						undoTo(savedMark)
						return tres
					}
					undoTo(savedMark)
					return haproxySATTrue
				}
			}

			tres, theoryProp := drainDirtyFields(true)
			if tres != haproxySATTrue {
				undoTo(savedMark)
				return tres
			}
			if theoryProp {
				continue
			}

			bestLen := math.MaxInt
			branchLit := 0
			for _, cl := range clauses {
				sat := false
				unassignedCount := 0
				firstUnassigned := 0
				for _, lit := range cl {
					if !chargeScan() {
						for _, tv := range touched {
							seen[tv] = 0
						}
						touched = touched[:0]
						undoTo(savedMark)
						return haproxySATUnknown
					}
					v := lit
					if v < 0 {
						v = -v
					}
					a := assign[v]
					if a == 0 {
						unassignedCount++
						if firstUnassigned == 0 {
							firstUnassigned = lit
						}
					} else if (lit > 0 && a == 1) || (lit < 0 && a == -1) {
						sat = true
						break
					}
				}
				if sat {
					continue
				}
				if unassignedCount == 0 {
					for _, v := range touched {
						seen[v] = 0
					}
					touched = touched[:0]
					undoTo(savedMark)
					return haproxySATFalse
				}
				if unassignedCount < bestLen {
					bestLen = unassignedCount
					branchLit = firstUnassigned
				}
				for _, lit := range cl {
					if !chargeScan() {
						for _, tv := range touched {
							seen[tv] = 0
						}
						touched = touched[:0]
						undoTo(savedMark)
						return haproxySATUnknown
					}
					v := lit
					bit := uint8(1)
					if lit < 0 {
						v = -lit
						bit = 2
					}
					if assign[v] != 0 {
						continue
					}
					if seen[v] == 0 {
						touched = append(touched, v)
					}
					seen[v] |= bit
				}
			}

			assignedPure := false
			for _, v := range touched {
				pol := seen[v]
				seen[v] = 0
				if len(varToField) > 0 && varToField[v] > 0 {
					continue
				}
				switch pol {
				case 1:
					if setLit(v) {
						assignedPure = true
					}
				case 2:
					if setLit(-v) {
						assignedPure = true
					}
				}
			}
			touched = touched[:0]
			if assignedPure {
				continue
			}
			if branchLit == 0 {
				if tres, _ := drainDirtyFields(false); tres != haproxySATTrue {
					undoTo(savedMark)
					return tres
				}
				undoTo(savedMark)
				return haproxySATTrue
			}

			steps++
			if steps > haproxyMaxSATSteps {
				undoTo(savedMark)
				return haproxySATUnknown
			}

			branchMark := len(trail)
			if setLit(branchLit) {
				if res := dpll(); res != haproxySATFalse {
					undoTo(savedMark)
					return res
				}
			}
			undoTo(branchMark)

			if setLit(-branchLit) {
				res := dpll()
				undoTo(savedMark)
				return res
			}
			undoTo(savedMark)
			return haproxySATFalse
		}
	}

	return dpll()
}

func makeHAProxyExactGPCTargetFetchCheck(targetTable, targetKey, gpcRate string) func(haproxyRateFetch) bool {
	targetCF := haproxyRateFetch{
		usesSlot:  false,
		isSrc:     targetKey == "src",
		trackKey:  targetKey,
		tableName: targetTable,
		rateType:  gpcRate,
	}
	return func(cf haproxyRateFetch) bool {
		if cf == targetCF {
			return true
		}
		// Table-wide fetch `table_gpc*_rate(tbl)` (empty trackKey) grows alongside any
		// incremented key in `tbl`.
		return !cf.usesSlot && cf.rateType == gpcRate && cf.tableName == targetTable && cf.trackKey == ""
	}
}

func makeHAProxySingleShortCircuitInput(
	r haproxyPhase4Rule,
	ctx *haproxyEvalContext,
	baseFetchState func(haproxyRateFetch) haproxyFetchConstState,
	baseZeroCanonFetch func(haproxyRateFetch) bool,
) haproxyRuleInput {
	return haproxyRuleInput{
		ruleID:         r.id,
		isTerminal:     r.isTerminal,
		rest:           r.rest,
		hasNoCond:      r.hasNoCond,
		polarity:       r.polarity,
		parsedBranches: r.parsedBranches,
		ctx:            ctx,
		fetchState:     baseFetchState,
		zeroCanonFetch: baseZeroCanonFetch,
		epochs:         r.epochs,
		slotBinds:      r.slotBinds,
	}
}

func makeHAProxyShortCircuitRuleInputs(
	rules []haproxyPhase4Rule,
	ctx *haproxyEvalContext,
	baseFetchState func(haproxyRateFetch) haproxyFetchConstState,
	baseZeroCanonFetch func(haproxyRateFetch) bool,
) []haproxyRuleInput {
	if len(rules) == 0 {
		return nil
	}
	out := make([]haproxyRuleInput, len(rules))
	for i, r := range rules {
		out[i] = makeHAProxySingleShortCircuitInput(r, ctx, baseFetchState, baseZeroCanonFetch)
	}
	return out
}

func haproxyEvalSinglePhaseRule(
	blockers []haproxyRuleInput,
	target *haproxyRuleInput,
	mode haproxyEvalMode,
	isTargetFetch func(haproxyRateFetch) bool,
	isTailInf func(haproxyRateFetch) bool,
	fixedVal int,
	bindReqs []haproxySlotBindAssert,
	sectionPrepWork *int,
) haproxySATResult {
	res, _ := haproxyEvalSinglePhaseRuleWithMeta(blockers, target, mode, isTargetFetch, isTailInf, fixedVal, bindReqs, sectionPrepWork)
	return res
}

func (b *haproxyCNFBuilder) assertTargetExtra(target *haproxyRuleInput) {
	if target == nil || b.unsat || b.overflow {
		return
	}
	if target.requireTrackKey != "" {
		avail := b.evalTrackKeyAvail(target.requireTrackKey, target.epochs)
		if b.overflow {
			return
		}
		if avail.isConst {
			if !avail.constVal {
				b.unsat = true
				return
			}
		} else {
			b.addClause([]int{avail.lit})
		}
	}
	if target.keyPosCW != nil {
		posLit := b.evalCondWriteEffective(target.keyPosCW)
		if b.overflow {
			return
		}
		if posLit.isConst {
			if !posLit.constVal {
				b.unsat = true
				return
			}
		} else {
			b.addClause([]int{posLit.lit})
		}
	}
	for _, ncw := range target.keyNegCWs {
		negLit := b.evalSlotLitNot(b.evalCondWriteEffective(ncw))
		if b.overflow {
			return
		}
		if negLit.isConst {
			if !negLit.constVal {
				b.unsat = true
				return
			}
		} else {
			b.addClause([]int{negLit.lit})
		}
	}
}

func haproxyEvalSinglePhaseRuleWithMeta(
	blockers []haproxyRuleInput,
	target *haproxyRuleInput,
	mode haproxyEvalMode,
	isTargetFetch func(haproxyRateFetch) bool,
	isTailInf func(haproxyRateFetch) bool,
	fixedVal int,
	bindReqs []haproxySlotBindAssert,
	sectionPrepWork *int,
) (haproxySATResult, bool) {
	if sectionPrepWork != nil && *sectionPrepWork > haproxyMaxSectionSATPrepWork {
		return haproxySATUnknown, false
	}
	b := newHAProxyCNFBuilder(mode, isTargetFetch, isTailInf, fixedVal, sectionPrepWork)
	b.initIntervalsForRules(blockers, target, bindReqs)
	if b.overflow {
		return haproxySATUnknown, false
	}
	hadRates := len(b.fetchEnc) > 0
	for _, scRule := range blockers {
		er := b.evalRule(scRule)
		b.assertRuleFalse(0, er)
		if b.unsat {
			return haproxySATFalse, hadRates
		}
		if b.overflow {
			return haproxySATUnknown, hadRates
		}
		// Every prefix of `blockers` has now been asserted FALSE at top level, so any
		// same-phase bind event whose `priorShortCircs` ends at `scRule.ruleID` is
		// guaranteed to have survived those short-circuits under every model.
		if scRule.ruleID != 0 {
			if b.scSurviveMemo == nil {
				b.scSurviveMemo = make(map[int]haproxySlotLit, len(blockers))
			}
			b.scSurviveMemo[scRule.ruleID] = haproxySlotLit{constVal: true, isConst: true}
		}
	}
	if target != nil {
		er := b.evalRule(*target)
		b.assertRuleTrue(0, er)
		b.assertTargetExtra(target)
		if b.unsat {
			return haproxySATFalse, hadRates
		}
		if b.overflow {
			return haproxySATUnknown, hadRates
		}
	}
	if len(bindReqs) > 0 {
		b.assertAnySlotBound(bindReqs)
		if b.unsat {
			return haproxySATFalse, hadRates
		}
		if b.overflow {
			return haproxySATUnknown, hadRates
		}
	}
	return b.solve(), hadRates
}

func haproxyEvalBackendPath(
	feEarlyChains [][]haproxyRuleInput,
	fePhase4Inputs []haproxyRuleInput,
	targetBackend string,
	useRules []haproxyUseBackendRule,
	defaultBackend string,
	feEndCtx *haproxyEvalContext,
	feEndFetchState func(haproxyRateFetch) haproxyFetchConstState,
	feEndZeroCanonFetch func(haproxyRateFetch) bool,
	feEndEpochs haproxyMutationEpochs,
	feEndSlotBinds haproxySlotBindSnap,
	beEarlyChains [][]haproxyRuleInput,
	beBlockers []haproxyRuleInput,
	beTarget *haproxyRuleInput,
	mode haproxyEvalMode,
	isTargetFetch func(haproxyRateFetch) bool,
	isTailInf func(haproxyRateFetch) bool,
	fixedVal int,
	bindReq *haproxySlotBindAssert,
	sectionPrepWork *int,
) haproxySATResult {
	if sectionPrepWork != nil && *sectionPrepWork > haproxyMaxSectionSATPrepWork {
		return haproxySATUnknown
	}
	allRules := make([]haproxyRuleInput, 0, len(fePhase4Inputs)+len(useRules)+len(beBlockers)+1)
	for _, ch := range feEarlyChains {
		allRules = append(allRules, ch...)
	}
	allRules = append(allRules, fePhase4Inputs...)
	for _, u := range useRules {
		allRules = append(allRules, haproxyRuleInput{
			rest:           u.rest,
			ctx:            feEndCtx,
			fetchState:     feEndFetchState,
			zeroCanonFetch: feEndZeroCanonFetch,
			epochs:         feEndEpochs,
			slotBinds:      feEndSlotBinds,
		})
	}
	for _, ch := range beEarlyChains {
		allRules = append(allRules, ch...)
	}
	allRules = append(allRules, beBlockers...)
	if beTarget != nil {
		allRules = append(allRules, *beTarget)
	}

	var bindAsserts []haproxySlotBindAssert
	if bindReq != nil {
		bindAsserts = []haproxySlotBindAssert{*bindReq}
	}
	b := newHAProxyCNFBuilder(mode, isTargetFetch, isTailInf, fixedVal, sectionPrepWork)
	b.initIntervalsForRules(allRules, nil, bindAsserts)
	if b.overflow {
		return haproxySATUnknown
	}
	for _, ch := range feEarlyChains {
		b.encodePhaseChain(ch)
		if b.unsat {
			return haproxySATFalse
		}
		if b.overflow {
			return haproxySATUnknown
		}
	}
	b.encodePhaseChain(fePhase4Inputs)
	if b.unsat {
		return haproxySATFalse
	}
	if b.overflow {
		return haproxySATUnknown
	}
	b.encodeRoutingToBackend(targetBackend, useRules, defaultBackend, feEndCtx, feEndFetchState, feEndZeroCanonFetch, feEndEpochs, feEndSlotBinds)
	if b.unsat {
		return haproxySATFalse
	}
	if b.overflow {
		return haproxySATUnknown
	}
	for _, ch := range beEarlyChains {
		b.encodePhaseChain(ch)
		if b.unsat {
			return haproxySATFalse
		}
		if b.overflow {
			return haproxySATUnknown
		}
	}
	for _, blkRule := range beBlockers {
		er := b.evalRule(blkRule)
		b.assertRuleFalse(0, er)
		if b.unsat {
			return haproxySATFalse
		}
		if b.overflow {
			return haproxySATUnknown
		}
		if blkRule.ruleID != 0 {
			if b.scSurviveMemo == nil {
				b.scSurviveMemo = make(map[int]haproxySlotLit, len(beBlockers))
			}
			b.scSurviveMemo[blkRule.ruleID] = haproxySlotLit{constVal: true, isConst: true}
		}
	}
	if beTarget != nil {
		er := b.evalRule(*beTarget)
		b.assertRuleTrue(0, er)
		b.assertTargetExtra(beTarget)
		if b.unsat {
			return haproxySATFalse
		}
		if b.overflow {
			return haproxySATUnknown
		}
	}
	if len(bindAsserts) > 0 {
		b.assertAnySlotBound(bindAsserts)
		if b.unsat {
			return haproxySATFalse
		}
		if b.overflow {
			return haproxySATUnknown
		}
	}
	return b.solve()
}

// haproxyGPCIncHasUnboundedTail verifies that a `sc-inc-gpc*` rule can keep
// incrementing its target `(targetTable, targetKey)` `gpc*_rate` counter across
// `[0, +inf)` while the slot is actually bound to `(targetTable, targetKey)`,
// without a finite ceiling or unreachable barrier from either its own condition
// or earlier short-circuit rules in the same phase.
func haproxyGPCIncHasUnboundedTail(
	rest []haproxyTok,
	targetTable, targetKey, gpcRate string,
	bindReq *haproxySlotBindAssert,
	phaseShortCircuits []haproxyPhase4Rule,
	ctx *haproxyEvalContext,
	uncondTrackedKeys map[haproxyTableKey]bool,
	baseFetchState func(haproxyRateFetch) haproxyFetchConstState,
	baseZeroCanonFetch func(haproxyRateFetch) bool,
	epochs haproxyMutationEpochs,
	slotBinds haproxySlotBindSnap,
	sectionPrepWork *int,
) bool {
	isTargetFetch := makeHAProxyExactGPCTargetFetchCheck(targetTable, targetKey, gpcRate)
	targetKeys := map[haproxyTableKey]bool{{tableName: targetTable, trackKey: targetKey}: true}
	isTailInf := makeHAProxyTailInfCheck(targetKeys, uncondTrackedKeys)

	blockers := makeHAProxyShortCircuitRuleInputs(phaseShortCircuits, ctx, baseFetchState, baseZeroCanonFetch)
	targetInput := haproxyRuleInput{
		rest:           rest,
		ctx:            ctx,
		fetchState:     baseFetchState,
		zeroCanonFetch: baseZeroCanonFetch,
		epochs:         epochs,
		slotBinds:      slotBinds,
	}
	var bindAsserts []haproxySlotBindAssert
	if bindReq != nil {
		bindAsserts = []haproxySlotBindAssert{*bindReq}
	}
	if haproxyEvalSinglePhaseRule(blockers, &targetInput, haproxyEvalTail, isTargetFetch, isTailInf, 0, bindAsserts, sectionPrepWork) != haproxySATTrue {
		return false
	}

	allRules := make([]haproxyRuleInput, 0, len(blockers)+1)
	allRules = append(allRules, blockers...)
	allRules = append(allRules, targetInput)
	mergedPts, okPts := haproxyCollectMergedTargetBreakpoints(allRules, bindAsserts, isTargetFetch, sectionPrepWork)
	if !okPts {
		return false
	}
	for j := 0; j < len(mergedPts)-1; j++ {
		stepTailInf := isTailInf
		if mergedPts[j] == 0 {
			stepTailInf = nil
		}
		if haproxyEvalSinglePhaseRule(blockers, &targetInput, haproxyEvalFixedTarget, isTargetFetch, stepTailInf, mergedPts[j], bindAsserts, sectionPrepWork) != haproxySATTrue {
			return false
		}
	}
	return true
}

// haproxyBackendGPCIncHasUnboundedTail verifies in a single coupled SAT model
// that traffic can traverse frontend phases, route via `use_backend`/`default_backend`
// to `targetBackend`, survive backend short-circuits, bind `gpcSlot` to
// `(targetTable, targetKey)`, and keep incrementing `gpcRate` across `[0, +inf)`
// without a finite ceiling or gap.
func haproxyBackendGPCIncHasUnboundedTail(
	feEarlyChainsRaw [][]haproxyPhase4Rule,
	fePhase4Rules []haproxyPhase4Rule,
	targetTable, targetKey, gpcRate string,
	bindReq *haproxySlotBindAssert,
	targetBackend string,
	useRules []haproxyUseBackendRule,
	defaultBackend string,
	feCtx *haproxyEvalContext,
	feBaseFetchState func(haproxyRateFetch) haproxyFetchConstState,
	feBaseZeroCanonFetch func(haproxyRateFetch) bool,
	feEndEpochs haproxyMutationEpochs,
	feEndSlotBinds haproxySlotBindSnap,
	uncondTrackedKeys map[haproxyTableKey]bool,
	bePhase3Chain []haproxyPhase4Rule,
	bePhaseShortCircuits []haproxyPhase4Rule,
	beTargetRest []haproxyTok,
	beCtx *haproxyEvalContext,
	beBaseFetchState func(haproxyRateFetch) haproxyFetchConstState,
	beBaseZeroCanonFetch func(haproxyRateFetch) bool,
	beEpochs haproxyMutationEpochs,
	beSlotBinds haproxySlotBindSnap,
	sectionPrepWork *int,
) bool {
	isTargetFetch := makeHAProxyExactGPCTargetFetchCheck(targetTable, targetKey, gpcRate)
	targetKeys := map[haproxyTableKey]bool{{tableName: targetTable, trackKey: targetKey}: true}
	isTailInf := makeHAProxyTailInfCheck(targetKeys, uncondTrackedKeys)

	feEarlyChains := make([][]haproxyRuleInput, 0, len(feEarlyChainsRaw))
	for _, rawChain := range feEarlyChainsRaw {
		feEarlyChains = append(feEarlyChains, makeHAProxyShortCircuitRuleInputs(rawChain, feCtx, feBaseFetchState, feBaseZeroCanonFetch))
	}
	fePhase4Inputs := makeHAProxyShortCircuitRuleInputs(fePhase4Rules, feCtx, feBaseFetchState, feBaseZeroCanonFetch)
	var beEarlyChains [][]haproxyRuleInput
	if len(bePhase3Chain) > 0 {
		beEarlyChains = append(beEarlyChains, makeHAProxyShortCircuitRuleInputs(bePhase3Chain, beCtx, beBaseFetchState, beBaseZeroCanonFetch))
	}
	beBlockers := makeHAProxyShortCircuitRuleInputs(bePhaseShortCircuits, beCtx, beBaseFetchState, beBaseZeroCanonFetch)
	beTarget := haproxyRuleInput{
		rest:           beTargetRest,
		ctx:            beCtx,
		fetchState:     beBaseFetchState,
		zeroCanonFetch: beBaseZeroCanonFetch,
		epochs:         beEpochs,
		slotBinds:      beSlotBinds,
	}

	if haproxyEvalBackendPath(
		feEarlyChains, fePhase4Inputs, targetBackend, useRules, defaultBackend,
		feCtx, feBaseFetchState, feBaseZeroCanonFetch, feEndEpochs, feEndSlotBinds,
		beEarlyChains, beBlockers, &beTarget,
		haproxyEvalTail, isTargetFetch, isTailInf, 0, bindReq, sectionPrepWork,
	) != haproxySATTrue {
		return false
	}

	allRules := make([]haproxyRuleInput, 0, len(fePhase4Inputs)+len(useRules)+len(beBlockers)+1)
	for _, ch := range feEarlyChains {
		allRules = append(allRules, ch...)
	}
	allRules = append(allRules, fePhase4Inputs...)
	for _, u := range useRules {
		allRules = append(allRules, haproxyRuleInput{
			rest:           u.rest,
			ctx:            feCtx,
			fetchState:     feBaseFetchState,
			zeroCanonFetch: feBaseZeroCanonFetch,
			epochs:         feEndEpochs,
			slotBinds:      feEndSlotBinds,
		})
	}
	for _, ch := range beEarlyChains {
		allRules = append(allRules, ch...)
	}
	allRules = append(allRules, beBlockers...)
	allRules = append(allRules, beTarget)

	var bindAsserts []haproxySlotBindAssert
	if bindReq != nil {
		bindAsserts = []haproxySlotBindAssert{*bindReq}
	}
	mergedPts, okPts := haproxyCollectMergedTargetBreakpoints(allRules, bindAsserts, isTargetFetch, sectionPrepWork)
	if !okPts {
		return false
	}
	for j := 0; j < len(mergedPts)-1; j++ {
		stepTailInf := isTailInf
		if mergedPts[j] == 0 {
			stepTailInf = nil
		}
		if haproxyEvalBackendPath(
			feEarlyChains, fePhase4Inputs, targetBackend, useRules, defaultBackend,
			feCtx, feBaseFetchState, feBaseZeroCanonFetch, feEndEpochs, feEndSlotBinds,
			beEarlyChains, beBlockers, &beTarget,
			haproxyEvalFixedTarget, isTargetFetch, stepTailInf, mergedPts[j], bindReq, sectionPrepWork,
		) != haproxySATTrue {
			return false
		}
	}
	return true
}

func parseHAProxyTrackSCArgs(rest []haproxyTok) (rawTrackKey, tableName string, hasCond bool, polarity string, condTokens []string, ok bool) {
	if len(rest) == 0 {
		return "", "", false, "", nil, false
	}
	firstRaw := strings.TrimSpace(rest[0].text)
	firstLower := strings.ToLower(firstRaw)
	if firstLower == "" || firstLower == "if" || firstLower == "unless" || firstLower == "table" {
		return "", "", false, "", nil, false
	}
	rawTrackKey = firstRaw
	for i := 1; i < len(rest); i++ {
		lower := strings.ToLower(strings.TrimSpace(rest[i].text))
		if lower == "if" || lower == "unless" {
			return rawTrackKey, tableName, true, lower, haproxyTokTexts(rest[i+1:]), true
		}
		if lower == "table" {
			if i+1 >= len(rest) {
				return "", "", false, "", nil, false
			}
			tableName = strings.TrimSpace(rest[i+1].text)
			i++
		}
	}
	return rawTrackKey, tableName, false, "", nil, true
}

func haproxyPredsEnforceRate(
	preds []haproxyRatePredicate,
	effectiveInverted bool,
	trackedSlots map[int]map[string]bool,
	trackedTables map[string]map[string]bool,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	if len(preds) == 0 {
		return false
	}
	byFetch := make(map[haproxyRateFetch][]haproxyRatePredicate)
	byFetchGuaranteedAvail := make(map[haproxyRateFetch]bool)
	for _, p := range preds {
		if p.isAlwaysTrue() && (!p.fetch.usesSlot || canon.slotUncondBound[p.fetch.slot]) {
			return false
		}
		st := haproxyFetchDynamic
		if fetchState != nil {
			st = fetchState(p.fetch)
		}
		switch st {
		case haproxyFetchUnavailable:
			continue
		case haproxyFetchZero:
			if haproxyIntervalsContainZero(haproxyIntervalsForPreds([]haproxyRatePredicate{p})) {
				return false
			}
			continue
		case haproxyFetchCondZero:
			continue
		case haproxyFetchDynamic:
		}
		cf := canon.canonicalize(p.fetch)
		byFetch[cf] = append(byFetch[cf], p)
		if !p.fetch.usesSlot || canon.slotUncondBound[p.fetch.slot] {
			byFetchGuaranteedAvail[cf] = true
		}
	}
	for cf, fPreds := range byFetch {
		if haproxyIntervalsCoverAll(haproxyIntervalsForPreds(fPreds)) && byFetchGuaranteedAvail[cf] {
			return false
		}
	}
	if !effectiveInverted {
		// Positive trigger: any OR-clause enforcing upper bound triggers denial at high rate.
		for _, pred := range preds {
			if fetchState != nil && fetchState(pred.fetch) != haproxyFetchDynamic {
				continue
			}
			if pred.fetch.matchesTracked(trackedSlots, trackedTables) && pred.enforcesUpperBound(false) {
				return true
			}
		}
		return false
	}
	// Negative trigger (`unless` / `if !`): every OR-clause must fail at high rate.
	for _, pred := range preds {
		if !pred.fetch.matchesTracked(trackedSlots, trackedTables) || !pred.enforcesUpperBound(true) {
			return false
		}
	}
	return true
}

func haproxyTermEnforcesRate(
	term haproxyCondTerm,
	ruleInverted bool,
	trackedSlots map[int]map[string]bool,
	trackedTables map[string]map[string]bool,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	effectiveInverted := ruleInverted != term.negated
	if term.isAnon {
		preds, ok := parseHAProxyRatePredicates(term.anonTokens)
		if !ok {
			return false
		}
		return haproxyPredsEnforceRate(preds, effectiveInverted, trackedSlots, trackedTables, canon, fetchState)
	}
	acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs)
	if !ok || len(acl.ratePreds) == 0 || acl.alwaysTrue {
		return false
	}
	if effectiveInverted && acl.hasNonRate {
		return false
	}
	return haproxyPredsEnforceRate(acl.ratePreds, effectiveInverted, trackedSlots, trackedTables, canon, fetchState)
}

func haproxyRuleEnforcesRateLimit(
	ruleRest []haproxyTok,
	trackedSlots map[int]map[string]bool,
	trackedTables map[string]map[string]bool,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	tableStoresRate func(rawTableName, rateType string) (bool, bool),
	tableHasAnyEntry func(globalTableName string) bool,
	phaseAllowedRates map[haproxyRateFetch][]haproxyRateInterval,
	phaseShortCircuits []haproxyPhase4Rule,
	blockerBaseFetchState func(haproxyRateFetch) haproxyFetchConstState,
	blockerBaseZeroCanonFetch func(haproxyRateFetch) bool,
	uncondTrackedKeys map[haproxyTableKey]bool,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
	zeroCanonFetch func(haproxyRateFetch) bool,
	epochs haproxyMutationEpochs,
	slotBinds haproxySlotBindSnap,
	sectionPrepWork *int,
) bool {
	if epochs.mutExhausted || (sectionPrepWork != nil && *sectionPrepWork > haproxyMaxSectionSATPrepWork) {
		return false
	}
	polarity, condTokens, hasCond := findHAProxyActionCondition(ruleRest)
	if !hasCond || len(condTokens) == 0 {
		return false
	}
	if haproxyConditionIsAlwaysFalse(polarity, condTokens, sectionACLs, defaultsACLs, canon, fetchState) {
		return false
	}
	branches := parseHAProxyCondBranches(condTokens)
	if len(branches) == 0 {
		return false
	}

	subtractAllowed := func(cf haproxyRateFetch, ivs []haproxyRateInterval) []haproxyRateInterval {
		if allowed, hasAllow := phaseAllowedRates[cf]; hasAllow && len(allowed) > 0 {
			return haproxyIntersectIntervals(ivs, haproxyComplementIntervals(allowed))
		}
		return ivs
	}

	unshadowedTail := func(cf haproxyRateFetch, ivs []haproxyRateInterval) bool {
		return haproxyIntervalsUnboundedAbove(subtractAllowed(cf, ivs))
	}

	evalCtx := &haproxyEvalContext{
		sectionACLs:      sectionACLs,
		defaultsACLs:     defaultsACLs,
		canon:            canon,
		aclScope:         "fe:",
		tableStoresRate:  tableStoresRate,
		tableHasAnyEntry: tableHasAnyEntry,
	}
	blockerInputs := makeHAProxyShortCircuitRuleInputs(phaseShortCircuits, evalCtx, blockerBaseFetchState, blockerBaseZeroCanonFetch)
	runTailSAT := func(
		enforcedTargetFetches map[haproxyRateFetch]bool,
		targetKeys map[haproxyTableKey]bool,
		bindReqs []haproxySlotBindAssert,
		targetPol string,
		targetBranches [][]haproxyCondTerm,
	) bool {
		if len(enforcedTargetFetches) == 0 {
			return false
		}
		isEnforcedFetch := func(cf haproxyRateFetch) bool {
			if enforcedTargetFetches[cf] {
				return true
			}
			if cf.trackKey == "" && !cf.usesSlot {
				for ef := range enforcedTargetFetches {
					if cf.rateType == ef.rateType && cf.tableName == ef.tableName {
						return true
					}
				}
			}
			return false
		}
		isTailInf := makeHAProxyTailInfCheck(targetKeys, uncondTrackedKeys)
		targetInput := haproxyRuleInput{
			polarity:       targetPol,
			parsedBranches: targetBranches,
			ctx:            evalCtx,
			fetchState:     fetchState,
			zeroCanonFetch: zeroCanonFetch,
			epochs:         epochs,
			slotBinds:      slotBinds,
		}
		return haproxyEvalSinglePhaseRule(blockerInputs, &targetInput, haproxyEvalTail, isEnforcedFetch, isTailInf, 0, bindReqs, sectionPrepWork) == haproxySATTrue
	}
	expandEnforcedSlot := func(ef haproxyRateFetch) []haproxyRateFetch {
		if evalCtx.isUnstoredTableFetch(ef) {
			return nil
		}
		var out []haproxyRateFetch
		seen := make(map[haproxyRateFetch]bool)
		n := slotBinds.len(ef.slot)
		for i := 0; i < n; i++ {
			ev := slotBinds.at(ef.slot, i)
			if ef.tableName == "" && !ev.rates[ef.rateType] {
				continue
			}
			cf := resolveHAProxySlotFetch(ef, ev, evalCtx)
			if zeroCanonFetch != nil && zeroCanonFetch(cf) {
				continue
			}
			if !seen[cf] {
				seen[cf] = true
				out = append(out, cf)
			}
		}
		return out
	}
	checkTailWithCNF := func(enforcedFetches map[haproxyRateFetch]bool, enforcedRawSlots map[int]haproxyRateFetch, targetPol string, targetBranches [][]haproxyCondTerm) bool {
		if len(enforcedFetches) == 0 {
			return false
		}
		// If a single slot fetch is being enforced (whether canonicalized or ambiguous),
		// test each candidate `(tableName, trackKey)` independently and require the slot to
		// actually be bound on the witnessing execution so an unbound-slot `unless`/`!`
		// unconditional deny cannot masquerade as rate limiting.
		if len(enforcedFetches) == 1 && len(enforcedRawSlots) == 1 {
			for _, rawSlotFetch := range enforcedRawSlots {
				cands := expandEnforcedSlot(rawSlotFetch)
				for _, cf := range cands {
					efMap := map[haproxyRateFetch]bool{cf: true}
					tkMap := map[haproxyTableKey]bool{{tableName: cf.tableName, trackKey: cf.trackKey}: true}
					bindReqs := []haproxySlotBindAssert{{
						binds:       slotBinds,
						slot:        rawSlotFetch.slot,
						targetTable: cf.tableName,
						targetKey:   cf.trackKey,
					}}
					if runTailSAT(efMap, tkMap, bindReqs, targetPol, targetBranches) {
						return true
					}
				}
				return false
			}
		}
		enforcedTargetFetches := make(map[haproxyRateFetch]bool, len(enforcedFetches))
		targetKeys := make(map[haproxyTableKey]bool, len(enforcedFetches))
		hasNonSlotEnforced := false
		var bindReqs []haproxySlotBindAssert
		for ef := range enforcedFetches {
			if ef.usesSlot {
				for _, cf := range expandEnforcedSlot(ef) {
					enforcedTargetFetches[cf] = true
					targetKeys[haproxyTableKey{tableName: cf.tableName, trackKey: cf.trackKey}] = true
					bindReqs = append(bindReqs, haproxySlotBindAssert{
						binds:       slotBinds,
						slot:        ef.slot,
						targetTable: cf.tableName,
						targetKey:   cf.trackKey,
					})
				}
			} else {
				cf := ef
				if cf.isSrc && (epochs.src > 0 || epochs.global > 0) {
					cf.trackKey = resolveHAProxySrcTrackKey(epochs)
				}
				enforcedTargetFetches[cf] = true
				targetKeys[haproxyTableKey{tableName: cf.tableName, trackKey: cf.trackKey}] = true
				if len(enforcedRawSlots) == 0 {
					hasNonSlotEnforced = true
				}
			}
		}
		if !hasNonSlotEnforced && len(bindReqs) == 0 && len(enforcedRawSlots) > 0 {
			for _, rawSlotFetch := range enforcedRawSlots {
				for _, cf := range expandEnforcedSlot(rawSlotFetch) {
					bindReqs = append(bindReqs, haproxySlotBindAssert{
						binds:       slotBinds,
						slot:        rawSlotFetch.slot,
						targetTable: cf.tableName,
						targetKey:   cf.trackKey,
					})
				}
			}
		}
		if hasNonSlotEnforced {
			bindReqs = nil
		}
		return runTailSAT(enforcedTargetFetches, targetKeys, bindReqs, targetPol, targetBranches)
	}

	if polarity == "if" {
		for _, br := range branches {
			dead, bounds := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState)
			if dead {
				continue
			}
			// Check branch-level reachability after subtracting earlier phase allow/accept intervals.
			// If any required AND-bound becomes empty or loses its required unbounded upper tail,
			// the entire AND-branch cannot enforce rate limiting at high rate.
			branchShadowed := false
			for cf, ivs := range bounds {
				rem := subtractAllowed(cf, ivs)
				if len(rem) == 0 || (haproxyIntervalsUnboundedAbove(ivs) && !haproxyIntervalsUnboundedAbove(rem)) {
					branchShadowed = true
					break
				}
			}
			if branchShadowed {
				continue
			}
			// Also ensure every positive pure-rate named ACL in the AND-branch still has at least
			// one reachable OR-clause after subtracting earlier phase allow/accept intervals.
			for _, term := range br {
				if term.isAnon || term.negated {
					continue
				}
				acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs)
				if !ok || acl.hasNonRate || acl.alwaysTrue || len(acl.ratePreds) == 0 {
					continue
				}
				anyReachable := false
				for _, p := range acl.ratePreds {
					st := haproxyFetchDynamic
					if fetchState != nil {
						st = fetchState(p.fetch)
					}
					if st == haproxyFetchUnavailable {
						continue
					}
					if st == haproxyFetchZero || st == haproxyFetchCondZero {
						if haproxyIntervalsContainZero(haproxyIntervalsForPreds([]haproxyRatePredicate{p})) {
							anyReachable = true
							break
						}
						continue
					}
					cf := canon.canonicalize(p.fetch)
					cur, hasB := bounds[cf]
					if !hasB {
						cur = []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
					}
					pIvs := haproxyIntervalsForPreds([]haproxyRatePredicate{p})
					if len(subtractAllowed(cf, haproxyIntersectIntervals(cur, pIvs))) > 0 {
						anyReachable = true
						break
					}
				}
				if !anyReachable {
					branchShadowed = true
					break
				}
			}
			if branchShadowed {
				continue
			}
			branchEnforced := make(map[haproxyRateFetch]bool)
			branchRawSlots := make(map[int]haproxyRateFetch)
			for _, term := range br {
				if !haproxyTermEnforcesRate(term, false, trackedSlots, trackedTables, sectionACLs, defaultsACLs, canon, fetchState) {
					continue
				}
				// Verify that the term's canonical rate fetch remains unbounded above after
				// branch-local intersections AND after subtracting any earlier `allow`/`accept`
				// rate ranges in the same phase.
				if term.isAnon {
					if preds, ok := parseHAProxyRatePredicates(term.anonTokens); ok && len(preds) > 0 {
						cf := canon.canonicalize(preds[0].fetch)
						ivs, hasB := bounds[cf]
						if !hasB {
							ivs = []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
						}
						if !unshadowedTail(cf, ivs) {
							continue
						}
						branchEnforced[cf] = true
						if preds[0].fetch.usesSlot {
							branchRawSlots[preds[0].fetch.slot] = preds[0].fetch
						}
					}
				} else if acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs); ok {
					if !term.negated {
						unboundedTracked := false
						for _, p := range acl.ratePreds {
							if fetchState != nil && fetchState(p.fetch) != haproxyFetchDynamic {
								continue
							}
							if !p.fetch.matchesTracked(trackedSlots, trackedTables) || !p.enforcesUpperBound(false) {
								continue
							}
							cf := canon.canonicalize(p.fetch)
							ivs, hasB := bounds[cf]
							if !hasB {
								ivs = []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
							}
							eff := haproxyIntersectIntervals(ivs, haproxyIntervalsForPreds([]haproxyRatePredicate{p}))
							if unshadowedTail(cf, eff) {
								unboundedTracked = true
								branchEnforced[cf] = true
								if p.fetch.usesSlot {
									branchRawSlots[p.fetch.slot] = p.fetch
								}
							}
						}
						if !unboundedTracked {
							continue
						}
					} else {
						// Negated named ACL `!acl` requires EVERY fetch in `acl.ratePreds` to
						// exceed its upper bound simultaneously; every canonical fetch must keep
						// an unshadowed upper tail.
						byFetch := make(map[haproxyRateFetch][]haproxyRatePredicate)
						for _, p := range acl.ratePreds {
							cf := canon.canonicalize(p.fetch)
							byFetch[cf] = append(byFetch[cf], p)
						}
						allUnbounded := len(byFetch) > 0
						for cf := range byFetch {
							ivs, hasB := bounds[cf]
							if !hasB {
								ivs = []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
							}
							if !unshadowedTail(cf, ivs) {
								allUnbounded = false
								break
							}
						}
						if !allUnbounded {
							continue
						}
						for cf, fPreds := range byFetch {
							branchEnforced[cf] = true
							for _, p := range fPreds {
								if p.fetch.usesSlot {
									branchRawSlots[p.fetch.slot] = p.fetch
								}
							}
						}
					}
				}
			}
			if len(branchEnforced) > 0 && checkTailWithCNF(branchEnforced, branchRawSlots, "if", [][]haproxyCondTerm{br}) {
				return true
			}
		}
		return false
	}

	// polarity == "unless": rule executes when ALL OR-branches evaluate false.
	// Every non-dead OR-branch must become false at high rate on an unshadowed fetch.
	enforcedBranches := 0
	unlessEnforced := make(map[haproxyRateFetch]bool)
	unlessRawSlots := make(map[int]haproxyRateFetch)
	for _, br := range branches {
		if dead, _ := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState); dead {
			continue
		}
		branchEnforces := false
		for _, term := range br {
			if !haproxyTermEnforcesRate(term, true, trackedSlots, trackedTables, sectionACLs, defaultsACLs, canon, fetchState) {
				continue
			}
			// Check that earlier `allow`/`accept` in this phase does not shadow the high-rate
			// complement on which this `unless` branch becomes false.
			if term.isAnon {
				if preds, ok := parseHAProxyRatePredicates(term.anonTokens); ok && len(preds) > 0 {
					cf := canon.canonicalize(preds[0].fetch)
					deniedIvs := haproxyIntervalsForPreds(preds)
					if !term.negated {
						deniedIvs = haproxyComplementIntervals(deniedIvs)
					}
					if !unshadowedTail(cf, deniedIvs) {
						continue
					}
					unlessEnforced[cf] = true
					if preds[0].fetch.usesSlot {
						unlessRawSlots[preds[0].fetch.slot] = preds[0].fetch
					}
				}
			} else if acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs); ok {
				if term.negated {
					// `unless !acl` fires when `acl` is true (OR of all lines).
					unshadowed := false
					for _, p := range acl.ratePreds {
						if fetchState != nil && fetchState(p.fetch) != haproxyFetchDynamic {
							continue
						}
						if !p.fetch.matchesTracked(trackedSlots, trackedTables) || !p.enforcesUpperBound(false) {
							continue
						}
						cf := canon.canonicalize(p.fetch)
						deniedIvs := haproxyIntervalsForPreds([]haproxyRatePredicate{p})
						if unshadowedTail(cf, deniedIvs) {
							unshadowed = true
							unlessEnforced[cf] = true
							if p.fetch.usesSlot {
								unlessRawSlots[p.fetch.slot] = p.fetch
							}
						}
					}
					if !unshadowed {
						continue
					}
				} else {
					// `unless acl` fires when `acl` is false (AND of negated lines across all fetches).
					byFetch := make(map[haproxyRateFetch][]haproxyRatePredicate)
					for _, p := range acl.ratePreds {
						cf := canon.canonicalize(p.fetch)
						byFetch[cf] = append(byFetch[cf], p)
					}
					allUnbounded := len(byFetch) > 0
					for cf, fPreds := range byFetch {
						deniedIvs := haproxyComplementIntervals(haproxyIntervalsForPreds(fPreds))
						if !unshadowedTail(cf, deniedIvs) {
							allUnbounded = false
							break
						}
					}
					if !allUnbounded {
						continue
					}
					for cf, fPreds := range byFetch {
						unlessEnforced[cf] = true
						for _, p := range fPreds {
							if p.fetch.usesSlot {
								unlessRawSlots[p.fetch.slot] = p.fetch
							}
						}
					}
				}
			}
			branchEnforces = true
		}
		if !branchEnforces {
			return false
		}
		enforcedBranches++
	}
	return enforcedBranches > 0 && checkTailWithCNF(unlessEnforced, unlessRawSlots, "unless", branches)
}

// --- Envoy Pillar 1: WAF & Rate-Limiting ---

type envoyPFCIndexedEntry struct {
	idx      int
	rawKey   string
	isStrKey bool
	val      *yaml.Node
}

type envoyPFCIndex struct {
	byRawKey map[string][]envoyPFCIndexedEntry
	byKey    map[string][]envoyPFCIndexedEntry
	localRL  []envoyPFCIndexedEntry
}

type envoyEdgePerFilterMatch struct {
	val           *yaml.Node
	exactKeyMatch bool
}

type envoyEdgeDocCache struct {
	dupKeys map[*yaml.Node]bool
	pfcIdx  map[*yaml.Node]*envoyPFCIndex
}

func (c *envoyEdgeDocCache) hasDupKeys(node *yaml.Node) bool {
	if node == nil {
		return false
	}
	if c != nil && c.dupKeys != nil {
		if v, ok := c.dupKeys[node]; ok {
			return v
		}
	}
	v := yamlNodeHasDuplicateKeys(node)
	if c != nil {
		if c.dupKeys == nil {
			c.dupKeys = make(map[*yaml.Node]bool)
		}
		c.dupKeys[node] = v
	}
	return v
}

func envoyEdgeConsumeVisit(visits *int, budgetExceeded *bool) bool {
	if budgetExceeded != nil && *budgetExceeded {
		return false
	}
	if visits != nil {
		*visits++
		if *visits > maxScannerYAMLNodeVisits {
			if budgetExceeded != nil {
				*budgetExceeded = true
			}
			return false
		}
	}
	return true
}

func scanEnvoyEdgeHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	type docResult struct {
		findings   []model.Finding
		controls   []string
		hasMissing bool
	}
	var results []docResult
	anyBudgetExceeded := false

	for docIdx, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		active := make(map[*yaml.Node]bool)
		activeHCM := make(map[*yaml.Node]bool)
		docCache := &envoyEdgeDocCache{
			dupKeys: map[*yaml.Node]bool{root: !allowPositive},
			pfcIdx:  make(map[*yaml.Node]*envoyPFCIndex),
		}
		hcmIdx := 0
		visits := 0
		budgetExceeded := false
		var docFP model.FilePosture
		walkEnvoyEdgeNode(relPath, root, 0, active, activeHCM, false, "", &hcmIdx, &visits, &budgetExceeded, docCache, exempts, &docFP, isTest, allowPositive)
		if budgetExceeded {
			if hcmIdx > 0 || yamlDocHasEnvoyEdgeAST(root) {
				anyBudgetExceeded = true
				lineNo := maxLine(root.Line, 1)
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, lineNo)
				results = append(results, docResult{
					hasMissing: true,
					findings: []model.Finding{{
						Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("envoy-yaml-budget-exceeded:%d", docIdx+1)),
						RuleID:      policy.RuleHardeningWAF,
						File:        relPath,
						Line:        lineNo,
						Message:     fmt.Sprintf("Envoy YAML document #%d exceeds maximum node traversal budget (%d visits); failing closed on WAF/rate-limiting verification", docIdx+1, maxScannerYAMLNodeVisits),
						Remediation: "Remove deeply nested or exponentially expanding YAML anchors/aliases so every Envoy HttpConnectionManager can be statically verified for active rate-limiting or WAF protection.",
						Severity:    model.SeverityError,
						Posture:     model.PostureQuantumVulnerable,
						Exempted:    exempt,
						ExemptNote:  exemptNote,
						IsTest:      isTest,
					}},
				})
			}
			continue
		}
		results = append(results, docResult{
			findings:   docFP.Findings,
			controls:   docFP.Hardening.WAFControls,
			hasMissing: docFP.Hardening.HasMissingWAFOrRateLimit,
		})
	}

	for _, r := range results {
		fp.Findings = append(fp.Findings, r.findings...)
		if r.hasMissing {
			fp.Hardening.HasMissingWAFOrRateLimit = true
		}
		if !anyBudgetExceeded {
			for _, ctrl := range r.controls {
				fp.Hardening.AddWAFControl(ctrl)
			}
		}
	}
}

func isEnvoyAddressLoopback(addrNode *yaml.Node) bool {
	addrNode = resolveYAMLAlias(addrNode)
	if addrNode == nil || addrNode.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(addrNode) {
		return false
	}
	sock := yamlMappingValue(addrNode, "socket_address")
	if sock == nil {
		sock = yamlMappingValue(addrNode, "socketAddress")
	}
	sock = resolveYAMLAlias(sock)
	if sock == nil || sock.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(sock) {
		return false
	}
	ip, ok := yamlPlainStringScalar(yamlMappingValue(sock, "address"))
	return ok && isLoopbackBindAddr(ip)
}

func isEnvoyListenerLoopbackBudget(listenerNode *yaml.Node, visits *int, budgetExceeded *bool) bool {
	listenerNode = resolveYAMLAlias(listenerNode)
	if listenerNode == nil || listenerNode.Kind != yaml.MappingNode {
		return false
	}
	sawPrimaryAddr := false
	for i := 0; i+1 < len(listenerNode.Content); i += 2 {
		if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
			return false
		}
		k := resolveYAMLAlias(listenerNode.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		switch k.Value {
		case "address":
			sawPrimaryAddr = true
			if !isEnvoyAddressLoopback(listenerNode.Content[i+1]) {
				return false
			}
		case "additional_addresses", "additionalAddresses":
			addl := resolveYAMLAlias(listenerNode.Content[i+1])
			if addl == nil || isYAMLNullScalar(addl) {
				continue
			}
			if addl.Kind != yaml.SequenceNode {
				return false
			}
			for _, elem := range addl.Content {
				if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
					return false
				}
				entry := resolveYAMLAlias(elem)
				if entry == nil || entry.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(entry) {
					return false
				}
				if !isEnvoyAddressLoopback(yamlMappingValue(entry, "address")) {
					return false
				}
			}
		}
	}
	return sawPrimaryAddr
}

func envoyEdgeHCMConfigNode(hcmNode *yaml.Node) *yaml.Node {
	if hcmNode == nil || hcmNode.Kind != yaml.MappingNode || !isEnvoyHCMNode(hcmNode) {
		return nil
	}
	for _, containerKey := range []string{"listeners", "filter_chains", "filterChains", "default_filter_chain", "defaultFilterChain", "transport_socket", "transportSocket", "clusters", "static_resources", "staticResources"} {
		if yamlMappingValue(hcmNode, containerKey) != nil {
			return nil
		}
	}
	if cfg := envoyHCMConfigNode(hcmNode); cfg != nil {
		return cfg
	}
	cfg := hcmNode
	if tc := yamlMappingValue(hcmNode, "typed_config"); tc != nil && tc.Kind == yaml.MappingNode {
		cfg = tc
	} else if tc := yamlMappingValue(hcmNode, "typedConfig"); tc != nil && tc.Kind == yaml.MappingNode {
		cfg = tc
	} else if c := yamlMappingValue(hcmNode, "config"); c != nil && c.Kind == yaml.MappingNode {
		cfg = c
	}
	return cfg
}

func isEnvoyEdgeRouterType(typeLower string) bool {
	return strings.Contains(typeLower, "filters.http.router.") ||
		strings.Contains(typeLower, "filter.http.router.") ||
		strings.HasSuffix(typeLower, ".router")
}

func isEnvoyEdgeRouterFilter(f *yaml.Node) bool {
	if f == nil || f.Kind != yaml.MappingNode {
		return false
	}
	if name, ok := yamlPlainStringScalar(yamlMappingValue(f, "name")); ok {
		nl := strings.ToLower(strings.TrimSpace(name))
		if nl == "envoy.filters.http.router" || nl == "envoy.router" {
			return true
		}
	}
	for _, k := range []string{"typed_config", "typedConfig"} {
		tc := resolveYAMLAlias(yamlMappingValue(f, k))
		if tc == nil || tc.Kind != yaml.MappingNode {
			continue
		}
		cur := tc
		typeLower := ""
		for depth := 0; depth <= 8 && cur != nil && cur.Kind == yaml.MappingNode; depth++ {
			if typeLower == "" {
				if t, ok := yamlPlainStringScalar(yamlMappingValue(cur, "@type")); ok {
					typeLower = strings.ToLower(strings.TrimSpace(t))
				}
			}
			if typeLower == "" {
				break
			}
			if isEnvoyEdgeRouterType(typeLower) {
				return true
			}
			if !envoyIsTypedStructType(typeLower) {
				break
			}
			typeURL, _ := yamlPlainStringScalar(yamlMappingValue(cur, "type_url"))
			if strings.TrimSpace(typeURL) == "" {
				typeURL, _ = yamlPlainStringScalar(yamlMappingValue(cur, "typeUrl"))
			}
			typeLower = strings.ToLower(strings.TrimSpace(typeURL))
			if typeLower == "" {
				break
			}
			if isEnvoyEdgeRouterType(typeLower) {
				return true
			}
			cur = resolveYAMLAlias(yamlMappingValue(cur, "value"))
		}
	}
	return false
}

func walkEnvoyEdgeNode(relPath string, node *yaml.Node, depth int, active, activeHCM map[*yaml.Node]bool, inLoopback bool, listenerName string, hcmIdx, visits *int, budgetExceeded *bool, docCache *envoyEdgeDocCache, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	if node == nil || depth > maxHardeningYAMLDepth || !envoyEdgeConsumeVisit(visits, budgetExceeded) {
		return
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		walkEnvoyEdgeNode(relPath, node.Alias, depth+1, active, activeHCM, inLoopback, listenerName, hcmIdx, visits, budgetExceeded, docCache, exempts, fp, isTest, allowPositive)
		return
	}

	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			if budgetExceeded != nil && *budgetExceeded {
				return
			}
			walkEnvoyEdgeNode(relPath, ch, depth+1, active, activeHCM, inLoopback, listenerName, hcmIdx, visits, budgetExceeded, docCache, exempts, fp, isTest, allowPositive)
		}
	case yaml.MappingNode:
		// Detect Envoy listener address to avoid flagging loopback-only listeners.
		loopback := inLoopback
		curListener := listenerName
		if yamlMappingValue(node, "filter_chains") != nil || yamlMappingValue(node, "filterChains") != nil ||
			yamlMappingValue(node, "default_filter_chain") != nil || yamlMappingValue(node, "defaultFilterChain") != nil {
			loopback = isEnvoyListenerLoopbackBudget(node, visits, budgetExceeded)
			if budgetExceeded != nil && *budgetExceeded {
				return
			}
			if lname, ok := yamlPlainStringScalar(yamlMappingValue(node, "name")); ok && strings.TrimSpace(lname) != "" {
				curListener = strings.ToLower(strings.TrimSpace(lname))
			}
		}

		if cfg := envoyEdgeHCMConfigNode(node); cfg != nil && !activeHCM[cfg] {
			activeHCM[cfg] = true
			defer delete(activeHCM, cfg)
			if !loopback {
				*hcmIdx++
				inspectEnvoyHCM(relPath, *hcmIdx, curListener, node, visits, budgetExceeded, docCache, exempts, fp, isTest, allowPositive)
				if budgetExceeded != nil && *budgetExceeded {
					return
				}
			}
		}

		for i := 0; i+1 < len(node.Content); i += 2 {
			if budgetExceeded != nil && *budgetExceeded {
				return
			}
			k := resolveYAMLAlias(node.Content[i])
			v := node.Content[i+1]
			if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "admin") {
				continue
			}
			walkEnvoyEdgeNode(relPath, v, depth+1, active, activeHCM, loopback, curListener, hcmIdx, visits, budgetExceeded, docCache, exempts, fp, isTest, allowPositive)
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
}

func isEnvoyHCMNode(m *yaml.Node) bool {
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	if name, ok := yamlPlainStringScalar(yamlMappingValue(m, "name")); ok {
		lower := strings.ToLower(name)
		if strings.Contains(lower, "http_connection_manager") {
			return true
		}
	}
	if t, ok := yamlPlainStringScalar(yamlMappingValue(m, "@type")); ok {
		if strings.Contains(strings.ToLower(t), "httpconnectionmanager") {
			return true
		}
	}
	return yamlMappingValue(m, "http_filters") != nil || yamlMappingValue(m, "httpFilters") != nil
}

type envoyFilterKind uint8

const (
	envoyFilterNone envoyFilterKind = iota
	envoyFilterLocalRateLimit
	envoyFilterGlobalRateLimit
	envoyFilterWasmWAF
)

type envoyActiveProtectionFilter struct {
	name    string
	rawName string
	kind    envoyFilterKind
}

func inspectEnvoyHCM(relPath string, idx int, listenerName string, hcmNode *yaml.Node, visits *int, budgetExceeded *bool, docCache *envoyEdgeDocCache, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	cfg := hcmNode
	if tc := yamlMappingValue(hcmNode, "typed_config"); tc != nil && tc.Kind == yaml.MappingNode {
		cfg = tc
	} else if tc := yamlMappingValue(hcmNode, "typedConfig"); tc != nil && tc.Kind == yaml.MappingNode {
		cfg = tc
	} else if c := yamlMappingValue(hcmNode, "config"); c != nil && c.Kind == yaml.MappingNode {
		cfg = c
	}

	httpFilters := yamlMappingValue(cfg, "http_filters")
	if httpFilters == nil {
		httpFilters = yamlMappingValue(cfg, "httpFilters")
	}

	var activeFilters []envoyActiveProtectionFilter
	if httpFilters != nil && httpFilters.Kind == yaml.SequenceNode {
		for _, elem := range httpFilters.Content {
			if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
				return
			}
			f := resolveYAMLAlias(elem)
			if f == nil || f.Kind != yaml.MappingNode {
				continue
			}
			if isEnvoyEdgeRouterFilter(f) {
				break
			}
			if af, ok := classifyActiveEnvoyRateLimitOrWAFFilter(f, docCache); ok {
				activeFilters = append(activeFilters, af)
			}
		}
	}

	hasProtection := envoyHCMHasEffectiveProtection(cfg, activeFilters, visits, budgetExceeded, docCache)
	if budgetExceeded != nil && *budgetExceeded {
		return
	}

	if hasProtection {
		if allowPositive {
			var statPrefix string
			if sp, ok := yamlPlainStringScalar(yamlMappingValue(cfg, "stat_prefix")); ok && strings.TrimSpace(sp) != "" {
				statPrefix = strings.ToLower(strings.TrimSpace(sp))
			} else if sp, ok := yamlPlainStringScalar(yamlMappingValue(cfg, "statPrefix")); ok && strings.TrimSpace(sp) != "" {
				statPrefix = strings.ToLower(strings.TrimSpace(sp))
			}
			key := fmt.Sprintf("envoy-ratelimit:hcm#%d", idx)
			switch {
			case listenerName != "" && statPrefix != "":
				key = fmt.Sprintf("envoy-ratelimit:%s:%s", listenerName, statPrefix)
			case listenerName != "":
				key = "envoy-ratelimit:" + listenerName
			case statPrefix != "":
				key = "envoy-ratelimit:" + statPrefix
			}
			fp.Hardening.AddWAFControl(key)
		}
		return
	}

	fp.Hardening.HasMissingWAFOrRateLimit = true
	lineNo := hcmNode.Line
	secLine := lineNo
	if httpFilters != nil && httpFilters.Line > 0 {
		secLine = httpFilters.Line
	}
	if lineNo <= 0 {
		lineNo = maxLine(secLine, 1)
	}
	exempt, exemptNote := lookupExemptionLines(exempts, lineNo, secLine)
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("envoy-hcm-ratelimit:%d", idx)),
		RuleID:      policy.RuleHardeningWAF,
		File:        relPath,
		Line:        lineNo,
		Message:     fmt.Sprintf("Envoy HttpConnectionManager #%d lacks active rate-limiting or WAF HTTP filter (`local_ratelimit`, `ratelimit`, or `wasm`)", idx),
		Remediation: "Add an actively enforced `envoy.filters.http.local_ratelimit` (with `typed_config.@type`, `token_bucket.max_tokens > 0`, and non-zero `filter_enabled`/`filter_enforced`), global `envoy.filters.http.ratelimit` (with `typed_config.@type`, route-level `rate_limits`, and without `failure_mode_deny: false`), or WAF `envoy.filters.http.wasm` filter to `http_filters` without route-level `disabled: true` overrides.",
		Severity:    model.SeverityError,
		Posture:     model.PostureQuantumVulnerable,
		Exempted:    exempt,
		ExemptNote:  exemptNote,
		IsTest:      isTest,
	})
}

func classifyActiveEnvoyRateLimitOrWAFFilter(f *yaml.Node, docCache *envoyEdgeDocCache) (envoyActiveProtectionFilter, bool) {
	if disabledNode := yamlMappingValue(f, "disabled"); disabledNode != nil {
		if b, ok := extractEnvoyBoolValue(disabledNode); ok && b {
			return envoyActiveProtectionFilter{}, false
		}
	}
	rawName, hasRawName := yamlRawStringScalar(yamlMappingValue(f, "name"))
	if !hasRawName {
		rawName = ""
	}
	nameLower := strings.ToLower(strings.TrimSpace(rawName))

	var tc *yaml.Node
	var typeLower string
	for _, k := range []string{"typed_config", "typedConfig"} {
		if node := yamlMappingValue(f, k); node != nil && node.Kind == yaml.MappingNode {
			tc = node
			if t, ok := yamlPlainStringScalar(yamlMappingValue(node, "@type")); ok {
				typeLower = strings.ToLower(strings.TrimSpace(t))
			}
			break
		}
	}
	// Classify strictly by typed_config.@type so filter names alone cannot spoof rate-limiting/WAF.
	if tc == nil || typeLower == "" {
		return envoyActiveProtectionFilter{}, false
	}

	if strings.Contains(typeLower, "local_ratelimit") || strings.Contains(typeLower, "localratelimit") {
		if !envoyLocalRateLimitConfigActive(tc) {
			return envoyActiveProtectionFilter{}, false
		}
		if nameLower == "" {
			nameLower = "envoy.filters.http.local_ratelimit"
		}
		return envoyActiveProtectionFilter{name: nameLower, rawName: rawName, kind: envoyFilterLocalRateLimit}, true
	}

	isGlobalRL := strings.Contains(typeLower, "filters.http.ratelimit.") ||
		strings.Contains(typeLower, "filter.http.rate_limit.") ||
		strings.HasSuffix(typeLower, ".ratelimit")
	if isGlobalRL {
		if !envoyGlobalRateLimitConfigActive(tc, docCache) {
			return envoyActiveProtectionFilter{}, false
		}
		if nameLower == "" {
			nameLower = "envoy.filters.http.ratelimit"
		}
		return envoyActiveProtectionFilter{name: nameLower, rawName: rawName, kind: envoyFilterGlobalRateLimit}, true
	}

	isWasm := strings.Contains(typeLower, "filters.http.wasm.") ||
		strings.Contains(typeLower, "extensions.filters.http.wasm") ||
		strings.HasSuffix(typeLower, ".wasm")
	if isWasm {
		if !envoyWasmConfigActive(tc, docCache) {
			return envoyActiveProtectionFilter{}, false
		}
		if nameLower == "" {
			nameLower = "envoy.filters.http.wasm"
		}
		return envoyActiveProtectionFilter{name: nameLower, rawName: rawName, kind: envoyFilterWasmWAF}, true
	}

	return envoyActiveProtectionFilter{}, false
}

func envoyGlobalRateLimitConfigActive(tc *yaml.Node, docCache *envoyEdgeDocCache) bool {
	if tc == nil || tc.Kind != yaml.MappingNode || docCache.hasDupKeys(tc) {
		return false
	}
	dom, okDom := yamlPlainStringScalar(yamlMappingValue(tc, "domain"))
	if !okDom || strings.TrimSpace(dom) == "" {
		return false
	}
	// In Envoy's RateLimit proto3 schema, failure_mode_deny defaults to false (fail-open).
	// Require an explicit failure_mode_deny: true.
	explicitDenyTrue := false
	for _, k := range []string{"failure_mode_deny", "failureModeDeny"} {
		if fmd := yamlMappingValue(tc, k); fmd != nil {
			b, ok := extractEnvoyBoolValue(fmd)
			if !ok || !b {
				return false
			}
			explicitDenyTrue = true
		}
	}
	return explicitDenyTrue
}

func envoyWasmNodeFailsOpen(node *yaml.Node) bool {
	if node == nil || node.Kind != yaml.MappingNode {
		return false
	}
	for _, k := range []string{"fail_open", "failOpen"} {
		if fo := yamlMappingValue(node, k); fo != nil {
			if b, ok := extractEnvoyBoolValue(fo); !ok || b {
				return true
			}
		}
	}
	for _, k := range []string{"failure_policy", "failurePolicy"} {
		if fpNode := yamlMappingValue(node, k); fpNode != nil {
			if v, ok := yamlPlainIntScalar(fpNode); ok && v == 2 {
				return true
			}
			if s, ok := yamlPlainStringScalar(fpNode); ok {
				trimmed := strings.TrimSpace(s)
				if strings.EqualFold(trimmed, "fail_open") || trimmed == "2" {
					return true
				}
			}
		}
	}
	return false
}

func envoyWasmConfigActive(tc *yaml.Node, docCache *envoyEdgeDocCache) bool {
	if tc == nil || tc.Kind != yaml.MappingNode || docCache.hasDupKeys(tc) {
		return false
	}
	if envoyWasmNodeFailsOpen(tc) {
		return false
	}
	cfg := resolveYAMLAlias(yamlMappingValue(tc, "config"))
	if cfg == nil || cfg.Kind != yaml.MappingNode || len(cfg.Content) == 0 || docCache.hasDupKeys(cfg) {
		return false
	}
	if envoyWasmNodeFailsOpen(cfg) {
		return false
	}
	for _, k := range []string{"vm_config", "vmConfig"} {
		if vm := resolveYAMLAlias(yamlMappingValue(cfg, k)); vm != nil && vm.Kind == yaml.MappingNode && len(vm.Content) > 0 && !docCache.hasDupKeys(vm) {
			return true
		}
	}
	return false
}

func envoyLocalRateLimitConfigActive(tc *yaml.Node) bool {
	if tc == nil || tc.Kind != yaml.MappingNode {
		return false
	}
	tb := yamlMappingValue(tc, "token_bucket")
	if tb == nil {
		tb = yamlMappingValue(tc, "tokenBucket")
	}
	if tb == nil || tb.Kind != yaml.MappingNode {
		return false
	}
	maxTokNode := yamlMappingValue(tb, "max_tokens")
	if maxTokNode == nil {
		maxTokNode = yamlMappingValue(tb, "maxTokens")
	}
	maxTok, okMax := yamlPlainIntScalar(maxTokNode)
	if !okMax || maxTok <= 0 {
		return false
	}
	// In Envoy's LocalRateLimit proto3 schema, omitting filter_enabled or filter_enforced
	// defaults to 0% (disabled / shadow-only). Require both to be explicitly present with numerator > 0.
	hasEnabled := false
	for _, key := range []string{"filter_enabled", "filterEnabled"} {
		if fe := yamlMappingValue(tc, key); fe != nil {
			if envoyFractionalPercentIsZero(fe) {
				return false
			}
			hasEnabled = true
		}
	}
	hasEnforced := false
	for _, key := range []string{"filter_enforced", "filterEnforced"} {
		if fe := yamlMappingValue(tc, key); fe != nil {
			if envoyFractionalPercentIsZero(fe) {
				return false
			}
			hasEnforced = true
		}
	}
	return hasEnabled && hasEnforced
}

func envoyFractionalPercentIsZero(node *yaml.Node) bool {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return true
	}
	dv := yamlMappingValue(node, "default_value")
	if dv == nil {
		dv = yamlMappingValue(node, "defaultValue")
	}
	dv = resolveYAMLAlias(dv)
	if dv == nil || dv.Kind != yaml.MappingNode {
		return true
	}
	numNode := yamlMappingValue(dv, "numerator")
	if numNode == nil {
		return true
	}
	num, ok := yamlPlainIntScalar(numNode)
	return !ok || num <= 0
}

func envoyNodeHasActiveRateLimits(node *yaml.Node, visits *int, budgetExceeded *bool) bool {
	if node == nil || node.Kind != yaml.MappingNode {
		return false
	}
	rl := yamlMappingValue(node, "rate_limits")
	if rl == nil {
		rl = yamlMappingValue(node, "rateLimits")
	}
	if rl == nil || rl.Kind != yaml.SequenceNode || len(rl.Content) == 0 {
		return false
	}
	for _, elem := range rl.Content {
		if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
			return false
		}
		m := resolveYAMLAlias(elem)
		if m == nil || m.Kind != yaml.MappingNode || len(m.Content) == 0 {
			continue
		}
		actions := yamlMappingValue(m, "actions")
		if actions != nil && actions.Kind == yaml.SequenceNode && len(actions.Content) > 0 {
			return true
		}
	}
	return false
}

func envoyRouteHasGlobalRateLimits(vh, route *yaml.Node, ignoreVHRateLimits bool, visits *int, budgetExceeded *bool) bool {
	vhHasRL := !ignoreVHRateLimits && envoyNodeHasActiveRateLimits(vh, visits, budgetExceeded)
	if budgetExceeded != nil && *budgetExceeded {
		return false
	}
	if route == nil {
		return vhHasRL
	}
	routeAction := yamlMappingValue(route, "route")
	if routeAction != nil && routeAction.Kind == yaml.MappingNode {
		if envoyNodeHasActiveRateLimits(routeAction, visits, budgetExceeded) {
			return true
		}
		if budgetExceeded != nil && *budgetExceeded {
			return false
		}
		for _, k := range []string{"include_vh_rate_limits", "includeVhRateLimits"} {
			if inc := yamlMappingValue(routeAction, k); inc != nil {
				if b, ok := extractEnvoyBoolValue(inc); ok && !b {
					return false
				}
			}
		}
	}
	return vhHasRL
}

func envoyPerFilterEntryIgnoresVHRateLimits(entry *yaml.Node, visits *int, budgetExceeded *bool, docCache *envoyEdgeDocCache) bool {
	return envoyPerFilterEntryIgnoresVHRateLimitsDepth(entry, "", 0, visits, budgetExceeded, docCache)
}

func envoyPerFilterEntryIgnoresVHRateLimitsDepth(entry *yaml.Node, effectiveType string, depth int, visits *int, budgetExceeded *bool, docCache *envoyEdgeDocCache) bool {
	if depth > maxHardeningYAMLDepth || !envoyEdgeConsumeVisit(visits, budgetExceeded) {
		return true
	}
	entry = resolveYAMLAlias(entry)
	if entry == nil || entry.Kind != yaml.MappingNode || len(entry.Content) == 0 || docCache.hasDupKeys(entry) {
		return false
	}
	typeLower := strings.ToLower(strings.TrimSpace(effectiveType))
	if typeLower == "" {
		if t, ok := yamlPlainStringScalar(yamlMappingValue(entry, "@type")); ok && strings.TrimSpace(t) != "" {
			typeLower = strings.ToLower(strings.TrimSpace(t))
		}
	}
	if envoyIsTypedStructType(typeLower) {
		typeURL, _ := yamlPlainStringScalar(yamlMappingValue(entry, "type_url"))
		if strings.TrimSpace(typeURL) == "" {
			typeURL, _ = yamlPlainStringScalar(yamlMappingValue(entry, "typeUrl"))
		}
		if strings.TrimSpace(typeURL) == "" {
			return true
		}
		val := resolveYAMLAlias(yamlMappingValue(entry, "value"))
		return envoyPerFilterEntryIgnoresVHRateLimitsDepth(val, typeURL, depth+1, visits, budgetExceeded, docCache)
	}
	if envoyIsFilterConfigType(typeLower) {
		inner := resolveYAMLAlias(yamlMappingValue(entry, "config"))
		return envoyPerFilterEntryIgnoresVHRateLimitsDepth(inner, "", depth+1, visits, budgetExceeded, docCache)
	}
	for _, key := range []string{"vh_rate_limits", "vhRateLimits"} {
		if vNode := yamlMappingValue(entry, key); vNode != nil {
			if iv, ok := yamlPlainIntScalar(vNode); ok {
				if iv == 2 {
					return true
				}
				if iv != 0 && iv != 1 {
					return true
				}
				continue
			}
			if sv, ok := yamlPlainStringScalar(vNode); ok {
				trimmed := strings.ToLower(strings.TrimSpace(sv))
				if trimmed == "ignore" || trimmed == "2" {
					return true
				}
				if trimmed != "override" && trimmed != "include" && trimmed != "0" && trimmed != "1" {
					return true
				}
				continue
			}
			return true
		}
	}
	return false
}

func envoyWeightedClusterIsZeroWeight(cl *yaml.Node) bool {
	if cl == nil || cl.Kind != yaml.MappingNode {
		return false
	}
	wNode := resolveYAMLAlias(yamlMappingValue(cl, "weight"))
	if wNode == nil {
		return false
	}
	if v, ok := yamlPlainIntScalar(wNode); ok {
		return v <= 0
	}
	if wNode.Kind == yaml.MappingNode {
		if valNode := resolveYAMLAlias(yamlMappingValue(wNode, "value")); valNode != nil {
			if v, ok := yamlPlainIntScalar(valNode); ok {
				return v <= 0
			}
		}
	}
	return false
}

func envoyTypedPerFilterConfigStrict(node *yaml.Node) (pfc *yaml.Node, invalid bool) {
	return envoyTypedPerFilterConfigStrictBudget(node, nil, nil, nil)
}

func envoyTypedPerFilterConfigStrictBudget(node *yaml.Node, docCache *envoyEdgeDocCache, visits *int, budgetExceeded *bool) (pfc *yaml.Node, invalid bool) {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil, false
	}
	count := 0
	for i := 0; i+1 < len(node.Content); i += 2 {
		if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
			return nil, true
		}
		k := resolveYAMLAlias(node.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		if k.Value == "typed_per_filter_config" || k.Value == "typedPerFilterConfig" {
			count++
			val := resolveYAMLAlias(node.Content[i+1])
			if val == nil || isYAMLNullScalar(val) {
				continue
			}
			if val.Kind != yaml.MappingNode || docCache.hasDupKeys(val) {
				return nil, true
			}
			pfc = val
		}
	}
	if count > 1 {
		return nil, true
	}
	return pfc, false
}

func envoyHCMHasEffectiveProtection(cfg *yaml.Node, activeFilters []envoyActiveProtectionFilter, visits *int, budgetExceeded *bool, docCache *envoyEdgeDocCache) bool {
	if len(activeFilters) == 0 {
		return false
	}
	rc := yamlMappingValue(cfg, "route_config")
	if rc == nil {
		rc = yamlMappingValue(cfg, "routeConfig")
	}
	var rcPFC *yaml.Node
	var vhosts *yaml.Node
	if rc != nil && rc.Kind == yaml.MappingNode {
		var rcInvalid bool
		rcPFC, rcInvalid = envoyTypedPerFilterConfigStrictBudget(rc, docCache, visits, budgetExceeded)
		if rcInvalid || (budgetExceeded != nil && *budgetExceeded) {
			return false
		}
		vhosts = yamlMappingValue(rc, "virtual_hosts")
		if vhosts == nil {
			vhosts = yamlMappingValue(rc, "virtualHosts")
		}
	}
	if vhosts == nil || vhosts.Kind != yaml.SequenceNode || len(vhosts.Content) == 0 {
		// Without static route_config virtual_hosts, global ratelimit cannot be verified to have
		// route-level rate_limits; require an active local_ratelimit or wasm filter not disabled
		// at route_config.typed_per_filter_config.
		for _, af := range activeFilters {
			if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
				return false
			}
			if af.kind == envoyFilterGlobalRateLimit {
				continue
			}
			entries := lookupEnvoyPerFilterEntries(rcPFC, af, docCache, visits, budgetExceeded)
			if budgetExceeded != nil && *budgetExceeded {
				return false
			}
			if len(entries) > 0 {
				disabled := false
				for _, entry := range entries {
					if envoyPerFilterEntryDisables(entry.val, af.kind, visits, budgetExceeded, docCache) {
						disabled = true
						break
					}
				}
				if budgetExceeded != nil && *budgetExceeded {
					return false
				}
				if disabled {
					continue
				}
			}
			return true
		}
		return false
	}

	for _, vhElem := range vhosts.Content {
		if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
			return false
		}
		vh := resolveYAMLAlias(vhElem)
		if vh == nil || vh.Kind != yaml.MappingNode {
			continue
		}
		vhPFC, vhInvalid := envoyTypedPerFilterConfigStrictBudget(vh, docCache, visits, budgetExceeded)
		if vhInvalid || (budgetExceeded != nil && *budgetExceeded) {
			return false
		}
		routes := yamlMappingValue(vh, "routes")
		if routes == nil || routes.Kind != yaml.SequenceNode || len(routes.Content) == 0 {
			if !envoyAnyFilterProtectsRoute(activeFilters, vh, nil, rcPFC, vhPFC, nil, nil, visits, budgetExceeded, docCache) {
				return false
			}
			continue
		}
		for _, rElem := range routes.Content {
			if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
				return false
			}
			r := resolveYAMLAlias(rElem)
			if r == nil || r.Kind != yaml.MappingNode {
				continue
			}
			rPFC, rInvalid := envoyTypedPerFilterConfigStrictBudget(r, docCache, visits, budgetExceeded)
			if rInvalid || (budgetExceeded != nil && *budgetExceeded) {
				return false
			}
			// Inspect every non-zero-weight cluster in route.weighted_clusters.clusters[] for per-filter disables.
			checkedCluster := false
			if routeAction := resolveYAMLAlias(yamlMappingValue(r, "route")); routeAction != nil && routeAction.Kind == yaml.MappingNode {
				wc := resolveYAMLAlias(yamlMappingValue(routeAction, "weighted_clusters"))
				if wc == nil {
					wc = resolveYAMLAlias(yamlMappingValue(routeAction, "weightedClusters"))
				}
				if wc != nil && wc.Kind == yaml.MappingNode {
					if clusters := resolveYAMLAlias(yamlMappingValue(wc, "clusters")); clusters != nil && clusters.Kind == yaml.SequenceNode {
						for _, clElem := range clusters.Content {
							if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
								return false
							}
							cl := resolveYAMLAlias(clElem)
							if cl == nil || cl.Kind != yaml.MappingNode {
								continue
							}
							if envoyWeightedClusterIsZeroWeight(cl) {
								continue
							}
							checkedCluster = true
							clPFC, clInvalid := envoyTypedPerFilterConfigStrictBudget(cl, docCache, visits, budgetExceeded)
							if clInvalid || (budgetExceeded != nil && *budgetExceeded) {
								return false
							}
							if !envoyAnyFilterProtectsRoute(activeFilters, vh, r, rcPFC, vhPFC, rPFC, clPFC, visits, budgetExceeded, docCache) {
								return false
							}
						}
					}
				}
			}
			if !checkedCluster {
				if !envoyAnyFilterProtectsRoute(activeFilters, vh, r, rcPFC, vhPFC, rPFC, nil, visits, budgetExceeded, docCache) {
					return false
				}
			}
		}
	}
	return true
}

func envoyAnyFilterProtectsRoute(activeFilters []envoyActiveProtectionFilter, vh, route, rcPFC, vhPFC, routePFC, clusterPFC *yaml.Node, visits *int, budgetExceeded *bool, docCache *envoyEdgeDocCache) bool {
	if budgetExceeded != nil && *budgetExceeded {
		return false
	}
	for _, af := range activeFilters {
		if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
			return false
		}
		disabled := false
		ignoreVHRL := false
		for _, pfc := range []*yaml.Node{rcPFC, vhPFC, routePFC, clusterPFC} {
			if pfc == nil {
				continue
			}
			entries := lookupEnvoyPerFilterEntries(pfc, af, docCache, visits, budgetExceeded)
			if budgetExceeded != nil && *budgetExceeded {
				return false
			}
			if len(entries) > 0 {
				levelDisables := false
				levelIgnoresVHRL := false
				hasExactMatch := false
				for _, entry := range entries {
					if entry.exactKeyMatch {
						hasExactMatch = true
					}
					if envoyPerFilterEntryDisables(entry.val, af.kind, visits, budgetExceeded, docCache) {
						levelDisables = true
						break
					}
					if af.kind == envoyFilterGlobalRateLimit && envoyPerFilterEntryIgnoresVHRateLimits(entry.val, visits, budgetExceeded, docCache) {
						levelIgnoresVHRL = true
					}
				}
				if budgetExceeded != nil && *budgetExceeded {
					return false
				}
				// Mismatched or alias typed_per_filter_config keys conservatively weaken/disable,
				// but ONLY an exact raw filter-name match can clear an inherited disable or vh_rate_limits ignore.
				if levelDisables {
					disabled = true
				} else if hasExactMatch {
					disabled = false
				}
				if af.kind == envoyFilterGlobalRateLimit {
					if levelIgnoresVHRL {
						ignoreVHRL = true
					} else if hasExactMatch && !levelDisables {
						ignoreVHRL = false
					}
				}
			}
		}
		if disabled {
			continue
		}
		if af.kind == envoyFilterGlobalRateLimit && !envoyRouteHasGlobalRateLimits(vh, route, ignoreVHRL, visits, budgetExceeded) {
			if budgetExceeded != nil && *budgetExceeded {
				return false
			}
			continue
		}
		return true
	}
	return false
}

func buildEnvoyPFCIndex(pfc *yaml.Node, visits *int, budgetExceeded *bool) (*envoyPFCIndex, bool) {
	idx := &envoyPFCIndex{
		byRawKey: make(map[string][]envoyPFCIndexedEntry, len(pfc.Content)/2),
		byKey:    make(map[string][]envoyPFCIndexedEntry, len(pfc.Content)/2),
	}
	for i := 0; i+1 < len(pfc.Content); i += 2 {
		if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
			return nil, false
		}
		k := resolveYAMLAlias(pfc.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		rawKey, isStrKey := yamlRawStringScalar(k)
		kl := strings.ToLower(strings.TrimSpace(k.Value))
		entry := envoyPFCIndexedEntry{idx: i, rawKey: rawKey, isStrKey: isStrKey, val: resolveYAMLAlias(pfc.Content[i+1])}
		if isStrKey {
			idx.byRawKey[rawKey] = append(idx.byRawKey[rawKey], entry)
		}
		idx.byKey[kl] = append(idx.byKey[kl], entry)
		if strings.Contains(kl, "local_ratelimit") || strings.Contains(kl, "localratelimit") {
			idx.localRL = append(idx.localRL, entry)
		}
	}
	return idx, true
}

func mergeEnvoyPFCIndexedEntries(a, b []envoyPFCIndexedEntry) []envoyPFCIndexedEntry {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	out := make([]envoyPFCIndexedEntry, 0, len(a)+len(b))
	ai, bi := 0, 0
	for ai < len(a) && bi < len(b) {
		switch {
		case a[ai].idx < b[bi].idx:
			out = append(out, a[ai])
			ai++
		case b[bi].idx < a[ai].idx:
			out = append(out, b[bi])
			bi++
		default:
			out = append(out, a[ai])
			ai++
			bi++
		}
	}
	out = append(out, a[ai:]...)
	out = append(out, b[bi:]...)
	return out
}

func lookupEnvoyPerFilterEntries(pfc *yaml.Node, af envoyActiveProtectionFilter, docCache *envoyEdgeDocCache, visits *int, budgetExceeded *bool) []envoyEdgePerFilterMatch {
	if pfc == nil || pfc.Kind != yaml.MappingNode || (budgetExceeded != nil && *budgetExceeded) {
		return nil
	}
	var idx *envoyPFCIndex
	if docCache != nil && docCache.pfcIdx != nil {
		idx = docCache.pfcIdx[pfc]
	}
	if idx == nil {
		var ok bool
		idx, ok = buildEnvoyPFCIndex(pfc, visits, budgetExceeded)
		if !ok {
			return nil
		}
		if docCache != nil {
			if docCache.pfcIdx == nil {
				docCache.pfcIdx = make(map[*yaml.Node]*envoyPFCIndex)
			}
			docCache.pfcIdx[pfc] = idx
		}
	}

	var exact []envoyPFCIndexedEntry
	if af.rawName != "" {
		exact = idx.byRawKey[af.rawName]
	}
	norm := idx.byKey[af.name]
	var extra []envoyPFCIndexedEntry
	switch af.kind {
	case envoyFilterLocalRateLimit:
		extra = idx.localRL
	case envoyFilterGlobalRateLimit:
		if af.name != "envoy.filters.http.ratelimit" {
			extra = idx.byKey["envoy.filters.http.ratelimit"]
		}
	case envoyFilterWasmWAF:
		if af.name != "envoy.filters.http.wasm" {
			extra = idx.byKey["envoy.filters.http.wasm"]
		}
	case envoyFilterNone:
	}
	merged := mergeEnvoyPFCIndexedEntries(mergeEnvoyPFCIndexedEntries(exact, norm), extra)
	if len(merged) == 0 {
		return nil
	}
	out := make([]envoyEdgePerFilterMatch, len(merged))
	for i, e := range merged {
		out[i] = envoyEdgePerFilterMatch{
			val:           e.val,
			exactKeyMatch: e.isStrKey && af.rawName != "" && e.rawKey == af.rawName,
		}
	}
	return out
}

func envoyIsTypedStructType(typeLower string) bool {
	msgType := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(typeLower)), "type.googleapis.com/")
	return msgType == "xds.type.v3.typedstruct" || msgType == "udpa.type.v1.typedstruct"
}

func envoyIsFilterConfigType(typeLower string) bool {
	msgType := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(typeLower)), "type.googleapis.com/")
	return msgType == "envoy.config.route.v3.filterconfig" ||
		msgType == "envoy.config.route.v2.filterconfig" ||
		msgType == "envoy.api.v2.route.filterconfig"
}

func envoyPerFilterEntryDisables(entry *yaml.Node, kind envoyFilterKind, visits *int, budgetExceeded *bool, docCache *envoyEdgeDocCache) bool {
	return envoyPerFilterEntryDisablesDepth(entry, "", kind, 0, visits, budgetExceeded, docCache)
}

func envoyIsKnownAPIVersion(ver string) bool {
	switch ver {
	case "v2", "v2alpha", "v2alpha1", "v3", "v3alpha":
		return true
	default:
		return false
	}
}

func envoyEdgePerFilterTypeMatchesKind(typeLower string, kind envoyFilterKind) bool {
	msgType := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(typeLower)), "type.googleapis.com/")
	matchPrefixSuffix := func(prefixes, suffixes []string) bool {
		for _, p := range prefixes {
			rest, ok := strings.CutPrefix(msgType, p)
			if !ok {
				continue
			}
			for _, suf := range suffixes {
				if ver, okS := strings.CutSuffix(rest, suf); okS && envoyIsKnownAPIVersion(ver) {
					return true
				}
			}
		}
		return false
	}
	switch kind {
	case envoyFilterLocalRateLimit:
		return matchPrefixSuffix(
			[]string{"envoy.extensions.filters.http.local_ratelimit.", "envoy.config.filter.http.local_ratelimit."},
			[]string{".localratelimit"},
		)
	case envoyFilterGlobalRateLimit:
		return matchPrefixSuffix(
			[]string{"envoy.extensions.filters.http.ratelimit.", "envoy.config.filter.http.ratelimit."},
			[]string{".ratelimitperroute", ".ratelimit"},
		)
	case envoyFilterWasmWAF:
		return matchPrefixSuffix(
			[]string{"envoy.extensions.filters.http.wasm.", "envoy.config.filter.http.wasm."},
			[]string{".wasm"},
		)
	default:
		return false
	}
}

func envoyPerFilterEntryDisablesDepth(entry *yaml.Node, effectiveType string, kind envoyFilterKind, depth int, visits *int, budgetExceeded *bool, docCache *envoyEdgeDocCache) bool {
	if depth > maxHardeningYAMLDepth || !envoyEdgeConsumeVisit(visits, budgetExceeded) {
		return true
	}
	entry = resolveYAMLAlias(entry)
	if entry == nil || entry.Kind != yaml.MappingNode || len(entry.Content) == 0 || docCache.hasDupKeys(entry) {
		return true
	}
	typeLower := strings.ToLower(strings.TrimSpace(effectiveType))
	if typeLower == "" {
		if t, ok := yamlPlainStringScalar(yamlMappingValue(entry, "@type")); ok && strings.TrimSpace(t) != "" {
			typeLower = strings.ToLower(strings.TrimSpace(t))
		}
	}
	if typeLower == "" {
		return true
	}
	if envoyIsTypedStructType(typeLower) {
		typeURL, _ := yamlPlainStringScalar(yamlMappingValue(entry, "type_url"))
		if strings.TrimSpace(typeURL) == "" {
			typeURL, _ = yamlPlainStringScalar(yamlMappingValue(entry, "typeUrl"))
		}
		if strings.TrimSpace(typeURL) == "" {
			return true
		}
		val := resolveYAMLAlias(yamlMappingValue(entry, "value"))
		if val == nil || val.Kind != yaml.MappingNode || len(val.Content) == 0 {
			return true
		}
		return envoyPerFilterEntryDisablesDepth(val, typeURL, kind, depth+1, visits, budgetExceeded, docCache)
	}
	if dNode := yamlMappingValue(entry, "disabled"); dNode != nil {
		if b, ok := extractEnvoyBoolValue(dNode); !ok || b {
			return true
		}
	}
	if envoyIsFilterConfigType(typeLower) {
		for _, optKey := range []string{"is_optional", "isOptional"} {
			if optNode := yamlMappingValue(entry, optKey); optNode != nil {
				if b, ok := extractEnvoyBoolValue(optNode); !ok || b {
					return true
				}
			}
		}
		inner := resolveYAMLAlias(yamlMappingValue(entry, "config"))
		if inner == nil || inner.Kind != yaml.MappingNode || len(inner.Content) == 0 {
			return true
		}
		innerType := ""
		if t, ok := yamlPlainStringScalar(yamlMappingValue(inner, "@type")); ok {
			innerType = strings.ToLower(strings.TrimSpace(t))
		}
		if envoyIsFilterConfigType(innerType) || envoyIsTypedStructType(innerType) {
			return envoyPerFilterEntryDisablesDepth(inner, "", kind, depth+1, visits, budgetExceeded, docCache)
		}
		if kind == envoyFilterLocalRateLimit && !envoyLocalRateLimitConfigActive(inner) {
			return true
		}
		return envoyPerFilterEntryDisablesDepth(inner, "", kind, depth+1, visits, budgetExceeded, docCache)
	}
	if !envoyEdgePerFilterTypeMatchesKind(typeLower, kind) {
		return true
	}
	switch kind {
	case envoyFilterLocalRateLimit:
		return !envoyLocalRateLimitConfigActive(entry)
	case envoyFilterGlobalRateLimit:
		for _, key := range []string{"failure_mode_deny", "failureModeDeny"} {
			if fmd := yamlMappingValue(entry, key); fmd != nil {
				if b, ok := extractEnvoyBoolValue(fmd); !ok || !b {
					return true
				}
			}
		}
		if domNode := yamlMappingValue(entry, "domain"); domNode != nil {
			if dom, ok := yamlPlainStringScalar(domNode); !ok || strings.TrimSpace(dom) == "" {
				return true
			}
		}
	case envoyFilterWasmWAF:
		if envoyWasmNodeFailsOpen(entry) {
			return true
		}
		if cfg := resolveYAMLAlias(yamlMappingValue(entry, "config")); cfg != nil && cfg.Kind == yaml.MappingNode {
			if envoyWasmNodeFailsOpen(cfg) {
				return true
			}
		}
	case envoyFilterNone:
	}
	return false
}

// --- Traefik Pillar 1: WAF & Rate-Limiting (YAML & TOML) ---

type traefikCRDMiddlewareKey struct {
	Namespace string
	Name      string
}

type traefikCRDMiddlewareRef struct {
	Namespace string
	Name      string
}

type traefikHardeningRouter struct {
	Name           string
	Namespace      string
	Rule           string
	Service        string
	EntryPoints    []string
	IsCRDRoute     bool
	Line           int
	Middlewares    []string
	CRDMiddlewares []traefikCRDMiddlewareRef
}

type traefikIngressRouteEntry struct {
	Match          string
	Services       []string
	CRDMiddlewares []traefikCRDMiddlewareRef
}

type traefikIngressRouteSig struct {
	Namespace   string
	Name        string
	EntryPoints []string
	Routes      []traefikIngressRouteEntry
}

type traefikHardeningData struct {
	Routers                []traefikHardeningRouter
	IngressRoutes          []traefikIngressRouteSig
	DefinedMiddlewares     map[string]bool                  // dynamic http.middlewares name -> true
	RateLimitMiddleware    map[string]bool                  // dynamic http.middlewares name -> has rateLimit
	CRDDefinedMiddlewares  map[traefikCRDMiddlewareKey]bool // K8s Middleware CRD (ns, name) -> true
	CRDRateLimitMiddleware map[traefikCRDMiddlewareKey]bool // K8s Middleware CRD (ns, name) -> has rateLimit
	HasK8sIngress          bool                             // true when a K8s Ingress document is in the same YAML stream
}

func normalizeK8sNamespace(ns string) string {
	s := strings.ToLower(strings.TrimSpace(ns))
	if s == "" {
		return "default"
	}
	return s
}

func splitTraefikMiddlewareRef(raw string) (base, provider string, hasProvider, ok bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", "", false, false
	}
	at := strings.IndexByte(s, '@')
	if at < 0 {
		return s, "", false, true
	}
	if strings.IndexByte(s[at+1:], '@') >= 0 {
		return "", "", false, false
	}
	base = strings.TrimSpace(s[:at])
	provider = strings.TrimSpace(s[at+1:])
	if base == "" || provider == "" {
		return "", "", false, false
	}
	return base, provider, true, true
}

func normalizeTraefikRule(raw string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(raw)), " ")
}

func normalizeTraefikService(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

func normalizeTraefikEntryPoints(eps []string) []string {
	if len(eps) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(eps))
	out := make([]string, 0, len(eps))
	for _, ep := range eps {
		norm := strings.ToLower(strings.TrimSpace(ep))
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	sort.Strings(out)
	return out
}

func yamlScalarText(node *yaml.Node) string {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode || isYAMLNullScalar(node) {
		return ""
	}
	return strings.TrimSpace(node.Value)
}

func extractTraefikYAMLStringList(node *yaml.Node) []string {
	if node == nil {
		return nil
	}
	if seq, ok := yamlPlainStringSlice(node); ok {
		return seq
	}
	if s, ok := yamlPlainStringScalar(node); ok && s != "" {
		return []string{s}
	}
	return nil
}

func traefikYAMLRateLimitIsActive(rl *yaml.Node) bool {
	rl = resolveYAMLAlias(rl)
	if rl == nil || rl.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(rl) {
		return false
	}
	avgNode := yamlMappingValue(rl, "average")
	if avgNode == nil {
		return false
	}
	avg, ok := yamlPlainIntScalar(avgNode)
	return ok && avg > 0
}

func extractTraefikYAMLData(docs []*yaml.Node) (traefikHardeningData, bool) {
	data := traefikHardeningData{
		DefinedMiddlewares:     make(map[string]bool),
		RateLimitMiddleware:    make(map[string]bool),
		CRDDefinedMiddlewares:  make(map[traefikCRDMiddlewareKey]bool),
		CRDRateLimitMiddleware: make(map[traefikCRDMiddlewareKey]bool),
	}
	allowPositive := true
	seenDynamicDoc := false

	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		if yamlNodeHasDuplicateKeys(root) {
			allowPositive = false
		}
		kindVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "kind"))
		apiVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "apiVersion"))
		kindLower := strings.ToLower(strings.TrimSpace(kindVal))
		apiLower := strings.ToLower(strings.TrimSpace(apiVal))
		if kindLower == "ingress" {
			data.HasK8sIngress = true
		}

		// Traefik Kubernetes CRDs: Middleware and IngressRoute.
		if strings.Contains(apiLower, "traefik") {
			switch kindLower {
			case "middleware":
				name := strings.ToLower(strings.TrimSpace(k8sMetadataName(root, "")))
				if name != "" {
					meta := yamlMappingValue(root, "metadata")
					ns, _ := yamlPlainStringScalar(yamlMappingValue(meta, "namespace"))
					key := traefikCRDMiddlewareKey{
						Namespace: normalizeK8sNamespace(ns),
						Name:      name,
					}
					data.CRDDefinedMiddlewares[key] = true
					spec := yamlMappingValue(root, "spec")
					if !yamlNodeHasDuplicateKeys(root) && spec != nil && spec.Kind == yaml.MappingNode &&
						traefikYAMLRateLimitIsActive(yamlMappingValue(spec, "rateLimit")) {
						data.CRDRateLimitMiddleware[key] = true
					} else {
						delete(data.CRDRateLimitMiddleware, key)
					}
				}
			case "ingressroute":
				meta := yamlMappingValue(root, "metadata")
				spec := yamlMappingValue(root, "spec")
				baseName := k8sMetadataName(root, "ingressroute")
				ns, _ := yamlPlainStringScalar(yamlMappingValue(meta, "namespace"))
				routeNS := normalizeK8sNamespace(ns)
				irEntryPoints := normalizeTraefikEntryPoints(extractTraefikYAMLStringList(yamlMappingValue(spec, "entryPoints")))
				irSig := traefikIngressRouteSig{
					Namespace:   routeNS,
					Name:        strings.ToLower(strings.TrimSpace(baseName)),
					EntryPoints: irEntryPoints,
				}
				routes := yamlMappingValue(spec, "routes")
				if routes != nil && routes.Kind == yaml.SequenceNode {
					for idx, elem := range routes.Content {
						rNode := resolveYAMLAlias(elem)
						if rNode == nil || rNode.Kind != yaml.MappingNode {
							continue
						}
						var crdMWs []traefikCRDMiddlewareRef
						if mwNode := yamlMappingValue(rNode, "middlewares"); mwNode != nil && mwNode.Kind == yaml.SequenceNode {
							for _, mwElem := range mwNode.Content {
								mwMap := resolveYAMLAlias(mwElem)
								if mwMap == nil || mwMap.Kind != yaml.MappingNode {
									continue
								}
								if mwName, ok := yamlPlainStringScalar(yamlMappingValue(mwMap, "name")); ok && strings.TrimSpace(mwName) != "" {
									mwNS, _ := yamlPlainStringScalar(yamlMappingValue(mwMap, "namespace"))
									refNS := routeNS
									if trimmedNS := strings.ToLower(strings.TrimSpace(mwNS)); trimmedNS != "" {
										refNS = trimmedNS
									}
									crdMWs = append(crdMWs, traefikCRDMiddlewareRef{
										Namespace: refNS,
										Name:      strings.TrimSpace(mwName),
									})
								}
							}
						}
						matchVal, _ := yamlPlainStringScalar(yamlMappingValue(rNode, "match"))
						var svcSpecs []string
						if svcNode := yamlMappingValue(rNode, "services"); svcNode != nil && svcNode.Kind == yaml.SequenceNode {
							for _, sElem := range svcNode.Content {
								sMap := resolveYAMLAlias(sElem)
								if sMap == nil || sMap.Kind != yaml.MappingNode {
									continue
								}
								sName := strings.ToLower(yamlScalarText(yamlMappingValue(sMap, "name")))
								sPort := strings.ToLower(yamlScalarText(yamlMappingValue(sMap, "port")))
								sNS := strings.ToLower(yamlScalarText(yamlMappingValue(sMap, "namespace")))
								sKind := strings.ToLower(yamlScalarText(yamlMappingValue(sMap, "kind")))
								sScheme := strings.ToLower(yamlScalarText(yamlMappingValue(sMap, "scheme")))
								svcSpecs = append(svcSpecs, fmt.Sprintf("%s|%s|%s|%s|%s", sName, sPort, sNS, sKind, sScheme))
							}
						}
						sort.Strings(svcSpecs)
						irSig.Routes = append(irSig.Routes, traefikIngressRouteEntry{
							Match:          normalizeTraefikRule(matchVal),
							Services:       svcSpecs,
							CRDMiddlewares: crdMWs,
						})
						data.Routers = append(data.Routers, traefikHardeningRouter{
							Name:           fmt.Sprintf("%s[%d]", baseName, idx),
							Namespace:      routeNS,
							Rule:           matchVal,
							EntryPoints:    irEntryPoints,
							IsCRDRoute:     true,
							Line:           maxLine(rNode.Line, root.Line),
							CRDMiddlewares: crdMWs,
						})
					}
				}
				data.IngressRoutes = append(data.IngressRoutes, irSig)
			}
			continue
		}

		// Skip non-Traefik Kubernetes manifests (Ingress, Deployment, etc.) before dynamic file-provider parsing.
		if apiLower != "" && kindLower != "" {
			continue
		}
		// Traefik's file provider loads only the first YAML document; ignore subsequent dynamic docs
		// so trailing `---` documents cannot override a disabled/zero rateLimit in doc 1.
		if seenDynamicDoc {
			continue
		}
		seenDynamicDoc = true

		// Traefik dynamic YAML config: http.routers and http.middlewares.
		// Walk every `http` and `middlewares` occurrence so duplicate keys cannot mask overrides.
		seenMWInDoc := make(map[string]bool)
		dupMWInDoc := make(map[string]bool)
		for hi := 0; hi+1 < len(root.Content); hi += 2 {
			hk := resolveYAMLAlias(root.Content[hi])
			httpNode := resolveYAMLAlias(root.Content[hi+1])
			if hk == nil || hk.Kind != yaml.ScalarNode || !strings.EqualFold(strings.TrimSpace(hk.Value), "http") ||
				httpNode == nil || httpNode.Kind != yaml.MappingNode {
				continue
			}
			for mi := 0; mi+1 < len(httpNode.Content); mi += 2 {
				sectionK := resolveYAMLAlias(httpNode.Content[mi])
				sectionV := resolveYAMLAlias(httpNode.Content[mi+1])
				if sectionK == nil || sectionK.Kind != yaml.ScalarNode || sectionV == nil || sectionV.Kind != yaml.MappingNode {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(sectionK.Value)) {
				case "middlewares":
					for i := 0; i+1 < len(sectionV.Content); i += 2 {
						mk := resolveYAMLAlias(sectionV.Content[i])
						mv := resolveYAMLAlias(sectionV.Content[i+1])
						if mk == nil || mk.Kind != yaml.ScalarNode {
							continue
						}
						mwName := strings.ToLower(strings.TrimSpace(mk.Value))
						if mwName == "" {
							continue
						}
						data.DefinedMiddlewares[mwName] = true
						if seenMWInDoc[mwName] {
							// Duplicate middleware key within the same document fails closed regardless of order.
							dupMWInDoc[mwName] = true
							delete(data.RateLimitMiddleware, mwName)
							continue
						}
						seenMWInDoc[mwName] = true
						if !dupMWInDoc[mwName] && mv != nil && mv.Kind == yaml.MappingNode &&
							traefikYAMLRateLimitIsActive(yamlMappingValue(mv, "rateLimit")) {
							data.RateLimitMiddleware[mwName] = true
						} else {
							delete(data.RateLimitMiddleware, mwName)
						}
					}
				case "routers":
					for i := 0; i+1 < len(sectionV.Content); i += 2 {
						rk := resolveYAMLAlias(sectionV.Content[i])
						rv := resolveYAMLAlias(sectionV.Content[i+1])
						if rk == nil || rk.Kind != yaml.ScalarNode || rv == nil || rv.Kind != yaml.MappingNode {
							continue
						}
						rName := strings.TrimSpace(rk.Value)
						if rName == "" {
							continue
						}
						mws := extractTraefikYAMLStringList(yamlMappingValue(rv, "middlewares"))
						ruleVal, _ := yamlPlainStringScalar(yamlMappingValue(rv, "rule"))
						svcVal, _ := yamlPlainStringScalar(yamlMappingValue(rv, "service"))
						eps := normalizeTraefikEntryPoints(extractTraefikYAMLStringList(yamlMappingValue(rv, "entryPoints")))
						data.Routers = append(data.Routers, traefikHardeningRouter{
							Name:        rName,
							Rule:        ruleVal,
							Service:     svcVal,
							EntryPoints: eps,
							Line:        maxLine(rk.Line, rv.Line),
							Middlewares: mws,
						})
					}
				}
			}
		}
	}
	return data, allowPositive
}

func scanTraefikYAMLEdgeHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	data, allowPositive := extractTraefikYAMLData(docs)
	evalTraefikHardeningData(relPath, data, allowPositive, exempts, fp, isTest)
}

func isTraefikHardeningTOML(relPath string, data []byte) bool {
	if isTraefikTOML(relPath, data) {
		return true
	}
	base := strings.ToLower(filepath.Base(relPath))
	if strings.ToLower(filepath.Ext(relPath)) != ".toml" || base == "cargo.toml" || base == "pyproject.toml" {
		return false
	}
	src := string(stripUTF8BOM(data))
	for _, rawLine := range strings.Split(src, "\n") {
		trimmed := strings.ToLower(strings.TrimSpace(stripHashCommentOutsideQuotes(rawLine)))
		if strings.HasPrefix(trimmed, "[http.routers") || strings.HasPrefix(trimmed, "[http.middlewares") {
			return true
		}
	}
	return false
}

func parseTOMLPositiveInt(val tomlValue) bool {
	if val.kind != tomlOther {
		return false
	}
	s := strings.TrimSpace(val.str)
	if s == "" || !isValidTOMLNumber(s) {
		return false
	}
	if strings.ContainsAny(s, ".eE") || strings.Contains(strings.ToLower(s), "inf") || strings.Contains(strings.ToLower(s), "nan") {
		return false
	}
	cleaned := strings.ReplaceAll(s, "_", "")
	v, err := strconv.ParseInt(cleaned, 0, 64)
	return err == nil && v > 0
}

func parseHardeningTOMLValue(p *tomlParser, depth int) (tomlValue, bool) {
	if depth > maxProxyYAMLDepth || p.pos >= len(p.src) {
		return tomlValue{}, false
	}
	valLine := p.line
	switch p.src[p.pos] {
	case '"':
		s, ok := p.parseBasicString()
		if !ok {
			return tomlValue{}, false
		}
		return tomlValue{kind: tomlString, str: s, line: valLine}, true
	case '\'':
		s, ok := p.parseLiteralString()
		if !ok {
			return tomlValue{}, false
		}
		return tomlValue{kind: tomlString, str: s, line: valLine}, true
	case '[':
		return p.parseArray(depth + 1)
	case '{':
		return parseHardeningTOMLInlineTable(p, depth+1)
	default:
		start := p.pos
		for p.pos < len(p.src) {
			c := p.src[p.pos]
			if c == '\n' || c == '\r' || c == '#' || c == ',' || c == ']' || c == '}' {
				break
			}
			p.pos++
		}
		raw := strings.TrimSpace(p.src[start:p.pos])
		if !isValidTOMLBareScalar(raw) {
			return tomlValue{}, false
		}
		return tomlValue{kind: tomlOther, str: raw, line: valLine}, true
	}
}

func parseHardeningTOMLInlineTable(p *tomlParser, depth int) (tomlValue, bool) {
	valLine := p.line
	p.pos++ // consume '{'
	var entries []tomlKV
	seen := map[string]bool{}
	for p.pos < len(p.src) {
		p.skipHorizontalWS()
		if p.pos >= len(p.src) {
			return tomlValue{}, false
		}
		if p.src[p.pos] == '}' {
			p.pos++
			return tomlValue{kind: tomlInlineTable, table: entries, line: valLine}, true
		}
		kLine := p.line
		keyParts, ok := p.parseKey()
		if !ok {
			return tomlValue{}, false
		}
		p.skipHorizontalWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '=' {
			return tomlValue{}, false
		}
		p.pos++
		p.skipHorizontalWS()
		v, ok := parseHardeningTOMLValue(p, depth)
		if !ok {
			return tomlValue{}, false
		}
		inlineKey := strings.Join(keyParts, "\x00")
		if seen[inlineKey] {
			p.ok = false
		}
		seen[inlineKey] = true
		entries = append(entries, tomlKV{key: keyParts, keyLine: kLine, val: v})
		p.skipHorizontalWS()
		if p.pos >= len(p.src) {
			return tomlValue{}, false
		}
		if p.src[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.src[p.pos] == '}' {
			p.pos++
			return tomlValue{kind: tomlInlineTable, table: entries, line: valLine}, true
		}
		return tomlValue{}, false
	}
	return tomlValue{}, false
}

func parseTraefikHardeningTOML(data []byte) (traefikHardeningData, bool) {
	p := &tomlParser{
		src:  string(stripUTF8BOM(data)),
		pos:  0,
		line: 1,
		ok:   true,
	}
	out := traefikHardeningData{
		DefinedMiddlewares:  make(map[string]bool),
		RateLimitMiddleware: make(map[string]bool),
	}
	routerIdx := make(map[string]int)
	var (
		currentTable     []string
		seenTables       = map[string]bool{}
		seenKeys         = map[string]bool{}
		arrayTableCounts = map[string]int{}
	)

	canonicalPath := func(parts []string) string {
		var b strings.Builder
		for i, part := range parts {
			if i > 0 {
				b.WriteByte(0)
			}
			b.WriteString(part)
			if cnt, ok := arrayTableCounts[b.String()]; ok {
				b.WriteByte('#')
				b.WriteString(strconv.Itoa(cnt))
			}
		}
		return b.String()
	}

	ensureRouter := func(name string, lineNo int) int {
		if idx, ok := routerIdx[name]; ok {
			return idx
		}
		routerIdx[name] = len(out.Routers)
		out.Routers = append(out.Routers, traefikHardeningRouter{Name: name, Line: lineNo})
		return routerIdx[name]
	}

	var recordKV func(fullPath []string, keyLine int, val tomlValue)
	recordKV = func(fullPath []string, keyLine int, val tomlValue) {
		keyPath := canonicalPath(fullPath)
		if seenKeys[keyPath] {
			p.ok = false
		}
		seenKeys[keyPath] = true

		if len(fullPath) >= 3 && strings.EqualFold(fullPath[0], "http") && strings.EqualFold(fullPath[1], "middlewares") {
			out.DefinedMiddlewares[strings.ToLower(fullPath[2])] = true
		}

		if val.kind == tomlInlineTable {
			for _, item := range val.table {
				nested := make([]string, 0, len(fullPath)+len(item.key))
				nested = append(nested, fullPath...)
				nested = append(nested, item.key...)
				recordKV(nested, item.keyLine, item.val)
			}
			return
		}
		if len(fullPath) < 4 || !strings.EqualFold(fullPath[0], "http") {
			return
		}
		switch strings.ToLower(fullPath[1]) {
		case "routers":
			rName := fullPath[2]
			idx := ensureRouter(rName, keyLine)
			if len(fullPath) != 4 {
				return
			}
			switch strings.ToLower(fullPath[3]) {
			case "middlewares":
				switch val.kind {
				case tomlStringArray:
					out.Routers[idx].Middlewares = append(out.Routers[idx].Middlewares, val.arr...)
				case tomlString:
					if trimmed := strings.TrimSpace(val.str); trimmed != "" {
						out.Routers[idx].Middlewares = append(out.Routers[idx].Middlewares, trimmed)
					}
				case tomlOther, tomlInlineTable:
				}
			case "rule":
				if val.kind == tomlString {
					out.Routers[idx].Rule = val.str
				}
			case "service":
				if val.kind == tomlString {
					out.Routers[idx].Service = val.str
				}
			case "entrypoints":
				switch val.kind {
				case tomlStringArray:
					out.Routers[idx].EntryPoints = append(out.Routers[idx].EntryPoints, val.arr...)
				case tomlString:
					if trimmed := strings.TrimSpace(val.str); trimmed != "" {
						out.Routers[idx].EntryPoints = append(out.Routers[idx].EntryPoints, trimmed)
					}
				case tomlOther, tomlInlineTable:
				}
			}
		case "middlewares":
			mwName := strings.ToLower(fullPath[2])
			out.DefinedMiddlewares[mwName] = true
			if len(fullPath) == 5 && strings.EqualFold(fullPath[3], "ratelimit") && strings.EqualFold(fullPath[4], "average") {
				if parseTOMLPositiveInt(val) {
					out.RateLimitMiddleware[mwName] = true
				} else {
					delete(out.RateLimitMiddleware, mwName)
				}
			}
		}
	}

	for p.pos < len(p.src) {
		skipTOMLWSAndComments(p)
		if p.pos >= len(p.src) {
			break
		}
		startPos := p.pos
		if p.src[p.pos] == '[' {
			headerLine := p.line
			header, isArrayTable, headerOK := p.parseTableHeader()
			if !headerOK {
				p.ok = false
				p.skipToEOL()
				continue
			}
			if isArrayTable {
				var prefix strings.Builder
				for i, part := range header {
					if i > 0 {
						prefix.WriteByte(0)
					}
					prefix.WriteString(part)
					if i < len(header)-1 {
						if cnt, ok := arrayTableCounts[prefix.String()]; ok {
							prefix.WriteByte('#')
							prefix.WriteString(strconv.Itoa(cnt))
						}
					}
				}
				arrayTableCounts[prefix.String()]++
			} else {
				tableKey := canonicalPath(header)
				if seenTables[tableKey] {
					p.ok = false
				}
				seenTables[tableKey] = true
			}
			currentTable = header
			if len(header) >= 3 && strings.EqualFold(header[0], "http") {
				switch strings.ToLower(header[1]) {
				case "routers":
					ensureRouter(header[2], headerLine)
				case "middlewares":
					mwName := strings.ToLower(header[2])
					out.DefinedMiddlewares[mwName] = true
				}
			}
			continue
		}

		keyLine := p.line
		keyParts, keyOK := p.parseKey()
		if !keyOK {
			p.ok = false
			p.skipToEOL()
			continue
		}
		p.skipHorizontalWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '=' {
			p.ok = false
			p.skipToEOL()
			continue
		}
		p.pos++
		p.skipHorizontalWS()
		val, valOK := parseHardeningTOMLValue(p, 0)
		if !valOK {
			p.ok = false
			p.skipToEOL()
			continue
		}
		p.skipHorizontalWS()
		if p.pos < len(p.src) && p.src[p.pos] == '#' {
			p.skipComment()
		}
		if p.pos < len(p.src) && p.src[p.pos] != '\n' && p.src[p.pos] != '\r' {
			p.ok = false
			p.skipToEOL()
			continue
		}
		fullPath := make([]string, 0, len(currentTable)+len(keyParts))
		fullPath = append(fullPath, currentTable...)
		fullPath = append(fullPath, keyParts...)
		recordKV(fullPath, keyLine, val)

		if p.pos == startPos {
			p.ok = false
			p.skipToEOL()
		}
	}
	for i := range out.Routers {
		out.Routers[i].EntryPoints = normalizeTraefikEntryPoints(out.Routers[i].EntryPoints)
	}
	return out, p.ok
}

func scanTraefikTOMLEdgeHardening(relPath string, data []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	parsed, parseOK := parseTraefikHardeningTOML(data)
	evalTraefikHardeningData(relPath, parsed, parseOK, exempts, fp, isTest)
}

func traefikRouterIsProtected(r traefikHardeningRouter, data traefikHardeningData) bool {
	if r.IsCRDRoute {
		for _, ref := range r.CRDMiddlewares {
			base, provider, hasProvider, ok := splitTraefikMiddlewareRef(ref.Name)
			if !ok {
				continue
			}
			if hasProvider && provider != "kubernetescrd" {
				continue
			}
			key := traefikCRDMiddlewareKey{
				Namespace: normalizeK8sNamespace(ref.Namespace),
				Name:      base,
			}
			if data.CRDRateLimitMiddleware[key] {
				return true
			}
		}
		return false
	}

	for _, mwRef := range r.Middlewares {
		mwBase, provider, hasProvider, ok := splitTraefikMiddlewareRef(mwRef)
		if !ok {
			continue
		}
		// Dynamic config file middlewares belong to the Traefik `file` provider; reject mismatched providers.
		if hasProvider && provider != "file" {
			continue
		}
		if data.DefinedMiddlewares[mwBase] {
			if data.RateLimitMiddleware[mwBase] {
				return true
			}
			continue
		}
		if isTraefikRateLimitOrWAFMiddlewareName(mwBase) {
			return true
		}
	}
	return false
}

// isTraefikRateLimitOrWAFMiddlewareName matches external/undefined Traefik file-provider
// middleware references only on exact delimited rate-limit/WAF tokens while rejecting
// negated or deceptive names such as "nowaf-headers", "no-waf", or "disable-ratelimit".
func isTraefikRateLimitOrWAFMiddlewareName(mwBase string) bool {
	tokens := strings.FieldsFunc(strings.ToLower(strings.TrimSpace(mwBase)), func(r rune) bool {
		return r == '-' || r == '_' || r == '/' || r == '.'
	})
	if len(tokens) == 0 {
		return false
	}
	for _, tok := range tokens {
		switch tok {
		case "no", "non", "un", "not", "disable", "disabled", "without", "skip", "bypass", "off", "none":
			return false
		}
	}
	for i, tok := range tokens {
		switch tok {
		case "ratelimit", "ratelimiter", "throttle", "throttling", "waf", "coraza", "modsecurity", "crowdsec":
			return true
		case "rate":
			if i+1 < len(tokens) {
				next := tokens[i+1]
				if next == "limit" || next == "limiter" || next == "limiting" {
					return true
				}
			}
		}
	}
	return false
}

func evalTraefikHardeningData(relPath string, data traefikHardeningData, allowPositive bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	if len(data.Routers) == 0 {
		if allowPositive && !data.HasK8sIngress {
			if len(data.RateLimitMiddleware) > 0 {
				names := sortedMapKeys(data.RateLimitMiddleware)
				for _, mwName := range names {
					fp.Hardening.AddWAFControl("traefik-ratelimit:middleware:" + mwName)
				}
			}
			if len(data.CRDRateLimitMiddleware) > 0 {
				keys := make([]string, 0, len(data.CRDRateLimitMiddleware))
				for k := range data.CRDRateLimitMiddleware {
					keys = append(keys, fmt.Sprintf("traefik-ratelimit:crd-middleware:%s/%s", k.Namespace, k.Name))
				}
				sort.Strings(keys)
				for _, ck := range keys {
					fp.Hardening.AddWAFControl(ck)
				}
			}
		}
		return
	}
	for _, r := range data.Routers {
		if traefikRouterIsProtected(r, data) {
			if allowPositive {
				if r.IsCRDRoute {
					fp.Hardening.AddWAFControl(fmt.Sprintf("traefik-ratelimit:ingressroute:%s/%s", normalizeK8sNamespace(r.Namespace), strings.ToLower(strings.TrimSpace(r.Name))))
				} else {
					fp.Hardening.AddWAFControl("traefik-ratelimit:router:" + strings.ToLower(strings.TrimSpace(r.Name)))
				}
			}
			continue
		}

		fp.Hardening.HasMissingWAFOrRateLimit = true
		lineNo := maxLine(r.Line, 1)
		exempt, exemptNote := exempts.lookup(lineNo)
		safeName := sanitizeFindingText(r.Name)
		fpKey := "traefik-router-ratelimit:" + safeName
		if r.IsCRDRoute {
			fpKey = fmt.Sprintf("traefik-router-ratelimit:%s/%s", normalizeK8sNamespace(r.Namespace), safeName)
		}
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fpKey),
			RuleID:      policy.RuleHardeningWAF,
			File:        relPath,
			Line:        lineNo,
			Message:     fmt.Sprintf("Traefik HTTP router %q lacks a `rateLimit` middleware", safeName),
			Remediation: "Define a `rateLimit` middleware with a positive `average > 0` under `http.middlewares` (or a Traefik `Middleware` CRD) and attach it to the router's `middlewares` list.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

// --- Kubernetes Ingress Pillar 1: WAF & Rate-Limiting ---

type k8sTraefikMiddlewareSpec struct {
	namespace    string
	name         string
	hasRateLimit bool
	hasAuth      bool
}

func traefikYAMLAuthSectionHasCredentials(node *yaml.Node, isCRD bool) bool {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(node) {
		return false
	}
	if secret, ok := yamlPlainStringScalar(yamlMappingValue(node, "secret")); ok && strings.TrimSpace(secret) != "" {
		return true
	}
	// Traefik K8s Middleware CRDs only support `secret` for basicAuth/digestAuth (never `users`/`usersFile`).
	if isCRD {
		return false
	}
	if uf, ok := yamlPlainStringScalar(yamlMappingValue(node, "usersFile")); ok && strings.TrimSpace(uf) != "" {
		return true
	}
	if users, ok := yamlPlainStringSlice(yamlMappingValue(node, "users")); ok {
		for _, u := range users {
			if strings.TrimSpace(u) != "" {
				return true
			}
		}
	}
	return false
}

func traefikYAMLAuthIsActive(spec *yaml.Node, isCRD bool) bool {
	spec = resolveYAMLAlias(spec)
	if spec == nil || spec.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(spec) {
		return false
	}
	if fa := resolveYAMLAlias(yamlMappingValue(spec, "forwardAuth")); fa != nil && fa.Kind == yaml.MappingNode && !yamlNodeHasDuplicateKeys(fa) {
		if addr, ok := yamlPlainStringScalar(yamlMappingValue(fa, "address")); ok && strings.TrimSpace(addr) != "" {
			return true
		}
	}
	if traefikYAMLAuthSectionHasCredentials(yamlMappingValue(spec, "basicAuth"), isCRD) {
		return true
	}
	if traefikYAMLAuthSectionHasCredentials(yamlMappingValue(spec, "digestAuth"), isCRD) {
		return true
	}
	return false
}

func collectK8sTraefikMiddlewares(docs []*yaml.Node) []k8sTraefikMiddlewareSpec {
	var out []k8sTraefikMiddlewareSpec
	idxByKey := make(map[traefikCRDMiddlewareKey]int)
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		apiVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "apiVersion"))
		kindVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "kind"))
		if !strings.Contains(strings.ToLower(apiVal), "traefik") || !strings.EqualFold(kindVal, "Middleware") {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(k8sMetadataName(root, "")))
		if name == "" {
			continue
		}
		meta := yamlMappingValue(root, "metadata")
		ns, _ := yamlPlainStringScalar(yamlMappingValue(meta, "namespace"))
		normNS := normalizeK8sNamespace(ns)
		key := traefikCRDMiddlewareKey{Namespace: normNS, Name: name}

		entry := k8sTraefikMiddlewareSpec{
			namespace: normNS,
			name:      name,
		}
		if !yamlNodeHasDuplicateKeys(root) {
			spec := yamlMappingValue(root, "spec")
			entry.hasRateLimit = spec != nil && spec.Kind == yaml.MappingNode && traefikYAMLRateLimitIsActive(yamlMappingValue(spec, "rateLimit"))
			entry.hasAuth = traefikYAMLAuthIsActive(spec, true)
		}
		if idx, exists := idxByKey[key]; exists {
			out[idx] = entry
		} else {
			idxByKey[key] = len(out)
			out = append(out, entry)
		}
	}
	return out
}

func resolveK8sTraefikMiddlewareAnnotation(annVal, ingressNS string, mws []k8sTraefikMiddlewareSpec, want func(k8sTraefikMiddlewareSpec) bool) bool {
	if len(mws) == 0 || strings.TrimSpace(annVal) == "" {
		return false
	}
	ingNS := normalizeK8sNamespace(ingressNS)
	for _, rawRef := range strings.Split(annVal, ",") {
		base, provider, hasProvider, ok := splitTraefikMiddlewareRef(rawRef)
		if !ok {
			continue
		}
		// K8s Ingress annotations targeting Middleware CRDs accept only `@kubernetescrd` or an omitted provider.
		if hasProvider && provider != "kubernetescrd" {
			continue
		}
		for _, mw := range mws {
			if !want(mw) {
				continue
			}
			mwNS := normalizeK8sNamespace(mw.namespace)
			if strings.HasPrefix(base, mwNS+"-") && strings.TrimPrefix(base, mwNS+"-") == mw.name {
				return true
			}
			if mwNS == ingNS && base == mw.name {
				return true
			}
		}
	}
	return false
}

func mapK8sIngressClassController(controller string) string {
	switch strings.ToLower(strings.TrimSpace(controller)) {
	case "ingress.k8s.aws/alb":
		return "alb"
	case "k8s.io/ingress-nginx":
		return "nginx"
	case "haproxy.org/ingress-controller", "haproxy.org/ingress-controller/haproxy":
		return "haproxy"
	case "traefik.io/ingress-controller":
		return "traefik"
	case "k8s.io/ingress-gce":
		return "gce"
	default:
		return "unknown"
	}
}

func collectK8sIngressClasses(docs []*yaml.Node) map[string]string {
	var out map[string]string
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		kindVal, ok := yamlPlainStringScalar(yamlMappingValue(root, "kind"))
		if !ok || !strings.EqualFold(strings.TrimSpace(kindVal), "IngressClass") {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(k8sMetadataName(root, "")))
		if name == "" {
			continue
		}
		mapped := "unknown"
		if !yamlNodeHasDuplicateKeys(root) {
			spec := yamlMappingValue(root, "spec")
			if ctrlVal, okCtrl := yamlPlainStringScalar(yamlMappingValue(spec, "controller")); okCtrl {
				mapped = mapK8sIngressClassController(ctrlVal)
			}
		}
		if out == nil {
			out = make(map[string]string)
		}
		if existing, exists := out[name]; exists && existing != mapped {
			out[name] = "unknown"
			continue
		}
		out[name] = mapped
	}
	return out
}

func k8sIngressController(meta, spec *yaml.Node, ingressClasses map[string]string) string {
	var cls string
	if spec != nil {
		if v, ok := yamlPlainStringScalar(yamlMappingValue(spec, "ingressClassName")); ok && strings.TrimSpace(v) != "" {
			cls = strings.ToLower(strings.TrimSpace(v))
		}
	}
	if cls == "" && meta != nil {
		anns := yamlMappingValue(meta, "annotations")
		if v, ok := yamlPlainStringScalar(yamlMappingValue(anns, "kubernetes.io/ingress.class")); ok && strings.TrimSpace(v) != "" {
			cls = strings.ToLower(strings.TrimSpace(v))
		}
	}
	if cls == "" {
		return "unknown"
	}
	if ingressClasses != nil {
		if mapped, found := ingressClasses[cls]; found {
			return mapped
		}
	}
	switch cls {
	case "alb", "aws-alb":
		return "alb"
	case "nginx", "ingress-nginx":
		return "nginx"
	case "haproxy", "haproxy-ingress":
		return "haproxy"
	case "traefik":
		return "traefik"
	case "gce", "gce-internal":
		return "gce"
	default:
		return "unknown"
	}
}

func k8sIngressUsesALBController(root *yaml.Node, ingressClasses map[string]string) bool {
	return k8sIngressController(yamlMappingValue(root, "metadata"), yamlMappingValue(root, "spec"), ingressClasses) == "alb"
}

func k8sIngressIsInternalALB(root, anns *yaml.Node, ingressClasses map[string]string) bool {
	if anns == nil || anns.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(anns) {
		return false
	}
	scheme, hasScheme := yamlPlainStringScalar(yamlMappingValue(anns, "alb.ingress.kubernetes.io/scheme"))
	if !hasScheme || !strings.EqualFold(strings.TrimSpace(scheme), "internal") {
		return false
	}
	return k8sIngressUsesALBController(root, ingressClasses)
}

func k8sIngressHasWAFProtection(root, anns *yaml.Node, ingNS string, traefikMWs []k8sTraefikMiddlewareSpec, ingressClasses map[string]string) bool {
	if anns == nil || anns.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(anns) {
		return false
	}
	ctrl := k8sIngressController(yamlMappingValue(root, "metadata"), yamlMappingValue(root, "spec"), ingressClasses)
	if ctrl == "unknown" {
		return false
	}
	for i := 0; i+1 < len(anns.Content); i += 2 {
		k := resolveYAMLAlias(anns.Content[i])
		v := resolveYAMLAlias(anns.Content[i+1])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		val, hasVal := yamlPlainStringScalar(v)
		if !hasVal || strings.TrimSpace(val) == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k.Value)) {
		case "nginx.ingress.kubernetes.io/limit-rps",
			"nginx.ingress.kubernetes.io/limit-rpm",
			"nginx.ingress.kubernetes.io/limit-connections":
			if ctrl == "nginx" && parseStrictlyPositiveInt(val) {
				return true
			}
		case "nginx.ingress.kubernetes.io/enable-modsecurity":
			if ctrl == "nginx" && nginxModSecurityEnforced(anns) {
				return true
			}
		case "haproxy.org/rate-limit-requests":
			if ctrl == "haproxy" && parseStrictlyPositiveInt(val) {
				return true
			}
		case "alb.ingress.kubernetes.io/wafv2-acl-arn":
			if ctrl == "alb" && isValidAWSWAFv2ACLARN(val) {
				return true
			}
		case "alb.ingress.kubernetes.io/waf-acl-id":
			if ctrl == "alb" && isValidAWSWAFClassicACLID(val) {
				return true
			}
		case "traefik.ingress.kubernetes.io/router.middlewares":
			if ctrl == "traefik" && resolveK8sTraefikMiddlewareAnnotation(val, ingNS, traefikMWs, func(mw k8sTraefikMiddlewareSpec) bool {
				return mw.hasRateLimit
			}) {
				return true
			}
		}
	}
	return false
}

// nginxModSecurityEnforced requires ingress-nginx ModSecurity to be actively blocking
// (not default DetectionOnly with empty rules): enable-modsecurity="true", an active
// uncommented `SecRuleEngine On` in modsecurity-snippet, AND a rule set via either
// enable-owasp-core-rules="true" or SecRule/Include directives in modsecurity-snippet.
func nginxModSecurityEnforced(anns *yaml.Node) bool {
	if anns == nil || anns.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(anns) {
		return false
	}
	var enabled bool
	var owaspEnabled bool
	var snippet string
	for i := 0; i+1 < len(anns.Content); i += 2 {
		k := resolveYAMLAlias(anns.Content[i])
		v := resolveYAMLAlias(anns.Content[i+1])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		val, ok := yamlPlainStringScalar(v)
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k.Value)) {
		case "nginx.ingress.kubernetes.io/enable-modsecurity":
			enabled = strings.EqualFold(strings.TrimSpace(val), "true")
		case "nginx.ingress.kubernetes.io/enable-owasp-core-rules":
			owaspEnabled = strings.EqualFold(strings.TrimSpace(val), "true")
		case "nginx.ingress.kubernetes.io/modsecurity-snippet":
			snippet = val
		}
	}
	if !enabled || strings.TrimSpace(snippet) == "" {
		return false
	}
	engineOn, snippetHasRules, _ := evalModSecurityRulesText(snippet, false, false, false)
	return engineOn && (owaspEnabled || snippetHasRules)
}

func scanK8sIngressEdgeHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	traefikMWs := collectK8sTraefikMiddlewares(docs)
	ingressClasses := collectK8sIngressClasses(docs)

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
		ingNS, _ := yamlPlainStringScalar(yamlMappingValue(meta, "namespace"))
		normNS := normalizeK8sNamespace(ingNS)

		// Skip explicitly internal ALB ingresses only when the Ingress actually uses the ALB controller.
		if k8sIngressIsInternalALB(root, anns, ingressClasses) {
			continue
		}

		if k8sIngressHasWAFProtection(root, anns, ingNS, traefikMWs, ingressClasses) {
			if allowPositive {
				fp.Hardening.AddWAFControl(fmt.Sprintf("k8s-ingress-waf:%s/%s", normNS, strings.ToLower(strings.TrimSpace(name))))
			}
			continue
		}

		fp.Hardening.HasMissingWAFOrRateLimit = true
		lineNo := maxLine(kindNode.Line, root.Line)
		metaLine := lineNo
		if meta != nil && meta.Line > 0 {
			metaLine = meta.Line
		}
		exempt, exemptNote := lookupExemptionLines(exempts, lineNo, metaLine)
		safeName := sanitizeFindingText(name)
		safeNS := sanitizeFindingText(normNS)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("k8s-ingress-waf:%s/%s", safeNS, safeName)),
			RuleID:      policy.RuleHardeningWAF,
			File:        relPath,
			Line:        lineNo,
			Message:     fmt.Sprintf("Kubernetes Ingress %q (namespace %q) lacks rate-limiting or WAF annotations", safeName, safeNS),
			Remediation: "Add ingress rate-limiting or WAF annotations (e.g. `nginx.ingress.kubernetes.io/limit-rps`, enforcing ModSecurity with `SecRuleEngine On` + OWASP CRS/rules, `alb.ingress.kubernetes.io/wafv2-acl-arn`, a resolved Traefik `rateLimit` `Middleware` CRD via `traefik.ingress.kubernetes.io/router.middlewares`, or `haproxy.org/rate-limit-requests`).",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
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
				Posture:     model.PostureQuantumVulnerable,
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
				Posture:     model.PostureQuantumVulnerable,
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
				Posture:     model.PostureQuantumVulnerable,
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
				Posture:     model.PostureQuantumVulnerable,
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
				Posture:     model.PostureQuantumVulnerable,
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
					Posture:     model.PostureQuantumVulnerable,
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

// --- CloudFormation Pillar 1: WAF & Rate-Limiting (YAML & JSON) ---

func scanCFNYAMLEdgeHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	scanCFNYAMLEdgeHardeningWithResourceTypes(relPath, docs, nil, exempts, fp, isTest)
}

func cfnResNodeHasEdgeTarget(resNode *yaml.Node) bool {
	if resNode == nil || resNode.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(resNode.Content); i += 2 {
		rb := resolveYAMLAlias(resNode.Content[i+1])
		if rb == nil || rb.Kind != yaml.MappingNode {
			continue
		}
		tv, ok := yamlPlainStringScalar(yamlMappingValue(rb, "Type"))
		if !ok {
			continue
		}
		switch {
		case strings.EqualFold(tv, "AWS::WAFv2::WebACLAssociation"),
			strings.EqualFold(tv, "AWS::ElasticLoadBalancingV2::LoadBalancer"),
			strings.EqualFold(tv, "AWS::CloudFront::Distribution"),
			strings.EqualFold(tv, "AWS::ApiGateway::Stage"),
			strings.EqualFold(tv, "AWS::ApiGatewayV2::Stage"):
			return true
		}
	}
	return false
}

func scanCFNYAMLEdgeHardeningWithResourceTypes(relPath string, docs []*yaml.Node, extraResTypes map[string]string, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	type docResult struct {
		findings   []model.Finding
		controls   []string
		hasMissing bool
	}
	var results []docResult
	anyBudgetExceeded := false

	for docIdx, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		resNode := yamlMappingValue(root, "Resources")
		if resNode == nil || resNode.Kind != yaml.MappingNode || !cfnResNodeHasEdgeTarget(resNode) {
			continue
		}
		docAllowPositive := !yamlNodeHasDuplicateKeys(root)
		budget := &cfnEdgeBudget{
			dupCache: map[*yaml.Node]bool{root: !docAllowPositive},
		}
		docWAFACLs := collectCFNDocWAFACLs(root, docAllowPositive, budget)
		var docMappings *cfnDocMappings
		var docWAFTargets map[string]bool
		if !budget.isExceeded() {
			docMappings = collectCFNDocMappingsWithExtraResources(root, extraResTypes, budget)
		}
		if !budget.isExceeded() {
			docWAFTargets = collectCFNDocWAFTargets(root, docAllowPositive, docWAFACLs, docMappings, budget)
		}

		var docFP model.FilePosture
		for i := 0; i+1 < len(resNode.Content) && !budget.isExceeded(); i += 2 {
			if !budget.consume() {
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
			condState := evalCFNYAMLResourceCondition(root, resBody)
			allowPositive := docAllowPositive && cfnCondAllowsPositive(condState)
			lineNo := maxLine(typeNode.Line, resBody.Line)

			switch {
			case strings.EqualFold(typeVal, "AWS::WAFv2::WebACLAssociation"):
				if yamlMappingValue(resBody, "Condition") == nil && allowPositive && props != nil {
					resArn := yamlMappingValue(props, "ResourceArn")
					webACL := yamlMappingValue(props, "WebACLArn")
					if yamlHasNonEmptyValue(resArn) && !cfnYAMLNodeHasIfIntrinsic(resArn, 0, budget) &&
						!cfnYAMLNodeHasNoValue(resArn, 0, budget) && cfnHasValidWebACLNodeInDoc(webACL, docWAFACLs, docMappings, budget) &&
						!budget.isExceeded() {
						target := canonicalCFNYAMLNodeTarget(resArn, 0, budget)
						if !budget.isExceeded() {
							docFP.Hardening.AddWAFControl("cfn-waf-assoc:" + resName + ":" + target)
						}
					}
				}

			case strings.EqualFold(typeVal, "AWS::ElasticLoadBalancingV2::LoadBalancer"):
				if props != nil {
					if lbType, hasType := yamlPlainStringScalar(yamlMappingValue(props, "Type")); hasType && !strings.EqualFold(lbType, "application") {
						continue
					}
					if scheme, hasScheme := yamlPlainStringScalar(yamlMappingValue(props, "Scheme")); hasScheme && strings.EqualFold(scheme, "internal") {
						continue
					}
				}
				if docWAFTargets[strings.ToLower(resName)] {
					if allowPositive {
						docFP.Hardening.AddWAFControl("cfn-waf:" + resName)
					}
					continue
				}
				docFP.Hardening.HasMissingWAFOrRateLimit = true
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, resKeyNode.Line)
				safeRes := sanitizeFindingText(resName)
				docFP.Findings = append(docFP.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "cfn-alb-waf:"+resName),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("CloudFormation internet-facing LoadBalancer %q lacks an `AWS::WAFv2::WebACLAssociation`", safeRes),
					Remediation: "Associate a WAFv2 Web ACL with `AWS::WAFv2::WebACLAssociation` referencing this LoadBalancer, or set `Scheme: internal` if private.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})

			case strings.EqualFold(typeVal, "AWS::CloudFront::Distribution"):
				var webACL *yaml.Node
				if props != nil {
					if distCfg := yamlMappingValue(props, "DistributionConfig"); distCfg != nil && distCfg.Kind == yaml.MappingNode {
						webACL = yamlMappingValue(distCfg, "WebACLId")
					}
					if webACL == nil {
						webACL = yamlMappingValue(props, "WebACLId")
					}
				}
				if cfnHasValidWebACLNodeInDoc(webACL, docWAFACLs, docMappings, budget) && !budget.isExceeded() {
					if allowPositive {
						docFP.Hardening.AddWAFControl("cfn-waf:" + resName)
					}
					continue
				}
				if budget.isExceeded() {
					break
				}
				docFP.Hardening.HasMissingWAFOrRateLimit = true
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, resKeyNode.Line)
				safeRes := sanitizeFindingText(resName)
				docFP.Findings = append(docFP.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "cfn-cloudfront-waf:"+resName),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("CloudFormation AWS::CloudFront::Distribution %q omits `DistributionConfig.WebACLId`", safeRes),
					Remediation: "Set `DistributionConfig.WebACLId` to an AWS WAFv2 Web ACL ARN.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})

			case strings.EqualFold(typeVal, "AWS::ApiGateway::Stage"), strings.EqualFold(typeVal, "AWS::ApiGatewayV2::Stage"):
				hasThrottle := cfnStageHasThrottle(props, budget)
				if budget.isExceeded() {
					break
				}
				if hasThrottle || docWAFTargets[strings.ToLower(resName)] {
					if allowPositive {
						docFP.Hardening.AddWAFControl("cfn-waf:" + resName)
					}
					continue
				}
				docFP.Hardening.HasMissingWAFOrRateLimit = true
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, resKeyNode.Line)
				safeType := sanitizeFindingText(typeVal)
				safeRes := sanitizeFindingText(resName)
				docFP.Findings = append(docFP.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "cfn-apigw-stage-waf:"+resName),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("CloudFormation %s %q lacks throttling settings or WAFv2 association", safeType, safeRes),
					Remediation: "Configure `MethodSettings` (`ThrottlingRateLimit` / `ThrottlingBurstLimit`) or `DefaultRouteSettings`, or attach an `AWS::WAFv2::WebACLAssociation`.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}
		}

		if budget.isExceeded() {
			anyBudgetExceeded = true
			lineNo := maxLine(root.Line, 1)
			exempt, exemptNote := lookupExemptionLines(exempts, lineNo, lineNo)
			results = append(results, docResult{
				hasMissing: true,
				findings: []model.Finding{{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("cfn-yaml-budget-exceeded:%d", docIdx+1)),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("CloudFormation YAML document #%d exceeds maximum node traversal budget (%d visits); failing closed on WAF/rate-limiting verification", docIdx+1, maxScannerYAMLNodeVisits),
					Remediation: "Remove deeply nested or exponentially expanding YAML anchors/aliases so CloudFormation WAF and throttling resources can be statically verified.",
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
			findings:   docFP.Findings,
			controls:   docFP.Hardening.WAFControls,
			hasMissing: docFP.Hardening.HasMissingWAFOrRateLimit,
		})
	}

	for _, r := range results {
		fp.Findings = append(fp.Findings, r.findings...)
		if r.hasMissing {
			fp.Hardening.HasMissingWAFOrRateLimit = true
		}
		if !anyBudgetExceeded {
			for _, ctrl := range r.controls {
				fp.Hardening.AddWAFControl(ctrl)
			}
		}
	}
}

func cfnStageHasThrottle(props *yaml.Node, budget *cfnEdgeBudget) bool {
	if props == nil || props.Kind != yaml.MappingNode || !budget.consume() {
		return false
	}
	if ms := yamlMappingValue(props, "MethodSettings"); ms != nil && ms.Kind == yaml.SequenceNode {
		for _, elem := range ms.Content {
			if !budget.consume() {
				return false
			}
			m := resolveYAMLAlias(elem)
			if m == nil || m.Kind != yaml.MappingNode {
				continue
			}
			if v, ok := yamlPlainFloatScalar(yamlMappingValue(m, "ThrottlingRateLimit")); ok && v > 0 {
				return true
			}
			if v, ok := yamlPlainFloatScalar(yamlMappingValue(m, "ThrottlingBurstLimit")); ok && v > 0 {
				return true
			}
		}
	}
	if drs := yamlMappingValue(props, "DefaultRouteSettings"); drs != nil && drs.Kind == yaml.MappingNode {
		if v, ok := yamlPlainFloatScalar(yamlMappingValue(drs, "ThrottlingRateLimit")); ok && v > 0 {
			return true
		}
		if v, ok := yamlPlainFloatScalar(yamlMappingValue(drs, "ThrottlingBurstLimit")); ok && v > 0 {
			return true
		}
	}
	return false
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
