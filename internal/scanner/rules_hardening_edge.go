package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	crossplane "github.com/nginxinc/nginx-go-crossplane"
	"github.com/odvcencio/gotreesitter"
	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const maxHardeningYAMLDepth = 64

var (
	reCFNSubVar          = regexp.MustCompile(`\$\{([A-Za-z0-9_:-]+(?:\.[A-Za-z0-9_]+)?)\}`)
	reAWSWAFv2ACLARN     = regexp.MustCompile(`^arn:aws(?:-[a-z0-9-]+)?:wafv2:[a-z0-9-]+:[0-9]{12}:(?:regional|global)/webacl/[^/\s]+/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reAWSWAFClassicACLID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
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

// hardeningWAFIndex stores module-scoped Terraform WAFv2 ACL enforcement definitions,
// WAFv2 associations, and API Gateway throttling associations so external ALBs,
// CloudFront distributions, and API Gateway stages are accurately evaluated across
// sibling .tf files within the same Terraform module directory.
type hardeningWAFIndex struct {
	tfWAFACLs         map[tfWAFACLKey]bool       // (moduleDir, exactResName) -> hasEnforcement (>=1 rule or default_action.block)
	tfWAFTargets      map[tfModuleTargetKey]bool // (moduleDir, resType, exactResName)
	tfThrottleTargets map[tfModuleTargetKey]bool // (moduleDir, resType, exactResName) with method_settings/usage_plan throttling
	tfCrossFiles      map[string]bool            // .tf files participating in module-local WAF/throttling associations
}

func newHardeningWAFIndex() *hardeningWAFIndex {
	return &hardeningWAFIndex{
		tfWAFACLs:         make(map[tfWAFACLKey]bool),
		tfWAFTargets:      make(map[tfModuleTargetKey]bool),
		tfThrottleTargets: make(map[tfModuleTargetKey]bool),
		tfCrossFiles:      make(map[string]bool),
	}
}

func tfModuleDir(relPath string) string {
	return path.Dir(filepath.ToSlash(relPath))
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
	root     *gotreesitter.Node
	lang     *gotreesitter.Language
	src      []byte
}

func collectRepoWAFAssociations(files map[string][]byte) *hardeningWAFIndex {
	idx := newHardeningWAFIndex()
	var parsed []parsedTFWAFFile
	for rel, data := range files {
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
			root:     tree.RootNode(),
			lang:     lang,
			src:      stripped,
		})
	}
	// Pass 1: index all in-module aws_wafv2_web_acl definitions before resolving associations
	// so cross-file decoy ACLs are detected regardless of map iteration order.
	for _, pf := range parsed {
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
	collectTFWAFACLsFromRoot(relPath, root, lang, src, idx)
	collectTFWAFAssociationsOnlyFromRoot(relPath, root, lang, src, idx)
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
		case "aws_cloudfront_distribution":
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
	localExprs := collectTFLocalExprs(root, lang, src)
	fileVars := collectTFFileVariables(root, lang, src)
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
		v, ok := hclEvalStaticNumber(attr.expr, lang, src)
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

func collectTFLocalExprs(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) map[string]*gotreesitter.Node {
	if root == nil {
		return nil
	}
	var out map[string]*gotreesitter.Node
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
					out = make(map[string]*gotreesitter.Node)
				}
				out[attrName] = exprNode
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

		if typeAttrs := hclBodyAttrs(blkBody, lang, src, "type"); len(typeAttrs) > 0 {
			if len(typeAttrs) != 1 {
				continue
			}
			typeText := strings.Trim(strings.TrimSpace(typeAttrs[0].expr.Text(src)), `"`)
			if typeText != "string" && typeText != "any" {
				continue
			}
		}

		nullableAttrs := hclBodyAttrs(blkBody, lang, src, "nullable")
		if len(nullableAttrs) != 1 {
			continue
		}
		nullableVal, okNullable := hclExprStaticBool(nullableAttrs[0].expr, lang, src)
		if !okNullable || nullableVal {
			continue
		}

		defaultAttrs := hclBodyAttrs(blkBody, lang, src, "default")
		if len(defaultAttrs) != 1 {
			continue
		}
		defStr, okDef := hclExprStaticString(defaultAttrs[0].expr, lang, src)
		if !okDef {
			continue
		}
		trimmedDef := strings.TrimSpace(defStr)
		if trimmedDef == "" || strings.EqualFold(trimmedDef, "null") {
			continue
		}
		if out == nil {
			out = make(map[string]string)
		}
		out[varName] = trimmedDef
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

func nonEmptyAnyScalar(string) bool {
	return true
}

func hclExprIsUnconditionalNonEmpty(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, localExprs map[string]*gotreesitter.Node, fileVars map[string]string, depth int) bool {
	return hclExprIsUnconditionalNonEmptyCheck(expr, lang, src, localExprs, fileVars, nil, depth)
}

func hclExprIsUnconditionalNonEmptyCheck(
	expr *gotreesitter.Node,
	lang *gotreesitter.Language,
	src []byte,
	localExprs map[string]*gotreesitter.Node,
	fileVars map[string]string,
	strCheck func(string) bool,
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
		if trimmed == "" || strings.EqualFold(trimmed, "null") {
			return false
		}
		if strCheck != nil {
			return strCheck(trimmed)
		}
		return true
	}
	switch n.Type(lang) {
	case "for_expr":
		return false
	case "collection_value":
		if n.NamedChildCount() == 1 {
			return hclExprIsUnconditionalNonEmptyCheck(n.NamedChild(0), lang, src, localExprs, fileVars, strCheck, depth+1)
		}
		return false
	case "tuple":
		if strCheck != nil {
			return false
		}
		validElems := 0
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			t := ch.Type(lang)
			if t == "tuple_start" || t == "tuple_end" {
				continue
			}
			if hclExprIsUnconditionalNonEmptyCheck(ch, lang, src, localExprs, fileVars, nil, depth+1) {
				validElems++
			}
		}
		return validElems > 0
	case "object":
		if strCheck != nil {
			return false
		}
		return hclExprIsStaticNonEmptyCollection(n, lang, src)
	case "function_call":
		fnName, args, ok := hclFunctionCallNameAndArgs(n, lang, src)
		if !ok {
			return false
		}
		switch fnName {
		case "toset", "tolist", "tomap":
			if strCheck != nil || len(args) != 1 {
				return false
			}
			return hclExprIsUnconditionalNonEmptyCheck(args[0], lang, src, localExprs, fileVars, nil, depth+1)
		case "try", "coalesce", "coalescelist":
			if len(args) == 0 {
				return false
			}
			for _, arg := range args {
				if !hclExprIsUnconditionalNonEmptyCheck(arg, lang, src, localExprs, fileVars, strCheck, depth+1) {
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
		case "local":
			if localExprs == nil || len(parts) < 2 {
				return false
			}
			targetExpr, exists := localExprs[parts[1]]
			if !exists {
				return false
			}
			if len(parts) > 2 {
				nested, found := hclLookupObjectAttrExpr(targetExpr, lang, src, parts[2:])
				if !found {
					return false
				}
				targetExpr = nested
			}
			return hclExprIsUnconditionalNonEmptyCheck(targetExpr, lang, src, localExprs, fileVars, strCheck, depth+1)
		case "var":
			if len(parts) != 2 || fileVars == nil {
				return false
			}
			defVal, proven := fileVars[parts[1]]
			if !proven {
				return false
			}
			if strCheck != nil {
				return strCheck(defVal)
			}
			return true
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
		if hclExprIsUnconditionalNonEmpty(a.expr, lang, src, nil, nil, 0) {
			return true
		}
	}
	return false
}

func hclBodyHasUnconditionalNonEmptyScalarAttr(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string, localExprs map[string]*gotreesitter.Node, fileVars map[string]string) bool {
	for _, a := range hclBodyAttrs(body, lang, src, name) {
		if hclExprIsUnconditionalNonEmptyCheck(a.expr, lang, src, localExprs, fileVars, nonEmptyAnyScalar, 0) {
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
	localExprs map[string]*gotreesitter.Node,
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
			targetExpr, exists := localExprs[parts[1]]
			if !exists {
				return false
			}
			if len(parts) > 2 {
				nested, found := hclLookupObjectAttrExpr(targetExpr, lang, src, parts[2:])
				if !found {
					return false
				}
				targetExpr = nested
			}
			return hclExprIsValidWebACLAttr(targetExpr, lang, src, relPath, localExprs, fileVars, wafIdx, allowClassicID, depth+1)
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
			return len(parts) >= 4 && isTFProviderResourceType(parts[1])
		default:
			if len(parts) < 3 || !isTFProviderResourceType(parts[0]) {
				return false
			}
			if parts[0] == "aws_wafv2_web_acl" {
				if parts[2] != "arn" && (!allowClassicID || parts[2] != "id") {
					return false
				}
				if wafIdx != nil && wafIdx.isInModuleWAFACLDecoy(relPath, parts[1]) {
					return false
				}
			}
			return true
		}
	}
	return false
}

func hclBodyHasUnconditionalWebACLARNAttr(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, relPath string, localExprs map[string]*gotreesitter.Node, fileVars map[string]string, wafIdx *hardeningWAFIndex) bool {
	for _, a := range hclBodyAttrs(body, lang, src, "web_acl_arn") {
		if hclExprIsValidWebACLAttr(a.expr, lang, src, relPath, localExprs, fileVars, wafIdx, false, 0) {
			return true
		}
	}
	return false
}

func hclBodyHasUnconditionalWebACLIDAttr(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, relPath string, localExprs map[string]*gotreesitter.Node, fileVars map[string]string, wafIdx *hardeningWAFIndex) bool {
	for _, a := range hclBodyAttrs(body, lang, src, "web_acl_id") {
		if hclExprIsValidWebACLAttr(a.expr, lang, src, relPath, localExprs, fileVars, wafIdx, true, 0) {
			return true
		}
	}
	return false
}

func isAWSARNLiteral(raw string) bool {
	s := strings.TrimSpace(raw)
	return strings.HasPrefix(s, "arn:aws") && strings.Count(s, ":") >= 5
}

func hclExprNormalizedResourceARNTarget(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, localExprs map[string]*gotreesitter.Node, fileVars map[string]string, depth int) (string, bool) {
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
		targetExpr, exists := localExprs[parts[1]]
		if !exists {
			return "", false
		}
		if len(parts) > 2 {
			nested, found := hclLookupObjectAttrExpr(targetExpr, lang, src, parts[2:])
			if !found {
				return "", false
			}
			targetExpr = nested
		}
		return hclExprNormalizedResourceARNTarget(targetExpr, lang, src, localExprs, fileVars, depth+1)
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

func extractNormalizedTFResourceARNTarget(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, localExprs map[string]*gotreesitter.Node, fileVars map[string]string) (string, bool) {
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
	localExprs map[string]*gotreesitter.Node,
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
		targetExpr, exists := localExprs[parts[1]]
		if !exists {
			return "", "", false
		}
		if len(parts) > 2 {
			nested, found := hclLookupObjectAttrExpr(targetExpr, lang, src, parts[2:])
			if !found {
				return "", "", false
			}
			targetExpr = nested
		}
		return extractUnconditionalTFResourceTarget(targetExpr, lang, src, localExprs, allowedType, allowedAttr, depth+1)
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

func cfnYAMLNodeHasNoValue(node *yaml.Node, depth int) bool {
	node = resolveYAMLAlias(node)
	if node == nil || depth > maxHardeningYAMLDepth {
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
			if cfnYAMLNodeHasNoValue(node.Content[i+1], depth+1) {
				return true
			}
		}
	case yaml.SequenceNode:
		for _, ch := range node.Content {
			if cfnYAMLNodeHasNoValue(ch, depth+1) {
				return true
			}
		}
	case yaml.ScalarNode, yaml.DocumentNode, yaml.AliasNode:
	}
	return false
}

func yamlMappingHasActiveCFNKey(m *yaml.Node, key string) bool {
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	v := resolveYAMLAlias(yamlMappingValue(m, key))
	return v != nil && !isYAMLNullScalar(v) && !cfnYAMLNodeHasNoValue(v, 0)
}

func cfnWAFv2RuleIsEnforcing(ruleMap *yaml.Node) bool {
	ruleMap = resolveYAMLAlias(ruleMap)
	if ruleMap == nil || ruleMap.Kind != yaml.MappingNode {
		return false
	}
	if oa := resolveYAMLAlias(yamlMappingValue(ruleMap, "OverrideAction")); oa != nil && oa.Kind == yaml.MappingNode {
		if yamlMappingHasActiveCFNKey(oa, "Count") {
			return false
		}
		if yamlMappingHasActiveCFNKey(oa, "None") {
			return true
		}
	}
	if act := resolveYAMLAlias(yamlMappingValue(ruleMap, "Action")); act != nil && act.Kind == yaml.MappingNode {
		if yamlMappingHasActiveCFNKey(act, "Count") || yamlMappingHasActiveCFNKey(act, "Allow") {
			return false
		}
		if yamlMappingHasActiveCFNKey(act, "Block") ||
			yamlMappingHasActiveCFNKey(act, "Captcha") ||
			yamlMappingHasActiveCFNKey(act, "Challenge") {
			return true
		}
	}
	return false
}

func cfnWAFv2WebACLHasEnforcement(resBody *yaml.Node) bool {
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
		if yamlMappingHasActiveCFNKey(da, "Block") {
			return true
		}
	}
	if rules := resolveYAMLAlias(yamlMappingValue(props, "Rules")); rules != nil && rules.Kind == yaml.SequenceNode {
		for _, elem := range rules.Content {
			if cfnWAFv2RuleIsEnforcing(elem) {
				return true
			}
		}
	}
	return false
}

func collectCFNDocWAFACLs(root *yaml.Node) map[string]bool {
	if root == nil || root.Kind != yaml.MappingNode {
		return nil
	}
	resNode := yamlMappingValue(root, "Resources")
	if resNode == nil || resNode.Kind != yaml.MappingNode {
		return nil
	}
	docAllow := !yamlNodeHasDuplicateKeys(root)
	acls := make(map[string]bool)
	for i := 0; i+1 < len(resNode.Content); i += 2 {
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
		enforcing := docAllow && cfnWAFv2WebACLHasEnforcement(rb)
		if _, exists := acls[key]; exists {
			acls[key] = false
		} else {
			acls[key] = enforcing
		}
	}
	return acls
}

func cfnHasValidWebACLNodeInDoc(node *yaml.Node, docWAFACLs map[string]bool) bool {
	node = resolveYAMLAlias(node)
	if !yamlHasNonEmptyValue(node) || cfnYAMLNodeHasIfIntrinsic(node, 0) || cfnYAMLNodeHasNoValue(node, 0) {
		return false
	}
	if len(docWAFACLs) > 0 {
		for _, ref := range extractCFNReferencedLogicalIDs(node, 0) {
			if enforcing, defined := docWAFACLs[strings.ToLower(ref)]; defined && !enforcing {
				return false
			}
		}
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if strings.HasPrefix(node.Tag, "!") && !strings.HasPrefix(node.Tag, "!!") {
			return strings.TrimSpace(node.Value) != ""
		}
		if node.Tag != "" && node.Tag != "!!str" {
			return false
		}
		raw := strings.TrimSpace(node.Value)
		return isValidAWSWAFv2ACLARN(raw) || isValidAWSWAFClassicACLID(raw)
	case yaml.MappingNode:
		return len(node.Content) > 0
	case yaml.SequenceNode:
		return strings.HasPrefix(node.Tag, "!") && !strings.HasPrefix(node.Tag, "!!") && len(node.Content) > 0
	default:
		return false
	}
}

func canonicalCFNYAMLNodeTarget(node *yaml.Node, depth int) string {
	node = resolveYAMLAlias(node)
	if node == nil || depth > maxHardeningYAMLDepth {
		return ""
	}
	switch node.Tag {
	case "!Ref":
		return "ref(" + strings.TrimSpace(node.Value) + ")"
	case "!GetAtt":
		if node.Kind == yaml.ScalarNode {
			return "getatt(" + strings.TrimSpace(node.Value) + ")"
		}
		if node.Kind == yaml.SequenceNode {
			parts := make([]string, 0, len(node.Content))
			for _, el := range node.Content {
				if s, ok := yamlPlainStringScalar(el); ok {
					parts = append(parts, strings.TrimSpace(s))
				}
			}
			return "getatt(" + strings.Join(parts, ".") + ")"
		}
	case "!ImportValue":
		return "import(" + canonicalCFNYAMLNodeTarget(&yaml.Node{Kind: node.Kind, Value: node.Value, Content: node.Content}, depth+1) + ")"
	case "!Sub":
		if node.Kind == yaml.ScalarNode {
			return "sub(" + strings.TrimSpace(node.Value) + ")"
		}
		if node.Kind == yaml.SequenceNode && len(node.Content) == 2 {
			return "sub(" + canonicalCFNYAMLNodeTarget(node.Content[0], depth+1) + "," + canonicalCFNYAMLNodeTarget(node.Content[1], depth+1) + ")"
		}
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if strings.HasPrefix(node.Tag, "!") && !strings.HasPrefix(node.Tag, "!!") {
			return node.Tag + "(" + strings.TrimSpace(node.Value) + ")"
		}
		return strings.TrimSpace(node.Value)
	case yaml.MappingNode:
		if len(node.Content) == 2 {
			k := resolveYAMLAlias(node.Content[0])
			v := resolveYAMLAlias(node.Content[1])
			if k != nil && k.Kind == yaml.ScalarNode && v != nil {
				switch k.Value {
				case "Ref":
					if s, ok := yamlPlainStringScalar(v); ok {
						return "ref(" + strings.TrimSpace(s) + ")"
					}
				case "Fn::GetAtt":
					if s, ok := yamlPlainStringScalar(v); ok {
						return "getatt(" + strings.TrimSpace(s) + ")"
					}
					if v.Kind == yaml.SequenceNode {
						parts := make([]string, 0, len(v.Content))
						for _, el := range v.Content {
							if s, ok := yamlPlainStringScalar(el); ok {
								parts = append(parts, strings.TrimSpace(s))
							}
						}
						return "getatt(" + strings.Join(parts, ".") + ")"
					}
				case "Fn::ImportValue":
					return "import(" + canonicalCFNYAMLNodeTarget(v, depth+1) + ")"
				case "Fn::Sub":
					if s, ok := yamlPlainStringScalar(v); ok {
						return "sub(" + strings.TrimSpace(s) + ")"
					}
					if v.Kind == yaml.SequenceNode && len(v.Content) == 2 {
						return "sub(" + canonicalCFNYAMLNodeTarget(v.Content[0], depth+1) + "," + canonicalCFNYAMLNodeTarget(v.Content[1], depth+1) + ")"
					}
				}
			}
		}
		pairs := make([]string, 0, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			kv := ""
			if k != nil {
				kv = strings.TrimSpace(k.Value)
			}
			pairs = append(pairs, kv+"="+canonicalCFNYAMLNodeTarget(node.Content[i+1], depth+1))
		}
		sort.Strings(pairs)
		return "{" + strings.Join(pairs, ",") + "}"
	case yaml.SequenceNode:
		elems := make([]string, 0, len(node.Content))
		for _, ch := range node.Content {
			elems = append(elems, canonicalCFNYAMLNodeTarget(ch, depth+1))
		}
		prefix := ""
		if strings.HasPrefix(node.Tag, "!") && !strings.HasPrefix(node.Tag, "!!") {
			prefix = node.Tag
		}
		return prefix + "[" + strings.Join(elems, ",") + "]"
	case yaml.DocumentNode:
		if len(node.Content) > 0 {
			return canonicalCFNYAMLNodeTarget(node.Content[0], depth+1)
		}
	case yaml.AliasNode:
	}
	return ""
}

// collectCFNDocWAFTargets collects unconditional AWS::WAFv2::WebACLAssociation targets
// strictly within a single CloudFormation YAML/JSON document. Associations that declare
// a Condition key, conditional Fn::If target, AWS::NoValue, invalid literal WebACLArn,
// or decoy in-template AWS::WAFv2::WebACL are never credited.
func collectCFNDocWAFTargets(root *yaml.Node, docWAFACLs map[string]bool) map[string]bool {
	if root == nil || root.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(root) {
		return nil
	}
	resNode := yamlMappingValue(root, "Resources")
	if resNode == nil || resNode.Kind != yaml.MappingNode {
		return nil
	}
	targets := make(map[string]bool)
	for i := 0; i+1 < len(resNode.Content); i += 2 {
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
		if !cfnHasValidWebACLNodeInDoc(webACL, docWAFACLs) || !yamlHasNonEmptyValue(resArn) || cfnYAMLNodeHasNoValue(resArn, 0) {
			continue
		}
		if cfnYAMLNodeHasIfIntrinsic(resArn, 0) {
			continue
		}
		for _, target := range extractCFNReferencedLogicalIDs(resArn, 0) {
			targets[strings.ToLower(target)] = true
		}
	}
	return targets
}

func cfnYAMLNodeHasIfIntrinsic(node *yaml.Node, depth int) bool {
	node = resolveYAMLAlias(node)
	if node == nil || depth > maxHardeningYAMLDepth {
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
			if cfnYAMLNodeHasIfIntrinsic(node.Content[i+1], depth+1) {
				return true
			}
		}
	case yaml.SequenceNode:
		for _, ch := range node.Content {
			if cfnYAMLNodeHasIfIntrinsic(ch, depth+1) {
				return true
			}
		}
	case yaml.ScalarNode, yaml.DocumentNode, yaml.AliasNode:
	}
	return false
}

func extractCFNSubWithMapLogicalIDs(tmpl string, varMapNode *yaml.Node, depth int) []string {
	var localVars map[string]*yaml.Node
	if varMapNode != nil {
		vm := resolveYAMLAlias(varMapNode)
		if vm == nil || vm.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(vm) {
			return nil
		}
		localVars = make(map[string]*yaml.Node, len(vm.Content)/2)
		for i := 0; i+1 < len(vm.Content); i += 2 {
			k := resolveYAMLAlias(vm.Content[i])
			if k == nil || k.Kind != yaml.ScalarNode {
				continue
			}
			localVars[strings.TrimSpace(k.Value)] = vm.Content[i+1]
		}
	}

	var out []string
	for _, m := range reCFNSubVar.FindAllStringSubmatch(tmpl, -1) {
		rawExpr := strings.TrimSpace(m[1])
		if rawExpr == "" || strings.HasPrefix(rawExpr, "AWS::") {
			continue
		}
		if localVars != nil {
			if boundNode, shadowed := localVars[rawExpr]; shadowed {
				// Shadowed local variable: only credit logical IDs referenced by the bound value,
				// NEVER the shadowed placeholder name itself, and ignore unreferenced map entries.
				out = append(out, extractCFNReferencedLogicalIDs(boundNode, depth+1)...)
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

func extractCFNSelectLogicalIDs(seq []*yaml.Node, depth int) []string {
	if len(seq) != 2 {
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
	return extractCFNReferencedLogicalIDs(listNode.Content[idx], depth+1)
}

func extractCFNJoinLogicalIDs(seq []*yaml.Node, depth int) []string {
	if len(seq) != 2 {
		return nil
	}
	listNode := resolveYAMLAlias(seq[1])
	if listNode == nil || listNode.Kind != yaml.SequenceNode {
		return nil
	}
	var out []string
	for _, elem := range listNode.Content {
		out = append(out, extractCFNReferencedLogicalIDs(elem, depth+1)...)
	}
	return out
}

func extractCFNReferencedLogicalIDs(node *yaml.Node, depth int) []string {
	node = resolveYAMLAlias(node)
	if node == nil || depth > maxHardeningYAMLDepth {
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
			return extractCFNSubWithMapLogicalIDs(node.Value, nil, depth)
		}
		if node.Kind == yaml.SequenceNode && len(node.Content) == 2 {
			if s, ok := yamlPlainStringScalar(node.Content[0]); ok {
				return extractCFNSubWithMapLogicalIDs(s, node.Content[1], depth)
			}
		}
		return nil
	case "!Select":
		if node.Kind == yaml.SequenceNode {
			return extractCFNSelectLogicalIDs(node.Content, depth)
		}
		return nil
	case "!Join":
		if node.Kind == yaml.SequenceNode {
			return extractCFNJoinLogicalIDs(node.Content, depth)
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
			return extractCFNSubWithMapLogicalIDs(s, nil, depth)
		}
		if v.Kind == yaml.SequenceNode && len(v.Content) == 2 {
			if s, ok := yamlPlainStringScalar(v.Content[0]); ok {
				return extractCFNSubWithMapLogicalIDs(s, v.Content[1], depth)
			}
		}
	case "Fn::Select":
		if v.Kind == yaml.SequenceNode {
			return extractCFNSelectLogicalIDs(v.Content, depth)
		}
	case "Fn::Join":
		if v.Kind == yaml.SequenceNode {
			return extractCFNJoinLogicalIDs(v.Content, depth)
		}
	}
	return out
}

// scanHardeningFile dispatches Pillars 1 (WAF/rate-limit), 4 (Access/Zero-Trust/mTLS),
// and 5 (API Schema enforcement) over a single file's bytes.
func scanHardeningFile(relPath string, data []byte, lines []string, fp *model.FilePosture, wafIdx *hardeningWAFIndex) {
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
		scanTerraformAccessHardening(relPath, root, lang, stripped, exempts, fp, isTest, allowPositive)
		scanTerraformAPIHardening(relPath, root, lang, stripped, exempts, fp, isTest, allowPositive)

	case ext == ".yaml" || ext == ".yml":
		docs, err := parseHardeningStructuredDocs(relPath, stripped)
		if err != nil {
			if json.Valid(stripped) {
				emitUnverifiableJSONHardeningFindings(relPath, stripped, exempts, fp, isTest)
			}
			return
		}
		scanCFNYAMLEdgeHardening(relPath, docs, exempts, fp, isTest)
		scanCFNYAMLAccessHardening(relPath, docs, exempts, fp, isTest)
		scanCFNYAMLAPIHardening(relPath, docs, exempts, fp, isTest)
		scanEnvoyEdgeHardening(relPath, docs, exempts, fp, isTest)
		scanEnvoyAccessHardening(relPath, docs, exempts, fp, isTest)
		scanTraefikYAMLEdgeHardening(relPath, docs, exempts, fp, isTest)
		scanK8sIngressEdgeHardening(relPath, docs, exempts, fp, isTest)
		scanK8sIngressAccessHardening(relPath, docs, exempts, fp, isTest)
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
			scanCFNYAMLAccessHardening(relPath, docs, exempts, fp, isTest)
			scanCFNYAMLAPIHardening(relPath, docs, exempts, fp, isTest)
		}
		if isEnvoy {
			scanEnvoyEdgeHardening(relPath, docs, exempts, fp, isTest)
			scanEnvoyAccessHardening(relPath, docs, exempts, fp, isTest)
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
			scanNginxAccessHardening(relPath, dirs, parseOK, exempts, fp, isTest)
		case isHAProxyConfig(relPath, stripped):
			scanHAProxyEdgeHardening(relPath, stripped, exempts, fp, isTest)
		case isTraefikHardeningTOML(relPath, stripped):
			scanTraefikTOMLEdgeHardening(relPath, stripped, exempts, fp, isTest)
		}
	}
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
	return false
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
	node = resolveYAMLAlias(node)
	if node == nil || depth > maxHardeningYAMLDepth {
		return false
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			if yamlNodeHasEnvoyHardeningAST(ch, depth+1) {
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
			if yamlNodeHasEnvoyHardeningAST(v, depth+1) {
				return true
			}
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
	return false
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
	// Bracketed IPv6, e.g. [::1]:8080 or [::]:443.
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end > 1 {
			host := s[1:end]
			if addr, err := netip.ParseAddr(host); err == nil {
				return addr.IsLoopback()
			}
		}
		return false
	}
	// Bare IPv6 loopback like ::1:8080 or ::1.
	if strings.HasPrefix(s, "::1") && (len(s) == 3 || s[3] == ':') {
		return true
	}
	// Host:port (e.g. 127.0.0.1:8080) or bare host (127.0.0.1).
	host := s
	if idx := strings.LastIndexByte(s, ':'); idx >= 0 {
		host = s[:idx]
	}
	if host == "" || host == "*" || host == "0.0.0.0" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsLoopback()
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
	var zoneName string
	hasZeroRate := false
	for _, rawArg := range args {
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
			numPart := strings.TrimSuffix(strings.TrimSuffix(rateVal, "r/s"), "r/m")
			if numPart != "" && !parseStrictlyPositiveInt(numPart) {
				hasZeroRate = true
			}
		}
	}
	if zoneName == "" || hasZeroRate {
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
	for _, d := range list {
		if d == nil || d.IsComment() || d.IsBlock() || len(d.Args) == 0 {
			continue
		}
		arg0 := strings.ToLower(strings.TrimSpace(d.Args[0]))
		switch strings.ToLower(d.Directive) {
		case "limit_req":
			zoneName := extractNginxLimitReqZoneArg(d.Args)
			if zoneName != "" && definedZones.reqZones[zoneName] {
				out.hasLimitReq = true
			}
		case "limit_req_dry_run":
			switch arg0 {
			case "on":
				out.limitReqDryRun = true
			case "off":
				out.limitReqDryRun = false
			}
		case "limit_conn":
			zoneName := strings.TrimSpace(d.Args[0])
			if zoneName != "" && definedZones.connZones[zoneName] && len(d.Args) >= 2 && parseStrictlyPositiveInt(d.Args[1]) {
				out.hasLimitConn = true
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

func nginxLocationIsBlockedOrInternal(list crossplane.Directives) bool {
	sawPublicAllow := false
	var allowedCIDRs []string
	for _, d := range list {
		if d == nil || d.IsComment() || d.IsBlock() {
			continue
		}
		switch strings.ToLower(d.Directive) {
		case "internal":
			return true
		case "return":
			if len(d.Args) > 0 {
				switch strings.TrimSpace(d.Args[0]) {
				case "403", "404", "444":
					return true
				}
			}
		case "allow":
			if len(d.Args) > 0 {
				arg0 := strings.TrimSpace(d.Args[0])
				if isPublicCIDR(arg0) || strings.EqualFold(arg0, "all") {
					sawPublicAllow = true
				} else if arg0 != "" {
					allowedCIDRs = append(allowedCIDRs, arg0)
				}
			}
		case "deny":
			if len(d.Args) > 0 && strings.EqualFold(strings.TrimSpace(d.Args[0]), "all") && !sawPublicAllow && !cidrListCoversInternet(allowedCIDRs) {
				return true
			}
		}
	}
	return false
}

func nginxServerHasEffectiveRateLimit(serverBlock crossplane.Directives, serverState nginxRateLimitState, definedZones nginxDefinedLimitZones) bool {
	hasAnyLoc := false
	hasCatchAllLoc := false
	protectedReachable := 0
	unprotectedReachable := 0

	var inspectLocs func(list crossplane.Directives, parentState nginxRateLimitState, topLevel bool)
	inspectLocs = func(list crossplane.Directives, parentState nginxRateLimitState, topLevel bool) {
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
			if nginxLocationIsBlockedOrInternal(d.Block) {
				continue
			}
			locState := parentState.applyScope(d.Block, definedZones)
			if locState.isActive() {
				protectedReachable++
			} else {
				unprotectedReachable++
			}
			inspectLocs(d.Block, locState, false)
		}
	}
	inspectLocs(serverBlock, serverState, true)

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

type haproxySectionBlock struct {
	Kind    string
	Name    string
	Line    int
	Entries []haproxyEntry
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
		tokens, lineOK := tokenizeHAProxyLine(combined)
		if !lineOK {
			parseOK = false
			continue
		}
		if len(tokens) == 0 {
			continue
		}
		first := strings.ToLower(tokens[0])
		if isHAProxySectionKeyword(first) {
			secName := ""
			if len(tokens) > 1 {
				secName = tokens[1]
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
		blocks[curIdx].Entries = append(blocks[curIdx].Entries, haproxyEntry{
			BlockID:   curIdx + 1,
			Section:   blocks[curIdx].Kind,
			Directive: first,
			Args:      tokens[1:],
			Line:      startLine,
		})
	}
	return blocks, parseOK
}

func scanHAProxyEdgeHardening(relPath string, data []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	blocks, parseOK := parseHAProxyBlocks(data)

	// Index stick-tables with explicit `store *_rate(...)` counters by section name.
	namedStickTables := make(map[string]map[string]bool)
	for _, blk := range blocks {
		if blk.Name == "" {
			continue
		}
		for _, e := range blk.Entries {
			if e.Directive != "stick-table" {
				continue
			}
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

	defaultsACLs := make(map[string]haproxyNamedACL)
	for _, blk := range blocks {
		if blk.Kind == "defaults" {
			defaultsACLs = make(map[string]haproxyNamedACL)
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

		localStoredRates := make(map[string]bool)
		sectionACLs := make(map[string]haproxyNamedACL)
		for _, e := range blk.Entries {
			switch e.Directive {
			case "stick-table":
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
		trackedSlots := make(map[int]map[string]bool)
		trackedTables := make(map[string]map[string]bool)

		recordTrackSC := func(slot int, rest []string) {
			tableName, ok := parseHAProxyTrackSCTableIfActive(rest, sectionACLs, defaultsACLs)
			if !ok {
				return
			}
			var stored map[string]bool
			if tableName != "" {
				stored = namedStickTables[tableName]
			} else {
				stored = localStoredRates
			}
			if len(stored) == 0 {
				return
			}
			if trackedSlots[slot] == nil {
				trackedSlots[slot] = make(map[string]bool)
			}
			if trackedTables[tableName] == nil {
				trackedTables[tableName] = make(map[string]bool)
			}
			for r := range stored {
				trackedSlots[slot][r] = true
				trackedTables[tableName][r] = true
			}
		}

		// Pass 1 within section: collect all active track-sc<N> slots and public binds.
		for _, e := range blk.Entries {
			switch e.Directive {
			case "bind":
				if len(e.Args) > 0 && publicBindLine == 0 {
					if pubAddr, hasPub := haproxyFirstPublicBindAddr(e.Args[0]); hasPub {
						publicBindLine = e.Line
						publicBindAddr = pubAddr
					}
				}
			case "http-request":
				if len(e.Args) == 0 {
					continue
				}
				if slot, ok := parseHAProxyTrackSCSlot(strings.ToLower(e.Args[0])); ok {
					recordTrackSC(slot, e.Args[1:])
				}
			case "tcp-request":
				if len(e.Args) < 2 {
					continue
				}
				phase := strings.ToLower(e.Args[0])
				if phase != "content" && phase != "connection" && phase != "session" {
					continue
				}
				if slot, ok := parseHAProxyTrackSCSlot(strings.ToLower(e.Args[1])); ok {
					recordTrackSC(slot, e.Args[2:])
				}
			}
		}

		if publicBindLine == 0 {
			continue
		}

		// Pass 2 within section: verify an enforcing deny/tarpit/reject/silent-drop rule matches
		// a tracked slot + stored rate counter with a valid upper-bound comparator.
		hasRateEnforcedRule := false
		if len(trackedSlots) > 0 {
			for _, e := range blk.Entries {
				switch e.Directive {
				case "http-request":
					if len(e.Args) == 0 {
						continue
					}
					action := strings.ToLower(e.Args[0])
					if action == "deny" || action == "tarpit" || action == "silent-drop" || action == "reject" {
						if haproxyRuleEnforcesRateLimit(e.Args[1:], trackedSlots, trackedTables, namedStickTables, sectionACLs, defaultsACLs) {
							hasRateEnforcedRule = true
						}
					}
				case "tcp-request":
					if len(e.Args) < 2 {
						continue
					}
					phase := strings.ToLower(e.Args[0])
					if phase != "content" && phase != "connection" && phase != "session" {
						continue
					}
					action := strings.ToLower(e.Args[1])
					if action == "reject" || action == "silent-drop" {
						if haproxyRuleEnforcesRateLimit(e.Args[2:], trackedSlots, trackedTables, namedStickTables, sectionACLs, defaultsACLs) {
							hasRateEnforcedRule = true
						}
					}
				}
				if hasRateEnforcedRule {
					break
				}
			}
		}

		name := blk.Name
		if name == "" {
			name = publicBindAddr
		}
		if hasRateEnforcedRule {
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

func parseHAProxyStickTableStoreRate(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	open := strings.IndexByte(s, '(')
	if open <= 0 || !strings.HasSuffix(s, ")") {
		return ""
	}
	period := strings.TrimSpace(s[open+1 : len(s)-1])
	if period == "" || period == "0" || period == "0s" || period == "0ms" || period == "0us" {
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
	slot      int
	tableName string
	rateType  string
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
		if closeIdx < 0 {
			return haproxyRateFetch{}, false
		}
		namePart = strings.ToLower(strings.TrimSpace(tok[:open]))
		argBody = tok[open+1 : open+closeIdx]
	} else {
		if comma := strings.IndexByte(tok, ','); comma >= 0 {
			namePart = strings.ToLower(strings.TrimSpace(tok[:comma]))
		} else {
			namePart = strings.ToLower(tok)
		}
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
		if !isKnownRate(rt) || len(argList) == 0 {
			return haproxyRateFetch{}, false
		}
		slot, err := strconv.Atoi(argList[0])
		if err != nil || slot < 0 {
			return haproxyRateFetch{}, false
		}
		tbl := ""
		if len(argList) >= 2 {
			tbl = argList[1]
		}
		return haproxyRateFetch{usesSlot: true, slot: slot, tableName: tbl, rateType: rt}, true
	}

	// sc<N>_<rate>([<table>])
	if strings.HasPrefix(namePart, "sc") {
		if us := strings.IndexByte(namePart, '_'); us > 2 {
			slotStr := namePart[2:us]
			rt := namePart[us+1:]
			if isKnownRate(rt) {
				if slot, err := strconv.Atoi(slotStr); err == nil && slot >= 0 {
					tbl := ""
					if len(argList) >= 1 {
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
			if isKnownRate(rt) {
				tbl := ""
				if len(argList) >= 1 {
					tbl = argList[0]
				}
				return haproxyRateFetch{usesSlot: false, tableName: tbl, rateType: rt}, true
			}
		}
	}
	return haproxyRateFetch{}, false
}

func (f haproxyRateFetch) matchesTracked(trackedSlots map[int]map[string]bool, trackedTables map[string]map[string]bool, namedStickTables map[string]map[string]bool) bool {
	if f.usesSlot {
		if !trackedSlots[f.slot][f.rateType] {
			return false
		}
		if f.tableName != "" && !namedStickTables[f.tableName][f.rateType] {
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
	op    string // "gt", "ge", "lt", "le", "eq"
	val   int
}

func (p haproxyRatePredicate) isAlwaysTrue() bool {
	return (p.op == "ge" && p.val <= 0) || (p.op == "gt" && p.val < 0)
}

func (p haproxyRatePredicate) isAlwaysFalse() bool {
	return (p.op == "lt" && p.val <= 0) || (p.op == "le" && p.val < 0) || (p.op == "eq" && p.val < 0)
}

func (p haproxyRatePredicate) enforcesUpperBound(inverted bool) bool {
	if !inverted {
		return (p.op == "gt" && p.val >= 0) || (p.op == "ge" && p.val >= 1)
	}
	return (p.op == "lt" && p.val >= 1) || (p.op == "le" && p.val >= 0)
}

func parseHAProxyRatePredicate(tokens []string) (haproxyRatePredicate, bool) {
	if len(tokens) == 0 {
		return haproxyRatePredicate{}, false
	}
	fetch, ok := parseHAProxyRateFetch(tokens[0])
	if !ok {
		return haproxyRatePredicate{}, false
	}
	idx := 1
	for idx < len(tokens) {
		t := strings.TrimSpace(tokens[idx])
		if t == "--" {
			idx++
			break
		}
		if strings.HasPrefix(t, "-") {
			if (t == "-m" || t == "-f") && idx+1 < len(tokens) {
				idx += 2
			} else {
				idx++
			}
			continue
		}
		break
	}
	if idx >= len(tokens) {
		return haproxyRatePredicate{}, false
	}
	op := strings.ToLower(strings.TrimSpace(tokens[idx]))
	switch op {
	case "gt", "ge", "lt", "le", "eq":
		if idx+1 >= len(tokens) {
			return haproxyRatePredicate{}, false
		}
		v, err := strconv.Atoi(strings.TrimSpace(tokens[idx+1]))
		if err != nil {
			return haproxyRatePredicate{}, false
		}
		return haproxyRatePredicate{fetch: fetch, op: op, val: v}, true
	default:
		// HAProxy integer range syntax: "<min>:" (equivalent to ge min) or "0:<max>" / ":<max>" (equivalent to le max).
		if loStr, hiStr, hasColon := strings.Cut(op, ":"); hasColon {
			loStr = strings.TrimSpace(loStr)
			hiStr = strings.TrimSpace(hiStr)
			if hiStr == "" && loStr != "" {
				if lo, err := strconv.Atoi(loStr); err == nil {
					return haproxyRatePredicate{fetch: fetch, op: "ge", val: lo}, true
				}
			}
			if (loStr == "" || loStr == "0") && hiStr != "" {
				if hi, err := strconv.Atoi(hiStr); err == nil {
					return haproxyRatePredicate{fetch: fetch, op: "le", val: hi}, true
				}
			}
		}
	}
	return haproxyRatePredicate{}, false
}

type haproxyNamedACL struct {
	ratePreds   []haproxyRatePredicate
	hasNonRate  bool
	alwaysTrue  bool
	alwaysFalse bool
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
	if pred, ok := parseHAProxyRatePredicate(exprTokens); ok {
		entry.ratePreds = append(entry.ratePreds, pred)
	} else {
		entry.hasNonRate = true
	}
	dst[name] = entry
}

type haproxyCondTerm struct {
	negated    bool
	isAnon     bool
	anonTokens []string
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
		if tok == "||" {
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
			cur = append(cur, haproxyCondTerm{negated: neg, isAnon: true, anonTokens: inner})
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
func haproxyTermConstEval(term haproxyCondTerm, sectionACLs, defaultsACLs map[string]haproxyNamedACL) (bool, bool) {
	if term.isAnon {
		if len(term.anonTokens) == 1 {
			switch strings.ToLower(term.anonTokens[0]) {
			case "always_true":
				return !term.negated, true
			case "always_false":
				return term.negated, true
			}
		}
		if pred, ok := parseHAProxyRatePredicate(term.anonTokens); ok {
			if pred.isAlwaysTrue() {
				return !term.negated, true
			}
			if pred.isAlwaysFalse() {
				return term.negated, true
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
		if !acl.hasNonRate && len(acl.ratePreds) > 0 {
			anyAlwaysTrue := false
			allAlwaysFalse := true
			for _, p := range acl.ratePreds {
				if p.isAlwaysTrue() {
					anyAlwaysTrue = true
				}
				if !p.isAlwaysFalse() {
					allAlwaysFalse = false
				}
			}
			if anyAlwaysTrue {
				return !term.negated, true
			}
			if allAlwaysFalse {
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

func haproxyConditionIsAlwaysFalse(polarity string, condTokens []string, sectionACLs, defaultsACLs map[string]haproxyNamedACL) bool {
	branches := parseHAProxyCondBranches(condTokens)
	if len(branches) == 0 {
		return true
	}
	if polarity == "if" {
		for _, br := range branches {
			branchDead := false
			for _, term := range br {
				if val, isConst := haproxyTermConstEval(term, sectionACLs, defaultsACLs); isConst && !val {
					branchDead = true
					break
				}
			}
			if !branchDead {
				return false
			}
		}
		return true
	}
	// polarity == "unless": rule never runs if ANY OR-branch is unconditionally true.
	for _, br := range branches {
		allTrue := true
		for _, term := range br {
			if val, isConst := haproxyTermConstEval(term, sectionACLs, defaultsACLs); !isConst || !val {
				allTrue = false
				break
			}
		}
		if allTrue {
			return true
		}
	}
	return false
}

func parseHAProxyTrackSCTableIfActive(rest []string, sectionACLs, defaultsACLs map[string]haproxyNamedACL) (string, bool) {
	if len(rest) == 0 {
		return "", false
	}
	firstLower := strings.ToLower(strings.TrimSpace(rest[0]))
	if firstLower == "" || firstLower == "if" || firstLower == "unless" || firstLower == "table" {
		return "", false
	}
	tableName := ""
	for i := 1; i < len(rest); i++ {
		lower := strings.ToLower(strings.TrimSpace(rest[i]))
		switch lower {
		case "table":
			if i+1 < len(rest) {
				tableName = strings.TrimSpace(rest[i+1])
				i++
			}
		case "if", "unless":
			if haproxyConditionIsAlwaysFalse(lower, rest[i+1:], sectionACLs, defaultsACLs) {
				return "", false
			}
			return tableName, true
		}
	}
	return tableName, true
}

func haproxyTermEnforcesRate(
	term haproxyCondTerm,
	ruleInverted bool,
	trackedSlots map[int]map[string]bool,
	trackedTables map[string]map[string]bool,
	namedStickTables map[string]map[string]bool,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
) bool {
	effectiveInverted := ruleInverted != term.negated
	if term.isAnon {
		pred, ok := parseHAProxyRatePredicate(term.anonTokens)
		if !ok {
			return false
		}
		return pred.fetch.matchesTracked(trackedSlots, trackedTables, namedStickTables) &&
			pred.enforcesUpperBound(effectiveInverted)
	}
	acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs)
	if !ok || len(acl.ratePreds) == 0 {
		return false
	}
	if !effectiveInverted {
		// Positive trigger (`if acl` or `unless !acl`): any OR-clause in acl enforcing upper bound triggers denial.
		for _, pred := range acl.ratePreds {
			if pred.fetch.matchesTracked(trackedSlots, trackedTables, namedStickTables) && pred.enforcesUpperBound(false) {
				return true
			}
		}
		return false
	}
	// Negative trigger (`unless acl` or `if !acl`): every OR-clause in acl must fail at high rate.
	if acl.hasNonRate || acl.alwaysTrue {
		return false
	}
	for _, pred := range acl.ratePreds {
		if !pred.fetch.matchesTracked(trackedSlots, trackedTables, namedStickTables) || !pred.enforcesUpperBound(true) {
			return false
		}
	}
	return true
}

func haproxyRuleEnforcesRateLimit(
	ruleRest []string,
	trackedSlots map[int]map[string]bool,
	trackedTables map[string]map[string]bool,
	namedStickTables map[string]map[string]bool,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
) bool {
	condIdx := -1
	polarity := ""
	for i, tok := range ruleRest {
		lower := strings.ToLower(strings.TrimSpace(tok))
		if lower == "if" || lower == "unless" {
			condIdx = i + 1
			polarity = lower
			break
		}
	}
	if condIdx < 0 || condIdx >= len(ruleRest) {
		return false
	}
	condTokens := ruleRest[condIdx:]
	if haproxyConditionIsAlwaysFalse(polarity, condTokens, sectionACLs, defaultsACLs) {
		return false
	}
	branches := parseHAProxyCondBranches(condTokens)
	if len(branches) == 0 {
		return false
	}

	if polarity == "if" {
		for _, br := range branches {
			branchDead := false
			branchEnforces := false
			for _, term := range br {
				if val, isConst := haproxyTermConstEval(term, sectionACLs, defaultsACLs); isConst && !val {
					branchDead = true
					break
				}
				if haproxyTermEnforcesRate(term, false, trackedSlots, trackedTables, namedStickTables, sectionACLs, defaultsACLs) {
					branchEnforces = true
				}
			}
			if !branchDead && branchEnforces {
				return true
			}
		}
		return false
	}

	// polarity == "unless": rule executes when ALL OR-branches evaluate false.
	// Every non-dead OR-branch must become false at high rate (i.e. contain a rate-enforcing term).
	enforcedBranches := 0
	for _, br := range branches {
		branchAlwaysFalse := false
		branchEnforces := false
		for _, term := range br {
			if val, isConst := haproxyTermConstEval(term, sectionACLs, defaultsACLs); isConst && !val {
				branchAlwaysFalse = true
				break
			}
			if haproxyTermEnforcesRate(term, true, trackedSlots, trackedTables, namedStickTables, sectionACLs, defaultsACLs) {
				branchEnforces = true
			}
		}
		if branchAlwaysFalse {
			continue
		}
		if !branchEnforces {
			return false
		}
		enforcedBranches++
	}
	return enforcedBranches > 0
}

// --- Envoy Pillar 1: WAF & Rate-Limiting ---

func scanEnvoyEdgeHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		active := make(map[*yaml.Node]bool)
		hcmIdx := 0
		walkEnvoyEdgeNode(relPath, root, 0, active, false, "", &hcmIdx, exempts, fp, isTest, allowPositive)
	}
}

func isEnvoyListenerLoopback(listenerNode *yaml.Node) bool {
	addr := yamlMappingValue(listenerNode, "address")
	sock := yamlMappingValue(addr, "socket_address")
	if sock == nil {
		sock = yamlMappingValue(addr, "socketAddress")
	}
	if sock == nil {
		return false
	}
	ip, ok := yamlPlainStringScalar(yamlMappingValue(sock, "address"))
	return ok && isLoopbackBindAddr(ip)
}

func walkEnvoyEdgeNode(relPath string, node *yaml.Node, depth int, active map[*yaml.Node]bool, inLoopback bool, listenerName string, hcmIdx *int, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	if node == nil || depth > maxHardeningYAMLDepth {
		return
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		walkEnvoyEdgeNode(relPath, node.Alias, depth+1, active, inLoopback, listenerName, hcmIdx, exempts, fp, isTest, allowPositive)
		return
	}

	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			walkEnvoyEdgeNode(relPath, ch, depth+1, active, inLoopback, listenerName, hcmIdx, exempts, fp, isTest, allowPositive)
		}
	case yaml.MappingNode:
		// Detect Envoy listener address to avoid flagging loopback-only listeners.
		loopback := inLoopback
		curListener := listenerName
		if yamlMappingValue(node, "filter_chains") != nil || yamlMappingValue(node, "filterChains") != nil {
			loopback = isEnvoyListenerLoopback(node)
			if lname, ok := yamlPlainStringScalar(yamlMappingValue(node, "name")); ok && strings.TrimSpace(lname) != "" {
				curListener = strings.ToLower(strings.TrimSpace(lname))
			}
		}

		if isEnvoyHCMNode(node) {
			if loopback {
				return
			}
			*hcmIdx++
			inspectEnvoyHCM(relPath, *hcmIdx, curListener, node, exempts, fp, isTest, allowPositive)
			return
		}

		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			v := node.Content[i+1]
			if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "admin") {
				continue
			}
			walkEnvoyEdgeNode(relPath, v, depth+1, active, loopback, curListener, hcmIdx, exempts, fp, isTest, allowPositive)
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
	name string
	kind envoyFilterKind
}

func inspectEnvoyHCM(relPath string, idx int, listenerName string, hcmNode *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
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
			f := resolveYAMLAlias(elem)
			if f == nil || f.Kind != yaml.MappingNode {
				continue
			}
			if af, ok := classifyActiveEnvoyRateLimitOrWAFFilter(f); ok {
				activeFilters = append(activeFilters, af)
			}
		}
	}

	hasProtection := envoyHCMHasEffectiveProtection(cfg, activeFilters)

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

func classifyActiveEnvoyRateLimitOrWAFFilter(f *yaml.Node) (envoyActiveProtectionFilter, bool) {
	if disabledNode := yamlMappingValue(f, "disabled"); disabledNode != nil {
		if b, ok := extractEnvoyBoolValue(disabledNode); ok && b {
			return envoyActiveProtectionFilter{}, false
		}
	}
	name, _ := yamlPlainStringScalar(yamlMappingValue(f, "name"))
	nameLower := strings.ToLower(strings.TrimSpace(name))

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
		return envoyActiveProtectionFilter{name: nameLower, kind: envoyFilterLocalRateLimit}, true
	}

	isGlobalRL := strings.Contains(typeLower, "filters.http.ratelimit.") ||
		strings.Contains(typeLower, "filter.http.rate_limit.") ||
		strings.HasSuffix(typeLower, ".ratelimit")
	if isGlobalRL {
		for _, k := range []string{"failure_mode_deny", "failureModeDeny"} {
			if fmd := yamlMappingValue(tc, k); fmd != nil {
				if b, ok := extractEnvoyBoolValue(fmd); !ok || !b {
					return envoyActiveProtectionFilter{}, false
				}
			}
		}
		if nameLower == "" {
			nameLower = "envoy.filters.http.ratelimit"
		}
		return envoyActiveProtectionFilter{name: nameLower, kind: envoyFilterGlobalRateLimit}, true
	}

	isWasm := strings.Contains(typeLower, "filters.http.wasm.") ||
		strings.Contains(typeLower, "extensions.filters.http.wasm") ||
		strings.HasSuffix(typeLower, ".wasm")
	if isWasm {
		if nameLower == "" {
			nameLower = "envoy.filters.http.wasm"
		}
		return envoyActiveProtectionFilter{name: nameLower, kind: envoyFilterWasmWAF}, true
	}

	return envoyActiveProtectionFilter{}, false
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

func envoyNodeHasActiveRateLimits(node *yaml.Node) bool {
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

func envoyRouteHasGlobalRateLimits(vh, route *yaml.Node) bool {
	vhHasRL := envoyNodeHasActiveRateLimits(vh)
	if route == nil {
		return vhHasRL
	}
	routeAction := yamlMappingValue(route, "route")
	if routeAction != nil && routeAction.Kind == yaml.MappingNode {
		if envoyNodeHasActiveRateLimits(routeAction) {
			return true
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

func envoyHCMHasEffectiveProtection(cfg *yaml.Node, activeFilters []envoyActiveProtectionFilter) bool {
	if len(activeFilters) == 0 {
		return false
	}
	rc := yamlMappingValue(cfg, "route_config")
	if rc == nil {
		rc = yamlMappingValue(cfg, "routeConfig")
	}
	var vhosts *yaml.Node
	if rc != nil && rc.Kind == yaml.MappingNode {
		vhosts = yamlMappingValue(rc, "virtual_hosts")
		if vhosts == nil {
			vhosts = yamlMappingValue(rc, "virtualHosts")
		}
	}
	if vhosts == nil || vhosts.Kind != yaml.SequenceNode || len(vhosts.Content) == 0 {
		// Without static route_config virtual_hosts, global ratelimit cannot be verified to have
		// route-level rate_limits; require an active local_ratelimit or wasm filter.
		for _, af := range activeFilters {
			if af.kind != envoyFilterGlobalRateLimit {
				return true
			}
		}
		return false
	}

	for _, vhElem := range vhosts.Content {
		vh := resolveYAMLAlias(vhElem)
		if vh == nil || vh.Kind != yaml.MappingNode {
			continue
		}
		vhPFC := envoyTypedPerFilterConfig(vh)
		routes := yamlMappingValue(vh, "routes")
		if routes == nil || routes.Kind != yaml.SequenceNode || len(routes.Content) == 0 {
			if !envoyAnyFilterProtectsRoute(activeFilters, vh, nil, vhPFC, nil) {
				return false
			}
			continue
		}
		for _, rElem := range routes.Content {
			r := resolveYAMLAlias(rElem)
			if r == nil || r.Kind != yaml.MappingNode {
				continue
			}
			rPFC := envoyTypedPerFilterConfig(r)
			if !envoyAnyFilterProtectsRoute(activeFilters, vh, r, vhPFC, rPFC) {
				return false
			}
		}
	}
	return true
}

func envoyTypedPerFilterConfig(node *yaml.Node) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	if pfc := yamlMappingValue(node, "typed_per_filter_config"); pfc != nil && pfc.Kind == yaml.MappingNode {
		return pfc
	}
	if pfc := yamlMappingValue(node, "typedPerFilterConfig"); pfc != nil && pfc.Kind == yaml.MappingNode {
		return pfc
	}
	return nil
}

func envoyAnyFilterProtectsRoute(activeFilters []envoyActiveProtectionFilter, vh, route, vhPFC, routePFC *yaml.Node) bool {
	for _, af := range activeFilters {
		disabled := false
		if entry := lookupEnvoyPerFilterEntry(vhPFC, af); entry != nil {
			disabled = envoyPerFilterEntryDisables(entry, af.kind)
		}
		if entry := lookupEnvoyPerFilterEntry(routePFC, af); entry != nil {
			disabled = envoyPerFilterEntryDisables(entry, af.kind)
		}
		if disabled {
			continue
		}
		if af.kind == envoyFilterGlobalRateLimit && !envoyRouteHasGlobalRateLimits(vh, route) {
			continue
		}
		return true
	}
	return false
}

func lookupEnvoyPerFilterEntry(pfc *yaml.Node, af envoyActiveProtectionFilter) *yaml.Node {
	if pfc == nil || pfc.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(pfc.Content); i += 2 {
		k := resolveYAMLAlias(pfc.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		kl := strings.ToLower(strings.TrimSpace(k.Value))
		if kl == af.name ||
			(af.kind == envoyFilterLocalRateLimit && (strings.Contains(kl, "local_ratelimit") || strings.Contains(kl, "localratelimit"))) ||
			(af.kind == envoyFilterGlobalRateLimit && kl == "envoy.filters.http.ratelimit") ||
			(af.kind == envoyFilterWasmWAF && kl == "envoy.filters.http.wasm") {
			return resolveYAMLAlias(pfc.Content[i+1])
		}
	}
	return nil
}

func envoyPerFilterEntryDisables(entry *yaml.Node, kind envoyFilterKind) bool {
	if entry == nil || entry.Kind != yaml.MappingNode {
		return false
	}
	if dNode := yamlMappingValue(entry, "disabled"); dNode != nil {
		if b, ok := extractEnvoyBoolValue(dNode); ok && b {
			return true
		}
	}
	switch kind {
	case envoyFilterLocalRateLimit:
		if t, ok := yamlPlainStringScalar(yamlMappingValue(entry, "@type")); ok {
			tl := strings.ToLower(strings.TrimSpace(t))
			if strings.Contains(tl, "local_ratelimit") || strings.Contains(tl, "localratelimit") {
				return !envoyLocalRateLimitConfigActive(entry)
			}
		}
		for _, key := range []string{"filter_enabled", "filterEnabled", "filter_enforced", "filterEnforced"} {
			if fe := yamlMappingValue(entry, key); fe != nil && envoyFractionalPercentIsZero(fe) {
				return true
			}
		}
		tb := yamlMappingValue(entry, "token_bucket")
		if tb == nil {
			tb = yamlMappingValue(entry, "tokenBucket")
		}
		if tb != nil && tb.Kind == yaml.MappingNode {
			maxTokNode := yamlMappingValue(tb, "max_tokens")
			if maxTokNode == nil {
				maxTokNode = yamlMappingValue(tb, "maxTokens")
			}
			if maxTokNode != nil {
				if v, ok := yamlPlainIntScalar(maxTokNode); !ok || v <= 0 {
					return true
				}
			}
		}
	case envoyFilterGlobalRateLimit:
		for _, key := range []string{"failure_mode_deny", "failureModeDeny"} {
			if fmd := yamlMappingValue(entry, key); fmd != nil {
				if b, ok := extractEnvoyBoolValue(fmd); !ok || !b {
					return true
				}
			}
		}
	case envoyFilterNone, envoyFilterWasmWAF:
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

func traefikYAMLAuthSectionHasCredentials(node *yaml.Node) bool {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(node) {
		return false
	}
	if secret, ok := yamlPlainStringScalar(yamlMappingValue(node, "secret")); ok && strings.TrimSpace(secret) != "" {
		return true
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

func traefikYAMLAuthIsActive(spec *yaml.Node) bool {
	spec = resolveYAMLAlias(spec)
	if spec == nil || spec.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(spec) {
		return false
	}
	if fa := resolveYAMLAlias(yamlMappingValue(spec, "forwardAuth")); fa != nil && fa.Kind == yaml.MappingNode && !yamlNodeHasDuplicateKeys(fa) {
		if addr, ok := yamlPlainStringScalar(yamlMappingValue(fa, "address")); ok && strings.TrimSpace(addr) != "" {
			return true
		}
	}
	if traefikYAMLAuthSectionHasCredentials(yamlMappingValue(spec, "basicAuth")) {
		return true
	}
	if traefikYAMLAuthSectionHasCredentials(yamlMappingValue(spec, "digestAuth")) {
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
			entry.hasAuth = traefikYAMLAuthIsActive(spec)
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
	scheme, hasScheme := yamlPlainStringScalar(yamlMappingValue(anns, "alb.ingress.kubernetes.io/scheme"))
	if !hasScheme || !strings.EqualFold(strings.TrimSpace(scheme), "internal") {
		return false
	}
	return k8sIngressUsesALBController(root, ingressClasses)
}

func k8sIngressHasWAFProtection(root, anns *yaml.Node, ingNS string, traefikMWs []k8sTraefikMiddlewareSpec, ingressClasses map[string]string) bool {
	if anns == nil || anns.Kind != yaml.MappingNode {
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
	if anns == nil || anns.Kind != yaml.MappingNode {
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
	localExprs := collectTFLocalExprs(root, lang, src)
	fileVars := collectTFFileVariables(root, lang, src)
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
			hasFWPolicy := hclBodyHasUnconditionalNonEmptyScalarAttr(blkBody, lang, src, "firewall_policy_id", localExprs, fileVars)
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
			if hclBodyHasUnconditionalNonEmptyScalarAttr(blkBody, lang, src, "security_policy", localExprs, fileVars) ||
				hclBodyHasUnconditionalNonEmptyScalarAttr(blkBody, lang, src, "edge_security_policy", localExprs, fileVars) {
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
		docWAFACLs := collectCFNDocWAFACLs(root)
		docWAFTargets := collectCFNDocWAFTargets(root, docWAFACLs)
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
			condState := evalCFNYAMLResourceCondition(root, resBody)
			allowPositive := docAllowPositive && cfnCondAllowsPositive(condState)
			lineNo := maxLine(typeNode.Line, resBody.Line)

			switch {
			case strings.EqualFold(typeVal, "AWS::WAFv2::WebACLAssociation"):
				if yamlMappingValue(resBody, "Condition") == nil && allowPositive && props != nil {
					resArn := yamlMappingValue(props, "ResourceArn")
					webACL := yamlMappingValue(props, "WebACLArn")
					if yamlHasNonEmptyValue(resArn) && !cfnYAMLNodeHasIfIntrinsic(resArn, 0) &&
						!cfnYAMLNodeHasNoValue(resArn, 0) && cfnHasValidWebACLNodeInDoc(webACL, docWAFACLs) {
						target := canonicalCFNYAMLNodeTarget(resArn, 0)
						fp.Hardening.AddWAFControl("cfn-waf-assoc:" + resName + ":" + target)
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
						fp.Hardening.AddWAFControl("cfn-waf:" + resName)
					}
					continue
				}
				fp.Hardening.HasMissingWAFOrRateLimit = true
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, resKeyNode.Line)
				safeRes := sanitizeFindingText(resName)
				fp.Findings = append(fp.Findings, model.Finding{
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
				if cfnHasValidWebACLNodeInDoc(webACL, docWAFACLs) {
					if allowPositive {
						fp.Hardening.AddWAFControl("cfn-waf:" + resName)
					}
					continue
				}
				fp.Hardening.HasMissingWAFOrRateLimit = true
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, resKeyNode.Line)
				safeRes := sanitizeFindingText(resName)
				fp.Findings = append(fp.Findings, model.Finding{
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
				hasThrottle := cfnStageHasThrottle(props)
				if hasThrottle || docWAFTargets[strings.ToLower(resName)] {
					if allowPositive {
						fp.Hardening.AddWAFControl("cfn-waf:" + resName)
					}
					continue
				}
				fp.Hardening.HasMissingWAFOrRateLimit = true
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, resKeyNode.Line)
				safeType := sanitizeFindingText(typeVal)
				safeRes := sanitizeFindingText(resName)
				fp.Findings = append(fp.Findings, model.Finding{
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
	}
}

func cfnStageHasThrottle(props *yaml.Node) bool {
	if props == nil || props.Kind != yaml.MappingNode {
		return false
	}
	if ms := yamlMappingValue(props, "MethodSettings"); ms != nil && ms.Kind == yaml.SequenceNode {
		for _, elem := range ms.Content {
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
		if v, ok := hclEvalStaticNumber(a.expr, lang, src); ok && v > 0 {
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
	if err != nil {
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
