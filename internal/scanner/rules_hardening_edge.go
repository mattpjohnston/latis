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
	reTFResourceRef      = regexp.MustCompile(`\b(aws_lb|aws_alb|aws_api_gateway_stage|aws_apigatewayv2_stage)\.([A-Za-z_][A-Za-z0-9_-]*)\b`)
	reCFNSubVar          = regexp.MustCompile(`\$\{([A-Za-z0-9_]+)(?:\.[A-Za-z0-9_]+)?\}`)
	reAWSWAFv2ACLARN     = regexp.MustCompile(`^arn:aws(?:-[a-z0-9-]+)?:wafv2:[a-z0-9-]+:[0-9]{12}:(?:regional|global)/webacl/[^/\s]+/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reAWSWAFClassicACLID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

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
	resName   string
}

// hardeningWAFIndex stores module-scoped Terraform WAFv2 and API Gateway throttling
// associations so external ALBs and API Gateway stages protected in sibling .tf files
// within the same Terraform module directory are not falsely flagged under LATIS-HARD-001.
type hardeningWAFIndex struct {
	tfWAFTargets      map[tfModuleTargetKey]bool // (moduleDir, resType, resName)
	tfThrottleTargets map[tfModuleTargetKey]bool // (moduleDir, resType, resName) with method_settings/usage_plan throttling
	tfCrossFiles      map[string]bool            // .tf files participating in module-local WAF/throttling associations
}

func newHardeningWAFIndex() *hardeningWAFIndex {
	return &hardeningWAFIndex{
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

func (idx *hardeningWAFIndex) isTFWAFProtected(relPath, resType, resName string) bool {
	if idx == nil {
		return false
	}
	modDir := tfModuleDir(relPath)
	rt := strings.ToLower(resType)
	rn := strings.ToLower(resName)
	if idx.tfWAFTargets[tfModuleTargetKey{moduleDir: modDir, resType: rt, resName: rn}] {
		return true
	}
	// aws_lb and aws_alb are aliases in Terraform's AWS provider (within the same module only).
	switch rt {
	case "aws_lb":
		return idx.tfWAFTargets[tfModuleTargetKey{moduleDir: modDir, resType: "aws_alb", resName: rn}]
	case "aws_alb":
		return idx.tfWAFTargets[tfModuleTargetKey{moduleDir: modDir, resType: "aws_lb", resName: rn}]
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
		resName:   strings.ToLower(resName),
	}]
}

func collectRepoWAFAssociations(files map[string][]byte) *hardeningWAFIndex {
	idx := newHardeningWAFIndex()
	for rel, data := range files {
		collectFileWAFAssociations(filepath.ToSlash(rel), data, idx)
	}
	return idx
}

func collectFileWAFAssociations(relPath string, data []byte, idx *hardeningWAFIndex) {
	if strings.ToLower(filepath.Ext(relPath)) != ".tf" {
		return
	}
	stripped := stripUTF8BOM(data)
	tree, lang := parseHCLTree(stripped)
	if tree == nil {
		return
	}
	collectTFWAFAssociationsFromRoot(relPath, tree.RootNode(), lang, stripped, idx)
}

func collectTFWAFAssociationsFromRoot(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, idx *hardeningWAFIndex) {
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
			if !hclBodyHasUnconditionalWebACLARNAttr(blkBody, lang, src, localExprs, fileVars) {
				continue
			}
			for _, a := range hclBodyAttrs(blkBody, lang, src, "resource_arn") {
				if !hclExprIsUnconditionalNonEmptyCheck(a.expr, lang, src, localExprs, fileVars, nonEmptyAnyScalar, 0) {
					continue
				}
				if tType, tName, ok := extractUnconditionalTFResourceTarget(a.expr, lang, src); ok {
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
				if !hclExprIsUnconditionalNonEmptyCheck(a.expr, lang, src, localExprs, fileVars, nonEmptyAnyScalar, 0) {
					continue
				}
				if tType, tName, ok := extractUnconditionalTFResourceTarget(a.expr, lang, src); ok {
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
					if !hclExprIsUnconditionalNonEmptyCheck(a.expr, lang, src, localExprs, fileVars, nonEmptyAnyScalar, 0) {
						continue
					}
					if tType, tName, ok := extractUnconditionalTFResourceTarget(a.expr, lang, src); ok {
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

func hclBodyHasUnconditionalWebACLARNAttr(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, localExprs map[string]*gotreesitter.Node, fileVars map[string]string) bool {
	for _, a := range hclBodyAttrs(body, lang, src, "web_acl_arn") {
		if hclExprIsUnconditionalNonEmptyCheck(a.expr, lang, src, localExprs, fileVars, isValidAWSWAFv2ACLARN, 0) {
			return true
		}
	}
	return false
}

func hclBodyHasUnconditionalSingleOrStaticAttr(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string, localExprs map[string]*gotreesitter.Node, fileVars map[string]string) bool {
	for _, a := range hclBodyAttrs(body, lang, src, name) {
		if !hclExprIsUnconditionalNonEmptyCheck(a.expr, lang, src, localExprs, fileVars, nonEmptyAnyScalar, 0) {
			continue
		}
		matches := reTFResourceRef.FindAllStringSubmatch(a.expr.Text(src), -1)
		if len(matches) == 0 {
			return true
		}
		if _, _, ok := extractUnconditionalTFResourceTarget(a.expr, lang, src); ok {
			return true
		}
	}
	return false
}

func extractUnconditionalTFResourceTarget(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, string, bool) {
	if expr == nil || expr.HasError() || hclExprHasConditional(expr, lang) {
		return "", "", false
	}
	rawText := expr.Text(src)
	matches := reTFResourceRef.FindAllStringSubmatch(rawText, -1)
	if len(matches) == 0 {
		return "", "", false
	}
	var resType, resName string
	for _, m := range matches {
		t := strings.ToLower(m[1])
		n := strings.ToLower(m[2])
		if resType == "" {
			resType, resName = t, n
		} else if t != resType || n != resName {
			// Multiple distinct resources referenced (e.g. coalesce/ternary/list) cannot prove unconditional protection.
			return "", "", false
		}
	}
	return resType, resName, resType != "" && resName != ""
}

// collectCFNDocWAFTargets collects unconditional AWS::WAFv2::WebACLAssociation targets
// strictly within a single CloudFormation YAML/JSON document. Associations that declare
// a Condition key or conditional Fn::If target are never credited.
func collectCFNDocWAFTargets(root *yaml.Node) map[string]bool {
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
		if !yamlHasNonEmptyValue(webACL) || !yamlHasNonEmptyValue(resArn) {
			continue
		}
		if cfnYAMLNodeHasIfIntrinsic(webACL, 0) || cfnYAMLNodeHasIfIntrinsic(resArn, 0) {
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
			out = append(out, extractCFNSubLogicalIDs(node.Value)...)
		} else if node.Kind == yaml.SequenceNode && len(node.Content) > 0 {
			if s, ok := yamlPlainStringScalar(node.Content[0]); ok {
				out = append(out, extractCFNSubLogicalIDs(s)...)
			}
			if len(node.Content) > 1 {
				out = append(out, extractCFNReferencedLogicalIDs(node.Content[1], depth+1)...)
			}
		}
		return out
	}

	switch node.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			v := resolveYAMLAlias(node.Content[i+1])
			if k == nil || k.Kind != yaml.ScalarNode || v == nil {
				continue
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
					out = append(out, extractCFNSubLogicalIDs(s)...)
				} else if v.Kind == yaml.SequenceNode && len(v.Content) > 0 {
					if s, ok := yamlPlainStringScalar(v.Content[0]); ok {
						out = append(out, extractCFNSubLogicalIDs(s)...)
					}
					if len(v.Content) > 1 {
						out = append(out, extractCFNReferencedLogicalIDs(v.Content[1], depth+1)...)
					}
				}
			default:
				out = append(out, extractCFNReferencedLogicalIDs(v, depth+1)...)
			}
		}
	case yaml.SequenceNode:
		for _, ch := range node.Content {
			out = append(out, extractCFNReferencedLogicalIDs(ch, depth+1)...)
		}
	case yaml.ScalarNode, yaml.DocumentNode, yaml.AliasNode:
	}
	return out
}

func extractCFNSubLogicalIDs(tmpl string) []string {
	var out []string
	for _, m := range reCFNSubVar.FindAllStringSubmatch(tmpl, -1) {
		name := strings.TrimSpace(m[1])
		if name != "" && !strings.HasPrefix(name, "AWS::") {
			out = append(out, name)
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
		docs, err := parseYAMLDocuments(stripped)
		if err != nil {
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
		content := string(stripped)
		isCFN := isCFNHardeningJSON(content)
		isEnvoy := isEnvoyHardeningJSON(content)
		isOpenAPI := strings.Contains(content, `"openapi"`) || strings.Contains(content, `"swagger"`)
		if !isCFN && !isEnvoy && !isOpenAPI {
			return
		}
		docs, err := parseYAMLDocuments(stripped)
		if err != nil {
			return
		}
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

func isCFNHardeningJSON(content string) bool {
	return strings.Contains(content, "AWSTemplateFormatVersion") ||
		(strings.Contains(content, `"Resources"`) && strings.Contains(content, `"AWS::`))
}

func isEnvoyHardeningJSON(content string) bool {
	return isEnvoyJSONContent(content) ||
		strings.Contains(content, "http_connection_manager") ||
		strings.Contains(content, "HttpConnectionManager") ||
		strings.Contains(content, "http_filters") ||
		strings.Contains(content, "DownstreamTlsContext") ||
		strings.Contains(content, "downstream_tls_context") ||
		strings.Contains(content, "require_client_certificate") ||
		strings.Contains(content, "requireClientCertificate")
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

type nginxRateLimitState struct {
	hasLimitReq     bool
	limitReqDryRun  bool
	hasLimitConn    bool
	limitConnDryRun bool
	modSecurityOn   bool
}

func (s nginxRateLimitState) applyScope(list crossplane.Directives) nginxRateLimitState {
	out := s
	for _, d := range list {
		if d == nil || d.IsComment() || d.IsBlock() || len(d.Args) == 0 {
			continue
		}
		arg0 := strings.ToLower(strings.TrimSpace(d.Args[0]))
		switch strings.ToLower(d.Directive) {
		case "limit_req":
			if arg0 != "" {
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
			if arg0 != "" {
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
		}
	}
	return out
}

func (s nginxRateLimitState) isActive() bool {
	return (s.hasLimitReq && !s.limitReqDryRun) ||
		(s.hasLimitConn && !s.limitConnDryRun) ||
		s.modSecurityOn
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

func nginxServerHasEffectiveRateLimit(serverBlock crossplane.Directives, serverState nginxRateLimitState) bool {
	hasAnyLoc := false
	protectedReachable := 0
	unprotectedReachable := 0

	var inspectLocs func(list crossplane.Directives, parentState nginxRateLimitState)
	inspectLocs = func(list crossplane.Directives, parentState nginxRateLimitState) {
		for _, d := range list {
			if d == nil || d.IsComment() || !d.IsBlock() {
				continue
			}
			if strings.ToLower(d.Directive) != "location" {
				continue
			}
			hasAnyLoc = true
			if nginxLocationIsBlockedOrInternal(d.Block) {
				continue
			}
			locState := parentState.applyScope(d.Block)
			if locState.isActive() {
				protectedReachable++
			} else {
				unprotectedReachable++
			}
			inspectLocs(d.Block, locState)
		}
	}
	inspectLocs(serverBlock, serverState)

	if !hasAnyLoc {
		return serverState.isActive()
	}
	return unprotectedReachable == 0 && (serverState.isActive() || protectedReachable > 0)
}

func scanNginxEdgeHardening(relPath string, rootDirs crossplane.Directives, parseOK bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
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
				httpState := inheritedState.applyScope(d.Block)
				inspectServers(d.Block, httpState, true)
			case "server":
				serverIdx++
				var hasAnyListen bool
				var publicListenLine int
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
					publicListenArg = "implicit :80"
				}
				if publicListenLine == 0 {
					continue
				}

				serverState := inheritedState.applyScope(d.Block)
				if nginxServerHasEffectiveRateLimit(d.Block, serverState) {
					if parseOK {
						fp.Hardening.HasWAFOrRateLimit = true
					}
					continue
				}

				fp.Hardening.HasMissingWAFOrRateLimit = true
				lineNo := maxLine(d.Line, publicListenLine)
				exempt, exemptNote := lookupExemptionLines(exempts, d.Line, publicListenLine)
				label := fmt.Sprintf("server#%d (%s)", serverIdx, publicListenArg)
				if serverName != "" {
					label = fmt.Sprintf("server %q (%s)", serverName, publicListenArg)
				}
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("nginx-ratelimit:%d:%s", serverIdx, publicListenArg)),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Public Nginx %s lacks effective rate-limiting or WAF enforcement (`limit_req` / `limit_conn` / `modsecurity on`)", label),
					Remediation: "Define a `limit_req_zone` in `http {}` and enforce active `limit_req zone=<name> burst=<n> nodelay;` (without `limit_req_dry_run on;`) across all reachable public `server`/`location` blocks.",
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

	fileHasStickTable := false
	for _, blk := range blocks {
		for _, e := range blk.Entries {
			if e.Directive == "stick-table" {
				fileHasStickTable = true
				break
			}
		}
	}

	for _, blk := range blocks {
		if blk.Kind != "frontend" {
			continue
		}
		var publicBindLine int
		var publicBindAddr string
		hasStickTable := false
		hasTrackSC := false
		hasRateCheck := false
		hasDenyOrTarpit := false

		for _, e := range blk.Entries {
			joined := strings.ToLower(strings.Join(e.Args, " "))
			switch e.Directive {
			case "bind":
				if len(e.Args) > 0 && !isLoopbackBindAddr(e.Args[0]) && publicBindLine == 0 {
					publicBindLine = e.Line
					publicBindAddr = e.Args[0]
				}
			case "stick-table":
				hasStickTable = true
			case "http-request":
				if len(e.Args) > 0 {
					action := strings.ToLower(e.Args[0])
					switch {
					case strings.HasPrefix(action, "track-sc"):
						hasTrackSC = true
					case action == "deny" || action == "tarpit" || action == "silent-drop" || action == "reject":
						hasDenyOrTarpit = true
					}
				}
				if hasHAProxyRateToken(joined) {
					hasRateCheck = true
				}
			case "tcp-request":
				if strings.Contains(joined, "track-sc") {
					hasTrackSC = true
				}
				if strings.Contains(joined, "reject") || strings.Contains(joined, "silent-drop") {
					hasDenyOrTarpit = true
				}
				if hasHAProxyRateToken(joined) {
					hasRateCheck = true
				}
			case "acl":
				if hasHAProxyRateToken(joined) {
					hasRateCheck = true
				}
			}
		}

		if publicBindLine == 0 {
			continue
		}

		effectiveStickTable := hasStickTable || (fileHasStickTable && hasTrackSC)
		if effectiveStickTable && (hasRateCheck || hasDenyOrTarpit) {
			if parseOK {
				fp.Hardening.HasWAFOrRateLimit = true
			}
			continue
		}

		fp.Hardening.HasMissingWAFOrRateLimit = true
		exempt, exemptNote := lookupExemptionLines(exempts, blk.Line, publicBindLine)
		name := blk.Name
		if name == "" {
			name = publicBindAddr
		}
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "haproxy-ratelimit:"+name),
			RuleID:      policy.RuleHardeningWAF,
			File:        relPath,
			Line:        maxLine(blk.Line, publicBindLine),
			Message:     fmt.Sprintf("Public HAProxy frontend %q (%s) lacks stick-table rate-limiting enforcement", name, publicBindAddr),
			Remediation: "Add `stick-table type ip size 100k expire 30s store http_req_rate(10s)`, `http-request track-sc0 src`, and `http-request deny deny_status 429 if { sc_http_req_rate(0) gt <limit> }` (or `tarpit`).",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

func hasHAProxyRateToken(lowerArgs string) bool {
	return strings.Contains(lowerArgs, "sc_http_req_rate") ||
		strings.Contains(lowerArgs, "sc0_http_req_rate") ||
		strings.Contains(lowerArgs, "sc1_http_req_rate") ||
		strings.Contains(lowerArgs, "sc2_http_req_rate") ||
		strings.Contains(lowerArgs, "table_http_req_rate") ||
		strings.Contains(lowerArgs, "sc_conn_rate") ||
		strings.Contains(lowerArgs, "sc0_conn_rate") ||
		strings.Contains(lowerArgs, "sc_gpc0_rate")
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
		walkEnvoyEdgeNode(relPath, root, 0, active, false, &hcmIdx, exempts, fp, isTest, allowPositive)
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

func walkEnvoyEdgeNode(relPath string, node *yaml.Node, depth int, active map[*yaml.Node]bool, inLoopback bool, hcmIdx *int, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	if node == nil || depth > maxHardeningYAMLDepth {
		return
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		walkEnvoyEdgeNode(relPath, node.Alias, depth+1, active, inLoopback, hcmIdx, exempts, fp, isTest, allowPositive)
		return
	}

	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			walkEnvoyEdgeNode(relPath, ch, depth+1, active, inLoopback, hcmIdx, exempts, fp, isTest, allowPositive)
		}
	case yaml.MappingNode:
		// Detect Envoy listener address to avoid flagging loopback-only listeners.
		loopback := inLoopback
		if yamlMappingValue(node, "filter_chains") != nil || yamlMappingValue(node, "filterChains") != nil {
			loopback = isEnvoyListenerLoopback(node)
		}

		if isEnvoyHCMNode(node) {
			if loopback {
				return
			}
			*hcmIdx++
			inspectEnvoyHCM(relPath, *hcmIdx, node, exempts, fp, isTest, allowPositive)
			return
		}

		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			v := node.Content[i+1]
			if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "admin") {
				continue
			}
			walkEnvoyEdgeNode(relPath, v, depth+1, active, loopback, hcmIdx, exempts, fp, isTest, allowPositive)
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

type envoyActiveProtectionFilter struct {
	name      string
	isLocalRL bool
}

func inspectEnvoyHCM(relPath string, idx int, hcmNode *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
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

	hasProtection := len(activeFilters) > 0 && !envoyRoutesDisableProtection(cfg, activeFilters)

	if hasProtection {
		if allowPositive {
			fp.Hardening.HasWAFOrRateLimit = true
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
		Remediation: "Add an actively enforced `envoy.filters.http.local_ratelimit` (with `token_bucket.max_tokens > 0` and non-zero `filter_enabled`/`filter_enforced`), `envoy.filters.http.ratelimit`, or WAF `envoy.filters.http.wasm` filter to `http_filters` without route-level `disabled: true` overrides.",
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

	isLocalRL := strings.Contains(nameLower, "local_ratelimit") ||
		strings.Contains(nameLower, "localratelimit") ||
		strings.Contains(typeLower, "local_ratelimit") ||
		strings.Contains(typeLower, "localratelimit")
	if isLocalRL {
		if !envoyLocalRateLimitConfigActive(tc) {
			return envoyActiveProtectionFilter{}, false
		}
		if nameLower == "" {
			nameLower = "envoy.filters.http.local_ratelimit"
		}
		return envoyActiveProtectionFilter{name: nameLower, isLocalRL: true}, true
	}

	isOther := strings.Contains(nameLower, ".ratelimit") ||
		strings.Contains(nameLower, "rate_limit") ||
		strings.Contains(nameLower, "envoy.filters.http.wasm") ||
		strings.Contains(nameLower, "extensions.filters.http.wasm") ||
		strings.Contains(typeLower, ".ratelimit") ||
		strings.Contains(typeLower, "rate_limit") ||
		strings.Contains(typeLower, "envoy.filters.http.wasm") ||
		strings.Contains(typeLower, "extensions.filters.http.wasm")
	if isOther {
		return envoyActiveProtectionFilter{name: nameLower, isLocalRL: false}, true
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
	for _, key := range []string{"filter_enabled", "filterEnabled", "filter_enforced", "filterEnforced"} {
		if fe := yamlMappingValue(tc, key); fe != nil {
			if envoyFractionalPercentIsZero(fe) {
				return false
			}
		}
	}
	return true
}

func envoyFractionalPercentIsZero(node *yaml.Node) bool {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return false
	}
	target := node
	if dv := yamlMappingValue(node, "default_value"); dv != nil && dv.Kind == yaml.MappingNode {
		target = dv
	} else if dv := yamlMappingValue(node, "defaultValue"); dv != nil && dv.Kind == yaml.MappingNode {
		target = dv
	}
	numNode := yamlMappingValue(target, "numerator")
	if numNode == nil {
		// In protobuf FractionalPercent, an explicit default_value object omitting numerator defaults to 0.
		return target != node
	}
	num, ok := yamlPlainIntScalar(numNode)
	return !ok || num <= 0
}

func envoyRoutesDisableProtection(cfg *yaml.Node, activeFilters []envoyActiveProtectionFilter) bool {
	rc := yamlMappingValue(cfg, "route_config")
	if rc == nil {
		rc = yamlMappingValue(cfg, "routeConfig")
	}
	if rc == nil || rc.Kind != yaml.MappingNode {
		return false
	}
	vhosts := yamlMappingValue(rc, "virtual_hosts")
	if vhosts == nil {
		vhosts = yamlMappingValue(rc, "virtualHosts")
	}
	if vhosts == nil || vhosts.Kind != yaml.SequenceNode {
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
			if envoyAllActiveFiltersDisabled(activeFilters, vhPFC, nil) {
				return true
			}
			continue
		}
		for _, rElem := range routes.Content {
			r := resolveYAMLAlias(rElem)
			if r == nil || r.Kind != yaml.MappingNode {
				continue
			}
			rPFC := envoyTypedPerFilterConfig(r)
			if envoyAllActiveFiltersDisabled(activeFilters, vhPFC, rPFC) {
				return true
			}
		}
	}
	return false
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

func envoyAllActiveFiltersDisabled(activeFilters []envoyActiveProtectionFilter, vhPFC, routePFC *yaml.Node) bool {
	for _, af := range activeFilters {
		disabled := false
		if entry := lookupEnvoyPerFilterEntry(vhPFC, af); entry != nil {
			disabled = envoyPerFilterEntryDisables(entry, af.isLocalRL)
		}
		if entry := lookupEnvoyPerFilterEntry(routePFC, af); entry != nil {
			disabled = envoyPerFilterEntryDisables(entry, af.isLocalRL)
		}
		if !disabled {
			return false
		}
	}
	return true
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
		if kl == af.name || (af.isLocalRL && (strings.Contains(kl, "local_ratelimit") || strings.Contains(kl, "localratelimit"))) {
			return resolveYAMLAlias(pfc.Content[i+1])
		}
	}
	return nil
}

func envoyPerFilterEntryDisables(entry *yaml.Node, isLocalRL bool) bool {
	if entry == nil || entry.Kind != yaml.MappingNode {
		return false
	}
	if dNode := yamlMappingValue(entry, "disabled"); dNode != nil {
		if b, ok := extractEnvoyBoolValue(dNode); ok && b {
			return true
		}
	}
	if isLocalRL {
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
					if spec != nil && spec.Kind == yaml.MappingNode {
						if rl := resolveYAMLAlias(yamlMappingValue(spec, "rateLimit")); rl != nil && !isYAMLNullScalar(rl) {
							data.CRDRateLimitMiddleware[key] = true
						}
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
		httpNode := yamlMappingValue(root, "http")
		if httpNode == nil || httpNode.Kind != yaml.MappingNode {
			continue
		}
		if mws := yamlMappingValue(httpNode, "middlewares"); mws != nil && mws.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(mws.Content); i += 2 {
				mk := resolveYAMLAlias(mws.Content[i])
				mv := resolveYAMLAlias(mws.Content[i+1])
				if mk == nil || mk.Kind != yaml.ScalarNode {
					continue
				}
				mwName := strings.ToLower(strings.TrimSpace(mk.Value))
				if mwName == "" {
					continue
				}
				data.DefinedMiddlewares[mwName] = true
				if mv != nil && mv.Kind == yaml.MappingNode {
					if rl := resolveYAMLAlias(yamlMappingValue(mv, "rateLimit")); rl != nil && !isYAMLNullScalar(rl) {
						data.RateLimitMiddleware[mwName] = true
					}
				}
			}
		}
		if routers := yamlMappingValue(httpNode, "routers"); routers != nil && routers.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(routers.Content); i += 2 {
				rk := resolveYAMLAlias(routers.Content[i])
				rv := resolveYAMLAlias(routers.Content[i+1])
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
			if strings.EqualFold(fullPath[3], "ratelimit") {
				out.RateLimitMiddleware[mwName] = true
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
					if len(header) >= 4 && strings.EqualFold(header[3], "ratelimit") {
						out.RateLimitMiddleware[mwName] = true
					}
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
		val, valOK := p.parseValue(0)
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
		if strings.Contains(mwBase, "ratelimit") || strings.Contains(mwBase, "rate-limit") ||
			strings.Contains(mwBase, "rate_limit") || strings.Contains(mwBase, "throttle") ||
			strings.Contains(mwBase, "waf") {
			return true
		}
	}
	return false
}

func evalTraefikHardeningData(relPath string, data traefikHardeningData, allowPositive bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	if len(data.Routers) == 0 {
		if allowPositive && (len(data.RateLimitMiddleware) > 0 || len(data.CRDRateLimitMiddleware) > 0) && !data.HasK8sIngress {
			fp.Hardening.HasWAFOrRateLimit = true
		}
		return
	}
	for _, r := range data.Routers {
		if traefikRouterIsProtected(r, data) {
			if allowPositive {
				fp.Hardening.HasWAFOrRateLimit = true
			}
			continue
		}

		fp.Hardening.HasMissingWAFOrRateLimit = true
		lineNo := maxLine(r.Line, 1)
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "traefik-router-ratelimit:"+r.Name),
			RuleID:      policy.RuleHardeningWAF,
			File:        relPath,
			Line:        lineNo,
			Message:     fmt.Sprintf("Traefik HTTP router %q lacks a `rateLimit` middleware", r.Name),
			Remediation: "Define a `rateLimit` middleware under `http.middlewares` (or a Traefik `Middleware` CRD) and attach it to the router's `middlewares` list.",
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

func collectK8sTraefikMiddlewares(docs []*yaml.Node) []k8sTraefikMiddlewareSpec {
	var out []k8sTraefikMiddlewareSpec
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
		if yamlNodeHasDuplicateKeys(root) {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(k8sMetadataName(root, "")))
		if name == "" {
			continue
		}
		meta := yamlMappingValue(root, "metadata")
		ns, _ := yamlPlainStringScalar(yamlMappingValue(meta, "namespace"))
		normNS := normalizeK8sNamespace(ns)
		spec := yamlMappingValue(root, "spec")
		hasNonNull := func(key string) bool {
			if spec == nil || spec.Kind != yaml.MappingNode {
				return false
			}
			v := resolveYAMLAlias(yamlMappingValue(spec, key))
			return v != nil && !isYAMLNullScalar(v)
		}
		hasRL := hasNonNull("rateLimit")
		hasAuth := hasNonNull("forwardAuth") || hasNonNull("basicAuth") || hasNonNull("digestAuth")
		out = append(out, k8sTraefikMiddlewareSpec{
			namespace:    normNS,
			name:         name,
			hasRateLimit: hasRL,
			hasAuth:      hasAuth,
		})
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
			if ctrl == "nginx" && strings.EqualFold(strings.TrimSpace(val), "true") {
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

		// Skip explicitly internal ALB ingresses only when the Ingress actually uses the ALB controller.
		if k8sIngressIsInternalALB(root, anns, ingressClasses) {
			continue
		}

		if k8sIngressHasWAFProtection(root, anns, ingNS, traefikMWs, ingressClasses) {
			if allowPositive {
				fp.Hardening.HasWAFOrRateLimit = true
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
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "k8s-ingress-waf:"+name),
			RuleID:      policy.RuleHardeningWAF,
			File:        relPath,
			Line:        lineNo,
			Message:     fmt.Sprintf("Kubernetes Ingress %q lacks rate-limiting or WAF annotations", name),
			Remediation: "Add ingress rate-limiting or WAF annotations (e.g. `nginx.ingress.kubernetes.io/limit-rps`, `alb.ingress.kubernetes.io/wafv2-acl-arn`, a resolved Traefik `rateLimit` `Middleware` CRD via `traefik.ingress.kubernetes.io/router.middlewares`, or `haproxy.org/rate-limit-requests`).",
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
				hclBodyHasUnconditionalSingleOrStaticAttr(blkBody, lang, src, "resource_arn", localExprs, fileVars) &&
				hclBodyHasUnconditionalWebACLARNAttr(blkBody, lang, src, localExprs, fileVars) {
				fp.Hardening.HasWAFOrRateLimit = true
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
					fp.Hardening.HasWAFOrRateLimit = true
				}
				continue
			}
			fp.Hardening.HasMissingWAFOrRateLimit = true
			exempt, exemptNote := exempts.lookup(startLine)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("tf-alb-waf:%s:%s", resType, resName)),
				RuleID:      policy.RuleHardeningWAF,
				File:        relPath,
				Line:        startLine,
				Message:     fmt.Sprintf("External AWS ALB %s.%s lacks an associated WAFv2 Web ACL (`aws_wafv2_web_acl_association`)", resType, resName),
				Remediation: "Associate an AWS WAFv2 Web ACL using `aws_wafv2_web_acl_association` with `resource_arn = " + resType + "." + resName + ".arn`, or set `internal = true` if private.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})

		case "aws_cloudfront_distribution":
			if hclBodyHasUnconditionalNonEmptyScalarAttr(blkBody, lang, src, "web_acl_id", localExprs, fileVars) {
				if blockAllowPositive {
					fp.Hardening.HasWAFOrRateLimit = true
				}
				continue
			}
			fp.Hardening.HasMissingWAFOrRateLimit = true
			exempt, exemptNote := exempts.lookup(startLine)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "tf-cloudfront-waf:"+resName),
				RuleID:      policy.RuleHardeningWAF,
				File:        relPath,
				Line:        startLine,
				Message:     fmt.Sprintf("AWS CloudFront distribution %q lacks `web_acl_id` WAF protection", resName),
				Remediation: "Attach an AWS WAFv2 Web ACL via `web_acl_id = aws_wafv2_web_acl.<name>.arn`.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})

		case "aws_api_gateway_stage", "aws_apigatewayv2_stage":
			hasInlineThrottle := tfStageHasInlineThrottle(blkBody, lang, src)
			hasInlineWAF := hclBodyHasUnconditionalWebACLARNAttr(blkBody, lang, src, localExprs, fileVars) ||
				hclBodyHasUnconditionalNonEmptyScalarAttr(blkBody, lang, src, "web_acl_id", localExprs, fileVars)
			if hasInlineThrottle || hasInlineWAF || wafIdx.isTFWAFProtected(relPath, resType, resName) || wafIdx.isTFThrottleProtected(relPath, resType, resName) {
				if blockAllowPositive {
					fp.Hardening.HasWAFOrRateLimit = true
				}
				continue
			}
			fp.Hardening.HasMissingWAFOrRateLimit = true
			exempt, exemptNote := exempts.lookup(startLine)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("tf-apigw-stage-waf:%s:%s", resType, resName)),
				RuleID:      policy.RuleHardeningWAF,
				File:        relPath,
				Line:        startLine,
				Message:     fmt.Sprintf("AWS API Gateway stage %s.%s lacks throttling settings or WAFv2 Web ACL association", resType, resName),
				Remediation: "Configure `default_route_settings` / `aws_api_gateway_method_settings` throttling limits or attach an `aws_wafv2_web_acl_association`.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})

		case "azurerm_application_gateway":
			hasFWPolicy := hclBodyHasUnconditionalNonEmptyScalarAttr(blkBody, lang, src, "firewall_policy_id", localExprs, fileVars)
			hasEnabledWAFBlock := false
			for _, sub := range hclSubBlocks(blkBody, lang, src, "waf_configuration") {
				_, _, subBody := hclBlockHeader(sub, lang, src)
				if enabledAttrs := hclBodyAttrs(subBody, lang, src, "enabled"); len(enabledAttrs) > 0 {
					enabled, ok := hclBodyFirstStaticBool(subBody, lang, src, "enabled")
					if !ok || !enabled {
						continue
					}
				}
				hasEnabledWAFBlock = true
				break
			}
			if hasFWPolicy || hasEnabledWAFBlock {
				if blockAllowPositive {
					fp.Hardening.HasWAFOrRateLimit = true
				}
				continue
			}
			fp.Hardening.HasMissingWAFOrRateLimit = true
			exempt, exemptNote := exempts.lookup(startLine)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "tf-az-appgw-waf:"+resName),
				RuleID:      policy.RuleHardeningWAF,
				File:        relPath,
				Line:        startLine,
				Message:     fmt.Sprintf("Azure Application Gateway %q lacks WAF protection (`waf_configuration` or `firewall_policy_id`)", resName),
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
					fp.Hardening.HasWAFOrRateLimit = true
				}
				continue
			}
			fp.Hardening.HasMissingWAFOrRateLimit = true
			exempt, exemptNote := exempts.lookup(startLine)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "tf-gcp-backend-waf:"+resName),
				RuleID:      policy.RuleHardeningWAF,
				File:        relPath,
				Line:        startLine,
				Message:     fmt.Sprintf("GCP Compute backend service %q lacks Cloud Armor `security_policy`", resName),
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
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "tf-cloudflare-waf-off:"+resName),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        a.lineNo,
					Message:     fmt.Sprintf("Cloudflare zone settings %q explicitly disables WAF (`waf = \"off\"`)", resName),
					Remediation: "Enable Cloudflare WAF by setting `waf = \"on\"`.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			case "on":
				if blockAllowPositive {
					fp.Hardening.HasWAFOrRateLimit = true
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
		docWAFTargets := collectCFNDocWAFTargets(root)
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
					if yamlHasNonEmptyValue(resArn) && yamlHasNonEmptyValue(webACL) &&
						!cfnYAMLNodeHasIfIntrinsic(resArn, 0) && !cfnYAMLNodeHasIfIntrinsic(webACL, 0) {
						fp.Hardening.HasWAFOrRateLimit = true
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
						fp.Hardening.HasWAFOrRateLimit = true
					}
					continue
				}
				fp.Hardening.HasMissingWAFOrRateLimit = true
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, resKeyNode.Line)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "cfn-alb-waf:"+resName),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("CloudFormation internet-facing LoadBalancer %q lacks an `AWS::WAFv2::WebACLAssociation`", resName),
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
				if yamlHasNonEmptyValue(webACL) && !cfnYAMLNodeHasIfIntrinsic(webACL, 0) {
					if allowPositive {
						fp.Hardening.HasWAFOrRateLimit = true
					}
					continue
				}
				fp.Hardening.HasMissingWAFOrRateLimit = true
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, resKeyNode.Line)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "cfn-cloudfront-waf:"+resName),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("CloudFormation AWS::CloudFront::Distribution %q omits `DistributionConfig.WebACLId`", resName),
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
						fp.Hardening.HasWAFOrRateLimit = true
					}
					continue
				}
				fp.Hardening.HasMissingWAFOrRateLimit = true
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, resKeyNode.Line)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "cfn-apigw-stage-waf:"+resName),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("CloudFormation %s %q lacks throttling settings or WAFv2 association", typeVal, resName),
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
