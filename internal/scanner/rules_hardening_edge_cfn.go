package scanner

import (
	"fmt"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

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
