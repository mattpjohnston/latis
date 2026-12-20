package scanner

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/odvcencio/gotreesitter"
	"golang.org/x/text/unicode/norm"
)

// --- Terraform File-Level Locals & Dynamic Iterator Scope ---

type hclJSONVariant struct {
	doc        any
	hasDupKeys bool
}

// hclCanonicalObjectKey normalizes HCL2 object keys and identifiers to Unicode NFC
// matching OpenTofu/HCL2 semantics while preserving exact case and significant whitespace.
func hclCanonicalObjectKey(k string) string {
	return norm.NFC.String(k)
}

type hclLocalVal struct {
	hasStr               bool
	str                  string
	hasNum               bool
	num                  float64
	hasBool              bool
	boolVal              bool
	hasStrList           bool
	strList              []string
	isEmptyList          bool
	isSet                bool
	isUnresolved         bool
	unresolvedElems      int
	listVals             []hclLocalVal
	objVal               map[string]hclLocalVal
	objHasDynamicKey     bool
	objShadowedVals      map[string][]hclLocalVal
	objShadowedTruncated map[string]bool
	ambiguousVal         bool
	rawAny               any
	hasRawAny            bool
	rawAnyVariants       []hclJSONVariant
	hasDupKeys           bool
	hadDirective         bool
	unverifiedBranches   bool
	fullyResolved        bool
	resolvedNodes        int
	unresolvedNodes      int
}

type hclEvalScope struct {
	parent       *hclEvalScope
	locals       map[string]hclLocalVal
	activeLocals map[string]bool
	visits       *int
	iterName     string
	hasIterVal   bool
	iterKey      string
	iterVal      hclLocalVal
}

const maxHCLResolutionNodeCount = 1 << 28

func saturatingAddHCLNodes(a, b int) int {
	if a >= maxHCLResolutionNodeCount || b >= maxHCLResolutionNodeCount {
		return maxHCLResolutionNodeCount
	}
	s := a + b
	if s > maxHCLResolutionNodeCount || s < 0 {
		return maxHCLResolutionNodeCount
	}
	return s
}

func (s hclEvalScope) isActiveLocal(name string) bool {
	for cur := &s; cur != nil; cur = cur.parent {
		if cur.activeLocals[name] {
			return true
		}
	}
	return false
}

func (s hclEvalScope) resolveRoot(rootIdent, attr1 string, isLeaf bool) (hclLocalVal, bool) {
	switch {
	case rootIdent == "local":
		canonAttr := hclCanonicalObjectKey(attr1)
		if s.isActiveLocal(canonAttr) {
			return hclLocalVal{}, false
		}
		v, ok := s.locals[canonAttr]
		if !ok {
			if s.parent != nil {
				return s.parent.resolveRoot(rootIdent, canonAttr, isLeaf)
			}
			return hclLocalVal{}, false
		}
		return v, true
	case s.hasIterVal && rootIdent == s.iterName:
		switch attr1 {
		case "value":
			return s.iterVal, true
		case "key":
			if isLeaf && !isTFInterpString(s.iterKey) {
				return hclLocalVal{
					hasStr:        true,
					str:           s.iterKey,
					fullyResolved: true,
					resolvedNodes: 2,
				}, true
			}
			return hclLocalVal{}, false
		default:
			return hclLocalVal{}, false
		}
	default:
		if s.parent != nil {
			return s.parent.resolveRoot(rootIdent, attr1, isLeaf)
		}
		return hclLocalVal{}, false
	}
}

type hclIterItem struct {
	key        string
	val        hclLocalVal
	unresolved bool
}

func hclNodeIdentifierText(node *gotreesitter.Node, lang *gotreesitter.Language, src []byte) string {
	if node == nil {
		return ""
	}
	for i := 0; i < node.NamedChildCount(); i++ {
		if node.NamedChild(i).Type(lang) == "identifier" {
			return strings.TrimSpace(node.NamedChild(i).Text(src))
		}
	}
	return ""
}

func hclResolveScopeVal(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (hclLocalVal, bool) {
	return hclResolveScopeValDepth(expr, lang, src, scope, 0)
}

func hclFloatToExactInt(v float64) (int, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v {
		return 0, false
	}
	const maxExactInt = float64(1 << 53)
	if v < -maxExactInt || v > maxExactInt {
		return 0, false
	}
	if strconv.IntSize == 32 && (v < float64(math.MinInt32) || v > float64(math.MaxInt32)) {
		return 0, false
	}
	return int(v), true
}

const maxHCLResolvedAltVariants = 32

func hclLocalValCollectPolicyVariants(lv hclLocalVal, out *[]hclJSONVariant, visits *int) (unverified, hadDir bool) {
	if lv.unverifiedBranches || lv.isUnresolved {
		unverified = true
	}
	if lv.hadDirective {
		hadDir = true
	}
	appendVariant := func(v hclJSONVariant) bool {
		if len(*out) >= maxHCLResolvedAltVariants {
			unverified = true
			return false
		}
		*out = append(*out, v)
		return true
	}
	switch {
	case lv.hasRawAny:
		if !appendVariant(hclJSONVariant{doc: lv.rawAny, hasDupKeys: true}) {
			return unverified, hadDir
		}
		for _, v := range lv.rawAnyVariants {
			if !appendVariant(hclJSONVariant{doc: v.doc, hasDupKeys: true}) {
				break
			}
		}
	case lv.hasStr:
		var doc any
		if err := json.Unmarshal([]byte(lv.str), &doc); err == nil {
			switch doc.(type) {
			case map[string]any, []any:
				appendVariant(hclJSONVariant{doc: doc, hasDupKeys: true})
			}
		}
	case len(lv.listVals) > 0:
		var meta hclAnyMeta
		if anyVal, _, ok := hclLocalValToAnyWithMeta(lv, 0, visits, &meta); ok {
			if meta.unverifiedBranches {
				unverified = true
			}
			if meta.hadDirective {
				hadDir = true
			}
			if slice, isSlice := anyVal.([]any); isSlice {
				if !appendVariant(hclJSONVariant{doc: slice, hasDupKeys: true}) {
					return unverified, hadDir
				}
			}
			for _, v := range meta.extraDocs {
				if !appendVariant(hclJSONVariant{doc: v.doc, hasDupKeys: true}) {
					break
				}
			}
		} else if meta.unverifiedBranches {
			unverified = true
		}
		for _, item := range lv.listVals {
			if item.unverifiedBranches {
				unverified = true
			}
			if item.hadDirective {
				hadDir = true
			}
			for _, v := range item.rawAnyVariants {
				if !appendVariant(hclJSONVariant{doc: v.doc, hasDupKeys: true}) {
					return unverified, hadDir
				}
			}
		}
	case lv.objVal != nil:
		var meta hclAnyMeta
		if anyVal, _, ok := hclLocalValToAnyWithMeta(lv, 0, visits, &meta); ok {
			if meta.unverifiedBranches {
				unverified = true
			}
			if meta.hadDirective {
				hadDir = true
			}
			if _, isMap := anyVal.(map[string]any); isMap {
				if !appendVariant(hclJSONVariant{doc: anyVal, hasDupKeys: true}) {
					return unverified, hadDir
				}
			}
			for _, v := range meta.extraDocs {
				if !appendVariant(hclJSONVariant{doc: v.doc, hasDupKeys: true}) {
					break
				}
			}
		} else if meta.unverifiedBranches {
			unverified = true
		}
	}
	return unverified, hadDir
}

func hclAppendProjectedAnyVariant(subVal any, out *[]hclJSONVariant) bool {
	switch x := subVal.(type) {
	case map[string]any, []any:
		if len(*out) >= maxHCLResolvedAltVariants {
			return false
		}
		*out = append(*out, hclJSONVariant{doc: x, hasDupKeys: true})
		return true
	case string:
		var decoded any
		if err := json.Unmarshal([]byte(x), &decoded); err == nil {
			switch decoded.(type) {
			case map[string]any, []any:
				if len(*out) >= maxHCLResolvedAltVariants {
					return false
				}
				*out = append(*out, hclJSONVariant{doc: decoded, hasDupKeys: true})
				return true
			}
		}
		return false
	default:
		return false
	}
}

func hclProjectVariantByKey(v hclJSONVariant, lookupKey string, out *[]hclJSONVariant) (unverified bool) {
	m, ok := v.doc.(map[string]any)
	if !ok {
		return true
	}
	lookupKey = hclCanonicalObjectKey(lookupKey)
	var matched []any
	if val, exists := m[lookupKey]; exists {
		matched = append(matched, val)
	}
	var altKeys []string
	for k := range m {
		if k == lookupKey {
			continue
		}
		if isTFInterpString(k) || hclCanonicalObjectKey(k) == lookupKey {
			altKeys = append(altKeys, k)
		}
	}
	sort.Strings(altKeys)
	for _, k := range altKeys {
		matched = append(matched, m[k])
	}
	if len(matched) == 0 {
		return true
	}
	for _, subVal := range matched {
		if !hclAppendProjectedAnyVariant(subVal, out) {
			unverified = true
		}
	}
	return unverified
}

func hclProjectVariantByIndex(v hclJSONVariant, idx int, out *[]hclJSONVariant) (unverified bool) {
	slice, ok := v.doc.([]any)
	if !ok || idx < 0 || idx >= len(slice) {
		return true
	}
	if !hclAppendProjectedAnyVariant(slice[idx], out) {
		return true
	}
	return false
}

func hclResolveScopeValSteps(cur hclLocalVal, parentNode *gotreesitter.Node, startIdx int, lang *gotreesitter.Language, src []byte, scope hclEvalScope, depth int) (hclLocalVal, bool) {
	if depth > 16 {
		return hclLocalVal{}, false
	}
	inheritDupKeys := false
	inheritUnverified := false
	inheritHadDirective := false
	inheritAmbiguous := false
	var altCandidates []hclLocalVal
	var steppedVariants []hclJSONVariant

	seedSteppedFromVal := func(v hclLocalVal) {
		if !v.ambiguousVal && len(v.rawAnyVariants) == 0 {
			return
		}
		inheritAmbiguous = true
		inheritDupKeys = true
		if v.unverifiedBranches {
			inheritUnverified = true
		}
		if v.hadDirective {
			inheritHadDirective = true
		}
		added := 0
		for _, rv := range v.rawAnyVariants {
			if len(steppedVariants) >= maxHCLResolvedAltVariants {
				inheritUnverified = true
				break
			}
			steppedVariants = append(steppedVariants, rv)
			added++
		}
		if v.objVal == nil && len(v.listVals) == 0 && v.hasRawAny {
			if len(steppedVariants) >= maxHCLResolvedAltVariants {
				inheritUnverified = true
			} else {
				steppedVariants = append(steppedVariants, hclJSONVariant{doc: v.rawAny, hasDupKeys: true})
				added++
			}
		}
		if added == 0 {
			inheritUnverified = true
		}
	}

	if startIdx < parentNode.NamedChildCount() {
		seedSteppedFromVal(cur)
	}

	collectSiblingCandidates := func(obj hclLocalVal, lookupKey string, stepIdx int) {
		hasKeyShadow := len(obj.objShadowedVals[lookupKey]) > 0
		hasKeyTruncated := obj.objShadowedTruncated[lookupKey]
		if !obj.objHasDynamicKey && !hasKeyShadow && !hasKeyTruncated {
			return
		}
		inheritDupKeys = true
		inheritAmbiguous = true
		if hasKeyTruncated {
			inheritUnverified = true
		}
		var sibs []hclLocalVal
		if obj.objHasDynamicKey && obj.objVal != nil {
			var extraKeys []string
			for k := range obj.objVal {
				if k == lookupKey {
					continue
				}
				if isTFInterpString(k) {
					extraKeys = append(extraKeys, k)
				}
			}
			sort.Strings(extraKeys)
			for _, k := range extraKeys {
				sibs = append(sibs, obj.objVal[k])
			}
		}
		if hasKeyShadow {
			sibs = append(sibs, obj.objShadowedVals[lookupKey]...)
		}
		for _, sib := range sibs {
			if sib.unverifiedBranches || sib.isUnresolved {
				inheritUnverified = true
			}
			if sib.hadDirective {
				inheritHadDirective = true
			}
			if len(altCandidates) >= maxHCLResolvedAltVariants {
				inheritUnverified = true
				break
			}
			if stepIdx+1 >= parentNode.NamedChildCount() {
				altCandidates = append(altCandidates, sib)
			} else if nextSib, okS := hclResolveScopeValSteps(sib, parentNode, stepIdx+1, lang, src, scope, depth+1); okS {
				if nextSib.unverifiedBranches {
					inheritUnverified = true
				}
				if nextSib.hadDirective {
					inheritHadDirective = true
				}
				altCandidates = append(altCandidates, nextSib)
			} else {
				inheritUnverified = true
			}
		}
	}

	stepObjectLookup := func(lookupKey string, stepIdx int) (ok, stop bool) {
		lookupKey = hclCanonicalObjectKey(lookupKey)
		if len(steppedVariants) > 0 {
			var nextStepped []hclJSONVariant
			for _, sv := range steppedVariants {
				if hclProjectVariantByKey(sv, lookupKey, &nextStepped) {
					inheritUnverified = true
				}
			}
			steppedVariants = nextStepped
			if inheritAmbiguous && len(steppedVariants) == 0 {
				inheritUnverified = true
			}
		}
		if cur.objVal == nil {
			if inheritAmbiguous && (len(steppedVariants) > 0 || inheritUnverified) {
				cur = hclLocalVal{hasDupKeys: true, ambiguousVal: true, fullyResolved: false}
				return true, len(steppedVariants) == 0
			}
			return false, false
		}
		collectSiblingCandidates(cur, lookupKey, stepIdx)
		if next, exists := cur.objVal[lookupKey]; exists {
			if next.ambiguousVal || len(next.rawAnyVariants) > 0 {
				if stepIdx+1 < parentNode.NamedChildCount() {
					seedSteppedFromVal(next)
				} else {
					inheritAmbiguous = true
					inheritDupKeys = true
				}
			}
			cur = next
			return true, false
		}
		if (cur.objHasDynamicKey || len(cur.objShadowedVals[lookupKey]) > 0 || cur.objShadowedTruncated[lookupKey]) && (len(altCandidates) > 0 || inheritUnverified) {
			if stepIdx+1 < parentNode.NamedChildCount() && len(steppedVariants) > 0 {
				inheritUnverified = true
			}
			cur = hclLocalVal{hasDupKeys: true, ambiguousVal: true, fullyResolved: false}
			return true, true
		}
		if inheritAmbiguous && (len(steppedVariants) > 0 || inheritUnverified) {
			cur = hclLocalVal{hasDupKeys: true, ambiguousVal: true, fullyResolved: false}
			return true, len(steppedVariants) == 0
		}
		return false, false
	}

	stepListIndex := func(idx int, stepIdx int) (ok, stop bool) {
		if len(steppedVariants) > 0 {
			var nextStepped []hclJSONVariant
			for _, sv := range steppedVariants {
				if hclProjectVariantByIndex(sv, idx, &nextStepped) {
					inheritUnverified = true
				}
			}
			steppedVariants = nextStepped
			if inheritAmbiguous && len(steppedVariants) == 0 {
				inheritUnverified = true
			}
		}
		if !cur.isSet && idx >= 0 && idx < len(cur.listVals) {
			next := cur.listVals[idx]
			if next.ambiguousVal || len(next.rawAnyVariants) > 0 {
				if stepIdx+1 < parentNode.NamedChildCount() {
					seedSteppedFromVal(next)
				} else {
					inheritAmbiguous = true
					inheritDupKeys = true
				}
			}
			cur = next
			return true, false
		}
		if inheritAmbiguous && (len(steppedVariants) > 0 || inheritUnverified) {
			cur = hclLocalVal{hasDupKeys: true, ambiguousVal: true, fullyResolved: false}
			return true, len(steppedVariants) == 0
		}
		return false, false
	}

	for i := startIdx; i < parentNode.NamedChildCount(); i++ {
		ch := parentNode.NamedChild(i)
		switch ch.Type(lang) {
		case "get_attr":
			attrIdent := hclNodeIdentifierText(ch, lang, src)
			if attrIdent == "" {
				return hclLocalVal{}, false
			}
			ok, stop := stepObjectLookup(attrIdent, i)
			if !ok {
				return hclLocalVal{}, false
			}
			if stop {
				i = parentNode.NamedChildCount()
			}
		case "index":
			if ch.HasError() || ch.NamedChildCount() != 1 {
				return hclLocalVal{}, false
			}
			inner := ch.NamedChild(0)
			switch inner.Type(lang) {
			case "new_index":
				if inner.NamedChildCount() != 1 {
					return hclLocalVal{}, false
				}
				keyExpr := inner.NamedChild(0)
				if keyExpr == nil || keyExpr.HasError() {
					return hclLocalVal{}, false
				}
				if s, okS := hclExactStaticString(keyExpr, lang, src); okS {
					ok, stop := stepObjectLookup(s, i)
					if !ok {
						return hclLocalVal{}, false
					}
					if stop {
						i = parentNode.NamedChildCount()
					}
				} else if num, okN := hclEvalStaticNumber(keyExpr, lang, src); okN {
					idx, okI := hclFloatToExactInt(num)
					if !okI {
						return hclLocalVal{}, false
					}
					ok, stop := stepListIndex(idx, i)
					if !ok {
						return hclLocalVal{}, false
					}
					if stop {
						i = parentNode.NamedChildCount()
					}
				} else if kv, okK := hclResolveScopeValDepth(keyExpr, lang, src, scope, depth+1); okK {
					if kv.hasDupKeys || kv.ambiguousVal || len(kv.rawAnyVariants) > 0 {
						inheritDupKeys = true
						inheritAmbiguous = true
						inheritUnverified = true
					}
					if kv.unverifiedBranches {
						inheritUnverified = true
					}
					if kv.hadDirective {
						inheritHadDirective = true
					}
					switch {
					case kv.hasStr:
						ok, stop := stepObjectLookup(kv.str, i)
						if !ok {
							return hclLocalVal{}, false
						}
						if stop {
							i = parentNode.NamedChildCount()
						}
					case kv.hasNum:
						idx, okI := hclFloatToExactInt(kv.num)
						if !okI {
							return hclLocalVal{}, false
						}
						ok, stop := stepListIndex(idx, i)
						if !ok {
							return hclLocalVal{}, false
						}
						if stop {
							i = parentNode.NamedChildCount()
						}
					default:
						return hclLocalVal{}, false
					}
				} else if rendered, resolved, isTmpl := hclResolveTemplateStringInScopeDepth(keyExpr, lang, src, scope, depth+1); isTmpl && resolved && !isTFInterpString(rendered) {
					ok, stop := stepObjectLookup(rendered, i)
					if !ok {
						return hclLocalVal{}, false
					}
					if stop {
						i = parentNode.NamedChildCount()
					}
				} else {
					return hclLocalVal{}, false
				}
			case "legacy_index":
				raw := strings.TrimPrefix(strings.TrimSpace(inner.Text(src)), ".")
				idx, err := strconv.Atoi(raw)
				if err != nil {
					return hclLocalVal{}, false
				}
				ok, stop := stepListIndex(idx, i)
				if !ok {
					return hclLocalVal{}, false
				}
				if stop {
					i = parentNode.NamedChildCount()
				}
			default:
				return hclLocalVal{}, false
			}
		default:
			return hclLocalVal{}, false
		}
	}

	if len(altCandidates) > 0 || len(steppedVariants) > 0 {
		if !cur.hasRawAny {
			switch {
			case cur.hasStr:
				var doc any
				if err := json.Unmarshal([]byte(cur.str), &doc); err == nil {
					switch doc.(type) {
					case map[string]any, []any:
						if jsonBytesHasDuplicateCIKeys([]byte(cur.str)) {
							inheritDupKeys = true
						}
						cur.rawAny = doc
						cur.hasRawAny = true
						cur.hasStr = false
						cur.str = ""
					}
				}
			case cur.objVal != nil, len(cur.listVals) > 0:
				var meta hclAnyMeta
				if anyVal, resolved, ok := hclLocalValToAnyWithMeta(cur, 0, scope.visits, &meta); ok {
					if meta.hasDupKeys {
						inheritDupKeys = true
					}
					if meta.hadDirective {
						inheritHadDirective = true
					}
					if meta.unverifiedBranches {
						inheritUnverified = true
					}
					switch anyVal.(type) {
					case map[string]any, []any:
						cur.rawAny = anyVal
						cur.hasRawAny = true
						cur.fullyResolved = cur.fullyResolved && resolved
					}
				} else if meta.unverifiedBranches {
					inheritUnverified = true
				}
			case cur.isEmptyList:
				cur.rawAny = []any{}
				cur.hasRawAny = true
			}
		}
		extraVariants := make([]hclJSONVariant, 0, len(steppedVariants)+len(altCandidates))
		extraVariants = append(extraVariants, steppedVariants...)
		for _, cand := range altCandidates {
			unv, hadDir := hclLocalValCollectPolicyVariants(cand, &extraVariants, scope.visits)
			if unv {
				inheritUnverified = true
			}
			if hadDir {
				inheritHadDirective = true
			}
		}
		if len(extraVariants) > 0 {
			combined := make([]hclJSONVariant, 0, len(cur.rawAnyVariants)+len(extraVariants))
			combined = append(combined, cur.rawAnyVariants...)
			for _, ev := range extraVariants {
				if len(combined) >= maxHCLResolvedAltVariants {
					inheritUnverified = true
					break
				}
				combined = append(combined, ev)
			}
			cur.rawAnyVariants = combined
			if !cur.hasRawAny && len(cur.rawAnyVariants) > 0 {
				cur.rawAny = cur.rawAnyVariants[0].doc
				cur.hasRawAny = true
				cur.hasStr = false
				cur.str = ""
				cur.hasDupKeys = cur.hasDupKeys || cur.rawAnyVariants[0].hasDupKeys
				cur.rawAnyVariants = cur.rawAnyVariants[1:]
				cur.isUnresolved = false
			}
		}
	}
	if inheritAmbiguous {
		cur.ambiguousVal = true
		cur.fullyResolved = false
	}
	if inheritDupKeys {
		cur.hasDupKeys = true
		cur.fullyResolved = false
	}
	if inheritUnverified {
		cur.unverifiedBranches = true
		cur.fullyResolved = false
	}
	if inheritHadDirective {
		cur.hadDirective = true
		cur.fullyResolved = false
	}
	if cur.isUnresolved && !cur.unverifiedBranches {
		return hclLocalVal{}, false
	}
	return cur, true
}

func hclResolveScopeValDepth(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, depth int) (hclLocalVal, bool) {
	if depth > 16 {
		return hclLocalVal{}, false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return hclLocalVal{}, false
	}
	if inner, ok := hclTemplateExactSingleInterpExpr(n, lang, src); ok {
		n = hclUnwrapExpr(inner, lang)
		if n == nil || n.HasError() {
			return hclLocalVal{}, false
		}
	}
	for n != nil && n.Type(lang) == "parenthesized_expression" && n.NamedChildCount() == 1 {
		n = hclUnwrapExpr(n.NamedChild(0), lang)
	}
	if n == nil || n.HasError() || n.Type(lang) != "expression" || n.NamedChildCount() < 2 {
		return hclLocalVal{}, false
	}
	first := n.NamedChild(0)
	if first == nil || first.Type(lang) != "variable_expr" {
		return hclLocalVal{}, false
	}
	rootIdent := hclNodeIdentifierText(first, lang, src)
	if rootIdent == "" {
		return hclLocalVal{}, false
	}
	second := n.NamedChild(1)
	if second == nil || second.Type(lang) != "get_attr" {
		return hclLocalVal{}, false
	}
	attr1 := hclNodeIdentifierText(second, lang, src)
	if attr1 == "" {
		return hclLocalVal{}, false
	}
	cur, ok := scope.resolveRoot(rootIdent, attr1, n.NamedChildCount() == 2)
	if !ok {
		return hclLocalVal{}, false
	}
	return hclResolveScopeValSteps(cur, n, 2, lang, src, scope, depth)
}

func hclIndexNodeIsStatic(idxNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if idxNode == nil || idxNode.HasError() || idxNode.Type(lang) != "index" || idxNode.NamedChildCount() != 1 {
		return false
	}
	inner := idxNode.NamedChild(0)
	switch inner.Type(lang) {
	case "new_index":
		if inner.NamedChildCount() != 1 {
			return false
		}
		keyExpr := inner.NamedChild(0)
		if keyExpr == nil || keyExpr.HasError() {
			return false
		}
		if s, ok := hclExprStaticString(keyExpr, lang, src); ok {
			return strings.TrimSpace(s) != ""
		}
		if num, ok := hclEvalStaticNumber(keyExpr, lang, src); ok {
			idx, okI := hclFloatToExactInt(num)
			return okI && idx >= 0
		}
		return false
	case "legacy_index":
		raw := strings.TrimPrefix(strings.TrimSpace(inner.Text(src)), ".")
		if raw == "" {
			return false
		}
		n, err := strconv.Atoi(raw)
		return err == nil && n >= 0
	default:
		return false
	}
}

func hclExtractAttrPath(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) ([]string, bool) {
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return nil, false
	}
	if n.Type(lang) != "expression" || n.NamedChildCount() < 2 {
		return nil, false
	}
	first := n.NamedChild(0)
	if first == nil || first.Type(lang) != "variable_expr" {
		return nil, false
	}
	var rootIdent string
	for i := 0; i < first.NamedChildCount(); i++ {
		if first.NamedChild(i).Type(lang) == "identifier" {
			rootIdent = strings.TrimSpace(first.NamedChild(i).Text(src))
			break
		}
	}
	if rootIdent == "" {
		return nil, false
	}
	parts := make([]string, 0, n.NamedChildCount())
	parts = append(parts, rootIdent)
	seenIndex := false
	for i := 1; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		if ch.Type(lang) == "index" {
			// Allow a single static index step (e.g. `[0]` or `["prod"]`) only immediately after a
			// managed resource or data-source instance name followed by a trailing attribute lookup,
			// never on `local.*`, `var.*`, or dynamic iterator accesses.
			isManagedResPos := len(parts) == 2 && isTFProviderResourceType(parts[0]) && parts[1] != "value" && parts[1] != "key"
			isDataResPos := len(parts) == 3 && parts[0] == "data" && isTFProviderResourceType(parts[1])
			if !seenIndex && (isManagedResPos || isDataResPos) && i+1 < n.NamedChildCount() && hclIndexNodeIsStatic(ch, lang, src) {
				seenIndex = true
				continue
			}
			return nil, false
		}
		if ch.Type(lang) != "get_attr" {
			return nil, false
		}
		var attrIdent string
		for j := 0; j < ch.NamedChildCount(); j++ {
			if ch.NamedChild(j).Type(lang) == "identifier" {
				attrIdent = strings.TrimSpace(ch.NamedChild(j).Text(src))
				break
			}
		}
		if attrIdent == "" {
			return nil, false
		}
		parts = append(parts, attrIdent)
	}
	return parts, len(parts) >= 2
}

func countAnyResolutionStats(v any, depth int, visits *int) (resolved, unresolved int) {
	if depth > 16 {
		return 0, 0
	}
	if visits != nil {
		*visits++
		if *visits > maxScannerYAMLNodeVisits {
			return 0, 1
		}
	}
	switch x := v.(type) {
	case nil:
		return 1, 0
	case string:
		if isTFInterpString(x) {
			return 0, 1
		}
		return 1, 0
	case bool, float64, int:
		return 1, 0
	case []any:
		r, u := 1, 0
		for _, elem := range x {
			if visits != nil && *visits > maxScannerYAMLNodeVisits {
				u = saturatingAddHCLNodes(u, 1)
				break
			}
			er, eu := countAnyResolutionStats(elem, depth+1, visits)
			r = saturatingAddHCLNodes(r, er)
			u = saturatingAddHCLNodes(u, eu)
		}
		return r, u
	case map[string]any:
		r, u := 1, 0
		for k, val := range x {
			if visits != nil && *visits > maxScannerYAMLNodeVisits {
				u = saturatingAddHCLNodes(u, 1)
				break
			}
			if isTFInterpString(k) {
				u = saturatingAddHCLNodes(u, 1)
			} else {
				r = saturatingAddHCLNodes(r, 1)
			}
			vr, vu := countAnyResolutionStats(val, depth+1, visits)
			r = saturatingAddHCLNodes(r, vr)
			u = saturatingAddHCLNodes(u, vu)
		}
		return r, u
	default:
		return 0, 1
	}
}

func hclLocalValImproved(prev, next hclLocalVal) bool {
	if prev.fullyResolved != next.fullyResolved {
		return next.fullyResolved
	}
	if prev.resolvedNodes != next.resolvedNodes {
		return next.resolvedNodes > prev.resolvedNodes
	}
	return next.unresolvedNodes < prev.unresolvedNodes
}

func collectTFFileLocals(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) map[string]hclLocalVal {
	locals, _ := collectTFFileLocalsWithBudget(root, lang, src)
	return locals
}

func collectTFFileLocalsWithBudget(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (map[string]hclLocalVal, bool) {
	if root == nil {
		return nil, false
	}
	var rawAttrs []struct {
		name string
		expr *gotreesitter.Node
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
						attrName = hclCanonicalObjectKey(strings.TrimSpace(part.Text(src)))
					}
				case "expression":
					exprNode = part
				}
			}
			if attrName != "" && exprNode != nil {
				rawAttrs = append(rawAttrs, struct {
					name string
					expr *gotreesitter.Node
				}{name: attrName, expr: exprNode})
			}
		}
	}
	if len(rawAttrs) == 0 {
		return nil, false
	}
	locals := make(map[string]hclLocalVal, len(rawAttrs))
	maxPasses := min(len(rawAttrs)+1, 16)
	visits := 0
	budgetExceeded := false
	activeLocals := make(map[string]bool, 1)
	// Resolve up to min(len(rawAttrs)+1, 16) passes with a shared visit budget so forward-referenced
	// local chains converge cleanly while DAGs and cycles terminate in bounded time.
	for pass := 0; pass < maxPasses; pass++ {
		if visits > maxScannerYAMLNodeVisits {
			budgetExceeded = true
			break
		}
		scope := hclEvalScope{
			locals:       locals,
			activeLocals: activeLocals,
			visits:       &visits,
		}
		changed := false
		for _, attr := range rawAttrs {
			if visits > maxScannerYAMLNodeVisits {
				budgetExceeded = true
				break
			}
			existing, exists := locals[attr.name]
			if exists && existing.fullyResolved {
				continue
			}
			activeLocals[attr.name] = true
			val, ok := hclEvalLocalExpr(attr.expr, lang, src, scope, 0)
			delete(activeLocals, attr.name)
			if visits > maxScannerYAMLNodeVisits {
				budgetExceeded = true
				break
			}
			if ok {
				if !exists || hclLocalValImproved(existing, val) {
					locals[attr.name] = val
					changed = true
				}
			}
		}
		if visits > maxScannerYAMLNodeVisits {
			budgetExceeded = true
			break
		}
		if !changed {
			break
		}
	}
	return locals, budgetExceeded
}

func hclEvalLocalExpr(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, depth int) (hclLocalVal, bool) {
	if depth > 16 {
		return hclLocalVal{}, false
	}
	if scope.visits != nil {
		*scope.visits++
		if *scope.visits > maxScannerYAMLNodeVisits {
			return hclLocalVal{}, false
		}
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() || n.Type(lang) == "conditional" {
		return hclLocalVal{}, false
	}
	if s, ok := hclExactStaticString(n, lang, src); ok {
		resNodes, unresNodes := 2, 0
		if isTFInterpString(s) {
			resNodes, unresNodes = 1, 1
		}
		return hclLocalVal{
			hasStr:          true,
			str:             s,
			fullyResolved:   true,
			resolvedNodes:   resNodes,
			unresolvedNodes: unresNodes,
		}, true
	}
	if innerExpr, delegates := hclSingleInterpDelegatesToAny(n, lang, src, scope); delegates {
		return hclEvalLocalExpr(innerExpr, lang, src, scope, depth+1)
	}
	if variants, interpolated, hadDirective, unverifiedBranches, ok := hclRenderTemplateJSONVariantsInScope(n, lang, src, scope); ok && (interpolated || unverifiedBranches) {
		var parsed []hclJSONVariant
		for _, rendered := range variants {
			var doc any
			if err := json.Unmarshal([]byte(rendered), &doc); err == nil {
				if _, isMap := doc.(map[string]any); isMap {
					parsed = append(parsed, hclJSONVariant{
						doc:        doc,
						hasDupKeys: jsonBytesHasDuplicateCIKeys([]byte(rendered)),
					})
				}
			}
		}
		if len(parsed) > 0 {
			statsVisits := scope.visits
			if statsVisits == nil {
				localStatsVisits := 0
				statsVisits = &localStatsVisits
			}
			resNodes, unresNodes := 1, 0
			for _, p := range parsed {
				pr, pu := countAnyResolutionStats(p.doc, 0, statsVisits)
				if *statsVisits > maxScannerYAMLNodeVisits {
					return hclLocalVal{
						unverifiedBranches: true,
						hadDirective:       true,
						fullyResolved:      false,
						resolvedNodes:      1,
						unresolvedNodes:    1,
					}, true
				}
				resNodes = saturatingAddHCLNodes(resNodes, pr)
				unresNodes = saturatingAddHCLNodes(unresNodes, pu)
			}
			lv := hclLocalVal{
				rawAny:             parsed[0].doc,
				hasRawAny:          true,
				hasDupKeys:         parsed[0].hasDupKeys,
				hadDirective:       hadDirective,
				unverifiedBranches: unverifiedBranches,
				fullyResolved:      false,
				resolvedNodes:      resNodes,
				unresolvedNodes:    unresNodes,
			}
			if len(parsed) > 1 {
				lv.rawAnyVariants = parsed[1:]
			}
			return lv, true
		}
		if unverifiedBranches {
			return hclLocalVal{
				unverifiedBranches: true,
				hadDirective:       true,
				fullyResolved:      false,
				resolvedNodes:      1,
				unresolvedNodes:    1,
			}, true
		}
	}
	if b, ok := hclExprStaticBool(n, lang, src); ok {
		return hclLocalVal{hasBool: true, boolVal: b, fullyResolved: true, resolvedNodes: 1}, true
	}
	if num, ok := hclEvalStaticNumber(n, lang, src); ok {
		return hclLocalVal{hasNum: true, num: num, fullyResolved: true, resolvedNodes: 1}, true
	}
	if lv, ok := hclResolveScopeVal(n, lang, src, scope); ok {
		return lv, true
	}
	if subTmpl, _ := hclExprTemplateNode(n, lang); subTmpl != nil {
		if rendered, _, hadDir, unv, ok := hclRenderTemplatePassesInScope(n, lang, src, scope, false); ok && len(rendered) == 1 && !hadDir && !unv && !isTFInterpString(rendered[0]) && len(rendered[0]) <= 16384 {
			return hclLocalVal{
				hasStr:          true,
				str:             rendered[0],
				fullyResolved:   true,
				resolvedNodes:   2,
				unresolvedNodes: 0,
			}, true
		}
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
		if argsNode != nil && argsNode.NamedChildCount() == 1 {
			switch strings.ToLower(fnName) {
			case "toset":
				v, ok := hclEvalLocalExpr(argsNode.NamedChild(0), lang, src, scope, depth+1)
				if ok {
					v.isSet = true
				}
				return v, ok
			case "tolist":
				v, ok := hclEvalLocalExpr(argsNode.NamedChild(0), lang, src, scope, depth+1)
				if ok {
					v.isSet = false
				}
				return v, ok
			case "tomap":
				return hclEvalLocalExpr(argsNode.NamedChild(0), lang, src, scope, depth+1)
			case "jsonencode":
				var meta hclAnyMeta
				if anyVal, fullyResolved, ok := hclExprToAnyInScopeWithDup(argsNode.NamedChild(0), lang, src, scope, depth+1, &meta); ok {
					statsVisits := scope.visits
					if statsVisits == nil {
						localStatsVisits := 0
						statsVisits = &localStatsVisits
					}
					resNodes, unresNodes := countAnyResolutionStats(anyVal, 0, statsVisits)
					if *statsVisits > maxScannerYAMLNodeVisits {
						return hclLocalVal{
							unverifiedBranches: true,
							hadDirective:       true,
							fullyResolved:      false,
							resolvedNodes:      1,
							unresolvedNodes:    1,
						}, true
					}
					resNodes = saturatingAddHCLNodes(1, resNodes)
					for _, extra := range meta.extraDocs {
						er, eu := countAnyResolutionStats(extra.doc, 0, statsVisits)
						if *statsVisits > maxScannerYAMLNodeVisits {
							return hclLocalVal{
								unverifiedBranches: true,
								hadDirective:       true,
								fullyResolved:      false,
								resolvedNodes:      1,
								unresolvedNodes:    1,
							}, true
						}
						resNodes = saturatingAddHCLNodes(resNodes, er)
						unresNodes = saturatingAddHCLNodes(unresNodes, eu)
					}
					return hclLocalVal{
						rawAny:             anyVal,
						hasRawAny:          true,
						rawAnyVariants:     meta.extraDocs,
						hasDupKeys:         meta.hasDupKeys,
						hadDirective:       meta.hadDirective,
						unverifiedBranches: meta.unverifiedBranches,
						fullyResolved:      fullyResolved && !meta.unverifiedBranches,
						resolvedNodes:      resNodes,
						unresolvedNodes:    unresNodes,
					}, true
				} else if meta.unverifiedBranches {
					return hclLocalVal{
						unverifiedBranches: true,
						hadDirective:       true,
						fullyResolved:      false,
						resolvedNodes:      1,
						unresolvedNodes:    1,
					}, true
				}
			}
		}
		return hclLocalVal{}, false
	}
	if n.Type(lang) == "collection_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	switch n.Type(lang) {
	case "tuple":
		var listVals []hclLocalVal
		var strList []string
		allStr := true
		allResolved := true
		hasDupKeys := false
		hadDirective := false
		unverifiedBranches := false
		unresolvedElems := 0
		resolvedNodes := 1
		unresolvedNodes := 0
		elemCount := 0
		for i := 0; i < n.NamedChildCount(); i++ {
			if scope.visits != nil && *scope.visits > maxScannerYAMLNodeVisits {
				return hclLocalVal{}, false
			}
			ch := n.NamedChild(i)
			t := ch.Type(lang)
			if t == "tuple_start" || t == "tuple_end" {
				continue
			}
			elemCount++
			ev, ok := hclEvalLocalExpr(ch, lang, src, scope, depth+1)
			if scope.visits != nil && *scope.visits > maxScannerYAMLNodeVisits {
				return hclLocalVal{}, false
			}
			if !ok {
				allResolved = false
				allStr = false
				unresolvedElems++
				unresolvedNodes = saturatingAddHCLNodes(unresolvedNodes, 1)
				listVals = append(listVals, hclLocalVal{isUnresolved: true, unresolvedNodes: 1})
				continue
			}
			if !ev.fullyResolved {
				allResolved = false
			}
			hasDupKeys = hasDupKeys || ev.hasDupKeys
			hadDirective = hadDirective || ev.hadDirective
			unverifiedBranches = unverifiedBranches || ev.unverifiedBranches
			resolvedNodes = saturatingAddHCLNodes(resolvedNodes, ev.resolvedNodes)
			unresolvedNodes = saturatingAddHCLNodes(unresolvedNodes, ev.unresolvedNodes)
			listVals = append(listVals, ev)
			if ev.hasStr {
				strList = append(strList, ev.str)
			} else {
				allStr = false
			}
		}
		if elemCount == 0 {
			return hclLocalVal{isEmptyList: true, fullyResolved: true, resolvedNodes: 1}, true
		}
		return hclLocalVal{
			hasStrList:         allStr && len(strList) > 0,
			strList:            strList,
			unresolvedElems:    unresolvedElems,
			listVals:           listVals,
			hasDupKeys:         hasDupKeys,
			hadDirective:       hadDirective,
			unverifiedBranches: unverifiedBranches,
			fullyResolved:      allResolved && !unverifiedBranches,
			resolvedNodes:      resolvedNodes,
			unresolvedNodes:    unresolvedNodes,
		}, true
	case "object":
		obj := make(map[string]hclLocalVal)
		seenKeys := make(map[string]bool, n.NamedChildCount())
		var objShadowed map[string][]hclLocalVal
		var objShadowedTruncated map[string]bool
		allResolved := true
		hasDupKeys := false
		hadDirective := false
		unverifiedBranches := false
		hasDynamicKey := false
		unresolvedElems := 0
		elemCount := 0
		for i := 0; i < n.NamedChildCount(); i++ {
			if scope.visits != nil && *scope.visits > maxScannerYAMLNodeVisits {
				return hclLocalVal{}, false
			}
			elem := n.NamedChild(i)
			if elem.Type(lang) != "object_elem" || elem.NamedChildCount() < 2 {
				continue
			}
			elemCount++
			key, keyResolved := hclResolveObjectElemKey(elem.NamedChild(0), lang, src, scope)
			if !keyResolved {
				allResolved = false
				hasDynamicKey = true
				if !isTFInterpString(key) {
					key = hclInterpPlaceholder
				}
				if _, exists := obj[key]; exists {
					key = fmt.Sprintf("%s#%d", key, elemCount)
				}
			}
			if seenKeys[key] {
				hasDupKeys = true
				if objShadowed == nil {
					objShadowed = make(map[string][]hclLocalVal)
				}
				if prev, exact := obj[key]; exact {
					if len(objShadowed[key]) < maxHCLResolvedAltVariants {
						objShadowed[key] = append(objShadowed[key], prev)
					} else {
						unverifiedBranches = true
						if objShadowedTruncated == nil {
							objShadowedTruncated = make(map[string]bool)
						}
						objShadowedTruncated[key] = true
					}
				}
			}
			seenKeys[key] = true
			ev, ok := hclEvalLocalExpr(elem.NamedChild(1), lang, src, scope, depth+1)
			if scope.visits != nil && *scope.visits > maxScannerYAMLNodeVisits {
				return hclLocalVal{}, false
			}
			if !ok {
				allResolved = false
				obj[key] = hclLocalVal{isUnresolved: true, unresolvedNodes: 1}
				continue
			}
			if !ev.fullyResolved {
				allResolved = false
			}
			hasDupKeys = hasDupKeys || ev.hasDupKeys
			hadDirective = hadDirective || ev.hadDirective
			unverifiedBranches = unverifiedBranches || ev.unverifiedBranches
			obj[key] = ev
		}
		if hasDynamicKey && elemCount > 1 {
			hasDupKeys = true
		}
		resolvedNodes := 1
		unresolvedNodes := unresolvedElems
		for k, elem := range obj {
			if isTFInterpString(k) {
				unresolvedNodes = saturatingAddHCLNodes(unresolvedNodes, 1)
			} else {
				resolvedNodes = saturatingAddHCLNodes(resolvedNodes, 1)
			}
			resolvedNodes = saturatingAddHCLNodes(resolvedNodes, elem.resolvedNodes)
			unresolvedNodes = saturatingAddHCLNodes(unresolvedNodes, elem.unresolvedNodes)
		}
		return hclLocalVal{
			objVal:               obj,
			objHasDynamicKey:     hasDynamicKey,
			objShadowedVals:      objShadowed,
			objShadowedTruncated: objShadowedTruncated,
			unresolvedElems:      unresolvedElems,
			hasDupKeys:           hasDupKeys,
			hadDirective:         hadDirective,
			unverifiedBranches:   unverifiedBranches,
			fullyResolved:        allResolved && !unverifiedBranches,
			resolvedNodes:        resolvedNodes,
			unresolvedNodes:      unresolvedNodes,
		}, true
	}
	return hclLocalVal{}, false
}

func hclExprResolveStringInScope(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (string, bool) {
	return hclExprResolveStringInScopeDepth(expr, lang, src, scope, 0)
}

func hclExprResolveStringInScopeDepth(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, depth int) (string, bool) {
	if depth > maxHCLSingleInterpDepth {
		return "", false
	}
	if s, ok := hclExactStaticString(expr, lang, src); ok {
		return s, true
	}
	target := expr
	if inner, ok := hclTemplateExactSingleInterpExpr(expr, lang, src); ok {
		if s, okS := hclExactStaticString(inner, lang, src); okS {
			return s, true
		}
		target = inner
	}
	if v, found := hclResolveScopeValDepth(target, lang, src, scope, depth+1); found {
		if v.hasDupKeys || v.unverifiedBranches || len(v.rawAnyVariants) > 0 {
			return "", false
		}
		if v.hasStr {
			return v.str, true
		}
		if v.hasNum {
			return strconv.FormatFloat(v.num, 'f', -1, 64), true
		}
	}
	return "", false
}

func hclExprResolveIntInScope(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (int, bool) {
	if v, ok := hclEvalStaticNumber(expr, lang, src); ok {
		return hclFloatToExactInt(v)
	}
	if v, found := hclResolveScopeVal(expr, lang, src, scope); found {
		if v.hasDupKeys || v.unverifiedBranches {
			return 0, false
		}
		if v.hasNum {
			return hclFloatToExactInt(v.num)
		}
		if v.hasStr {
			if n, err := strconv.Atoi(strings.TrimSpace(v.str)); err == nil {
				return n, true
			}
		}
	}
	if s, ok := hclExactStaticString(expr, lang, src); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
			return n, true
		}
	}
	return 0, false
}

func hclExprResolveStringsInScope(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) ([]string, bool) {
	if expr == nil || expr.HasError() {
		return nil, false
	}
	if hclExprIsNull(expr, lang, src) {
		return nil, true
	}
	if s, ok := hclExactStaticString(expr, lang, src); ok {
		return []string{s}, true
	}
	if v, found := hclResolveScopeVal(expr, lang, src, scope); found {
		if v.isEmptyList {
			return nil, true
		}
		if v.hasStr {
			return []string{v.str}, v.fullyResolved
		}
		if v.hasStrList {
			return append([]string(nil), v.strList...), v.fullyResolved
		}
		if len(v.listVals) > 0 {
			var out []string
			allStr := v.fullyResolved
			for _, lv := range v.listVals {
				switch {
				case lv.hasStr:
					out = append(out, lv.str)
				case lv.hasNum:
					out = append(out, strconv.FormatFloat(lv.num, 'f', -1, 64))
				default:
					allStr = false
				}
			}
			return out, allStr
		}
		return nil, false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return nil, false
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
		if (strings.EqualFold(fnName, "toset") || strings.EqualFold(fnName, "tolist")) &&
			argsNode != nil && argsNode.NamedChildCount() == 1 {
			return hclExprResolveStringsInScope(argsNode.NamedChild(0), lang, src, scope)
		}
		return nil, false
	}
	if n.Type(lang) == "collection_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	if n.Type(lang) != "tuple" {
		return nil, false
	}
	var out []string
	allResolved := true
	elemCount := 0
	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		t := ch.Type(lang)
		if t == "tuple_start" || t == "tuple_end" {
			continue
		}
		elemCount++
		if s, ok := hclExprResolveStringInScope(ch, lang, src, scope); ok {
			out = append(out, s)
		} else if rendered, _, hadDir, okT := hclRenderTemplateWithPlaceholdersInScope(ch, lang, src, scope); okT && !isTFInterpString(rendered) {
			out = append(out, rendered)
			if hadDir {
				allResolved = false
			}
		} else {
			allResolved = false
		}
	}
	if elemCount == 0 {
		return nil, true
	}
	return out, allResolved
}

func hclBodyFirstStaticStringInScope(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string, scope hclEvalScope) (val string, present bool, resolved bool) {
	attrs := hclBodyAttrs(body, lang, src, name)
	if len(attrs) == 0 {
		return "", false, false
	}
	for _, a := range attrs {
		if s, ok := hclExprResolveStringInScope(a.expr, lang, src, scope); ok {
			return strings.TrimSpace(s), true, true
		}
	}
	return "", true, false
}

func hclBodyDynamicIteratorName(dynBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (val string, present bool, resolved bool) {
	attrs := hclBodyAttrs(dynBody, lang, src, "iterator")
	if len(attrs) == 0 {
		return "", false, false
	}
	for _, a := range attrs {
		n := hclUnwrapExpr(a.expr, lang)
		if n != nil && !n.HasError() && n.Type(lang) == "variable_expr" {
			for i := 0; i < n.NamedChildCount(); i++ {
				if n.NamedChild(i).Type(lang) == "identifier" {
					if ident := strings.TrimSpace(n.NamedChild(i).Text(src)); ident != "" {
						return ident, true, true
					}
				}
			}
		}
		if s, ok := hclExprResolveStringInScope(a.expr, lang, src, scope); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				return trimmed, true, true
			}
		}
	}
	return "", true, false
}

func hclBodyFirstStaticIntInScope(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string, scope hclEvalScope) (val int, present bool, resolved bool) {
	attrs := hclBodyAttrs(body, lang, src, name)
	if len(attrs) == 0 {
		return 0, false, false
	}
	for _, a := range attrs {
		if v, ok := hclExprResolveIntInScope(a.expr, lang, src, scope); ok {
			return v, true, true
		}
	}
	return 0, true, false
}

func hclExprResolveForEachDetailed(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (items []hclIterItem, fullyResolved bool, ok bool) {
	val, evalOK := hclEvalLocalExpr(expr, lang, src, scope, 0)
	if !evalOK {
		return nil, false, false
	}
	fullyResolved = val.fullyResolved
	if val.isEmptyList {
		return nil, fullyResolved, true
	}
	if len(val.listVals) > 0 {
		items = make([]hclIterItem, 0, len(val.listVals))
		if val.isSet {
			var unresolvedItems []hclIterItem
			for _, lv := range val.listVals {
				if lv.isUnresolved {
					fullyResolved = false
					unresolvedItems = append(unresolvedItems, hclIterItem{
						key:        hclInterpPlaceholder,
						val:        lv,
						unresolved: true,
					})
					continue
				}
				var key string
				itemUnresolved := false
				switch {
				case lv.hasStr:
					key = lv.str
					if isTFInterpString(key) {
						itemUnresolved = true
						fullyResolved = false
					}
				case lv.hasNum:
					key = strconv.FormatFloat(lv.num, 'f', -1, 64)
				case lv.hasBool:
					key = strconv.FormatBool(lv.boolVal)
				default:
					key = hclInterpPlaceholder
					itemUnresolved = true
					fullyResolved = false
				}
				items = append(items, hclIterItem{key: key, val: lv, unresolved: itemUnresolved})
			}
			items = append(items, unresolvedItems...)
			return items, fullyResolved, true
		}
		for i, lv := range val.listVals {
			if lv.isUnresolved {
				fullyResolved = false
				items = append(items, hclIterItem{
					key:        strconv.Itoa(i),
					val:        lv,
					unresolved: true,
				})
				continue
			}
			items = append(items, hclIterItem{key: strconv.Itoa(i), val: lv, unresolved: false})
		}
		return items, fullyResolved, true
	}
	if val.objVal != nil {
		if len(val.objVal) == 0 && !fullyResolved {
			return nil, false, false
		}
		keys := make([]string, 0, len(val.objVal))
		for k := range val.objVal {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		items = make([]hclIterItem, 0, len(keys)+val.unresolvedElems)
		for _, k := range keys {
			itemUnresolved := isTFInterpString(k)
			if itemUnresolved {
				fullyResolved = false
			}
			items = append(items, hclIterItem{key: k, val: val.objVal[k], unresolved: itemUnresolved})
		}
		for j := 0; j < val.unresolvedElems; j++ {
			fullyResolved = false
			items = append(items, hclIterItem{
				key:        hclInterpPlaceholder,
				val:        hclLocalVal{isUnresolved: true, unresolvedNodes: 1},
				unresolved: true,
			})
		}
		return items, fullyResolved, true
	}
	return nil, false, false
}

const (
	hclInterpPlaceholder    = "__latis_tf_interp__"
	hclScopedARNPlaceholder = "__latis_tf_scoped_arn__"
)

func isTFInterpString(s string) bool {
	return strings.Contains(s, hclInterpPlaceholder) || strings.Contains(s, hclScopedARNPlaceholder)
}

func isKnownScopedTFARNResourceType(resType string) bool {
	switch resType {
	case "aws_s3_bucket",
		"aws_kms_key",
		"aws_kms_alias",
		"aws_sqs_queue",
		"aws_sns_topic",
		"aws_dynamodb_table",
		"aws_secretsmanager_secret",
		"aws_ssm_parameter",
		"aws_lambda_function",
		"aws_lambda_alias",
		"aws_cloudwatch_log_group",
		"aws_ecr_repository",
		"aws_iam_role",
		"aws_iam_user",
		"aws_iam_policy",
		"aws_kinesis_stream",
		"aws_kinesis_firehose_delivery_stream",
		"aws_rds_cluster",
		"aws_db_instance",
		"aws_efs_file_system",
		"aws_opensearch_domain",
		"aws_elasticsearch_domain",
		"aws_sfn_state_machine",
		"aws_ecs_cluster",
		"aws_ecs_service",
		"aws_eks_cluster",
		"aws_api_gateway_rest_api",
		"aws_apigatewayv2_api",
		"aws_cloudfront_distribution",
		"aws_lb",
		"aws_alb",
		"aws_cognito_user_pool",
		"aws_cloudwatch_event_bus":
		return true
	default:
		return false
	}
}

func isKnownScopedTFResourceARNParts(parts []string) bool {
	if len(parts) == 3 && isKnownScopedTFARNResourceType(parts[0]) && parts[1] != "" && parts[2] == "arn" {
		return true
	}
	if len(parts) == 4 && parts[0] == "data" && isKnownScopedTFARNResourceType(parts[1]) && parts[2] != "" && parts[3] == "arn" {
		return true
	}
	return false
}

func hclExprIsKnownScopedTFResourceARN(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	parts, ok := hclExtractAttrPath(expr, lang, src)
	return ok && isKnownScopedTFResourceARNParts(parts)
}

func hclTemplateInterpExpr(interpNode *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	if interpNode == nil {
		return nil
	}
	var expr *gotreesitter.Node
	for i := 0; i < interpNode.NamedChildCount(); i++ {
		ch := interpNode.NamedChild(i)
		if ch.Type(lang) == "expression" {
			if expr != nil {
				return nil
			}
			expr = ch
		}
	}
	return expr
}

func isScopedInterpolatedARN(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || s == "*" {
		return false
	}
	parts := strings.SplitN(s, ":", 6)
	if len(parts) != 6 {
		return false
	}
	if !strings.EqualFold(parts[0], "arn") {
		return false
	}
	partLower := strings.ToLower(strings.TrimSpace(parts[1]))
	switch partLower {
	case "aws", "aws-cn", "aws-us-gov", "${aws::partition}":
	default:
		return false
	}
	svc := strings.ToLower(strings.TrimSpace(parts[2]))
	if svc == "" || isTFInterpString(svc) || strings.Contains(svc, "${") {
		return false
	}
	for i := 0; i < len(svc); i++ {
		c := svc[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	region := strings.TrimSpace(parts[3])
	account := strings.TrimSpace(parts[4])
	if strings.ContainsAny(region, "*?") || strings.ContainsAny(account, "*?") {
		return false
	}
	res := strings.TrimSpace(parts[5])
	if res == "" || strings.Trim(res, "*/:?") == "" {
		return false
	}
	// Reject leading wildcards or bare delimiters (e.g. "*", "*${var.suffix}", "*/*", "/*").
	if res[0] == '*' || res[0] == '?' || res[0] == '/' || res[0] == ':' {
		return false
	}
	if isWildcardCloudWatchLogGroupRes(svc, res) {
		return false
	}
	// Reject bare-placeholder resource components without a concrete static prefix
	// (e.g. `arn:aws:ec2:${var.region}:${var.account}:${var.res}`), while preserving
	// the standard S3 bucket-object pattern `arn:aws:s3:::${var.bucket}/*` and CFN `!Sub "arn:aws:s3:::${BucketName}/*"`.
	switch {
	case strings.HasPrefix(res, hclScopedARNPlaceholder):
		return false
	case strings.HasPrefix(res, hclInterpPlaceholder):
		rest := res[len(hclInterpPlaceholder):]
		return svc == "s3" && region == "" && account == "" && len(rest) >= 2 && rest[0] == '/'
	case strings.HasPrefix(res, "${"):
		end := strings.IndexByte(res[2:], '}')
		if end <= 0 {
			return false
		}
		varName := res[2 : 2+end]
		if strings.ContainsAny(varName, "*?/") {
			return false
		}
		rest := res[2+end+1:]
		return svc == "s3" && region == "" && account == "" && len(rest) >= 2 && rest[0] == '/'
	}
	return true
}

func isWildcardCloudWatchLogGroupRes(svc, res string) bool {
	if !strings.EqualFold(svc, "logs") {
		return false
	}
	segs := strings.Split(res, ":")
	if len(segs) == 0 {
		return false
	}
	if strings.ContainsAny(segs[0], "*?") {
		return true
	}
	if len(segs) < 2 || !strings.EqualFold(strings.TrimSpace(segs[0]), "log-group") {
		return false
	}
	groupName := strings.TrimSpace(segs[1])
	return groupName == "" || strings.Trim(groupName, "/") == "" || strings.ContainsAny(groupName, "*?")
}

func isWildcardAllResourcesARN(raw string) bool {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "*") && strings.Trim(s, "*?:") == "" {
		return true
	}
	if !strings.HasPrefix(strings.ToLower(s), "arn:") {
		return false
	}
	parts := strings.SplitN(s, ":", 6)
	if len(parts) < 6 {
		if strings.HasSuffix(s, "*") {
			return true
		}
		for _, p := range parts[1:] {
			if strings.ContainsAny(strings.TrimSpace(p), "*?") {
				return true
			}
		}
		return false
	}
	part := strings.TrimSpace(parts[1])
	svc := strings.TrimSpace(parts[2])
	region := strings.TrimSpace(parts[3])
	account := strings.TrimSpace(parts[4])
	res := strings.TrimSpace(parts[5])
	if strings.ContainsAny(part, "*?") || strings.ContainsAny(svc, "*?") ||
		strings.ContainsAny(region, "*?") || strings.ContainsAny(account, "*?") {
		return true
	}
	if res == "" || res[0] == '*' || res[0] == '?' || strings.Trim(res, "*/:?") == "" {
		return true
	}
	if isWildcardCloudWatchLogGroupRes(svc, res) {
		return true
	}
	// Treat trailing `:*` (or colon-separated trailing wildcard segments) as wildcard-all only when
	// the resource segment lacks a concrete identifier between the resource type and the trailing
	// wildcard (e.g. `log-group:*`, `log-group:*:*`, `bucket:*`, `:*`), while allowing scoped ARNs
	// such as `log-group:/aws/lambda/my-fn:*` and `log-group:/aws/lambda/my-fn:log-stream:*`.
	if lastColon := strings.LastIndexByte(res, ':'); lastColon >= 0 {
		tail := strings.TrimSpace(res[lastColon+1:])
		if strings.Contains(tail, "*") && strings.Trim(tail, "*?") == "" {
			segs := strings.Split(res, ":")
			hasConcreteIdent := false
			for _, seg := range segs[1 : len(segs)-1] {
				if strings.Trim(strings.TrimSpace(seg), "*/?") != "" {
					hasConcreteIdent = true
					break
				}
			}
			if !hasConcreteIdent {
				return true
			}
		}
	}
	return false
}

func isScopedTFOrARNResource(raw string) bool {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, hclScopedARNPlaceholder) {
		rest := s[len(hclScopedARNPlaceholder):]
		return rest == "" || rest[0] == '/' || rest[0] == ':'
	}
	return isScopedInterpolatedARN(s)
}

func hclExprResolveIAMResourcesInScope(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) ([]string, bool) {
	if expr == nil || expr.HasError() {
		return nil, false
	}
	if hclExprIsNull(expr, lang, src) {
		return nil, true
	}
	if s, ok := hclExprResolveStringInScope(expr, lang, src, scope); ok {
		return []string{s}, true
	}
	if hclExprIsKnownScopedTFResourceARN(expr, lang, src) {
		return []string{hclScopedARNPlaceholder}, true
	}
	if rendered, interpolated, hadDirective, ok := hclRenderTemplateWithPlaceholdersInScope(expr, lang, src, scope); ok && interpolated {
		return []string{rendered}, !hadDirective && isScopedTFOrARNResource(rendered)
	}
	if v, found := hclResolveScopeVal(expr, lang, src, scope); found {
		if v.isEmptyList {
			return nil, true
		}
		if v.hasStr {
			if isTFInterpString(v.str) {
				return []string{v.str}, isScopedTFOrARNResource(v.str)
			}
			return []string{v.str}, v.fullyResolved
		}
		if v.hasStrList {
			return append([]string(nil), v.strList...), v.fullyResolved
		}
		if len(v.listVals) > 0 {
			var out []string
			allValid := v.fullyResolved
			for _, lv := range v.listVals {
				if lv.hasStr {
					out = append(out, lv.str)
					if isTFInterpString(lv.str) && !isScopedTFOrARNResource(lv.str) {
						allValid = false
					}
				} else {
					allValid = false
				}
			}
			return out, allValid
		}
		return nil, false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return nil, false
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
		if (strings.EqualFold(fnName, "toset") || strings.EqualFold(fnName, "tolist")) &&
			argsNode != nil && argsNode.NamedChildCount() == 1 {
			return hclExprResolveIAMResourcesInScope(argsNode.NamedChild(0), lang, src, scope)
		}
		return nil, false
	}
	if n.Type(lang) == "collection_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	if n.Type(lang) != "tuple" {
		return nil, false
	}
	var out []string
	allValid := true
	elemCount := 0
	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		t := ch.Type(lang)
		if t == "tuple_start" || t == "tuple_end" {
			continue
		}
		elemCount++
		if s, ok := hclExprResolveStringInScope(ch, lang, src, scope); ok {
			out = append(out, s)
			continue
		}
		if hclExprIsKnownScopedTFResourceARN(ch, lang, src) {
			out = append(out, hclScopedARNPlaceholder)
			continue
		}
		if rendered, interpolated, hadDirective, ok := hclRenderTemplateWithPlaceholdersInScope(ch, lang, src, scope); ok && interpolated {
			out = append(out, rendered)
			if hadDirective || !isScopedTFOrARNResource(rendered) {
				allValid = false
			}
			continue
		}
		allValid = false
	}
	if elemCount == 0 {
		return nil, true
	}
	return out, allValid
}

func hclUnescapeHeredocChunk(s string) string {
	if !strings.Contains(s, "$${") && !strings.Contains(s, "%%{") {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '$' && i+2 < len(s) && s[i+1] == '$' && s[i+2] == '{' {
			out.WriteString("${")
			i += 3
			continue
		}
		if s[i] == '%' && i+2 < len(s) && s[i+1] == '%' && s[i+2] == '{' {
			out.WriteString("%{")
			i += 3
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

// hclCountHeredocIndent counts leading horizontal/Unicode whitespace runes on a single
// heredoc line (excluding CR/LF) and reports whether the line contains no other characters.
func hclCountHeredocIndent(line string) (int, bool) {
	indent := 0
	for _, r := range line {
		if r == '\r' || r == '\n' {
			return indent, true
		}
		if !unicode.IsSpace(r) {
			return indent, false
		}
		indent++
	}
	return indent, true
}

func hclTrimLeadingIndentRunes(line string, count int) string {
	if count <= 0 {
		return line
	}
	trimmed := 0
	for i, r := range line {
		if trimmed >= count {
			return line[i:]
		}
		if r == '\r' || r == '\n' || !unicode.IsSpace(r) {
			return line[i:]
		}
		trimmed++
	}
	return ""
}

func hclStripHeredocIndent(s string) string {
	lines := strings.Split(s, "\n")
	minIndent := -1
	for _, line := range lines {
		indent, wsOnly := hclCountHeredocIndent(line)
		if wsOnly {
			continue
		}
		if minIndent == -1 || indent < minIndent {
			minIndent = indent
		}
	}
	if minIndent <= 0 {
		return s
	}
	for i, line := range lines {
		_, wsOnly := hclCountHeredocIndent(line)
		if wsOnly {
			continue
		}
		lines[i] = hclTrimLeadingIndentRunes(line, minIndent)
	}
	return strings.Join(lines, "\n")
}

func updateJSONStringState(s string, inStr, escaped bool) (bool, bool) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inStr = false
			}
		} else if c == '"' {
			inStr = true
		}
	}
	return inStr, escaped
}

// firstNonSpaceByte returns the first non-ASCII-whitespace byte in s, or 0 if none.
func firstNonSpaceByte(s string) byte {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
		default:
			return s[i]
		}
	}
	return 0
}

// lastNonSpaceByte returns the last non-ASCII-whitespace byte in s, or 0 if none.
func lastNonSpaceByte(s string) byte {
	for i := len(s) - 1; i >= 0; i-- {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
		default:
			return s[i]
		}
	}
	return 0
}

// normalizeJSONDirectiveArtifacts cleans minor comma artifacts (leading `[,`/`{,`, duplicate `,,`,
// trailing `,]`/`,}`) introduced outside JSON strings when stripping HCL template directives
// (`%{if}`, `%{else}`, `%{endif}`, `%{for}`, `%{endfor}`) from a JSON heredoc.
func normalizeJSONDirectiveArtifacts(s string) string {
	out := make([]byte, 0, len(s))
	inStr := false
	escaped := false
	var lastSig byte
	lastSigIdx := -1

	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			out = append(out, c)
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inStr = false
				lastSig = '"'
				lastSigIdx = len(out) - 1
			}
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			out = append(out, c)
		case '"':
			inStr = true
			out = append(out, c)
			lastSig = '"'
			lastSigIdx = len(out) - 1
		case ',':
			if lastSig == 0 || lastSig == '[' || lastSig == '{' || lastSig == ',' || lastSig == ':' {
				continue
			}
			out = append(out, c)
			lastSig = ','
			lastSigIdx = len(out) - 1
		case ']', '}':
			if lastSig == ',' && lastSigIdx >= 0 {
				out[lastSigIdx] = ' '
			}
			out = append(out, c)
			lastSig = c
			lastSigIdx = len(out) - 1
		default:
			out = append(out, c)
			lastSig = c
			lastSigIdx = len(out) - 1
		}
	}
	return string(out)
}

func hclOuterParensMatch(nodes []*gotreesitter.Node, src []byte) bool {
	if len(nodes) < 3 {
		return false
	}
	if nodes[0].IsNamed() || strings.TrimSpace(nodes[0].Text(src)) != "(" {
		return false
	}
	if nodes[len(nodes)-1].IsNamed() || strings.TrimSpace(nodes[len(nodes)-1].Text(src)) != ")" {
		return false
	}
	depth := 0
	for i, n := range nodes {
		if n.IsNamed() {
			continue
		}
		switch strings.TrimSpace(n.Text(src)) {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 && i < len(nodes)-1 {
				return false
			}
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

func hclUnwrapNodeSlice(nodes []*gotreesitter.Node, lang *gotreesitter.Language, src []byte) []*gotreesitter.Node {
	for step := 0; step < 32; step++ {
		if hclOuterParensMatch(nodes, src) {
			nodes = nodes[1 : len(nodes)-1]
			continue
		}
		if len(nodes) == 1 {
			t := nodes[0].Type(lang)
			if (t == "expression" || t == "operation" || t == "parenthesized_expression") && nodes[0].NamedChildCount() == 1 {
				nodes = []*gotreesitter.Node{nodes[0].NamedChild(0)}
				continue
			}
		}
		break
	}
	return nodes
}

func hclTemplateIfStaticBool(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, depth int) (bool, bool) {
	if expr == nil || depth > 16 || expr.HasError() {
		return false, false
	}
	unwrapped := hclUnwrapNodeSlice([]*gotreesitter.Node{expr}, lang, src)
	if len(unwrapped) != 1 {
		return false, false
	}
	n := unwrapped[0]
	if n == nil || n.HasError() {
		return false, false
	}
	if b, ok := hclExprStaticBool(n, lang, src); ok {
		return b, true
	}
	if n.Type(lang) == "unary_operation" && n.ChildCount() >= 2 && strings.TrimSpace(n.Child(0).Text(src)) == "!" {
		inner := make([]*gotreesitter.Node, 0, n.ChildCount()-1)
		for i := 1; i < n.ChildCount(); i++ {
			inner = append(inner, n.Child(i))
		}
		inner = hclUnwrapNodeSlice(inner, lang, src)
		if len(inner) == 1 {
			if b, ok := hclTemplateIfStaticBool(inner[0], lang, src, depth+1); ok {
				return !b, true
			}
		}
	}
	return false, false
}

func hclTemplateIfStaticCond(ifIntro *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (bool, bool) {
	if ifIntro == nil {
		return false, false
	}
	for i := 0; i < ifIntro.NamedChildCount(); i++ {
		ch := ifIntro.NamedChild(i)
		if ch.Type(lang) == "expression" {
			return hclTemplateIfStaticBool(ch, lang, src, 0)
		}
	}
	return false, false
}

type hclNodeSpan struct {
	start uint32
	end   uint32
}

type hclDynTemplateIf struct {
	span         hclNodeSpan
	slotKey      string
	negated      bool
	metadataOnly bool
}

func hclNodeContainsFunctionCall(node *gotreesitter.Node, lang *gotreesitter.Language, depth int) bool {
	if node == nil || depth > 32 || node.HasError() {
		return true
	}
	if node.Type(lang) == "function_call" {
		return true
	}
	for i := 0; i < node.ChildCount(); i++ {
		if hclNodeContainsFunctionCall(node.Child(i), lang, depth+1) {
			return true
		}
	}
	return false
}

func hclAppendCanonicalLeafTokens(node *gotreesitter.Node, lang *gotreesitter.Language, src []byte, out *[]string, depth int) {
	if node == nil || depth > 32 || node.Type(lang) == "comment" {
		return
	}
	if node.ChildCount() == 0 {
		if node.Type(lang) == "template_literal" {
			*out = append(*out, node.Text(src))
			return
		}
		if tok := strings.TrimSpace(node.Text(src)); tok != "" {
			*out = append(*out, tok)
		}
		return
	}
	for i := 0; i < node.ChildCount(); i++ {
		hclAppendCanonicalLeafTokens(node.Child(i), lang, src, out, depth+1)
	}
}

func hclNodesStaticBool(nodes []*gotreesitter.Node, lang *gotreesitter.Language, src []byte) (bool, bool) {
	unwrapped := hclUnwrapNodeSlice(nodes, lang, src)
	if len(unwrapped) == 1 {
		return hclTemplateIfStaticBool(unwrapped[0], lang, src, 0)
	}
	return false, false
}

func hclTemplateIfCondSlotKey(ifIntro *gotreesitter.Node, lang *gotreesitter.Language, src []byte, forScope uint32) (slotKey string, negated, pure bool) {
	if ifIntro == nil {
		return "", false, false
	}
	var condExpr *gotreesitter.Node
	for i := 0; i < ifIntro.NamedChildCount(); i++ {
		ch := ifIntro.NamedChild(i)
		if ch.Type(lang) == "expression" {
			condExpr = ch
			break
		}
	}
	if condExpr == nil || condExpr.HasError() || hclNodeContainsFunctionCall(condExpr, lang, 0) {
		return "", false, false
	}

	nodes := []*gotreesitter.Node{condExpr}
	for step := 0; step < 16; step++ {
		nodes = hclUnwrapNodeSlice(nodes, lang, src)
		if len(nodes) != 1 {
			break
		}
		cur := nodes[0]
		switch cur.Type(lang) {
		case "unary_operation":
			if cur.ChildCount() >= 2 && strings.TrimSpace(cur.Child(0).Text(src)) == "!" {
				negated = !negated
				next := make([]*gotreesitter.Node, 0, cur.ChildCount()-1)
				for i := 1; i < cur.ChildCount(); i++ {
					next = append(next, cur.Child(i))
				}
				nodes = next
				continue
			}
		case "binary_operation":
			opIdx := -1
			opStr := ""
			for i := 0; i < cur.ChildCount(); i++ {
				ch := cur.Child(i)
				if ch.IsNamed() {
					continue
				}
				txt := strings.TrimSpace(ch.Text(src))
				if txt == "==" || txt == "!=" {
					opIdx = i
					opStr = txt
					break
				}
			}
			if opIdx > 0 && opIdx+1 < cur.ChildCount() {
				lhs := make([]*gotreesitter.Node, 0, opIdx)
				for i := 0; i < opIdx; i++ {
					lhs = append(lhs, cur.Child(i))
				}
				rhs := make([]*gotreesitter.Node, 0, cur.ChildCount()-opIdx-1)
				for i := opIdx + 1; i < cur.ChildCount(); i++ {
					rhs = append(rhs, cur.Child(i))
				}
				if b, ok := hclNodesStaticBool(rhs, lang, src); ok {
					if (opStr == "==" && !b) || (opStr == "!=" && b) {
						negated = !negated
					}
					nodes = lhs
					continue
				}
				if b, ok := hclNodesStaticBool(lhs, lang, src); ok {
					if (opStr == "==" && !b) || (opStr == "!=" && b) {
						negated = !negated
					}
					nodes = rhs
					continue
				}
				if opStr == "!=" {
					negated = !negated
					var toks []string
					for _, ln := range lhs {
						hclAppendCanonicalLeafTokens(ln, lang, src, &toks, 0)
					}
					toks = append(toks, "==")
					for _, rn := range rhs {
						hclAppendCanonicalLeafTokens(rn, lang, src, &toks, 0)
					}
					if len(toks) > 0 {
						return fmt.Sprintf("%d:%s", forScope, strings.Join(toks, "\x00")), negated, true
					}
					return "", false, false
				}
			}
		}
		break
	}

	var toks []string
	for _, n := range nodes {
		hclAppendCanonicalLeafTokens(n, lang, src, &toks, 0)
	}
	if len(toks) == 0 {
		return "", false, false
	}
	return fmt.Sprintf("%d:%s", forScope, strings.Join(toks, "\x00")), negated, true
}

type hclTemplateJSONState struct {
	inString     bool
	escaped      bool
	lastNonSpace byte
	containers   []bool   // true = '{', false = '['
	inObjValue   []bool   // aligned with object containers (len == braceDepth)
	currentKey   []string // aligned with object containers (len == braceDepth)
	capturingKey bool
	keyBuf       string
	tainted      bool
}

func (s hclTemplateJSONState) clone() hclTemplateJSONState {
	cp := s
	cp.containers = append([]bool(nil), s.containers...)
	cp.inObjValue = append([]bool(nil), s.inObjValue...)
	cp.currentKey = append([]string(nil), s.currentKey...)
	return cp
}

func (s *hclTemplateJSONState) inObjectContainer() bool {
	return len(s.containers) > 0 && s.containers[len(s.containers)-1]
}

func (s *hclTemplateJSONState) inMetadataFieldValue() bool {
	if s.tainted || !s.inObjectContainer() || len(s.inObjValue) == 0 || len(s.currentKey) == 0 {
		return false
	}
	top := len(s.inObjValue) - 1
	if !s.inObjValue[top] {
		return false
	}
	k := strings.ToLower(strings.TrimSpace(s.currentKey[top]))
	switch len(s.inObjValue) {
	case 1:
		return k == "id" || k == "version"
	case 2:
		return k == "sid"
	default:
		return false
	}
}

func (s *hclTemplateJSONState) advance(chunk string) {
	for i := 0; i < len(chunk); i++ {
		c := chunk[i]
		if s.inString {
			if s.escaped {
				s.escaped = false
				if s.capturingKey {
					s.keyBuf += "\\" + string(c)
				}
				continue
			}
			switch c {
			case '\\':
				s.escaped = true
			case '"':
				s.inString = false
				s.lastNonSpace = '"'
				if s.capturingKey {
					s.capturingKey = false
					if len(s.currentKey) > 0 {
						s.currentKey[len(s.currentKey)-1] = s.keyBuf
					}
					s.keyBuf = ""
				}
			default:
				if s.capturingKey {
					s.keyBuf += string(c)
				}
			}
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '"':
			s.inString = true
			s.escaped = false
			s.lastNonSpace = '"'
			if s.inObjectContainer() && len(s.inObjValue) > 0 && !s.inObjValue[len(s.inObjValue)-1] {
				s.capturingKey = true
				s.keyBuf = ""
			} else {
				s.capturingKey = false
			}
		case '{':
			s.containers = append(s.containers, true)
			s.inObjValue = append(s.inObjValue, false)
			s.currentKey = append(s.currentKey, "")
			s.lastNonSpace = '{'
		case '[':
			s.containers = append(s.containers, false)
			s.lastNonSpace = '['
		case '}':
			if s.inObjectContainer() {
				s.containers = s.containers[:len(s.containers)-1]
				if len(s.inObjValue) > 0 {
					s.inObjValue = s.inObjValue[:len(s.inObjValue)-1]
				}
				if len(s.currentKey) > 0 {
					s.currentKey = s.currentKey[:len(s.currentKey)-1]
				}
			} else {
				s.tainted = true
			}
			s.lastNonSpace = '}'
		case ']':
			if len(s.containers) > 0 && !s.containers[len(s.containers)-1] {
				s.containers = s.containers[:len(s.containers)-1]
			} else {
				s.tainted = true
			}
			s.lastNonSpace = ']'
		case ':':
			if s.inObjectContainer() && len(s.inObjValue) > 0 {
				s.inObjValue[len(s.inObjValue)-1] = true
			}
			s.lastNonSpace = ':'
		case ',':
			if s.inObjectContainer() && len(s.inObjValue) > 0 {
				s.inObjValue[len(s.inObjValue)-1] = false
				if len(s.currentKey) > 0 {
					s.currentKey[len(s.currentKey)-1] = ""
				}
			}
			s.lastNonSpace = ','
		default:
			s.lastNonSpace = c
		}
	}
}

func mergeTemplateJSONBranchStates(thenS, elseS hclTemplateJSONState) hclTemplateJSONState {
	out := thenS.clone()
	if thenS.tainted || elseS.tainted {
		out.tainted = true
		return out
	}
	if thenS.inString != elseS.inString ||
		thenS.escaped != elseS.escaped ||
		thenS.capturingKey != elseS.capturingKey ||
		!slices.Equal(thenS.containers, elseS.containers) ||
		!slices.Equal(thenS.inObjValue, elseS.inObjValue) {
		out.tainted = true
		return out
	}
	for i := range out.currentKey {
		if i >= len(elseS.currentKey) || out.currentKey[i] != elseS.currentKey[i] {
			out.currentKey[i] = ""
		}
	}
	if thenS.capturingKey && thenS.keyBuf != elseS.keyBuf {
		out.keyBuf = hclInterpPlaceholder
	}
	return out
}

func hclStringSafeInJSONString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '"' || s[i] == '\\' || s[i] < 0x20 {
			return false
		}
	}
	return true
}

func hclTemplateForBodyNodes(forNode *gotreesitter.Node, lang *gotreesitter.Language) []*gotreesitter.Node {
	if forNode == nil {
		return nil
	}
	var body []*gotreesitter.Node
	for j := 0; j < forNode.ChildCount(); j++ {
		part := forNode.Child(j)
		switch part.Type(lang) {
		case "template_for_start", "template_for_end":
		default:
			body = append(body, part)
		}
	}
	return body
}
