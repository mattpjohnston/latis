package scanner

import (
	"encoding/json"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// cfnCondVal is the 4-valued static evaluation outcome of a CloudFormation resource Condition.
type cfnCondVal uint8

const (
	// cfnCondTrue means the resource is unconditional or its Condition statically evaluates to true.
	cfnCondTrue cfnCondVal = iota
	// cfnCondFalse means the Condition statically evaluates to false.
	cfnCondFalse
	// cfnCondDynamic means the Condition depends on deploy-time parameters or runtime intrinsics.
	cfnCondDynamic
	// cfnCondInvalid means the Condition is undefined, cyclic, malformed, wrong-arity, null, or unsupported.
	cfnCondInvalid
)

type cfnOperandKind uint8

const (
	cfnOpInvalid cfnOperandKind = iota
	cfnOpStatic
	cfnOpDynamic
)

func cfnEvalEquals(lhsVal string, lhsKind cfnOperandKind, rhsVal string, rhsKind cfnOperandKind) cfnCondVal {
	if lhsKind == cfnOpInvalid || rhsKind == cfnOpInvalid {
		return cfnCondInvalid
	}
	if lhsKind == cfnOpStatic && rhsKind == cfnOpStatic {
		if lhsVal == rhsVal {
			return cfnCondTrue
		}
		return cfnCondFalse
	}
	return cfnCondDynamic
}

func cfnEvalNot(v cfnCondVal) cfnCondVal {
	switch v {
	case cfnCondTrue:
		return cfnCondFalse
	case cfnCondFalse:
		return cfnCondTrue
	case cfnCondDynamic:
		return cfnCondDynamic
	default:
		return cfnCondInvalid
	}
}

func cfnEvalAnd(vals []cfnCondVal) cfnCondVal {
	if len(vals) < 2 || len(vals) > 10 {
		return cfnCondInvalid
	}
	hasFalse := false
	hasDynamic := false
	for _, v := range vals {
		switch v {
		case cfnCondInvalid:
			return cfnCondInvalid
		case cfnCondFalse:
			hasFalse = true
		case cfnCondDynamic:
			hasDynamic = true
		case cfnCondTrue:
		default:
			return cfnCondInvalid
		}
	}
	if hasFalse {
		return cfnCondFalse
	}
	if hasDynamic {
		return cfnCondDynamic
	}
	return cfnCondTrue
}

func cfnEvalOr(vals []cfnCondVal) cfnCondVal {
	if len(vals) < 2 || len(vals) > 10 {
		return cfnCondInvalid
	}
	hasTrue := false
	hasDynamic := false
	for _, v := range vals {
		switch v {
		case cfnCondInvalid:
			return cfnCondInvalid
		case cfnCondTrue:
			hasTrue = true
		case cfnCondDynamic:
			hasDynamic = true
		case cfnCondFalse:
		default:
			return cfnCondInvalid
		}
	}
	if hasTrue {
		return cfnCondTrue
	}
	if hasDynamic {
		return cfnCondDynamic
	}
	return cfnCondFalse
}

// evalCFNYAMLResourceCondition evaluates a CloudFormation resource's optional Condition
// against the template's top-level Conditions mapping.
func evalCFNYAMLResourceCondition(root, resBody *yaml.Node) cfnCondVal {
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
		return newCFNYAMLEval(root, nil).evalNamed(condName)
	}
	return cfnCondTrue
}

func newCFNYAMLEval(root *yaml.Node, sharedVisits *int) *cfnYAMLEval {
	eval := &cfnYAMLEval{
		visiting:     map[string]bool{},
		cache:        map[string]cfnCondVal{},
		active:       map[*yaml.Node]bool{},
		sharedVisits: sharedVisits,
	}
	root = resolveYAMLAlias(root)
	if root != nil && root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = resolveYAMLAlias(root.Content[0])
	}
	if root == nil || root.Kind != yaml.MappingNode {
		eval.invalid = true
		return eval
	}
	var condsMap *yaml.Node
	condsKeys := 0
	for i := 0; i+1 < len(root.Content); i += 2 {
		if !eval.consumeVisit() {
			eval.invalid = true
			return eval
		}
		k := resolveYAMLAlias(root.Content[i])
		if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "Conditions") {
			condsKeys++
			condsMap = resolveYAMLAlias(root.Content[i+1])
		}
	}
	if condsKeys != 1 || condsMap == nil || condsMap.Kind != yaml.MappingNode {
		eval.invalid = true
		return eval
	}
	if yamlNodeHasDuplicateKeys(condsMap) {
		eval.invalid = true
		return eval
	}
	eval.condsMap = condsMap
	eval.condsByName = make(map[string]*yaml.Node, len(condsMap.Content)/2)
	for i := 0; i+1 < len(condsMap.Content); i += 2 {
		if !eval.consumeVisit() {
			eval.invalid = true
			return eval
		}
		k := resolveYAMLAlias(condsMap.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		if _, dup := eval.condsByName[k.Value]; dup {
			eval.invalid = true
			return eval
		}
		eval.condsByName[k.Value] = condsMap.Content[i+1]
	}
	return eval
}

type cfnYAMLEval struct {
	condsMap     *yaml.Node
	condsByName  map[string]*yaml.Node
	visiting     map[string]bool
	cache        map[string]cfnCondVal
	active       map[*yaml.Node]bool
	visits       int
	sharedVisits *int
	invalid      bool
}

func (e *cfnYAMLEval) consumeVisit() bool {
	e.visits++
	if e.sharedVisits != nil {
		*e.sharedVisits++
	}
	if e.visits > maxScannerYAMLNodeVisits {
		return false
	}
	if e.sharedVisits != nil && *e.sharedVisits > maxScannerYAMLNodeVisits {
		return false
	}
	return true
}

func (e *cfnYAMLEval) evalNamed(name string) cfnCondVal {
	return e.evalNamedDepth(name, 0)
}

func (e *cfnYAMLEval) evalNamedDepth(name string, depth int) cfnCondVal {
	if e == nil || e.invalid || depth > maxHardeningYAMLDepth {
		return cfnCondInvalid
	}
	if !e.consumeVisit() {
		return cfnCondInvalid
	}
	if v, ok := e.cache[name]; ok {
		return v
	}
	if e.visiting[name] {
		return cfnCondInvalid
	}
	var expr *yaml.Node
	if e.condsByName != nil {
		expr = e.condsByName[name]
	} else {
		var dup bool
		expr, dup = yamlMappingValueExact(e.condsMap, name, e)
		if dup {
			e.invalid = true
			return cfnCondInvalid
		}
	}
	if expr == nil {
		if e.cache == nil {
			e.cache = make(map[string]cfnCondVal)
		}
		e.cache[name] = cfnCondInvalid
		return cfnCondInvalid
	}
	if e.visiting == nil {
		e.visiting = make(map[string]bool)
	}
	e.visiting[name] = true
	val := e.evalExprDepth(expr, depth+1)
	delete(e.visiting, name)
	if e.visits <= maxScannerYAMLNodeVisits && (e.sharedVisits == nil || *e.sharedVisits <= maxScannerYAMLNodeVisits) && (depth == 0 || val != cfnCondInvalid) {
		if e.cache == nil {
			e.cache = make(map[string]cfnCondVal)
		}
		e.cache[name] = val
	}
	return val
}

func yamlMappingValueExact(mapping *yaml.Node, wantKey string, eval *cfnYAMLEval) (*yaml.Node, bool) {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil, false
	}
	var match *yaml.Node
	matches := 0
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if eval != nil && !eval.consumeVisit() {
			return nil, true
		}
		k := resolveYAMLAlias(mapping.Content[i])
		if k != nil && k.Kind == yaml.ScalarNode && k.Value == wantKey {
			matches++
			if matches > 1 {
				return nil, true
			}
			match = mapping.Content[i+1]
		}
	}
	return match, false
}

func (e *cfnYAMLEval) evalExpr(node *yaml.Node) cfnCondVal {
	return e.evalExprDepth(node, 0)
}

func (e *cfnYAMLEval) evalExprDepth(node *yaml.Node, depth int) cfnCondVal {
	if e == nil || e.invalid || node == nil || depth > maxHardeningYAMLDepth {
		return cfnCondInvalid
	}
	if !e.consumeVisit() {
		return cfnCondInvalid
	}
	if e.active == nil {
		e.active = make(map[*yaml.Node]bool)
	}
	if node.Kind == yaml.AliasNode {
		if node.Alias == nil || e.active[node] || e.active[node.Alias] {
			return cfnCondInvalid
		}
		e.active[node] = true
		defer delete(e.active, node)
		return e.evalExprDepth(node.Alias, depth+1)
	}
	if e.active[node] {
		return cfnCondInvalid
	}
	e.active[node] = true
	defer delete(e.active, node)

	// Short-form CloudFormation YAML tags: !Equals, !Not, !And, !Or, !Condition.
	switch node.Tag {
	case "!Equals":
		return evalCFNYAMLEquals(node)
	case "!Not":
		return e.evalNotSeq(node, depth)
	case "!And":
		return e.evalAndSeq(node, depth)
	case "!Or":
		return e.evalOrSeq(node, depth)
	case "!Condition":
		if node.Kind == yaml.ScalarNode && strings.TrimSpace(node.Value) != "" {
			return e.evalNamedDepth(strings.TrimSpace(node.Value), depth+1)
		}
		return cfnCondInvalid
	}

	// Long-form CloudFormation mapping intrinsics: Fn::Equals, Fn::Not, Fn::And, Fn::Or, Condition.
	if node.Kind == yaml.MappingNode && len(node.Content) == 2 {
		kNode := resolveYAMLAlias(node.Content[0])
		rawVal := node.Content[1]
		if kNode == nil || kNode.Kind != yaml.ScalarNode {
			return cfnCondInvalid
		}
		switch kNode.Value {
		case "Fn::Equals":
			return evalCFNYAMLEquals(rawVal)
		case "Fn::Not":
			return e.withResolvedSeq(rawVal, depth+1, e.evalNotSeq)
		case "Fn::And":
			return e.withResolvedSeq(rawVal, depth+1, e.evalAndSeq)
		case "Fn::Or":
			return e.withResolvedSeq(rawVal, depth+1, e.evalOrSeq)
		case "Condition":
			if name, ok := yamlPlainStringScalar(rawVal); ok && name != "" {
				return e.evalNamedDepth(name, depth+1)
			}
			return cfnCondInvalid
		}
	}

	return cfnCondInvalid
}

func (e *cfnYAMLEval) withResolvedSeq(raw *yaml.Node, depth int, fn func(*yaml.Node, int) cfnCondVal) cfnCondVal {
	if raw == nil || depth > maxHardeningYAMLDepth {
		return cfnCondInvalid
	}
	if !e.consumeVisit() {
		return cfnCondInvalid
	}
	if raw.Kind == yaml.AliasNode {
		if raw.Alias == nil || e.active[raw] || e.active[raw.Alias] {
			return cfnCondInvalid
		}
		e.active[raw] = true
		defer delete(e.active, raw)
		return e.withResolvedSeq(raw.Alias, depth+1, fn)
	}
	if e.active[raw] {
		return cfnCondInvalid
	}
	e.active[raw] = true
	defer delete(e.active, raw)
	return fn(raw, depth)
}

func evalCFNYAMLEquals(seq *yaml.Node) cfnCondVal {
	seq = resolveYAMLAlias(seq)
	if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) != 2 {
		return cfnCondInvalid
	}
	lhs, lhsKind := cfnYAMLClassifyEqualsOperand(seq.Content[0])
	rhs, rhsKind := cfnYAMLClassifyEqualsOperand(seq.Content[1])
	return cfnEvalEquals(lhs, lhsKind, rhs, rhsKind)
}

func (e *cfnYAMLEval) evalNotSeq(seq *yaml.Node, depth int) cfnCondVal {
	if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) != 1 {
		return cfnCondInvalid
	}
	return cfnEvalNot(e.evalExprDepth(seq.Content[0], depth+1))
}

func (e *cfnYAMLEval) evalAndSeq(seq *yaml.Node, depth int) cfnCondVal {
	if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) < 2 || len(seq.Content) > 10 {
		return cfnCondInvalid
	}
	vals := make([]cfnCondVal, len(seq.Content))
	for i, elem := range seq.Content {
		v := e.evalExprDepth(elem, depth+1)
		if v == cfnCondInvalid {
			return cfnCondInvalid
		}
		vals[i] = v
	}
	return cfnEvalAnd(vals)
}

func (e *cfnYAMLEval) evalOrSeq(seq *yaml.Node, depth int) cfnCondVal {
	if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) < 2 || len(seq.Content) > 10 {
		return cfnCondInvalid
	}
	vals := make([]cfnCondVal, len(seq.Content))
	for i, elem := range seq.Content {
		v := e.evalExprDepth(elem, depth+1)
		if v == cfnCondInvalid {
			return cfnCondInvalid
		}
		vals[i] = v
	}
	return cfnEvalOr(vals)
}

func cfnYAMLClassifyEqualsOperand(node *yaml.Node) (string, cfnOperandKind) {
	node = resolveYAMLAlias(node)
	if node == nil {
		return "", cfnOpInvalid
	}
	// Custom short-form CloudFormation value intrinsics (!Ref, !Sub, !FindInMap, etc.) are dynamic.
	if strings.HasPrefix(node.Tag, "!") && !strings.HasPrefix(node.Tag, "!!") {
		if node.Tag == "!Condition" {
			return "", cfnOpInvalid
		}
		return "", cfnOpDynamic
	}
	switch node.Kind {
	case yaml.ScalarNode:
		switch node.Tag {
		case "", "!!str", "!!int", "!!float":
			return node.Value, cfnOpStatic
		case "!!bool":
			return strings.ToLower(node.Value), cfnOpStatic
		default:
			// !!null and any other non-value YAML tags are invalid in Fn::Equals.
			return "", cfnOpInvalid
		}
	case yaml.MappingNode:
		if len(node.Content) == 2 {
			kNode := resolveYAMLAlias(node.Content[0])
			if kNode != nil && kNode.Kind == yaml.ScalarNode &&
				(kNode.Value == "Ref" || strings.HasPrefix(kNode.Value, "Fn::")) {
				return "", cfnOpDynamic
			}
		}
		return "", cfnOpInvalid
	default:
		return "", cfnOpInvalid
	}
}

// evalCFNJSONResourceCondition evaluates a CloudFormation JSON resource's optional Condition
// against the template's top-level Conditions object.
func evalCFNJSONResourceCondition(conditions map[string]any, rawCondition any, hasCondition bool) cfnCondVal {
	if !hasCondition {
		return cfnCondTrue
	}
	condName, ok := rawCondition.(string)
	if !ok || strings.TrimSpace(condName) == "" {
		return cfnCondInvalid
	}
	if len(conditions) == 0 {
		return cfnCondInvalid
	}
	eval := cfnJSONEval{
		conditions: conditions,
		visiting:   map[string]bool{},
		cache:      map[string]cfnCondVal{},
	}
	return eval.evalNamed(condName)
}

type cfnJSONEval struct {
	conditions map[string]any
	visiting   map[string]bool
	cache      map[string]cfnCondVal
	visits     int
}

func (e *cfnJSONEval) evalNamed(name string) cfnCondVal {
	return e.evalNamedDepth(name, 0)
}

func (e *cfnJSONEval) evalNamedDepth(name string, depth int) cfnCondVal {
	if depth > maxHardeningYAMLDepth {
		return cfnCondInvalid
	}
	e.visits++
	if e.visits > maxScannerYAMLNodeVisits {
		return cfnCondInvalid
	}
	if v, ok := e.cache[name]; ok {
		return v
	}
	if e.visiting[name] {
		return cfnCondInvalid
	}
	expr, exists := e.conditions[name]
	if !exists {
		if e.cache == nil {
			e.cache = make(map[string]cfnCondVal)
		}
		e.cache[name] = cfnCondInvalid
		return cfnCondInvalid
	}
	if e.visiting == nil {
		e.visiting = make(map[string]bool)
	}
	e.visiting[name] = true
	val := e.evalExprDepth(expr, depth+1)
	delete(e.visiting, name)
	if e.visits <= maxScannerYAMLNodeVisits && (depth == 0 || val != cfnCondInvalid) {
		if e.cache == nil {
			e.cache = make(map[string]cfnCondVal)
		}
		e.cache[name] = val
	}
	return val
}

func (e *cfnJSONEval) evalExprDepth(expr any, depth int) cfnCondVal {
	if depth > maxHardeningYAMLDepth {
		return cfnCondInvalid
	}
	e.visits++
	if e.visits > maxScannerYAMLNodeVisits {
		return cfnCondInvalid
	}
	obj, ok := expr.(map[string]any)
	if !ok || len(obj) != 1 {
		return cfnCondInvalid
	}
	for k, v := range obj {
		switch k {
		case "Fn::Equals":
			arr, ok := v.([]any)
			if !ok || len(arr) != 2 {
				return cfnCondInvalid
			}
			lhs, lhsKind := cfnJSONClassifyEqualsOperand(arr[0])
			rhs, rhsKind := cfnJSONClassifyEqualsOperand(arr[1])
			return cfnEvalEquals(lhs, lhsKind, rhs, rhsKind)

		case "Fn::Not":
			arr, ok := v.([]any)
			if !ok || len(arr) != 1 {
				return cfnCondInvalid
			}
			return cfnEvalNot(e.evalExprDepth(arr[0], depth+1))

		case "Fn::And":
			arr, ok := v.([]any)
			if !ok || len(arr) < 2 || len(arr) > 10 {
				return cfnCondInvalid
			}
			vals := make([]cfnCondVal, len(arr))
			for i, elem := range arr {
				val := e.evalExprDepth(elem, depth+1)
				if val == cfnCondInvalid {
					return cfnCondInvalid
				}
				vals[i] = val
			}
			return cfnEvalAnd(vals)

		case "Fn::Or":
			arr, ok := v.([]any)
			if !ok || len(arr) < 2 || len(arr) > 10 {
				return cfnCondInvalid
			}
			vals := make([]cfnCondVal, len(arr))
			for i, elem := range arr {
				val := e.evalExprDepth(elem, depth+1)
				if val == cfnCondInvalid {
					return cfnCondInvalid
				}
				vals[i] = val
			}
			return cfnEvalOr(vals)

		case "Condition":
			name, ok := v.(string)
			if !ok || strings.TrimSpace(name) == "" {
				return cfnCondInvalid
			}
			return e.evalNamedDepth(name, depth+1)
		}
	}
	return cfnCondInvalid
}

func cfnJSONClassifyEqualsOperand(v any) (string, cfnOperandKind) {
	switch val := v.(type) {
	case nil:
		return "", cfnOpInvalid
	case string:
		return val, cfnOpStatic
	case bool:
		return strconv.FormatBool(val), cfnOpStatic
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64), cfnOpStatic
	case json.Number:
		return val.String(), cfnOpStatic
	case map[string]any:
		if len(val) == 1 {
			for k := range val {
				if k == "Ref" || strings.HasPrefix(k, "Fn::") {
					return "", cfnOpDynamic
				}
			}
		}
		return "", cfnOpInvalid
	default:
		return "", cfnOpInvalid
	}
}
