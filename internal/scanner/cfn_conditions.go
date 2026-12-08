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
	condNode := yamlMappingValue(resBody, "Condition")
	if condNode == nil {
		return cfnCondTrue
	}
	condName, ok := yamlPlainStringScalar(condNode)
	if !ok || condName == "" {
		return cfnCondInvalid
	}
	condsMap := yamlMappingValue(root, "Conditions")
	if condsMap == nil || condsMap.Kind != yaml.MappingNode {
		return cfnCondInvalid
	}
	eval := cfnYAMLEval{
		condsMap: condsMap,
		visiting: map[string]bool{},
		cache:    map[string]cfnCondVal{},
	}
	return eval.evalNamed(condName)
}

type cfnYAMLEval struct {
	condsMap *yaml.Node
	visiting map[string]bool
	cache    map[string]cfnCondVal
}

func (e *cfnYAMLEval) evalNamed(name string) cfnCondVal {
	if v, ok := e.cache[name]; ok {
		return v
	}
	if e.visiting[name] {
		return cfnCondInvalid
	}
	expr := yamlMappingValueExact(e.condsMap, name)
	if expr == nil {
		e.cache[name] = cfnCondInvalid
		return cfnCondInvalid
	}
	e.visiting[name] = true
	val := e.evalExpr(expr)
	delete(e.visiting, name)
	e.cache[name] = val
	return val
}

func yamlMappingValueExact(mapping *yaml.Node, wantKey string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		k := resolveYAMLAlias(mapping.Content[i])
		if k != nil && k.Kind == yaml.ScalarNode && k.Value == wantKey {
			return resolveYAMLAlias(mapping.Content[i+1])
		}
	}
	return nil
}

func (e *cfnYAMLEval) evalExpr(node *yaml.Node) cfnCondVal {
	node = resolveYAMLAlias(node)
	if node == nil {
		return cfnCondInvalid
	}

	// Short-form CloudFormation YAML tags: !Equals, !Not, !And, !Or, !Condition.
	switch node.Tag {
	case "!Equals":
		return evalCFNYAMLEquals(node)
	case "!Not":
		return e.evalNot(node)
	case "!And":
		return e.evalAnd(node)
	case "!Or":
		return e.evalOr(node)
	case "!Condition":
		if node.Kind == yaml.ScalarNode && strings.TrimSpace(node.Value) != "" {
			return e.evalNamed(strings.TrimSpace(node.Value))
		}
		return cfnCondInvalid
	}

	// Long-form CloudFormation mapping intrinsics: Fn::Equals, Fn::Not, Fn::And, Fn::Or, Condition.
	if node.Kind == yaml.MappingNode && len(node.Content) == 2 {
		kNode := resolveYAMLAlias(node.Content[0])
		vNode := resolveYAMLAlias(node.Content[1])
		if kNode == nil || kNode.Kind != yaml.ScalarNode {
			return cfnCondInvalid
		}
		switch kNode.Value {
		case "Fn::Equals":
			return evalCFNYAMLEquals(vNode)
		case "Fn::Not":
			return e.evalNot(vNode)
		case "Fn::And":
			return e.evalAnd(vNode)
		case "Fn::Or":
			return e.evalOr(vNode)
		case "Condition":
			if name, ok := yamlPlainStringScalar(vNode); ok && name != "" {
				return e.evalNamed(name)
			}
			return cfnCondInvalid
		}
	}

	return cfnCondInvalid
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

func (e *cfnYAMLEval) evalNot(seq *yaml.Node) cfnCondVal {
	seq = resolveYAMLAlias(seq)
	if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) != 1 {
		return cfnCondInvalid
	}
	return cfnEvalNot(e.evalExpr(seq.Content[0]))
}

func (e *cfnYAMLEval) evalAnd(seq *yaml.Node) cfnCondVal {
	seq = resolveYAMLAlias(seq)
	if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) < 2 || len(seq.Content) > 10 {
		return cfnCondInvalid
	}
	vals := make([]cfnCondVal, len(seq.Content))
	for i, elem := range seq.Content {
		vals[i] = e.evalExpr(elem)
	}
	return cfnEvalAnd(vals)
}

func (e *cfnYAMLEval) evalOr(seq *yaml.Node) cfnCondVal {
	seq = resolveYAMLAlias(seq)
	if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) < 2 || len(seq.Content) > 10 {
		return cfnCondInvalid
	}
	vals := make([]cfnCondVal, len(seq.Content))
	for i, elem := range seq.Content {
		vals[i] = e.evalExpr(elem)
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
}

func (e *cfnJSONEval) evalNamed(name string) cfnCondVal {
	if v, ok := e.cache[name]; ok {
		return v
	}
	if e.visiting[name] {
		return cfnCondInvalid
	}
	expr, exists := e.conditions[name]
	if !exists {
		e.cache[name] = cfnCondInvalid
		return cfnCondInvalid
	}
	e.visiting[name] = true
	val := e.evalExpr(expr)
	delete(e.visiting, name)
	e.cache[name] = val
	return val
}

func (e *cfnJSONEval) evalExpr(expr any) cfnCondVal {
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
			return cfnEvalNot(e.evalExpr(arr[0]))

		case "Fn::And":
			arr, ok := v.([]any)
			if !ok || len(arr) < 2 || len(arr) > 10 {
				return cfnCondInvalid
			}
			vals := make([]cfnCondVal, len(arr))
			for i, elem := range arr {
				vals[i] = e.evalExpr(elem)
			}
			return cfnEvalAnd(vals)

		case "Fn::Or":
			arr, ok := v.([]any)
			if !ok || len(arr) < 2 || len(arr) > 10 {
				return cfnCondInvalid
			}
			vals := make([]cfnCondVal, len(arr))
			for i, elem := range arr {
				vals[i] = e.evalExpr(elem)
			}
			return cfnEvalOr(vals)

		case "Condition":
			name, ok := v.(string)
			if !ok || strings.TrimSpace(name) == "" {
				return cfnCondInvalid
			}
			return e.evalNamed(name)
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
