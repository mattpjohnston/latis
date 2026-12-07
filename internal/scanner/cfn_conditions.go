package scanner

import (
	"encoding/json"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// cfnCondState is the static evaluation outcome of a CloudFormation resource Condition.
type cfnCondState uint8

const (
	// cfnCondTrue means the resource is unconditional or its Condition statically evaluates to true.
	cfnCondTrue cfnCondState = iota
	// cfnCondFalse means the Condition statically evaluates to false, is undefined, malformed, or cyclic.
	cfnCondFalse
	// cfnCondDynamic means the Condition depends on deploy-time parameters or runtime intrinsics.
	cfnCondDynamic
)

// evalCFNYAMLResourceCondition evaluates a CloudFormation resource's optional Condition
// against the template's top-level Conditions mapping.
func evalCFNYAMLResourceCondition(root, resBody *yaml.Node) cfnCondState {
	condNode := yamlMappingValue(resBody, "Condition")
	if condNode == nil {
		return cfnCondTrue
	}
	condName, ok := yamlPlainStringScalar(condNode)
	if !ok || condName == "" {
		return cfnCondFalse
	}
	condsMap := yamlMappingValue(root, "Conditions")
	if condsMap == nil || condsMap.Kind != yaml.MappingNode {
		return cfnCondFalse
	}
	visiting := map[string]bool{}
	return evalCFNYAMLNamedCondition(condsMap, condName, visiting)
}

func evalCFNYAMLNamedCondition(condsMap *yaml.Node, name string, visiting map[string]bool) cfnCondState {
	if visiting[name] {
		return cfnCondFalse
	}
	expr := yamlMappingValueExact(condsMap, name)
	if expr == nil {
		return cfnCondFalse
	}
	visiting[name] = true
	defer delete(visiting, name)
	return evalCFNYAMLCondExpr(condsMap, expr, visiting)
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

func evalCFNYAMLCondExpr(condsMap, node *yaml.Node, visiting map[string]bool) cfnCondState {
	node = resolveYAMLAlias(node)
	if node == nil {
		return cfnCondFalse
	}

	// Short-form CloudFormation YAML tags: !Equals, !Not, !And, !Or, !Condition.
	switch node.Tag {
	case "!Equals":
		return evalCFNYAMLEquals(node)
	case "!Not":
		return evalCFNYAMLNot(condsMap, node, visiting)
	case "!And":
		return evalCFNYAMLAnd(condsMap, node, visiting)
	case "!Or":
		return evalCFNYAMLOr(condsMap, node, visiting)
	case "!Condition":
		if node.Kind == yaml.ScalarNode && strings.TrimSpace(node.Value) != "" {
			return evalCFNYAMLNamedCondition(condsMap, strings.TrimSpace(node.Value), visiting)
		}
		return cfnCondFalse
	}

	// Long-form CloudFormation mapping intrinsics: Fn::Equals, Fn::Not, Fn::And, Fn::Or, Condition.
	if node.Kind == yaml.MappingNode && len(node.Content) == 2 {
		kNode := resolveYAMLAlias(node.Content[0])
		vNode := resolveYAMLAlias(node.Content[1])
		if kNode == nil || kNode.Kind != yaml.ScalarNode {
			return cfnCondFalse
		}
		switch kNode.Value {
		case "Fn::Equals":
			return evalCFNYAMLEquals(vNode)
		case "Fn::Not":
			return evalCFNYAMLNot(condsMap, vNode, visiting)
		case "Fn::And":
			return evalCFNYAMLAnd(condsMap, vNode, visiting)
		case "Fn::Or":
			return evalCFNYAMLOr(condsMap, vNode, visiting)
		case "Condition":
			if name, ok := yamlPlainStringScalar(vNode); ok && name != "" {
				return evalCFNYAMLNamedCondition(condsMap, name, visiting)
			}
			return cfnCondFalse
		}
	}

	return cfnCondFalse
}

func evalCFNYAMLEquals(seq *yaml.Node) cfnCondState {
	seq = resolveYAMLAlias(seq)
	if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) != 2 {
		return cfnCondFalse
	}
	lhs, lhsStatic := cfnYAMLStaticScalar(seq.Content[0])
	rhs, rhsStatic := cfnYAMLStaticScalar(seq.Content[1])
	if lhsStatic && rhsStatic {
		if lhs == rhs {
			return cfnCondTrue
		}
		return cfnCondFalse
	}
	return cfnCondDynamic
}

func evalCFNYAMLNot(condsMap, seq *yaml.Node, visiting map[string]bool) cfnCondState {
	seq = resolveYAMLAlias(seq)
	if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) != 1 {
		return cfnCondFalse
	}
	switch evalCFNYAMLCondExpr(condsMap, seq.Content[0], visiting) {
	case cfnCondTrue:
		return cfnCondFalse
	case cfnCondFalse:
		return cfnCondTrue
	default:
		return cfnCondDynamic
	}
}

func evalCFNYAMLAnd(condsMap, seq *yaml.Node, visiting map[string]bool) cfnCondState {
	seq = resolveYAMLAlias(seq)
	if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) < 2 || len(seq.Content) > 10 {
		return cfnCondFalse
	}
	hasDynamic := false
	for _, elem := range seq.Content {
		switch evalCFNYAMLCondExpr(condsMap, elem, visiting) {
		case cfnCondFalse:
			return cfnCondFalse
		case cfnCondDynamic:
			hasDynamic = true
		case cfnCondTrue:
		}
	}
	if hasDynamic {
		return cfnCondDynamic
	}
	return cfnCondTrue
}

func evalCFNYAMLOr(condsMap, seq *yaml.Node, visiting map[string]bool) cfnCondState {
	seq = resolveYAMLAlias(seq)
	if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) < 2 || len(seq.Content) > 10 {
		return cfnCondFalse
	}
	hasDynamic := false
	for _, elem := range seq.Content {
		switch evalCFNYAMLCondExpr(condsMap, elem, visiting) {
		case cfnCondTrue:
			return cfnCondTrue
		case cfnCondDynamic:
			hasDynamic = true
		case cfnCondFalse:
		}
	}
	if hasDynamic {
		return cfnCondDynamic
	}
	return cfnCondFalse
}

func cfnYAMLStaticScalar(node *yaml.Node) (string, bool) {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return "", false
	}
	switch node.Tag {
	case "", "!!str", "!!int", "!!float":
		return node.Value, true
	case "!!bool":
		return strings.ToLower(node.Value), true
	default:
		// Custom CFN tags (!Ref, !Sub, !FindInMap, etc.) are dynamic.
		return "", false
	}
}

// evalCFNJSONResourceCondition evaluates a CloudFormation JSON resource's optional Condition
// against the template's top-level Conditions object.
func evalCFNJSONResourceCondition(conditions map[string]any, rawCondition any, hasCondition bool) cfnCondState {
	if !hasCondition {
		return cfnCondTrue
	}
	condName, ok := rawCondition.(string)
	if !ok || strings.TrimSpace(condName) == "" {
		return cfnCondFalse
	}
	if len(conditions) == 0 {
		return cfnCondFalse
	}
	visiting := map[string]bool{}
	return evalCFNJSONNamedCondition(conditions, condName, visiting)
}

func evalCFNJSONNamedCondition(conditions map[string]any, name string, visiting map[string]bool) cfnCondState {
	if visiting[name] {
		return cfnCondFalse
	}
	expr, exists := conditions[name]
	if !exists {
		return cfnCondFalse
	}
	visiting[name] = true
	defer delete(visiting, name)
	return evalCFNJSONCondExpr(conditions, expr, visiting)
}

func evalCFNJSONCondExpr(conditions map[string]any, expr any, visiting map[string]bool) cfnCondState {
	obj, ok := expr.(map[string]any)
	if !ok || len(obj) != 1 {
		return cfnCondFalse
	}
	for k, v := range obj {
		switch k {
		case "Fn::Equals":
			arr, ok := v.([]any)
			if !ok || len(arr) != 2 {
				return cfnCondFalse
			}
			lhs, lhsStatic := cfnJSONStaticScalar(arr[0])
			rhs, rhsStatic := cfnJSONStaticScalar(arr[1])
			if lhsStatic && rhsStatic {
				if lhs == rhs {
					return cfnCondTrue
				}
				return cfnCondFalse
			}
			return cfnCondDynamic

		case "Fn::Not":
			arr, ok := v.([]any)
			if !ok || len(arr) != 1 {
				return cfnCondFalse
			}
			switch evalCFNJSONCondExpr(conditions, arr[0], visiting) {
			case cfnCondTrue:
				return cfnCondFalse
			case cfnCondFalse:
				return cfnCondTrue
			default:
				return cfnCondDynamic
			}

		case "Fn::And":
			arr, ok := v.([]any)
			if !ok || len(arr) < 2 || len(arr) > 10 {
				return cfnCondFalse
			}
			hasDynamic := false
			for _, elem := range arr {
				switch evalCFNJSONCondExpr(conditions, elem, visiting) {
				case cfnCondFalse:
					return cfnCondFalse
				case cfnCondDynamic:
					hasDynamic = true
				case cfnCondTrue:
				}
			}
			if hasDynamic {
				return cfnCondDynamic
			}
			return cfnCondTrue

		case "Fn::Or":
			arr, ok := v.([]any)
			if !ok || len(arr) < 2 || len(arr) > 10 {
				return cfnCondFalse
			}
			hasDynamic := false
			for _, elem := range arr {
				switch evalCFNJSONCondExpr(conditions, elem, visiting) {
				case cfnCondTrue:
					return cfnCondTrue
				case cfnCondDynamic:
					hasDynamic = true
				case cfnCondFalse:
				}
			}
			if hasDynamic {
				return cfnCondDynamic
			}
			return cfnCondFalse

		case "Condition":
			name, ok := v.(string)
			if !ok || strings.TrimSpace(name) == "" {
				return cfnCondFalse
			}
			return evalCFNJSONNamedCondition(conditions, name, visiting)
		}
	}
	return cfnCondFalse
}

func cfnJSONStaticScalar(v any) (string, bool) {
	switch val := v.(type) {
	case string:
		return val, true
	case bool:
		return strconv.FormatBool(val), true
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64), true
	case json.Number:
		return val.String(), true
	default:
		return "", false
	}
}
