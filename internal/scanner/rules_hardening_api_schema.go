package scanner

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func emitWeakAPISchemaFinding(relPath, opLabel, mediaKey string, lineNo, opLine int, msg string, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	fp.Hardening.HasWeakAPISchema = true
	exempt, exemptNote := lookupExemptionLines(exempts, lineNo, opLine)
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleHardeningAPISchema, relPath, fmt.Sprintf("openapi-schema:%s:%s", opLabel, mediaKey)),
		RuleID:      policy.RuleHardeningAPISchema,
		File:        relPath,
		Line:        maxLine(lineNo, 1),
		Message:     msg,
		Remediation: "Define an explicit request body schema with `type: object`, explicit `properties`, and `additionalProperties: false`.",
		Severity:    model.SeverityError,
		Posture:     model.PostureQuantumVulnerable,
		Exempted:    exempt,
		ExemptNote:  exemptNote,
		IsTest:      isTest,
	})
}

const openAPISchemaBudgetExceededReason = "OpenAPI schema traversal budget exceeded; cannot statically verify schema"

type openAPISchemaCacheKey struct {
	node        *yaml.Node
	isOpenAPI31 bool
}

type openAPIAllOfCacheEntry struct {
	summary     openAPIAllOfSummary
	maxRelDepth int
}

type openAPISchemaWalkBudget struct {
	visits              int
	budgetExceeded      bool
	verifiedSchemaClean map[openAPISchemaCacheKey]int
	verifiedAllOfClean  map[openAPISchemaCacheKey]openAPIAllOfCacheEntry
	verifiedCondClean   map[openAPISchemaCacheKey]int
	resolvedPtrs        map[string]*yaml.Node
}

func newOpenAPISchemaWalkBudget() *openAPISchemaWalkBudget {
	return &openAPISchemaWalkBudget{
		verifiedSchemaClean: make(map[openAPISchemaCacheKey]int),
		verifiedAllOfClean:  make(map[openAPISchemaCacheKey]openAPIAllOfCacheEntry),
		verifiedCondClean:   make(map[openAPISchemaCacheKey]int),
		resolvedPtrs:        make(map[string]*yaml.Node),
	}
}

func (b *openAPISchemaWalkBudget) consume() bool {
	if b == nil {
		return true
	}
	if b.budgetExceeded {
		return false
	}
	b.visits++
	if b.visits > maxScannerYAMLNodeVisits {
		b.budgetExceeded = true
		return false
	}
	return true
}

func (b *openAPISchemaWalkBudget) resolveLocalPointer(root *yaml.Node, ptr string) *yaml.Node {
	if b != nil {
		if target, ok := b.resolvedPtrs[ptr]; ok {
			return target
		}
	}
	target := resolveLocalJSONPointer(root, ptr)
	if b != nil {
		b.resolvedPtrs[ptr] = target
	}
	return target
}

type openAPISchemaWalkState struct {
	strictVisitedRefs map[string]bool
	strictActiveNodes map[*yaml.Node]bool
	allOfActiveNodes  map[*yaml.Node]bool
	condVisitedRefs   map[string]bool
	condActiveNodes   map[*yaml.Node]bool
	directRefEpoch    map[string]int
	directAliasEpoch  map[*yaml.Node]int
	directEpoch       int
	nextDirectEpoch   int
}

func (s *openAPISchemaWalkState) enterFreshDirectEpoch() int {
	saved := s.directEpoch
	s.nextDirectEpoch++
	s.directEpoch = s.nextDirectEpoch
	return saved
}

func (s *openAPISchemaWalkState) restoreDirectEpoch(saved int) {
	s.directEpoch = saved
}

func (s *openAPISchemaWalkState) isDirectAlias(n *yaml.Node) bool {
	return s.directAliasEpoch[n] == s.directEpoch
}

func (s *openAPISchemaWalkState) enterDirectAlias(n *yaml.Node) int {
	prev := s.directAliasEpoch[n]
	s.directAliasEpoch[n] = s.directEpoch
	return prev
}

func (s *openAPISchemaWalkState) restoreDirectAlias(n *yaml.Node, prev int) {
	s.directAliasEpoch[n] = prev
}

func (s *openAPISchemaWalkState) isDirectRef(ref string) bool {
	return s.directRefEpoch[ref] == s.directEpoch
}

func (s *openAPISchemaWalkState) enterDirectRef(ref string) int {
	prev := s.directRefEpoch[ref]
	s.directRefEpoch[ref] = s.directEpoch
	return prev
}

func (s *openAPISchemaWalkState) restoreDirectRef(ref string, prev int) {
	s.directRefEpoch[ref] = prev
}

func findWeakOpenAPISchemaWithBudget(root, schema *yaml.Node, isOpenAPI31 bool, budget *openAPISchemaWalkBudget) (string, int, bool) {
	state := &openAPISchemaWalkState{
		strictVisitedRefs: make(map[string]bool),
		strictActiveNodes: make(map[*yaml.Node]bool),
		allOfActiveNodes:  make(map[*yaml.Node]bool),
		condVisitedRefs:   make(map[string]bool),
		condActiveNodes:   make(map[*yaml.Node]bool),
		directRefEpoch:    make(map[string]int),
		directAliasEpoch:  make(map[*yaml.Node]int),
		directEpoch:       1,
		nextDirectEpoch:   1,
	}
	reason, line, weak, _, _ := findWeakOpenAPISchema(root, schema, isOpenAPI31, state, 0, budget)
	return reason, line, weak
}

func openAPISchemaHasSiblingSchemaKeywords(schema *yaml.Node) bool {
	for _, key := range []string{
		"properties",
		"patternProperties",
		"dependentSchemas",
		"additionalProperties",
		"unevaluatedProperties",
		"items",
		"prefixItems",
		"if",
		"then",
		"else",
		"allOf",
		"oneOf",
		"anyOf",
		"type",
		"enum",
		"const",
		"$dynamicRef",
	} {
		if len(yamlMappingValuesExact(schema, key)) > 0 {
			return true
		}
	}
	return false
}

func checkOpenAPIEnumNodes(enumNodes []*yaml.Node, parentLine int) (hasValidEnum bool, reason string, line int, invalid bool) {
	if len(enumNodes) == 0 {
		return false, "", 0, false
	}
	for _, enumNode := range enumNodes {
		if enumNode == nil || enumNode.Kind != yaml.SequenceNode || len(enumNode.Content) == 0 {
			return false, "schema `enum` must be a non-empty list of allowed values", yamlNodeLine(enumNode, parentLine), true
		}
	}
	return true, "", 0, false
}

func checkOpenAPIDependentAndConditionalSchemas(root, schema *yaml.Node, isOpenAPI31 bool, state *openAPISchemaWalkState, depth int, budget *openAPISchemaWalkBudget) (string, int, bool, bool, int) {
	cycleHit := false
	maxRelDepth := 0
	for _, depNode := range yamlMappingValuesExact(schema, "dependentSchemas") {
		if depNode == nil || depNode.Kind != yaml.MappingNode {
			return "schema `dependentSchemas` must be a mapping of dependent schemas", yamlNodeLine(depNode, schema.Line), true, false, 0
		}
		for i := 0; i+1 < len(depNode.Content); i += 2 {
			reason, line, weak, childCycle, childDepth := checkOpenAPIConditionalSubschema(root, depNode.Content[i+1], isOpenAPI31, state, depth+1, budget)
			if weak {
				return reason, line, true, false, 0
			}
			if childCycle {
				cycleHit = true
			}
			if 1+childDepth > maxRelDepth {
				maxRelDepth = 1 + childDepth
			}
		}
	}
	for _, kw := range []string{"if", "then", "else"} {
		for _, sub := range yamlMappingValuesExact(schema, kw) {
			reason, line, weak, childCycle, childDepth := checkOpenAPIConditionalSubschema(root, sub, isOpenAPI31, state, depth+1, budget)
			if weak {
				return reason, line, true, false, 0
			}
			if childCycle {
				cycleHit = true
			}
			if 1+childDepth > maxRelDepth {
				maxRelDepth = 1 + childDepth
			}
		}
	}
	return "", 0, false, cycleHit, maxRelDepth
}

func checkOpenAPIConditionalSubschema(root, sub *yaml.Node, isOpenAPI31 bool, state *openAPISchemaWalkState, depth int, budget *openAPISchemaWalkBudget) (string, int, bool, bool, int) {
	if !budget.consume() {
		return openAPISchemaBudgetExceededReason, yamlNodeLine(sub, 0), true, false, 0
	}
	if sub == nil {
		return "missing or null conditional/dependent subschema is unconstrained", 0, true, false, 0
	}
	if depth > maxOpenAPISchemaDepth {
		return "OpenAPI schema nesting or $ref chain exceeds maximum static verification depth", sub.Line, true, false, 0
	}
	if sub.Kind == yaml.AliasNode {
		if sub.Alias == nil {
			return "invalid YAML alias in conditional/dependent subschema", sub.Line, true, false, 0
		}
		reason, line, weak, childCycle, childDepth := checkOpenAPIConditionalSubschema(root, sub.Alias, isOpenAPI31, state, depth+1, budget)
		if weak {
			return reason, line, true, false, 0
		}
		return "", 0, false, childCycle, 1 + childDepth
	}
	if sub.Kind != yaml.MappingNode {
		if b, ok := yamlPlainBoolScalar(sub); ok {
			if !b {
				if !isOpenAPI31 {
					return "boolean schema `false` in conditional/dependent branch is unsupported before OpenAPI 3.1", sub.Line, true, false, 0
				}
				return "", 0, false, false, 0
			}
			return "boolean schema `true` in conditional/dependent branch accepts arbitrary values", sub.Line, true, false, 0
		}
		return "non-object conditional/dependent subschema is invalid or unconstrained", sub.Line, true, false, 0
	}
	if state.isDirectAlias(sub) {
		return "conditional/dependent subschema contains a cyclic YAML alias that cannot be statically verified", sub.Line, true, false, 0
	}
	if state.condActiveNodes[sub] {
		return "", 0, false, true, 0
	}
	cacheKey := openAPISchemaCacheKey{node: sub, isOpenAPI31: isOpenAPI31}
	if budget != nil {
		if cachedDepth, ok := budget.verifiedCondClean[cacheKey]; ok {
			if depth+cachedDepth > maxOpenAPISchemaDepth {
				return "OpenAPI schema nesting or $ref chain exceeds maximum static verification depth", sub.Line, true, false, 0
			}
			return "", 0, false, false, cachedDepth
		}
	}
	state.condActiveNodes[sub] = true
	prevAlias := state.enterDirectAlias(sub)
	defer state.restoreDirectAlias(sub, prevAlias)
	defer delete(state.condActiveNodes, sub)
	if dynRefNodes := yamlMappingValuesExact(sub, "$dynamicRef"); len(dynRefNodes) > 0 {
		return "schema uses `$dynamicRef` which cannot be statically verified", maxLine(dynRefNodes[0].Line, sub.Line), true, false, 0
	}
	if len(sub.Content) == 0 {
		return "empty schema `{}` in conditional/dependent branch is unconstrained", sub.Line, true, false, 0
	}
	cycleHit := false
	maxRelDepth := 0
	if refNodes := yamlMappingValuesExact(sub, "$ref"); len(refNodes) > 0 {
		for _, refNode := range refNodes {
			refStr, ok := yamlPlainStringScalar(refNode)
			if !ok || strings.TrimSpace(refStr) == "" {
				return "conditional/dependent subschema has empty or non-string `$ref`", maxLine(refNode.Line, sub.Line), true, false, 0
			}
			if !strings.HasPrefix(refStr, "#/") {
				return fmt.Sprintf("conditional/dependent subschema uses external `$ref` %q which cannot be statically verified", refStr), maxLine(refNode.Line, sub.Line), true, false, 0
			}
			if state.isDirectRef(refStr) {
				return fmt.Sprintf("conditional/dependent subschema contains a cyclic `$ref` %q that cannot be statically verified", refStr), maxLine(refNode.Line, sub.Line), true, false, 0
			}
			if state.condVisitedRefs[refStr] {
				cycleHit = true
				continue
			}
			target := budget.resolveLocalPointer(root, refStr)
			if target == nil {
				return fmt.Sprintf("conditional/dependent subschema uses unresolvable local `$ref` %q", refStr), maxLine(refNode.Line, sub.Line), true, false, 0
			}
			state.condVisitedRefs[refStr] = true
			prevRef := state.enterDirectRef(refStr)
			reason, _, weak, childCycle, childDepth := checkOpenAPIConditionalSubschema(root, target, isOpenAPI31, state, depth+1, budget)
			state.restoreDirectRef(refStr, prevRef)
			delete(state.condVisitedRefs, refStr)
			if weak {
				return fmt.Sprintf("%s (via %s)", reason, refStr), maxLine(refNode.Line, sub.Line), true, false, 0
			}
			if childCycle {
				cycleHit = true
			}
			if 1+childDepth > maxRelDepth {
				maxRelDepth = 1 + childDepth
			}
		}
	}
	for _, addProps := range yamlMappingValuesExact(sub, "additionalProperties") {
		if b, ok := yamlPlainBoolScalar(addProps); !ok || b {
			return "conditional/dependent subschema permits `additionalProperties` (must not be `true` or unconstrained)", maxLine(addProps.Line, sub.Line), true, false, 0
		}
	}
	for _, unevalProps := range yamlMappingValuesExact(sub, "unevaluatedProperties") {
		if b, ok := yamlPlainBoolScalar(unevalProps); !ok || b {
			return "conditional/dependent subschema permits `unevaluatedProperties` (must be `false`)", maxLine(unevalProps.Line, sub.Line), true, false, 0
		}
	}
	for _, typeNode := range yamlMappingValuesExact(sub, "type") {
		if _, _, _, invalid := classifyOpenAPISchemaType(typeNode, isOpenAPI31); invalid {
			return "conditional/dependent subschema specifies an invalid or unsupported `type` value", yamlNodeLine(typeNode, sub.Line), true, false, 0
		}
	}
	if _, reason, line, invalid := checkOpenAPIEnumNodes(yamlMappingValuesExact(sub, "enum"), sub.Line); invalid {
		return reason, line, true, false, 0
	}
	for _, propsNode := range yamlMappingValuesExact(sub, "properties") {
		if propsNode == nil || propsNode.Kind != yaml.MappingNode {
			return "conditional/dependent subschema `properties` must be a mapping of property schemas", yamlNodeLine(propsNode, sub.Line), true, false, 0
		}
		for i := 0; i+1 < len(propsNode.Content); i += 2 {
			savedEpoch := state.enterFreshDirectEpoch()
			reason, line, weak, childCycle, childDepth := findWeakOpenAPISchema(root, propsNode.Content[i+1], isOpenAPI31, state, depth+1, budget)
			state.restoreDirectEpoch(savedEpoch)
			if weak {
				return reason, line, true, false, 0
			}
			if childCycle {
				cycleHit = true
			}
			if 1+childDepth > maxRelDepth {
				maxRelDepth = 1 + childDepth
			}
		}
	}
	for _, patPropsNode := range yamlMappingValuesExact(sub, "patternProperties") {
		if patPropsNode == nil || patPropsNode.Kind != yaml.MappingNode {
			return "conditional/dependent subschema `patternProperties` must be a mapping of pattern schemas", yamlNodeLine(patPropsNode, sub.Line), true, false, 0
		}
		for i := 0; i+1 < len(patPropsNode.Content); i += 2 {
			savedEpoch := state.enterFreshDirectEpoch()
			reason, line, weak, childCycle, childDepth := findWeakOpenAPISchema(root, patPropsNode.Content[i+1], isOpenAPI31, state, depth+1, budget)
			state.restoreDirectEpoch(savedEpoch)
			if weak {
				return reason, line, true, false, 0
			}
			if childCycle {
				cycleHit = true
			}
			if 1+childDepth > maxRelDepth {
				maxRelDepth = 1 + childDepth
			}
		}
	}
	for _, prefixItems := range yamlMappingValuesExact(sub, "prefixItems") {
		if !isOpenAPI31 {
			return "conditional/dependent subschema uses `prefixItems` which is unsupported before OpenAPI 3.1", yamlNodeLine(prefixItems, sub.Line), true, false, 0
		}
		if prefixItems == nil || prefixItems.Kind != yaml.SequenceNode || len(prefixItems.Content) == 0 {
			return "conditional/dependent subschema has invalid or empty `prefixItems`", yamlNodeLine(prefixItems, sub.Line), true, false, 0
		}
		for _, elem := range prefixItems.Content {
			savedEpoch := state.enterFreshDirectEpoch()
			reason, line, weak, childCycle, childDepth := findWeakOpenAPISchema(root, elem, isOpenAPI31, state, depth+1, budget)
			state.restoreDirectEpoch(savedEpoch)
			if weak {
				return reason, line, true, false, 0
			}
			if childCycle {
				cycleHit = true
			}
			if 1+childDepth > maxRelDepth {
				maxRelDepth = 1 + childDepth
			}
		}
	}
	for _, items := range yamlMappingValuesExact(sub, "items") {
		if items == nil || isYAMLNullScalar(items) {
			return "conditional/dependent subschema has null `items`", sub.Line, true, false, 0
		}
		if b, ok := yamlPlainBoolScalar(items); ok {
			if b {
				return "conditional/dependent subschema sets `items: true` and accepts arbitrary elements", maxLine(items.Line, sub.Line), true, false, 0
			}
			if !isOpenAPI31 {
				return "conditional/dependent subschema uses boolean `items: false` which is unsupported before OpenAPI 3.1", maxLine(items.Line, sub.Line), true, false, 0
			}
			continue
		}
		if items.Kind != yaml.MappingNode {
			return "conditional/dependent subschema `items` must be a strict schema object or `false`", maxLine(items.Line, sub.Line), true, false, 0
		}
		savedEpoch := state.enterFreshDirectEpoch()
		reason, line, weak, childCycle, childDepth := findWeakOpenAPISchema(root, items, isOpenAPI31, state, depth+1, budget)
		state.restoreDirectEpoch(savedEpoch)
		if weak {
			return reason, line, true, false, 0
		}
		if childCycle {
			cycleHit = true
		}
		if 1+childDepth > maxRelDepth {
			maxRelDepth = 1 + childDepth
		}
	}
	for _, comb := range []string{"allOf", "oneOf", "anyOf"} {
		for _, seq := range yamlMappingValuesExact(sub, comb) {
			if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) == 0 {
				return fmt.Sprintf("empty or invalid `%s` combinator in conditional/dependent subschema", comb), yamlNodeLine(seq, sub.Line), true, false, 0
			}
			for _, elem := range seq.Content {
				reason, line, weak, childCycle, childDepth := checkOpenAPIConditionalSubschema(root, elem, isOpenAPI31, state, depth+1, budget)
				if weak {
					return reason, line, true, false, 0
				}
				if childCycle {
					cycleHit = true
				}
				if 1+childDepth > maxRelDepth {
					maxRelDepth = 1 + childDepth
				}
			}
		}
	}
	depReason, depLine, depWeak, depCycle, depDepth := checkOpenAPIDependentAndConditionalSchemas(root, sub, isOpenAPI31, state, depth, budget)
	if depWeak {
		return depReason, depLine, true, false, 0
	}
	if depCycle {
		cycleHit = true
	}
	if depDepth > maxRelDepth {
		maxRelDepth = depDepth
	}
	if !cycleHit && budget != nil && !budget.budgetExceeded {
		budget.verifiedCondClean[cacheKey] = maxRelDepth
	}
	return "", 0, false, cycleHit, maxRelDepth
}

func findWeakOpenAPISchema(root, schema *yaml.Node, isOpenAPI31 bool, state *openAPISchemaWalkState, depth int, budget *openAPISchemaWalkBudget) (string, int, bool, bool, int) {
	if !budget.consume() {
		return openAPISchemaBudgetExceededReason, yamlNodeLine(schema, 0), true, false, 0
	}
	if schema == nil {
		return "missing or null schema is unconstrained", 0, true, false, 0
	}
	if depth > maxOpenAPISchemaDepth {
		return "OpenAPI schema nesting or $ref chain exceeds maximum static verification depth", schema.Line, true, false, 0
	}
	if schema.Kind == yaml.AliasNode {
		if schema.Alias == nil {
			return "invalid YAML alias in schema", schema.Line, true, false, 0
		}
		reason, line, weak, childCycle, childDepth := findWeakOpenAPISchema(root, schema.Alias, isOpenAPI31, state, depth+1, budget)
		if weak {
			return reason, line, true, false, 0
		}
		return "", 0, false, childCycle, 1 + childDepth
	}
	if schema.Kind != yaml.MappingNode {
		if b, ok := yamlPlainBoolScalar(schema); ok {
			if !b {
				if !isOpenAPI31 {
					return "boolean schema `false` is unsupported before OpenAPI 3.1", schema.Line, true, false, 0
				}
				return "", 0, false, false, 0
			}
			return "boolean schema `true` accepts arbitrary values", schema.Line, true, false, 0
		}
		return "non-object schema value is invalid or unconstrained", schema.Line, true, false, 0
	}
	if state.isDirectAlias(schema) {
		return "schema contains a cyclic YAML alias that cannot be statically verified", schema.Line, true, false, 0
	}
	if state.strictActiveNodes[schema] {
		return "", 0, false, true, 0
	}
	cacheKey := openAPISchemaCacheKey{node: schema, isOpenAPI31: isOpenAPI31}
	if budget != nil {
		if cachedDepth, ok := budget.verifiedSchemaClean[cacheKey]; ok {
			if depth+cachedDepth > maxOpenAPISchemaDepth {
				return "OpenAPI schema nesting or $ref chain exceeds maximum static verification depth", schema.Line, true, false, 0
			}
			return "", 0, false, false, cachedDepth
		}
	}

	if dynRefNodes := yamlMappingValuesExact(schema, "$dynamicRef"); len(dynRefNodes) > 0 {
		return "schema uses `$dynamicRef` which cannot be statically verified", maxLine(dynRefNodes[0].Line, schema.Line), true, false, 0
	}

	// Resolve local JSON Pointer $ref safely with cycle protection; reject external/unresolvable
	// and unguarded self-referential `$ref` cycles (e.g. Loop -> Loop).
	// In OpenAPI 3.1 / JSON Schema Draft 2020-12, sibling schema keywords alongside `$ref` are
	// evaluated in conjunction with the `$ref` target, so route `$ref` + siblings through composed evaluation.
	// In OpenAPI 3.0 (§4.7.23) and Swagger 2.0, sibling keywords alongside `$ref` are ignored by
	// validators, so evaluate only the `$ref` target and never credit sibling keywords.
	if refNodes := yamlMappingValuesExact(schema, "$ref"); len(refNodes) > 0 {
		if isOpenAPI31 && openAPISchemaHasSiblingSchemaKeywords(schema) {
			state.strictActiveNodes[schema] = true
			defer delete(state.strictActiveNodes, schema)
			reason, line, weak, cycleHit, relDepth := evalOpenAPIAllOfSchema(root, schema, isOpenAPI31, state, depth, budget)
			if weak {
				return reason, line, true, false, 0
			}
			if !cycleHit && budget != nil && !budget.budgetExceeded {
				budget.verifiedSchemaClean[cacheKey] = relDepth
			}
			return "", 0, false, cycleHit, relDepth
		}
		state.strictActiveNodes[schema] = true
		prevAlias := state.enterDirectAlias(schema)
		defer state.restoreDirectAlias(schema, prevAlias)
		defer delete(state.strictActiveNodes, schema)
		cycleHit := false
		maxRelDepth := 0
		for _, refNode := range refNodes {
			refStr, ok := yamlPlainStringScalar(refNode)
			if !ok || strings.TrimSpace(refStr) == "" {
				return "schema has empty or non-string `$ref`", maxLine(refNode.Line, schema.Line), true, false, 0
			}
			if !strings.HasPrefix(refStr, "#/") {
				return fmt.Sprintf("schema uses external `$ref` %q which cannot be statically verified", refStr), maxLine(refNode.Line, schema.Line), true, false, 0
			}
			if state.isDirectRef(refStr) {
				return fmt.Sprintf("schema contains a cyclic `$ref` %q that cannot be statically verified", refStr), maxLine(refNode.Line, schema.Line), true, false, 0
			}
			if state.strictVisitedRefs[refStr] {
				cycleHit = true
				continue
			}
			target := budget.resolveLocalPointer(root, refStr)
			if target == nil {
				return fmt.Sprintf("schema uses unresolvable local `$ref` %q", refStr), maxLine(refNode.Line, schema.Line), true, false, 0
			}
			state.strictVisitedRefs[refStr] = true
			prevRef := state.enterDirectRef(refStr)
			reason, _, weak, childCycle, childDepth := findWeakOpenAPISchema(root, target, isOpenAPI31, state, depth+1, budget)
			state.restoreDirectRef(refStr, prevRef)
			delete(state.strictVisitedRefs, refStr)
			if weak {
				// Anchor the finding line on the $ref call-site when present for clear diagnostics.
				return fmt.Sprintf("%s (via %s)", reason, refStr), maxLine(refNode.Line, schema.Line), true, false, 0
			}
			if childCycle {
				cycleHit = true
			}
			if 1+childDepth > maxRelDepth {
				maxRelDepth = 1 + childDepth
			}
		}
		if !cycleHit && budget != nil && !budget.budgetExceeded {
			budget.verifiedSchemaClean[cacheKey] = maxRelDepth
		}
		return "", 0, false, cycleHit, maxRelDepth
	}

	// Empty schema `{}`.
	if len(schema.Content) == 0 {
		return "empty schema `{}` accepts arbitrary properties", schema.Line, true, false, 0
	}

	// Merged composition semantics for `allOf` (flag empty or non-sequence `allOf`).
	if allOfNodes := yamlMappingValuesExact(schema, "allOf"); len(allOfNodes) > 0 {
		for _, allOfSeq := range allOfNodes {
			if allOfSeq == nil || allOfSeq.Kind != yaml.SequenceNode || len(allOfSeq.Content) == 0 {
				return "empty or invalid `allOf` combinator is unconstrained", yamlNodeLine(allOfSeq, schema.Line), true, false, 0
			}
		}
		state.strictActiveNodes[schema] = true
		defer delete(state.strictActiveNodes, schema)
		reason, line, weak, cycleHit, relDepth := evalOpenAPIAllOfSchema(root, schema, isOpenAPI31, state, depth, budget)
		if weak {
			return reason, line, true, false, 0
		}
		if !cycleHit && budget != nil && !budget.budgetExceeded {
			budget.verifiedSchemaClean[cacheKey] = relDepth
		}
		return "", 0, false, cycleHit, relDepth
	}

	state.strictActiveNodes[schema] = true
	prevAlias := state.enterDirectAlias(schema)
	defer state.restoreDirectAlias(schema, prevAlias)
	defer delete(state.strictActiveNodes, schema)

	cycleHit := false
	maxRelDepth := 0

	// Union combinators: oneOf / anyOf (flag empty or non-sequence combinators; each alternative must be strict).
	hasCombinator := false
	for _, comb := range []string{"oneOf", "anyOf"} {
		for _, seq := range yamlMappingValuesExact(schema, comb) {
			if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) == 0 {
				return fmt.Sprintf("empty or invalid `%s` combinator is unconstrained", comb), yamlNodeLine(seq, schema.Line), true, false, 0
			}
			hasCombinator = true
			for _, elem := range seq.Content {
				reason, line, weak, childCycle, childDepth := findWeakOpenAPISchema(root, elem, isOpenAPI31, state, depth+1, budget)
				if weak {
					return reason, line, true, false, 0
				}
				if childCycle {
					cycleHit = true
				}
				if 1+childDepth > maxRelDepth {
					maxRelDepth = 1 + childDepth
				}
			}
		}
	}

	var isObjectType, isArrayType, hasType bool
	for _, typeNode := range yamlMappingValuesExact(schema, "type") {
		o, a, h, invalid := classifyOpenAPISchemaType(typeNode, isOpenAPI31)
		if invalid {
			return "schema specifies an invalid or unsupported `type` value", yamlNodeLine(typeNode, schema.Line), true, false, 0
		}
		isObjectType = isObjectType || o
		isArrayType = isArrayType || a
		hasType = hasType || h
	}
	hasValidEnum, enumReason, enumLine, enumInvalid := checkOpenAPIEnumNodes(yamlMappingValuesExact(schema, "enum"), schema.Line)
	if enumInvalid {
		return enumReason, enumLine, true, false, 0
	}
	hasValidConst := isOpenAPI31 && len(yamlMappingValuesExact(schema, "const")) > 0

	depReason, depLine, depWeak, depCycle, depDepth := checkOpenAPIDependentAndConditionalSchemas(root, schema, isOpenAPI31, state, depth, budget)
	if depWeak {
		return depReason, depLine, true, false, 0
	}
	if depCycle {
		cycleHit = true
	}
	if depDepth > maxRelDepth {
		maxRelDepth = depDepth
	}

	propsNodes := yamlMappingValuesExact(schema, "properties")
	patPropsNodes := yamlMappingValuesExact(schema, "patternProperties")
	depSchemasNodes := yamlMappingValuesExact(schema, "dependentSchemas")
	addPropsNodes := yamlMappingValuesExact(schema, "additionalProperties")
	unevalPropsNodes := yamlMappingValuesExact(schema, "unevaluatedProperties")
	itemsNodes := yamlMappingValuesExact(schema, "items")
	prefixItemsNodes := yamlMappingValuesExact(schema, "prefixItems")

	isObject := isObjectType || len(propsNodes) > 0 || len(patPropsNodes) > 0 || len(depSchemasNodes) > 0
	if isObject {
		if reason, line, weak := checkOpenAPIObjectClosed(schema, isOpenAPI31); weak {
			return reason, line, true, false, 0
		}
		// Recursively verify nested object or empty schemas in `properties`.
		// Descending through a verified closed object guards recursive `$ref`s and YAML aliases (e.g. TreeNode.child).
		for _, propsNode := range propsNodes {
			if propsNode == nil || propsNode.Kind != yaml.MappingNode {
				return "object schema `properties` must be a mapping of property schemas", yamlNodeLine(propsNode, schema.Line), true, false, 0
			}
			for i := 0; i+1 < len(propsNode.Content); i += 2 {
				savedEpoch := state.enterFreshDirectEpoch()
				reason, line, weak, childCycle, childDepth := findWeakOpenAPISchema(root, propsNode.Content[i+1], isOpenAPI31, state, depth+1, budget)
				state.restoreDirectEpoch(savedEpoch)
				if weak {
					return reason, line, true, false, 0
				}
				if childCycle {
					cycleHit = true
				}
				if 1+childDepth > maxRelDepth {
					maxRelDepth = 1 + childDepth
				}
			}
		}
		// Recursively verify every pattern value schema in `patternProperties` (even when `additionalProperties: false` is set).
		for _, patPropsNode := range patPropsNodes {
			if patPropsNode == nil || patPropsNode.Kind != yaml.MappingNode {
				return "object schema `patternProperties` must be a mapping of pattern schemas", yamlNodeLine(patPropsNode, schema.Line), true, false, 0
			}
			for i := 0; i+1 < len(patPropsNode.Content); i += 2 {
				savedEpoch := state.enterFreshDirectEpoch()
				reason, line, weak, childCycle, childDepth := findWeakOpenAPISchema(root, patPropsNode.Content[i+1], isOpenAPI31, state, depth+1, budget)
				state.restoreDirectEpoch(savedEpoch)
				if weak {
					return reason, line, true, false, 0
				}
				if childCycle {
					cycleHit = true
				}
				if 1+childDepth > maxRelDepth {
					maxRelDepth = 1 + childDepth
				}
			}
		}
	} else if len(addPropsNodes) > 0 || len(unevalPropsNodes) > 0 {
		for _, addProps := range addPropsNodes {
			if b, ok := yamlPlainBoolScalar(addProps); !ok || b {
				return "schema permits `additionalProperties` (must be `false`)", maxLine(addProps.Line, schema.Line), true, false, 0
			}
		}
		for _, unevalProps := range unevalPropsNodes {
			if b, ok := yamlPlainBoolScalar(unevalProps); !ok || b {
				return "schema permits `unevaluatedProperties` (must be `false`)", maxLine(unevalProps.Line, schema.Line), true, false, 0
			}
		}
	}

	// Always inspect `items` and `prefixItems` whenever present, even when `type` is omitted.
	if isArrayType || len(itemsNodes) > 0 || len(prefixItemsNodes) > 0 {
		arrReason, arrLine, arrWeak, arrCycle, arrDepth := checkOpenAPIArraySchema(root, schema, isOpenAPI31, state, depth, budget)
		if arrWeak {
			return arrReason, arrLine, true, false, 0
		}
		if arrCycle {
			cycleHit = true
		}
		if arrDepth > maxRelDepth {
			maxRelDepth = arrDepth
		}
	}

	if !hasType && !hasCombinator && !hasValidEnum && !hasValidConst {
		// Reject untyped schemas (including those relying solely on `additionalProperties: false` or
		// `unevaluatedProperties: false`, which do not constrain JSON arrays or primitives, or using
		// `const` on OpenAPI 3.0 / Swagger 2.0 where `const` is unsupported).
		return "untyped schema lacks explicit `type`, `enum`, or combinator", schema.Line, true, false, 0
	}

	if !cycleHit && budget != nil && !budget.budgetExceeded {
		budget.verifiedSchemaClean[cacheKey] = maxRelDepth
	}
	return "", 0, false, cycleHit, maxRelDepth
}

func classifyOpenAPISchemaType(typeNode *yaml.Node, isOpenAPI31 bool) (isObject, isArray, hasType, invalid bool) {
	typeNode = resolveYAMLAlias(typeNode)
	if typeNode == nil {
		return false, false, false, true
	}
	if typeNode.Kind == yaml.ScalarNode && (typeNode.Tag == "" || typeNode.Tag == "!!str") {
		switch typeNode.Value {
		case "object":
			return true, false, true, false
		case "array":
			return false, true, true, false
		case "string", "number", "integer", "boolean":
			return false, false, true, false
		case "null":
			if !isOpenAPI31 {
				return false, false, false, true
			}
			return false, false, true, false
		default:
			return false, false, false, true
		}
	}
	if typeNode.Kind == yaml.SequenceNode {
		if !isOpenAPI31 || len(typeNode.Content) == 0 {
			return false, false, false, true
		}
		for _, elem := range typeNode.Content {
			el := resolveYAMLAlias(elem)
			if el == nil || el.Kind != yaml.ScalarNode || (el.Tag != "" && el.Tag != "!!str") {
				return false, false, false, true
			}
			switch el.Value {
			case "object":
				isObject = true
			case "array":
				isArray = true
			case "string", "number", "integer", "boolean", "null":
			default:
				return false, false, false, true
			}
		}
		return isObject, isArray, true, false
	}
	return false, false, false, true
}

func checkOpenAPIArraySchema(root, schema *yaml.Node, isOpenAPI31 bool, state *openAPISchemaWalkState, depth int, budget *openAPISchemaWalkBudget) (string, int, bool, bool, int) {
	if !budget.consume() {
		return openAPISchemaBudgetExceededReason, yamlNodeLine(schema, 0), true, false, 0
	}
	cycleHit := false
	maxRelDepth := 0
	itemsNodes := yamlMappingValuesExact(schema, "items")
	prefixItemsNodes := yamlMappingValuesExact(schema, "prefixItems")

	if len(prefixItemsNodes) > 0 {
		if !isOpenAPI31 {
			return "array schema uses `prefixItems` which is unsupported before OpenAPI 3.1; use `items` with a strict schema object", yamlNodeLine(prefixItemsNodes[0], schema.Line), true, false, 0
		}
		for _, prefixItems := range prefixItemsNodes {
			if prefixItems == nil || prefixItems.Kind != yaml.SequenceNode || len(prefixItems.Content) == 0 {
				return "array schema has invalid or empty `prefixItems`", yamlNodeLine(prefixItems, schema.Line), true, false, 0
			}
			for _, elem := range prefixItems.Content {
				savedEpoch := state.enterFreshDirectEpoch()
				reason, line, weak, childCycle, childDepth := findWeakOpenAPISchema(root, elem, isOpenAPI31, state, depth+1, budget)
				state.restoreDirectEpoch(savedEpoch)
				if weak {
					return reason, line, true, false, 0
				}
				if childCycle {
					cycleHit = true
				}
				if 1+childDepth > maxRelDepth {
					maxRelDepth = 1 + childDepth
				}
			}
		}
		if len(itemsNodes) == 0 {
			return "array schema with `prefixItems` omits `items: false` and permits unconstrained additional elements", schema.Line, true, false, 0
		}
		for _, items := range itemsNodes {
			if b, ok := yamlPlainBoolScalar(items); !ok || b {
				return "array schema with `prefixItems` must set `items: false` to forbid unconstrained additional elements", yamlNodeLine(items, schema.Line), true, false, 0
			}
		}
		return "", 0, false, cycleHit, maxRelDepth
	}

	if len(itemsNodes) == 0 {
		return "array schema omits `items` and accepts arbitrary elements", schema.Line, true, false, 0
	}
	for _, items := range itemsNodes {
		if items == nil || isYAMLNullScalar(items) {
			return "array schema omits `items` and accepts arbitrary elements", schema.Line, true, false, 0
		}
		if b, ok := yamlPlainBoolScalar(items); ok {
			if b {
				return "array schema sets `items: true` and accepts arbitrary elements", maxLine(items.Line, schema.Line), true, false, 0
			}
			if !isOpenAPI31 {
				return "array schema uses boolean `items: false` which is unsupported before OpenAPI 3.1; use a strict schema object", maxLine(items.Line, schema.Line), true, false, 0
			}
			continue
		}
		if items.Kind != yaml.MappingNode {
			return "array schema `items` must be a strict schema object or `false`", maxLine(items.Line, schema.Line), true, false, 0
		}
		savedEpoch := state.enterFreshDirectEpoch()
		reason, line, weak, childCycle, childDepth := findWeakOpenAPISchema(root, items, isOpenAPI31, state, depth+1, budget)
		state.restoreDirectEpoch(savedEpoch)
		if weak {
			return reason, line, true, false, 0
		}
		if childCycle {
			cycleHit = true
		}
		if 1+childDepth > maxRelDepth {
			maxRelDepth = 1 + childDepth
		}
	}
	return "", 0, false, cycleHit, maxRelDepth
}

func checkOpenAPIObjectClosed(schema *yaml.Node, isOpenAPI31 bool) (string, int, bool) {
	addPropsNodes := yamlMappingValuesExact(schema, "additionalProperties")
	unevalPropsNodes := yamlMappingValuesExact(schema, "unevaluatedProperties")
	closed := false
	for _, addProps := range addPropsNodes {
		if b, ok := yamlPlainBoolScalar(addProps); !ok || b {
			return "object schema does not set `additionalProperties: false`", maxLine(addProps.Line, schema.Line), true
		}
		closed = true
	}
	for _, unevalProps := range unevalPropsNodes {
		if b, ok := yamlPlainBoolScalar(unevalProps); !ok || b {
			return "object schema does not set `unevaluatedProperties: false`", maxLine(unevalProps.Line, schema.Line), true
		}
		if isOpenAPI31 {
			closed = true
		}
	}
	if closed {
		return "", 0, false
	}
	if !isOpenAPI31 && len(unevalPropsNodes) > 0 {
		return "object schema uses `unevaluatedProperties: false` which is unsupported before OpenAPI 3.1; set `additionalProperties: false`", maxLine(unevalPropsNodes[0].Line, schema.Line), true
	}
	return "object schema omits `additionalProperties: false`", schema.Line, true
}

type openAPIAllOfSummary struct {
	hasExplicitType bool
	isObjectLike    bool
	isArrayLike     bool
	hasArrayItems   bool
	hasPrefixItems  bool
	hasItemsFalse   bool
	hasScalarType   bool
	hasStrictUnion  bool
	hasClosedProps  bool
}

func (s *openAPIAllOfSummary) merge(other openAPIAllOfSummary) {
	s.hasExplicitType = s.hasExplicitType || other.hasExplicitType
	s.isObjectLike = s.isObjectLike || other.isObjectLike
	s.isArrayLike = s.isArrayLike || other.isArrayLike
	s.hasArrayItems = s.hasArrayItems || other.hasArrayItems
	s.hasPrefixItems = s.hasPrefixItems || other.hasPrefixItems
	s.hasItemsFalse = s.hasItemsFalse || other.hasItemsFalse
	s.hasScalarType = s.hasScalarType || other.hasScalarType
	s.hasStrictUnion = s.hasStrictUnion || other.hasStrictUnion
	s.hasClosedProps = s.hasClosedProps || other.hasClosedProps
}

func evalOpenAPIAllOfSchema(root, schema *yaml.Node, isOpenAPI31 bool, state *openAPISchemaWalkState, depth int, budget *openAPISchemaWalkBudget) (string, int, bool, bool, int) {
	var summary openAPIAllOfSummary
	reason, line, weak, cycleHit, relDepth := collectOpenAPIAllOfPart(root, schema, isOpenAPI31, &summary, state, depth, budget, true, false)
	if weak {
		return reason, line, true, false, 0
	}
	if summary.hasPrefixItems && !summary.hasItemsFalse {
		return "composed `allOf` array schema with `prefixItems` must set `items: false`", schema.Line, true, false, 0
	}
	if summary.isArrayLike && !summary.hasArrayItems {
		return "composed `allOf` array schema omits `items` and accepts arbitrary elements", schema.Line, true, false, 0
	}
	if !summary.hasExplicitType {
		return "composed `allOf` schema lacks explicit `type`, `enum`, or combinator", schema.Line, true, false, 0
	}
	if (summary.isObjectLike || (!summary.hasScalarType && !summary.isArrayLike && !summary.hasStrictUnion)) && !summary.hasClosedProps {
		return "composed `allOf` object schema omits `additionalProperties: false` or `unevaluatedProperties: false`", schema.Line, true, false, 0
	}
	return "", 0, false, cycleHit, relDepth
}

func collectOpenAPIAllOfPart(root, part *yaml.Node, isOpenAPI31 bool, summary *openAPIAllOfSummary, state *openAPISchemaWalkState, depth int, budget *openAPISchemaWalkBudget, isRootPart, summaryOnly bool) (string, int, bool, bool, int) {
	if !budget.consume() {
		return openAPISchemaBudgetExceededReason, yamlNodeLine(part, 0), true, false, 0
	}
	if part == nil {
		return "missing or null schema inside `allOf` is unconstrained", 0, true, false, 0
	}
	if depth > maxOpenAPISchemaDepth {
		return "OpenAPI schema nesting or $ref chain exceeds maximum static verification depth", part.Line, true, false, 0
	}
	if part.Kind == yaml.AliasNode {
		if part.Alias == nil {
			return "invalid YAML alias inside `allOf`", part.Line, true, false, 0
		}
		reason, line, weak, childCycle, childDepth := collectOpenAPIAllOfPart(root, part.Alias, isOpenAPI31, summary, state, depth+1, budget, isRootPart, summaryOnly)
		if weak {
			return reason, line, true, false, 0
		}
		return "", 0, false, childCycle, 1 + childDepth
	}
	if part.Kind != yaml.MappingNode {
		if b, ok := yamlPlainBoolScalar(part); ok {
			if !b {
				if !isOpenAPI31 {
					return "boolean schema `false` inside `allOf` is unsupported before OpenAPI 3.1", part.Line, true, false, 0
				}
				summary.hasExplicitType = true
				summary.hasScalarType = true
				return "", 0, false, summaryOnly, 0
			}
			return "boolean schema `true` inside `allOf` accepts arbitrary values", part.Line, true, false, 0
		}
		return "non-object schema value inside `allOf` is invalid or unconstrained", part.Line, true, false, 0
	}
	if state.isDirectAlias(part) {
		return "allOf branch contains a cyclic YAML alias that cannot be statically verified", part.Line, true, false, 0
	}
	cacheKey := openAPISchemaCacheKey{node: part, isOpenAPI31: isOpenAPI31}
	if budget != nil {
		if cached, ok := budget.verifiedAllOfClean[cacheKey]; ok {
			if depth+cached.maxRelDepth > maxOpenAPISchemaDepth {
				return "OpenAPI schema nesting or $ref chain exceeds maximum static verification depth", part.Line, true, false, 0
			}
			summary.merge(cached.summary)
			return "", 0, false, summaryOnly, cached.maxRelDepth
		}
	}
	// If `part` is already active in an enclosing strict (`findWeakOpenAPISchema`) or `allOf`
	// frame from an earlier direct epoch (not a direct same-epoch cycle, caught above), that
	// enclosing frame is already validating `part`'s nested child schemas. Collect only `part`'s
	// top-level `allOf` summary (including direct `$ref`/`allOf` chains) without re-descending
	// into nested child schemas, preventing Theta(k!) permutation blowups on recursive schemas
	// while preserving strict verification of standalone references inside `properties`/`items`.
	if !summaryOnly && !isRootPart && (state.strictActiveNodes[part] || state.allOfActiveNodes[part]) {
		summaryOnly = true
	}
	// Only track direct alias cycles and `allOfActiveNodes` here; do NOT add `part` to
	// `strictActiveNodes`, because `collectOpenAPIAllOfPart` skips standalone `type` /
	// `additionalProperties: false` checks that `findWeakOpenAPISchema` must still enforce
	// if `part` is referenced inside `properties`/`items`.
	prevAlias := state.enterDirectAlias(part)
	defer state.restoreDirectAlias(part, prevAlias)
	if !summaryOnly {
		prevAllOfActive := state.allOfActiveNodes[part]
		state.allOfActiveNodes[part] = true
		defer func() {
			if prevAllOfActive {
				state.allOfActiveNodes[part] = true
			} else {
				delete(state.allOfActiveNodes, part)
			}
		}()
	}

	if dynRefNodes := yamlMappingValuesExact(part, "$dynamicRef"); len(dynRefNodes) > 0 {
		return "schema uses `$dynamicRef` which cannot be statically verified", maxLine(dynRefNodes[0].Line, part.Line), true, false, 0
	}

	var localSummary openAPIAllOfSummary
	cycleHit := summaryOnly
	maxRelDepth := 0

	if refNodes := yamlMappingValuesExact(part, "$ref"); len(refNodes) > 0 {
		for _, refNode := range refNodes {
			refStr, ok := yamlPlainStringScalar(refNode)
			if !ok || strings.TrimSpace(refStr) == "" {
				return "allOf branch has empty or non-string `$ref`", maxLine(refNode.Line, part.Line), true, false, 0
			}
			if !strings.HasPrefix(refStr, "#/") {
				return fmt.Sprintf("allOf branch uses external `$ref` %q which cannot be statically verified", refStr), maxLine(refNode.Line, part.Line), true, false, 0
			}
			if state.isDirectRef(refStr) {
				return fmt.Sprintf("allOf branch contains a cyclic `$ref` %q that cannot be statically verified", refStr), maxLine(refNode.Line, part.Line), true, false, 0
			}
			target := budget.resolveLocalPointer(root, refStr)
			if target == nil {
				return fmt.Sprintf("allOf branch uses unresolvable local `$ref` %q", refStr), maxLine(refNode.Line, part.Line), true, false, 0
			}
			childSummaryOnly := summaryOnly || state.strictVisitedRefs[refStr]
			prevRef := state.enterDirectRef(refStr)
			reason, _, weak, childCycle, childDepth := collectOpenAPIAllOfPart(root, target, isOpenAPI31, &localSummary, state, depth+1, budget, false, childSummaryOnly)
			state.restoreDirectRef(refStr, prevRef)
			if weak {
				return fmt.Sprintf("%s (via %s)", reason, refStr), maxLine(refNode.Line, part.Line), true, false, 0
			}
			if childCycle || childSummaryOnly {
				cycleHit = true
			}
			if 1+childDepth > maxRelDepth {
				maxRelDepth = 1 + childDepth
			}
		}
		// In OpenAPI 3.0 (§4.7.23) and Swagger 2.0, sibling keywords alongside `$ref` are ignored
		// by validators and must not be credited.
		if !isOpenAPI31 {
			summary.merge(localSummary)
			if !summaryOnly && !cycleHit && budget != nil && !budget.budgetExceeded {
				budget.verifiedAllOfClean[cacheKey] = openAPIAllOfCacheEntry{summary: localSummary, maxRelDepth: maxRelDepth}
			}
			return "", 0, false, cycleHit, maxRelDepth
		}
		// In OpenAPI 3.1 / JSON Schema Draft 2020-12, sibling schema keywords alongside `$ref`
		// are evaluated in conjunction with the `$ref` target, so continue inspecting siblings.
	}

	if len(part.Content) == 0 {
		return "empty schema `{}` inside `allOf` accepts arbitrary properties", part.Line, true, false, 0
	}

	// Reject any branch explicitly enabling additionalProperties (true or non-false) or unevaluatedProperties: true.
	for _, addProps := range yamlMappingValuesExact(part, "additionalProperties") {
		localSummary.isObjectLike = true
		if b, ok := yamlPlainBoolScalar(addProps); !ok || b {
			return "allOf branch permits `additionalProperties` (must not be `true` or unconstrained)", maxLine(addProps.Line, part.Line), true, false, 0
		}
		localSummary.hasClosedProps = true
	}
	for _, unevalProps := range yamlMappingValuesExact(part, "unevaluatedProperties") {
		localSummary.isObjectLike = true
		if b, ok := yamlPlainBoolScalar(unevalProps); !ok || b {
			return "allOf branch permits `unevaluatedProperties` (must be `false`)", maxLine(unevalProps.Line, part.Line), true, false, 0
		}
		if isOpenAPI31 {
			localSummary.hasClosedProps = true
		}
	}

	var isObjectType, isArrayType, hasType bool
	for _, typeNode := range yamlMappingValuesExact(part, "type") {
		o, a, h, invalid := classifyOpenAPISchemaType(typeNode, isOpenAPI31)
		if invalid {
			return "allOf branch specifies an invalid or unsupported `type` value", yamlNodeLine(typeNode, part.Line), true, false, 0
		}
		isObjectType = isObjectType || o
		isArrayType = isArrayType || a
		hasType = hasType || h
	}
	hasValidEnum, enumReason, enumLine, enumInvalid := checkOpenAPIEnumNodes(yamlMappingValuesExact(part, "enum"), part.Line)
	if enumInvalid {
		return enumReason, enumLine, true, false, 0
	}
	hasValidConst := isOpenAPI31 && len(yamlMappingValuesExact(part, "const")) > 0

	if !summaryOnly {
		depReason, depLine, depWeak, depCycle, depDepth := checkOpenAPIDependentAndConditionalSchemas(root, part, isOpenAPI31, state, depth, budget)
		if depWeak {
			return depReason, depLine, true, false, 0
		}
		if depCycle {
			cycleHit = true
		}
		if depDepth > maxRelDepth {
			maxRelDepth = depDepth
		}
	}

	propsNodes := yamlMappingValuesExact(part, "properties")
	patPropsNodes := yamlMappingValuesExact(part, "patternProperties")
	depSchemasNodes := yamlMappingValuesExact(part, "dependentSchemas")
	if isObjectType || len(propsNodes) > 0 || len(patPropsNodes) > 0 || len(depSchemasNodes) > 0 {
		localSummary.isObjectLike = true
	}
	if isArrayType {
		localSummary.isArrayLike = true
	}
	if hasType || hasValidEnum || hasValidConst {
		localSummary.hasExplicitType = true
	}
	if (hasType && !isObjectType && !isArrayType) || hasValidEnum || hasValidConst {
		localSummary.hasScalarType = true
	}
	if summaryOnly {
		for _, depNode := range depSchemasNodes {
			if depNode == nil || depNode.Kind != yaml.MappingNode {
				return "schema `dependentSchemas` must be a mapping of dependent schemas", yamlNodeLine(depNode, part.Line), true, false, 0
			}
		}
	}

	// Recursively verify nested properties using full strict schema evaluation.
	for _, propsNode := range propsNodes {
		if propsNode == nil || propsNode.Kind != yaml.MappingNode {
			return "allOf branch `properties` must be a mapping of property schemas", yamlNodeLine(propsNode, part.Line), true, false, 0
		}
		if summaryOnly {
			continue
		}
		for i := 0; i+1 < len(propsNode.Content); i += 2 {
			savedEpoch := state.enterFreshDirectEpoch()
			reason, line, weak, childCycle, childDepth := findWeakOpenAPISchema(root, propsNode.Content[i+1], isOpenAPI31, state, depth+1, budget)
			state.restoreDirectEpoch(savedEpoch)
			if weak {
				return reason, line, true, false, 0
			}
			if childCycle {
				cycleHit = true
			}
			if 1+childDepth > maxRelDepth {
				maxRelDepth = 1 + childDepth
			}
		}
	}
	// Recursively verify every pattern value schema in `patternProperties` even when closed.
	for _, patPropsNode := range patPropsNodes {
		if patPropsNode == nil || patPropsNode.Kind != yaml.MappingNode {
			return "allOf branch `patternProperties` must be a mapping of pattern schemas", yamlNodeLine(patPropsNode, part.Line), true, false, 0
		}
		if summaryOnly {
			continue
		}
		for i := 0; i+1 < len(patPropsNode.Content); i += 2 {
			savedEpoch := state.enterFreshDirectEpoch()
			reason, line, weak, childCycle, childDepth := findWeakOpenAPISchema(root, patPropsNode.Content[i+1], isOpenAPI31, state, depth+1, budget)
			state.restoreDirectEpoch(savedEpoch)
			if weak {
				return reason, line, true, false, 0
			}
			if childCycle {
				cycleHit = true
			}
			if 1+childDepth > maxRelDepth {
				maxRelDepth = 1 + childDepth
			}
		}
	}

	for _, prefixItems := range yamlMappingValuesExact(part, "prefixItems") {
		if !isOpenAPI31 {
			return "allOf array branch uses `prefixItems` which is unsupported before OpenAPI 3.1; use `items` with a strict schema object", yamlNodeLine(prefixItems, part.Line), true, false, 0
		}
		localSummary.isArrayLike = true
		localSummary.hasPrefixItems = true
		if prefixItems == nil || prefixItems.Kind != yaml.SequenceNode || len(prefixItems.Content) == 0 {
			return "allOf array branch has invalid or empty `prefixItems`", yamlNodeLine(prefixItems, part.Line), true, false, 0
		}
		if summaryOnly {
			continue
		}
		for _, elem := range prefixItems.Content {
			savedEpoch := state.enterFreshDirectEpoch()
			reason, line, weak, childCycle, childDepth := findWeakOpenAPISchema(root, elem, isOpenAPI31, state, depth+1, budget)
			state.restoreDirectEpoch(savedEpoch)
			if weak {
				return reason, line, true, false, 0
			}
			if childCycle {
				cycleHit = true
			}
			if 1+childDepth > maxRelDepth {
				maxRelDepth = 1 + childDepth
			}
		}
	}
	for _, items := range yamlMappingValuesExact(part, "items") {
		localSummary.isArrayLike = true
		if items == nil || isYAMLNullScalar(items) {
			return "allOf array branch has null `items`", part.Line, true, false, 0
		}
		if b, ok := yamlPlainBoolScalar(items); ok {
			if b {
				return "allOf array branch sets `items: true` and accepts arbitrary elements", maxLine(items.Line, part.Line), true, false, 0
			}
			if !isOpenAPI31 {
				return "allOf array branch uses boolean `items: false` which is unsupported before OpenAPI 3.1; use a strict schema object", maxLine(items.Line, part.Line), true, false, 0
			}
			localSummary.hasItemsFalse = true
			localSummary.hasArrayItems = true
		} else if items.Kind != yaml.MappingNode {
			return "allOf array branch `items` must be a strict schema object or `false`", maxLine(items.Line, part.Line), true, false, 0
		} else {
			if !summaryOnly {
				savedEpoch := state.enterFreshDirectEpoch()
				reason, line, weak, childCycle, childDepth := findWeakOpenAPISchema(root, items, isOpenAPI31, state, depth+1, budget)
				state.restoreDirectEpoch(savedEpoch)
				if weak {
					return reason, line, true, false, 0
				}
				if childCycle {
					cycleHit = true
				}
				if 1+childDepth > maxRelDepth {
					maxRelDepth = 1 + childDepth
				}
			}
			localSummary.hasArrayItems = true
		}
	}

	// Flatten nested allOf branches into the same composed object summary.
	for _, nestedAllOf := range yamlMappingValuesExact(part, "allOf") {
		if nestedAllOf == nil || nestedAllOf.Kind != yaml.SequenceNode || len(nestedAllOf.Content) == 0 {
			return "empty or invalid `allOf` combinator is unconstrained", yamlNodeLine(nestedAllOf, part.Line), true, false, 0
		}
		for _, elem := range nestedAllOf.Content {
			reason, line, weak, childCycle, childDepth := collectOpenAPIAllOfPart(root, elem, isOpenAPI31, &localSummary, state, depth+1, budget, false, summaryOnly)
			if weak {
				return reason, line, true, false, 0
			}
			if childCycle {
				cycleHit = true
			}
			if 1+childDepth > maxRelDepth {
				maxRelDepth = 1 + childDepth
			}
		}
	}

	// Check nested oneOf / anyOf branches strictly.
	for _, comb := range []string{"oneOf", "anyOf"} {
		for _, seq := range yamlMappingValuesExact(part, comb) {
			if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) == 0 {
				return fmt.Sprintf("empty or invalid `%s` combinator is unconstrained", comb), yamlNodeLine(seq, part.Line), true, false, 0
			}
			localSummary.hasExplicitType = true
			localSummary.hasStrictUnion = true
			if summaryOnly {
				continue
			}
			for _, elem := range seq.Content {
				reason, line, weak, childCycle, childDepth := findWeakOpenAPISchema(root, elem, isOpenAPI31, state, depth+1, budget)
				if weak {
					return reason, line, true, false, 0
				}
				if childCycle {
					cycleHit = true
				}
				if 1+childDepth > maxRelDepth {
					maxRelDepth = 1 + childDepth
				}
			}
		}
	}

	summary.merge(localSummary)
	if !summaryOnly && !cycleHit && budget != nil && !budget.budgetExceeded {
		budget.verifiedAllOfClean[cacheKey] = openAPIAllOfCacheEntry{summary: localSummary, maxRelDepth: maxRelDepth}
	}
	return "", 0, false, cycleHit, maxRelDepth
}

func mappingHasNonRefKeys(m *yaml.Node) bool {
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k := resolveYAMLAlias(m.Content[i])
		if k != nil && k.Kind == yaml.ScalarNode && !isYAMLMergeKeyNode(k) && k.Value == "$ref" {
			continue
		}
		return true
	}
	return false
}

func collectOpenAPIPathItemNodes(root, rawPathItem *yaml.Node, budget *openAPISchemaWalkBudget) (nodes []*yaml.Node, unresolvedRef string, isUnresolved bool) {
	visited := make(map[string]bool)
	seenNodes := make(map[*yaml.Node]bool)
	cur := resolveYAMLAlias(rawPathItem)
	for depth := 0; ; depth++ {
		if !budget.consume() {
			return nodes, "<traversal-budget-exceeded>", true
		}
		if depth > maxOpenAPISchemaDepth {
			return nodes, "<max-ref-depth>", true
		}
		if cur == nil || cur.Kind != yaml.MappingNode {
			return nodes, "<invalid-pathitem>", true
		}
		refNodes := yamlMappingValuesExact(cur, "$ref")
		if len(refNodes) == 0 {
			if !seenNodes[cur] {
				seenNodes[cur] = true
				nodes = append(nodes, cur)
			}
			return nodes, "", false
		}
		// Keep sibling keys on any PathItem mapping that also declares `$ref` so siblings
		// (servers, parameters, operations) are never silently discarded.
		if mappingHasNonRefKeys(cur) && !seenNodes[cur] {
			seenNodes[cur] = true
			nodes = append(nodes, cur)
		}
		if len(refNodes) > 1 {
			return nodes, "<duplicate-$ref>", true
		}
		refStr, ok := yamlPlainStringScalar(refNodes[0])
		if !ok || strings.TrimSpace(refStr) == "" {
			return nodes, "<empty>", true
		}
		if !strings.HasPrefix(refStr, "#/") {
			return nodes, refStr, true
		}
		if visited[refStr] {
			return nodes, refStr, true
		}
		target := budget.resolveLocalPointer(root, refStr)
		if target == nil || target.Kind != yaml.MappingNode {
			return nodes, refStr, true
		}
		visited[refStr] = true
		cur = resolveYAMLAlias(target)
	}
}

func resolveOpenAPINodeRefStrict(root, node *yaml.Node, visited map[string]bool, depth int, budget *openAPISchemaWalkBudget) (*yaml.Node, string, bool) {
	if !budget.consume() {
		return nil, "<traversal-budget-exceeded>", true
	}
	node = resolveYAMLAlias(node)
	if depth > maxOpenAPISchemaDepth {
		return nil, "<max-ref-depth>", true
	}
	if node == nil || node.Kind != yaml.MappingNode {
		return node, "", false
	}
	refNodes := yamlMappingValuesExact(node, "$ref")
	if len(refNodes) == 0 {
		return node, "", false
	}
	if len(refNodes) > 1 {
		return nil, "<duplicate-$ref>", true
	}
	refNode := refNodes[0]
	refStr, ok := yamlPlainStringScalar(refNode)
	if !ok || strings.TrimSpace(refStr) == "" {
		return nil, "<empty>", true
	}
	if !strings.HasPrefix(refStr, "#/") {
		return nil, refStr, true
	}
	if visited[refStr] {
		return nil, refStr, true
	}
	target := budget.resolveLocalPointer(root, refStr)
	if target == nil {
		return nil, refStr, true
	}
	visited[refStr] = true
	defer delete(visited, refStr)
	return resolveOpenAPINodeRefStrict(root, target, visited, depth+1, budget)
}

func resolveLocalJSONPointer(root *yaml.Node, ptr string) *yaml.Node {
	if root == nil || !strings.HasPrefix(ptr, "#/") {
		return nil
	}
	cur := resolveYAMLAlias(root)
	segments := strings.Split(ptr[2:], "/")
	for _, rawSeg := range segments {
		if cur == nil || cur.Kind != yaml.MappingNode {
			return nil
		}
		seg := strings.ReplaceAll(strings.ReplaceAll(rawSeg, "~1", "/"), "~0", "~")
		vals := yamlMappingValuesExact(cur, seg)
		if len(vals) != 1 {
			return nil
		}
		cur = resolveYAMLAlias(vals[0])
	}
	return cur
}

func isLocalhostURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return false
	}
	return isLocalhostHost(u.Host)
}

func isLocalhostHost(hostPort string) bool {
	h := strings.ToLower(strings.TrimSpace(hostPort))
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end > 1 {
			h = h[1:end]
		}
	} else if colon := strings.LastIndexByte(h, ':'); colon >= 0 {
		// Only strip port when there is a single colon (IPv4/hostname:port).
		if strings.IndexByte(h, ':') == colon {
			h = h[:colon]
		}
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.IsLoopback()
	}
	return false
}

type openAPIOpKey struct {
	isOpenAPI3 bool
	path       string
	method     string
}

type openAPIUnresolvedPathKey struct {
	isOpenAPI3 bool
	path       string
}

type openAPIDocOpProfile struct {
	docIndex                     int
	serverIdentity               string
	hasBody                      bool
	hasBodyFinding               bool
	unresolvedBodyCount          int
	strictMediaTypes             map[string]bool
	weakMediaTypes               map[string]bool
	pathSwaggerBodies            int
	strictPathSwaggerBodies      int
	opSwaggerBodies              int
	strictOpSwaggerBodies        int
	effectiveSwaggerBodies       int
	effectiveStrictSwaggerBodies int
	pathUnresolvedParams         int
	opUnresolvedParams           int
	strictParams                 map[string]bool
	weakParams                   map[string]bool
	strictSwaggerBodyKeys        map[string]bool
	recoverableWeakBodyKeys      map[string]bool
}

type openAPIDocInventory struct {
	isOpenAPI3            bool
	rootServerID          string
	hasRootFinding        bool
	unresolvedPaths       map[string]bool
	unresolvedPathServers map[string]string
	ops                   map[openAPIOpKey]openAPIDocOpProfile
}

type openAPIOpInventory struct {
	opCount               int
	hasAnyFinding         bool
	hasBodyFinding        bool
	unresolvedBodyCount   int
	unresolvedParamCount  int
	weakMediaTypes        map[string]bool
	mediaTypesWithSchema  map[string]bool
	mediaTypeSchemaCounts map[string]int
	swaggerBodySchemas    int
	strictParamCounts     map[string]int
	weakParamCounts       map[string]int
	docProfiles           []openAPIDocOpProfile
}

type openAPISpecInventory struct {
	isOpenAPI               bool
	hasRootTransportFinding bool
	pathDocCounts           map[openAPIUnresolvedPathKey]int
	unresolvedPaths         map[openAPIUnresolvedPathKey]int
	ops                     map[openAPIOpKey]*openAPIOpInventory
	docs                    []openAPIDocInventory
}

func rawJSONOpenAPIKind(stripped []byte) (isOpenAPI, isOpenAPI3 bool) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(stripped, &top); err == nil {
		if _, ok := top["openapi"]; ok {
			return true, true
		}
		if _, ok := top["swagger"]; ok {
			return true, false
		}
		return false, false
	}
	content := string(stripped)
	if strings.Contains(content, `"openapi"`) {
		return true, true
	}
	if strings.Contains(content, `"swagger"`) {
		return true, false
	}
	return false, false
}

func parseRecoverableOpenAPIParamLocation(node *yaml.Node, isOpenAPI3 bool) (loc string, exactValid bool, recoverable bool) {
	s, ok := yamlRawStringScalar(node)
	if !ok {
		return "", false, false
	}
	trimmed := strings.TrimSpace(s)
	lower := strings.ToLower(trimmed)
	expected := ""
	switch lower {
	case "query", "header", "path":
		expected = lower
	case "cookie":
		if isOpenAPI3 {
			expected = "cookie"
		}
	case "body":
		if !isOpenAPI3 {
			expected = "body"
		}
	case "formdata":
		if !isOpenAPI3 {
			expected = "formData"
		}
	}
	if expected == "" {
		return "", false, false
	}
	if s == expected {
		return lower, true, false
	}
	return lower, false, true
}

func parseValidOpenAPIParamLocation(node *yaml.Node, isOpenAPI3 bool) (string, bool) {
	loc, exactValid, _ := parseRecoverableOpenAPIParamLocation(node, isOpenAPI3)
	return loc, exactValid
}

func openAPIParamIdentityKeyWithRecovery(param *yaml.Node, isOpenAPI3 bool) (key, loc string, exactValid, recoverable bool) {
	if param == nil || param.Kind != yaml.MappingNode {
		return "", "", false, false
	}
	inNodes := yamlMappingValuesExact(param, "in")
	if len(inNodes) == 0 {
		return "", "", false, false
	}
	var inVal string
	allExact := true
	for _, n := range inNodes {
		parsedLoc, ex, rec := parseRecoverableOpenAPIParamLocation(n, isOpenAPI3)
		if !ex && !rec {
			return "", "", false, false
		}
		if !ex {
			allExact = false
		}
		if inVal == "" {
			inVal = parsedLoc
		} else if inVal != parsedLoc {
			return "", "", false, false
		}
	}
	var nameVal string
	for _, n := range yamlMappingValuesExact(param, "name") {
		if s, ok := yamlRawStringScalar(n); ok && strings.TrimSpace(s) != "" {
			nameVal = s
			break
		}
	}
	if inVal == "" {
		return "", "", false, false
	}
	if nameVal == "" {
		return "", inVal, false, !allExact
	}
	return inVal + ":" + nameVal, inVal, allExact, !allExact
}

func openAPIParamIdentityKey(param *yaml.Node, isOpenAPI3 bool) (string, bool) {
	pk, _, exactValid, _ := openAPIParamIdentityKeyWithRecovery(param, isOpenAPI3)
	return pk, exactValid
}

func openAPI3ParamIdentityKey(param *yaml.Node) (string, bool) {
	return openAPIParamIdentityKey(param, true)
}

func openAPI3ParamHasFinding(root, param *yaml.Node, isOpenAPI31 bool, budget *openAPISchemaWalkBudget) bool {
	schemas := yamlMappingValuesExact(param, "schema")
	contents := yamlMappingValuesExact(param, "content")
	if len(schemas) == 0 && len(contents) == 0 {
		return true
	}
	for _, schemaNode := range schemas {
		if _, _, isWeak := findWeakOpenAPISchemaWithBudget(root, schemaNode, isOpenAPI31, budget); isWeak {
			return true
		}
	}
	for _, content := range contents {
		if content == nil || content.Kind != yaml.MappingNode || len(content.Content) == 0 {
			return true
		}
		validEntries := 0
		for i := 0; i+1 < len(content.Content); i += 2 {
			mtKey := resolveYAMLAlias(content.Content[i])
			mtVal := resolveYAMLAlias(content.Content[i+1])
			if mtKey == nil || mtKey.Kind != yaml.ScalarNode || isYAMLMergeKeyNode(mtKey) {
				continue
			}
			validEntries++
			if mtVal == nil || mtVal.Kind != yaml.MappingNode {
				return true
			}
			mtSchemas := yamlMappingValuesExact(mtVal, "schema")
			if len(mtSchemas) == 0 {
				return true
			}
			for _, schemaNode := range mtSchemas {
				if _, _, isWeak := findWeakOpenAPISchemaWithBudget(root, schemaNode, isOpenAPI31, budget); isWeak {
					return true
				}
			}
		}
		if validEntries == 0 {
			return true
		}
	}
	return false
}

func inspectOpenAPI3ParamListForInventory(root, params *yaml.Node, isOpenAPI31 bool, strictKeys, weakKeys map[string]bool, budget *openAPISchemaWalkBudget) (hasAnyFinding bool, unresolvedCount int) {
	if params == nil || params.Kind != yaml.SequenceNode {
		return true, 1
	}
	for _, elem := range params.Content {
		param, _, isUnresolved := resolveOpenAPINodeRefStrict(root, elem, make(map[string]bool), 0, budget)
		if isUnresolved || param == nil || param.Kind != yaml.MappingNode {
			hasAnyFinding = true
			unresolvedCount++
			continue
		}
		pk, _, hasKey, recoverable := openAPIParamIdentityKeyWithRecovery(param, true)
		if !hasKey {
			hasAnyFinding = true
			if recoverable && pk != "" {
				weakKeys[pk] = true
				delete(strictKeys, pk)
			} else {
				unresolvedCount++
			}
		}
		if openAPI3ParamHasFinding(root, param, isOpenAPI31, budget) {
			hasAnyFinding = true
			if hasKey || (recoverable && pk != "") {
				weakKeys[pk] = true
				delete(strictKeys, pk)
			}
		} else if hasKey && !weakKeys[pk] {
			strictKeys[pk] = true
		}
	}
	return hasAnyFinding, unresolvedCount
}

type openAPIDocOpAccum struct {
	entry                      *openAPIOpInventory
	serverIDs                  map[string]bool
	mediaTypes                 map[string]bool
	mediaTypesWithSchema       map[string]bool
	weakMediaTypes             map[string]bool
	hasUnresolvedBody          bool
	docHasBody                 bool
	docHasBodyFinding          bool
	docPathUnresolvedParams    int
	docOpUnresolvedParams      int
	docPathSwaggerBodies       int
	docStrictPathSwaggerBodies int
	docOpSwaggerBodies         int
	docStrictOpSwaggerBodies   int
	docPathBodyNames           map[string]int
	docStrictPathBodyNames     map[string]int
	docPathUnnamedBodies       int
	docOpBodyNames             map[string]int
	docStrictOpBodyNames       map[string]int
	docOpUnnamedBodies         int
	strictParams               map[string]bool
	weakParams                 map[string]bool
	recoverableWeakBodyKeys    map[string]bool
}

func inspectOpenAPI3OpRequestBodiesForInventory(root, op *yaml.Node, isOpenAPI31 bool, acc *openAPIDocOpAccum, budget *openAPISchemaWalkBudget) {
	entry := acc.entry
	for _, rawRB := range yamlMappingValuesExact(op, "requestBody") {
		acc.docHasBody = true
		rb, _, rbUnresolved := resolveOpenAPINodeRefStrict(root, rawRB, make(map[string]bool), 0, budget)
		if rbUnresolved || rb == nil || rb.Kind != yaml.MappingNode {
			entry.hasAnyFinding = true
			entry.hasBodyFinding = true
			acc.docHasBodyFinding = true
			acc.hasUnresolvedBody = true
			continue
		}
		contents := yamlMappingValuesExact(rb, "content")
		if len(contents) == 0 {
			entry.hasAnyFinding = true
			entry.hasBodyFinding = true
			acc.docHasBodyFinding = true
			acc.hasUnresolvedBody = true
			continue
		}
		for _, content := range contents {
			if content == nil || content.Kind != yaml.MappingNode || len(content.Content) == 0 {
				entry.hasAnyFinding = true
				entry.hasBodyFinding = true
				acc.docHasBodyFinding = true
				acc.hasUnresolvedBody = true
				continue
			}
			validEntries := 0
			for j := 0; j+1 < len(content.Content); j += 2 {
				mtKey := resolveYAMLAlias(content.Content[j])
				mtVal := resolveYAMLAlias(content.Content[j+1])
				if mtKey == nil || mtKey.Kind != yaml.ScalarNode || isYAMLMergeKeyNode(mtKey) {
					continue
				}
				mediaType := strings.TrimSpace(mtKey.Value)
				validEntries++
				acc.mediaTypes[mediaType] = true
				if mtVal == nil || mtVal.Kind != yaml.MappingNode {
					entry.hasAnyFinding = true
					entry.hasBodyFinding = true
					acc.docHasBodyFinding = true
					acc.weakMediaTypes[mediaType] = true
					continue
				}
				schemas := yamlMappingValuesExact(mtVal, "schema")
				if len(schemas) == 0 {
					entry.hasAnyFinding = true
					entry.hasBodyFinding = true
					acc.docHasBodyFinding = true
					acc.weakMediaTypes[mediaType] = true
					continue
				}
				acc.mediaTypesWithSchema[mediaType] = true
				for _, schemaNode := range schemas {
					if _, _, isWeak := findWeakOpenAPISchemaWithBudget(root, schemaNode, isOpenAPI31, budget); isWeak {
						entry.hasAnyFinding = true
						entry.hasBodyFinding = true
						acc.docHasBodyFinding = true
						acc.weakMediaTypes[mediaType] = true
					}
				}
			}
			if validEntries == 0 {
				entry.hasAnyFinding = true
				entry.hasBodyFinding = true
				acc.docHasBodyFinding = true
				acc.hasUnresolvedBody = true
			}
		}
	}
}
