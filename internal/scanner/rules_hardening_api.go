package scanner

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/odvcencio/gotreesitter"
	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const (
	maxOpenAPISchemaDepth    = 32
	maxServerURLExpansions   = 64
	maxOpenAPIStructWalkDeep = 64
)

var openAPIAllMethods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

// --- OpenAPI 3.x & Swagger 2.0 Pillar 5 Scanner ---

func scanOpenAPIHardeningDocs(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		isOpenAPI3, isOpenAPI31, isSwagger2 := detectOpenAPIDocKind(root)
		if !isOpenAPI3 && !isSwagger2 {
			continue
		}
		scanSingleOpenAPIDoc(relPath, root, isOpenAPI3, isOpenAPI31, exempts, fp, isTest)
	}
}

func isOpenAPI31Version(ver string) bool {
	return ver == "3.1" || strings.HasPrefix(ver, "3.1.") || ver == "3.2" || strings.HasPrefix(ver, "3.2.")
}

func detectOpenAPIDocKind(root *yaml.Node) (isOpenAPI3, isOpenAPI31, isSwagger2 bool) {
	return detectOpenAPIDocKindBounded(root, make(map[*yaml.Node]bool), 0)
}

func detectOpenAPIDocKindBounded(mapping *yaml.Node, visited map[*yaml.Node]bool, depth int) (isOpenAPI3, isOpenAPI31, isSwagger2 bool) {
	mapping = resolveYAMLAlias(mapping)
	if mapping == nil || mapping.Kind != yaml.MappingNode || depth > maxOpenAPIStructWalkDeep || visited[mapping] {
		return false, false, false
	}
	visited[mapping] = true

	oa3Vals := yamlMappingValuesExact(mapping, "openapi")
	if len(oa3Vals) > 0 {
		foundOA3 := false
		allOA31 := true
		for _, n := range oa3Vals {
			if ver, ok := openAPIVersionScalar(n); ok && strings.HasPrefix(ver, "3.") {
				foundOA3 = true
				if !isOpenAPI31Version(ver) {
					allOA31 = false
				}
			}
		}
		if foundOA3 {
			return true, allOA31, false
		}
	}
	for _, n := range yamlMappingValuesExact(mapping, "swagger") {
		if ver, ok := openAPIVersionScalar(n); ok && strings.HasPrefix(ver, "2.") {
			return false, false, true
		}
	}

	// Inspect bounded, cycle-safe root `<<` merge targets (single alias/mapping or sequence of aliases)
	// so YAML documents whose `openapi`/`swagger` key comes via `<<` are still detected and fail closed.
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		k := resolveYAMLAlias(mapping.Content[i])
		if !isYAMLMergeKeyNode(k) {
			continue
		}
		target := resolveYAMLAlias(mapping.Content[i+1])
		if target == nil {
			continue
		}
		switch target.Kind {
		case yaml.MappingNode:
			if oa3, oa31, sw2 := detectOpenAPIDocKindBounded(target, visited, depth+1); oa3 || sw2 {
				return oa3, oa31, sw2
			}
		case yaml.SequenceNode:
			for _, elem := range target.Content {
				if oa3, oa31, sw2 := detectOpenAPIDocKindBounded(elem, visited, depth+1); oa3 || sw2 {
					return oa3, oa31, sw2
				}
			}
		case yaml.DocumentNode, yaml.ScalarNode, yaml.AliasNode:
		}
	}
	return false, false, false
}

func openAPIVersionScalar(node *yaml.Node) (string, bool) {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return "", false
	}
	switch node.Tag {
	case "", "!!str", "!!float":
		v := strings.TrimSpace(node.Value)
		if v != "" {
			return v, true
		}
	}
	return "", false
}

func isYAMLMergeKeyNode(k *yaml.Node) bool {
	if k == nil || k.Kind != yaml.ScalarNode {
		return false
	}
	return k.Tag == "!!merge" || (k.Value == "<<" && k.Style == 0)
}

func yamlMappingValuesExact(mapping *yaml.Node, wantKey string) []*yaml.Node {
	mapping = resolveYAMLAlias(mapping)
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	var vals []*yaml.Node
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		k := resolveYAMLAlias(mapping.Content[i])
		if k != nil && k.Kind == yaml.ScalarNode && !isYAMLMergeKeyNode(k) && k.Value == wantKey {
			vals = append(vals, resolveYAMLAlias(mapping.Content[i+1]))
		}
	}
	return vals
}

func isOpenAPIHTTPMethod(lowerKey string) bool {
	switch lowerKey {
	case "get", "put", "post", "delete", "options", "head", "patch", "trace":
		return true
	default:
		return false
	}
}

func isOpenAPIStateChangingMethod(lowerKey string) bool {
	switch lowerKey {
	case "post", "put", "patch", "delete":
		return true
	default:
		return false
	}
}

func scanOpenAPIStructuralAmbiguities(relPath string, root *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) bool {
	active := make(map[*yaml.Node]bool)
	fullyWalked := make(map[*yaml.Node]bool)
	minTruncDepth := make(map[*yaml.Node]int)
	emitted := make(map[string]bool)
	foundAny := false

	var walk func(node *yaml.Node, scopePath string, depth int) bool
	walk = func(node *yaml.Node, scopePath string, depth int) bool {
		if node == nil {
			return false
		}
		if depth > maxOpenAPIStructWalkDeep {
			foundAny = true
			fp.Hardening.HasWeakAPISchema = true
			const fpKey = "openapi-max-depth"
			if !emitted[fpKey] {
				emitted[fpKey] = true
				lineNo := maxLine(node.Line, 1)
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, root.Line)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningAPISchema, relPath, fpKey),
					RuleID:      policy.RuleHardeningAPISchema,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("OpenAPI document nesting exceeds maximum static verification depth (%d) at %s", maxOpenAPIStructWalkDeep, scopePath),
					Remediation: "Flatten deeply nested OpenAPI YAML/JSON structures so all keys, merge keys, and schemas can be statically verified.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}
			return true
		}
		if node.Kind == yaml.AliasNode {
			if node.Alias == nil {
				return false
			}
			return walk(node.Alias, scopePath, depth+1)
		}
		if fullyWalked[node] {
			return false
		}
		if prevDepth, seen := minTruncDepth[node]; seen && depth >= prevDepth {
			return true
		}
		if active[node] {
			return false
		}
		active[node] = true
		defer delete(active, node)

		truncated := false
		switch node.Kind {
		case yaml.DocumentNode:
			for _, ch := range node.Content {
				if walk(ch, scopePath, depth+1) {
					truncated = true
				}
			}
		case yaml.SequenceNode:
			for idx, ch := range node.Content {
				if walk(ch, fmt.Sprintf("%s[%d]", scopePath, idx), depth+1) {
					truncated = true
				}
			}
		case yaml.MappingNode:
			seenKeys := make(map[string]bool, len(node.Content)/2)
			for i := 0; i+1 < len(node.Content); i += 2 {
				k := resolveYAMLAlias(node.Content[i])
				v := node.Content[i+1]
				childScope := scopePath
				if k != nil && k.Kind == yaml.ScalarNode {
					if isYAMLMergeKeyNode(k) {
						foundAny = true
						fp.Hardening.HasWeakAPISchema = true
						fpKey := "openapi-merge-key:" + scopePath
						if !emitted[fpKey] {
							emitted[fpKey] = true
							lineNo := maxLine(k.Line, maxLine(node.Line, 1))
							exempt, exemptNote := lookupExemptionLines(exempts, lineNo, node.Line)
							fp.Findings = append(fp.Findings, model.Finding{
								Fingerprint: policy.Fingerprint(policy.RuleHardeningAPISchema, relPath, fpKey),
								RuleID:      policy.RuleHardeningAPISchema,
								File:        relPath,
								Line:        lineNo,
								Message:     fmt.Sprintf("YAML merge key '<<' in OpenAPI specification cannot be statically verified for strict auth/schema enforcement (%s)", scopePath),
								Remediation: "Expand YAML merge keys ('<<') into explicit OpenAPI fields so authentication and schema constraints can be statically verified.",
								Severity:    model.SeverityError,
								Posture:     model.PostureQuantumVulnerable,
								Exempted:    exempt,
								ExemptNote:  exemptNote,
								IsTest:      isTest,
							})
						}
					} else {
						keyName := k.Value
						if seenKeys[keyName] {
							foundAny = true
							fp.Hardening.HasWeakAPISchema = true
							fpKey := fmt.Sprintf("openapi-dup-key:%s:%s", scopePath, keyName)
							if !emitted[fpKey] {
								emitted[fpKey] = true
								lineNo := maxLine(k.Line, maxLine(node.Line, 1))
								exempt, exemptNote := lookupExemptionLines(exempts, lineNo, node.Line)
								fp.Findings = append(fp.Findings, model.Finding{
									Fingerprint: policy.Fingerprint(policy.RuleHardeningAPISchema, relPath, fpKey),
									RuleID:      policy.RuleHardeningAPISchema,
									File:        relPath,
									Line:        lineNo,
									Message:     fmt.Sprintf("duplicate key %q in OpenAPI specification creates parser ambiguity (%s)", keyName, scopePath),
									Remediation: "Remove duplicate keys from the OpenAPI specification so all JSON and YAML parsers interpret security, servers, and schemas identically.",
									Severity:    model.SeverityError,
									Posture:     model.PostureQuantumVulnerable,
									Exempted:    exempt,
									ExemptNote:  exemptNote,
									IsTest:      isTest,
								})
							}
						} else {
							seenKeys[keyName] = true
						}
						if scopePath == "root" {
							childScope = keyName
						} else {
							childScope = scopePath + "." + keyName
						}
					}
				} else if k != nil {
					if walk(node.Content[i], scopePath, depth+1) {
						truncated = true
					}
				}
				if walk(v, childScope, depth+1) {
					truncated = true
				}
			}
		case yaml.ScalarNode, yaml.AliasNode:
		}

		if !truncated {
			fullyWalked[node] = true
			delete(minTruncDepth, node)
		} else if prevDepth, seen := minTruncDepth[node]; !seen || depth < prevDepth {
			minTruncDepth[node] = depth
		}
		return truncated
	}

	walk(root, "root", 0)
	return foundAny
}

func openAPIDocHasStructuralAmbiguity(root *yaml.Node) bool {
	active := make(map[*yaml.Node]bool)
	verifiedClean := make(map[*yaml.Node]bool)
	var walk func(node *yaml.Node, depth int) bool
	walk = func(node *yaml.Node, depth int) bool {
		if node == nil {
			return false
		}
		if depth > maxOpenAPIStructWalkDeep {
			return true
		}
		if node.Kind == yaml.AliasNode {
			if node.Alias == nil {
				return false
			}
			return walk(node.Alias, depth+1)
		}
		if verifiedClean[node] || active[node] {
			return false
		}
		active[node] = true
		defer delete(active, node)

		switch node.Kind {
		case yaml.DocumentNode, yaml.SequenceNode:
			for _, ch := range node.Content {
				if walk(ch, depth+1) {
					return true
				}
			}
		case yaml.MappingNode:
			seenKeys := make(map[string]bool, len(node.Content)/2)
			for i := 0; i+1 < len(node.Content); i += 2 {
				k := resolveYAMLAlias(node.Content[i])
				if k != nil && k.Kind == yaml.ScalarNode {
					if isYAMLMergeKeyNode(k) {
						return true
					}
					if seenKeys[k.Value] {
						return true
					}
					seenKeys[k.Value] = true
				} else if k != nil {
					if walk(node.Content[i], depth+1) {
						return true
					}
				}
				if walk(node.Content[i+1], depth+1) {
					return true
				}
			}
		case yaml.ScalarNode, yaml.AliasNode:
		}
		verifiedClean[node] = true
		return false
	}
	return walk(root, 0)
}

type openAPIStrictOpState struct {
	allHaveAuth   bool
	hasStrictBody bool
	anyWeakBody   bool
}

func evalOpenAPIOpSecurity(opNode *yaml.Node, opLine int, topHasSecurity bool) (hasAuth, explicitEmpty bool, secLine int) {
	opSecNodes := yamlMappingValuesExact(opNode, "security")
	if len(opSecNodes) == 0 {
		return topHasSecurity, false, opLine
	}
	for _, opSecNode := range opSecNodes {
		if !hasStrictOpenAPISecurity(opSecNode) {
			return false, true, maxLine(opSecNode.Line, opLine)
		}
	}
	return true, false, opLine
}

func scanSingleOpenAPIDoc(relPath string, root *yaml.Node, isOpenAPI3, isOpenAPI31 bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	allowPositive := true
	hasHTTPSServer := false
	hasWeakFinding := false
	var hostVal string
	var hostIsLocal bool

	// 0. Fail closed on exact-case duplicate keys and YAML merge keys (`<<`) across the OpenAPI document.
	if scanOpenAPIStructuralAmbiguities(relPath, root, exempts, fp, isTest) {
		hasWeakFinding = true
		allowPositive = false
	}

	// 1. Root transport HTTPS check (inspect all duplicate occurrences).
	if isOpenAPI3 {
		for _, servers := range yamlMappingValuesExact(root, "servers") {
			if servers == nil || servers.Kind != yaml.SequenceNode {
				continue
			}
			foundHTTPS, foundHTTP := checkOpenAPI3Servers(relPath, "", servers, servers.Line, exempts, fp, isTest)
			if foundHTTPS {
				hasHTTPSServer = true
			}
			if foundHTTP {
				hasWeakFinding = true
			}
		}
	} else {
		hostNodes := yamlMappingValuesExact(root, "host")
		if len(hostNodes) > 0 {
			allLocal := true
			anyHost := false
			for _, hn := range hostNodes {
				if hv, ok := yamlPlainStringScalar(hn); ok && hv != "" {
					anyHost = true
					if hostVal == "" {
						hostVal = hv
					}
					if !isLocalhostHost(hv) {
						allLocal = false
						hostVal = hv
					}
				}
			}
			hostIsLocal = anyHost && allLocal
		}
		for _, schemes := range yamlMappingValuesExact(root, "schemes") {
			if schemes == nil || schemes.Kind != yaml.SequenceNode {
				continue
			}
			foundHTTPS, foundHTTP := checkSwagger2Schemes(relPath, "", hostVal, hostIsLocal, schemes, schemes.Line, exempts, fp, isTest)
			if foundHTTPS {
				hasHTTPSServer = true
			}
			if foundHTTP {
				hasWeakFinding = true
			}
		}
	}

	// 2. Auth, path/operation transport overrides, and request body schema checks across paths.
	topSecNodes := yamlMappingValuesExact(root, "security")
	topHasSecurity := len(topSecNodes) > 0
	for _, topSecNode := range topSecNodes {
		if !hasStrictOpenAPISecurity(topSecNode) {
			topHasSecurity = false
			break
		}
	}

	totalOps := 0
	allOpsHaveAuth := true
	allSchemasStrict := true
	opStates := make(map[openAPIOpKey]*openAPIStrictOpState)
	ensureOpState := func(k openAPIOpKey) *openAPIStrictOpState {
		if st, ok := opStates[k]; ok {
			return st
		}
		st := &openAPIStrictOpState{allHaveAuth: true}
		opStates[k] = st
		return st
	}

	budget := newOpenAPISchemaWalkBudget()
	for _, pathsNode := range yamlMappingValuesExact(root, "paths") {
		if pathsNode == nil || pathsNode.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(pathsNode.Content); i += 2 {
			pathKeyNode := resolveYAMLAlias(pathsNode.Content[i])
			rawPathItem := resolveYAMLAlias(pathsNode.Content[i+1])
			if pathKeyNode == nil || pathKeyNode.Kind != yaml.ScalarNode || isYAMLMergeKeyNode(pathKeyNode) || rawPathItem == nil || rawPathItem.Kind != yaml.MappingNode {
				continue
			}
			pathName := strings.TrimSpace(pathKeyNode.Value)
			if pathName == "" || strings.HasPrefix(pathName, "x-") {
				continue
			}

			pathItems, unresolvedRef, isUnresolved := collectOpenAPIPathItemNodes(root, rawPathItem, budget)
			if isUnresolved || len(pathItems) == 0 {
				allSchemasStrict = false
				hasWeakFinding = true
				lineNo := maxLine(rawPathItem.Line, pathKeyNode.Line)
				emitWeakAPISchemaFinding(relPath, pathName, "pathitem-ref", lineNo, pathKeyNode.Line,
					fmt.Sprintf("OpenAPI path item %q uses unresolved or external `$ref` %q and cannot be statically verified", pathName, unresolvedRef),
					exempts, fp, isTest)
				if len(pathItems) == 0 {
					continue
				}
			}

			// Fail closed on non-canonical (non-lowercase) HTTP method keys (e.g., POST, Get, DELETE)
			// across both the resolved `$ref` target and any sibling PathItem mappings.
			for _, pathItem := range pathItems {
				for j := 0; j+1 < len(pathItem.Content); j += 2 {
					mk := resolveYAMLAlias(pathItem.Content[j])
					if mk == nil || mk.Kind != yaml.ScalarNode || isYAMLMergeKeyNode(mk) {
						continue
					}
					rawMethod := mk.Value
					lowerMethod := strings.ToLower(strings.TrimSpace(rawMethod))
					if isOpenAPIHTTPMethod(lowerMethod) && rawMethod != lowerMethod {
						hasWeakFinding = true
						allSchemasStrict = false
						allowPositive = false
						fp.Hardening.HasWeakAPISchema = true
						lineNo := maxLine(mk.Line, pathKeyNode.Line)
						exempt, exemptNote := lookupExemptionLines(exempts, lineNo, pathKeyNode.Line)
						fp.Findings = append(fp.Findings, model.Finding{
							Fingerprint: policy.Fingerprint(policy.RuleHardeningAPISchema, relPath, fmt.Sprintf("openapi-noncanonical-method:%s:%s", pathName, rawMethod)),
							RuleID:      policy.RuleHardeningAPISchema,
							File:        relPath,
							Line:        maxLine(lineNo, 1),
							Message:     fmt.Sprintf("non-canonical HTTP method key %q in OpenAPI path %s", rawMethod, pathName),
							Remediation: fmt.Sprintf("Use canonical lowercase OpenAPI HTTP method key %q instead of %q.", lowerMethod, rawMethod),
							Severity:    model.SeverityError,
							Posture:     model.PostureQuantumVulnerable,
							Exempted:    exempt,
							ExemptNote:  exemptNote,
							IsTest:      isTest,
						})
					}
				}
			}

			// Path-level servers & parameters check (OpenAPI 3.x) across all PathItem mappings.
			if isOpenAPI3 {
				for _, pathItem := range pathItems {
					for _, pServers := range yamlMappingValuesExact(pathItem, "servers") {
						if pServers == nil || pServers.Kind != yaml.SequenceNode {
							continue
						}
						foundHTTPS, foundHTTP := checkOpenAPI3Servers(relPath, pathName, pServers, maxLine(pServers.Line, pathKeyNode.Line), exempts, fp, isTest)
						if foundHTTPS {
							hasHTTPSServer = true
						}
						if foundHTTP {
							hasWeakFinding = true
						}
					}
					for _, pParams := range yamlMappingValuesExact(pathItem, "parameters") {
						if !inspectOpenAPI3ParamList(relPath, root, isOpenAPI31, pathName, pathKeyNode.Line, pParams, exempts, fp, isTest, budget) {
							allSchemasStrict = false
							hasWeakFinding = true
						}
					}
				}
			}

			for _, pathItem := range pathItems {
				for _, method := range openAPIAllMethods {
					for _, opNode := range yamlMappingValuesExact(pathItem, method) {
						if opNode == nil || opNode.Kind != yaml.MappingNode {
							continue
						}
						totalOps++
						st := ensureOpState(openAPIOpKey{isOpenAPI3: isOpenAPI3, path: pathName, method: method})
						opLabel := fmt.Sprintf("%s %s", strings.ToUpper(method), pathName)
						opLine := maxLine(opNode.Line, pathKeyNode.Line)

						// 2a. Security check (tracks effective auth for all ops; emits findings on state-changing ops).
						hasAuth, explicitEmpty, secLine := evalOpenAPIOpSecurity(opNode, opLine, topHasSecurity)
						if !hasAuth {
							st.allHaveAuth = false
							if isOpenAPIStateChangingMethod(method) {
								allOpsHaveAuth = false
								hasWeakFinding = true
								fp.Hardening.HasWeakAPISchema = true
								exempt, exemptNote := lookupExemptionLines(exempts, secLine, opLine)
								msg := fmt.Sprintf("OpenAPI operation %s lacks authentication (`security` requirement)", opLabel)
								if explicitEmpty {
									msg = fmt.Sprintf("OpenAPI operation %s explicitly disables authentication (`security: []` or empty requirement)", opLabel)
								}
								fp.Findings = append(fp.Findings, model.Finding{
									Fingerprint: policy.Fingerprint(policy.RuleHardeningAPISchema, relPath, "openapi-auth:"+opLabel),
									RuleID:      policy.RuleHardeningAPISchema,
									File:        relPath,
									Line:        secLine,
									Message:     msg,
									Remediation: "Require a non-empty `security` scheme (e.g. OAuth2/JWT or mTLS) globally or on every state-changing operation.",
									Severity:    model.SeverityError,
									Posture:     model.PostureQuantumVulnerable,
									Exempted:    exempt,
									ExemptNote:  exemptNote,
									IsTest:      isTest,
								})
							}
						}

						// 2b. Operation-level transport override, OpenAPI 3 parameters, and request body schema check.
						if isOpenAPI3 {
							for _, opServers := range yamlMappingValuesExact(opNode, "servers") {
								if opServers == nil || opServers.Kind != yaml.SequenceNode {
									continue
								}
								foundHTTPS, foundHTTP := checkOpenAPI3Servers(relPath, opLabel, opServers, maxLine(opServers.Line, opLine), exempts, fp, isTest)
								if foundHTTPS {
									hasHTTPSServer = true
								}
								if foundHTTP {
									hasWeakFinding = true
								}
							}
							for _, opParams := range yamlMappingValuesExact(opNode, "parameters") {
								if !inspectOpenAPI3ParamList(relPath, root, isOpenAPI31, opLabel, opLine, opParams, exempts, fp, isTest, budget) {
									allSchemasStrict = false
									hasWeakFinding = true
								}
							}
							reqBodies := yamlMappingValuesExact(opNode, "requestBody")
							if len(reqBodies) > 0 {
								allBodiesStrict := true
								for _, reqBody := range reqBodies {
									if !inspectOpenAPI3RequestBody(relPath, root, isOpenAPI31, opLabel, opLine, reqBody, exempts, fp, isTest, budget) {
										allBodiesStrict = false
										allSchemasStrict = false
										hasWeakFinding = true
									}
								}
								if allBodiesStrict {
									st.hasStrictBody = true
								} else {
									st.anyWeakBody = true
								}
							}
						} else {
							for _, opSchemes := range yamlMappingValuesExact(opNode, "schemes") {
								if opSchemes == nil || opSchemes.Kind != yaml.SequenceNode {
									continue
								}
								foundHTTPS, foundHTTP := checkSwagger2Schemes(relPath, opLabel, hostVal, hostIsLocal, opSchemes, maxLine(opSchemes.Line, opLine), exempts, fp, isTest)
								if foundHTTPS {
									hasHTTPSServer = true
								}
								if foundHTTP {
									hasWeakFinding = true
								}
							}
							bodyStrict, hasBodyParam := inspectSwagger2BodyParams(relPath, root, opLabel, opLine, opNode, pathItems, exempts, fp, isTest, budget)
							if !bodyStrict {
								allSchemasStrict = false
								hasWeakFinding = true
								st.anyWeakBody = true
							} else if hasBodyParam {
								st.hasStrictBody = true
							}
						}
					}
				}
			}
		}
	}

	if allowPositive && !budget.budgetExceeded && hasHTTPSServer && !hasWeakFinding && totalOps > 0 && allOpsHaveAuth && allSchemasStrict {
		controlKeys := make([]string, 0, len(opStates)*3)
		for k, st := range opStates {
			controlKeys = append(controlKeys, fmt.Sprintf("openapi-strict:%s:%s", k.method, k.path))
			if st.allHaveAuth {
				controlKeys = append(controlKeys, fmt.Sprintf("openapi-auth:%s:%s", k.method, k.path))
			}
			if st.hasStrictBody && !st.anyWeakBody {
				controlKeys = append(controlKeys, fmt.Sprintf("openapi-body:%s:%s", k.method, k.path))
			}
		}
		sort.Strings(controlKeys)
		for _, k := range controlKeys {
			fp.Hardening.AddAPISchemaControl(k)
		}
	}
}

func openAPIServerVarScalar(node *yaml.Node) (string, bool) {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return "", false
	}
	switch node.Tag {
	case "", "!!str", "!!int", "!!float", "!!bool":
		return strings.TrimSpace(node.Value), true
	default:
		return "", false
	}
}

func serverURLTemplateCanProduceHTTP(segs []openAPIServerURLSegment, singleVals map[string]string) bool {
	const httpPrefix = "http://"
	matched := 0
	sawNonSpace := false
	for _, seg := range segs {
		var chunk string
		if seg.isVar {
			v, ok := singleVals[seg.text]
			if !ok {
				// Multi-valued or undefined variable before "http://" prefix is decided.
				return true
			}
			chunk = v
		} else {
			chunk = seg.text
		}
		if !sawNonSpace {
			chunk = strings.TrimLeftFunc(chunk, unicode.IsSpace)
			if chunk == "" {
				continue
			}
			sawNonSpace = true
		}
		for i := 0; i < len(chunk); i++ {
			c := chunk[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != httpPrefix[matched] {
				return false
			}
			matched++
			if matched == len(httpPrefix) {
				return true
			}
		}
	}
	return false
}

func serverURLTransportPrefix(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if sep := strings.Index(trimmed, "://"); sep >= 0 {
		rest := trimmed[sep+3:]
		if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
			return trimmed[:sep+3+idx]
		}
	}
	return trimmed
}

func prioritizeServerVarValues(vals []string, defVal string, isSchemeVar, includeHostRisk bool) []string {
	var picked []string
	seen := make(map[string]bool, 4)
	add := func(v string) {
		if !seen[v] && len(picked) < 4 {
			seen[v] = true
			picked = append(picked, v)
		}
	}
	if isSchemeVar {
		for _, v := range vals {
			if strings.EqualFold(strings.TrimSpace(v), "http") {
				add(v)
				break
			}
		}
		for _, v := range vals {
			lv := strings.ToLower(strings.TrimSpace(v))
			if lv != "https" && lv != "s" {
				add(v)
				if len(picked) >= 2 {
					break
				}
			}
		}
	}
	if includeHostRisk {
		hostPicked := 0
		for _, v := range vals {
			tv := strings.TrimSpace(v)
			if tv != "" && !isLocalhostHost(tv) {
				add(v)
				hostPicked++
				if hostPicked >= 2 {
					break
				}
			}
		}
	}
	add(defVal)
	if len(vals) > 0 {
		add(vals[len(vals)-1])
	}
	return picked
}

func expandOpenAPI3ServerURLs(srv *yaml.Node, rawURL string) (urls []string, truncatedUnverified bool) {
	// Only variables in the scheme/authority prefix can affect cleartext HTTP or localhost
	// classification; restricting transport expansion to transportPrefix prevents path-only
	// variables (including repeated path substitutions) from inflating transport checks.
	transportPrefix := serverURLTransportPrefix(rawURL)
	segs, varNames := parseServerURLTemplateSegments(transportPrefix)
	if len(varNames) == 0 {
		return []string{rawURL}, false
	}

	varsNodes := yamlMappingValuesExact(srv, "variables")
	defaults := make(map[string]string, len(varNames))
	valLists := make(map[string][]string, len(varNames))

	for _, vName := range varNames {
		seenVal := map[string]bool{}
		var vals []string
		addVal := func(v string) {
			if !seenVal[v] {
				seenVal[v] = true
				vals = append(vals, v)
			}
		}
		for _, varsMap := range varsNodes {
			if varsMap == nil || varsMap.Kind != yaml.MappingNode {
				continue
			}
			for _, varDef := range yamlMappingValuesExact(varsMap, vName) {
				if varDef == nil || varDef.Kind != yaml.MappingNode {
					continue
				}
				for _, defNode := range yamlMappingValuesExact(varDef, "default") {
					if v, ok := openAPIServerVarScalar(defNode); ok {
						if _, hasDef := defaults[vName]; !hasDef {
							defaults[vName] = v
						}
						addVal(v)
					}
				}
				for _, enumNode := range yamlMappingValuesExact(varDef, "enum") {
					if enumNode == nil || enumNode.Kind != yaml.SequenceNode {
						continue
					}
					for _, elem := range enumNode.Content {
						if v, ok := openAPIServerVarScalar(elem); ok {
							addVal(v)
						}
					}
				}
			}
		}
		if len(vals) == 0 {
			placeholder := "{" + vName + "}"
			defaults[vName] = placeholder
			vals = []string{placeholder}
		} else if _, hasDef := defaults[vName]; !hasDef {
			defaults[vName] = vals[0]
		}
		valLists[vName] = vals
	}

	singleVals := make(map[string]string, len(varNames))
	var multiTransportVars []string
	for _, vName := range varNames {
		if len(valLists[vName]) == 1 {
			singleVals[vName] = valLists[vName][0]
		} else {
			multiTransportVars = append(multiTransportVars, vName)
		}
	}
	canProduceHTTP := serverURLTemplateCanProduceHTTP(segs, singleVals)
	litBytes, varOccur := serverURLTemplateStats(segs)
	remainingBudget := int64(maxServerIdentityTotalBytes)
	truncated := false

	seenOut := map[string]bool{}
	var out []string
	addBinding := func(binding map[string]string) bool {
		cand, ok := renderServerURLTemplateBounded(segs, litBytes, varOccur, binding, &remainingBudget)
		if !ok {
			truncated = true
			return false
		}
		if !seenOut[cand] {
			seenOut[cand] = true
			out = append(out, cand)
		}
		return true
	}

	binding := make(map[string]string, len(varNames))
	for k, d := range defaults {
		binding[k] = d
	}

	// Single-valued or single-variable transport templates have no Cartesian product;
	// enumerate each distinct value once without duplicate renders or duplicate budget debits.
	if len(multiTransportVars) == 0 {
		addBinding(binding)
		return out, truncated && canProduceHTTP
	}
	if len(multiTransportVars) == 1 {
		vName := multiTransportVars[0]
		for _, v := range valLists[vName] {
			binding[vName] = v
			if !addBinding(binding) {
				break
			}
		}
		return out, truncated && canProduceHTTP
	}

	// Multi-variable transport template: check whether the complete Cartesian product fits
	// within maxServerURLExpansions. When it fits, enumerate every combination exactly once
	// so valid within-budget expansions never double-debit the rendered-byte budget.
	prod := 1
	exceedsComboCap := false
	for _, vName := range multiTransportVars {
		n := len(valLists[vName])
		if n > maxServerURLExpansions || prod > maxServerURLExpansions/n {
			exceedsComboCap = true
			break
		}
		prod *= n
	}

	if !exceedsComboCap {
		stopped := false
		var enumerateAll func(idx int)
		enumerateAll = func(idx int) {
			if stopped {
				return
			}
			if idx == len(multiTransportVars) {
				if !addBinding(binding) {
					stopped = true
				}
				return
			}
			vName := multiTransportVars[idx]
			for _, v := range valLists[vName] {
				binding[vName] = v
				enumerateAll(idx + 1)
				if stopped {
					return
				}
			}
		}
		enumerateAll(0)
		return out, truncated && canProduceHTTP
	}

	// Product exceeds maxServerURLExpansions: mark truncated and run deduplicated fallback
	// probes (defaults, prioritized worst-case combinations, single-variable overrides, and
	// a bounded prefix of the Cartesian product) without charging duplicate tuples twice.
	truncated = true
	valIdx := make([]map[string]int, len(multiTransportVars))
	defIdx := make([]int, len(multiTransportVars))
	for i, vName := range multiTransportVars {
		vals := valLists[vName]
		idxMap := make(map[string]int, len(vals))
		for j, v := range vals {
			idxMap[v] = j
		}
		valIdx[i] = idxMap
		defIdx[i] = idxMap[defaults[vName]]
	}
	curIdx := append([]int(nil), defIdx...)
	seenBindings := make(map[string]bool)
	var keyBuf []byte
	addIndexedBinding := func() bool {
		keyBuf = keyBuf[:0]
		for i, idx := range curIdx {
			if i > 0 {
				keyBuf = append(keyBuf, ',')
			}
			keyBuf = strconv.AppendInt(keyBuf, int64(idx), 10)
		}
		if seenBindings[string(keyBuf)] {
			return true
		}
		seenBindings[string(keyBuf)] = true
		return addBinding(binding)
	}

	// 1. Always probe the all-defaults URL.
	addIndexedBinding()

	expandIndexedLists := func(lists [][]int) {
		for i, vName := range multiTransportVars {
			curIdx[i] = defIdx[i]
			binding[vName] = defaults[vName]
		}
		visits := 0
		stopped := false
		var rec func(idx int)
		rec = func(idx int) {
			if stopped {
				return
			}
			if idx == len(multiTransportVars) {
				if visits >= maxServerURLExpansions {
					stopped = true
					return
				}
				visits++
				if !addIndexedBinding() {
					stopped = true
				}
				return
			}
			vName := multiTransportVars[idx]
			vals := valLists[vName]
			for _, vi := range lists[idx] {
				curIdx[idx] = vi
				binding[vName] = vals[vi]
				rec(idx + 1)
				if stopped {
					return
				}
			}
		}
		rec(0)
	}

	// 2. Probe worst-case combinations prioritizing non-`https` scheme candidates and
	// non-localhost host candidates before large loopback/safe enum lists can burn budget.
	if remainingBudget > 0 {
		trimmed := strings.TrimSpace(transportPrefix)
		sepIdx := strings.Index(trimmed, "://")
		schemeVarSet := make(map[string]bool)
		if sepIdx >= 0 {
			_, schemeVars := parseServerURLTemplateSegments(trimmed[:sepIdx])
			for _, sv := range schemeVars {
				schemeVarSet[sv] = true
			}
		}
		prioIdxLists := make([][]int, len(multiTransportVars))
		for i, vName := range multiTransportVars {
			isScheme := sepIdx < 0 || schemeVarSet[vName]
			includeHost := sepIdx < 0 || !schemeVarSet[vName]
			prioVals := prioritizeServerVarValues(valLists[vName], defaults[vName], isScheme, includeHost)
			idxs := make([]int, 0, len(prioVals))
			for _, pv := range prioVals {
				if j, ok := valIdx[i][pv]; ok {
					idxs = append(idxs, j)
				}
			}
			prioIdxLists[i] = idxs
		}
		expandIndexedLists(prioIdxLists)
	}

	// 3. Probe single-variable overrides against defaults.
	if remainingBudget > 0 {
		for i, vName := range multiTransportVars {
			curIdx[i] = defIdx[i]
			binding[vName] = defaults[vName]
		}
		singleOverrideStopped := false
		for i, vName := range multiTransportVars {
			for j, v := range valLists[vName] {
				curIdx[i] = j
				binding[vName] = v
				if !addIndexedBinding() {
					singleOverrideStopped = true
					break
				}
			}
			curIdx[i] = defIdx[i]
			binding[vName] = defaults[vName]
			if singleOverrideStopped {
				break
			}
		}
	}

	// 4. Probe a bounded prefix of the raw Cartesian product.
	if remainingBudget > 0 {
		rawIdxLists := make([][]int, len(multiTransportVars))
		for i, vName := range multiTransportVars {
			n := len(valLists[vName])
			idxs := make([]int, n)
			for j := 0; j < n; j++ {
				idxs[j] = j
			}
			rawIdxLists[i] = idxs
		}
		expandIndexedLists(rawIdxLists)
	}

	return out, truncated && canProduceHTTP
}

func checkOpenAPI3Servers(relPath, scopeLabel string, servers *yaml.Node, fallbackLine int, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) (foundHTTPS, foundHTTP bool) {
	if servers == nil || servers.Kind != yaml.SequenceNode {
		return false, false
	}
	for idx, elem := range servers.Content {
		srv := resolveYAMLAlias(elem)
		if srv == nil || srv.Kind != yaml.MappingNode {
			continue
		}
		for _, urlNode := range yamlMappingValuesExact(srv, "url") {
			rawURL, ok := yamlPlainStringScalar(urlNode)
			if !ok || rawURL == "" {
				continue
			}
			expanded, truncatedUnverified := expandOpenAPI3ServerURLs(srv, rawURL)
			urlHasHTTPS := false
			badCand := ""
			for _, cand := range expanded {
				lower := strings.ToLower(strings.TrimSpace(cand))
				switch {
				case strings.HasPrefix(lower, "https://"):
					urlHasHTTPS = true
				case strings.HasPrefix(lower, "http://"):
					if !isLocalhostURL(cand) && badCand == "" {
						badCand = cand
					}
				}
			}
			if badCand != "" || truncatedUnverified {
				foundHTTP = true
				fp.Hardening.HasWeakAPISchema = true
				lineNo := maxLine(urlNode.Line, maxLine(srv.Line, fallbackLine))
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, srv.Line)
				fpKey := fmt.Sprintf("openapi-http-server:%d:%s", idx, rawURL)
				var msg string
				switch {
				case badCand != "" && scopeLabel != "":
					fpKey = fmt.Sprintf("openapi-http-server:%s:%d:%s", scopeLabel, idx, rawURL)
					if badCand != rawURL {
						msg = fmt.Sprintf("OpenAPI server URL %q (resolves to %q) on %s uses cleartext HTTP on a non-localhost endpoint", rawURL, badCand, scopeLabel)
					} else {
						msg = fmt.Sprintf("OpenAPI server URL %q on %s uses cleartext HTTP on a non-localhost endpoint", rawURL, scopeLabel)
					}
				case badCand != "":
					if badCand != rawURL {
						msg = fmt.Sprintf("OpenAPI server URL %q (resolves to %q) uses cleartext HTTP on a non-localhost endpoint", rawURL, badCand)
					} else {
						msg = fmt.Sprintf("OpenAPI server URL %q uses cleartext HTTP on a non-localhost endpoint", rawURL)
					}
				case scopeLabel != "":
					fpKey = fmt.Sprintf("openapi-http-server:%s:%d:%s", scopeLabel, idx, rawURL)
					msg = fmt.Sprintf("OpenAPI server URL %q on %s exceeds %d variable combinations and cannot be statically verified as HTTPS-only", rawURL, scopeLabel, maxServerURLExpansions)
				default:
					msg = fmt.Sprintf("OpenAPI server URL %q exceeds %d variable combinations and cannot be statically verified as HTTPS-only", rawURL, maxServerURLExpansions)
				}
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningAPISchema, relPath, fpKey),
					RuleID:      policy.RuleHardeningAPISchema,
					File:        relPath,
					Line:        lineNo,
					Message:     msg,
					Remediation: "Use `https://` for all non-localhost OpenAPI `servers[].url` entries (root, path, and operation levels).",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			} else if urlHasHTTPS {
				foundHTTPS = true
			}
		}
	}
	return foundHTTPS, foundHTTP
}

func checkSwagger2Schemes(relPath, scopeLabel, hostVal string, hostIsLocal bool, schemes *yaml.Node, fallbackLine int, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) (foundHTTPS, foundHTTP bool) {
	if schemes == nil || schemes.Kind != yaml.SequenceNode {
		return false, false
	}
	for _, elem := range schemes.Content {
		scNode := resolveYAMLAlias(elem)
		sc, ok := yamlPlainStringScalar(scNode)
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(sc)) {
		case "https":
			foundHTTPS = true
		case "http":
			if !hostIsLocal {
				foundHTTP = true
				fp.Hardening.HasWeakAPISchema = true
				lineNo := maxLine(scNode.Line, maxLine(schemes.Line, fallbackLine))
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, schemes.Line)
				fpKey := "swagger-http-scheme:" + hostVal
				msg := "Swagger 2.0 specification permits cleartext `http` scheme on a non-localhost endpoint"
				if scopeLabel != "" {
					fpKey = fmt.Sprintf("swagger-http-scheme:%s:%s", scopeLabel, hostVal)
					msg = fmt.Sprintf("Swagger 2.0 operation %s permits cleartext `http` scheme on a non-localhost endpoint", scopeLabel)
				}
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningAPISchema, relPath, fpKey),
					RuleID:      policy.RuleHardeningAPISchema,
					File:        relPath,
					Line:        lineNo,
					Message:     msg,
					Remediation: "Restrict `schemes` to `[\"https\"]` at root and operation levels for all non-localhost APIs.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}
		}
	}
	return foundHTTPS, foundHTTP
}

func hasStrictOpenAPISecurity(secNode *yaml.Node) bool {
	secNode = resolveYAMLAlias(secNode)
	if secNode == nil || secNode.Kind != yaml.SequenceNode || len(secNode.Content) == 0 {
		return false
	}
	for _, elem := range secNode.Content {
		m := resolveYAMLAlias(elem)
		// An empty `{}` object in OpenAPI `security` makes authentication optional/anonymous.
		if m == nil || m.Kind != yaml.MappingNode || len(m.Content) == 0 {
			return false
		}
	}
	return true
}

func yamlNodeLine(n *yaml.Node, fallback int) int {
	if n != nil && n.Line > fallback {
		return n.Line
	}
	return fallback
}

func inspectOpenAPI3ParamList(relPath string, root *yaml.Node, isOpenAPI31 bool, scopeLabel string, parentLine int, params *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool, budget *openAPISchemaWalkBudget) bool {
	if params == nil || params.Kind != yaml.SequenceNode {
		emitWeakAPISchemaFinding(relPath, scopeLabel, "params-invalid", yamlNodeLine(params, parentLine), parentLine,
			fmt.Sprintf("OpenAPI %s `parameters` must be a list of parameter objects", scopeLabel),
			exempts, fp, isTest)
		return false
	}
	allStrict := true
	for idx, elem := range params.Content {
		param, unresolvedRef, isUnresolved := resolveOpenAPINodeRefStrict(root, elem, make(map[string]bool), 0, budget)
		if isUnresolved {
			allStrict = false
			emitWeakAPISchemaFinding(relPath, scopeLabel, fmt.Sprintf("param-ref[%d]", idx), yamlNodeLine(elem, parentLine), parentLine,
				fmt.Sprintf("OpenAPI %s parameter uses unresolved or external `$ref` %q and cannot be proven strict", scopeLabel, unresolvedRef),
				exempts, fp, isTest)
			continue
		}
		if param == nil || param.Kind != yaml.MappingNode {
			allStrict = false
			emitWeakAPISchemaFinding(relPath, scopeLabel, fmt.Sprintf("param-invalid[%d]", idx), yamlNodeLine(elem, parentLine), parentLine,
				fmt.Sprintf("OpenAPI %s parameter is malformed and cannot be proven strict", scopeLabel),
				exempts, fp, isTest)
			continue
		}
		if _, hasKey := openAPI3ParamIdentityKey(param); !hasKey {
			allStrict = false
			emitWeakAPISchemaFinding(relPath, scopeLabel, fmt.Sprintf("param-unnamed[%d]", idx), maxLine(param.Line, parentLine), parentLine,
				fmt.Sprintf("OpenAPI %s parameter omits or uses invalid `name` or `in` and cannot be proven strict", scopeLabel),
				exempts, fp, isTest)
		}
		schemas := yamlMappingValuesExact(param, "schema")
		contents := yamlMappingValuesExact(param, "content")
		if len(schemas) == 0 && len(contents) == 0 {
			allStrict = false
			emitWeakAPISchemaFinding(relPath, scopeLabel, fmt.Sprintf("param-missing-schema[%d]", idx), maxLine(param.Line, parentLine), parentLine,
				fmt.Sprintf("OpenAPI %s parameter omits both `schema` and `content` and is unconstrained", scopeLabel),
				exempts, fp, isTest)
			continue
		}
		for _, schemaNode := range schemas {
			if reason, weakLine, isWeak := findWeakOpenAPISchemaWithBudget(root, schemaNode, isOpenAPI31, budget); isWeak {
				allStrict = false
				lineNo := maxLine(weakLine, yamlNodeLine(schemaNode, parentLine))
				emitWeakAPISchemaFinding(relPath, scopeLabel, fmt.Sprintf("param-schema[%d]", idx), lineNo, parentLine,
					fmt.Sprintf("OpenAPI %s parameter schema is unconstrained: %s", scopeLabel, reason),
					exempts, fp, isTest)
			}
		}
		for _, content := range contents {
			if content == nil || content.Kind != yaml.MappingNode || len(content.Content) == 0 {
				allStrict = false
				emitWeakAPISchemaFinding(relPath, scopeLabel, fmt.Sprintf("param-content[%d]", idx), yamlNodeLine(content, maxLine(param.Line, parentLine)), parentLine,
					fmt.Sprintf("OpenAPI %s parameter defines empty or invalid `content` without a schema", scopeLabel),
					exempts, fp, isTest)
				continue
			}
			validEntries := 0
			for i := 0; i+1 < len(content.Content); i += 2 {
				mtKey := resolveYAMLAlias(content.Content[i])
				mtVal := resolveYAMLAlias(content.Content[i+1])
				if mtKey == nil || mtKey.Kind != yaml.ScalarNode || isYAMLMergeKeyNode(mtKey) {
					continue
				}
				mediaType := strings.TrimSpace(mtKey.Value)
				validEntries++
				if mtVal == nil || mtVal.Kind != yaml.MappingNode {
					allStrict = false
					emitWeakAPISchemaFinding(relPath, scopeLabel, fmt.Sprintf("param-content[%d]:%s", idx, mediaType), maxLine(mtKey.Line, parentLine), parentLine,
						fmt.Sprintf("OpenAPI %s parameter content (%s) defines no JSON schema", scopeLabel, mediaType),
						exempts, fp, isTest)
					continue
				}
				mtSchemas := yamlMappingValuesExact(mtVal, "schema")
				if len(mtSchemas) == 0 {
					allStrict = false
					emitWeakAPISchemaFinding(relPath, scopeLabel, fmt.Sprintf("param-content[%d]:%s", idx, mediaType), maxLine(mtVal.Line, parentLine), parentLine,
						fmt.Sprintf("OpenAPI %s parameter content (%s) defines no JSON schema", scopeLabel, mediaType),
						exempts, fp, isTest)
					continue
				}
				for _, schemaNode := range mtSchemas {
					if reason, weakLine, isWeak := findWeakOpenAPISchemaWithBudget(root, schemaNode, isOpenAPI31, budget); isWeak {
						allStrict = false
						lineNo := maxLine(weakLine, yamlNodeLine(schemaNode, parentLine))
						emitWeakAPISchemaFinding(relPath, scopeLabel, fmt.Sprintf("param-content[%d]:%s", idx, mediaType), lineNo, parentLine,
							fmt.Sprintf("OpenAPI %s parameter content schema (%s) is unconstrained: %s", scopeLabel, mediaType, reason),
							exempts, fp, isTest)
					}
				}
			}
			if validEntries == 0 {
				allStrict = false
				emitWeakAPISchemaFinding(relPath, scopeLabel, fmt.Sprintf("param-content[%d]", idx), maxLine(content.Line, parentLine), parentLine,
					fmt.Sprintf("OpenAPI %s parameter defines empty or invalid `content` without a schema", scopeLabel),
					exempts, fp, isTest)
			}
		}
	}
	return allStrict
}

func inspectOpenAPI3RequestBody(relPath string, root *yaml.Node, isOpenAPI31 bool, opLabel string, opLine int, rawReqBody *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool, budget *openAPISchemaWalkBudget) bool {
	reqBody, unresolvedRef, isUnresolved := resolveOpenAPINodeRefStrict(root, rawReqBody, make(map[string]bool), 0, budget)
	if isUnresolved {
		emitWeakAPISchemaFinding(relPath, opLabel, "requestBody-ref", maxLine(rawReqBody.Line, opLine), opLine,
			fmt.Sprintf("OpenAPI operation %s requestBody uses unresolved or external `$ref` %q and cannot be proven strict", opLabel, unresolvedRef),
			exempts, fp, isTest)
		return false
	}
	if reqBody == nil || reqBody.Kind != yaml.MappingNode {
		emitWeakAPISchemaFinding(relPath, opLabel, "requestBody-content", maxLine(rawReqBody.Line, opLine), opLine,
			fmt.Sprintf("OpenAPI operation %s requestBody is malformed or omits `content` schema", opLabel),
			exempts, fp, isTest)
		return false
	}
	contents := yamlMappingValuesExact(reqBody, "content")
	if len(contents) == 0 {
		emitWeakAPISchemaFinding(relPath, opLabel, "requestBody-content", maxLine(reqBody.Line, opLine), opLine,
			fmt.Sprintf("OpenAPI operation %s requestBody omits `content` media types and schema", opLabel),
			exempts, fp, isTest)
		return false
	}
	allStrict := true
	for _, content := range contents {
		if content == nil || content.Kind != yaml.MappingNode || len(content.Content) == 0 {
			allStrict = false
			cLine := reqBody.Line
			if content != nil && content.Line > cLine {
				cLine = content.Line
			}
			emitWeakAPISchemaFinding(relPath, opLabel, "requestBody-content", maxLine(cLine, opLine), opLine,
				fmt.Sprintf("OpenAPI operation %s requestBody defines empty or invalid `content` without a schema", opLabel),
				exempts, fp, isTest)
			continue
		}
		validEntries := 0
		for i := 0; i+1 < len(content.Content); i += 2 {
			mtKey := resolveYAMLAlias(content.Content[i])
			mtVal := resolveYAMLAlias(content.Content[i+1])
			if mtKey == nil || mtKey.Kind != yaml.ScalarNode || isYAMLMergeKeyNode(mtKey) {
				continue
			}
			mediaType := strings.TrimSpace(mtKey.Value)
			validEntries++
			if mtVal == nil || mtVal.Kind != yaml.MappingNode {
				allStrict = false
				emitWeakAPISchemaFinding(relPath, opLabel, mediaType, maxLine(mtKey.Line, opLine), opLine,
					fmt.Sprintf("OpenAPI operation %s request body (%s) defines no JSON schema", opLabel, mediaType),
					exempts, fp, isTest)
				continue
			}
			schemas := yamlMappingValuesExact(mtVal, "schema")
			if len(schemas) == 0 {
				allStrict = false
				emitWeakAPISchemaFinding(relPath, opLabel, mediaType, maxLine(mtVal.Line, opLine), opLine,
					fmt.Sprintf("OpenAPI operation %s request body (%s) defines no JSON schema", opLabel, mediaType),
					exempts, fp, isTest)
				continue
			}
			for _, schemaNode := range schemas {
				if reason, weakLine, isWeak := findWeakOpenAPISchemaWithBudget(root, schemaNode, isOpenAPI31, budget); isWeak {
					allStrict = false
					lineNo := maxLine(weakLine, maxLine(schemaNode.Line, opLine))
					emitWeakAPISchemaFinding(relPath, opLabel, mediaType, lineNo, opLine,
						fmt.Sprintf("OpenAPI operation %s request body schema (%s) is unconstrained: %s", opLabel, mediaType, reason),
						exempts, fp, isTest)
				}
			}
		}
		if validEntries == 0 {
			allStrict = false
			emitWeakAPISchemaFinding(relPath, opLabel, "requestBody-content", maxLine(content.Line, opLine), opLine,
				fmt.Sprintf("OpenAPI operation %s requestBody defines empty or invalid `content` without a schema", opLabel),
				exempts, fp, isTest)
		}
	}
	return allStrict
}

type swagger2EffectiveParam struct {
	isPathLevel       bool
	listIdx           int
	elemIdx           int
	rawElem           *yaml.Node
	param             *yaml.Node
	unresolvedRef     string
	isInvalidList     bool
	isUnresolved      bool
	isMalformed       bool
	isBody            bool
	paramKey          string
	hasKey            bool
	recoverableKey    string
	hasRecoverableKey bool
	recoverableIsBody bool
}

// collectSwagger2EffectiveParams computes the effective Swagger 2.0 parameter list for a
// single operation after applying Swagger 2.0 operation-over-path `(in, name)` overrides.
// Unresolved `$ref`, malformed, non-sequence, and unnamed path-level parameters cannot be
// proven overridden and are always preserved.
func collectSwagger2EffectiveParams(root, opNode *yaml.Node, pathItems []*yaml.Node, budget *openAPISchemaWalkBudget) []swagger2EffectiveParam {
	var out []swagger2EffectiveParam
	opOverriddenKeys := make(map[string]bool)
	listIdx := 0

	collectHolder := func(holder *yaml.Node, isPathLevel bool) {
		if holder == nil || holder.Kind != yaml.MappingNode {
			return
		}
		for _, params := range yamlMappingValuesExact(holder, "parameters") {
			listIdx++
			if params == nil || params.Kind != yaml.SequenceNode {
				out = append(out, swagger2EffectiveParam{
					isPathLevel:   isPathLevel,
					listIdx:       listIdx,
					rawElem:       params,
					isInvalidList: true,
				})
				continue
			}
			for idx, elem := range params.Content {
				param, unresolvedRef, isUnresolved := resolveOpenAPINodeRefStrict(root, elem, make(map[string]bool), 0, budget)
				if isUnresolved {
					out = append(out, swagger2EffectiveParam{
						isPathLevel:   isPathLevel,
						listIdx:       listIdx,
						elemIdx:       idx,
						rawElem:       elem,
						unresolvedRef: unresolvedRef,
						isUnresolved:  true,
					})
					continue
				}
				if param == nil || param.Kind != yaml.MappingNode {
					out = append(out, swagger2EffectiveParam{
						isPathLevel: isPathLevel,
						listIdx:     listIdx,
						elemIdx:     idx,
						rawElem:     elem,
						isMalformed: true,
					})
					continue
				}
				pk, recLoc, hasKey, recoverable := openAPIParamIdentityKeyWithRecovery(param, false)
				if isPathLevel && hasKey && opOverriddenKeys[pk] {
					// Swagger 2.0: operation-level parameter with same (in, name) overrides path-level parameter.
					continue
				}
				if !isPathLevel && hasKey {
					opOverriddenKeys[pk] = true
				}
				isBody := false
				for _, inNode := range yamlMappingValuesExact(param, "in") {
					if inVal, ok := parseValidOpenAPIParamLocation(inNode, false); ok && inVal == "body" {
						isBody = true
						break
					}
				}
				out = append(out, swagger2EffectiveParam{
					isPathLevel:       isPathLevel,
					listIdx:           listIdx,
					elemIdx:           idx,
					rawElem:           elem,
					param:             param,
					isBody:            isBody,
					paramKey:          pk,
					hasKey:            hasKey,
					recoverableKey:    pk,
					hasRecoverableKey: recoverable && pk != "",
					recoverableIsBody: recoverable && recLoc == "body",
				})
			}
		}
	}

	collectHolder(opNode, false)
	for _, pathItem := range pathItems {
		collectHolder(pathItem, true)
	}
	return out
}

func inspectSwagger2BodyParams(relPath string, root *yaml.Node, opLabel string, opLine int, opNode *yaml.Node, pathItems []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool, budget *openAPISchemaWalkBudget) (allStrict, hasBodyParam bool) {
	allStrict = true
	effective := collectSwagger2EffectiveParams(root, opNode, pathItems, budget)
	for _, ep := range effective {
		keyPrefix := ""
		if ep.isPathLevel {
			keyPrefix = "path-"
		}
		if ep.isInvalidList {
			allStrict = false
			emitWeakAPISchemaFinding(relPath, opLabel, keyPrefix+"params-invalid", yamlNodeLine(ep.rawElem, opLine), opLine,
				fmt.Sprintf("Swagger 2.0 operation %s `parameters` must be a list of parameter objects", opLabel),
				exempts, fp, isTest)
			continue
		}
		if ep.isUnresolved {
			allStrict = false
			lineNo := opLine
			if ep.rawElem != nil && ep.rawElem.Line > 0 {
				lineNo = maxLine(ep.rawElem.Line, opLine)
			}
			emitWeakAPISchemaFinding(relPath, opLabel, fmt.Sprintf("%sparam-ref[%d]", keyPrefix, ep.elemIdx), lineNo, opLine,
				fmt.Sprintf("Swagger 2.0 operation %s parameter uses unresolved or external `$ref` %q and cannot be proven strict", opLabel, ep.unresolvedRef),
				exempts, fp, isTest)
			continue
		}
		if ep.isMalformed {
			allStrict = false
			emitWeakAPISchemaFinding(relPath, opLabel, fmt.Sprintf("%sparam-invalid[%d]", keyPrefix, ep.elemIdx), yamlNodeLine(ep.rawElem, opLine), opLine,
				fmt.Sprintf("Swagger 2.0 operation %s parameter is malformed and cannot be proven strict", opLabel),
				exempts, fp, isTest)
			continue
		}
		if !ep.isBody {
			if !ep.hasKey {
				allStrict = false
				emitWeakAPISchemaFinding(relPath, opLabel, fmt.Sprintf("%sparam-unnamed[%d]", keyPrefix, ep.elemIdx), maxLine(ep.param.Line, opLine), opLine,
					fmt.Sprintf("Swagger 2.0 operation %s parameter omits or uses invalid `name` or `in` and cannot be proven strict", opLabel),
					exempts, fp, isTest)
			}
			continue
		}
		hasBodyParam = true
		if !ep.hasKey {
			allStrict = false
			emitWeakAPISchemaFinding(relPath, opLabel, fmt.Sprintf("%sparam-unnamed[%d]", keyPrefix, ep.elemIdx), maxLine(ep.param.Line, opLine), opLine,
				fmt.Sprintf("Swagger 2.0 operation %s body parameter omits `name` and cannot be proven strict", opLabel),
				exempts, fp, isTest)
		}
		schemas := yamlMappingValuesExact(ep.param, "schema")
		if len(schemas) == 0 {
			allStrict = false
			emitWeakAPISchemaFinding(relPath, opLabel, fmt.Sprintf("%sbody[%d]", keyPrefix, ep.elemIdx), maxLine(ep.param.Line, opLine), opLine,
				fmt.Sprintf("Swagger 2.0 operation %s body parameter defines no schema", opLabel),
				exempts, fp, isTest)
			continue
		}
		for _, schemaNode := range schemas {
			if reason, weakLine, isWeak := findWeakOpenAPISchemaWithBudget(root, schemaNode, false, budget); isWeak {
				allStrict = false
				lineNo := maxLine(weakLine, maxLine(schemaNode.Line, opLine))
				emitWeakAPISchemaFinding(relPath, opLabel, fmt.Sprintf("%sbody[%d]", keyPrefix, ep.elemIdx), lineNo, opLine,
					fmt.Sprintf("Swagger 2.0 operation %s request body schema is unconstrained: %s", opLabel, reason),
					exempts, fp, isTest)
			}
		}
	}
	return allStrict, hasBodyParam
}

// --- AWS API Gateway Request Validator (Terraform & CloudFormation) ---

func scanTerraformAPIHardening(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkType != "resource" || len(labels) < 2 || blkBody == nil {
			continue
		}
		if labels[0] != "aws_api_gateway_request_validator" {
			continue
		}
		resName := labels[1]
		startLine := int(blk.StartPoint().Row) + 1
		blockAllowPositive := allowPositive && !hclBodyCountIsZero(blkBody, lang, src)

		valBody, hasBody := hclBodyFirstStaticBool(blkBody, lang, src, "validate_request_body")
		valParams, hasParams := hclBodyFirstStaticBool(blkBody, lang, src, "validate_request_parameters")

		if hasBody && valBody && hasParams && valParams {
			if blockAllowPositive {
				fp.Hardening.AddAPISchemaControl("tf-apigw-validator:" + resName)
			}
			continue
		}

		fp.Hardening.HasWeakAPISchema = true
		var missing []string
		if !hasBody || !valBody {
			missing = append(missing, "validate_request_body = true")
		}
		if !hasParams || !valParams {
			missing = append(missing, "validate_request_parameters = true")
		}
		exempt, exemptNote := exempts.lookup(startLine)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningAPISchema, relPath, "tf-apigw-validator:"+resName),
			RuleID:      policy.RuleHardeningAPISchema,
			File:        relPath,
			Line:        startLine,
			Message:     fmt.Sprintf("AWS API Gateway request validator %q does not enable strict validation (missing %s)", resName, strings.Join(missing, " and ")),
			Remediation: "Set both `validate_request_body = true` and `validate_request_parameters = true` on `aws_api_gateway_request_validator`.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

func scanCFNYAMLAPIHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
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
			if !ok || !strings.EqualFold(typeVal, "AWS::ApiGateway::RequestValidator") {
				continue
			}
			condState := evalCFNYAMLResourceCondition(root, resBody)
			allowPositive := docAllowPositive && cfnCondAllowsPositive(condState)
			props := resolveYAMLAlias(yamlMappingValue(resBody, "Properties"))
			lineNo := maxLine(typeNode.Line, resBody.Line)

			var valBody, valParams bool
			if props != nil && props.Kind == yaml.MappingNode {
				if b, okB := yamlPlainBoolScalar(yamlMappingValue(props, "ValidateRequestBody")); okB {
					valBody = b
				}
				if p, okP := yamlPlainBoolScalar(yamlMappingValue(props, "ValidateRequestParameters")); okP {
					valParams = p
				}
			}

			if valBody && valParams {
				if allowPositive {
					fp.Hardening.AddAPISchemaControl("cfn-apigw-validator:" + resName)
				}
				continue
			}

			fp.Hardening.HasWeakAPISchema = true
			var missing []string
			if !valBody {
				missing = append(missing, "ValidateRequestBody: true")
			}
			if !valParams {
				missing = append(missing, "ValidateRequestParameters: true")
			}
			exempt, exemptNote := lookupExemptionLines(exempts, lineNo, resKeyNode.Line)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningAPISchema, relPath, "cfn-apigw-validator:"+resName),
				RuleID:      policy.RuleHardeningAPISchema,
				File:        relPath,
				Line:        lineNo,
				Message:     fmt.Sprintf("CloudFormation AWS::ApiGateway::RequestValidator %q does not enable strict validation (missing %s)", resName, strings.Join(missing, " and ")),
				Remediation: "Set both `ValidateRequestBody: true` and `ValidateRequestParameters: true` on `AWS::ApiGateway::RequestValidator`.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})
		}
	}
}
