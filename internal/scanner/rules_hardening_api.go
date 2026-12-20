package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"net/url"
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

func inspectSwagger2OpBodyParamsForInventory(root, op *yaml.Node, pathItems []*yaml.Node, acc *openAPIDocOpAccum, budget *openAPISchemaWalkBudget) {
	entry := acc.entry
	effective := collectSwagger2EffectiveParams(root, op, pathItems, budget)
	type swaggerListCounts struct {
		isPathLevel     bool
		bodies          int
		strictBodies    int
		unnamedBodies   int
		bodyNames       map[string]int
		strictBodyNames map[string]int
	}
	lists := make(map[int]*swaggerListCounts)
	ensureList := func(listIdx int, isPathLevel bool) *swaggerListCounts {
		if lc, ok := lists[listIdx]; ok {
			return lc
		}
		lc := &swaggerListCounts{
			isPathLevel:     isPathLevel,
			bodyNames:       make(map[string]int),
			strictBodyNames: make(map[string]int),
		}
		lists[listIdx] = lc
		return lc
	}
	opUnres := 0
	pathUnres := 0
	addUnres := func(isPathLevel bool) {
		entry.hasAnyFinding = true
		if isPathLevel {
			pathUnres++
		} else {
			opUnres++
		}
	}
	for _, ep := range effective {
		if ep.isInvalidList || ep.isUnresolved || ep.isMalformed {
			addUnres(ep.isPathLevel)
			continue
		}
		if !ep.isBody {
			switch {
			case ep.hasKey:
				if !acc.weakParams[ep.paramKey] {
					acc.strictParams[ep.paramKey] = true
				}
			case ep.recoverableIsBody:
				// Retain a whitespace-malformed `in: "body "` as a non-strict body
				// obligation so remediation must repair and constrain it in place
				// rather than substituting an unrelated parameter.
				lc := ensureList(ep.listIdx, ep.isPathLevel)
				lc.bodies++
				acc.docHasBody = true
				entry.hasAnyFinding = true
				entry.hasBodyFinding = true
				acc.docHasBodyFinding = true
				if ep.hasRecoverableKey {
					lc.bodyNames[ep.recoverableKey]++
					if acc.recoverableWeakBodyKeys == nil {
						acc.recoverableWeakBodyKeys = make(map[string]bool)
					}
					acc.recoverableWeakBodyKeys[ep.recoverableKey] = true
				} else {
					lc.unnamedBodies++
				}
			case ep.hasRecoverableKey:
				entry.hasAnyFinding = true
				acc.weakParams[ep.recoverableKey] = true
				delete(acc.strictParams, ep.recoverableKey)
			default:
				addUnres(ep.isPathLevel)
			}
			continue
		}
		// Count every effective `in: body` slot within each `parameters` list (after applying
		// Swagger 2.0 op-over-path `(in, name)` overrides in collectSwagger2EffectiveParams)
		// so overridden weak path-level bodies never poison effective inventory while non-overridden
		// path-level bodies and unnamed bodies are faithfully tracked.
		lc := ensureList(ep.listIdx, ep.isPathLevel)
		lc.bodies++
		acc.docHasBody = true
		bodyStrict := true
		if !ep.hasKey {
			bodyStrict = false
			entry.hasAnyFinding = true
			entry.hasBodyFinding = true
			acc.docHasBodyFinding = true
			if ep.hasRecoverableKey {
				lc.bodyNames[ep.recoverableKey]++
				if acc.recoverableWeakBodyKeys == nil {
					acc.recoverableWeakBodyKeys = make(map[string]bool)
				}
				acc.recoverableWeakBodyKeys[ep.recoverableKey] = true
			} else {
				lc.unnamedBodies++
			}
		} else {
			lc.bodyNames[ep.paramKey]++
		}
		schemas := yamlMappingValuesExact(ep.param, "schema")
		if len(schemas) == 0 {
			entry.hasAnyFinding = true
			entry.hasBodyFinding = true
			acc.docHasBodyFinding = true
			continue
		}
		for _, schemaNode := range schemas {
			if _, _, isWeak := findWeakOpenAPISchemaWithBudget(root, schemaNode, false, budget); isWeak {
				bodyStrict = false
				entry.hasAnyFinding = true
				entry.hasBodyFinding = true
				acc.docHasBodyFinding = true
			}
		}
		if bodyStrict {
			lc.strictBodies++
			lc.strictBodyNames[ep.paramKey]++
		}
	}
	acc.docOpUnresolvedParams += opUnres
	if pathUnres > acc.docPathUnresolvedParams {
		acc.docPathUnresolvedParams = pathUnres
	}
	for _, lc := range lists {
		if lc.isPathLevel {
			if lc.bodies > acc.docPathSwaggerBodies {
				acc.docPathSwaggerBodies = lc.bodies
			}
			if lc.strictBodies > acc.docStrictPathSwaggerBodies {
				acc.docStrictPathSwaggerBodies = lc.strictBodies
			}
			if lc.unnamedBodies > acc.docPathUnnamedBodies {
				acc.docPathUnnamedBodies = lc.unnamedBodies
			}
			for pk, cnt := range lc.bodyNames {
				if acc.docPathBodyNames == nil {
					acc.docPathBodyNames = make(map[string]int, len(lc.bodyNames))
				}
				if cnt > acc.docPathBodyNames[pk] {
					acc.docPathBodyNames[pk] = cnt
				}
			}
			for pk, cnt := range lc.strictBodyNames {
				if acc.docStrictPathBodyNames == nil {
					acc.docStrictPathBodyNames = make(map[string]int, len(lc.strictBodyNames))
				}
				if cnt > acc.docStrictPathBodyNames[pk] {
					acc.docStrictPathBodyNames[pk] = cnt
				}
			}
		} else {
			if lc.bodies > acc.docOpSwaggerBodies {
				acc.docOpSwaggerBodies = lc.bodies
			}
			if lc.strictBodies > acc.docStrictOpSwaggerBodies {
				acc.docStrictOpSwaggerBodies = lc.strictBodies
			}
			if lc.unnamedBodies > acc.docOpUnnamedBodies {
				acc.docOpUnnamedBodies = lc.unnamedBodies
			}
			for pk, cnt := range lc.bodyNames {
				if acc.docOpBodyNames == nil {
					acc.docOpBodyNames = make(map[string]int, len(lc.bodyNames))
				}
				if cnt > acc.docOpBodyNames[pk] {
					acc.docOpBodyNames[pk] = cnt
				}
			}
			for pk, cnt := range lc.strictBodyNames {
				if acc.docStrictOpBodyNames == nil {
					acc.docStrictOpBodyNames = make(map[string]int, len(lc.strictBodyNames))
				}
				if cnt > acc.docStrictOpBodyNames[pk] {
					acc.docStrictOpBodyNames[pk] = cnt
				}
			}
		}
	}
}

func extractOpenAPISpecInventory(data []byte) openAPISpecInventory {
	inv := openAPISpecInventory{
		pathDocCounts:   make(map[openAPIUnresolvedPathKey]int),
		unresolvedPaths: make(map[openAPIUnresolvedPathKey]int),
		ops:             make(map[openAPIOpKey]*openAPIOpInventory),
	}
	stripped := stripUTF8BOM(data)
	docs, err := parseHardeningStructuredDocs("", stripped)
	if err != nil {
		jsonPayload := stripped
		isJSON := json.Valid(jsonPayload)
		if !isJSON {
			if unwrapped, _ := stripLeadingYAMLCommentsAndDocMarker(stripped); len(unwrapped) > 0 && json.Valid(unwrapped) {
				jsonPayload = unwrapped
				isJSON = true
			}
		}
		if isJSON {
			if looksOpenAPI, isOA3 := rawJSONOpenAPIKind(jsonPayload); looksOpenAPI {
				// Fail closed: do not treat valid OpenAPI JSON that exceeded decode limits (e.g. nesting > 128) as empty/clean.
				inv.isOpenAPI = true
				inv.hasRootTransportFinding = true
				upk := openAPIUnresolvedPathKey{isOpenAPI3: isOA3, path: "<unparseable-json>"}
				inv.pathDocCounts[upk]++
				inv.unresolvedPaths[upk]++
			}
		}
		return inv
	}

	ensureOp := func(k openAPIOpKey) *openAPIOpInventory {
		if cur, ok := inv.ops[k]; ok {
			return cur
		}
		cur := &openAPIOpInventory{
			weakMediaTypes:        make(map[string]bool),
			mediaTypesWithSchema:  make(map[string]bool),
			mediaTypeSchemaCounts: make(map[string]int),
			strictParamCounts:     make(map[string]int),
			weakParamCounts:       make(map[string]int),
		}
		inv.ops[k] = cur
		return cur
	}

	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		isOA3, isOA31, isSw2 := detectOpenAPIDocKind(root)
		if !isOA3 && !isSw2 {
			continue
		}
		inv.isOpenAPI = true
		docIdx := len(inv.docs)

		docUnresolvedPaths := make(map[openAPIUnresolvedPathKey]bool)
		docUnresolvedPathServers := make(map[string]string)
		docOps := make(map[openAPIOpKey]*openAPIDocOpAccum)
		ensureDocOp := func(k openAPIOpKey) *openAPIDocOpAccum {
			if acc, ok := docOps[k]; ok {
				return acc
			}
			acc := &openAPIDocOpAccum{
				entry:                ensureOp(k),
				serverIDs:            make(map[string]bool),
				mediaTypes:           make(map[string]bool),
				mediaTypesWithSchema: make(map[string]bool),
				weakMediaTypes:       make(map[string]bool),
				strictParams:         make(map[string]bool),
				weakParams:           make(map[string]bool),
			}
			docOps[k] = acc
			return acc
		}

		docHasRootTransportFinding := false
		if openAPIDocHasStructuralAmbiguity(root) {
			docHasRootTransportFinding = true
			inv.hasRootTransportFinding = true
		}

		topSecNodes := yamlMappingValuesExact(root, "security")
		topHasSecurity := len(topSecNodes) > 0
		for _, secNode := range topSecNodes {
			if !hasStrictOpenAPISecurity(secNode) {
				topHasSecurity = false
				break
			}
		}

		hostNodes := yamlMappingValuesExact(root, "host")
		hostIsLocal := false
		if len(hostNodes) > 0 {
			allLocal := true
			anyHost := false
			for _, hn := range hostNodes {
				if hv, ok := yamlPlainStringScalar(hn); ok && hv != "" {
					anyHost = true
					if !isLocalhostHost(hv) {
						allLocal = false
					}
				}
			}
			hostIsLocal = anyHost && allLocal
		}

		var docRootServerID string
		if isOA3 {
			rootServerNodes := yamlMappingValuesExact(root, "servers")
			docRootServerID, _ = extractOpenAPI3ServersIdentity(rootServerNodes, true)
			for _, servers := range rootServerNodes {
				if openAPI3ServersHasCleartextHTTP(servers) {
					docHasRootTransportFinding = true
					inv.hasRootTransportFinding = true
				}
			}
		} else {
			docRootServerID = extractSwagger2ServerIdentity(root)
			if !hostIsLocal {
				for _, schemes := range yamlMappingValuesExact(root, "schemes") {
					if swagger2SchemesHasCleartextHTTP(schemes) {
						docHasRootTransportFinding = true
						inv.hasRootTransportFinding = true
					}
				}
			}
		}

		budget := newOpenAPISchemaWalkBudget()
		for _, paths := range yamlMappingValuesExact(root, "paths") {
			if paths == nil || paths.Kind != yaml.MappingNode {
				continue
			}
			for i := 0; i+1 < len(paths.Content); i += 2 {
				pathKeyNode := resolveYAMLAlias(paths.Content[i])
				rawPathItem := resolveYAMLAlias(paths.Content[i+1])
				if pathKeyNode == nil || pathKeyNode.Kind != yaml.ScalarNode || isYAMLMergeKeyNode(pathKeyNode) || rawPathItem == nil || rawPathItem.Kind != yaml.MappingNode {
					continue
				}
				pathName := strings.TrimSpace(pathKeyNode.Value)
				if pathName == "" || strings.HasPrefix(pathName, "x-") {
					continue
				}
				pathItems, _, isUnresolved := collectOpenAPIPathItemNodes(root, rawPathItem, budget)
				pathHasHTTPServer := false
				pathHasParamFinding := false
				pathUnresolvedParams := 0
				pathStrictParams := make(map[string]bool)
				pathWeakParams := make(map[string]bool)
				pathServerID := docRootServerID
				if isOA3 {
					var pathServerNodes []*yaml.Node
					if len(pathItems) > 0 {
						for _, pathItem := range pathItems {
							pServs := yamlMappingValuesExact(pathItem, "servers")
							pathServerNodes = append(pathServerNodes, pServs...)
							for _, pServers := range pServs {
								if openAPI3ServersHasCleartextHTTP(pServers) {
									pathHasHTTPServer = true
								}
							}
							for _, pParams := range yamlMappingValuesExact(pathItem, "parameters") {
								paramFinding, unresolvedCount := inspectOpenAPI3ParamListForInventory(root, pParams, isOA31, pathStrictParams, pathWeakParams, budget)
								if paramFinding {
									pathHasParamFinding = true
								}
								pathUnresolvedParams += unresolvedCount
							}
						}
					} else {
						pathServerNodes = yamlMappingValuesExact(rawPathItem, "servers")
					}
					if psID, ok := extractOpenAPI3ServersIdentity(pathServerNodes, pathServerID == ""); ok {
						pathServerID = psID
					}
				}
				if isUnresolved || len(pathItems) == 0 {
					docUnresolvedPaths[openAPIUnresolvedPathKey{isOpenAPI3: isOA3, path: pathName}] = true
					docUnresolvedPathServers[pathName] = pathServerID
					if len(pathItems) == 0 {
						continue
					}
				}

				pathParamsApplied := make(map[openAPIOpKey]bool)
				for _, pathItem := range pathItems {
					for j := 0; j+1 < len(pathItem.Content); j += 2 {
						mk := resolveYAMLAlias(pathItem.Content[j])
						if mk == nil || mk.Kind != yaml.ScalarNode || isYAMLMergeKeyNode(mk) {
							continue
						}
						rawMethod := mk.Value
						lowerMethod := strings.ToLower(strings.TrimSpace(rawMethod))
						if !isOpenAPIHTTPMethod(lowerMethod) {
							continue
						}
						isNonCanonical := rawMethod != lowerMethod
						op := resolveYAMLAlias(pathItem.Content[j+1])
						if !isNonCanonical && (op == nil || op.Kind != yaml.MappingNode) {
							continue
						}
						opKey := openAPIOpKey{isOpenAPI3: isOA3, path: pathName, method: lowerMethod}
						acc := ensureDocOp(opKey)
						entry := acc.entry
						if isNonCanonical {
							docHasRootTransportFinding = true
							inv.hasRootTransportFinding = true
							entry.hasAnyFinding = true
						}
						if docHasRootTransportFinding || pathHasHTTPServer || pathHasParamFinding {
							entry.hasAnyFinding = true
						}
						opServerID := pathServerID
						if isOA3 && op != nil && op.Kind == yaml.MappingNode {
							if osID, ok := extractOpenAPI3ServersIdentity(yamlMappingValuesExact(op, "servers"), opServerID == ""); ok {
								opServerID = osID
							}
						}
						if opServerID != "" {
							acc.serverIDs[opServerID] = true
						}
						if isOA3 && !pathParamsApplied[opKey] {
							pathParamsApplied[opKey] = true
							if pathUnresolvedParams > 0 {
								acc.docPathUnresolvedParams += pathUnresolvedParams
							}
							for pk := range pathWeakParams {
								acc.weakParams[pk] = true
								delete(acc.strictParams, pk)
							}
							for pk := range pathStrictParams {
								if !acc.weakParams[pk] {
									acc.strictParams[pk] = true
								}
							}
						}
						if op == nil || op.Kind != yaml.MappingNode {
							continue
						}

						if isOA3 {
							for _, opServers := range yamlMappingValuesExact(op, "servers") {
								if openAPI3ServersHasCleartextHTTP(opServers) {
									entry.hasAnyFinding = true
								}
							}
							for _, opParams := range yamlMappingValuesExact(op, "parameters") {
								paramFinding, unresolvedCount := inspectOpenAPI3ParamListForInventory(root, opParams, isOA31, acc.strictParams, acc.weakParams, budget)
								if paramFinding {
									entry.hasAnyFinding = true
								}
								if unresolvedCount > 0 {
									acc.docOpUnresolvedParams += unresolvedCount
								}
							}
						} else if !hostIsLocal {
							for _, opSchemes := range yamlMappingValuesExact(op, "schemes") {
								if swagger2SchemesHasCleartextHTTP(opSchemes) {
									entry.hasAnyFinding = true
								}
							}
						}

						isStateChanging := isOpenAPIStateChangingMethod(lowerMethod)
						if isStateChanging {
							hasAuth, _, _ := evalOpenAPIOpSecurity(op, op.Line, topHasSecurity)
							if !hasAuth {
								entry.hasAnyFinding = true
							}
						}

						if isOA3 {
							inspectOpenAPI3OpRequestBodiesForInventory(root, op, isOA31, acc, budget)
						} else {
							inspectSwagger2OpBodyParamsForInventory(root, op, pathItems, acc, budget)
						}
					}
				}
			}
		}

		docInv := openAPIDocInventory{
			isOpenAPI3:            isOA3,
			rootServerID:          docRootServerID,
			hasRootFinding:        docHasRootTransportFinding,
			unresolvedPaths:       make(map[string]bool, len(docUnresolvedPaths)),
			unresolvedPathServers: docUnresolvedPathServers,
			ops:                   make(map[openAPIOpKey]openAPIDocOpProfile, len(docOps)),
		}
		docPathKeys := make(map[openAPIUnresolvedPathKey]bool, len(docUnresolvedPaths))
		for upk := range docUnresolvedPaths {
			inv.unresolvedPaths[upk]++
			docPathKeys[upk] = true
			docInv.unresolvedPaths[upk.path] = true
		}
		for opKey, acc := range docOps {
			docPathKeys[openAPIUnresolvedPathKey{isOpenAPI3: opKey.isOpenAPI3, path: opKey.path}] = true
			entry := acc.entry
			entry.opCount++
			docUnresolvedBodyCount := 0
			if acc.hasUnresolvedBody {
				docUnresolvedBodyCount = 1
				entry.unresolvedBodyCount++
			}
			effectiveSwaggerBodies := acc.docOpUnnamedBodies + acc.docPathUnnamedBodies
			effectiveStrictSwaggerBodies := 0
			var strictSwaggerBodyKeys map[string]bool
			for pk, cnt := range acc.docOpBodyNames {
				effectiveSwaggerBodies += cnt
				strictCnt := acc.docStrictOpBodyNames[pk]
				effectiveStrictSwaggerBodies += strictCnt
				if strictCnt > 0 && !acc.recoverableWeakBodyKeys[pk] {
					if strictSwaggerBodyKeys == nil {
						strictSwaggerBodyKeys = make(map[string]bool)
					}
					strictSwaggerBodyKeys[pk] = true
				}
			}
			for pk, cnt := range acc.docPathBodyNames {
				if acc.docOpBodyNames[pk] > 0 {
					// Swagger 2.0: op-level parameter with same (in, name) overrides path-level parameter.
					continue
				}
				effectiveSwaggerBodies += cnt
				strictCnt := acc.docStrictPathBodyNames[pk]
				effectiveStrictSwaggerBodies += strictCnt
				if strictCnt > 0 && !acc.recoverableWeakBodyKeys[pk] {
					if strictSwaggerBodyKeys == nil {
						strictSwaggerBodyKeys = make(map[string]bool)
					}
					strictSwaggerBodyKeys[pk] = true
				}
			}
			if effectiveSwaggerBodies > 0 {
				entry.swaggerBodySchemas += effectiveSwaggerBodies
			}
			entry.unresolvedParamCount += acc.docPathUnresolvedParams + acc.docOpUnresolvedParams

			var docStrictMediaTypes map[string]bool
			for mt := range acc.mediaTypesWithSchema {
				entry.mediaTypesWithSchema[mt] = true
				if !acc.weakMediaTypes[mt] {
					if docStrictMediaTypes == nil {
						docStrictMediaTypes = make(map[string]bool, len(acc.mediaTypesWithSchema))
					}
					docStrictMediaTypes[mt] = true
				}
			}
			for mt := range acc.weakMediaTypes {
				entry.weakMediaTypes[mt] = true
			}
			for mt := range acc.mediaTypes {
				entry.mediaTypeSchemaCounts[mt]++
			}
			for pk := range acc.weakParams {
				entry.weakParamCounts[pk]++
			}
			for pk := range acc.strictParams {
				entry.strictParamCounts[pk]++
			}

			serverIdentity := ""
			if len(acc.serverIDs) > 0 {
				ids := make([]string, 0, len(acc.serverIDs))
				for sid := range acc.serverIDs {
					ids = append(ids, sid)
				}
				sort.Strings(ids)
				serverIdentity = strings.Join(ids, "\x00")
			}

			profile := openAPIDocOpProfile{
				docIndex:                     docIdx,
				serverIdentity:               serverIdentity,
				hasBody:                      acc.docHasBody,
				hasBodyFinding:               acc.docHasBodyFinding,
				unresolvedBodyCount:          docUnresolvedBodyCount,
				strictMediaTypes:             docStrictMediaTypes,
				weakMediaTypes:               acc.weakMediaTypes,
				pathSwaggerBodies:            acc.docPathSwaggerBodies,
				strictPathSwaggerBodies:      acc.docStrictPathSwaggerBodies,
				opSwaggerBodies:              acc.docOpSwaggerBodies,
				strictOpSwaggerBodies:        acc.docStrictOpSwaggerBodies,
				effectiveSwaggerBodies:       effectiveSwaggerBodies,
				effectiveStrictSwaggerBodies: effectiveStrictSwaggerBodies,
				pathUnresolvedParams:         acc.docPathUnresolvedParams,
				opUnresolvedParams:           acc.docOpUnresolvedParams,
				strictParams:                 acc.strictParams,
				weakParams:                   acc.weakParams,
				strictSwaggerBodyKeys:        strictSwaggerBodyKeys,
				recoverableWeakBodyKeys:      acc.recoverableWeakBodyKeys,
			}
			entry.docProfiles = append(entry.docProfiles, profile)
			docInv.ops[opKey] = profile
		}
		inv.docs = append(inv.docs, docInv)
		for pk := range docPathKeys {
			inv.pathDocCounts[pk]++
		}
	}
	return inv
}

// canonicalOpenAPIServerURL normalizes an OpenAPI server URL to a transport-scheme-independent
// target identity so remediating cleartext `http://` -> `https://` preserves server identity
// while distinguishing distinct hosts, non-default ports, and base paths.
func canonicalOpenAPIServerURL(rawURL string) string {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	schemePrefix := ""
	defaultPort := ""
	rest := ""
	hasAuthority := false
	switch {
	case strings.HasPrefix(lower, "https://"):
		rest = s[len("https://"):]
		defaultPort = ":443"
		hasAuthority = true
	case strings.HasPrefix(lower, "http://"):
		rest = s[len("http://"):]
		defaultPort = ":80"
		hasAuthority = true
	case strings.HasPrefix(lower, "wss://"):
		schemePrefix = "ws://"
		rest = s[len("wss://"):]
		defaultPort = ":443"
		hasAuthority = true
	case strings.HasPrefix(lower, "ws://"):
		schemePrefix = "ws://"
		rest = s[len("ws://"):]
		defaultPort = ":80"
		hasAuthority = true
	case strings.HasPrefix(s, "//"):
		rest = s[2:]
		hasAuthority = true
	default:
		if idx := strings.Index(s, "://"); idx > 0 {
			schemePrefix = strings.ToLower(s[:idx]) + "://"
			rest = s[idx+3:]
			hasAuthority = true
		}
	}
	if !hasAuthority {
		if s == "/" {
			return "rel:/"
		}
		if !strings.ContainsAny(s, "?#") {
			s = strings.TrimRight(s, "/")
		}
		return "rel:" + s
	}
	splitIdx := strings.IndexAny(rest, "/?#")
	var authority, tail string
	if splitIdx >= 0 {
		authority = rest[:splitIdx]
		tail = rest[splitIdx:]
	} else {
		authority = rest
	}
	authority = strings.ToLower(strings.TrimSpace(authority))
	if defaultPort != "" && strings.HasSuffix(authority, defaultPort) {
		hostPart := strings.TrimSuffix(authority, defaultPort)
		if !strings.Contains(hostPart, ":") || (strings.HasPrefix(hostPart, "[") && strings.HasSuffix(hostPart, "]")) {
			authority = hostPart
		}
	}
	if tail == "/" {
		tail = ""
	} else if !strings.ContainsAny(tail, "?#") {
		tail = strings.TrimRight(tail, "/")
	}
	return "abs:" + schemePrefix + authority + tail
}

const (
	maxServerIdentityExpansions = 64
	maxServerRenderedURLLen     = 2048
	maxServerIdentityTotalBytes = 16384
	maxServerTemplateRawSigLen  = 512
)

type openAPIServerURLSegment struct {
	isVar bool
	text  string
}

func parseServerURLTemplateSegments(rawURL string) ([]openAPIServerURLSegment, []string) {
	var segs []openAPIServerURLSegment
	var vars []string
	seen := make(map[string]bool)
	litStart := 0
	for i := 0; i < len(rawURL); i++ {
		if rawURL[i] != '{' {
			continue
		}
		end := strings.IndexByte(rawURL[i+1:], '}')
		if end <= 0 {
			continue
		}
		name := rawURL[i+1 : i+1+end]
		if strings.ContainsAny(name, "{}/") {
			continue
		}
		if i > litStart {
			segs = append(segs, openAPIServerURLSegment{text: rawURL[litStart:i]})
		}
		segs = append(segs, openAPIServerURLSegment{isVar: true, text: name})
		if !seen[name] {
			seen[name] = true
			vars = append(vars, name)
		}
		i += end + 1
		litStart = i + 1
	}
	if litStart < len(rawURL) {
		segs = append(segs, openAPIServerURLSegment{text: rawURL[litStart:]})
	}
	return segs, vars
}

func serverURLTemplateStats(segs []openAPIServerURLSegment) (litBytes int64, varOccur map[string]int64) {
	varOccur = make(map[string]int64)
	for _, seg := range segs {
		if seg.isVar {
			varOccur[seg.text]++
		} else {
			litBytes += int64(len(seg.text))
		}
	}
	return litBytes, varOccur
}

func serverURLRenderedLen(litBytes int64, varOccur map[string]int64, binding map[string]string, maxLen int64) (int64, bool) {
	if litBytes > maxLen {
		return 0, false
	}
	total := litBytes
	for vName, cnt := range varOccur {
		if cnt <= 0 {
			continue
		}
		vLen := int64(len(binding[vName]))
		if vLen > (maxLen-total)/cnt {
			return 0, false
		}
		total += cnt * vLen
	}
	return total, true
}

func renderServerURLTemplateBounded(segs []openAPIServerURLSegment, litBytes int64, varOccur map[string]int64, binding map[string]string, remainingBudget *int64) (string, bool) {
	renderedLen, ok := serverURLRenderedLen(litBytes, varOccur, binding, maxServerRenderedURLLen)
	if !ok || renderedLen > *remainingBudget {
		return "", false
	}
	*remainingBudget -= renderedLen
	var b strings.Builder
	b.Grow(int(renderedLen))
	for _, seg := range segs {
		if seg.isVar {
			b.WriteString(binding[seg.text])
		} else {
			b.WriteString(seg.text)
		}
	}
	return b.String(), true
}

func lowercaseTemplateLiterals(raw string) string {
	segs, vars := parseServerURLTemplateSegments(raw)
	if len(vars) == 0 {
		return strings.ToLower(raw)
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, seg := range segs {
		if seg.isVar {
			b.WriteByte('{')
			b.WriteString(seg.text)
			b.WriteByte('}')
		} else {
			b.WriteString(strings.ToLower(seg.text))
		}
	}
	return b.String()
}

func isNonDefaultNumericPort(s string) bool {
	if len(s) == 0 || len(s) > 10 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535 && n != 80 && n != 443
}

func openAPIServerAuthorityHasSymbolicPort(authority string, varKinds map[string]string, valLists map[string][]string) bool {
	segs, vars := parseServerURLTemplateSegments(authority)
	if len(vars) == 0 {
		return false
	}
	lastAtSeg := -1
	lastAtPos := -1
	for i, seg := range segs {
		if !seg.isVar {
			if idx := strings.LastIndexByte(seg.text, '@'); idx >= 0 {
				lastAtSeg = i
				lastAtPos = idx
			}
		}
	}
	var varHasColon map[string]bool
	hasColonVal := func(name string) bool {
		if varHasColon != nil {
			if cached, ok := varHasColon[name]; ok {
				return cached
			}
		}
		found := false
		for _, v := range valLists[name] {
			if strings.ContainsRune(v, ':') {
				found = true
				break
			}
		}
		if varHasColon == nil {
			varHasColon = make(map[string]bool, len(vars))
		}
		varHasColon[name] = found
		return found
	}

	inBrackets := false
	seenPortColon := false
	portHasVar := false
	portMultiEnumNonDefault := false
	var varSingletonBrackets map[string]bool
	var portBuf []byte
	consumeText := func(txt string, fromVar bool) bool {
		for j := 0; j < len(txt); j++ {
			ch := txt[j]
			if fromVar && ch == '@' {
				return false
			}
			if seenPortColon {
				if len(portBuf) >= 64 {
					return false
				}
				portBuf = append(portBuf, ch)
				if fromVar {
					portHasVar = true
				}
				continue
			}
			switch ch {
			case '[':
				inBrackets = true
			case ']':
				inBrackets = false
			case ':':
				if !inBrackets {
					seenPortColon = true
					if fromVar {
						portHasVar = true
					}
				}
			}
		}
		return true
	}

	for i, seg := range segs {
		if i < lastAtSeg {
			continue
		}
		if seg.isVar {
			if seenPortColon {
				portHasVar = true
				if varKinds[seg.text] != "<enum>" {
					return true
				}
				vals := valLists[seg.text]
				if len(vals) == 1 {
					if !consumeText(vals[0], true) {
						return true
					}
					continue
				}
				if len(vals) > 1 && len(portBuf) == 0 && i == len(segs)-1 {
					for _, v := range vals {
						if !isNonDefaultNumericPort(v) {
							return true
						}
					}
					portMultiEnumNonDefault = true
					continue
				}
				return true
			}
			if !inBrackets && hasColonVal(seg.text) {
				if varKinds[seg.text] == "<enum>" && len(valLists[seg.text]) == 1 {
					if endInBrackets, cached := varSingletonBrackets[seg.text]; cached {
						inBrackets = endInBrackets
						continue
					}
					if !consumeText(valLists[seg.text][0], true) {
						return true
					}
					if !seenPortColon {
						if varSingletonBrackets == nil {
							varSingletonBrackets = make(map[string]bool, len(vars))
						}
						varSingletonBrackets[seg.text] = inBrackets
					}
					continue
				}
				return true
			}
			continue
		}
		txt := seg.text
		if i == lastAtSeg {
			txt = txt[lastAtPos+1:]
		}
		if !consumeText(txt, false) {
			return true
		}
	}
	if !portHasVar || portMultiEnumNonDefault {
		return false
	}
	return !isNonDefaultNumericPort(string(portBuf))
}

// canonicalOpenAPIServerTemplateURL normalizes an unresolved OpenAPI server URL template
// without lowercasing `{Placeholder}` segments, and preserves scheme distinctions (`http://`
// vs `https://`, `ws://` vs `wss://`) whenever the authority port remains symbolic or
// default-port sensitive.
func canonicalOpenAPIServerTemplateURL(rawURL string, varKinds map[string]string, valLists map[string][]string) string {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	exactScheme := ""
	normalizedScheme := ""
	defaultPort := ""
	rest := ""
	hasAuthority := false
	switch {
	case strings.HasPrefix(lower, "https://"):
		exactScheme = "https://"
		rest = s[len("https://"):]
		defaultPort = ":443"
		hasAuthority = true
	case strings.HasPrefix(lower, "http://"):
		exactScheme = "http://"
		rest = s[len("http://"):]
		defaultPort = ":80"
		hasAuthority = true
	case strings.HasPrefix(lower, "wss://"):
		exactScheme = "wss://"
		normalizedScheme = "ws://"
		rest = s[len("wss://"):]
		defaultPort = ":443"
		hasAuthority = true
	case strings.HasPrefix(lower, "ws://"):
		exactScheme = "ws://"
		normalizedScheme = "ws://"
		rest = s[len("ws://"):]
		defaultPort = ":80"
		hasAuthority = true
	case strings.HasPrefix(s, "//"):
		rest = s[2:]
		hasAuthority = true
	default:
		if idx := strings.Index(s, "://"); idx > 0 {
			scheme := lowercaseTemplateLiterals(s[:idx]) + "://"
			exactScheme = scheme
			normalizedScheme = scheme
			rest = s[idx+3:]
			hasAuthority = true
		}
	}
	if !hasAuthority {
		if s == "/" {
			return "rel:/"
		}
		if !strings.ContainsAny(s, "?#") {
			s = strings.TrimRight(s, "/")
		}
		return "rel:" + s
	}

	restSegs, _ := parseServerURLTemplateSegments(rest)
	splitIdx := -1
	pos := 0
	for _, seg := range restSegs {
		if !seg.isVar {
			if idx := strings.IndexAny(seg.text, "/?#"); idx >= 0 {
				splitIdx = pos + idx
				break
			}
			pos += len(seg.text)
		} else {
			pos += len(seg.text) + 2
		}
	}
	var authority, tail string
	if splitIdx >= 0 {
		authority = rest[:splitIdx]
		tail = rest[splitIdx:]
	} else {
		authority = rest
	}
	authority = lowercaseTemplateLiterals(strings.TrimSpace(authority))
	hasSymbolicPort := openAPIServerAuthorityHasSymbolicPort(authority, varKinds, valLists)
	schemePrefix := normalizedScheme
	if hasSymbolicPort {
		schemePrefix = exactScheme
		defaultPort = ""
	}
	if defaultPort != "" && strings.HasSuffix(authority, defaultPort) {
		hostPart := strings.TrimSuffix(authority, defaultPort)
		if !strings.Contains(hostPart, ":") || (strings.HasPrefix(hostPart, "[") && strings.HasSuffix(hostPart, "]")) {
			authority = hostPart
		}
	}
	if tail == "/" {
		tail = ""
	} else if !strings.ContainsAny(tail, "?#") {
		tail = strings.TrimRight(tail, "/")
	}
	return "abs:" + schemePrefix + authority + tail
}

func formatOpenAPIServerTemplateIdentity(rawURL string, varNames []string, varKinds map[string]string, valLists map[string][]string) string {
	canonURL := canonicalOpenAPIServerTemplateURL(rawURL, varKinds, valLists)
	sortedVars := append([]string(nil), varNames...)
	sort.Strings(sortedVars)
	sortedValsByVar := make([][]string, len(sortedVars))
	rawLen := int64(len("template:")) + int64(len(canonURL))
	exceedsRaw := rawLen > maxServerTemplateRawSigLen
	for i, vName := range sortedVars {
		kind := varKinds[vName]
		vals := valLists[vName]
		var sv []string
		if len(vals) > 0 {
			sv = append([]string(nil), vals...)
			sort.Strings(sv)
			sortedValsByVar[i] = sv
		}
		if !exceedsRaw {
			vLenStr := strconv.Itoa(len(vName))
			rawLen += 1 + int64(len(vLenStr)) + 1 + int64(len(vName)) + 1 + int64(len(kind))
			if len(sv) > 0 {
				rawLen++ // ':'
				for j, v := range sv {
					if j > 0 {
						rawLen++ // '\x1e'
					}
					vl := strconv.Itoa(len(v))
					rawLen += int64(len(vl)) + 1 + int64(len(v))
					if rawLen > maxServerTemplateRawSigLen {
						exceedsRaw = true
						break
					}
				}
			}
			if rawLen > maxServerTemplateRawSigLen {
				exceedsRaw = true
			}
		}
	}
	writeSig := func(write func(string)) {
		write("template:")
		write(canonURL)
		for i, vName := range sortedVars {
			write("\x1f")
			write(strconv.Itoa(len(vName)))
			write(":")
			write(vName)
			write("=")
			write(varKinds[vName])
			if sv := sortedValsByVar[i]; len(sv) > 0 {
				write(":")
				for j, v := range sv {
					if j > 0 {
						write("\x1e")
					}
					write(strconv.Itoa(len(v)))
					write(":")
					write(v)
				}
			}
		}
	}
	if !exceedsRaw {
		var sig strings.Builder
		sig.Grow(int(rawLen))
		writeSig(func(s string) { sig.WriteString(s) })
		return sig.String()
	}
	h := sha256.New()
	writeSig(func(s string) { _, _ = io.WriteString(h, s) })
	return "template:sha256:" + hex.EncodeToString(h.Sum(nil))
}

// expandOpenAPIServerURLsForIdentity expands an OpenAPI 3.x Server Object URL template
// using the complete bounded Cartesian product across every `{var}` placeholder (scheme,
// authority, and path). Concrete expansion occurs only when every referenced variable has
// a finite non-empty `enum` and the Cartesian product fits within both
// maxServerIdentityExpansions (64) and rendered-byte budgets (2048 B/URL, 16384 B total).
// Scheme variables are expanded BEFORE canonicalization so repeated scheme placeholders
// (`{s}://host/{s}`) and scheme-dependent default ports (`{s}://host:80`) are preserved
// accurately. Open-ended (default-only), undefined, or over-budget templates emit a
// bounded deterministic `template:` identity token.
func expandOpenAPIServerURLsForIdentity(srv *yaml.Node, rawURL string) []string {
	segs, varNames := parseServerURLTemplateSegments(rawURL)
	if len(varNames) == 0 {
		if norm := canonicalOpenAPIServerURL(rawURL); norm != "" {
			return []string{norm}
		}
		return nil
	}

	varsNodes := yamlMappingValuesExact(srv, "variables")
	valLists := make(map[string][]string, len(varNames))
	varKinds := make(map[string]string, len(varNames))
	unexpandable := false

	for _, vName := range varNames {
		seenVal := make(map[string]bool)
		var vals []string
		addVal := func(v string) {
			if !seenVal[v] {
				seenVal[v] = true
				vals = append(vals, v)
			}
		}
		sawVarDef := false
		hasOpenEndedDef := false
		hasEnumVal := false
		for _, varsMap := range varsNodes {
			if varsMap == nil || varsMap.Kind != yaml.MappingNode {
				continue
			}
			for _, varDef := range yamlMappingValuesExact(varsMap, vName) {
				if varDef == nil || varDef.Kind != yaml.MappingNode {
					continue
				}
				sawVarDef = true
				for _, defNode := range yamlMappingValuesExact(varDef, "default") {
					if v, ok := openAPIServerVarScalar(defNode); ok {
						addVal(v)
					}
				}
				defEnumCount := 0
				defEnumInvalid := false
				for _, enumNode := range yamlMappingValuesExact(varDef, "enum") {
					if enumNode == nil || enumNode.Kind != yaml.SequenceNode {
						defEnumInvalid = true
						continue
					}
					for _, elem := range enumNode.Content {
						if v, ok := openAPIServerVarScalar(elem); ok {
							addVal(v)
							defEnumCount++
							hasEnumVal = true
						} else {
							defEnumInvalid = true
						}
					}
				}
				if defEnumCount == 0 || defEnumInvalid {
					hasOpenEndedDef = true
				}
			}
		}
		switch {
		case !sawVarDef || len(vals) == 0:
			varKinds[vName] = "<undef>"
			unexpandable = true
		case !hasEnumVal || hasOpenEndedDef:
			varKinds[vName] = "<open>"
			valLists[vName] = vals
			unexpandable = true
		default:
			varKinds[vName] = "<enum>"
			valLists[vName] = vals
		}
	}

	litBytes, varOccur := serverURLTemplateStats(segs)
	exceedsCap := unexpandable
	prod := 1
	if !exceedsCap {
		for _, vName := range varNames {
			n := len(valLists[vName])
			if n == 0 || n > maxServerIdentityExpansions || prod > maxServerIdentityExpansions/n {
				exceedsCap = true
				break
			}
			prod *= n
		}
	}
	if !exceedsCap {
		if litBytes > maxServerRenderedURLLen {
			exceedsCap = true
		} else {
			maxRenderedLen := litBytes
			for _, vName := range varNames {
				cnt := varOccur[vName]
				if cnt <= 0 {
					continue
				}
				var maxValLen int64
				for _, v := range valLists[vName] {
					if int64(len(v)) > maxValLen {
						maxValLen = int64(len(v))
					}
				}
				if maxValLen > (maxServerRenderedURLLen-maxRenderedLen)/cnt {
					exceedsCap = true
					break
				}
				maxRenderedLen += cnt * maxValLen
			}
		}
	}
	if !exceedsCap {
		totalBytes := int64(prod) * litBytes
		if totalBytes > maxServerIdentityTotalBytes {
			exceedsCap = true
		} else {
			for _, vName := range varNames {
				cnt := varOccur[vName]
				if cnt <= 0 {
					continue
				}
				vals := valLists[vName]
				repsPerVal := int64(prod / len(vals))
				for _, v := range vals {
					vLen := int64(len(v))
					if vLen > 0 {
						rem := maxServerIdentityTotalBytes - totalBytes
						if cnt > rem/repsPerVal || vLen > rem/(repsPerVal*cnt) {
							exceedsCap = true
							break
						}
						totalBytes += repsPerVal * cnt * vLen
					}
				}
				if exceedsCap {
					break
				}
			}
		}
	}

	if exceedsCap {
		return []string{formatOpenAPIServerTemplateIdentity(rawURL, varNames, varKinds, valLists)}
	}

	expanded := make([]string, 0, prod)
	seenNorm := make(map[string]bool, prod)
	binding := make(map[string]string, len(varNames))
	remainingBudget := int64(maxServerIdentityTotalBytes)
	budgetExceeded := false
	var expand func(idx int)
	expand = func(idx int) {
		if budgetExceeded {
			return
		}
		if idx == len(varNames) {
			rendered, ok := renderServerURLTemplateBounded(segs, litBytes, varOccur, binding, &remainingBudget)
			if !ok {
				budgetExceeded = true
				return
			}
			norm := canonicalOpenAPIServerURL(rendered)
			if norm != "" && !seenNorm[norm] {
				seenNorm[norm] = true
				expanded = append(expanded, norm)
			}
			return
		}
		vName := varNames[idx]
		for _, v := range valLists[vName] {
			binding[vName] = v
			expand(idx + 1)
			if budgetExceeded {
				return
			}
		}
	}
	expand(0)
	if budgetExceeded {
		return []string{formatOpenAPIServerTemplateIdentity(rawURL, varNames, varKinds, valLists)}
	}
	sort.Strings(expanded)
	return expanded
}

func extractOpenAPI3ServersIdentity(serverNodes []*yaml.Node, normalizeDefaultRoot bool) (string, bool) {
	seen := make(map[string]bool)
	var urls []string
	for _, servers := range serverNodes {
		if servers == nil || servers.Kind != yaml.SequenceNode {
			continue
		}
		for _, elem := range servers.Content {
			srv := resolveYAMLAlias(elem)
			if srv == nil || srv.Kind != yaml.MappingNode {
				continue
			}
			for _, urlNode := range yamlMappingValuesExact(srv, "url") {
				if rawURL, ok := yamlPlainStringScalar(urlNode); ok && strings.TrimSpace(rawURL) != "" {
					for _, tok := range expandOpenAPIServerURLsForIdentity(srv, rawURL) {
						if tok != "" && !seen[tok] {
							seen[tok] = true
							urls = append(urls, tok)
						}
					}
				}
			}
		}
	}
	if len(urls) == 0 {
		return "", false
	}
	// Per OpenAPI 3.0.3, omitted root `servers`, root `servers: []`, and root `servers: [{url: /}]`
	// all represent the implicit document default server. Normalize `rel:/` to "" at document root
	// and when a path/operation override's inherited parent is already the default root "", while
	// retaining `"rel:/"` when overriding a non-default parent authority so it cannot be silently
	// dropped to migrate onto that parent authority.
	if normalizeDefaultRoot && len(urls) == 1 && urls[0] == "rel:/" {
		return "", true
	}
	sort.Strings(urls)
	return strings.Join(urls, "\x00"), true
}

func extractSwagger2ServerIdentity(root *yaml.Node) string {
	var hosts []string
	seenHost := make(map[string]bool)
	for _, hn := range yamlMappingValuesExact(root, "host") {
		if hv, ok := yamlPlainStringScalar(hn); ok {
			h := strings.ToLower(strings.TrimSpace(hv))
			if h != "" && !seenHost[h] {
				seenHost[h] = true
				hosts = append(hosts, h)
			}
		}
	}
	var basePaths []string
	seenBP := make(map[string]bool)
	for _, bpn := range yamlMappingValuesExact(root, "basePath") {
		if bpv, ok := yamlPlainStringScalar(bpn); ok {
			bp := strings.TrimRight(strings.TrimSpace(bpv), "/")
			if bp != "" && !strings.HasPrefix(bp, "/") {
				bp = "/" + bp
			}
			if bp != "" && !seenBP[bp] {
				seenBP[bp] = true
				basePaths = append(basePaths, bp)
			}
		}
	}
	if len(hosts) == 0 && len(basePaths) == 0 {
		return ""
	}
	var targets []string
	seenTarget := make(map[string]bool)
	addTarget := func(t string) {
		if t != "" && !seenTarget[t] {
			seenTarget[t] = true
			targets = append(targets, t)
		}
	}
	switch {
	case len(hosts) > 0 && len(basePaths) > 0:
		for _, h := range hosts {
			for _, bp := range basePaths {
				addTarget(h + bp)
			}
		}
	case len(hosts) > 0:
		for _, h := range hosts {
			addTarget(h)
		}
	default:
		for _, bp := range basePaths {
			addTarget(bp)
		}
	}
	sort.Strings(targets)
	return strings.Join(targets, "\x00")
}

func openAPI3ServersHasCleartextHTTP(servers *yaml.Node) bool {
	if servers == nil || servers.Kind != yaml.SequenceNode {
		return false
	}
	for _, elem := range servers.Content {
		srv := resolveYAMLAlias(elem)
		if srv == nil || srv.Kind != yaml.MappingNode {
			continue
		}
		for _, urlNode := range yamlMappingValuesExact(srv, "url") {
			if rawURL, ok := yamlPlainStringScalar(urlNode); ok && rawURL != "" {
				expanded, truncatedUnverified := expandOpenAPI3ServerURLs(srv, rawURL)
				if truncatedUnverified {
					return true
				}
				for _, cand := range expanded {
					if strings.HasPrefix(strings.ToLower(strings.TrimSpace(cand)), "http://") && !isLocalhostURL(cand) {
						return true
					}
				}
			}
		}
	}
	return false
}

func swagger2SchemesHasCleartextHTTP(schemes *yaml.Node) bool {
	if schemes == nil || schemes.Kind != yaml.SequenceNode {
		return false
	}
	for _, elem := range schemes.Content {
		if sc, ok := yamlPlainStringScalar(elem); ok && strings.EqualFold(strings.TrimSpace(sc), "http") {
			return true
		}
	}
	return false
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
