package scanner

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/odvcencio/gotreesitter"
	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const maxOpenAPISchemaDepth = 32

var (
	openAPIStateChangingMethods = []string{"post", "put", "patch", "delete"}
	openAPIAllMethods           = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}
)

// --- OpenAPI 3.x & Swagger 2.0 Pillar 5 Scanner ---

func scanOpenAPIHardeningDocs(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		isOpenAPI3, isSwagger2 := detectOpenAPIDocKind(root)
		if !isOpenAPI3 && !isSwagger2 {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		scanSingleOpenAPIDoc(relPath, root, isOpenAPI3, allowPositive, exempts, fp, isTest)
	}
}

func detectOpenAPIDocKind(root *yaml.Node) (isOpenAPI3, isSwagger2 bool) {
	if ver, ok := yamlPlainStringScalar(yamlMappingValueExact(root, "openapi")); ok && strings.HasPrefix(ver, "3.") {
		return true, false
	}
	if ver, ok := yamlPlainStringScalar(yamlMappingValueExact(root, "swagger")); ok && strings.HasPrefix(ver, "2.") {
		return false, true
	}
	return false, false
}

func scanSingleOpenAPIDoc(relPath string, root *yaml.Node, isOpenAPI3, allowPositive bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	hasHTTPSServer := false
	hasWeakFinding := false
	var hostVal string
	var hostIsLocal bool

	// 1. Root transport HTTPS check.
	if isOpenAPI3 {
		if servers := yamlMappingValueExact(root, "servers"); servers != nil && servers.Kind == yaml.SequenceNode {
			foundHTTPS, foundHTTP := checkOpenAPI3Servers(relPath, "", servers, servers.Line, exempts, fp, isTest)
			if foundHTTPS {
				hasHTTPSServer = true
			}
			if foundHTTP {
				hasWeakFinding = true
			}
		}
	} else {
		hostVal, _ = yamlPlainStringScalar(yamlMappingValueExact(root, "host"))
		hostIsLocal = hostVal != "" && isLocalhostHost(hostVal)
		if schemes := yamlMappingValueExact(root, "schemes"); schemes != nil && schemes.Kind == yaml.SequenceNode {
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
	topSecNode := yamlMappingValueExact(root, "security")
	topHasSecurity := hasStrictOpenAPISecurity(topSecNode)

	pathsNode := yamlMappingValueExact(root, "paths")
	totalOps := 0
	allOpsHaveAuth := true
	allSchemasStrict := true

	if pathsNode != nil && pathsNode.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(pathsNode.Content); i += 2 {
			pathKeyNode := resolveYAMLAlias(pathsNode.Content[i])
			rawPathItem := resolveYAMLAlias(pathsNode.Content[i+1])
			if pathKeyNode == nil || pathKeyNode.Kind != yaml.ScalarNode || rawPathItem == nil || rawPathItem.Kind != yaml.MappingNode {
				continue
			}
			pathName := strings.TrimSpace(pathKeyNode.Value)
			if pathName == "" || strings.HasPrefix(pathName, "x-") {
				continue
			}

			pathItem, unresolvedRef, isUnresolved := resolveOpenAPINodeRefStrict(root, rawPathItem, make(map[string]bool), 0)
			if isUnresolved || pathItem == nil || pathItem.Kind != yaml.MappingNode {
				allSchemasStrict = false
				hasWeakFinding = true
				lineNo := maxLine(rawPathItem.Line, pathKeyNode.Line)
				emitWeakAPISchemaFinding(relPath, pathName, "pathitem-ref", lineNo, pathKeyNode.Line,
					fmt.Sprintf("OpenAPI path item %q uses unresolved or external `$ref` %q and cannot be statically verified", pathName, unresolvedRef),
					exempts, fp, isTest)
				continue
			}

			// Path-level servers & parameters check (OpenAPI 3.x).
			if isOpenAPI3 {
				if pServers := yamlMappingValueExact(pathItem, "servers"); pServers != nil && pServers.Kind == yaml.SequenceNode {
					foundHTTPS, foundHTTP := checkOpenAPI3Servers(relPath, pathName, pServers, maxLine(pServers.Line, pathKeyNode.Line), exempts, fp, isTest)
					if foundHTTPS {
						hasHTTPSServer = true
					}
					if foundHTTP {
						hasWeakFinding = true
					}
				}
				if !inspectOpenAPI3ParamList(relPath, root, pathName, pathKeyNode.Line, yamlMappingValueExact(pathItem, "parameters"), exempts, fp, isTest) {
					allSchemasStrict = false
					hasWeakFinding = true
				}
			}

			for _, method := range openAPIAllMethods {
				mNode := yamlMappingValue(pathItem, method)
				if mNode == nil || mNode.Kind != yaml.MappingNode {
					continue
				}
				totalOps++
				opLabel := fmt.Sprintf("%s %s", strings.ToUpper(method), pathName)
				opLine := maxLine(mNode.Line, pathKeyNode.Line)
				// Operation-level transport override and OpenAPI 3 parameter ref/schema check.
				if isOpenAPI3 {
					if opServers := yamlMappingValueExact(mNode, "servers"); opServers != nil && opServers.Kind == yaml.SequenceNode {
						foundHTTPS, foundHTTP := checkOpenAPI3Servers(relPath, opLabel, opServers, maxLine(opServers.Line, opLine), exempts, fp, isTest)
						if foundHTTPS {
							hasHTTPSServer = true
						}
						if foundHTTP {
							hasWeakFinding = true
						}
					}
					if !inspectOpenAPI3ParamList(relPath, root, opLabel, opLine, yamlMappingValueExact(mNode, "parameters"), exempts, fp, isTest) {
						allSchemasStrict = false
						hasWeakFinding = true
					}
				} else if opSchemes := yamlMappingValueExact(mNode, "schemes"); opSchemes != nil && opSchemes.Kind == yaml.SequenceNode {
					foundHTTPS, foundHTTP := checkSwagger2Schemes(relPath, opLabel, hostVal, hostIsLocal, opSchemes, maxLine(opSchemes.Line, opLine), exempts, fp, isTest)
					if foundHTTPS {
						hasHTTPSServer = true
					}
					if foundHTTP {
						hasWeakFinding = true
					}
				}
			}

			for _, method := range openAPIStateChangingMethods {
				opNode := yamlMappingValue(pathItem, method)
				if opNode == nil || opNode.Kind != yaml.MappingNode {
					continue
				}
				opLabel := fmt.Sprintf("%s %s", strings.ToUpper(method), pathName)
				opLine := maxLine(opNode.Line, pathKeyNode.Line)

				// 2a. Security check.
				opSecNode := yamlMappingValueExact(opNode, "security")
				hasAuth := topHasSecurity
				secLine := opLine
				explicitEmpty := false
				if opSecNode != nil {
					hasAuth = hasStrictOpenAPISecurity(opSecNode)
					secLine = maxLine(opSecNode.Line, opLine)
					explicitEmpty = !hasAuth
				}
				if !hasAuth {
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

				// 2b. Request body schema check.
				if isOpenAPI3 {
					reqBody := yamlMappingValueExact(opNode, "requestBody")
					if reqBody != nil {
						if !inspectOpenAPI3RequestBody(relPath, root, opLabel, opLine, reqBody, exempts, fp, isTest) {
							allSchemasStrict = false
							hasWeakFinding = true
						}
					}
				} else if !inspectSwagger2BodyParams(relPath, root, opLabel, opLine, pathItem, opNode, exempts, fp, isTest) {
					allSchemasStrict = false
					hasWeakFinding = true
				}
			}
		}
	}

	if allowPositive && hasHTTPSServer && !hasWeakFinding && totalOps > 0 && allOpsHaveAuth && allSchemasStrict {
		fp.Hardening.HasStrictAPISchema = true
	}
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
		urlNode := yamlMappingValueExact(srv, "url")
		rawURL, ok := yamlPlainStringScalar(urlNode)
		if !ok || rawURL == "" {
			continue
		}
		lower := strings.ToLower(strings.TrimSpace(rawURL))
		switch {
		case strings.HasPrefix(lower, "https://"):
			foundHTTPS = true
		case strings.HasPrefix(lower, "http://"):
			if !isLocalhostURL(rawURL) {
				foundHTTP = true
				fp.Hardening.HasWeakAPISchema = true
				lineNo := maxLine(urlNode.Line, maxLine(srv.Line, fallbackLine))
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, srv.Line)
				fpKey := fmt.Sprintf("openapi-http-server:%d:%s", idx, rawURL)
				msg := fmt.Sprintf("OpenAPI server URL %q uses cleartext HTTP on a non-localhost endpoint", rawURL)
				if scopeLabel != "" {
					fpKey = fmt.Sprintf("openapi-http-server:%s:%d:%s", scopeLabel, idx, rawURL)
					msg = fmt.Sprintf("OpenAPI server URL %q on %s uses cleartext HTTP on a non-localhost endpoint", rawURL, scopeLabel)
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

func inspectOpenAPI3ParamList(relPath string, root *yaml.Node, scopeLabel string, parentLine int, params *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) bool {
	if params == nil || params.Kind != yaml.SequenceNode {
		return true
	}
	allStrict := true
	for idx, elem := range params.Content {
		param, unresolvedRef, isUnresolved := resolveOpenAPINodeRefStrict(root, elem, make(map[string]bool), 0)
		if isUnresolved {
			allStrict = false
			lineNo := parentLine
			if elem != nil && elem.Line > 0 {
				lineNo = maxLine(elem.Line, parentLine)
			}
			emitWeakAPISchemaFinding(relPath, scopeLabel, fmt.Sprintf("param-ref[%d]", idx), lineNo, parentLine,
				fmt.Sprintf("OpenAPI %s parameter uses unresolved or external `$ref` %q and cannot be proven strict", scopeLabel, unresolvedRef),
				exempts, fp, isTest)
			continue
		}
		if param == nil || param.Kind != yaml.MappingNode {
			continue
		}
		schemaNode := yamlMappingValueExact(param, "schema")
		if schemaNode == nil {
			continue
		}
		if reason, weakLine, isWeak := findWeakOpenAPISchema(root, schemaNode, make(map[string]bool), make(map[*yaml.Node]bool), 0); isWeak {
			allStrict = false
			lineNo := maxLine(weakLine, maxLine(schemaNode.Line, parentLine))
			emitWeakAPISchemaFinding(relPath, scopeLabel, fmt.Sprintf("param-schema[%d]", idx), lineNo, parentLine,
				fmt.Sprintf("OpenAPI %s parameter schema is unconstrained: %s", scopeLabel, reason),
				exempts, fp, isTest)
		}
	}
	return allStrict
}

func inspectOpenAPI3RequestBody(relPath string, root *yaml.Node, opLabel string, opLine int, rawReqBody *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) bool {
	reqBody, unresolvedRef, isUnresolved := resolveOpenAPINodeRefStrict(root, rawReqBody, make(map[string]bool), 0)
	if isUnresolved {
		emitWeakAPISchemaFinding(relPath, opLabel, "requestBody-ref", maxLine(rawReqBody.Line, opLine), opLine,
			fmt.Sprintf("OpenAPI operation %s requestBody uses unresolved or external `$ref` %q and cannot be proven strict", opLabel, unresolvedRef),
			exempts, fp, isTest)
		return false
	}
	if reqBody == nil || reqBody.Kind != yaml.MappingNode {
		return true
	}
	content := yamlMappingValueExact(reqBody, "content")
	if content == nil || content.Kind != yaml.MappingNode {
		return true
	}
	allStrict := true
	for i := 0; i+1 < len(content.Content); i += 2 {
		mtKey := resolveYAMLAlias(content.Content[i])
		mtVal := resolveYAMLAlias(content.Content[i+1])
		if mtKey == nil || mtKey.Kind != yaml.ScalarNode || mtVal == nil || mtVal.Kind != yaml.MappingNode {
			continue
		}
		mediaType := strings.TrimSpace(mtKey.Value)
		schemaNode := yamlMappingValueExact(mtVal, "schema")
		if schemaNode == nil {
			allStrict = false
			emitWeakAPISchemaFinding(relPath, opLabel, mediaType, maxLine(mtVal.Line, opLine), opLine,
				fmt.Sprintf("OpenAPI operation %s request body (%s) defines no JSON schema", opLabel, mediaType),
				exempts, fp, isTest)
			continue
		}
		if reason, weakLine, isWeak := findWeakOpenAPISchema(root, schemaNode, make(map[string]bool), make(map[*yaml.Node]bool), 0); isWeak {
			allStrict = false
			lineNo := maxLine(weakLine, maxLine(schemaNode.Line, opLine))
			emitWeakAPISchemaFinding(relPath, opLabel, mediaType, lineNo, opLine,
				fmt.Sprintf("OpenAPI operation %s request body schema (%s) is unconstrained: %s", opLabel, mediaType, reason),
				exempts, fp, isTest)
		}
	}
	return allStrict
}

func inspectSwagger2BodyParams(relPath string, root *yaml.Node, opLabel string, opLine int, pathItem, opNode *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) bool {
	allStrict := true
	for _, holder := range []*yaml.Node{opNode, pathItem} {
		params := yamlMappingValueExact(holder, "parameters")
		if params == nil || params.Kind != yaml.SequenceNode {
			continue
		}
		for idx, elem := range params.Content {
			param, unresolvedRef, isUnresolved := resolveOpenAPINodeRefStrict(root, elem, make(map[string]bool), 0)
			if isUnresolved {
				allStrict = false
				lineNo := opLine
				if elem != nil && elem.Line > 0 {
					lineNo = maxLine(elem.Line, opLine)
				}
				emitWeakAPISchemaFinding(relPath, opLabel, fmt.Sprintf("param-ref[%d]", idx), lineNo, opLine,
					fmt.Sprintf("Swagger 2.0 operation %s parameter uses unresolved or external `$ref` %q and cannot be proven strict", opLabel, unresolvedRef),
					exempts, fp, isTest)
				continue
			}
			if param == nil || param.Kind != yaml.MappingNode {
				continue
			}
			inVal, ok := yamlPlainStringScalar(yamlMappingValueExact(param, "in"))
			if !ok || !strings.EqualFold(inVal, "body") {
				continue
			}
			schemaNode := yamlMappingValueExact(param, "schema")
			if schemaNode == nil {
				allStrict = false
				emitWeakAPISchemaFinding(relPath, opLabel, fmt.Sprintf("body[%d]", idx), maxLine(param.Line, opLine), opLine,
					fmt.Sprintf("Swagger 2.0 operation %s body parameter defines no schema", opLabel),
					exempts, fp, isTest)
				continue
			}
			if reason, weakLine, isWeak := findWeakOpenAPISchema(root, schemaNode, make(map[string]bool), make(map[*yaml.Node]bool), 0); isWeak {
				allStrict = false
				lineNo := maxLine(weakLine, maxLine(schemaNode.Line, opLine))
				emitWeakAPISchemaFinding(relPath, opLabel, fmt.Sprintf("body[%d]", idx), lineNo, opLine,
					fmt.Sprintf("Swagger 2.0 operation %s request body schema is unconstrained: %s", opLabel, reason),
					exempts, fp, isTest)
			}
		}
	}
	return allStrict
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

func findWeakOpenAPISchema(root, schema *yaml.Node, visitedRefs map[string]bool, activeNodes map[*yaml.Node]bool, depth int) (string, int, bool) {
	if schema == nil || depth > maxOpenAPISchemaDepth {
		return "", 0, false
	}
	if schema.Kind == yaml.AliasNode && schema.Alias != nil {
		if activeNodes[schema.Alias] {
			return "", 0, false
		}
		activeNodes[schema.Alias] = true
		defer delete(activeNodes, schema.Alias)
		return findWeakOpenAPISchema(root, schema.Alias, visitedRefs, activeNodes, depth+1)
	}
	if schema.Kind != yaml.MappingNode {
		if b, ok := yamlPlainBoolScalar(schema); ok && b {
			return "boolean schema `true` accepts arbitrary values", schema.Line, true
		}
		return "", 0, false
	}

	// Resolve local JSON Pointer $ref safely with cycle protection; reject external/unresolvable $ref.
	if refNode := yamlMappingValueExact(schema, "$ref"); refNode != nil {
		refStr, ok := yamlPlainStringScalar(refNode)
		if !ok || strings.TrimSpace(refStr) == "" {
			return "schema has empty or non-string `$ref`", maxLine(refNode.Line, schema.Line), true
		}
		if !strings.HasPrefix(refStr, "#/") {
			return fmt.Sprintf("schema uses external `$ref` %q which cannot be statically verified", refStr), maxLine(refNode.Line, schema.Line), true
		}
		if visitedRefs[refStr] {
			return "", 0, false
		}
		target := resolveLocalJSONPointer(root, refStr)
		if target == nil {
			return fmt.Sprintf("schema uses unresolvable local `$ref` %q", refStr), maxLine(refNode.Line, schema.Line), true
		}
		visitedRefs[refStr] = true
		defer delete(visitedRefs, refStr)
		reason, _, weak := findWeakOpenAPISchema(root, target, visitedRefs, activeNodes, depth+1)
		if weak {
			// Anchor the finding line on the $ref call-site when present for clear diagnostics.
			return fmt.Sprintf("%s (via %s)", reason, refStr), maxLine(refNode.Line, schema.Line), true
		}
		return "", 0, false
	}

	// Empty schema `{}`.
	if len(schema.Content) == 0 {
		return "empty schema `{}` accepts arbitrary properties", schema.Line, true
	}

	// Merged composition semantics for `allOf`.
	if allOfSeq := yamlMappingValueExact(schema, "allOf"); allOfSeq != nil && allOfSeq.Kind == yaml.SequenceNode && len(allOfSeq.Content) > 0 {
		return evalOpenAPIAllOfSchema(root, schema, visitedRefs, activeNodes, depth)
	}

	// Union combinators: oneOf / anyOf (each alternative must independently be strict).
	hasCombinator := false
	for _, comb := range []string{"oneOf", "anyOf"} {
		if seq := yamlMappingValueExact(schema, comb); seq != nil && seq.Kind == yaml.SequenceNode && len(seq.Content) > 0 {
			hasCombinator = true
			for _, elem := range seq.Content {
				if reason, line, weak := findWeakOpenAPISchema(root, elem, visitedRefs, activeNodes, depth+1); weak {
					return reason, line, true
				}
			}
		}
	}

	isObjectType, isArrayType, hasType := classifyOpenAPISchemaType(yamlMappingValueExact(schema, "type"))
	propsNode := yamlMappingValueExact(schema, "properties")
	isObject := isObjectType || (!hasType && propsNode != nil)

	if isObject {
		if reason, line, weak := checkOpenAPIObjectClosed(schema); weak {
			return reason, line, true
		}
		// Recursively verify nested object or empty schemas in `properties`.
		if propsNode != nil && propsNode.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(propsNode.Content); i += 2 {
				if reason, line, weak := findWeakOpenAPISchema(root, propsNode.Content[i+1], visitedRefs, activeNodes, depth+1); weak {
					return reason, line, true
				}
			}
		}
		if !isArrayType {
			return "", 0, false
		}
	}

	if isArrayType {
		return checkOpenAPIArraySchema(root, schema, visitedRefs, activeNodes, depth)
	}

	if !hasType && !hasCombinator && yamlMappingValueExact(schema, "enum") == nil && yamlMappingValueExact(schema, "const") == nil {
		// Unconstrained schema without type, combinator, or ref (e.g. only description/example).
		if !openAPISchemaHasExplicitClosedProps(schema) {
			return "untyped schema lacks explicit `type` and `additionalProperties: false`", schema.Line, true
		}
	}

	return "", 0, false
}

func classifyOpenAPISchemaType(typeNode *yaml.Node) (isObject, isArray, hasType bool) {
	typeNode = resolveYAMLAlias(typeNode)
	if typeNode == nil {
		return false, false, false
	}
	if typeVal, ok := yamlPlainStringScalar(typeNode); ok && strings.TrimSpace(typeVal) != "" {
		tl := strings.ToLower(strings.TrimSpace(typeVal))
		return tl == "object", tl == "array", true
	}
	if typeNode.Kind == yaml.SequenceNode {
		if seq, ok := yamlPlainStringSlice(typeNode); ok && len(seq) > 0 {
			for _, t := range seq {
				switch strings.ToLower(strings.TrimSpace(t)) {
				case "object":
					isObject = true
				case "array":
					isArray = true
				}
			}
			return isObject, isArray, true
		}
	}
	return false, false, false
}

func checkOpenAPIArraySchema(root, schema *yaml.Node, visitedRefs map[string]bool, activeNodes map[*yaml.Node]bool, depth int) (string, int, bool) {
	items := resolveYAMLAlias(yamlMappingValueExact(schema, "items"))
	prefixItems := resolveYAMLAlias(yamlMappingValueExact(schema, "prefixItems"))

	if prefixItems != nil {
		if prefixItems.Kind != yaml.SequenceNode || len(prefixItems.Content) == 0 {
			return "array schema has invalid or empty `prefixItems`", maxLine(prefixItems.Line, schema.Line), true
		}
		for _, elem := range prefixItems.Content {
			if reason, line, weak := findWeakOpenAPISchema(root, elem, visitedRefs, activeNodes, depth+1); weak {
				return reason, line, true
			}
		}
		if items == nil {
			return "array schema with `prefixItems` omits `items: false` and permits unconstrained additional elements", schema.Line, true
		}
		if b, ok := yamlPlainBoolScalar(items); !ok || b {
			return "array schema with `prefixItems` must set `items: false` to forbid unconstrained additional elements", maxLine(items.Line, schema.Line), true
		}
		return "", 0, false
	}

	if items == nil || isYAMLNullScalar(items) {
		return "array schema omits `items` and accepts arbitrary elements", schema.Line, true
	}
	if b, ok := yamlPlainBoolScalar(items); ok {
		if b {
			return "array schema sets `items: true` and accepts arbitrary elements", maxLine(items.Line, schema.Line), true
		}
		return "", 0, false
	}
	if items.Kind != yaml.MappingNode {
		return "array schema `items` must be a strict schema object or `false`", maxLine(items.Line, schema.Line), true
	}
	return findWeakOpenAPISchema(root, items, visitedRefs, activeNodes, depth+1)
}

func openAPISchemaHasExplicitClosedProps(schema *yaml.Node) bool {
	if addProps := yamlMappingValueExact(schema, "additionalProperties"); addProps != nil {
		if b, ok := yamlPlainBoolScalar(addProps); ok && !b {
			return true
		}
		return false
	}
	if unevalProps := yamlMappingValueExact(schema, "unevaluatedProperties"); unevalProps != nil {
		if b, ok := yamlPlainBoolScalar(unevalProps); ok && !b {
			return true
		}
	}
	return false
}

func checkOpenAPIObjectClosed(schema *yaml.Node) (string, int, bool) {
	if addProps := yamlMappingValueExact(schema, "additionalProperties"); addProps != nil {
		if b, ok := yamlPlainBoolScalar(addProps); !ok || b {
			return "object schema does not set `additionalProperties: false`", maxLine(addProps.Line, schema.Line), true
		}
		return "", 0, false
	}
	if unevalProps := yamlMappingValueExact(schema, "unevaluatedProperties"); unevalProps != nil {
		if b, ok := yamlPlainBoolScalar(unevalProps); ok && !b {
			return "", 0, false
		}
		return "object schema does not set `unevaluatedProperties: false`", maxLine(unevalProps.Line, schema.Line), true
	}
	return "object schema omits `additionalProperties: false`", schema.Line, true
}

type openAPIAllOfSummary struct {
	isObjectLike   bool
	isArrayLike    bool
	hasArrayItems  bool
	hasPrefixItems bool
	hasItemsFalse  bool
	hasScalarType  bool
	hasClosedProps bool
}

func evalOpenAPIAllOfSchema(root, schema *yaml.Node, visitedRefs map[string]bool, activeNodes map[*yaml.Node]bool, depth int) (string, int, bool) {
	var summary openAPIAllOfSummary
	if reason, line, weak := collectOpenAPIAllOfPart(root, schema, &summary, visitedRefs, activeNodes, depth); weak {
		return reason, line, true
	}
	if summary.hasPrefixItems && !summary.hasItemsFalse {
		return "composed `allOf` array schema with `prefixItems` must set `items: false`", schema.Line, true
	}
	if summary.isArrayLike && !summary.hasArrayItems {
		return "composed `allOf` array schema omits `items` and accepts arbitrary elements", schema.Line, true
	}
	if (summary.isObjectLike || (!summary.hasScalarType && !summary.isArrayLike)) && !summary.hasClosedProps {
		return "composed `allOf` object schema omits `additionalProperties: false` or `unevaluatedProperties: false`", schema.Line, true
	}
	return "", 0, false
}

func collectOpenAPIAllOfPart(root, part *yaml.Node, summary *openAPIAllOfSummary, visitedRefs map[string]bool, activeNodes map[*yaml.Node]bool, depth int) (string, int, bool) {
	if part == nil || depth > maxOpenAPISchemaDepth {
		return "", 0, false
	}
	if part.Kind == yaml.AliasNode && part.Alias != nil {
		if activeNodes[part.Alias] {
			return "", 0, false
		}
		activeNodes[part.Alias] = true
		defer delete(activeNodes, part.Alias)
		return collectOpenAPIAllOfPart(root, part.Alias, summary, visitedRefs, activeNodes, depth+1)
	}
	if part.Kind != yaml.MappingNode {
		if b, ok := yamlPlainBoolScalar(part); ok && b {
			return "boolean schema `true` inside `allOf` accepts arbitrary values", part.Line, true
		}
		return "", 0, false
	}

	if refNode := yamlMappingValueExact(part, "$ref"); refNode != nil {
		refStr, ok := yamlPlainStringScalar(refNode)
		if !ok || strings.TrimSpace(refStr) == "" {
			return "allOf branch has empty or non-string `$ref`", maxLine(refNode.Line, part.Line), true
		}
		if !strings.HasPrefix(refStr, "#/") {
			return fmt.Sprintf("allOf branch uses external `$ref` %q which cannot be statically verified", refStr), maxLine(refNode.Line, part.Line), true
		}
		if visitedRefs[refStr] {
			return "", 0, false
		}
		target := resolveLocalJSONPointer(root, refStr)
		if target == nil {
			return fmt.Sprintf("allOf branch uses unresolvable local `$ref` %q", refStr), maxLine(refNode.Line, part.Line), true
		}
		visitedRefs[refStr] = true
		defer delete(visitedRefs, refStr)
		reason, _, weak := collectOpenAPIAllOfPart(root, target, summary, visitedRefs, activeNodes, depth+1)
		if weak {
			return fmt.Sprintf("%s (via %s)", reason, refStr), maxLine(refNode.Line, part.Line), true
		}
		return "", 0, false
	}

	if len(part.Content) == 0 {
		return "empty schema `{}` inside `allOf` accepts arbitrary properties", part.Line, true
	}

	// Reject any branch explicitly enabling additionalProperties (true or non-false) or unevaluatedProperties: true.
	if addProps := yamlMappingValueExact(part, "additionalProperties"); addProps != nil {
		summary.isObjectLike = true
		if b, ok := yamlPlainBoolScalar(addProps); !ok || b {
			return "allOf branch permits `additionalProperties` (must not be `true` or unconstrained)", maxLine(addProps.Line, part.Line), true
		}
		summary.hasClosedProps = true
	}
	if unevalProps := yamlMappingValueExact(part, "unevaluatedProperties"); unevalProps != nil {
		summary.isObjectLike = true
		if b, ok := yamlPlainBoolScalar(unevalProps); !ok || b {
			return "allOf branch permits `unevaluatedProperties` (must be `false`)", maxLine(unevalProps.Line, part.Line), true
		}
		summary.hasClosedProps = true
	}

	isObjectType, isArrayType, hasType := classifyOpenAPISchemaType(yamlMappingValueExact(part, "type"))
	propsNode := yamlMappingValueExact(part, "properties")
	if isObjectType || propsNode != nil {
		summary.isObjectLike = true
	}
	if isArrayType {
		summary.isArrayLike = true
	}
	if (hasType && !isObjectType && !isArrayType) || yamlMappingValueExact(part, "enum") != nil || yamlMappingValueExact(part, "const") != nil {
		summary.hasScalarType = true
	}

	// Recursively verify nested properties using full strict schema evaluation.
	if propsNode != nil && propsNode.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(propsNode.Content); i += 2 {
			if reason, line, weak := findWeakOpenAPISchema(root, propsNode.Content[i+1], visitedRefs, activeNodes, depth+1); weak {
				return reason, line, true
			}
		}
	}

	if prefixItems := resolveYAMLAlias(yamlMappingValueExact(part, "prefixItems")); prefixItems != nil {
		summary.isArrayLike = true
		summary.hasPrefixItems = true
		if prefixItems.Kind != yaml.SequenceNode || len(prefixItems.Content) == 0 {
			return "allOf array branch has invalid or empty `prefixItems`", maxLine(prefixItems.Line, part.Line), true
		}
		for _, elem := range prefixItems.Content {
			if reason, line, weak := findWeakOpenAPISchema(root, elem, visitedRefs, activeNodes, depth+1); weak {
				return reason, line, true
			}
		}
	}
	if items := resolveYAMLAlias(yamlMappingValueExact(part, "items")); items != nil {
		summary.isArrayLike = true
		if isYAMLNullScalar(items) {
			return "allOf array branch has null `items`", maxLine(items.Line, part.Line), true
		}
		if b, ok := yamlPlainBoolScalar(items); ok {
			if b {
				return "allOf array branch sets `items: true` and accepts arbitrary elements", maxLine(items.Line, part.Line), true
			}
			summary.hasItemsFalse = true
			summary.hasArrayItems = true
		} else if items.Kind != yaml.MappingNode {
			return "allOf array branch `items` must be a strict schema object or `false`", maxLine(items.Line, part.Line), true
		} else {
			if reason, line, weak := findWeakOpenAPISchema(root, items, visitedRefs, activeNodes, depth+1); weak {
				return reason, line, true
			}
			summary.hasArrayItems = true
		}
	}

	// Flatten nested allOf branches into the same composed object summary.
	if nestedAllOf := yamlMappingValueExact(part, "allOf"); nestedAllOf != nil && nestedAllOf.Kind == yaml.SequenceNode {
		for _, elem := range nestedAllOf.Content {
			if reason, line, weak := collectOpenAPIAllOfPart(root, elem, summary, visitedRefs, activeNodes, depth+1); weak {
				return reason, line, true
			}
		}
	}

	// Check nested oneOf / anyOf branches strictly.
	for _, comb := range []string{"oneOf", "anyOf"} {
		if seq := yamlMappingValueExact(part, comb); seq != nil && seq.Kind == yaml.SequenceNode {
			for _, elem := range seq.Content {
				if reason, line, weak := findWeakOpenAPISchema(root, elem, visitedRefs, activeNodes, depth+1); weak {
					return reason, line, true
				}
			}
		}
	}

	return "", 0, false
}

func resolveOpenAPINodeRefStrict(root, node *yaml.Node, visited map[string]bool, depth int) (*yaml.Node, string, bool) {
	node = resolveYAMLAlias(node)
	if depth > maxOpenAPISchemaDepth {
		return nil, "<max-ref-depth>", true
	}
	if node == nil || node.Kind != yaml.MappingNode {
		return node, "", false
	}
	refNode := yamlMappingValueExact(node, "$ref")
	if refNode == nil {
		return node, "", false
	}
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
	target := resolveLocalJSONPointer(root, refStr)
	if target == nil {
		return nil, refStr, true
	}
	visited[refStr] = true
	defer delete(visited, refStr)
	return resolveOpenAPINodeRefStrict(root, target, visited, depth+1)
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
		cur = resolveYAMLAlias(yamlMappingValueExact(cur, seg))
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
	path   string
	method string
}

type openAPIOpInventory struct {
	hasAnyFinding        bool
	hasBodyFinding       bool
	hasUnresolvedBody    bool
	weakMediaTypes       map[string]bool
	mediaTypesWithSchema map[string]bool
	swaggerBodySchemas   int
}

type openAPISpecInventory struct {
	isOpenAPI               bool
	isOpenAPI3              bool
	hasRootTransportFinding bool
	unresolvedPaths         map[string]bool
	ops                     map[openAPIOpKey]*openAPIOpInventory
}

func extractOpenAPISpecInventory(data []byte) openAPISpecInventory {
	inv := openAPISpecInventory{
		unresolvedPaths: make(map[string]bool),
		ops:             make(map[openAPIOpKey]*openAPIOpInventory),
	}
	stripped := stripUTF8BOM(data)
	docs, err := parseYAMLDocuments(stripped)
	if err != nil {
		return inv
	}

	ensureOp := func(k openAPIOpKey) *openAPIOpInventory {
		if cur, ok := inv.ops[k]; ok {
			return cur
		}
		cur := &openAPIOpInventory{
			weakMediaTypes:       make(map[string]bool),
			mediaTypesWithSchema: make(map[string]bool),
		}
		inv.ops[k] = cur
		return cur
	}

	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		isOA3, isSw2 := detectOpenAPIDocKind(root)
		if !isOA3 && !isSw2 {
			continue
		}
		inv.isOpenAPI = true
		if isOA3 {
			inv.isOpenAPI3 = true
		}

		topHasSecurity := hasStrictOpenAPISecurity(yamlMappingValueExact(root, "security"))
		hostVal, _ := yamlPlainStringScalar(yamlMappingValueExact(root, "host"))
		hostIsLocal := hostVal != "" && isLocalhostHost(hostVal)

		docHasRootTransportFinding := false
		if isOA3 {
			if openAPI3ServersHasCleartextHTTP(yamlMappingValueExact(root, "servers")) {
				docHasRootTransportFinding = true
				inv.hasRootTransportFinding = true
			}
		} else if !hostIsLocal && swagger2SchemesHasCleartextHTTP(yamlMappingValueExact(root, "schemes")) {
			docHasRootTransportFinding = true
			inv.hasRootTransportFinding = true
		}

		paths := yamlMappingValueExact(root, "paths")
		if paths == nil || paths.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(paths.Content); i += 2 {
			pathKeyNode := resolveYAMLAlias(paths.Content[i])
			rawPathItem := resolveYAMLAlias(paths.Content[i+1])
			if pathKeyNode == nil || pathKeyNode.Kind != yaml.ScalarNode || rawPathItem == nil || rawPathItem.Kind != yaml.MappingNode {
				continue
			}
			pathName := strings.TrimSpace(pathKeyNode.Value)
			if pathName == "" || strings.HasPrefix(pathName, "x-") {
				continue
			}
			pathItem, _, isUnresolved := resolveOpenAPINodeRefStrict(root, rawPathItem, make(map[string]bool), 0)
			if isUnresolved || pathItem == nil || pathItem.Kind != yaml.MappingNode {
				inv.unresolvedPaths[pathName] = true
				continue
			}
			pathHasHTTPServer := isOA3 && openAPI3ServersHasCleartextHTTP(yamlMappingValueExact(pathItem, "servers"))

			for _, method := range openAPIAllMethods {
				op := yamlMappingValue(pathItem, method)
				if op == nil || op.Kind != yaml.MappingNode {
					continue
				}
				entry := ensureOp(openAPIOpKey{path: pathName, method: method})
				if docHasRootTransportFinding || pathHasHTTPServer {
					entry.hasAnyFinding = true
				}
				if isOA3 {
					if openAPI3ServersHasCleartextHTTP(yamlMappingValueExact(op, "servers")) {
						entry.hasAnyFinding = true
					}
				} else if !hostIsLocal && swagger2SchemesHasCleartextHTTP(yamlMappingValueExact(op, "schemes")) {
					entry.hasAnyFinding = true
				}
			}

			for _, method := range openAPIStateChangingMethods {
				op := yamlMappingValue(pathItem, method)
				if op == nil || op.Kind != yaml.MappingNode {
					continue
				}
				entry := ensureOp(openAPIOpKey{path: pathName, method: method})

				opSecNode := yamlMappingValueExact(op, "security")
				hasAuth := topHasSecurity
				if opSecNode != nil {
					hasAuth = hasStrictOpenAPISecurity(opSecNode)
				}
				if !hasAuth {
					entry.hasAnyFinding = true
				}

				if isOA3 {
					rawRB := yamlMappingValueExact(op, "requestBody")
					if rawRB == nil {
						continue
					}
					rb, _, rbUnresolved := resolveOpenAPINodeRefStrict(root, rawRB, make(map[string]bool), 0)
					if rbUnresolved {
						entry.hasAnyFinding = true
						entry.hasBodyFinding = true
						entry.hasUnresolvedBody = true
						continue
					}
					content := yamlMappingValueExact(rb, "content")
					if content == nil || content.Kind != yaml.MappingNode {
						continue
					}
					for j := 0; j+1 < len(content.Content); j += 2 {
						mtKey := resolveYAMLAlias(content.Content[j])
						mtVal := resolveYAMLAlias(content.Content[j+1])
						if mtKey == nil || mtKey.Kind != yaml.ScalarNode || mtVal == nil || mtVal.Kind != yaml.MappingNode {
							continue
						}
						mediaType := strings.TrimSpace(mtKey.Value)
						schemaNode := yamlMappingValueExact(mtVal, "schema")
						if schemaNode == nil {
							entry.hasAnyFinding = true
							entry.hasBodyFinding = true
							entry.weakMediaTypes[mediaType] = true
							continue
						}
						entry.mediaTypesWithSchema[mediaType] = true
						if _, _, isWeak := findWeakOpenAPISchema(root, schemaNode, make(map[string]bool), make(map[*yaml.Node]bool), 0); isWeak {
							entry.hasAnyFinding = true
							entry.hasBodyFinding = true
							entry.weakMediaTypes[mediaType] = true
						}
					}
				} else {
					for _, holder := range []*yaml.Node{op, pathItem} {
						params := yamlMappingValueExact(holder, "parameters")
						if params == nil || params.Kind != yaml.SequenceNode {
							continue
						}
						for _, pe := range params.Content {
							p, _, pUnresolved := resolveOpenAPINodeRefStrict(root, pe, make(map[string]bool), 0)
							if pUnresolved {
								entry.hasAnyFinding = true
								entry.hasBodyFinding = true
								entry.hasUnresolvedBody = true
								continue
							}
							if inVal, ok := yamlPlainStringScalar(yamlMappingValueExact(p, "in")); ok && strings.EqualFold(inVal, "body") {
								schemaNode := yamlMappingValueExact(p, "schema")
								if schemaNode == nil {
									entry.hasAnyFinding = true
									entry.hasBodyFinding = true
									continue
								}
								entry.swaggerBodySchemas++
								if _, _, isWeak := findWeakOpenAPISchema(root, schemaNode, make(map[string]bool), make(map[*yaml.Node]bool), 0); isWeak {
									entry.hasAnyFinding = true
									entry.hasBodyFinding = true
								}
							}
						}
					}
				}
			}
		}
	}
	return inv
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
		if rawURL, ok := yamlPlainStringScalar(yamlMappingValueExact(srv, "url")); ok {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rawURL)), "http://") && !isLocalhostURL(rawURL) {
				return true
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
				fp.Hardening.HasStrictAPISchema = true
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
					fp.Hardening.HasStrictAPISchema = true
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

// isValidOpenAPIOrJSON checks that JSON files are strictly valid JSON (already checked by isValidStructuredIaC).
// Kept explicit for OpenAPI/Swagger remediation validation when needed.
func isValidJSONBytes(data []byte) bool {
	return json.Valid(stripUTF8BOM(data))
}
