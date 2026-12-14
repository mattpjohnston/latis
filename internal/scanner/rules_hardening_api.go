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

	// 1. Transport HTTPS check.
	if isOpenAPI3 {
		if servers := yamlMappingValueExact(root, "servers"); servers != nil && servers.Kind == yaml.SequenceNode {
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
					hasHTTPSServer = true
				case strings.HasPrefix(lower, "http://"):
					if !isLocalhostURL(rawURL) {
						hasWeakFinding = true
						fp.Hardening.HasWeakAPISchema = true
						lineNo := maxLine(urlNode.Line, srv.Line)
						exempt, exemptNote := lookupExemptionLines(exempts, lineNo, srv.Line)
						fp.Findings = append(fp.Findings, model.Finding{
							Fingerprint: policy.Fingerprint(policy.RuleHardeningAPISchema, relPath, fmt.Sprintf("openapi-http-server:%d:%s", idx, rawURL)),
							RuleID:      policy.RuleHardeningAPISchema,
							File:        relPath,
							Line:        lineNo,
							Message:     fmt.Sprintf("OpenAPI server URL %q uses cleartext HTTP on a non-localhost endpoint", rawURL),
							Remediation: "Use `https://` for all non-localhost OpenAPI `servers[].url` entries.",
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
	} else {
		hostVal, _ := yamlPlainStringScalar(yamlMappingValueExact(root, "host"))
		hostIsLocal := hostVal != "" && isLocalhostHost(hostVal)
		if schemes := yamlMappingValueExact(root, "schemes"); schemes != nil && schemes.Kind == yaml.SequenceNode {
			for _, elem := range schemes.Content {
				scNode := resolveYAMLAlias(elem)
				sc, ok := yamlPlainStringScalar(scNode)
				if !ok {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(sc)) {
				case "https":
					hasHTTPSServer = true
				case "http":
					if !hostIsLocal {
						hasWeakFinding = true
						fp.Hardening.HasWeakAPISchema = true
						lineNo := maxLine(scNode.Line, schemes.Line)
						exempt, exemptNote := lookupExemptionLines(exempts, lineNo, schemes.Line)
						fp.Findings = append(fp.Findings, model.Finding{
							Fingerprint: policy.Fingerprint(policy.RuleHardeningAPISchema, relPath, "swagger-http-scheme:"+hostVal),
							RuleID:      policy.RuleHardeningAPISchema,
							File:        relPath,
							Line:        lineNo,
							Message:     "Swagger 2.0 specification permits cleartext `http` scheme on a non-localhost endpoint",
							Remediation: "Restrict `schemes` to `[\"https\"]` for all non-localhost APIs.",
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
	}

	// 2. Auth and request body schema checks across paths.
	topSecNode := yamlMappingValueExact(root, "security")
	topHasSecurity := hasStrictOpenAPISecurity(topSecNode)

	pathsNode := yamlMappingValueExact(root, "paths")
	totalOps := 0
	stateChangingOps := 0
	allOpsHaveAuth := true
	allSchemasStrict := true

	if pathsNode != nil && pathsNode.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(pathsNode.Content); i += 2 {
			pathKeyNode := resolveYAMLAlias(pathsNode.Content[i])
			pathItem := resolveYAMLAlias(pathsNode.Content[i+1])
			if pathKeyNode == nil || pathKeyNode.Kind != yaml.ScalarNode || pathItem == nil || pathItem.Kind != yaml.MappingNode {
				continue
			}
			pathName := strings.TrimSpace(pathKeyNode.Value)
			if pathName == "" || strings.HasPrefix(pathName, "x-") {
				continue
			}

			for _, method := range openAPIAllMethods {
				if mNode := yamlMappingValue(pathItem, method); mNode != nil && mNode.Kind == yaml.MappingNode {
					totalOps++
				}
			}

			for _, method := range openAPIStateChangingMethods {
				opNode := yamlMappingValue(pathItem, method)
				if opNode == nil || opNode.Kind != yaml.MappingNode {
					continue
				}
				stateChangingOps++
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

func inspectOpenAPI3RequestBody(relPath string, root *yaml.Node, opLabel string, opLine int, reqBody *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) bool {
	reqBody = resolveOpenAPINodeRef(root, reqBody, make(map[string]bool), 0)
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
			param := resolveOpenAPINodeRef(root, elem, make(map[string]bool), 0)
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
		return "", 0, false
	}

	// Resolve local JSON Pointer $ref safely with cycle protection.
	if refNode := yamlMappingValueExact(schema, "$ref"); refNode != nil {
		if refStr, ok := yamlPlainStringScalar(refNode); ok && strings.HasPrefix(refStr, "#/") {
			if visitedRefs[refStr] {
				return "", 0, false
			}
			target := resolveLocalJSONPointer(root, refStr)
			if target == nil {
				return "", 0, false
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
	}

	// Empty schema `{}`.
	if len(schema.Content) == 0 {
		return "empty schema `{}` accepts arbitrary properties", schema.Line, true
	}

	// Composite combinators: allOf / oneOf / anyOf.
	hasCombinator := false
	for _, comb := range []string{"allOf", "oneOf", "anyOf"} {
		if seq := yamlMappingValueExact(schema, comb); seq != nil && seq.Kind == yaml.SequenceNode && len(seq.Content) > 0 {
			hasCombinator = true
			for _, elem := range seq.Content {
				if reason, line, weak := findWeakOpenAPISchema(root, elem, visitedRefs, activeNodes, depth+1); weak {
					return reason, line, true
				}
			}
		}
	}

	typeVal, hasType := yamlPlainStringScalar(yamlMappingValueExact(schema, "type"))
	typeLower := strings.ToLower(strings.TrimSpace(typeVal))
	propsNode := yamlMappingValueExact(schema, "properties")
	isObject := typeLower == "object" || (!hasType && propsNode != nil)

	if isObject {
		addProps := yamlMappingValueExact(schema, "additionalProperties")
		if addProps == nil {
			return "object schema omits `additionalProperties: false`", schema.Line, true
		}
		if b, ok := yamlPlainBoolScalar(addProps); !ok || b {
			return "object schema does not set `additionalProperties: false`", maxLine(addProps.Line, schema.Line), true
		}
		// Recursively verify nested object or empty schemas in `properties`.
		if propsNode != nil && propsNode.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(propsNode.Content); i += 2 {
				if reason, line, weak := findWeakOpenAPISchema(root, propsNode.Content[i+1], visitedRefs, activeNodes, depth+1); weak {
					return reason, line, true
				}
			}
		}
		return "", 0, false
	}

	if typeLower == "array" {
		if items := yamlMappingValueExact(schema, "items"); items != nil {
			return findWeakOpenAPISchema(root, items, visitedRefs, activeNodes, depth+1)
		}
		return "", 0, false
	}

	if !hasType && !hasCombinator && yamlMappingValueExact(schema, "enum") == nil && yamlMappingValueExact(schema, "const") == nil {
		// Unconstrained schema without type, combinator, or ref (e.g. only description/example).
		addProps := yamlMappingValueExact(schema, "additionalProperties")
		if b, ok := yamlPlainBoolScalar(addProps); !ok || b {
			return "untyped schema lacks explicit `type` and `additionalProperties: false`", schema.Line, true
		}
	}

	return "", 0, false
}

func resolveOpenAPINodeRef(root, node *yaml.Node, visited map[string]bool, depth int) *yaml.Node {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.MappingNode || depth > maxOpenAPISchemaDepth {
		return node
	}
	refNode := yamlMappingValueExact(node, "$ref")
	if refNode == nil {
		return node
	}
	refStr, ok := yamlPlainStringScalar(refNode)
	if !ok || !strings.HasPrefix(refStr, "#/") || visited[refStr] {
		return node
	}
	target := resolveLocalJSONPointer(root, refStr)
	if target == nil {
		return node
	}
	visited[refStr] = true
	return resolveOpenAPINodeRef(root, target, visited, depth+1)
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

// openAPIHasRequestBodySchema reports whether data is an OpenAPI/Swagger spec that
// defines at least one requestBody (OpenAPI 3) or in:body parameter (Swagger 2) with a schema
// on a state-changing operation. Used by remediation verification to prevent deleting requestBody
// to silence schema findings.
func openAPIHasRequestBodySchema(data []byte) bool {
	stripped := stripUTF8BOM(data)
	docs, err := parseYAMLDocuments(stripped)
	if err != nil {
		return false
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
		paths := yamlMappingValueExact(root, "paths")
		if paths == nil || paths.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(paths.Content); i += 2 {
			pathItem := resolveYAMLAlias(paths.Content[i+1])
			if pathItem == nil || pathItem.Kind != yaml.MappingNode {
				continue
			}
			for _, method := range openAPIStateChangingMethods {
				op := yamlMappingValue(pathItem, method)
				if op == nil || op.Kind != yaml.MappingNode {
					continue
				}
				if isOA3 {
					rb := resolveOpenAPINodeRef(root, yamlMappingValueExact(op, "requestBody"), make(map[string]bool), 0)
					content := yamlMappingValueExact(rb, "content")
					if content != nil && content.Kind == yaml.MappingNode {
						for j := 0; j+1 < len(content.Content); j += 2 {
							mt := resolveYAMLAlias(content.Content[j+1])
							if yamlMappingValueExact(mt, "schema") != nil {
								return true
							}
						}
					}
				} else {
					for _, holder := range []*yaml.Node{op, pathItem} {
						params := yamlMappingValueExact(holder, "parameters")
						if params == nil || params.Kind != yaml.SequenceNode {
							continue
						}
						for _, pe := range params.Content {
							p := resolveOpenAPINodeRef(root, pe, make(map[string]bool), 0)
							if inVal, ok := yamlPlainStringScalar(yamlMappingValueExact(p, "in")); ok && strings.EqualFold(inVal, "body") {
								if yamlMappingValueExact(p, "schema") != nil {
									return true
								}
							}
						}
					}
				}
			}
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
