package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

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
