package scanner

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// --- Traefik Pillar 1: WAF & Rate-Limiting (YAML & TOML) ---

type traefikCRDMiddlewareKey struct {
	Namespace string
	Name      string
}

type traefikCRDMiddlewareRef struct {
	Namespace string
	Name      string
}

type traefikHardeningRouter struct {
	Name           string
	Namespace      string
	Rule           string
	Service        string
	EntryPoints    []string
	IsCRDRoute     bool
	Line           int
	Middlewares    []string
	CRDMiddlewares []traefikCRDMiddlewareRef
}

type traefikIngressRouteEntry struct {
	Match          string
	Services       []string
	CRDMiddlewares []traefikCRDMiddlewareRef
}

type traefikIngressRouteSig struct {
	Namespace   string
	Name        string
	EntryPoints []string
	Routes      []traefikIngressRouteEntry
}

type traefikHardeningData struct {
	Routers                []traefikHardeningRouter
	IngressRoutes          []traefikIngressRouteSig
	DefinedMiddlewares     map[string]bool                  // dynamic http.middlewares name -> true
	RateLimitMiddleware    map[string]bool                  // dynamic http.middlewares name -> has rateLimit
	CRDDefinedMiddlewares  map[traefikCRDMiddlewareKey]bool // K8s Middleware CRD (ns, name) -> true
	CRDRateLimitMiddleware map[traefikCRDMiddlewareKey]bool // K8s Middleware CRD (ns, name) -> has rateLimit
	HasK8sIngress          bool                             // true when a K8s Ingress document is in the same YAML stream
}

func normalizeK8sNamespace(ns string) string {
	s := strings.ToLower(strings.TrimSpace(ns))
	if s == "" {
		return "default"
	}
	return s
}

func splitTraefikMiddlewareRef(raw string) (base, provider string, hasProvider, ok bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", "", false, false
	}
	at := strings.IndexByte(s, '@')
	if at < 0 {
		return s, "", false, true
	}
	if strings.IndexByte(s[at+1:], '@') >= 0 {
		return "", "", false, false
	}
	base = strings.TrimSpace(s[:at])
	provider = strings.TrimSpace(s[at+1:])
	if base == "" || provider == "" {
		return "", "", false, false
	}
	return base, provider, true, true
}

func normalizeTraefikRule(raw string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(raw)), " ")
}

func normalizeTraefikService(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

func normalizeTraefikEntryPoints(eps []string) []string {
	if len(eps) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(eps))
	out := make([]string, 0, len(eps))
	for _, ep := range eps {
		norm := strings.ToLower(strings.TrimSpace(ep))
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	sort.Strings(out)
	return out
}

func yamlScalarText(node *yaml.Node) string {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode || isYAMLNullScalar(node) {
		return ""
	}
	return strings.TrimSpace(node.Value)
}

func extractTraefikYAMLStringList(node *yaml.Node) []string {
	if node == nil {
		return nil
	}
	if seq, ok := yamlPlainStringSlice(node); ok {
		return seq
	}
	if s, ok := yamlPlainStringScalar(node); ok && s != "" {
		return []string{s}
	}
	return nil
}

func traefikYAMLRateLimitIsActive(rl *yaml.Node) bool {
	rl = resolveYAMLAlias(rl)
	if rl == nil || rl.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(rl) {
		return false
	}
	avgNode := yamlMappingValue(rl, "average")
	if avgNode == nil {
		return false
	}
	avg, ok := yamlPlainIntScalar(avgNode)
	return ok && avg > 0
}

func extractTraefikYAMLData(docs []*yaml.Node) (traefikHardeningData, bool) {
	data := traefikHardeningData{
		DefinedMiddlewares:     make(map[string]bool),
		RateLimitMiddleware:    make(map[string]bool),
		CRDDefinedMiddlewares:  make(map[traefikCRDMiddlewareKey]bool),
		CRDRateLimitMiddleware: make(map[traefikCRDMiddlewareKey]bool),
	}
	allowPositive := true
	seenDynamicDoc := false

	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		if yamlNodeHasDuplicateKeys(root) {
			allowPositive = false
		}
		kindVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "kind"))
		apiVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "apiVersion"))
		kindLower := strings.ToLower(strings.TrimSpace(kindVal))
		apiLower := strings.ToLower(strings.TrimSpace(apiVal))
		if kindLower == "ingress" {
			data.HasK8sIngress = true
		}

		// Traefik Kubernetes CRDs: Middleware and IngressRoute.
		if strings.Contains(apiLower, "traefik") {
			switch kindLower {
			case "middleware":
				name := strings.ToLower(strings.TrimSpace(k8sMetadataName(root, "")))
				if name != "" {
					meta := yamlMappingValue(root, "metadata")
					ns, _ := yamlPlainStringScalar(yamlMappingValue(meta, "namespace"))
					key := traefikCRDMiddlewareKey{
						Namespace: normalizeK8sNamespace(ns),
						Name:      name,
					}
					data.CRDDefinedMiddlewares[key] = true
					spec := yamlMappingValue(root, "spec")
					if !yamlNodeHasDuplicateKeys(root) && spec != nil && spec.Kind == yaml.MappingNode &&
						traefikYAMLRateLimitIsActive(yamlMappingValue(spec, "rateLimit")) {
						data.CRDRateLimitMiddleware[key] = true
					} else {
						delete(data.CRDRateLimitMiddleware, key)
					}
				}
			case "ingressroute":
				meta := yamlMappingValue(root, "metadata")
				spec := yamlMappingValue(root, "spec")
				baseName := k8sMetadataName(root, "ingressroute")
				ns, _ := yamlPlainStringScalar(yamlMappingValue(meta, "namespace"))
				routeNS := normalizeK8sNamespace(ns)
				irEntryPoints := normalizeTraefikEntryPoints(extractTraefikYAMLStringList(yamlMappingValue(spec, "entryPoints")))
				irSig := traefikIngressRouteSig{
					Namespace:   routeNS,
					Name:        strings.ToLower(strings.TrimSpace(baseName)),
					EntryPoints: irEntryPoints,
				}
				routes := yamlMappingValue(spec, "routes")
				if routes != nil && routes.Kind == yaml.SequenceNode {
					for idx, elem := range routes.Content {
						rNode := resolveYAMLAlias(elem)
						if rNode == nil || rNode.Kind != yaml.MappingNode {
							continue
						}
						var crdMWs []traefikCRDMiddlewareRef
						if mwNode := yamlMappingValue(rNode, "middlewares"); mwNode != nil && mwNode.Kind == yaml.SequenceNode {
							for _, mwElem := range mwNode.Content {
								mwMap := resolveYAMLAlias(mwElem)
								if mwMap == nil || mwMap.Kind != yaml.MappingNode {
									continue
								}
								if mwName, ok := yamlPlainStringScalar(yamlMappingValue(mwMap, "name")); ok && strings.TrimSpace(mwName) != "" {
									mwNS, _ := yamlPlainStringScalar(yamlMappingValue(mwMap, "namespace"))
									refNS := routeNS
									if trimmedNS := strings.ToLower(strings.TrimSpace(mwNS)); trimmedNS != "" {
										refNS = trimmedNS
									}
									crdMWs = append(crdMWs, traefikCRDMiddlewareRef{
										Namespace: refNS,
										Name:      strings.TrimSpace(mwName),
									})
								}
							}
						}
						matchVal, _ := yamlPlainStringScalar(yamlMappingValue(rNode, "match"))
						var svcSpecs []string
						if svcNode := yamlMappingValue(rNode, "services"); svcNode != nil && svcNode.Kind == yaml.SequenceNode {
							for _, sElem := range svcNode.Content {
								sMap := resolveYAMLAlias(sElem)
								if sMap == nil || sMap.Kind != yaml.MappingNode {
									continue
								}
								sName := strings.ToLower(yamlScalarText(yamlMappingValue(sMap, "name")))
								sPort := strings.ToLower(yamlScalarText(yamlMappingValue(sMap, "port")))
								sNS := strings.ToLower(yamlScalarText(yamlMappingValue(sMap, "namespace")))
								sKind := strings.ToLower(yamlScalarText(yamlMappingValue(sMap, "kind")))
								sScheme := strings.ToLower(yamlScalarText(yamlMappingValue(sMap, "scheme")))
								svcSpecs = append(svcSpecs, fmt.Sprintf("%s|%s|%s|%s|%s", sName, sPort, sNS, sKind, sScheme))
							}
						}
						sort.Strings(svcSpecs)
						irSig.Routes = append(irSig.Routes, traefikIngressRouteEntry{
							Match:          normalizeTraefikRule(matchVal),
							Services:       svcSpecs,
							CRDMiddlewares: crdMWs,
						})
						data.Routers = append(data.Routers, traefikHardeningRouter{
							Name:           fmt.Sprintf("%s[%d]", baseName, idx),
							Namespace:      routeNS,
							Rule:           matchVal,
							EntryPoints:    irEntryPoints,
							IsCRDRoute:     true,
							Line:           maxLine(rNode.Line, root.Line),
							CRDMiddlewares: crdMWs,
						})
					}
				}
				data.IngressRoutes = append(data.IngressRoutes, irSig)
			}
			continue
		}

		// Skip non-Traefik Kubernetes manifests (Ingress, Deployment, etc.) before dynamic file-provider parsing.
		if apiLower != "" && kindLower != "" {
			continue
		}
		// Traefik's file provider loads only the first YAML document; ignore subsequent dynamic docs
		// so trailing `---` documents cannot override a disabled/zero rateLimit in doc 1.
		if seenDynamicDoc {
			continue
		}
		seenDynamicDoc = true

		// Traefik dynamic YAML config: http.routers and http.middlewares.
		// Walk every `http` and `middlewares` occurrence so duplicate keys cannot mask overrides.
		seenMWInDoc := make(map[string]bool)
		dupMWInDoc := make(map[string]bool)
		for hi := 0; hi+1 < len(root.Content); hi += 2 {
			hk := resolveYAMLAlias(root.Content[hi])
			httpNode := resolveYAMLAlias(root.Content[hi+1])
			if hk == nil || hk.Kind != yaml.ScalarNode || !strings.EqualFold(strings.TrimSpace(hk.Value), "http") ||
				httpNode == nil || httpNode.Kind != yaml.MappingNode {
				continue
			}
			for mi := 0; mi+1 < len(httpNode.Content); mi += 2 {
				sectionK := resolveYAMLAlias(httpNode.Content[mi])
				sectionV := resolveYAMLAlias(httpNode.Content[mi+1])
				if sectionK == nil || sectionK.Kind != yaml.ScalarNode || sectionV == nil || sectionV.Kind != yaml.MappingNode {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(sectionK.Value)) {
				case "middlewares":
					for i := 0; i+1 < len(sectionV.Content); i += 2 {
						mk := resolveYAMLAlias(sectionV.Content[i])
						mv := resolveYAMLAlias(sectionV.Content[i+1])
						if mk == nil || mk.Kind != yaml.ScalarNode {
							continue
						}
						mwName := strings.ToLower(strings.TrimSpace(mk.Value))
						if mwName == "" {
							continue
						}
						data.DefinedMiddlewares[mwName] = true
						if seenMWInDoc[mwName] {
							// Duplicate middleware key within the same document fails closed regardless of order.
							dupMWInDoc[mwName] = true
							delete(data.RateLimitMiddleware, mwName)
							continue
						}
						seenMWInDoc[mwName] = true
						if !dupMWInDoc[mwName] && mv != nil && mv.Kind == yaml.MappingNode &&
							traefikYAMLRateLimitIsActive(yamlMappingValue(mv, "rateLimit")) {
							data.RateLimitMiddleware[mwName] = true
						} else {
							delete(data.RateLimitMiddleware, mwName)
						}
					}
				case "routers":
					for i := 0; i+1 < len(sectionV.Content); i += 2 {
						rk := resolveYAMLAlias(sectionV.Content[i])
						rv := resolveYAMLAlias(sectionV.Content[i+1])
						if rk == nil || rk.Kind != yaml.ScalarNode || rv == nil || rv.Kind != yaml.MappingNode {
							continue
						}
						rName := strings.TrimSpace(rk.Value)
						if rName == "" {
							continue
						}
						mws := extractTraefikYAMLStringList(yamlMappingValue(rv, "middlewares"))
						ruleVal, _ := yamlPlainStringScalar(yamlMappingValue(rv, "rule"))
						svcVal, _ := yamlPlainStringScalar(yamlMappingValue(rv, "service"))
						eps := normalizeTraefikEntryPoints(extractTraefikYAMLStringList(yamlMappingValue(rv, "entryPoints")))
						data.Routers = append(data.Routers, traefikHardeningRouter{
							Name:        rName,
							Rule:        ruleVal,
							Service:     svcVal,
							EntryPoints: eps,
							Line:        maxLine(rk.Line, rv.Line),
							Middlewares: mws,
						})
					}
				}
			}
		}
	}
	return data, allowPositive
}

func scanTraefikYAMLEdgeHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	data, allowPositive := extractTraefikYAMLData(docs)
	evalTraefikHardeningData(relPath, data, allowPositive, exempts, fp, isTest)
}

func isTraefikHardeningTOML(relPath string, data []byte) bool {
	if isTraefikTOML(relPath, data) {
		return true
	}
	base := strings.ToLower(filepath.Base(relPath))
	if strings.ToLower(filepath.Ext(relPath)) != ".toml" || base == "cargo.toml" || base == "pyproject.toml" {
		return false
	}
	src := string(stripUTF8BOM(data))
	for _, rawLine := range strings.Split(src, "\n") {
		trimmed := strings.ToLower(strings.TrimSpace(stripHashCommentOutsideQuotes(rawLine)))
		if strings.HasPrefix(trimmed, "[http.routers") || strings.HasPrefix(trimmed, "[http.middlewares") {
			return true
		}
	}
	return false
}

func parseTOMLPositiveInt(val tomlValue) bool {
	if val.kind != tomlOther {
		return false
	}
	s := strings.TrimSpace(val.str)
	if s == "" || !isValidTOMLNumber(s) {
		return false
	}
	if strings.ContainsAny(s, ".eE") || strings.Contains(strings.ToLower(s), "inf") || strings.Contains(strings.ToLower(s), "nan") {
		return false
	}
	cleaned := strings.ReplaceAll(s, "_", "")
	v, err := strconv.ParseInt(cleaned, 0, 64)
	return err == nil && v > 0
}

func parseHardeningTOMLValue(p *tomlParser, depth int) (tomlValue, bool) {
	if depth > maxProxyYAMLDepth || p.pos >= len(p.src) {
		return tomlValue{}, false
	}
	valLine := p.line
	switch p.src[p.pos] {
	case '"':
		s, ok := p.parseBasicString()
		if !ok {
			return tomlValue{}, false
		}
		return tomlValue{kind: tomlString, str: s, line: valLine}, true
	case '\'':
		s, ok := p.parseLiteralString()
		if !ok {
			return tomlValue{}, false
		}
		return tomlValue{kind: tomlString, str: s, line: valLine}, true
	case '[':
		return p.parseArray(depth + 1)
	case '{':
		return parseHardeningTOMLInlineTable(p, depth+1)
	default:
		start := p.pos
		for p.pos < len(p.src) {
			c := p.src[p.pos]
			if c == '\n' || c == '\r' || c == '#' || c == ',' || c == ']' || c == '}' {
				break
			}
			p.pos++
		}
		raw := strings.TrimSpace(p.src[start:p.pos])
		if !isValidTOMLBareScalar(raw) {
			return tomlValue{}, false
		}
		return tomlValue{kind: tomlOther, str: raw, line: valLine}, true
	}
}

func parseHardeningTOMLInlineTable(p *tomlParser, depth int) (tomlValue, bool) {
	valLine := p.line
	p.pos++ // consume '{'
	var entries []tomlKV
	seen := map[string]bool{}
	for p.pos < len(p.src) {
		p.skipHorizontalWS()
		if p.pos >= len(p.src) {
			return tomlValue{}, false
		}
		if p.src[p.pos] == '}' {
			p.pos++
			return tomlValue{kind: tomlInlineTable, table: entries, line: valLine}, true
		}
		kLine := p.line
		keyParts, ok := p.parseKey()
		if !ok {
			return tomlValue{}, false
		}
		p.skipHorizontalWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '=' {
			return tomlValue{}, false
		}
		p.pos++
		p.skipHorizontalWS()
		v, ok := parseHardeningTOMLValue(p, depth)
		if !ok {
			return tomlValue{}, false
		}
		inlineKey := strings.Join(keyParts, "\x00")
		if seen[inlineKey] {
			p.ok = false
		}
		seen[inlineKey] = true
		entries = append(entries, tomlKV{key: keyParts, keyLine: kLine, val: v})
		p.skipHorizontalWS()
		if p.pos >= len(p.src) {
			return tomlValue{}, false
		}
		if p.src[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.src[p.pos] == '}' {
			p.pos++
			return tomlValue{kind: tomlInlineTable, table: entries, line: valLine}, true
		}
		return tomlValue{}, false
	}
	return tomlValue{}, false
}

func parseTraefikHardeningTOML(data []byte) (traefikHardeningData, bool) {
	p := &tomlParser{
		src:  string(stripUTF8BOM(data)),
		pos:  0,
		line: 1,
		ok:   true,
	}
	out := traefikHardeningData{
		DefinedMiddlewares:  make(map[string]bool),
		RateLimitMiddleware: make(map[string]bool),
	}
	routerIdx := make(map[string]int)
	var (
		currentTable     []string
		seenTables       = map[string]bool{}
		seenKeys         = map[string]bool{}
		arrayTableCounts = map[string]int{}
	)

	canonicalPath := func(parts []string) string {
		var b strings.Builder
		for i, part := range parts {
			if i > 0 {
				b.WriteByte(0)
			}
			b.WriteString(part)
			if cnt, ok := arrayTableCounts[b.String()]; ok {
				b.WriteByte('#')
				b.WriteString(strconv.Itoa(cnt))
			}
		}
		return b.String()
	}

	ensureRouter := func(name string, lineNo int) int {
		if idx, ok := routerIdx[name]; ok {
			return idx
		}
		routerIdx[name] = len(out.Routers)
		out.Routers = append(out.Routers, traefikHardeningRouter{Name: name, Line: lineNo})
		return routerIdx[name]
	}

	var recordKV func(fullPath []string, keyLine int, val tomlValue)
	recordKV = func(fullPath []string, keyLine int, val tomlValue) {
		keyPath := canonicalPath(fullPath)
		if seenKeys[keyPath] {
			p.ok = false
		}
		seenKeys[keyPath] = true

		if len(fullPath) >= 3 && strings.EqualFold(fullPath[0], "http") && strings.EqualFold(fullPath[1], "middlewares") {
			out.DefinedMiddlewares[strings.ToLower(fullPath[2])] = true
		}

		if val.kind == tomlInlineTable {
			for _, item := range val.table {
				nested := make([]string, 0, len(fullPath)+len(item.key))
				nested = append(nested, fullPath...)
				nested = append(nested, item.key...)
				recordKV(nested, item.keyLine, item.val)
			}
			return
		}
		if len(fullPath) < 4 || !strings.EqualFold(fullPath[0], "http") {
			return
		}
		switch strings.ToLower(fullPath[1]) {
		case "routers":
			rName := fullPath[2]
			idx := ensureRouter(rName, keyLine)
			if len(fullPath) != 4 {
				return
			}
			switch strings.ToLower(fullPath[3]) {
			case "middlewares":
				switch val.kind {
				case tomlStringArray:
					out.Routers[idx].Middlewares = append(out.Routers[idx].Middlewares, val.arr...)
				case tomlString:
					if trimmed := strings.TrimSpace(val.str); trimmed != "" {
						out.Routers[idx].Middlewares = append(out.Routers[idx].Middlewares, trimmed)
					}
				case tomlOther, tomlInlineTable:
				}
			case "rule":
				if val.kind == tomlString {
					out.Routers[idx].Rule = val.str
				}
			case "service":
				if val.kind == tomlString {
					out.Routers[idx].Service = val.str
				}
			case "entrypoints":
				switch val.kind {
				case tomlStringArray:
					out.Routers[idx].EntryPoints = append(out.Routers[idx].EntryPoints, val.arr...)
				case tomlString:
					if trimmed := strings.TrimSpace(val.str); trimmed != "" {
						out.Routers[idx].EntryPoints = append(out.Routers[idx].EntryPoints, trimmed)
					}
				case tomlOther, tomlInlineTable:
				}
			}
		case "middlewares":
			mwName := strings.ToLower(fullPath[2])
			out.DefinedMiddlewares[mwName] = true
			if len(fullPath) == 5 && strings.EqualFold(fullPath[3], "ratelimit") && strings.EqualFold(fullPath[4], "average") {
				if parseTOMLPositiveInt(val) {
					out.RateLimitMiddleware[mwName] = true
				} else {
					delete(out.RateLimitMiddleware, mwName)
				}
			}
		}
	}

	for p.pos < len(p.src) {
		skipTOMLWSAndComments(p)
		if p.pos >= len(p.src) {
			break
		}
		startPos := p.pos
		if p.src[p.pos] == '[' {
			headerLine := p.line
			header, isArrayTable, headerOK := p.parseTableHeader()
			if !headerOK {
				p.ok = false
				p.skipToEOL()
				continue
			}
			if isArrayTable {
				var prefix strings.Builder
				for i, part := range header {
					if i > 0 {
						prefix.WriteByte(0)
					}
					prefix.WriteString(part)
					if i < len(header)-1 {
						if cnt, ok := arrayTableCounts[prefix.String()]; ok {
							prefix.WriteByte('#')
							prefix.WriteString(strconv.Itoa(cnt))
						}
					}
				}
				arrayTableCounts[prefix.String()]++
			} else {
				tableKey := canonicalPath(header)
				if seenTables[tableKey] {
					p.ok = false
				}
				seenTables[tableKey] = true
			}
			currentTable = header
			if len(header) >= 3 && strings.EqualFold(header[0], "http") {
				switch strings.ToLower(header[1]) {
				case "routers":
					ensureRouter(header[2], headerLine)
				case "middlewares":
					mwName := strings.ToLower(header[2])
					out.DefinedMiddlewares[mwName] = true
				}
			}
			continue
		}

		keyLine := p.line
		keyParts, keyOK := p.parseKey()
		if !keyOK {
			p.ok = false
			p.skipToEOL()
			continue
		}
		p.skipHorizontalWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '=' {
			p.ok = false
			p.skipToEOL()
			continue
		}
		p.pos++
		p.skipHorizontalWS()
		val, valOK := parseHardeningTOMLValue(p, 0)
		if !valOK {
			p.ok = false
			p.skipToEOL()
			continue
		}
		p.skipHorizontalWS()
		if p.pos < len(p.src) && p.src[p.pos] == '#' {
			p.skipComment()
		}
		if p.pos < len(p.src) && p.src[p.pos] != '\n' && p.src[p.pos] != '\r' {
			p.ok = false
			p.skipToEOL()
			continue
		}
		fullPath := make([]string, 0, len(currentTable)+len(keyParts))
		fullPath = append(fullPath, currentTable...)
		fullPath = append(fullPath, keyParts...)
		recordKV(fullPath, keyLine, val)

		if p.pos == startPos {
			p.ok = false
			p.skipToEOL()
		}
	}
	for i := range out.Routers {
		out.Routers[i].EntryPoints = normalizeTraefikEntryPoints(out.Routers[i].EntryPoints)
	}
	return out, p.ok
}

func scanTraefikTOMLEdgeHardening(relPath string, data []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	parsed, parseOK := parseTraefikHardeningTOML(data)
	evalTraefikHardeningData(relPath, parsed, parseOK, exempts, fp, isTest)
}

func traefikRouterIsProtected(r traefikHardeningRouter, data traefikHardeningData) bool {
	if r.IsCRDRoute {
		for _, ref := range r.CRDMiddlewares {
			base, provider, hasProvider, ok := splitTraefikMiddlewareRef(ref.Name)
			if !ok {
				continue
			}
			if hasProvider && provider != "kubernetescrd" {
				continue
			}
			key := traefikCRDMiddlewareKey{
				Namespace: normalizeK8sNamespace(ref.Namespace),
				Name:      base,
			}
			if data.CRDRateLimitMiddleware[key] {
				return true
			}
		}
		return false
	}

	for _, mwRef := range r.Middlewares {
		mwBase, provider, hasProvider, ok := splitTraefikMiddlewareRef(mwRef)
		if !ok {
			continue
		}
		// Dynamic config file middlewares belong to the Traefik `file` provider; reject mismatched providers.
		if hasProvider && provider != "file" {
			continue
		}
		if data.DefinedMiddlewares[mwBase] {
			if data.RateLimitMiddleware[mwBase] {
				return true
			}
			continue
		}
		if isTraefikRateLimitOrWAFMiddlewareName(mwBase) {
			return true
		}
	}
	return false
}

// isTraefikRateLimitOrWAFMiddlewareName matches external/undefined Traefik file-provider
// middleware references only on exact delimited rate-limit/WAF tokens while rejecting
// negated or deceptive names such as "nowaf-headers", "no-waf", or "disable-ratelimit".
func isTraefikRateLimitOrWAFMiddlewareName(mwBase string) bool {
	tokens := strings.FieldsFunc(strings.ToLower(strings.TrimSpace(mwBase)), func(r rune) bool {
		return r == '-' || r == '_' || r == '/' || r == '.'
	})
	if len(tokens) == 0 {
		return false
	}
	for _, tok := range tokens {
		switch tok {
		case "no", "non", "un", "not", "disable", "disabled", "without", "skip", "bypass", "off", "none":
			return false
		}
	}
	for i, tok := range tokens {
		switch tok {
		case "ratelimit", "ratelimiter", "throttle", "throttling", "waf", "coraza", "modsecurity", "crowdsec":
			return true
		case "rate":
			if i+1 < len(tokens) {
				next := tokens[i+1]
				if next == "limit" || next == "limiter" || next == "limiting" {
					return true
				}
			}
		}
	}
	return false
}

func evalTraefikHardeningData(relPath string, data traefikHardeningData, allowPositive bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	if len(data.Routers) == 0 {
		if allowPositive && !data.HasK8sIngress {
			if len(data.RateLimitMiddleware) > 0 {
				names := sortedMapKeys(data.RateLimitMiddleware)
				for _, mwName := range names {
					fp.Hardening.AddWAFControl("traefik-ratelimit:middleware:" + mwName)
				}
			}
			if len(data.CRDRateLimitMiddleware) > 0 {
				keys := make([]string, 0, len(data.CRDRateLimitMiddleware))
				for k := range data.CRDRateLimitMiddleware {
					keys = append(keys, fmt.Sprintf("traefik-ratelimit:crd-middleware:%s/%s", k.Namespace, k.Name))
				}
				sort.Strings(keys)
				for _, ck := range keys {
					fp.Hardening.AddWAFControl(ck)
				}
			}
		}
		return
	}
	for _, r := range data.Routers {
		if traefikRouterIsProtected(r, data) {
			if allowPositive {
				if r.IsCRDRoute {
					fp.Hardening.AddWAFControl(fmt.Sprintf("traefik-ratelimit:ingressroute:%s/%s", normalizeK8sNamespace(r.Namespace), strings.ToLower(strings.TrimSpace(r.Name))))
				} else {
					fp.Hardening.AddWAFControl("traefik-ratelimit:router:" + strings.ToLower(strings.TrimSpace(r.Name)))
				}
			}
			continue
		}

		fp.Hardening.HasMissingWAFOrRateLimit = true
		lineNo := maxLine(r.Line, 1)
		exempt, exemptNote := exempts.lookup(lineNo)
		safeName := sanitizeFindingText(r.Name)
		fpKey := "traefik-router-ratelimit:" + safeName
		if r.IsCRDRoute {
			fpKey = fmt.Sprintf("traefik-router-ratelimit:%s/%s", normalizeK8sNamespace(r.Namespace), safeName)
		}
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fpKey),
			RuleID:      policy.RuleHardeningWAF,
			File:        relPath,
			Line:        lineNo,
			Message:     fmt.Sprintf("Traefik HTTP router %q lacks a `rateLimit` middleware", safeName),
			Remediation: "Define a `rateLimit` middleware with a positive `average > 0` under `http.middlewares` (or a Traefik `Middleware` CRD) and attach it to the router's `middlewares` list.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

// --- Kubernetes Ingress Pillar 1: WAF & Rate-Limiting ---

type k8sTraefikMiddlewareSpec struct {
	namespace    string
	name         string
	hasRateLimit bool
	hasAuth      bool
}

func traefikYAMLAuthSectionHasCredentials(node *yaml.Node, isCRD bool) bool {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(node) {
		return false
	}
	if secret, ok := yamlPlainStringScalar(yamlMappingValue(node, "secret")); ok && strings.TrimSpace(secret) != "" {
		return true
	}
	// Traefik K8s Middleware CRDs only support `secret` for basicAuth/digestAuth (never `users`/`usersFile`).
	if isCRD {
		return false
	}
	if uf, ok := yamlPlainStringScalar(yamlMappingValue(node, "usersFile")); ok && strings.TrimSpace(uf) != "" {
		return true
	}
	if users, ok := yamlPlainStringSlice(yamlMappingValue(node, "users")); ok {
		for _, u := range users {
			if strings.TrimSpace(u) != "" {
				return true
			}
		}
	}
	return false
}

func traefikYAMLAuthIsActive(spec *yaml.Node, isCRD bool) bool {
	spec = resolveYAMLAlias(spec)
	if spec == nil || spec.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(spec) {
		return false
	}
	if fa := resolveYAMLAlias(yamlMappingValue(spec, "forwardAuth")); fa != nil && fa.Kind == yaml.MappingNode && !yamlNodeHasDuplicateKeys(fa) {
		if addr, ok := yamlPlainStringScalar(yamlMappingValue(fa, "address")); ok && strings.TrimSpace(addr) != "" {
			return true
		}
	}
	if traefikYAMLAuthSectionHasCredentials(yamlMappingValue(spec, "basicAuth"), isCRD) {
		return true
	}
	if traefikYAMLAuthSectionHasCredentials(yamlMappingValue(spec, "digestAuth"), isCRD) {
		return true
	}
	return false
}

func collectK8sTraefikMiddlewares(docs []*yaml.Node) []k8sTraefikMiddlewareSpec {
	var out []k8sTraefikMiddlewareSpec
	idxByKey := make(map[traefikCRDMiddlewareKey]int)
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		apiVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "apiVersion"))
		kindVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "kind"))
		if !strings.Contains(strings.ToLower(apiVal), "traefik") || !strings.EqualFold(kindVal, "Middleware") {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(k8sMetadataName(root, "")))
		if name == "" {
			continue
		}
		meta := yamlMappingValue(root, "metadata")
		ns, _ := yamlPlainStringScalar(yamlMappingValue(meta, "namespace"))
		normNS := normalizeK8sNamespace(ns)
		key := traefikCRDMiddlewareKey{Namespace: normNS, Name: name}

		entry := k8sTraefikMiddlewareSpec{
			namespace: normNS,
			name:      name,
		}
		if !yamlNodeHasDuplicateKeys(root) {
			spec := yamlMappingValue(root, "spec")
			entry.hasRateLimit = spec != nil && spec.Kind == yaml.MappingNode && traefikYAMLRateLimitIsActive(yamlMappingValue(spec, "rateLimit"))
			entry.hasAuth = traefikYAMLAuthIsActive(spec, true)
		}
		if idx, exists := idxByKey[key]; exists {
			out[idx] = entry
		} else {
			idxByKey[key] = len(out)
			out = append(out, entry)
		}
	}
	return out
}

func resolveK8sTraefikMiddlewareAnnotation(annVal, ingressNS string, mws []k8sTraefikMiddlewareSpec, want func(k8sTraefikMiddlewareSpec) bool) bool {
	if len(mws) == 0 || strings.TrimSpace(annVal) == "" {
		return false
	}
	ingNS := normalizeK8sNamespace(ingressNS)
	for _, rawRef := range strings.Split(annVal, ",") {
		base, provider, hasProvider, ok := splitTraefikMiddlewareRef(rawRef)
		if !ok {
			continue
		}
		// K8s Ingress annotations targeting Middleware CRDs accept only `@kubernetescrd` or an omitted provider.
		if hasProvider && provider != "kubernetescrd" {
			continue
		}
		for _, mw := range mws {
			if !want(mw) {
				continue
			}
			mwNS := normalizeK8sNamespace(mw.namespace)
			if strings.HasPrefix(base, mwNS+"-") && strings.TrimPrefix(base, mwNS+"-") == mw.name {
				return true
			}
			if mwNS == ingNS && base == mw.name {
				return true
			}
		}
	}
	return false
}

func mapK8sIngressClassController(controller string) string {
	switch strings.ToLower(strings.TrimSpace(controller)) {
	case "ingress.k8s.aws/alb":
		return "alb"
	case "k8s.io/ingress-nginx":
		return "nginx"
	case "haproxy.org/ingress-controller", "haproxy.org/ingress-controller/haproxy":
		return "haproxy"
	case "traefik.io/ingress-controller":
		return "traefik"
	case "k8s.io/ingress-gce":
		return "gce"
	default:
		return "unknown"
	}
}

func collectK8sIngressClasses(docs []*yaml.Node) map[string]string {
	var out map[string]string
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		kindVal, ok := yamlPlainStringScalar(yamlMappingValue(root, "kind"))
		if !ok || !strings.EqualFold(strings.TrimSpace(kindVal), "IngressClass") {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(k8sMetadataName(root, "")))
		if name == "" {
			continue
		}
		mapped := "unknown"
		if !yamlNodeHasDuplicateKeys(root) {
			spec := yamlMappingValue(root, "spec")
			if ctrlVal, okCtrl := yamlPlainStringScalar(yamlMappingValue(spec, "controller")); okCtrl {
				mapped = mapK8sIngressClassController(ctrlVal)
			}
		}
		if out == nil {
			out = make(map[string]string)
		}
		if existing, exists := out[name]; exists && existing != mapped {
			out[name] = "unknown"
			continue
		}
		out[name] = mapped
	}
	return out
}

func k8sIngressController(meta, spec *yaml.Node, ingressClasses map[string]string) string {
	var cls string
	if spec != nil {
		if v, ok := yamlPlainStringScalar(yamlMappingValue(spec, "ingressClassName")); ok && strings.TrimSpace(v) != "" {
			cls = strings.ToLower(strings.TrimSpace(v))
		}
	}
	if cls == "" && meta != nil {
		anns := yamlMappingValue(meta, "annotations")
		if v, ok := yamlPlainStringScalar(yamlMappingValue(anns, "kubernetes.io/ingress.class")); ok && strings.TrimSpace(v) != "" {
			cls = strings.ToLower(strings.TrimSpace(v))
		}
	}
	if cls == "" {
		return "unknown"
	}
	if ingressClasses != nil {
		if mapped, found := ingressClasses[cls]; found {
			return mapped
		}
	}
	switch cls {
	case "alb", "aws-alb":
		return "alb"
	case "nginx", "ingress-nginx":
		return "nginx"
	case "haproxy", "haproxy-ingress":
		return "haproxy"
	case "traefik":
		return "traefik"
	case "gce", "gce-internal":
		return "gce"
	default:
		return "unknown"
	}
}

func k8sIngressUsesALBController(root *yaml.Node, ingressClasses map[string]string) bool {
	return k8sIngressController(yamlMappingValue(root, "metadata"), yamlMappingValue(root, "spec"), ingressClasses) == "alb"
}

func k8sIngressIsInternalALB(root, anns *yaml.Node, ingressClasses map[string]string) bool {
	if anns == nil || anns.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(anns) {
		return false
	}
	scheme, hasScheme := yamlPlainStringScalar(yamlMappingValue(anns, "alb.ingress.kubernetes.io/scheme"))
	if !hasScheme || !strings.EqualFold(strings.TrimSpace(scheme), "internal") {
		return false
	}
	return k8sIngressUsesALBController(root, ingressClasses)
}

func k8sIngressHasWAFProtection(root, anns *yaml.Node, ingNS string, traefikMWs []k8sTraefikMiddlewareSpec, ingressClasses map[string]string) bool {
	if anns == nil || anns.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(anns) {
		return false
	}
	ctrl := k8sIngressController(yamlMappingValue(root, "metadata"), yamlMappingValue(root, "spec"), ingressClasses)
	if ctrl == "unknown" {
		return false
	}
	for i := 0; i+1 < len(anns.Content); i += 2 {
		k := resolveYAMLAlias(anns.Content[i])
		v := resolveYAMLAlias(anns.Content[i+1])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		val, hasVal := yamlPlainStringScalar(v)
		if !hasVal || strings.TrimSpace(val) == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k.Value)) {
		case "nginx.ingress.kubernetes.io/limit-rps",
			"nginx.ingress.kubernetes.io/limit-rpm",
			"nginx.ingress.kubernetes.io/limit-connections":
			if ctrl == "nginx" && parseStrictlyPositiveInt(val) {
				return true
			}
		case "nginx.ingress.kubernetes.io/enable-modsecurity":
			if ctrl == "nginx" && nginxModSecurityEnforced(anns) {
				return true
			}
		case "haproxy.org/rate-limit-requests":
			if ctrl == "haproxy" && parseStrictlyPositiveInt(val) {
				return true
			}
		case "alb.ingress.kubernetes.io/wafv2-acl-arn":
			if ctrl == "alb" && isValidAWSWAFv2ACLARN(val) {
				return true
			}
		case "alb.ingress.kubernetes.io/waf-acl-id":
			if ctrl == "alb" && isValidAWSWAFClassicACLID(val) {
				return true
			}
		case "traefik.ingress.kubernetes.io/router.middlewares":
			if ctrl == "traefik" && resolveK8sTraefikMiddlewareAnnotation(val, ingNS, traefikMWs, func(mw k8sTraefikMiddlewareSpec) bool {
				return mw.hasRateLimit
			}) {
				return true
			}
		}
	}
	return false
}

// nginxModSecurityEnforced requires ingress-nginx ModSecurity to be actively blocking
// (not default DetectionOnly with empty rules): enable-modsecurity="true", an active
// uncommented `SecRuleEngine On` in modsecurity-snippet, AND a rule set via either
// enable-owasp-core-rules="true" or SecRule/Include directives in modsecurity-snippet.
func nginxModSecurityEnforced(anns *yaml.Node) bool {
	if anns == nil || anns.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(anns) {
		return false
	}
	var enabled bool
	var owaspEnabled bool
	var snippet string
	for i := 0; i+1 < len(anns.Content); i += 2 {
		k := resolveYAMLAlias(anns.Content[i])
		v := resolveYAMLAlias(anns.Content[i+1])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		val, ok := yamlPlainStringScalar(v)
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k.Value)) {
		case "nginx.ingress.kubernetes.io/enable-modsecurity":
			enabled = strings.EqualFold(strings.TrimSpace(val), "true")
		case "nginx.ingress.kubernetes.io/enable-owasp-core-rules":
			owaspEnabled = strings.EqualFold(strings.TrimSpace(val), "true")
		case "nginx.ingress.kubernetes.io/modsecurity-snippet":
			snippet = val
		}
	}
	if !enabled || strings.TrimSpace(snippet) == "" {
		return false
	}
	engineOn, snippetHasRules, _ := evalModSecurityRulesText(snippet, false, false, false)
	return engineOn && (owaspEnabled || snippetHasRules)
}

func scanK8sIngressEdgeHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	traefikMWs := collectK8sTraefikMiddlewares(docs)
	ingressClasses := collectK8sIngressClasses(docs)

	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		kindNode := yamlMappingValue(root, "kind")
		kindVal, ok := yamlPlainStringScalar(kindNode)
		if !ok || !strings.EqualFold(kindVal, "Ingress") {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		meta := yamlMappingValue(root, "metadata")
		anns := yamlMappingValue(meta, "annotations")
		name := k8sMetadataName(root, "ingress")
		ingNS, _ := yamlPlainStringScalar(yamlMappingValue(meta, "namespace"))
		normNS := normalizeK8sNamespace(ingNS)

		// Skip explicitly internal ALB ingresses only when the Ingress actually uses the ALB controller.
		if k8sIngressIsInternalALB(root, anns, ingressClasses) {
			continue
		}

		if k8sIngressHasWAFProtection(root, anns, ingNS, traefikMWs, ingressClasses) {
			if allowPositive {
				fp.Hardening.AddWAFControl(fmt.Sprintf("k8s-ingress-waf:%s/%s", normNS, strings.ToLower(strings.TrimSpace(name))))
			}
			continue
		}

		fp.Hardening.HasMissingWAFOrRateLimit = true
		lineNo := maxLine(kindNode.Line, root.Line)
		metaLine := lineNo
		if meta != nil && meta.Line > 0 {
			metaLine = meta.Line
		}
		exempt, exemptNote := lookupExemptionLines(exempts, lineNo, metaLine)
		safeName := sanitizeFindingText(name)
		safeNS := sanitizeFindingText(normNS)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("k8s-ingress-waf:%s/%s", safeNS, safeName)),
			RuleID:      policy.RuleHardeningWAF,
			File:        relPath,
			Line:        lineNo,
			Message:     fmt.Sprintf("Kubernetes Ingress %q (namespace %q) lacks rate-limiting or WAF annotations", safeName, safeNS),
			Remediation: "Add ingress rate-limiting or WAF annotations (e.g. `nginx.ingress.kubernetes.io/limit-rps`, enforcing ModSecurity with `SecRuleEngine On` + OWASP CRS/rules, `alb.ingress.kubernetes.io/wafv2-acl-arn`, a resolved Traefik `rateLimit` `Middleware` CRD via `traefik.ingress.kubernetes.io/router.middlewares`, or `haproxy.org/rate-limit-requests`).",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}
