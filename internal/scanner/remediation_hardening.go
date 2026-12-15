package scanner

import (
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	crossplane "github.com/nginxinc/nginx-go-crossplane"
	"github.com/odvcencio/gotreesitter"
	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func hasHardeningTargetRule(targetRules []model.RuleID) bool {
	for _, r := range targetRules {
		switch r {
		case policy.RuleHardeningWAF, policy.RuleHardeningAccess, policy.RuleHardeningAPISchema:
			return true
		}
	}
	return false
}

func isValidHardeningConfig(relPath string, data []byte) bool {
	if isTraefikHardeningTOML(relPath, data) {
		_, ok := parseTraefikHardeningTOML(data)
		return ok
	}
	return true
}

func verifyHardeningRemediation(
	rel string,
	baseBytes []byte,
	headBytes []byte,
	basePosture, headPosture model.FilePosture,
	ruleSet map[model.RuleID]bool,
	pol policy.Policy,
	headWAFIdx *hardeningWAFIndex,
) string {
	if ruleSet[policy.RuleHardeningWAF] {
		if headPosture.Hardening.HasMissingWAFOrRateLimit || hasActiveRuleFinding(headPosture.Findings, policy.RuleHardeningWAF) {
			return fmt.Sprintf("%s still lacks WAF or rate-limiting enforcement after remediation", rel)
		}
		if !headPosture.Hardening.HasWAFOrRateLimit {
			return fmt.Sprintf("%s lacks positive WAF or rate-limiting posture after remediation", rel)
		}
	}

	if ruleSet[policy.RuleHardeningAccess] {
		if headPosture.Hardening.HasWeakAccessControl || headPosture.Hardening.HasPermissiveIngress || hasActiveRuleFinding(headPosture.Findings, policy.RuleHardeningAccess) {
			return fmt.Sprintf("%s still has weak access control or permissive ingress after remediation", rel)
		}
		if !headPosture.Hardening.HasStrictAuthOrMTLS {
			return fmt.Sprintf("%s lacks positive strict access control, mTLS, or restricted ingress posture after remediation", rel)
		}
	}

	if ruleSet[policy.RuleHardeningAPISchema] {
		if headPosture.Hardening.HasWeakAPISchema || hasActiveRuleFinding(headPosture.Findings, policy.RuleHardeningAPISchema) {
			return fmt.Sprintf("%s still has weak API schema, missing auth, or cleartext transport after remediation", rel)
		}
		if !headPosture.Hardening.HasStrictAPISchema {
			return fmt.Sprintf("%s lacks positive strict API schema posture after remediation", rel)
		}
	}

	if len(baseBytes) > 0 && hasTargetedHardeningRuleSet(ruleSet) {
		if msg := verifyHardeningObjectIdentity(rel, baseBytes, headBytes, basePosture, ruleSet, headWAFIdx); msg != "" {
			return msg
		}
	}

	if len(baseBytes) > 0 && pol.EffectivePack().Includes(model.PackHardening) {
		if !ruleSet[policy.RuleHardeningWAF] {
			if basePosture.Hardening.HasWAFOrRateLimit && !headPosture.Hardening.HasWAFOrRateLimit {
				return fmt.Sprintf("%s stripped previously verified WAF or rate-limiting posture", rel)
			}
			if missing := firstMissingControlKey(basePosture.Hardening.WAFControls, headPosture.Hardening.WAFControls); missing != "" {
				return fmt.Sprintf("%s stripped previously verified WAF or rate-limiting control %q", rel, missing)
			}
		}
		if !ruleSet[policy.RuleHardeningAccess] {
			if basePosture.Hardening.HasStrictAuthOrMTLS && !headPosture.Hardening.HasStrictAuthOrMTLS {
				return fmt.Sprintf("%s stripped previously verified strict access control or mTLS posture", rel)
			}
			if missing := firstMissingControlKey(basePosture.Hardening.AuthControls, headPosture.Hardening.AuthControls); missing != "" {
				return fmt.Sprintf("%s stripped previously verified strict access control or mTLS control %q", rel, missing)
			}
		}
		if !ruleSet[policy.RuleHardeningAPISchema] {
			if basePosture.Hardening.HasStrictAPISchema && !headPosture.Hardening.HasStrictAPISchema {
				return fmt.Sprintf("%s stripped previously verified strict API schema posture", rel)
			}
			if missing := firstMissingControlKey(basePosture.Hardening.APISchemaControls, headPosture.Hardening.APISchemaControls); missing != "" {
				return fmt.Sprintf("%s stripped previously verified strict API schema control %q", rel, missing)
			}
		}
	}

	return ""
}

func firstMissingControlKey(baseKeys, headKeys []string) string {
	if len(baseKeys) == 0 {
		return ""
	}
	headSet := make(map[string]bool, len(headKeys))
	for _, k := range headKeys {
		headSet[k] = true
	}
	sortedBase := append([]string(nil), baseKeys...)
	sort.Strings(sortedBase)
	for _, k := range sortedBase {
		if !headSet[k] {
			return k
		}
	}
	return ""
}

func hasTargetedHardeningRuleSet(ruleSet map[model.RuleID]bool) bool {
	return ruleSet[policy.RuleHardeningWAF] || ruleSet[policy.RuleHardeningAccess] || ruleSet[policy.RuleHardeningAPISchema]
}

func hasActiveRuleFinding(findings []model.Finding, rule model.RuleID) bool {
	for _, f := range findings {
		if f.RuleID == rule && !f.Exempted {
			return true
		}
	}
	return false
}

func verifyHardeningObjectIdentity(
	rel string,
	baseBytes []byte,
	headBytes []byte,
	basePosture model.FilePosture,
	ruleSet map[model.RuleID]bool,
	headWAFIdx *hardeningWAFIndex,
) string {
	ext := strings.ToLower(path.Ext(rel))
	baseStripped := stripUTF8BOM(baseBytes)
	headStripped := stripUTF8BOM(headBytes)

	switch {
	case ext == ".tf":
		return verifyTerraformHardeningIdentity(rel, baseStripped, headStripped, basePosture, ruleSet, headWAFIdx)
	case ext == ".yaml" || ext == ".yml":
		return verifyYAMLHardeningIdentity(rel, baseStripped, headStripped, ruleSet)
	case ext == ".json":
		if !json.Valid(headStripped) {
			return ""
		}
		if !json.Valid(baseStripped) {
			if _, errHead := parseHardeningStructuredDocs(rel, headStripped); errHead != nil {
				return fmt.Sprintf("%s valid JSON configuration could not be statically verified by YAML AST parser after remediation", rel)
			}
			return ""
		}
		return verifyYAMLHardeningIdentity(rel, baseStripped, headStripped, ruleSet)
	case isProxyConfigPath(rel) && !isSSHConfigPath(rel):
		switch {
		case isNginxConfigPath(rel):
			return verifyNginxHardeningIdentity(rel, baseStripped, headStripped, ruleSet)
		case isHAProxyConfig(rel, baseStripped):
			return verifyHAProxyHardeningIdentity(rel, baseStripped, headStripped, ruleSet)
		case isTraefikHardeningTOML(rel, baseStripped):
			return verifyTraefikTOMLHardeningIdentity(rel, baseStripped, headStripped, ruleSet)
		}
	}
	return ""
}

// --- Nginx Per-Object Identity Preservation ---

type nginxPublicServerIdentity struct {
	serverNamesKey     string
	portsKey           string
	activeLocs         map[string]int
	hasBlockedCatchAll bool
}

func nginxLocationCanonicalKey(args []string) string {
	if isNginxCatchAllLocation(args) {
		return "/"
	}
	parts := make([]string, 0, len(args))
	for _, a := range args {
		if trimmed := strings.ToLower(strings.TrimSpace(a)); trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	return strings.Join(parts, " ")
}

func collectNginxServerActiveLocs(serverBlock crossplane.Directives) (map[string]int, bool) {
	activeLocs := make(map[string]int)
	hasBlockedCatchAll := false
	var walkLocs func(list crossplane.Directives, topLevel bool)
	walkLocs = func(list crossplane.Directives, topLevel bool) {
		for _, ch := range list {
			if ch == nil || ch.IsComment() || !ch.IsBlock() {
				continue
			}
			if !strings.EqualFold(ch.Directive, "location") {
				continue
			}
			blocked := nginxLocationIsBlockedOrInternal(ch.Block)
			if topLevel && isNginxCatchAllLocation(ch.Args) && blocked {
				hasBlockedCatchAll = true
			}
			if !blocked {
				if key := nginxLocationCanonicalKey(ch.Args); key != "" {
					activeLocs[key]++
				}
				walkLocs(ch.Block, false)
			}
		}
	}
	walkLocs(serverBlock, true)
	return activeLocs, hasBlockedCatchAll
}

func nginxServerPreservesLocations(bs, hs nginxPublicServerIdentity) string {
	for _, locKey := range sortedCountMapKeys(bs.activeLocs) {
		if hs.activeLocs[locKey] < bs.activeLocs[locKey] {
			return fmt.Sprintf("dropped or blocked active Nginx location %q during remediation", locKey)
		}
	}
	if !bs.hasBlockedCatchAll && hs.hasBlockedCatchAll {
		return "blocked catch-all Nginx location \"/\" instead of adding WAF/rate-limiting during remediation"
	}
	return ""
}

func extractNginxListenPort(rawArg string) string {
	s := strings.ToLower(strings.TrimSpace(rawArg))
	if s == "" {
		return "80"
	}
	if strings.HasPrefix(s, "[") {
		if end := strings.IndexByte(s, ']'); end > 0 {
			rest := s[end+1:]
			if strings.HasPrefix(rest, ":") && len(rest) > 1 {
				return rest[1:]
			}
		}
		return "80"
	}
	if idx := strings.LastIndexByte(s, ':'); idx >= 0 && idx+1 < len(s) {
		return s[idx+1:]
	}
	allDigits := true
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return s
	}
	return "80"
}

func extractNginxPublicServers(rootDirs crossplane.Directives) []nginxPublicServerIdentity {
	var out []nginxPublicServerIdentity
	var walk func(list crossplane.Directives, inHTTP bool)
	walk = func(list crossplane.Directives, inHTTP bool) {
		for _, d := range list {
			if d == nil || d.IsComment() || !d.IsBlock() {
				continue
			}
			switch strings.ToLower(d.Directive) {
			case "http":
				walk(d.Block, true)
			case "server":
				hasAnyListen := false
				hasServerName := false
				hasLocation := false
				nameSet := make(map[string]bool)
				portSet := make(map[string]bool)
				for _, ch := range d.Block {
					if ch == nil || ch.IsComment() {
						continue
					}
					if ch.IsBlock() {
						if strings.EqualFold(ch.Directive, "location") {
							hasLocation = true
						}
						continue
					}
					switch strings.ToLower(ch.Directive) {
					case "listen":
						hasAnyListen = true
						if len(ch.Args) > 0 && !isLoopbackBindAddr(ch.Args[0]) {
							portSet[extractNginxListenPort(ch.Args[0])] = true
						}
					case "server_name":
						for _, arg := range ch.Args {
							trimmed := strings.ToLower(strings.TrimSpace(arg))
							if trimmed != "" {
								hasServerName = true
								nameSet[trimmed] = true
							}
						}
					}
				}
				if !hasAnyListen && (inHTTP || hasServerName || hasLocation) {
					portSet["80"] = true
				}
				if len(portSet) == 0 {
					continue
				}
				names := sortedMapKeys(nameSet)
				ports := sortedMapKeys(portSet)
				activeLocs, hasBlockedCatchAll := collectNginxServerActiveLocs(d.Block)
				out = append(out, nginxPublicServerIdentity{
					serverNamesKey:     strings.Join(names, ","),
					portsKey:           strings.Join(ports, ","),
					activeLocs:         activeLocs,
					hasBlockedCatchAll: hasBlockedCatchAll,
				})
			}
		}
	}
	walk(rootDirs, false)
	return out
}

func extractNginxSensitiveLocations(rootDirs crossplane.Directives) (locCounts map[string]int, weakVerifyCount, strictVerifyCount int) {
	locCounts = make(map[string]int)
	var walk func(list crossplane.Directives)
	walk = func(list crossplane.Directives) {
		for _, d := range list {
			if d == nil || d.IsComment() {
				continue
			}
			name := strings.ToLower(d.Directive)
			if !d.IsBlock() {
				if name == "ssl_verify_client" && len(d.Args) > 0 {
					switch strings.ToLower(strings.TrimSpace(d.Args[0])) {
					case "on":
						strictVerifyCount++
					case "off", "optional_no_ca":
						weakVerifyCount++
					}
				}
				continue
			}
			if name == "location" {
				locPath := extractNginxLocationPath(d.Args)
				if isSensitiveEndpointPath(locPath) {
					locCounts[strings.ToLower(strings.TrimSpace(locPath))]++
				}
			}
			walk(d.Block)
		}
	}
	walk(rootDirs)
	return locCounts, weakVerifyCount, strictVerifyCount
}

func verifyNginxHardeningIdentity(rel string, baseBytes, headBytes []byte, ruleSet map[model.RuleID]bool) string {
	baseDirs, _ := parseNginxASTWithCrossplane(baseBytes)
	headDirs, _ := parseNginxASTWithCrossplane(headBytes)

	if ruleSet[policy.RuleHardeningWAF] {
		baseServers := extractNginxPublicServers(baseDirs)
		headServers := extractNginxPublicServers(headDirs)
		if len(headServers) < len(baseServers) {
			return fmt.Sprintf("%s dropped public Nginx server block(s) or converted listener(s) to loopback during remediation (%d base vs %d head)", rel, len(baseServers), len(headServers))
		}
		used := make([]bool, len(headServers))
		matchServer := func(bs nginxPublicServerIdentity, matchName bool) (int, bool) {
			fallback := -1
			for i, hs := range headServers {
				if used[i] || hs.portsKey != bs.portsKey {
					continue
				}
				if matchName && hs.serverNamesKey != bs.serverNamesKey {
					continue
				}
				if nginxServerPreservesLocations(bs, hs) == "" {
					return i, true
				}
				if fallback < 0 {
					fallback = i
				}
			}
			if fallback >= 0 {
				return fallback, true
			}
			return -1, false
		}
		// Match named public servers first by server_name set + port set.
		for _, bs := range baseServers {
			if bs.serverNamesKey == "" {
				continue
			}
			idx, matched := matchServer(bs, true)
			if !matched {
				return fmt.Sprintf("%s dropped or converted public Nginx server %q (ports %s) to loopback during remediation", rel, bs.serverNamesKey, bs.portsKey)
			}
			used[idx] = true
			if locErr := nginxServerPreservesLocations(bs, headServers[idx]); locErr != "" {
				return fmt.Sprintf("%s %s", rel, locErr)
			}
		}
		// Match unnamed public servers against remaining head public servers with matching port set.
		for _, bs := range baseServers {
			if bs.serverNamesKey != "" {
				continue
			}
			idx, matched := matchServer(bs, false)
			if !matched {
				return fmt.Sprintf("%s dropped or converted unnamed public Nginx server (ports %s) to loopback during remediation", rel, bs.portsKey)
			}
			used[idx] = true
			if locErr := nginxServerPreservesLocations(bs, headServers[idx]); locErr != "" {
				return fmt.Sprintf("%s %s", rel, locErr)
			}
		}
	}

	if ruleSet[policy.RuleHardeningAccess] {
		baseLocs, baseWeakVerify, baseStrictVerify := extractNginxSensitiveLocations(baseDirs)
		headLocs, _, headStrictVerify := extractNginxSensitiveLocations(headDirs)
		for _, loc := range sortedCountMapKeys(baseLocs) {
			if headLocs[loc] < baseLocs[loc] {
				return fmt.Sprintf("%s dropped sensitive Nginx location %q instead of adding authentication during remediation", rel, loc)
			}
		}
		if baseWeakVerify > 0 && headStrictVerify < baseStrictVerify+baseWeakVerify {
			return fmt.Sprintf("%s removed weak `ssl_verify_client` directive instead of enabling `ssl_verify_client on` during remediation", rel)
		}
	}

	return ""
}

// --- HAProxy Per-Object Identity Preservation ---

func extractHAProxyPublicFrontends(data []byte) map[string]int {
	blocks, _ := parseHAProxyBlocks(data)
	out := make(map[string]int)
	for _, blk := range blocks {
		if blk.Kind != "frontend" && blk.Kind != "listen" {
			continue
		}
		hasPublicBind := false
		for _, e := range blk.Entries {
			if e.Directive == "bind" && len(e.Args) > 0 && !isLoopbackBindAddr(e.Args[0]) {
				hasPublicBind = true
				break
			}
		}
		if hasPublicBind {
			out[blk.Kind+":"+strings.ToLower(strings.TrimSpace(blk.Name))]++
		}
	}
	return out
}

func verifyHAProxyHardeningIdentity(rel string, baseBytes, headBytes []byte, ruleSet map[model.RuleID]bool) string {
	if !ruleSet[policy.RuleHardeningWAF] {
		return ""
	}
	baseFE := extractHAProxyPublicFrontends(baseBytes)
	headFE := extractHAProxyPublicFrontends(headBytes)
	for _, key := range sortedCountMapKeys(baseFE) {
		if headFE[key] < baseFE[key] {
			kind, name, _ := strings.Cut(key, ":")
			label := name
			if label == "" {
				label = "<unnamed>"
			}
			return fmt.Sprintf("%s dropped public HAProxy %s %q or converted its bind to loopback during remediation", rel, kind, label)
		}
	}
	return ""
}

// --- Traefik TOML Per-Object Identity Preservation ---

func verifyTraefikTOMLHardeningIdentity(rel string, baseBytes, headBytes []byte, ruleSet map[model.RuleID]bool) string {
	if !ruleSet[policy.RuleHardeningWAF] {
		return ""
	}
	baseData, _ := parseTraefikHardeningTOML(baseBytes)
	headData, _ := parseTraefikHardeningTOML(headBytes)
	return verifyTraefikRouterIdentity(rel, baseData, headData)
}

func traefikIngressRouteKey(rt traefikIngressRouteEntry) string {
	return rt.Match + "\x00" + strings.Join(rt.Services, "\x1f")
}

func verifyTraefikRouterIdentity(rel string, baseData, headData traefikHardeningData) string {
	headDynamic := make(map[string]traefikHardeningRouter, len(headData.Routers))
	for _, r := range headData.Routers {
		if r.IsCRDRoute {
			continue
		}
		headDynamic[strings.ToLower(strings.TrimSpace(r.Name))] = r
	}
	for _, r := range baseData.Routers {
		if r.IsCRDRoute || traefikRouterIsProtected(r, baseData) {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(r.Name))
		h, ok := headDynamic[key]
		if !ok {
			return fmt.Sprintf("%s dropped Traefik router %q instead of adding rateLimit middleware during remediation", rel, r.Name)
		}
		if normalizeTraefikRule(h.Rule) != normalizeTraefikRule(r.Rule) {
			return fmt.Sprintf("%s modified Traefik router %q rule (%q -> %q) during remediation", rel, r.Name, r.Rule, h.Rule)
		}
		if normalizeTraefikService(h.Service) != normalizeTraefikService(r.Service) {
			return fmt.Sprintf("%s modified Traefik router %q service (%q -> %q) during remediation", rel, r.Name, r.Service, h.Service)
		}
		bEP := normalizeTraefikEntryPoints(r.EntryPoints)
		hEP := normalizeTraefikEntryPoints(h.EntryPoints)
		if !slices.Equal(bEP, hEP) {
			return fmt.Sprintf("%s modified Traefik router %q entryPoints (%v -> %v) during remediation", rel, r.Name, bEP, hEP)
		}
	}

	headIRs := make(map[k8sObjKey]traefikIngressRouteSig, len(headData.IngressRoutes))
	for _, ir := range headData.IngressRoutes {
		headIRs[k8sObjKey{kind: "ingressroute", namespace: ir.Namespace, name: ir.Name}] = ir
	}
	for _, bIR := range baseData.IngressRoutes {
		hasUnprotected := false
		for _, rt := range bIR.Routes {
			if !traefikRouterIsProtected(traefikHardeningRouter{
				Namespace:      bIR.Namespace,
				IsCRDRoute:     true,
				CRDMiddlewares: rt.CRDMiddlewares,
			}, baseData) {
				hasUnprotected = true
				break
			}
		}
		if !hasUnprotected {
			continue
		}
		irKey := k8sObjKey{kind: "ingressroute", namespace: bIR.Namespace, name: bIR.Name}
		hIR, ok := headIRs[irKey]
		if !ok {
			return fmt.Sprintf("%s dropped Traefik IngressRoute %q during remediation", rel, bIR.Name)
		}
		if !slices.Equal(bIR.EntryPoints, hIR.EntryPoints) {
			return fmt.Sprintf("%s modified Traefik IngressRoute %q entryPoints (%v -> %v) during remediation", rel, bIR.Name, bIR.EntryPoints, hIR.EntryPoints)
		}
		baseCounts := make(map[string]int, len(bIR.Routes))
		for _, rt := range bIR.Routes {
			baseCounts[traefikIngressRouteKey(rt)]++
		}
		headCounts := make(map[string]int, len(hIR.Routes))
		for _, rt := range hIR.Routes {
			headCounts[traefikIngressRouteKey(rt)]++
		}
		for _, rk := range sortedCountMapKeys(baseCounts) {
			if headCounts[rk] < baseCounts[rk] {
				return fmt.Sprintf("%s modified or dropped route match/services on Traefik IngressRoute %q during remediation", rel, bIR.Name)
			}
		}
	}
	return ""
}

// --- YAML / JSON Per-Object Identity Preservation (Envoy, K8s, Istio, Traefik, CFN, OpenAPI) ---

func verifyYAMLHardeningIdentity(rel string, baseBytes, headBytes []byte, ruleSet map[model.RuleID]bool) string {
	baseStripped := stripUTF8BOM(baseBytes)
	headStripped := stripUTF8BOM(headBytes)
	baseDocs, errBase := parseHardeningStructuredDocs(rel, baseStripped)
	headDocs, errHead := parseHardeningStructuredDocs(rel, headStripped)
	if errHead != nil {
		if json.Valid(headStripped) {
			return fmt.Sprintf("%s valid JSON configuration could not be statically verified by YAML AST parser after remediation", rel)
		}
		return ""
	}
	if errBase != nil {
		if json.Valid(baseStripped) {
			return fmt.Sprintf("%s base JSON configuration could not be statically verified by YAML AST parser during remediation", rel)
		}
		return ""
	}

	if msg := verifyEnvoyHardeningIdentity(rel, baseDocs, headDocs, ruleSet); msg != "" {
		return msg
	}
	if msg := verifyK8sAndIstioHardeningIdentity(rel, baseDocs, headDocs, ruleSet); msg != "" {
		return msg
	}
	if ruleSet[policy.RuleHardeningWAF] {
		baseTraefik, _ := extractTraefikYAMLData(baseDocs)
		headTraefik, _ := extractTraefikYAMLData(headDocs)
		if msg := verifyTraefikRouterIdentity(rel, baseTraefik, headTraefik); msg != "" {
			return msg
		}
	}
	if msg := verifyCFNHardeningIdentity(rel, baseDocs, headDocs, ruleSet); msg != "" {
		return msg
	}
	if ruleSet[policy.RuleHardeningAPISchema] {
		if msg := verifyOpenAPIHardeningIdentity(rel, baseBytes, headBytes); msg != "" {
			return msg
		}
	}
	return ""
}

// --- Envoy Per-Object Identity Preservation ---

type envoyEdgeInventory struct {
	totalPublicHCMs int
	namedListeners  map[string]int
	statPrefixes    map[string]int
}

func extractEnvoyEdgeInventory(docs []*yaml.Node) envoyEdgeInventory {
	inv := envoyEdgeInventory{
		namedListeners: make(map[string]int),
		statPrefixes:   make(map[string]int),
	}
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		active := make(map[*yaml.Node]bool)
		var walk func(node *yaml.Node, depth int, inLoopback bool, listenerName string)
		walk = func(node *yaml.Node, depth int, inLoopback bool, listenerName string) {
			if node == nil || depth > maxHardeningYAMLDepth {
				return
			}
			if node.Kind == yaml.AliasNode && node.Alias != nil {
				if active[node.Alias] {
					return
				}
				active[node.Alias] = true
				defer delete(active, node.Alias)
				walk(node.Alias, depth+1, inLoopback, listenerName)
				return
			}
			switch node.Kind {
			case yaml.DocumentNode, yaml.SequenceNode:
				for _, ch := range node.Content {
					walk(ch, depth+1, inLoopback, listenerName)
				}
			case yaml.MappingNode:
				loopback := inLoopback
				curListener := listenerName
				if yamlMappingValue(node, "filter_chains") != nil || yamlMappingValue(node, "filterChains") != nil {
					loopback = isEnvoyListenerLoopback(node)
					if lname, ok := yamlPlainStringScalar(yamlMappingValue(node, "name")); ok && strings.TrimSpace(lname) != "" {
						curListener = strings.ToLower(strings.TrimSpace(lname))
					}
				}
				if isEnvoyHCMNode(node) {
					if loopback {
						return
					}
					inv.totalPublicHCMs++
					if curListener != "" {
						inv.namedListeners[curListener]++
					}
					cfg := node
					if tc := yamlMappingValue(node, "typed_config"); tc != nil && tc.Kind == yaml.MappingNode {
						cfg = tc
					} else if tc := yamlMappingValue(node, "typedConfig"); tc != nil && tc.Kind == yaml.MappingNode {
						cfg = tc
					}
					if sp, ok := yamlPlainStringScalar(yamlMappingValue(cfg, "stat_prefix")); ok && strings.TrimSpace(sp) != "" {
						inv.statPrefixes[strings.ToLower(strings.TrimSpace(sp))]++
					} else if sp, ok := yamlPlainStringScalar(yamlMappingValue(cfg, "statPrefix")); ok && strings.TrimSpace(sp) != "" {
						inv.statPrefixes[strings.ToLower(strings.TrimSpace(sp))]++
					}
					return
				}
				for i := 0; i+1 < len(node.Content); i += 2 {
					k := resolveYAMLAlias(node.Content[i])
					if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "admin") {
						continue
					}
					walk(node.Content[i+1], depth+1, loopback, curListener)
				}
			case yaml.ScalarNode, yaml.AliasNode:
			}
		}
		walk(root, 0, false, "")
	}
	return inv
}

type envoyAccessInventory struct {
	totalWeakMTLS             int
	totalStrictMTLS           int
	totalAuthFilters          int
	weakNamedListeners        map[string]bool
	protectedNamedListeners   map[string]bool
	allNamedListenersWithWeak map[string]bool
}

func extractEnvoyAccessInventory(docs []*yaml.Node) envoyAccessInventory {
	inv := envoyAccessInventory{
		weakNamedListeners:        make(map[string]bool),
		protectedNamedListeners:   make(map[string]bool),
		allNamedListenersWithWeak: make(map[string]bool),
	}
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		active := make(map[*yaml.Node]bool)
		var walk func(node *yaml.Node, depth int, listenerName string)
		walk = func(node *yaml.Node, depth int, listenerName string) {
			if node == nil || depth > maxHardeningYAMLDepth {
				return
			}
			if node.Kind == yaml.AliasNode && node.Alias != nil {
				if active[node.Alias] {
					return
				}
				active[node.Alias] = true
				defer delete(active, node.Alias)
				walk(node.Alias, depth+1, listenerName)
				return
			}
			switch node.Kind {
			case yaml.DocumentNode, yaml.SequenceNode:
				for _, ch := range node.Content {
					walk(ch, depth+1, listenerName)
				}
			case yaml.MappingNode:
				curListener := listenerName
				if yamlMappingValue(node, "filter_chains") != nil || yamlMappingValue(node, "filterChains") != nil {
					if lname, ok := yamlPlainStringScalar(yamlMappingValue(node, "name")); ok && strings.TrimSpace(lname) != "" {
						curListener = strings.ToLower(strings.TrimSpace(lname))
					}
				}
				if envoyAuthFilterKind(node) != "" {
					inv.totalAuthFilters++
					if curListener != "" {
						inv.protectedNamedListeners[curListener] = true
					}
				}
				if reqNode := findEnvoyRequireClientCert(node); reqNode != nil {
					if reqVal, ok := extractEnvoyBoolValue(reqNode); ok {
						if reqVal {
							inv.totalStrictMTLS++
							if curListener != "" {
								inv.protectedNamedListeners[curListener] = true
							}
						} else {
							inv.totalWeakMTLS++
							if curListener != "" {
								inv.weakNamedListeners[curListener] = true
								inv.allNamedListenersWithWeak[curListener] = true
							}
						}
					}
				}
				for i := 0; i+1 < len(node.Content); i += 2 {
					walk(node.Content[i+1], depth+1, curListener)
				}
			case yaml.ScalarNode, yaml.AliasNode:
			}
		}
		walk(root, 0, "")
	}
	return inv
}

func verifyEnvoyHardeningIdentity(rel string, baseDocs, headDocs []*yaml.Node, ruleSet map[model.RuleID]bool) string {
	if ruleSet[policy.RuleHardeningWAF] {
		baseInv := extractEnvoyEdgeInventory(baseDocs)
		if baseInv.totalPublicHCMs > 0 {
			headInv := extractEnvoyEdgeInventory(headDocs)
			if headInv.totalPublicHCMs < baseInv.totalPublicHCMs {
				return fmt.Sprintf("%s dropped public Envoy HttpConnectionManager(s) or converted listener(s) to loopback during remediation (%d base vs %d head)", rel, baseInv.totalPublicHCMs, headInv.totalPublicHCMs)
			}
			for _, lname := range sortedCountMapKeys(baseInv.namedListeners) {
				if headInv.namedListeners[lname] < baseInv.namedListeners[lname] {
					return fmt.Sprintf("%s dropped public Envoy listener %q or converted it to loopback during remediation", rel, lname)
				}
			}
			for _, sp := range sortedCountMapKeys(baseInv.statPrefixes) {
				if headInv.statPrefixes[sp] < baseInv.statPrefixes[sp] {
					return fmt.Sprintf("%s dropped public Envoy HttpConnectionManager `stat_prefix: %s` during remediation", rel, sp)
				}
			}
		}
	}
	if ruleSet[policy.RuleHardeningAccess] {
		baseInv := extractEnvoyAccessInventory(baseDocs)
		if baseInv.totalWeakMTLS > 0 {
			headInv := extractEnvoyAccessInventory(headDocs)
			for _, lname := range sortedMapKeys(baseInv.weakNamedListeners) {
				if !headInv.protectedNamedListeners[lname] {
					return fmt.Sprintf("%s dropped Envoy listener %q or removed its mTLS/auth configuration instead of enforcing it during remediation", rel, lname)
				}
			}
			if headInv.totalStrictMTLS+headInv.totalAuthFilters < baseInv.totalStrictMTLS+baseInv.totalAuthFilters+baseInv.totalWeakMTLS {
				return fmt.Sprintf("%s dropped Envoy DownstreamTlsContext mTLS configuration instead of setting `require_client_certificate: true` during remediation", rel)
			}
		}
	}
	return ""
}

// --- Kubernetes Ingress & Istio PeerAuthentication Per-Object Identity Preservation ---

type k8sObjKey struct {
	kind      string
	namespace string
	name      string
}

type k8sIngressInfo struct {
	isPublic         bool
	hasWAF           bool
	hasAuth          bool
	hadWAFFinding    bool
	hadAccessFinding bool
}

type istioPeerAuthInfo struct {
	hasWeakMode   bool
	hasStrictMode bool
}

func k8sIngressHasSensitivePath(root *yaml.Node) bool {
	spec := yamlMappingValue(root, "spec")
	rules := yamlMappingValue(spec, "rules")
	if rules == nil || rules.Kind != yaml.SequenceNode {
		return false
	}
	for _, ruleElem := range rules.Content {
		ruleMap := resolveYAMLAlias(ruleElem)
		httpNode := yamlMappingValue(ruleMap, "http")
		pathsNode := yamlMappingValue(httpNode, "paths")
		if pathsNode == nil || pathsNode.Kind != yaml.SequenceNode {
			continue
		}
		for _, pElem := range pathsNode.Content {
			pMap := resolveYAMLAlias(pElem)
			if pVal, ok := yamlPlainStringScalar(yamlMappingValue(pMap, "path")); ok && isSensitiveEndpointPath(pVal) {
				return true
			}
		}
	}
	return false
}

func extractK8sIngresses(docs []*yaml.Node) map[k8sObjKey]k8sIngressInfo {
	traefikMWs := collectK8sTraefikMiddlewares(docs)
	ingressClasses := collectK8sIngressClasses(docs)
	out := make(map[k8sObjKey]k8sIngressInfo)
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		kindVal, ok := yamlPlainStringScalar(yamlMappingValue(root, "kind"))
		if !ok || !strings.EqualFold(kindVal, "Ingress") {
			continue
		}
		meta := yamlMappingValue(root, "metadata")
		anns := yamlMappingValue(meta, "annotations")
		name := strings.ToLower(strings.TrimSpace(k8sMetadataName(root, "ingress")))
		ns, _ := yamlPlainStringScalar(yamlMappingValue(meta, "namespace"))
		ns = normalizeK8sNamespace(ns)

		isPublic := !k8sIngressIsInternalALB(root, anns, ingressClasses)
		hasWAF := k8sIngressHasWAFProtection(root, anns, ns, traefikMWs, ingressClasses)
		hasAuth := len(k8sIngressStrictAuthControls(root, anns, ns, name, traefikMWs, ingressClasses)) > 0
		hasSensitive := k8sIngressHasSensitivePath(root)

		out[k8sObjKey{kind: "ingress", namespace: ns, name: name}] = k8sIngressInfo{
			isPublic:         isPublic,
			hasWAF:           hasWAF,
			hasAuth:          hasAuth,
			hadWAFFinding:    isPublic && !hasWAF,
			hadAccessFinding: hasSensitive && !hasAuth,
		}
	}
	return out
}

func extractIstioPeerAuths(docs []*yaml.Node) map[k8sObjKey]istioPeerAuthInfo {
	out := make(map[k8sObjKey]istioPeerAuthInfo)
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		apiVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "apiVersion"))
		kindVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "kind"))
		if !strings.Contains(strings.ToLower(apiVal), "istio.io/") || !strings.EqualFold(kindVal, "PeerAuthentication") {
			continue
		}
		meta := yamlMappingValue(root, "metadata")
		name := strings.ToLower(strings.TrimSpace(k8sMetadataName(root, "peerauthentication")))
		ns, _ := yamlPlainStringScalar(yamlMappingValue(meta, "namespace"))
		ns = normalizeK8sNamespace(ns)

		info := istioPeerAuthInfo{}
		if spec := yamlMappingValue(root, "spec"); spec != nil && spec.Kind == yaml.MappingNode {
			checkMode := func(m string) {
				switch strings.ToUpper(strings.TrimSpace(m)) {
				case "STRICT":
					info.hasStrictMode = true
				case "PERMISSIVE", "DISABLE":
					info.hasWeakMode = true
				}
			}
			if mtls := yamlMappingValue(spec, "mtls"); mtls != nil && mtls.Kind == yaml.MappingNode {
				if mode, ok := yamlPlainStringScalar(yamlMappingValue(mtls, "mode")); ok {
					checkMode(mode)
				}
			}
			if portMap := yamlMappingValue(spec, "portLevelMtls"); portMap != nil && portMap.Kind == yaml.MappingNode {
				for i := 0; i+1 < len(portMap.Content); i += 2 {
					pv := resolveYAMLAlias(portMap.Content[i+1])
					if mode, ok := yamlPlainStringScalar(yamlMappingValue(pv, "mode")); ok {
						checkMode(mode)
					}
				}
			}
		}
		out[k8sObjKey{kind: "peerauthentication", namespace: ns, name: name}] = info
	}
	return out
}

func verifyK8sAndIstioHardeningIdentity(rel string, baseDocs, headDocs []*yaml.Node, ruleSet map[model.RuleID]bool) string {
	if ruleSet[policy.RuleHardeningWAF] || ruleSet[policy.RuleHardeningAccess] {
		baseIng := extractK8sIngresses(baseDocs)
		headIng := extractK8sIngresses(headDocs)
		for k, bInfo := range baseIng {
			if ruleSet[policy.RuleHardeningWAF] && bInfo.hadWAFFinding {
				hInfo, exists := headIng[k]
				if !exists {
					return fmt.Sprintf("%s dropped Kubernetes Ingress %q during remediation", rel, k.name)
				}
				if !hInfo.isPublic {
					return fmt.Sprintf("%s flipped public Kubernetes Ingress %q to internal scheme instead of adding WAF/rate-limiting during remediation", rel, k.name)
				}
			}
			if ruleSet[policy.RuleHardeningAccess] && bInfo.hadAccessFinding {
				hInfo, exists := headIng[k]
				if !exists {
					return fmt.Sprintf("%s dropped Kubernetes Ingress %q during remediation", rel, k.name)
				}
				if !hInfo.hasAuth {
					return fmt.Sprintf("%s removed sensitive path without adding controller-enforced auth on Kubernetes Ingress %q during remediation", rel, k.name)
				}
			}
		}
	}

	if ruleSet[policy.RuleHardeningAccess] {
		basePA := extractIstioPeerAuths(baseDocs)
		headPA := extractIstioPeerAuths(headDocs)
		for k, bInfo := range basePA {
			if !bInfo.hasWeakMode {
				continue
			}
			hInfo, exists := headPA[k]
			if !exists {
				return fmt.Sprintf("%s dropped Istio PeerAuthentication %q during remediation", rel, k.name)
			}
			if !hInfo.hasStrictMode || hInfo.hasWeakMode {
				return fmt.Sprintf("%s failed to enforce STRICT mTLS on Istio PeerAuthentication %q during remediation", rel, k.name)
			}
		}
	}
	return ""
}

// --- Terraform Per-Object Identity Preservation ---

type tfHardeningBlockInfo struct {
	addr                    string
	blkType                 string
	resType                 string
	resName                 string
	startLine               int
	endLine                 int
	countIsZero             bool
	unconditional           bool
	isInternalLB            bool
	isInternalGCPBackend    bool
	hasIngressRule          bool
	hasIAMPolicyContent     bool
	hasPositiveWAF          bool
	hasPositiveAccess       bool
	hasPositiveAPI          bool
	referencedSGNames       map[string]bool
	referencedIAMPolicyDocs map[string]bool
}

func hclExtractTFResourceRef(
	expr *gotreesitter.Node,
	lang *gotreesitter.Language,
	src []byte,
	localExprs map[string]*gotreesitter.Node,
	wantKind, wantType, wantAttr string,
	depth int,
) (string, bool) {
	if expr == nil || expr.HasError() || depth > 8 || hclExprHasConditional(expr, lang) {
		return "", false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return "", false
	}
	if _, isStr := hclExprStaticString(n, lang, src); isStr {
		return "", false
	}
	switch n.Type(lang) {
	case "template_expr", "quoted_template", "heredoc_template", "literal_value":
		return "", false
	}
	parts, ok := hclExtractAttrPath(n, lang, src)
	if !ok || len(parts) < 2 {
		return "", false
	}
	if parts[0] == "local" {
		if localExprs == nil {
			return "", false
		}
		targetExpr, exists := localExprs[parts[1]]
		if !exists {
			return "", false
		}
		if len(parts) > 2 {
			nested, found := hclLookupObjectAttrExpr(targetExpr, lang, src, parts[2:])
			if !found {
				return "", false
			}
			targetExpr = nested
		}
		return hclExtractTFResourceRef(targetExpr, lang, src, localExprs, wantKind, wantType, wantAttr, depth+1)
	}
	switch wantKind {
	case "resource":
		if len(parts) == 3 && parts[0] == wantType && (wantAttr == "" || parts[2] == wantAttr) && parts[1] != "" {
			return parts[1], true
		}
	case "data":
		if len(parts) == 4 && parts[0] == "data" && parts[1] == wantType && (wantAttr == "" || parts[3] == wantAttr) && parts[2] != "" {
			return parts[2], true
		}
	}
	return "", false
}

func collectHCLAttrTFRefs(
	body *gotreesitter.Node,
	attrName string,
	lang *gotreesitter.Language,
	src []byte,
	localExprs map[string]*gotreesitter.Node,
	wantKind, wantType, wantAttr string,
	dst map[string]bool,
) map[string]bool {
	for _, a := range hclBodyAttrs(body, lang, src, attrName) {
		if refName, ok := hclExtractTFResourceRef(a.expr, lang, src, localExprs, wantKind, wantType, wantAttr, 0); ok {
			if dst == nil {
				dst = make(map[string]bool)
			}
			dst[refName] = true
		}
	}
	return dst
}

func extractTFHardeningBlocks(rel string, src []byte, externalWAFIdx *hardeningWAFIndex) map[string]tfHardeningBlockInfo {
	tree, lang := parseHCLTree(src)
	if tree == nil {
		return nil
	}
	root := tree.RootNode()
	allowPositive := !root.HasError() && !hclTreeHasDuplicateAttrs(root, lang, src)
	scope := hclEvalScope{locals: collectTFFileLocals(root, lang, src)}
	localExprs := collectTFLocalExprs(root, lang, src)
	fileVars := collectTFFileVariables(root, lang, src)
	wafIdx := externalWAFIdx
	if wafIdx == nil {
		wafIdx = newHardeningWAFIndex()
		collectTFWAFAssociationsFromRoot(rel, root, lang, src, wafIdx)
	}
	emptyExempts := newFileExemptionCache(nil)

	out := make(map[string]tfHardeningBlockInfo)
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if (blkType != "resource" && blkType != "data") || len(labels) < 2 || blkBody == nil {
			continue
		}
		resType, resName := labels[0], labels[1]
		addr := fmt.Sprintf("%s.%s.%s", blkType, resType, resName)
		startLine := int(blk.StartPoint().Row) + 1
		blockAllowPositive := allowPositive && !hclBodyCountIsZero(blkBody, lang, src)

		info := tfHardeningBlockInfo{
			addr:          addr,
			blkType:       blkType,
			resType:       resType,
			resName:       resName,
			startLine:     startLine,
			endLine:       int(blk.EndPoint().Row) + 1,
			countIsZero:   hclBodyCountIsZero(blkBody, lang, src),
			unconditional: hclBodyIsUnconditionallyCreated(blkBody, lang, src),
		}

		var tmpFP model.FilePosture
		switch {
		case blkType == "resource" && (resType == "aws_lb" || resType == "aws_alb"):
			if isInternal, ok := hclBodyFirstStaticBool(blkBody, lang, src, "internal"); ok && isInternal {
				info.isInternalLB = true
			}
			if lbType, ok := hclBodyFirstStaticString(blkBody, lang, src, "load_balancer_type"); ok && !strings.EqualFold(lbType, "application") {
				info.isInternalLB = true
			}
			if !info.isInternalLB && wafIdx.isTFWAFProtected(rel, resType, resName) && blockAllowPositive {
				tmpFP.Hardening.HasWAFOrRateLimit = true
			}
		case blkType == "resource" && resType == "aws_cloudfront_distribution":
			if hclBodyHasUnconditionalWebACLIDAttr(blkBody, lang, src, rel, localExprs, fileVars, wafIdx) && blockAllowPositive {
				tmpFP.Hardening.HasWAFOrRateLimit = true
			}
		case blkType == "resource" && (resType == "aws_api_gateway_stage" || resType == "aws_apigatewayv2_stage"):
			hasInlineThrottle := tfStageHasInlineThrottle(blkBody, lang, src)
			hasInlineWAF := hclBodyHasUnconditionalWebACLARNAttr(blkBody, lang, src, rel, localExprs, fileVars, wafIdx) ||
				hclBodyHasUnconditionalWebACLIDAttr(blkBody, lang, src, rel, localExprs, fileVars, wafIdx)
			if (hasInlineThrottle || hasInlineWAF || wafIdx.isTFWAFProtected(rel, resType, resName) || wafIdx.isTFThrottleProtected(rel, resType, resName)) && blockAllowPositive {
				tmpFP.Hardening.HasWAFOrRateLimit = true
			}
		case blkType == "resource" && resType == "azurerm_application_gateway":
			hasFWPolicy := hclBodyHasUnconditionalNonEmptyScalarAttr(blkBody, lang, src, "firewall_policy_id", localExprs, fileVars)
			hasEnabledWAF := tfAzureAppGWHasEnforcingWAFConfig(blkBody, lang, src)
			if (hasFWPolicy || hasEnabledWAF) && blockAllowPositive {
				tmpFP.Hardening.HasWAFOrRateLimit = true
			}
		case blkType == "resource" && resType == "google_compute_backend_service":
			if scheme, ok := hclBodyFirstStaticString(blkBody, lang, src, "load_balancing_scheme"); ok && strings.HasPrefix(strings.ToUpper(scheme), "INTERNAL") {
				info.isInternalGCPBackend = true
			}
			if !info.isInternalGCPBackend && (hclBodyHasUnconditionalNonEmptyScalarAttr(blkBody, lang, src, "security_policy", localExprs, fileVars) || hclBodyHasUnconditionalNonEmptyScalarAttr(blkBody, lang, src, "edge_security_policy", localExprs, fileVars)) && blockAllowPositive {
				tmpFP.Hardening.HasWAFOrRateLimit = true
			}
		case blkType == "resource" && resType == "cloudflare_zone_settings_override":
			scanTFCloudflareZoneWAF(rel, resName, startLine, blkBody, lang, src, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "aws_security_group":
			if len(hclSubBlocks(blkBody, lang, src, "ingress")) > 0 {
				info.hasIngressRule = true
			} else {
				for _, dyn := range hclSubBlocks(blkBody, lang, src, "dynamic") {
					_, dLabels, _ := hclBlockHeader(dyn, lang, src)
					if len(dLabels) > 0 && dLabels[0] == "ingress" {
						info.hasIngressRule = true
						break
					}
				}
			}
			scanTFAWSSecurityGroup(rel, resName, startLine, blkBody, lang, src, scope, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "aws_security_group_rule":
			if rt, _, ok := hclBodyFirstStaticStringInScope(blkBody, lang, src, "type", scope); ok && strings.EqualFold(rt, "ingress") {
				info.hasIngressRule = true
			}
			info.referencedSGNames = collectHCLAttrTFRefs(blkBody, "security_group_id", lang, src, localExprs, "resource", "aws_security_group", "id", info.referencedSGNames)
			scanTFAWSSecurityGroupRule(rel, resName, startLine, blkBody, lang, src, scope, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "aws_vpc_security_group_ingress_rule":
			info.hasIngressRule = true
			info.referencedSGNames = collectHCLAttrTFRefs(blkBody, "security_group_id", lang, src, localExprs, "resource", "aws_security_group", "id", info.referencedSGNames)
			scanTFAWSVPCSGIngressRule(rel, resName, startLine, blkBody, lang, src, scope, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "azurerm_network_security_group":
			info.hasIngressRule = len(hclSubBlocks(blkBody, lang, src, "security_rule")) > 0
			scanTFAzureNSG(rel, resName, startLine, blkBody, lang, src, scope, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "azurerm_network_security_rule":
			info.hasIngressRule = true
			scanTFAzureNSGRule(rel, resName, startLine, blkBody, lang, src, scope, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "google_compute_firewall":
			disabled, _ := hclBodyFirstStaticBool(blkBody, lang, src, "disabled")
			dir, _, _ := hclBodyFirstStaticStringInScope(blkBody, lang, src, "direction", scope)
			info.hasIngressRule = !disabled && !strings.EqualFold(dir, "EGRESS") && len(hclSubBlocks(blkBody, lang, src, "allow")) > 0
			scanTFGCPFirewall(rel, resName, startLine, blkBody, lang, src, scope, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "data" && resType == "aws_iam_policy_document":
			info.hasIAMPolicyContent = len(hclSubBlocks(blkBody, lang, src, "statement")) > 0
			scanTFIAMPolicyDocumentData(rel, resName, startLine, blkBody, lang, src, scope, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && (resType == "aws_iam_policy" || resType == "aws_iam_role_policy" || resType == "aws_iam_user_policy" || resType == "aws_iam_group_policy" || resType == "aws_s3_bucket_policy" || resType == "aws_sqs_queue_policy" || resType == "aws_sns_topic_policy" || resType == "aws_kms_key"):
			info.hasIAMPolicyContent = hclBodyHasNonEmptyAttr(blkBody, lang, src, "policy")
			info.referencedIAMPolicyDocs = collectHCLAttrTFRefs(blkBody, "policy", lang, src, localExprs, "data", "aws_iam_policy_document", "json", info.referencedIAMPolicyDocs)
			scanTFIAMPolicyAttr(rel, resType+"."+resName, "tf-iam-strict:"+resType+"."+resName, startLine, blkBody, "policy", lang, src, scope, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "aws_iam_role":
			info.hasIAMPolicyContent = hclBodyHasNonEmptyAttr(blkBody, lang, src, "assume_role_policy") || len(hclSubBlocks(blkBody, lang, src, "inline_policy")) > 0
			info.referencedIAMPolicyDocs = collectHCLAttrTFRefs(blkBody, "assume_role_policy", lang, src, localExprs, "data", "aws_iam_policy_document", "json", info.referencedIAMPolicyDocs)
			scanTFIAMPolicyAttr(rel, resType+"."+resName, "tf-iam-strict:"+resType+"."+resName+".assume_role_policy", startLine, blkBody, "assume_role_policy", lang, src, scope, emptyExempts, &tmpFP, false, blockAllowPositive)
			for subIdx, sub := range hclSubBlocks(blkBody, lang, src, "inline_policy") {
				_, _, subBody := hclBlockHeader(sub, lang, src)
				info.referencedIAMPolicyDocs = collectHCLAttrTFRefs(subBody, "policy", lang, src, localExprs, "data", "aws_iam_policy_document", "json", info.referencedIAMPolicyDocs)
				inlineKey := fmt.Sprintf("inline_policy[%d]", subIdx)
				if inName, ok := hclBodyFirstStaticString(subBody, lang, src, "name"); ok && inName != "" {
					inlineKey = "inline_policy." + inName
				}
				scanTFIAMPolicyAttr(rel, resType+"."+resName+"."+inlineKey, "tf-iam-strict:"+resType+"."+resName+"."+inlineKey, int(sub.StartPoint().Row)+1, subBody, "policy", lang, src, scope, emptyExempts, &tmpFP, false, blockAllowPositive)
			}
		case blkType == "resource" && resType == "aws_api_gateway_request_validator":
			valBody, hasBody := hclBodyFirstStaticBool(blkBody, lang, src, "validate_request_body")
			valParams, hasParams := hclBodyFirstStaticBool(blkBody, lang, src, "validate_request_parameters")
			if hasBody && valBody && hasParams && valParams && blockAllowPositive {
				tmpFP.Hardening.HasStrictAPISchema = true
			}
		}

		info.hasPositiveWAF = tmpFP.Hardening.HasWAFOrRateLimit
		info.hasPositiveAccess = tmpFP.Hardening.HasStrictAuthOrMTLS
		info.hasPositiveAPI = tmpFP.Hardening.HasStrictAPISchema
		out[addr] = info
	}
	return out
}

func tfHasPositiveStandaloneIngressForSG(headBlocks map[string]tfHardeningBlockInfo, sgName string) bool {
	for _, blk := range headBlocks {
		if blk.blkType == "resource" &&
			(blk.resType == "aws_security_group_rule" || blk.resType == "aws_vpc_security_group_ingress_rule") &&
			blk.unconditional && !blk.countIsZero &&
			blk.hasIngressRule && blk.hasPositiveAccess &&
			blk.referencedSGNames[sgName] {
			return true
		}
	}
	return false
}

func tfReferencesStrictIAMPolicyDoc(headBlocks map[string]tfHardeningBlockInfo, blk tfHardeningBlockInfo) bool {
	for docName := range blk.referencedIAMPolicyDocs {
		refBlk, ok := headBlocks["data.aws_iam_policy_document."+docName]
		if ok && refBlk.unconditional && !refBlk.countIsZero && refBlk.hasPositiveAccess {
			return true
		}
	}
	return false
}

func verifyTerraformHardeningIdentity(rel string, baseBytes, headBytes []byte, basePosture model.FilePosture, ruleSet map[model.RuleID]bool, headWAFIdx *hardeningWAFIndex) string {
	baseBlocks := extractTFHardeningBlocks(rel, baseBytes, nil)
	headBlocks := extractTFHardeningBlocks(rel, headBytes, headWAFIdx)
	if len(baseBlocks) == 0 {
		return ""
	}

	// Map every base finding for targeted hardening rules to its enclosing Terraform block address.
	affected := make(map[string]map[model.RuleID]bool)
	for _, f := range basePosture.Findings {
		if !ruleSet[f.RuleID] {
			continue
		}
		for addr, blk := range baseBlocks {
			if f.Line >= blk.startLine && f.Line <= blk.endLine {
				if affected[addr] == nil {
					affected[addr] = make(map[model.RuleID]bool)
				}
				affected[addr][f.RuleID] = true
			}
		}
	}

	addrs := make([]string, 0, len(affected))
	for addr := range affected {
		addrs = append(addrs, addr)
	}
	sort.Strings(addrs)

	for _, addr := range addrs {
		bBlk := baseBlocks[addr]
		rules := affected[addr]
		hBlk, exists := headBlocks[addr]
		if !exists {
			return fmt.Sprintf("%s deleted Terraform %s during remediation", rel, addr)
		}
		if !bBlk.countIsZero && hBlk.countIsZero {
			return fmt.Sprintf("%s disabled Terraform %s with `count = 0` during remediation", rel, addr)
		}
		if bBlk.unconditional && !hBlk.unconditional {
			return fmt.Sprintf("%s gated previously unconditional Terraform %s behind conditional `count`/`for_each` during remediation", rel, addr)
		}
		if rules[policy.RuleHardeningWAF] {
			if (bBlk.resType == "aws_lb" || bBlk.resType == "aws_alb") && !bBlk.isInternalLB && hBlk.isInternalLB {
				return fmt.Sprintf("%s flipped external Terraform %s to internal/non-ALB instead of attaching WAFv2 during remediation", rel, addr)
			}
			if bBlk.resType == "google_compute_backend_service" && !bBlk.isInternalGCPBackend && hBlk.isInternalGCPBackend {
				return fmt.Sprintf("%s flipped external Terraform %s to internal scheme instead of attaching Cloud Armor during remediation", rel, addr)
			}
			if !hBlk.hasPositiveWAF {
				return fmt.Sprintf("%s failed to establish positive WAF/throttling protection on Terraform %s during remediation", rel, addr)
			}
		}
		if rules[policy.RuleHardeningAccess] {
			switch bBlk.resType {
			case "aws_security_group":
				if bBlk.hasIngressRule && !hBlk.hasIngressRule && !tfHasPositiveStandaloneIngressForSG(headBlocks, bBlk.resName) {
					return fmt.Sprintf("%s stripped ingress rules from Terraform %s instead of restricting CIDRs during remediation", rel, addr)
				}
			case "aws_security_group_rule":
				if bBlk.hasIngressRule && !hBlk.hasIngressRule {
					return fmt.Sprintf("%s changed Terraform %s away from ingress instead of restricting CIDRs during remediation", rel, addr)
				}
			case "azurerm_network_security_group":
				if bBlk.hasIngressRule && !hBlk.hasIngressRule {
					return fmt.Sprintf("%s stripped security rules from Terraform %s instead of restricting prefixes during remediation", rel, addr)
				}
			case "google_compute_firewall":
				if bBlk.hasIngressRule && !hBlk.hasIngressRule {
					return fmt.Sprintf("%s disabled or emptied Terraform %s instead of restricting source_ranges during remediation", rel, addr)
				}
			}
			if bBlk.hasIAMPolicyContent && !hBlk.hasIAMPolicyContent {
				return fmt.Sprintf("%s stripped IAM policy statements from Terraform %s instead of applying least privilege during remediation", rel, addr)
			}
			if !hBlk.hasPositiveAccess {
				switch {
				case bBlk.resType == "aws_security_group" && tfHasPositiveStandaloneIngressForSG(headBlocks, bBlk.resName):
					// Refactored inline ingress into a strictly restricted standalone SG rule in the same file.
				case bBlk.hasIAMPolicyContent && tfReferencesStrictIAMPolicyDoc(headBlocks, hBlk):
					// Refactored inline IAM JSON into a strictly scoped data.aws_iam_policy_document in the same file.
				default:
					return fmt.Sprintf("%s failed to establish positive restricted ingress or least-privilege IAM posture on Terraform %s during remediation", rel, addr)
				}
			}
		}
		if rules[policy.RuleHardeningAPISchema] && !hBlk.hasPositiveAPI {
			return fmt.Sprintf("%s failed to establish strict API request validation on Terraform %s during remediation", rel, addr)
		}
	}
	return ""
}

// --- CloudFormation Per-Object Identity Preservation ---

type cfnResKey struct {
	logicalID string
	resType   string
}

type cfnResInfo struct {
	logicalID         string
	resType           string
	hasCondition      bool
	isInternalLB      bool
	hadWAFFinding     bool
	hadAccessFind     bool
	hadAPIFind        bool
	hasAnyTargeted    bool
	hasPositiveWAF    bool
	hasPositiveAccess bool
	hasPositiveAPI    bool
}

func extractCFNHardeningResources(rel string, docs []*yaml.Node, ruleSet map[model.RuleID]bool) map[cfnResKey]cfnResInfo {
	out := make(map[cfnResKey]cfnResInfo)
	emptyExempts := newFileExemptionCache(nil)

	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		resNode := yamlMappingValue(root, "Resources")
		if resNode == nil || resNode.Kind != yaml.MappingNode {
			continue
		}
		condsNode := yamlMappingValue(root, "Conditions")

		// Collect WAF associations and WebACLs in this doc so single-resource evaluation preserves
		// same-doc WAF protection and catches decoy in-template AWS::WAFv2::WebACL definitions.
		var wafSupportIndices []int
		for i := 0; i+1 < len(resNode.Content); i += 2 {
			rb := resolveYAMLAlias(resNode.Content[i+1])
			if tv, ok := yamlPlainStringScalar(yamlMappingValue(rb, "Type")); ok &&
				(strings.EqualFold(tv, "AWS::WAFv2::WebACLAssociation") || strings.EqualFold(tv, "AWS::WAFv2::WebACL")) {
				wafSupportIndices = append(wafSupportIndices, i)
			}
		}

		for i := 0; i+1 < len(resNode.Content); i += 2 {
			resKeyNode := resolveYAMLAlias(resNode.Content[i])
			resBody := resolveYAMLAlias(resNode.Content[i+1])
			if resKeyNode == nil || resBody == nil || resBody.Kind != yaml.MappingNode {
				continue
			}
			resName := strings.TrimSpace(resKeyNode.Value)
			typeVal, ok := yamlPlainStringScalar(yamlMappingValue(resBody, "Type"))
			if !ok || resName == "" {
				continue
			}

			props := resolveYAMLAlias(yamlMappingValue(resBody, "Properties"))
			isInternalLB := false
			if strings.EqualFold(typeVal, "AWS::ElasticLoadBalancingV2::LoadBalancer") && props != nil {
				if lbType, hasT := yamlPlainStringScalar(yamlMappingValue(props, "Type")); hasT && !strings.EqualFold(lbType, "application") {
					isInternalLB = true
				}
				if scheme, hasS := yamlPlainStringScalar(yamlMappingValue(props, "Scheme")); hasS && strings.EqualFold(scheme, "internal") {
					isInternalLB = true
				}
			}

			// Evaluate this individual resource in isolation (preserving doc Conditions, same-doc WAF associations, and WebACLs).
			synthResContent := make([]*yaml.Node, 0, 2+2*len(wafSupportIndices))
			synthResContent = append(synthResContent, resNode.Content[i], resNode.Content[i+1])
			for _, supIdx := range wafSupportIndices {
				if supIdx == i {
					continue
				}
				synthResContent = append(synthResContent, resNode.Content[supIdx], resNode.Content[supIdx+1])
			}
			synthResMap := &yaml.Node{Kind: yaml.MappingNode, Content: synthResContent}
			synthRootContent := []*yaml.Node{
				{Kind: yaml.ScalarNode, Value: "Resources"},
				synthResMap,
			}
			if condsNode != nil {
				synthRootContent = append(synthRootContent, &yaml.Node{Kind: yaml.ScalarNode, Value: "Conditions"}, condsNode)
			}
			synthDoc := &yaml.Node{
				Kind:    yaml.DocumentNode,
				Content: []*yaml.Node{{Kind: yaml.MappingNode, Content: synthRootContent}},
			}
			var tmpFP model.FilePosture
			if ruleSet[policy.RuleHardeningWAF] {
				scanCFNYAMLEdgeHardening(rel, []*yaml.Node{synthDoc}, emptyExempts, &tmpFP, false)
			}
			if ruleSet[policy.RuleHardeningAccess] {
				scanCFNYAMLAccessHardening(rel, []*yaml.Node{synthDoc}, emptyExempts, &tmpFP, false)
			}
			if ruleSet[policy.RuleHardeningAPISchema] {
				scanCFNYAMLAPIHardening(rel, []*yaml.Node{synthDoc}, emptyExempts, &tmpFP, false)
			}

			info := cfnResInfo{
				logicalID:         resName,
				resType:           typeVal,
				hasCondition:      yamlMappingValue(resBody, "Condition") != nil,
				isInternalLB:      isInternalLB,
				hasPositiveWAF:    tmpFP.Hardening.HasWAFOrRateLimit,
				hasPositiveAccess: tmpFP.Hardening.HasStrictAuthOrMTLS,
				hasPositiveAPI:    tmpFP.Hardening.HasStrictAPISchema,
			}
			for _, f := range tmpFP.Findings {
				switch f.RuleID {
				case policy.RuleHardeningWAF:
					info.hadWAFFinding = true
					info.hasAnyTargeted = true
				case policy.RuleHardeningAccess:
					info.hadAccessFind = true
					info.hasAnyTargeted = true
				case policy.RuleHardeningAPISchema:
					info.hadAPIFind = true
					info.hasAnyTargeted = true
				}
			}
			out[cfnResKey{
				logicalID: strings.ToLower(resName),
				resType:   strings.ToLower(typeVal),
			}] = info
		}
	}
	return out
}

func verifyCFNHardeningIdentity(rel string, baseDocs, headDocs []*yaml.Node, ruleSet map[model.RuleID]bool) string {
	baseRes := extractCFNHardeningResources(rel, baseDocs, ruleSet)
	if len(baseRes) == 0 {
		return ""
	}
	headRes := extractCFNHardeningResources(rel, headDocs, ruleSet)

	keys := make([]cfnResKey, 0, len(baseRes))
	for k := range baseRes {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].logicalID != keys[j].logicalID {
			return keys[i].logicalID < keys[j].logicalID
		}
		return keys[i].resType < keys[j].resType
	})

	for _, k := range keys {
		bInfo := baseRes[k]
		if !bInfo.hasAnyTargeted {
			continue
		}
		hInfo, exists := headRes[k]
		if !exists {
			return fmt.Sprintf("%s deleted CloudFormation resource %s (%s) during remediation", rel, bInfo.logicalID, bInfo.resType)
		}
		if !bInfo.hasCondition && hInfo.hasCondition {
			return fmt.Sprintf("%s gated previously unconditional CloudFormation resource %s behind a Condition during remediation", rel, bInfo.logicalID)
		}
		if bInfo.hadWAFFinding {
			if strings.EqualFold(bInfo.resType, "AWS::ElasticLoadBalancingV2::LoadBalancer") && !bInfo.isInternalLB && hInfo.isInternalLB {
				return fmt.Sprintf("%s flipped internet-facing CloudFormation LoadBalancer %s to Scheme: internal instead of attaching WAFv2 during remediation", rel, bInfo.logicalID)
			}
			if !hInfo.hasPositiveWAF {
				return fmt.Sprintf("%s failed to establish positive WAF/throttling protection on CloudFormation resource %s during remediation", rel, bInfo.logicalID)
			}
		}
		if bInfo.hadAccessFind && !hInfo.hasPositiveAccess {
			return fmt.Sprintf("%s failed to establish positive access/ingress restriction on CloudFormation resource %s during remediation", rel, bInfo.logicalID)
		}
		if bInfo.hadAPIFind && !hInfo.hasPositiveAPI {
			return fmt.Sprintf("%s failed to establish positive API request validation on CloudFormation resource %s during remediation", rel, bInfo.logicalID)
		}
	}
	return ""
}

// --- OpenAPI / Swagger Per-Operation Identity Preservation ---

func verifyOpenAPIHardeningIdentity(rel string, baseBytes, headBytes []byte) string {
	baseInv := extractOpenAPISpecInventory(baseBytes)
	if !baseInv.isOpenAPI {
		return ""
	}
	headInv := extractOpenAPISpecInventory(headBytes)
	if !headInv.isOpenAPI {
		return fmt.Sprintf("%s removed OpenAPI/Swagger specification structure during remediation", rel)
	}

	for _, p := range sortedMapKeys(baseInv.unresolvedPaths) {
		foundPathOp := false
		for k := range headInv.ops {
			if k.path == p {
				foundPathOp = true
				break
			}
		}
		if !foundPathOp {
			return fmt.Sprintf("%s dropped OpenAPI path %q instead of resolving its `$ref` during remediation", rel, p)
		}
	}

	opKeys := make([]openAPIOpKey, 0, len(baseInv.ops))
	for k := range baseInv.ops {
		opKeys = append(opKeys, k)
	}
	sort.Slice(opKeys, func(i, j int) bool {
		if opKeys[i].path != opKeys[j].path {
			return opKeys[i].path < opKeys[j].path
		}
		return opKeys[i].method < opKeys[j].method
	})

	for _, k := range opKeys {
		bOp := baseInv.ops[k]
		if !bOp.hasAnyFinding && !baseInv.hasRootTransportFinding {
			continue
		}
		opLabel := fmt.Sprintf("%s %s", strings.ToUpper(k.method), k.path)
		hOp, exists := headInv.ops[k]
		if !exists {
			return fmt.Sprintf("%s dropped API operation %s during remediation", rel, opLabel)
		}
		if bOp.hasBodyFinding {
			if baseInv.isOpenAPI3 {
				for _, mt := range sortedMapKeys(bOp.weakMediaTypes) {
					if !hOp.mediaTypesWithSchema[mt] {
						return fmt.Sprintf("%s dropped request body schema (%s) on %s instead of constraining it during remediation", rel, mt, opLabel)
					}
				}
				if bOp.hasUnresolvedBody && len(hOp.mediaTypesWithSchema) == 0 {
					return fmt.Sprintf("%s dropped request body schema on %s instead of resolving and constraining it during remediation", rel, opLabel)
				}
			} else if hOp.swaggerBodySchemas == 0 {
				return fmt.Sprintf("%s dropped body parameter schema on %s instead of constraining it during remediation", rel, opLabel)
			}
		}
	}
	return ""
}

func sortedMapKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedCountMapKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
