package scanner

import (
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// --- Envoy Pillar 1: WAF & Rate-Limiting ---

type envoyPFCIndexedEntry struct {
	idx      int
	rawKey   string
	isStrKey bool
	val      *yaml.Node
}

type envoyPFCIndex struct {
	byRawKey map[string][]envoyPFCIndexedEntry
	byKey    map[string][]envoyPFCIndexedEntry
	localRL  []envoyPFCIndexedEntry
}

type envoyEdgePerFilterMatch struct {
	val           *yaml.Node
	exactKeyMatch bool
}

type envoyEdgeDocCache struct {
	dupKeys map[*yaml.Node]bool
	pfcIdx  map[*yaml.Node]*envoyPFCIndex
}

func (c *envoyEdgeDocCache) hasDupKeys(node *yaml.Node) bool {
	if node == nil {
		return false
	}
	if c != nil && c.dupKeys != nil {
		if v, ok := c.dupKeys[node]; ok {
			return v
		}
	}
	v := yamlNodeHasDuplicateKeys(node)
	if c != nil {
		if c.dupKeys == nil {
			c.dupKeys = make(map[*yaml.Node]bool)
		}
		c.dupKeys[node] = v
	}
	return v
}

func envoyEdgeConsumeVisit(visits *int, budgetExceeded *bool) bool {
	if budgetExceeded != nil && *budgetExceeded {
		return false
	}
	if visits != nil {
		*visits++
		if *visits > maxScannerYAMLNodeVisits {
			if budgetExceeded != nil {
				*budgetExceeded = true
			}
			return false
		}
	}
	return true
}

func scanEnvoyEdgeHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	type docResult struct {
		findings   []model.Finding
		controls   []string
		hasMissing bool
	}
	var results []docResult
	anyBudgetExceeded := false

	for docIdx, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		active := make(map[*yaml.Node]bool)
		activeHCM := make(map[*yaml.Node]bool)
		docCache := &envoyEdgeDocCache{
			dupKeys: map[*yaml.Node]bool{root: !allowPositive},
			pfcIdx:  make(map[*yaml.Node]*envoyPFCIndex),
		}
		hcmIdx := 0
		visits := 0
		budgetExceeded := false
		var docFP model.FilePosture
		walkEnvoyEdgeNode(relPath, root, 0, active, activeHCM, false, "", &hcmIdx, &visits, &budgetExceeded, docCache, exempts, &docFP, isTest, allowPositive)
		if budgetExceeded {
			if hcmIdx > 0 || yamlDocHasEnvoyEdgeAST(root) {
				anyBudgetExceeded = true
				lineNo := maxLine(root.Line, 1)
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, lineNo)
				results = append(results, docResult{
					hasMissing: true,
					findings: []model.Finding{{
						Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("envoy-yaml-budget-exceeded:%d", docIdx+1)),
						RuleID:      policy.RuleHardeningWAF,
						File:        relPath,
						Line:        lineNo,
						Message:     fmt.Sprintf("Envoy YAML document #%d exceeds maximum node traversal budget (%d visits); failing closed on WAF/rate-limiting verification", docIdx+1, maxScannerYAMLNodeVisits),
						Remediation: "Remove deeply nested or exponentially expanding YAML anchors/aliases so every Envoy HttpConnectionManager can be statically verified for active rate-limiting or WAF protection.",
						Severity:    model.SeverityError,
						Posture:     model.PostureQuantumVulnerable,
						Exempted:    exempt,
						ExemptNote:  exemptNote,
						IsTest:      isTest,
					}},
				})
			}
			continue
		}
		results = append(results, docResult{
			findings:   docFP.Findings,
			controls:   docFP.Hardening.WAFControls,
			hasMissing: docFP.Hardening.HasMissingWAFOrRateLimit,
		})
	}

	for _, r := range results {
		fp.Findings = append(fp.Findings, r.findings...)
		if r.hasMissing {
			fp.Hardening.HasMissingWAFOrRateLimit = true
		}
		if !anyBudgetExceeded {
			for _, ctrl := range r.controls {
				fp.Hardening.AddWAFControl(ctrl)
			}
		}
	}
}

func isEnvoyAddressLoopback(addrNode *yaml.Node) bool {
	addrNode = resolveYAMLAlias(addrNode)
	if addrNode == nil || addrNode.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(addrNode) {
		return false
	}
	sock := yamlMappingValue(addrNode, "socket_address")
	if sock == nil {
		sock = yamlMappingValue(addrNode, "socketAddress")
	}
	sock = resolveYAMLAlias(sock)
	if sock == nil || sock.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(sock) {
		return false
	}
	ip, ok := yamlPlainStringScalar(yamlMappingValue(sock, "address"))
	return ok && isLoopbackBindAddr(ip)
}

func isEnvoyListenerLoopbackBudget(listenerNode *yaml.Node, visits *int, budgetExceeded *bool) bool {
	listenerNode = resolveYAMLAlias(listenerNode)
	if listenerNode == nil || listenerNode.Kind != yaml.MappingNode {
		return false
	}
	sawPrimaryAddr := false
	for i := 0; i+1 < len(listenerNode.Content); i += 2 {
		if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
			return false
		}
		k := resolveYAMLAlias(listenerNode.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		switch k.Value {
		case "address":
			sawPrimaryAddr = true
			if !isEnvoyAddressLoopback(listenerNode.Content[i+1]) {
				return false
			}
		case "additional_addresses", "additionalAddresses":
			addl := resolveYAMLAlias(listenerNode.Content[i+1])
			if addl == nil || isYAMLNullScalar(addl) {
				continue
			}
			if addl.Kind != yaml.SequenceNode {
				return false
			}
			for _, elem := range addl.Content {
				if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
					return false
				}
				entry := resolveYAMLAlias(elem)
				if entry == nil || entry.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(entry) {
					return false
				}
				if !isEnvoyAddressLoopback(yamlMappingValue(entry, "address")) {
					return false
				}
			}
		}
	}
	return sawPrimaryAddr
}

func envoyEdgeHCMConfigNode(hcmNode *yaml.Node) *yaml.Node {
	if hcmNode == nil || hcmNode.Kind != yaml.MappingNode || !isEnvoyHCMNode(hcmNode) {
		return nil
	}
	for _, containerKey := range []string{"listeners", "filter_chains", "filterChains", "default_filter_chain", "defaultFilterChain", "transport_socket", "transportSocket", "clusters", "static_resources", "staticResources"} {
		if yamlMappingValue(hcmNode, containerKey) != nil {
			return nil
		}
	}
	if cfg := envoyHCMConfigNode(hcmNode); cfg != nil {
		return cfg
	}
	cfg := hcmNode
	if tc := yamlMappingValue(hcmNode, "typed_config"); tc != nil && tc.Kind == yaml.MappingNode {
		cfg = tc
	} else if tc := yamlMappingValue(hcmNode, "typedConfig"); tc != nil && tc.Kind == yaml.MappingNode {
		cfg = tc
	} else if c := yamlMappingValue(hcmNode, "config"); c != nil && c.Kind == yaml.MappingNode {
		cfg = c
	}
	return cfg
}

func isEnvoyEdgeRouterType(typeLower string) bool {
	return strings.Contains(typeLower, "filters.http.router.") ||
		strings.Contains(typeLower, "filter.http.router.") ||
		strings.HasSuffix(typeLower, ".router")
}

func isEnvoyEdgeRouterFilter(f *yaml.Node) bool {
	if f == nil || f.Kind != yaml.MappingNode {
		return false
	}
	if name, ok := yamlPlainStringScalar(yamlMappingValue(f, "name")); ok {
		nl := strings.ToLower(strings.TrimSpace(name))
		if nl == "envoy.filters.http.router" || nl == "envoy.router" {
			return true
		}
	}
	for _, k := range []string{"typed_config", "typedConfig"} {
		tc := resolveYAMLAlias(yamlMappingValue(f, k))
		if tc == nil || tc.Kind != yaml.MappingNode {
			continue
		}
		cur := tc
		typeLower := ""
		for depth := 0; depth <= 8 && cur != nil && cur.Kind == yaml.MappingNode; depth++ {
			if typeLower == "" {
				if t, ok := yamlPlainStringScalar(yamlMappingValue(cur, "@type")); ok {
					typeLower = strings.ToLower(strings.TrimSpace(t))
				}
			}
			if typeLower == "" {
				break
			}
			if isEnvoyEdgeRouterType(typeLower) {
				return true
			}
			if !envoyIsTypedStructType(typeLower) {
				break
			}
			typeURL, _ := yamlPlainStringScalar(yamlMappingValue(cur, "type_url"))
			if strings.TrimSpace(typeURL) == "" {
				typeURL, _ = yamlPlainStringScalar(yamlMappingValue(cur, "typeUrl"))
			}
			typeLower = strings.ToLower(strings.TrimSpace(typeURL))
			if typeLower == "" {
				break
			}
			if isEnvoyEdgeRouterType(typeLower) {
				return true
			}
			cur = resolveYAMLAlias(yamlMappingValue(cur, "value"))
		}
	}
	return false
}

func walkEnvoyEdgeNode(relPath string, node *yaml.Node, depth int, active, activeHCM map[*yaml.Node]bool, inLoopback bool, listenerName string, hcmIdx, visits *int, budgetExceeded *bool, docCache *envoyEdgeDocCache, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	if node == nil || depth > maxHardeningYAMLDepth || !envoyEdgeConsumeVisit(visits, budgetExceeded) {
		return
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		walkEnvoyEdgeNode(relPath, node.Alias, depth+1, active, activeHCM, inLoopback, listenerName, hcmIdx, visits, budgetExceeded, docCache, exempts, fp, isTest, allowPositive)
		return
	}

	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			if budgetExceeded != nil && *budgetExceeded {
				return
			}
			walkEnvoyEdgeNode(relPath, ch, depth+1, active, activeHCM, inLoopback, listenerName, hcmIdx, visits, budgetExceeded, docCache, exempts, fp, isTest, allowPositive)
		}
	case yaml.MappingNode:
		// Detect Envoy listener address to avoid flagging loopback-only listeners.
		loopback := inLoopback
		curListener := listenerName
		if yamlMappingValue(node, "filter_chains") != nil || yamlMappingValue(node, "filterChains") != nil ||
			yamlMappingValue(node, "default_filter_chain") != nil || yamlMappingValue(node, "defaultFilterChain") != nil {
			loopback = isEnvoyListenerLoopbackBudget(node, visits, budgetExceeded)
			if budgetExceeded != nil && *budgetExceeded {
				return
			}
			if lname, ok := yamlPlainStringScalar(yamlMappingValue(node, "name")); ok && strings.TrimSpace(lname) != "" {
				curListener = strings.ToLower(strings.TrimSpace(lname))
			}
		}

		if cfg := envoyEdgeHCMConfigNode(node); cfg != nil && !activeHCM[cfg] {
			activeHCM[cfg] = true
			defer delete(activeHCM, cfg)
			if !loopback {
				*hcmIdx++
				inspectEnvoyHCM(relPath, *hcmIdx, curListener, node, visits, budgetExceeded, docCache, exempts, fp, isTest, allowPositive)
				if budgetExceeded != nil && *budgetExceeded {
					return
				}
			}
		}

		for i := 0; i+1 < len(node.Content); i += 2 {
			if budgetExceeded != nil && *budgetExceeded {
				return
			}
			k := resolveYAMLAlias(node.Content[i])
			v := node.Content[i+1]
			if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "admin") {
				continue
			}
			walkEnvoyEdgeNode(relPath, v, depth+1, active, activeHCM, loopback, curListener, hcmIdx, visits, budgetExceeded, docCache, exempts, fp, isTest, allowPositive)
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
}

func isEnvoyHCMNode(m *yaml.Node) bool {
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	if name, ok := yamlPlainStringScalar(yamlMappingValue(m, "name")); ok {
		lower := strings.ToLower(name)
		if strings.Contains(lower, "http_connection_manager") {
			return true
		}
	}
	if t, ok := yamlPlainStringScalar(yamlMappingValue(m, "@type")); ok {
		if strings.Contains(strings.ToLower(t), "httpconnectionmanager") {
			return true
		}
	}
	return yamlMappingValue(m, "http_filters") != nil || yamlMappingValue(m, "httpFilters") != nil
}

type envoyFilterKind uint8

const (
	envoyFilterNone envoyFilterKind = iota
	envoyFilterLocalRateLimit
	envoyFilterGlobalRateLimit
	envoyFilterWasmWAF
)

type envoyActiveProtectionFilter struct {
	name    string
	rawName string
	kind    envoyFilterKind
}

func inspectEnvoyHCM(relPath string, idx int, listenerName string, hcmNode *yaml.Node, visits *int, budgetExceeded *bool, docCache *envoyEdgeDocCache, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	cfg := hcmNode
	if tc := yamlMappingValue(hcmNode, "typed_config"); tc != nil && tc.Kind == yaml.MappingNode {
		cfg = tc
	} else if tc := yamlMappingValue(hcmNode, "typedConfig"); tc != nil && tc.Kind == yaml.MappingNode {
		cfg = tc
	} else if c := yamlMappingValue(hcmNode, "config"); c != nil && c.Kind == yaml.MappingNode {
		cfg = c
	}

	httpFilters := yamlMappingValue(cfg, "http_filters")
	if httpFilters == nil {
		httpFilters = yamlMappingValue(cfg, "httpFilters")
	}

	var activeFilters []envoyActiveProtectionFilter
	if httpFilters != nil && httpFilters.Kind == yaml.SequenceNode {
		for _, elem := range httpFilters.Content {
			if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
				return
			}
			f := resolveYAMLAlias(elem)
			if f == nil || f.Kind != yaml.MappingNode {
				continue
			}
			if isEnvoyEdgeRouterFilter(f) {
				break
			}
			if af, ok := classifyActiveEnvoyRateLimitOrWAFFilter(f, docCache); ok {
				activeFilters = append(activeFilters, af)
			}
		}
	}

	hasProtection := envoyHCMHasEffectiveProtection(cfg, activeFilters, visits, budgetExceeded, docCache)
	if budgetExceeded != nil && *budgetExceeded {
		return
	}

	if hasProtection {
		if allowPositive {
			var statPrefix string
			if sp, ok := yamlPlainStringScalar(yamlMappingValue(cfg, "stat_prefix")); ok && strings.TrimSpace(sp) != "" {
				statPrefix = strings.ToLower(strings.TrimSpace(sp))
			} else if sp, ok := yamlPlainStringScalar(yamlMappingValue(cfg, "statPrefix")); ok && strings.TrimSpace(sp) != "" {
				statPrefix = strings.ToLower(strings.TrimSpace(sp))
			}
			key := fmt.Sprintf("envoy-ratelimit:hcm#%d", idx)
			switch {
			case listenerName != "" && statPrefix != "":
				key = fmt.Sprintf("envoy-ratelimit:%s:%s", listenerName, statPrefix)
			case listenerName != "":
				key = "envoy-ratelimit:" + listenerName
			case statPrefix != "":
				key = "envoy-ratelimit:" + statPrefix
			}
			fp.Hardening.AddWAFControl(key)
		}
		return
	}

	fp.Hardening.HasMissingWAFOrRateLimit = true
	lineNo := hcmNode.Line
	secLine := lineNo
	if httpFilters != nil && httpFilters.Line > 0 {
		secLine = httpFilters.Line
	}
	if lineNo <= 0 {
		lineNo = maxLine(secLine, 1)
	}
	exempt, exemptNote := lookupExemptionLines(exempts, lineNo, secLine)
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("envoy-hcm-ratelimit:%d", idx)),
		RuleID:      policy.RuleHardeningWAF,
		File:        relPath,
		Line:        lineNo,
		Message:     fmt.Sprintf("Envoy HttpConnectionManager #%d lacks active rate-limiting or WAF HTTP filter (`local_ratelimit`, `ratelimit`, or `wasm`)", idx),
		Remediation: "Add an actively enforced `envoy.filters.http.local_ratelimit` (with `typed_config.@type`, `token_bucket.max_tokens > 0`, and non-zero `filter_enabled`/`filter_enforced`), global `envoy.filters.http.ratelimit` (with `typed_config.@type`, route-level `rate_limits`, and without `failure_mode_deny: false`), or WAF `envoy.filters.http.wasm` filter to `http_filters` without route-level `disabled: true` overrides.",
		Severity:    model.SeverityError,
		Posture:     model.PostureQuantumVulnerable,
		Exempted:    exempt,
		ExemptNote:  exemptNote,
		IsTest:      isTest,
	})
}

func classifyActiveEnvoyRateLimitOrWAFFilter(f *yaml.Node, docCache *envoyEdgeDocCache) (envoyActiveProtectionFilter, bool) {
	if disabledNode := yamlMappingValue(f, "disabled"); disabledNode != nil {
		if b, ok := extractEnvoyBoolValue(disabledNode); ok && b {
			return envoyActiveProtectionFilter{}, false
		}
	}
	rawName, hasRawName := yamlRawStringScalar(yamlMappingValue(f, "name"))
	if !hasRawName {
		rawName = ""
	}
	nameLower := strings.ToLower(strings.TrimSpace(rawName))

	var tc *yaml.Node
	var typeLower string
	for _, k := range []string{"typed_config", "typedConfig"} {
		if node := yamlMappingValue(f, k); node != nil && node.Kind == yaml.MappingNode {
			tc = node
			if t, ok := yamlPlainStringScalar(yamlMappingValue(node, "@type")); ok {
				typeLower = strings.ToLower(strings.TrimSpace(t))
			}
			break
		}
	}
	// Classify strictly by typed_config.@type so filter names alone cannot spoof rate-limiting/WAF.
	if tc == nil || typeLower == "" {
		return envoyActiveProtectionFilter{}, false
	}

	if strings.Contains(typeLower, "local_ratelimit") || strings.Contains(typeLower, "localratelimit") {
		if !envoyLocalRateLimitConfigActive(tc) {
			return envoyActiveProtectionFilter{}, false
		}
		if nameLower == "" {
			nameLower = "envoy.filters.http.local_ratelimit"
		}
		return envoyActiveProtectionFilter{name: nameLower, rawName: rawName, kind: envoyFilterLocalRateLimit}, true
	}

	isGlobalRL := strings.Contains(typeLower, "filters.http.ratelimit.") ||
		strings.Contains(typeLower, "filter.http.rate_limit.") ||
		strings.HasSuffix(typeLower, ".ratelimit")
	if isGlobalRL {
		if !envoyGlobalRateLimitConfigActive(tc, docCache) {
			return envoyActiveProtectionFilter{}, false
		}
		if nameLower == "" {
			nameLower = "envoy.filters.http.ratelimit"
		}
		return envoyActiveProtectionFilter{name: nameLower, rawName: rawName, kind: envoyFilterGlobalRateLimit}, true
	}

	isWasm := strings.Contains(typeLower, "filters.http.wasm.") ||
		strings.Contains(typeLower, "extensions.filters.http.wasm") ||
		strings.HasSuffix(typeLower, ".wasm")
	if isWasm {
		if !envoyWasmConfigActive(tc, docCache) {
			return envoyActiveProtectionFilter{}, false
		}
		if nameLower == "" {
			nameLower = "envoy.filters.http.wasm"
		}
		return envoyActiveProtectionFilter{name: nameLower, rawName: rawName, kind: envoyFilterWasmWAF}, true
	}

	return envoyActiveProtectionFilter{}, false
}

func envoyGlobalRateLimitConfigActive(tc *yaml.Node, docCache *envoyEdgeDocCache) bool {
	if tc == nil || tc.Kind != yaml.MappingNode || docCache.hasDupKeys(tc) {
		return false
	}
	dom, okDom := yamlPlainStringScalar(yamlMappingValue(tc, "domain"))
	if !okDom || strings.TrimSpace(dom) == "" {
		return false
	}
	// In Envoy's RateLimit proto3 schema, failure_mode_deny defaults to false (fail-open).
	// Require an explicit failure_mode_deny: true.
	explicitDenyTrue := false
	for _, k := range []string{"failure_mode_deny", "failureModeDeny"} {
		if fmd := yamlMappingValue(tc, k); fmd != nil {
			b, ok := extractEnvoyBoolValue(fmd)
			if !ok || !b {
				return false
			}
			explicitDenyTrue = true
		}
	}
	return explicitDenyTrue
}

func envoyWasmNodeFailsOpen(node *yaml.Node) bool {
	if node == nil || node.Kind != yaml.MappingNode {
		return false
	}
	for _, k := range []string{"fail_open", "failOpen"} {
		if fo := yamlMappingValue(node, k); fo != nil {
			if b, ok := extractEnvoyBoolValue(fo); !ok || b {
				return true
			}
		}
	}
	for _, k := range []string{"failure_policy", "failurePolicy"} {
		if fpNode := yamlMappingValue(node, k); fpNode != nil {
			if v, ok := yamlPlainIntScalar(fpNode); ok && v == 2 {
				return true
			}
			if s, ok := yamlPlainStringScalar(fpNode); ok {
				trimmed := strings.TrimSpace(s)
				if strings.EqualFold(trimmed, "fail_open") || trimmed == "2" {
					return true
				}
			}
		}
	}
	return false
}

func envoyWasmConfigActive(tc *yaml.Node, docCache *envoyEdgeDocCache) bool {
	if tc == nil || tc.Kind != yaml.MappingNode || docCache.hasDupKeys(tc) {
		return false
	}
	if envoyWasmNodeFailsOpen(tc) {
		return false
	}
	cfg := resolveYAMLAlias(yamlMappingValue(tc, "config"))
	if cfg == nil || cfg.Kind != yaml.MappingNode || len(cfg.Content) == 0 || docCache.hasDupKeys(cfg) {
		return false
	}
	if envoyWasmNodeFailsOpen(cfg) {
		return false
	}
	for _, k := range []string{"vm_config", "vmConfig"} {
		if vm := resolveYAMLAlias(yamlMappingValue(cfg, k)); vm != nil && vm.Kind == yaml.MappingNode && len(vm.Content) > 0 && !docCache.hasDupKeys(vm) {
			return true
		}
	}
	return false
}

func envoyLocalRateLimitConfigActive(tc *yaml.Node) bool {
	if tc == nil || tc.Kind != yaml.MappingNode {
		return false
	}
	tb := yamlMappingValue(tc, "token_bucket")
	if tb == nil {
		tb = yamlMappingValue(tc, "tokenBucket")
	}
	if tb == nil || tb.Kind != yaml.MappingNode {
		return false
	}
	maxTokNode := yamlMappingValue(tb, "max_tokens")
	if maxTokNode == nil {
		maxTokNode = yamlMappingValue(tb, "maxTokens")
	}
	maxTok, okMax := yamlPlainIntScalar(maxTokNode)
	if !okMax || maxTok <= 0 {
		return false
	}
	// In Envoy's LocalRateLimit proto3 schema, omitting filter_enabled or filter_enforced
	// defaults to 0% (disabled / shadow-only). Require both to be explicitly present with numerator > 0.
	hasEnabled := false
	for _, key := range []string{"filter_enabled", "filterEnabled"} {
		if fe := yamlMappingValue(tc, key); fe != nil {
			if envoyFractionalPercentIsZero(fe) {
				return false
			}
			hasEnabled = true
		}
	}
	hasEnforced := false
	for _, key := range []string{"filter_enforced", "filterEnforced"} {
		if fe := yamlMappingValue(tc, key); fe != nil {
			if envoyFractionalPercentIsZero(fe) {
				return false
			}
			hasEnforced = true
		}
	}
	return hasEnabled && hasEnforced
}

func envoyFractionalPercentIsZero(node *yaml.Node) bool {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return true
	}
	dv := yamlMappingValue(node, "default_value")
	if dv == nil {
		dv = yamlMappingValue(node, "defaultValue")
	}
	dv = resolveYAMLAlias(dv)
	if dv == nil || dv.Kind != yaml.MappingNode {
		return true
	}
	numNode := yamlMappingValue(dv, "numerator")
	if numNode == nil {
		return true
	}
	num, ok := yamlPlainIntScalar(numNode)
	return !ok || num <= 0
}

func envoyNodeHasActiveRateLimits(node *yaml.Node, visits *int, budgetExceeded *bool) bool {
	if node == nil || node.Kind != yaml.MappingNode {
		return false
	}
	rl := yamlMappingValue(node, "rate_limits")
	if rl == nil {
		rl = yamlMappingValue(node, "rateLimits")
	}
	if rl == nil || rl.Kind != yaml.SequenceNode || len(rl.Content) == 0 {
		return false
	}
	for _, elem := range rl.Content {
		if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
			return false
		}
		m := resolveYAMLAlias(elem)
		if m == nil || m.Kind != yaml.MappingNode || len(m.Content) == 0 {
			continue
		}
		actions := yamlMappingValue(m, "actions")
		if actions != nil && actions.Kind == yaml.SequenceNode && len(actions.Content) > 0 {
			return true
		}
	}
	return false
}

func envoyRouteHasGlobalRateLimits(vh, route *yaml.Node, ignoreVHRateLimits bool, visits *int, budgetExceeded *bool) bool {
	vhHasRL := !ignoreVHRateLimits && envoyNodeHasActiveRateLimits(vh, visits, budgetExceeded)
	if budgetExceeded != nil && *budgetExceeded {
		return false
	}
	if route == nil {
		return vhHasRL
	}
	routeAction := yamlMappingValue(route, "route")
	if routeAction != nil && routeAction.Kind == yaml.MappingNode {
		if envoyNodeHasActiveRateLimits(routeAction, visits, budgetExceeded) {
			return true
		}
		if budgetExceeded != nil && *budgetExceeded {
			return false
		}
		for _, k := range []string{"include_vh_rate_limits", "includeVhRateLimits"} {
			if inc := yamlMappingValue(routeAction, k); inc != nil {
				if b, ok := extractEnvoyBoolValue(inc); ok && !b {
					return false
				}
			}
		}
	}
	return vhHasRL
}

func envoyPerFilterEntryIgnoresVHRateLimits(entry *yaml.Node, visits *int, budgetExceeded *bool, docCache *envoyEdgeDocCache) bool {
	return envoyPerFilterEntryIgnoresVHRateLimitsDepth(entry, "", 0, visits, budgetExceeded, docCache)
}

func envoyPerFilterEntryIgnoresVHRateLimitsDepth(entry *yaml.Node, effectiveType string, depth int, visits *int, budgetExceeded *bool, docCache *envoyEdgeDocCache) bool {
	if depth > maxHardeningYAMLDepth || !envoyEdgeConsumeVisit(visits, budgetExceeded) {
		return true
	}
	entry = resolveYAMLAlias(entry)
	if entry == nil || entry.Kind != yaml.MappingNode || len(entry.Content) == 0 || docCache.hasDupKeys(entry) {
		return false
	}
	typeLower := strings.ToLower(strings.TrimSpace(effectiveType))
	if typeLower == "" {
		if t, ok := yamlPlainStringScalar(yamlMappingValue(entry, "@type")); ok && strings.TrimSpace(t) != "" {
			typeLower = strings.ToLower(strings.TrimSpace(t))
		}
	}
	if envoyIsTypedStructType(typeLower) {
		typeURL, _ := yamlPlainStringScalar(yamlMappingValue(entry, "type_url"))
		if strings.TrimSpace(typeURL) == "" {
			typeURL, _ = yamlPlainStringScalar(yamlMappingValue(entry, "typeUrl"))
		}
		if strings.TrimSpace(typeURL) == "" {
			return true
		}
		val := resolveYAMLAlias(yamlMappingValue(entry, "value"))
		return envoyPerFilterEntryIgnoresVHRateLimitsDepth(val, typeURL, depth+1, visits, budgetExceeded, docCache)
	}
	if envoyIsFilterConfigType(typeLower) {
		inner := resolveYAMLAlias(yamlMappingValue(entry, "config"))
		return envoyPerFilterEntryIgnoresVHRateLimitsDepth(inner, "", depth+1, visits, budgetExceeded, docCache)
	}
	for _, key := range []string{"vh_rate_limits", "vhRateLimits"} {
		if vNode := yamlMappingValue(entry, key); vNode != nil {
			if iv, ok := yamlPlainIntScalar(vNode); ok {
				if iv == 2 {
					return true
				}
				if iv != 0 && iv != 1 {
					return true
				}
				continue
			}
			if sv, ok := yamlPlainStringScalar(vNode); ok {
				trimmed := strings.ToLower(strings.TrimSpace(sv))
				if trimmed == "ignore" || trimmed == "2" {
					return true
				}
				if trimmed != "override" && trimmed != "include" && trimmed != "0" && trimmed != "1" {
					return true
				}
				continue
			}
			return true
		}
	}
	return false
}

func envoyWeightedClusterIsZeroWeight(cl *yaml.Node) bool {
	if cl == nil || cl.Kind != yaml.MappingNode {
		return false
	}
	wNode := resolveYAMLAlias(yamlMappingValue(cl, "weight"))
	if wNode == nil {
		return false
	}
	if v, ok := yamlPlainIntScalar(wNode); ok {
		return v <= 0
	}
	if wNode.Kind == yaml.MappingNode {
		if valNode := resolveYAMLAlias(yamlMappingValue(wNode, "value")); valNode != nil {
			if v, ok := yamlPlainIntScalar(valNode); ok {
				return v <= 0
			}
		}
	}
	return false
}

func envoyTypedPerFilterConfigStrict(node *yaml.Node) (pfc *yaml.Node, invalid bool) {
	return envoyTypedPerFilterConfigStrictBudget(node, nil, nil, nil)
}

func envoyTypedPerFilterConfigStrictBudget(node *yaml.Node, docCache *envoyEdgeDocCache, visits *int, budgetExceeded *bool) (pfc *yaml.Node, invalid bool) {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil, false
	}
	count := 0
	for i := 0; i+1 < len(node.Content); i += 2 {
		if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
			return nil, true
		}
		k := resolveYAMLAlias(node.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		if k.Value == "typed_per_filter_config" || k.Value == "typedPerFilterConfig" {
			count++
			val := resolveYAMLAlias(node.Content[i+1])
			if val == nil || isYAMLNullScalar(val) {
				continue
			}
			if val.Kind != yaml.MappingNode || docCache.hasDupKeys(val) {
				return nil, true
			}
			pfc = val
		}
	}
	if count > 1 {
		return nil, true
	}
	return pfc, false
}

func envoyHCMHasEffectiveProtection(cfg *yaml.Node, activeFilters []envoyActiveProtectionFilter, visits *int, budgetExceeded *bool, docCache *envoyEdgeDocCache) bool {
	if len(activeFilters) == 0 {
		return false
	}
	rc := yamlMappingValue(cfg, "route_config")
	if rc == nil {
		rc = yamlMappingValue(cfg, "routeConfig")
	}
	var rcPFC *yaml.Node
	var vhosts *yaml.Node
	if rc != nil && rc.Kind == yaml.MappingNode {
		var rcInvalid bool
		rcPFC, rcInvalid = envoyTypedPerFilterConfigStrictBudget(rc, docCache, visits, budgetExceeded)
		if rcInvalid || (budgetExceeded != nil && *budgetExceeded) {
			return false
		}
		vhosts = yamlMappingValue(rc, "virtual_hosts")
		if vhosts == nil {
			vhosts = yamlMappingValue(rc, "virtualHosts")
		}
	}
	if vhosts == nil || vhosts.Kind != yaml.SequenceNode || len(vhosts.Content) == 0 {
		// Without static route_config virtual_hosts, global ratelimit cannot be verified to have
		// route-level rate_limits; require an active local_ratelimit or wasm filter not disabled
		// at route_config.typed_per_filter_config.
		for _, af := range activeFilters {
			if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
				return false
			}
			if af.kind == envoyFilterGlobalRateLimit {
				continue
			}
			entries := lookupEnvoyPerFilterEntries(rcPFC, af, docCache, visits, budgetExceeded)
			if budgetExceeded != nil && *budgetExceeded {
				return false
			}
			if len(entries) > 0 {
				disabled := false
				for _, entry := range entries {
					if envoyPerFilterEntryDisables(entry.val, af.kind, visits, budgetExceeded, docCache) {
						disabled = true
						break
					}
				}
				if budgetExceeded != nil && *budgetExceeded {
					return false
				}
				if disabled {
					continue
				}
			}
			return true
		}
		return false
	}

	for _, vhElem := range vhosts.Content {
		if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
			return false
		}
		vh := resolveYAMLAlias(vhElem)
		if vh == nil || vh.Kind != yaml.MappingNode {
			continue
		}
		vhPFC, vhInvalid := envoyTypedPerFilterConfigStrictBudget(vh, docCache, visits, budgetExceeded)
		if vhInvalid || (budgetExceeded != nil && *budgetExceeded) {
			return false
		}
		routes := yamlMappingValue(vh, "routes")
		if routes == nil || routes.Kind != yaml.SequenceNode || len(routes.Content) == 0 {
			if !envoyAnyFilterProtectsRoute(activeFilters, vh, nil, rcPFC, vhPFC, nil, nil, visits, budgetExceeded, docCache) {
				return false
			}
			continue
		}
		for _, rElem := range routes.Content {
			if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
				return false
			}
			r := resolveYAMLAlias(rElem)
			if r == nil || r.Kind != yaml.MappingNode {
				continue
			}
			rPFC, rInvalid := envoyTypedPerFilterConfigStrictBudget(r, docCache, visits, budgetExceeded)
			if rInvalid || (budgetExceeded != nil && *budgetExceeded) {
				return false
			}
			// Inspect every non-zero-weight cluster in route.weighted_clusters.clusters[] for per-filter disables.
			checkedCluster := false
			if routeAction := resolveYAMLAlias(yamlMappingValue(r, "route")); routeAction != nil && routeAction.Kind == yaml.MappingNode {
				wc := resolveYAMLAlias(yamlMappingValue(routeAction, "weighted_clusters"))
				if wc == nil {
					wc = resolveYAMLAlias(yamlMappingValue(routeAction, "weightedClusters"))
				}
				if wc != nil && wc.Kind == yaml.MappingNode {
					if clusters := resolveYAMLAlias(yamlMappingValue(wc, "clusters")); clusters != nil && clusters.Kind == yaml.SequenceNode {
						for _, clElem := range clusters.Content {
							if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
								return false
							}
							cl := resolveYAMLAlias(clElem)
							if cl == nil || cl.Kind != yaml.MappingNode {
								continue
							}
							if envoyWeightedClusterIsZeroWeight(cl) {
								continue
							}
							checkedCluster = true
							clPFC, clInvalid := envoyTypedPerFilterConfigStrictBudget(cl, docCache, visits, budgetExceeded)
							if clInvalid || (budgetExceeded != nil && *budgetExceeded) {
								return false
							}
							if !envoyAnyFilterProtectsRoute(activeFilters, vh, r, rcPFC, vhPFC, rPFC, clPFC, visits, budgetExceeded, docCache) {
								return false
							}
						}
					}
				}
			}
			if !checkedCluster {
				if !envoyAnyFilterProtectsRoute(activeFilters, vh, r, rcPFC, vhPFC, rPFC, nil, visits, budgetExceeded, docCache) {
					return false
				}
			}
		}
	}
	return true
}

func envoyAnyFilterProtectsRoute(activeFilters []envoyActiveProtectionFilter, vh, route, rcPFC, vhPFC, routePFC, clusterPFC *yaml.Node, visits *int, budgetExceeded *bool, docCache *envoyEdgeDocCache) bool {
	if budgetExceeded != nil && *budgetExceeded {
		return false
	}
	for _, af := range activeFilters {
		if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
			return false
		}
		disabled := false
		ignoreVHRL := false
		for _, pfc := range []*yaml.Node{rcPFC, vhPFC, routePFC, clusterPFC} {
			if pfc == nil {
				continue
			}
			entries := lookupEnvoyPerFilterEntries(pfc, af, docCache, visits, budgetExceeded)
			if budgetExceeded != nil && *budgetExceeded {
				return false
			}
			if len(entries) > 0 {
				levelDisables := false
				levelIgnoresVHRL := false
				hasExactMatch := false
				for _, entry := range entries {
					if entry.exactKeyMatch {
						hasExactMatch = true
					}
					if envoyPerFilterEntryDisables(entry.val, af.kind, visits, budgetExceeded, docCache) {
						levelDisables = true
						break
					}
					if af.kind == envoyFilterGlobalRateLimit && envoyPerFilterEntryIgnoresVHRateLimits(entry.val, visits, budgetExceeded, docCache) {
						levelIgnoresVHRL = true
					}
				}
				if budgetExceeded != nil && *budgetExceeded {
					return false
				}
				// Mismatched or alias typed_per_filter_config keys conservatively weaken/disable,
				// but ONLY an exact raw filter-name match can clear an inherited disable or vh_rate_limits ignore.
				if levelDisables {
					disabled = true
				} else if hasExactMatch {
					disabled = false
				}
				if af.kind == envoyFilterGlobalRateLimit {
					if levelIgnoresVHRL {
						ignoreVHRL = true
					} else if hasExactMatch && !levelDisables {
						ignoreVHRL = false
					}
				}
			}
		}
		if disabled {
			continue
		}
		if af.kind == envoyFilterGlobalRateLimit && !envoyRouteHasGlobalRateLimits(vh, route, ignoreVHRL, visits, budgetExceeded) {
			if budgetExceeded != nil && *budgetExceeded {
				return false
			}
			continue
		}
		return true
	}
	return false
}

func buildEnvoyPFCIndex(pfc *yaml.Node, visits *int, budgetExceeded *bool) (*envoyPFCIndex, bool) {
	idx := &envoyPFCIndex{
		byRawKey: make(map[string][]envoyPFCIndexedEntry, len(pfc.Content)/2),
		byKey:    make(map[string][]envoyPFCIndexedEntry, len(pfc.Content)/2),
	}
	for i := 0; i+1 < len(pfc.Content); i += 2 {
		if !envoyEdgeConsumeVisit(visits, budgetExceeded) {
			return nil, false
		}
		k := resolveYAMLAlias(pfc.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		rawKey, isStrKey := yamlRawStringScalar(k)
		kl := strings.ToLower(strings.TrimSpace(k.Value))
		entry := envoyPFCIndexedEntry{idx: i, rawKey: rawKey, isStrKey: isStrKey, val: resolveYAMLAlias(pfc.Content[i+1])}
		if isStrKey {
			idx.byRawKey[rawKey] = append(idx.byRawKey[rawKey], entry)
		}
		idx.byKey[kl] = append(idx.byKey[kl], entry)
		if strings.Contains(kl, "local_ratelimit") || strings.Contains(kl, "localratelimit") {
			idx.localRL = append(idx.localRL, entry)
		}
	}
	return idx, true
}

func mergeEnvoyPFCIndexedEntries(a, b []envoyPFCIndexedEntry) []envoyPFCIndexedEntry {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	out := make([]envoyPFCIndexedEntry, 0, len(a)+len(b))
	ai, bi := 0, 0
	for ai < len(a) && bi < len(b) {
		switch {
		case a[ai].idx < b[bi].idx:
			out = append(out, a[ai])
			ai++
		case b[bi].idx < a[ai].idx:
			out = append(out, b[bi])
			bi++
		default:
			out = append(out, a[ai])
			ai++
			bi++
		}
	}
	out = append(out, a[ai:]...)
	out = append(out, b[bi:]...)
	return out
}

func lookupEnvoyPerFilterEntries(pfc *yaml.Node, af envoyActiveProtectionFilter, docCache *envoyEdgeDocCache, visits *int, budgetExceeded *bool) []envoyEdgePerFilterMatch {
	if pfc == nil || pfc.Kind != yaml.MappingNode || (budgetExceeded != nil && *budgetExceeded) {
		return nil
	}
	var idx *envoyPFCIndex
	if docCache != nil && docCache.pfcIdx != nil {
		idx = docCache.pfcIdx[pfc]
	}
	if idx == nil {
		var ok bool
		idx, ok = buildEnvoyPFCIndex(pfc, visits, budgetExceeded)
		if !ok {
			return nil
		}
		if docCache != nil {
			if docCache.pfcIdx == nil {
				docCache.pfcIdx = make(map[*yaml.Node]*envoyPFCIndex)
			}
			docCache.pfcIdx[pfc] = idx
		}
	}

	var exact []envoyPFCIndexedEntry
	if af.rawName != "" {
		exact = idx.byRawKey[af.rawName]
	}
	norm := idx.byKey[af.name]
	var extra []envoyPFCIndexedEntry
	switch af.kind {
	case envoyFilterLocalRateLimit:
		extra = idx.localRL
	case envoyFilterGlobalRateLimit:
		if af.name != "envoy.filters.http.ratelimit" {
			extra = idx.byKey["envoy.filters.http.ratelimit"]
		}
	case envoyFilterWasmWAF:
		if af.name != "envoy.filters.http.wasm" {
			extra = idx.byKey["envoy.filters.http.wasm"]
		}
	case envoyFilterNone:
	}
	merged := mergeEnvoyPFCIndexedEntries(mergeEnvoyPFCIndexedEntries(exact, norm), extra)
	if len(merged) == 0 {
		return nil
	}
	out := make([]envoyEdgePerFilterMatch, len(merged))
	for i, e := range merged {
		out[i] = envoyEdgePerFilterMatch{
			val:           e.val,
			exactKeyMatch: e.isStrKey && af.rawName != "" && e.rawKey == af.rawName,
		}
	}
	return out
}

func envoyIsTypedStructType(typeLower string) bool {
	msgType := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(typeLower)), "type.googleapis.com/")
	return msgType == "xds.type.v3.typedstruct" || msgType == "udpa.type.v1.typedstruct"
}

func envoyIsFilterConfigType(typeLower string) bool {
	msgType := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(typeLower)), "type.googleapis.com/")
	return msgType == "envoy.config.route.v3.filterconfig" ||
		msgType == "envoy.config.route.v2.filterconfig" ||
		msgType == "envoy.api.v2.route.filterconfig"
}

func envoyPerFilterEntryDisables(entry *yaml.Node, kind envoyFilterKind, visits *int, budgetExceeded *bool, docCache *envoyEdgeDocCache) bool {
	return envoyPerFilterEntryDisablesDepth(entry, "", kind, 0, visits, budgetExceeded, docCache)
}

func envoyIsKnownAPIVersion(ver string) bool {
	switch ver {
	case "v2", "v2alpha", "v2alpha1", "v3", "v3alpha":
		return true
	default:
		return false
	}
}

func envoyEdgePerFilterTypeMatchesKind(typeLower string, kind envoyFilterKind) bool {
	msgType := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(typeLower)), "type.googleapis.com/")
	matchPrefixSuffix := func(prefixes, suffixes []string) bool {
		for _, p := range prefixes {
			rest, ok := strings.CutPrefix(msgType, p)
			if !ok {
				continue
			}
			for _, suf := range suffixes {
				if ver, okS := strings.CutSuffix(rest, suf); okS && envoyIsKnownAPIVersion(ver) {
					return true
				}
			}
		}
		return false
	}
	switch kind {
	case envoyFilterLocalRateLimit:
		return matchPrefixSuffix(
			[]string{"envoy.extensions.filters.http.local_ratelimit.", "envoy.config.filter.http.local_ratelimit."},
			[]string{".localratelimit"},
		)
	case envoyFilterGlobalRateLimit:
		return matchPrefixSuffix(
			[]string{"envoy.extensions.filters.http.ratelimit.", "envoy.config.filter.http.ratelimit."},
			[]string{".ratelimitperroute", ".ratelimit"},
		)
	case envoyFilterWasmWAF:
		return matchPrefixSuffix(
			[]string{"envoy.extensions.filters.http.wasm.", "envoy.config.filter.http.wasm."},
			[]string{".wasm"},
		)
	default:
		return false
	}
}

func envoyPerFilterEntryDisablesDepth(entry *yaml.Node, effectiveType string, kind envoyFilterKind, depth int, visits *int, budgetExceeded *bool, docCache *envoyEdgeDocCache) bool {
	if depth > maxHardeningYAMLDepth || !envoyEdgeConsumeVisit(visits, budgetExceeded) {
		return true
	}
	entry = resolveYAMLAlias(entry)
	if entry == nil || entry.Kind != yaml.MappingNode || len(entry.Content) == 0 || docCache.hasDupKeys(entry) {
		return true
	}
	typeLower := strings.ToLower(strings.TrimSpace(effectiveType))
	if typeLower == "" {
		if t, ok := yamlPlainStringScalar(yamlMappingValue(entry, "@type")); ok && strings.TrimSpace(t) != "" {
			typeLower = strings.ToLower(strings.TrimSpace(t))
		}
	}
	if typeLower == "" {
		return true
	}
	if envoyIsTypedStructType(typeLower) {
		typeURL, _ := yamlPlainStringScalar(yamlMappingValue(entry, "type_url"))
		if strings.TrimSpace(typeURL) == "" {
			typeURL, _ = yamlPlainStringScalar(yamlMappingValue(entry, "typeUrl"))
		}
		if strings.TrimSpace(typeURL) == "" {
			return true
		}
		val := resolveYAMLAlias(yamlMappingValue(entry, "value"))
		if val == nil || val.Kind != yaml.MappingNode || len(val.Content) == 0 {
			return true
		}
		return envoyPerFilterEntryDisablesDepth(val, typeURL, kind, depth+1, visits, budgetExceeded, docCache)
	}
	if dNode := yamlMappingValue(entry, "disabled"); dNode != nil {
		if b, ok := extractEnvoyBoolValue(dNode); !ok || b {
			return true
		}
	}
	if envoyIsFilterConfigType(typeLower) {
		for _, optKey := range []string{"is_optional", "isOptional"} {
			if optNode := yamlMappingValue(entry, optKey); optNode != nil {
				if b, ok := extractEnvoyBoolValue(optNode); !ok || b {
					return true
				}
			}
		}
		inner := resolveYAMLAlias(yamlMappingValue(entry, "config"))
		if inner == nil || inner.Kind != yaml.MappingNode || len(inner.Content) == 0 {
			return true
		}
		innerType := ""
		if t, ok := yamlPlainStringScalar(yamlMappingValue(inner, "@type")); ok {
			innerType = strings.ToLower(strings.TrimSpace(t))
		}
		if envoyIsFilterConfigType(innerType) || envoyIsTypedStructType(innerType) {
			return envoyPerFilterEntryDisablesDepth(inner, "", kind, depth+1, visits, budgetExceeded, docCache)
		}
		if kind == envoyFilterLocalRateLimit && !envoyLocalRateLimitConfigActive(inner) {
			return true
		}
		return envoyPerFilterEntryDisablesDepth(inner, "", kind, depth+1, visits, budgetExceeded, docCache)
	}
	if !envoyEdgePerFilterTypeMatchesKind(typeLower, kind) {
		return true
	}
	switch kind {
	case envoyFilterLocalRateLimit:
		return !envoyLocalRateLimitConfigActive(entry)
	case envoyFilterGlobalRateLimit:
		for _, key := range []string{"failure_mode_deny", "failureModeDeny"} {
			if fmd := yamlMappingValue(entry, key); fmd != nil {
				if b, ok := extractEnvoyBoolValue(fmd); !ok || !b {
					return true
				}
			}
		}
		if domNode := yamlMappingValue(entry, "domain"); domNode != nil {
			if dom, ok := yamlPlainStringScalar(domNode); !ok || strings.TrimSpace(dom) == "" {
				return true
			}
		}
	case envoyFilterWasmWAF:
		if envoyWasmNodeFailsOpen(entry) {
			return true
		}
		if cfg := resolveYAMLAlias(yamlMappingValue(entry, "config")); cfg != nil && cfg.Kind == yaml.MappingNode {
			if envoyWasmNodeFailsOpen(cfg) {
				return true
			}
		}
	case envoyFilterNone:
	}
	return false
}
