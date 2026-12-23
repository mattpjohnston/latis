package scanner

import (
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// --- Envoy Pillar 4: DownstreamTlsContext mTLS & jwt_authn / ext_authz ---

func envoyAccessConsumeVisit(visits *int, budgetExceeded *bool) bool {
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

func yamlDocHasEnvoyAccessAST(root *yaml.Node) bool {
	if root == nil {
		return false
	}
	if root.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(root.Content); i += 2 {
			k := resolveYAMLAlias(root.Content[i])
			if k != nil && k.Kind == yaml.ScalarNode {
				switch strings.ToLower(strings.TrimSpace(k.Value)) {
				case "static_resources", "staticresources",
					"dynamic_resources", "dynamicresources",
					"admin", "listeners",
					"filter_chains", "filterchains",
					"default_filter_chain", "defaultfilterchain",
					"http_filters", "httpfilters",
					"downstream_tls_context", "downstreamtlscontext",
					"common_tls_context", "commontlscontext",
					"require_client_certificate", "requireclientcertificate":
					return true
				}
			}
		}
	}
	visited := make(map[*yaml.Node]bool)
	var walk func(n *yaml.Node, depth int) bool
	walk = func(n *yaml.Node, depth int) bool {
		n = resolveYAMLAlias(n)
		if n == nil || depth > maxHardeningYAMLDepth || visited[n] || len(visited) >= maxScannerYAMLNodeVisits {
			return false
		}
		visited[n] = true
		switch n.Kind {
		case yaml.DocumentNode, yaml.SequenceNode:
			for _, ch := range n.Content {
				if walk(ch, depth+1) {
					return true
				}
			}
		case yaml.MappingNode:
			if isEnvoyHCMNode(n) || findEnvoyRequireClientCert(n) != nil {
				return true
			}
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := resolveYAMLAlias(n.Content[i])
				v := resolveYAMLAlias(n.Content[i+1])
				if k != nil && k.Kind == yaml.ScalarNode {
					switch strings.ToLower(strings.TrimSpace(k.Value)) {
					case "static_resources", "staticresources",
						"dynamic_resources", "dynamicresources",
						"filter_chains", "filterchains",
						"default_filter_chain", "defaultfilterchain",
						"http_filters", "httpfilters",
						"downstream_tls_context", "downstreamtlscontext",
						"common_tls_context", "commontlscontext",
						"require_client_certificate", "requireclientcertificate":
						return true
					case "@type":
						if tv, ok := yamlPlainStringScalar(v); ok {
							tl := strings.ToLower(tv)
							if strings.Contains(tl, "envoy.extensions.") ||
								strings.Contains(tl, "envoy.config.") ||
								strings.Contains(tl, "httpconnectionmanager") ||
								strings.Contains(tl, "downstreamtlscontext") {
								return true
							}
						}
					}
				}
				if walk(v, depth+1) {
					return true
				}
			}
		default:
		}
		return false
	}
	return walk(root, 0)
}

func scanEnvoyAccessHardening(relPath string, docs []*yaml.Node, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	type docResult struct {
		findings []model.Finding
		controls []string
		hasWeak  bool
	}
	var results []docResult
	anyBudgetExceeded := false
	seenListeners := make(map[string]int)

	for docIdx, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		if !yamlDocHasEnvoyAccessAST(root) {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		active := make(map[*yaml.Node]bool)
		ctxIdx := 0
		authIdx := 0
		visits := 0
		budgetExceeded := false
		var docFP model.FilePosture
		walkEnvoyAccessNode(relPath, root, 0, active, nil, &ctxIdx, &authIdx, "", seenListeners, pol, exempts, &docFP, isTest, allowPositive, &visits, &budgetExceeded)
		if budgetExceeded {
			anyBudgetExceeded = true
			lineNo := maxLine(root.Line, 1)
			exempt, exemptNote := lookupExemptionLines(exempts, lineNo, root.Line)
			results = append(results, docResult{
				hasWeak: true,
				findings: []model.Finding{{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("envoy-access:yaml-budget-exceeded:%d", docIdx)),
					RuleID:      policy.RuleHardeningAccess,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Envoy configuration YAML document #%d exceeded the maximum node visit budget (%d) during access-control analysis (possible alias expansion bomb); failing closed", docIdx+1, maxScannerYAMLNodeVisits),
					Remediation: "Remove deeply nested or exponentially expanding YAML anchors/aliases so Envoy access-control configuration can be verified deterministically.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				}},
			})
			continue
		}
		results = append(results, docResult{
			findings: docFP.Findings,
			controls: docFP.Hardening.AuthControls,
			hasWeak:  docFP.Hardening.HasWeakAccessControl,
		})
	}

	for _, r := range results {
		fp.Findings = append(fp.Findings, r.findings...)
		if r.hasWeak {
			fp.Hardening.HasWeakAccessControl = true
		}
		if !anyBudgetExceeded {
			for _, ctrl := range r.controls {
				fp.Hardening.AddAuthControl(ctrl)
			}
		}
	}
}

func nextEnvoyAccessListenerKey(listenerNode *yaml.Node, idx int, seen map[string]int) string {
	var base string
	if listenerNode != nil && listenerNode.Kind == yaml.MappingNode {
		if name, ok := yamlPlainStringScalar(yamlMappingValue(listenerNode, "name")); ok && name != "" {
			base = name
		} else if addrNode := resolveYAMLAlias(yamlMappingValue(listenerNode, "address")); addrNode != nil && addrNode.Kind == yaml.MappingNode {
			sa := resolveYAMLAlias(yamlMappingValue(addrNode, "socket_address"))
			if sa == nil {
				sa = resolveYAMLAlias(yamlMappingValue(addrNode, "socketAddress"))
			}
			if sa != nil && sa.Kind == yaml.MappingNode {
				addr, okA := yamlPlainStringScalar(yamlMappingValue(sa, "address"))
				port, okP := yamlPlainIntScalar(yamlMappingValue(sa, "port_value"))
				if !okP {
					port, okP = yamlPlainIntScalar(yamlMappingValue(sa, "portValue"))
				}
				switch {
				case okA && addr != "" && okP:
					base = fmt.Sprintf("%s:%d", addr, port)
				case okP:
					base = fmt.Sprintf("port:%d", port)
				}
			}
		}
	}
	if base == "" {
		base = fmt.Sprintf("listener#%d", idx)
	}
	seen[base]++
	if seen[base] > 1 {
		return fmt.Sprintf("%s#%d", base, seen[base])
	}
	return base
}

func envoyHCMConfigNode(hcmNode *yaml.Node) *yaml.Node {
	if hcmNode == nil || hcmNode.Kind != yaml.MappingNode {
		return nil
	}
	// Never treat a listener, filter chain, or static_resources container as an HCM config.
	for _, containerKey := range []string{"listeners", "filter_chains", "filterChains", "default_filter_chain", "defaultFilterChain", "transport_socket", "transportSocket", "clusters"} {
		if yamlMappingValue(hcmNode, containerKey) != nil {
			return nil
		}
	}
	cfg := hcmNode
	if tc := yamlMappingValue(hcmNode, "typed_config"); tc != nil && tc.Kind == yaml.MappingNode {
		cfg = tc
	} else if tc := yamlMappingValue(hcmNode, "typedConfig"); tc != nil && tc.Kind == yaml.MappingNode {
		cfg = tc
	} else if c := yamlMappingValue(hcmNode, "config"); c != nil && c.Kind == yaml.MappingNode {
		cfg = c
	}
	if hf := yamlMappingValue(cfg, "http_filters"); hf != nil && hf.Kind == yaml.SequenceNode {
		return cfg
	}
	if hf := yamlMappingValue(cfg, "httpFilters"); hf != nil && hf.Kind == yaml.SequenceNode {
		return cfg
	}
	return nil
}

func envoyTrustChainIsAcceptUntrusted(v *yaml.Node) bool {
	v = resolveYAMLAlias(v)
	if v == nil {
		return false
	}
	if s, ok := yamlPlainStringScalar(v); ok {
		st := strings.TrimSpace(s)
		if strings.EqualFold(st, "ACCEPT_UNTRUSTED") || st == "1" {
			return true
		}
	}
	if iv, ok := yamlPlainIntScalar(v); ok && iv == 1 {
		return true
	}
	return false
}

func findEnvoyAcceptUntrustedInValidationCtx(vc *yaml.Node) *yaml.Node {
	vc = resolveYAMLAlias(vc)
	if vc == nil || vc.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(vc.Content); i += 2 {
		k := resolveYAMLAlias(vc.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k.Value)) {
		case "trust_chain_verification", "trustchainverification":
			if envoyTrustChainIsAcceptUntrusted(vc.Content[i+1]) {
				return resolveYAMLAlias(vc.Content[i+1])
			}
		}
	}
	return nil
}

func findEnvoyAcceptUntrustedInTLSContainer(container *yaml.Node) *yaml.Node {
	container = resolveYAMLAlias(container)
	if container == nil || container.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(container.Content); i += 2 {
		k := resolveYAMLAlias(container.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k.Value)) {
		case "validation_context", "validationcontext":
			if n := findEnvoyAcceptUntrustedInValidationCtx(container.Content[i+1]); n != nil {
				return n
			}
		case "combined_validation_context", "combinedvalidationcontext":
			cvc := resolveYAMLAlias(container.Content[i+1])
			if cvc != nil && cvc.Kind == yaml.MappingNode {
				for j := 0; j+1 < len(cvc.Content); j += 2 {
					ck := resolveYAMLAlias(cvc.Content[j])
					if ck == nil || ck.Kind != yaml.ScalarNode {
						continue
					}
					switch strings.ToLower(strings.TrimSpace(ck.Value)) {
					case "default_validation_context", "defaultvalidationcontext":
						if n := findEnvoyAcceptUntrustedInValidationCtx(cvc.Content[j+1]); n != nil {
							return n
						}
					}
				}
			}
		}
	}
	return nil
}

func findEnvoyAcceptUntrustedNode(tlsCtx *yaml.Node) *yaml.Node {
	tlsCtx = resolveYAMLAlias(tlsCtx)
	if tlsCtx == nil || tlsCtx.Kind != yaml.MappingNode {
		return nil
	}
	if n := findEnvoyAcceptUntrustedInTLSContainer(tlsCtx); n != nil {
		return n
	}
	for i := 0; i+1 < len(tlsCtx.Content); i += 2 {
		k := resolveYAMLAlias(tlsCtx.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k.Value)) {
		case "common_tls_context", "commontlscontext":
			if n := findEnvoyAcceptUntrustedInTLSContainer(tlsCtx.Content[i+1]); n != nil {
				return n
			}
		}
	}
	return nil
}

func walkEnvoyAccessNode(relPath string, node *yaml.Node, depth int, active map[*yaml.Node]bool, skipHCM *yaml.Node, ctxIdx, authIdx *int, listenerKey string, seenListeners map[string]int, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool, visits *int, budgetExceeded *bool) {
	if node == nil || !envoyAccessConsumeVisit(visits, budgetExceeded) || depth > maxHardeningYAMLDepth {
		return
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		walkEnvoyAccessNode(relPath, node.Alias, depth+1, active, skipHCM, ctxIdx, authIdx, listenerKey, seenListeners, pol, exempts, fp, isTest, allowPositive, visits, budgetExceeded)
		return
	}

	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			if budgetExceeded != nil && *budgetExceeded {
				return
			}
			walkEnvoyAccessNode(relPath, ch, depth+1, active, nil, ctxIdx, authIdx, listenerKey, seenListeners, pol, exempts, fp, isTest, allowPositive, visits, budgetExceeded)
		}
	case yaml.MappingNode:
		// Detect Envoy jwt_authn or ext_authz strictly inside HttpConnectionManager http_filters,
		// skipping only the immediate wrapper's own inner typed_config/config child so subsequent
		// listeners or filter chains aliasing a shared *hcm anchor are still evaluated.
		var skipChildHCM *yaml.Node
		if isEnvoyHCMNode(node) {
			if cfg := envoyHCMConfigNode(node); cfg != nil && node != skipHCM {
				inspectEnvoyHCMAccess(node, authIdx, listenerKey, pol, fp, allowPositive, visits, budgetExceeded)
				if budgetExceeded != nil && *budgetExceeded {
					return
				}
				if cfg != node {
					skipChildHCM = cfg
				}
			}
		}

		// Inspect DownstreamTlsContext require_client_certificate & trust_chain_verification.
		if reqNode := findEnvoyRequireClientCert(node); reqNode != nil {
			*ctxIdx++
			if reqVal, ok := extractEnvoyBoolValue(reqNode); ok {
				if reqVal {
					if untrustedNode := findEnvoyAcceptUntrustedNode(node); untrustedNode != nil {
						fp.Hardening.HasWeakAccessControl = true
						lineNo := maxLine(untrustedNode.Line, node.Line)
						exempt, exemptNote := lookupExemptionLines(exempts, lineNo, node.Line)
						fp.Findings = append(fp.Findings, model.Finding{
							Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("envoy-mtls:%d:accept-untrusted", *ctxIdx)),
							RuleID:      policy.RuleHardeningAccess,
							File:        relPath,
							Line:        lineNo,
							Message:     fmt.Sprintf("Envoy DownstreamTlsContext #%d sets `trust_chain_verification: ACCEPT_UNTRUSTED` (accepts untrusted/self-signed client certificates)", *ctxIdx),
							Remediation: "Set `trust_chain_verification: VERIFY_TRUST_CHAIN` (or omit it to use the strict default) with a trusted CA in `validation_context`.",
							Severity:    model.SeverityError,
							Posture:     model.PostureQuantumVulnerable,
							Exempted:    exempt,
							ExemptNote:  exemptNote,
							IsTest:      isTest,
						})
					} else if allowPositive {
						key := listenerKey
						if key == "" {
							key = fmt.Sprintf("ctx#%d", *ctxIdx)
						}
						fp.Hardening.AddAuthControl("envoy-mtls:" + key)
					}
				} else {
					fp.Hardening.HasWeakAccessControl = true
					lineNo := maxLine(reqNode.Line, node.Line)
					exempt, exemptNote := lookupExemptionLines(exempts, lineNo, node.Line)
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("envoy-mtls:%d:false", *ctxIdx)),
						RuleID:      policy.RuleHardeningAccess,
						File:        relPath,
						Line:        lineNo,
						Message:     fmt.Sprintf("Envoy DownstreamTlsContext #%d sets `require_client_certificate: false` (mTLS disabled)", *ctxIdx),
						Remediation: "Set `require_client_certificate: true` with a trusted `validation_context` (or enforce `envoy.filters.http.jwt_authn` / `ext_authz`).",
						Severity:    model.SeverityError,
						Posture:     model.PostureQuantumVulnerable,
						Exempted:    exempt,
						ExemptNote:  exemptNote,
						IsTest:      isTest,
					})
				}
			}
		}

		for i := 0; i+1 < len(node.Content); i += 2 {
			if budgetExceeded != nil && *budgetExceeded {
				return
			}
			k := resolveYAMLAlias(node.Content[i])
			rawV := node.Content[i+1]
			v := resolveYAMLAlias(rawV)
			if k != nil && k.Kind == yaml.ScalarNode && v != nil {
				kl := strings.ToLower(strings.TrimSpace(k.Value))
				if v.Kind == yaml.SequenceNode && (kl == "listeners" || kl == "filter_chains" || kl == "filterchains") {
					if rawV.Kind == yaml.AliasNode && rawV.Alias != nil {
						if active[rawV.Alias] {
							continue
						}
						active[rawV.Alias] = true
					}
					switch kl {
					case "listeners":
						for idx, elem := range v.Content {
							if budgetExceeded != nil && *budgetExceeded {
								if rawV.Kind == yaml.AliasNode && rawV.Alias != nil {
									delete(active, rawV.Alias)
								}
								return
							}
							lKey := nextEnvoyAccessListenerKey(resolveYAMLAlias(elem), idx, seenListeners)
							walkEnvoyAccessNode(relPath, elem, depth+1, active, nil, ctxIdx, authIdx, lKey, seenListeners, pol, exempts, fp, isTest, allowPositive, visits, budgetExceeded)
						}
					case "filter_chains", "filterchains":
						for idx, elem := range v.Content {
							if budgetExceeded != nil && *budgetExceeded {
								if rawV.Kind == yaml.AliasNode && rawV.Alias != nil {
									delete(active, rawV.Alias)
								}
								return
							}
							chainKey := listenerKey
							if idx > 0 {
								if chainKey != "" {
									chainKey = fmt.Sprintf("%s#fc%d", chainKey, idx)
								} else {
									chainKey = fmt.Sprintf("fc%d", idx)
								}
							}
							walkEnvoyAccessNode(relPath, elem, depth+1, active, nil, ctxIdx, authIdx, chainKey, seenListeners, pol, exempts, fp, isTest, allowPositive, visits, budgetExceeded)
						}
					}
					if rawV.Kind == yaml.AliasNode && rawV.Alias != nil {
						delete(active, rawV.Alias)
					}
					continue
				}
				if v.Kind == yaml.MappingNode && (kl == "default_filter_chain" || kl == "defaultfilterchain") {
					chainKey := "default"
					if listenerKey != "" {
						chainKey = listenerKey + "#default"
					}
					walkEnvoyAccessNode(relPath, rawV, depth+1, active, nil, ctxIdx, authIdx, chainKey, seenListeners, pol, exempts, fp, isTest, allowPositive, visits, budgetExceeded)
					continue
				}
			}
			var nextSkip *yaml.Node
			if skipChildHCM != nil && v == skipChildHCM && k != nil && k.Kind == yaml.ScalarNode {
				switch k.Value {
				case "typed_config", "typedConfig", "config":
					nextSkip = skipChildHCM
				}
			}
			walkEnvoyAccessNode(relPath, rawV, depth+1, active, nextSkip, ctxIdx, authIdx, listenerKey, seenListeners, pol, exempts, fp, isTest, allowPositive, visits, budgetExceeded)
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
}

func isEnvoyAuthTerminalRouterFilter(f *yaml.Node) bool {
	if f == nil || f.Kind != yaml.MappingNode {
		return false
	}
	if dNode := yamlMappingValue(f, "disabled"); dNode != nil {
		if b, ok := extractEnvoyBoolValue(dNode); ok && b {
			return false
		}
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

func envoyAuthFilterTypedConfig(m *yaml.Node) (*yaml.Node, string) {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, ""
	}
	for _, k := range []string{"typed_config", "typedConfig"} {
		node := resolveYAMLAlias(yamlMappingValue(m, k))
		if node == nil || node.Kind != yaml.MappingNode {
			continue
		}
		cur := node
		typeLower := ""
		if t, ok := yamlPlainStringScalar(yamlMappingValue(cur, "@type")); ok {
			typeLower = strings.ToLower(strings.TrimSpace(t))
		}
		for depth := 0; depth <= 8 && cur != nil && cur.Kind == yaml.MappingNode && envoyIsTypedStructType(typeLower); depth++ {
			tu, _ := yamlPlainStringScalar(yamlMappingValue(cur, "type_url"))
			if strings.TrimSpace(tu) == "" {
				tu, _ = yamlPlainStringScalar(yamlMappingValue(cur, "typeUrl"))
			}
			typeLower = strings.ToLower(strings.TrimSpace(tu))
			if typeLower == "" {
				return nil, ""
			}
			cur = resolveYAMLAlias(yamlMappingValue(cur, "value"))
		}
		if envoyIsTypedStructType(typeLower) {
			return nil, ""
		}
		return cur, typeLower
	}
	return nil, ""
}

func inspectEnvoyHCMAccess(hcmNode *yaml.Node, authIdx *int, listenerKey string, pol policy.Policy, fp *model.FilePosture, allowPositive bool, visits *int, budgetExceeded *bool) {
	if !allowPositive || hcmNode == nil || (budgetExceeded != nil && *budgetExceeded) {
		return
	}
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
	if httpFilters == nil || httpFilters.Kind != yaml.SequenceNode {
		return
	}
	for _, elem := range httpFilters.Content {
		if !envoyAccessConsumeVisit(visits, budgetExceeded) {
			return
		}
		f := resolveYAMLAlias(elem)
		if f == nil || f.Kind != yaml.MappingNode {
			continue
		}
		if isEnvoyAuthTerminalRouterFilter(f) {
			break
		}
		authKind := envoyAuthFilterKindWithBudget(f, pol, visits, budgetExceeded)
		if budgetExceeded != nil && *budgetExceeded {
			return
		}
		if authKind == "" {
			continue
		}
		filterName, _ := yamlRawStringScalar(yamlMappingValue(f, "name"))
		if !envoyHCMAuthFilterEffectiveForNodeWithBudget(cfg, f, filterName, authKind, pol, visits, budgetExceeded) {
			if budgetExceeded != nil && *budgetExceeded {
				return
			}
			continue
		}
		*authIdx++
		key := listenerKey
		if key == "" {
			key = fmt.Sprintf("filter#%d", *authIdx)
		}
		fp.Hardening.AddAuthControl(fmt.Sprintf("envoy-%s:%s", authKind, key))
	}
}

type envoyAuthOverrideEffect int

const (
	envoyAuthOverrideNeutral envoyAuthOverrideEffect = iota
	envoyAuthOverrideWeakens
	envoyAuthOverrideEnforces
)

type envoyAuthRouteState struct {
	weakened   bool
	hasReqName bool
}

func envoyClusterWeightIsZero(cl *yaml.Node) bool {
	if cl == nil || cl.Kind != yaml.MappingNode {
		return false
	}
	wNode := resolveYAMLAlias(yamlMappingValue(cl, "weight"))
	if wNode == nil {
		return false
	}
	if w, ok := yamlPlainIntScalar(wNode); ok {
		return w == 0
	}
	if wNode.Kind == yaml.MappingNode {
		if w, ok := yamlPlainIntScalar(yamlMappingValue(wNode, "value")); ok {
			return w == 0
		}
	}
	return false
}

func envoyHCMAuthFilterEffectiveForNodeWithBudget(cfg, filterNode *yaml.Node, filterName, authKind string, pol policy.Policy, visits *int, budgetExceeded *bool) bool {
	if !envoyAccessConsumeVisit(visits, budgetExceeded) {
		return false
	}
	if cfg == nil || cfg.Kind != yaml.MappingNode {
		return true
	}

	needsPerRouteReq := false
	var enforcingReqMap map[string]bool
	if authKind == "jwt" {
		tc, _ := envoyAuthFilterTypedConfig(filterNode)
		info := analyzeEnvoyJWTConfig(tc, pol, visits, budgetExceeded)
		if (budgetExceeded != nil && *budgetExceeded) || !info.valid {
			return false
		}
		enforcingReqMap = info.enforcingReqMap
		if !info.hasCatchAllRule {
			if len(enforcingReqMap) == 0 {
				return false
			}
			needsPerRouteReq = true
		}
	}

	applyPFC := func(parent envoyAuthRouteState, pfc *yaml.Node) (envoyAuthRouteState, bool) {
		if pfc == nil {
			return parent, true
		}
		if !envoyAccessConsumeVisit(visits, budgetExceeded) {
			return envoyAuthRouteState{weakened: true}, false
		}
		if yamlNodeHasDuplicateKeys(pfc) {
			return envoyAuthRouteState{weakened: true}, false
		}
		entries := lookupEnvoyAuthPerFilterEntries(pfc, filterName, authKind, visits, budgetExceeded)
		if budgetExceeded != nil && *budgetExceeded {
			return envoyAuthRouteState{weakened: true}, false
		}
		if len(entries) == 0 {
			return parent, true
		}
		if len(entries) > 1 {
			return envoyAuthRouteState{weakened: true}, false
		}
		entry := entries[0]
		eff := evalEnvoyAuthPerFilterEntry(entry.node, "", authKind, enforcingReqMap, 0, visits, budgetExceeded)
		if budgetExceeded != nil && *budgetExceeded {
			return envoyAuthRouteState{weakened: true}, false
		}
		switch eff {
		case envoyAuthOverrideWeakens:
			return envoyAuthRouteState{weakened: true, hasReqName: false}, true
		case envoyAuthOverrideEnforces:
			if !entry.exactKeyMatch {
				// Mismatched typed_per_filter_config keys never apply to this filter in Envoy,
				// so they MUST NOT clear a parent disabled:true or satisfy a JWT requirement_name.
				return parent, true
			}
			return envoyAuthRouteState{weakened: false, hasReqName: authKind == "jwt"}, true
		default:
			if !entry.exactKeyMatch {
				return parent, true
			}
			// Never let an empty/neutral per-route config clear a parent disable, and clear
			// any inherited requirement_name since child per-filter config replaces parent.
			return envoyAuthRouteState{weakened: parent.weakened, hasReqName: false}, true
		}
	}

	stateEnforces := func(st envoyAuthRouteState) bool {
		if st.weakened {
			return false
		}
		if needsPerRouteReq && !st.hasReqName {
			return false
		}
		return true
	}

	rc := resolveYAMLAlias(yamlMappingValue(cfg, "route_config"))
	if rc == nil {
		rc = resolveYAMLAlias(yamlMappingValue(cfg, "routeConfig"))
	}
	if rc == nil || rc.Kind != yaml.MappingNode {
		return !needsPerRouteReq
	}
	rcPFC, rcInvalid := envoyTypedPerFilterConfigStrict(rc)
	if rcInvalid {
		return false
	}
	rcState, ok := applyPFC(envoyAuthRouteState{}, rcPFC)
	if !ok {
		return false
	}

	vhosts := resolveYAMLAlias(yamlMappingValue(rc, "virtual_hosts"))
	if vhosts == nil {
		vhosts = resolveYAMLAlias(yamlMappingValue(rc, "virtualHosts"))
	}
	if vhosts == nil || vhosts.Kind != yaml.SequenceNode || len(vhosts.Content) == 0 {
		if needsPerRouteReq {
			return false
		}
		return stateEnforces(rcState)
	}

	for _, vhElem := range vhosts.Content {
		if !envoyAccessConsumeVisit(visits, budgetExceeded) {
			return false
		}
		vh := resolveYAMLAlias(vhElem)
		if vh == nil || vh.Kind != yaml.MappingNode {
			if needsPerRouteReq {
				return false
			}
			continue
		}
		vhPFC, vhInvalid := envoyTypedPerFilterConfigStrict(vh)
		if vhInvalid {
			return false
		}
		vhState, ok := applyPFC(rcState, vhPFC)
		if !ok {
			return false
		}
		routes := resolveYAMLAlias(yamlMappingValue(vh, "routes"))
		if routes == nil || routes.Kind != yaml.SequenceNode || len(routes.Content) == 0 {
			if !stateEnforces(vhState) {
				return false
			}
			continue
		}
		for _, rElem := range routes.Content {
			if !envoyAccessConsumeVisit(visits, budgetExceeded) {
				return false
			}
			r := resolveYAMLAlias(rElem)
			if r == nil || r.Kind != yaml.MappingNode {
				if needsPerRouteReq {
					return false
				}
				continue
			}
			rPFC, rInvalid := envoyTypedPerFilterConfigStrict(r)
			if rInvalid {
				return false
			}
			rState, ok := applyPFC(vhState, rPFC)
			if !ok {
				return false
			}

			// Inspect route.weighted_clusters.clusters[].typed_per_filter_config when present.
			checkedWeightedClusters := false
			if routeAction := resolveYAMLAlias(yamlMappingValue(r, "route")); routeAction != nil && routeAction.Kind == yaml.MappingNode {
				wc := resolveYAMLAlias(yamlMappingValue(routeAction, "weighted_clusters"))
				if wc == nil {
					wc = resolveYAMLAlias(yamlMappingValue(routeAction, "weightedClusters"))
				}
				if wc != nil && wc.Kind == yaml.MappingNode {
					clusters := resolveYAMLAlias(yamlMappingValue(wc, "clusters"))
					if clusters != nil && clusters.Kind == yaml.SequenceNode && len(clusters.Content) > 0 {
						activeClusterCount := 0
						for _, clElem := range clusters.Content {
							if !envoyAccessConsumeVisit(visits, budgetExceeded) {
								return false
							}
							cl := resolveYAMLAlias(clElem)
							if cl == nil || cl.Kind != yaml.MappingNode {
								return false
							}
							if envoyClusterWeightIsZero(cl) {
								continue
							}
							activeClusterCount++
							clPFC, clInvalid := envoyTypedPerFilterConfigStrict(cl)
							if clInvalid {
								return false
							}
							clState, ok := applyPFC(rState, clPFC)
							if !ok || !stateEnforces(clState) {
								return false
							}
						}
						if activeClusterCount > 0 {
							checkedWeightedClusters = true
						}
					}
				}
			}

			if !checkedWeightedClusters && !stateEnforces(rState) {
				return false
			}
		}
	}
	return true
}

func envoyAuthPerFilterValueMatchesKind(v *yaml.Node, effectiveType, authKind string, depth int, visits *int, budgetExceeded *bool) bool {
	if !envoyAccessConsumeVisit(visits, budgetExceeded) || depth > maxHardeningYAMLDepth {
		return false
	}
	v = resolveYAMLAlias(v)
	if v == nil || v.Kind != yaml.MappingNode {
		return false
	}
	checkType := func(s string) bool {
		sl := strings.ToLower(strings.TrimSpace(s))
		if authKind == "jwt" && strings.Contains(sl, "jwt_authn") {
			return true
		}
		if authKind == "ext-authz" && strings.Contains(sl, "ext_authz") {
			return true
		}
		return false
	}
	typeLower := strings.ToLower(strings.TrimSpace(effectiveType))
	if typeLower == "" {
		if t, ok := yamlPlainStringScalar(yamlMappingValue(v, "@type")); ok {
			typeLower = strings.ToLower(strings.TrimSpace(t))
		}
	}
	if checkType(typeLower) {
		return true
	}
	if envoyIsTypedStructType(typeLower) {
		tu, _ := yamlPlainStringScalar(yamlMappingValue(v, "type_url"))
		if strings.TrimSpace(tu) == "" {
			tu, _ = yamlPlainStringScalar(yamlMappingValue(v, "typeUrl"))
		}
		tuLower := strings.ToLower(strings.TrimSpace(tu))
		if checkType(tuLower) {
			return true
		}
		if tuLower != "" {
			if inner := resolveYAMLAlias(yamlMappingValue(v, "value")); inner != nil {
				if envoyAuthPerFilterValueMatchesKind(inner, tuLower, authKind, depth+1, visits, budgetExceeded) {
					return true
				}
			}
		}
		return false
	}
	if envoyIsFilterConfigType(typeLower) {
		if cfgNode := yamlMappingValue(v, "config"); cfgNode != nil {
			return envoyAuthPerFilterValueMatchesKind(cfgNode, "", authKind, depth+1, visits, budgetExceeded)
		}
	}
	return false
}

type envoyAuthPerFilterEntry struct {
	node          *yaml.Node
	exactKeyMatch bool
}

func yamlRawStringScalar(node *yaml.Node) (string, bool) {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return "", false
	}
	if node.Tag != "" && node.Tag != "!!str" {
		return "", false
	}
	return node.Value, true
}

func lookupEnvoyAuthPerFilterEntries(pfc *yaml.Node, filterName, authKind string, visits *int, budgetExceeded *bool) []envoyAuthPerFilterEntry {
	if pfc == nil || pfc.Kind != yaml.MappingNode {
		return nil
	}
	filterNameLower := strings.ToLower(strings.TrimSpace(filterName))
	var out []envoyAuthPerFilterEntry
	for i := 0; i+1 < len(pfc.Content); i += 2 {
		if !envoyAccessConsumeVisit(visits, budgetExceeded) {
			return nil
		}
		k := resolveYAMLAlias(pfc.Content[i])
		v := resolveYAMLAlias(pfc.Content[i+1])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		rawKey := k.Value
		isStrKey := k.Tag == "" || k.Tag == "!!str"
		kl := strings.ToLower(strings.TrimSpace(rawKey))
		exactMatch := isStrKey && filterName != "" && rawKey == filterName
		matched := exactMatch ||
			(filterNameLower != "" && kl == filterNameLower) ||
			(authKind == "jwt" && strings.Contains(kl, "jwt_authn")) ||
			(authKind == "ext-authz" && strings.Contains(kl, "ext_authz")) ||
			envoyAuthPerFilterValueMatchesKind(v, "", authKind, 0, visits, budgetExceeded)
		if budgetExceeded != nil && *budgetExceeded {
			return nil
		}
		if matched {
			out = append(out, envoyAuthPerFilterEntry{
				node:          v,
				exactKeyMatch: exactMatch,
			})
		}
	}
	return out
}

func envoyAuthPerFilterTypeMatchesKind(typeLower, authKind string) bool {
	msgType := strings.TrimPrefix(typeLower, "type.googleapis.com/")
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
	switch authKind {
	case "jwt":
		return matchPrefixSuffix(
			[]string{"envoy.extensions.filters.http.jwt_authn.", "envoy.config.filter.http.jwt_authn."},
			[]string{".perrouteconfig"},
		)
	case "ext-authz":
		return matchPrefixSuffix(
			[]string{"envoy.extensions.filters.http.ext_authz.", "envoy.config.filter.http.ext_authz."},
			[]string{".extauthzperroute"},
		)
	default:
		return false
	}
}

func evalEnvoyAuthPerFilterEntry(entry *yaml.Node, effectiveType, authKind string, enforcingReqMap map[string]bool, depth int, visits *int, budgetExceeded *bool) envoyAuthOverrideEffect {
	if !envoyAccessConsumeVisit(visits, budgetExceeded) || depth > maxHardeningYAMLDepth {
		return envoyAuthOverrideWeakens
	}
	entry = resolveYAMLAlias(entry)
	if entry == nil || entry.Kind != yaml.MappingNode || len(entry.Content) == 0 {
		return envoyAuthOverrideWeakens
	}
	if yamlNodeHasDuplicateKeys(entry) {
		return envoyAuthOverrideWeakens
	}
	typeLower := strings.ToLower(strings.TrimSpace(effectiveType))
	if typeLower == "" {
		if t, ok := yamlPlainStringScalar(yamlMappingValue(entry, "@type")); ok && strings.TrimSpace(t) != "" {
			typeLower = strings.ToLower(strings.TrimSpace(t))
		}
	}
	if typeLower == "" {
		return envoyAuthOverrideWeakens
	}
	if envoyIsTypedStructType(typeLower) {
		typeURL, _ := yamlPlainStringScalar(yamlMappingValue(entry, "type_url"))
		if strings.TrimSpace(typeURL) == "" {
			typeURL, _ = yamlPlainStringScalar(yamlMappingValue(entry, "typeUrl"))
		}
		if strings.TrimSpace(typeURL) == "" {
			return envoyAuthOverrideWeakens
		}
		inner := resolveYAMLAlias(yamlMappingValue(entry, "value"))
		if inner == nil || inner.Kind != yaml.MappingNode || len(inner.Content) == 0 {
			return envoyAuthOverrideWeakens
		}
		return evalEnvoyAuthPerFilterEntry(inner, typeURL, authKind, enforcingReqMap, depth+1, visits, budgetExceeded)
	}
	if dNode := yamlMappingValue(entry, "disabled"); dNode != nil {
		if b, ok := extractEnvoyBoolValue(dNode); !ok || b {
			return envoyAuthOverrideWeakens
		}
	}
	switch authKind {
	case "jwt":
		if envoyNodeHasJWTAllowMissing(entry, make(map[*yaml.Node]bool), 0, visits, budgetExceeded) {
			return envoyAuthOverrideWeakens
		}
	case "ext-authz":
		if envoyNodeHasFailureModeAllow(entry, make(map[*yaml.Node]bool), 0, visits, budgetExceeded) {
			return envoyAuthOverrideWeakens
		}
	}
	if envoyIsFilterConfigType(typeLower) {
		for _, optKey := range []string{"is_optional", "isOptional"} {
			if optNode := yamlMappingValue(entry, optKey); optNode != nil {
				if b, ok := extractEnvoyBoolValue(optNode); !ok || b {
					return envoyAuthOverrideWeakens
				}
			}
		}
		inner := resolveYAMLAlias(yamlMappingValue(entry, "config"))
		if inner == nil || inner.Kind != yaml.MappingNode || len(inner.Content) == 0 {
			return envoyAuthOverrideWeakens
		}
		return evalEnvoyAuthPerFilterEntry(inner, "", authKind, enforcingReqMap, depth+1, visits, budgetExceeded)
	}

	switch authKind {
	case "jwt":
		if !envoyAuthPerFilterTypeMatchesKind(typeLower, authKind) {
			return envoyAuthOverrideWeakens
		}
		for _, rnKey := range []string{"requirement_name", "requirementName"} {
			if rnNode := yamlMappingValue(entry, rnKey); rnNode != nil {
				if rn, ok := yamlPlainStringScalar(rnNode); ok && enforcingReqMap[strings.TrimSpace(rn)] {
					return envoyAuthOverrideEnforces
				}
				return envoyAuthOverrideWeakens
			}
		}
		// Empty PerRouteConfig: {} or disabled: false without requirement_name never enforces or clears a parent disable.
		return envoyAuthOverrideWeakens
	case "ext-authz":
		if !envoyAuthPerFilterTypeMatchesKind(typeLower, authKind) {
			return envoyAuthOverrideWeakens
		}
		for _, csKey := range []string{"check_settings", "checkSettings"} {
			if cs := resolveYAMLAlias(yamlMappingValue(entry, csKey)); cs != nil && cs.Kind == yaml.MappingNode {
				return envoyAuthOverrideEnforces
			}
		}
		// Empty ExtAuthzPerRoute: {} or disabled: false without check_settings never clears a parent disable.
		return envoyAuthOverrideWeakens
	default:
		return envoyAuthOverrideNeutral
	}
}

func envoyNodeHasJWTAllowMissing(node *yaml.Node, active map[*yaml.Node]bool, depth int, visits *int, budgetExceeded *bool) bool {
	if node == nil {
		return false
	}
	if !envoyAccessConsumeVisit(visits, budgetExceeded) || depth > maxHardeningYAMLDepth {
		return true
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return false
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		return envoyNodeHasJWTAllowMissing(node.Alias, active, depth+1, visits, budgetExceeded)
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			if envoyNodeHasJWTAllowMissing(ch, active, depth+1, visits, budgetExceeded) {
				return true
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			v := resolveYAMLAlias(node.Content[i+1])
			if k != nil && k.Kind == yaml.ScalarNode {
				switch strings.ToLower(strings.TrimSpace(k.Value)) {
				case "allow_missing", "allowmissing", "allow_missing_or_failed", "allowmissingorfailed":
					if b, ok := extractEnvoyBoolValue(v); ok && !b {
						continue
					}
					return true
				}
			}
			if envoyNodeHasJWTAllowMissing(node.Content[i+1], active, depth+1, visits, budgetExceeded) {
				return true
			}
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
	return false
}

func envoyNodeHasFailureModeAllow(node *yaml.Node, active map[*yaml.Node]bool, depth int, visits *int, budgetExceeded *bool) bool {
	if node == nil {
		return false
	}
	if !envoyAccessConsumeVisit(visits, budgetExceeded) || depth > maxHardeningYAMLDepth {
		return true
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return false
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		return envoyNodeHasFailureModeAllow(node.Alias, active, depth+1, visits, budgetExceeded)
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			if envoyNodeHasFailureModeAllow(ch, active, depth+1, visits, budgetExceeded) {
				return true
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			v := resolveYAMLAlias(node.Content[i+1])
			if k != nil && k.Kind == yaml.ScalarNode {
				switch strings.ToLower(strings.TrimSpace(k.Value)) {
				case "failure_mode_allow", "failuremodeallow":
					if b, ok := extractEnvoyBoolValue(v); ok && b {
						return true
					}
				}
			}
			if envoyNodeHasFailureModeAllow(node.Content[i+1], active, depth+1, visits, budgetExceeded) {
				return true
			}
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
	return false
}

func findEnvoyRequireClientCert(m *yaml.Node) *yaml.Node {
	if req := yamlMappingValue(m, "require_client_certificate"); req != nil {
		return req
	}
	return yamlMappingValue(m, "requireClientCertificate")
}

func extractEnvoyBoolValue(node *yaml.Node) (bool, bool) {
	node = resolveYAMLAlias(node)
	if node == nil {
		return false, false
	}
	if b, ok := yamlPlainBoolScalar(node); ok {
		return b, true
	}
	if node.Kind == yaml.MappingNode {
		return yamlPlainBoolScalar(yamlMappingValue(node, "value"))
	}
	return false, false
}

func envoyAuthFilterKindWithBudget(m *yaml.Node, pol policy.Policy, visits *int, budgetExceeded *bool) string {
	if !envoyAccessConsumeVisit(visits, budgetExceeded) {
		return ""
	}
	if m == nil || m.Kind != yaml.MappingNode {
		return ""
	}
	if disabledNode := yamlMappingValue(m, "disabled"); disabledNode != nil {
		if b, ok := extractEnvoyBoolValue(disabledNode); ok && b {
			return ""
		}
	}
	tc, typeLower := envoyAuthFilterTypedConfig(m)
	// Require an explicit typed_config.@type matching Envoy's jwt_authn or ext_authz HTTP filter
	// (never match arbitrary names such as clusters or virtual hosts, and never per-route configs).
	if tc == nil || tc.Kind != yaml.MappingNode || typeLower == "" {
		return ""
	}
	if strings.Contains(typeLower, "perroute") || strings.Contains(typeLower, "per_route") {
		return ""
	}
	if disabledNode := yamlMappingValue(tc, "disabled"); disabledNode != nil {
		if b, ok := extractEnvoyBoolValue(disabledNode); ok && b {
			return ""
		}
	}
	switch {
	case strings.Contains(typeLower, "envoy.extensions.filters.http.jwt_authn") ||
		strings.Contains(typeLower, "envoy.config.filter.http.jwt_authn"):
		if envoyNodeHasJWTAllowMissing(tc, make(map[*yaml.Node]bool), 0, visits, budgetExceeded) {
			return ""
		}
		if !envoyJWTConfigIsEnforcing(tc, pol, visits, budgetExceeded) {
			return ""
		}
		return "jwt"
	case strings.Contains(typeLower, "envoy.extensions.filters.http.ext_authz") ||
		strings.Contains(typeLower, "envoy.config.filter.http.ext_authz"):
		if envoyNodeHasFailureModeAllow(tc, make(map[*yaml.Node]bool), 0, visits, budgetExceeded) {
			return ""
		}
		if !envoyExtAuthzConfigIsEnforcing(tc) {
			return ""
		}
		return "ext-authz"
	default:
		return ""
	}
}

func envoyJWTRequirementIsEnforcing(req *yaml.Node, providers map[string]bool, active map[*yaml.Node]bool, depth int, visits *int, budgetExceeded *bool) bool {
	if req == nil || !envoyAccessConsumeVisit(visits, budgetExceeded) || depth > maxHardeningYAMLDepth {
		return false
	}
	if req.Kind == yaml.AliasNode && req.Alias != nil {
		if active[req.Alias] {
			return false
		}
		active[req.Alias] = true
		defer delete(active, req.Alias)
		return envoyJWTRequirementIsEnforcing(req.Alias, providers, active, depth+1, visits, budgetExceeded)
	}
	if req.Kind != yaml.MappingNode || len(req.Content) < 2 {
		return false
	}
	for _, allowKey := range []string{"allow_missing", "allowMissing", "allow_missing_or_failed", "allowMissingOrFailed"} {
		if v := yamlMappingValue(req, allowKey); v != nil {
			if b, ok := extractEnvoyBoolValue(v); !ok || b {
				return false
			}
		}
	}
	for _, pKey := range []string{"provider_name", "providerName"} {
		if pn, ok := yamlPlainStringScalar(yamlMappingValue(req, pKey)); ok && pn != "" {
			return providers[pn]
		}
	}
	for _, paKey := range []string{"provider_and_audiences", "providerAndAudiences"} {
		if pa := resolveYAMLAlias(yamlMappingValue(req, paKey)); pa != nil && pa.Kind == yaml.MappingNode {
			for _, pKey := range []string{"provider_name", "providerName"} {
				if pn, ok := yamlPlainStringScalar(yamlMappingValue(pa, pKey)); ok && pn != "" {
					return providers[pn]
				}
			}
		}
	}
	for _, anyKey := range []string{"requires_any", "requiresAny"} {
		if ra := resolveYAMLAlias(yamlMappingValue(req, anyKey)); ra != nil && ra.Kind == yaml.MappingNode {
			reqs := resolveYAMLAlias(yamlMappingValue(ra, "requirements"))
			if reqs == nil || reqs.Kind != yaml.SequenceNode || len(reqs.Content) == 0 {
				return false
			}
			for _, sub := range reqs.Content {
				if !envoyJWTRequirementIsEnforcing(sub, providers, active, depth+1, visits, budgetExceeded) {
					return false
				}
			}
			return true
		}
	}
	for _, allKey := range []string{"requires_all", "requiresAll"} {
		if ra := resolveYAMLAlias(yamlMappingValue(req, allKey)); ra != nil && ra.Kind == yaml.MappingNode {
			reqs := resolveYAMLAlias(yamlMappingValue(ra, "requirements"))
			if reqs == nil || reqs.Kind != yaml.SequenceNode || len(reqs.Content) == 0 {
				return false
			}
			hasOne := false
			for _, sub := range reqs.Content {
				if budgetExceeded != nil && *budgetExceeded {
					return false
				}
				if envoyJWTRequirementIsEnforcing(sub, providers, active, depth+1, visits, budgetExceeded) {
					hasOne = true
				}
			}
			return hasOne && (budgetExceeded == nil || !*budgetExceeded)
		}
	}
	return false
}

func envoyHasOuterBalancedParens(s string) bool {
	if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
		return false
	}
	depth := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 && i != len(s)-1 {
				return false
			}
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

func envoySafeRegexIsCatchAll(pattern string) bool {
	p := strings.TrimSuffix(strings.TrimPrefix(pattern, "^"), "$")
	for envoyHasOuterBalancedParens(p) {
		if strings.HasPrefix(p, "(?:") {
			p = p[3 : len(p)-1]
		} else {
			p = p[1 : len(p)-1]
		}
	}
	switch p {
	case ".*", ".*?", ".+", ".+?", "/.*", "/.*?", "/.+", "/.+?", `[\s\S]*`, `[\s\S]+`:
		return true
	default:
		return false
	}
}

func envoyJWTRuleMatchIsCatchAll(rule *yaml.Node) bool {
	m := resolveYAMLAlias(yamlMappingValue(rule, "match"))
	if m == nil || m.Kind != yaml.MappingNode || len(m.Content) < 2 || yamlNodeHasDuplicateKeys(m) {
		return false
	}
	hasCatchAllPath := false
	for i := 0; i+1 < len(m.Content); i += 2 {
		kNode := resolveYAMLAlias(m.Content[i])
		vNode := resolveYAMLAlias(m.Content[i+1])
		if kNode == nil || kNode.Kind != yaml.ScalarNode {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(kNode.Value)) {
		case "prefix":
			p, ok := yamlPlainStringScalar(vNode)
			if !ok || (p != "/" && p != "") {
				return false
			}
			hasCatchAllPath = true
		case "safe_regex", "saferegex":
			if vNode == nil || vNode.Kind != yaml.MappingNode {
				return false
			}
			rx, ok := yamlPlainStringScalar(yamlMappingValue(vNode, "regex"))
			if !ok || !envoySafeRegexIsCatchAll(rx) {
				return false
			}
			hasCatchAllPath = true
		case "case_sensitive", "casesensitive":
			// case_sensitive does not restrict catch-all matchers ("/", "", ".*").
		case "headers", "query_parameters", "queryparameters", "dynamic_metadata", "dynamicmetadata":
			if vNode != nil && (vNode.Kind != yaml.ScalarNode || vNode.Tag != "!!null") {
				if vNode.Kind != yaml.SequenceNode || len(vNode.Content) > 0 {
					return false
				}
			}
		default:
			return false
		}
	}
	return hasCatchAllPath
}

func envoyJWTRuleMatchTargetsSensitivePath(rule *yaml.Node, pol policy.Policy) bool {
	m := resolveYAMLAlias(yamlMappingValue(rule, "match"))
	if m == nil || m.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(m) {
		return true
	}
	hasKnownPathMatcher := false
	for i := 0; i+1 < len(m.Content); i += 2 {
		kNode := resolveYAMLAlias(m.Content[i])
		vNode := resolveYAMLAlias(m.Content[i+1])
		if kNode == nil || kNode.Kind != yaml.ScalarNode {
			return true
		}
		switch strings.ToLower(strings.TrimSpace(kNode.Value)) {
		case "safe_regex", "saferegex", "path_match_policy", "pathmatchpolicy", "connect_matcher", "connectmatcher":
			// Any preceding non-enforcing rule using regex or custom path matchers may bypass sensitive routes.
			return true
		case "prefix":
			hasKnownPathMatcher = true
			p, ok := yamlPlainStringScalar(vNode)
			if !ok || pol.JWTPrefixMayMatchSensitivePath(p, false) {
				return true
			}
		case "path_separated_prefix", "pathseparatedprefix":
			hasKnownPathMatcher = true
			p, ok := yamlPlainStringScalar(vNode)
			if !ok || pol.JWTPrefixMayMatchSensitivePath(p, true) {
				return true
			}
		case "path":
			hasKnownPathMatcher = true
			p, ok := yamlPlainStringScalar(vNode)
			if !ok || pol.IsSensitiveJWTPath(p) {
				return true
			}
		case "case_sensitive", "casesensitive", "headers", "query_parameters", "queryparameters", "dynamic_metadata", "dynamicmetadata", "runtime_fraction", "runtimefraction":
			// Non-path predicates do not neutralize a root or sensitive-path bypass.
		default:
			// Unknown matcher on a preceding non-enforcing rule: fail closed.
			return true
		}
	}
	return !hasKnownPathMatcher
}

type envoyJWTConfigInfo struct {
	valid           bool
	hasCatchAllRule bool
	enforcingReqMap map[string]bool
}

func analyzeEnvoyJWTConfig(tc *yaml.Node, pol policy.Policy, visits *int, budgetExceeded *bool) envoyJWTConfigInfo {
	if !envoyAccessConsumeVisit(visits, budgetExceeded) {
		return envoyJWTConfigInfo{}
	}
	if tc == nil || tc.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(tc) {
		return envoyJWTConfigInfo{}
	}
	providersNode := resolveYAMLAlias(yamlMappingValue(tc, "providers"))
	if providersNode == nil || providersNode.Kind != yaml.MappingNode || len(providersNode.Content) < 2 || yamlNodeHasDuplicateKeys(providersNode) {
		return envoyJWTConfigInfo{}
	}
	providers := make(map[string]bool, len(providersNode.Content)/2)
	for i := 0; i+1 < len(providersNode.Content); i += 2 {
		if !envoyAccessConsumeVisit(visits, budgetExceeded) {
			return envoyJWTConfigInfo{}
		}
		kNode := resolveYAMLAlias(providersNode.Content[i])
		vNode := resolveYAMLAlias(providersNode.Content[i+1])
		if kNode == nil || kNode.Kind != yaml.ScalarNode || vNode == nil || vNode.Kind != yaml.MappingNode || len(vNode.Content) < 2 {
			continue
		}
		if name := strings.TrimSpace(kNode.Value); name != "" {
			providers[name] = true
		}
	}
	if len(providers) == 0 {
		return envoyJWTConfigInfo{}
	}

	enforcingReqMap := make(map[string]bool)
	reqMapNode := resolveYAMLAlias(yamlMappingValue(tc, "requirement_map"))
	if reqMapNode == nil {
		reqMapNode = resolveYAMLAlias(yamlMappingValue(tc, "requirementMap"))
	}
	if reqMapNode != nil && reqMapNode.Kind == yaml.MappingNode && !yamlNodeHasDuplicateKeys(reqMapNode) {
		for i := 0; i+1 < len(reqMapNode.Content); i += 2 {
			if !envoyAccessConsumeVisit(visits, budgetExceeded) {
				return envoyJWTConfigInfo{}
			}
			kNode := resolveYAMLAlias(reqMapNode.Content[i])
			vNode := resolveYAMLAlias(reqMapNode.Content[i+1])
			if kNode == nil || kNode.Kind != yaml.ScalarNode {
				continue
			}
			rName := strings.TrimSpace(kNode.Value)
			if rName != "" && envoyJWTRequirementIsEnforcing(vNode, providers, make(map[*yaml.Node]bool), 0, visits, budgetExceeded) {
				enforcingReqMap[rName] = true
			}
			if budgetExceeded != nil && *budgetExceeded {
				return envoyJWTConfigInfo{}
			}
		}
	}

	hasCatchAllRule := false
	rulesNode := resolveYAMLAlias(yamlMappingValue(tc, "rules"))
	if rulesNode != nil && rulesNode.Kind == yaml.SequenceNode && len(rulesNode.Content) > 0 {
		sensitiveBypassed := false
		for _, elem := range rulesNode.Content {
			if !envoyAccessConsumeVisit(visits, budgetExceeded) {
				return envoyJWTConfigInfo{}
			}
			rule := resolveYAMLAlias(elem)
			if rule == nil || rule.Kind != yaml.MappingNode {
				continue
			}
			ruleEnforces := false
			if req := yamlMappingValue(rule, "requires"); req != nil {
				ruleEnforces = envoyJWTRequirementIsEnforcing(req, providers, make(map[*yaml.Node]bool), 0, visits, budgetExceeded)
				if budgetExceeded != nil && *budgetExceeded {
					return envoyJWTConfigInfo{}
				}
			} else {
				for _, rnKey := range []string{"requirement_name", "requirementName"} {
					if rn, ok := yamlPlainStringScalar(yamlMappingValue(rule, rnKey)); ok && enforcingReqMap[strings.TrimSpace(rn)] {
						ruleEnforces = true
						break
					}
				}
			}
			if envoyJWTRuleMatchIsCatchAll(rule) {
				if ruleEnforces && !sensitiveBypassed {
					hasCatchAllRule = true
				}
				// A catch-all rule shadows all subsequent rules regardless of whether it enforces.
				break
			}
			if !ruleEnforces && envoyJWTRuleMatchTargetsSensitivePath(rule, pol) {
				sensitiveBypassed = true
			}
		}
	}

	return envoyJWTConfigInfo{
		valid:           true,
		hasCatchAllRule: hasCatchAllRule,
		enforcingReqMap: enforcingReqMap,
	}
}

func envoyJWTConfigIsEnforcing(tc *yaml.Node, pol policy.Policy, visits *int, budgetExceeded *bool) bool {
	info := analyzeEnvoyJWTConfig(tc, pol, visits, budgetExceeded)
	if budgetExceeded != nil && *budgetExceeded {
		return false
	}
	return info.valid && (info.hasCatchAllRule || len(info.enforcingReqMap) > 0)
}

func envoyFractionalPercentIsFull(node *yaml.Node) bool {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(node) {
		return false
	}
	dv := yamlMappingValue(node, "default_value")
	if dv == nil {
		dv = yamlMappingValue(node, "defaultValue")
	}
	dv = resolveYAMLAlias(dv)
	if dv == nil || dv.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(dv) {
		return false
	}
	numNode := yamlMappingValue(dv, "numerator")
	if numNode == nil {
		return false
	}
	num, ok := yamlPlainIntScalar(numNode)
	if !ok || num <= 0 {
		return false
	}
	denom := 100 // Envoy FractionalPercent proto3 default is HUNDRED (0).
	if denomNode := resolveYAMLAlias(yamlMappingValue(dv, "denominator")); denomNode != nil && !isYAMLNullScalar(denomNode) {
		if iv, okI := yamlPlainIntScalar(denomNode); okI {
			switch iv {
			case 0:
				denom = 100
			case 1:
				denom = 10000
			case 2:
				denom = 1000000
			default:
				return false
			}
		} else if sv, okS := yamlPlainStringScalar(denomNode); okS {
			switch strings.ToUpper(strings.TrimSpace(sv)) {
			case "HUNDRED", "0":
				denom = 100
			case "TEN_THOUSAND", "1":
				denom = 10000
			case "MILLION", "2":
				denom = 1000000
			default:
				return false
			}
		} else {
			return false
		}
	}
	return num >= denom
}

func envoyExtAuthzConfigIsEnforcing(tc *yaml.Node) bool {
	if tc == nil || tc.Kind != yaml.MappingNode {
		return false
	}
	// If filter_enabled is explicitly configured, require 100% enforcement.
	for i := 0; i+1 < len(tc.Content); i += 2 {
		k := resolveYAMLAlias(tc.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k.Value)) {
		case "filter_enabled", "filterenabled":
			if !envoyFractionalPercentIsFull(tc.Content[i+1]) {
				return false
			}
		}
	}
	// Require a concrete non-empty grpc_service or http_service backend.
	for _, key := range []string{"grpc_service", "grpcService"} {
		gs := resolveYAMLAlias(yamlMappingValue(tc, key))
		if gs == nil || gs.Kind != yaml.MappingNode || len(gs.Content) < 2 {
			continue
		}
		for _, egKey := range []string{"envoy_grpc", "envoyGrpc"} {
			if eg := resolveYAMLAlias(yamlMappingValue(gs, egKey)); eg != nil && eg.Kind == yaml.MappingNode {
				for _, cnKey := range []string{"cluster_name", "clusterName"} {
					if cn, ok := yamlPlainStringScalar(yamlMappingValue(eg, cnKey)); ok && cn != "" {
						return true
					}
				}
			}
		}
		for _, ggKey := range []string{"google_grpc", "googleGrpc"} {
			if gg := resolveYAMLAlias(yamlMappingValue(gs, ggKey)); gg != nil && gg.Kind == yaml.MappingNode {
				for _, tuKey := range []string{"target_uri", "targetUri"} {
					if tu, ok := yamlPlainStringScalar(yamlMappingValue(gg, tuKey)); ok && tu != "" {
						return true
					}
				}
			}
		}
	}
	for _, key := range []string{"http_service", "httpService"} {
		hs := resolveYAMLAlias(yamlMappingValue(tc, key))
		if hs == nil || hs.Kind != yaml.MappingNode || len(hs.Content) < 2 {
			continue
		}
		for _, suKey := range []string{"server_uri", "serverUri"} {
			if su := resolveYAMLAlias(yamlMappingValue(hs, suKey)); su != nil && su.Kind == yaml.MappingNode && len(su.Content) >= 2 {
				uri, okU := yamlPlainStringScalar(yamlMappingValue(su, "uri"))
				cluster, okC := yamlPlainStringScalar(yamlMappingValue(su, "cluster"))
				if (okU && uri != "") || (okC && cluster != "") {
					return true
				}
			}
		}
	}
	return false
}
