package scanner

import (
	"fmt"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// --- Envoy Per-Object Identity Preservation ---

type envoyEdgeInventory struct {
	totalPublicHCMs int
	namedListeners  map[string]int
	statPrefixes    map[string]int
	budgetExceeded  bool
}

func newEnvoyEdgeInventory() envoyEdgeInventory {
	return envoyEdgeInventory{
		namedListeners: make(map[string]int),
		statPrefixes:   make(map[string]int),
	}
}

func mergeEnvoyEdgeInventory(dst *envoyEdgeInventory, src envoyEdgeInventory) {
	dst.totalPublicHCMs += src.totalPublicHCMs
	for k, v := range src.namedListeners {
		dst.namedListeners[k] += v
	}
	for k, v := range src.statPrefixes {
		dst.statPrefixes[k] += v
	}
	if src.budgetExceeded {
		dst.budgetExceeded = true
	}
}

const (
	envoyLinearMemoVisiting uint8 = 1
	envoyLinearMemoFalse    uint8 = 2
	envoyLinearMemoTrue     uint8 = 3
)

func envoyListenerHasFilterChains(n *yaml.Node) bool {
	return n != nil && n.Kind == yaml.MappingNode &&
		(yamlMappingValue(n, "filter_chains") != nil ||
			yamlMappingValue(n, "filterChains") != nil ||
			yamlMappingValue(n, "default_filter_chain") != nil ||
			yamlMappingValue(n, "defaultFilterChain") != nil)
}

// collectEnvoyListenerMappingsLinear finds Envoy listener mappings in O(|V|)
// unique-node time, prioritizing static_resources.listeners, listeners, and
// resources so alias bombs in sibling keys (e.g. x_bomb or clusters) cannot
// exhaust traversal budget before real listeners are discovered.
func collectEnvoyListenerMappingsLinear(root *yaml.Node) []*yaml.Node {
	if root == nil || root.Kind != yaml.MappingNode {
		return nil
	}
	var listeners []*yaml.Node
	seenListener := make(map[*yaml.Node]bool)
	addListener := func(n *yaml.Node) {
		n = resolveYAMLAlias(n)
		if envoyListenerHasFilterChains(n) && !seenListener[n] {
			seenListener[n] = true
			listeners = append(listeners, n)
		}
	}
	minDepth := make(map[*yaml.Node]int)
	visits := 0
	var collectFromContainer func(n *yaml.Node, depth int)
	collectFromContainer = func(n *yaml.Node, depth int) {
		if n == nil || depth > maxHardeningYAMLDepth || visits >= maxScannerYAMLNodeVisits {
			return
		}
		if prevDepth, ok := minDepth[n]; ok && prevDepth <= depth {
			return
		}
		visits++
		minDepth[n] = depth
		if n.Kind == yaml.AliasNode && n.Alias != nil {
			collectFromContainer(n.Alias, depth+1)
			return
		}
		switch n.Kind {
		case yaml.DocumentNode, yaml.SequenceNode:
			for _, ch := range n.Content {
				collectFromContainer(ch, depth+1)
			}
		case yaml.MappingNode:
			if envoyListenerHasFilterChains(n) {
				addListener(n)
				return
			}
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := resolveYAMLAlias(n.Content[i])
				if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "admin") {
					continue
				}
				collectFromContainer(n.Content[i+1], depth+1)
			}
		default:
		}
	}

	if envoyListenerHasFilterChains(root) {
		addListener(root)
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k := resolveYAMLAlias(root.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k.Value)) {
		case "static_resources", "staticresources":
			sr := resolveYAMLAlias(root.Content[i+1])
			if sr == nil || sr.Kind != yaml.MappingNode {
				continue
			}
			for j := 0; j+1 < len(sr.Content); j += 2 {
				sk := resolveYAMLAlias(sr.Content[j])
				if sk != nil && sk.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(sk.Value), "listeners") {
					collectFromContainer(sr.Content[j+1], 0)
				}
			}
		case "listeners", "resources":
			collectFromContainer(root.Content[i+1], 0)
		}
	}
	if len(listeners) == 0 {
		collectFromContainer(root, 0)
	}
	return listeners
}

// collectEnvoyUniqueFilterChainsLinear returns distinct physical filter-chain
// mapping nodes for a listener in bounded unique-node time, so alias-bombed
// filter_chains sequences collapse duplicated references to 1 while distinct
// filter chains preserve their exact multiplicity.
func collectEnvoyUniqueFilterChainsLinear(ln *yaml.Node, visits *int) []*yaml.Node {
	if ln == nil || ln.Kind != yaml.MappingNode {
		return nil
	}
	var chains []*yaml.Node
	seenChain := make(map[*yaml.Node]bool)
	minDepth := make(map[*yaml.Node]int)
	var walkSeq func(n *yaml.Node, depth int)
	walkSeq = func(n *yaml.Node, depth int) {
		if n == nil || depth > maxHardeningYAMLDepth || *visits >= maxScannerYAMLNodeVisits {
			return
		}
		if prevDepth, ok := minDepth[n]; ok && prevDepth <= depth {
			return
		}
		*visits++
		minDepth[n] = depth
		if n.Kind == yaml.AliasNode && n.Alias != nil {
			walkSeq(n.Alias, depth+1)
			return
		}
		switch n.Kind {
		case yaml.SequenceNode:
			for _, ch := range n.Content {
				walkSeq(ch, depth+1)
			}
		case yaml.MappingNode:
			if !seenChain[n] {
				seenChain[n] = true
				chains = append(chains, n)
			}
		default:
		}
	}
	for i := 0; i+1 < len(ln.Content); i += 2 {
		k := resolveYAMLAlias(ln.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k.Value)) {
		case "filter_chains", "filterchains", "default_filter_chain", "defaultfilterchain":
			walkSeq(ln.Content[i+1], 0)
		}
	}
	return chains
}

func envoyNodeHasHCMLinear(node *yaml.Node, depth int, memo map[*yaml.Node]uint8, nodesVisited *int) bool {
	if node == nil {
		return false
	}
	if state, ok := memo[node]; ok {
		return state == envoyLinearMemoTrue
	}
	if depth > maxHardeningYAMLDepth {
		return true
	}
	*nodesVisited++
	if *nodesVisited > maxScannerYAMLNodeVisits {
		return true
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		memo[node] = envoyLinearMemoVisiting
		found := envoyNodeHasHCMLinear(node.Alias, depth+1, memo, nodesVisited)
		if found {
			memo[node] = envoyLinearMemoTrue
		} else {
			memo[node] = envoyLinearMemoFalse
		}
		return found
	}
	if envoyEdgeHCMConfigNode(node) != nil {
		memo[node] = envoyLinearMemoTrue
		return true
	}
	memo[node] = envoyLinearMemoVisiting
	found := false
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			if envoyNodeHasHCMLinear(ch, depth+1, memo, nodesVisited) {
				found = true
				break
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "admin") {
				continue
			}
			if envoyNodeHasHCMLinear(node.Content[i+1], depth+1, memo, nodesVisited) {
				found = true
				break
			}
		}
	default:
	}
	if found {
		memo[node] = envoyLinearMemoTrue
	} else {
		memo[node] = envoyLinearMemoFalse
	}
	return found
}

func collectEnvoyHCMStatPrefixesLinear(node *yaml.Node, depth int, minDepth map[*yaml.Node]int, visits *int, seenHCM map[*yaml.Node]bool, inv *envoyEdgeInventory) {
	if node == nil || depth > maxHardeningYAMLDepth || *visits >= maxScannerYAMLNodeVisits {
		return
	}
	if prevDepth, ok := minDepth[node]; ok && prevDepth <= depth {
		return
	}
	*visits++
	minDepth[node] = depth
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		collectEnvoyHCMStatPrefixesLinear(node.Alias, depth+1, minDepth, visits, seenHCM, inv)
		return
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			collectEnvoyHCMStatPrefixesLinear(ch, depth+1, minDepth, visits, seenHCM, inv)
		}
	case yaml.MappingNode:
		if cfg := envoyEdgeHCMConfigNode(node); cfg != nil && !seenHCM[cfg] {
			seenHCM[cfg] = true
			inv.totalPublicHCMs++
			if sp, ok := yamlPlainStringScalar(yamlMappingValue(cfg, "stat_prefix")); ok && strings.TrimSpace(sp) != "" {
				inv.statPrefixes[strings.ToLower(strings.TrimSpace(sp))]++
			} else if sp, ok := yamlPlainStringScalar(yamlMappingValue(cfg, "statPrefix")); ok && strings.TrimSpace(sp) != "" {
				inv.statPrefixes[strings.ToLower(strings.TrimSpace(sp))]++
			}
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "admin") {
				continue
			}
			collectEnvoyHCMStatPrefixesLinear(node.Content[i+1], depth+1, minDepth, visits, seenHCM, inv)
		}
	default:
	}
}

func collectEnvoyEdgeInventoryLinear(root *yaml.Node, inv *envoyEdgeInventory) {
	listeners := collectEnvoyListenerMappingsLinear(root)
	hcmMemo := make(map[*yaml.Node]uint8)
	memoNodes := 0
	chainVisits := 0
	statVisits := 0
	lbVisits := 0
	lbExceeded := false
	foundPublicHCM := false
	var nonLoopbackNames []string

	for _, ln := range listeners {
		loopback := false
		if !lbExceeded {
			loopback = isEnvoyListenerLoopbackBudget(ln, &lbVisits, &lbExceeded)
			if lbExceeded {
				loopback = false
			}
		}
		if loopback {
			continue
		}
		lname := ""
		if rawName, ok := yamlPlainStringScalar(yamlMappingValue(ln, "name")); ok && strings.TrimSpace(rawName) != "" {
			lname = strings.ToLower(strings.TrimSpace(rawName))
			nonLoopbackNames = append(nonLoopbackNames, lname)
		}
		chains := collectEnvoyUniqueFilterChainsLinear(ln, &chainVisits)
		listenerFoundHCM := false
		for _, fc := range chains {
			before := inv.totalPublicHCMs
			collectEnvoyHCMStatPrefixesLinear(fc, 0, make(map[*yaml.Node]int), &statVisits, make(map[*yaml.Node]bool), inv)
			added := inv.totalPublicHCMs - before
			if added == 0 && envoyNodeHasHCMLinear(fc, 0, hcmMemo, &memoNodes) {
				inv.totalPublicHCMs++
				added = 1
			}
			if added > 0 {
				listenerFoundHCM = true
				foundPublicHCM = true
				if lname != "" {
					inv.namedListeners[lname] += added
				}
			}
		}
		if !listenerFoundHCM && len(chains) == 0 {
			before := inv.totalPublicHCMs
			collectEnvoyHCMStatPrefixesLinear(ln, 0, make(map[*yaml.Node]int), &statVisits, make(map[*yaml.Node]bool), inv)
			added := inv.totalPublicHCMs - before
			if added == 0 && envoyNodeHasHCMLinear(ln, 0, hcmMemo, &memoNodes) {
				inv.totalPublicHCMs++
				added = 1
			}
			if added > 0 {
				foundPublicHCM = true
				if lname != "" {
					inv.namedListeners[lname] += added
				}
			}
		}
	}
	if !foundPublicHCM {
		if len(listeners) == 0 {
			collectEnvoyHCMStatPrefixesLinear(root, 0, make(map[*yaml.Node]int), &statVisits, make(map[*yaml.Node]bool), inv)
		} else {
			for _, lname := range nonLoopbackNames {
				inv.namedListeners[lname]++
			}
		}
	}
}

func envoyNodeHasAccessControlLinear(node *yaml.Node, pol policy.Policy, depth int, memo map[*yaml.Node]uint8, nodesVisited *int) bool {
	if node == nil {
		return false
	}
	if state, ok := memo[node]; ok {
		return state == envoyLinearMemoTrue
	}
	if depth > maxHardeningYAMLDepth {
		return true
	}
	*nodesVisited++
	if *nodesVisited > maxScannerYAMLNodeVisits {
		return true
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		memo[node] = envoyLinearMemoVisiting
		found := envoyNodeHasAccessControlLinear(node.Alias, pol, depth+1, memo, nodesVisited)
		if found {
			memo[node] = envoyLinearMemoTrue
		} else {
			memo[node] = envoyLinearMemoFalse
		}
		return found
	}
	if node.Kind == yaml.MappingNode {
		if findEnvoyRequireClientCert(node) != nil {
			memo[node] = envoyLinearMemoTrue
			return true
		}
		if isEnvoyHCMNode(node) {
			if cfg := envoyHCMConfigNode(node); cfg != nil {
				httpFilters := yamlMappingValue(cfg, "http_filters")
				if httpFilters == nil {
					httpFilters = yamlMappingValue(cfg, "httpFilters")
				}
				if httpFilters != nil && httpFilters.Kind == yaml.SequenceNode {
					for _, elem := range httpFilters.Content {
						*nodesVisited++
						if *nodesVisited > maxScannerYAMLNodeVisits {
							memo[node] = envoyLinearMemoTrue
							return true
						}
						f := resolveYAMLAlias(elem)
						if f == nil || f.Kind != yaml.MappingNode {
							continue
						}
						if isEnvoyAuthTerminalRouterFilter(f) {
							break
						}
						filterVisits := 0
						filterBudget := false
						if envoyAuthFilterKindWithBudget(f, pol, &filterVisits, &filterBudget) != "" || filterBudget {
							memo[node] = envoyLinearMemoTrue
							return true
						}
					}
				}
			}
		}
	}
	memo[node] = envoyLinearMemoVisiting
	found := false
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			if envoyNodeHasAccessControlLinear(ch, pol, depth+1, memo, nodesVisited) {
				found = true
				break
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			if envoyNodeHasAccessControlLinear(node.Content[i+1], pol, depth+1, memo, nodesVisited) {
				found = true
				break
			}
		}
	default:
	}
	if found {
		memo[node] = envoyLinearMemoTrue
	} else {
		memo[node] = envoyLinearMemoFalse
	}
	return found
}

type envoyChainAccessSummary struct {
	strictMTLS  int
	weakMTLS    int
	authFilters int
	hasWeakAuth bool
	truncated   bool
}

func envoyNodeHasAcceptUntrustedLinear(node *yaml.Node, depth int, minDepth map[*yaml.Node]int, visits *int, truncated *bool) bool {
	if node == nil {
		return false
	}
	if depth > maxHardeningYAMLDepth || *visits >= maxScannerYAMLNodeVisits {
		*truncated = true
		return false
	}
	if prevDepth, ok := minDepth[node]; ok && prevDepth <= depth {
		return false
	}
	*visits++
	minDepth[node] = depth
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		return envoyNodeHasAcceptUntrustedLinear(node.Alias, depth+1, minDepth, visits, truncated)
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			if envoyNodeHasAcceptUntrustedLinear(ch, depth+1, minDepth, visits, truncated) {
				return true
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			v := resolveYAMLAlias(node.Content[i+1])
			if k != nil && k.Kind == yaml.ScalarNode {
				switch strings.ToLower(strings.TrimSpace(k.Value)) {
				case "trust_chain_verification", "trustchainverification":
					if iv, ok := yamlPlainIntScalar(v); ok && iv == 1 {
						return true
					}
					if sv, ok := yamlPlainStringScalar(v); ok {
						trimmed := strings.TrimSpace(sv)
						if strings.EqualFold(trimmed, "accept_untrusted") || trimmed == "1" {
							return true
						}
					}
				}
			}
			if envoyNodeHasAcceptUntrustedLinear(node.Content[i+1], depth+1, minDepth, visits, truncated) {
				return true
			}
		}
	default:
	}
	return false
}

func collectEnvoyAccessNodeLinear(node *yaml.Node, pol policy.Policy, depth int, minDepth map[*yaml.Node]int, visits *int, seenTLS, seenHCM map[*yaml.Node]bool, sum *envoyChainAccessSummary) {
	if node == nil {
		return
	}
	if depth > maxHardeningYAMLDepth || *visits >= maxScannerYAMLNodeVisits {
		sum.truncated = true
		return
	}
	if prevDepth, ok := minDepth[node]; ok && prevDepth <= depth {
		return
	}
	*visits++
	minDepth[node] = depth
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		collectEnvoyAccessNodeLinear(node.Alias, pol, depth+1, minDepth, visits, seenTLS, seenHCM, sum)
		return
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			collectEnvoyAccessNodeLinear(ch, pol, depth+1, minDepth, visits, seenTLS, seenHCM, sum)
		}
	case yaml.MappingNode:
		if reqNode := findEnvoyRequireClientCert(node); reqNode != nil && !seenTLS[node] {
			seenTLS[node] = true
			if reqVal, ok := extractEnvoyBoolValue(reqNode); ok {
				untrustedTrunc := false
				acceptsUntrusted := envoyNodeHasAcceptUntrustedLinear(node, 0, make(map[*yaml.Node]int), visits, &untrustedTrunc)
				if reqVal && !acceptsUntrusted && !untrustedTrunc {
					sum.strictMTLS++
				} else {
					sum.weakMTLS++
				}
			}
		}
		if isEnvoyHCMNode(node) {
			if cfg := envoyHCMConfigNode(node); cfg != nil && !seenHCM[cfg] {
				seenHCM[cfg] = true
				httpFilters := yamlMappingValue(cfg, "http_filters")
				if httpFilters == nil {
					httpFilters = yamlMappingValue(cfg, "httpFilters")
				}
				if httpFilters != nil && httpFilters.Kind == yaml.SequenceNode {
					hcmCredited := false
					for _, elem := range httpFilters.Content {
						*visits++
						if *visits > maxScannerYAMLNodeVisits {
							sum.truncated = true
							break
						}
						f := resolveYAMLAlias(elem)
						if f == nil || f.Kind != yaml.MappingNode {
							continue
						}
						if isEnvoyAuthTerminalRouterFilter(f) {
							break
						}
						filterVisits := 0
						filterBudget := false
						authKind := envoyAuthFilterKindWithBudget(f, pol, &filterVisits, &filterBudget)
						if filterBudget {
							sum.hasWeakAuth = true
							if !hcmCredited {
								sum.authFilters++
								hcmCredited = true
							}
							continue
						}
						if authKind == "" {
							continue
						}
						filterName, _ := yamlPlainStringScalar(yamlMappingValue(f, "name"))
						filterName = strings.ToLower(strings.TrimSpace(filterName))
						effective := envoyHCMAuthFilterEffectiveForNodeWithBudget(cfg, f, filterName, authKind, pol, &filterVisits, &filterBudget)
						if effective || filterBudget {
							if !hcmCredited {
								sum.authFilters++
								hcmCredited = true
							}
							if filterBudget {
								sum.hasWeakAuth = true
							}
						}
					}
				}
			}
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			collectEnvoyAccessNodeLinear(node.Content[i+1], pol, depth+1, minDepth, visits, seenTLS, seenHCM, sum)
		}
	default:
	}
}

func collectEnvoyAccessInventoryLinear(root *yaml.Node, pol policy.Policy, inv *envoyAccessInventory) {
	listeners := collectEnvoyListenerMappingsLinear(root)
	accessMemo := make(map[*yaml.Node]uint8)
	memoNodes := 0
	chainVisits := 0
	accessVisits := 0
	lbVisits := 0
	lbExceeded := false
	foundAnyAccess := false
	var nonLoopbackNames []string

	recordSummary := func(lname string, sum envoyChainAccessSummary) bool {
		if sum.strictMTLS > 0 {
			inv.totalStrictMTLS += sum.strictMTLS
			inv.rawStrictMTLS += sum.strictMTLS
			if lname != "" {
				inv.strictNamedListeners[lname] = true
			}
		}
		if sum.weakMTLS > 0 {
			inv.totalWeakMTLS += sum.weakMTLS
			if lname != "" {
				inv.weakNamedListeners[lname] = true
				inv.allNamedListenersWithWeak[lname] = true
			}
		}
		if sum.authFilters > 0 {
			inv.totalAuthFilters += sum.authFilters
			inv.rawAuthFilters += sum.authFilters
			if lname != "" {
				if sum.hasWeakAuth {
					inv.weakNamedListeners[lname] = true
					inv.allNamedListenersWithWeak[lname] = true
				} else {
					inv.strictNamedListeners[lname] = true
				}
			}
		} else if sum.hasWeakAuth && lname != "" {
			inv.weakNamedListeners[lname] = true
			inv.allNamedListenersWithWeak[lname] = true
		}
		return sum.strictMTLS > 0 || sum.weakMTLS > 0 || sum.authFilters > 0 || sum.hasWeakAuth
	}

	for _, ln := range listeners {
		lname := ""
		if rawName, ok := yamlPlainStringScalar(yamlMappingValue(ln, "name")); ok && strings.TrimSpace(rawName) != "" {
			lname = strings.ToLower(strings.TrimSpace(rawName))
		}
		loopback := false
		if !lbExceeded {
			loopback = isEnvoyListenerLoopbackBudget(ln, &lbVisits, &lbExceeded)
			if lbExceeded {
				loopback = false
			}
		}
		if !loopback && lname != "" {
			nonLoopbackNames = append(nonLoopbackNames, lname)
		}
		chains := collectEnvoyUniqueFilterChainsLinear(ln, &chainVisits)
		listenerFoundAccess := false
		for _, fc := range chains {
			var sum envoyChainAccessSummary
			collectEnvoyAccessNodeLinear(fc, pol, 0, make(map[*yaml.Node]int), &accessVisits, make(map[*yaml.Node]bool), make(map[*yaml.Node]bool), &sum)
			if recordSummary(lname, sum) {
				listenerFoundAccess = true
				foundAnyAccess = true
			} else if sum.truncated && envoyNodeHasAccessControlLinear(fc, pol, 0, accessMemo, &memoNodes) {
				inv.totalWeakMTLS++
				listenerFoundAccess = true
				foundAnyAccess = true
				if lname != "" {
					inv.weakNamedListeners[lname] = true
					inv.allNamedListenersWithWeak[lname] = true
				}
			}
		}
		if !listenerFoundAccess && len(chains) == 0 {
			var sum envoyChainAccessSummary
			collectEnvoyAccessNodeLinear(ln, pol, 0, make(map[*yaml.Node]int), &accessVisits, make(map[*yaml.Node]bool), make(map[*yaml.Node]bool), &sum)
			if recordSummary(lname, sum) {
				foundAnyAccess = true
			} else if envoyNodeHasAccessControlLinear(ln, pol, 0, accessMemo, &memoNodes) {
				inv.totalWeakMTLS++
				foundAnyAccess = true
				if lname != "" {
					inv.weakNamedListeners[lname] = true
					inv.allNamedListenersWithWeak[lname] = true
				}
			}
		}
	}
	if !foundAnyAccess {
		if len(listeners) == 0 {
			var sum envoyChainAccessSummary
			collectEnvoyAccessNodeLinear(root, pol, 0, make(map[*yaml.Node]int), &accessVisits, make(map[*yaml.Node]bool), make(map[*yaml.Node]bool), &sum)
			recordSummary("", sum)
		} else {
			for _, lname := range nonLoopbackNames {
				inv.weakNamedListeners[lname] = true
				inv.allNamedListenersWithWeak[lname] = true
			}
		}
	}
}

func extractEnvoyEdgeInventory(docs []*yaml.Node) envoyEdgeInventory {
	inv := newEnvoyEdgeInventory()
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode || !yamlDocHasEnvoyEdgeAST(root) {
			continue
		}
		docInv := newEnvoyEdgeInventory()
		visits := 0
		docBudgetExceeded := false
		active := make(map[*yaml.Node]bool)
		activeHCM := make(map[*yaml.Node]bool)
		var walk func(node *yaml.Node, depth int, inLoopback bool, listenerName string)
		walk = func(node *yaml.Node, depth int, inLoopback bool, listenerName string) {
			if node == nil || depth > maxHardeningYAMLDepth || docBudgetExceeded {
				return
			}
			visits++
			if visits > maxScannerYAMLNodeVisits {
				docBudgetExceeded = true
				return
			}
			if active[node] {
				return
			}
			if node.Kind == yaml.AliasNode && node.Alias != nil {
				active[node] = true
				defer delete(active, node)
				walk(node.Alias, depth+1, inLoopback, listenerName)
				return
			}
			switch node.Kind {
			case yaml.DocumentNode, yaml.SequenceNode:
				active[node] = true
				defer delete(active, node)
				for _, ch := range node.Content {
					walk(ch, depth+1, inLoopback, listenerName)
					if docBudgetExceeded {
						return
					}
				}
			case yaml.MappingNode:
				active[node] = true
				defer delete(active, node)
				loopback := inLoopback
				curListener := listenerName
				if envoyListenerHasFilterChains(node) {
					loopback = isEnvoyListenerLoopbackBudget(node, &visits, &docBudgetExceeded)
					if docBudgetExceeded {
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
						docInv.totalPublicHCMs++
						if curListener != "" {
							docInv.namedListeners[curListener]++
						}
						if sp, ok := yamlPlainStringScalar(yamlMappingValue(cfg, "stat_prefix")); ok && strings.TrimSpace(sp) != "" {
							docInv.statPrefixes[strings.ToLower(strings.TrimSpace(sp))]++
						} else if sp, ok := yamlPlainStringScalar(yamlMappingValue(cfg, "statPrefix")); ok && strings.TrimSpace(sp) != "" {
							docInv.statPrefixes[strings.ToLower(strings.TrimSpace(sp))]++
						}
					}
				}
				for i := 0; i+1 < len(node.Content); i += 2 {
					k := resolveYAMLAlias(node.Content[i])
					if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "admin") {
						continue
					}
					walk(node.Content[i+1], depth+1, loopback, curListener)
					if docBudgetExceeded {
						return
					}
				}
			case yaml.ScalarNode, yaml.AliasNode:
			}
		}
		walk(root, 0, false, "")
		if docBudgetExceeded {
			// Discard any bomb-inflated partial counts and re-collect unique per-chain counts linearly.
			docInv = newEnvoyEdgeInventory()
			docInv.budgetExceeded = true
			collectEnvoyEdgeInventoryLinear(root, &docInv)
		}
		mergeEnvoyEdgeInventory(&inv, docInv)
	}
	return inv
}

type envoyAccessInventory struct {
	totalWeakMTLS             int
	totalStrictMTLS           int
	totalAuthFilters          int
	rawStrictMTLS             int
	rawAuthFilters            int
	weakNamedListeners        map[string]bool
	strictNamedListeners      map[string]bool
	protectedNamedListeners   map[string]bool
	allNamedListenersWithWeak map[string]bool
	budgetExceeded            bool
}

func newEnvoyAccessInventory() envoyAccessInventory {
	return envoyAccessInventory{
		weakNamedListeners:        make(map[string]bool),
		strictNamedListeners:      make(map[string]bool),
		protectedNamedListeners:   make(map[string]bool),
		allNamedListenersWithWeak: make(map[string]bool),
	}
}

func mergeEnvoyAccessInventory(dst *envoyAccessInventory, src envoyAccessInventory) {
	dst.totalWeakMTLS += src.totalWeakMTLS
	dst.totalStrictMTLS += src.totalStrictMTLS
	dst.totalAuthFilters += src.totalAuthFilters
	dst.rawStrictMTLS += src.rawStrictMTLS
	dst.rawAuthFilters += src.rawAuthFilters
	for k := range src.weakNamedListeners {
		dst.weakNamedListeners[k] = true
	}
	for k := range src.strictNamedListeners {
		dst.strictNamedListeners[k] = true
	}
	for k := range src.protectedNamedListeners {
		dst.protectedNamedListeners[k] = true
	}
	for k := range src.allNamedListenersWithWeak {
		dst.allNamedListenersWithWeak[k] = true
	}
	if src.budgetExceeded {
		dst.budgetExceeded = true
	}
}

func envoyInventoryNodeHasAcceptUntrusted(node *yaml.Node, active map[*yaml.Node]bool, depth int, visits *int, budgetExceeded *bool) bool {
	if node == nil || depth > maxHardeningYAMLDepth || *budgetExceeded {
		return false
	}
	*visits++
	if *visits > maxScannerYAMLNodeVisits {
		*budgetExceeded = true
		return false
	}
	if active[node] {
		return false
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		active[node] = true
		defer delete(active, node)
		return envoyInventoryNodeHasAcceptUntrusted(node.Alias, active, depth+1, visits, budgetExceeded)
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		active[node] = true
		defer delete(active, node)
		for _, ch := range node.Content {
			if envoyInventoryNodeHasAcceptUntrusted(ch, active, depth+1, visits, budgetExceeded) {
				return true
			}
			if *budgetExceeded {
				return false
			}
		}
	case yaml.MappingNode:
		active[node] = true
		defer delete(active, node)
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			v := resolveYAMLAlias(node.Content[i+1])
			if k != nil && k.Kind == yaml.ScalarNode {
				switch strings.ToLower(strings.TrimSpace(k.Value)) {
				case "trust_chain_verification", "trustchainverification":
					if iv, ok := yamlPlainIntScalar(v); ok && iv == 1 {
						return true
					}
					if sv, ok := yamlPlainStringScalar(v); ok {
						trimmed := strings.TrimSpace(sv)
						if strings.EqualFold(trimmed, "accept_untrusted") || trimmed == "1" {
							return true
						}
					}
				}
			}
			if envoyInventoryNodeHasAcceptUntrusted(node.Content[i+1], active, depth+1, visits, budgetExceeded) {
				return true
			}
			if *budgetExceeded {
				return false
			}
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
	return false
}

func extractEnvoyAccessInventory(docs []*yaml.Node, pol policy.Policy) envoyAccessInventory {
	inv := newEnvoyAccessInventory()
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode || !yamlDocHasEnvoyAccessAST(root) {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		docInv := newEnvoyAccessInventory()
		visits := 0
		docBudgetExceeded := false
		active := make(map[*yaml.Node]bool)
		activeHCM := make(map[*yaml.Node]bool)
		var walk func(node *yaml.Node, depth int, listenerName string)
		walk = func(node *yaml.Node, depth int, listenerName string) {
			if node == nil || depth > maxHardeningYAMLDepth || docBudgetExceeded {
				return
			}
			visits++
			if visits > maxScannerYAMLNodeVisits {
				docBudgetExceeded = true
				return
			}
			if active[node] {
				return
			}
			if node.Kind == yaml.AliasNode && node.Alias != nil {
				active[node] = true
				defer delete(active, node)
				walk(node.Alias, depth+1, listenerName)
				return
			}
			switch node.Kind {
			case yaml.DocumentNode, yaml.SequenceNode:
				active[node] = true
				defer delete(active, node)
				for _, ch := range node.Content {
					walk(ch, depth+1, listenerName)
					if docBudgetExceeded {
						return
					}
				}
			case yaml.MappingNode:
				active[node] = true
				defer delete(active, node)
				curListener := listenerName
				if envoyListenerHasFilterChains(node) {
					if lname, ok := yamlPlainStringScalar(yamlMappingValue(node, "name")); ok && strings.TrimSpace(lname) != "" {
						curListener = strings.ToLower(strings.TrimSpace(lname))
					}
				}
				if reqNode := findEnvoyRequireClientCert(node); reqNode != nil {
					if reqVal, ok := extractEnvoyBoolValue(reqNode); ok {
						acceptsUntrusted := envoyInventoryNodeHasAcceptUntrusted(node, make(map[*yaml.Node]bool), 0, &visits, &docBudgetExceeded)
						if docBudgetExceeded {
							if curListener != "" {
								docInv.weakNamedListeners[curListener] = true
								docInv.allNamedListenersWithWeak[curListener] = true
							}
							return
						}
						if reqVal && !acceptsUntrusted {
							docInv.rawStrictMTLS++
							if curListener != "" {
								docInv.strictNamedListeners[curListener] = true
							}
							if allowPositive {
								docInv.totalStrictMTLS++
								if curListener != "" {
									docInv.protectedNamedListeners[curListener] = true
								}
							}
						} else {
							docInv.totalWeakMTLS++
							if curListener != "" {
								docInv.weakNamedListeners[curListener] = true
								docInv.allNamedListenersWithWeak[curListener] = true
							}
						}
					}
				}
				// Restrict auth filter inventory strictly to effective `http_filters` inside an Envoy HCM,
				// mirroring walkEnvoyAccessNode without early-returning before traversing child nodes.
				if isEnvoyHCMNode(node) {
					if cfg := envoyHCMConfigNode(node); cfg != nil && !activeHCM[cfg] {
						activeHCM[cfg] = true
						defer delete(activeHCM, cfg)
						httpFilters := yamlMappingValue(cfg, "http_filters")
						if httpFilters == nil {
							httpFilters = yamlMappingValue(cfg, "httpFilters")
						}
						if httpFilters != nil && httpFilters.Kind == yaml.SequenceNode {
							hcmCredited := false
							hcmRawCredited := false
							for _, elem := range httpFilters.Content {
								visits++
								if visits > maxScannerYAMLNodeVisits {
									docBudgetExceeded = true
									if curListener != "" {
										docInv.weakNamedListeners[curListener] = true
										docInv.allNamedListenersWithWeak[curListener] = true
									}
									return
								}
								f := resolveYAMLAlias(elem)
								if f == nil || f.Kind != yaml.MappingNode {
									continue
								}
								if isEnvoyAuthTerminalRouterFilter(f) {
									break
								}
								authKind := envoyAuthFilterKindWithBudget(f, pol, &visits, &docBudgetExceeded)
								if docBudgetExceeded {
									if curListener != "" {
										docInv.weakNamedListeners[curListener] = true
										docInv.allNamedListenersWithWeak[curListener] = true
									}
									return
								}
								if authKind == "" {
									continue
								}
								filterName, _ := yamlPlainStringScalar(yamlMappingValue(f, "name"))
								filterName = strings.ToLower(strings.TrimSpace(filterName))
								effective := envoyHCMAuthFilterEffectiveForNodeWithBudget(cfg, f, filterName, authKind, pol, &visits, &docBudgetExceeded)
								if docBudgetExceeded {
									if curListener != "" {
										docInv.weakNamedListeners[curListener] = true
										docInv.allNamedListenersWithWeak[curListener] = true
									}
									return
								}
								if !effective {
									continue
								}
								if !allowPositive {
									if curListener != "" {
										docInv.weakNamedListeners[curListener] = true
										docInv.allNamedListenersWithWeak[curListener] = true
									}
									if !hcmRawCredited {
										docInv.rawAuthFilters++
										hcmRawCredited = true
									}
									continue
								}
								if !hcmRawCredited {
									docInv.rawAuthFilters++
									hcmRawCredited = true
								}
								if !hcmCredited {
									docInv.totalAuthFilters++
									hcmCredited = true
								}
								if curListener != "" {
									docInv.strictNamedListeners[curListener] = true
									docInv.protectedNamedListeners[curListener] = true
								}
							}
						}
					}
				}
				for i := 0; i+1 < len(node.Content); i += 2 {
					walk(node.Content[i+1], depth+1, curListener)
					if docBudgetExceeded {
						return
					}
				}
			case yaml.ScalarNode, yaml.AliasNode:
			}
		}
		walk(root, 0, "")
		if docBudgetExceeded {
			// Discard any bomb-inflated partial counts and re-collect unique per-chain counts linearly.
			docInv = newEnvoyAccessInventory()
			docInv.budgetExceeded = true
			collectEnvoyAccessInventoryLinear(root, pol, &docInv)
		}
		mergeEnvoyAccessInventory(&inv, docInv)
	}
	return inv
}

func verifyEnvoyHardeningIdentity(rel string, baseDocs, headDocs []*yaml.Node, ruleSet map[model.RuleID]bool, pol policy.Policy) string {
	if ruleSet[policy.RuleHardeningWAF] {
		headInv := extractEnvoyEdgeInventory(headDocs)
		if headInv.budgetExceeded {
			return fmt.Sprintf("%s exceeded YAML node traversal budget during Envoy WAF remediation verification", rel)
		}
		baseInv := extractEnvoyEdgeInventory(baseDocs)
		if baseInv.budgetExceeded {
			minHCMs := max(1, baseInv.totalPublicHCMs)
			if headInv.totalPublicHCMs < minHCMs {
				return fmt.Sprintf("%s dropped public Envoy HttpConnectionManager(s) or converted listener(s) to loopback during remediation (%d base vs %d head)", rel, minHCMs, headInv.totalPublicHCMs)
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
		} else if baseInv.totalPublicHCMs > 0 {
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
		headInv := extractEnvoyAccessInventory(headDocs, pol)
		if headInv.budgetExceeded {
			return fmt.Sprintf("%s exceeded YAML node traversal budget during Envoy access remediation verification", rel)
		}
		baseInv := extractEnvoyAccessInventory(baseDocs, pol)
		baseTotalChains := max(baseInv.totalStrictMTLS, baseInv.rawStrictMTLS) + max(baseInv.totalAuthFilters, baseInv.rawAuthFilters) + baseInv.totalWeakMTLS
		if baseInv.budgetExceeded {
			for _, lname := range sortedMapKeys(baseInv.weakNamedListeners) {
				if !headInv.protectedNamedListeners[lname] {
					return fmt.Sprintf("%s dropped Envoy listener %q or removed its mTLS/auth configuration instead of enforcing it during remediation", rel, lname)
				}
			}
			for _, lname := range sortedMapKeys(baseInv.strictNamedListeners) {
				if !headInv.protectedNamedListeners[lname] {
					return fmt.Sprintf("%s dropped Envoy listener %q or removed its mTLS/auth configuration instead of enforcing it during remediation", rel, lname)
				}
			}
			minChains := max(1, baseTotalChains)
			if headInv.totalStrictMTLS+headInv.totalAuthFilters < minChains {
				return fmt.Sprintf("%s dropped Envoy mTLS/auth configuration during remediation (%d base vs %d head)", rel, minChains, headInv.totalStrictMTLS+headInv.totalAuthFilters)
			}
		} else {
			for _, lname := range sortedMapKeys(baseInv.weakNamedListeners) {
				if !headInv.protectedNamedListeners[lname] {
					return fmt.Sprintf("%s dropped Envoy listener %q or removed its mTLS/auth configuration instead of enforcing it during remediation", rel, lname)
				}
			}
			for _, lname := range sortedMapKeys(baseInv.strictNamedListeners) {
				if !headInv.protectedNamedListeners[lname] {
					return fmt.Sprintf("%s dropped Envoy listener %q or removed its mTLS/auth configuration instead of enforcing it during remediation", rel, lname)
				}
			}
			if baseTotalChains > 0 && headInv.totalStrictMTLS+headInv.totalAuthFilters < baseTotalChains {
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
	hasWeakMode    bool
	hasStrictMode  bool
	selectorSuffix string
	mtlsMode       string
	portLevelMtls  map[string]string
}

func k8sIngressHasSensitivePath(root *yaml.Node, pol policy.Policy) bool {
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
			if pVal, ok := yamlPlainStringScalar(yamlMappingValue(pMap, "path")); ok && pol.IsSensitiveEndpointPath(pVal) {
				return true
			}
		}
	}
	return false
}

func extractK8sIngresses(docs []*yaml.Node, pol policy.Policy) map[k8sObjKey]k8sIngressInfo {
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
		hasSensitive := k8sIngressHasSensitivePath(root, pol)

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
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		meta := yamlMappingValue(root, "metadata")
		name := strings.ToLower(strings.TrimSpace(k8sMetadataName(root, "peerauthentication")))
		ns, _ := yamlPlainStringScalar(yamlMappingValue(meta, "namespace"))
		ns = normalizeK8sNamespace(ns)

		info := istioPeerAuthInfo{
			portLevelMtls: make(map[string]string),
		}
		if spec := yamlMappingValue(root, "spec"); spec != nil && spec.Kind == yaml.MappingNode {
			info.selectorSuffix = istioSelectorSuffix(spec)
			checkMode := func(m string) string {
				upper := strings.ToUpper(strings.TrimSpace(m))
				switch upper {
				case "STRICT":
					if allowPositive {
						info.hasStrictMode = true
					}
				case "PERMISSIVE", "DISABLE":
					info.hasWeakMode = true
				}
				return upper
			}
			if mtls := yamlMappingValue(spec, "mtls"); mtls != nil && mtls.Kind == yaml.MappingNode {
				if mode, ok := yamlPlainStringScalar(yamlMappingValue(mtls, "mode")); ok {
					upper := checkMode(mode)
					if upper == "STRICT" && !allowPositive {
						info.mtlsMode = ""
					} else {
						info.mtlsMode = upper
					}
				}
			}
			if portMap := yamlMappingValue(spec, "portLevelMtls"); portMap != nil && portMap.Kind == yaml.MappingNode {
				for i := 0; i+1 < len(portMap.Content); i += 2 {
					pk := resolveYAMLAlias(portMap.Content[i])
					pv := resolveYAMLAlias(portMap.Content[i+1])
					portLabel := ""
					if pk != nil {
						portLabel = strings.TrimSpace(pk.Value)
					}
					if mode, ok := yamlPlainStringScalar(yamlMappingValue(pv, "mode")); ok {
						upper := checkMode(mode)
						if portLabel != "" {
							if upper == "STRICT" && !allowPositive {
								info.portLevelMtls[portLabel] = ""
							} else {
								info.portLevelMtls[portLabel] = upper
							}
						}
					}
				}
			}
		}
		out[k8sObjKey{kind: "peerauthentication", namespace: ns, name: name}] = info
	}
	return out
}

func verifyK8sAndIstioHardeningIdentity(rel string, baseDocs, headDocs []*yaml.Node, ruleSet map[model.RuleID]bool, pol policy.Policy) string {
	if ruleSet[policy.RuleHardeningWAF] || ruleSet[policy.RuleHardeningAccess] {
		baseIng := extractK8sIngresses(baseDocs, pol)
		headIng := extractK8sIngresses(headDocs, pol)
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
		paKeys := make([]k8sObjKey, 0, len(basePA))
		for k := range basePA {
			paKeys = append(paKeys, k)
		}
		sort.Slice(paKeys, func(i, j int) bool {
			if paKeys[i].namespace != paKeys[j].namespace {
				return paKeys[i].namespace < paKeys[j].namespace
			}
			return paKeys[i].name < paKeys[j].name
		})
		for _, k := range paKeys {
			bInfo := basePA[k]
			if !bInfo.hasWeakMode && !bInfo.hasStrictMode {
				continue
			}
			hInfo, exists := headPA[k]
			if !exists {
				return fmt.Sprintf("%s dropped Istio PeerAuthentication %q during remediation", rel, k.name)
			}
			if hInfo.selectorSuffix != "" && hInfo.selectorSuffix != bInfo.selectorSuffix {
				return fmt.Sprintf("%s narrowed Istio PeerAuthentication %q scope with `spec.selector` during remediation", rel, k.name)
			}
			if hInfo.hasWeakMode || !hInfo.hasStrictMode {
				return fmt.Sprintf("%s failed to enforce STRICT mTLS on Istio PeerAuthentication %q during remediation", rel, k.name)
			}
			if bInfo.mtlsMode == "PERMISSIVE" || bInfo.mtlsMode == "DISABLE" || bInfo.mtlsMode == "STRICT" {
				if hInfo.mtlsMode != "STRICT" {
					return fmt.Sprintf("%s removed or weakened `spec.mtls.mode` on Istio PeerAuthentication %q instead of setting `STRICT` during remediation", rel, k.name)
				}
			}
			ports := make([]string, 0, len(bInfo.portLevelMtls))
			for p := range bInfo.portLevelMtls {
				ports = append(ports, p)
			}
			sort.Strings(ports)
			for _, p := range ports {
				bPortMode := bInfo.portLevelMtls[p]
				if bPortMode != "PERMISSIVE" && bPortMode != "DISABLE" && bPortMode != "STRICT" {
					continue
				}
				hPortMode, portPresent := hInfo.portLevelMtls[p]
				if portPresent {
					if hPortMode != "STRICT" {
						return fmt.Sprintf("%s failed to enforce STRICT mTLS on port %s of Istio PeerAuthentication %q during remediation", rel, p, k.name)
					}
				} else if hInfo.mtlsMode != "STRICT" {
					return fmt.Sprintf("%s removed port %s from `portLevelMtls` on Istio PeerAuthentication %q without enforcing `spec.mtls.mode: STRICT` during remediation", rel, p, k.name)
				}
			}
		}
	}
	return ""
}
