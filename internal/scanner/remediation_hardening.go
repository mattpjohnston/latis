package scanner

import (
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	crossplane "github.com/nginxinc/nginx-go-crossplane"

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
	baseWAFIdx, headWAFIdx *hardeningWAFIndex,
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
		if msg := verifyHardeningObjectIdentity(rel, baseBytes, headBytes, basePosture, ruleSet, pol, baseWAFIdx, headWAFIdx); msg != "" {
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
	pol policy.Policy,
	baseWAFIdx, headWAFIdx *hardeningWAFIndex,
) string {
	ext := strings.ToLower(path.Ext(rel))
	baseStripped := stripUTF8BOM(baseBytes)
	headStripped := stripUTF8BOM(headBytes)

	switch {
	case ext == ".tf":
		return verifyTerraformHardeningIdentity(rel, baseStripped, headStripped, basePosture, ruleSet, pol, baseWAFIdx, headWAFIdx)
	case ext == ".yaml" || ext == ".yml":
		return verifyYAMLHardeningIdentity(rel, baseStripped, headStripped, ruleSet, pol)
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
		return verifyYAMLHardeningIdentity(rel, baseStripped, headStripped, ruleSet, pol)
	case isProxyConfigPath(rel) && !isSSHConfigPath(rel):
		switch {
		case isNginxConfigPath(rel):
			return verifyNginxHardeningIdentity(rel, baseStripped, headStripped, ruleSet, pol)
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
	var walkLocs func(list crossplane.Directives, inheritedDenyAll bool, topLevel bool)
	walkLocs = func(list crossplane.Directives, inheritedDenyAll bool, topLevel bool) {
		for _, ch := range list {
			if ch == nil || ch.IsComment() || !ch.IsBlock() {
				continue
			}
			if !strings.EqualFold(ch.Directive, "location") {
				continue
			}
			blocked, effectiveDenyAll := nginxLocationBlockStatus(ch.Block, inheritedDenyAll)
			if topLevel && isNginxCatchAllLocation(ch.Args) && blocked {
				hasBlockedCatchAll = true
			}
			if !blocked {
				if key := nginxLocationCanonicalKey(ch.Args); key != "" {
					activeLocs[key]++
				}
			}
			// Always recurse into nested location blocks; Nginx does not inherit `return`/`internal`
			// and only inherits `deny all` when the nested location defines no `allow`/`deny` rules.
			walkLocs(ch.Block, effectiveDenyAll, false)
		}
	}
	walkLocs(serverBlock, false, true)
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

type nginxAccessServerIdentity struct {
	serverNamesKey          string
	portsKey                string
	hasStrictSSL            bool
	hasDirectWeakVerify     bool
	inheritedHTTPWeakVerify bool
	effectiveStrictVerify   bool
}

type nginxAccessInventory struct {
	locCounts                   map[string]int
	hasServerBlock              bool
	hasHTTPWeakVerify           bool
	hasHTTPWeakOrOptionalVerify bool
	directWeakVerify            int
	directStrictVerify          int
	servers                     []nginxAccessServerIdentity
}

func extractNginxServerIdentityKeys(serverBlock crossplane.Directives) (serverNamesKey, portsKey string) {
	nameSet := make(map[string]bool)
	portSet := make(map[string]bool)
	for _, ch := range serverBlock {
		if ch == nil || ch.IsComment() || ch.IsBlock() {
			continue
		}
		switch strings.ToLower(ch.Directive) {
		case "listen":
			if len(ch.Args) > 0 {
				portSet[extractNginxListenPort(ch.Args[0])] = true
			}
		case "server_name":
			for _, arg := range ch.Args {
				if trimmed := strings.ToLower(strings.TrimSpace(arg)); trimmed != "" {
					nameSet[trimmed] = true
				}
			}
		}
	}
	if len(portSet) == 0 {
		portSet["80"] = true
	}
	return strings.Join(sortedMapKeys(nameSet), ","), strings.Join(sortedMapKeys(portSet), ",")
}

func extractNginxAccessInventory(rootDirs crossplane.Directives, pol policy.Policy) nginxAccessInventory {
	inv := nginxAccessInventory{
		locCounts:      make(map[string]int),
		hasServerBlock: nginxBlockHasServer(rootDirs),
	}
	var walk func(list crossplane.Directives, inherited nginxAuthState, inServer bool, srvIdx int, inheritedHTTPWeak bool)
	walk = func(list crossplane.Directives, inherited nginxAuthState, inServer bool, srvIdx int, inheritedHTTPWeak bool) {
		scopeState := inherited.applyScope(list, pol)
		scopeHTTPWeak := inheritedHTTPWeak
		for _, d := range list {
			if d == nil || d.IsComment() || d.IsBlock() {
				continue
			}
			if strings.EqualFold(d.Directive, "ssl_verify_client") && len(d.Args) > 0 {
				switch strings.ToLower(strings.TrimSpace(d.Args[0])) {
				case "on":
					if !inServer {
						scopeHTTPWeak = false
					}
					if !inv.hasServerBlock && scopeState.sslOn {
						inv.directStrictVerify++
					}
				case "off", "optional_no_ca":
					if inServer {
						if srvIdx >= 0 && srvIdx < len(inv.servers) {
							inv.servers[srvIdx].hasDirectWeakVerify = true
						}
					} else {
						scopeHTTPWeak = true
						inv.hasHTTPWeakVerify = true
						inv.hasHTTPWeakOrOptionalVerify = true
						if !inv.hasServerBlock {
							inv.directWeakVerify++
						}
					}
				case "optional":
					if !inServer {
						inv.hasHTTPWeakOrOptionalVerify = true
					}
				}
			}
		}
		for _, d := range list {
			if d == nil || d.IsComment() || !d.IsBlock() {
				continue
			}
			switch strings.ToLower(d.Directive) {
			case "http":
				walk(d.Block, scopeState, false, -1, scopeHTTPWeak)
			case "server":
				hasSSL := nginxServerHasStrictSSL(d.Block, scopeState.sslOn)
				namesKey, portsKey := extractNginxServerIdentityKeys(d.Block)
				srvState := scopeState.applyScope(d.Block, pol)
				idx := len(inv.servers)
				inv.servers = append(inv.servers, nginxAccessServerIdentity{
					serverNamesKey:          namesKey,
					portsKey:                portsKey,
					hasStrictSSL:            hasSSL,
					inheritedHTTPWeakVerify: scopeHTTPWeak,
					effectiveStrictVerify:   srvState.effectiveSSLVerifyClient(hasSSL),
				})
				walk(d.Block, scopeState, true, idx, scopeHTTPWeak)
			case "location":
				locPath := extractNginxLocationPath(d.Args)
				if pol.IsSensitiveEndpointPath(locPath) {
					inv.locCounts[strings.ToLower(strings.TrimSpace(locPath))]++
				}
				walk(d.Block, scopeState, inServer, srvIdx, scopeHTTPWeak)
			default:
				walk(d.Block, scopeState, inServer, srvIdx, scopeHTTPWeak)
			}
		}
	}
	walk(rootDirs, nginxAuthState{}, false, -1, false)
	return inv
}

func verifyNginxHardeningIdentity(rel string, baseBytes, headBytes []byte, ruleSet map[model.RuleID]bool, pol policy.Policy) string {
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
		baseInv := extractNginxAccessInventory(baseDirs, pol)
		headInv := extractNginxAccessInventory(headDirs, pol)
		for _, loc := range sortedCountMapKeys(baseInv.locCounts) {
			if headInv.locCounts[loc] < baseInv.locCounts[loc] {
				return fmt.Sprintf("%s dropped sensitive Nginx location %q instead of adding authentication during remediation", rel, loc)
			}
		}
		baseHasWeakVerify := baseInv.hasHTTPWeakVerify || baseInv.directWeakVerify > 0
		for _, bs := range baseInv.servers {
			if bs.hasDirectWeakVerify {
				baseHasWeakVerify = true
				break
			}
		}
		if baseHasWeakVerify {
			if !baseInv.hasServerBlock {
				if headInv.hasHTTPWeakOrOptionalVerify || headInv.directWeakVerify > 0 {
					return fmt.Sprintf("%s still has weak `ssl_verify_client` directive after remediation", rel)
				}
				headStrictCount := headInv.directStrictVerify
				if headInv.hasServerBlock {
					headStrictCount = 0
					for _, hs := range headInv.servers {
						if hs.effectiveStrictVerify {
							headStrictCount++
						}
					}
				}
				if headStrictCount < baseInv.directStrictVerify+baseInv.directWeakVerify {
					return fmt.Sprintf("%s removed weak `ssl_verify_client` directive instead of enabling `ssl_verify_client on` during remediation", rel)
				}
			} else {
				if baseInv.hasHTTPWeakVerify && headInv.hasHTTPWeakOrOptionalVerify {
					return fmt.Sprintf("%s still has weak or optional `http`-level `ssl_verify_client` directive after remediation", rel)
				}
				baseNamedSet := make(map[string]bool)
				baseNameTokens := make(map[string]bool)
				var reqNamed, reqUnnamed []nginxAccessServerIdentity
				for _, bs := range baseInv.servers {
					if bs.serverNamesKey != "" {
						baseNamedSet[bs.serverNamesKey] = true
						for _, tok := range strings.Split(bs.serverNamesKey, ",") {
							if tok != "" {
								baseNameTokens[tok] = true
							}
						}
					}
					requiresStrict := bs.effectiveStrictVerify || bs.hasDirectWeakVerify || (bs.hasStrictSSL && bs.inheritedHTTPWeakVerify)
					if !requiresStrict {
						continue
					}
					if bs.serverNamesKey != "" {
						reqNamed = append(reqNamed, bs)
					} else {
						reqUnnamed = append(reqUnnamed, bs)
					}
				}
				headNameExistedInBase := func(namesKey string) bool {
					if namesKey == "" {
						return false
					}
					if baseNamedSet[namesKey] {
						return true
					}
					for _, tok := range strings.Split(namesKey, ",") {
						if baseNameTokens[tok] {
							return true
						}
					}
					return false
				}
				used := make([]bool, len(headInv.servers))
				matchStrictHeadServer := func(bs nginxAccessServerIdentity, matchName bool) (int, bool) {
					findMatch := func(requireSamePort, requireUnnamedOnly bool) (int, bool) {
						for i, hs := range headInv.servers {
							if used[i] || !hs.effectiveStrictVerify {
								continue
							}
							if requireSamePort && hs.portsKey != bs.portsKey {
								continue
							}
							switch {
							case matchName:
								if hs.serverNamesKey != bs.serverNamesKey {
									continue
								}
							case requireUnnamedOnly:
								if hs.serverNamesKey != "" {
									continue
								}
							default:
								if headNameExistedInBase(hs.serverNamesKey) {
									continue
								}
							}
							return i, true
						}
						return -1, false
					}
					// First prefer exact port match (required for already-SSL servers).
					// For unnamed base servers, prefer unnamed head servers first and never
					// match a head server whose server_name already existed in base.
					if !matchName {
						if idx, ok := findMatch(true, true); ok {
							return idx, true
						}
					}
					if idx, ok := findMatch(true, false); ok {
						return idx, true
					}
					// If the base server had direct weak `ssl_verify_client` without strict SSL
					// (e.g., `listen 80; ssl_verify_client off;`), allow remediation that upgrades
					// its listener port to SSL (e.g., `listen 443 ssl; ssl_verify_client on;`).
					if !bs.hasStrictSSL && bs.hasDirectWeakVerify {
						if !matchName {
							if idx, ok := findMatch(false, true); ok {
								return idx, true
							}
						}
						if idx, ok := findMatch(false, false); ok {
							return idx, true
						}
					}
					return -1, false
				}
				orderStrictSSLFirst := func(list []nginxAccessServerIdentity) []nginxAccessServerIdentity {
					ordered := make([]nginxAccessServerIdentity, 0, len(list))
					for _, bs := range list {
						if bs.hasStrictSSL {
							ordered = append(ordered, bs)
						}
					}
					for _, bs := range list {
						if !bs.hasStrictSSL {
							ordered = append(ordered, bs)
						}
					}
					return ordered
				}
				for _, bs := range orderStrictSSLFirst(reqNamed) {
					idx, matched := matchStrictHeadServer(bs, true)
					if !matched {
						return fmt.Sprintf("%s removed weak `ssl_verify_client` on Nginx server %q (ports %s) instead of enabling `ssl_verify_client on` during remediation", rel, bs.serverNamesKey, bs.portsKey)
					}
					used[idx] = true
				}
				for _, bs := range orderStrictSSLFirst(reqUnnamed) {
					idx, matched := matchStrictHeadServer(bs, false)
					if !matched {
						return fmt.Sprintf("%s removed weak `ssl_verify_client` on unnamed Nginx server (ports %s) instead of enabling `ssl_verify_client on` during remediation", rel, bs.portsKey)
					}
					used[idx] = true
				}
				if len(reqNamed) == 0 && len(reqUnnamed) == 0 {
					// Base only had `http`-level weak `ssl_verify_client` with no SSL servers:
					// require head to establish at least one strict mTLS server (cannot simply delete `off`).
					anyStrict := false
					for _, hs := range headInv.servers {
						if hs.effectiveStrictVerify {
							anyStrict = true
							break
						}
					}
					if !anyStrict {
						return fmt.Sprintf("%s removed weak `ssl_verify_client` directive instead of enabling `ssl_verify_client on` during remediation", rel)
					}
				}
			}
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

func verifyYAMLHardeningIdentity(rel string, baseBytes, headBytes []byte, ruleSet map[model.RuleID]bool, pol policy.Policy) string {
	baseStripped := stripUTF8BOM(baseBytes)
	headStripped := stripUTF8BOM(headBytes)
	baseDocs, errBase := parseHardeningStructuredDocs(rel, baseStripped)
	headDocs, errHead := parseHardeningStructuredDocs(rel, headStripped)
	if errHead != nil {
		if _, ok := extractValidJSONPayload(headStripped); ok {
			return fmt.Sprintf("%s valid JSON configuration could not be statically verified by YAML AST parser after remediation", rel)
		}
		return ""
	}
	if errBase != nil {
		// Base exceeded static AST depth limits (e.g. >128 nested JSON) while head parses cleanly
		// and already satisfied all positive posture checks above; allow depth-flattening remediation.
		return ""
	}

	if msg := verifyEnvoyHardeningIdentity(rel, baseDocs, headDocs, ruleSet, pol); msg != "" {
		return msg
	}
	if msg := verifyK8sAndIstioHardeningIdentity(rel, baseDocs, headDocs, ruleSet, pol); msg != "" {
		return msg
	}
	if ruleSet[policy.RuleHardeningWAF] {
		baseTraefik, _ := extractTraefikYAMLData(baseDocs)
		headTraefik, _ := extractTraefikYAMLData(headDocs)
		if msg := verifyTraefikRouterIdentity(rel, baseTraefik, headTraefik); msg != "" {
			return msg
		}
	}
	if msg := verifyCFNHardeningIdentity(rel, baseDocs, headDocs, ruleSet, pol); msg != "" {
		return msg
	}
	if ruleSet[policy.RuleHardeningAPISchema] {
		if msg := verifyOpenAPIHardeningIdentity(rel, baseBytes, headBytes); msg != "" {
			return msg
		}
	}
	return ""
}
