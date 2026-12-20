package scanner

import (
	"encoding/json"
	"fmt"
	"math/big"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	crossplane "github.com/nginxinc/nginx-go-crossplane"
	"github.com/odvcencio/gotreesitter"
	"go.yaml.in/yaml/v3"
	"golang.org/x/text/unicode/norm"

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

// --- Terraform Per-Object Identity Preservation ---

type tfIAMSubPolicyInfo struct {
	key                     string
	startLine               int
	endLine                 int
	hasContent              bool
	hasPositiveAccess       bool
	referencedIAMPolicyDocs map[string]bool
	isUnresolvedDynKey      bool
	dynGroupKey             string
	dynItemKey              string
	hasUnresolvedDynName    bool
}

type tfHardeningBlockInfo struct {
	addr                        string
	blkType                     string
	resType                     string
	resName                     string
	startLine                   int
	endLine                     int
	countIsZero                 bool
	unconditional               bool
	isInternalLB                bool
	isInternalGCPBackend        bool
	hasIngressRule              bool
	gcpEgressActive             bool
	gcpDirectionUnknownOnBudget bool
	hasIAMPolicyContent         bool
	isAccessBlock               bool
	hasPositiveWAF              bool
	hasPositiveAccess           bool
	hasPositiveAPI              bool
	referencedSGNames           map[string]bool
	referencedIAMPolicyDocs     map[string]bool
	rolePolicies                map[string]tfIAMSubPolicyInfo
	resolvedDynInlineItems      map[string][]tfIAMSubPolicyInfo
	unnamedInlinePolicyCount    int
	dynInlineCount              int
}

func hclExtractTFResourceRef(
	expr *gotreesitter.Node,
	lang *gotreesitter.Language,
	src []byte,
	localExprs map[string]tfLocalExprEntry,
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
		entry, exists := localExprs[parts[1]]
		if !exists || entry.node == nil {
			return "", false
		}
		targetExpr, targetLang, targetSrc := entry.node, entry.lang, entry.src
		if len(parts) > 2 {
			nested, found := hclLookupObjectAttrExpr(targetExpr, targetLang, targetSrc, parts[2:])
			if !found {
				return "", false
			}
			targetExpr = nested
		}
		return hclExtractTFResourceRef(targetExpr, targetLang, targetSrc, localExprs, wantKind, wantType, wantAttr, depth+1)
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

func collectHCLExprTFRefs(
	expr *gotreesitter.Node,
	lang *gotreesitter.Language,
	src []byte,
	localExprs map[string]tfLocalExprEntry,
	wantKind, wantType, wantAttr string,
	depth int,
	dst map[string]bool,
) map[string]bool {
	if expr == nil || expr.HasError() || depth > 8 {
		return dst
	}
	if refName, ok := hclExtractTFResourceRef(expr, lang, src, localExprs, wantKind, wantType, wantAttr, depth); ok {
		if dst == nil {
			dst = make(map[string]bool)
		}
		dst[refName] = true
		return dst
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return dst
	}
	if n.Type(lang) == "function_call" {
		var fnName string
		var argsNode *gotreesitter.Node
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			switch ch.Type(lang) {
			case "identifier":
				if fnName == "" {
					fnName = strings.TrimSpace(ch.Text(src))
				}
			case "function_arguments":
				argsNode = ch
			}
		}
		if (strings.EqualFold(fnName, "toset") || strings.EqualFold(fnName, "tolist")) && argsNode != nil && argsNode.NamedChildCount() == 1 {
			return collectHCLExprTFRefs(argsNode.NamedChild(0), lang, src, localExprs, wantKind, wantType, wantAttr, depth+1, dst)
		}
		return dst
	}
	if n.Type(lang) == "collection_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	if n.Type(lang) == "tuple" {
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			t := ch.Type(lang)
			if t == "tuple_start" || t == "tuple_end" {
				continue
			}
			dst = collectHCLExprTFRefs(ch, lang, src, localExprs, wantKind, wantType, wantAttr, depth+1, dst)
		}
		return dst
	}
	if hclExprHasConditional(n, lang) {
		return dst
	}
	if parts, ok := hclExtractAttrPath(n, lang, src); ok && len(parts) >= 2 && parts[0] == "local" && localExprs != nil {
		if entry, exists := localExprs[parts[1]]; exists && entry.node != nil {
			targetExpr, targetLang, targetSrc := entry.node, entry.lang, entry.src
			if len(parts) > 2 {
				nested, found := hclLookupObjectAttrExpr(targetExpr, targetLang, targetSrc, parts[2:])
				if !found {
					return dst
				}
				targetExpr = nested
			}
			return collectHCLExprTFRefs(targetExpr, targetLang, targetSrc, localExprs, wantKind, wantType, wantAttr, depth+1, dst)
		}
	}
	return dst
}

func collectHCLAttrTFRefs(
	body *gotreesitter.Node,
	attrName string,
	lang *gotreesitter.Language,
	src []byte,
	localExprs map[string]tfLocalExprEntry,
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

func tfIAMPolicyDocumentHasContent(blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if len(hclSubBlocks(blkBody, lang, src, "statement")) > 0 {
		return true
	}
	for _, dyn := range hclSubBlocks(blkBody, lang, src, "dynamic") {
		_, dLabels, _ := hclBlockHeader(dyn, lang, src)
		if len(dLabels) > 0 && dLabels[0] == "statement" {
			return true
		}
	}
	for _, attrName := range []string{"source_policy_documents", "override_policy_documents", "source_json", "override_json"} {
		if hclBodyHasNonEmptyAttr(blkBody, lang, src, attrName) {
			return true
		}
	}
	return false
}

func tfAzureNSGRuleMayBeInboundAllow(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) bool {
	if dir, _, resolved := hclBodyFirstStaticStringInScope(body, lang, src, "direction", scope); resolved && !strings.EqualFold(dir, "Inbound") {
		return false
	}
	if access, _, resolved := hclBodyFirstStaticStringInScope(body, lang, src, "access", scope); resolved && !strings.EqualFold(access, "Allow") {
		return false
	}
	return true
}

type tfTargetedLocalMap struct {
	exprs map[string]*gotreesitter.Node
	dups  map[string]bool
}

func collectTFTargetedLocalMap(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) *tfTargetedLocalMap {
	lm := &tfTargetedLocalMap{
		exprs: make(map[string]*gotreesitter.Node),
		dups:  make(map[string]bool),
	}
	if root == nil {
		return lm
	}
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkType != "locals" || len(labels) != 0 || blkBody == nil {
			continue
		}
		for i := 0; i < blkBody.ChildCount(); i++ {
			ch := blkBody.Child(i)
			if ch.Type(lang) != "attribute" {
				continue
			}
			var attrName string
			var exprNode *gotreesitter.Node
			for j := 0; j < ch.ChildCount(); j++ {
				part := ch.Child(j)
				switch part.Type(lang) {
				case "identifier":
					if attrName == "" {
						attrName = strings.TrimSpace(part.Text(src))
					}
				case "expression":
					exprNode = part
				}
			}
			if attrName == "" || exprNode == nil {
				continue
			}
			attrName = hclCanonicalObjectKey(attrName)
			if lm.dups[attrName] {
				continue
			}
			if _, exists := lm.exprs[attrName]; exists {
				delete(lm.exprs, attrName)
				lm.dups[attrName] = true
				continue
			}
			lm.exprs[attrName] = exprNode
		}
	}
	return lm
}

type tfTargetedStepKind uint8

const (
	tfStepAttr tfTargetedStepKind = iota
	tfStepLegacyIndex
	tfStepString
	tfStepNumber
	tfStepBool
)

type tfTargetedNumber struct {
	rat           *big.Rat
	negZero       bool
	fromArith     bool
	inexactBinary bool
}

type tfTargetedStep struct {
	kind    tfTargetedStepKind
	key     string
	index   int
	num     tfTargetedNumber
	boolVal bool
}

type tfTargetedEvalStatus uint8

const (
	tfTargetedUnresolved tfTargetedEvalStatus = iota
	tfTargetedResolved
	// tfTargetedNotFound represents a clean static lookup failure (missing key on a
	// static object, out-of-bounds/negative index on a concrete tuple, or format/empty-list
	// evaluation error) that Terraform's `try(...)` catches while failing closed outside `try`.
	tfTargetedNotFound
	// tfTargetedAmbiguous represents a fail-closed ambiguity (duplicate local/object keys,
	// dynamic object key, syntax error, or non-EGRESS ternary branch).
	tfTargetedAmbiguous
)

type tfTargetedEvalState struct {
	lang          *gotreesitter.Language
	src           []byte
	lm            *tfTargetedLocalMap
	visiting      map[string]bool
	visits        int
	objElemBudget int
	inTry         int
}

const (
	maxTargetedDepth            = 16
	maxTargetedVisits           = 32
	maxTargetedCollElemsPerNode = 256
	maxTargetedCollElemsTotal   = 1024
	maxTargetedStrLen           = 4096
	maxTargetedFormatWidth      = 256
	maxTargetedJoinElems        = 64
)

func hclNonCommentNamedChildren(n *gotreesitter.Node, lang *gotreesitter.Language) []*gotreesitter.Node {
	if n == nil {
		return nil
	}
	count := n.NamedChildCount()
	if count == 0 {
		return nil
	}
	out := make([]*gotreesitter.Node, 0, count)
	for i := 0; i < count; i++ {
		ch := n.NamedChild(i)
		if ch == nil || ch.Type(lang) == "comment" {
			continue
		}
		out = append(out, ch)
	}
	return out
}

func hclTargetedFunctionCallNameAndArgs(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, []*gotreesitter.Node, bool) {
	fnName, rawArgs, ok := hclFunctionCallNameAndArgs(n, lang, src)
	if !ok {
		return "", nil, false
	}
	args := make([]*gotreesitter.Node, 0, len(rawArgs))
	for _, a := range rawArgs {
		if a == nil {
			continue
		}
		t := a.Type(lang)
		if t == "comment" {
			continue
		}
		if t == "ellipsis" {
			// Function call expansion (`fn(list...)`) is not statically expanded.
			return "", nil, false
		}
		args = append(args, a)
	}
	return fnName, args, true
}

func hclTargetedExactStaticString(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, tfTargetedEvalStatus, bool) {
	n := hclTargetedUnwrapParens(expr, lang)
	if n == nil {
		return "", tfTargetedUnresolved, false
	}
	if n.HasError() {
		return "", tfTargetedAmbiguous, true
	}
	var strNode *gotreesitter.Node
	switch n.Type(lang) {
	case "literal_value":
		kids := hclNonCommentNamedChildren(n, lang)
		if len(kids) == 1 && kids[0].Type(lang) == "string_lit" {
			strNode = kids[0]
		}
	case "string_lit", "quoted_template", "heredoc_template":
		strNode = n
	case "template_expr":
		kids := hclNonCommentNamedChildren(n, lang)
		if len(kids) == 1 {
			switch kids[0].Type(lang) {
			case "quoted_template", "string_lit", "heredoc_template":
				strNode = kids[0]
			}
		}
	}
	if strNode == nil {
		return "", tfTargetedUnresolved, false
	}
	if strNode.HasError() {
		return "", tfTargetedAmbiguous, true
	}
	for i := 0; i < strNode.ChildCount(); i++ {
		ch := strNode.Child(i)
		switch ch.Type(lang) {
		case "template_interpolation", "template_directive":
			return "", tfTargetedUnresolved, false
		default:
			if ch.IsError() || ch.HasError() {
				return "", tfTargetedAmbiguous, true
			}
		}
	}
	// Pre-unescape byte-span guard prevents allocating huge strings from oversized static literals.
	if strNode.EndByte() > strNode.StartByte() && int(strNode.EndByte()-strNode.StartByte()) > maxTargetedStrLen*10+16 {
		return "", tfTargetedUnresolved, true
	}
	s, ok := hclExactStaticString(strNode, lang, src)
	if !ok {
		if strNode.Type(lang) == "quoted_template" || strNode.Type(lang) == "heredoc_template" {
			return "", tfTargetedUnresolved, false
		}
		return "", tfTargetedAmbiguous, true
	}
	if len(s) > maxTargetedStrLen || isTFInterpString(s) {
		return "", tfTargetedUnresolved, true
	}
	return s, tfTargetedResolved, true
}

func hclTargetedSingleInterpExpr(expr *gotreesitter.Node, lang *gotreesitter.Language) (*gotreesitter.Node, bool) {
	cur := expr
	peeled := false
	for depth := 0; depth < maxTargetedDepth; depth++ {
		tmpl, isHeredoc := hclExprTemplateNode(cur, lang)
		if tmpl == nil || tmpl.HasError() || isHeredoc {
			break
		}
		var startNode, endNode, interpNode *gotreesitter.Node
		valid := true
		for i := 0; i < tmpl.ChildCount(); i++ {
			ch := tmpl.Child(i)
			switch ch.Type(lang) {
			case "quoted_template_start":
				startNode = ch
			case "quoted_template_end":
				endNode = ch
			case "template_interpolation":
				if interpNode != nil {
					valid = false
				}
				interpNode = ch
			default:
				valid = false
			}
			if !valid {
				break
			}
		}
		if !valid || startNode == nil || endNode == nil || interpNode == nil {
			break
		}
		// Require zero raw bytes around `${...}` so leading/trailing whitespace is preserved.
		if startNode.EndByte() != interpNode.StartByte() || interpNode.EndByte() != endNode.StartByte() {
			break
		}
		inner := hclTemplateInterpExpr(interpNode, lang)
		if inner == nil {
			break
		}
		cur = inner
		peeled = true
	}
	if !peeled {
		return nil, false
	}
	return cur, true
}

func hclRatExactInBigFloat512(r *big.Rat) bool {
	if r == nil || r.Sign() == 0 {
		return true
	}
	den := r.Denom()
	if den.Sign() <= 0 || new(big.Int).And(den, new(big.Int).Sub(den, big.NewInt(1))).Sign() != 0 {
		return false
	}
	return new(big.Int).Abs(r.Num()).BitLen() <= 512
}

func hclEvalTargetedRat(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, depth int) (tfTargetedNumber, bool) {
	if depth > maxHCLStaticArithDepth {
		return tfTargetedNumber{}, false
	}
	n = hclUnwrapExpr(n, lang)
	if n == nil || n.HasError() {
		return tfTargetedNumber{}, false
	}
	switch n.Type(lang) {
	case "literal_value":
		if n.NamedChildCount() == 1 && n.NamedChild(0).Type(lang) == "numeric_lit" {
			raw := strings.TrimSpace(n.NamedChild(0).Text(src))
			if len(raw) > 100 {
				return tfTargetedNumber{}, false
			}
			r, ok := hclParseStaticRatLit(raw)
			if !ok {
				return tfTargetedNumber{}, false
			}
			return tfTargetedNumber{rat: r, inexactBinary: !hclRatExactInBigFloat512(r)}, true
		}
	case "numeric_lit":
		raw := strings.TrimSpace(n.Text(src))
		if len(raw) > 100 {
			return tfTargetedNumber{}, false
		}
		r, ok := hclParseStaticRatLit(raw)
		if !ok {
			return tfTargetedNumber{}, false
		}
		return tfTargetedNumber{rat: r, inexactBinary: !hclRatExactInBigFloat512(r)}, true
	case "operation":
		if n.NamedChildCount() == 1 {
			return hclEvalTargetedRat(n.NamedChild(0), lang, src, depth+1)
		}
	case "unary_operation":
		if n.ChildCount() >= 2 && n.NamedChildCount() == 1 {
			op := strings.TrimSpace(n.Child(0).Text(src))
			inner, ok := hclEvalTargetedRat(n.NamedChild(0), lang, src, depth+1)
			if !ok {
				return tfTargetedNumber{}, false
			}
			if op == "-" {
				res := new(big.Rat).Neg(inner.rat)
				if !hclRatWithinBitLimit(res) {
					return tfTargetedNumber{}, false
				}
				return tfTargetedNumber{
					rat:           res,
					negZero:       res.Sign() == 0 && !inner.negZero,
					fromArith:     inner.fromArith,
					inexactBinary: inner.inexactBinary,
				}, true
			}
			if op == "+" {
				return inner, true
			}
			return tfTargetedNumber{}, false
		}
	case "binary_operation":
		if n.NamedChildCount() == 2 {
			lhs, okL := hclEvalTargetedRat(n.NamedChild(0), lang, src, depth+1)
			rhs, okR := hclEvalTargetedRat(n.NamedChild(1), lang, src, depth+1)
			if !okL || !okR {
				return tfTargetedNumber{}, false
			}
			lhsNeg := lhs.rat.Sign() < 0 || (lhs.rat.Sign() == 0 && lhs.negZero)
			rhsNeg := rhs.rat.Sign() < 0 || (rhs.rat.Sign() == 0 && rhs.negZero)
			for i := 0; i < n.ChildCount(); i++ {
				ch := n.Child(i)
				if ch.IsNamed() {
					continue
				}
				var res *big.Rat
				negZero := false
				switch strings.TrimSpace(ch.Text(src)) {
				case "+":
					res = new(big.Rat).Add(lhs.rat, rhs.rat)
					negZero = res.Sign() == 0 && lhs.negZero && rhs.negZero
				case "-":
					res = new(big.Rat).Sub(lhs.rat, rhs.rat)
					negZero = res.Sign() == 0 && lhs.negZero && !rhs.negZero
				case "*":
					res = new(big.Rat).Mul(lhs.rat, rhs.rat)
					negZero = res.Sign() == 0 && (lhsNeg != rhsNeg)
				case "/":
					if rhs.rat.Sign() == 0 {
						return tfTargetedNumber{}, false
					}
					res = new(big.Rat).Quo(lhs.rat, rhs.rat)
					negZero = res.Sign() == 0 && (lhsNeg != rhsNeg)
				case "%":
					if rhs.rat.Sign() == 0 {
						return tfTargetedNumber{}, false
					}
					qRat := new(big.Rat).Quo(lhs.rat, rhs.rat)
					qInt := new(big.Int).Quo(qRat.Num(), qRat.Denom())
					prod := new(big.Rat).Mul(new(big.Rat).SetInt(qInt), rhs.rat)
					res = new(big.Rat).Sub(lhs.rat, prod)
					if res.Sign() == 0 && lhsNeg {
						// Signed-zero modulo depends on operand signs (`-0 % -1 == 0`, `-0 % 1 == -0`).
						return tfTargetedNumber{}, false
					}
					negZero = false
				default:
					continue
				}
				if !hclRatWithinBitLimit(res) {
					return tfTargetedNumber{}, false
				}
				return tfTargetedNumber{
					rat:           res,
					negZero:       negZero,
					fromArith:     true,
					inexactBinary: lhs.inexactBinary || rhs.inexactBinary || !hclRatExactInBigFloat512(res),
				}, true
			}
		}
	}
	return tfTargetedNumber{}, false
}

func tfTargetedNumberToExactInt(n tfTargetedNumber) (int, bool) {
	if n.rat == nil || !n.rat.IsInt() {
		return 0, false
	}
	num := n.rat.Num()
	if !num.IsInt64() {
		return 0, false
	}
	iv := num.Int64()
	if iv < int64(minIntVal) || iv > int64(maxIntVal) {
		return 0, false
	}
	return int(iv), true
}

const (
	minIntVal = -1 << (strconv.IntSize - 1)
	maxIntVal = 1<<(strconv.IntSize-1) - 1
)

func formatTFTargetedNumber(n tfTargetedNumber) (string, bool) {
	if n.rat == nil {
		return "", false
	}
	// OpenTofu evaluates binary arithmetic in 512-bit binary float (`cty`/big.Float),
	// so any arithmetic touching non-exact binary values (including exact rational
	// cancellations like `0.3 - 0.2 - 0.1`) may carry a nonzero residual; fail closed.
	if n.fromArith && n.inexactBinary {
		return "", false
	}
	if n.rat.Sign() == 0 {
		if n.negZero {
			return "-0", true
		}
		return "0", true
	}
	if n.rat.IsInt() {
		s := n.rat.Num().String()
		if len(s) > maxTargetedStrLen {
			return "", false
		}
		return s, true
	}
	neg := n.rat.Sign() < 0
	num := new(big.Int).Abs(n.rat.Num())
	den := new(big.Int).Set(n.rat.Denom())
	if !hclRatWithinBitLimit(n.rat) {
		return "", false
	}
	// Factor powers of 2 and 5 from the reduced denominator to format exact terminating decimals
	// matching OpenTofu's arbitrary-precision decimal string conversion.
	two := big.NewInt(2)
	five := big.NewInt(5)
	rem := new(big.Int)
	twos, fives := 0, 0
	for {
		q, r := new(big.Int).QuoRem(den, two, rem)
		if r.Sign() != 0 {
			break
		}
		den = q
		twos++
		if twos > 350 {
			return "", false
		}
	}
	for {
		q, r := new(big.Int).QuoRem(den, five, rem)
		if r.Sign() != 0 {
			break
		}
		den = q
		fives++
		if fives > 350 {
			return "", false
		}
	}
	if den.Cmp(big.NewInt(1)) != 0 {
		return "", false
	}
	scale := twos
	if fives > scale {
		scale = fives
	}
	if scale > twos {
		pow := new(big.Int).Exp(two, big.NewInt(int64(scale-twos)), nil)
		num.Mul(num, pow)
	} else if scale > fives {
		pow := new(big.Int).Exp(five, big.NewInt(int64(scale-fives)), nil)
		num.Mul(num, pow)
	}
	digits := num.String()
	// OpenTofu/cty formats non-integer binary floats via 512-bit precision decimal conversion,
	// so very long expansions (e.g. 2^-224) can round differently than exact rational expansion.
	if scale > 64 || len(digits) > 64 {
		return "", false
	}
	var s string
	if len(digits) <= scale {
		s = "0." + strings.Repeat("0", scale-len(digits)) + digits
	} else {
		split := len(digits) - scale
		s = digits[:split] + "." + digits[split:]
	}
	s = strings.TrimRight(s, "0")
	s = strings.TrimSuffix(s, ".")
	if neg {
		s = "-" + s
	}
	if len(s) > maxTargetedStrLen {
		return "", false
	}
	return s, true
}

// parseTFStrictIndexInt parses OpenTofu's string-to-sequence-index coercion: exact decimal
// syntax with no surrounding whitespace, yielding a whole integer (e.g. "0.0", "+0", "-0", "0e0").
// It distinguishes invalid syntax (`tfTargetedNotFound`) from exceeded internal parser bounds
// (`tfTargetedUnresolved`) so `try(...)` never falls back on valid oversized literals like "0e321".
func parseTFStrictIndexInt(s string) (int, tfTargetedEvalStatus) {
	if s == "" || strings.TrimSpace(s) != s {
		return 0, tfTargetedNotFound
	}
	if len(s) > 100 {
		return 0, tfTargetedUnresolved
	}
	i := 0
	if s[i] == '+' || s[i] == '-' {
		i++
	}
	intDigits := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		intDigits++
		i++
	}
	fracDigits := 0
	if i < len(s) && s[i] == '.' {
		i++
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			fracDigits++
			i++
		}
	}
	expDigits := -1
	if intDigits+fracDigits > 0 && i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		expDigits = 0
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			expDigits++
			i++
		}
	}
	if intDigits+fracDigits == 0 || expDigits == 0 || i != len(s) {
		if _, _, err10 := big.ParseFloat(s, 10, 512, big.ToNearestEven); err10 == nil {
			return 0, tfTargetedUnresolved
		}
		if _, _, err0 := big.ParseFloat(s, 0, 512, big.ToNearestEven); err0 == nil {
			return 0, tfTargetedUnresolved
		}
		return 0, tfTargetedNotFound
	}
	r, ok := hclParseStaticRatLit(s)
	if !ok {
		return 0, tfTargetedUnresolved
	}
	iv, ok := tfTargetedNumberToExactInt(tfTargetedNumber{rat: r})
	if !ok {
		return 0, tfTargetedNotFound
	}
	return iv, tfTargetedResolved
}

func hclTargetedObjectLookup(objNode *gotreesitter.Node, field string, lang *gotreesitter.Language, src []byte, objElemBudget *int) (valExpr *gotreesitter.Node, status tfTargetedEvalStatus) {
	if objNode == nil || objNode.HasError() {
		return nil, tfTargetedAmbiguous
	}
	if objNode.NamedChildCount() > maxTargetedCollElemsPerNode {
		return nil, tfTargetedUnresolved
	}
	canonField := hclCanonicalObjectKey(field)
	seen := make(map[string]bool, objNode.NamedChildCount())
	var matched *gotreesitter.Node
	for i := 0; i < objNode.NamedChildCount(); i++ {
		*objElemBudget++
		if *objElemBudget > maxTargetedCollElemsTotal {
			return nil, tfTargetedUnresolved
		}
		elem := objNode.NamedChild(i)
		if elem.HasError() {
			return nil, tfTargetedAmbiguous
		}
		if elem.Type(lang) != "object_elem" {
			continue
		}
		elemKids := hclNonCommentNamedChildren(elem, lang)
		if len(elemKids) < 2 {
			continue
		}
		rawKey := elemKids[0]
		if rawKey == nil || rawKey.HasError() {
			return nil, tfTargetedAmbiguous
		}
		var key string
		keyStatic := false
		rawKeyKids := hclNonCommentNamedChildren(rawKey, lang)
		if rawKey.Type(lang) == "variable_expr" ||
			(rawKey.Type(lang) == "expression" && len(rawKeyKids) == 1 && rawKeyKids[0].Type(lang) == "variable_expr") {
			ve := rawKey
			if rawKey.Type(lang) == "expression" {
				ve = rawKeyKids[0]
			}
			if ident := hclNodeIdentifierText(ve, lang, src); ident != "" {
				key = ident
				keyStatic = true
			}
		} else if s, strSt, isStr := hclTargetedExactStaticString(rawKey, lang, src); isStr {
			if strSt != tfTargetedResolved {
				return nil, strSt
			}
			key = s
			keyStatic = true
		}
		if !keyStatic {
			return nil, tfTargetedAmbiguous
		}
		key = hclCanonicalObjectKey(key)
		if seen[key] {
			return nil, tfTargetedAmbiguous
		}
		seen[key] = true
		if key == canonField {
			matched = elemKids[1]
		}
	}
	if matched == nil {
		return nil, tfTargetedNotFound
	}
	return matched, tfTargetedResolved
}

func hclTargetedTupleElems(tupleNode *gotreesitter.Node, lang *gotreesitter.Language, objElemBudget *int) ([]*gotreesitter.Node, tfTargetedEvalStatus) {
	if tupleNode == nil || tupleNode.HasError() || tupleNode.Type(lang) != "tuple" {
		return nil, tfTargetedAmbiguous
	}
	if tupleNode.NamedChildCount() > maxTargetedCollElemsPerNode {
		return nil, tfTargetedUnresolved
	}
	elems := make([]*gotreesitter.Node, 0, tupleNode.NamedChildCount())
	for i := 0; i < tupleNode.NamedChildCount(); i++ {
		*objElemBudget++
		if *objElemBudget > maxTargetedCollElemsTotal {
			return nil, tfTargetedUnresolved
		}
		ch := tupleNode.NamedChild(i)
		if ch.HasError() {
			return nil, tfTargetedAmbiguous
		}
		t := ch.Type(lang)
		if t == "tuple_start" || t == "tuple_end" || t == "comment" || t != "expression" {
			continue
		}
		elems = append(elems, ch)
	}
	return elems, tfTargetedResolved
}

// resolveTFTargetedLocalString performs a strictly bounded O(1)-budget resolution of a single
// HCL expression's `local.*` dependency chain, static numeric/string indexing, template strings,
// and deterministic constant string functions (ignoring unrelated locals that caused
// collectTFFileLocalsWithBudget to exceed its file-wide visit budget).
// Returns (val, resolved, ambiguous), where ambiguous=true signals a duplicate local key,
// duplicate/dynamic object key, syntax error, out-of-bounds/negative static index, or
// non-EGRESS ternary branch that must fail closed.
func resolveTFTargetedLocalString(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, lm *tfTargetedLocalMap) (string, bool, bool) {
	st := &tfTargetedEvalState{
		lang:     lang,
		src:      src,
		lm:       lm,
		visiting: make(map[string]bool, 8),
	}
	val, status := st.evalString(expr, nil, 0)
	switch status {
	case tfTargetedResolved:
		return val, true, false
	case tfTargetedAmbiguous, tfTargetedNotFound:
		return "", false, true
	default:
		return "", false, false
	}
}

func hclTargetedUnwrapParens(expr *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	n := expr
	for depth := 0; n != nil && depth < maxTargetedDepth*2; depth++ {
		t := n.Type(lang)
		if t != "expression" && t != "parenthesized_expression" {
			break
		}
		kids := hclNonCommentNamedChildren(n, lang)
		if len(kids) != 1 {
			break
		}
		n = kids[0]
	}
	return n
}

func (st *tfTargetedEvalState) evalPostfixSteps(children []*gotreesitter.Node, startIdx int, depth int) ([]tfTargetedStep, tfTargetedEvalStatus) {
	if depth > maxTargetedDepth {
		return nil, tfTargetedUnresolved
	}
	count := len(children) - startIdx
	if count <= 0 {
		return nil, tfTargetedResolved
	}
	if count > maxTargetedDepth {
		return nil, tfTargetedUnresolved
	}
	steps := make([]tfTargetedStep, 0, count)
	for i := startIdx; i < len(children); i++ {
		ch := children[i]
		if ch == nil || ch.HasError() {
			return nil, tfTargetedAmbiguous
		}
		switch ch.Type(st.lang) {
		case "get_attr":
			field := hclNodeIdentifierText(ch, st.lang, st.src)
			if field == "" {
				return nil, tfTargetedUnresolved
			}
			steps = append(steps, tfTargetedStep{kind: tfStepAttr, key: hclCanonicalObjectKey(field)})
		case "index":
			idxKids := hclNonCommentNamedChildren(ch, st.lang)
			if len(idxKids) != 1 {
				return nil, tfTargetedUnresolved
			}
			inner := idxKids[0]
			if inner == nil || inner.HasError() {
				return nil, tfTargetedAmbiguous
			}
			switch inner.Type(st.lang) {
			case "new_index":
				newIdxKids := hclNonCommentNamedChildren(inner, st.lang)
				if len(newIdxKids) != 1 {
					return nil, tfTargetedUnresolved
				}
				keyExpr := newIdxKids[0]
				if keyExpr == nil || keyExpr.HasError() {
					return nil, tfTargetedAmbiguous
				}
				if hclExprIsNull(hclTargetedUnwrapParens(keyExpr, st.lang), st.lang, st.src) {
					return nil, tfTargetedNotFound
				}
				if nv, numSt := st.evalNumber(keyExpr, depth+1); numSt == tfTargetedResolved {
					steps = append(steps, tfTargetedStep{kind: tfStepNumber, num: nv})
					continue
				} else if numSt == tfTargetedAmbiguous || numSt == tfTargetedNotFound {
					return nil, numSt
				}
				if bv, boolSt := st.evalBool(keyExpr, depth+1); boolSt == tfTargetedResolved {
					steps = append(steps, tfTargetedStep{kind: tfStepBool, boolVal: bv})
					continue
				} else if boolSt == tfTargetedAmbiguous || boolSt == tfTargetedNotFound {
					return nil, boolSt
				}
				if s, strSt := st.evalString(keyExpr, nil, depth+1); strSt == tfTargetedResolved {
					steps = append(steps, tfTargetedStep{kind: tfStepString, key: s})
					continue
				} else if strSt == tfTargetedAmbiguous || strSt == tfTargetedNotFound {
					return nil, strSt
				}
				return nil, tfTargetedUnresolved
			case "legacy_index":
				raw := strings.TrimPrefix(strings.TrimSpace(inner.Text(st.src)), ".")
				idx, err := strconv.Atoi(raw)
				if err != nil {
					return nil, tfTargetedNotFound
				}
				steps = append(steps, tfTargetedStep{kind: tfStepLegacyIndex, index: idx})
			default:
				return nil, tfTargetedUnresolved
			}
		default:
			return nil, tfTargetedUnresolved
		}
	}
	return steps, tfTargetedResolved
}

func hclTargetedUnwrapCollection(n *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	if n != nil && n.Type(lang) == "collection_value" {
		kids := hclNonCommentNamedChildren(n, lang)
		if len(kids) == 1 {
			return kids[0]
		}
	}
	return n
}

func hclTargetedIsCollectionNode(n *gotreesitter.Node, lang *gotreesitter.Language) bool {
	c := hclTargetedUnwrapCollection(n, lang)
	if c == nil {
		return false
	}
	t := c.Type(lang)
	return t == "tuple" || t == "object"
}

// resolveNode follows local references, postfix attribute/index chains, static conditionals,
// and transparent collection/lookup functions (`tolist`, `tomap`, `element`, `lookup`, `try`) under
// the shared depth and visit budget, returning either a resolved leaf node (with empty
// remaining steps) or a dynamic conditional/try/coalesce node alongside any remaining steps.
func (st *tfTargetedEvalState) resolveNode(expr *gotreesitter.Node, steps []tfTargetedStep, depth int) (*gotreesitter.Node, []tfTargetedStep, tfTargetedEvalStatus) {
	node, remSteps, _, status := st.resolveNodeTyped(expr, steps, depth)
	return node, remSteps, status
}

func (st *tfTargetedEvalState) resolveNodeTyped(expr *gotreesitter.Node, steps []tfTargetedStep, depth int) (*gotreesitter.Node, []tfTargetedStep, tfElemKind, tfTargetedEvalStatus) {
	if expr == nil || depth > maxTargetedDepth || st.visits >= maxTargetedVisits {
		return nil, nil, tfKindUnknown, tfTargetedUnresolved
	}
	if expr.HasError() {
		return nil, nil, tfKindUnknown, tfTargetedAmbiguous
	}
	st.visits++

	n := hclTargetedUnwrapParens(expr, st.lang)
	if n == nil {
		return nil, nil, tfKindUnknown, tfTargetedUnresolved
	}
	if n.HasError() {
		return nil, nil, tfKindUnknown, tfTargetedAmbiguous
	}

	if inner, ok := hclTargetedSingleInterpExpr(n, st.lang); ok {
		return st.resolveNodeTyped(inner, steps, depth+1)
	}

	if n.Type(st.lang) == "expression" {
		exprKids := hclNonCommentNamedChildren(n, st.lang)
		if len(exprKids) >= 2 {
			first := exprKids[0]
			second := exprKids[1]
			if first != nil && first.Type(st.lang) == "variable_expr" && hclNodeIdentifierText(first, st.lang, st.src) == "local" && second != nil && second.Type(st.lang) == "get_attr" {
				localName := hclCanonicalObjectKey(hclNodeIdentifierText(second, st.lang, st.src))
				if localName == "" {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				refSteps, stepSt := st.evalPostfixSteps(exprKids, 2, depth+1)
				if stepSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, stepSt
				}
				if st.lm == nil {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				if st.lm.dups[localName] {
					return nil, nil, tfKindUnknown, tfTargetedAmbiguous
				}
				if st.visiting[localName] {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				targetExpr, exists := st.lm.exprs[localName]
				if !exists || targetExpr == nil {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				combined := make([]tfTargetedStep, 0, len(refSteps)+len(steps))
				combined = append(combined, refSteps...)
				combined = append(combined, steps...)
				if len(combined) > maxTargetedDepth {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				st.visiting[localName] = true
				defer delete(st.visiting, localName)
				return st.resolveNodeTyped(targetExpr, combined, depth+1)
			}
			if first != nil && first.Type(st.lang) != "variable_expr" {
				refSteps, stepSt := st.evalPostfixSteps(exprKids, 1, depth+1)
				if stepSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, stepSt
				}
				combined := make([]tfTargetedStep, 0, len(refSteps)+len(steps))
				combined = append(combined, refSteps...)
				combined = append(combined, steps...)
				if len(combined) > maxTargetedDepth {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				return st.resolveNodeTyped(first, combined, depth+1)
			}
			return nil, nil, tfKindUnknown, tfTargetedUnresolved
		}
	}

	if n.Type(st.lang) == "conditional" {
		condKids := hclNonCommentNamedChildren(n, st.lang)
		if len(condKids) == 3 {
			b, condSt := st.evalBoolPredicate(condKids[0], depth+1)
			switch condSt {
			case tfTargetedResolved:
				branch := condKids[2]
				if b {
					branch = condKids[1]
				}
				unifiedKind := tfKindUnknown
				if st.inTry > 0 {
					tk, tSt := st.inferElemKind(condKids[1], depth+1)
					fk, fSt := st.inferElemKind(condKids[2], depth+1)
					if b && tSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, tSt
					}
					if !b && fSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, fSt
					}
					if tSt != tfTargetedResolved || fSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, tfTargetedUnresolved
					}
					uk, uSt := unifyTFCollectionElemKinds(tk, fk)
					if uSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, tfTargetedUnresolved
					}
					unifiedKind = uk
				}
				resNode, resRem, innerKind, resSt := st.resolveNodeTyped(branch, steps, depth+1)
				if resSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, resSt
				}
				if len(steps) == 0 && len(resRem) == 0 && unifiedKind != tfKindNull && unifiedKind != tfKindUnknown && !hclTargetedIsCollectionNode(resNode, st.lang) {
					return resNode, resRem, unifiedKind, tfTargetedResolved
				}
				return resNode, resRem, innerKind, resSt
			case tfTargetedAmbiguous:
				return nil, nil, tfKindUnknown, tfTargetedAmbiguous
			case tfTargetedNotFound:
				return nil, nil, tfKindUnknown, tfTargetedNotFound
			default:
				if st.inTry > 0 {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				// Dynamic condition: hand back to caller with remaining steps so both branches are checked.
				return n, steps, tfKindUnknown, tfTargetedResolved
			}
		}
	}

	if n.Type(st.lang) == "function_call" {
		fnName, args, ok := hclTargetedFunctionCallNameAndArgs(n, st.lang, st.src)
		if ok {
			switch fnName {
			case "tolist", "tomap":
				if len(args) != 1 {
					return nil, nil, tfKindUnknown, tfTargetedNotFound
				}
				innerUnwrapped := hclTargetedUnwrapParens(args[0], st.lang)
				if fnName == "tolist" && innerUnwrapped != nil && innerUnwrapped.Type(st.lang) == "function_call" {
					if innerFn, _, okInner := hclTargetedFunctionCallNameAndArgs(innerUnwrapped, st.lang, st.src); okInner && innerFn == "toset" {
						// tolist(toset(...)) reorders elements lexicographically; do not index blindly.
						return nil, nil, tfKindUnknown, tfTargetedUnresolved
					}
				}
				if st.inTry > 0 {
					collCand, collRem, _, collCandSt := st.resolveNodeTyped(args[0], nil, depth+1)
					if collCandSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, collCandSt
					}
					if len(collRem) > 0 || collCand == nil {
						return nil, nil, tfKindUnknown, tfTargetedUnresolved
					}
					collNode := hclTargetedUnwrapCollection(collCand, st.lang)
					if collNode == nil {
						return nil, nil, tfKindUnknown, tfTargetedUnresolved
					}
					wantType := "tuple"
					if fnName == "tomap" {
						wantType = "object"
					}
					if collNode.Type(st.lang) != wantType {
						if collNode.Type(st.lang) == "tuple" || collNode.Type(st.lang) == "object" {
							return nil, nil, tfKindUnknown, tfTargetedNotFound
						}
						if _, _, isStr := hclTargetedExactStaticString(collNode, st.lang, st.src); isStr {
							return nil, nil, tfKindUnknown, tfTargetedNotFound
						}
						if _, okNum := hclEvalTargetedRat(collNode, st.lang, st.src, 0); okNum {
							return nil, nil, tfKindUnknown, tfTargetedNotFound
						}
						if _, okBool := hclExprStaticBool(collNode, st.lang, st.src); okBool {
							return nil, nil, tfKindUnknown, tfTargetedNotFound
						}
						return nil, nil, tfKindUnknown, tfTargetedUnresolved
					}
					if valSt := st.validateCollection(collNode, depth+1); valSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, valSt
					}
					elemKind, unifSt := st.inferUnifiedCollectionElemKind(collNode, depth+1)
					if unifSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, unifSt
					}
					resNode, resRem, innerKind, resSt := st.resolveNodeTyped(collNode, steps, depth+1)
					if resSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, resSt
					}
					if len(steps) == 1 && len(resRem) == 0 && (elemKind == tfKindString || elemKind == tfKindNumber || elemKind == tfKindBool) {
						return resNode, resRem, elemKind, tfTargetedResolved
					}
					if len(steps) == 0 && len(resRem) == 0 {
						return resNode, resRem, elemKind, tfTargetedResolved
					}
					return resNode, resRem, innerKind, resSt
				}
				return st.resolveNodeTyped(args[0], steps, depth+1)
			case "element":
				if len(args) != 2 {
					return nil, nil, tfKindUnknown, tfTargetedNotFound
				}
				idx, idxSt := st.evalInt(args[1], depth+1)
				if idxSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, idxSt
				}
				listNode, remSteps, collElemKind, listSt := st.resolveNodeTyped(args[0], nil, depth+1)
				if listSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, listSt
				}
				if len(remSteps) > 0 || listNode == nil {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				listNode = hclTargetedUnwrapCollection(listNode, st.lang)
				if listNode == nil || listNode.Type(st.lang) != "tuple" {
					if listNode != nil && listNode.Type(st.lang) == "object" {
						return nil, nil, tfKindUnknown, tfTargetedNotFound
					}
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				if st.inTry > 0 {
					if collSt := st.validateCollection(listNode, depth+1); collSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, collSt
					}
				}
				elems, elemSt := hclTargetedTupleElems(listNode, st.lang, &st.objElemBudget)
				if elemSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, elemSt
				}
				if len(elems) == 0 {
					return nil, nil, tfKindUnknown, tfTargetedNotFound
				}
				// OpenTofu/Terraform `element` wraps modulo len(list) (including negative indices).
				wrapped := ((idx % len(elems)) + len(elems)) % len(elems)
				resNode, resRem, innerKind, resSt := st.resolveNodeTyped(elems[wrapped], steps, depth+1)
				if resSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, resSt
				}
				if len(steps) == 0 && len(resRem) == 0 && (collElemKind == tfKindString || collElemKind == tfKindNumber || collElemKind == tfKindBool) {
					return resNode, resRem, collElemKind, tfTargetedResolved
				}
				return resNode, resRem, innerKind, resSt
			case "lookup":
				if len(args) != 2 && len(args) != 3 {
					return nil, nil, tfKindUnknown, tfTargetedNotFound
				}
				key, keySt := st.evalScalarAsString(args[1], depth+1)
				if keySt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, keySt
				}
				mapNode, remSteps, collElemKind, mapSt := st.resolveNodeTyped(args[0], nil, depth+1)
				if mapSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, mapSt
				}
				if len(remSteps) > 0 || mapNode == nil {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				mapNode = hclTargetedUnwrapCollection(mapNode, st.lang)
				if mapNode == nil || mapNode.Type(st.lang) != "object" {
					if mapNode != nil && mapNode.Type(st.lang) == "tuple" {
						return nil, nil, tfKindUnknown, tfTargetedNotFound
					}
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				if st.inTry > 0 {
					if collSt := st.validateCollection(mapNode, depth+1); collSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, collSt
					}
					if len(args) == 3 {
						if defSt := st.validateValue(args[2], depth+1); defSt != tfTargetedResolved {
							return nil, nil, tfKindUnknown, defSt
						}
						defKind, defKSt := st.inferElemKind(args[2], depth+1)
						if defKSt != tfTargetedResolved {
							return nil, nil, tfKindUnknown, defKSt
						}
						if defKind == tfKindUnknown {
							return nil, nil, tfKindUnknown, tfTargetedUnresolved
						}
						if defKind != tfKindNull {
							if defKind == tfKindTuple || defKind == tfKindObject {
								return nil, nil, tfKindUnknown, tfTargetedUnresolved
							}
							for i := 0; i < mapNode.NamedChildCount(); i++ {
								elem := mapNode.NamedChild(i)
								if elem.Type(st.lang) != "object_elem" {
									continue
								}
								elemKids := hclNonCommentNamedChildren(elem, st.lang)
								if len(elemKids) < 2 {
									continue
								}
								vk, vkSt := st.inferElemKind(elemKids[1], depth+1)
								if vkSt != tfTargetedResolved {
									return nil, nil, tfKindUnknown, vkSt
								}
								if vk != tfKindNull && vk != defKind {
									return nil, nil, tfKindUnknown, tfTargetedUnresolved
								}
							}
						}
					}
				}
				valExpr, lookupSt := hclTargetedObjectLookup(mapNode, key, st.lang, st.src, &st.objElemBudget)
				switch lookupSt {
				case tfTargetedResolved:
					resNode, resRem, innerKind, resSt := st.resolveNodeTyped(valExpr, steps, depth+1)
					if resSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, resSt
					}
					if len(steps) == 0 && len(resRem) == 0 && (collElemKind == tfKindString || collElemKind == tfKindNumber || collElemKind == tfKindBool) {
						return resNode, resRem, collElemKind, tfTargetedResolved
					}
					return resNode, resRem, innerKind, resSt
				case tfTargetedNotFound:
					if len(args) == 3 {
						resNode, resRem, innerKind, resSt := st.resolveNodeTyped(args[2], steps, depth+1)
						if resSt != tfTargetedResolved {
							return nil, nil, tfKindUnknown, resSt
						}
						if len(steps) == 0 && len(resRem) == 0 && (collElemKind == tfKindString || collElemKind == tfKindNumber || collElemKind == tfKindBool) {
							return resNode, resRem, collElemKind, tfTargetedResolved
						}
						return resNode, resRem, innerKind, resSt
					}
					return nil, nil, tfKindUnknown, tfTargetedNotFound
				default:
					return nil, nil, tfKindUnknown, lookupSt
				}
			case "try":
				if len(args) == 0 {
					return nil, nil, tfKindUnknown, tfTargetedNotFound
				}
				// Resolve collection-returning `try(...)` expressions directly so pending
				// postfix steps (e.g. `element(try({dirs = ["EGRESS"]}).dirs, 0)`) are
				// applied outside `try(...)` after the winning argument is selected.
				// Validate collection elements completely before accepting a candidate branch.
				for _, arg := range args {
					if hclExprIsNull(hclTargetedUnwrapParens(arg, st.lang), st.lang, st.src) {
						if len(steps) > 0 {
							return nil, nil, tfKindUnknown, tfTargetedNotFound
						}
						return nil, nil, tfKindUnknown, tfTargetedAmbiguous
					}
					st.inTry++
					cand, candRem, candKind, candSt := st.resolveNodeTyped(arg, nil, depth+1)
					st.inTry--
					switch candSt {
					case tfTargetedNotFound:
						continue
					case tfTargetedAmbiguous:
						return nil, nil, tfKindUnknown, tfTargetedAmbiguous
					case tfTargetedResolved:
						if len(candRem) > 0 || cand == nil {
							return nil, nil, tfKindUnknown, tfTargetedUnresolved
						}
						if hclTargetedIsCollectionNode(cand, st.lang) {
							st.inTry++
							collSt := st.validateCollection(hclTargetedUnwrapCollection(cand, st.lang), depth+1)
							st.inTry--
							switch collSt {
							case tfTargetedResolved:
							case tfTargetedNotFound:
								continue
							case tfTargetedAmbiguous:
								return nil, nil, tfKindUnknown, tfTargetedAmbiguous
							case tfTargetedUnresolved:
								return nil, nil, tfKindUnknown, tfTargetedUnresolved
							}
							if len(steps) > 0 {
								resNode, resRem, innerKind, resSt := st.resolveNodeTyped(cand, steps, depth+1)
								if resSt != tfTargetedResolved {
									return nil, nil, tfKindUnknown, resSt
								}
								if len(steps) == 1 && len(resRem) == 0 && (candKind == tfKindString || candKind == tfKindNumber || candKind == tfKindBool) {
									return resNode, resRem, candKind, tfTargetedResolved
								}
								return resNode, resRem, innerKind, resSt
							}
							return cand, nil, candKind, tfTargetedResolved
						}
						if len(steps) == 0 {
							// Scalar/template/function-call leaf: hand back to evalString so
							// `try` catches scalar evaluation failures (e.g. format errors).
							return n, nil, candKind, tfTargetedResolved
						}
						// Indexing a non-collection leaf outside `try` cannot succeed.
						if _, strSt, isStr := hclTargetedExactStaticString(cand, st.lang, st.src); isStr && strSt == tfTargetedResolved {
							return nil, nil, tfKindUnknown, tfTargetedNotFound
						}
						if _, okNum := hclEvalStaticNumber(cand, st.lang, st.src); okNum {
							return nil, nil, tfKindUnknown, tfTargetedNotFound
						}
						if _, okBool := hclExprStaticBool(cand, st.lang, st.src); okBool {
							return nil, nil, tfKindUnknown, tfTargetedNotFound
						}
						return nil, nil, tfKindUnknown, tfTargetedUnresolved
					default:
						return nil, nil, tfKindUnknown, tfTargetedUnresolved
					}
				}
				return nil, nil, tfKindUnknown, tfTargetedNotFound
			case "coalesce":
				if len(steps) > 0 {
					return n, steps, tfKindUnknown, tfTargetedResolved
				}
			}
		}
	}

	if len(steps) > 0 {
		coll := hclTargetedUnwrapCollection(n, st.lang)
		if coll == nil || coll.HasError() {
			return nil, nil, tfKindUnknown, tfTargetedAmbiguous
		}
		if st.inTry > 0 && (coll.Type(st.lang) == "tuple" || coll.Type(st.lang) == "object") {
			if collSt := st.validateCollection(coll, depth+1); collSt != tfTargetedResolved {
				return nil, nil, tfKindUnknown, collSt
			}
		}
		step := steps[0]
		switch coll.Type(st.lang) {
		case "tuple":
			var idx int
			switch step.kind {
			case tfStepLegacyIndex:
				idx = step.index
			case tfStepNumber:
				if step.num.fromArith && step.num.inexactBinary {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				var ok bool
				idx, ok = tfTargetedNumberToExactInt(step.num)
				if !ok {
					return nil, nil, tfKindUnknown, tfTargetedNotFound
				}
			case tfStepString:
				var idxSt tfTargetedEvalStatus
				idx, idxSt = parseTFStrictIndexInt(step.key)
				if idxSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, idxSt
				}
			default:
				return nil, nil, tfKindUnknown, tfTargetedNotFound
			}
			elems, elemSt := hclTargetedTupleElems(coll, st.lang, &st.objElemBudget)
			if elemSt != tfTargetedResolved {
				return nil, nil, tfKindUnknown, elemSt
			}
			if idx < 0 || idx >= len(elems) {
				return nil, nil, tfKindUnknown, tfTargetedNotFound
			}
			return st.resolveNodeTyped(elems[idx], steps[1:], depth+1)
		case "object":
			var key string
			switch step.kind {
			case tfStepAttr, tfStepString:
				key = step.key
			case tfStepBool:
				key = strconv.FormatBool(step.boolVal)
			case tfStepNumber:
				var ok bool
				key, ok = formatTFTargetedNumber(step.num)
				if !ok {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
			default:
				return nil, nil, tfKindUnknown, tfTargetedNotFound
			}
			valExpr, lookupSt := hclTargetedObjectLookup(coll, key, st.lang, st.src, &st.objElemBudget)
			if lookupSt != tfTargetedResolved {
				return nil, nil, tfKindUnknown, lookupSt
			}
			return st.resolveNodeTyped(valExpr, steps[1:], depth+1)
		default:
			return nil, nil, tfKindUnknown, tfTargetedUnresolved
		}
	}

	return n, nil, tfKindUnknown, tfTargetedResolved
}

type tfElemKind uint8

const (
	tfKindUnknown tfElemKind = iota
	tfKindNull
	tfKindString
	tfKindNumber
	tfKindBool
	tfKindTuple
	tfKindObject
)

func (st *tfTargetedEvalState) inferElemKind(expr *gotreesitter.Node, depth int) (tfElemKind, tfTargetedEvalStatus) {
	if expr == nil || depth > maxTargetedDepth || st.visits >= maxTargetedVisits {
		return tfKindUnknown, tfTargetedUnresolved
	}
	unwrapped := hclTargetedUnwrapParens(expr, st.lang)
	if unwrapped == nil {
		return tfKindUnknown, tfTargetedUnresolved
	}
	if unwrapped.HasError() {
		return tfKindUnknown, tfTargetedAmbiguous
	}
	if hclExprIsNull(unwrapped, st.lang, st.src) {
		return tfKindNull, tfTargetedResolved
	}
	if _, strSt, isStr := hclTargetedExactStaticString(unwrapped, st.lang, st.src); isStr {
		if strSt != tfTargetedResolved {
			return tfKindUnknown, strSt
		}
		return tfKindString, tfTargetedResolved
	}
	if _, okNum := hclEvalTargetedRat(unwrapped, st.lang, st.src, 0); okNum {
		return tfKindNumber, tfTargetedResolved
	}
	if _, okBool := hclExprStaticBool(unwrapped, st.lang, st.src); okBool {
		return tfKindBool, tfTargetedResolved
	}
	node, remSteps, coercedKind, status := st.resolveNodeTyped(expr, nil, depth)
	if status != tfTargetedResolved {
		return tfKindUnknown, status
	}
	if len(remSteps) > 0 || node == nil {
		return tfKindUnknown, tfTargetedUnresolved
	}
	if coercedKind != tfKindUnknown && !hclTargetedIsCollectionNode(node, st.lang) {
		return coercedKind, tfTargetedResolved
	}
	if hclExprIsNull(node, st.lang, st.src) {
		return tfKindNull, tfTargetedResolved
	}
	if hclTargetedIsCollectionNode(node, st.lang) {
		coll := hclTargetedUnwrapCollection(node, st.lang)
		if coll.Type(st.lang) == "tuple" {
			return tfKindTuple, tfTargetedResolved
		}
		return tfKindObject, tfTargetedResolved
	}
	if _, strSt := st.evalString(node, nil, depth+1); strSt == tfTargetedResolved {
		return tfKindString, tfTargetedResolved
	} else if strSt == tfTargetedAmbiguous || strSt == tfTargetedNotFound {
		return tfKindUnknown, strSt
	}
	if _, numSt := st.evalNumber(node, depth+1); numSt == tfTargetedResolved {
		return tfKindNumber, tfTargetedResolved
	} else if numSt == tfTargetedAmbiguous || numSt == tfTargetedNotFound {
		return tfKindUnknown, numSt
	}
	if _, boolSt := st.evalBool(node, depth+1); boolSt == tfTargetedResolved {
		return tfKindBool, tfTargetedResolved
	} else if boolSt == tfTargetedAmbiguous || boolSt == tfTargetedNotFound {
		return tfKindUnknown, boolSt
	}
	return tfKindUnknown, tfTargetedUnresolved
}

func unifyTFCollectionElemKinds(acc, next tfElemKind) (tfElemKind, tfTargetedEvalStatus) {
	if next == tfKindUnknown {
		return tfKindUnknown, tfTargetedUnresolved
	}
	if acc == tfKindNull || acc == tfKindUnknown {
		return next, tfTargetedResolved
	}
	if next == tfKindNull {
		return acc, tfTargetedResolved
	}
	if acc == tfKindTuple || next == tfKindTuple || acc == tfKindObject || next == tfKindObject {
		// Distinct collection/primitive types cannot unify into a homogeneous list/map;
		// two collections require recursive structural unification beyond this static check.
		if acc == next {
			return tfKindUnknown, tfTargetedUnresolved
		}
		return tfKindUnknown, tfTargetedNotFound
	}
	if acc == next {
		return acc, tfTargetedResolved
	}
	if (acc == tfKindString && (next == tfKindNumber || next == tfKindBool)) ||
		(next == tfKindString && (acc == tfKindNumber || acc == tfKindBool)) {
		return tfKindString, tfTargetedResolved
	}
	// OpenTofu rejects unifying number with bool without an accompanying string element.
	return tfKindUnknown, tfTargetedNotFound
}

func (st *tfTargetedEvalState) inferUnifiedCollectionElemKind(coll *gotreesitter.Node, depth int) (tfElemKind, tfTargetedEvalStatus) {
	if coll == nil || depth > maxTargetedDepth {
		return tfKindUnknown, tfTargetedUnresolved
	}
	var exprs []*gotreesitter.Node
	switch coll.Type(st.lang) {
	case "tuple":
		var elemSt tfTargetedEvalStatus
		exprs, elemSt = hclTargetedTupleElems(coll, st.lang, &st.objElemBudget)
		if elemSt != tfTargetedResolved {
			return tfKindUnknown, elemSt
		}
	case "object":
		if coll.NamedChildCount() > maxTargetedCollElemsPerNode {
			return tfKindUnknown, tfTargetedUnresolved
		}
		for i := 0; i < coll.NamedChildCount(); i++ {
			elem := coll.NamedChild(i)
			if elem.Type(st.lang) != "object_elem" {
				continue
			}
			elemKids := hclNonCommentNamedChildren(elem, st.lang)
			if len(elemKids) >= 2 {
				exprs = append(exprs, elemKids[1])
			}
		}
	default:
		return tfKindUnknown, tfTargetedUnresolved
	}
	acc := tfKindNull
	sawNull := false
	sawString := false
	sawNumber := false
	sawBool := false
	sawTuple := false
	sawObject := false
	sawUnknown := false
	for _, e := range exprs {
		k, stK := st.inferElemKind(e, depth+1)
		switch stK {
		case tfTargetedNotFound:
			return tfKindUnknown, tfTargetedNotFound
		case tfTargetedAmbiguous:
			return tfKindUnknown, tfTargetedAmbiguous
		case tfTargetedUnresolved:
			sawUnknown = true
			continue
		case tfTargetedResolved:
		}
		switch k {
		case tfKindString:
			sawString = true
		case tfKindNumber:
			sawNumber = true
		case tfKindBool:
			sawBool = true
		case tfKindTuple:
			sawTuple = true
		case tfKindObject:
			sawObject = true
		case tfKindNull:
			sawNull = true
		case tfKindUnknown:
			sawUnknown = true
			continue
		}
		var unifySt tfTargetedEvalStatus
		acc, unifySt = unifyTFCollectionElemKinds(acc, k)
		if unifySt == tfTargetedNotFound {
			// In OpenTofu, `[1, true, "x"]` unifies via string, so defer number+bool
			// failure until confirming no string element is present in the collection.
			if (sawNumber && sawBool) && !sawTuple && !sawObject {
				continue
			}
			return tfKindUnknown, tfTargetedNotFound
		}
		if unifySt != tfTargetedResolved {
			return tfKindUnknown, unifySt
		}
	}
	if sawUnknown {
		return tfKindUnknown, tfTargetedUnresolved
	}
	if sawNull && (sawTuple || sawObject) {
		return tfKindUnknown, tfTargetedUnresolved
	}
	if (sawTuple && sawObject) || ((sawTuple || sawObject) && (sawString || sawNumber || sawBool)) {
		return tfKindUnknown, tfTargetedNotFound
	}
	if sawNumber && sawBool && !sawString {
		return tfKindUnknown, tfTargetedNotFound
	}
	switch {
	case sawString:
		return tfKindString, tfTargetedResolved
	case sawNumber:
		return tfKindNumber, tfTargetedResolved
	case sawBool:
		return tfKindBool, tfTargetedResolved
	case sawTuple:
		return tfKindTuple, tfTargetedResolved
	case sawObject:
		return tfKindObject, tfTargetedResolved
	default:
		return tfKindNull, tfTargetedResolved
	}
}

func (st *tfTargetedEvalState) validateValue(expr *gotreesitter.Node, depth int) tfTargetedEvalStatus {
	if expr == nil || depth > maxTargetedDepth || st.visits >= maxTargetedVisits {
		return tfTargetedUnresolved
	}
	unwrapped := hclTargetedUnwrapParens(expr, st.lang)
	if unwrapped == nil {
		return tfTargetedUnresolved
	}
	if unwrapped.HasError() {
		return tfTargetedAmbiguous
	}
	if hclExprIsNull(unwrapped, st.lang, st.src) {
		return tfTargetedResolved
	}
	if _, strSt, isStr := hclTargetedExactStaticString(unwrapped, st.lang, st.src); isStr {
		return strSt
	}
	if _, okNum := hclEvalTargetedRat(unwrapped, st.lang, st.src, 0); okNum {
		return tfTargetedResolved
	}
	if _, okBool := hclExprStaticBool(unwrapped, st.lang, st.src); okBool {
		return tfTargetedResolved
	}
	node, remSteps, status := st.resolveNode(expr, nil, depth)
	if status != tfTargetedResolved {
		return status
	}
	if len(remSteps) > 0 || node == nil {
		return tfTargetedUnresolved
	}
	if hclExprIsNull(node, st.lang, st.src) {
		return tfTargetedResolved
	}
	if hclTargetedIsCollectionNode(node, st.lang) {
		return st.validateCollection(hclTargetedUnwrapCollection(node, st.lang), depth+1)
	}
	if node.Type(st.lang) == "conditional" {
		condKids := hclNonCommentNamedChildren(node, st.lang)
		if len(condKids) == 3 {
			predSt := st.validateValue(condKids[0], depth+1)
			if predSt != tfTargetedResolved {
				return predSt
			}
			_, predBoolSt := st.evalBoolPredicate(condKids[0], depth+1)
			if predBoolSt == tfTargetedNotFound {
				return tfTargetedNotFound
			}
			if predBoolSt != tfTargetedResolved && st.inTry > 0 {
				return tfTargetedUnresolved
			}
			ts := st.validateValue(condKids[1], depth+1)
			fs := st.validateValue(condKids[2], depth+1)
			if ts == tfTargetedAmbiguous || fs == tfTargetedAmbiguous {
				return tfTargetedAmbiguous
			}
			if ts == tfTargetedResolved && fs == tfTargetedResolved {
				return tfTargetedResolved
			}
			return tfTargetedUnresolved
		}
		return tfTargetedUnresolved
	}
	if _, strSt := st.evalString(node, nil, depth+1); strSt != tfTargetedUnresolved {
		return strSt
	}
	if _, numSt := st.evalNumber(node, depth+1); numSt != tfTargetedUnresolved {
		return numSt
	}
	if _, boolSt := st.evalBool(node, depth+1); boolSt != tfTargetedUnresolved {
		return boolSt
	}
	return tfTargetedUnresolved
}

func (st *tfTargetedEvalState) validateCollection(coll *gotreesitter.Node, depth int) tfTargetedEvalStatus {
	if coll == nil || coll.HasError() {
		return tfTargetedAmbiguous
	}
	if depth > maxTargetedDepth {
		return tfTargetedUnresolved
	}
	sawUnresolved := false
	switch coll.Type(st.lang) {
	case "object":
		if coll.NamedChildCount() > maxTargetedCollElemsPerNode {
			return tfTargetedUnresolved
		}
		seen := make(map[string]bool, coll.NamedChildCount())
		for i := 0; i < coll.NamedChildCount(); i++ {
			st.objElemBudget++
			if st.objElemBudget > maxTargetedCollElemsTotal {
				return tfTargetedUnresolved
			}
			elem := coll.NamedChild(i)
			if elem.HasError() {
				return tfTargetedAmbiguous
			}
			if elem.Type(st.lang) != "object_elem" {
				continue
			}
			elemKids := hclNonCommentNamedChildren(elem, st.lang)
			if len(elemKids) < 2 {
				continue
			}
			rawKey := elemKids[0]
			if rawKey == nil || rawKey.HasError() {
				return tfTargetedAmbiguous
			}
			var key string
			keyStatic := false
			rawKeyKids := hclNonCommentNamedChildren(rawKey, st.lang)
			if rawKey.Type(st.lang) == "variable_expr" ||
				(rawKey.Type(st.lang) == "expression" && len(rawKeyKids) == 1 && rawKeyKids[0].Type(st.lang) == "variable_expr") {
				ve := rawKey
				if rawKey.Type(st.lang) == "expression" {
					ve = rawKeyKids[0]
				}
				if ident := hclNodeIdentifierText(ve, st.lang, st.src); ident != "" {
					key = ident
					keyStatic = true
				}
			} else if s, strSt, isStr := hclTargetedExactStaticString(rawKey, st.lang, st.src); isStr {
				if strSt != tfTargetedResolved {
					return strSt
				}
				key = s
				keyStatic = true
			}
			if !keyStatic {
				return tfTargetedAmbiguous
			}
			key = hclCanonicalObjectKey(key)
			if seen[key] {
				return tfTargetedAmbiguous
			}
			seen[key] = true
			switch st.validateValue(elemKids[1], depth+1) {
			case tfTargetedResolved:
			case tfTargetedNotFound:
				return tfTargetedNotFound
			case tfTargetedAmbiguous:
				return tfTargetedAmbiguous
			case tfTargetedUnresolved:
				sawUnresolved = true
			}
		}
	case "tuple":
		elems, elemSt := hclTargetedTupleElems(coll, st.lang, &st.objElemBudget)
		if elemSt != tfTargetedResolved {
			return elemSt
		}
		for _, elem := range elems {
			switch st.validateValue(elem, depth+1) {
			case tfTargetedResolved:
			case tfTargetedNotFound:
				return tfTargetedNotFound
			case tfTargetedAmbiguous:
				return tfTargetedAmbiguous
			case tfTargetedUnresolved:
				sawUnresolved = true
			}
		}
	default:
		return tfTargetedUnresolved
	}
	if sawUnresolved {
		return tfTargetedUnresolved
	}
	return tfTargetedResolved
}

func (st *tfTargetedEvalState) evalNumber(expr *gotreesitter.Node, depth int) (tfTargetedNumber, tfTargetedEvalStatus) {
	if expr == nil || depth > maxTargetedDepth {
		return tfTargetedNumber{}, tfTargetedUnresolved
	}
	unwrapped := hclTargetedUnwrapParens(expr, st.lang)
	if unwrapped == nil {
		return tfTargetedNumber{}, tfTargetedUnresolved
	}
	if unwrapped.HasError() {
		return tfTargetedNumber{}, tfTargetedAmbiguous
	}
	if nv, ok := hclEvalTargetedRat(unwrapped, st.lang, st.src, 0); ok {
		return nv, tfTargetedResolved
	}
	node, remSteps, status := st.resolveNode(expr, nil, depth)
	if status != tfTargetedResolved {
		return tfTargetedNumber{}, status
	}
	if len(remSteps) > 0 || node == nil {
		return tfTargetedNumber{}, tfTargetedUnresolved
	}
	if nv, ok := hclEvalTargetedRat(node, st.lang, st.src, 0); ok {
		return nv, tfTargetedResolved
	}
	return tfTargetedNumber{}, tfTargetedUnresolved
}

func (st *tfTargetedEvalState) evalInt(expr *gotreesitter.Node, depth int) (int, tfTargetedEvalStatus) {
	nv, status := st.evalNumber(expr, depth)
	if status != tfTargetedResolved {
		return 0, status
	}
	if nv.fromArith && nv.inexactBinary {
		return 0, tfTargetedUnresolved
	}
	iv, ok := tfTargetedNumberToExactInt(nv)
	if !ok {
		return 0, tfTargetedNotFound
	}
	return iv, tfTargetedResolved
}

func (st *tfTargetedEvalState) evalStaticBoolTarget(target *gotreesitter.Node) (bool, tfTargetedEvalStatus) {
	if bv, ok := hclExprStaticBool(target, st.lang, st.src); ok {
		return bv, tfTargetedResolved
	}
	if hclExprIsNull(target, st.lang, st.src) || hclTargetedIsCollectionNode(target, st.lang) {
		return false, tfTargetedNotFound
	}
	if _, okNum := hclEvalTargetedRat(target, st.lang, st.src, 0); okNum {
		return false, tfTargetedNotFound
	}
	if s, strSt, isStr := hclTargetedExactStaticString(target, st.lang, st.src); isStr {
		if strSt != tfTargetedResolved {
			return false, strSt
		}
		switch s {
		case "true", "1":
			return true, tfTargetedResolved
		case "false", "0":
			return false, tfTargetedResolved
		default:
			return false, tfTargetedUnresolved
		}
	}
	return false, tfTargetedUnresolved
}

func (st *tfTargetedEvalState) evalBool(expr *gotreesitter.Node, depth int) (bool, tfTargetedEvalStatus) {
	if expr == nil || depth > maxTargetedDepth {
		return false, tfTargetedUnresolved
	}
	unwrapped := hclTargetedUnwrapParens(expr, st.lang)
	if unwrapped == nil {
		return false, tfTargetedUnresolved
	}
	if unwrapped.HasError() {
		return false, tfTargetedAmbiguous
	}
	if bv, ok := hclExprStaticBool(unwrapped, st.lang, st.src); ok {
		return bv, tfTargetedResolved
	}
	node, remSteps, status := st.resolveNode(expr, nil, depth)
	if status != tfTargetedResolved {
		return false, status
	}
	if len(remSteps) > 0 || node == nil {
		return false, tfTargetedUnresolved
	}
	if bv, ok := hclExprStaticBool(node, st.lang, st.src); ok {
		return bv, tfTargetedResolved
	}
	return false, tfTargetedUnresolved
}

func (st *tfTargetedEvalState) evalBoolPredicate(expr *gotreesitter.Node, depth int) (bool, tfTargetedEvalStatus) {
	if expr == nil || depth > maxTargetedDepth {
		return false, tfTargetedUnresolved
	}
	unwrapped := hclTargetedUnwrapParens(expr, st.lang)
	if unwrapped == nil {
		return false, tfTargetedUnresolved
	}
	if unwrapped.HasError() {
		return false, tfTargetedAmbiguous
	}
	if bv, stB := st.evalStaticBoolTarget(unwrapped); stB != tfTargetedUnresolved {
		return bv, stB
	}
	node, remSteps, status := st.resolveNode(expr, nil, depth)
	if status != tfTargetedResolved {
		return false, status
	}
	if len(remSteps) > 0 || node == nil {
		return false, tfTargetedUnresolved
	}
	return st.evalStaticBoolTarget(node)
}

func (st *tfTargetedEvalState) evalScalarAsString(expr *gotreesitter.Node, depth int) (string, tfTargetedEvalStatus) {
	if expr != nil && hclExprIsNull(hclTargetedUnwrapParens(expr, st.lang), st.lang, st.src) {
		return "", tfTargetedNotFound
	}
	if s, stS := st.evalString(expr, nil, depth); stS != tfTargetedUnresolved {
		return s, stS
	}
	if nv, stN := st.evalNumber(expr, depth); stN == tfTargetedResolved {
		if formatted, ok := formatTFTargetedNumber(nv); ok {
			return formatted, tfTargetedResolved
		}
		return "", tfTargetedUnresolved
	} else if stN == tfTargetedAmbiguous || stN == tfTargetedNotFound {
		return "", stN
	}
	if bv, stB := st.evalBool(expr, depth); stB == tfTargetedResolved {
		return strconv.FormatBool(bv), tfTargetedResolved
	} else if stB == tfTargetedAmbiguous || stB == tfTargetedNotFound {
		return "", stB
	}
	return "", tfTargetedUnresolved
}

func (st *tfTargetedEvalState) evalTemplateString(n *gotreesitter.Node, depth int) (string, tfTargetedEvalStatus, bool) {
	var tmpl *gotreesitter.Node
	isHeredoc := false
	switch n.Type(st.lang) {
	case "literal_value":
		if n.NamedChildCount() == 1 && n.NamedChild(0).Type(st.lang) == "string_lit" {
			tmpl = n.NamedChild(0)
		}
	case "string_lit", "quoted_template":
		tmpl = n
	case "heredoc_template":
		tmpl = n
		isHeredoc = true
	case "template_expr":
		if n.NamedChildCount() == 1 {
			ch := n.NamedChild(0)
			switch ch.Type(st.lang) {
			case "quoted_template", "string_lit":
				tmpl = ch
			case "heredoc_template":
				tmpl = ch
				isHeredoc = true
			}
		}
	}
	if tmpl == nil {
		return "", tfTargetedUnresolved, false
	}
	if tmpl.HasError() {
		return "", tfTargetedAmbiguous, true
	}
	var out strings.Builder
	if !isHeredoc {
		parts, ok := hclQuotedTemplateParts(tmpl, st.lang, st.src)
		if !ok {
			return "", tfTargetedAmbiguous, true
		}
		for idx, part := range parts {
			if part.node == nil {
				if len(part.rawLit) > maxTargetedStrLen*10+16 {
					return "", tfTargetedUnresolved, true
				}
				chunk, unescOK := hclUnescapeQuoted(part.rawLit)
				if !unescOK {
					return "", tfTargetedAmbiguous, true
				}
				chunk = hclApplyQuotedPartStripMarkers(chunk, parts, idx, st.lang, st.src)
				if out.Len()+len(chunk) > maxTargetedStrLen {
					return "", tfTargetedUnresolved, true
				}
				out.WriteString(chunk)
				continue
			}
			switch part.node.Type(st.lang) {
			case "template_interpolation":
				innerExpr := hclTemplateInterpExpr(part.node, st.lang)
				if innerExpr == nil {
					return "", tfTargetedAmbiguous, true
				}
				partVal, partSt := st.evalScalarAsString(innerExpr, depth+1)
				if partSt != tfTargetedResolved {
					return "", partSt, true
				}
				if out.Len()+len(partVal) > maxTargetedStrLen {
					return "", tfTargetedUnresolved, true
				}
				out.WriteString(partVal)
			case "template_directive":
				return "", tfTargetedUnresolved, true
			default:
				if part.node.IsError() || part.node.HasError() {
					return "", tfTargetedAmbiguous, true
				}
			}
		}
		return out.String(), tfTargetedResolved, true
	}

	bodyStart, bodyEnd, inner, indented, spanOK := hclHeredocBodySpan(tmpl, st.lang, st.src)
	if !spanOK {
		return "", tfTargetedAmbiguous, true
	}
	if int(bodyEnd-bodyStart) > maxTargetedStrLen*2+16 {
		return "", tfTargetedUnresolved, true
	}
	parts, partsOK := hclQuotedSpanParts(bodyStart, bodyEnd, inner, st.lang, st.src)
	if !partsOK {
		return "", tfTargetedAmbiguous, true
	}
	minIndent := 0
	if indented {
		budget := newHCLTemplateRenderBudget()
		var minOK bool
		minIndent, minOK = hclHeredocMinIndent(bodyStart, bodyEnd, inner, st.lang, st.src, budget)
		if !minOK || budget.exhausted {
			return "", tfTargetedUnresolved, true
		}
	}
	atLineStart := true
	for idx, part := range parts {
		if part.node == nil {
			chunk := hclPrepareHeredocPartChunk(parts, idx, false, false, st.lang, st.src)
			if minIndent > 0 {
				followedByNonLit := idx+1 < len(parts) && parts[idx+1].node != nil
				chunk, atLineStart = hclStripHeredocChunkIndent(chunk, minIndent, atLineStart, followedByNonLit)
			}
			if out.Len()+len(chunk) > maxTargetedStrLen {
				return "", tfTargetedUnresolved, true
			}
			out.WriteString(chunk)
			continue
		}
		atLineStart = false
		switch part.node.Type(st.lang) {
		case "template_interpolation":
			innerExpr := hclTemplateInterpExpr(part.node, st.lang)
			if innerExpr == nil {
				return "", tfTargetedAmbiguous, true
			}
			partVal, partSt := st.evalScalarAsString(innerExpr, depth+1)
			if partSt != tfTargetedResolved {
				return "", partSt, true
			}
			if out.Len()+len(partVal) > maxTargetedStrLen {
				return "", tfTargetedUnresolved, true
			}
			out.WriteString(partVal)
		case "template_directive":
			return "", tfTargetedUnresolved, true
		default:
			if part.node.IsError() || part.node.HasError() {
				return "", tfTargetedAmbiguous, true
			}
		}
	}
	return out.String(), tfTargetedResolved, true
}

func (st *tfTargetedEvalState) evalFormatCall(args []*gotreesitter.Node, depth int) (string, tfTargetedEvalStatus) {
	if len(args) == 0 {
		return "", tfTargetedNotFound
	}
	spec, specSt := st.evalString(args[0], nil, depth+1)
	if specSt != tfTargetedResolved {
		return "", specSt
	}
	if len(spec) > maxTargetedStrLen {
		return "", tfTargetedUnresolved
	}
	valArgs := args[1:]
	argIdx := 0
	maxArgUsed := 0
	var out strings.Builder
	for i := 0; i < len(spec); {
		if spec[i] != '%' {
			if out.Len() >= maxTargetedStrLen {
				return "", tfTargetedUnresolved
			}
			out.WriteByte(spec[i])
			i++
			continue
		}
		if i+1 >= len(spec) {
			return "", tfTargetedNotFound
		}
		if spec[i+1] == '%' {
			if out.Len() >= maxTargetedStrLen {
				return "", tfTargetedUnresolved
			}
			out.WriteByte('%')
			i += 2
			continue
		}
		j := i + 1
		// Parse optional flags: '-', '+', ' ', '#', '0'
		for j < len(spec) && strings.IndexByte("-+ #0", spec[j]) >= 0 {
			j++
		}
		// Reject dynamic `*` width cleanly.
		if j < len(spec) && spec[j] == '*' {
			return "", tfTargetedUnresolved
		}
		// Parse optional numeric width (capped to prevent OOM DoS).
		width := 0
		for j < len(spec) && spec[j] >= '0' && spec[j] <= '9' {
			width = width*10 + int(spec[j]-'0')
			if width > maxTargetedFormatWidth {
				return "", tfTargetedUnresolved
			}
			j++
		}
		// Parse optional precision `.N`.
		if j < len(spec) && spec[j] == '.' {
			j++
			if j < len(spec) && (spec[j] == '[' || spec[j] == '*') {
				return "", tfTargetedUnresolved
			}
			prec := 0
			for j < len(spec) && spec[j] >= '0' && spec[j] <= '9' {
				prec = prec*10 + int(spec[j]-'0')
				if prec > maxTargetedFormatWidth {
					return "", tfTargetedUnresolved
				}
				j++
			}
		}
		// Parse optional OpenTofu/Terraform 1-based explicit argument index `[N]` immediately before verb.
		idxStart := j
		idxEnd := j
		hasExplicitIdx := false
		explicitIdx := 0
		if j < len(spec) && spec[j] == '[' {
			j++
			// OpenTofu requires first digit of `[N]` to be 1..9 (rejects `[0]` and `[01]`).
			if j >= len(spec) || spec[j] < '1' || spec[j] > '9' {
				return "", tfTargetedNotFound
			}
			n := 0
			for j < len(spec) && spec[j] >= '0' && spec[j] <= '9' {
				if n <= len(valArgs) {
					n = n*10 + int(spec[j]-'0')
				}
				j++
			}
			if j >= len(spec) || spec[j] != ']' {
				return "", tfTargetedNotFound
			}
			j++
			idxEnd = j
			hasExplicitIdx = true
			explicitIdx = n
		}
		if j >= len(spec) {
			return "", tfTargetedNotFound
		}
		var usedIdx int
		if hasExplicitIdx {
			if explicitIdx < 1 || explicitIdx > len(valArgs) {
				return "", tfTargetedNotFound
			}
			usedIdx = explicitIdx - 1
			argIdx = explicitIdx
		} else {
			if argIdx >= len(valArgs) {
				return "", tfTargetedNotFound
			}
			usedIdx = argIdx
			argIdx++
		}
		if usedIdx+1 > maxArgUsed {
			maxArgUsed = usedIdx + 1
		}
		arg := valArgs[usedIdx]
		verb := spec[j]
		verbSpec := spec[i:idxStart] + spec[idxEnd:j+1]
		i = j + 1

		var formatted string
		switch verb {
		case 's':
			sv, svSt := st.evalScalarAsString(arg, depth+1)
			if svSt != tfTargetedResolved {
				return "", svSt
			}
			if len(sv) > maxTargetedStrLen {
				return "", tfTargetedUnresolved
			}
			formatted = fmt.Sprintf(verbSpec, sv)
		case 'q':
			sv, svSt := st.evalString(arg, nil, depth+1)
			if svSt != tfTargetedResolved {
				return "", svSt
			}
			if len(sv) > maxTargetedStrLen {
				return "", tfTargetedUnresolved
			}
			formatted = fmt.Sprintf(verbSpec, sv)
		case 'd':
			iv, ivSt := st.evalInt(arg, depth+1)
			if ivSt != tfTargetedResolved {
				return "", ivSt
			}
			formatted = fmt.Sprintf(verbSpec, iv)
		case 't':
			bv, bvSt := st.evalBool(arg, depth+1)
			if bvSt != tfTargetedResolved {
				return "", bvSt
			}
			formatted = fmt.Sprintf(verbSpec, bv)
		case 'v':
			if sv, svSt := st.evalString(arg, nil, depth+1); svSt == tfTargetedResolved {
				if len(sv) > maxTargetedStrLen {
					return "", tfTargetedUnresolved
				}
				formatted = fmt.Sprintf(verbSpec, sv)
			} else if svSt == tfTargetedAmbiguous || svSt == tfTargetedNotFound {
				return "", svSt
			} else if iv, ivSt := st.evalInt(arg, depth+1); ivSt == tfTargetedResolved {
				formatted = fmt.Sprintf(verbSpec, iv)
			} else if ivSt == tfTargetedAmbiguous || ivSt == tfTargetedNotFound {
				return "", ivSt
			} else if bv, bvSt := st.evalBool(arg, depth+1); bvSt == tfTargetedResolved {
				formatted = fmt.Sprintf(verbSpec, bv)
			} else if bvSt == tfTargetedAmbiguous || bvSt == tfTargetedNotFound {
				return "", bvSt
			} else {
				return "", tfTargetedUnresolved
			}
		default:
			return "", tfTargetedUnresolved
		}
		if out.Len()+len(formatted) > maxTargetedStrLen {
			return "", tfTargetedUnresolved
		}
		out.WriteString(formatted)
	}
	if maxArgUsed != len(valArgs) {
		return "", tfTargetedNotFound
	}
	return out.String(), tfTargetedResolved
}

func hclTargetedTitle(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	prevSep := true
	for _, r := range s {
		if prevSep && unicode.IsLetter(r) {
			out.WriteRune(unicode.ToTitle(r))
			prevSep = false
			continue
		}
		out.WriteRune(r)
		prevSep = unicode.IsSpace(r) || unicode.IsPunct(r) || unicode.IsSymbol(r)
	}
	return out.String()
}

type graphemeBreakProp uint8

const (
	gbOther graphemeBreakProp = iota
	gbCR
	gbLF
	gbControl
	gbExtend
	gbZWJ
	gbRegionalIndicator
	gbPrepend
	gbSpacingMark
	gbL
	gbV
	gbT
	gbLV
	gbLVT
	gbExtendedPictographic
)

func isIndicConjunctLinker(r rune) bool {
	switch r {
	case 0x094D, 0x09CD, 0x0ACD, 0x0B4D, 0x0C4D, 0x0D4D:
		return true
	default:
		return false
	}
}

func isIndicConjunctConsonant(r rune) bool {
	return (r >= 0x0915 && r <= 0x0939) || (r >= 0x0958 && r <= 0x095F) ||
		(r >= 0x0995 && r <= 0x09B9) || r == 0x09DC || r == 0x09DD || r == 0x09DF ||
		(r >= 0x0A95 && r <= 0x0AB9) ||
		(r >= 0x0B15 && r <= 0x0B39) || r == 0x0B5C || r == 0x0B5D ||
		(r >= 0x0C15 && r <= 0x0C39) ||
		(r >= 0x0D15 && r <= 0x0D3A)
}

func isExactBMPExtendedPictographic(r rune) bool {
	switch r {
	case 0x00A9, 0x00AE, 0x203C, 0x2049, 0x2122, 0x2139, 0x21A9, 0x21AA,
		0x2328, 0x23CF, 0x24C2, 0x25B6, 0x25C0, 0x260E, 0x2611, 0x2618, 0x261D,
		0x2620, 0x2626, 0x262A, 0x2640, 0x2642, 0x2663, 0x2668, 0x267B, 0x2699,
		0x26A7, 0x26C8, 0x26D1, 0x26FD, 0x2702, 0x2705, 0x270F, 0x2712, 0x2714,
		0x2716, 0x271D, 0x2721, 0x2728, 0x2744, 0x2747, 0x274C, 0x274E, 0x2757,
		0x27A1, 0x27B0, 0x27BF, 0x3030, 0x303D, 0x3297, 0x3299:
		return true
	}
	return (r >= 0x2194 && r <= 0x2199) ||
		(r >= 0x231A && r <= 0x231B) ||
		(r >= 0x23E9 && r <= 0x23F3) ||
		(r >= 0x23F8 && r <= 0x23FA) ||
		(r >= 0x25AA && r <= 0x25AB) ||
		(r >= 0x25FB && r <= 0x25FE) ||
		(r >= 0x2600 && r <= 0x2604) ||
		(r >= 0x2614 && r <= 0x2615) ||
		(r >= 0x2622 && r <= 0x2623) ||
		(r >= 0x262E && r <= 0x262F) ||
		(r >= 0x2638 && r <= 0x263A) ||
		(r >= 0x2648 && r <= 0x2653) ||
		(r >= 0x265F && r <= 0x2660) ||
		(r >= 0x2665 && r <= 0x2666) ||
		(r >= 0x267E && r <= 0x267F) ||
		(r >= 0x2692 && r <= 0x2697) ||
		(r >= 0x269B && r <= 0x269C) ||
		(r >= 0x26A0 && r <= 0x26A1) ||
		(r >= 0x26AA && r <= 0x26AB) ||
		(r >= 0x26B0 && r <= 0x26B1) ||
		(r >= 0x26BD && r <= 0x26BE) ||
		(r >= 0x26C4 && r <= 0x26C5) ||
		(r >= 0x26CE && r <= 0x26CF) ||
		(r >= 0x26D3 && r <= 0x26D4) ||
		(r >= 0x26E9 && r <= 0x26EA) ||
		(r >= 0x26F0 && r <= 0x26F5) ||
		(r >= 0x26F7 && r <= 0x26FA) ||
		(r >= 0x2708 && r <= 0x270D) ||
		(r >= 0x2733 && r <= 0x2734) ||
		(r >= 0x2753 && r <= 0x2755) ||
		(r >= 0x2763 && r <= 0x2764) ||
		(r >= 0x2795 && r <= 0x2797) ||
		(r >= 0x2934 && r <= 0x2935) ||
		(r >= 0x2B05 && r <= 0x2B07) ||
		(r >= 0x2B1B && r <= 0x2B1C) ||
		r == 0x2B50 || r == 0x2B55
}

func isExactSMPExtendedPictographic(r rune) bool {
	return r == 0x1F004 || r == 0x1F0CF ||
		(r >= 0x1F170 && r <= 0x1F171) || (r >= 0x1F17E && r <= 0x1F17F) || r == 0x1F18E ||
		(r >= 0x1F191 && r <= 0x1F19A) || (r >= 0x1F201 && r <= 0x1F202) ||
		r == 0x1F21A || r == 0x1F22F || (r >= 0x1F232 && r <= 0x1F23A) ||
		(r >= 0x1F250 && r <= 0x1F251) || (r >= 0x1F300 && r <= 0x1F321) ||
		(r >= 0x1F324 && r <= 0x1F393) || (r >= 0x1F396 && r <= 0x1F397) ||
		(r >= 0x1F399 && r <= 0x1F39B) || (r >= 0x1F39E && r <= 0x1F3F0) ||
		(r >= 0x1F3F3 && r <= 0x1F3F5) || (r >= 0x1F3F7 && r <= 0x1F3FA) || (r >= 0x1F400 && r <= 0x1F4FD) ||
		(r >= 0x1F4FF && r <= 0x1F53D) || (r >= 0x1F549 && r <= 0x1F54E) ||
		(r >= 0x1F550 && r <= 0x1F567) || (r >= 0x1F56F && r <= 0x1F570) ||
		(r >= 0x1F573 && r <= 0x1F57A) || r == 0x1F587 || (r >= 0x1F58A && r <= 0x1F58D) ||
		r == 0x1F590 || (r >= 0x1F595 && r <= 0x1F596) || (r >= 0x1F5A4 && r <= 0x1F5A5) ||
		r == 0x1F5A8 || (r >= 0x1F5B1 && r <= 0x1F5B2) || r == 0x1F5BC ||
		(r >= 0x1F5C2 && r <= 0x1F5C4) || (r >= 0x1F5D1 && r <= 0x1F5D3) ||
		(r >= 0x1F5DC && r <= 0x1F5DE) || r == 0x1F5E1 || r == 0x1F5E3 || r == 0x1F5E8 ||
		r == 0x1F5EF || r == 0x1F5F3 || (r >= 0x1F5FA && r <= 0x1F64F) ||
		(r >= 0x1F680 && r <= 0x1F6C5) || (r >= 0x1F6CB && r <= 0x1F6D2) ||
		(r >= 0x1F6D5 && r <= 0x1F6D7) || (r >= 0x1F6DC && r <= 0x1F6E5) ||
		r == 0x1F6E9 || (r >= 0x1F6EB && r <= 0x1F6EC) || r == 0x1F6F0 ||
		(r >= 0x1F6F3 && r <= 0x1F6FC) || (r >= 0x1F7E0 && r <= 0x1F7EB) || r == 0x1F7F0 ||
		(r >= 0x1F90C && r <= 0x1F93A) || (r >= 0x1F93C && r <= 0x1F945) ||
		(r >= 0x1F947 && r <= 0x1F9FF) || (r >= 0x1FA70 && r <= 0x1FA7C) ||
		(r >= 0x1FA80 && r <= 0x1FA88) || (r >= 0x1FA90 && r <= 0x1FABD) ||
		(r >= 0x1FABF && r <= 0x1FAC5) || (r >= 0x1FACE && r <= 0x1FADB) ||
		(r >= 0x1FAE0 && r <= 0x1FAE8) || (r >= 0x1FAF0 && r <= 0x1FAF8)
}

func classifyGraphemeBreakProp(r rune) graphemeBreakProp {
	switch {
	case r == '\r':
		return gbCR
	case r == '\n':
		return gbLF
	case r == 0x200D:
		return gbZWJ
	case r >= 0x1F1E6 && r <= 0x1F1FF:
		return gbRegionalIndicator
	case r == 0x200C,
		r >= 0xFE00 && r <= 0xFE0F,
		r >= 0xE0100 && r <= 0xE01EF,
		r >= 0x1F3FB && r <= 0x1F3FF,
		r >= 0xE0020 && r <= 0xE007F:
		return gbExtend
	case r == 0x0600, r == 0x0601, r == 0x0602, r == 0x0603, r == 0x0604, r == 0x0605,
		r == 0x06DD, r == 0x070F, r == 0x0890, r == 0x0891, r == 0x08E2, r == 0x0D4E,
		r == 0x110BD, r == 0x110CD, r == 0x111C2, r == 0x111C3, r == 0x1193F, r == 0x11941,
		r == 0x11A3A, r == 0x11A84, r == 0x11A85, r == 0x11A86, r == 0x11A87, r == 0x11A88,
		r == 0x11A89, r == 0x11D46, r == 0x11F02:
		return gbPrepend
	case (r >= 0x1100 && r <= 0x115F) || (r >= 0xA960 && r <= 0xA97C):
		return gbL
	case (r >= 0x1160 && r <= 0x11A7) || (r >= 0xD7B0 && r <= 0xD7C6):
		return gbV
	case (r >= 0x11A8 && r <= 0x11FF) || (r >= 0xD7CB && r <= 0xD7FB):
		return gbT
	case r >= 0xAC00 && r <= 0xD7A3:
		if (r-0xAC00)%28 == 0 {
			return gbLV
		}
		return gbLVT
	case r == 0x00AD, r == 0x180E, r == 0x200B, r == 0x200E, r == 0x200F,
		r >= 0x2028 && r <= 0x202E, r >= 0x2060 && r <= 0x206F, r == 0xFEFF,
		r >= 0xFFF0 && r <= 0xFFFB, unicode.Is(unicode.Cc, r):
		return gbControl
	case unicode.Is(unicode.Mn, r), unicode.Is(unicode.Me, r):
		return gbExtend
	case r == 0x0E33, r == 0x0EB3, unicode.Is(unicode.Mc, r):
		// U+0E33 (Thai) and U+0EB3 (Lao) are Lo in General_Category but SpacingMark in UAX #29.
		return gbSpacingMark
	case isExactBMPExtendedPictographic(r), isExactSMPExtendedPictographic(r):
		return gbExtendedPictographic
	default:
		return gbOther
	}
}

func splitUnicodeGraphemeClusters(s string) []string {
	if s == "" {
		return nil
	}
	runes := []rune(s)
	props := make([]graphemeBreakProp, len(runes))
	for i, r := range runes {
		props[i] = classifyGraphemeBreakProp(r)
	}
	var clusters []string
	start := 0
	riCount := 0
	if props[0] == gbRegionalIndicator {
		riCount = 1
	}
	// Tracks GB11 state: Extended_Pictographic Extend* ZWJ seen immediately before current position.
	picState := 0 // 0=none, 1=pic/ext, 2=pic/ext+zwj
	if props[0] == gbExtendedPictographic {
		picState = 1
	}
	// Tracks GB9c state: InCB=Consonant [InCB=Extend|InCB=Linker]* InCB=Linker [InCB=Extend|InCB=Linker]*
	indicState := 0 // 0=none, 1=consonant(+ext), 2=consonant+linker(+ext/linker)
	if isIndicConjunctConsonant(runes[0]) {
		indicState = 1
	}
	for i := 1; i < len(runes); i++ {
		prev := props[i-1]
		cur := props[i]
		keep := false
		switch {
		case prev == gbCR && cur == gbLF: // GB3
			keep = true
		case prev == gbControl || prev == gbCR || prev == gbLF: // GB4
			keep = false
		case cur == gbControl || cur == gbCR || cur == gbLF: // GB5
			keep = false
		case prev == gbL && (cur == gbL || cur == gbV || cur == gbLV || cur == gbLVT): // GB6
			keep = true
		case (prev == gbLV || prev == gbV) && (cur == gbV || cur == gbT): // GB7
			keep = true
		case (prev == gbLVT || prev == gbT) && cur == gbT: // GB8
			keep = true
		case cur == gbExtend || cur == gbZWJ || cur == gbSpacingMark: // GB9, GB9a
			keep = true
		case prev == gbPrepend: // GB9b
			keep = true
		case indicState == 2 && isIndicConjunctConsonant(runes[i]): // GB9c
			keep = true
		case picState == 2 && cur == gbExtendedPictographic: // GB11
			keep = true
		case prev == gbRegionalIndicator && cur == gbRegionalIndicator && riCount%2 == 1: // GB12, GB13
			keep = true
		}
		if !keep {
			clusters = append(clusters, string(runes[start:i]))
			start = i
		}
		if cur == gbRegionalIndicator {
			if keep && prev == gbRegionalIndicator {
				riCount++
			} else {
				riCount = 1
			}
		} else {
			riCount = 0
		}
		switch {
		case cur == gbExtendedPictographic:
			picState = 1
		case picState == 1 && cur == gbExtend:
			picState = 1
		case picState == 1 && cur == gbZWJ:
			picState = 2
		default:
			picState = 0
		}
		switch {
		case isIndicConjunctConsonant(runes[i]):
			indicState = 1
		case isIndicConjunctLinker(runes[i]) && indicState >= 1:
			indicState = 2
		case (runes[i] == 0x200D || (unicode.Is(unicode.Mn, runes[i]) && !isIndicConjunctLinker(runes[i]))) && indicState >= 1:
			// Keep indicState across InCB=Extend (ZWJ and non-linker Mn marks) only; never across ZWNJ (U+200C).
		default:
			indicState = 0
		}
	}
	clusters = append(clusters, string(runes[start:]))
	return clusters
}

func isStableSubstrEP(r rune) bool {
	return isExactBMPExtendedPictographic(r) || (r <= 0x1F9FF && isExactSMPExtendedPictographic(r))
}

func isDevanagariSubstrConsonant(r rune) bool {
	return r >= 0x0915 && r <= 0x0939
}

func isDevanagariSubstrMark(r rune) bool {
	return (r >= 0x0900 && r <= 0x0902) || r == 0x093A || r == 0x093C ||
		(r >= 0x0941 && r <= 0x0948) || (r >= 0x0951 && r <= 0x0957) ||
		r == 0x0962 || r == 0x0963
}

// isSupportedSubstrNFC restricts static substr evaluation to a closed allowlist of
// codepoints whose UAX #29 grapheme properties are fixed across Unicode versions,
// failing closed on ZWNJ, newer emoji planes (U+1FA00+), Myanmar, and exotic joiners.
func isSupportedSubstrNFC(s string) bool {
	var prev rune
	prevInEP := false
	hasPrev := false
	for _, r := range s {
		if r <= 0x7F {
			prev = r
			prevInEP = false
			hasPrev = true
			continue
		}
		switch {
		case (unicode.Is(unicode.Latin, r) || unicode.Is(unicode.Greek, r) || unicode.Is(unicode.Cyrillic, r)) && unicode.IsLetter(r):
			prevInEP = false
		case r >= 0x0300 && r <= 0x036F:
			prevInEP = false
		case r >= 0x1F1E6 && r <= 0x1F1FF:
			prevInEP = false
		case isDevanagariSubstrConsonant(r), r == 0x094D, isDevanagariSubstrMark(r):
			prevInEP = false
		case (r >= 0x0E01 && r <= 0x0E5B) || (r >= 0x0E81 && r <= 0x0EDF):
			prevInEP = false
		case r >= 0x1F3FB && r <= 0x1F3FF:
			if !hasPrev || !prevInEP {
				return false
			}
			prevInEP = true
		case isStableSubstrEP(r):
			prevInEP = true
		case r == 0xFE0F:
			if !hasPrev || !prevInEP {
				return false
			}
			prevInEP = true
		case r == 0x200D:
			if !hasPrev || (!prevInEP && !isDevanagariSubstrConsonant(prev) && prev != 0x094D) {
				return false
			}
			prevInEP = false
		default:
			return false
		}
		prev = r
		hasPrev = true
	}
	return true
}

func hclTargetedSubstr(s string, offset, length int) (string, bool) {
	nfc := norm.NFC.String(s)
	if !isSupportedSubstrNFC(nfc) {
		return "", false
	}
	clusters := splitUnicodeGraphemeClusters(nfc)
	n := len(clusters)
	if offset < 0 {
		offset = n + offset
		if offset < 0 {
			offset = 0
		}
	}
	if offset >= n || length == 0 {
		return "", true
	}
	if length < 0 {
		return strings.Join(clusters[offset:], ""), true
	}
	end := offset + length
	if end > n || end < offset {
		end = n
	}
	return strings.Join(clusters[offset:end], ""), true
}

func (st *tfTargetedEvalState) evalString(expr *gotreesitter.Node, steps []tfTargetedStep, depth int) (string, tfTargetedEvalStatus) {
	if expr == nil || depth > maxTargetedDepth || st.visits >= maxTargetedVisits {
		return "", tfTargetedUnresolved
	}
	node, remSteps, status := st.resolveNode(expr, steps, depth)
	if status != tfTargetedResolved || node == nil {
		return "", status
	}

	if node.Type(st.lang) == "conditional" {
		condKids := hclNonCommentNamedChildren(node, st.lang)
		if len(condKids) == 3 {
			if st.inTry > 0 {
				if _, predSt := st.evalBoolPredicate(condKids[0], depth+1); predSt == tfTargetedNotFound {
					return "", tfTargetedNotFound
				} else if predSt != tfTargetedResolved {
					return "", tfTargetedUnresolved
				}
			}
			tv, tst := st.evalString(condKids[1], remSteps, depth+1)
			fv, fst := st.evalString(condKids[2], remSteps, depth+1)
			if tst == tfTargetedAmbiguous || fst == tfTargetedAmbiguous {
				return "", tfTargetedAmbiguous
			}
			if tst == tfTargetedResolved && fst == tfTargetedResolved {
				if (depth == 0 && strings.EqualFold(strings.TrimSpace(tv), strings.TrimSpace(fv))) || (depth > 0 && tv == fv) {
					return tv, tfTargetedResolved
				}
			}
			if (tst == tfTargetedResolved && !strings.EqualFold(strings.TrimSpace(tv), "EGRESS")) ||
				(fst == tfTargetedResolved && !strings.EqualFold(strings.TrimSpace(fv), "EGRESS")) {
				return "", tfTargetedAmbiguous
			}
			return "", tfTargetedUnresolved
		}
	}

	if node.Type(st.lang) == "function_call" {
		fnName, args, ok := hclTargetedFunctionCallNameAndArgs(node, st.lang, st.src)
		if !ok {
			return "", tfTargetedUnresolved
		}
		if fnName == "try" {
			if len(args) == 0 {
				return "", tfTargetedNotFound
			}
			for _, arg := range args {
				if len(remSteps) == 0 && hclExprIsNull(arg, st.lang, st.src) {
					// In Terraform `try(null, ...)` succeeds with `null` (not EGRESS).
					return "", tfTargetedAmbiguous
				}
				st.inTry++
				val, argSt := st.evalString(arg, remSteps, depth+1)
				st.inTry--
				switch argSt {
				case tfTargetedResolved:
					return val, tfTargetedResolved
				case tfTargetedNotFound:
					continue
				case tfTargetedAmbiguous:
					return "", tfTargetedAmbiguous
				default:
					return "", tfTargetedUnresolved
				}
			}
			return "", tfTargetedNotFound
		}
		if fnName == "coalesce" {
			if len(args) == 0 {
				return "", tfTargetedNotFound
			}
			for idx, arg := range args {
				if len(remSteps) == 0 && hclExprIsNull(arg, st.lang, st.src) {
					continue
				}
				val, argSt := st.evalString(arg, remSteps, depth+1)
				switch argSt {
				case tfTargetedResolved:
					if val == "" {
						continue
					}
					if st.inTry > 0 {
						for _, remArg := range args[idx+1:] {
							if remSt := st.validateValue(remArg, depth+1); remSt != tfTargetedResolved {
								return "", remSt
							}
							rk, rkSt := st.inferElemKind(remArg, depth+1)
							if rkSt != tfTargetedResolved {
								return "", rkSt
							}
							if rk == tfKindTuple || rk == tfKindObject || rk == tfKindUnknown {
								return "", tfTargetedUnresolved
							}
						}
					}
					return val, tfTargetedResolved
				case tfTargetedAmbiguous, tfTargetedNotFound:
					return "", argSt
				default:
					// Cannot skip past an unresolved argument (it may evaluate to INGRESS at runtime).
					// Also fail closed if any concrete fallback argument resolves to non-EGRESS.
					for _, remArg := range args[idx+1:] {
						if len(remSteps) == 0 && hclExprIsNull(remArg, st.lang, st.src) {
							continue
						}
						if rv, rvSt := st.evalString(remArg, remSteps, depth+1); rvSt == tfTargetedResolved && rv != "" && !strings.EqualFold(strings.TrimSpace(rv), "EGRESS") {
							return "", tfTargetedAmbiguous
						} else if rvSt == tfTargetedAmbiguous {
							return "", tfTargetedAmbiguous
						}
					}
					return "", tfTargetedUnresolved
				}
			}
			return "", tfTargetedNotFound
		}
		if len(remSteps) > 0 {
			return "", tfTargetedUnresolved
		}
		switch fnName {
		case "upper", "lower", "trimspace", "title":
			if len(args) != 1 {
				return "", tfTargetedNotFound
			}
			s, sSt := st.evalString(args[0], nil, depth+1)
			if sSt != tfTargetedResolved {
				return "", sSt
			}
			var res string
			switch fnName {
			case "upper":
				res = strings.ToUpper(s)
			case "lower":
				res = strings.ToLower(s)
			case "title":
				res = hclTargetedTitle(s)
			default:
				res = strings.TrimSpace(s)
			}
			if len(res) > maxTargetedStrLen {
				return "", tfTargetedUnresolved
			}
			return res, tfTargetedResolved
		case "tostring":
			if len(args) != 1 {
				return "", tfTargetedNotFound
			}
			if hclExprIsNull(args[0], st.lang, st.src) {
				return "", tfTargetedAmbiguous
			}
			return st.evalScalarAsString(args[0], depth+1)
		case "trim", "trimprefix", "trimsuffix":
			if len(args) != 2 {
				return "", tfTargetedNotFound
			}
			s, sSt := st.evalString(args[0], nil, depth+1)
			if sSt != tfTargetedResolved {
				return "", sSt
			}
			arg2, a2St := st.evalString(args[1], nil, depth+1)
			if a2St != tfTargetedResolved {
				return "", a2St
			}
			switch fnName {
			case "trim":
				return strings.Trim(s, arg2), tfTargetedResolved
			case "trimprefix":
				return strings.TrimPrefix(s, arg2), tfTargetedResolved
			default:
				return strings.TrimSuffix(s, arg2), tfTargetedResolved
			}
		case "replace":
			if len(args) != 3 {
				return "", tfTargetedNotFound
			}
			s, sSt := st.evalString(args[0], nil, depth+1)
			if sSt != tfTargetedResolved {
				return "", sSt
			}
			sub, subSt := st.evalString(args[1], nil, depth+1)
			if subSt != tfTargetedResolved {
				return "", subSt
			}
			// Terraform treats `/pattern/` as a regex replacement; leave regex replace unresolved.
			if len(sub) >= 2 && strings.HasPrefix(sub, "/") && strings.HasSuffix(sub, "/") {
				return "", tfTargetedUnresolved
			}
			repl, replSt := st.evalString(args[2], nil, depth+1)
			if replSt != tfTargetedResolved {
				return "", replSt
			}
			if len(s) > maxTargetedStrLen || len(sub) > maxTargetedStrLen || len(repl) > maxTargetedStrLen {
				return "", tfTargetedUnresolved
			}
			// Compute exact output length with overflow-safe int64 arithmetic before allocating.
			var outLen int64
			if len(sub) == 0 {
				outLen = int64(len(s)) + int64(utf8.RuneCountInString(s)+1)*int64(len(repl))
			} else {
				count := strings.Count(s, sub)
				outLen = int64(len(s)) + int64(count)*(int64(len(repl))-int64(len(sub)))
			}
			if outLen < 0 || outLen > int64(maxTargetedStrLen) {
				return "", tfTargetedUnresolved
			}
			res := strings.ReplaceAll(s, sub, repl)
			if len(res) > maxTargetedStrLen {
				return "", tfTargetedUnresolved
			}
			return res, tfTargetedResolved
		case "substr":
			if len(args) != 3 {
				return "", tfTargetedNotFound
			}
			s, sSt := st.evalString(args[0], nil, depth+1)
			if sSt != tfTargetedResolved {
				return "", sSt
			}
			offset, offSt := st.evalInt(args[1], depth+1)
			if offSt != tfTargetedResolved {
				return "", offSt
			}
			length, lenSt := st.evalInt(args[2], depth+1)
			if lenSt != tfTargetedResolved {
				return "", lenSt
			}
			res, ok := hclTargetedSubstr(s, offset, length)
			if !ok {
				return "", tfTargetedUnresolved
			}
			return res, tfTargetedResolved
		case "format":
			return st.evalFormatCall(args, depth)
		case "join":
			if len(args) < 2 {
				return "", tfTargetedNotFound
			}
			sep, sepSt := st.evalString(args[0], nil, depth+1)
			if sepSt != tfTargetedResolved {
				return "", sepSt
			}
			if len(sep) > maxTargetedStrLen {
				return "", tfTargetedUnresolved
			}
			var parts []string
			var totalLen int64
			for _, listArg := range args[1:] {
				listNode, listRem, listSt := st.resolveNode(listArg, nil, depth+1)
				if listSt != tfTargetedResolved {
					return "", listSt
				}
				if len(listRem) > 0 || listNode == nil {
					return "", tfTargetedUnresolved
				}
				listNode = hclTargetedUnwrapCollection(listNode, st.lang)
				if listNode == nil || listNode.Type(st.lang) != "tuple" {
					return "", tfTargetedUnresolved
				}
				elems, elemSt := hclTargetedTupleElems(listNode, st.lang, &st.objElemBudget)
				if elemSt != tfTargetedResolved {
					return "", elemSt
				}
				if len(parts)+len(elems) > maxTargetedJoinElems {
					return "", tfTargetedUnresolved
				}
				for _, elem := range elems {
					sv, svSt := st.evalScalarAsString(elem, depth+1)
					if svSt != tfTargetedResolved {
						return "", svSt
					}
					if len(parts) > 0 {
						totalLen += int64(len(sep))
					}
					totalLen += int64(len(sv))
					if totalLen > int64(maxTargetedStrLen) {
						return "", tfTargetedUnresolved
					}
					parts = append(parts, sv)
				}
			}
			return strings.Join(parts, sep), tfTargetedResolved
		default:
			return "", tfTargetedUnresolved
		}
	}

	if len(remSteps) > 0 {
		return "", tfTargetedUnresolved
	}

	if s, strSt, isStr := hclTargetedExactStaticString(node, st.lang, st.src); isStr {
		return s, strSt
	}
	if rendered, tmplSt, isTmpl := st.evalTemplateString(node, depth); isTmpl {
		return rendered, tmplSt
	}
	return "", tfTargetedUnresolved
}

func extractTFHardeningBlocks(rel string, src []byte, pol policy.Policy, externalWAFIdx *hardeningWAFIndex) (map[string]tfHardeningBlockInfo, bool) {
	tree, lang := parseHCLTree(src)
	if tree == nil {
		return nil, false
	}
	root := tree.RootNode()
	locals, localsBudgetExceeded := collectTFFileLocalsWithBudget(root, lang, src)
	allowPositive := !root.HasError() && !hclTreeHasDuplicateAttrs(root, lang, src) && !localsBudgetExceeded
	scope := hclEvalScope{locals: locals}
	docBodies := collectTFIAMPolicyDocBodies(root, lang, src)
	wafIdx := externalWAFIdx
	if wafIdx == nil {
		wafIdx = newHardeningWAFIndex()
		collectTFWAFAssociationsFromRoot(rel, root, lang, src, wafIdx)
	}
	localExprs := wafIdx.moduleLocalExprs(rel, root, lang, src)
	fileVars := wafIdx.moduleVars(rel, root, lang, src)
	emptyExempts := newFileExemptionCache(nil)
	var targetedLocals *tfTargetedLocalMap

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
			hasFWPolicy := hclBodyHasUnconditionalAzureFirewallPolicyIDAttr(blkBody, lang, src, rel, localExprs, fileVars, wafIdx)
			hasEnabledWAF := tfAzureAppGWHasEnforcingWAFConfig(blkBody, lang, src)
			if (hasFWPolicy || hasEnabledWAF) && blockAllowPositive {
				tmpFP.Hardening.HasWAFOrRateLimit = true
			}
		case blkType == "resource" && resType == "google_compute_backend_service":
			if scheme, ok := hclBodyFirstStaticString(blkBody, lang, src, "load_balancing_scheme"); ok && strings.HasPrefix(strings.ToUpper(scheme), "INTERNAL") {
				info.isInternalGCPBackend = true
			}
			if !info.isInternalGCPBackend && (hclBodyHasUnconditionalGCPCloudArmorPolicyAttr(blkBody, lang, src, "security_policy", localExprs, fileVars) || hclBodyHasUnconditionalGCPCloudArmorPolicyAttr(blkBody, lang, src, "edge_security_policy", localExprs, fileVars)) && blockAllowPositive {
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
			info.isAccessBlock = info.hasIngressRule
			scanTFAWSSecurityGroup(rel, resName, startLine, blkBody, lang, src, scope, pol, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "aws_security_group_rule":
			rt, typePresent, typeResolved := hclBodyFirstStaticStringInScope(blkBody, lang, src, "type", scope)
			if typeResolved && strings.EqualFold(rt, "ingress") {
				info.hasIngressRule = true
			}
			info.isAccessBlock = info.hasIngressRule || (localsBudgetExceeded && (!typePresent || !typeResolved))
			info.referencedSGNames = collectHCLAttrTFRefs(blkBody, "security_group_id", lang, src, localExprs, "resource", "aws_security_group", "id", info.referencedSGNames)
			scanTFAWSSecurityGroupRule(rel, resName, startLine, blkBody, lang, src, scope, pol, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "aws_vpc_security_group_ingress_rule":
			info.hasIngressRule = true
			info.isAccessBlock = true
			info.referencedSGNames = collectHCLAttrTFRefs(blkBody, "security_group_id", lang, src, localExprs, "resource", "aws_security_group", "id", info.referencedSGNames)
			scanTFAWSVPCSGIngressRule(rel, resName, startLine, blkBody, lang, src, scope, pol, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "azurerm_network_security_group":
			secRules := hclSubBlocks(blkBody, lang, src, "security_rule")
			info.hasIngressRule = len(secRules) > 0
			for _, sr := range secRules {
				if _, _, srBody := hclBlockHeader(sr, lang, src); srBody != nil && tfAzureNSGRuleMayBeInboundAllow(srBody, lang, src, scope) {
					info.isAccessBlock = true
					break
				}
			}
			scanTFAzureNSG(rel, resName, startLine, blkBody, lang, src, scope, pol, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "azurerm_network_security_rule":
			info.hasIngressRule = true
			info.isAccessBlock = tfAzureNSGRuleMayBeInboundAllow(blkBody, lang, src, scope)
			scanTFAzureNSGRule(rel, resName, startLine, blkBody, lang, src, scope, pol, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "google_compute_firewall":
			disabled, disabledKnown := hclBodyFirstStaticBool(blkBody, lang, src, "disabled")
			disabledAttrPresent := len(hclBodyAttrs(blkBody, lang, src, "disabled")) > 0
			definitelyEnabled := !disabledAttrPresent || (disabledKnown && !disabled)
			dirAttrs := hclBodyAttrs(blkBody, lang, src, "direction")
			dir, dirPresent, dirResolved := hclBodyFirstStaticStringInScope(blkBody, lang, src, "direction", scope)
			targetedDirResolved := false
			targetedDirIsEgress := false
			targetedDirAmbiguous := false
			if !dirResolved && len(dirAttrs) == 1 && !root.HasError() {
				if targetedLocals == nil {
					targetedLocals = collectTFTargetedLocalMap(root, lang, src)
				}
				td, ok, amb := resolveTFTargetedLocalString(dirAttrs[0].expr, lang, src, targetedLocals)
				targetedDirAmbiguous = amb
				if ok {
					targetedDirResolved = true
					targetedDirIsEgress = strings.EqualFold(strings.TrimSpace(td), "EGRESS")
				}
			}
			hasAllow := len(hclSubBlocks(blkBody, lang, src, "allow")) > 0
			hasIngressOnlyAttrs := hclBodyHasNonEmptyAttr(blkBody, lang, src, "source_ranges") ||
				hclBodyHasNonEmptyAttr(blkBody, lang, src, "source_tags") ||
				hclBodyHasNonEmptyAttr(blkBody, lang, src, "source_service_accounts")
			hasEgressOnlyAttrs := hclBodyHasUnconditionalNonEmptyAttr(blkBody, lang, src, "destination_ranges")
			isStaticEgress := (dirResolved && strings.EqualFold(dir, "EGRESS")) ||
				(!localsBudgetExceeded && !hasIngressOnlyAttrs && !targetedDirAmbiguous && targetedDirResolved && targetedDirIsEgress)
			info.hasIngressRule = !disabled && !isStaticEgress && hasAllow
			info.gcpEgressActive = blockAllowPositive && definitelyEnabled && isStaticEgress && hasAllow
			// Under localsBudgetExceeded, only permit head to resolve a budget-obscured `direction`
			// to active EGRESS when either targeted O(1) resolution proves `direction == "EGRESS"`,
			// or `direction` remains unresolved (and unambiguous) with explicit `destination_ranges`
			// and zero ingress-only source attributes. Note: Google Cloud itself supports
			// `destination_ranges` on INGRESS rules, while the Terraform `google_compute_firewall`
			// provider separately requires an ingress source field (`source_ranges`, `source_tags`,
			// or `source_service_accounts`) for INGRESS rules (so a Terraform rule with
			// `destination_ranges` and none of those ingress source fields can only be valid as EGRESS).
			egressEvidenceOnBudget := targetedDirIsEgress || (!targetedDirResolved && !targetedDirAmbiguous && hasEgressOnlyAttrs)
			info.gcpDirectionUnknownOnBudget = localsBudgetExceeded && !disabled && hasAllow && dirPresent && len(dirAttrs) == 1 && !dirResolved && !hasIngressOnlyAttrs && egressEvidenceOnBudget
			info.isAccessBlock = info.hasIngressRule
			scanTFGCPFirewall(rel, resName, startLine, blkBody, lang, src, scope, pol, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "data" && resType == "aws_iam_policy_document":
			info.hasIAMPolicyContent = tfIAMPolicyDocumentHasContent(blkBody, lang, src)
			info.isAccessBlock = info.hasIAMPolicyContent
			for _, attrName := range []string{"source_policy_documents", "override_policy_documents", "source_json", "override_json"} {
				for _, a := range hclBodyAttrs(blkBody, lang, src, attrName) {
					info.referencedIAMPolicyDocs = collectHCLExprTFRefs(a.expr, lang, src, localExprs, "data", "aws_iam_policy_document", "json", 0, info.referencedIAMPolicyDocs)
				}
			}
			scanTFIAMPolicyDocumentDataWithDocs(rel, resName, startLine, blkBody, lang, src, scope, docBodies, nil, pol, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && (resType == "aws_iam_policy" || resType == "aws_iam_role_policy" || resType == "aws_iam_user_policy" || resType == "aws_iam_group_policy" || resType == "aws_s3_bucket_policy" || resType == "aws_sqs_queue_policy" || resType == "aws_sns_topic_policy" || resType == "aws_kms_key"):
			info.hasIAMPolicyContent = hclBodyHasNonEmptyAttr(blkBody, lang, src, "policy")
			info.isAccessBlock = info.hasIAMPolicyContent || resType != "aws_kms_key"
			info.referencedIAMPolicyDocs = collectHCLAttrTFRefs(blkBody, "policy", lang, src, localExprs, "data", "aws_iam_policy_document", "json", info.referencedIAMPolicyDocs)
			scanTFIAMPolicyAttr(rel, resType+"."+resName, "tf-iam-strict:"+resType+"."+resName, startLine, blkBody, "policy", lang, src, scope, pol, emptyExempts, &tmpFP, false, blockAllowPositive)
		case blkType == "resource" && resType == "aws_iam_role":
			info.rolePolicies = make(map[string]tfIAMSubPolicyInfo)
			assumeAttrs := hclBodyAttrs(blkBody, lang, src, "assume_role_policy")
			inlineBlks := hclSubBlocks(blkBody, lang, src, "inline_policy")
			var dynInlineBlks []*gotreesitter.Node
			for _, dyn := range hclSubBlocks(blkBody, lang, src, "dynamic") {
				_, dynLabels, dynBody := hclBlockHeader(dyn, lang, src)
				if dynBody != nil && len(dynLabels) > 0 && dynLabels[0] == "inline_policy" {
					dynInlineBlks = append(dynInlineBlks, dyn)
				}
			}
			info.dynInlineCount = len(dynInlineBlks)
			info.hasIAMPolicyContent = hclBodyHasNonEmptyAttr(blkBody, lang, src, "assume_role_policy") || len(inlineBlks) > 0 || len(dynInlineBlks) > 0
			info.isAccessBlock = info.hasIAMPolicyContent
			info.referencedIAMPolicyDocs = collectHCLAttrTFRefs(blkBody, "assume_role_policy", lang, src, localExprs, "data", "aws_iam_policy_document", "json", info.referencedIAMPolicyDocs)

			// First evaluate dynamic "inline_policy" blocks so unresolved dynamic blocks withhold
			// positive credit on the role (matching scanTFAWSIAMRole) and cannot be deleted to cheat.
			dynUnresolved := false
			addRoleSubPolicy := func(fullSubKey string, subInfo tfIAMSubPolicyInfo) {
				if existing, dup := info.rolePolicies[fullSubKey]; dup {
					// Duplicate inline_policy name on the same role fails closed.
					if existing.startLine < subInfo.startLine {
						subInfo.startLine = existing.startLine
					}
					if existing.endLine > subInfo.endLine {
						subInfo.endLine = existing.endLine
					}
					subInfo.hasContent = existing.hasContent || subInfo.hasContent
					subInfo.hasPositiveAccess = false
					subInfo.referencedIAMPolicyDocs = nil
				}
				info.rolePolicies[fullSubKey] = subInfo
			}
			for dynIdx, dyn := range dynInlineBlks {
				_, _, dynBody := hclBlockHeader(dyn, lang, src)
				dynStart := int(dyn.StartPoint().Row) + 1
				dynEnd := int(dyn.EndPoint().Row) + 1
				dynKey := fmt.Sprintf("%s.%s.dynamic_inline_policy[%d]", resType, resName, dynIdx)
				contents := hclSubBlocks(dynBody, lang, src, "content")
				if len(contents) == 0 {
					dynUnresolved = true
					addRoleSubPolicy(dynKey, tfIAMSubPolicyInfo{
						key:       dynKey,
						startLine: dynStart,
						endLine:   dynEnd,
					})
					continue
				}
				iterName := "inline_policy"
				iterUnresolved := false
				if customIter, present, resolved := hclBodyDynamicIteratorName(dynBody, lang, src, scope); present {
					if resolved && customIter != "" {
						iterName = customIter
					} else {
						iterUnresolved = true
						dynUnresolved = true
					}
				}
				forEachAttrs := hclBodyAttrs(dynBody, lang, src, "for_each")
				if !iterUnresolved && len(forEachAttrs) > 0 {
					if items, forEachResolved, ok := hclExprResolveForEachDetailed(forEachAttrs[0].expr, lang, src, scope); ok {
						if !forEachResolved {
							dynUnresolved = true
						}
						if len(items) == 0 && forEachResolved {
							// Empty for_each cannot establish positive posture for a remediated dynamic block.
							addRoleSubPolicy(dynKey, tfIAMSubPolicyInfo{
								key:       dynKey,
								startLine: dynStart,
								endLine:   dynEnd,
							})
							continue
						}
						if len(items) > 0 {
							itemAllowPositive := blockAllowPositive && forEachResolved
							var resolvedItems []tfIAMSubPolicyInfo
							unresIdx := 0
							for _, item := range items {
								itemHasUnresolvedKey := item.unresolved || isTFInterpString(item.key)
								if itemHasUnresolvedKey {
									dynUnresolved = true
								}
								parentScope := scope
								iterScope := hclEvalScope{
									parent:     &parentScope,
									locals:     scope.locals,
									iterName:   iterName,
									hasIterVal: true,
									iterKey:    item.key,
									iterVal:    item.val,
								}
								for _, contentBlk := range contents {
									_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
									if contentBody == nil {
										dynUnresolved = true
										continue
									}
									subRefs := collectHCLAttrTFRefs(contentBody, "policy", lang, src, localExprs, "data", "aws_iam_policy_document", "json", nil)
									for docName := range subRefs {
										if info.referencedIAMPolicyDocs == nil {
											info.referencedIAMPolicyDocs = make(map[string]bool)
										}
										info.referencedIAMPolicyDocs[docName] = true
									}
									inlineKey := fmt.Sprintf("dynamic_inline_policy[%d][%s]", dynIdx, item.key)
									isUnresolvedDynKey := false
									hasUnresolvedDynName := false
									dynItemKey := ""
									if !itemHasUnresolvedKey {
										dynItemKey = item.key
									}
									if inName, present, resolved := hclBodyFirstStaticStringInScope(contentBody, lang, src, "name", iterScope); present && resolved && inName != "" && !isTFInterpString(inName) {
										inlineKey = "inline_policy." + inName
									} else if itemHasUnresolvedKey {
										inlineKey = fmt.Sprintf("dynamic_inline_policy[%d][__unresolved__#%d]", dynIdx, unresIdx)
										unresIdx++
										isUnresolvedDynKey = true
									} else {
										hasUnresolvedDynName = true
									}
									policyAttrs := hclBodyAttrs(contentBody, lang, src, "policy")
									var inFP model.FilePosture
									if len(policyAttrs) == 0 {
										dynUnresolved = true
									} else {
										scanTFIAMPolicyAttr(rel, resType+"."+resName+"."+inlineKey, "tf-iam-strict:"+resType+"."+resName+"."+inlineKey, int(contentBlk.StartPoint().Row)+1, contentBody, "policy", lang, src, iterScope, pol, emptyExempts, &inFP, false, itemAllowPositive)
										if inFP.Hardening.HasStrictAuthOrMTLS && itemAllowPositive {
											tmpFP.Hardening.HasStrictAuthOrMTLS = true
										}
										if !inFP.Hardening.HasStrictAuthOrMTLS && len(inFP.Findings) == 0 && !inFP.Hardening.HasWeakAccessControl {
											allDocRefs := true
											for _, pa := range policyAttrs {
												if !hclExprIsIAMPolicyDocJSONRef(pa.expr, lang, src) {
													allDocRefs = false
													break
												}
											}
											if !allDocRefs {
												dynUnresolved = true
											}
										}
									}
									fullSubKey := resType + "." + resName + "." + inlineKey
									subInfo := tfIAMSubPolicyInfo{
										key:                     fullSubKey,
										startLine:               dynStart,
										endLine:                 dynEnd,
										hasContent:              hclBodyHasNonEmptyAttr(contentBody, lang, src, "policy"),
										hasPositiveAccess:       itemAllowPositive && inFP.Hardening.HasStrictAuthOrMTLS && !inFP.Hardening.HasWeakAccessControl && len(inFP.Findings) == 0,
										referencedIAMPolicyDocs: subRefs,
										isUnresolvedDynKey:      isUnresolvedDynKey,
										dynGroupKey:             dynKey,
										dynItemKey:              dynItemKey,
										hasUnresolvedDynName:    hasUnresolvedDynName,
									}
									addRoleSubPolicy(fullSubKey, subInfo)
									if !isUnresolvedDynKey {
										resolvedItems = append(resolvedItems, subInfo)
									}
								}
							}
							if len(resolvedItems) > 0 && forEachResolved {
								if info.resolvedDynInlineItems == nil {
									info.resolvedDynInlineItems = make(map[string][]tfIAMSubPolicyInfo)
								}
								info.resolvedDynInlineItems[dynKey] = resolvedItems
							}
							continue
						}
					}
				}
				// Unresolved or omitted for_each: fail closed and track block so deleting it fails remediation.
				dynUnresolved = true
				hasDynContent := false
				for _, contentBlk := range contents {
					_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
					if contentBody != nil && hclBodyHasNonEmptyAttr(contentBody, lang, src, "policy") {
						hasDynContent = true
					}
				}
				addRoleSubPolicy(dynKey, tfIAMSubPolicyInfo{
					key:               dynKey,
					startLine:         dynStart,
					endLine:           dynEnd,
					hasContent:        hasDynContent,
					hasPositiveAccess: false,
				})
			}

			roleAllowPositive := blockAllowPositive && !dynUnresolved
			if dynUnresolved {
				tmpFP.Hardening.HasStrictAuthOrMTLS = false
			}

			if len(assumeAttrs) > 0 {
				var assumeFP model.FilePosture
				scanTFIAMPolicyAttr(rel, resType+"."+resName, "tf-iam-strict:"+resType+"."+resName+".assume_role_policy", startLine, blkBody, "assume_role_policy", lang, src, scope, pol, emptyExempts, &assumeFP, false, roleAllowPositive)
				if assumeFP.Hardening.HasStrictAuthOrMTLS {
					tmpFP.Hardening.HasStrictAuthOrMTLS = true
				}
				minLine, maxLineNo := assumeAttrs[0].lineNo, int(assumeAttrs[0].expr.EndPoint().Row)+1
				for _, a := range assumeAttrs[1:] {
					if a.lineNo < minLine {
						minLine = a.lineNo
					}
					if el := int(a.expr.EndPoint().Row) + 1; el > maxLineNo {
						maxLineNo = el
					}
				}
				assumeKey := resType + "." + resName + ".assume_role_policy"
				info.rolePolicies[assumeKey] = tfIAMSubPolicyInfo{
					key:                     assumeKey,
					startLine:               minLine,
					endLine:                 maxLineNo,
					hasContent:              hclBodyHasNonEmptyAttr(blkBody, lang, src, "assume_role_policy"),
					hasPositiveAccess:       assumeFP.Hardening.HasStrictAuthOrMTLS && !assumeFP.Hardening.HasWeakAccessControl && len(assumeFP.Findings) == 0,
					referencedIAMPolicyDocs: collectHCLAttrTFRefs(blkBody, "assume_role_policy", lang, src, localExprs, "data", "aws_iam_policy_document", "json", nil),
				}
			}

			for subIdx, sub := range inlineBlks {
				_, _, subBody := hclBlockHeader(sub, lang, src)
				subRefs := collectHCLAttrTFRefs(subBody, "policy", lang, src, localExprs, "data", "aws_iam_policy_document", "json", nil)
				for docName := range subRefs {
					if info.referencedIAMPolicyDocs == nil {
						info.referencedIAMPolicyDocs = make(map[string]bool)
					}
					info.referencedIAMPolicyDocs[docName] = true
				}
				inlineKey := fmt.Sprintf("inline_policy[%d]", subIdx)
				if inName, ok := hclBodyFirstStaticString(subBody, lang, src, "name"); ok && inName != "" {
					inlineKey = "inline_policy." + inName
				} else {
					info.unnamedInlinePolicyCount++
				}
				var inFP model.FilePosture
				scanTFIAMPolicyAttr(rel, resType+"."+resName+"."+inlineKey, "tf-iam-strict:"+resType+"."+resName+"."+inlineKey, int(sub.StartPoint().Row)+1, subBody, "policy", lang, src, scope, pol, emptyExempts, &inFP, false, roleAllowPositive)
				if inFP.Hardening.HasStrictAuthOrMTLS {
					tmpFP.Hardening.HasStrictAuthOrMTLS = true
				}
				fullSubKey := resType + "." + resName + "." + inlineKey
				subInfo := tfIAMSubPolicyInfo{
					key:                     fullSubKey,
					startLine:               int(sub.StartPoint().Row) + 1,
					endLine:                 int(sub.EndPoint().Row) + 1,
					hasContent:              hclBodyHasNonEmptyAttr(subBody, lang, src, "policy"),
					hasPositiveAccess:       inFP.Hardening.HasStrictAuthOrMTLS && !inFP.Hardening.HasWeakAccessControl && len(inFP.Findings) == 0,
					referencedIAMPolicyDocs: subRefs,
				}
				addRoleSubPolicy(fullSubKey, subInfo)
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
	return out, localsBudgetExceeded
}

func tfIsStrictStandaloneIngressForSG(blk tfHardeningBlockInfo, sgName string) bool {
	return blk.blkType == "resource" &&
		(blk.resType == "aws_security_group_rule" || blk.resType == "aws_vpc_security_group_ingress_rule") &&
		blk.unconditional && !blk.countIsZero &&
		blk.hasIngressRule && blk.hasPositiveAccess &&
		blk.referencedSGNames[sgName]
}

func tfHasNewPositiveStandaloneIngressForSG(baseBlocks, headBlocks map[string]tfHardeningBlockInfo, sgName string) bool {
	baseCount := 0
	for _, blk := range baseBlocks {
		if tfIsStrictStandaloneIngressForSG(blk, sgName) {
			baseCount++
		}
	}
	headCount := 0
	hasNewlyAdded := false
	for addr, blk := range headBlocks {
		if !tfIsStrictStandaloneIngressForSG(blk, sgName) {
			continue
		}
		headCount++
		if _, existedInBase := baseBlocks[addr]; !existedInBase {
			hasNewlyAdded = true
		}
	}
	return hasNewlyAdded && headCount > baseCount
}

func tfReferencesStrictIAMPolicyDocNames(headBlocks map[string]tfHardeningBlockInfo, docNames map[string]bool) bool {
	for docName := range docNames {
		refBlk, ok := headBlocks["data.aws_iam_policy_document."+docName]
		if ok && refBlk.unconditional && !refBlk.countIsZero && refBlk.hasPositiveAccess {
			return true
		}
	}
	return false
}

func tfReferencesStrictIAMPolicyDoc(headBlocks map[string]tfHardeningBlockInfo, blk tfHardeningBlockInfo) bool {
	return tfReferencesStrictIAMPolicyDocNames(headBlocks, blk.referencedIAMPolicyDocs)
}

func tfSubPolicyNeedsReferencedDocPositive(docNames map[string]bool, baseBlocks map[string]tfHardeningBlockInfo, baseFindings []model.Finding) bool {
	visited := make(map[string]bool, len(docNames))
	var walk func(names map[string]bool) bool
	walk = func(names map[string]bool) bool {
		for docName := range names {
			if visited[docName] {
				continue
			}
			visited[docName] = true
			refBlk, ok := baseBlocks["data.aws_iam_policy_document."+docName]
			if !ok {
				continue
			}
			if refBlk.hasPositiveAccess || hasBaseAccessFindingInRange(baseFindings, refBlk.startLine, refBlk.endLine) {
				return true
			}
			if walk(refBlk.referencedIAMPolicyDocs) {
				return true
			}
		}
		return false
	}
	return walk(docNames)
}

func hasBaseAccessFindingInRange(findings []model.Finding, startLine, endLine int) bool {
	for _, f := range findings {
		if f.RuleID == policy.RuleHardeningAccess && !f.Exempted && f.Line >= startLine && f.Line <= endLine {
			return true
		}
	}
	return false
}

func hasTFLocalsBudgetFinding(rel string, findings []model.Finding) bool {
	relFP := policy.Fingerprint(policy.RuleHardeningAccess, rel, "tf-access:locals-budget-exceeded")
	for _, f := range findings {
		if f.RuleID != policy.RuleHardeningAccess {
			continue
		}
		if f.Fingerprint == relFP ||
			(f.File != "" && f.Fingerprint == policy.Fingerprint(policy.RuleHardeningAccess, f.File, "tf-access:locals-budget-exceeded")) ||
			strings.Contains(strings.ToLower(f.Message), "locals evaluation exceeded") {
			return true
		}
	}
	return false
}

func verifyTerraformHardeningIdentity(rel string, baseBytes, headBytes []byte, basePosture model.FilePosture, ruleSet map[model.RuleID]bool, pol policy.Policy, baseWAFIdx, headWAFIdx *hardeningWAFIndex) string {
	baseBlocks, baseLocalsBudgetExceeded := extractTFHardeningBlocks(rel, baseBytes, pol, baseWAFIdx)
	headBlocks, headLocalsBudgetExceeded := extractTFHardeningBlocks(rel, headBytes, pol, headWAFIdx)
	if headLocalsBudgetExceeded {
		return fmt.Sprintf("%s exceeded Terraform locals evaluation budget during remediation verification", rel)
	}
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
	baseHasLocalsBudget := baseLocalsBudgetExceeded || hasTFLocalsBudgetFinding(rel, basePosture.Findings)
	if ruleSet[policy.RuleHardeningAccess] && baseHasLocalsBudget {
		for addr, blk := range baseBlocks {
			if !blk.isAccessBlock || blk.countIsZero {
				continue
			}
			if affected[addr] == nil {
				affected[addr] = make(map[model.RuleID]bool)
			}
			affected[addr][policy.RuleHardeningAccess] = true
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
			gcpResolvedEgress := bBlk.resType == "google_compute_firewall" && bBlk.gcpDirectionUnknownOnBudget && hBlk.gcpEgressActive
			switch bBlk.resType {
			case "aws_security_group":
				if bBlk.hasIngressRule && !hBlk.hasIngressRule && !tfHasNewPositiveStandaloneIngressForSG(baseBlocks, headBlocks, bBlk.resName) {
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
				if bBlk.hasIngressRule && !hBlk.hasIngressRule && !gcpResolvedEgress {
					return fmt.Sprintf("%s disabled or emptied Terraform %s instead of restricting source_ranges during remediation", rel, addr)
				}
			}
			if bBlk.resType == "aws_iam_role" && len(bBlk.rolePolicies) > 0 {
				if hBlk.unnamedInlinePolicyCount < bBlk.unnamedInlinePolicyCount {
					return fmt.Sprintf("%s deleted unnamed inline_policy block(s) from Terraform %s during remediation (%d base vs %d head)", rel, addr, bBlk.unnamedInlinePolicyCount, hBlk.unnamedInlinePolicyCount)
				}
				if hBlk.dynInlineCount < bBlk.dynInlineCount {
					return fmt.Sprintf("%s deleted dynamic inline_policy block(s) from Terraform %s during remediation (%d base vs %d head)", rel, addr, bBlk.dynInlineCount, hBlk.dynInlineCount)
				}
				subKeys := make([]string, 0, len(bBlk.rolePolicies))
				for sk := range bBlk.rolePolicies {
					subKeys = append(subKeys, sk)
				}
				sort.Strings(subKeys)
				claimedHeadKeys := make(map[string]bool, len(hBlk.rolePolicies))
				var unmatchedKeys []string
				var unresolvedDynKeys []string
				// Pass 1: preserve existence/content for every static-keyed base sub-policy and claim its head key
				// so a shifted dynamic "inline_policy" cannot double-count to satisfy a deleted unresolved block.
				for _, sk := range subKeys {
					bSub := bBlk.rolePolicies[sk]
					if bSub.isUnresolvedDynKey {
						unresolvedDynKeys = append(unresolvedDynKeys, sk)
						continue
					}
					hSub, subExists := hBlk.rolePolicies[sk]
					if !subExists {
						unmatchedKeys = append(unmatchedKeys, sk)
						continue
					}
					claimedHeadKeys[sk] = true
					if bSub.hasContent && !hSub.hasContent {
						return fmt.Sprintf("%s stripped IAM policy statements from %s instead of applying least privilege during remediation", rel, sk)
					}
					subAffected := (baseHasLocalsBudget && bSub.hasContent) || hasBaseAccessFindingInRange(basePosture.Findings, bSub.startLine, bSub.endLine)
					needsPositive := subAffected || bSub.hasPositiveAccess || tfSubPolicyNeedsReferencedDocPositive(bSub.referencedIAMPolicyDocs, baseBlocks, basePosture.Findings)
					if needsPositive && !hSub.hasPositiveAccess && !tfReferencesStrictIAMPolicyDocNames(headBlocks, hSub.referencedIAMPolicyDocs) {
						return fmt.Sprintf("%s failed to establish positive least-privilege IAM posture on %s during remediation", rel, sk)
					}
				}
				// Pass 2a: match whole-block unresolved base dynamic_inline_policy[i] entries and
				// static-keyed dynamic_inline_policy[i][k] entries whose content.name was resolved in head,
				// only against UNCLAIMED head items.
				for _, sk := range unmatchedKeys {
					bSub := bBlk.rolePolicies[sk]
					subAffected := (baseHasLocalsBudget && bSub.hasContent) || hasBaseAccessFindingInRange(basePosture.Findings, bSub.startLine, bSub.endLine)
					needsPositive := subAffected || bSub.hasPositiveAccess || tfSubPolicyNeedsReferencedDocPositive(bSub.referencedIAMPolicyDocs, baseBlocks, basePosture.Findings)
					if bSub.hasUnresolvedDynName {
						matched := false
						var matchedItem tfIAMSubPolicyInfo
						for _, item := range hBlk.resolvedDynInlineItems[bSub.dynGroupKey] {
							if item.dynItemKey != bSub.dynItemKey || claimedHeadKeys[item.key] {
								continue
							}
							if cur, ok := hBlk.rolePolicies[item.key]; ok {
								item = cur
							}
							matchedItem = item
							matched = true
							break
						}
						if !matched && bSub.dynItemKey != "" {
							staticKey := addr + ".inline_policy." + bSub.dynItemKey
							if hSub, ok := hBlk.rolePolicies[staticKey]; ok && !claimedHeadKeys[staticKey] {
								matchedItem = hSub
								matched = true
							}
						}
						if !matched {
							return fmt.Sprintf("%s deleted IAM policy %s during remediation", rel, sk)
						}
						claimedHeadKeys[matchedItem.key] = true
						if bSub.hasContent && !matchedItem.hasContent {
							return fmt.Sprintf("%s stripped IAM policy statements from %s instead of applying least privilege during remediation", rel, sk)
						}
						if needsPositive && !matchedItem.hasPositiveAccess && !tfReferencesStrictIAMPolicyDocNames(headBlocks, matchedItem.referencedIAMPolicyDocs) {
							return fmt.Sprintf("%s failed to establish positive least-privilege IAM posture on %s during remediation", rel, sk)
						}
						continue
					}
					resolvedItems, hasResolved := hBlk.resolvedDynInlineItems[sk]
					if !hasResolved || len(resolvedItems) == 0 {
						return fmt.Sprintf("%s deleted IAM policy %s during remediation", rel, sk)
					}
					for _, item := range resolvedItems {
						if claimedHeadKeys[item.key] {
							return fmt.Sprintf("%s deleted IAM policy %s during remediation", rel, sk)
						}
					}
					for _, item := range resolvedItems {
						if cur, ok := hBlk.rolePolicies[item.key]; ok {
							item = cur
						}
						claimedHeadKeys[item.key] = true
						if bSub.hasContent && !item.hasContent {
							return fmt.Sprintf("%s stripped IAM policy statements from %s instead of applying least privilege during remediation", rel, sk)
						}
						if needsPositive && !item.hasPositiveAccess && !tfReferencesStrictIAMPolicyDocNames(headBlocks, item.referencedIAMPolicyDocs) {
							return fmt.Sprintf("%s failed to establish positive least-privilege IAM posture on %s during remediation", rel, sk)
						}
					}
				}
				// Pass 2b: match per-item unresolved dynamic_inline_policy entries to either an exact unclaimed
				// unresolved head entry (if cleanly preserved) or one unclaimed strict resolved head item.
				for _, sk := range unresolvedDynKeys {
					bSub := bBlk.rolePolicies[sk]
					subAffected := (baseHasLocalsBudget && bSub.hasContent) || hasBaseAccessFindingInRange(basePosture.Findings, bSub.startLine, bSub.endLine)
					needsPositive := subAffected || bSub.hasPositiveAccess || tfSubPolicyNeedsReferencedDocPositive(bSub.referencedIAMPolicyDocs, baseBlocks, basePosture.Findings)
					if hSub, ok := hBlk.rolePolicies[sk]; ok && hSub.isUnresolvedDynKey && !claimedHeadKeys[sk] {
						claimedHeadKeys[sk] = true
						if bSub.hasContent && !hSub.hasContent {
							return fmt.Sprintf("%s stripped IAM policy statements from %s instead of applying least privilege during remediation", rel, sk)
						}
						if needsPositive && !hSub.hasPositiveAccess && !tfReferencesStrictIAMPolicyDocNames(headBlocks, hSub.referencedIAMPolicyDocs) {
							return fmt.Sprintf("%s failed to establish positive least-privilege IAM posture on %s during remediation", rel, sk)
						}
						continue
					}
					resolvedItems := hBlk.resolvedDynInlineItems[bSub.dynGroupKey]
					matchedKey := ""
					sawUnclaimed := false
					sawMissingContent := false
					for _, item := range resolvedItems {
						if claimedHeadKeys[item.key] {
							continue
						}
						if cur, ok := hBlk.rolePolicies[item.key]; ok {
							item = cur
						}
						sawUnclaimed = true
						if bSub.hasContent && !item.hasContent {
							sawMissingContent = true
							continue
						}
						if needsPositive && !item.hasPositiveAccess && !tfReferencesStrictIAMPolicyDocNames(headBlocks, item.referencedIAMPolicyDocs) {
							continue
						}
						matchedKey = item.key
						break
					}
					if matchedKey != "" {
						claimedHeadKeys[matchedKey] = true
						continue
					}
					if !sawUnclaimed {
						return fmt.Sprintf("%s deleted IAM policy %s during remediation", rel, sk)
					}
					if sawMissingContent {
						return fmt.Sprintf("%s stripped IAM policy statements from %s instead of applying least privilege during remediation", rel, sk)
					}
					return fmt.Sprintf("%s failed to establish positive least-privilege IAM posture on %s during remediation", rel, sk)
				}
			}
			if bBlk.hasIAMPolicyContent && !hBlk.hasIAMPolicyContent {
				return fmt.Sprintf("%s stripped IAM policy statements from Terraform %s instead of applying least privilege during remediation", rel, addr)
			}
			if !hBlk.hasPositiveAccess {
				switch {
				case bBlk.resType == "aws_security_group" && tfHasNewPositiveStandaloneIngressForSG(baseBlocks, headBlocks, bBlk.resName):
					// Refactored inline ingress into a strictly restricted standalone SG rule in the same file.
				case bBlk.hasIAMPolicyContent && tfReferencesStrictIAMPolicyDoc(headBlocks, hBlk):
					// Refactored inline IAM JSON into a strictly scoped data.aws_iam_policy_document in the same file.
				case gcpResolvedEgress:
					// Egress firewall whose `direction` was unresolved under localsBudgetExceeded and now
					// statically resolves to EGRESS while remaining enabled with `allow` blocks.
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

type cfnIAMSubPolicyInfo struct {
	key                  string
	hasContent           bool
	hadAccessFinding     bool
	hasPositiveAccess    bool
	isConditionalNoValue bool
	isConditionalBranch  bool
	hasUnresolvedDoc     bool
	hasOpaqueDoc         bool
}

type cfnResInfo struct {
	logicalID             string
	resType               string
	hasCondition          bool
	isInternalLB          bool
	hadWAFFinding         bool
	hadAccessFind         bool
	hadAPIFind            bool
	hasAnyTargeted        bool
	hasPositiveWAF        bool
	hasPositiveAccess     bool
	hasPositiveAPI        bool
	subPolicies           map[string]cfnIAMSubPolicyInfo
	policyBranchSlots     [][]map[string]bool
	positionalPolicyCount int
	unresolvedPolicyCount int
	maxBranchUnresolved   int
	minBranchUnresolved   int
	ifBudgetExceeded      bool
}

func extractCFNHardeningResources(rel string, docs []*yaml.Node, ruleSet map[model.RuleID]bool, pol policy.Policy) map[cfnResKey]cfnResInfo {
	out := make(map[cfnResKey]cfnResInfo)
	emptyExempts := newFileExemptionCache(nil)

	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		ifVisits := 0
		docAllowPositive := !yamlNodeHasDuplicateKeys(root)
		resNode := yamlMappingValue(root, "Resources")
		if resNode == nil || resNode.Kind != yaml.MappingNode {
			continue
		}
		condEval := newCFNYAMLEval(root, &ifVisits)
		// Collect all top-level Conditions, Mappings, and Parameters entries preserving duplicate keys.
		var forwardedSections []*yaml.Node
		for idx := 0; idx+1 < len(root.Content); idx += 2 {
			k := resolveYAMLAlias(root.Content[idx])
			if k == nil || k.Kind != yaml.ScalarNode {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(k.Value)) {
			case "conditions", "mappings", "parameters":
				forwardedSections = append(forwardedSections, root.Content[idx], root.Content[idx+1])
			}
		}

		// Collect WAF associations, WebACLs, and all in-template resource types so isolated
		// evaluation preserves same-doc WAF protection, catches decoy WebACLs, and rejects
		// non-WAF in-template resource references (e.g. !GetAtt LogsBucket.Arn).
		var wafSupportIndices []int
		docResourceTypes := make(map[string]string, len(resNode.Content)/2)
		for i := 0; i+1 < len(resNode.Content); i += 2 {
			rk := resolveYAMLAlias(resNode.Content[i])
			rb := resolveYAMLAlias(resNode.Content[i+1])
			if tv, ok := yamlPlainStringScalar(yamlMappingValue(rb, "Type")); ok {
				if rk != nil && rk.Kind == yaml.ScalarNode {
					if id := strings.TrimSpace(rk.Value); id != "" {
						docResourceTypes[strings.ToLower(id)] = strings.TrimSpace(tv)
					}
				}
				if strings.EqualFold(tv, "AWS::WAFv2::WebACLAssociation") || strings.EqualFold(tv, "AWS::WAFv2::WebACL") {
					wafSupportIndices = append(wafSupportIndices, i)
				}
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

			// Evaluate this individual resource in isolation (preserving doc Conditions, Mappings, Parameters, same-doc WAF associations, WebACLs, and resource types).
			synthResContent := make([]*yaml.Node, 0, 2+2*len(wafSupportIndices))
			synthResContent = append(synthResContent, resNode.Content[i], resNode.Content[i+1])
			for _, supIdx := range wafSupportIndices {
				if supIdx == i {
					continue
				}
				synthResContent = append(synthResContent, resNode.Content[supIdx], resNode.Content[supIdx+1])
			}
			synthResMap := &yaml.Node{Kind: yaml.MappingNode, Content: synthResContent}
			synthRootContent := make([]*yaml.Node, 0, 2+len(forwardedSections))
			synthRootContent = append(synthRootContent,
				&yaml.Node{Kind: yaml.ScalarNode, Value: "Resources"},
				synthResMap,
			)
			synthRootContent = append(synthRootContent, forwardedSections...)
			synthDoc := &yaml.Node{
				Kind:    yaml.DocumentNode,
				Content: []*yaml.Node{{Kind: yaml.MappingNode, Content: synthRootContent}},
			}
			var tmpFP model.FilePosture
			if ruleSet[policy.RuleHardeningWAF] {
				scanCFNYAMLEdgeHardeningWithResourceTypes(rel, []*yaml.Node{synthDoc}, docResourceTypes, emptyExempts, &tmpFP, false)
			}
			if ruleSet[policy.RuleHardeningAccess] {
				scanCFNYAMLAccessHardening(rel, []*yaml.Node{synthDoc}, pol, emptyExempts, &tmpFP, false)
			}
			if ruleSet[policy.RuleHardeningAPISchema] {
				scanCFNYAMLAPIHardening(rel, []*yaml.Node{synthDoc}, emptyExempts, &tmpFP, false)
			}

			var subPolicies map[string]cfnIAMSubPolicyInfo
			var policyBranchSlots [][]map[string]bool
			positionalPolicyCount := 0
			unresolvedPolicyCount := 0
			maxBranchUnresolved := 0
			minBranchUnresolved := 0
			ifBudgetExceeded := false
			if ruleSet[policy.RuleHardeningAccess] && props != nil &&
				(strings.EqualFold(typeVal, "AWS::IAM::Role") ||
					strings.EqualFold(typeVal, "AWS::IAM::User") ||
					strings.EqualFold(typeVal, "AWS::IAM::Group")) {
				subPolicies = make(map[string]cfnIAMSubPolicyInfo)
				ifBudgetExceeded = ifVisits > maxScannerYAMLNodeVisits
				condState := evalCFNYAMLResourceConditionWithEval(resBody, condEval)
				if ifVisits > maxScannerYAMLNodeVisits {
					ifBudgetExceeded = true
				}
				resAllowPositive := docAllowPositive && !ifBudgetExceeded && cfnCondAllowsPositive(condState)
				parentLine := maxLine(resBody.Line, resKeyNode.Line)

				if assume := yamlMappingValue(props, "AssumeRolePolicyDocument"); assume != nil {
					assumeBranches, assumeResolved, assumeNoVal, assumeInv := expandCFNYAMLIfNodesDetailed(root, assume, make(map[*yaml.Node]bool), 0, &ifVisits, condEval)
					if ifVisits > maxScannerYAMLNodeVisits {
						ifBudgetExceeded = true
					}
					var subFP model.FilePosture
					_, assumeUnres, assumeOpaque := evalCFNYAMLIAMPolicyNodeDetailed(rel, resName+".AssumeRolePolicyDocument", parentLine, root, assume, pol, emptyExempts, &subFP, false, resAllowPositive, &ifVisits, condEval)
					if ifVisits > maxScannerYAMLNodeVisits {
						ifBudgetExceeded = true
					}
					subPolicies["AssumeRolePolicyDocument"] = cfnIAMSubPolicyInfo{
						key:                  "AssumeRolePolicyDocument",
						hasContent:           yamlHasNonEmptyValue(assume) && !cfnYAMLAccessIsNoValue(assume),
						hadAccessFinding:     len(subFP.Findings) > 0 || subFP.Hardening.HasWeakAccessControl,
						hasPositiveAccess:    resAllowPositive && !assumeUnres && !assumeOpaque && !assumeInv && !assumeNoVal && subFP.Hardening.HasStrictAuthOrMTLS && !subFP.Hardening.HasWeakAccessControl && len(subFP.Findings) == 0,
						isConditionalNoValue: assumeNoVal,
						isConditionalBranch:  assumeNoVal || (!assumeResolved && len(assumeBranches) > 1),
						hasUnresolvedDoc:     assumeUnres || assumeInv || assumeNoVal,
						hasOpaqueDoc:         assumeOpaque || assumeInv || assumeNoVal,
					}
				}
				if pols := yamlMappingValue(props, "Policies"); pols != nil {
					polLists, polListsResolved, polListsHasNoValue := expandCFNYAMLIfNodesWithEval(root, pols, make(map[*yaml.Node]bool), 0, &ifVisits, condEval)
					if ifVisits > maxScannerYAMLNodeVisits {
						ifBudgetExceeded = true
					}
					unresolvedTopBranches := 0
					if (!polListsResolved && len(polLists) == 0) || ifBudgetExceeded {
						unresolvedTopBranches = 1
					}
					polsSubPolicies := make(map[string]cfnIAMSubPolicyInfo)
					polsKeyBranchCount := make(map[string]int)
					polListsHasEmpty := false
					hasAnyBranchCount := false
					recordBranchUnresolved := func(branchMaxUnres, branchMinUnres int) {
						if !hasAnyBranchCount {
							maxBranchUnresolved = branchMaxUnres
							minBranchUnresolved = branchMinUnres
							hasAnyBranchCount = true
							return
						}
						if branchMaxUnres > maxBranchUnresolved {
							maxBranchUnresolved = branchMaxUnres
						}
						if branchMinUnres < minBranchUnresolved {
							minBranchUnresolved = branchMinUnres
						}
					}
					if polListsHasNoValue {
						recordBranchUnresolved(0, 0)
					}
					for listIdx, polListNode := range polLists {
						if ifVisits > maxScannerYAMLNodeVisits {
							ifBudgetExceeded = true
							unresolvedTopBranches++
							recordBranchUnresolved(1, 1)
							break
						}
						polListNode = resolveYAMLAlias(polListNode)
						if polListNode == nil || polListNode.Kind != yaml.SequenceNode || isCFNIntrinsicTag(polListNode.Tag) {
							unresolvedTopBranches++
							recordBranchUnresolved(1, 1)
							continue
						}
						if len(polListNode.Content) == 0 {
							polListsHasEmpty = true
						}
						listSubPolicies := make(map[string]cfnIAMSubPolicyInfo)
						listSlots := make([]map[string]bool, 0, len(polListNode.Content))
						listPositionalCount := 0
						listUnresolvedCount := 0
						listMaxUnresolvedSlots := 0
						listMinUnresolvedSlots := 0
						for idx, elem := range polListNode.Content {
							if ifVisits > maxScannerYAMLNodeVisits {
								ifBudgetExceeded = true
								listUnresolvedCount++
								listMaxUnresolvedSlots++
								listMinUnresolvedSlots++
								break
							}
							entries, entryResolved, entryHasNoValue := expandCFNYAMLIfNodesWithEval(root, elem, make(map[*yaml.Node]bool), 1, &ifVisits, condEval)
							if ifVisits > maxScannerYAMLNodeVisits {
								ifBudgetExceeded = true
								listUnresolvedCount++
								listMaxUnresolvedSlots++
								listMinUnresolvedSlots++
								break
							}
							slotSubPolicies := make(map[string]cfnIAMSubPolicyInfo)
							slotKeyBranchCount := make(map[string]int)
							slotHasPositional := false
							slotUnresolvedCount := 0
							if !entryResolved && len(entries) == 0 {
								slotUnresolvedCount = 1
							}
							for eIdx, entry := range entries {
								pm := resolveYAMLAlias(entry)
								if pm == nil || pm.Kind != yaml.MappingNode || isCFNIntrinsicTag(pm.Tag) || isCFNIntrinsicMapNode(pm) {
									slotUnresolvedCount++
									continue
								}
								subKey := fmt.Sprintf("Policies[%d]", idx)
								if pn, okPN := yamlPlainStringScalar(yamlMappingValue(pm, "PolicyName")); okPN && strings.TrimSpace(pn) != "" {
									subKey = "Policies." + strings.TrimSpace(pn)
								} else {
									slotHasPositional = true
								}
								slotKeyBranchCount[subKey]++
								entryLabel := fmt.Sprintf("%s.Policies[%d]", resName, idx)
								if len(polLists) > 1 {
									entryLabel = fmt.Sprintf("%s.Policies#b%d[%d]", resName, listIdx, idx)
								}
								if len(entries) > 1 {
									entryLabel = fmt.Sprintf("%s#b%d", entryLabel, eIdx)
								}
								pdoc := yamlMappingValue(pm, "PolicyDocument")
								var subFP model.FilePosture
								entryAllowPos := resAllowPositive
								_, pdocUnres, pdocOpaque := evalCFNYAMLIAMPolicyNodeDetailed(rel, entryLabel, maxLine(pm.Line, parentLine), root, pdoc, pol, emptyExempts, &subFP, false, entryAllowPos, &ifVisits, condEval)
								if ifVisits > maxScannerYAMLNodeVisits {
									ifBudgetExceeded = true
									slotUnresolvedCount++
									break
								}
								subInfo := cfnIAMSubPolicyInfo{
									key:                  subKey,
									hasContent:           yamlHasNonEmptyValue(pdoc) && !cfnYAMLAccessIsNoValue(pdoc),
									hadAccessFinding:     len(subFP.Findings) > 0 || subFP.Hardening.HasWeakAccessControl,
									hasPositiveAccess:    entryAllowPos && !pdocUnres && !pdocOpaque && subFP.Hardening.HasStrictAuthOrMTLS && !subFP.Hardening.HasWeakAccessControl && len(subFP.Findings) == 0,
									isConditionalNoValue: polListsHasNoValue || entryHasNoValue,
									hasUnresolvedDoc:     pdocUnres,
									hasOpaqueDoc:         pdocOpaque,
								}
								if existing, dup := slotSubPolicies[subKey]; dup {
									// Mutually exclusive !If branches sharing a key combine conservatively:
									// positive posture requires every branch to be strictly least-privilege.
									subInfo.hasContent = existing.hasContent || subInfo.hasContent
									subInfo.hadAccessFinding = existing.hadAccessFinding || subInfo.hadAccessFinding
									subInfo.hasPositiveAccess = existing.hasPositiveAccess && subInfo.hasPositiveAccess
									subInfo.isConditionalNoValue = existing.isConditionalNoValue || subInfo.isConditionalNoValue
									subInfo.isConditionalBranch = existing.isConditionalBranch || subInfo.isConditionalBranch
									subInfo.hasUnresolvedDoc = existing.hasUnresolvedDoc || subInfo.hasUnresolvedDoc
									subInfo.hasOpaqueDoc = existing.hasOpaqueDoc || subInfo.hasOpaqueDoc
								}
								slotSubPolicies[subKey] = subInfo
							}
							for subKey, subInfo := range slotSubPolicies {
								if slotUnresolvedCount > 0 {
									subInfo.hasPositiveAccess = false
								}
								if entryHasNoValue || (len(entries) > 1 && slotKeyBranchCount[subKey] < len(entries)) {
									subInfo.isConditionalBranch = true
								}
								slotSubPolicies[subKey] = subInfo
							}
							if len(slotSubPolicies) > 0 {
								slotKeys := make(map[string]bool, len(slotSubPolicies))
								for subKey := range slotSubPolicies {
									slotKeys[subKey] = true
								}
								listSlots = append(listSlots, slotKeys)
							}
							for subKey, subInfo := range slotSubPolicies {
								if existing, dup := listSubPolicies[subKey]; dup {
									// Duplicate PolicyName within the same concrete Policies list fails closed.
									subInfo.hasContent = existing.hasContent || subInfo.hasContent
									subInfo.hadAccessFinding = existing.hadAccessFinding || subInfo.hadAccessFinding
									subInfo.hasPositiveAccess = false
									subInfo.isConditionalNoValue = existing.isConditionalNoValue || subInfo.isConditionalNoValue
									subInfo.isConditionalBranch = existing.isConditionalBranch || subInfo.isConditionalBranch
									subInfo.hasUnresolvedDoc = existing.hasUnresolvedDoc || subInfo.hasUnresolvedDoc
									subInfo.hasOpaqueDoc = existing.hasOpaqueDoc || subInfo.hasOpaqueDoc
								}
								listSubPolicies[subKey] = subInfo
							}
							if slotHasPositional {
								listPositionalCount++
							}
							if slotUnresolvedCount > 0 {
								listMaxUnresolvedSlots++
								if len(slotSubPolicies) == 0 && !entryHasNoValue {
									listMinUnresolvedSlots++
								}
							}
							listUnresolvedCount += slotUnresolvedCount
						}
						policyBranchSlots = append(policyBranchSlots, listSlots)
						recordBranchUnresolved(listMaxUnresolvedSlots, listMinUnresolvedSlots)
						for subKey, subInfo := range listSubPolicies {
							polsKeyBranchCount[subKey]++
							if existing, dup := polsSubPolicies[subKey]; dup {
								// Mutually exclusive top-level !If Policies lists sharing a key:
								// positive posture requires every branch to be strictly least-privilege.
								subInfo.hasContent = existing.hasContent || subInfo.hasContent
								subInfo.hadAccessFinding = existing.hadAccessFinding || subInfo.hadAccessFinding
								subInfo.hasPositiveAccess = existing.hasPositiveAccess && subInfo.hasPositiveAccess
								subInfo.isConditionalNoValue = existing.isConditionalNoValue || subInfo.isConditionalNoValue
								subInfo.isConditionalBranch = existing.isConditionalBranch || subInfo.isConditionalBranch
								subInfo.hasUnresolvedDoc = existing.hasUnresolvedDoc || subInfo.hasUnresolvedDoc
								subInfo.hasOpaqueDoc = existing.hasOpaqueDoc || subInfo.hasOpaqueDoc
							}
							polsSubPolicies[subKey] = subInfo
						}
						if listPositionalCount > positionalPolicyCount {
							positionalPolicyCount = listPositionalCount
						}
						unresolvedPolicyCount += listUnresolvedCount
					}
					if !hasAnyBranchCount && unresolvedTopBranches > 0 {
						maxBranchUnresolved = 1
						minBranchUnresolved = 1
					}
					for subKey, subInfo := range polsSubPolicies {
						if unresolvedTopBranches > 0 {
							subInfo.hasPositiveAccess = false
						}
						if polListsHasEmpty {
							subInfo.isConditionalNoValue = true
						}
						if len(polLists) > 1 && polsKeyBranchCount[subKey] < len(polLists) {
							subInfo.isConditionalBranch = true
						}
						subInfo.isConditionalBranch = subInfo.isConditionalBranch || subInfo.isConditionalNoValue
						subPolicies[subKey] = subInfo
					}
					unresolvedPolicyCount += unresolvedTopBranches
				}
			}

			info := cfnResInfo{
				logicalID:             resName,
				resType:               typeVal,
				hasCondition:          yamlMappingValue(resBody, "Condition") != nil,
				isInternalLB:          isInternalLB,
				hasPositiveWAF:        docAllowPositive && tmpFP.Hardening.HasWAFOrRateLimit,
				hasPositiveAccess:     docAllowPositive && tmpFP.Hardening.HasStrictAuthOrMTLS,
				hasPositiveAPI:        docAllowPositive && tmpFP.Hardening.HasStrictAPISchema,
				subPolicies:           subPolicies,
				policyBranchSlots:     policyBranchSlots,
				positionalPolicyCount: positionalPolicyCount,
				unresolvedPolicyCount: unresolvedPolicyCount,
				maxBranchUnresolved:   maxBranchUnresolved,
				minBranchUnresolved:   minBranchUnresolved,
				ifBudgetExceeded:      ifBudgetExceeded,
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

func verifyCFNHardeningIdentity(rel string, baseDocs, headDocs []*yaml.Node, ruleSet map[model.RuleID]bool, pol policy.Policy) string {
	baseRes := extractCFNHardeningResources(rel, baseDocs, ruleSet, pol)
	if len(baseRes) == 0 {
		return ""
	}
	headRes := extractCFNHardeningResources(rel, headDocs, ruleSet, pol)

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
		if bInfo.hadAccessFind {
			if hInfo.ifBudgetExceeded {
				return fmt.Sprintf("%s exceeded CloudFormation !If expansion budget on resource %s during remediation", rel, bInfo.logicalID)
			}
			if hInfo.unresolvedPolicyCount > 0 {
				return fmt.Sprintf("%s retains or introduces unresolved CloudFormation IAM policy entry on %s during remediation", rel, bInfo.logicalID)
			}
			if hInfo.positionalPolicyCount < bInfo.positionalPolicyCount {
				return fmt.Sprintf("%s deleted positional CloudFormation IAM policy entry from %s during remediation (%d base vs %d head)", rel, bInfo.logicalID, bInfo.positionalPolicyCount, hInfo.positionalPolicyCount)
			}
			if bInfo.unresolvedPolicyCount > 0 {
				maxBranchNewStrict := 0
				minBranchNewStrict := 0
				for bIdx, slots := range hInfo.policyBranchSlots {
					branchNewStrict := 0
					for _, slotKeys := range slots {
						slotHasNewStrict := false
						for sk := range slotKeys {
							if sk == "AssumeRolePolicyDocument" {
								continue
							}
							if _, existedInBase := bInfo.subPolicies[sk]; existedInBase {
								continue
							}
							if hSub, ok := hInfo.subPolicies[sk]; ok && hSub.hasPositiveAccess && !hSub.isConditionalNoValue {
								slotHasNewStrict = true
								break
							}
						}
						if slotHasNewStrict {
							branchNewStrict++
						}
					}
					if bIdx == 0 || branchNewStrict > maxBranchNewStrict {
						maxBranchNewStrict = branchNewStrict
					}
					if bIdx == 0 || branchNewStrict < minBranchNewStrict {
						minBranchNewStrict = branchNewStrict
					}
				}
				reqMax := bInfo.maxBranchUnresolved
				if reqMax == 0 {
					reqMax = 1
				}
				if len(hInfo.policyBranchSlots) == 0 || maxBranchNewStrict < reqMax || minBranchNewStrict < bInfo.minBranchUnresolved {
					return fmt.Sprintf("%s deleted conditional or unresolved CloudFormation IAM policy entry from %s during remediation", rel, bInfo.logicalID)
				}
			}
			if len(bInfo.subPolicies) > 0 {
				subKeys := make([]string, 0, len(bInfo.subPolicies))
				for sk := range bInfo.subPolicies {
					subKeys = append(subKeys, sk)
				}
				sort.Strings(subKeys)
				for _, sk := range subKeys {
					bSub := bInfo.subPolicies[sk]
					hSub, subExists := hInfo.subPolicies[sk]
					if !subExists {
						return fmt.Sprintf("%s deleted CloudFormation IAM policy %s.%s during remediation", rel, bInfo.logicalID, sk)
					}
					if !bSub.isConditionalNoValue && hSub.isConditionalNoValue {
						return fmt.Sprintf("%s gated previously unconditional CloudFormation IAM policy %s.%s behind AWS::NoValue during remediation", rel, bInfo.logicalID, sk)
					}
					if !bSub.isConditionalBranch && hSub.isConditionalBranch {
						return fmt.Sprintf("%s gated previously unconditional CloudFormation IAM policy %s.%s behind conditional !If branch during remediation", rel, bInfo.logicalID, sk)
					}
					if bSub.hasContent && !hSub.hasContent {
						return fmt.Sprintf("%s stripped CloudFormation IAM policy document from %s.%s instead of applying least privilege during remediation", rel, bInfo.logicalID, sk)
					}
					if (bSub.hadAccessFinding || bSub.hasPositiveAccess) && !hSub.hasPositiveAccess {
						return fmt.Sprintf("%s failed to establish positive least-privilege IAM posture on CloudFormation %s.%s during remediation", rel, bInfo.logicalID, sk)
					}
				}
			}
			if len(hInfo.subPolicies) > 0 {
				headSubKeys := make([]string, 0, len(hInfo.subPolicies))
				for sk := range hInfo.subPolicies {
					headSubKeys = append(headSubKeys, sk)
				}
				sort.Strings(headSubKeys)
				for _, sk := range headSubKeys {
					hSub := hInfo.subPolicies[sk]
					bSub, existedInBase := bInfo.subPolicies[sk]
					if hSub.hasUnresolvedDoc && (!existedInBase || !bSub.hasUnresolvedDoc) {
						return fmt.Sprintf("%s introduced unresolved CloudFormation IAM PolicyDocument on %s.%s during remediation", rel, bInfo.logicalID, sk)
					}
					if hSub.hasOpaqueDoc && (!existedInBase || !bSub.hasOpaqueDoc) {
						return fmt.Sprintf("%s introduced opaque CloudFormation IAM PolicyDocument on %s.%s during remediation", rel, bInfo.logicalID, sk)
					}
				}
			}
			if !hInfo.hasPositiveAccess {
				return fmt.Sprintf("%s failed to establish positive access/ingress restriction on CloudFormation resource %s during remediation", rel, bInfo.logicalID)
			}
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

	if len(baseInv.unresolvedPaths) > 0 {
		upKeys := make([]openAPIUnresolvedPathKey, 0, len(baseInv.unresolvedPaths))
		for k := range baseInv.unresolvedPaths {
			upKeys = append(upKeys, k)
		}
		sort.Slice(upKeys, func(i, j int) bool {
			if upKeys[i].isOpenAPI3 != upKeys[j].isOpenAPI3 {
				return !upKeys[i].isOpenAPI3
			}
			return upKeys[i].path < upKeys[j].path
		})
		for _, upKey := range upKeys {
			baseUnresCount := baseInv.unresolvedPaths[upKey]
			if baseUnresCount <= 0 {
				continue
			}
			if headInv.unresolvedPaths[upKey] > 0 {
				return fmt.Sprintf("%s still has unresolved `$ref` on OpenAPI path %q after remediation", rel, upKey.path)
			}
			if headInv.pathDocCounts[upKey] < baseInv.pathDocCounts[upKey] {
				return fmt.Sprintf("%s dropped OpenAPI path %q instead of resolving its `$ref` during remediation", rel, upKey.path)
			}
			baseOpsAtPath := 0
			for k, bOp := range baseInv.ops {
				if k.isOpenAPI3 == upKey.isOpenAPI3 && k.path == upKey.path {
					baseOpsAtPath += max(1, bOp.opCount)
				}
			}
			headOpsAtPath := 0
			for k, hOp := range headInv.ops {
				if k.isOpenAPI3 == upKey.isOpenAPI3 && k.path == upKey.path {
					headOpsAtPath += max(1, hOp.opCount)
				}
			}
			if headOpsAtPath < baseOpsAtPath+baseUnresCount {
				return fmt.Sprintf("%s dropped OpenAPI path %q instead of resolving its `$ref` during remediation", rel, upKey.path)
			}
		}
	}

	opKeys := make([]openAPIOpKey, 0, len(baseInv.ops))
	for k := range baseInv.ops {
		opKeys = append(opKeys, k)
	}
	sort.Slice(opKeys, func(i, j int) bool {
		if opKeys[i].isOpenAPI3 != opKeys[j].isOpenAPI3 {
			return !opKeys[i].isOpenAPI3
		}
		if opKeys[i].path != opKeys[j].path {
			return opKeys[i].path < opKeys[j].path
		}
		return opKeys[i].method < opKeys[j].method
	})

	hasPositiveCount := func(m map[string]int) bool {
		for _, c := range m {
			if c > 0 {
				return true
			}
		}
		return false
	}
	sortedPositiveCountKeys := func(m map[string]int) []string {
		keys := make([]string, 0, len(m))
		for k, c := range m {
			if c > 0 {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		return keys
	}

	type activeOpMeta struct {
		key                openAPIOpKey
		opLabel            string
		bOp                *openAPIOpInventory
		hOp                *openAPIOpInventory
		baseUnresolvedBody int
		baseUnresolvedPar  int
		baseHasWeakParams  bool
	}
	var activeOps []activeOpMeta

	for _, k := range opKeys {
		bOp := baseInv.ops[k]
		opIsOA3 := k.isOpenAPI3
		baseHasAnyBody := false
		for _, doc := range bOp.docProfiles {
			if doc.hasBody || doc.pathSwaggerBodies > 0 || doc.opSwaggerBodies > 0 {
				baseHasAnyBody = true
				break
			}
		}
		baseHasStrictBody := (opIsOA3 && len(bOp.mediaTypesWithSchema) > 0 && !bOp.hasBodyFinding) ||
			(!opIsOA3 && bOp.swaggerBodySchemas > 0 && !bOp.hasBodyFinding)
		baseUnresolvedBodies := bOp.unresolvedBodyCount
		baseUnresolvedParams := bOp.unresolvedParamCount
		baseHasWeakParams := hasPositiveCount(bOp.weakParamCounts)
		baseHasStrictParams := hasPositiveCount(bOp.strictParamCounts)
		if !bOp.hasAnyFinding && !baseInv.hasRootTransportFinding && !baseHasStrictBody && !baseHasAnyBody && !baseHasWeakParams && !baseHasStrictParams && baseUnresolvedParams == 0 && baseUnresolvedBodies == 0 {
			continue
		}
		opLabel := fmt.Sprintf("%s %s", strings.ToUpper(k.method), k.path)
		hOp, exists := headInv.ops[k]
		if !exists {
			if bOp.hasAnyFinding || baseInv.hasRootTransportFinding || baseHasWeakParams || baseUnresolvedParams > 0 || baseUnresolvedBodies > 0 {
				return fmt.Sprintf("%s dropped API operation %s during remediation", rel, opLabel)
			}
			if baseHasStrictBody || baseHasAnyBody {
				return fmt.Sprintf("%s dropped API operation %s with strict request body schema during remediation", rel, opLabel)
			}
			return fmt.Sprintf("%s dropped API operation %s with strict parameter schema during remediation", rel, opLabel)
		}
		baseOpCount := max(1, bOp.opCount)
		headOpCount := max(1, hOp.opCount)
		if headOpCount < baseOpCount {
			return fmt.Sprintf("%s dropped API operation %s during remediation (%d base vs %d head)", rel, opLabel, baseOpCount, headOpCount)
		}
		headUnresolvedBodies := hOp.unresolvedBodyCount
		headUnresolvedParams := hOp.unresolvedParamCount
		if bOp.hasBodyFinding || baseUnresolvedBodies > 0 {
			if opIsOA3 {
				for _, mt := range sortedMapKeys(bOp.weakMediaTypes) {
					reqCount := bOp.mediaTypeSchemaCounts[mt]
					if !hOp.mediaTypesWithSchema[mt] || hOp.weakMediaTypes[mt] || hOp.mediaTypeSchemaCounts[mt] < reqCount {
						return fmt.Sprintf("%s dropped request body schema (%s) on %s instead of constraining it during remediation", rel, mt, opLabel)
					}
				}
				for _, mt := range sortedPositiveCountKeys(bOp.mediaTypeSchemaCounts) {
					reqCount := bOp.mediaTypeSchemaCounts[mt]
					if !hOp.mediaTypesWithSchema[mt] || hOp.mediaTypeSchemaCounts[mt] < reqCount {
						if bOp.weakMediaTypes[mt] {
							return fmt.Sprintf("%s dropped request body schema (%s) on %s instead of constraining it during remediation", rel, mt, opLabel)
						}
						return fmt.Sprintf("%s dropped strict request body schema (%s) on %s during remediation", rel, mt, opLabel)
					}
				}
				if baseUnresolvedBodies > 0 {
					if headUnresolvedBodies > 0 {
						return fmt.Sprintf("%s still has unresolved request body on %s after remediation", rel, opLabel)
					}
					newStrictMediaSchemas := 0
					for _, mt := range sortedPositiveCountKeys(hOp.mediaTypeSchemaCounts) {
						if hOp.weakMediaTypes[mt] {
							continue
						}
						hCount := hOp.mediaTypeSchemaCounts[mt]
						bReq := bOp.mediaTypeSchemaCounts[mt]
						if hCount > bReq {
							newStrictMediaSchemas += hCount - bReq
						}
					}
					if newStrictMediaSchemas < baseUnresolvedBodies {
						return fmt.Sprintf("%s dropped request body schema on %s instead of resolving and constraining it during remediation", rel, opLabel)
					}
				}
			} else if hOp.swaggerBodySchemas == 0 || hOp.swaggerBodySchemas < bOp.swaggerBodySchemas {
				return fmt.Sprintf("%s dropped body parameter schema on %s instead of constraining it during remediation", rel, opLabel)
			}
		} else if baseHasStrictBody {
			if opIsOA3 {
				for _, mt := range sortedPositiveCountKeys(bOp.mediaTypeSchemaCounts) {
					if !hOp.mediaTypesWithSchema[mt] || hOp.mediaTypeSchemaCounts[mt] < bOp.mediaTypeSchemaCounts[mt] {
						return fmt.Sprintf("%s dropped strict request body schema (%s) on %s during remediation", rel, mt, opLabel)
					}
				}
			} else if hOp.swaggerBodySchemas == 0 || hOp.swaggerBodySchemas < bOp.swaggerBodySchemas {
				return fmt.Sprintf("%s dropped strict body parameter schema on %s during remediation", rel, opLabel)
			}
		}
		for _, pk := range sortedPositiveCountKeys(bOp.strictParamCounts) {
			reqCount := bOp.strictParamCounts[pk] + bOp.weakParamCounts[pk]
			if hOp.weakParamCounts[pk] > 0 || hOp.strictParamCounts[pk] < reqCount {
				if bOp.weakParamCounts[pk] > 0 {
					return fmt.Sprintf("%s dropped or failed to constrain parameter %q on %s during remediation", rel, pk, opLabel)
				}
				return fmt.Sprintf("%s dropped strict parameter %q on %s during remediation", rel, pk, opLabel)
			}
		}
		if baseHasWeakParams {
			for _, pk := range sortedPositiveCountKeys(bOp.weakParamCounts) {
				reqCount := bOp.strictParamCounts[pk] + bOp.weakParamCounts[pk]
				if hOp.weakParamCounts[pk] > 0 || hOp.strictParamCounts[pk] < reqCount {
					return fmt.Sprintf("%s dropped or failed to constrain parameter %q on %s during remediation", rel, pk, opLabel)
				}
			}
			if hasPositiveCount(hOp.weakParamCounts) || headUnresolvedParams > 0 {
				return fmt.Sprintf("%s still has unconstrained parameter(s) on %s after remediation", rel, opLabel)
			}
		}
		if baseUnresolvedParams > 0 {
			if headUnresolvedParams > 0 || hasPositiveCount(hOp.weakParamCounts) {
				return fmt.Sprintf("%s still has unresolved or unconstrained parameter(s) on %s after remediation", rel, opLabel)
			}
		}
		activeOps = append(activeOps, activeOpMeta{
			key:                k,
			opLabel:            opLabel,
			bOp:                bOp,
			hOp:                hOp,
			baseUnresolvedBody: baseUnresolvedBodies,
			baseUnresolvedPar:  baseUnresolvedParams,
			baseHasWeakParams:  baseHasWeakParams,
		})
	}

	// Run document-level matching FIRST so uniquely assignable documents (e.g., 65+ docs each
	// carrying a unique `/ordersN` plus a shared `GET /health`) resolve cleanly without hitting
	// false ambiguity on the shared operation. A valid injective document assignment guarantees
	// per-operation coverage across every operation, server identity, parameter, body, and
	// unresolved path; genuinely ambiguous multi-document components remain capped at 64.
	if matched, capExceeded := openAPIDocsMatch(baseInv.docs, headInv.docs); !matched {
		if capExceeded {
			return fmt.Sprintf("%s exceeds multi-document OpenAPI verification limit (%d base vs %d head documents)", rel, len(baseInv.docs), len(headInv.docs))
		}
		if len(baseInv.docs) <= maxOpenAPIDocProfilesPerOp && len(headInv.docs) <= maxOpenAPIDocProfilesPerOp {
			diagWorkLeft := maxOpenAPIDiagMatchWork
			for _, ao := range activeOps {
				opMatched, opCap := openAPIDocProfilesMatchWithBudget(ao.bOp.docProfiles, ao.hOp.docProfiles, ao.key.isOpenAPI3, &diagWorkLeft)
				if opCap {
					break
				}
				if !opMatched {
					if ao.baseUnresolvedPar > 0 {
						return fmt.Sprintf("%s dropped or migrated parameter(s) on %s instead of resolving and constraining them in place during remediation", rel, ao.opLabel)
					}
					if ao.bOp.hasBodyFinding || ao.baseUnresolvedBody > 0 || ao.baseHasWeakParams {
						return fmt.Sprintf("%s dropped or migrated request body or parameter schema on %s instead of constraining it in place during remediation", rel, ao.opLabel)
					}
					return fmt.Sprintf("%s dropped or migrated strict request body or parameter schema on %s during remediation", rel, ao.opLabel)
				}
			}
		}
		return fmt.Sprintf("%s migrated or dropped OpenAPI/Swagger operations or contracts across documents during remediation", rel)
	}
	return ""
}

const (
	maxOpenAPIDocProfilesPerOp = 64
	maxOpenAPIDocMatchWork     = 250000
	maxOpenAPIDiagMatchWork    = 16384
)

type openAPIServerKey struct {
	isOpenAPI3 bool
	serverID   string
}

func openAPIServerIdentityCompatible(bServer, hServer string, isOpenAPI3 bool, bOwnerID int, baseServerOwners map[openAPIServerKey]map[int]bool) bool {
	if bServer == "" {
		if hServer == "" || (isOpenAPI3 && hServer == "rel:/") {
			return true
		}
		owners := baseServerOwners[openAPIServerKey{isOpenAPI3: isOpenAPI3, serverID: hServer}]
		for ownerID := range owners {
			if ownerID != bOwnerID {
				return false
			}
		}
		return true
	}
	if isOpenAPI3 && bServer == "rel:/" {
		return hServer == "rel:/" || hServer == ""
	}
	return hServer == bServer
}

func openAPIDocProfileCoversWithServers(bDoc, hDoc openAPIDocOpProfile, isOpenAPI3 bool, bOwnerID int, baseServerOwners map[openAPIServerKey]map[int]bool) bool {
	if !openAPIServerIdentityCompatible(bDoc.serverIdentity, hDoc.serverIdentity, isOpenAPI3, bOwnerID, baseServerOwners) {
		return false
	}
	bUnresParams := bDoc.pathUnresolvedParams + bDoc.opUnresolvedParams
	hUnresParams := hDoc.pathUnresolvedParams + hDoc.opUnresolvedParams
	bNeedsCleanBody := bDoc.hasBody || bDoc.hasBodyFinding || bDoc.unresolvedBodyCount > 0 || bDoc.pathSwaggerBodies > 0 || bDoc.opSwaggerBodies > 0 || bDoc.effectiveSwaggerBodies > 0
	bNeedsCleanParams := len(bDoc.strictParams) > 0 || len(bDoc.weakParams) > 0 || bUnresParams > 0
	if bNeedsCleanBody && (hDoc.hasBodyFinding || hDoc.unresolvedBodyCount > 0 || len(hDoc.weakMediaTypes) > 0) {
		return false
	}
	if bNeedsCleanParams && (hUnresParams > 0 || len(hDoc.weakParams) > 0) {
		return false
	}

	for pk := range bDoc.strictParams {
		if !hDoc.strictParams[pk] || hDoc.weakParams[pk] {
			return false
		}
	}
	for pk := range bDoc.weakParams {
		if !hDoc.strictParams[pk] || hDoc.weakParams[pk] {
			return false
		}
	}
	extraStrictParams := 0
	for pk := range hDoc.strictParams {
		if !hDoc.weakParams[pk] && !bDoc.strictParams[pk] && !bDoc.weakParams[pk] {
			extraStrictParams++
		}
	}

	if isOpenAPI3 {
		for mt := range bDoc.strictMediaTypes {
			if !hDoc.strictMediaTypes[mt] || hDoc.weakMediaTypes[mt] {
				return false
			}
		}
		for mt := range bDoc.weakMediaTypes {
			if !hDoc.strictMediaTypes[mt] || hDoc.weakMediaTypes[mt] {
				return false
			}
		}
		if bDoc.hasBody && (!hDoc.hasBody || hDoc.hasBodyFinding || len(hDoc.strictMediaTypes) == 0) {
			return false
		}
		if bDoc.unresolvedBodyCount > 0 {
			extraStrictMediaTypes := 0
			for mt := range hDoc.strictMediaTypes {
				if !hDoc.weakMediaTypes[mt] && !bDoc.strictMediaTypes[mt] && !bDoc.weakMediaTypes[mt] {
					extraStrictMediaTypes++
				}
			}
			if extraStrictMediaTypes < bDoc.unresolvedBodyCount {
				return false
			}
		}
		if bUnresParams > 0 && extraStrictParams < bUnresParams {
			return false
		}
		return true
	}

	bEffectiveBodies := bDoc.effectiveSwaggerBodies
	if bEffectiveBodies == 0 && (bDoc.pathSwaggerBodies > 0 || bDoc.opSwaggerBodies > 0) {
		bEffectiveBodies = max(bDoc.pathSwaggerBodies, bDoc.opSwaggerBodies)
	}
	hEffectiveBodies := hDoc.effectiveStrictSwaggerBodies
	if hEffectiveBodies == 0 && !hDoc.hasBodyFinding && (hDoc.strictPathSwaggerBodies > 0 || hDoc.strictOpSwaggerBodies > 0) {
		hEffectiveBodies = max(hDoc.strictPathSwaggerBodies, hDoc.strictOpSwaggerBodies)
	}
	if hDoc.hasBodyFinding {
		hEffectiveBodies = 0
	}
	if bEffectiveBodies > 0 && hEffectiveBodies < bEffectiveBodies {
		return false
	}
	if bDoc.opSwaggerBodies >= 2 && (hDoc.hasBodyFinding || hDoc.strictOpSwaggerBodies < bDoc.opSwaggerBodies) {
		return false
	}
	if bDoc.hasBody && (!hDoc.hasBody || hDoc.hasBodyFinding || hEffectiveBodies == 0) {
		return false
	}
	for bk := range bDoc.recoverableWeakBodyKeys {
		if hDoc.hasBodyFinding || !hDoc.strictSwaggerBodyKeys[bk] {
			return false
		}
	}
	if bUnresParams > 0 {
		if hDoc.hasBodyFinding {
			return false
		}
		extraEffectiveBodies := max(0, hEffectiveBodies-bEffectiveBodies)
		if extraStrictParams+extraEffectiveBodies < bUnresParams {
			return false
		}
	}
	return true
}

func openAPIBipartiteMatch(adj [][]int, nHead int) bool {
	matchHead := make([]int, nHead)
	for i := range matchHead {
		matchHead[i] = -1
	}
	var augment func(bi int, visited []bool) bool
	augment = func(bi int, visited []bool) bool {
		for _, hi := range adj[bi] {
			if visited[hi] {
				continue
			}
			visited[hi] = true
			if matchHead[hi] == -1 || augment(matchHead[hi], visited) {
				matchHead[hi] = bi
				return true
			}
		}
		return false
	}
	for bi := range adj {
		visited := make([]bool, nHead)
		if !augment(bi, visited) {
			return false
		}
	}
	return true
}

// openAPIMatchBipartiteComponents solves injective bipartite matching by iteratively peeling
// forced matches (base nodes with exactly 1 available head candidate) and then partitioning
// the remaining ambiguous subgraph into connected components. Each ambiguous component is
// capped at maxOpenAPIDocProfilesPerOp (64) on both sides so independent documents scale
// cleanly while large ambiguous components fail closed.
func openAPIMatchBipartiteComponents(adj [][]int, nHead int) (matched bool, capExceeded bool) {
	nBase := len(adj)
	if nBase == 0 {
		return true, false
	}
	revAdj := make([][]int, nHead)
	deg := make([]int, nBase)
	queue := make([]int, 0, nBase)
	for bi, hs := range adj {
		if len(hs) == 0 {
			return false, false
		}
		deg[bi] = len(hs)
		for _, hi := range hs {
			revAdj[hi] = append(revAdj[hi], bi)
		}
		if len(hs) == 1 {
			queue = append(queue, bi)
		}
	}
	baseMatched := make([]bool, nBase)
	headMatched := make([]bool, nHead)
	for qHead := 0; qHead < len(queue); qHead++ {
		bi := queue[qHead]
		if baseMatched[bi] {
			continue
		}
		chosenH := -1
		for _, hi := range adj[bi] {
			if !headMatched[hi] {
				chosenH = hi
				break
			}
		}
		if chosenH < 0 {
			return false, false
		}
		baseMatched[bi] = true
		headMatched[chosenH] = true
		for _, otherB := range revAdj[chosenH] {
			if baseMatched[otherB] {
				continue
			}
			deg[otherB]--
			if deg[otherB] == 0 {
				return false, false
			}
			if deg[otherB] == 1 {
				queue = append(queue, otherB)
			}
		}
	}
	baseVisited := make([]bool, nBase)
	headVisited := make([]bool, nHead)
	for startB := 0; startB < nBase; startB++ {
		if baseMatched[startB] || baseVisited[startB] {
			continue
		}
		var compBase []int
		var compHead []int
		baseVisited[startB] = true
		compBase = append(compBase, startB)
		for i := 0; i < len(compBase); i++ {
			bi := compBase[i]
			for _, hi := range adj[bi] {
				if headMatched[hi] || headVisited[hi] {
					continue
				}
				headVisited[hi] = true
				compHead = append(compHead, hi)
				if len(compHead) > maxOpenAPIDocProfilesPerOp {
					return false, true
				}
				for _, nb := range revAdj[hi] {
					if baseMatched[nb] || baseVisited[nb] {
						continue
					}
					baseVisited[nb] = true
					compBase = append(compBase, nb)
					if len(compBase) > maxOpenAPIDocProfilesPerOp {
						return false, true
					}
				}
			}
		}
		if len(compHead) < len(compBase) {
			return false, false
		}
		headLocal := make(map[int]int, len(compHead))
		for localH, hi := range compHead {
			headLocal[hi] = localH
		}
		compAdj := make([][]int, len(compBase))
		for localB, bi := range compBase {
			for _, hi := range adj[bi] {
				if headMatched[hi] {
					continue
				}
				compAdj[localB] = append(compAdj[localB], headLocal[hi])
			}
			if len(compAdj[localB]) == 0 {
				return false, false
			}
		}
		if !openAPIBipartiteMatch(compAdj, len(compHead)) {
			return false, false
		}
	}
	return true, false
}

// openAPIDocProfilesMatch verifies an injective matching from every base document operation
// profile to a distinct head document operation profile using server-indexed candidate lookup,
// forced-match peeling, and per-component Kuhn augmenting-path matching bounded by
// maxOpenAPIDocProfilesPerOp (64) per ambiguous component and maxOpenAPIDocMatchWork overall.
func openAPIDocProfilesMatch(baseDocs, headDocs []openAPIDocOpProfile, isOpenAPI3 bool) (matched bool, capExceeded bool) {
	workLeft := maxOpenAPIDocMatchWork
	return openAPIDocProfilesMatchWithBudget(baseDocs, headDocs, isOpenAPI3, &workLeft)
}

func openAPIDocProfilesMatchWithBudget(baseDocs, headDocs []openAPIDocOpProfile, isOpenAPI3 bool, workLeft *int) (matched bool, capExceeded bool) {
	nBase := len(baseDocs)
	nHead := len(headDocs)
	if nBase == 0 {
		return true, false
	}
	if nHead < nBase {
		return false, false
	}
	baseServerOwners := make(map[openAPIServerKey]map[int]bool, nBase)
	for bi, bDoc := range baseDocs {
		if bDoc.serverIdentity == "" {
			continue
		}
		sk := openAPIServerKey{isOpenAPI3: isOpenAPI3, serverID: bDoc.serverIdentity}
		if baseServerOwners[sk] == nil {
			baseServerOwners[sk] = make(map[int]bool)
		}
		baseServerOwners[sk][bi] = true
	}
	if nBase == 1 && nHead == 1 {
		if *workLeft <= 0 {
			return false, true
		}
		*workLeft--
		return openAPIDocProfileCoversWithServers(baseDocs[0], headDocs[0], isOpenAPI3, 0, baseServerOwners), false
	}
	headByServer := make(map[string][]int, nHead)
	allHead := make([]int, nHead)
	for hi, hDoc := range headDocs {
		allHead[hi] = hi
		headByServer[hDoc.serverIdentity] = append(headByServer[hDoc.serverIdentity], hi)
		if isOpenAPI3 && hDoc.serverIdentity == "" {
			headByServer["rel:/"] = append(headByServer["rel:/"], hi)
		}
	}
	adj := make([][]int, nBase)
	for bi := 0; bi < nBase; bi++ {
		cands := allHead
		if baseDocs[bi].serverIdentity != "" {
			cands = headByServer[baseDocs[bi].serverIdentity]
		}
		if len(cands) == 0 {
			return false, false
		}
		if len(cands) > *workLeft {
			*workLeft = 0
			return false, true
		}
		for _, hi := range cands {
			*workLeft--
			if openAPIDocProfileCoversWithServers(baseDocs[bi], headDocs[hi], isOpenAPI3, bi, baseServerOwners) {
				adj[bi] = append(adj[bi], hi)
			}
		}
		if len(adj[bi]) == 0 {
			return false, false
		}
	}
	return openAPIMatchBipartiteComponents(adj, nHead)
}

func openAPIDocCovers(bDoc, hDoc openAPIDocInventory, bDocIdx int, baseServerOwners map[openAPIServerKey]map[int]bool) bool {
	if bDoc.isOpenAPI3 != hDoc.isOpenAPI3 {
		return false
	}
	if bDoc.hasRootFinding && hDoc.hasRootFinding {
		return false
	}
	if len(bDoc.ops) == 0 {
		if !openAPIServerIdentityCompatible(bDoc.rootServerID, hDoc.rootServerID, bDoc.isOpenAPI3, bDocIdx, baseServerOwners) {
			return false
		}
	}
	for pathName := range bDoc.unresolvedPaths {
		if hDoc.unresolvedPaths[pathName] {
			return false
		}
		expectedServerID := bDoc.rootServerID
		if srvID, ok := bDoc.unresolvedPathServers[pathName]; ok {
			expectedServerID = srvID
		}
		bOpsOnPath := 0
		for k := range bDoc.ops {
			if k.path == pathName {
				bOpsOnPath++
			}
		}
		hOpsOnPath := 0
		newCompatibleOps := 0
		for k, hOp := range hDoc.ops {
			if k.path != pathName {
				continue
			}
			hOpsOnPath++
			if _, existedInBase := bDoc.ops[k]; !existedInBase {
				if !openAPIServerIdentityCompatible(expectedServerID, hOp.serverIdentity, bDoc.isOpenAPI3, bDocIdx, baseServerOwners) {
					return false
				}
				newCompatibleOps++
			}
		}
		if hOpsOnPath < bOpsOnPath+1 || newCompatibleOps < 1 {
			return false
		}
	}
	for opKey, bOpProf := range bDoc.ops {
		hOpProf, exists := hDoc.ops[opKey]
		if !exists {
			return false
		}
		if !openAPIDocProfileCoversWithServers(bOpProf, hOpProf, bDoc.isOpenAPI3, bDocIdx, baseServerOwners) {
			return false
		}
	}
	return true
}

// openAPIDocsMatch verifies a single consistent injective document assignment from every
// non-empty base OpenAPI/Swagger document to a distinct head document across all operations,
// unresolved paths, and effective server identities. Document reordering is permitted while
// cross-document or cross-server contract migration is rejected. Uses inverted indexes on
// operations/paths/servers plus forced-match peeling and per-component matching so independent
// documents scale beyond 64 while ambiguous components remain capped at 64.
func openAPIDocsMatch(baseDocs, headDocs []openAPIDocInventory) (matched bool, capExceeded bool) {
	type indexedDoc struct {
		origIdx int
		doc     openAPIDocInventory
	}
	type openAPIOpServerKey struct {
		opKey    openAPIOpKey
		serverID string
	}
	relevantBase := make([]indexedDoc, 0, len(baseDocs))
	baseServerOwners := make(map[openAPIServerKey]map[int]bool)
	recordOwner := func(isOA3 bool, sid string, idx int) {
		if sid == "" {
			return
		}
		sk := openAPIServerKey{isOpenAPI3: isOA3, serverID: sid}
		if baseServerOwners[sk] == nil {
			baseServerOwners[sk] = make(map[int]bool)
		}
		baseServerOwners[sk][idx] = true
	}
	for i, bDoc := range baseDocs {
		recordOwner(bDoc.isOpenAPI3, bDoc.rootServerID, i)
		for _, srvID := range bDoc.unresolvedPathServers {
			recordOwner(bDoc.isOpenAPI3, srvID, i)
		}
		for _, opProf := range bDoc.ops {
			recordOwner(bDoc.isOpenAPI3, opProf.serverIdentity, i)
		}
		if len(bDoc.ops) == 0 && len(bDoc.unresolvedPaths) == 0 {
			continue
		}
		relevantBase = append(relevantBase, indexedDoc{origIdx: i, doc: bDoc})
	}
	nBase := len(relevantBase)
	nHead := len(headDocs)
	if nBase == 0 {
		return true, false
	}
	if nHead < nBase {
		return false, false
	}
	if nBase == 1 && nHead == 1 {
		return openAPIDocCovers(relevantBase[0].doc, headDocs[0], relevantBase[0].origIdx, baseServerOwners), false
	}

	headByOp := make(map[openAPIOpKey][]int)
	headByOpServer := make(map[openAPIOpServerKey][]int)
	headByPath := make(map[openAPIUnresolvedPathKey][]int)
	for hi, hDoc := range headDocs {
		seenPaths := make(map[openAPIUnresolvedPathKey]bool)
		for opKey, hOp := range hDoc.ops {
			headByOp[opKey] = append(headByOp[opKey], hi)
			if hOp.serverIdentity != "" {
				sk := openAPIOpServerKey{opKey: opKey, serverID: hOp.serverIdentity}
				headByOpServer[sk] = append(headByOpServer[sk], hi)
			} else if hDoc.isOpenAPI3 {
				sk := openAPIOpServerKey{opKey: opKey, serverID: "rel:/"}
				headByOpServer[sk] = append(headByOpServer[sk], hi)
			}
			pk := openAPIUnresolvedPathKey{isOpenAPI3: hDoc.isOpenAPI3, path: opKey.path}
			if !seenPaths[pk] {
				seenPaths[pk] = true
				headByPath[pk] = append(headByPath[pk], hi)
			}
		}
	}

	candsByBase := make([][]int, nBase)
	for bi, bEntry := range relevantBase {
		bDoc := bEntry.doc
		var cands []int
		hasCands := false
		chooseSmaller := func(list []int) {
			if !hasCands || len(list) < len(cands) {
				cands = list
				hasCands = true
			}
		}
		for opKey, bOpProf := range bDoc.ops {
			chooseSmaller(headByOp[opKey])
			if bOpProf.serverIdentity != "" {
				chooseSmaller(headByOpServer[openAPIOpServerKey{opKey: opKey, serverID: bOpProf.serverIdentity}])
			}
		}
		for pathName := range bDoc.unresolvedPaths {
			chooseSmaller(headByPath[openAPIUnresolvedPathKey{isOpenAPI3: bDoc.isOpenAPI3, path: pathName}])
		}
		if !hasCands || len(cands) == 0 {
			return false, false
		}
		candsByBase[bi] = cands
	}

	work := 0
	adj := make([][]int, nBase)
	for bi, bEntry := range relevantBase {
		bDoc := bEntry.doc
		for _, hi := range candsByBase[bi] {
			work++
			if work > maxOpenAPIDocMatchWork {
				return false, true
			}
			if openAPIDocCovers(bDoc, headDocs[hi], bEntry.origIdx, baseServerOwners) {
				adj[bi] = append(adj[bi], hi)
			}
		}
		if len(adj[bi]) == 0 {
			return false, false
		}
	}
	return openAPIMatchBipartiteComponents(adj, nHead)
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
