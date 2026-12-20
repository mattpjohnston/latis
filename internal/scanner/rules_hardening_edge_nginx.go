package scanner

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"

	crossplane "github.com/nginxinc/nginx-go-crossplane"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// --- Nginx Pillar 1: WAF & Rate-Limiting ---

func parseNginxASTWithCrossplane(data []byte) (crossplane.Directives, bool) {
	src := stripUTF8BOM(data)
	opts := &crossplane.ParseOptions{
		SingleFile:                true,
		StopParsingOnError:        false,
		SkipDirectiveContextCheck: true,
		Open: func(p string) (io.ReadCloser, error) {
			if p != virtualNginxFilename {
				return nil, os.ErrNotExist
			}
			return io.NopCloser(bytes.NewReader(src)), nil
		},
		Glob: func(string) ([]string, error) {
			return nil, os.ErrNotExist
		},
	}

	payload, err := crossplane.Parse(virtualNginxFilename, opts)
	if err != nil || payload == nil {
		return nil, false
	}

	parseOK := payload.Status == "ok" && len(payload.Errors) == 0 && len(payload.Config) > 0
	var combined crossplane.Directives
	for _, cfg := range payload.Config {
		if cfg.Status != "ok" || len(cfg.Errors) > 0 {
			parseOK = false
		}
		combined = append(combined, cfg.Parsed...)
	}
	if parseOK && !hasValidNginxTokenStructure(src) {
		parseOK = false
	}
	return combined, parseOK
}

func isLoopbackBindAddr(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if strings.Contains(s, ",") {
		parts := strings.Split(s, ",")
		sawAny := false
		for _, part := range parts {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			sawAny = true
			if !isSingleLoopbackBindAddr(p) {
				return false
			}
		}
		return sawAny
	}
	return isSingleLoopbackBindAddr(s)
}

func isSingleLoopbackBindAddr(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "unix:") || strings.HasPrefix(s, "unix@") || strings.HasPrefix(s, "abns@") || strings.HasPrefix(s, "/") {
		return true
	}
	// Strip HAProxy prefixes like ipv4@, ipv6@.
	s = strings.TrimPrefix(s, "ipv4@")
	s = strings.TrimPrefix(s, "ipv6@")
	if strings.HasPrefix(s, "localhost") && (len(s) == len("localhost") || s[len("localhost")] == ':') {
		return true
	}
	// Bare IP (IPv4 or IPv6, e.g. 127.0.0.1, ::1 — rejects non-loopback IPv6 literals like ::1:2).
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.IsLoopback()
	}
	// Bracketed IPv6 with or without port, e.g. [::1]:8080, [::1], or [::]:443.
	if strings.HasPrefix(s, "[") {
		if host, _, err := net.SplitHostPort(s); err == nil {
			if addr, err := netip.ParseAddr(host); err == nil {
				return addr.IsLoopback()
			}
			return false
		}
		if strings.HasSuffix(s, "]") {
			if addr, err := netip.ParseAddr(s[1 : len(s)-1]); err == nil {
				return addr.IsLoopback()
			}
		}
		return false
	}
	// IPv4 host:port (e.g. 127.0.0.1:8080).
	if host, _, err := net.SplitHostPort(s); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.IsLoopback()
		}
	}
	return false
}

type nginxDefinedLimitZones struct {
	reqZones  map[string]bool
	connZones map[string]bool
}

func parseNginxLimitZoneDecl(args []string, requireRate bool) (string, bool) {
	if len(args) < 2 {
		return "", false
	}
	keyArg := strings.TrimSpace(args[0])
	keyLower := strings.ToLower(keyArg)
	if keyArg == "" || strings.HasPrefix(keyLower, "zone=") || strings.HasPrefix(keyLower, "rate=") {
		return "", false
	}
	var zoneName string
	hasValidRate := false
	hasInvalidRate := false
	for _, rawArg := range args[1:] {
		arg := strings.TrimSpace(rawArg)
		lower := strings.ToLower(arg)
		if strings.HasPrefix(lower, "zone=") {
			spec := arg[len("zone="):]
			name, size, hasColon := strings.Cut(spec, ":")
			name = strings.TrimSpace(name)
			size = strings.TrimSpace(size)
			if name != "" && (!hasColon || size != "") {
				zoneName = name
			}
		} else if requireRate && strings.HasPrefix(lower, "rate=") {
			rateVal := strings.TrimSpace(lower[len("rate="):])
			var numPart string
			switch {
			case strings.HasSuffix(rateVal, "r/s"):
				numPart = strings.TrimSuffix(rateVal, "r/s")
			case strings.HasSuffix(rateVal, "r/m"):
				numPart = strings.TrimSuffix(rateVal, "r/m")
			}
			if parseStrictlyPositiveInt(numPart) {
				hasValidRate = true
			} else {
				hasInvalidRate = true
			}
		}
	}
	if zoneName == "" {
		return "", false
	}
	if requireRate && (!hasValidRate || hasInvalidRate) {
		return "", false
	}
	return zoneName, true
}

func collectNginxDefinedLimitZones(rootDirs crossplane.Directives) nginxDefinedLimitZones {
	zones := nginxDefinedLimitZones{
		reqZones:  make(map[string]bool),
		connZones: make(map[string]bool),
	}
	var walk func(list crossplane.Directives)
	walk = func(list crossplane.Directives) {
		for _, d := range list {
			if d == nil || d.IsComment() {
				continue
			}
			name := strings.ToLower(d.Directive)
			if d.IsBlock() {
				if name == "http" {
					walk(d.Block)
				}
				continue
			}
			switch name {
			case "limit_req_zone":
				if zn, ok := parseNginxLimitZoneDecl(d.Args, true); ok {
					zones.reqZones[zn] = true
				}
			case "limit_conn_zone":
				if zn, ok := parseNginxLimitZoneDecl(d.Args, false); ok {
					zones.connZones[zn] = true
				}
			}
		}
	}
	walk(rootDirs)
	return zones
}

func extractNginxLimitReqZoneArg(args []string) string {
	for _, rawArg := range args {
		arg := strings.TrimSpace(rawArg)
		if len(arg) > len("zone=") && strings.EqualFold(arg[:len("zone=")], "zone=") {
			return strings.TrimSpace(arg[len("zone="):])
		}
	}
	return ""
}

func evalModSecurityRulesText(snippet string, engineOn, hasRules, sawExplicitEngine bool) (bool, bool, bool) {
	for _, rawLine := range strings.Split(snippet, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "secruleengine":
			sawExplicitEngine = true
			if len(fields) >= 2 {
				mode := strings.Trim(fields[1], `"'`)
				engineOn = strings.EqualFold(mode, "on")
			} else {
				engineOn = false
			}
		case "secrule":
			if len(fields) >= 3 {
				hasRules = true
			}
		case "include", "includeoptional":
			if len(fields) >= 2 && strings.Trim(fields[1], `"'`) != "" {
				hasRules = true
			}
		}
	}
	return engineOn, hasRules, sawExplicitEngine
}

type nginxRateLimitState struct {
	hasLimitReq          bool
	limitReqDryRun       bool
	hasLimitConn         bool
	limitConnDryRun      bool
	modSecurityOn        bool
	modSecHasRulesFile   bool
	modSecExplicitEngine bool
	modSecEngineOn       bool
	modSecHasInlineRules bool
}

func (s nginxRateLimitState) applyScope(list crossplane.Directives, definedZones nginxDefinedLimitZones) nginxRateLimitState {
	out := s
	sawLimitReqInScope := false
	scopeHasValidLimitReq := false
	sawLimitConnInScope := false
	scopeHasValidLimitConn := false
	for _, d := range list {
		if d == nil || d.IsComment() || d.IsBlock() {
			continue
		}
		dir := strings.ToLower(d.Directive)
		if len(d.Args) == 0 {
			switch dir {
			case "limit_req":
				sawLimitReqInScope = true
			case "limit_conn":
				sawLimitConnInScope = true
			}
			continue
		}
		arg0 := strings.ToLower(strings.TrimSpace(d.Args[0]))
		switch dir {
		case "limit_req":
			sawLimitReqInScope = true
			zoneName := extractNginxLimitReqZoneArg(d.Args)
			if zoneName != "" && definedZones.reqZones[zoneName] {
				scopeHasValidLimitReq = true
			}
		case "limit_req_dry_run":
			switch arg0 {
			case "on":
				out.limitReqDryRun = true
			case "off":
				out.limitReqDryRun = false
			}
		case "limit_conn":
			sawLimitConnInScope = true
			zoneName := strings.TrimSpace(d.Args[0])
			if zoneName != "" && definedZones.connZones[zoneName] && len(d.Args) >= 2 && parseStrictlyPositiveInt(d.Args[1]) {
				scopeHasValidLimitConn = true
			}
		case "limit_conn_dry_run":
			switch arg0 {
			case "on":
				out.limitConnDryRun = true
			case "off":
				out.limitConnDryRun = false
			}
		case "modsecurity":
			switch arg0 {
			case "on":
				out.modSecurityOn = true
			case "off":
				out.modSecurityOn = false
			}
		case "modsecurity_rules_file":
			if strings.TrimSpace(d.Args[0]) != "" {
				out.modSecHasRulesFile = true
			}
		case "modsecurity_rules":
			out.modSecEngineOn, out.modSecHasInlineRules, out.modSecExplicitEngine = evalModSecurityRulesText(
				d.Args[0],
				out.modSecEngineOn,
				out.modSecHasInlineRules,
				out.modSecExplicitEngine,
			)
		}
	}
	// In Nginx, any child limit_req / limit_conn directive completely overrides inherited
	// parent directives of the same kind, even if it references an invalid or empty-key zone.
	if sawLimitReqInScope {
		out.hasLimitReq = scopeHasValidLimitReq
	}
	if sawLimitConnInScope {
		out.hasLimitConn = scopeHasValidLimitConn
	}
	return out
}

func (s nginxRateLimitState) modSecurityActive() bool {
	if !s.modSecurityOn {
		return false
	}
	if s.modSecExplicitEngine && !s.modSecEngineOn {
		return false
	}
	return s.modSecHasRulesFile || (s.modSecEngineOn && s.modSecHasInlineRules)
}

func (s nginxRateLimitState) isActive() bool {
	return (s.hasLimitReq && !s.limitReqDryRun) ||
		(s.hasLimitConn && !s.limitConnDryRun) ||
		s.modSecurityActive()
}

func isNginxCatchAllLocation(args []string) bool {
	switch len(args) {
	case 1:
		return strings.TrimSpace(args[0]) == "/"
	case 2:
		mod := strings.TrimSpace(args[0])
		return mod == "^~" && strings.TrimSpace(args[1]) == "/"
	default:
		return false
	}
}

func nginxLocationBlockStatus(list crossplane.Directives, inheritedDenyAll bool) (blockedOrInternal bool, effectiveDenyAll bool) {
	hasOwnAccessRule := false
	sawPublicAllow := false
	sawDenyAll := false
	var allowedCIDRs []string
	ownDenyAll := false
	ownBlockedByReturnOrInternal := false
	for _, d := range list {
		if d == nil || d.IsComment() || d.IsBlock() {
			continue
		}
		switch strings.ToLower(d.Directive) {
		case "internal":
			ownBlockedByReturnOrInternal = true
		case "return":
			if len(d.Args) > 0 {
				switch strings.TrimSpace(d.Args[0]) {
				case "403", "404", "444":
					ownBlockedByReturnOrInternal = true
				}
			}
		case "allow":
			hasOwnAccessRule = true
			if len(d.Args) > 0 && !sawDenyAll {
				arg0 := strings.TrimSpace(d.Args[0])
				if policy.IsPublicCIDR(arg0) || strings.EqualFold(arg0, "all") {
					sawPublicAllow = true
				} else if arg0 != "" {
					allowedCIDRs = append(allowedCIDRs, arg0)
				}
			}
		case "deny":
			hasOwnAccessRule = true
			if len(d.Args) > 0 && strings.EqualFold(strings.TrimSpace(d.Args[0]), "all") {
				if !sawPublicAllow && !policy.CIDRListCoversInternet(allowedCIDRs) {
					ownDenyAll = true
				}
				sawDenyAll = true
			}
		}
	}
	if hasOwnAccessRule {
		effectiveDenyAll = ownDenyAll
	} else {
		effectiveDenyAll = inheritedDenyAll
	}
	blockedOrInternal = ownBlockedByReturnOrInternal || effectiveDenyAll
	return blockedOrInternal, effectiveDenyAll
}

func nginxServerHasEffectiveRateLimit(serverBlock crossplane.Directives, serverState nginxRateLimitState, definedZones nginxDefinedLimitZones) bool {
	hasAnyLoc := false
	hasCatchAllLoc := false
	protectedReachable := 0
	unprotectedReachable := 0

	var inspectLocs func(list crossplane.Directives, parentState nginxRateLimitState, inheritedDenyAll bool, topLevel bool)
	inspectLocs = func(list crossplane.Directives, parentState nginxRateLimitState, inheritedDenyAll bool, topLevel bool) {
		for _, d := range list {
			if d == nil || d.IsComment() || !d.IsBlock() {
				continue
			}
			if strings.ToLower(d.Directive) != "location" {
				continue
			}
			hasAnyLoc = true
			if topLevel && isNginxCatchAllLocation(d.Args) {
				hasCatchAllLoc = true
			}
			locState := parentState.applyScope(d.Block, definedZones)
			blocked, effectiveDenyAll := nginxLocationBlockStatus(d.Block, inheritedDenyAll)
			if !blocked {
				if locState.isActive() {
					protectedReachable++
				} else {
					unprotectedReachable++
				}
			}
			// Always recurse into nested location blocks: Nginx does not inherit `return` or
			// `internal` into nested locations, and only inherits `deny all` when the child
			// defines no `allow`/`deny` directives of its own.
			inspectLocs(d.Block, locState, effectiveDenyAll, false)
		}
	}
	inspectLocs(serverBlock, serverState, false, true)

	if !hasAnyLoc {
		return serverState.isActive()
	}
	if unprotectedReachable > 0 {
		return false
	}
	if serverState.isActive() {
		return true
	}
	return hasCatchAllLoc && protectedReachable > 0
}

func scanNginxEdgeHardening(relPath string, rootDirs crossplane.Directives, parseOK bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	definedZones := collectNginxDefinedLimitZones(rootDirs)
	serverIdx := 0
	var inspectServers func(list crossplane.Directives, inheritedState nginxRateLimitState, inHTTP bool)
	inspectServers = func(list crossplane.Directives, inheritedState nginxRateLimitState, inHTTP bool) {
		for _, d := range list {
			if d == nil || d.IsComment() || !d.IsBlock() {
				continue
			}
			name := strings.ToLower(d.Directive)
			switch name {
			case "http":
				httpState := inheritedState.applyScope(d.Block, definedZones)
				inspectServers(d.Block, httpState, true)
			case "server":
				serverIdx++
				var hasAnyListen bool
				var publicListenLine int
				var publicListenAddr string
				var publicListenArg string
				var serverName string
				var hasServerName bool
				var hasLocation bool
				for _, child := range d.Block {
					if child == nil || child.IsComment() {
						continue
					}
					if child.IsBlock() {
						if strings.EqualFold(child.Directive, "location") {
							hasLocation = true
						}
						continue
					}
					switch strings.ToLower(child.Directive) {
					case "listen":
						hasAnyListen = true
						if len(child.Args) > 0 && !isLoopbackBindAddr(child.Args[0]) {
							if publicListenLine == 0 {
								publicListenLine = child.Line
								publicListenAddr = child.Args[0]
								publicListenArg = strings.Join(child.Args, " ")
							}
						}
					case "server_name":
						if len(child.Args) > 0 {
							hasServerName = true
							if serverName == "" {
								serverName = child.Args[0]
							}
						}
					}
				}
				// In Nginx, a server {} inside http {} (or any server {} with server_name or location blocks)
				// without an explicit listen directive implicitly listens publicly on port 80 (0.0.0.0:80).
				if !hasAnyListen && (inHTTP || hasServerName || hasLocation) {
					publicListenLine = maxLine(d.Line, 1)
					publicListenAddr = "80"
					publicListenArg = "implicit :80"
				}
				if publicListenLine == 0 {
					continue
				}

				serverState := inheritedState.applyScope(d.Block, definedZones)
				if nginxServerHasEffectiveRateLimit(d.Block, serverState, definedZones) {
					if parseOK {
						port := extractNginxListenPort(publicListenAddr)
						serverKey := fmt.Sprintf("nginx-limit-req:server#%d:%s", serverIdx, port)
						if trimmedName := strings.ToLower(strings.TrimSpace(serverName)); trimmedName != "" {
							serverKey = fmt.Sprintf("nginx-limit-req:%s:%s", trimmedName, port)
						}
						fp.Hardening.AddWAFControl(serverKey)
					}
					continue
				}

				fp.Hardening.HasMissingWAFOrRateLimit = true
				lineNo := maxLine(d.Line, publicListenLine)
				exempt, exemptNote := lookupExemptionLines(exempts, d.Line, publicListenLine)
				safeListen := sanitizeFindingText(publicListenArg)
				safeName := sanitizeFindingText(serverName)
				label := fmt.Sprintf("server#%d (%s)", serverIdx, safeListen)
				if safeName != "" {
					label = fmt.Sprintf("server %q (%s)", safeName, safeListen)
				}
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("nginx-ratelimit:%d:%s", serverIdx, safeListen)),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Public Nginx %s lacks effective rate-limiting or WAF enforcement (`limit_req` / `limit_conn` / `modsecurity on`)", label),
					Remediation: "Define a `limit_req_zone` in `http {}` and enforce active `limit_req zone=<name> burst=<n> nodelay;` (without `limit_req_dry_run on;`) across all reachable public `server`/`location` blocks (or configure `modsecurity on;` with `modsecurity_rules_file` / enforcing `SecRuleEngine On` rules).",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}
		}
	}
	inspectServers(rootDirs, nginxRateLimitState{}, false)
}
