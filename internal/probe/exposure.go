package probe

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/verify"
)

// Result summarizes a single live probe outcome for transport-agnostic evaluation such as exposure diffing.
type Result struct {
	Target    Target                 `json:"target"`
	Reachable bool                   `json:"reachable"`
	TLS       *verify.TLSProbeResult `json:"tls,omitempty"`
	SSH       *SSHProbeResult        `json:"ssh,omitempty"`
	JWKS      *JWKSProbeResult       `json:"jwks,omitempty"`
}

var privateExposurePrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),   // IPv4 loopback
	netip.MustParsePrefix("::1/128"),       // IPv6 loopback
	netip.MustParsePrefix("10.0.0.0/8"),    // RFC 1918
	netip.MustParsePrefix("172.16.0.0/12"), // RFC 1918
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"), // IPv4 link-local
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
	netip.MustParsePrefix("fc00::/7"),       // RFC 4193 ULA
	netip.MustParsePrefix("100.64.0.0/10"),  // RFC 6598 CGNAT / private mesh
}

var privateHostnameSuffixes = []string{
	".localhost",
	".internal",
	".local",
	".corp",
	".lan",
	".intranet",
	".private",
	".home.arpa",
	".svc",
	".cluster.local",
}

// DiffExposure compares discovered IaC/proxy exposure declarations against live wire probe results
// and emits LATIS-HARD-004 findings when live reachability drifts from declared posture or exposes
// unencrypted cleartext endpoints.
func DiffExposure(discovered []DiscoveredTarget, results []Result, pol policy.Policy) []model.Finding {
	if !pol.EffectivePack().Includes(model.PackHardening) {
		return nil
	}

	discoveredByKey := make(map[string]DiscoveredTarget, len(discovered))
	for _, dt := range discovered {
		key := canonicalTargetKey(dt.Target)
		if key == "" {
			continue
		}
		if prev, exists := discoveredByKey[key]; exists {
			if !shouldPreferDiscovered(dt, prev) {
				continue
			}
		}
		discoveredByKey[key] = dt
	}

	type driftKey struct {
		file string
		line int
		fp   model.Fingerprint
	}
	seen := make(map[driftKey]bool)
	var findings []model.Finding

	appendFinding := func(f model.Finding) {
		dk := driftKey{file: f.File, line: f.Line, fp: f.Fingerprint}
		if seen[dk] {
			return
		}
		seen[dk] = true
		findings = append(findings, f)
	}

	for _, res := range results {
		if !res.Reachable {
			continue
		}
		targetKey := canonicalTargetKey(res.Target)
		if targetKey == "" {
			continue
		}

		dt, hasDiscovered := discoveredByKey[targetKey]
		fileRef := targetKey
		line := 1
		sourceLabel := targetKey
		if hasDiscovered && strings.TrimSpace(dt.SourceFile) != "" {
			fileRef = strings.TrimSpace(dt.SourceFile)
			if dt.Line > 0 {
				line = dt.Line
				sourceLabel = fmt.Sprintf("%s:%d", fileRef, dt.Line)
			} else {
				sourceLabel = fileRef
			}
		}

		// Case 1: Shadow public exposure — declared private/internal in IaC or proxy config yet reachable live.
		if hasDiscovered && dt.DeclaredExposure == model.ExposurePrivate {
			appendFinding(model.Finding{
				Fingerprint:    policy.Fingerprint(policy.RuleHardeningExposureDrift, targetKey, "shadow-public-exposure"),
				RuleID:         policy.RuleHardeningExposureDrift,
				File:           fileRef,
				Line:           line,
				Message:        fmt.Sprintf("Endpoint %s declared private/internal in %s is reachable over the live network", targetKey, sourceLabel),
				Remediation:    fmt.Sprintf("Restrict ingress rules, load balancer scheme, or bind address for %s so live reachability matches the private/internal declaration in %s.", targetKey, sourceLabel),
				Severity:       model.SeverityError,
				Posture:        model.PostureQuantumVulnerable,
				AuditStatus:    model.AuditConfirmed,
				EvidenceSource: model.EvidenceWire,
			})
		}

		// Case 2a: Cleartext exposure on a reachable TLS target without a negotiated TLS handshake.
		if res.Target.Kind == TargetTLS && res.TLS != nil && strings.TrimSpace(res.TLS.TLSVersion) == "" {
			msg := fmt.Sprintf("Endpoint %s is reachable over the live network without an encrypted TLS handshake (cleartext exposure)", targetKey)
			if hasDiscovered && strings.TrimSpace(dt.SourceFile) != "" {
				msg = fmt.Sprintf("Endpoint %s declared in %s is reachable over the live network without an encrypted TLS handshake (cleartext exposure)", targetKey, sourceLabel)
			}
			appendFinding(model.Finding{
				Fingerprint:    policy.Fingerprint(policy.RuleHardeningExposureDrift, targetKey, "cleartext-exposure"),
				RuleID:         policy.RuleHardeningExposureDrift,
				File:           fileRef,
				Line:           line,
				Message:        msg,
				Remediation:    "Enforce HTTPS/TLS 1.3 termination on this endpoint and disable or redirect unencrypted cleartext listeners.",
				Severity:       model.SeverityError,
				Posture:        model.PostureQuantumVulnerable,
				AuditStatus:    model.AuditConfirmed,
				EvidenceSource: model.EvidenceWire,
			})
		}

		// Case 2b: Cleartext HTTP exposure on a reachable JWKS/OIDC endpoint.
		if res.Target.Kind == TargetJWKS || res.Target.Kind == TargetOIDC {
			if clearURL := cleartextJWKSURL(res); clearURL != "" {
				msg := fmt.Sprintf("JWKS/OIDC endpoint %s is reachable over cleartext HTTP (%s)", targetKey, clearURL)
				if hasDiscovered && strings.TrimSpace(dt.SourceFile) != "" {
					msg = fmt.Sprintf("JWKS/OIDC endpoint %s declared in %s is reachable over cleartext HTTP (%s)", targetKey, sourceLabel, clearURL)
				}
				appendFinding(model.Finding{
					Fingerprint:    policy.Fingerprint(policy.RuleHardeningExposureDrift, targetKey, "cleartext-jwks-exposure"),
					RuleID:         policy.RuleHardeningExposureDrift,
					File:           fileRef,
					Line:           line,
					Message:        msg,
					Remediation:    "Serve JWKS and OIDC discovery endpoints exclusively over HTTPS (TLS 1.3) and update issuer/jwks_uri metadata.",
					Severity:       model.SeverityError,
					Posture:        model.PostureQuantumVulnerable,
					AuditStatus:    model.AuditConfirmed,
					EvidenceSource: model.EvidenceWire,
				})
			}
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		if findings[i].Fingerprint != findings[j].Fingerprint {
			return findings[i].Fingerprint < findings[j].Fingerprint
		}
		return findings[i].RuleID < findings[j].RuleID
	})

	return findings
}

func cleartextJWKSURL(res Result) string {
	if res.JWKS != nil {
		if hasCleartextHTTPPrefix(res.JWKS.URL) {
			return strings.TrimSpace(res.JWKS.URL)
		}
		if hasCleartextHTTPPrefix(res.JWKS.JWKSURI) {
			return strings.TrimSpace(res.JWKS.JWKSURI)
		}
	}
	if hasCleartextHTTPPrefix(res.Target.Addr) {
		return strings.TrimSpace(res.Target.Addr)
	}
	return ""
}

func hasCleartextHTTPPrefix(raw string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(raw)), "http://")
}

func canonicalTargetKey(t Target) string {
	kind := TargetKind(strings.ToLower(strings.TrimSpace(string(t.Kind))))
	addr := strings.TrimSpace(t.Addr)
	if addr == "" {
		return ""
	}
	if kind == "" {
		kind = TargetTLS
	}

	switch kind {
	case TargetJWKS, TargetOIDC:
		defaultPort := "443"
		lower := strings.ToLower(addr)
		switch {
		case strings.HasPrefix(lower, "http://"):
			addr = addr[len("http://"):]
			defaultPort = "80"
		case strings.HasPrefix(lower, "https://"):
			addr = addr[len("https://"):]
		}
		hostPort := addr
		suffix := ""
		if idx := strings.IndexAny(addr, "/?"); idx != -1 {
			hostPort = addr[:idx]
			suffix = addr[idx:]
		}
		normHostPort := normalizeCanonicalHostPort(hostPort, defaultPort)
		if normHostPort == "" {
			return ""
		}
		return string(kind) + "://" + normHostPort + suffix
	case TargetSSH:
		if slash := strings.IndexByte(addr, '/'); slash != -1 {
			addr = addr[:slash]
		}
		normHostPort := normalizeCanonicalHostPort(addr, "22")
		if normHostPort == "" {
			return ""
		}
		return string(kind) + "://" + normHostPort
	case TargetTLS:
		if slash := strings.IndexByte(addr, '/'); slash != -1 {
			addr = addr[:slash]
		}
		normHostPort := normalizeCanonicalHostPort(addr, "443")
		if normHostPort == "" {
			return ""
		}
		return string(kind) + "://" + normHostPort
	default:
		if slash := strings.IndexByte(addr, '/'); slash != -1 {
			addr = addr[:slash]
		}
		normHostPort := normalizeCanonicalHostPort(addr, "443")
		if normHostPort == "" {
			return ""
		}
		return string(kind) + "://" + normHostPort
	}
}

func normalizeCanonicalHostPort(hostPort, defaultPort string) string {
	s := strings.TrimSpace(hostPort)
	if s == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host = strings.Trim(s, "[]")
		port = defaultPort
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	port = strings.TrimSpace(port)
	if port == "" {
		port = defaultPort
	}
	return net.JoinHostPort(host, port)
}

func exposureStrictnessRank(e model.ExposureClass) int {
	switch e {
	case model.ExposurePrivate:
		return 3
	case model.ExposurePublic:
		return 2
	case model.ExposureUnknown, "":
		return 1
	default:
		return 0
	}
}

func normalizeExposureClass(e model.ExposureClass) model.ExposureClass {
	if e.IsValid() {
		return e
	}
	return model.ExposureUnknown
}

func shouldPreferDiscovered(cand, cur DiscoveredTarget) bool {
	rc, re := exposureStrictnessRank(cand.DeclaredExposure), exposureStrictnessRank(cur.DeclaredExposure)
	if rc != re {
		return rc > re
	}
	if cand.SourceFile != cur.SourceFile {
		return cand.SourceFile < cur.SourceFile
	}
	if cand.Line != cur.Line {
		return cand.Line < cur.Line
	}
	return cand.SourceKind < cur.SourceKind
}

func isPrivateIPAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range privateExposurePrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func isPrivateIPOrCIDR(raw string) bool {
	s := strings.TrimSpace(strings.Trim(raw, "\"'"))
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	if lower == "all" {
		return false
	}
	if strings.HasPrefix(lower, "unix:") {
		return true
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		addr := pfx.Addr()
		bits := pfx.Bits()
		if addr.Is4In6() {
			if bits < 96 {
				return false
			}
			addr = addr.Unmap()
			bits -= 96
		}
		norm := netip.PrefixFrom(addr, bits).Masked()
		for _, priv := range privateExposurePrefixes {
			if priv.Addr().Is4() == norm.Addr().Is4() && priv.Contains(norm.Addr()) && norm.Bits() >= priv.Bits() {
				return true
			}
		}
		return false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return isPrivateIPAddr(addr)
	}
	return false
}

func isPrivateHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	if h == "localhost" {
		return true
	}
	for _, suffix := range privateHostnameSuffixes {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}

func classifyHostExposure(rawHost string) model.ExposureClass {
	h := strings.TrimSpace(strings.Trim(rawHost, "\"'`"))
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
	if h == "" {
		return model.ExposureUnknown
	}
	if h == "*" || h == "0.0.0.0" || h == "::" {
		return model.ExposurePublic
	}
	if ip := net.ParseIP(h); ip != nil {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return model.ExposureUnknown
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() {
			return model.ExposurePublic
		}
		if isPrivateIPAddr(addr) {
			return model.ExposurePrivate
		}
		return model.ExposurePublic
	}
	if isPrivateHostname(h) {
		return model.ExposurePrivate
	}
	if isValidDNSName(h) {
		return model.ExposurePublic
	}
	return model.ExposureUnknown
}

func classifyBindAddressExposure(rawHost string) model.ExposureClass {
	h := strings.TrimSpace(strings.Trim(rawHost, "\"'`"))
	if h == "" || h == "*" || h == "0.0.0.0" || h == "::" || h == "[::]" {
		return model.ExposurePublic
	}
	return classifyHostExposure(h)
}

func classifyTargetHostExposure(t Target) model.ExposureClass {
	addr := strings.TrimSpace(t.Addr)
	if addr == "" {
		return model.ExposureUnknown
	}
	lower := strings.ToLower(addr)
	if strings.HasPrefix(lower, "https://") {
		addr = addr[len("https://"):]
	} else if strings.HasPrefix(lower, "http://") {
		addr = addr[len("http://"):]
	}
	if idx := strings.IndexAny(addr, "/?"); idx != -1 {
		addr = addr[:idx]
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = strings.Trim(addr, "[]")
	}
	return classifyHostExposure(host)
}

func hasPrivateIdentifierToken(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return false
	}
	return strings.Contains(s, "internal") || strings.Contains(s, "private") || strings.Contains(s, "intranet")
}

func isPrivateTraefikEntrypointName(name string) bool {
	s := strings.ToLower(strings.TrimSpace(name))
	if s == "" {
		return false
	}
	if hasPrivateIdentifierToken(s) {
		return true
	}
	return s == "local" || s == "loopback" || s == "lan" || strings.HasPrefix(s, "local-") || strings.HasSuffix(s, "-local") || strings.HasPrefix(s, "local_") || strings.HasSuffix(s, "_local")
}
