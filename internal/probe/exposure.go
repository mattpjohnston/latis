package probe

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/verify"
)

// Vantage identifies the network vantage point from which live probes are executed.
type Vantage string

// Supported Vantage values.
const (
	VantageExternal Vantage = "external"
	VantageInternal Vantage = "internal"
)

// IsValid reports whether v is a defined Vantage enum value.
func (v Vantage) IsValid() bool {
	switch v {
	case VantageExternal, VantageInternal:
		return true
	default:
		return false
	}
}

// Effective returns v, defaulting an unset vantage ("") to VantageExternal.
func (v Vantage) Effective() Vantage {
	if v == "" {
		return VantageExternal
	}
	return v
}

// ExposureLayer values identifying the enforcement layer of a DiscoveredTarget's DeclaredExposure.
const (
	ExposureLayerTransport = "transport"
	ExposureLayerHTTPACL   = "http-acl"
)

// Result summarizes a single live probe outcome for transport-agnostic evaluation such as exposure diffing.
type Result struct {
	Target            Target                 `json:"target"`
	Reachable         bool                   `json:"reachable"`
	TCPConnected      bool                   `json:"tcp_connected,omitempty"`
	DialedRemoteAddr  string                 `json:"dialed_remote_addr,omitempty"`
	CleartextObserved bool                   `json:"cleartext_observed,omitempty"`
	ProbeIncomplete   bool                   `json:"probe_incomplete,omitempty"`
	ProbeError        string                 `json:"probe_error,omitempty"`
	Vantage           Vantage                `json:"vantage,omitempty"`
	TLS               *verify.TLSProbeResult `json:"tls,omitempty"`
	SSH               *SSHProbeResult        `json:"ssh,omitempty"`
	JWKS              *JWKSProbeResult       `json:"jwks,omitempty"`
}

var nonPublicPrivateSpacePrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC 1918
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918
	netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918
	netip.MustParsePrefix("100.64.0.0/10"),  // RFC 6598 CGNAT / private mesh
	netip.MustParsePrefix("169.254.0.0/16"), // IPv4 link-local
	netip.MustParsePrefix("fc00::/7"),       // RFC 4193 ULA
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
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

func indexDiscoveredByKey(discovered []DiscoveredTarget) map[string]DiscoveredTarget {
	discoveredByKey := make(map[string]DiscoveredTarget, len(discovered))
	for _, dt := range discovered {
		key := dt.Target.CanonicalKey()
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
	return discoveredByKey
}

// DiffExposure compares discovered IaC/proxy exposure declarations against live wire probe results
// and emits LATIS-HARD-004 findings when live reachability drifts from declared posture or exposes
// unencrypted cleartext endpoints.
func DiffExposure(discovered []DiscoveredTarget, results []Result, pol policy.Policy) []model.Finding {
	if !pol.EffectivePack().Includes(model.PackHardening) {
		return nil
	}

	discoveredByKey := indexDiscoveredByKey(discovered)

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
		targetKey := res.Target.CanonicalKey()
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

		resKind := normalizeTargetKind(res.Target.Kind)

		// Case 2a: Cleartext exposure on a TLS target — evaluate BEFORE skipping !transportReachable
		// because a live cleartext HTTP listener fails the TLS handshake while positively answering
		// plaintext HTTP on the wire.
		tcpConnected := res.TCPConnected ||
			(res.TLS != nil && res.TLS.TCPConnected) ||
			(res.SSH != nil && res.SSH.TCPConnected) ||
			(res.JWKS != nil && res.JWKS.TCPConnected)
		cleartextObserved := res.CleartextObserved || (res.TLS != nil && res.TLS.CleartextObserved)
		cleartextTLSDetected := resKind == TargetTLS &&
			((tcpConnected && cleartextObserved) || (res.Reachable && res.TLS != nil && strings.TrimSpace(res.TLS.TLSVersion) == ""))
		if cleartextTLSDetected {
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

		isExternalTransportPrivate := hasDiscovered &&
			dt.DeclaredExposure == model.ExposurePrivate &&
			effectiveExposureLayer(dt.ExposureLayer) == ExposureLayerTransport &&
			res.Vantage.Effective() == VantageExternal

		emitIncompleteFinding := func() {
			errDetail := probeResultError(res)
			var msg, rem string
			switch {
			case hasDiscovered && strings.TrimSpace(dt.SourceFile) != "" && dt.DeclaredExposure == model.ExposurePrivate:
				msg = fmt.Sprintf("Exposure verification for private/internal endpoint %s declared in %s did not complete before the probe deadline or cancellation", targetKey, sourceLabel)
				rem = fmt.Sprintf("Re-run live exposure verification for %s with a longer probe deadline/timeout or higher concurrency to confirm reachability against the private/internal declaration in %s.", targetKey, sourceLabel)
			case hasDiscovered && strings.TrimSpace(dt.SourceFile) != "":
				msg = fmt.Sprintf("Exposure verification for endpoint %s declared in %s did not complete before the probe deadline or cancellation", targetKey, sourceLabel)
				rem = fmt.Sprintf("Re-run live exposure verification for %s with a longer probe deadline/timeout or higher concurrency to confirm live posture against the declaration in %s.", targetKey, sourceLabel)
			default:
				msg = fmt.Sprintf("Exposure verification for endpoint %s did not complete before the probe deadline or cancellation", targetKey)
				rem = fmt.Sprintf("Re-run live exposure verification for %s with a longer probe deadline/timeout or higher concurrency to complete live exposure verification.", targetKey)
			}
			if errDetail != "" {
				msg = fmt.Sprintf("%s (%s)", msg, errDetail)
			}
			appendFinding(model.Finding{
				Fingerprint:    policy.Fingerprint(policy.RuleHardeningExposureDrift, targetKey, "exposure-probe-incomplete"),
				RuleID:         policy.RuleHardeningExposureDrift,
				File:           fileRef,
				Line:           line,
				Message:        msg,
				Remediation:    rem,
				Severity:       model.SeverityError,
				Posture:        model.PostureQuantumVulnerable,
				AuditStatus:    model.AuditNeedsValidation,
				EvidenceSource: model.EvidenceWire,
			})
		}

		incomplete := isIncompleteProbeResult(res)
		transportReachable := res.Reachable || tcpConnected
		if !transportReachable {
			// Fail closed whenever parent context deadline or cancellation prevents completing
			// live exposure verification, regardless of declared exposure, vantage, or layer.
			if incomplete {
				emitIncompleteFinding()
			}
			continue
		}

		// Case 1: Shadow public exposure — declared private/internal at the transport layer
		// in IaC or proxy config yet reachable live (at least at the transport layer, even when
		// TLS verification fails on a self-signed/private-CA cert) from an external vantage.
		// HTTP-ACL-only declarations (e.g. Nginx public `listen 443 ssl` with `allow/deny`)
		// intentionally accept TCP/TLS handshakes before enforcing HTTP 403 ACLs, so a TLS
		// handshake alone does not confirm shadow public exposure.
		if isExternalTransportPrivate {
			auditStatus := model.AuditConfirmed
			msg := fmt.Sprintf("Endpoint %s declared private/internal in %s is reachable over the live network", targetKey, sourceLabel)
			if !res.Reachable {
				errDetail := probeResultError(res)
				if errDetail != "" {
					msg = fmt.Sprintf("Endpoint %s declared private/internal in %s accepted a live transport connection (%s)", targetKey, sourceLabel, errDetail)
				} else {
					msg = fmt.Sprintf("Endpoint %s declared private/internal in %s accepted a live transport connection", targetKey, sourceLabel)
				}
			}
			if privIP, isNonPublic := nonPublicPrivateSpaceRemoteIP(res); isNonPublic {
				auditStatus = model.AuditNeedsValidation
				msg = fmt.Sprintf("%s; dialed address %s is in non-public private IP space (RFC1918/ULA/CGNAT/link-local) — verify from a true external vantage or re-run with --vantage internal", msg, privIP)
			}
			appendFinding(model.Finding{
				Fingerprint:    policy.Fingerprint(policy.RuleHardeningExposureDrift, targetKey, "shadow-public-exposure"),
				RuleID:         policy.RuleHardeningExposureDrift,
				File:           fileRef,
				Line:           line,
				Message:        msg,
				Remediation:    fmt.Sprintf("Restrict ingress rules, load balancer scheme, or bind address for %s so live reachability matches the private/internal declaration in %s.", targetKey, sourceLabel),
				Severity:       model.SeverityError,
				Posture:        model.PostureQuantumVulnerable,
				AuditStatus:    auditStatus,
				EvidenceSource: model.EvidenceWire,
			})
		}

		// Case 2b: Cleartext HTTP exposure on a transport-reachable JWKS/OIDC endpoint.
		cleartextJWKSDetected := false
		if resKind == TargetJWKS || resKind == TargetOIDC {
			if clearURL := cleartextJWKSURL(res); clearURL != "" {
				cleartextJWKSDetected = true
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

		// Fail closed if TCP connected but parent context deadline or cancellation interrupted
		// TLS/cleartext verification before cleartext exposure could be ruled out.
		if incomplete && !cleartextTLSDetected && !cleartextJWKSDetected {
			emitIncompleteFinding()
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

func probeResultError(res Result) string {
	if s := strings.TrimSpace(res.ProbeError); s != "" {
		return s
	}
	if res.TLS != nil && strings.TrimSpace(res.TLS.Error) != "" {
		return strings.TrimSpace(res.TLS.Error)
	}
	if res.SSH != nil && strings.TrimSpace(res.SSH.Error) != "" {
		return strings.TrimSpace(res.SSH.Error)
	}
	if res.JWKS != nil && strings.TrimSpace(res.JWKS.Error) != "" {
		return strings.TrimSpace(res.JWKS.Error)
	}
	return ""
}

func isIncompleteProbeResult(res Result) bool {
	return res.ProbeIncomplete ||
		(res.TLS != nil && res.TLS.ProbeIncomplete) ||
		(res.SSH != nil && res.SSH.ProbeIncomplete) ||
		(res.JWKS != nil && res.JWKS.ProbeIncomplete)
}

func isNonPublicPrivateSpaceAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.WithZone("").Unmap()
	for _, pfx := range nonPublicPrivateSpacePrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func parseAddrFromHostOrHostPort(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		host = strings.Trim(s, "[]")
	}
	addr, parseErr := netip.ParseAddr(strings.TrimSpace(host))
	if parseErr != nil {
		return netip.Addr{}, false
	}
	return addr.WithZone("").Unmap(), true
}

func parseAddrFromTarget(t Target) (netip.Addr, bool) {
	addr := strings.TrimSpace(t.Addr)
	if addr == "" {
		return netip.Addr{}, false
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
	return parseAddrFromHostOrHostPort(addr)
}

func nonPublicPrivateSpaceRemoteIP(res Result) (string, bool) {
	dialed := strings.TrimSpace(res.DialedRemoteAddr)
	if dialed == "" && res.TLS != nil {
		dialed = strings.TrimSpace(res.TLS.DialedRemoteAddr)
	}
	if dialed == "" && res.SSH != nil {
		dialed = strings.TrimSpace(res.SSH.DialedRemoteAddr)
	}
	if dialed == "" && res.JWKS != nil {
		dialed = strings.TrimSpace(res.JWKS.DialedRemoteAddr)
	}
	if dialed != "" {
		if addr, ok := parseAddrFromHostOrHostPort(dialed); ok {
			if isNonPublicPrivateSpaceAddr(addr) {
				return addr.String(), true
			}
			return "", false
		}
	}
	if addr, ok := parseAddrFromTarget(res.Target); ok && isNonPublicPrivateSpaceAddr(addr) {
		return addr.String(), true
	}
	return "", false
}

func normalizeTargetKind(k TargetKind) TargetKind {
	norm := TargetKind(strings.ToLower(strings.TrimSpace(string(k))))
	if norm == "" {
		return TargetTLS
	}
	return norm
}

// CanonicalKey returns the normalized canonical identity for t across discovery,
// exposure drift matching, and CLI deduplication. For JWKS/OIDC targets, the
// transport scheme (http vs https, defaulting to https) is preserved so plaintext
// and encrypted endpoints sharing a host and port never collide.
func (t Target) CanonicalKey() string {
	kind := normalizeTargetKind(t.Kind)
	addr := strings.TrimSpace(t.Addr)
	if addr == "" {
		return ""
	}

	switch kind {
	case TargetJWKS, TargetOIDC:
		transportScheme := "https"
		defaultPort := "443"
		lower := strings.ToLower(addr)
		switch {
		case strings.HasPrefix(lower, "http://"):
			transportScheme = "http"
			addr = addr[len("http://"):]
			defaultPort = "80"
		case strings.HasPrefix(lower, "https://"):
			transportScheme = "https"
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
		return string(kind) + "://" + transportScheme + "/" + normHostPort + suffix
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
	} else if pNum, pErr := strconv.Atoi(port); pErr == nil && pNum >= 1 && pNum <= 65535 {
		port = strconv.Itoa(pNum)
	}
	return net.JoinHostPort(host, port)
}

func effectiveExposureLayer(layer string) string {
	s := strings.ToLower(strings.TrimSpace(layer))
	if s == "" {
		return ExposureLayerTransport
	}
	return s
}

func exposureLayerStrictnessRank(layer string) int {
	switch effectiveExposureLayer(layer) {
	case ExposureLayerTransport:
		return 2
	case ExposureLayerHTTPACL:
		return 1
	default:
		return 0
	}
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
	if cand.DeclaredExposure == model.ExposurePrivate {
		lc, le := exposureLayerStrictnessRank(cand.ExposureLayer), exposureLayerStrictnessRank(cur.ExposureLayer)
		if lc != le {
			return lc > le
		}
	}
	if cand.DeclaredCleartext != cur.DeclaredCleartext {
		return !cand.DeclaredCleartext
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
