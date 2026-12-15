package probe

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const (
	maxJWKSBodyBytes     = 1 << 20 // 1 MiB cap for JWKS / OIDC discovery documents
	maxJWKSRedirects     = 5
	maxDiscoverYAMLNodes = 10000
)

var blockedSSRFPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network" (routes to loopback on Linux)
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT / Alibaba IMDS 100.100.100.200
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved / broadcast
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 local-use prefix
	netip.MustParsePrefix("::ffff:0:0:0/96"), // SIIT IPv4-translated addresses (RFC 2765)
	netip.MustParsePrefix("::/96"),           // deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("2001::/32"),       // Teredo tunneling (RFC 4380)
	netip.MustParsePrefix("2002::/16"),       // 6to4
}

// JWKSKeySummary captures one public signing key discovered from a live JWKS endpoint.
type JWKSKeySummary struct {
	Kid       string `json:"kid,omitempty"`
	Kty       string `json:"kty"`
	Alg       string `json:"alg,omitempty"`
	Use       string `json:"use,omitempty"`
	Curve     string `json:"crv,omitempty"`
	RSABits   int    `json:"rsa_bits,omitempty"`
	NISTLevel int    `json:"nist_quantum_level,omitempty"`
	Canonical string `json:"canonical"`
	Posture   string `json:"posture"`
	Reason    string `json:"reason,omitempty"`
}

// JWKSProbeResult captures a live JWKS or OIDC discovery signing-algorithm probe.
type JWKSProbeResult struct {
	Target               string           `json:"target"`
	URL                  string           `json:"url"`
	TCPConnected         bool             `json:"tcp_connected,omitempty"`
	DialedRemoteAddr     string           `json:"dialed_remote_addr,omitempty"`
	ProbeIncomplete      bool             `json:"probe_incomplete,omitempty"`
	Issuer               string           `json:"issuer,omitempty"`
	JWKSURI              string           `json:"jwks_uri,omitempty"`
	SupportedSigningAlgs []string         `json:"supported_signing_algs,omitempty"`
	Keys                 []JWKSKeySummary `json:"keys,omitempty"`
	PQCAuthActive        bool             `json:"pqc_auth_active"`
	ElapsedMS            float64          `json:"elapsed_ms"`
	Error                string           `json:"error,omitempty"`
}

type oidcDiscoveryDoc struct {
	Issuer                           string   `json:"issuer"`
	JWKSURI                          string   `json:"jwks_uri"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
}

type jwksDocument struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	N   string `json:"n"`
}

// ParseJWKSTarget parses a JWKS or OIDC endpoint from `--jwks` flags (accepts https://, jwks://, oidc://).
func ParseJWKSTarget(raw string) (Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Target{}, errors.New("empty JWKS target")
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "jwks://") || strings.HasPrefix(lower, "oidc://") {
		return ParseTarget(s)
	}
	if strings.HasPrefix(lower, "https://") {
		rest := s[len("https://"):]
		if strings.Contains(lower, "openid-configuration") {
			return ParseTarget("oidc://" + rest)
		}
		return ParseTarget("jwks://" + rest)
	}
	return Target{}, fmt.Errorf("unsupported JWKS/OIDC URL %q (must start with https://, jwks://, or oidc://)", raw)
}

func parseJWKSOrOIDCTarget(kind TargetKind, raw, rest string) (Target, error) {
	u, err := url.Parse("https://" + rest)
	if err != nil {
		return Target{}, fmt.Errorf("invalid %s target %q: %w", kind, raw, err)
	}
	host := u.Hostname()
	if host == "" {
		return Target{}, fmt.Errorf("missing host in probe target %q", raw)
	}
	port := u.Port()
	if port == "" {
		port = "443"
	} else {
		pNum, pErr := strconv.Atoi(port)
		if pErr != nil || pNum < 1 || pNum > 65535 {
			return Target{}, fmt.Errorf("invalid port %q in probe target %q", port, raw)
		}
		port = strconv.Itoa(pNum)
	}
	p := u.EscapedPath()
	if kind == TargetOIDC {
		if p == "" || p == "/" {
			p = "/.well-known/openid-configuration"
		} else if !strings.HasSuffix(p, "/.well-known/openid-configuration") {
			p = strings.TrimRight(p, "/") + "/.well-known/openid-configuration"
		}
	} else {
		if p == "" || p == "/" {
			p = "/.well-known/jwks.json"
		}
	}
	addr := net.JoinHostPort(host, port) + p
	if u.RawQuery != "" {
		addr += "?" + u.RawQuery
	}
	return Target{
		Kind: kind,
		Addr: addr,
	}, nil
}

func isBlockedIMDSHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	switch h {
	case "metadata", "metadata.google.internal", "metadata.goog",
		"instance-data", "instance-data.ec2.internal", "metadata.ec2.internal",
		"metadata.azure.internal", "metadata.azure.com", "metadata.nic.internal",
		"169.254.169.254":
		return true
	}
	if strings.HasSuffix(h, ".metadata.google.internal") ||
		strings.HasSuffix(h, ".metadata.goog") ||
		strings.HasSuffix(h, ".metadata.azure.com") ||
		strings.HasSuffix(h, ".metadata.azure.internal") ||
		strings.HasSuffix(h, ".instance-data.ec2.internal") ||
		strings.HasSuffix(h, ".metadata.ec2.internal") {
		return true
	}
	if (strings.HasPrefix(h, "instance-data.") || strings.HasPrefix(h, "metadata.")) &&
		(strings.HasSuffix(h, ".ec2.internal") || strings.HasSuffix(h, ".compute.internal")) {
		return true
	}
	return false
}

func isDisallowedSSRFIP(ip net.IP, allowLoopback bool) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return !allowLoopback
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, pfx := range blockedSSRFPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func isExplicitLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func sameLoopbackHost(initialHost, candidateHost string) bool {
	initNorm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(initialHost), "."))
	candNorm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(candidateHost), "."))
	if initNorm == "" || candNorm == "" {
		return false
	}
	if initIP, err1 := netip.ParseAddr(initNorm); err1 == nil {
		candIP, err2 := netip.ParseAddr(candNorm)
		if err2 != nil {
			return false
		}
		return initIP.WithZone("").Unmap() == candIP.WithZone("").Unmap()
	}
	return initNorm == candNorm
}

// JWKS fetches and evaluates a live JWKS or OIDC discovery endpoint over HTTPS.
func JWKS(ctx context.Context, target Target, insecure bool, timeout time.Duration, pol policy.Policy) (res JWKSProbeResult) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	endpointURL := "https://" + target.Addr
	res = JWKSProbeResult{
		Target: target.String(),
		URL:    endpointURL,
	}

	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	parsedEndpoint, err := url.Parse(endpointURL)
	if err != nil || parsedEndpoint.Hostname() == "" {
		res.Error = fmt.Sprintf("invalid JWKS endpoint URL %q", endpointURL)
		res.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
		return res
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		res.ProbeIncomplete = true
		res.Error = ctxErr.Error()
		res.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
		return res
	}
	initialPort := parsedEndpoint.Port()
	if initialPort == "" {
		initialPort = "443"
	}
	initialHost := parsedEndpoint.Hostname()
	allowLoopback := isExplicitLoopbackHost(initialHost)
	baseDialer := &net.Dialer{Timeout: timeout}

	var (
		dialMu           sync.Mutex
		tcpConnected     bool
		dialedRemoteAddr string
	)
	recordDialedConn := func(c net.Conn) {
		if c == nil {
			return
		}
		remote := ""
		if ra := c.RemoteAddr(); ra != nil {
			remote = ra.String()
		}
		dialMu.Lock()
		tcpConnected = true
		if dialedRemoteAddr == "" && remote != "" {
			dialedRemoteAddr = remote
		}
		dialMu.Unlock()
	}

	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12, // latis-exempt: diagnostic JWKS/OIDC prober must inspect legacy TLS 1.2 IdPs
			InsecureSkipVerify: insecure,         //nolint:gosec // explicit opt-in for internal/self-signed staging endpoints
		},
		DialContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
			host, port, splitErr := net.SplitHostPort(address)
			if splitErr != nil {
				return nil, splitErr
			}
			if isBlockedIMDSHostname(host) {
				return nil, fmt.Errorf("refusing connection to blocked metadata host %q", host)
			}
			// Lock loopback access strictly to the initial explicit target's host and port so redirects or jwks_uri cannot pivot.
			loopbackOK := allowLoopback && port == initialPort && sameLoopbackHost(initialHost, host)
			if ip := net.ParseIP(host); ip != nil {
				if isDisallowedSSRFIP(ip, loopbackOK) {
					return nil, fmt.Errorf("refusing connection to disallowed IP %s", ip.String())
				}
				c, dialErr := baseDialer.DialContext(dialCtx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					recordDialedConn(c)
				}
				return c, dialErr
			}
			ips, lookupErr := net.DefaultResolver.LookupIPAddr(dialCtx, host)
			if lookupErr != nil {
				return nil, lookupErr
			}
			for _, ipAddr := range ips {
				if isDisallowedSSRFIP(ipAddr.IP, loopbackOK) {
					return nil, fmt.Errorf("refusing connection to host %q resolving to disallowed IP %s", host, ipAddr.IP.String())
				}
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %q", host)
			}
			var lastErr error
			for _, ipAddr := range ips {
				c, dialErr := baseDialer.DialContext(dialCtx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				if dialErr == nil {
					recordDialedConn(c)
					return c, nil
				}
				lastErr = dialErr
				if dialCtx.Err() != nil {
					break
				}
			}
			return nil, lastErr
		},
	}
	defer func() {
		tr.CloseIdleConnections()
		dialMu.Lock()
		res.TCPConnected = tcpConnected
		res.DialedRemoteAddr = dialedRemoteAddr
		dialMu.Unlock()
		if res.Error != "" && ctx.Err() != nil {
			res.ProbeIncomplete = true
		}
		res.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
	}()

	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxJWKSRedirects {
				return fmt.Errorf("stopped after %d redirects", maxJWKSRedirects)
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("refusing redirect to non-HTTPS scheme %q", req.URL.Scheme)
			}
			if isBlockedIMDSHostname(req.URL.Hostname()) {
				return fmt.Errorf("refusing redirect to metadata host %q", req.URL.Hostname())
			}
			return nil
		},
	}

	reqDeadlineFromParent := deadlineFromParentCtx(ctx, timeout)
	body, err := fetchJWKSBytes(ctx, client, endpointURL)
	if err != nil {
		if isJWKSFetchInterrupted(ctx, err, reqDeadlineFromParent) {
			res.ProbeIncomplete = true
		}
		res.Error = err.Error()
		return res
	}

	jwksBody := body
	if target.Kind == TargetOIDC {
		var disc oidcDiscoveryDoc
		if unmarshalErr := json.Unmarshal(body, &disc); unmarshalErr != nil {
			res.Error = fmt.Sprintf("parse OIDC discovery JSON: %v", unmarshalErr)
			return res
		}
		res.Issuer = strings.TrimSpace(disc.Issuer)
		res.JWKSURI = strings.TrimSpace(disc.JWKSURI)
		res.SupportedSigningAlgs = disc.IDTokenSigningAlgValuesSupported
		if res.JWKSURI == "" {
			res.Error = "OIDC discovery document missing jwks_uri"
			return res
		}
		jwksURL, parseErr := validateJWKSFollowURL(res.JWKSURI)
		if parseErr != nil {
			res.Error = parseErr.Error()
			return res
		}
		reqDeadlineFromParent = deadlineFromParentCtx(ctx, timeout)
		jwksBody, err = fetchJWKSBytes(ctx, client, jwksURL)
		if err != nil {
			if isJWKSFetchInterrupted(ctx, err, reqDeadlineFromParent) {
				res.ProbeIncomplete = true
			}
			res.Error = fmt.Sprintf("fetch jwks_uri %s: %v", jwksURL, err)
			return res
		}
	}

	var doc jwksDocument
	if err := json.Unmarshal(jwksBody, &doc); err != nil {
		res.Error = fmt.Sprintf("parse JWKS JSON: %v", err)
		return res
	}

	// Handle case where a jwks:// target actually returned an OIDC discovery document.
	if len(doc.Keys) == 0 && target.Kind == TargetJWKS {
		var disc oidcDiscoveryDoc
		if json.Unmarshal(jwksBody, &disc) == nil && strings.TrimSpace(disc.JWKSURI) != "" {
			res.Issuer = strings.TrimSpace(disc.Issuer)
			res.JWKSURI = strings.TrimSpace(disc.JWKSURI)
			res.SupportedSigningAlgs = disc.IDTokenSigningAlgValuesSupported
			jwksURL, parseErr := validateJWKSFollowURL(res.JWKSURI)
			if parseErr != nil {
				res.Error = parseErr.Error()
				return res
			}
			reqDeadlineFromParent = deadlineFromParentCtx(ctx, timeout)
			fetched, fetchErr := fetchJWKSBytes(ctx, client, jwksURL)
			if fetchErr != nil {
				if isJWKSFetchInterrupted(ctx, fetchErr, reqDeadlineFromParent) {
					res.ProbeIncomplete = true
				}
				res.Error = fmt.Sprintf("fetch jwks_uri %s: %v", jwksURL, fetchErr)
				return res
			}
			if unmarshalErr := json.Unmarshal(fetched, &doc); unmarshalErr != nil {
				res.Error = fmt.Sprintf("parse JWKS JSON from %s: %v", jwksURL, unmarshalErr)
				return res
			}
		}
	}

	if len(doc.Keys) == 0 && len(res.SupportedSigningAlgs) == 0 {
		res.Error = "JWKS document contains no keys"
		return res
	}

	for _, k := range doc.Keys {
		if strings.EqualFold(k.Use, "enc") {
			continue
		}
		summary := evaluateJWKEntry(k, pol)
		if summary.Posture == string(model.PosturePQCReady) {
			res.PQCAuthActive = true
		}
		res.Keys = append(res.Keys, summary)
	}
	for _, alg := range res.SupportedSigningAlgs {
		if d := pol.EvaluateSigningAlg(alg); d.Posture == model.PosturePQCReady && d.Reason == "" {
			res.PQCAuthActive = true
		}
	}

	return res
}

func validateJWKSFollowURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" {
		return "", fmt.Errorf("invalid or non-HTTPS jwks_uri %q", raw)
	}
	if isBlockedIMDSHostname(u.Hostname()) {
		return "", fmt.Errorf("refusing jwks_uri targeting metadata host %q", u.Hostname())
	}
	return u.String(), nil
}

func isJWKSFetchInterrupted(ctx context.Context, err error, reqDeadlineFromParent bool) bool {
	if err == nil {
		return false
	}
	if isParentContextError(ctx, err) {
		return true
	}
	return (isNetTimeoutError(err) || errors.Is(err, context.DeadlineExceeded)) && (reqDeadlineFromParent || ctx.Err() != nil)
}

func fetchJWKSBytes(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	limited := io.LimitReader(resp.Body, maxJWKSBodyBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(data) > maxJWKSBodyBytes {
		return nil, fmt.Errorf("response from %s exceeds %d byte limit", rawURL, maxJWKSBodyBytes)
	}
	return data, nil
}

func evaluateJWKEntry(k jwkEntry, pol policy.Policy) JWKSKeySummary {
	s := JWKSKeySummary{
		Kid:   strings.TrimSpace(k.Kid),
		Kty:   strings.TrimSpace(k.Kty),
		Alg:   strings.TrimSpace(k.Alg),
		Use:   strings.TrimSpace(k.Use),
		Curve: strings.TrimSpace(k.Crv),
	}

	upperKty := strings.ToUpper(s.Kty)
	var d policy.Decision

	switch upperKty {
	case "OCT":
		s.Canonical = "symmetric-oct"
		d = policy.Decision{Posture: model.PostureQuantumSafe}
	case "RSA":
		if bits := jwkRSAModulusBits(k.N); bits > 0 {
			s.RSABits = bits
			s.Canonical = fmt.Sprintf("RSA-%d", bits)
			d = pol.EvaluateRSA(bits)
		} else {
			s.Canonical = "RSA-unknown"
			d = policy.Decision{
				Posture: model.PostureQuantumVulnerable,
				Reason:  "RSA JWK is missing a valid modulus `n`",
			}
		}
	case "EC":
		curve := normalizeJWKCurve(s.Curve)
		s.Curve = curve
		s.Canonical = "EC-" + curve
		d = pol.EvaluateECDSACurve(curve)
	case "OKP":
		algName := s.Curve
		if algName == "" {
			algName = s.Alg
		}
		if algName == "" {
			algName = "EdDSA"
		}
		s.Canonical = algName
		d = pol.EvaluateSigningAlg(algName)
		if d.Posture == "" {
			d = policy.Decision{
				Posture: model.PostureQuantumVulnerable,
				Reason:  fmt.Sprintf("classical OKP key %q is quantum-vulnerable", algName),
			}
		}
	case "AKP":
		algName := s.Alg
		if algName == "" {
			algName = s.Curve
		}
		s.Canonical = algName
		d = pol.EvaluateSigningAlg(algName)
	default:
		if s.Alg != "" {
			s.Canonical = s.Alg
			d = pol.EvaluateSigningAlg(s.Alg)
		}
	}

	if d.Posture == "" {
		s.Canonical = fmt.Sprintf("%s/%s", s.Kty, s.Alg)
		d = policy.Decision{
			Posture: model.PostureQuantumVulnerable,
			Reason:  fmt.Sprintf("unrecognized JWK signing key type %q (alg=%q)", s.Kty, s.Alg),
		}
	}
	s.Posture = string(d.Posture)
	s.NISTLevel = d.NISTLevel
	s.Reason = d.Reason
	return s
}

func jwkRSAModulusBits(nB64 string) int {
	nB64 = strings.TrimSpace(nB64)
	if nB64 == "" {
		return 0
	}
	raw, err := base64.RawURLEncoding.DecodeString(nB64)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(nB64)
		if err != nil {
			return 0
		}
	}
	if len(raw) == 0 {
		return 0
	}
	return new(big.Int).SetBytes(raw).BitLen()
}

func normalizeJWKCurve(crv string) string {
	switch strings.ToUpper(strings.TrimSpace(crv)) {
	case "P-256", "P256", "SECP256R1":
		return "P-256"
	case "P-256K", "SECP256K1":
		return "P-256K"
	case "P-384", "P384", "SECP384R1":
		return "P-384"
	case "P-521", "P521", "SECP521R1":
		return "P-521"
	default:
		return strings.TrimSpace(crv)
	}
}

func evaluateJWKSProbe(r JWKSProbeResult, pol policy.Policy, scan *model.ScanResult) {
	fileRef := r.Target
	if r.Error != "" {
		scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
			Fingerprint:    policy.Fingerprint(policy.RuleAsymWeak, fileRef, "jwks-probe-error"),
			RuleID:         policy.RuleAsymWeak,
			File:           fileRef,
			Line:           1,
			Message:        fmt.Sprintf("Live JWKS/OIDC probe failed for %s: %s", r.Target, r.Error),
			Remediation:    "Verify JWKS/OIDC endpoint reachability, HTTPS certificate trust, and valid JSON response.",
			Severity:       model.SeverityError,
			Posture:        model.PostureQuantumVulnerable,
			AuditStatus:    model.AuditNeedsValidation,
			EvidenceSource: model.EvidenceWire,
		})
		return
	}

	for idx, k := range r.Keys {
		posture := model.Posture(k.Posture)
		scan.Assets = append(scan.Assets, model.Asset{
			BomRef:           fmt.Sprintf("alg:%s:jwk-%d", fileRef, idx),
			Name:             fmt.Sprintf("JWKS %s (kid=%s)", k.Canonical, k.Kid),
			AssetType:        "algorithm",
			Primitive:        "signature",
			File:             fileRef,
			Posture:          posture,
			NISTQuantumLevel: k.NISTLevel,
		})
		if k.Reason != "" {
			kidLabel := k.Kid
			if kidLabel == "" {
				kidLabel = fmt.Sprintf("#%d", idx)
			}
			scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, fileRef, fmt.Sprintf("live-jwks-key:%s:%s", kidLabel, k.Canonical)),
				RuleID:      policy.RuleAsymWeak,
				File:        fileRef,
				Line:        1,
				Message:     fmt.Sprintf("Live JWKS endpoint %s publishes signing key %q (%s): %s", r.Target, kidLabel, k.Canonical, k.Reason),
				Remediation: "Rotate JWKS/OIDC signing keys to ML-DSA-65/87 (AKP JWK) or interim ECDSA P-384 / RSA-3072+ and retire legacy RSA-2048/P-256 keys.",
				Severity:    model.SeverityError,
				Posture:     posture,
			})
		}
	}

	for _, alg := range r.SupportedSigningAlgs {
		upper := strings.ToUpper(strings.TrimSpace(alg))
		if upper == "" || strings.HasPrefix(upper, "HS") || upper == "NONE" {
			continue
		}
		d := pol.EvaluateSigningAlg(alg)
		if d.Posture == "" {
			continue
		}
		if d.Reason != "" {
			scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, fileRef, "live-oidc-alg:"+alg),
				RuleID:      policy.RuleAsymWeak,
				File:        fileRef,
				Line:        1,
				Message:     fmt.Sprintf("Live OIDC endpoint %s advertises id_token_signing_alg %q: %s", r.Target, alg, d.Reason),
				Remediation: "Remove classical signing algorithms from OIDC discovery once relying parties support ML-DSA-65/87 (or interim ES384).",
				Severity:    pol.AuthFindingSeverity(model.SeverityWarning),
				Posture:     d.Posture,
			})
		}
	}
}

// --- Zero-config JWKS / OIDC target discovery extractor ---

func extractJWKSTargets(relPath string, data []byte) []DiscoveredTarget {
	docs, err := decodeYAMLDocumentsForDiscover(data)
	if err != nil {
		return nil
	}
	var out []DiscoveredTarget
	visited := 0
	for _, doc := range docs {
		walkYAMLForJWKSTargets(relPath, doc, false, make(map[*yaml.Node]bool), &visited, 0, &out)
	}
	return out
}

func decodeYAMLDocumentsForDiscover(data []byte) ([]*yaml.Node, error) {
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	var docs []*yaml.Node
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if doc.Kind != 0 {
			docs = append(docs, &doc)
		}
	}
	return docs, nil
}

func walkYAMLForJWKSTargets(relPath string, node *yaml.Node, inJWTRules bool, active map[*yaml.Node]bool, visited *int, depth int, out *[]DiscoveredTarget) {
	if node == nil || depth > maxDiscoverYAMLDepth || *visited >= maxDiscoverYAMLNodes {
		return
	}
	*visited++
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		walkYAMLForJWKSTargets(relPath, node.Alias, inJWTRules, active, visited, depth+1, out)
		return
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			walkYAMLForJWKSTargets(relPath, ch, inJWTRules, active, visited, depth+1, out)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			kNode := node.Content[i]
			if kNode != nil && kNode.Kind == yaml.AliasNode && kNode.Alias != nil {
				kNode = kNode.Alias
			}
			rawValNode := node.Content[i+1]
			vNode := rawValNode
			if vNode != nil && vNode.Kind == yaml.AliasNode && vNode.Alias != nil {
				vNode = vNode.Alias
			}
			if kNode == nil || vNode == nil || kNode.Kind != yaml.ScalarNode {
				continue
			}
			keyLower := strings.ToLower(strings.TrimSpace(kNode.Value))
			nextInJWTRules := inJWTRules || keyLower == "jwtrules" || keyLower == "jwt_rules"

			if vNode.Kind == yaml.ScalarNode && (vNode.Tag == "" || vNode.Tag == "!!str") {
				val := strings.TrimSpace(vNode.Value)
				switch {
				case keyLower == "jwksuri" || keyLower == "jwks_uri" || keyLower == "jwksurl" || keyLower == "jwks_url":
					if dt, ok := buildDiscoveredJWKSURL(TargetJWKS, val, relPath, vNode.Line); ok {
						*out = append(*out, dt)
					}
				case keyLower == "oidc_issuer" || keyLower == "oidcissuer" || keyLower == "issueruri" || keyLower == "issuer_uri" ||
					(inJWTRules && keyLower == "issuer"):
					if dt, ok := buildDiscoveredJWKSURL(TargetOIDC, val, relPath, vNode.Line); ok {
						*out = append(*out, dt)
					}
				}
			} else {
				// Pass rawValNode (preserving yaml.AliasNode) so the cycle guard in `active` fires cleanly.
				walkYAMLForJWKSTargets(relPath, rawValNode, nextInJWTRules, active, visited, depth+1, out)
			}
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
}

func buildDiscoveredJWKSURL(kind TargetKind, rawURL, relPath string, line int) (DiscoveredTarget, bool) {
	s := strings.TrimSpace(rawURL)
	if !strings.HasPrefix(strings.ToLower(s), "https://") {
		return DiscoveredTarget{}, false
	}
	if strings.Contains(s, "${") || strings.Contains(s, "{{") || strings.Contains(s, "%{") {
		return DiscoveredTarget{}, false
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return DiscoveredTarget{}, false
	}
	host, ok := normalizeDiscoveredHost(u.Hostname())
	if !ok {
		return DiscoveredTarget{}, false
	}
	if isBlockedIMDSHostname(host) {
		return DiscoveredTarget{}, false
	}
	if ip := net.ParseIP(host); ip != nil && isDisallowedSSRFIP(ip, false) {
		return DiscoveredTarget{}, false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	} else {
		pNum, pErr := strconv.Atoi(port)
		if pErr != nil || pNum < 1 || pNum > 65535 {
			return DiscoveredTarget{}, false
		}
		port = strconv.Itoa(pNum)
	}
	rest := net.JoinHostPort(host, port) + u.EscapedPath()
	if u.RawQuery != "" {
		rest += "?" + u.RawQuery
	}
	t, err := parseJWKSOrOIDCTarget(kind, s, rest)
	if err != nil {
		return DiscoveredTarget{}, false
	}
	return DiscoveredTarget{
		Target:     t,
		SourceFile: relPath,
		SourceKind: "jwks",
		Line:       line,
	}, true
}
