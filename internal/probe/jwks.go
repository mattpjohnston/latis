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
	"net/url"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const (
	maxJWKSBodyBytes = 1 << 20 // 1 MiB cap for JWKS / OIDC discovery documents
	maxJWKSRedirects = 5
)

// JWKSKeySummary captures one public signing key discovered from a live JWKS endpoint.
type JWKSKeySummary struct {
	Kid       string `json:"kid,omitempty"`
	Kty       string `json:"kty"`
	Alg       string `json:"alg,omitempty"`
	Use       string `json:"use,omitempty"`
	Curve     string `json:"crv,omitempty"`
	RSABits   int    `json:"rsa_bits,omitempty"`
	Canonical string `json:"canonical"`
	Posture   string `json:"posture"`
	Reason    string `json:"reason,omitempty"`
}

// JWKSProbeResult captures a live JWKS or OIDC discovery signing-algorithm probe.
type JWKSProbeResult struct {
	Target               string           `json:"target"`
	URL                  string           `json:"url"`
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

// ProbeJWKS fetches and evaluates a live JWKS or OIDC discovery endpoint over HTTPS.
func ProbeJWKS(ctx context.Context, target Target, insecure bool, timeout time.Duration, pol policy.Policy) JWKSProbeResult {
	start := time.Now()
	endpointURL := "https://" + target.Addr
	res := JWKSProbeResult{
		Target: target.String(),
		URL:    endpointURL,
	}

	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: insecure, //nolint:gosec // explicit opt-in for internal/self-signed staging endpoints
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxJWKSRedirects {
				return fmt.Errorf("stopped after %d redirects", maxJWKSRedirects)
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("refusing redirect to non-HTTPS scheme %q", req.URL.Scheme)
			}
			return nil
		},
	}

	body, err := fetchJWKSBytes(ctx, client, endpointURL)
	if err != nil {
		res.Error = err.Error()
		res.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
		return res
	}

	jwksBody := body
	if target.Kind == TargetOIDC {
		var disc oidcDiscoveryDoc
		if err := json.Unmarshal(body, &disc); err != nil {
			res.Error = fmt.Sprintf("parse OIDC discovery JSON: %v", err)
			res.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
			return res
		}
		res.Issuer = strings.TrimSpace(disc.Issuer)
		res.JWKSURI = strings.TrimSpace(disc.JWKSURI)
		res.SupportedSigningAlgs = disc.IDTokenSigningAlgValuesSupported
		if res.JWKSURI == "" {
			res.Error = "OIDC discovery document missing jwks_uri"
			res.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
			return res
		}
		jwksURL, parseErr := url.Parse(res.JWKSURI)
		if parseErr != nil || !strings.EqualFold(jwksURL.Scheme, "https") || jwksURL.Hostname() == "" {
			res.Error = fmt.Sprintf("invalid or non-HTTPS jwks_uri %q", res.JWKSURI)
			res.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
			return res
		}
		jwksBody, err = fetchJWKSBytes(ctx, client, jwksURL.String())
		if err != nil {
			res.Error = fmt.Sprintf("fetch jwks_uri %s: %v", jwksURL.String(), err)
			res.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
			return res
		}
	}

	var doc jwksDocument
	if err := json.Unmarshal(jwksBody, &doc); err != nil {
		res.Error = fmt.Sprintf("parse JWKS JSON: %v", err)
		res.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
		return res
	}

	// Handle case where a jwks:// target actually returned an OIDC discovery document.
	if len(doc.Keys) == 0 && target.Kind == TargetJWKS {
		var disc oidcDiscoveryDoc
		if json.Unmarshal(jwksBody, &disc) == nil && disc.JWKSURI != "" {
			res.Issuer = strings.TrimSpace(disc.Issuer)
			res.JWKSURI = strings.TrimSpace(disc.JWKSURI)
			res.SupportedSigningAlgs = disc.IDTokenSigningAlgValuesSupported
			if jwksURL, parseErr := url.Parse(res.JWKSURI); parseErr == nil && strings.EqualFold(jwksURL.Scheme, "https") && jwksURL.Hostname() != "" {
				if fetched, fetchErr := fetchJWKSBytes(ctx, client, jwksURL.String()); fetchErr == nil {
					_ = json.Unmarshal(fetched, &doc)
				}
			}
		}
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

	res.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
	return res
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
		} else if s.Alg != "" {
			s.Canonical = s.Alg
			d = pol.EvaluateSigningAlg(s.Alg)
		} else {
			s.Canonical = "RSA-unknown"
			d = pol.EvaluateRSA(2048)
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
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, fileRef, "jwks-probe-error"),
			RuleID:      policy.RuleAsymWeak,
			File:        fileRef,
			Line:        1,
			Message:     fmt.Sprintf("Live JWKS/OIDC probe failed for %s: %s", r.Target, r.Error),
			Remediation: "Verify JWKS/OIDC endpoint reachability, HTTPS certificate trust, and valid JSON response.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
		})
		return
	}

	for idx, k := range r.Keys {
		posture := model.Posture(k.Posture)
		level := 0
		if posture == model.PosturePQCReady {
			level = 3
			if strings.Contains(strings.ToUpper(k.Canonical), "87") || strings.Contains(strings.ToUpper(k.Canonical), "256") {
				level = 5
			}
		}
		scan.Assets = append(scan.Assets, model.Asset{
			BomRef:           fmt.Sprintf("alg:%s:jwk-%d", fileRef, idx),
			Name:             fmt.Sprintf("JWKS %s (kid=%s)", k.Canonical, k.Kid),
			AssetType:        "algorithm",
			Primitive:        "signature",
			File:             fileRef,
			Posture:          posture,
			NISTQuantumLevel: level,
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
	for _, doc := range docs {
		walkYAMLForJWKSTargets(relPath, doc, false, 0, &out)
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

func walkYAMLForJWKSTargets(relPath string, node *yaml.Node, inJWTRules bool, depth int, out *[]DiscoveredTarget) {
	if node == nil || depth > maxDiscoverYAMLDepth {
		return
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			walkYAMLForJWKSTargets(relPath, ch, inJWTRules, depth+1, out)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			kNode := node.Content[i]
			vNode := node.Content[i+1]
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
				walkYAMLForJWKSTargets(relPath, vNode, nextInJWTRules, depth+1, out)
			}
		}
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
	port := u.Port()
	if port == "" {
		port = "443"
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
