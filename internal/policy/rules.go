package policy

import "github.com/mattpjohnston/latis/internal/model"

// Canonical RuleID constants shared across scanners, diff-gate, and SARIF output.
const (
	RuleTLSVersion              model.RuleID = "LATIS-TLS-001"
	RuleTLSKEX                  model.RuleID = "LATIS-TLS-002"
	RuleSSHKEX                  model.RuleID = "LATIS-SSH-001"
	RuleSSHAuth                 model.RuleID = "LATIS-SSH-002"
	RuleAsymWeak                model.RuleID = "LATIS-ASYM-001"
	RuleCertWeak                model.RuleID = "LATIS-CERT-001"
	RuleDepFloor                model.RuleID = "LATIS-DEP-001"
	RuleIaCWeak                 model.RuleID = "LATIS-IAC-001"
	RuleCompatMismatch          model.RuleID = "LATIS-COMPAT-001"
	RuleGateTLSDowngrade        model.RuleID = "LATIS-GATE-001"
	RuleGateSSHDowngrade        model.RuleID = "LATIS-GATE-002"
	RuleGateNewClassical        model.RuleID = "LATIS-GATE-003"
	RuleHardeningWAF            model.RuleID = "LATIS-HARD-001"
	RuleHardeningAccess         model.RuleID = "LATIS-HARD-002"
	RuleHardeningAPISchema      model.RuleID = "LATIS-HARD-003"
	RuleHardeningExposureDrift  model.RuleID = "LATIS-HARD-004"
	RuleGateHardeningRegression model.RuleID = "LATIS-GATE-004"
)

var canonicalRules = []model.RuleMeta{
	{
		ID:               RuleTLSVersion,
		Pack:             model.PackPQC,
		Name:             "ClassicalTLSVersion",
		ShortDescription: "TLS protocol version below 1.3 prevents post-quantum hybrid key exchange",
		FullDescription:  "Post-quantum hybrid key exchange (RFC 10024 X25519MLKEM768) requires TLS 1.3. Permitting TLS 1.2 or older exposes connections to classical-only harvest-now-decrypt-later downgrade.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleTLSKEX,
		Pack:             model.PackPQC,
		Name:             "ClassicalOnlyTLSKeyExchange",
		ShortDescription: "TLS key exchange restricts curves/groups to classical-only algorithms",
		FullDescription:  "Explicit curve or group lists lacking ML-KEM hybrid groups (such as X25519MLKEM768 or SecP384r1MLKEM1024) suppress modern runtime PQC defaults.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleSSHKEX,
		Pack:             model.PackPQC,
		Name:             "ClassicalOnlySSHKex",
		ShortDescription: "OpenSSH KexAlgorithms uses classical-only or out-of-policy key exchange",
		FullDescription:  "OpenSSH daemon/client KexAlgorithms should prefer RFC 10042 mlkem768x25519-sha256.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleSSHAuth,
		Pack:             model.PackPQC,
		Name:             "ClassicalSSHAuth",
		ShortDescription: "OpenSSH host or user key authentication permits quantum-vulnerable algorithms",
		FullDescription:  "HostKeyAlgorithms and PubkeyAcceptedAlgorithms should migrate toward composite ML-DSA (OpenSSH 10.6+) or explicit P-384 / RSA-3072 stopgaps.",
		DefaultSeverity:  model.SeverityWarning,
	},
	{
		ID:               RuleAsymWeak,
		Pack:             model.PackPQC,
		Name:             "WeakAsymmetricAlgorithm",
		ShortDescription: "Quantum-vulnerable asymmetric key size or signature algorithm",
		FullDescription:  "NSA PP-26-4956 flags RSA < 3072 bits, non-P-384/P-521 curves (such as P-256/ES256), and classical EdDSA where ML-DSA or P-384/RSA-3072 stopgaps apply.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleCertWeak,
		Pack:             model.PackPQC,
		Name:             "QuantumVulnerableCertificate",
		ShortDescription: "X.509 certificate uses a quantum-vulnerable key or signature algorithm",
		FullDescription:  "Certificates signed with or containing RSA < 3072 bits or classical P-256/Ed25519 keys should move to ML-DSA (private PKI/mTLS) or P-384/RSA-3072 interim stopgaps.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleDepFloor,
		Pack:             model.PackPQC,
		Name:             "RuntimeBelowPQCFloor",
		ShortDescription: "Runtime, container image, or cryptographic dependency predates PQC support",
		FullDescription:  "Tracks verified PQC floors: OpenSSL >= 3.5, Go >= 1.24, Node >= 24.7 + jose >= 6.1.0, rustls >= 0.23.27 (aws-lc-rs, not ring), JDK >= 24 / BouncyCastle >= 1.79.",
		DefaultSeverity:  model.SeverityWarning,
	},
	{
		ID:               RuleIaCWeak,
		Pack:             model.PackPQC,
		Name:             "CloudIaCClassicalTLSDefault",
		ShortDescription: "Infrastructure-as-Code listener uses or silently defaults to classical TLS policy",
		FullDescription:  "AWS ALB/NLB TLS listeners without an explicit ssl_policy silently default to ELBSecurityPolicy-2016-08 instead of ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleCompatMismatch,
		Pack:             model.PackPQC,
		Name:             "CrossFilePQCRuntimeMismatch",
		ShortDescription: "PQC configuration enabled without matching runtime version floor in repo",
		FullDescription:  "Enabling X25519MLKEM768 or ML-DSA configs while Dockerfiles pin OpenSSL < 3.5 or go.mod pins Go < 1.24 causes compilation or startup crashes.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleGateTLSDowngrade,
		Pack:             model.PackPQC,
		Name:             "PQCTLSDowngradeRegression",
		ShortDescription: "Pull request removes or downgrades post-quantum TLS key exchange",
		FullDescription:  "Comparing base vs head posture shows TLS 1.3 hybrid ML-KEM protection was removed or downgraded to TLS 1.2 / classical curves.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleGateSSHDowngrade,
		Pack:             model.PackPQC,
		Name:             "PQCSSHDowngradeRegression",
		ShortDescription: "Pull request removes or downgrades post-quantum SSH key exchange",
		FullDescription:  "Comparing base vs head posture shows OpenSSH ML-KEM hybrid key exchange was removed or downgraded to classical-only KEX.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleGateNewClassical,
		Pack:             model.PackPQC,
		Name:             "NewClassicalCryptoIntroduced",
		ShortDescription: "Pull request introduces new quantum-vulnerable cryptography",
		FullDescription:  "A new file or change adds quantum-vulnerable asymmetric cryptography without an approved stopgap or waiver.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleHardeningWAF,
		Pack:             model.PackHardening,
		Name:             "MissingWAFOrRateLimiting",
		ShortDescription: "Public ingress or gateway lacks WAF or rate-limiting enforcement",
		FullDescription:  "Internet-facing edge proxies, cloud load balancers, and API gateways should enforce WAF protection or explicit request rate limits to mitigate automated abuse.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleHardeningAccess,
		Pack:             model.PackHardening,
		Name:             "WeakAccessControlOrPermissiveIngress",
		ShortDescription: "Permissive ingress, wildcard IAM permissions, or missing strict identity authentication",
		FullDescription:  "Services and infrastructure should enforce least-privilege IAM policies, restricted ingress CIDRs, and strict mTLS or identity-based authentication.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleHardeningAPISchema,
		Pack:             model.PackHardening,
		Name:             "WeakAPISchemaOrGatewayAuth",
		ShortDescription: "OpenAPI or gateway specification lacks authentication, schema constraints, or HTTPS transport",
		FullDescription:  "API specifications and gateway definitions should require explicit authentication schemes, constrain input schemas, and enforce HTTPS server URLs.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleHardeningExposureDrift,
		Pack:             model.PackHardening,
		Name:             "LiveExposureDrift",
		ShortDescription: "Live endpoint reachability drifts from declared IaC exposure posture",
		FullDescription:  "An endpoint declared private or internal in infrastructure-as-code was verified reachable on a public network interface, indicating unintended exposure drift.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleGateHardeningRegression,
		Pack:             model.PackHardening,
		Name:             "HardeningPostureRegression",
		ShortDescription: "Pull request removes or weakens WAF, access control, or API schema hardening",
		FullDescription:  "Comparing base vs head posture shows WAF/rate-limiting, strict mTLS/identity auth, or API schema enforcement was removed or a new hardening violation was introduced.",
		DefaultSeverity:  model.SeverityError,
	},
}

// Rules returns a copy of the canonical rule registry used by SARIF output and docs.
func Rules() []model.RuleMeta {
	out := make([]model.RuleMeta, len(canonicalRules))
	copy(out, canonicalRules)
	return out
}
