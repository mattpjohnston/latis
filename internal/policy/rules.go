package policy

import "github.com/mattpjohnston/latis/internal/model"

// Canonical RuleID constants shared across scanners, diff-gate, and SARIF output.
const (
	RuleTLSVersion       model.RuleID = "LATIS-TLS-001"
	RuleTLSKEX           model.RuleID = "LATIS-TLS-002"
	RuleSSHKEX           model.RuleID = "LATIS-SSH-001"
	RuleSSHAuth          model.RuleID = "LATIS-SSH-002"
	RuleAsymWeak         model.RuleID = "LATIS-ASYM-001"
	RuleCertWeak         model.RuleID = "LATIS-CERT-001"
	RuleDepFloor         model.RuleID = "LATIS-DEP-001"
	RuleIaCWeak          model.RuleID = "LATIS-IAC-001"
	RuleCompatMismatch   model.RuleID = "LATIS-COMPAT-001"
	RuleGateTLSDowngrade model.RuleID = "LATIS-GATE-001"
	RuleGateSSHDowngrade model.RuleID = "LATIS-GATE-002"
	RuleGateNewClassical model.RuleID = "LATIS-GATE-003"
)

var canonicalRules = []model.RuleMeta{
	{
		ID:               RuleTLSVersion,
		Name:             "ClassicalTLSVersion",
		ShortDescription: "TLS protocol version below 1.3 prevents post-quantum hybrid key exchange",
		FullDescription:  "Post-quantum hybrid key exchange (RFC 10024 X25519MLKEM768) requires TLS 1.3. Permitting TLS 1.2 or older exposes connections to classical-only harvest-now-decrypt-later downgrade.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleTLSKEX,
		Name:             "ClassicalOnlyTLSKeyExchange",
		ShortDescription: "TLS key exchange restricts curves/groups to classical-only algorithms",
		FullDescription:  "Explicit curve or group lists lacking ML-KEM hybrid groups (such as X25519MLKEM768 or SecP384r1MLKEM1024) suppress modern runtime PQC defaults.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleSSHKEX,
		Name:             "ClassicalOnlySSHKex",
		ShortDescription: "OpenSSH KexAlgorithms uses classical-only or out-of-policy key exchange",
		FullDescription:  "OpenSSH daemon/client KexAlgorithms should prefer RFC 10042 mlkem768x25519-sha256.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleSSHAuth,
		Name:             "ClassicalSSHAuth",
		ShortDescription: "OpenSSH host or user key authentication permits quantum-vulnerable algorithms",
		FullDescription:  "HostKeyAlgorithms and PubkeyAcceptedAlgorithms should migrate toward composite ML-DSA (OpenSSH 10.6+) or explicit P-384 / RSA-3072 stopgaps.",
		DefaultSeverity:  model.SeverityWarning,
	},
	{
		ID:               RuleAsymWeak,
		Name:             "WeakAsymmetricAlgorithm",
		ShortDescription: "Quantum-vulnerable asymmetric key size or signature algorithm",
		FullDescription:  "NSA PP-26-4956 flags RSA < 3072 bits, non-P-384/P-521 curves (such as P-256/ES256), and classical EdDSA where ML-DSA or P-384/RSA-3072 stopgaps apply.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleCertWeak,
		Name:             "QuantumVulnerableCertificate",
		ShortDescription: "X.509 certificate uses a quantum-vulnerable key or signature algorithm",
		FullDescription:  "Certificates signed with or containing RSA < 3072 bits or classical P-256/Ed25519 keys should move to ML-DSA (private PKI/mTLS) or P-384/RSA-3072 interim stopgaps.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleDepFloor,
		Name:             "RuntimeBelowPQCFloor",
		ShortDescription: "Runtime, container image, or cryptographic dependency predates PQC support",
		FullDescription:  "Tracks verified PQC floors: OpenSSL >= 3.5, Go >= 1.24, Node >= 24.7 + jose >= 6.1.0, rustls >= 0.23.27 (aws-lc-rs, not ring), JDK >= 24 / BouncyCastle >= 1.79.",
		DefaultSeverity:  model.SeverityWarning,
	},
	{
		ID:               RuleIaCWeak,
		Name:             "CloudIaCClassicalTLSDefault",
		ShortDescription: "Infrastructure-as-Code listener uses or silently defaults to classical TLS policy",
		FullDescription:  "AWS ALB/NLB TLS listeners without an explicit ssl_policy silently default to ELBSecurityPolicy-2016-08 instead of ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleCompatMismatch,
		Name:             "CrossFilePQCRuntimeMismatch",
		ShortDescription: "PQC configuration enabled without matching runtime version floor in repo",
		FullDescription:  "Enabling X25519MLKEM768 or ML-DSA configs while Dockerfiles pin OpenSSL < 3.5 or go.mod pins Go < 1.24 causes compilation or startup crashes.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleGateTLSDowngrade,
		Name:             "PQCTLSDowngradeRegression",
		ShortDescription: "Pull request removes or downgrades post-quantum TLS key exchange",
		FullDescription:  "Comparing base vs head posture shows TLS 1.3 hybrid ML-KEM protection was removed or downgraded to TLS 1.2 / classical curves.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleGateSSHDowngrade,
		Name:             "PQCSSHDowngradeRegression",
		ShortDescription: "Pull request removes or downgrades post-quantum SSH key exchange",
		FullDescription:  "Comparing base vs head posture shows OpenSSH ML-KEM hybrid key exchange was removed or downgraded to classical-only KEX.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleGateNewClassical,
		Name:             "NewClassicalCryptoIntroduced",
		ShortDescription: "Pull request introduces new quantum-vulnerable cryptography",
		FullDescription:  "A new file or change adds quantum-vulnerable asymmetric cryptography without an approved stopgap or waiver.",
		DefaultSeverity:  model.SeverityError,
	},
}

// Rules returns a copy of the canonical rule registry used by SARIF output and docs.
func Rules() []model.RuleMeta {
	out := make([]model.RuleMeta, len(canonicalRules))
	copy(out, canonicalRules)
	return out
}
