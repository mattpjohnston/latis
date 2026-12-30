package policy

import "github.com/mattpjohnston/latis/internal/model"

// Canonical RuleID constants shared across scanners, diff-gate, and SARIF output.
const (
	RuleTLSVersion                      model.RuleID = "LATIS-TLS-001"
	RuleTLSKEX                          model.RuleID = "LATIS-TLS-002"
	RuleSSHKEX                          model.RuleID = "LATIS-SSH-001"
	RuleSSHAuth                         model.RuleID = "LATIS-SSH-002"
	RuleAsymWeak                        model.RuleID = "LATIS-ASYM-001"
	RuleCertWeak                        model.RuleID = "LATIS-CERT-001"
	RuleDepFloor                        model.RuleID = "LATIS-DEP-001"
	RuleIaCWeak                         model.RuleID = "LATIS-IAC-001"
	RuleCompatMismatch                  model.RuleID = "LATIS-COMPAT-001"
	RuleGateTLSDowngrade                model.RuleID = "LATIS-GATE-001"
	RuleGateSSHDowngrade                model.RuleID = "LATIS-GATE-002"
	RuleGateNewClassical                model.RuleID = "LATIS-GATE-003"
	RuleHardeningWAF                    model.RuleID = "LATIS-HARD-001"
	RuleHardeningAccess                 model.RuleID = "LATIS-HARD-002"
	RuleHardeningAPISchema              model.RuleID = "LATIS-HARD-003"
	RuleHardeningExposureDrift          model.RuleID = "LATIS-HARD-004"
	RuleGateHardeningRegression         model.RuleID = "LATIS-GATE-004"
	RuleAgentSecRemoteTransport         model.RuleID = "LATIS-AGENT-001"
	RuleAgentSecSecretInConfig          model.RuleID = "LATIS-AGENT-002" //nolint:gosec // 2026-12-26: G101 false positive on canonical rule ID constant name, not a credential
	RuleAgentSecUnsafeSandbox           model.RuleID = "LATIS-AGENT-003"
	RuleAgentSecPathScope               model.RuleID = "LATIS-AGENT-004"
	RuleAgentSecCITrigger               model.RuleID = "LATIS-AGENT-005"
	RuleAgentSecPolicyInvalid           model.RuleID = "LATIS-AGENT-006"
	RuleAgentSecToolCommandTaint        model.RuleID = "LATIS-AGENT-007"
	RuleAgentSecToolSSRF                model.RuleID = "LATIS-AGENT-008"
	RuleAgentSecToolPathTraversal       model.RuleID = "LATIS-AGENT-009"
	RuleAgentSecCredentialLeak          model.RuleID = "LATIS-AGENT-010" //nolint:gosec // 2026-12-29: G101 false positive on canonical rule ID constant name, not a credential
	RuleGateAgentSecRegression          model.RuleID = "LATIS-GATE-005"
	RuleSupplyChainUnpinnedAction       model.RuleID = "LATIS-SC-001"
	RuleSupplyChainUnpinnedImage        model.RuleID = "LATIS-SC-002"
	RuleSupplyChainExcessiveTokenScope  model.RuleID = "LATIS-SC-003" //nolint:gosec // 2026-09-30: G101 matches the rule name. The literal is a canonical rule ID.
	RuleSupplyChainUnsafeRemoteExec     model.RuleID = "LATIS-SC-004"
	RuleSupplyChainTokenExposure        model.RuleID = "LATIS-SC-005" //nolint:gosec // 2026-09-30: G101 matches the rule name. The literal is a canonical rule ID.
	RuleSupplyChainTemplateInjection    model.RuleID = "LATIS-SC-006"
	RuleSupplyChainPersistedCredentials model.RuleID = "LATIS-SC-007" //nolint:gosec // 2026-12-30: G101 matches the rule name. The literal is a canonical rule ID.
	RuleGateSupplyChainRegression       model.RuleID = "LATIS-GATE-006"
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
	{
		ID:               RuleAgentSecRemoteTransport,
		Pack:             model.PackAgentSec,
		Name:             "InsecureAgentRemoteTransport",
		ShortDescription: "MCP or coding-agent remote server uses unencrypted or untrusted transport",
		FullDescription:  "Remote MCP and coding-agent tool endpoints must enforce HTTPS/TLS transport and avoid plaintext HTTP, ws://, or disabled TLS certificate verification.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleAgentSecSecretInConfig,
		Pack:             model.PackAgentSec,
		Name:             "PlaintextSecretInAgentConfig",
		ShortDescription: "Coding-agent or MCP configuration embeds hardcoded credentials or inline tokens",
		FullDescription:  "Agent and MCP configuration files committed to repositories must reference secret-store or environment bindings rather than embedding literal API keys, bearer tokens, or passwords.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleAgentSecUnsafeSandbox,
		Pack:             model.PackAgentSec,
		Name:             "UnsafeAgentSandboxOrAutoApprove",
		ShortDescription: "Coding-agent configuration disables sandboxing or enables unrestricted shell/tool execution",
		FullDescription:  "Coding-agent and MCP configurations must keep filesystem/process sandboxing enabled and avoid bypass flags, wildcard command auto-approval, or privileged host mounts.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleAgentSecPathScope,
		Pack:             model.PackAgentSec,
		Name:             "ExcessiveAgentPathOrWorkspaceScope",
		ShortDescription: "Coding-agent or MCP filesystem tool is granted traversal, root, or sensitive host path access",
		FullDescription:  "Filesystem and workspace roots exposed to coding agents or MCP servers must remain confined to explicit repository scopes without parent traversal, home-directory secrets, or host root paths.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleAgentSecCITrigger,
		Pack:             model.PackAgentSec,
		Name:             "UntrustedAgentCITriggerOrPermissions",
		ShortDescription: "CI workflow runs coding-agent or privileged automation on untrusted triggers or excessive permissions",
		FullDescription:  "CI workflows invoking coding agents or repository mutations must restrict untrusted pull_request_target/comment triggers, pin actions, and scope GITHUB_TOKEN permissions to least privilege.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleAgentSecPolicyInvalid,
		Pack:             model.PackAgentSec,
		Name:             "InvalidOrOverbroadAgentPolicy",
		ShortDescription: "Repository .latis/agent-policy.json fails strict schema validation or grants unrestricted write scope",
		FullDescription:  "Declared .latis/agent-policy.json specifications must parse under strict duplicate-key and schema validation with bounded tool allowlists and confined repository-relative write globs.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleAgentSecToolCommandTaint,
		Pack:             model.PackAgentSec,
		Name:             "ToolArgumentCommandInjection",
		ShortDescription: "MCP or agent tool handler passes caller-controlled arguments to a shell or code evaluator",
		FullDescription:  "Tool handlers must run programs with a constant binary and argument vector. Interpolating tool arguments into shell strings, sh -c scripts, or eval lets a prompt-injected caller execute arbitrary commands.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleAgentSecToolSSRF,
		Pack:             model.PackAgentSec,
		Name:             "ToolArgumentServerSideRequestForgery",
		ShortDescription: "MCP or agent tool handler requests a caller-controlled URL without a host guard",
		FullDescription:  "Tool handlers that fetch URLs derived from tool arguments must pin the scheme and host, check an explicit host allowlist, or reject private, loopback, and cloud metadata addresses before connecting.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleAgentSecToolPathTraversal,
		Pack:             model.PackAgentSec,
		Name:             "ToolArgumentPathTraversal",
		ShortDescription: "MCP or agent tool handler uses a caller-controlled path without root confinement",
		FullDescription:  "Tool handlers that read or write paths derived from tool arguments must confine the resolved path to an explicit root before filesystem access, so parent traversal and absolute paths cannot escape it.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleAgentSecCredentialLeak,
		Pack:             model.PackAgentSec,
		Name:             "ToolEnvironmentCredentialExposure",
		ShortDescription: "MCP or agent tool handler exposes environment credentials in results, logs, or requests",
		FullDescription:  "Tool handlers must not return, log, or transmit the full process environment or secret environment variables, because tool results and logs enter model context and transcripts.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleGateAgentSecRegression,
		Pack:             model.PackAgentSec,
		Name:             "AgentSecurityPostureRegression",
		ShortDescription: "Pull request introduces an agent-security violation or expands .latis/agent-policy.json authority",
		FullDescription:  "Comparing base vs head posture shows a new coding-agent, MCP, or CI security violation was introduced, an inline exemption was added without base approval, or .latis/agent-policy.json expanded permitted agent actions.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleSupplyChainUnpinnedAction,
		Pack:             model.PackSupplyChain,
		Name:             "UnpinnedCIReference",
		ShortDescription: "External CI action, reusable workflow, or include uses a mutable reference",
		FullDescription:  "Pin external GitHub Actions and GitLab CI includes to full lowercase commit SHAs to prevent upstream changes from altering builds.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleSupplyChainUnpinnedImage,
		Pack:             model.PackSupplyChain,
		Name:             "UnpinnedContainerImage",
		ShortDescription: "Container image reference lacks an immutable SHA-256 digest",
		FullDescription:  "Pin external container images to verified SHA-256 digests in CI and build or deployment manifests.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleSupplyChainExcessiveTokenScope,
		Pack:             model.PackSupplyChain,
		Name:             "ExcessiveCITokenPermissions",
		ShortDescription: "CI workflow lacks an explicit least-privilege token scope",
		FullDescription:  "Set explicit least-privilege workflow permissions and grant write access only to the jobs that need it.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleSupplyChainUnsafeRemoteExec,
		Pack:             model.PackSupplyChain,
		Name:             "UnverifiedRemoteExecution",
		ShortDescription: "Build or CI runs a remote download without an integrity check",
		FullDescription:  "Verify downloaded executables against a trusted checksum or signature, and pin remote package installs to verified commits or hashes.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleSupplyChainTokenExposure,
		Pack:             model.PackSupplyChain,
		Name:             "UnsafeRegistryCredentialsOrVerification",
		ShortDescription: "Build or CI embeds registry credentials or disables registry verification",
		FullDescription:  "Bind credentials through the CI secret store and keep registry transport and integrity verification enabled.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleSupplyChainTemplateInjection,
		Pack:             model.PackSupplyChain,
		Name:             "GitHubActionsTemplateInjection",
		ShortDescription: "Untrusted GitHub Actions expression interpolated directly in a shell run script",
		FullDescription:  "Interpolating untrusted GitHub event fields directly inside run: scripts enables command injection. Pass the expression through a step env: variable and quote it in the shell script.",
		DefaultSeverity:  model.SeverityError,
	},
	{
		ID:               RuleSupplyChainPersistedCredentials,
		Pack:             model.PackSupplyChain,
		Name:             "CheckoutPersistedCredentials",
		ShortDescription: "actions/checkout persists workflow Git credentials without persist-credentials: false",
		FullDescription:  "actions/checkout persists the workflow token for subsequent Git commands in the job by default. Set with.persist-credentials: false on workflows with write permissions or external steps unless a later step must authenticate to Git.",
		DefaultSeverity:  model.SeverityWarning,
	},
	{
		ID:               RuleGateSupplyChainRegression,
		Pack:             model.PackSupplyChain,
		Name:             "SupplyChainPostureRegression",
		ShortDescription: "Pull request introduces a supply-chain security regression",
		FullDescription:  "Comparing base and head shows a new supply-chain violation, lost immutable pin, widened CI token permission, or unapproved inline exemption.",
		DefaultSeverity:  model.SeverityError,
	},
}

// Rules returns a copy of the canonical rule registry used by SARIF output and docs.
func Rules() []model.RuleMeta {
	out := make([]model.RuleMeta, len(canonicalRules))
	copy(out, canonicalRules)
	return out
}

// IsAgentSecRule reports whether id belongs to the agent-sec rule pack.
func IsAgentSecRule(id model.RuleID) bool {
	switch id {
	case RuleAgentSecRemoteTransport,
		RuleAgentSecSecretInConfig,
		RuleAgentSecUnsafeSandbox,
		RuleAgentSecPathScope,
		RuleAgentSecCITrigger,
		RuleAgentSecPolicyInvalid,
		RuleAgentSecToolCommandTaint,
		RuleAgentSecToolSSRF,
		RuleAgentSecToolPathTraversal,
		RuleAgentSecCredentialLeak,
		RuleGateAgentSecRegression:
		return true
	default:
		return false
	}
}

// IsSupplyChainRule reports whether id belongs to the supply-chain rule pack.
func IsSupplyChainRule(id model.RuleID) bool {
	switch id {
	case RuleSupplyChainUnpinnedAction,
		RuleSupplyChainUnpinnedImage,
		RuleSupplyChainExcessiveTokenScope,
		RuleSupplyChainUnsafeRemoteExec,
		RuleSupplyChainTokenExposure,
		RuleSupplyChainTemplateInjection,
		RuleSupplyChainPersistedCredentials,
		RuleGateSupplyChainRegression:
		return true
	default:
		return false
	}
}
