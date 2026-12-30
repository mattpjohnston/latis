package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
)

// ProfileName identifies a built-in PQC policy profile.
type ProfileName string

// Built-in PQC policy profiles.
const (
	// ProfileNSAHybrid2026 mirrors NSA PP-26-4956 (Dec 2026) and IETF RFC 9954/10024/10042.
	ProfileNSAHybrid2026 ProfileName = "nsa-hybrid-2026"
	// ProfileQuantumLeap2027 accelerates full PQ authentication, certificate, and signing targets ahead of end-of-2027.
	ProfileQuantumLeap2027 ProfileName = "quantum-leap-2027"
	// ProfileCNSA20 enforces strict NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, no classical stopgaps).
	ProfileCNSA20 ProfileName = "cnsa-2.0"
)

// Policy owns every cryptographic and hardening threshold and rule decision so scanners stay data-driven.
type Policy struct {
	Profile                    ProfileName
	Pack                       model.PackID
	ExtraPacks                 []model.PackID `json:",omitempty"`
	FlagTestFiles              bool
	MinRSABits                 int
	MinPQCSigLevel             int
	MinPQCKEMLevel             int
	MinGoMinor                 int // Go 1.<MinGoMinor>
	MinOpenSSLMinor            int // OpenSSL 3.<MinOpenSSLMinor>
	MinAlpineMinor             int // Alpine 3.<MinAlpineMinor>
	MinOpenSSHMajor            int // OpenSSH <MinOpenSSHMajor>.<MinOpenSSHMinor> for 10.6+ features
	MinOpenSSHMinor            int
	MinNodeMajor               int
	MinNodeMLDSAMinor          int // Node 24.<MinNodeMLDSAMinor>
	MinJoseMajor               int
	MinJoseMinor               int
	MinRustlsMinor             int
	MinRustlsPatch             int
	AllowClassicalStopgap      bool
	AllowSntrupFallback        bool
	AllowBareEd25519HostKey    bool
	WarnNilGoCurvePrefs        bool
	RequireSSHPubkeyPinning    bool
	ElevateAuthFindings        bool
	TLSFlightWarnBytes         int
	TLSFlightHighRiskBytes     int
	HardeningSensitivePorts    []int
	HardeningSensitivePaths    []string
	HardeningJWTSensitivePaths []string
	HardeningBroadIPv4MinBits  int
	HardeningBroadIPv6MinBits  int
}

// Default returns the canonical Policy for a named profile.
func Default(name string) (Policy, error) {
	base := Policy{
		Pack:                       model.PackPQC,
		MinRSABits:                 3072,
		MinGoMinor:                 24,
		MinOpenSSLMinor:            5,
		MinAlpineMinor:             22,
		MinOpenSSHMajor:            10,
		MinOpenSSHMinor:            6,
		MinNodeMajor:               24,
		MinNodeMLDSAMinor:          7,
		MinJoseMajor:               6,
		MinJoseMinor:               1,
		MinRustlsMinor:             23,
		MinRustlsPatch:             27,
		RequireSSHPubkeyPinning:    true,
		TLSFlightWarnBytes:         4096,
		TLSFlightHighRiskBytes:     10000,
		HardeningSensitivePorts:    slices.Clone(defaultHardeningSensitivePorts),
		HardeningSensitivePaths:    slices.Clone(defaultHardeningSensitivePaths),
		HardeningJWTSensitivePaths: slices.Clone(defaultHardeningJWTSensitivePaths),
		HardeningBroadIPv4MinBits:  defaultHardeningBroadIPv4MinBits,
		HardeningBroadIPv6MinBits:  defaultHardeningBroadIPv6MinBits,
	}

	switch ProfileName(strings.ToLower(strings.TrimSpace(name))) {
	case "", ProfileNSAHybrid2026:
		base.Profile = ProfileNSAHybrid2026
		base.MinPQCSigLevel = 2
		base.MinPQCKEMLevel = 3
		base.AllowClassicalStopgap = true
		base.AllowSntrupFallback = true
		base.AllowBareEd25519HostKey = true
		return base, nil
	case ProfileQuantumLeap2027:
		base.Profile = ProfileQuantumLeap2027
		base.MinPQCSigLevel = 3
		base.MinPQCKEMLevel = 3
		base.AllowClassicalStopgap = false
		base.AllowSntrupFallback = false
		base.AllowBareEd25519HostKey = false
		base.WarnNilGoCurvePrefs = false
		base.ElevateAuthFindings = true
		return base, nil
	case ProfileCNSA20:
		base.Profile = ProfileCNSA20
		base.MinPQCSigLevel = 5
		base.MinPQCKEMLevel = 5
		base.AllowClassicalStopgap = false
		base.AllowSntrupFallback = false
		base.AllowBareEd25519HostKey = false
		base.WarnNilGoCurvePrefs = true
		base.ElevateAuthFindings = true
		return base, nil
	default:
		return Policy{}, fmt.Errorf("unknown policy profile %q (valid: %s, %s, %s)", name, ProfileNSAHybrid2026, ProfileQuantumLeap2027, ProfileCNSA20)
	}
}

// ParsePack parses a CLI or config pack identifier into a canonical model.PackID.
// An empty string defaults to model.PackPQC.
func ParsePack(raw string) (model.PackID, error) {
	switch model.PackID(strings.ToLower(strings.TrimSpace(raw))) {
	case "", model.PackPQC:
		return model.PackPQC, nil
	case model.PackHardening:
		return model.PackHardening, nil
	case model.PackAgentSec:
		return model.PackAgentSec, nil
	case model.PackSupplyChain:
		return model.PackSupplyChain, nil
	case model.PackAll:
		return model.PackAll, nil
	default:
		return "", fmt.Errorf("unknown rule pack %q (valid: %s, %s, %s, %s, %s)", raw, model.PackPQC, model.PackHardening, model.PackAgentSec, model.PackSupplyChain, model.PackAll)
	}
}

// EffectivePack returns p.Pack when valid, defaulting to model.PackPQC when unset or invalid.
func (p Policy) EffectivePack() model.PackID {
	if p.Pack == "" || !p.Pack.IsValid() {
		return model.PackPQC
	}
	return p.Pack
}

// IncludesPack reports whether target is enabled by p.EffectivePack() or p.ExtraPacks.
func (p Policy) IncludesPack(target model.PackID) bool {
	if !target.IsValid() {
		return false
	}
	if p.EffectivePack().Includes(target) {
		return true
	}
	return slices.Contains(p.ExtraPacks, target)
}

func (p Policy) normalizedExtraPacks() []model.PackID {
	if len(p.ExtraPacks) == 0 {
		return nil
	}
	eff := p.EffectivePack()
	seen := make(map[model.PackID]bool, len(p.ExtraPacks))
	out := make([]model.PackID, 0, len(p.ExtraPacks))
	for _, extra := range p.ExtraPacks {
		if !extra.IsValid() || eff.Includes(extra) || seen[extra] {
			continue
		}
		seen[extra] = true
		out = append(out, extra)
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}

// CanonicalDigest returns the stable SHA-256 digest ("sha256:<hex>") of this Policy
// with its effective pack and optional extra packs normalized.
func (p Policy) CanonicalDigest() string {
	p.Pack = p.EffectivePack()
	p.ExtraPacks = p.normalizedExtraPacks()
	b, err := json.Marshal(p)
	if err != nil {
		b = []byte(fmt.Sprintf("%+v", p))
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// AuditScopeKey identifies clean audit records for a policy and its active packs.
// Default PQC scans keep the bare profile name for backwards compatibility.
// Versioned pack labels invalidate clean audit records from earlier rule sets.
// Extra packs append sorted scope segments. Threshold overrides for hardening
// append a config digest to scope clean records to the selected thresholds.
func (p Policy) AuditScopeKey() string {
	pack := p.EffectivePack()
	extras := p.normalizedExtraPacks()
	if pack == model.PackPQC && len(extras) == 0 {
		return string(p.Profile)
	}
	base := string(p.Profile) + "+" + auditPackLabel(pack)
	for _, extra := range extras {
		base += "+" + auditPackLabel(extra)
	}
	if p.IncludesPack(model.PackHardening) {
		if cfgDigest := p.hardeningAuditConfigDigest(); cfgDigest != "" {
			return base + "+cfg-" + cfgDigest
		}
	}
	return base
}

func auditPackLabel(pack model.PackID) string {
	switch pack {
	case model.PackAll:
		return "all-v4"
	case model.PackSupplyChain:
		return "supply-chain-v2"
	case model.PackAgentSec:
		return "agent-sec-v2"
	default:
		return string(pack)
	}
}

// Decision captures a pure cryptographic policy evaluation result.
type Decision struct {
	Posture   model.Posture
	NISTLevel int
	Severity  model.Severity // optional severity override when non-empty
	Reason    string         // non-empty when the asset violates policy
}

// EvaluateRSA classifies an RSA key length under this policy.
func (p Policy) EvaluateRSA(bits int) Decision {
	if bits < p.MinRSABits {
		return Decision{
			Posture: model.PostureQuantumVulnerable,
			Reason:  fmt.Sprintf("RSA-%d key (< %d-bit stopgap minimum)", bits, p.MinRSABits),
		}
	}
	if !p.AllowClassicalStopgap {
		return Decision{
			Posture: model.PostureQuantumVulnerable,
			Reason:  fmt.Sprintf("classical RSA-%d disallowed under %s", bits, p.Profile),
		}
	}
	return Decision{Posture: model.PostureStopgap}
}

// EvaluateECDSACurve classifies an ECDSA curve name such as "P-384", "P-521", or "P-256".
func (p Policy) EvaluateECDSACurve(curveName string) Decision {
	switch curveName {
	case "P-384", "P-521":
		if !p.AllowClassicalStopgap {
			return Decision{
				Posture: model.PostureQuantumVulnerable,
				Reason:  fmt.Sprintf("classical ECDSA %s disallowed under %s", curveName, p.Profile),
			}
		}
		return Decision{Posture: model.PostureStopgap}
	default:
		return Decision{
			Posture: model.PostureQuantumVulnerable,
			Reason:  fmt.Sprintf("quantum-vulnerable curve %s (not P-384/P-521 or ML-DSA)", curveName),
		}
	}
}

// EvaluatePQCSig classifies a FIPS 204/205 post-quantum signature algorithm.
func (p Policy) EvaluatePQCSig(name string, nistLevel int) Decision {
	if nistLevel < p.MinPQCSigLevel {
		posture := model.PostureStopgap
		if p.AllowClassicalStopgap {
			posture = model.PostureQuantumVulnerable
		}
		return Decision{
			Posture:   posture,
			NISTLevel: nistLevel,
			Reason:    fmt.Sprintf("%s is NIST level %d (< %s level %d)", name, nistLevel, p.Profile, p.MinPQCSigLevel),
		}
	}
	return Decision{Posture: model.PosturePQCReady, NISTLevel: nistLevel}
}

// EvaluatePQCKEM classifies a FIPS 203 post-quantum key encapsulation mechanism.
func (p Policy) EvaluatePQCKEM(name string, nistLevel int) Decision {
	if nistLevel < p.MinPQCKEMLevel {
		posture := model.PostureStopgap
		if p.AllowClassicalStopgap {
			posture = model.PostureQuantumVulnerable
		}
		return Decision{
			Posture:   posture,
			NISTLevel: nistLevel,
			Reason:    fmt.Sprintf("%s is NIST level %d (< %s level %d)", name, nistLevel, p.Profile, p.MinPQCKEMLevel),
		}
	}
	return Decision{Posture: model.PosturePQCReady, NISTLevel: nistLevel}
}

// IsCompliantPosture reports whether posture satisfies this policy profile.
func (p Policy) IsCompliantPosture(posture model.Posture) bool {
	switch posture {
	case model.PosturePQCReady, model.PostureQuantumSafe:
		return true
	case model.PostureStopgap:
		return p.AllowClassicalStopgap
	default:
		return false
	}
}

// AuthFindingSeverity elevates authentication, certificate, and signing severities
// when the active profile enforces accelerated PQ auth deadlines.
func (p Policy) AuthFindingSeverity(defaultSev model.Severity) model.Severity {
	if !p.ElevateAuthFindings {
		return defaultSev
	}
	switch defaultSev {
	case model.SeverityWarning:
		return model.SeverityError
	case model.SeverityNote:
		return model.SeverityWarning
	default:
		return defaultSev
	}
}

// EvaluateTLSFlightBytes classifies a TLS server handshake flight size for PQ MTU/middlebox risk.
func (p Policy) EvaluateTLSFlightBytes(serverFlightBytes int) (string, bool) {
	warnThreshold := p.TLSFlightWarnBytes
	if warnThreshold <= 0 {
		warnThreshold = 4096
	}
	highThreshold := p.TLSFlightHighRiskBytes
	if highThreshold <= 0 {
		highThreshold = 10000
	}
	switch {
	case serverFlightBytes <= 0:
		return "unknown", false
	case serverFlightBytes >= highThreshold:
		return "high", true
	case serverFlightBytes >= warnThreshold:
		return "moderate", true
	default:
		return "low", false
	}
}

// LookupPQCSigLevel maps exact FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) parameter set names
// to their canonical display name and NIST security category (1, 2, 3, or 5).
func LookupPQCSigLevel(raw string) (canonical string, nistLevel int, ok bool) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(raw), "_", "-"))
	switch norm {
	case "ML-DSA-44", "MLDSA44":
		return "ML-DSA-44", 2, true
	case "ML-DSA-65", "MLDSA65":
		return "ML-DSA-65", 3, true
	case "ML-DSA-87", "MLDSA87":
		return "ML-DSA-87", 5, true
	case "SLH-DSA-SHA2-128S", "SLHDSASHA2128S":
		return "SLH-DSA-SHA2-128s", 1, true
	case "SLH-DSA-SHA2-128F", "SLHDSASHA2128F":
		return "SLH-DSA-SHA2-128f", 1, true
	case "SLH-DSA-SHAKE-128S", "SLHDSASHAKE128S":
		return "SLH-DSA-SHAKE-128s", 1, true
	case "SLH-DSA-SHAKE-128F", "SLHDSASHAKE128F":
		return "SLH-DSA-SHAKE-128f", 1, true
	case "SLH-DSA-SHA2-192S", "SLHDSASHA2192S":
		return "SLH-DSA-SHA2-192s", 3, true
	case "SLH-DSA-SHA2-192F", "SLHDSASHA2192F":
		return "SLH-DSA-SHA2-192f", 3, true
	case "SLH-DSA-SHAKE-192S", "SLHDSASHAKE192S":
		return "SLH-DSA-SHAKE-192s", 3, true
	case "SLH-DSA-SHAKE-192F", "SLHDSASHAKE192F":
		return "SLH-DSA-SHAKE-192f", 3, true
	case "SLH-DSA-SHA2-256S", "SLHDSASHA2256S":
		return "SLH-DSA-SHA2-256s", 5, true
	case "SLH-DSA-SHA2-256F", "SLHDSASHA2256F":
		return "SLH-DSA-SHA2-256f", 5, true
	case "SLH-DSA-SHAKE-256S", "SLHDSASHAKE256S":
		return "SLH-DSA-SHAKE-256s", 5, true
	case "SLH-DSA-SHAKE-256F", "SLHDSASHAKE256F":
		return "SLH-DSA-SHAKE-256f", 5, true
	default:
		return "", 0, false
	}
}

// EvaluateDigestAlg classifies a cryptographic digest algorithm used for signing.
func (p Policy) EvaluateDigestAlg(alg string) Decision {
	switch strings.ToUpper(strings.TrimSpace(alg)) {
	case "MD5", "SHA1", "SHA-1":
		return Decision{
			Posture: model.PostureQuantumVulnerable,
			Reason:  fmt.Sprintf("legacy collision-vulnerable digest algorithm %q", strings.TrimSpace(alg)),
		}
	case "SHA256", "SHA-256":
		return Decision{Posture: model.PostureStopgap}
	case "SHA384", "SHA-384", "SHA512", "SHA-512", "SHA3-384", "SHA3-512":
		return Decision{Posture: model.PostureQuantumSafe}
	default:
		return Decision{}
	}
}

// EvaluateSigningAlg classifies a signing algorithm across PKI, container signing, GPG, and JWKS/OIDC.
// Unrecognized inputs return an empty Decision (Posture == "").
func (p Policy) EvaluateSigningAlg(alg string) Decision {
	trimmed := strings.TrimSpace(alg)
	if trimmed == "" {
		return Decision{}
	}
	if canon, level, ok := LookupPQCSigLevel(trimmed); ok {
		return p.EvaluatePQCSig(canon, level)
	}
	norm := strings.ToUpper(strings.ReplaceAll(trimmed, "_", "-"))

	switch norm {
	case "RS256", "ES256", "PS256", "ES256K", "EDDSA", "ED25519", "ED448", "DSA",
		"ECDSA-P256", "P-256", "P256", "SECP256R1", "PRIME256V1", "NISTP256", "ECDSA-SHA2-NISTP256":
		return Decision{
			Posture: model.PostureQuantumVulnerable,
			Reason:  fmt.Sprintf("classical signing algorithm %q is quantum-vulnerable", trimmed),
		}
	case "ES384", "ECDSA-P384", "P-384", "P384", "SECP384R1", "NISTP384", "ECDSA-SHA2-NISTP384":
		return p.EvaluateECDSACurve("P-384")
	case "ES512", "ECDSA-P521", "P-521", "P521", "SECP521R1", "NISTP521", "ECDSA-SHA2-NISTP521":
		return p.EvaluateECDSACurve("P-521")
	case "RS384", "RS512", "PS384", "PS512", "RSA-3072", "RSA3072":
		return p.EvaluateRSA(3072)
	case "RSA-4096", "RSA4096":
		return p.EvaluateRSA(4096)
	case "RSA-2048", "RSA2048", "RSA":
		return p.EvaluateRSA(2048)
	case "RSA-1024", "RSA1024":
		return p.EvaluateRSA(1024)
	default:
		return Decision{}
	}
}

// EvaluateJWTAlg classifies a JWS/JWT asymmetric signing algorithm under this policy.
func (p Policy) EvaluateJWTAlg(alg string) Decision {
	switch alg {
	case "RS256", "ES256", "PS256", "EdDSA":
		return Decision{
			Posture: model.PostureQuantumVulnerable,
			Reason:  fmt.Sprintf("classical JWT signing algorithm '%s' is quantum-vulnerable", alg),
		}
	case "ES384":
		return p.EvaluateECDSACurve("P-384")
	case "ES512":
		return p.EvaluateECDSACurve("P-521")
	case "RS384", "RS512", "PS384", "PS512":
		return p.EvaluateRSA(3072)
	case "ML-DSA-44":
		return p.EvaluatePQCSig(alg, 2)
	case "ML-DSA-65":
		return p.EvaluatePQCSig(alg, 3)
	case "ML-DSA-87":
		return p.EvaluatePQCSig(alg, 5)
	default:
		if strings.HasPrefix(alg, "ML-DSA") {
			return p.EvaluatePQCSig(alg, 3)
		}
		return Decision{}
	}
}

// EvaluateAWSKMSSpec classifies an AWS KMS KeySpec / customer_master_key_spec under this policy.
// Unrecognized or dynamic expressions return an empty Decision (Posture == "").
func (p Policy) EvaluateAWSKMSSpec(spec string) Decision {
	upper := strings.ToUpper(strings.TrimSpace(spec))
	switch upper {
	case "ML_DSA_44":
		return p.EvaluatePQCSig("ML-DSA-44", 2)
	case "ML_DSA_65":
		return p.EvaluatePQCSig("ML-DSA-65", 3)
	case "ML_DSA_87":
		return p.EvaluatePQCSig("ML-DSA-87", 5)
	case "ECC_NIST_P384":
		return p.EvaluateECDSACurve("P-384")
	case "ECC_NIST_P521":
		return p.EvaluateECDSACurve("P-521")
	case "ECC_NIST_P256", "ECC_SECG_P256K1":
		return p.EvaluateECDSACurve("P-256")
	case "RSA_2048":
		return p.EvaluateRSA(2048)
	case "RSA_3072":
		return p.EvaluateRSA(3072)
	case "RSA_4096":
		return p.EvaluateRSA(4096)
	case "SYMMETRIC_DEFAULT":
		return Decision{Posture: model.PostureQuantumSafe}
	default:
		if strings.HasPrefix(upper, "HMAC_") {
			return Decision{Posture: model.PostureQuantumSafe}
		}
		return Decision{}
	}
}

// SSHWarnWeakCryptoState is the parsed state of an OpenSSH WarnWeakCrypto directive.
type SSHWarnWeakCryptoState uint8

// Parsed OpenSSH WarnWeakCrypto states matching upstream multistate_warnweakcrypto.
const (
	SSHWarnWeakCryptoUnknown SSHWarnWeakCryptoState = iota
	SSHWarnWeakCryptoEnabled
	SSHWarnWeakCryptoDisabled
)

// ParseSSHWarnWeakCrypto parses an OpenSSH WarnWeakCrypto value into a typed state.
// Upstream OpenSSH multistate_warnweakcrypto maps yes/true to enabled and
// no/false/no-pq-kex to disabled, case-insensitively.
func ParseSSHWarnWeakCrypto(val string) SSHWarnWeakCryptoState {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "yes", "true":
		return SSHWarnWeakCryptoEnabled
	case "no", "false", "no-pq-kex":
		return SSHWarnWeakCryptoDisabled
	default:
		return SSHWarnWeakCryptoUnknown
	}
}

// sshMLDSAAlgLevel maps recognized suffix-less OpenSSH composite ML-DSA signature
// algorithm names to their NIST security category.
// OpenSSH 10.6 released ssh-mldsa44-ed25519 and ssh-mldsa44-ed25519-cert (level 2).
// ssh-mldsa87-p384 (level 5) landed on upstream OpenSSH master after 10.6p2.
func sshMLDSAAlgLevel(tok string) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(tok)) {
	case "ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert":
		return 2, true
	case "ssh-mldsa87-p384":
		return 5, true
	default:
		return 0, false
	}
}

func isObsoleteSSHMLDSA(tok string) bool {
	t := strings.ToLower(strings.TrimSpace(tok))
	return strings.Contains(t, "mldsa") && strings.HasSuffix(t, "@openssh.com")
}

// IsValidSSHMLDSA reports whether tok is in the allowlist of suffix-less OpenSSH ML-DSA
// signature algorithm names (ssh-mldsa44-ed25519, ssh-mldsa44-ed25519-cert, and upstream
// ssh-mldsa87-p384). Any mldsa*@openssh.com token, including -cert-v01@openssh.com, returns false.
func IsValidSSHMLDSA(tok string) bool {
	_, ok := sshMLDSAAlgLevel(tok)
	return ok
}

// HasValidSSHMLDSA reports whether algList enables at least one allowlisted suffix-less
// OpenSSH ML-DSA algorithm and contains no obsolete @openssh.com or unrecognized ML-DSA names.
// A leading '-' removal list removes algorithms and returns false.
func HasValidSSHMLDSA(algList string) bool {
	trimmed := strings.TrimSpace(algList)
	if strings.HasPrefix(trimmed, "-") {
		return false
	}
	body := trimmed
	if strings.HasPrefix(trimmed, "+") || strings.HasPrefix(trimmed, "^") {
		body = trimmed[1:]
	}
	found := false
	for _, raw := range strings.Split(body, ",") {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "" {
			continue
		}
		if isObsoleteSSHMLDSA(tok) {
			return false
		}
		if IsValidSSHMLDSA(tok) {
			found = true
			continue
		}
		if strings.Contains(tok, "mldsa") {
			return false
		}
	}
	return found
}

// EvaluateSSHWarnWeakCrypto classifies an OpenSSH WarnWeakCrypto directive value.
// OpenSSH enables WarnWeakCrypto by default (10.1+ client, 10.6+ server); values that
// parse to SSHWarnWeakCryptoDisabled (no, false, no-pq-kex) violate policy.
func (p Policy) EvaluateSSHWarnWeakCrypto(val string) Decision {
	switch ParseSSHWarnWeakCrypto(val) {
	case SSHWarnWeakCryptoDisabled:
		sev := model.SeverityWarning
		if !p.AllowClassicalStopgap {
			sev = model.SeverityError
		}
		return Decision{
			Posture:  model.PostureQuantumVulnerable,
			Severity: sev,
			Reason:   fmt.Sprintf("WarnWeakCrypto %s suppresses OpenSSH warnings and logs for non-post-quantum key agreement", strings.TrimSpace(val)),
		}
	case SSHWarnWeakCryptoEnabled, SSHWarnWeakCryptoUnknown:
		return Decision{}
	}
	return Decision{}
}

// IsSuppressedByKEXDowngradeGate reports whether a finding is already superseded by a
// LATIS-GATE-001 or LATIS-GATE-002 key-exchange downgrade regression on the same file.
func IsSuppressedByKEXDowngradeGate(ruleID model.RuleID, subkind model.FindingSubkind) bool {
	if subkind == model.SubkindSSHWarnWeakCrypto {
		return false
	}
	return ruleID == RuleTLSVersion || ruleID == RuleTLSKEX || ruleID == RuleSSHKEX
}

type sshAlgListSummary struct {
	modifier          string
	hasObsoleteMLDSA  bool
	obsoleteMLDSA     []string
	hasUnknownMLDSA   bool
	unknownMLDSA      []string
	hasWeak           bool
	hasMLDSA          bool
	mldsaLevel        int
	hasNISTP384Plus   bool
	hasRSASHA2512     bool
	hasEd25519        bool
	hasOtherClassical bool
}

func scanSSHAlgList(algList string) sshAlgListSummary {
	var s sshAlgListSummary
	trimmed := strings.TrimSpace(algList)
	if strings.HasPrefix(trimmed, "-") {
		s.modifier = "-"
		return s
	}
	body := algList
	if strings.HasPrefix(trimmed, "+") || strings.HasPrefix(trimmed, "^") {
		s.modifier = trimmed[:1]
		body = trimmed[1:]
	}
	for _, raw := range strings.Split(body, ",") {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "" {
			continue
		}
		if isObsoleteSSHMLDSA(tok) {
			s.hasObsoleteMLDSA = true
			s.obsoleteMLDSA = append(s.obsoleteMLDSA, strings.TrimSpace(raw))
			continue
		}
		if lvl, ok := sshMLDSAAlgLevel(tok); ok {
			s.hasMLDSA = true
			// Track the weakest permitted allowlisted ML-DSA level so mixed lists
			// like ssh-mldsa87-p384,ssh-mldsa44-ed25519 cannot bypass level 3/5 policies.
			if s.mldsaLevel == 0 || lvl < s.mldsaLevel {
				s.mldsaLevel = lvl
			}
			continue
		}
		if strings.Contains(tok, "mldsa") {
			s.hasUnknownMLDSA = true
			s.unknownMLDSA = append(s.unknownMLDSA, strings.TrimSpace(raw))
			continue
		}
		switch {
		case strings.Contains(tok, "ssh-rsa") || strings.Contains(tok, "rsa-sha2-256") || strings.Contains(tok, "nistp256") || strings.Contains(tok, "ssh-dss"):
			s.hasWeak = true
		case strings.Contains(tok, "nistp384") || strings.Contains(tok, "nistp521"):
			s.hasNISTP384Plus = true
		case strings.Contains(tok, "rsa-sha2-512"):
			s.hasRSASHA2512 = true
		case strings.Contains(tok, "ssh-ed25519"):
			s.hasEd25519 = true
		default:
			s.hasOtherClassical = true
		}
	}
	return s
}

func obsoleteSSHMLDSADecision(s sshAlgListSummary) (Decision, bool) {
	if !s.hasObsoleteMLDSA {
		return Decision{}, false
	}
	return Decision{
		Posture:  model.PostureQuantumVulnerable,
		Severity: model.SeverityError,
		Reason:   fmt.Sprintf("obsolete experimental OpenSSH 10.4 @openssh.com ML-DSA algorithm(s) removed in OpenSSH 10.6 (%s); regenerate keys and migrate to suffix-less ssh-mldsa44-ed25519 / ssh-mldsa44-ed25519-cert", strings.Join(s.obsoleteMLDSA, ", ")),
	}, true
}

func unknownSSHMLDSADecision(s sshAlgListSummary) (Decision, bool) {
	if !s.hasUnknownMLDSA {
		return Decision{}, false
	}
	return Decision{
		Posture:  model.PostureQuantumVulnerable,
		Severity: model.SeverityError,
		Reason:   fmt.Sprintf("unrecognized or non-allowlisted OpenSSH ML-DSA algorithm(s) (%s); use allowlisted OpenSSH 10.6 ssh-mldsa44-ed25519 / ssh-mldsa44-ed25519-cert or ssh-mldsa87-p384", strings.Join(s.unknownMLDSA, ", ")),
	}, true
}

// EvaluateObsoleteSSHMLDSA checks an OpenSSH algorithm list solely for obsolete
// experimental @openssh.com ML-DSA names removed in OpenSSH 10.6.
func EvaluateObsoleteSSHMLDSA(algList string) Decision {
	if d, ok := obsoleteSSHMLDSADecision(scanSSHAlgList(algList)); ok {
		return d
	}
	return Decision{}
}

// EvaluateSSHHostKey classifies an OpenSSH HostKeyAlgorithms directive value under this policy.
func (p Policy) EvaluateSSHHostKey(algList string) Decision {
	s := scanSSHAlgList(algList)
	if d, ok := obsoleteSSHMLDSADecision(s); ok {
		return d
	}
	if d, ok := unknownSSHMLDSADecision(s); ok {
		return d
	}
	if s.modifier != "" {
		return Decision{
			Posture: model.PostureQuantumVulnerable,
			Reason:  fmt.Sprintf("default-list modifier (%s) retains OpenSSH classical host key defaults: %s", s.modifier, algList),
		}
	}
	if s.hasWeak {
		return Decision{
			Posture: model.PostureQuantumVulnerable,
			Reason:  fmt.Sprintf("quantum-vulnerable host key algorithms: %s", algList),
		}
	}
	if !p.AllowClassicalStopgap && (s.hasNISTP384Plus || s.hasRSASHA2512 || s.hasEd25519 || s.hasOtherClassical) {
		return Decision{
			Posture: model.PostureQuantumVulnerable,
			Reason:  fmt.Sprintf("classical host key algorithms disallowed under %s: %s", p.Profile, algList),
		}
	}
	if s.hasOtherClassical {
		return Decision{
			Posture: model.PostureQuantumVulnerable,
			Reason:  fmt.Sprintf("unrecognized or classical host key algorithms: %s", algList),
		}
	}
	if s.hasMLDSA {
		d := p.EvaluatePQCSig("SSH-ML-DSA", s.mldsaLevel)
		if d.Reason != "" {
			d.Reason = fmt.Sprintf("SSH-ML-DSA (NIST level %d < %s level %d)", s.mldsaLevel, p.Profile, p.MinPQCSigLevel)
		}
		return d
	}
	if s.hasNISTP384Plus {
		return p.EvaluateECDSACurve("P-384")
	}
	if s.hasRSASHA2512 {
		return p.EvaluateRSA(3072)
	}
	if s.hasEd25519 {
		if !p.AllowBareEd25519HostKey {
			return Decision{
				Posture: model.PostureQuantumVulnerable,
				Reason:  fmt.Sprintf("bare ssh-ed25519 host key disallowed under %s", p.Profile),
			}
		}
		return Decision{Posture: model.PostureStopgap}
	}
	return Decision{
		Posture: model.PostureQuantumVulnerable,
		Reason:  fmt.Sprintf("unrecognized or empty host key algorithms: %s", algList),
	}
}

// EvaluateSSHPubkey classifies an OpenSSH PubkeyAcceptedAlgorithms directive value under this policy.
func (p Policy) EvaluateSSHPubkey(algList string) Decision {
	s := scanSSHAlgList(algList)
	if d, ok := obsoleteSSHMLDSADecision(s); ok {
		return d
	}
	if d, ok := unknownSSHMLDSADecision(s); ok {
		return d
	}
	if s.modifier != "" {
		return Decision{
			Posture: model.PostureQuantumVulnerable,
			Reason:  fmt.Sprintf("default-list modifier (%s) retains OpenSSH classical user key defaults: %s", s.modifier, algList),
		}
	}
	if s.hasWeak {
		return Decision{
			Posture: model.PostureQuantumVulnerable,
			Reason:  fmt.Sprintf("classical user key algorithms: %s", algList),
		}
	}
	if !p.AllowClassicalStopgap && (s.hasNISTP384Plus || s.hasRSASHA2512 || s.hasEd25519 || s.hasOtherClassical) {
		return Decision{
			Posture: model.PostureQuantumVulnerable,
			Reason:  fmt.Sprintf("classical user key algorithms disallowed under %s: %s", p.Profile, algList),
		}
	}
	if s.hasOtherClassical {
		return Decision{
			Posture: model.PostureQuantumVulnerable,
			Reason:  fmt.Sprintf("unrecognized or classical user key algorithms: %s", algList),
		}
	}
	if s.hasMLDSA {
		d := p.EvaluatePQCSig("SSH-ML-DSA", s.mldsaLevel)
		if d.Reason != "" {
			d.Reason = fmt.Sprintf("SSH-ML-DSA (NIST level %d < %s level %d)", s.mldsaLevel, p.Profile, p.MinPQCSigLevel)
		}
		return d
	}
	if s.hasNISTP384Plus {
		return p.EvaluateECDSACurve("P-384")
	}
	return Decision{
		Posture: model.PostureQuantumVulnerable,
		Reason:  fmt.Sprintf("classical user key algorithms: %s", algList),
	}
}

// Fingerprint computes a stable finding identifier for dedup, CI anchoring, and feedback.
func Fingerprint(ruleID model.RuleID, relFile, key string) model.Fingerprint {
	h := sha256.Sum256([]byte(string(ruleID) + "|" + filepath.ToSlash(relFile) + "|" + strings.TrimSpace(key)))
	return model.Fingerprint("latis-" + hex.EncodeToString(h[:8]))
}

// OccurrenceID computes a deterministic revision-bound identifier for one finding
// occurrence so multiple findings sharing a stable Fingerprint stay distinguishable.
func OccurrenceID(revision, relFile string, line int, ruleID model.RuleID, fp model.Fingerprint, subkind model.FindingSubkind, ordinal int) string {
	key := fmt.Sprintf("%s|%s|%d|%s|%s|%s|%d",
		strings.TrimSpace(revision),
		filepath.ToSlash(relFile),
		line,
		ruleID,
		fp,
		subkind,
		ordinal,
	)
	h := sha256.Sum256([]byte(key))
	return "occ-" + hex.EncodeToString(h[:8])
}

// AssignOccurrenceIDs populates deterministic, unique revision-bound OccurrenceID values
// on findings, disambiguating identical tuples by ordinal.
func AssignOccurrenceIDs(revision string, findings []model.Finding) {
	if strings.TrimSpace(revision) == "" {
		return
	}
	type occKey struct {
		file    string
		line    int
		rule    model.RuleID
		fp      model.Fingerprint
		subkind model.FindingSubkind
	}
	seen := make(map[occKey]int, len(findings))
	for i := range findings {
		k := occKey{
			file:    findings[i].File,
			line:    findings[i].Line,
			rule:    findings[i].RuleID,
			fp:      findings[i].Fingerprint,
			subkind: findings[i].Subkind,
		}
		ord := seen[k]
		seen[k] = ord + 1
		findings[i].OccurrenceID = OccurrenceID(revision, k.file, k.line, k.rule, k.fp, k.subkind, ord)
	}
}
