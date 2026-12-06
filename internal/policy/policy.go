package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
)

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

// ProfileName identifies a built-in PQC policy profile.
type ProfileName string

// Built-in PQC policy profiles.
const (
	// ProfileNSAHybrid2026 mirrors NSA PP-26-4956 (Dec 2026) and IETF RFC 9954/10024/10042.
	ProfileNSAHybrid2026 ProfileName = "nsa-hybrid-2026"
	// ProfileCNSA20 enforces strict NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, no classical stopgaps).
	ProfileCNSA20 ProfileName = "cnsa-2.0"
)

// Policy owns every cryptographic threshold and rule decision so scanners stay data-driven.
type Policy struct {
	Profile                 ProfileName
	FlagTestFiles           bool
	MinRSABits              int
	MinPQCSigLevel          int
	MinGoMinor              int // Go 1.<MinGoMinor>
	MinOpenSSLMinor         int // OpenSSL 3.<MinOpenSSLMinor>
	MinAlpineMinor          int // Alpine 3.<MinAlpineMinor>
	MinNodeMajor            int
	MinNodeMLDSAMinor       int // Node 24.<MinNodeMLDSAMinor>
	MinJoseMajor            int
	MinJoseMinor            int
	MinRustlsMinor          int
	MinRustlsPatch          int
	AllowClassicalStopgap   bool
	AllowSntrupFallback     bool
	AllowBareEd25519HostKey bool
	WarnNilGoCurvePrefs     bool
	RequireSSHPubkeyPinning bool
}

// Default returns the canonical Policy for a named profile.
func Default(name string) (Policy, error) {
	base := Policy{
		MinRSABits:              3072,
		MinGoMinor:              24,
		MinOpenSSLMinor:         5,
		MinAlpineMinor:          22,
		MinNodeMajor:            24,
		MinNodeMLDSAMinor:       7,
		MinJoseMajor:            6,
		MinJoseMinor:            1,
		MinRustlsMinor:          23,
		MinRustlsPatch:          27,
		RequireSSHPubkeyPinning: true,
	}

	switch ProfileName(strings.ToLower(strings.TrimSpace(name))) {
	case "", ProfileNSAHybrid2026:
		base.Profile = ProfileNSAHybrid2026
		base.MinPQCSigLevel = 2
		base.AllowClassicalStopgap = true
		base.AllowSntrupFallback = true
		base.AllowBareEd25519HostKey = true
		return base, nil
	case ProfileCNSA20:
		base.Profile = ProfileCNSA20
		base.MinPQCSigLevel = 5
		base.AllowClassicalStopgap = false
		base.AllowSntrupFallback = false
		base.AllowBareEd25519HostKey = false
		base.WarnNilGoCurvePrefs = true
		return base, nil
	default:
		return Policy{}, fmt.Errorf("unknown policy profile %q (valid: %s, %s)", name, ProfileNSAHybrid2026, ProfileCNSA20)
	}
}

// Decision captures a pure cryptographic policy evaluation result.
type Decision struct {
	Posture model.Posture
	Reason  string // non-empty when the asset violates policy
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
		return Decision{
			Posture: model.PostureStopgap,
			Reason:  fmt.Sprintf("%s is NIST level %d (< %s level %d)", name, nistLevel, p.Profile, p.MinPQCSigLevel),
		}
	}
	return Decision{Posture: model.PosturePQCReady}
}

// FeedbackEntry records human triage or a time-bounded waiver in .latis/feedback.json.
type FeedbackEntry struct {
	Fingerprint model.Fingerprint    `json:"fingerprint"`
	RuleID      model.RuleID         `json:"rule_id"`
	File        string               `json:"file"`
	Status      model.FeedbackStatus `json:"status"`
	Reason      string               `json:"reason,omitempty"`
	CommitSHA   string               `json:"commit_sha,omitempty"`
	ExpiresAt   string               `json:"expires_at,omitempty"`
	UpdatedAt   string               `json:"updated_at"`

	parsedExpiry time.Time
	hasExpiry    bool
}

// FeedbackLedger stores deterministic per-repo human triage signals and waivers.
type FeedbackLedger struct {
	Version string          `json:"version"`
	Entries []FeedbackEntry `json:"entries"`
}

// LedgerPath returns the canonical feedback ledger path inside a repository.
func LedgerPath(repoRoot string) string {
	return filepath.Join(repoRoot, ".latis", "feedback.json")
}

// LoadFeedback reads and validates .latis/feedback.json at the boundary.
// Missing files return an empty ledger.
func LoadFeedback(repoRoot string) (*FeedbackLedger, error) {
	p := LedgerPath(repoRoot)
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return &FeedbackLedger{Version: "1", Entries: []FeedbackEntry{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read feedback ledger: %w", err)
	}
	var ledger FeedbackLedger
	if err := json.Unmarshal(data, &ledger); err != nil {
		return nil, fmt.Errorf("parse feedback ledger %s: %w", p, err)
	}
	if ledger.Version == "" {
		ledger.Version = "1"
	}
	for i := range ledger.Entries {
		if err := validateAndParseEntry(&ledger.Entries[i]); err != nil {
			return nil, fmt.Errorf("feedback ledger entry %d (%s): %w", i, ledger.Entries[i].Fingerprint, err)
		}
	}
	return &ledger, nil
}

// Save writes the feedback ledger atomically to .latis/feedback.json.
func (l *FeedbackLedger) Save(repoRoot string) error {
	p := LedgerPath(repoRoot)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return fmt.Errorf("create .latis dir: %w", err)
	}
	l.Version = "1"
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Upsert validates at the boundary and inserts or updates an entry by fingerprint.
func (l *FeedbackLedger) Upsert(entry FeedbackEntry) error {
	if err := validateAndParseEntry(&entry); err != nil {
		return err
	}
	if entry.UpdatedAt == "" {
		entry.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	for i := range l.Entries {
		if l.Entries[i].Fingerprint == entry.Fingerprint {
			l.Entries[i] = entry
			return nil
		}
	}
	l.Entries = append(l.Entries, entry)
	return nil
}

// Lookup returns an active (non-expired) feedback entry for a finding fingerprint.
func (l *FeedbackLedger) Lookup(fingerprint model.Fingerprint, now time.Time) (FeedbackEntry, bool) {
	if l == nil {
		return FeedbackEntry{}, false
	}
	for _, e := range l.Entries {
		if e.Fingerprint != fingerprint {
			continue
		}
		if e.hasExpiry && now.After(e.parsedExpiry) {
			return FeedbackEntry{}, false
		}
		return e, true
	}
	return FeedbackEntry{}, false
}

func validateAndParseEntry(e *FeedbackEntry) error {
	if strings.TrimSpace(string(e.Fingerprint)) == "" {
		return errors.New("fingerprint is required")
	}
	switch e.Status {
	case model.FeedbackUseful, model.FeedbackFalsePos, model.FeedbackUnimportant:
	default:
		return fmt.Errorf("invalid feedback status %q (valid: useful, false_positive, technically_correct_but_unimportant)", e.Status)
	}
	if e.ExpiresAt != "" {
		exp, err := parseExpiry(e.ExpiresAt)
		if err != nil {
			return err
		}
		e.parsedExpiry = exp
		e.hasExpiry = true
	}
	return nil
}

func parseExpiry(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.Add(24*time.Hour - time.Second), nil
	}
	return time.Time{}, fmt.Errorf("invalid expires_at %q (expected RFC3339 or YYYY-MM-DD)", s)
}

// Fingerprint computes a stable finding identifier for dedup, CI anchoring, and feedback.
func Fingerprint(ruleID model.RuleID, relFile, key string) model.Fingerprint {
	h := sha256.Sum256([]byte(string(ruleID) + "|" + filepath.ToSlash(relFile) + "|" + strings.TrimSpace(key)))
	return model.Fingerprint("latis-" + hex.EncodeToString(h[:8]))
}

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
