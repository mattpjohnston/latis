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

	"github.com/latis-sh/latis/internal/model"
)

// ProfileName identifies the active PQC policy profile.
type ProfileName string

const (
	// ProfileNSAHybrid2026 mirrors the Dec 2026 NSA PP-26-4956 + IETF RFC 9954/10024/10042
	// hybrid-first migration baseline (X25519MLKEM768, mlkem768x25519-sha256, ML-DSA,
	// with explicit RSA-3072 / NIST P-384 stopgaps and ecosystem-blocked mitigation tags).
	ProfileNSAHybrid2026 ProfileName = "nsa-hybrid-2026"

	// ProfileCNSA20 enforces strict NSA CNSA 2.0 parameters (ML-KEM-1024, ML-DSA-87,
	// AES-256, SHA-384/512; flags category-3 ML-KEM-768 and classical fallbacks).
	ProfileCNSA20 ProfileName = "cnsa-2.0"
)

// Config governs how scanners and gates evaluate cryptographic posture.
type Config struct {
	Profile                 ProfileName
	FlagTestFiles           bool
	AllowSntrupFallback     bool
	WarnNilGoCurvePrefs     bool
	RequireSSHPubkeyPinning bool
}

// DefaultConfig returns the standard Config for a named profile.
func DefaultConfig(name string) (Config, error) {
	switch ProfileName(strings.ToLower(strings.TrimSpace(name))) {
	case "", ProfileNSAHybrid2026:
		return Config{
			Profile:                 ProfileNSAHybrid2026,
			FlagTestFiles:           false,
			AllowSntrupFallback:     true, // Pragmatic for OpenSSH 9.0-9.8 peers; flagged only in strict CNSA 2.0
			WarnNilGoCurvePrefs:     false,
			RequireSSHPubkeyPinning: true,
		}, nil
	case ProfileCNSA20:
		return Config{
			Profile:                 ProfileCNSA20,
			FlagTestFiles:           false,
			AllowSntrupFallback:     false,
			WarnNilGoCurvePrefs:     true,
			RequireSSHPubkeyPinning: true,
		}, nil
	default:
		return Config{}, fmt.Errorf("unknown policy profile %q (valid: %s, %s)", name, ProfileNSAHybrid2026, ProfileCNSA20)
	}
}

// FeedbackStatus captures human triage signals persisted per finding fingerprint.
type FeedbackStatus string

const (
	FeedbackUseful      FeedbackStatus = "useful"
	FeedbackFalsePos    FeedbackStatus = "false_positive"
	FeedbackUnimportant FeedbackStatus = "technically_correct_but_unimportant"
)

// FeedbackEntry records human triage or a time-bounded waiver in .latis/feedback.json.
type FeedbackEntry struct {
	Fingerprint string         `json:"fingerprint"`
	RuleID      string         `json:"rule_id"`
	File        string         `json:"file"`
	Status      FeedbackStatus `json:"status"`
	Reason      string         `json:"reason,omitempty"`
	CommitSHA   string         `json:"commit_sha,omitempty"`
	ExpiresAt   string         `json:"expires_at,omitempty"` // RFC3339 or YYYY-MM-DD
	UpdatedAt   string         `json:"updated_at"`
}

// FeedbackLedger stores deterministic per-repo human triage signals and waivers.
type FeedbackLedger struct {
	Version string          `json:"version"`
	Entries []FeedbackEntry `json:"entries"`
}

// LedgerPath returns the default ledger path inside a repository.
func LedgerPath(repoRoot string) string {
	return filepath.Join(repoRoot, ".latis", "feedback.json")
}

// LoadFeedback loads .latis/feedback.json if present; missing files return an empty ledger.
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
	return &ledger, nil
}

// Save writes the feedback ledger atomically to .latis/feedback.json.
func (l *FeedbackLedger) Save(repoRoot string) error {
	p := LedgerPath(repoRoot)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return fmt.Errorf("create .latis dir: %w", err)
	}
	l.Version = "1"
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Upsert inserts or updates a feedback entry by fingerprint.
func (l *FeedbackLedger) Upsert(entry FeedbackEntry) error {
	switch entry.Status {
	case FeedbackUseful, FeedbackFalsePos, FeedbackUnimportant:
	default:
		return fmt.Errorf("invalid feedback status %q (valid: useful, false_positive, technically_correct_but_unimportant)", entry.Status)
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
func (l *FeedbackLedger) Lookup(fingerprint string, now time.Time) (FeedbackEntry, bool) {
	if l == nil {
		return FeedbackEntry{}, false
	}
	for _, e := range l.Entries {
		if e.Fingerprint != fingerprint {
			continue
		}
		if e.ExpiresAt != "" {
			exp, ok := parseExpiry(e.ExpiresAt)
			if ok && now.After(exp) {
				return FeedbackEntry{}, false
			}
		}
		return e, true
	}
	return FeedbackEntry{}, false
}

func parseExpiry(s string) (time.Time, bool) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.Add(24*time.Hour - time.Second), true
	}
	return time.Time{}, false
}

// Fingerprint computes a stable finding identifier for dedup, CI anchoring, and feedback.
func Fingerprint(ruleID, relFile, key string) string {
	h := sha256.Sum256([]byte(ruleID + "|" + filepath.ToSlash(relFile) + "|" + strings.TrimSpace(key)))
	return "latis-" + hex.EncodeToString(h[:8])
}

// Rules returns the canonical rule registry used by scanners, diff-gate, and SARIF output.
func Rules() []model.RuleMeta {
	return []model.RuleMeta{
		{
			ID:               "LATIS-TLS-001",
			Name:             "ClassicalTLSVersion",
			ShortDescription: "TLS protocol version below 1.3 prevents post-quantum hybrid key exchange",
			FullDescription:  "Post-quantum hybrid key exchange (RFC 10024 X25519MLKEM768) requires TLS 1.3. Permitting TLS 1.2 or older exposes connections to classical-only harvest-now-decrypt-later downgrade.",
			DefaultSeverity:  model.SeverityError,
		},
		{
			ID:               "LATIS-TLS-002",
			Name:             "ClassicalOnlyTLSKeyExchange",
			ShortDescription: "TLS key exchange restricts curves/groups to classical-only algorithms",
			FullDescription:  "Explicit curve or group lists lacking ML-KEM hybrid groups (such as X25519MLKEM768 or SecP384r1MLKEM1024) suppress modern runtime PQC defaults.",
			DefaultSeverity:  model.SeverityError,
		},
		{
			ID:               "LATIS-SSH-001",
			Name:             "ClassicalOnlySSHKex",
			ShortDescription: "OpenSSH KexAlgorithms uses classical-only or out-of-policy key exchange",
			FullDescription:  "OpenSSH daemon/client KexAlgorithms should prefer RFC 10042 mlkem768x25519-sha256.",
			DefaultSeverity:  model.SeverityError,
		},
		{
			ID:               "LATIS-SSH-002",
			Name:             "ClassicalSSHAuth",
			ShortDescription: "OpenSSH host or user key authentication permits quantum-vulnerable algorithms",
			FullDescription:  "HostKeyAlgorithms and PubkeyAcceptedAlgorithms should migrate toward composite ML-DSA (OpenSSH 10.6+) or explicit P-384 / RSA-3072 stopgaps.",
			DefaultSeverity:  model.SeverityWarning,
		},
		{
			ID:               "LATIS-ASYM-001",
			Name:             "WeakAsymmetricAlgorithm",
			ShortDescription: "Quantum-vulnerable asymmetric key size or signature algorithm",
			FullDescription:  "NSA PP-26-4956 flags RSA < 3072 bits, non-P-384/P-521 curves (such as P-256/ES256), and classical EdDSA where ML-DSA or P-384/RSA-3072 stopgaps apply.",
			DefaultSeverity:  model.SeverityError,
		},
		{
			ID:               "LATIS-CERT-001",
			Name:             "QuantumVulnerableCertificate",
			ShortDescription: "X.509 certificate uses a quantum-vulnerable key or signature algorithm",
			FullDescription:  "Certificates signed with or containing RSA < 3072 bits or classical P-256/Ed25519 keys should move to ML-DSA (private PKI/mTLS) or P-384/RSA-3072 interim stopgaps.",
			DefaultSeverity:  model.SeverityError,
		},
		{
			ID:               "LATIS-DEP-001",
			Name:             "RuntimeBelowPQCFloor",
			ShortDescription: "Runtime, container image, or cryptographic dependency predates PQC support",
			FullDescription:  "Tracks verified PQC floors: OpenSSL >= 3.5, Go >= 1.24, Node >= 24.7 + jose >= 6.1.0, rustls >= 0.23.27 (aws-lc-rs, not ring), JDK >= 24 / BouncyCastle >= 1.79.",
			DefaultSeverity:  model.SeverityWarning,
		},
		{
			ID:               "LATIS-IAC-001",
			Name:             "CloudIaCClassicalTLSDefault",
			ShortDescription: "Infrastructure-as-Code listener uses or silently defaults to classical TLS policy",
			FullDescription:  "AWS ALB/NLB TLS listeners without an explicit ssl_policy silently default to ELBSecurityPolicy-2016-08 instead of ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09.",
			DefaultSeverity:  model.SeverityError,
		},
		{
			ID:               "LATIS-COMPAT-001",
			Name:             "CrossFilePQCRuntimeMismatch",
			ShortDescription: "PQC configuration enabled without matching runtime version floor in repo",
			FullDescription:  "Enabling X25519MLKEM768 or ML-DSA configs while Dockerfiles pin OpenSSL < 3.5 or go.mod pins Go < 1.24 causes compilation or startup crashes.",
			DefaultSeverity:  model.SeverityError,
		},
		{
			ID:               "LATIS-GATE-001",
			Name:             "PQCTLSDowngradeRegression",
			ShortDescription: "Pull request removes or downgrades post-quantum TLS key exchange",
			FullDescription:  "Comparing base vs head posture shows TLS 1.3 hybrid ML-KEM protection was removed or downgraded to TLS 1.2 / classical curves.",
			DefaultSeverity:  model.SeverityError,
		},
		{
			ID:               "LATIS-GATE-002",
			Name:             "PQCSSHDowngradeRegression",
			ShortDescription: "Pull request removes or downgrades post-quantum SSH key exchange",
			FullDescription:  "Comparing base vs head posture shows OpenSSH ML-KEM hybrid key exchange was removed or downgraded to classical-only KEX.",
			DefaultSeverity:  model.SeverityError,
		},
		{
			ID:               "LATIS-GATE-003",
			Name:             "NewClassicalCryptoIntroduced",
			ShortDescription: "Pull request introduces new quantum-vulnerable cryptography",
			FullDescription:  "A new file or change adds quantum-vulnerable asymmetric cryptography without an approved stopgap or waiver.",
			DefaultSeverity:  model.SeverityError,
		},
	}
}
