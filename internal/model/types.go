package model

// Posture describes the quantum-readiness classification of a cryptographic asset.
type Posture string

const (
	PosturePQCReady          Posture = "pqc-ready"
	PostureStopgap           Posture = "stopgap"
	PostureQuantumSafe       Posture = "quantum-safe" // symmetric / hash primitives (AES-256, SHA-384, HMAC)
	PostureQuantumVulnerable Posture = "quantum-vulnerable"
	PostureMitigateExternal  Posture = "mitigate-external" // blocked by external ecosystem (e.g. WebPKI pre-MTC, PyJWT)
)

// Severity maps directly to SARIF 2.1.0 levels.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityNote    Severity = "note"
)

// Finding represents a single deterministic PQC issue or regression.
type Finding struct {
	Fingerprint string   `json:"fingerprint"`
	RuleID      string   `json:"rule_id"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation,omitempty"`
	Severity    Severity `json:"severity"`
	Posture     Posture  `json:"posture"`
	Exempted    bool     `json:"exempted"`
	ExemptNote  string   `json:"exempt_note,omitempty"`
	IsTest      bool     `json:"is_test"`
	Suppressed  bool     `json:"suppressed,omitempty"`
	Feedback    string   `json:"feedback,omitempty"`
}

// Asset represents an inventoried cryptographic component for CycloneDX 1.7 CBOM output.
type Asset struct {
	BomRef               string            `json:"bom_ref"`
	Name                 string            `json:"name"`
	AssetType            string            `json:"asset_type"` // "algorithm", "certificate", "protocol", "related-crypto-material"
	Primitive            string            `json:"primitive,omitempty"`
	OID                  string            `json:"oid,omitempty"`
	File                 string            `json:"file"`
	Line                 int               `json:"line,omitempty"`
	Posture              Posture           `json:"posture"`
	NISTQuantumLevel     int               `json:"nist_quantum_level"`
	CertSubject          string            `json:"cert_subject,omitempty"`
	CertIssuer           string            `json:"cert_issuer,omitempty"`
	CertNotBefore        string            `json:"cert_not_before,omitempty"`
	CertNotAfter         string            `json:"cert_not_after,omitempty"`
	CertSigAlgRef        string            `json:"cert_sig_alg_ref,omitempty"`
	CertPubKeyRef        string            `json:"cert_pub_key_ref,omitempty"`
	ProtocolType         string            `json:"protocol_type,omitempty"`
	ProtocolVersion      string            `json:"protocol_version,omitempty"`
	Properties           map[string]string `json:"properties,omitempty"`
}

// FilePosture captures parsed cryptographic posture for a single file to support
// posture-delta PR downgrade gating without noisy line-regex false positives.
type FilePosture struct {
	File                    string
	HasTLS13                bool
	HasLegacyTLS            bool
	HasPQCKEX               bool
	HasClassicalOnlyTLSKEX  bool
	HasSSHPQCKEX            bool
	HasSSHClassicalOnlyKEX  bool
	HasSSHNonMLKEMPQC       bool // e.g., sntrup761x25519-sha512
	HasOpenSSLPre35         bool
	HasGoPre124             bool
	HasNodePre247           bool
	HasNginxPQCKEX          bool
	HasGoPQCKEX             bool
	HasMLDSACert            bool
	Findings                []Finding
}

// ScanResult holds the full deterministic repository scan output.
type ScanResult struct {
	Repo             string    `json:"repo"`
	Policy           string    `json:"policy"`
	CommitSHA        string    `json:"commit_sha,omitempty"`
	ElapsedMS        float64   `json:"elapsed_ms"`
	FilesScanned     int       `json:"files_scanned"`
	CertsInspected   int       `json:"certs_inspected"`
	ActiveFindings   []Finding `json:"findings"`
	ExemptedCount    int       `json:"exempted_count"`
	TestSuppressed   int       `json:"test_suppressed"`
	FeedbackMuted    int       `json:"feedback_muted"`
	Assets           []Asset   `json:"assets"`
}

// DiffResult holds the deterministic PR downgrade gate result.
type DiffResult struct {
	Repo          string    `json:"repo"`
	Policy        string    `json:"policy"`
	Range         string    `json:"range"`
	ElapsedMS     float64   `json:"elapsed_ms"`
	GateStatus    string    `json:"gate_status"` // "PASS" or "FAIL"
	Regressions   []Finding `json:"regressions"`
	CompatIssues  []Finding `json:"compat_issues"`
	ChangedFiles  []string  `json:"changed_files"`
}

// RuleMeta describes a canonical Latis rule for SARIF and docs.
type RuleMeta struct {
	ID               string
	Name             string
	ShortDescription string
	FullDescription  string
	DefaultSeverity  Severity
	HelpURI          string
}
