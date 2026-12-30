package model

import "time"

// RuleID brands canonical Latis rule identifiers so arbitrary strings cannot be mixed with rule IDs.
type RuleID string

// Fingerprint brands stable finding identifiers used for deduplication and feedback waivers.
type Fingerprint string

// GateStatus represents the binary pass or fail verdict of a PR downgrade gate.
type GateStatus string

// GateStatus values.
const (
	GatePass GateStatus = "PASS"
	GateFail GateStatus = "FAIL"
)

// FeedbackStatus captures human triage signals persisted per finding fingerprint.
type FeedbackStatus string

// FeedbackStatus values.
const (
	FeedbackUseful      FeedbackStatus = "useful"
	FeedbackFalsePos    FeedbackStatus = "false_positive"
	FeedbackUnimportant FeedbackStatus = "technically_correct_but_unimportant"
)

// AuditStatus records the coverage-ledger verification state of a finding.
type AuditStatus string

// AuditStatus values.
const (
	AuditConfirmed       AuditStatus = "confirmed"
	AuditNeedsValidation AuditStatus = "needs_validation"
	AuditRejected        AuditStatus = "rejected"
)

// EvidenceSource identifies how a finding's verification state was established.
type EvidenceSource string

// EvidenceSource values.
const (
	EvidenceStatic     EvidenceSource = "static"
	EvidenceWire       EvidenceSource = "wire"
	EvidenceRuntime    EvidenceSource = "runtime"
	EvidenceChallenger EvidenceSource = "challenger"
	EvidenceHuman      EvidenceSource = "human"
)

// Posture describes the quantum-readiness or policy-compliance classification of an asset or finding.
type Posture string

// Posture values.
const (
	PosturePQCReady          Posture = "pqc-ready"
	PostureStopgap           Posture = "stopgap"
	PostureQuantumSafe       Posture = "quantum-safe"
	PostureQuantumVulnerable Posture = "quantum-vulnerable"
	PostureNonCompliant      Posture = "non-compliant"
)

// Severity maps directly to SARIF 2.1.0 levels.
type Severity string

// Severity values.
const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityNote    Severity = "note"
)

// FindingSubkind classifies rule sub-behaviors without coupling downstream gates to
// human-readable finding messages or changing serialized output schemas.
type FindingSubkind string

// FindingSubkind values.
const (
	SubkindNone              FindingSubkind = ""
	SubkindSSHWarnWeakCrypto FindingSubkind = "ssh-warn-weak-crypto"
)

// PackID identifies a pluggable Latis rule pack.
type PackID string

// PackID values.
const (
	PackPQC         PackID = "pqc"
	PackHardening   PackID = "hardening"
	PackAgentSec    PackID = "agent-sec"
	PackSupplyChain PackID = "supply-chain"
	PackAll         PackID = "all"
)

// Includes reports whether p enables the target rule pack.
// An unset PackID ("") defaults to PackPQC.
func (p PackID) Includes(target PackID) bool {
	if !target.IsValid() {
		return false
	}
	return p == PackAll || p == target || (p == "" && target == PackPQC)
}

// ExposureClass classifies the declared or observed network reachability of an endpoint.
type ExposureClass string

// ExposureClass values.
const (
	ExposureUnknown ExposureClass = "unknown"
	ExposurePublic  ExposureClass = "public"
	ExposurePrivate ExposureClass = "private"
)

// DriftDetails describe the comparison and how to correct and recheck it.
type DriftDetails struct {
	Relation string `json:"relation"`
	Fix      string `json:"fix"`
	Verify   string `json:"verify"`
}

// Finding represents a single deterministic PQC issue or PR regression.
type Finding struct {
	Fingerprint       Fingerprint    `json:"fingerprint"`
	OccurrenceID      string         `json:"occurrence_id,omitempty"`
	SourceFingerprint Fingerprint    `json:"source_fingerprint,omitempty"`
	PlanStepID        string         `json:"plan_step_id,omitempty"`
	RuleID            RuleID         `json:"rule_id"`
	File              string         `json:"file"`
	Line              int            `json:"line"`
	Message           string         `json:"message"`
	Remediation       string         `json:"remediation,omitempty"`
	Severity          Severity       `json:"severity"`
	Posture           Posture        `json:"posture"`
	Exempted          bool           `json:"exempted"`
	ExemptNote        string         `json:"exempt_note,omitempty"`
	IsTest            bool           `json:"is_test"`
	Feedback          FeedbackStatus `json:"feedback,omitempty"`
	ExpiredWaiverDate string         `json:"expired_waiver_date,omitempty"`
	AuditStatus       AuditStatus    `json:"audit_status,omitempty"`
	EvidenceSource    EvidenceSource `json:"evidence_source,omitempty"`
	ManualAssertion   bool           `json:"manual_assertion,omitempty"`
	Origin            string         `json:"origin,omitempty"`
	EvidenceCommitSHA string         `json:"evidence_commit_sha,omitempty"`
	Subkind           FindingSubkind `json:"-"`
	*DriftDetails
}

// CertDetails holds X.509-specific asset fields when AssetType is "certificate".
type CertDetails struct {
	Subject   string `json:"subject,omitempty"`
	Issuer    string `json:"issuer,omitempty"`
	NotBefore string `json:"not_before,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
	SigAlgRef string `json:"sig_alg_ref,omitempty"`
	PubKeyRef string `json:"pub_key_ref,omitempty"`
}

// ProtocolDetails holds protocol-specific asset fields when AssetType is "protocol".
type ProtocolDetails struct {
	Type    string `json:"type,omitempty"`
	Version string `json:"version,omitempty"`
}

// Asset represents an inventoried cryptographic component for CycloneDX 1.7 CBOM output.
type Asset struct {
	BomRef           string           `json:"bom_ref"`
	Name             string           `json:"name"`
	AssetType        string           `json:"asset_type"`
	Primitive        string           `json:"primitive,omitempty"`
	OID              string           `json:"oid,omitempty"`
	File             string           `json:"file"`
	Line             int              `json:"line,omitempty"`
	Posture          Posture          `json:"posture"`
	NISTQuantumLevel int              `json:"nist_quantum_level"`
	IsTest           bool             `json:"is_test,omitempty"`
	Cert             *CertDetails     `json:"cert,omitempty"`
	Protocol         *ProtocolDetails `json:"protocol,omitempty"`
}

// RuntimeNeed identifies PQC runtime capabilities required by code or config in a file.
type RuntimeNeed uint8

// RuntimeNeed bitflags.
const (
	NeedOpenSSL35   RuntimeNeed = 1 << iota // Proxy config requires OpenSSL >= 3.5 hybrid groups
	NeedGo124                               // Go source references Go 1.24+ PQC TLS symbols
	NeedMLDSADecode                         // Certificate requires OpenSSL >= 3.5 to decode ML-DSA
	NeedOpenSSH106                          // OpenSSH config uses OpenSSH >= 10.6 directives or algorithms
)

// Has reports whether n contains flag.
func (n RuntimeNeed) Has(flag RuntimeNeed) bool { return n&flag != 0 }

// RuntimePin identifies legacy runtime versions pinned in manifests or Dockerfiles.
type RuntimePin uint8

// RuntimePin bitflags.
const (
	PinOpenSSLPre35   RuntimePin = 1 << iota // Dockerfile or base image ships OpenSSL < 3.5
	PinGoModPre124                           // go.mod targets Go < 1.24
	PinDockerGoPre124                        // Dockerfile targets golang < 1.24
	PinOpenSSHPre106                         // Dockerfile pins OpenSSH < 10.6
)

// Has reports whether p contains flag.
func (p RuntimePin) Has(flag RuntimePin) bool { return p&flag != 0 }

// TLSState summarizes parsed TLS version and key-exchange posture for a single file.
type TLSState struct {
	HasTLS13            bool
	HasLegacyTLS        bool
	HasHybridKEX        bool
	HasClassicalOnlyKEX bool
}

// SSHState summarizes parsed OpenSSH key-exchange and authentication posture for a single file.
type SSHState struct {
	HasMLKEMKEX               bool
	HasClassicalOnlyKEX       bool
	HasCompliantHostKey       bool
	HasCompliantPubkey        bool
	HasWeakAuth               bool
	HasWarnWeakCryptoDisabled bool
	PubkeyOmitted             bool
	HasInclude                bool
	HasControlChar            bool
}

// IaCState summarizes CloudFormation/IaC condition state for remediation verification.
type IaCState struct {
	HasUnconditionalCFNKMS                 bool
	HasCompliantUnconditionalCFNKMS        bool
	HasUnconditionalCFNALB                 bool
	HasCompliantUnconditionalCFNALB        bool
	HasUnconditionalCFNTLS                 bool
	HasCompliantUnconditionalCFNTLS        bool
	HasUnconditionalCFNCloudFront          bool
	HasCompliantUnconditionalCFNCloudFront bool
	HasUnconditionalCFNAPIGW               bool
	HasCompliantUnconditionalCFNAPIGW      bool
	HasUnconditionalCFNAPIGWV2             bool
	HasCompliantUnconditionalCFNAPIGWV2    bool
	HasUnconditionalCFNTransfer            bool
	HasCompliantUnconditionalCFNTransfer   bool
}

// HardeningState summarizes parsed modern security hardening posture for a single file.
type HardeningState struct {
	HasWAFOrRateLimit        bool
	HasMissingWAFOrRateLimit bool
	HasStrictAuthOrMTLS      bool
	HasWeakAccessControl     bool
	HasPermissiveIngress     bool
	HasStrictAPISchema       bool
	HasWeakAPISchema         bool
	WAFControls              []string
	AuthControls             []string
	APISchemaControls        []string
}

// AddWAFControl records a positive WAF or rate-limiting control key and sets HasWAFOrRateLimit.
func (h *HardeningState) AddWAFControl(key string) {
	h.HasWAFOrRateLimit = true
	h.WAFControls = appendUniqueControlKey(h.WAFControls, key)
}

// AddAuthControl records a positive access-control, mTLS, or restricted-ingress key and sets HasStrictAuthOrMTLS.
func (h *HardeningState) AddAuthControl(key string) {
	h.HasStrictAuthOrMTLS = true
	h.AuthControls = appendUniqueControlKey(h.AuthControls, key)
}

// AddAPISchemaControl records a positive strict API schema/transport key and sets HasStrictAPISchema.
func (h *HardeningState) AddAPISchemaControl(key string) {
	h.HasStrictAPISchema = true
	h.APISchemaControls = appendUniqueControlKey(h.APISchemaControls, key)
}

func appendUniqueControlKey(keys []string, key string) []string {
	if key == "" {
		return keys
	}
	for _, existing := range keys {
		if existing == key {
			return keys
		}
	}
	return append(keys, key)
}

// TokenPermissions records explicit CI permissions and the locations of grants.
type TokenPermissions struct {
	UnscopedAction bool // An external action already triggered the missing-permissions rule.
	JobLine        int
	Reads          map[string]int // The "*" key denotes read-all.
	Writes         map[string]int // The "*" key denotes write-all.
	Explicit       bool           // Whether this scope declares permissions instead of inheriting them.
}

// FilePosture captures parsed posture for PR downgrade gating and cross-file compatibility checks.
type FilePosture struct {
	File          string
	TLS           TLSState
	SSH           SSHState
	IaC           IaCState
	Hardening     HardeningState
	Needs         RuntimeNeed
	Pins          RuntimePin
	HasParseError bool
	Findings      []Finding

	WorkflowPermissions map[string]TokenPermissions // Empty key is the workflow. Other keys identify jobs.
}

// ScanResult holds the full deterministic repository scan output.
type ScanResult struct {
	Repo              string              `json:"repo"`
	Policy            string              `json:"policy"`
	Pack              PackID              `json:"pack,omitempty"`
	CommitSHA         string              `json:"commit_sha,omitempty"`
	WorkingTreeDirty  bool                `json:"working_tree_dirty,omitempty"`
	ElapsedMS         float64             `json:"elapsed_ms"`
	FilesScanned      int                 `json:"files_scanned"`
	CertsInspected    int                 `json:"certs_inspected"`
	ActiveFindings    []Finding           `json:"findings"`
	ExemptedCount     int                 `json:"exempted_count"`
	TestSuppressed    int                 `json:"test_suppressed"`
	FeedbackMuted     int                 `json:"feedback_muted"`
	ExpiredWaivers    int                 `json:"expired_waivers,omitempty"`
	AuditSkipped      int                 `json:"audit_skipped,omitempty"`
	SizeSkipped       int                 `json:"size_skipped,omitempty"`
	SizeSkippedFiles  []string            `json:"size_skipped_files,omitempty"`
	NonRegularSkipped int                 `json:"non_regular_skipped,omitempty"`
	ParseErrors       int                 `json:"parse_errors,omitempty"`
	ParseErrorFiles   []string            `json:"parse_error_files,omitempty"`
	Assets            []Asset             `json:"assets"`
	HardeningControls map[string][]string `json:"-"`
}

// DiffEvalOptions records the gate options applied when computing DiffResult.Decision.
type DiffEvalOptions struct {
	FailOnCompat     bool      `json:"fail_on_compat"`
	Now              time.Time `json:"-"`
	CheckMCPManifest bool      `json:"-"` // Step verification also protects manifests outside the selected pack.
}

// MCPManifestDiff records metadata drift independently of poisoning in the head.
type MCPManifestDiff struct {
	Relation string `json:"relation"`
}

// AgentPolicyDiffSummary records semantic non-expansion verification results for .latis/agent-policy.json.
type AgentPolicyDiffSummary struct {
	Outcome        CheckOutcome    `json:"outcome"`
	ReasonCode     ReasonCode      `json:"reason_code,omitempty"`
	Summary        string          `json:"summary,omitempty"`
	BaseDigest     string          `json:"base_digest,omitempty"`
	HeadDigest     string          `json:"head_digest,omitempty"`
	Counterexample *Counterexample `json:"counterexample,omitempty"`
}

// DiffResult holds the deterministic PR downgrade gate result.
type DiffResult struct {
	Repo             string                  `json:"repo"`
	Policy           string                  `json:"policy"`
	Pack             PackID                  `json:"pack,omitempty"`
	Range            string                  `json:"range"`
	BaseSHA          string                  `json:"base_sha,omitempty"`
	HeadSHA          string                  `json:"head_sha,omitempty"`
	ElapsedMS        float64                 `json:"elapsed_ms"`
	GateStatus       GateStatus              `json:"gate_status"`
	Decision         GateStatus              `json:"decision,omitempty"`
	BlockingReasons  []string                `json:"blocking_reasons,omitempty"`
	EvaluatedOptions *DiffEvalOptions        `json:"evaluated_options,omitempty"`
	AgentPolicyDiff  *AgentPolicyDiffSummary `json:"agent_policy_diff,omitempty"`
	MCPManifestDiff  *MCPManifestDiff        `json:"mcp_manifest_diff,omitempty"`
	SizeSkipped      int                     `json:"size_skipped,omitempty"`
	SizeSkippedFiles []string                `json:"size_skipped_files,omitempty"`
	ParseErrors      int                     `json:"parse_errors,omitempty"`
	ParseErrorFiles  []string                `json:"parse_error_files,omitempty"`
	Regressions      []Finding               `json:"regressions"`
	CompatIssues     []Finding               `json:"compat_issues"`
	ChangedFiles     []string                `json:"changed_files"`
}

// ComputeDecision populates the canonical effective Decision, BlockingReasons,
// and EvaluatedOptions while preserving legacy regression-only GateStatus.
func (d *DiffResult) ComputeDecision(failOnCompat bool) {
	if d == nil {
		return
	}
	var reasons []string
	if len(d.Regressions) > 0 || d.GateStatus == GateFail {
		reasons = append(reasons, "regressions")
	}
	if failOnCompat && len(d.CompatIssues) > 0 {
		reasons = append(reasons, "compat_issues")
	}
	if d.SizeSkipped > 0 {
		reasons = append(reasons, "size_skipped")
	}
	d.EvaluatedOptions = &DiffEvalOptions{FailOnCompat: failOnCompat}
	if len(reasons) > 0 {
		d.Decision = GateFail
		d.BlockingReasons = reasons
		return
	}
	d.Decision = GatePass
	d.BlockingReasons = nil
}

// RuleMeta describes a canonical Latis rule for SARIF and docs.
type RuleMeta struct {
	ID               RuleID
	Pack             PackID
	Name             string
	ShortDescription string
	FullDescription  string
	DefaultSeverity  Severity
}
