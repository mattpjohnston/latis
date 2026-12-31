package receipt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/model"
)

const (
	// SchemaVersion identifies the versioned JSON schema for verification receipts.
	SchemaVersion = "latis-receipt/v1"
	// ManifestSchemaVersion identifies the versioned JSON schema for required-checks manifests.
	ManifestSchemaVersion = "latis-required-checks/v1"
	// SemanticsVersion identifies the receipt evaluation semantics version.
	SemanticsVersion = "1"
	// DefaultManifestRelPath is the default repository-relative path for the required-checks manifest.
	DefaultManifestRelPath = ".latis/required-checks.json"
	// DefaultFormalObligationsRelPath is the default repository-relative path for the formal obligations TSV.
	DefaultFormalObligationsRelPath = "formal/obligations.tsv"
	// MaxReceiptBytes caps the maximum size of a receipt file read from disk.
	MaxReceiptBytes = 8 * 1024 * 1024
	// MaxManifestBytes caps the maximum size of a required-checks manifest read from disk.
	MaxManifestBytes = 1 * 1024 * 1024
	// ModelChangedAssumption records that verified transition-system or model declarations
	// changed between base and head and therefore require explicit owner approval before
	// automated change acceptance.
	ModelChangedAssumption = "model_changed_since_base"
)

// DefaultCoreChecks returns the baseline core verification checks required in every receipt.
func DefaultCoreChecks() []string {
	return []string{
		"changes-present",
		"step-scope",
		"target-integrity",
		"masking-exemption-guard",
		"target-findings",
		"latis-diff",
		"spec-anti-drift",
	}
}

// ExecutionContext captures the execution mode, semantics version, and assumptions under which a receipt was produced.
type ExecutionContext struct {
	Mode                   string   `json:"mode"`
	SemanticsVersion       string   `json:"semantics_version"`
	HasEnvironmentalChecks bool     `json:"has_environmental_checks"`
	Assumptions            []string `json:"assumptions,omitempty"`
}

// CheckEntry records one verification check result inside a receipt.
type CheckEntry struct {
	Name           string               `json:"name"`
	Passed         bool                 `json:"passed"`
	Outcome        model.CheckOutcome   `json:"outcome"`
	FailureCode    model.FailureCode    `json:"failure_code,omitempty"`
	ReasonCode     model.ReasonCode     `json:"reason_code,omitempty"`
	EvidenceMethod model.EvidenceMethod `json:"evidence_method"`
	Environmental  bool                 `json:"environmental,omitempty"`
	OutputSHA256   string               `json:"output_sha256,omitempty"`
}

// ObligationEngine identifies the solver or checker engine that evaluated an obligation.
type ObligationEngine struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// ObligationCoverage records whether an obligation's evaluation covered the full declared scope.
type ObligationCoverage struct {
	CompleteForScope bool     `json:"complete_for_scope"`
	Unsupported      []string `json:"unsupported,omitempty"`
}

// ObligationEvidence records the evidence tier and artifact digest supporting an obligation result.
type ObligationEvidence struct {
	Kind   model.EvidenceKind `json:"kind"`
	Digest string             `json:"digest,omitempty"`
}

// ObligationEntry captures the outcome, provenance, and evidence for a single verification obligation.
type ObligationEntry struct {
	ID                   string                `json:"id"`
	Version              int                   `json:"version,omitempty"`
	ProvenanceClass      model.ProvenanceClass `json:"provenance_class"`
	Method               model.EvidenceMethod  `json:"method"`
	Outcome              model.CheckOutcome    `json:"outcome"`
	ReasonCode           model.ReasonCode      `json:"reason_code,omitempty"`
	Enforcement          string                `json:"enforcement,omitempty"`
	Scope                string                `json:"scope,omitempty"`
	PolicyDigest         string                `json:"policy_digest,omitempty"`
	SemanticsDigest      string                `json:"semantics_digest,omitempty"`
	ObligationDigest     string                `json:"obligation_digest,omitempty"`
	Engine               ObligationEngine      `json:"engine"`
	Coverage             ObligationCoverage    `json:"coverage"`
	Assumptions          []string              `json:"assumptions,omitempty"`
	Evidence             ObligationEvidence    `json:"evidence"`
	CounterexampleDigest string                `json:"counterexample_digest,omitempty"`
	// TraceCoverage attaches supplementary informational trace-replay metadata.
	// It cannot satisfy a check or obligation on its own; trace_digest digests
	// the replayed trace and may differ from Evidence.Digest when the test
	// artifact covers a broader run.
	TraceCoverage *TraceCoverage `json:"trace_coverage,omitempty"`
}

// FindingRef binds a receipt to a specific finding identity and source location.
type FindingRef struct {
	OccurrenceID   string               `json:"occurrence_id,omitempty"`
	Fingerprint    model.Fingerprint    `json:"fingerprint"`
	RuleID         model.RuleID         `json:"rule_id"`
	Severity       model.Severity       `json:"severity,omitempty"`
	Message        string               `json:"message,omitempty"`
	File           string               `json:"file"`
	Line           int                  `json:"line,omitempty"`
	AuditStatus    model.AuditStatus    `json:"audit_status,omitempty"`
	EvidenceSource model.EvidenceSource `json:"evidence_source,omitempty"`
}

// ChallengerEntry records non-authoritative adversarial challenger review metadata.
type ChallengerEntry struct {
	Authoritative bool   `json:"authoritative"`
	Runner        string `json:"runner,omitempty"`
	Model         string `json:"model,omitempty"`
	Verdict       string `json:"verdict"`
	SummarySHA256 string `json:"summary_sha256,omitempty"`
}

// AgentActionsEntry summarizes audited agent actions recorded alongside a change.
type AgentActionsEntry struct {
	EnforcementLevel string `json:"enforcement_level"`
	Digest           string `json:"digest,omitempty"`
	Count            int    `json:"count"`
	DeniedCount      int    `json:"denied_count"`
}

// SignatureEntry holds a detached cryptographic signature over the unsigned canonical receipt.
type SignatureEntry struct {
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id,omitempty"`
	Value     string `json:"value"`
}

// ProofConfig records optional proof-checker parameters bound into a verification receipt
// so independent replay can re-run LRAT, SMT, Lean 4, Quint, Verus, Kani, sshd -T, OpenTofu plan, and policy containment checks.
type ProofConfig struct {
	LRATCNFPath             string   `json:"lrat_cnf_path,omitempty"`
	LRATProofPath           string   `json:"lrat_proof_path,omitempty"`
	LRATObligationID        string   `json:"lrat_obligation_id,omitempty"`
	LRATExternal            bool     `json:"lrat_external,omitempty"`
	SMTProblemPath          string   `json:"smt_problem_path,omitempty"`
	SMTProofPath            string   `json:"smt_proof_path,omitempty"`
	SMTFormat               string   `json:"smt_format,omitempty"`
	SMTObligationID         string   `json:"smt_obligation_id,omitempty"`
	SMTExternal             bool     `json:"smt_external,omitempty"`
	LeanDir                 string   `json:"lean_dir,omitempty"`
	LeanApprovedAxioms      []string `json:"lean_approved_axioms,omitempty"`
	QuintDir                string   `json:"quint_dir,omitempty"`
	QuintInvariants         []string `json:"quint_invariants,omitempty"`
	QuintMaxSteps           int      `json:"quint_max_steps,omitempty"`
	QuintInductiveInvariant string   `json:"quint_inductive_invariant,omitempty"`
	VerusDir                string   `json:"verus_dir,omitempty"`
	VerusEntries            []string `json:"verus_entries,omitempty"`
	KaniDir                 string   `json:"kani_dir,omitempty"`
	KaniHarnesses           []string `json:"kani_harnesses,omitempty"`
	SSHDSemanticDiff        bool     `json:"sshd_semantic_diff,omitempty"`
	SSHDConfigs             []string `json:"sshd_configs,omitempty"`
	SSHDMatchContext        string   `json:"sshd_match_context,omitempty"`
	SSHDStrictAlgSubset     bool     `json:"sshd_strict_alg_subset,omitempty"`
	TofuPlanPath            string   `json:"tofu_plan_path,omitempty"`
	TofuBasePlanPath        string   `json:"tofu_base_plan_path,omitempty"`
	TofuObligationID        string   `json:"tofu_obligation_id,omitempty"`
	TofuExternal            bool     `json:"tofu_external,omitempty"`
	TofuBinaryExec          bool     `json:"tofu_binary_exec,omitempty"`
	PolicyDiffPath          string   `json:"policy_diff_path,omitempty"`
	PolicyDiffFormat        string   `json:"policy_diff_format,omitempty"`
	PolicyDiffObligationID  string   `json:"policy_diff_obligation_id,omitempty"`
}

// Receipt is the canonical, content-addressed verification artifact emitted by Latis.
type Receipt struct {
	Schema                 string                `json:"schema"`
	ReceiptID              string                `json:"receipt_id,omitempty"`
	ProvenanceClass        model.ProvenanceClass `json:"provenance_class"`
	CreatedAt              string                `json:"created_at,omitempty"`
	EvaluationTimestamp    string                `json:"evaluation_timestamp"`
	LatisVersion           string                `json:"latis_version,omitempty"`
	Policy                 string                `json:"policy"`
	PolicyDigest           string                `json:"policy_digest"`
	Pack                   model.PackID          `json:"pack"`
	Repo                   string                `json:"repo,omitempty"`
	BaseRef                string                `json:"base_ref,omitempty"`
	HeadRef                string                `json:"head_ref,omitempty"`
	BaseSHA                string                `json:"base_sha"`
	HeadCommitSHA          string                `json:"head_commit_sha"`
	HeadTreeSHA            string                `json:"head_tree_sha"`
	StepID                 string                `json:"step_id,omitempty"`
	StepDigest             string                `json:"step_digest,omitempty"`
	Scope                  string                `json:"scope,omitempty"`
	ApprovedTargets        []string              `json:"approved_targets,omitempty"`
	TargetFiles            []string              `json:"target_files,omitempty"`
	ScopeOverridden        bool                  `json:"scope_overridden,omitempty"`
	Rules                  []string              `json:"rules,omitempty"`
	VerifyCmds             []string              `json:"verify_cmds,omitempty"`
	StepFindings           []FindingRef          `json:"step_findings,omitempty"`
	ChangedFiles           []string              `json:"changed_files,omitempty"`
	ExecutionContext       ExecutionContext      `json:"execution_context"`
	RequiredManifestDigest string                `json:"required_manifest_digest,omitempty"`
	ProofConfig            *ProofConfig          `json:"proof_config,omitempty"`
	Checks                 []CheckEntry          `json:"checks"`
	ChecksDigest           string                `json:"checks_digest"`
	Obligations            []ObligationEntry     `json:"obligations,omitempty"`
	FindingRefs            []FindingRef          `json:"finding_refs,omitempty"`
	Challenger             *ChallengerEntry      `json:"challenger,omitempty"`
	AgentActions           *AgentActionsEntry    `json:"agent_actions,omitempty"`
	Verdict                model.VerifyVerdict   `json:"verdict"`
	Signature              *SignatureEntry       `json:"signature,omitempty"`

	// Reserved evidence is digest-bound but cannot satisfy a check or obligation.
	ModelChanges     json.RawMessage `json:"model_changes,omitempty"`
	CheckBounds      json.RawMessage `json:"check_bounds,omitempty"`
	TraceCoverage    json.RawMessage `json:"trace_coverage,omitempty"`
	SemanticRelation json.RawMessage `json:"semantic_relation,omitempty"`
	dsse             *attestation
}

// RequiredManifest declares repository-enforced required checks, obligations, and protected spec paths.
type RequiredManifest struct {
	Schema                 string       `json:"schema"`
	Policy                 string       `json:"policy,omitempty"`
	Pack                   model.PackID `json:"pack,omitempty"`
	RequiredChecks         []string     `json:"required_checks,omitempty"`
	RequiredObligations    []string     `json:"required_obligations,omitempty"`
	ProtectedSpecPaths     []string     `json:"protected_spec_paths,omitempty"`
	AllowScopeOverride     bool         `json:"allow_scope_override,omitempty"`
	AllowEnvironmentalSkip bool         `json:"allow_environmental_skip,omitempty"`
}

// ValidateInvariants enforces schema, enum, required-field, timestamp, and non-authoritative challenger invariants on r.
func (r *Receipt) ValidateInvariants() error {
	if r == nil {
		return errors.New("receipt invariant violated: nil receipt")
	}
	if r.Schema != SchemaVersion {
		return fmt.Errorf("receipt invariant violated: unsupported schema %q (want %q)", r.Schema, SchemaVersion)
	}
	if !r.ProvenanceClass.IsValid() {
		return fmt.Errorf("receipt invariant violated: invalid provenance_class %q", r.ProvenanceClass)
	}
	if !r.Pack.IsValid() {
		return fmt.Errorf("receipt invariant violated: invalid pack %q", r.Pack)
	}
	if !r.Verdict.IsValid() {
		return fmt.Errorf("receipt invariant violated: invalid verdict %q", r.Verdict)
	}
	if !isValidGitHexSHA(r.BaseSHA) {
		return fmt.Errorf("receipt invariant violated: invalid base_sha %q (want 40- or 64-char lowercase hex)", r.BaseSHA)
	}
	if !isValidGitHexSHA(r.HeadCommitSHA) {
		return fmt.Errorf("receipt invariant violated: invalid head_commit_sha %q (want 40- or 64-char lowercase hex)", r.HeadCommitSHA)
	}
	if !isValidGitHexSHA(r.HeadTreeSHA) {
		return fmt.Errorf("receipt invariant violated: invalid head_tree_sha %q (want 40- or 64-char lowercase hex)", r.HeadTreeSHA)
	}
	if strings.TrimSpace(r.Policy) == "" {
		return errors.New("receipt invariant violated: empty policy")
	}
	if strings.TrimSpace(r.PolicyDigest) == "" {
		return errors.New("receipt invariant violated: empty policy_digest")
	}
	if strings.TrimSpace(r.EvaluationTimestamp) == "" {
		return errors.New("receipt invariant violated: empty evaluation_timestamp")
	}
	if _, err := time.Parse(time.RFC3339Nano, r.EvaluationTimestamp); err != nil {
		return fmt.Errorf("receipt invariant violated: invalid evaluation_timestamp %q: %w", r.EvaluationTimestamp, err)
	}
	if r.CreatedAt != "" {
		if _, err := time.Parse(time.RFC3339Nano, r.CreatedAt); err != nil {
			return fmt.Errorf("receipt invariant violated: invalid created_at %q: %w", r.CreatedAt, err)
		}
	}
	if r.Checks == nil {
		return errors.New("receipt invariant violated: checks must not be nil")
	}
	seenChecks := make(map[string]struct{}, len(r.Checks))
	for i, chk := range r.Checks {
		if strings.TrimSpace(chk.Name) == "" {
			return fmt.Errorf("receipt invariant violated: check %d has empty name", i)
		}
		if _, dup := seenChecks[chk.Name]; dup {
			return fmt.Errorf("receipt invariant violated: duplicate check name %q", chk.Name)
		}
		seenChecks[chk.Name] = struct{}{}
		if !chk.Outcome.IsValid() {
			return fmt.Errorf("receipt invariant violated: check %q has invalid outcome %q", chk.Name, chk.Outcome)
		}
		if !chk.FailureCode.IsValid() {
			return fmt.Errorf("receipt invariant violated: check %q has invalid failure_code %q", chk.Name, chk.FailureCode)
		}
		if !chk.ReasonCode.IsValid() {
			return fmt.Errorf("receipt invariant violated: check %q has invalid reason_code %q", chk.Name, chk.ReasonCode)
		}
		if !chk.EvidenceMethod.IsValid() {
			return fmt.Errorf("receipt invariant violated: check %q has invalid evidence_method %q", chk.Name, chk.EvidenceMethod)
		}
		if chk.Passed {
			if !chk.Outcome.IsSatisfied() {
				return fmt.Errorf("receipt invariant violated: check %q passed=true contradicts outcome %q", chk.Name, chk.Outcome)
			}
			if chk.FailureCode != model.FailureNone {
				return fmt.Errorf("receipt invariant violated: check %q passed=true contradicts failure_code %q", chk.Name, chk.FailureCode)
			}
		} else if chk.Outcome.IsSatisfied() {
			return fmt.Errorf("receipt invariant violated: check %q passed=false contradicts outcome %q", chk.Name, chk.Outcome)
		}
	}
	seenObligations := make(map[string]struct{}, len(r.Obligations))
	for i, ob := range r.Obligations {
		if strings.TrimSpace(ob.ID) == "" {
			return fmt.Errorf("receipt invariant violated: obligation %d has empty id", i)
		}
		if _, dup := seenObligations[ob.ID]; dup {
			return fmt.Errorf("receipt invariant violated: duplicate obligation id %q", ob.ID)
		}
		seenObligations[ob.ID] = struct{}{}
		if !ob.ProvenanceClass.IsValid() {
			return fmt.Errorf("receipt invariant violated: obligation %q has invalid provenance_class %q", ob.ID, ob.ProvenanceClass)
		}
		if !ob.Method.IsValid() {
			return fmt.Errorf("receipt invariant violated: obligation %q has invalid method %q", ob.ID, ob.Method)
		}
		if !ob.Outcome.IsValid() {
			return fmt.Errorf("receipt invariant violated: obligation %q has invalid outcome %q", ob.ID, ob.Outcome)
		}
		if !ob.ReasonCode.IsValid() {
			return fmt.Errorf("receipt invariant violated: obligation %q has invalid reason_code %q", ob.ID, ob.ReasonCode)
		}
		if !ob.Evidence.Kind.IsValid() {
			return fmt.Errorf("receipt invariant violated: obligation %q has invalid evidence.kind %q", ob.ID, ob.Evidence.Kind)
		}
		if ob.Enforcement != "" && !isValidObligationEnforcement(ob.Enforcement) {
			return fmt.Errorf("receipt invariant violated: obligation %q has invalid enforcement %q", ob.ID, ob.Enforcement)
		}
		if ob.TraceCoverage != nil {
			if err := ob.TraceCoverage.ValidateInvariants(); err != nil {
				return fmt.Errorf("receipt invariant violated: obligation %q trace_coverage: %w", ob.ID, err)
			}
			if ob.Evidence.Kind != model.EvidencePassedTest {
				return fmt.Errorf("receipt invariant violated: obligation %q with trace_coverage must have evidence.kind %q (got %q)", ob.ID, model.EvidencePassedTest, ob.Evidence.Kind)
			}
			if (ob.Outcome.IsSatisfied() || ob.Coverage.CompleteForScope) && ob.TraceCoverage.MatchedSteps < ob.TraceCoverage.TotalSteps {
				return fmt.Errorf("receipt invariant violated: obligation %q with outcome %q and complete_for_scope=%t contradicts incomplete trace_coverage (%d/%d steps)",
					ob.ID, ob.Outcome, ob.Coverage.CompleteForScope, ob.TraceCoverage.MatchedSteps, ob.TraceCoverage.TotalSteps)
			}
		}
	}
	for i, ref := range r.StepFindings {
		if ref.Line < 0 {
			return fmt.Errorf("receipt invariant violated: step_finding %d has negative line %d", i, ref.Line)
		}
		if ref.Severity != "" && !ref.Severity.IsValid() {
			return fmt.Errorf("receipt invariant violated: step_finding %d has invalid severity %q", i, ref.Severity)
		}
		if ref.AuditStatus != "" && !ref.AuditStatus.IsValid() {
			return fmt.Errorf("receipt invariant violated: step_finding %d has invalid audit_status %q", i, ref.AuditStatus)
		}
		if ref.EvidenceSource != "" && !ref.EvidenceSource.IsValid() {
			return fmt.Errorf("receipt invariant violated: step_finding %d has invalid evidence_source %q", i, ref.EvidenceSource)
		}
	}
	for i, ref := range r.FindingRefs {
		if ref.Line < 0 {
			return fmt.Errorf("receipt invariant violated: finding_ref %d has negative line %d", i, ref.Line)
		}
		if ref.Severity != "" && !ref.Severity.IsValid() {
			return fmt.Errorf("receipt invariant violated: finding_ref %d has invalid severity %q", i, ref.Severity)
		}
		if ref.AuditStatus != "" && !ref.AuditStatus.IsValid() {
			return fmt.Errorf("receipt invariant violated: finding_ref %d has invalid audit_status %q", i, ref.AuditStatus)
		}
		if ref.EvidenceSource != "" && !ref.EvidenceSource.IsValid() {
			return fmt.Errorf("receipt invariant violated: finding_ref %d has invalid evidence_source %q", i, ref.EvidenceSource)
		}
	}
	if r.Challenger != nil && r.Challenger.Authoritative {
		return errors.New("receipt invariant violated: challenger entry must not be authoritative")
	}
	if r.AgentActions != nil && (r.AgentActions.Count < 0 || r.AgentActions.DeniedCount < 0) {
		return errors.New("receipt invariant violated: agent_actions counts must be non-negative")
	}
	if r.Signature != nil {
		for _, field := range [...]struct{ name, value string }{
			{"algorithm", r.Signature.Algorithm},
			{"key_id", r.Signature.KeyID},
			{"value", r.Signature.Value},
		} {
			if field.value == "" || strings.ContainsFunc(field.value, func(c rune) bool {
				return c == 0 || unicode.IsSpace(c)
			}) {
				return fmt.Errorf("receipt invariant violated: signature %s must be non-empty and contain no NUL or whitespace", field.name)
			}
		}
	}
	if r.ProofConfig != nil {
		if err := r.ProofConfig.validateInvariants(); err != nil {
			return fmt.Errorf("receipt invariant violated: proof_config: %w", err)
		}
	}
	for _, field := range [...]struct {
		name string
		raw  json.RawMessage
	}{
		{"model_changes", r.ModelChanges},
		{"check_bounds", r.CheckBounds},
		{"trace_coverage", r.TraceCoverage},
		{"semantic_relation", r.SemanticRelation},
	} {
		if len(field.raw) == 0 {
			continue
		}
		if !utf8.Valid(field.raw) {
			return fmt.Errorf("receipt invariant violated: %s is not valid UTF-8", field.name)
		}
		var decoded any
		if err := DecodeStrictJSON(field.raw, &decoded); err != nil {
			return fmt.Errorf("receipt invariant violated: %s: %w", field.name, err)
		}
		if _, err := CanonicalJSON(field.raw); err != nil {
			return fmt.Errorf("receipt invariant violated: %s: %w", field.name, err)
		}
		if field.name == "trace_coverage" {
			if obj, ok := decoded.(map[string]any); ok {
				for k := range obj {
					if strings.EqualFold(k, "schema") {
						if _, err := ParseTraceCoverage(field.raw); err != nil {
							return fmt.Errorf("receipt invariant violated: trace_coverage: %w", err)
						}
						break
					}
				}
			}
		}
	}
	return nil
}

// IsValidLRATObligationID reports whether id is empty (defaulting to "sat.lrat.unsat")
// or within the reserved "sat.lrat." namespace with a non-empty, whitespace-free suffix.
func IsValidLRATObligationID(id string) bool {
	if id == "" {
		return true
	}
	if strings.ContainsRune(id, 0) || strings.TrimSpace(id) != id {
		return false
	}
	if id == "sat.lrat.unsat" {
		return true
	}
	suffix, ok := strings.CutPrefix(id, "sat.lrat.")
	return ok && suffix != "" && !strings.ContainsAny(suffix, " \t\r\n")
}

// IsValidTofuObligationID reports whether id is empty (defaulting to "tofu.effective_plan.non_regression")
// or within the reserved "tofu." namespace with a non-empty, whitespace-free suffix.
func IsValidTofuObligationID(id string) bool {
	if id == "" {
		return true
	}
	if strings.ContainsRune(id, 0) || strings.TrimSpace(id) != id {
		return false
	}
	if id == "tofu.effective_plan.non_regression" {
		return true
	}
	suffix, ok := strings.CutPrefix(id, "tofu.")
	return ok && suffix != "" && !strings.ContainsAny(suffix, " \t\r\n")
}

// IsValidSMTCertObligationID reports whether id is empty (defaulting to "smt.cert.unsat")
// or within the reserved "smt.cert." namespace with a non-empty, whitespace-free suffix.
func IsValidSMTCertObligationID(id string) bool {
	if id == "" {
		return true
	}
	if strings.ContainsRune(id, 0) || strings.TrimSpace(id) != id {
		return false
	}
	if id == "smt.cert.unsat" {
		return true
	}
	suffix, ok := strings.CutPrefix(id, "smt.cert.")
	return ok && suffix != "" && !strings.ContainsAny(suffix, " \t\r\n")
}

// IsValidVerusObligationID reports whether id is empty (defaulting to "verus.spec.verify")
// or within the reserved "verus." namespace with a non-empty, whitespace-free suffix.
func IsValidVerusObligationID(id string) bool {
	return isValidPrefixedObligationID(id, "verus.")
}

// IsValidKaniObligationID reports whether id is empty (defaulting to "kani.harness.verify")
// or within the reserved "kani." namespace with a non-empty, whitespace-free suffix.
func IsValidKaniObligationID(id string) bool {
	return isValidPrefixedObligationID(id, "kani.")
}

func isValidPrefixedObligationID(id, prefix string) bool {
	if id == "" {
		return true
	}
	if strings.ContainsRune(id, 0) || strings.TrimSpace(id) != id {
		return false
	}
	suffix, ok := strings.CutPrefix(id, prefix)
	return ok && suffix != "" && strings.IndexFunc(suffix, unicode.IsSpace) < 0
}

// IsValidPolicyDiffObligationID reports whether id is empty (defaulting to "policydiff.containment")
// or within the reserved "policydiff." or "policy-diff:" namespace with a non-empty, whitespace-free suffix.
func IsValidPolicyDiffObligationID(id string) bool {
	if id == "" {
		return true
	}
	if strings.ContainsRune(id, 0) || strings.TrimSpace(id) != id {
		return false
	}
	if id == "policydiff.containment" {
		return true
	}
	if suffix, ok := strings.CutPrefix(id, "policydiff."); ok {
		return suffix != "" && !strings.ContainsAny(suffix, " \t\r\n")
	}
	if suffix, ok := strings.CutPrefix(id, "policy-diff:"); ok {
		return suffix != "" && !strings.ContainsAny(suffix, " \t\r\n")
	}
	return false
}

func (p *ProofConfig) validateInvariants() error {
	if (p.LRATCNFPath == "") != (p.LRATProofPath == "") {
		return errors.New("lrat_cnf_path and lrat_proof_path must be specified together")
	}
	if p.LRATExternal && p.LRATCNFPath == "" {
		return errors.New("lrat_external requires lrat_cnf_path and lrat_proof_path")
	}
	if p.LRATCNFPath != "" {
		if strings.TrimSpace(p.LRATCNFPath) == "" || strings.ContainsRune(p.LRATCNFPath, 0) {
			return errors.New("lrat_cnf_path must not be whitespace-only or contain NUL bytes")
		}
		if strings.TrimSpace(p.LRATProofPath) == "" || strings.ContainsRune(p.LRATProofPath, 0) {
			return errors.New("lrat_proof_path must not be whitespace-only or contain NUL bytes")
		}
		if !p.LRATExternal {
			if _, err := ValidateConfinedRelPath(p.LRATCNFPath); err != nil {
				return fmt.Errorf("lrat_cnf_path %w", err)
			}
			if _, err := ValidateConfinedRelPath(p.LRATProofPath); err != nil {
				return fmt.Errorf("lrat_proof_path %w", err)
			}
		}
	}
	if p.LRATObligationID != "" {
		if !IsValidLRATObligationID(p.LRATObligationID) {
			return fmt.Errorf("lrat_obligation_id %q must be \"sat.lrat.unsat\" or use prefix \"sat.lrat.\" with a non-empty suffix", p.LRATObligationID)
		}
	}
	if (p.SMTProblemPath == "") != (p.SMTProofPath == "") {
		return errors.New("smt_problem_path and smt_proof_path must be specified together")
	}
	if p.SMTExternal && p.SMTProblemPath == "" {
		return errors.New("smt_external requires smt_problem_path and smt_proof_path")
	}
	if p.SMTFormat != "" && p.SMTProblemPath == "" {
		return errors.New("smt_format requires smt_problem_path and smt_proof_path")
	}
	if p.SMTObligationID != "" && p.SMTProblemPath == "" {
		return errors.New("smt_obligation_id requires smt_problem_path and smt_proof_path")
	}
	if p.SMTProblemPath != "" {
		if strings.TrimSpace(p.SMTProblemPath) == "" || strings.ContainsRune(p.SMTProblemPath, 0) {
			return errors.New("smt_problem_path must not be whitespace-only or contain NUL bytes")
		}
		if strings.TrimSpace(p.SMTProofPath) == "" || strings.ContainsRune(p.SMTProofPath, 0) {
			return errors.New("smt_proof_path must not be whitespace-only or contain NUL bytes")
		}
		if !p.SMTExternal {
			if _, err := ValidateConfinedRelPath(p.SMTProblemPath); err != nil {
				return fmt.Errorf("smt_problem_path %w", err)
			}
			if _, err := ValidateConfinedRelPath(p.SMTProofPath); err != nil {
				return fmt.Errorf("smt_proof_path %w", err)
			}
		}
	}
	switch p.SMTFormat {
	case "", "auto", "alethe", "cpc":
	default:
		return fmt.Errorf("smt_format %q must be \"auto\", \"alethe\", or \"cpc\"", p.SMTFormat)
	}
	if p.SMTObligationID != "" {
		if !IsValidSMTCertObligationID(p.SMTObligationID) {
			return fmt.Errorf("smt_obligation_id %q must be \"smt.cert.unsat\" or use prefix \"smt.cert.\" with a non-empty suffix", p.SMTObligationID)
		}
	}
	if p.LeanDir != "" {
		if strings.TrimSpace(p.LeanDir) == "" || strings.ContainsRune(p.LeanDir, 0) {
			return errors.New("lean_dir must not be whitespace-only or contain NUL bytes")
		}
		if p.LeanDir != "." {
			if _, err := ValidateConfinedRelPath(p.LeanDir); err != nil {
				return fmt.Errorf("lean_dir %w", err)
			}
		}
	}
	for i, ax := range p.LeanApprovedAxioms {
		if strings.TrimSpace(ax) == "" || strings.ContainsRune(ax, 0) {
			return fmt.Errorf("lean_approved_axioms[%d] must not be empty or contain NUL bytes", i)
		}
		if strings.TrimPrefix(strings.TrimSpace(ax), "_root_.") == "sorryAx" {
			return fmt.Errorf("lean_approved_axioms[%d] must not approve forbidden axiom %q", i, ax)
		}
	}
	if p.QuintDir != "" {
		if strings.TrimSpace(p.QuintDir) == "" || strings.ContainsRune(p.QuintDir, 0) {
			return errors.New("quint_dir must not be whitespace-only or contain NUL bytes")
		}
		if p.QuintDir != "." {
			if _, err := ValidateConfinedRelPath(p.QuintDir); err != nil {
				return fmt.Errorf("quint_dir %w", err)
			}
		}
	}
	if p.QuintMaxSteps < 0 {
		return fmt.Errorf("quint_max_steps %d must be >= 0", p.QuintMaxSteps)
	}
	if (len(p.QuintInvariants) > 0 || p.QuintMaxSteps > 0 || p.QuintInductiveInvariant != "") && p.QuintDir == "" {
		return errors.New("quint_invariants, quint_max_steps, and quint_inductive_invariant require quint_dir")
	}
	for i, inv := range p.QuintInvariants {
		if strings.TrimSpace(inv) == "" || strings.ContainsRune(inv, 0) || strings.IndexFunc(inv, unicode.IsSpace) >= 0 {
			return fmt.Errorf("quint_invariants[%d] must not be empty or contain whitespace or NUL bytes", i)
		}
	}
	if p.QuintInductiveInvariant != "" {
		if strings.TrimSpace(p.QuintInductiveInvariant) == "" || strings.ContainsRune(p.QuintInductiveInvariant, 0) || strings.IndexFunc(p.QuintInductiveInvariant, unicode.IsSpace) >= 0 {
			return errors.New("quint_inductive_invariant must not be empty or contain whitespace or NUL bytes")
		}
	}
	if p.VerusDir != "" {
		if strings.TrimSpace(p.VerusDir) == "" || strings.ContainsRune(p.VerusDir, 0) {
			return errors.New("verus_dir must not be whitespace-only or contain NUL bytes")
		}
		if p.VerusDir != "." {
			if _, err := ValidateConfinedRelPath(p.VerusDir); err != nil {
				return fmt.Errorf("verus_dir %w", err)
			}
		}
	}
	if len(p.VerusEntries) > 0 && p.VerusDir == "" {
		return errors.New("verus_entries requires verus_dir")
	}
	for i, entry := range p.VerusEntries {
		clean, err := ValidateConfinedRelPath(entry)
		if err != nil {
			return fmt.Errorf("verus_entries[%d] %w", i, err)
		}
		if !strings.HasSuffix(clean, ".rs") {
			return fmt.Errorf("verus_entries[%d] %q must end with .rs", i, entry)
		}
	}
	if p.KaniDir != "" {
		if strings.TrimSpace(p.KaniDir) == "" || strings.ContainsRune(p.KaniDir, 0) {
			return errors.New("kani_dir must not be whitespace-only or contain NUL bytes")
		}
		if p.KaniDir != "." {
			if _, err := ValidateConfinedRelPath(p.KaniDir); err != nil {
				return fmt.Errorf("kani_dir %w", err)
			}
		}
	}
	if len(p.KaniHarnesses) > 0 && p.KaniDir == "" {
		return errors.New("kani_harnesses requires kani_dir")
	}
	for i, h := range p.KaniHarnesses {
		if strings.TrimSpace(h) == "" || strings.ContainsRune(h, 0) || strings.HasPrefix(strings.TrimSpace(h), "-") || strings.IndexFunc(h, unicode.IsSpace) >= 0 {
			return fmt.Errorf("kani_harnesses[%d] must be a non-empty, whitespace-free harness name not starting with '-'", i)
		}
	}
	for i, cfg := range p.SSHDConfigs {
		if _, err := ValidateConfinedRelPath(cfg); err != nil {
			return fmt.Errorf("sshd_configs[%d] %w", i, err)
		}
	}
	if p.SSHDMatchContext != "" {
		if strings.TrimSpace(p.SSHDMatchContext) == "" || strings.ContainsRune(p.SSHDMatchContext, 0) {
			return errors.New("sshd_match_context must not be whitespace-only or contain NUL bytes")
		}
	}
	if p.TofuExternal && p.TofuPlanPath == "" {
		return errors.New("tofu_external requires tofu_plan_path")
	}
	if p.TofuBinaryExec && p.TofuPlanPath == "" {
		return errors.New("tofu_binary_exec requires tofu_plan_path")
	}
	if p.TofuBasePlanPath != "" && p.TofuPlanPath == "" {
		return errors.New("tofu_base_plan_path requires tofu_plan_path")
	}
	if p.TofuObligationID != "" && p.TofuPlanPath == "" {
		return errors.New("tofu_obligation_id requires tofu_plan_path")
	}
	if p.TofuPlanPath != "" {
		if strings.TrimSpace(p.TofuPlanPath) == "" || strings.ContainsRune(p.TofuPlanPath, 0) {
			return errors.New("tofu_plan_path must not be whitespace-only or contain NUL bytes")
		}
		if !p.TofuExternal {
			if _, err := ValidateConfinedRelPath(p.TofuPlanPath); err != nil {
				return fmt.Errorf("tofu_plan_path %w", err)
			}
		}
	}
	if p.TofuBasePlanPath != "" {
		if strings.TrimSpace(p.TofuBasePlanPath) == "" || strings.ContainsRune(p.TofuBasePlanPath, 0) {
			return errors.New("tofu_base_plan_path must not be whitespace-only or contain NUL bytes")
		}
		if !p.TofuExternal {
			if _, err := ValidateConfinedRelPath(p.TofuBasePlanPath); err != nil {
				return fmt.Errorf("tofu_base_plan_path %w", err)
			}
		}
	}
	if p.TofuObligationID != "" {
		if !IsValidTofuObligationID(p.TofuObligationID) {
			return fmt.Errorf("tofu_obligation_id %q must be \"tofu.effective_plan.non_regression\" or use prefix \"tofu.\" with a non-empty suffix", p.TofuObligationID)
		}
	}
	if p.PolicyDiffFormat != "" && p.PolicyDiffPath == "" {
		return errors.New("policy_diff_format requires policy_diff_path")
	}
	if p.PolicyDiffObligationID != "" && p.PolicyDiffPath == "" {
		return errors.New("policy_diff_obligation_id requires policy_diff_path")
	}
	if p.PolicyDiffPath != "" {
		if strings.TrimSpace(p.PolicyDiffPath) == "" || strings.ContainsRune(p.PolicyDiffPath, 0) {
			return errors.New("policy_diff_path must not be whitespace-only or contain NUL bytes")
		}
		if p.PolicyDiffPath != "." {
			if _, err := ValidateConfinedRelPath(p.PolicyDiffPath); err != nil {
				return fmt.Errorf("policy_diff_path %w", err)
			}
		}
	}
	switch p.PolicyDiffFormat {
	case "", "auto", "cedar", "rego":
	default:
		return fmt.Errorf("policy_diff_format %q must be \"auto\", \"cedar\", or \"rego\"", p.PolicyDiffFormat)
	}
	if p.PolicyDiffObligationID != "" {
		if !IsValidPolicyDiffObligationID(p.PolicyDiffObligationID) {
			return fmt.Errorf("policy_diff_obligation_id %q must be \"policydiff.containment\" or use prefix \"policydiff.\" or \"policy-diff:\" with a non-empty suffix", p.PolicyDiffObligationID)
		}
	}
	return nil
}

// ValidateInvariants enforces schema, pack, and protected-spec-path invariants on m.
func (m *RequiredManifest) ValidateInvariants() error {
	if m == nil {
		return errors.New("required manifest invariant violated: nil manifest")
	}
	if m.Schema != ManifestSchemaVersion {
		return fmt.Errorf("required manifest invariant violated: unsupported schema %q (want %q)", m.Schema, ManifestSchemaVersion)
	}
	if m.Policy != "" && strings.TrimSpace(m.Policy) == "" {
		return errors.New("required manifest invariant violated: policy must not be whitespace-only")
	}
	if m.Pack != "" && !m.Pack.IsValid() {
		return fmt.Errorf("required manifest invariant violated: invalid pack %q", m.Pack)
	}
	for i, chk := range m.RequiredChecks {
		if strings.TrimSpace(chk) == "" {
			return fmt.Errorf("required manifest invariant violated: required_checks[%d] is empty", i)
		}
	}
	for i, ob := range m.RequiredObligations {
		if strings.TrimSpace(ob) == "" {
			return fmt.Errorf("required manifest invariant violated: required_obligations[%d] is empty", i)
		}
	}
	for i, specPath := range m.ProtectedSpecPaths {
		if strings.Contains(specPath, "**") {
			return fmt.Errorf("required manifest invariant violated: protected_spec_paths[%d] %q must not contain unsupported ** glob syntax", i, specPath)
		}
		clean, err := ValidateConfinedRelPath(specPath)
		if err != nil {
			return fmt.Errorf("required manifest invariant violated: protected_spec_paths[%d] %w", i, err)
		}
		if _, matchErr := path.Match(clean, ""); matchErr != nil {
			return fmt.Errorf("required manifest invariant violated: protected_spec_paths[%d] %q invalid pattern: %w", i, specPath, matchErr)
		}
	}
	return nil
}

func isValidGitHexSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// NormalizeAndSeal deterministically sorts and deduplicates set-semantic slices,
// validates invariants, and computes ChecksDigest and ReceiptID (excluding ReceiptID and Signature).
func NormalizeAndSeal(r *Receipt) error {
	if r == nil {
		return errors.New("cannot seal nil receipt")
	}
	r.ApprovedTargets = normalizeSortedSet(r.ApprovedTargets)
	r.TargetFiles = normalizeSortedSet(r.TargetFiles)
	r.Rules = normalizeSortedSet(r.Rules)
	r.ChangedFiles = normalizeSortedSet(r.ChangedFiles)
	r.ExecutionContext.Assumptions = normalizeSortedSet(r.ExecutionContext.Assumptions)
	if r.ProofConfig != nil {
		r.ProofConfig.LeanApprovedAxioms = normalizeSortedSet(r.ProofConfig.LeanApprovedAxioms)
		r.ProofConfig.QuintInvariants = normalizeSortedSet(r.ProofConfig.QuintInvariants)
		r.ProofConfig.VerusEntries = normalizeSortedSet(r.ProofConfig.VerusEntries)
		r.ProofConfig.KaniHarnesses = normalizeSortedSet(r.ProofConfig.KaniHarnesses)
		r.ProofConfig.SSHDConfigs = normalizeSortedSet(r.ProofConfig.SSHDConfigs)
	}
	if r.Checks == nil {
		r.Checks = []CheckEntry{}
	}

	if err := r.ValidateInvariants(); err != nil {
		return err
	}

	checksDigest, err := CanonicalDigest(r.Checks)
	if err != nil {
		return fmt.Errorf("compute checks_digest: %w", err)
	}
	r.ChecksDigest = checksDigest

	unsigned := *r
	unsigned.ReceiptID = ""
	unsigned.Signature = nil
	receiptID, err := CanonicalDigest(unsigned)
	if err != nil {
		return fmt.Errorf("compute receipt_id: %w", err)
	}
	r.ReceiptID = receiptID
	return nil
}

func normalizeSortedSet(items []string) []string {
	if len(items) == 0 {
		return items
	}
	out := slices.Clone(items)
	sort.Strings(out)
	return slices.Compact(out)
}

func isValidObligationEnforcement(level string) bool {
	switch level {
	case "declared", "evaluated", "actively_enforced", "externally_verified":
		return true
	default:
		return false
	}
}

func classifyWrongKindReceiptJSON(data []byte) string {
	if bytes.IndexByte(data, 0) >= 0 {
		return ""
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil || len(obj) == 0 {
		return ""
	}
	if rawSchema, ok := obj["schema"]; ok {
		var schema string
		if json.Unmarshal(rawSchema, &schema) == nil {
			if schema == SchemaVersion {
				return ""
			}
			switch {
			case schema == ManifestSchemaVersion:
				return "input is a required-checks manifest, not a latis-receipt/v1 receipt; pass it via --required-manifest <path>"
			case schema == "latis-agent-policy/v1" || strings.HasPrefix(schema, "latis-agent-policy/"):
				return "input is an agent policy document, not a latis-receipt/v1 receipt; generate a receipt with 'latis verify-step --receipt <path>'"
			}
		}
	}
	if rawSV, ok := obj["schema_version"]; ok {
		var sv string
		if json.Unmarshal(rawSV, &sv) == nil && strings.HasPrefix(sv, "latis-verify-step/") {
			return "input is a verify-step report, not a latis-receipt/v1 receipt; pass --receipt <path> to 'latis verify-step' to write a receipt"
		}
	}
	if rawBom, ok := obj["bomFormat"]; ok {
		var bom string
		if json.Unmarshal(rawBom, &bom) == nil && bom == "CycloneDX" {
			return "input is a CycloneDX CBOM report, not a latis-receipt/v1 receipt; generate a receipt with 'latis verify-step --receipt <path>'"
		}
	}
	if _, hasRuns := obj["runs"]; hasRuns {
		if rawVer, ok := obj["version"]; ok {
			var ver string
			if json.Unmarshal(rawVer, &ver) == nil && ver == "2.1.0" {
				return "input is a SARIF report, not a latis-receipt/v1 receipt; generate a receipt with 'latis verify-step --receipt <path>'"
			}
		}
	}
	hasAny := func(keys ...string) bool {
		for _, k := range keys {
			if _, ok := obj[k]; ok {
				return true
			}
		}
		return false
	}
	if hasAny("gate_status", "regressions", "compat_issues") {
		return "input is a diff gate report, not a latis-receipt/v1 receipt; generate a receipt with 'latis verify-step --receipt <path>'"
	}
	if hasAny("runner", "max_retries") && hasAny("steps") {
		return "input is a migration report, not a latis-receipt/v1 receipt; pass --receipt-dir <dir> to 'latis migrate' to write receipts"
	}
	if hasAny("steps") && hasAny("total_steps", "base_branch", "repo") {
		return "input is a remediation plan report, not a latis-receipt/v1 receipt; generate a receipt with 'latis verify-step --receipt <path>' or 'latis migrate --receipt-dir <dir>'"
	}
	if hasAny("scan") || hasAny("findings", "assets", "files_scanned", "certs_inspected") {
		return "input is a scan or probe report, not a latis-receipt/v1 receipt; generate a receipt with 'latis verify-step --receipt <path>'"
	}
	if hasAny("checks") && hasAny("verdict") && hasAny("execution_mode") && !hasAny("schema") {
		return "input is a verify-step report, not a latis-receipt/v1 receipt; pass --receipt <path> to 'latis verify-step' to write a receipt"
	}
	return ""
}

// ParseReceipt strictly decodes a receipt, optionally carried in DSSE or a
// Sigstore bundle. VerifySignature establishes trust in the original bytes.
func ParseReceipt(data []byte) (*Receipt, error) {
	if len(data) > MaxReceiptBytes {
		return nil, fmt.Errorf("parse receipt: input exceeds %d bytes", MaxReceiptBytes)
	}
	var r Receipt
	if err := DecodeStrictJSON(data, &r); err != nil {
		var header struct {
			PayloadType string `json:"payloadType"`
			MediaType   string `json:"mediaType"`
		}
		if json.Unmarshal(data, &header) == nil && (header.PayloadType != "" || header.MediaType != "") {
			attested, parseErr := parseAttestation(data, header.MediaType != "")
			if parseErr != nil {
				return nil, fmt.Errorf("parse receipt: %w", parseErr)
			}
			return attested, nil
		}
		if hint := classifyWrongKindReceiptJSON(data); hint != "" {
			return nil, fmt.Errorf("parse receipt: %s", hint)
		}
		return nil, fmt.Errorf("parse receipt: %w", err)
	}
	if err := r.ValidateInvariants(); err != nil {
		if hint := classifyWrongKindReceiptJSON(data); hint != "" {
			return nil, fmt.Errorf("validate receipt: %s", hint)
		}
		return nil, fmt.Errorf("validate receipt: %w", err)
	}
	return &r, nil
}

// ParseRequiredManifest strictly decodes a JSON required-checks manifest and validates its invariants.
func ParseRequiredManifest(data []byte) (*RequiredManifest, error) {
	var m RequiredManifest
	if err := DecodeStrictJSON(data, &m); err != nil {
		return nil, fmt.Errorf("parse required manifest: %w", err)
	}
	if err := m.ValidateInvariants(); err != nil {
		return nil, fmt.Errorf("validate required manifest: %w", err)
	}
	return &m, nil
}
