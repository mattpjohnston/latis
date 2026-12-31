package receipt

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
)

// IntegrityStatus reports whether a receipt passes invariant validation and canonical digest verification.
type IntegrityStatus string

// IntegrityStatus values.
const (
	IntegrityValid   IntegrityStatus = "valid"
	IntegrityInvalid IntegrityStatus = "invalid"
)

// GitBindingStatus reports whether a receipt's commit and tree SHAs match verified git objects.
type GitBindingStatus string

// GitBindingStatus values.
const (
	GitBindingValid      GitBindingStatus = "valid"
	GitBindingInvalid    GitBindingStatus = "invalid"
	GitBindingNotChecked GitBindingStatus = "not_checked"
)

// ReplayStatus reports the outcome of independently replaying deterministic verification checks.
type ReplayStatus string

// ReplayStatus values.
const (
	ReplayMatched              ReplayStatus = "matched"
	ReplayMismatch             ReplayStatus = "mismatch"
	ReplayNotPerformed         ReplayStatus = "not_performed"
	ReplayEnvironmentalSkipped ReplayStatus = "environmental_skipped"
)

// ScopeStatus reports whether a receipt covers all required core checks, manifest rules, and targets.
type ScopeStatus string

// ScopeStatus values.
const (
	ScopeComplete      ScopeStatus = "complete"
	ScopeNarrowed      ScopeStatus = "narrowed"
	ScopeOverridden    ScopeStatus = "overridden"
	ScopeManifestUnmet ScopeStatus = "manifest_unmet"
	ScopeNotChecked    ScopeStatus = "not_checked"
)

// ObligationSummary records concise obligation status for verification result continuity.
type ObligationSummary struct {
	ID           string             `json:"id"`
	Outcome      model.CheckOutcome `json:"outcome"`
	EvidenceKind model.EvidenceKind `json:"evidence_kind,omitempty"`
	Enforcement  string             `json:"enforcement,omitempty"`
}

// TrustedProducerStatus reports whether a receipt carries a verified signature from a trusted producer.
type TrustedProducerStatus string

// TrustedProducerStatus values.
const (
	ProducerVerified       TrustedProducerStatus = "verified"
	ProducerNotEstablished TrustedProducerStatus = "not_established"
)

// SignatureStatus describes a supplied signature or an unmet signature requirement.
type SignatureStatus string

// SignatureStatus values.
const (
	SignatureVerified SignatureStatus = "verified"
	SignatureRejected SignatureStatus = "rejected"
	SignatureRequired SignatureStatus = "required"
)

// VerifyResult aggregates all receipt verification dimensions and the final acceptance decision.
type VerifyResult struct {
	Receipt           *Receipt              `json:"-"`
	TargetFilesBound  bool                  `json:"-"`
	ReceiptID         string                `json:"receipt_id"`
	ProvenanceClass   model.ProvenanceClass `json:"provenance_class"`
	Verdict           model.VerifyVerdict   `json:"verdict"`
	StepID            string                `json:"step_id,omitempty"`
	Policy            string                `json:"policy,omitempty"`
	Pack              model.PackID          `json:"pack,omitempty"`
	BaseSHA           string                `json:"base_sha,omitempty"`
	HeadCommitSHA     string                `json:"head_commit_sha,omitempty"`
	HeadTreeSHA       string                `json:"head_tree_sha,omitempty"`
	CurrentHeadSHA    string                `json:"current_head_sha,omitempty"`
	Integrity         IntegrityStatus       `json:"integrity"`
	GitBinding        GitBindingStatus      `json:"git_binding"`
	Replay            ReplayStatus          `json:"replay"`
	ScopeCompleteness ScopeStatus           `json:"scope_completeness"`
	TrustedProducer   TrustedProducerStatus `json:"trusted_producer"`
	SignatureStatus   SignatureStatus       `json:"signature_status,omitempty"`
	ChangeAccepted    bool                  `json:"change_accepted"`
	SkippedChecks     []string              `json:"skipped_checks,omitempty"`
	Obligations       []ObligationSummary   `json:"obligations,omitempty"`
	FreshnessWarning  string                `json:"freshness_warning,omitempty"`
	SpecDrift         []SpecDriftViolation  `json:"spec_drift,omitempty"`
	Reasons           []string              `json:"reasons,omitempty"`
	ParseError        string                `json:"parse_error,omitempty"`
	limitingReason    string
	verifiedSignature SignatureEntry
}

// SignatureFailed reports whether receipt verification rejected an invalid or missing signature.
func (res *VerifyResult) SignatureFailed() bool {
	return res.SignatureStatus == SignatureRejected || res.SignatureStatus == SignatureRequired
}

// SigningKeyID identifies the trusted key that authenticated the receipt.
func (res *VerifyResult) SigningKeyID() string {
	return res.verifiedSignature.KeyID
}

// VerifyIntegrity validates receipt invariants and recomputes ChecksDigest and ReceiptID
// over the unsigned canonical receipt (excluding ReceiptID and Signature).
func VerifyIntegrity(r *Receipt) (IntegrityStatus, []string) {
	if err := r.ValidateInvariants(); err != nil {
		return IntegrityInvalid, []string{err.Error()}
	}
	if a := r.dsse; a != nil && (a.receiptID != r.ReceiptID || a.native != r.nativeSignature()) {
		return IntegrityInvalid, []string{"receipt changed after decoding the DSSE payload"}
	}

	var reasons []string

	wantChecksDigest, err := CanonicalDigest(r.Checks)
	if err != nil {
		reasons = append(reasons, fmt.Sprintf("compute checks_digest: %v", err))
	} else if r.ChecksDigest != wantChecksDigest {
		reasons = append(reasons, fmt.Sprintf("checks_digest mismatch: got %q, want %q", r.ChecksDigest, wantChecksDigest))
	}

	unsigned := *r
	unsigned.ReceiptID = ""
	unsigned.Signature = nil
	wantReceiptID, err := CanonicalDigest(unsigned)
	if err != nil {
		reasons = append(reasons, fmt.Sprintf("compute receipt_id: %v", err))
	} else if r.ReceiptID != wantReceiptID {
		reasons = append(reasons, fmt.Sprintf("receipt_id mismatch: got %q, want %q", r.ReceiptID, wantReceiptID))
	}

	if len(reasons) > 0 {
		return IntegrityInvalid, reasons
	}
	return IntegrityValid, nil
}

// HasModelChanges reports whether r explicitly carries a model_changes payload
// or a model_changed_since_base assumption on the receipt or any obligation.
func HasModelChanges(r *Receipt) bool {
	if r == nil {
		return false
	}
	if len(bytes.TrimSpace(r.ModelChanges)) > 0 ||
		slices.Contains(r.ExecutionContext.Assumptions, ModelChangedAssumption) {
		return true
	}
	for i := range r.Obligations {
		if slices.Contains(r.Obligations[i].Assumptions, ModelChangedAssumption) {
			return true
		}
	}
	return false
}

func obligationMatchesBuiltinBinding(ob ObligationEntry, r *Receipt, approveModelChanges bool) bool {
	switch {
	case ob.ID == "agent.policy.non_expansion":
		return ob.Engine.Name == "latis-native" &&
			ob.Scope == "agent-policy/v1"
	case ob.ID == "sat.lrat.unsat" || strings.HasPrefix(ob.ID, "sat.lrat."):
		return ob.Engine.Name == "latis-lrat" &&
			ob.Scope == "dimacs-cnf+lrat/v1" &&
			ob.Evidence.Kind == model.EvidenceCheckedProofCertificate
	case ob.ID == "smt.cert.unsat" || strings.HasPrefix(ob.ID, "smt.cert."):
		if r == nil || r.ProofConfig == nil || r.ProofConfig.SMTProblemPath == "" || r.ProofConfig.SMTProofPath == "" || r.ProofConfig.SMTExternal {
			return false
		}
		wantID := r.ProofConfig.SMTObligationID
		if wantID == "" {
			wantID = "smt.cert.unsat"
		}
		if ob.ID != wantID {
			return false
		}
		switch r.ProofConfig.SMTFormat {
		case "alethe":
			if ob.Engine.Name != "carcara" {
				return false
			}
		case "cpc":
			if ob.Engine.Name != "ethos" {
				return false
			}
		default:
			if ob.Engine.Name != "carcara" && ob.Engine.Name != "ethos" {
				return false
			}
		}
		return ob.Scope == "smtlib2+cert/v1" &&
			ob.Method == model.MethodSATSMT &&
			ob.Evidence.Kind == model.EvidenceCheckedProofCertificate &&
			ob.ObligationDigest != "" &&
			ob.Evidence.Digest != ""
	case ob.ID == "lean4.lake_build" || ob.ID == "lean4.theorem_signature.anti_drift":
		if !approveModelChanges && (HasModelChanges(r) || slices.Contains(ob.Assumptions, ModelChangedAssumption)) {
			return false
		}
		return ob.Engine.Name == "lean4" &&
			ob.Scope == "lean4-project/v1"
	case ob.ID == "quint.spec.verify" || ob.ID == "quint.spec.anti_drift":
		if !approveModelChanges && (HasModelChanges(r) || slices.Contains(ob.Assumptions, ModelChangedAssumption)) {
			return false
		}
		return r != nil &&
			r.ProofConfig != nil &&
			r.ProofConfig.QuintDir != "" &&
			ob.Outcome == model.OutcomeProven &&
			ob.Engine.Name == "quint" &&
			ob.Scope == "quint-spec/v1" &&
			ob.Evidence.Kind == model.EvidenceSolverResult
	case strings.HasPrefix(ob.ID, "verus."):
		return IsValidVerusObligationID(ob.ID) &&
			r != nil &&
			r.ProofConfig != nil &&
			r.ProofConfig.VerusDir != "" &&
			ob.Outcome == model.OutcomeProven &&
			ob.Engine.Name == "verus" &&
			ob.Scope == "verus-spec/v1" &&
			ob.Method == model.MethodWorkingDirCommand &&
			ob.Evidence.Kind == model.EvidenceCheckedProofCertificate &&
			ob.Evidence.Digest != ""
	case strings.HasPrefix(ob.ID, "kani."):
		return IsValidKaniObligationID(ob.ID) &&
			r != nil &&
			r.ProofConfig != nil &&
			r.ProofConfig.KaniDir != "" &&
			ob.Outcome == model.OutcomeProven &&
			ob.Engine.Name == "kani" &&
			ob.Scope == "kani-harness/v1" &&
			ob.Method == model.MethodWorkingDirCommand &&
			ob.Evidence.Kind == model.EvidenceCheckedProofCertificate &&
			ob.Evidence.Digest != ""
	case strings.HasPrefix(ob.ID, "rustproof."):
		return false
	case ob.ID == "sshd.effective_config.non_regression" || strings.HasPrefix(ob.ID, "sshd.effective_config.non_regression:"):
		return ob.Engine.Name == "latis-sshd-diff" &&
			ob.Scope == "sshd-rendered/v1"
	case ob.ID == "tofu.effective_plan.non_regression" || strings.HasPrefix(ob.ID, "tofu."):
		if ob.Engine.Name != "latis-tofu-diff" ||
			ob.Scope != "tofu-plan/v1" ||
			ob.Evidence.Kind != model.EvidenceReplayableObligation {
			return false
		}
		if r == nil || r.ProofConfig == nil || r.ProofConfig.TofuPlanPath == "" {
			return false
		}
		wantID := r.ProofConfig.TofuObligationID
		if wantID == "" {
			wantID = "tofu.effective_plan.non_regression"
		}
		if ob.ID != wantID {
			return false
		}
		isTFPlan := strings.HasSuffix(strings.ToLower(r.ProofConfig.TofuPlanPath), ".tfplan") ||
			strings.HasSuffix(strings.ToLower(r.ProofConfig.TofuBasePlanPath), ".tfplan")
		if !r.ProofConfig.TofuExternal {
			if slices.Contains(ob.Assumptions, "external_tofu_plan_files") ||
				slices.Contains(r.ExecutionContext.Assumptions, "external_tofu_plan_files") {
				return false
			}
		}
		switch ob.Method {
		case model.MethodSymbolicContainment:
			return !r.ProofConfig.TofuExternal && !r.ProofConfig.TofuBinaryExec && !isTFPlan
		case model.MethodWorkingDirCommand:
			if !r.ExecutionContext.HasEnvironmentalChecks {
				return false
			}
			if r.ProofConfig.TofuExternal {
				return slices.Contains(ob.Assumptions, "external_tofu_plan_files")
			}
			return isTFPlan || r.ProofConfig.TofuBinaryExec
		default:
			return false
		}
	case ob.ID == "policydiff.containment" || strings.HasPrefix(ob.ID, "policydiff.") || strings.HasPrefix(ob.ID, "policy-diff:"):
		if r == nil || r.ProofConfig == nil || r.ProofConfig.PolicyDiffPath == "" {
			return false
		}
		wantID := r.ProofConfig.PolicyDiffObligationID
		if wantID == "" {
			wantID = "policydiff.containment"
		}
		if ob.ID != wantID {
			return false
		}
		for _, f := range r.ChangedFiles {
			if isPolicyFileExt(f) && !policyDiffCoversFile(r.ProofConfig, f) {
				return false
			}
		}
		return ob.Outcome == model.OutcomeProven &&
			len(ob.Coverage.Unsupported) == 0 &&
			ob.CounterexampleDigest == "" &&
			ob.Engine.Name == "latis-policy-diff" &&
			ob.Scope == "policy-containment/v1" &&
			ob.Method == model.MethodSymbolicContainment &&
			ob.Evidence.Kind == model.EvidenceReplayableObligation &&
			ob.ObligationDigest != "" &&
			ob.Evidence.Digest != ""
	default:
		return true
	}
}

func isPolicyFileExt(p string) bool {
	lower := strings.ToLower(strings.TrimSpace(p))
	return strings.HasSuffix(lower, ".cedar") || strings.HasSuffix(lower, ".rego")
}

func policyDiffCoversFile(cfg *ProofConfig, file string) bool {
	if cfg == nil || cfg.PolicyDiffPath == "" {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(file))
	if cfg.PolicyDiffFormat == "cedar" && !strings.HasSuffix(lower, ".cedar") {
		return false
	}
	if cfg.PolicyDiffFormat == "rego" && !strings.HasSuffix(lower, ".rego") {
		return false
	}
	if cfg.PolicyDiffPath == "." {
		return true
	}
	return file == cfg.PolicyDiffPath || strings.HasPrefix(file, cfg.PolicyDiffPath+"/")
}

func receiptHasPolicyChanges(r *Receipt) bool {
	if r == nil {
		return false
	}
	for _, f := range r.ChangedFiles {
		if isPolicyFileExt(f) {
			return true
		}
	}
	return false
}

func receiptHasPolicyDiff(r *Receipt) bool {
	if r == nil {
		return false
	}
	if r.ProofConfig != nil && r.ProofConfig.PolicyDiffPath != "" {
		return true
	}
	for _, chk := range r.Checks {
		if chk.Name == "policy-diff" || strings.HasPrefix(chk.Name, "policy-diff:") {
			return true
		}
	}
	for _, ob := range r.Obligations {
		if ob.ID == "policydiff.containment" || strings.HasPrefix(ob.ID, "policydiff.") || strings.HasPrefix(ob.ID, "policy-diff:") {
			return true
		}
	}
	return receiptHasPolicyChanges(r)
}

func policyDiffBindingReasons(r *Receipt) []string {
	if r == nil {
		return nil
	}
	hasCfg := r.ProofConfig != nil && r.ProofConfig.PolicyDiffPath != ""
	hasPolicyCheck := false
	for _, chk := range r.Checks {
		if chk.Name == "policy-diff" || strings.HasPrefix(chk.Name, "policy-diff:") {
			hasPolicyCheck = true
			break
		}
	}
	var reasons []string
	if receiptHasPolicyChanges(r) && !hasCfg {
		reasons = append(reasons, "changed .cedar/.rego policy files require proof_config.policy_diff_path and policydiff obligation")
	} else if hasPolicyCheck && !hasCfg {
		reasons = append(reasons, "policy-diff check requires proof_config.policy_diff_path and policydiff obligation")
	}
	if hasCfg {
		for _, f := range r.ChangedFiles {
			if isPolicyFileExt(f) && !policyDiffCoversFile(r.ProofConfig, f) {
				reasons = append(reasons, fmt.Sprintf("changed policy file %q is not covered by proof_config.policy_diff_path %q", f, r.ProofConfig.PolicyDiffPath))
			}
		}
	}
	return reasons
}

func obligationSatisfied(ob ObligationEntry, r *Receipt, approveModelChanges bool) bool {
	return ob.Outcome.IsSatisfied() &&
		ob.ProvenanceClass == model.ProvenanceIndependentlyVerified &&
		ob.Coverage.CompleteForScope &&
		obligationMatchesBuiltinBinding(ob, r, approveModelChanges)
}

func receiptHasRustProof(r *Receipt) bool {
	if r == nil {
		return false
	}
	if r.ProofConfig != nil && (r.ProofConfig.VerusDir != "" || r.ProofConfig.KaniDir != "") {
		return true
	}
	for _, chk := range r.Checks {
		if chk.Name == "verus-gate" || strings.HasPrefix(chk.Name, "verus-gate:") ||
			chk.Name == "kani-gate" || strings.HasPrefix(chk.Name, "kani-gate:") {
			return true
		}
	}
	for _, ob := range r.Obligations {
		if strings.HasPrefix(ob.ID, "verus.") || strings.HasPrefix(ob.ID, "kani.") || strings.HasPrefix(ob.ID, "rustproof.") {
			return true
		}
	}
	return false
}

func receiptHasSMTCert(r *Receipt) bool {
	if r == nil {
		return false
	}
	if r.ProofConfig != nil && r.ProofConfig.SMTProblemPath != "" {
		return true
	}
	for _, chk := range r.Checks {
		if chk.Name == "smt-cert" || strings.HasPrefix(chk.Name, "smt-cert:") {
			return true
		}
	}
	for _, ob := range r.Obligations {
		if ob.ID == "smt.cert.unsat" || strings.HasPrefix(ob.ID, "smt.cert.") {
			return true
		}
	}
	return false
}

// EvaluateScopeCompleteness verifies that r includes all default core checks, satisfies
// manifest-declared checks, obligations, policy, and pack constraints, and did not narrow
// approved targets without explicit manifest allowance. Disclosed model changes fail closed
// unless approved via EvaluateScopeCompletenessWithApproval.
func EvaluateScopeCompleteness(r *Receipt, manifest *RequiredManifest) (ScopeStatus, []string) {
	return EvaluateScopeCompletenessWithApproval(r, manifest, false)
}

// EvaluateScopeCompletenessWithApproval evaluates scope completeness like EvaluateScopeCompleteness,
// permitting obligations carrying disclosed model_changes only when approveModelChanges is true.
func EvaluateScopeCompletenessWithApproval(r *Receipt, manifest *RequiredManifest, approveModelChanges bool) (ScopeStatus, []string) {
	if r == nil {
		return ScopeNotChecked, []string{"receipt is nil"}
	}

	checkPresent := make(map[string]bool, len(r.Checks))
	for _, chk := range r.Checks {
		checkPresent[chk.Name] = true
	}

	obPresent := make(map[string]bool, len(r.Obligations))
	obUnsatisfied := make(map[string]bool)
	for _, ob := range r.Obligations {
		obPresent[ob.ID] = true
		if !obligationSatisfied(ob, r, approveModelChanges) {
			obUnsatisfied[ob.ID] = true
		}
	}

	var reasons []string
	var hasNarrowed, hasOverridden, hasManifestUnmet bool

	for _, coreName := range DefaultCoreChecks() {
		if !checkPresent[coreName] {
			hasNarrowed = true
			reasons = append(reasons, fmt.Sprintf("missing required core check %q", coreName))
		}
	}

	if r.ProofConfig != nil && r.ProofConfig.TofuPlanPath != "" {
		wantID := r.ProofConfig.TofuObligationID
		if wantID == "" {
			wantID = "tofu.effective_plan.non_regression"
		}
		if !obPresent[wantID] {
			hasManifestUnmet = true
			reasons = append(reasons, fmt.Sprintf("proof_config requires obligation %q which is missing from receipt", wantID))
		}
	}
	if r.ProofConfig != nil && r.ProofConfig.VerusDir != "" && !hasObligationPrefix(r.Obligations, "verus.") {
		hasManifestUnmet = true
		reasons = append(reasons, "proof_config.verus_dir requires a verus.* obligation in receipt")
	}
	if r.ProofConfig != nil && r.ProofConfig.KaniDir != "" && !hasObligationPrefix(r.Obligations, "kani.") {
		hasManifestUnmet = true
		reasons = append(reasons, "proof_config.kani_dir requires a kani.* obligation in receipt")
	}
	if r.ProofConfig != nil && r.ProofConfig.PolicyDiffPath != "" {
		wantID := r.ProofConfig.PolicyDiffObligationID
		if wantID == "" {
			wantID = "policydiff.containment"
		}
		if !obPresent[wantID] {
			hasManifestUnmet = true
			reasons = append(reasons, fmt.Sprintf("proof_config requires obligation %q which is missing from receipt", wantID))
		}
	}
	if pdReasons := policyDiffBindingReasons(r); len(pdReasons) > 0 {
		hasManifestUnmet = true
		reasons = append(reasons, pdReasons...)
	}
	if !approveModelChanges && HasModelChanges(r) {
		hasManifestUnmet = true
		reasons = append(reasons, "receipt reports unapproved model_changes; owner review and explicit --approve-model-changes are required")
	}

	if manifest != nil {
		for _, reqCheck := range manifest.RequiredChecks {
			allowPrefix := !strings.Contains(reqCheck, ":")
			prefix := reqCheck + ":"
			matched := 0
			unsatisfied := false
			for _, chk := range r.Checks {
				if chk.Name == reqCheck || (allowPrefix && strings.HasPrefix(chk.Name, prefix)) {
					matched++
					if !chk.Passed || !chk.Outcome.IsSatisfied() {
						unsatisfied = true
					}
				}
			}
			if matched == 0 {
				hasManifestUnmet = true
				reasons = append(reasons, fmt.Sprintf("missing manifest required check %q", reqCheck))
			} else if unsatisfied {
				hasManifestUnmet = true
				reasons = append(reasons, fmt.Sprintf("manifest required check %q is not satisfied", reqCheck))
			}
		}
		for _, reqOb := range manifest.RequiredObligations {
			if !obPresent[reqOb] {
				hasManifestUnmet = true
				reasons = append(reasons, fmt.Sprintf("missing manifest required obligation %q", reqOb))
			} else if obUnsatisfied[reqOb] {
				hasManifestUnmet = true
				reasons = append(reasons, fmt.Sprintf("manifest required obligation %q is not satisfied", reqOb))
			}
		}
		if manifest.Policy != "" && r.Policy != manifest.Policy {
			hasManifestUnmet = true
			reasons = append(reasons, fmt.Sprintf("receipt policy %q does not match manifest policy %q", r.Policy, manifest.Policy))
		}
		// RequiredManifest.Pack == "" means unconstrained everywhere (matching CompareRequiredManifests).
		if manifest.Pack != "" && (!r.Pack.IsValid() || !r.Pack.Includes(manifest.Pack)) {
			hasManifestUnmet = true
			reasons = append(reasons, fmt.Sprintf("receipt pack %q does not cover manifest pack %q", r.Pack, manifest.Pack))
		}
	}

	allowScopeOverride := manifest != nil && manifest.AllowScopeOverride
	if !allowScopeOverride {
		if r.ScopeOverridden {
			hasOverridden = true
			reasons = append(reasons, "receipt scope was overridden without allow_scope_override")
		}
		if len(r.ApprovedTargets) > 0 {
			targetSet := make(map[string]bool, len(r.TargetFiles))
			for _, target := range r.TargetFiles {
				targetSet[target] = true
			}
			for _, approved := range r.ApprovedTargets {
				if !targetSet[approved] {
					hasNarrowed = true
					reasons = append(reasons, fmt.Sprintf("approved target %q missing from target_files", approved))
				}
			}
		}
	}

	switch {
	case hasNarrowed:
		return ScopeNarrowed, reasons
	case hasOverridden:
		return ScopeOverridden, reasons
	case hasManifestUnmet:
		return ScopeManifestUnmet, reasons
	default:
		return ScopeComplete, nil
	}
}

// AcceptanceInput holds the independent verification signals combined by EvaluateAcceptance.
type AcceptanceInput struct {
	Receipt                    *Receipt
	Integrity                  IntegrityStatus
	GitBinding                 GitBindingStatus
	Replay                     ReplayStatus
	DeterministicReplayMatched bool
	ScopeCompleteness          ScopeStatus
	TrustedProducer            TrustedProducerStatus
	RequireSignature           bool
	AllowEnvironmentalSkip     bool
	ApproveModelChanges        bool
	CurrentHeadSHA             string
	SkippedChecks              []string
	SpecDrift                  []SpecDriftViolation
	FreshnessWarning           string
	Reasons                    []string
}

// EvaluateAcceptance computes the final VerifyResult and sets ChangeAccepted = true
// only when integrity, provenance, verdict, checks, obligations, challenger, git binding,
// scope completeness, anti-drift, and independent replay or trusted-producer guards all pass.
func EvaluateAcceptance(in AcceptanceInput) VerifyResult {
	res := VerifyResult{
		Receipt:           in.Receipt,
		CurrentHeadSHA:    in.CurrentHeadSHA,
		Integrity:         in.Integrity,
		GitBinding:        in.GitBinding,
		Replay:            in.Replay,
		ScopeCompleteness: in.ScopeCompleteness,
		TrustedProducer:   in.TrustedProducer,
		SkippedChecks:     slices.Clone(in.SkippedChecks),
		FreshnessWarning:  in.FreshnessWarning,
		SpecDrift:         slices.Clone(in.SpecDrift),
		Reasons:           slices.Clone(in.Reasons),
	}

	if in.Receipt == nil {
		res.limitingReason = "receipt is nil"
		res.Reasons = append(res.Reasons, "receipt is nil")
		res.ChangeAccepted = false
		return res
	}

	res.ReceiptID = in.Receipt.ReceiptID
	res.ProvenanceClass = in.Receipt.ProvenanceClass
	res.Verdict = in.Receipt.Verdict
	res.StepID = in.Receipt.StepID
	res.Policy = in.Receipt.Policy
	res.Pack = in.Receipt.Pack
	res.BaseSHA = in.Receipt.BaseSHA
	res.HeadCommitSHA = in.Receipt.HeadCommitSHA
	res.HeadTreeSHA = in.Receipt.HeadTreeSHA
	unapprovedModelChanges := HasModelChanges(in.Receipt) && !in.ApproveModelChanges
	if len(in.Receipt.Obligations) > 0 {
		res.Obligations = make([]ObligationSummary, 0, len(in.Receipt.Obligations))
		for _, ob := range in.Receipt.Obligations {
			outcome := ob.Outcome
			if unapprovedModelChanges && outcome.IsSatisfied() && (slices.Contains(ob.Assumptions, ModelChangedAssumption) ||
				strings.HasPrefix(ob.ID, "quint.") ||
				strings.HasPrefix(ob.ID, "lean4.") ||
				(!obligationSatisfied(ob, in.Receipt, false) && obligationSatisfied(ob, in.Receipt, true))) {
				outcome = model.OutcomeUnknown
			}
			res.Obligations = append(res.Obligations, ObligationSummary{
				ID:           ob.ID,
				Outcome:      outcome,
				EvidenceKind: ob.Evidence.Kind,
				Enforcement:  ob.Enforcement,
			})
		}
	}

	accepted := true
	reject := func(reason string) {
		accepted = false
		if res.limitingReason == "" {
			res.limitingReason = reason
		}
		res.Reasons = append(res.Reasons, reason)
	}

	if in.Integrity != IntegrityValid {
		reject(fmt.Sprintf("receipt integrity is %q", in.Integrity))
	}
	sig := in.Receipt.producerSignature()
	if sig != nil {
		if in.TrustedProducer == ProducerVerified && in.Integrity == IntegrityValid {
			res.SignatureStatus = SignatureVerified
			res.verifiedSignature = *sig
		} else {
			res.SignatureStatus = SignatureRejected
			reject("receipt signature could not be verified against a trusted public key")
		}
	}
	if res.SignatureStatus != SignatureVerified {
		res.TrustedProducer = ProducerNotEstablished
		if in.RequireSignature {
			if sig == nil {
				res.SignatureStatus = SignatureRequired
			}
			reject("a verified receipt signature is required")
		}
	}
	if in.Receipt.ProvenanceClass != model.ProvenanceIndependentlyVerified {
		reject(fmt.Sprintf("provenance_class %q is not independently_verified", in.Receipt.ProvenanceClass))
	}
	if in.Receipt.Verdict != model.VerifyVerdictPassed {
		reject(fmt.Sprintf("receipt verdict is %q", in.Receipt.Verdict))
	}
	if unapprovedModelChanges {
		reject("receipt reports unapproved model_changes; owner review and explicit --approve-model-changes are required")
		if res.ScopeCompleteness == ScopeComplete {
			res.ScopeCompleteness = ScopeManifestUnmet
		}
	}
	for _, chk := range in.Receipt.Checks {
		if !chk.Passed || !chk.Outcome.IsSatisfied() {
			reject(fmt.Sprintf("check %q is not satisfied (passed=%t, outcome=%q)", chk.Name, chk.Passed, chk.Outcome))
		}
	}
	for _, ob := range in.Receipt.Obligations {
		if !obligationSatisfied(ob, in.Receipt, in.ApproveModelChanges) {
			reject(fmt.Sprintf(
				"obligation %q is not satisfied (outcome=%q, provenance=%q, complete_for_scope=%t, engine=%q, scope=%q)",
				ob.ID, ob.Outcome, ob.ProvenanceClass, ob.Coverage.CompleteForScope, ob.Engine.Name, ob.Scope,
			))
		}
	}
	if in.Receipt.ProofConfig != nil && in.Receipt.ProofConfig.LRATExternal {
		reject("external LRAT files cannot satisfy git-bound receipt acceptance")
	}
	if in.Receipt.ProofConfig != nil && in.Receipt.ProofConfig.TofuExternal {
		reject("external OpenTofu plan files cannot satisfy git-bound receipt acceptance")
	}
	if in.Receipt.ProofConfig != nil && in.Receipt.ProofConfig.TofuPlanPath != "" {
		wantID := in.Receipt.ProofConfig.TofuObligationID
		if wantID == "" {
			wantID = "tofu.effective_plan.non_regression"
		}
		found := false
		for _, ob := range in.Receipt.Obligations {
			if ob.ID == wantID {
				found = true
				break
			}
		}
		if !found {
			reject(fmt.Sprintf("proof_config requires obligation %q which is missing from receipt", wantID))
		}
	}
	if in.Receipt.ProofConfig != nil && in.Receipt.ProofConfig.SMTExternal {
		reject("external SMT proof files cannot satisfy git-bound receipt acceptance")
	}
	if in.Receipt.ProofConfig != nil && in.Receipt.ProofConfig.VerusDir != "" && !hasObligationPrefix(in.Receipt.Obligations, "verus.") {
		reject("proof_config.verus_dir requires a verus.* obligation in receipt")
	}
	if in.Receipt.ProofConfig != nil && in.Receipt.ProofConfig.KaniDir != "" && !hasObligationPrefix(in.Receipt.Obligations, "kani.") {
		reject("proof_config.kani_dir requires a kani.* obligation in receipt")
	}
	if in.Receipt.ProofConfig != nil && in.Receipt.ProofConfig.PolicyDiffPath != "" {
		wantID := in.Receipt.ProofConfig.PolicyDiffObligationID
		if wantID == "" {
			wantID = "policydiff.containment"
		}
		found := false
		for _, ob := range in.Receipt.Obligations {
			if ob.ID == wantID {
				found = true
				break
			}
		}
		if !found {
			reject(fmt.Sprintf("proof_config requires obligation %q which is missing from receipt", wantID))
		}
	}
	for _, pdReason := range policyDiffBindingReasons(in.Receipt) {
		reject(pdReason)
	}
	if in.Receipt.Challenger != nil {
		if in.Receipt.Challenger.Authoritative {
			reject("challenger entry must not be authoritative")
		}
		if in.Receipt.Challenger.Verdict != "confirmed" {
			reject(fmt.Sprintf("challenger verdict is %q, not confirmed", in.Receipt.Challenger.Verdict))
		}
	}
	if in.GitBinding == GitBindingInvalid {
		reject("git binding is invalid")
	} else if res.TrustedProducer == ProducerVerified && in.GitBinding != GitBindingValid {
		reject("git binding must be verified for a signed receipt to be accepted")
	}
	if res.ScopeCompleteness != ScopeComplete {
		reject(fmt.Sprintf("scope completeness is %q", res.ScopeCompleteness))
	}
	if len(in.SpecDrift) > 0 {
		reject(fmt.Sprintf("spec anti-drift failed with %d violation(s)", len(in.SpecDrift)))
	}

	if in.Replay == ReplayMismatch {
		reject("independent replay mismatched receipt")
	}

	replaySatisfied := in.Replay == ReplayMatched ||
		(!receiptHasSMTCert(in.Receipt) && !receiptHasRustProof(in.Receipt) && !receiptHasPolicyDiff(in.Receipt) && in.Replay == ReplayEnvironmentalSkipped && in.AllowEnvironmentalSkip && in.DeterministicReplayMatched)
	if !replaySatisfied && res.TrustedProducer != ProducerVerified {
		reject("independent replay or verified trusted producer is required for acceptance")
	}

	res.ChangeAccepted = accepted
	return res
}

// RenderVerifyText formats res leading with change acceptance and its limiting reason
// when rejected, followed by continuity metadata, the five underlying verification axes,
// obligations (with optional trace coverage summaries), optional top-level trace coverage,
// skipped checks, optional freshness warning, spec drift violations, deduplicated
// rejection reasons, and an actionable next-step hint.
func RenderVerifyText(res *VerifyResult) string {
	if res == nil {
		res = &VerifyResult{}
	}
	acceptedText := "no"
	if res.ChangeAccepted {
		acceptedText = "yes"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Change accepted:    %s\n", acceptedText)
	var limiting string
	if !res.ChangeAccepted {
		limiting = primaryLimitingReason(res)
		if limiting != "" {
			fmt.Fprintf(&b, "Limiting reason:    %s\n", model.SanitizeDisplayText(limiting))
		}
	}
	if res.ReceiptID != "" {
		fmt.Fprintf(&b, "Receipt ID:         %s\n", model.SanitizeDisplayText(res.ReceiptID))
	}
	if res.StepID != "" {
		fmt.Fprintf(&b, "Step:               %s\n", model.SanitizeDisplayText(res.StepID))
	}
	switch {
	case res.Policy != "" && res.Pack != "":
		fmt.Fprintf(&b, "Policy / Pack:      %s / %s\n", model.SanitizeDisplayText(res.Policy), model.SanitizeDisplayText(string(res.Pack)))
	case res.Policy != "":
		fmt.Fprintf(&b, "Policy:             %s\n", model.SanitizeDisplayText(res.Policy))
	case res.Pack != "":
		fmt.Fprintf(&b, "Pack:               %s\n", model.SanitizeDisplayText(string(res.Pack)))
	}
	if res.BaseSHA != "" {
		fmt.Fprintf(&b, "Base SHA:           %s\n", model.SanitizeDisplayText(res.BaseSHA))
	}
	if res.HeadCommitSHA != "" {
		fmt.Fprintf(&b, "Head commit SHA:    %s\n", model.SanitizeDisplayText(res.HeadCommitSHA))
	}
	if res.HeadTreeSHA != "" {
		fmt.Fprintf(&b, "Head tree SHA:      %s\n", model.SanitizeDisplayText(res.HeadTreeSHA))
	}
	if res.CurrentHeadSHA != "" {
		curDisplay := model.SanitizeDisplayText(res.CurrentHeadSHA)
		switch {
		case res.HeadCommitSHA != "" && res.CurrentHeadSHA != res.HeadCommitSHA:
			shortReceiptHead := res.HeadCommitSHA
			if len(shortReceiptHead) > 12 {
				shortReceiptHead = shortReceiptHead[:12]
			}
			fmt.Fprintf(&b, "Current HEAD SHA:   %s (differs from receipt commit %s; verification covers the receipt commit, not current checkout)\n",
				curDisplay, model.SanitizeDisplayText(shortReceiptHead))
		case res.HeadCommitSHA != "":
			fmt.Fprintf(&b, "Current HEAD SHA:   %s (matches receipt commit)\n", curDisplay)
		default:
			fmt.Fprintf(&b, "Current HEAD SHA:   %s\n", curDisplay)
		}
	}

	fmt.Fprintf(&b, "Integrity:          %s\n", model.SanitizeDisplayText(string(res.Integrity)))
	fmt.Fprintf(&b, "Git binding:        %s\n", model.SanitizeDisplayText(string(res.GitBinding)))
	fmt.Fprintf(&b, "Replay:             %s\n", model.SanitizeDisplayText(string(res.Replay)))
	fmt.Fprintf(&b, "Scope completeness: %s\n", model.SanitizeDisplayText(string(res.ScopeCompleteness)))
	fmt.Fprintf(&b, "Trusted producer:   %s\n", model.SanitizeDisplayText(string(res.TrustedProducer)))
	if res.SignatureStatus != "" {
		fmt.Fprintf(&b, "Signature:          %s\n", model.SanitizeDisplayText(string(res.SignatureStatus)))
	}

	if len(res.Obligations) > 0 {
		var obTrace map[string]*TraceCoverage
		if res.Receipt != nil {
			for i := range res.Receipt.Obligations {
				if tc := res.Receipt.Obligations[i].TraceCoverage; tc != nil {
					if obTrace == nil {
						obTrace = make(map[string]*TraceCoverage)
					}
					obTrace[res.Receipt.Obligations[i].ID] = tc
				}
			}
		}
		b.WriteString("Obligations:\n")
		for _, ob := range res.Obligations {
			line := fmt.Sprintf("  - %s: %s", model.SanitizeDisplayText(ob.ID), model.SanitizeDisplayText(string(ob.Outcome)))
			if ob.EvidenceKind != "" {
				line += fmt.Sprintf(" (%s)", model.SanitizeDisplayText(string(ob.EvidenceKind)))
			}
			if ob.Enforcement != "" {
				line += fmt.Sprintf(" [enforcement: %s]", model.SanitizeDisplayText(ob.Enforcement))
			}
			b.WriteString(line + "\n")
			if tc := obTrace[ob.ID]; tc != nil {
				fmt.Fprintf(&b, "    trace coverage: %s\n", formatTraceCoverageSummary(tc))
			}
		}
	}
	if res.Receipt != nil && len(res.Receipt.TraceCoverage) > 0 {
		if tc, err := ParseTraceCoverage(res.Receipt.TraceCoverage); err == nil {
			fmt.Fprintf(&b, "Trace coverage:     %s (passed_test, informational)\n", formatTraceCoverageSummary(tc))
		}
	}
	if len(res.SkippedChecks) > 0 {
		cleanSkipped := make([]string, 0, len(res.SkippedChecks))
		for _, name := range res.SkippedChecks {
			if trimmed := strings.TrimSpace(name); trimmed != "" {
				cleanSkipped = append(cleanSkipped, model.SanitizeDisplayText(trimmed))
			}
		}
		if len(cleanSkipped) > 0 {
			fmt.Fprintf(&b, "Skipped checks:     %s\n", strings.Join(cleanSkipped, ", "))
		}
	}

	if res.FreshnessWarning != "" {
		fmt.Fprintf(&b, "Freshness warning:  %s\n", model.SanitizeDisplayText(res.FreshnessWarning))
	}
	if len(res.SpecDrift) > 0 {
		b.WriteString("Spec drift:\n")
		for _, v := range res.SpecDrift {
			kind := model.SanitizeDisplayText(v.Kind)
			vPath := model.SanitizeDisplayText(v.Path)
			id := model.SanitizeDisplayText(v.ID)
			detail := model.SanitizeDisplayText(v.Detail)
			switch {
			case v.Path != "" && v.ID != "":
				fmt.Fprintf(&b, "  - %s [%s %s]: %s\n", kind, vPath, id, detail)
			case v.Path != "":
				fmt.Fprintf(&b, "  - %s [%s]: %s\n", kind, vPath, detail)
			case v.ID != "":
				fmt.Fprintf(&b, "  - %s [%s]: %s\n", kind, id, detail)
			default:
				fmt.Fprintf(&b, "  - %s: %s\n", kind, detail)
			}
		}
	}

	uniqueReasons := dedupeTrimmedStrings(res.Reasons)
	suppressSingleReason := !res.ChangeAccepted && limiting != "" && len(uniqueReasons) == 1 && uniqueReasons[0] == limiting
	if len(uniqueReasons) > 0 && !suppressSingleReason {
		b.WriteString("Reasons:\n")
		for _, reason := range uniqueReasons {
			fmt.Fprintf(&b, "  - %s\n", model.SanitizeDisplayText(reason))
		}
	}

	if nextHint := verifyNextHint(res); nextHint != "" {
		fmt.Fprintf(&b, "Next:               %s\n", nextHint)
	}
	return b.String()
}

func dedupeTrimmedStrings(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	return out
}

func verifyNextHint(res *VerifyResult) string {
	if res == nil || res.ChangeAccepted || res.Integrity != IntegrityValid {
		return ""
	}
	if res.SignatureStatus == SignatureRequired {
		return "sign the receipt and re-run with --public-key <path> to verify the producer"
	}
	if res.SignatureStatus == SignatureRejected {
		return "check the signing key and re-run with --public-key <path> from a trusted source"
	}
	if res.TrustedProducer == ProducerVerified && res.GitBinding == GitBindingNotChecked {
		return "re-run with --repo <dir> to verify the receipt's commit and tree"
	}
	switch res.Replay {
	case ReplayEnvironmentalSkipped:
		cleanSkipped := make([]string, 0, len(res.SkippedChecks))
		onlyChallenger := len(res.SkippedChecks) > 0
		for _, name := range res.SkippedChecks {
			trimmed := strings.TrimSpace(name)
			if trimmed == "" {
				continue
			}
			cleanSkipped = append(cleanSkipped, model.SanitizeDisplayText(trimmed))
			if trimmed != "adversarial-challenger" {
				onlyChallenger = false
			}
		}
		challengerNotReexecuted := false
		for _, reason := range res.Reasons {
			if strings.Contains(reason, "challenger review check is not re-executed") {
				challengerNotReexecuted = true
				break
			}
		}
		if onlyChallenger && challengerNotReexecuted {
			return fmt.Sprintf("challenger check (%s) is not re-executed during replay; allow environmental skips in the required-checks manifest or use a verified trusted producer", strings.Join(cleanSkipped, ", "))
		}
		if len(cleanSkipped) > 0 {
			return fmt.Sprintf("re-run with --allow-exec in an authorized environment to replay skipped environmental check(s): %s", strings.Join(cleanSkipped, ", "))
		}
		return "re-run with --allow-exec in an authorized environment to replay skipped environmental checks"
	case ReplayNotPerformed:
		verdictFailed := (res.Receipt != nil && res.Receipt.Verdict != model.VerifyVerdictPassed) ||
			(res.Receipt == nil && res.Verdict != "" && res.Verdict != model.VerifyVerdictPassed)
		if !verdictFailed && res.GitBinding != GitBindingInvalid && res.TrustedProducer != ProducerVerified {
			return "re-run with --repo <dir> --replay --require-verified to independently verify this receipt"
		}
	default:
	}
	if res.GitBinding != GitBindingInvalid && res.Replay != ReplayMismatch && len(res.SpecDrift) == 0 && HasModelChanges(res.Receipt) {
		needsRegen := res.Receipt.Verdict != model.VerifyVerdictPassed
		if !needsRegen {
			for i := range res.Receipt.Obligations {
				if !obligationSatisfied(res.Receipt.Obligations[i], res.Receipt, true) {
					needsRegen = true
					break
				}
			}
		}
		if needsRegen {
			return "review model_changes and regenerate the receipt with latis verify-step --approve-model-changes if authorized"
		}
		return "review model_changes and re-run with --approve-model-changes if authorized"
	}
	return ""
}

func hasObligationPrefix(obs []ObligationEntry, prefix string) bool {
	for _, ob := range obs {
		if strings.HasPrefix(ob.ID, prefix) {
			return true
		}
	}
	return false
}

func primaryLimitingReason(res *VerifyResult) string {
	if res == nil {
		return ""
	}
	if trimmed := strings.TrimSpace(res.limitingReason); trimmed != "" {
		return trimmed
	}
	if len(res.Reasons) > 0 && strings.TrimSpace(res.Reasons[0]) != "" {
		return strings.TrimSpace(res.Reasons[0])
	}
	switch {
	case res.Integrity != "" && res.Integrity != IntegrityValid:
		return fmt.Sprintf("integrity %s", res.Integrity)
	case res.GitBinding != "" && res.GitBinding != GitBindingValid:
		return fmt.Sprintf("git binding %s", res.GitBinding)
	case res.Replay != "" && res.Replay != ReplayMatched:
		return fmt.Sprintf("replay %s", res.Replay)
	case res.ScopeCompleteness != "" && res.ScopeCompleteness != ScopeComplete:
		return fmt.Sprintf("scope completeness %s", res.ScopeCompleteness)
	case res.TrustedProducer != "" && res.TrustedProducer != ProducerVerified:
		return fmt.Sprintf("trusted producer %s", res.TrustedProducer)
	default:
		return ""
	}
}
