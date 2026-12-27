package receipt

import (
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
	ScopeComplete   ScopeStatus = "complete"
	ScopeNarrowed   ScopeStatus = "narrowed"
	ScopeNotChecked ScopeStatus = "not_checked"
)

// TrustedProducerStatus reports whether a receipt carries a verified signature from a trusted producer.
type TrustedProducerStatus string

// TrustedProducerStatus values.
const (
	ProducerVerified       TrustedProducerStatus = "verified"
	ProducerNotEstablished TrustedProducerStatus = "not_established"
)

// VerifyResult aggregates all receipt verification dimensions and the final acceptance decision.
type VerifyResult struct {
	ReceiptID         string                `json:"receipt_id"`
	ProvenanceClass   model.ProvenanceClass `json:"provenance_class"`
	Verdict           model.VerifyVerdict   `json:"verdict"`
	Integrity         IntegrityStatus       `json:"integrity"`
	GitBinding        GitBindingStatus      `json:"git_binding"`
	Replay            ReplayStatus          `json:"replay"`
	ScopeCompleteness ScopeStatus           `json:"scope_completeness"`
	TrustedProducer   TrustedProducerStatus `json:"trusted_producer"`
	ChangeAccepted    bool                  `json:"change_accepted"`
	FreshnessWarning  string                `json:"freshness_warning,omitempty"`
	SpecDrift         []SpecDriftViolation  `json:"spec_drift,omitempty"`
	Reasons           []string              `json:"reasons,omitempty"`
	limitingReason    string
}

// VerifyIntegrity validates receipt invariants and recomputes ChecksDigest and ReceiptID
// over the unsigned canonical receipt (excluding ReceiptID and Signature).
func VerifyIntegrity(r *Receipt) (IntegrityStatus, []string) {
	if err := r.ValidateInvariants(); err != nil {
		return IntegrityInvalid, []string{err.Error()}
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

func obligationMatchesBuiltinBinding(ob ObligationEntry) bool {
	switch {
	case ob.ID == "agent.policy.non_expansion":
		return ob.Engine.Name == "latis-native" &&
			ob.Scope == "agent-policy/v1"
	case ob.ID == "sat.lrat.unsat" || strings.HasPrefix(ob.ID, "sat.lrat."):
		return ob.Engine.Name == "latis-lrat" &&
			ob.Scope == "dimacs-cnf+lrat/v1" &&
			ob.Evidence.Kind == model.EvidenceCheckedProofCertificate
	case ob.ID == "lean4.lake_build" || ob.ID == "lean4.theorem_signature.anti_drift":
		return ob.Engine.Name == "lean4" &&
			ob.Scope == "lean4-project/v1"
	case ob.ID == "sshd.effective_config.non_regression" || strings.HasPrefix(ob.ID, "sshd.effective_config.non_regression:"):
		return ob.Engine.Name == "latis-sshd-diff" &&
			ob.Scope == "sshd-rendered/v1"
	default:
		return true
	}
}

func obligationSatisfied(ob ObligationEntry) bool {
	return ob.Outcome.IsSatisfied() &&
		ob.ProvenanceClass == model.ProvenanceIndependentlyVerified &&
		ob.Coverage.CompleteForScope &&
		obligationMatchesBuiltinBinding(ob)
}

// EvaluateScopeCompleteness verifies that r includes all default core checks, satisfies
// manifest-declared checks, obligations, policy, and pack constraints, and did not narrow
// approved targets without explicit manifest allowance.
func EvaluateScopeCompleteness(r *Receipt, manifest *RequiredManifest) (ScopeStatus, []string) {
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
		if !obligationSatisfied(ob) {
			obUnsatisfied[ob.ID] = true
		}
	}

	var reasons []string

	for _, coreName := range DefaultCoreChecks() {
		if !checkPresent[coreName] {
			reasons = append(reasons, fmt.Sprintf("missing required core check %q", coreName))
		}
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
				reasons = append(reasons, fmt.Sprintf("missing manifest required check %q", reqCheck))
			} else if unsatisfied {
				reasons = append(reasons, fmt.Sprintf("manifest required check %q is not satisfied", reqCheck))
			}
		}
		for _, reqOb := range manifest.RequiredObligations {
			if !obPresent[reqOb] {
				reasons = append(reasons, fmt.Sprintf("missing manifest required obligation %q", reqOb))
			} else if obUnsatisfied[reqOb] {
				reasons = append(reasons, fmt.Sprintf("manifest required obligation %q is not satisfied", reqOb))
			}
		}
		if manifest.Policy != "" && r.Policy != manifest.Policy {
			reasons = append(reasons, fmt.Sprintf("receipt policy %q does not match manifest policy %q", r.Policy, manifest.Policy))
		}
		// RequiredManifest.Pack == "" means unconstrained everywhere (matching CompareRequiredManifests).
		if manifest.Pack != "" && (!r.Pack.IsValid() || !r.Pack.Includes(manifest.Pack)) {
			reasons = append(reasons, fmt.Sprintf("receipt pack %q does not cover manifest pack %q", r.Pack, manifest.Pack))
		}
	}

	allowScopeOverride := manifest != nil && manifest.AllowScopeOverride
	if !allowScopeOverride {
		if r.ScopeOverridden {
			reasons = append(reasons, "receipt scope was overridden without allow_scope_override")
		}
		if len(r.ApprovedTargets) > 0 {
			targetSet := make(map[string]bool, len(r.TargetFiles))
			for _, target := range r.TargetFiles {
				targetSet[target] = true
			}
			for _, approved := range r.ApprovedTargets {
				if !targetSet[approved] {
					reasons = append(reasons, fmt.Sprintf("approved target %q missing from target_files", approved))
				}
			}
		}
	}

	if len(reasons) > 0 {
		return ScopeNarrowed, reasons
	}
	return ScopeComplete, nil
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
	AllowEnvironmentalSkip     bool
	SpecDrift                  []SpecDriftViolation
	FreshnessWarning           string
	Reasons                    []string
}

// EvaluateAcceptance computes the final VerifyResult and sets ChangeAccepted = true
// only when integrity, provenance, verdict, checks, obligations, challenger, git binding,
// scope completeness, anti-drift, and independent replay or trusted-producer guards all pass.
func EvaluateAcceptance(in AcceptanceInput) VerifyResult {
	res := VerifyResult{
		Integrity:         in.Integrity,
		GitBinding:        in.GitBinding,
		Replay:            in.Replay,
		ScopeCompleteness: in.ScopeCompleteness,
		TrustedProducer:   in.TrustedProducer,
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
	if in.Receipt.ProvenanceClass != model.ProvenanceIndependentlyVerified {
		reject(fmt.Sprintf("provenance_class %q is not independently_verified", in.Receipt.ProvenanceClass))
	}
	if in.Receipt.Verdict != model.VerifyVerdictPassed {
		reject(fmt.Sprintf("receipt verdict is %q", in.Receipt.Verdict))
	}
	for _, chk := range in.Receipt.Checks {
		if !chk.Passed || !chk.Outcome.IsSatisfied() {
			reject(fmt.Sprintf("check %q is not satisfied (passed=%t, outcome=%q)", chk.Name, chk.Passed, chk.Outcome))
		}
	}
	for _, ob := range in.Receipt.Obligations {
		if !obligationSatisfied(ob) {
			reject(fmt.Sprintf(
				"obligation %q is not satisfied (outcome=%q, provenance=%q, complete_for_scope=%t, engine=%q, scope=%q)",
				ob.ID, ob.Outcome, ob.ProvenanceClass, ob.Coverage.CompleteForScope, ob.Engine.Name, ob.Scope,
			))
		}
	}
	if in.Receipt.ProofConfig != nil && in.Receipt.ProofConfig.LRATExternal {
		reject("external LRAT files cannot satisfy git-bound receipt acceptance")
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
	}
	if in.ScopeCompleteness != ScopeComplete {
		reject(fmt.Sprintf("scope completeness is %q", in.ScopeCompleteness))
	}
	if len(in.SpecDrift) > 0 {
		reject(fmt.Sprintf("spec anti-drift failed with %d violation(s)", len(in.SpecDrift)))
	}

	if in.Replay == ReplayMismatch {
		reject("independent replay mismatched receipt")
	}

	replaySatisfied := in.Replay == ReplayMatched ||
		(in.Replay == ReplayEnvironmentalSkipped && in.AllowEnvironmentalSkip && in.DeterministicReplayMatched)
	if !replaySatisfied && in.TrustedProducer != ProducerVerified {
		reject("independent replay or verified trusted producer is required for acceptance")
	}

	res.ChangeAccepted = accepted
	return res
}

// RenderVerifyText formats res leading with change acceptance and its limiting reason
// when rejected, followed by the five underlying verification axes, optional freshness
// warning, spec drift violations, and full rejection reasons.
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
	if !res.ChangeAccepted {
		if limiting := primaryLimitingReason(res); limiting != "" {
			fmt.Fprintf(&b, "Limiting reason:    %s\n", model.SanitizeDisplayText(limiting))
		}
	}
	fmt.Fprintf(&b, "Integrity:          %s\n", model.SanitizeDisplayText(string(res.Integrity)))
	fmt.Fprintf(&b, "Git binding:        %s\n", model.SanitizeDisplayText(string(res.GitBinding)))
	fmt.Fprintf(&b, "Replay:             %s\n", model.SanitizeDisplayText(string(res.Replay)))
	fmt.Fprintf(&b, "Scope completeness: %s\n", model.SanitizeDisplayText(string(res.ScopeCompleteness)))
	fmt.Fprintf(&b, "Trusted producer:   %s\n", model.SanitizeDisplayText(string(res.TrustedProducer)))

	if res.FreshnessWarning != "" {
		fmt.Fprintf(&b, "Freshness warning:  %s\n", model.SanitizeDisplayText(res.FreshnessWarning))
	}
	if len(res.SpecDrift) > 0 {
		b.WriteString("Spec drift:\n")
		for _, v := range res.SpecDrift {
			kind := model.SanitizeDisplayText(v.Kind)
			path := model.SanitizeDisplayText(v.Path)
			id := model.SanitizeDisplayText(v.ID)
			detail := model.SanitizeDisplayText(v.Detail)
			switch {
			case v.Path != "" && v.ID != "":
				fmt.Fprintf(&b, "  - %s [%s %s]: %s\n", kind, path, id, detail)
			case v.Path != "":
				fmt.Fprintf(&b, "  - %s [%s]: %s\n", kind, path, detail)
			case v.ID != "":
				fmt.Fprintf(&b, "  - %s [%s]: %s\n", kind, id, detail)
			default:
				fmt.Fprintf(&b, "  - %s: %s\n", kind, detail)
			}
		}
	}
	if len(res.Reasons) > 0 {
		b.WriteString("Reasons:\n")
		for _, reason := range res.Reasons {
			fmt.Fprintf(&b, "  - %s\n", model.SanitizeDisplayText(reason))
		}
	}
	return b.String()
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
