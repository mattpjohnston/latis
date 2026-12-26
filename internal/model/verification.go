package model

import (
	"errors"
	"fmt"
	"strings"
)

// CheckOutcome captures the 6-valued result of an individual verification check or obligation.
type CheckOutcome string

// CheckOutcome values.
const (
	OutcomeProven    CheckOutcome = "proven"
	OutcomeDisproven CheckOutcome = "disproven"
	OutcomePassed    CheckOutcome = "passed"
	OutcomeFailed    CheckOutcome = "failed"
	OutcomeUnknown   CheckOutcome = "unknown"
	OutcomeError     CheckOutcome = "error"
)

// IsValid reports whether o is a defined CheckOutcome enum value.
func (o CheckOutcome) IsValid() bool {
	switch o {
	case OutcomeProven, OutcomeDisproven, OutcomePassed, OutcomeFailed, OutcomeUnknown, OutcomeError:
		return true
	default:
		return false
	}
}

// IsSatisfied reports whether o establishes acceptance (proven or passed).
func (o CheckOutcome) IsSatisfied() bool {
	return o == OutcomeProven || o == OutcomePassed
}

// FailureCode identifies stable machine-readable reasons why a verification check failed.
type FailureCode string

// FailureCode values.
const (
	FailureNone              FailureCode = ""
	FailureStepPackMismatch  FailureCode = "step_pack_mismatch"
	FailureNoChanges         FailureCode = "no_changes"
	FailureScopeViolation    FailureCode = "scope_violation"
	FailureTargetIntegrity   FailureCode = "target_integrity"
	FailureMaskingExemption  FailureCode = "masking_exemption"
	FailureFindingUnresolved FailureCode = "finding_unresolved"
	FailureDiffRegression    FailureCode = "diff_regression"
	FailureVerifyCmdFailed   FailureCode = "verify_cmd_failed"
	FailureChallengerReject  FailureCode = "challenger_rejected"
	FailureSpecDrift         FailureCode = "spec_drift"
)

// IsValid reports whether c is a defined FailureCode enum value.
func (c FailureCode) IsValid() bool {
	switch c {
	case FailureNone,
		FailureStepPackMismatch,
		FailureNoChanges,
		FailureScopeViolation,
		FailureTargetIntegrity,
		FailureMaskingExemption,
		FailureFindingUnresolved,
		FailureDiffRegression,
		FailureVerifyCmdFailed,
		FailureChallengerReject,
		FailureSpecDrift:
		return true
	default:
		return false
	}
}

// ReasonCode provides precise formal or uncertainty classification for check outcomes.
type ReasonCode string

// ReasonCode values.
const (
	ReasonNone                  ReasonCode = ""
	ReasonCounterexampleFound   ReasonCode = "counterexample_found"
	ReasonUnsupportedSemantics  ReasonCode = "unsupported_semantics"
	ReasonIncompleteInputs      ReasonCode = "incomplete_inputs"
	ReasonSolverBudgetExhausted ReasonCode = "solver_budget_exhausted"
	ReasonCheckerUnavailable    ReasonCode = "checker_unavailable"
	ReasonModelMismatch         ReasonCode = "model_mismatch"
	ReasonCertificateInvalid    ReasonCode = "certificate_invalid"
	ReasonExecDisabled          ReasonCode = "exec_disabled"
	ReasonSpecWeakened          ReasonCode = "spec_weakened"
	ReasonScopeNarrowed         ReasonCode = "scope_narrowed"
)

// IsValid reports whether c is a defined ReasonCode enum value.
func (c ReasonCode) IsValid() bool {
	switch c {
	case ReasonNone,
		ReasonCounterexampleFound,
		ReasonUnsupportedSemantics,
		ReasonIncompleteInputs,
		ReasonSolverBudgetExhausted,
		ReasonCheckerUnavailable,
		ReasonModelMismatch,
		ReasonCertificateInvalid,
		ReasonExecDisabled,
		ReasonSpecWeakened,
		ReasonScopeNarrowed:
		return true
	default:
		return false
	}
}

// ProvenanceClass separates where a verification claim originated from how strong its evidence is.
type ProvenanceClass string

// ProvenanceClass values.
const (
	ProvenanceIndependentlyVerified ProvenanceClass = "independently_verified"
	ProvenanceObserved              ProvenanceClass = "observed"
	ProvenanceAsserted              ProvenanceClass = "asserted"
)

// IsValid reports whether p is a defined ProvenanceClass enum value.
func (p ProvenanceClass) IsValid() bool {
	switch p {
	case ProvenanceIndependentlyVerified, ProvenanceObserved, ProvenanceAsserted:
		return true
	default:
		return false
	}
}

// EvidenceKind classifies the 5-tier strength hierarchy of verification evidence.
type EvidenceKind string

// EvidenceKind values.
const (
	EvidencePassedTest                EvidenceKind = "passed_test"
	EvidenceSolverResult              EvidenceKind = "solver_result"
	EvidenceReplayableObligation      EvidenceKind = "replayable_obligation"
	EvidenceCheckedProofCertificate   EvidenceKind = "checked_proof_certificate"
	EvidenceImplementationLinkedProof EvidenceKind = "implementation_linked_proof"
)

// IsValid reports whether k is a defined EvidenceKind enum value.
func (k EvidenceKind) IsValid() bool {
	switch k {
	case EvidencePassedTest,
		EvidenceSolverResult,
		EvidenceReplayableObligation,
		EvidenceCheckedProofCertificate,
		EvidenceImplementationLinkedProof:
		return true
	default:
		return false
	}
}

// EvidenceMethod classifies how a check or obligation outcome was obtained.
type EvidenceMethod string

// EvidenceMethod values.
const (
	MethodDeterministicGitTree  EvidenceMethod = "deterministic_git_tree"
	MethodWorkingDirCommand     EvidenceMethod = "working_dir_command"
	MethodSymbolicContainment   EvidenceMethod = "symbolic_containment"
	MethodSATSMT                EvidenceMethod = "sat_smt"
	MethodLiveProbe             EvidenceMethod = "live_probe"
	MethodAdversarialChallenger EvidenceMethod = "adversarial_challenger"
)

// IsValid reports whether m is a defined EvidenceMethod enum value.
func (m EvidenceMethod) IsValid() bool {
	switch m {
	case MethodDeterministicGitTree,
		MethodWorkingDirCommand,
		MethodSymbolicContainment,
		MethodSATSMT,
		MethodLiveProbe,
		MethodAdversarialChallenger:
		return true
	default:
		return false
	}
}

// VerifyVerdict represents the top-level verdict of a standalone step verification run.
type VerifyVerdict string

// VerifyVerdict values.
const (
	VerifyVerdictPassed         VerifyVerdict = "passed"
	VerifyVerdictFailed         VerifyVerdict = "failed"
	VerifyVerdictReviewRequired VerifyVerdict = "review_required"
)

// IsValid reports whether v is a defined VerifyVerdict enum value.
func (v VerifyVerdict) IsValid() bool {
	switch v {
	case VerifyVerdictPassed, VerifyVerdictFailed, VerifyVerdictReviewRequired:
		return true
	default:
		return false
	}
}

// Counterexample captures a concrete witness refuting a verification obligation.
// It must only be populated for genuine refutations, never for unknown or timeout outcomes.
type Counterexample struct {
	ObligationID            string         `json:"obligation_id"`
	Summary                 string         `json:"summary"`
	Input                   map[string]any `json:"input,omitempty"`
	BaseResult              string         `json:"base_result,omitempty"`
	HeadResult              string         `json:"head_result,omitempty"`
	ReproducibleInEvaluator bool           `json:"reproducible_in_evaluator"`
}

// ValidateInvariants enforces required identity fields on a Counterexample.
func (c Counterexample) ValidateInvariants() error {
	if strings.TrimSpace(c.ObligationID) == "" {
		return errors.New("counterexample invariant violated: empty obligation_id")
	}
	if strings.TrimSpace(c.Summary) == "" {
		return fmt.Errorf("counterexample invariant violated (%s): empty summary", c.ObligationID)
	}
	return nil
}
