package lrat

import (
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

type obligationDigestPayload struct {
	ID        string `json:"id"`
	Scope     string `json:"scope"`
	CNFSHA256 string `json:"cnf_sha256"`
}

type evidenceDigestPayload struct {
	ObligationDigest     string             `json:"obligation_digest"`
	CNFSHA256            string             `json:"cnf_sha256"`
	ProofSHA256          string             `json:"proof_sha256"`
	Outcome              model.CheckOutcome `json:"outcome"`
	DerivedEmptyClauseID int                `json:"derived_empty_clause_id"`
}

func buildObligation(
	opts VerifyOptions,
	cnfSHA256 string,
	proofSHA256 string,
	outcome model.CheckOutcome,
	reason model.ReasonCode,
	derivedEmptyClauseID int,
) receipt.ObligationEntry {
	id := strings.TrimSpace(opts.ObligationID)
	if id == "" {
		id = DefaultObligationID
	}

	semanticsDigest := receipt.SHA256Digest([]byte(ScopeID))
	obligationDigest, _ := receipt.CanonicalDigest(obligationDigestPayload{
		ID:        id,
		Scope:     ScopeID,
		CNFSHA256: cnfSHA256,
	})
	evidenceDigest, _ := receipt.CanonicalDigest(evidenceDigestPayload{
		ObligationDigest:     obligationDigest,
		CNFSHA256:            cnfSHA256,
		ProofSHA256:          proofSHA256,
		Outcome:              outcome,
		DerivedEmptyClauseID: derivedEmptyClauseID,
	})

	return receipt.ObligationEntry{
		ID:               id,
		ProvenanceClass:  model.ProvenanceIndependentlyVerified,
		Method:           model.MethodSATSMT,
		Outcome:          outcome,
		ReasonCode:       reason,
		Scope:            ScopeID,
		SemanticsDigest:  semanticsDigest,
		ObligationDigest: obligationDigest,
		Engine: receipt.ObligationEngine{
			Name:    EngineName,
			Version: strings.TrimSpace(opts.LatisVersion),
		},
		Coverage: receipt.ObligationCoverage{
			CompleteForScope: outcome == model.OutcomeProven,
		},
		Evidence: receipt.ObligationEvidence{
			Kind:   model.EvidenceCheckedProofCertificate,
			Digest: evidenceDigest,
		},
	}
}
