package migrate

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

func TestCompareReplayObligationsLegacyEmptyEnforcement(t *testing.T) {
	t.Parallel()

	base := receipt.ObligationEntry{
		ID:               agentPolicyObligationID,
		Version:          1,
		ProvenanceClass:  model.ProvenanceIndependentlyVerified,
		Method:           model.MethodSymbolicContainment,
		Outcome:          model.OutcomeProven,
		Scope:            agentPolicyObligationScope,
		PolicyDigest:     "sha256:aaa",
		SemanticsDigest:  "sha256:bbb",
		ObligationDigest: "sha256:ccc",
		Engine:           receipt.ObligationEngine{Name: "latis-native", Version: "0.3.0"},
		Coverage:         receipt.ObligationCoverage{CompleteForScope: true},
		Evidence:         receipt.ObligationEvidence{Kind: model.EvidenceReplayableObligation, Digest: "sha256:ddd"},
	}

	got := base
	got.Enforcement = "evaluated"

	// Legacy receipt omitting Enforcement matches replayed Enforcement="evaluated".
	if ok, reason := compareReplayObligations([]receipt.ObligationEntry{base}, []receipt.ObligationEntry{got}); !ok {
		t.Fatalf("expected legacy empty Enforcement to match replayed evaluated obligation, got reason=%q", reason)
	}

	// Non-empty mismatched Enforcement still fails closed.
	wrong := base
	wrong.Enforcement = "actively_enforced"
	if ok, _ := compareReplayObligations([]receipt.ObligationEntry{wrong}, []receipt.ObligationEntry{got}); ok {
		t.Fatal("expected mismatched non-empty Enforcement to return false")
	}
}
