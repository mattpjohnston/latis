package policy_test

import (
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestPolicyDecisionsByProfile(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	strict, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	if d := hybrid.EvaluateRSA(3072); d.Posture != model.PostureStopgap || d.Reason != "" {
		t.Fatalf("hybrid RSA-3072 should be allowed stopgap, got %+v", d)
	}
	if d := strict.EvaluateRSA(3072); d.Posture != model.PostureQuantumVulnerable || d.Reason == "" {
		t.Fatalf("cnsa-2.0 RSA-3072 should be disallowed, got %+v", d)
	}
	if d := hybrid.EvaluateECDSACurve("P-384"); d.Posture != model.PostureStopgap {
		t.Fatalf("hybrid P-384 should be stopgap, got %+v", d)
	}
	if d := strict.EvaluateECDSACurve("P-384"); d.Posture != model.PostureQuantumVulnerable {
		t.Fatalf("cnsa-2.0 P-384 should be disallowed, got %+v", d)
	}
	if d := hybrid.EvaluatePQCSig("ML-DSA-65", 3); d.Posture != model.PosturePQCReady {
		t.Fatalf("hybrid ML-DSA-65 should be ready, got %+v", d)
	}
	if d := strict.EvaluatePQCSig("ML-DSA-65", 3); d.Posture != model.PostureStopgap || d.Reason == "" {
		t.Fatalf("cnsa-2.0 ML-DSA-65 should warn below level 5, got %+v", d)
	}
}

func TestFeedbackBoundaryParsingAndExpiry(t *testing.T) {
	dir := t.TempDir()
	ledger, err := policy.LoadFeedback(dir)
	if err != nil {
		t.Fatal(err)
	}
	if badErr := ledger.Upsert(policy.FeedbackEntry{
		Fingerprint: "latis-bad",
		Status:      model.FeedbackFalsePos,
		ExpiresAt:   "not-a-date",
	}); badErr == nil {
		t.Fatal("expected invalid expires_at to be rejected at boundary")
	}

	if upErr := ledger.Upsert(policy.FeedbackEntry{
		Fingerprint: "latis-ok",
		RuleID:      policy.RuleAsymWeak,
		File:        "auth.py",
		Status:      model.FeedbackFalsePos,
		ExpiresAt:   "2027-01-01",
	}); upErr != nil {
		t.Fatal(upErr)
	}
	if saveErr := ledger.Save(dir); saveErr != nil {
		t.Fatal(saveErr)
	}

	reloaded, err := policy.LoadFeedback(dir)
	if err != nil {
		t.Fatal(err)
	}
	before := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	after := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	if _, ok := reloaded.Lookup("latis-ok", before); !ok {
		t.Fatal("expected non-expired feedback entry to match")
	}
	if _, ok := reloaded.Lookup("latis-ok", after); ok {
		t.Fatal("expected expired feedback entry to be ignored")
	}
}
