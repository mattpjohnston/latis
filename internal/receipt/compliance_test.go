package receipt_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

func resealComplianceReceipt(t *testing.T, in receipt.AcceptanceInput) receipt.VerifyResult {
	t.Helper()
	if err := receipt.NormalizeAndSeal(in.Receipt); err != nil {
		t.Fatal(err)
	}
	result := receipt.EvaluateAcceptance(in)
	result.TargetFilesBound = true
	return result
}

func complianceControl(t *testing.T, report receipt.ComplianceReport, framework, id string) receipt.ComplianceControl {
	t.Helper()
	for _, control := range report.Controls {
		if control.Framework == framework && control.ID == id {
			return control
		}
	}
	t.Fatalf("missing control %s %s", framework, id)
	return receipt.ComplianceControl{}
}

func tlsStepEvidence(t *testing.T) receipt.AcceptanceInput {
	t.Helper()
	in := makePassingAcceptanceInput(t)
	in.Receipt.StepFindings = []receipt.FindingRef{
		{File: "cmd/app.go", RuleID: "LATIS-TLS-001"},
		{File: "cmd/app.go", RuleID: "LATIS-TLS-002"},
		{File: "tls/server.go", RuleID: "LATIS-TLS-001"},
		{File: "tls/server.go", RuleID: "LATIS-TLS-002"},
	}
	return in
}

func TestMapComplianceRequiresEachRuleOnEveryTarget(t *testing.T) {
	t.Parallel()
	in := tlsStepEvidence(t)
	for i, f := range in.Receipt.StepFindings {
		if f.RuleID == "LATIS-TLS-002" {
			in.Receipt.StepFindings[i].File = "tls/server.go"
		}
	}
	result := resealComplianceReceipt(t, in)
	report, err := receipt.MapCompliance(in.Receipt, result, nil, "nist-ir-8547")
	if err != nil {
		t.Fatal(err)
	}
	c := complianceControl(t, report, "nist-ir-8547", "key-establishment")
	if !report.ChangeAccepted || c.Status != receipt.CompliancePartial {
		t.Fatalf("missing LATIS-TLS-002 on cmd/app.go: accepted=%t, status=%s", report.ChangeAccepted, c.Status)
	}
}

func TestMapCompliancePreservesSkippedChecks(t *testing.T) {
	t.Parallel()
	in := makePassingAcceptanceInput(t)
	in.Replay = receipt.ReplayEnvironmentalSkipped
	in.AllowEnvironmentalSkip = true
	in.SkippedChecks = []string{"latis-verify-sshd", "build-test"}
	result := resealComplianceReceipt(t, in)
	report, err := receipt.MapCompliance(in.Receipt, result, nil, "soc2")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(result.SkippedChecks, in.SkippedChecks) {
		t.Fatalf("mapping reordered verification checks: %v", result.SkippedChecks)
	}
	result.SkippedChecks[0] = "changed"
	if !report.ChangeAccepted || !slices.Equal(report.SkippedChecks, []string{"build-test", "latis-verify-sshd"}) {
		t.Fatalf("accepted=%t, skipped checks=%v", report.ChangeAccepted, report.SkippedChecks)
	}
}

func TestMapComplianceLimitsSatisfactionToCoveredRules(t *testing.T) {
	t.Parallel()
	in := tlsStepEvidence(t)
	in.Receipt.Policy = "cnsa-2.0"
	result := resealComplianceReceipt(t, in)
	report, err := receipt.MapCompliance(in.Receipt, result, nil, "EU-CRA, cnsa-2.0,soc2")
	if err != nil {
		t.Fatal(err)
	}
	if !report.ChangeAccepted || report.HeadCommitSHA != in.Receipt.HeadCommitSHA || report.StepID != in.Receipt.StepID {
		t.Fatalf("incorrect report continuity: %+v", report)
	}
	cnsa := complianceControl(t, report, "cnsa-2.0", "key-establishment")
	if cnsa.Status != receipt.ComplianceSatisfied {
		t.Fatalf("covered key establishment = %q, want satisfied", cnsa.Status)
	}
	refs := cnsa.EvidenceRefs
	if refs.ReceiptID != in.Receipt.ReceiptID || refs.Policy != in.Receipt.Policy || refs.Pack != model.PackPQC ||
		refs.ProvenanceClass != model.ProvenanceIndependentlyVerified || refs.TrustedProducer != receipt.ProducerNotEstablished ||
		!slices.Equal(refs.RuleIDs, []model.RuleID{"LATIS-TLS-001", "LATIS-TLS-002"}) {
		t.Fatalf("unexpected key establishment evidence %+v", refs)
	}
	for _, want := range []struct {
		framework string
		id        string
		status    receipt.ComplianceStatus
	}{
		{"cnsa-2.0", "transition-readiness", receipt.CompliancePartial},
		{"soc2", "CC6.1", receipt.ComplianceNotApplicable},
		{"soc2", "CC8.1", receipt.ComplianceSatisfied},
		{"soc2", "CC8.1-attestation", receipt.CompliancePartial},
		{"eu-cra", "Annex I I.2(e)", receipt.CompliancePartial},
	} {
		if got := complianceControl(t, report, want.framework, want.id); got.Status != want.status {
			t.Errorf("%s %s = %q, want %q", want.framework, want.id, got.Status, want.status)
		}
	}
	for _, c := range report.Controls {
		if !slices.Contains([]string{"cnsa-2.0", "soc2", "eu-cra"}, c.Framework) {
			t.Errorf("filter returned %q", c.Framework)
		}
	}
}

func TestMapComplianceRejectsUnverifiedEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		alter  func(*receipt.AcceptanceInput)
		tamper bool
	}{
		{name: "replay absent", alter: func(in *receipt.AcceptanceInput) { in.Replay = receipt.ReplayNotPerformed }},
		{name: "asserted", alter: func(in *receipt.AcceptanceInput) { in.Receipt.ProvenanceClass = model.ProvenanceAsserted }},
		{name: "failed", alter: func(in *receipt.AcceptanceInput) { in.Receipt.Verdict = model.VerifyVerdictFailed }},
		{name: "git binding absent", alter: func(in *receipt.AcceptanceInput) { in.GitBinding = receipt.GitBindingNotChecked }},
		{name: "tampered", tamper: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := makePassingAcceptanceInput(t)
			if tc.alter != nil {
				tc.alter(&in)
			}
			result := resealComplianceReceipt(t, in)
			if tc.tamper {
				in.Receipt.ChangedFiles = append(in.Receipt.ChangedFiles, "unverified.go")
			}
			audit := &receipt.AuditControlInput{Policy: in.Receipt.Policy}
			report, err := receipt.MapCompliance(in.Receipt, result, audit, "")
			if err != nil {
				t.Fatal(err)
			}
			if report.ChangeAccepted || len(report.Reasons) == 0 {
				t.Errorf("report did not explain rejection: %+v", report)
			}
			for _, c := range report.Controls {
				if c.Status == receipt.ComplianceSatisfied {
					t.Errorf("unverified control marked satisfied: %s %s", c.Framework, c.ID)
				}
			}
		})
	}
}

func TestMapComplianceUsesOnlyCurrentAuditObservations(t *testing.T) {
	t.Parallel()
	in := tlsStepEvidence(t)
	in.Receipt.Policy = "cnsa-2.0"
	result := resealComplianceReceipt(t, in)
	r := in.Receipt
	audit := &receipt.AuditControlInput{
		Policy: r.Policy,
		Findings: []receipt.AuditControlFinding{
			{RuleID: "LATIS-TLS-001", Status: model.AuditConfirmed, CommitSHA: r.HeadCommitSHA},
			{RuleID: "LATIS-TLS-002", Status: model.AuditRejected, CommitSHA: r.HeadCommitSHA},
			{RuleID: "LATIS-TLS-002", Status: model.AuditConfirmed, CommitSHA: r.BaseSHA},
		},
	}
	first, err := receipt.MapCompliance(r, result, audit, "cnsa-2.0,nist-ir-8547")
	if err != nil {
		t.Fatal(err)
	}
	c := complianceControl(t, first, "cnsa-2.0", "key-establishment")
	if c.Status != receipt.ComplianceUnsatisfied || !slices.Equal(c.EvidenceRefs.ActiveRuleIDs, []model.RuleID{"LATIS-TLS-001"}) {
		t.Fatalf("current audit observation not reflected: %+v", c)
	}
	slices.Reverse(audit.Findings)
	second, err := receipt.MapCompliance(r, result, audit, "nist-ir-8547,cnsa-2.0,cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}
	a, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatal("compliance output depends on filter or ledger order")
	}
	audit.Policy = "other-policy"
	report, err := receipt.MapCompliance(r, result, audit, "cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}
	if c := complianceControl(t, report, "cnsa-2.0", "key-establishment"); c.Status != receipt.ComplianceSatisfied {
		t.Errorf("different policy changed the status: %+v", c)
	}

	audit.Policy = ""
	audit.Findings = []receipt.AuditControlFinding{
		{RuleID: "LATIS-TLS-002", Status: model.AuditNeedsValidation},
	}
	report, err = receipt.MapCompliance(r, result, audit, "cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}
	if c := complianceControl(t, report, "cnsa-2.0", "key-establishment"); c.Status != receipt.ComplianceUnsatisfied {
		t.Errorf("unscoped audit evidence did not flag a possible gap: %+v", c)
	}
}

func TestMapComplianceReportsBoundObligationsAndActiveRules(t *testing.T) {
	t.Parallel()
	in := tlsStepEvidence(t)
	in.Receipt.Policy = "cnsa-2.0"
	r := in.Receipt
	ob := r.Obligations[0]
	ob.ID = "agent.policy.non_expansion"
	ob.Engine.Name = "latis-native"
	ob.Scope = "agent-policy/v1"
	r.Obligations = append(r.Obligations, ob)
	r.FindingRefs = []receipt.FindingRef{{
		RuleID: "LATIS-TLS-002", File: "tls/server.go", AuditStatus: model.AuditNeedsValidation,
	}}
	result := resealComplianceReceipt(t, in)
	if !result.ChangeAccepted {
		t.Fatalf("fixture failed change acceptance: %v", result.Reasons)
	}
	report, err := receipt.MapCompliance(r, result, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	c := complianceControl(t, report, "cnsa-2.0", "key-establishment")
	if c.Status != receipt.ComplianceUnsatisfied || !slices.Equal(c.EvidenceRefs.ActiveRuleIDs, []model.RuleID{"LATIS-TLS-002"}) {
		t.Fatalf("mapped receipt violation not reflected: %+v", c)
	}
	c = complianceControl(t, report, "soc2", "CC8.1")
	if c.Status != receipt.ComplianceSatisfied ||
		!slices.Equal(c.EvidenceRefs.ObligationIDs, []string{"agent.policy.non_expansion", "proof_1a"}) {
		t.Fatalf("change evidence did not identify the matching obligation: %+v", c)
	}
	frameworks := make(map[string]bool)
	for _, control := range report.Controls {
		frameworks[control.Framework] = true
	}
	if len(frameworks) != 6 {
		t.Fatalf("default mapped frameworks %v, want all six", frameworks)
	}
}

func TestMapComplianceRejectsUnknownFramework(t *testing.T) {
	t.Parallel()
	_, err := receipt.MapCompliance(nil, receipt.VerifyResult{}, nil, "soc2,unknown")
	if err == nil || !strings.Contains(err.Error(), "unknown compliance framework") {
		t.Fatalf("expected unknown framework error, got %v", err)
	}
}

func TestMapComplianceRequiresMatchingPolicyAndLiveEvidence(t *testing.T) {
	t.Parallel()
	in := tlsStepEvidence(t)
	result := resealComplianceReceipt(t, in)
	report, err := receipt.MapCompliance(in.Receipt, result, nil, "cnsa-2.0,nist-ir-8547")
	if err != nil {
		t.Fatal(err)
	}
	if c := complianceControl(t, report, "cnsa-2.0", "key-establishment"); c.Status != receipt.CompliancePartial {
		t.Errorf("CNSA mapping without the CNSA policy: %+v", c)
	}
	if c := complianceControl(t, report, "nist-ir-8547", "key-establishment"); c.Status != receipt.ComplianceSatisfied {
		t.Errorf("NIST mapping for the covered rules: %+v", c)
	}

	in.Receipt.Pack = model.PackHardening
	in.Receipt.Rules = []string{"LATIS-HARD-004"}
	in.Receipt.StepFindings = []receipt.FindingRef{{File: "tls/server.go", RuleID: "LATIS-HARD-004"}}
	result = resealComplianceReceipt(t, in)
	report, err = receipt.MapCompliance(in.Receipt, result, nil, "iso-27001")
	if err != nil {
		t.Fatal(err)
	}
	if c := complianceControl(t, report, "iso-27001", "A.8.20"); c.Status != receipt.CompliancePartial {
		t.Errorf("network exposure without a live check: %+v", c)
	}
}

func signedComplianceResult(t *testing.T, in receipt.AcceptanceInput) receipt.VerifyResult {
	t.Helper()
	r := in.Receipt
	if err := receipt.NormalizeAndSeal(r); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if signErr := receipt.SignReceipt(r, priv); signErr != nil {
		t.Fatal(signErr)
	}
	in.TrustedProducer, _ = receipt.VerifySignature(r, map[string]ed25519.PublicKey{receipt.SHA256Digest(pub): pub})
	in.Replay = receipt.ReplayNotPerformed
	in.DeterministicReplayMatched = false
	return receipt.EvaluateAcceptance(in)
}

func TestMapComplianceRequiresCanonicalGitTargets(t *testing.T) {
	t.Parallel()
	const missing = "need verified step findings for each mapped rule on every target file"
	const glob = "target path contains glob metacharacters and is conservatively held at partial"
	for _, tc := range []struct {
		path            string
		bound, complete bool
		reason          string
	}{
		{"./legacy/Dockerfile", true, true, missing},
		{"legacy/*", true, true, glob},
		{"legacy/?", true, true, glob},
		{"app/[id]/route.ts", true, true, glob},
		{"app/[id]/route.ts", true, false, missing},
		{"app/[id]/route.ts", false, true, missing},
		{"nope", false, true, missing},
	} {
		t.Run(tc.path, func(t *testing.T) {
			in := tlsStepEvidence(t)
			r := in.Receipt
			r.TargetFiles = []string{"cmd/app.go", tc.path}
			if !tc.complete {
				r.StepFindings = r.StepFindings[1:]
			}
			for i := range r.StepFindings {
				if r.StepFindings[i].File == "tls/server.go" {
					r.StepFindings[i].File = tc.path
				}
			}
			result := signedComplianceResult(t, in)
			// Even a positive Git lookup cannot make an alias or glob canonical.
			result.TargetFilesBound = tc.bound
			report, err := receipt.MapCompliance(r, result, nil, "nist-ir-8547,soc2")
			if err != nil {
				t.Fatal(err)
			}
			c := complianceControl(t, report, "nist-ir-8547", "key-establishment")
			if !report.ChangeAccepted || c.Status != receipt.CompliancePartial || c.Reason != tc.reason {
				t.Fatalf("target %+v: accepted=%t, status=%s, reason=%q", tc, report.ChangeAccepted, c.Status, c.Reason)
			}
			if c := complianceControl(t, report, "soc2", "CC8.1"); c.Status != receipt.ComplianceSatisfied {
				t.Fatalf("target changed a control without mapped rules: %+v", c)
			}
		})
	}
}

func TestMapComplianceBindsVerifiedSignature(t *testing.T) {
	t.Parallel()
	in := makePassingAcceptanceInput(t)
	r := in.Receipt
	result := signedComplianceResult(t, in)

	report, err := receipt.MapCompliance(r, result, nil, "soc2")
	if err != nil {
		t.Fatal(err)
	}
	attestation := complianceControl(t, report, "soc2", "CC8.1-attestation")
	if attestation.Status != receipt.ComplianceSatisfied || attestation.EvidenceRefs.TrustedProducer != receipt.ProducerVerified {
		t.Fatalf("trusted attestation = %+v", attestation)
	}

	badSignature := *r.Signature
	badSignature.Value = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	for _, tc := range []struct {
		name      string
		signature *receipt.SignatureEntry
	}{
		{name: "replaced", signature: &badSignature},
		{name: "removed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			changed := *r
			changed.Signature = tc.signature
			report, err := receipt.MapCompliance(&changed, result, nil, "soc2")
			if err != nil {
				t.Fatal(err)
			}
			attestation := complianceControl(t, report, "soc2", "CC8.1-attestation")
			if report.ChangeAccepted || attestation.Status != receipt.ComplianceUnsatisfied ||
				attestation.EvidenceRefs.TrustedProducer != receipt.ProducerNotEstablished {
				t.Fatalf("reused verification result granted trust: %+v", report)
			}
		})
	}
}
