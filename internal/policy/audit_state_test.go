package policy_test

import (
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestAuditStateLedgerRoundTripAndValidation(t *testing.T) {
	dir := t.TempDir()

	// Missing ledger loads cleanly as empty.
	ledger, err := policy.LoadAuditState(dir)
	if err != nil {
		t.Fatalf("LoadAuditState empty: %v", err)
	}
	if len(ledger.Files) != 0 || len(ledger.Findings) != 0 {
		t.Fatalf("expected empty ledger, got %+v", ledger)
	}

	// Boundary validation rejects invalid status, evidence, and traversal path.
	if badErr := ledger.UpsertFinding(policy.AuditFindingRecord{
		Fingerprint:    "latis-bad",
		Status:         "bogus",
		EvidenceSource: model.EvidenceStatic,
	}); badErr == nil {
		t.Fatal("expected invalid audit status to be rejected")
	}
	if badErr := ledger.UpsertFinding(policy.AuditFindingRecord{
		Fingerprint:    "latis-bad",
		Status:         model.AuditConfirmed,
		EvidenceSource: "unknown",
	}); badErr == nil {
		t.Fatal("expected invalid evidence source to be rejected")
	}
	if badErr := ledger.RecordFile(policy.AuditedFileRecord{
		File:          "../escape.go",
		ContentSHA256: policy.ContentSHA256([]byte("x")),
		Policy:        "nsa-hybrid-2026",
		Clean:         true,
	}); badErr == nil {
		t.Fatal("expected path traversal file record to be rejected")
	}
	if badErr := ledger.RecordFile(policy.AuditedFileRecord{
		File:          `..\escape.go`,
		ContentSHA256: policy.ContentSHA256([]byte("x")),
		Policy:        "nsa-hybrid-2026",
		Clean:         true,
	}); badErr == nil {
		t.Fatal("expected backslash traversal file record to be rejected")
	}
	if badErr := ledger.RecordFile(policy.AuditedFileRecord{
		File:          "pkg/inconsistent.go",
		ContentSHA256: policy.ContentSHA256([]byte("x")),
		Policy:        "nsa-hybrid-2026",
		Clean:         true,
		FindingCount:  2,
	}); badErr == nil {
		t.Fatal("expected inconsistent clean=true with finding_count>0 to be rejected")
	}

	cleanHash := policy.ContentSHA256([]byte("package clean\n"))
	assetHash := policy.ContentSHA256([]byte("tls13 config\n"))
	if recErr := ledger.RecordFile(policy.AuditedFileRecord{
		File:          "pkg/clean.go",
		ContentSHA256: cleanHash,
		Policy:        "nsa-hybrid-2026",
		Clean:         true,
		AssetCount:    0,
	}); recErr != nil {
		t.Fatal(recErr)
	}
	if recErr := ledger.RecordFile(policy.AuditedFileRecord{
		File:          "pkg/with_asset.go",
		ContentSHA256: assetHash,
		Policy:        "nsa-hybrid-2026",
		Clean:         true,
		AssetCount:    1,
	}); recErr != nil {
		t.Fatal(recErr)
	}
	if upErr := ledger.UpsertFinding(policy.AuditFindingRecord{
		Fingerprint:    "latis-wire-1",
		RuleID:         policy.RuleTLSKEX,
		File:           "tls://edge.example.com:443",
		Status:         model.AuditConfirmed,
		EvidenceSource: model.EvidenceWire,
		Reason:         "live handshake negotiated X25519",
	}); upErr != nil {
		t.Fatal(upErr)
	}
	if upErr := ledger.UpsertFinding(policy.AuditFindingRecord{
		Fingerprint:    "latis-rej-1",
		RuleID:         policy.RuleAsymWeak,
		File:           "app/util.py",
		Status:         model.AuditRejected,
		EvidenceSource: model.EvidenceChallenger,
		Reason:         "dead helper unreachable from runtime",
	}); upErr != nil {
		t.Fatal(upErr)
	}

	if saveErr := ledger.Save(dir); saveErr != nil {
		t.Fatalf("Save: %v", saveErr)
	}

	reloaded, err := policy.LoadAuditState(dir)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}

	// Clean file with matching hash, matching policy, 0 assets, 0 cross-file signals is skippable.
	if !reloaded.CanSkipCleanFile("pkg/clean.go", cleanHash, "nsa-hybrid-2026") {
		t.Fatal("expected unchanged clean file to be skippable")
	}
	// Content change or policy change invalidates skip.
	if reloaded.CanSkipCleanFile("pkg/clean.go", policy.ContentSHA256([]byte("changed")), "nsa-hybrid-2026") {
		t.Fatal("expected modified file hash to invalidate skip")
	}
	if reloaded.CanSkipCleanFile("pkg/clean.go", cleanHash, "quantum-leap-2027") {
		t.Fatal("expected policy profile change to invalidate skip")
	}
	// File with CBOM assets must never be skipped so CBOM remains complete.
	if reloaded.CanSkipCleanFile("pkg/with_asset.go", assetHash, "nsa-hybrid-2026") {
		t.Fatal("expected file with CBOM assets not to be skipped")
	}

	// Higher-trust wire/challenger records must not be downgraded by a subsequent static rescan.
	reloaded.RecordFindings([]model.Finding{
		{Fingerprint: "latis-rej-1", RuleID: policy.RuleAsymWeak, File: "app/util.py"},
		{Fingerprint: "latis-static-1", RuleID: policy.RuleAsymWeak, File: "app/auth.py"},
		{Fingerprint: "latis-live-2", RuleID: policy.RuleCertWeak, File: "tls://api.example.com:443"},
	}, "nsa-hybrid-2026", "abc1234", time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC))

	fRej := model.Finding{Fingerprint: "latis-rej-1", File: "app/util.py"}
	reloaded.ApplyFindingState(&fRej)
	if fRej.AuditStatus != model.AuditRejected || fRej.EvidenceSource != model.EvidenceChallenger {
		t.Fatalf("expected challenger rejected state to be preserved, got %+v", fRej)
	}

	fStatic := model.Finding{Fingerprint: "latis-static-1", File: "app/auth.py"}
	reloaded.ApplyFindingState(&fStatic)
	if fStatic.AuditStatus != model.AuditNeedsValidation || fStatic.EvidenceSource != model.EvidenceStatic {
		t.Fatalf("expected static finding to default to needs_validation/static, got %+v", fStatic)
	}

	fLive := model.Finding{Fingerprint: "latis-live-2", File: "tls://api.example.com:443"}
	reloaded.ApplyFindingState(&fLive)
	if fLive.AuditStatus != model.AuditConfirmed || fLive.EvidenceSource != model.EvidenceWire {
		t.Fatalf("expected live probe finding to default to confirmed/wire, got %+v", fLive)
	}

	sum := reloaded.Summarize(dir)
	if sum.TotalFiles != 2 || sum.CleanFiles != 2 || sum.SkippableFiles != 1 || sum.Confirmed != 2 || sum.NeedsValidation != 1 || sum.Rejected != 1 {
		t.Fatalf("unexpected audit state summary: %+v", sum)
	}
}
