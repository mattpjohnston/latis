package policy_test

import (
	"os"
	"path/filepath"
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

func TestAuditStateSecurityConfinementAndMetadataPreservation(t *testing.T) {
	t.Run("symlink_dot_latis_dir_rejected_on_load_and_save", func(t *testing.T) {
		repo := t.TempDir()
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(repo, ".latis")); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		if _, err := policy.LoadAuditState(repo); err == nil {
			t.Fatal("expected LoadAuditState to reject symlinked .latis directory")
		}
		ledger := policy.NewAuditStateLedger()
		if err := ledger.Save(repo); err == nil {
			t.Fatal("expected Save to reject symlinked .latis directory")
		}
		if _, err := os.Stat(filepath.Join(outside, "audit-state.json")); !os.IsNotExist(err) {
			t.Fatal("Save escaped repoRoot through .latis symlink")
		}
	})

	t.Run("in_repo_symlink_dot_latis_dir_rejected_on_load_and_save", func(t *testing.T) {
		repo := t.TempDir()
		inRepoTarget := filepath.Join(repo, "real_latis")
		if err := os.MkdirAll(inRepoTarget, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(inRepoTarget, "audit-state.json"), []byte(`{"version":"1","files":{},"findings":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("real_latis", filepath.Join(repo, ".latis")); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		if _, err := policy.LoadAuditState(repo); err == nil {
			t.Fatal("expected LoadAuditState to reject in-repo symlinked .latis directory")
		}
		if err := policy.NewAuditStateLedger().Save(repo); err == nil {
			t.Fatal("expected Save to reject in-repo symlinked .latis directory")
		}
	})

	t.Run("symlink_audit_state_file_rejected_on_load_and_save", func(t *testing.T) {
		repo := t.TempDir()
		outside := filepath.Join(t.TempDir(), "outside.json")
		if err := os.WriteFile(outside, []byte(`{"version":"1","files":{},"findings":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(repo, ".latis"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(repo, ".latis", "audit-state.json")); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		if _, err := policy.LoadAuditState(repo); err == nil {
			t.Fatal("expected LoadAuditState to reject symlinked audit-state.json")
		}
		if err := policy.NewAuditStateLedger().Save(repo); err == nil {
			t.Fatal("expected Save to reject symlinked audit-state.json")
		}
	})

	t.Run("upsert_preserves_existing_metadata_and_updates_timestamp", func(t *testing.T) {
		ledger := policy.NewAuditStateLedger()
		if err := ledger.UpsertFinding(policy.AuditFindingRecord{
			Fingerprint:    "latis-fp-1",
			RuleID:         policy.RuleTLSKEX,
			File:           "nginx/edge.conf",
			Status:         model.AuditNeedsValidation,
			EvidenceSource: model.EvidenceStatic,
			CommitSHA:      "deadbeef",
			UpdatedAt:      "2026-01-01T00:00:00Z",
		}); err != nil {
			t.Fatal(err)
		}
		if err := ledger.UpsertFinding(policy.AuditFindingRecord{
			Fingerprint:    "latis-fp-1",
			Status:         model.AuditConfirmed,
			EvidenceSource: model.EvidenceRuntime,
			Reason:         "confirmed on wire",
			UpdatedAt:      "2026-02-02T00:00:00Z",
		}); err != nil {
			t.Fatal(err)
		}
		got, ok := ledger.LookupFinding("latis-fp-1")
		if !ok {
			t.Fatal("missing upserted finding")
		}
		if got.RuleID != policy.RuleTLSKEX || got.File != "nginx/edge.conf" || got.CommitSHA != "deadbeef" {
			t.Fatalf("UpsertFinding wiped existing metadata: %+v", got)
		}
		if ledger.UpdatedAt != "2026-02-02T00:00:00Z" {
			t.Fatalf("ledger.UpdatedAt = %q, want 2026-02-02T00:00:00Z", ledger.UpdatedAt)
		}
	})

	t.Run("rejects_windows_drive_nul_byte_unknown_version_and_counts_policy_skips", func(t *testing.T) {
		ledger := policy.NewAuditStateLedger()
		sha := policy.ContentSHA256([]byte("ok"))
		for _, bad := range []string{"C:/foo.go", "C:foo.go", "pkg/\x00evil.go"} {
			if err := ledger.RecordFile(policy.AuditedFileRecord{
				File:          bad,
				ContentSHA256: sha,
				Policy:        "nsa-hybrid-2026",
				Clean:         true,
			}); err == nil {
				t.Fatalf("expected invalid path %q to be rejected", bad)
			}
		}

		// Unknown ledger version rejected on load.
		repo := t.TempDir()
		if err := os.MkdirAll(filepath.Join(repo, ".latis"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, ".latis", "audit-state.json"), []byte(`{"version":"99","files":{},"findings":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := policy.LoadAuditState(repo); err == nil {
			t.Fatal("expected unsupported version 99 to be rejected")
		}

		// Summarize only counts SkippableFiles matching ledger.Policy when ledger.Policy is set.
		ledger.Policy = "quantum-leap-2027"
		if err := ledger.RecordFile(policy.AuditedFileRecord{
			File:          "pkg/old_policy.go",
			ContentSHA256: sha,
			Policy:        "nsa-hybrid-2026",
			Clean:         true,
		}); err != nil {
			t.Fatal(err)
		}
		if err := ledger.RecordFile(policy.AuditedFileRecord{
			File:          "pkg/new_policy.go",
			ContentSHA256: sha,
			Policy:        "quantum-leap-2027",
			Clean:         true,
		}); err != nil {
			t.Fatal(err)
		}
		sum := ledger.Summarize(repo)
		if sum.CleanFiles != 2 || sum.SkippableFiles != 1 {
			t.Fatalf("expected CleanFiles=2 SkippableFiles=1 for matching policy, got %+v", sum)
		}

		// Nil ledger RecordFile and UpsertFinding return errors rather than panicking, and empty fingerprints are skipped in RecordFindings.
		var nilLedger *policy.AuditStateLedger
		if err := nilLedger.RecordFile(policy.AuditedFileRecord{
			File:          "pkg/a.go",
			ContentSHA256: sha,
			Policy:        "quantum-leap-2027",
			Clean:         true,
		}); err == nil {
			t.Fatal("expected nil ledger RecordFile to return error")
		}
		if err := nilLedger.UpsertFinding(policy.AuditFindingRecord{
			Fingerprint:    "latis-fp",
			Status:         model.AuditConfirmed,
			EvidenceSource: model.EvidenceHuman,
		}); err == nil {
			t.Fatal("expected nil ledger UpsertFinding to return error")
		}
		ledger.RecordFindings([]model.Finding{{Fingerprint: "   ", File: "a.go"}}, "quantum-leap-2027", "", time.Now().UTC())
		if len(ledger.Findings) != 0 {
			t.Fatalf("expected blank fingerprint to be skipped by RecordFindings, got %+v", ledger.Findings)
		}
	})
}
