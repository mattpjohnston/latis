package policy_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestAuditStateLedgerRoundTripAndValidation(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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

func TestAuditStateSaveCompactFallbackAndSizeLimitPreservesExistingLedger(t *testing.T) {
	t.Parallel()

	const maxBytes = 16 * 1024 * 1024
	sha := policy.ContentSHA256([]byte("package demo\n"))

	t.Run("compact_fallback_keeps_51k_custom_policy_ledger_readable", func(t *testing.T) {
		t.Parallel()
		pol, err := policy.Default("")
		if err != nil {
			t.Fatalf("policy.Default: %v", err)
		}
		pol.Pack = model.PackHardening
		pol.HardeningSensitivePaths = []string{"/vault"}
		customScope := pol.AuditScopeKey()

		ledger := policy.NewAuditStateLedger()
		ledger.Policy = customScope
		const numFiles = 51000
		for i := range numFiles {
			rel := fmt.Sprintf("f%05d.go", i)
			ledger.Files[rel] = policy.AuditedFileRecord{
				File:          rel,
				ContentSHA256: sha,
				Policy:        customScope,
				Clean:         true,
				AuditedAt:     "2026-12-19T00:00:00Z",
			}
		}

		repo := t.TempDir()
		if saveErr := ledger.Save(repo); saveErr != nil {
			t.Fatalf("Save 51k custom policy ledger: %v", saveErr)
		}
		raw, err := os.ReadFile(policy.AuditStatePath(repo))
		if err != nil {
			t.Fatalf("read saved ledger: %v", err)
		}
		if len(raw) > maxBytes {
			t.Fatalf("saved ledger size %d exceeds %d", len(raw), maxBytes)
		}
		if bytes.Contains(raw, []byte("\n  ")) {
			t.Fatalf("expected compact JSON fallback without indentation for 51k custom policy ledger (size=%d)", len(raw))
		}
		loaded, err := policy.LoadAuditState(repo)
		if err != nil {
			t.Fatalf("LoadAuditState: %v", err)
		}
		if len(loaded.Files) != numFiles {
			t.Fatalf("loaded %d files, want %d", len(loaded.Files), numFiles)
		}
		if !loaded.CanSkipCleanFile("f00000.go", sha, customScope) {
			t.Fatal("expected f00000.go to remain skippable under customScope after reload")
		}
	})

	makeOversizedLedger := func() *policy.AuditStateLedger {
		l := policy.NewAuditStateLedger()
		reason := strings.Repeat("x", 60*1024)
		for i := range 300 {
			fp := model.Fingerprint(fmt.Sprintf("latis-fp-%04d", i))
			l.Findings[fp] = policy.AuditFindingRecord{
				Fingerprint:    fp,
				Status:         model.AuditNeedsValidation,
				EvidenceSource: model.EvidenceStatic,
				Reason:         reason,
				UpdatedAt:      "2026-12-19T00:00:00Z",
			}
		}
		return l
	}

	oversizedLedger := makeOversizedLedger()

	t.Run("oversized_even_when_compact_fails_and_preserves_existing_readable_ledger", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		initial := policy.NewAuditStateLedger()
		if err := initial.RecordFile(policy.AuditedFileRecord{
			File:          "initial.go",
			ContentSHA256: sha,
			Policy:        "nsa-hybrid-2026",
			Clean:         true,
		}); err != nil {
			t.Fatal(err)
		}
		if err := initial.Save(repo); err != nil {
			t.Fatalf("save initial ledger: %v", err)
		}
		origBytes, err := os.ReadFile(policy.AuditStatePath(repo))
		if err != nil {
			t.Fatal(err)
		}

		err = oversizedLedger.Save(repo)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum allowed size") {
			t.Fatalf("expected size-limit error, got %v", err)
		}
		afterBytes, readErr := os.ReadFile(policy.AuditStatePath(repo))
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !bytes.Equal(origBytes, afterBytes) {
			t.Fatal("existing readable ledger was modified after oversized Save failure")
		}
		entries, dirErr := os.ReadDir(filepath.Join(repo, ".latis"))
		if dirErr != nil {
			t.Fatal(dirErr)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".audit-state-") && strings.HasSuffix(e.Name(), ".tmp") {
				t.Fatalf("unexpected leaked temp file %q after failed oversized Save", e.Name())
			}
		}
		loaded, loadErr := policy.LoadAuditState(repo)
		if loadErr != nil {
			t.Fatalf("LoadAuditState after failed Save: %v", loadErr)
		}
		if !loaded.CanSkipCleanFile("initial.go", sha, "nsa-hybrid-2026") {
			t.Fatal("expected initial.go record to remain intact")
		}
	})

	t.Run("oversized_on_fresh_repo_does_not_create_latis_dir", func(t *testing.T) {
		t.Parallel()
		freshRepo := t.TempDir()
		err := oversizedLedger.Save(freshRepo)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum allowed size") {
			t.Fatalf("expected size-limit error, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(freshRepo, ".latis")); !os.IsNotExist(statErr) {
			t.Fatalf("expected .latis dir not to be created on oversized Save, statErr=%v", statErr)
		}
	})

	t.Run("oversized_zero_value_ledger_leaves_receiver_unchanged", func(t *testing.T) {
		t.Parallel()
		freshRepo := t.TempDir()
		oversized := &policy.AuditStateLedger{Policy: strings.Repeat("x", maxBytes+1)}
		saveErr := oversized.Save(freshRepo)
		if saveErr == nil || !strings.Contains(saveErr.Error(), "exceeds maximum allowed size") {
			t.Fatalf("expected size-limit error, got %v", saveErr)
		}
		if oversized.Version != "" || oversized.Files != nil || oversized.Findings != nil {
			t.Fatalf("expected failed Save not to mutate receiver fields, got version=%q files=%v findings=%v",
				oversized.Version, oversized.Files, oversized.Findings)
		}
	})

	t.Run("concurrent_first_save_into_fresh_repo_succeeds", func(t *testing.T) {
		t.Parallel()
		largePolicy := strings.Repeat("p", 512*1024)
		for attempt := range 3 {
			freshRepo := t.TempDir()
			large := policy.NewAuditStateLedger()
			large.Policy = largePolicy
			small := policy.NewAuditStateLedger()
			small.Policy = "nsa-hybrid-2026"

			errs := make([]error, 2)
			start := make(chan struct{})
			var ready, wg sync.WaitGroup
			ready.Add(2)
			wg.Add(2)
			go func() {
				defer wg.Done()
				ready.Done()
				<-start
				errs[0] = large.Save(freshRepo)
			}()
			go func() {
				defer wg.Done()
				ready.Done()
				<-start
				errs[1] = small.Save(freshRepo)
			}()
			ready.Wait()
			close(start)
			wg.Wait()
			if errs[0] != nil || errs[1] != nil {
				t.Fatalf("attempt %d: concurrent first-save errors: large=%v small=%v", attempt, errs[0], errs[1])
			}
			entries, dirErr := os.ReadDir(filepath.Join(freshRepo, ".latis"))
			if dirErr != nil {
				t.Fatalf("attempt %d: ReadDir(.latis): %v", attempt, dirErr)
			}
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), ".audit-state-") && strings.HasSuffix(e.Name(), ".tmp") {
					t.Fatalf("attempt %d: leaked temp file %q", attempt, e.Name())
				}
			}
			if _, loadErr := policy.LoadAuditState(freshRepo); loadErr != nil {
				t.Fatalf("attempt %d: LoadAuditState after concurrent first-save: %v", attempt, loadErr)
			}
		}
	})

	t.Run("raced_path_validation_error_leaves_receiver_unchanged", func(t *testing.T) {
		t.Parallel()
		for _, kind := range []string{"file", "symlink_dir", "symlink_ledger"} {
			t.Run(kind, func(t *testing.T) {
				t.Parallel()
				freshRepo := t.TempDir()
				targetDir := t.TempDir()
				targetFile := filepath.Join(t.TempDir(), "outside.json")
				if err := os.WriteFile(targetFile, []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
				ledger := &policy.AuditStateLedger{Policy: strings.Repeat("p", 512*1024)}
				done := make(chan error, 1)
				go func() {
					done <- ledger.Save(freshRepo)
				}()
				latisPath := filepath.Join(freshRepo, ".latis")
				switch kind {
				case "file":
					_ = os.WriteFile(latisPath, []byte("not-a-dir"), 0o600)
				case "symlink_dir":
					_ = os.Symlink(targetDir, latisPath)
				case "symlink_ledger":
					_ = os.Mkdir(latisPath, 0o750)
					_ = os.Symlink(targetFile, filepath.Join(latisPath, "audit-state.json"))
				}
				saveErr := <-done
				if saveErr == nil {
					// If the fast save won the race before the injected entry existed,
					// retry deterministically with the invalid entry pre-created.
					freshRepo2 := t.TempDir()
					latisPath2 := filepath.Join(freshRepo2, ".latis")
					switch kind {
					case "file":
						if err := os.WriteFile(latisPath2, []byte("not-a-dir"), 0o600); err != nil {
							t.Fatal(err)
						}
					case "symlink_dir":
						if err := os.Symlink(targetDir, latisPath2); err != nil {
							t.Fatal(err)
						}
					case "symlink_ledger":
						if err := os.Mkdir(latisPath2, 0o750); err != nil {
							t.Fatal(err)
						}
						if err := os.Symlink(targetFile, filepath.Join(latisPath2, "audit-state.json")); err != nil {
							t.Fatal(err)
						}
					}
					ledger = &policy.AuditStateLedger{Policy: strings.Repeat("p", 512*1024)}
					saveErr = ledger.Save(freshRepo2)
					if saveErr == nil {
						t.Fatalf("%s: expected Save to reject invalid path", kind)
					}
				}
				if saveErr != nil && (ledger.Version != "" || ledger.Files != nil || ledger.Findings != nil) {
					t.Fatalf("%s: expected failed Save not to mutate receiver, got version=%q files=%v findings=%v (err=%v)",
						kind, ledger.Version, ledger.Files, ledger.Findings, saveErr)
				}
			})
		}
	})

	t.Run("non_writable_dot_latis_dir_leaves_receiver_unchanged", func(t *testing.T) {
		t.Parallel()
		if os.Geteuid() == 0 {
			t.Skip("root bypasses directory write permissions")
		}
		repo := t.TempDir()
		latisDir := filepath.Join(repo, ".latis")
		if err := os.Mkdir(latisDir, 0o550); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(latisDir, 0o750)
		})
		ledger := &policy.AuditStateLedger{}
		saveErr := ledger.Save(repo)
		if saveErr == nil {
			t.Fatal("expected Save to fail on non-writable .latis directory")
		}
		if ledger.Version != "" || ledger.Files != nil || ledger.Findings != nil {
			t.Fatalf("expected failed Save not to mutate receiver, got version=%q files=%v findings=%v (err=%v)",
				ledger.Version, ledger.Files, ledger.Findings, saveErr)
		}
	})
}

func TestAuditStateStrictJSONValidation(t *testing.T) {
	t.Parallel()
	validSHA := policy.ContentSHA256([]byte("package main\n"))

	invalidCases := []struct {
		name string
		raw  string
	}{
		{
			name: "unknown_entries_key",
			raw:  `{"entries":"x"}`,
		},
		{
			name: "unknown_schema_version_key",
			raw:  `{"schema_version":"nope"}`,
		},
		{
			name: "miscased_version_key",
			raw:  `{"Version":"1","files":{},"findings":{}}`,
		},
		{
			name: "miscased_files_key",
			raw:  `{"version":"1","Files":{},"findings":{}}`,
		},
		{
			name: "miscased_finding_field_key",
			raw:  `{"version":"1","findings":{"latis-1":{"Fingerprint":"latis-1","status":"confirmed","evidence_source":"human"}}}`,
		},
		{
			name: "unknown_file_record_key",
			raw:  `{"version":"1","files":{"a.go":{"file":"a.go","content_sha256":"` + validSHA + `","policy":"nsa-hybrid-2026","clean":true,"extra":1}}}`,
		},
		{
			name: "duplicate_top_level_key",
			raw:  `{"version":"1","version":"1","files":{},"findings":{}}`,
		},
		{
			name: "duplicate_finding_key",
			raw:  `{"version":"1","findings":{"latis-1":{"fingerprint":"latis-1","status":"confirmed","evidence_source":"human"},"latis-1":{"fingerprint":"latis-1","status":"rejected","evidence_source":"human"}}}`,
		},
		{
			name: "files_wrong_type_string",
			raw:  `{"version":"1","files":"x"}`,
		},
		{
			name: "findings_wrong_type_array",
			raw:  `{"version":"1","findings":[]}`,
		},
		{
			name: "null_file_record_value",
			raw:  `{"version":"1","files":{"a.go":null}}`,
		},
		{
			name: "null_finding_record_value",
			raw:  `{"version":"1","findings":{"latis-1":null}}`,
		},
		{
			name: "null_root",
			raw:  `null`,
		},
		{
			name: "array_root",
			raw:  `[]`,
		},
		{
			name: "trailing_json_token",
			raw:  `{"version":"1","files":{},"findings":{}} {}`,
		},
		{
			name: "unsupported_version_99",
			raw:  `{"version":"99","files":{},"findings":{}}`,
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := t.TempDir()
			if err := os.MkdirAll(filepath.Join(repo, ".latis"), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(repo, ".latis", "audit-state.json"), []byte(tc.raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := policy.LoadAuditState(repo); err == nil {
				t.Fatalf("LoadAuditState(%s) succeeded with %+v, want error", tc.raw, got)
			}
		})
	}
}

func TestAuditStateConcurrentUpdatesAndSaves(t *testing.T) {
	t.Parallel()

	t.Run("twelve_parallel_updates_preserve_all_findings", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		const workers = 12
		errs := make([]error, workers)
		start := make(chan struct{})
		var ready, wg sync.WaitGroup
		ready.Add(workers)
		wg.Add(workers)

		for i := range workers {
			go func(idx int) {
				defer wg.Done()
				ready.Done()
				<-start
				_, errs[idx] = policy.UpdateAuditState(repo, func(l *policy.AuditStateLedger) error {
					return l.UpsertFinding(policy.AuditFindingRecord{
						Fingerprint:    model.Fingerprint(fmt.Sprintf("latis-audit-%02d", idx)),
						RuleID:         policy.RuleTLSKEX,
						File:           fmt.Sprintf("nginx/edge-%02d.conf", idx),
						Status:         model.AuditConfirmed,
						EvidenceSource: model.EvidenceHuman,
						Reason:         fmt.Sprintf("worker %d", idx),
					})
				})
			}(i)
		}
		ready.Wait()
		close(start)
		wg.Wait()

		for i, err := range errs {
			if err != nil {
				t.Fatalf("worker %d UpdateAuditState failed: %v", i, err)
			}
		}

		reloaded, err := policy.LoadAuditState(repo)
		if err != nil {
			t.Fatalf("LoadAuditState after concurrent updates: %v", err)
		}
		if len(reloaded.Findings) != workers {
			t.Fatalf("got %d findings, want %d", len(reloaded.Findings), workers)
		}
		for i := range workers {
			want := model.Fingerprint(fmt.Sprintf("latis-audit-%02d", i))
			if _, ok := reloaded.LookupFinding(want); !ok {
				t.Fatalf("missing finding %q after concurrent UpdateAuditState", want)
			}
		}
	})

	t.Run("twelve_parallel_saves_leave_valid_json", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		const workers = 12
		errs := make([]error, workers)
		start := make(chan struct{})
		var ready, wg sync.WaitGroup
		ready.Add(workers)
		wg.Add(workers)

		for i := range workers {
			go func(idx int) {
				defer wg.Done()
				ready.Done()
				<-start
				l := policy.NewAuditStateLedger()
				if upErr := l.UpsertFinding(policy.AuditFindingRecord{
					Fingerprint:    model.Fingerprint(fmt.Sprintf("latis-save-%02d", idx)),
					Status:         model.AuditConfirmed,
					EvidenceSource: model.EvidenceHuman,
				}); upErr != nil {
					errs[idx] = upErr
					return
				}
				errs[idx] = l.Save(repo)
			}(i)
		}
		ready.Wait()
		close(start)
		wg.Wait()

		for i, err := range errs {
			if err != nil {
				t.Fatalf("worker %d Save failed: %v", i, err)
			}
		}
		reloaded, err := policy.LoadAuditState(repo)
		if err != nil {
			t.Fatalf("LoadAuditState after concurrent Save: %v", err)
		}
		if len(reloaded.Findings) != 1 {
			t.Fatalf("expected 1 valid finding after concurrent Save, got %d", len(reloaded.Findings))
		}
	})
}

func TestAuditStateManualAssertionsAndMultiPackCleanliness(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ledger := policy.NewAuditStateLedger()

	cleanSHA := policy.ContentSHA256([]byte("package clean\n"))
	mcpSHA := policy.ContentSHA256([]byte(`{"mcpServers":{"r":{"url":"http://mcp.example.com"}}}`))

	// 1. Multi-pack per-file cleanliness:
	// pkg/clean.go is clean under both PQC and agent-sec scopes.
	// .mcp.json has an active agent-sec finding, then is later scanned as clean under PQC.
	if err := ledger.RecordFile(policy.AuditedFileRecord{
		File:          "pkg/clean.go",
		ContentSHA256: cleanSHA,
		Policy:        "nsa-hybrid-2026+agent-sec",
		Clean:         true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ledger.RecordFile(policy.AuditedFileRecord{
		File:          "pkg/clean.go",
		ContentSHA256: cleanSHA,
		Policy:        "nsa-hybrid-2026",
		Clean:         true,
	}); err != nil {
		t.Fatal(err)
	}
	if !ledger.CanSkipCleanFile("pkg/clean.go", cleanSHA, "nsa-hybrid-2026+agent-sec") {
		t.Fatal("expected pkg/clean.go to remain skippable under agent-sec after PQC scan")
	}
	if !ledger.CanSkipCleanFile("pkg/clean.go", cleanSHA, "nsa-hybrid-2026") {
		t.Fatal("expected pkg/clean.go to be skippable under PQC")
	}

	if err := ledger.RecordFile(policy.AuditedFileRecord{
		File:          ".mcp.json",
		ContentSHA256: mcpSHA,
		Policy:        "nsa-hybrid-2026+agent-sec",
		Clean:         false,
		FindingCount:  1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ledger.RecordFile(policy.AuditedFileRecord{
		File:          ".mcp.json",
		ContentSHA256: mcpSHA,
		Policy:        "nsa-hybrid-2026",
		Clean:         true,
		FindingCount:  0,
	}); err != nil {
		t.Fatal(err)
	}
	if ledger.CanSkipCleanFile(".mcp.json", mcpSHA, "nsa-hybrid-2026+agent-sec") {
		t.Fatal("expected .mcp.json NOT to be skippable under agent-sec after clean PQC scan")
	}
	if !ledger.CanSkipCleanFile(".mcp.json", mcpSHA, "nsa-hybrid-2026") {
		t.Fatal("expected .mcp.json to be skippable under PQC scope where it had 0 findings/assets")
	}

	// Legacy-style single-scope clean file record that still has an active finding in ledger.Findings
	// must also be excluded from CleanFiles and SkippableFiles.
	legacySHA := policy.ContentSHA256([]byte("legacy\n"))
	if err := ledger.RecordFile(policy.AuditedFileRecord{
		File:          "infra/sg.tf",
		ContentSHA256: legacySHA,
		Policy:        "nsa-hybrid-2026",
		Clean:         true,
	}); err != nil {
		t.Fatal(err)
	}
	ledger.RecordFindings([]model.Finding{
		{
			Fingerprint: "latis-agent-mcp-1",
			RuleID:      policy.RuleAgentSecRemoteTransport,
			File:        ".mcp.json",
		},
		{
			Fingerprint: "latis-hard-sg-1",
			RuleID:      policy.RuleHardeningAccess,
			File:        "infra/sg.tf",
		},
	}, "nsa-hybrid-2026", "1111aaaa", time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC))

	// 2. Manual assertion metadata & persistence:
	if err := ledger.UpsertFinding(policy.AuditFindingRecord{
		Fingerprint:       "latis-manual-1",
		RuleID:            policy.RuleTLSKEX,
		File:              "nginx/edge.conf",
		Status:            model.AuditConfirmed,
		EvidenceSource:    model.EvidenceRuntime,
		ManualAssertion:   true,
		Reason:            "operator manually asserted runtime config",
		EvidenceCommitSHA: "deadbeef1234",
	}); err != nil {
		t.Fatal(err)
	}

	if gotManual := ledger.ManualAssertions(); gotManual != 1 {
		t.Fatalf("ManualAssertions() = %d, want 1", gotManual)
	}
	sum := ledger.Summarize(dir)
	if sum.TotalFiles != 3 || sum.CleanFiles != 1 || sum.SkippableFiles != 1 {
		t.Fatalf("expected only pkg/clean.go counted as clean/skippable (excluding .mcp.json and infra/sg.tf), got %+v", sum)
	}
	if sum.ManualAssertions != 1 {
		t.Fatalf("Summarize ManualAssertions = %d, want 1", sum.ManualAssertions)
	}

	if err := ledger.Save(dir); err != nil {
		t.Fatalf("Save: %v", err)
	}
	reloaded, err := policy.LoadAuditState(dir)
	if err != nil {
		t.Fatalf("LoadAuditState: %v", err)
	}
	rec, ok := reloaded.LookupFinding("latis-manual-1")
	if !ok || !rec.ManualAssertion || rec.Origin != "manual" || rec.EvidenceCommitSHA != "deadbeef1234" {
		t.Fatalf("unexpected reloaded manual finding record: %+v (ok=%v)", rec, ok)
	}

	f := model.Finding{Fingerprint: "latis-manual-1", File: "nginx/edge.conf"}
	reloaded.ApplyFindingState(&f)
	if !f.ManualAssertion || f.Origin != "manual" || f.EvidenceCommitSHA != "deadbeef1234" ||
		f.AuditStatus != model.AuditConfirmed || f.EvidenceSource != model.EvidenceRuntime {
		t.Fatalf("ApplyFindingState did not propagate manual assertion provenance: %+v", f)
	}

	// Static rescan must preserve ManualAssertion/Origin/EvidenceCommitSHA even on needs_validation/static entries.
	if err := reloaded.UpsertFinding(policy.AuditFindingRecord{
		Fingerprint:       "latis-manual-static-1",
		RuleID:            policy.RuleTLSKEX,
		File:              "nginx/edge.conf",
		Status:            model.AuditNeedsValidation,
		EvidenceSource:    model.EvidenceStatic,
		ManualAssertion:   true,
		Origin:            "manual",
		EvidenceCommitSHA: "cafebabe9999",
		Reason:            "manual review pending",
	}); err != nil {
		t.Fatal(err)
	}
	reloaded.RecordFindings([]model.Finding{{
		Fingerprint:    "latis-manual-static-1",
		RuleID:         policy.RuleTLSKEX,
		File:           "nginx/edge.conf",
		AuditStatus:    model.AuditNeedsValidation,
		EvidenceSource: model.EvidenceStatic,
	}}, "nsa-hybrid-2026+pqc", "newcommit0000", time.Now().UTC())
	ms, ok := reloaded.LookupFinding("latis-manual-static-1")
	if !ok || !ms.ManualAssertion || ms.Origin != "manual" || ms.EvidenceCommitSHA != "cafebabe9999" || ms.Reason != "manual review pending" {
		t.Fatalf("static RecordFindings clobbered manual needs_validation/static entry: ok=%v rec=%+v", ok, ms)
	}
}

type auditErrCountingCtx struct {
	context.Context
	cancel   context.CancelFunc
	cancelAt int64
	calls    atomic.Int64
	onCancel func()
}

func (c *auditErrCountingCtx) Err() error {
	n := c.calls.Add(1)
	if c.cancelAt > 0 && n == c.cancelAt {
		if c.onCancel != nil {
			c.onCancel()
		}
		c.cancel()
	}
	return c.Context.Err()
}

func TestUpdateAuditStateContextCancellationCleansTempFileAndPreservesLedger(t *testing.T) {
	t.Parallel()

	seedLedger := func(dir string) []byte {
		t.Helper()
		initial := policy.NewAuditStateLedger()
		initial.Policy = "nsa-hybrid-2026+pqc"
		if err := initial.RecordFile(policy.AuditedFileRecord{
			File:          "pkg/orig.go",
			ContentSHA256: policy.ContentSHA256([]byte("package pkg\n")),
			Policy:        "nsa-hybrid-2026+pqc",
			Clean:         true,
			AuditedAt:     time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC).Format(time.RFC3339),
		}); err != nil {
			t.Fatalf("RecordFile(orig): %v", err)
		}
		if err := initial.Save(dir); err != nil {
			t.Fatalf("Save initial ledger: %v", err)
		}
		raw, err := os.ReadFile(policy.AuditStatePath(dir))
		if err != nil {
			t.Fatalf("ReadFile initial ledger: %v", err)
		}
		return raw
	}

	mutate := func(l *policy.AuditStateLedger) error {
		return l.RecordFile(policy.AuditedFileRecord{
			File:          "pkg/added.go",
			ContentSHA256: policy.ContentSHA256([]byte("package pkg\nfunc Added() {}\n")),
			Policy:        "nsa-hybrid-2026+pqc",
			Clean:         true,
			AuditedAt:     time.Date(2026, 12, 30, 12, 5, 0, 0, time.UTC).Format(time.RFC3339),
		})
	}

	// Probe exact ctx.Err() checkpoint count through UpdateAuditStateContext -> pre-rename.
	measureDir := t.TempDir()
	seedLedger(measureDir)
	probeBase, probeCancel := context.WithCancel(t.Context())
	defer probeCancel()
	probeCtx := &auditErrCountingCtx{Context: probeBase, cancel: probeCancel}
	if _, err := policy.UpdateAuditStateContext(probeCtx, measureDir, mutate); err != nil {
		t.Fatalf("probe UpdateAuditStateContext: %v", err)
	}
	totalChecks := probeCtx.calls.Load()
	if totalChecks < 8 {
		t.Fatalf("expected at least 8 ctx.Err checkpoints across lock/load/callback/write/rename, got %d", totalChecks)
	}

	targetDir := t.TempDir()
	beforeBytes := seedLedger(targetDir)
	ledgerPath := policy.AuditStatePath(targetDir)
	latisDir := filepath.Dir(ledgerPath)

	sawTempBeforeRename := false
	for cancelAt := int64(1); cancelAt <= totalChecks; cancelAt++ {
		base, cancel := context.WithCancel(t.Context())
		cctx := &auditErrCountingCtx{
			Context:  base,
			cancel:   cancel,
			cancelAt: cancelAt,
		}
		if cancelAt == totalChecks {
			cctx.onCancel = func() {
				matches, globErr := filepath.Glob(filepath.Join(latisDir, ".audit-state-*.tmp"))
				if globErr == nil && len(matches) == 1 {
					sawTempBeforeRename = true
				}
			}
		}
		updated, err := policy.UpdateAuditStateContext(cctx, targetDir, mutate)
		cancel()
		if !errors.Is(err, context.Canceled) || updated != nil {
			t.Fatalf("cancelAt=%d/%d: expected (nil, context.Canceled), got (%v, %v)", cancelAt, totalChecks, updated != nil, err)
		}
		leftovers, globErr := filepath.Glob(filepath.Join(latisDir, ".audit-state-*.tmp"))
		if globErr != nil {
			t.Fatalf("cancelAt=%d: glob temp files: %v", cancelAt, globErr)
		}
		if len(leftovers) != 0 {
			t.Fatalf("cancelAt=%d/%d: expected temp files cleaned up, found %v", cancelAt, totalChecks, leftovers)
		}
		afterBytes, readErr := os.ReadFile(ledgerPath)
		if readErr != nil {
			t.Fatalf("cancelAt=%d: read ledger: %v", cancelAt, readErr)
		}
		if !bytes.Equal(beforeBytes, afterBytes) {
			t.Fatalf("cancelAt=%d/%d: canceled UpdateAuditStateContext altered persisted ledger", cancelAt, totalChecks)
		}
	}
	if !sawTempBeforeRename {
		t.Fatal("final cancellation checkpoint did not fire while .audit-state-*.tmp existed immediately before rename")
	}
}
