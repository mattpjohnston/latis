package scanner_test

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestAuditStateCoverageLedgerSkipInvalidationAndLosslessScan(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Clean non-asset files eligible for ledger skipping.
	writeFile(t, dir, "pkg/helper.go", "package helper\n\nfunc Add(a, b int) int { return a + b }\n")
	writeFile(t, dir, "app/util.py", "def normalize(value: str) -> str:\n    return value.strip().lower()\n")

	// Clean file WITH CBOM assets (must never be skipped so CBOM remains complete).
	writeFile(t, dir, "go/crypto_sym.go", `package sym
import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha512"
)
func f(k []byte) { _, _ = aes.NewCipher(k); _ = cipher.NewGCM; _ = hmac.New; _ = sha512.Sum384(k) }
`)

	// Cross-file runtime compatibility pair (must never be skipped so compat findings stay lossless).
	writeFile(t, dir, "nginx/pqc.conf", `server {
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024;
}
`)
	writeFile(t, dir, "deploy/Dockerfile", "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n")

	// Files with active, exempted, and test-suppressed findings.
	writeFile(t, dir, "nginx/legacy.conf", `server {
    ssl_protocols TLSv1.2;
    ssl_ecdh_curve prime256v1:X25519;
}
`)
	writeFile(t, dir, "python/auth_stopgap.py", `def gen():
    rsa.generate_private_key(public_exponent=65537, key_size=2048) # pqc-exempt: SEC-100 until 2027-06-30
`)
	writeFile(t, dir, "tests/test_vectors.py", `def test_old():
    jwt.encode({}, key, algorithm="ES256")
`)

	pol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatal(err)
	}

	// 1. First scan with SaveAuditState: writes .latis/audit-state.json and annotates findings as needs_validation/static.
	firstRes, err := scanner.ScanRepoWithOptions(t.Context(), dir, pol, scanner.ScanOptions{
		SaveAuditState: true,
	})
	if err != nil {
		t.Fatalf("first scan: %v", err)
	}
	if firstRes.AuditSkipped != 0 {
		t.Fatalf("expected 0 audit-skipped files on first scan, got %d", firstRes.AuditSkipped)
	}
	if len(firstRes.ActiveFindings) == 0 {
		t.Fatal("expected active findings in fixture repo")
	}
	for _, f := range firstRes.ActiveFindings {
		if f.AuditStatus != model.AuditNeedsValidation || f.EvidenceSource != model.EvidenceStatic {
			t.Fatalf("expected static finding %s to be needs_validation/static, got %s/%s", f.Fingerprint, f.AuditStatus, f.EvidenceSource)
		}
	}

	ledgerPath := policy.AuditStatePath(dir)
	if _, statErr := os.Stat(ledgerPath); statErr != nil {
		t.Fatalf("expected %s to be written: %v", ledgerPath, statErr)
	}
	ledger, err := policy.LoadAuditState(dir)
	if err != nil {
		t.Fatalf("LoadAuditState: %v", err)
	}
	if len(ledger.Files) != firstRes.FilesScanned {
		t.Fatalf("expected %d audited files in ledger, got %d", firstRes.FilesScanned, len(ledger.Files))
	}

	// 2. Follow-up scan with UseAuditState: skips unchanged clean non-asset files while preserving 100% of findings, CBOM assets, and compat issues.
	secondRes, err := scanner.ScanRepoWithOptions(t.Context(), dir, pol, scanner.ScanOptions{
		UseAuditState: true,
	})
	if err != nil {
		t.Fatalf("second scan: %v", err)
	}
	if secondRes.AuditSkipped != 2 {
		t.Fatalf("expected exactly 2 clean non-asset files skipped (pkg/helper.go, app/util.py), got %d", secondRes.AuditSkipped)
	}
	if secondRes.FilesScanned+secondRes.AuditSkipped != firstRes.FilesScanned {
		t.Fatalf("expected FilesScanned(%d)+AuditSkipped(%d) == %d", secondRes.FilesScanned, secondRes.AuditSkipped, firstRes.FilesScanned)
	}
	if !reflect.DeepEqual(secondRes.ActiveFindings, firstRes.ActiveFindings) {
		t.Fatalf("follow-up scan findings diverged:\nfirst:  %+v\nsecond: %+v", firstRes.ActiveFindings, secondRes.ActiveFindings)
	}
	if !reflect.DeepEqual(secondRes.Assets, firstRes.Assets) {
		t.Fatalf("follow-up scan CBOM assets diverged:\nfirst:  %+v\nsecond: %+v", firstRes.Assets, secondRes.Assets)
	}
	if secondRes.ExemptedCount != firstRes.ExemptedCount || secondRes.TestSuppressed != firstRes.TestSuppressed {
		t.Fatalf("follow-up scan suppression counts diverged: exempted=%d/%d test=%d/%d",
			secondRes.ExemptedCount, firstRes.ExemptedCount, secondRes.TestSuppressed, firstRes.TestSuppressed)
	}
	hasCompat := false
	for _, f := range secondRes.ActiveFindings {
		if f.RuleID == policy.RuleCompatMismatch {
			hasCompat = true
			break
		}
	}
	if !hasCompat {
		t.Fatalf("expected cross-file %s finding to remain present when UseAuditState=true", policy.RuleCompatMismatch)
	}

	// 3. Editing a clean file invalidates its skip immediately and catches newly introduced defects.
	writeFile(t, dir, "pkg/helper.go", `package helper

import "crypto/tls"

func LegacyConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}
`)
	editedRes, err := scanner.ScanRepoWithOptions(t.Context(), dir, pol, scanner.ScanOptions{
		UseAuditState: true,
	})
	if err != nil {
		t.Fatalf("scan after edit: %v", err)
	}
	if editedRes.AuditSkipped != 1 {
		t.Fatalf("expected only 1 clean file skipped after editing pkg/helper.go, got %d", editedRes.AuditSkipped)
	}
	foundNewFinding := false
	for _, f := range editedRes.ActiveFindings {
		if f.File == "pkg/helper.go" && f.RuleID == policy.RuleTLSVersion {
			foundNewFinding = true
			break
		}
	}
	if !foundNewFinding {
		t.Fatalf("expected edited clean file pkg/helper.go to be rescanned and emit %s", policy.RuleTLSVersion)
	}

	// 4. Switching policy invalidates all skips immediately.
	pol2027, err := policy.Default(string(policy.ProfileQuantumLeap2027))
	if err != nil {
		t.Fatal(err)
	}
	switchedRes, err := scanner.ScanRepoWithOptions(t.Context(), dir, pol2027, scanner.ScanOptions{
		UseAuditState: true,
	})
	if err != nil {
		t.Fatalf("scan after policy switch: %v", err)
	}
	if switchedRes.AuditSkipped != 0 {
		t.Fatalf("expected policy switch to invalidate all skips, got AuditSkipped=%d", switchedRes.AuditSkipped)
	}

	// 5. Deleting a previously audited file prunes it from the ledger when SaveAuditState is true.
	if rmErr := os.Remove(filepath.Join(dir, "app", "util.py")); rmErr != nil {
		t.Fatal(rmErr)
	}
	if _, saveErr := scanner.ScanRepoWithOptions(t.Context(), dir, pol, scanner.ScanOptions{
		UseAuditState:  true,
		SaveAuditState: true,
	}); saveErr != nil {
		t.Fatalf("scan after delete: %v", saveErr)
	}
	prunedLedger, err := policy.LoadAuditState(dir)
	if err != nil {
		t.Fatalf("reload ledger after delete: %v", err)
	}
	if _, stillPresent := prunedLedger.Files["app/util.py"]; stillPresent {
		t.Fatal("expected deleted file app/util.py to be pruned from .latis/audit-state.json")
	}
}

func TestAuditStateFindingProvenancePreservedAcrossStaticRescans(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	writeFile(t, dir, "nginx/legacy.conf", `server {
    ssl_protocols TLSv1.2;
    ssl_ecdh_curve prime256v1:X25519;
}
`)

	pol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatal(err)
	}

	res1, err := scanner.ScanRepoWithOptions(t.Context(), dir, pol, scanner.ScanOptions{
		SaveAuditState: true,
	})
	if err != nil {
		t.Fatalf("initial scan: %v", err)
	}
	if len(res1.ActiveFindings) < 2 {
		t.Fatalf("expected at least 2 findings on nginx/legacy.conf, got %d", len(res1.ActiveFindings))
	}

	confirmedTarget := res1.ActiveFindings[0]
	rejectedTarget := res1.ActiveFindings[1]

	ledger, err := policy.LoadAuditState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if upErr := ledger.UpsertFinding(policy.AuditFindingRecord{
		Fingerprint:    confirmedTarget.Fingerprint,
		RuleID:         confirmedTarget.RuleID,
		File:           confirmedTarget.File,
		Status:         model.AuditConfirmed,
		EvidenceSource: model.EvidenceWire,
		Reason:         "live probe confirmed TLS 1.2 on edge listener",
	}); upErr != nil {
		t.Fatal(upErr)
	}
	if upErr := ledger.UpsertFinding(policy.AuditFindingRecord{
		Fingerprint:    rejectedTarget.Fingerprint,
		RuleID:         rejectedTarget.RuleID,
		File:           rejectedTarget.File,
		Status:         model.AuditRejected,
		EvidenceSource: model.EvidenceChallenger,
		Reason:         "challenger proved curve block is overridden by upstream include",
	}); upErr != nil {
		t.Fatal(upErr)
	}
	if saveErr := ledger.Save(dir); saveErr != nil {
		t.Fatal(saveErr)
	}

	// Rescan with SaveAuditState: true and verify both statuses surface in ActiveFindings
	// (AuditRejected does NOT silently mute) and are preserved without downgrade.
	res2, err := scanner.ScanRepoWithOptions(t.Context(), dir, pol, scanner.ScanOptions{
		UseAuditState:  true,
		SaveAuditState: true,
	})
	if err != nil {
		t.Fatalf("rescan: %v", err)
	}
	if len(res2.ActiveFindings) != len(res1.ActiveFindings) {
		t.Fatalf("expected AuditRejected not to suppress ActiveFindings; before=%d after=%d", len(res1.ActiveFindings), len(res2.ActiveFindings))
	}

	byFP := make(map[model.Fingerprint]model.Finding, len(res2.ActiveFindings))
	for _, f := range res2.ActiveFindings {
		byFP[f.Fingerprint] = f
	}
	gotConfirmed := byFP[confirmedTarget.Fingerprint]
	if gotConfirmed.AuditStatus != model.AuditConfirmed || gotConfirmed.EvidenceSource != model.EvidenceWire {
		t.Fatalf("expected confirmed/wire on %s, got %s/%s", confirmedTarget.Fingerprint, gotConfirmed.AuditStatus, gotConfirmed.EvidenceSource)
	}
	gotRejected := byFP[rejectedTarget.Fingerprint]
	if gotRejected.AuditStatus != model.AuditRejected || gotRejected.EvidenceSource != model.EvidenceChallenger {
		t.Fatalf("expected rejected/challenger on %s, got %s/%s", rejectedTarget.Fingerprint, gotRejected.AuditStatus, gotRejected.EvidenceSource)
	}

	// Reload ledger after static rescan and ensure higher-trust entries and reasons survived intact.
	reloaded, err := policy.LoadAuditState(dir)
	if err != nil {
		t.Fatal(err)
	}
	recConfirmed, ok := reloaded.LookupFinding(confirmedTarget.Fingerprint)
	if !ok || recConfirmed.Status != model.AuditConfirmed || recConfirmed.EvidenceSource != model.EvidenceWire || recConfirmed.Reason == "" {
		t.Fatalf("confirmed/wire record was downgraded or altered: %+v (ok=%v)", recConfirmed, ok)
	}
	recRejected, ok := reloaded.LookupFinding(rejectedTarget.Fingerprint)
	if !ok || recRejected.Status != model.AuditRejected || recRejected.EvidenceSource != model.EvidenceChallenger || recRejected.Reason == "" {
		t.Fatalf("rejected/challenger record was downgraded or altered: %+v (ok=%v)", recRejected, ok)
	}
}
