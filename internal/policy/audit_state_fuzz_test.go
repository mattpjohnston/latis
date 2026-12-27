package policy_test

import (
	"encoding/hex"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/policy"
)

func hasWinDrivePrefix(s string) bool {
	if len(s) < 2 || s[1] != ':' {
		return false
	}
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func FuzzLoadAuditState(f *testing.F) {
	validSHA := policy.ContentSHA256([]byte("package main\n"))

	seeds := [][]byte{
		// Valid ledger JSON.
		[]byte(`{"version":"1","policy":"nsa-hybrid-2026","files":{"pkg/clean.go":{"file":"pkg/clean.go","content_sha256":"` + validSHA + `","policy":"nsa-hybrid-2026","clean":true,"finding_count":0,"asset_count":0,"audited_at":"2026-12-10T00:00:00Z"}},"findings":{"latis-0123456789abcdef":{"fingerprint":"latis-0123456789abcdef","rule_id":"LATIS-TLS-002","file":"nginx/a.conf","status":"confirmed","evidence_source":"wire","updated_at":"2026-12-10T00:00:00Z"}}}`),
		// Empty JSON object.
		[]byte(`{}`),
		// Malformed JSON.
		[]byte(`{"version":"1",`),
		[]byte(`[]`),
		[]byte(`null`),
		[]byte(``),
		// Traversal paths.
		[]byte(`{"version":"1","files":{"../a":{"file":"../a","content_sha256":"` + validSHA + `","policy":"nsa-hybrid-2026","clean":true}}}`),
		[]byte(`{"version":"1","files":{"..\\a":{"file":"..\\a","content_sha256":"` + validSHA + `","policy":"nsa-hybrid-2026","clean":true}}}`),
		[]byte(`{"version":"1","files":{"/etc/passwd":{"file":"/etc/passwd","content_sha256":"` + validSHA + `","policy":"nsa-hybrid-2026","clean":true}}}`),
		// Windows drive paths.
		[]byte(`{"version":"1","files":{"C:/a":{"file":"C:/a","content_sha256":"` + validSHA + `","policy":"nsa-hybrid-2026","clean":true}}}`),
		[]byte(`{"version":"1","files":{"D:\\a.go":{"file":"D:\\a.go","content_sha256":"` + validSHA + `","policy":"nsa-hybrid-2026","clean":true}}}`),
		// NUL bytes.
		[]byte(`{"version":"1","files":{"pkg/a\u0000b.go":{"file":"pkg/a\u0000b.go","content_sha256":"` + validSHA + `","policy":"nsa-hybrid-2026","clean":true}}}`),
		// Inconsistent clean:true with finding_count:1.
		[]byte(`{"version":"1","files":{"pkg/a.go":{"file":"pkg/a.go","content_sha256":"` + validSHA + `","policy":"nsa-hybrid-2026","clean":true,"finding_count":1}}}`),
		// Negative counts.
		[]byte(`{"version":"1","files":{"pkg/a.go":{"file":"pkg/a.go","content_sha256":"` + validSHA + `","policy":"nsa-hybrid-2026","clean":false,"finding_count":-1,"asset_count":-2}}}`),
		// Unknown version.
		[]byte(`{"version":"99","files":{},"findings":{}}`),
		// Untrimmed fingerprint key.
		[]byte(`{"version":"1","findings":{" latis-0123456789abcdef ":{"fingerprint":" latis-0123456789abcdef ","status":"confirmed","evidence_source":"human"}}}`),
		// Invalid status / evidence.
		[]byte(`{"version":"1","findings":{"latis-0123456789abcdef":{"fingerprint":"latis-0123456789abcdef","status":"bogus","evidence_source":"static"}}}`),
		[]byte(`{"version":"1","findings":{"latis-0123456789abcdef":{"fingerprint":"latis-0123456789abcdef","status":"confirmed","evidence_source":"invalid"}}}`),
		// Invalid content_sha256.
		[]byte(`{"version":"1","files":{"pkg/a.go":{"file":"pkg/a.go","content_sha256":"not-hex","policy":"nsa-hybrid-2026","clean":true}}}`),
		// Unknown, mis-cased, duplicate keys and trailing tokens.
		[]byte(`{"entries":"x"}`),
		[]byte(`{"schema_version":"nope"}`),
		[]byte(`{"Version":"1","files":{},"findings":{}}`),
		[]byte(`{"version":"1","version":"1","files":{},"findings":{}}`),
		[]byte(`{"version":"1","files":{},"findings":{}} {}`),
	}

	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		latisDir := filepath.Join(dir, ".latis")
		if err := os.MkdirAll(latisDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(latisDir, "audit-state.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}

		ledger, err := policy.LoadAuditState(dir)
		if err != nil {
			return
		}
		if ledger == nil {
			t.Fatal("LoadAuditState returned nil ledger with nil error")
		}
		if ledger.Files == nil || ledger.Findings == nil {
			t.Fatalf("LoadAuditState returned nil map(s): Files=%v Findings=%v", ledger.Files == nil, ledger.Findings == nil)
		}

		for rel, rec := range ledger.Files {
			if rec.FindingCount < 0 {
				t.Fatalf("file %q has negative FindingCount=%d", rel, rec.FindingCount)
			}
			if rec.AssetCount < 0 {
				t.Fatalf("file %q has negative AssetCount=%d", rel, rec.AssetCount)
			}
			if rec.Clean && rec.FindingCount > 0 {
				t.Fatalf("file %q violates invariant clean=true with finding_count=%d", rel, rec.FindingCount)
			}
			if rel == "" || rel == "." || rel == ".." ||
				strings.ContainsRune(rel, '\x00') ||
				strings.Contains(rel, "\\") ||
				strings.HasPrefix(rel, "/") ||
				strings.HasPrefix(rel, "../") ||
				strings.Contains(rel, "/../") ||
				hasWinDrivePrefix(rel) ||
				path.Clean(rel) != rel {
				t.Fatalf("file key %q is not a clean non-traversal relative path", rel)
			}
			if len(rec.ContentSHA256) != 64 {
				t.Fatalf("file %q has invalid ContentSHA256 length %d: %q", rel, len(rec.ContentSHA256), rec.ContentSHA256)
			}
			if _, hexErr := hex.DecodeString(rec.ContentSHA256); hexErr != nil {
				t.Fatalf("file %q has non-hex ContentSHA256 %q: %v", rel, rec.ContentSHA256, hexErr)
			}
			if strings.TrimSpace(rec.Policy) == "" {
				t.Fatalf("file %q has empty policy", rel)
			}
		}

		for fp, rec := range ledger.Findings {
			if fp == "" || strings.TrimSpace(string(fp)) != string(fp) {
				t.Fatalf("finding key %q is empty or untrimmed", fp)
			}
			if rec.Fingerprint != fp {
				t.Fatalf("finding key %q mismatches rec.Fingerprint %q", fp, rec.Fingerprint)
			}
			if !rec.Status.IsValid() {
				t.Fatalf("finding %q has invalid Status %q", fp, rec.Status)
			}
			if !rec.EvidenceSource.IsValid() {
				t.Fatalf("finding %q has invalid EvidenceSource %q", fp, rec.EvidenceSource)
			}
		}
	})
}
