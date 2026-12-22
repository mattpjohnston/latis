package scanner_test

import (
	"reflect"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func assertScanDifferentialEqual(t *testing.T, label string, fresh, cached *model.ScanResult) {
	t.Helper()
	if err := fresh.ValidateInvariants(); err != nil {
		t.Fatalf("%s: fresh scan violated invariants: %v", label, err)
	}
	if err := cached.ValidateInvariants(); err != nil {
		t.Fatalf("%s: cached scan violated invariants: %v", label, err)
	}
	if fresh.AuditSkipped != 0 {
		t.Fatalf("%s: expected fresh AuditSkipped=0, got %d", label, fresh.AuditSkipped)
	}
	if cached.FilesScanned+cached.AuditSkipped != fresh.FilesScanned {
		t.Fatalf("%s: FilesScanned(%d)+AuditSkipped(%d) != fresh FilesScanned(%d)",
			label, cached.FilesScanned, cached.AuditSkipped, fresh.FilesScanned)
	}
	if !reflect.DeepEqual(cached.ActiveFindings, fresh.ActiveFindings) {
		t.Fatalf("%s: ActiveFindings diverged:\nfresh:  %+v\ncached: %+v", label, fresh.ActiveFindings, cached.ActiveFindings)
	}
	if !reflect.DeepEqual(cached.Assets, fresh.Assets) {
		t.Fatalf("%s: Assets diverged:\nfresh:  %+v\ncached: %+v", label, fresh.Assets, cached.Assets)
	}
	if cached.CertsInspected != fresh.CertsInspected {
		t.Fatalf("%s: CertsInspected diverged: fresh=%d cached=%d", label, fresh.CertsInspected, cached.CertsInspected)
	}
	if cached.ExemptedCount != fresh.ExemptedCount {
		t.Fatalf("%s: ExemptedCount diverged: fresh=%d cached=%d", label, fresh.ExemptedCount, cached.ExemptedCount)
	}
	if cached.TestSuppressed != fresh.TestSuppressed {
		t.Fatalf("%s: TestSuppressed diverged: fresh=%d cached=%d", label, fresh.TestSuppressed, cached.TestSuppressed)
	}
	if cached.FeedbackMuted != fresh.FeedbackMuted {
		t.Fatalf("%s: FeedbackMuted diverged: fresh=%d cached=%d", label, fresh.FeedbackMuted, cached.FeedbackMuted)
	}
}

func TestDifferentialAuditStateSkipEquivalence(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Clean Go files (no crypto assets or cross-file signals -> eligible for audit-state skipping).
	writeFile(t, dir, "pkg/mathutil.go", "package mathutil\n\nfunc Clamp(v, lo, hi int) int {\n\tif v < lo {\n\t\treturn lo\n\t}\n\tif v > hi {\n\t\treturn hi\n\t}\n\treturn v\n}\n")
	writeFile(t, dir, "pkg/strutil.go", "package strutil\n\nimport \"strings\"\n\nfunc Clean(s string) string { return strings.TrimSpace(s) }\n")

	// Vulnerable Go, Python, Nginx, and Terraform files.
	writeFile(t, dir, "internal/auth/legacy.go", `package auth

import (
	"crypto/rand"
	"crypto/rsa"
)

func GenerateLegacyKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}
`)
	writeFile(t, dir, "services/token.py", `import jwt

def sign(payload, key):
    return jwt.encode(payload, key, algorithm="ES256")
`)
	writeFile(t, dir, "deploy/nginx/legacy.conf", `server {
    ssl_protocols TLSv1.2;
    ssl_ecdh_curve prime256v1:X25519;
}
`)
	writeFile(t, dir, "infra/main.tf", `resource "aws_lb_listener" "https_default" {
  protocol = "HTTPS"
  port     = 443
}

resource "aws_kms_key" "legacy_rsa" {
  customer_master_key_spec = "RSA_2048"
}
`)

	// PQC-ready control-case file with CBOM assets (must never be skipped).
	writeFile(t, dir, "pkg/crypto_sym.go", `package sym

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha512"
)

func Protect(k []byte) {
	_, _ = aes.NewCipher(k)
	_ = cipher.NewGCM
	_ = hmac.New
	_ = sha512.Sum384(k)
}
`)

	// Exempted and test-suppressed files.
	writeFile(t, dir, "services/exempted.py", `def legacy_compat():
    rsa.generate_private_key(public_exponent=65537, key_size=2048) # pqc-exempt: SEC-42 until 2027-06-30
`)
	writeFile(t, dir, "tests/test_legacy.py", `def test_token():
    jwt.encode({}, key, algorithm="RS256")
`)

	// Certificates for CertsInspected coverage.
	writeFile(t, dir, "certs/legacy.pem", string(makeSelfSignedRSA(t, 2048)))
	writeFile(t, dir, "certs/stopgap.pem", string(makeSelfSignedP384(t)))

	// OpenSSH config with Include sshd_config.d/*.conf.
	writeFile(t, dir, "etc/ssh/sshd_config", `Port 22
Include sshd_config.d/*.conf
HostKeyAlgorithms ecdsa-sha2-nistp384
PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384
`)
	writeFile(t, dir, "etc/ssh/sshd_config.d/10-pqc.conf", `KexAlgorithms mlkem768x25519-sha256
`)

	// Cross-file Dockerfile OpenSSL pin + Nginx PQC config.
	writeFile(t, dir, "deploy/Dockerfile", "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n")
	writeFile(t, dir, "deploy/nginx/pqc.conf", `server {
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024;
}
`)

	pol26, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatal(err)
	}

	// Seed the audit-state ledger on disk.
	seedRes, err := scanner.ScanRepoWithOptions(t.Context(), dir, pol26, scanner.ScanOptions{
		SaveAuditState: true,
	})
	if err != nil {
		t.Fatalf("seed scan: %v", err)
	}
	if invErr := seedRes.ValidateInvariants(); invErr != nil {
		t.Fatalf("seed scan violated invariants: %v", invErr)
	}
	if seedRes.CertsInspected != 2 || seedRes.ExemptedCount != 1 || seedRes.TestSuppressed != 1 {
		t.Fatalf("unexpected seed counters: certs=%d exempted=%d test=%d",
			seedRes.CertsInspected, seedRes.ExemptedCount, seedRes.TestSuppressed)
	}

	// (a) Same policy with unchanged files.
	freshA, err := scanner.ScanRepo(t.Context(), dir, pol26)
	if err != nil {
		t.Fatalf("(a) fresh scan: %v", err)
	}
	cachedA, err := scanner.ScanRepoWithOptions(t.Context(), dir, pol26, scanner.ScanOptions{
		UseAuditState: true,
	})
	if err != nil {
		t.Fatalf("(a) cached scan: %v", err)
	}
	if cachedA.AuditSkipped <= 0 {
		t.Fatalf("(a) expected AuditSkipped > 0 for unchanged clean Go files, got %d", cachedA.AuditSkipped)
	}
	assertScanDifferentialEqual(t, "(a) unchanged same-policy", freshA, cachedA)

	// (b) Mutate one previously clean Go file to introduce a classical finding.
	writeFile(t, dir, "pkg/mathutil.go", `package mathutil

import "crypto/tls"

func LegacyTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}
`)
	freshB, err := scanner.ScanRepo(t.Context(), dir, pol26)
	if err != nil {
		t.Fatalf("(b) fresh scan: %v", err)
	}
	cachedB, err := scanner.ScanRepoWithOptions(t.Context(), dir, pol26, scanner.ScanOptions{
		UseAuditState: true,
	})
	if err != nil {
		t.Fatalf("(b) cached scan: %v", err)
	}
	if cachedB.AuditSkipped >= cachedA.AuditSkipped {
		t.Fatalf("(b) expected mutated file not to be skipped: before=%d after=%d", cachedA.AuditSkipped, cachedB.AuditSkipped)
	}
	foundMutated := false
	for _, f := range cachedB.ActiveFindings {
		if f.File == "pkg/mathutil.go" && f.RuleID == policy.RuleTLSVersion {
			foundMutated = true
			break
		}
	}
	if !foundMutated {
		t.Fatalf("(b) expected newly introduced %s finding in pkg/mathutil.go", policy.RuleTLSVersion)
	}
	assertScanDifferentialEqual(t, "(b) after mutating clean file", freshB, cachedB)

	// (c) Switch policy to quantum-leap-2027 and cnsa-2.0.
	for _, profile := range []policy.ProfileName{policy.ProfileQuantumLeap2027, policy.ProfileCNSA20} {
		pol, polErr := policy.Default(string(profile))
		if polErr != nil {
			t.Fatalf("policy.Default(%s): %v", profile, polErr)
		}
		freshC, freshErr := scanner.ScanRepo(t.Context(), dir, pol)
		if freshErr != nil {
			t.Fatalf("(c) %s fresh scan: %v", profile, freshErr)
		}
		cachedC, cachedErr := scanner.ScanRepoWithOptions(t.Context(), dir, pol, scanner.ScanOptions{
			UseAuditState: true,
		})
		if cachedErr != nil {
			t.Fatalf("(c) %s cached scan: %v", profile, cachedErr)
		}
		if cachedC.AuditSkipped != 0 {
			t.Fatalf("(c) %s expected AuditSkipped=0 on policy switch, got %d", profile, cachedC.AuditSkipped)
		}
		assertScanDifferentialEqual(t, "(c) policy="+string(profile), freshC, cachedC)
	}
}
