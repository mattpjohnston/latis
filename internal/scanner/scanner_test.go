package scanner_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestScanRepoPolyglotAndCrossFileCompat(t *testing.T) {
	dir := t.TempDir()

	writeFile(t, dir, "nginx/legacy.conf", `
server {
    ssl_protocols TLSv1.2;
    ssl_ecdh_curve prime256v1:X25519;
}
`)
	writeFile(t, dir, "nginx/pqc.conf", `
server {
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024;
}
`)
	writeFile(t, dir, "deploy/Dockerfile", "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n")
	writeFile(t, dir, "infra/alb.tf", `
resource "aws_lb_listener" "https_default" {
  protocol = "HTTPS"
  port     = 443
}
resource "aws_lb_listener" "https_pqc" {
  protocol   = "HTTPS"
  port       = 8443
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}
`)
	writeFile(t, dir, "go/crypto_sym.go", `
package sym
import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha512"
)
func f(k []byte) { _, _ = aes.NewCipher(k); _ = cipher.NewGCM; _ = hmac.New; _ = sha512.Sum384(k) }
`)
	writeFile(t, dir, "python/auth_stopgap.py", `
def gen():
    rsa.generate_private_key(public_exponent=65537, key_size=2048) # pqc-exempt: SEC-100 until 2027-06-30
`)
	writeFile(t, dir, "tests/test_vectors.py", `
def test_old():
    jwt.encode({}, key, algorithm="ES256")
`)
	writeFile(t, dir, "certs/legacy.pem", string(makeSelfSignedRSA(t, 2048)))
	writeFile(t, dir, "certs/stopgap.pem", string(makeSelfSignedP384(t)))

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	res, err := scanner.ScanRepo(t.Context(), dir, pol)
	if err != nil {
		t.Fatal(err)
	}

	if res.CertsInspected != 2 {
		t.Fatalf("expected 2 certs inspected, got %d", res.CertsInspected)
	}
	if res.ExemptedCount != 1 {
		t.Fatalf("expected 1 exempted finding, got %d", res.ExemptedCount)
	}
	if res.TestSuppressed != 1 {
		t.Fatalf("expected 1 test-suppressed finding, got %d", res.TestSuppressed)
	}

	rulesSeen := map[model.RuleID]int{}
	for _, f := range res.ActiveFindings {
		if f.File == "go/crypto_sym.go" || f.File == "certs/stopgap.pem" {
			t.Fatalf("unexpected false positive on %s: %s", f.File, f.Message)
		}
		rulesSeen[f.RuleID]++
	}
	for _, want := range []model.RuleID{
		policy.RuleTLSVersion, policy.RuleTLSKEX, policy.RuleCertWeak,
		policy.RuleIaCWeak, policy.RuleDepFloor, policy.RuleCompatMismatch,
	} {
		if rulesSeen[want] == 0 {
			t.Errorf("expected rule %s to fire, got rules=%v", want, rulesSeen)
		}
	}

	target := res.ActiveFindings[0]
	ledger, loadErr := policy.LoadFeedback(dir)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if upErr := ledger.Upsert(policy.FeedbackEntry{
		Fingerprint: target.Fingerprint,
		RuleID:      target.RuleID,
		File:        target.File,
		Status:      model.FeedbackFalsePos,
		Reason:      "verified false positive",
	}); upErr != nil {
		t.Fatal(upErr)
	}
	if saveErr := ledger.Save(dir); saveErr != nil {
		t.Fatal(saveErr)
	}
	res2, err := scanner.ScanRepo(t.Context(), dir, pol)
	if err != nil {
		t.Fatal(err)
	}
	if res2.FeedbackMuted != 1 || len(res2.ActiveFindings) != len(res.ActiveFindings)-1 {
		t.Fatalf("expected feedback ledger to mute 1 finding; muted=%d before=%d after=%d",
			res2.FeedbackMuted, len(res.ActiveFindings), len(res2.ActiveFindings))
	}
}

func writeFile(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func makeSelfSignedRSA(t *testing.T, bits int) []byte {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return signSelfCert(t, &priv.PublicKey, priv)
}

func makeSelfSignedP384(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signSelfCert(t, &priv.PublicKey, priv)
}

func signSelfCert(t *testing.T, pub, priv any) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.internal"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
