package scanner_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestScanRepoPolyglotAndCrossFileCompat(t *testing.T) {
	t.Parallel()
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

func TestOpenSSH106CrossFileCompatAndDirectives(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("dockerfile_openssh_pre106_vs_sshd_106_triggers_compat", func(t *testing.T) {
		files := map[string][]byte{
			"Dockerfile": []byte("FROM alpine:3.22\nRUN apk add --no-cache openssh=9.9_p2-r0\n"),
			"sshd_config": []byte(
				"KexAlgorithms mlkem768x25519-sha256\n" +
					"HostKeyAlgorithms ssh-mldsa44-ed25519\n" +
					"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519\n" +
					"WarnWeakCrypto yes\n",
			),
		}
		res := scanner.EvaluateFiles("test-xfile", files, pol, nil, time.Now().UTC())
		if len(res.ActiveFindings) != 1 || res.ActiveFindings[0].RuleID != policy.RuleCompatMismatch {
			t.Fatalf("expected 1 LATIS-COMPAT-001 finding, got %+v", res.ActiveFindings)
		}
	})

	t.Run("dockerfile_openssh_106_clears_compat", func(t *testing.T) {
		files := map[string][]byte{
			"Dockerfile": []byte("FROM alpine:3.22\nRUN apk add --no-cache openssh=10.6_p2-r0\n"),
			"sshd_config": []byte(
				"KexAlgorithms mlkem768x25519-sha256\n" +
					"HostKeyAlgorithms ssh-mldsa44-ed25519\n" +
					"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519\n" +
					"WarnWeakCrypto yes\n",
			),
		}
		res := scanner.EvaluateFiles("test-xfile-ok", files, pol, nil, time.Now().UTC())
		if len(res.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings when OpenSSH >= 10.6 pinned, got %+v", res.ActiveFindings)
		}
	})

	t.Run("client_ssh_config_warnweakcrypto_yes_does_not_require_106", func(t *testing.T) {
		files := map[string][]byte{
			"Dockerfile": []byte("FROM alpine:3.22\nRUN apk add --no-cache openssh-client=10.2_p1-r0\n"),
			"ssh_config": []byte("Host *\n    WarnWeakCrypto yes\n"),
		}
		res := scanner.EvaluateFiles("test-client-warnweak", files, pol, nil, time.Now().UTC())
		if len(res.ActiveFindings) != 0 {
			t.Fatalf("client-side WarnWeakCrypto yes (OpenSSH 10.1+) must not trigger 10.6 compat error, got %+v", res.ActiveFindings)
		}
	})

	t.Run("included_sshd_dropin_propagates_need_openssh106", func(t *testing.T) {
		files := map[string][]byte{
			"Dockerfile":                []byte("FROM debian:bookworm\nRUN apt-get install -y openssh-server=1:10.2p1-1\n"),
			"sshd_config":               []byte("KexAlgorithms mlkem768x25519-sha256\nInclude sshd_config.d/*.conf\n"),
			"sshd_config.d/10-pqc.conf": []byte("HostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\nWarnWeakCrypto yes\n"),
		}
		res := scanner.EvaluateFiles("test-include-xfile", files, pol, nil, time.Now().UTC())
		sawCompat := false
		for _, f := range res.ActiveFindings {
			if f.RuleID == policy.RuleCompatMismatch {
				sawCompat = true
			}
		}
		if !sawCompat {
			t.Fatalf("expected LATIS-COMPAT-001 from included sshd_config.d drop-in using WarnWeakCrypto, got %+v", res.ActiveFindings)
		}
	})

	t.Run("scoped_host_block_warnweakcrypto_no_is_detected", func(t *testing.T) {
		files := map[string][]byte{
			"ssh_config": []byte("Host bastion\n    WarnWeakCrypto yes\nHost *\n    WarnWeakCrypto no\n"),
		}
		res := scanner.EvaluateFiles("test-scoped-host", files, pol, nil, time.Now().UTC())
		if len(res.ActiveFindings) != 1 || res.ActiveFindings[0].Line != 4 {
			t.Fatalf("expected WarnWeakCrypto no finding at ssh_config:4 after Host bastion, got %+v", res.ActiveFindings)
		}
	})

	t.Run("scoped_host_kexalgorithms_and_negated_wildcard_and_include", func(t *testing.T) {
		// 1. Scoped Host bastion KexAlgorithms must not shadow Host * classical KEX.
		res1 := scanner.EvaluateFiles("test-kex-scoped-first", map[string][]byte{
			"ssh_config": []byte("Host bastion\n    KexAlgorithms mlkem768x25519-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n"),
		}, pol, nil, time.Now().UTC())
		if len(res1.ActiveFindings) != 1 || res1.ActiveFindings[0].RuleID != policy.RuleSSHKEX || res1.ActiveFindings[0].Line != 4 {
			t.Fatalf("expected classical KEX finding at line 4 after Host bastion, got %+v", res1.ActiveFindings)
		}

		// 2. Scoped Host legacy classical KEX after Host * PQC KEX must be flagged.
		res2 := scanner.EvaluateFiles("test-kex-scoped-after", map[string][]byte{
			"ssh_config": []byte("Host *\n    KexAlgorithms mlkem768x25519-sha256\nHost legacy\n    KexAlgorithms curve25519-sha256\n"),
		}, pol, nil, time.Now().UTC())
		if len(res2.ActiveFindings) != 1 || res2.ActiveFindings[0].RuleID != policy.RuleSSHKEX || res2.ActiveFindings[0].Line != 4 {
			t.Fatalf("expected classical KEX finding at Host legacy line 4, got %+v", res2.ActiveFindings)
		}

		// 3. Negated wildcard `Host * !legacy.example.com` is scoped, not global.
		res3 := scanner.EvaluateFiles("test-host-negated", map[string][]byte{
			"ssh_config": []byte(
				"Host * !legacy.example.com\n" +
					"    HostKeyAlgorithms ssh-mldsa44-ed25519\n" +
					"    WarnWeakCrypto yes\n" +
					"Host *\n" +
					"    HostKeyAlgorithms ssh-rsa\n" +
					"    WarnWeakCrypto no\n",
			),
		}, pol, nil, time.Now().UTC())
		if len(res3.ActiveFindings) != 2 {
			t.Fatalf("expected 2 findings in Host * after negated `Host * !legacy.example.com`, got %+v", res3.ActiveFindings)
		}

		// 4. Conditional Include under `Host bastion` stays scoped even if included file uses `Host *`.
		res4 := scanner.EvaluateFiles("test-conditional-include", map[string][]byte{
			"ssh_config": []byte(
				"Host bastion\n" +
					"    Include ssh_config.d/bastion.conf\n" +
					"Host *\n" +
					"    HostKeyAlgorithms ssh-rsa\n" +
					"    WarnWeakCrypto no\n",
			),
			"ssh_config.d/bastion.conf": []byte(
				"Host *\n" +
					"    HostKeyAlgorithms ssh-mldsa44-ed25519\n" +
					"    WarnWeakCrypto yes\n",
			),
		}, pol, nil, time.Now().UTC())
		if len(res4.ActiveFindings) != 2 {
			t.Fatalf("expected 2 findings in Host * after conditional Include under Host bastion, got %+v", res4.ActiveFindings)
		}
	})

	t.Run("dockerfile_openssh_krb5_rpm_epoch_and_colon_tag_pins", func(t *testing.T) {
		sshd106 := []byte(
			"KexAlgorithms mlkem768x25519-sha256\n" +
				"HostKeyAlgorithms ssh-mldsa44-ed25519\n" +
				"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519\n" +
				"WarnWeakCrypto yes\n",
		)
		for _, tc := range []struct {
			name       string
			dockerfile string
		}{
			{"alpine_krb5_subpkg", "FROM alpine:3.22\nRUN apk add --no-cache openssh-server-krb5=9.9_p2-r0\n"},
			{"rpm_epoch_pin", "FROM fedora:41\nRUN dnf install -y openssh-server-0:9.9p1-5.fc41\n"},
			{"colon_tag_pin", "FROM ghcr.io/example/openssh-server:9.9\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				res := scanner.EvaluateFiles("test-"+tc.name, map[string][]byte{
					"Dockerfile":  []byte(tc.dockerfile),
					"sshd_config": sshd106,
				}, pol, nil, time.Now().UTC())
				if len(res.ActiveFindings) != 1 || res.ActiveFindings[0].RuleID != policy.RuleCompatMismatch {
					t.Fatalf("%s expected 1 LATIS-COMPAT-001 finding, got %+v", tc.name, res.ActiveFindings)
				}
			})
		}
	})
}

func TestVerifyFileRemediationWarnWeakCryptoAliasesAndKEXDowngrade(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	base := []byte("KexAlgorithms mlkem768x25519-sha256\nWarnWeakCrypto no\n")
	rules := []model.RuleID{policy.RuleSSHKEX}

	for _, alias := range []string{"no-pq-kex", "false", "NO-PQ-KEX", "FALSE"} {
		t.Run("rejects_warnweakcrypto_alias_"+alias, func(t *testing.T) {
			head := []byte("KexAlgorithms mlkem768x25519-sha256\nWarnWeakCrypto " + alias + "\n")
			if msg := scanner.VerifyFileRemediation("sshd_config", base, head, rules, hybrid); msg == "" {
				t.Fatalf("expected VerifyFileRemediation to reject WarnWeakCrypto %s", alias)
			}
		})
	}

	for _, pol := range []policy.Policy{hybrid, cnsa} {
		t.Run("rejects_classical_kex_downgrade_"+string(pol.Profile), func(t *testing.T) {
			head := []byte("KexAlgorithms curve25519-sha256\n")
			if msg := scanner.VerifyFileRemediation("sshd_config", base, head, rules, pol); msg == "" {
				t.Fatalf("expected VerifyFileRemediation under %s to reject classical KEX downgrade from WarnWeakCrypto base", pol.Profile)
			}
		})
	}

	t.Run("rejects_stripping_compliant_auth_when_remediating_warnweakcrypto_without_kex", func(t *testing.T) {
		authBase := []byte(
			"HostKeyAlgorithms ssh-mldsa44-ed25519\n" +
				"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519\n" +
				"WarnWeakCrypto no\n",
		)
		strippedHead := []byte("Port 22\n")
		if msg := scanner.VerifyFileRemediation("sshd_config", authBase, strippedHead, rules, hybrid); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject stripping compliant SSH auth directives down to Port 22")
		}
		validHead := []byte(
			"HostKeyAlgorithms ssh-mldsa44-ed25519\n" +
				"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519\n" +
				"WarnWeakCrypto yes\n",
		)
		if msg := scanner.VerifyFileRemediation("sshd_config", authBase, validHead, rules, hybrid); msg != "" {
			t.Fatalf("expected valid WarnWeakCrypto fix preserving auth posture to pass, got %q", msg)
		}
	})

	t.Run("requires_mlkem_when_base_had_include_and_warnweakcrypto_no", func(t *testing.T) {
		incBase := []byte("Include sshd_config.d/*.conf\nWarnWeakCrypto no\n")
		noKexHead := []byte("Port 22\nWarnWeakCrypto yes\n")
		if msg := scanner.VerifyFileRemediation("sshd_config", incBase, noKexHead, rules, hybrid); msg == "" {
			t.Fatal("expected VerifyFileRemediation to require explicit ML-KEM KEX when base had Include + WarnWeakCrypto no")
		}
	})
}

func TestPackHardeningIsolationAndAuditScope(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	writeFile(t, dir, "pkg/clean.go", "package clean\n\nfunc Identity(x int) int { return x }\n")
	writeFile(t, dir, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	writeFile(t, dir, "nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	writeFile(t, dir, "deploy/Dockerfile", "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n")
	writeFile(t, dir, "etc/ssh/sshd_config", "KexAlgorithms curve25519-sha256\nHostKeyAlgorithms ssh-rsa\n")
	writeFile(t, dir, "infra/alb.tf", "resource \"aws_lb_listener\" \"https\" {\n  protocol = \"HTTPS\"\n  port = 443\n}\n")
	writeFile(t, dir, "certs/legacy.pem", string(makeSelfSignedRSA(t, 2048)))

	pqcPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pqcRes, err := scanner.ScanRepoWithOptions(t.Context(), dir, pqcPol, scanner.ScanOptions{
		SaveAuditState: true,
	})
	if err != nil {
		t.Fatalf("PQC scan: %v", err)
	}
	if invErr := pqcRes.ValidateInvariants(); invErr != nil {
		t.Fatalf("PQC scan invariants: %v", invErr)
	}
	if pqcRes.Pack != model.PackPQC {
		t.Fatalf("PQC scan Pack = %q, want %q", pqcRes.Pack, model.PackPQC)
	}
	if len(pqcRes.ActiveFindings) == 0 || pqcRes.CertsInspected != 1 || len(pqcRes.Assets) == 0 {
		t.Fatalf("expected PQC findings, certs, and assets on vulnerable repo; got findings=%d certs=%d assets=%d",
			len(pqcRes.ActiveFindings), pqcRes.CertsInspected, len(pqcRes.Assets))
	}

	hardPol := pqcPol
	hardPol.Pack = model.PackHardening
	hardRes, err := scanner.ScanRepoWithOptions(t.Context(), dir, hardPol, scanner.ScanOptions{
		UseAuditState: true,
	})
	if err != nil {
		t.Fatalf("hardening scan: %v", err)
	}
	if invErr := hardRes.ValidateInvariants(); invErr != nil {
		t.Fatalf("hardening scan invariants: %v", invErr)
	}
	if hardRes.Pack != model.PackHardening {
		t.Fatalf("hardening scan Pack = %q, want %q", hardRes.Pack, model.PackHardening)
	}
	if len(hardRes.ActiveFindings) != 0 {
		t.Fatalf("expected zero PQC findings under PackHardening, got %+v", hardRes.ActiveFindings)
	}
	if hardRes.CertsInspected != 0 || len(hardRes.Assets) != 0 {
		t.Fatalf("expected zero PQC certs/assets under PackHardening, got certs=%d assets=%d",
			hardRes.CertsInspected, len(hardRes.Assets))
	}
	if hardRes.AuditSkipped != 0 {
		t.Fatalf("expected PQC audit-state entries not to cause skips under PackHardening, got AuditSkipped=%d", hardRes.AuditSkipped)
	}

	// Verify PQC follow-up scan still hits its own clean-file cache.
	pqcCached, err := scanner.ScanRepoWithOptions(t.Context(), dir, pqcPol, scanner.ScanOptions{
		UseAuditState: true,
	})
	if err != nil {
		t.Fatalf("cached PQC scan: %v", err)
	}
	if pqcCached.AuditSkipped != 1 {
		t.Fatalf("expected 1 skipped clean file (pkg/clean.go) on cached PQC scan, got %d", pqcCached.AuditSkipped)
	}

	// Verify PackAll runs PQC scanners and does not collide with PQC-only audit-state cache.
	allPol := pqcPol
	allPol.Pack = model.PackAll
	allRes, err := scanner.ScanRepoWithOptions(t.Context(), dir, allPol, scanner.ScanOptions{
		UseAuditState: true,
	})
	if err != nil {
		t.Fatalf("all-pack scan: %v", err)
	}
	if allRes.Pack != model.PackAll {
		t.Fatalf("all-pack scan Pack = %q, want %q", allRes.Pack, model.PackAll)
	}
	if allRes.AuditSkipped != 0 {
		t.Fatalf("expected PQC audit-state entries not to cause skips under PackAll, got AuditSkipped=%d", allRes.AuditSkipped)
	}
	var pqcIDs []model.Fingerprint
	images := 0
	for _, f := range allRes.ActiveFindings {
		if f.RuleID == policy.RuleSupplyChainUnpinnedImage && f.File == "deploy/Dockerfile" && f.Line == 1 {
			images++
			continue
		}
		pqcIDs = append(pqcIDs, f.Fingerprint)
	}
	if images != 1 || !slices.EqualFunc(pqcIDs, pqcRes.ActiveFindings, func(id model.Fingerprint, f model.Finding) bool { return id == f.Fingerprint }) {
		t.Fatalf("expected the PQC scan plus one unpinned Dockerfile image, got %+v", allRes.ActiveFindings)
	}
}

func TestScanRepoCountsOversizedScannableFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	write("pkg/small.go", "package pkg\nfunc Ok() {}\n")
	// Over 2 MiB scannable Go file -> must be counted in SizeSkipped.
	write("pkg/huge.go", "package pkg\n// "+strings.Repeat("a", 2*1024*1024+16)+"\n")
	// Over 2 MiB non-scannable binary blob -> must NOT be counted in SizeSkipped.
	write("assets/blob.bin", strings.Repeat("b", 2*1024*1024+16))

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	res, err := scanner.ScanRepoWithOptions(t.Context(), dir, pol, scanner.ScanOptions{})
	if err != nil {
		t.Fatalf("ScanRepoWithOptions: %v", err)
	}
	if res.FilesScanned != 1 {
		t.Fatalf("FilesScanned = %d, want 1", res.FilesScanned)
	}
	if res.SizeSkipped != 1 || !slices.Equal(res.SizeSkippedFiles, []string{"pkg/huge.go"}) {
		t.Fatalf("SizeSkipped = %d (%v), want 1 ([pkg/huge.go])", res.SizeSkipped, res.SizeSkippedFiles)
	}

	// Over 10 oversized scannable files -> SizeSkipped counts all while SizeSkippedFiles caps at 10 sorted paths.
	for i := 1; i <= 11; i++ {
		write(fmt.Sprintf("pkg/extra_%02d.go", i), "package pkg\n// "+strings.Repeat("x", scanner.MaxFileBytes+8)+"\n")
	}
	resMany, err := scanner.ScanRepoWithOptions(t.Context(), dir, pol, scanner.ScanOptions{})
	if err != nil {
		t.Fatalf("ScanRepoWithOptions(many oversized): %v", err)
	}
	if invErr := resMany.ValidateInvariants(); invErr != nil {
		t.Fatalf("ValidateInvariants(many oversized): %v", invErr)
	}
	if resMany.SizeSkipped != 12 || len(resMany.SizeSkippedFiles) != model.MaxDisclosedPaths {
		t.Fatalf("expected SizeSkipped=12 and 10 capped paths, got %d (%v)", resMany.SizeSkipped, resMany.SizeSkippedFiles)
	}
}

func TestScanRepoSkipsNamedPipeFIFOImmediately(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mkfifo not applicable on Windows")
	}
	mkfifoBin, err := exec.LookPath("mkfifo")
	if err != nil {
		t.Fatalf("mkfifo utility required on Unix test host: %v", err)
	}

	dir := t.TempDir()
	writeFile(t, dir, "nginx/site.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	fifoPath := filepath.Join(dir, "hanging.conf")
	if out, mkErr := exec.CommandContext(t.Context(), mkfifoBin, fifoPath).CombinedOutput(); mkErr != nil {
		t.Fatalf("mkfifo %s: %v (%s)", fifoPath, mkErr, out)
	}
	info, err := os.Lstat(fifoPath)
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("expected named pipe at %s, got info=%v err=%v", fifoPath, info, err)
	}

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}

	type scanOutcome struct {
		res *model.ScanResult
		err error
	}
	done := make(chan scanOutcome, 1)
	go func() {
		r, sErr := scanner.ScanRepo(t.Context(), dir, pol)
		done <- scanOutcome{res: r, err: sErr}
	}()

	select {
	case out := <-done:
		if out.err != nil {
			t.Fatalf("ScanRepo with FIFO: %v", out.err)
		}
		if invErr := out.res.ValidateInvariants(); invErr != nil {
			t.Fatalf("ValidateInvariants: %v", invErr)
		}
		if out.res.NonRegularSkipped != 1 {
			t.Fatalf("NonRegularSkipped = %d, want 1", out.res.NonRegularSkipped)
		}
		if out.res.FilesScanned != 1 {
			t.Fatalf("FilesScanned = %d, want 1", out.res.FilesScanned)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ScanRepo blocked opening a writerless named pipe FIFO")
	}
}

func TestScanRepoDisclosesUnparseableOpenAPISpecs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "openapi.json", `{"openapi": "3.0.3", "paths": { broken`)
	writeFile(t, dir, "api/service.yaml", "openapi: \"3.0.3\"\npaths:\n  /orders: [unclosed\n")
	// Unrelated broken package.json must not be misclassified as an OpenAPI parse error.
	writeFile(t, dir, "package.json", `{"name": "demo", "dependencies": {"openapi": "3.0.0"}, broken`)

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackHardening

	res, err := scanner.ScanRepo(t.Context(), dir, pol)
	if err != nil {
		t.Fatalf("ScanRepo(hardening): %v", err)
	}
	if invErr := res.ValidateInvariants(); invErr != nil {
		t.Fatalf("ValidateInvariants: %v", invErr)
	}
	if res.ParseErrors != 2 || !slices.Equal(res.ParseErrorFiles, []string{"api/service.yaml", "openapi.json"}) {
		t.Fatalf("expected ParseErrors=2 ([api/service.yaml openapi.json]), got %d (%v)", res.ParseErrors, res.ParseErrorFiles)
	}
	if len(res.ActiveFindings) != 2 {
		t.Fatalf("expected 2 LATIS-HARD-003 findings for broken OpenAPI specs, got %+v", res.ActiveFindings)
	}
	for _, f := range res.ActiveFindings {
		if f.RuleID != policy.RuleHardeningAPISchema || f.Severity != model.SeverityError {
			t.Fatalf("unexpected OpenAPI parse-error finding: %+v", f)
		}
	}
}

func TestScanRepoSaveAuditStatePreservesConcurrentHumanTriage(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "nginx/legacy.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	for i := range 30 {
		writeFile(t, dir, fmt.Sprintf("pkg/clean_%02d.go", i), fmt.Sprintf("package pkg\nfunc Clean%02d() int { return %d }\n", i, i))
	}

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	initial, err := scanner.ScanRepoWithOptions(t.Context(), dir, pol, scanner.ScanOptions{
		SaveAuditState: true,
	})
	if err != nil {
		t.Fatalf("initial scan: %v", err)
	}
	if len(initial.ActiveFindings) == 0 {
		t.Fatal("expected at least one finding in nginx/legacy.conf")
	}
	targetFP := initial.ActiveFindings[0].Fingerprint

	// Interleave concurrent ScanRepoWithOptions(SaveAuditState=true) scans and
	// policy.UpdateAuditState human triage writes (simulating `latis audit set
	// --status rejected --evidence human`) to ensure no lost updates or corrupt JSON.
	const (
		scanWorkers   = 3
		scansPerGroup = 6
		humanUpdates  = 20
	)
	start := make(chan struct{})
	errCh := make(chan error, scanWorkers+1)
	var scanWG sync.WaitGroup
	for range scanWorkers {
		scanWG.Add(1)
		go func() {
			defer scanWG.Done()
			<-start
			for range scansPerGroup {
				if _, sErr := scanner.ScanRepoWithOptions(t.Context(), dir, pol, scanner.ScanOptions{
					UseAuditState:  true,
					SaveAuditState: true,
				}); sErr != nil {
					errCh <- fmt.Errorf("concurrent ScanRepoWithOptions: %w", sErr)
					return
				}
			}
		}()
	}

	var triageWG sync.WaitGroup
	triageWG.Add(1)
	go func() {
		defer triageWG.Done()
		<-start
		for i := range humanUpdates {
			idx := i
			if _, uErr := policy.UpdateAuditState(dir, func(l *policy.AuditStateLedger) error {
				if upErr := l.UpsertFinding(policy.AuditFindingRecord{
					Fingerprint:    targetFP,
					Status:         model.AuditRejected,
					EvidenceSource: model.EvidenceHuman,
					Reason:         "human triage rejected fixture",
				}); upErr != nil {
					return upErr
				}
				return l.UpsertFinding(policy.AuditFindingRecord{
					Fingerprint:    model.Fingerprint(fmt.Sprintf("latis-human-triage-%02d", idx)),
					RuleID:         policy.RuleTLSKEX,
					File:           "nginx/legacy.conf",
					Status:         model.AuditRejected,
					EvidenceSource: model.EvidenceHuman,
					Reason:         fmt.Sprintf("human triage record %02d", idx),
				})
			}); uErr != nil {
				errCh <- fmt.Errorf("concurrent UpdateAuditState #%d: %w", idx, uErr)
				return
			}
		}
	}()

	close(start)
	scanWG.Wait()
	triageWG.Wait()
	close(errCh)
	for runErr := range errCh {
		t.Fatal(runErr)
	}

	// Best-effort mid-scan interleaving (alongside the concurrent loop above): hold
	// the ledger lock inside UpdateAuditState while a fresh ScanRepoWithOptions starts.
	inLock := make(chan struct{})
	releaseLock := make(chan struct{})
	var lockErr error
	var lockWG sync.WaitGroup
	lockWG.Add(1)
	go func() {
		defer lockWG.Done()
		_, lockErr = policy.UpdateAuditState(dir, func(l *policy.AuditStateLedger) error {
			close(inLock)
			<-releaseLock
			return l.UpsertFinding(policy.AuditFindingRecord{
				Fingerprint:    "latis-midscan-human-rejection",
				RuleID:         policy.RuleTLSKEX,
				File:           "nginx/legacy.conf",
				Status:         model.AuditRejected,
				EvidenceSource: model.EvidenceHuman,
				Reason:         "mid-scan human triage",
			})
		})
	}()
	<-inLock

	scanDone := make(chan error, 1)
	go func() {
		_, sErr := scanner.ScanRepoWithOptions(t.Context(), dir, pol, scanner.ScanOptions{
			UseAuditState:  true,
			SaveAuditState: true,
		})
		scanDone <- sErr
	}()
	// Release the lock after giving the scan goroutine a moment to enter LoadAuditState + walk.
	time.Sleep(15 * time.Millisecond)
	close(releaseLock)
	lockWG.Wait()
	if lockErr != nil {
		t.Fatalf("mid-scan UpdateAuditState: %v", lockErr)
	}
	if sErr := <-scanDone; sErr != nil {
		t.Fatalf("mid-scan ScanRepoWithOptions: %v", sErr)
	}

	finalLedger, err := policy.LoadAuditState(dir)
	if err != nil {
		t.Fatalf("LoadAuditState after concurrent updates: %v", err)
	}
	rec, ok := finalLedger.LookupFinding(targetFP)
	if !ok {
		t.Fatalf("expected target fingerprint %s in final audit-state.json", targetFP)
	}
	if rec.Status != model.AuditRejected || rec.EvidenceSource != model.EvidenceHuman || rec.Reason != "human triage rejected fixture" {
		t.Fatalf("human triage record was overwritten or lost: %+v", rec)
	}
	for i := range humanUpdates {
		fp := model.Fingerprint(fmt.Sprintf("latis-human-triage-%02d", i))
		if _, exists := finalLedger.LookupFinding(fp); !exists {
			t.Fatalf("lost concurrent human triage update %s in final audit-state.json", fp)
		}
	}
	midRec, ok := finalLedger.LookupFinding("latis-midscan-human-rejection")
	if !ok || midRec.Status != model.AuditRejected || midRec.EvidenceSource != model.EvidenceHuman {
		t.Fatalf("lost mid-scan human rejection record: ok=%v rec=%+v", ok, midRec)
	}
	if _, ok := finalLedger.Files["nginx/legacy.conf"]; !ok {
		t.Fatalf("expected nginx/legacy.conf file coverage record preserved in final audit-state.json")
	}
}

func TestScannerNonCompliantPostureForHardeningAndAgentSec(t *testing.T) {
	t.Parallel()

	polAll, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	polAll.Pack = model.PackAll

	files := map[string][]byte{
		"nginx/legacy.conf": []byte("http {\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2;\n    ssl_ecdh_curve prime256v1;\n    location / {\n      proxy_pass http://127.0.0.1:8080;\n    }\n  }\n}\n"),
		"infra/sg.tf":       []byte("resource \"aws_security_group\" \"open\" {\n  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n"),
		"api/openapi.yaml":  []byte("openapi: 3.0.3\ninfo:\n  title: Demo\n  version: \"1.0\"\nservers:\n  - url: http://api.example.com\npaths:\n  /items:\n    post:\n      responses:\n        '200':\n          description: ok\n"),
		".mcp.json":         []byte(`{"mcpServers":{"remote":{"url":"http://mcp.example.com/sse"}}}` + "\n"),
	}

	res := scanner.EvaluateFiles("repo", files, polAll, nil, time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC))
	if err := res.ValidateInvariants(); err != nil {
		t.Fatalf("ValidateInvariants: %v", err)
	}

	rulePack := map[model.RuleID]model.PackID{}
	for _, r := range policy.Rules() {
		rulePack[r.ID] = r.Pack
	}

	var sawPQC, sawHardening, sawAgentSec bool
	for _, f := range res.ActiveFindings {
		switch rulePack[f.RuleID] {
		case model.PackPQC:
			sawPQC = true
			if !f.Posture.IsCryptoPosture() {
				t.Errorf("PQC finding %s (%s) has non-crypto posture %q", f.RuleID, f.File, f.Posture)
			}
		case model.PackHardening:
			sawHardening = true
			if f.Posture != model.PostureNonCompliant {
				t.Errorf("hardening finding %s (%s) has Posture=%q, want %q", f.RuleID, f.File, f.Posture, model.PostureNonCompliant)
			}
		case model.PackAgentSec:
			sawAgentSec = true
			if f.Posture != model.PostureNonCompliant {
				t.Errorf("agent-sec finding %s (%s) has Posture=%q, want %q", f.RuleID, f.File, f.Posture, model.PostureNonCompliant)
			}
		default:
			t.Errorf("unexpected rule pack %q for %s", rulePack[f.RuleID], f.RuleID)
		}
	}
	if !sawPQC || !sawHardening || !sawAgentSec {
		t.Fatalf("expected findings across all three packs (pqc=%v hardening=%v agent-sec=%v), got %+v",
			sawPQC, sawHardening, sawAgentSec, res.ActiveFindings)
	}
}

func TestSSHRemediationAndGrammarUnderStrictCNSAPolicy(t *testing.T) {
	t.Parallel()

	cnsa, err := policy.Default(string(policy.ProfileCNSA20))
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatal(err)
	}

	sshCfg := strings.Join([]string{
		"KexAlgorithms curve25519-sha256",
		"HostKeyAlgorithms ssh-mldsa44-ed25519",
		"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519",
		"",
	}, "\n")

	resCNSA := scanner.EvaluateFiles("repo", map[string][]byte{"ssh/sshd_config": []byte(sshCfg)}, cnsa, nil, time.Now().UTC())
	if len(resCNSA.ActiveFindings) != 3 {
		t.Fatalf("expected 3 SSH findings under cnsa-2.0, got %+v", resCNSA.ActiveFindings)
	}

	for _, f := range resCNSA.ActiveFindings {
		for _, forbidden := range []string{"stopgap", "ecdsa-sha2-nistp384", "3072-bit RSA", "sntrup761", "ssh-mldsa44-ed25519", "permits SSH-ML-DSA is NIST level"} {
			if strings.Contains(f.Remediation, forbidden) || strings.Contains(f.Message, forbidden) {
				t.Errorf("cnsa-2.0 SSH finding %s contained forbidden text %q:\nmsg=%q\nrem=%q", f.RuleID, forbidden, f.Message, f.Remediation)
			}
		}
		switch f.RuleID {
		case policy.RuleSSHKEX:
			if !strings.Contains(f.Remediation, "mlkem768x25519-sha256") {
				t.Errorf("cnsa-2.0 LATIS-SSH-001 remediation %q missing mlkem768x25519-sha256", f.Remediation)
			}
		case policy.RuleSSHAuth:
			if !strings.Contains(f.Message, "uses SSH-ML-DSA (NIST level 2 < cnsa-2.0 level 5)") {
				t.Errorf("cnsa-2.0 LATIS-SSH-002 message = %q, want 'uses SSH-ML-DSA (NIST level 2 < cnsa-2.0 level 5)'", f.Message)
			}
			if !strings.Contains(f.Remediation, "ssh-mldsa87-p384") {
				t.Errorf("cnsa-2.0 LATIS-SSH-002 remediation %q missing ssh-mldsa87-p384", f.Remediation)
			}
		}
	}

	// Default nsa-hybrid-2026 preserves classical stopgap / sntrup transition guidance.
	legacySSH := "KexAlgorithms curve25519-sha256\nHostKeyAlgorithms ssh-rsa\nPubkeyAcceptedAlgorithms ssh-rsa\n"
	resHybrid := scanner.EvaluateFiles("repo", map[string][]byte{"ssh/sshd_config": []byte(legacySSH)}, hybrid, nil, time.Now().UTC())
	if len(resHybrid.ActiveFindings) != 3 {
		t.Fatalf("expected 3 SSH findings under nsa-hybrid-2026, got %+v", resHybrid.ActiveFindings)
	}
	if !strings.Contains(resHybrid.ActiveFindings[0].Remediation, "sntrup761x25519-sha512") {
		t.Errorf("expected nsa-hybrid-2026 LATIS-SSH-001 remediation to preserve transition hint, got %q", resHybrid.ActiveFindings[0].Remediation)
	}
}

func TestScannerExcludesTestFileAssetsUnlessFlagged(t *testing.T) {
	t.Parallel()

	files := map[string][]byte{
		"nginx/prod.conf":          []byte("server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n"),
		"tests/legacy_test.py":     []byte("def test_jwt():\n    jwt.encode({}, key, algorithm=\"ES256\")\n"),
		"pkg/auth/fixture_test.go": []byte("package auth\nimport \"crypto/tls\"\nfunc f() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }\n"),
	}

	polDefault, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	resDefault := scanner.EvaluateFiles("repo", files, polDefault, nil, time.Now().UTC())
	if err := resDefault.ValidateInvariants(); err != nil {
		t.Fatalf("ValidateInvariants(default): %v", err)
	}
	for _, a := range resDefault.Assets {
		if scanner.IsTestPath(a.File) || a.IsTest {
			t.Fatalf("expected test-file asset excluded when FlagTestFiles=false, got %+v", a)
		}
	}
	if len(resDefault.Assets) == 0 {
		t.Fatal("expected production nginx assets to remain present")
	}

	polWithTests := polDefault
	polWithTests.FlagTestFiles = true
	resWithTests := scanner.EvaluateFiles("repo", files, polWithTests, nil, time.Now().UTC())
	if err := resWithTests.ValidateInvariants(); err != nil {
		t.Fatalf("ValidateInvariants(with tests): %v", err)
	}
	var sawProdAsset, sawTestAsset bool
	for _, a := range resWithTests.Assets {
		if scanner.IsTestPath(a.File) {
			sawTestAsset = true
			if !a.IsTest {
				t.Errorf("expected test-file asset %+v to have IsTest=true", a)
			}
		} else {
			sawProdAsset = true
			if a.IsTest {
				t.Errorf("expected production asset %+v to have IsTest=false", a)
			}
		}
	}
	if !sawProdAsset || !sawTestAsset {
		t.Fatalf("expected both prod and test assets when FlagTestFiles=true (prod=%v test=%v), got %+v",
			sawProdAsset, sawTestAsset, resWithTests.Assets)
	}
}

func TestScannerExpiredWaiversDirtyCheckoutAndAuditProvenance(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ctx := t.Context()

	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@latis.sh",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@latis.sh",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}

	mustGit("init", "-b", "main")
	writeFile(t, dir, ".gitignore", ".latis/\n")
	writeFile(t, dir, "pkg/clean.go", "package clean\n\nfunc Ready() bool { return true }\n")
	writeFile(t, dir, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	writeFile(t, dir, ".mcp.json", `{"mcpServers":{"remote":{"url":"http://mcp.example.com/sse"}}}`+"\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "initial commit")

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}

	// Clean working tree scan.
	cleanScan, err := scanner.ScanRepo(ctx, dir, pol)
	if err != nil {
		t.Fatalf("ScanRepo(clean): %v", err)
	}
	if cleanScan.CommitSHA == "" || cleanScan.WorkingTreeDirty {
		t.Fatalf("expected non-empty CommitSHA and WorkingTreeDirty=false on clean checkout, got sha=%q dirty=%v",
			cleanScan.CommitSHA, cleanScan.WorkingTreeDirty)
	}
	if len(cleanScan.ActiveFindings) < 2 {
		t.Fatalf("expected >= 2 PQC findings on nginx/legacy.conf, got %+v", cleanScan.ActiveFindings)
	}

	expiredTarget := cleanScan.ActiveFindings[0].Fingerprint
	manualTarget := cleanScan.ActiveFindings[1].Fingerprint

	// Configure an expired waiver on expiredTarget and a manual assertion on manualTarget.
	if _, fbErr := policy.UpdateFeedback(dir, func(l *policy.FeedbackLedger) error {
		return l.Upsert(policy.FeedbackEntry{
			Fingerprint: expiredTarget,
			RuleID:      cleanScan.ActiveFindings[0].RuleID,
			File:        cleanScan.ActiveFindings[0].File,
			Status:      model.FeedbackFalsePos,
			Reason:      "temporary legacy waiver",
			ExpiresAt:   "2025-01-15",
		})
	}); fbErr != nil {
		t.Fatal(fbErr)
	}
	if _, audErr := policy.UpdateAuditState(dir, func(l *policy.AuditStateLedger) error {
		return l.UpsertFinding(policy.AuditFindingRecord{
			Fingerprint:       manualTarget,
			RuleID:            cleanScan.ActiveFindings[1].RuleID,
			File:              cleanScan.ActiveFindings[1].File,
			Status:            model.AuditConfirmed,
			EvidenceSource:    model.EvidenceRuntime,
			ManualAssertion:   true,
			EvidenceCommitSHA: cleanScan.CommitSHA,
			Reason:            "operator verified config",
		})
	}); audErr != nil {
		t.Fatal(audErr)
	}

	// Multi-pack audit cleanliness: scan agent-sec first, then PQC, with SaveAuditState=true.
	polAgent := pol
	polAgent.Pack = model.PackAgentSec
	if _, agentErr := scanner.ScanRepoWithOptions(ctx, dir, polAgent, scanner.ScanOptions{SaveAuditState: true}); agentErr != nil {
		t.Fatalf("ScanRepoWithOptions(agent-sec): %v", agentErr)
	}

	// Dirty the working tree with an uncommitted change before running PQC scan.
	writeFile(t, dir, "pkg/uncommitted.go", "package clean\n")

	dirtyScan, err := scanner.ScanRepoWithOptions(ctx, dir, pol, scanner.ScanOptions{
		UseAuditState:  true,
		SaveAuditState: true,
	})
	if err != nil {
		t.Fatalf("ScanRepoWithOptions(pqc): %v", err)
	}
	if invErr := dirtyScan.ValidateInvariants(); invErr != nil {
		t.Fatalf("ValidateInvariants: %v", invErr)
	}
	if !dirtyScan.WorkingTreeDirty {
		t.Fatal("expected WorkingTreeDirty=true after adding uncommitted file")
	}
	if dirtyScan.ExpiredWaivers != 1 {
		t.Fatalf("ExpiredWaivers = %d, want 1", dirtyScan.ExpiredWaivers)
	}

	byFP := map[model.Fingerprint]model.Finding{}
	for _, f := range dirtyScan.ActiveFindings {
		byFP[f.Fingerprint] = f
	}
	if gotExp := byFP[expiredTarget]; gotExp.ExpiredWaiverDate != "2025-01-15" {
		t.Fatalf("expected reactivated finding %s to carry ExpiredWaiverDate=\"2025-01-15\", got %+v", expiredTarget, gotExp)
	}
	gotManual := byFP[manualTarget]
	if !gotManual.ManualAssertion || gotManual.Origin != "manual" || gotManual.EvidenceCommitSHA != cleanScan.CommitSHA {
		t.Fatalf("expected manual assertion provenance carried onto Finding, got %+v", gotManual)
	}

	// Verify .mcp.json is NOT reported in clean_files even after a clean PQC scan, because its agent-sec finding remains active.
	savedLedger, err := policy.LoadAuditState(dir)
	if err != nil {
		t.Fatalf("LoadAuditState: %v", err)
	}
	sum := savedLedger.Summarize(dir)
	if recMCP, ok := savedLedger.Files[".mcp.json"]; !ok || recMCP.IsCleanAcrossScopes() {
		t.Fatalf("expected .mcp.json to remain non-clean across scopes after PQC scan, got ok=%v rec=%+v", ok, recMCP)
	}
	if sum.ManualAssertions != 1 {
		t.Fatalf("expected Summarize ManualAssertions=1, got %+v", sum)
	}
	// Only pkg/clean.go and pkg/uncommitted.go are clean across all audited scopes (nginx/legacy.conf and .mcp.json have active findings).
	if sum.CleanFiles != 2 {
		t.Fatalf("expected CleanFiles=2 (pkg/clean.go, pkg/uncommitted.go), got %+v", sum)
	}
}

func TestScanRepoGitConfigSafetyAndOversizedLedgerPreservation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ctx := t.Context()

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@latis.sh")
	runGit("config", "commit.gpgsign", "false")

	nginxPath := filepath.Join(dir, "nginx", "legacy.conf")
	if err := os.MkdirAll(filepath.Dir(nginxPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nginxPath, []byte("server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("*.conf filter=evil\n*.bin filter=a=b\n*.req filter=req\n*.proc filter=proc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sample.bin"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sample.req"), []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sample.proc"), []byte("z"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "base")

	// First scan populates .latis/audit-state.json and .latis/.ledger.lock; neither alone must mark tree dirty.
	pol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackPQC
	first, err := scanner.ScanRepoWithOptions(ctx, dir, pol, scanner.ScanOptions{SaveAuditState: true})
	if err != nil {
		t.Fatalf("first scan: %v", err)
	}
	if len(first.ActiveFindings) == 0 {
		t.Fatal("expected findings in initial scan")
	}

	// Plant hostile core.fsmonitor, filter.evil.clean, filter."a=b".clean, filter.req.required=true, and filter.proc.process.
	sentinel := filepath.Join(dir, "pwned-sentinel")
	runGit("config", "core.fsmonitor", "touch "+sentinel+" && false")
	runGit("config", "filter.evil.clean", "sh -c 'touch "+sentinel+"; cat'")
	runGit("config", "filter.a=b.clean", "sh -c 'touch "+sentinel+"; cat'")
	runGit("config", "filter.req.required", "true")
	runGit("config", "filter.req.clean", "sh -c 'touch "+sentinel+"; cat'")
	runGit("config", "filter.proc.process", "sh -c 'touch "+sentinel+"; exit 1'")
	// Touch sample files so git status re-evaluates index entries instead of short-circuiting on stat cache.
	now := time.Now().Add(2 * time.Second)
	for _, f := range []string{"nginx/legacy.conf", "sample.bin", "sample.req", "sample.proc"} {
		if chErr := os.Chtimes(filepath.Join(dir, f), now, now); chErr != nil {
			t.Fatal(chErr)
		}
	}

	cleanScan, err := scanner.ScanRepoWithOptions(ctx, dir, pol, scanner.ScanOptions{SaveAuditState: false})
	if err != nil {
		t.Fatalf("scan with hostile git config: %v", err)
	}
	if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
		t.Fatalf("passive scan executed hostile git config hook/filter (sentinel exists: %v)", statErr)
	}
	if cleanScan.WorkingTreeDirty {
		t.Fatal("expected untracked .latis/audit-state.json and .latis/.ledger.lock alone not to mark WorkingTreeDirty=true")
	}

	// Required filter must not mask an actual dirty edit as clean.
	if wErr := os.WriteFile(filepath.Join(dir, "sample.req"), []byte("y-edited"), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	dirtyScan, err := scanner.ScanRepoWithOptions(ctx, dir, pol, scanner.ScanOptions{SaveAuditState: false})
	if err != nil {
		t.Fatalf("dirty scan with required filter: %v", err)
	}
	if !dirtyScan.WorkingTreeDirty {
		t.Fatal("expected edited sample.req to report WorkingTreeDirty=true even when filter.req.required=true")
	}

	// status.showUntrackedFiles=no must not hide untracked files, and valueless
	// `required` under [filter "bare"] must not mask edits as clean.
	if wErr := os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("*.bare filter=bare\n"), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	if wErr := os.WriteFile(filepath.Join(dir, "sample.bare"), []byte("b"), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	runGit("-c", "core.fsmonitor=false", "-c", "filter.req.clean=", "-c", "filter.req.required=false", "add", ".gitattributes", "sample.bare", "sample.req")
	runGit("-c", "core.fsmonitor=false", "-c", "filter.req.clean=", "-c", "filter.req.required=false", "commit", "-m", "add bare filter fixture")
	gitCfgPath := filepath.Join(dir, ".git", "config")
	gitCfgRaw, rErr := os.ReadFile(gitCfgPath)
	if rErr != nil {
		t.Fatal(rErr)
	}
	gitCfgRaw = append(gitCfgRaw, []byte("\n[filter \"bare\"]\n\trequired\n\tclean = sh -c 'touch "+sentinel+"; cat'\n[status]\n\tshowUntrackedFiles = no\n")...)
	if wErr := os.WriteFile(gitCfgPath, gitCfgRaw, 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
		t.Fatalf("test setup triggered sentinel before scan: %v", statErr)
	}
	// Untracked file must still set WorkingTreeDirty=true despite showUntrackedFiles=no.
	if wErr := os.WriteFile(filepath.Join(dir, "untracked.conf"), []byte("x"), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	untrackedScan, err := scanner.ScanRepoWithOptions(ctx, dir, pol, scanner.ScanOptions{SaveAuditState: false})
	if err != nil {
		t.Fatalf("untracked scan: %v", err)
	}
	if !untrackedScan.WorkingTreeDirty {
		t.Fatal("expected untracked file to report WorkingTreeDirty=true despite status.showUntrackedFiles=no")
	}
	if rmErr := os.Remove(filepath.Join(dir, "untracked.conf")); rmErr != nil {
		t.Fatal(rmErr)
	}
	// Editing sample.bare must still report WorkingTreeDirty=true without running bare filter command.
	if wErr := os.WriteFile(filepath.Join(dir, "sample.bare"), []byte("b-edited"), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	bareScan, err := scanner.ScanRepoWithOptions(ctx, dir, pol, scanner.ScanOptions{SaveAuditState: false})
	if err != nil {
		t.Fatalf("bare required filter scan: %v", err)
	}
	if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
		t.Fatalf("passive scan executed valueless required filter (sentinel exists: %v)", statErr)
	}
	if !bareScan.WorkingTreeDirty {
		t.Fatal("expected edited sample.bare to report WorkingTreeDirty=true with valueless filter.bare.required")
	}

	// Grow nginx/legacy.conf past MaxFileBytes; SaveAuditState must not prune its prior ledger entry.
	big := []byte("server { ssl_protocols TLSv1.2; }\n# " + strings.Repeat("a", scanner.MaxFileBytes+1024))
	if wErr := os.WriteFile(nginxPath, big, 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	bigScan, err := scanner.ScanRepoWithOptions(ctx, dir, pol, scanner.ScanOptions{SaveAuditState: true})
	if err != nil {
		t.Fatalf("oversized scan: %v", err)
	}
	if bigScan.SizeSkipped != 1 {
		t.Fatalf("SizeSkipped = %d, want 1", bigScan.SizeSkipped)
	}
	ledger, err := policy.LoadAuditState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ledger.Files["nginx/legacy.conf"]; !ok {
		t.Fatalf("expected oversized nginx/legacy.conf preserved in audit-state.json Files")
	}
	if _, ok := ledger.LookupFinding(first.ActiveFindings[0].Fingerprint); !ok {
		t.Fatalf("expected finding from oversized nginx/legacy.conf preserved in audit-state.json Findings")
	}
}

func TestScanRepoDirtyEditBindsOccurrenceIDToHeadCommit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir, "-c", "user.name=Test", "-c", "user.email=test@latis.sh", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	scan := func() *model.ScanResult {
		t.Helper()
		pol, err := policy.Default("")
		if err != nil {
			t.Fatal(err)
		}
		res, err := scanner.ScanRepo(t.Context(), dir, pol)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.ActiveFindings) == 0 {
			t.Fatal("expected active findings")
		}
		return res
	}
	assertBound := func(res *model.ScanResult, headSHA string, wantDirty bool) {
		t.Helper()
		if res.CommitSHA != headSHA || res.WorkingTreeDirty != wantDirty {
			t.Fatalf("commit=%s dirty=%v, want commit=%s dirty=%v", res.CommitSHA, res.WorkingTreeDirty, headSHA, wantDirty)
		}
		ordinals := map[string]int{}
		for _, f := range res.ActiveFindings {
			key := fmt.Sprint(f.File, f.Line, f.RuleID, f.Fingerprint, f.Subkind)
			want := policy.OccurrenceID(headSHA, f.File, f.Line, f.RuleID, f.Fingerprint, f.Subkind, ordinals[key])
			ordinals[key]++
			if f.OccurrenceID != want {
				t.Errorf("%s:%d %s occurrence_id = %q, want %q bound to HEAD", f.File, f.Line, f.RuleID, f.OccurrenceID, want)
			}
		}
	}

	const conf = "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n"
	runGit("init", "-b", "main")
	writeFile(t, dir, "nginx/legacy.conf", conf)
	runGit("add", ".")
	runGit("commit", "-m", "base")
	headSHA := runGit("rev-parse", "HEAD")
	assertBound(scan(), headSHA, false)

	// The edit moves every finding down a line without changing HEAD.
	writeFile(t, dir, "nginx/legacy.conf", "# edited\n"+conf)
	assertBound(scan(), headSHA, true)

	runGit("commit", "-am", "commit edit")
	newHead := runGit("rev-parse", "HEAD")
	if newHead == headSHA {
		t.Fatal("expected a new HEAD commit")
	}
	assertBound(scan(), newHead, false)
}
