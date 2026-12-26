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
	"strings"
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
	if len(allRes.ActiveFindings) != len(pqcRes.ActiveFindings) {
		t.Fatalf("expected PackAll to emit all PQC findings (%d), got %d", len(pqcRes.ActiveFindings), len(allRes.ActiveFindings))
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
	if res.SizeSkipped != 1 {
		t.Fatalf("SizeSkipped = %d, want 1 (only scannable >2 MiB files)", res.SizeSkipped)
	}
}
