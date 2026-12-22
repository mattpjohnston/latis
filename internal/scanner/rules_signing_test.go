package scanner_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func makeECDSAPubKeyPEM(t *testing.T, curve elliptic.Curve) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func makeSyntheticMLDSA65PubKeyPEM(t *testing.T) string {
	t.Helper()
	type spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	der, err := asn1.Marshal(spki{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, // ML-DSA-65
		},
		PublicKey: asn1.BitString{Bytes: []byte{0x01, 0x02, 0x03, 0x04}, BitLength: 32},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func indentPEM(pemStr, indent string) string {
	lines := strings.Split(strings.TrimSpace(pemStr), "\n")
	for i := range lines {
		lines[i] = indent + lines[i]
	}
	return strings.Join(lines, "\n")
}

func TestSigstoreAndKyvernoSigningPolicies(t *testing.T) {
	t.Parallel()
	hybrid, _ := policy.Default("nsa-hybrid-2026")
	ql2027, _ := policy.Default("quantum-leap-2027")

	p256PEM := makeECDSAPubKeyPEM(t, elliptic.P256())
	p384PEM := makeECDSAPubKeyPEM(t, elliptic.P384())
	mldsaPEM := makeSyntheticMLDSA65PubKeyPEM(t)

	cipWeak := "apiVersion: policy.sigstore.dev/v1beta1\nkind: ClusterImagePolicy\nmetadata:\n  name: prod-images\nspec:\n  authorities:\n    - key:\n        data: |\n" + indentPEM(p256PEM, "          ") + "\n"
	cipP384 := "apiVersion: policy.sigstore.dev/v1beta1\nkind: ClusterImagePolicy\nmetadata:\n  name: prod-images\nspec:\n  authorities:\n    - key:\n        data: |\n" + indentPEM(p384PEM, "          ") + "\n"
	cipMLDSA := "apiVersion: policy.sigstore.dev/v1beta1\nkind: ClusterImagePolicy\nmetadata:\n  name: prod-images\nspec:\n  authorities:\n    - key:\n        data: |\n" + indentPEM(mldsaPEM, "          ") + "\n"

	fp, _ := scanner.ScanFileBytes("k8s/sigstore-policy.yaml", []byte(cipWeak), hybrid, nil)
	if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleAsymWeak {
		t.Fatalf("expected 1 RuleAsymWeak for Sigstore P-256 key, got %+v", fp.Findings)
	}

	asymRules := []model.RuleID{policy.RuleAsymWeak}
	if reason := scanner.VerifyFileRemediation("k8s/sigstore-policy.yaml", []byte(cipWeak), []byte(cipP384), asymRules, hybrid); reason != "" {
		t.Fatalf("expected Sigstore P-384 key to pass hybrid remediation, got %q", reason)
	}
	if reason := scanner.VerifyFileRemediation("k8s/sigstore-policy.yaml", []byte(cipWeak), []byte(cipP384), asymRules, ql2027); reason == "" {
		t.Fatal("expected Sigstore P-384 key to fail quantum-leap-2027 remediation")
	}
	if reason := scanner.VerifyFileRemediation("k8s/sigstore-policy.yaml", []byte(cipWeak), []byte(cipMLDSA), asymRules, ql2027); reason != "" {
		t.Fatalf("expected Sigstore ML-DSA-65 key to pass quantum-leap-2027 remediation, got %q", reason)
	}
	if reason := scanner.VerifyFileRemediation("k8s/sigstore-policy.yaml", []byte(cipWeak), []byte("apiVersion: v1\nkind: ConfigMap\n"), asymRules, hybrid); reason == "" {
		t.Fatal("expected stripping Sigstore policy to fail closed")
	}

	// Keyless Fulcio escalates from warning (hybrid) to error (quantum-leap-2027).
	cipKeyless := `apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: keyless-images
spec:
  authorities:
    - keyless:
        identities:
          - issuer: https://token.actions.githubusercontent.com
`
	fpKeylessHybrid, _ := scanner.ScanFileBytes("k8s/keyless.yaml", []byte(cipKeyless), hybrid, nil)
	if len(fpKeylessHybrid.Findings) != 1 || fpKeylessHybrid.Findings[0].Severity != model.SeverityWarning {
		t.Fatalf("expected warning for Sigstore keyless under hybrid, got %+v", fpKeylessHybrid.Findings)
	}
	fpKeylessQL, _ := scanner.ScanFileBytes("k8s/keyless.yaml", []byte(cipKeyless), ql2027, nil)
	if len(fpKeylessQL.Findings) != 1 || fpKeylessQL.Findings[0].Severity != model.SeverityError {
		t.Fatalf("expected elevated error for Sigstore keyless under quantum-leap-2027, got %+v", fpKeylessQL.Findings)
	}

	// Kyverno verifyImages policy
	kyvernoWeak := "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: check-image\nspec:\n  rules:\n    - name: verify\n      verifyImages:\n        - attestors:\n            - entries:\n                - keys:\n                    publicKeys: |\n" + indentPEM(p256PEM, "                      ") + "\n"
	fpKyv, _ := scanner.ScanFileBytes("k8s/kyverno.yaml", []byte(kyvernoWeak), hybrid, nil)
	if len(fpKyv.Findings) != 1 || fpKyv.Findings[0].RuleID != policy.RuleAsymWeak {
		t.Fatalf("expected 1 RuleAsymWeak for Kyverno P-256 publicKeys, got %+v", fpKyv.Findings)
	}
}

func TestGitHubActionsAndGPGConfSigningScanner(t *testing.T) {
	t.Parallel()
	hybrid, _ := policy.Default("nsa-hybrid-2026")
	ql2027, _ := policy.Default("quantum-leap-2027")

	ghaWeak := `name: Release
on:
  push:
    tags: ["v*"]
jobs:
  sign:
    runs-on: ubuntu-latest
    steps:
      - name: Keyless cosign sign
        run: cosign sign ghcr.io/acme/app:v1
      - name: Generate classical GPG key
        run: gpg --batch --quick-generate-key "Acme Release <rel@acme.example>" rsa2048 sign never
`
	ghaFixed := `name: Release
on:
  push:
    tags: ["v*"]
jobs:
  sign:
    runs-on: ubuntu-latest
    steps:
      - name: PQ cosign sign
        run: cosign sign --key kms://gcpkms/projects/p/locations/global/keyRings/r/cryptoKeys/k --signing-algorithm ml-dsa-65 ghcr.io/acme/app:v1
`
	fpHybrid, _ := scanner.ScanFileBytes(".github/workflows/release.yml", []byte(ghaWeak), hybrid, nil)
	if len(fpHybrid.Findings) != 2 {
		t.Fatalf("expected 2 findings in GHA signing workflow, got %+v", fpHybrid.Findings)
	}
	if fpHybrid.Findings[0].Severity != model.SeverityWarning || fpHybrid.Findings[1].Severity != model.SeverityError {
		t.Fatalf("expected [warning, error] under hybrid, got [%s, %s]", fpHybrid.Findings[0].Severity, fpHybrid.Findings[1].Severity)
	}

	fpQL, _ := scanner.ScanFileBytes(".github/workflows/release.yml", []byte(ghaWeak), ql2027, nil)
	for _, f := range fpQL.Findings {
		if f.Severity != model.SeverityError {
			t.Fatalf("expected all signing findings to elevate to error under quantum-leap-2027, got %+v", f)
		}
	}

	asymRules := []model.RuleID{policy.RuleAsymWeak}
	if reason := scanner.VerifyFileRemediation(".github/workflows/release.yml", []byte(ghaWeak), []byte(ghaFixed), asymRules, ql2027); reason != "" {
		t.Fatalf("expected ML-DSA-65 cosign GHA fix to pass remediation, got %q", reason)
	}

	// Standalone gpg.conf
	gpgWeak := "default-new-key-algo rsa2048\npersonal-digest-preferences SHA1 SHA256\n"
	gpgP384 := "default-new-key-algo nistp384\npersonal-digest-preferences SHA384 SHA512\n"
	gpgMLDSA := "default-new-key-algo ml-dsa-65\npersonal-digest-preferences SHA384 SHA512\n"

	fpGPG, _ := scanner.ScanFileBytes("config/gpg.conf", []byte(gpgWeak), hybrid, nil)
	if len(fpGPG.Findings) != 2 {
		t.Fatalf("expected 2 findings for weak gpg.conf, got %+v", fpGPG.Findings)
	}
	if reason := scanner.VerifyFileRemediation("config/gpg.conf", []byte(gpgWeak), []byte(gpgP384), asymRules, hybrid); reason != "" {
		t.Fatalf("expected nistp384 gpg.conf to pass hybrid remediation, got %q", reason)
	}
	if reason := scanner.VerifyFileRemediation("config/gpg.conf", []byte(gpgWeak), []byte(gpgP384), asymRules, ql2027); reason == "" {
		t.Fatal("expected nistp384 gpg.conf to fail quantum-leap-2027 remediation")
	}
	if reason := scanner.VerifyFileRemediation("config/gpg.conf", []byte(gpgWeak), []byte(gpgMLDSA), asymRules, ql2027); reason != "" {
		t.Fatalf("expected ml-dsa-65 gpg.conf to pass quantum-leap-2027 remediation, got %q", reason)
	}
	if reason := scanner.VerifyFileRemediation("config/gpg.conf", []byte(gpgWeak), []byte("# cleared\n"), asymRules, hybrid); reason == "" {
		t.Fatal("expected blanked gpg.conf to fail closed")
	}

	// Partial edit leaving weak rsa2048 alongside ml-dsa-65 must fail closed.
	gpgPartial := "default-new-key-algo ml-dsa-65\ndefault-new-key-algo rsa2048\n"
	if reason := scanner.VerifyFileRemediation("config/gpg.conf", []byte(gpgWeak), []byte(gpgPartial), asymRules, ql2027); reason == "" {
		t.Fatal("expected partial gpg.conf edit leaving rsa2048 to fail closed")
	}

	// Digest-only gpg.conf remediation passes cleanly, while digest-for-key substitution fails closed.
	gpgDigestWeak := "personal-digest-preferences SHA1 SHA256\n"
	gpgDigestFixed := "personal-digest-preferences SHA384 SHA512 # removed SHA1\n"
	if reason := scanner.VerifyFileRemediation("config/gpg.conf", []byte(gpgDigestWeak), []byte(gpgDigestFixed), asymRules, hybrid); reason != "" {
		t.Fatalf("expected digest-only gpg.conf remediation to pass, got %q", reason)
	}
	gpgKeyWeakOnly := "default-new-key-algo rsa2048\n"
	if reason := scanner.VerifyFileRemediation("config/gpg.conf", []byte(gpgKeyWeakOnly), []byte(gpgDigestFixed), asymRules, ql2027); reason == "" {
		t.Fatal("expected substituting SHA384 digest for weak default-new-key-algo to fail closed")
	}

	// GHA comment, echo-string, annotation, conflicting-flag, heredoc, dead-branch, and gpg-version spoofs must fail closed.
	for name, spoof := range map[string]string{
		"inline_comment":   "name: R\non: push\njobs:\n  sign:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok # cosign sign --signing-algorithm ml-dsa-65 img\n",
		"echo_string":      "name: R\non: push\njobs:\n  sign:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"cosign sign --signing-algorithm ml-dsa-65 img\"\n",
		"dead_if_false":    "name: R\non: push\njobs:\n  sign:\n    runs-on: ubuntu-latest\n    steps:\n      - if: ${{ false }}\n        run: cosign sign --signing-algorithm ml-dsa-65 img\n",
		"cosign_annot":     "name: R\non: push\njobs:\n  sign:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cosign sign -a \"note=--signing-algorithm ml-dsa-65\" img\n",
		"cosign_conflict":  "name: R\non: push\njobs:\n  sign:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cosign sign --signing-algorithm=ml-dsa-65 --signing-algorithm=ecdsa-p256 img\n",
		"shell_heredoc":    "name: R\non: push\njobs:\n  sign:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          : <<'EOF'\n          cosign sign --signing-algorithm ml-dsa-65 img\n          EOF\n",
		"shell_dead_false": "name: R\non: push\njobs:\n  sign:\n    runs-on: ubuntu-latest\n    steps:\n      - run: false && cosign sign --signing-algorithm ml-dsa-65 img\n",
		"gpg_version_echo": "name: R\non: push\njobs:\n  sign:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          gpg --version\n          echo \"Key-Type: ML-DSA-65\"\n",
	} {
		if reason := scanner.VerifyFileRemediation(".github/workflows/release.yml", []byte(ghaWeak), []byte(spoof), asymRules, ql2027); reason == "" {
			t.Fatalf("expected GHA %s spoof to fail closed", name)
		}
	}

	// Extra GPG value flags like --pinentry-mode loopback must not shift algo parsing onto UID.
	ghaPinentry := "name: R\non: push\njobs:\n  sign:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gpg --batch --pinentry-mode loopback --quick-generate-key \"ML-DSA-65 Bot <b@e.com>\" rsa2048\n"
	fpPin, _ := scanner.ScanFileBytes(".github/workflows/release.yml", []byte(ghaPinentry), ql2027, nil)
	if len(fpPin.Findings) != 1 || fpPin.Findings[0].RuleID != policy.RuleAsymWeak {
		t.Fatalf("expected rsa2048 finding despite --pinentry-mode loopback and ML-DSA-65 in UID, got %+v", fpPin.Findings)
	}

	// UID containing "Default" must not false-positive when explicit nistp384 algo is passed.
	ghaUIDDefault := "name: R\non: push\njobs:\n  sign:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gpg --quick-generate-key \"Default Release Key <r@e.com>\" nistp384 sign never\n"
	fpUID, _ := scanner.ScanFileBytes(".github/workflows/release.yml", []byte(ghaUIDDefault), hybrid, nil)
	if len(fpUID.Findings) != 0 {
		t.Fatalf("expected 0 findings for nistp384 GPG key with 'Default' in UID under hybrid, got %+v", fpUID.Findings)
	}
}
