package scanner_test

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestCertManagerScannerAndRemediation(t *testing.T) {
	t.Parallel()
	hybrid, _ := policy.Default("nsa-hybrid-2026")
	ql2027, _ := policy.Default("quantum-leap-2027")

	defaultRSACert := `apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: api-tls
spec:
  secretName: api-tls-secret
  issuerRef:
    name: corp-ca
`
	p384Cert := `apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: api-tls
spec:
  secretName: api-tls-secret
  privateKey:
    algorithm: ECDSA
    size: 384
  issuerRef:
    name: corp-ca
`
	mldsaCert := `apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: api-tls
spec:
  secretName: api-tls-secret
  privateKey:
    algorithm: ML-DSA-65
  issuerRef:
    name: corp-ca
`
	strippedCert := `apiVersion: v1
kind: ConfigMap
metadata:
  name: unrelated
data:
  foo: bar
`

	fp, _ := scanner.ScanFileBytes("k8s/cert.yaml", []byte(defaultRSACert), hybrid, nil)
	if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleAsymWeak {
		t.Fatalf("expected 1 RuleAsymWeak finding for default RSA-2048 cert-manager Certificate, got %+v", fp.Findings)
	}

	asymRules := []model.RuleID{policy.RuleAsymWeak}
	// P-384 passes nsa-hybrid-2026 remediation, but fails quantum-leap-2027.
	if reason := scanner.VerifyFileRemediation("k8s/cert.yaml", []byte(defaultRSACert), []byte(p384Cert), asymRules, hybrid); reason != "" {
		t.Fatalf("expected P-384 cert-manager Certificate to pass hybrid remediation, got %q", reason)
	}
	if reason := scanner.VerifyFileRemediation("k8s/cert.yaml", []byte(defaultRSACert), []byte(p384Cert), asymRules, ql2027); reason == "" {
		t.Fatal("expected P-384 cert-manager Certificate to fail quantum-leap-2027 remediation")
	}
	if reason := scanner.VerifyFileRemediation("k8s/cert.yaml", []byte(defaultRSACert), []byte(mldsaCert), asymRules, ql2027); reason != "" {
		t.Fatalf("expected ML-DSA-65 cert-manager Certificate to pass quantum-leap-2027 remediation, got %q", reason)
	}
	if reason := scanner.VerifyFileRemediation("k8s/cert.yaml", []byte(defaultRSACert), []byte(strippedCert), asymRules, hybrid); reason == "" {
		t.Fatal("expected stripping cert-manager Certificate to fail closed")
	}

	weakIssuer := `apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: letsencrypt-prod
spec:
  acme:
    server: https://acme-v02.api.letsencrypt.org/directory
    privateKeyAlgorithm: ECDSA
    privateKeySize: 256
`
	fpIss, _ := scanner.ScanFileBytes("k8s/issuer.yaml", []byte(weakIssuer), hybrid, nil)
	if len(fpIss.Findings) != 1 || fpIss.Findings[0].RuleID != policy.RuleAsymWeak {
		t.Fatalf("expected 1 RuleAsymWeak finding for ClusterIssuer ECDSA-256, got %+v", fpIss.Findings)
	}
}

func TestVaultPKIScannerAndRemediation(t *testing.T) {
	t.Parallel()
	hybrid, _ := policy.Default("nsa-hybrid-2026")
	ql2027, _ := policy.Default("quantum-leap-2027")

	weakRole := `resource "vault_pki_secret_backend_role" "service" {
  backend  = "pki_int"
  name     = "service-role"
  key_type = "any"
}
`
	p384Role := `resource "vault_pki_secret_backend_role" "service" {
  backend  = "pki_int"
  name     = "service-role"
  key_type = "ec"
  key_bits = 384
}
`
	mldsaRole := `resource "vault_pki_secret_backend_role" "service" {
  backend  = "pki_int"
  name     = "service-role"
  key_type = "ml-dsa-65"
}
`
	countZeroSpoof := `resource "vault_pki_secret_backend_role" "service" {
  count    = 0
  backend  = "pki_int"
  name     = "service-role"
  key_type = "ec"
  key_bits = 384
}
`

	fp, _ := scanner.ScanFileBytes("infra/vault_pki.tf", []byte(weakRole), hybrid, nil)
	if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleAsymWeak {
		t.Fatalf("expected 1 RuleAsymWeak for vault_pki_secret_backend_role key_type=any, got %+v", fp.Findings)
	}
	asymRules := []model.RuleID{policy.RuleAsymWeak}
	if reason := scanner.VerifyFileRemediation("infra/vault_pki.tf", []byte(weakRole), []byte(p384Role), asymRules, hybrid); reason != "" {
		t.Fatalf("expected ec-384 Vault PKI role to pass hybrid remediation, got %q", reason)
	}
	if reason := scanner.VerifyFileRemediation("infra/vault_pki.tf", []byte(weakRole), []byte(p384Role), asymRules, ql2027); reason == "" {
		t.Fatal("expected ec-384 Vault PKI role to fail quantum-leap-2027 remediation")
	}
	if reason := scanner.VerifyFileRemediation("infra/vault_pki.tf", []byte(weakRole), []byte(mldsaRole), asymRules, ql2027); reason != "" {
		t.Fatalf("expected ml-dsa-65 Vault PKI role to pass quantum-leap-2027 remediation, got %q", reason)
	}
	if reason := scanner.VerifyFileRemediation("infra/vault_pki.tf", []byte(weakRole), []byte(countZeroSpoof), asymRules, hybrid); reason == "" {
		t.Fatal("expected count = 0 Vault PKI spoof to fail closed")
	}

	// Vault PKI key_bits = 0 means default bit length (RSA-2048) and must still be flagged.
	zeroBitsRole := `resource "vault_pki_secret_backend_role" "service" {
  backend  = "pki_int"
  name     = "service-role"
  key_type = "rsa"
  key_bits = 0
}
`
	fpZero, _ := scanner.ScanFileBytes("infra/vault_pki_zero.tf", []byte(zeroBitsRole), hybrid, nil)
	if len(fpZero.Findings) != 1 || fpZero.Findings[0].RuleID != policy.RuleAsymWeak {
		t.Fatalf("expected key_bits = 0 Vault PKI role to default to RSA-2048 and emit 1 finding, got %+v", fpZero.Findings)
	}
}

func TestIstioMeshMTLSScannerAndRemediation(t *testing.T) {
	t.Parallel()
	hybrid, _ := policy.Default("nsa-hybrid-2026")
	ql2027, _ := policy.Default("quantum-leap-2027")

	permissivePA := `apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
spec:
  mtls:
    mode: PERMISSIVE
`
	strictPA := `apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
spec:
  mtls:
    mode: STRICT
`
	fp, _ := scanner.ScanFileBytes("mesh/peer-auth.yaml", []byte(permissivePA), hybrid, nil)
	if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleTLSVersion {
		t.Fatalf("expected RuleTLSVersion for PERMISSIVE PeerAuthentication, got %+v", fp.Findings)
	}
	tlsRules := []model.RuleID{policy.RuleTLSVersion}
	if reason := scanner.VerifyFileRemediation("mesh/peer-auth.yaml", []byte(permissivePA), []byte(strictPA), tlsRules, hybrid); reason != "" {
		t.Fatalf("expected STRICT PeerAuthentication to pass remediation, got %q", reason)
	}
	if reason := scanner.VerifyFileRemediation("mesh/peer-auth.yaml", []byte(permissivePA), []byte("# deleted\n"), tlsRules, hybrid); reason == "" {
		t.Fatal("expected deleting PeerAuthentication to fail closed")
	}

	weakMeshCM := `apiVersion: v1
kind: ConfigMap
metadata:
  name: istio
data:
  mesh: |
    meshMTLS:
      minProtocolVersion: TLSV1_2
`
	fpCM, _ := scanner.ScanFileBytes("mesh/istio-cm.yaml", []byte(weakMeshCM), hybrid, nil)
	if len(fpCM.Findings) != 1 || fpCM.Findings[0].RuleID != policy.RuleTLSVersion {
		t.Fatalf("expected RuleTLSVersion for Istio mesh ConfigMap TLSV1_2, got %+v", fpCM.Findings)
	}

	istioOp := `apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: mesh
spec:
  meshConfig:
    meshMTLS:
      minProtocolVersion: TLSV1_3
  values:
    pilot:
      env:
        ECC_SIGNATURE_ALGORITHM: ECDSA
`
	fpOp, _ := scanner.ScanFileBytes("mesh/operator.yaml", []byte(istioOp), ql2027, nil)
	if len(fpOp.Findings) != 1 || fpOp.Findings[0].RuleID != policy.RuleAsymWeak {
		t.Fatalf("expected RuleAsymWeak for IstioOperator ECC_SIGNATURE_ALGORITHM=ECDSA, got %+v", fpOp.Findings)
	}
}

func TestSPIREServerScannerAndRemediation(t *testing.T) {
	t.Parallel()
	hybrid, _ := policy.Default("nsa-hybrid-2026")
	ql2027, _ := policy.Default("quantum-leap-2027")

	defaultSpire := `server {
  trust_domain = "prod.example.org"
  bind_address = "0.0.0.0"
  bind_port    = "8081"
}
`
	p384Spire := `server {
  trust_domain = "prod.example.org"
  ca_key_type  = "ec-p384"
}
`
	mldsaSpire := `server {
  trust_domain = "prod.example.org"
  ca_key_type  = "ml-dsa-65"
}
`
	brokenSpire := `server {
  trust_domain = "prod.example.org"
  ca_key_type  = "ec-p384"
`
	var assets []model.Asset
	fp, _ := scanner.ScanFileBytes("spire/server.conf", []byte(defaultSpire), hybrid, &assets)
	if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleAsymWeak {
		t.Fatalf("expected 1 RuleAsymWeak for SPIRE default ec-p256, got %+v", fp.Findings)
	}
	asymRules := []model.RuleID{policy.RuleAsymWeak}
	if reason := scanner.VerifyFileRemediation("spire/server.conf", []byte(defaultSpire), []byte(p384Spire), asymRules, hybrid); reason != "" {
		t.Fatalf("expected ec-p384 SPIRE config to pass hybrid remediation, got %q", reason)
	}
	if reason := scanner.VerifyFileRemediation("spire/server.conf", []byte(defaultSpire), []byte(p384Spire), asymRules, ql2027); reason == "" {
		t.Fatal("expected ec-p384 SPIRE config to fail quantum-leap-2027 remediation")
	}
	if reason := scanner.VerifyFileRemediation("spire/server.conf", []byte(defaultSpire), []byte(mldsaSpire), asymRules, ql2027); reason != "" {
		t.Fatalf("expected ml-dsa-65 SPIRE config to pass quantum-leap-2027 remediation, got %q", reason)
	}
	if reason := scanner.VerifyFileRemediation("spire/server.conf", []byte(defaultSpire), []byte(brokenSpire), asymRules, hybrid); reason == "" {
		t.Fatal("expected syntax-broken SPIRE config to fail closed")
	}

	// ConfigMap embedded server.conf
	spireCM := `apiVersion: v1
kind: ConfigMap
metadata:
  name: spire-server
data:
  server.conf: |
    server {
      trust_domain = "mesh.internal"
      ca_key_type = "rsa-2048"
    }
`
	fpCM, _ := scanner.ScanFileBytes("k8s/spire-cm.yaml", []byte(spireCM), hybrid, nil)
	if len(fpCM.Findings) != 1 || fpCM.Findings[0].RuleID != policy.RuleAsymWeak {
		t.Fatalf("expected 1 RuleAsymWeak for SPIRE ConfigMap rsa-2048, got %+v", fpCM.Findings)
	}

	// Nginx config mentioning trust_domain in a comment must NOT be misrouted to SPIRE.
	nginxWithComment := `server {
  # trust_domain = "not-spire"
  listen 443 ssl;
  ssl_protocols TLSv1.2;
}
`
	var nginxAssets []model.Asset
	fpNginx, _ := scanner.ScanFileBytes("nginx/site.conf", []byte(nginxWithComment), hybrid, &nginxAssets)
	if !fpNginx.TLS.HasLegacyTLS {
		t.Fatalf("expected Nginx config with trust_domain comment to still be scanned by Nginx scanner, got %+v", fpNginx)
	}

	// YAML duplicate-key spoof in cert-manager must fail closed.
	dupCert := `apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: api-tls
spec:
  privateKey:
    algorithm: ML-DSA-65
    algorithm: RSA
    size: 2048
`
	if reason := scanner.VerifyFileRemediation("k8s/cert.yaml", []byte(defaultSpire), []byte(dupCert), asymRules, ql2027); reason == "" {
		t.Fatal("expected duplicate-key cert-manager YAML spoof to fail closed")
	}

	// Case-variant YAML duplicate-key spoof in cert-manager must fail closed.
	caseDupCert := `apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: api-tls
spec:
  privateKey:
    algorithm: RSA
    size: 2048
    ALGORITHM: ML-DSA-65
`
	if reason := scanner.VerifyFileRemediation("k8s/cert.yaml", []byte(defaultSpire), []byte(caseDupCert), asymRules, ql2027); reason == "" {
		t.Fatal("expected case-variant duplicate-key cert-manager YAML spoof to fail closed")
	}

	// Duplicate server.conf key in SPIRE ConfigMap must fail closed.
	dupSpireCM := `apiVersion: v1
kind: ConfigMap
metadata:
  name: spire-server
data:
  server.conf: |
    server {
      trust_domain = "mesh.internal"
      ca_key_type = "rsa-2048"
    }
  SERVER.CONF: |
    server {
      trust_domain = "mesh.internal"
      ca_key_type = "ml-dsa-65"
    }
`
	if reason := scanner.VerifyFileRemediation("k8s/spire-cm.yaml", []byte(spireCM), []byte(dupSpireCM), asymRules, ql2027); reason == "" {
		t.Fatal("expected duplicate-key SPIRE ConfigMap spoof to fail closed")
	}
}
