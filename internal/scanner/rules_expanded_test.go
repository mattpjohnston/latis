package scanner_test

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestExpandedCloudFormationK8sJavaRustNodeRules(t *testing.T) {
	dir := t.TempDir()

	// CloudFormation: missing SslPolicy + weak KMS vs compliant PQ SslPolicy
	writeFile(t, dir, "infra/cfn-legacy.yaml", `
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  HttpsListener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Port: 443
      Protocol: HTTPS
  SigningKey:
    Type: AWS::KMS::Key
    Properties:
      KeySpec: ECC_NIST_P256
`)
	writeFile(t, dir, "infra/cfn-pqc.yaml", `
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  HttpsListener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Port: 443
      Protocol: HTTPS
      SslPolicy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09
`)

	// Kubernetes Ingress & Helm values
	writeFile(t, dir, "k8s/ingress-legacy.yaml", `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.2 TLSv1.3"
    nginx.ingress.kubernetes.io/ssl-ecdh-curve: "prime256v1:X25519"
`)
	writeFile(t, dir, "k8s/ingress-pqc.yaml", `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.3"
    nginx.ingress.kubernetes.io/ssl-ecdh-curve: "X25519MLKEM768:SecP384r1MLKEM1024"
`)
	writeFile(t, dir, "helm/envoy-values.yaml", `
tls:
  minimumProtocolVersion: TLSv1_2
`)

	// Java vulnerable vs modern
	writeFile(t, dir, "java/LegacyAuth.java", `
class LegacyAuth {
  void init() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(2048);
    new ECGenParameterSpec("secp256r1");
    SSLContext.getInstance("TLSv1.2");
    Signature.getInstance("SHA256withRSA");
  }
}
`)

	// Rust rustls + ring vs modern aws-lc-rs
	writeFile(t, dir, "rust-legacy/Cargo.toml", `
[dependencies]
rustls = { version = "0.23.20", features = ["ring"] }
`)
	writeFile(t, dir, "rust-legacy/src/main.rs", `
fn setup() { let _ = rustls::crypto::ring::default_provider(); }
`)
	writeFile(t, dir, "rust-pqc/Cargo.toml", `
[dependencies]
rustls = "0.23.27"
`)

	// Node/TS vulnerable vs modern
	writeFile(t, dir, "node-legacy/server.ts", `
const opts = { ecdhCurve: "prime256v1", modulusLength: 2048, namedCurve: "P-256" };
`)
	writeFile(t, dir, "node-pqc/package.json", `
{ "engines": { "node": ">=24.7.0" }, "dependencies": { "jose": "^6.1.0" } }
`)

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	res, err := scanner.ScanRepo(t.Context(), dir, pol)
	if err != nil {
		t.Fatal(err)
	}

	byFile := map[string][]model.RuleID{}
	for _, f := range res.ActiveFindings {
		byFile[f.File] = append(byFile[f.File], f.RuleID)
	}

	// Expected true positives
	mustFlag := []string{
		"infra/cfn-legacy.yaml",
		"k8s/ingress-legacy.yaml",
		"helm/envoy-values.yaml",
		"java/LegacyAuth.java",
		"rust-legacy/Cargo.toml",
		"rust-legacy/src/main.rs",
		"node-legacy/server.ts",
	}
	for _, f := range mustFlag {
		if len(byFile[f]) == 0 {
			t.Errorf("expected findings in %s, got none", f)
		}
	}

	// Expected true negatives (zero false positives)
	mustBeClean := []string{
		"infra/cfn-pqc.yaml",
		"k8s/ingress-pqc.yaml",
		"rust-pqc/Cargo.toml",
		"node-pqc/package.json",
	}
	for _, f := range mustBeClean {
		if len(byFile[f]) > 0 {
			t.Errorf("unexpected false positive in %s: %v", f, byFile[f])
		}
	}
}
