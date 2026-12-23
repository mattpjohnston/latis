package scanner_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestExpandedCloudFormationK8sJavaRustNodeRules(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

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

func TestGoASTCatchesNumericIndirectTLS(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "go/tls_factory.go", `package server

import (
	"crypto/tls"
	"encoding/json"
	"os"
)

type PolicyProfile struct {
	MinVer uint16
	Groups []uint16
}

func LoadTLS() *tls.Config {
	p := PolicyProfile{MinVer: 0x0303, Groups: []uint16{23}}
	_ = json.Unmarshal([]byte(os.Getenv("TLS_POLICY_JSON")), &p)
	return &tls.Config{MinVersion: p.MinVer}
}
`)
	writeFile(t, dir, "go/tls_factory_pqc.go", `package server

import "crypto/tls"

type PolicyProfile struct {
	MinVer uint16
	Groups []uint16
}

func LoadPQC() *tls.Config {
	p := PolicyProfile{MinVer: 0x0304, Groups: []uint16{4588}}
	return &tls.Config{MinVersion: p.MinVer}
}
`)

	writeFile(t, dir, "go/tls_assign.go", `package server

import "crypto/tls"

func MutateTLS(cfg *tls.Config) {
	cfg.MinVersion = tls.VersionTLS12
	cfg.CurvePreferences = []tls.CurveID{tls.X25519}
}
`)

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	res, err := scanner.ScanRepo(t.Context(), dir, pol)
	if err != nil {
		t.Fatal(err)
	}

	gotFactory := map[model.RuleID]int{}
	gotAssign := map[model.RuleID]int{}
	for _, f := range res.ActiveFindings {
		if f.File == "go/tls_factory_pqc.go" {
			t.Fatalf("unexpected false positive on numeric PQC config: %+v", f)
		}
		if f.File == "go/tls_factory.go" {
			gotFactory[f.RuleID]++
		}
		if f.File == "go/tls_assign.go" {
			gotAssign[f.RuleID]++
		}
	}
	if gotFactory[policy.RuleTLSVersion] == 0 || gotFactory[policy.RuleTLSKEX] == 0 {
		t.Fatalf("expected Go AST scanner to flag numeric 0x0303 and group 23, got %v", gotFactory)
	}
	if gotAssign[policy.RuleTLSVersion] == 0 || gotAssign[policy.RuleTLSKEX] == 0 {
		t.Fatalf("expected Go AST scanner to flag field assignments, got %v", gotAssign)
	}
}

func TestCrossFileCatchesDockerGoBuilderMismatch(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "go/go.mod", "module example.com/app\n\ngo 1.24.2\n")
	writeFile(t, dir, "deploy/Dockerfile", "FROM golang:1.22-alpine3.19 AS builder\nWORKDIR /src\n")
	writeFile(t, dir, "go/server_pqc.go", `package server

import "crypto/tls"

func NewTLS() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
}
`)

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	res, err := scanner.ScanRepo(t.Context(), dir, pol)
	if err != nil {
		t.Fatal(err)
	}

	found := false
	for _, f := range res.ActiveFindings {
		if f.RuleID == policy.RuleCompatMismatch && f.File == "go/server_pqc.go" && strings.Contains(f.Message, "deploy/Dockerfile") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected LATIS-COMPAT-001 on go/server_pqc.go referencing deploy/Dockerfile, got %+v", res.ActiveFindings)
	}
}

func TestMinifiedJSLinearPerformance(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	// Build a ~39 KB multi-line JS fixture and its identical single-line minified copy.
	var multiSB strings.Builder
	for i := 1; i <= 340; i++ {
		fmt.Fprintf(&multiSB, "function f%d(a, b) {\n  const x = a + b * %d;\n  if (x > 10) { return [x, \"v%d\"]; }\n  return { k: x, s: \"t%d\" };\n}\n", i, i, i, i)
	}
	multiLine := []byte(multiSB.String())
	minified := []byte(strings.ReplaceAll(multiSB.String(), "\n", " "))
	if len(minified) < 37000 {
		t.Fatalf("expected >= 37 KB minified JS fixture, got %d bytes", len(minified))
	}

	multiStart := time.Now()
	var multiAssets []model.Asset
	multiFP, _ := scanner.ScanFileBytes("web/vendor/chart.js", multiLine, hybrid, &multiAssets)
	multiElapsed := time.Since(multiStart)

	oneStart := time.Now()
	var assets []model.Asset
	fp, _ := scanner.ScanFileBytes("web/vendor/chart.min.js", minified, hybrid, &assets)
	oneElapsed := time.Since(oneStart)

	if len(multiFP.Findings) != 0 || len(fp.Findings) != 0 {
		t.Fatalf("expected 0 findings in benign JS, got multi=%d one=%d", len(multiFP.Findings), len(fp.Findings))
	}
	// Assert both linearity relative to the multi-line copy and an absolute cap (generous for -race).
	ratioLimit := max(3*multiElapsed, 250*time.Millisecond)
	if oneElapsed > ratioLimit || oneElapsed > 4*time.Second {
		t.Fatalf("minified JS scan took %v vs multi-line %v (limit: <=%v and <=4s; regression to quadratic exemption lookup)", oneElapsed, multiElapsed, ratioLimit)
	}

	// Confirm inline exemptions on single-line minified JS still work when findings are present.
	withExempt := append(append([]byte(nil), minified...), []byte("const o={ecdhCurve:\"prime256v1\"}; // latis-exempt: legacy partner\n")...)
	var exAssets []model.Asset
	exFP, _ := scanner.ScanFileBytes("web/vendor/exempt.min.js", withExempt, hybrid, &exAssets)
	if len(exFP.Findings) != 1 || !exFP.Findings[0].Exempted {
		t.Fatalf("expected 1 exempted finding on single-line minified JS, got %+v", exFP.Findings)
	}
}
