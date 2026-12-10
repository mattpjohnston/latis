package output_test

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/output"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
)

var updateGolden = flag.Bool("update-golden", false, "regenerate golden snapshot fixtures")

var (
	reCBOMSerial    = regexp.MustCompile(`"serialNumber": "urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"`)
	reCBOMTimestamp = regexp.MustCompile(`"timestamp": "([^"]+)"`)
)

func canonicalGoldenScanResult() *model.ScanResult {
	return &model.ScanResult{
		Repo:      "acme/edge-gateway",
		Policy:    string(policy.ProfileNSAHybrid2026),
		CommitSHA: "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
		Assets: []model.Asset{
			{
				BomRef:           "proto:tls:nginx.conf:4",
				Name:             "TLSv1.3",
				AssetType:        "protocol",
				File:             "deploy/nginx.conf",
				Line:             4,
				Posture:          model.PosturePQCReady,
				NISTQuantumLevel: 3,
				Protocol: &model.ProtocolDetails{
					Type:    "tls",
					Version: "1.3",
				},
			},
			{
				BomRef:           "alg:kem:nginx.conf:5",
				Name:             "X25519MLKEM768",
				AssetType:        "algorithm",
				Primitive:        "kem",
				OID:              "1.3.6.1.4.1.22554.5.6.1",
				File:             "deploy/nginx.conf",
				Line:             5,
				Posture:          model.PosturePQCReady,
				NISTQuantumLevel: 3,
			},
			{
				BomRef:           "alg:kem:nginx.conf:5",
				Name:             "X25519MLKEM768",
				AssetType:        "algorithm",
				Primitive:        "kem",
				File:             "deploy/nginx.conf",
				Line:             5,
				Posture:          model.PosturePQCReady,
				NISTQuantumLevel: 3,
			},
			{
				BomRef:           "alg:sig:certs/edge.pem:1",
				Name:             "ML-DSA-65",
				AssetType:        "algorithm",
				Primitive:        "signature",
				OID:              "2.16.840.1.101.3.4.3.18",
				File:             "certs/edge.pem",
				Line:             1,
				Posture:          model.PosturePQCReady,
				NISTQuantumLevel: 3,
			},
			{
				BomRef:           "alg:pk:certs/edge.pem:1",
				Name:             "ML-DSA-65",
				AssetType:        "algorithm",
				Primitive:        "signature",
				OID:              "2.16.840.1.101.3.4.3.18",
				File:             "certs/edge.pem",
				Line:             1,
				Posture:          model.PosturePQCReady,
				NISTQuantumLevel: 3,
			},
			{
				BomRef:           "cert:certs/edge.pem:0",
				Name:             "certs/edge.pem",
				AssetType:        "certificate",
				File:             "certs/edge.pem",
				Line:             1,
				Posture:          model.PosturePQCReady,
				NISTQuantumLevel: 3,
				Cert: &model.CertDetails{
					Subject:   "CN=edge.acme.internal",
					Issuer:    "CN=Acme Internal PQC CA",
					NotBefore: "2026-01-01T00:00:00Z",
					NotAfter:  "2027-01-01T00:00:00Z",
					SigAlgRef: "alg:sig:certs/edge.pem:1",
					PubKeyRef: "alg:pk:certs/edge.pem:1",
				},
			},
			{
				BomRef:           "alg:asym:pkg/auth/jwt.go:18",
				Name:             "RSA-2048",
				AssetType:        "algorithm",
				Primitive:        "signature",
				OID:              "1.2.840.113549.1.1.1",
				File:             "pkg/auth/jwt.go",
				Line:             18,
				Posture:          model.PostureQuantumVulnerable,
				NISTQuantumLevel: 0,
			},
		},
		ActiveFindings: []model.Finding{
			{
				Fingerprint: "latis-1111111111111111",
				RuleID:      policy.RuleDepFloor,
				File:        "go.mod",
				Line:        3,
				Message:     "Go directive 1.22 is below the Go 1.24 PQC TLS floor",
				Remediation: "Upgrade go.mod to go 1.24 or newer.",
				Severity:    model.SeverityWarning,
				Posture:     model.PostureQuantumVulnerable,
			},
			{
				Fingerprint: "latis-2222222222222222",
				RuleID:      policy.RuleCompatMismatch,
				File:        "cmd/server/tls.go",
				Line:        1,
				Message:     "Cross-file build mismatch: Go PQC TLS config (cmd/server/tls.go) references Go 1.24+ symbols, but go.mod pins Go < 1.24",
				Remediation: "Upgrade go.mod and Go builder images to Go >= 1.24.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			},
			{
				Fingerprint: "latis-3333333333333333",
				RuleID:      policy.RuleTLSVersion,
				File:        "cmd/server/tls.go",
				Line:        24,
				Message:     "TLS MinVersion allows TLS 1.2",
				Remediation: "Set MinVersion: tls.VersionTLS13.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			},
			{
				Fingerprint: "latis-4444444444444444",
				RuleID:      policy.RuleSSHKEX,
				File:        "infra/ssh/sshd_config",
				Line:        12,
				Message:     "OpenSSH KexAlgorithms uses classical-only key exchange",
				Remediation: "Prefer mlkem768x25519-sha256 in KexAlgorithms.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			},
			{
				Fingerprint: "latis-5555555555555555",
				RuleID:      policy.RuleCertWeak,
				File:        "certs/legacy.pem",
				Line:        0,
				Message:     "X.509 certificate uses RSA-2048 (< 3072-bit stopgap minimum)",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			},
			{
				Fingerprint: "latis-6666666666666666",
				RuleID:      policy.RuleAsymWeak,
				File:        "pkg/auth/jwt.go",
				Line:        18,
				Message:     "classical JWT signing algorithm 'RS256' is quantum-vulnerable",
				Remediation: "Migrate to ML-DSA-65 or an approved P-384/RSA-3072 stopgap.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			},
		},
	}
}

func normalizeCBOMDynamicFields(t *testing.T, raw []byte) []byte {
	t.Helper()
	if !reCBOMSerial.Match(raw) {
		t.Fatalf("CBOM missing valid RFC 4122 UUIDv4 serialNumber:\n%s", string(raw))
	}
	tsMatch := reCBOMTimestamp.FindSubmatch(raw)
	if len(tsMatch) != 2 {
		t.Fatalf("CBOM missing metadata.timestamp:\n%s", string(raw))
	}
	if _, err := time.Parse(time.RFC3339, string(tsMatch[1])); err != nil {
		t.Fatalf("CBOM metadata.timestamp %q is not valid RFC3339: %v", string(tsMatch[1]), err)
	}

	out := reCBOMSerial.ReplaceAll(raw, []byte(`"serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000000"`))
	out = reCBOMTimestamp.ReplaceAll(out, []byte(`"timestamp": "2026-01-01T00:00:00Z"`))
	return out
}

func assertGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	goldenPath := filepath.Join("testdata", "golden", name)
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o750); err != nil {
			t.Fatalf("create golden dir: %v", err)
		}
		if err := os.WriteFile(goldenPath, got, 0o600); err != nil {
			t.Fatalf("write golden %s: %v", goldenPath, err)
		}
		return
	}

	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden %s (run with -update-golden to generate): %v", goldenPath, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("golden mismatch for %s (re-run with `go test ./internal/output -run TestGolden -update-golden` if intentional)\n--- want (%d bytes) ---\n%s\n--- got (%d bytes) ---\n%s",
			name, len(want), string(want), len(got), string(got))
	}
}

func TestGoldenCBOM17(t *testing.T) {
	raw, err := output.RenderCBOM(canonicalGoldenScanResult(), "1.0.0-golden")
	if err != nil {
		t.Fatalf("RenderCBOM: %v", err)
	}
	normalized := normalizeCBOMDynamicFields(t, raw)
	assertGolden(t, "cbom_1_7.golden", normalized)
}

func TestGoldenSARIF210(t *testing.T) {
	raw, err := output.RenderSARIF(canonicalGoldenScanResult().ActiveFindings, "1.0.0-golden")
	if err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}
	assertGolden(t, "sarif_2_1_0.golden", raw)
}

func TestGoldenPRComment(t *testing.T) {
	diffRes := &model.DiffResult{
		Repo:         "acme/edge-gateway",
		Policy:       string(policy.ProfileNSAHybrid2026),
		Range:        "main..HEAD",
		ElapsedMS:    12.4,
		GateStatus:   model.GateFail,
		ChangedFiles: []string{"deploy/nginx.conf", "deploy/Dockerfile"},
		Regressions: []model.Finding{
			{
				Fingerprint: "latis-aaaa1111bbbb2222",
				RuleID:      policy.RuleGateTLSDowngrade,
				File:        "deploy/nginx.conf",
				Line:        9,
				Message:     "PQC TLS key exchange (X25519MLKEM768 | SecP384r1MLKEM1024) removed in deploy/nginx.conf",
				Remediation: "Preserve `X25519MLKEM768` | `SecP384r1MLKEM1024` as the preferred group.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			},
		},
		CompatIssues: []model.Finding{
			{
				Fingerprint: "latis-cccc3333dddd4444",
				RuleID:      policy.RuleCompatMismatch,
				File:        "deploy/nginx.conf",
				Line:        1,
				Message:     "Cross-file runtime mismatch: PQC proxy config (deploy/nginx.conf) requires OpenSSL >= 3.5, but container manifest (deploy/Dockerfile) pins OpenSSL < 3.5.",
				Remediation: "Upgrade deploy/Dockerfile to OpenSSL >= 3.5.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			},
		},
	}

	got := []byte(output.RenderPRMarkdown(diffRes))
	assertGolden(t, "pr_comment.golden", got)
}

func TestGoldenPlanMarkdown(t *testing.T) {
	remPlan := plan.Build(canonicalGoldenScanResult(), "main")
	got := []byte(plan.RenderMarkdown(remPlan))
	assertGolden(t, "plan_markdown.golden", got)
}
