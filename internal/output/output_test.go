package output_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/latis-sh/latis/internal/model"
	"github.com/latis-sh/latis/internal/output"
)

func TestRenderCBOMAndSARIF(t *testing.T) {
	scan := &model.ScanResult{
		Repo:   "acme-edge",
		Policy: "nsa-hybrid-2026",
		Assets: []model.Asset{
			{BomRef: "alg:a:1", Name: "X25519MLKEM768", AssetType: "algorithm", Primitive: "kem", File: "nginx.conf", Line: 1, Posture: model.PosturePQCReady, NISTQuantumLevel: 3},
			{BomRef: "cert:c:0", Name: "c.pem", AssetType: "certificate", File: "c.pem", Line: 1, Posture: model.PosturePQCReady, CertSigAlgRef: "alg:a:1", CertPubKeyRef: "alg:a:1"},
		},
		ActiveFindings: []model.Finding{
			{Fingerprint: "latis-1234", RuleID: "LATIS-TLS-001", File: "nginx.conf", Line: 5, Message: "TLS 1.2 enabled", Severity: model.SeverityError},
		},
	}

	cbomBytes, err := output.RenderCBOM(scan, "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	var cbom map[string]any
	if err := json.Unmarshal(cbomBytes, &cbom); err != nil {
		t.Fatal(err)
	}
	if cbom["bomFormat"] != "CycloneDX" || cbom["specVersion"] != "1.7" {
		t.Fatalf("unexpected CBOM header: %v %v", cbom["bomFormat"], cbom["specVersion"])
	}

	sarifBytes, err := output.RenderSARIF(scan.ActiveFindings, "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(sarifBytes, &sarif); err != nil {
		t.Fatal(err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("unexpected SARIF version: %v", sarif["version"])
	}

	md := output.RenderPRMarkdown(&model.DiffResult{
		Policy:     "nsa-hybrid-2026",
		GateStatus: "FAIL",
		Regressions: []model.Finding{
			{RuleID: "LATIS-GATE-001", File: "nginx.conf", Line: 9, Message: "PQC removed", Remediation: "Keep X25519MLKEM768"},
		},
	})
	if !strings.Contains(md, "<!-- latis-pqc-gate -->") || !strings.Contains(md, "LATIS-GATE-001") {
		t.Fatalf("unexpected PR markdown: %s", md)
	}
}
