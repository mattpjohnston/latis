package output_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/output"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestRenderCBOMAndSARIF(t *testing.T) {
	scan := &model.ScanResult{
		Repo:   "acme-edge",
		Policy: "nsa-hybrid-2026",
		Assets: []model.Asset{
			{BomRef: "alg:a:1", Name: "X25519MLKEM768", AssetType: "algorithm", Primitive: "kem", File: "nginx.conf", Line: 1, Posture: model.PosturePQCReady, NISTQuantumLevel: 3},
			{
				BomRef: "cert:c:0", Name: "c.pem", AssetType: "certificate", File: "c.pem", Line: 1, Posture: model.PosturePQCReady,
				Cert: &model.CertDetails{SigAlgRef: "alg:a:1", PubKeyRef: "alg:a:1"},
			},
		},
		ActiveFindings: []model.Finding{
			{Fingerprint: "latis-1234", RuleID: policy.RuleTLSVersion, File: "nginx.conf", Line: 5, Message: "TLS 1.2 enabled", Severity: model.SeverityError},
		},
	}

	cbomBytes, err := output.RenderCBOM(scan, "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	var cbom map[string]any
	if unmarshalErr := json.Unmarshal(cbomBytes, &cbom); unmarshalErr != nil {
		t.Fatal(unmarshalErr)
	}
	if cbom["bomFormat"] != "CycloneDX" || cbom["specVersion"] != "1.7" {
		t.Fatalf("unexpected CBOM header: %v %v", cbom["bomFormat"], cbom["specVersion"])
	}

	sarifBytes, err := output.RenderSARIF(scan.ActiveFindings, "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	var sarif map[string]any
	if unmarshalErr := json.Unmarshal(sarifBytes, &sarif); unmarshalErr != nil {
		t.Fatal(unmarshalErr)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("unexpected SARIF version: %v", sarif["version"])
	}

	md := output.RenderPRMarkdown(&model.DiffResult{
		Policy:     "nsa-hybrid-2026",
		GateStatus: model.GateFail,
		Regressions: []model.Finding{
			{RuleID: policy.RuleGateTLSDowngrade, File: "nginx.conf", Line: 9, Message: "PQC removed", Remediation: "Keep X25519MLKEM768"},
		},
	})
	if !strings.Contains(md, "<!-- latis-pqc-gate -->") || !strings.Contains(md, string(policy.RuleGateTLSDowngrade)) {
		t.Fatalf("unexpected PR markdown: %s", md)
	}
}
