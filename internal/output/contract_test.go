package output_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/output"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/rollup"
)

type contractCBOMDoc struct {
	Schema       string `json:"$schema"`
	BOMFormat    string `json:"bomFormat"`
	SpecVersion  string `json:"specVersion"`
	SerialNumber string `json:"serialNumber"`
	Version      int    `json:"version"`
	Metadata     struct {
		Timestamp string `json:"timestamp"`
		Tools     struct {
			Components []struct {
				Type    string `json:"type"`
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"components"`
		} `json:"tools"`
		Component struct {
			Type    string `json:"type"`
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"component"`
	} `json:"metadata"`
	Components []struct {
		Type             string `json:"type"`
		BOMRef           string `json:"bom-ref"`
		Name             string `json:"name"`
		CryptoProperties struct {
			AssetType           string `json:"assetType"`
			OID                 string `json:"oid"`
			AlgorithmProperties *struct {
				Primitive                string `json:"primitive"`
				NISTQuantumSecurityLevel int    `json:"nistQuantumSecurityLevel"`
			} `json:"algorithmProperties"`
			CertificateProperties *struct {
				SubjectName           string `json:"subjectName"`
				IssuerName            string `json:"issuerName"`
				NotValidBefore        string `json:"notValidBefore"`
				NotValidAfter         string `json:"notValidAfter"`
				SignatureAlgorithmRef string `json:"signatureAlgorithmRef"`
				SubjectPublicKeyRef   string `json:"subjectPublicKeyRef"`
			} `json:"certificateProperties"`
			ProtocolProperties *struct {
				Type    string `json:"type"`
				Version string `json:"version"`
			} `json:"protocolProperties"`
		} `json:"cryptoProperties"`
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	} `json:"components"`
}

type contractSARIFDoc struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name           string `json:"name"`
				Version        string `json:"version"`
				InformationURI string `json:"informationUri"`
				Rules          []struct {
					ID               string `json:"id"`
					Name             string `json:"name"`
					ShortDescription struct {
						Text string `json:"text"`
					} `json:"shortDescription"`
					FullDescription struct {
						Text string `json:"text"`
					} `json:"fullDescription"`
					DefaultConfiguration struct {
						Level string `json:"level"`
					} `json:"defaultConfiguration"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
			PartialFingerprints map[string]string `json:"partialFingerprints"`
		} `json:"results"`
	} `json:"runs"`
}

var validCycloneDXAssetTypes = map[string]bool{
	"algorithm":               true,
	"certificate":             true,
	"protocol":                true,
	"related-crypto-material": true,
}

var validSARIFLevels = map[string]bool{
	"error":   true,
	"warning": true,
	"note":    true,
}

var reUUIDv4Suffix = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestCycloneDX17ContractAndRollupRoundTrip(t *testing.T) {
	scan := &model.ScanResult{
		Repo:      "acme/payments-core",
		Policy:    string(policy.ProfileNSAHybrid2026),
		CommitSHA: "deadbeef0123456789abcdef0123456789abcdef",
		Assets: []model.Asset{
			{
				BomRef:           "proto:tls:gateway.conf:10",
				Name:             "TLSv1.3",
				AssetType:        "protocol",
				File:             "gateway.conf",
				Line:             10,
				Posture:          model.PosturePQCReady,
				NISTQuantumLevel: 3,
				Protocol: &model.ProtocolDetails{
					Type:    "tls",
					Version: "1.3",
				},
			},
			{
				BomRef:           "alg:kem:gateway.conf:11",
				Name:             "X25519MLKEM768",
				AssetType:        "algorithm",
				Primitive:        "kem",
				OID:              "1.3.6.1.4.1.22554.5.6.1",
				File:             "gateway.conf",
				Line:             11,
				Posture:          model.PosturePQCReady,
				NISTQuantumLevel: 3,
			},
			{
				BomRef:           "alg:hash:signer.go:22",
				Name:             "SHA-384",
				AssetType:        "algorithm",
				Primitive:        "hash",
				OID:              "2.16.840.1.101.3.4.2.2",
				File:             "signer.go",
				Line:             22,
				Posture:          model.PostureQuantumSafe,
				NISTQuantumLevel: 3,
			},
			{
				BomRef:           "alg:sig:certs/mtls.pem:1",
				Name:             "ECDSA-P384",
				AssetType:        "algorithm",
				Primitive:        "signature",
				OID:              "1.2.840.10045.4.3.3",
				File:             "certs/mtls.pem",
				Line:             1,
				Posture:          model.PostureStopgap,
				NISTQuantumLevel: 0,
			},
			{
				BomRef:           "alg:pk:certs/mtls.pem:1",
				Name:             "RSA-3072",
				AssetType:        "algorithm",
				Primitive:        "pke",
				OID:              "1.2.840.113549.1.1.1",
				File:             "certs/mtls.pem",
				Line:             1,
				Posture:          model.PostureStopgap,
				NISTQuantumLevel: 0,
			},
			{
				BomRef:           "cert:certs/mtls.pem:0",
				Name:             "certs/mtls.pem",
				AssetType:        "certificate",
				File:             "certs/mtls.pem",
				Line:             1,
				Posture:          model.PostureStopgap,
				NISTQuantumLevel: 0,
				Cert: &model.CertDetails{
					Subject:   "CN=payments.acme.internal",
					Issuer:    "CN=Acme Internal CA",
					NotBefore: "2026-01-01T00:00:00Z",
					NotAfter:  "2027-01-01T00:00:00Z",
					SigAlgRef: "alg:sig:certs/mtls.pem:1",
					PubKeyRef: "alg:pk:certs/mtls.pem:1",
				},
			},
			{
				BomRef:           "alg:vuln:legacy.go:42",
				Name:             "RSA-2048",
				AssetType:        "algorithm",
				Primitive:        "signature",
				OID:              "1.2.840.113549.1.1.1",
				File:             "legacy.go",
				Line:             42,
				Posture:          model.PostureQuantumVulnerable,
				NISTQuantumLevel: 0,
			},
		},
	}

	raw, err := output.RenderCBOM(scan, "1.2.3")
	if err != nil {
		t.Fatalf("RenderCBOM: %v", err)
	}

	var doc contractCBOMDoc
	if unmarshalErr := json.Unmarshal(raw, &doc); unmarshalErr != nil {
		t.Fatalf("unmarshal CBOM: %v", unmarshalErr)
	}

	if doc.BOMFormat != "CycloneDX" {
		t.Fatalf("bomFormat = %q, want CycloneDX", doc.BOMFormat)
	}
	if doc.SpecVersion != "1.7" {
		t.Fatalf("specVersion = %q, want 1.7", doc.SpecVersion)
	}
	if doc.Version != 1 {
		t.Fatalf("version = %d, want 1", doc.Version)
	}
	if !strings.HasPrefix(doc.SerialNumber, "urn:uuid:") || !reUUIDv4Suffix.MatchString(doc.SerialNumber) {
		t.Fatalf("serialNumber = %q, want valid urn:uuid:<v4>", doc.SerialNumber)
	}
	if doc.Metadata.Timestamp == "" {
		t.Fatalf("metadata.timestamp must be non-empty")
	}
	if _, parseErr := time.Parse(time.RFC3339, doc.Metadata.Timestamp); parseErr != nil {
		t.Fatalf("metadata.timestamp %q is not valid RFC3339: %v", doc.Metadata.Timestamp, parseErr)
	}
	if len(doc.Metadata.Tools.Components) == 0 || doc.Metadata.Tools.Components[0].Name != "latis" || doc.Metadata.Tools.Components[0].Version != "1.2.3" {
		t.Fatalf("unexpected metadata.tools.components: %+v", doc.Metadata.Tools.Components)
	}
	if doc.Metadata.Component.Name != scan.Repo || doc.Metadata.Component.Version != scan.CommitSHA {
		t.Fatalf("unexpected metadata.component: %+v", doc.Metadata.Component)
	}
	if len(doc.Components) != len(scan.Assets) {
		t.Fatalf("components len = %d, want %d", len(doc.Components), len(scan.Assets))
	}

	bomRefs := make(map[string]bool, len(doc.Components))
	for i, c := range doc.Components {
		if c.Type != "cryptographic-asset" {
			t.Errorf("component[%d].type = %q, want cryptographic-asset", i, c.Type)
		}
		if c.BOMRef == "" {
			t.Errorf("component[%d].bom-ref must be non-empty", i)
		}
		if bomRefs[c.BOMRef] {
			t.Errorf("duplicate bom-ref %q", c.BOMRef)
		}
		bomRefs[c.BOMRef] = true

		if !validCycloneDXAssetTypes[c.CryptoProperties.AssetType] {
			t.Errorf("component[%d].cryptoProperties.assetType = %q is invalid", i, c.CryptoProperties.AssetType)
		}
		switch c.CryptoProperties.AssetType {
		case "algorithm":
			if c.CryptoProperties.AlgorithmProperties == nil {
				t.Errorf("algorithm component %q missing algorithmProperties", c.BOMRef)
			}
		case "certificate":
			if c.CryptoProperties.CertificateProperties == nil {
				t.Errorf("certificate component %q missing certificateProperties", c.BOMRef)
			}
		case "protocol":
			if c.CryptoProperties.ProtocolProperties == nil {
				t.Errorf("protocol component %q missing protocolProperties", c.BOMRef)
			}
		}

		props := map[string]string{}
		for _, p := range c.Properties {
			props[p.Name] = p.Value
		}
		for _, reqProp := range []string{"latis:posture", "latis:file", "latis:policy"} {
			if props[reqProp] == "" {
				t.Errorf("component %q missing required property %q", c.BOMRef, reqProp)
			}
		}
	}

	certCount := 0
	for _, c := range doc.Components {
		if c.CryptoProperties.AssetType != "certificate" || c.CryptoProperties.CertificateProperties == nil {
			continue
		}
		certCount++
		cp := c.CryptoProperties.CertificateProperties
		if cp.SignatureAlgorithmRef != "" && !bomRefs[cp.SignatureAlgorithmRef] {
			t.Errorf("certificate %q signatureAlgorithmRef %q does not reference an existing component bom-ref", c.BOMRef, cp.SignatureAlgorithmRef)
		}
		if cp.SubjectPublicKeyRef != "" && !bomRefs[cp.SubjectPublicKeyRef] {
			t.Errorf("certificate %q subjectPublicKeyRef %q does not reference an existing component bom-ref", c.BOMRef, cp.SubjectPublicKeyRef)
		}
	}
	if certCount == 0 {
		t.Fatalf("expected at least one certificate component in contract test")
	}

	// Lossless round-trip through rollup.AggregateFiles.
	cbomPath := filepath.Join(t.TempDir(), "payments-core.cbom.json")
	if writeErr := os.WriteFile(cbomPath, raw, 0o600); writeErr != nil {
		t.Fatalf("write temp CBOM: %v", writeErr)
	}
	sum, err := rollup.AggregateFiles([]string{cbomPath})
	if err != nil {
		t.Fatalf("rollup.AggregateFiles: %v", err)
	}

	if sum.TotalRepos != 1 {
		t.Fatalf("rollup TotalRepos = %d, want 1", sum.TotalRepos)
	}
	if sum.TotalAssets != len(scan.Assets) {
		t.Fatalf("rollup TotalAssets = %d, want %d", sum.TotalAssets, len(scan.Assets))
	}
	if sum.PQCReady != 2 || sum.Stopgap != 3 || sum.QuantumSafe != 1 || sum.QuantumVulnerable != 1 {
		t.Fatalf("rollup posture counts mismatch: got pqc=%d stopgap=%d safe=%d vuln=%d, want 2/3/1/1",
			sum.PQCReady, sum.Stopgap, sum.QuantumSafe, sum.QuantumVulnerable)
	}
	if len(sum.Repos) != 1 || sum.Repos[0].Repo != scan.Repo || sum.Repos[0].CommitSHA != scan.CommitSHA {
		t.Fatalf("rollup repo metadata mismatch: %+v", sum.Repos)
	}
	if len(sum.Assets) != len(scan.Assets) {
		t.Fatalf("rollup flat asset rows = %d, want %d", len(sum.Assets), len(scan.Assets))
	}
	byRef := make(map[string]rollup.EstateAsset, len(sum.Assets))
	for _, a := range sum.Assets {
		byRef[a.BomRef] = a
	}
	for _, want := range scan.Assets {
		got, ok := byRef[want.BomRef]
		if !ok {
			t.Errorf("rollup missing asset %q", want.BomRef)
			continue
		}
		if got.Name != want.Name || got.AssetType != want.AssetType || got.Posture != string(want.Posture) || got.File != want.File || got.Line != want.Line || got.Policy != scan.Policy {
			t.Errorf("rollup asset %q mismatch:\n got: %+v\nwant: %+v", want.BomRef, got, want)
		}
		if want.AssetType == "algorithm" && (got.Primitive != want.Primitive || got.NISTQuantumLevel != want.NISTQuantumLevel) {
			t.Errorf("rollup algorithm fields mismatch for %q: got primitive=%q level=%d, want %q/%d",
				want.BomRef, got.Primitive, got.NISTQuantumLevel, want.Primitive, want.NISTQuantumLevel)
		}
	}
}

func TestSARIF210Contract(t *testing.T) {
	findings := []model.Finding{
		{
			Fingerprint: "latis-1000000000000001",
			RuleID:      policy.RuleTLSVersion,
			File:        "server.go",
			Line:        14,
			Message:     "TLS 1.2 enabled",
			Remediation: "Use tls.VersionTLS13",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
		},
		{
			Fingerprint: "latis-1000000000000002",
			RuleID:      policy.RuleTLSKEX,
			File:        "nginx.conf",
			Line:        7,
			Message:     "Classical-only TLS curves configured",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
		},
		{
			Fingerprint: "latis-1000000000000003",
			RuleID:      policy.RuleDepFloor,
			File:        "go.mod",
			Line:        3,
			Message:     "Go version below 1.24",
			Severity:    model.SeverityWarning,
			Posture:     model.PostureQuantumVulnerable,
		},
		{
			Fingerprint: "latis-1000000000000004",
			RuleID:      policy.RuleCertWeak,
			File:        "certs/leaf.pem",
			Line:        0, // must be clamped to >= 1 in SARIF output
			Message:     "RSA-2048 certificate detected",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
		},
		{
			Fingerprint: "latis-1000000000000005",
			RuleID:      policy.RuleSSHAuth,
			File:        "sshd_config",
			Line:        20,
			Message:     "Bare ssh-ed25519 host key stopgap",
			Severity:    model.SeverityNote,
			Posture:     model.PostureStopgap,
		},
		{
			Fingerprint: "latis-1000000000000006",
			RuleID:      policy.RuleGateTLSDowngrade,
			File:        "nginx.conf",
			Line:        9,
			Message:     "Hybrid ML-KEM group removed",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
		},
	}

	raw, err := output.RenderSARIF(findings, "1.2.3")
	if err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}

	var doc contractSARIFDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}

	if doc.Version != "2.1.0" {
		t.Fatalf("version = %q, want 2.1.0", doc.Version)
	}
	if !strings.Contains(doc.Schema, "sarif-2.1.0.json") && !strings.Contains(doc.Schema, "sarif-schema-2.1.0.json") {
		t.Fatalf("$schema = %q, expected SARIF 2.1.0 schema URI", doc.Schema)
	}
	if len(doc.Runs) == 0 {
		t.Fatalf("runs must be non-empty")
	}

	run := doc.Runs[0]
	if run.Tool.Driver.Name != "latis" || run.Tool.Driver.Version != "1.2.3" {
		t.Fatalf("unexpected tool.driver: %+v", run.Tool.Driver)
	}
	if len(run.Tool.Driver.Rules) == 0 {
		t.Fatalf("tool.driver.rules must be non-empty")
	}

	knownRules := make(map[string]bool, len(run.Tool.Driver.Rules))
	for _, r := range run.Tool.Driver.Rules {
		if r.ID == "" {
			t.Errorf("rule with empty id")
		}
		if knownRules[r.ID] {
			t.Errorf("duplicate rule id %q", r.ID)
		}
		knownRules[r.ID] = true
		if !validSARIFLevels[r.DefaultConfiguration.Level] {
			t.Errorf("rule %q has invalid defaultConfiguration.level %q", r.ID, r.DefaultConfiguration.Level)
		}
	}

	if len(run.Results) != len(findings) {
		t.Fatalf("results len = %d, want %d", len(run.Results), len(findings))
	}
	for i, res := range run.Results {
		if !knownRules[res.RuleID] {
			t.Errorf("result[%d].ruleId %q not found in runs[0].tool.driver.rules", i, res.RuleID)
		}
		if !validSARIFLevels[res.Level] {
			t.Errorf("result[%d].level %q must be error|warning|note", i, res.Level)
		}
		if res.Message.Text == "" {
			t.Errorf("result[%d].message.text must be non-empty", i)
		}
		if len(res.Locations) == 0 {
			t.Errorf("result[%d].locations must be non-empty", i)
		} else {
			loc := res.Locations[0].PhysicalLocation
			if loc.ArtifactLocation.URI == "" {
				t.Errorf("result[%d] artifactLocation.uri must be non-empty", i)
			}
			if loc.Region.StartLine < 1 {
				t.Errorf("result[%d] region.startLine = %d, want >= 1", i, loc.Region.StartLine)
			}
		}
		fp := res.PartialFingerprints["latisFingerprint/v1"]
		if fp == "" {
			t.Errorf("result[%d] missing non-empty partialFingerprints[latisFingerprint/v1]", i)
		} else if fp != string(findings[i].Fingerprint) {
			t.Errorf("result[%d] fingerprint = %q, want %q", i, fp, findings[i].Fingerprint)
		}
	}

	// Default PQC-only SARIF must not emit hardening pack rules.
	for _, id := range []model.RuleID{
		policy.RuleHardeningWAF,
		policy.RuleHardeningAccess,
		policy.RuleHardeningAPISchema,
		policy.RuleHardeningExposureDrift,
		policy.RuleGateHardeningRegression,
	} {
		if knownRules[string(id)] {
			t.Errorf("PQC-only SARIF unexpectedly included hardening rule %q", id)
		}
	}
}

func TestSARIF210HardeningPackRulesIncluded(t *testing.T) {
	findings := []model.Finding{
		{
			Fingerprint: "latis-2000000000000001",
			RuleID:      policy.RuleHardeningWAF,
			File:        "infra/alb.tf",
			Line:        12,
			Message:     "Public ALB lacks WAF association",
			Remediation: "Attach an AWS WAFv2 Web ACL or explicit rate limit.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
		},
		{
			Fingerprint: "latis-2000000000000002",
			RuleID:      policy.RuleHardeningAccess,
			File:        "infra/iam.tf",
			Line:        8,
			Message:     "Wildcard IAM action and resource",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
		},
	}

	raw, err := output.RenderSARIF(findings, "1.2.3")
	if err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}

	var doc contractSARIFDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("runs len = %d, want 1", len(doc.Runs))
	}

	knownRules := make(map[string]bool, len(doc.Runs[0].Tool.Driver.Rules))
	for _, r := range doc.Runs[0].Tool.Driver.Rules {
		if knownRules[r.ID] {
			t.Errorf("duplicate rule id %q", r.ID)
		}
		knownRules[r.ID] = true
		if !validSARIFLevels[r.DefaultConfiguration.Level] {
			t.Errorf("rule %q has invalid level %q", r.ID, r.DefaultConfiguration.Level)
		}
	}

	for _, want := range []model.RuleID{
		policy.RuleHardeningWAF,
		policy.RuleHardeningAccess,
		policy.RuleHardeningAPISchema,
		policy.RuleHardeningExposureDrift,
		policy.RuleGateHardeningRegression,
	} {
		if !knownRules[string(want)] {
			t.Errorf("expected hardening rule %q in tool.driver.rules", want)
		}
	}

	if len(doc.Runs[0].Results) != len(findings) {
		t.Fatalf("results len = %d, want %d", len(doc.Runs[0].Results), len(findings))
	}
	for i, res := range doc.Runs[0].Results {
		if !knownRules[res.RuleID] {
			t.Errorf("result[%d].ruleId %q missing from tool.driver.rules", i, res.RuleID)
		}
	}
}

func TestSARIF210RenderForPackEmptyFindings(t *testing.T) {
	parseRules := func(t *testing.T, raw []byte) map[string]bool {
		t.Helper()
		var doc contractSARIFDoc
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal SARIF: %v", err)
		}
		if len(doc.Runs) != 1 {
			t.Fatalf("runs len = %d, want 1", len(doc.Runs))
		}
		out := make(map[string]bool, len(doc.Runs[0].Tool.Driver.Rules))
		for _, r := range doc.Runs[0].Tool.Driver.Rules {
			if out[r.ID] {
				t.Errorf("duplicate rule id %q", r.ID)
			}
			out[r.ID] = true
		}
		return out
	}

	t.Run("hardening_pack_declares_only_hardening_rules_on_clean_scan", func(t *testing.T) {
		raw, err := output.RenderSARIFForPack(nil, "test", model.PackHardening)
		if err != nil {
			t.Fatalf("RenderSARIFForPack(hardening): %v", err)
		}
		rules := parseRules(t, raw)
		for _, want := range []model.RuleID{
			policy.RuleHardeningWAF,
			policy.RuleHardeningAccess,
			policy.RuleHardeningAPISchema,
			policy.RuleHardeningExposureDrift,
			policy.RuleGateHardeningRegression,
		} {
			if !rules[string(want)] {
				t.Errorf("expected hardening rule %q in clean PackHardening SARIF", want)
			}
		}
		if rules[string(policy.RuleTLSVersion)] || rules[string(policy.RuleTLSKEX)] || rules[string(policy.RuleGateTLSDowngrade)] {
			t.Errorf("unexpected PQC rules in clean PackHardening SARIF: %v", rules)
		}
	})

	t.Run("all_pack_declares_both_pqc_and_hardening_rules_on_clean_scan", func(t *testing.T) {
		raw, err := output.RenderSARIFForPack(nil, "test", model.PackAll)
		if err != nil {
			t.Fatalf("RenderSARIFForPack(all): %v", err)
		}
		rules := parseRules(t, raw)
		if !rules[string(policy.RuleTLSVersion)] || !rules[string(policy.RuleHardeningWAF)] || !rules[string(policy.RuleGateHardeningRegression)] {
			t.Errorf("expected both PQC and hardening rules in PackAll SARIF, got %v", rules)
		}
	})

	t.Run("empty_pack_defaults_to_pqc_only", func(t *testing.T) {
		raw, err := output.RenderSARIFForPack(nil, "test", "")
		if err != nil {
			t.Fatalf("RenderSARIFForPack(empty): %v", err)
		}
		rules := parseRules(t, raw)
		if !rules[string(policy.RuleTLSVersion)] {
			t.Errorf("expected PQC rule %q for empty pack default", policy.RuleTLSVersion)
		}
		if rules[string(policy.RuleHardeningWAF)] || rules[string(policy.RuleGateHardeningRegression)] {
			t.Errorf("unexpected hardening rules for empty pack default: %v", rules)
		}
	})
}

func TestCBOMIsTestPropertyAndSARIFRevisionMetadata(t *testing.T) {
	t.Parallel()

	scan := &model.ScanResult{
		Repo:      "acme/test-assets",
		Policy:    string(policy.ProfileNSAHybrid2026),
		CommitSHA: "deadbeef0123456789abcdef0123456789abcdef",
		Assets: []model.Asset{
			{
				BomRef:           "alg:prod:server.go:10",
				Name:             "X25519MLKEM768",
				AssetType:        "algorithm",
				Primitive:        "kem",
				File:             "server.go",
				Line:             10,
				Posture:          model.PosturePQCReady,
				NISTQuantumLevel: 3,
				IsTest:           false,
			},
			{
				BomRef:           "alg:test:server_test.go:20",
				Name:             "RSA-2048",
				AssetType:        "algorithm",
				Primitive:        "signature",
				File:             "server_test.go",
				Line:             20,
				Posture:          model.PostureQuantumVulnerable,
				NISTQuantumLevel: 0,
				IsTest:           true,
			},
		},
	}

	rawCBOM, err := output.RenderCBOM(scan, "1.2.3")
	if err != nil {
		t.Fatalf("RenderCBOM: %v", err)
	}
	var cbom contractCBOMDoc
	if unmarshalErr := json.Unmarshal(rawCBOM, &cbom); unmarshalErr != nil {
		t.Fatalf("unmarshal CBOM: %v", unmarshalErr)
	}
	if len(cbom.Components) != 2 {
		t.Fatalf("expected 2 CBOM components, got %d", len(cbom.Components))
	}
	for _, c := range cbom.Components {
		hasIsTest := false
		var isTestVal string
		for _, p := range c.Properties {
			if p.Name == "latis:is_test" {
				hasIsTest = true
				isTestVal = p.Value
			}
		}
		switch c.BOMRef {
		case "alg:prod:server.go:10":
			if hasIsTest {
				t.Errorf("non-test asset %q must omit latis:is_test property, got %q", c.BOMRef, isTestVal)
			}
		case "alg:test:server_test.go:20":
			if !hasIsTest || isTestVal != "true" {
				t.Errorf("test asset %q expected latis:is_test=true, got present=%v val=%q", c.BOMRef, hasIsTest, isTestVal)
			}
		}
	}

	// Verify rollup reads latis:is_test=true cleanly.
	cbomFile := filepath.Join(t.TempDir(), "test-assets.cbom.json")
	if writeErr := os.WriteFile(cbomFile, rawCBOM, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	rolled, err := rollup.AggregateFiles([]string{cbomFile})
	if err != nil {
		t.Fatalf("rollup.AggregateFiles: %v", err)
	}
	if rolled.TotalAssets != 1 || rolled.TestAssets != 1 {
		t.Fatalf("expected rollup to count 1 prod asset and 1 test asset, got %+v", rolled)
	}

	// SARIF omits properties when CommitSHA is empty, and includes commit_sha when present.
	rawNoSHA, err := output.RenderSARIFWithOptions(nil, "1.2.3", output.SARIFOptions{Pack: model.PackPQC})
	if err != nil {
		t.Fatalf("RenderSARIFWithOptions(no sha): %v", err)
	}
	if strings.Contains(string(rawNoSHA), `"properties"`) || strings.Contains(string(rawNoSHA), `"commit_sha"`) {
		t.Fatalf("SARIF without CommitSHA must omit run.properties:\n%s", string(rawNoSHA))
	}

	rawWithSHA, err := output.RenderSARIFWithOptions(nil, "1.2.3", output.SARIFOptions{
		Pack:             model.PackAll,
		CommitSHA:        scan.CommitSHA,
		WorkingTreeDirty: true,
	})
	if err != nil {
		t.Fatalf("RenderSARIFWithOptions(with sha): %v", err)
	}
	var sarifMap struct {
		Runs []struct {
			Properties struct {
				CommitSHA        string `json:"commit_sha"`
				WorkingTreeDirty bool   `json:"working_tree_dirty"`
			} `json:"properties"`
		} `json:"runs"`
	}
	if unmarshalErr := json.Unmarshal(rawWithSHA, &sarifMap); unmarshalErr != nil {
		t.Fatalf("unmarshal SARIF with revision: %v", unmarshalErr)
	}
	if len(sarifMap.Runs) != 1 || sarifMap.Runs[0].Properties.CommitSHA != scan.CommitSHA || !sarifMap.Runs[0].Properties.WorkingTreeDirty {
		t.Fatalf("unexpected SARIF revision properties: %+v", sarifMap.Runs)
	}
}
