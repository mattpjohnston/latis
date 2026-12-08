package scanner

import (
	"fmt"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	// Fallback raw-line regexes used ONLY when a Helm/Go template (.tpl or templated YAML)
	// fails YAML parsing; fallback mode detects weak findings only and never grants positive posture.
	reK8sSSLProtos  = regexp.MustCompile(`(?i)(?:nginx\.ingress\.kubernetes\.io/ssl-protocols|ssl[-_]protocols)\s*:\s*["']?([^"'\n#]+)["']?`)
	reK8sSSLCurves  = regexp.MustCompile(`(?i)(?:nginx\.ingress\.kubernetes\.io/ssl-ecdh-curve|ssl[-_]ecdh[-_]curve|ecdhCurves)\s*:\s*["']?([^"'\n#]+)["']?`)
	reEnvoyMinProto = regexp.MustCompile(`(?i)(?:minimumProtocolVersion|tls_minimum_protocol_version)\s*:\s*["']?(TLSv1_3|TLSv1_2|TLSv1_1|TLSv1_0|TLS_AUTO)["']?`)
)

func scanK8sAndHelmYAMLDocs(relPath string, docs []*yaml.Node, origLines []string, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	exempts := newFileExemptionCache(origLines)
	for _, doc := range docs {
		walkYAMLK8sNode(relPath, doc, exempts, fp, assets, isTest)
	}
}

func walkYAMLK8sNode(relPath string, node *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	if node == nil {
		return
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, child := range node.Content {
			walkYAMLK8sNode(relPath, child, exempts, fp, assets, isTest)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			kNode := resolveYAMLAlias(node.Content[i])
			vNode := resolveYAMLAlias(node.Content[i+1])
			if kNode != nil && kNode.Kind == yaml.ScalarNode && vNode != nil {
				keyLower := strings.ToLower(strings.TrimSpace(kNode.Value))
				if val, ok := yamlPlainStringScalar(vNode); ok {
					inspectK8sKeyValue(relPath, vNode.Line, keyLower, val, exempts, isTest, true, fp, assets)
				} else if keyLower == "ecdh_curves" || keyLower == "ecdhcurves" {
					if seqVal, ok := yamlPlainStringSequence(vNode); ok {
						inspectK8sKeyValue(relPath, vNode.Line, keyLower, seqVal, exempts, isTest, true, fp, assets)
					} else {
						walkYAMLK8sNode(relPath, vNode, exempts, fp, assets, isTest)
					}
				} else {
					walkYAMLK8sNode(relPath, vNode, exempts, fp, assets, isTest)
				}
			}
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
}

func yamlPlainStringSequence(node *yaml.Node) (string, bool) {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.SequenceNode || len(node.Content) == 0 {
		return "", false
	}
	parts := make([]string, 0, len(node.Content))
	for _, elem := range node.Content {
		if s, ok := yamlPlainStringScalar(elem); ok && s != "" {
			parts = append(parts, s)
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, ":"), true
}

func inspectK8sKeyValue(relPath string, lineNo int, keyLower, val string, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	val = strings.TrimSpace(val)
	if val == "" {
		return
	}
	switch keyLower {
	case "nginx.ingress.kubernetes.io/ssl-protocols", "ssl-protocols", "ssl_protocols":
		has13 := false
		hasLegacy := false
		for _, tok := range strings.Fields(strings.ReplaceAll(val, ",", " ")) {
			switch tok {
			case "TLSv1.3":
				has13 = true
			case "TLSv1", "TLSv1.0", "TLSv1.1", "TLSv1.2":
				hasLegacy = true
			}
		}
		if has13 && allowPositive {
			fp.TLS.HasTLS13 = true
			if !hasLegacy && assets != nil {
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("proto:%s:%d:k8s-tls", relPath, lineNo),
					Name:      "K8s TLS (" + val + ")",
					AssetType: "protocol",
					File:      relPath,
					Line:      lineNo,
					Posture:   model.PosturePQCReady,
					Protocol:  &model.ProtocolDetails{Type: "tls", Version: val},
				})
			}
		}
		if hasLegacy {
			exempt, exemptNote := exempts.lookup(lineNo)
			fp.TLS.HasLegacyTLS = true
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "k8s-ssl-protocols:"+val),
				RuleID:      policy.RuleTLSVersion, File: relPath, Line: lineNo,
				Message:     fmt.Sprintf("Kubernetes/Helm TLS configuration permits classical TLS < 1.3: %s", val),
				Remediation: "Restrict ingress/mesh TLS protocol to `TLSv1.3` where peers allow.",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
				Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
			})
		}

	case "nginx.ingress.kubernetes.io/ssl-ecdh-curve", "ssl-ecdh-curve", "ssl_ecdh_curve", "ecdhcurves", "ecdh_curves":
		if val == "[" {
			return
		}
		if isPQCTLSGroup(val) {
			if allowPositive {
				fp.TLS.HasHybridKEX = true
				if assets != nil {
					*assets = append(*assets, model.Asset{
						BomRef:           fmt.Sprintf("alg:%s:%d:k8s-kex", relPath, lineNo),
						Name:             val,
						AssetType:        "algorithm",
						Primitive:        "kem",
						File:             relPath,
						Line:             lineNo,
						Posture:          model.PosturePQCReady,
						NISTQuantumLevel: 3,
					})
				}
			}
		} else {
			exempt, exemptNote := exempts.lookup(lineNo)
			fp.TLS.HasClassicalOnlyKEX = true
			if assets != nil {
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("alg:%s:%d:k8s-kex", relPath, lineNo),
					Name:      val,
					AssetType: "algorithm",
					Primitive: "key-agree",
					File:      relPath,
					Line:      lineNo,
					Posture:   model.PostureQuantumVulnerable,
				})
			}
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "k8s-curves:"+val),
				RuleID:      policy.RuleTLSKEX, File: relPath, Line: lineNo,
				Message:     fmt.Sprintf("Kubernetes/Helm TLS curve list restricts KEX to classical-only groups: %s", val),
				Remediation: "Set `X25519MLKEM768:SecP384r1MLKEM1024` on ingress controllers built with OpenSSL >= 3.5 or Envoy >= 1.34.",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
				Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
			})
		}

	case "minimumprotocolversion", "tls_minimum_protocol_version":
		switch strings.ToUpper(val) {
		case "TLSV1_3":
			if allowPositive {
				fp.TLS.HasTLS13 = true
				if assets != nil {
					*assets = append(*assets, model.Asset{
						BomRef:    fmt.Sprintf("proto:%s:%d:envoy-tls", relPath, lineNo),
						Name:      "Envoy TLS (" + val + ")",
						AssetType: "protocol",
						File:      relPath,
						Line:      lineNo,
						Posture:   model.PosturePQCReady,
						Protocol:  &model.ProtocolDetails{Type: "tls", Version: val},
					})
				}
			}
		case "TLSV1_2", "TLSV1_1", "TLSV1_0", "TLS_AUTO":
			exempt, exemptNote := exempts.lookup(lineNo)
			fp.TLS.HasLegacyTLS = true
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "envoy-min-proto:"+val),
				RuleID:      policy.RuleTLSVersion, File: relPath, Line: lineNo,
				Message:     fmt.Sprintf("Envoy/Istio TLS minimum protocol %q permits classical TLS < 1.3", val),
				Remediation: "Set `minimumProtocolVersion: TLSv1_3` (Envoy >= 1.34 enables X25519MLKEM768).",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
				Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
			})
		}
	}
}

// scanK8sAndHelmRawFindingsOnly scans unparseable Helm/Go templates for weak findings only.
// Positive posture is never granted from raw-line fallback.
func scanK8sAndHelmRawFindingsOnly(relPath string, origLines []string, fp *model.FilePosture, isTest bool) {
	exempts := newFileExemptionCache(origLines)
	for idx, line := range origLines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := reK8sSSLProtos.FindStringSubmatch(line); m != nil {
			inspectK8sKeyValue(relPath, lineNo, "ssl-protocols", m[1], exempts, isTest, false, fp, nil)
		}
		if m := reK8sSSLCurves.FindStringSubmatch(line); m != nil {
			inspectK8sKeyValue(relPath, lineNo, "ssl-ecdh-curve", m[1], exempts, isTest, false, fp, nil)
		}
		if m := reEnvoyMinProto.FindStringSubmatch(line); m != nil {
			inspectK8sKeyValue(relPath, lineNo, "minimumprotocolversion", m[1], exempts, isTest, false, fp, nil)
		}
	}
}
