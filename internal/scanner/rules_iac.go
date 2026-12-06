package scanner

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const cfnListenerWindowLines = 25

var (
	reTFALBListener = regexp.MustCompile(`(?s)resource\s+"aws_lb_listener"\s+"([^"]+)"\s*\{([^}]*)\}`)
	reTFSSLPolicy   = regexp.MustCompile(`ssl_policy\s*=\s*"([^"]+)"`)
	reTFHTTPSProto  = regexp.MustCompile(`protocol\s*=\s*"(HTTPS|TLS)"`)
	reTFKMSSpec     = regexp.MustCompile(`customer_master_key_spec\s*=\s*"([^"]+)"`)

	reCFNListenerType = regexp.MustCompile(`(?i)AWS::ElasticLoadBalancingV2::Listener`)
	reCFNSSLPolicy    = regexp.MustCompile(`(?i)["']?SslPolicy["']?\s*:\s*["']?([A-Za-z0-9._-]+)["']?`)
	reCFNHTTPSProto   = regexp.MustCompile(`(?i)["']?Protocol["']?\s*:\s*["']?(HTTPS|TLS)["']?`)
	reCFNKMSKeySpec   = regexp.MustCompile(`(?i)["']?KeySpec["']?\s*:\s*["']?([A-Za-z0-9_]+)["']?`)

	reK8sSSLProtos  = regexp.MustCompile(`(?i)(?:nginx\.ingress\.kubernetes\.io/ssl-protocols|ssl[-_]protocols)\s*:\s*["']?([^"'\n#]+)["']?`)
	reK8sSSLCurves  = regexp.MustCompile(`(?i)(?:nginx\.ingress\.kubernetes\.io/ssl-ecdh-curve|ssl[-_]ecdh[-_]curve|ecdhCurves)\s*:\s*["']?([^"'\n#]+)["']?`)
	reEnvoyMinProto = regexp.MustCompile(`(?i)(?:minimumProtocolVersion|tls_minimum_protocol_version)\s*:\s*["']?(TLSv1_3|TLSv1_2|TLSv1_1|TLSv1_0|TLS_AUTO)["']?`)
)

func scanIaCAndK8s(relPath string, content string, lines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset) {
	ext := strings.ToLower(filepath.Ext(relPath))
	isTest := isTestPath(relPath)

	switch ext {
	case ".tf":
		scanTerraformAWS(relPath, content, lines, pol, fp, assets, isTest)
	case ".yaml", ".yml", ".json", ".tpl":
		if strings.Contains(content, "AWSTemplateFormatVersion") || reCFNListenerType.MatchString(content) || strings.Contains(content, "AWS::KMS::Key") {
			scanCloudFormation(relPath, lines, pol, fp, assets, isTest)
		}
		if ext != ".json" {
			scanK8sAndHelm(relPath, lines, fp, assets, isTest)
		}
	}
}

func scanTerraformAWS(relPath string, content string, lines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	for _, loc := range reTFALBListener.FindAllStringSubmatchIndex(content, -1) {
		resName := content[loc[2]:loc[3]]
		body := content[loc[4]:loc[5]]
		startLine := 1 + strings.Count(content[:loc[0]], "\n")
		if !reTFHTTPSProto.MatchString(body) {
			continue
		}
		if m := reTFSSLPolicy.FindStringSubmatch(body); m != nil {
			polName := m[1]
			if strings.Contains(polName, "-PQ-") {
				fp.TLS.HasHybridKEX = true
				*assets = append(*assets, model.Asset{
					BomRef:           fmt.Sprintf("proto:%s:%d:alb-%s", relPath, startLine, resName),
					Name:             "AWS ALB " + polName,
					AssetType:        "protocol",
					File:             relPath,
					Line:             startLine,
					Posture:          model.PosturePQCReady,
					NISTQuantumLevel: 3,
					Protocol:         &model.ProtocolDetails{Type: "tls", Version: polName},
				})
			} else {
				fp.TLS.HasClassicalOnlyKEX = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "alb-policy:"+resName+":"+polName),
					RuleID:      policy.RuleIaCWeak, File: relPath, Line: startLine,
					Message:     fmt.Sprintf("AWS ALB listener %q uses classical-only ssl_policy %q", resName, polName),
					Remediation: "Set `ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"` (or `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09` for TLS 1.3 only).",
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
				})
			}
		} else {
			fp.TLS.HasClassicalOnlyKEX = true
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "alb-default-policy:"+resName),
				RuleID:      policy.RuleIaCWeak, File: relPath, Line: startLine,
				Message:     fmt.Sprintf("AWS ALB HTTPS/TLS listener %q omits ssl_policy (silently defaults to legacy ELBSecurityPolicy-2016-08 without TLS 1.3/PQC)", resName),
				Remediation: "Explicitly set `ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"`.",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
			})
		}
	}

	for idx, line := range lines {
		lineNo := idx + 1
		if m := reTFKMSSpec.FindStringSubmatch(line); m != nil {
			spec := m[1]
			d := pol.EvaluateAWSKMSSpec(spec)
			if d.Posture == "" {
				continue
			}
			*assets = append(*assets, model.Asset{
				BomRef:    fmt.Sprintf("alg:%s:%d:tf-kms-%s", relPath, lineNo, strings.ToLower(spec)),
				Name:      "AWS KMS " + spec,
				AssetType: "algorithm",
				Primitive: "signature",
				File:      relPath,
				Line:      lineNo,
				Posture:   d.Posture,
			})
			if d.Reason != "" {
				exempt, exemptNote := hasInlineExemption(line)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "kms:"+spec),
					RuleID:      policy.RuleIaCWeak, File: relPath, Line: lineNo,
					Message:     fmt.Sprintf("AWS KMS key spec %q violates policy: %s", spec, d.Reason),
					Remediation: "Use AWS KMS ML-DSA (`ML_DSA_65`/`ML_DSA_87`) or interim `ECC_NIST_P384`/`RSA_3072`.",
					Severity:    model.SeverityError, Posture: d.Posture,
					Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
				})
			}
		}
	}
}

func scanCloudFormation(relPath string, lines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	for idx, line := range lines {
		lineNo := idx + 1
		if reCFNListenerType.MatchString(line) {
			end := min(idx+cfnListenerWindowLines, len(lines))
			block := strings.Join(lines[idx:end], "\n")
			if !reCFNHTTPSProto.MatchString(block) {
				continue
			}
			if m := reCFNSSLPolicy.FindStringSubmatch(block); m != nil {
				polName := m[1]
				if strings.Contains(polName, "-PQ-") {
					fp.TLS.HasHybridKEX = true
					*assets = append(*assets, model.Asset{
						BomRef:           fmt.Sprintf("proto:%s:%d:cfn-alb", relPath, lineNo),
						Name:             "AWS CFN ALB " + polName,
						AssetType:        "protocol",
						File:             relPath,
						Line:             lineNo,
						Posture:          model.PosturePQCReady,
						NISTQuantumLevel: 3,
						Protocol:         &model.ProtocolDetails{Type: "tls", Version: polName},
					})
				} else {
					fp.TLS.HasClassicalOnlyKEX = true
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, fmt.Sprintf("cfn-alb:%d:%s", lineNo, polName)),
						RuleID:      policy.RuleIaCWeak, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("CloudFormation ELB listener uses classical-only SslPolicy %q", polName),
						Remediation: "Set `SslPolicy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (or `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`).",
						Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
					})
				}
			} else {
				fp.TLS.HasClassicalOnlyKEX = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, fmt.Sprintf("cfn-alb-default:%d", lineNo)),
					RuleID:      policy.RuleIaCWeak, File: relPath, Line: lineNo,
					Message:     "CloudFormation HTTPS/TLS ELB listener omits SslPolicy (silently defaults to ELBSecurityPolicy-2016-08 without TLS 1.3/PQC)",
					Remediation: "Set `SslPolicy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`.",
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
				})
			}
		}

		if m := reCFNKMSKeySpec.FindStringSubmatch(line); m != nil {
			spec := m[1]
			d := pol.EvaluateAWSKMSSpec(spec)
			if d.Posture == "" {
				continue
			}
			*assets = append(*assets, model.Asset{
				BomRef:    fmt.Sprintf("alg:%s:%d:cfn-kms-%s", relPath, lineNo, strings.ToLower(spec)),
				Name:      "AWS CFN KMS " + spec,
				AssetType: "algorithm",
				Primitive: "signature",
				File:      relPath,
				Line:      lineNo,
				Posture:   d.Posture,
			})
			if d.Reason != "" {
				exempt, exemptNote := hasInlineExemption(line)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "cfn-kms:"+spec),
					RuleID:      policy.RuleIaCWeak, File: relPath, Line: lineNo,
					Message:     fmt.Sprintf("CloudFormation AWS::KMS::Key KeySpec %q violates policy: %s", spec, d.Reason),
					Remediation: "Use `ML_DSA_65`/`ML_DSA_87` or interim `ECC_NIST_P384`/`RSA_3072`.",
					Severity:    model.SeverityError, Posture: d.Posture,
					Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
				})
			}
		}
	}
}

func scanK8sAndHelm(relPath string, lines []string, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	for idx, line := range lines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		exempt, exemptNote := hasInlineExemption(line)

		if m := reK8sSSLProtos.FindStringSubmatch(line); m != nil {
			val := strings.TrimSpace(m[1])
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
			if has13 {
				fp.TLS.HasTLS13 = true
				if !hasLegacy {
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
		}

		if m := reK8sSSLCurves.FindStringSubmatch(line); m != nil {
			val := strings.TrimSpace(m[1])
			if val == "" || val == "[" {
				continue
			}
			if isPQCTLSGroup(val) {
				fp.TLS.HasHybridKEX = true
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
			} else {
				fp.TLS.HasClassicalOnlyKEX = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "k8s-curves:"+val),
					RuleID:      policy.RuleTLSKEX, File: relPath, Line: lineNo,
					Message:     fmt.Sprintf("Kubernetes/Helm TLS curve list restricts KEX to classical-only groups: %s", val),
					Remediation: "Set `X25519MLKEM768:SecP384r1MLKEM1024` on ingress controllers built with OpenSSL >= 3.5 or Envoy >= 1.34.",
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
					Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
				})
			}
		}

		if m := reEnvoyMinProto.FindStringSubmatch(line); m != nil {
			if strings.EqualFold(m[1], "TLSv1_3") {
				fp.TLS.HasTLS13 = true
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("proto:%s:%d:envoy-tls", relPath, lineNo),
					Name:      "Envoy TLS (" + m[1] + ")",
					AssetType: "protocol",
					File:      relPath,
					Line:      lineNo,
					Posture:   model.PosturePQCReady,
					Protocol:  &model.ProtocolDetails{Type: "tls", Version: m[1]},
				})
				continue
			}
			fp.TLS.HasLegacyTLS = true
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "envoy-min-proto:"+m[1]),
				RuleID:      policy.RuleTLSVersion, File: relPath, Line: lineNo,
				Message:     fmt.Sprintf("Envoy/Istio TLS minimum protocol %q permits classical TLS < 1.3", m[1]),
				Remediation: "Set `minimumProtocolVersion: TLSv1_3` (Envoy >= 1.34 enables X25519MLKEM768).",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
				Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
			})
		}
	}
}
