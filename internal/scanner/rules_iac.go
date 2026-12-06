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
	reTFResourceHeader = regexp.MustCompile(`(?m)^[ \t]*resource[ \t]+"([^"]+)"[ \t]+"([^"]+)"[ \t]*\{`)
	reTFSSLPolicy      = regexp.MustCompile(`(?m)^[ \t]*ssl_policy[ \t]*=[ \t]*"([^"]+)"`)
	reTFHTTPSProto     = regexp.MustCompile(`(?m)^[ \t]*protocol[ \t]*=[ \t]*"(HTTPS|TLS)"`)
	reTFKMSSpec        = regexp.MustCompile(`(?m)^[ \t]*customer_master_key_spec[ \t]*=[ \t]*"([^"]+)"`)

	reCFNListenerType = regexp.MustCompile(`(?i)AWS::ElasticLoadBalancingV2::Listener`)
	reCFNKMSKeyType   = regexp.MustCompile(`(?i)AWS::KMS::Key`)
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
			scanCloudFormation(relPath, lines, ext == ".json", pol, fp, assets, isTest)
		}
		if ext != ".json" {
			scanK8sAndHelm(relPath, lines, fp, assets, isTest)
		}
	}
}

type hclBlock struct {
	resType   string
	resName   string
	body      string
	startLine int
	bodyLine  int
}

// stripHCLComments replaces HCL #, //, and /* ... */ comments outside quoted strings with spaces,
// preserving every newline so line numbers match the original file.
func stripHCLComments(src string) string {
	b := []byte(src)
	n := len(b)
	inStr := false
	for i := 0; i < n; i++ {
		if inStr {
			if b[i] == '\\' && i+1 < n {
				i++
				continue
			}
			if b[i] == '"' {
				inStr = false
			}
			continue
		}
		switch {
		case b[i] == '"':
			inStr = true
		case b[i] == '#':
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
		case b[i] == '/' && i+1 < n && b[i+1] == '/':
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
		case b[i] == '/' && i+1 < n && b[i+1] == '*':
			b[i] = ' '
			b[i+1] = ' '
			i += 2
			for i < n {
				if b[i] == '*' && i+1 < n && b[i+1] == '/' {
					b[i] = ' '
					b[i+1] = ' '
					i++
					break
				}
				if b[i] != '\n' {
					b[i] = ' '
				}
				i++
			}
		}
	}
	return string(b)
}

func extractHCLResourceBlocks(cleaned string) []hclBlock {
	locs := reTFResourceHeader.FindAllStringSubmatchIndex(cleaned, -1)
	blocks := make([]hclBlock, 0, len(locs))
	for _, loc := range locs {
		resType := cleaned[loc[2]:loc[3]]
		resName := cleaned[loc[4]:loc[5]]
		openBrace := loc[1] - 1
		closeBrace := findMatchingBrace(cleaned, openBrace)
		if closeBrace <= openBrace {
			continue
		}
		blocks = append(blocks, hclBlock{
			resType:   resType,
			resName:   resName,
			body:      cleaned[openBrace+1 : closeBrace],
			startLine: 1 + strings.Count(cleaned[:loc[0]], "\n"),
			bodyLine:  1 + strings.Count(cleaned[:openBrace+1], "\n"),
		})
	}
	return blocks
}

func findMatchingBrace(s string, openIdx int) int {
	depth := 0
	inStr := false
	for i := openIdx; i < len(s); i++ {
		if inStr {
			if s[i] == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if s[i] == '"' {
				inStr = false
			}
			continue
		}
		switch s[i] {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func scanTerraformAWS(relPath string, content string, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	cleaned := stripHCLComments(content)
	for _, blk := range extractHCLResourceBlocks(cleaned) {
		switch blk.resType {
		case "aws_lb_listener":
			if !reTFHTTPSProto.MatchString(blk.body) {
				continue
			}
			if m := reTFSSLPolicy.FindStringSubmatch(blk.body); m != nil {
				polName := m[1]
				if strings.Contains(polName, "-PQ-") {
					fp.TLS.HasHybridKEX = true
					*assets = append(*assets, model.Asset{
						BomRef:           fmt.Sprintf("proto:%s:%d:alb-%s", relPath, blk.startLine, blk.resName),
						Name:             "AWS ALB " + polName,
						AssetType:        "protocol",
						File:             relPath,
						Line:             blk.startLine,
						Posture:          model.PosturePQCReady,
						NISTQuantumLevel: 3,
						Protocol:         &model.ProtocolDetails{Type: "tls", Version: polName},
					})
				} else {
					fp.TLS.HasClassicalOnlyKEX = true
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "alb-policy:"+blk.resName+":"+polName),
						RuleID:      policy.RuleIaCWeak, File: relPath, Line: blk.startLine,
						Message:     fmt.Sprintf("AWS ALB listener %q uses classical-only ssl_policy %q", blk.resName, polName),
						Remediation: "Set `ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"` (or `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09` for TLS 1.3 only).",
						Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
					})
				}
			} else {
				fp.TLS.HasClassicalOnlyKEX = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "alb-default-policy:"+blk.resName),
					RuleID:      policy.RuleIaCWeak, File: relPath, Line: blk.startLine,
					Message:     fmt.Sprintf("AWS ALB HTTPS/TLS listener %q omits ssl_policy (silently defaults to legacy ELBSecurityPolicy-2016-08 without TLS 1.3/PQC)", blk.resName),
					Remediation: "Explicitly set `ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"`.",
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
				})
			}

		case "aws_kms_key", "aws_kms_replica_key":
			for _, loc := range reTFKMSSpec.FindAllStringSubmatchIndex(blk.body, -1) {
				spec := blk.body[loc[2]:loc[3]]
				lineNo := blk.bodyLine + strings.Count(blk.body[:loc[0]], "\n")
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
					var exempt bool
					var exemptNote string
					if lineNo >= 1 && lineNo <= len(origLines) {
						exempt, exemptNote = hasInlineExemption(origLines[lineNo-1])
					}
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
}

func stripYAMLLineComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '#':
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return line[:i]
			}
		}
	}
	return line
}

func scanCloudFormation(relPath string, lines []string, isJSON bool, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	cleaned := make([]string, len(lines))
	for i, l := range lines {
		if isJSON {
			cleaned[i] = l
		} else {
			cleaned[i] = stripYAMLLineComment(l)
		}
	}

	for idx, line := range cleaned {
		lineNo := idx + 1
		if reCFNListenerType.MatchString(line) {
			end := min(idx+cfnListenerWindowLines, len(cleaned))
			block := strings.Join(cleaned[idx:end], "\n")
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

		if reCFNKMSKeyType.MatchString(line) {
			end := min(idx+cfnListenerWindowLines, len(cleaned))
			for j := idx + 1; j < end; j++ {
				if reCFNListenerType.MatchString(cleaned[j]) || reCFNKMSKeyType.MatchString(cleaned[j]) {
					break
				}
				if m := reCFNKMSKeySpec.FindStringSubmatch(cleaned[j]); m != nil {
					spec := m[1]
					keyLineNo := j + 1
					d := pol.EvaluateAWSKMSSpec(spec)
					if d.Posture == "" {
						continue
					}
					*assets = append(*assets, model.Asset{
						BomRef:    fmt.Sprintf("alg:%s:%d:cfn-kms-%s", relPath, keyLineNo, strings.ToLower(spec)),
						Name:      "AWS CFN KMS " + spec,
						AssetType: "algorithm",
						Primitive: "signature",
						File:      relPath,
						Line:      keyLineNo,
						Posture:   d.Posture,
					})
					if d.Reason != "" {
						exempt, exemptNote := hasInlineExemption(lines[j])
						fp.Findings = append(fp.Findings, model.Finding{
							Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "cfn-kms:"+spec),
							RuleID:      policy.RuleIaCWeak, File: relPath, Line: keyLineNo,
							Message:     fmt.Sprintf("CloudFormation AWS::KMS::Key KeySpec %q violates policy: %s", spec, d.Reason),
							Remediation: "Use `ML_DSA_65`/`ML_DSA_87` or interim `ECC_NIST_P384`/`RSA_3072`.",
							Severity:    model.SeverityError, Posture: d.Posture,
							Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
						})
					}
					break
				}
			}
		}
	}
}

func scanK8sAndHelm(relPath string, lines []string, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := stripYAMLLineComment(rawLine)
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		exempt, exemptNote := hasInlineExemption(rawLine)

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
