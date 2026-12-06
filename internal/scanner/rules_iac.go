package scanner

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	reTFResourceHeader = regexp.MustCompile(`(?m)^[ \t]*resource[ \t]+"([^"]+)"[ \t]+"([^"]+)"[ \t]*\{`)
	reTFModuleHeader   = regexp.MustCompile(`(?m)^[ \t]*module[ \t]+"([^"]+)"[ \t]*\{`)
	reTFSSLPolicy      = regexp.MustCompile(`(?m)^[ \t]*ssl_policy[ \t]*=[ \t]*"([^"]+)"`)
	reTFHTTPSProto     = regexp.MustCompile(`(?m)^[ \t]*protocol[ \t]*=[ \t]*"(HTTPS|TLS)"`)
	reTFKMSSpec        = regexp.MustCompile(`(?m)^[ \t]*customer_master_key_spec[ \t]*=[ \t]*"([^"]+)"`)

	reCFNListenerType = regexp.MustCompile(`(?im)^[ \t]*Type[ \t]*:[ \t]*["']?AWS::ElasticLoadBalancingV2::Listener["']?[ \t]*$`)
	reCFNKMSKeyType   = regexp.MustCompile(`(?im)^[ \t]*Type[ \t]*:[ \t]*["']?AWS::KMS::Key["']?[ \t]*$`)
	reCFNSSLPolicy    = regexp.MustCompile(`(?im)^[ \t]*SslPolicy[ \t]*:[ \t]*["']?([A-Za-z0-9._-]+)["']?[ \t]*$`)
	reCFNHTTPSProto   = regexp.MustCompile(`(?im)^[ \t]*Protocol[ \t]*:[ \t]*["']?(HTTPS|TLS)["']?[ \t]*$`)
	reCFNKMSKeySpec   = regexp.MustCompile(`(?im)^[ \t]*KeySpec[ \t]*:[ \t]*["']?([A-Za-z0-9_]+)["']?[ \t]*$`)
	reYAMLKeyLine     = regexp.MustCompile(`^[ \t]*([A-Za-z0-9_.-]+)[ \t]*:`)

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
		if strings.Contains(content, "AWSTemplateFormatVersion") || strings.Contains(content, "AWS::ElasticLoadBalancingV2::Listener") || strings.Contains(content, "AWS::KMS::Key") {
			if ext == ".json" {
				scanCloudFormationJSON(relPath, content, lines, pol, fp, assets, isTest)
			} else {
				scanCloudFormationYAML(relPath, lines, pol, fp, assets, isTest)
			}
		}
		if ext != ".json" {
			scanK8sAndHelm(relPath, lines, fp, assets, isTest)
		}
	}
}

type hclBlock struct {
	kind      string // "resource" or "module"
	resType   string
	resName   string
	body      string
	startLine int
	bodyLine  int
}

func extractHCLBlocks(cleaned string) []hclBlock {
	var blocks []hclBlock
	for _, loc := range reTFResourceHeader.FindAllStringSubmatchIndex(cleaned, -1) {
		openBrace := loc[1] - 1
		closeBrace := findMatchingBrace(cleaned, openBrace)
		if closeBrace <= openBrace {
			continue
		}
		blocks = append(blocks, hclBlock{
			kind:      "resource",
			resType:   cleaned[loc[2]:loc[3]],
			resName:   cleaned[loc[4]:loc[5]],
			body:      cleaned[openBrace+1 : closeBrace],
			startLine: 1 + strings.Count(cleaned[:loc[0]], "\n"),
			bodyLine:  1 + strings.Count(cleaned[:openBrace+1], "\n"),
		})
	}
	for _, loc := range reTFModuleHeader.FindAllStringSubmatchIndex(cleaned, -1) {
		openBrace := loc[1] - 1
		closeBrace := findMatchingBrace(cleaned, openBrace)
		if closeBrace <= openBrace {
			continue
		}
		blocks = append(blocks, hclBlock{
			kind:      "module",
			resType:   "module",
			resName:   cleaned[loc[2]:loc[3]],
			body:      cleaned[openBrace+1 : closeBrace],
			startLine: 1 + strings.Count(cleaned[:loc[0]], "\n"),
			bodyLine:  1 + strings.Count(cleaned[:openBrace+1], "\n"),
		})
	}
	sort.Slice(blocks, func(i, j int) bool { return blocks[i].startLine < blocks[j].startLine })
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
	cleaned := cleanHCLSource(content)
	for _, blk := range extractHCLBlocks(cleaned) {
		switch {
		case blk.kind == "resource" && blk.resType == "aws_lb_listener":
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

		case (blk.kind == "resource" && (blk.resType == "aws_kms_key" || blk.resType == "aws_kms_replica_key")) || blk.kind == "module":
			for _, loc := range reTFKMSSpec.FindAllStringSubmatchIndex(blk.body, -1) {
				spec := blk.body[loc[2]:loc[3]]
				lineNo := blk.bodyLine + strings.Count(blk.body[:loc[0]], "\n")
				emitTFKMSSpec(relPath, lineNo, spec, origLines, pol, fp, assets, isTest)
			}
		}
	}
}

func emitTFKMSSpec(relPath string, lineNo int, spec string, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	d := pol.EvaluateAWSKMSSpec(spec)
	if d.Posture == "" {
		return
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

// scanCloudFormationYAML parses indent-scoped resource blocks after blanking YAML comments
// and block scalars (| / >), with no arbitrary line window cap so long KeyPolicy blocks never hide KeySpec.
func scanCloudFormationYAML(relPath string, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	cleaned := cleanYAMLSource(origLines)
	resources := splitYAMLResourceBlocks(cleaned)
	if len(resources) == 0 {
		// Fallback for non-standard templates without a top-level Resources section: scan comment/scalar-free lines.
		resources = []yamlResourceBlock{{startIdx: 0, endIdx: len(cleaned)}}
	}

	for _, res := range resources {
		blockLines := cleaned[res.startIdx:res.endIdx]
		blockText := strings.Join(blockLines, "\n")

		if reCFNListenerType.MatchString(blockText) {
			typeLineNo := res.startIdx + 1
			for offset, l := range blockLines {
				if reCFNListenerType.MatchString(l) {
					typeLineNo = res.startIdx + offset + 1
					break
				}
			}
			if reCFNHTTPSProto.MatchString(blockText) {
				if m := reCFNSSLPolicy.FindStringSubmatch(blockText); m != nil {
					emitCFNListenerPolicy(relPath, typeLineNo, m[1], fp, assets, isTest)
				} else {
					emitCFNListenerDefault(relPath, typeLineNo, fp, isTest)
				}
			}
		}

		if reCFNKMSKeyType.MatchString(blockText) {
			for offset, l := range blockLines {
				if m := reCFNKMSKeySpec.FindStringSubmatch(l); m != nil {
					lineIdx := res.startIdx + offset
					emitCFNKMSSpec(relPath, lineIdx+1, m[1], origLines[lineIdx], pol, fp, assets, isTest)
				}
			}
		}
	}
}

type yamlResourceBlock struct {
	startIdx int
	endIdx   int
}

func splitYAMLResourceBlocks(cleaned []string) []yamlResourceBlock {
	resHeaderIdx := -1
	resHeaderIndent := -1
	for i, l := range cleaned {
		trimmed := strings.TrimSpace(l)
		if trimmed == "Resources:" {
			resHeaderIdx = i
			resHeaderIndent = leadingSpaces(l)
			break
		}
	}
	if resHeaderIdx < 0 {
		return nil
	}

	childIndent := -1
	var starts []int
	endOfResources := len(cleaned)
	for i := resHeaderIdx + 1; i < len(cleaned); i++ {
		trimmed := strings.TrimSpace(cleaned[i])
		if trimmed == "" {
			continue
		}
		ind := leadingSpaces(cleaned[i])
		if ind <= resHeaderIndent {
			endOfResources = i
			break
		}
		if childIndent < 0 {
			childIndent = ind
		}
		if ind == childIndent && reYAMLKeyLine.MatchString(cleaned[i]) {
			starts = append(starts, i)
		}
	}
	if len(starts) == 0 {
		return nil
	}

	blocks := make([]yamlResourceBlock, 0, len(starts))
	for i, s := range starts {
		end := endOfResources
		if i+1 < len(starts) {
			end = starts[i+1]
		}
		blocks = append(blocks, yamlResourceBlock{startIdx: s, endIdx: end})
	}
	return blocks
}

// scanCloudFormationJSON parses CloudFormation JSON structurally via encoding/json so
// key ordering (such as Properties appearing before Type) never drops findings.
func scanCloudFormationJSON(relPath string, content string, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	var doc struct {
		Resources map[string]struct {
			Type       string         `json:"Type"`
			Properties map[string]any `json:"Properties"`
		} `json:"Resources"`
	}
	if err := json.Unmarshal([]byte(content), &doc); err != nil || len(doc.Resources) == 0 {
		return
	}

	names := make([]string, 0, len(doc.Resources))
	for name := range doc.Resources {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		res := doc.Resources[name]
		switch {
		case strings.EqualFold(res.Type, "AWS::ElasticLoadBalancingV2::Listener"):
			protoStr, _ := res.Properties["Protocol"].(string)
			if !strings.EqualFold(protoStr, "HTTPS") && !strings.EqualFold(protoStr, "TLS") {
				continue
			}
			lineNo := findJSONKeyLine(origLines, name, "SslPolicy", "Type")
			if sslPol, ok := res.Properties["SslPolicy"].(string); ok && strings.TrimSpace(sslPol) != "" {
				emitCFNListenerPolicy(relPath, lineNo, sslPol, fp, assets, isTest)
			} else {
				emitCFNListenerDefault(relPath, lineNo, fp, isTest)
			}
		case strings.EqualFold(res.Type, "AWS::KMS::Key"):
			if spec, ok := res.Properties["KeySpec"].(string); ok && strings.TrimSpace(spec) != "" {
				lineNo := findJSONKeyLine(origLines, name, "KeySpec", "Type")
				origLine := ""
				if lineNo >= 1 && lineNo <= len(origLines) {
					origLine = origLines[lineNo-1]
				}
				emitCFNKMSSpec(relPath, lineNo, spec, origLine, pol, fp, assets, isTest)
			}
		}
	}
}

func findJSONKeyLine(lines []string, resName string, keys ...string) int {
	resStart := 0
	needle := `"` + resName + `"`
	for i, l := range lines {
		if strings.Contains(l, needle) {
			resStart = i
			break
		}
	}
	for _, key := range keys {
		kNeedle := `"` + key + `"`
		for i := resStart; i < len(lines); i++ {
			if strings.Contains(lines[i], kNeedle) {
				return i + 1
			}
		}
	}
	return resStart + 1
}

func emitCFNListenerPolicy(relPath string, lineNo int, polName string, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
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
		return
	}
	fp.TLS.HasClassicalOnlyKEX = true
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, fmt.Sprintf("cfn-alb:%d:%s", lineNo, polName)),
		RuleID:      policy.RuleIaCWeak, File: relPath, Line: lineNo,
		Message:     fmt.Sprintf("CloudFormation ELB listener uses classical-only SslPolicy %q", polName),
		Remediation: "Set `SslPolicy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (or `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`).",
		Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
	})
}

func emitCFNListenerDefault(relPath string, lineNo int, fp *model.FilePosture, isTest bool) {
	fp.TLS.HasClassicalOnlyKEX = true
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, fmt.Sprintf("cfn-alb-default:%d", lineNo)),
		RuleID:      policy.RuleIaCWeak, File: relPath, Line: lineNo,
		Message:     "CloudFormation HTTPS/TLS ELB listener omits SslPolicy (silently defaults to ELBSecurityPolicy-2016-08 without TLS 1.3/PQC)",
		Remediation: "Set `SslPolicy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`.",
		Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
	})
}

func emitCFNKMSSpec(relPath string, lineNo int, spec string, origLine string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	d := pol.EvaluateAWSKMSSpec(spec)
	if d.Posture == "" {
		return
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
		exempt, exemptNote := hasInlineExemption(origLine)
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

func scanK8sAndHelm(relPath string, origLines []string, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	cleaned := cleanYAMLSource(origLines)
	for idx, line := range cleaned {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		exempt, exemptNote := hasInlineExemption(origLines[idx])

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
