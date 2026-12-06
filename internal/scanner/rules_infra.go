package scanner

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	reGoModVer      = regexp.MustCompile(`(?m)^go\s+(\d+)\.(\d+)(?:\.(\d+))?`)
	reDockerGo      = regexp.MustCompile(`(?i)\bgolang:(\d+)\.(\d+)`)
	reDockerAlpine  = regexp.MustCompile(`(?i)\balpine:(\d+)\.(\d+)`)
	reDockerOpenSSL = regexp.MustCompile(`(?i)\bopenssl=(\d+)\.(\d+)`)
	reDockerNode    = regexp.MustCompile(`(?i)\bnode:(\d+)`)
	rePkgNodeEngine = regexp.MustCompile(`"node"\s*:\s*"[^0-9]*(\d+)(?:\.(\d+))?`)
	rePkgJose       = regexp.MustCompile(`"jose"\s*:\s*"[^0-9]*(\d+)\.(\d+)`)
	rePkgJSONWebTok = regexp.MustCompile(`"jsonwebtoken"\s*:`)
	reCargoRustls   = regexp.MustCompile(`rustls\s*=\s*(?:"[^0-9]*(\d+)\.(\d+)\.(\d+)|\{[^}]*version\s*=\s*"[^0-9]*(\d+)\.(\d+)\.(\d+))`)
	reCargoRingFeat = regexp.MustCompile(`rustls\s*=\s*\{[^}]*"ring"`)

	reTFALBListener = regexp.MustCompile(`(?s)resource\s+"aws_lb_listener"\s+"([^"]+)"\s*\{([^}]*)\}`)
	reTFSSLPolicy   = regexp.MustCompile(`ssl_policy\s*=\s*"([^"]+)"`)
	reTFHTTPSProto  = regexp.MustCompile(`protocol\s*=\s*"(HTTPS|TLS)"`)
	reTFKMSWeakSpec = regexp.MustCompile(`customer_master_key_spec\s*=\s*"(RSA_2048|ECC_NIST_P256|ECC_SECG_P256K1)"`)

	reCFNListenerType = regexp.MustCompile(`(?i)AWS::ElasticLoadBalancingV2::Listener`)
	reCFNSSLPolicy    = regexp.MustCompile(`(?i)["']?SslPolicy["']?\s*:\s*["']?([A-Za-z0-9._-]+)["']?`)
	reCFNHTTPSProto   = regexp.MustCompile(`(?i)["']?Protocol["']?\s*:\s*["']?(HTTPS|TLS)["']?`)
	reCFNKMSKeySpec   = regexp.MustCompile(`(?i)["']?KeySpec["']?\s*:\s*["']?(RSA_2048|ECC_NIST_P256|ECC_SECG_P256K1)["']?`)

	reK8sSSLProtos  = regexp.MustCompile(`(?i)(?:nginx\.ingress\.kubernetes\.io/ssl-protocols|ssl[-_]protocols)\s*:\s*["']?([^"'\n#]+)["']?`)
	reK8sSSLCurves  = regexp.MustCompile(`(?i)(?:nginx\.ingress\.kubernetes\.io/ssl-ecdh-curve|ssl[-_]ecdh[-_]curve|ecdhCurves)\s*:\s*["']?([^"'\n#]+)["']?`)
	reEnvoyMinProto = regexp.MustCompile(`(?i)(?:minimumProtocolVersion|tls_minimum_protocol_version)\s*:\s*["']?(TLSv1_2|TLSv1_1|TLSv1_0|TLS_AUTO)["']?`)
)

func scanInfraAndManifest(relPath string, content string, lines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset) {
	base := strings.ToLower(filepath.Base(relPath))
	ext := strings.ToLower(filepath.Ext(relPath))
	isTest := isTestPath(relPath)

	switch {
	case base == "go.mod":
		for idx, line := range lines {
			if m := reGoModVer.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				minVer, _ := strconv.Atoi(m[2])
				if maj == 1 && minVer < pol.MinGoMinor {
					fp.Pins |= model.PinGoModPre124
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("go-%d.%d", maj, minVer)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: idx + 1,
						Message:     fmt.Sprintf("Go %d.%d predates Go 1.%d default X25519MLKEM768 TLS support", maj, minVer, pol.MinGoMinor),
						Remediation: fmt.Sprintf("Upgrade `go.mod` to `go 1.%d` or newer (Go 1.26+ adds SecP384r1MLKEM1024).", pol.MinGoMinor),
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
					})
				}
			}
		}

	case strings.HasPrefix(base, "dockerfile"):
		for idx, line := range lines {
			lineNo := idx + 1
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			exempt, exemptNote := hasInlineExemption(line)
			if m := reDockerGo.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				minVer, _ := strconv.Atoi(m[2])
				if maj == 1 && minVer < pol.MinGoMinor {
					fp.Pins |= model.PinDockerGoPre124
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("docker-go-%d.%d", maj, minVer)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Dockerfile uses golang:%d.%d (< golang:1.%d PQC TLS default)", maj, minVer, pol.MinGoMinor),
						Remediation: fmt.Sprintf("Upgrade base image to `golang:1.%d+`.", pol.MinGoMinor),
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable,
						Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
					})
				}
			}
			if m := reDockerAlpine.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				minVer, _ := strconv.Atoi(m[2])
				if maj < 3 || (maj == 3 && minVer < pol.MinAlpineMinor) {
					fp.Pins |= model.PinOpenSSLPre35
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("docker-alpine-%d.%d", maj, minVer)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Dockerfile base alpine:%d.%d ships OpenSSL < 3.%d", maj, minVer, pol.MinOpenSSLMinor),
						Remediation: fmt.Sprintf("Upgrade to `alpine:3.%d+` (OpenSSL 3.%d LTS with native ML-KEM and ML-DSA).", pol.MinAlpineMinor, pol.MinOpenSSLMinor),
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable,
						Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
					})
				}
			}
			if m := reDockerOpenSSL.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				minVer, _ := strconv.Atoi(m[2])
				if maj < 3 || (maj == 3 && minVer < pol.MinOpenSSLMinor) {
					fp.Pins |= model.PinOpenSSLPre35
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("docker-openssl-%d.%d", maj, minVer)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Dockerfile pins OpenSSL %d.%d (< OpenSSL 3.%d ML-KEM/ML-DSA)", maj, minVer, pol.MinOpenSSLMinor),
						Remediation: fmt.Sprintf("Upgrade OpenSSL pin to `>= 3.%d.0`.", pol.MinOpenSSLMinor),
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable,
						Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
					})
				}
			}
			if m := reDockerNode.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				if maj < pol.MinNodeMajor {
					fp.Pins |= model.PinNodePre247
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("docker-node-%d", maj)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Dockerfile uses node:%d (< Node %d / OpenSSL 3.%d)", maj, pol.MinNodeMajor, pol.MinOpenSSLMinor),
						Remediation: fmt.Sprintf("Upgrade to Node %d.%d+ (OpenSSL 3.%d + native ML-KEM/ML-DSA APIs).", pol.MinNodeMajor, pol.MinNodeMLDSAMinor, pol.MinOpenSSLMinor),
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable,
						Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
					})
				}
			}
		}

	case base == "package.json":
		for idx, line := range lines {
			lineNo := idx + 1
			if m := rePkgNodeEngine.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				minVer, _ := strconv.Atoi(m[2])
				if maj < pol.MinNodeMajor {
					fp.Pins |= model.PinNodePre247
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("node-engine-%d.%d", maj, minVer)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("package.json targets Node %d.%d (< Node %d.%d OpenSSL 3.%d + ML-DSA support)", maj, minVer, pol.MinNodeMajor, pol.MinNodeMLDSAMinor, pol.MinOpenSSLMinor),
						Remediation: fmt.Sprintf("Upgrade Node engine floor to `>=%d.%d.0`.", pol.MinNodeMajor, pol.MinNodeMLDSAMinor),
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
					})
				} else if maj == pol.MinNodeMajor && minVer < pol.MinNodeMLDSAMinor {
					fp.Pins |= model.PinNodePre247
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, "node-engine-24-pre-7"),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("package.json Node >=%d floor permits <%d.%d.0 (native ML-DSA WebCrypto/crypto APIs landed in Node %d.%d.0)", pol.MinNodeMajor, pol.MinNodeMajor, pol.MinNodeMLDSAMinor, pol.MinNodeMajor, pol.MinNodeMLDSAMinor),
						Remediation: fmt.Sprintf("Raise engines.node floor to `>=%d.%d.0` if using ML-DSA signing.", pol.MinNodeMajor, pol.MinNodeMLDSAMinor),
						Severity:    model.SeverityNote, Posture: model.PostureStopgap, IsTest: isTest,
					})
				}
			}
			if rePkgJSONWebTok.MatchString(line) {
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, "pkg-jsonwebtoken"),
					RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
					Message:     "Dependency `jsonwebtoken` has no ML-DSA support (classical asymmetric JWS only)",
					Remediation: fmt.Sprintf("Migrate asymmetric JWT signing to `jose >= %d.%d.0` on Node >= %d.%d.0.", pol.MinJoseMajor, pol.MinJoseMinor, pol.MinNodeMajor, pol.MinNodeMLDSAMinor),
					Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
				})
			}
			if m := rePkgJose.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				minVer, _ := strconv.Atoi(m[2])
				if maj < pol.MinJoseMajor || (maj == pol.MinJoseMajor && minVer < pol.MinJoseMinor) {
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("pkg-jose-%d.%d", maj, minVer)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Dependency `jose` floor %d.%d allows < %d.%d.0 (ML-DSA JWS support landed in jose %d.%d.0)", maj, minVer, pol.MinJoseMajor, pol.MinJoseMinor, pol.MinJoseMajor, pol.MinJoseMinor),
						Remediation: fmt.Sprintf("Pin `jose` to `>=%d.%d.0` and commit a lockfile.", pol.MinJoseMajor, pol.MinJoseMinor),
						Severity:    model.SeverityNote, Posture: model.PostureStopgap, IsTest: isTest,
					})
				}
			}
		}

	case base == "cargo.toml":
		for idx, line := range lines {
			lineNo := idx + 1
			if reCargoRingFeat.MatchString(line) {
				fp.TLS.HasClassicalOnlyKEX = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, "cargo-rustls-ring"),
					RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
					Message:     "Cargo.toml enables rustls `ring` feature (no post-quantum ML-KEM support)",
					Remediation: fmt.Sprintf("Use rustls >= 0.%d.%d with default `aws-lc-rs` crypto provider.", pol.MinRustlsMinor, pol.MinRustlsPatch),
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
				})
			}
			if m := reCargoRustls.FindStringSubmatch(line); m != nil {
				s1, s2, s3 := m[1], m[2], m[3]
				if s1 == "" {
					s1, s2, s3 = m[4], m[5], m[6]
				}
				maj, _ := strconv.Atoi(s1)
				minVer, _ := strconv.Atoi(s2)
				pat, _ := strconv.Atoi(s3)
				if maj == 0 && (minVer < pol.MinRustlsMinor || (minVer == pol.MinRustlsMinor && pat < pol.MinRustlsPatch)) {
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("rustls-%d.%d.%d", maj, minVer, pat)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("rustls %d.%d.%d predates 0.%d.%d default X25519MLKEM768 support", maj, minVer, pat, pol.MinRustlsMinor, pol.MinRustlsPatch),
						Remediation: fmt.Sprintf("Upgrade `rustls` to `>= 0.%d.%d` with `aws-lc-rs`.", pol.MinRustlsMinor, pol.MinRustlsPatch),
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
					})
				}
			}
		}

	case ext == ".tf":
		scanTerraformAWS(relPath, content, lines, fp, assets, isTest)
	case ext == ".yaml" || ext == ".yml" || ext == ".json" || ext == ".tpl":
		if strings.Contains(content, "AWSTemplateFormatVersion") || reCFNListenerType.MatchString(content) || strings.Contains(content, "AWS::KMS::Key") {
			scanCloudFormation(relPath, content, lines, fp, assets, isTest)
		}
		if ext != ".json" {
			scanK8sAndHelm(relPath, lines, fp, assets, isTest)
		}
	}
}

func scanTerraformAWS(relPath string, content string, lines []string, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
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
		if m := reTFKMSWeakSpec.FindStringSubmatch(line); m != nil {
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "kms:"+m[1]),
				RuleID:      policy.RuleIaCWeak, File: relPath, Line: idx + 1,
				Message:     fmt.Sprintf("AWS KMS key uses quantum-vulnerable spec %q", m[1]),
				Remediation: "Use AWS KMS ML-DSA (`ML_DSA_65`/`ML_DSA_87`) or interim `ECC_NIST_P384`/`RSA_3072`.",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
			})
		}
	}
}

func scanCloudFormation(relPath string, content string, lines []string, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	for idx, line := range lines {
		lineNo := idx + 1
		if reCFNListenerType.MatchString(line) {
			// Inspect the listener resource block up to 25 lines below its Type declaration.
			end := idx + 25
			if end > len(lines) {
				end = len(lines)
			}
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
			exempt, exemptNote := hasInlineExemption(line)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "cfn-kms:"+m[1]),
				RuleID:      policy.RuleIaCWeak, File: relPath, Line: lineNo,
				Message:     fmt.Sprintf("CloudFormation AWS::KMS::Key uses quantum-vulnerable KeySpec %q", m[1]),
				Remediation: "Use `ML_DSA_65`/`ML_DSA_87` or interim `ECC_NIST_P384`/`RSA_3072`.",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
				Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
			})
		}
	}
	_ = content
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
			if val == "" || strings.HasPrefix(val, "[") && strings.TrimSpace(val) == "[" {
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
