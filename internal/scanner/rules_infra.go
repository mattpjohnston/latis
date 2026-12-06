package scanner

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/latis-sh/latis/internal/model"
	"github.com/latis-sh/latis/internal/policy"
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
)

func scanInfraAndManifest(relPath string, content string, lines []string, cfg policy.Config, fp *model.FilePosture, assets *[]model.Asset) {
	base := strings.ToLower(filepath.Base(relPath))
	ext := strings.ToLower(filepath.Ext(relPath))
	isTest := isTestPath(relPath)

	switch {
	case base == "go.mod":
		for idx, line := range lines {
			if m := reGoModVer.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				min, _ := strconv.Atoi(m[2])
				if maj == 1 && min < 24 {
					fp.HasGoPre124 = true
					addFinding(fp, model.Finding{
						Fingerprint: policy.Fingerprint("LATIS-DEP-001", relPath, fmt.Sprintf("go-%d.%d", maj, min)),
						RuleID:      "LATIS-DEP-001", File: relPath, Line: idx + 1,
						Message:     fmt.Sprintf("Go %d.%d predates Go 1.24 default X25519MLKEM768 TLS support", maj, min),
						Remediation: "Upgrade `go.mod` to `go 1.24` or newer (Go 1.26+ adds SecP384r1MLKEM1024).",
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
				min, _ := strconv.Atoi(m[2])
				if maj == 1 && min < 24 {
					fp.HasGoPre124 = true
					addFinding(fp, model.Finding{
						Fingerprint: policy.Fingerprint("LATIS-DEP-001", relPath, fmt.Sprintf("docker-go-%d.%d", maj, min)),
						RuleID:      "LATIS-DEP-001", File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Dockerfile uses golang:%d.%d (< golang:1.24 PQC TLS default)", maj, min),
						Remediation: "Upgrade base image to `golang:1.24+`.",
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable,
						Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
					})
				}
			}
			if m := reDockerAlpine.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				min, _ := strconv.Atoi(m[2])
				if maj < 3 || (maj == 3 && min < 22) {
					fp.HasOpenSSLPre35 = true
					addFinding(fp, model.Finding{
						Fingerprint: policy.Fingerprint("LATIS-DEP-001", relPath, fmt.Sprintf("docker-alpine-%d.%d", maj, min)),
						RuleID:      "LATIS-DEP-001", File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Dockerfile base alpine:%d.%d ships OpenSSL < 3.5", maj, min),
						Remediation: "Upgrade to `alpine:3.22+` (OpenSSL 3.5 LTS with native ML-KEM and ML-DSA).",
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable,
						Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
					})
				}
			}
			if m := reDockerOpenSSL.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				min, _ := strconv.Atoi(m[2])
				if maj < 3 || (maj == 3 && min < 5) {
					fp.HasOpenSSLPre35 = true
					addFinding(fp, model.Finding{
						Fingerprint: policy.Fingerprint("LATIS-DEP-001", relPath, fmt.Sprintf("docker-openssl-%d.%d", maj, min)),
						RuleID:      "LATIS-DEP-001", File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Dockerfile pins OpenSSL %d.%d (< OpenSSL 3.5 ML-KEM/ML-DSA)", maj, min),
						Remediation: "Upgrade OpenSSL pin to `>= 3.5.0`.",
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable,
						Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
					})
				}
			}
			if m := reDockerNode.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				if maj < 24 {
					fp.HasNodePre247 = true
					addFinding(fp, model.Finding{
						Fingerprint: policy.Fingerprint("LATIS-DEP-001", relPath, fmt.Sprintf("docker-node-%d", maj)),
						RuleID:      "LATIS-DEP-001", File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Dockerfile uses node:%d (< Node 24 / OpenSSL 3.5)", maj),
						Remediation: "Upgrade to Node 24.7+ (OpenSSL 3.5 + native ML-KEM/ML-DSA APIs).",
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
				min, _ := strconv.Atoi(m[2])
				if maj < 24 {
					fp.HasNodePre247 = true
					addFinding(fp, model.Finding{
						Fingerprint: policy.Fingerprint("LATIS-DEP-001", relPath, fmt.Sprintf("node-engine-%d.%d", maj, min)),
						RuleID:      "LATIS-DEP-001", File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("package.json targets Node %d.%d (< Node 24.7 OpenSSL 3.5 + ML-DSA support)", maj, min),
						Remediation: "Upgrade Node engine floor to `>=24.7.0`.",
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
					})
				} else if maj == 24 && min < 7 {
					fp.HasNodePre247 = true
					addFinding(fp, model.Finding{
						Fingerprint: policy.Fingerprint("LATIS-DEP-001", relPath, "node-engine-24-pre-7"),
						RuleID:      "LATIS-DEP-001", File: relPath, Line: lineNo,
						Message:     "package.json Node >=24 floor permits <24.7.0 (native ML-DSA WebCrypto/crypto APIs landed in Node 24.7.0)",
						Remediation: "Raise engines.node floor to `>=24.7.0` if using ML-DSA signing.",
						Severity:    model.SeverityNote, Posture: model.PostureStopgap, IsTest: isTest,
					})
				}
			}
			if rePkgJSONWebTok.MatchString(line) {
				addFinding(fp, model.Finding{
					Fingerprint: policy.Fingerprint("LATIS-DEP-001", relPath, "pkg-jsonwebtoken"),
					RuleID:      "LATIS-DEP-001", File: relPath, Line: lineNo,
					Message:     "Dependency `jsonwebtoken` has no ML-DSA support (classical asymmetric JWS only)",
					Remediation: "Migrate asymmetric JWT signing to `jose >= 6.1.0` on Node >= 24.7.0.",
					Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
				})
			}
			if m := rePkgJose.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				min, _ := strconv.Atoi(m[2])
				if maj < 6 || (maj == 6 && min < 1) {
					addFinding(fp, model.Finding{
						Fingerprint: policy.Fingerprint("LATIS-DEP-001", relPath, fmt.Sprintf("pkg-jose-%d.%d", maj, min)),
						RuleID:      "LATIS-DEP-001", File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Dependency `jose` floor %d.%d allows < 6.1.0 (ML-DSA JWS support landed in jose 6.1.0)", maj, min),
						Remediation: "Pin `jose` to `>=6.1.0` and commit a lockfile.",
						Severity:    model.SeverityNote, Posture: model.PostureStopgap, IsTest: isTest,
					})
				}
			}
		}

	case base == "cargo.toml":
		for idx, line := range lines {
			lineNo := idx + 1
			if reCargoRingFeat.MatchString(line) {
				fp.HasClassicalOnlyTLSKEX = true
				addFinding(fp, model.Finding{
					Fingerprint: policy.Fingerprint("LATIS-DEP-001", relPath, "cargo-rustls-ring"),
					RuleID:      "LATIS-DEP-001", File: relPath, Line: lineNo,
					Message:     "Cargo.toml enables rustls `ring` feature (no post-quantum ML-KEM support)",
					Remediation: "Use rustls >= 0.23.27 with default `aws-lc-rs` crypto provider.",
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
				})
			}
			if m := reCargoRustls.FindStringSubmatch(line); m != nil {
				s1, s2, s3 := m[1], m[2], m[3]
				if s1 == "" {
					s1, s2, s3 = m[4], m[5], m[6]
				}
				maj, _ := strconv.Atoi(s1)
				min, _ := strconv.Atoi(s2)
				pat, _ := strconv.Atoi(s3)
				if maj == 0 && (min < 23 || (min == 23 && pat < 27)) {
					addFinding(fp, model.Finding{
						Fingerprint: policy.Fingerprint("LATIS-DEP-001", relPath, fmt.Sprintf("rustls-%d.%d.%d", maj, min, pat)),
						RuleID:      "LATIS-DEP-001", File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("rustls %d.%d.%d predates 0.23.27 default X25519MLKEM768 support", maj, min, pat),
						Remediation: "Upgrade `rustls` to `>= 0.23.27` with `aws-lc-rs`.",
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
					})
				}
			}
		}

	case ext == ".tf":
		scanTerraformAWS(relPath, content, lines, fp, assets, isTest)
	}
}

func scanTerraformAWS(relPath string, content string, lines []string, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	// Catch AWS ALB/NLB listeners silently defaulting to ELBSecurityPolicy-2016-08 or using non-PQ policies.
	for _, loc := range reTFALBListener.FindAllStringSubmatchIndex(content, -1) {
		resName := content[loc[2]:loc[3]]
		body := content[loc[4]:loc[5]]
		startLine := 1 + strings.Count(content[:loc[0]], "\n")
		if !reTFHTTPSProto.MatchString(body) {
			continue
		}
		if m := reTFSSLPolicy.FindStringSubmatch(body); m != nil {
			pol := m[1]
			if strings.Contains(pol, "-PQ-") {
				fp.HasPQCKEX = true
				*assets = append(*assets, model.Asset{
					BomRef: fmt.Sprintf("proto:%s:%d:alb-%s", relPath, startLine, resName), Name: "AWS ALB " + pol,
					AssetType: "protocol", ProtocolType: "tls", ProtocolVersion: pol, File: relPath, Line: startLine,
					Posture: model.PosturePQCReady, NISTQuantumLevel: 3,
				})
			} else {
				fp.HasClassicalOnlyTLSKEX = true
				addFinding(fp, model.Finding{
					Fingerprint: policy.Fingerprint("LATIS-IAC-001", relPath, "alb-policy:"+resName+":"+pol),
					RuleID:      "LATIS-IAC-001", File: relPath, Line: startLine,
					Message:     fmt.Sprintf("AWS ALB listener %q uses classical-only ssl_policy %q", resName, pol),
					Remediation: "Set `ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"` (or `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09` for TLS 1.3 only).",
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
				})
			}
		} else {
			fp.HasClassicalOnlyTLSKEX = true
			addFinding(fp, model.Finding{
				Fingerprint: policy.Fingerprint("LATIS-IAC-001", relPath, "alb-default-policy:"+resName),
				RuleID:      "LATIS-IAC-001", File: relPath, Line: startLine,
				Message:     fmt.Sprintf("AWS ALB HTTPS/TLS listener %q omits ssl_policy (silently defaults to legacy ELBSecurityPolicy-2016-08 without TLS 1.3/PQC)", resName),
				Remediation: "Explicitly set `ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"`.",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
			})
		}
	}

	for idx, line := range lines {
		if m := reTFKMSWeakSpec.FindStringSubmatch(line); m != nil {
			addFinding(fp, model.Finding{
				Fingerprint: policy.Fingerprint("LATIS-IAC-001", relPath, "kms:"+m[1]),
				RuleID:      "LATIS-IAC-001", File: relPath, Line: idx + 1,
				Message:     fmt.Sprintf("AWS KMS key uses quantum-vulnerable spec %q", m[1]),
				Remediation: "Use AWS KMS ML-DSA (`ML_DSA_65`/`ML_DSA_87`) or interim `ECC_NIST_P384`/`RSA_3072`.",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
			})
		}
	}
}
