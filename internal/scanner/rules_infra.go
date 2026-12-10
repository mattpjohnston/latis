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
	reDockerOpenSSH = regexp.MustCompile(`(?i)\bopenssh(?:-[a-z-]+)?(?:=(?:\d+:)?(\d+)\.(\d+)|-(\d+)\.(\d+)p)`)
	reDockerNode    = regexp.MustCompile(`(?i)\bnode:(\d+)`)
	rePkgNodeEngine = regexp.MustCompile(`"node"\s*:\s*"[^0-9]*(\d+)(?:\.(\d+))?`)
	rePkgJose       = regexp.MustCompile(`"jose"\s*:\s*"[^0-9]*(\d+)\.(\d+)`)
	rePkgJSONWebTok = regexp.MustCompile(`"jsonwebtoken"\s*:`)
	reCargoRustls   = regexp.MustCompile(`rustls\s*=\s*(?:"[^0-9]*(\d+)\.(\d+)\.(\d+)|\{[^}]*version\s*=\s*"[^0-9]*(\d+)\.(\d+)\.(\d+))`)
	reCargoRingFeat = regexp.MustCompile(`rustls\s*=\s*\{[^}]*"ring"`)
)

func scanRuntimeManifest(relPath string, lines []string, pol policy.Policy, fp *model.FilePosture) {
	base := strings.ToLower(filepath.Base(relPath))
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
			minSSHMaj, minSSHMin := pol.MinOpenSSHMajor, pol.MinOpenSSHMinor
			if minSSHMaj <= 0 {
				minSSHMaj, minSSHMin = 10, 6
			}
			for _, m := range reDockerOpenSSH.FindAllStringSubmatch(line, -1) {
				sMaj, sMin := m[1], m[2]
				if sMaj == "" {
					sMaj, sMin = m[3], m[4]
				}
				maj, _ := strconv.Atoi(sMaj)
				minVer, _ := strconv.Atoi(sMin)
				if maj < minSSHMaj || (maj == minSSHMaj && minVer < minSSHMin) {
					fp.Pins |= model.PinOpenSSHPre106
				}
			}
			if m := reDockerNode.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				if maj < pol.MinNodeMajor {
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
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("node-engine-%d.%d", maj, minVer)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("package.json targets Node %d.%d (< Node %d.%d OpenSSL 3.%d + ML-DSA support)", maj, minVer, pol.MinNodeMajor, pol.MinNodeMLDSAMinor, pol.MinOpenSSLMinor),
						Remediation: fmt.Sprintf("Upgrade Node engine floor to `>=%d.%d.0`.", pol.MinNodeMajor, pol.MinNodeMLDSAMinor),
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
					})
				} else if maj == pol.MinNodeMajor && minVer < pol.MinNodeMLDSAMinor {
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
	}
}
