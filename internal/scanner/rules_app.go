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
	rePyRSAKeySize = regexp.MustCompile(`\bkey_size\s*=\s*(\d+)`)
	rePyCurveWeak  = regexp.MustCompile(`\bec\.(SECP256R1|SECP256K1|SECP224R1|SECP192R1)\s*\(`)
	rePyCurveStop  = regexp.MustCompile(`\bec\.(SECP384R1|SECP521R1)\s*\(`)
	reJWTAlg       = regexp.MustCompile(`algorithm\s*[:=]\s*["'](RS256|ES256|PS256|EdDSA|ES384|ES512|RS384|ML-DSA-\d+)["']`)

	reNodeECDHCurve = regexp.MustCompile(`\becdhCurve\s*:\s*["']([^"']+)["']`)
	reNodeModulus   = regexp.MustCompile(`\bmodulusLength\s*:\s*(\d+)`)
	reNodeNamedCrv  = regexp.MustCompile(`\bnamedCurve\s*:\s*["'](P-256|prime256v1|secp256r1|secp256k1|Ed25519)["']`)

	reJavaRSAInit = regexp.MustCompile(`\.initialize\s*\(\s*(1024|2048)\b`)
	reJavaWeakCrv = regexp.MustCompile(`ECGenParameterSpec\s*\(\s*["'](secp256r1|prime256v1|secp256k1)["']`)
	reJavaTLS12   = regexp.MustCompile(`SSLContext\.getInstance\s*\(\s*["'](TLSv1\.2|TLSv1\.1|TLSv1)["']`)
	reJavaWeakSig = regexp.MustCompile(`Signature\.getInstance\s*\(\s*["'](SHA256withRSA|SHA256withECDSA|Ed25519)["']`)

	reRustRingProv = regexp.MustCompile(`\brustls::crypto::ring\b`)
)

func scanAppSource(relPath string, lines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset) {
	ext := strings.ToLower(filepath.Ext(relPath))
	isTest := isTestPath(relPath)

	for idx, line := range lines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		exempt, exemptNote := hasInlineExemption(line)

		switch ext {
		case ".py":
			if m := rePyRSAKeySize.FindStringSubmatch(line); m != nil {
				bits, _ := strconv.Atoi(m[1])
				d := pol.EvaluateRSA(bits)
				*assets = append(*assets, model.Asset{
					BomRef: fmt.Sprintf("alg:%s:%d:rsa-%d", relPath, lineNo, bits), Name: fmt.Sprintf("RSA-%d", bits),
					AssetType: "algorithm", Primitive: "pke", File: relPath, Line: lineNo, Posture: d.Posture,
				})
				if d.Reason != "" {
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, fmt.Sprintf("rsa-%d:%d", bits, lineNo)),
						RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("RSA key generation uses %s", d.Reason),
						Remediation: "Use ML-DSA (`cryptography.hazmat.primitives.asymmetric.mldsa` in cryptography >= 48) or RSA-3072 / P-384 stopgap with dated exemption.",
						Severity:    model.SeverityError, Posture: d.Posture,
						Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
					})
				}
			}
			if m := rePyCurveWeak.FindStringSubmatch(line); m != nil {
				*assets = append(*assets, model.Asset{
					BomRef: fmt.Sprintf("alg:%s:%d:%s", relPath, lineNo, strings.ToLower(m[1])), Name: "ECDSA-" + m[1],
					AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: model.PostureQuantumVulnerable,
				})
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "curve:"+m[1]),
					RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
					Message:     fmt.Sprintf("ECDSA curve %s is quantum-vulnerable (not P-384/P-521 or ML-DSA)", m[1]),
					Remediation: "Migrate to ML-DSA (`cryptography >= 48`) or P-384 (`ec.SECP384R1`) stopgap.",
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
					Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
				})
			}
			if m := rePyCurveStop.FindStringSubmatch(line); m != nil {
				*assets = append(*assets, model.Asset{
					BomRef: fmt.Sprintf("alg:%s:%d:%s", relPath, lineNo, strings.ToLower(m[1])), Name: "ECDSA-" + m[1],
					AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: model.PostureStopgap,
				})
			}
			checkJWTAlg(relPath, lineNo, line, exempt, exemptNote, isTest, fp, assets)

		case ".js", ".ts", ".mjs", ".cjs":
			if m := reNodeECDHCurve.FindStringSubmatch(line); m != nil && !isPQCTLSGroup(m[1]) {
				fp.TLS.HasClassicalOnlyKEX = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "node-ecdh:"+m[1]),
					RuleID:      policy.RuleTLSKEX, File: relPath, Line: lineNo,
					Message:     fmt.Sprintf("Node.js custom ecdhCurve silently suppresses OpenSSL 3.5 X25519MLKEM768 default: %s", m[1]),
					Remediation: "Remove legacy `ecdhCurve` override on Node >= 24 or explicitly configure `X25519MLKEM768`.",
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
					Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
				})
			}
			if m := reNodeModulus.FindStringSubmatch(line); m != nil {
				bits, _ := strconv.Atoi(m[1])
				if d := pol.EvaluateRSA(bits); d.Reason != "" {
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, fmt.Sprintf("node-rsa-%d", bits)),
						RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Node.js RSA modulusLength uses %s", d.Reason),
						Remediation: "Use Node >= 24.7 native ML-DSA or modulusLength >= 3072 stopgap.",
						Severity:    model.SeverityError, Posture: d.Posture,
						Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
					})
				}
			}
			if m := reNodeNamedCrv.FindStringSubmatch(line); m != nil {
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "node-curve:"+m[1]),
					RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
					Message:     fmt.Sprintf("Node.js classical namedCurve %s is quantum-vulnerable", m[1]),
					Remediation: "Use ML-DSA (Node >= 24.7 + jose >= 6.1.0) or P-384 stopgap.",
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
					Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
				})
			}
			checkJWTAlg(relPath, lineNo, line, exempt, exemptNote, isTest, fp, assets)

		case ".java", ".kt":
			if m := reJavaRSAInit.FindStringSubmatch(line); m != nil {
				bits, _ := strconv.Atoi(m[1])
				if d := pol.EvaluateRSA(bits); d.Reason != "" {
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "java-rsa-"+m[1]),
						RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Java KeyPairGenerator initializes %s", d.Reason),
						Remediation: "Use JDK 24+ ML-DSA (JEP 497) / BouncyCastle >= 1.79 or RSA-3072 stopgap.",
						Severity:    model.SeverityError, Posture: d.Posture,
						Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
					})
				}
			}
			if m := reJavaWeakCrv.FindStringSubmatch(line); m != nil {
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "java-curve:"+m[1]),
					RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
					Message:     fmt.Sprintf("Java ECGenParameterSpec uses quantum-vulnerable curve %s", m[1]),
					Remediation: "Migrate to ML-DSA (JDK 24+ / BouncyCastle >= 1.79) or secp384r1 stopgap.",
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
					Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
				})
			}
			if m := reJavaTLS12.FindStringSubmatch(line); m != nil {
				fp.TLS.HasLegacyTLS = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "java-tls:"+m[1]),
					RuleID:      policy.RuleTLSVersion, File: relPath, Line: lineNo,
					Message:     fmt.Sprintf("Java SSLContext requests legacy protocol %s", m[1]),
					Remediation: "Upgrade to JDK 25+ with `TLSv1.3` (native X25519MLKEM768).",
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
					Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
				})
			}
			if m := reJavaWeakSig.FindStringSubmatch(line); m != nil {
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "java-sig:"+m[1]),
					RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
					Message:     fmt.Sprintf("Java Signature algorithm %s uses classical asymmetric signing", m[1]),
					Remediation: "Use `ML-DSA` (JDK 24+ / BC 1.79+) or `SHA384withECDSA` (P-384) stopgap.",
					Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable,
					Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
				})
			}

		case ".rs":
			if reRustRingProv.MatchString(line) {
				fp.TLS.HasClassicalOnlyKEX = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "rustls-ring"),
					RuleID:      policy.RuleTLSKEX, File: relPath, Line: lineNo,
					Message:     "rustls explicitly selects the `ring` crypto provider which lacks post-quantum ML-KEM support",
					Remediation: "Switch to `rustls >= 0.23.27` default `aws-lc-rs` provider for automatic X25519MLKEM768.",
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
					Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
				})
			}
		}
	}
}

func checkJWTAlg(relPath string, lineNo int, line string, exempt bool, exemptNote string, isTest bool, fp *model.FilePosture, assets *[]model.Asset) {
	m := reJWTAlg.FindStringSubmatch(line)
	if m == nil {
		return
	}
	alg := m[1]
	switch alg {
	case "RS256", "ES256", "PS256", "EdDSA":
		*assets = append(*assets, model.Asset{
			BomRef: fmt.Sprintf("alg:%s:%d:jwt-%s", relPath, lineNo, strings.ToLower(alg)), Name: "JWT-" + alg,
			AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: model.PostureQuantumVulnerable,
		})
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "jwt:"+alg),
			RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("Classical JWT signing algorithm '%s' is quantum-vulnerable", alg),
			Remediation: "Use ML-DSA where supported (such as Node `jose >= 6.1.0`); for PyJWT (ML-DSA pending upstream PR #1256) or external OIDC IdPs, use `ES384` (P-384) / RSA-3072 stopgap with a dated exemption.",
			Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	case "ES384", "ES512", "RS384":
		*assets = append(*assets, model.Asset{
			BomRef: fmt.Sprintf("alg:%s:%d:jwt-%s", relPath, lineNo, strings.ToLower(alg)), Name: "JWT-" + alg,
			AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: model.PostureStopgap,
		})
	default:
		if strings.HasPrefix(alg, "ML-DSA") {
			*assets = append(*assets, model.Asset{
				BomRef: fmt.Sprintf("alg:%s:%d:jwt-%s", relPath, lineNo, strings.ToLower(alg)), Name: "JWT-" + alg,
				AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: model.PosturePQCReady, NISTQuantumLevel: 3,
			})
		}
	}
}
