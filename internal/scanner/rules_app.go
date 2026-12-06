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
	rePyMLDSACall  = regexp.MustCompile(`(?i)\b(?:mldsa\.)?MLDSA(44|65|87)(?:PrivateKey|PublicKey)?(?:\.generate)?\s*\(`)
	rePyOQSSig     = regexp.MustCompile(`(?i)\boqs\.Signature\s*\(\s*["'](ML-DSA-(?:44|65|87))["']`)
	reJWTAlg       = regexp.MustCompile(`\balgorithm\s*[:=]\s*["'](RS256|ES256|PS256|EdDSA|ES384|ES512|RS384|RS512|PS384|PS512|ML-DSA-\d+)["']`)

	reNodeECDHCurve = regexp.MustCompile(`\becdhCurve\s*:\s*["']([^"']+)["']`)
	reNodeModulus   = regexp.MustCompile(`\bmodulusLength\s*:\s*(\d+)`)
	reNodeNamedCrv  = regexp.MustCompile(`\bnamedCurve\s*:\s*["'](P-256|prime256v1|secp256r1|secp256k1|Ed25519|P-384|secp384r1|P-521|secp521r1)["']`)
	reNodeMLDSACall = regexp.MustCompile(`(?i)\b(?:generateKeyPair(?:Sync)?|generateKey|sign|verify|createSign|createVerify|importPKCS8|importSPKI|setProtectedHeader)\s*\([^;\n]*["'](ml-dsa-(?:44|65|87))["']`)

	reJavaRSAInit  = regexp.MustCompile(`\.initialize\s*\(\s*(\d+)\b`)
	reJavaCurve    = regexp.MustCompile(`\bECGenParameterSpec\s*\(\s*["'](secp256r1|prime256v1|secp256k1|secp384r1|secp521r1)["']`)
	reJavaTLS      = regexp.MustCompile(`\bSSLContext\.getInstance\s*\(\s*["'](TLSv1\.3|TLSv1\.2|TLSv1\.1|TLSv1)["']`)
	reJavaSig      = regexp.MustCompile(`\bSignature\.getInstance\s*\(\s*["'](SHA256withRSA|SHA256withECDSA|Ed25519|SHA384withECDSA|SHA512withECDSA|SHA384withRSA|SHA512withRSA|ML-DSA(?:-(?:44|65|87))?)["']`)
	reJavaMLDSAGen = regexp.MustCompile(`\bKeyPairGenerator\.getInstance\s*\(\s*["'](ML-DSA(?:-(?:44|65|87))?)["']`)

	reRustRingProv  = regexp.MustCompile(`\brustls::crypto::ring\b`)
	reRustAwsLCProv = regexp.MustCompile(`\brustls::crypto::aws_lc_rs\b`)
)

func scanAppSource(relPath string, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset) {
	ext := strings.ToLower(filepath.Ext(relPath))
	isTest := isTestPath(relPath)

	var cleanLines []string
	switch ext {
	case ".py":
		cleanLines = strings.Split(stripPythonCommentsAndDocstrings(strings.Join(origLines, "\n")), "\n")
	case ".js", ".ts", ".mjs", ".cjs", ".java", ".kt", ".rs":
		cleanLines = strings.Split(stripCStyleComments(strings.Join(origLines, "\n")), "\n")
	default:
		return
	}

	for idx, line := range cleanLines {
		lineNo := idx + 1
		if strings.TrimSpace(line) == "" {
			continue
		}
		var exempt bool
		var exemptNote string
		if idx < len(origLines) {
			exempt, exemptNote = hasInlineExemption(origLines[idx])
		}

		switch ext {
		case ".py":
			scanPythonLine(relPath, lineNo, line, pol, exempt, exemptNote, isTest, fp, assets)
		case ".js", ".ts", ".mjs", ".cjs":
			scanNodeLine(relPath, lineNo, line, pol, exempt, exemptNote, isTest, fp, assets)
		case ".java", ".kt":
			scanJavaLine(relPath, lineNo, line, pol, exempt, exemptNote, isTest, fp, assets)
		case ".rs":
			scanRustLine(relPath, lineNo, line, exempt, exemptNote, isTest, fp, assets)
		}
	}
}

// stripPythonCommentsAndDocstrings blanks # comments outside quotes and triple-quoted string blocks,
// preserving newlines so line numbers remain exact.
func stripPythonCommentsAndDocstrings(src string) string {
	b := []byte(src)
	n := len(b)
	inSingle := false
	inDouble := false
	for i := 0; i < n; i++ {
		if inSingle {
			if b[i] == '\\' && i+1 < n {
				i++
				continue
			}
			if b[i] == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if b[i] == '\\' && i+1 < n {
				i++
				continue
			}
			if b[i] == '"' {
				inDouble = false
			}
			continue
		}
		if i+2 < n && ((b[i] == '"' && b[i+1] == '"' && b[i+2] == '"') || (b[i] == '\'' && b[i+1] == '\'' && b[i+2] == '\'')) {
			q := b[i]
			b[i], b[i+1], b[i+2] = ' ', ' ', ' '
			i += 3
			for i < n {
				if b[i] == '\\' && i+1 < n {
					if b[i] != '\n' {
						b[i] = ' '
					}
					if b[i+1] != '\n' {
						b[i+1] = ' '
					}
					i += 2
					continue
				}
				if i+2 < n && b[i] == q && b[i+1] == q && b[i+2] == q {
					b[i], b[i+1], b[i+2] = ' ', ' ', ' '
					i += 2
					break
				}
				if b[i] != '\n' {
					b[i] = ' '
				}
				i++
			}
			continue
		}
		switch b[i] {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '#':
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
		}
	}
	return string(b)
}

// stripCStyleComments blanks // and /* ... */ comments outside string literals while preserving newlines.
func stripCStyleComments(src string) string {
	b := []byte(src)
	n := len(b)
	var quote byte
	for i := 0; i < n; i++ {
		if quote != 0 {
			if b[i] == '\\' && i+1 < n {
				i++
				continue
			}
			if b[i] == quote {
				quote = 0
			}
			continue
		}
		switch {
		case b[i] == '"' || b[i] == '\'' || b[i] == '`':
			quote = b[i]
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

// blankQuotedLiterals replaces the interior of quoted strings with spaces so identifier/call regexes
// cannot be spoofed by code placed inside a string literal.
func blankQuotedLiterals(line string) string {
	b := []byte(line)
	var quote byte
	for i := 0; i < len(b); i++ {
		if quote != 0 {
			if b[i] == '\\' && i+1 < len(b) {
				b[i] = ' '
				b[i+1] = ' '
				i++
				continue
			}
			if b[i] == quote {
				quote = 0
				continue
			}
			b[i] = ' '
			continue
		}
		if b[i] == '"' || b[i] == '\'' || b[i] == '`' {
			quote = b[i]
		}
	}
	return string(b)
}

// findUnquotedSubmatch finds a regex match whose starting token lies outside string literals
// (while still allowing the regex to inspect a quoted argument inside a call or property).
func findUnquotedSubmatch(re *regexp.Regexp, line string) []string {
	loc := re.FindStringSubmatchIndex(line)
	if loc == nil {
		return nil
	}
	if isInsideQuotes(line, loc[0]) {
		return nil
	}
	out := make([]string, len(loc)/2)
	for i := 0; i < len(loc); i += 2 {
		if loc[i] >= 0 && loc[i+1] >= 0 {
			out[i/2] = line[loc[i]:loc[i+1]]
		}
	}
	return out
}

func isInsideQuotes(line string, idx int) bool {
	var quote byte
	for i := 0; i < idx && i < len(line); i++ {
		if quote != 0 {
			if line[i] == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if line[i] == quote {
				quote = 0
			}
			continue
		}
		if line[i] == '"' || line[i] == '\'' || line[i] == '`' {
			quote = line[i]
		}
	}
	return quote != 0
}

func scanPythonLine(relPath string, lineNo int, line string, pol policy.Policy, exempt bool, exemptNote string, isTest bool, fp *model.FilePosture, assets *[]model.Asset) {
	codeOnly := blankQuotedLiterals(line)
	if m := rePyRSAKeySize.FindStringSubmatch(codeOnly); m != nil {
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
	if m := rePyCurveWeak.FindStringSubmatch(codeOnly); m != nil {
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
	if m := rePyCurveStop.FindStringSubmatch(codeOnly); m != nil {
		curveName := "P-384"
		if m[1] == "SECP521R1" {
			curveName = "P-521"
		}
		d := pol.EvaluateECDSACurve(curveName)
		*assets = append(*assets, model.Asset{
			BomRef: fmt.Sprintf("alg:%s:%d:%s", relPath, lineNo, strings.ToLower(m[1])), Name: "ECDSA-" + m[1],
			AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: d.Posture,
		})
		if d.Reason != "" {
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "curve:"+m[1]),
				RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
				Message:     fmt.Sprintf("ECDSA curve %s violates policy: %s", m[1], d.Reason),
				Remediation: "Migrate to ML-DSA (`cryptography.hazmat.primitives.asymmetric.mldsa` in cryptography >= 48).",
				Severity:    model.SeverityError, Posture: d.Posture,
				Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
			})
		}
	}
	jwtMatched := checkJWTAlg(relPath, lineNo, line, pol, exempt, exemptNote, isTest, fp, assets)
	if !jwtMatched {
		if m := rePyMLDSACall.FindStringSubmatch(codeOnly); m != nil {
			emitMLDSAAssetAndFinding(relPath, lineNo, "ML-DSA-"+m[1], pol, exempt, exemptNote, isTest, fp, assets)
		} else if m := findUnquotedSubmatch(rePyOQSSig, line); m != nil {
			emitMLDSAAssetAndFinding(relPath, lineNo, m[1], pol, exempt, exemptNote, isTest, fp, assets)
		}
	}
}

func scanNodeLine(relPath string, lineNo int, line string, pol policy.Policy, exempt bool, exemptNote string, isTest bool, fp *model.FilePosture, assets *[]model.Asset) {
	codeOnly := blankQuotedLiterals(line)
	if m := findUnquotedSubmatch(reNodeECDHCurve, line); m != nil {
		if isPQCTLSGroup(m[1]) {
			fp.TLS.HasHybridKEX = true
			*assets = append(*assets, model.Asset{
				BomRef: fmt.Sprintf("alg:%s:%d:node-kex", relPath, lineNo), Name: m[1],
				AssetType: "algorithm", Primitive: "kem", File: relPath, Line: lineNo,
				Posture: model.PosturePQCReady, NISTQuantumLevel: 3,
			})
		} else {
			fp.TLS.HasClassicalOnlyKEX = true
			*assets = append(*assets, model.Asset{
				BomRef: fmt.Sprintf("alg:%s:%d:node-kex", relPath, lineNo), Name: m[1],
				AssetType: "algorithm", Primitive: "key-agree", File: relPath, Line: lineNo,
				Posture: model.PostureQuantumVulnerable,
			})
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "node-ecdh:"+m[1]),
				RuleID:      policy.RuleTLSKEX, File: relPath, Line: lineNo,
				Message:     fmt.Sprintf("Node.js custom ecdhCurve silently suppresses OpenSSL 3.5 X25519MLKEM768 default: %s", m[1]),
				Remediation: "Remove legacy `ecdhCurve` override on Node >= 24 or explicitly configure `X25519MLKEM768`.",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
				Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
			})
		}
	}
	if m := reNodeModulus.FindStringSubmatch(codeOnly); m != nil {
		bits, _ := strconv.Atoi(m[1])
		d := pol.EvaluateRSA(bits)
		*assets = append(*assets, model.Asset{
			BomRef: fmt.Sprintf("alg:%s:%d:node-rsa-%d", relPath, lineNo, bits), Name: fmt.Sprintf("RSA-%d", bits),
			AssetType: "algorithm", Primitive: "pke", File: relPath, Line: lineNo, Posture: d.Posture,
		})
		if d.Reason != "" {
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
	if m := findUnquotedSubmatch(reNodeNamedCrv, line); m != nil {
		curveName := normalizeAppCurveName(m[1])
		d := pol.EvaluateECDSACurve(curveName)
		*assets = append(*assets, model.Asset{
			BomRef: fmt.Sprintf("alg:%s:%d:node-curve-%s", relPath, lineNo, strings.ToLower(m[1])), Name: "ECDSA-" + m[1],
			AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: d.Posture,
		})
		if d.Reason != "" {
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "node-curve:"+m[1]),
				RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
				Message:     fmt.Sprintf("Node.js namedCurve %s violates policy: %s", m[1], d.Reason),
				Remediation: "Use ML-DSA (Node >= 24.7 + jose >= 6.1.0) or P-384 stopgap.",
				Severity:    model.SeverityError, Posture: d.Posture,
				Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
			})
		}
	}
	jwtMatched := checkJWTAlg(relPath, lineNo, line, pol, exempt, exemptNote, isTest, fp, assets)
	if !jwtMatched {
		if m := findUnquotedSubmatch(reNodeMLDSACall, line); m != nil {
			emitMLDSAAssetAndFinding(relPath, lineNo, strings.ToUpper(m[1]), pol, exempt, exemptNote, isTest, fp, assets)
		}
	}
}

func scanJavaLine(relPath string, lineNo int, line string, pol policy.Policy, exempt bool, exemptNote string, isTest bool, fp *model.FilePosture, assets *[]model.Asset) {
	codeOnly := blankQuotedLiterals(line)
	if m := reJavaRSAInit.FindStringSubmatch(codeOnly); m != nil {
		bits, _ := strconv.Atoi(m[1])
		if bits >= 512 && bits <= 16384 {
			d := pol.EvaluateRSA(bits)
			*assets = append(*assets, model.Asset{
				BomRef: fmt.Sprintf("alg:%s:%d:java-rsa-%d", relPath, lineNo, bits), Name: fmt.Sprintf("RSA-%d", bits),
				AssetType: "algorithm", Primitive: "pke", File: relPath, Line: lineNo, Posture: d.Posture,
			})
			if d.Reason != "" {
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
	}
	if m := findUnquotedSubmatch(reJavaCurve, line); m != nil {
		curveName := normalizeAppCurveName(m[1])
		d := pol.EvaluateECDSACurve(curveName)
		*assets = append(*assets, model.Asset{
			BomRef: fmt.Sprintf("alg:%s:%d:java-curve-%s", relPath, lineNo, strings.ToLower(m[1])), Name: "ECDSA-" + m[1],
			AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: d.Posture,
		})
		if d.Reason != "" {
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "java-curve:"+m[1]),
				RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
				Message:     fmt.Sprintf("Java ECGenParameterSpec curve %s violates policy: %s", m[1], d.Reason),
				Remediation: "Migrate to ML-DSA (JDK 24+ / BouncyCastle >= 1.79) or secp384r1 stopgap.",
				Severity:    model.SeverityError, Posture: d.Posture,
				Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
			})
		}
	}
	if m := findUnquotedSubmatch(reJavaTLS, line); m != nil {
		if m[1] == "TLSv1.3" {
			fp.TLS.HasTLS13 = true
			*assets = append(*assets, model.Asset{
				BomRef: fmt.Sprintf("proto:%s:%d:java-tls", relPath, lineNo), Name: "Java TLSv1.3",
				AssetType: "protocol", File: relPath, Line: lineNo, Posture: model.PosturePQCReady,
				Protocol: &model.ProtocolDetails{Type: "tls", Version: "1.3"},
			})
		} else {
			fp.TLS.HasLegacyTLS = true
			*assets = append(*assets, model.Asset{
				BomRef: fmt.Sprintf("proto:%s:%d:java-tls", relPath, lineNo), Name: "Java " + m[1],
				AssetType: "protocol", File: relPath, Line: lineNo, Posture: model.PostureQuantumVulnerable,
				Protocol: &model.ProtocolDetails{Type: "tls", Version: m[1]},
			})
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "java-tls:"+m[1]),
				RuleID:      policy.RuleTLSVersion, File: relPath, Line: lineNo,
				Message:     fmt.Sprintf("Java SSLContext requests legacy protocol %s", m[1]),
				Remediation: "Upgrade to JDK 25+ with `TLSv1.3` (native X25519MLKEM768).",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
				Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
			})
		}
	}
	if m := findUnquotedSubmatch(reJavaSig, line); m != nil {
		alg := m[1]
		switch {
		case strings.HasPrefix(alg, "ML-DSA"):
			emitMLDSAAssetAndFinding(relPath, lineNo, alg, pol, exempt, exemptNote, isTest, fp, assets)
		case alg == "SHA384withECDSA" || alg == "SHA512withECDSA":
			curve := "P-384"
			if alg == "SHA512withECDSA" {
				curve = "P-521"
			}
			d := pol.EvaluateECDSACurve(curve)
			*assets = append(*assets, model.Asset{
				BomRef: fmt.Sprintf("alg:%s:%d:java-sig-%s", relPath, lineNo, strings.ToLower(alg)), Name: "Java-" + alg,
				AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: d.Posture,
			})
			if d.Reason != "" {
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "java-sig:"+alg),
					RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
					Message:     fmt.Sprintf("Java Signature algorithm %s violates policy: %s", alg, d.Reason),
					Remediation: "Use `ML-DSA` (JDK 24+ / BC 1.79+).",
					Severity:    model.SeverityWarning, Posture: d.Posture,
					Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
				})
			}
		case alg == "SHA384withRSA" || alg == "SHA512withRSA":
			d := pol.EvaluateRSA(3072)
			*assets = append(*assets, model.Asset{
				BomRef: fmt.Sprintf("alg:%s:%d:java-sig-%s", relPath, lineNo, strings.ToLower(alg)), Name: "Java-" + alg,
				AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: d.Posture,
			})
			if d.Reason != "" {
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "java-sig:"+alg),
					RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
					Message:     fmt.Sprintf("Java Signature algorithm %s violates policy: %s", alg, d.Reason),
					Remediation: "Use `ML-DSA` (JDK 24+ / BC 1.79+).",
					Severity:    model.SeverityWarning, Posture: d.Posture,
					Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
				})
			}
		default:
			*assets = append(*assets, model.Asset{
				BomRef: fmt.Sprintf("alg:%s:%d:java-sig-%s", relPath, lineNo, strings.ToLower(alg)), Name: "Java-" + alg,
				AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: model.PostureQuantumVulnerable,
			})
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "java-sig:"+alg),
				RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
				Message:     fmt.Sprintf("Java Signature algorithm %s uses classical asymmetric signing", alg),
				Remediation: "Use `ML-DSA` (JDK 24+ / BC 1.79+) or `SHA384withECDSA` (P-384) stopgap.",
				Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable,
				Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
			})
		}
	}
	if m := findUnquotedSubmatch(reJavaMLDSAGen, line); m != nil {
		emitMLDSAAssetAndFinding(relPath, lineNo, m[1], pol, exempt, exemptNote, isTest, fp, assets)
	}
}

func scanRustLine(relPath string, lineNo int, line string, exempt bool, exemptNote string, isTest bool, fp *model.FilePosture, assets *[]model.Asset) {
	codeOnly := blankQuotedLiterals(line)
	if reRustRingProv.MatchString(codeOnly) {
		fp.TLS.HasClassicalOnlyKEX = true
		*assets = append(*assets, model.Asset{
			BomRef: fmt.Sprintf("alg:%s:%d:rustls-ring", relPath, lineNo), Name: "rustls-ring",
			AssetType: "algorithm", Primitive: "key-agree", File: relPath, Line: lineNo,
			Posture: model.PostureQuantumVulnerable,
		})
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "rustls-ring"),
			RuleID:      policy.RuleTLSKEX, File: relPath, Line: lineNo,
			Message:     "rustls explicitly selects the `ring` crypto provider which lacks post-quantum ML-KEM support",
			Remediation: "Switch to `rustls >= 0.23.27` default `aws-lc-rs` provider for automatic X25519MLKEM768.",
			Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
	if reRustAwsLCProv.MatchString(codeOnly) {
		fp.TLS.HasHybridKEX = true
		*assets = append(*assets, model.Asset{
			BomRef: fmt.Sprintf("alg:%s:%d:rustls-aws-lc-rs", relPath, lineNo), Name: "rustls-aws-lc-rs",
			AssetType: "algorithm", Primitive: "kem", File: relPath, Line: lineNo,
			Posture: model.PosturePQCReady, NISTQuantumLevel: 3,
		})
	}
}

func normalizeAppCurveName(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "p-384", "secp384r1":
		return "P-384"
	case "p-521", "secp521r1":
		return "P-521"
	case "p-256", "prime256v1", "secp256r1":
		return "P-256"
	default:
		return raw
	}
}

func emitMLDSAAssetAndFinding(relPath string, lineNo int, rawAlg string, pol policy.Policy, exempt bool, exemptNote string, isTest bool, fp *model.FilePosture, assets *[]model.Asset) {
	upper := strings.ToUpper(strings.TrimSpace(rawAlg))
	level := 3
	canonical := "ML-DSA-65"
	switch {
	case strings.Contains(upper, "87"):
		level = 5
		canonical = "ML-DSA-87"
	case strings.Contains(upper, "44"):
		level = 2
		canonical = "ML-DSA-44"
	case strings.Contains(upper, "65"):
		level = 3
		canonical = "ML-DSA-65"
	}
	d := pol.EvaluatePQCSig(canonical, level)
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:%s", relPath, lineNo, strings.ToLower(canonical)), Name: canonical,
		AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo,
		Posture: d.Posture, NISTQuantumLevel: level,
	})
	if d.Reason != "" {
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "mldsa:"+canonical),
			RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("ML-DSA parameter set %s violates policy: %s", canonical, d.Reason),
			Remediation: "Upgrade to `ML-DSA-87` (NIST level 5) when targeting strict CNSA 2.0.",
			Severity:    model.SeverityError, Posture: d.Posture,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}

func checkJWTAlg(relPath string, lineNo int, line string, pol policy.Policy, exempt bool, exemptNote string, isTest bool, fp *model.FilePosture, assets *[]model.Asset) bool {
	m := findUnquotedSubmatch(reJWTAlg, line)
	if m == nil {
		return false
	}
	alg := m[1]
	d := pol.EvaluateJWTAlg(alg)
	if d.Posture == "" {
		return false
	}
	level := 0
	switch alg {
	case "ML-DSA-44":
		level = 2
	case "ML-DSA-65":
		level = 3
	case "ML-DSA-87":
		level = 5
	}
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:jwt-%s", relPath, lineNo, strings.ToLower(alg)), Name: "JWT-" + alg,
		AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: d.Posture, NISTQuantumLevel: level,
	})
	if d.Reason != "" {
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "jwt:"+alg),
			RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("JWT signing algorithm '%s' violates policy: %s", alg, d.Reason),
			Remediation: "Use ML-DSA where supported (such as Node `jose >= 6.1.0`); for PyJWT (ML-DSA pending upstream PR #1256) or external OIDC IdPs, use `ES384` (P-384) / RSA-3072 stopgap with a dated exemption.",
			Severity:    model.SeverityError, Posture: d.Posture,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
	return true
}
