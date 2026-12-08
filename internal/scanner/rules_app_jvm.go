package scanner

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/odvcencio/gotreesitter"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// decodeJavaUnicodeEscapes implements Java Language Specification §3.3 lexical
// Unicode escape translation (\uXXXX preceded by an odd number of backslashes).
// It returns the translated bytes and a 0-based line -> 1-based original line map.
func decodeJavaUnicodeEscapes(src []byte) ([]byte, []int) {
	if !bytes.Contains(src, []byte(`\u`)) {
		return src, nil
	}
	var out bytes.Buffer
	out.Grow(len(src))
	lineMap := []int{1}
	origLine := 1

	for i := 0; i < len(src); {
		if src[i] == '\n' {
			origLine++
			out.WriteByte('\n')
			lineMap = append(lineMap, origLine)
			i++
			continue
		}
		if src[i] != '\\' {
			out.WriteByte(src[i])
			i++
			continue
		}
		bsStart := i
		for i < len(src) && src[i] == '\\' {
			i++
		}
		bsCount := i - bsStart
		if bsCount%2 == 1 && i < len(src) && src[i] == 'u' {
			uStart := i
			for i < len(src) && src[i] == 'u' {
				i++
			}
			if i+4 <= len(src) {
				if code, err := strconv.ParseInt(string(src[i:i+4]), 16, 32); err == nil && code >= 0 && code <= 0xFFFF {
					for k := 0; k < bsCount-1; k++ {
						out.WriteByte('\\')
					}
					var buf [utf8.UTFMax]byte
					n := utf8.EncodeRune(buf[:], rune(code))
					out.Write(buf[:n])
					if code == '\n' {
						lineMap = append(lineMap, origLine)
					}
					i += 4
					continue
				}
			}
			out.Write(src[bsStart:uStart])
			i = uStart
			continue
		}
		out.Write(src[bsStart:i])
	}
	return out.Bytes(), lineMap
}

func scanJavaAST(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, lineMap []int, exempts *fileExemptionCache, pol policy.Policy, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	walkTS(root, func(n *gotreesitter.Node) bool {
		kind := n.Type(lang)
		switch kind {
		case "line_comment", "block_comment", "string_literal":
			return false
		case "method_invocation":
			objNode := n.ChildByFieldName("object", lang)
			nameNode := n.ChildByFieldName("name", lang)
			argsNode := n.ChildByFieldName("arguments", lang)
			if nameNode == nil || argsNode == nil {
				return true
			}
			lineNo := mappedLine(n, lineMap)
			methodName := strings.TrimSpace(nameNode.Text(src))
			objText := ""
			if objNode != nil {
				objText = strings.TrimSpace(objNode.Text(src))
			}

			switch methodName {
			case "initialize":
				if argsNode.NamedChildCount() >= 1 {
					first := argsNode.NamedChild(0)
					if first.Type(lang) == "decimal_integer_literal" {
						if bits, err := strconv.Atoi(strings.ReplaceAll(strings.TrimSpace(first.Text(src)), "_", "")); err == nil && bits >= 512 && bits <= 16384 {
							emitJavaRSA(relPath, lineNo, bits, pol, exempts, isTest, allowPositive, fp, assets)
						}
					}
				}
			case "getInstance":
				arg, ok := javaFirstStringArg(argsNode, lang, src)
				if !ok {
					return true
				}
				switch {
				case objText == "SSLContext" || strings.HasSuffix(objText, ".SSLContext"):
					emitJavaTLS(relPath, lineNo, arg, exempts, isTest, allowPositive, fp, assets)
				case objText == "Signature" || strings.HasSuffix(objText, ".Signature"):
					emitJavaSignature(relPath, lineNo, arg, pol, exempts, isTest, allowPositive, fp, assets)
				case objText == "KeyPairGenerator" || strings.HasSuffix(objText, ".KeyPairGenerator"):
					if isJavaMLDSAAlg(arg) {
						emitMLDSAAssetAndFinding(relPath, lineNo, arg, pol, exempts, isTest, allowPositive, fp, assets)
					}
				}
			}

		case "object_creation_expression":
			typeNode := n.ChildByFieldName("type", lang)
			argsNode := n.ChildByFieldName("arguments", lang)
			if typeNode == nil || argsNode == nil {
				return true
			}
			typeName := strings.TrimSpace(typeNode.Text(src))
			if typeName == "ECGenParameterSpec" || strings.HasSuffix(typeName, ".ECGenParameterSpec") {
				if arg, ok := javaFirstStringArg(argsNode, lang, src); ok {
					lineNo := mappedLine(n, lineMap)
					emitJavaCurve(relPath, lineNo, arg, pol, exempts, isTest, allowPositive, fp, assets)
				}
			}
		}
		return true
	})
}

func javaFirstStringArg(argsNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	if argsNode == nil || argsNode.NamedChildCount() < 1 {
		return "", false
	}
	first := argsNode.NamedChild(0)
	if first.Type(lang) != "string_literal" {
		return "", false
	}
	var out strings.Builder
	for i := 0; i < first.NamedChildCount(); i++ {
		ch := first.NamedChild(i)
		switch ch.Type(lang) {
		case "string_fragment", "multiline_string_fragment":
			out.WriteString(ch.Text(src))
		}
	}
	return out.String(), true
}

func scanKotlinAST(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, pol policy.Policy, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	walkTS(root, func(n *gotreesitter.Node) bool {
		kind := n.Type(lang)
		if kind == "line_comment" || kind == "multiline_comment" || kind == "string_literal" {
			return false
		}
		if kind != "call_expression" {
			return true
		}

		if n.NamedChildCount() < 2 {
			return true
		}
		callee := strings.TrimSpace(n.NamedChild(0).Text(src))
		suffix := n.NamedChild(1)
		if suffix.Type(lang) != "call_suffix" {
			return true
		}

		firstArg := ktFirstValueArg(suffix, lang)
		if firstArg == nil {
			return true
		}
		lineNo := int(n.StartPoint().Row) + 1

		switch {
		case strings.HasSuffix(callee, ".initialize"):
			if firstArg.Type(lang) == "integer_literal" {
				if bits, err := strconv.Atoi(strings.ReplaceAll(strings.TrimSpace(firstArg.Text(src)), "_", "")); err == nil && bits >= 512 && bits <= 16384 {
					emitJavaRSA(relPath, lineNo, bits, pol, exempts, isTest, allowPositive, fp, assets)
				}
			}
		case callee == "ECGenParameterSpec" || strings.HasSuffix(callee, ".ECGenParameterSpec"):
			if s, ok := ktStaticString(firstArg, lang, src); ok {
				emitJavaCurve(relPath, lineNo, s, pol, exempts, isTest, allowPositive, fp, assets)
			}
		case callee == "SSLContext.getInstance" || strings.HasSuffix(callee, ".SSLContext.getInstance"):
			if s, ok := ktStaticString(firstArg, lang, src); ok {
				emitJavaTLS(relPath, lineNo, s, exempts, isTest, allowPositive, fp, assets)
			}
		case callee == "Signature.getInstance" || strings.HasSuffix(callee, ".Signature.getInstance"):
			if s, ok := ktStaticString(firstArg, lang, src); ok {
				emitJavaSignature(relPath, lineNo, s, pol, exempts, isTest, allowPositive, fp, assets)
			}
		case callee == "KeyPairGenerator.getInstance" || strings.HasSuffix(callee, ".KeyPairGenerator.getInstance"):
			if s, ok := ktStaticString(firstArg, lang, src); ok && isJavaMLDSAAlg(s) {
				emitMLDSAAssetAndFinding(relPath, lineNo, s, pol, exempts, isTest, allowPositive, fp, assets)
			}
		}
		return true
	})
}

func ktFirstValueArg(suffix *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	for i := 0; i < suffix.NamedChildCount(); i++ {
		ch := suffix.NamedChild(i)
		if ch.Type(lang) == "value_arguments" && ch.NamedChildCount() >= 1 {
			va := ch.NamedChild(0)
			if va.Type(lang) == "value_argument" && va.NamedChildCount() >= 1 {
				return va.NamedChild(va.NamedChildCount() - 1)
			}
		}
	}
	return nil
}

func ktStaticString(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	if n == nil || n.Type(lang) != "string_literal" {
		return "", false
	}
	var out strings.Builder
	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		switch ch.Type(lang) {
		case "interpolated_expression", "interpolated_identifier":
			return "", false
		case "string_content":
			out.WriteString(ch.Text(src))
		}
	}
	return out.String(), true
}

func isJavaMLDSAAlg(alg string) bool {
	return alg == "ML-DSA" || alg == "ML-DSA-44" || alg == "ML-DSA-65" || alg == "ML-DSA-87"
}

func emitJavaRSA(relPath string, lineNo, bits int, pol policy.Policy, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	d := pol.EvaluateRSA(bits)
	if d.Reason == "" && !allowPositive {
		return
	}
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:java-rsa-%d", relPath, lineNo, bits), Name: fmt.Sprintf("RSA-%d", bits),
		AssetType: "algorithm", Primitive: "pke", File: relPath, Line: lineNo, Posture: d.Posture,
	})
	if d.Reason != "" {
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, fmt.Sprintf("java-rsa-%d", bits)),
			RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("Java KeyPairGenerator initializes %s", d.Reason),
			Remediation: "Use JDK 24+ ML-DSA (JEP 497) / BouncyCastle >= 1.79 or RSA-3072 stopgap.",
			Severity:    model.SeverityError, Posture: d.Posture,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}

func emitJavaCurve(relPath string, lineNo int, rawCurve string, pol policy.Policy, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	switch rawCurve {
	case "secp256r1", "prime256v1", "secp256k1", "secp384r1", "secp521r1":
	default:
		return
	}
	curveName := normalizeAppCurveName(rawCurve)
	d := pol.EvaluateECDSACurve(curveName)
	if d.Reason == "" && !allowPositive {
		return
	}
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:java-curve-%s", relPath, lineNo, strings.ToLower(rawCurve)), Name: "ECDSA-" + rawCurve,
		AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: d.Posture,
	})
	if d.Reason != "" {
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "java-curve:"+rawCurve),
			RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("Java ECGenParameterSpec curve %s violates policy: %s", rawCurve, d.Reason),
			Remediation: "Migrate to ML-DSA (JDK 24+ / BouncyCastle >= 1.79) or secp384r1 stopgap.",
			Severity:    model.SeverityError, Posture: d.Posture,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}

func emitJavaTLS(relPath string, lineNo int, proto string, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	switch proto {
	case "TLSv1.3":
		if allowPositive {
			fp.TLS.HasTLS13 = true
			*assets = append(*assets, model.Asset{
				BomRef: fmt.Sprintf("proto:%s:%d:java-tls", relPath, lineNo), Name: "Java TLSv1.3",
				AssetType: "protocol", File: relPath, Line: lineNo, Posture: model.PosturePQCReady,
				Protocol: &model.ProtocolDetails{Type: "tls", Version: "1.3"},
			})
		}
	case "TLSv1.2", "TLSv1.1", "TLSv1":
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.TLS.HasLegacyTLS = true
		*assets = append(*assets, model.Asset{
			BomRef: fmt.Sprintf("proto:%s:%d:java-tls", relPath, lineNo), Name: "Java " + proto,
			AssetType: "protocol", File: relPath, Line: lineNo, Posture: model.PostureQuantumVulnerable,
			Protocol: &model.ProtocolDetails{Type: "tls", Version: proto},
		})
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "java-tls:"+proto),
			RuleID:      policy.RuleTLSVersion, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("Java SSLContext requests legacy protocol %s", proto),
			Remediation: "Upgrade to JDK 25+ with `TLSv1.3` (native X25519MLKEM768).",
			Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}

func emitJavaSignature(relPath string, lineNo int, alg string, pol policy.Policy, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	if isJavaMLDSAAlg(alg) {
		emitMLDSAAssetAndFinding(relPath, lineNo, alg, pol, exempts, isTest, allowPositive, fp, assets)
		return
	}
	var d policy.Decision
	switch alg {
	case "SHA384withECDSA":
		d = pol.EvaluateECDSACurve("P-384")
	case "SHA512withECDSA":
		d = pol.EvaluateECDSACurve("P-521")
	case "SHA384withRSA", "SHA512withRSA":
		d = pol.EvaluateRSA(3072)
	case "SHA256withRSA", "SHA256withECDSA", "Ed25519":
		exempt, exemptNote := exempts.lookup(lineNo)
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
		return
	default:
		return
	}
	if d.Reason == "" && !allowPositive {
		return
	}
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:java-sig-%s", relPath, lineNo, strings.ToLower(alg)), Name: "Java-" + alg,
		AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: d.Posture,
	})
	if d.Reason != "" {
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "java-sig:"+alg),
			RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("Java Signature algorithm %s violates policy: %s", alg, d.Reason),
			Remediation: "Use `ML-DSA` (JDK 24+ / BC 1.79+).",
			Severity:    model.SeverityWarning, Posture: d.Posture,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}
