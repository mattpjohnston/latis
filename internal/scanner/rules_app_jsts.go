package scanner

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/odvcencio/gotreesitter"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func collectJSShadowedCallees(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) map[string]bool {
	shadowed := map[string]bool{}
	walkTS(root, func(n *gotreesitter.Node) bool {
		switch n.Type(lang) {
		case "comment", "html_comment", "jsx_text", "regex":
			return false
		case "function_declaration", "generator_function_declaration", "class_declaration":
			if name := n.ChildByFieldName("name", lang); name != nil {
				shadowed[strings.TrimSpace(name.Text(src))] = true
			}
		case "variable_declarator":
			name := n.ChildByFieldName("name", lang)
			val := n.ChildByFieldName("value", lang)
			if name != nil && name.Type(lang) == "identifier" {
				if val != nil && (val.Type(lang) == "arrow_function" || val.Type(lang) == "function_expression" || val.Type(lang) == "function") {
					shadowed[strings.TrimSpace(name.Text(src))] = true
				}
			}
		}
		return true
	})
	return shadowed
}

func scanJSAST(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, pol policy.Policy, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	var shadowedCallees map[string]bool

	walkTS(root, func(n *gotreesitter.Node) bool {
		kind := n.Type(lang)
		switch kind {
		case "comment", "html_comment", "jsx_text", "regex":
			return false
		case "pair":
			keyNode := n.ChildByFieldName("key", lang)
			valNode := n.ChildByFieldName("value", lang)
			if keyNode == nil || valNode == nil {
				return true
			}
			keyName := jsPropertyKeyName(keyNode, lang, src)
			switch keyName {
			case "ecdhCurve":
				if val, ok := jsStaticString(valNode, lang, src); ok {
					lineNo := int(n.StartPoint().Row) + 1
					emitNodeECDHCurve(relPath, lineNo, val, exempts, isTest, allowPositive, fp, assets)
				}
			case "modulusLength":
				if valNode.Type(lang) == "number" {
					if bits, err := strconv.Atoi(strings.ReplaceAll(strings.TrimSpace(valNode.Text(src)), "_", "")); err == nil {
						lineNo := int(n.StartPoint().Row) + 1
						emitNodeModulus(relPath, lineNo, bits, pol, exempts, isTest, allowPositive, fp, assets)
					}
				}
			case "namedCurve":
				if val, ok := jsStaticString(valNode, lang, src); ok {
					lineNo := int(n.StartPoint().Row) + 1
					emitNodeNamedCurve(relPath, lineNo, val, pol, exempts, isTest, allowPositive, fp, assets)
				}
			case "algorithm":
				if val, ok := jsStaticString(valNode, lang, src); ok {
					lineNo := int(n.StartPoint().Row) + 1
					emitJWTAlg(relPath, lineNo, val, pol, exempts, isTest, allowPositive, fp, assets)
				}
			}

		case "assignment_expression":
			left := n.ChildByFieldName("left", lang)
			right := n.ChildByFieldName("right", lang)
			if left != nil && right != nil && left.Type(lang) == "identifier" && strings.TrimSpace(left.Text(src)) == "algorithm" {
				if val, ok := jsStaticString(right, lang, src); ok {
					lineNo := int(n.StartPoint().Row) + 1
					emitJWTAlg(relPath, lineNo, val, pol, exempts, isTest, allowPositive, fp, assets)
				}
			}

		case "call_expression":
			fnNode := n.ChildByFieldName("function", lang)
			argsNode := n.ChildByFieldName("arguments", lang)
			if fnNode == nil || argsNode == nil {
				return true
			}
			fnName := jsCalleeMethodName(fnNode, lang, src)
			if isNodeMLDSACallee(fnName) {
				if fnNode.Type(lang) == "identifier" {
					if shadowedCallees == nil {
						shadowedCallees = collectJSShadowedCallees(root, lang, src)
					}
					if shadowedCallees[fnName] {
						return true
					}
				}
				if alg := findJSMLDSAArg(argsNode, lang, src); alg != "" {
					lineNo := int(n.StartPoint().Row) + 1
					emitMLDSAAssetAndFinding(relPath, lineNo, strings.ToUpper(alg), pol, exempts, isTest, allowPositive, fp, assets)
				}
			}
		}
		return true
	})
}

func emitNodeECDHCurve(relPath string, lineNo int, val string, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	if isPQCTLSGroup(val) {
		if allowPositive {
			fp.TLS.HasHybridKEX = true
			*assets = append(*assets, model.Asset{
				BomRef: fmt.Sprintf("alg:%s:%d:node-kex", relPath, lineNo), Name: val,
				AssetType: "algorithm", Primitive: "kem", File: relPath, Line: lineNo,
				Posture: model.PosturePQCReady, NISTQuantumLevel: 3,
			})
		}
		return
	}
	exempt, exemptNote := exempts.lookup(lineNo)
	fp.TLS.HasClassicalOnlyKEX = true
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:node-kex", relPath, lineNo), Name: val,
		AssetType: "algorithm", Primitive: "key-agree", File: relPath, Line: lineNo,
		Posture: model.PostureQuantumVulnerable,
	})
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "node-ecdh:"+val),
		RuleID:      policy.RuleTLSKEX, File: relPath, Line: lineNo,
		Message:     fmt.Sprintf("Node.js custom ecdhCurve silently suppresses OpenSSL 3.5 X25519MLKEM768 default: %s", val),
		Remediation: "Remove legacy `ecdhCurve` override on Node >= 24 or explicitly configure `X25519MLKEM768`.",
		Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
		Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
	})
}

func emitNodeModulus(relPath string, lineNo, bits int, pol policy.Policy, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	d := pol.EvaluateRSA(bits)
	if d.Reason == "" && !allowPositive {
		return
	}
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:node-rsa-%d", relPath, lineNo, bits), Name: fmt.Sprintf("RSA-%d", bits),
		AssetType: "algorithm", Primitive: "pke", File: relPath, Line: lineNo, Posture: d.Posture,
	})
	if d.Reason != "" {
		exempt, exemptNote := exempts.lookup(lineNo)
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

func emitNodeNamedCurve(relPath string, lineNo int, rawCurve string, pol policy.Policy, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	switch rawCurve {
	case "P-256", "prime256v1", "secp256r1", "secp256k1", "Ed25519", "P-384", "secp384r1", "P-521", "secp521r1":
	default:
		return
	}
	curveName := normalizeAppCurveName(rawCurve)
	d := pol.EvaluateECDSACurve(curveName)
	if d.Reason == "" && !allowPositive {
		return
	}
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:node-curve-%s", relPath, lineNo, strings.ToLower(rawCurve)), Name: "ECDSA-" + rawCurve,
		AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: d.Posture,
	})
	if d.Reason != "" {
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "node-curve:"+rawCurve),
			RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("Node.js namedCurve %s violates policy: %s", rawCurve, d.Reason),
			Remediation: "Use ML-DSA (Node >= 24.7 + jose >= 6.1.0) or P-384 stopgap.",
			Severity:    model.SeverityError, Posture: d.Posture,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}

func jsPropertyKeyName(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) string {
	switch n.Type(lang) {
	case "property_identifier", "identifier":
		return strings.TrimSpace(n.Text(src))
	case "string":
		s, _ := jsStaticString(n, lang, src)
		return s
	default:
		return ""
	}
}

func jsStaticString(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	if n == nil {
		return "", false
	}
	switch n.Type(lang) {
	case "string":
		var out strings.Builder
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			if ch.Type(lang) == "string_fragment" {
				out.WriteString(ch.Text(src))
			}
		}
		return out.String(), true
	case "template_string":
		var out strings.Builder
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			if ch.Type(lang) == "template_substitution" {
				return "", false
			}
			if ch.Type(lang) == "string_fragment" {
				out.WriteString(ch.Text(src))
			}
		}
		return out.String(), true
	default:
		return "", false
	}
}

func jsCalleeMethodName(fn *gotreesitter.Node, lang *gotreesitter.Language, src []byte) string {
	switch fn.Type(lang) {
	case "identifier":
		return strings.TrimSpace(fn.Text(src))
	case "member_expression":
		if prop := fn.ChildByFieldName("property", lang); prop != nil {
			return strings.TrimSpace(prop.Text(src))
		}
	}
	return ""
}

func isNodeMLDSACallee(name string) bool {
	switch strings.ToLower(name) {
	case "generatekeypair", "generatekeypairsync", "generatekey", "sign", "verify",
		"createsign", "createverify", "importpkcs8", "importspki", "setprotectedheader":
		return true
	default:
		return false
	}
}

func findJSMLDSAArg(argsNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte) string {
	for i := 0; i < argsNode.NamedChildCount(); i++ {
		arg := argsNode.NamedChild(i)
		if s, ok := jsStaticString(arg, lang, src); ok && reMLDSAAlgName.MatchString(s) {
			return s
		}
		if arg.Type(lang) == "object" {
			for j := 0; j < arg.NamedChildCount(); j++ {
				pair := arg.NamedChild(j)
				if pair.Type(lang) != "pair" {
					continue
				}
				val := pair.ChildByFieldName("value", lang)
				if s, ok := jsStaticString(val, lang, src); ok && reMLDSAAlgName.MatchString(s) {
					return s
				}
			}
		}
	}
	return ""
}

// hasNodeTLSContextAST verifies via a real JS/TS AST that the file imports or configures
// Node.js TLS/HTTPS APIs (and rejects gutted stubs such as `module.exports.connect = null;`).
func hasNodeTLSContextAST(ext string, data []byte) bool {
	tree, lang, src, _, _, ok := parseAppTree(ext, data, false)
	if !ok || tree.RootNode().HasError() {
		return false
	}

	tlsModules := map[string]bool{}
	hasTLSImport := false
	hasTLSCall := false
	hasTLSConfigProp := false

	walkTS(tree.RootNode(), func(n *gotreesitter.Node) bool {
		switch n.Type(lang) {
		case "comment", "html_comment", "jsx_text", "regex":
			return false
		case "import_statement":
			srcNode := n.ChildByFieldName("source", lang)
			if mod, ok := jsStaticString(srcNode, lang, src); ok && isNodeTLSModule(mod) {
				hasTLSImport = true
				for i := 0; i < n.NamedChildCount(); i++ {
					ch := n.NamedChild(i)
					if ch.Type(lang) == "import_clause" {
						collectJSImportedNames(ch, lang, src, tlsModules)
					}
				}
			}
		case "variable_declarator":
			val := n.ChildByFieldName("value", lang)
			name := n.ChildByFieldName("name", lang)
			if val != nil && val.Type(lang) == "call_expression" && isRequireTLSModule(val, lang, src) {
				hasTLSImport = true
				if name != nil && name.Type(lang) == "identifier" {
					tlsModules[strings.TrimSpace(name.Text(src))] = true
				}
			}
		case "call_expression":
			fn := n.ChildByFieldName("function", lang)
			if fn != nil && fn.Type(lang) == "member_expression" {
				obj := fn.ChildByFieldName("object", lang)
				prop := fn.ChildByFieldName("property", lang)
				if obj != nil && prop != nil {
					objName := strings.TrimSpace(obj.Text(src))
					propName := strings.TrimSpace(prop.Text(src))
					if tlsModules[objName] && isNodeTLSMethod(propName) {
						hasTLSCall = true
					}
				}
			}
			if fn != nil && fn.Type(lang) == "identifier" && isNodeTLSStandaloneMethod(strings.TrimSpace(fn.Text(src))) {
				hasTLSCall = true
			}
		case "new_expression":
			ctor := n.ChildByFieldName("constructor", lang)
			if ctor != nil && strings.Contains(ctor.Text(src), "TLSSocket") {
				hasTLSCall = true
			}
		case "pair":
			k := jsPropertyKeyName(n.ChildByFieldName("key", lang), lang, src)
			switch k {
			case "minVersion", "maxVersion", "ciphers", "secureOptions", "secureContext", "secureProtocol":
				hasTLSConfigProp = true
			}
		}
		return true
	})

	if hasTLSImport && (hasTLSCall || hasTLSConfigProp) {
		return true
	}
	return hasTLSConfigProp
}

func isNodeTLSModule(mod string) bool {
	switch mod {
	case "https", "node:https", "tls", "node:tls":
		return true
	default:
		return false
	}
}

func isRequireTLSModule(call *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	fn := call.ChildByFieldName("function", lang)
	args := call.ChildByFieldName("arguments", lang)
	if fn == nil || args == nil || strings.TrimSpace(fn.Text(src)) != "require" || args.NamedChildCount() < 1 {
		return false
	}
	mod, ok := jsStaticString(args.NamedChild(0), lang, src)
	return ok && isNodeTLSModule(mod)
}

func collectJSImportedNames(clause *gotreesitter.Node, lang *gotreesitter.Language, src []byte, out map[string]bool) {
	walkTS(clause, func(n *gotreesitter.Node) bool {
		if n.Type(lang) == "identifier" {
			out[strings.TrimSpace(n.Text(src))] = true
		}
		return true
	})
}

func isNodeTLSMethod(name string) bool {
	switch name {
	case "createServer", "createSecureContext", "connect", "request", "get":
		return true
	default:
		return false
	}
}

func isNodeTLSStandaloneMethod(name string) bool {
	switch name {
	case "createSecureContext":
		return true
	default:
		return false
	}
}
