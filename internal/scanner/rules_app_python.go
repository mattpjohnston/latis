package scanner

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/odvcencio/gotreesitter"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var rePyMLDSASymbol = regexp.MustCompile(`(?i)^MLDSA(44|65|87)(?:PrivateKey|PublicKey)?$`)

type pyBindings struct {
	mldsaModules map[string]bool   // local name -> imported mldsa module
	mldsaClasses map[string]string // local name -> "ML-DSA-44"/"65"/"87"
	oqsModules   map[string]bool   // local name -> imported oqs module
	oqsSigClass  map[string]bool   // local name -> imported oqs.Signature
	shadowed     map[string]bool   // locally defined class/def/assigned name
}

func collectPythonBindings(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) pyBindings {
	b := pyBindings{
		mldsaModules: map[string]bool{},
		mldsaClasses: map[string]string{},
		oqsModules:   map[string]bool{},
		oqsSigClass:  map[string]bool{},
		shadowed:     map[string]bool{},
	}

	walkTS(root, func(n *gotreesitter.Node) bool {
		switch n.Type(lang) {
		case "import_statement":
			for i := 0; i < n.NamedChildCount(); i++ {
				ch := n.NamedChild(i)
				switch ch.Type(lang) {
				case "dotted_name":
					full := strings.TrimSpace(ch.Text(src))
					b.recordImportModule(full, full)
				case "aliased_import":
					if ch.NamedChildCount() >= 2 {
						full := strings.TrimSpace(ch.NamedChild(0).Text(src))
						alias := strings.TrimSpace(ch.NamedChild(1).Text(src))
						b.recordImportModule(full, alias)
					}
				}
			}
		case "import_from_statement":
			if n.NamedChildCount() >= 2 {
				modPath := strings.TrimSpace(n.NamedChild(0).Text(src))
				for i := 1; i < n.NamedChildCount(); i++ {
					ch := n.NamedChild(i)
					switch ch.Type(lang) {
					case "dotted_name", "identifier":
						sym := strings.TrimSpace(ch.Text(src))
						b.recordFromImport(modPath, sym, sym)
					case "aliased_import":
						if ch.NamedChildCount() >= 2 {
							sym := strings.TrimSpace(ch.NamedChild(0).Text(src))
							alias := strings.TrimSpace(ch.NamedChild(1).Text(src))
							b.recordFromImport(modPath, sym, alias)
						}
					}
				}
			}
		case "class_definition", "function_definition":
			if nameNode := n.ChildByFieldName("name", lang); nameNode != nil {
				b.shadowed[strings.TrimSpace(nameNode.Text(src))] = true
			}
		case "assignment":
			if left := n.ChildByFieldName("left", lang); left != nil && left.Type(lang) == "identifier" {
				b.shadowed[strings.TrimSpace(left.Text(src))] = true
			}
		}
		return true
	})

	return b
}

func (b *pyBindings) recordImportModule(full, local string) {
	matched := false
	if full == "mldsa" || strings.HasSuffix(full, ".mldsa") {
		b.mldsaModules[local] = true
		matched = true
	}
	if full == "oqs" {
		b.oqsModules[local] = true
		matched = true
	}
	if !matched && local != "" {
		// Any non-crypto import binding the same local name (for example `import types as mldsa`)
		// shadows or rebinds the crypto import.
		b.shadowed[local] = true
	}
}

func (b *pyBindings) recordFromImport(modPath, sym, alias string) {
	matched := false
	if sym == "mldsa" && (modPath == "cryptography.hazmat.primitives.asymmetric" || strings.HasSuffix(modPath, ".asymmetric") || modPath == "cryptography") {
		b.mldsaModules[alias] = true
		matched = true
	}
	if modPath == "mldsa" || strings.HasSuffix(modPath, ".mldsa") {
		if m := rePyMLDSASymbol.FindStringSubmatch(sym); m != nil {
			b.mldsaClasses[alias] = "ML-DSA-" + m[1]
			matched = true
		}
	}
	if modPath == "oqs" && sym == "Signature" {
		b.oqsSigClass[alias] = true
		matched = true
	}
	if !matched && alias != "" {
		b.shadowed[alias] = true
	}
}

func pyNodeShadowedByEnclosingFunc(node *gotreesitter.Node, ident string, lang *gotreesitter.Language, src []byte) bool {
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		kind := cur.Type(lang)
		if kind != "function_definition" && kind != "lambda" {
			continue
		}
		params := cur.ChildByFieldName("parameters", lang)
		if params == nil {
			continue
		}
		shadowed := false
		walkTS(params, func(p *gotreesitter.Node) bool {
			if shadowed {
				return false
			}
			// Skip default value expressions and type annotations; only parameter names bind locals.
			switch p.Type(lang) {
			case "default_parameter", "typed_default_parameter":
				if name := p.ChildByFieldName("name", lang); name != nil && strings.TrimSpace(name.Text(src)) == ident {
					shadowed = true
				}
				return false
			case "typed_parameter":
				if p.NamedChildCount() > 0 && p.NamedChild(0).Type(lang) == "identifier" && strings.TrimSpace(p.NamedChild(0).Text(src)) == ident {
					shadowed = true
				}
				return false
			case "identifier":
				if strings.TrimSpace(p.Text(src)) == ident {
					shadowed = true
					return false
				}
			}
			return true
		})
		if shadowed {
			return true
		}
	}
	return false
}

func pyNodeInDeadBranch(node *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	prev := node
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		if cur.Type(lang) == "if_statement" {
			conseq := cur.ChildByFieldName("consequence", lang)
			if conseq != nil && conseq == prev {
				cond := cur.ChildByFieldName("condition", lang)
				if pyIsStaticFalseExpr(cond, lang, src) {
					return true
				}
			}
		}
		prev = cur
	}
	return false
}

func pyIsStaticFalseExpr(cond *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if cond == nil {
		return false
	}
	switch cond.Type(lang) {
	case "false", "none":
		return true
	case "integer":
		v := strings.ReplaceAll(strings.TrimSpace(cond.Text(src)), "_", "")
		if n, err := strconv.ParseInt(v, 0, 64); err == nil && n == 0 {
			return true
		}
	}
	return false
}

func scanPythonAST(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, pol policy.Policy, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	bindings := collectPythonBindings(root, lang, src)

	walkTS(root, func(n *gotreesitter.Node) bool {
		kind := n.Type(lang)
		// Do not skip "string" wholesale so Python f-string interpolation expressions are walked.
		if kind == "comment" || kind == "string_content" || kind == "escape_sequence" {
			return false
		}

		switch kind {
		case "keyword_argument":
			nameNode := n.ChildByFieldName("name", lang)
			valNode := n.ChildByFieldName("value", lang)
			if nameNode == nil || valNode == nil {
				return true
			}
			lineNo := int(n.StartPoint().Row) + 1
			keyName := strings.TrimSpace(nameNode.Text(src))
			switch keyName {
			case "key_size":
				if valNode.Type(lang) == "integer" {
					if bits, err := strconv.Atoi(strings.ReplaceAll(strings.TrimSpace(valNode.Text(src)), "_", "")); err == nil {
						d := pol.EvaluateRSA(bits)
						nodePos := allowPositive && !pyNodeInDeadBranch(n, lang, src)
						if d.Reason == "" && !nodePos {
							return true
						}
						*assets = append(*assets, model.Asset{
							BomRef: fmt.Sprintf("alg:%s:%d:rsa-%d", relPath, lineNo, bits), Name: fmt.Sprintf("RSA-%d", bits),
							AssetType: "algorithm", Primitive: "pke", File: relPath, Line: lineNo, Posture: d.Posture,
						})
						if d.Reason != "" {
							exempt, exemptNote := exempts.lookup(lineNo)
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
				}
			case "algorithm":
				if alg, ok := pyStaticString(valNode, lang, src); ok {
					nodePos := allowPositive && !pyNodeInDeadBranch(n, lang, src)
					emitJWTAlg(relPath, lineNo, alg, pol, exempts, isTest, nodePos, fp, assets)
				}
			}

		case "pair":
			keyNode := n.ChildByFieldName("key", lang)
			valNode := n.ChildByFieldName("value", lang)
			if keyNode != nil && valNode != nil {
				if k, ok := pyStaticString(keyNode, lang, src); ok && k == "algorithm" {
					if alg, ok := pyStaticString(valNode, lang, src); ok {
						lineNo := int(n.StartPoint().Row) + 1
						nodePos := allowPositive && !pyNodeInDeadBranch(n, lang, src)
						emitJWTAlg(relPath, lineNo, alg, pol, exempts, isTest, nodePos, fp, assets)
					}
				}
			}

		case "call":
			fnNode := n.ChildByFieldName("function", lang)
			argsNode := n.ChildByFieldName("arguments", lang)
			if fnNode == nil {
				return true
			}
			parts := pyAttrChain(fnNode, lang, src)
			if len(parts) == 0 {
				return true
			}
			lineNo := int(n.StartPoint().Row) + 1
			if len(parts) >= 2 && parts[len(parts)-2] == "ec" {
				curveTok := parts[len(parts)-1]
				switch curveTok {
				case "SECP256R1", "SECP256K1", "SECP224R1", "SECP192R1":
					exempt, exemptNote := exempts.lookup(lineNo)
					*assets = append(*assets, model.Asset{
						BomRef: fmt.Sprintf("alg:%s:%d:%s", relPath, lineNo, strings.ToLower(curveTok)), Name: "ECDSA-" + curveTok,
						AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: model.PostureQuantumVulnerable,
					})
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "curve:"+curveTok),
						RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("ECDSA curve %s is quantum-vulnerable (not P-384/P-521 or ML-DSA)", curveTok),
						Remediation: "Migrate to ML-DSA (`cryptography >= 48`) or P-384 (`ec.SECP384R1`) stopgap.",
						Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
						Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
					})
				case "SECP384R1", "SECP521R1":
					curveName := "P-384"
					if curveTok == "SECP521R1" {
						curveName = "P-521"
					}
					d := pol.EvaluateECDSACurve(curveName)
					nodePos := allowPositive && !pyNodeInDeadBranch(n, lang, src)
					if d.Reason == "" && !nodePos {
						return true
					}
					*assets = append(*assets, model.Asset{
						BomRef: fmt.Sprintf("alg:%s:%d:%s", relPath, lineNo, strings.ToLower(curveTok)), Name: "ECDSA-" + curveTok,
						AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: d.Posture,
					})
					if d.Reason != "" {
						exempt, exemptNote := exempts.lookup(lineNo)
						fp.Findings = append(fp.Findings, model.Finding{
							Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "curve:"+curveTok),
							RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
							Message:     fmt.Sprintf("ECDSA curve %s violates policy: %s", curveTok, d.Reason),
							Remediation: "Migrate to ML-DSA (`cryptography.hazmat.primitives.asymmetric.mldsa` in cryptography >= 48).",
							Severity:    model.SeverityError, Posture: d.Posture,
							Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
						})
					}
				}
			}

			// Positive ML-DSA calls must resolve to an imported, unshadowed crypto symbol outside dead branches.
			if alg := matchPythonMLDSACall(n, parts, argsNode, lang, src, bindings); alg != "" {
				nodePos := allowPositive && !pyNodeInDeadBranch(n, lang, src)
				emitMLDSAAssetAndFinding(relPath, lineNo, alg, pol, exempts, isTest, nodePos, fp, assets)
			}
		}
		return true
	})
}

func matchPythonMLDSACall(callNode *gotreesitter.Node, parts []string, argsNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte, bindings pyBindings) string {
	root := parts[0]
	if bindings.shadowed[root] || pyNodeShadowedByEnclosingFunc(callNode, root, lang, src) {
		return ""
	}
	if bindings.mldsaModules[root] && len(parts) >= 2 {
		if m := rePyMLDSASymbol.FindStringSubmatch(parts[1]); m != nil {
			if len(parts) == 2 || (len(parts) == 3 && parts[2] == "generate") {
				return "ML-DSA-" + m[1]
			}
		}
	}
	if alg, ok := bindings.mldsaClasses[root]; ok {
		if len(parts) == 1 || (len(parts) == 2 && parts[1] == "generate") {
			return alg
		}
	}
	isOQSSig := (bindings.oqsModules[root] && len(parts) == 2 && parts[1] == "Signature") ||
		(bindings.oqsSigClass[root] && len(parts) == 1)
	if isOQSSig && argsNode != nil {
		for i := 0; i < argsNode.NamedChildCount(); i++ {
			arg := argsNode.NamedChild(i)
			if s, ok := pyStaticString(arg, lang, src); ok && reMLDSAAlgName.MatchString(s) {
				return strings.ToUpper(s)
			}
		}
	}
	return ""
}

func pyAttrChain(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) []string {
	switch n.Type(lang) {
	case "identifier":
		return []string{strings.TrimSpace(n.Text(src))}
	case "attribute":
		obj := n.ChildByFieldName("object", lang)
		attr := n.ChildByFieldName("attribute", lang)
		if obj == nil || attr == nil {
			return nil
		}
		prefix := pyAttrChain(obj, lang, src)
		if len(prefix) == 0 {
			return nil
		}
		return append(prefix, strings.TrimSpace(attr.Text(src)))
	default:
		return nil
	}
}

func pyStaticString(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	if n == nil || n.Type(lang) != "string" {
		return "", false
	}
	var out strings.Builder
	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		switch ch.Type(lang) {
		case "interpolation":
			return "", false
		case "string_content":
			out.WriteString(ch.Text(src))
		}
	}
	return out.String(), true
}
