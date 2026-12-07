package scanner

import (
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/odvcencio/gotreesitter"
	tsjava "github.com/odvcencio/gotreesitter/grammars/java"
	tsjs "github.com/odvcencio/gotreesitter/grammars/javascript"
	tskt "github.com/odvcencio/gotreesitter/grammars/kotlin"
	tspy "github.com/odvcencio/gotreesitter/grammars/python"
	tsrs "github.com/odvcencio/gotreesitter/grammars/rust"
	tstsx "github.com/odvcencio/gotreesitter/grammars/tsx"
	tsts "github.com/odvcencio/gotreesitter/grammars/typescript"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	rePyMLDSASymbol  = regexp.MustCompile(`(?i)^MLDSA(44|65|87)(?:PrivateKey|PublicKey)?$`)
	reMLDSAAlgName   = regexp.MustCompile(`(?i)^ML-DSA-(44|65|87)$`)
	rePyCodingCookie = regexp.MustCompile(`^[ \t\f]*#.*?coding[:=][ \t]*([-_.a-zA-Z0-9]+)`)
)

// pythonNonUTF8CodingCookie checks PEP 263 encoding declarations in the first two lines
// of a Python source file (splitting on CRLF, LF, or CR) and rejects any encoding other
// than UTF-8 so a non-UTF-8 codec (such as utf-7) cannot diverge from CPython's parser.
func pythonNonUTF8CodingCookie(data []byte) (string, bool) {
	stripped := stripUTF8BOM(data)
	for _, line := range firstTwoRawLines(stripped) {
		if m := rePyCodingCookie.FindSubmatch(line); m != nil {
			enc := string(m[1])
			norm := strings.ReplaceAll(strings.ToLower(enc), "_", "-")
			if norm != "utf-8" && norm != "utf8" {
				return enc, true
			}
		}
	}
	if !utf8.Valid(stripped) {
		return "non-utf-8", true
	}
	return "", false
}

func firstTwoRawLines(src []byte) [][]byte {
	var out [][]byte
	start := 0
	for i := 0; i < len(src) && len(out) < 2; i++ {
		switch src[i] {
		case '\n':
			out = append(out, src[start:i])
			start = i + 1
		case '\r':
			out = append(out, src[start:i])
			if i+1 < len(src) && src[i+1] == '\n' {
				i++
			}
			start = i + 1
		}
	}
	if len(out) < 2 && start <= len(src) {
		out = append(out, src[start:])
	}
	return out
}

func appLanguageForExt(ext string) *gotreesitter.Language {
	switch ext {
	case ".py":
		return tspy.Language()
	case ".js", ".mjs", ".cjs", ".jsx":
		return tsjs.Language()
	case ".ts":
		return tsts.Language()
	case ".tsx":
		return tstsx.Language()
	case ".java":
		return tsjava.Language()
	case ".kt":
		return tskt.Language()
	case ".rs":
		return tsrs.Language()
	default:
		return nil
	}
}

// parseAppTree parses source bytes with the appropriate pure-Go tree-sitter grammar.
// For Java files it runs JLS §3.3 Unicode escape pre-translation first so escapes such
// as \u002f\u002f are lexed identically to javac.
func parseAppTree(ext string, data []byte) (*gotreesitter.Tree, *gotreesitter.Language, []byte, []int, bool) {
	lang := appLanguageForExt(ext)
	if lang == nil {
		return nil, nil, nil, nil, false
	}
	src := stripUTF8BOM(data)
	var lineMap []int
	if ext == ".java" {
		src, lineMap = decodeJavaUnicodeEscapes(src)
	}
	parser := gotreesitter.NewParser(lang)
	tree, err := parser.Parse(src)
	if err != nil || tree == nil || tree.RootNode() == nil {
		return nil, lang, src, lineMap, false
	}
	return tree, lang, src, lineMap, true
}

func isValidAppAST(ext string, data []byte) bool {
	if appLanguageForExt(ext) == nil {
		return true
	}
	if ext == ".py" {
		if _, bad := pythonNonUTF8CodingCookie(data); bad {
			return false
		}
	}
	tree, _, _, _, ok := parseAppTree(ext, data)
	if !ok {
		return false
	}
	return !tree.RootNode().HasError()
}

func mappedLine(node *gotreesitter.Node, lineMap []int) int {
	row := int(node.StartPoint().Row)
	if lineMap != nil && row >= 0 && row < len(lineMap) {
		return lineMap[row]
	}
	return row + 1
}

func scanAppSource(relPath string, data []byte, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset) {
	ext := strings.ToLower(filepath.Ext(relPath))
	tree, lang, src, lineMap, ok := parseAppTree(ext, data)
	if !ok {
		return
	}
	isTest := isTestPath(relPath)
	root := tree.RootNode()
	allowPositive := !root.HasError()
	if ext == ".py" {
		if _, bad := pythonNonUTF8CodingCookie(data); bad {
			allowPositive = false
		}
	}
	exempts := newFileExemptionCache(origLines)

	switch ext {
	case ".py":
		scanPythonAST(relPath, root, lang, src, exempts, pol, isTest, allowPositive, fp, assets)
	case ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx":
		scanJSAST(relPath, root, lang, src, exempts, pol, isTest, allowPositive, fp, assets)
	case ".java":
		scanJavaAST(relPath, root, lang, src, lineMap, exempts, pol, isTest, allowPositive, fp, assets)
	case ".kt":
		scanKotlinAST(relPath, root, lang, src, exempts, pol, isTest, allowPositive, fp, assets)
	case ".rs":
		scanRustAST(relPath, root, lang, src, exempts, isTest, allowPositive, fp, assets)
	}
}

func walkTS(node *gotreesitter.Node, fn func(*gotreesitter.Node) bool) {
	if node == nil {
		return
	}
	if !fn(node) {
		return
	}
	for i := 0; i < node.ChildCount(); i++ {
		walkTS(node.Child(i), fn)
	}
}

// --- Python AST scanner ---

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
			// ec.SECP256R1(), ec.SECP384R1(), etc.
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
	// Case 1: imported mldsa module: mldsa.MLDSA65() or mldsa.MLDSA87PrivateKey.generate()
	if bindings.mldsaModules[root] && len(parts) >= 2 {
		if m := rePyMLDSASymbol.FindStringSubmatch(parts[1]); m != nil {
			if len(parts) == 2 || (len(parts) == 3 && parts[2] == "generate") {
				return "ML-DSA-" + m[1]
			}
		}
	}
	// Case 2: from ...mldsa import MLDSA87PrivateKey -> MLDSA87PrivateKey.generate() or MLDSA65()
	if alg, ok := bindings.mldsaClasses[root]; ok {
		if len(parts) == 1 || (len(parts) == 2 && parts[1] == "generate") {
			return alg
		}
	}
	// Case 3: imported oqs module -> oqs.Signature("ML-DSA-65") or from oqs import Signature -> Signature("ML-DSA-65")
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

// pyStaticString extracts a plain Python string literal with no interpolation.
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

// --- JavaScript / TypeScript / JSX / TSX AST scanner ---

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
	tree, lang, src, _, ok := parseAppTree(ext, data)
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

// --- Java AST scanner (with JLS §3.3 Unicode escape pre-translation) ---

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
		// Count consecutive backslashes.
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
					// Emit the preceding even backslashes, then the decoded rune.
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
			// Not a valid \uXXXX sequence; emit literally.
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

// --- Kotlin AST scanner ---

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
	switch {
	case isJavaMLDSAAlg(alg):
		emitMLDSAAssetAndFinding(relPath, lineNo, alg, pol, exempts, isTest, allowPositive, fp, assets)
	case alg == "SHA384withECDSA" || alg == "SHA512withECDSA":
		curve := "P-384"
		if alg == "SHA512withECDSA" {
			curve = "P-521"
		}
		d := pol.EvaluateECDSACurve(curve)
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
	case alg == "SHA384withRSA" || alg == "SHA512withRSA":
		d := pol.EvaluateRSA(3072)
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
	case alg == "SHA256withRSA" || alg == "SHA256withECDSA" || alg == "Ed25519":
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
	}
}

// --- Rust AST scanner ---

func scanRustAST(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	seenRingLine := map[int]bool{}
	seenAwsLCLine := map[int]bool{}

	walkTS(root, func(n *gotreesitter.Node) bool {
		kind := n.Type(lang)
		switch kind {
		case "line_comment", "block_comment", "string_literal", "raw_string_literal":
			return false
		case "scoped_identifier", "scoped_use_list":
			text := strings.ReplaceAll(n.Text(src), " ", "")
			lineNo := int(n.StartPoint().Row) + 1

			if (text == "rustls::crypto::ring" || strings.HasPrefix(text, "rustls::crypto::ring::")) && !seenRingLine[lineNo] {
				seenRingLine[lineNo] = true
				exempt, exemptNote := exempts.lookup(lineNo)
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
				return false
			}
			if (text == "rustls::crypto::aws_lc_rs" || strings.HasPrefix(text, "rustls::crypto::aws_lc_rs::")) && !seenAwsLCLine[lineNo] {
				seenAwsLCLine[lineNo] = true
				if allowPositive {
					fp.TLS.HasHybridKEX = true
					*assets = append(*assets, model.Asset{
						BomRef: fmt.Sprintf("alg:%s:%d:rustls-aws-lc-rs", relPath, lineNo), Name: "rustls-aws-lc-rs",
						AssetType: "algorithm", Primitive: "kem", File: relPath, Line: lineNo,
						Posture: model.PosturePQCReady, NISTQuantumLevel: 3,
					})
				}
				return false
			}
		}
		return true
	})
}

func hasRustTLSContextAST(data []byte) bool {
	tree, lang, src, _, ok := parseAppTree(".rs", data)
	if !ok || tree.RootNode().HasError() {
		return false
	}
	found := false
	walkTS(tree.RootNode(), func(n *gotreesitter.Node) bool {
		if found {
			return false
		}
		switch n.Type(lang) {
		case "line_comment", "block_comment", "string_literal", "raw_string_literal":
			return false
		case "scoped_identifier", "scoped_use_list", "use_declaration":
			text := strings.ReplaceAll(n.Text(src), " ", "")
			if strings.Contains(text, "rustls::") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// --- Shared helpers ---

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

func emitMLDSAAssetAndFinding(relPath string, lineNo int, rawAlg string, pol policy.Policy, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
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
	if d.Reason == "" && !allowPositive {
		return
	}
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:%s", relPath, lineNo, strings.ToLower(canonical)), Name: canonical,
		AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo,
		Posture: d.Posture, NISTQuantumLevel: level,
	})
	if d.Reason != "" {
		exempt, exemptNote := exempts.lookup(lineNo)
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

func emitJWTAlg(relPath string, lineNo int, alg string, pol policy.Policy, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	d := pol.EvaluateJWTAlg(alg)
	if d.Posture == "" {
		return
	}
	if d.Reason == "" && !allowPositive {
		return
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
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "jwt:"+alg),
			RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("JWT signing algorithm '%s' violates policy: %s", alg, d.Reason),
			Remediation: "Use ML-DSA where supported (such as Node `jose >= 6.1.0`); for PyJWT (ML-DSA pending upstream PR #1256) or external OIDC IdPs, use `ES384` (P-384) / RSA-3072 stopgap with a dated exemption.",
			Severity:    model.SeverityError, Posture: d.Posture,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}
