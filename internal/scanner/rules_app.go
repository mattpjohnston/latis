package scanner

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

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
	reMLDSAAlgName = regexp.MustCompile(`(?i)^ML-DSA-(44|65|87)$`)
	reMLKEMAlgName = regexp.MustCompile(`(?i)^ML-KEM(?:-(512|768|1024))?$`)

	curveOIDTable = map[string]string{
		"1.2.840.10045.3.1.7": "secp256r1",
		"1.3.132.0.10":        "secp256k1",
		"1.3.132.0.33":        "secp224r1",
		"1.2.840.10045.3.1.1": "secp192r1",
		"1.3.132.0.34":        "secp384r1",
		"1.3.132.0.35":        "secp521r1",
	}
)

const (
	maxAppConstInt    = int64(1) << 30
	maxAppConstStrLen = 4096
)

func concatBoundedAppStr(lhs, rhs string) (string, bool) {
	if len(lhs) > maxAppConstStrLen || len(rhs) > maxAppConstStrLen || len(lhs)+len(rhs) > maxAppConstStrLen {
		return "", false
	}
	return lhs + rhs, true
}

func inAppConstIntRange(v int64) bool {
	return v >= -maxAppConstInt && v <= maxAppConstInt
}

func parseAppIntLiteral(raw string) (int64, bool) {
	clean := strings.ReplaceAll(strings.TrimSpace(raw), "_", "")
	if clean == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(clean, 0, 64)
	if err != nil || !inAppConstIntRange(v) {
		return 0, false
	}
	return v, true
}

func evalConstIntBinOp(op string, lhs, rhs int64) (int64, bool) {
	if !inAppConstIntRange(lhs) || !inAppConstIntRange(rhs) {
		return 0, false
	}
	var res int64
	switch op {
	case "+":
		res = lhs + rhs
	case "-":
		res = lhs - rhs
	case "*":
		res = lhs * rhs
	case "/", "//":
		if rhs == 0 {
			return 0, false
		}
		res = lhs / rhs
		if op == "//" && (lhs < 0) != (rhs < 0) && lhs%rhs != 0 {
			res--
		}
	case "<<":
		if lhs < 0 || rhs < 0 || rhs > 30 {
			return 0, false
		}
		res = lhs
		for i := int64(0); i < rhs; i++ {
			res *= 2
			if !inAppConstIntRange(res) {
				return 0, false
			}
		}
	case ">>":
		if lhs < 0 || rhs < 0 || rhs > 30 {
			return 0, false
		}
		res = lhs
		for i := int64(0); i < rhs; i++ {
			res /= 2
		}
	case "**":
		if rhs < 0 || rhs > 20 {
			return 0, false
		}
		res = 1
		for i := int64(0); i < rhs; i++ {
			res *= lhs
			if !inAppConstIntRange(res) {
				return 0, false
			}
		}
	default:
		return 0, false
	}
	if !inAppConstIntRange(res) {
		return 0, false
	}
	return res, true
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
// For Python files it decodes PEP 263 sources into UTF-8 first. When allowDecodeFallback
// is false (strict verification via isValidAppAST), decodePythonSource errors fail closed;
// when allowDecodeFallback is true (scanning), decoding errors fall back to parsing
// stripUTF8BOM(data) with decodedOK = false so weak-crypto findings are never suppressed
// while positive posture is withheld.
// For Java files it runs JLS §3.3 Unicode escape pre-translation first so escapes such
// as \u002f\u002f are lexed identically to javac.
func parseAppTree(ext string, data []byte, allowDecodeFallback bool) (*gotreesitter.Tree, *gotreesitter.Language, []byte, []int, bool, bool) {
	lang := appLanguageForExt(ext)
	if lang == nil {
		return nil, nil, nil, nil, false, false
	}
	var src []byte
	var lineMap []int
	decodedOK := true
	switch ext {
	case ".py":
		decoded, err := decodePythonSource(data)
		if err != nil {
			if !allowDecodeFallback {
				return nil, lang, nil, nil, false, false
			}
			decodedOK = false
			src = stripUTF8BOM(data)
		} else {
			src = decoded
		}
	case ".java":
		src, lineMap = decodeJavaUnicodeEscapes(stripUTF8BOM(data))
	default:
		src = stripUTF8BOM(data)
	}
	parser := gotreesitter.NewParser(lang)
	tree, err := parser.Parse(src)
	if err != nil || tree == nil || tree.RootNode() == nil {
		return nil, lang, src, lineMap, decodedOK, false
	}
	return tree, lang, src, lineMap, decodedOK, true
}

func isValidAppAST(ext string, data []byte) bool {
	if appLanguageForExt(ext) == nil {
		return true
	}
	tree, _, _, _, decodedOK, ok := parseAppTree(ext, data, false)
	if !ok || !decodedOK {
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
	tree, lang, src, lineMap, decodedOK, ok := parseAppTree(ext, data, true)
	if !ok {
		return
	}
	isTest := isTestPath(relPath)
	root := tree.RootNode()
	allowPositive := decodedOK && !root.HasError()
	exLines := origLines
	if ext == ".py" && decodedOK {
		exLines = strings.Split(string(src), "\n")
	}
	exempts := newFileExemptionCache(exLines)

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

func emitMLKEMAssetAndFinding(relPath string, lineNo int, rawAlg string, pol policy.Policy, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	upper := strings.ToUpper(strings.TrimSpace(rawAlg))
	level := 3
	canonical := "ML-KEM-768"
	switch {
	case strings.Contains(upper, "1024"):
		level = 5
		canonical = "ML-KEM-1024"
	case strings.Contains(upper, "512"):
		level = 1
		canonical = "ML-KEM-512"
	case strings.Contains(upper, "768"):
		level = 3
		canonical = "ML-KEM-768"
	}
	d := pol.EvaluatePQCKEM(canonical, level)
	if d.Reason == "" && !allowPositive {
		return
	}
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:%s", relPath, lineNo, strings.ToLower(canonical)), Name: canonical,
		AssetType: "algorithm", Primitive: "kem", File: relPath, Line: lineNo,
		Posture: d.Posture, NISTQuantumLevel: level,
	})
	if d.Reason != "" {
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "mlkem:"+canonical),
			RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("ML-KEM parameter set %s violates policy: %s", canonical, d.Reason),
			Remediation: "Upgrade to `ML-KEM-1024` (NIST level 5) when targeting strict CNSA 2.0, or `ML-KEM-768`+ under hybrid policy.",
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
