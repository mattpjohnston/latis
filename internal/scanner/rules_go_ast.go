package scanner

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	reGoDebugNoMLKEM = regexp.MustCompile(`GODEBUG[^"\n]*tlsmlkem=0`)
	reSymCrypto      = regexp.MustCompile(`\b(AES-256-GCM|aes\.NewCipher|cipher\.NewGCM|sha512\.Sum384|sha256\.New|hmac\.New)\b`)

	ianaPQCGroups = map[uint64]string{
		4587: "SecP256r1MLKEM768",
		4588: "X25519MLKEM768",
		4589: "SecP384r1MLKEM1024",
		514:  "MLKEM1024",
	}
	ianaClassicalGroups = map[uint64]string{
		23: "secp256r1",
		24: "secp384r1",
		25: "secp521r1",
		29: "X25519",
	}
	numericLegacyTLSVersions = map[uint64]string{
		0x0301: "TLSv1.0 (0x0301)",
		0x0302: "TLSv1.1 (0x0302)",
		0x0303: "TLSv1.2 (0x0303)",
	}
)

func scanGoFile(relPath string, content string, lines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset) {
	isTest := isTestPath(relPath) || strings.HasSuffix(relPath, "_test.go")

	for idx, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		if reGoDebugNoMLKEM.MatchString(line) {
			exempt, exemptNote := hasInlineExemption(line)
			fp.TLS.HasClassicalOnlyKEX = true
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "godebug-tlsmlkem0"),
				RuleID:      policy.RuleTLSKEX,
				File:        relPath,
				Line:        idx + 1,
				Message:     "GODEBUG=tlsmlkem=0 explicitly disables Go's post-quantum X25519MLKEM768 key exchange", // latis-exempt: rule diagnostic text
				Remediation: "Remove `tlsmlkem=0` from GODEBUG unless tied to a time-bounded middlebox incident waiver.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})
		}
	}

	fset := token.NewFileSet()
	file, _ := parser.ParseFile(fset, relPath, content, parser.ParseComments|parser.AllErrors)
	if file == nil {
		return
	}

	importsTLS := false
	importsSym := false
	for _, imp := range file.Imports {
		pathVal, unqErr := strconv.Unquote(imp.Path.Value)
		if unqErr != nil {
			continue
		}
		switch pathVal {
		case "crypto/tls":
			importsTLS = true
		case "crypto/aes", "crypto/hmac", "crypto/sha512", "crypto/sha256":
			importsSym = true
		}
	}

	if importsSym {
		inventoryGoSymmetric(relPath, lines, assets)
	}

	if !importsTLS {
		return
	}

	hasTLSConfigLit := false
	hasCurvePrefsField := false

	ast.Inspect(file, func(n ast.Node) bool {
		if cl, ok := n.(*ast.CompositeLit); ok && isTLSConfigType(cl.Type) {
			hasTLSConfigLit = true
			for _, elt := range cl.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "CurvePreferences" {
						hasCurvePrefsField = true
					}
				}
			}
		}

		if as, ok := n.(*ast.AssignStmt); ok && len(as.Lhs) == len(as.Rhs) {
			startLine := fset.Position(as.Pos()).Line
			endLine := fset.Position(as.End()).Line
			exempt, exemptNote := exemptionInLineRange(lines, startLine, endLine)
			for i, lhs := range as.Lhs {
				sel, ok := lhs.(*ast.SelectorExpr)
				if !ok {
					continue
				}
				switch sel.Sel.Name {
				case "MinVersion", "MinVer":
					inspectGoTLSVersionExpr(relPath, startLine, sel.Sel.Name, as.Rhs[i], exempt, exemptNote, isTest, fp, assets)
				case "CurvePreferences", "Groups":
					if sel.Sel.Name == "CurvePreferences" {
						hasCurvePrefsField = true
					}
					inspectGoCurveSliceExpr(relPath, startLine, as.Rhs[i], exempt, exemptNote, isTest, fp, assets)
				}
			}
			return true
		}

		kv, ok := n.(*ast.KeyValueExpr)
		if !ok {
			return true
		}
		keyIdent, ok := kv.Key.(*ast.Ident)
		if !ok {
			return true
		}

		startLine := fset.Position(kv.Pos()).Line
		endLine := fset.Position(kv.End()).Line
		exempt, exemptNote := exemptionInLineRange(lines, startLine, endLine)

		switch keyIdent.Name {
		case "MinVersion", "MinVer":
			inspectGoTLSVersionExpr(relPath, startLine, keyIdent.Name, kv.Value, exempt, exemptNote, isTest, fp, assets)
		case "CurvePreferences", "Groups":
			inspectGoCurveSliceExpr(relPath, startLine, kv.Value, exempt, exemptNote, isTest, fp, assets)
		}
		return true
	})

	if pol.WarnNilGoCurvePrefs && hasTLSConfigLit && !hasCurvePrefsField {
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "go-nil-curveprefs"),
			RuleID:      policy.RuleTLSKEX,
			File:        relPath,
			Line:        1,
			Message:     "Go tls.Config leaves CurvePreferences nil (Go 1.24+ default advertises classical X25519 fallback alongside hybrid KEX)",
			Remediation: "Set explicit `CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}` or `{tls.X25519MLKEM768}` when dropping classical fallbacks.",
			Severity:    model.SeverityWarning,
			Posture:     model.PostureStopgap,
			IsTest:      isTest,
		})
	}
}

func inspectGoTLSVersionExpr(relPath string, lineNo int, field string, expr ast.Expr, exempt bool, exemptNote string, isTest bool, fp *model.FilePosture, assets *[]model.Asset) {
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "tls" {
			ver := sel.Sel.Name
			if ver == "VersionTLS13" {
				fp.TLS.HasTLS13 = true
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("proto:%s:%d:tls", relPath, lineNo),
					Name:      "Go TLS 1.3",
					AssetType: "protocol",
					File:      relPath,
					Line:      lineNo,
					Posture:   model.PosturePQCReady,
					Protocol:  &model.ProtocolDetails{Type: "tls", Version: "1.3"},
				})
				return
			}
			if strings.HasPrefix(ver, "VersionTLS1") {
				fp.TLS.HasLegacyTLS = true
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("proto:%s:%d:tls", relPath, lineNo),
					Name:      "Go " + ver,
					AssetType: "protocol",
					File:      relPath,
					Line:      lineNo,
					Posture:   model.PostureQuantumVulnerable,
					Protocol:  &model.ProtocolDetails{Type: "tls", Version: ver},
				})
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "minver:"+ver),
					RuleID:      policy.RuleTLSVersion,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Go %s permits classical TLS < 1.3: tls.%s", field, ver),
					Remediation: "Set `MinVersion: tls.VersionTLS13`.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}
		}
		return
	}

	if v, ok := parseUintLit(expr); ok {
		if v == 0x0304 {
			fp.TLS.HasTLS13 = true
			*assets = append(*assets, model.Asset{
				BomRef:    fmt.Sprintf("proto:%s:%d:tls", relPath, lineNo),
				Name:      "Go TLS 1.3 (0x0304)",
				AssetType: "protocol",
				File:      relPath,
				Line:      lineNo,
				Posture:   model.PosturePQCReady,
				Protocol:  &model.ProtocolDetails{Type: "tls", Version: "1.3"},
			})
			return
		}
		if label, isLegacy := numericLegacyTLSVersions[v]; isLegacy {
			fp.TLS.HasLegacyTLS = true
			*assets = append(*assets, model.Asset{
				BomRef:    fmt.Sprintf("proto:%s:%d:tls", relPath, lineNo),
				Name:      "Go " + label,
				AssetType: "protocol",
				File:      relPath,
				Line:      lineNo,
				Posture:   model.PostureQuantumVulnerable,
				Protocol:  &model.ProtocolDetails{Type: "tls", Version: label},
			})
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, fmt.Sprintf("minver:0x%04x", v)),
				RuleID:      policy.RuleTLSVersion,
				File:        relPath,
				Line:        lineNo,
				Message:     fmt.Sprintf("Go %s sets numeric legacy TLS version %s", field, label),
				Remediation: "Upgrade default to `tls.VersionTLS13` (`0x0304`).",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})
		}
	}
}

func inspectGoCurveSliceExpr(relPath string, lineNo int, expr ast.Expr, exempt bool, exemptNote string, isTest bool, fp *model.FilePosture, assets *[]model.Asset) {
	cl, ok := expr.(*ast.CompositeLit)
	if !ok || len(cl.Elts) == 0 {
		return
	}

	var names []string
	hasPQC := false
	hasSymbolicPQC := false
	for _, elt := range cl.Elts {
		if name, pqc, symPQC, matched := extractGoCurveElement(elt); matched {
			names = append(names, name)
			if pqc {
				hasPQC = true
			}
			if symPQC {
				hasSymbolicPQC = true
			}
		}
	}
	if len(names) == 0 {
		return
	}

	joined := strings.Join(names, ",")
	if hasPQC {
		fp.TLS.HasHybridKEX = true
		if hasSymbolicPQC {
			fp.Needs |= model.NeedGo124
		}
		*assets = append(*assets, model.Asset{
			BomRef:           fmt.Sprintf("alg:%s:%d:go-kex", relPath, lineNo),
			Name:             joined,
			AssetType:        "algorithm",
			Primitive:        "kem",
			File:             relPath,
			Line:             lineNo,
			Posture:          model.PosturePQCReady,
			NISTQuantumLevel: 3,
		})
		return
	}

	fp.TLS.HasClassicalOnlyKEX = true
	*assets = append(*assets, model.Asset{
		BomRef:    fmt.Sprintf("alg:%s:%d:go-kex", relPath, lineNo),
		Name:      joined,
		AssetType: "algorithm",
		Primitive: "key-agree",
		File:      relPath,
		Line:      lineNo,
		Posture:   model.PostureQuantumVulnerable,
	})
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "go-curves:"+joined),
		RuleID:      policy.RuleTLSKEX,
		File:        relPath,
		Line:        lineNo,
		Message:     fmt.Sprintf("Go TLS curve/group list restricts KEX to classical curves (suppresses Go 1.24+ X25519MLKEM768 default): %s", joined),
		Remediation: "Include `tls.X25519MLKEM768` (group `4588`) or `tls.SecP384r1MLKEM1024` (group `4589`) and ensure `go.mod` targets Go >= 1.24.",
		Severity:    model.SeverityError,
		Posture:     model.PostureQuantumVulnerable,
		Exempted:    exempt,
		ExemptNote:  exemptNote,
		IsTest:      isTest,
	})
}

func extractGoCurveElement(expr ast.Expr) (name string, isPQC bool, isSymbolicPQC bool, matched bool) {
	if call, ok := expr.(*ast.CallExpr); ok && len(call.Args) == 1 {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "CurveID" {
			return extractGoCurveElement(call.Args[0])
		}
	}
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "tls" {
			sym := sel.Sel.Name
			if isPQCTLSGroup(sym) {
				return sym, true, true, true
			}
			switch sym {
			case "CurveP256", "CurveP384", "CurveP521", "X25519":
				return sym, false, false, true
			}
		}
	}
	if id, ok := parseUintLit(expr); ok {
		if pqcName, ok := ianaPQCGroups[id]; ok {
			return fmt.Sprintf("%s (%d)", pqcName, id), true, false, true
		}
		if className, ok := ianaClassicalGroups[id]; ok {
			return fmt.Sprintf("%s (%d)", className, id), false, false, true
		}
	}
	return "", false, false, false
}

func parseUintLit(expr ast.Expr) (uint64, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return 0, false
	}
	v, err := strconv.ParseUint(lit.Value, 0, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func isTLSConfigType(expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "tls" && sel.Sel.Name == "Config"
}

func exemptionInLineRange(lines []string, startLine, endLine int) (bool, string) {
	if startLine < 1 {
		startLine = 1
	}
	if endLine > len(lines) {
		endLine = len(lines)
	}
	for i := startLine; i <= endLine; i++ {
		if ok, note := hasInlineExemption(lines[i-1]); ok {
			return true, note
		}
	}
	return false, ""
}

func inventoryGoSymmetric(relPath string, lines []string, assets *[]model.Asset) {
	seenSym := map[string]bool{}
	for idx, line := range lines {
		for _, m := range reSymCrypto.FindAllString(line, -1) {
			if !seenSym[m] {
				seenSym[m] = true
				*assets = append(*assets, model.Asset{
					BomRef:           fmt.Sprintf("alg:%s:%d:%s", relPath, idx+1, strings.ToLower(m)),
					Name:             m,
					AssetType:        "algorithm",
					Primitive:        "ae",
					File:             relPath,
					Line:             idx + 1,
					Posture:          model.PostureQuantumSafe,
					NISTQuantumLevel: 1,
				})
			}
		}
	}
}
