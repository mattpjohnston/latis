package scanner

import (
	"cmp"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	reGoDebugNoMLKEM = regexp.MustCompile(`GODEBUG[^"\n]*tlsmlkem=0|Setenv\s*\(\s*["` + "`" + `]GODEBUG["` + "`" + `]\s*,\s*["` + "`" + `][^"` + "`" + `\n]*tlsmlkem=0`)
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
		0x0300: "SSLv3 (0x0300)",
		0x0301: "TLSv1.0 (0x0301)",
		0x0302: "TLSv1.1 (0x0302)",
		0x0303: "TLSv1.2 (0x0303)",
	}
)

type goMLKEMSetting int

const (
	goMLKEMUnset             goMLKEMSetting = 0
	goMLKEMEnabled           goMLKEMSetting = 1
	goMLKEMDisabled          goMLKEMSetting = -1
	goMLKEMBisectConditional goMLKEMSetting = -2
)

func (s goMLKEMSetting) disables() bool {
	return s == goMLKEMDisabled || s == goMLKEMBisectConditional
}

type goBisectEffect uint8

const (
	goBisectUnconditional goBisectEffect = iota
	goBisectNever
	goBisectStackDependent
)

// classifyGoBisectPattern mirrors Go's src/internal/bisect/bisect.go parser
// and src/internal/godebug/godebug.go:283-290 error handling:
//   - empty patterns and syntactically invalid patterns leave v.bisect == nil,
//     so Go's Setting.Value() applies v.text unconditionally;
//   - valid patterns whose final condition has mask == 0 (such as #n, #!y,
//     #qn, #vn, #y, #!n, #y-y) either never match or always match every stack;
//   - all other valid patterns are stack-dependent.
func classifyGoBisectPattern(pattern string) goBisectEffect {
	if pattern == "" {
		return goBisectUnconditional
	}
	p := pattern
	if p[0] == 'q' {
		p = p[1:]
		if p == "" {
			return goBisectUnconditional
		}
	}
	for len(p) > 0 && p[0] == 'v' {
		p = p[1:]
		if p == "" {
			return goBisectUnconditional
		}
	}
	enable := true
	for len(p) > 0 && p[0] == '!' {
		enable = !enable
		p = p[1:]
		if p == "" {
			return goBisectUnconditional
		}
	}
	if p == "n" {
		enable = !enable
		p = "y"
	}

	type bisectCond struct {
		mask   uint64
		result bool
	}
	var list []bisectCond
	result := true
	start := 0
	wid := 1
	for i := 0; i <= len(p); i++ {
		c := byte('-')
		if i < len(p) {
			c = p[i]
		}
		if i == start && wid == 1 && c == 'x' {
			start = i + 1
			wid = 4
			continue
		}
		switch c {
		default:
			return goBisectUnconditional
		case '2', '3', '4', '5', '6', '7', '8', '9':
			if wid != 4 {
				return goBisectUnconditional
			}
		case '0', '1':
		case 'a', 'b', 'c', 'd', 'e', 'f', 'A', 'B', 'C', 'D', 'E', 'F':
			if wid != 4 {
				return goBisectUnconditional
			}
		case 'y':
			if i+1 < len(p) && (p[i+1] == '0' || p[i+1] == '1') {
				return goBisectUnconditional
			}
		case '+', '-':
			if c == '+' && !result {
				return goBisectUnconditional
			}
			if i > 0 {
				n := (i - start) * wid
				if n > 64 || n <= 0 {
					return goBisectUnconditional
				}
				if p[start] == 'y' {
					n = 0
				}
				mask := uint64(1)<<n - 1
				list = append(list, bisectCond{mask: mask, result: result})
			} else if c == '-' {
				list = append(list, bisectCond{mask: 0, result: true})
			}
			result = c == '+'
			start = i + 1
			wid = 1
		}
	}
	if len(list) == 0 {
		if enable {
			return goBisectNever
		}
		return goBisectUnconditional
	}
	last := list[len(list)-1]
	if last.mask == 0 {
		if last.result == enable {
			return goBisectUnconditional
		}
		return goBisectNever
	}
	return goBisectStackDependent
}

func effectiveTLSMLKEMSetting(val string) goMLKEMSetting {
	state := goMLKEMUnset
	for _, part := range strings.Split(val, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok || k != "tlsmlkem" {
			continue
		}
		bisectEff := goBisectUnconditional
		if hashIdx := strings.IndexByte(v, '#'); hashIdx >= 0 {
			bisectEff = classifyGoBisectPattern(v[hashIdx+1:])
			v = v[:hashIdx]
		}
		// Match Go's runtime GODEBUG parser (src/internal/godebug/godebug.go):
		// keys and values are matched verbatim without trimming whitespace,
		// every explicit tlsmlkem=<v> entry (including empty `tlsmlkem=`)
		// overrides earlier entries, and only exact "0" with an active bisect
		// matcher disables ML-KEM.
		if v != "0" {
			state = goMLKEMEnabled
			continue
		}
		switch bisectEff {
		case goBisectNever:
			state = goMLKEMEnabled
		case goBisectStackDependent:
			state = goMLKEMBisectConditional
		case goBisectUnconditional:
			state = goMLKEMDisabled
		}
	}
	return state
}

func parseGoDebugDefaultVersion(tok string) (int, int, bool) {
	m := reGoModDefault.FindStringSubmatch(tok)
	if m == nil {
		return 0, 0, false
	}
	maj, err1 := strconv.Atoi(m[1])
	minVer, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return maj, minVer, true
}

func isEnvAssignBoundary(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == ';'
}

func parseGoDebugEnvEntry(s string) (string, bool) {
	key, val, ok := strings.Cut(s, "=")
	if !ok || key != "GODEBUG" {
		return "", false
	}
	return val, true
}

func stringGoMLKEMSetting(s string) goMLKEMSetting {
	if val, ok := parseGoDebugEnvEntry(s); ok {
		if eff := effectiveTLSMLKEMSetting(val); eff.disables() {
			return eff
		}
		// If the value has no command tokens following whitespace or ';',
		// preserve exact KEY=VALUE runtime semantics (so e.g.
		// "GODEBUG=tlsmlkem=0, foo=bar,tlsmlkem=1" and "GODEBUG=tlsmlkem=0 "
		// are not falsely truncated at whitespace).
		sepIdx := strings.IndexAny(val, " \t\r\n;")
		if sepIdx < 0 {
			return effectiveTLSMLKEMSetting(val)
		}
		afterSep := strings.TrimSpace(val[sepIdx:])
		if afterSep == "" || (!strings.Contains(val, ";") && strings.Contains(val, ",") && effectiveTLSMLKEMSetting(val) == goMLKEMEnabled && effectiveTLSMLKEMSetting(val[sepIdx:]) == goMLKEMEnabled) {
			return effectiveTLSMLKEMSetting(val)
		}
	}

	const prefix = "GODEBUG="
	state := goMLKEMUnset
	for offset := 0; offset < len(s); {
		idx := strings.Index(s[offset:], prefix)
		if idx < 0 {
			break
		}
		abs := offset + idx
		if abs > 0 && !isEnvAssignBoundary(s[abs-1]) {
			offset = abs + len(prefix)
			continue
		}
		valStart := abs + len(prefix)
		rest := s[valStart:]
		if end := strings.IndexAny(rest, " \t\r\n;"); end >= 0 {
			if strings.TrimSpace(rest[end:]) != "" {
				rest = rest[:end]
			}
		}
		eff := effectiveTLSMLKEMSetting(rest)
		switch {
		case eff != goMLKEMUnset:
			state = eff
		case !strings.Contains(rest, "$GODEBUG") && !strings.Contains(rest, "${GODEBUG}"):
			state = goMLKEMUnset
		}
		offset = valStart + len(rest)
	}
	return state
}

func evalGoStringExpr(expr ast.Expr) (string, bool) {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return evalGoStringExpr(e.X)
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(e.Value)
		if err != nil {
			return "", false
		}
		return s, true
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		lhs, ok1 := evalGoStringExpr(e.X)
		rhs, ok2 := evalGoStringExpr(e.Y)
		if !ok1 || !ok2 {
			return "", false
		}
		return lhs + rhs, true
	default:
		return "", false
	}
}

func emitGoDebugNoMLKEM(relPath string, lineNo int, setting goMLKEMSetting, exempt bool, exemptNote string, isTest bool, fp *model.FilePosture, seenLines map[int]bool) {
	if seenLines[lineNo] {
		return
	}
	seenLines[lineNo] = true
	fp.TLS.HasClassicalOnlyKEX = true
	msg := "GODEBUG=tlsmlkem=0 explicitly disables Go's post-quantum X25519MLKEM768 key exchange" // latis-exempt: rule diagnostic text
	if setting == goMLKEMBisectConditional {
		msg = "GODEBUG=tlsmlkem=0 with a stack-dependent bisect pattern conditionally disables Go's post-quantum X25519MLKEM768 key exchange" // latis-exempt: rule diagnostic text
	}
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "godebug-tlsmlkem0"),
		RuleID:      policy.RuleTLSKEX,
		File:        relPath,
		Line:        lineNo,
		Message:     msg,
		Remediation: "Remove `tlsmlkem=0` from GODEBUG unless tied to a time-bounded middlebox incident waiver.",
		Severity:    model.SeverityError,
		Posture:     model.PostureQuantumVulnerable,
		Exempted:    exempt,
		ExemptNote:  exemptNote,
		IsTest:      isTest,
	})
}

type staticEnvEntry struct {
	val       string
	startLine int
	endLine   int
}

func evalConstNonNegInt(expr ast.Expr, constInts map[string]uint64, allowIota bool, iotaVal uint64) (uint64, bool) {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return evalConstNonNegInt(e.X, constInts, allowIota, iotaVal)
	case *ast.Ident:
		if allowIota && e.Name == "iota" {
			return iotaVal, true
		}
		if v, ok := constInts[e.Name]; ok {
			return v, true
		}
		return 0, false
	case *ast.BasicLit:
		if e.Kind != token.INT {
			return 0, false
		}
		v, err := strconv.ParseUint(e.Value, 0, 64)
		if err != nil {
			return 0, false
		}
		return v, true
	case *ast.UnaryExpr:
		if e.Op == token.ADD {
			return evalConstNonNegInt(e.X, constInts, allowIota, iotaVal)
		}
		return 0, false
	case *ast.BinaryExpr:
		lhs, ok1 := evalConstNonNegInt(e.X, constInts, allowIota, iotaVal)
		rhs, ok2 := evalConstNonNegInt(e.Y, constInts, allowIota, iotaVal)
		if !ok1 || !ok2 {
			return 0, false
		}
		switch e.Op {
		case token.ADD:
			if lhs > ^uint64(0)-rhs {
				return 0, false
			}
			return lhs + rhs, true
		case token.SUB:
			if lhs < rhs {
				return 0, false
			}
			return lhs - rhs, true
		case token.MUL:
			if lhs != 0 && rhs > ^uint64(0)/lhs {
				return 0, false
			}
			return lhs * rhs, true
		default:
			return 0, false
		}
	default:
		return 0, false
	}
}

func collectFileConstNonNegInts(file *ast.File) map[string]uint64 {
	declCount := map[string]int{}
	recordIdent := func(id *ast.Ident) {
		if id != nil && id.Name != "" && id.Name != "_" {
			declCount[id.Name]++
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ValueSpec:
			for _, name := range node.Names {
				recordIdent(name)
			}
		case *ast.TypeSpec:
			recordIdent(node.Name)
		case *ast.Field:
			for _, name := range node.Names {
				recordIdent(name)
			}
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				for _, lhs := range node.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						recordIdent(id)
					}
				}
			}
		}
		return true
	})

	constInts := map[string]uint64{}
	ast.Inspect(file, func(n ast.Node) bool {
		gd, ok := n.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			return true
		}
		var prevVals []ast.Expr
		for specIdx, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			vals := vs.Values
			if len(vals) == 0 {
				vals = prevVals
			} else {
				prevVals = vals
			}
			for i, name := range vs.Names {
				if name.Name == "_" || declCount[name.Name] > 1 || i >= len(vals) {
					continue
				}
				if v, ok := evalConstNonNegInt(vals[i], constInts, true, uint64(specIdx)); ok {
					constInts[name.Name] = v
				}
			}
		}
		return true
	})
	return constInts
}

func extractStaticEnvList(fset *token.FileSet, expr ast.Expr, constInts map[string]uint64) (entries []staticEnvEntry, hasGoDebug bool, orderUnknown bool) {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return extractStaticEnvList(fset, e.X, constInts)
	case *ast.CompositeLit:
		if len(e.Elts) == 0 {
			return nil, false, false
		}
		if arr, ok := e.Type.(*ast.ArrayType); ok {
			if id, isIdent := arr.Elt.(*ast.Ident); !isIdent || id.Name != "string" {
				return nil, false, false
			}
		} else {
			return nil, false, false
		}
		type indexedEnvEntry struct {
			idx   uint64
			entry staticEnvEntry
		}
		indexed := make([]indexedEnvEntry, 0, len(e.Elts))
		var nextIdx uint64
		hasKeyed := false
		for _, elt := range e.Elts {
			var elemIdx uint64
			if kv, isKV := elt.(*ast.KeyValueExpr); isKV {
				hasKeyed = true
				idx, ok := evalConstNonNegInt(kv.Key, constInts, false, 0)
				if !ok {
					// Preserve all static KEY=VALUE entries and mark ordering unresolved
					// so callers evaluate every GODEBUG entry conservatively with full values.
					orderUnknown = true
				} else {
					elemIdx = idx
					nextIdx = idx + 1
				}
				elt = kv.Value
			} else {
				elemIdx = nextIdx
				nextIdx++
			}
			s, ok := evalGoStringExpr(elt)
			if !ok {
				continue
			}
			if !strings.Contains(s, "=") {
				// Not a KEY=VALUE environment list (e.g. argv slice such as
				// []string{"sh", "-c", "GODEBUG=tlsmlkem=0 ./app"}).
				return nil, false, false
			}
			if _, isGoDebug := parseGoDebugEnvEntry(s); isGoDebug {
				hasGoDebug = true
			}
			indexed = append(indexed, indexedEnvEntry{
				idx: elemIdx,
				entry: staticEnvEntry{
					val:       s,
					startLine: fset.Position(elt.Pos()).Line,
					endLine:   fset.Position(elt.End()).Line,
				},
			})
		}
		if hasKeyed && !orderUnknown && len(indexed) > 1 {
			slices.SortStableFunc(indexed, func(a, b indexedEnvEntry) int {
				return cmp.Compare(a.idx, b.idx)
			})
		}
		entries = make([]staticEnvEntry, len(indexed))
		for i, item := range indexed {
			entries[i] = item.entry
		}
		return entries, hasGoDebug, orderUnknown
	case *ast.CallExpr:
		id, ok := e.Fun.(*ast.Ident)
		if !ok || id.Name != "append" || len(e.Args) < 2 {
			return nil, false, false
		}
		entries, hasGoDebug, orderUnknown = extractStaticEnvList(fset, e.Args[0], constInts)
		for _, arg := range e.Args[1:] {
			sub, subHas, subUnknown := extractStaticEnvList(fset, arg, constInts)
			if subUnknown {
				orderUnknown = true
			}
			if len(sub) > 0 {
				entries = append(entries, sub...)
				if subHas {
					hasGoDebug = true
				}
				continue
			}
			s, ok := evalGoStringExpr(arg)
			if !ok {
				continue
			}
			if _, isGoDebug := parseGoDebugEnvEntry(s); isGoDebug {
				hasGoDebug = true
			}
			entries = append(entries, staticEnvEntry{
				val:       s,
				startLine: fset.Position(arg.Pos()).Line,
				endLine:   fset.Position(arg.End()).Line,
			})
		}
		return entries, hasGoDebug, orderUnknown
	default:
		return nil, false, false
	}
}

// evaluateStaticEnvEntries applies Go os/exec last-entry-wins semantics across
// duplicate GODEBUG=... environment list entries.
func evaluateStaticEnvEntries(entries []staticEnvEntry) (setting goMLKEMSetting, startLine, endLine int) {
	for _, entry := range entries {
		val, ok := parseGoDebugEnvEntry(entry.val)
		if !ok {
			continue
		}
		eff := effectiveTLSMLKEMSetting(val)
		switch {
		case eff.disables():
			setting = eff
			startLine = entry.startLine
			endLine = entry.endLine
		case eff == goMLKEMEnabled:
			setting = goMLKEMEnabled
			startLine = 0
			endLine = 0
		case !strings.Contains(val, "$GODEBUG") && !strings.Contains(val, "${GODEBUG}"):
			setting = goMLKEMUnset
			startLine = 0
			endLine = 0
		}
	}
	return setting, startLine, endLine
}

// emitConservativeStaticEnvEntries evaluates every GODEBUG entry in an env list
// whose element ordering could not be resolved statically, using exact full
// KEY=VALUE semantics so no entry with unknown order can mask a disablement.
func emitConservativeStaticEnvEntries(entries []staticEnvEntry, relPath string, lines []string, isTest bool, fp *model.FilePosture, seenLines map[int]bool) {
	for _, entry := range entries {
		val, ok := parseGoDebugEnvEntry(entry.val)
		if !ok {
			continue
		}
		if eff := effectiveTLSMLKEMSetting(val); eff.disables() {
			exempt, exemptNote := exemptionInLineRange(lines, entry.startLine, entry.endLine)
			emitGoDebugNoMLKEM(relPath, entry.startLine, eff, exempt, exemptNote, isTest, fp, seenLines)
		}
	}
}

func inspectGoDebugAST(fset *token.FileSet, file *ast.File, relPath string, lines []string, isTest bool, fp *model.FilePosture, seenLines map[int]bool) {
	constInts := collectFileConstNonNegInts(file)
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			if entries, ok, orderUnknown := extractStaticEnvList(fset, node, constInts); ok {
				if orderUnknown {
					emitConservativeStaticEnvEntries(entries, relPath, lines, isTest, fp, seenLines)
					return true
				}
				if setting, startLine, endLine := evaluateStaticEnvEntries(entries); setting.disables() {
					exempt, exemptNote := exemptionInLineRange(lines, startLine, endLine)
					emitGoDebugNoMLKEM(relPath, startLine, setting, exempt, exemptNote, isTest, fp, seenLines)
				}
				return false
			}
			if len(node.Args) != 2 {
				return true
			}
			isSetenv := false
			switch fn := node.Fun.(type) {
			case *ast.Ident:
				isSetenv = fn.Name == "Setenv"
			case *ast.SelectorExpr:
				isSetenv = fn.Sel.Name == "Setenv"
			}
			if !isSetenv {
				return true
			}
			key, ok1 := evalGoStringExpr(node.Args[0])
			val, ok2 := evalGoStringExpr(node.Args[1])
			if ok1 && ok2 {
				if key == "GODEBUG" {
					if eff := effectiveTLSMLKEMSetting(val); eff.disables() {
						startLine := fset.Position(node.Pos()).Line
						endLine := fset.Position(node.End()).Line
						exempt, exemptNote := exemptionInLineRange(lines, startLine, endLine)
						emitGoDebugNoMLKEM(relPath, startLine, eff, exempt, exemptNote, isTest, fp, seenLines)
					}
				}
				return false
			}
		case *ast.CompositeLit:
			if entries, ok, orderUnknown := extractStaticEnvList(fset, node, constInts); ok {
				if orderUnknown {
					emitConservativeStaticEnvEntries(entries, relPath, lines, isTest, fp, seenLines)
					return true
				}
				if setting, startLine, endLine := evaluateStaticEnvEntries(entries); setting.disables() {
					exempt, exemptNote := exemptionInLineRange(lines, startLine, endLine)
					emitGoDebugNoMLKEM(relPath, startLine, setting, exempt, exemptNote, isTest, fp, seenLines)
				}
				return false
			}
		case *ast.BinaryExpr:
			if node.Op != token.ADD {
				return true
			}
			if s, ok := evalGoStringExpr(node); ok {
				if eff := stringGoMLKEMSetting(s); eff.disables() {
					startLine := fset.Position(node.Pos()).Line
					endLine := fset.Position(node.End()).Line
					exempt, exemptNote := exemptionInLineRange(lines, startLine, endLine)
					emitGoDebugNoMLKEM(relPath, startLine, eff, exempt, exemptNote, isTest, fp, seenLines)
				}
				return false
			}
		case *ast.BasicLit:
			if node.Kind != token.STRING {
				return true
			}
			if s, ok := evalGoStringExpr(node); ok {
				if eff := stringGoMLKEMSetting(s); eff.disables() {
					startLine := fset.Position(node.Pos()).Line
					endLine := fset.Position(node.End()).Line
					exempt, exemptNote := exemptionInLineRange(lines, startLine, endLine)
					emitGoDebugNoMLKEM(relPath, startLine, eff, exempt, exemptNote, isTest, fp, seenLines)
				}
			}
		}
		return true
	})
}

func scanGoFile(relPath string, content string, lines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset) {
	isTest := isTestPath(relPath)
	seenGoDebugLines := map[int]bool{}

	var (
		dirExplicitState  goMLKEMSetting
		dirExplicitLine   int
		dirExplicitExempt bool
		dirExplicitNote   string
		dirDefaultTok     string
		dirDefaultLine    int
		dirDefaultExempt  bool
		dirDefaultNote    string
	)
	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "//go:debug") {
			continue
		}
		rest := trimmed[len("//go:debug"):]
		if rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
			continue
		}
		exempt, exemptNote := hasInlineExemption(line)
		if commentIdx := strings.Index(rest, "//"); commentIdx >= 0 {
			rest = rest[:commentIdx]
		}
		for _, field := range strings.Fields(rest) {
			for _, tok := range strings.Split(field, ",") {
				if eff := effectiveTLSMLKEMSetting(tok); eff != goMLKEMUnset {
					dirExplicitState = eff
					dirExplicitLine = idx + 1
					dirExplicitExempt = exempt
					dirExplicitNote = exemptNote
				}
				if maj, minVer, ok := parseGoDebugDefaultVersion(tok); ok {
					if maj == 1 && minVer < pol.MinGoMinor {
						dirDefaultTok = tok
						dirDefaultLine = idx + 1
						dirDefaultExempt = exempt
						dirDefaultNote = exemptNote
					} else {
						dirDefaultTok = ""
					}
				}
			}
		}
	}
	if dirExplicitState.disables() {
		emitGoDebugNoMLKEM(relPath, dirExplicitLine, dirExplicitState, dirExplicitExempt, dirExplicitNote, isTest, fp, seenGoDebugLines)
	} else if dirExplicitState == goMLKEMUnset && dirDefaultTok != "" {
		seenGoDebugLines[dirDefaultLine] = true
		fp.TLS.HasClassicalOnlyKEX = true
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "godebug-"+dirDefaultTok),
			RuleID:      policy.RuleTLSKEX,
			File:        relPath,
			Line:        dirDefaultLine,
			Message:     fmt.Sprintf("//go:debug %s reverts Go TLS defaults to pre-1.%d behavior (disables default X25519MLKEM768)", dirDefaultTok, pol.MinGoMinor),
			Remediation: fmt.Sprintf("Remove `//go:debug %s` or raise it to `default=go1.%d` or newer (or add `tlsmlkem=1`).", dirDefaultTok, pol.MinGoMinor),
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    dirDefaultExempt,
			ExemptNote:  dirDefaultNote,
			IsTest:      isTest,
		})
	}

	fset := token.NewFileSet()
	file, _ := parser.ParseFile(fset, relPath, content, parser.ParseComments|parser.AllErrors)
	if file == nil {
		for idx, line := range lines {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			if reGoDebugNoMLKEM.MatchString(line) {
				exempt, exemptNote := hasInlineExemption(line)
				emitGoDebugNoMLKEM(relPath, idx+1, goMLKEMDisabled, exempt, exemptNote, isTest, fp, seenGoDebugLines)
			}
		}
		return
	}

	inspectGoDebugAST(fset, file, relPath, lines, isTest, fp, seenGoDebugLines)

	tlsBinding := goTLSImportBinding{pkgs: map[string]bool{}}
	importsSym := false
	for _, imp := range file.Imports {
		pathVal, unqErr := strconv.Unquote(imp.Path.Value)
		if unqErr != nil {
			continue
		}
		switch pathVal {
		case "crypto/tls":
			if imp.Name == nil {
				tlsBinding.pkgs["tls"] = true
			} else {
				switch imp.Name.Name {
				case "_":
				case ".":
					tlsBinding.dot = true
				default:
					tlsBinding.pkgs[imp.Name.Name] = true
				}
			}
		case "crypto/aes", "crypto/hmac", "crypto/sha512", "crypto/sha256":
			importsSym = true
		}
	}

	if importsSym {
		inventoryGoSymmetric(relPath, lines, assets)
	}

	if !tlsBinding.active() {
		return
	}

	hasTLSConfigLit := false
	hasCurvePrefsField := false
	rootScope, tlsFuncs := buildFileTLSScopeAndFuncs(file, tlsBinding)

	w := &goTLSWalker{
		fset:               fset,
		relPath:            relPath,
		lines:              lines,
		isTest:             isTest,
		fp:                 fp,
		assets:             assets,
		tlsBinding:         tlsBinding,
		tlsFuncs:           tlsFuncs,
		hasTLSConfigLit:    &hasTLSConfigLit,
		hasCurvePrefsField: &hasCurvePrefsField,
	}
	w.walkDecls(file, rootScope)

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

func inspectGoTLSVersionExpr(relPath string, lineNo int, field string, expr ast.Expr, binding goTLSImportBinding, scope *goTLSScope, allowNumeric bool, exempt bool, exemptNote string, isTest bool, fp *model.FilePosture, assets *[]model.Asset) {
	if call, ok := expr.(*ast.CallExpr); ok && len(call.Args) == 1 {
		if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "uint16" {
			expr = call.Args[0]
		}
	}
	isMax := field == "MaxVersion"

	if ver, matched := extractGoTLSVersionSymbol(expr, binding, scope); matched {
		if ver == "VersionTLS13" {
			if !isMax {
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
			}
			return
		}
		if strings.HasPrefix(ver, "VersionTLS1") || ver == "VersionSSL30" {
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
			fpKey := "minver:" + ver
			msg := fmt.Sprintf("Go %s permits classical TLS < 1.3: tls.%s", field, ver)
			rem := "Set `MinVersion: tls.VersionTLS13`."
			if isMax {
				fpKey = "maxver:" + ver
				msg = fmt.Sprintf("Go %s caps TLS below 1.3 (disables TLS 1.3 and ML-KEM hybrid KEX): tls.%s", field, ver)
				rem = "Remove legacy `MaxVersion` cap or set `MaxVersion: tls.VersionTLS13` (with `MinVersion: tls.VersionTLS13`)."
			}
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, fpKey),
				RuleID:      policy.RuleTLSVersion,
				File:        relPath,
				Line:        lineNo,
				Message:     msg,
				Remediation: rem,
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})
		}
		return
	}

	if !allowNumeric {
		return
	}
	if v, ok := parseUintLit(expr); ok {
		if v == 0x0304 {
			if !isMax {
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
			}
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
			fpKey := fmt.Sprintf("minver:0x%04x", v)
			msg := fmt.Sprintf("Go %s sets numeric legacy TLS version %s", field, label)
			rem := "Upgrade default to `tls.VersionTLS13` (`0x0304`)."
			if isMax {
				fpKey = fmt.Sprintf("maxver:0x%04x", v)
				msg = fmt.Sprintf("Go %s caps TLS below 1.3 with numeric legacy version %s", field, label)
				rem = "Remove legacy `MaxVersion` cap or set `MaxVersion: tls.VersionTLS13` (`0x0304`) with `MinVersion: tls.VersionTLS13`."
			}
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, fpKey),
				RuleID:      policy.RuleTLSVersion,
				File:        relPath,
				Line:        lineNo,
				Message:     msg,
				Remediation: rem,
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})
		}
	}
}

func inspectGoCurveSliceExpr(relPath string, lineNo int, expr ast.Expr, binding goTLSImportBinding, scope *goTLSScope, exempt bool, exemptNote string, isTest bool, fp *model.FilePosture, assets *[]model.Asset) {
	cl, ok := expr.(*ast.CompositeLit)
	if !ok || len(cl.Elts) == 0 {
		return
	}

	var names []string
	hasPQC := false
	hasSymbolicPQC := false
	for _, elt := range cl.Elts {
		if name, pqc, symPQC, matched := extractGoCurveElement(elt, binding, scope); matched {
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

func extractGoCurveElement(expr ast.Expr, binding goTLSImportBinding, scope *goTLSScope) (name string, isPQC bool, isSymbolicPQC bool, matched bool) {
	if call, ok := expr.(*ast.CallExpr); ok && len(call.Args) == 1 {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "CurveID" && binding.matchesPkgExpr(sel.X, scope) {
			return extractGoCurveElement(call.Args[0], binding, scope)
		}
		if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "CurveID" && binding.dot && !scope.isDefined("CurveID") {
			return extractGoCurveElement(call.Args[0], binding, scope)
		}
	}
	if sym, ok := binding.extractSymbol(expr, scope); ok {
		if isPQCTLSGroup(sym) {
			return sym, true, true, true
		}
		switch sym {
		case "CurveP256", "CurveP384", "CurveP521", "X25519":
			return sym, false, false, true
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

type goTLSImportBinding struct {
	pkgs map[string]bool
	dot  bool
}

func (b goTLSImportBinding) active() bool {
	return len(b.pkgs) > 0 || b.dot
}

func (b goTLSImportBinding) matchesPkgExpr(expr ast.Expr, scope *goTLSScope) bool {
	id, ok := expr.(*ast.Ident)
	if !ok || !b.pkgs[id.Name] {
		return false
	}
	return !scope.isDefined(id.Name)
}

func (b goTLSImportBinding) extractSymbol(expr ast.Expr, scope *goTLSScope) (string, bool) {
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		if b.matchesPkgExpr(sel.X, scope) {
			return sel.Sel.Name, true
		}
		return "", false
	}
	if b.dot {
		if id, ok := expr.(*ast.Ident); ok && !scope.isDefined(id.Name) {
			return id.Name, true
		}
	}
	return "", false
}

type goTLSScope struct {
	parent *goTLSScope
	vars   map[string]bool
}

func newGoTLSScope(parent *goTLSScope) *goTLSScope {
	return &goTLSScope{parent: parent, vars: map[string]bool{}}
}

func (s *goTLSScope) bind(name string, isTLS bool) {
	if name == "" || name == "_" {
		return
	}
	s.vars[name] = isTLS
}

func (s *goTLSScope) lookup(name string) (isTLS bool, found bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if v, ok := cur.vars[name]; ok {
			return v, true
		}
	}
	return false, false
}

func (s *goTLSScope) isDefined(name string) bool {
	_, ok := s.lookup(name)
	return ok
}

func isTLSConfigType(expr ast.Expr, binding goTLSImportBinding, scope *goTLSScope) bool {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	sym, ok := binding.extractSymbol(expr, scope)
	return ok && sym == "Config"
}

func extractGoTLSVersionSymbol(expr ast.Expr, binding goTLSImportBinding, scope *goTLSScope) (string, bool) {
	if call, ok := expr.(*ast.CallExpr); ok && len(call.Args) == 1 {
		if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "uint16" {
			expr = call.Args[0]
		}
	}
	sym, ok := binding.extractSymbol(expr, scope)
	if !ok {
		return "", false
	}
	if strings.HasPrefix(sym, "VersionTLS") || sym == "VersionSSL30" {
		return sym, true
	}
	return "", false
}

func isTLSVersionSelector(expr ast.Expr, binding goTLSImportBinding, scope *goTLSScope) bool {
	_, ok := extractGoTLSVersionSymbol(expr, binding, scope)
	return ok
}

func collectTLSConfigFuncs(file *ast.File, binding goTLSImportBinding, scope *goTLSScope) map[string][]bool {
	tlsFuncs := map[string][]bool{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Type == nil || fn.Type.Results == nil {
			continue
		}
		var positions []bool
		hasAny := false
		for _, res := range fn.Type.Results.List {
			isTLS := isTLSConfigType(res.Type, binding, scope)
			count := len(res.Names)
			if count == 0 {
				count = 1
			}
			for i := 0; i < count; i++ {
				positions = append(positions, isTLS)
			}
			if isTLS {
				hasAny = true
			}
		}
		if hasAny {
			tlsFuncs[fn.Name.Name] = positions
		}
	}
	return tlsFuncs
}

func tlsConfigMultiRHS(expr ast.Expr, binding goTLSImportBinding, tlsFuncs map[string][]bool, scope *goTLSScope) []bool {
	for {
		paren, ok := expr.(*ast.ParenExpr)
		if !ok {
			break
		}
		expr = paren.X
	}
	switch e := expr.(type) {
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); ok {
			if id.Name == "new" && len(e.Args) == 1 && isTLSConfigType(e.Args[0], binding, scope) {
				return []bool{true}
			}
			if !scope.isDefined(id.Name) {
				return tlsFuncs[id.Name]
			}
		}
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Clone" && isTLSConfigExpr(sel.X, binding, scope) {
			return []bool{true}
		}
	case *ast.TypeAssertExpr:
		if isTLSConfigType(e.Type, binding, scope) {
			return []bool{true, false}
		}
	}
	return nil
}

func isTLSConfigRHS(expr ast.Expr, binding goTLSImportBinding, tlsFuncs map[string][]bool, scope *goTLSScope) bool {
	for {
		switch e := expr.(type) {
		case *ast.ParenExpr:
			expr = e.X
		case *ast.UnaryExpr:
			if e.Op == token.AND {
				expr = e.X
			} else {
				return false
			}
		default:
			goto check
		}
	}
check:
	switch e := expr.(type) {
	case *ast.CompositeLit:
		return isTLSConfigType(e.Type, binding, scope)
	case *ast.Ident:
		v, _ := scope.lookup(e.Name)
		return v
	case *ast.SelectorExpr:
		return e.Sel.Name == "TLSConfig" || e.Sel.Name == "TLSClientConfig"
	case *ast.TypeAssertExpr:
		return isTLSConfigType(e.Type, binding, scope)
	case *ast.CallExpr:
		positions := tlsConfigMultiRHS(e, binding, tlsFuncs, scope)
		return len(positions) == 1 && positions[0]
	}
	return false
}

func isTLSConfigExpr(expr ast.Expr, binding goTLSImportBinding, scope *goTLSScope) bool {
	for {
		switch e := expr.(type) {
		case *ast.ParenExpr:
			expr = e.X
		case *ast.StarExpr:
			expr = e.X
		case *ast.UnaryExpr:
			if e.Op == token.AND {
				expr = e.X
			} else {
				return false
			}
		default:
			goto done
		}
	}
done:
	switch e := expr.(type) {
	case *ast.Ident:
		v, _ := scope.lookup(e.Name)
		return v
	case *ast.CompositeLit:
		return isTLSConfigType(e.Type, binding, scope)
	case *ast.SelectorExpr:
		return e.Sel.Name == "TLSConfig" || e.Sel.Name == "TLSClientConfig"
	default:
		return false
	}
}

func bindValueSpec(vs *ast.ValueSpec, binding goTLSImportBinding, tlsFuncs map[string][]bool, scope *goTLSScope) {
	if vs.Type != nil {
		isTLS := isTLSConfigType(vs.Type, binding, scope)
		for _, name := range vs.Names {
			scope.bind(name.Name, isTLS)
		}
		return
	}
	if len(vs.Values) == 1 && len(vs.Names) > 1 {
		positions := tlsConfigMultiRHS(vs.Values[0], binding, tlsFuncs, scope)
		for i, name := range vs.Names {
			scope.bind(name.Name, i < len(positions) && positions[i])
		}
		return
	}
	for i, name := range vs.Names {
		isTLS := i < len(vs.Values) && isTLSConfigRHS(vs.Values[i], binding, tlsFuncs, scope)
		scope.bind(name.Name, isTLS)
	}
}

func buildFileTLSScopeAndFuncs(file *ast.File, binding goTLSImportBinding) (*goTLSScope, map[string][]bool) {
	root := newGoTLSScope(nil)
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		switch gd.Tok {
		case token.TYPE:
			for _, spec := range gd.Specs {
				if ts, ok := spec.(*ast.TypeSpec); ok {
					root.bind(ts.Name.Name, false)
				}
			}
		case token.CONST:
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, name := range vs.Names {
						root.bind(name.Name, false)
					}
				}
			}
		default:
		}
	}
	tlsFuncs := collectTLSConfigFuncs(file, binding, root)
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, spec := range gd.Specs {
			if vs, ok := spec.(*ast.ValueSpec); ok {
				bindValueSpec(vs, binding, tlsFuncs, root)
			}
		}
	}
	return root, tlsFuncs
}

type goTLSWalker struct {
	fset               *token.FileSet
	relPath            string
	lines              []string
	isTest             bool
	fp                 *model.FilePosture
	assets             *[]model.Asset
	tlsBinding         goTLSImportBinding
	tlsFuncs           map[string][]bool
	hasTLSConfigLit    *bool
	hasCurvePrefsField *bool
}

func (w *goTLSWalker) bindFieldList(fl *ast.FieldList, typeScope, bodyScope *goTLSScope) {
	if fl == nil {
		return
	}
	for _, f := range fl.List {
		isTLS := isTLSConfigType(f.Type, w.tlsBinding, typeScope)
		for _, name := range f.Names {
			bodyScope.bind(name.Name, isTLS)
		}
	}
}

func (w *goTLSWalker) walkDecls(file *ast.File, rootScope *goTLSScope) {
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			if d.Tok != token.VAR {
				continue
			}
			for _, spec := range d.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, val := range vs.Values {
						w.walkExpr(val, rootScope, false)
					}
				}
			}
		case *ast.FuncDecl:
			fnScope := newGoTLSScope(rootScope)
			w.bindFieldList(d.Recv, rootScope, fnScope)
			if d.Type != nil {
				w.bindFieldList(d.Type.Params, rootScope, fnScope)
				w.bindFieldList(d.Type.Results, rootScope, fnScope)
			}
			if d.Body != nil {
				w.walkBlockStmts(d.Body.List, fnScope)
			}
		}
	}
}

func (w *goTLSWalker) walkBlockStmts(stmts []ast.Stmt, scope *goTLSScope) {
	for _, s := range stmts {
		w.walkStmt(s, scope)
	}
}

func (w *goTLSWalker) walkStmt(s ast.Stmt, scope *goTLSScope) {
	if s == nil {
		return
	}
	switch stmt := s.(type) {
	case *ast.BlockStmt:
		w.walkBlockStmts(stmt.List, newGoTLSScope(scope))
	case *ast.DeclStmt:
		gd, ok := stmt.Decl.(*ast.GenDecl)
		if !ok {
			return
		}
		switch gd.Tok {
		case token.TYPE:
			for _, spec := range gd.Specs {
				if ts, ok := spec.(*ast.TypeSpec); ok {
					scope.bind(ts.Name.Name, false)
				}
			}
		case token.CONST:
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, val := range vs.Values {
						w.walkExpr(val, scope, false)
					}
					for _, name := range vs.Names {
						scope.bind(name.Name, false)
					}
				}
			}
		case token.VAR:
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for _, val := range vs.Values {
					w.walkExpr(val, scope, false)
				}
				bindValueSpec(vs, w.tlsBinding, w.tlsFuncs, scope)
			}
		default:
		}
	case *ast.AssignStmt:
		for _, rhs := range stmt.Rhs {
			w.walkExpr(rhs, scope, false)
		}
		for _, lhs := range stmt.Lhs {
			if _, isIdent := lhs.(*ast.Ident); !isIdent {
				w.walkExpr(lhs, scope, false)
			}
		}
		if len(stmt.Lhs) == len(stmt.Rhs) {
			startLine := w.fset.Position(stmt.Pos()).Line
			endLine := w.fset.Position(stmt.End()).Line
			exempt, exemptNote := exemptionInLineRange(w.lines, startLine, endLine)
			for i, lhs := range stmt.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && stmt.Tok == token.DEFINE {
					scope.bind(id.Name, isTLSConfigRHS(stmt.Rhs[i], w.tlsBinding, w.tlsFuncs, scope))
					continue
				}
				sel, ok := lhs.(*ast.SelectorExpr)
				if !ok {
					continue
				}
				switch sel.Sel.Name {
				case "MinVersion", "MinVer":
					inspectGoTLSVersionExpr(w.relPath, startLine, sel.Sel.Name, stmt.Rhs[i], w.tlsBinding, scope, true, exempt, exemptNote, w.isTest, w.fp, w.assets)
				case "MaxVersion":
					if isTLSConfigExpr(sel.X, w.tlsBinding, scope) {
						inspectGoTLSVersionExpr(w.relPath, startLine, sel.Sel.Name, stmt.Rhs[i], w.tlsBinding, scope, true, exempt, exemptNote, w.isTest, w.fp, w.assets)
					} else if isTLSVersionSelector(stmt.Rhs[i], w.tlsBinding, scope) {
						inspectGoTLSVersionExpr(w.relPath, startLine, sel.Sel.Name, stmt.Rhs[i], w.tlsBinding, scope, false, exempt, exemptNote, w.isTest, w.fp, w.assets)
					}
				case "CurvePreferences", "Groups":
					if sel.Sel.Name == "CurvePreferences" {
						*w.hasCurvePrefsField = true
					}
					inspectGoCurveSliceExpr(w.relPath, startLine, stmt.Rhs[i], w.tlsBinding, scope, exempt, exemptNote, w.isTest, w.fp, w.assets)
				}
			}
		} else if stmt.Tok == token.DEFINE {
			var positions []bool
			if len(stmt.Rhs) == 1 {
				positions = tlsConfigMultiRHS(stmt.Rhs[0], w.tlsBinding, w.tlsFuncs, scope)
			}
			for i, lhs := range stmt.Lhs {
				if id, ok := lhs.(*ast.Ident); ok {
					scope.bind(id.Name, i < len(positions) && positions[i])
				}
			}
		}
	case *ast.IfStmt:
		ifScope := newGoTLSScope(scope)
		w.walkStmt(stmt.Init, ifScope)
		w.walkExpr(stmt.Cond, ifScope, false)
		if stmt.Body != nil {
			w.walkBlockStmts(stmt.Body.List, newGoTLSScope(ifScope))
		}
		w.walkStmt(stmt.Else, ifScope)
	case *ast.ForStmt:
		forScope := newGoTLSScope(scope)
		w.walkStmt(stmt.Init, forScope)
		w.walkExpr(stmt.Cond, forScope, false)
		w.walkStmt(stmt.Post, forScope)
		if stmt.Body != nil {
			w.walkBlockStmts(stmt.Body.List, newGoTLSScope(forScope))
		}
	case *ast.RangeStmt:
		rangeScope := newGoTLSScope(scope)
		w.walkExpr(stmt.X, scope, false)
		if stmt.Tok == token.DEFINE {
			if id, ok := stmt.Key.(*ast.Ident); ok {
				rangeScope.bind(id.Name, false)
			}
			if id, ok := stmt.Value.(*ast.Ident); ok {
				rangeScope.bind(id.Name, false)
			}
		}
		if stmt.Body != nil {
			w.walkBlockStmts(stmt.Body.List, newGoTLSScope(rangeScope))
		}
	case *ast.SwitchStmt:
		swScope := newGoTLSScope(scope)
		w.walkStmt(stmt.Init, swScope)
		w.walkExpr(stmt.Tag, swScope, false)
		if stmt.Body != nil {
			w.walkBlockStmts(stmt.Body.List, swScope)
		}
	case *ast.TypeSwitchStmt:
		swScope := newGoTLSScope(scope)
		w.walkStmt(stmt.Init, swScope)
		var switchVar string
		if assign, ok := stmt.Assign.(*ast.AssignStmt); ok && assign.Tok == token.DEFINE && len(assign.Lhs) == 1 {
			if id, isIdent := assign.Lhs[0].(*ast.Ident); isIdent {
				switchVar = id.Name
			}
		}
		w.walkStmt(stmt.Assign, swScope)
		if stmt.Body != nil {
			for _, item := range stmt.Body.List {
				cc, ok := item.(*ast.CaseClause)
				if !ok {
					w.walkStmt(item, swScope)
					continue
				}
				caseScope := newGoTLSScope(swScope)
				if switchVar != "" && len(cc.List) == 1 {
					caseScope.bind(switchVar, isTLSConfigType(cc.List[0], w.tlsBinding, swScope))
				}
				w.walkBlockStmts(cc.Body, caseScope)
			}
		}
	case *ast.CaseClause:
		for _, e := range stmt.List {
			w.walkExpr(e, scope, false)
		}
		w.walkBlockStmts(stmt.Body, newGoTLSScope(scope))
	case *ast.SelectStmt:
		if stmt.Body != nil {
			w.walkBlockStmts(stmt.Body.List, scope)
		}
	case *ast.CommClause:
		clauseScope := newGoTLSScope(scope)
		w.walkStmt(stmt.Comm, clauseScope)
		w.walkBlockStmts(stmt.Body, clauseScope)
	case *ast.LabeledStmt:
		w.walkStmt(stmt.Stmt, scope)
	case *ast.ExprStmt:
		w.walkExpr(stmt.X, scope, false)
	case *ast.ReturnStmt:
		for _, r := range stmt.Results {
			w.walkExpr(r, scope, false)
		}
	case *ast.DeferStmt:
		w.walkExpr(stmt.Call, scope, false)
	case *ast.GoStmt:
		w.walkExpr(stmt.Call, scope, false)
	case *ast.SendStmt:
		w.walkExpr(stmt.Chan, scope, false)
		w.walkExpr(stmt.Value, scope, false)
	case *ast.IncDecStmt:
		w.walkExpr(stmt.X, scope, false)
	}
}

func (w *goTLSWalker) walkExpr(expr ast.Expr, scope *goTLSScope, elidedTLSConfig bool) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *ast.FuncLit:
		fnScope := newGoTLSScope(scope)
		if e.Type != nil {
			w.bindFieldList(e.Type.Params, scope, fnScope)
			w.bindFieldList(e.Type.Results, scope, fnScope)
		}
		if e.Body != nil {
			w.walkBlockStmts(e.Body.List, fnScope)
		}
	case *ast.CompositeLit:
		isTLSCL := (e.Type != nil && isTLSConfigType(e.Type, w.tlsBinding, scope)) || (e.Type == nil && elidedTLSConfig)
		if isTLSCL {
			*w.hasTLSConfigLit = true
		}
		childElidedTLS := false
		isContainerLit := false
		switch t := e.Type.(type) {
		case *ast.ArrayType:
			isContainerLit = true
			childElidedTLS = isTLSConfigType(t.Elt, w.tlsBinding, scope)
		case *ast.MapType:
			isContainerLit = true
			childElidedTLS = isTLSConfigType(t.Value, w.tlsBinding, scope)
		}
		for _, elt := range e.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				w.walkExpr(elt, scope, childElidedTLS)
				continue
			}
			if !isContainerLit {
				if keyIdent, isIdent := kv.Key.(*ast.Ident); isIdent {
					startLine := w.fset.Position(kv.Pos()).Line
					endLine := w.fset.Position(kv.End()).Line
					exempt, exemptNote := exemptionInLineRange(w.lines, startLine, endLine)
					switch keyIdent.Name {
					case "MinVersion", "MinVer":
						inspectGoTLSVersionExpr(w.relPath, startLine, keyIdent.Name, kv.Value, w.tlsBinding, scope, true, exempt, exemptNote, w.isTest, w.fp, w.assets)
					case "MaxVersion":
						if isTLSCL {
							inspectGoTLSVersionExpr(w.relPath, startLine, keyIdent.Name, kv.Value, w.tlsBinding, scope, true, exempt, exemptNote, w.isTest, w.fp, w.assets)
						}
					case "CurvePreferences", "Groups":
						if isTLSCL && keyIdent.Name == "CurvePreferences" {
							*w.hasCurvePrefsField = true
						}
						inspectGoCurveSliceExpr(w.relPath, startLine, kv.Value, w.tlsBinding, scope, exempt, exemptNote, w.isTest, w.fp, w.assets)
					}
				}
			} else {
				w.walkExpr(kv.Key, scope, false)
			}
			w.walkExpr(kv.Value, scope, childElidedTLS)
		}
	case *ast.CallExpr:
		w.walkExpr(e.Fun, scope, false)
		for _, arg := range e.Args {
			w.walkExpr(arg, scope, false)
		}
	case *ast.UnaryExpr:
		w.walkExpr(e.X, scope, false)
	case *ast.BinaryExpr:
		w.walkExpr(e.X, scope, false)
		w.walkExpr(e.Y, scope, false)
	case *ast.ParenExpr:
		w.walkExpr(e.X, scope, false)
	case *ast.StarExpr:
		w.walkExpr(e.X, scope, false)
	case *ast.SelectorExpr:
		w.walkExpr(e.X, scope, false)
	case *ast.IndexExpr:
		w.walkExpr(e.X, scope, false)
		w.walkExpr(e.Index, scope, false)
	case *ast.IndexListExpr:
		w.walkExpr(e.X, scope, false)
		for _, idx := range e.Indices {
			w.walkExpr(idx, scope, false)
		}
	case *ast.SliceExpr:
		w.walkExpr(e.X, scope, false)
		w.walkExpr(e.Low, scope, false)
		w.walkExpr(e.High, scope, false)
		w.walkExpr(e.Max, scope, false)
	case *ast.TypeAssertExpr:
		w.walkExpr(e.X, scope, false)
	case *ast.KeyValueExpr:
		w.walkExpr(e.Key, scope, false)
		w.walkExpr(e.Value, scope, false)
	}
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
