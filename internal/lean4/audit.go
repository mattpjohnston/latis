package lean4

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"unicode"
)

type lakeTarget struct {
	kind   string // "lean_lib" or "lean_exe"
	name   string
	srcDir string
	roots  []string
}

type lakeProjectConfig struct {
	packageName string
	srcDir      string
	targets     []lakeTarget
	hasRequire  bool
}

type moduleAuditResult struct {
	allModules   []string
	fileModules  map[string]string
	moduleFiles  map[string]string
	rootModules  []string
	buildTargets []string
	unimported   []UnimportedModule
	errDetail    string
}

// ValidateModuleName verifies that name is a safe dot-separated Lean 4 module identifier
// free of whitespace, quotes, path traversal, comment delimiters, or injection characters.
func ValidateModuleName(name string) error {
	if name == "" || strings.TrimSpace(name) != name || !isSafeLeanQualifiedName(name) {
		return fmt.Errorf("invalid Lean module name %q", name)
	}
	return nil
}

func resolveActiveLakeConfig(proj *loadedProject) error {
	if proj.hasLakefileLean {
		cfg, err := parseLakefileLeanConfig("lakefile.lean", proj.rootLakeLeanBytes, false)
		if err != nil {
			return err
		}
		proj.lakeConfig = cfg
		// Still confine directory options on an inactive root lakefile.toml if present.
		if proj.hasLakefileTOML {
			if _, tomlErr := parseLakefileTOMLConfigFromStripped("lakefile.toml", proj.rootLakeTOMLStripped, true); tomlErr != nil {
				return tomlErr
			}
		}
		return nil
	}
	if proj.hasLakefileTOML {
		cfg, err := parseLakefileTOMLConfigFromStripped("lakefile.toml", proj.rootLakeTOMLStripped, false)
		if err != nil {
			return err
		}
		proj.lakeConfig = cfg
	}
	return nil
}

var lakeTopLevelKeywords = map[string]bool{
	"package":       true,
	"lean_lib":      true,
	"lean_exe":      true,
	"require":       true,
	"script":        true,
	"target":        true,
	"facet":         true,
	"input_file":    true,
	"input_dir":     true,
	"module_facet":  true,
	"package_facet": true,
	"library_facet": true,
	"extern_lib":    true,
	"import":        true,
	"open":          true,
	"def":           true,
	"theorem":       true,
	"lemma":         true,
	"axiom":         true,
	"structure":     true,
	"inductive":     true,
	"namespace":     true,
	"section":       true,
	"end":           true,
}

func isSafeLakeTargetArg(name string) bool {
	if name == "" || len(name) > 256 || strings.HasPrefix(name, "-") {
		return false
	}
	for _, r := range name {
		if r == 0 || unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func unquoteLeanStringToken(raw string) (string, bool) {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		inner := raw[1 : len(raw)-1]
		var b strings.Builder
		b.Grow(len(inner))
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				i++
				switch inner[i] {
				case '\\', '"', '\'':
					b.WriteByte(inner[i])
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				case 'r':
					b.WriteByte('\r')
				default:
					return "", false
				}
				continue
			}
			b.WriteByte(inner[i])
		}
		return b.String(), true
	}
	if strings.HasPrefix(raw, "r") {
		p := 1
		for p < len(raw) && raw[p] == '#' {
			p++
		}
		hashes := p - 1
		if p < len(raw) && raw[p] == '"' && len(raw) >= p+2+hashes && raw[len(raw)-1-hashes] == '"' {
			return raw[p+1 : len(raw)-1-hashes], true
		}
	}
	return "", false
}

func parseLakefileLeanConfig(relPath string, data []byte, dirsOnly bool) (lakeProjectConfig, error) {
	tokens, _, err := lexLean(data)
	if err != nil {
		return lakeProjectConfig{}, fmt.Errorf("parse %s targets: %w", relPath, err)
	}
	braceDepth := 0
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok.kind == tokPunct && tok.text == "{" {
			braceDepth++
			continue
		}
		if tok.kind == tokPunct && tok.text == "}" {
			if braceDepth > 0 {
				braceDepth--
			}
			continue
		}
		if tok.kind != tokIdent {
			continue
		}
		isAssign := i+1 < len(tokens) && tokens[i+1].kind == tokPunct && tokens[i+1].text == ":="
		isTyped := i+1 < len(tokens) && tokens[i+1].kind == tokPunct && tokens[i+1].text == ":"
		if braceDepth == 0 && !isAssign && !isTyped && i > 0 && tokens[i-1].kind == tokPunct && tokens[i-1].text == "." {
			continue
		}
		segs := splitCleanLeanSegments(tok.text)
		if len(segs) == 0 {
			continue
		}
		last := segs[len(segs)-1]
		if !isLakeDirConfigKey(last) {
			continue
		}
		if isAssign {
			nextIdx, _, dirErr := parseLakeLeanDirField(relPath, tokens, i, last)
			if dirErr != nil {
				return lakeProjectConfig{}, dirErr
			}
			i = nextIdx - 1
			continue
		}
		// Dotted reads such as `p.buildDir` or `ws.root.buildDir` lex as a single
		// multi-segment identifier; only allow them outside struct literals,
		// type annotations, and declaration heads.
		if len(segs) > 1 && braceDepth == 0 && !isTyped {
			prevDecl := false
			if i > 0 && tokens[i-1].kind == tokIdent && !tokens[i-1].isGuillemet {
				switch tokens[i-1].text {
				case "def", "abbrev", "opaque", "instance", "let", "letI", "let_fun", "theorem", "lemma":
					prevDecl = true
				}
			}
			if !prevDecl {
				continue
			}
		}
		return lakeProjectConfig{}, fmt.Errorf("unsupported %s expression in %s at line %d", last, relPath, tok.line)
	}

	var cfg lakeProjectConfig
	depth := 0
	for i := 0; i < len(tokens); {
		tok := tokens[i]
		if depth > 0 {
			if isOpenDelim(tok) {
				depth++
			} else if isCloseDelim(tok) {
				depth--
			}
			i++
			continue
		}
		if tok.kind == tokPunct && tok.text == "@" && i+1 < len(tokens) && tokens[i+1].kind == tokPunct && tokens[i+1].text == "[" {
			nextIdx, _, attrErr := scanBalancedAttribute(tokens, i+1)
			if attrErr != nil {
				return lakeProjectConfig{}, fmt.Errorf("parse %s attributes: %w", relPath, attrErr)
			}
			i = nextIdx
			continue
		}
		if tok.kind == tokIdent && !tok.isGuillemet && tok.text == "require" &&
			(i == 0 || tokens[i-1].kind != tokPunct || tokens[i-1].text != ".") {
			cfg.hasRequire = true
			i++
			continue
		}
		if tok.kind == tokIdent && !tok.isGuillemet &&
			(tok.text == "package" || tok.text == "lean_lib" || tok.text == "lean_exe") {
			kind := tok.text
			line := tok.line
			i++
			if i >= len(tokens) || tokens[i].kind != tokIdent {
				if dirsOnly {
					continue
				}
				return lakeProjectConfig{}, fmt.Errorf("expected target name after %s in %s at line %d", kind, relPath, line)
			}
			targetName := tokens[i].text
			if strings.HasPrefix(targetName, "«") && strings.HasSuffix(targetName, "»") {
				targetName = strings.TrimSuffix(strings.TrimPrefix(targetName, "«"), "»")
			}
			i++

			bodyEnd := len(tokens)
			clauseDepth := 0
			for j := i; j < len(tokens); j++ {
				t := tokens[j]
				if clauseDepth == 0 &&
					((t.kind == tokPunct && t.text == "@" && j+1 < len(tokens) && tokens[j+1].kind == tokPunct && tokens[j+1].text == "[") ||
						(t.kind == tokIdent && !t.isGuillemet && lakeTopLevelKeywords[t.text])) {
					bodyEnd = j
					break
				}
				if isOpenDelim(t) {
					clauseDepth++
				} else if isCloseDelim(t) && clauseDepth > 0 {
					clauseDepth--
				}
			}
			srcDir, roots, clauseErr := parseLakeLeanClauseFields(relPath, tokens[i:bodyEnd], kind, dirsOnly)
			if clauseErr != nil {
				return lakeProjectConfig{}, clauseErr
			}
			if !dirsOnly {
				switch kind {
				case "package":
					if cfg.packageName == "" {
						cfg.packageName = targetName
					}
					if srcDir != "" {
						cfg.srcDir = srcDir
					}
				case "lean_lib", "lean_exe":
					if len(roots) == 0 && targetName != "" {
						roots = []string{targetName}
					}
					cfg.targets = append(cfg.targets, lakeTarget{
						kind:   kind,
						name:   targetName,
						srcDir: srcDir,
						roots:  roots,
					})
				}
			}
			i = bodyEnd
			continue
		}
		if isOpenDelim(tok) {
			depth++
		}
		i++
	}
	return cfg, nil
}

func isLakeDirConfigKey(key string) bool {
	switch key {
	case "buildDir", "leanLibDir", "nativeLibDir", "irDir", "binDir", "packagesDir":
		return true
	default:
		return false
	}
}

func validateConfinedLakeDirOption(key, rawDir string) (string, error) {
	normDir, err := normalizeOptionalRelDir(rawDir)
	if err != nil {
		return "", err
	}
	if normDir == "" {
		return "", nil
	}
	for _, seg := range strings.Split(normDir, "/") {
		if seg == ".git" {
			return "", fmt.Errorf("%s %q must not reference a .git directory", key, rawDir)
		}
	}
	if key != "packagesDir" {
		if normDir == ".lake/packages" || strings.HasPrefix(normDir, ".lake/packages/") {
			return "", fmt.Errorf("%s %q must not point into .lake/packages", key, rawDir)
		}
		if key == "buildDir" && normDir == ".lake" {
			return "", fmt.Errorf("%s %q must not point directly to .lake root", key, rawDir)
		}
	}
	return normDir, nil
}

func parseLakeLeanDirField(relPath string, tokens []lexToken, idx int, fieldName string) (nextIdx int, normDir string, err error) {
	valStart := idx + 2
	if valStart >= len(tokens) || tokens[valStart].kind != tokString || !isLakeLeanFieldBoundary(tokens, valStart+1) {
		return 0, "", fmt.Errorf("unsupported dynamic %s expression in %s at line %d", fieldName, relPath, tokens[idx].line)
	}
	rawDir, ok := unquoteLeanStringToken(tokens[valStart].text)
	if !ok {
		return 0, "", fmt.Errorf("invalid %s string in %s at line %d", fieldName, relPath, tokens[valStart].line)
	}
	normDir, dirErr := validateConfinedLakeDirOption(fieldName, rawDir)
	if dirErr != nil {
		return 0, "", fmt.Errorf("invalid %s in %s: %w", fieldName, relPath, dirErr)
	}
	return valStart + 1, normDir, nil
}

func isLakeLeanFieldBoundary(clause []lexToken, nextIdx int) bool {
	if nextIdx >= len(clause) {
		return true
	}
	t := clause[nextIdx]
	if t.kind == tokPunct && (t.text == "," || t.text == "}" || t.text == ";" || t.text == ")") {
		return true
	}
	// Another `field := ...` assignment in a `where` layout block.
	if t.kind == tokIdent && nextIdx+1 < len(clause) && clause[nextIdx+1].kind == tokPunct && clause[nextIdx+1].text == ":=" {
		return true
	}
	if t.kind == tokIdent && !t.isGuillemet && (lakeTopLevelKeywords[t.text] || leanCommandStarters[t.text] || leanModifiers[t.text]) {
		return true
	}
	if t.kind == tokPunct && t.text == "@" && nextIdx+1 < len(clause) && clause[nextIdx+1].kind == tokPunct && clause[nextIdx+1].text == "[" {
		return true
	}
	return false
}

func parseLakeLeanClauseFields(relPath string, clause []lexToken, kind string, dirsOnly bool) (srcDir string, roots []string, err error) {
	depth := 0
	for i := 0; i < len(clause); i++ {
		t := clause[i]
		if isOpenDelim(t) {
			depth++
			continue
		}
		if isCloseDelim(t) {
			if depth > 0 {
				depth--
			}
			continue
		}
		// Match `field := ...` at top level of `where` (depth 0) or inside `{ ... }` (depth 1),
		// canonicalizing guillemet-quoted field identifiers such as `«roots»`, `«root»`, `«srcDir»`.
		if depth > 1 || t.kind != tokIdent ||
			i+1 >= len(clause) || clause[i+1].kind != tokPunct || clause[i+1].text != ":=" {
			continue
		}
		fieldName := t.text
		if t.isGuillemet {
			canon, ok := canonicalizeLeanModuleName(t.text)
			if !ok || strings.ContainsRune(canon, '.') {
				if !dirsOnly {
					return "", nil, fmt.Errorf("unsupported guillemet-quoted field %q in %s at line %d", t.text, relPath, t.line)
				}
				continue
			}
			fieldName = canon
		}
		valStart := i + 2
		switch fieldName {
		case "srcDir":
			nextIdx, normDir, dirErr := parseLakeLeanDirField(relPath, clause, i, "srcDir")
			if dirErr != nil {
				return "", nil, dirErr
			}
			srcDir = normDir
			i = nextIdx - 1
		case "root":
			if dirsOnly {
				continue
			}
			if kind != "lean_exe" {
				return "", nil, fmt.Errorf("unsupported root field on %s in %s at line %d (use roots on lean_lib)", kind, relPath, t.line)
			}
			mod, nextIdx, ok := parseLakeLeanLiteralName(clause, valStart)
			if !ok || !isLakeLeanFieldBoundary(clause, nextIdx) {
				return "", nil, fmt.Errorf("unsupported dynamic root expression in %s at line %d", relPath, t.line)
			}
			roots = []string{mod}
			i = nextIdx - 1
		case "roots":
			if dirsOnly {
				continue
			}
			if kind != "lean_lib" {
				return "", nil, fmt.Errorf("unsupported roots field on %s in %s at line %d (use root on lean_exe)", kind, relPath, t.line)
			}
			arrStart := valStart
			if arrStart < len(clause) && clause[arrStart].kind == tokPunct && clause[arrStart].text == "#" {
				arrStart++
			}
			if arrStart >= len(clause) || clause[arrStart].kind != tokPunct || clause[arrStart].text != "[" {
				return "", nil, fmt.Errorf("unsupported dynamic roots expression in %s at line %d", relPath, t.line)
			}
			var extracted []string
			nextIdx := arrStart + 1
			closed := false
			expectItem := true
			for nextIdx < len(clause) {
				tok := clause[nextIdx]
				if tok.kind == tokPunct && tok.text == "]" {
					nextIdx++
					closed = true
					break
				}
				if !expectItem {
					if tok.kind == tokPunct && tok.text == "," {
						expectItem = true
						nextIdx++
						continue
					}
					return "", nil, fmt.Errorf("unsupported expression in roots array in %s at line %d", relPath, tok.line)
				}
				mod, afterMod, ok := parseLakeLeanLiteralName(clause, nextIdx)
				if !ok {
					return "", nil, fmt.Errorf("unsupported dynamic entry in roots array in %s at line %d", relPath, tok.line)
				}
				extracted = append(extracted, mod)
				expectItem = false
				nextIdx = afterMod
			}
			if !closed {
				return "", nil, fmt.Errorf("unterminated roots array in %s starting at line %d", relPath, clause[arrStart].line)
			}
			if len(extracted) == 0 || !isLakeLeanFieldBoundary(clause, nextIdx) {
				return "", nil, fmt.Errorf("unsupported dynamic or empty roots expression in %s at line %d", relPath, t.line)
			}
			roots = extracted
			i = nextIdx - 1
		}
	}
	return srcDir, roots, nil
}

// parseLakeLeanLiteralName accepts only static backtick name literals (`Mod.Name)
// or static string literals ("Mod.Name"), rejecting dynamic variable identifiers.
func parseLakeLeanLiteralName(tokens []lexToken, idx int) (string, int, bool) {
	if idx >= len(tokens) {
		return "", idx, false
	}
	if tokens[idx].kind == tokPunct && tokens[idx].text == "`" && idx+1 < len(tokens) && tokens[idx+1].kind == tokIdent {
		if canon, ok := canonicalizeLeanModuleName(tokens[idx+1].text); ok {
			return canon, idx + 2, true
		}
		return "", idx, false
	}
	if tokens[idx].kind == tokString {
		s, ok := unquoteLeanStringToken(tokens[idx].text)
		if !ok {
			return "", idx, false
		}
		if canon, ok := canonicalizeLeanModuleName(strings.TrimSpace(s)); ok {
			return canon, idx + 1, true
		}
	}
	return "", idx, false
}

// scanTOMLQuoteStep advances one step through a TOML string literal or returns
// (i, quote, false) when s[i] is outside any string literal.
func scanTOMLQuoteStep(s string, i int, quote byte, multiline bool) (nextIdx int, nextQuote byte, nextML, consumed bool) {
	if quote != 0 {
		if multiline {
			if quote == '"' && s[i] == '\\' && i+1 < len(s) {
				return i + 2, quote, true, true
			}
			if s[i] == quote {
				qEnd, qCount := consumeTOMLMultilineQuoteRun(s, i, quote)
				if qCount >= 3 {
					return qEnd, 0, false, true
				}
				return qEnd, quote, true, true
			}
			return i + 1, quote, true, true
		}
		if quote == '"' && s[i] == '\\' && i+1 < len(s) {
			return i + 2, quote, false, true
		}
		if s[i] == quote {
			return i + 1, 0, false, true
		}
		return i + 1, quote, false, true
	}
	c := s[i]
	if c == '"' || c == '\'' {
		if i+2 < len(s) && s[i+1] == c && s[i+2] == c {
			return i + 3, c, true, true
		}
		return i + 1, c, false, true
	}
	return i, 0, false, false
}

// scanTOMLBalanced walks s outside quoted strings, tracking []/{} depth. When
// sep != 0 it returns top-level comma-separated segments; when stopAtClose is
// true it stops once depth returns to 0 and reports the closing byte index.
func scanTOMLBalanced(s string, sep byte, stopAtClose bool) (parts []string, closeIdx int) {
	depth := 0
	segStart := 0
	var inQuote byte
	var multiline bool
	for i := 0; i < len(s); {
		ni, nq, nml, consumed := scanTOMLQuoteStep(s, i, inQuote, multiline)
		inQuote, multiline = nq, nml
		if consumed {
			i = ni
			continue
		}
		c := s[i]
		switch c {
		case '[', '{':
			depth++
		case ']', '}':
			if depth > 0 {
				depth--
				if stopAtClose && depth == 0 {
					return parts, i
				}
			}
		default:
			if sep != 0 && c == sep && depth == 0 {
				parts = append(parts, s[segStart:i])
				segStart = i + 1
			}
		}
		i++
	}
	if sep != 0 && segStart < len(s) {
		parts = append(parts, s[segStart:])
	}
	return parts, -1
}

func unquoteTOMLKey(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if s[0] == '"' || s[0] == '\'' {
		return parseTOMLStringValue(s)
	}
	if strings.ContainsAny(s, " \t\"'[]=") {
		return "", false
	}
	return s, true
}

func splitTOMLDottedKey(raw string) ([]string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, false
	}
	var parts []string
	var quote byte
	var ml bool
	segStart := 0
	for i := 0; i < len(s); {
		ni, nq, nml, consumed := scanTOMLQuoteStep(s, i, quote, ml)
		quote, ml = nq, nml
		if consumed {
			i = ni
			continue
		}
		if s[i] == '.' {
			seg, ok := unquoteTOMLKey(s[segStart:i])
			if !ok {
				return nil, false
			}
			parts = append(parts, seg)
			segStart = i + 1
		}
		i++
	}
	if quote != 0 {
		return nil, false
	}
	seg, ok := unquoteTOMLKey(s[segStart:])
	if !ok {
		return nil, false
	}
	parts = append(parts, seg)
	return parts, true
}

const maxTOMLNestingDepth = 64

// readTOMLValueLines accumulates a TOML assignment value across multiline
// strings and []/{} delimiters until both quote state and bracket stack close,
// failing closed on EOF with unclosed strings/brackets, unmatched closers, or
// nesting exceeding maxTOMLNestingDepth.
func readTOMLValueLines(relPath string, lines []string, startIdx int, rawVal string) (val string, endIdx int, spannedLines bool, err error) {
	var buf strings.Builder
	var stack []byte
	var qState byte
	var mlState bool
	for idx := startIdx; ; idx++ {
		part := lines[idx]
		if idx == startIdx {
			part = strings.TrimSpace(rawVal)
			buf.WriteString(part)
		} else {
			buf.WriteByte('\n')
			buf.WriteString(part)
		}
		for i := 0; i < len(part); {
			ni, nq, nml, consumed := scanTOMLQuoteStep(part, i, qState, mlState)
			qState, mlState = nq, nml
			if consumed {
				i = ni
				continue
			}
			switch part[i] {
			case '[', '{':
				stack = append(stack, part[i])
				if len(stack) > maxTOMLNestingDepth {
					return "", idx, idx > startIdx, fmt.Errorf("TOML nesting depth exceeds limit of %d in %s at line %d", maxTOMLNestingDepth, relPath, idx+1)
				}
			case ']':
				if len(stack) == 0 || stack[len(stack)-1] != '[' {
					return "", idx, idx > startIdx, fmt.Errorf("unmatched closing delimiter in %s at line %d", relPath, idx+1)
				}
				stack = stack[:len(stack)-1]
			case '}':
				if len(stack) == 0 || stack[len(stack)-1] != '{' {
					return "", idx, idx > startIdx, fmt.Errorf("unmatched closing delimiter in %s at line %d", relPath, idx+1)
				}
				stack = stack[:len(stack)-1]
			}
			i++
		}
		if qState != 0 && !mlState {
			return "", idx, idx > startIdx, fmt.Errorf("unterminated string in %s at line %d", relPath, idx+1)
		}
		if len(stack) == 0 && qState == 0 {
			return buf.String(), idx, idx > startIdx, nil
		}
		if idx+1 >= len(lines) {
			return "", idx, idx > startIdx, fmt.Errorf("unterminated multiline value or delimiter in %s starting at line %d", relPath, startIdx+1)
		}
	}
}

// walkTOMLInlineTables walks every { ... } inline table inside val (outside
// quoted strings, recursively), invoking visit on each key=value pair and
// failing closed on any unclosed, malformed, or overly nested inline table.
func walkTOMLInlineTables(relPath, val string, lineNo, depth int, visit func(rawK, rawV string) error) error {
	if depth > maxTOMLNestingDepth {
		return fmt.Errorf("TOML inline table nesting depth exceeds limit of %d in %s at line %d", maxTOMLNestingDepth, relPath, lineNo)
	}
	var quote byte
	var ml bool
	for i := 0; i < len(val); {
		ni, nq, nml, consumed := scanTOMLQuoteStep(val, i, quote, ml)
		quote, ml = nq, nml
		if consumed {
			i = ni
			continue
		}
		if val[i] == '{' {
			_, closeIdx := scanTOMLBalanced(val[i:], 0, true)
			if closeIdx < 0 {
				return fmt.Errorf("unterminated inline table in %s at line %d", relPath, lineNo)
			}
			inner := val[i+1 : i+closeIdx]
			pairs, _ := scanTOMLBalanced(inner, ',', false)
			for _, pair := range pairs {
				trimmedPair := strings.TrimSpace(pair)
				if trimmedPair == "" {
					continue
				}
				rawK, rawV, hasEq := splitTOMLKeyValue(trimmedPair)
				if !hasEq {
					return fmt.Errorf("malformed inline table entry in %s at line %d", relPath, lineNo)
				}
				trimmedV := strings.TrimSpace(rawV)
				if err := visit(rawK, trimmedV); err != nil {
					return err
				}
				if err := walkTOMLInlineTables(relPath, trimmedV, lineNo, depth+1, visit); err != nil {
					return err
				}
			}
			i += closeIdx + 1
			continue
		}
		i++
	}
	if quote != 0 {
		return fmt.Errorf("unterminated string in %s at line %d", relPath, lineNo)
	}
	return nil
}

func parseLakefileTOMLConfigFromStripped(relPath, stripped string, dirsOnly bool) (lakeProjectConfig, error) {
	var cfg lakeProjectConfig
	section := "" // "", "lean_lib", "lean_exe", or "other"
	curTargetIdx := -1
	lines := strings.Split(stripped, "\n")

	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" {
			continue
		}
		lineNo := i + 1
		if strings.HasPrefix(trimmed, "[[") && strings.HasSuffix(trimmed, "]]") {
			hdr, ok := unquoteTOMLKey(trimmed[2 : len(trimmed)-2])
			if !ok {
				section = "other"
				curTargetIdx = -1
				continue
			}
			switch hdr {
			case "lean_lib", "lean_exe":
				section = hdr
				cfg.targets = append(cfg.targets, lakeTarget{kind: hdr})
				curTargetIdx = len(cfg.targets) - 1
			case "require":
				cfg.hasRequire = true
				section = "other"
				curTargetIdx = -1
			default:
				section = "other"
				curTargetIdx = -1
			}
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			hdr, ok := unquoteTOMLKey(trimmed[1 : len(trimmed)-1])
			if !dirsOnly && ok && (hdr == "lean_lib" || hdr == "lean_exe") {
				return lakeProjectConfig{}, fmt.Errorf("unsupported non-array [%s] table in %s", hdr, relPath)
			}
			if ok && hdr == "require" {
				cfg.hasRequire = true
			}
			section = "other"
			curTargetIdx = -1
			continue
		}

		rawKey, rawVal, hasEq := splitTOMLKeyValue(trimmed)
		if !hasEq {
			return lakeProjectConfig{}, fmt.Errorf("malformed TOML line in %s at line %d", relPath, lineNo)
		}
		keySegs, keyOK := splitTOMLDottedKey(rawKey)
		if !keyOK || len(keySegs) == 0 {
			return lakeProjectConfig{}, fmt.Errorf("malformed TOML key %q in %s at line %d", rawKey, relPath, lineNo)
		}
		key := keySegs[len(keySegs)-1]
		isSingleKey := len(keySegs) == 1

		val, endIdx, spannedLines, valErr := readTOMLValueLines(relPath, lines, i, rawVal)
		if valErr != nil {
			return lakeProjectConfig{}, valErr
		}
		i = endIdx

		if spannedLines && (isLakeDirConfigKey(key) || key == "srcDir" ||
			(!dirsOnly && isSingleKey && (key == "name" || key == "root"))) {
			return lakeProjectConfig{}, fmt.Errorf("unsupported multiline value for %q in %s", key, relPath)
		}

		// Always validate directory keys inside any inline table across all keys/sections (including dirsOnly).
		if inlineErr := walkTOMLInlineTables(relPath, val, lineNo, 0, func(rawK, rawV string) error {
			kSegs, kOK := splitTOMLDottedKey(rawK)
			if !kOK || len(kSegs) == 0 {
				return fmt.Errorf("malformed inline table key %q in %s at line %d", rawK, relPath, lineNo)
			}
			k := kSegs[len(kSegs)-1]
			if isLakeDirConfigKey(k) || k == "srcDir" {
				if _, dirErr := validateTOMLDirField(relPath, "lakefile", k, rawV); dirErr != nil {
					return dirErr
				}
			}
			return nil
		}); inlineErr != nil {
			return lakeProjectConfig{}, inlineErr
		}

		if !isSingleKey {
			if isLakeDirConfigKey(key) || key == "srcDir" {
				if _, dirErr := validateTOMLDirField(relPath, "lakefile", key, val); dirErr != nil {
					return lakeProjectConfig{}, dirErr
				}
			}
			continue
		}

		switch section {
		case "":
			switch key {
			case "name":
				if dirsOnly {
					continue
				}
				s, ok := parseTOMLStringValue(val)
				if !ok {
					return lakeProjectConfig{}, fmt.Errorf("invalid package name in %s", relPath)
				}
				cfg.packageName = s
			case "srcDir":
				normDir, dirErr := validateTOMLDirField(relPath, "package", key, val)
				if dirErr != nil {
					return lakeProjectConfig{}, dirErr
				}
				cfg.srcDir = normDir
			case "buildDir", "leanLibDir", "nativeLibDir", "irDir", "binDir", "packagesDir":
				if _, dirErr := validateTOMLDirField(relPath, "package", key, val); dirErr != nil {
					return lakeProjectConfig{}, dirErr
				}
			case "require":
				trimmedArr := strings.TrimSpace(val)
				if strings.HasPrefix(trimmedArr, "[") && strings.HasSuffix(trimmedArr, "]") &&
					strings.TrimSpace(trimmedArr[1:len(trimmedArr)-1]) != "" {
					cfg.hasRequire = true
				}
			case "lean_lib", "lean_exe":
				if dirsOnly {
					continue
				}
				trimmedArr := strings.TrimSpace(val)
				if !strings.HasPrefix(trimmedArr, "[") || !strings.HasSuffix(trimmedArr, "]") {
					return lakeProjectConfig{}, fmt.Errorf("invalid inline %s declaration in %s", key, relPath)
				}
				innerArr := strings.TrimSpace(trimmedArr[1 : len(trimmedArr)-1])
				if innerArr == "" {
					return lakeProjectConfig{}, fmt.Errorf("empty inline %s array in %s", key, relPath)
				}
				items, _ := scanTOMLBalanced(innerArr, ',', false)
				for _, rawItem := range items {
					item := strings.TrimSpace(rawItem)
					if item == "" {
						continue
					}
					if !strings.HasPrefix(item, "{") || !strings.HasSuffix(item, "}") {
						return lakeProjectConfig{}, fmt.Errorf("unsupported non-table entry in inline %s array in %s", key, relPath)
					}
					_, closeIdx := scanTOMLBalanced(item, 0, true)
					if closeIdx != len(item)-1 {
						return lakeProjectConfig{}, fmt.Errorf("malformed inline table in %s array in %s", key, relPath)
					}
					t := lakeTarget{kind: key}
					pairs, _ := scanTOMLBalanced(item[1:closeIdx], ',', false)
					for _, pair := range pairs {
						rawK, rawV, hasPairEq := splitTOMLKeyValue(strings.TrimSpace(pair))
						if !hasPairEq {
							continue
						}
						kSegs, kOK := splitTOMLDottedKey(rawK)
						if !kOK || len(kSegs) == 0 {
							continue
						}
						if len(kSegs) > 1 {
							continue
						}
						if err := applyTOMLTargetField(relPath, &t, kSegs[0], strings.TrimSpace(rawV), false); err != nil {
							return lakeProjectConfig{}, err
						}
					}
					if t.name == "" && len(t.roots) == 0 {
						return lakeProjectConfig{}, fmt.Errorf("inline %s table missing name/roots in %s", key, relPath)
					}
					cfg.targets = append(cfg.targets, t)
				}
			}
		case "lean_lib", "lean_exe":
			if curTargetIdx < 0 {
				continue
			}
			if applyErr := applyTOMLTargetField(relPath, &cfg.targets[curTargetIdx], key, val, dirsOnly); applyErr != nil {
				return lakeProjectConfig{}, applyErr
			}
		default:
			if isLakeDirConfigKey(key) || key == "srcDir" {
				if _, dirErr := validateTOMLDirField(relPath, "lakefile", key, val); dirErr != nil {
					return lakeProjectConfig{}, dirErr
				}
			}
		}
	}

	for i := range cfg.targets {
		if len(cfg.targets[i].roots) == 0 && cfg.targets[i].name != "" {
			cfg.targets[i].roots = []string{cfg.targets[i].name}
		}
	}
	return cfg, nil
}

func splitTOMLKeyValue(line string) (key, val string, ok bool) {
	var quote byte
	var ml bool
	for i := 0; i < len(line); {
		ni, nq, nml, consumed := scanTOMLQuoteStep(line, i, quote, ml)
		quote, ml = nq, nml
		if consumed {
			i = ni
			continue
		}
		if line[i] == '=' {
			return line[:i], line[i+1:], true
		}
		i++
	}
	return "", "", false
}

func validateTOMLDirField(relPath, scope, key, val string) (string, error) {
	s, ok := parseTOMLStringValue(val)
	if !ok {
		return "", fmt.Errorf("invalid %s %s in %s", scope, key, relPath)
	}
	normDir, dirErr := validateConfinedLakeDirOption(key, s)
	if dirErr != nil {
		return "", fmt.Errorf("invalid %s in %s: %w", key, relPath, dirErr)
	}
	return normDir, nil
}

func applyTOMLTargetField(relPath string, target *lakeTarget, key, val string, dirsOnly bool) error {
	switch key {
	case "name":
		if dirsOnly {
			return nil
		}
		s, ok := parseTOMLStringValue(val)
		if !ok || s == "" {
			return fmt.Errorf("invalid %s name in %s", target.kind, relPath)
		}
		target.name = s
	case "srcDir":
		normDir, dirErr := validateTOMLDirField(relPath, target.kind, key, val)
		if dirErr != nil {
			return dirErr
		}
		target.srcDir = normDir
	case "buildDir", "leanLibDir", "nativeLibDir", "irDir", "binDir", "packagesDir":
		if _, dirErr := validateTOMLDirField(relPath, target.kind, key, val); dirErr != nil {
			return dirErr
		}
	case "root":
		if dirsOnly {
			return nil
		}
		if target.kind != "lean_exe" {
			return fmt.Errorf("unsupported root field on %s in %s (use roots on lean_lib)", target.kind, relPath)
		}
		s, ok := parseTOMLStringValue(val)
		if !ok || strings.TrimSpace(s) == "" {
			return fmt.Errorf("invalid lean_exe root value in %s", relPath)
		}
		target.roots = []string{strings.TrimSpace(s)}
	case "roots":
		if dirsOnly {
			return nil
		}
		if target.kind != "lean_lib" {
			return fmt.Errorf("unsupported roots field on %s in %s (use root on lean_exe)", target.kind, relPath)
		}
		s := strings.TrimSpace(val)
		if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
			return fmt.Errorf("invalid or empty lean_lib roots array in %s", relPath)
		}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		var arr []string
		if inner != "" {
			parts, _ := scanTOMLBalanced(inner, ',', false)
			for _, item := range parts {
				item = strings.TrimSpace(item)
				if item == "" {
					continue
				}
				v, ok := parseTOMLStringValue(item)
				if !ok {
					return fmt.Errorf("invalid or empty lean_lib roots array in %s", relPath)
				}
				arr = append(arr, v)
			}
		}
		if len(arr) == 0 {
			return fmt.Errorf("invalid or empty lean_lib roots array in %s", relPath)
		}
		target.roots = arr
	}
	return nil
}

func parseTOMLStringValue(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, `"""`) || strings.HasPrefix(s, `'''`) {
		return "", false
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		inner := s[1 : len(s)-1]
		if strings.ContainsAny(inner, "'\r\n") {
			return "", false
		}
		return inner, true
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		inner := s[1 : len(s)-1]
		var b strings.Builder
		b.Grow(len(inner))
		for i := 0; i < len(inner); i++ {
			c := inner[i]
			if c == '"' || c == '\n' || c == '\r' {
				return "", false
			}
			if c == '\\' {
				if i+1 >= len(inner) {
					return "", false
				}
				i++
				switch inner[i] {
				case '\\', '"', '\'':
					b.WriteByte(inner[i])
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				case 'r':
					b.WriteByte('\r')
				default:
					return "", false
				}
				continue
			}
			b.WriteByte(c)
		}
		return b.String(), true
	}
	return "", false
}

func isReservedToolchainRoot(seg string) bool {
	return strings.EqualFold(seg, "Lean") ||
		strings.EqualFold(seg, "Init") ||
		strings.EqualFold(seg, "Std") ||
		strings.EqualFold(seg, "Lake")
}

func checkDirForReservedToolchainShadow(dir string, allowLeanSubdir bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("inspect lake build directory %q: %w", dir, err)
	}
	for _, e := range entries {
		name := e.Name()
		if allowLeanSubdir && e.IsDir() && e.Type()&os.ModeSymlink == 0 && name == "lean" {
			// Lake places Lean 4.15+ .olean outputs under .lake/build/lib/lean/,
			// which is inspected directly in the next pass with allowLeanSubdir=false.
			continue
		}
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			if isReservedToolchainRoot(name) {
				return fmt.Errorf("lake build artifact %q shadows reserved Lean toolchain namespace %q", filepath.Join(dir, name), name)
			}
			if e.IsDir() {
				continue
			}
		}
		for _, suffix := range []string{".olean.private", ".olean.server", ".olean"} {
			if base, ok := strings.CutSuffix(name, suffix); ok {
				if isReservedToolchainRoot(base) {
					return fmt.Errorf("lake build artifact %q shadows reserved Lean toolchain namespace %q", filepath.Join(dir, name), base)
				}
				break
			}
		}
	}
	return nil
}

// checkLakeToolchainShadowing inspects direct entries of Lake's default build and
// package output directories for artifacts that would shadow the Lean toolchain
// namespaces (Lean, Init, Std, Lake) ahead of the toolchain on LEAN_PATH.
func checkLakeToolchainShadowing(workDir string) error {
	roots := []string{workDir}
	pkgRoot := filepath.Join(workDir, ".lake", "packages")
	pkgs, err := os.ReadDir(pkgRoot)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect lake packages directory %q: %w", pkgRoot, err)
	}
	for _, pkg := range pkgs {
		if pkg.IsDir() || pkg.Type()&os.ModeSymlink != 0 {
			roots = append(roots, filepath.Join(pkgRoot, pkg.Name()))
		}
	}
	for _, base := range roots {
		if err := checkDirForReservedToolchainShadow(filepath.Join(base, ".lake", "build", "lib"), true); err != nil {
			return err
		}
		if err := checkDirForReservedToolchainShadow(filepath.Join(base, ".lake", "build", "lib", "lean"), false); err != nil {
			return err
		}
	}
	return nil
}

func resolveEvalOrAbs(baseDir, raw string) (string, error) {
	p := raw
	if !filepath.IsAbs(p) && baseDir != "" {
		p = filepath.Join(baseDir, p)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if eval, evalErr := filepath.EvalSymlinks(abs); evalErr == nil {
		return filepath.Clean(eval), nil
	}
	return filepath.Clean(abs), nil
}

func isSharedLibraryFile(name string) bool {
	base := strings.ToLower(path.Base(filepath.ToSlash(name)))
	if base == "" || base == "." || base == "/" || strings.HasSuffix(base, ".lean") {
		return false
	}
	if strings.HasSuffix(base, ".so") || strings.HasSuffix(base, ".dylib") || strings.HasSuffix(base, ".dll") {
		return true
	}
	if _, after, ok := strings.Cut(base, ".so."); ok && after != "" {
		return true
	}
	if _, after, ok := strings.Cut(base, ".dylib."); ok && after != "" {
		return true
	}
	return false
}

func isForbiddenLeanBuildArtifact(name string) bool {
	if isSharedLibraryFile(name) {
		return true
	}
	base := strings.ToLower(path.Base(filepath.ToSlash(name)))
	if base == "" || base == "." || base == "/" || strings.HasSuffix(base, ".lean") {
		return false
	}
	for _, suffix := range []string{
		".olean", ".ilean",
		".ir", ".ir.sig", ".ir.hash", ".ir.trace",
		".trace", ".hash", ".ltar",
		".o", ".a", ".bc",
	} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	if _, after, ok := strings.Cut(base, ".olean."); ok && after != "" {
		return true
	}
	if _, after, ok := strings.Cut(base, ".ilean."); ok && after != "" {
		return true
	}
	return false
}

// isLakeConfigCacheRelPath matches only Lake's compiled lakefile.lean config
// cache files (.lake/lakefile.olean{,.trace,.hash,.lock} on Lean 4.14 and
// .lake/config/<pkg-or-slot>/lakefile.olean{,.trace,.hash,.lock} on Lean 4.25+).
// Case B unconditionally passes -R (--reconfigure) to every lake invocation so
// Lake ignores and re-elaborates these cached files from lakefile.lean.
func isLakeConfigCacheRelPath(rel string) bool {
	after, ok := strings.CutPrefix(rel, ".lake/")
	if !ok {
		return false
	}
	base := after
	if cfgRest, isCfg := strings.CutPrefix(after, "config/"); isCfg {
		slot, rest, hasSlash := strings.Cut(cfgRest, "/")
		if !hasSlash || slot == "" || slot == "." || slot == ".." || hasControlRune(slot) || strings.ContainsAny(slot, `/\`) {
			return false
		}
		base = rest
	}
	switch base {
	case "lakefile.olean", "lakefile.olean.trace", "lakefile.olean.hash", "lakefile.olean.lock":
		return true
	default:
		return false
	}
}

func hasNonEmptyLakePackages(workDir string) (bool, error) {
	root, err := openConfinedRoot(workDir)
	if err != nil {
		return false, err
	}
	defer func() { _ = root.Close() }()

	lakeInfo, err := root.Lstat(".lake")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat .lake in %q: %w", workDir, err)
	}
	if lakeInfo.Mode()&os.ModeSymlink != 0 {
		return false, errors.New("symlink \".lake\" is rejected inside lean project root")
	}
	if !lakeInfo.IsDir() {
		return false, nil
	}

	lakeRoot, err := openConfinedSubdir(root, ".lake", ".lake", lakeInfo)
	if err != nil {
		return false, err
	}
	defer func() { _ = lakeRoot.Close() }()

	pkgInfo, err := lakeRoot.Lstat("packages")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat .lake/packages in %q: %w", workDir, err)
	}
	if pkgInfo.Mode()&os.ModeSymlink != 0 {
		return false, errors.New("symlink \".lake/packages\" is rejected inside lean project root")
	}
	if !pkgInfo.IsDir() {
		return false, nil
	}

	pkgDir, err := lakeRoot.Open("packages")
	if err != nil {
		return false, fmt.Errorf("open .lake/packages in %q: %w", workDir, err)
	}
	entries, readErr := pkgDir.ReadDir(1)
	closeErr := pkgDir.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return false, fmt.Errorf("read .lake/packages in %q: %w", workDir, readErr)
	}
	if closeErr != nil {
		return false, fmt.Errorf("close .lake/packages in %q: %w", workDir, closeErr)
	}
	return len(entries) > 0, nil
}

// checkWorkDirPreBuildClean walks workDir via a confined os.Root (skipping .git)
// before running `lake -R build` in a workspace with external dependencies:
//   - rejects any shared library anywhere inside workDir (including .lake/ and .lake/packages/)
//   - rejects any forbidden Lean build artifact anywhere outside .lake/packages/
//     except Lake's compiled lakefile config cache (which lake -R re-elaborates)
//   - rejects symlinks outside .lake/packages/ so pre-planted outputs cannot be hidden behind a link.
func checkWorkDirPreBuildClean(workDir string) error {
	root, err := openConfinedRoot(workDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return walkConfinedArtifacts(root, "", true, false)
}

func walkConfinedArtifacts(cur *os.Root, relPrefix string, checkBuildArtifacts, inLakePackages bool) error {
	entries, err := readSortedRootDir(cur, relPrefix)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if relPrefix == "" && name == ".git" {
			continue
		}
		rel := name
		if relPrefix != "" {
			rel = relPrefix + "/" + name
		}
		info, statErr := cur.Lstat(name)
		if statErr != nil {
			return fmt.Errorf("stat %q: %w", rel, statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if isSharedLibraryFile(name) {
				return fmt.Errorf("shared library %q is forbidden inside lean project", rel)
			}
			if checkBuildArtifacts && !inLakePackages {
				return fmt.Errorf("symlink %q is forbidden in lean workspace before build (remove symlinked output before rerunning)", rel)
			}
			continue
		}
		if info.IsDir() {
			sub, subErr := openConfinedSubdir(cur, name, rel, info)
			if subErr != nil {
				return subErr
			}
			nextInPackages := inLakePackages || rel == ".lake/packages"
			walkErr := walkConfinedArtifacts(sub, rel, checkBuildArtifacts, nextInPackages)
			_ = sub.Close()
			if walkErr != nil {
				return walkErr
			}
			continue
		}
		if isSharedLibraryFile(name) {
			return fmt.Errorf("shared library %q is forbidden inside lean project", rel)
		}
		if checkBuildArtifacts && !inLakePackages && isForbiddenLeanBuildArtifact(name) && !isLakeConfigCacheRelPath(rel) {
			return fmt.Errorf("pre-existing Lean build artifact %q is forbidden in lean workspace before build (remove stale build artifacts such as .lake/build or buildDir before rerunning)", rel)
		}
	}
	return nil
}

func resolveDisallowedDirs(dirs ...string) ([]string, error) {
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		if d == "" {
			continue
		}
		resolved, err := resolveEvalOrAbs("", d)
		if err != nil {
			return nil, fmt.Errorf("resolve project directory %q: %w", d, err)
		}
		if !slices.Contains(out, resolved) {
			out = append(out, resolved)
		}
	}
	return out, nil
}

func isInsideAnyDir(target string, bases []string) bool {
	for _, base := range bases {
		if isPathInsideDir(base, target) {
			return true
		}
	}
	return false
}

func isPathInsideDir(resolvedBase, resolvedTarget string) bool {
	rel, err := filepath.Rel(resolvedBase, resolvedTarget)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func isValidEnvKey(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if !isLetter && (i == 0 || !isDigit) {
			return false
		}
	}
	return true
}

// scrubbedLeanEnv clones os.Environ() with all dynamic-linker (LD_*, DYLD_*)
// and Lean search-path (LEAN_PATH, LEAN_SYSROOT, LEAN_SRC_PATH) variables
// stripped (along with any inherited non-POSIX/control-char shell entries),
// then appends LEAN_PATH and LEAN_SYSROOT only when non-empty.
func scrubbedLeanEnv(leanPath, sysroot string) []string {
	orig := os.Environ()
	env := make([]string, 0, len(orig)+2)
	for _, kv := range orig {
		key, val, hasEq := strings.Cut(kv, "=")
		if !hasEq || !isValidEnvKey(key) || hasControlRune(val) {
			continue
		}
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_") ||
			upper == "LEAN_PATH" || upper == "LEAN_SYSROOT" || upper == "LEAN_SRC_PATH" {
			continue
		}
		env = append(env, kv)
	}
	if leanPath != "" {
		env = append(env, "LEAN_PATH="+leanPath)
	}
	if sysroot != "" {
		env = append(env, "LEAN_SYSROOT="+sysroot)
	}
	return env
}

// resolveTrustedLeanPath resolves an absolute path to the trusted lean
// executable: (1) sibling lean next to filepath.EvalSymlinks(lakePath),
// (2) sibling lean next to lakePath, (3) fallback to lookPath("lean").
// It returns unavailable=true when no lean executable can be found, and an
// error with unavailable=false when the resolved path lies inside execDir or
// origWorkDir.
func resolveTrustedLeanPath(
	execDir, origWorkDir, lakePath string,
	lookPath func(string) (string, error),
) (leanPath string, unavailable bool, err error) {
	disallowedDirs, err := resolveDisallowedDirs(execDir, origWorkDir)
	if err != nil {
		return "", false, err
	}
	leanExe := "lean"
	if runtime.GOOS == "windows" {
		leanExe = "lean.exe"
	}

	var candidates []string
	if evalLake, evalErr := filepath.EvalSymlinks(lakePath); evalErr == nil && evalLake != "" {
		candidates = append(candidates, filepath.Join(filepath.Dir(evalLake), leanExe))
	}
	candidates = append(candidates, filepath.Join(filepath.Dir(lakePath), leanExe))

	candidate := ""
	for _, c := range candidates {
		if fi, statErr := os.Stat(c); statErr == nil && !fi.IsDir() {
			candidate = c
			break
		}
	}
	if candidate == "" {
		if lookPath == nil {
			return "", true, errors.New("lean executable not found in PATH")
		}
		found, lookErr := lookPath("lean")
		if lookErr != nil || strings.TrimSpace(found) == "" {
			return "", true, errors.New("lean executable not found in PATH")
		}
		candidate = found
	}

	absPath, err := filepath.Abs(candidate)
	if err != nil {
		return "", false, fmt.Errorf("resolve lean executable path %q: %w", candidate, err)
	}
	fi, err := os.Stat(absPath)
	if err != nil || fi.IsDir() {
		return "", true, fmt.Errorf("lean executable %q is not an accessible file", absPath)
	}
	resolvedTool, err := resolveEvalOrAbs("", absPath)
	if err != nil {
		return "", false, fmt.Errorf("resolve lean executable symlinks %q: %w", absPath, err)
	}
	if isInsideAnyDir(filepath.Clean(absPath), disallowedDirs) || isInsideAnyDir(resolvedTool, disallowedDirs) {
		return "", false, fmt.Errorf("refusing to execute lean inside project directory (%q)", absPath)
	}
	return absPath, false, nil
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// parseRawLakeEnvDump parses raw zero-arg `lake env` stdout without running
// normalizeOutput. It strips at most one trailing '\n', fails closed on any
// '\r', control character, blank line, malformed non-KEY=VALUE line, or
// duplicate key, and verifies optional LEAN_SYSROOT resolves outside both
// execDir and origWorkDir.
func parseRawLakeEnvDump(execDir, origWorkDir, rawStdout string) (leanPath, leanSysroot string, err error) {
	raw := strings.TrimSuffix(rawStdout, "\n")
	if raw == "" {
		return "", "", errors.New("lake env produced empty output")
	}
	lines := strings.Split(raw, "\n")
	seen := make(map[string]bool, len(lines))
	for _, line := range lines {
		if line == "" {
			return "", "", errors.New("lake env output contains empty line")
		}
		if hasControlRune(line) {
			return "", "", errors.New("lake env output contains control characters")
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 || !isValidEnvKey(line[:eq]) {
			return "", "", fmt.Errorf("lake env output contains malformed or multiline entry %q", line)
		}
		key := line[:eq]
		if seen[key] {
			return "", "", fmt.Errorf("lake env output contains duplicate environment key %q", key)
		}
		seen[key] = true
		switch key {
		case "LEAN_PATH":
			leanPath = line[eq+1:]
		case "LEAN_SYSROOT":
			leanSysroot = line[eq+1:]
		}
	}
	if leanSysroot != "" {
		resolvedExecDir, err := resolveEvalOrAbs("", execDir)
		if err != nil {
			return "", "", fmt.Errorf("resolve project directory %q: %w", execDir, err)
		}
		disallowedDirs, err := resolveDisallowedDirs(execDir, origWorkDir)
		if err != nil {
			return "", "", err
		}
		resolvedSysroot, err := resolveEvalOrAbs(resolvedExecDir, leanSysroot)
		if err != nil {
			return "", "", fmt.Errorf("resolve LEAN_SYSROOT %q: %w", leanSysroot, err)
		}
		if isInsideAnyDir(resolvedSysroot, disallowedDirs) {
			return "", "", fmt.Errorf("lake env LEAN_SYSROOT %q resolves inside project directory", leanSysroot)
		}
	}
	return leanPath, leanSysroot, nil
}

// checkLakeRuntimeLeanPath audits raw LEAN_PATH from `lake env` against the
// verified toolchain library directory from direct `<trusted-lean> --print-libdir`.
// Relative LEAN_PATH entries are concatenated onto resolvedExecDir without
// filepath.Clean/Join so the OS kernel traverses symlink/.. segments identically
// to Lean, the final non-empty LEAN_PATH entry must os.SameFile-match the
// toolchain libdir, and when requireInsideExecDir is true every non-toolchain
// entry must resolve strictly inside execDir.
func checkLakeRuntimeLeanPath(execDir, origWorkDir, rawLeanPath, libdirStdout string, requireInsideExecDir bool) error {
	var libdirLines []string
	for _, line := range strings.Split(normalizeOutput(libdirStdout), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			libdirLines = append(libdirLines, trimmed)
		}
	}
	if len(libdirLines) != 1 {
		return fmt.Errorf("lean --print-libdir returned %d non-empty lines (want 1)", len(libdirLines))
	}
	resolvedExecDir, err := resolveEvalOrAbs("", execDir)
	if err != nil {
		return fmt.Errorf("resolve project directory %q: %w", execDir, err)
	}
	disallowedDirs, err := resolveDisallowedDirs(execDir, origWorkDir)
	if err != nil {
		return err
	}
	resolvedLibDir, err := resolveEvalOrAbs(resolvedExecDir, libdirLines[0])
	if err != nil {
		return fmt.Errorf("resolve lean --print-libdir %q: %w", libdirLines[0], err)
	}
	toolchainInfo, err := os.Stat(resolvedLibDir)
	if err != nil || !toolchainInfo.IsDir() {
		return fmt.Errorf("lean --print-libdir %q is not an accessible directory", libdirLines[0])
	}
	if isInsideAnyDir(resolvedLibDir, disallowedDirs) {
		return fmt.Errorf("lean --print-libdir %q resolves inside project directory", libdirLines[0])
	}

	if rawLeanPath == "" {
		return errors.New("lake env reported empty LEAN_PATH")
	}
	if hasControlRune(rawLeanPath) {
		return errors.New("lake env LEAN_PATH contains control characters or newlines")
	}

	var entries []string
	for _, rawDir := range filepath.SplitList(rawLeanPath) {
		if rawDir != "" {
			entries = append(entries, rawDir)
		}
	}
	if len(entries) == 0 {
		return errors.New("lake env reported no non-empty LEAN_PATH entries")
	}

	lastRaw := entries[len(entries)-1]
	lastDir := lastRaw
	if !filepath.IsAbs(lastDir) {
		lastDir = resolvedExecDir + string(os.PathSeparator) + lastRaw
	}
	lastFI, lastErr := os.Stat(lastDir)
	if lastErr != nil || !os.SameFile(lastFI, toolchainInfo) {
		return fmt.Errorf("lake env LEAN_PATH final entry %q does not match lean --print-libdir %q", lastRaw, libdirLines[0])
	}

	for _, rawDir := range entries {
		dir := rawDir
		if !filepath.IsAbs(dir) {
			dir = resolvedExecDir + string(os.PathSeparator) + rawDir
		}
		fi, statErr := os.Stat(dir)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				if requireInsideExecDir {
					resolvedEntry, resErr := resolveEvalOrAbs(resolvedExecDir, dir)
					if resErr != nil {
						return fmt.Errorf("resolve LEAN_PATH entry %q: %w", rawDir, resErr)
					}
					if !isPathInsideDir(resolvedExecDir, resolvedEntry) {
						return fmt.Errorf("lake env LEAN_PATH entry %q resolves outside isolated build snapshot", rawDir)
					}
				}
				continue
			}
			return fmt.Errorf("inspect LEAN_PATH entry %q: %w", rawDir, statErr)
		}
		if os.SameFile(fi, toolchainInfo) {
			continue
		}
		if requireInsideExecDir {
			resolvedEntry, resErr := resolveEvalOrAbs("", dir)
			if resErr != nil {
				return fmt.Errorf("resolve LEAN_PATH entry %q: %w", rawDir, resErr)
			}
			if !isPathInsideDir(resolvedExecDir, resolvedEntry) {
				return fmt.Errorf("lake env LEAN_PATH entry %q resolves outside isolated build snapshot", rawDir)
			}
		}
		if shadowErr := checkDirForReservedToolchainShadow(dir, false); shadowErr != nil {
			return shadowErr
		}
	}
	return nil
}

func checkModuleImportCompleteness(proj loadedProject, explicitRoots []string) moduleAuditResult {
	res := moduleAuditResult{
		fileModules: make(map[string]string),
		moduleFiles: make(map[string]string),
	}
	cfg := proj.lakeConfig

	// Compose effective srcDir = path.Join(pkg.srcDir, target.srcDir) per target.
	type resolvedTarget struct {
		lakeTarget
		effSrcDir string
	}
	var targets []resolvedTarget
	allowedSrcDirsSet := make(map[string]bool)
	if len(cfg.targets) > 0 {
		for _, t := range cfg.targets {
			joined := t.srcDir
			if cfg.srcDir != "" && t.srcDir != "" {
				joined = path.Join(cfg.srcDir, t.srcDir)
			} else if cfg.srcDir != "" {
				joined = cfg.srcDir
			}
			eff, err := normalizeOptionalRelDir(joined)
			if err != nil {
				res.errDetail = fmt.Sprintf("invalid composed srcDir for %s %q: %v", t.kind, t.name, err)
				return res
			}
			targets = append(targets, resolvedTarget{lakeTarget: t, effSrcDir: eff})
			allowedSrcDirsSet[eff] = true
		}
	} else {
		eff, err := normalizeOptionalRelDir(cfg.srcDir)
		if err != nil {
			res.errDetail = fmt.Sprintf("invalid package srcDir %q: %v", cfg.srcDir, err)
			return res
		}
		allowedSrcDirsSet[eff] = true
	}
	allowedSrcDirs := make([]string, 0, len(allowedSrcDirsSet))
	for dir := range allowedSrcDirsSet {
		allowedSrcDirs = append(allowedSrcDirs, dir)
	}
	sort.Strings(allowedSrcDirs)

	fileSrcDir := make(map[string]string)
	importsByMod := make(map[string][]string)

	for _, f := range proj.files {
		cleanRel := path.Clean(filepath.ToSlash(f.relPath))
		if cleanRel == "lakefile.lean" {
			continue
		}
		// Map each source file strictly within its unique applicable configured srcDir.
		var matchedDir string
		var matchedMod string
		matchCount := 0
		for _, dir := range allowedSrcDirs {
			slashed := strings.TrimPrefix(cleanRel, "./")
			trimmed, ok := slashed, true
			if dir != "" {
				trimmed, ok = strings.CutPrefix(slashed, dir+"/")
			}
			if !ok {
				continue
			}
			modName, err := moduleNameFromRelPath(trimmed)
			if err != nil {
				res.errDetail = fmt.Sprintf("unsafe Lean module path %q: %v", f.relPath, err)
				return res
			}
			if matchCount > 0 && modName != matchedMod {
				res.errDetail = fmt.Sprintf("ambiguous Lean module mapping for %q across overlapping srcDirs (%q -> %q vs %q -> %q)",
					f.relPath, matchedDir, matchedMod, dir, modName)
				return res
			}
			matchedDir = dir
			matchedMod = modName
			matchCount++
		}
		if matchCount == 0 {
			res.unimported = append(res.unimported, UnimportedModule{
				File:   f.relPath,
				Module: "<outside-srcDir>",
			})
			continue
		}
		if firstSeg, _, _ := strings.Cut(matchedMod, "."); isReservedToolchainRoot(firstSeg) {
			res.errDetail = fmt.Sprintf("Lean module %q (%q) shadows reserved Lean toolchain namespace %q", matchedMod, f.relPath, firstSeg)
			return res
		}
		if prev, dup := res.moduleFiles[matchedMod]; dup {
			res.errDetail = fmt.Sprintf("duplicate Lean module %q mapped by both %q and %q", matchedMod, prev, f.relPath)
			return res
		}
		res.fileModules[f.relPath] = matchedMod
		res.moduleFiles[matchedMod] = f.relPath
		fileSrcDir[f.relPath] = matchedDir
		res.allModules = append(res.allModules, matchedMod)
		importsByMod[matchedMod] = f.parsed.Imports
	}
	sort.Strings(res.allModules)

	if len(res.unimported) > 0 {
		sort.Slice(res.unimported, func(i, j int) bool { return res.unimported[i].File < res.unimported[j].File })
		files := make([]string, len(res.unimported))
		for i, u := range res.unimported {
			files[i] = u.File
		}
		res.errDetail = fmt.Sprintf("Lean source file(s) outside configured srcDir %v: %s", allowedSrcDirs, strings.Join(files, ", "))
		return res
	}
	if len(res.allModules) == 0 {
		return res
	}

	// Build map from root module -> owning targets (checked against each target's effSrcDir).
	targetOwnerByRoot := make(map[string][]resolvedTarget)
	for _, t := range targets {
		for _, r := range t.roots {
			targetOwnerByRoot[r] = append(targetOwnerByRoot[r], t)
		}
	}

	var roots []string
	var buildTargets []string
	switch {
	case len(explicitRoots) > 0:
		for _, raw := range explicitRoots {
			r := strings.TrimSpace(raw)
			if err := ValidateModuleName(r); err != nil {
				res.errDetail = fmt.Sprintf("invalid explicit root module %q: %v", raw, err)
				return res
			}
			if firstSeg, _, _ := strings.Cut(r, "."); isReservedToolchainRoot(firstSeg) {
				res.errDetail = fmt.Sprintf("explicit root module %q shadows reserved Lean toolchain namespace %q", r, firstSeg)
				return res
			}
			rel, ok := res.moduleFiles[r]
			if !ok {
				res.errDetail = fmt.Sprintf("explicit root module %q does not match any .lean file in project", r)
				return res
			}
			roots = append(roots, r)
			if owners := targetOwnerByRoot[r]; len(owners) > 0 {
				addedExe := false
				for _, t := range owners {
					if fileSrcDir[rel] == t.effSrcDir && t.kind == "lean_exe" {
						if !isSafeLakeTargetArg(t.name) {
							res.errDetail = fmt.Sprintf("unsafe lakefile target name %q", t.name)
							return res
						}
						buildTargets = append(buildTargets, t.name)
						addedExe = true
					}
				}
				if !addedExe {
					buildTargets = append(buildTargets, r)
				}
			} else {
				buildTargets = append(buildTargets, r)
			}
		}
	case len(targets) > 0:
		for _, t := range targets {
			if !isSafeLakeTargetArg(t.name) {
				res.errDetail = fmt.Sprintf("lakefile %s has unsafe target name %q", t.kind, t.name)
				return res
			}
			for _, r := range t.roots {
				if err := ValidateModuleName(r); err != nil {
					res.errDetail = fmt.Sprintf("lakefile %s %q specifies unsafe root module %q", t.kind, t.name, r)
					return res
				}
				if firstSeg, _, _ := strings.Cut(r, "."); isReservedToolchainRoot(firstSeg) {
					res.errDetail = fmt.Sprintf("lakefile %s %q root module %q shadows reserved Lean toolchain namespace %q", t.kind, t.name, r, firstSeg)
					return res
				}
				rel, ok := res.moduleFiles[r]
				if !ok {
					res.errDetail = fmt.Sprintf("lakefile %s %q root module %q does not match any .lean file under srcDir %q", t.kind, t.name, r, t.effSrcDir)
					return res
				}
				if fileSrcDir[rel] != t.effSrcDir {
					res.errDetail = fmt.Sprintf("lakefile %s %q root module %q resolved to %q outside target srcDir %q", t.kind, t.name, r, rel, t.effSrcDir)
					return res
				}
				roots = append(roots, r)
			}
			buildTargets = append(buildTargets, t.name)
		}
	default:
		inferred, rootErr, disconnected := inferUniqueGraphRoot(cfg.packageName, res.allModules, res.moduleFiles, importsByMod)
		if rootErr != "" {
			res.errDetail = rootErr
			res.unimported = disconnected
			return res
		}
		roots = inferred
		buildTargets = slices.Clone(inferred)
	}

	sort.Strings(roots)
	roots = slices.Compact(roots)
	sort.Strings(buildTargets)
	buildTargets = slices.Compact(buildTargets)
	res.rootModules = roots
	res.buildTargets = buildTargets

	reachable := make(map[string]bool, len(roots))
	queue := make([]string, 0, len(roots))
	for _, r := range roots {
		reachable[r] = true
		queue = append(queue, r)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, imp := range importsByMod[cur] {
			if _, isLocal := res.moduleFiles[imp]; isLocal && !reachable[imp] {
				reachable[imp] = true
				queue = append(queue, imp)
			}
		}
	}

	for _, mod := range res.allModules {
		if !reachable[mod] {
			res.unimported = append(res.unimported, UnimportedModule{
				File:   res.moduleFiles[mod],
				Module: mod,
			})
		}
	}
	return res
}

func inferUniqueGraphRoot(
	packageName string,
	allModules []string,
	moduleFiles map[string]string,
	importsByMod map[string][]string,
) (roots []string, errDetail string, disconnected []UnimportedModule) {
	inDeg := make(map[string]int, len(allModules))
	for _, mod := range allModules {
		inDeg[mod] = 0
	}
	for _, mod := range allModules {
		for _, imp := range importsByMod[mod] {
			if imp != mod {
				if _, isLocal := moduleFiles[imp]; isLocal {
					inDeg[imp]++
				}
			}
		}
	}
	var sources []string
	for _, mod := range allModules {
		if inDeg[mod] == 0 {
			sources = append(sources, mod)
		}
	}
	sort.Strings(sources)

	switch len(sources) {
	case 0:
		return nil, "no entry root module found in import graph (cyclic imports without lakefile lean_lib/lean_exe or --roots)", nil
	case 1:
		return sources, "", nil
	default:
		if packageName != "" {
			var pkgMatches []string
			for _, s := range sources {
				if strings.EqualFold(s, packageName) {
					pkgMatches = append(pkgMatches, s)
				}
			}
			if len(pkgMatches) == 1 {
				return pkgMatches, "", nil
			}
		}
		unlinked := make([]UnimportedModule, 0, len(sources))
		for _, s := range sources {
			unlinked = append(unlinked, UnimportedModule{
				File:   moduleFiles[s],
				Module: s,
			})
		}
		return nil, fmt.Sprintf("unimported/disconnected Lean modules with no single entry root (declare lean_lib/lean_exe in lakefile or pass --roots): %s", strings.Join(sources, ", ")), unlinked
	}
}

// buildAllDeclAuditScript builds an ephemeral Lean 4 meta-audit script piped to
// `lake env lean --stdin` (never written into the repository) that emits
// `import Lean` only and loads project `.olean` modules at runtime via
// `_root_.Lean.importModules` + `_root_.Lean.setEnv` so project typeclass
// instances, macros, or attributes cannot interfere with audit elaboration.
// It sweeps `_root_.Lean.collectAxioms` across ALL declarations in those
// modules (including private theorems/lemmas/defs and generated helpers,
// skipping only range-less compiler-generated unsafe IR/specialization helpers
// that are not user `_default`/`_inherited_default` structure defaults and
// whose transitive dependencies are approved, internal erasure axioms, or
// compiler-generated unsafe IR helpers), optionally validates elaborated
// separating-pair witnesses in Lean's Environment, and emits a mandatory
// terminal `latis-audit-complete:` summary.
//
// Separating-pair witness contract (--require-witnesses):
// A valid witness must be an unconditional public theorem (zero outer forallE
// binders, levelParams.isEmpty, clean of sorryAx and unapproved axioms) proving
// both a positive instance and a negative instance of the same predicate P:
//   - Shape A (direct pair):       P a1...an ∧ ¬ (P b1...bn) (or swapped)
//   - Shape B (existential pair):  (∃ x : α, bodyPos) ∧ (∃ y : α, ¬ bodyNeg) (or swapped)
//   - Shape C (nested pair):       ∃ x : α, ∃ y : α, bodyPos[x] ∧ ¬ bodyPos[y] (or swapped)
//
// Shape A intentionally requires the same predicate constant head on both sides
// (e.g., `IsZero 0 ∧ ¬ IsZero 1`, not mixing `IsZero 0` and `0 ≠ 1`) so
// constant-predicate abbreviations like `Always 7 ∧ ¬ (0 = 1)` cannot bypass
// witness checking. This makes it mathematically impossible for any
// universally-true or universally-false predicate (even opaque or
// `@[irreducible]`) to qualify.
//
// approvedAxioms MUST already be normalized once at the VerifyProject boundary.
func buildAllDeclAuditScript(modules, approvedAxioms []string, requireWitnesses bool) (string, error) {
	mods := slices.Clone(modules)
	sort.Strings(mods)
	mods = slices.Compact(mods)
	for _, mod := range mods {
		if !isSafeLeanQualifiedName(mod) {
			return "", fmt.Errorf("unsafe module name %q for all-declaration audit", mod)
		}
	}
	for _, ax := range approvedAxioms {
		if isSorryAxiom(ax) || !isSafeLeanQualifiedName(ax) {
			return "", fmt.Errorf("unsafe approved axiom name %q for all-declaration audit", ax)
		}
	}

	var b strings.Builder
	b.WriteString("import Lean\n")
	b.WriteString(leanAuditCommonHelpers)
	if requireWitnesses {
		b.WriteString(leanWitnessHelpers)
	}

	modLits := make([]string, len(mods))
	importLits := make([]string, len(mods))
	for i, mod := range mods {
		modLits[i] = "`" + mod
		importLits[i] = "{ module := `" + mod + " }"
	}
	axLits := make([]string, len(approvedAxioms))
	for i, ax := range approvedAxioms {
		axLits[i] = "`" + ax
	}
	fmt.Fprintf(&b, leanAuditEvalHeader, strings.Join(modLits, ", "), strings.Join(importLits, ", "), strings.Join(axLits, ", "))
	if requireWitnesses {
		b.WriteString("  let mut witnesses : _root_.List _root_.Lean.Name := []\n")
	}
	b.WriteString(leanAuditLoopBody)
	if requireWitnesses {
		b.WriteString(leanAuditWitnessCollect)
	}
	b.WriteString(leanAuditCheckMods)
	if requireWitnesses {
		b.WriteString(leanAuditWitnessPrint)
	}
	b.WriteString("  _root_.IO.println s!\"latis-audit-complete: modules={foundMods.length} declarations={checked}\"\n")
	return b.String(), nil
}

const (
	leanAuditCommonHelpers = `
namespace _LatisAudit
private def isCompilerUnsafe (env : _root_.Lean.Environment) (n : _root_.Lean.Name) : _root_.Lean.Core.CoreM _root_.Bool := do
  let isDefault := match n with | .str _ s => s == "_default" || s == "_inherited_default" | _ => false
  if n == ` + "`sorryAx" + ` || isDefault || !n.isInternal || !n.isInternalDetail then _root_.Pure.pure false
  else match env.find? n with
  | _root_.Option.some cinfo =>
    let isDefOrAx := match cinfo with
      | _root_.Lean.ConstantInfo.defnInfo _ => true
      | _root_.Lean.ConstantInfo.axiomInfo _ => true
      | _ => false
    if !isDefOrAx || !cinfo.isUnsafe then _root_.Pure.pure false
    else match (← _root_.Lean.findDeclarationRanges? n) with
    | _root_.Option.some _ => _root_.Pure.pure false
    | _root_.Option.none => _root_.Pure.pure true
  | _root_.Option.none => _root_.Pure.pure false
end _LatisAudit
`
	leanWitnessHelpers = `
namespace _LatisAudit
private abbrev M := _root_.Lean.Meta.MetaM
private abbrev E := _root_.Lean.Expr
private abbrev O := _root_.Option
private abbrev B := _root_.Bool
private def lp {α} (x : α) : M α := _root_.Pure.pure x

private def latisUnwrap : _root_.Nat → E → E
  | 0, e => e
  | n + 1, e => match e.consumeMData with
    | .letE _ _ v b _ => latisUnwrap n (b.instantiate1 v)
    | e' => e'

private def latisSplitNeg (e : E) : M (O E) := do
  let e0 := latisUnwrap 8 e
  if e0.isAppOfArity ` + "`Not" + ` 1 then lp (.some e0.appArg!)
  else
    let ew ← _root_.Lean.Meta.whnf e0
    if ew.isAppOfArity ` + "`Not" + ` 1 then lp (.some ew.appArg!)
    else match ew with
    | .forallE _ d b _ =>
      if !b.hasLooseBVars && (← _root_.Lean.Meta.whnf b).isConstOf ` + "`False" + ` then lp (.some d)
      else lp .none
    | _ => lp .none

private def latisMatchDirect (pos neg : E) : M B := do
  let fp := pos.getAppFn.consumeMData; let ap := pos.getAppArgs
  let fn := neg.getAppFn.consumeMData; let an := neg.getAppArgs
  let isConn (f : E) :=
    f.isConstOf ` + "`And" + ` || f.isConstOf ` + "`Or" + ` || f.isConstOf ` + "`Iff" + ` ||
    f.isConstOf ` + "`Not" + ` || f.isConstOf ` + "`Exists" + ` || f.isConstOf ` + "`True" + ` || f.isConstOf ` + "`False" + `
  if !fp.isConst || !fn.isConst || ap.size == 0 || ap.size != an.size then lp false
  else
    let fpw ← _root_.Lean.Meta.whnf fp; let fnw ← _root_.Lean.Meta.whnf fn
    if isConn fp || isConn fn || isConn fpw || isConn fnw then lp false
    else if !(← _root_.Lean.Meta.isDefEq fp fn) then lp false
    else
      let mut diff := false
      for i in [:ap.size] do
        if h1 : i < ap.size then if h2 : i < an.size then
          if !(← _root_.Lean.Meta.isDefEq ap[i] an[i]) then
            let nonProp ← match (← _root_.Lean.Meta.whnf (← _root_.Lean.Meta.inferType ap[i])) with
              | .sort .zero => lp false
              | _ => lp true
            if nonProp then diff := true; break
      lp diff

private def latisIsDirectPair (lhs rhs : E) : M B := do
  let chk (p n : E) : M B := do
    match (← latisSplitNeg n) with
    | .none => lp false
    | .some ni => latisMatchDirect (latisUnwrap 8 p) (latisUnwrap 8 ni)
  if (← chk lhs rhs) then lp true else chk rhs lhs

private def latisApplyPred (pred z : E) : M (O E) := do
  match (← _root_.Lean.Meta.whnf pred) with
  | .lam _ _ b _ =>
    if !b.hasLooseBVar 0 then lp .none
    else
      let inst := b.instantiate1 z
      if inst.containsFVar z.fvarId! then lp (.some inst) else lp .none
  | p => lp (.some (_root_.Lean.Expr.app p z))

private def latisIsExistsPair (lhs rhs : E) : M B := do
  let l ← _root_.Lean.Meta.whnf lhs; let r ← _root_.Lean.Meta.whnf rhs
  if !l.isAppOfArity ` + "`Exists" + ` 2 || !r.isAppOfArity ` + "`Exists" + ` 2 then lp false
  else match l.getAppArgs.toList, r.getAppArgs.toList with
  | [α1, p1], [α2, p2] =>
    if !(← _root_.Lean.Meta.isDefEq α1 α2) then lp false
    else _root_.Lean.Meta.withLocalDeclD ` + "`z" + ` α1 fun z => do
      match (← latisApplyPred p1 z), (← latisApplyPred p2 z) with
      | .some b1, .some b2 =>
        let eqNeg (p n : E) : M B := do
          match (← latisSplitNeg n) with
          | .some ni => _root_.Lean.Meta.isDefEq p ni
          | .none => lp false
        if (← eqNeg b1 b2) then lp true else eqNeg b2 b1
      | _, _ => lp false
  | _, _ => lp false

private def latisIsNestedExistsPair (e : E) : M B := do
  match e.getAppArgs.toList with
  | [α1, p1] =>
    _root_.Lean.Meta.withLocalDeclD ` + "`x" + ` α1 fun x => do
      match (← latisApplyPred p1 x) with
      | .none => lp false
      | .some b1 =>
        let b1 ← _root_.Lean.Meta.whnf b1
        if !b1.isAppOfArity ` + "`Exists" + ` 2 then lp false
        else match b1.getAppArgs.toList with
        | [α2, p2] =>
          if !(← _root_.Lean.Meta.isDefEq α1 α2) then lp false
          else _root_.Lean.Meta.withLocalDeclD ` + "`y" + ` α2 fun y => do
            match (← latisApplyPred p2 y) with
            | .none => lp false
            | .some b2 =>
              let b2 ← _root_.Lean.Meta.whnf b2
              if !b2.isAppOfArity ` + "`And" + ` 2 then lp false
              else match b2.getAppArgs.toList with
              | [lhs, rhs] =>
                let chk (p n : E) : M B := do
                  match (← latisSplitNeg n) with
                  | .none => lp false
                  | .some ni =>
                    let ord (a b : E) : M B := do
                      if !p.containsFVar a.fvarId! || !ni.containsFVar b.fvarId! ||
                          p.containsFVar b.fvarId! || ni.containsFVar a.fvarId! then lp false
                      else _root_.Lean.Meta.withLocalDeclD ` + "`z" + ` α1 fun z =>
                        _root_.Lean.Meta.isDefEq (p.replaceFVar a z) (ni.replaceFVar b z)
                    if (← ord x y) then lp true else ord y x
                if (← chk lhs rhs) then lp true else chk rhs lhs
              | _ => lp false
        | _ => lp false
  | _ => lp false

private def latisIsSeparatingWitness (e : E) : M B := do
  let e ← _root_.Lean.Meta.whnf e
  if e.isForall then lp false
  else if e.isAppOfArity ` + "`And" + ` 2 then
    match e.getAppArgs.toList with
    | [lhs, rhs] => if (← latisIsDirectPair lhs rhs) then lp true else latisIsExistsPair lhs rhs
    | _ => lp false
  else if e.isAppOfArity ` + "`Exists" + ` 2 then latisIsNestedExistsPair e else lp false
end _LatisAudit
`
	leanAuditEvalHeader = `
#eval show _root_.Lean.Core.CoreM _root_.Unit from do
  let targetMods : _root_.List _root_.Lean.Name := [%s]
  let env ← _root_.Lean.importModules #[%s] {}
  _root_.Lean.setEnv env
  let approved : _root_.List _root_.Lean.Name := [%s]
  let mut foundMods : _root_.List _root_.Lean.Name := []
  let mut checked : _root_.Nat := 0
`
	leanAuditLoopBody = `  for i in [:env.header.moduleNames.size] do
    if h1 : i < env.header.moduleNames.size then
      let modName := env.header.moduleNames[i]
      if targetMods.contains modName then
        foundMods := modName :: foundMods
        if h2 : i < env.header.moduleData.size then
          let modData := env.header.moduleData[i]
          for constName in modData.constNames do
            let info? := env.find? constName
            let axioms ← _root_.Lean.collectAxioms constName
            let mut skipCompilerUnsafe := false
            if (← _LatisAudit.isCompilerUnsafe env constName) then
              let mut allAllowed := true
              for ax in axioms do
                if ax == ` + "`sorryAx" + ` then
                  allAllowed := false
                else if !approved.contains ax && ax != ` + "`lcProof" + ` && ax != ` + "`lcErased" + ` && ax != ` + "`lcCast" + ` && ax != ` + "`lcAny" + ` && ax != ` + "`lcUnreachable" + ` then
                  if !(← _LatisAudit.isCompilerUnsafe env ax) then
                    allAllowed := false
              skipCompilerUnsafe := allAllowed
            if !skipCompilerUnsafe then
              checked := checked + 1
              let hasUnapproved := axioms.any (fun ax => ax == ` + "`sorryAx" + ` || !approved.contains ax)
              let reportDecl :=
                hasUnapproved ||
                _root_.Lean.isPrivateName constName ||
                match info? with
                | _root_.Option.some (_root_.Lean.ConstantInfo.thmInfo _) => true
                | _root_.Option.some (_root_.Lean.ConstantInfo.axiomInfo _) => true
                | _ => false
              if reportDecl then
                if axioms.isEmpty then
                  _root_.IO.println s!"'{constName}' does not depend on any axioms"
                else
                  let axList := _root_.String.intercalate ", " (axioms.toList.map _root_.ToString.toString)
                  _root_.IO.println s!"'{constName}' depends on axioms: [{axList}]"
`
	leanAuditWitnessCollect = `              if !hasUnapproved && !_root_.Lean.isPrivateName constName && !constName.isInternal then
                match info? with
                | _root_.Option.some (_root_.Lean.ConstantInfo.thmInfo val) =>
                  if val.levelParams.isEmpty then
                    if (← _root_.Lean.Meta.MetaM.run' (_LatisAudit.latisIsSeparatingWitness val.type)) then
                      witnesses := constName :: witnesses
                | _ => _root_.Pure.pure ()
`
	leanAuditCheckMods = `  for modName in targetMods do
    if !foundMods.contains modName then
      _root_.Lean.throwError m!"latis-audit: module '{modName}' not loaded in environment"
`
	leanAuditWitnessPrint = `  for w in witnesses.reverse do
    _root_.IO.println s!"latis-audit-witness: '{w}'"
`
)

// hasStaticWitnessCandidate is a conservative preliminary static check used
// before `lake` execution (and under `--no-exec`) to fail fast when a project
// declares zero public, binderless theorems/lemmas. Authoritative separating-
// example witness verification runs in Lean's elaborated Environment.
func hasStaticWitnessCandidate(decls []Declaration) bool {
	for _, d := range decls {
		if (d.Kind != DeclTheorem && d.Kind != DeclLemma) || d.Private {
			continue
		}
		sig := strings.TrimSpace(d.SignatureNormalized)
		if !strings.HasPrefix(sig, ":") {
			continue
		}
		body := strings.TrimSpace(strings.TrimPrefix(sig, ":"))
		if body == "" || body == "True" || body == "_root_.True" || body == "Unit" || body == "PUnit" {
			continue
		}
		if strings.HasPrefix(body, "∀") || strings.HasPrefix(body, "forall ") || strings.HasPrefix(body, "Π") {
			continue
		}
		depth, hasImp := 0, false
		for i := 0; i < len(body) && !hasImp; i++ {
			switch body[i] {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				if depth > 0 {
					depth--
				}
			case '-':
				hasImp = depth == 0 && i+1 < len(body) && body[i+1] == '>'
			default:
				hasImp = depth == 0 && strings.HasPrefix(body[i:], "→")
			}
		}
		if hasImp {
			continue
		}
		return true
	}
	return false
}
