package quintgate

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type tokenKind int

const (
	tokIdent tokenKind = iota
	tokNumber
	tokString
	tokPunct
)

type qntToken struct {
	kind tokenKind
	text string
	line int
}

type moduleFrame struct {
	name  string
	depth int // brace depth immediately inside the module's opening '{'
}

var quintDeclStarters = map[string]bool{
	"module":    true,
	"import":    true,
	"export":    true,
	"type":      true,
	"const":     true,
	"var":       true,
	"val":       true,
	"invariant": true,
	"def":       true,
	"action":    true,
	"temporal":  true,
	"assume":    true,
	"run":       true,
}

// ParseSpec tokenizes a Quint (.qnt) source file, validates comment, string, and
// delimiter balance, extracts module-qualified val, invariant, temporal, assume,
// def, and action declarations with normalized token bodies, and records any
// `import ... from "..."` file references.
func ParseSpec(relPath string, data []byte) (ParsedFile, error) {
	if int64(len(data)) > MaxSpecFileBytes {
		return ParsedFile{}, fmt.Errorf("%s exceeds max size of %d bytes", relPath, MaxSpecFileBytes)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return ParsedFile{}, fmt.Errorf("%s contains NUL byte", relPath)
	}
	if !utf8.Valid(data) {
		return ParsedFile{}, fmt.Errorf("%s contains invalid UTF-8", relPath)
	}

	tokens, err := tokenizeQuint(relPath, string(data))
	if err != nil {
		return ParsedFile{}, err
	}

	parsed, err := extractQuintDeclarations(relPath, tokens)
	if err != nil {
		return ParsedFile{}, err
	}
	return parsed, nil
}

func isASCIIHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func consumeQuintEscape(relPath, src string, escIdx, startLine int) (int, error) {
	if escIdx+1 >= len(src) {
		return 0, fmt.Errorf("%s:%d: unterminated escape in string literal", relPath, startLine)
	}
	next := src[escIdx+1]
	if next == '\n' || next == '\r' {
		return 0, fmt.Errorf("%s:%d: newline in escaped string literal", relPath, startLine)
	}
	switch next {
	case '\\', '"', '\'', '/', 'n', 'r', 't', 'b', 'f', 'v', '0':
		return escIdx + 2, nil
	case 'x':
		if escIdx+3 >= len(src) || !isASCIIHex(src[escIdx+2]) || !isASCIIHex(src[escIdx+3]) {
			return 0, fmt.Errorf("%s:%d: invalid hex escape in string literal", relPath, startLine)
		}
		return escIdx + 4, nil
	case 'u':
		if escIdx+2 < len(src) && src[escIdx+2] == '{' {
			j := escIdx + 3
			digits := 0
			for j < len(src) && src[j] != '}' {
				if !isASCIIHex(src[j]) {
					return 0, fmt.Errorf("%s:%d: invalid unicode escape in string literal", relPath, startLine)
				}
				digits++
				j++
			}
			if digits == 0 || digits > 6 || j >= len(src) || src[j] != '}' {
				return 0, fmt.Errorf("%s:%d: invalid unicode escape in string literal", relPath, startLine)
			}
			return j + 1, nil
		}
		if escIdx+5 >= len(src) {
			return 0, fmt.Errorf("%s:%d: truncated unicode escape in string literal", relPath, startLine)
		}
		for k := 2; k <= 5; k++ {
			if !isASCIIHex(src[escIdx+k]) {
				return 0, fmt.Errorf("%s:%d: invalid unicode escape in string literal", relPath, startLine)
			}
		}
		return escIdx + 6, nil
	default:
		return 0, fmt.Errorf("%s:%d: unsupported escape sequence \\%c in string literal", relPath, startLine, next)
	}
}

func tokenizeQuint(relPath, src string) ([]qntToken, error) {
	var tokens []qntToken
	type bracket struct {
		ch   byte
		line int
	}
	var stack []bracket

	line := 1
	n := len(src)
	for i := 0; i < n; {
		c := src[i]

		if c == '\r' {
			if i+1 < n && src[i+1] == '\n' {
				i++
			}
			line++
			i++
			continue
		}
		if c == '\n' {
			line++
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\f' || c == '\v' {
			i++
			continue
		}

		// Line comment: // ...
		if c == '/' && i+1 < n && src[i+1] == '/' {
			i += 2
			for i < n && src[i] != '\n' && src[i] != '\r' {
				i++
			}
			continue
		}

		// Block comment: /* ... */
		if c == '/' && i+1 < n && src[i+1] == '*' {
			startLine := line
			i += 2
			closed := false
			for i+1 < n {
				if src[i] == '\r' {
					if i+1 < n && src[i+1] == '\n' {
						i++
					}
					line++
					i++
					continue
				}
				if src[i] == '\n' {
					line++
					i++
					continue
				}
				if src[i] == '*' && src[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, fmt.Errorf("%s:%d: unclosed block comment", relPath, startLine)
			}
			continue
		}

		// String literal with strict Quint backslash escape validation.
		if c == '"' {
			start := i
			startLine := line
			i++
			closed := false
			for i < n {
				ch := src[i]
				if ch == '\\' {
					nextIdx, escErr := consumeQuintEscape(relPath, src, i, startLine)
					if escErr != nil {
						return nil, escErr
					}
					i = nextIdx
					continue
				}
				if ch == '\n' || ch == '\r' {
					return nil, fmt.Errorf("%s:%d: unclosed string literal", relPath, startLine)
				}
				if ch == '"' {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, fmt.Errorf("%s:%d: unclosed string literal", relPath, startLine)
			}
			tokens = append(tokens, qntToken{
				kind: tokString,
				text: src[start:i],
				line: startLine,
			})
			continue
		}

		// Delimiters with strict balance tracking.
		if c == '(' || c == '{' || c == '[' {
			stack = append(stack, bracket{ch: c, line: line})
			tokens = append(tokens, qntToken{kind: tokPunct, text: string(c), line: line})
			i++
			continue
		}
		if c == ')' || c == '}' || c == ']' {
			if len(stack) == 0 {
				return nil, fmt.Errorf("%s:%d: unexpected closing delimiter %q", relPath, line, c)
			}
			top := stack[len(stack)-1]
			if !bracketsMatch(top.ch, c) {
				return nil, fmt.Errorf("%s:%d: mismatched closing delimiter %q for %q opened at line %d", relPath, line, c, top.ch, top.line)
			}
			stack = stack[:len(stack)-1]
			tokens = append(tokens, qntToken{kind: tokPunct, text: string(c), line: line})
			i++
			continue
		}

		// Identifiers (ASCII or Unicode letter or underscore).
		r, size := utf8.DecodeRuneInString(src[i:])
		if r == '_' || unicode.IsLetter(r) {
			start := i
			i += size
			for i < n {
				nr, nsize := utf8.DecodeRuneInString(src[i:])
				if nr == '_' || unicode.IsLetter(nr) || unicode.IsDigit(nr) {
					i += nsize
					continue
				}
				break
			}
			tokens = append(tokens, qntToken{
				kind: tokIdent,
				text: src[start:i],
				line: line,
			})
			continue
		}

		// Numeric literals (decimal or 0x hex with optional underscore separators).
		if c >= '0' && c <= '9' {
			start := i
			i++
			for i < n {
				ch := src[i]
				if (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' {
					i++
					continue
				}
				break
			}
			tokens = append(tokens, qntToken{
				kind: tokNumber,
				text: src[start:i],
				line: line,
			})
			continue
		}

		// Multi-character operators (check 3-char '<=>' before 2-char '<=').
		if i+2 < n && src[i:i+3] == "<=>" {
			tokens = append(tokens, qntToken{kind: tokPunct, text: "<=>", line: line})
			i += 3
			continue
		}
		if i+1 < n {
			two := src[i : i+2]
			switch two {
			case "::", "=>", "->", "<-", "<=", ">=", "==", "!=", "&&", "||", "..":
				tokens = append(tokens, qntToken{kind: tokPunct, text: two, line: line})
				i += 2
				continue
			}
		}

		if c < 0x20 || c == 0x7f {
			return nil, fmt.Errorf("%s:%d: unexpected control character 0x%02x", relPath, line, c)
		}

		// Single-character punctuation/operator (including prime `'`).
		tokens = append(tokens, qntToken{kind: tokPunct, text: src[i : i+size], line: line})
		i += size
	}

	if len(stack) > 0 {
		top := stack[len(stack)-1]
		return nil, fmt.Errorf("%s:%d: unclosed delimiter %q", relPath, top.line, top.ch)
	}
	return tokens, nil
}

func unquoteQuintString(lit string) (string, error) {
	if len(lit) < 2 || lit[0] != '"' || lit[len(lit)-1] != '"' {
		return "", fmt.Errorf("invalid string literal %q", lit)
	}
	inner := lit[1 : len(lit)-1]
	var b strings.Builder
	b.Grow(len(inner))
	for i := 0; i < len(inner); {
		if inner[i] != '\\' {
			b.WriteByte(inner[i])
			i++
			continue
		}
		if i+1 >= len(inner) {
			return "", fmt.Errorf("unterminated escape in %q", lit)
		}
		switch inner[i+1] {
		case '\\':
			b.WriteByte('\\')
			i += 2
		case '"':
			b.WriteByte('"')
			i += 2
		case '\'':
			b.WriteByte('\'')
			i += 2
		case '/':
			b.WriteByte('/')
			i += 2
		case 'n':
			b.WriteByte('\n')
			i += 2
		case 'r':
			b.WriteByte('\r')
			i += 2
		case 't':
			b.WriteByte('\t')
			i += 2
		case 'b':
			b.WriteByte('\b')
			i += 2
		case 'f':
			b.WriteByte('\f')
			i += 2
		case 'v':
			b.WriteByte('\v')
			i += 2
		case '0':
			b.WriteByte(0)
			i += 2
		case 'x':
			if i+3 >= len(inner) {
				return "", fmt.Errorf("invalid hex escape in %q", lit)
			}
			v, err := strconv.ParseUint(inner[i+2:i+4], 16, 8)
			if err != nil {
				return "", fmt.Errorf("invalid hex escape in %q: %w", lit, err)
			}
			b.WriteByte(byte(v))
			i += 4
		case 'u':
			if i+2 < len(inner) && inner[i+2] == '{' {
				end := strings.IndexByte(inner[i+3:], '}')
				if end <= 0 {
					return "", fmt.Errorf("invalid unicode escape in %q", lit)
				}
				v, err := strconv.ParseUint(inner[i+3:i+3+end], 16, 32)
				if err != nil || v > utf8.MaxRune || !utf8.ValidRune(rune(v)) {
					return "", fmt.Errorf("invalid unicode escape in %q", lit)
				}
				b.WriteRune(rune(v))
				i += 4 + end
				continue
			}
			if i+5 >= len(inner) {
				return "", fmt.Errorf("truncated unicode escape in %q", lit)
			}
			v, err := strconv.ParseUint(inner[i+2:i+6], 16, 32)
			if err != nil || v > utf8.MaxRune || !utf8.ValidRune(rune(v)) {
				return "", fmt.Errorf("invalid unicode escape in %q", lit)
			}
			b.WriteRune(rune(v))
			i += 6
		default:
			return "", fmt.Errorf("unsupported escape \\%c in %q", inner[i+1], lit)
		}
	}
	return b.String(), nil
}

func bracketsMatch(open, close byte) bool {
	return (open == '(' && close == ')') ||
		(open == '{' && close == '}') ||
		(open == '[' && close == ']')
}

// isObservationDeclStart reports whether tokens[idx] starts a module-level
// `observation` declaration (`observation name [(params)] [: type] = ...`)
// rather than an identifier named `observation` inside an expression.
func isObservationDeclStart(tokens []qntToken, idx int) bool {
	if idx >= len(tokens) || tokens[idx].kind != tokIdent || tokens[idx].text != "observation" {
		return false
	}
	if idx+1 >= len(tokens) || tokens[idx+1].kind != tokIdent ||
		quintDeclStarters[tokens[idx+1].text] || tokens[idx+1].text == "pure" {
		return false
	}
	_, k, ok := consumeQualifiedIdent(tokens, idx+1)
	if !ok {
		return false
	}
	if k < len(tokens) && tokens[k].kind == tokPunct && tokens[k].text == "(" {
		endP, ok := findMatchingDelimiter(tokens, k, "(", ")")
		if !ok {
			return false
		}
		k = endP + 1
	}
	if k < len(tokens) && tokens[k].kind == tokPunct && tokens[k].text == ":" {
		k++
		for d := 0; k < len(tokens); k++ {
			t := tokens[k]
			if d == 0 {
				if t.kind == tokPunct && t.text == "=" {
					return true
				}
				if (t.kind == tokPunct && (t.text == "}" || t.text == ";")) ||
					(t.kind == tokIdent && quintDeclStarters[t.text]) {
					return false
				}
			}
			if t.kind == tokPunct {
				if t.text == "{" || t.text == "(" || t.text == "[" {
					d++
				} else if (t.text == "}" || t.text == ")" || t.text == "]") && d > 0 {
					d--
				}
			}
		}
		return false
	}
	return k < len(tokens) && tokens[k].kind == tokPunct && tokens[k].text == "="
}

func isModuleDeclBoundary(tokens []qntToken, idx int) bool {
	tok := tokens[idx]
	if tok.kind != tokIdent {
		return false
	}
	if quintDeclStarters[tok.text] || isObservationDeclStart(tokens, idx) {
		return true
	}
	// Treat `pure` as a declaration starter only when followed by `val` or `def`.
	if tok.text == "pure" && idx+1 < len(tokens) && tokens[idx+1].kind == tokIdent &&
		(tokens[idx+1].text == "val" || tokens[idx+1].text == "def") {
		return true
	}
	return false
}

// consumeQualifiedIdent reads `ident` followed by zero or more `::ident` segments.
func consumeQualifiedIdent(tokens []qntToken, start int) (name string, nextIdx int, ok bool) {
	if start >= len(tokens) || tokens[start].kind != tokIdent {
		return "", start, false
	}
	parts := []string{tokens[start].text}
	i := start + 1
	for i+1 < len(tokens) && tokens[i].kind == tokPunct && tokens[i].text == "::" && tokens[i+1].kind == tokIdent {
		parts = append(parts, tokens[i+1].text)
		i += 2
	}
	return strings.Join(parts, "::"), i, true
}

const maxQuintExprDepth = 256

func isQuintInfixOp(tok qntToken) bool {
	if tok.kind == tokPunct {
		switch tok.text {
		case "^", "*", "/", "%", "+", "-", ">", "<", ">=", "<=", "!=", "==", "=", "=>", "->":
			return true
		}
		return false
	}
	if tok.kind == tokIdent {
		switch tok.text {
		case "and", "or", "iff", "implies", "in", "leadsTo":
			return true
		}
	}
	return false
}

func skipQuintPostfix(tokens []qntToken, idx int, callable bool) int {
	for idx < len(tokens) {
		t := tokens[idx]
		if t.kind != tokPunct {
			break
		}
		switch t.text {
		case "'":
			idx++
			callable = false
		case ".":
			if idx+1 < len(tokens) && (tokens[idx+1].kind == tokIdent || tokens[idx+1].kind == tokNumber) {
				callable = tokens[idx+1].kind == tokIdent
				idx += 2
			} else {
				return idx
			}
		case "[":
			endB, ok := findMatchingDelimiter(tokens, idx, "[", "]")
			if !ok {
				return idx
			}
			idx = endB + 1
			callable = true
		case "(":
			if !callable {
				return idx
			}
			endP, ok := findMatchingDelimiter(tokens, idx, "(", ")")
			if !ok {
				return idx
			}
			idx = endP + 1
			callable = true
		default:
			return idx
		}
	}
	return idx
}

func skipQuintPrimary(tokens []qntToken, idx, depth int) (int, bool) {
	if idx >= len(tokens) || depth >= maxQuintExprDepth {
		return idx, false
	}
	t := tokens[idx]

	if t.kind == tokIdent {
		switch t.text {
		case "if":
			k := idx + 1
			if k < len(tokens) && tokens[k].kind == tokPunct && tokens[k].text == "(" {
				endP, ok := findMatchingDelimiter(tokens, k, "(", ")")
				if !ok {
					return k, false
				}
				k = endP + 1
			}
			k = skipQuintExpr(tokens, k, depth+1)
			if k < len(tokens) && tokens[k].kind == tokIdent && tokens[k].text == "else" {
				k = skipQuintExpr(tokens, k+1, depth+1)
			}
			return k, false
		case "val", "def", "action", "temporal", "run", "nondet", "pure":
			if t.text == "pure" {
				if idx+1 >= len(tokens) || tokens[idx+1].kind != tokIdent ||
					(tokens[idx+1].text != "val" && tokens[idx+1].text != "def") {
					return idx + 1, true
				}
			}
			k := idx + 1
			if t.text == "pure" {
				k++
			}
			eqIdx := -1
			for d := 0; k < len(tokens); k++ {
				tk := tokens[k]
				if d == 0 {
					if tk.kind == tokPunct && tk.text == "=" {
						eqIdx = k
						break
					}
					if tk.kind == tokPunct && (tk.text == "}" || tk.text == ";") {
						break
					}
				}
				if tk.kind == tokPunct {
					switch tk.text {
					case "{", "(", "[":
						d++
					case "}", ")", "]":
						if d > 0 {
							d--
						}
					}
				}
			}
			if eqIdx < 0 {
				return idx + 1, false
			}
			k = skipQuintExpr(tokens, eqIdx+1, depth+1)
			if k < len(tokens) && tokens[k].kind == tokPunct && tokens[k].text == ";" {
				k++
			}
			k = skipQuintExpr(tokens, k, depth+1)
			return k, false
		case "match":
			k := skipQuintExpr(tokens, idx+1, depth+1)
			if k < len(tokens) && tokens[k].kind == tokPunct && tokens[k].text == "{" {
				if endB, ok := findMatchingDelimiter(tokens, k, "{", "}"); ok {
					k = endB + 1
				}
			}
			return k, false
		case "all", "any", "and", "or":
			if idx+1 < len(tokens) && tokens[idx+1].kind == tokPunct && tokens[idx+1].text == "{" {
				if endB, ok := findMatchingDelimiter(tokens, idx+1, "{", "}"); ok {
					return endB + 1, false
				}
				return idx + 1, false
			}
			if t.text == "and" || t.text == "or" {
				return idx, false
			}
		case "not":
			if idx+1 < len(tokens) && !isModuleDeclBoundary(tokens, idx+1) {
				next, callable := skipQuintPrimary(tokens, idx+1, depth+1)
				if next > idx+1 {
					return next, callable
				}
			}
			return idx + 1, true
		case "else", "module", "import", "export", "type", "const", "var", "invariant", "assume":
			return idx, false
		}
		if isObservationDeclStart(tokens, idx) {
			return idx, false
		}
		_, next, _ := consumeQualifiedIdent(tokens, idx)
		return next, true
	}

	if t.kind == tokNumber || t.kind == tokString {
		return idx + 1, false
	}

	if t.kind == tokPunct {
		switch t.text {
		case "-", "!":
			next, callable := skipQuintPrimary(tokens, idx+1, depth+1)
			if next <= idx+1 {
				return idx + 1, false
			}
			return next, callable
		case "(", "{", "[":
			var closeCh string
			switch t.text {
			case "(":
				closeCh = ")"
			case "{":
				closeCh = "}"
			default:
				closeCh = "]"
			}
			if endD, ok := findMatchingDelimiter(tokens, idx, t.text, closeCh); ok {
				return endD + 1, t.text == "(" || t.text == "["
			}
			return idx + 1, false
		}
	}
	return idx, false
}

// skipQuintExpr advances past a Quint expression (including LetIn local
// operDef chains, if/else, match, all/any, postfix calls/accesses, and infix
// chains) with a strict recursion bound and monotonic progress.
func skipQuintExpr(tokens []qntToken, idx, depth int) int {
	if idx >= len(tokens) || depth >= maxQuintExprDepth {
		return idx
	}
	next, callable := skipQuintPrimary(tokens, idx, depth)
	if next <= idx {
		return idx
	}
	idx = skipQuintPostfix(tokens, next, callable)
	for idx < len(tokens) && isQuintInfixOp(tokens[idx]) {
		opIdx := idx
		idx++
		pNext, pCallable := skipQuintPrimary(tokens, idx, depth+1)
		if pNext <= idx {
			return opIdx + 1
		}
		idx = skipQuintPostfix(tokens, pNext, pCallable)
	}
	return idx
}

// scanRunDeclEnd advances past a module-level `run` declaration header, its
// body expression via skipQuintExpr, and one optional trailing `;`.
func scanRunDeclEnd(tokens []qntToken, runIdx int) int {
	j := runIdx + 1
	foundEq := false
	for brDepth := 0; j < len(tokens); j++ {
		t := tokens[j]
		if brDepth == 0 {
			if t.kind == tokPunct && t.text == "=" {
				j++
				foundEq = true
				break
			}
			if (t.kind == tokPunct && (t.text == "}" || t.text == ";")) || isModuleDeclBoundary(tokens, j) {
				return j
			}
		}
		if t.kind == tokPunct {
			if t.text == "{" || t.text == "(" || t.text == "[" {
				brDepth++
			} else if (t.text == "}" || t.text == ")" || t.text == "]") && brDepth > 0 {
				brDepth--
			}
		}
	}
	if !foundEq {
		return j
	}
	j = skipQuintExpr(tokens, j, 0)
	if j < len(tokens) && tokens[j].kind == tokPunct && tokens[j].text == ";" {
		j++
	}
	return j
}

func extractQuintDeclarations(relPath string, tokens []qntToken) (ParsedFile, error) {
	var decls []Declaration
	var imports, rawImports, declaredModules, modelExtras []string
	var modules []moduleFrame
	depth := 0

	currentModuleDepth := func() int {
		if len(modules) == 0 {
			return 0
		}
		return modules[len(modules)-1].depth
	}
	currentModuleName := func() string {
		if len(modules) == 0 {
			return ""
		}
		parts := make([]string, len(modules))
		for i, m := range modules {
			parts[i] = m.name
		}
		return strings.Join(parts, ".")
	}

	for i := 0; i < len(tokens); {
		tok := tokens[i]

		if depth == currentModuleDepth() {
			if tok.kind == tokIdent && tok.text == "module" {
				modName, nextIdx, ok := consumeQualifiedIdent(tokens, i+1)
				if !ok {
					return ParsedFile{}, fmt.Errorf("%s:%d: malformed module declaration (missing name)", relPath, tok.line)
				}
				if nextIdx < len(tokens) && tokens[nextIdx].kind == tokPunct && tokens[nextIdx].text == "{" {
					depth++
					modules = append(modules, moduleFrame{name: modName, depth: depth})
					declaredModules = append(declaredModules, currentModuleName())
					i = nextIdx + 1
					continue
				}
				if nextIdx >= len(tokens) || tokens[nextIdx].kind != tokPunct || tokens[nextIdx].text != "=" {
					i = nextIdx
					continue
				}
				// Fall through to shared import/export/module-instantiation scanner below.
			}

			if tok.kind == tokIdent && tok.text == "run" {
				i = scanRunDeclEnd(tokens, i)
				continue
			}

			if tok.kind == tokIdent && (tok.text == "import" || tok.text == "export" || tok.text == "module" ||
				tok.text == "const" || tok.text == "var" || tok.text == "type" || isObservationDeclStart(tokens, i)) {
				j := i + 1
				brDepth := 0
				fromPath := ""
				stmtEnd := -1
				var hdr []string
				isDir := tok.text == "import" || tok.text == "export" || tok.text == "module"
				if isDir {
					hdr = []string{tok.text}
				}
				joinNext := false
				for j < len(tokens) {
					t := tokens[j]
					if brDepth == 0 && (isModuleDeclBoundary(tokens, j) || (t.kind == tokPunct && t.text == "}")) {
						break
					}
					if t.kind == tokPunct {
						if t.text == "{" || t.text == "(" || t.text == "[" {
							brDepth++
						} else if (t.text == "}" || t.text == ")" || t.text == "]") && brDepth > 0 {
							brDepth--
						}
					}
					if tok.text == "import" && brDepth == 0 && t.kind == tokIdent && t.text == "from" {
						if j+1 >= len(tokens) || tokens[j+1].kind != tokString {
							return ParsedFile{}, fmt.Errorf("%s:%d: malformed import from clause (expected string literal)", relPath, t.line)
						}
						unquoted, uErr := unquoteQuintString(tokens[j+1].text)
						if uErr != nil || unquoted == "" {
							return ParsedFile{}, fmt.Errorf("%s:%d: invalid import path %s", relPath, t.line, tokens[j+1].text)
						}
						imports = append(imports, unquoted)
						fromPath = unquoted
						stmtEnd = j
						j += 2
						continue
					}
					if isDir && brDepth == 0 && stmtEnd < 0 && (t.kind != tokPunct || (t.text != "(" && t.text != ")")) {
						switch {
						case t.kind == tokPunct && t.text == "::":
							joinNext = true
						case joinNext:
							hdr[len(hdr)-1] += "::" + t.text
							joinNext = false
						default:
							hdr = append(hdr, t.text)
						}
					}
					j++
				}
				if stmtEnd < 0 {
					stmtEnd = j
				}
				if isDir {
					src, alias := "", ""
					if len(hdr) >= 4 && hdr[0] == "module" && hdr[2] == "=" {
						src, alias = hdr[3], hdr[1]
					} else if len(hdr) >= 2 && hdr[0] != "module" {
						src = hdr[1]
						if len(hdr) >= 4 && hdr[2] == "as" {
							alias = hdr[3]
						} else if len(hdr) == 2 {
							alias = src
						}
					}
					stmt := joinNormalizedTokens(tokens[i:stmtEnd])
					if fromPath != "" {
						stmt += " from " + strconv.Quote(fromPath)
					}
					rawImports = append(rawImports, currentModuleName()+"\x00"+fromPath+"\x00"+src+"\x00"+alias+"\x00"+stmt)
				} else {
					name, _, ok := consumeQualifiedIdent(tokens, i+1)
					if !ok {
						name = tok.text
					}
					modelExtras = append(modelExtras, currentModuleName()+"\x00"+tok.text+"\x00"+name+"\x00"+joinNormalizedTokens(tokens[i:j]))
				}
				i = j
				continue
			}

			pure := false
			startIdx := i
			declLine := tok.line
			if tok.kind == tokIdent && tok.text == "pure" && i+1 < len(tokens) &&
				tokens[i+1].kind == tokIdent && (tokens[i+1].text == "val" || tokens[i+1].text == "def") {
				pure = true
				i++
				tok = tokens[i]
			}

			if tok.kind == tokIdent {
				if kind, ok := trackedKeywordKind(tok.text); ok {
					decl, nextIdx, err := parseTrackedDeclaration(relPath, currentModuleName(), kind, pure, declLine, tokens, i, depth)
					if err != nil {
						return ParsedFile{}, err
					}
					decls = append(decls, decl)
					i = nextIdx
					continue
				}
			}
			i = startIdx
		}

		if tok.kind == tokPunct {
			switch tok.text {
			case "{":
				depth++
			case "}":
				if len(modules) > 0 && depth == modules[len(modules)-1].depth {
					modules = modules[:len(modules)-1]
				}
				if depth > 0 {
					depth--
				}
			}
		}
		i++
	}

	sort.Strings(imports)
	sort.Strings(declaredModules)
	return ParsedFile{
		RelPath:      relPath,
		Declarations: decls,
		Imports:      compactStrings(imports),
		modules:      compactStrings(declaredModules),
		modelExtras:  modelExtras,
		rawImports:   rawImports,
	}, nil
}

func compactStrings(sorted []string) []string {
	if len(sorted) <= 1 {
		return sorted
	}
	out := sorted[:1]
	for _, s := range sorted[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

func trackedKeywordKind(kw string) (DeclarationKind, bool) {
	switch kw {
	case "val":
		return DeclVal, true
	case "invariant":
		return DeclInvariant, true
	case "temporal":
		return DeclTemporal, true
	case "assume":
		return DeclAssume, true
	case "def":
		return DeclDef, true
	case "action":
		return DeclAction, true
	default:
		return "", false
	}
}

func parseTrackedDeclaration(
	relPath, moduleName string,
	kind DeclarationKind,
	pure bool,
	declLine int,
	tokens []qntToken,
	kwIdx int,
	baseDepth int,
) (Declaration, int, error) {
	name, i, ok := consumeQualifiedIdent(tokens, kwIdx+1)
	if !ok {
		return Declaration{}, 0, fmt.Errorf("%s:%d: malformed %s declaration (missing identifier)", relPath, declLine, kind)
	}
	if name == "_" && kind != DeclAssume {
		return Declaration{}, 0, fmt.Errorf("%s:%d: malformed %s declaration (wildcard name '_' is only valid for assume)", relPath, declLine, kind)
	}

	var paramsNorm string
	if i < len(tokens) && tokens[i].kind == tokPunct && tokens[i].text == "(" {
		endParen, ok := findMatchingDelimiter(tokens, i, "(", ")")
		if !ok {
			return Declaration{}, 0, fmt.Errorf("%s:%d: malformed %s %s parameter list", relPath, declLine, kind, name)
		}
		paramsNorm = joinNormalizedTokens(tokens[i+1 : endParen])
		i = endParen + 1
	}

	// Scan optional type annotation up to the declaration's top-level '='.
	eqIdx := -1
	typeStart := -1
	depth := baseDepth
	for j := i; j < len(tokens); j++ {
		t := tokens[j]
		if depth == baseDepth {
			if t.kind == tokPunct && t.text == "=" {
				eqIdx = j
				break
			}
			if t.kind == tokPunct && t.text == ":" && typeStart < 0 {
				typeStart = j + 1
				continue
			}
			if t.kind == tokPunct && t.text == "}" {
				break
			}
			if isModuleDeclBoundary(tokens, j) {
				break
			}
		}
		if t.kind == tokPunct {
			switch t.text {
			case "{", "(", "[":
				depth++
			case "}", ")", "]":
				depth--
			}
		}
	}
	if eqIdx < 0 {
		return Declaration{}, 0, fmt.Errorf("%s:%d: malformed %s %s declaration (missing '=')", relPath, declLine, kind, name)
	}

	var typeNorm string
	if typeStart >= 0 && typeStart <= eqIdx {
		typeNorm = joinNormalizedTokens(tokens[typeStart:eqIdx])
	}

	bodyStart := eqIdx + 1
	bodyEnd := bodyStart
	depth = baseDepth
	inLocalBinding := false
	localOK := true // Allow unbraced local `val`/`def`/`pure`/`nondet` immediately after '=' or after ';' ending a local binding.
	for bodyEnd < len(tokens) {
		t := tokens[bodyEnd]
		if depth == baseDepth {
			if t.kind == tokPunct && t.text == "}" {
				break
			}
			isLocalStarter := t.kind == tokIdent && (t.text == "val" || t.text == "def" || t.text == "nondet" ||
				(t.text == "pure" && bodyEnd+1 < len(tokens) && tokens[bodyEnd+1].kind == tokIdent &&
					(tokens[bodyEnd+1].text == "val" || tokens[bodyEnd+1].text == "def")))
			if localOK && isLocalStarter {
				inLocalBinding = true
				localOK = false
				bodyEnd++
				continue
			}
			if isModuleDeclBoundary(tokens, bodyEnd) {
				break
			}
			if t.kind == tokPunct && t.text == ";" {
				localOK = inLocalBinding
				inLocalBinding = false
			} else {
				localOK = false
			}
		}
		if t.kind == tokPunct {
			switch t.text {
			case "{", "(", "[":
				depth++
			case "}", ")", "]":
				depth--
			}
		}
		bodyEnd++
	}

	bodyTokens := tokens[bodyStart:bodyEnd]
	for len(bodyTokens) > 0 && bodyTokens[len(bodyTokens)-1].kind == tokPunct && bodyTokens[len(bodyTokens)-1].text == ";" {
		bodyTokens = bodyTokens[:len(bodyTokens)-1]
	}
	if len(bodyTokens) == 0 {
		return Declaration{}, 0, fmt.Errorf("%s:%d: malformed %s %s declaration (empty expression body)", relPath, declLine, kind, name)
	}

	bodyNorm := joinNormalizedTokens(bodyTokens)
	fullName := name
	if moduleName != "" {
		fullName = moduleName + "." + name
	}
	sigNorm := formatDeclarationSignature(paramsNorm, typeNorm, bodyNorm)

	return Declaration{
		File:                relPath,
		Line:                declLine,
		Kind:                kind,
		Module:              moduleName,
		Name:                name,
		FullName:            fullName,
		Pure:                pure,
		ParamsNormalized:    paramsNorm,
		TypeNormalized:      typeNorm,
		BodyNormalized:      bodyNorm,
		SignatureNormalized: sigNorm,
	}, bodyEnd, nil
}

func findMatchingDelimiter(tokens []qntToken, openIdx int, open, close string) (int, bool) {
	depth := 0
	for i := openIdx; i < len(tokens); i++ {
		if tokens[i].kind != tokPunct {
			continue
		}
		switch tokens[i].text {
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return -1, false
}

func joinNormalizedTokens(tokens []qntToken) string {
	if len(tokens) == 0 {
		return ""
	}
	parts := make([]string, len(tokens))
	for i, t := range tokens {
		parts[i] = t.text
	}
	return strings.Join(parts, " ")
}

func formatDeclarationSignature(paramsNorm, typeNorm, bodyNorm string) string {
	var b strings.Builder
	if paramsNorm != "" {
		fmt.Fprintf(&b, "(%s) ", paramsNorm)
	}
	if typeNorm != "" {
		fmt.Fprintf(&b, ": %s ", typeNorm)
	}
	fmt.Fprintf(&b, "= %s", bodyNorm)
	return b.String()
}

// IsInvariantNamedVal reports whether a Quint `val` identifier follows the invariant
// naming convention (`*Inv`, `inv*`, or `*_inv`).
func IsInvariantNamedVal(name string) bool {
	return strings.HasSuffix(name, "Inv") ||
		strings.HasPrefix(name, "inv") ||
		strings.HasSuffix(name, "_inv")
}

func matchesRequestedInvariant(d *Declaration, requested []string) bool {
	for _, req := range requested {
		if d.FullName == req {
			return true
		}
		if !strings.Contains(req, ".") && d.Name == req {
			return true
		}
	}
	return false
}

// isTrackedSpecDecl reports whether d is protected by base-ref anti-drift
// and static vacuity checks. Changes to `action` and helper `def` declarations
// remain allowed unless explicitly listed in requestedInvariants.
func isTrackedSpecDecl(d *Declaration, requestedInvariants []string) bool {
	if d.Kind == DeclInvariant || d.Kind == DeclTemporal || d.Kind == DeclAssume {
		return true
	}
	if d.Kind == DeclVal && IsInvariantNamedVal(d.Name) {
		return true
	}
	return matchesRequestedInvariant(d, requestedInvariants)
}

// stripOuterParensLinear strips balanced outer parentheses in O(n) time.
func stripOuterParensLinear(toks []string) []string {
	n := len(toks)
	if n < 2 || toks[0] != "(" || toks[n-1] != ")" {
		return toks
	}
	match := make([]int, n)
	var stack []int
	for i, tok := range toks {
		switch tok {
		case "(":
			stack = append(stack, i)
		case ")":
			if len(stack) == 0 {
				return toks
			}
			open := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			match[open] = i
		}
	}
	if len(stack) != 0 {
		return toks
	}
	lo, hi := 0, n-1
	for lo < hi && toks[lo] == "(" && match[lo] == hi {
		lo++
		hi--
	}
	return toks[lo : hi+1]
}

// constBoolParser folds purely constant boolean expressions with precedence:
// iff/<=> < implies/=> < or/|| < and/&& < ==/!= < unary not/! < primary.
type constBoolParser struct {
	toks []string
	pos  int
}

func (p *constBoolParser) peek() string {
	if p.pos >= len(p.toks) {
		return ""
	}
	return p.toks[p.pos]
}

func (p *constBoolParser) parseIff() (bool, bool) {
	left, ok := p.parseImplies()
	if !ok {
		return false, false
	}
	for {
		op := p.peek()
		if op != "iff" && op != "<=>" {
			return left, true
		}
		p.pos++
		right, ok := p.parseImplies()
		if !ok {
			return false, false
		}
		left = (left == right)
	}
}

func (p *constBoolParser) parseImplies() (bool, bool) {
	left, ok := p.parseOr()
	if !ok {
		return false, false
	}
	if op := p.peek(); op == "implies" || op == "=>" {
		p.pos++
		right, ok := p.parseImplies()
		if !ok {
			return false, false
		}
		return (!left || right), true
	}
	return left, true
}

func (p *constBoolParser) parseOr() (bool, bool) {
	left, ok := p.parseAnd()
	if !ok {
		return false, false
	}
	for {
		op := p.peek()
		if op != "or" && op != "||" {
			return left, true
		}
		p.pos++
		right, ok := p.parseAnd()
		if !ok {
			return false, false
		}
		left = left || right
	}
}

func (p *constBoolParser) parseAnd() (bool, bool) {
	left, ok := p.parseEq()
	if !ok {
		return false, false
	}
	for {
		op := p.peek()
		if op != "and" && op != "&&" {
			return left, true
		}
		p.pos++
		right, ok := p.parseEq()
		if !ok {
			return false, false
		}
		left = left && right
	}
}

func (p *constBoolParser) parseEq() (bool, bool) {
	left, ok := p.parseUnary()
	if !ok {
		return false, false
	}
	for {
		op := p.peek()
		if op != "==" && op != "!=" {
			return left, true
		}
		p.pos++
		right, ok := p.parseUnary()
		if !ok {
			return false, false
		}
		if op == "==" {
			left = (left == right)
		} else {
			left = (left != right)
		}
	}
}

func (p *constBoolParser) parseUnary() (bool, bool) {
	switch p.peek() {
	case "!":
		p.pos++
		v, ok := p.parseUnary()
		return !v, ok
	case "not":
		p.pos++
		if p.peek() != "(" {
			return false, false
		}
		p.pos++
		v, ok := p.parseIff()
		if !ok || p.peek() != ")" {
			return false, false
		}
		p.pos++
		return !v, true
	default:
		return p.parsePrimary()
	}
}

func (p *constBoolParser) parsePrimary() (bool, bool) {
	switch p.peek() {
	case "true":
		p.pos++
		return true, true
	case "false":
		p.pos++
		return false, true
	case "(":
		p.pos++
		v, ok := p.parseIff()
		if !ok || p.peek() != ")" {
			return false, false
		}
		p.pos++
		return v, true
	default:
		return false, false
	}
}

func isVacuouslyTrueBody(bodyNorm string) bool {
	toks := stripOuterParensLinear(strings.Fields(bodyNorm))
	if len(toks) == 0 {
		return false
	}
	if len(toks) == 1 && toks[0] == "true" {
		return true
	}
	p := constBoolParser{toks: toks}
	val, ok := p.parseIff()
	return ok && p.pos == len(toks) && val
}

// CheckVacuity checks that every explicitly requested invariant exists in decls
// and that no tracked spec declaration has a trivially vacuous (`true`, `(true)`,
// or constant boolean tautology) body.
func CheckVacuity(decls []Declaration, requestedInvariants []string) []VacuityViolation {
	var violations []VacuityViolation

	for _, req := range normalizeNameList(requestedInvariants) {
		found := false
		for _, d := range decls {
			if d.FullName == req || (!strings.Contains(req, ".") && d.Name == req) {
				found = true
				break
			}
		}
		if !found {
			violations = append(violations, VacuityViolation{
				Kind:   "missing_invariant",
				Name:   req,
				Detail: fmt.Sprintf("requested invariant %q was not found in any .qnt specification", req),
			})
		}
	}

	sortedDecls := append([]Declaration(nil), decls...)
	sort.Slice(sortedDecls, func(i, j int) bool {
		if sortedDecls[i].File != sortedDecls[j].File {
			return sortedDecls[i].File < sortedDecls[j].File
		}
		if sortedDecls[i].Line != sortedDecls[j].Line {
			return sortedDecls[i].Line < sortedDecls[j].Line
		}
		return sortedDecls[i].FullName < sortedDecls[j].FullName
	})

	for i := range sortedDecls {
		d := &sortedDecls[i]
		if !isTrackedSpecDecl(d, requestedInvariants) {
			continue
		}
		if isVacuouslyTrueBody(d.BodyNormalized) {
			violations = append(violations, VacuityViolation{
				Kind:   "vacuous_true",
				Name:   d.FullName,
				File:   d.File,
				Line:   d.Line,
				Body:   d.BodyNormalized,
				Detail: fmt.Sprintf("%s %s is trivially vacuous (%s)", d.Kind, d.FullName, d.BodyNormalized),
			})
		}
	}

	return violations
}

// CompareSpecDeclarations compares tracked Quint specification declarations
// (`invariant`, `temporal`, `assume`, invariant-named `val`, and explicitly requested
// invariants) keyed by file identity, module, kind, and name. Any deletion, move
// across files, expression change, or extra shadowed duplicate produces a DriftViolation.
func CompareSpecDeclarations(baseDecls, headDecls []Declaration, requestedInvariants []string) []DriftViolation {
	type declKey struct {
		file   string
		module string
		kind   DeclarationKind
		name   string
	}

	group := func(decls []Declaration) map[declKey][]Declaration {
		m := make(map[declKey][]Declaration)
		for i := range decls {
			d := &decls[i]
			if !isTrackedSpecDecl(d, requestedInvariants) {
				continue
			}
			k := declKey{file: d.File, module: d.Module, kind: d.Kind, name: d.Name}
			m[k] = append(m[k], *d)
		}
		for k := range m {
			list := m[k]
			sort.Slice(list, func(i, j int) bool {
				if list[i].SignatureNormalized != list[j].SignatureNormalized {
					return list[i].SignatureNormalized < list[j].SignatureNormalized
				}
				return list[i].Line < list[j].Line
			})
			m[k] = list
		}
		return m
	}

	baseMap := group(baseDecls)
	headMap := group(headDecls)

	keys := make([]declKey, 0, len(baseMap))
	for k := range baseMap {
		keys = append(keys, k)
	}
	for k := range headMap {
		if k.kind == DeclAssume {
			if _, exists := baseMap[k]; !exists {
				keys = append(keys, k)
			}
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].file != keys[j].file {
			return keys[i].file < keys[j].file
		}
		if keys[i].module != keys[j].module {
			return keys[i].module < keys[j].module
		}
		if keys[i].name != keys[j].name {
			return keys[i].name < keys[j].name
		}
		return keys[i].kind < keys[j].kind
	})

	displayName := func(k declKey) string {
		if k.module == "" {
			return k.name
		}
		return k.module + "." + k.name
	}

	var violations []DriftViolation
	for _, k := range keys {
		name := displayName(k)
		baseList := baseMap[k]
		headList, ok := headMap[k]
		if !ok || len(headList) == 0 {
			for _, b := range baseList {
				violations = append(violations, DriftViolation{
					Kind:          "deleted",
					Name:          name,
					DeclKind:      k.kind,
					BaseFile:      b.File,
					BaseSignature: b.SignatureNormalized,
					Detail:        fmt.Sprintf("%s %s in %s was deleted, moved, or changed kind", k.kind, name, k.file),
				})
			}
			continue
		}

		if k.kind != DeclAssume && k.name != "_" && len(headList) > len(baseList) {
			violations = append(violations, DriftViolation{
				Kind:          "duplicate_shadow",
				Name:          name,
				DeclKind:      k.kind,
				BaseFile:      baseList[0].File,
				HeadFile:      headList[0].File,
				BaseSignature: baseList[0].SignatureNormalized,
				HeadSignature: headList[len(headList)-1].SignatureNormalized,
				Detail:        fmt.Sprintf("%s %s in %s gained duplicate shadowed declaration(s) (%d -> %d)", k.kind, name, k.file, len(baseList), len(headList)),
			})
			continue
		}

		if len(baseList) == 1 && len(headList) == 1 {
			if baseList[0].SignatureNormalized != headList[0].SignatureNormalized {
				violations = append(violations, DriftViolation{
					Kind:          "modified",
					Name:          name,
					DeclKind:      k.kind,
					BaseFile:      baseList[0].File,
					HeadFile:      headList[0].File,
					BaseSignature: baseList[0].SignatureNormalized,
					HeadSignature: headList[0].SignatureNormalized,
					Detail:        fmt.Sprintf("%s %s in %s expression changed relative to base", k.kind, name, k.file),
				})
			}
			continue
		}

		matched := make([]bool, len(headList))
		for _, b := range baseList {
			foundIdx := -1
			for j, h := range headList {
				if !matched[j] && h.SignatureNormalized == b.SignatureNormalized {
					foundIdx = j
					break
				}
			}
			if foundIdx >= 0 {
				matched[foundIdx] = true
				continue
			}
			var headSig, headFile string
			kindLabel := "deleted"
			detail := fmt.Sprintf("%s %s entry in %s was deleted relative to base", k.kind, name, k.file)
			for j, h := range headList {
				if !matched[j] {
					matched[j] = true
					headSig = h.SignatureNormalized
					headFile = h.File
					kindLabel = "modified"
					detail = fmt.Sprintf("%s %s in %s expression changed relative to base", k.kind, name, k.file)
					break
				}
			}
			violations = append(violations, DriftViolation{
				Kind:          kindLabel,
				Name:          name,
				DeclKind:      k.kind,
				BaseFile:      b.File,
				HeadFile:      headFile,
				BaseSignature: b.SignatureNormalized,
				HeadSignature: headSig,
				Detail:        detail,
			})
		}

		// Adding assumptions weakens verified requirements, so any extra anonymous
		// or duplicate assume entries in head fail anti-drift.
		if k.kind == DeclAssume {
			for j, h := range headList {
				if matched[j] {
					continue
				}
				violations = append(violations, DriftViolation{
					Kind:          "added",
					Name:          name,
					DeclKind:      DeclAssume,
					HeadFile:      h.File,
					HeadSignature: h.SignatureNormalized,
					Detail:        fmt.Sprintf("assume %s in %s was added relative to base", name, k.file),
				})
			}
		}
	}

	return violations
}

func normalizeNameList(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(items))
	var out []string
	for _, raw := range items {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out
}

func validateNameList(flagName string, items []string) ([]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		if strings.ContainsRune(raw, 0) {
			return nil, fmt.Errorf("%s contains NUL byte", flagName)
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil, fmt.Errorf("%s must not contain empty entries", flagName)
		}
		if seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out, nil
}

func validateSingleOptionalName(flagName, raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("%s contains NUL byte", flagName)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%s must not be whitespace-only", flagName)
	}
	if strings.IndexFunc(trimmed, unicode.IsSpace) >= 0 {
		return "", fmt.Errorf("%s must not contain whitespace", flagName)
	}
	return trimmed, nil
}

// ValidateInvariantName rejects empty, NUL, or whitespace-containing invariant names.
func ValidateInvariantName(name string) error {
	if strings.ContainsRune(name, 0) {
		return errors.New("invariant name contains NUL byte")
	}
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return errors.New("invariant name must not be empty")
	}
	if strings.IndexFunc(name, unicode.IsSpace) >= 0 {
		return fmt.Errorf("invariant name %q must not contain whitespace", name)
	}
	return nil
}
