package rustproof

import (
	"bytes"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type rustTokKind int

const (
	rtIdent rustTokKind = iota
	rtNumber
	rtString
	rtChar
	rtLifetime
	rtPunct
)

type rustTok struct {
	kind rustTokKind
	text string
	line int
}

// ParseFile lexes a Rust source file with awareness of line comments, nested block
// comments, raw strings (r#"..."#), byte/c-strings, char/byte literals, and lifetimes,
// then extracts Verus declarations, Kani harnesses, and static trust-hole/vacuity findings.
func ParseFile(relPath string, data []byte) (ParsedFile, error) {
	if int64(len(data)) > MaxRustFileBytes {
		return ParsedFile{}, fmt.Errorf("%s exceeds max size of %d bytes", relPath, MaxRustFileBytes)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return ParsedFile{}, fmt.Errorf("%s contains NUL byte", relPath)
	}
	if !utf8.Valid(data) {
		return ParsedFile{}, fmt.Errorf("%s contains invalid UTF-8", relPath)
	}

	toks, err := tokenizeRust(relPath, string(data))
	if err != nil {
		return ParsedFile{}, err
	}

	return extractRustProofItems(relPath, toks), nil
}

func isIdentStart(r rune) bool {
	return r == '_' || unicode.IsLetter(r)
}

func isIdentContinue(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func advanceLineIfBreak(src string, i, line int) (next int, newLine int, broke bool) {
	switch src[i] {
	case '\r':
		if i+1 < len(src) && src[i+1] == '\n' {
			return i + 2, line + 1, true
		}
		return i + 1, line + 1, true
	case '\n':
		return i + 1, line + 1, true
	default:
		return i, line, false
	}
}

func scanRawString(relPath, src string, quoteStart, hashes, startLine int) (endIdx int, endLine int, err error) {
	n := len(src)
	i := quoteStart + 1
	line := startLine
	for i < n {
		if next, nl, broke := advanceLineIfBreak(src, i, line); broke {
			i = next
			line = nl
			continue
		}
		if src[i] == '"' {
			matched := 0
			for matched < hashes && i+1+matched < n && src[i+1+matched] == '#' {
				matched++
			}
			if matched == hashes {
				return i + 1 + hashes, line, nil
			}
		}
		i++
	}
	return 0, line, fmt.Errorf("%s:%d: unclosed raw string literal", relPath, startLine)
}

func consumeRustEscape(relPath, src string, escIdx, line int, inString bool) (nextIdx int, nextLine int, err error) {
	n := len(src)
	if escIdx+1 >= n {
		return 0, line, fmt.Errorf("%s:%d: unterminated escape sequence", relPath, line)
	}
	c := src[escIdx+1]
	if inString && (c == '\n' || c == '\r') {
		next, nl, _ := advanceLineIfBreak(src, escIdx+1, line)
		return next, nl, nil
	}
	switch c {
	case '\\', '"', '\'', 'n', 'r', 't', '0':
		return escIdx + 2, line, nil
	case 'x':
		if escIdx+3 >= n || !isHexDigit(src[escIdx+2]) || !isHexDigit(src[escIdx+3]) {
			return 0, line, fmt.Errorf("%s:%d: invalid hex escape", relPath, line)
		}
		return escIdx + 4, line, nil
	case 'u':
		if escIdx+2 >= n || src[escIdx+2] != '{' {
			return 0, line, fmt.Errorf("%s:%d: invalid unicode escape", relPath, line)
		}
		j := escIdx + 3
		digits := 0
		var val uint64
		for j < n && src[j] != '}' {
			if src[j] == '_' {
				j++
				continue
			}
			if !isHexDigit(src[j]) {
				return 0, line, fmt.Errorf("%s:%d: invalid unicode escape", relPath, line)
			}
			digits++
			if digits > 6 {
				return 0, line, fmt.Errorf("%s:%d: unicode escape too long", relPath, line)
			}
			val = (val << 4) | uint64(hexVal(src[j]))
			j++
		}
		if digits == 0 || j >= n || src[j] != '}' || val > utf8.MaxRune || !utf8.ValidRune(rune(val)) {
			return 0, line, fmt.Errorf("%s:%d: invalid unicode scalar value escape", relPath, line)
		}
		return j + 1, line, nil
	default:
		return 0, line, fmt.Errorf("%s:%d: unsupported escape \\%c", relPath, line, c)
	}
}

func hexVal(b byte) byte {
	switch {
	case b >= '0' && b <= '9':
		return b - '0'
	case b >= 'a' && b <= 'f':
		return 10 + (b - 'a')
	default:
		return 10 + (b - 'A')
	}
}

func scanQuotedString(relPath, src string, quoteStart, startLine int) (endIdx int, endLine int, err error) {
	n := len(src)
	i := quoteStart + 1
	line := startLine
	for i < n {
		if src[i] == '\\' {
			ni, nl, escErr := consumeRustEscape(relPath, src, i, line, true)
			if escErr != nil {
				return 0, nl, escErr
			}
			i, line = ni, nl
			continue
		}
		if next, nl, broke := advanceLineIfBreak(src, i, line); broke {
			i, line = next, nl
			continue
		}
		if src[i] == '"' {
			return i + 1, line, nil
		}
		i++
	}
	return 0, line, fmt.Errorf("%s:%d: unclosed string literal", relPath, startLine)
}

func scanByteLiteral(relPath, src string, quoteStart, startLine int) (endIdx int, err error) {
	n := len(src)
	i := quoteStart + 1
	if i >= n || src[i] == '\'' || src[i] == '\n' || src[i] == '\r' {
		return 0, fmt.Errorf("%s:%d: invalid byte literal", relPath, startLine)
	}
	if src[i] == '\\' {
		ni, _, escErr := consumeRustEscape(relPath, src, i, startLine, false)
		if escErr != nil {
			return 0, escErr
		}
		i = ni
	} else {
		i++
	}
	if i >= n || src[i] != '\'' {
		return 0, fmt.Errorf("%s:%d: unclosed byte literal", relPath, startLine)
	}
	return i + 1, nil
}

func countHashesBeforeQuote(src string, start int) (hashes int, hasQuote bool) {
	j := start
	for j < len(src) && src[j] == '#' {
		hashes++
		j++
	}
	return hashes, j < len(src) && src[j] == '"'
}

func tokenizeRust(relPath, src string) ([]rustTok, error) {
	type openDelim struct {
		ch   byte
		line int
	}
	var toks []rustTok
	var delims []openDelim

	n := len(src)
	line := 1
	for i := 0; i < n; {
		if next, nl, broke := advanceLineIfBreak(src, i, line); broke {
			i, line = next, nl
			continue
		}
		c := src[i]
		if c == ' ' || c == '\t' || c == '\v' || c == '\f' {
			i++
			continue
		}

		// Line comment (//, ///, //!).
		if c == '/' && i+1 < n && src[i+1] == '/' {
			i += 2
			for i < n && src[i] != '\n' && src[i] != '\r' {
				i++
			}
			continue
		}

		// Nested block comment (/* ... /* ... */ ... */).
		if c == '/' && i+1 < n && src[i+1] == '*' {
			startLine := line
			i += 2
			depth := 1
			for i < n && depth > 0 {
				if next, nl, broke := advanceLineIfBreak(src, i, line); broke {
					i, line = next, nl
					continue
				}
				if i+1 < n && src[i] == '/' && src[i+1] == '*' {
					depth++
					i += 2
					continue
				}
				if i+1 < n && src[i] == '*' && src[i+1] == '/' {
					depth--
					i += 2
					continue
				}
				i++
			}
			if depth != 0 {
				return nil, fmt.Errorf("%s:%d: unclosed block comment", relPath, startLine)
			}
			continue
		}

		// Raw strings: r"...", r#"..."#, r##"..."##, and raw identifier r#<ident>.
		if c == 'r' {
			if hashes, hasQuote := countHashesBeforeQuote(src, i+1); hasQuote {
				startLine := line
				endIdx, endLine, sErr := scanRawString(relPath, src, i+1+hashes, hashes, startLine)
				if sErr != nil {
					return nil, sErr
				}
				toks = append(toks, rustTok{kind: rtString, text: src[i:endIdx], line: startLine})
				i, line = endIdx, endLine
				continue
			}
			if i+2 < n && src[i+1] == '#' {
				r, sz := utf8.DecodeRuneInString(src[i+2:])
				if isIdentStart(r) {
					start := i
					i += 2 + sz
					for i < n {
						nr, nsz := utf8.DecodeRuneInString(src[i:])
						if !isIdentContinue(nr) {
							break
						}
						i += nsz
					}
					toks = append(toks, rustTok{kind: rtIdent, text: src[start:i], line: line})
					continue
				}
			}
		}

		// Byte/C raw strings: br"...", br#"..."#, cr"...", cr#"..."#.
		if (c == 'b' || c == 'c') && i+1 < n && src[i+1] == 'r' {
			if hashes, hasQuote := countHashesBeforeQuote(src, i+2); hasQuote {
				startLine := line
				endIdx, endLine, sErr := scanRawString(relPath, src, i+2+hashes, hashes, startLine)
				if sErr != nil {
					return nil, sErr
				}
				toks = append(toks, rustTok{kind: rtString, text: src[i:endIdx], line: startLine})
				i, line = endIdx, endLine
				continue
			}
		}

		// Byte/C quoted strings: b"...", c"..." and byte literal b'...'.
		if (c == 'b' || c == 'c') && i+1 < n && src[i+1] == '"' {
			startLine := line
			endIdx, endLine, sErr := scanQuotedString(relPath, src, i+1, startLine)
			if sErr != nil {
				return nil, sErr
			}
			toks = append(toks, rustTok{kind: rtString, text: src[i:endIdx], line: startLine})
			i, line = endIdx, endLine
			continue
		}
		if c == 'b' && i+1 < n && src[i+1] == '\'' {
			endIdx, bErr := scanByteLiteral(relPath, src, i+1, line)
			if bErr != nil {
				return nil, bErr
			}
			toks = append(toks, rustTok{kind: rtChar, text: src[i:endIdx], line: line})
			i = endIdx
			continue
		}

		// Regular quoted string "...".
		if c == '"' {
			startLine := line
			endIdx, endLine, sErr := scanQuotedString(relPath, src, i, startLine)
			if sErr != nil {
				return nil, sErr
			}
			toks = append(toks, rustTok{kind: rtString, text: src[i:endIdx], line: startLine})
			i, line = endIdx, endLine
			continue
		}

		// Character literal '...' vs lifetime/loop label 'ident.
		if c == '\'' {
			start := i
			if i+1 >= n || src[i+1] == '\n' || src[i+1] == '\r' || src[i+1] == '\'' {
				return nil, fmt.Errorf("%s:%d: invalid character literal", relPath, line)
			}
			if src[i+1] == '\\' {
				ni, _, escErr := consumeRustEscape(relPath, src, i+1, line, false)
				if escErr != nil {
					return nil, escErr
				}
				if ni >= n || src[ni] != '\'' {
					return nil, fmt.Errorf("%s:%d: unclosed character literal", relPath, line)
				}
				toks = append(toks, rustTok{kind: rtChar, text: src[start : ni+1], line: line})
				i = ni + 1
				continue
			}
			r, sz := utf8.DecodeRuneInString(src[i+1:])
			after := i + 1 + sz
			if after < n && src[after] == '\'' {
				toks = append(toks, rustTok{kind: rtChar, text: src[start : after+1], line: line})
				i = after + 1
				continue
			}
			if isIdentStart(r) {
				i = after
				for i < n {
					nr, nsz := utf8.DecodeRuneInString(src[i:])
					if !isIdentContinue(nr) {
						break
					}
					i += nsz
				}
				toks = append(toks, rustTok{kind: rtLifetime, text: src[start:i], line: line})
				continue
			}
			return nil, fmt.Errorf("%s:%d: invalid character or lifetime literal", relPath, line)
		}

		// Brackets with strict nesting validation.
		if c == '(' || c == '{' || c == '[' {
			delims = append(delims, openDelim{ch: c, line: line})
			toks = append(toks, rustTok{kind: rtPunct, text: string(c), line: line})
			i++
			continue
		}
		if c == ')' || c == '}' || c == ']' {
			if len(delims) == 0 {
				return nil, fmt.Errorf("%s:%d: unexpected closing delimiter %q", relPath, line, c)
			}
			top := delims[len(delims)-1]
			if !((top.ch == '(' && c == ')') || (top.ch == '{' && c == '}') || (top.ch == '[' && c == ']')) {
				return nil, fmt.Errorf("%s:%d: mismatched delimiter %q for %q opened at line %d", relPath, line, c, top.ch, top.line)
			}
			delims = delims[:len(delims)-1]
			toks = append(toks, rustTok{kind: rtPunct, text: string(c), line: line})
			i++
			continue
		}

		// Identifiers.
		r, sz := utf8.DecodeRuneInString(src[i:])
		if isIdentStart(r) {
			start := i
			i += sz
			for i < n {
				nr, nsz := utf8.DecodeRuneInString(src[i:])
				if !isIdentContinue(nr) {
					break
				}
				i += nsz
			}
			toks = append(toks, rustTok{kind: rtIdent, text: src[start:i], line: line})
			continue
		}

		// Numeric literals (stop before `..` range operator).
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
			toks = append(toks, rustTok{kind: rtNumber, text: src[start:i], line: line})
			continue
		}

		// Multi-character Rust and Verus operators.
		if i+3 < n && src[i:i+4] == "<==>" {
			toks = append(toks, rustTok{kind: rtPunct, text: "<==>", line: line})
			i += 4
			continue
		}
		if i+2 < n {
			three := src[i : i+3]
			if three == "..=" || three == "==>" || three == "<==" {
				toks = append(toks, rustTok{kind: rtPunct, text: three, line: line})
				i += 3
				continue
			}
		}
		if i+1 < n {
			two := src[i : i+2]
			switch two {
			case "::", "->", "=>", "<=", ">=", "==", "!=", "&&", "||", "..":
				toks = append(toks, rustTok{kind: rtPunct, text: two, line: line})
				i += 2
				continue
			}
		}

		if c < 0x20 || c == 0x7f {
			return nil, fmt.Errorf("%s:%d: unexpected control character 0x%02x", relPath, line, c)
		}

		toks = append(toks, rustTok{kind: rtPunct, text: src[i : i+sz], line: line})
		i += sz
	}

	if len(delims) > 0 {
		top := delims[len(delims)-1]
		return nil, fmt.Errorf("%s:%d: unclosed delimiter %q", relPath, top.line, top.ch)
	}
	return toks, nil
}

type scopeFrame struct {
	name      string
	depth     int // brace depth immediately inside the scope's opening '{'
	inVerus   bool
	isItemCtx bool // true at top-level, mod, impl, trait, verus!
	inProofFn bool
}

type parsedAttr struct {
	path      string
	args      []rustTok
	hasArgs   bool
	line      int
	isInner   bool
	fullRange []rustTok
}

var forbiddenVerusAttrs = map[string]string{
	"verifier::external_body":                        "external_body",
	"verifier::external":                             "external",
	"verifier::admit":                                "verifier_admit",
	"verifier::assume_specification":                 "assume_specification",
	"verifier::exec_allows_no_decreases_clause":      "exec_allows_no_decreases_clause",
	"verus_builtin::external_body":                   "external_body",
	"verus_builtin::external":                        "external",
	"verus_builtin::admit":                           "verifier_admit",
	"verus_builtin::assume_specification":            "assume_specification",
	"verus_builtin::exec_allows_no_decreases_clause": "exec_allows_no_decreases_clause",
}

var forbiddenKaniAttrs = map[string]string{
	"kani::stub":          "kani_stub",
	"kani::stub_verified": "kani_stub_verified",
}

var verusClauseKeywords = map[string]bool{
	"requires":         true,
	"ensures":          true,
	"recommends":       true,
	"decreases":        true,
	"invariant":        true,
	"opens_invariants": true,
	"no_unwind":        true,
}

func matchDelim(toks []rustTok, openIdx int, open, close string) (int, bool) {
	depth := 0
	for i := openIdx; i < len(toks); i++ {
		if toks[i].kind != rtPunct {
			continue
		}
		if toks[i].text == open {
			depth++
		} else if toks[i].text == close {
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return -1, false
}

func normToks(toks []rustTok) string {
	if len(toks) == 0 {
		return ""
	}
	var b strings.Builder
	for i, t := range toks {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(t.text)
	}
	return b.String()
}

func parseAttrPath(toks []rustTok) (path string, restIdx int) {
	i := 0
	if i < len(toks) && toks[i].kind == rtPunct && toks[i].text == "::" {
		i++
	}
	if i >= len(toks) || toks[i].kind != rtIdent {
		return "", 0
	}
	parts := []string{toks[i].text}
	i++
	for i+1 < len(toks) && toks[i].kind == rtPunct && toks[i].text == "::" && toks[i+1].kind == rtIdent {
		parts = append(parts, toks[i+1].text)
		i += 2
	}
	return strings.Join(parts, "::"), i
}

// parseAttributeItems splits a `#[...]` / `#![...]` token slice into leaf attributes,
// recursively descending into `cfg_attr(cond, attr1, attr2, ...)` so guarded trust holes
// and Kani harness attributes cannot evade inspection.
func parseAttributeItems(body []rustTok, line int, isInner bool) []parsedAttr {
	var out []parsedAttr
	segments := splitTopLevelCommas(body)
	for _, seg := range segments {
		if len(seg) == 0 {
			continue
		}
		p, nextIdx := parseAttrPath(seg)
		if p == "" {
			continue
		}
		attr := parsedAttr{
			path:      p,
			line:      seg[0].line,
			isInner:   isInner,
			fullRange: seg,
		}
		if nextIdx < len(seg) && seg[nextIdx].kind == rtPunct && seg[nextIdx].text == "(" {
			if closeIdx, ok := matchDelim(seg, nextIdx, "(", ")"); ok {
				attr.hasArgs = true
				attr.args = seg[nextIdx+1 : closeIdx]
			}
		}
		if attr.line == 0 {
			attr.line = line
		}
		if p == "cfg_attr" && attr.hasArgs {
			inner := splitTopLevelCommas(attr.args)
			for idx := 1; idx < len(inner); idx++ {
				out = append(out, parseAttributeItems(inner[idx], attr.line, isInner)...)
			}
			continue
		}
		out = append(out, attr)
	}
	return out
}

func splitTopLevelCommas(toks []rustTok) [][]rustTok {
	if len(toks) == 0 {
		return nil
	}
	var parts [][]rustTok
	start := 0
	depth := 0
	for i, t := range toks {
		if t.kind == rtPunct {
			switch t.text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth > 0 {
					depth--
				}
			case ",":
				if depth == 0 {
					if part := toks[start:i]; len(part) > 0 {
						parts = append(parts, part)
					}
					start = i + 1
				}
			}
		}
	}
	if start < len(toks) {
		if part := toks[start:]; len(part) > 0 {
			parts = append(parts, part)
		}
	}
	return parts
}

func stripOuterParens(toks []rustTok) []rustTok {
	for len(toks) >= 2 && toks[0].kind == rtPunct && toks[0].text == "(" {
		closeIdx, ok := matchDelim(toks, 0, "(", ")")
		if !ok || closeIdx != len(toks)-1 {
			break
		}
		toks = toks[1 : len(toks)-1]
	}
	return toks
}

type rustConstBool struct {
	toks []rustTok
	pos  int
}

func (p *rustConstBool) peek() string {
	if p.pos >= len(p.toks) {
		return ""
	}
	return p.toks[p.pos].text
}

func (p *rustConstBool) parseOr() (bool, bool) {
	left, ok := p.parseAnd()
	if !ok {
		return false, false
	}
	for p.peek() == "||" {
		p.pos++
		right, ok := p.parseAnd()
		if !ok {
			return false, false
		}
		left = left || right
	}
	return left, true
}

func (p *rustConstBool) parseAnd() (bool, bool) {
	left, ok := p.parseUnary()
	if !ok {
		return false, false
	}
	for p.peek() == "&&" {
		p.pos++
		right, ok := p.parseUnary()
		if !ok {
			return false, false
		}
		left = left && right
	}
	return left, true
}

func (p *rustConstBool) parseUnary() (bool, bool) {
	if p.peek() == "!" {
		p.pos++
		v, ok := p.parseUnary()
		return !v, ok
	}
	switch p.peek() {
	case "true":
		p.pos++
		return true, true
	case "false":
		p.pos++
		return false, true
	case "(":
		p.pos++
		v, ok := p.parseOr()
		if !ok || p.peek() != ")" {
			return false, false
		}
		p.pos++
		return v, true
	default:
		return false, false
	}
}

func evalConstBool(toks []rustTok) (val bool, ok bool) {
	toks = stripOuterParens(toks)
	if len(toks) == 0 {
		return false, false
	}
	p := rustConstBool{toks: toks}
	v, valid := p.parseOr()
	if !valid || p.pos != len(toks) {
		return false, false
	}
	return v, true
}

func stripClosureHeader(toks []rustTok) []rustTok {
	if len(toks) < 2 || toks[0].kind != rtPunct || toks[0].text != "|" {
		return toks
	}
	for i := 1; i < len(toks); i++ {
		if toks[i].kind == rtPunct && toks[i].text == "|" {
			return toks[i+1:]
		}
	}
	return toks
}

func extractRustProofItems(relPath string, toks []rustTok) ParsedFile {
	pf := ParsedFile{RelPath: relPath}
	var scopes []scopeFrame
	var pendingAttrs []parsedAttr
	depth := 0

	inVerus := func() bool {
		for _, s := range scopes {
			if s.inVerus {
				return true
			}
		}
		return false
	}
	inItemCtx := func() bool {
		if len(scopes) == 0 {
			return true
		}
		return scopes[len(scopes)-1].isItemCtx
	}
	currentScopeName := func() string {
		var parts []string
		for _, s := range scopes {
			if s.name != "" {
				parts = append(parts, s.name)
			}
		}
		return strings.Join(parts, "::")
	}
	inProofFn := func() bool {
		for _, s := range scopes {
			if s.inProofFn {
				return true
			}
		}
		return false
	}

	recordHole := func(line int, mode Mode, kind, token, detail string) {
		pf.TrustHoles = append(pf.TrustHoles, TrustHole{
			File:   relPath,
			Line:   line,
			Mode:   mode,
			Kind:   kind,
			Token:  token,
			Detail: detail,
		})
	}

	for i := 0; i < len(toks); {
		t := toks[i]

		// Outer #[...] or inner #![...] attributes.
		if t.kind == rtPunct && t.text == "#" {
			isInner := false
			bracketIdx := i + 1
			if bracketIdx < len(toks) && toks[bracketIdx].kind == rtPunct && toks[bracketIdx].text == "!" {
				isInner = true
				bracketIdx++
			}
			if bracketIdx < len(toks) && toks[bracketIdx].kind == rtPunct && toks[bracketIdx].text == "[" {
				if closeIdx, ok := matchDelim(toks, bracketIdx, "[", "]"); ok {
					attrs := parseAttributeItems(toks[bracketIdx+1:closeIdx], t.line, isInner)
					for _, a := range attrs {
						if strings.HasPrefix(a.path, "kani::") {
							pf.HasKaniItems = true
						}
						if kind, bad := forbiddenVerusAttrs[a.path]; bad {
							recordHole(a.line, ModeVerus, kind, "#["+a.path+"]",
								fmt.Sprintf("forbidden Verus bypass attribute #[%s]", a.path))
						}
						if kind, bad := forbiddenKaniAttrs[a.path]; bad {
							recordHole(a.line, ModeKani, kind, "#["+a.path+"]",
								fmt.Sprintf("forbidden Kani stub attribute #[%s]", a.path))
						}
						if a.path == "kani::ensures" && a.hasArgs {
							body := stripClosureHeader(a.args)
							if val, ok := evalConstBool(body); ok && val {
								recordHole(a.line, ModeKani, "vacuous_ensures_true", "#[kani::ensures]",
									"vacuous Kani postcondition #[kani::ensures(...)] evaluates to true")
							}
						}
						if !isInner {
							pendingAttrs = append(pendingAttrs, a)
						}
					}
					i = closeIdx + 1
					continue
				}
			}
		}

		// `verus! { ... }` macro scope.
		if t.kind == rtIdent && t.text == "verus" && i+2 < len(toks) &&
			toks[i+1].kind == rtPunct && toks[i+1].text == "!" &&
			toks[i+2].kind == rtPunct && toks[i+2].text == "{" {
			pf.HasVerusMacro = true
			pendingAttrs = nil
			depth++
			scopes = append(scopes, scopeFrame{
				depth:     depth,
				inVerus:   true,
				isItemCtx: true,
			})
			i += 3
			continue
		}

		// Track module, impl, and trait scopes when at item context.
		if inItemCtx() {
			if t.kind == rtIdent && t.text == "mod" && i+1 < len(toks) && toks[i+1].kind == rtIdent {
				modName := toks[i+1].text
				if i+2 < len(toks) && toks[i+2].kind == rtPunct && toks[i+2].text == "{" {
					pendingAttrs = nil
					depth++
					scopes = append(scopes, scopeFrame{
						name:      modName,
						depth:     depth,
						inVerus:   inVerus(),
						isItemCtx: true,
					})
					i += 3
					continue
				}
				pendingAttrs = nil
			}
			if t.kind == rtIdent && (t.text == "impl" || t.text == "trait") {
				if openBrace, scopeLabel, ok := findScopeHeaderBrace(toks, i); ok {
					pendingAttrs = nil
					depth++
					scopes = append(scopes, scopeFrame{
						name:      scopeLabel,
						depth:     depth,
						inVerus:   inVerus(),
						isItemCtx: true,
					})
					i = openBrace + 1
					continue
				}
			}

			// Detect a root-level `fn main(...)` (ignoring mod/impl/trait and ordinary/nested fn bodies)
			// so Verus library files without a main entry point receive `--crate-type=lib`.
			isCrateRoot := currentScopeName() == "" && depth == len(scopes)
			if isCrateRoot && t.kind == rtIdent && t.text == "fn" &&
				i+2 < len(toks) && toks[i+1].kind == rtIdent && toks[i+1].text == "main" &&
				toks[i+2].kind == rtPunct && toks[i+2].text == "(" {
				pf.HasMainFn = true
			}

			// Attempt to parse a function declaration (Verus spec/proof/exec fn or Kani harness).
			if fnSpec, ok := tryParseFnDecl(toks, i, inVerus(), pendingAttrs); ok {
				pendingAttrs = nil

				scopeName := currentScopeName()
				fullName := fnSpec.name
				if scopeName != "" {
					fullName = scopeName + "::" + fnSpec.name
				}

				if fnSpec.isKaniProof {
					pf.HasKaniItems = true
					h := KaniHarness{
						File:                relPath,
						Line:                fnSpec.line,
						Scope:               scopeName,
						Name:                fnSpec.name,
						FullName:            fullName,
						SignatureNormalized: fnSpec.signature,
						Requires:            fnSpec.kaniRequires,
						Ensures:             fnSpec.kaniEnsures,
						HasUnwind:           fnSpec.hasUnwind,
						UnwindValue:         fnSpec.unwindVal,
						UnwindNumeric:       fnSpec.unwindNum,
						UnwindRaw:           fnSpec.unwindRaw,
						ShouldPanic:         fnSpec.shouldPanic,
						ShouldPanicRaw:      fnSpec.shouldPanicRaw,
					}
					if fnSpec.bodyOpen >= 0 && fnSpec.bodyClose > fnSpec.bodyOpen {
						h.Assertions = extractKaniAssertions(toks[fnSpec.bodyOpen+1 : fnSpec.bodyClose])
					}
					pf.KaniHarnesses = append(pf.KaniHarnesses, h)
				}

				var loopInvs []string
				if fnSpec.bodyOpen >= 0 && fnSpec.bodyClose > fnSpec.bodyOpen && (fnSpec.explicitVerus || inVerus()) {
					loopInvs = extractLoopInvariants(toks[fnSpec.bodyOpen+1 : fnSpec.bodyClose])
				}
				isTrackedVerus := fnSpec.explicitVerus ||
					(inVerus() && (len(fnSpec.requires) > 0 || len(fnSpec.ensures) > 0 || len(fnSpec.invariants) > 0 || len(loopInvs) > 0 || len(fnSpec.recommends) > 0 || len(fnSpec.decreases) > 0))
				if isTrackedVerus {
					pf.HasVerusMacro = pf.HasVerusMacro || fnSpec.explicitVerus
					if isCrateRoot && fnSpec.name == "main" {
						pf.HasMainFn = true
					}
					vd := VerusDecl{
						File:                relPath,
						Line:                fnSpec.line,
						Scope:               scopeName,
						Kind:                fnSpec.verusKind,
						Name:                fnSpec.name,
						FullName:            fullName,
						Modifiers:           fnSpec.modifiers,
						SignatureNormalized: fnSpec.signature,
						Requires:            fnSpec.requires,
						Ensures:             fnSpec.ensures,
						Invariants:          append(slices.Clone(fnSpec.invariants), loopInvs...),
						Recommends:          fnSpec.recommends,
						Decreases:           fnSpec.decreases,
					}
					if fnSpec.verusKind == VerusSpecFn && fnSpec.bodyOpen >= 0 && fnSpec.bodyClose > fnSpec.bodyOpen {
						vd.BodyNormalized = normToks(toks[fnSpec.bodyOpen+1 : fnSpec.bodyClose])
					}
					for _, ens := range fnSpec.ensuresToks {
						if val, ok := evalConstBool(ens); ok && val {
							recordHole(fnSpec.line, ModeVerus, "vacuous_ensures_true", "ensures",
								fmt.Sprintf("vacuous ensures clause on %s evaluates to true", fullName))
						}
					}
					if fnSpec.verusKind == VerusProofFn && slices.Contains(fnSpec.modifiers, "unsafe") {
						recordHole(fnSpec.line, ModeVerus, "unsafe_in_proof_fn", "unsafe",
							fmt.Sprintf("forbidden unsafe modifier on proof fn %s", fullName))
					}
					pf.VerusDecls = append(pf.VerusDecls, vd)
					if fnSpec.bodyOpen >= 0 && fnSpec.bodyClose > fnSpec.bodyOpen {
						depth++
						scopes = append(scopes, scopeFrame{
							name:      fnSpec.name,
							depth:     depth,
							inVerus:   inVerus(),
							isItemCtx: false,
							inProofFn: fnSpec.verusKind == VerusProofFn,
						})
						i = fnSpec.bodyOpen + 1
						continue
					}
					i = fnSpec.nextIdx
					continue
				}
				if fnSpec.isKaniProof && fnSpec.bodyOpen >= 0 && fnSpec.bodyClose > fnSpec.bodyOpen {
					depth++
					scopes = append(scopes, scopeFrame{
						name:      fnSpec.name,
						depth:     depth,
						inVerus:   inVerus(),
						isItemCtx: false,
					})
					i = fnSpec.bodyOpen + 1
					continue
				}
			}
		}

		// Clear pending outer attributes on item-terminating punctuation if not consumed by a fn.
		if t.kind == rtPunct && (t.text == ";" || t.text == "{" || t.text == "}") {
			pendingAttrs = nil
		}

		// Detect `unsafe` inside any `proof fn` body.
		if t.kind == rtIdent && t.text == "unsafe" && inProofFn() {
			recordHole(t.line, ModeVerus, "unsafe_in_proof_fn", "unsafe",
				"forbidden unsafe construct inside Verus proof fn")
		}

		// Detect calls/macros: admit(), assume(...), kani::assume(...), assert!(...), kani::assert(...).
		if qPath, pathEnd, ok := matchCallPath(toks, i); ok && (i == 0 || !isMemberOrDeclPrefix(toks[i-1])) {
			if strings.HasPrefix(qPath, "kani::") {
				pf.HasKaniItems = true
			}
			// Macro invocation: assert!(...) / core::assert!(...) / std::assert!(...)
			if pathEnd+1 < len(toks) && toks[pathEnd].kind == rtPunct && toks[pathEnd].text == "!" {
				openTok := toks[pathEnd+1]
				if openTok.kind == rtPunct && (openTok.text == "(" || openTok.text == "[" || openTok.text == "{") {
					closeTok := closingFor(openTok.text)
					if closeIdx, matched := matchDelim(toks, pathEnd+1, openTok.text, closeTok); matched {
						if isCanonicalMacroName(qPath, "assert") {
							args := splitTopLevelCommas(toks[pathEnd+2 : closeIdx])
							if len(args) > 0 {
								if val, ok := evalConstBool(args[0]); ok && val {
									recordHole(t.line, "", "vacuous_assert_true", qPath+"!",
										fmt.Sprintf("vacuous assertion %s!(true) evaluates to true", qPath))
								}
							}
						}
					}
				}
			}
			// Regular call: admit(), assume(...), kani::assume(...), kani::assert(...), Verus assert(true).
			if pathEnd < len(toks) && toks[pathEnd].kind == rtPunct && toks[pathEnd].text == "(" {
				if closeIdx, matched := matchDelim(toks, pathEnd, "(", ")"); matched {
					callArgs := splitTopLevelCommas(toks[pathEnd+1 : closeIdx])
					lastSeg := lastPathSegment(qPath)
					switch {
					case qPath == "kani::assert":
						if len(callArgs) > 0 {
							if val, ok := evalConstBool(callArgs[0]); ok && val {
								recordHole(t.line, "", "vacuous_kani_assert_true", "kani::assert",
									"vacuous Kani assertion kani::assert(true, ...) evaluates to true")
							}
						}
					case qPath == "kani::assume":
						if len(callArgs) > 0 {
							if val, ok := evalConstBool(callArgs[0]); ok && !val {
								recordHole(t.line, "", "vacuous_kani_assume_false", "kani::assume",
									"vacuous assumption kani::assume(false) eliminates all executions")
							}
						}
					case lastSeg == "admit" && isVerusAdmitOrAssumePath(qPath):
						recordHole(t.line, ModeVerus, "admit", qPath+"()",
							fmt.Sprintf("forbidden Verus proof bypass %s()", qPath))
					case lastSeg == "assume" && isVerusAdmitOrAssumePath(qPath):
						if len(callArgs) > 0 {
							if val, ok := evalConstBool(callArgs[0]); ok && !val {
								recordHole(t.line, ModeKani, "vacuous_kani_assume_false", qPath+"(false)",
									fmt.Sprintf("vacuous assumption %s(false) eliminates all executions", qPath))
							}
						}
						recordHole(t.line, ModeVerus, "assume", qPath+"(...)",
							fmt.Sprintf("forbidden Verus assumption %s(...)", qPath))
					case inVerus() && qPath == "assert" && len(callArgs) > 0:
						if val, ok := evalConstBool(callArgs[0]); ok && val {
							recordHole(t.line, ModeVerus, "vacuous_assert_true", "assert(true)",
								"vacuous Verus assertion assert(true) evaluates to true")
						}
					}
				}
			}
			i = pathEnd
			continue
		}

		// Track brace depths for scopes.
		if t.kind == rtPunct {
			switch t.text {
			case "{":
				depth++
			case "}":
				if len(scopes) > 0 && depth == scopes[len(scopes)-1].depth {
					scopes = scopes[:len(scopes)-1]
				}
				if depth > 0 {
					depth--
				}
			}
		}
		i++
	}

	return pf
}

func closingFor(open string) string {
	switch open {
	case "(":
		return ")"
	case "[":
		return "]"
	case "{":
		return "}"
	default:
		return ""
	}
}

func isMemberOrDeclPrefix(prev rustTok) bool {
	if prev.kind == rtPunct && (prev.text == "." || prev.text == "::") {
		return true
	}
	return prev.kind == rtIdent && (prev.text == "fn" || prev.text == "struct" || prev.text == "enum" || prev.text == "trait" || prev.text == "type")
}

func matchCallPath(toks []rustTok, start int) (path string, nextIdx int, ok bool) {
	i := start
	if i < len(toks) && toks[i].kind == rtPunct && toks[i].text == "::" {
		i++
	}
	if i >= len(toks) || toks[i].kind != rtIdent {
		return "", start, false
	}
	parts := []string{toks[i].text}
	i++
	for i+1 < len(toks) && toks[i].kind == rtPunct && toks[i].text == "::" && toks[i+1].kind == rtIdent {
		parts = append(parts, toks[i+1].text)
		i += 2
	}
	if i < len(toks) && toks[i].kind == rtPunct && (toks[i].text == "(" || toks[i].text == "!") {
		return strings.Join(parts, "::"), i, true
	}
	return "", start, false
}

func lastPathSegment(path string) string {
	if idx := strings.LastIndex(path, "::"); idx >= 0 {
		return path[idx+2:]
	}
	return path
}

func isCanonicalMacroName(qPath, want string) bool {
	return qPath == want || qPath == "core::"+want || qPath == "std::"+want
}

func isVerusAdmitOrAssumePath(qPath string) bool {
	if qPath == "admit" || qPath == "assume" {
		return true
	}
	return strings.HasPrefix(qPath, "vstd::") ||
		strings.HasPrefix(qPath, "builtin::") ||
		strings.HasPrefix(qPath, "verus_builtin::")
}

func findScopeHeaderBrace(toks []rustTok, start int) (braceIdx int, label string, ok bool) {
	depth := 0
	var header []rustTok
	for i := start + 1; i < len(toks); i++ {
		t := toks[i]
		if depth == 0 && t.kind == rtPunct && t.text == ";" {
			return -1, "", false
		}
		if depth == 0 && t.kind == rtPunct && t.text == "{" {
			return i, extractScopeLabel(header), true
		}
		if t.kind == rtPunct {
			switch t.text {
			case "(", "[", "<":
				depth++
			case ")", "]", ">":
				if depth > 0 {
					depth--
				}
			}
		}
		if depth == 0 && t.kind == rtIdent && t.text == "where" {
			// Ignore predicates after `where` when extracting the impl/trait target name.
			for j := i + 1; j < len(toks); j++ {
				if toks[j].kind == rtPunct && toks[j].text == "{" && depth == 0 {
					return j, extractScopeLabel(header), true
				}
				if toks[j].kind == rtPunct && toks[j].text == ";" && depth == 0 {
					return -1, "", false
				}
				if toks[j].kind == rtPunct {
					switch toks[j].text {
					case "(", "[":
						depth++
					case ")", "]":
						if depth > 0 {
							depth--
						}
					}
				}
			}
			return -1, "", false
		}
		header = append(header, t)
	}
	return -1, "", false
}

func extractScopeLabel(header []rustTok) string {
	// Drop leading `impl<...>` generic parameter list while preserving type/trait generics.
	if len(header) > 0 && header[0].kind == rtPunct && header[0].text == "<" {
		angleDepth := 0
		for i, t := range header {
			if t.kind == rtPunct && t.text == "<" {
				angleDepth++
			} else if t.kind == rtPunct && t.text == ">" {
				angleDepth--
				if angleDepth == 0 {
					header = header[i+1:]
					break
				}
			}
		}
	}
	forIdx := -1
	depth := 0
	for i, t := range header {
		if t.kind == rtPunct {
			switch t.text {
			case "(", "[", "<":
				depth++
			case ")", "]", ">":
				if depth > 0 {
					depth--
				}
			}
		}
		if depth == 0 && t.kind == rtIdent && t.text == "for" {
			forIdx = i
			break
		}
	}
	if forIdx >= 0 {
		traitName := compactPathLabel(header[:forIdx])
		typeName := compactPathLabel(header[forIdx+1:])
		if traitName != "" && typeName != "" {
			return fmt.Sprintf("<%s for %s>", traitName, typeName)
		}
		if typeName != "" {
			return typeName
		}
		return traitName
	}
	return compactPathLabel(header)
}

func compactPathLabel(toks []rustTok) string {
	if len(toks) == 0 {
		return ""
	}
	var b strings.Builder
	for i, t := range toks {
		if i > 0 {
			prev := toks[i-1].text
			if prev != "::" && t.text != "::" &&
				prev != "<" && t.text != "<" && t.text != ">" &&
				t.text != "," && prev != "&" &&
				t.text != "(" && prev != "(" && t.text != ")" {
				b.WriteByte(' ')
			}
		}
		b.WriteString(t.text)
	}
	return b.String()
}

type parsedFnSpec struct {
	line           int
	name           string
	modifiers      []string
	verusKind      VerusDeclKind
	explicitVerus  bool
	isKaniProof    bool
	signature      string
	requires       []string
	ensures        []string
	ensuresToks    [][]rustTok
	invariants     []string
	recommends     []string
	decreases      []string
	kaniRequires   []string
	kaniEnsures    []string
	hasUnwind      bool
	unwindVal      int
	unwindNum      bool
	unwindRaw      string
	shouldPanic    bool
	shouldPanicRaw string
	bodyOpen       int
	bodyClose      int
	nextIdx        int
}

func tryParseFnDecl(toks []rustTok, start int, inVerus bool, attrs []parsedAttr) (parsedFnSpec, bool) {
	spec := parsedFnSpec{
		line:      toks[start].line,
		verusKind: VerusExecFn,
		bodyOpen:  -1,
		bodyClose: -1,
	}

	i := start
	var modifiers []string
	seenVerusMod := false
	for i < len(toks) {
		t := toks[i]
		if t.kind != rtIdent {
			break
		}
		switch t.text {
		case "pub", "open", "closed":
			mod := t.text
			i++
			if i < len(toks) && toks[i].kind == rtPunct && toks[i].text == "(" {
				if closeIdx, ok := matchDelim(toks, i, "(", ")"); ok {
					mod += "(" + normToks(toks[i+1:closeIdx]) + ")"
					i = closeIdx + 1
				}
			}
			if t.text == "open" || t.text == "closed" {
				seenVerusMod = true
			}
			modifiers = append(modifiers, mod)
		case "uninterp", "broadcast":
			seenVerusMod = true
			modifiers = append(modifiers, t.text)
			i++
		case "const", "unsafe", "async", "default":
			modifiers = append(modifiers, t.text)
			i++
		case "extern":
			mod := "extern"
			i++
			if i < len(toks) && toks[i].kind == rtString {
				mod += " " + toks[i].text
				i++
			}
			modifiers = append(modifiers, mod)
		case "spec":
			if i+1 < len(toks) && toks[i+1].kind == rtIdent && toks[i+1].text == "fn" {
				spec.explicitVerus = true
				spec.verusKind = VerusSpecFn
				i++
				goto foundFn
			}
			return parsedFnSpec{}, false
		case "proof":
			if i+1 < len(toks) && toks[i+1].kind == rtIdent && toks[i+1].text == "fn" {
				spec.explicitVerus = true
				spec.verusKind = VerusProofFn
				i++
				goto foundFn
			}
			return parsedFnSpec{}, false
		case "exec":
			if i+1 < len(toks) && toks[i+1].kind == rtIdent && toks[i+1].text == "fn" {
				spec.explicitVerus = true
				spec.verusKind = VerusExecFn
				i++
				goto foundFn
			}
			return parsedFnSpec{}, false
		case "fn":
			goto foundFn
		default:
			return parsedFnSpec{}, false
		}
	}
	return parsedFnSpec{}, false

foundFn:
	if i >= len(toks) || toks[i].kind != rtIdent || toks[i].text != "fn" {
		return parsedFnSpec{}, false
	}
	if seenVerusMod {
		spec.explicitVerus = true
	}
	i++ // skip `fn`
	if i >= len(toks) || toks[i].kind != rtIdent {
		return parsedFnSpec{}, false
	}
	spec.name = toks[i].text
	spec.modifiers = modifiers
	sigStart := i
	i++ // skip name

	// Scan signature up to first Verus clause keyword, `{`, or `;` at top depth.
	pDepth := 0
	bDepth := 0
	aDepth := 0
	sigEnd := i
	for sigEnd < len(toks) {
		t := toks[sigEnd]
		if pDepth == 0 && bDepth == 0 {
			if t.kind == rtPunct && (t.text == "{" || t.text == ";") {
				break
			}
			if aDepth == 0 && t.kind == rtIdent && verusClauseKeywords[t.text] {
				break
			}
		}
		if t.kind == rtPunct {
			switch t.text {
			case "(":
				pDepth++
			case ")":
				if pDepth > 0 {
					pDepth--
				}
			case "[":
				bDepth++
			case "]":
				if bDepth > 0 {
					bDepth--
				}
			case "<":
				aDepth++
			case ">":
				if aDepth > 0 {
					aDepth--
				}
			}
		}
		sigEnd++
	}

	var sigParts []string
	sigParts = append(sigParts, modifiers...)
	if spec.explicitVerus {
		switch spec.verusKind {
		case VerusSpecFn:
			sigParts = append(sigParts, "spec")
		case VerusProofFn:
			sigParts = append(sigParts, "proof")
		case VerusExecFn:
			sigParts = append(sigParts, "exec")
		}
	}
	sigParts = append(sigParts, "fn")
	for _, t := range toks[sigStart:sigEnd] {
		sigParts = append(sigParts, t.text)
	}
	spec.signature = strings.Join(sigParts, " ")

	// Parse attached Kani attributes.
	for _, a := range attrs {
		switch a.path {
		case "kani::proof":
			spec.isKaniProof = true
		case "kani::requires":
			if a.hasArgs {
				spec.kaniRequires = append(spec.kaniRequires, normToks(a.args))
			}
		case "kani::ensures":
			if a.hasArgs {
				spec.kaniEnsures = append(spec.kaniEnsures, normToks(a.args))
			}
		case "kani::unwind":
			if a.hasArgs {
				raw := normToks(a.args)
				spec.hasUnwind = true
				spec.unwindRaw = raw
				cleaned := strings.ReplaceAll(strings.TrimSpace(raw), "_", "")
				if v, convErr := strconv.Atoi(cleaned); convErr == nil && v >= 0 {
					spec.unwindVal = v
					spec.unwindNum = true
				}
			}
		case "kani::should_panic":
			spec.shouldPanic = true
			if a.hasArgs {
				spec.shouldPanicRaw = normToks(a.args)
			}
		}
	}

	// Parse Verus contract clauses between signature end and `{` or `;`.
	cur := sigEnd
	for cur < len(toks) {
		t := toks[cur]
		if t.kind == rtPunct && (t.text == "{" || t.text == ";") {
			break
		}
		if t.kind == rtIdent && verusClauseKeywords[t.text] {
			kw := t.text
			clauseStart := cur + 1
			cEnd := clauseStart
			d := 0
			for cEnd < len(toks) {
				ct := toks[cEnd]
				if d == 0 {
					if ct.kind == rtPunct && (ct.text == "{" || ct.text == ";") {
						break
					}
					if ct.kind == rtIdent && verusClauseKeywords[ct.text] {
						break
					}
				}
				if ct.kind == rtPunct {
					switch ct.text {
					case "(", "[", "{":
						d++
					case ")", "]", "}":
						if d > 0 {
							d--
						}
					}
				}
				cEnd++
			}
			conjuncts := splitTopLevelCommas(toks[clauseStart:cEnd])
			for _, conj := range conjuncts {
				norm := normToks(conj)
				switch kw {
				case "requires":
					spec.requires = append(spec.requires, norm)
				case "ensures":
					spec.ensures = append(spec.ensures, norm)
					spec.ensuresToks = append(spec.ensuresToks, conj)
				case "invariant":
					spec.invariants = append(spec.invariants, norm)
				case "recommends":
					spec.recommends = append(spec.recommends, norm)
				case "decreases":
					spec.decreases = append(spec.decreases, norm)
				}
			}
			cur = cEnd
			continue
		}
		cur++
	}

	if cur >= len(toks) {
		return parsedFnSpec{}, false
	}
	if toks[cur].kind == rtPunct && toks[cur].text == "{" {
		closeIdx, ok := matchDelim(toks, cur, "{", "}")
		if !ok {
			return parsedFnSpec{}, false
		}
		spec.bodyOpen = cur
		spec.bodyClose = closeIdx
		spec.nextIdx = closeIdx + 1
	} else if toks[cur].kind == rtPunct && toks[cur].text == ";" {
		spec.nextIdx = cur + 1
	} else {
		return parsedFnSpec{}, false
	}

	if !spec.isKaniProof && !spec.explicitVerus && !inVerus {
		return parsedFnSpec{}, false
	}
	return spec, true
}

func extractKaniAssertions(body []rustTok) []string {
	var assertions []string
	for i := 0; i < len(body); i++ {
		if i > 0 && isMemberOrDeclPrefix(body[i-1]) {
			continue
		}
		qPath, pathEnd, ok := matchCallPath(body, i)
		if !ok {
			continue
		}
		if pathEnd+1 < len(body) && body[pathEnd].kind == rtPunct && body[pathEnd].text == "!" {
			if isCanonicalMacroName(qPath, "assert") ||
				isCanonicalMacroName(qPath, "assert_eq") ||
				isCanonicalMacroName(qPath, "assert_ne") {
				openTok := body[pathEnd+1]
				if openTok.kind == rtPunct && (openTok.text == "(" || openTok.text == "[" || openTok.text == "{") {
					if closeIdx, matched := matchDelim(body, pathEnd+1, openTok.text, closingFor(openTok.text)); matched {
						assertions = append(assertions, lastPathSegment(qPath)+"!("+normToks(body[pathEnd+2:closeIdx])+")")
					}
				}
			}
			continue
		}
		if qPath == "kani::assert" && pathEnd < len(body) && body[pathEnd].kind == rtPunct && body[pathEnd].text == "(" {
			if closeIdx, matched := matchDelim(body, pathEnd, "(", ")"); matched {
				assertions = append(assertions, "kani::assert("+normToks(body[pathEnd+1:closeIdx])+")")
			}
		}
	}
	sort.Strings(assertions)
	return assertions
}

func extractLoopInvariants(body []rustTok) []string {
	var invs []string
	for i := 0; i < len(body); i++ {
		if body[i].kind != rtIdent || (body[i].text != "while" && body[i].text != "for" && body[i].text != "loop") {
			continue
		}
		d := 0
		j := i + 1
		for j < len(body) {
			t := body[j]
			if d == 0 && t.kind == rtPunct && t.text == "{" {
				break
			}
			if d == 0 && t.kind == rtPunct && t.text == ";" {
				break
			}
			if d == 0 && t.kind == rtIdent && t.text == "invariant" {
				cStart := j + 1
				cEnd := cStart
				cd := 0
				for cEnd < len(body) {
					ct := body[cEnd]
					if cd == 0 {
						if ct.kind == rtPunct && (ct.text == "{" || ct.text == ";") {
							break
						}
						if ct.kind == rtIdent && verusClauseKeywords[ct.text] {
							break
						}
					}
					if ct.kind == rtPunct {
						switch ct.text {
						case "(", "[", "{":
							cd++
						case ")", "]", "}":
							if cd > 0 {
								cd--
							}
						}
					}
					cEnd++
				}
				for _, conj := range splitTopLevelCommas(body[cStart:cEnd]) {
					invs = append(invs, normToks(conj))
				}
				j = cEnd
				continue
			}
			if t.kind == rtPunct {
				switch t.text {
				case "(", "[", "{":
					d++
				case ")", "]", "}":
					if d > 0 {
						d--
					}
				}
			}
			j++
		}
	}
	sort.Strings(invs)
	return invs
}

// FilterTrustHoles returns static trust holes and vacuity findings applicable to mode in deterministic order.
func FilterTrustHoles(files []ParsedFile, mode Mode) []TrustHole {
	var out []TrustHole
	for _, f := range files {
		for _, h := range f.TrustHoles {
			if h.Mode == "" || h.Mode == mode {
				out = append(out, h)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Token < out[j].Token
	})
	return out
}

func isTrackedSpecFile(f ParsedFile, mode Mode) bool {
	if mode == ModeKani {
		return len(f.KaniHarnesses) > 0
	}
	for _, d := range f.VerusDecls {
		if isTrackedVerusDecl(d) {
			return true
		}
	}
	return false
}

func isTrackedVerusDecl(d VerusDecl) bool {
	if d.Kind == VerusSpecFn || d.Kind == VerusProofFn {
		return true
	}
	return len(d.Requires) > 0 || len(d.Ensures) > 0 || len(d.Invariants) > 0
}

// CompareSpecs checks baseFiles vs headFiles for deleted tracked .rs spec files,
// deleted/modified Verus spec/proof signatures and requires/ensures/invariant clauses,
// and deleted/modified Kani harness signatures, contracts, assertions, lowered unwind,
// or newly added #[kani::should_panic].
func CompareSpecs(mode Mode, baseFiles, headFiles []ParsedFile) []DriftViolation {
	headByPath := make(map[string]ParsedFile, len(headFiles))
	for _, hf := range headFiles {
		headByPath[hf.RelPath] = hf
	}

	var violations []DriftViolation

	sortedBase := slices.Clone(baseFiles)
	sort.Slice(sortedBase, func(i, j int) bool {
		return sortedBase[i].RelPath < sortedBase[j].RelPath
	})

	for _, bf := range sortedBase {
		if !isTrackedSpecFile(bf, mode) {
			continue
		}
		if _, exists := headByPath[bf.RelPath]; !exists {
			violations = append(violations, DriftViolation{
				Kind:     "file_deleted",
				Name:     bf.RelPath,
				DeclKind: "file",
				BaseFile: bf.RelPath,
				Detail:   fmt.Sprintf("tracked %s spec file %s was deleted", mode, bf.RelPath),
			})
		}
	}

	if mode == ModeVerus {
		violations = append(violations, compareVerusDecls(sortedBase, headFiles)...)
	} else {
		violations = append(violations, compareKaniHarnesses(sortedBase, headFiles)...)
	}
	return violations
}

func sortedCopy(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	cp := slices.Clone(items)
	sort.Strings(cp)
	return cp
}

func compareVerusDecls(baseFiles, headFiles []ParsedFile) []DriftViolation {
	type key struct {
		file  string
		scope string
		kind  VerusDeclKind
		name  string
	}
	group := func(files []ParsedFile) map[key][]VerusDecl {
		m := make(map[key][]VerusDecl)
		for _, f := range files {
			for _, d := range f.VerusDecls {
				if !isTrackedVerusDecl(d) {
					continue
				}
				k := key{file: d.File, scope: d.Scope, kind: d.Kind, name: d.Name}
				m[k] = append(m[k], d)
			}
		}
		return m
	}

	baseMap := group(baseFiles)
	headMap := group(headFiles)
	keys := make([]key, 0, len(baseMap))
	for k := range baseMap {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].file != keys[j].file {
			return keys[i].file < keys[j].file
		}
		if keys[i].scope != keys[j].scope {
			return keys[i].scope < keys[j].scope
		}
		if keys[i].kind != keys[j].kind {
			return keys[i].kind < keys[j].kind
		}
		return keys[i].name < keys[j].name
	})

	var out []DriftViolation
	for _, k := range keys {
		bList := baseMap[k]
		hList := headMap[k]
		if len(hList) == 0 {
			for _, b := range bList {
				out = append(out, DriftViolation{
					Kind:          "deleted",
					Name:          b.FullName,
					DeclKind:      string(b.Kind),
					BaseFile:      b.File,
					BaseSignature: b.SignatureNormalized,
					Detail:        fmt.Sprintf("%s %s in %s was deleted or changed kind", b.Kind, b.FullName, b.File),
				})
			}
			continue
		}
		if len(hList) > len(bList) {
			out = append(out, DriftViolation{
				Kind:          "duplicate_shadow",
				Name:          bList[0].FullName,
				DeclKind:      string(k.kind),
				BaseFile:      bList[0].File,
				HeadFile:      hList[0].File,
				BaseSignature: bList[0].SignatureNormalized,
				HeadSignature: hList[len(hList)-1].SignatureNormalized,
				Detail:        fmt.Sprintf("%s %s gained duplicate declaration(s) (%d -> %d)", k.kind, bList[0].FullName, len(bList), len(hList)),
			})
			continue
		}
		if len(bList) == 1 && len(hList) == 1 {
			out = append(out, diffVerusDecl(bList[0], hList[0])...)
			continue
		}
		matched := make([]bool, len(hList))
		for _, b := range bList {
			found := -1
			for j, h := range hList {
				if !matched[j] && len(diffVerusDecl(b, h)) == 0 {
					found = j
					break
				}
			}
			if found >= 0 {
				matched[found] = true
				continue
			}
			out = append(out, DriftViolation{
				Kind:          "modified",
				Name:          b.FullName,
				DeclKind:      string(b.Kind),
				BaseFile:      b.File,
				BaseSignature: b.SignatureNormalized,
				Detail:        fmt.Sprintf("%s %s in %s was modified or deleted", b.Kind, b.FullName, b.File),
			})
		}
	}
	return out
}

func diffVerusDecl(b, h VerusDecl) []DriftViolation {
	var out []DriftViolation
	if b.SignatureNormalized != h.SignatureNormalized {
		out = append(out, DriftViolation{
			Kind:          "modified",
			Name:          b.FullName,
			DeclKind:      string(b.Kind),
			BaseFile:      b.File,
			HeadFile:      h.File,
			BaseSignature: b.SignatureNormalized,
			HeadSignature: h.SignatureNormalized,
			Detail:        fmt.Sprintf("%s %s signature changed", b.Kind, b.FullName),
		})
	}
	if b.Kind == VerusSpecFn && b.BodyNormalized != h.BodyNormalized {
		out = append(out, DriftViolation{
			Kind:          "modified",
			Name:          b.FullName,
			DeclKind:      string(b.Kind),
			BaseFile:      b.File,
			HeadFile:      h.File,
			BaseSignature: b.BodyNormalized,
			HeadSignature: h.BodyNormalized,
			Detail:        fmt.Sprintf("spec_fn %s definition body changed", b.FullName),
		})
	}
	for _, pair := range []struct {
		clause string
		base   []string
		head   []string
	}{
		{"requires", b.Requires, h.Requires},
		{"ensures", b.Ensures, h.Ensures},
		{"invariant", b.Invariants, h.Invariants},
	} {
		sb, sh := sortedCopy(pair.base), sortedCopy(pair.head)
		if !slices.Equal(sb, sh) {
			out = append(out, DriftViolation{
				Kind:          "clause_changed",
				Name:          b.FullName,
				DeclKind:      string(b.Kind),
				BaseFile:      b.File,
				HeadFile:      h.File,
				BaseSignature: pair.clause + " " + strings.Join(sb, ", "),
				HeadSignature: pair.clause + " " + strings.Join(sh, ", "),
				Detail:        fmt.Sprintf("%s %s %s clause changed", b.Kind, b.FullName, pair.clause),
			})
		}
	}
	return out
}

func compareKaniHarnesses(baseFiles, headFiles []ParsedFile) []DriftViolation {
	type key struct {
		file  string
		scope string
		name  string
	}
	group := func(files []ParsedFile) map[key][]KaniHarness {
		m := make(map[key][]KaniHarness)
		for _, f := range files {
			for _, h := range f.KaniHarnesses {
				k := key{file: h.File, scope: h.Scope, name: h.Name}
				m[k] = append(m[k], h)
			}
		}
		return m
	}

	baseMap := group(baseFiles)
	headMap := group(headFiles)
	keys := make([]key, 0, len(baseMap))
	for k := range baseMap {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].file != keys[j].file {
			return keys[i].file < keys[j].file
		}
		if keys[i].scope != keys[j].scope {
			return keys[i].scope < keys[j].scope
		}
		return keys[i].name < keys[j].name
	})

	var out []DriftViolation
	for _, k := range keys {
		bList := baseMap[k]
		hList := headMap[k]
		if len(hList) == 0 {
			for _, b := range bList {
				out = append(out, DriftViolation{
					Kind:          "deleted",
					Name:          b.FullName,
					DeclKind:      "kani_proof",
					BaseFile:      b.File,
					BaseSignature: b.SignatureNormalized,
					Detail:        fmt.Sprintf("Kani harness %s in %s was deleted", b.FullName, b.File),
				})
			}
			continue
		}
		if len(hList) > len(bList) {
			out = append(out, DriftViolation{
				Kind:          "duplicate_shadow",
				Name:          bList[0].FullName,
				DeclKind:      "kani_proof",
				BaseFile:      bList[0].File,
				HeadFile:      hList[0].File,
				BaseSignature: bList[0].SignatureNormalized,
				HeadSignature: hList[len(hList)-1].SignatureNormalized,
				Detail:        fmt.Sprintf("Kani harness %s gained duplicate declaration(s) (%d -> %d)", bList[0].FullName, len(bList), len(hList)),
			})
			continue
		}
		if len(bList) == 1 && len(hList) == 1 {
			out = append(out, diffKaniHarness(bList[0], hList[0])...)
			continue
		}
		matched := make([]bool, len(hList))
		for _, b := range bList {
			found := -1
			for j, h := range hList {
				if !matched[j] && len(diffKaniHarness(b, h)) == 0 {
					found = j
					break
				}
			}
			if found >= 0 {
				matched[found] = true
				continue
			}
			out = append(out, DriftViolation{
				Kind:          "modified",
				Name:          b.FullName,
				DeclKind:      "kani_proof",
				BaseFile:      b.File,
				BaseSignature: b.SignatureNormalized,
				Detail:        fmt.Sprintf("Kani harness %s in %s was modified or deleted", b.FullName, b.File),
			})
		}
	}
	return out
}

func diffKaniHarness(b, h KaniHarness) []DriftViolation {
	var out []DriftViolation
	if b.SignatureNormalized != h.SignatureNormalized {
		out = append(out, DriftViolation{
			Kind:          "modified",
			Name:          b.FullName,
			DeclKind:      "kani_proof",
			BaseFile:      b.File,
			HeadFile:      h.File,
			BaseSignature: b.SignatureNormalized,
			HeadSignature: h.SignatureNormalized,
			Detail:        fmt.Sprintf("Kani harness %s signature changed", b.FullName),
		})
	}
	for _, pair := range []struct {
		attr string
		base []string
		head []string
	}{
		{"kani::requires", b.Requires, h.Requires},
		{"kani::ensures", b.Ensures, h.Ensures},
	} {
		sb, sh := sortedCopy(pair.base), sortedCopy(pair.head)
		if !slices.Equal(sb, sh) {
			out = append(out, DriftViolation{
				Kind:          "clause_changed",
				Name:          b.FullName,
				DeclKind:      "kani_proof",
				BaseFile:      b.File,
				HeadFile:      h.File,
				BaseSignature: pair.attr + "(" + strings.Join(sb, ", ") + ")",
				HeadSignature: pair.attr + "(" + strings.Join(sh, ", ") + ")",
				Detail:        fmt.Sprintf("Kani harness %s #[%s] changed", b.FullName, pair.attr),
			})
		}
	}
	if b.HasUnwind {
		switch {
		case !h.HasUnwind:
			out = append(out, DriftViolation{
				Kind:          "unwind_removed",
				Name:          b.FullName,
				DeclKind:      "kani_proof",
				BaseFile:      b.File,
				HeadFile:      h.File,
				BaseSignature: fmt.Sprintf("#[kani::unwind(%s)]", b.UnwindRaw),
				HeadSignature: "<removed>",
				Detail:        fmt.Sprintf("Kani harness %s removed #[kani::unwind(%s)]", b.FullName, b.UnwindRaw),
			})
		case b.UnwindNumeric && h.UnwindNumeric && h.UnwindValue < b.UnwindValue:
			out = append(out, DriftViolation{
				Kind:          "unwind_lowered",
				Name:          b.FullName,
				DeclKind:      "kani_proof",
				BaseFile:      b.File,
				HeadFile:      h.File,
				BaseSignature: fmt.Sprintf("#[kani::unwind(%d)]", b.UnwindValue),
				HeadSignature: fmt.Sprintf("#[kani::unwind(%d)]", h.UnwindValue),
				Detail:        fmt.Sprintf("Kani harness %s lowered #[kani::unwind] from %d to %d", b.FullName, b.UnwindValue, h.UnwindValue),
			})
		case (!b.UnwindNumeric || !h.UnwindNumeric) && h.UnwindRaw != b.UnwindRaw:
			out = append(out, DriftViolation{
				Kind:          "unwind_lowered",
				Name:          b.FullName,
				DeclKind:      "kani_proof",
				BaseFile:      b.File,
				HeadFile:      h.File,
				BaseSignature: fmt.Sprintf("#[kani::unwind(%s)]", b.UnwindRaw),
				HeadSignature: fmt.Sprintf("#[kani::unwind(%s)]", h.UnwindRaw),
				Detail:        fmt.Sprintf("Kani harness %s modified non-numeric #[kani::unwind(%s -> %s)]", b.FullName, b.UnwindRaw, h.UnwindRaw),
			})
		}
	}
	if !b.ShouldPanic && h.ShouldPanic {
		out = append(out, DriftViolation{
			Kind:          "should_panic_added",
			Name:          b.FullName,
			DeclKind:      "kani_proof",
			BaseFile:      b.File,
			HeadFile:      h.File,
			BaseSignature: "<none>",
			HeadSignature: "#[kani::should_panic]",
			Detail:        fmt.Sprintf("Kani harness %s added #[kani::should_panic]", b.FullName),
		})
	} else if b.ShouldPanic && h.ShouldPanic && b.ShouldPanicRaw != h.ShouldPanicRaw {
		out = append(out, DriftViolation{
			Kind:          "clause_changed",
			Name:          b.FullName,
			DeclKind:      "kani_proof",
			BaseFile:      b.File,
			HeadFile:      h.File,
			BaseSignature: fmt.Sprintf("#[kani::should_panic(%s)]", b.ShouldPanicRaw),
			HeadSignature: fmt.Sprintf("#[kani::should_panic(%s)]", h.ShouldPanicRaw),
			Detail:        fmt.Sprintf("Kani harness %s modified #[kani::should_panic]", b.FullName),
		})
	}

	// Every assertion present in base must remain present in head (count >= base count).
	headCounts := make(map[string]int, len(h.Assertions))
	for _, a := range h.Assertions {
		headCounts[a]++
	}
	for _, a := range sortedCopy(b.Assertions) {
		if headCounts[a] > 0 {
			headCounts[a]--
			continue
		}
		out = append(out, DriftViolation{
			Kind:          "assertion_removed",
			Name:          b.FullName,
			DeclKind:      "kani_proof",
			BaseFile:      b.File,
			HeadFile:      h.File,
			BaseSignature: a,
			HeadSignature: "<missing>",
			Detail:        fmt.Sprintf("Kani harness %s removed or modified assertion %s", b.FullName, a),
		})
	}
	return out
}
