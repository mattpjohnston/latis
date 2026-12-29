package rustproof

import (
	"bytes"
	"fmt"
	"path"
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

	return extractRustProofItems(relPath, toks, 0), nil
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

func isPatternWhiteSpace(r rune) bool {
	switch r {
	case '\t', '\v', '\f', ' ', 0x0085, 0x200E, 0x200F, 0x2028, 0x2029:
		return true
	default:
		return false
	}
}

// stripRustShebang mirrors rustc_lexer::strip_shebang: if byte 0 starts with `#!`,
// skip Rust PATTERN_WHITE_SPACE runes and non-doc comments (`//...`, nested `/*...*/`).
// If the next byte is `[`, preserve the inner attribute; otherwise strip through
// (excluding) the first `\n`.
func stripRustShebang(src string) string {
	if !strings.HasPrefix(src, "#!") {
		return src
	}
	n := len(src)
	i := 2
	for i < n {
		c := src[i]
		if c == ' ' || c == '\t' || c == '\v' || c == '\f' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if c >= 0x80 {
			r, sz := utf8.DecodeRuneInString(src[i:])
			if isPatternWhiteSpace(r) {
				i += sz
				continue
			}
		}
		// Non-doc line comment: `//` is doc only for `//!` or `///` NOT followed by a 4th `/`.
		if c == '/' && i+1 < n && src[i+1] == '/' {
			isDoc := i+2 < n && (src[i+2] == '!' || (src[i+2] == '/' && (i+3 >= n || src[i+3] != '/')))
			if !isDoc {
				i += 2
				for i < n && src[i] != '\n' {
					i++
				}
				continue
			}
		}
		// Non-doc block comment (`/* ... */`, allowing empty `/**/`).
		if c == '/' && i+1 < n && src[i+1] == '*' {
			isDoc := i+2 < n && src[i+2] == '!' ||
				(i+2 < n && src[i+2] == '*' && i+3 < n && src[i+3] != '/' && src[i+3] != '*')
			if !isDoc {
				j := i + 2
				depth := 1
				for j < n && depth > 0 {
					if j+1 < n && src[j] == '/' && src[j+1] == '*' {
						depth++
						j += 2
						continue
					}
					if j+1 < n && src[j] == '*' && src[j+1] == '/' {
						depth--
						j += 2
						continue
					}
					j++
				}
				if depth == 0 {
					i = j
					continue
				}
			}
		}
		if c == '[' {
			return src
		}
		if nl := strings.IndexByte(src, '\n'); nl >= 0 {
			return src[nl:]
		}
		return ""
	}
	if nl := strings.IndexByte(src, '\n'); nl >= 0 {
		return src[nl:]
	}
	return ""
}

func tokenizeRust(relPath, src string) ([]rustTok, error) {
	// Strip at most one leading UTF-8 BOM before checking for a Rust shebang (matching rustc).
	src = strings.TrimPrefix(src, "\uFEFF")
	src = stripRustShebang(src)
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
		if c >= 0x80 {
			r, sz := utf8.DecodeRuneInString(src[i:])
			if isPatternWhiteSpace(r) {
				i += sz
				continue
			}
		}

		// Line comment (//, ///, //!). Match rustc_lexer: end strictly at '\n', NOT bare '\r'.
		if c == '/' && i+1 < n && src[i+1] == '/' {
			i += 2
			for i < n && src[i] != '\n' {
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
					toks = append(toks, rustTok{kind: rtIdent, text: src[start+2 : i], line: line})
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
			if (top.ch != '(' || c != ')') && (top.ch != '{' || c != '}') && (top.ch != '[' || c != ']') {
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
	name        string
	depth       int // brace depth immediately inside the scope's opening '{'
	closeTokIdx int // >= 0 for non-brace verus!(...) / verus![...] scopes
	inVerus     bool
	isItemCtx   bool // true at top-level, mod, impl, trait, verus!
	inProofFn   bool
	isMod       bool
	dirHint     string
	cfgAttrs    []string
	savedAlias  map[string]string
}

type parsedAttr struct {
	path        string
	args        []rustTok
	hasArgs     bool
	line        int
	isInner     bool
	conditional bool
	fullRange   []rustTok
}

var forbiddenVerusAttrs = map[string]string{
	"verifier::external_body":                        "external_body",
	"verifier::external":                             "external",
	"verifier::admit":                                "verifier_admit",
	"verifier::assume_specification":                 "assume_specification",
	"verifier::exec_allows_no_decreases_clause":      "exec_allows_no_decreases_clause",
	"verifier::trusted":                              "verus_trusted",
	"verus::trusted":                                 "verus_trusted",
	"verus_builtin::external_body":                   "external_body",
	"verus_builtin::external":                        "external",
	"verus_builtin::admit":                           "verifier_admit",
	"verus_builtin::assume_specification":            "assume_specification",
	"verus_builtin::exec_allows_no_decreases_clause": "exec_allows_no_decreases_clause",
	"verus_builtin::trusted":                         "verus_trusted",
}

var forbiddenKaniAttrs = map[string]string{
	"kani::stub":          "kani_stub",
	"kani::stub_verified": "kani_stub_verified",
}

var forbiddenVerusImports = map[string]bool{
	"admit":                true,
	"assume":               true,
	"assume_":              true,
	"external_body":        true,
	"external":             true,
	"assume_specification": true,
	"trusted":              true,
}

var forbiddenKaniImports = map[string]bool{
	"stub":          true,
	"stub_verified": true,
}

var forbiddenKaniAttrImports = map[string]bool{
	"proof":              true,
	"proof_for_contract": true,
	"requires":           true,
	"ensures":            true,
	"modifies":           true,
	"recursion":          true,
	"stub":               true,
	"stub_verified":      true,
	"unwind":             true,
	"should_panic":       true,
}

var nonMacroKeywords = map[string]bool{
	"if": true, "else": true, "while": true, "for": true, "loop": true,
	"match": true, "return": true, "break": true, "continue": true,
	"let": true, "const": true, "static": true, "in": true, "as": true,
	"mut": true, "ref": true, "where": true, "yield": true, "await": true,
	"box": true, "move": true, "unsafe": true, "async": true, "pub": true,
	"crate": true, "self": true, "super": true, "extern": true,
	"mod": true, "use": true, "fn": true, "struct": true, "enum": true,
	"trait": true, "impl": true, "type": true,
}

var shadowedMacroNames = map[string]bool{
	"verus":     true,
	"assert":    true,
	"assert_eq": true,
	"assert_ne": true,
}

var verusClauseKeywords = map[string]bool{
	"requires":         true,
	"ensures":          true,
	"recommends":       true,
	"decreases":        true,
	"invariant":        true,
	"returns":          true,
	"opens_invariants": true,
	"no_unwind":        true,
}

func stripRustPathRoots(p string) string {
	for {
		switch {
		case strings.HasPrefix(p, "::"):
			p = p[2:]
		case strings.HasPrefix(p, "crate::"):
			p = p[len("crate::"):]
		case strings.HasPrefix(p, "self::"):
			p = p[len("self::"):]
		case strings.HasPrefix(p, "super::"):
			p = p[len("super::"):]
		default:
			return p
		}
	}
}

func normalizeKaniAttrPath(p string) string {
	stripped := stripRustPathRoots(p)
	segs := strings.Split(stripped, "::")
	for i := len(segs) - 1; i >= 0; i-- {
		if segs[i] == "kani" || segs[i] == "kanitool" {
			if i+1 < len(segs) {
				return "kani::" + strings.Join(segs[i+1:], "::")
			}
			return "kani"
		}
	}
	return p
}

func matchDelim(toks []rustTok, openIdx int, open, close string) (int, bool) {
	depth := 0
	for i := openIdx; i < len(toks); i++ {
		if toks[i].kind != rtPunct {
			continue
		}
		switch toks[i].text {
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
// recursively descending into `cfg_attr(cond, attr1, attr2, ...)` and list-style
// `verifier(...)` / `verus_builtin(...)` so guarded or list-style trust holes cannot evade inspection.
func parseAttributeItems(body []rustTok, line int, isInner, conditional bool) []parsedAttr {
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
			path:        p,
			line:        seg[0].line,
			isInner:     isInner,
			conditional: conditional,
			fullRange:   seg,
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
				out = append(out, parseAttributeItems(inner[idx], attr.line, isInner, true)...)
			}
			continue
		}
		if (p == "verifier" || p == "verus_builtin" || p == "verus") && attr.hasArgs {
			inner := splitTopLevelCommas(attr.args)
			for _, sub := range inner {
				subPath, subNext := parseAttrPath(sub)
				if subPath == "" {
					continue
				}
				subAttr := parsedAttr{
					path:        p + "::" + subPath,
					line:        sub[0].line,
					isInner:     isInner,
					conditional: conditional,
					fullRange:   sub,
				}
				if subAttr.line == 0 {
					subAttr.line = attr.line
				}
				if subNext < len(sub) && sub[subNext].kind == rtPunct && sub[subNext].text == "(" {
					if closeIdx, ok := matchDelim(sub, subNext, "(", ")"); ok {
						subAttr.hasArgs = true
						subAttr.args = sub[subNext+1 : closeIdx]
					}
				}
				out = append(out, subAttr)
			}
			continue
		}
		attr.path = normalizeKaniAttrPath(attr.path)
		out = append(out, attr)
	}
	return out
}

func extractCfgAttrs(body []rustTok) []string {
	var out []string
	for _, seg := range splitTopLevelCommas(body) {
		if len(seg) == 0 {
			continue
		}
		p, nextIdx := parseAttrPath(seg)
		if p != "cfg" && p != "cfg_attr" {
			continue
		}
		if nextIdx < len(seg) && seg[nextIdx].kind == rtPunct && seg[nextIdx].text == "(" {
			if closeIdx, ok := matchDelim(seg, nextIdx, "(", ")"); ok {
				out = append(out, p+"("+normToks(seg[nextIdx+1:closeIdx])+")")
				continue
			}
		}
		out = append(out, normToks(seg))
	}
	return out
}

func extractPathAttr(attrs []parsedAttr) (uncondVal string, uncondCount int, condVals []string, invalid bool) {
	for _, a := range attrs {
		if a.path != "path" {
			continue
		}
		if !a.conditional {
			uncondCount++
		}
		if len(a.fullRange) < 3 || a.fullRange[1].kind != rtPunct || a.fullRange[1].text != "=" || a.fullRange[2].kind != rtString {
			invalid = true
			continue
		}
		s, ok := unquoteRustString(a.fullRange[2].text)
		if !ok {
			invalid = true
			continue
		}
		if a.conditional {
			condVals = append(condVals, s)
			continue
		}
		if uncondVal == "" {
			uncondVal = s // rustc uses the first unconditional #[path] attribute
		}
	}
	return uncondVal, uncondCount, condVals, invalid
}

func unquoteRustString(raw string) (string, bool) {
	if strings.HasPrefix(raw, `"`) && strings.HasSuffix(raw, `"`) && len(raw) >= 2 {
		inner := raw[1 : len(raw)-1]
		var b strings.Builder
		for i := 0; i < len(inner); {
			if inner[i] != '\\' {
				b.WriteByte(inner[i])
				i++
				continue
			}
			if i+1 >= len(inner) {
				return "", false
			}
			c := inner[i+1]
			switch c {
			case 'n':
				b.WriteByte('\n')
				i += 2
			case 'r':
				b.WriteByte('\r')
				i += 2
			case 't':
				b.WriteByte('\t')
				i += 2
			case '\\':
				b.WriteByte('\\')
				i += 2
			case '"':
				b.WriteByte('"')
				i += 2
			case '\'':
				b.WriteByte('\'')
				i += 2
			case '0':
				b.WriteByte(0)
				i += 2
			case '\n', '\r':
				i += 2
				for i < len(inner) && (inner[i] == ' ' || inner[i] == '\t' || inner[i] == '\n' || inner[i] == '\r') {
					i++
				}
			case 'x':
				if i+3 >= len(inner) || !isHexDigit(inner[i+2]) || !isHexDigit(inner[i+3]) {
					return "", false
				}
				val := (hexVal(inner[i+2]) << 4) | hexVal(inner[i+3])
				b.WriteByte(val)
				i += 4
			case 'u':
				if i+2 >= len(inner) || inner[i+2] != '{' {
					return "", false
				}
				j := i + 3
				digits := 0
				var val uint64
				for j < len(inner) && inner[j] != '}' {
					if inner[j] == '_' {
						j++
						continue
					}
					if !isHexDigit(inner[j]) {
						return "", false
					}
					digits++
					if digits > 6 {
						return "", false
					}
					val = (val << 4) | uint64(hexVal(inner[j]))
					j++
				}
				if digits == 0 || j >= len(inner) || inner[j] != '}' || val > utf8.MaxRune || !utf8.ValidRune(rune(val)) {
					return "", false
				}
				b.WriteRune(rune(val))
				i = j + 1
			default:
				return "", false
			}
		}
		return b.String(), true
	}
	if strings.HasPrefix(raw, "r") {
		rest := raw[1:]
		hashes := 0
		for hashes < len(rest) && rest[hashes] == '#' {
			hashes++
		}
		suffix := `"` + strings.Repeat("#", hashes)
		if hashes < len(rest) && rest[hashes] == '"' && strings.HasSuffix(rest[hashes:], suffix) && len(rest[hashes:]) >= 1+len(suffix) {
			return rest[hashes+1 : len(rest)-len(suffix)], true
		}
	}
	return "", false
}

func mergeSortedUnique(lists ...[]string) []string {
	var all []string
	for _, l := range lists {
		all = append(all, l...)
	}
	if len(all) == 0 {
		return nil
	}
	sort.Strings(all)
	return slices.Compact(all)
}

func fileModulePath(relPath string) string {
	p := strings.TrimPrefix(strings.ReplaceAll(relPath, "\\", "/"), "./")
	p = strings.TrimPrefix(p, "src/")
	p = strings.TrimSuffix(p, ".rs")
	if p == "" || p == "lib" || p == "main" {
		return ""
	}
	p = strings.TrimSuffix(p, "/mod")
	if p == "" || p == "lib" || p == "main" {
		return ""
	}
	return strings.ReplaceAll(p, "/", "::")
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

func cloneStringMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return make(map[string]string)
	}
	cp := make(map[string]string, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return cp
}

func extractRustProofItems(relPath string, toks []rustTok, macroDepth int) ParsedFile {
	pf := ParsedFile{RelPath: relPath}
	fileMod := fileModulePath(relPath)
	var scopes []scopeFrame
	var pendingAttrs []parsedAttr
	var pendingCfgAttrs []string
	var pendingBlockCfg []string
	var pendingPathAttr string
	var pendingCondPathAttrs []string
	var pendingPathCount int
	var pendingPathInvalid bool
	verusModAliases := make(map[string]string)
	depth := 0
	hdrPBDepth := 0
	var pbDepthStack []int
	atItemStart := true
	stmtStart := true
	pubParenClose := -1
	pushBrace := func() {
		depth++
		pbDepthStack = append(pbDepthStack, hdrPBDepth)
		hdrPBDepth = 0
	}
	popBrace := func() {
		if depth > 0 {
			depth--
		}
		if n := len(pbDepthStack); n > 0 {
			hdrPBDepth = pbDepthStack[n-1]
			pbDepthStack = pbDepthStack[:n-1]
		}
	}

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
	currentModScope := func() (scope string, outerInlineHasPath bool) {
		var parts []string
		for _, s := range scopes {
			if s.isMod && s.name != "" {
				if len(parts) == 0 && s.dirHint != "" {
					outerInlineHasPath = true
				}
				if s.dirHint != "" {
					parts = append(parts, s.dirHint)
				} else {
					parts = append(parts, s.name)
				}
			}
		}
		return strings.Join(parts, "/"), outerInlineHasPath
	}
	currentLogicalModScope := func() string {
		var parts []string
		for _, s := range scopes {
			if s.isMod && s.name != "" {
				parts = append(parts, s.name)
			}
		}
		return strings.Join(parts, "/")
	}
	currentCfgAttrs := func(extra ...[]string) []string {
		lists := make([][]string, 0, len(scopes)+len(extra)+2)
		lists = append(lists, pf.FileCfgAttrs)
		for _, s := range scopes {
			lists = append(lists, s.cfgAttrs)
		}
		lists = append(lists, extra...)
		return mergeSortedUnique(lists...)
	}
	clearPending := func() {
		pendingAttrs = nil
		pendingCfgAttrs = nil
		pendingPathAttr = ""
		pendingCondPathAttrs = nil
		pendingPathCount = 0
		pendingPathInvalid = false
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

	kaniQualify := func(fullName string) string {
		if fileMod != "" {
			return fileMod + "::" + fullName
		}
		return fullName
	}

	expandVerusAttrAlias := func(attrPath string) string {
		if first, rest, ok := strings.Cut(attrPath, "::"); ok {
			if target, aliased := verusModAliases[first]; aliased {
				return target + "::" + rest
			}
		}
		return attrPath
	}

	for i := 0; i < len(toks); {
		if len(scopes) > 0 && scopes[len(scopes)-1].closeTokIdx >= 0 && i == scopes[len(scopes)-1].closeTokIdx {
			popped := false
			for len(scopes) > 0 && scopes[len(scopes)-1].closeTokIdx >= 0 && i == scopes[len(scopes)-1].closeTokIdx {
				top := scopes[len(scopes)-1]
				scopes = scopes[:len(scopes)-1]
				if top.savedAlias != nil {
					verusModAliases = top.savedAlias
				}
				popped = true
			}
			if popped {
				if toks[i].kind == rtPunct && toks[i].text == "}" {
					popBrace()
				}
				atItemStart = inItemCtx()
				stmtStart = true
				i++
				continue
			}
		}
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
					rawBody := toks[bracketIdx+1 : closeIdx]
					cfgConds := extractCfgAttrs(rawBody)
					if isInner && len(cfgConds) > 0 {
						if len(scopes) == 0 {
							pf.FileCfgAttrs = mergeSortedUnique(pf.FileCfgAttrs, cfgConds)
						} else {
							scopes[len(scopes)-1].cfgAttrs = mergeSortedUnique(scopes[len(scopes)-1].cfgAttrs, cfgConds)
						}
					}
					attrs := parseAttributeItems(rawBody, t.line, isInner, false)
					for _, a := range attrs {
						aPath := expandVerusAttrAlias(normalizeKaniAttrPath(a.path))
						if strings.HasPrefix(aPath, "kani::") {
							pf.HasKaniItems = true
						}
						if kind, bad := forbiddenVerusAttrs[aPath]; bad {
							recordHole(a.line, ModeVerus, kind, "#["+aPath+"]",
								fmt.Sprintf("forbidden Verus bypass attribute #[%s]", aPath))
						}
						if kind, bad := forbiddenKaniAttrs[aPath]; bad {
							recordHole(a.line, ModeKani, kind, "#["+aPath+"]",
								fmt.Sprintf("forbidden Kani stub attribute #[%s]", aPath))
						}
						if aPath == "kani::ensures" && a.hasArgs {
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
					if isInner {
						if _, pCnt, cVals, pBad := extractPathAttr(attrs); pCnt > 0 || len(cVals) > 0 || pBad {
							recordHole(t.line, "", "invalid_path_attr", "#![path]",
								"forbidden inner #![path] attribute")
						}
					} else {
						if len(cfgConds) > 0 {
							pendingCfgAttrs = append(pendingCfgAttrs, cfgConds...)
						}
						if pVal, pCnt, cVals, pBad := extractPathAttr(attrs); pCnt > 0 || len(cVals) > 0 || pBad {
							pendingPathCount += pCnt
							if len(cVals) > 0 {
								pendingCondPathAttrs = append(pendingCondPathAttrs, cVals...)
							}
							if pBad {
								pendingPathInvalid = true
							}
							if pendingPathAttr == "" && pVal != "" {
								pendingPathAttr = pVal
							}
						}
					}
					i = closeIdx + 1
					continue
				}
			}
		}

		// Skip `macro_rules! name { ... }` / `( ... );` / `[ ... ];` definitions (including
		// non-statement positions inside wrapper macros), reject definitions shadowing `verus`,
		// `assert`, `assert_eq`, or `assert_ne`, and reject metavariable item/alias synthesis.
		if (i == 0 || toks[i-1].kind != rtPunct || (toks[i-1].text != "." && toks[i-1].text != "::")) &&
			t.kind == rtIdent && t.text == "macro_rules" &&
			i+3 < len(toks) && toks[i+1].kind == rtPunct && toks[i+1].text == "!" &&
			toks[i+2].kind == rtIdent &&
			toks[i+3].kind == rtPunct && (toks[i+3].text == "{" || toks[i+3].text == "(" || toks[i+3].text == "[") {
			macroName := toks[i+2].text
			if shadowedMacroNames[macroName] {
				recordHole(toks[i+2].line, "", "macro_shadow", "macro_rules! "+macroName,
					fmt.Sprintf("forbidden macro_rules! definition shadowing %s!", macroName))
			}
			if closeIdx, ok := matchDelim(toks, i+3, toks[i+3].text, closingFor(toks[i+3].text)); ok {
				scanMacroTrustHolesOnly(relPath, "macro_rules! "+macroName, toks[i+4:closeIdx], macroDepth, recordHole)
				scanMacroRulesMetavarSynthesis(macroName, toks[i+4:closeIdx], recordHole)
				clearPending()
				i = closeIdx + 1
				if toks[i-1].text != "}" && i < len(toks) && toks[i].kind == rtPunct && toks[i].text == ";" {
					i++
				}
				atItemStart = inItemCtx()
				stmtStart = true
				continue
			}
		}

		// Reject `extern crate kani|kanitool as ...;` (Kani mode) and `extern crate ... as kani|kanitool;` (Verus mode).
		if stmtStart && t.kind == rtIdent && t.text == "extern" &&
			i+4 < len(toks) && toks[i+1].kind == rtIdent && toks[i+1].text == "crate" &&
			toks[i+2].kind == rtIdent &&
			toks[i+3].kind == rtIdent && toks[i+3].text == "as" &&
			toks[i+4].kind == rtIdent {
			srcCrate, dstAlias := toks[i+2].text, toks[i+4].text
			matched := false
			if srcCrate == "kani" || srcCrate == "kanitool" {
				recordHole(t.line, ModeKani, "forbidden_import",
					"extern crate "+srcCrate+" as "+dstAlias,
					fmt.Sprintf("forbidden Kani crate alias extern crate %s as %s", srcCrate, dstAlias))
				matched = true
			}
			if dstAlias == "kani" || dstAlias == "kanitool" {
				recordHole(t.line, ModeVerus, "verus_kani_alias",
					"extern crate "+srcCrate+" as "+dstAlias,
					fmt.Sprintf("forbidden Verus alias shadowing %s via extern crate %s as %s", dstAlias, srcCrate, dstAlias))
				matched = true
			}
			if matched {
				clearPending()
				atItemStart = false
				stmtStart = false
				i += 5
				continue
			}
		}

		// Reject `axiom fn ...` anywhere outside member/path access.
		if t.kind == rtIdent && t.text == "axiom" && i+1 < len(toks) &&
			toks[i+1].kind == rtIdent && toks[i+1].text == "fn" &&
			(i == 0 || toks[i-1].kind != rtPunct || (toks[i-1].text != "." && toks[i-1].text != "::")) {
			recordHole(t.line, ModeVerus, "axiom_fn", "axiom fn",
				"forbidden Verus axiom fn declaration")
			clearPending()
			atItemStart = false
			stmtStart = false
			i += 2
			continue
		}

		// Reject `assume_specification[...]` (with optional generic `<...>`).
		if t.kind == rtIdent && t.text == "assume_specification" &&
			(i == 0 || toks[i-1].kind != rtPunct || (toks[i-1].text != "." && toks[i-1].text != "::")) {
			look := i + 1
			if look < len(toks) && toks[look].kind == rtPunct && toks[look].text == "<" {
				if closeAngle, ok := matchAngleDelim(toks, look); ok {
					look = closeAngle + 1
				}
			}
			if look < len(toks) && toks[look].kind == rtPunct && toks[look].text == "[" {
				recordHole(t.line, ModeVerus, "assume_specification", "assume_specification[...]",
					"forbidden Verus assume_specification[...] item")
				clearPending()
				atItemStart = false
				stmtStart = false
				i = look + 1
				continue
			}
		}

		// Inspect `use` imports ONLY at item/statement start (never `-> impl T + use<>`).
		if stmtStart && t.kind == rtIdent && t.text == "use" &&
			(i+1 >= len(toks) || toks[i+1].kind != rtPunct || toks[i+1].text != "<") {
			if semiIdx, ok := findTopLevelSemi(toks, i+1); ok {
				inspectUseTree(toks[i+1:semiIdx], "", 0, verusModAliases, recordHole)
				clearPending()
				i = semiIdx + 1
				atItemStart = inItemCtx()
				stmtStart = true
				continue
			}
		}

		// `verus! { ... }` / `vstd::prelude::verus!( ... )` / `verus![ ... ]` macro scope.
		if qPath, pathEnd, ok := matchCallPath(toks, i); ok &&
			!nonMacroKeywords[qPath] &&
			lastPathSegment(qPath) == "verus" &&
			pathEnd+1 < len(toks) && toks[pathEnd].kind == rtPunct && toks[pathEnd].text == "!" &&
			toks[pathEnd+1].kind == rtPunct && (toks[pathEnd+1].text == "{" || toks[pathEnd+1].text == "(" || toks[pathEnd+1].text == "[") {
			openTok := toks[pathEnd+1]
			if closeIdx, mOk := matchDelim(toks, pathEnd+1, openTok.text, closingFor(openTok.text)); mOk {
				pf.HasVerusMacro = true
				scopeCfg := mergeSortedUnique(pendingCfgAttrs, pendingBlockCfg)
				scopeCfg = mergeSortedUnique(scopeCfg, extractLeadingInnerCfgAttrs(toks[pathEnd+2:closeIdx]))
				clearPending()
				pendingBlockCfg = nil
				frame := scopeFrame{
					closeTokIdx: -1,
					inVerus:     true,
					isItemCtx:   true,
					cfgAttrs:    scopeCfg,
					savedAlias:  cloneStringMap(verusModAliases),
				}
				if openTok.text == "{" {
					pushBrace()
					frame.depth = depth
				} else {
					frame.closeTokIdx = closeIdx
				}
				scopes = append(scopes, frame)
				atItemStart = true
				stmtStart = true
				i = pathEnd + 2
				continue
			}
		}

		// Reject `mod kani` / `mod kanitool` (Verus mode) and invalid/conditional `#[path]` on `mod` inside non-item contexts.
		if !inItemCtx() && (atItemStart || stmtStart) && t.kind == rtIdent && t.text == "mod" && i+1 < len(toks) && toks[i+1].kind == rtIdent &&
			i+2 < len(toks) && toks[i+2].kind == rtPunct && (toks[i+2].text == "{" || toks[i+2].text == ";") {
			modName := toks[i+1].text
			if modName == "kani" || modName == "kanitool" {
				recordHole(t.line, ModeVerus, "verus_kani_alias", "mod "+modName,
					fmt.Sprintf("forbidden Verus module shadowing %s", modName))
			}
			if pendingPathCount > 1 || len(pendingCondPathAttrs) > 0 || pendingPathInvalid {
				recordHole(t.line, "", "invalid_path_attr", "mod "+modName,
					fmt.Sprintf("module %s has multiple, conditional, or undecodable #[path] attribute(s)", modName))
			}
			if toks[i+2].text == ";" {
				clearPending()
				atItemStart = inItemCtx()
				stmtStart = true
				i += 3
				continue
			}
			// Keep pendingCfgAttrs so the immediately following `{` attaches it to the module scope.
			pendingAttrs = nil
			pendingPathAttr = ""
			pendingCondPathAttrs = nil
			pendingPathCount = 0
			pendingPathInvalid = false
			atItemStart = false
			stmtStart = false
			i += 2
			continue
		}

		// Track module, impl, and trait scopes when at item context.
		if inItemCtx() {
			if atItemStart && t.kind == rtIdent && t.text == "mod" && i+1 < len(toks) && toks[i+1].kind == rtIdent {
				modName := toks[i+1].text
				if i+2 < len(toks) && toks[i+2].kind == rtPunct && toks[i+2].text == "{" {
					if modName == "kani" || modName == "kanitool" {
						recordHole(t.line, ModeVerus, "verus_kani_alias", "mod "+modName,
							fmt.Sprintf("forbidden Verus module shadowing %s", modName))
					}
					if pendingPathCount > 1 || len(pendingCondPathAttrs) > 0 || pendingPathInvalid {
						recordHole(t.line, "", "invalid_path_attr", "mod "+modName,
							fmt.Sprintf("module %s has multiple, conditional, or undecodable #[path] attribute(s)", modName))
					}
					scopeCfg := mergeSortedUnique(pendingCfgAttrs)
					if closeIdx, ok := matchDelim(toks, i+2, "{", "}"); ok {
						scopeCfg = mergeSortedUnique(scopeCfg, extractLeadingInnerCfgAttrs(toks[i+3:closeIdx]))
					}
					hint := pendingPathAttr
					clearPending()
					pushBrace()
					scopes = append(scopes, scopeFrame{
						name:        modName,
						depth:       depth,
						closeTokIdx: -1,
						inVerus:     inVerus(),
						isItemCtx:   true,
						isMod:       true,
						dirHint:     hint,
						cfgAttrs:    scopeCfg,
						savedAlias:  cloneStringMap(verusModAliases),
					})
					atItemStart = true
					stmtStart = true
					i += 3
					continue
				}
				if i+2 < len(toks) && toks[i+2].kind == rtPunct && toks[i+2].text == ";" {
					if modName == "kani" || modName == "kanitool" {
						recordHole(t.line, ModeVerus, "verus_kani_alias", "mod "+modName,
							fmt.Sprintf("forbidden Verus module shadowing %s", modName))
					}
					if pendingPathCount > 1 || pendingPathInvalid {
						recordHole(t.line, "", "invalid_path_attr", "mod "+modName,
							fmt.Sprintf("module %s has multiple or undecodable #[path] attribute(s)", modName))
					}
					modScope, outerHasPath := currentModScope()
					pf.ModDecls = append(pf.ModDecls, ModDecl{
						File:           relPath,
						Line:           t.line,
						Scope:          modScope,
						LogicalScope:   currentLogicalModScope(),
						InlinePathRoot: outerHasPath,
						Name:           modName,
						PathAttr:       pendingPathAttr,
						CondPathAttrs:  mergeSortedUnique(pendingCondPathAttrs),
						CfgAttrs:       currentCfgAttrs(pendingCfgAttrs),
					})
					clearPending()
					atItemStart = true
					stmtStart = true
					i += 3
					continue
				}
				clearPending()
				atItemStart = false
				stmtStart = false
			}
			if atItemStart && t.kind == rtIdent && (t.text == "impl" || t.text == "trait") {
				if openBrace, scopeLabel, ok := findScopeHeaderBrace(toks, i); ok {
					scopeCfg := mergeSortedUnique(pendingCfgAttrs)
					if closeIdx, mOk := matchDelim(toks, openBrace, "{", "}"); mOk {
						scopeCfg = mergeSortedUnique(scopeCfg, extractLeadingInnerCfgAttrs(toks[openBrace+1:closeIdx]))
					}
					clearPending()
					pushBrace()
					scopes = append(scopes, scopeFrame{
						name:        scopeLabel,
						depth:       depth,
						closeTokIdx: -1,
						inVerus:     inVerus(),
						isItemCtx:   true,
						cfgAttrs:    scopeCfg,
						savedAlias:  cloneStringMap(verusModAliases),
					})
					atItemStart = true
					stmtStart = true
					i = openBrace + 1
					continue
				}
			}

			// Detect a root-level `fn main(...)` (independent of verus! delimiter kind, while
			// still ignoring `fn main()` nested inside ordinary/untracked functions).
			braceScopes := 0
			for _, s := range scopes {
				if s.closeTokIdx < 0 {
					braceScopes++
				}
			}
			isCrateRoot := currentScopeName() == "" && currentLogicalModScope() == "" && depth == braceScopes
			if isCrateRoot && atItemStart && t.kind == rtIdent && t.text == "fn" &&
				i+2 < len(toks) && toks[i+1].kind == rtIdent && toks[i+1].text == "main" &&
				toks[i+2].kind == rtPunct && toks[i+2].text == "(" {
				pf.HasMainFn = true
			}

			// Attempt to parse a function declaration (Verus spec/proof/exec fn, Kani harness, or Kani contract fn).
			if atItemStart {
				if fnSpec, ok := tryParseFnDecl(toks, i, inVerus(), pendingAttrs); ok {
					var bodyInnerCfg []string
					if fnSpec.bodyOpen >= 0 && fnSpec.bodyClose > fnSpec.bodyOpen {
						bodyInnerCfg = extractLeadingInnerCfgAttrs(toks[fnSpec.bodyOpen+1 : fnSpec.bodyClose])
					}
					itemCfg := currentCfgAttrs(pendingCfgAttrs, bodyInnerCfg)
					savedCfgForUntracked := mergeSortedUnique(pendingCfgAttrs)

					scopeName := currentScopeName()
					fullName := fnSpec.name
					if scopeName != "" {
						fullName = scopeName + "::" + fnSpec.name
					}

					if fnSpec.isKaniProof {
						clearPending()
						pf.HasKaniItems = true
						h := KaniHarness{
							File:                relPath,
							Line:                fnSpec.line,
							Scope:               scopeName,
							Name:                fnSpec.name,
							FullName:            kaniQualify(fullName),
							IsContractHarness:   fnSpec.isContractHarness,
							ContractTarget:      fnSpec.contractTarget,
							SignatureNormalized: fnSpec.signature,
							Requires:            fnSpec.kaniRequires,
							Ensures:             fnSpec.kaniEnsures,
							Modifies:            fnSpec.kaniModifies,
							HasRecursion:        fnSpec.kaniRecursion,
							HasUnwind:           fnSpec.hasUnwind,
							UnwindValue:         fnSpec.unwindVal,
							UnwindNumeric:       fnSpec.unwindNum,
							UnwindRaw:           fnSpec.unwindRaw,
							ShouldPanic:         fnSpec.shouldPanic,
							ShouldPanicRaw:      fnSpec.shouldPanicRaw,
							CfgAttrs:            itemCfg,
						}
						if fnSpec.bodyOpen >= 0 && fnSpec.bodyClose > fnSpec.bodyOpen {
							bodyToks := toks[fnSpec.bodyOpen+1 : fnSpec.bodyClose]
							h.BodyNormalized = normToks(bodyToks)
							h.Assertions = extractKaniAssertions(bodyToks)
						}
						pf.KaniHarnesses = append(pf.KaniHarnesses, h)
					} else if fnSpec.hasKaniContract {
						clearPending()
						pf.HasKaniItems = true
						pf.KaniContracts = append(pf.KaniContracts, KaniContract{
							File:                relPath,
							Line:                fnSpec.line,
							Scope:               scopeName,
							Name:                fnSpec.name,
							FullName:            kaniQualify(fullName),
							SignatureNormalized: fnSpec.signature,
							Requires:            fnSpec.kaniRequires,
							Ensures:             fnSpec.kaniEnsures,
							Modifies:            fnSpec.kaniModifies,
							HasRecursion:        fnSpec.kaniRecursion,
							CfgAttrs:            itemCfg,
						})
					}

					var loopInvs []string
					if fnSpec.bodyOpen >= 0 && fnSpec.bodyClose > fnSpec.bodyOpen && (fnSpec.explicitVerus || inVerus()) {
						loopInvs = extractLoopInvariants(toks[fnSpec.bodyOpen+1 : fnSpec.bodyClose])
					}
					isTrackedVerus := fnSpec.explicitVerus || fnSpec.hasVerusSpecAttr ||
						(inVerus() && (len(fnSpec.requires) > 0 || len(fnSpec.ensures) > 0 || len(fnSpec.invariants) > 0 || len(fnSpec.returns) > 0 || len(fnSpec.recommends) > 0 || len(fnSpec.decreases) > 0 || len(loopInvs) > 0))
					if isTrackedVerus {
						clearPending()
						pf.HasVerusMacro = pf.HasVerusMacro || fnSpec.explicitVerus || fnSpec.hasVerusSpecAttr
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
							Returns:             fnSpec.returns,
							VerusSpecAttrs:      fnSpec.verusSpecAttrs,
							CfgAttrs:            itemCfg,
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
							pushBrace()
							scopes = append(scopes, scopeFrame{
								name:        fnSpec.name,
								depth:       depth,
								closeTokIdx: -1,
								inVerus:     inVerus(),
								isItemCtx:   false,
								inProofFn:   fnSpec.verusKind == VerusProofFn,
								savedAlias:  cloneStringMap(verusModAliases),
							})
							atItemStart = false
							stmtStart = true
							i = fnSpec.bodyOpen + 1
							continue
						}
						atItemStart = true
						stmtStart = true
						i = fnSpec.nextIdx
						continue
					}
					if (fnSpec.isKaniProof || fnSpec.hasKaniContract) && fnSpec.bodyOpen >= 0 && fnSpec.bodyClose > fnSpec.bodyOpen {
						pushBrace()
						scopes = append(scopes, scopeFrame{
							name:        fnSpec.name,
							depth:       depth,
							closeTokIdx: -1,
							inVerus:     inVerus(),
							isItemCtx:   false,
							savedAlias:  cloneStringMap(verusModAliases),
						})
						atItemStart = false
						stmtStart = true
						i = fnSpec.bodyOpen + 1
						continue
					}
					// Untracked fn inside verus! with pending #[cfg(...)]: scope cfg over the entire body.
					if len(savedCfgForUntracked) > 0 && fnSpec.bodyOpen >= 0 && fnSpec.bodyClose > fnSpec.bodyOpen {
						clearPending()
						pushBrace()
						scopes = append(scopes, scopeFrame{
							depth:       depth,
							closeTokIdx: fnSpec.bodyClose,
							inVerus:     inVerus(),
							isItemCtx:   true,
							cfgAttrs:    mergeSortedUnique(savedCfgForUntracked, bodyInnerCfg),
							savedAlias:  cloneStringMap(verusModAliases),
						})
						atItemStart = true
						stmtStart = true
						i = fnSpec.bodyOpen + 1
						continue
					}
					if fnSpec.isKaniProof || fnSpec.hasKaniContract {
						clearPending()
					}
				}

				// Track `const` and `type` declarations ONLY at item start.
				// For `const` items containing `=`, push a cfg scope covering the entire
				// initializer up to `;` so all blocks in `const _: ((), ()) = ({}, { ... });`
				// inherit pending #[cfg(...)].
				if item, semiIdx, eqIdx, ok := tryParseConstOrType(toks, i); ok {
					scopeName := currentScopeName()
					fullName := item.name
					if scopeName != "" {
						fullName = scopeName + "::" + item.name
					}
					itemCfg := currentCfgAttrs(pendingCfgAttrs)
					pf.TrackedItems = append(pf.TrackedItems, TrackedItem{
						File:                relPath,
						Line:                item.line,
						Scope:               scopeName,
						Kind:                item.kind,
						Name:                item.name,
						FullName:            fullName,
						SignatureNormalized: item.signature,
						CfgAttrs:            itemCfg,
					})
					if item.kind == "const" && eqIdx >= 0 && eqIdx < semiIdx {
						if len(pendingCfgAttrs) > 0 {
							scopes = append(scopes, scopeFrame{
								closeTokIdx: semiIdx,
								inVerus:     inVerus(),
								isItemCtx:   inItemCtx(),
								cfgAttrs:    mergeSortedUnique(pendingCfgAttrs),
								savedAlias:  cloneStringMap(verusModAliases),
							})
						}
						clearPending()
						atItemStart = false
						stmtStart = false
						i = eqIdx + 1
						continue
					}
					clearPending()
					atItemStart = true
					stmtStart = true
					i = semiIdx + 1
					continue
				}

				// For `static` or plain untracked `fn` carrying pending #[cfg(...)], scope cfg
				// across the entire item up to its top-level `;` or closing `}` (never clearing on `[u8; 1]`).
				if len(pendingCfgAttrs) > 0 {
					if endIdx, isItemBlock := findPendingCfgItemEnd(toks, i); isItemBlock {
						scopes = append(scopes, scopeFrame{
							closeTokIdx: endIdx,
							inVerus:     inVerus(),
							isItemCtx:   inItemCtx(),
							cfgAttrs:    mergeSortedUnique(pendingCfgAttrs),
							savedAlias:  cloneStringMap(verusModAliases),
						})
						clearPending()
						pendingBlockCfg = nil
					}
				}
			}
		}

		// Clear pending outer attributes only at top-level item-terminating punctuation
		// (never on `;` inside `[u8; 1]` array types or parameter lists).
		if hdrPBDepth == 0 && t.kind == rtPunct && (t.text == ";" || t.text == "}") {
			clearPending()
			pendingBlockCfg = nil
		}

		// Detect `unsafe` inside any `proof fn` body.
		if t.kind == rtIdent && t.text == "unsafe" && inProofFn() {
			recordHole(t.line, ModeVerus, "unsafe_in_proof_fn", "unsafe",
				"forbidden unsafe construct inside Verus proof fn")
		}

		// Detect calls and macros (never treating visibility/control keywords like `pub(crate)` as calls).
		if qPath, pathEnd, ok := matchCallPath(toks, i); ok && !nonMacroKeywords[qPath] && (i == 0 || !isMemberOrDeclPrefix(toks[i-1])) {
			isKaniPrefixed := isKaniPrefix(qPath)
			if isKaniPrefixed {
				pf.HasKaniItems = true
			}
			// Non-verus macro invocation: scan body for trust holes and reject hidden mod/proof/harness items.
			if pathEnd+1 < len(toks) && toks[pathEnd].kind == rtPunct && toks[pathEnd].text == "!" {
				openTok := toks[pathEnd+1]
				if openTok.kind == rtPunct && (openTok.text == "(" || openTok.text == "[" || openTok.text == "{") {
					closeTok := closingFor(openTok.text)
					if closeIdx, matched := matchDelim(toks, pathEnd+1, openTok.text, closeTok); matched {
						macroBody := toks[pathEnd+2 : closeIdx]
						if isCanonicalMacroName(qPath, "assert") {
							args := splitTopLevelCommas(macroBody)
							if len(args) > 0 {
								if val, ok := evalConstBool(args[0]); ok && val {
									recordHole(t.line, "", "vacuous_assert_true", qPath+"!",
										fmt.Sprintf("vacuous assertion %s!(true) evaluates to true", qPath))
								}
							}
						}
						scanMacroBody(relPath, qPath, t.line, macroBody, macroDepth, recordHole)
						clearPending()
						i = closeIdx + 1
						switch {
						case openTok.text != "{" && i < len(toks) && toks[i].kind == rtPunct && toks[i].text == ";":
							if len(scopes) == 0 || scopes[len(scopes)-1].closeTokIdx != i {
								i++
							}
							atItemStart = inItemCtx()
							stmtStart = true
						case openTok.text == "{":
							atItemStart = inItemCtx()
							stmtStart = true
						default:
							atItemStart = false
							stmtStart = false
						}
						continue
					}
				}
			}
			// Regular call: admit(), assume(...), assume_(...), kani::assume(...), kani::assert(...), Verus assert(true).
			if pathEnd < len(toks) && toks[pathEnd].kind == rtPunct && toks[pathEnd].text == "(" {
				if closeIdx, matched := matchDelim(toks, pathEnd, "(", ")"); matched {
					callArgs := splitTopLevelCommas(toks[pathEnd+1 : closeIdx])
					strippedCall := stripRustPathRoots(qPath)
					resolvedCall := strippedCall
					aliasedCall := false
					if first, rest, hasSep := strings.Cut(strippedCall, "::"); hasSep {
						if target, aliased := verusModAliases[first]; aliased {
							resolvedCall = target + "::" + rest
							aliasedCall = true
						}
					}
					lastSeg := lastPathSegment(resolvedCall)
					normCall := normalizeKaniAttrPath(resolvedCall)
					isExemptKaniAssume := !aliasedCall && isExternalKaniCall(qPath)
					switch {
					case normCall == "kani::assert":
						if len(callArgs) > 0 {
							if val, ok := evalConstBool(callArgs[0]); ok && val {
								recordHole(t.line, "", "vacuous_kani_assert_true", "kani::assert",
									"vacuous Kani assertion kani::assert(true, ...) evaluates to true")
							}
						}
					case normCall == "kani::assume" && (lastSeg == "assume" || lastSeg == "assume_"):
						if len(callArgs) > 0 {
							if val, ok := evalConstBool(callArgs[0]); ok && !val {
								recordHole(t.line, "", "vacuous_kani_assume_false", "kani::assume",
									"vacuous assumption kani::assume(false) eliminates all executions")
							}
						}
						if !isExemptKaniAssume {
							holeKind := "assume"
							if lastSeg == "assume_" {
								holeKind = "assume_"
							}
							recordHole(t.line, ModeVerus, holeKind, qPath+"(...)",
								fmt.Sprintf("forbidden Verus assumption %s(...)", qPath))
						}
					case lastSeg == "admit" && (resolvedCall == "admit" || strings.Contains(resolvedCall, "::")):
						recordHole(t.line, ModeVerus, "admit", qPath+"()",
							fmt.Sprintf("forbidden Verus proof bypass %s()", qPath))
					case (lastSeg == "assume" || lastSeg == "assume_") && !isExemptKaniAssume && (resolvedCall == "assume" || resolvedCall == "assume_" || strings.Contains(resolvedCall, "::")):
						if len(callArgs) > 0 {
							if val, ok := evalConstBool(callArgs[0]); ok && !val {
								recordHole(t.line, ModeKani, "vacuous_kani_assume_false", qPath+"(false)",
									fmt.Sprintf("vacuous assumption %s(false) eliminates all executions", qPath))
							}
						}
						holeKind := "assume"
						if lastSeg == "assume_" {
							holeKind = "assume_"
						}
						recordHole(t.line, ModeVerus, holeKind, qPath+"(...)",
							fmt.Sprintf("forbidden Verus assumption %s(...)", qPath))
					case inVerus() && qPath == "assert" && len(callArgs) > 0:
						if val, ok := evalConstBool(callArgs[0]); ok && val {
							recordHole(t.line, ModeVerus, "vacuous_assert_true", "assert(true)",
								"vacuous Verus assertion assert(true) evaluates to true")
						}
					}
				}
			}
			atItemStart = false
			stmtStart = false
			i = pathEnd
			continue
		}

		// Track brace depths, paren/bracket header depth, and item/statement start boundaries.
		if t.kind == rtPunct {
			switch t.text {
			case "(", "[":
				hdrPBDepth++
				if i > pubParenClose {
					atItemStart = false
					stmtStart = false
				}
			case ")", "]":
				if hdrPBDepth > 0 {
					hdrPBDepth--
				}
				if i <= pubParenClose {
					if i == pubParenClose {
						pubParenClose = -1
					}
				} else {
					atItemStart = false
					stmtStart = false
				}
			case "{":
				pushBrace()
				if len(pendingCfgAttrs) > 0 || len(pendingBlockCfg) > 0 {
					var innerCfg []string
					if closeIdx, ok := matchDelim(toks, i, "{", "}"); ok {
						innerCfg = extractLeadingInnerCfgAttrs(toks[i+1 : closeIdx])
					}
					scopes = append(scopes, scopeFrame{
						depth:       depth,
						closeTokIdx: -1,
						inVerus:     inVerus(),
						isItemCtx:   inItemCtx(),
						cfgAttrs:    mergeSortedUnique(pendingCfgAttrs, pendingBlockCfg, innerCfg),
						savedAlias:  cloneStringMap(verusModAliases),
					})
					clearPending()
					pendingBlockCfg = nil
				}
				atItemStart = inItemCtx()
				stmtStart = true
			case "}":
				if len(scopes) > 0 && scopes[len(scopes)-1].closeTokIdx < 0 && depth == scopes[len(scopes)-1].depth {
					top := scopes[len(scopes)-1]
					scopes = scopes[:len(scopes)-1]
					if top.savedAlias != nil {
						verusModAliases = top.savedAlias
					}
				}
				popBrace()
				atItemStart = inItemCtx()
				stmtStart = true
			case ";":
				if hdrPBDepth == 0 {
					atItemStart = inItemCtx()
					stmtStart = true
				}
			default:
				if i <= pubParenClose {
					if i == pubParenClose {
						pubParenClose = -1
					}
				} else {
					atItemStart = false
					stmtStart = false
				}
			}
		} else {
			if (atItemStart || stmtStart) && t.kind == rtIdent && (t.text == "pub" || t.text == "unsafe") {
				if t.text == "pub" && i+1 < len(toks) && toks[i+1].kind == rtPunct && toks[i+1].text == "(" {
					if closeIdx, ok := matchDelim(toks, i+1, "(", ")"); ok {
						pubParenClose = closeIdx
					}
				}
			} else if i > pubParenClose {
				atItemStart = false
				stmtStart = false
			}
		}
		i++
	}

	if len(pf.FileCfgAttrs) > 0 {
		for i := range pf.VerusDecls {
			pf.VerusDecls[i].CfgAttrs = mergeSortedUnique(pf.VerusDecls[i].CfgAttrs, pf.FileCfgAttrs)
		}
		for i := range pf.KaniHarnesses {
			pf.KaniHarnesses[i].CfgAttrs = mergeSortedUnique(pf.KaniHarnesses[i].CfgAttrs, pf.FileCfgAttrs)
		}
		for i := range pf.KaniContracts {
			pf.KaniContracts[i].CfgAttrs = mergeSortedUnique(pf.KaniContracts[i].CfgAttrs, pf.FileCfgAttrs)
		}
		for i := range pf.ModDecls {
			pf.ModDecls[i].CfgAttrs = mergeSortedUnique(pf.ModDecls[i].CfgAttrs, pf.FileCfgAttrs)
		}
		for i := range pf.TrackedItems {
			pf.TrackedItems[i].CfgAttrs = mergeSortedUnique(pf.TrackedItems[i].CfgAttrs, pf.FileCfgAttrs)
		}
	}
	return pf
}

func findPendingCfgItemEnd(toks []rustTok, start int) (int, bool) {
	i := start
	for i < len(toks) && toks[i].kind == rtIdent && (toks[i].text == "pub" || toks[i].text == "unsafe" || toks[i].text == "async" || toks[i].text == "const") {
		i++
		if i < len(toks) && toks[i].kind == rtPunct && toks[i].text == "(" && toks[i-1].text == "pub" {
			if closeIdx, ok := matchDelim(toks, i, "(", ")"); ok {
				i = closeIdx + 1
			} else {
				return -1, false
			}
		}
	}
	if i >= len(toks) || toks[i].kind != rtIdent {
		return -1, false
	}
	switch toks[i].text {
	case "static":
		if semiIdx, ok := findTopLevelSemi(toks, i+1); ok {
			return semiIdx, true
		}
	case "fn":
		pDepth := 0
		bDepth := 0
		aDepth := 0
		for j := i + 1; j < len(toks); j++ {
			if toks[j].kind != rtPunct {
				continue
			}
			switch toks[j].text {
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
				if pDepth == 0 && bDepth == 0 {
					aDepth++
				}
			case ">":
				if pDepth == 0 && bDepth == 0 && aDepth > 0 {
					aDepth--
				}
			case ">>":
				if pDepth == 0 && bDepth == 0 && aDepth > 0 {
					aDepth -= min(aDepth, 2)
				}
			case ";":
				if pDepth == 0 && bDepth == 0 && aDepth == 0 {
					return j, true
				}
			case "{":
				if pDepth == 0 && bDepth == 0 {
					if aDepth > 0 {
						if closeIdx, ok := matchDelim(toks, j, "{", "}"); ok {
							j = closeIdx
							continue
						}
						return -1, false
					}
					if closeIdx, ok := matchDelim(toks, j, "{", "}"); ok {
						return closeIdx, true
					}
					return -1, false
				}
			}
		}
	}
	return -1, false
}

func scanMacroTrustHolesOnly(relPath, macroName string, body []rustTok, macroDepth int, recordHole func(line int, mode Mode, kind, token, detail string)) {
	if len(body) == 0 {
		return
	}
	if macroDepth >= 8 {
		line := body[0].line
		recordHole(line, "", "macro_depth_exceeded", macroName,
			fmt.Sprintf("macro nesting depth exceeded maximum inspection limit inside %s", macroName))
		return
	}
	sub := extractRustProofItems(relPath, body, macroDepth+1)
	for _, h := range sub.TrustHoles {
		recordHole(h.Line, h.Mode, h.Kind, h.Token, h.Detail)
	}
}

func isMacroDollar(tok rustTok) bool {
	return tok.kind == rtPunct && tok.text == "$"
}

func isMacroPathPrefixed(toks []rustTok, idx int) bool {
	return idx > 0 && toks[idx-1].kind == rtPunct && (toks[idx-1].text == "." || toks[idx-1].text == "::")
}

func macroItemPrefixCloses(toks []rustTok) []bool {
	closes := make([]bool, len(toks))
	var bracketStack []bool
	var parenStack []bool
	for i, t := range toks {
		if t.kind != rtPunct {
			continue
		}
		switch t.text {
		case "[":
			isAttr := (i > 0 && toks[i-1].kind == rtPunct && toks[i-1].text == "#") ||
				(i > 1 && toks[i-1].kind == rtPunct && toks[i-1].text == "!" && toks[i-2].kind == rtPunct && toks[i-2].text == "#")
			bracketStack = append(bracketStack, isAttr)
		case "]":
			if len(bracketStack) > 0 {
				closes[i] = bracketStack[len(bracketStack)-1]
				bracketStack = bracketStack[:len(bracketStack)-1]
			}
		case "(":
			isPub := i > 0 && toks[i-1].kind == rtIdent && toks[i-1].text == "pub"
			parenStack = append(parenStack, isPub)
		case ")":
			if len(parenStack) > 0 {
				closes[i] = parenStack[len(parenStack)-1]
				parenStack = parenStack[:len(parenStack)-1]
			}
		}
	}
	return closes
}

func isMacroItemStart(toks []rustTok, idx int, prefixCloses []bool) bool {
	if idx == 0 {
		return true
	}
	prev := toks[idx-1]
	if prev.kind == rtPunct {
		switch prev.text {
		case ";", "{":
			return true
		case "]", ")":
			return idx-1 < len(prefixCloses) && prefixCloses[idx-1]
		}
		// `}` is excluded because separating expression blocks from item blocks without a full Rust grammar
		// causes false positives; Rules 1, 2, 4, 5, and 6 still match unconditionally after `}`, and runtime
		// verus --no-cheating / cargo kani remain enforced.
		return false
	}
	return prev.kind == rtIdent && (prev.text == "pub" || prev.text == "unsafe")
}

func parseMacroMatcherVarKinds(matcher []rustTok) map[string]string {
	varKinds := make(map[string]string)
	for i := 0; i+3 < len(matcher); i++ {
		if !isMacroDollar(matcher[i]) || matcher[i+1].kind != rtIdent ||
			matcher[i+2].kind != rtPunct || matcher[i+2].text != ":" ||
			matcher[i+3].kind != rtIdent {
			continue
		}
		name := matcher[i+1].text
		frag := matcher[i+3].text
		if prev, exists := varKinds[name]; exists {
			if prev == "ident" || prev == "tt" {
				continue
			}
		}
		varKinds[name] = frag
	}
	return varKinds
}

func canBeMacroKeywordOrIdent(varKinds map[string]string, name string) bool {
	frag, ok := varKinds[name]
	if !ok {
		return true
	}
	return frag == "ident" || frag == "tt"
}

func canBeMacroIdentOnly(varKinds map[string]string, name string) bool {
	frag, ok := varKinds[name]
	if !ok {
		return true
	}
	return frag == "ident"
}

func scanMacroRulesMetavarSynthesis(macroName string, body []rustTok, recordHole func(line int, mode Mode, kind, token, detail string)) {
	for i := 0; i < len(body); {
		t := body[i]
		if t.kind == rtPunct && (t.text == "(" || t.text == "[" || t.text == "{") {
			if matchClose, ok := matchDelim(body, i, t.text, closingFor(t.text)); ok {
				if matchClose+2 < len(body) && body[matchClose+1].kind == rtPunct && body[matchClose+1].text == "=>" &&
					body[matchClose+2].kind == rtPunct && (body[matchClose+2].text == "(" || body[matchClose+2].text == "[" || body[matchClose+2].text == "{") {
					openT := body[matchClose+2].text
					if transClose, ok2 := matchDelim(body, matchClose+2, openT, closingFor(openT)); ok2 {
						varKinds := parseMacroMatcherVarKinds(body[i+1 : matchClose])
						scanMacroTranscriberMetavars(macroName, body[matchClose+3:transClose], varKinds, recordHole)
						i = transClose + 1
						if i < len(body) && body[i].kind == rtPunct && body[i].text == ";" {
							i++
						}
						continue
					}
				}
			}
		}
		// Malformed arm fallback: inspect everything after the next `=>` token.
		arrowIdx := -1
		for j := i; j < len(body); j++ {
			if body[j].kind == rtPunct && body[j].text == "=>" {
				arrowIdx = j
				break
			}
		}
		if arrowIdx < 0 {
			return
		}
		scanMacroTranscriberMetavars(macroName, body[arrowIdx+1:], nil, recordHole)
		return
	}
}

func scanMacroTranscriberMetavars(macroName string, body []rustTok, varKinds map[string]string, recordHole func(line int, mode Mode, kind, token, detail string)) {
	seen := make(map[string]bool)
	recordOnce := func(line int, mode Mode, kind, tok, detail string) {
		key := fmt.Sprintf("%d:%s:%s", line, kind, tok)
		if seen[key] {
			return
		}
		seen[key] = true
		recordHole(line, mode, kind, tok, detail)
	}
	prefixCloses := macroItemPrefixCloses(body)
	var parenIsRep []bool
	for i := 0; i < len(body); i++ {
		t := body[i]
		if t.kind == rtPunct && t.text == "(" {
			parenIsRep = append(parenIsRep, i > 0 && isMacroDollar(body[i-1]))
			continue
		}
		if t.kind == rtPunct && t.text == ")" {
			isRepClose := false
			if len(parenIsRep) > 0 {
				isRepClose = parenIsRep[len(parenIsRep)-1]
				parenIsRep = parenIsRep[:len(parenIsRep)-1]
			}
			// Rule 2b: repetition closing `)*`/`)+`/`)+` followed by kani|kanitool and `{` or `;`.
			if isRepClose && i+3 < len(body) &&
				body[i+1].kind == rtPunct && (body[i+1].text == "*" || body[i+1].text == "+" || body[i+1].text == "?") &&
				body[i+2].kind == rtIdent && (body[i+2].text == "kani" || body[i+2].text == "kanitool") &&
				body[i+3].kind == rtPunct && (body[i+3].text == "{" || body[i+3].text == ";") {
				recordOnce(body[i+2].line, ModeVerus, "verus_kani_alias", ")$ "+body[i+2].text,
					fmt.Sprintf("macro_rules! %s synthesizes %s module via metavariable", macroName, body[i+2].text))
			}
			continue
		}

		// Rule 1: `mod $...` (e.g. `mod $n { ... }`, `mod $n;`, `mod $(...)*`).
		if !isMacroPathPrefixed(body, i) && t.kind == rtIdent && t.text == "mod" &&
			i+1 < len(body) && isMacroDollar(body[i+1]) {
			tok := "mod $"
			if i+2 < len(body) && body[i+2].kind == rtIdent {
				tok = "mod $" + body[i+2].text
			}
			recordOnce(t.line, "", "macro_metavar_item", tok,
				fmt.Sprintf("macro_rules! %s synthesizes module declaration via metavariable", macroName))
			continue
		}

		// Rule 2a: `$kw kani|kanitool { ... }` or `;` where kw != crate and kw can match ident/tt.
		if isMacroDollar(t) && i+3 < len(body) &&
			body[i+1].kind == rtIdent && body[i+1].text != "crate" &&
			canBeMacroKeywordOrIdent(varKinds, body[i+1].text) &&
			body[i+2].kind == rtIdent && (body[i+2].text == "kani" || body[i+2].text == "kanitool") &&
			body[i+3].kind == rtPunct && (body[i+3].text == "{" || body[i+3].text == ";") {
			recordOnce(body[i+2].line, ModeVerus, "verus_kani_alias", "$"+body[i+1].text+" "+body[i+2].text,
				fmt.Sprintf("macro_rules! %s synthesizes %s module via metavariable", macroName, body[i+2].text))
			continue
		}

		// Rule 3: two adjacent non-crate metavariables `$id1 $id2` followed by `{` or `;` at an unambiguous item boundary.
		if isMacroDollar(t) && i+4 < len(body) &&
			body[i+1].kind == rtIdent && body[i+1].text != "crate" &&
			isMacroDollar(body[i+2]) &&
			body[i+3].kind == rtIdent && body[i+3].text != "crate" &&
			body[i+4].kind == rtPunct && (body[i+4].text == "{" || body[i+4].text == ";") &&
			isMacroItemStart(body, i, prefixCloses) {
			matched := false
			if body[i+4].text == "{" {
				matched = canBeMacroKeywordOrIdent(varKinds, body[i+1].text) && canBeMacroKeywordOrIdent(varKinds, body[i+3].text)
			} else {
				matched = canBeMacroIdentOnly(varKinds, body[i+1].text) && canBeMacroIdentOnly(varKinds, body[i+3].text)
			}
			if matched {
				recordOnce(t.line, "", "macro_metavar_item", "$"+body[i+1].text+" $"+body[i+3].text,
					fmt.Sprintf("macro_rules! %s synthesizes item declaration via adjacent metavariables", macroName))
				continue
			}
		}

		// Rule 4: `extern crate` with metavariable crate name or alias up to `;`.
		if !isMacroPathPrefixed(body, i) && t.kind == rtIdent && t.text == "extern" &&
			i+1 < len(body) && body[i+1].kind == rtIdent && body[i+1].text == "crate" {
			semiIdx, hasSemi := findTopLevelSemi(body, i+2)
			end := semiIdx
			if !hasSemi {
				end = len(body)
			}
			if i+2 < end && isMacroDollar(body[i+2]) {
				recordOnce(t.line, "", "macro_metavar_item", "extern crate $",
					fmt.Sprintf("macro_rules! %s synthesizes extern crate via metavariable", macroName))
			}
			for j := i + 2; j < end; j++ {
				if body[j].kind == rtIdent && body[j].text == "as" && j+1 < end && isMacroDollar(body[j+1]) {
					recordOnce(body[j].line, "", "macro_metavar_item", "extern crate as $",
						fmt.Sprintf("macro_rules! %s synthesizes extern crate alias via metavariable", macroName))
				}
			}
			if hasSemi {
				i = end
			} else {
				i = end - 1
			}
			continue
		}

		// Rule 5: `use` tree metavariable synthesis (skips precise-capture `use<...>` bounds;
		// allows `$crate::...` and `foo::$name` followed by `::`, `;`, `,`, or `}`).
		if !isMacroPathPrefixed(body, i) && t.kind == rtIdent && t.text == "use" &&
			(i+1 >= len(body) || body[i+1].kind != rtPunct || body[i+1].text != "<") {
			semiIdx, hasSemi := findTopLevelSemi(body, i+1)
			end := semiIdx
			if !hasSemi {
				end = len(body)
			}
			for j := i + 1; j < end; j++ {
				if body[j].kind == rtIdent && body[j].text == "as" && j+1 < end && isMacroDollar(body[j+1]) {
					recordOnce(body[j].line, "", "macro_metavar_item", "use as $",
						fmt.Sprintf("macro_rules! %s synthesizes use alias via metavariable", macroName))
					continue
				}
				if !isMacroDollar(body[j]) {
					continue
				}
				if j+1 < end && body[j+1].kind == rtPunct && body[j+1].text == "(" {
					recordOnce(body[j].line, "", "macro_metavar_item", "use $(",
						fmt.Sprintf("macro_rules! %s synthesizes use tree via repetition", macroName))
					continue
				}
				if j+1 < end && body[j+1].kind == rtIdent {
					if body[j+1].text == "crate" {
						continue
					}
					nextIdx := j + 2
					if nextIdx == end && hasSemi {
						continue
					}
					if nextIdx < end && body[nextIdx].kind == rtPunct {
						nt := body[nextIdx].text
						if nt == "::" || nt == ";" || nt == "," || nt == "}" {
							continue
						}
					}
					recordOnce(body[j].line, "", "macro_metavar_item", "use $"+body[j+1].text,
						fmt.Sprintf("macro_rules! %s synthesizes use tree via metavariable", macroName))
				}
			}
			if hasSemi {
				i = end
			} else {
				i = end - 1
			}
			continue
		}

		// Rule 6: `macro_rules! $...`.
		if !isMacroPathPrefixed(body, i) && t.kind == rtIdent && t.text == "macro_rules" &&
			i+2 < len(body) && body[i+1].kind == rtPunct && body[i+1].text == "!" &&
			isMacroDollar(body[i+2]) {
			recordOnce(t.line, "", "macro_metavar_item", "macro_rules! $",
				fmt.Sprintf("macro_rules! %s synthesizes macro_rules! definition via metavariable", macroName))
		}
	}
}

func scanMacroBody(relPath, macroName string, line int, body []rustTok, macroDepth int, recordHole func(line int, mode Mode, kind, token, detail string)) {
	if len(body) == 0 {
		return
	}
	if macroDepth >= 8 {
		recordHole(line, "", "macro_depth_exceeded", macroName+"!",
			fmt.Sprintf("macro nesting depth exceeded maximum inspection limit inside %s!", macroName))
		return
	}
	sub := extractRustProofItems(relPath, body, macroDepth+1)
	seenVerusAlias := make(map[string]bool)
	for _, h := range sub.TrustHoles {
		if h.Kind == "verus_kani_alias" {
			seenVerusAlias[fmt.Sprintf("%d:%s", h.Line, h.Token)] = true
		}
		recordHole(h.Line, h.Mode, h.Kind, h.Token, h.Detail)
	}
	recordedAnyMod := len(sub.ModDecls) > 0
	if recordedAnyMod {
		recordHole(line, "", "macro_hidden_item", macroName+"!",
			fmt.Sprintf("non-verus macro %s! contains module link mod %s;", macroName, sub.ModDecls[0].Name))
	}
	recordedKaniAttr := len(sub.KaniHarnesses) > 0
	if recordedKaniAttr {
		recordHole(line, ModeKani, "macro_hidden_item", macroName+"!",
			fmt.Sprintf("non-verus macro %s! contains Kani harness %s", macroName, sub.KaniHarnesses[0].Name))
	}
	recordedVerusFn := false
	for _, vd := range sub.VerusDecls {
		if vd.Kind == VerusProofFn || vd.Kind == VerusSpecFn {
			recordedVerusFn = true
			recordHole(line, ModeVerus, "macro_hidden_item", macroName+"!",
				fmt.Sprintf("non-verus macro %s! contains Verus %s %s", macroName, vd.Kind, vd.Name))
			break
		}
	}
	// Also detect hidden items at ANY token position (e.g. `wrap!{ @x proof fn p()... }`
	// or `wrap!{ (#[kani::proof] fn h(){}) }`).
	for i := 0; i < len(body); i++ {
		if body[i].kind == rtIdent && body[i].text == "mod" &&
			i+2 < len(body) && body[i+1].kind == rtIdent &&
			body[i+2].kind == rtPunct && (body[i+2].text == ";" || body[i+2].text == "{") {
			if body[i+1].text == "kani" || body[i+1].text == "kanitool" {
				tok := "mod " + body[i+1].text
				key := fmt.Sprintf("%d:%s", body[i].line, tok)
				if !seenVerusAlias[key] {
					seenVerusAlias[key] = true
					recordHole(body[i].line, ModeVerus, "verus_kani_alias", tok,
						fmt.Sprintf("non-verus macro %s! contains forbidden Verus module shadowing %s", macroName, body[i+1].text))
				}
			}
			if !recordedAnyMod && body[i+2].text == ";" {
				recordedAnyMod = true
				recordHole(body[i].line, "", "macro_hidden_item", macroName+"!",
					fmt.Sprintf("non-verus macro %s! contains module link mod %s;", macroName, body[i+1].text))
			}
		}
		if !recordedVerusFn && body[i].kind == rtIdent && (body[i].text == "proof" || body[i].text == "spec") {
			if i+1 < len(body) && body[i+1].kind == rtIdent && body[i+1].text == "fn" {
				recordedVerusFn = true
				recordHole(body[i].line, ModeVerus, "macro_hidden_item", macroName+"!",
					fmt.Sprintf("non-verus macro %s! contains Verus %s fn", macroName, body[i].text))
			} else if body[i].text == "spec" && i+4 < len(body) &&
				body[i+1].text == "(" && body[i+2].text == "checked" && body[i+3].text == ")" && body[i+4].text == "fn" {
				recordedVerusFn = true
				recordHole(body[i].line, ModeVerus, "macro_hidden_item", macroName+"!",
					fmt.Sprintf("non-verus macro %s! contains Verus spec(checked) fn", macroName))
			}
		}
		if !recordedKaniAttr && body[i].kind == rtPunct && body[i].text == "#" && i+1 < len(body) && body[i+1].kind == rtPunct && body[i+1].text == "[" {
			if closeIdx, ok := matchDelim(body, i+1, "[", "]"); ok {
				for _, a := range parseAttributeItems(body[i+2:closeIdx], body[i].line, false, false) {
					ap := normalizeKaniAttrPath(a.path)
					if ap == "kani::proof" || ap == "kani::proof_for_contract" {
						recordedKaniAttr = true
						recordHole(a.line, ModeKani, "macro_hidden_item", macroName+"!",
							fmt.Sprintf("non-verus macro %s! contains #[%s]", macroName, ap))
						break
					}
				}
			}
		}
	}
}

func extractLeadingInnerCfgAttrs(bodyToks []rustTok) []string {
	var out []string
	for i := 0; i < len(bodyToks); {
		if bodyToks[i].kind != rtPunct || bodyToks[i].text != "#" ||
			i+2 >= len(bodyToks) || bodyToks[i+1].kind != rtPunct || bodyToks[i+1].text != "!" ||
			bodyToks[i+2].kind != rtPunct || bodyToks[i+2].text != "[" {
			break
		}
		closeIdx, ok := matchDelim(bodyToks, i+2, "[", "]")
		if !ok {
			break
		}
		out = append(out, extractCfgAttrs(bodyToks[i+3:closeIdx])...)
		i = closeIdx + 1
	}
	return mergeSortedUnique(out)
}

func matchAngleDelim(toks []rustTok, openIdx int) (int, bool) {
	depth := 0
	for i := openIdx; i < len(toks); i++ {
		if toks[i].kind != rtPunct {
			continue
		}
		switch toks[i].text {
		case "<":
			depth++
		case ">":
			depth--
			if depth == 0 {
				return i, true
			}
		case ";", "{", "}":
			return -1, false
		}
	}
	return -1, false
}

func findTopLevelSemi(toks []rustTok, start int) (int, bool) {
	depth := 0
	for i := start; i < len(toks); i++ {
		if toks[i].kind != rtPunct {
			continue
		}
		switch toks[i].text {
		case "{", "(", "[":
			depth++
		case "}", ")", "]":
			if depth == 0 {
				return -1, false
			}
			depth--
		case ";":
			if depth == 0 {
				return i, true
			}
		}
	}
	return -1, false
}

func isVerusTrustedPrefix(p string) bool {
	return p == "vstd" || p == "builtin" || p == "verus_builtin" ||
		strings.HasPrefix(p, "vstd::") ||
		strings.HasPrefix(p, "builtin::") ||
		strings.HasPrefix(p, "verus_builtin::")
}

func isKaniPrefix(p string) bool {
	stripped := stripRustPathRoots(p)
	for _, seg := range strings.Split(stripped, "::") {
		if seg == "kani" || seg == "kanitool" {
			return true
		}
	}
	return false
}

func isExternalKaniCall(qPath string) bool {
	p := strings.TrimPrefix(qPath, "::")
	return strings.HasPrefix(p, "kani::") || strings.HasPrefix(p, "kanitool::")
}

func inspectUseTree(toks []rustTok, prefix string, depth int, verusModAliases map[string]string, recordHole func(line int, mode Mode, kind, token, detail string)) {
	if len(toks) == 0 {
		return
	}
	if depth > 64 {
		recordHole(toks[0].line, "", "use_tree_depth_exceeded", "use",
			"use tree nesting exceeded maximum depth")
		return
	}
	for _, seg := range splitTopLevelCommas(toks) {
		i := 0
		if i < len(seg) && seg[i].kind == rtPunct && seg[i].text == "::" {
			i++
		}
		var pathParts []string
		if prefix != "" {
			pathParts = append(pathParts, prefix)
		}
		for i < len(seg) {
			if seg[i].kind == rtPunct && seg[i].text == "{" {
				closeIdx, ok := matchDelim(seg, i, "{", "}")
				if !ok {
					break
				}
				inspectUseTree(seg[i+1:closeIdx], strings.Join(pathParts, "::"), depth+1, verusModAliases, recordHole)
				break
			}
			if seg[i].kind == rtPunct && seg[i].text == "*" {
				joined := strings.Join(pathParts, "::")
				if isKaniPrefix(joined) {
					recordHole(seg[i].line, ModeKani, "forbidden_import", "use "+joined+"::*",
						fmt.Sprintf("forbidden Kani glob import %s::*", joined))
				}
				break
			}
			if seg[i].kind != rtIdent {
				break
			}
			ident := seg[i]
			i++
			// Expand previously recorded Verus module alias prefixes (e.g. `use vstd::pervasive as p; use p::assume;`).
			expandedAlias := ""
			if len(pathParts) == 0 {
				if expanded, ok := verusModAliases[ident.text]; ok {
					if i < len(seg) && seg[i].kind == rtPunct && seg[i].text == "::" {
						pathParts = append(pathParts, expanded)
						i++ // skip '::'
						continue
					}
					expandedAlias = expanded
				}
			}
			if expandedAlias == "" && i < len(seg) && seg[i].kind == rtPunct && seg[i].text == "::" {
				pathParts = append(pathParts, ident.text)
				i++ // skip '::'
				continue
			}
			// Leaf imported item (possibly followed by `as <alias>`).
			sym := ident.text
			fullPath := ident.text
			if expandedAlias != "" {
				fullPath = expandedAlias
				sym = lastPathSegment(expandedAlias)
			} else if len(pathParts) > 0 {
				fullPath = strings.Join(pathParts, "::") + "::" + ident.text
			}
			alias := sym
			hasAlias := false
			if i+1 < len(seg) && seg[i].kind == rtIdent && seg[i].text == "as" && seg[i+1].kind == rtIdent {
				alias = seg[i+1].text
				hasAlias = true
			}
			if sym == "self" && len(pathParts) > 0 {
				fullPath = strings.Join(pathParts, "::")
				sym = lastPathSegment(fullPath)
				if !hasAlias {
					alias = sym
				}
			}
			normFull := stripRustPathRoots(fullPath)
			if isVerusTrustedPrefix(normFull) && alias != "_" {
				verusModAliases[alias] = normFull
			}
			if hasAlias && shadowedMacroNames[alias] {
				recordHole(ident.line, "", "macro_shadow", "use "+fullPath+" as "+alias,
					fmt.Sprintf("forbidden import alias shadowing %s!", alias))
			}
			if hasAlias && (alias == "kani" || alias == "kanitool") {
				recordHole(ident.line, ModeVerus, "verus_kani_alias", "use "+fullPath+" as "+alias,
					fmt.Sprintf("forbidden Verus import alias shadowing %s via use %s as %s", alias, fullPath, alias))
			}
			lastSeg := lastPathSegment(normFull)
			if hasAlias && (lastSeg == "kani" || lastSeg == "kanitool") {
				recordHole(ident.line, ModeKani, "forbidden_import", "use "+fullPath+" as "+alias,
					fmt.Sprintf("forbidden Kani module alias %s as %s", fullPath, alias))
			}
			if forbiddenVerusImports[sym] {
				recordHole(ident.line, ModeVerus, "forbidden_import", "use "+fullPath,
					fmt.Sprintf("forbidden Verus trust-hole import %s", fullPath))
			}
			if forbiddenKaniImports[sym] || (isKaniPrefix(normFull) && forbiddenKaniAttrImports[sym]) {
				recordHole(ident.line, ModeKani, "forbidden_import", "use "+fullPath,
					fmt.Sprintf("forbidden Kani stub/attribute import %s", fullPath))
			}
			break
		}
	}
}

type parsedConstOrType struct {
	line      int
	kind      string
	name      string
	signature string
}

func tryParseConstOrType(toks []rustTok, start int) (item parsedConstOrType, semiIdx int, eqIdx int, ok bool) {
	i := start
	if i < len(toks) && toks[i].kind == rtIdent && toks[i].text == "pub" {
		i++
		if i < len(toks) && toks[i].kind == rtPunct && toks[i].text == "(" {
			if closeIdx, mOk := matchDelim(toks, i, "(", ")"); mOk {
				i = closeIdx + 1
			} else {
				return parsedConstOrType{}, start, -1, false
			}
		}
	}
	if i >= len(toks) || toks[i].kind != rtIdent || (toks[i].text != "const" && toks[i].text != "type") {
		return parsedConstOrType{}, start, -1, false
	}
	kind := toks[i].text
	line := toks[i].line
	if i+1 >= len(toks) || toks[i+1].kind != rtIdent {
		return parsedConstOrType{}, start, -1, false
	}
	name := toks[i+1].text
	if kind == "const" && (name == "fn" || name == "unsafe" || name == "async" || name == "extern") {
		return parsedConstOrType{}, start, -1, false
	}
	if i+2 >= len(toks) {
		return parsedConstOrType{}, start, -1, false
	}
	next := toks[i+2]
	if kind == "const" {
		if next.kind != rtPunct || (next.text != ":" && next.text != "=") {
			return parsedConstOrType{}, start, -1, false
		}
	} else {
		validAfterType := (next.kind == rtPunct && (next.text == "<" || next.text == ":" || next.text == "=" || next.text == ";")) ||
			(next.kind == rtIdent && next.text == "where")
		if !validAfterType {
			return parsedConstOrType{}, start, -1, false
		}
	}
	semi, found := findTopLevelSemi(toks, i+2)
	if !found {
		return parsedConstOrType{}, start, -1, false
	}
	eq := -1
	if kind == "const" {
		d := 0
		for j := i + 2; j < semi; j++ {
			if toks[j].kind == rtPunct {
				switch toks[j].text {
				case "(", "[", "{":
					d++
				case ")", "]", "}":
					if d > 0 {
						d--
					}
				case "=":
					if d == 0 {
						eq = j
					}
				}
			}
			if eq >= 0 {
				break
			}
		}
	}
	return parsedConstOrType{
		line:      line,
		kind:      kind,
		name:      name,
		signature: normToks(toks[start:semi]),
	}, semi, eq, true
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
	// Skip optional turbofish `::<...>` before checking for `(`.
	if i+1 < len(toks) && toks[i].kind == rtPunct && toks[i].text == "::" &&
		toks[i+1].kind == rtPunct && toks[i+1].text == "<" {
		if closeAngle, matched := matchAngleDelim(toks, i+1); matched {
			i = closeAngle + 1
		}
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
	line              int
	name              string
	modifiers         []string
	verusKind         VerusDeclKind
	explicitVerus     bool
	specChecked       bool
	hasVerusSpecAttr  bool
	isKaniProof       bool
	isContractHarness bool
	contractTarget    string
	hasKaniContract   bool
	signature         string
	requires          []string
	ensures           []string
	ensuresToks       [][]rustTok
	invariants        []string
	recommends        []string
	decreases         []string
	returns           []string
	verusSpecAttrs    []string
	kaniRequires      []string
	kaniEnsures       []string
	kaniModifies      []string
	kaniRecursion     bool
	hasUnwind         bool
	unwindVal         int
	unwindNum         bool
	unwindRaw         string
	shouldPanic       bool
	shouldPanicRaw    string
	bodyOpen          int
	bodyClose         int
	nextIdx           int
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
			if i+4 < len(toks) && toks[i+1].kind == rtPunct && toks[i+1].text == "(" &&
				toks[i+2].kind == rtIdent && toks[i+2].text == "checked" &&
				toks[i+3].kind == rtPunct && toks[i+3].text == ")" &&
				toks[i+4].kind == rtIdent && toks[i+4].text == "fn" {
				spec.explicitVerus = true
				spec.specChecked = true
				spec.verusKind = VerusSpecFn
				i += 4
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
		if pDepth == 0 && bDepth == 0 && aDepth == 0 {
			if t.kind == rtPunct && (t.text == "{" || t.text == ";") {
				break
			}
			if t.kind == rtIdent && verusClauseKeywords[t.text] {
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
			case "{":
				if pDepth == 0 && bDepth == 0 && aDepth > 0 {
					if closeIdx, ok := matchDelim(toks, sigEnd, "{", "}"); ok {
						sigEnd = closeIdx + 1
						continue
					}
				}
			case "<":
				if pDepth == 0 && bDepth == 0 {
					aDepth++
				}
			case ">":
				if pDepth == 0 && bDepth == 0 && aDepth > 0 {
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
			if spec.specChecked {
				sigParts = append(sigParts, "spec(checked)")
			} else {
				sigParts = append(sigParts, "spec")
			}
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

	// Parse attached Kani and Verus contract attributes.
	for _, a := range attrs {
		aPath := normalizeKaniAttrPath(a.path)
		if aPath == "verus_spec" || strings.HasSuffix(aPath, "::verus_spec") {
			spec.hasVerusSpecAttr = true
			if a.hasArgs {
				spec.verusSpecAttrs = append(spec.verusSpecAttrs, normToks(a.args))
			} else {
				spec.verusSpecAttrs = append(spec.verusSpecAttrs, "")
			}
			continue
		}
		switch aPath {
		case "kani::proof":
			spec.isKaniProof = true
		case "kani::proof_for_contract":
			spec.isKaniProof = true
			spec.isContractHarness = true
			if a.hasArgs {
				spec.contractTarget = normToks(a.args)
			}
		case "kani::requires":
			spec.hasKaniContract = true
			if a.hasArgs {
				spec.kaniRequires = append(spec.kaniRequires, normToks(a.args))
			}
		case "kani::ensures":
			spec.hasKaniContract = true
			if a.hasArgs {
				spec.kaniEnsures = append(spec.kaniEnsures, normToks(a.args))
			}
		case "kani::modifies":
			spec.hasKaniContract = true
			if a.hasArgs {
				spec.kaniModifies = append(spec.kaniModifies, normToks(a.args))
			}
		case "kani::recursion":
			spec.hasKaniContract = true
			spec.kaniRecursion = true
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
			cEnd := scanVerusClauseEnd(toks, clauseStart, kw)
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
				case "returns":
					spec.returns = append(spec.returns, norm)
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
	switch {
	case toks[cur].kind == rtPunct && toks[cur].text == "{":
		closeIdx, ok := matchDelim(toks, cur, "{", "}")
		if !ok {
			return parsedFnSpec{}, false
		}
		spec.bodyOpen = cur
		spec.bodyClose = closeIdx
		spec.nextIdx = closeIdx + 1
	case toks[cur].kind == rtPunct && toks[cur].text == ";":
		spec.nextIdx = cur + 1
	default:
		return parsedFnSpec{}, false
	}

	if !spec.isKaniProof && !spec.hasKaniContract && !spec.explicitVerus && !spec.hasVerusSpecAttr && !inVerus {
		return parsedFnSpec{}, false
	}
	return spec, true
}

func isVerusClauseExprContToken(tok rustTok) bool {
	if tok.kind == rtPunct {
		switch tok.text {
		case ",", "==", "!=", "&&", "||", "&", "==>", "<==", "<==>", "+", "-", "*", "/", "%", "<", "<=", ">", ">=", ".", "?", ":", "|":
			return true
		}
	}
	return tok.kind == rtIdent && (verusClauseKeywords[tok.text] || tok.text == "else" || tok.text == "as")
}

func isVerusBinaryOpToken(tok rustTok) bool {
	if tok.kind != rtPunct {
		return false
	}
	switch tok.text {
	case "==", "!=", "&&", "||", "&", "==>", "<==", "<==>", "+", "-", "*", "/", "%", "<", "<=", ">", ">=", ".", "?":
		return true
	default:
		return false
	}
}

// scanVerusClauseEnd scans a Verus contract clause starting at clauseStart, keeping
// nested `match { ... }`, `if ... { ... } (else ... { ... })` (including `if { cond } { body }`),
// and `{ ... }` block expressions (including `&&& { ... }`) inside the clause while
// stopping before the enclosing function or loop body `{` (and `no_unwind { body }`).
func scanVerusClauseEnd(toks []rustTok, clauseStart int, kw string) int {
	type blockKind int
	const (
		bkIfCond blockKind = iota
		bkIfElse
		bkMatch
	)
	var stack []blockKind
	cEnd := clauseStart
	d := 0
	for cEnd < len(toks) {
		ct := toks[cEnd]
		if d == 0 {
			if ct.kind == rtPunct && ct.text == ";" {
				break
			}
			if ct.kind == rtIdent && verusClauseKeywords[ct.text] {
				break
			}
			if ct.kind == rtIdent && ct.text == "match" {
				stack = append(stack, bkMatch)
				cEnd++
				continue
			}
			if ct.kind == rtIdent && ct.text == "if" {
				stack = append(stack, bkIfCond)
				cEnd++
				continue
			}
			if ct.kind == rtIdent && ct.text == "else" {
				if cEnd+1 < len(toks) && toks[cEnd+1].kind == rtIdent && toks[cEnd+1].text == "if" {
					cEnd++
					continue
				}
				stack = append(stack, bkIfElse)
				cEnd++
				continue
			}
			if ct.kind == rtPunct && ct.text == "{" {
				if len(stack) > 0 {
					if closeIdx, ok := matchDelim(toks, cEnd, "{", "}"); ok {
						top := stack[len(stack)-1]
						if top == bkIfCond && closeIdx+1 < len(toks) {
							nxt := toks[closeIdx+1]
							if (nxt.kind == rtPunct && nxt.text == "{") || isVerusBinaryOpToken(nxt) {
								// Condition block expression (e.g. `if { cond } { then }`), not the then-branch.
								cEnd = closeIdx + 1
								continue
							}
						}
						stack = stack[:len(stack)-1]
						cEnd = closeIdx + 1
						continue
					}
					break
				}
				isExprStart := cEnd == clauseStart && kw != "no_unwind"
				if !isExprStart {
					prev := toks[cEnd-1]
					if prev.kind == rtPunct {
						switch prev.text {
						case "==", "!=", "&&", "||", "&", "==>", "<==", "<==>", "+", "-", "*", "/", "%", "<", "<=", ">", ">=", "!", "=>", "=", "|":
							isExprStart = true
						case ",":
							if closeIdx, ok := matchDelim(toks, cEnd, "{", "}"); ok && closeIdx+1 < len(toks) {
								nxt := toks[closeIdx+1]
								if isVerusClauseExprContToken(nxt) || (nxt.kind == rtPunct && nxt.text == "{") {
									isExprStart = true
								}
							}
						}
					}
				}
				if isExprStart {
					if closeIdx, ok := matchDelim(toks, cEnd, "{", "}"); ok {
						cEnd = closeIdx + 1
						continue
					}
				}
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
	return cEnd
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
				cEnd := scanVerusClauseEnd(body, cStart, "invariant")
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
		return len(f.KaniHarnesses) > 0 || len(f.KaniContracts) > 0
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
	return len(d.Requires) > 0 || len(d.Ensures) > 0 || len(d.Invariants) > 0 || len(d.Returns) > 0 || len(d.VerusSpecAttrs) > 0
}

// CompareSpecs checks baseFiles vs headFiles for deleted or unlinked tracked .rs spec files,
// cfg/cfg_attr modifications, deleted/modified const/type items in tracked files,
// deleted/modified Verus spec/proof signatures and requires/ensures/invariant/returns/verus_spec clauses,
// and deleted/modified Kani harness signatures, bodies, contracts, assertions, lowered unwind,
// or newly added #[kani::should_panic].
func CompareSpecs(mode Mode, baseFiles, headFiles []ParsedFile) []DriftViolation {
	return compareSpecsWithOptions(mode, baseFiles, headFiles, nil, false, nil, nil)
}

func compareSpecsWithOptions(mode Mode, baseFiles, headFiles []ParsedFile, entries []string, standaloneKani bool, baseCargoRoots, headCargoRoots map[string]bool) []DriftViolation {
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

	violations = append(violations, compareModuleReachabilityAndCfg(mode, sortedBase, headFiles, entries, standaloneKani, baseCargoRoots, headCargoRoots)...)

	for _, bf := range sortedBase {
		if !isTrackedSpecFile(bf, mode) {
			continue
		}
		hf, exists := headByPath[bf.RelPath]
		if !exists {
			continue
		}
		violations = append(violations, compareTrackedItems(bf, hf)...)
	}

	if mode == ModeVerus {
		violations = append(violations, compareVerusDecls(sortedBase, headFiles)...)
	} else {
		violations = append(violations, compareKaniHarnesses(sortedBase, headFiles)...)
		violations = append(violations, compareKaniContracts(sortedBase, headFiles)...)
	}
	return violations
}

func cleanCrateJoin(baseDir, rel string) (string, bool) {
	if strings.ContainsRune(rel, 0) || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") {
		return "", false
	}
	joined := path.Clean(path.Join(baseDir, rel))
	if joined == "." || joined == ".." || strings.HasPrefix(joined, "../") || strings.HasPrefix(joined, "/") {
		return "", false
	}
	return joined, true
}

func isAlwaysFalseCfgExpr(expr string) bool {
	s := strings.TrimSpace(expr)
	switch s {
	case "false", "any ( )", "any()", "not ( true )", "not(true)", "not ( all ( ) )", "not(all())":
		return true
	}
	if strings.HasPrefix(s, "all (") && strings.HasSuffix(s, ")") {
		inner := strings.TrimSpace(s[len("all (") : len(s)-1])
		for _, part := range splitCfgTopLevelCommas(inner) {
			if isAlwaysFalseCfgExpr(part) {
				return true
			}
		}
	}
	if strings.HasPrefix(s, "any (") && strings.HasSuffix(s, ")") {
		inner := strings.TrimSpace(s[len("any (") : len(s)-1])
		if inner == "" {
			return true
		}
		allFalse := true
		for _, part := range splitCfgTopLevelCommas(inner) {
			if !isAlwaysFalseCfgExpr(part) {
				allFalse = false
				break
			}
		}
		return allFalse
	}
	return false
}

func splitCfgTopLevelCommas(s string) []string {
	var parts []string
	start := 0
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	parts = append(parts, strings.TrimSpace(s[start:]))
	return parts
}

func isAlwaysFalseCfg(cfgAttrs []string) bool {
	for _, c := range cfgAttrs {
		if strings.HasPrefix(c, "cfg(") && strings.HasSuffix(c, ")") {
			if isAlwaysFalseCfgExpr(c[len("cfg(") : len(c)-1]) {
				return true
			}
		}
	}
	return false
}

type modTarget struct {
	file          string
	loadedViaPath bool
}

func resolveModDeclTargets(m ModDecl, fileSet map[string]ParsedFile, fileActsLikeModRS bool) []modTarget {
	// Per rustc:
	// - Files acting like mod.rs (crate roots, mod.rs, or loaded via #[path]) resolve children as siblings in path.Dir(m.File).
	// - Non-mod.rs files resolve explicit/conditional `#[path]` directly inside the file (Scope == ""),
	//   or when the outermost inline `mod` carries `#[path]` (InlinePathRoot == true), relative to
	//   path.Dir(m.File). Inline `mod inline { #[path = "other.rs"] mod inner; }` and default
	//   `mod <name>;` lookups resolve relative to `<stem>/`.
	explicitBaseDir := path.Dir(m.File)
	if !fileActsLikeModRS && !m.InlinePathRoot && m.Scope != "" {
		explicitBaseDir = strings.TrimSuffix(m.File, ".rs")
	}
	defaultBaseDir := path.Dir(m.File)
	if !fileActsLikeModRS && !m.InlinePathRoot {
		defaultBaseDir = strings.TrimSuffix(m.File, ".rs")
	}
	if m.Scope != "" {
		joinedExplicit, okE := cleanCrateJoin(explicitBaseDir, m.Scope)
		joinedDefault, okD := cleanCrateJoin(defaultBaseDir, m.Scope)
		if !okE && !okD {
			return nil
		}
		if okE {
			explicitBaseDir = joinedExplicit
		} else {
			explicitBaseDir = ""
		}
		if okD {
			defaultBaseDir = joinedDefault
		} else {
			defaultBaseDir = ""
		}
	}
	var out []modTarget
	addIfExists := func(target string, viaPath bool) {
		if _, exists := fileSet[target]; !exists {
			return
		}
		for i := range out {
			if out[i].file == target && out[i].loadedViaPath == viaPath {
				return
			}
		}
		out = append(out, modTarget{file: target, loadedViaPath: viaPath})
	}
	if explicitBaseDir != "" {
		if m.PathAttr != "" {
			if target, ok := cleanCrateJoin(explicitBaseDir, m.PathAttr); ok {
				addIfExists(target, true)
			}
		}
		for _, cp := range m.CondPathAttrs {
			if target, ok := cleanCrateJoin(explicitBaseDir, cp); ok {
				addIfExists(target, true)
			}
		}
	}
	if m.PathAttr == "" && defaultBaseDir != "" {
		if c1, ok := cleanCrateJoin(defaultBaseDir, m.Name+".rs"); ok {
			if _, exists := fileSet[c1]; exists {
				addIfExists(c1, false)
				return out
			}
		}
		if c2, ok := cleanCrateJoin(defaultBaseDir, m.Name+"/mod.rs"); ok {
			addIfExists(c2, false)
		}
	}
	return out
}

func isCargoTargetRoot(rel string) bool {
	if rel == "src/lib.rs" || rel == "src/main.rs" || rel == "lib.rs" || rel == "main.rs" {
		return true
	}
	if strings.HasPrefix(rel, "src/bin/") {
		rest := strings.TrimPrefix(rel, "src/bin/")
		return (!strings.Contains(rest, "/") && strings.HasSuffix(rest, ".rs")) ||
			(strings.Count(rest, "/") == 1 && strings.HasSuffix(rest, "/main.rs"))
	}
	if strings.HasPrefix(rel, "tests/") {
		rest := strings.TrimPrefix(rel, "tests/")
		return (!strings.Contains(rest, "/") && strings.HasSuffix(rest, ".rs")) ||
			(strings.Count(rest, "/") == 1 && strings.HasSuffix(rest, "/main.rs"))
	}
	return false
}

func fileActsLikeModRS(rel string, isRoot bool, loadedViaPath bool) bool {
	return isRoot || loadedViaPath || rel == "lib.rs" || rel == "main.rs" || rel == "src/lib.rs" ||
		rel == "src/main.rs" || rel == "mod.rs" || strings.HasSuffix(rel, "/mod.rs")
}

func crateEntryFiles(mode Mode, files []ParsedFile, entries []string, standaloneKani bool, cargoRoots map[string]bool) []string {
	fileSet := make(map[string]bool, len(files))
	for _, f := range files {
		fileSet[f.RelPath] = true
	}
	if mode == ModeVerus {
		if len(entries) > 0 {
			var out []string
			for _, e := range entries {
				if fileSet[e] {
					out = append(out, e)
				}
			}
			sort.Strings(out)
			return out
		}
		if len(files) == 1 {
			return []string{files[0].RelPath}
		}
		// Match planInvocations: Verus verifies only the first matching crate entry root.
		for _, cand := range []string{"src/lib.rs", "src/main.rs", "lib.rs", "main.rs"} {
			if fileSet[cand] {
				return []string{cand}
			}
		}
		return nil
	}
	if standaloneKani {
		out := make([]string, 0, len(files))
		for _, f := range files {
			out = append(out, f.RelPath)
		}
		sort.Strings(out)
		return out
	}
	if len(files) == 1 {
		return []string{files[0].RelPath}
	}
	var out []string
	if len(cargoRoots) > 0 {
		for r := range cargoRoots {
			if fileSet[r] {
				out = append(out, r)
			}
		}
		sort.Strings(out)
		return out
	}
	for _, f := range files {
		if isCargoTargetRoot(f.RelPath) {
			out = append(out, f.RelPath)
		}
	}
	sort.Strings(out)
	return out
}

const maxModGraphNodes = 4096

func computeCargoKaniLogicalModPaths(files []ParsedFile, cargoRoots map[string]bool) (map[string][]string, error) {
	fileByPath := make(map[string]ParsedFile, len(files))
	var roots []string
	for _, f := range files {
		fileByPath[f.RelPath] = f
		isRoot := isCargoTargetRoot(f.RelPath)
		if len(cargoRoots) > 0 {
			isRoot = cargoRoots[f.RelPath]
		}
		if isRoot {
			roots = append(roots, f.RelPath)
		}
	}
	sort.Strings(roots)

	encodeAncestors := func(anc []string) string {
		cp := slices.Clone(anc)
		sort.Strings(cp)
		var b strings.Builder
		for _, s := range cp {
			fmt.Fprintf(&b, "%d:%s;", len(s), s)
		}
		return b.String()
	}
	type travKey struct {
		file         string
		modPath      string
		actsModRS    bool
		ancestorsKey string
	}
	type travNode struct {
		file      string
		modPath   string
		actsModRS bool
		ancestors []string
	}
	visited := make(map[travKey]bool, len(roots))
	modPathsByFile := make(map[string][]string, len(roots))
	recordModPath := func(file, modPath string) {
		if !slices.Contains(modPathsByFile[file], modPath) {
			modPathsByFile[file] = append(modPathsByFile[file], modPath)
		}
	}
	queue := make([]travNode, 0, len(roots))
	for _, r := range roots {
		anc := []string{r}
		k := travKey{file: r, modPath: "", actsModRS: true, ancestorsKey: encodeAncestors(anc)}
		if !visited[k] {
			if len(visited) >= maxModGraphNodes {
				return nil, fmt.Errorf("module graph traversal exceeded %d nodes", maxModGraphNodes)
			}
			visited[k] = true
			queue = append(queue, travNode{file: r, modPath: "", actsModRS: true, ancestors: anc})
		}
		recordModPath(r, "")
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		pf := fileByPath[cur.file]
		for _, md := range pf.ModDecls {
			if isAlwaysFalseCfg(md.CfgAttrs) {
				continue
			}
			for _, mt := range resolveModDeclTargets(md, fileByPath, cur.actsModRS) {
				if slices.Contains(cur.ancestors, mt.file) {
					continue
				}
				var parts []string
				if cur.modPath != "" {
					parts = append(parts, cur.modPath)
				}
				if md.LogicalScope != "" {
					parts = append(parts, strings.ReplaceAll(md.LogicalScope, "/", "::"))
				}
				parts = append(parts, md.Name)
				childMod := strings.Join(parts, "::")
				recordModPath(mt.file, childMod)
				childActs := fileActsLikeModRS(mt.file, false, mt.loadedViaPath)
				nextAnc := make([]string, len(cur.ancestors)+1)
				copy(nextAnc, cur.ancestors)
				nextAnc[len(cur.ancestors)] = mt.file
				nextKey := travKey{
					file:         mt.file,
					modPath:      childMod,
					actsModRS:    childActs,
					ancestorsKey: encodeAncestors(nextAnc),
				}
				if visited[nextKey] {
					continue
				}
				if len(visited) >= maxModGraphNodes {
					return nil, fmt.Errorf("module graph traversal exceeded %d nodes", maxModGraphNodes)
				}
				visited[nextKey] = true
				queue = append(queue, travNode{
					file:      mt.file,
					modPath:   childMod,
					actsModRS: childActs,
					ancestors: nextAnc,
				})
			}
		}
	}
	for f := range modPathsByFile {
		sort.Strings(modPathsByFile[f])
	}
	return modPathsByFile, nil
}

func computeReachability(mode Mode, files []ParsedFile, entries []string, standaloneKani bool, cargoRoots map[string]bool) (hasRoots bool, reachable map[string]bool, actsByFile map[string][]bool) {
	fileByPath := make(map[string]ParsedFile, len(files))
	for _, f := range files {
		fileByPath[f.RelPath] = f
	}
	roots := crateEntryFiles(mode, files, entries, standaloneKani, cargoRoots)
	if len(roots) == 0 {
		return false, nil, nil
	}
	type travKey struct {
		file      string
		actsModRS bool
	}
	visited := make(map[travKey]bool, len(files))
	actsByFile = make(map[string][]bool, len(files))
	reachable = make(map[string]bool, len(files))
	queue := make([]travKey, 0, len(roots))
	recordMode := func(file string, acts bool) {
		if !slices.Contains(actsByFile[file], acts) {
			actsByFile[file] = append(actsByFile[file], acts)
		}
	}
	for _, r := range roots {
		k := travKey{file: r, actsModRS: true}
		visited[k] = true
		reachable[r] = true
		recordMode(r, true)
		queue = append(queue, k)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		pf := fileByPath[cur.file]
		for _, md := range pf.ModDecls {
			if isAlwaysFalseCfg(md.CfgAttrs) {
				continue
			}
			for _, mt := range resolveModDeclTargets(md, fileByPath, cur.actsModRS) {
				childActs := fileActsLikeModRS(mt.file, false, mt.loadedViaPath)
				recordMode(mt.file, childActs)
				reachable[mt.file] = true
				next := travKey{file: mt.file, actsModRS: childActs}
				if !visited[next] {
					visited[next] = true
					queue = append(queue, next)
				}
			}
		}
	}
	return true, reachable, actsByFile
}

func resolveModDeclTargetFilesAnyMode(md ModDecl, fileSet map[string]ParsedFile, actsByFile map[string][]bool) []string {
	modes := actsByFile[md.File]
	if len(modes) == 0 {
		modes = []bool{fileActsLikeModRS(md.File, false, false)}
	}
	var out []string
	for _, acts := range modes {
		for _, mt := range resolveModDeclTargets(md, fileSet, acts) {
			if !slices.Contains(out, mt.file) {
				out = append(out, mt.file)
			}
		}
	}
	sort.Strings(out)
	return out
}

func compareModuleReachabilityAndCfg(mode Mode, baseFiles, headFiles []ParsedFile, entries []string, standaloneKani bool, baseCargoRoots, headCargoRoots map[string]bool) []DriftViolation {
	baseHasRoots, baseReach, baseActs := computeReachability(mode, baseFiles, entries, standaloneKani, baseCargoRoots)
	if !baseHasRoots {
		return nil
	}
	headHasRoots, headReach, headActs := computeReachability(mode, headFiles, entries, standaloneKani, headCargoRoots)
	baseByPath := make(map[string]ParsedFile, len(baseFiles))
	for _, f := range baseFiles {
		baseByPath[f.RelPath] = f
	}
	headByPath := make(map[string]ParsedFile, len(headFiles))
	for _, f := range headFiles {
		headByPath[f.RelPath] = f
	}

	// Track which base files are tracked specs or lie on an active module path reaching a tracked spec.
	relevantBase := make(map[string]bool)
	revEdges := make(map[string][]string)
	for _, bf := range baseFiles {
		if isTrackedSpecFile(bf, mode) && baseReach[bf.RelPath] {
			relevantBase[bf.RelPath] = true
		}
		for _, md := range bf.ModDecls {
			if isAlwaysFalseCfg(md.CfgAttrs) {
				continue
			}
			for _, target := range resolveModDeclTargetFilesAnyMode(md, baseByPath, baseActs) {
				revEdges[target] = append(revEdges[target], bf.RelPath)
			}
		}
	}
	q := make([]string, 0, len(relevantBase))
	for p := range relevantBase {
		q = append(q, p)
	}
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		for _, parent := range revEdges[cur] {
			if !relevantBase[parent] {
				relevantBase[parent] = true
				q = append(q, parent)
			}
		}
	}

	var out []DriftViolation

	// Check unlinked tracked files (present in head, reachable in base, unreachable in head).
	for _, bf := range baseFiles {
		if !isTrackedSpecFile(bf, mode) || !baseReach[bf.RelPath] {
			continue
		}
		if _, exists := headByPath[bf.RelPath]; !exists {
			continue // already reported as file_deleted
		}
		if !headHasRoots || !headReach[bf.RelPath] {
			out = append(out, DriftViolation{
				Kind:     "file_unlinked",
				Name:     bf.RelPath,
				DeclKind: "file",
				BaseFile: bf.RelPath,
				HeadFile: bf.RelPath,
				Detail:   fmt.Sprintf("tracked %s spec file %s is no longer reachable from crate entry", mode, bf.RelPath),
			})
		}
	}

	// Check file-level #![cfg(...)] / #![cfg_attr(...)] and active `mod <name>;` removal/cfg/path changes.
	relPaths := make([]string, 0, len(relevantBase))
	for p := range relevantBase {
		relPaths = append(relPaths, p)
	}
	sort.Strings(relPaths)
	for _, p := range relPaths {
		bf := baseByPath[p]
		hf, exists := headByPath[p]
		if !exists {
			continue
		}
		if bc, hc := sortedCopy(bf.FileCfgAttrs), sortedCopy(hf.FileCfgAttrs); !slices.Equal(bc, hc) {
			out = append(out, DriftViolation{
				Kind:          "cfg_changed",
				Name:          p,
				DeclKind:      "file",
				BaseFile:      p,
				HeadFile:      p,
				BaseSignature: strings.Join(bc, ", "),
				HeadSignature: strings.Join(hc, ", "),
				Detail:        fmt.Sprintf("file-level cfg attributes changed in %s", p),
			})
		}
		type modKey struct {
			scope string
			name  string
		}
		headMods := make(map[modKey][]ModDecl, len(hf.ModDecls))
		for _, md := range hf.ModDecls {
			headMods[modKey{scope: md.Scope, name: md.Name}] = append(headMods[modKey{scope: md.Scope, name: md.Name}], md)
		}
		for _, bmd := range bf.ModDecls {
			if isAlwaysFalseCfg(bmd.CfgAttrs) {
				continue
			}
			bTargets := resolveModDeclTargetFilesAnyMode(bmd, baseByPath, baseActs)
			hasRelevantTarget := false
			for _, target := range bTargets {
				if relevantBase[target] {
					hasRelevantTarget = true
					break
				}
			}
			if !hasRelevantTarget {
				continue
			}
			modLabel := bmd.Name
			if bmd.Scope != "" {
				modLabel = bmd.Scope + "::" + bmd.Name
			}
			hList := headMods[modKey{scope: bmd.Scope, name: bmd.Name}]
			if len(hList) == 0 {
				out = append(out, DriftViolation{
					Kind:          "mod_link_removed",
					Name:          p + "::" + modLabel,
					DeclKind:      "mod",
					BaseFile:      p,
					HeadFile:      p,
					BaseSignature: fmt.Sprintf("mod %s;", bmd.Name),
					HeadSignature: "<removed>",
					Detail:        fmt.Sprintf("module link mod %s; in %s was removed", modLabel, p),
				})
				continue
			}
			var liveBTargets []string
			for _, bt := range bTargets {
				if _, ok := headByPath[bt]; ok {
					liveBTargets = append(liveBTargets, bt)
				}
			}
			bc := sortedCopy(bmd.CfgAttrs)
			bCond := sortedCopy(bmd.CondPathAttrs)
			matched := false
			for _, hmd := range hList {
				hTargets := resolveModDeclTargetFilesAnyMode(hmd, headByPath, headActs)
				targetsMatch := len(hTargets) == 0 || slices.Equal(hTargets, liveBTargets)
				if hmd.PathAttr == bmd.PathAttr &&
					slices.Equal(sortedCopy(hmd.CondPathAttrs), bCond) &&
					targetsMatch &&
					slices.Equal(bc, sortedCopy(hmd.CfgAttrs)) {
					matched = true
					break
				}
			}
			if !matched {
				hmd := hList[0]
				baseSig := strings.Join(bc, ", ")
				if bmd.PathAttr != "" {
					baseSig = fmt.Sprintf("path=%q %s", bmd.PathAttr, baseSig)
				}
				headSig := strings.Join(sortedCopy(hmd.CfgAttrs), ", ")
				if hmd.PathAttr != "" {
					headSig = fmt.Sprintf("path=%q %s", hmd.PathAttr, headSig)
				}
				out = append(out, DriftViolation{
					Kind:          "cfg_changed",
					Name:          p + "::" + modLabel,
					DeclKind:      "mod",
					BaseFile:      p,
					HeadFile:      p,
					BaseSignature: strings.TrimSpace(baseSig),
					HeadSignature: strings.TrimSpace(headSig),
					Detail:        fmt.Sprintf("module link mod %s; in %s changed cfg/path attributes", modLabel, p),
				})
			}
		}
	}
	return out
}

func compareTrackedItems(bf, hf ParsedFile) []DriftViolation {
	type key struct {
		scope string
		kind  string
		name  string
	}
	group := func(items []TrackedItem) map[key][]TrackedItem {
		m := make(map[key][]TrackedItem)
		for _, it := range items {
			k := key{scope: it.Scope, kind: it.Kind, name: it.Name}
			m[k] = append(m[k], it)
		}
		return m
	}
	bMap := group(bf.TrackedItems)
	hMap := group(hf.TrackedItems)
	keys := make([]key, 0, len(bMap))
	for k := range bMap {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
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
		bList := bMap[k]
		hList := hMap[k]
		if len(hList) == 0 {
			for _, b := range bList {
				out = append(out, DriftViolation{
					Kind:          "deleted",
					Name:          b.FullName,
					DeclKind:      b.Kind,
					BaseFile:      b.File,
					BaseSignature: b.SignatureNormalized,
					Detail:        fmt.Sprintf("%s %s in %s was deleted", b.Kind, b.FullName, b.File),
				})
			}
			continue
		}
		if len(hList) > len(bList) {
			out = append(out, DriftViolation{
				Kind:          "duplicate_shadow",
				Name:          bList[0].FullName,
				DeclKind:      bList[0].Kind,
				BaseFile:      bList[0].File,
				HeadFile:      hList[0].File,
				BaseSignature: bList[0].SignatureNormalized,
				HeadSignature: hList[len(hList)-1].SignatureNormalized,
				Detail:        fmt.Sprintf("%s %s in %s gained duplicate declaration(s) (%d -> %d)", bList[0].Kind, bList[0].FullName, bList[0].File, len(bList), len(hList)),
			})
			continue
		}
		if len(bList) == 1 && len(hList) == 1 {
			b, h := bList[0], hList[0]
			if b.SignatureNormalized != h.SignatureNormalized {
				out = append(out, DriftViolation{
					Kind:          "modified",
					Name:          b.FullName,
					DeclKind:      b.Kind,
					BaseFile:      b.File,
					HeadFile:      h.File,
					BaseSignature: b.SignatureNormalized,
					HeadSignature: h.SignatureNormalized,
					Detail:        fmt.Sprintf("%s %s in %s was modified", b.Kind, b.FullName, b.File),
				})
			}
			if bc, hc := sortedCopy(b.CfgAttrs), sortedCopy(h.CfgAttrs); !slices.Equal(bc, hc) {
				out = append(out, DriftViolation{
					Kind:          "cfg_changed",
					Name:          b.FullName,
					DeclKind:      b.Kind,
					BaseFile:      b.File,
					HeadFile:      h.File,
					BaseSignature: strings.Join(bc, ", "),
					HeadSignature: strings.Join(hc, ", "),
					Detail:        fmt.Sprintf("%s %s in %s changed cfg attributes", b.Kind, b.FullName, b.File),
				})
			}
			continue
		}
		matched := make([]bool, len(hList))
		for _, b := range bList {
			found := -1
			for j, h := range hList {
				if !matched[j] && b.SignatureNormalized == h.SignatureNormalized && slices.Equal(sortedCopy(b.CfgAttrs), sortedCopy(h.CfgAttrs)) {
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
				DeclKind:      b.Kind,
				BaseFile:      b.File,
				BaseSignature: b.SignatureNormalized,
				Detail:        fmt.Sprintf("%s %s in %s was modified or deleted", b.Kind, b.FullName, b.File),
			})
		}
	}
	return out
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
	if bc, hc := sortedCopy(b.CfgAttrs), sortedCopy(h.CfgAttrs); !slices.Equal(bc, hc) {
		out = append(out, DriftViolation{
			Kind:          "cfg_changed",
			Name:          b.FullName,
			DeclKind:      string(b.Kind),
			BaseFile:      b.File,
			HeadFile:      h.File,
			BaseSignature: strings.Join(bc, ", "),
			HeadSignature: strings.Join(hc, ", "),
			Detail:        fmt.Sprintf("%s %s cfg attributes changed", b.Kind, b.FullName),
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
		{"returns", b.Returns, h.Returns},
		{"verus_spec", b.VerusSpecAttrs, h.VerusSpecAttrs},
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
	if bc, hc := sortedCopy(b.CfgAttrs), sortedCopy(h.CfgAttrs); !slices.Equal(bc, hc) {
		out = append(out, DriftViolation{
			Kind:          "cfg_changed",
			Name:          b.FullName,
			DeclKind:      "kani_proof",
			BaseFile:      b.File,
			HeadFile:      h.File,
			BaseSignature: strings.Join(bc, ", "),
			HeadSignature: strings.Join(hc, ", "),
			Detail:        fmt.Sprintf("Kani harness %s cfg attributes changed", b.FullName),
		})
	}
	if b.IsContractHarness != h.IsContractHarness || b.ContractTarget != h.ContractTarget {
		out = append(out, DriftViolation{
			Kind:          "clause_changed",
			Name:          b.FullName,
			DeclKind:      "kani_proof_for_contract",
			BaseFile:      b.File,
			HeadFile:      h.File,
			BaseSignature: fmt.Sprintf("#[kani::proof_for_contract(%s)]", b.ContractTarget),
			HeadSignature: fmt.Sprintf("#[kani::proof_for_contract(%s)]", h.ContractTarget),
			Detail:        fmt.Sprintf("Kani harness %s #[kani::proof_for_contract] changed", b.FullName),
		})
	}
	for _, pair := range []struct {
		attr string
		base []string
		head []string
	}{
		{"kani::requires", b.Requires, h.Requires},
		{"kani::ensures", b.Ensures, h.Ensures},
		{"kani::modifies", b.Modifies, h.Modifies},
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
	if b.HasRecursion != h.HasRecursion {
		out = append(out, DriftViolation{
			Kind:          "clause_changed",
			Name:          b.FullName,
			DeclKind:      "kani_proof",
			BaseFile:      b.File,
			HeadFile:      h.File,
			BaseSignature: fmt.Sprintf("kani::recursion=%t", b.HasRecursion),
			HeadSignature: fmt.Sprintf("kani::recursion=%t", h.HasRecursion),
			Detail:        fmt.Sprintf("Kani harness %s #[kani::recursion] changed", b.FullName),
		})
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
	if b.BodyNormalized != h.BodyNormalized {
		out = append(out, DriftViolation{
			Kind:          "modified",
			Name:          b.FullName,
			DeclKind:      "kani_proof",
			BaseFile:      b.File,
			HeadFile:      h.File,
			BaseSignature: b.BodyNormalized,
			HeadSignature: h.BodyNormalized,
			Detail:        fmt.Sprintf("Kani harness %s body changed", b.FullName),
		})
	}
	return out
}

func compareKaniContracts(baseFiles, headFiles []ParsedFile) []DriftViolation {
	type key struct {
		file  string
		scope string
		name  string
	}
	group := func(files []ParsedFile) map[key][]KaniContract {
		m := make(map[key][]KaniContract)
		for _, f := range files {
			for _, c := range f.KaniContracts {
				k := key{file: c.File, scope: c.Scope, name: c.Name}
				m[k] = append(m[k], c)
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
					DeclKind:      "kani_contract",
					BaseFile:      b.File,
					BaseSignature: b.SignatureNormalized,
					Detail:        fmt.Sprintf("Kani contract on %s in %s was deleted", b.FullName, b.File),
				})
			}
			continue
		}
		if len(hList) > len(bList) {
			out = append(out, DriftViolation{
				Kind:          "duplicate_shadow",
				Name:          bList[0].FullName,
				DeclKind:      "kani_contract",
				BaseFile:      bList[0].File,
				HeadFile:      hList[0].File,
				BaseSignature: bList[0].SignatureNormalized,
				HeadSignature: hList[len(hList)-1].SignatureNormalized,
				Detail:        fmt.Sprintf("Kani contract on %s gained duplicate declaration(s) (%d -> %d)", bList[0].FullName, len(bList), len(hList)),
			})
			continue
		}
		if len(bList) == 1 && len(hList) == 1 {
			out = append(out, diffKaniContract(bList[0], hList[0])...)
			continue
		}
		matched := make([]bool, len(hList))
		for _, b := range bList {
			found := -1
			for j, h := range hList {
				if !matched[j] && len(diffKaniContract(b, h)) == 0 {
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
				DeclKind:      "kani_contract",
				BaseFile:      b.File,
				BaseSignature: b.SignatureNormalized,
				Detail:        fmt.Sprintf("Kani contract on %s in %s was modified or deleted", b.FullName, b.File),
			})
		}
	}
	return out
}

func diffKaniContract(b, h KaniContract) []DriftViolation {
	var out []DriftViolation
	if b.SignatureNormalized != h.SignatureNormalized {
		out = append(out, DriftViolation{
			Kind:          "modified",
			Name:          b.FullName,
			DeclKind:      "kani_contract",
			BaseFile:      b.File,
			HeadFile:      h.File,
			BaseSignature: b.SignatureNormalized,
			HeadSignature: h.SignatureNormalized,
			Detail:        fmt.Sprintf("Kani contract function %s signature changed", b.FullName),
		})
	}
	if bc, hc := sortedCopy(b.CfgAttrs), sortedCopy(h.CfgAttrs); !slices.Equal(bc, hc) {
		out = append(out, DriftViolation{
			Kind:          "cfg_changed",
			Name:          b.FullName,
			DeclKind:      "kani_contract",
			BaseFile:      b.File,
			HeadFile:      h.File,
			BaseSignature: strings.Join(bc, ", "),
			HeadSignature: strings.Join(hc, ", "),
			Detail:        fmt.Sprintf("Kani contract function %s cfg attributes changed", b.FullName),
		})
	}
	for _, pair := range []struct {
		attr string
		base []string
		head []string
	}{
		{"kani::requires", b.Requires, h.Requires},
		{"kani::ensures", b.Ensures, h.Ensures},
		{"kani::modifies", b.Modifies, h.Modifies},
	} {
		sb, sh := sortedCopy(pair.base), sortedCopy(pair.head)
		if !slices.Equal(sb, sh) {
			out = append(out, DriftViolation{
				Kind:          "clause_changed",
				Name:          b.FullName,
				DeclKind:      "kani_contract",
				BaseFile:      b.File,
				HeadFile:      h.File,
				BaseSignature: pair.attr + "(" + strings.Join(sb, ", ") + ")",
				HeadSignature: pair.attr + "(" + strings.Join(sh, ", ") + ")",
				Detail:        fmt.Sprintf("Kani contract %s #[%s] changed", b.FullName, pair.attr),
			})
		}
	}
	if b.HasRecursion != h.HasRecursion {
		out = append(out, DriftViolation{
			Kind:          "clause_changed",
			Name:          b.FullName,
			DeclKind:      "kani_contract",
			BaseFile:      b.File,
			HeadFile:      h.File,
			BaseSignature: fmt.Sprintf("kani::recursion=%t", b.HasRecursion),
			HeadSignature: fmt.Sprintf("kani::recursion=%t", h.HasRecursion),
			Detail:        fmt.Sprintf("Kani contract %s #[kani::recursion] changed", b.FullName),
		})
	}
	return out
}
