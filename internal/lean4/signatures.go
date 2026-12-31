package lean4

import (
	"bytes"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

type tokenKind int

const (
	tokIdent tokenKind = iota
	tokNumber
	tokString
	tokChar
	tokPunct
)

type lexToken struct {
	kind        tokenKind
	text        string
	start       int
	end         int
	line        int
	col         int
	isGuillemet bool
}

const maxInterpDepth = 64

var leanModifiers = map[string]bool{
	"private":       true,
	"public":        true,
	"protected":     true,
	"noncomputable": true,
	"nonrec":        true,
	"meta":          true,
	"unsafe":        true,
	"partial":       true,
	"local":         true,
	"scoped":        true,
}

var leanCommandStarters = map[string]bool{
	"axiom":                    true,
	"theorem":                  true,
	"lemma":                    true,
	"def":                      true,
	"abbrev":                   true,
	"irreducible_def":          true,
	"opaque":                   true,
	"inductive":                true,
	"coinductive":              true,
	"structure":                true,
	"class":                    true,
	"instance":                 true,
	"example":                  true,
	"mutual":                   true,
	"namespace":                true,
	"section":                  true,
	"end":                      true,
	"open":                     true,
	"export":                   true,
	"import":                   true,
	"prelude":                  true,
	"universe":                 true,
	"universes":                true,
	"variable":                 true,
	"variables":                true,
	"include":                  true,
	"omit":                     true,
	"set_option":               true,
	"register_option":          true,
	"register_builtin_option":  true,
	"register_simp_attr":       true,
	"register_label_attr":      true,
	"declare_config_elab":      true,
	"declare_simp_like_tactic": true,
	"gen_injective_theorems":   true,
	"attribute":                true,
	"deriving":                 true,
	"unseal":                   true,
	"seal":                     true,
	"unif_hint":                true,
	"binder_predicate":         true,
	"alias":                    true,
	"notation3":                true,
	"run_cmd":                  true,
	"initialize":               true,
	"builtin_initialize":       true,
	"syntax":                   true,
	"macro":                    true,
	"macro_rules":              true,
	"elab":                     true,
	"elab_rules":               true,
	"notation":                 true,
	"infix":                    true,
	"infixl":                   true,
	"infixr":                   true,
	"prefix":                   true,
	"postfix":                  true,
	"declare_syntax_cat":       true,
	"simproc":                  true,
	"simproc_decl":             true,
	"builtin_simproc":          true,
	"builtin_simproc_decl":     true,
	"dsimproc":                 true,
	"dsimproc_decl":            true,
	"builtin_dsimproc":         true,
	"builtin_dsimproc_decl":    true,
}

var forbiddenTopLevelMetaCommands = map[string]bool{
	"elab":                  true,
	"elab_rules":            true,
	"macro":                 true,
	"macro_rules":           true,
	"syntax":                true,
	"declare_syntax_cat":    true,
	"notation":              true,
	"infix":                 true,
	"infixl":                true,
	"infixr":                true,
	"prefix":                true,
	"postfix":               true,
	"initialize":            true,
	"builtin_initialize":    true,
	"implemented_by":        true,
	"extern":                true,
	"simproc":               true,
	"simproc_decl":          true,
	"builtin_simproc":       true,
	"builtin_simproc_decl":  true,
	"dsimproc":              true,
	"dsimproc_decl":         true,
	"builtin_dsimproc":      true,
	"builtin_dsimproc_decl": true,
	"prelude":               true,
}

var forbiddenLeanAttributes = map[string]bool{
	"implemented_by":        true,
	"extern":                true,
	"init":                  true,
	"builtin_init":          true,
	"command_elab":          true,
	"builtin_command_elab":  true,
	"term_elab":             true,
	"builtin_term_elab":     true,
	"macro":                 true,
	"builtin_macro":         true,
	"tactic":                true,
	"builtin_tactic":        true,
	"simproc":               true,
	"simproc_decl":          true,
	"builtin_simproc":       true,
	"builtin_simproc_decl":  true,
	"dsimproc":              true,
	"dsimproc_decl":         true,
	"builtin_dsimproc":      true,
	"builtin_dsimproc_decl": true,
	"delab":                 true,
	"builtin_delab":         true,
	"app_delab":             true,
	"app_unexpander":        true,
	"unexpander":            true,
	"parser":                true,
	"term_parser":           true,
	"tactic_parser":         true,
	"command_parser":        true,
}

type scopeFrame struct {
	kind     string // "namespace", "section", or "mutual"
	segments []string
	isPublic bool // true for Lean 4 `public section ... end`
}

func inPublicSection(scopes []scopeFrame) bool {
	for _, sc := range scopes {
		if sc.kind == "section" && sc.isPublic {
			return true
		}
	}
	return false
}

// ExtractDeclarations lexes a Lean 4 source file, extracts theorem/lemma/axiom
// declarations with fully-qualified names and normalized signatures, and detects
// sorry or admit tokens outside comments and string/character literals.
func ExtractDeclarations(relPath string, src []byte) (ParsedFile, error) {
	parsed := ParsedFile{RelPath: relPath}
	if int64(len(src)) > MaxLeanFileBytes {
		return parsed, fmt.Errorf("lean file %q exceeds max size of %d bytes", relPath, MaxLeanFileBytes)
	}
	if bytes.IndexByte(src, 0) >= 0 {
		return parsed, fmt.Errorf("lean file %q contains NUL byte", relPath)
	}
	if !utf8.Valid(src) {
		return parsed, fmt.Errorf("lean file %q contains invalid UTF-8", relPath)
	}

	tokens, bangStrings, err := lexLean(src)
	if err != nil {
		return parsed, fmt.Errorf("lex lean file %q: %w", relPath, err)
	}

	lines := splitSourceLines(src)
	lineSnippet := func(lineNo int) string {
		if lineNo >= 1 && lineNo <= len(lines) {
			return strings.TrimSpace(lines[lineNo-1])
		}
		return ""
	}
	for _, tok := range tokens {
		if tok.kind == tokIdent && !tok.isGuillemet && (tok.text == "sorry" || tok.text == "admit") {
			parsed.HasSorryOrAdmit = true
			parsed.SorryMatches = append(parsed.SorryMatches, SorryMatch{
				File:    relPath,
				Line:    tok.line,
				Token:   tok.text,
				Snippet: lineSnippet(tok.line),
			})
		}
	}

	var forbiddenMeta []ForbiddenConstruct
	for _, bt := range bangStrings {
		forbiddenMeta = append(forbiddenMeta, ForbiddenConstruct{
			File:    relPath,
			Line:    bt.line,
			Token:   bt.text + ` "...{..."`,
			Snippet: lineSnippet(bt.line),
		})
	}
	forbiddenMeta = append(forbiddenMeta, scanForbiddenTokens(relPath, tokens, lines)...)

	decls, imports, topLevelForbidden, modelInfo, declErr := parseDeclarations(relPath, tokens, lines)
	if declErr != nil {
		return parsed, fmt.Errorf("parse lean declarations in %q: %w", relPath, declErr)
	}
	parsed.Imports = imports
	parsed.Declarations = decls
	parsed.modelDecls = modelInfo.modelDecls
	parsed.importSpecs = modelInfo.importSpecs
	parsed.nonProofSeq = modelInfo.nonProofSeq
	parsed.theoremContexts = modelInfo.theoremContexts
	forbiddenMeta = append(forbiddenMeta, topLevelForbidden...)
	parsed.ForbiddenConstructs = forbiddenMeta
	return parsed, nil
}

func splitSourceLines(src []byte) []string {
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	return strings.Split(text, "\n")
}

type lexer struct {
	src                  []byte
	pos                  int
	line                 int
	col                  int
	interpStack          []int
	tokens               []lexToken
	forbiddenBangStrings []lexToken
}

func lexLean(src []byte) ([]lexToken, []lexToken, error) {
	l := &lexer{
		src:  src,
		line: 1,
		col:  0,
	}
	for l.pos < len(l.src) {
		if err := l.skipWhitespaceAndComments(); err != nil {
			return nil, nil, err
		}
		if l.pos >= len(l.src) {
			break
		}

		// Resume an interpolated string when a matching '}' closes an interpolation block.
		if l.src[l.pos] == '}' && len(l.interpStack) > 0 {
			top := len(l.interpStack) - 1
			startPos, startLine, startCol := l.pos, l.line, l.col
			l.advanceByte()
			if l.interpStack[top] == 0 {
				l.emit(tokPunct, "}", startPos, l.pos, startLine, startCol, false)
				l.interpStack = l.interpStack[:top]
				if err := l.scanStringBody(true, l.pos, l.line, l.col); err != nil {
					return nil, nil, err
				}
				continue
			}
			l.interpStack[top]--
			l.emit(tokPunct, "}", startPos, l.pos, startLine, startCol, false)
			continue
		}

		if l.src[l.pos] == '{' && len(l.interpStack) > 0 {
			startPos, startLine, startCol := l.pos, l.line, l.col
			l.interpStack[len(l.interpStack)-1]++
			l.advanceByte()
			l.emit(tokPunct, "{", startPos, l.pos, startLine, startCol, false)
			continue
		}

		if err := l.scanNextToken(); err != nil {
			return nil, nil, err
		}
	}
	if len(l.interpStack) > 0 {
		return nil, nil, fmt.Errorf("unterminated interpolated string at line %d", l.line)
	}
	return l.tokens, l.forbiddenBangStrings, nil
}

func (l *lexer) emit(kind tokenKind, text string, start, end, line, col int, isGuillemet bool) {
	l.tokens = append(l.tokens, lexToken{
		kind:        kind,
		text:        text,
		start:       start,
		end:         end,
		line:        line,
		col:         col,
		isGuillemet: isGuillemet,
	})
}

func (l *lexer) advanceByte() byte {
	b := l.src[l.pos]
	l.pos++
	if b == '\n' {
		l.line++
		l.col = 0
	} else {
		l.col++
	}
	return b
}

func (l *lexer) advanceRune() rune {
	r, size := utf8.DecodeRune(l.src[l.pos:])
	l.pos += size
	if r == '\n' {
		l.line++
		l.col = 0
	} else {
		l.col++
	}
	return r
}

func (l *lexer) skipWhitespaceAndComments() error {
	for l.pos < len(l.src) {
		b := l.src[l.pos]
		if b == ' ' || b == '\t' || b == '\r' || b == '\v' || b == '\f' || b == '\n' {
			l.advanceByte()
			continue
		}
		// Unicode non-ASCII whitespace.
		if b >= utf8.RuneSelf {
			r, size := utf8.DecodeRune(l.src[l.pos:])
			if unicode.IsSpace(r) {
				l.pos += size
				l.col++
				continue
			}
		}
		// Line comment: -- ... \n
		if b == '-' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '-' {
			l.advanceByte()
			l.advanceByte()
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.advanceRune()
			}
			continue
		}
		// Nested block comment (including /-- doc comments and /-! module docs): /- ... -/
		if b == '/' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '-' {
			startLine := l.line
			l.advanceByte()
			l.advanceByte()
			// In Lean 4, /-- (docComment) and /-! (moduleDoc) are 3-byte openers,
			// so the third byte must be consumed before scanning for '-/' so /--/
			// cannot prematurely close the comment.
			if l.pos < len(l.src) && (l.src[l.pos] == '-' || l.src[l.pos] == '!') {
				l.advanceByte()
			}
			depth := 1
			for l.pos < len(l.src) && depth > 0 {
				if l.src[l.pos] == '/' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '-' {
					depth++
					l.advanceByte()
					l.advanceByte()
					continue
				}
				if l.src[l.pos] == '-' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '/' {
					depth--
					l.advanceByte()
					l.advanceByte()
					continue
				}
				l.advanceRune()
			}
			if depth > 0 {
				return fmt.Errorf("unterminated block comment starting at line %d", startLine)
			}
			continue
		}
		break
	}
	return nil
}

func (l *lexer) scanNextToken() error {
	startPos := l.pos
	startLine := l.line
	startCol := l.col
	b := l.src[l.pos]

	// Raw string literal: r"..." or r#"..."# (with >= 0 '#').
	if b == 'r' {
		if ok, err := l.tryScanRawString(startLine, startCol); err != nil {
			return err
		} else if ok {
			return nil
		}
	}

	// String literal (standard or interpolated when preceded by an exact,
	// unqualified Lean 4 Init interpolatedStr prefix; `prelude` files are rejected).
	// A string containing '{' immediately after any other '!' identifier,
	// logging/error macro (logInfo, throwError, trace[...], etc.), or qualified
	// *.prefix fails closed so user shadowing or macro interpolation can never
	// desync the lexer.
	if b == '"' {
		interpolated := isInterpolatedStringPrefix(l.tokens)
		var forbiddenPrefix string
		hasForbiddenPrefix := false
		if !interpolated {
			forbiddenPrefix, hasForbiddenPrefix = precedingForbiddenInterpPrefix(l.tokens)
		}
		l.advanceByte()
		if err := l.scanStringBody(interpolated, startPos, startLine, startCol); err != nil {
			return err
		}
		if hasForbiddenPrefix && len(l.tokens) > 0 {
			lastTok := l.tokens[len(l.tokens)-1]
			if lastTok.kind == tokString && strings.ContainsRune(lastTok.text, '{') {
				l.forbiddenBangStrings = append(l.forbiddenBangStrings, lexToken{
					kind:  tokIdent,
					text:  forbiddenPrefix,
					start: startPos,
					end:   l.pos,
					line:  startLine,
					col:   startCol,
				})
			}
		}
		return nil
	}

	// Character literal (only when matching a valid Lean single-char literal).
	if b == '\'' {
		if l.tryScanCharLiteral(startLine, startCol) {
			return nil
		}
		l.advanceByte()
		l.emit(tokPunct, "'", startPos, l.pos, startLine, startCol, false)
		return nil
	}

	// Number literal.
	if b >= '0' && b <= '9' {
		l.scanNumber(startPos, startLine, startCol)
		return nil
	}

	// Identifier (ASCII, Unicode, or guillemet-escaped «...», possibly dotted).
	r, _ := utf8.DecodeRune(l.src[l.pos:])
	if isIdentStart(r) || r == '«' {
		return l.scanIdentifier(startLine, startCol)
	}

	// Multi-byte / multi-char punctuation & operators.
	l.scanPunct(startLine, startCol)
	return nil
}

var interpolatedStringPrefixes = map[string]bool{
	"s!":        true,
	"f!":        true,
	"println!":  true,
	"dbg_trace": true,
}

var forbiddenInterpPrefixes = map[string]bool{
	"dbg_trace":  true,
	"logInfo":    true,
	"logWarning": true,
	"logError":   true,
	"throwError": true,
	"trace":      true,
}

func isInterpolatedStringPrefix(tokens []lexToken) bool {
	if len(tokens) == 0 {
		return false
	}
	tok := tokens[len(tokens)-1]
	if tok.kind != tokIdent || tok.isGuillemet {
		return false
	}
	if len(tokens) >= 2 && tokens[len(tokens)-2].kind == tokPunct && tokens[len(tokens)-2].text == "." {
		return false
	}
	return interpolatedStringPrefixes[tok.text]
}

func precedingForbiddenInterpPrefix(tokens []lexToken) (string, bool) {
	if len(tokens) == 0 {
		return "", false
	}
	last := tokens[len(tokens)-1]
	if last.kind == tokPunct && last.text == "]" {
		depth := 0
		for j := len(tokens) - 1; j >= 0; j-- {
			if tokens[j].kind == tokPunct && tokens[j].text == "]" {
				depth++
			} else if tokens[j].kind == tokPunct && tokens[j].text == "[" {
				depth--
				if depth == 0 {
					if j > 0 && tokens[j-1].kind == tokIdent {
						segs := splitCleanLeanSegments(tokens[j-1].text)
						if len(segs) > 0 {
							tail := segs[len(segs)-1]
							if tail == "trace" || strings.HasSuffix(tail, "!") {
								return tokens[j-1].text + "[...]", true
							}
						}
					}
					break
				}
			}
		}
		return "", false
	}

	if last.kind == tokIdent {
		segs := splitCleanLeanSegments(last.text)
		if len(segs) > 0 {
			tail := segs[len(segs)-1]
			if strings.HasSuffix(tail, "!") || forbiddenInterpPrefixes[tail] {
				return last.text, true
			}
		}
	}
	return "", false
}

func (l *lexer) tryScanRawString(startLine, startCol int) (bool, error) {
	hashes := 0
	p := l.pos + 1
	for p < len(l.src) && l.src[p] == '#' {
		hashes++
		p++
	}
	if p >= len(l.src) || l.src[p] != '"' {
		return false, nil
	}
	rawStart := l.pos
	// Advance past r###"
	for l.pos <= p {
		l.advanceByte()
	}
	for l.pos < len(l.src) {
		if l.src[l.pos] == '"' {
			l.advanceByte()
			matched := 0
			for matched < hashes && l.pos < len(l.src) && l.src[l.pos] == '#' {
				l.advanceByte()
				matched++
			}
			if matched == hashes {
				l.emit(tokString, string(l.src[rawStart:l.pos]), rawStart, l.pos, startLine, startCol, false)
				return true, nil
			}
			continue
		}
		l.advanceRune()
	}
	return false, fmt.Errorf("unterminated raw string literal starting at line %d", startLine)
}

func (l *lexer) scanStringBody(interpolated bool, startPos, startLine, startCol int) error {
	var buf strings.Builder
	buf.WriteByte('"')
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c == '\\' {
			buf.WriteByte(l.advanceByte())
			if l.pos >= len(l.src) {
				return fmt.Errorf("unterminated string escape at line %d", startLine)
			}
			r := l.advanceRune()
			buf.WriteRune(r)
			continue
		}
		if c == '"' {
			buf.WriteByte(l.advanceByte())
			l.emit(tokString, buf.String(), startPos, l.pos, startLine, startCol, false)
			return nil
		}
		if interpolated && c == '{' {
			if len(l.interpStack) >= maxInterpDepth {
				return fmt.Errorf("interpolated string nesting exceeds depth %d at line %d", maxInterpDepth, l.line)
			}
			bracePos, braceLine, braceCol := l.pos, l.line, l.col
			buf.WriteByte('"')
			l.emit(tokString, buf.String(), startPos, bracePos, startLine, startCol, false)
			l.advanceByte()
			l.emit(tokPunct, "{", bracePos, l.pos, braceLine, braceCol, false)
			l.interpStack = append(l.interpStack, 0)
			return nil
		}
		r := l.advanceRune()
		buf.WriteRune(r)
	}
	return fmt.Errorf("unterminated string literal starting at line %d", startLine)
}

func matchLeanCharLiteral(src string, start int) (int, bool) {
	if start < 0 || start >= len(src) || src[start] != '\'' {
		return 0, false
	}
	p := start + 1
	if p >= len(src) {
		return 0, false
	}
	switch src[p] {
	case '\'', '\n', '\r':
		return 0, false
	case '\\':
		p++
		if p >= len(src) {
			return 0, false
		}
		switch src[p] {
		case 'n', 't', 'r', '\\', '\'', '"', '0':
			p++
		case 'x':
			p++
			if p+2 > len(src) || !isHexDigit(src[p]) || !isHexDigit(src[p+1]) {
				return 0, false
			}
			p += 2
		case 'u':
			p++
			if p+4 > len(src) {
				return 0, false
			}
			for k := range 4 {
				if !isHexDigit(src[p+k]) {
					return 0, false
				}
			}
			p += 4
		default:
			return 0, false
		}
	default:
		r, size := utf8.DecodeRuneInString(src[p:])
		if r == utf8.RuneError && size == 1 {
			return 0, false
		}
		p += size
	}
	if p >= len(src) || src[p] != '\'' {
		return 0, false
	}
	return p + 1, true
}

func (l *lexer) tryScanCharLiteral(startLine, startCol int) bool {
	windowEnd := min(l.pos+8, len(l.src))
	endRel, ok := matchLeanCharLiteral(string(l.src[l.pos:windowEnd]), 0)
	if !ok {
		return false
	}
	startPos := l.pos
	endPos := startPos + endRel
	raw := string(l.src[startPos:endPos])
	for l.pos < endPos {
		l.advanceRune()
	}
	l.emit(tokChar, raw, startPos, l.pos, startLine, startCol, false)
	return true
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func (l *lexer) scanNumber(startPos, startLine, startCol int) {
	l.advanceByte()
	// Handle 0x..., 0b..., 0o...
	if l.src[startPos] == '0' && l.pos < len(l.src) {
		switch l.src[l.pos] {
		case 'x', 'X':
			l.advanceByte()
			for l.pos < len(l.src) && (isHexDigit(l.src[l.pos]) || l.src[l.pos] == '_') {
				l.advanceByte()
			}
			l.emit(tokNumber, string(l.src[startPos:l.pos]), startPos, l.pos, startLine, startCol, false)
			return
		case 'b', 'B', 'o', 'O':
			l.advanceByte()
			for l.pos < len(l.src) && ((l.src[l.pos] >= '0' && l.src[l.pos] <= '7') || l.src[l.pos] == '_') {
				l.advanceByte()
			}
			l.emit(tokNumber, string(l.src[startPos:l.pos]), startPos, l.pos, startLine, startCol, false)
			return
		}
	}
	for l.pos < len(l.src) && ((l.src[l.pos] >= '0' && l.src[l.pos] <= '9') || l.src[l.pos] == '_') {
		l.advanceByte()
	}
	if l.pos+1 < len(l.src) && l.src[l.pos] == '.' && l.src[l.pos+1] >= '0' && l.src[l.pos+1] <= '9' {
		l.advanceByte()
		for l.pos < len(l.src) && ((l.src[l.pos] >= '0' && l.src[l.pos] <= '9') || l.src[l.pos] == '_') {
			l.advanceByte()
		}
	}
	l.emit(tokNumber, string(l.src[startPos:l.pos]), startPos, l.pos, startLine, startCol, false)
}

func (l *lexer) scanIdentifier(startLine, startCol int) error {
	startPos := l.pos
	hasGuillemet := false
	for {
		r, _ := utf8.DecodeRune(l.src[l.pos:])
		if r == '«' {
			hasGuillemet = true
			if err := l.scanGuillemetSegment(startLine); err != nil {
				return err
			}
		} else {
			l.advanceRune()
			for l.pos < len(l.src) {
				nr, _ := utf8.DecodeRune(l.src[l.pos:])
				if !isIdentContinue(nr) {
					break
				}
				l.advanceRune()
			}
		}
		// Continue dotted identifier only if '.' is immediately followed by an ident-start or '«'.
		if l.pos < len(l.src) && l.src[l.pos] == '.' && l.pos+1 < len(l.src) {
			nextRune, _ := utf8.DecodeRune(l.src[l.pos+1:])
			if isIdentStart(nextRune) || nextRune == '«' {
				l.advanceByte()
				continue
			}
		}
		break
	}
	l.emit(tokIdent, string(l.src[startPos:l.pos]), startPos, l.pos, startLine, startCol, hasGuillemet)
	return nil
}

func (l *lexer) scanGuillemetSegment(startLine int) error {
	l.advanceRune() // consume '«'
	for l.pos < len(l.src) {
		r := l.advanceRune()
		if r == '»' {
			return nil
		}
		if r == '\n' {
			return fmt.Errorf("unterminated guillemet identifier starting at line %d", startLine)
		}
	}
	return fmt.Errorf("unterminated guillemet identifier starting at line %d", startLine)
}

func (l *lexer) scanPunct(startLine, startCol int) {
	startPos := l.pos
	rem := l.src[l.pos:]
	// Check common 3-byte ASCII operators.
	if len(rem) >= 3 {
		s3 := string(rem[:3])
		switch s3 {
		case "<->", "...", "===", "=/=", "|||":
			l.advanceByte()
			l.advanceByte()
			l.advanceByte()
			l.emit(tokPunct, s3, startPos, l.pos, startLine, startCol, false)
			return
		}
	}
	// Check common 2-byte ASCII operators.
	if len(rem) >= 2 {
		s2 := string(rem[:2])
		switch s2 {
		case ":=", "=>", "->", "<-", "<=", ">=", "!=", "==", "&&", "||", "++", "::", "..", "//", "|>", "<|", "/\\", "\\/":
			l.advanceByte()
			l.advanceByte()
			l.emit(tokPunct, s2, startPos, l.pos, startLine, startCol, false)
			return
		}
	}
	r := l.advanceRune()
	l.emit(tokPunct, string(r), startPos, l.pos, startLine, startCol, false)
}

// isLeanLetterLike matches Lean 4's `Lean.isLetterLike` (src/Init/Meta/Defs.lean),
// explicitly excluding λ (U+03BB), Π (U+03A0), Σ (U+03A3), × (U+00D7), and ÷ (U+00F7).
func isLeanLetterLike(r rune) bool {
	return (r >= 0x03b1 && r <= 0x03c9 && r != 0x03bb) || // Lower Greek except λ
		(r >= 0x0391 && r <= 0x03a9 && r != 0x03a0 && r != 0x03a3) || // Upper Greek except Π and Σ
		(r >= 0x03ca && r <= 0x03fb) || // Coptic / Greek extended letters
		(r >= 0x1f00 && r <= 0x1ffe) || // Polytonic Greek Extended
		(r >= 0x2100 && r <= 0x214f) || // Letterlike Symbols (ℕ, ℝ, ℤ, ...)
		(r >= 0x1d49c && r <= 0x1d59f) || // Mathematical Script, Double-struck, Fraktur
		(r >= 0x00c0 && r <= 0x00ff && r != 0x00d7 && r != 0x00f7) || // Latin-1 letters except × and ÷
		(r >= 0x0100 && r <= 0x017f) // Latin Extended-A
}

// isLeanSubScriptAlnum matches Lean 4's `Lean.isSubScriptAlnum` (src/Init/Meta/Defs.lean).
func isLeanSubScriptAlnum(r rune) bool {
	return (r >= 0x2080 && r <= 0x2089) || // Subscript digits ₀..₉
		(r >= 0x2090 && r <= 0x209c) || // Subscript Latin letters ₐ..ₜ
		(r >= 0x1d62 && r <= 0x1d6a) || // Subscript letters ᵢ..ᵪ
		r == 0x2c7c // Subscript j ⱼ
}

// isIdentStart matches Lean 4's `Lean.isIdFirst` (src/Init/Meta/Defs.lean).
func isIdentStart(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || isLeanLetterLike(r)
}

// isIdentContinue matches Lean 4's `Lean.isIdRest` (src/Init/Meta/Defs.lean).
func isIdentContinue(r rune) bool {
	return isIdentStart(r) || (r >= '0' && r <= '9') || r == '\'' || r == '!' || r == '?' || isLeanSubScriptAlnum(r)
}

func isPrecededByIdentRune(s string, i int) bool {
	if i <= 0 {
		return false
	}
	r, _ := utf8.DecodeLastRuneInString(s[:i])
	return isIdentContinue(r)
}

func isPrecededByIdentContinue(s string, i int) bool {
	if i <= 0 {
		return false
	}
	r, size := utf8.DecodeLastRuneInString(s[:i])
	if isIdentContinue(r) || r == '»' {
		return true
	}
	if r == '.' && i-size > 0 {
		prev, _ := utf8.DecodeLastRuneInString(s[:i-size])
		return isIdentContinue(prev) || prev == '»'
	}
	return false
}

func isOpenDelim(tok lexToken) bool {
	return tok.kind == tokPunct && (tok.text == "(" || tok.text == "[" || tok.text == "{" || tok.text == "⟨")
}

func isCloseDelim(tok lexToken) bool {
	return tok.kind == tokPunct && (tok.text == ")" || tok.text == "]" || tok.text == "}" || tok.text == "⟩")
}

var leanHashCommands = map[string]bool{
	"eval":          true,
	"eval!":         true,
	"exit":          true,
	"check":         true,
	"check_failure": true,
	"print":         true,
	"reduce":        true,
	"synth":         true,
	"guard":         true,
	"guard_expr":    true,
	"guard_msgs":    true,
	"guard_hyp":     true,
	"guard_target":  true,
	"where":         true,
	"help":          true,
	"version":       true,
	"lint":          true,
	"loogle":        true,
	"find":          true,
	"time":          true,
	"align":         true,
}

func isTopLevelCommandStart(tokens []lexToken, idx int) bool {
	if idx < 0 || idx >= len(tokens) {
		return false
	}
	tok := tokens[idx]
	if tok.kind == tokPunct {
		if tok.text == "#" {
			// Only treat adjacent, known Lean # commands (zero intervening whitespace)
			// as command boundaries so prefix term operators like Finset cardinality
			// (#s, # s, #info, #derive) never truncate signatures.
			return idx+1 < len(tokens) &&
				tokens[idx+1].start == tok.end &&
				tokens[idx+1].kind == tokIdent &&
				!tokens[idx+1].isGuillemet &&
				leanHashCommands[tokens[idx+1].text]
		}
		if tok.text == "@" && idx+1 < len(tokens) && tokens[idx+1].kind == tokPunct && tokens[idx+1].text == "[" {
			return true
		}
		return false
	}
	if tok.kind == tokIdent && !tok.isGuillemet {
		if leanCommandStarters[tok.text] || leanModifiers[tok.text] {
			return true
		}
	}
	return false
}

func isHeaderImportModifier(tokens []lexToken, idx int) bool {
	for j := idx; j < len(tokens); j++ {
		t := tokens[j]
		if t.kind != tokIdent || t.isGuillemet {
			return false
		}
		if t.text == "public" || t.text == "meta" || t.text == "all" {
			continue
		}
		return t.text == "import"
	}
	return false
}

func isAdjacentDotPreceded(tokens []lexToken, idx int) bool {
	return idx > 0 && tokens[idx-1].kind == tokPunct && tokens[idx-1].text == "." && tokens[idx-1].end == tokens[idx].start
}

// startsTopLevelCommand reports whether tokens[idx] begins a top-level Lean 4
// command (possibly preceded by attributes `@[...]` and/or declaration modifiers
// such as `private`, `protected`, `noncomputable`, `partial`, `unsafe`, `local`,
// `scoped`), distinguishing them from modifiers/attributes on structure fields
// (e.g. `private y : Nat`), `open scoped Classical`, or dot projections (`.end`).
// memo, when non-nil (length len(tokens)), caches dot-independent suffix results
// (1 = starts command, -1 = does not) across modifier/attribute runs so long
// runs stay O(n).
func startsTopLevelCommand(tokens []lexToken, idx int, memo []int8) bool {
	if idx < 0 || idx >= len(tokens) {
		return false
	}
	if isAdjacentDotPreceded(tokens, idx) {
		return false
	}
	if memo != nil && memo[idx] != 0 {
		return memo[idx] == 1
	}
	tok := tokens[idx]
	if tok.kind == tokPunct && tok.text == "#" {
		return isTopLevelCommandStart(tokens, idx)
	}
	if tok.kind == tokIdent && !tok.isGuillemet && leanCommandStarters[tok.text] {
		return true
	}
	j := idx
	sawPrefix := false
	var visited []int
	mark := func(res bool) bool {
		if memo != nil {
			val := int8(-1)
			if res {
				val = 1
			}
			for _, v := range visited {
				memo[v] = val
			}
		}
		return res
	}
	for j < len(tokens) {
		if memo != nil && !isAdjacentDotPreceded(tokens, j) && memo[j] != 0 {
			return mark(memo[j] == 1)
		}
		t := tokens[j]
		if t.kind == tokPunct && t.text == "@" && j+1 < len(tokens) && tokens[j+1].kind == tokPunct && tokens[j+1].text == "[" {
			nextIdx, _, err := scanBalancedAttribute(tokens, j+1)
			if err != nil {
				return mark(true)
			}
			if memo != nil && !isAdjacentDotPreceded(tokens, j) {
				visited = append(visited, j)
			}
			sawPrefix = true
			j = nextIdx
			continue
		}
		if t.kind == tokIdent && !t.isGuillemet && leanModifiers[t.text] {
			if memo != nil && !isAdjacentDotPreceded(tokens, j) {
				visited = append(visited, j)
			}
			sawPrefix = true
			j++
			continue
		}
		break
	}
	if !sawPrefix || j >= len(tokens) {
		return mark(false)
	}
	return mark(tokens[j].kind == tokIdent && !tokens[j].isGuillemet && leanCommandStarters[tokens[j].text])
}

func isModelDeclNameToken(tok lexToken) bool {
	if tok.kind != tokIdent {
		return false
	}
	if tok.isGuillemet {
		return true
	}
	return !leanCommandStarters[tok.text] && !leanModifiers[tok.text] && tok.text != "where"
}

func extractInstanceName(tokens []lexToken, kwIdx int) (string, bool) {
	j := kwIdx + 1
	// Skip optional `(priority := ...)` or `(attr := ...)` parenthesized options.
	for j+2 < len(tokens) &&
		tokens[j].kind == tokPunct && tokens[j].text == "(" &&
		tokens[j+1].kind == tokIdent && !tokens[j+1].isGuillemet &&
		(tokens[j+1].text == "priority" || tokens[j+1].text == "attr") &&
		tokens[j+2].kind == tokPunct && tokens[j+2].text == ":=" {
		d := 0
		for j < len(tokens) {
			if isOpenDelim(tokens[j]) {
				d++
			} else if isCloseDelim(tokens[j]) {
				d--
				if d == 0 {
					j++
					break
				}
			}
			j++
		}
	}
	if j < len(tokens) && isModelDeclNameToken(tokens[j]) {
		return tokens[j].text, true
	}
	return "", false
}

func qualifyScopePrefix(scopes []scopeFrame) string {
	var parts []string
	for _, sc := range scopes {
		if (sc.kind == "namespace" || sc.kind == "section") && len(sc.segments) > 0 {
			parts = append(parts, sc.segments...)
		}
	}
	return strings.Join(parts, ".")
}

func nextAnonModelKey(scopes []scopeFrame, kind string, ordinals map[string]int) string {
	prefix := qualifyScopePrefix(scopes)
	ordKey := prefix + "\x00" + kind
	ordinals[ordKey]++
	label := kind + "#" + strconv.Itoa(ordinals[ordKey])
	if prefix == "" {
		return label
	}
	return prefix + "." + label
}

var theoremElabAttributes = map[string]bool{
	"instance":         true,
	"default_instance": true,
	"coe":              true,
	"reducible":        true,
	"semireducible":    true,
	"irreducible":      true,
	"match_pattern":    true,
	"class":            true,
}

func hasTheoremElabAttribute(pending []lexToken) bool {
	inAttr := false
	depth := 0
	for i := 0; i < len(pending); i++ {
		tok := pending[i]
		if !inAttr {
			if tok.kind == tokPunct && tok.text == "@" && i+1 < len(pending) && pending[i+1].kind == tokPunct && pending[i+1].text == "[" {
				inAttr = true
				depth = 0
				continue
			}
			continue
		}
		switch {
		case isOpenDelim(tok):
			depth++
		case isCloseDelim(tok):
			depth--
			if depth <= 0 {
				inAttr = false
			}
		case depth == 1 && tok.kind == tokIdent:
			segs := splitCleanLeanSegments(tok.text)
			if len(segs) > 0 && theoremElabAttributes[segs[len(segs)-1]] {
				return true
			}
		}
	}
	return false
}

var scopedInPrefixKinds = map[string]bool{
	"open":       true,
	"export":     true,
	"variable":   true,
	"variables":  true,
	"universe":   true,
	"universes":  true,
	"include":    true,
	"omit":       true,
	"set_option": true,
	"attribute":  true,
	"unseal":     true,
	"seal":       true,
}

func activeNamespacePath(scopes []scopeFrame) string {
	var parts []string
	for _, sc := range scopes {
		if sc.kind == "namespace" && len(sc.segments) > 0 {
			parts = append(parts, sc.segments...)
		}
	}
	return strings.Join(parts, ".")
}

func encodeCanonicalToken(raw string) string {
	if strings.Contains(raw, "\r\n") {
		raw = strings.ReplaceAll(raw, "\r\n", "\n")
	}
	return strconv.Itoa(len(raw)) + ":" + raw
}

func signedDelta(d int) string {
	if d >= 0 {
		return "+" + strconv.Itoa(d)
	}
	return strconv.Itoa(d)
}

func isLineStartToken(tok lexToken, lines []string) bool {
	if tok.line < 1 || tok.line > len(lines) {
		return false
	}
	line := lines[tok.line-1]
	col := 0
	commentDepth := 0
	for i := 0; i < len(line) && col < tok.col; {
		if commentDepth > 0 {
			if line[i] == '/' && i+1 < len(line) && line[i+1] == '-' && col+1 < tok.col {
				commentDepth++
				i += 2
				col += 2
				continue
			}
			if line[i] == '-' && i+1 < len(line) && line[i+1] == '/' && col+1 < tok.col {
				commentDepth--
				i += 2
				col += 2
				continue
			}
			_, size := utf8.DecodeRuneInString(line[i:])
			i += size
			col++
			continue
		}
		if line[i] == ' ' || line[i] == '\t' {
			i++
			col++
			continue
		}
		if line[i] == '/' && i+1 < len(line) && line[i+1] == '-' && col+1 < tok.col {
			commentDepth = 1
			i += 2
			col += 2
			if i < len(line) && col < tok.col && (line[i] == '-' || line[i] == '!') {
				i++
				col++
			}
			continue
		}
		return false
	}
	return col >= tok.col && commentDepth == 0
}

func isSameLineLayoutKeyword(tok lexToken) bool {
	if tok.kind == tokPunct && tok.text == "=>" {
		return true
	}
	if tok.kind == tokIdent && !tok.isGuillemet {
		switch tok.text {
		case "do", "then", "else", "by", "try", "repeat", "finally", "catch":
			return true
		}
	}
	return false
}

func canonicalizeModelTokens(toks []lexToken, kwIdx int, lines []string) (canonical, display string) {
	if len(toks) == 0 {
		return "", ""
	}
	if kwIdx < 0 || kwIdx >= len(toks) {
		kwIdx = 0
	}
	baseCol := toks[kwIdx].col

	// Determine whether the declaration body from kwIdx onward spans multiple lines
	// via real line-start tokens (ignoring line breaks buried inside midline block comments).
	hasBodyLineStart := false
	for j := kwIdx + 1; j < len(toks); j++ {
		if toks[j].line != toks[j-1].line && isLineStartToken(toks[j], lines) {
			hasBodyLineStart = true
			break
		}
	}

	canonParts := make([]string, 0, len(toks)+8)
	dispParts := make([]string, 0, len(toks))
	for j, tok := range toks {
		if j > kwIdx {
			if tok.line != toks[j-1].line {
				if isLineStartToken(tok, lines) {
					canonParts = append(canonParts, "\x1fL"+signedDelta(tok.col-baseCol))
				}
			} else if hasBodyLineStart && isSameLineLayoutKeyword(toks[j-1]) {
				canonParts = append(canonParts, "\x1fC"+signedDelta(tok.col-baseCol))
			}
		}
		canonParts = append(canonParts, encodeCanonicalToken(tok.text))
		dispParts = append(dispParts, normalizeSigToken(tok.text))
	}
	return strings.Join(canonParts, " "), strings.Join(dispParts, " ")
}

func endsWithScopedInToken(toks []lexToken) bool {
	if len(toks) == 0 {
		return false
	}
	last := toks[len(toks)-1]
	return last.kind == tokIdent && !last.isGuillemet && last.text == "in"
}

func isGloballyPersistentInPrefix(b *modelDeclBuilder) bool {
	if b.kind == "export" {
		return true
	}
	if b.kind != "attribute" {
		return false
	}
	openIdx := b.kwTokenIndex + 1
	if openIdx >= len(b.rawTokens) || b.rawTokens[openIdx].kind != tokPunct || b.rawTokens[openIdx].text != "[" {
		return true
	}
	depth := 1
	closeIdx := -1
	for j := openIdx + 1; j < len(b.rawTokens); j++ {
		t := b.rawTokens[j]
		if isOpenDelim(t) {
			depth++
		} else if isCloseDelim(t) {
			depth--
			if depth == 0 {
				if t.kind == tokPunct && t.text == "]" {
					closeIdx = j
				}
				break
			}
		}
	}
	if closeIdx <= openIdx+1 {
		return true
	}
	entryCount := 0
	entryStart := openIdx + 1
	depth = 0
	for j := openIdx + 1; j <= closeIdx; j++ {
		isSep := j == closeIdx || (depth == 0 && b.rawTokens[j].kind == tokPunct && b.rawTokens[j].text == ",")
		if isSep {
			if entryStart >= j {
				return true
			}
			entryCount++
			first := b.rawTokens[entryStart]
			isLocal := first.kind == tokIdent && !first.isGuillemet && first.text == "local"
			isErase := !first.isGuillemet && (first.text == "-" || strings.HasPrefix(first.text, "-"))
			if !isLocal && !isErase {
				return true
			}
			entryStart = j + 1
			continue
		}
		t := b.rawTokens[j]
		if isOpenDelim(t) {
			depth++
		} else if isCloseDelim(t) && depth > 0 {
			depth--
		}
	}
	return entryCount == 0
}

type inPrefixItem struct {
	item          seqItem
	kind          string
	scopePrefix   string
	bodyCanonical string
	startCol      int
	persisted     bool
}

type parsedModelInfo struct {
	modelDecls      []modelDecl
	importSpecs     []string
	nonProofSeq     []seqItem
	theoremContexts []theoremContext
}

type modelDeclBuilder struct {
	kind          string
	qualifiedName string
	scopePrefix   string
	anonymous     bool
	rawTokens     []lexToken
	kwTokenIndex  int
}

func (b *modelDeclBuilder) addToken(tok lexToken) {
	b.rawTokens = append(b.rawTokens, tok)
}

type scopeSeqFrame struct {
	seqIdx       int
	hasModelItem bool
	hasModifier  bool
}

type pendingTheoremContext struct {
	file            string
	fullName        string
	isPrivate       bool
	sig             string
	enclosingNS     string
	directInDigest  string
	directInDisplay string
	seqLen          int
}

func parseDeclarations(relPath string, tokens []lexToken, lines []string) ([]Declaration, []string, []ForbiddenConstruct, parsedModelInfo, error) {
	var decls []Declaration
	var imports []string
	var importSpecs []string
	var forbidden []ForbiddenConstruct
	var modelDecls []modelDecl
	var nonProofSeq []seqItem
	var seqPruned []bool
	var scopeSeqStack []scopeSeqFrame
	var pendingInChain []inPrefixItem // unpersisted items awaiting flushDanglingInChainToSeq
	var inChainCount int
	var inChainStartCol int
	var inChainDigest string
	var inChainDisplay string
	var pendingThmCtxs []pendingTheoremContext
	var scopes []scopeFrame
	var activeModel *modelDeclBuilder
	var pendingTokens []lexToken
	var headerMods []string
	scopedTermMemo := make([]int8, len(tokens))
	topCmdMemo := make([]int8, len(tokens))
	anonOrdinals := make(map[string]int)
	skipModelDecls := isRootLakefilePath(relPath)
	parenDepth := 0
	pendingPrivate := false
	pendingPublic := false
	isModuleFile := false
	inHeader := true
	inProofBody := false
	proofStartCol := 0

	lineSnippet := func(lineNo int) string {
		if lineNo >= 1 && lineNo <= len(lines) {
			return strings.TrimSpace(lines[lineNo-1])
		}
		return ""
	}
	recordForbidden := func(lineNo int, tokText string) {
		forbidden = append(forbidden, ForbiddenConstruct{
			File:    relPath,
			Line:    lineNo,
			Token:   tokText,
			Snippet: lineSnippet(lineNo),
		})
	}
	markScopesNonEmpty := func() {
		for k := range scopeSeqStack {
			scopeSeqStack[k].hasModelItem = true
		}
	}
	appendSeqItem := func(item seqItem) int {
		idx := len(nonProofSeq)
		nonProofSeq = append(nonProofSeq, item)
		seqPruned = append(seqPruned, false)
		return idx
	}
	clearPendingInChain := func() {
		pendingInChain = nil
		inChainCount = 0
		inChainStartCol = 0
		inChainDigest = ""
		inChainDisplay = ""
	}
	pushPendingIn := func(pi inPrefixItem) {
		if inChainCount == 0 {
			inChainStartCol = pi.startCol
			inChainDigest = receipt.SHA256Digest([]byte(pi.item.canonical))
			inChainDisplay = pi.item.display
			if len(inChainDisplay) > maxModelSummaryBytes+32 {
				inChainDisplay = truncateModelSummary(inChainDisplay)
			}
		} else {
			inChainDigest = receipt.SHA256Digest([]byte(inChainDigest + "\x1e" + pi.item.canonical))
			if len(inChainDisplay) < maxModelSummaryBytes+32 {
				inChainDisplay = inChainDisplay + " ; " + pi.item.display
				if len(inChainDisplay) > maxModelSummaryBytes+32 {
					inChainDisplay = truncateModelSummary(inChainDisplay)
				}
			}
		}
		inChainCount++
		if !pi.persisted {
			pendingInChain = append(pendingInChain, pi)
		}
	}
	flushDanglingInChainToSeq := func() {
		if inChainCount == 0 {
			return
		}
		if len(pendingInChain) > 0 {
			markScopesNonEmpty()
			for _, pi := range pendingInChain {
				modelDecls = append(modelDecls, modelDecl{
					file:          relPath,
					kind:          pi.kind,
					qualifiedName: nextAnonModelKey(scopes, pi.kind, anonOrdinals),
					scopePrefix:   pi.scopePrefix,
					anonymous:     true,
					bodyCanonical: pi.bodyCanonical,
					bodyDisplay:   pi.item.display,
				})
				appendSeqItem(pi.item)
			}
		}
		clearPendingInChain()
	}
	prependInChain := func(bodyCanon, bodyDisp string) (string, string) {
		if inChainCount == 0 {
			return bodyCanon, bodyDisp
		}
		return inChainDigest + "\x1d" + bodyCanon, truncateModelSummary(inChainDisplay + " ; " + bodyDisp)
	}
	flushModel := func() {
		if activeModel == nil {
			return
		}
		if len(activeModel.rawTokens) > 0 {
			bodyCanon, bodyDisp := canonicalizeModelTokens(activeModel.rawTokens, activeModel.kwTokenIndex, lines)
			if scopedInPrefixKinds[activeModel.kind] && endsWithScopedInToken(activeModel.rawTokens) {
				seqIt := seqItem{
					key:       activeModel.kind + "\x00" + activeModel.scopePrefix + "\x00" + receipt.SHA256Digest([]byte(bodyCanon)),
					canonical: activeModel.kind + "\x00" + activeModel.scopePrefix + "\x00" + bodyCanon,
					display:   bodyDisp,
				}
				persisted := false
				if isGloballyPersistentInPrefix(activeModel) {
					persistedCanon, persistedDisp := prependInChain(bodyCanon, bodyDisp)
					md := modelDecl{
						file:          relPath,
						kind:          activeModel.kind,
						qualifiedName: activeModel.qualifiedName,
						scopePrefix:   activeModel.scopePrefix,
						anonymous:     activeModel.anonymous,
						bodyCanonical: persistedCanon,
						bodyDisplay:   persistedDisp,
					}
					modelDecls = append(modelDecls, md)
					markScopesNonEmpty()
					appendSeqItem(seqItem{
						key:       modelDeclSeqKey(md),
						canonical: md.kind + "\x00" + md.scopePrefix + "\x00" + md.bodyCanonical,
						display:   md.bodyDisplay,
					})
					persisted = true
				}
				pushPendingIn(inPrefixItem{
					item:          seqIt,
					kind:          activeModel.kind,
					scopePrefix:   activeModel.scopePrefix,
					bodyCanonical: bodyCanon,
					startCol:      activeModel.rawTokens[0].col,
					persisted:     persisted,
				})
				activeModel = nil
				return
			}
			if inChainCount > 0 {
				bodyCanon, bodyDisp = prependInChain(bodyCanon, bodyDisp)
				clearPendingInChain()
			}
			md := modelDecl{
				file:          relPath,
				kind:          activeModel.kind,
				qualifiedName: activeModel.qualifiedName,
				scopePrefix:   activeModel.scopePrefix,
				anonymous:     activeModel.anonymous,
				bodyCanonical: bodyCanon,
				bodyDisplay:   bodyDisp,
			}
			modelDecls = append(modelDecls, md)
			markScopesNonEmpty()
			appendSeqItem(seqItem{
				key:       modelDeclSeqKey(md),
				canonical: md.kind + "\x00" + md.scopePrefix + "\x00" + md.bodyCanonical,
				display:   md.bodyDisplay,
			})
		}
		activeModel = nil
	}
	startModelDecl := func(kind, qName, scopePrefix string, anonymous bool, leadTokens []lexToken, kwTok lexToken) *modelDeclBuilder {
		b := &modelDeclBuilder{
			kind:          kind,
			qualifiedName: qName,
			scopePrefix:   scopePrefix,
			anonymous:     anonymous,
			rawTokens:     make([]lexToken, 0, len(leadTokens)+4),
		}
		b.rawTokens = append(b.rawTokens, leadTokens...)
		b.kwTokenIndex = len(b.rawTokens)
		b.rawTokens = append(b.rawTokens, kwTok)
		return b
	}
	pushScopeSeq := func(kind, label, canonical string, hasMod bool) {
		if skipModelDecls {
			return
		}
		idx := appendSeqItem(seqItem{
			key:       "scope\x00" + kind + "\x00" + label,
			canonical: "scope\x00" + canonical,
			display:   canonical,
		})
		scopeSeqStack = append(scopeSeqStack, scopeSeqFrame{
			seqIdx:       idx,
			hasModelItem: false,
			hasModifier:  hasMod,
		})
	}
	popScopeSeq := func(popped int, endLabel string) {
		if skipModelDecls {
			return
		}
		if popped <= 0 {
			// Partial pop of a multi-segment namespace (e.g. `namespace A.B ... end B`).
			markScopesNonEmpty()
			appendSeqItem(seqItem{
				key:       "scope\x00end\x00" + endLabel,
				canonical: "scope\x00" + endLabel,
				display:   endLabel,
			})
			return
		}
		for p := 0; p < popped && len(scopeSeqStack) > 0; p++ {
			top := scopeSeqStack[len(scopeSeqStack)-1]
			scopeSeqStack = scopeSeqStack[:len(scopeSeqStack)-1]
			if !top.hasModelItem && !top.hasModifier {
				seqPruned[top.seqIdx] = true
			} else {
				appendSeqItem(seqItem{
					key:       "scope\x00end\x00" + endLabel,
					canonical: "scope\x00" + endLabel,
					display:   endLabel,
				})
			}
		}
	}

	for i := 0; i < len(tokens); {
		tok := tokens[i]

		if parenDepth > 0 {
			if activeModel != nil {
				activeModel.addToken(tok)
			}
			if isOpenDelim(tok) {
				parenDepth++
			} else if isCloseDelim(tok) {
				parenDepth--
			}
			i++
			continue
		}

		// Collect Lean 4 module header imports strictly before any non-header command
		// so trailing `import` tokens inside expressions/bodies can never spoof coverage.
		if inHeader {
			if tok.kind == tokIdent && !tok.isGuillemet {
				if tok.text == "module" {
					isModuleFile = true
					if !skipModelDecls {
						importSpecs = append(importSpecs, "module")
					}
					i++
					continue
				}
				if (tok.text == "public" || tok.text == "meta" || tok.text == "all") && isHeaderImportModifier(tokens, i) {
					headerMods = append(headerMods, tok.text)
					i++
					continue
				}
				if tok.text == "import" {
					importLine := tok.line
					i++
					importAll := false
					if i < len(tokens) && tokens[i].kind == tokIdent && !tokens[i].isGuillemet && tokens[i].text == "all" {
						importAll = true
						i++
					}
					if i >= len(tokens) || tokens[i].kind != tokIdent {
						return nil, nil, nil, parsedModelInfo{}, fmt.Errorf("expected module name after import at line %d", importLine)
					}
					modName, ok := canonicalizeLeanModuleName(tokens[i].text)
					if !ok {
						return nil, nil, nil, parsedModelInfo{}, fmt.Errorf("unsafe imported module name %q at line %d", tokens[i].text, tokens[i].line)
					}
					imports = append(imports, modName)
					if !skipModelDecls {
						specParts := make([]string, 0, len(headerMods)+3)
						specParts = append(specParts, headerMods...)
						specParts = append(specParts, "import")
						if importAll {
							specParts = append(specParts, "all")
						}
						specParts = append(specParts, modName)
						importSpecs = append(importSpecs, strings.Join(specParts, " "))
					}
					headerMods = nil
					i++
					continue
				}
			}
			headerMods = nil
			inHeader = false
		}

		// Keep indented term-level `open ... in` / `set_option ... in` prefixes inside
		// the active model declaration or theorem proof body, while breaking out of
		// proof bodies when a scoped prefix starts at or left of proofStartCol.
		if activeModel != nil || (inProofBody && tok.col > proofStartCol) {
			if inIdx, ok := matchScopedTermInPrefix(tokens, i, scopedTermMemo); ok {
				d := 0
				for j := i; j <= inIdx; j++ {
					t := tokens[j]
					if d == 0 && t.kind == tokIdent && !t.isGuillemet && forbiddenTopLevelMetaCommands[t.text] {
						recordForbidden(t.line, t.text)
					}
					if isOpenDelim(t) {
						d++
					} else if isCloseDelim(t) && d > 0 {
						d--
					}
					if activeModel != nil {
						activeModel.addToken(t)
					}
				}
				i = inIdx + 1
				continue
			}
		}

		// Attributes: @[ ... ] (balanced brackets).
		if tok.kind == tokPunct && tok.text == "@" && i+1 < len(tokens) && tokens[i+1].kind == tokPunct && tokens[i+1].text == "[" {
			nextIdx, attrForbidden, attrErr := scanBalancedAttribute(tokens, i+1)
			if attrErr != nil {
				return nil, nil, nil, parsedModelInfo{}, attrErr
			}
			for _, ft := range attrForbidden {
				recordForbidden(ft.line, "@["+ft.text+"]")
			}
			if (activeModel != nil || inProofBody) && !startsTopLevelCommand(tokens, i, topCmdMemo) {
				if activeModel != nil {
					for j := i; j < nextIdx; j++ {
						activeModel.addToken(tokens[j])
					}
				}
				i = nextIdx
				continue
			}
			flushModel()
			inProofBody = false
			pendingTokens = append(pendingTokens, tokens[i:nextIdx]...)
			i = nextIdx
			continue
		}

		if tok.kind == tokIdent && !tok.isGuillemet {
			if forbiddenTopLevelMetaCommands[tok.text] {
				flushModel()
				inProofBody = false
				recordForbidden(tok.line, tok.text)
				if !skipModelDecls {
					scopePrefix := qualifyScopePrefix(scopes)
					activeModel = startModelDecl(tok.text, nextAnonModelKey(scopes, tok.text, anonOrdinals), scopePrefix, true, pendingTokens, tok)
				}
				pendingPrivate = false
				pendingPublic = false
				pendingTokens = nil
				i++
				continue
			}

			precededByAdjacentDot := i > 0 && tokens[i-1].kind == tokPunct && tokens[i-1].text == "." && tokens[i-1].end == tok.start
			if precededByAdjacentDot && (activeModel != nil || inProofBody) {
				if activeModel != nil {
					activeModel.addToken(tok)
				}
				i++
				continue
			}

			if leanModifiers[tok.text] {
				if (activeModel != nil || inProofBody) && !startsTopLevelCommand(tokens, i, topCmdMemo) {
					if activeModel != nil {
						activeModel.addToken(tok)
					}
					i++
					continue
				}
				flushModel()
				inProofBody = false
				switch tok.text {
				case "private":
					pendingPrivate = true
				case "public":
					pendingPublic = true
				}
				pendingTokens = append(pendingTokens, tok)
				i++
				continue
			}

			if tok.text == "attribute" {
				flushModel()
				inProofBody = false
				var attrEnd int
				hasBrackets := i+1 < len(tokens) && tokens[i+1].kind == tokPunct && tokens[i+1].text == "["
				if hasBrackets {
					nextIdx, attrForbidden, attrErr := scanBalancedAttribute(tokens, i+1)
					if attrErr != nil {
						return nil, nil, nil, parsedModelInfo{}, attrErr
					}
					for _, ft := range attrForbidden {
						recordForbidden(ft.line, "attribute["+ft.text+"]")
					}
					attrEnd = nextIdx
				}
				if !skipModelDecls {
					scopePrefix := qualifyScopePrefix(scopes)
					activeModel = startModelDecl("attribute", nextAnonModelKey(scopes, "attribute", anonOrdinals), scopePrefix, true, pendingTokens, tok)
					if hasBrackets {
						for j := i + 1; j < attrEnd; j++ {
							activeModel.addToken(tokens[j])
						}
					}
				}
				pendingPrivate = false
				pendingPublic = false
				pendingTokens = nil
				if hasBrackets {
					i = attrEnd
				} else {
					i++
				}
				continue
			}

			switch tok.text {
			case "namespace":
				flushModel()
				flushDanglingInChainToSeq()
				inProofBody = false
				hasMod := len(pendingTokens) > 0
				pendingPrivate = false
				pendingPublic = false
				pendingTokens = nil
				i++
				if i < len(tokens) && tokens[i].kind == tokIdent && !leanCommandStarters[tokens[i].text] {
					segs := splitLeanName(tokens[i].text)
					if len(segs) > 0 {
						scopes = append(scopes, scopeFrame{kind: "namespace", segments: segs})
						name := strings.Join(segs, ".")
						pushScopeSeq("namespace", name, "namespace "+name, hasMod)
					}
					i++
				}
				continue

			case "section":
				flushModel()
				flushDanglingInChainToSeq()
				inProofBody = false
				isPubSec := pendingPublic && !pendingPrivate
				hasMod := len(pendingTokens) > 0
				var modTexts []string
				for _, pt := range pendingTokens {
					modTexts = append(modTexts, normalizeSigToken(pt.text))
				}
				pendingPrivate = false
				pendingPublic = false
				pendingTokens = nil
				secLine := tok.line
				i++
				secPrefix := ""
				if len(modTexts) > 0 {
					secPrefix = strings.Join(modTexts, " ") + " "
				}
				if i < len(tokens) && tokens[i].line == secLine && tokens[i].kind == tokIdent &&
					!leanCommandStarters[tokens[i].text] && !leanModifiers[tokens[i].text] {
					segs := splitLeanName(tokens[i].text)
					scopes = append(scopes, scopeFrame{kind: "section", segments: segs, isPublic: isPubSec})
					name := strings.Join(segs, ".")
					pushScopeSeq("section", name, secPrefix+"section "+name, hasMod)
					i++
				} else {
					scopes = append(scopes, scopeFrame{kind: "section", isPublic: isPubSec})
					pushScopeSeq("section", "", secPrefix+"section", hasMod)
				}
				continue

			case "mutual":
				flushModel()
				flushDanglingInChainToSeq()
				inProofBody = false
				hasMod := len(pendingTokens) > 0
				pendingPrivate = false
				pendingPublic = false
				pendingTokens = nil
				scopes = append(scopes, scopeFrame{kind: "mutual"})
				pushScopeSeq("mutual", "", "mutual", hasMod)
				i++
				continue

			case "end":
				flushModel()
				flushDanglingInChainToSeq()
				inProofBody = false
				pendingPrivate = false
				pendingPublic = false
				pendingTokens = nil
				endLine := tok.line
				prevScopeLen := len(scopes)
				i++
				endLabel := "end"
				if i < len(tokens) && tokens[i].line == endLine && tokens[i].kind == tokIdent &&
					!leanCommandStarters[tokens[i].text] && !leanModifiers[tokens[i].text] {
					segs := splitLeanName(tokens[i].text)
					scopes = popNamedScope(scopes, segs)
					endLabel = "end " + strings.Join(segs, ".")
					i++
				} else if len(scopes) > 0 {
					scopes = scopes[:len(scopes)-1]
				}
				popScopeSeq(prevScopeLen-len(scopes), endLabel)
				continue

			case "theorem", "lemma", "axiom":
				flushModel()
				inProofBody = false
				declKind := DeclarationKind(tok.text)
				declLine := tok.line
				startCol := tok.col
				if len(pendingTokens) > 0 && pendingTokens[0].col < startCol {
					startCol = pendingTokens[0].col
				}
				if inChainCount > 0 && inChainStartCol < startCol {
					startCol = inChainStartCol
				}
				isPriv := pendingPrivate || (isModuleFile && !pendingPublic && !inPublicSection(scopes))
				leadToks := pendingTokens
				pendingPrivate = false
				pendingPublic = false
				pendingTokens = nil
				i++
				if i >= len(tokens) || tokens[i].kind != tokIdent {
					return nil, nil, nil, parsedModelInfo{}, fmt.Errorf("expected declaration name after %s at line %d", declKind, declLine)
				}
				rawName := tokens[i].text
				i++
				fullName := qualifyName(scopes, rawName)

				// Consume any one-shot `... in` prefix chain strictly for this declaration.
				var directInDigest, directInDisplay string
				if inChainCount > 0 {
					if !skipModelDecls {
						directInDigest = inChainDigest
						directInDisplay = truncateModelSummary(inChainDisplay)
					}
					clearPendingInChain()
				}

				if !skipModelDecls && hasTheoremElabAttribute(leadToks) {
					scopePrefix := qualifyScopePrefix(scopes)
					attrBuilder := &modelDeclBuilder{
						kind:          "attribute",
						qualifiedName: nextAnonModelKey(scopes, "attribute", anonOrdinals),
						scopePrefix:   scopePrefix,
						anonymous:     true,
						rawTokens:     make([]lexToken, 0, len(leadToks)+1),
					}
					attrBuilder.rawTokens = append(attrBuilder.rawTokens, leadToks...)
					attrBuilder.rawTokens = append(attrBuilder.rawTokens, lexToken{kind: tokIdent, text: fullName, line: declLine, col: tok.col})
					activeModel = attrBuilder
					flushModel()
				}

				sig, nextIdx, sigErr := extractSignature(declKind, fullName, declLine, tokens, i, scopedTermMemo)
				if sigErr != nil {
					return nil, nil, nil, parsedModelInfo{}, sigErr
				}
				decls = append(decls, Declaration{
					File:                relPath,
					Line:                declLine,
					Kind:                declKind,
					Name:                rawName,
					FullName:            fullName,
					Private:             isPriv,
					SignatureNormalized: sig,
				})
				if !skipModelDecls {
					pendingThmCtxs = append(pendingThmCtxs, pendingTheoremContext{
						file:            relPath,
						fullName:        fullName,
						isPrivate:       isPriv,
						sig:             sig,
						enclosingNS:     activeNamespacePath(scopes),
						directInDigest:  directInDigest,
						directInDisplay: directInDisplay,
						seqLen:          len(nonProofSeq),
					})
				}
				if declKind != DeclAxiom {
					inProofBody = true
					proofStartCol = startCol
				}
				i = nextIdx
				continue

			case "example":
				flushModel()
				startCol := tok.col
				if len(pendingTokens) > 0 && pendingTokens[0].col < startCol {
					startCol = pendingTokens[0].col
				}
				if inChainCount > 0 && inChainStartCol < startCol {
					startCol = inChainStartCol
				}
				clearPendingInChain()
				pendingPrivate = false
				pendingPublic = false
				pendingTokens = nil
				inProofBody = true
				proofStartCol = startCol
				i++
				continue

			case "import":
				flushModel()
				clearPendingInChain()
				inProofBody = false
				pendingPrivate = false
				pendingPublic = false
				pendingTokens = nil
				i++
				continue

			case "def", "abbrev", "irreducible_def", "opaque", "structure", "inductive", "coinductive", "class", "instance", "alias":
				// Standalone `deriving instance Class for Type` keeps `instance` inside the deriving directive.
				if activeModel != nil && activeModel.kind == "deriving" && tok.text == "instance" && len(activeModel.rawTokens) == activeModel.kwTokenIndex+1 {
					activeModel.addToken(tok)
					i++
					continue
				}
				flushModel()
				inProofBody = false
				kind := tok.text
				isClassCompound := kind == "class" && i+1 < len(tokens) && tokens[i+1].kind == tokIdent && !tokens[i+1].isGuillemet &&
					(tokens[i+1].text == "inductive" || tokens[i+1].text == "abbrev")
				if !skipModelDecls {
					scopePrefix := qualifyScopePrefix(scopes)
					kwIdx := i
					if isClassCompound {
						kwIdx = i + 1
					}
					nameIdx := kwIdx + 1
					var qName string
					anon := false
					switch {
					case kind == "instance":
						if rawName, ok := extractInstanceName(tokens, i); ok {
							qName = qualifyName(scopes, rawName)
						} else {
							qName = nextAnonModelKey(scopes, kind, anonOrdinals)
							anon = true
						}
					case nameIdx < len(tokens) && isModelDeclNameToken(tokens[nameIdx]):
						qName = qualifyName(scopes, tokens[nameIdx].text)
					default:
						qName = nextAnonModelKey(scopes, kind, anonOrdinals)
						anon = true
					}
					activeModel = startModelDecl(kind, qName, scopePrefix, anon, pendingTokens, tok)
					if isClassCompound {
						activeModel.addToken(tokens[i+1])
					}
				}
				if isClassCompound {
					i++
				}
				pendingPrivate = false
				pendingPublic = false
				pendingTokens = nil
				i++
				continue

			case "deriving", "open", "export", "variable", "variables", "universe", "universes",
				"include", "omit", "set_option", "register_option", "register_builtin_option",
				"register_simp_attr", "register_label_attr", "declare_config_elab",
				"declare_simp_like_tactic", "gen_injective_theorems",
				"unseal", "seal", "unif_hint", "binder_predicate", "notation3", "run_cmd":
				flushModel()
				inProofBody = false
				if !skipModelDecls {
					scopePrefix := qualifyScopePrefix(scopes)
					activeModel = startModelDecl(tok.text, nextAnonModelKey(scopes, tok.text, anonOrdinals), scopePrefix, true, pendingTokens, tok)
				}
				pendingPrivate = false
				pendingPublic = false
				pendingTokens = nil
				i++
				continue
			}
		}

		if tok.kind == tokPunct && tok.text == "#" {
			if inIdx := findHashInPrefixEnd(tokens, i); inIdx >= 0 {
				flushModel()
				inProofBody = false
				if !skipModelDecls {
					scopePrefix := qualifyScopePrefix(scopes)
					bodyCanon, bodyDisp := canonicalizeModelTokens(tokens[i:inIdx+1], 0, lines)
					pushPendingIn(inPrefixItem{
						item: seqItem{
							key:       "#prefix\x00" + scopePrefix + "\x00" + receipt.SHA256Digest([]byte(bodyCanon)),
							canonical: "#prefix\x00" + scopePrefix + "\x00" + bodyCanon,
							display:   bodyDisp,
						},
						kind:          "prefix",
						scopePrefix:   scopePrefix,
						bodyCanonical: bodyCanon,
						startCol:      tok.col,
					})
				}
				pendingPrivate = false
				pendingPublic = false
				pendingTokens = nil
				i = inIdx + 1
				continue
			}
			if isTopLevelCommandStart(tokens, i) {
				flushModel()
				flushDanglingInChainToSeq()
				inProofBody = false
				pendingPrivate = false
				pendingPublic = false
				pendingTokens = nil
				i++
				continue
			}
		}

		if activeModel == nil && !inProofBody && inChainCount > 0 {
			if inIdx := findChainedPrefixInToken(tokens, i); inIdx >= 0 {
				if !skipModelDecls {
					scopePrefix := qualifyScopePrefix(scopes)
					bodyCanon, bodyDisp := canonicalizeModelTokens(tokens[i:inIdx+1], 0, lines)
					pushPendingIn(inPrefixItem{
						item: seqItem{
							key:       "prefix\x00" + scopePrefix + "\x00" + receipt.SHA256Digest([]byte(bodyCanon)),
							canonical: "prefix\x00" + scopePrefix + "\x00" + bodyCanon,
							display:   bodyDisp,
						},
						kind:          "prefix",
						scopePrefix:   scopePrefix,
						bodyCanonical: bodyCanon,
						startCol:      tok.col,
					})
				}
				pendingPrivate = false
				pendingPublic = false
				pendingTokens = nil
				i = inIdx + 1
				continue
			}
			flushDanglingInChainToSeq()
		}

		pendingPrivate = false
		pendingPublic = false
		pendingTokens = nil
		if isOpenDelim(tok) {
			parenDepth++
		} else if isCloseDelim(tok) {
			return nil, nil, nil, parsedModelInfo{}, fmt.Errorf("unmatched closing delimiter %q at line %d", tok.text, tok.line)
		}
		if activeModel != nil {
			activeModel.addToken(tok)
		}
		i++
	}

	if parenDepth != 0 {
		return nil, nil, nil, parsedModelInfo{}, fmt.Errorf("unbalanced delimiter in lean file %q", relPath)
	}
	flushModel()
	flushDanglingInChainToSeq()

	// Prune any unclosed empty unmodified scopes at EOF so a new theorem inside an
	// unclosed `section` at EOF emits zero false positives.
	for len(scopeSeqStack) > 0 {
		top := scopeSeqStack[len(scopeSeqStack)-1]
		scopeSeqStack = scopeSeqStack[:len(scopeSeqStack)-1]
		if !top.hasModelItem && !top.hasModifier {
			seqPruned[top.seqIdx] = true
		}
	}

	// Materialize pruned non-proof sequence and O(n) rolling-hash theorem contexts.
	var filteredSeq []seqItem
	var thmContexts []theoremContext
	if !skipModelDecls {
		prefixMap := make([]int, len(nonProofSeq)+1)
		filteredSeq = make([]seqItem, 0, len(nonProofSeq))
		for idx, item := range nonProofSeq {
			if !seqPruned[idx] {
				filteredSeq = append(filteredSeq, item)
			}
			prefixMap[idx+1] = len(filteredSeq)
		}
		if len(pendingThmCtxs) > 0 {
			prefixDigests := make([]string, len(filteredSeq)+1)
			for k, item := range filteredSeq {
				prefixDigests[k+1] = receipt.SHA256Digest([]byte(prefixDigests[k] + "\x1e" + item.canonical))
			}
			thmContexts = make([]theoremContext, 0, len(pendingThmCtxs))
			for _, ptc := range pendingThmCtxs {
				endIdx := prefixMap[ptc.seqLen]
				tailStart := max(0, endIdx-3)
				var tailDisp string
				if endIdx > tailStart {
					parts := make([]string, endIdx-tailStart)
					for j := tailStart; j < endIdx; j++ {
						parts[j-tailStart] = filteredSeq[j].display
					}
					tailDisp = truncateModelSummary(strings.Join(parts, " ; "))
				}
				thmContexts = append(thmContexts, theoremContext{
					file:            ptc.file,
					fullName:        ptc.fullName,
					isPrivate:       ptc.isPrivate,
					sig:             ptc.sig,
					enclosingNS:     ptc.enclosingNS,
					directInDigest:  ptc.directInDigest,
					directInDisplay: ptc.directInDisplay,
					seqEnd:          endIdx,
					seqDigest:       prefixDigests[endIdx],
					tailDisplay:     tailDisp,
				})
			}
		}
	}

	sort.Strings(imports)
	imports = slices.Compact(imports)
	sort.Strings(importSpecs)
	importSpecs = slices.Compact(importSpecs)
	return decls, imports, forbidden, parsedModelInfo{
		modelDecls:      modelDecls,
		importSpecs:     importSpecs,
		nonProofSeq:     filteredSeq,
		theoremContexts: thmContexts,
	}, nil
}

func isForbiddenLeanAttribute(ident string) bool {
	segs := splitCleanLeanSegments(ident)
	if len(segs) == 0 {
		return false
	}
	return forbiddenLeanAttributes[segs[len(segs)-1]]
}

func scanBalancedAttribute(tokens []lexToken, openBracketIdx int) (int, []lexToken, error) {
	depth := 0
	startLine := tokens[openBracketIdx].line
	var found []lexToken
	for i := openBracketIdx; i < len(tokens); i++ {
		tok := tokens[i]
		switch {
		case isOpenDelim(tok):
			depth++
		case isCloseDelim(tok):
			depth--
			if depth == 0 {
				return i + 1, found, nil
			}
		case depth == 1 && tok.kind == tokIdent && isForbiddenLeanAttribute(tok.text):
			found = append(found, tok)
		}
	}
	return len(tokens), nil, fmt.Errorf("unterminated attribute @[...] starting at line %d", startLine)
}

func splitLeanName(name string) []string {
	parts := strings.Split(name, ".")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func popNamedScope(scopes []scopeFrame, target []string) []scopeFrame {
	if len(scopes) == 0 || len(target) == 0 {
		return scopes
	}
	// Match segments from the end of target against the top of the scope stack.
	rem := slices.Clone(target)
	for len(rem) > 0 && len(scopes) > 0 {
		top := scopes[len(scopes)-1]
		if len(top.segments) == 0 {
			scopes = scopes[:len(scopes)-1]
			continue
		}
		if len(top.segments) <= len(rem) && slices.Equal(top.segments, rem[len(rem)-len(top.segments):]) {
			rem = rem[:len(rem)-len(top.segments)]
			scopes = scopes[:len(scopes)-1]
			continue
		}
		// Partial pop of a multi-segment namespace (e.g. namespace A.B ... end B).
		if top.kind == "namespace" && len(rem) < len(top.segments) &&
			slices.Equal(top.segments[len(top.segments)-len(rem):], rem) {
			scopes[len(scopes)-1].segments = slices.Clone(top.segments[:len(top.segments)-len(rem)])
			return scopes
		}
		break
	}
	return scopes
}

func qualifyName(scopes []scopeFrame, rawName string) string {
	if strings.HasPrefix(rawName, "_root_.") {
		return strings.TrimPrefix(rawName, "_root_.")
	}
	var prefix []string
	for _, sc := range scopes {
		if sc.kind == "namespace" {
			prefix = append(prefix, sc.segments...)
		}
	}
	if len(prefix) == 0 {
		return rawName
	}
	return strings.Join(prefix, ".") + "." + rawName
}

func extractSignature(kind DeclarationKind, fullName string, declLine int, tokens []lexToken, startIdx int, scopedTermMemo []int8) (string, int, error) {
	depth := 0
	var sigTokens []string

	if kind == DeclAxiom {
		i := startIdx
		for i < len(tokens) {
			tok := tokens[i]
			if depth == 0 && isTopLevelCommandStart(tokens, i) {
				break
			}
			if isOpenDelim(tok) {
				depth++
			} else if isCloseDelim(tok) && depth > 0 {
				depth--
			}
			sigTokens = append(sigTokens, normalizeSigToken(tok.text))
			i++
		}
		if depth != 0 {
			return "", i, fmt.Errorf("unbalanced delimiters in axiom %q signature at line %d", fullName, declLine)
		}
		if len(sigTokens) == 0 {
			return "", i, fmt.Errorf("empty signature for axiom %q at line %d", fullName, declLine)
		}
		return strings.Join(sigTokens, " "), i, nil
	}

	// theorem or lemma: collect until top-level ":=" or "where". If a depth-0
	// "|", "let", "letI", "let_fun", "let_tmp", "let_delayed", "have", "haveI",
	// "match", or "by" appears before ":="/"where", collect all normalized tokens
	// up to the next top-level command boundary so expressions like `|x| <= 1`,
	// `letI y := 1; y = 1`, `let y := 1; open Nat in succ y = 2`, `haveI ... := ...`,
	// `match ... with | ...`, or `by obtain h := ...; exact P` never truncate the signature.
	foundTerminator := false
	fullDecl := false
	i := startIdx
	for i < len(tokens) {
		tok := tokens[i]
		if depth == 0 {
			if fullDecl {
				if inIdx, ok := matchScopedTermInPrefix(tokens, i, scopedTermMemo); ok {
					for j := i; j <= inIdx; j++ {
						sigTokens = append(sigTokens, normalizeSigToken(tokens[j].text))
					}
					i = inIdx + 1
					continue
				}
				if isTopLevelCommandStart(tokens, i) {
					break
				}
			} else {
				if (tok.kind == tokPunct && tok.text == ":=") ||
					(tok.kind == tokIdent && !tok.isGuillemet && tok.text == "where") {
					foundTerminator = true
					i++ // consume terminator so outer loop scans proof body next
					break
				}
				if isSignatureFallbackTrigger(tok) {
					fullDecl = true
					foundTerminator = true
				}
			}
		}
		if isOpenDelim(tok) {
			depth++
		} else if isCloseDelim(tok) {
			if depth == 0 {
				return "", i, fmt.Errorf("unmatched closing delimiter %q in %s %q signature at line %d", tok.text, kind, fullName, declLine)
			}
			depth--
		}
		sigTokens = append(sigTokens, normalizeSigToken(tok.text))
		i++
	}
	if depth != 0 {
		return "", i, fmt.Errorf("unbalanced delimiters in %s %q signature at line %d", kind, fullName, declLine)
	}
	if !foundTerminator {
		return "", i, fmt.Errorf("unterminated %s %q signature starting at line %d", kind, fullName, declLine)
	}
	if len(sigTokens) == 0 {
		return "", i, fmt.Errorf("empty signature for %s %q at line %d", kind, fullName, declLine)
	}
	return strings.Join(sigTokens, " "), i, nil
}

var signatureFallbackTriggerIdents = map[string]bool{
	"let":         true,
	"letI":        true,
	"let_fun":     true,
	"let_tmp":     true,
	"let_delayed": true,
	"have":        true,
	"haveI":       true,
	"match":       true,
	"by":          true,
}

func isSignatureFallbackTrigger(tok lexToken) bool {
	if tok.kind == tokPunct && tok.text == "|" {
		return true
	}
	return tok.kind == tokIdent && !tok.isGuillemet && signatureFallbackTriggerIdents[tok.text]
}

// findScopedInToken checks whether tokens[idx] starts a depth-0 `open ... in`
// or `set_option ... in` clause before any other top-level command boundary,
// returning the index of the matching `in` token.
func findScopedInToken(tokens []lexToken, idx int) (int, bool) {
	if idx < 0 || idx >= len(tokens) {
		return 0, false
	}
	head := tokens[idx]
	if head.kind != tokIdent || head.isGuillemet || (head.text != "open" && head.text != "set_option") {
		return 0, false
	}
	d := 0
	for j := idx + 1; j < len(tokens); j++ {
		t := tokens[j]
		if d == 0 {
			if t.kind == tokIdent && !t.isGuillemet && t.text == "in" {
				return j, true
			}
			if j == idx+1 && head.text == "open" && t.kind == tokIdent && !t.isGuillemet && t.text == "scoped" {
				continue
			}
			if isTopLevelCommandStart(tokens, j) {
				return 0, false
			}
		}
		if isOpenDelim(t) {
			d++
		} else if isCloseDelim(t) {
			if d == 0 {
				return 0, false
			}
			d--
		}
	}
	return 0, false
}

// findHashInPrefixEnd checks whether tokens[hashIdx] begins an adjacent `#<cmd> ... in`
// prefix (e.g. `#guard_msgs in`, `#guard_msgs (drop info) in`, `#count_heartbeats in`)
// ending with a depth-0 `in` token right before a top-level command or another chained
// `... in` prefix. Returns the index of `in` (or -1 if none).
func findHashInPrefixEnd(tokens []lexToken, hashIdx int) int {
	if hashIdx < 0 || hashIdx >= len(tokens) || tokens[hashIdx].kind != tokPunct || tokens[hashIdx].text != "#" {
		return -1
	}
	if hashIdx > 0 {
		prev := tokens[hashIdx-1]
		onNewLine := tokens[hashIdx].line != prev.line
		afterIn := prev.kind == tokIdent && !prev.isGuillemet && prev.text == "in"
		if !onNewLine && !afterIn {
			return -1
		}
	}
	return findChainedPrefixInTokenBounded(tokens, hashIdx, 0)
}

// findChainedPrefixInToken checks whether tokens[idx] starts a single-command `... in`
// prefix (either `#<cmd> ... in` or `<ident> ... in`, stopping before `:=`, `by`, or
// another command start) whose `in` token leads (directly or via further chained `... in`)
// to a top-level command start. Returns the index of `in` (or -1 if none).
func findChainedPrefixInToken(tokens []lexToken, idx int) int {
	return findChainedPrefixInTokenBounded(tokens, idx, 0)
}

func leadsToTopLevelCommand(tokens []lexToken, idx, depth int) bool {
	if depth >= 32 || idx < 0 || idx >= len(tokens) {
		return false
	}
	if isTopLevelCommandStart(tokens, idx) {
		if nextIn, chained := findScopedInToken(tokens, idx); chained {
			return leadsToTopLevelCommand(tokens, nextIn+1, depth+1)
		}
		return true
	}
	return findChainedPrefixInTokenBounded(tokens, idx, depth+1) >= 0
}

func findChainedPrefixInTokenBounded(tokens []lexToken, idx, depth int) int {
	if depth >= 32 || idx < 0 || idx >= len(tokens) {
		return -1
	}
	var startScan int
	tok := tokens[idx]
	switch {
	case tok.kind == tokPunct && tok.text == "#":
		if idx+1 >= len(tokens) || tokens[idx+1].start != tok.end || tokens[idx+1].kind != tokIdent || tokens[idx+1].isGuillemet {
			return -1
		}
		startScan = idx + 2
	case tok.kind == tokIdent && !tok.isGuillemet:
		switch tok.text {
		case "in", "by", "let", "have", "match", "fun", "if", "do":
			return -1
		}
		startScan = idx + 1
	default:
		return -1
	}
	d := 0
	for j := startScan; j < len(tokens); j++ {
		t := tokens[j]
		if d == 0 {
			isInTok := t.kind == tokIdent && !t.isGuillemet && t.text == "in"
			allowOpenAtCol := (j == startScan || (tok.kind == tokPunct && tok.text == "#" && isCloseDelim(tokens[j-1]))) && isOpenDelim(t)
			if t.line != tokens[j-1].line && t.col <= tok.col && !isInTok && !allowOpenAtCol {
				return -1
			}
			if isInTok {
				if leadsToTopLevelCommand(tokens, j+1, depth+1) {
					return j
				}
				return -1
			}
			if (t.kind == tokPunct && t.text == ":=") || (t.kind == tokIdent && !t.isGuillemet && t.text == "by") {
				return -1
			}
			if t.kind == tokPunct && t.text == "#" && j+1 < len(tokens) && tokens[j+1].start == t.end && tokens[j+1].kind == tokIdent {
				return -1
			}
			if j == idx+1 && tok.kind == tokIdent && tok.text == "open" && t.kind == tokIdent && !t.isGuillemet && t.text == "scoped" {
				continue
			}
			if isTopLevelCommandStart(tokens, j) {
				return -1
			}
		}
		if isOpenDelim(t) {
			d++
		} else if isCloseDelim(t) {
			if d == 0 {
				return -1
			}
			d--
		}
	}
	return -1
}

// matchScopedTermInPrefix reports whether tokens[idx] begins a term-level
// `open ... in` or `set_option ... in` prefix (not a top-level command prefix
// before another declaration) and returns the index of the first `in` token.
// memo, when non-nil (length len(tokens)), caches resolved chain nodes
// (1 = term-level, -1 = command-level) so repeated `open ... in` chains are O(n).
func matchScopedTermInPrefix(tokens []lexToken, idx int, memo []int8) (int, bool) {
	if memo != nil && idx >= 0 && idx < len(memo) {
		switch memo[idx] {
		case -1:
			return 0, false
		case 1:
			if firstIn, ok := findScopedInToken(tokens, idx); ok {
				return firstIn, true
			}
			return 0, false
		}
	}
	firstIn, ok := findScopedInToken(tokens, idx)
	if !ok {
		return 0, false
	}
	var visited []int
	if memo != nil {
		visited = append(visited, idx)
	}
	mark := func(val int8) {
		for _, v := range visited {
			memo[v] = val
		}
	}
	curIn := firstIn
	for {
		next := curIn + 1
		if next >= len(tokens) {
			mark(-1)
			return 0, false
		}
		if !isTopLevelCommandStart(tokens, next) {
			if findChainedPrefixInToken(tokens, next) >= 0 {
				mark(-1)
				return 0, false
			}
			mark(1)
			return firstIn, true
		}
		if memo != nil && memo[next] != 0 {
			val := memo[next]
			mark(val)
			if val == 1 {
				return firstIn, true
			}
			return 0, false
		}
		nextIn, chained := findScopedInToken(tokens, next)
		if !chained {
			mark(-1)
			return 0, false
		}
		if memo != nil {
			visited = append(visited, next)
		}
		curIn = nextIn
	}
}

func normalizeSigToken(s string) string {
	if !strings.ContainsAny(s, "\r\n\t") {
		return s
	}
	r := strings.NewReplacer("\r\n", `\n`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return r.Replace(s)
}

// CompareSignatures compares base and head Lean 4 declarations for theorem-signature
// anti-drift and unapproved axiom introduction. It flags deleted base theorems/lemmas,
// modified theorem/lemma signatures, newly introduced axioms, and modified base axioms.
// Adding new theorems/lemmas or editing proof bodies produces zero violations.
func CompareSignatures(baseDecls, headDecls []Declaration) []DriftViolation {
	baseTheorems := make(map[string][]Declaration)
	headTheorems := make(map[string][]Declaration)
	baseAxioms := make(map[string][]Declaration)
	headAxioms := make(map[string][]Declaration)
	nameSet := make(map[string]struct{})

	for _, d := range baseDecls {
		nameSet[d.FullName] = struct{}{}
		if d.Kind == DeclAxiom {
			baseAxioms[d.FullName] = append(baseAxioms[d.FullName], d)
		} else {
			baseTheorems[d.FullName] = append(baseTheorems[d.FullName], d)
		}
	}
	for _, d := range headDecls {
		nameSet[d.FullName] = struct{}{}
		if d.Kind == DeclAxiom {
			headAxioms[d.FullName] = append(headAxioms[d.FullName], d)
		} else {
			headTheorems[d.FullName] = append(headTheorems[d.FullName], d)
		}
	}

	names := make([]string, 0, len(nameSet))
	for name := range nameSet {
		names = append(names, name)
	}
	sort.Strings(names)

	var violations []DriftViolation
	for _, name := range names {
		if len(baseTheorems[name]) > 0 {
			violations = append(violations, compareTheoremGroup(name, baseTheorems[name], headTheorems[name])...)
		}
		if len(headAxioms[name]) > 0 {
			violations = append(violations, compareAxiomGroup(name, baseAxioms[name], headAxioms[name])...)
		}
	}
	return violations
}

func sortDeclSlice(in []Declaration) []Declaration {
	out := slices.Clone(in)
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
		if out[i].Private != out[j].Private {
			return !out[i].Private && out[j].Private
		}
		return out[i].SignatureNormalized < out[j].SignatureNormalized
	})
	return out
}

func matchExactSignatures(baseList, headList []Declaration) (unmatchedBase, unmatchedHead []Declaration) {
	bSorted := sortDeclSlice(baseList)
	hSorted := sortDeclSlice(headList)
	bUsed := make([]bool, len(bSorted))
	hUsed := make([]bool, len(hSorted))

	// First pass: exact (File, Private, SignatureNormalized) match.
	for bi, b := range bSorted {
		for hi, h := range hSorted {
			if hUsed[hi] {
				continue
			}
			if b.File == h.File && b.Private == h.Private && b.SignatureNormalized == h.SignatureNormalized {
				bUsed[bi] = true
				hUsed[hi] = true
				break
			}
		}
	}
	// Second pass: exact (Private, SignatureNormalized) match across files.
	for bi, b := range bSorted {
		if bUsed[bi] {
			continue
		}
		for hi, h := range hSorted {
			if hUsed[hi] {
				continue
			}
			if b.Private == h.Private && b.SignatureNormalized == h.SignatureNormalized {
				bUsed[bi] = true
				hUsed[hi] = true
				break
			}
		}
	}

	for bi, b := range bSorted {
		if !bUsed[bi] {
			unmatchedBase = append(unmatchedBase, b)
		}
	}
	for hi, h := range hSorted {
		if !hUsed[hi] {
			unmatchedHead = append(unmatchedHead, h)
		}
	}
	return unmatchedBase, unmatchedHead
}

func compareTheoremGroup(name string, baseList, headList []Declaration) []DriftViolation {
	unmatchedBase, unmatchedHead := matchExactSignatures(baseList, headList)
	if len(unmatchedBase) == 0 && len(unmatchedHead) == 0 {
		return nil
	}

	hUsed := make([]bool, len(unmatchedHead))
	var violations []DriftViolation
	for _, b := range unmatchedBase {
		pairIdx := -1
		// Prefer pairing with an unmatched head declaration from the same file.
		for hi, h := range unmatchedHead {
			if !hUsed[hi] && h.File == b.File {
				pairIdx = hi
				break
			}
		}
		if pairIdx < 0 {
			for hi := range unmatchedHead {
				if !hUsed[hi] {
					pairIdx = hi
					break
				}
			}
		}
		if pairIdx >= 0 {
			h := unmatchedHead[pairIdx]
			hUsed[pairIdx] = true
			kind := "theorem_signature_changed"
			detail := fmt.Sprintf("theorem %q signature changed from %q to %q", name, b.SignatureNormalized, h.SignatureNormalized)
			if b.SignatureNormalized == h.SignatureNormalized && b.Private != h.Private {
				kind = "theorem_visibility_changed"
				detail = fmt.Sprintf("theorem %q visibility changed (private: %t -> %t)", name, b.Private, h.Private)
			}
			violations = append(violations, DriftViolation{
				Kind:          kind,
				Name:          name,
				BaseFile:      b.File,
				HeadFile:      h.File,
				BaseSignature: b.SignatureNormalized,
				HeadSignature: h.SignatureNormalized,
				Detail:        detail,
			})
			continue
		}
		violations = append(violations, DriftViolation{
			Kind:          "theorem_deleted",
			Name:          name,
			BaseFile:      b.File,
			BaseSignature: b.SignatureNormalized,
			Detail:        fmt.Sprintf("base theorem %q (%s) was deleted at head", name, b.File),
		})
	}
	// Reject extra head declarations sharing a base theorem's qualified name so a
	// decoy matching the base signature after a weakened copy can never pass.
	baseSorted := sortDeclSlice(baseList)
	for hi, h := range unmatchedHead {
		if hUsed[hi] {
			continue
		}
		var baseFile, baseSig string
		if len(baseSorted) > 0 {
			baseFile = baseSorted[0].File
			baseSig = baseSorted[0].SignatureNormalized
		}
		violations = append(violations, DriftViolation{
			Kind:          "duplicate_theorem_declaration",
			Name:          name,
			BaseFile:      baseFile,
			HeadFile:      h.File,
			BaseSignature: baseSig,
			HeadSignature: h.SignatureNormalized,
			Detail:        fmt.Sprintf("duplicate theorem %q declared in %s (%q) alongside base theorem", name, h.File, h.SignatureNormalized),
		})
	}
	return violations
}

func compareAxiomGroup(name string, baseList, headList []Declaration) []DriftViolation {
	unmatchedBase, unmatchedHead := matchExactSignatures(baseList, headList)
	if len(unmatchedHead) == 0 {
		return nil
	}

	bUsed := make([]bool, len(unmatchedBase))
	var violations []DriftViolation
	for _, h := range unmatchedHead {
		pairIdx := -1
		for bi, b := range unmatchedBase {
			if !bUsed[bi] && b.File == h.File {
				pairIdx = bi
				break
			}
		}
		if pairIdx < 0 {
			for bi := range unmatchedBase {
				if !bUsed[bi] {
					pairIdx = bi
					break
				}
			}
		}
		if pairIdx >= 0 {
			b := unmatchedBase[pairIdx]
			bUsed[pairIdx] = true
			violations = append(violations, DriftViolation{
				Kind:          "axiom_signature_changed",
				Name:          name,
				BaseFile:      b.File,
				HeadFile:      h.File,
				BaseSignature: b.SignatureNormalized,
				HeadSignature: h.SignatureNormalized,
				Detail:        fmt.Sprintf("axiom %q signature changed from %q to %q", name, b.SignatureNormalized, h.SignatureNormalized),
			})
			continue
		}
		violations = append(violations, DriftViolation{
			Kind:          "unapproved_axiom_declared",
			Name:          name,
			HeadFile:      h.File,
			HeadSignature: h.SignatureNormalized,
			Detail:        fmt.Sprintf("new axiom %q declared in %s", name, h.File),
		})
	}
	return violations
}

func buildDriftCounterexample(violations []DriftViolation) *model.Counterexample {
	if len(violations) == 0 {
		return nil
	}
	first := violations[0]
	summary := first.Detail
	if len(violations) > 1 {
		summary = fmt.Sprintf("%s (+%d more drift violation(s))", first.Detail, len(violations)-1)
	}
	input := map[string]any{
		"kind":            first.Kind,
		"declaration":     first.Name,
		"violation_count": len(violations),
	}
	if first.BaseFile != "" {
		input["base_file"] = first.BaseFile
	}
	if first.HeadFile != "" {
		input["head_file"] = first.HeadFile
	}
	baseRes := first.BaseSignature
	if baseRes == "" {
		baseRes = "<absent>"
	}
	headRes := first.HeadSignature
	if headRes == "" {
		headRes = "<deleted>"
	}
	return &model.Counterexample{
		ObligationID:            AntiDriftObligationID,
		Summary:                 summary,
		Input:                   input,
		BaseResult:              baseRes,
		HeadResult:              headRes,
		ReproducibleInEvaluator: true,
	}
}

var forbiddenAnyDepthIdents = map[string]bool{
	"run_cmd":      true,
	"run_elab":     true,
	"run_meta":     true,
	"run_tac":      true,
	"by_elab":      true,
	"throwErrorAt": true,
	"logInfoAt":    true,
	"logWarningAt": true,
	"logErrorAt":   true,
}

func splitCleanLeanSegments(name string) []string {
	parts := strings.Split(name, ".")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "«") && strings.HasSuffix(p, "»") {
			p = strings.TrimSuffix(strings.TrimPrefix(p, "«"), "»")
		}
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func scanForbiddenTokens(relPath string, tokens []lexToken, lines []string) []ForbiddenConstruct {
	var found []ForbiddenConstruct
	record := func(lineNo int, tokText string) {
		snippet := ""
		if lineNo >= 1 && lineNo <= len(lines) {
			snippet = strings.TrimSpace(lines[lineNo-1])
		}
		found = append(found, ForbiddenConstruct{
			File:    relPath,
			Line:    lineNo,
			Token:   tokText,
			Snippet: snippet,
		})
	}

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok.kind == tokPunct && tok.text == "#" {
			if i+1 < len(tokens) && tokens[i+1].kind == tokIdent {
				nextSegs := splitCleanLeanSegments(tokens[i+1].text)
				if len(nextSegs) == 1 && (nextSegs[0] == "eval" || nextSegs[0] == "eval!" || nextSegs[0] == "exit") {
					record(tok.line, "#"+nextSegs[0])
					i++
				}
			}
			continue
		}
		if tok.kind != tokIdent {
			continue
		}

		// Flag `open` or `namespace` commands referencing Elab or Meta as any
		// dot-split segment or standalone token (e.g. `open Lean Elab Tactic`,
		// `open Lean Meta`, `open scoped Lean Elab`, `namespace Elab`).
		precededByDot := i > 0 && tokens[i-1].kind == tokPunct && tokens[i-1].text == "."
		if !tok.isGuillemet && !precededByDot && tok.text == "open" {
			scanOpenForForbiddenNamespaces(tokens, i, record)
		} else if !tok.isGuillemet && !precededByDot && tok.text == "namespace" {
			scanNamespaceForForbidden(tokens, i, record)
		}

		segs := splitCleanLeanSegments(tok.text)
		matchedSkipTC := false
		for k := 0; k+1 < len(segs); k++ {
			if segs[k] == "debug" && segs[k+1] == "skipKernelTC" {
				record(tok.line, "debug.skipKernelTC")
				matchedSkipTC = true
			}
			if segs[k] == "Lean" && (segs[k+1] == "Elab" || segs[k+1] == "Meta") {
				record(tok.line, "Lean."+segs[k+1])
			}
		}
		for _, seg := range segs {
			if !matchedSkipTC && seg == "skipKernelTC" {
				record(tok.line, "skipKernelTC")
			}
			if forbiddenAnyDepthIdents[seg] {
				record(tok.line, seg)
			}
		}

		// Handle dot-split identifiers with whitespace around '.' (e.g. `debug . skipKernelTC`,
		// `Lean . Elab`, `Lean . Meta`).
		if len(segs) > 0 && i+2 < len(tokens) &&
			tokens[i+1].kind == tokPunct && tokens[i+1].text == "." &&
			tokens[i+2].kind == tokIdent {
			lastSeg := segs[len(segs)-1]
			nextSegs := splitCleanLeanSegments(tokens[i+2].text)
			if len(nextSegs) > 0 {
				if lastSeg == "debug" && nextSegs[0] == "skipKernelTC" {
					record(tok.line, "debug.skipKernelTC")
					if len(nextSegs) == 1 {
						i += 2
					}
					continue
				}
				if lastSeg == "Lean" && (nextSegs[0] == "Elab" || nextSegs[0] == "Meta") {
					record(tok.line, "Lean."+nextSegs[0])
					if len(nextSegs) == 1 {
						i += 2
					}
				}
			}
		}
	}
	return found
}

func scanOpenForForbiddenNamespaces(tokens []lexToken, openIdx int, record func(lineNo int, tokText string)) {
	d := 0
	for j := openIdx + 1; j < len(tokens); j++ {
		t := tokens[j]
		if d == 0 {
			if t.kind == tokIdent && !t.isGuillemet && t.text == "in" {
				break
			}
			if j == openIdx+1 && t.kind == tokIdent && !t.isGuillemet && t.text == "scoped" {
				continue
			}
			if isTopLevelCommandStart(tokens, j) {
				break
			}
		}
		if isOpenDelim(t) {
			d++
			continue
		}
		if isCloseDelim(t) {
			if d == 0 {
				break
			}
			d--
			continue
		}
		if t.kind != tokIdent {
			continue
		}
		for _, seg := range splitCleanLeanSegments(t.text) {
			if seg == "Elab" || seg == "Meta" {
				record(t.line, "open "+seg)
			}
		}
	}
}

func scanNamespaceForForbidden(tokens []lexToken, nsIdx int, record func(lineNo int, tokText string)) {
	j := nsIdx + 1
	if j >= len(tokens) || tokens[j].kind != tokIdent || isTopLevelCommandStart(tokens, j) {
		return
	}
	for j < len(tokens) && tokens[j].kind == tokIdent {
		for _, seg := range splitCleanLeanSegments(tokens[j].text) {
			if seg == "Elab" || seg == "Meta" {
				record(tokens[j].line, "namespace "+seg)
			}
		}
		if j+2 < len(tokens) && tokens[j+1].kind == tokPunct && tokens[j+1].text == "." && tokens[j+2].kind == tokIdent {
			j += 2
			continue
		}
		break
	}
}

func validateLakefileBytes(relPath string, src []byte) error {
	if int64(len(src)) > MaxLeanFileBytes {
		return fmt.Errorf("lakefile %q exceeds max size of %d bytes", relPath, MaxLeanFileBytes)
	}
	if bytes.IndexByte(src, 0) >= 0 {
		return fmt.Errorf("lakefile %q contains NUL byte", relPath)
	}
	if !utf8.Valid(src) {
		return fmt.Errorf("lakefile %q contains invalid UTF-8", relPath)
	}
	return nil
}

var forbiddenLakeConfigKeys = map[string]bool{
	"precompileModules": true,
	"precompileLibrary": true,
	"precompileImports": true,
	"extern_lib":        true,
	"plugins":           true,
	"dynlibs":           true,
	"moreLinkArgs":      true,
	"weakLinkArgs":      true,
	"moreLinkObjs":      true,
	"moreLinkLibs":      true,
	"moreLeancArgs":     true,
	"weakLeancArgs":     true,
	"moreLeanArgs":      true,
	"weakLeanArgs":      true,
	"toLeanConfig":      true,
	"LeanConfig":        true,
	"PackageDecl":       true,
}

func scanLakefileTOMLStripped(relPath string, src []byte) ([]ForbiddenConstruct, string, error) {
	if err := validateLakefileBytes(relPath, src); err != nil {
		return nil, "", err
	}
	origLines := splitSourceLines(src)
	stripped, err := stripTOMLComments(relPath, strings.ReplaceAll(string(src), "\r\n", "\n"))
	if err != nil {
		return nil, "", err
	}
	found := scanLakefileEscapes(relPath, stripped, origLines, true)
	found = append(found, scanLakefileLines(relPath, stripped, origLines)...)
	checkKey := func(lineNo int, rawKey string) error {
		segs, ok := splitTOMLDottedKey(rawKey)
		if !ok || len(segs) == 0 {
			return fmt.Errorf("malformed TOML key %q in %s at line %d", rawKey, relPath, lineNo)
		}
		for _, seg := range segs {
			if forbiddenLakeConfigKeys[seg] {
				snippet := ""
				if lineNo >= 1 && lineNo <= len(origLines) {
					snippet = strings.TrimSpace(origLines[lineNo-1])
				}
				found = append(found, ForbiddenConstruct{File: relPath, Line: lineNo, Token: seg, Snippet: snippet})
			}
		}
		return nil
	}
	lines := strings.Split(stripped, "\n")
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" {
			continue
		}
		lineNo := i + 1
		if strings.HasPrefix(trimmed, "[[") && strings.HasSuffix(trimmed, "]]") {
			if err := checkKey(lineNo, trimmed[2:len(trimmed)-2]); err != nil {
				return nil, "", err
			}
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			if err := checkKey(lineNo, trimmed[1:len(trimmed)-1]); err != nil {
				return nil, "", err
			}
			continue
		}
		rawKey, rawVal, hasEq := splitTOMLKeyValue(trimmed)
		if !hasEq {
			return nil, "", fmt.Errorf("malformed TOML line in %s at line %d", relPath, lineNo)
		}
		if err := checkKey(lineNo, rawKey); err != nil {
			return nil, "", err
		}
		val, endIdx, _, valErr := readTOMLValueLines(relPath, lines, i, rawVal)
		if valErr != nil {
			return nil, "", valErr
		}
		i = endIdx
		if err := walkTOMLInlineTables(relPath, val, lineNo, 0, func(rawK, _ string) error {
			return checkKey(lineNo, rawK)
		}); err != nil {
			return nil, "", err
		}
	}
	return found, stripped, nil
}

func scanLakefileLean(relPath string, src []byte) ([]ForbiddenConstruct, error) {
	if err := validateLakefileBytes(relPath, src); err != nil {
		return nil, err
	}
	origLines := splitSourceLines(src)
	stripped, err := stripLeanComments(relPath, strings.ReplaceAll(string(src), "\r\n", "\n"))
	if err != nil {
		return nil, err
	}
	found := scanLakefileEscapes(relPath, stripped, origLines, false)
	found = append(found, scanLakefileLines(relPath, stripped, origLines)...)
	tokens, _, lexErr := lexLean(src)
	if lexErr != nil {
		return nil, fmt.Errorf("lex %s: %w", relPath, lexErr)
	}
	for _, tok := range tokens {
		if tok.kind != tokIdent {
			continue
		}
		for _, seg := range splitCleanLeanSegments(tok.text) {
			if forbiddenLakeConfigKeys[seg] {
				snippet := ""
				if tok.line >= 1 && tok.line <= len(origLines) {
					snippet = strings.TrimSpace(origLines[tok.line-1])
				}
				found = append(found, ForbiddenConstruct{File: relPath, Line: tok.line, Token: seg, Snippet: snippet})
			}
		}
	}
	return found, nil
}

// scanLakefileEscapes fails closed on any \u, \U, \x, or backslash line-continuation
// escape inside quoted strings of a comment-stripped lakefile so denylisted flags
// such as -Ddebug.skipKernelTC=true cannot be hidden via string escapes.
func scanLakefileEscapes(relPath, stripped string, origLines []string, isTOML bool) []ForbiddenConstruct {
	var found []ForbiddenConstruct
	record := func(lineNo int, tok string) {
		snippet := ""
		if lineNo >= 1 && lineNo <= len(origLines) {
			snippet = strings.TrimSpace(origLines[lineNo-1])
		}
		found = append(found, ForbiddenConstruct{
			File:    relPath,
			Line:    lineNo,
			Token:   tok,
			Snippet: snippet,
		})
	}

	checkEscape := func(i, lineNo int) int {
		if i+1 >= len(stripped) {
			return i + 1
		}
		next := stripped[i+1]
		switch next {
		case '\\':
			return i + 2
		case 'u', 'U', 'x':
			record(lineNo, `lakefile_escape:\`+string(next))
			return i + 2
		}
		// Backslash followed by optional spaces/tabs and a newline is a line
		// continuation in TOML multi-line basic strings and Lean strings.
		k := i + 1
		for k < len(stripped) && (stripped[k] == ' ' || stripped[k] == '\t') {
			k++
		}
		if k < len(stripped) && stripped[k] == '\n' {
			record(lineNo, "lakefile_line_continuation")
			return i + 1
		}
		return i + 2
	}

	lineNo := 1
	for i := 0; i < len(stripped); {
		c := stripped[i]
		if c == '\n' {
			lineNo++
			i++
			continue
		}
		if isTOML {
			// Skip TOML single-quoted literal strings (no backslash escape processing).
			if c == '\'' && i+2 < len(stripped) && stripped[i+1] == '\'' && stripped[i+2] == '\'' {
				i += 3
				for i < len(stripped) {
					if stripped[i] == '\'' {
						qEnd, qCount := consumeTOMLMultilineQuoteRun(stripped, i, '\'')
						if qCount > 5 {
							record(lineNo, "lakefile_invalid_multiline_quotes")
							i = qEnd
							break
						}
						i = qEnd
						if qCount >= 3 {
							break
						}
						continue
					}
					if stripped[i] == '\n' {
						lineNo++
					}
					i++
				}
				continue
			}
			if c == '\'' {
				i++
				for i < len(stripped) && stripped[i] != '\n' {
					if stripped[i] == '\'' {
						i++
						break
					}
					i++
				}
				continue
			}
			// TOML multi-line basic string """...""".
			if c == '"' && i+2 < len(stripped) && stripped[i+1] == '"' && stripped[i+2] == '"' {
				i += 3
				for i < len(stripped) {
					if stripped[i] == '\\' {
						i = checkEscape(i, lineNo)
						continue
					}
					if stripped[i] == '"' {
						qEnd, qCount := consumeTOMLMultilineQuoteRun(stripped, i, '"')
						if qCount > 5 {
							record(lineNo, "lakefile_invalid_multiline_quotes")
							i = qEnd
							break
						}
						i = qEnd
						if qCount >= 3 {
							break
						}
						continue
					}
					if stripped[i] == '\n' {
						lineNo++
					}
					i++
				}
				continue
			}
			// TOML single-line basic string "...".
			if c == '"' {
				i++
				for i < len(stripped) && stripped[i] != '\n' {
					if stripped[i] == '\\' {
						i = checkEscape(i, lineNo)
						continue
					}
					if stripped[i] == '"' {
						i++
						break
					}
					i++
				}
				continue
			}
			i++
			continue
		}

		// Lean raw string literal r"..." or r#"..."# (no backslash escape processing),
		// recognized only at an identifier boundary so `bar"\"..."` stays a normal string.
		if c == 'r' && !isPrecededByIdentContinue(stripped, i) {
			hashes := 0
			p := i + 1
			for p < len(stripped) && stripped[p] == '#' {
				hashes++
				p++
			}
			if p < len(stripped) && stripped[p] == '"' {
				i = p + 1
				for i < len(stripped) {
					if stripped[i] == '"' {
						i++
						matched := 0
						for matched < hashes && i < len(stripped) && stripped[i] == '#' {
							i++
							matched++
						}
						if matched == hashes {
							break
						}
						continue
					}
					if stripped[i] == '\n' {
						lineNo++
					}
					i++
				}
				continue
			}
		}
		// Lean string literal "..." (may span multiple lines).
		if c == '"' {
			i++
			for i < len(stripped) {
				if stripped[i] == '\\' {
					i = checkEscape(i, lineNo)
					continue
				}
				if stripped[i] == '"' {
					i++
					break
				}
				if stripped[i] == '\n' {
					lineNo++
				}
				i++
			}
			continue
		}
		// Lean character literal '\x54' / '\u0054' or plain '"' / 'a' / '\'' / '\\'.
		if c == '\'' && !isPrecededByIdentRune(stripped, i) {
			if endIdx, ok := matchLeanCharLiteral(stripped, i); ok {
				if stripped[i+1] == '\\' {
					_ = checkEscape(i+1, lineNo)
				}
				i = endIdx
				continue
			}
		}
		i++
	}
	return found
}

func consumeTOMLMultilineQuoteRun(s string, i int, quote byte) (end int, count int) {
	end = i
	for end < len(s) && s[end] == quote {
		end++
	}
	return end, end - i
}

func stripTOMLComments(relPath, src string) (string, error) {
	var b strings.Builder
	b.Grow(len(src))
	line := 1
	for i := 0; i < len(src); {
		c := src[i]
		if c == '#' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		if c == '"' && i+2 < len(src) && src[i+1] == '"' && src[i+2] == '"' {
			startLine := line
			b.WriteString(`"""`)
			i += 3
			closed := false
			for i < len(src) {
				if src[i] == '\\' && i+1 < len(src) {
					b.WriteByte(src[i])
					b.WriteByte(src[i+1])
					if src[i+1] == '\n' {
						line++
					}
					i += 2
					continue
				}
				if src[i] == '"' {
					qEnd, qCount := consumeTOMLMultilineQuoteRun(src, i, '"')
					if qCount > 5 {
						return "", fmt.Errorf("too many consecutive quotes in multiline basic string in %q at line %d", relPath, line)
					}
					b.WriteString(src[i:qEnd])
					i = qEnd
					if qCount >= 3 {
						closed = true
						break
					}
					continue
				}
				if src[i] == '\n' {
					line++
				}
				b.WriteByte(src[i])
				i++
			}
			if !closed {
				return "", fmt.Errorf("unterminated multiline basic string in %q starting at line %d", relPath, startLine)
			}
			continue
		}
		if c == '\'' && i+2 < len(src) && src[i+1] == '\'' && src[i+2] == '\'' {
			startLine := line
			b.WriteString(`'''`)
			i += 3
			closed := false
			for i < len(src) {
				if src[i] == '\'' {
					qEnd, qCount := consumeTOMLMultilineQuoteRun(src, i, '\'')
					if qCount > 5 {
						return "", fmt.Errorf("too many consecutive quotes in multiline literal string in %q at line %d", relPath, line)
					}
					b.WriteString(src[i:qEnd])
					i = qEnd
					if qCount >= 3 {
						closed = true
						break
					}
					continue
				}
				if src[i] == '\n' {
					line++
				}
				b.WriteByte(src[i])
				i++
			}
			if !closed {
				return "", fmt.Errorf("unterminated multiline literal string in %q starting at line %d", relPath, startLine)
			}
			continue
		}
		if c == '"' {
			startLine := line
			b.WriteByte(c)
			i++
			closed := false
			for i < len(src) && src[i] != '\n' {
				if src[i] == '\\' && i+1 < len(src) && src[i+1] != '\n' {
					b.WriteByte(src[i])
					b.WriteByte(src[i+1])
					i += 2
					continue
				}
				b.WriteByte(src[i])
				if src[i] == '"' {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return "", fmt.Errorf("unterminated basic string in %q at line %d", relPath, startLine)
			}
			continue
		}
		if c == '\'' {
			startLine := line
			b.WriteByte(c)
			i++
			closed := false
			for i < len(src) && src[i] != '\n' {
				b.WriteByte(src[i])
				if src[i] == '\'' {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return "", fmt.Errorf("unterminated literal string in %q at line %d", relPath, startLine)
			}
			continue
		}
		if c == '\n' {
			line++
		}
		b.WriteByte(c)
		i++
	}
	return b.String(), nil
}

func stripLeanComments(relPath, src string) (string, error) {
	var b strings.Builder
	b.Grow(len(src))
	line := 1
	for i := 0; i < len(src); {
		c := src[i]
		// Line comment: -- ... \n
		if c == '-' && i+1 < len(src) && src[i+1] == '-' {
			i += 2
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		// Nested block comment: /- ... -/ (including 3-byte /-- and /-! openers).
		if c == '/' && i+1 < len(src) && src[i+1] == '-' {
			startLine := line
			i += 2
			if i < len(src) && (src[i] == '-' || src[i] == '!') {
				i++
			}
			depth := 1
			for i < len(src) && depth > 0 {
				if src[i] == '/' && i+1 < len(src) && src[i+1] == '-' {
					depth++
					i += 2
					continue
				}
				if src[i] == '-' && i+1 < len(src) && src[i+1] == '/' {
					depth--
					i += 2
					continue
				}
				if src[i] == '\n' {
					b.WriteByte('\n')
					line++
				}
				i++
			}
			if depth > 0 {
				return "", fmt.Errorf("unterminated block comment in %q starting at line %d", relPath, startLine)
			}
			// Preserve a token separator so `id/- -/'"'` does not fuse into `id'"'`.
			b.WriteByte(' ')
			continue
		}
		// Raw string literal: r"..." or r#"..."# (only at identifier boundary so
		// `bar"\"..."` is scanned as an identifier followed by a normal string).
		if c == 'r' && !isPrecededByIdentContinue(src, i) {
			hashes := 0
			p := i + 1
			for p < len(src) && src[p] == '#' {
				hashes++
				p++
			}
			if p < len(src) && src[p] == '"' {
				startLine := line
				b.WriteString(src[i : p+1])
				i = p + 1
				closed := false
				for i < len(src) {
					if src[i] == '"' {
						b.WriteByte('"')
						i++
						matched := 0
						for matched < hashes && i < len(src) && src[i] == '#' {
							b.WriteByte('#')
							i++
							matched++
						}
						if matched == hashes {
							closed = true
							break
						}
						continue
					}
					if src[i] == '\n' {
						line++
					}
					b.WriteByte(src[i])
					i++
				}
				if !closed {
					return "", fmt.Errorf("unterminated raw string literal in %q starting at line %d", relPath, startLine)
				}
				continue
			}
		}
		// Character literal (e.g. '"', '\\', '\'', '\n', '\x..', '\u....'),
		// only when not preceded by an identifier character so suffixes like foo'
		// are never treated as char literals.
		if c == '\'' && !isPrecededByIdentRune(src, i) {
			if endIdx, ok := matchLeanCharLiteral(src, i); ok {
				b.WriteString(src[i:endIdx])
				i = endIdx
				continue
			}
		}
		// Regular string literal (keep contents so "-Ddebug.skipKernelTC=true" is scanned).
		if c == '"' {
			startLine := line
			b.WriteByte(c)
			i++
			closed := false
			for i < len(src) {
				if src[i] == '\\' && i+1 < len(src) {
					b.WriteByte(src[i])
					b.WriteByte(src[i+1])
					if src[i+1] == '\n' {
						line++
					}
					i += 2
					continue
				}
				if src[i] == '\n' {
					line++
				}
				b.WriteByte(src[i])
				if src[i] == '"' {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return "", fmt.Errorf("unterminated string literal in %q starting at line %d", relPath, startLine)
			}
			continue
		}
		if c == '\n' {
			line++
		}
		b.WriteByte(c)
		i++
	}
	return b.String(), nil
}

func scanLakefileLines(relPath, stripped string, origLines []string) []ForbiddenConstruct {
	var found []ForbiddenConstruct
	lines := strings.Split(stripped, "\n")
	for idx, line := range lines {
		lineNo := idx + 1
		snippet := ""
		if idx < len(origLines) {
			snippet = strings.TrimSpace(origLines[idx])
		}
		record := func(tok string) {
			found = append(found, ForbiddenConstruct{
				File:    relPath,
				Line:    lineNo,
				Token:   tok,
				Snippet: snippet,
			})
		}

		if strings.Contains(line, "debug.skipKernelTC") {
			record("debug.skipKernelTC")
		} else if strings.Contains(line, "skipKernelTC") {
			record("skipKernelTC")
		}
		if containsHashEval(line) {
			record("#eval")
		}
		for _, kw := range []string{"run_cmd", "elab", "macro"} {
			if containsASCIIWord(line, kw) {
				record(kw)
			}
		}
		for _, flag := range []string{"load-dyn", "--plug"} {
			if strings.Contains(line, flag) {
				record(flag)
			}
		}
	}
	return found
}

func containsHashEval(line string) bool {
	for i := 0; i < len(line); i++ {
		if line[i] != '#' {
			continue
		}
		j := i + 1
		for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
			j++
		}
		if strings.HasPrefix(line[j:], "eval") {
			after := j + len("eval")
			if after < len(line) && line[after] == '!' {
				after++
			}
			if after >= len(line) || !isASCIIWordByte(line[after]) {
				return true
			}
		}
	}
	return false
}

func containsASCIIWord(line, word string) bool {
	if word == "" {
		return false
	}
	start := 0
	for start <= len(line)-len(word) {
		rel := strings.Index(line[start:], word)
		if rel < 0 {
			return false
		}
		idx := start + rel
		end := idx + len(word)
		leftOK := idx == 0 || !isASCIIWordByte(line[idx-1])
		rightOK := end == len(line) || !isASCIIWordByte(line[end])
		if leftOK && rightOK {
			return true
		}
		start = idx + 1
	}
	return false
}

func isASCIIWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}
