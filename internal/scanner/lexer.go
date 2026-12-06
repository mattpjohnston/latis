package scanner

import (
	"strings"
)

// cleanHCLSource blanks HCL #, //, and /* */ comments and heredoc bodies (<<TAG / <<-TAG)
// outside quoted strings while preserving every newline so line numbers stay exact.
func cleanHCLSource(src string) string {
	b := []byte(src)
	n := len(b)
	inStr := false
	for i := 0; i < n; i++ {
		if inStr {
			if b[i] == '\\' && i+1 < n {
				i++
				continue
			}
			if b[i] == '"' {
				inStr = false
			}
			continue
		}
		switch {
		case b[i] == '"':
			inStr = true
		case b[i] == '#':
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
		case b[i] == '/' && i+1 < n && b[i+1] == '/':
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
		case b[i] == '/' && i+1 < n && b[i+1] == '*':
			b[i], b[i+1] = ' ', ' '
			i += 2
			for i < n {
				if b[i] == '*' && i+1 < n && b[i+1] == '/' {
					b[i], b[i+1] = ' ', ' '
					i++
					break
				}
				if b[i] != '\n' {
					b[i] = ' '
				}
				i++
			}
		case b[i] == '<' && i+1 < n && b[i+1] == '<':
			if end, ok := consumeHCLHeredoc(b, i); ok {
				for k := i; k < end; k++ {
					if b[k] != '\n' {
						b[k] = ' '
					}
				}
				i = end - 1
			}
		}
	}
	return string(b)
}

func consumeHCLHeredoc(b []byte, start int) (int, bool) {
	n := len(b)
	j := start + 2
	indented := false
	if j < n && b[j] == '-' {
		indented = true
		j++
	}
	tagStart := j
	for j < n && isHCLIdentChar(b[j]) {
		j++
	}
	if j == tagStart {
		return 0, false
	}
	tag := string(b[tagStart:j])
	for j < n && (b[j] == ' ' || b[j] == '\t' || b[j] == '\r') {
		j++
	}
	if j >= n || b[j] != '\n' {
		return 0, false
	}
	j++ // start of first heredoc body line

	for j < n {
		lineStart := j
		for j < n && b[j] != '\n' {
			j++
		}
		line := strings.TrimSuffix(string(b[lineStart:j]), "\r")
		cmp := line
		if indented {
			cmp = strings.TrimLeft(line, " \t")
		}
		if j < n && b[j] == '\n' {
			j++
		}
		if cmp == tag {
			return j, true
		}
	}
	return n, true
}

func isHCLIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}

// cleanYAMLSource blanks YAML # comments, multi-line block scalar bodies (| / >),
// and multi-line quoted scalar continuations while preserving every line count so
// line numbers match the original file.
func cleanYAMLSource(lines []string) []string {
	out := make([]string, len(lines))
	inBlockScalar := false
	blockParentIndent := -1
	inQuoted := byte(0) // '"' or '\'' when inside a multi-line quoted YAML scalar

	for i, raw := range lines {
		if inBlockScalar {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				out[i] = ""
				continue
			}
			indent := leadingSpaces(raw)
			if indent > blockParentIndent {
				out[i] = ""
				continue
			}
			inBlockScalar = false
			blockParentIndent = -1
		}

		if inQuoted != 0 {
			out[i] = ""
			if yamlClosesQuotedScalar(raw, inQuoted) {
				inQuoted = 0
			}
			continue
		}

		noComment, openQuote := stripYAMLLineCommentAndQuoteState(raw)
		out[i] = noComment
		if openQuote != 0 {
			inQuoted = openQuote
			continue
		}

		if isYAMLBlockScalarHeader(noComment) {
			inBlockScalar = true
			blockParentIndent = leadingSpaces(raw)
		}
	}
	return out
}

func yamlClosesQuotedScalar(line string, q byte) bool {
	for i := 0; i < len(line); i++ {
		if q == '"' && line[i] == '\\' && i+1 < len(line) {
			i++
			continue
		}
		if q == '\'' && line[i] == '\'' && i+1 < len(line) && line[i+1] == '\'' {
			i++
			continue
		}
		if line[i] == q {
			return true
		}
	}
	return false
}

func stripYAMLLineCommentAndQuoteState(line string) (string, byte) {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inSingle {
			if c == '\'' {
				if i+1 < len(line) && line[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '#':
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return line[:i], 0
			}
		}
	}
	if inDouble {
		return line, '"'
	}
	if inSingle {
		return line, '\''
	}
	return line, 0
}

func leadingSpaces(line string) int {
	n := 0
	for n < len(line) && (line[n] == ' ' || line[n] == '\t') {
		n++
	}
	return n
}

func isYAMLBlockScalarHeader(lineNoComment string) bool {
	trimmed := strings.TrimSpace(lineNoComment)
	if trimmed == "" {
		return false
	}
	colonIdx := strings.IndexByte(trimmed, ':')
	if colonIdx < 0 {
		return false
	}
	after := strings.TrimSpace(trimmed[colonIdx+1:])
	if after == "" {
		return false
	}
	if after[0] != '|' && after[0] != '>' {
		return false
	}
	for i := 1; i < len(after); i++ {
		c := after[i]
		if c != '+' && c != '-' && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// cleanPythonSource performs one file-wide pass over Python source, returning:
//   - clean: comments, triple-quoted strings, and backslash-continued multi-line strings blanked;
//     single-line strings kept intact so call arguments like algorithm="ES384" remain inspectable.
//   - codeOnly: same as clean, plus interiors of single-line strings also blanked.
func cleanPythonSource(src string) (string, string) {
	clean := []byte(src)
	codeOnly := []byte(src)
	n := len(clean)

	for i := 0; i < n; i++ {
		if clean[i] == '#' {
			for i < n && clean[i] != '\n' {
				clean[i] = ' '
				codeOnly[i] = ' '
				i++
			}
			continue
		}

		// Triple-quoted strings ("""...""" or '''...''') always blanked in both buffers.
		if i+2 < n && ((clean[i] == '"' && clean[i+1] == '"' && clean[i+2] == '"') ||
			(clean[i] == '\'' && clean[i+1] == '\'' && clean[i+2] == '\'')) {
			q := clean[i]
			start := i
			i += 3
			for i < n {
				if clean[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if i+2 < n && clean[i] == q && clean[i+1] == q && clean[i+2] == q {
					i += 2
					break
				}
				i++
			}
			end := min(i+1, n)
			blankSpanPreserveNewlines(clean, start, end)
			blankSpanPreserveNewlines(codeOnly, start, end)
			continue
		}

		if clean[i] == '"' || clean[i] == '\'' {
			q := clean[i]
			start := i
			multiLine := false
			i++
			for i < n {
				if clean[i] == '\\' && i+1 < n {
					if clean[i+1] == '\n' {
						multiLine = true
					} else if clean[i+1] == '\r' && i+2 < n && clean[i+2] == '\n' {
						multiLine = true
						i += 2
						continue
					}
					i++
					i++
					continue
				}
				if clean[i] == '\n' {
					multiLine = true
					break
				}
				if clean[i] == q {
					break
				}
				i++
			}
			end := min(i+1, n)
			if multiLine {
				blankSpanPreserveNewlines(clean, start, end)
				blankSpanPreserveNewlines(codeOnly, start, end)
			} else if end-start >= 2 {
				blankSpanPreserveNewlines(codeOnly, start+1, end-1)
			}
		}
	}

	return string(clean), string(codeOnly)
}

// cleanJavaSource performs one file-wide pass over Java/Kotlin source, blanking // and /* */
// comments and Java """...""" text blocks across lines while handling char literals cleanly.
func cleanJavaSource(src string) (string, string) {
	clean := []byte(src)
	codeOnly := []byte(src)
	n := len(clean)

	for i := 0; i < n; i++ {
		switch {
		case clean[i] == '/' && i+1 < n && clean[i+1] == '/':
			for i < n && clean[i] != '\n' {
				clean[i] = ' '
				codeOnly[i] = ' '
				i++
			}
		case clean[i] == '/' && i+1 < n && clean[i+1] == '*':
			start := i
			i += 2
			for i < n {
				if clean[i] == '*' && i+1 < n && clean[i+1] == '/' {
					i++
					break
				}
				i++
			}
			end := min(i+1, n)
			blankSpanPreserveNewlines(clean, start, end)
			blankSpanPreserveNewlines(codeOnly, start, end)
		case i+2 < n && clean[i] == '"' && clean[i+1] == '"' && clean[i+2] == '"':
			start := i
			i += 3
			for i < n {
				if clean[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if i+2 < n && clean[i] == '"' && clean[i+1] == '"' && clean[i+2] == '"' {
					i += 2
					break
				}
				i++
			}
			end := min(i+1, n)
			blankSpanPreserveNewlines(clean, start, end)
			blankSpanPreserveNewlines(codeOnly, start, end)
		case clean[i] == '"':
			start := i
			i++
			for i < n && clean[i] != '\n' {
				if clean[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if clean[i] == '"' {
					break
				}
				i++
			}
			end := min(i+1, n)
			if end-start >= 2 && clean[end-1] == '"' {
				blankSpanPreserveNewlines(codeOnly, start+1, end-1)
			}
		case clean[i] == '\'':
			// Single-character literal ('a', '\n', '\'', '\u0041').
			if end, ok := consumeCharLiteral(clean, i); ok {
				blankSpanPreserveNewlines(codeOnly, i+1, end-1)
				i = end - 1
			}
		}
	}

	return string(clean), string(codeOnly)
}

// cleanJSSource performs one file-wide pass over JS/TS source, blanking // and /* */ comments,
// backtick template literals (`...`), and backslash-continued multi-line strings while
// respecting JS regex literals (/'/g) and JSX apostrophes (<p>Don't panic</p>).
func cleanJSSource(src string) (string, string) {
	clean := []byte(src)
	codeOnly := []byte(src)
	n := len(clean)
	prevNonSpace := byte(0)
	prevIdent := ""

	for i := 0; i < n; i++ {
		c := clean[i]
		switch {
		case c == '/' && i+1 < n && clean[i+1] == '/':
			for i < n && clean[i] != '\n' {
				clean[i] = ' '
				codeOnly[i] = ' '
				i++
			}
			prevNonSpace = '\n'
			prevIdent = ""
		case c == '/' && i+1 < n && clean[i+1] == '*':
			start := i
			i += 2
			for i < n {
				if clean[i] == '*' && i+1 < n && clean[i+1] == '/' {
					i++
					break
				}
				i++
			}
			end := min(i+1, n)
			blankSpanPreserveNewlines(clean, start, end)
			blankSpanPreserveNewlines(codeOnly, start, end)
		case c == '/' && (canStartJSRegex(prevNonSpace) || isJSRegexPrefixKeyword(prevIdent)):
			if end, ok := consumeJSRegexLiteral(clean, i); ok {
				blankSpanPreserveNewlines(clean, i+1, end)
				blankSpanPreserveNewlines(codeOnly, i+1, end)
				i = end - 1
				prevNonSpace = 'r'
				prevIdent = ""
			} else {
				prevNonSpace = '/'
				prevIdent = ""
			}
		case c == '`':
			// Template literals can span lines and contain arbitrary code-like text: blank completely.
			start := i
			i++
			for i < n {
				if clean[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if clean[i] == '`' {
					break
				}
				i++
			}
			end := min(i+1, n)
			blankSpanPreserveNewlines(clean, start, end)
			blankSpanPreserveNewlines(codeOnly, start, end)
			prevNonSpace = '`'
			prevIdent = ""
		case c == '"' || c == '\'':
			q := c
			start := i
			j := i + 1
			closed := false
			multiLine := false
			for j < n {
				if clean[j] == '\\' && j+1 < n {
					if clean[j+1] == '\n' {
						multiLine = true
					} else if clean[j+1] == '\r' && j+2 < n && clean[j+2] == '\n' {
						multiLine = true
						j += 3
						continue
					}
					j += 2
					continue
				}
				if clean[j] == '\n' {
					// Unclosed quote on this line (for example JSX text <p>Don't panic</p>): not a string literal.
					break
				}
				if clean[j] == q {
					closed = true
					j++
					break
				}
				j++
			}
			if closed {
				if multiLine {
					blankSpanPreserveNewlines(clean, start, j)
					blankSpanPreserveNewlines(codeOnly, start, j)
				} else if j-start >= 2 {
					blankSpanPreserveNewlines(codeOnly, start+1, j-1)
				}
				i = j - 1
				prevNonSpace = q
				prevIdent = ""
			} else {
				prevNonSpace = c
				prevIdent = ""
			}
		case isJSIdentStart(c):
			j := i + 1
			for j < n && isJSIdentPart(clean[j]) {
				j++
			}
			prevIdent = string(clean[i:j])
			prevNonSpace = clean[j-1]
			i = j - 1
		default:
			if c != ' ' && c != '\t' && c != '\r' {
				prevNonSpace = c
				prevIdent = ""
			}
		}
	}

	return string(clean), string(codeOnly)
}

func isJSIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$'
}

func isJSIdentPart(c byte) bool {
	return isJSIdentStart(c) || (c >= '0' && c <= '9')
}

func isJSRegexPrefixKeyword(ident string) bool {
	switch ident {
	case "return", "case", "throw", "yield", "await", "typeof", "in", "of", "delete", "void", "new":
		return true
	default:
		return false
	}
}

func canStartJSRegex(prev byte) bool {
	switch prev {
	case 0, '\n', '=', '(', ',', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%', '<', '>', '^', '~':
		return true
	default:
		return false
	}
}

func consumeJSRegexLiteral(b []byte, start int) (int, bool) {
	n := len(b)
	inClass := false
	for j := start + 1; j < n; j++ {
		if b[j] == '\n' {
			return 0, false
		}
		if b[j] == '\\' && j+1 < n {
			j++
			continue
		}
		if inClass {
			if b[j] == ']' {
				inClass = false
			}
			continue
		}
		if b[j] == '[' {
			inClass = true
			continue
		}
		if b[j] == '/' {
			j++
			for j < n && ((b[j] >= 'a' && b[j] <= 'z') || (b[j] >= 'A' && b[j] <= 'Z')) {
				j++
			}
			return j, true
		}
	}
	return 0, false
}

// cleanRustSource performs one file-wide pass over Rust source, blanking // and nested /* */
// comments, raw strings (r#"..."#), and multi-line double-quoted strings while leaving Rust
// lifetimes ('a, 'static) completely intact.
func cleanRustSource(src string) (string, string) {
	clean := []byte(src)
	codeOnly := []byte(src)
	n := len(clean)

	for i := 0; i < n; i++ {
		switch {
		case clean[i] == '/' && i+1 < n && clean[i+1] == '/':
			for i < n && clean[i] != '\n' {
				clean[i] = ' '
				codeOnly[i] = ' '
				i++
			}
		case clean[i] == '/' && i+1 < n && clean[i+1] == '*':
			start := i
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if clean[i] == '/' && i+1 < n && clean[i+1] == '*' {
					depth++
					i += 2
					continue
				}
				if clean[i] == '*' && i+1 < n && clean[i+1] == '/' {
					depth--
					i += 2
					continue
				}
				i++
			}
			blankSpanPreserveNewlines(clean, start, min(i, n))
			blankSpanPreserveNewlines(codeOnly, start, min(i, n))
			i--
		case clean[i] == 'r' && (i == 0 || !isRustIdentChar(clean[i-1])):
			if end, ok := consumeRustRawString(clean, i); ok {
				blankSpanPreserveNewlines(clean, i, end)
				blankSpanPreserveNewlines(codeOnly, i, end)
				i = end - 1
			}
		case clean[i] == '"':
			start := i
			multiLine := false
			i++
			for i < n {
				if clean[i] == '\\' && i+1 < n {
					if clean[i+1] == '\n' {
						multiLine = true
					}
					i += 2
					continue
				}
				if clean[i] == '\n' {
					multiLine = true
				}
				if clean[i] == '"' {
					break
				}
				i++
			}
			end := min(i+1, n)
			if multiLine {
				blankSpanPreserveNewlines(clean, start, end)
				blankSpanPreserveNewlines(codeOnly, start, end)
			} else if end-start >= 2 {
				blankSpanPreserveNewlines(codeOnly, start+1, end-1)
			}
		case clean[i] == '\'':
			// Only consume real char literals ('a', '\n', '\x7f', '\u{...}'); never treat lifetimes ('a, 'static) as strings.
			if end, ok := consumeCharLiteral(clean, i); ok {
				blankSpanPreserveNewlines(codeOnly, i+1, end-1)
				i = end - 1
			}
		}
	}

	return string(clean), string(codeOnly)
}

func isRustIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func consumeRustRawString(b []byte, start int) (int, bool) {
	n := len(b)
	j := start + 1
	hashes := 0
	for j < n && b[j] == '#' {
		hashes++
		j++
	}
	if j >= n || b[j] != '"' {
		return 0, false
	}
	j++
	for j < n {
		if b[j] == '"' {
			k := j + 1
			matched := 0
			for matched < hashes && k < n && b[k] == '#' {
				matched++
				k++
			}
			if matched == hashes {
				return k, true
			}
		}
		j++
	}
	return n, true
}

func consumeCharLiteral(b []byte, start int) (int, bool) {
	n := len(b)
	if start+2 >= n {
		return 0, false
	}
	if b[start+1] == '\\' {
		// Escaped char: '\n', '\'', '\x7f', '\u0041', '\u{1F600}'
		j := start + 2
		if j >= n || b[j] == '\n' {
			return 0, false
		}
		j++
		for j < n && j <= start+14 && b[j] != '\'' && b[j] != '\n' {
			j++
		}
		if j < n && b[j] == '\'' {
			return j + 1, true
		}
		return 0, false
	}
	if b[start+1] != '\'' && b[start+1] != '\n' && b[start+2] == '\'' {
		return start + 3, true
	}
	return 0, false
}

func blankSpanPreserveNewlines(b []byte, start, end int) {
	for k := start; k < end && k < len(b); k++ {
		if b[k] != '\n' {
			b[k] = ' '
		}
	}
}
