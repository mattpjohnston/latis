package output

import (
	"strings"
	"unicode/utf8"
)

// TextWidth is the column budget for wrapped prose in terminal reports and CLI help.
const TextWidth = 80

// WrapText soft-wraps prose to width columns. The first line starts with firstIndent and
// continuation lines start with hangIndent. Backtick code spans, URLs, paths, and SHAs are
// never split: a token wider than the remaining space moves to its own line and may exceed
// width, so copied text stays intact.
func WrapText(text string, width int, firstIndent, hangIndent string) string {
	var b strings.Builder
	b.WriteString(firstIndent)
	col := utf8.RuneCountInString(firstIndent)
	lineHasToken := false
	for _, tok := range wrapTokens(text) {
		tokWidth := utf8.RuneCountInString(tok)
		if lineHasToken && col+1+tokWidth > width {
			b.WriteString("\n" + hangIndent)
			col = utf8.RuneCountInString(hangIndent)
			lineHasToken = false
		}
		if lineHasToken {
			b.WriteByte(' ')
			col++
		}
		b.WriteString(tok)
		col += tokWidth
		lineHasToken = true
	}
	return b.String()
}

// wrapTokens splits on spaces, except inside backtick code spans. An unterminated span
// falls back to plain space splitting so a stray backtick cannot disable wrapping.
func wrapTokens(text string) []string {
	var toks []string
	for i := 0; i < len(text); {
		if text[i] == ' ' {
			i++
			continue
		}
		start := i
		for i < len(text) && text[i] != ' ' {
			if text[i] != '`' {
				i++
				continue
			}
			run := i
			for i < len(text) && text[i] == '`' {
				i++
			}
			if closeEnd := closingBacktickRun(text, i, i-run); closeEnd > 0 {
				i = closeEnd
			}
		}
		toks = append(toks, text[start:i])
	}
	return toks
}

// closingBacktickRun returns the index just past the next run of exactly n backticks, or -1.
func closingBacktickRun(text string, from, n int) int {
	for i := from; i < len(text); {
		if text[i] != '`' {
			i++
			continue
		}
		run := i
		for i < len(text) && text[i] == '`' {
			i++
		}
		if i-run == n {
			return i
		}
	}
	return -1
}
