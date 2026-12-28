package model

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// MaxDisclosedPaths caps per-result skipped and parse-error path lists in JSON and human summaries.
const MaxDisclosedPaths = 10

// SanitizeDisplayText escapes ANSI/ESC sequences, ASCII C0/DEL control bytes, Unicode C1 control
// runes, Unicode bidi control runes (U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069),
// raw newlines/tabs, and invalid UTF-8 bytes into visible escape sequences while preserving
// printable UTF-8 text.
func SanitizeDisplayText(s string) string {
	cleanASCII := true
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			cleanASCII = false
			break
		}
	}
	if cleanASCII {
		return s
	}

	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); {
		r, width := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && width == 1 {
			fmt.Fprintf(&b, "\\x%02x", s[i])
			i++
			continue
		}
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || isBidiControl(r):
			if r <= 0xff {
				fmt.Fprintf(&b, "\\x%02x", r)
			} else {
				fmt.Fprintf(&b, "\\u%04x", r)
			}
		default:
			b.WriteRune(r)
		}
		i += width
	}
	return b.String()
}

func isBidiControl(r rune) bool {
	return r == 0x061c || r == 0x200e || r == 0x200f ||
		(r >= 0x202a && r <= 0x202e) ||
		(r >= 0x2066 && r <= 0x2069)
}

// CapDisclosedPaths deduplicates, sorts, and caps non-empty relative paths to MaxDisclosedPaths,
// returning the total unique path count alongside the capped slice.
func CapDisclosedPaths(paths []string) (int, []string) {
	if len(paths) == 0 {
		return 0, nil
	}
	seen := make(map[string]struct{}, len(paths))
	unique := make([]string, 0, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		unique = append(unique, p)
	}
	if len(unique) == 0 {
		return 0, nil
	}
	sort.Strings(unique)
	total := len(unique)
	if len(unique) > MaxDisclosedPaths {
		unique = unique[:MaxDisclosedPaths:MaxDisclosedPaths]
	}
	return total, unique
}

// FormatCount formats a count with its singular or plural label.
func FormatCount(n int, singular, plural string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, singular)
	}
	return fmt.Sprintf("%d %s", n, plural)
}

// TruncateUTF8 caps raw at maxBytes on a UTF-8 rune boundary, appending suffix when truncated.
func TruncateUTF8(raw string, maxBytes int, suffix string) string {
	if maxBytes <= 0 || len(raw) <= maxBytes {
		return raw
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(raw[cut]) {
		cut--
	}
	return raw[:cut] + suffix
}
