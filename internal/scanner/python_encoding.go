package scanner

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding/charmap"
)

var (
	rePyCodingCookie       = regexp.MustCompile(`^[ \t\f]*#.*?coding[:=][ \t]*([-_.a-zA-Z0-9]+)`)
	rePyBlankOrCommentLine = regexp.MustCompile(`^[ \t\f]*(?:#|$)`)

	utf16LEBOM = []byte{0xFF, 0xFE}
	utf16BEBOM = []byte{0xFE, 0xFF}
	utf32LEBOM = []byte{0xFF, 0xFE, 0x00, 0x00}
	utf32BEBOM = []byte{0x00, 0x00, 0xFE, 0xFF}
)

// pythonAllowedCharmaps is an explicit allow-list of ASCII-compatible single-byte text codecs
// accepted for Python PEP 263 source files.
//
// Rule and rationale: an allow-list is used instead of a deny-list because Python's codec
// registry includes stateful, escape, transform, and non-ASCII-superset codecs (such as utf-7,
// punycode, idna, unicode_escape, raw_unicode_escape, rot_13, base64, bz2, zlib, hz,
// iso2022_*, and EBCDIC cp037/cp500/cp1026) that can rewrite ASCII syntax characters ('#',
// quotes, newlines) and hide or alter code relative to what a UTF-8 parser reads. Every
// charmap in this allow-list satisfies DecodeByte(b) == rune(b) for all bytes 0x00..0x7F and
// fails closed on any undefined high byte (0x80..0xFF).
var pythonAllowedCharmaps = map[string]*charmap.Charmap{
	"latin-1":      charmap.ISO8859_1,
	"latin1":       charmap.ISO8859_1,
	"latin":        charmap.ISO8859_1,
	"l1":           charmap.ISO8859_1,
	"iso-8859-1":   charmap.ISO8859_1,
	"iso8859-1":    charmap.ISO8859_1,
	"iso-latin-1":  charmap.ISO8859_1,
	"cp819":        charmap.ISO8859_1,
	"iso-8859-2":   charmap.ISO8859_2,
	"iso8859-2":    charmap.ISO8859_2,
	"latin-2":      charmap.ISO8859_2,
	"latin2":       charmap.ISO8859_2,
	"l2":           charmap.ISO8859_2,
	"iso-8859-3":   charmap.ISO8859_3,
	"iso8859-3":    charmap.ISO8859_3,
	"latin-3":      charmap.ISO8859_3,
	"latin3":       charmap.ISO8859_3,
	"l3":           charmap.ISO8859_3,
	"iso-8859-4":   charmap.ISO8859_4,
	"iso8859-4":    charmap.ISO8859_4,
	"latin-4":      charmap.ISO8859_4,
	"latin4":       charmap.ISO8859_4,
	"l4":           charmap.ISO8859_4,
	"iso-8859-5":   charmap.ISO8859_5,
	"iso8859-5":    charmap.ISO8859_5,
	"cyrillic":     charmap.ISO8859_5,
	"iso-8859-6":   charmap.ISO8859_6,
	"iso8859-6":    charmap.ISO8859_6,
	"arabic":       charmap.ISO8859_6,
	"iso-8859-7":   charmap.ISO8859_7,
	"iso8859-7":    charmap.ISO8859_7,
	"greek":        charmap.ISO8859_7,
	"iso-8859-8":   charmap.ISO8859_8,
	"iso8859-8":    charmap.ISO8859_8,
	"hebrew":       charmap.ISO8859_8,
	"iso-8859-9":   charmap.ISO8859_9,
	"iso8859-9":    charmap.ISO8859_9,
	"latin-5":      charmap.ISO8859_9,
	"latin5":       charmap.ISO8859_9,
	"l5":           charmap.ISO8859_9,
	"iso-8859-10":  charmap.ISO8859_10,
	"iso8859-10":   charmap.ISO8859_10,
	"latin-6":      charmap.ISO8859_10,
	"latin6":       charmap.ISO8859_10,
	"l6":           charmap.ISO8859_10,
	"iso-8859-13":  charmap.ISO8859_13,
	"iso8859-13":   charmap.ISO8859_13,
	"latin-7":      charmap.ISO8859_13,
	"latin7":       charmap.ISO8859_13,
	"l7":           charmap.ISO8859_13,
	"iso-8859-14":  charmap.ISO8859_14,
	"iso8859-14":   charmap.ISO8859_14,
	"latin-8":      charmap.ISO8859_14,
	"latin8":       charmap.ISO8859_14,
	"l8":           charmap.ISO8859_14,
	"iso-8859-15":  charmap.ISO8859_15,
	"iso8859-15":   charmap.ISO8859_15,
	"latin-9":      charmap.ISO8859_15,
	"latin9":       charmap.ISO8859_15,
	"l9":           charmap.ISO8859_15,
	"iso-8859-16":  charmap.ISO8859_16,
	"iso8859-16":   charmap.ISO8859_16,
	"latin-10":     charmap.ISO8859_16,
	"latin10":      charmap.ISO8859_16,
	"l10":          charmap.ISO8859_16,
	"cp1250":       charmap.Windows1250,
	"windows-1250": charmap.Windows1250,
	"cp1251":       charmap.Windows1251,
	"windows-1251": charmap.Windows1251,
	"cp1252":       charmap.Windows1252,
	"windows-1252": charmap.Windows1252,
	"cp1253":       charmap.Windows1253,
	"windows-1253": charmap.Windows1253,
	"cp1254":       charmap.Windows1254,
	"windows-1254": charmap.Windows1254,
	"cp1255":       charmap.Windows1255,
	"windows-1255": charmap.Windows1255,
	"cp1256":       charmap.Windows1256,
	"windows-1256": charmap.Windows1256,
	"cp1257":       charmap.Windows1257,
	"windows-1257": charmap.Windows1257,
	"cp1258":       charmap.Windows1258,
	"windows-1258": charmap.Windows1258,
	"cp874":        charmap.Windows874,
	"windows-874":  charmap.Windows874,
	"koi8-r":       charmap.KOI8R,
	"koi8r":        charmap.KOI8R,
	"koi8-u":       charmap.KOI8U,
	"koi8u":        charmap.KOI8U,
	"mac-roman":    charmap.Macintosh,
	"macroman":     charmap.Macintosh,
	"macintosh":    charmap.Macintosh,
}

// decodePythonSource decodes a Python source file to newline-normalized UTF-8 following
// PEP 263 and CPython's tokenize.detect_encoding rules, plus BOM-prefixed UTF-16 LE/BE.
//
// It enforces:
//   - UTF-8 BOM only permits no cookie or a utf-8 / utf-8-sig cookie (matching CPython).
//   - UTF-16 LE/BE BOM strictly decodes UTF-16 without unpaired surrogates or U+0000 and
//     rejects any conflicting coding cookie. UTF-16 without a BOM fails closed.
//   - Line 2 is inspected for a coding cookie only when line 1 is blank or a '#' comment
//     (preventing cookies hidden inside strings, code, or line continuations from activating).
//   - Only codecs in the explicit ASCII-compatible allow-list (plus UTF-8 and BOM-prefixed
//     UTF-16) are accepted; unknown, non-text, escape, or stateful codecs fail closed.
//   - Undecodable bytes and embedded NUL bytes fail closed.
func decodePythonSource(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return []byte{}, nil
	}

	// Reject UTF-32 BOMs before checking UTF-16 LE (whose 2-byte prefix overlaps UTF-32 LE).
	if bytes.HasPrefix(data, utf32LEBOM) || bytes.HasPrefix(data, utf32BEBOM) {
		return nil, fmt.Errorf("unsupported UTF-32 BOM encoding (PEP 263)")
	}

	if bytes.HasPrefix(data, utf16LEBOM) {
		return decodePythonUTF16BOM(data[2:], binary.LittleEndian, "utf-16-le")
	}
	if bytes.HasPrefix(data, utf16BEBOM) {
		return decodePythonUTF16BOM(data[2:], binary.BigEndian, "utf-16-be")
	}

	hasUTF8BOM := false
	payload := data
	if bytes.HasPrefix(data, utf8BOM) {
		hasUTF8BOM = true
		payload = data[len(utf8BOM):]
	}

	if bytes.IndexByte(payload, 0) >= 0 {
		return nil, fmt.Errorf("python source contains null byte (PEP 263)")
	}

	rawEnc, hasCookie := findPythonCodingCookie(payload)
	if hasUTF8BOM {
		if hasCookie {
			norm := normalizePythonEncodingName(rawEnc)
			if norm != "utf-8" && norm != "utf-8-sig" {
				return nil, fmt.Errorf("UTF-8 BOM conflicts with PEP 263 coding cookie %q", rawEnc)
			}
		}
		if !utf8.Valid(payload) {
			return nil, fmt.Errorf("undecodable UTF-8 bytes after UTF-8 BOM (PEP 263)")
		}
		return normalizePythonNewlines(payload), nil
	}

	if !hasCookie {
		if !utf8.Valid(payload) {
			return nil, fmt.Errorf("non-UTF-8 bytes without valid PEP 263 encoding declaration")
		}
		return normalizePythonNewlines(payload), nil
	}

	norm := normalizePythonEncodingName(rawEnc)
	switch norm {
	case "utf-8", "utf8", "utf-8-sig":
		if !utf8.Valid(payload) {
			return nil, fmt.Errorf("undecodable bytes for PEP 263 encoding %q", rawEnc)
		}
		return normalizePythonNewlines(payload), nil

	case "ascii", "us-ascii", "usascii", "646", "ansi-x3.4-1968":
		for i, b := range payload {
			if b >= 0x80 {
				return nil, fmt.Errorf("non-ASCII byte 0x%02x at offset %d for PEP 263 encoding %q", b, i, rawEnc)
			}
		}
		return normalizePythonNewlines(payload), nil
	}

	cm, allowed := pythonAllowedCharmaps[norm]
	if !allowed {
		return nil, fmt.Errorf("unsupported PEP 263 Python encoding %q", rawEnc)
	}

	decoded, err := decodeStrictCharmap(payload, cm, rawEnc)
	if err != nil {
		return nil, err
	}
	return normalizePythonNewlines(decoded), nil
}

func decodePythonUTF16BOM(payload []byte, order binary.ByteOrder, label string) ([]byte, error) {
	if len(payload)%2 != 0 {
		return nil, fmt.Errorf("truncated %s payload with odd byte length (PEP 263)", label)
	}
	out := make([]byte, 0, len(payload))
	for i := 0; i < len(payload); i += 2 {
		u := order.Uint16(payload[i : i+2])
		if u == 0 {
			return nil, fmt.Errorf("null code point in %s Python source (PEP 263)", label)
		}
		if u >= 0xD800 && u <= 0xDBFF {
			if i+2 >= len(payload) {
				return nil, fmt.Errorf("unpaired high surrogate in %s Python source (PEP 263)", label)
			}
			low := order.Uint16(payload[i+2 : i+4])
			if low < 0xDC00 || low > 0xDFFF {
				return nil, fmt.Errorf("invalid surrogate pair in %s Python source (PEP 263)", label)
			}
			i += 2
			out = utf8.AppendRune(out, utf16.DecodeRune(rune(u), rune(low)))
			continue
		}
		if u >= 0xDC00 && u <= 0xDFFF {
			return nil, fmt.Errorf("unpaired low surrogate in %s Python source (PEP 263)", label)
		}
		out = utf8.AppendRune(out, rune(u))
	}

	if rawEnc, hasCookie := findPythonCodingCookie(out); hasCookie {
		norm := normalizePythonEncodingName(rawEnc)
		compatible := norm == "utf-16" || norm == "utf16" ||
			(label == "utf-16-le" && (norm == "utf-16-le" || norm == "utf16le")) ||
			(label == "utf-16-be" && (norm == "utf-16-be" || norm == "utf16be"))
		if !compatible {
			return nil, fmt.Errorf("%s BOM conflicts with PEP 263 coding cookie %q", label, rawEnc)
		}
	}

	return normalizePythonNewlines(out), nil
}

func decodeStrictCharmap(src []byte, cm *charmap.Charmap, rawEnc string) ([]byte, error) {
	out := make([]byte, 0, len(src))
	for i, b := range src {
		if b < 0x80 {
			out = append(out, b)
			continue
		}
		r := cm.DecodeByte(b)
		if r == utf8.RuneError {
			return nil, fmt.Errorf("undecodable byte 0x%02x at offset %d for PEP 263 encoding %q", b, i, rawEnc)
		}
		out = utf8.AppendRune(out, r)
	}
	return out, nil
}

func normalizePythonEncodingName(raw string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(raw)), "_", "-")
}

// findPythonCodingCookie follows CPython tokenize.detect_encoding: line 1 is checked first;
// line 2 is checked only if line 1 is blank or a '#' comment.
func findPythonCodingCookie(src []byte) (string, bool) {
	lines := firstTwoRawLines(src)
	if len(lines) == 0 {
		return "", false
	}
	if m := rePyCodingCookie.FindSubmatch(lines[0]); m != nil {
		return string(m[1]), true
	}
	if len(lines) < 2 || !rePyBlankOrCommentLine.Match(lines[0]) {
		return "", false
	}
	if m := rePyCodingCookie.FindSubmatch(lines[1]); m != nil {
		return string(m[1]), true
	}
	return "", false
}

func firstTwoRawLines(src []byte) [][]byte {
	var out [][]byte
	start := 0
	for i := 0; i < len(src) && len(out) < 2; i++ {
		switch src[i] {
		case '\n':
			out = append(out, src[start:i])
			start = i + 1
		case '\r':
			out = append(out, src[start:i])
			if i+1 < len(src) && src[i+1] == '\n' {
				i++
			}
			start = i + 1
		}
	}
	if len(out) < 2 && start <= len(src) {
		out = append(out, src[start:])
	}
	return out
}

func normalizePythonNewlines(src []byte) []byte {
	if bytes.IndexByte(src, '\r') < 0 {
		return src
	}
	out := make([]byte, 0, len(src))
	for i := 0; i < len(src); i++ {
		if src[i] == '\r' {
			out = append(out, '\n')
			if i+1 < len(src) && src[i+1] == '\n' {
				i++
			}
			continue
		}
		out = append(out, src[i])
	}
	return out
}
