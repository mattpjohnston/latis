package scanner

import (
	"bytes"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// normalizeJSONForYAML converts RFC 8259 JSON escape sequences that go.yaml.in/yaml/v3 rejects
// inside double-quoted strings (escaped forward slashes `\/` and UTF-16 surrogate pairs
// `\uD800..\uDBFF\uDC00..\uDFFF` or lone surrogates) into YAML-compatible UTF-8 equivalents
// while preserving exact line numbers and non-string structure.
func normalizeJSONForYAML(src []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(src))
	inString := false
	for i := 0; i < len(src); {
		ch := src[i]
		if !inString {
			out.WriteByte(ch)
			if ch == '"' {
				inString = true
			}
			i++
			continue
		}
		if ch == '"' {
			out.WriteByte(ch)
			inString = false
			i++
			continue
		}
		if ch != '\\' {
			out.WriteByte(ch)
			i++
			continue
		}
		if i+1 >= len(src) {
			out.WriteByte(ch)
			i++
			continue
		}
		next := src[i+1]
		switch next {
		case '/':
			// RFC 8259 allows `\/` inside JSON strings, which libyaml rejects as an unknown escape.
			out.WriteByte('/')
			i += 2
		case 'u':
			if i+6 <= len(src) {
				if u1, ok := parseHex4(src[i+2 : i+6]); ok && u1 >= 0xD800 && u1 <= 0xDFFF {
					// High surrogate followed by low surrogate -> decode to a single UTF-8 non-BMP rune.
					if u1 <= 0xDBFF && i+12 <= len(src) && src[i+6] == '\\' && src[i+7] == 'u' {
						if u2, ok2 := parseHex4(src[i+8 : i+12]); ok2 && u2 >= 0xDC00 && u2 <= 0xDFFF {
							r := utf16.DecodeRune(rune(u1), rune(u2))
							var buf [utf8.UTFMax]byte
							n := utf8.EncodeRune(buf[:], r)
							out.Write(buf[:n])
							i += 12
							continue
						}
					}
					// Lone surrogate (accepted by encoding/json.Valid) -> replacement character U+FFFD.
					var buf [utf8.UTFMax]byte
					n := utf8.EncodeRune(buf[:], utf8.RuneError)
					out.Write(buf[:n])
					i += 6
					continue
				}
			}
			out.WriteByte(ch)
			out.WriteByte(next)
			i += 2
		default:
			out.WriteByte(ch)
			out.WriteByte(next)
			i += 2
		}
	}
	return out.Bytes()
}

func parseHex4(b []byte) (uint16, bool) {
	if len(b) != 4 {
		return 0, false
	}
	v, err := strconv.ParseUint(string(b), 16, 16)
	if err != nil {
		return 0, false
	}
	return uint16(v), true
}

// parseJSONAsYAMLDocuments normalizes valid JSON escapes unsupported by libyaml before
// building the YAML AST so line numbers and exact keys are preserved.
func parseJSONAsYAMLDocuments(data []byte) ([]*yaml.Node, error) {
	return parseYAMLDocuments(normalizeJSONForYAML(data))
}

// parseHardeningStructuredDocs parses YAML or JSON files into yaml.Node documents,
// normalizing valid JSON escapes unsupported by go.yaml.in/yaml/v3 when relPath ends in .json.
func parseHardeningStructuredDocs(relPath string, data []byte) ([]*yaml.Node, error) {
	if strings.EqualFold(filepath.Ext(relPath), ".json") {
		return parseJSONAsYAMLDocuments(data)
	}
	return parseYAMLDocuments(data)
}
