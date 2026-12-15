package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

const maxJSONToYAMLDepth = 128

// computeLineStarts records the 0-based byte offset of the start of each line in data.
func computeLineStarts(data []byte) []int {
	starts := []int{0}
	for i, b := range data {
		if b == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// lineAtByteOffset returns the 1-based line number containing byte offset off.
func lineAtByteOffset(starts []int, off int) int {
	if off <= 0 || len(starts) == 0 {
		return 1
	}
	// Find first line start strictly greater than off; the previous index is the 0-based line.
	idx := sort.SearchInts(starts, off+1) - 1
	if idx < 0 {
		return 1
	}
	return idx + 1
}

// parseJSONToYAMLNode decodes any RFC 8259 JSON document directly into a *yaml.Node AST using
// Go's stdlib encoding/json token stream. Unlike go.yaml.in/yaml/v3, this handles every valid
// JSON construct (\/ escapes, UTF-16 surrogate pairs, \uXXXX-escaped keys, leading tabs,
// >1024-byte keys, C1 control chars) while preserving exact 1-based line numbers and exact
// duplicate object keys in source order.
func parseJSONToYAMLNode(data []byte) (*yaml.Node, error) {
	stripped := stripUTF8BOM(data)
	lineStarts := computeLineStarts(stripped)
	dec := json.NewDecoder(bytes.NewReader(stripped))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	valNode, err := decodeJSONValueNode(dec, tok, lineStarts, 0)
	if err != nil {
		return nil, err
	}
	// Reject trailing tokens after the root JSON value.
	if extra, extraErr := dec.Token(); !errors.Is(extraErr, io.EOF) {
		if extraErr != nil {
			return nil, extraErr
		}
		return nil, fmt.Errorf("unexpected trailing JSON token %v", extra)
	}
	doc := &yaml.Node{
		Kind:    yaml.DocumentNode,
		Content: []*yaml.Node{valNode},
		Line:    valNode.Line,
	}
	return doc, nil
}

func decodeJSONValueNode(dec *json.Decoder, tok json.Token, lineStarts []int, depth int) (*yaml.Node, error) {
	if depth > maxJSONToYAMLDepth {
		return nil, fmt.Errorf("JSON nesting depth exceeds %d", maxJSONToYAMLDepth)
	}
	// InputOffset points just after the consumed token; step back 1 byte for its ending line.
	off := int(dec.InputOffset())
	if off > 0 {
		off--
	}
	line := lineAtByteOffset(lineStarts, off)

	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			m := &yaml.Node{
				Kind:  yaml.MappingNode,
				Tag:   "!!map",
				Style: yaml.FlowStyle,
				Line:  line,
			}
			for dec.More() {
				kTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				keyStr, ok := kTok.(string)
				if !ok {
					return nil, fmt.Errorf("expected JSON object key string, got %T", kTok)
				}
				kOff := int(dec.InputOffset())
				if kOff > 0 {
					kOff--
				}
				kLine := lineAtByteOffset(lineStarts, kOff)
				keyNode := &yaml.Node{
					Kind:  yaml.ScalarNode,
					Tag:   "!!str",
					Value: keyStr,
					Style: yaml.DoubleQuotedStyle,
					Line:  kLine,
				}
				vTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				valNode, err := decodeJSONValueNode(dec, vTok, lineStarts, depth+1)
				if err != nil {
					return nil, err
				}
				m.Content = append(m.Content, keyNode, valNode)
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if endTok != json.Delim('}') {
				return nil, fmt.Errorf("expected '}' closing JSON object, got %v", endTok)
			}
			return m, nil

		case '[':
			s := &yaml.Node{
				Kind:  yaml.SequenceNode,
				Tag:   "!!seq",
				Style: yaml.FlowStyle,
				Line:  line,
			}
			for dec.More() {
				elemTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				elemNode, err := decodeJSONValueNode(dec, elemTok, lineStarts, depth+1)
				if err != nil {
					return nil, err
				}
				s.Content = append(s.Content, elemNode)
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if endTok != json.Delim(']') {
				return nil, fmt.Errorf("expected ']' closing JSON array, got %v", endTok)
			}
			return s, nil

		default:
			return nil, fmt.Errorf("unexpected JSON delimiter %q", v)
		}

	case string:
		return &yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!str",
			Value: v,
			Style: yaml.DoubleQuotedStyle,
			Line:  line,
		}, nil

	case json.Number:
		raw := v.String()
		tag := "!!int"
		if strings.ContainsAny(raw, ".eE") {
			tag = "!!float"
		}
		return &yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   tag,
			Value: raw,
			Line:  line,
		}, nil

	case bool:
		val := "false"
		if v {
			val = "true"
		}
		return &yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!bool",
			Value: val,
			Line:  line,
		}, nil

	case nil:
		return &yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!null",
			Value: "null",
			Line:  line,
		}, nil

	default:
		return nil, fmt.Errorf("unexpected JSON token type %T", tok)
	}
}

// parseJSONAsYAMLDocuments parses a valid JSON document directly into a []*yaml.Node AST
// via encoding/json without routing through go.yaml.in/yaml/v3.
func parseJSONAsYAMLDocuments(data []byte) ([]*yaml.Node, error) {
	doc, err := parseJSONToYAMLNode(data)
	if err != nil {
		return nil, err
	}
	return []*yaml.Node{doc}, nil
}

// parseHardeningStructuredDocs parses YAML or JSON files into yaml.Node documents.
// Whenever the BOM-stripped content is valid RFC 8259 JSON (regardless of file extension,
// including JSON stored in .yaml/.yml files), it decodes via encoding/json directly so
// yaml.v3 quirks can never disable scanning or remediation verification.
func parseHardeningStructuredDocs(_ string, data []byte) ([]*yaml.Node, error) {
	stripped := stripUTF8BOM(data)
	if json.Valid(stripped) {
		return parseJSONAsYAMLDocuments(stripped)
	}
	return parseYAMLDocuments(stripped)
}
