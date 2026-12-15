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

func isYAMLWhitespaceOrEOF(src []byte, idx int) bool {
	if idx >= len(src) {
		return true
	}
	switch src[idx] {
	case ' ', '\t', '\n', '\r':
		return true
	default:
		return false
	}
}

func isYAMLFlowDelim(ch byte) bool {
	switch ch {
	case ',', '[', ']', '{', '}':
		return true
	default:
		return false
	}
}

// parseYAMLBlockScalarHeader checks whether src[i] (`|` or `>`) starts a valid YAML 1.2 block
// scalar header (optional chomping `-`/`+`, optional indent digit `1`-`9`, optional spaces/tabs,
// optional `# comment` after whitespace, then newline/EOF).
func parseYAMLBlockScalarHeader(src []byte, i int) (explicitIndent, lineEnd int, ok bool) {
	if i >= len(src) || (src[i] != '|' && src[i] != '>') {
		return 0, 0, false
	}
	j := i + 1
	hasChomp := false
	for step := 0; step < 2 && j < len(src); step++ {
		if (src[j] == '-' || src[j] == '+') && !hasChomp {
			hasChomp = true
			j++
			continue
		}
		if src[j] >= '1' && src[j] <= '9' && explicitIndent == 0 {
			explicitIndent = int(src[j] - '0')
			j++
			continue
		}
		break
	}
	sawSpace := false
	for j < len(src) && (src[j] == ' ' || src[j] == '\t') {
		sawSpace = true
		j++
	}
	if j < len(src) && src[j] == '#' {
		if !sawSpace {
			return 0, 0, false
		}
		for j < len(src) && src[j] != '\n' {
			j++
		}
	}
	if j < len(src) && src[j] == '\r' {
		j++
	}
	if j < len(src) && src[j] == '\n' {
		return explicitIndent, j + 1, true
	}
	if j == len(src) {
		return explicitIndent, j, true
	}
	return 0, 0, false
}

func yamlPrefixHasMappingColon(prefix []byte) bool {
	inSingle := false
	inDouble := false
	flowDepth := 0
	atTokenStart := true
	prevWasFlowOrQuote := false
	for i := 0; i < len(prefix); i++ {
		ch := prefix[i]
		if inSingle {
			if ch == '\'' {
				if i+1 < len(prefix) && prefix[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
				atTokenStart = false
				prevWasFlowOrQuote = true
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(prefix) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
				atTokenStart = false
				prevWasFlowOrQuote = true
			}
			continue
		}
		switch ch {
		case ' ', '\t':
			continue
		case '&', '!':
			if atTokenStart {
				for i+1 < len(prefix) && !isYAMLWhitespaceOrEOF(prefix, i+1) && (flowDepth == 0 || !isYAMLFlowDelim(prefix[i+1])) {
					i++
				}
				prevWasFlowOrQuote = false
				continue
			}
			atTokenStart = false
			prevWasFlowOrQuote = false
		case '[', '{':
			if atTokenStart || flowDepth > 0 {
				flowDepth++
				atTokenStart = true
				prevWasFlowOrQuote = false
			} else {
				atTokenStart = false
				prevWasFlowOrQuote = false
			}
		case ']', '}':
			if flowDepth > 0 {
				flowDepth--
				atTokenStart = false
				prevWasFlowOrQuote = true
			} else {
				atTokenStart = false
				prevWasFlowOrQuote = false
			}
		case ',':
			if flowDepth > 0 {
				atTokenStart = true
				prevWasFlowOrQuote = false
			} else {
				atTokenStart = false
				prevWasFlowOrQuote = false
			}
		case '\'':
			if atTokenStart {
				inSingle = true
				atTokenStart = false
				prevWasFlowOrQuote = false
			} else {
				prevWasFlowOrQuote = false
			}
		case '"':
			if atTokenStart {
				inDouble = true
				atTokenStart = false
				prevWasFlowOrQuote = false
			} else {
				prevWasFlowOrQuote = false
			}
		case ':':
			switch {
			case flowDepth == 0:
				if i+1 >= len(prefix) || prefix[i+1] == ' ' || prefix[i+1] == '\t' {
					return true
				}
				atTokenStart = false
				prevWasFlowOrQuote = false
			case i+1 >= len(prefix) || prefix[i+1] == ' ' || prefix[i+1] == '\t' || prevWasFlowOrQuote || isYAMLFlowDelim(prefix[i+1]):
				atTokenStart = true
				prevWasFlowOrQuote = false
			default:
				atTokenStart = false
				prevWasFlowOrQuote = false
			}
		default:
			atTokenStart = false
			prevWasFlowOrQuote = false
		}
	}
	return false
}

func yamlBlockHeaderParentIndent(prefix []byte, lastEmptyKeyIndent int) int {
	col := 0
	for col < len(prefix) && prefix[col] == ' ' {
		col++
	}
	if col == 0 && bytes.HasPrefix(prefix, []byte("---")) && (len(prefix) == 3 || prefix[3] == ' ' || prefix[3] == '\t') {
		return -1
	}
	lastIndicatorCol := -1
	for col < len(prefix) && (prefix[col] == '-' || prefix[col] == '?') && (col+1 >= len(prefix) || prefix[col+1] == ' ' || prefix[col+1] == '\t') {
		lastIndicatorCol = col
		col++
		for col < len(prefix) && (prefix[col] == ' ' || prefix[col] == '\t') {
			col++
		}
	}
	if yamlPrefixHasMappingColon(prefix[col:]) {
		return col
	}
	if lastIndicatorCol >= 0 {
		return lastIndicatorCol
	}
	if lastEmptyKeyIndent >= 0 {
		return lastEmptyKeyIndent
	}
	return -1
}

func isYAMLDocMarkerAtCol0(content []byte) bool {
	if len(content) < 3 {
		return false
	}
	if !bytes.HasPrefix(content, []byte("---")) && !bytes.HasPrefix(content, []byte("...")) {
		return false
	}
	return len(content) == 3 || content[3] == ' ' || content[3] == '\t'
}

// normalizeYAML12DoubleQuotedSlash converts RFC/YAML 1.2 `\/` escapes inside double-quoted
// YAML strings to `/` while preserving exact line numbers and ignoring single-quoted strings,
// plain scalars (including mid-word apostrophes like `title: User's API`), YAML block scalars
// (`|`/`>`), comments, and escaped backslashes (`\\/`). go.yaml.in/yaml/v3 rejects `\/` even
// though YAML 1.2 §5.7 permits it.
func normalizeYAML12DoubleQuotedSlash(src []byte) ([]byte, bool) {
	var out bytes.Buffer
	out.Grow(len(src))
	inDouble := false
	inSingle := false
	inComment := false
	changed := false
	flowDepth := 0
	canStartQuote := true
	prevWasFlowOrQuote := false
	lineStart := 0
	lineEmptyVal := false
	lineKeyOrSeqIndent := -1
	lastEmptyKeyIndent := -1
	lineStartedPlain := false
	inPlainValue := false
	plainValueOwnerIndent := -1

	resetLine := func(nextLineStart int) {
		if flowDepth > 0 {
			// Inside flow collections, newlines behave as flow whitespace: preserve
			// canStartQuote/prevWasFlowOrQuote so multi-line plain scalars in flow do not
			// treat leading quotes on continuation lines as string delimiters.
			inPlainValue = false
			plainValueOwnerIndent = -1
			lineStart = nextLineStart
			lineEmptyVal = false
			lineKeyOrSeqIndent = -1
			lastEmptyKeyIndent = -1
			lineStartedPlain = false
			return
		}

		prevLineContent := bytes.TrimRight(src[lineStart:nextLineStart], "\r\n")
		prevTrimmed := bytes.TrimLeft(prevLineContent, " \t")
		prevIndent := 0
		for prevIndent < len(prevLineContent) && prevLineContent[prevIndent] == ' ' {
			prevIndent++
		}

		if !inPlainValue && lineStartedPlain {
			switch {
			case lineKeyOrSeqIndent >= 0:
				inPlainValue = true
				plainValueOwnerIndent = lineKeyOrSeqIndent
			case lastEmptyKeyIndent >= 0 && prevIndent > lastEmptyKeyIndent:
				inPlainValue = true
				plainValueOwnerIndent = lastEmptyKeyIndent
			case lastEmptyKeyIndent < 0 && !hasYAMLDirectivePrefix(prevLineContent):
				inPlainValue = true
				plainValueOwnerIndent = -1
			}
		}

		if lineEmptyVal && lineKeyOrSeqIndent >= 0 {
			lastEmptyKeyIndent = lineKeyOrSeqIndent
		} else if len(prevTrimmed) > 0 && prevTrimmed[0] != '#' {
			lastEmptyKeyIndent = -1
		}

		lineStart = nextLineStart
		canStartQuote = true
		prevWasFlowOrQuote = false
		lineEmptyVal = false
		lineKeyOrSeqIndent = -1
		lineStartedPlain = false

		if inPlainValue && nextLineStart < len(src) {
			nextEnd := len(src)
			if nl := bytes.IndexByte(src[nextLineStart:], '\n'); nl >= 0 {
				nextEnd = nextLineStart + nl
			}
			nextContent := bytes.TrimRight(src[nextLineStart:nextEnd], "\r")
			nextTrimmed := bytes.TrimLeft(nextContent, " \t")
			switch {
			case isYAMLDocMarkerAtCol0(nextContent):
				inPlainValue = false
				plainValueOwnerIndent = -1
			case len(nextTrimmed) == 0:
				// Blank lines inside a multi-line plain scalar keep the plain scalar active.
				canStartQuote = false
			default:
				nextIndent := 0
				for nextIndent < len(nextContent) && nextContent[nextIndent] == ' ' {
					nextIndent++
				}
				if nextIndent > plainValueOwnerIndent {
					canStartQuote = false
				} else {
					inPlainValue = false
					plainValueOwnerIndent = -1
				}
			}
		}
	}

	for i := 0; i < len(src); {
		ch := src[i]
		if inComment {
			out.WriteByte(ch)
			i++
			if ch == '\n' {
				inComment = false
				resetLine(i)
			}
			continue
		}
		if inSingle {
			out.WriteByte(ch)
			if ch == '\'' {
				if i+1 < len(src) && src[i+1] == '\'' {
					out.WriteByte(src[i+1])
					i += 2
					continue
				}
				inSingle = false
				canStartQuote = false
				prevWasFlowOrQuote = true
			}
			i++
			if ch == '\n' {
				lineStart = i
			}
			continue
		}
		if inDouble {
			if ch == '"' {
				out.WriteByte(ch)
				inDouble = false
				canStartQuote = false
				prevWasFlowOrQuote = true
				i++
				continue
			}
			if ch == '\\' && i+1 < len(src) {
				next := src[i+1]
				if next == '/' {
					out.WriteByte('/')
					changed = true
					i += 2
					continue
				}
				out.WriteByte(ch)
				out.WriteByte(next)
				i += 2
				if next == '\n' {
					lineStart = i
				}
				continue
			}
			out.WriteByte(ch)
			i++
			if ch == '\n' {
				lineStart = i
			}
			continue
		}

		// Handle YAML document-start (`---`) and document-end (`...`) markers at column 0 followed by whitespace.
		if flowDepth == 0 && i == lineStart &&
			(bytes.HasPrefix(src[i:], []byte("---")) || bytes.HasPrefix(src[i:], []byte("..."))) &&
			isYAMLWhitespaceOrEOF(src, i+3) {
			out.Write(src[i : i+3])
			i += 3
			canStartQuote = true
			prevWasFlowOrQuote = false
			inPlainValue = false
			plainValueOwnerIndent = -1
			lineStartedPlain = false
			continue
		}

		// Handle YAML block scalar headers (`|` / `>`) outside flow context at scalar-value positions.
		if flowDepth == 0 && canStartQuote && (ch == '|' || ch == '>') {
			if explicitIndent, lineEnd, ok := parseYAMLBlockScalarHeader(src, i); ok {
				parentIndent := yamlBlockHeaderParentIndent(src[lineStart:i], lastEmptyKeyIndent)
				var minIndent int
				if explicitIndent > 0 {
					if parentIndent < 0 {
						minIndent = explicitIndent
					} else {
						minIndent = parentIndent + explicitIndent
					}
				} else {
					minIndent = parentIndent + 1
				}
				out.Write(src[i:lineEnd])
				i = lineEnd
				// Copy all indented or blank lines of the block scalar verbatim without toggling quote state.
				for i < len(src) {
					nextNL := bytes.IndexByte(src[i:], '\n')
					end := len(src)
					if nextNL >= 0 {
						end = i + nextNL + 1
					}
					content := bytes.TrimRight(src[i:end], "\r\n")
					if isYAMLDocMarkerAtCol0(content) {
						break
					}
					indent := 0
					for indent < len(content) && content[indent] == ' ' {
						indent++
					}
					if indent == len(content) || indent >= minIndent {
						out.Write(src[i:end])
						i = end
						continue
					}
					break
				}
				lineStart = i
				canStartQuote = true
				prevWasFlowOrQuote = false
				lineEmptyVal = false
				lineKeyOrSeqIndent = -1
				lastEmptyKeyIndent = -1
				lineStartedPlain = false
				inPlainValue = false
				plainValueOwnerIndent = -1
				continue
			}
		}

		switch ch {
		case '\n':
			out.WriteByte(ch)
			i++
			resetLine(i)
			continue
		case '\r', ' ', '\t':
			out.WriteByte(ch)
			i++
			continue
		case '#':
			if i == 0 || src[i-1] == ' ' || src[i-1] == '\t' || src[i-1] == '\n' || src[i-1] == '\r' {
				inComment = true
			} else {
				canStartQuote = false
				prevWasFlowOrQuote = false
				lineEmptyVal = false
			}
			out.WriteByte(ch)
			i++
			continue
		case '&', '!':
			if canStartQuote {
				// YAML anchor (&name) or tag (!tag) property precedes the scalar/collection token.
				out.WriteByte(ch)
				i++
				for i < len(src) && !isYAMLWhitespaceOrEOF(src, i) && (flowDepth == 0 || !isYAMLFlowDelim(src[i])) {
					out.WriteByte(src[i])
					i++
				}
				prevWasFlowOrQuote = false
				continue
			}
			canStartQuote = false
			prevWasFlowOrQuote = false
			lineEmptyVal = false
			out.WriteByte(ch)
			i++
			continue
		case '[':
			if canStartQuote || flowDepth > 0 {
				flowDepth++
				canStartQuote = true
				prevWasFlowOrQuote = false
				lineEmptyVal = false
			} else {
				prevWasFlowOrQuote = false
				lineEmptyVal = false
			}
			out.WriteByte(ch)
			i++
			continue
		case '{':
			if canStartQuote || flowDepth > 0 {
				flowDepth++
				canStartQuote = true
				prevWasFlowOrQuote = false
				lineEmptyVal = false
			} else {
				prevWasFlowOrQuote = false
				lineEmptyVal = false
			}
			out.WriteByte(ch)
			i++
			continue
		case ']', '}':
			if flowDepth > 0 {
				flowDepth--
				canStartQuote = false
				prevWasFlowOrQuote = true
				lineEmptyVal = false
			}
			out.WriteByte(ch)
			i++
			continue
		case ',':
			if flowDepth > 0 {
				canStartQuote = true
				prevWasFlowOrQuote = false
				lineEmptyVal = false
			}
			out.WriteByte(ch)
			i++
			continue
		case ':':
			if !inPlainValue && (isYAMLWhitespaceOrEOF(src, i+1) || (flowDepth > 0 && (prevWasFlowOrQuote || isYAMLFlowDelim(src[i+1])))) {
				canStartQuote = true
				prevWasFlowOrQuote = false
				if flowDepth == 0 {
					lineKeyOrSeqIndent = yamlBlockHeaderParentIndent(src[lineStart:i+1], lastEmptyKeyIndent)
					lineEmptyVal = true
					lineStartedPlain = false
				}
			} else {
				if flowDepth == 0 && canStartQuote {
					lineStartedPlain = true
				}
				canStartQuote = false
				prevWasFlowOrQuote = false
				lineEmptyVal = false
			}
			out.WriteByte(ch)
			i++
			continue
		case '-', '?':
			if canStartQuote && isYAMLWhitespaceOrEOF(src, i+1) {
				prevWasFlowOrQuote = false
				if flowDepth == 0 {
					lineKeyOrSeqIndent = i - lineStart
					lineEmptyVal = true
					lineStartedPlain = false
				}
			} else {
				if flowDepth == 0 && canStartQuote {
					lineStartedPlain = true
				}
				canStartQuote = false
				prevWasFlowOrQuote = false
				lineEmptyVal = false
			}
			out.WriteByte(ch)
			i++
			continue
		case '\'':
			if canStartQuote {
				inSingle = true
				lineEmptyVal = false
			} else {
				prevWasFlowOrQuote = false
				lineEmptyVal = false
			}
			out.WriteByte(ch)
			i++
			continue
		case '"':
			if canStartQuote {
				inDouble = true
				lineEmptyVal = false
			} else {
				prevWasFlowOrQuote = false
				lineEmptyVal = false
			}
			out.WriteByte(ch)
			i++
			continue
		default:
			if flowDepth == 0 && canStartQuote {
				lineStartedPlain = true
			}
			canStartQuote = false
			prevWasFlowOrQuote = false
			lineEmptyVal = false
			out.WriteByte(ch)
			i++
			continue
		}
	}
	return out.Bytes(), changed
}

func hasYAMLDirectivePrefix(line []byte) bool {
	return bytes.HasPrefix(line, []byte("%YAML ")) ||
		bytes.HasPrefix(line, []byte("%YAML\t")) ||
		bytes.HasPrefix(line, []byte("%TAG ")) ||
		bytes.HasPrefix(line, []byte("%TAG\t"))
}

// parseYAMLVersionDirective validates a column-0 YAML 1.2 §6.8.1 `%YAML <major>.<minor>`
// directive line (with optional trailing whitespace and `#` comment) and returns the major/minor
// version strings plus the byte index of the minor version within line.
func parseYAMLVersionDirective(line []byte) (major, minor string, minorIdx int, ok bool) {
	line = bytes.TrimRight(line, "\r")
	if !bytes.HasPrefix(line, []byte("%YAML")) || len(line) <= 5 {
		return "", "", -1, false
	}
	if line[5] != ' ' && line[5] != '\t' {
		return "", "", -1, false
	}
	i := 5
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	majStart := i
	for i < len(line) && line[i] >= '0' && line[i] <= '9' {
		i++
	}
	if i == majStart || i >= len(line) || line[i] != '.' {
		return "", "", -1, false
	}
	major = string(line[majStart:i])
	i++ // consume '.'
	minStart := i
	for i < len(line) && line[i] >= '0' && line[i] <= '9' {
		i++
	}
	if i == minStart {
		return "", "", -1, false
	}
	minor = string(line[minStart:i])
	if i < len(line) {
		if line[i] != ' ' && line[i] != '\t' {
			return "", "", -1, false
		}
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i < len(line) && line[i] != '#' {
			return "", "", -1, false
		}
	}
	return major, minor, minStart, true
}

func isYAMLWordChar(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '-'
}

func isASCIIHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'F') || (b >= 'a' && b <= 'f')
}

func isYAMLURICharNoPct(b byte) bool {
	if isYAMLWordChar(b) {
		return true
	}
	switch b {
	case '#', ';', '/', '?', ':', '@', '&', '=', '+', '$', ',', '_', '.', '!', '~', '*', '\'', '(', ')', '[', ']':
		return true
	}
	return false
}

// parseYAMLTagDirective validates a column-0 YAML 1.2 §6.8.2 `%TAG <handle> <prefix>`
// directive line (with optional trailing whitespace and `#` comment) and returns the tag handle.
func parseYAMLTagDirective(line []byte) (handle string, ok bool) {
	line = bytes.TrimRight(line, "\r")
	if !bytes.HasPrefix(line, []byte("%TAG")) || len(line) <= 4 {
		return "", false
	}
	if line[4] != ' ' && line[4] != '\t' {
		return "", false
	}
	i := 4
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) || line[i] != '!' {
		return "", false
	}
	handleStart := i
	i++ // consume leading '!'
	if i < len(line) && line[i] != ' ' && line[i] != '\t' {
		if line[i] == '!' {
			// Secondary tag handle `!!`.
			i++
		} else {
			// Named tag handle `!<ns-word-char>+!`.
			wordStart := i
			for i < len(line) && isYAMLWordChar(line[i]) {
				i++
			}
			if i == wordStart || i >= len(line) || line[i] != '!' {
				return "", false
			}
			i++
		}
	}
	handle = string(line[handleStart:i])

	// Require whitespace separating handle and prefix.
	if i >= len(line) || (line[i] != ' ' && line[i] != '\t') {
		return "", false
	}
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) || line[i] == '#' {
		return "", false
	}

	// Parse YAML 1.2 ns-tag-prefix: either local (`!` ns-uri-char*) or global (ns-tag-char ns-uri-char*).
	switch {
	case line[i] == '!':
		i++
	case line[i] == '%':
		if i+2 >= len(line) || !isASCIIHexDigit(line[i+1]) || !isASCIIHexDigit(line[i+2]) {
			return "", false
		}
		i += 3
	case isYAMLURICharNoPct(line[i]) && line[i] != ',' && line[i] != '[' && line[i] != ']':
		i++
	default:
		return "", false
	}
	for i < len(line) && line[i] != ' ' && line[i] != '\t' {
		if line[i] == '%' {
			if i+2 >= len(line) || !isASCIIHexDigit(line[i+1]) || !isASCIIHexDigit(line[i+2]) {
				return "", false
			}
			i += 3
			continue
		}
		if !isYAMLURICharNoPct(line[i]) {
			return "", false
		}
		i++
	}

	// Only optional whitespace and `#` comment may follow the prefix.
	if i < len(line) {
		if line[i] != ' ' && line[i] != '\t' {
			return "", false
		}
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i < len(line) && line[i] != '#' {
			return "", false
		}
	}
	return handle, true
}

func isYAMLDocEndLine(line []byte) bool {
	line = bytes.TrimRight(line, "\r")
	if !bytes.HasPrefix(line, []byte("...")) {
		return false
	}
	if len(line) == 3 {
		return true
	}
	if line[3] != ' ' && line[3] != '\t' {
		return false
	}
	rest := bytes.TrimLeft(line[3:], " \t")
	return len(rest) == 0 || rest[0] == '#'
}

// normalizeYAML12VersionDirective rewrites valid `%YAML 1.2` directives in document directive
// header positions (before `---`, at stream start or after `...`) to `%YAML 1.1` in-place on a
// copy so go.yaml.in/yaml/v3 accepts valid YAML 1.2 files with identical byte offsets and line
// numbers, while continuing to reject missing `---`, duplicate `%YAML`, `%YAML 2.0`, and malformed
// trailing tokens.
func normalizeYAML12VersionDirective(src []byte) ([]byte, bool) {
	var out []byte
	inDirectiveZone := true
	changed := false

	for offset := 0; offset < len(src); {
		nl := bytes.IndexByte(src[offset:], '\n')
		var lineEnd, nextOffset int
		if nl < 0 {
			lineEnd = len(src)
			nextOffset = len(src)
		} else {
			lineEnd = offset + nl
			nextOffset = lineEnd + 1
		}
		line := src[offset:lineEnd]
		trimmed := bytes.TrimSpace(line)

		if inDirectiveZone {
			switch {
			case len(trimmed) == 0 || trimmed[0] == '#':
			case isYAMLDocEndLine(line):
			case bytes.HasPrefix(line, []byte("%YAML")):
				if major, minor, minorIdx, ok := parseYAMLVersionDirective(line); ok && major == "1" && minor == "2" {
					if out == nil {
						out = append([]byte(nil), src...)
					}
					out[offset+minorIdx] = '1'
					changed = true
				}
			case bytes.HasPrefix(line, []byte("%TAG ")) || bytes.HasPrefix(line, []byte("%TAG\t")):
				if _, ok := parseYAMLTagDirective(line); !ok {
					inDirectiveZone = false
				}
			default:
				inDirectiveZone = false
			}
		} else if isYAMLDocEndLine(line) {
			inDirectiveZone = true
		}

		offset = nextOffset
	}
	if !changed {
		return src, false
	}
	return out, true
}

// stripTrailingYAMLCommentOutsideJSONString strips a trailing YAML `# ...` comment from a
// single line only when the `#` occurs outside JSON double-quoted strings and is preceded by
// start-of-line or whitespace (` ` or `\t`).
func stripTrailingYAMLCommentOutsideJSONString(line []byte) ([]byte, bool) {
	inStr := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inStr = false
			}
			continue
		}
		if ch == '"' {
			inStr = true
			continue
		}
		if ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return bytes.TrimRight(line[:i], " \t\r"), true
		}
	}
	return line, false
}

// stripLeadingYAMLCommentsAndDocMarker strips leading blank lines, `#` comment lines, `%YAML`/`%TAG`
// directives before `---`, and an optional single `---` document start marker (plus trailing `...`
// and `#` comments outside JSON strings) so directive/comment/marker-wrapped JSON embedded in
// `.yaml`/`.yml` files can be decoded via encoding/json while preserving line offsets.
func stripLeadingYAMLCommentsAndDocMarker(src []byte) ([]byte, int) {
	rest := src
	skippedLines := 0
	sawDocStart := false
	sawDirective := false
	sawYAMLDirective := false
	var seenTagHandles map[string]bool
	for len(rest) > 0 {
		nl := bytes.IndexByte(rest, '\n')
		var line []byte
		if nl < 0 {
			line = rest
		} else {
			line = rest[:nl]
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 || trimmed[0] == '#' {
			if nl < 0 {
				return nil, skippedLines
			}
			rest = rest[nl+1:]
			skippedLines++
			continue
		}
		if !sawDocStart && hasYAMLDirectivePrefix(line) {
			switch {
			case bytes.HasPrefix(line, []byte("%YAML")):
				major, minor, _, ok := parseYAMLVersionDirective(line)
				if !ok || sawYAMLDirective || major != "1" || (minor != "1" && minor != "2") {
					return nil, skippedLines
				}
				sawYAMLDirective = true
			case bytes.HasPrefix(line, []byte("%TAG")):
				handle, ok := parseYAMLTagDirective(line)
				if !ok || seenTagHandles[handle] {
					return nil, skippedLines
				}
				if seenTagHandles == nil {
					seenTagHandles = make(map[string]bool)
				}
				seenTagHandles[handle] = true
			default:
				return nil, skippedLines
			}
			sawDirective = true
			if nl < 0 {
				return nil, skippedLines
			}
			rest = rest[nl+1:]
			skippedLines++
			continue
		}
		if !sawDocStart && bytes.HasPrefix(line, []byte("---")) && (len(line) == 3 || line[3] == ' ' || line[3] == '\t' || line[3] == '\r') {
			sawDocStart = true
			after := bytes.TrimSpace(line[3:])
			if len(after) == 0 || after[0] == '#' {
				if nl < 0 {
					return nil, skippedLines
				}
				rest = rest[nl+1:]
				skippedLines++
				continue
			}
			// Inline `--- {"openapi": ...}` or `---\t{"openapi": ...}` on same line:
			// keep payload after `---` and fall through to trailing `...` / `#` stripping.
			rest = rest[3:]
			break
		}
		break
	}
	if sawDirective && !sawDocStart {
		return nil, skippedLines
	}

	// Strip optional trailing YAML document end marker(s) `...` and `#` comments outside JSON strings.
	trimmedEnd := bytes.TrimRight(rest, " \t\r\n")
	for len(trimmedEnd) > 0 {
		lastNL := bytes.LastIndexByte(trimmedEnd, '\n')
		var tail []byte
		if lastNL < 0 {
			tail = trimmedEnd
		} else {
			tail = trimmedEnd[lastNL+1:]
		}
		if isYAMLDocEndLine(tail) {
			if lastNL < 0 {
				return nil, skippedLines
			}
			trimmedEnd = bytes.TrimRight(trimmedEnd[:lastNL], " \t\r\n")
			continue
		}
		cleanTail, strippedComment := stripTrailingYAMLCommentOutsideJSONString(tail)
		tt := bytes.TrimSpace(cleanTail)
		if len(tt) == 0 {
			if lastNL < 0 {
				return nil, skippedLines
			}
			trimmedEnd = bytes.TrimRight(trimmedEnd[:lastNL], " \t\r\n")
			continue
		}
		if strippedComment {
			if lastNL < 0 {
				trimmedEnd = cleanTail
			} else {
				trimmedEnd = append(append([]byte(nil), trimmedEnd[:lastNL+1]...), cleanTail...)
			}
		}
		break
	}
	return trimmedEnd, skippedLines
}

func offsetYAMLNodeLines(node *yaml.Node, delta int) {
	if node == nil || delta == 0 {
		return
	}
	if node.Line > 0 {
		node.Line += delta
	}
	for _, ch := range node.Content {
		offsetYAMLNodeLines(ch, delta)
	}
}

// parseHardeningStructuredDocs parses YAML or JSON files into yaml.Node documents.
// Whenever the BOM-stripped content is valid RFC 8259 JSON (regardless of file extension,
// including JSON stored in .yaml/.yml files or wrapped with leading YAML comments / `---`),
// it decodes via encoding/json directly. For YAML 1.2 documents using `\/` double-quoted escapes
// rejected by go.yaml.in/yaml/v3, it normalizes `\/` inside double-quoted strings and retries.
func parseHardeningStructuredDocs(_ string, data []byte) ([]*yaml.Node, error) {
	stripped := stripUTF8BOM(data)
	if json.Valid(stripped) {
		return parseJSONAsYAMLDocuments(stripped)
	}
	docs, err := parseYAMLDocuments(stripped)
	if err == nil {
		return docs, nil
	}
	if unwrapped, lineOffset := stripLeadingYAMLCommentsAndDocMarker(stripped); len(unwrapped) > 0 && json.Valid(unwrapped) {
		jDocs, jErr := parseJSONAsYAMLDocuments(unwrapped)
		if jErr == nil {
			for _, d := range jDocs {
				offsetYAMLNodeLines(d, lineOffset)
			}
			return jDocs, nil
		}
		return nil, jErr
	}
	candidate := stripped
	changed := false
	if normDir, dirChanged := normalizeYAML12VersionDirective(candidate); dirChanged {
		candidate = normDir
		changed = true
	}
	if normSlash, slashChanged := normalizeYAML12DoubleQuotedSlash(candidate); slashChanged {
		candidate = normSlash
		changed = true
	}
	if changed {
		if nDocs, nErr := parseYAMLDocuments(candidate); nErr == nil {
			return nDocs, nil
		}
	}
	return nil, err
}
