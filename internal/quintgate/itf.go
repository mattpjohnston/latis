package quintgate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const (
	// MaxITFBytes caps the maximum size of an ITF JSON counterexample trace read by Latis.
	MaxITFBytes int64 = 2 * 1024 * 1024

	maxITFStates               = 1024
	maxITFDepth                = 64
	maxITFFieldsPerState       = 512
	maxSafeJSONInt       int64 = 9007199254740991 // 2^53 - 1
)

// ITFTraceStep represents one normalized step in an ITF counterexample trace.
// Step 0 carries the full State; subsequent steps carry only Changes and Removed keys.
type ITFTraceStep struct {
	Index   int            `json:"index"`
	Action  string         `json:"action,omitempty"`
	State   map[string]any `json:"state,omitempty"`
	Changes map[string]any `json:"changes,omitempty"`
	Removed []string       `json:"removed,omitempty"`
}

// DeltaTrace holds a normalized ITF counterexample trace compressed into an initial
// state plus per-step state deltas.
type DeltaTrace struct {
	Format    string         `json:"format"`
	Vars      []string       `json:"vars,omitempty"`
	StepCount int            `json:"step_count"`
	Steps     []ITFTraceStep `json:"steps"`
	Truncated bool           `json:"truncated,omitempty"`
}

type canonicalITFItem struct {
	val   any
	key   []byte
	entry []byte
}

// ParseITFTrace strictly parses and normalizes an Apalache/Quint ADR-015 ITF JSON
// counterexample trace and compresses states into an initial full state followed by
// per-step canonical deltas.
func ParseITFTrace(raw []byte) (*DeltaTrace, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("ITF trace is empty")
	}
	if int64(len(raw)) > MaxITFBytes {
		return nil, errors.New("ITF trace exceeds max size")
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return nil, errors.New("ITF trace contains NUL byte")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("ITF trace is not valid UTF-8")
	}
	if !json.Valid(raw) {
		return nil, errors.New("ITF trace is not valid JSON")
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	decoded, err := decodeStrictITFToken(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, trailErr := dec.Token(); !errors.Is(trailErr, io.EOF) {
		return nil, errors.New("ITF trace contains trailing tokens")
	}

	root, ok := decoded.(map[string]any)
	if !ok {
		return nil, errors.New("ITF trace top-level value must be a JSON object")
	}

	if rawMeta, hasMeta := root["#meta"]; hasMeta {
		metaObj, metaOK := rawMeta.(map[string]any)
		if !metaOK {
			return nil, errors.New("ITF trace #meta must be a JSON object")
		}
		if rawFmt, hasFmt := metaObj["format"]; hasFmt {
			fmtStr, fmtOK := rawFmt.(string)
			if !fmtOK || fmtStr != "ITF" {
				return nil, errors.New("ITF trace #meta.format must be \"ITF\"")
			}
		}
	}

	varSet := make(map[string]struct{})
	if rawVars, hasVars := root["vars"]; hasVars {
		varArr, varsOK := rawVars.([]any)
		if !varsOK || len(varArr) > maxITFFieldsPerState {
			return nil, errors.New("ITF trace vars must be a bounded string array")
		}
		for _, item := range varArr {
			name, nameOK := item.(string)
			if !nameOK {
				return nil, errors.New("ITF trace vars entries must be strings")
			}
			if name != "#meta" {
				varSet[name] = struct{}{}
			}
		}
	}

	rawStates, statesOK := root["states"].([]any)
	if !statesOK || len(rawStates) == 0 || len(rawStates) > maxITFStates {
		return nil, errors.New("ITF trace states must be a non-empty bounded array")
	}

	steps := make([]ITFTraceStep, len(rawStates))
	var prevCanon map[string]string

	for i, rawState := range rawStates {
		stateObj, objOK := rawState.(map[string]any)
		if !objOK {
			return nil, errors.New("ITF state entry must be a JSON object")
		}

		stepIndex := i
		action := ""
		fieldCount := len(stateObj)
		if rawStateMeta, hasMeta := stateObj["#meta"]; hasMeta {
			fieldCount--
			metaObj, metaOK := rawStateMeta.(map[string]any)
			if !metaOK {
				return nil, errors.New("ITF state #meta must be a JSON object")
			}
			if rawIdx, hasIdx := metaObj["index"]; hasIdx {
				idxVal, idxErr := parseNonNegativeITFInt(rawIdx)
				if idxErr != nil {
					return nil, idxErr
				}
				stepIndex = idxVal
			}
			if rawAct, hasAct := metaObj["action"]; hasAct {
				actStr, actOK := rawAct.(string)
				if !actOK {
					return nil, errors.New("ITF state #meta.action must be a string")
				}
				action = actStr
			}
		}
		if fieldCount > maxITFFieldsPerState {
			return nil, errors.New("ITF state exceeds max variable count")
		}

		keys := make([]string, 0, fieldCount)
		for k := range stateObj {
			if k != "#meta" {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)

		normState := make(map[string]any, len(keys))
		curCanon := make(map[string]string, len(keys))
		for _, k := range keys {
			normVal, normErr := normalizeITFValue(stateObj[k], 0)
			if normErr != nil {
				return nil, normErr
			}
			canonBytes, canonErr := receipt.CanonicalJSON(normVal)
			if canonErr != nil {
				return nil, canonErr
			}
			normState[k] = normVal
			curCanon[k] = string(canonBytes)
			varSet[k] = struct{}{}
		}

		if action == "" {
			if mbtAct, mbtOK := normState["mbt::actionTaken"].(string); mbtOK {
				action = mbtAct
			}
		}

		if i == 0 {
			steps[0] = ITFTraceStep{Index: stepIndex, Action: action, State: normState}
		} else {
			changes := make(map[string]any)
			for _, k := range keys {
				if prevVal, existed := prevCanon[k]; !existed || prevVal != curCanon[k] {
					changes[k] = normState[k]
				}
			}
			var removed []string
			for k := range prevCanon {
				if _, exists := curCanon[k]; !exists {
					removed = append(removed, k)
				}
			}
			sort.Strings(removed)
			if len(changes) == 0 {
				changes = nil
			}
			steps[i] = ITFTraceStep{Index: stepIndex, Action: action, Changes: changes, Removed: removed}
		}
		prevCanon = curCanon
	}

	vars := make([]string, 0, len(varSet))
	for k := range varSet {
		vars = append(vars, k)
	}
	sort.Strings(vars)

	return &DeltaTrace{
		Format:    "ITF",
		Vars:      vars,
		StepCount: len(steps),
		Steps:     steps,
	}, nil
}

func decodeStrictITFToken(dec *json.Decoder, depth int) (any, error) {
	if depth > maxITFDepth {
		return nil, errors.New("ITF JSON exceeds max nesting depth")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	if depth >= maxITFDepth {
		return nil, errors.New("ITF JSON exceeds max nesting depth")
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		for dec.More() {
			keyTok, keyErr := dec.Token()
			if keyErr != nil {
				return nil, keyErr
			}
			key, isStr := keyTok.(string)
			if !isStr {
				return nil, errors.New("ITF JSON non-string object key")
			}
			if _, dup := obj[key]; dup {
				return nil, fmt.Errorf("ITF JSON duplicate key %q", key)
			}
			val, valErr := decodeStrictITFToken(dec, depth+1)
			if valErr != nil {
				return nil, valErr
			}
			obj[key] = val
		}
		endTok, endErr := dec.Token()
		if endErr != nil || endTok != json.Delim('}') {
			return nil, errors.New("ITF JSON invalid object close")
		}
		return obj, nil
	case '[':
		arr := make([]any, 0)
		for dec.More() {
			elem, elemErr := decodeStrictITFToken(dec, depth+1)
			if elemErr != nil {
				return nil, elemErr
			}
			arr = append(arr, elem)
		}
		endTok, endErr := dec.Token()
		if endErr != nil || endTok != json.Delim(']') {
			return nil, errors.New("ITF JSON invalid array close")
		}
		return arr, nil
	default:
		return nil, errors.New("ITF JSON unexpected delimiter")
	}
}

func parseNonNegativeITFInt(v any) (int, error) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("ITF #meta.index must be a non-negative integer")
	}
	s := string(num)
	if !isUnsignedDecimalInt(s) {
		return 0, errors.New("ITF #meta.index must be a non-negative integer")
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || n > maxSafeJSONInt || n > int64(math.MaxInt) {
		return 0, errors.New("ITF #meta.index out of range")
	}
	return int(n), nil
}

func isUnsignedDecimalInt(s string) bool {
	if s == "" {
		return false
	}
	if s == "0" {
		return true
	}
	if s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func normalizeITFValue(v any, depth int) (any, error) {
	if depth > maxITFDepth {
		return nil, errors.New("ITF value exceeds max nesting depth")
	}
	switch x := v.(type) {
	case nil, bool, string:
		return x, nil
	case json.Number:
		s := string(x)
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n >= -maxSafeJSONInt && n <= maxSafeJSONInt {
			return n, nil
		}
		if _, err := receipt.CanonicalJSON(x); err != nil {
			return nil, err
		}
		return x, nil
	case []any:
		out := make([]any, len(x))
		for i, elem := range x {
			norm, err := normalizeITFValue(elem, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = norm
		}
		return out, nil
	case map[string]any:
		if len(x) == 1 {
			for k, rawVal := range x {
				switch k {
				case "#bigint":
					s, ok := rawVal.(string)
					if !ok || s == "" {
						return nil, errors.New("invalid ITF #bigint")
					}
					digits := strings.TrimPrefix(s, "-")
					if !isUnsignedDecimalInt(digits) {
						return nil, errors.New("invalid ITF #bigint")
					}
					if s == "-0" {
						return int64(0), nil
					}
					if n, err := strconv.ParseInt(s, 10, 64); err == nil && n >= -maxSafeJSONInt && n <= maxSafeJSONInt {
						return n, nil
					}
					return s, nil
				case "#set":
					return normalizeITFCollection(rawVal, depth+1, false)
				case "#map":
					return normalizeITFCollection(rawVal, depth+1, true)
				case "#tup":
					rawElems, ok := rawVal.([]any)
					if !ok {
						return nil, errors.New("ITF #tup value must be an array")
					}
					out := make([]any, len(rawElems))
					for i, elem := range rawElems {
						norm, err := normalizeITFValue(elem, depth+1)
						if err != nil {
							return nil, err
						}
						out[i] = norm
					}
					return map[string]any{"#tup": out}, nil
				case "#unserializable":
					s, ok := rawVal.(string)
					if !ok {
						return nil, errors.New("ITF #unserializable value must be a string")
					}
					return map[string]any{"#unserializable": s}, nil
				}
			}
		}

		keys := make([]string, 0, len(x))
		for k := range x {
			switch k {
			case "#bigint", "#set", "#map", "#tup", "#unserializable":
				return nil, errors.New("ITF wrapper key must be sole object key")
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)

		out := make(map[string]any, len(x))
		for _, k := range keys {
			norm, err := normalizeITFValue(x[k], depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = norm
		}
		return out, nil
	default:
		return nil, errors.New("unsupported ITF JSON value type")
	}
}

func normalizeITFCollection(rawVal any, depth int, isMap bool) (map[string]any, error) {
	rawElems, ok := rawVal.([]any)
	if !ok {
		return nil, errors.New("ITF collection wrapper must be an array")
	}
	items := make([]canonicalITFItem, len(rawElems))
	for i, elem := range rawElems {
		if isMap {
			rawPair, pairOK := elem.([]any)
			if !pairOK || len(rawPair) != 2 {
				return nil, errors.New("ITF #map entries must be 2-element arrays")
			}
			normKey, err := normalizeITFValue(rawPair[0], depth+1)
			if err != nil {
				return nil, err
			}
			normVal, err := normalizeITFValue(rawPair[1], depth+1)
			if err != nil {
				return nil, err
			}
			pair := []any{normKey, normVal}
			keyCanon, err := receipt.CanonicalJSON(normKey)
			if err != nil {
				return nil, err
			}
			entryCanon, err := receipt.CanonicalJSON(pair)
			if err != nil {
				return nil, err
			}
			items[i] = canonicalITFItem{val: pair, key: keyCanon, entry: entryCanon}
			continue
		}
		norm, err := normalizeITFValue(elem, depth)
		if err != nil {
			return nil, err
		}
		canon, err := receipt.CanonicalJSON(norm)
		if err != nil {
			return nil, err
		}
		items[i] = canonicalITFItem{val: norm, key: canon, entry: canon}
	}
	sort.Slice(items, func(i, j int) bool {
		if cmp := bytes.Compare(items[i].key, items[j].key); cmp != 0 {
			return cmp < 0
		}
		return bytes.Compare(items[i].entry, items[j].entry) < 0
	})
	out := make([]any, len(items))
	for i, item := range items {
		out[i] = item.val
	}
	if isMap {
		return map[string]any{"#map": out}, nil
	}
	return map[string]any{"#set": out}, nil
}

// FormatDeltaTraceText renders a normalized DeltaTrace as concise, 80-column-friendly
// plain text showing State 0 in full and only changed/removed variables on later steps.
func FormatDeltaTraceText(trace *DeltaTrace) string {
	if trace == nil || len(trace.Steps) == 0 {
		return ""
	}

	var b strings.Builder
	for i, step := range trace.Steps {
		if b.Len() > MaxBuildOutputBytes {
			break
		}
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString("State ")
		b.WriteString(strconv.Itoa(step.Index))
		if step.Action != "" {
			b.WriteString(" [")
			b.WriteString(model.SanitizeDisplayText(step.Action))
			b.WriteByte(']')
		}
		if i == 0 {
			b.WriteByte(':')
			keys := sortedMapKeys(step.State)
			if len(keys) == 0 {
				b.WriteString("\n  (empty state)")
				continue
			}
			for _, k := range keys {
				if b.Len() > MaxBuildOutputBytes {
					break
				}
				b.WriteString("\n  ")
				b.WriteString(model.SanitizeDisplayText(k))
				b.WriteString(" = ")
				writeITFValue(&b, step.State[k], 0)
			}
			continue
		}

		if len(step.Changes) == 0 && len(step.Removed) == 0 {
			b.WriteString(" (no state changes)")
			continue
		}
		b.WriteString(" (changed):")
		for _, k := range sortedMapKeys(step.Changes) {
			if b.Len() > MaxBuildOutputBytes {
				break
			}
			b.WriteString("\n  ")
			b.WriteString(model.SanitizeDisplayText(k))
			b.WriteString(" = ")
			writeITFValue(&b, step.Changes[k], 0)
		}
		removed := slices.Clone(step.Removed)
		sort.Strings(removed)
		for _, k := range removed {
			if b.Len() > MaxBuildOutputBytes {
				break
			}
			b.WriteString("\n  ")
			b.WriteString(model.SanitizeDisplayText(k))
			b.WriteString(" = <removed>")
		}
	}

	text := b.String()
	const suffix = "\n... (trace truncated)"
	if len(text) > MaxBuildOutputBytes {
		return model.TruncateUTF8(text, MaxBuildOutputBytes-len(suffix), suffix)
	}
	return text
}

func sortedMapKeys(m map[string]any) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func writeITFList(b *strings.Builder, prefix string, elems []any, suffix string, depth int) {
	b.WriteString(prefix)
	for i, elem := range elems {
		if b.Len() > MaxBuildOutputBytes {
			break
		}
		if i > 0 {
			b.WriteString(", ")
		}
		writeITFValue(b, elem, depth)
	}
	b.WriteString(suffix)
}

func writeITFValue(b *strings.Builder, v any, depth int) {
	if b.Len() > MaxBuildOutputBytes {
		return
	}
	if depth > maxITFDepth {
		b.WriteString("...")
		return
	}
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case int:
		b.WriteString(strconv.Itoa(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case float64:
		b.WriteString(strconv.FormatFloat(x, 'g', -1, 64))
	case json.Number:
		b.WriteString(model.SanitizeDisplayText(string(x)))
	case string:
		b.WriteString(model.SanitizeDisplayText(strconv.Quote(x)))
	case []any:
		writeITFList(b, "[", x, "]", depth+1)
	case map[string]any:
		if len(x) == 1 {
			if elems, ok := x["#set"].([]any); ok {
				writeITFList(b, "Set(", elems, ")", depth+1)
				return
			}
			if pairs, ok := x["#map"].([]any); ok {
				b.WriteString("Map(")
				for i, entry := range pairs {
					if b.Len() > MaxBuildOutputBytes {
						break
					}
					if i > 0 {
						b.WriteString(", ")
					}
					if pair, pairOK := entry.([]any); pairOK && len(pair) == 2 {
						writeITFValue(b, pair[0], depth+1)
						b.WriteString(" -> ")
						writeITFValue(b, pair[1], depth+1)
					} else {
						writeITFValue(b, entry, depth+1)
					}
				}
				b.WriteByte(')')
				return
			}
			if elems, ok := x["#tup"].([]any); ok {
				writeITFList(b, "(", elems, ")", depth+1)
				return
			}
			if s, ok := x["#unserializable"].(string); ok {
				b.WriteString("<unserializable: ")
				b.WriteString(model.SanitizeDisplayText(s))
				b.WriteByte('>')
				return
			}
		}
		keys := sortedMapKeys(x)
		b.WriteByte('{')
		for i, k := range keys {
			if b.Len() > MaxBuildOutputBytes {
				break
			}
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(model.SanitizeDisplayText(k))
			b.WriteString(": ")
			writeITFValue(b, x[k], depth+1)
		}
		b.WriteByte('}')
	default:
		b.WriteString(model.SanitizeDisplayText(fmt.Sprintf("%v", x)))
	}
}

func readConfinedITFTrace(itfDir, fileName string) (*DeltaTrace, string, bool, error) {
	root, err := os.OpenRoot(itfDir)
	if err != nil {
		return nil, "", true, err
	}
	defer func() { _ = root.Close() }()

	info, err := root.Lstat(fileName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", false, nil
		}
		return nil, "", true, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, "", true, errors.New("ITF trace must be a regular file")
	}
	if info.Size() > MaxITFBytes {
		return nil, "", true, errors.New("ITF trace exceeds max size")
	}

	f, err := root.Open(fileName)
	if err != nil {
		return nil, "", true, err
	}
	defer func() { _ = f.Close() }()

	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, "", true, errors.New("ITF trace changed or is not a regular file")
	}
	if opened.Size() > MaxITFBytes {
		return nil, "", true, errors.New("ITF trace exceeds max size")
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxITFBytes+1))
	if err != nil {
		return nil, "", true, err
	}
	if int64(len(raw)) > MaxITFBytes {
		return nil, "", true, errors.New("ITF trace exceeds max size")
	}

	parsed, parseErr := ParseITFTrace(raw)
	return parsed, receipt.SHA256Digest(raw), true, parseErr
}
