package quintgate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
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

var (
	errInvalidITF = errors.New("invalid ITF trace")
	errITFLimit   = errors.New("ITF trace exceeds size, depth, or count limit")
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
	key   string
	entry string
}

// ParseITFTrace strictly parses and normalizes an Apalache/Quint ADR-015 ITF JSON
// counterexample trace and compresses states into an initial full state followed by
// per-step canonical deltas bounded to MaxBuildOutputBytes serialized JSON.
func ParseITFTrace(raw []byte) (*DeltaTrace, error) {
	trace, _, err := parseITFTraceWithDigest(raw)
	return trace, err
}

func parseITFTraceWithDigest(raw []byte) (*DeltaTrace, string, error) {
	if int64(len(raw)) > MaxITFBytes {
		return nil, "", errITFLimit
	}
	if len(bytes.TrimSpace(raw)) == 0 || bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) || !json.Valid(raw) {
		return nil, "", errInvalidITF
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	decoded, err := decodeStrictITFToken(dec, 0)
	if err != nil {
		return nil, "", err
	}
	if _, trailErr := dec.Token(); !errors.Is(trailErr, io.EOF) {
		return nil, "", errInvalidITF
	}

	root, ok := decoded.(map[string]any)
	if !ok {
		return nil, "", errInvalidITF
	}

	if rawMeta, hasMeta := root["#meta"]; hasMeta {
		metaObj, metaOK := rawMeta.(map[string]any)
		if !metaOK {
			return nil, "", errInvalidITF
		}
		if rawFmt, hasFmt := metaObj["format"]; hasFmt {
			if fmtStr, fmtOK := rawFmt.(string); !fmtOK || fmtStr != "ITF" {
				return nil, "", errInvalidITF
			}
		}
	}

	varSet := make(map[string]any)
	if rawVars, hasVars := root["vars"]; hasVars {
		varArr, varsOK := rawVars.([]any)
		if !varsOK || len(varArr) > maxITFFieldsPerState {
			return nil, "", errInvalidITF
		}
		for _, item := range varArr {
			name, nameOK := item.(string)
			if !nameOK {
				return nil, "", errInvalidITF
			}
			if name != "#meta" {
				varSet[name] = nil
			}
		}
	}

	rawStates, statesOK := root["states"].([]any)
	if !statesOK || len(rawStates) == 0 || len(rawStates) > maxITFStates {
		return nil, "", errInvalidITF
	}

	// Stream the full untruncated canonical trace (excluding #meta.description) into SHA-256.
	h := sha256.New()
	var hbuf bytes.Buffer
	hbuf.WriteString(`{"format":"ITF","step_count":`)
	hbuf.WriteString(strconv.Itoa(len(rawStates)))
	hbuf.WriteString(`,"steps":[`)
	_, _ = h.Write(hbuf.Bytes())

	steps := make([]ITFTraceStep, 0, min(len(rawStates), 32))
	var prevCanon map[string]string
	usedBytes := 0
	truncated := false

	for i, rawState := range rawStates {
		stateObj, objOK := rawState.(map[string]any)
		if !objOK {
			return nil, "", errInvalidITF
		}

		stepIndex, action := i, ""
		if rawStateMeta, hasMeta := stateObj["#meta"]; hasMeta {
			delete(stateObj, "#meta")
			metaObj, metaOK := rawStateMeta.(map[string]any)
			if !metaOK {
				return nil, "", errInvalidITF
			}
			if rawIdx, hasIdx := metaObj["index"]; hasIdx {
				num, numOK := rawIdx.(json.Number)
				if !numOK || !isUnsignedDecimalInt(string(num)) {
					return nil, "", errInvalidITF
				}
				n, parseErr := strconv.ParseInt(string(num), 10, 64)
				if parseErr != nil || n < 0 || n > maxSafeJSONInt || n > int64(math.MaxInt) {
					return nil, "", errInvalidITF
				}
				stepIndex = int(n)
			}
			if rawAct, hasAct := metaObj["action"]; hasAct {
				actStr, actOK := rawAct.(string)
				if !actOK {
					return nil, "", errInvalidITF
				}
				action = actStr
			}
		}
		if len(stateObj) > maxITFFieldsPerState {
			return nil, "", errITFLimit
		}

		keys := sortedMapKeys(stateObj)
		normState := make(map[string]any, len(keys))
		curCanon := make(map[string]string, len(keys))
		for _, k := range keys {
			normVal, valCanon, normErr := normalizeITFValue(stateObj[k], 0)
			if normErr != nil {
				return nil, "", normErr
			}
			normState[k] = normVal
			curCanon[k] = valCanon
			varSet[k] = nil
		}

		if action == "" {
			if mbtAct, mbtOK := normState["mbt::actionTaken"].(string); mbtOK {
				action = mbtAct
			}
		}

		var changedKeys, removed []string
		if i > 0 {
			for _, k := range keys {
				if prevVal, existed := prevCanon[k]; !existed || prevVal != curCanon[k] {
					changedKeys = append(changedKeys, k)
				}
			}
			for k := range prevCanon {
				if _, exists := curCanon[k]; !exists {
					removed = append(removed, k)
				}
			}
			sort.Strings(removed)
		}

		hbuf.Reset()
		if i > 0 {
			hbuf.WriteByte(',')
		}
		hbuf.WriteByte('{')
		if action != "" {
			hbuf.WriteString(`"action":`)
			hbuf.WriteString(canonicalJSONString(action))
			hbuf.WriteByte(',')
		}
		if i > 0 && len(changedKeys) > 0 {
			writeCanonSeq(&hbuf, `"changes":{`, changedKeys, curCanon, '}')
			hbuf.WriteByte(',')
		}
		hbuf.WriteString(`"index":`)
		hbuf.WriteString(strconv.Itoa(stepIndex))
		if i > 0 && len(removed) > 0 {
			writeCanonSeq(&hbuf, `,"removed":[`, removed, nil, ']')
		}
		if i == 0 && len(keys) > 0 {
			writeCanonSeq(&hbuf, `,"state":{`, keys, curCanon, '}')
		}
		hbuf.WriteByte('}')
		_, _ = h.Write(hbuf.Bytes())

		if i == 0 {
			step0, step0Bytes, step0Trunc := buildBoundedStep0(stepIndex, action, keys, normState, curCanon)
			steps = append(steps, step0)
			usedBytes = step0Bytes
			truncated = step0Trunc
		} else if !truncated {
			if usedBytes+1+hbuf.Len() > MaxBuildOutputBytes {
				truncated = true
			} else {
				var changes map[string]any
				if len(changedKeys) > 0 {
					changes = make(map[string]any, len(changedKeys))
					for _, k := range changedKeys {
						changes[k] = normState[k]
					}
				}
				step := ITFTraceStep{Index: stepIndex, Action: action, Changes: changes, Removed: removed}
				if n := jsonLen(step); usedBytes+1+n > MaxBuildOutputBytes {
					truncated = true
				} else {
					steps = append(steps, step)
					usedBytes += 1 + n
				}
			}
		}
		prevCanon = curCanon
	}

	vars := sortedMapKeys(varSet)

	hbuf.Reset()
	hbuf.WriteByte(']')
	if len(vars) > 0 {
		writeCanonSeq(&hbuf, `,"vars":[`, vars, nil, ']')
	}
	hbuf.WriteByte('}')
	_, _ = h.Write(hbuf.Bytes())

	return &DeltaTrace{
		Format:    "ITF",
		Vars:      vars,
		StepCount: len(rawStates),
		Steps:     steps,
		Truncated: truncated,
	}, "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func writeCanonSeq(buf *bytes.Buffer, prefix string, items []string, canons map[string]string, closer byte) {
	buf.WriteString(prefix)
	for i, s := range items {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.WriteString(canonicalJSONString(s))
		if canons != nil {
			buf.WriteByte(':')
			buf.WriteString(canons[s])
		}
	}
	buf.WriteByte(closer)
}

func jsonLen(v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		return MaxBuildOutputBytes + 1
	}
	return len(b)
}

func buildBoundedStep0(stepIndex int, action string, keys []string, normState map[string]any, curCanon map[string]string) (ITFTraceStep, int, bool) {
	truncated := false
	used := 12 + len(strconv.Itoa(stepIndex)) // [{"index":N}]
	if action != "" {
		al := jsonLen(action)
		if al > MaxBuildOutputBytes-64 {
			action = model.TruncateUTF8(action, (MaxBuildOutputBytes-64)/6, "...")
			al = jsonLen(action)
			truncated = true
		}
		used += 10 + al // ,"action":...
	}
	kept := make(map[string]any, len(keys))
	for _, k := range keys {
		extra := 1
		if len(kept) == 0 {
			extra = len(`,"state":{}`)
		}
		if used+extra+len(k)+3+len(curCanon[k]) > MaxBuildOutputBytes {
			truncated = true
			continue
		}
		n := extra + jsonLen(k) + 1 + jsonLen(normState[k])
		if used+n > MaxBuildOutputBytes {
			truncated = true
			continue
		}
		kept[k] = normState[k]
		used += n
	}
	return ITFTraceStep{Index: stepIndex, Action: action, State: kept}, used, truncated
}

func decodeStrictITFToken(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	if depth >= maxITFDepth {
		return nil, errITFLimit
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
				return nil, errInvalidITF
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
		if _, endErr := dec.Token(); endErr != nil {
			return nil, errInvalidITF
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
		if _, endErr := dec.Token(); endErr != nil {
			return nil, errInvalidITF
		}
		return arr, nil
	default:
		return nil, errInvalidITF
	}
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

func canonicalJSONString(s string) string {
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c >= 0x7f || c == '"' || c == '\\' {
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			_ = enc.Encode(s)
			return strings.TrimSuffix(buf.String(), "\n")
		}
	}
	return `"` + s + `"`
}

func normalizeITFSlice(elems []any, depth int) ([]any, string, error) {
	out := make([]any, len(elems))
	canons := make([]string, len(elems))
	for i, elem := range elems {
		norm, elemCanon, err := normalizeITFValue(elem, depth)
		if err != nil {
			return nil, "", err
		}
		out[i] = norm
		canons[i] = elemCanon
	}
	return out, strings.Join(canons, ","), nil
}

func normalizeITFValue(v any, depth int) (any, string, error) {
	if depth > maxITFDepth {
		return nil, "", errITFLimit
	}
	switch x := v.(type) {
	case nil:
		return nil, "null", nil
	case bool:
		return x, strconv.FormatBool(x), nil
	case string:
		return x, canonicalJSONString(x), nil
	case json.Number:
		if n, err := strconv.ParseInt(string(x), 10, 64); err == nil && n >= -maxSafeJSONInt && n <= maxSafeJSONInt {
			return n, strconv.FormatInt(n, 10), nil
		}
		canon, err := receipt.CanonicalJSON(x)
		if err != nil {
			return nil, "", err
		}
		return x, string(canon), nil
	case []any:
		out, inner, err := normalizeITFSlice(x, depth+1)
		return out, "[" + inner + "]", err
	case map[string]any:
		if len(x) == 1 {
			for k, rawVal := range x {
				switch k {
				case "#bigint":
					s, ok := rawVal.(string)
					if !ok || !isUnsignedDecimalInt(strings.TrimPrefix(s, "-")) {
						return nil, "", errInvalidITF
					}
					if s == "-0" {
						return int64(0), "0", nil
					}
					if n, err := strconv.ParseInt(s, 10, 64); err == nil && n >= -maxSafeJSONInt && n <= maxSafeJSONInt {
						return n, strconv.FormatInt(n, 10), nil
					}
					return map[string]any{"#bigint": s}, `{"#bigint":"` + s + `"}`, nil
				case "#set":
					return normalizeITFCollection(rawVal, depth+1, false)
				case "#map":
					return normalizeITFCollection(rawVal, depth+1, true)
				case "#tup":
					rawElems, ok := rawVal.([]any)
					if !ok {
						return nil, "", errInvalidITF
					}
					out, inner, err := normalizeITFSlice(rawElems, depth+1)
					return map[string]any{"#tup": out}, `{"#tup":[` + inner + `]}`, err
				case "#unserializable":
					s, ok := rawVal.(string)
					if !ok {
						return nil, "", errInvalidITF
					}
					return map[string]any{"#unserializable": s}, `{"#unserializable":` + canonicalJSONString(s) + `}`, nil
				}
			}
		}

		keys := sortedMapKeys(x)
		out := make(map[string]any, len(x))
		entries := make([]string, len(keys))
		for i, k := range keys {
			switch k {
			case "#bigint", "#set", "#map", "#tup", "#unserializable":
				return nil, "", errInvalidITF
			}
			norm, vCanon, err := normalizeITFValue(x[k], depth+1)
			if err != nil {
				return nil, "", err
			}
			out[k] = norm
			entries[i] = canonicalJSONString(k) + ":" + vCanon
		}
		return out, "{" + strings.Join(entries, ",") + "}", nil
	default:
		return nil, "", errInvalidITF
	}
}

func normalizeITFCollection(rawVal any, depth int, isMap bool) (map[string]any, string, error) {
	rawElems, ok := rawVal.([]any)
	if !ok {
		return nil, "", errInvalidITF
	}
	items := make([]canonicalITFItem, len(rawElems))
	for i, elem := range rawElems {
		if isMap {
			rawPair, pairOK := elem.([]any)
			if !pairOK || len(rawPair) != 2 {
				return nil, "", errInvalidITF
			}
			normKey, keyCanon, err := normalizeITFValue(rawPair[0], depth+1)
			if err != nil {
				return nil, "", err
			}
			normVal, valCanon, err := normalizeITFValue(rawPair[1], depth+1)
			if err != nil {
				return nil, "", err
			}
			items[i] = canonicalITFItem{
				val:   []any{normKey, normVal},
				key:   keyCanon,
				entry: "[" + keyCanon + "," + valCanon + "]",
			}
			continue
		}
		norm, canon, err := normalizeITFValue(elem, depth)
		if err != nil {
			return nil, "", err
		}
		items[i] = canonicalITFItem{val: norm, key: canon, entry: canon}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].key != items[j].key {
			return items[i].key < items[j].key
		}
		return items[i].entry < items[j].entry
	})
	out := make([]any, len(items))
	canons := make([]string, len(items))
	for i, item := range items {
		out[i] = item.val
		canons[i] = item.entry
	}
	tag := "#set"
	if isMap {
		tag = "#map"
	}
	return map[string]any{tag: out}, `{"` + tag + `":[` + strings.Join(canons, ",") + `]}`, nil
}

// FormatDeltaTraceText renders a normalized DeltaTrace as concise plain text with
// one variable assignment per indented line, showing State 0 in full and only
// changed or removed variables on later steps.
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
		var fields map[string]any
		switch {
		case i == 0:
			b.WriteByte(':')
			if len(step.State) == 0 {
				b.WriteString("\n  (empty state)")
				continue
			}
			fields = step.State
		case len(step.Changes) == 0 && len(step.Removed) == 0:
			b.WriteString(" (no state changes)")
			continue
		default:
			b.WriteString(" (changed):")
			fields = step.Changes
		}
		for _, k := range sortedMapKeys(fields) {
			if b.Len() > MaxBuildOutputBytes {
				break
			}
			b.WriteString("\n  ")
			b.WriteString(model.SanitizeDisplayText(k))
			b.WriteString(" = ")
			writeITFValue(&b, fields[k], 0)
		}
		for _, k := range step.Removed {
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
	if len(text) > MaxBuildOutputBytes || (trace.Truncated && len(text)+len(suffix) > MaxBuildOutputBytes) {
		return model.TruncateUTF8(text, MaxBuildOutputBytes-len(suffix), suffix)
	}
	if trace.Truncated {
		return text + suffix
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
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case json.Number:
		b.WriteString(model.SanitizeDisplayText(string(x)))
	case string:
		b.WriteString(model.SanitizeDisplayText(strconv.Quote(x)))
	case []any:
		writeITFList(b, "[", x, "]", depth+1)
	case map[string]any:
		if len(x) == 1 {
			for k, rawVal := range x {
				switch k {
				case "#bigint":
					if s, ok := rawVal.(string); ok {
						b.WriteString(model.SanitizeDisplayText(s))
						return
					}
				case "#set":
					if elems, ok := rawVal.([]any); ok {
						writeITFList(b, "Set(", elems, ")", depth+1)
						return
					}
				case "#map":
					if pairs, ok := rawVal.([]any); ok {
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
				case "#tup":
					if elems, ok := rawVal.([]any); ok {
						writeITFList(b, "(", elems, ")", depth+1)
						return
					}
				case "#unserializable":
					if s, ok := rawVal.(string); ok {
						b.WriteString("<unserializable: ")
						b.WriteString(model.SanitizeDisplayText(s))
						b.WriteByte('>')
						return
					}
				}
			}
		}
		b.WriteByte('{')
		for i, k := range sortedMapKeys(x) {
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
	raw, err := receipt.ReadConfinedFile(itfDir, fileName, MaxITFBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && strings.HasPrefix(err.Error(), "stat confined file ") {
			return nil, "", false, nil
		}
		return nil, "", true, err
	}
	parsed, digest, err := parseITFTraceWithDigest(raw)
	if err != nil {
		return nil, "", true, err
	}
	return parsed, digest, true, nil
}
