// Package receipt implements the pure-Go canonical receipt, anti-drift, and verification kernel.
package receipt

import (
	"bytes"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

const maxJSONNestingDepth = 512

// CanonicalJSON encodes v as deterministic, sorted-key, whitespace-free JSON.
// Map keys are recursively sorted in UTF-8 byte order; NaN, Inf, duplicate keys
// (e.g., in json.RawMessage), and trailing tokens are rejected.
func CanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("canonical JSON marshal: %w", err)
	}
	if err := checkStrictJSONTokens(raw, nil, false); err != nil {
		return nil, fmt.Errorf("canonical JSON validate: %w", err)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return nil, fmt.Errorf("canonical JSON decode: %w", err)
	}
	if tok, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, fmt.Errorf("canonical JSON trailing data: %w", err)
		}
		return nil, fmt.Errorf("canonical JSON unexpected trailing token %v", tok)
	}

	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, decoded, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonicalValue(buf *bytes.Buffer, v any, depth int) error {
	if depth > maxJSONNestingDepth {
		return fmt.Errorf("canonical JSON exceeds max nesting depth %d", maxJSONNestingDepth)
	}
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		return writeCanonicalString(buf, x)
	case json.Number:
		norm, err := canonicalizeJSONNumber(string(x))
		if err != nil {
			return err
		}
		buf.WriteString(norm)
		return nil
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return fmt.Errorf("canonical JSON non-finite float %v", x)
		}
		if x == 0 {
			buf.WriteByte('0')
			return nil
		}
		norm, err := canonicalizeJSONNumber(strconv.FormatFloat(x, 'g', -1, 64))
		if err != nil {
			return err
		}
		buf.WriteString(norm)
		return nil
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, elem, depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, x[k], depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		return fmt.Errorf("canonical JSON unsupported value type %T", v)
	}
}

func writeCanonicalString(buf *bytes.Buffer, s string) error {
	var tmp bytes.Buffer
	enc := json.NewEncoder(&tmp)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return fmt.Errorf("canonical JSON encode string: %w", err)
	}
	encoded := tmp.Bytes()
	if len(encoded) > 0 && encoded[len(encoded)-1] == '\n' {
		encoded = encoded[:len(encoded)-1]
	}
	buf.Write(encoded)
	return nil
}

func canonicalizeJSONNumber(s string) (string, error) {
	if s == "" {
		return "", errors.New("canonical JSON empty number")
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return "", fmt.Errorf("canonical JSON invalid number %q: %w", s, err)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("canonical JSON non-finite number %q", s)
	}

	i := 0
	neg := false
	if s[i] == '-' {
		neg = true
		i++
	}
	if i >= len(s) {
		return "", fmt.Errorf("canonical JSON invalid number %q", s)
	}

	intStart := i
	switch {
	case s[i] == '0':
		i++
		if i < len(s) && s[i] >= '0' && s[i] <= '9' {
			return "", fmt.Errorf("canonical JSON leading zero in number %q", s)
		}
	case s[i] >= '1' && s[i] <= '9':
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	default:
		return "", fmt.Errorf("canonical JSON invalid number %q", s)
	}
	intPart := s[intStart:i]

	fracPart := ""
	if i < len(s) && s[i] == '.' {
		i++
		fracStart := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == fracStart {
			return "", fmt.Errorf("canonical JSON empty fraction in number %q", s)
		}
		fracPart = s[fracStart:i]
	}

	var exp int64
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		expSign := int64(1)
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			if s[i] == '-' {
				expSign = -1
			}
			i++
		}
		expStart := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == expStart {
			return "", fmt.Errorf("canonical JSON empty exponent in number %q", s)
		}
		parsedExp, parseErr := strconv.ParseInt(s[expStart:i], 10, 64)
		if parseErr != nil {
			return "", fmt.Errorf("canonical JSON exponent overflow in number %q: %w", s, parseErr)
		}
		exp = expSign * parsedExp
	}
	if i != len(s) {
		return "", fmt.Errorf("canonical JSON invalid number %q", s)
	}

	digits := strings.TrimLeft(intPart+fracPart, "0")
	if digits == "" {
		return "0", nil
	}
	if exp < -1000 || exp > 1000 {
		return "", fmt.Errorf("canonical JSON exponent out of supported range in number %q", s)
	}

	scale := exp - int64(len(fracPart))
	trimmed := strings.TrimRight(digits, "0")
	scale += int64(len(digits) - len(trimmed))
	digits = trimmed

	var out strings.Builder
	if neg {
		out.WriteByte('-')
	}
	if scale >= 0 {
		if scale > 320 {
			return "", fmt.Errorf("canonical JSON non-finite integer scale in number %q", s)
		}
		out.WriteString(digits)
		for range int(scale) {
			out.WriteByte('0')
		}
		return out.String(), nil
	}

	dotPos := int64(len(digits)) + scale
	switch {
	case dotPos > 0:
		out.WriteString(digits[:int(dotPos)])
		out.WriteByte('.')
		out.WriteString(digits[int(dotPos):])
	case dotPos >= -5:
		out.WriteString("0.")
		for range int(-dotPos) {
			out.WriteByte('0')
		}
		out.WriteString(digits)
	default:
		out.WriteByte(digits[0])
		if len(digits) > 1 {
			out.WriteByte('.')
			out.WriteString(digits[1:])
		}
		out.WriteByte('e')
		out.WriteString(strconv.FormatInt(dotPos-1, 10))
	}
	return out.String(), nil
}

// DecodeStrictJSON decodes JSON data into dst while rejecting NUL bytes,
// duplicate object keys (including case-folded duplicates) at any nesting depth,
// mis-cased or unknown struct fields, and trailing non-whitespace tokens.
func DecodeStrictJSON(data []byte, dst any) error {
	if bytes.IndexByte(data, 0) >= 0 {
		return errors.New("strict JSON input contains NUL byte")
	}
	if err := checkStrictJSONTokens(data, reflect.TypeOf(dst), true); err != nil {
		return err
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("decode strict JSON: %w", err)
	}
	if tok, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err != nil {
			return fmt.Errorf("strict JSON trailing data: %w", err)
		}
		return fmt.Errorf("strict JSON unexpected trailing token %v", tok)
	}
	return nil
}

func checkStrictJSONTokens(data []byte, dstType reflect.Type, rejectFoldDups bool) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkStrictJSONValue(dec, dstType, 0, rejectFoldDups); err != nil {
		return err
	}
	if tok, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err != nil {
			return fmt.Errorf("strict JSON trailing data: %w", err)
		}
		return fmt.Errorf("strict JSON unexpected trailing token %v", tok)
	}
	return nil
}

var (
	jsonUnmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()
	textUnmarshalerType = reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem()
)

func unwrapJSONTargetType(t reflect.Type) reflect.Type {
	for t != nil && t.Kind() == reflect.Pointer {
		if t.Implements(jsonUnmarshalerType) || t.Implements(textUnmarshalerType) {
			return nil
		}
		t = t.Elem()
	}
	if t == nil {
		return nil
	}
	if t.Implements(jsonUnmarshalerType) || t.Implements(textUnmarshalerType) ||
		reflect.PointerTo(t).Implements(jsonUnmarshalerType) || reflect.PointerTo(t).Implements(textUnmarshalerType) {
		return nil
	}
	return t
}

func exactStructJSONFields(t reflect.Type) map[string]reflect.Type {
	fields := make(map[string]reflect.Type)
	collectStructJSONFields(t, fields)
	return fields
}

func collectStructJSONFields(t reflect.Type, out map[string]reflect.Type) {
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				collectStructJSONFields(ft, out)
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		if _, exists := out[name]; !exists {
			out[name] = f.Type
		}
	}
}

func foldJSONKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < unicode.MaxASCII {
			if r >= 'A' && r <= 'Z' {
				r += 'a' - 'A'
			}
			b.WriteRune(r)
			continue
		}
		minRune := r
		for cur := unicode.SimpleFold(r); cur != r; cur = unicode.SimpleFold(cur) {
			if cur < minRune {
				minRune = cur
			}
		}
		if minRune >= 'A' && minRune <= 'Z' {
			minRune += 'a' - 'A'
		}
		b.WriteRune(minRune)
	}
	return b.String()
}

func walkStrictJSONValue(dec *json.Decoder, dstType reflect.Type, depth int, rejectFoldDups bool) error {
	if depth > maxJSONNestingDepth {
		return fmt.Errorf("strict JSON exceeds max nesting depth %d", maxJSONNestingDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("strict JSON syntax: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	target := unwrapJSONTargetType(dstType)
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		var seenFold map[string]struct{}
		if rejectFoldDups {
			seenFold = make(map[string]struct{})
		}
		var structFields map[string]reflect.Type
		var mapElemType reflect.Type
		if target != nil {
			switch target.Kind() {
			case reflect.Struct:
				structFields = exactStructJSONFields(target)
			case reflect.Map:
				mapElemType = target.Elem()
			default:
			}
		}
		for dec.More() {
			keyTok, keyErr := dec.Token()
			if keyErr != nil {
				return fmt.Errorf("strict JSON object key: %w", keyErr)
			}
			key, isStr := keyTok.(string)
			if !isStr {
				return fmt.Errorf("strict JSON non-string object key %v", keyTok)
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("strict JSON duplicate key %q", key)
			}
			seen[key] = struct{}{}
			if rejectFoldDups {
				folded := foldJSONKey(key)
				if _, dup := seenFold[folded]; dup {
					return fmt.Errorf("strict JSON case-insensitive duplicate key %q", key)
				}
				seenFold[folded] = struct{}{}
			}
			var childType reflect.Type
			switch {
			case structFields != nil:
				fieldType, exists := structFields[key]
				if !exists {
					return fmt.Errorf("strict JSON unknown or mis-cased field %q", key)
				}
				childType = fieldType
			case mapElemType != nil:
				childType = mapElemType
			}
			if valErr := walkStrictJSONValue(dec, childType, depth+1, rejectFoldDups); valErr != nil {
				return valErr
			}
		}
		endTok, endErr := dec.Token()
		if endErr != nil {
			return fmt.Errorf("strict JSON object close: %w", endErr)
		}
		if endTok != json.Delim('}') {
			return fmt.Errorf("strict JSON expected '}', got %v", endTok)
		}
		return nil
	case '[':
		var elemType reflect.Type
		if target != nil && (target.Kind() == reflect.Slice || target.Kind() == reflect.Array) {
			elemType = target.Elem()
		}
		for dec.More() {
			if elemErr := walkStrictJSONValue(dec, elemType, depth+1, rejectFoldDups); elemErr != nil {
				return elemErr
			}
		}
		endTok, endErr := dec.Token()
		if endErr != nil {
			return fmt.Errorf("strict JSON array close: %w", endErr)
		}
		if endTok != json.Delim(']') {
			return fmt.Errorf("strict JSON expected ']', got %v", endTok)
		}
		return nil
	default:
		return fmt.Errorf("strict JSON unexpected delimiter %q", delim)
	}
}

// ReadConfinedFile reads relPath strictly within rootDir using step-by-step os.OpenRoot.
// It rejects NUL bytes, absolute paths, Windows drive-relative paths, backslashes, path traversal
// segments, symlinked root or intermediate directories or target files, non-regular files, and
// files larger than maxBytes.
func ReadConfinedFile(rootDir, relPath string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(rootDir) == "" || strings.ContainsRune(rootDir, 0) {
		return nil, errors.New("invalid confined root directory")
	}
	if maxBytes <= 0 {
		return nil, fmt.Errorf("maxBytes must be positive, got %d", maxBytes)
	}
	cleanRel, err := ValidateConfinedRelPath(relPath)
	if err != nil {
		return nil, err
	}

	cleanRoot := filepath.Clean(rootDir)
	dirInfo, err := os.Lstat(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("stat confined root %q: %w", rootDir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, fmt.Errorf("confined root %q must be a real directory", rootDir)
	}

	curRoot, err := os.OpenRoot(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("open confined root %q: %w", rootDir, err)
	}
	defer func() {
		if curRoot != nil {
			_ = curRoot.Close()
		}
	}()

	rootStat, err := curRoot.Stat(".")
	if err != nil {
		return nil, fmt.Errorf("stat opened confined root %q: %w", rootDir, err)
	}
	if !rootStat.IsDir() || !os.SameFile(dirInfo, rootStat) {
		return nil, fmt.Errorf("confined root %q changed during open", rootDir)
	}

	segments := strings.Split(cleanRel, "/")
	for i := range len(segments) - 1 {
		seg := segments[i]
		prefix := strings.Join(segments[:i+1], "/")
		segInfo, statErr := curRoot.Lstat(seg)
		if statErr != nil {
			return nil, fmt.Errorf("stat confined directory %q: %w", prefix, statErr)
		}
		if segInfo.Mode()&os.ModeSymlink != 0 || !segInfo.IsDir() {
			return nil, fmt.Errorf("confined directory component %q must be a real directory", prefix)
		}
		nextRoot, openErr := curRoot.OpenRoot(seg)
		if openErr != nil {
			return nil, fmt.Errorf("open confined directory %q: %w", prefix, openErr)
		}
		nextStat, nextStatErr := nextRoot.Stat(".")
		if nextStatErr != nil {
			_ = nextRoot.Close()
			return nil, fmt.Errorf("stat opened confined directory %q: %w", prefix, nextStatErr)
		}
		if !nextStat.IsDir() || !os.SameFile(segInfo, nextStat) {
			_ = nextRoot.Close()
			return nil, fmt.Errorf("confined directory component %q changed during open", prefix)
		}
		_ = curRoot.Close()
		curRoot = nextRoot
	}

	leaf := segments[len(segments)-1]
	targetInfo, err := curRoot.Lstat(leaf)
	if err != nil {
		return nil, fmt.Errorf("stat confined file %q: %w", cleanRel, err)
	}
	if targetInfo.Mode()&os.ModeSymlink != 0 || !targetInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("confined path %q must be a regular file", cleanRel)
	}

	f, err := curRoot.Open(leaf)
	if err != nil {
		return nil, fmt.Errorf("open confined file %q: %w", cleanRel, err)
	}
	defer func() { _ = f.Close() }()

	openedInfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened confined file %q: %w", cleanRel, err)
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(targetInfo, openedInfo) {
		return nil, fmt.Errorf("confined path %q changed or is not a regular file", cleanRel)
	}
	if openedInfo.Size() > maxBytes {
		return nil, fmt.Errorf("confined file %q exceeds max size of %d bytes", cleanRel, maxBytes)
	}

	readLimit := maxBytes
	if readLimit < math.MaxInt64 {
		readLimit++
	}
	data, err := io.ReadAll(io.LimitReader(f, readLimit))
	if err != nil {
		return nil, fmt.Errorf("read confined file %q: %w", cleanRel, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("confined file %q exceeds max size of %d bytes", cleanRel, maxBytes)
	}
	return data, nil
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// ValidateConfinedRelPath normalizes and validates a non-empty slash-relative path
// rejecting whitespace padding, NUL bytes, backslashes, drive prefixes, absolute paths,
// and parent traversal segments.
func ValidateConfinedRelPath(relPath string) (string, error) {
	trimmed := strings.TrimSpace(relPath)
	if trimmed == "" {
		return "", errors.New("confined relative path must not be empty")
	}
	if relPath != trimmed {
		return "", fmt.Errorf("confined relative path %q must not have leading or trailing whitespace", relPath)
	}
	if strings.ContainsRune(relPath, 0) {
		return "", errors.New("confined relative path contains NUL byte")
	}
	if strings.ContainsRune(relPath, '\\') {
		return "", fmt.Errorf("confined relative path %q contains backslash", relPath)
	}
	if len(relPath) >= 2 && isASCIIAlpha(relPath[0]) && relPath[1] == ':' {
		return "", fmt.Errorf("confined relative path %q must not contain a drive prefix", relPath)
	}
	if strings.HasPrefix(relPath, "/") || filepath.IsAbs(relPath) {
		return "", fmt.Errorf("confined relative path %q must not be absolute", relPath)
	}
	for _, seg := range strings.Split(relPath, "/") {
		if seg == ".." {
			return "", fmt.Errorf("confined relative path %q contains parent traversal", relPath)
		}
	}
	clean := path.Clean(relPath)
	if clean == "." || clean == "" || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("confined relative path %q is invalid", relPath)
	}
	return clean, nil
}

// IsCanonicalTargetPath reports whether p names one literal repository path.
func IsCanonicalTargetPath(p string) bool {
	clean, err := ValidateConfinedRelPath(p)
	return err == nil && p == clean && !strings.ContainsAny(p, "*?[")
}

// SHA256Digest returns the lowercase SHA-256 digest of data prefixed with "sha256:".
func SHA256Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// CanonicalDigest returns SHA256Digest of CanonicalJSON(v).
func CanonicalDigest(v any) (string, error) {
	canonical, err := CanonicalJSON(v)
	if err != nil {
		return "", err
	}
	return SHA256Digest(canonical), nil
}
