package rustproof

import (
	"bytes"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// soundTrueOnlyKaniFlags must be boolean true when present (Kani turns `X = false` into `--no-X`).
var soundTrueOnlyKaniFlags = map[string]bool{
	"default-checks":            true,
	"unwinding-checks":          true,
	"assertion-reach-checks":    true,
	"memory-safety-checks":      true,
	"overflow-checks":           true,
	"undefined-function-checks": true,
	"exact":                     true,
}

// unsoundKaniFlags must be boolean false when present (true or non-bool disables checks or enables unsound modes).
var unsoundKaniFlags = map[string]bool{
	"no-unwinding-checks":          true,
	"no-assertion-reach-checks":    true,
	"no-memory-safety-checks":      true,
	"no-overflow-checks":           true,
	"no-undefined-function-checks": true,
	"no-default-checks":            true,
	"disable-unwind-checks":        true,
	"stubbing":                     true,
	"prove-safety-only":            true,
	"ignore-global-asm":            true,
	"unstable-options":             true,
	"only-codegen":                 true,
}

type kaniMetaEntry struct {
	key     string // normalized dotted path starting with package.metadata.kani, workspace.metadata.kani, or kani
	lastSeg string // normalized final segment
	raw     string // canonical representation
	isBool  bool
	boolVal bool
	isNum   bool
	numVal  int64
	isArray bool
	elems   []string
	line    int
}

type parsedCargoKaniMeta struct {
	relPath string
	entries map[string]kaniMetaEntry
}

func isCargoTOMLPath(rel string) bool {
	return rel == "Cargo.toml" || path.Base(rel) == "Cargo.toml"
}

func normTOMLKeySeg(s string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "_", "-")
}

func isKaniMetaKeyPath(fullKey string) bool {
	return strings.HasPrefix(fullKey, "package.metadata.kani.") ||
		strings.HasPrefix(fullKey, "workspace.metadata.kani.") ||
		strings.HasPrefix(fullKey, "kani.")
}

func isKaniMetaSection(section string) bool {
	return section == "package.metadata.kani" ||
		strings.HasPrefix(section, "package.metadata.kani.") ||
		section == "workspace.metadata.kani" ||
		strings.HasPrefix(section, "workspace.metadata.kani.") ||
		section == "kani" ||
		strings.HasPrefix(section, "kani.")
}

// parseCargoKaniMeta parses a Cargo.toml file strictly enough to extract all
// [package.metadata.kani*], [workspace.metadata.kani*], and top-level [kani*] keys,
// dotted keys, inline tables, booleans, integers, strings (including \u/\U escapes),
// and arrays without external dependencies.
func parseCargoKaniMeta(relPath string, data []byte) (parsedCargoKaniMeta, error) {
	out := parsedCargoKaniMeta{
		relPath: relPath,
		entries: make(map[string]kaniMetaEntry),
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return out, fmt.Errorf("%s contains NUL byte", relPath)
	}
	if !utf8.Valid(data) {
		return out, fmt.Errorf("%s contains invalid UTF-8", relPath)
	}

	p := tomlParser{
		relPath: relPath,
		src:     string(data),
		line:    1,
		entries: out.entries,
	}
	if err := p.parseDocument(); err != nil {
		return out, err
	}
	return out, nil
}

type tomlParser struct {
	relPath string
	src     string
	pos     int
	line    int
	section string
	entries map[string]kaniMetaEntry
}

func (p *tomlParser) parseDocument() error {
	for {
		p.skipWSAndComments(true)
		if p.pos >= len(p.src) {
			return nil
		}
		if p.src[p.pos] == '[' {
			isArrayTable := false
			p.pos++
			if p.pos < len(p.src) && p.src[p.pos] == '[' {
				isArrayTable = true
				p.pos++
			}
			segs, err := p.parseKeyPath()
			if err != nil {
				return err
			}
			p.skipHorizWS()
			if isArrayTable {
				if p.pos+1 >= len(p.src) || p.src[p.pos] != ']' || p.src[p.pos+1] != ']' {
					return fmt.Errorf("%s:%d: unclosed array table header", p.relPath, p.line)
				}
				p.pos += 2
			} else {
				if p.pos >= len(p.src) || p.src[p.pos] != ']' {
					return fmt.Errorf("%s:%d: unclosed table header", p.relPath, p.line)
				}
				p.pos++
			}
			p.skipToLineEnd()
			p.section = strings.Join(segs, ".")
			continue
		}

		startLine := p.line
		segs, err := p.parseKeyPath()
		if err != nil {
			return err
		}
		p.skipHorizWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '=' {
			return fmt.Errorf("%s:%d: expected '=' after TOML key", p.relPath, startLine)
		}
		p.pos++
		p.skipHorizWS()

		fullKey := strings.Join(segs, ".")
		if p.section != "" {
			fullKey = p.section + "." + fullKey
		}
		if err := p.parseValueAndRecord(fullKey, startLine, 0); err != nil {
			return err
		}
		p.skipToLineEnd()
	}
}

func (p *tomlParser) parseValueAndRecord(fullKey string, line, depth int) error {
	if depth > 16 {
		return fmt.Errorf("%s:%d: TOML value nesting too deep", p.relPath, line)
	}
	p.skipHorizWS()
	if p.pos >= len(p.src) {
		return fmt.Errorf("%s:%d: missing TOML value", p.relPath, line)
	}
	track := isKaniMetaKeyPath(fullKey) || isKaniMetaSection(fullKey)
	switch p.src[p.pos] {
	case '{':
		return p.parseInlineTable(fullKey, depth+1)
	case '[':
		elems, raw, err := p.parseArray(depth + 1)
		if err != nil {
			return err
		}
		if track {
			p.recordEntry(kaniMetaEntry{
				key:     fullKey,
				lastSeg: lastTOMLSeg(fullKey),
				raw:     raw,
				isArray: true,
				elems:   elems,
				line:    line,
			})
		}
		return nil
	case '"', '\'':
		s, err := p.parseString()
		if err != nil {
			return err
		}
		if track {
			entry := kaniMetaEntry{
				key:     fullKey,
				lastSeg: lastTOMLSeg(fullKey),
				raw:     strconv.Quote(s),
				line:    line,
			}
			switch strings.ToLower(strings.TrimSpace(s)) {
			case "true":
				entry.isBool, entry.boolVal = true, true
			case "false":
				entry.isBool, entry.boolVal = true, false
			default:
				if n, nErr := strconv.ParseInt(strings.ReplaceAll(strings.TrimSpace(s), "_", ""), 0, 64); nErr == nil {
					entry.isNum, entry.numVal = true, n
				}
			}
			p.recordEntry(entry)
		}
		return nil
	default:
		tok := p.parseBareValue()
		if tok == "" {
			return fmt.Errorf("%s:%d: empty TOML value", p.relPath, line)
		}
		if track {
			entry := kaniMetaEntry{
				key:     fullKey,
				lastSeg: lastTOMLSeg(fullKey),
				raw:     tok,
				line:    line,
			}
			switch tok {
			case "true":
				entry.isBool, entry.boolVal = true, true
			case "false":
				entry.isBool, entry.boolVal = true, false
			default:
				if n, nErr := strconv.ParseInt(strings.ReplaceAll(tok, "_", ""), 0, 64); nErr == nil {
					entry.isNum, entry.numVal = true, n
				}
			}
			p.recordEntry(entry)
		}
		return nil
	}
}

func (p *tomlParser) recordEntry(e kaniMetaEntry) {
	if existing, ok := p.entries[e.key]; ok {
		// Repeated keys (e.g. array-of-tables [[package.metadata.kani...]]) preserve
		// unsound settings and worst-case (lowest) numeric default-unwind.
		if existing.lastSeg == "default-unwind" && existing.isNum && e.isNum {
			if e.numVal < existing.numVal {
				p.entries[e.key] = e
			}
			return
		}
		if existing.isBool && e.isBool {
			if soundTrueOnlyKaniFlags[e.lastSeg] && !existing.boolVal && e.boolVal {
				return
			}
			if unsoundKaniFlags[e.lastSeg] && existing.boolVal && !e.boolVal {
				return
			}
		}
		if existing.isArray || e.isArray {
			merged := existing
			merged.isArray = true
			merged.elems = append(append([]string(nil), existing.elems...), e.elems...)
			merged.raw = "[" + strings.Join(merged.elems, ", ") + "]"
			p.entries[e.key] = merged
			return
		}
		e.raw = existing.raw + " | " + e.raw
	}
	p.entries[e.key] = e
}

func (p *tomlParser) parseInlineTable(prefix string, depth int) error {
	p.pos++ // skip '{'
	for {
		p.skipWSAndComments(true)
		if p.pos >= len(p.src) {
			return fmt.Errorf("%s:%d: unclosed inline TOML table", p.relPath, p.line)
		}
		if p.src[p.pos] == '}' {
			p.pos++
			return nil
		}
		startLine := p.line
		segs, err := p.parseKeyPath()
		if err != nil {
			return err
		}
		p.skipHorizWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '=' {
			return fmt.Errorf("%s:%d: expected '=' in inline TOML table", p.relPath, startLine)
		}
		p.pos++
		fullKey := prefix + "." + strings.Join(segs, ".")
		if err := p.parseValueAndRecord(fullKey, startLine, depth); err != nil {
			return err
		}
		p.skipWSAndComments(true)
		if p.pos >= len(p.src) {
			return fmt.Errorf("%s:%d: unclosed inline TOML table", p.relPath, startLine)
		}
		if p.src[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.src[p.pos] == '}' {
			p.pos++
			return nil
		}
		return fmt.Errorf("%s:%d: expected ',' or '}' in inline TOML table", p.relPath, p.line)
	}
}

func (p *tomlParser) parseArray(depth int) ([]string, string, error) {
	startLine := p.line
	p.pos++ // skip '['
	var elems []string
	for {
		p.skipWSAndComments(true)
		if p.pos >= len(p.src) {
			return nil, "", fmt.Errorf("%s:%d: unclosed TOML array", p.relPath, startLine)
		}
		if p.src[p.pos] == ']' {
			p.pos++
			return elems, "[" + strings.Join(elems, ", ") + "]", nil
		}
		switch p.src[p.pos] {
		case '"', '\'':
			s, err := p.parseString()
			if err != nil {
				return nil, "", err
			}
			elems = append(elems, s)
		case '[':
			if depth > 16 {
				return nil, "", fmt.Errorf("%s:%d: TOML array nesting too deep", p.relPath, p.line)
			}
			_, raw, err := p.parseArray(depth + 1)
			if err != nil {
				return nil, "", err
			}
			elems = append(elems, raw)
		case '{':
			if depth > 16 {
				return nil, "", fmt.Errorf("%s:%d: TOML inline table nesting too deep", p.relPath, p.line)
			}
			start := p.pos
			if err := p.parseInlineTable("_array", depth+1); err != nil {
				return nil, "", err
			}
			elems = append(elems, strings.TrimSpace(p.src[start:p.pos]))
		default:
			tok := p.parseBareValue()
			if tok == "" {
				return nil, "", fmt.Errorf("%s:%d: empty TOML array element", p.relPath, p.line)
			}
			elems = append(elems, tok)
		}
		p.skipWSAndComments(true)
		if p.pos >= len(p.src) {
			return nil, "", fmt.Errorf("%s:%d: unclosed TOML array", p.relPath, startLine)
		}
		if p.src[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.src[p.pos] == ']' {
			p.pos++
			return elems, "[" + strings.Join(elems, ", ") + "]", nil
		}
		return nil, "", fmt.Errorf("%s:%d: expected ',' or ']' in TOML array", p.relPath, p.line)
	}
}

func (p *tomlParser) parseKeyPath() ([]string, error) {
	var segs []string
	for {
		p.skipHorizWS()
		if p.pos >= len(p.src) {
			return nil, fmt.Errorf("%s:%d: unexpected EOF in TOML key", p.relPath, p.line)
		}
		var seg string
		if p.src[p.pos] == '"' || p.src[p.pos] == '\'' {
			s, err := p.parseString()
			if err != nil {
				return nil, err
			}
			seg = normTOMLKeySeg(s)
		} else {
			start := p.pos
			for p.pos < len(p.src) {
				ch := p.src[p.pos]
				if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
					(ch >= '0' && ch <= '9') || ch == '_' || ch == '-' {
					p.pos++
					continue
				}
				break
			}
			if p.pos == start {
				return nil, fmt.Errorf("%s:%d: invalid TOML key character %q", p.relPath, p.line, p.src[p.pos])
			}
			seg = normTOMLKeySeg(p.src[start:p.pos])
		}
		segs = append(segs, seg)
		p.skipHorizWS()
		if p.pos < len(p.src) && p.src[p.pos] == '.' {
			p.pos++
			continue
		}
		return segs, nil
	}
}

func (p *tomlParser) parseString() (string, error) {
	startLine := p.line
	quote := p.src[p.pos]
	if p.pos+2 < len(p.src) && p.src[p.pos+1] == quote && p.src[p.pos+2] == quote {
		p.pos += 3
		delim := string([]byte{quote, quote, quote})
		var b strings.Builder
		for p.pos < len(p.src) {
			if strings.HasPrefix(p.src[p.pos:], delim) {
				p.pos += 3
				return b.String(), nil
			}
			if quote == '"' && p.src[p.pos] == '\\' {
				if p.pos+1 >= len(p.src) {
					return "", fmt.Errorf("%s:%d: unterminated TOML escape", p.relPath, p.line)
				}
				next := p.src[p.pos+1]
				if next == '\n' || next == '\r' {
					p.pos++
					p.skipWSAndComments(true)
					continue
				}
				ch, consumed, err := decodeTOMLEscape(p.src[p.pos:])
				if err != nil {
					return "", fmt.Errorf("%s:%d: %w", p.relPath, p.line, err)
				}
				b.WriteString(ch)
				p.pos += consumed
				continue
			}
			if p.src[p.pos] == '\n' {
				p.line++
			}
			b.WriteByte(p.src[p.pos])
			p.pos++
		}
		return "", fmt.Errorf("%s:%d: unclosed multiline TOML string", p.relPath, startLine)
	}

	p.pos++ // skip opening quote
	var b strings.Builder
	for p.pos < len(p.src) {
		ch := p.src[p.pos]
		if ch == '\n' || ch == '\r' {
			return "", fmt.Errorf("%s:%d: unclosed TOML string", p.relPath, startLine)
		}
		if quote == '"' && ch == '\\' {
			if p.pos+1 >= len(p.src) {
				return "", fmt.Errorf("%s:%d: unterminated TOML escape", p.relPath, startLine)
			}
			esc, consumed, err := decodeTOMLEscape(p.src[p.pos:])
			if err != nil {
				return "", fmt.Errorf("%s:%d: %w", p.relPath, startLine, err)
			}
			b.WriteString(esc)
			p.pos += consumed
			continue
		}
		if ch == quote {
			p.pos++
			return b.String(), nil
		}
		b.WriteByte(ch)
		p.pos++
	}
	return "", fmt.Errorf("%s:%d: unclosed TOML string", p.relPath, startLine)
}

func decodeTOMLEscape(s string) (string, int, error) {
	if len(s) < 2 {
		return "", 0, fmt.Errorf("unterminated TOML escape")
	}
	switch s[1] {
	case 'b':
		return "\b", 2, nil
	case 't':
		return "\t", 2, nil
	case 'n':
		return "\n", 2, nil
	case 'f':
		return "\f", 2, nil
	case 'r':
		return "\r", 2, nil
	case '"':
		return "\"", 2, nil
	case '\\':
		return "\\", 2, nil
	case 'u':
		return decodeTOMLUnicodeEscape(s, 4)
	case 'U':
		return decodeTOMLUnicodeEscape(s, 8)
	default:
		return "", 0, fmt.Errorf("unsupported TOML escape \\%c", s[1])
	}
}

func decodeTOMLUnicodeEscape(s string, digits int) (string, int, error) {
	total := 2 + digits
	if len(s) < total {
		return "", 0, fmt.Errorf("truncated TOML \\%c escape", s[1])
	}
	val, err := strconv.ParseUint(s[2:total], 16, 32)
	if err != nil || val > utf8.MaxRune || !utf8.ValidRune(rune(val)) {
		return "", 0, fmt.Errorf("invalid TOML unicode scalar escape %q", s[:total])
	}
	return string(rune(val)), total, nil
}

func (p *tomlParser) parseBareValue() string {
	start := p.pos
	for p.pos < len(p.src) {
		ch := p.src[p.pos]
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '#' || ch == ',' || ch == ']' || ch == '}' {
			break
		}
		p.pos++
	}
	return strings.TrimSpace(p.src[start:p.pos])
}

func (p *tomlParser) skipHorizWS() {
	for p.pos < len(p.src) && (p.src[p.pos] == ' ' || p.src[p.pos] == '\t') {
		p.pos++
	}
}

func (p *tomlParser) skipWSAndComments(skipNewlines bool) {
	for p.pos < len(p.src) {
		ch := p.src[p.pos]
		if ch == ' ' || ch == '\t' {
			p.pos++
			continue
		}
		if skipNewlines && (ch == '\n' || ch == '\r') {
			if ch == '\r' && p.pos+1 < len(p.src) && p.src[p.pos+1] == '\n' {
				p.pos += 2
			} else {
				p.pos++
			}
			p.line++
			continue
		}
		if ch == '#' {
			for p.pos < len(p.src) && p.src[p.pos] != '\n' {
				p.pos++
			}
			continue
		}
		return
	}
}

func (p *tomlParser) skipToLineEnd() {
	p.skipWSAndComments(false)
	if p.pos < len(p.src) && p.src[p.pos] == '\r' {
		p.pos++
	}
	if p.pos < len(p.src) && p.src[p.pos] == '\n' {
		p.pos++
		p.line++
	}
}

func lastTOMLSeg(fullKey string) string {
	if idx := strings.LastIndexByte(fullKey, '.'); idx >= 0 {
		return fullKey[idx+1:]
	}
	return fullKey
}

func isAllowedKaniMetaEntry(e kaniMetaEntry) (ok bool, holeKind string, detail string) {
	switch {
	case e.lastSeg == "default-unwind":
		if e.isNum && e.numVal >= 1 {
			return true, "", ""
		}
		return false, "kani_default_unwind_zero", fmt.Sprintf("unsound Kani default-unwind value %s in %s", e.raw, e.key)
	case soundTrueOnlyKaniFlags[e.lastSeg]:
		if e.isBool && e.boolVal {
			return true, "", ""
		}
		return false, "kani_unsound_cargo_flag", fmt.Sprintf("unsound Kani Cargo.toml flag %s=%s (disables --%s)", e.key, e.raw, e.lastSeg)
	case unsoundKaniFlags[e.lastSeg]:
		if e.isBool && !e.boolVal {
			return true, "", ""
		}
		return false, "kani_unsound_cargo_flag", fmt.Sprintf("unsound Kani Cargo.toml flag %s=%s", e.key, e.raw)
	default:
		return false, "kani_unknown_cargo_flag", fmt.Sprintf("unallowlisted Kani Cargo.toml metadata key %s=%s", e.key, e.raw)
	}
}

func inspectKaniCargoMeta(crate loadedCrate) []TrustHole {
	var holes []TrustHole
	for _, m := range crate.metaFiles {
		if !isCargoTOMLPath(m.relPath) {
			continue
		}
		meta, err := parseCargoKaniMeta(m.relPath, m.raw)
		if err != nil {
			holes = append(holes, TrustHole{
				File:   m.relPath,
				Line:   1,
				Mode:   ModeKani,
				Kind:   "kani_cargo_toml_invalid",
				Token:  m.relPath,
				Detail: fmt.Sprintf("invalid Cargo.toml Kani metadata: %v", err),
			})
			continue
		}
		for _, k := range sortedEntryKeys(meta.entries) {
			e := meta.entries[k]
			if ok, kind, detail := isAllowedKaniMetaEntry(e); !ok {
				holes = append(holes, TrustHole{
					File:   m.relPath,
					Line:   e.line,
					Mode:   ModeKani,
					Kind:   kind,
					Token:  e.key,
					Detail: detail,
				})
			}
		}
	}
	return holes
}

func compareKaniCargoMeta(baseCrate, headCrate loadedCrate) []DriftViolation {
	loadAll := func(c loadedCrate) (map[string]parsedCargoKaniMeta, map[string]error) {
		res := make(map[string]parsedCargoKaniMeta)
		errs := make(map[string]error)
		for _, m := range c.metaFiles {
			if !isCargoTOMLPath(m.relPath) {
				continue
			}
			meta, err := parseCargoKaniMeta(m.relPath, m.raw)
			if err != nil {
				errs[m.relPath] = err
				continue
			}
			res[m.relPath] = meta
		}
		return res, errs
	}

	baseMeta, _ := loadAll(baseCrate)
	headMeta, headErrs := loadAll(headCrate)

	pathSet := make(map[string]bool, len(baseMeta)+len(headMeta)+len(headErrs))
	for p := range baseMeta {
		pathSet[p] = true
	}
	for p := range headMeta {
		pathSet[p] = true
	}
	paths := make([]string, 0, len(pathSet))
	for p := range pathSet {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var violations []DriftViolation
	for _, p := range paths {
		bm, hasBase := baseMeta[p]
		hm, hasHead := headMeta[p]
		if hasBase && len(bm.entries) > 0 && !hasHead {
			if _, parseBad := headErrs[p]; parseBad {
				violations = append(violations, DriftViolation{
					Kind:     "kani_metadata_changed",
					Name:     p,
					DeclKind: "cargo_toml",
					BaseFile: p,
					HeadFile: p,
					Detail:   fmt.Sprintf("Cargo.toml %s with Kani metadata became invalid", p),
				})
				continue
			}
			violations = append(violations, DriftViolation{
				Kind:     "file_deleted",
				Name:     p,
				DeclKind: "cargo_toml",
				BaseFile: p,
				Detail:   fmt.Sprintf("Cargo.toml %s containing Kani metadata was deleted", p),
			})
			continue
		}

		// Compare every key present in base.
		for _, k := range sortedEntryKeys(bm.entries) {
			be := bm.entries[k]
			he, ok := hm.entries[k]
			if !ok {
				violations = append(violations, DriftViolation{
					Kind:          "kani_metadata_changed",
					Name:          k,
					DeclKind:      "cargo_toml",
					BaseFile:      p,
					HeadFile:      p,
					BaseSignature: k + " = " + be.raw,
					HeadSignature: "<removed>",
					Detail:        fmt.Sprintf("Kani Cargo.toml metadata key %s in %s was removed", k, p),
				})
				continue
			}
			if be.lastSeg == "default-unwind" && be.isNum && he.isNum {
				if he.numVal >= be.numVal {
					// Equal numeric values (e.g. 1000 vs 1_000) or raising default-unwind are allowed.
					continue
				}
				violations = append(violations, DriftViolation{
					Kind:          "kani_metadata_weakened",
					Name:          k,
					DeclKind:      "cargo_toml",
					BaseFile:      p,
					HeadFile:      p,
					BaseSignature: fmt.Sprintf("%s = %d", k, be.numVal),
					HeadSignature: fmt.Sprintf("%s = %d", k, he.numVal),
					Detail:        fmt.Sprintf("Kani Cargo.toml %s in %s lowered from %d to %d", k, p, be.numVal, he.numVal),
				})
				continue
			}
			if be.raw == he.raw {
				continue
			}
			violations = append(violations, DriftViolation{
				Kind:          "kani_metadata_changed",
				Name:          k,
				DeclKind:      "cargo_toml",
				BaseFile:      p,
				HeadFile:      p,
				BaseSignature: k + " = " + be.raw,
				HeadSignature: k + " = " + he.raw,
				Detail:        fmt.Sprintf("Kani Cargo.toml metadata key %s in %s changed", k, p),
			})
		}

		// Reject newly added keys unless explicitly safe/strengthening (sound flag=true or unsound flag=false).
		for _, k := range sortedEntryKeys(hm.entries) {
			if _, existed := bm.entries[k]; existed {
				continue
			}
			he := hm.entries[k]
			if he.lastSeg == "default-unwind" {
				violations = append(violations, DriftViolation{
					Kind:          "kani_metadata_weakened",
					Name:          k,
					DeclKind:      "cargo_toml",
					HeadFile:      p,
					BaseSignature: "<none>",
					HeadSignature: k + " = " + he.raw,
					Detail:        fmt.Sprintf("head added Kani Cargo.toml %s = %s in %s", k, he.raw, p),
				})
				continue
			}
			if ok, _, detail := isAllowedKaniMetaEntry(he); !ok {
				violations = append(violations, DriftViolation{
					Kind:          "kani_metadata_weakened",
					Name:          k,
					DeclKind:      "cargo_toml",
					HeadFile:      p,
					BaseSignature: "<none>",
					HeadSignature: k + " = " + he.raw,
					Detail:        fmt.Sprintf("head added %s in %s", detail, p),
				})
			}
		}
	}
	return violations
}

func sortedEntryKeys(m map[string]kaniMetaEntry) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
