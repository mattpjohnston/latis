package lean4

import (
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

type lakeTarget struct {
	kind   string // "lean_lib" or "lean_exe"
	name   string
	srcDir string
	roots  []string
}

type lakeProjectConfig struct {
	packageName string
	srcDir      string
	targets     []lakeTarget
}

type moduleAuditResult struct {
	allModules  []string
	fileModules map[string]string
	moduleFiles map[string]string
	rootModules []string
	unimported  []UnimportedModule
	errDetail   string
}

type witnessCheckResult struct {
	verifiedCandidates []string
	rejectedNamed      []string
}

// ValidateModuleName verifies that name is a safe dot-separated Lean 4 module identifier
// free of whitespace, quotes, path traversal, comment delimiters, or injection characters.
func ValidateModuleName(name string) error {
	if name == "" || strings.TrimSpace(name) != name || !isSafeLeanQualifiedName(name) {
		return fmt.Errorf("invalid Lean module name %q", name)
	}
	return nil
}

func mergeLakeConfig(dst *lakeProjectConfig, src lakeProjectConfig) {
	if dst.packageName == "" && src.packageName != "" {
		dst.packageName = src.packageName
	}
	if dst.srcDir == "" && src.srcDir != "" {
		dst.srcDir = src.srcDir
	}
	dst.targets = append(dst.targets, src.targets...)
}

var lakeTopLevelKeywords = map[string]bool{
	"package":       true,
	"lean_lib":      true,
	"lean_exe":      true,
	"require":       true,
	"script":        true,
	"target":        true,
	"facet":         true,
	"input_file":    true,
	"input_dir":     true,
	"module_facet":  true,
	"package_facet": true,
	"library_facet": true,
	"extern_lib":    true,
	"import":        true,
	"open":          true,
	"def":           true,
	"theorem":       true,
	"lemma":         true,
	"axiom":         true,
	"structure":     true,
	"inductive":     true,
	"namespace":     true,
	"section":       true,
	"end":           true,
}

func stripGuillemets(name string) string {
	parts := strings.Split(name, ".")
	for i, p := range parts {
		if strings.HasPrefix(p, "«") && strings.HasSuffix(p, "»") {
			parts[i] = strings.TrimSuffix(strings.TrimPrefix(p, "«"), "»")
		}
	}
	return strings.Join(parts, ".")
}

func unquoteLeanStringToken(raw string) (string, bool) {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		inner := raw[1 : len(raw)-1]
		var b strings.Builder
		b.Grow(len(inner))
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				i++
				switch inner[i] {
				case '\\', '"', '\'':
					b.WriteByte(inner[i])
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				case 'r':
					b.WriteByte('\r')
				default:
					return "", false
				}
				continue
			}
			b.WriteByte(inner[i])
		}
		return b.String(), true
	}
	if strings.HasPrefix(raw, "r") {
		p := 1
		for p < len(raw) && raw[p] == '#' {
			p++
		}
		hashes := p - 1
		if p < len(raw) && raw[p] == '"' && len(raw) >= p+2+hashes && raw[len(raw)-1-hashes] == '"' {
			return raw[p+1 : len(raw)-1-hashes], true
		}
	}
	return "", false
}

func parseLakefileLeanConfig(relPath string, data []byte) (lakeProjectConfig, error) {
	tokens, _, err := lexLean(data)
	if err != nil {
		return lakeProjectConfig{}, fmt.Errorf("parse %s targets: %w", relPath, err)
	}

	var cfg lakeProjectConfig
	depth := 0
	for i := 0; i < len(tokens); {
		tok := tokens[i]
		if depth > 0 {
			if isOpenDelim(tok) {
				depth++
			} else if isCloseDelim(tok) {
				depth--
			}
			i++
			continue
		}
		if tok.kind == tokPunct && tok.text == "@" && i+1 < len(tokens) && tokens[i+1].kind == tokPunct && tokens[i+1].text == "[" {
			nextIdx, _, attrErr := scanBalancedAttribute(tokens, i+1)
			if attrErr != nil {
				return lakeProjectConfig{}, fmt.Errorf("parse %s attributes: %w", relPath, attrErr)
			}
			i = nextIdx
			continue
		}
		if tok.kind == tokIdent && !tok.isGuillemet && (tok.text == "package" || tok.text == "lean_lib" || tok.text == "lean_exe") {
			kind := tok.text
			i++
			if i >= len(tokens) || tokens[i].kind != tokIdent {
				continue
			}
			targetName := stripGuillemets(tokens[i].text)
			i++

			bodyEnd := scanLakeClauseEnd(tokens, i)
			srcDir, roots, clauseErr := parseLakeLeanClauseFields(relPath, tokens[i:bodyEnd], kind)
			if clauseErr != nil {
				return lakeProjectConfig{}, clauseErr
			}
			switch kind {
			case "package":
				if cfg.packageName == "" {
					cfg.packageName = targetName
				}
				if srcDir != "" {
					cfg.srcDir = srcDir
				}
			case "lean_lib", "lean_exe":
				if len(roots) == 0 && targetName != "" {
					roots = []string{targetName}
				}
				cfg.targets = append(cfg.targets, lakeTarget{
					kind:   kind,
					name:   targetName,
					srcDir: srcDir,
					roots:  roots,
				})
			}
			i = bodyEnd
			continue
		}
		if isOpenDelim(tok) {
			depth++
		}
		i++
	}
	return cfg, nil
}

func scanLakeClauseEnd(tokens []lexToken, start int) int {
	depth := 0
	for j := start; j < len(tokens); j++ {
		t := tokens[j]
		if depth == 0 {
			if t.kind == tokPunct && t.text == "@" && j+1 < len(tokens) && tokens[j+1].kind == tokPunct && tokens[j+1].text == "[" {
				return j
			}
			if t.kind == tokIdent && !t.isGuillemet && lakeTopLevelKeywords[t.text] {
				return j
			}
		}
		if isOpenDelim(t) {
			depth++
		} else if isCloseDelim(t) && depth > 0 {
			depth--
		}
	}
	return len(tokens)
}

func parseLakeLeanClauseFields(relPath string, clause []lexToken, kind string) (srcDir string, roots []string, err error) {
	for i := 0; i < len(clause); i++ {
		t := clause[i]
		if t.kind != tokIdent || t.isGuillemet {
			continue
		}
		if i+2 >= len(clause) || clause[i+1].kind != tokPunct || clause[i+1].text != ":=" {
			continue
		}
		switch t.text {
		case "srcDir":
			if clause[i+2].kind == tokString {
				rawDir, ok := unquoteLeanStringToken(clause[i+2].text)
				if !ok {
					return "", nil, fmt.Errorf("invalid srcDir string in %s at line %d", relPath, clause[i+2].line)
				}
				normDir, dirErr := normalizeOptionalRelDir(rawDir)
				if dirErr != nil {
					return "", nil, fmt.Errorf("invalid srcDir in %s: %w", relPath, dirErr)
				}
				srcDir = normDir
			}
		case "root":
			if kind != "lean_exe" {
				continue
			}
			if mod, ok := parseLakeLeanNameExpr(clause, i+2); ok {
				roots = []string{mod}
			}
		case "roots":
			if kind != "lean_lib" {
				continue
			}
			arrStart := i + 2
			if arrStart < len(clause) && clause[arrStart].kind == tokPunct && clause[arrStart].text == "#" {
				arrStart++
			}
			if arrStart < len(clause) && clause[arrStart].kind == tokPunct && clause[arrStart].text == "[" {
				extracted, nextIdx := parseLakeLeanNameArray(clause, arrStart)
				if len(extracted) > 0 {
					roots = extracted
				}
				i = nextIdx - 1
			}
		}
	}
	return srcDir, roots, nil
}

func parseLakeLeanNameExpr(tokens []lexToken, idx int) (string, bool) {
	if idx >= len(tokens) {
		return "", false
	}
	if tokens[idx].kind == tokPunct && tokens[idx].text == "`" && idx+1 < len(tokens) && tokens[idx+1].kind == tokIdent {
		return stripGuillemets(tokens[idx+1].text), true
	}
	if tokens[idx].kind == tokString {
		s, ok := unquoteLeanStringToken(tokens[idx].text)
		return strings.TrimSpace(s), ok && strings.TrimSpace(s) != ""
	}
	if tokens[idx].kind == tokIdent {
		return stripGuillemets(tokens[idx].text), true
	}
	return "", false
}

func parseLakeLeanNameArray(tokens []lexToken, openBracketIdx int) ([]string, int) {
	depth := 0
	var out []string
	for i := openBracketIdx; i < len(tokens); i++ {
		tok := tokens[i]
		if isOpenDelim(tok) {
			depth++
			continue
		}
		if isCloseDelim(tok) {
			depth--
			if depth == 0 {
				return out, i + 1
			}
			continue
		}
		if depth != 1 {
			continue
		}
		if tok.kind == tokPunct && tok.text == "`" && i+1 < len(tokens) && tokens[i+1].kind == tokIdent {
			out = append(out, stripGuillemets(tokens[i+1].text))
			i++
			continue
		}
		if tok.kind == tokString {
			if s, ok := unquoteLeanStringToken(tok.text); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	}
	return out, len(tokens)
}

func parseLakefileTOMLConfig(relPath string, data []byte) (lakeProjectConfig, error) {
	stripped, err := stripTOMLComments(relPath, strings.ReplaceAll(string(data), "\r\n", "\n"))
	if err != nil {
		return lakeProjectConfig{}, err
	}

	var cfg lakeProjectConfig
	section := "" // "", "lean_lib", "lean_exe", or "other"
	curTargetIdx := -1
	lines := strings.Split(stripped, "\n")
	var multilineQuote byte

	for i := 0; i < len(lines); i++ {
		if multilineQuote != 0 {
			multilineQuote = advanceTOMLMultilineQuoteState(lines[i], multilineQuote)
			continue
		}
		nextMultiline := advanceTOMLMultilineQuoteState(lines[i], 0)
		trimmed := strings.TrimSpace(lines[i])
		if nextMultiline != 0 {
			multilineQuote = nextMultiline
			continue
		}
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "[[") && strings.HasSuffix(trimmed, "]]") {
			hdr := strings.TrimSpace(trimmed[2 : len(trimmed)-2])
			switch hdr {
			case "lean_lib", "lean_exe":
				section = hdr
				cfg.targets = append(cfg.targets, lakeTarget{kind: hdr})
				curTargetIdx = len(cfg.targets) - 1
			default:
				section = "other"
				curTargetIdx = -1
			}
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = "other"
			curTargetIdx = -1
			continue
		}

		key, rawVal, hasEq := strings.Cut(trimmed, "=")
		if !hasEq {
			continue
		}
		key = strings.TrimSpace(key)
		val := strings.TrimSpace(rawVal)
		// Accumulate multi-line bracketed values such as `roots = [\n  "A",\n  "B"\n]`.
		for tomlBracketDelta(val) > 0 && i+1 < len(lines) {
			i++
			val += " " + strings.TrimSpace(lines[i])
		}

		switch section {
		case "":
			switch key {
			case "name":
				if s, ok := parseTOMLStringValue(val); ok {
					cfg.packageName = s
				}
			case "srcDir":
				if s, ok := parseTOMLStringValue(val); ok {
					normDir, dirErr := normalizeOptionalRelDir(s)
					if dirErr != nil {
						return lakeProjectConfig{}, fmt.Errorf("invalid srcDir in %s: %w", relPath, dirErr)
					}
					cfg.srcDir = normDir
				}
			case "lean_lib", "lean_exe":
				inlineTargets, inlineErr := parseTOMLInlineTargetArray(relPath, key, val)
				if inlineErr != nil {
					return lakeProjectConfig{}, inlineErr
				}
				cfg.targets = append(cfg.targets, inlineTargets...)
			}
		case "lean_lib", "lean_exe":
			if curTargetIdx < 0 {
				continue
			}
			if applyErr := applyTOMLTargetField(relPath, &cfg.targets[curTargetIdx], key, val); applyErr != nil {
				return lakeProjectConfig{}, applyErr
			}
		}
	}

	for i := range cfg.targets {
		if len(cfg.targets[i].roots) == 0 && cfg.targets[i].name != "" {
			cfg.targets[i].roots = []string{cfg.targets[i].name}
		}
	}
	return cfg, nil
}

func advanceTOMLMultilineQuoteState(line string, inQuote byte) byte {
	for i := 0; i < len(line); {
		if inQuote != 0 {
			if inQuote == '"' && line[i] == '\\' && i+1 < len(line) {
				i += 2
				continue
			}
			if line[i] == inQuote {
				qEnd, qCount := consumeTOMLMultilineQuoteRun(line, i, inQuote)
				i = qEnd
				if qCount >= 3 {
					inQuote = 0
				}
				continue
			}
			i++
			continue
		}
		c := line[i]
		if (c == '"' || c == '\'') && i+2 < len(line) && line[i+1] == c && line[i+2] == c {
			inQuote = c
			i += 3
			continue
		}
		if c == '"' {
			i++
			for i < len(line) {
				if line[i] == '\\' && i+1 < len(line) {
					i += 2
					continue
				}
				if line[i] == '"' {
					i++
					break
				}
				i++
			}
			continue
		}
		if c == '\'' {
			i++
			for i < len(line) {
				if line[i] == '\'' {
					i++
					break
				}
				i++
			}
			continue
		}
		i++
	}
	return inQuote
}

func applyTOMLTargetField(relPath string, target *lakeTarget, key, val string) error {
	switch key {
	case "name":
		if s, ok := parseTOMLStringValue(val); ok {
			target.name = s
		}
	case "srcDir":
		if s, ok := parseTOMLStringValue(val); ok {
			normDir, dirErr := normalizeOptionalRelDir(s)
			if dirErr != nil {
				return fmt.Errorf("invalid srcDir in %s: %w", relPath, dirErr)
			}
			target.srcDir = normDir
		}
	case "root":
		if target.kind == "lean_exe" {
			if s, ok := parseTOMLStringValue(val); ok && s != "" {
				target.roots = []string{s}
			}
		}
	case "roots":
		if target.kind == "lean_lib" {
			if arr, ok := parseTOMLStringArray(val); ok && len(arr) > 0 {
				target.roots = arr
			}
		}
	}
	return nil
}

func parseTOMLInlineTargetArray(relPath, kind, val string) ([]lakeTarget, error) {
	trimmed := strings.TrimSpace(val)
	if !strings.HasPrefix(trimmed, "[") || !strings.HasSuffix(trimmed, "]") {
		return nil, nil
	}
	inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
	var targets []lakeTarget
	for i := 0; i < len(inner); i++ {
		if inner[i] != '{' {
			continue
		}
		end := findMatchingTOMLBrace(inner, i)
		if end <= i {
			break
		}
		body := inner[i+1 : end]
		t := lakeTarget{kind: kind}
		for _, pair := range splitTOMLTopLevel(body, ',') {
			k, v, ok := strings.Cut(pair, "=")
			if !ok {
				continue
			}
			if err := applyTOMLTargetField(relPath, &t, strings.TrimSpace(k), strings.TrimSpace(v)); err != nil {
				return nil, err
			}
		}
		if t.name != "" || len(t.roots) > 0 {
			targets = append(targets, t)
		}
		i = end
	}
	return targets, nil
}

func tomlBracketDelta(s string) int {
	delta := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '[', '{':
			delta++
		case ']', '}':
			delta--
		}
	}
	return delta
}

func findMatchingTOMLBrace(s string, openIdx int) int {
	depth := 0
	var quote byte
	for i := openIdx; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func splitTOMLTopLevel(s string, sep byte) []string {
	var parts []string
	depth := 0
	var quote byte
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '[', '{':
			depth++
		case ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if c == sep && depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	if start < len(s) {
		parts = append(parts, s[start:])
	}
	return parts
}

func parseTOMLStringValue(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1], true
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return unquoteLeanStringToken(s)
	}
	return "", false
}

func parseTOMLStringArray(raw string) ([]string, bool) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, false
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, true
	}
	var out []string
	for _, item := range splitTOMLTopLevel(inner, ',') {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		v, ok := parseTOMLStringValue(item)
		if !ok {
			return nil, false
		}
		out = append(out, v)
	}
	return out, true
}

func collectSrcDirPrefixes(cfg lakeProjectConfig) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(dir string) {
		if dir == "" || seen[dir] {
			return
		}
		seen[dir] = true
		out = append(out, dir)
	}
	add(cfg.srcDir)
	for _, t := range cfg.targets {
		add(t.srcDir)
	}
	// Prefer longest matching srcDir prefix first for deterministic stripping.
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

func moduleNameForFile(relPath string, srcDirs []string) (string, error) {
	slashed := strings.TrimPrefix(filepath.ToSlash(relPath), "./")
	for _, dir := range srcDirs {
		if trimmed, ok := strings.CutPrefix(slashed, dir+"/"); ok {
			return moduleNameFromRelPath(trimmed)
		}
	}
	return moduleNameFromRelPath(slashed)
}

func checkModuleImportCompleteness(proj loadedProject, explicitRoots []string) moduleAuditResult {
	res := moduleAuditResult{
		fileModules: make(map[string]string),
		moduleFiles: make(map[string]string),
	}
	srcDirs := collectSrcDirPrefixes(proj.lakeConfig)
	importsByMod := make(map[string][]string)

	for _, f := range proj.files {
		if path.Clean(filepath.ToSlash(f.relPath)) == "lakefile.lean" {
			continue
		}
		modName, err := moduleNameForFile(f.relPath, srcDirs)
		if err != nil {
			res.errDetail = fmt.Sprintf("unsafe Lean module path %q: %v", f.relPath, err)
			return res
		}
		if prev, dup := res.moduleFiles[modName]; dup {
			res.errDetail = fmt.Sprintf("duplicate Lean module %q mapped by both %q and %q", modName, prev, f.relPath)
			return res
		}
		res.fileModules[f.relPath] = modName
		res.moduleFiles[modName] = f.relPath
		res.allModules = append(res.allModules, modName)
		importsByMod[modName] = f.parsed.Imports
	}
	sort.Strings(res.allModules)

	if len(res.allModules) == 0 {
		return res
	}

	roots, rootErr, disconnected := resolveVerifiedRoots(proj.lakeConfig, res.allModules, res.moduleFiles, importsByMod, explicitRoots)
	res.rootModules = roots
	if rootErr != "" {
		res.errDetail = rootErr
		res.unimported = disconnected
		return res
	}

	reachable := make(map[string]bool, len(roots))
	queue := make([]string, 0, len(roots))
	for _, r := range roots {
		if !reachable[r] {
			reachable[r] = true
			queue = append(queue, r)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, imp := range importsByMod[cur] {
			if _, isLocal := res.moduleFiles[imp]; isLocal && !reachable[imp] {
				reachable[imp] = true
				queue = append(queue, imp)
			}
		}
	}

	for _, mod := range res.allModules {
		if !reachable[mod] {
			res.unimported = append(res.unimported, UnimportedModule{
				File:   res.moduleFiles[mod],
				Module: mod,
			})
		}
	}
	return res
}

func resolveVerifiedRoots(
	cfg lakeProjectConfig,
	allModules []string,
	moduleFiles map[string]string,
	importsByMod map[string][]string,
	explicitRoots []string,
) (roots []string, errDetail string, disconnected []UnimportedModule) {
	if len(explicitRoots) > 0 {
		cleaned := make([]string, 0, len(explicitRoots))
		for _, raw := range explicitRoots {
			r := strings.TrimSpace(raw)
			if err := ValidateModuleName(r); err != nil {
				return nil, fmt.Sprintf("invalid explicit root module %q: %v", raw, err), nil
			}
			if _, ok := moduleFiles[r]; !ok {
				return nil, fmt.Sprintf("explicit root module %q does not match any .lean file in project", r), nil
			}
			cleaned = append(cleaned, r)
		}
		sort.Strings(cleaned)
		return slices.Compact(cleaned), "", nil
	}

	if len(cfg.targets) > 0 {
		var inferred []string
		for _, t := range cfg.targets {
			for _, r := range t.roots {
				if err := ValidateModuleName(r); err != nil {
					return nil, fmt.Sprintf("lakefile %s %q specifies unsafe root module %q", t.kind, t.name, r), nil
				}
				if _, ok := moduleFiles[r]; !ok {
					return nil, fmt.Sprintf("lakefile %s %q root module %q does not match any .lean file in project", t.kind, t.name, r), nil
				}
				inferred = append(inferred, r)
			}
		}
		if len(inferred) > 0 {
			sort.Strings(inferred)
			return slices.Compact(inferred), "", nil
		}
	}

	inDeg := make(map[string]int, len(allModules))
	for _, mod := range allModules {
		inDeg[mod] = 0
	}
	for _, mod := range allModules {
		for _, imp := range importsByMod[mod] {
			if imp != mod {
				if _, isLocal := moduleFiles[imp]; isLocal {
					inDeg[imp]++
				}
			}
		}
	}
	var sources []string
	for _, mod := range allModules {
		if inDeg[mod] == 0 {
			sources = append(sources, mod)
		}
	}
	sort.Strings(sources)

	switch len(sources) {
	case 0:
		return nil, "no entry root module found in import graph (cyclic imports without lakefile lean_lib/lean_exe or --roots)", nil
	case 1:
		return sources, "", nil
	default:
		if cfg.packageName != "" {
			var pkgMatches []string
			for _, s := range sources {
				if strings.EqualFold(s, cfg.packageName) {
					pkgMatches = append(pkgMatches, s)
				}
			}
			if len(pkgMatches) == 1 {
				return pkgMatches, "", nil
			}
		}
		unlinked := make([]UnimportedModule, 0, len(sources))
		for _, s := range sources {
			unlinked = append(unlinked, UnimportedModule{
				File:   moduleFiles[s],
				Module: s,
			})
		}
		return nil, fmt.Sprintf("unimported/disconnected Lean modules with no single entry root (declare lean_lib/lean_exe in lakefile or pass --roots): %s", strings.Join(sources, ", ")), unlinked
	}
}

// buildAllDeclAuditScript builds an ephemeral Lean 4 meta-audit script piped to
// `lake env lean --stdin` (never written into the repository) that imports every
// project module and sweeps `_root_.Lean.collectAxioms` across ALL declarations
// in those modules, including private theorems/lemmas/defs and generated helpers.
func buildAllDeclAuditScript(modules []string, approvedAxioms []string) (string, error) {
	mods := slices.Clone(modules)
	sort.Strings(mods)
	mods = slices.Compact(mods)
	for _, mod := range mods {
		if !isSafeLeanQualifiedName(mod) {
			return "", fmt.Errorf("unsafe module name %q for all-declaration audit", mod)
		}
	}
	approved := normalizeApprovedAxioms(approvedAxioms)
	for _, ax := range approved {
		if !isSafeLeanQualifiedName(ax) {
			return "", fmt.Errorf("unsafe approved axiom name %q for all-declaration audit", ax)
		}
	}

	var b strings.Builder
	b.WriteString("import Lean\n")
	for _, mod := range mods {
		fmt.Fprintf(&b, "import %s\n", mod)
	}
	b.WriteString("\n#eval show _root_.Lean.CoreM _root_.Unit from do\n")
	b.WriteString("  let env ← _root_.Lean.getEnv\n")

	modLits := make([]string, len(mods))
	for i, mod := range mods {
		modLits[i] = "`" + mod
	}
	fmt.Fprintf(&b, "  let targetMods : _root_.List _root_.Lean.Name := [%s]\n", strings.Join(modLits, ", "))

	axLits := make([]string, len(approved))
	for i, ax := range approved {
		axLits[i] = "`" + ax
	}
	fmt.Fprintf(&b, "  let approved : _root_.List _root_.Lean.Name := [%s]\n", strings.Join(axLits, ", "))

	b.WriteString("  let mut foundMods : _root_.List _root_.Lean.Name := []\n")
	b.WriteString("  let mut checked : _root_.Nat := 0\n")
	b.WriteString("  for i in [:env.header.moduleNames.size] do\n")
	b.WriteString("    if h1 : i < env.header.moduleNames.size then\n")
	b.WriteString("      let modName := env.header.moduleNames[i]\n")
	b.WriteString("      if targetMods.contains modName then\n")
	b.WriteString("        foundMods := modName :: foundMods\n")
	b.WriteString("        if h2 : i < env.header.moduleData.size then\n")
	b.WriteString("          let modData := env.header.moduleData[i]\n")
	b.WriteString("          for constName in modData.constNames do\n")
	b.WriteString("            let axioms ← _root_.Lean.collectAxioms constName\n")
	b.WriteString("            checked := checked + 1\n")
	b.WriteString("            let hasUnapproved := axioms.any (fun ax => ax == `sorryAx || !approved.contains ax)\n")
	b.WriteString("            let reportDecl :=\n")
	b.WriteString("              hasUnapproved ||\n")
	b.WriteString("              _root_.Lean.isPrivateName constName ||\n")
	b.WriteString("              match env.find? constName with\n")
	b.WriteString("              | _root_.Option.some (_root_.Lean.ConstantInfo.thmInfo _) => true\n")
	b.WriteString("              | _root_.Option.some (_root_.Lean.ConstantInfo.axiomInfo _) => true\n")
	b.WriteString("              | _ => false\n")
	b.WriteString("            if reportDecl then\n")
	b.WriteString("              if axioms.isEmpty then\n")
	b.WriteString("                _root_.IO.println s!\"'{constName}' does not depend on any axioms\"\n")
	b.WriteString("              else\n")
	b.WriteString("                let axList := _root_.String.intercalate \", \" (axioms.toList.map _root_.toString)\n")
	b.WriteString("                _root_.IO.println s!\"'{constName}' depends on axioms: [{axList}]\"\n")
	b.WriteString("  for modName in targetMods do\n")
	b.WriteString("    if !foundMods.contains modName then\n")
	b.WriteString("      _root_.Lean.throwError m!\"latis-audit: module '{modName}' not loaded in environment\"\n")
	b.WriteString("  _root_.IO.println s!\"latis-audit-complete: modules={foundMods.length} declarations={checked}\"\n")
	return b.String(), nil
}

func findUnconditionalWitnesses(decls []Declaration) witnessCheckResult {
	var res witnessCheckResult
	seenVerified := make(map[string]bool)
	seenRejected := make(map[string]bool)
	for _, d := range decls {
		if d.Kind != DeclTheorem && d.Kind != DeclLemma {
			continue
		}
		ok, namedLike, reason := classifyUnconditionalWitness(d)
		if ok {
			if !seenVerified[d.FullName] {
				seenVerified[d.FullName] = true
				res.verifiedCandidates = append(res.verifiedCandidates, d.FullName)
			}
			continue
		}
		if namedLike && reason != "" {
			entry := fmt.Sprintf("%s [%s]", d.FullName, reason)
			if !seenRejected[entry] {
				seenRejected[entry] = true
				res.rejectedNamed = append(res.rejectedNamed, entry)
			}
		}
	}
	sort.Strings(res.verifiedCandidates)
	sort.Strings(res.rejectedNamed)
	return res
}

func isWitnessNamed(fullName string) bool {
	segs := splitCleanLeanSegments(fullName)
	if len(segs) == 0 {
		return false
	}
	base := strings.ToLower(segs[len(segs)-1])
	return strings.Contains(base, "witness") || strings.Contains(base, "example") || strings.Contains(base, "separat")
}

func classifyUnconditionalWitness(d Declaration) (qualifies, namedLike bool, rejectReason string) {
	namedLike = isWitnessNamed(d.FullName)
	if d.Private {
		return false, namedLike, "private declaration"
	}
	toks, _, err := lexLean([]byte(d.SignatureNormalized))
	if err != nil || len(toks) < 2 {
		return false, namedLike, "unparseable signature"
	}
	// Any token before the leading ':' is a term/type/instance hypothesis binder.
	if toks[0].kind != tokPunct || toks[0].text != ":" {
		return false, namedLike, "has hypotheses/binders before ':'"
	}

	conc := stripOuterParens(toks[1:])
	if len(conc) == 0 {
		return false, namedLike, "empty conclusion"
	}
	if isVacuousWitnessProp(conc) {
		return false, namedLike, "vacuous conclusion"
	}

	first := conc[0]
	if isUniversalQuantifierToken(first) {
		return false, namedLike, "universally quantified"
	}

	// Existential form: `∃ <binders>, <body>`.
	if isExistentialGlyphToken(first) {
		commaIdx := findTopLevelToken(conc, 1, tokPunct, ",")
		if commaIdx <= 0 || commaIdx+1 >= len(conc) {
			return false, namedLike, "malformed existential witness"
		}
		body := stripOuterParens(conc[commaIdx+1:])
		if len(body) == 0 || isVacuousWitnessProp(body) {
			return false, namedLike, "vacuous existential body"
		}
		if hasTopLevelImplication(body) || isUniversalQuantifierToken(body[0]) {
			return false, namedLike, "premised existential body"
		}
		return true, namedLike, ""
	}

	if hasTopLevelImplication(conc) {
		return false, namedLike, "has implication premise"
	}

	// Prefix `Exists ...` form.
	if first.kind == tokIdent && !first.isGuillemet && (first.text == "Exists" || first.text == "_root_.Exists") {
		if len(conc) < 2 {
			return false, namedLike, "incomplete Exists witness"
		}
		pred := stripOuterParens(conc[1:])
		if len(pred) == 0 || isVacuousWitnessProp(pred) {
			return false, namedLike, "vacuous Exists predicate"
		}
		if (pred[0].kind == tokIdent && !pred[0].isGuillemet && pred[0].text == "fun") ||
			(pred[0].kind == tokPunct && pred[0].text == "λ") {
			arrowIdx := findTopLevelToken(pred, 1, tokPunct, "=>")
			if arrowIdx > 0 && arrowIdx+1 < len(pred) {
				body := stripOuterParens(pred[arrowIdx+1:])
				if len(body) == 0 || isVacuousWitnessProp(body) {
					return false, namedLike, "vacuous Exists body"
				}
				if hasTopLevelImplication(body) || isUniversalQuantifierToken(body[0]) {
					return false, namedLike, "premised Exists body"
				}
			}
		}
		return true, namedLike, ""
	}

	// Unconditional separating conjunction (`P ∧ Q`, `P /\ Q`, or `And P Q`).
	if hasTopLevelConjunction(conc) || (first.kind == tokIdent && !first.isGuillemet && (first.text == "And" || first.text == "_root_.And") && len(conc) >= 3) {
		return true, namedLike, ""
	}

	// Named unconditional witness/example theorem with non-vacuous conclusion.
	if namedLike {
		return true, true, ""
	}
	return false, false, ""
}

func stripOuterParens(toks []lexToken) []lexToken {
	for len(toks) >= 2 && toks[0].kind == tokPunct && toks[0].text == "(" {
		depth := 0
		closesAtEnd := false
		for i, t := range toks {
			if isOpenDelim(t) {
				depth++
			} else if isCloseDelim(t) {
				depth--
				if depth == 0 {
					closesAtEnd = (i == len(toks)-1)
					break
				}
			}
		}
		if !closesAtEnd {
			break
		}
		toks = toks[1 : len(toks)-1]
	}
	return toks
}

func isUniversalQuantifierToken(tok lexToken) bool {
	if tok.kind == tokPunct && (tok.text == "∀" || tok.text == "Π") {
		return true
	}
	return tok.kind == tokIdent && !tok.isGuillemet && tok.text == "forall"
}

func isExistentialGlyphToken(tok lexToken) bool {
	return tok.kind == tokPunct && tok.text == "∃"
}

func findTopLevelToken(toks []lexToken, start int, kind tokenKind, text string) int {
	depth := 0
	for i := start; i < len(toks); i++ {
		t := toks[i]
		if depth == 0 && t.kind == kind && t.text == text {
			return i
		}
		if isOpenDelim(t) {
			depth++
		} else if isCloseDelim(t) && depth > 0 {
			depth--
		}
	}
	return -1
}

func hasTopLevelImplication(toks []lexToken) bool {
	depth := 0
	for _, t := range toks {
		if depth == 0 && t.kind == tokPunct && (t.text == "->" || t.text == "→") {
			return true
		}
		if isOpenDelim(t) {
			depth++
		} else if isCloseDelim(t) && depth > 0 {
			depth--
		}
	}
	return false
}

func hasTopLevelConjunction(toks []lexToken) bool {
	depth := 0
	for _, t := range toks {
		if depth == 0 && t.kind == tokPunct && (t.text == "∧" || t.text == "/\\") {
			return true
		}
		if isOpenDelim(t) {
			depth++
		} else if isCloseDelim(t) && depth > 0 {
			depth--
		}
	}
	return false
}

func isVacuousWitnessProp(toks []lexToken) bool {
	toks = stripOuterParens(toks)
	if len(toks) == 0 {
		return true
	}
	if len(toks) == 1 && toks[0].kind == tokIdent && !toks[0].isGuillemet {
		switch toks[0].text {
		case "True", "_root_.True", "trivial", "Unit", "PUnit":
			return true
		}
		return false
	}
	// Reject conjunctions whose conjuncts are all vacuous (e.g. `True ∧ True`).
	if hasTopLevelConjunction(toks) {
		depth := 0
		segStart := 0
		for i, t := range toks {
			if depth == 0 && t.kind == tokPunct && (t.text == "∧" || t.text == "/\\") {
				if !isVacuousWitnessProp(toks[segStart:i]) {
					return false
				}
				segStart = i + 1
				continue
			}
			if isOpenDelim(t) {
				depth++
			} else if isCloseDelim(t) && depth > 0 {
				depth--
			}
		}
		return isVacuousWitnessProp(toks[segStart:])
	}
	// Reject prefix `And True True`.
	if len(toks) >= 3 && toks[0].kind == tokIdent && !toks[0].isGuillemet && (toks[0].text == "And" || toks[0].text == "_root_.And") {
		args := splitPrefixExprArgs(toks[1:])
		if len(args) >= 2 {
			allVacuous := true
			for _, arg := range args {
				if !isVacuousWitnessProp(arg) {
					allVacuous = false
					break
				}
			}
			return allVacuous
		}
	}
	return false
}

func splitPrefixExprArgs(toks []lexToken) [][]lexToken {
	var args [][]lexToken
	for i := 0; i < len(toks); {
		if isOpenDelim(toks[i]) {
			depth := 0
			start := i
			for i < len(toks) {
				if isOpenDelim(toks[i]) {
					depth++
				} else if isCloseDelim(toks[i]) {
					depth--
					if depth == 0 {
						i++
						break
					}
				}
				i++
			}
			args = append(args, toks[start:i])
			continue
		}
		args = append(args, toks[i:i+1])
		i++
	}
	return args
}
