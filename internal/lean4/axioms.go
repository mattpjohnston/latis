package lean4

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	sorryAxiomName         = "sorryAx"
	auditCompleteLineStart = "latis-audit-complete:"
	auditWitnessLineStart  = "latis-audit-witness:"
)

type auditSummaryMeta struct {
	hasSummary   bool
	modules      int
	declarations int
	witnesses    []string
}

type privateDeclKey struct {
	module   string
	fullName string
}

// leanErrorRe matches anywhere on a line, because a diagnostic can follow
// unterminated progress text. It allows no space before the colon, which tells a
// diagnostic from a signature such as "Foo.error : True".
var leanErrorRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])error(?:\[[^\]]+\])?:`)

// ansiEscapeRe matches CSI, OSC and charset-selection sequences. OSC stops at a
// line break so an unterminated one cannot swallow later diagnostics.
var ansiEscapeRe = regexp.MustCompile("\x1b(?:\\[[0-?]*[ -/]*[@-~]|\\][^\x07\x1b\r\n]*(?:\x07|\x1b\\\\)|[ -/]+[0-~])")

// normalizeOutput strips terminal styling and turns every line break into "\n",
// so neither can hide a marker from the output checks.
func normalizeOutput(output string) string {
	return newlineNormalizer.Replace(ansiEscapeRe.ReplaceAllString(output, ""))
}

// DefaultApprovedAxioms returns the standard Lean 4 foundational axioms permitted
// in verified proofs (propext, Classical.choice, and Quot.sound).
func DefaultApprovedAxioms() []string {
	return []string{"propext", "Classical.choice", "Quot.sound"}
}

// resolveApprovedAxioms normalizes Options.ApprovedAxioms once at the options
// boundary. When configured is empty, it returns the sorted default foundational
// axioms. When configured is explicitly supplied, forbidden entries such as
// sorryAx are stripped and an empty resulting allowlist or unsafe axiom name
// fails closed rather than silently falling back to defaults.
func resolveApprovedAxioms(configured []string) ([]string, error) {
	if len(configured) == 0 {
		out := DefaultApprovedAxioms()
		sort.Strings(out)
		return out, nil
	}
	out := make([]string, 0, len(configured))
	for _, raw := range configured {
		name := strings.TrimSpace(raw)
		if name == "" || isSorryAxiom(name) {
			continue
		}
		if !isSafeLeanQualifiedName(name) {
			return nil, fmt.Errorf("unsafe approved axiom name %q", name)
		}
		out = append(out, name)
	}
	sort.Strings(out)
	out = slices.Compact(out)
	if len(out) == 0 {
		return nil, errors.New("explicit approved_axioms contains no permitted axioms after rejecting disallowed entries")
	}
	return out, nil
}

func isSorryAxiom(name string) bool {
	trimmed := strings.TrimPrefix(strings.TrimSpace(name), "_root_.")
	return trimmed == sorryAxiomName
}

// ParsePrintAxiomsOutput parses the stdout of Lean 4 `#print axioms <name>` commands
// into a map from theorem name to sorted, deduplicated axiom names.
//
// It accepts both single-line and line-wrapped axiom lists, optional Lean CLI
// `<file>:<line>:<col>: info: ` diagnostic prefixes, and fails closed on Lean
// error diagnostics, malformed entries, or unterminated lists.
func ParsePrintAxiomsOutput(output string) (map[string][]string, error) {
	parsed, _, err := parseAxiomLines(output, false)
	return parsed, err
}

func parseAllDeclAuditOutput(output string) (map[string][]string, auditSummaryMeta, error) {
	return parseAxiomLines(output, true)
}

func parseAuditCompleteLine(body string) (auditSummaryMeta, error) {
	rest := strings.TrimSpace(strings.TrimPrefix(body, auditCompleteLineStart))
	fields := strings.Fields(rest)
	var meta auditSummaryMeta
	var gotMods, gotDecls bool
	for _, field := range fields {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			return auditSummaryMeta{}, fmt.Errorf("malformed %s field %q", auditCompleteLineStart, field)
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return auditSummaryMeta{}, fmt.Errorf("invalid %s value %q for %q", auditCompleteLineStart, v, k)
		}
		switch k {
		case "modules":
			if gotMods {
				return auditSummaryMeta{}, fmt.Errorf("duplicate modules field in %s", auditCompleteLineStart)
			}
			meta.modules = n
			gotMods = true
		case "declarations":
			if gotDecls {
				return auditSummaryMeta{}, fmt.Errorf("duplicate declarations field in %s", auditCompleteLineStart)
			}
			meta.declarations = n
			gotDecls = true
		default:
			return auditSummaryMeta{}, fmt.Errorf("unknown field %q in %s", k, auditCompleteLineStart)
		}
	}
	if !gotMods || !gotDecls {
		return auditSummaryMeta{}, fmt.Errorf("incomplete %s summary line %q", auditCompleteLineStart, body)
	}
	meta.hasSummary = true
	return meta, nil
}

func parseAuditWitnessLine(body string) (string, error) {
	rest := strings.TrimSpace(strings.TrimPrefix(body, auditWitnessLineStart))
	if len(rest) < 3 || rest[0] != '\'' || rest[len(rest)-1] != '\'' {
		return "", fmt.Errorf("malformed %s record %q", auditWitnessLineStart, body)
	}
	name := rest[1 : len(rest)-1]
	if !isSafeLeanQualifiedName(name) || strings.HasPrefix(name, "_private.") {
		return "", fmt.Errorf("invalid public witness name %q in %s", name, auditWitnessLineStart)
	}
	return name, nil
}

func parseAxiomLines(output string, allowAuditMeta bool) (map[string][]string, auditSummaryMeta, error) {
	if strings.ContainsRune(output, 0) {
		return nil, auditSummaryMeta{}, errors.New("print axioms output contains NUL byte")
	}
	if !utf8.ValidString(output) {
		return nil, auditSummaryMeta{}, errors.New("print axioms output contains invalid UTF-8")
	}

	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	result := make(map[string][]string)
	var meta auditSummaryMeta
	isValidDecl := isSafeLeanQualifiedName
	if allowAuditMeta {
		isValidDecl = isSafeLeanAuditDeclName
	}

	for i := 0; i < len(lines); i++ {
		rawLine := lines[i]
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		if isLeanDiagnosticErrorLine(trimmed) {
			return nil, auditSummaryMeta{}, fmt.Errorf("lean axiom check error on line %d: %s", i+1, trimmed)
		}
		if containsDeclarationUsesSorry(trimmed) {
			return nil, auditSummaryMeta{}, fmt.Errorf("lean axiom check reported sorry/admit on line %d: %s", i+1, trimmed)
		}
		if allowAuditMeta && meta.hasSummary {
			return nil, auditSummaryMeta{}, fmt.Errorf("unexpected output after terminal %s summary on line %d: %q", auditCompleteLineStart, i+1, trimmed)
		}

		body := stripLeanInfoPrefix(trimmed)
		if allowAuditMeta && strings.HasPrefix(body, auditWitnessLineStart) {
			wName, wErr := parseAuditWitnessLine(body)
			if wErr != nil {
				return nil, auditSummaryMeta{}, fmt.Errorf("line %d: %w", i+1, wErr)
			}
			meta.witnesses = append(meta.witnesses, wName)
			continue
		}
		if allowAuditMeta && strings.HasPrefix(body, auditCompleteLineStart) {
			parsedMeta, metaErr := parseAuditCompleteLine(body)
			if metaErr != nil {
				return nil, auditSummaryMeta{}, fmt.Errorf("line %d: %w", i+1, metaErr)
			}
			meta.hasSummary = true
			meta.modules = parsedMeta.modules
			meta.declarations = parsedMeta.declarations
			continue
		}
		if !strings.HasPrefix(body, "'") {
			return nil, auditSummaryMeta{}, fmt.Errorf("unparseable #print axioms output on line %d: %q", i+1, trimmed)
		}

		const noAxiomsSuffix = "' does not depend on any axioms"
		if strings.HasSuffix(body[1:], noAxiomsSuffix) {
			thmName := strings.TrimSuffix(body[1:], noAxiomsSuffix)
			if !isValidDecl(thmName) {
				return nil, auditSummaryMeta{}, fmt.Errorf("invalid theorem name %q in #print axioms output on line %d", thmName, i+1)
			}
			if err := recordTheoremAxioms(result, thmName, []string{}); err != nil {
				return nil, auditSummaryMeta{}, err
			}
			continue
		}

		const dependsMarker = "' depends on axioms:"
		markerIdx := strings.Index(body[1:], dependsMarker)
		if markerIdx <= 0 {
			return nil, auditSummaryMeta{}, fmt.Errorf("unexpected #print axioms format on line %d: %q", i+1, trimmed)
		}
		thmName := body[1 : 1+markerIdx]
		if !isValidDecl(thmName) {
			return nil, auditSummaryMeta{}, fmt.Errorf("invalid theorem name %q in #print axioms output on line %d", thmName, i+1)
		}

		listBuf := strings.TrimSpace(body[1+markerIdx+len(dependsMarker):])
		startLine := i + 1
		// Handle wrapped opening '[' on a subsequent line.
		for listBuf == "" && i+1 < len(lines) {
			i++
			nextTrimmed := strings.TrimSpace(lines[i])
			if nextTrimmed == "" {
				continue
			}
			if isLeanDiagnosticErrorLine(nextTrimmed) {
				return nil, auditSummaryMeta{}, fmt.Errorf("lean axiom check error on line %d: %s", i+1, nextTrimmed)
			}
			listBuf = nextTrimmed
		}
		if !strings.HasPrefix(listBuf, "[") {
			return nil, auditSummaryMeta{}, fmt.Errorf("expected '[' in axiom list for %q at line %d, got %q", thmName, startLine, listBuf)
		}

		// Accumulate wrapped continuation lines until closing ']'.
		for !strings.ContainsRune(listBuf, ']') {
			if i+1 >= len(lines) {
				return nil, auditSummaryMeta{}, fmt.Errorf("unterminated axiom list for %q starting at line %d", thmName, startLine)
			}
			i++
			nextTrimmed := strings.TrimSpace(lines[i])
			if isLeanDiagnosticErrorLine(nextTrimmed) {
				return nil, auditSummaryMeta{}, fmt.Errorf("lean axiom check error on line %d: %s", i+1, nextTrimmed)
			}
			if strings.HasPrefix(stripLeanInfoPrefix(nextTrimmed), "'") {
				return nil, auditSummaryMeta{}, fmt.Errorf("unterminated axiom list for %q starting at line %d", thmName, startLine)
			}
			if nextTrimmed != "" {
				listBuf += " " + nextTrimmed
			}
		}

		closeBracket := strings.IndexByte(listBuf, ']')
		trailing := strings.TrimSpace(listBuf[closeBracket+1:])
		if trailing != "" {
			return nil, auditSummaryMeta{}, fmt.Errorf("unexpected trailing text %q after axiom list for %q at line %d", trailing, thmName, startLine)
		}

		inner := strings.TrimSpace(listBuf[1:closeBracket])
		if inner == "" {
			return nil, auditSummaryMeta{}, fmt.Errorf("empty axiom list [] for %q at line %d", thmName, startLine)
		}

		parts := strings.Split(inner, ",")
		axioms := make([]string, 0, len(parts))
		for _, part := range parts {
			ax := strings.TrimSpace(part)
			if !isSafeLeanQualifiedName(ax) {
				return nil, auditSummaryMeta{}, fmt.Errorf("invalid axiom name %q for %q at line %d", ax, thmName, startLine)
			}
			axioms = append(axioms, ax)
		}
		sort.Strings(axioms)
		axioms = slices.Compact(axioms)

		if err := recordTheoremAxioms(result, thmName, axioms); err != nil {
			return nil, auditSummaryMeta{}, err
		}
	}

	if len(meta.witnesses) > 0 {
		sort.Strings(meta.witnesses)
		meta.witnesses = slices.Compact(meta.witnesses)
	}
	return result, meta, nil
}

func recordTheoremAxioms(dst map[string][]string, thmName string, axioms []string) error {
	if prev, exists := dst[thmName]; exists {
		if !slices.Equal(prev, axioms) {
			return fmt.Errorf("conflicting #print axioms entries for %q: %v vs %v", thmName, prev, axioms)
		}
		return nil
	}
	dst[thmName] = axioms
	return nil
}

func stripLeanInfoPrefix(trimmed string) string {
	// Match "<file>:<line>:<col>: info: <rest>" emitted by `lean --stdin`.
	const marker = ": info: "
	idx := strings.Index(trimmed, marker)
	if idx > 0 {
		return strings.TrimSpace(trimmed[idx+len(marker):])
	}
	if strings.HasPrefix(trimmed, "info: ") {
		return strings.TrimSpace(strings.TrimPrefix(trimmed, "info: "))
	}
	return trimmed
}

func isLeanDiagnosticErrorLine(trimmed string) bool {
	return leanErrorRe.MatchString(trimmed)
}

func containsDeclarationUsesSorry(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "declaration uses 'sorry'") || strings.Contains(lower, "declaration uses 'admit'")
}

// isSafeLeanQualifiedName validates that name is a clean, dot-separated Lean identifier
// free of whitespace, quotes, newlines, comment delimiters, or injection characters.
func isSafeLeanQualifiedName(name string) bool {
	return isSafeLeanName(name, false)
}

// isSafeLeanAuditDeclName validates a Lean 4 internal or user constant name reported by
// Environment / CollectAxioms auditing, permitting numeric segments such as `_private.Mod.0.thm`.
func isSafeLeanAuditDeclName(name string) bool {
	return isSafeLeanName(name, true)
}

func isSafeLeanIdentSegment(seg string) bool {
	if seg == "" {
		return false
	}
	for idx, r := range seg {
		if idx == 0 {
			if !isIdentStart(r) {
				return false
			}
		} else if !isIdentContinue(r) {
			return false
		}
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func isSafeLeanName(name string, allowNumericSegments bool) bool {
	if name == "" || len(name) > 512 {
		return false
	}
	if strings.ContainsAny(name, " \t\r\n\"\\#;()[]{}⟨⟩,") {
		return false
	}
	if strings.Contains(name, "--") || strings.Contains(name, "/-") || strings.Contains(name, "-/") {
		return false
	}
	segs := strings.Split(name, ".")
	for segIdx, seg := range segs {
		if allowNumericSegments && segIdx > 0 && isAllASCIIDigits(seg) {
			continue
		}
		if !isSafeLeanIdentSegment(seg) {
			return false
		}
	}
	return true
}

// canonicalizeLeanModuleName strips matching «...» guillemets per dot-separated
// component (never splitting dots inside guillemets) and validates every component
// as a safe Lean identifier segment.
func canonicalizeLeanModuleName(raw string) (string, bool) {
	if raw == "" || len(raw) > 512 {
		return "", false
	}
	var segs []string
	var cur strings.Builder
	inGuillemet := false
	for _, r := range raw {
		switch r {
		case '«':
			if inGuillemet || cur.Len() != 0 {
				return "", false
			}
			inGuillemet = true
		case '»':
			if !inGuillemet {
				return "", false
			}
			inGuillemet = false
		case '.':
			if inGuillemet {
				// Reject literal dots inside a guillemet-escaped module segment.
				return "", false
			}
			seg := cur.String()
			if !isSafeLeanIdentSegment(seg) {
				return "", false
			}
			segs = append(segs, seg)
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if inGuillemet {
		return "", false
	}
	last := cur.String()
	if !isSafeLeanIdentSegment(last) {
		return "", false
	}
	segs = append(segs, last)
	canon := strings.Join(segs, ".")
	if !isSafeLeanQualifiedName(canon) {
		return "", false
	}
	return canon, true
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parsePrivateDeclKey decodes Lean 4's canonical `_private.<module>.<digits>.<fullName>`
// constant identity into an exact (module, fullName) pair. Because module components
// never start with digits, the first numeric segment unambiguously separates the module
// from the declaration name.
func parsePrivateDeclKey(constName string) (privateDeclKey, bool) {
	rest, ok := strings.CutPrefix(constName, "_private.")
	if !ok {
		return privateDeclKey{}, false
	}
	segs := strings.Split(rest, ".")
	for i := 1; i+1 < len(segs); i++ {
		if isAllASCIIDigits(segs[i]) {
			mod := strings.Join(segs[:i], ".")
			fullName := strings.Join(segs[i+1:], ".")
			if isSafeLeanQualifiedName(mod) && isSafeLeanQualifiedName(fullName) {
				return privateDeclKey{module: mod, fullName: fullName}, true
			}
			return privateDeclKey{}, false
		}
	}
	return privateDeclKey{}, false
}

func validateAxioms(
	decls []Declaration,
	fileModules map[string]string,
	publicParsed map[string][]string,
	auditParsed map[string][]string,
	approved []string,
) (violations []AxiomViolation, hasHardFailure bool, verifiedTheorems int) {
	approvedSet := approvedAxiomSet(approved)
	seenViolation := make(map[string]bool)
	addViolation := func(v AxiomViolation) {
		key := v.Kind + "\x00" + v.Theorem + "\x00" + v.Axiom
		if seenViolation[key] {
			return
		}
		seenViolation[key] = true
		violations = append(violations, v)
	}

	// Step 1: Audit every declaration reported by Lean's Environment / CollectAxioms sweep
	// (including private theorems/lemmas/defs and compiler-generated helpers) and build a
	// single O(1) index of module-bound private declaration entries.
	auditNames := make([]string, 0, len(auditParsed))
	privateIndex := make(map[privateDeclKey][][]string)
	for name := range auditParsed {
		auditNames = append(auditNames, name)
	}
	sort.Strings(auditNames)
	for _, name := range auditNames {
		axs := auditParsed[name]
		if pk, ok := parsePrivateDeclKey(name); ok {
			privateIndex[pk] = append(privateIndex[pk], axs)
		}
		if pubAxs, both := publicParsed[name]; both && !slices.Equal(axs, pubAxs) {
			hasHardFailure = true
			addViolation(AxiomViolation{
				Theorem: name,
				Kind:    "conflicting_axiom_report",
				Detail:  fmt.Sprintf("all-declaration audit (%v) disagreed with #print axioms (%v) for %q", axs, pubAxs, name),
			})
		}
		if forbidden := forbiddenAxioms(name, axs, approvedSet); len(forbidden) > 0 {
			hasHardFailure = true
			for _, v := range forbidden {
				addViolation(v)
			}
		}
	}

	// Step 2: Verify every statically declared theorem/lemma (public and private) has
	// matching sweep evidence in its owning module.
	seenPublic := make(map[string]bool)
	seenPrivate := make(map[string]bool)
	var theorems []Declaration
	for _, d := range decls {
		if d.Kind != DeclTheorem && d.Kind != DeclLemma {
			continue
		}
		if d.Private {
			privKey := d.File + "\x00" + d.FullName
			if seenPrivate[privKey] {
				continue
			}
			seenPrivate[privKey] = true
			theorems = append(theorems, d)
			continue
		}
		if seenPublic[d.FullName] {
			continue
		}
		seenPublic[d.FullName] = true
		theorems = append(theorems, d)
	}
	sort.Slice(theorems, func(i, j int) bool {
		if theorems[i].FullName != theorems[j].FullName {
			return theorems[i].FullName < theorems[j].FullName
		}
		if theorems[i].Private != theorems[j].Private {
			return !theorems[i].Private && theorems[j].Private
		}
		return theorems[i].File < theorems[j].File
	})

	for _, thm := range theorems {
		if thm.Private {
			modName := fileModules[thm.File]
			if modName == "" {
				hasHardFailure = true
				addViolation(AxiomViolation{
					Theorem: thm.FullName,
					Kind:    "missing_private_audit_report",
					Detail:  fmt.Sprintf("private %s %q in %q has no mapped module identity", thm.Kind, thm.FullName, thm.File),
				})
				continue
			}
			matchedLists := privateIndex[privateDeclKey{module: modName, fullName: thm.FullName}]
			if len(matchedLists) == 0 {
				hasHardFailure = true
				addViolation(AxiomViolation{
					Theorem: thm.FullName,
					Kind:    "missing_private_audit_report",
					Detail:  fmt.Sprintf("private %s %q in module %q missing from all-declaration axiom audit", thm.Kind, thm.FullName, modName),
				})
				continue
			}
			clean := true
			for _, axs := range matchedLists {
				if len(forbiddenAxioms(thm.FullName, axs, approvedSet)) > 0 {
					clean = false
				}
			}
			if clean {
				verifiedTheorems++
			}
			continue
		}

		// Public theorems require both all-declaration sweep evidence and #print axioms evidence.
		auditAxs, hasAudit := auditParsed[thm.FullName]
		pubAxs, hasPub := publicParsed[thm.FullName]
		if !hasAudit {
			hasHardFailure = true
			addViolation(AxiomViolation{
				Theorem: thm.FullName,
				Kind:    "missing_audit_report",
				Detail:  fmt.Sprintf("theorem %q missing from all-declaration axiom audit output", thm.FullName),
			})
		}
		if !hasPub {
			hasHardFailure = true
			addViolation(AxiomViolation{
				Theorem: thm.FullName,
				Kind:    "missing_axiom_report",
				Detail:  fmt.Sprintf("theorem %q missing from #print axioms output", thm.FullName),
			})
			continue
		}
		if forbidden := forbiddenAxioms(thm.FullName, pubAxs, approvedSet); len(forbidden) > 0 {
			hasHardFailure = true
			for _, v := range forbidden {
				addViolation(v)
			}
			continue
		}
		if hasAudit && len(forbiddenAxioms(thm.FullName, auditAxs, approvedSet)) == 0 {
			verifiedTheorems++
		}
	}
	return violations, hasHardFailure, verifiedTheorems
}

func approvedAxiomSet(approved []string) map[string]bool {
	approvedSet := make(map[string]bool, len(approved))
	for _, ax := range approved {
		if !isSorryAxiom(ax) {
			approvedSet[ax] = true
		}
	}
	return approvedSet
}

func forbiddenAxioms(theorem string, axioms []string, approvedSet map[string]bool) []AxiomViolation {
	var violations []AxiomViolation
	for _, ax := range axioms {
		if isSorryAxiom(ax) {
			violations = append(violations, AxiomViolation{
				Theorem: theorem,
				Axiom:   ax,
				Kind:    "sorry_axiom",
				Detail:  fmt.Sprintf("theorem %q depends on forbidden axiom %q", theorem, ax),
			})
			continue
		}
		if !approvedSet[ax] {
			violations = append(violations, AxiomViolation{
				Theorem: theorem,
				Axiom:   ax,
				Kind:    "unapproved_axiom",
				Detail:  fmt.Sprintf("theorem %q depends on unapproved axiom %q", theorem, ax),
			})
		}
	}
	return violations
}

// capturedAxiomViolations reports forbidden axioms in a `#print axioms` report
// that was cut short. Unlike ParsePrintAxiomsOutput it skips anything it cannot
// parse, because missing entries prove nothing. On a final line without a
// newline it ignores the last name unless ',' or ']' ends it, since the name may
// be incomplete.
func capturedAxiomViolations(stdout string, approved []string) []AxiomViolation {
	lines := strings.Split(normalizeOutput(stdout), "\n")
	approvedSet := approvedAxiomSet(approved)
	var violations []AxiomViolation
	theorem := ""
	for i, line := range lines {
		list := stripLeanInfoPrefix(strings.TrimSpace(line))
		if strings.HasPrefix(list, "'") {
			name, rest, found := strings.Cut(list[1:], "' depends on axioms:")
			if !found || !isSafeLeanAuditDeclName(name) {
				theorem = ""
				continue
			}
			theorem, list = name, strings.TrimSpace(rest)
		}
		if theorem == "" || list == "" {
			continue
		}
		names, _, closed := strings.Cut(strings.TrimPrefix(list, "["), "]")
		parts := strings.Split(names, ",")
		if !closed && i == len(lines)-1 {
			parts = parts[:len(parts)-1]
		}
		var axioms []string
		for _, part := range parts {
			if ax := strings.TrimSpace(part); isSafeLeanQualifiedName(ax) {
				axioms = append(axioms, ax)
			}
		}
		violations = append(violations, forbiddenAxioms(theorem, axioms, approvedSet)...)
		// Lean wraps a list only after '[' or a comma; anything else ends it.
		if closed || (!strings.HasSuffix(list, ",") && list != "[") {
			theorem = ""
		}
	}
	return violations
}
