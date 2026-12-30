package lean4

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const sorryAxiomName = "sorryAx"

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

func normalizeApprovedAxioms(configured []string) []string {
	source := configured
	if len(source) == 0 {
		source = DefaultApprovedAxioms()
	}
	out := make([]string, 0, len(source))
	for _, raw := range source {
		name := strings.TrimSpace(raw)
		if name == "" || isSorryAxiom(name) {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return slices.Compact(out)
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
	if strings.ContainsRune(output, 0) {
		return nil, errors.New("print axioms output contains NUL byte")
	}
	if !utf8.ValidString(output) {
		return nil, errors.New("print axioms output contains invalid UTF-8")
	}

	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	result := make(map[string][]string)

	for i := 0; i < len(lines); i++ {
		rawLine := lines[i]
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		if isLeanDiagnosticErrorLine(trimmed) {
			return nil, fmt.Errorf("lean axiom check error on line %d: %s", i+1, trimmed)
		}
		if containsDeclarationUsesSorry(trimmed) {
			return nil, fmt.Errorf("lean axiom check reported sorry/admit on line %d: %s", i+1, trimmed)
		}

		body := stripLeanInfoPrefix(trimmed)
		if !strings.HasPrefix(body, "'") {
			return nil, fmt.Errorf("unparseable #print axioms output on line %d: %q", i+1, trimmed)
		}

		const noAxiomsSuffix = "' does not depend on any axioms"
		if strings.HasSuffix(body[1:], noAxiomsSuffix) {
			thmName := strings.TrimSuffix(body[1:], noAxiomsSuffix)
			if !isSafeLeanQualifiedName(thmName) {
				return nil, fmt.Errorf("invalid theorem name %q in #print axioms output on line %d", thmName, i+1)
			}
			if err := recordTheoremAxioms(result, thmName, []string{}); err != nil {
				return nil, err
			}
			continue
		}

		const dependsMarker = "' depends on axioms:"
		markerIdx := strings.Index(body[1:], dependsMarker)
		if markerIdx <= 0 {
			return nil, fmt.Errorf("unexpected #print axioms format on line %d: %q", i+1, trimmed)
		}
		thmName := body[1 : 1+markerIdx]
		if !isSafeLeanQualifiedName(thmName) {
			return nil, fmt.Errorf("invalid theorem name %q in #print axioms output on line %d", thmName, i+1)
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
				return nil, fmt.Errorf("lean axiom check error on line %d: %s", i+1, nextTrimmed)
			}
			listBuf = nextTrimmed
		}
		if !strings.HasPrefix(listBuf, "[") {
			return nil, fmt.Errorf("expected '[' in axiom list for %q at line %d, got %q", thmName, startLine, listBuf)
		}

		// Accumulate wrapped continuation lines until closing ']'.
		for !strings.ContainsRune(listBuf, ']') {
			if i+1 >= len(lines) {
				return nil, fmt.Errorf("unterminated axiom list for %q starting at line %d", thmName, startLine)
			}
			i++
			nextTrimmed := strings.TrimSpace(lines[i])
			if isLeanDiagnosticErrorLine(nextTrimmed) {
				return nil, fmt.Errorf("lean axiom check error on line %d: %s", i+1, nextTrimmed)
			}
			if strings.HasPrefix(stripLeanInfoPrefix(nextTrimmed), "'") {
				return nil, fmt.Errorf("unterminated axiom list for %q starting at line %d", thmName, startLine)
			}
			if nextTrimmed != "" {
				listBuf += " " + nextTrimmed
			}
		}

		closeBracket := strings.IndexByte(listBuf, ']')
		trailing := strings.TrimSpace(listBuf[closeBracket+1:])
		if trailing != "" {
			return nil, fmt.Errorf("unexpected trailing text %q after axiom list for %q at line %d", trailing, thmName, startLine)
		}

		inner := strings.TrimSpace(listBuf[1:closeBracket])
		if inner == "" {
			return nil, fmt.Errorf("empty axiom list [] for %q at line %d", thmName, startLine)
		}

		parts := strings.Split(inner, ",")
		axioms := make([]string, 0, len(parts))
		for _, part := range parts {
			ax := strings.TrimSpace(part)
			if !isSafeLeanQualifiedName(ax) {
				return nil, fmt.Errorf("invalid axiom name %q for %q at line %d", ax, thmName, startLine)
			}
			axioms = append(axioms, ax)
		}
		sort.Strings(axioms)
		axioms = slices.Compact(axioms)

		if err := recordTheoremAxioms(result, thmName, axioms); err != nil {
			return nil, err
		}
	}

	return result, nil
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
	for _, seg := range segs {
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
	}
	return true
}

func validateAxioms(decls []Declaration, parsed map[string][]string, approved []string) (violations []AxiomViolation, hasHardFailure bool, unsupportedPrivate []string) {
	approvedSet := approvedAxiomSet(approved)
	seen := make(map[string]bool)
	var theorems []Declaration
	for _, d := range decls {
		if d.Kind != DeclTheorem && d.Kind != DeclLemma {
			continue
		}
		if seen[d.FullName] {
			continue
		}
		seen[d.FullName] = true
		theorems = append(theorems, d)
	}
	sort.Slice(theorems, func(i, j int) bool {
		return theorems[i].FullName < theorems[j].FullName
	})

	for _, thm := range theorems {
		if thm.Private {
			unsupportedPrivate = append(unsupportedPrivate, "private_theorem:"+thm.FullName)
			violations = append(violations, AxiomViolation{
				Theorem: thm.FullName,
				Kind:    "private_theorem_uncheckable",
				Detail:  fmt.Sprintf("private %s %q cannot be checked externally via #print axioms", thm.Kind, thm.FullName),
			})
			continue
		}
		axioms, present := parsed[thm.FullName]
		if !present {
			hasHardFailure = true
			violations = append(violations, AxiomViolation{
				Theorem: thm.FullName,
				Kind:    "missing_axiom_report",
				Detail:  fmt.Sprintf("theorem %q missing from #print axioms output", thm.FullName),
			})
			continue
		}
		if forbidden := forbiddenAxioms(thm.FullName, axioms, approvedSet); len(forbidden) > 0 {
			hasHardFailure = true
			violations = append(violations, forbidden...)
		}
	}
	return violations, hasHardFailure, unsupportedPrivate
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
			if !found || !isSafeLeanQualifiedName(name) {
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
