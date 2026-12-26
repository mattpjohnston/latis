package receipt

import (
	"bytes"
	"fmt"
	"path"
	"sort"
	"strings"
)

// SpecDriftViolation records a monotonic spec-weakening or protected-spec tampering finding.
type SpecDriftViolation struct {
	Kind   string `json:"kind"`
	Path   string `json:"path,omitempty"`
	ID     string `json:"id,omitempty"`
	Detail string `json:"detail"`
}

// CompareRequiredManifests verifies that changes to .latis/required-checks.json are monotonic.
// It flags manifest deletion, head parse errors, removal of required checks/obligations/protected
// spec paths, pack weakening, and relaxing scope-override or environmental-skip gates.
func CompareRequiredManifests(base, head *RequiredManifest, basePresent, headPresent bool, headParseErr error) []SpecDriftViolation {
	var violations []SpecDriftViolation

	if !basePresent {
		if headPresent && headParseErr != nil {
			return []SpecDriftViolation{{
				Kind:   "manifest_invalid",
				Path:   DefaultManifestRelPath,
				Detail: fmt.Sprintf("head required-checks manifest failed to parse: %v", headParseErr),
			}}
		}
		if headPresent && head == nil {
			return []SpecDriftViolation{{
				Kind:   "manifest_invalid",
				Path:   DefaultManifestRelPath,
				Detail: "head required-checks manifest is nil",
			}}
		}
		return nil
	}

	if !headPresent {
		return []SpecDriftViolation{{
			Kind:   "manifest_deleted",
			Path:   DefaultManifestRelPath,
			Detail: "required-checks manifest present at base was deleted at head",
		}}
	}
	if headParseErr != nil {
		return []SpecDriftViolation{{
			Kind:   "manifest_invalid",
			Path:   DefaultManifestRelPath,
			Detail: fmt.Sprintf("head required-checks manifest failed to parse: %v", headParseErr),
		}}
	}
	if head == nil {
		return []SpecDriftViolation{{
			Kind:   "manifest_invalid",
			Path:   DefaultManifestRelPath,
			Detail: "head required-checks manifest is nil",
		}}
	}
	if base == nil {
		return []SpecDriftViolation{{
			Kind:   "manifest_invalid",
			Path:   DefaultManifestRelPath,
			Detail: "base required-checks manifest is nil",
		}}
	}

	headChecks := make(map[string]bool, len(head.RequiredChecks))
	for _, chk := range head.RequiredChecks {
		headChecks[chk] = true
	}
	for _, chk := range normalizeSortedSet(base.RequiredChecks) {
		if !headChecks[chk] {
			violations = append(violations, SpecDriftViolation{
				Kind:   "required_check_removed",
				Path:   DefaultManifestRelPath,
				ID:     chk,
				Detail: fmt.Sprintf("required check %q was removed from required-checks manifest", chk),
			})
		}
	}

	headObligations := make(map[string]bool, len(head.RequiredObligations))
	for _, ob := range head.RequiredObligations {
		headObligations[ob] = true
	}
	for _, ob := range normalizeSortedSet(base.RequiredObligations) {
		if !headObligations[ob] {
			violations = append(violations, SpecDriftViolation{
				Kind:   "required_obligation_removed",
				Path:   DefaultManifestRelPath,
				ID:     ob,
				Detail: fmt.Sprintf("required obligation %q was removed from required-checks manifest", ob),
			})
		}
	}

	headProtected := make(map[string]bool, len(head.ProtectedSpecPaths))
	for _, p := range head.ProtectedSpecPaths {
		headProtected[normalizeSpecPath(p)] = true
	}
	for _, p := range normalizeSortedSet(base.ProtectedSpecPaths) {
		if !headProtected[normalizeSpecPath(p)] {
			violations = append(violations, SpecDriftViolation{
				Kind:   "protected_spec_path_removed",
				Path:   DefaultManifestRelPath,
				ID:     p,
				Detail: fmt.Sprintf("protected spec path %q was removed from required-checks manifest", p),
			})
		}
	}

	if base.Policy != "" {
		if strings.TrimSpace(head.Policy) == "" {
			violations = append(violations, SpecDriftViolation{
				Kind:   "policy_removed",
				Path:   DefaultManifestRelPath,
				Detail: fmt.Sprintf("required policy %q was removed from required-checks manifest", base.Policy),
			})
		} else {
			baseRank, baseKnown := knownPolicyRank(base.Policy)
			headRank, headKnown := knownPolicyRank(head.Policy)
			if baseKnown {
				if !headKnown || headRank < baseRank {
					violations = append(violations, SpecDriftViolation{
						Kind:   "policy_weakened",
						Path:   DefaultManifestRelPath,
						Detail: fmt.Sprintf("required policy weakened from %q to %q", base.Policy, head.Policy),
					})
				}
			} else if head.Policy != base.Policy {
				violations = append(violations, SpecDriftViolation{
					Kind:   "policy_weakened",
					Path:   DefaultManifestRelPath,
					Detail: fmt.Sprintf("custom required policy changed from %q to %q", base.Policy, head.Policy),
				})
			}
		}
	}

	// RequiredManifest.Pack == "" means unconstrained everywhere (matching EvaluateScopeCompleteness).
	if base.Pack != "" && (head.Pack == "" || !head.Pack.Includes(base.Pack)) {
		violations = append(violations, SpecDriftViolation{
			Kind:   "pack_weakened",
			Path:   DefaultManifestRelPath,
			Detail: fmt.Sprintf("required pack weakened from %q to %q", base.Pack, head.Pack),
		})
	}

	if !base.AllowScopeOverride && head.AllowScopeOverride {
		violations = append(violations, SpecDriftViolation{
			Kind:   "allow_scope_override_relaxed",
			Path:   DefaultManifestRelPath,
			Detail: "allow_scope_override was relaxed from false to true",
		})
	}
	if !base.AllowEnvironmentalSkip && head.AllowEnvironmentalSkip {
		violations = append(violations, SpecDriftViolation{
			Kind:   "allow_environmental_skip_relaxed",
			Path:   DefaultManifestRelPath,
			Detail: "allow_environmental_skip was relaxed from false to true",
		})
	}

	return violations
}

func knownPolicyRank(policy string) (int, bool) {
	switch policy {
	case "nsa-hybrid-2026":
		return 1, true
	case "quantum-leap-2027":
		return 2, true
	case "cnsa-2.0":
		return 3, true
	default:
		return 0, false
	}
}

func obligationKindRank(kind string) int {
	switch kind {
	case "context":
		return 1
	case "property":
		return 2
	case "exclusion":
		return 3
	default:
		return 0
	}
}

type formalObligationRow struct {
	id          string
	kind        string
	expected    string
	ownerSource string
	ownerTest   string
}

func parseFormalObligationsTSV(data []byte) (map[string]formalObligationRow, []string) {
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, []string{"formal obligations TSV contains NUL byte"}
	}
	rows := make(map[string]formalObligationRow)
	var errs []string
	nonEmptyLine := 0
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for idx, rawLine := range lines {
		lineNo := idx + 1
		if strings.ContainsRune(rawLine, '\r') {
			errs = append(errs, fmt.Sprintf("line %d: bare carriage return in obligation TSV", lineNo))
			continue
		}
		line := rawLine
		if strings.TrimSpace(line) == "" {
			continue
		}
		nonEmptyLine++
		cols := strings.Split(line, "\t")
		if nonEmptyLine == 1 && cols[0] == "id" {
			if len(cols) != 5 || cols[1] != "kind" || cols[2] != "expected" || cols[3] != "owner_source" || cols[4] != "owner_test" {
				errs = append(errs, fmt.Sprintf("line %d: malformed TSV header", lineNo))
			}
			continue
		}
		if len(cols) != 5 {
			errs = append(errs, fmt.Sprintf("line %d: expected 5 tab-separated columns, got %d", lineNo, len(cols)))
			continue
		}
		row := formalObligationRow{
			id:          cols[0],
			kind:        cols[1],
			expected:    cols[2],
			ownerSource: cols[3],
			ownerTest:   cols[4],
		}
		if strings.TrimSpace(row.id) == "" || strings.TrimSpace(row.kind) == "" || strings.TrimSpace(row.expected) == "" ||
			strings.TrimSpace(row.ownerSource) == "" || strings.TrimSpace(row.ownerTest) == "" {
			errs = append(errs, fmt.Sprintf("line %d: empty required field in obligation row", lineNo))
			continue
		}
		if _, dup := rows[row.id]; dup {
			errs = append(errs, fmt.Sprintf("line %d: duplicate obligation id %q", lineNo, row.id))
			continue
		}
		switch row.kind {
		case "property", "exclusion", "context":
		default:
			errs = append(errs, fmt.Sprintf("line %d: invalid obligation kind %q for %q", lineNo, row.kind, row.id))
			continue
		}
		switch row.expected {
		case "unsat", "sat":
		default:
			errs = append(errs, fmt.Sprintf("line %d: invalid expected result %q for %q", lineNo, row.expected, row.id))
			continue
		}
		rows[row.id] = row
	}
	return rows, errs
}

func obligationKindExpectedMismatch(row formalObligationRow) string {
	switch row.kind {
	case "property", "exclusion":
		if row.expected != "unsat" {
			return fmt.Sprintf("%s obligation %q must expect unsat, got %q", row.kind, row.id, row.expected)
		}
	case "context":
		if row.expected != "sat" {
			return fmt.Sprintf("context obligation %q must expect sat, got %q", row.id, row.expected)
		}
	}
	return ""
}

// CompareFormalObligationsTSV verifies that changes to formal/obligations.tsv are monotonic.
// It flags deletion of the inventory, malformed head rows, deletion of any base obligation ID,
// and weakening an obligation's kind (property/exclusion -> context) or expected result (unsat -> sat).
func CompareFormalObligationsTSV(baseBytes, headBytes []byte, basePresent, headPresent bool) []SpecDriftViolation {
	var violations []SpecDriftViolation

	if !basePresent {
		if !headPresent {
			return nil
		}
		headRows, headErrs := parseFormalObligationsTSV(headBytes)
		for _, msg := range headErrs {
			violations = append(violations, SpecDriftViolation{
				Kind:   "formal_obligations_invalid",
				Path:   DefaultFormalObligationsRelPath,
				Detail: msg,
			})
		}
		for _, id := range sortedRowIDs(headRows) {
			if mismatch := obligationKindExpectedMismatch(headRows[id]); mismatch != "" {
				violations = append(violations, SpecDriftViolation{
					Kind:   "formal_obligations_invalid",
					Path:   DefaultFormalObligationsRelPath,
					ID:     id,
					Detail: mismatch,
				})
			}
		}
		return violations
	}

	if !headPresent {
		return []SpecDriftViolation{{
			Kind:   "formal_obligations_deleted",
			Path:   DefaultFormalObligationsRelPath,
			Detail: "formal obligations inventory present at base was deleted at head",
		}}
	}

	headRows, headErrs := parseFormalObligationsTSV(headBytes)
	for _, msg := range headErrs {
		violations = append(violations, SpecDriftViolation{
			Kind:   "formal_obligations_invalid",
			Path:   DefaultFormalObligationsRelPath,
			Detail: msg,
		})
	}
	if len(violations) > 0 {
		return violations
	}

	baseRows, baseErrs := parseFormalObligationsTSV(baseBytes)
	for _, msg := range baseErrs {
		violations = append(violations, SpecDriftViolation{
			Kind:   "obligations_base_invalid",
			Path:   DefaultFormalObligationsRelPath,
			Detail: fmt.Sprintf("base formal obligations inventory failed to parse: %s", msg),
		})
	}
	if len(violations) > 0 {
		return violations
	}

	for _, id := range sortedRowIDs(baseRows) {
		baseRow := baseRows[id]
		headRow, exists := headRows[id]
		if !exists {
			violations = append(violations, SpecDriftViolation{
				Kind:   "obligation_deleted",
				Path:   DefaultFormalObligationsRelPath,
				ID:     id,
				Detail: fmt.Sprintf("formal obligation %q was deleted", id),
			})
			continue
		}
		if obligationKindRank(headRow.kind) < obligationKindRank(baseRow.kind) {
			violations = append(violations, SpecDriftViolation{
				Kind:   "obligation_kind_weakened",
				Path:   DefaultFormalObligationsRelPath,
				ID:     id,
				Detail: fmt.Sprintf("formal obligation %q kind weakened from %q to %q", id, baseRow.kind, headRow.kind),
			})
		}
		if baseRow.expected == "unsat" && headRow.expected == "sat" {
			violations = append(violations, SpecDriftViolation{
				Kind:   "obligation_expected_weakened",
				Path:   DefaultFormalObligationsRelPath,
				ID:     id,
				Detail: fmt.Sprintf("formal obligation %q expected result weakened from unsat to sat", id),
			})
		}
	}

	for _, id := range sortedRowIDs(headRows) {
		if mismatch := obligationKindExpectedMismatch(headRows[id]); mismatch != "" {
			violations = append(violations, SpecDriftViolation{
				Kind:   "formal_obligations_invalid",
				Path:   DefaultFormalObligationsRelPath,
				ID:     id,
				Detail: mismatch,
			})
		}
	}

	return violations
}

func sortedRowIDs(rows map[string]formalObligationRow) []string {
	ids := make([]string, 0, len(rows))
	for id := range rows {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// CheckProtectedSpecPaths flags any changed file matching manifest.ProtectedSpecPaths
// by exact path or path.Match glob, excluding .latis/required-checks.json and
// formal/obligations.tsv which are governed by structural monotonic comparators.
func CheckProtectedSpecPaths(manifest *RequiredManifest, changedFiles []string) []SpecDriftViolation {
	if manifest == nil || len(manifest.ProtectedSpecPaths) == 0 || len(changedFiles) == 0 {
		return nil
	}

	patterns := make([]string, 0, len(manifest.ProtectedSpecPaths))
	for _, rawPat := range manifest.ProtectedSpecPaths {
		norm := normalizeSpecPath(rawPat)
		if norm == "" || norm == "." {
			continue
		}
		patterns = append(patterns, norm)
	}
	if len(patterns) == 0 {
		return nil
	}

	var violations []SpecDriftViolation
	seenFiles := make(map[string]bool, len(changedFiles))
	for _, rawFile := range changedFiles {
		clean := normalizeSpecPath(rawFile)
		if clean == "" || clean == "." || seenFiles[clean] {
			continue
		}
		seenFiles[clean] = true
		if clean == DefaultManifestRelPath || clean == DefaultFormalObligationsRelPath {
			continue
		}
		for _, pat := range patterns {
			matched := clean == pat || (!strings.ContainsAny(pat, "*?[") && strings.HasPrefix(clean, pat+"/"))
			if !matched {
				ok, err := path.Match(pat, clean)
				matched = err == nil && ok
			}
			if matched {
				violations = append(violations, SpecDriftViolation{
					Kind:   "protected_spec_modified",
					Path:   clean,
					Detail: fmt.Sprintf("protected spec path %q was modified (matched %q)", clean, pat),
				})
				break
			}
		}
	}
	return violations
}

func normalizeSpecPath(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	slashed := strings.ReplaceAll(trimmed, "\\", "/")
	clean := path.Clean(slashed)
	clean = strings.TrimLeft(clean, "/")
	clean = strings.TrimPrefix(clean, "./")
	if clean == "." {
		return ""
	}
	return clean
}
