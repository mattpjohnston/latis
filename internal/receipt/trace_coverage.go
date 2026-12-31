package receipt

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/model"
)

// TraceCoverageSchemaVersion identifies the versioned JSON schema for trace-coverage evidence.
const TraceCoverageSchemaVersion = "latis-trace-coverage/v1"

const (
	maxTraceCoverageSubjectBytes = 512
	maxTraceCoverageActionBytes  = 128
)

// TraceCoverage records structured trace-replay coverage metadata bound inside a receipt.
// Trace coverage is strictly passed_test evidence and never elevates an obligation to a
// stronger verification tier or satisfies acceptance by itself.
type TraceCoverage struct {
	Schema           string             `json:"schema"`
	EvidenceKind     model.EvidenceKind `json:"evidence_kind"`
	Subject          string             `json:"subject"`
	TraceDigest      string             `json:"trace_digest"`
	MatchedSteps     int                `json:"matched_steps"`
	TotalSteps       int                `json:"total_steps"`
	FieldsChecked    int                `json:"fields_checked"`
	FieldsTotal      int                `json:"fields_total"`
	ActionsCovered   []string           `json:"actions_covered,omitempty"`
	ActionsTotal     int                `json:"actions_total"`
	NegativeControls int                `json:"negative_controls"`
}

// ValidateInvariants enforces schema, passed_test tier ceiling, subject/action hygiene,
// digest format, step/field/action bounds, and strict action ordering on tc.
func (tc *TraceCoverage) ValidateInvariants() error {
	if tc == nil {
		return errors.New("trace coverage invariant violated: nil trace coverage")
	}
	if tc.Schema != TraceCoverageSchemaVersion {
		return fmt.Errorf("trace coverage invariant violated: unsupported schema %q (want %q)", tc.Schema, TraceCoverageSchemaVersion)
	}
	if tc.EvidenceKind != model.EvidencePassedTest {
		return fmt.Errorf("trace coverage invariant violated: evidence_kind %q must be %q", tc.EvidenceKind, model.EvidencePassedTest)
	}
	if tc.Subject == "" || strings.TrimSpace(tc.Subject) != tc.Subject || !utf8.ValidString(tc.Subject) ||
		len(tc.Subject) > maxTraceCoverageSubjectBytes || hasTraceControlRune(tc.Subject) {
		return fmt.Errorf("trace coverage invariant violated: invalid subject %q", model.SanitizeDisplayText(tc.Subject))
	}
	if !isValidSHA256Digest(tc.TraceDigest) {
		return fmt.Errorf("trace coverage invariant violated: invalid trace_digest %q (want sha256:<64 lowercase hex>)", model.SanitizeDisplayText(tc.TraceDigest))
	}
	if tc.TotalSteps <= 0 {
		return fmt.Errorf("trace coverage invariant violated: total_steps %d must be > 0", tc.TotalSteps)
	}
	if tc.MatchedSteps < 0 || tc.MatchedSteps > tc.TotalSteps {
		return fmt.Errorf("trace coverage invariant violated: matched_steps %d must be in [0, %d]", tc.MatchedSteps, tc.TotalSteps)
	}
	if tc.FieldsTotal < 0 {
		return fmt.Errorf("trace coverage invariant violated: fields_total %d must be >= 0", tc.FieldsTotal)
	}
	if tc.FieldsChecked < 0 || tc.FieldsChecked > tc.FieldsTotal {
		return fmt.Errorf("trace coverage invariant violated: fields_checked %d must be in [0, %d]", tc.FieldsChecked, tc.FieldsTotal)
	}
	if tc.ActionsTotal < 0 {
		return fmt.Errorf("trace coverage invariant violated: actions_total %d must be >= 0", tc.ActionsTotal)
	}
	if len(tc.ActionsCovered) > tc.ActionsTotal {
		return fmt.Errorf("trace coverage invariant violated: actions_covered count %d exceeds actions_total %d", len(tc.ActionsCovered), tc.ActionsTotal)
	}
	for i, action := range tc.ActionsCovered {
		if action == "" || strings.TrimSpace(action) != action || !utf8.ValidString(action) ||
			len(action) > maxTraceCoverageActionBytes || hasTraceControlRune(action) {
			return fmt.Errorf("trace coverage invariant violated: invalid actions_covered[%d] %q", i, model.SanitizeDisplayText(action))
		}
		if i > 0 && action <= tc.ActionsCovered[i-1] {
			return fmt.Errorf("trace coverage invariant violated: actions_covered must be strictly sorted and unique (%q after %q)",
				model.SanitizeDisplayText(action), model.SanitizeDisplayText(tc.ActionsCovered[i-1]))
		}
	}
	if tc.NegativeControls < 0 {
		return fmt.Errorf("trace coverage invariant violated: negative_controls %d must be >= 0", tc.NegativeControls)
	}
	return nil
}

// ParseTraceCoverage strictly decodes raw JSON into a TraceCoverage record and validates its invariants.
func ParseTraceCoverage(raw []byte) (*TraceCoverage, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("parse trace coverage: input is not valid UTF-8")
	}
	var tc TraceCoverage
	if err := DecodeStrictJSON(raw, &tc); err != nil {
		return nil, fmt.Errorf("parse trace coverage: %w", err)
	}
	if err := tc.ValidateInvariants(); err != nil {
		return nil, fmt.Errorf("validate trace coverage: %w", err)
	}
	return &tc, nil
}

func hasTraceControlRune(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return r < 0x20 || r == 0x7f || unicode.IsControl(r)
	})
}

func isValidSHA256Digest(s string) bool {
	hexPart, ok := strings.CutPrefix(s, "sha256:")
	return ok && len(hexPart) == 64 && isValidGitHexSHA(hexPart)
}

func formatTraceCoverageSummary(tc *TraceCoverage) string {
	if tc == nil {
		return ""
	}
	counts := fmt.Sprintf("%d/%d steps, %d/%d fields, %d/%d actions, %s",
		tc.MatchedSteps, tc.TotalSteps,
		tc.FieldsChecked, tc.FieldsTotal,
		len(tc.ActionsCovered), tc.ActionsTotal,
		model.FormatCount(tc.NegativeControls, "neg control", "neg controls"),
	)
	if subject := strings.TrimSpace(tc.Subject); subject != "" {
		return fmt.Sprintf("%s [%s]", counts, model.SanitizeDisplayText(subject))
	}
	return counts
}
