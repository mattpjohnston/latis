package receipt

import (
	"bytes"
	"encoding/json"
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

// TraceCoverage records supplementary informational trace-replay coverage metadata bound
// inside a receipt. Trace coverage is strictly passed_test evidence, cannot satisfy a check
// or obligation on its own, and never elevates an obligation to a stronger verification tier.
// TraceDigest digests the replayed trace itself and may differ from ObligationEvidence.Digest
// when the surrounding test artifact covers a broader run.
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

type traceCoverageWire struct {
	Schema           *string             `json:"schema"`
	EvidenceKind     *model.EvidenceKind `json:"evidence_kind"`
	Subject          *string             `json:"subject"`
	TraceDigest      *string             `json:"trace_digest"`
	MatchedSteps     *int                `json:"matched_steps"`
	TotalSteps       *int                `json:"total_steps"`
	FieldsChecked    *int                `json:"fields_checked"`
	FieldsTotal      *int                `json:"fields_total"`
	ActionsCovered   json.RawMessage     `json:"actions_covered,omitempty"`
	ActionsTotal     *int                `json:"actions_total"`
	NegativeControls *int                `json:"negative_controls"`
}

// UnmarshalJSON strictly decodes a TraceCoverage JSON object, rejecting unknown or
// mis-cased fields, duplicate keys, trailing tokens, missing required fields, and
// explicit null values on any field.
func (tc *TraceCoverage) UnmarshalJSON(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("trace_coverage is not valid UTF-8")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("trace_coverage must be a JSON object")
	}

	var wire traceCoverageWire
	if err := DecodeStrictJSON(data, &wire); err != nil {
		return cleanTraceCoverageDecodeErr("", err)
	}

	required := [...]struct {
		name    string
		present bool
	}{
		{"schema", wire.Schema != nil},
		{"evidence_kind", wire.EvidenceKind != nil},
		{"subject", wire.Subject != nil},
		{"trace_digest", wire.TraceDigest != nil},
		{"matched_steps", wire.MatchedSteps != nil},
		{"total_steps", wire.TotalSteps != nil},
		{"fields_checked", wire.FieldsChecked != nil},
		{"fields_total", wire.FieldsTotal != nil},
		{"actions_total", wire.ActionsTotal != nil},
		{"negative_controls", wire.NegativeControls != nil},
	}
	for _, field := range required {
		if !field.present {
			return fmt.Errorf("trace_coverage missing or null required field %q", field.name)
		}
	}

	var actions []string
	if len(wire.ActionsCovered) > 0 {
		trimmedActions := bytes.TrimSpace(wire.ActionsCovered)
		if len(trimmedActions) == 0 || trimmedActions[0] != '[' {
			return errors.New(`trace_coverage field "actions_covered" must be a JSON array`)
		}
		var rawActions []*string
		if err := DecodeStrictJSON(wire.ActionsCovered, &rawActions); err != nil {
			return cleanTraceCoverageDecodeErr("actions_covered", err)
		}
		actions = make([]string, len(rawActions))
		for i, item := range rawActions {
			if item == nil {
				return fmt.Errorf(`trace_coverage field "actions_covered"[%d] must not be null`, i)
			}
			actions[i] = *item
		}
	}

	*tc = TraceCoverage{
		Schema:           *wire.Schema,
		EvidenceKind:     *wire.EvidenceKind,
		Subject:          *wire.Subject,
		TraceDigest:      *wire.TraceDigest,
		MatchedSteps:     *wire.MatchedSteps,
		TotalSteps:       *wire.TotalSteps,
		FieldsChecked:    *wire.FieldsChecked,
		FieldsTotal:      *wire.FieldsTotal,
		ActionsCovered:   actions,
		ActionsTotal:     *wire.ActionsTotal,
		NegativeControls: *wire.NegativeControls,
	}
	return nil
}

func cleanTraceCoverageDecodeErr(field string, err error) error {
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		wantType := "expected type"
		if typeErr.Type != nil {
			wantType = typeErr.Type.String()
		}
		targetField := field
		if targetField == "" {
			targetField = typeErr.Field
		}
		if targetField != "" {
			return fmt.Errorf("trace_coverage field %q: cannot unmarshal %s into type %s", targetField, typeErr.Value, wantType)
		}
		return fmt.Errorf("trace_coverage: cannot unmarshal %s into type %s", typeErr.Value, wantType)
	}
	msg := strings.TrimPrefix(err.Error(), "decode strict JSON: ")
	msg = strings.ReplaceAll(msg, "traceCoverageWire.", "trace_coverage.")
	msg = strings.ReplaceAll(msg, "traceCoverageWire", "trace_coverage")
	if field != "" {
		return fmt.Errorf("trace_coverage field %q: %s", field, msg)
	}
	return fmt.Errorf("trace_coverage: %s", msg)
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
		len(tc.Subject) > maxTraceCoverageSubjectBytes || strings.ContainsFunc(tc.Subject, unicode.IsControl) {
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
			len(action) > maxTraceCoverageActionBytes || strings.ContainsFunc(action, unicode.IsControl) {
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
