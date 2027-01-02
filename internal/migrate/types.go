// Package migrate provides passive commit-range step verification and receipt verification.
package migrate

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

// ErrInvalidOption marks a rejected option value so the CLI can exit 2 (usage) instead of 1.
var ErrInvalidOption = errors.New("invalid option")

// CheckResult records one deterministic verification gate result.
type CheckResult struct {
	Name             string                `json:"name"`
	Command          string                `json:"command,omitempty"`
	Passed           bool                  `json:"passed"`
	Outcome          model.CheckOutcome    `json:"outcome,omitempty"`
	FailureCode      model.FailureCode     `json:"failure_code,omitempty"`
	ReasonCode       model.ReasonCode      `json:"reason_code,omitempty"`
	EvidenceMethod   model.EvidenceMethod  `json:"evidence_method,omitempty"`
	Enforcement      string                `json:"enforcement,omitempty"`
	Counterexample   *model.Counterexample `json:"counterexample,omitempty"`
	Findings         []model.Finding       `json:"findings,omitempty"`
	Output           string                `json:"output,omitempty"`
	Error            string                `json:"error,omitempty"`
	rawOutput        string
	basePolicyDigest string
	headPolicyDigest string
	obligation       *receipt.ObligationEntry
	modelChanges     json.RawMessage
}

func formatFindingLocation(file string, line int) string {
	if line > 0 {
		return fmt.Sprintf("%s:%d", file, line)
	}
	return file
}

func normalizeMDLine(s string) string {
	return model.SanitizeDisplayText(s)
}

func mdCodeSpan(s string) string {
	s = normalizeMDLine(s)
	maxRun := 0
	curRun := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			curRun++
			if curRun > maxRun {
				maxRun = curRun
			}
		} else {
			curRun = 0
		}
	}
	delim := strings.Repeat("`", maxRun+1)
	needsPad := strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") ||
		(strings.HasPrefix(s, " ") && strings.HasSuffix(s, " ") && strings.Trim(s, " ") != "")
	if needsPad {
		return delim + " " + s + " " + delim
	}
	return delim + s + delim
}

func mdTableCodeSpan(s string) string {
	return mdCodeSpan(strings.ReplaceAll(normalizeMDLine(s), "|", "\\|"))
}

func compactEvidenceLine(s string, maxLen int) string {
	collapsed := model.SanitizeDisplayText(strings.Join(strings.Fields(s), " "))
	runes := []rune(collapsed)
	if len(runes) <= maxLen {
		return collapsed
	}
	return string(runes[:maxLen]) + "..."
}
