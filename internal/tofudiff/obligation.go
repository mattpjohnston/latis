package tofudiff

import (
	"fmt"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

type obligationDigestPayload struct {
	ID         string `json:"id"`
	Version    int    `json:"version"`
	Scope      string `json:"scope"`
	BaseDigest string `json:"base_digest,omitempty"`
	HeadDigest string `json:"head_digest,omitempty"`
}

type evidenceDigestPayload struct {
	ObligationDigest     string                     `json:"obligation_digest"`
	Outcome              model.CheckOutcome         `json:"outcome"`
	ReasonCode           model.ReasonCode           `json:"reason_code,omitempty"`
	Coverage             receipt.ObligationCoverage `json:"coverage"`
	Assumptions          []string                   `json:"assumptions,omitempty"`
	CounterexampleDigest string                     `json:"counterexample_digest,omitempty"`
}

func buildObligation(
	opts Options,
	baseDigest, headDigest string,
	outcome model.CheckOutcome,
	reason model.ReasonCode,
	complete bool,
	unsupported []string,
	ce *model.Counterexample,
	usedExec bool,
) receipt.ObligationEntry {
	id := strings.TrimSpace(opts.ObligationID)
	if id == "" {
		id = DefaultObligationID
	}
	method := model.MethodSymbolicContainment
	if usedExec {
		method = model.MethodWorkingDirCommand
	}

	coverage := receipt.ObligationCoverage{
		CompleteForScope: complete,
		Unsupported:      unsupported,
	}

	semanticsDigest := receipt.SHA256Digest([]byte(ObligationScope))
	obDigest, err := receipt.CanonicalDigest(obligationDigestPayload{
		ID:         id,
		Version:    1,
		Scope:      ObligationScope,
		BaseDigest: baseDigest,
		HeadDigest: headDigest,
	})
	if err != nil {
		obDigest = receipt.SHA256Digest([]byte(id + "|" + baseDigest + "|" + headDigest))
	}

	var ceDigest string
	if ce != nil {
		if d, ceErr := receipt.CanonicalDigest(ce); ceErr == nil {
			ceDigest = d
		}
	}

	assumptions := []string{"caller_supplied_rendered_plan"}

	evDigest, err := receipt.CanonicalDigest(evidenceDigestPayload{
		ObligationDigest:     obDigest,
		Outcome:              outcome,
		ReasonCode:           reason,
		Coverage:             coverage,
		Assumptions:          assumptions,
		CounterexampleDigest: ceDigest,
	})
	if err != nil {
		evDigest = receipt.SHA256Digest([]byte(obDigest + "|" + string(outcome)))
	}

	return receipt.ObligationEntry{
		ID:               id,
		Version:          1,
		ProvenanceClass:  model.ProvenanceIndependentlyVerified,
		Method:           method,
		Outcome:          outcome,
		ReasonCode:       reason,
		Scope:            ObligationScope,
		SemanticsDigest:  semanticsDigest,
		ObligationDigest: obDigest,
		Engine: receipt.ObligationEngine{
			Name:    EngineName,
			Version: strings.TrimSpace(opts.LatisVersion),
		},
		Coverage:    coverage,
		Assumptions: assumptions,
		Evidence: receipt.ObligationEvidence{
			Kind:   model.EvidenceReplayableObligation,
			Digest: evDigest,
		},
		CounterexampleDigest: ceDigest,
	}
}

// RenderText formats an OpenTofu semantic diff Result as plain decision-first terminal
// text legible within 80 columns without ANSI escape sequences.
func RenderText(res Result) string {
	var b strings.Builder

	outcomeLabel := model.SanitizeDisplayText(strings.ToUpper(string(res.Outcome)))
	if outcomeLabel == "" {
		outcomeLabel = "UNKNOWN"
	}

	switch res.Outcome {
	case model.OutcomeProven:
		fmt.Fprintf(&b, "OpenTofu plan diff: %s (0 regressions)\n", outcomeLabel)
	case model.OutcomeDisproven:
		noun := "regressions"
		if len(res.Regressions) == 1 {
			noun = "regression"
		}
		fmt.Fprintf(&b, "OpenTofu plan diff: %s (%d %s)\n", outcomeLabel, len(res.Regressions), noun)
	default:
		if res.ReasonCode != "" {
			fmt.Fprintf(&b, "OpenTofu plan diff: %s (reason=%s)\n", outcomeLabel, model.SanitizeDisplayText(string(res.ReasonCode)))
		} else {
			fmt.Fprintf(&b, "OpenTofu plan diff: %s\n", outcomeLabel)
		}
	}

	if res.File != "" {
		fmt.Fprintf(&b, "Plan: %s\n", model.SanitizeDisplayText(res.File))
	}
	if res.BaseFile != "" {
		fmt.Fprintf(&b, "Base plan: %s\n", model.SanitizeDisplayText(res.BaseFile))
	}
	if res.BaseSHA != "" {
		fmt.Fprintf(&b, "Base SHA: %s\n", model.SanitizeDisplayText(res.BaseSHA))
	}
	if res.HeadSHA != "" {
		fmt.Fprintf(&b, "Head SHA: %s\n", model.SanitizeDisplayText(res.HeadSHA))
	}
	if res.TerraformVersion != "" {
		fmt.Fprintf(&b, "Terraform/OpenTofu version: %s\n", model.SanitizeDisplayText(res.TerraformVersion))
	}
	obID := res.Obligation.ID
	if obID == "" {
		obID = DefaultObligationID
	}
	fmt.Fprintf(&b, "Obligation: %s\n", model.SanitizeDisplayText(obID))
	fmt.Fprintf(&b, "Resources checked: %d (%.1f ms)\n", res.ResourcesChecked, res.ElapsedMS)

	switch {
	case res.Obligation.Coverage.CompleteForScope:
		b.WriteString("Coverage: complete\n")
	case len(res.Unsupported) > 0:
		fmt.Fprintf(&b, "Coverage: incomplete (%d unsupported)\n", len(res.Unsupported))
		for _, u := range res.Unsupported {
			fmt.Fprintf(&b, "  - %s\n", model.SanitizeDisplayText(u))
		}
	default:
		b.WriteString("Coverage: incomplete\n")
	}

	if res.Summary != "" && res.Outcome != model.OutcomeProven {
		fmt.Fprintf(&b, "Summary: %s\n", model.SanitizeDisplayText(res.Summary))
	}
	if res.Error != "" {
		fmt.Fprintf(&b, "Error: %s\n", model.SanitizeDisplayText(res.Error))
	}

	if res.Counterexample != nil {
		b.WriteString("\nCounterexample:\n")
		fmt.Fprintf(&b, "  Summary: %s\n", model.SanitizeDisplayText(res.Counterexample.Summary))
		if res.Counterexample.BaseResult != "" {
			fmt.Fprintf(&b, "  Base: %s\n", model.SanitizeDisplayText(res.Counterexample.BaseResult))
		}
		if res.Counterexample.HeadResult != "" {
			fmt.Fprintf(&b, "  Head: %s\n", model.SanitizeDisplayText(res.Counterexample.HeadResult))
		}
	}

	if len(res.Regressions) > 0 {
		b.WriteString("\nRegressions:\n")
		for _, reg := range res.Regressions {
			fmt.Fprintf(&b, "  - %s [%s]: %s\n",
				model.SanitizeDisplayText(reg.Resource),
				model.SanitizeDisplayText(reg.Category),
				model.SanitizeDisplayText(reg.Summary))
		}
	}
	res.WriteRepairText(&b)
	return b.String()
}
