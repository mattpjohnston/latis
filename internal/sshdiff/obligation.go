package sshdiff

import (
	"fmt"
	"sort"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

type obligationBuildInput struct {
	id                    string
	outcome               model.CheckOutcome
	reasonCode            model.ReasonCode
	policyDigest          string
	relPath               string
	baseSHA               string
	headSHA               string
	matchContext          string
	strictAlgorithmSubset bool
	sshdVersion           string
	completeForScope      bool
	unsupported           []string
	baseModel             *EffectiveModel
	headModel             *EffectiveModel
	counterexample        *model.Counterexample
}

type sshdObligationDigestInput struct {
	ID                    string          `json:"id"`
	Version               int             `json:"version"`
	Scope                 string          `json:"scope"`
	File                  string          `json:"file"`
	BaseSHA               string          `json:"base_sha"`
	HeadSHA               string          `json:"head_sha"`
	MatchContext          string          `json:"match_context"`
	StrictAlgorithmSubset bool            `json:"strict_algorithm_subset,omitempty"`
	BaseModel             *EffectiveModel `json:"base_model,omitempty"`
	HeadModel             *EffectiveModel `json:"head_model,omitempty"`
}

type sshdEvidenceDigestInput struct {
	ObligationDigest     string                     `json:"obligation_digest"`
	PolicyDigest         string                     `json:"policy_digest"`
	Outcome              model.CheckOutcome         `json:"outcome"`
	ReasonCode           model.ReasonCode           `json:"reason_code,omitempty"`
	Coverage             receipt.ObligationCoverage `json:"coverage"`
	Assumptions          []string                   `json:"assumptions"`
	CounterexampleDigest string                     `json:"counterexample_digest,omitempty"`
}

func buildObligation(in obligationBuildInput) receipt.ObligationEntry {
	versionAssumption := strings.TrimSpace(in.sshdVersion)
	if versionAssumption == "" {
		versionAssumption = "unavailable"
	}
	assumptions := []string{
		"sshd_match_context:" + in.matchContext,
		"sshd_version:" + versionAssumption,
	}
	sort.Strings(assumptions)

	coverage := receipt.ObligationCoverage{
		CompleteForScope: in.completeForScope,
		Unsupported:      in.unsupported,
	}

	obDigest, err := receipt.CanonicalDigest(sshdObligationDigestInput{
		ID:                    in.id,
		Version:               1,
		Scope:                 ObligationScope,
		File:                  in.relPath,
		BaseSHA:               in.baseSHA,
		HeadSHA:               in.headSHA,
		MatchContext:          in.matchContext,
		StrictAlgorithmSubset: in.strictAlgorithmSubset,
		BaseModel:             in.baseModel,
		HeadModel:             in.headModel,
	})
	if err != nil {
		obDigest = receipt.SHA256Digest([]byte(in.id + "|" + in.relPath + "|" + in.baseSHA + "|" + in.headSHA))
	}

	var ceDigest string
	if in.counterexample != nil {
		if d, ceErr := receipt.CanonicalDigest(in.counterexample); ceErr == nil {
			ceDigest = d
		}
	}

	evDigest, err := receipt.CanonicalDigest(sshdEvidenceDigestInput{
		ObligationDigest:     obDigest,
		PolicyDigest:         in.policyDigest,
		Outcome:              in.outcome,
		ReasonCode:           in.reasonCode,
		Coverage:             coverage,
		Assumptions:          assumptions,
		CounterexampleDigest: ceDigest,
	})
	if err != nil {
		evDigest = receipt.SHA256Digest([]byte(obDigest + "|" + string(in.outcome)))
	}

	return receipt.ObligationEntry{
		ID:               in.id,
		Version:          1,
		ProvenanceClass:  model.ProvenanceIndependentlyVerified,
		Method:           model.MethodWorkingDirCommand,
		Outcome:          in.outcome,
		ReasonCode:       in.reasonCode,
		Scope:            ObligationScope,
		PolicyDigest:     in.policyDigest,
		SemanticsDigest:  receipt.SHA256Digest([]byte(ObligationScope)),
		ObligationDigest: obDigest,
		Engine: receipt.ObligationEngine{
			Name:    "latis-sshd-diff",
			Version: strings.TrimSpace(in.sshdVersion),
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

// RenderText formats an sshd semantic diff Result as plain decision-first terminal text
// legible within 80 columns without ANSI escape sequences or column-alignment dependencies.
func RenderText(res Result) string {
	var b strings.Builder

	outcomeLabel := model.SanitizeDisplayText(strings.ToUpper(string(res.Outcome)))
	if outcomeLabel == "" {
		outcomeLabel = "UNKNOWN"
	}

	switch res.Outcome {
	case model.OutcomeProven:
		fmt.Fprintf(&b, "SSHD semantic diff: %s (0 regressions)\n", outcomeLabel)
	case model.OutcomeDisproven:
		noun := "regressions"
		if len(res.Regressions) == 1 {
			noun = "regression"
		}
		fmt.Fprintf(&b, "SSHD semantic diff: %s (%d %s)\n", outcomeLabel, len(res.Regressions), noun)
	case model.OutcomePassed, model.OutcomeFailed, model.OutcomeUnknown, model.OutcomeError:
		if res.ReasonCode != "" {
			fmt.Fprintf(&b, "SSHD semantic diff: %s (reason=%s)\n", outcomeLabel, model.SanitizeDisplayText(string(res.ReasonCode)))
		} else {
			fmt.Fprintf(&b, "SSHD semantic diff: %s\n", outcomeLabel)
		}
	default:
		fmt.Fprintf(&b, "SSHD semantic diff: %s\n", outcomeLabel)
	}

	if res.File != "" {
		fmt.Fprintf(&b, "File: %s\n", model.SanitizeDisplayText(res.File))
	}
	if res.BaseSHA != "" {
		fmt.Fprintf(&b, "Base SHA: %s\n", model.SanitizeDisplayText(res.BaseSHA))
	}
	if res.HeadSHA != "" {
		fmt.Fprintf(&b, "Head SHA: %s\n", model.SanitizeDisplayText(res.HeadSHA))
	}
	if res.Policy != "" {
		mode := "policy-aware"
		if res.StrictAlgorithmSubset {
			mode = "strict-subset"
		}
		fmt.Fprintf(&b, "Policy: %s (%s)\n", model.SanitizeDisplayText(res.Policy), mode)
	}
	obID := res.Obligation.ID
	if obID == "" {
		obID = DefaultObligationID
	}
	prov := res.Obligation.ProvenanceClass
	if prov == "" {
		prov = model.ProvenanceIndependentlyVerified
	}
	method := res.Obligation.Method
	if method == "" {
		method = model.MethodWorkingDirCommand
	}
	fmt.Fprintf(&b, "Obligation: %s\n", model.SanitizeDisplayText(obID))
	fmt.Fprintf(&b, "Provenance: %s (%s)\n", model.SanitizeDisplayText(string(prov)), model.SanitizeDisplayText(string(method)))
	if res.MatchContext != "" {
		fmt.Fprintf(&b, "Match context: %s\n", model.SanitizeDisplayText(res.MatchContext))
	}
	if res.SSHDVersion != "" {
		fmt.Fprintf(&b, "SSHD version: %s\n", model.SanitizeDisplayText(res.SSHDVersion))
	}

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

	fmt.Fprintf(&b, "Timing: render_base_ms=%.1f render_head_ms=%.1f compare_ms=%.1f total=%.1fms\n",
		res.RenderBaseMS, res.RenderHeadMS, res.CompareMS, res.ElapsedMS)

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
				model.SanitizeDisplayText(reg.Directive),
				model.SanitizeDisplayText(reg.Kind),
				model.SanitizeDisplayText(reg.Summary))
		}
	}

	if len(res.AuthorizedAdditions) > 0 {
		b.WriteString("\nAuthorized additions:\n")
		for _, add := range res.AuthorizedAdditions {
			algs := make([]string, len(add.Algorithms))
			for i, alg := range add.Algorithms {
				algs[i] = model.SanitizeDisplayText(alg)
			}
			fmt.Fprintf(&b, "  - %s: %s\n", model.SanitizeDisplayText(add.Directive), strings.Join(algs, ","))
		}
	}

	res.WriteRepairText(&b)
	return b.String()
}
