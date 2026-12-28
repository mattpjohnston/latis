package smtcert

import (
	"fmt"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

type obligationDigestPayload struct {
	ID            string `json:"id"`
	Scope         string `json:"scope"`
	Format        Format `json:"format,omitempty"`
	ProblemSHA256 string `json:"problem_sha256"`
}

type evidenceDigestPayload struct {
	ObligationDigest     string             `json:"obligation_digest"`
	ProblemSHA256        string             `json:"problem_sha256"`
	ProofSHA256          string             `json:"proof_sha256"`
	BaseProblemSHA       string             `json:"base_problem_sha256,omitempty"`
	Format               Format             `json:"format,omitempty"`
	Engine               string             `json:"engine"`
	EngineVersion        string             `json:"engine_version,omitempty"`
	Outcome              model.CheckOutcome `json:"outcome"`
	CounterexampleDigest string             `json:"counterexample_digest,omitempty"`
}

func buildObligation(
	opts VerifyOptions,
	problemSHA256 string,
	proofSHA256 string,
	baseProblemSHA string,
	format Format,
	engineName string,
	engineVersion string,
	outcome model.CheckOutcome,
	reason model.ReasonCode,
	ce *model.Counterexample,
	unsupported []string,
) receipt.ObligationEntry {
	id := strings.TrimSpace(opts.ObligationID)
	if id == "" {
		id = DefaultObligationID
	}

	var ceDigest string
	if ce != nil {
		if d, err := receipt.CanonicalDigest(ce); err == nil {
			ceDigest = d
		}
	}

	semanticsDigest := receipt.SHA256Digest([]byte(ScopeID))
	obligationDigest, _ := receipt.CanonicalDigest(obligationDigestPayload{
		ID:            id,
		Scope:         ScopeID,
		Format:        format,
		ProblemSHA256: problemSHA256,
	})
	evidenceDigest, _ := receipt.CanonicalDigest(evidenceDigestPayload{
		ObligationDigest:     obligationDigest,
		ProblemSHA256:        problemSHA256,
		ProofSHA256:          proofSHA256,
		BaseProblemSHA:       baseProblemSHA,
		Format:               format,
		Engine:               engineName,
		EngineVersion:        engineVersion,
		Outcome:              outcome,
		CounterexampleDigest: ceDigest,
	})

	evidenceKind := model.EvidenceReplayableObligation
	if outcome == model.OutcomeProven {
		evidenceKind = model.EvidenceCheckedProofCertificate
	}

	ver := strings.TrimSpace(engineVersion)
	if ver == "" && engineName == StaticEngineName {
		ver = strings.TrimSpace(opts.LatisVersion)
	}

	return receipt.ObligationEntry{
		ID:               id,
		ProvenanceClass:  model.ProvenanceIndependentlyVerified,
		Method:           model.MethodSATSMT,
		Outcome:          outcome,
		ReasonCode:       reason,
		Scope:            ScopeID,
		SemanticsDigest:  semanticsDigest,
		ObligationDigest: obligationDigest,
		Engine: receipt.ObligationEngine{
			Name:    engineName,
			Version: ver,
		},
		Coverage: receipt.ObligationCoverage{
			CompleteForScope: outcome == model.OutcomeProven,
			Unsupported:      unsupported,
		},
		Evidence: receipt.ObligationEvidence{
			Kind:   evidenceKind,
			Digest: evidenceDigest,
		},
		CounterexampleDigest: ceDigest,
	}
}

func buildDriftCounterexample(problemPath string, base, head *parsedProblem, drift []DriftViolation) *model.Counterexample {
	first := drift[0]
	headResult := first.HeadAssert
	if headResult == "" {
		headResult = "<deleted>"
	}
	input := map[string]any{
		"base_assert_count": len(base.asserts),
		"head_assert_count": len(head.asserts),
		"missing_assert":    first.BaseAssert,
	}
	if strings.TrimSpace(problemPath) != "" {
		input["problem_path"] = problemPath
	}
	return &model.Counterexample{
		ObligationID:            AntiDriftObligationID,
		Summary:                 fmt.Sprintf("SMT-LIB2 spec anti-drift violated: %s", first.Detail),
		Input:                   input,
		BaseResult:              first.BaseAssert,
		HeadResult:              headResult,
		ReproducibleInEvaluator: true,
	}
}
