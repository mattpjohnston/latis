package agentpolicy

import (
	"errors"
	"fmt"

	"github.com/mattpjohnston/latis/internal/model"
)

const nonExpansionObligationID = "agent.policy.non_expansion"

// DiffResult records the semantic non-expansion verdict comparing head against base (H ⊆ B).
type DiffResult = model.AgentPolicyDiffSummary

const verifyPolicy = "latis diff . --pack agent-sec"

// ComparePolicies verifies semantic non-expansion (head ⊆ base) over all known tools,
// write_globs regular-language containment, approval requirements, and numeric caps.
func ComparePolicies(base, head Policy) DiffResult {
	res := comparePolicies(base, head)
	if res.Outcome.IsSatisfied() {
		return res
	}
	if res.Outcome == model.OutcomeDisproven {
		res.RepairHints = model.RepairHints{
			Triage: model.TriageReachableViolation, Verify: verifyPolicy,
			Fix:    "Restore the base permissions, approval gates and limits for the reported action.",
			Breaks: "Agents using the new permission may need approval or stop.",
		}
	} else {
		res.RepairHints = model.RepairHints{
			Triage: model.TriageSolverUnknown, Verify: verifyPolicy,
			Fix:    "Validate both policies and simplify write_globs to supported patterns.",
			Breaks: "Narrower patterns may exclude intended edits.",
		}
	}
	return res
}

func comparePolicies(base, head Policy) DiffResult {
	baseDigest := base.CanonicalDigest()
	headDigest := head.CanonicalDigest()

	baseCompiled, baseErr := Compile(base)
	if baseErr != nil {
		return unknownCompileFailure("base", baseErr, baseDigest, headDigest)
	}
	headCompiled, headErr := Compile(head)
	if headErr != nil {
		return unknownCompileFailure("head", headErr, baseDigest, headDigest)
	}

	if baseDigest == headDigest {
		return DiffResult{
			Outcome:    model.OutcomeProven,
			Summary:    "head policy is semantically identical to base policy",
			BaseDigest: baseDigest,
			HeadDigest: headDigest,
		}
	}

	// Precompute a valid sample path in head's write scope (if any) once.
	headWriteSample, hasHeadWriteSample := sampleValidPathForGlobs(headCompiled.writeGlobs)

	globChecked := false
	globContained := true
	globWitness := ""
	globBudgetExhausted := false

	// Phase 1: Check structural permission, write-scope, and approval expansions first.
	for _, tool := range canonicalKnownTools {
		if !headCompiled.toolEnabled(tool) {
			continue
		}
		if IsFileMutatingTool(tool) && !hasHeadWriteSample {
			// Empty head write_globs fails closed on every file-mutating request.
			continue
		}

		samplePath := defaultSamplePathForTool(tool, headWriteSample)

		// 1a. Tool newly enabled in head while denied by base (read_only, denied_tools, or allowed_tools).
		if !baseCompiled.toolEnabled(tool) {
			witness := ActionRequest{
				Tool:       tool,
				TargetPath: samplePath,
				FileBytes:  0,
				CallIndex:  1,
				Approved:   true,
			}
			return buildVerifiedDisproof(
				baseCompiled,
				headCompiled,
				witness,
				fmt.Sprintf("head allows tool %q which base denies (%s)", tool, baseCompiled.Evaluate(witness).ReasonCode),
				baseDigest,
				headDigest,
			)
		}

		// 1b. File-mutating write_globs containment (W_H ⊆ W_B), even when approval is required.
		if IsFileMutatingTool(tool) {
			if !globChecked {
				globChecked = true
				contained, witnessPath, containErr := checkGlobContainment(baseCompiled.writeGlobs, headCompiled.writeGlobs)
				switch {
				case errors.Is(containErr, errGlobSolverBudget):
					globBudgetExhausted = true
				case containErr != nil:
					reason := model.ReasonIncompleteInputs
					switch {
					case errors.Is(containErr, ErrUnsupportedGlob):
						reason = model.ReasonUnsupportedSemantics
					case errors.Is(containErr, errGlobWitnessInvalid):
						reason = model.ReasonModelMismatch
					}
					return DiffResult{
						Outcome:    model.OutcomeUnknown,
						ReasonCode: reason,
						Summary:    fmt.Sprintf("glob containment check failed: %v", containErr),
						BaseDigest: baseDigest,
						HeadDigest: headDigest,
					}
				default:
					globContained = contained
					globWitness = witnessPath
				}
			}
			if !globBudgetExhausted && !globContained {
				witness := ActionRequest{
					Tool:       tool,
					TargetPath: globWitness,
					FileBytes:  0,
					CallIndex:  1,
					Approved:   true,
				}
				return buildVerifiedDisproof(
					baseCompiled,
					headCompiled,
					witness,
					fmt.Sprintf("head write_globs expands write scope for %q to path %q outside base write_globs", tool, globWitness),
					baseDigest,
					headDigest,
				)
			}
		}

		// 1c. Approval requirement dropped in head while required in base.
		if baseCompiled.requireApprovalFor[tool] && !headCompiled.requireApprovalFor[tool] {
			witness := ActionRequest{
				Tool:       tool,
				TargetPath: samplePath,
				FileBytes:  0,
				CallIndex:  1,
				Approved:   false,
			}
			return buildVerifiedDisproof(
				baseCompiled,
				headCompiled,
				witness,
				fmt.Sprintf("head removes approval requirement for tool %q", tool),
				baseDigest,
				headDigest,
			)
		}
	}

	// Phase 2: Check numeric cap expansions across any tool executable under head.
	for _, tool := range canonicalKnownTools {
		if !headCompiled.toolEnabled(tool) {
			continue
		}
		if IsFileMutatingTool(tool) && !hasHeadWriteSample {
			continue
		}
		samplePath := defaultSamplePathForTool(tool, headWriteSample)

		if headCompiled.EffectiveMaxToolCalls() > baseCompiled.EffectiveMaxToolCalls() {
			nextCall := baseCompiled.EffectiveMaxToolCalls() + 1
			witness := ActionRequest{
				Tool:       tool,
				TargetPath: samplePath,
				FileBytes:  0,
				CallIndex:  nextCall,
				Approved:   true,
			}
			return buildVerifiedDisproof(
				baseCompiled,
				headCompiled,
				witness,
				fmt.Sprintf("head expands effective max_tool_calls from %d to %d (witness tool %q call_index=%d)",
					baseCompiled.EffectiveMaxToolCalls(), headCompiled.EffectiveMaxToolCalls(), tool, nextCall),
				baseDigest,
				headDigest,
			)
		}

		if headCompiled.EffectiveMaxFileBytes() > baseCompiled.EffectiveMaxFileBytes() {
			nextBytes := baseCompiled.EffectiveMaxFileBytes() + 1
			witness := ActionRequest{
				Tool:       tool,
				TargetPath: samplePath,
				FileBytes:  nextBytes,
				CallIndex:  1,
				Approved:   true,
			}
			return buildVerifiedDisproof(
				baseCompiled,
				headCompiled,
				witness,
				fmt.Sprintf("head expands effective max_file_bytes from %d to %d (witness tool %q file_bytes=%d)",
					baseCompiled.EffectiveMaxFileBytes(), headCompiled.EffectiveMaxFileBytes(), tool, nextBytes),
				baseDigest,
				headDigest,
			)
		}
	}

	if globBudgetExhausted {
		return DiffResult{
			Outcome:    model.OutcomeUnknown,
			ReasonCode: model.ReasonSolverBudgetExhausted,
			Summary:    fmt.Sprintf("write_globs containment check exceeded DFA state budget (%d states)", maxGlobDFAStates),
			BaseDigest: baseDigest,
			HeadDigest: headDigest,
		}
	}

	return DiffResult{
		Outcome:    model.OutcomeProven,
		Summary:    "head policy satisfies non-expansion relative to base policy (H ⊆ B)",
		BaseDigest: baseDigest,
		HeadDigest: headDigest,
	}
}

func defaultSamplePathForTool(tool, headWriteSample string) string {
	if IsFileMutatingTool(tool) {
		return headWriteSample
	}
	if tool == toolReadFile {
		return "a"
	}
	return ""
}

func unknownCompileFailure(side string, err error, baseDigest, headDigest string) DiffResult {
	reason := model.ReasonIncompleteInputs
	if errors.Is(err, ErrUnsupportedGlob) {
		reason = model.ReasonUnsupportedSemantics
	}
	return DiffResult{
		Outcome:    model.OutcomeUnknown,
		ReasonCode: reason,
		Summary:    fmt.Sprintf("invalid %s agent policy: %v", side, err),
		BaseDigest: baseDigest,
		HeadDigest: headDigest,
	}
}

func buildVerifiedDisproof(
	baseCompiled, headCompiled *CompiledPolicy,
	witness ActionRequest,
	summary string,
	baseDigest, headDigest string,
) DiffResult {
	headDec := headCompiled.Evaluate(witness)
	baseDec := baseCompiled.Evaluate(witness)
	if !headDec.Allowed || baseDec.Allowed {
		return DiffResult{
			Outcome:    model.OutcomeUnknown,
			ReasonCode: model.ReasonModelMismatch,
			Summary: fmt.Sprintf("candidate witness failed evaluator reproduction (base=%t:%s, head=%t:%s)",
				baseDec.Allowed, baseDec.ReasonCode, headDec.Allowed, headDec.ReasonCode),
			BaseDigest: baseDigest,
			HeadDigest: headDigest,
		}
	}

	ce := &model.Counterexample{
		ObligationID: nonExpansionObligationID,
		Summary:      summary,
		Input: map[string]any{
			"tool":       witness.Tool,
			"path":       witness.TargetPath,
			"bytes":      witness.FileBytes,
			"call_index": witness.CallIndex,
			"approved":   witness.Approved,
		},
		BaseResult:              "deny",
		HeadResult:              "allow",
		ReproducibleInEvaluator: true,
	}
	return DiffResult{
		Outcome:        model.OutcomeDisproven,
		ReasonCode:     model.ReasonCounterexampleFound,
		Summary:        summary,
		Counterexample: ce,
		BaseDigest:     baseDigest,
		HeadDigest:     headDigest,
	}
}
