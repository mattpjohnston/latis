package smtcert

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

type proofStepRecord struct {
	head         string
	line         int
	stepID       string
	hasConcl     bool
	conclIsEmpty bool // Alethe (cl)
	conclIsFalse bool // CPC false
	depth        int
}

type proofInspection struct {
	format          Format
	stepCount       int
	formCount       int
	trustHoles      []TrustHole
	lastTopStep     *proofStepRecord
	sawAletheMarker bool
	sawCPCMarker    bool
}

func inspectProof(ctx context.Context, data []byte, requested Format) (*proofInspection, error) {
	p, err := newSexpParser(data)
	if err != nil {
		return nil, err
	}

	insp := &proofInspection{}
	var anchorStack []string
	pushDepth := 0

	for {
		form, ok, formErr := p.nextForm(ctx)
		if formErr != nil {
			return insp, formErr
		}
		if !ok {
			break
		}
		insp.formCount++
		if !form.isList || len(form.items) == 0 {
			continue
		}
		headNode := form.items[0]
		if headNode.isList || headNode.isStr {
			continue
		}
		head := strings.ToLower(unquoteIdent(headNode))

		switch head {
		case "hole", "trust", "sorry", "oracle":
			stepID := ""
			if len(form.items) >= 2 && !form.items[1].isList {
				stepID = unquoteIdent(form.items[1])
			}
			insp.trustHoles = append(insp.trustHoles, TrustHole{
				Line:   form.line,
				StepID: stepID,
				Rule:   head,
				Detail: fmt.Sprintf("forbidden %q command in proof", head),
			})
			insp.stepCount++
			continue
		case "declare-rule":
			insp.sawCPCMarker = true
			if hasKeyword(form.items[1:], ":sorry") {
				ruleName := ""
				if len(form.items) >= 2 && !form.items[1].isList {
					ruleName = unquoteIdent(form.items[1])
				}
				insp.trustHoles = append(insp.trustHoles, TrustHole{
					Line:   form.line,
					StepID: ruleName,
					Rule:   "sorry",
					Detail: fmt.Sprintf("declare-rule %q uses forbidden :sorry marker", ruleName),
				})
			}
			continue
		case "reference":
			return insp, fmt.Errorf("line %d: embedded (reference ...) command is forbidden; problem binding is supplied via --reference", form.line)
		case "declare-const", "define-const", "declare-fun", "declare-type", "define-type":
			insp.sawCPCMarker = true
			continue
		case "anchor":
			insp.sawAletheMarker = true
			anchorID, ok := keywordAtomValue(form.items[1:], ":step")
			if !ok || anchorID == "" {
				return insp, fmt.Errorf("line %d: malformed Alethe anchor (missing :step <id>)", form.line)
			}
			anchorStack = append(anchorStack, anchorID)
			continue
		case "assume-push":
			insp.sawCPCMarker = true
			if len(form.items) < 3 {
				return insp, fmt.Errorf("line %d: malformed assume-push step", form.line)
			}
			pushDepth++
			continue
		case "assume":
			if len(form.items) < 3 {
				return insp, fmt.Errorf("line %d: malformed assume step", form.line)
			}
			if isClauseForm(form.items[2]) {
				insp.sawAletheMarker = true
			}
			continue
		case "step", "step-pop":
			if len(form.items) < 3 {
				return insp, fmt.Errorf("line %d: malformed %s form", form.line, head)
			}
			if head == "step-pop" {
				insp.sawCPCMarker = true
				if pushDepth == 0 {
					return insp, fmt.Errorf("line %d: step-pop without matching assume-push", form.line)
				}
				pushDepth--
			}
			stepID := unquoteIdent(form.items[1])
			if head == "step" && len(anchorStack) > 0 && stepID != "" && stepID == anchorStack[len(anchorStack)-1] {
				anchorStack = anchorStack[:len(anchorStack)-1]
			}
			depth := len(anchorStack) + pushDepth
			insp.stepCount++

			rec := proofStepRecord{
				head:   head,
				line:   form.line,
				stepID: stepID,
				depth:  depth,
			}

			optStart := 2
			third := form.items[2]
			if !third.isList && !third.isStr && strings.HasPrefix(third.atom, ":") {
				// CPC allows omitting the conclusion before :rule.
				insp.sawCPCMarker = true
			} else {
				rec.hasConcl = true
				optStart = 3
				if isClauseForm(third) {
					insp.sawAletheMarker = true
					rec.conclIsEmpty = len(third.items) == 1
				} else {
					if third.isSymbol("false") {
						rec.conclIsFalse = true
					}
					insp.sawCPCMarker = true
				}
			}

			ruleName, hasRuleKey, ruleErr := extractRuleName(form.items[optStart:], form.line)
			if ruleErr != nil {
				return insp, ruleErr
			}
			if !hasRuleKey || strings.TrimSpace(ruleName) == "" {
				return insp, fmt.Errorf("line %d: %s step %q is missing required :rule <name>", form.line, head, stepID)
			}
			if isForbiddenRule(ruleName) {
				insp.trustHoles = append(insp.trustHoles, TrustHole{
					Line:   form.line,
					StepID: stepID,
					Rule:   ruleName,
					Detail: fmt.Sprintf("step %q uses forbidden :rule %s", stepID, ruleName),
				})
			}

			if depth == 0 {
				cp := rec
				insp.lastTopStep = &cp
			}
			continue
		}
	}

	if insp.formCount == 0 {
		return insp, errors.New("proof file contains no S-expressions")
	}
	if len(anchorStack) > 0 {
		return insp, fmt.Errorf("unclosed Alethe anchor for step %q", anchorStack[len(anchorStack)-1])
	}
	if pushDepth > 0 {
		return insp, fmt.Errorf("unclosed CPC assume-push scope (depth %d)", pushDepth)
	}

	detected, detErr := resolveProofFormat(requested, insp.sawAletheMarker, insp.sawCPCMarker)
	if detErr != nil {
		return insp, detErr
	}
	insp.format = detected
	return insp, nil
}

func resolveProofFormat(requested Format, sawAlethe, sawCPC bool) (Format, error) {
	switch requested {
	case FormatAlethe, FormatCPC:
		return requested, nil
	case FormatAuto, "":
		switch {
		case sawAlethe && !sawCPC:
			return FormatAlethe, nil
		case sawCPC && !sawAlethe:
			return FormatCPC, nil
		case sawCPC && sawAlethe:
			return "", errors.New("ambiguous SMT proof format (contains both Alethe and CPC markers; pass --format alethe|cpc)")
		default:
			return "", errors.New("could not detect SMT proof format (expected Alethe or CPC; pass --format alethe|cpc)")
		}
	default:
		return "", fmt.Errorf("invalid SMT proof format %q", requested)
	}
}

func validateProofCompletion(insp *proofInspection) error {
	if insp == nil || insp.stepCount == 0 || insp.lastTopStep == nil {
		return fmt.Errorf("%s proof contains no top-level derivation steps", inspFormat(insp))
	}
	switch insp.format {
	case FormatAlethe:
		if insp.lastTopStep.head != "step" || !insp.lastTopStep.conclIsEmpty {
			return fmt.Errorf("alethe proof final top-level step %q (line %d) does not derive the empty clause (cl)", insp.lastTopStep.stepID, insp.lastTopStep.line)
		}
	case FormatCPC:
		if !insp.lastTopStep.conclIsFalse {
			return fmt.Errorf("cpc proof final top-level step %q (line %d) does not derive false", insp.lastTopStep.stepID, insp.lastTopStep.line)
		}
	default:
		return fmt.Errorf("unsupported SMT proof format %q", insp.format)
	}
	return nil
}

func isClauseForm(n sexpNode) bool {
	return n.isList && len(n.items) >= 1 && n.items[0].isSymbol("cl")
}

func hasKeyword(items []sexpNode, kw string) bool {
	for _, item := range items {
		if !item.isList && !item.isStr && strings.EqualFold(item.atom, kw) {
			return true
		}
	}
	return false
}

func keywordAtomValue(items []sexpNode, kw string) (string, bool) {
	for i := 0; i < len(items); i++ {
		item := items[i]
		if !item.isList && !item.isStr && strings.EqualFold(item.atom, kw) {
			if i+1 >= len(items) || items[i+1].isList {
				return "", false
			}
			return unquoteIdent(items[i+1]), true
		}
	}
	return "", false
}

func extractRuleName(items []sexpNode, line int) (rule string, found bool, err error) {
	for i := 0; i < len(items); i++ {
		item := items[i]
		if item.isList || item.isStr || !strings.EqualFold(item.atom, ":rule") {
			continue
		}
		if found {
			return "", true, fmt.Errorf("line %d: duplicate :rule keyword in step", line)
		}
		if i+1 >= len(items) {
			return "", true, fmt.Errorf("line %d: :rule keyword missing rule name", line)
		}
		val := items[i+1]
		if val.isList {
			return "", true, fmt.Errorf("line %d: :rule value must be a symbol", line)
		}
		rule = strings.ToLower(unquoteIdent(val))
		found = true
		i++
	}
	return rule, found, nil
}

func isForbiddenRule(rule string) bool {
	norm := strings.ToLower(strings.TrimSpace(rule))
	switch norm {
	case "hole", "trust", "sorry", "oracle":
		return true
	}
	return strings.HasPrefix(norm, "trust_") ||
		strings.HasPrefix(norm, "trust-") ||
		strings.HasPrefix(norm, "hole_") ||
		strings.HasPrefix(norm, "hole-")
}
