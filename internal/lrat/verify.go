package lrat

import (
	"bytes"
	"context"
	"errors"
	"fmt"
)

const ctxCheckIntervalMask = 1023

func checkContext(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", errBudgetExceeded, err)
	}
	return nil
}

type verifyStats struct {
	stepsChecked         int
	addedClauses         int
	deletedClauses       int
	derivedEmptyClauseID int
}

type verifierState struct {
	numVars              int
	maxClauseID          int
	active               map[int]cnfClause
	clausesByLit         map[int]map[int]struct{}
	assign               []int8
	trail                []int
	derivedEmptyClauseID int
}

func verifyProof(ctx context.Context, cnf *cnfFormula, proofBytes []byte, maxSteps int) (verifyStats, error) {
	if ctxErr := checkContext(ctx); ctxErr != nil {
		return verifyStats{}, ctxErr
	}
	if len(proofBytes) > MaxProofBytes {
		return verifyStats{}, fmt.Errorf("%w: LRAT proof exceeds max size of %d bytes", errBudgetExceeded, MaxProofBytes)
	}
	if asciiErr := validateStrictASCII(proofBytes, "LRAT proof"); asciiErr != nil {
		return verifyStats{}, asciiErr
	}

	st := &verifierState{
		numVars:     cnf.numVars,
		maxClauseID: len(cnf.clauses),
		active:      make(map[int]cnfClause, len(cnf.clauses)),
		assign:      make([]int8, min(cnf.numVars+1, 4096)),
	}
	for i, cl := range cnf.clauses {
		if i&ctxCheckIntervalMask == 0 {
			if ctxErr := checkContext(ctx); ctxErr != nil {
				return verifyStats{}, ctxErr
			}
		}
		st.active[i+1] = cl
	}

	var stats verifyStats
	rest := proofBytes
	lineNo := 0
	for len(rest) > 0 {
		if ctxErr := checkContext(ctx); ctxErr != nil {
			return stats, ctxErr
		}
		lineNo++
		var line []byte
		if nl := bytes.IndexByte(rest, '\n'); nl >= 0 {
			line = rest[:nl]
			rest = rest[nl+1:]
		} else {
			line = rest
			rest = nil
		}

		step, isStep, parseErr := parseLRATLine(line, lineNo, cnf.numVars)
		if parseErr != nil {
			return stats, parseErr
		}
		if !isStep {
			continue
		}

		if stats.stepsChecked >= maxSteps {
			return stats, fmt.Errorf("%w: LRAT proof exceeds step limit %d", errBudgetExceeded, maxSteps)
		}

		switch step.kind {
		case stepDelete:
			for i, delID := range step.deletions {
				if i&ctxCheckIntervalMask == 0 {
					if ctxErr := checkContext(ctx); ctxErr != nil {
						return stats, ctxErr
					}
				}
				if delErr := st.deleteClause(delID); delErr != nil {
					return stats, fmt.Errorf("LRAT line %d (step %d): %w", lineNo, step.id, delErr)
				}
				stats.deletedClauses++
			}
		case stepAdd:
			if addErr := st.verifyAddition(ctx, step); addErr != nil {
				if errors.Is(addErr, errBudgetExceeded) {
					return stats, addErr
				}
				return stats, fmt.Errorf("LRAT line %d (clause %d): %w", lineNo, step.id, addErr)
			}
			stats.addedClauses++
			if len(step.lits) == 0 && st.derivedEmptyClauseID == 0 {
				st.derivedEmptyClauseID = step.id
			}
		}
		stats.stepsChecked++
	}

	if st.derivedEmptyClauseID > 0 {
		stats.derivedEmptyClauseID = st.derivedEmptyClauseID
		return stats, nil
	}
	if cnf.inputEmptyClauseID > 0 {
		stats.derivedEmptyClauseID = cnf.inputEmptyClauseID
		return stats, nil
	}
	return stats, fmt.Errorf("LRAT proof did not derive the empty clause")
}

func (s *verifierState) evalLit(lit int) int8 {
	if lit > 0 {
		if lit >= len(s.assign) {
			return 0
		}
		return s.assign[lit]
	}
	v := -lit
	if v >= len(s.assign) {
		return 0
	}
	return -s.assign[v]
}

func (s *verifierState) ensureAssignCapacity(v int) {
	if v < len(s.assign) {
		return
	}
	newLen := max(len(s.assign)*2, v+1)
	if newLen > s.numVars+1 {
		newLen = s.numVars + 1
	}
	grown := make([]int8, newLen)
	copy(grown, s.assign)
	s.assign = grown
}

func (s *verifierState) assignLit(lit int) {
	if lit > 0 {
		s.ensureAssignCapacity(lit)
		s.assign[lit] = 1
		s.trail = append(s.trail, lit)
		return
	}
	v := -lit
	s.ensureAssignCapacity(v)
	s.assign[v] = -1
	s.trail = append(s.trail, v)
}

func (s *verifierState) unwind(mark int) {
	for len(s.trail) > mark {
		v := s.trail[len(s.trail)-1]
		s.trail = s.trail[:len(s.trail)-1]
		s.assign[v] = 0
	}
}

func (s *verifierState) ensureLitIndex(ctx context.Context) error {
	if s.clausesByLit != nil {
		return nil
	}
	s.clausesByLit = make(map[int]map[int]struct{})
	indexed := 0
	for id, cl := range s.active {
		if indexed&ctxCheckIntervalMask == 0 {
			if ctxErr := checkContext(ctx); ctxErr != nil {
				s.clausesByLit = nil
				return ctxErr
			}
		}
		indexed++
		if cl.tautology {
			continue
		}
		for _, lit := range cl.lits {
			bucket := s.clausesByLit[lit]
			if bucket == nil {
				bucket = make(map[int]struct{})
				s.clausesByLit[lit] = bucket
			}
			bucket[id] = struct{}{}
		}
	}
	return nil
}

func (s *verifierState) addClause(id int, lits []int) {
	cl := cnfClause{lits: lits}
	s.active[id] = cl
	s.maxClauseID = id
	if s.clausesByLit != nil {
		for _, lit := range lits {
			bucket := s.clausesByLit[lit]
			if bucket == nil {
				bucket = make(map[int]struct{})
				s.clausesByLit[lit] = bucket
			}
			bucket[id] = struct{}{}
		}
	}
}

func (s *verifierState) deleteClause(id int) error {
	cl, exists := s.active[id]
	if !exists {
		return fmt.Errorf("cannot delete missing or already-deleted clause %d", id)
	}
	delete(s.active, id)
	if s.clausesByLit != nil && !cl.tautology {
		for _, lit := range cl.lits {
			bucket := s.clausesByLit[lit]
			if bucket == nil {
				continue
			}
			delete(bucket, id)
			if len(bucket) == 0 {
				delete(s.clausesByLit, lit)
			}
		}
	}
	return nil
}

func (s *verifierState) verifyAddition(ctx context.Context, step lratStep) error {
	if step.id <= s.maxClauseID {
		return fmt.Errorf("clause ID %d is not strictly greater than max clause ID %d", step.id, s.maxClauseID)
	}
	if step.id > MaxClauseID {
		return fmt.Errorf("clause ID %d exceeds max clause ID %d", step.id, MaxClauseID)
	}

	firstNegIdx := -1
	for i, h := range step.hints {
		if h < 0 {
			firstNegIdx = i
			break
		}
	}

	if firstNegIdx >= 0 {
		if len(step.lits) == 0 {
			return fmt.Errorf("empty clause cannot use RAT negative hints")
		}
		if ratErr := s.verifyRAT(ctx, step.lits, step.hints, firstNegIdx); ratErr != nil {
			return ratErr
		}
		s.addClause(step.id, step.lits)
		return nil
	}

	if len(step.hints) == 0 {
		if len(step.lits) == 0 {
			return fmt.Errorf("empty clause requires at least one RUP hint")
		}
		if blockedErr := s.verifyBlockedClause(ctx, step.lits); blockedErr != nil {
			return blockedErr
		}
		s.addClause(step.id, step.lits)
		return nil
	}

	if rupErr := s.verifyRUP(ctx, step.lits, step.hints); rupErr != nil {
		return rupErr
	}
	s.addClause(step.id, step.lits)
	return nil
}

type hintEvalOutcome uint8

const (
	hintConflict hintEvalOutcome = iota
	hintUnit
	hintSatisfied
	hintNonUnit
)

func (s *verifierState) evalHintClause(id int) (hintEvalOutcome, int, int, error) {
	cl, exists := s.active[id]
	if !exists {
		return 0, 0, 0, fmt.Errorf("hint clause %d does not exist or was deleted", id)
	}
	if cl.tautology {
		return 0, 0, 0, fmt.Errorf("hint clause %d is tautological", id)
	}

	unassigned := 0
	unitLit := 0
	for _, lit := range cl.lits {
		switch s.evalLit(lit) {
		case 1:
			return hintSatisfied, 0, 0, nil
		case 0:
			unassigned++
			unitLit = lit
		}
	}
	switch unassigned {
	case 0:
		return hintConflict, 0, 0, nil
	case 1:
		return hintUnit, unitLit, 1, nil
	default:
		return hintNonUnit, 0, unassigned, nil
	}
}

func (s *verifierState) verifyRUP(ctx context.Context, lits []int, hints []int) error {
	mark := len(s.trail)
	defer s.unwind(mark)

	for _, lit := range lits {
		if s.evalLit(-lit) == 0 {
			s.assignLit(-lit)
		}
	}

	for i, h := range hints {
		if i&ctxCheckIntervalMask == 0 {
			if ctxErr := checkContext(ctx); ctxErr != nil {
				return ctxErr
			}
		}
		outcome, unitLit, unassigned, evalErr := s.evalHintClause(h)
		if evalErr != nil {
			return evalErr
		}
		switch outcome {
		case hintConflict:
			if i != len(hints)-1 {
				return fmt.Errorf("unexpected trailing hints after conflict at hint %d", h)
			}
			return nil
		case hintUnit:
			s.assignLit(unitLit)
		case hintSatisfied:
			return fmt.Errorf("RUP hint clause %d is already satisfied", h)
		case hintNonUnit:
			return fmt.Errorf("RUP hint clause %d has %d unassigned literals", h, unassigned)
		}
	}
	return fmt.Errorf("RUP hints did not derive a conflict")
}

// verifyBlockedClause checks a zero-hint RAT step (e.g. pure-literal or blocked-clause
// addition) on pivot lits[0]: every active non-tautological clause containing -pivot
// must have a tautological resolvent with lits.
func (s *verifierState) verifyBlockedClause(ctx context.Context, lits []int) error {
	mark := len(s.trail)
	defer s.unwind(mark)

	for _, lit := range lits {
		if s.evalLit(-lit) == 0 {
			s.assignLit(-lit)
		}
	}

	negPivot := -lits[0]
	if idxErr := s.ensureLitIndex(ctx); idxErr != nil {
		return idxErr
	}
	minUncovered := 0
	checked := 0
	for id := range s.clausesByLit[negPivot] {
		if checked&ctxCheckIntervalMask == 0 {
			if ctxErr := checkContext(ctx); ctxErr != nil {
				return ctxErr
			}
		}
		checked++
		cl := s.active[id]
		if !s.clauseSatisfiedExcluding(cl.lits, negPivot) {
			if minUncovered == 0 || id < minUncovered {
				minUncovered = id
			}
		}
	}
	if minUncovered != 0 {
		return fmt.Errorf("step has no hints and active clause %d containing %d is not tautologically resolved", minUncovered, negPivot)
	}
	return nil
}

func (s *verifierState) verifyRAT(ctx context.Context, lits []int, hints []int, firstNegIdx int) error {
	baseMark := len(s.trail)
	defer s.unwind(baseMark)

	for _, lit := range lits {
		if s.evalLit(-lit) == 0 {
			s.assignLit(-lit)
		}
	}

	// Propagate any positive RUP prefix hints before the first negative hint.
	for i := range firstNegIdx {
		if i&ctxCheckIntervalMask == 0 {
			if ctxErr := checkContext(ctx); ctxErr != nil {
				return ctxErr
			}
		}
		h := hints[i]
		outcome, unitLit, unassigned, evalErr := s.evalHintClause(h)
		if evalErr != nil {
			return evalErr
		}
		switch outcome {
		case hintConflict:
			return fmt.Errorf("RAT prefix hint %d already reached conflict before negative hints", h)
		case hintUnit:
			s.assignLit(unitLit)
		case hintSatisfied:
			return fmt.Errorf("RAT prefix hint clause %d is already satisfied", h)
		case hintNonUnit:
			return fmt.Errorf("RAT prefix hint clause %d has %d unassigned literals", h, unassigned)
		}
	}

	afterPrefixMark := len(s.trail)
	negPivot := -lits[0]
	seenRat := make(map[int]struct{})

	idx := firstNegIdx
	branches := 0
	for idx < len(hints) {
		if branches&ctxCheckIntervalMask == 0 {
			if ctxErr := checkContext(ctx); ctxErr != nil {
				return ctxErr
			}
		}
		branches++
		ratID := -hints[idx]
		idx++

		branchStart := idx
		for idx < len(hints) && hints[idx] > 0 {
			idx++
		}
		branchHints := hints[branchStart:idx]

		if _, dup := seenRat[ratID]; dup {
			return fmt.Errorf("duplicate RAT negative hint -%d", ratID)
		}
		seenRat[ratID] = struct{}{}

		if branchErr := s.verifyRATBranch(ctx, ratID, negPivot, branchHints, afterPrefixMark); branchErr != nil {
			return branchErr
		}
	}

	// Every active non-tautological clause containing -pivot must either have been
	// verified via a -r branch or be satisfied on the base trail excluding -pivot
	// (which covers tautological resolvents and base-trail subsumption).
	if idxErr := s.ensureLitIndex(ctx); idxErr != nil {
		return idxErr
	}
	minUncovered := 0
	checked := 0
	for id := range s.clausesByLit[negPivot] {
		if checked&ctxCheckIntervalMask == 0 {
			if ctxErr := checkContext(ctx); ctxErr != nil {
				return ctxErr
			}
		}
		checked++
		if _, covered := seenRat[id]; covered {
			continue
		}
		cl := s.active[id]
		if !s.clauseSatisfiedExcluding(cl.lits, negPivot) {
			if minUncovered == 0 || id < minUncovered {
				minUncovered = id
			}
		}
	}
	if minUncovered != 0 {
		return fmt.Errorf("RAT step omits required active clause %d containing %d", minUncovered, negPivot)
	}
	return nil
}

func (s *verifierState) verifyRATBranch(ctx context.Context, ratID, negPivot int, branchHints []int, afterPrefixMark int) error {
	defer s.unwind(afterPrefixMark)

	cl, exists := s.active[ratID]
	if !exists {
		return fmt.Errorf("RAT hint clause %d does not exist or was deleted", ratID)
	}
	if !clauseContainsLit(cl.lits, negPivot) {
		return fmt.Errorf("RAT hint clause %d does not contain negated pivot %d", ratID, negPivot)
	}
	if cl.tautology {
		if len(branchHints) > 0 {
			return fmt.Errorf("RAT branch -%d for tautological clause has unexpected branch hints", ratID)
		}
		return nil
	}

	branchConflict := false
	for _, lit := range cl.lits {
		if lit == negPivot {
			continue
		}
		switch s.evalLit(lit) {
		case 1:
			branchConflict = true
		case 0:
			s.assignLit(-lit)
		}
		if branchConflict {
			break
		}
	}

	if branchConflict {
		if len(branchHints) > 0 {
			return fmt.Errorf("RAT branch -%d already conflicted on tautological/base-satisfied resolvent with unexpected hints", ratID)
		}
		return nil
	}
	if len(branchHints) == 0 {
		return fmt.Errorf("RAT branch -%d has no hints and did not derive conflict", ratID)
	}

	for j, bh := range branchHints {
		if j&ctxCheckIntervalMask == 0 {
			if ctxErr := checkContext(ctx); ctxErr != nil {
				return ctxErr
			}
		}
		outcome, unitLit, unassigned, evalErr := s.evalHintClause(bh)
		if evalErr != nil {
			return fmt.Errorf("RAT branch -%d: %w", ratID, evalErr)
		}
		switch outcome {
		case hintConflict:
			if j != len(branchHints)-1 {
				return fmt.Errorf("RAT branch -%d: unexpected trailing hints after conflict at hint %d", ratID, bh)
			}
			return nil
		case hintUnit:
			s.assignLit(unitLit)
		case hintSatisfied:
			return fmt.Errorf("RAT branch -%d: hint clause %d is already satisfied", ratID, bh)
		case hintNonUnit:
			return fmt.Errorf("RAT branch -%d: hint clause %d has %d unassigned literals", ratID, bh, unassigned)
		}
	}
	return fmt.Errorf("RAT branch -%d did not derive a conflict", ratID)
}

func (s *verifierState) clauseSatisfiedExcluding(lits []int, excludeLit int) bool {
	for _, lit := range lits {
		if lit == excludeLit {
			continue
		}
		if s.evalLit(lit) == 1 {
			return true
		}
	}
	return false
}

func clauseContainsLit(lits []int, target int) bool {
	for _, lit := range lits {
		if lit == target {
			return true
		}
	}
	return false
}
