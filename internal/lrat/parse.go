package lrat

import (
	"bytes"
	"context"
	"fmt"
	"math"
)

type cnfClause struct {
	lits      []int
	tautology bool
}

type cnfFormula struct {
	numVars            int
	clauses            []cnfClause
	inputEmptyClauseID int
}

type lratStepKind uint8

const (
	stepAdd lratStepKind = iota
	stepDelete
)

type lratStep struct {
	kind      lratStepKind
	id        int
	lits      []int
	hints     []int
	deletions []int
}

func validateStrictASCII(data []byte, kind string) error {
	for i, b := range data {
		if b == 0 {
			return fmt.Errorf("%s contains NUL byte at offset %d", kind, i)
		}
		if b >= 0x80 {
			return fmt.Errorf("%s contains non-ASCII byte 0x%02x at offset %d", kind, b, i)
		}
		if b < 0x20 && b != '\t' && b != '\n' && b != '\r' {
			return fmt.Errorf("%s contains control byte 0x%02x at offset %d", kind, b, i)
		}
		if b == 0x7f {
			return fmt.Errorf("%s contains DEL control byte at offset %d", kind, i)
		}
	}
	return nil
}

func parseCNF(ctx context.Context, data []byte) (*cnfFormula, error) {
	if ctxErr := checkContext(ctx); ctxErr != nil {
		return nil, ctxErr
	}
	if len(data) > MaxCNFBytes {
		return nil, fmt.Errorf("%w: CNF exceeds max size of %d bytes", errBudgetExceeded, MaxCNFBytes)
	}
	if asciiErr := validateStrictASCII(data, "CNF"); asciiErr != nil {
		return nil, asciiErr
	}

	var (
		headerSeen         bool
		numVars            int
		numClauses         int
		clauses            []cnfClause
		curLits            []int
		inClause           bool
		inputEmptyClauseID int
	)

	rest := data
	lineNo := 0
	for len(rest) > 0 {
		if lineNo&1023 == 0 {
			if ctxErr := checkContext(ctx); ctxErr != nil {
				return nil, ctxErr
			}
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

		fields := splitASCIIFields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0][0] == 'c' {
			continue
		}
		if len(fields[0]) == 1 && fields[0][0] == 'p' {
			if headerSeen {
				return nil, fmt.Errorf("CNF line %d: duplicate p cnf header", lineNo)
			}
			if inClause {
				return nil, fmt.Errorf("CNF line %d: p cnf header inside unterminated clause", lineNo)
			}
			if len(fields) != 4 || string(fields[1]) != "cnf" {
				return nil, fmt.Errorf("CNF line %d: malformed p cnf header", lineNo)
			}
			parsedVars, varsErr := parseStrictInt(fields[2])
			if varsErr != nil || parsedVars < 0 {
				return nil, fmt.Errorf("CNF line %d: invalid variable count %q", lineNo, string(fields[2]))
			}
			if parsedVars > MaxVariables {
				return nil, fmt.Errorf("%w: CNF declares %d variables (max %d)", errBudgetExceeded, parsedVars, MaxVariables)
			}
			parsedClauses, clausesErr := parseStrictInt(fields[3])
			if clausesErr != nil || parsedClauses < 0 {
				return nil, fmt.Errorf("CNF line %d: invalid clause count %q", lineNo, string(fields[3]))
			}
			if parsedClauses > MaxClauses {
				return nil, fmt.Errorf("%w: CNF declares %d clauses (max %d)", errBudgetExceeded, parsedClauses, MaxClauses)
			}
			headerSeen = true
			numVars = parsedVars
			numClauses = parsedClauses
			initCap := min(numClauses, len(data)/2+1, 4096)
			clauses = make([]cnfClause, 0, initCap)
			continue
		}

		if !headerSeen {
			return nil, fmt.Errorf("CNF line %d: clause token before p cnf header", lineNo)
		}

		for _, tok := range fields {
			val, intErr := parseStrictInt(tok)
			if intErr != nil {
				return nil, fmt.Errorf("CNF line %d: %w", lineNo, intErr)
			}
			if val == 0 {
				if len(clauses) >= numClauses {
					return nil, fmt.Errorf("CNF line %d: clause count exceeds header declaration %d", lineNo, numClauses)
				}
				normLits, taut, normErr := normalizeClauseLiterals(curLits, false)
				if normErr != nil {
					return nil, fmt.Errorf("CNF line %d: %w", lineNo, normErr)
				}
				clauses = append(clauses, cnfClause{
					lits:      normLits,
					tautology: taut,
				})
				if len(normLits) == 0 && inputEmptyClauseID == 0 {
					inputEmptyClauseID = len(clauses)
				}
				curLits = curLits[:0]
				inClause = false
				continue
			}

			absVal := absInt(val)
			if absVal > numVars {
				return nil, fmt.Errorf("CNF line %d: literal %d exceeds declared variable count %d", lineNo, val, numVars)
			}
			if len(curLits) >= MaxLiteralsPerClause {
				return nil, fmt.Errorf("%w: CNF line %d exceeds max %d literals per clause", errBudgetExceeded, lineNo, MaxLiteralsPerClause)
			}
			curLits = append(curLits, val)
			inClause = true
		}
	}

	if !headerSeen {
		return nil, fmt.Errorf("CNF missing p cnf header")
	}
	if inClause {
		return nil, fmt.Errorf("CNF has unterminated trailing clause")
	}
	if len(clauses) != numClauses {
		return nil, fmt.Errorf("CNF clause count mismatch: got %d, header declared %d", len(clauses), numClauses)
	}

	return &cnfFormula{
		numVars:            numVars,
		clauses:            clauses,
		inputEmptyClauseID: inputEmptyClauseID,
	}, nil
}

func parseLRATLine(line []byte, lineNo int, numVars int) (lratStep, bool, error) {
	fields := splitASCIIFields(line)
	if len(fields) == 0 {
		return lratStep{}, false, nil
	}
	if fields[0][0] == 'c' {
		return lratStep{}, false, nil
	}

	stepID, idErr := parseStrictInt(fields[0])
	if idErr != nil || stepID <= 0 || stepID > MaxClauseID {
		return lratStep{}, false, fmt.Errorf("LRAT line %d: invalid step clause ID %q", lineNo, string(fields[0]))
	}
	if len(fields) < 2 {
		return lratStep{}, false, fmt.Errorf("LRAT line %d: incomplete step", lineNo)
	}

	if len(fields[1]) == 1 && fields[1][0] == 'd' {
		return parseLRATDeletionLine(fields, stepID, lineNo)
	}
	return parseLRATAdditionLine(fields, stepID, lineNo, numVars)
}

func parseLRATDeletionLine(fields [][]byte, stepID, lineNo int) (lratStep, bool, error) {
	if len(fields) < 3 {
		return lratStep{}, false, fmt.Errorf("LRAT line %d: deletion step missing terminating 0", lineNo)
	}

	deletions := make([]int, 0, len(fields)-3)
	foundZero := false
	for i := 2; i < len(fields); i++ {
		val, intErr := parseStrictInt(fields[i])
		if intErr != nil {
			return lratStep{}, false, fmt.Errorf("LRAT line %d: deletion %w", lineNo, intErr)
		}
		if val == 0 {
			if i != len(fields)-1 {
				return lratStep{}, false, fmt.Errorf("LRAT line %d: trailing tokens after deletion terminator 0", lineNo)
			}
			foundZero = true
			break
		}
		if val < 0 || val > MaxClauseID {
			return lratStep{}, false, fmt.Errorf("LRAT line %d: invalid deleted clause ID %d", lineNo, val)
		}
		if len(deletions) >= MaxHintsPerStep {
			return lratStep{}, false, fmt.Errorf("%w: LRAT line %d exceeds max %d deletions per step", errBudgetExceeded, lineNo, MaxHintsPerStep)
		}
		deletions = append(deletions, val)
	}
	if !foundZero {
		return lratStep{}, false, fmt.Errorf("LRAT line %d: deletion step missing terminating 0", lineNo)
	}

	return lratStep{
		kind:      stepDelete,
		id:        stepID,
		deletions: deletions,
	}, true, nil
}

func parseLRATAdditionLine(fields [][]byte, stepID, lineNo, numVars int) (lratStep, bool, error) {
	var rawLits []int
	idx := 1
	foundLitZero := false
	for idx < len(fields) {
		val, intErr := parseStrictInt(fields[idx])
		if intErr != nil {
			return lratStep{}, false, fmt.Errorf("LRAT line %d: literal %w", lineNo, intErr)
		}
		idx++
		if val == 0 {
			foundLitZero = true
			break
		}
		absVal := absInt(val)
		if absVal > numVars {
			return lratStep{}, false, fmt.Errorf("LRAT line %d: literal %d exceeds variable count %d", lineNo, val, numVars)
		}
		if len(rawLits) >= MaxLiteralsPerClause {
			return lratStep{}, false, fmt.Errorf("%w: LRAT line %d exceeds max %d literals per clause", errBudgetExceeded, lineNo, MaxLiteralsPerClause)
		}
		rawLits = append(rawLits, val)
	}
	if !foundLitZero {
		return lratStep{}, false, fmt.Errorf("LRAT line %d: addition step missing literal terminator 0", lineNo)
	}

	var hints []int
	foundHintZero := false
	for idx < len(fields) {
		val, intErr := parseStrictInt(fields[idx])
		if intErr != nil {
			return lratStep{}, false, fmt.Errorf("LRAT line %d: hint %w", lineNo, intErr)
		}
		idx++
		if val == 0 {
			if idx != len(fields) {
				return lratStep{}, false, fmt.Errorf("LRAT line %d: trailing tokens after hint terminator 0", lineNo)
			}
			foundHintZero = true
			break
		}
		if absInt(val) > MaxClauseID {
			return lratStep{}, false, fmt.Errorf("LRAT line %d: hint clause ID %d exceeds max clause ID %d", lineNo, val, MaxClauseID)
		}
		if len(hints) >= MaxHintsPerStep {
			return lratStep{}, false, fmt.Errorf("%w: LRAT line %d exceeds max %d hints per step", errBudgetExceeded, lineNo, MaxHintsPerStep)
		}
		hints = append(hints, val)
	}
	if !foundHintZero {
		return lratStep{}, false, fmt.Errorf("LRAT line %d: addition step missing hint terminator 0", lineNo)
	}

	normLits, _, normErr := normalizeClauseLiterals(rawLits, true)
	if normErr != nil {
		return lratStep{}, false, fmt.Errorf("LRAT line %d (clause %d): %w", lineNo, stepID, normErr)
	}

	return lratStep{
		kind:  stepAdd,
		id:    stepID,
		lits:  normLits,
		hints: hints,
	}, true, nil
}

func splitASCIIFields(line []byte) [][]byte {
	var fields [][]byte
	i := 0
	for i < len(line) {
		for i < len(line) && isASCIIHorizontalSpace(line[i]) {
			i++
		}
		if i >= len(line) {
			break
		}
		start := i
		for i < len(line) && !isASCIIHorizontalSpace(line[i]) {
			i++
		}
		fields = append(fields, line[start:i])
	}
	return fields
}

func isASCIIHorizontalSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r'
}

// parseStrictInt parses a strict base-10 signed integer token without leading '+',
// without "-0", without redundant leading zeros, and strictly bounded so -val
// never overflows int (rejecting math.MinInt as well as > math.MaxInt).
func parseStrictInt(tok []byte) (int, error) {
	if len(tok) == 0 {
		return 0, fmt.Errorf("empty integer token")
	}

	neg := false
	digits := tok
	if tok[0] == '-' {
		neg = true
		digits = tok[1:]
	}
	if len(digits) == 0 {
		return 0, fmt.Errorf("invalid integer %q", string(tok))
	}
	if len(digits) > 1 && digits[0] == '0' {
		return 0, fmt.Errorf("invalid integer with leading zero %q", string(tok))
	}
	if neg && len(digits) == 1 && digits[0] == '0' {
		return 0, fmt.Errorf("invalid integer %q", string(tok))
	}

	const maxMag = uint64(math.MaxInt)
	var mag uint64
	for _, b := range digits {
		if b < '0' || b > '9' {
			return 0, fmt.Errorf("invalid integer %q", string(tok))
		}
		d := uint64(b - '0')
		if mag > (maxMag-d)/10 {
			return 0, fmt.Errorf("integer overflow %q", string(tok))
		}
		mag = mag*10 + d
	}

	if neg {
		return -int(mag), nil
	}
	return int(mag), nil
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// normalizeClauseLiterals deduplicates literals while preserving first-seen order
// (crucial so the RAT pivot lits[0] stays exact) and detects complementary pairs.
func normalizeClauseLiterals(raw []int, rejectTautology bool) ([]int, bool, error) {
	if len(raw) == 0 {
		return nil, false, nil
	}

	out := make([]int, 0, len(raw))
	tautology := false

	if len(raw) <= 8 {
		for _, lit := range raw {
			dup := false
			for _, prev := range out {
				if prev == lit {
					dup = true
					break
				}
				if prev == -lit {
					tautology = true
					if rejectTautology {
						return nil, true, fmt.Errorf("candidate clause is tautological on literal %d", lit)
					}
				}
			}
			if !dup {
				out = append(out, lit)
			}
		}
		return out, tautology, nil
	}

	seen := make(map[int]struct{}, len(raw))
	for _, lit := range raw {
		if _, exists := seen[lit]; exists {
			continue
		}
		if _, opp := seen[-lit]; opp {
			tautology = true
			if rejectTautology {
				return nil, true, fmt.Errorf("candidate clause is tautological on literal %d", lit)
			}
		}
		seen[lit] = struct{}{}
		out = append(out, lit)
	}
	return out, tautology, nil
}
