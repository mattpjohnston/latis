// Package lrat implements an independent, bounded, pure-Go verifier for
// DIMACS CNF formulas paired with ASCII LRAT (Linear Resolution Asymmetric
// Tautology) unsatisfiability proofs.
package lrat

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const (
	// SchemaVersion identifies the versioned JSON schema for LRAT verification results.
	SchemaVersion = "latis-lrat-verify/v1"
	// ScopeID identifies the proof-checking semantics scope recorded in obligations.
	ScopeID = "dimacs-cnf+lrat/v1"
	// DefaultObligationID is the default obligation identifier when VerifyOptions.ObligationID is empty.
	DefaultObligationID = "sat.lrat.unsat"
	// EngineName identifies this independent LRAT verifier engine.
	EngineName = "latis-lrat"

	// MaxCNFBytes caps the maximum size of a DIMACS CNF input in bytes.
	MaxCNFBytes = 16 * 1024 * 1024
	// MaxProofBytes caps the maximum size of an LRAT proof input in bytes.
	MaxProofBytes = 32 * 1024 * 1024
	// MaxVariables caps the maximum variable count declared in a DIMACS header.
	MaxVariables = 1_000_000
	// MaxClauses caps the maximum clause count declared in a DIMACS header.
	MaxClauses = 1_000_000
	// MaxLiteralsPerClause caps the maximum literals permitted in a single clause.
	MaxLiteralsPerClause = 100_000
	// MaxClauseID caps the maximum clause identifier permitted in an LRAT proof.
	MaxClauseID = 100_000_000
	// MaxSteps caps the maximum number of LRAT proof steps checked.
	MaxSteps = 1_000_000
	// MaxHintsPerStep caps the maximum hints or deletions permitted on a single LRAT step.
	MaxHintsPerStep = 100_000
)

var errBudgetExceeded = errors.New("lrat verification budget exceeded")

// VerifyOptions configures an LRAT verification run.
type VerifyOptions struct {
	Context      context.Context
	ObligationID string
	LatisVersion string
	MaxSteps     int
}

// Result holds the deterministic outcome, provenance digests, proof metrics,
// and receipt-compatible obligation entry from verifying an LRAT refutation.
type Result struct {
	Schema               string                  `json:"schema"`
	Outcome              model.CheckOutcome      `json:"outcome"`
	ReasonCode           model.ReasonCode        `json:"reason_code,omitempty"`
	Summary              string                  `json:"summary"`
	CNFSHA256            string                  `json:"cnf_sha256"`
	ProofSHA256          string                  `json:"proof_sha256"`
	Variables            int                     `json:"variables"`
	InputClauses         int                     `json:"input_clauses"`
	StepsChecked         int                     `json:"steps_checked"`
	AddedClauses         int                     `json:"added_clauses"`
	DeletedClauses       int                     `json:"deleted_clauses"`
	DerivedEmptyClauseID int                     `json:"derived_empty_clause_id,omitempty"`
	ElapsedMS            float64                 `json:"elapsed_ms"`
	Obligation           receipt.ObligationEntry `json:"obligation"`
}

// VerifyBytes independently verifies an ASCII LRAT unsatisfiability proof against
// an ASCII DIMACS CNF formula entirely in memory.
func VerifyBytes(cnfBytes, proofBytes []byte, opts VerifyOptions) Result {
	start := time.Now()
	cnfDigest := receipt.SHA256Digest(cnfBytes)
	proofDigest := receipt.SHA256Digest(proofBytes)

	finish := func(outcome model.CheckOutcome, reason model.ReasonCode, summary string, vars, inputClauses int, stats verifyStats) Result {
		elapsed := float64(time.Since(start).Microseconds()) / 1000.0
		return Result{
			Schema:               SchemaVersion,
			Outcome:              outcome,
			ReasonCode:           reason,
			Summary:              summary,
			CNFSHA256:            cnfDigest,
			ProofSHA256:          proofDigest,
			Variables:            vars,
			InputClauses:         inputClauses,
			StepsChecked:         stats.stepsChecked,
			AddedClauses:         stats.addedClauses,
			DeletedClauses:       stats.deletedClauses,
			DerivedEmptyClauseID: stats.derivedEmptyClauseID,
			ElapsedMS:            elapsed,
			Obligation:           buildObligation(opts, cnfDigest, proofDigest, outcome, reason, stats.derivedEmptyClauseID),
		}
	}

	if ctxErr := checkContext(opts.Context); ctxErr != nil {
		return finish(model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, ctxErr.Error(), 0, 0, verifyStats{})
	}
	if len(cnfBytes) > MaxCNFBytes {
		return finish(
			model.OutcomeUnknown,
			model.ReasonSolverBudgetExhausted,
			fmt.Sprintf("CNF input exceeds max size of %d bytes", MaxCNFBytes),
			0, 0, verifyStats{},
		)
	}
	if len(proofBytes) > MaxProofBytes {
		return finish(
			model.OutcomeUnknown,
			model.ReasonSolverBudgetExhausted,
			fmt.Sprintf("LRAT proof exceeds max size of %d bytes", MaxProofBytes),
			0, 0, verifyStats{},
		)
	}

	cnf, cnfErr := parseCNF(opts.Context, cnfBytes)
	if cnfErr != nil {
		if errors.Is(cnfErr, errBudgetExceeded) {
			return finish(model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, cnfErr.Error(), 0, 0, verifyStats{})
		}
		return finish(model.OutcomeFailed, model.ReasonCertificateInvalid, cnfErr.Error(), 0, 0, verifyStats{})
	}

	stepLimit := effectiveStepLimit(opts.MaxSteps)
	stats, verifyErr := verifyProof(opts.Context, cnf, proofBytes, stepLimit)
	if verifyErr != nil {
		if errors.Is(verifyErr, errBudgetExceeded) {
			return finish(model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, verifyErr.Error(), cnf.numVars, len(cnf.clauses), stats)
		}
		return finish(model.OutcomeFailed, model.ReasonCertificateInvalid, verifyErr.Error(), cnf.numVars, len(cnf.clauses), stats)
	}

	summary := fmt.Sprintf(
		"verified %d steps (%d added, %d deleted); derived empty clause #%d",
		stats.stepsChecked, stats.addedClauses, stats.deletedClauses, stats.derivedEmptyClauseID,
	)
	return finish(model.OutcomeProven, model.ReasonNone, summary, cnf.numVars, len(cnf.clauses), stats)
}

// VerifyFiles reads cnfPath and proofPath with bounded regular-file checks and
// verifies the LRAT proof against the DIMACS CNF formula. Oversized inputs exceeding
// MaxCNFBytes or MaxProofBytes return a structured OutcomeUnknown result with
// ReasonSolverBudgetExhausted and nil error so callers emit consistent reports.
func VerifyFiles(cnfPath, proofPath string, opts VerifyOptions) (Result, error) {
	start := time.Now()
	budgetResult := func(cnfDigest, proofDigest, summary string) Result {
		return Result{
			Schema:      SchemaVersion,
			Outcome:     model.OutcomeUnknown,
			ReasonCode:  model.ReasonSolverBudgetExhausted,
			Summary:     summary,
			CNFSHA256:   cnfDigest,
			ProofSHA256: proofDigest,
			ElapsedMS:   float64(time.Since(start).Microseconds()) / 1000.0,
			Obligation:  buildObligation(opts, cnfDigest, proofDigest, model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, 0),
		}
	}

	if ctxErr := checkContext(opts.Context); ctxErr != nil {
		return budgetResult("", "", ctxErr.Error()), nil
	}
	cnfBytes, cnfErr := readBoundedRegularFile(cnfPath, MaxCNFBytes, "CNF file")
	if cnfErr != nil {
		if errors.Is(cnfErr, errBudgetExceeded) {
			return budgetResult("", "", cnfErr.Error()), nil
		}
		return Result{}, cnfErr
	}
	if ctxErr := checkContext(opts.Context); ctxErr != nil {
		return budgetResult(receipt.SHA256Digest(cnfBytes), "", ctxErr.Error()), nil
	}
	proofBytes, proofErr := readBoundedRegularFile(proofPath, MaxProofBytes, "LRAT proof file")
	if proofErr != nil {
		if errors.Is(proofErr, errBudgetExceeded) {
			return budgetResult(receipt.SHA256Digest(cnfBytes), "", proofErr.Error()), nil
		}
		return Result{}, proofErr
	}
	return VerifyBytes(cnfBytes, proofBytes, opts), nil
}

// RenderText formats res as a concise, decision-first, plain-text report
// legible at 80 columns without color or column-padding dependencies.
func RenderText(res Result) string {
	var b strings.Builder

	if res.ReasonCode != model.ReasonNone {
		fmt.Fprintf(&b, "Decision: %s (%s)\n", model.SanitizeDisplayText(string(res.Outcome)), model.SanitizeDisplayText(string(res.ReasonCode)))
	} else {
		fmt.Fprintf(&b, "Decision: %s\n", model.SanitizeDisplayText(string(res.Outcome)))
	}
	if res.Obligation.ID != "" {
		if res.Obligation.ProvenanceClass != "" {
			fmt.Fprintf(&b, "Obligation: %s (%s)\n", model.SanitizeDisplayText(res.Obligation.ID), model.SanitizeDisplayText(string(res.Obligation.ProvenanceClass)))
		} else {
			fmt.Fprintf(&b, "Obligation: %s\n", model.SanitizeDisplayText(res.Obligation.ID))
		}
	}
	if res.Summary != "" {
		fmt.Fprintf(&b, "Summary: %s\n", model.SanitizeDisplayText(res.Summary))
	}
	fmt.Fprintf(&b, "Formula: %d variables, %d input clauses\n", res.Variables, res.InputClauses)
	if res.DerivedEmptyClauseID > 0 {
		fmt.Fprintf(&b, "Proof: %d steps (%d added, %d deleted), empty clause #%d, %.1f ms\n",
			res.StepsChecked, res.AddedClauses, res.DeletedClauses, res.DerivedEmptyClauseID, res.ElapsedMS)
	} else {
		fmt.Fprintf(&b, "Proof: %d steps (%d added, %d deleted), %.1f ms\n",
			res.StepsChecked, res.AddedClauses, res.DeletedClauses, res.ElapsedMS)
	}
	if res.Obligation.Scope != "" {
		fmt.Fprintf(&b, "Scope: %s\n", model.SanitizeDisplayText(res.Obligation.Scope))
	}
	if res.CNFSHA256 != "" {
		fmt.Fprintf(&b, "CNF: %s\n", model.SanitizeDisplayText(res.CNFSHA256))
	}
	if res.ProofSHA256 != "" {
		fmt.Fprintf(&b, "LRAT: %s\n", model.SanitizeDisplayText(res.ProofSHA256))
	}
	return b.String()
}

func effectiveStepLimit(requested int) int {
	if requested <= 0 || requested > MaxSteps {
		return MaxSteps
	}
	return requested
}

func readBoundedRegularFile(filePath string, maxBytes int64, label string) ([]byte, error) {
	if strings.TrimSpace(filePath) == "" || strings.ContainsRune(filePath, 0) {
		return nil, fmt.Errorf("invalid %s path", label)
	}
	if maxBytes <= 0 {
		return nil, fmt.Errorf("invalid %s byte limit %d", label, maxBytes)
	}

	lstatInfo, lstatErr := os.Lstat(filePath)
	if lstatErr != nil {
		return nil, fmt.Errorf("stat %s %q: %w", label, filePath, lstatErr)
	}
	if lstatInfo.Mode()&os.ModeSymlink != 0 || !lstatInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%s %q must be a regular file", label, filePath)
	}
	if lstatInfo.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %s %q exceeds max size of %d bytes", errBudgetExceeded, label, filePath, maxBytes)
	}

	f, openErr := os.Open(filePath)
	if openErr != nil {
		return nil, fmt.Errorf("open %s %q: %w", label, filePath, openErr)
	}
	defer func() { _ = f.Close() }()

	fdInfo, fdStatErr := f.Stat()
	if fdStatErr != nil {
		return nil, fmt.Errorf("stat opened %s %q: %w", label, filePath, fdStatErr)
	}
	if !fdInfo.Mode().IsRegular() || !os.SameFile(lstatInfo, fdInfo) {
		return nil, fmt.Errorf("%s %q changed during open or is not a regular file", label, filePath)
	}
	if fdInfo.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %s %q exceeds max size of %d bytes", errBudgetExceeded, label, filePath, maxBytes)
	}

	limit := maxBytes
	if limit < math.MaxInt64 {
		limit++
	}
	data, readErr := io.ReadAll(io.LimitReader(f, limit))
	if readErr != nil {
		return nil, fmt.Errorf("read %s %q: %w", label, filePath, readErr)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s %q exceeds max size of %d bytes", errBudgetExceeded, label, filePath, maxBytes)
	}
	return data, nil
}
