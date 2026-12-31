// Package smtcert implements an independent SMT proof-certificate gate for
// SMT-LIB2 problems paired with Alethe (Carcara) or CPC (Ethos) proofs.
//
// It performs pure-Go static pre-checks before --no-exec or external checker
// lookup: confined/bounded reads, full S-expression parsing, problem structure
// validation, base-ref assertion anti-drift, zero-trust-hole enforcement, and
// final empty-clause/(cl) or false derivation checking.
package smtcert

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const (
	// SchemaVersion identifies the versioned JSON schema for SMT proof-certificate gate results.
	SchemaVersion = "latis-smt-cert/v1"
	// ScopeID identifies the SMT-LIB2 proof-checking semantics scope recorded in obligations.
	ScopeID = "smtlib2+cert/v1"
	// DefaultObligationID is the default obligation identifier when VerifyOptions.ObligationID is empty.
	DefaultObligationID = "smt.cert.unsat"
	// AntiDriftObligationID is the counterexample obligation identifier for SMT-LIB2 assertion anti-drift.
	AntiDriftObligationID = "smt.cert.anti_drift"
	// StaticEngineName identifies the pure-Go static pre-checker when no external checker ran.
	StaticEngineName = "latis-smtcert"

	// MaxProblemBytes caps the maximum size of an SMT-LIB2 problem input in bytes.
	MaxProblemBytes = 16 * 1024 * 1024
	// MaxProofBytes caps the maximum size of an Alethe or CPC proof input in bytes.
	MaxProofBytes = 32 * 1024 * 1024
	// DefaultTimeout bounds external checker execution when VerifyOptions.Timeout is zero.
	DefaultTimeout = 2 * time.Minute
	// MaxCapturedOutputBytes caps stdout or stderr captured from an external checker.
	MaxCapturedOutputBytes = 4 * 1024 * 1024
	// MaxRetainedOutputBytes caps checker output retained in Result.CheckerOutput.
	MaxRetainedOutputBytes = 64 * 1024
)

// Format identifies the SMT proof-certificate format.
type Format string

// Format values.
const (
	FormatAuto   Format = "auto"
	FormatAlethe Format = "alethe"
	FormatCPC    Format = "cpc"
)

// IsValid reports whether f is a recognized SMT proof format value.
func (f Format) IsValid() bool {
	switch f {
	case FormatAuto, FormatAlethe, FormatCPC:
		return true
	default:
		return false
	}
}

// ParseFormat normalizes and validates a raw proof format string. Empty defaults to FormatAuto.
func ParseFormat(raw string) (Format, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" {
		return FormatAuto, nil
	}
	f := Format(norm)
	if !f.IsValid() {
		return "", fmt.Errorf("invalid SMT proof format %q (valid: auto, alethe, cpc)", raw)
	}
	return f, nil
}

// TrustHole records a rejected trust, hole, sorry, or oracle step discovered statically.
type TrustHole struct {
	Line   int    `json:"line"`
	StepID string `json:"step_id,omitempty"`
	Rule   string `json:"rule"`
	Detail string `json:"detail"`
}

// DriftViolation records a base-vs-head SMT-LIB2 assertion removal or modification.
type DriftViolation struct {
	Kind       string `json:"kind"`
	BaseAssert string `json:"base_assert"`
	HeadAssert string `json:"head_assert,omitempty"`
	Detail     string `json:"detail"`
}

// ExecFunc executes an external proof checker with explicit arguments and returns captured stdout/stderr.
type ExecFunc func(ctx context.Context, exe string, args ...string) (stdout, stderr string, err error)

// VerifyOptions configures an SMT proof-certificate verification run.
type VerifyOptions struct {
	Context      context.Context
	Format       Format
	ObligationID string
	ProblemPath  string
	ProofPath    string
	RepoRoot     string
	BaseRef      string
	HeadRef      string
	BaseProblem  []byte
	NoExec       bool
	Timeout      time.Duration
	LatisVersion string
	LookPath     func(string) (string, error)
	ExecCmd      ExecFunc
}

// Result holds the deterministic outcome, digests, diagnostics, and receipt-compatible
// obligation entry from validating an SMT-LIB2 problem and proof certificate.
type Result struct {
	model.RepairHints
	Schema          string                  `json:"schema"`
	Outcome         model.CheckOutcome      `json:"outcome"`
	ReasonCode      model.ReasonCode        `json:"reason_code,omitempty"`
	Summary         string                  `json:"summary"`
	Format          Format                  `json:"format,omitempty"`
	Checker         string                  `json:"checker,omitempty"`
	CheckerVersion  string                  `json:"checker_version,omitempty"`
	ProblemSHA256   string                  `json:"problem_sha256,omitempty"`
	ProofSHA256     string                  `json:"proof_sha256,omitempty"`
	BaseProblemSHA  string                  `json:"base_problem_sha256,omitempty"`
	AssertCount     int                     `json:"assert_count"`
	StepCount       int                     `json:"step_count"`
	TrustHoles      []TrustHole             `json:"trust_holes,omitempty"`
	DriftViolations []DriftViolation        `json:"drift_violations,omitempty"`
	Counterexample  *model.Counterexample   `json:"counterexample,omitempty"`
	CheckerOutput   string                  `json:"checker_output,omitempty"`
	ElapsedMS       float64                 `json:"elapsed_ms"`
	Obligation      receipt.ObligationEntry `json:"obligation"`
}

var errBudgetExceeded = errors.New("smt certificate verification budget exceeded")

// RepairHints also covers bounded git reads that fail before VerifyBytes.
func (opts *VerifyOptions) RepairHints(outcome model.CheckOutcome, reason model.ReasonCode, format Format) model.RepairHints {
	if outcome.IsSatisfied() {
		return model.RepairHints{}
	}
	cmd := model.ProofCommand{
		Name: "smt-cert", Repo: opts.RepoRoot, Base: opts.BaseRef, Head: opts.HeadRef,
		NoExec: opts.NoExec, ObligationID: opts.ObligationID,
	}
	proof := "proof.alethe"
	if format == FormatCPC {
		proof = "proof.cpc"
	}
	args := []string{"--problem", cmp.Or(opts.ProblemPath, "problem.smt2"), "--proof", cmp.Or(opts.ProofPath, proof)}
	if opts.Format != "" && opts.Format != FormatAuto {
		args = append(args, "--format", string(opts.Format))
	}
	h := model.RepairHints{Verify: cmd.Rerun(args...), Triage: model.TriageSolverUnknown}
	switch reason {
	case model.ReasonSpecWeakened:
		h.Triage = model.TriageSpecWeakened
		h.Fix = "Restore the base declarations and assertions, then regenerate the proof."
		h.Breaks = "The restored problem may invalidate the new certificate."
	case model.ReasonCertificateInvalid:
		h.Triage = model.TriageReachableViolation
		h.Fix = "Check the SMT-LIB input and regenerate a complete proof without trusted steps."
		h.Breaks = "A fully checked derivation may be larger and slower to verify."
	case model.ReasonCheckerUnavailable, model.ReasonExecDisabled:
		checker := cmp.Or(checkerNameForFormat(format), "the SMT proof checker")
		h.Fix = "Run " + checker + " in a trusted environment with execution enabled."
		h.Breaks = "This runs an external checker on the supplied files."
	default:
		h.Fix = "Check the input syntax and reduce the certificate to fit the checker limits."
		h.Breaks = "Changing the problem requires a new certificate."
	}
	return h
}

// VerifyBytes runs pure-Go SMT-LIB2 and proof-certificate static pre-checks, optional
// base-ref assertion anti-drift, and optional independent checker execution in memory.
func VerifyBytes(problemBytes, proofBytes []byte, opts VerifyOptions) Result {
	start := time.Now()
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}

	problemDigest := receipt.SHA256Digest(problemBytes)
	proofDigest := receipt.SHA256Digest(proofBytes)
	var baseDigest string
	if len(opts.BaseProblem) > 0 {
		baseDigest = receipt.SHA256Digest(opts.BaseProblem)
	}

	finish := func(
		outcome model.CheckOutcome,
		reason model.ReasonCode,
		summary string,
		format Format,
		checker string,
		checkerVersion string,
		assertCount int,
		stepCount int,
		holes []TrustHole,
		drift []DriftViolation,
		ce *model.Counterexample,
		checkerOut string,
		unsupported []string,
	) Result {
		elapsed := float64(time.Since(start).Microseconds()) / 1000.0
		engineName := checker
		if engineName == "" {
			engineName = StaticEngineName
		}
		ob := buildObligation(
			opts,
			problemDigest,
			proofDigest,
			baseDigest,
			format,
			engineName,
			checkerVersion,
			outcome,
			reason,
			ce,
			unsupported,
		)
		return Result{
			Schema:          SchemaVersion,
			RepairHints:     opts.RepairHints(outcome, reason, format),
			Outcome:         outcome,
			ReasonCode:      reason,
			Summary:         summary,
			Format:          format,
			Checker:         checker,
			CheckerVersion:  checkerVersion,
			ProblemSHA256:   problemDigest,
			ProofSHA256:     proofDigest,
			BaseProblemSHA:  baseDigest,
			AssertCount:     assertCount,
			StepCount:       stepCount,
			TrustHoles:      holes,
			DriftViolations: drift,
			Counterexample:  ce,
			CheckerOutput:   truncateOutput(checkerOut),
			ElapsedMS:       elapsed,
			Obligation:      ob,
		}
	}

	if err := checkContext(ctx); err != nil {
		return finish(model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, err.Error(), "", "", "", 0, 0, nil, nil, nil, "", []string{"context_canceled"})
	}

	reqFormat, fmtErr := ParseFormat(string(opts.Format))
	if fmtErr != nil {
		return finish(model.OutcomeError, model.ReasonIncompleteInputs, fmtErr.Error(), "", "", "", 0, 0, nil, nil, nil, "", nil)
	}

	if opts.ObligationID != "" && strings.TrimSpace(opts.ObligationID) == "" {
		return finish(
			model.OutcomeError, model.ReasonIncompleteInputs,
			"invalid SMT obligation ID: must not be whitespace-only",
			"", "", "", 0, 0, nil, nil, nil, "", nil,
		)
	}
	if obID := strings.TrimSpace(opts.ObligationID); !receipt.IsValidSMTCertObligationID(obID) {
		return finish(
			model.OutcomeError, model.ReasonIncompleteInputs,
			fmt.Sprintf("invalid SMT obligation ID %q: must be \"smt.cert.unsat\" or use prefix \"smt.cert.\" with a non-empty suffix", opts.ObligationID),
			"", "", "", 0, 0, nil, nil, nil, "", nil,
		)
	}

	if len(problemBytes) > MaxProblemBytes {
		return finish(
			model.OutcomeUnknown, model.ReasonSolverBudgetExhausted,
			fmt.Sprintf("SMT-LIB2 problem exceeds max size of %d bytes", MaxProblemBytes),
			"", "", "", 0, 0, nil, nil, nil, "", []string{"problem_size_limit"},
		)
	}
	if len(proofBytes) > MaxProofBytes {
		return finish(
			model.OutcomeUnknown, model.ReasonSolverBudgetExhausted,
			fmt.Sprintf("SMT proof exceeds max size of %d bytes", MaxProofBytes),
			"", "", "", 0, 0, nil, nil, nil, "", []string{"proof_size_limit"},
		)
	}
	if len(opts.BaseProblem) > MaxProblemBytes {
		return finish(
			model.OutcomeUnknown, model.ReasonSolverBudgetExhausted,
			fmt.Sprintf("base SMT-LIB2 problem exceeds max size of %d bytes", MaxProblemBytes),
			"", "", "", 0, 0, nil, nil, nil, "", []string{"base_problem_size_limit"},
		)
	}

	headProblem, headErr := parseSMTLIB2Problem(ctx, problemBytes)
	if headErr != nil {
		if errors.Is(headErr, errBudgetExceeded) {
			return finish(model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, headErr.Error(), "", "", "", 0, 0, nil, nil, nil, "", []string{"problem_parse_budget"})
		}
		if errors.Is(headErr, errUnsupportedProblem) {
			return finish(model.OutcomeUnknown, model.ReasonUnsupportedSemantics, fmt.Sprintf("unsupported SMT-LIB2 problem: %v", headErr), "", "", "", 0, 0, nil, nil, nil, "", []string{"unsupported_smtlib2_command"})
		}
		return finish(model.OutcomeFailed, model.ReasonCertificateInvalid, fmt.Sprintf("invalid SMT-LIB2 problem: %v", headErr), "", "", "", 0, 0, nil, nil, nil, "", nil)
	}

	// Base-ref anti-drift runs before problem completeness, --no-exec, and checker lookup
	// so deleting all assertions or declarations from head is classified as spec_weakened.
	if len(opts.BaseProblem) > 0 {
		baseProblem, baseErr := parseSMTLIB2Problem(ctx, opts.BaseProblem)
		if baseErr != nil {
			if errors.Is(baseErr, errBudgetExceeded) {
				return finish(model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, fmt.Sprintf("base SMT-LIB2 problem: %v", baseErr), "", "", "", len(headProblem.asserts), 0, nil, nil, nil, "", []string{"base_problem_parse_budget"})
			}
			if errors.Is(baseErr, errUnsupportedProblem) {
				return finish(model.OutcomeUnknown, model.ReasonUnsupportedSemantics, fmt.Sprintf("unsupported base SMT-LIB2 problem: %v", baseErr), "", "", "", len(headProblem.asserts), 0, nil, nil, nil, "", []string{"unsupported_base_smtlib2_command"})
			}
			return finish(model.OutcomeError, model.ReasonIncompleteInputs, fmt.Sprintf("invalid base SMT-LIB2 problem: %v", baseErr), "", "", "", len(headProblem.asserts), 0, nil, nil, nil, "", nil)
		}
		if drift := compareProblemAssertions(baseProblem, headProblem); len(drift) > 0 {
			ce := buildDriftCounterexample(opts.ProblemPath, baseProblem, headProblem, drift)
			return finish(
				model.OutcomeDisproven, model.ReasonSpecWeakened,
				fmt.Sprintf("SMT-LIB2 spec anti-drift failed (%d violation(s)): %s", len(drift), drift[0].Detail),
				"", "", "", len(headProblem.asserts), 0, nil, drift, ce, "", nil,
			)
		}
	}

	if err := validateProblemCompleteness(headProblem); err != nil {
		return finish(model.OutcomeFailed, model.ReasonCertificateInvalid, fmt.Sprintf("invalid SMT-LIB2 problem: %v", err), "", "", "", len(headProblem.asserts), 0, nil, nil, nil, "", nil)
	}

	insp, proofErr := inspectProof(ctx, proofBytes, reqFormat)
	if proofErr != nil {
		if errors.Is(proofErr, errBudgetExceeded) {
			return finish(model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, proofErr.Error(), inspFormat(insp), "", "", len(headProblem.asserts), inspSteps(insp), nil, nil, nil, "", []string{"proof_parse_budget"})
		}
		return finish(model.OutcomeFailed, model.ReasonCertificateInvalid, fmt.Sprintf("invalid SMT proof: %v", proofErr), inspFormat(insp), "", "", len(headProblem.asserts), inspSteps(insp), inspHoles(insp), nil, nil, "", nil)
	}

	if len(insp.trustHoles) > 0 {
		first := insp.trustHoles[0]
		summary := fmt.Sprintf("proof contains forbidden trust hole %q at line %d", first.Rule, first.Line)
		if first.StepID != "" {
			summary = fmt.Sprintf("proof contains forbidden trust hole %q at line %d (step %s)", first.Rule, first.Line, first.StepID)
		}
		if len(insp.trustHoles) > 1 {
			summary = fmt.Sprintf("%s (+%d more)", summary, len(insp.trustHoles)-1)
		}
		return finish(model.OutcomeFailed, model.ReasonCertificateInvalid, summary, insp.format, checkerNameForFormat(insp.format), "", len(headProblem.asserts), insp.stepCount, insp.trustHoles, nil, nil, "", nil)
	}

	if err := validateProofCompletion(insp); err != nil {
		return finish(model.OutcomeFailed, model.ReasonCertificateInvalid, err.Error(), insp.format, checkerNameForFormat(insp.format), "", len(headProblem.asserts), insp.stepCount, nil, nil, nil, "", nil)
	}

	checkerName := checkerNameForFormat(insp.format)
	if opts.NoExec {
		return finish(
			model.OutcomeUnknown, model.ReasonExecDisabled,
			fmt.Sprintf("execution disabled; static SMT-LIB2 and %s pre-checks passed (%d assert(s), %d step(s)), %s not run", insp.format, len(headProblem.asserts), insp.stepCount, checkerName),
			insp.format, checkerName, "", len(headProblem.asserts), insp.stepCount, nil, nil, nil, "", []string{"exec_disabled"},
		)
	}

	outcome, reason, summary, checkerVer, checkerOut, unsupported := runIndependentChecker(ctx, insp.format, problemBytes, proofBytes, opts)
	return finish(outcome, reason, summary, insp.format, checkerName, checkerVer, len(headProblem.asserts), insp.stepCount, nil, nil, nil, checkerOut, unsupported)
}

// VerifyFiles reads problemPath and proofPath with bounded regular-file checks
// (rejecting NUL bytes, symlinks, and non-regular files) via os.OpenRoot and
// verifies the proof certificate. Oversized inputs return OutcomeUnknown with
// ReasonSolverBudgetExhausted and a nil error.
func VerifyFiles(problemPath, proofPath string, opts VerifyOptions) (Result, error) {
	opts.ProofPath = proofPath
	if opts.ProblemPath == "" {
		opts.ProblemPath = problemPath
	}
	start := time.Now()
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}
	budgetResult := func(problemDigest, proofDigest, summary, unsupported string) Result {
		ob := buildObligation(opts, problemDigest, proofDigest, "", "", StaticEngineName, "", model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, nil, []string{unsupported})
		return Result{
			Schema:        SchemaVersion,
			RepairHints:   opts.RepairHints(model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, opts.Format),
			Outcome:       model.OutcomeUnknown,
			ReasonCode:    model.ReasonSolverBudgetExhausted,
			Summary:       summary,
			ProblemSHA256: problemDigest,
			ProofSHA256:   proofDigest,
			ElapsedMS:     float64(time.Since(start).Microseconds()) / 1000.0,
			Obligation:    ob,
		}
	}

	if err := checkContext(ctx); err != nil {
		return budgetResult("", "", err.Error(), "context_canceled"), nil
	}

	problemBytes, probErr := readBoundedConfinedFile(problemPath, MaxProblemBytes, "SMT-LIB2 problem file")
	if probErr != nil {
		if errors.Is(probErr, errBudgetExceeded) {
			return budgetResult("", "", probErr.Error(), "problem_size_limit"), nil
		}
		return Result{}, probErr
	}
	if err := checkContext(ctx); err != nil {
		return budgetResult(receipt.SHA256Digest(problemBytes), "", err.Error(), "context_canceled"), nil
	}

	proofBytes, proofErr := readBoundedConfinedFile(proofPath, MaxProofBytes, "SMT proof file")
	if proofErr != nil {
		if errors.Is(proofErr, errBudgetExceeded) {
			return budgetResult(receipt.SHA256Digest(problemBytes), "", proofErr.Error(), "proof_size_limit"), nil
		}
		return Result{}, proofErr
	}

	return VerifyBytes(problemBytes, proofBytes, opts), nil
}

// RenderText formats res as a concise, decision-first plain-text report legible
// at 80 columns without color or padding dependencies.
func RenderText(res Result) string {
	var b strings.Builder

	if res.ReasonCode != model.ReasonNone {
		fmt.Fprintf(&b, "Decision: %s (%s)\n", model.SanitizeDisplayText(string(res.Outcome)), model.SanitizeDisplayText(string(res.ReasonCode)))
	} else {
		fmt.Fprintf(&b, "Decision: %s\n", model.SanitizeDisplayText(string(res.Outcome)))
	}
	if res.Obligation.ID != "" {
		fmt.Fprintf(&b, "Obligation: %s (%s)\n", model.SanitizeDisplayText(res.Obligation.ID), model.SanitizeDisplayText(string(res.Obligation.Evidence.Kind)))
	}
	if res.Summary != "" {
		fmt.Fprintf(&b, "Summary: %s\n", model.SanitizeDisplayText(res.Summary))
	}
	if res.Format != "" || res.Checker != "" {
		checkerLabel := res.Checker
		if res.CheckerVersion != "" {
			checkerLabel += " " + res.CheckerVersion
		}
		fmt.Fprintf(&b, "Format: %s (checker: %s)\n", model.SanitizeDisplayText(string(res.Format)), model.SanitizeDisplayText(strings.TrimSpace(checkerLabel)))
	}
	fmt.Fprintf(&b, "Stats: %d assert(s), %d step(s), %.1f ms\n", res.AssertCount, res.StepCount, res.ElapsedMS)
	if res.ProblemSHA256 != "" {
		fmt.Fprintf(&b, "Problem: %s\n", model.SanitizeDisplayText(res.ProblemSHA256))
	}
	if res.ProofSHA256 != "" {
		fmt.Fprintf(&b, "Proof: %s\n", model.SanitizeDisplayText(res.ProofSHA256))
	}
	if res.BaseProblemSHA != "" {
		fmt.Fprintf(&b, "Base problem: %s\n", model.SanitizeDisplayText(res.BaseProblemSHA))
	}
	if len(res.TrustHoles) > 0 {
		b.WriteString("Trust holes:\n")
		for _, h := range res.TrustHoles {
			if h.StepID != "" {
				fmt.Fprintf(&b, "- line %d (%s): %s\n", h.Line, model.SanitizeDisplayText(h.StepID), model.SanitizeDisplayText(h.Detail))
			} else {
				fmt.Fprintf(&b, "- line %d: %s\n", h.Line, model.SanitizeDisplayText(h.Detail))
			}
		}
	}
	if len(res.DriftViolations) > 0 {
		b.WriteString("Drift violations:\n")
		for _, v := range res.DriftViolations {
			fmt.Fprintf(&b, "- [%s] %s\n", model.SanitizeDisplayText(v.Kind), model.SanitizeDisplayText(v.Detail))
		}
	}
	if res.Counterexample != nil {
		fmt.Fprintf(&b, "Counterexample (%s): %s\n", model.SanitizeDisplayText(res.Counterexample.ObligationID), model.SanitizeDisplayText(res.Counterexample.Summary))
	}
	res.WriteRepairText(&b)
	return b.String()
}

func readBoundedConfinedFile(rawPath string, maxBytes int64, label string) ([]byte, error) {
	if strings.TrimSpace(rawPath) == "" || strings.ContainsRune(rawPath, 0) {
		return nil, fmt.Errorf("invalid %s path", label)
	}
	absPath, err := filepath.Abs(rawPath)
	if err != nil {
		return nil, fmt.Errorf("resolve %s path %q: %w", label, rawPath, err)
	}
	leafInfo, lstatErr := os.Lstat(absPath)
	if lstatErr != nil {
		return nil, fmt.Errorf("stat %s %q: %w", label, rawPath, lstatErr)
	}
	if leafInfo.Mode()&os.ModeSymlink != 0 || !leafInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%s %q must be a regular file", label, rawPath)
	}
	if leafInfo.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %s %q exceeds max size of %d bytes", errBudgetExceeded, label, rawPath, maxBytes)
	}
	base := filepath.Base(absPath)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return nil, fmt.Errorf("%s %q must be a regular file", label, rawPath)
	}
	resolvedParent, err := filepath.EvalSymlinks(filepath.Dir(absPath))
	if err != nil {
		return nil, fmt.Errorf("resolve parent directory for %s %q: %w", label, rawPath, err)
	}
	data, readErr := receipt.ReadConfinedFile(resolvedParent, base, maxBytes)
	if readErr != nil {
		if strings.Contains(readErr.Error(), "exceeds max size") {
			return nil, fmt.Errorf("%w: %s %q exceeds max size of %d bytes", errBudgetExceeded, label, rawPath, maxBytes)
		}
		return nil, fmt.Errorf("read %s %q: %w", label, rawPath, readErr)
	}
	return data, nil
}

func checkContext(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return fmt.Errorf("%w: %w", errBudgetExceeded, ctx.Err())
	}
	return nil
}

func inspFormat(insp *proofInspection) Format {
	if insp == nil {
		return ""
	}
	return insp.format
}

func inspSteps(insp *proofInspection) int {
	if insp == nil {
		return 0
	}
	return insp.stepCount
}

func inspHoles(insp *proofInspection) []TrustHole {
	if insp == nil {
		return nil
	}
	return insp.trustHoles
}
