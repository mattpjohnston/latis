package quintgate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const (
	maxCapturedCmdBytes = 4 * 1024 * 1024
	// Solver JVMs can take over 500ms to release inherited pipes after quint exits.
	cmdWaitDelay = 5 * time.Second
)

var (
	errSpecIO             = errors.New("quint spec I/O error")
	errOutputTruncated    = errors.New("quint output exceeded max capture size")
	newlineNormalizer     = strings.NewReplacer("\r\n", "\n", "\r", "\n")
	benignViolationRe     = regexp.MustCompile(`(?i)\b(?:no|0)\s+(?:violations?(?:\s+found)?|counterexamples?)\b`)
	benignDeadlockRe      = regexp.MustCompile(`(?i)\b(?:no|0)\s+deadlocks?\b`)
	checkerErrorLineRe    = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])(?:\[error\]|(?:error(?:\[[^\]]+\])?|fatal):)`)
	positiveViolationRe   = regexp.MustCompile(`(?i)\b[1-9]\d*\s+violations?\b`)
	affirmativeSuccessRe  = regexp.MustCompile(`(?i)(?:(?:^|[^\w-])0\s+violations?\s+found\b|\bno\s+violations?\s+found\b|\binductive\s+invariant\s+holds\b|\bverified\s+successfully\b)`)
	state0HeaderInlineRe  = regexp.MustCompile(`(?i)^\s*(?:\[)?state\s+0(?:\])?(?:\s*:\s*|\s+\{\s*)[A-Za-z_][A-Za-z0-9_]*\s*(?:=|:)\s*\S`)
	state0HeaderBareRe    = regexp.MustCompile(`(?i)^\s*(?:\[)?state\s+0(?:\])?\s*:?\s*$`)
	stateAssignmentLineRe = regexp.MustCompile(`^\s*(?:\{\s*)?[A-Za-z_][A-Za-z0-9_]*\s*(?:=|:)\s*\S`)
)

// ansiEscapeRe matches CSI, OSC and charset-selection sequences. OSC stops at a
// line break so an unterminated one cannot swallow later diagnostics.
var ansiEscapeRe = regexp.MustCompile("\x1b(?:\\[[0-?]*[ -/]*[@-~]|\\][^\x07\x1b\r\n]*(?:\x07|\x1b\\\\)|[ -/]+[0-~])")

// normalizeOutput strips terminal styling and turns every line break into "\n",
// so neither can hide a marker from the output checks.
func normalizeOutput(output string) string {
	return newlineNormalizer.Replace(ansiEscapeRe.ReplaceAllString(output, ""))
}

type loadedSpecFile struct {
	relPath string
	digest  string
	raw     []byte
	parsed  ParsedFile
}

type loadedProject struct {
	files []loadedSpecFile
	decls []Declaration
}

func (opts *Options) repairHints(
	outcome model.CheckOutcome,
	reason model.ReasonCode,
	invariants []string,
	inductiveInv string,
	hasVacuity, hasModelChanges, failedInductive bool,
) model.RepairHints {
	if outcome.IsSatisfied() && !hasModelChanges {
		return model.RepairHints{}
	}
	cmd := model.ProofCommand{
		Name: "quint", Path: opts.ProjectDir, Repo: opts.RepoRoot, Base: opts.BaseSHA, Head: opts.HeadSHA,
		NoExec: opts.NoExec, ObligationID: opts.ObligationID,
	}
	// A relative spec path could resolve under the caller's subdirectory.
	if opts.RepoRoot != "" {
		cmd.Path = ""
		if opts.RelDir != "" && opts.RelDir != "." {
			cmd.Path = filepath.Join(opts.RepoRoot, filepath.FromSlash(opts.RelDir))
		}
	}
	var args []string
	if len(invariants) > 0 {
		args = append(args, "--invariants", strings.Join(invariants, ","))
	}
	if opts.MaxSteps > 0 {
		args = append(args, "--max-steps", strconv.Itoa(opts.MaxSteps))
	}
	if inductiveInv != "" {
		args = append(args, "--inductive-invariant", inductiveInv)
	}
	h := model.RepairHints{Verify: cmd.Rerun(args...), Triage: model.TriageSolverUnknown}
	switch {
	case outcome.IsSatisfied() && hasModelChanges:
		h.Triage = model.TriageModelChanged
		h.Fix = "Review the disclosed model_changes and either restore the base transition model or run latis verify-step --approve-model-changes if authorized."
		h.Breaks = "Approving accepts verification over the modified transition model rather than the base model."
	case hasVacuity:
		h.Triage = model.TriageReachableViolation
		h.Fix = "Replace the vacuous or missing invariant with a non-trivial state predicate."
		h.Breaks = "The transition model may fail once the non-trivial invariant is checked."
	case reason == model.ReasonSpecWeakened:
		h.Triage = model.TriageSpecWeakened
		h.Fix = "Restore the tracked base invariants, temporal properties and assumptions."
		h.Breaks = "The transition model may need updates to satisfy the original specification."
	case reason == model.ReasonCounterexampleFound && failedInductive:
		h.Triage = model.TriageSolverUnknown
		if inductiveInv != "" {
			invArg := model.ShellArg(inductiveInv)
			h.Fix = "Run a bounded check from init by rerunning with --invariants " + invArg + " in place of --inductive-invariant " + invArg + " to determine reachability before editing invariants."
		} else {
			h.Fix = "Run a bounded check from init by rerunning with --invariants in place of --inductive-invariant to determine reachability before editing invariants."
		}
		h.Breaks = "Bounded model checking explores only up to the chosen step depth."
	case reason == model.ReasonCounterexampleFound:
		h.Triage = model.TriageReachableViolation
		h.Fix = "Fix the failing transition action or guard shown in the counterexample trace and re-verify."
		h.Breaks = "Restricting transitions may block previously allowed state changes or require updating callers."
	case reason == model.ReasonExecDisabled || reason == model.ReasonCheckerUnavailable:
		h.Fix = "Run quint typecheck and verify in a trusted environment with execution enabled."
		h.Breaks = "This executes the external Quint and Apalache or TLC checker toolchain."
	case reason == model.ReasonSolverBudgetExhausted:
		h.Fix = "Bound the state space, lower --max-steps, or split verification into smaller modules or properties."
		h.Breaks = "A smaller bound checks fewer reachable states."
	case reason == model.ReasonIncompleteInputs:
		h.Fix = "Resolve the input, cancellation, or checker condition described in the summary, then rerun."
		h.Breaks = "Providing missing inputs or fixing incomplete checker output may expose specification violations."
	default:
		h.Fix = "Fix the Quint specification syntax, imports, or checker diagnostics and re-verify."
		h.Breaks = "Changing specification declarations or imports may require updating dependent modules."
	}
	return h
}

// VerifyProject runs base-ref Quint spec anti-drift, static vacuity and syntax
// checks, and optional external `quint typecheck` + `quint verify` execution
// inside an isolated snapshot materialized strictly from the inspected bytes.
//
// Obligation.Evidence.Kind is always EvidenceSolverResult (never checked_proof_certificate).
// Pure-Go static failures use MethodDeterministicGitTree; NoExec, missing checker,
// and external quint runs use MethodWorkingDirCommand (environmental).
func VerifyProject(ctx context.Context, opts Options) Result {
	start := time.Now()

	obligationID := strings.TrimSpace(opts.ObligationID)
	if obligationID == "" {
		obligationID = DefaultObligationID
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	execCmd := opts.ExecCmd
	if execCmd == nil {
		execCmd = runBoundedCombined
	}

	var invariants []string
	var inductiveInv string
	var modelChanges []ModelChange
	var baseProj, headProj loadedProject
	var drift []DriftViolation
	var vacuity []VacuityViolation
	var ce *model.Counterexample
	var combined strings.Builder
	var failedInductive bool
	verMode := "bounded"

	finalize := func(
		outcome model.CheckOutcome,
		reason model.ReasonCode,
		method model.EvidenceMethod,
		summary string,
		unsupportedTag string,
		evidenceDigest string,
	) Result {
		assumptions := buildAssumptions(verMode, invariants, opts.MaxSteps, inductiveInv)
		if len(modelChanges) > 0 {
			assumptions = append(assumptions, receipt.ModelChangedAssumption)
			sort.Strings(assumptions)
		}
		var unsupported []string
		if unsupportedTag != "" {
			unsupported = []string{unsupportedTag}
		}
		ob := receipt.ObligationEntry{
			ID:              obligationID,
			ProvenanceClass: model.ProvenanceIndependentlyVerified,
			Method:          method,
			Outcome:         outcome,
			ReasonCode:      reason,
			Scope:           "quint-spec/v1",
			Engine: receipt.ObligationEngine{
				Name: "quint",
			},
			Coverage: receipt.ObligationCoverage{
				CompleteForScope: outcome == model.OutcomeProven,
				Unsupported:      unsupported,
			},
			Assumptions: assumptions,
			Evidence: receipt.ObligationEvidence{
				Kind:   model.EvidenceSolverResult,
				Digest: evidenceDigest,
			},
		}
		if ce != nil {
			if digest, err := receipt.CanonicalDigest(ce); err == nil {
				ob.CounterexampleDigest = digest
			}
		}
		return Result{
			Schema:              SchemaVersion,
			RepairHints:         opts.repairHints(outcome, reason, invariants, inductiveInv, len(vacuity) > 0, len(modelChanges) > 0, failedInductive),
			Outcome:             outcome,
			ReasonCode:          reason,
			Summary:             summary,
			VerificationMode:    verMode,
			Invariants:          slices.Clone(invariants),
			MaxSteps:            opts.MaxSteps,
			InductiveInvariant:  inductiveInv,
			FilesChecked:        len(headProj.files),
			DeclarationsChecked: len(headProj.decls),
			DriftViolations:     drift,
			VacuityViolations:   vacuity,
			ModelChanges:        modelChanges,
			Counterexample:      ce,
			BuildOutput:         model.TruncateUTF8(combined.String(), MaxBuildOutputBytes, "\n... (output truncated)"),
			ElapsedMS:           float64(time.Since(start).Microseconds()) / 1000.0,
			Obligation:          ob,
		}
	}

	var err error
	invariants, err = validateNameList("invariants", opts.Invariants)
	if err != nil {
		return finalize(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, err.Error(), "", "")
	}
	for _, inv := range invariants {
		if nameErr := ValidateInvariantName(inv); nameErr != nil {
			return finalize(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, nameErr.Error(), "", "")
		}
	}
	inductiveInv, err = validateSingleOptionalName("inductive_invariant", opts.InductiveInvariant)
	if err != nil {
		return finalize(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, err.Error(), "", "")
	}
	if inductiveInv != "" && len(invariants) > 0 {
		verMode = "inductive+bounded"
	} else if inductiveInv != "" {
		verMode = "inductive"
	}
	if opts.MaxSteps < 0 {
		return finalize(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, fmt.Sprintf("max_steps %d must be >= 0", opts.MaxSteps), "", "")
	}

	trackedNames := slices.Clone(invariants)
	if inductiveInv != "" {
		trackedNames = normalizeNameList(append(trackedNames, inductiveInv))
	}

	hasRepo := strings.TrimSpace(opts.RepoRoot) != ""
	hasBase := strings.TrimSpace(opts.BaseSHA) != ""
	hasHead := strings.TrimSpace(opts.HeadSHA) != ""
	gitMode := hasRepo && hasBase && hasHead

	if (hasBase || hasHead) && !gitMode {
		return finalize(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, "git anti-drift requires repo_root, base_sha, and head_sha together", "", "")
	}

	if gitMode {
		relDir, relErr := normalizeOptionalRelDir(opts.RelDir)
		if relErr != nil {
			return finalize(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, fmt.Sprintf("invalid quint project rel_dir: %v", relErr), "", "")
		}
		baseProj, err = loadProjectFromGitTree(ctx, opts.RepoRoot, opts.BaseSHA, relDir)
		if err != nil {
			return finalize(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, fmt.Sprintf("load base quint spec at %s: %v", gitutil.ShortSHA(opts.BaseSHA), err), "", "")
		}
		var hp loadedProject
		hp, err = loadProjectFromGitTree(ctx, opts.RepoRoot, opts.HeadSHA, relDir)
		if err != nil {
			msg := fmt.Sprintf("load head quint spec at %s: %v", gitutil.ShortSHA(opts.HeadSHA), err)
			if errors.Is(err, gitutil.ErrTreeIO) {
				return finalize(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, msg, "", "")
			}
			return finalize(model.OutcomeFailed, model.ReasonCertificateInvalid, model.MethodDeterministicGitTree, msg, "", "")
		}
		headProj = hp
	} else {
		if strings.TrimSpace(opts.ProjectDir) == "" {
			return finalize(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, "quint spec directory is empty", "", "")
		}
		var hp loadedProject
		hp, err = loadProjectFromDir(opts.ProjectDir)
		if err != nil {
			msg := fmt.Sprintf("load quint spec %q: %v", opts.ProjectDir, err)
			if errors.Is(err, errSpecIO) {
				return finalize(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, msg, "", "")
			}
			return finalize(model.OutcomeFailed, model.ReasonCertificateInvalid, model.MethodDeterministicGitTree, msg, "", "")
		}
		headProj = hp
	}

	digest := computeEvidenceDigest(headProj, invariants, opts.MaxSteps, inductiveInv)

	// Run base-ref anti-drift FIRST before vacuity, model-change tracking, NoExec, or quint lookup.
	if gitMode {
		if d := CompareSpecDeclarations(baseProj.decls, headProj.decls, trackedNames); len(d) > 0 {
			drift = d
			ce = buildDriftCounterexample(d)
			return finalize(model.OutcomeDisproven, model.ReasonSpecWeakened, model.MethodDeterministicGitTree, fmt.Sprintf("quint spec anti-drift failed (%d violation(s)): %s", len(d), d[0].Detail), "", digest)
		}
		modelChanges = detectModelChanges(&baseProj, &headProj, invariants, inductiveInv)
	}

	// Run static hygiene / vacuity guard before NoExec or quint lookup.
	if v := CheckVacuity(headProj.decls, trackedNames); len(v) > 0 {
		vacuity = v
		ce = buildVacuityCounterexample(v)
		return finalize(model.OutcomeDisproven, model.ReasonSpecWeakened, model.MethodDeterministicGitTree, fmt.Sprintf("quint spec vacuity check failed (%d violation(s)): %s", len(v), v[0].Detail), "", digest)
	}

	if len(headProj.files) == 0 {
		return finalize(model.OutcomeUnknown, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, "no .qnt files found in project", "no_quint_files", "")
	}

	// Verify relative imports stay inside the snapshot and property bindings are unambiguous and non-empty.
	if importErr := validateSnapshotImports(headProj); importErr != nil {
		return finalize(model.OutcomeFailed, model.ReasonCertificateInvalid, model.MethodDeterministicGitTree, importErr.Error(), "", digest)
	}
	invocations, selErr := buildVerifyInvocations(headProj, invariants, opts.MaxSteps, inductiveInv)
	if selErr != nil {
		return finalize(model.OutcomeFailed, model.ReasonCertificateInvalid, model.MethodDeterministicGitTree, selErr.Error(), "", digest)
	}
	if len(invocations) == 0 {
		return finalize(model.OutcomeUnknown, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, "no Quint invariants or temporal properties found to verify; pass --invariants or --inductive-invariant", "no_properties_selected", digest)
	}

	if opts.NoExec {
		return finalize(model.OutcomeUnknown, model.ReasonExecDisabled, model.MethodWorkingDirCommand, "execution disabled; static anti-drift and vacuity checks passed, quint typecheck and verify not run", "exec_disabled", digest)
	}

	quintPath, lookErr := lookPath("quint")
	if lookErr != nil || strings.TrimSpace(quintPath) == "" {
		return finalize(model.OutcomeUnknown, model.ReasonCheckerUnavailable, model.MethodWorkingDirCommand, "quint executable not found in PATH", "quint_unavailable", digest)
	}

	// Materialize an isolated private snapshot strictly from the inspected bytes.
	snapDir, snapErr := materializeSnapshot(headProj)
	if snapErr != nil {
		return finalize(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodWorkingDirCommand, fmt.Sprintf("materialize isolated quint snapshot: %v", snapErr), "", "")
	}
	defer func() { _ = os.RemoveAll(snapDir) }()

	// Create a private directory for --out-itf counterexample trace files.
	itfDir, itfDirErr := os.MkdirTemp("", "latis-quint-itf-*")
	if itfDirErr != nil {
		return finalize(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodWorkingDirCommand, fmt.Sprintf("create isolated quint ITF output directory: %v", itfDirErr), "", "")
	}
	defer func() { _ = os.RemoveAll(itfDir) }()

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Common failure/error classification shared by typecheck and verify steps.
	// phase: 0 = record rawOut + pre-trace checks, 1 = error checks, 2 = both.
	classifyCmd := func(step, target, rawOut, out string, runErr error, phase int) (Result, bool) {
		if phase != 1 {
			if s := strings.TrimSpace(rawOut); s != "" {
				if combined.Len() > 0 {
					combined.WriteByte('\n')
				}
				combined.WriteString(s)
			}
			if errors.Is(ctx.Err(), context.Canceled) {
				return finalize(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodWorkingDirCommand, "quint verification canceled", "", ""), true
			}
			if errors.Is(runCtx.Err(), context.DeadlineExceeded) || errors.Is(runErr, context.DeadlineExceeded) || hasTimeoutMarker(out) {
				return finalize(model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, model.MethodWorkingDirCommand, fmt.Sprintf("quint %s %s timed out after %s", step, target, timeout), "quint_timeout", ""), true
			}
			if hasInconclusiveMarker(out) {
				return finalize(model.OutcomeUnknown, model.ReasonIncompleteInputs, model.MethodWorkingDirCommand, fmt.Sprintf("quint %s %s returned inconclusive output", step, target), "inconclusive_quint_output", ""), true
			}
		}
		if phase != 0 {
			if hasCheckerErrorLine(out) {
				summary := fmt.Sprintf("quint %s %s output reported an error", step, target)
				if runErr != nil && !errors.Is(runErr, exec.ErrWaitDelay) && !errors.Is(runErr, errOutputTruncated) {
					summary = fmt.Sprintf("quint %s %s failed (%v): output reported an error", step, target, runErr)
				}
				return finalize(model.OutcomeFailed, model.ReasonCertificateInvalid, model.MethodWorkingDirCommand, summary, "", ""), true
			}
			if errors.Is(runErr, errOutputTruncated) {
				return finalize(model.OutcomeUnknown, model.ReasonIncompleteInputs, model.MethodWorkingDirCommand, fmt.Sprintf("quint %s %s output exceeded max capture size of %d bytes", step, target, maxCapturedCmdBytes), "truncated_checker_output", ""), true
			}
			if errors.Is(runErr, exec.ErrWaitDelay) {
				return finalize(model.OutcomeUnknown, model.ReasonIncompleteInputs, model.MethodWorkingDirCommand, fmt.Sprintf("quint %s %s exited 0 but output pipes remained open past wait delay", step, target), "incomplete_checker_output", ""), true
			}
			if runErr != nil {
				return finalize(model.OutcomeFailed, model.ReasonCertificateInvalid, model.MethodWorkingDirCommand, fmt.Sprintf("quint %s %s failed: %v", step, target, runErr), "", ""), true
			}
		}
		return Result{}, false
	}

	// Step 1: typecheck every .qnt file inside the isolated snapshot in sorted order.
	for _, f := range headProj.files {
		rawOut, runErr := execCmd(runCtx, snapDir, quintPath, "typecheck", filepath.FromSlash(f.relPath))
		if res, done := classifyCmd("typecheck", f.relPath, rawOut, normalizeOutput(rawOut), runErr, 2); done {
			return res
		}
	}

	// Step 2: run quint verify with explicit --main (when inside a module) and explicit property flags.
	for idx, inv := range invocations {
		itfName := fmt.Sprintf("trace-%d.itf.json", idx)
		verifyArgs := append(slices.Clone(inv.args), "--out-itf="+filepath.Join(itfDir, itfName))
		rawOut, runErr := execCmd(runCtx, snapDir, quintPath, verifyArgs...)
		out := normalizeOutput(rawOut)
		if res, done := classifyCmd("verify", inv.relFile, rawOut, out, runErr, 0); done {
			return res
		}

		trace, traceSHA, itfExists, itfErr := readConfinedITFTrace(itfDir, itfName)
		isDeadlock := hasDeadlockMarker(out)
		if (itfExists && itfErr == nil) || isDeadlock || hasViolationTrace(out) || positiveViolationRe.MatchString(out) {
			failedInductive = inv.inductive
			kind, headResult := "invariant_violation", "invariant violated"
			summary := fmt.Sprintf("quint verify found counterexample for %s", verifyTargetLabel(inv))
			if isDeadlock {
				kind, headResult = "deadlock", "deadlock reached"
				summary = fmt.Sprintf("quint verify found deadlock in %s", inv.relFile)
			}
			if itfExists && itfErr == nil {
				ce = buildITFCounterexample(obligationID, inv.relFile, inv.property, kind, headResult, trace, traceSHA)
			} else {
				ce = buildTraceCounterexample(obligationID, inv.relFile, inv.property, kind, headResult, out)
				if itfErr != nil {
					ce.Input["itf_error"] = itfErr.Error()
				}
			}
			return finalize(model.OutcomeDisproven, model.ReasonCounterexampleFound, model.MethodWorkingDirCommand, summary, "", digest)
		}
		if itfExists {
			return finalize(model.OutcomeFailed, model.ReasonCertificateInvalid, model.MethodWorkingDirCommand, fmt.Sprintf("quint verify %s produced invalid ITF trace: %v", inv.relFile, itfErr), "", "")
		}
		if res, done := classifyCmd("verify", inv.relFile, "", out, runErr, 1); done {
			return res
		}
		if !hasAffirmativeSuccessMarker(out) {
			return finalize(model.OutcomeUnknown, model.ReasonIncompleteInputs, model.MethodWorkingDirCommand, fmt.Sprintf("quint verify %s exited 0 without recognized affirmative success output", inv.relFile), "unrecognized_quint_output", "")
		}
	}

	modeDesc := "bounded model check"
	switch verMode {
	case "inductive":
		modeDesc = "inductive invariant check"
	case "inductive+bounded":
		modeDesc = "inductive and bounded model check"
	}
	return finalize(
		model.OutcomeProven, model.ReasonNone, model.MethodWorkingDirCommand,
		fmt.Sprintf("quint typecheck and verify (%s) succeeded across %s", modeDesc, model.FormatCount(len(headProj.files), "file", "files")),
		"", digest,
	)
}

// resolveSnapshotImportPath validates confinement and resolves a Quint import
// path against present snapshot files, preferring clean+".qnt" (matching Quint's
// unconditional .qnt suffix append) and falling back to clean when clean already
// ends with ".qnt" and clean+".qnt" does not exist.
func resolveSnapshotImportPath(fromFile, imp string, present map[string]bool) (string, error) {
	if strings.ContainsRune(imp, 0) || strings.ContainsRune(imp, '\\') || path.IsAbs(imp) {
		return "", fmt.Errorf("quint spec %s imports disallowed path %q", fromFile, imp)
	}
	baseDir := path.Dir(fromFile)
	clean := path.Clean(path.Join(baseDir, imp))
	if baseDir == "." {
		clean = path.Clean(imp)
	}
	if _, err := receipt.ValidateConfinedRelPath(clean); err != nil {
		return "", fmt.Errorf("quint spec %s import %q escapes snapshot: %w", fromFile, imp, err)
	}
	if withExt := clean + ".qnt"; present[withExt] {
		return withExt, nil
	}
	if strings.HasSuffix(clean, ".qnt") && present[clean] {
		return clean, nil
	}
	return "", fmt.Errorf("quint spec %s imports missing snapshot file %q", fromFile, imp)
}

func validateSnapshotImports(proj loadedProject) error {
	present := make(map[string]bool, len(proj.files))
	for _, f := range proj.files {
		present[f.relPath] = true
	}
	for _, f := range proj.files {
		for _, imp := range f.parsed.Imports {
			if _, err := resolveSnapshotImportPath(f.relPath, imp, present); err != nil {
				return err
			}
		}
	}
	return nil
}

func materializeSnapshot(proj loadedProject) (string, error) {
	snapDir, err := os.MkdirTemp("", "latis-quint-snap-*")
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(snapDir)
		}
	}()
	for _, f := range proj.files {
		cleanRel, err := receipt.ValidateConfinedRelPath(f.relPath)
		if err != nil {
			return "", fmt.Errorf("invalid snapshot path %q: %w", f.relPath, err)
		}
		dest := filepath.Join(snapDir, filepath.FromSlash(cleanRel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return "", err
		}
		if err := os.WriteFile(dest, f.raw, 0o600); err != nil {
			return "", err
		}
	}
	ok = true
	return snapDir, nil
}

type verifyInvocation struct {
	relFile   string
	property  string
	inductive bool
	args      []string
}

func buildVerifyInvocations(proj loadedProject, invariants []string, maxSteps int, inductiveInv string) ([]verifyInvocation, error) {
	var out []verifyInvocation
	appendInvocation := func(d Declaration, flagName string) {
		args := []string{"verify", filepath.FromSlash(d.File)}
		if d.Module != "" {
			args = append(args, "--main="+d.Module)
		}
		// Use TLC backend for temporal properties so unattended runs do not prompt under Apalache.
		if flagName == "--temporal" {
			args = append(args, "--backend=tlc")
		}
		args = append(args, flagName+"="+d.Name)
		if maxSteps > 0 {
			args = append(args, "--max-steps="+strconv.Itoa(maxSteps))
		}
		out = append(out, verifyInvocation{
			relFile:   d.File,
			property:  d.FullName,
			inductive: flagName == "--inductive-invariant",
			args:      args,
		})
	}

	if inductiveInv != "" {
		d, err := resolveUniqueDeclaration(proj.decls, inductiveInv)
		if err != nil {
			return nil, fmt.Errorf("inductive invariant %q: %w", inductiveInv, err)
		}
		appendInvocation(d, "--inductive-invariant")
	}
	for _, inv := range invariants {
		d, err := resolveUniqueDeclaration(proj.decls, inv)
		if err != nil {
			return nil, fmt.Errorf("invariant %q: %w", inv, err)
		}
		flagName := "--invariant"
		if d.Kind == DeclTemporal {
			flagName = "--temporal"
		}
		appendInvocation(d, flagName)
	}
	if inductiveInv != "" || len(invariants) > 0 {
		return out, nil
	}

	// Default selection: explicitly pass every discovered native invariant, invariant-named val, and temporal property.
	var selected []Declaration
	for _, d := range proj.decls {
		if d.Kind == DeclInvariant || d.Kind == DeclTemporal || (d.Kind == DeclVal && IsInvariantNamedVal(d.Name)) {
			selected = append(selected, d)
		}
	}
	sort.Slice(selected, func(i, j int) bool {
		if selected[i].File != selected[j].File {
			return selected[i].File < selected[j].File
		}
		if selected[i].Module != selected[j].Module {
			return selected[i].Module < selected[j].Module
		}
		if selected[i].Name != selected[j].Name {
			return selected[i].Name < selected[j].Name
		}
		return selected[i].Line < selected[j].Line
	})
	for _, d := range selected {
		flagName := "--invariant"
		if d.Kind == DeclTemporal {
			flagName = "--temporal"
		}
		appendInvocation(d, flagName)
	}
	return out, nil
}

func resolveUniqueDeclaration(decls []Declaration, target string) (Declaration, error) {
	var exact []Declaration
	for _, d := range decls {
		if d.FullName == target {
			exact = append(exact, d)
		}
	}
	if len(exact) == 1 {
		return exact[0], nil
	}
	if len(exact) > 1 {
		return Declaration{}, fmt.Errorf("ambiguous declaration matching %q (%d definitions)", target, len(exact))
	}
	if strings.Contains(target, ".") {
		return Declaration{}, fmt.Errorf("declaration %q not found", target)
	}
	var short []Declaration
	for _, d := range decls {
		if d.Name == target {
			short = append(short, d)
		}
	}
	if len(short) == 1 {
		return short[0], nil
	}
	if len(short) > 1 {
		return Declaration{}, fmt.Errorf("ambiguous unqualified declaration %q (%d definitions); qualify with module name", target, len(short))
	}
	return Declaration{}, fmt.Errorf("declaration %q not found", target)
}

func buildAssumptions(verMode string, invariants []string, maxSteps int, inductiveInv string) []string {
	assumptions := []string{"checker:quint"}
	switch verMode {
	case "inductive":
		assumptions = append(assumptions,
			"mode:inductive_invariant",
			"inductive_invariant:"+inductiveInv,
		)
	case "inductive+bounded":
		assumptions = append(assumptions,
			"mode:inductive_invariant",
			"mode:bounded_model_check",
			"bounded_not_unbounded_proof",
			"inductive_invariant:"+inductiveInv,
		)
	default:
		assumptions = append(assumptions,
			"mode:bounded_model_check",
			"bounded_not_unbounded_proof",
		)
	}
	if maxSteps > 0 {
		assumptions = append(assumptions, "max_steps:"+strconv.Itoa(maxSteps))
	} else if verMode != "inductive" {
		assumptions = append(assumptions, "max_steps:quint_default")
	}
	if len(invariants) > 0 {
		assumptions = append(assumptions, "invariants:"+strings.Join(invariants, ","))
	}
	sort.Strings(assumptions)
	return assumptions
}

func buildDriftCounterexample(drift []DriftViolation) *model.Counterexample {
	first := drift[0]
	return &model.Counterexample{
		ObligationID: AntiDriftObligationID,
		Summary:      fmt.Sprintf("%s: %s", first.Name, first.Detail),
		Input: map[string]any{
			"kind":       first.Kind,
			"name":       first.Name,
			"decl_kind":  string(first.DeclKind),
			"base_file":  first.BaseFile,
			"head_file":  first.HeadFile,
			"violations": len(drift),
		},
		BaseResult:              nonEmptyOr(first.BaseSignature, "<absent>"),
		HeadResult:              nonEmptyOr(first.HeadSignature, "<deleted>"),
		ReproducibleInEvaluator: true,
	}
}

func buildVacuityCounterexample(vacuity []VacuityViolation) *model.Counterexample {
	first := vacuity[0]
	return &model.Counterexample{
		ObligationID: AntiDriftObligationID,
		Summary:      fmt.Sprintf("%s: %s", first.Name, first.Detail),
		Input: map[string]any{
			"kind":       first.Kind,
			"name":       first.Name,
			"file":       first.File,
			"line":       first.Line,
			"violations": len(vacuity),
		},
		BaseResult:              "non-vacuous invariant required",
		HeadResult:              nonEmptyOr(first.Body, "<missing>"),
		ReproducibleInEvaluator: true,
	}
}

func verifyTargetLabel(inv verifyInvocation) string {
	if inv.property != "" {
		return fmt.Sprintf("%s (%s)", inv.relFile, inv.property)
	}
	return inv.relFile
}

func buildITFCounterexample(obligationID, relFile, prop, kind, headResult string, trace *DeltaTrace, traceSHA string) *model.Counterexample {
	ce := buildTraceCounterexample(obligationID, relFile, prop, kind, headResult, "")
	ce.Input["trace_format"] = "itf"
	ce.Input["trace_sha256"] = traceSHA
	ce.Input["step_count"] = trace.StepCount
	ce.Input["vars"] = trace.Vars
	ce.Input["delta_trace"] = trace.Steps
	ce.Input["trace"] = FormatDeltaTraceText(trace)
	if trace.Truncated {
		ce.Input["trace_truncated"] = true
	}
	ce.ReproducibleInEvaluator = true
	return ce
}

func buildTraceCounterexample(obligationID, relFile, prop, kind, headResult, output string) *model.Counterexample {
	snippet := model.TruncateUTF8(strings.TrimSpace(output), MaxBuildOutputBytes, "\n... (output truncated)")
	input := map[string]any{
		"file":  relFile,
		"kind":  kind,
		"trace": snippet,
	}
	if prop != "" {
		input["property"] = prop
	}
	summary := fmt.Sprintf("quint verify found %s in %s", headResult, relFile)
	if prop != "" {
		summary = fmt.Sprintf("quint verify %s for %s in %s", headResult, prop, relFile)
	}
	return &model.Counterexample{
		ObligationID:            obligationID,
		Summary:                 summary,
		Input:                   input,
		BaseResult:              "property holds",
		HeadResult:              headResult,
		ReproducibleInEvaluator: hasParsedStateTrace(output),
	}
}

func nonEmptyOr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func hasParsedStateTrace(output string) bool {
	lines := strings.Split(output, "\n")
	for i, line := range lines {
		if state0HeaderInlineRe.MatchString(line) {
			return true
		}
		if state0HeaderBareRe.MatchString(line) {
			for j := i + 1; j < len(lines); j++ {
				if strings.TrimSpace(lines[j]) == "" {
					continue
				}
				if stateAssignmentLineRe.MatchString(lines[j]) {
					return true
				}
				break
			}
		}
	}
	return false
}

func hasDeadlockMarker(output string) bool {
	lower := strings.ToLower(output)
	for _, line := range strings.Split(lower, "\n") {
		scrubbed := benignDeadlockRe.ReplaceAllString(line, "")
		if strings.Contains(scrubbed, "reached a deadlock") ||
			strings.Contains(scrubbed, "deadlock reached") ||
			strings.Contains(scrubbed, "found a deadlock") ||
			strings.Contains(scrubbed, "[violation] deadlock") {
			return true
		}
	}
	return false
}

func hasViolationTrace(output string) bool {
	lower := strings.ToLower(output)
	for _, line := range strings.Split(lower, "\n") {
		// Strip only the benign phrase: a violation can share its line.
		scrubbed := benignViolationRe.ReplaceAllString(line, "")
		if strings.Contains(scrubbed, "[violation]") ||
			strings.Contains(scrubbed, "invariant violated") ||
			strings.Contains(scrubbed, "property violated") ||
			strings.Contains(scrubbed, "counterexample") ||
			strings.Contains(scrubbed, "an example execution:") {
			return true
		}
	}
	return false
}

func hasCheckerErrorLine(output string) bool {
	return slices.ContainsFunc(strings.Split(output, "\n"), checkerErrorLineRe.MatchString)
}

func hasTimeoutMarker(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "timed out") ||
		strings.Contains(lower, "timeout exceeded") ||
		strings.Contains(lower, "solver timeout") ||
		strings.Contains(lower, "out of memory") ||
		strings.Contains(lower, "outofmemoryerror")
}

func hasInconclusiveMarker(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "inconclusive") ||
		strings.Contains(lower, "unknown result") ||
		strings.Contains(lower, "could not verify") ||
		strings.Contains(lower, "verification incomplete") ||
		strings.Contains(lower, "not verified")
}

func hasAffirmativeSuccessMarker(output string) bool {
	if positiveViolationRe.MatchString(output) {
		return false
	}
	for _, line := range strings.Split(output, "\n") {
		if affirmativeSuccessRe.MatchString(line) {
			return true
		}
	}
	return false
}

func normalizeOptionalRelDir(relDir string) (string, error) {
	trimmed := strings.TrimSpace(relDir)
	if trimmed == "" || trimmed == "." {
		return "", nil
	}
	return receipt.ValidateConfinedRelPath(trimmed)
}

func loadProjectFromGitTree(ctx context.Context, repoRoot, treeRef, relDir string) (loadedProject, error) {
	tree := gitutil.NewSSHTree(ctx, repoRoot, treeRef)
	paths, err := tree.ListPaths()
	if err != nil {
		return loadedProject{}, err
	}

	prefix := ""
	if relDir != "" {
		prefix = relDir + "/"
	}

	var proj loadedProject
	for _, p := range paths {
		if prefix != "" && !strings.HasPrefix(p, prefix) {
			continue
		}
		localRel := strings.TrimPrefix(p, prefix)
		if slices.Contains(strings.Split(localRel, "/"), ".git") {
			continue
		}
		if !strings.HasSuffix(localRel, ".qnt") {
			continue
		}
		if len(proj.files) >= MaxSpecFiles {
			return loadedProject{}, fmt.Errorf("quint project exceeds max file count of %d", MaxSpecFiles)
		}
		data, isSym, _, readErr := tree.ReadEntryBounded(p, MaxSpecFileBytes)
		if readErr != nil {
			return loadedProject{}, fmt.Errorf("read %s: %w", p, readErr)
		}
		if isSym {
			return loadedProject{}, fmt.Errorf("quint spec %q must not be a symlink", localRel)
		}
		parsed, parseErr := ParseSpec(localRel, data)
		if parseErr != nil {
			return loadedProject{}, parseErr
		}
		proj.files = append(proj.files, loadedSpecFile{
			relPath: localRel,
			digest:  receipt.SHA256Digest(data),
			raw:     data,
			parsed:  parsed,
		})
		proj.decls = append(proj.decls, parsed.Declarations...)
	}

	sort.Slice(proj.files, func(i, j int) bool {
		return proj.files[i].relPath < proj.files[j].relPath
	})
	return proj, nil
}

func loadProjectFromDir(projectDir string) (loadedProject, error) {
	if strings.ContainsRune(projectDir, 0) {
		return loadedProject{}, errors.New("project directory contains NUL byte")
	}
	cleanRoot := filepath.Clean(projectDir)
	rootInfo, err := os.Lstat(cleanRoot)
	if err != nil {
		return loadedProject{}, fmt.Errorf("%w: stat project directory %q: %w", errSpecIO, projectDir, err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return loadedProject{}, fmt.Errorf("project directory %q must be a real directory", projectDir)
	}

	root, err := os.OpenRoot(cleanRoot)
	if err != nil {
		return loadedProject{}, fmt.Errorf("%w: open project root %q: %w", errSpecIO, projectDir, err)
	}
	defer func() { _ = root.Close() }()

	openedInfo, err := root.Stat(".")
	if err != nil {
		return loadedProject{}, fmt.Errorf("%w: stat opened project root %q: %w", errSpecIO, projectDir, err)
	}
	if !openedInfo.IsDir() || !os.SameFile(rootInfo, openedInfo) {
		return loadedProject{}, fmt.Errorf("project directory %q changed during open", projectDir)
	}

	var proj loadedProject
	if walkErr := walkConfinedQuintRoot(root, "", &proj); walkErr != nil {
		return loadedProject{}, walkErr
	}
	sort.Slice(proj.files, func(i, j int) bool {
		return proj.files[i].relPath < proj.files[j].relPath
	})
	return proj, nil
}

func walkConfinedQuintRoot(cur *os.Root, relPrefix string, proj *loadedProject) error {
	dirFile, err := cur.Open(".")
	if err != nil {
		return fmt.Errorf("%w: open directory %q: %w", errSpecIO, relPrefix, err)
	}
	entries, readDirErr := dirFile.ReadDir(-1)
	closeErr := dirFile.Close()
	if readDirErr != nil {
		return fmt.Errorf("%w: read directory %q: %w", errSpecIO, relPrefix, readDirErr)
	}
	if closeErr != nil {
		return fmt.Errorf("%w: close directory %q: %w", errSpecIO, relPrefix, closeErr)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	for _, entry := range entries {
		name := entry.Name()
		if name == ".git" {
			continue
		}
		rel := name
		if relPrefix != "" {
			rel = relPrefix + "/" + name
		}

		info, statErr := cur.Lstat(name)
		if statErr != nil {
			return fmt.Errorf("%w: stat %q: %w", errSpecIO, rel, statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink %q is rejected inside confined quint project root", rel)
		}
		if info.IsDir() {
			if subErr := walkSubdir(cur, name, rel, info, proj); subErr != nil {
				return subErr
			}
			continue
		}
		if !info.Mode().IsRegular() || !strings.HasSuffix(name, ".qnt") {
			continue
		}
		if len(proj.files) >= MaxSpecFiles {
			return fmt.Errorf("quint project exceeds max file count of %d", MaxSpecFiles)
		}
		if err := loadSpecFileFromRoot(cur, name, rel, info, proj); err != nil {
			return err
		}
	}
	return nil
}

func walkSubdir(parent *os.Root, name, rel string, expectedInfo os.FileInfo, proj *loadedProject) error {
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return fmt.Errorf("%w: open subdirectory %q: %w", errSpecIO, rel, err)
	}
	defer func() { _ = sub.Close() }()

	subInfo, err := sub.Stat(".")
	if err != nil {
		return fmt.Errorf("%w: stat opened subdirectory %q: %w", errSpecIO, rel, err)
	}
	if !subInfo.IsDir() || !os.SameFile(expectedInfo, subInfo) {
		return fmt.Errorf("subdirectory %q changed during open", rel)
	}
	return walkConfinedQuintRoot(sub, rel, proj)
}

func loadSpecFileFromRoot(root *os.Root, name, rel string, expectedInfo os.FileInfo, proj *loadedProject) error {
	f, err := root.Open(name)
	if err != nil {
		return fmt.Errorf("%w: read %q: %w", errSpecIO, rel, err)
	}
	defer func() { _ = f.Close() }()

	openedInfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("%w: read %q: %w", errSpecIO, rel, err)
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(expectedInfo, openedInfo) {
		return fmt.Errorf("read %q: file changed or is not regular", rel)
	}
	if openedInfo.Size() > MaxSpecFileBytes {
		return fmt.Errorf("read %q: exceeds max size of %d bytes", rel, MaxSpecFileBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxSpecFileBytes+1))
	if err != nil {
		return fmt.Errorf("%w: read %q: %w", errSpecIO, rel, err)
	}
	if int64(len(data)) > MaxSpecFileBytes {
		return fmt.Errorf("read %q: exceeds max size of %d bytes", rel, MaxSpecFileBytes)
	}
	parsed, parseErr := ParseSpec(rel, data)
	if parseErr != nil {
		return parseErr
	}
	proj.files = append(proj.files, loadedSpecFile{
		relPath: rel,
		digest:  receipt.SHA256Digest(data),
		raw:     data,
		parsed:  parsed,
	})
	proj.decls = append(proj.decls, parsed.Declarations...)
	return nil
}

// captureBudget is the byte limit shared by one command's stdout and stderr.
type captureBudget struct {
	mu        sync.Mutex
	remaining int
	truncated bool
}

type boundedBuffer struct {
	budget *captureBudget
	buf    bytes.Buffer
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.budget.mu.Lock()
	defer b.budget.mu.Unlock()
	origLen := len(p)
	if origLen > b.budget.remaining {
		b.budget.truncated = true
		p = p[:b.budget.remaining]
	}
	b.budget.remaining -= len(p)
	_, _ = b.buf.Write(p)
	return origLen, nil
}

// join puts stderr on its own line so unterminated stdout cannot hide a
// line-anchored diagnostic.
func (c *captureBudget) join(stdout, stderr *boundedBuffer) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if stdout.buf.Len() == 0 || stderr.buf.Len() == 0 {
		return stdout.buf.String() + stderr.buf.String(), c.truncated
	}
	return stdout.buf.String() + "\n" + stderr.buf.String(), c.truncated
}

func runBoundedCombined(ctx context.Context, workDir, exe string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = workDir
	configureCmdProcessGroup(cmd)
	budget := &captureBudget{remaining: maxCapturedCmdBytes}
	stdout, stderr := &boundedBuffer{budget: budget}, &boundedBuffer{budget: budget}
	err := supervisedRunner{}.run(ctx, cmd, stdout, stderr)
	text, truncated := budget.join(stdout, stderr)
	if truncated && (err == nil || errors.Is(err, exec.ErrWaitDelay)) {
		return text, errOutputTruncated
	}
	return text, err
}

func computeEvidenceDigest(proj loadedProject, invariants []string, maxSteps int, inductiveInv string) string {
	type fileDigest struct {
		Path   string `json:"path"`
		Digest string `json:"digest"`
	}
	files := make([]fileDigest, len(proj.files))
	for i, f := range proj.files {
		files[i] = fileDigest{Path: f.relPath, Digest: f.digest}
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].Path < files[j].Path
	})

	payload := struct {
		Files              []fileDigest `json:"files"`
		Invariants         []string     `json:"invariants,omitempty"`
		MaxSteps           int          `json:"max_steps,omitempty"`
		InductiveInvariant string       `json:"inductive_invariant,omitempty"`
	}{
		Files:              files,
		Invariants:         slices.Clone(invariants),
		MaxSteps:           maxSteps,
		InductiveInvariant: inductiveInv,
	}
	digest, err := receipt.CanonicalDigest(payload)
	if err != nil {
		return ""
	}
	return digest
}
