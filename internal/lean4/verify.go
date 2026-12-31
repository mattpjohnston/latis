package lean4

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
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const (
	maxCapturedCmdBytes         = 4 * 1024 * 1024
	cmdWaitDelay                = 5 * time.Second
	maxErrorLineBytes           = 512
	maxExtraSnapshotBytes int64 = 64 * 1024 * 1024
)

var newlineNormalizer = strings.NewReplacer("\r\n", "\n", "\r", "\n")

type loadedLeanFile struct {
	relPath string
	digest  string
	raw     []byte
	parsed  ParsedFile
}

type loadedFileDigest struct {
	relPath string
	digest  string
}

type loadedExtraFile struct {
	relPath string
	digest  string
	raw     []byte
}

type loadedProject struct {
	files                []loadedLeanFile
	lakefiles            []loadedFileDigest
	extraFiles           []loadedExtraFile
	extraBytes           int64
	hasLakefileLean      bool
	rootLakeLeanBytes    []byte
	hasLakefileTOML      bool
	rootLakeTOMLStripped string
	rootLakeTOMLBytes    []byte
	hasToolchain         bool
	toolchainRaw         []byte
	hasLakeManifest      bool
	lakeManifestBytes    []byte
	lakeConfig           lakeProjectConfig
	decls                []Declaration
	sorries              []SorryMatch
	forbiddenMeta        []ForbiddenConstruct
	toolchain            string
}

func hasDisallowedAxiomViolation(violations []AxiomViolation) bool {
	for _, v := range violations {
		if v.Kind == "sorry_axiom" || v.Kind == "unapproved_axiom" {
			return true
		}
	}
	return false
}

func (opts *Options) repairHints(
	outcome model.CheckOutcome,
	reason model.ReasonCode,
	hasDrift, hasDisallowedAxioms, hasAxiomReportGap, hasSorriesOrMeta, hasUnimported, hasModelChanges bool,
) model.RepairHints {
	if outcome.IsSatisfied() && !hasModelChanges {
		return model.RepairHints{}
	}
	cmd := model.ProofCommand{
		Name: "lean", Path: opts.ProjectDir, Repo: opts.RepoRoot, Base: opts.BaseSHA, Head: opts.HeadSHA,
		NoExec: opts.NoExec, ObligationID: opts.ObligationID,
	}
	// Git mode may build in a detached temp worktree; anchor the rerun to the repository path.
	if opts.RepoRoot != "" {
		cmd.Path = ""
		if opts.RelDir != "" && opts.RelDir != "." {
			cmd.Path = filepath.Join(opts.RepoRoot, filepath.FromSlash(opts.RelDir))
		}
	}
	var args []string
	if len(opts.ApprovedAxioms) > 0 {
		args = append(args, "--axioms", strings.Join(opts.ApprovedAxioms, ","))
	}
	if len(opts.RootModules) > 0 {
		args = append(args, "--roots", strings.Join(opts.RootModules, ","))
	}
	if opts.RequireWitnesses {
		args = append(args, "--require-witnesses")
	}
	h := model.RepairHints{Verify: cmd.Rerun(args...), Triage: model.TriageSolverUnknown}
	switch {
	case outcome.IsSatisfied() && hasModelChanges:
		h.Triage = model.TriageModelChanged
		h.Fix = "Review the disclosed model_changes and either restore the base definitions or run latis verify-step --approve-model-changes if authorized."
		h.Breaks = "Approving accepts verification over the modified Lean model definitions rather than the base model."
	case reason == model.ReasonSpecWeakened || hasDrift:
		h.Triage = model.TriageSpecWeakened
		h.Fix = "Restore the tracked base theorem signatures and remove any unapproved axioms."
		h.Breaks = "Existing proofs may need updates to establish the original theorem statements."
	case hasDisallowedAxioms:
		h.Triage = model.TriageReachableViolation
		h.Fix = "Eliminate unapproved or sorry axioms from the reported theorems, or restore the approved axiom list if authorized."
		h.Breaks = "Removing custom axioms may require constructive proofs or additional lemmas."
	case hasAxiomReportGap:
		h.Triage = model.TriageSolverUnknown
		h.Fix = "Inspect the Lean axiom audit output and build artifacts for missing or conflicting theorem reports, then rerun."
		h.Breaks = "Rebuilding or cleaning stale artifacts may increase verification time."
	case hasSorriesOrMeta:
		h.Triage = model.TriageReachableViolation
		h.Fix = "Replace sorry/admit placeholders and remove forbidden metaprogramming, init, or FFI constructs."
		h.Breaks = "Incomplete theorems will fail lake build until fully proved."
	case hasUnimported:
		h.Triage = model.TriageReachableViolation
		h.Fix = "Import the reported modules from a verified root module, pass --roots explicitly, or remove unused .lean files."
		h.Breaks = "Importing extra modules includes their declarations and axioms in the build and audit."
	case reason == model.ReasonExecDisabled || reason == model.ReasonCheckerUnavailable:
		h.Fix = "Run lake build and #print axioms in a trusted environment with execution enabled."
		h.Breaks = "This executes the external Lake and Lean toolchain on the project."
	case reason == model.ReasonSolverBudgetExhausted:
		h.Fix = "Split or simplify heavy proof targets and reduce tactic search cost, then rerun."
		h.Breaks = "Refactoring proofs may require restructuring helper lemmas."
	case reason == model.ReasonIncompleteInputs:
		h.Fix = "Resolve the input, cancellation, or checker condition described in the summary, then rerun."
		h.Breaks = "Fixing missing inputs or incomplete checker output may expose proof or audit failures."
	default:
		h.Fix = "Resolve the reported Lean build, witness, or project configuration diagnostics and re-verify."
		h.Breaks = "Updating proof files or Lake configuration may require rebuilding dependent modules."
	}
	return h
}

// VerifyProject runs the Lean 4 theorem-signature anti-drift gate, static sorry/admit
// scan, optional lake build, and `#print axioms` verification, returning a structured
// Result with a receipt-ready ObligationEntry.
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
	approvedAxioms, axiomCfgErr := resolveApprovedAxioms(opts.ApprovedAxioms)

	var headProj loadedProject
	var modAudit moduleAuditResult
	var declsAudited, verifiedTheorems int
	var witnessesVerified []string
	var modelChanges []ModelChange
	var sawRuntimeSorry bool

	finalize := func(
		outcome model.CheckOutcome,
		reason model.ReasonCode,
		summary string,
		drift []DriftViolation,
		axiomViolations []AxiomViolation,
		ce *model.Counterexample,
		buildOut string,
		unsupported []string,
		evidenceDigest string,
	) Result {
		assumptions := buildAssumptions(approvedAxioms, headProj.toolchain, opts.RootModules, opts.RequireWitnesses)
		if len(modelChanges) > 0 {
			assumptions = append(assumptions, receipt.ModelChangedAssumption)
			sort.Strings(assumptions)
			assumptions = slices.Compact(assumptions)
		}
		ob := receipt.ObligationEntry{
			ID:              obligationID,
			ProvenanceClass: model.ProvenanceIndependentlyVerified,
			Method:          model.MethodWorkingDirCommand,
			Outcome:         outcome,
			ReasonCode:      reason,
			Scope:           "lean4-project/v1",
			Engine: receipt.ObligationEngine{
				Name:    "lean4",
				Version: headProj.toolchain,
			},
			Coverage: receipt.ObligationCoverage{
				CompleteForScope: outcome == model.OutcomeProven,
				Unsupported:      unsupported,
			},
			Assumptions: assumptions,
			Evidence: receipt.ObligationEvidence{
				Kind:   model.EvidenceCheckedProofCertificate,
				Digest: evidenceDigest,
			},
		}
		if ce != nil {
			if digest, err := receipt.CanonicalDigest(ce); err == nil {
				ob.CounterexampleDigest = digest
			}
		}
		return Result{
			Schema: SchemaVersion,
			RepairHints: opts.repairHints(
				outcome,
				reason,
				len(drift) > 0,
				hasDisallowedAxiomViolation(axiomViolations),
				len(axiomViolations) > 0,
				len(headProj.sorries) > 0 || len(headProj.forbiddenMeta) > 0 || sawRuntimeSorry,
				len(modAudit.unimported) > 0,
				len(modelChanges) > 0,
			),
			Outcome:             outcome,
			ReasonCode:          reason,
			Summary:             summary,
			Toolchain:           headProj.toolchain,
			ApprovedAxioms:      approvedAxioms,
			RootModules:         slices.Clone(modAudit.rootModules),
			UnimportedModules:   slices.Clone(modAudit.unimported),
			TheoremsChecked:     verifiedTheorems,
			DeclarationsAudited: declsAudited,
			FilesChecked:        len(headProj.files),
			WitnessesVerified:   slices.Clone(witnessesVerified),
			DriftViolations:     drift,
			AxiomViolations:     axiomViolations,
			ModelChanges:        modelChanges,
			Counterexample:      ce,
			BuildOutput:         model.TruncateUTF8(buildOut, MaxBuildOutputBytes, "\n... (output truncated)"),
			ElapsedMS:           float64(time.Since(start).Microseconds()) / 1000.0,
			Obligation:          ob,
		}
	}
	failCert := func(msg, out, digest string) Result {
		return finalize(model.OutcomeFailed, model.ReasonCertificateInvalid, msg, nil, nil, nil, out, nil, digest)
	}

	if axiomCfgErr != nil {
		return failCert(axiomCfgErr.Error(), "", "")
	}

	hasRepo := strings.TrimSpace(opts.RepoRoot) != ""
	hasBase := strings.TrimSpace(opts.BaseSHA) != ""
	hasHead := strings.TrimSpace(opts.HeadSHA) != ""
	gitMode := hasRepo && hasBase && hasHead

	if (hasBase || hasHead) && !gitMode {
		return finalize(model.OutcomeError, model.ReasonIncompleteInputs, "git anti-drift requires repo_root, base_sha, and head_sha together", nil, nil, nil, "", nil, "")
	}

	var baseProj loadedProject
	var err error
	if gitMode {
		relDir, relErr := normalizeOptionalRelDir(opts.RelDir)
		if relErr != nil {
			return finalize(model.OutcomeError, model.ReasonIncompleteInputs, fmt.Sprintf("invalid lean project rel_dir: %v", relErr), nil, nil, nil, "", nil, "")
		}
		baseProj, err = loadProjectFromGitTree(ctx, opts.RepoRoot, opts.BaseSHA, relDir, false)
		if err != nil {
			return finalize(model.OutcomeError, model.ReasonIncompleteInputs, fmt.Sprintf("load base lean project at %s: %v", gitutil.ShortSHA(opts.BaseSHA), err), nil, nil, nil, "", nil, "")
		}
		headProj, err = loadProjectFromGitTree(ctx, opts.RepoRoot, opts.HeadSHA, relDir, true)
		if err != nil {
			return failCert(fmt.Sprintf("load head lean project at %s: %v", gitutil.ShortSHA(opts.HeadSHA), err), "", "")
		}
	} else {
		if strings.TrimSpace(opts.ProjectDir) == "" {
			return finalize(model.OutcomeError, model.ReasonIncompleteInputs, "lean4 project directory is empty", nil, nil, nil, "", nil, "")
		}
		headProj, err = loadProjectFromDir(opts.ProjectDir)
		if err != nil {
			return failCert(fmt.Sprintf("load lean project %q: %v", opts.ProjectDir, err), "", "")
		}
	}

	// Step B: ALWAYS run base-ref theorem-signature anti-drift FIRST before NoExec or lake lookup.
	if gitMode {
		drift := CompareSignatures(baseProj.decls, headProj.decls)
		if len(drift) > 0 {
			ce := buildDriftCounterexample(drift)
			return finalize(
				model.OutcomeDisproven, model.ReasonSpecWeakened,
				fmt.Sprintf("theorem-signature anti-drift failed (%d violation(s)): %s", len(drift), drift[0].Detail),
				drift, nil, ce, "", nil,
				computeEvidenceDigest(headProj, approvedAxioms, nil, modAudit, nil),
			)
		}
		modelChanges = detectModelChanges(&baseProj, &headProj)
	}

	modAudit = checkModuleImportCompleteness(headProj, opts.RootModules)

	if len(headProj.sorries) > 0 {
		first := headProj.sorries[0]
		summary := fmt.Sprintf("forbidden %q found in %s:%d", first.Token, first.File, first.Line)
		if first.Snippet != "" {
			summary = fmt.Sprintf("%s (%s)", summary, first.Snippet)
		}
		if len(headProj.sorries) > 1 {
			summary = fmt.Sprintf("%s (+%d more)", summary, len(headProj.sorries)-1)
		}
		return failCert(summary, "", computeEvidenceDigest(headProj, approvedAxioms, nil, modAudit, nil))
	}
	var staticErr string
	if len(headProj.forbiddenMeta) > 0 {
		first := headProj.forbiddenMeta[0]
		staticErr = fmt.Sprintf("forbidden metaprogramming/init construct %q found in %s:%d", first.Token, first.File, first.Line)
		if first.Snippet != "" {
			staticErr = fmt.Sprintf("%s (%s)", staticErr, first.Snippet)
		}
		if len(headProj.forbiddenMeta) > 1 {
			staticErr = fmt.Sprintf("%s (+%d more)", staticErr, len(headProj.forbiddenMeta)-1)
		}
	}
	if staticErr == "" && len(headProj.files) == 0 {
		return finalize(model.OutcomeUnknown, model.ReasonIncompleteInputs, "no .lean files found in project", nil, nil, nil, "", []string{"no_lean_files"}, "")
	}
	// Step C2 & C3: Enforce full-tree module import completeness and preliminary witness check statically.
	if staticErr == "" && modAudit.errDetail != "" {
		staticErr = modAudit.errDetail
	}
	if staticErr == "" && len(modAudit.unimported) > 0 {
		parts := make([]string, len(modAudit.unimported))
		for i, u := range modAudit.unimported {
			parts[i] = fmt.Sprintf("%s (%s)", u.Module, u.File)
		}
		staticErr = fmt.Sprintf("unimported Lean module(s) not reachable from verified root(s) [%s]: %s",
			strings.Join(modAudit.rootModules, ", "), strings.Join(parts, ", "))
	}
	if staticErr == "" && opts.RequireWitnesses && !hasStaticWitnessCandidate(headProj.decls) {
		staticErr = "--require-witnesses enabled: no public unconditional witness theorem candidate found"
	}
	if staticErr != "" {
		return failCert(staticErr, "", computeEvidenceDigest(headProj, approvedAxioms, nil, modAudit, nil))
	}

	// Step D: Respect NoExec after static anti-drift, sorry/admit, module completeness, and witness checks.
	if opts.NoExec {
		return finalize(
			model.OutcomeUnknown, model.ReasonExecDisabled,
			"execution disabled; static anti-drift and sorry/admit checks passed, lake build and #print axioms not run",
			nil, nil, nil, "", []string{"exec_disabled"},
			computeEvidenceDigest(headProj, approvedAxioms, nil, modAudit, nil),
		)
	}

	// Step E: Locate lake binary via LookPath.
	lakePath, lookErr := lookPath("lake")
	if lookErr != nil || strings.TrimSpace(lakePath) == "" {
		return finalize(
			model.OutcomeUnknown, model.ReasonCheckerUnavailable,
			"lake executable not found in PATH",
			nil, nil, nil, "", []string{"lake_unavailable"},
			computeEvidenceDigest(headProj, approvedAxioms, nil, modAudit, nil),
		)
	}

	origWorkDir := strings.TrimSpace(opts.ProjectDir)
	if origWorkDir == "" && gitMode {
		relDir, _ := normalizeOptionalRelDir(opts.RelDir)
		origWorkDir = filepath.Join(opts.RepoRoot, filepath.FromSlash(relDir))
	}
	info, statErr := os.Stat(origWorkDir)
	if statErr != nil || !info.IsDir() {
		return finalize(model.OutcomeError, model.ReasonIncompleteInputs, fmt.Sprintf("lean project build directory %q is unavailable", origWorkDir), nil, nil, nil, "", nil, "")
	}

	hasPkgs, pkgsErr := hasNonEmptyLakePackages(origWorkDir)
	if pkgsErr != nil {
		return failCert(pkgsErr.Error(), "", computeEvidenceDigest(headProj, approvedAxioms, nil, modAudit, nil))
	}

	execDir := origWorkDir
	workspaceMode := headProj.lakeConfig.hasRequire || hasPkgs
	if !workspaceMode {
		snapDir, snapErr := materializeLeanSnapshot(headProj)
		if snapErr != nil {
			return finalize(model.OutcomeError, model.ReasonIncompleteInputs, fmt.Sprintf("materialize isolated lean snapshot: %v", snapErr), nil, nil, nil, "", nil, "")
		}
		defer func() { _ = os.RemoveAll(snapDir) }()
		execDir = snapDir
	} else if preErr := checkWorkDirPreBuildClean(origWorkDir); preErr != nil {
		return failCert(preErr.Error(), "", computeEvidenceDigest(headProj, approvedAxioms, nil, modAudit, nil))
	}

	// Step F: Invoke `lake [-R] build <targets...>` with bounded timeout, explicit arg slice, and scrubbed env.
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	buildArgs := make([]string, 0, len(modAudit.buildTargets)+2)
	if workspaceMode {
		buildArgs = append(buildArgs, "-R")
	}
	buildArgs = append(buildArgs, "build")
	buildArgs = append(buildArgs, modAudit.buildTargets...)
	buildOut, buildTruncated, buildSawSorry, buildErr := runBoundedCombined(runCtx, execDir, scrubbedLeanEnv("", ""), lakePath, buildArgs...)
	if errors.Is(ctx.Err(), context.Canceled) {
		return finalize(model.OutcomeError, model.ReasonIncompleteInputs, "lean4 verification canceled", nil, nil, nil, buildOut, nil, "")
	}
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return finalize(model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, fmt.Sprintf("lake build timed out after %s", timeout), nil, nil, nil, buildOut, []string{"lake_build_timeout"}, "")
	}

	if buildSawSorry || containsDeclarationUsesSorry(buildOut) {
		sawRuntimeSorry = true
		return failCert("lake build output reported declaration uses 'sorry' or 'admit'", buildOut, "")
	}

	if errLine := firstLeanErrorLine(buildOut); errLine != "" {
		return failCert(errorLineSummary("lake build", buildErr, errLine), buildOut, "")
	}
	if errors.Is(buildErr, exec.ErrWaitDelay) {
		return finalize(model.OutcomeUnknown, model.ReasonIncompleteInputs, "lake build exited 0 but output pipes remained open past wait delay", nil, nil, nil, buildOut, []string{"incomplete_checker_output"}, "")
	}
	if buildErr != nil {
		return failCert(fmt.Sprintf("lake build failed: %v", buildErr), buildOut, "")
	}
	if buildTruncated {
		return failCert(fmt.Sprintf("lake build output exceeded max capture size of %d bytes", maxCapturedCmdBytes), buildOut, "")
	}
	if shadowErr := checkLakeToolchainShadowing(execDir); shadowErr != nil {
		return failCert(shadowErr.Error(), buildOut, "")
	}
	trustedLeanPath, leanUnavailable, leanResolveErr := resolveTrustedLeanPath(execDir, origWorkDir, lakePath, lookPath)
	if leanUnavailable {
		return finalize(
			model.OutcomeUnknown, model.ReasonCheckerUnavailable,
			leanResolveErr.Error(),
			nil, nil, nil, buildOut, []string{"lean_unavailable"},
			computeEvidenceDigest(headProj, approvedAxioms, nil, modAudit, nil),
		)
	}
	if leanResolveErr != nil {
		return failCert(fmt.Sprintf("resolve trusted lean executable: %v", leanResolveErr), buildOut, "")
	}

	// Unified subprocess runner for scrubbed lake env probes and direct lean invocations.
	runToolSubcmd := func(label, stdinData, timeoutTag string, env []string, checkStdoutErr, isAxiomAudit bool, exe string, args ...string) (stdout, combined string, early *Result) {
		out, errOut, ioTruncated, sawSorry, cmdErr := runBoundedStdio(runCtx, execDir, stdinData, env, exe, args...)
		comb := joinNonEmpty(buildOut, out, errOut)
		if errors.Is(ctx.Err(), context.Canceled) {
			cancelLabel := label
			if isAxiomAudit {
				cancelLabel = "axiom check"
			}
			r := finalize(model.OutcomeError, model.ReasonIncompleteInputs, fmt.Sprintf("lean4 verification canceled during %s", cancelLabel), nil, nil, nil, comb, nil, "")
			return "", comb, &r
		}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			r := finalize(model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, fmt.Sprintf("%s timed out after %s", label, timeout), nil, nil, nil, comb, []string{timeoutTag}, "")
			return "", comb, &r
		}
		if isAxiomAudit && (sawSorry || containsDeclarationUsesSorry(out) || containsDeclarationUsesSorry(errOut)) {
			sawRuntimeSorry = true
			r := failCert("lean axiom check reported declaration uses 'sorry' or 'admit'", comb, "")
			return "", comb, &r
		}
		errCheckText := errOut
		if checkStdoutErr {
			errCheckText = joinNonEmpty(errOut, out)
		}
		if errLine := firstLeanErrorLine(errCheckText); errLine != "" {
			errLabel := label
			if isAxiomAudit {
				errLabel = "lean axiom check"
			}
			r := failCert(errorLineSummary(errLabel, cmdErr, errLine), comb, "")
			return "", comb, &r
		}
		if errors.Is(cmdErr, exec.ErrWaitDelay) {
			if isAxiomAudit {
				if captured := capturedAxiomViolations(out, approvedAxioms); len(captured) > 0 {
					r := finalize(model.OutcomeFailed, model.ReasonCertificateInvalid, fmt.Sprintf("axiom check failed (%d violation(s)): %s", len(captured), captured[0].Detail), nil, captured, nil, comb, nil, "")
					return "", comb, &r
				}
			}
			r := finalize(model.OutcomeUnknown, model.ReasonIncompleteInputs, fmt.Sprintf("%s exited 0 but output pipes remained open past wait delay", label), nil, nil, nil, comb, []string{"incomplete_checker_output"}, "")
			return "", comb, &r
		}
		if cmdErr != nil {
			r := failCert(fmt.Sprintf("%s failed: %v", label, cmdErr), comb, "")
			return "", comb, &r
		}
		if ioTruncated {
			truncLabel := label
			if isAxiomAudit {
				truncLabel = "#print axioms"
			}
			r := failCert(fmt.Sprintf("%s output exceeded max capture size of %d bytes", truncLabel, maxCapturedCmdBytes), comb, "")
			return "", comb, &r
		}
		return out, comb, nil
	}

	envArgs := []string{"env"}
	if workspaceMode {
		envArgs = []string{"-R", "env"}
	}
	envOut, _, envEarly := runToolSubcmd("lake env", "", "lean_env_timeout", scrubbedLeanEnv("", ""), false, false, lakePath, envArgs...)
	if envEarly != nil {
		return *envEarly
	}
	rawLeanPath, rawLeanSysroot, parseEnvErr := parseRawLakeEnvDump(execDir, origWorkDir, envOut)
	if parseEnvErr != nil {
		return failCert(parseEnvErr.Error(), buildOut, "")
	}
	libdirOut, _, libdirEarly := runToolSubcmd("lean --print-libdir", "", "lean_env_timeout", scrubbedLeanEnv("", rawLeanSysroot), true, false, trustedLeanPath, "--print-libdir")
	if libdirEarly != nil {
		return *libdirEarly
	}
	if leanPathErr := checkLakeRuntimeLeanPath(execDir, origWorkDir, rawLeanPath, libdirOut, !workspaceMode); leanPathErr != nil {
		return failCert(leanPathErr.Error(), buildOut, "")
	}
	leanEnv := scrubbedLeanEnv(rawLeanPath, rawLeanSysroot)

	// Step G1: Ephemeral all-declaration transitive axiom audit via direct `<trustedLeanPath> --stdin`
	// with a scrubbed environment (stripping LD_*/DYLD_* dynamic-linker vars) importing all
	// verified project modules at runtime and sweeping Lean.collectAxioms across all declarations.
	auditAxioms := map[string][]string{}
	var auditMeta auditSummaryMeta
	if len(modAudit.allModules) > 0 {
		auditScript, auditScriptErr := buildAllDeclAuditScript(modAudit.allModules, approvedAxioms, opts.RequireWitnesses)
		if auditScriptErr != nil {
			return failCert(fmt.Sprintf("build all-declaration axiom audit script: %v", auditScriptErr), buildOut, "")
		}
		auditStdout, combinedAuditOut, early := runToolSubcmd("lean axiom check", auditScript, "lean_axiom_timeout", leanEnv, true, true, trustedLeanPath, "--stdin")
		if early != nil {
			return *early
		}
		var auditParseErr error
		auditAxioms, auditMeta, auditParseErr = parseAllDeclAuditOutput(auditStdout)
		if auditParseErr != nil {
			return failCert(fmt.Sprintf("parse all-declaration axiom audit output: %v", auditParseErr), combinedAuditOut, "")
		}
		if !auditMeta.hasSummary {
			return failCert("all-declaration axiom audit missing terminal latis-audit-complete summary", combinedAuditOut, "")
		}
		if auditMeta.modules != len(modAudit.allModules) {
			return failCert(fmt.Sprintf("all-declaration axiom audit covered %d of %d project module(s)", auditMeta.modules, len(modAudit.allModules)), combinedAuditOut, "")
		}
		seenDecls := make(map[string]bool, len(headProj.decls))
		staticProjectDecls := 0
		for _, d := range headProj.decls {
			if _, ok := modAudit.fileModules[d.File]; !ok {
				continue
			}
			key := d.File + "\x00" + string(d.Kind) + "\x00" + d.FullName
			if d.Private {
				key += "\x00priv"
			}
			if !seenDecls[key] {
				seenDecls[key] = true
				staticProjectDecls++
			}
		}
		if auditMeta.declarations <= 0 {
			return failCert(fmt.Sprintf("all-declaration axiom audit reported 0 declarations across %d project module(s)", len(modAudit.allModules)), combinedAuditOut, "")
		}
		if auditMeta.declarations < len(auditAxioms) || auditMeta.declarations < staticProjectDecls {
			return failCert(fmt.Sprintf("all-declaration axiom audit understated declaration count (%d reported summary vs %d emitted, %d static)",
				auditMeta.declarations, len(auditAxioms), staticProjectDecls), combinedAuditOut, "")
		}
		declsAudited = auditMeta.declarations
	}

	// Step G2: Verify `#print axioms` for every declared public theorem/lemma via direct `<trustedLeanPath> --stdin`.
	script, publicTheorems, scriptErr := buildAxiomCheckScript(headProj.decls, modAudit.fileModules)
	if scriptErr != nil {
		return failCert(fmt.Sprintf("build #print axioms script: %v", scriptErr), buildOut, "")
	}
	publicCount := len(publicTheorems)
	declaredPublicSet := make(map[string]bool, publicCount)
	for _, name := range publicTheorems {
		declaredPublicSet[name] = true
	}

	parsedAxioms := map[string][]string{}
	if publicCount > 0 {
		stdout, combinedAxiomOut, early := runToolSubcmd("lean axiom check", script, "lean_axiom_timeout", leanEnv, true, true, trustedLeanPath, "--stdin")
		if early != nil {
			return *early
		}
		var parseErr error
		parsedAxioms, parseErr = ParsePrintAxiomsOutput(stdout)
		if parseErr != nil {
			return failCert(fmt.Sprintf("parse #print axioms output: %v", parseErr), combinedAxiomOut, "")
		}
		unexpected := make([]string, 0)
		for name := range parsedAxioms {
			if !declaredPublicSet[name] {
				unexpected = append(unexpected, name)
			}
		}
		if len(unexpected) > 0 {
			sort.Strings(unexpected)
			return failCert(fmt.Sprintf("#print axioms output reported unexpected undeclared theorem(s): %s", strings.Join(unexpected, ", ")), combinedAxiomOut, "")
		}
	}

	var evidenceAxioms map[string][]string
	if len(parsedAxioms) > 0 || len(auditAxioms) > 0 {
		evidenceAxioms = make(map[string][]string, len(parsedAxioms)+len(auditAxioms))
		for k, v := range auditAxioms {
			evidenceAxioms[k] = slices.Clone(v)
		}
		for k, v := range parsedAxioms {
			evidenceAxioms[k] = slices.Clone(v)
		}
	}
	var axiomViolations []AxiomViolation
	var hasHardAxiomFailure bool
	axiomViolations, hasHardAxiomFailure, verifiedTheorems = validateAxioms(
		headProj.decls, modAudit.fileModules, parsedAxioms, auditAxioms, approvedAxioms,
	)
	if hasHardAxiomFailure {
		return finalize(
			model.OutcomeFailed, model.ReasonCertificateInvalid,
			fmt.Sprintf("axiom check failed (%d violation(s)): %s", len(axiomViolations), axiomViolations[0].Detail),
			nil, axiomViolations, nil, buildOut, nil,
			computeEvidenceDigest(headProj, approvedAxioms, evidenceAxioms, modAudit, nil),
		)
	}
	if !opts.RequireWitnesses && len(auditMeta.witnesses) > 0 {
		return failCert(
			fmt.Sprintf("unexpected latis-audit-witness record(s) when --require-witnesses is disabled: %s", strings.Join(auditMeta.witnesses, ", ")),
			buildOut, computeEvidenceDigest(headProj, approvedAxioms, evidenceAxioms, modAudit, nil),
		)
	}
	// Restore the publicCount == 0 fail-closed guard after checking all private declarations for violations.
	if publicCount == 0 {
		return finalize(
			model.OutcomeUnknown, model.ReasonIncompleteInputs,
			"no public theorems or lemmas found to verify via #print axioms",
			nil, nil, nil, buildOut, []string{"no_public_theorems"},
			computeEvidenceDigest(headProj, approvedAxioms, evidenceAxioms, modAudit, nil),
		)
	}

	if opts.RequireWitnesses {
		approvedSet := approvedAxiomSet(approvedAxioms)
		var witnessErr string
		for _, w := range auditMeta.witnesses {
			pubAxs, inPub := parsedAxioms[w]
			auditAxs, inAudit := auditAxioms[w]
			switch {
			case !declaredPublicSet[w]:
				witnessErr = fmt.Sprintf("unexpected undeclared latis-audit-witness record %q", w)
			case !inPub || !inAudit:
				witnessErr = fmt.Sprintf("latis-audit-witness %q missing from axiom audit output", w)
			case len(forbiddenAxioms(w, pubAxs, approvedSet)) > 0 || len(forbiddenAxioms(w, auditAxs, approvedSet)) > 0:
				witnessErr = fmt.Sprintf("latis-audit-witness %q depends on unapproved or forbidden axioms", w)
			default:
				witnessesVerified = append(witnessesVerified, w)
			}
			if witnessErr != "" {
				break
			}
		}
		if witnessErr == "" && len(witnessesVerified) == 0 {
			witnessErr = "--require-witnesses enabled: Lean audit confirmed zero valid unconditional separating-example witnesses"
		}
		if witnessErr != "" {
			return failCert(witnessErr, buildOut, computeEvidenceDigest(headProj, approvedAxioms, evidenceAxioms, modAudit, nil))
		}
	}

	// Step H: All checks passed.
	summary := fmt.Sprintf("lake build and #print axioms verified %s across %s",
		model.FormatCount(verifiedTheorems, "theorem", "theorems"),
		model.FormatCount(len(headProj.files), "file", "files"))
	if len(modelChanges) > 0 {
		summary += fmt.Sprintf(" (WARNING: %s since base; owner review required)",
			model.FormatCount(len(modelChanges), "model change", "model changes"))
	}
	return finalize(
		model.OutcomeProven, model.ReasonNone,
		summary,
		nil, nil, nil, buildOut, nil,
		computeEvidenceDigest(headProj, approvedAxioms, evidenceAxioms, modAudit, witnessesVerified),
	)
}

func buildAssumptions(approvedAxioms []string, toolchain string, rootModules []string, requireWitnesses bool) []string {
	assumptions := []string{
		"lean-axioms:" + strings.Join(approvedAxioms, ","),
	}
	if toolchain != "" {
		assumptions = append(assumptions, "lean-toolchain:"+toolchain)
	}
	if len(rootModules) > 0 {
		roots := make([]string, 0, len(rootModules))
		for _, r := range rootModules {
			if trimmed := strings.TrimSpace(r); trimmed != "" {
				roots = append(roots, trimmed)
			}
		}
		sort.Strings(roots)
		roots = slices.Compact(roots)
		if len(roots) > 0 {
			assumptions = append(assumptions, "lean-roots:"+strings.Join(roots, ","))
		}
	}
	if requireWitnesses {
		assumptions = append(assumptions, "lean-require-witnesses:true")
	}
	sort.Strings(assumptions)
	return assumptions
}

func normalizeOptionalRelDir(relDir string) (string, error) {
	trimmed := strings.TrimSpace(relDir)
	if trimmed == "" || trimmed == "." {
		return "", nil
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", errors.New("rel_dir contains NUL byte")
	}
	if strings.ContainsRune(trimmed, '\\') {
		return "", fmt.Errorf("rel_dir %q must not contain backslashes", relDir)
	}
	if len(trimmed) >= 2 && ((trimmed[0] >= 'a' && trimmed[0] <= 'z') || (trimmed[0] >= 'A' && trimmed[0] <= 'Z')) && trimmed[1] == ':' {
		return "", fmt.Errorf("rel_dir %q must not contain a drive prefix", relDir)
	}
	if strings.HasPrefix(trimmed, "/") || filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("rel_dir %q must be relative", relDir)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", fmt.Errorf("rel_dir %q must not contain parent traversal", relDir)
		}
	}
	clean := path.Clean(trimmed)
	if clean == "." {
		return "", nil
	}
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("rel_dir %q is invalid", relDir)
	}
	return clean, nil
}

func loadProjectFromGitTree(ctx context.Context, repoRoot, treeRef, relDir string, readToolchain bool) (loadedProject, error) {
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
	toolchainPath := "lean-toolchain"
	if prefix != "" {
		toolchainPath = prefix + "lean-toolchain"
	}

	for _, p := range paths {
		if prefix != "" && !strings.HasPrefix(p, prefix) {
			continue
		}
		localRel := strings.TrimPrefix(p, prefix)
		segs := strings.Split(localRel, "/")
		for _, seg := range segs {
			if seg == ".lake" {
				return loadedProject{}, fmt.Errorf("tracked .lake artifact %q is forbidden in git-verified lean project", localRel)
			}
		}
		if len(segs) > 0 && segs[0] == ".git" {
			continue
		}
		if readToolchain && isForbiddenLeanBuildArtifact(path.Base(localRel)) {
			return loadedProject{}, fmt.Errorf("tracked Lean build artifact %q is forbidden in git-verified lean project", localRel)
		}
		if readToolchain && p == toolchainPath {
			data, isSym, _, readErr := tree.ReadEntry(p)
			if readErr != nil {
				return loadedProject{}, fmt.Errorf("read %s: %w", p, readErr)
			}
			if isSym {
				return loadedProject{}, fmt.Errorf("%s must not be a symlink", p)
			}
			tc, tcErr := parseToolchainBytes(data)
			if tcErr != nil {
				return loadedProject{}, fmt.Errorf("invalid %s: %w", p, tcErr)
			}
			proj.toolchain = tc
			proj.hasToolchain = true
			proj.toolchainRaw = data
			continue
		}
		if readToolchain && path.Clean(localRel) == "lake-manifest.json" {
			data, isSym, _, readErr := tree.ReadEntryBounded(p, MaxLeanFileBytes)
			if readErr != nil {
				return loadedProject{}, fmt.Errorf("read %s: %w", p, readErr)
			}
			if isSym {
				return loadedProject{}, fmt.Errorf("%s must not be a symlink", p)
			}
			proj.hasLakeManifest = true
			proj.lakeManifestBytes = data
			continue
		}
		if readToolchain && path.Base(localRel) == "lakefile.toml" {
			data, isSym, _, readErr := tree.ReadEntry(p)
			if readErr != nil {
				return loadedProject{}, fmt.Errorf("read %s: %w", p, readErr)
			}
			if isSym {
				return loadedProject{}, fmt.Errorf("lakefile %q must not be a symlink", localRel)
			}
			if lakeErr := proj.recordLakefileTOML(localRel, data); lakeErr != nil {
				return loadedProject{}, lakeErr
			}
			continue
		}
		if !strings.HasSuffix(localRel, ".lean") {
			if !readToolchain {
				continue
			}
			cleanRel, relErr := receipt.ValidateConfinedRelPath(localRel)
			if relErr != nil {
				return loadedProject{}, fmt.Errorf("invalid project file path %q: %w", localRel, relErr)
			}
			if len(proj.extraFiles) >= MaxLeanFiles {
				return loadedProject{}, fmt.Errorf("project extra file %q exceeds max extra file count of %d", cleanRel, MaxLeanFiles)
			}
			data, isSym, _, readErr := tree.ReadEntryBounded(p, MaxLeanFileBytes)
			if readErr != nil {
				if errors.Is(readErr, gitutil.ErrTooLarge) {
					return loadedProject{}, fmt.Errorf("project file %q exceeds max file size of %d bytes", cleanRel, MaxLeanFileBytes)
				}
				return loadedProject{}, fmt.Errorf("read %s: %w", p, readErr)
			}
			if isSym {
				continue
			}
			if extraErr := proj.recordExtraFile(cleanRel, data); extraErr != nil {
				return loadedProject{}, extraErr
			}
			continue
		}
		if len(proj.files) >= MaxLeanFiles {
			return loadedProject{}, fmt.Errorf("lean project exceeds max file count of %d", MaxLeanFiles)
		}
		data, isSym, _, readErr := tree.ReadEntry(p)
		if readErr != nil {
			return loadedProject{}, fmt.Errorf("read %s: %w", p, readErr)
		}
		if isSym {
			return loadedProject{}, fmt.Errorf("lean file %q must not be a symlink", localRel)
		}
		if leanErr := proj.recordLeanFile(localRel, data, readToolchain); leanErr != nil {
			return loadedProject{}, leanErr
		}
	}

	if readToolchain {
		if cfgErr := resolveActiveLakeConfig(&proj); cfgErr != nil {
			return loadedProject{}, cfgErr
		}
	}
	return proj, nil
}

func (p *loadedProject) recordLakefileTOML(relPath string, data []byte) error {
	lakeForbidden, strippedTOML, lakeErr := scanLakefileTOMLStripped(relPath, data)
	if lakeErr != nil {
		return lakeErr
	}
	p.lakefiles = append(p.lakefiles, loadedFileDigest{
		relPath: relPath,
		digest:  receipt.SHA256Digest(data),
	})
	p.forbiddenMeta = append(p.forbiddenMeta, lakeForbidden...)
	if path.Clean(relPath) == "lakefile.toml" {
		p.hasLakefileTOML = true
		p.rootLakeTOMLStripped = strippedTOML
		p.rootLakeTOMLBytes = data
	} else if _, dirErr := parseLakefileTOMLConfigFromStripped(relPath, strippedTOML, true); dirErr != nil {
		return dirErr
	}
	return nil
}

func (p *loadedProject) recordExtraFile(cleanRel string, data []byte) error {
	if p.extraBytes+int64(len(data)) > maxExtraSnapshotBytes {
		return fmt.Errorf("project file %q exceeds max total extra snapshot size of %d bytes", cleanRel, maxExtraSnapshotBytes)
	}
	p.extraFiles = append(p.extraFiles, loadedExtraFile{
		relPath: cleanRel,
		digest:  receipt.SHA256Digest(data),
		raw:     data,
	})
	p.extraBytes += int64(len(data))
	return nil
}

func (p *loadedProject) recordLeanFile(relPath string, data []byte, headMode bool) error {
	parsed, parseErr := ExtractDeclarations(relPath, data)
	if parseErr != nil {
		return parseErr
	}
	var rawBytes []byte
	if headMode {
		rawBytes = data
	}
	p.files = append(p.files, loadedLeanFile{
		relPath: relPath,
		digest:  receipt.SHA256Digest(data),
		raw:     rawBytes,
		parsed:  parsed,
	})
	p.decls = append(p.decls, parsed.Declarations...)
	p.sorries = append(p.sorries, parsed.SorryMatches...)
	p.forbiddenMeta = append(p.forbiddenMeta, parsed.ForbiddenConstructs...)
	if headMode && path.Base(relPath) == "lakefile.lean" {
		lakeForbidden, lakeErr := scanLakefileLean(relPath, data)
		if lakeErr != nil {
			return lakeErr
		}
		p.forbiddenMeta = append(p.forbiddenMeta, lakeForbidden...)
		if path.Clean(relPath) == "lakefile.lean" {
			p.hasLakefileLean = true
			p.rootLakeLeanBytes = data
		} else if _, dirErr := parseLakefileLeanConfig(relPath, data, true); dirErr != nil {
			return dirErr
		}
	}
	return nil
}

func openConfinedRoot(projectDir string) (*os.Root, error) {
	if strings.ContainsRune(projectDir, 0) {
		return nil, errors.New("project directory contains NUL byte")
	}
	cleanRoot := filepath.Clean(projectDir)
	rootInfo, err := os.Lstat(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("stat project directory %q: %w", projectDir, err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return nil, fmt.Errorf("project directory %q must be a real directory", projectDir)
	}

	root, err := os.OpenRoot(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("open project root %q: %w", projectDir, err)
	}
	openedInfo, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("stat opened project root %q: %w", projectDir, err)
	}
	if !openedInfo.IsDir() || !os.SameFile(rootInfo, openedInfo) {
		_ = root.Close()
		return nil, fmt.Errorf("project directory %q changed during open", projectDir)
	}
	return root, nil
}

func openConfinedSubdir(parent *os.Root, name, rel string, expectedInfo os.FileInfo) (*os.Root, error) {
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return nil, fmt.Errorf("open subdirectory %q: %w", rel, err)
	}
	subInfo, err := sub.Stat(".")
	if err != nil {
		_ = sub.Close()
		return nil, fmt.Errorf("stat opened subdirectory %q: %w", rel, err)
	}
	if !subInfo.IsDir() || !os.SameFile(expectedInfo, subInfo) {
		_ = sub.Close()
		return nil, fmt.Errorf("subdirectory %q changed during open", rel)
	}
	return sub, nil
}

func readSortedRootDir(cur *os.Root, relPrefix string) ([]os.DirEntry, error) {
	dirFile, err := cur.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open directory %q: %w", relPrefix, err)
	}
	entries, readErr := dirFile.ReadDir(-1)
	closeErr := dirFile.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read directory %q: %w", relPrefix, readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close directory %q: %w", relPrefix, closeErr)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})
	return entries, nil
}

func loadProjectFromDir(projectDir string) (loadedProject, error) {
	root, err := openConfinedRoot(projectDir)
	if err != nil {
		return loadedProject{}, err
	}
	defer func() { _ = root.Close() }()

	var proj loadedProject
	// Optional lean-toolchain at root (reject symlinks and oversize files).
	if tcInfo, tcStatErr := root.Lstat("lean-toolchain"); tcStatErr == nil {
		if tcInfo.Mode()&os.ModeSymlink != 0 || !tcInfo.Mode().IsRegular() {
			return loadedProject{}, errors.New("lean-toolchain must be a regular file (symlinks rejected)")
		}
		data, readErr := readRegularFileFromRoot(root, "lean-toolchain", tcInfo, MaxToolchainBytes)
		if readErr != nil {
			return loadedProject{}, fmt.Errorf("read lean-toolchain: %w", readErr)
		}
		tc, tcErr := parseToolchainBytes(data)
		if tcErr != nil {
			return loadedProject{}, fmt.Errorf("invalid lean-toolchain: %w", tcErr)
		}
		proj.toolchain = tc
		proj.hasToolchain = true
		proj.toolchainRaw = data
	} else if !errors.Is(tcStatErr, os.ErrNotExist) {
		return loadedProject{}, fmt.Errorf("stat lean-toolchain: %w", tcStatErr)
	}

	// Optional lake-manifest.json at root (regular, non-symlink, <= MaxLeanFileBytes).
	if mfInfo, mfStatErr := root.Lstat("lake-manifest.json"); mfStatErr == nil {
		if mfInfo.Mode()&os.ModeSymlink != 0 || !mfInfo.Mode().IsRegular() {
			return loadedProject{}, errors.New("lake-manifest.json must be a regular file (symlinks rejected)")
		}
		data, readErr := readRegularFileFromRoot(root, "lake-manifest.json", mfInfo, MaxLeanFileBytes)
		if readErr != nil {
			return loadedProject{}, fmt.Errorf("read lake-manifest.json: %w", readErr)
		}
		proj.hasLakeManifest = true
		proj.lakeManifestBytes = data
	} else if !errors.Is(mfStatErr, os.ErrNotExist) {
		return loadedProject{}, fmt.Errorf("stat lake-manifest.json: %w", mfStatErr)
	}

	if walkErr := walkConfinedLeanRoot(root, "", &proj); walkErr != nil {
		return loadedProject{}, walkErr
	}
	if cfgErr := resolveActiveLakeConfig(&proj); cfgErr != nil {
		return loadedProject{}, cfgErr
	}
	return proj, nil
}

func walkConfinedLeanRoot(cur *os.Root, relPrefix string, proj *loadedProject) error {
	entries, err := readSortedRootDir(cur, relPrefix)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		name := entry.Name()
		if relPrefix == "" && name == ".git" {
			continue
		}
		rel := name
		if relPrefix != "" {
			rel = relPrefix + "/" + name
		}

		info, statErr := cur.Lstat(name)
		if statErr != nil {
			return fmt.Errorf("stat %q: %w", rel, statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink %q is rejected inside confined lean project root", rel)
		}
		if name == ".lake" {
			if info.IsDir() {
				sub, subErr := openConfinedSubdir(cur, name, rel, info)
				if subErr != nil {
					return subErr
				}
				scanErr := walkConfinedArtifacts(sub, rel, false, false)
				_ = sub.Close()
				if scanErr != nil {
					return scanErr
				}
			}
			continue
		}
		if info.IsDir() {
			sub, subErr := openConfinedSubdir(cur, name, rel, info)
			if subErr != nil {
				return subErr
			}
			walkErr := walkConfinedLeanRoot(sub, rel, proj)
			_ = sub.Close()
			if walkErr != nil {
				return walkErr
			}
			continue
		}
		if isSharedLibraryFile(name) {
			return fmt.Errorf("shared library %q is forbidden inside lean project", rel)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if name == "lakefile.toml" {
			data, readErr := readRegularFileFromRoot(cur, name, info, MaxLeanFileBytes)
			if readErr != nil {
				return fmt.Errorf("read %q: %w", rel, readErr)
			}
			if lakeErr := proj.recordLakefileTOML(rel, data); lakeErr != nil {
				return lakeErr
			}
			continue
		}
		if !strings.HasSuffix(name, ".lean") {
			if rel == "lean-toolchain" || rel == "lake-manifest.json" || isForbiddenLeanBuildArtifact(name) {
				continue
			}
			cleanRel, relErr := receipt.ValidateConfinedRelPath(rel)
			if relErr != nil {
				return fmt.Errorf("invalid project file path %q: %w", rel, relErr)
			}
			if len(proj.extraFiles) >= MaxLeanFiles {
				return fmt.Errorf("project extra file %q exceeds max extra file count of %d", cleanRel, MaxLeanFiles)
			}
			if info.Size() > MaxLeanFileBytes {
				return fmt.Errorf("project file %q exceeds max file size of %d bytes", cleanRel, MaxLeanFileBytes)
			}
			if proj.extraBytes+info.Size() > maxExtraSnapshotBytes {
				return fmt.Errorf("project file %q exceeds max total extra snapshot size of %d bytes", cleanRel, maxExtraSnapshotBytes)
			}
			data, readErr := readRegularFileFromRoot(cur, name, info, MaxLeanFileBytes)
			if readErr != nil {
				return fmt.Errorf("read %q: %w", cleanRel, readErr)
			}
			if extraErr := proj.recordExtraFile(cleanRel, data); extraErr != nil {
				return extraErr
			}
			continue
		}
		if len(proj.files) >= MaxLeanFiles {
			return fmt.Errorf("lean project exceeds max file count of %d", MaxLeanFiles)
		}
		data, readErr := readRegularFileFromRoot(cur, name, info, MaxLeanFileBytes)
		if readErr != nil {
			return fmt.Errorf("read %q: %w", rel, readErr)
		}
		if leanErr := proj.recordLeanFile(rel, data, true); leanErr != nil {
			return leanErr
		}
	}
	return nil
}

func materializeLeanSnapshot(proj loadedProject) (string, error) {
	snapDir, err := os.MkdirTemp("", "latis-lean-snap-*")
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(snapDir)
		}
	}()
	writeOne := func(rel string, data []byte) error {
		clean, vErr := receipt.ValidateConfinedRelPath(rel)
		if vErr != nil {
			return fmt.Errorf("invalid snapshot path %q: %w", rel, vErr)
		}
		dest := filepath.Join(snapDir, filepath.FromSlash(clean))
		if mkErr := os.MkdirAll(filepath.Dir(dest), 0o700); mkErr != nil {
			return mkErr
		}
		return os.WriteFile(dest, data, 0o600)
	}
	for _, f := range proj.files {
		if err := writeOne(f.relPath, f.raw); err != nil {
			return "", err
		}
	}
	for _, ef := range proj.extraFiles {
		if err := writeOne(ef.relPath, ef.raw); err != nil {
			return "", err
		}
	}
	if proj.hasToolchain {
		if err := writeOne("lean-toolchain", proj.toolchainRaw); err != nil {
			return "", err
		}
	}
	if proj.hasLakefileTOML {
		if err := writeOne("lakefile.toml", proj.rootLakeTOMLBytes); err != nil {
			return "", err
		}
	}
	if proj.hasLakeManifest {
		if err := writeOne("lake-manifest.json", proj.lakeManifestBytes); err != nil {
			return "", err
		}
	}
	ok = true
	return snapDir, nil
}

func readRegularFileFromRoot(root *os.Root, name string, expectedInfo os.FileInfo, maxBytes int64) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	openedInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(expectedInfo, openedInfo) {
		return nil, fmt.Errorf("%q changed or is not a regular file", name)
	}
	if openedInfo.Size() > maxBytes {
		return nil, fmt.Errorf("%q exceeds max size of %d bytes", name, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%q exceeds max size of %d bytes", name, maxBytes)
	}
	return data, nil
}

func parseToolchainBytes(data []byte) (string, error) {
	if int64(len(data)) > MaxToolchainBytes {
		return "", fmt.Errorf("exceeds max size of %d bytes", MaxToolchainBytes)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return "", errors.New("contains NUL byte")
	}
	if !utf8.Valid(data) {
		return "", errors.New("contains invalid UTF-8")
	}
	trimmed := strings.TrimSpace(string(data))
	if strings.ContainsAny(trimmed, "\r\n") {
		return "", errors.New("must be a single line")
	}
	return trimmed, nil
}

func buildAxiomCheckScript(decls []Declaration, fileModules map[string]string) (script string, publicTheorems []string, err error) {
	var modules []string
	var theorems []string
	seenMod := make(map[string]bool)
	seenThm := make(map[string]bool)

	for _, d := range decls {
		if d.Kind != DeclTheorem && d.Kind != DeclLemma {
			continue
		}
		if d.Private {
			continue
		}
		if !isSafeLeanQualifiedName(d.FullName) {
			return "", nil, fmt.Errorf("unsafe theorem name %q for #print axioms", d.FullName)
		}
		modName := fileModules[d.File]
		if modName == "" {
			var modErr error
			modName, modErr = moduleNameFromRelPath(d.File)
			if modErr != nil {
				return "", nil, fmt.Errorf("derive module name for %q: %w", d.File, modErr)
			}
		}
		if !seenMod[modName] {
			seenMod[modName] = true
			modules = append(modules, modName)
		}
		if !seenThm[d.FullName] {
			seenThm[d.FullName] = true
			theorems = append(theorems, d.FullName)
		}
	}

	sort.Strings(modules)
	sort.Strings(theorems)

	var b strings.Builder
	for _, mod := range modules {
		fmt.Fprintf(&b, "import %s\n", mod)
	}
	for _, thm := range theorems {
		fmt.Fprintf(&b, "#print axioms %s\n", thm)
	}
	return b.String(), theorems, nil
}

func moduleNameFromRelPath(relPath string) (string, error) {
	slashed := strings.TrimPrefix(filepath.ToSlash(relPath), "./")
	if !strings.HasSuffix(slashed, ".lean") {
		return "", fmt.Errorf("path %q does not end with .lean", relPath)
	}
	stem := strings.TrimSuffix(slashed, ".lean")
	parts := strings.Split(stem, "/")
	for _, seg := range parts {
		if seg == "" || strings.ContainsRune(seg, '.') {
			return "", fmt.Errorf("path %q contains invalid module segment %q", relPath, seg)
		}
		if !isSafeLeanIdentSegment(seg) {
			return "", fmt.Errorf("path %q segment %q is not a safe Lean identifier", relPath, seg)
		}
	}
	mod := strings.Join(parts, ".")
	if !isSafeLeanQualifiedName(mod) {
		return "", fmt.Errorf("derived module name %q is not a safe Lean identifier", mod)
	}
	return mod, nil
}

// captureBudget is a captured-byte limit that several streams can share.
type captureBudget struct {
	mu        sync.Mutex
	remaining int
	truncated bool
}

type boundedBuffer struct {
	budget   *captureBudget
	buf      bytes.Buffer
	tail     string
	sawSorry bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.budget.mu.Lock()
	defer b.budget.mu.Unlock()

	origLen := len(p)
	if !b.sawSorry {
		window := b.tail + string(p)
		if containsDeclarationUsesSorry(window) {
			b.sawSorry = true
		}
		const overlap = 64
		if len(window) > overlap {
			b.tail = window[len(window)-overlap:]
		} else {
			b.tail = window
		}
	}
	if origLen > b.budget.remaining {
		b.budget.truncated = true
		p = p[:b.budget.remaining]
	}
	b.budget.remaining -= len(p)
	_, _ = b.buf.Write(p)
	return origLen, nil
}

func (b *boundedBuffer) snapshot() (text string, truncated, sawSorry bool) {
	b.budget.mu.Lock()
	defer b.budget.mu.Unlock()
	return b.buf.String(), b.budget.truncated, b.sawSorry
}

func newLakeCmd(ctx context.Context, workDir, exe string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = workDir
	procGroup{}.configure(cmd)
	return cmd
}

// runBoundedCombined joins stdout and stderr on separate lines, so unterminated
// stdout cannot hide a line-anchored diagnostic on stderr.
func runBoundedCombined(ctx context.Context, workDir string, env []string, exe string, args ...string) (outStr string, truncated, sawSorry bool, err error) {
	cmd := newLakeCmd(ctx, workDir, exe, args...)
	if env != nil {
		cmd.Env = env
	}
	budget := &captureBudget{remaining: maxCapturedCmdBytes}
	outBuf, errBuf := &boundedBuffer{budget: budget}, &boundedBuffer{budget: budget}
	runErr := supervisedRunner{}.run(ctx, cmd, outBuf, errBuf)
	outText, trunc, outSorry := outBuf.snapshot()
	errText, _, errSorry := errBuf.snapshot()
	return joinNonEmpty(outText, errText), trunc, outSorry || errSorry, runErr
}

func runBoundedStdio(ctx context.Context, workDir, stdin string, env []string, exe string, args ...string) (stdout, stderr string, truncated, sawSorry bool, err error) {
	cmd := newLakeCmd(ctx, workDir, exe, args...)
	if env != nil {
		cmd.Env = env
	}
	cmd.Stdin = strings.NewReader(stdin)
	outBuf := &boundedBuffer{budget: &captureBudget{remaining: maxCapturedCmdBytes}}
	errBuf := &boundedBuffer{budget: &captureBudget{remaining: maxCapturedCmdBytes}}
	runErr := supervisedRunner{}.run(ctx, cmd, outBuf, errBuf)
	outText, outTrunc, outSorry := outBuf.snapshot()
	errText, errTrunc, errSorry := errBuf.snapshot()
	return outText, errText, outTrunc || errTrunc, outSorry || errSorry, runErr
}

func errorLineSummary(step string, runErr error, errLine string) string {
	if runErr != nil && !errors.Is(runErr, exec.ErrWaitDelay) {
		return fmt.Sprintf("%s failed (%v): output reported an error: %s", step, runErr, errLine)
	}
	return fmt.Sprintf("%s output reported an error: %s", step, errLine)
}

func firstLeanErrorLine(output string) string {
	for _, line := range strings.Split(normalizeOutput(output), "\n") {
		if trimmed := strings.TrimSpace(line); isLeanDiagnosticErrorLine(trimmed) {
			const ellipsis = "..."
			return model.TruncateUTF8(trimmed, maxErrorLineBytes-len(ellipsis), ellipsis)
		}
	}
	return ""
}

func joinNonEmpty(parts ...string) string {
	var nonEmpty []string
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			nonEmpty = append(nonEmpty, trimmed)
		}
	}
	return strings.Join(nonEmpty, "\n")
}

func computeEvidenceDigest(
	proj loadedProject,
	approvedAxioms []string,
	parsedAxioms map[string][]string,
	modAudit moduleAuditResult,
	witnessesVerified []string,
) string {
	type fileDigest struct {
		Path   string `json:"path"`
		Digest string `json:"digest"`
	}
	files := make([]fileDigest, 0, len(proj.files)+len(proj.lakefiles)+len(proj.extraFiles))
	seen := make(map[string]bool, len(proj.files)+len(proj.lakefiles)+len(proj.extraFiles))
	for _, f := range proj.files {
		if seen[f.relPath] {
			continue
		}
		seen[f.relPath] = true
		files = append(files, fileDigest{Path: f.relPath, Digest: f.digest})
	}
	for _, lf := range proj.lakefiles {
		if seen[lf.relPath] {
			continue
		}
		seen[lf.relPath] = true
		files = append(files, fileDigest{Path: lf.relPath, Digest: lf.digest})
	}
	for _, ef := range proj.extraFiles {
		if seen[ef.relPath] {
			continue
		}
		seen[ef.relPath] = true
		files = append(files, fileDigest{Path: ef.relPath, Digest: ef.digest})
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].Path < files[j].Path
	})

	payload := struct {
		Files             []fileDigest        `json:"files"`
		Toolchain         string              `json:"toolchain,omitempty"`
		ApprovedAxioms    []string            `json:"approved_axioms,omitempty"`
		RootModules       []string            `json:"root_modules,omitempty"`
		UnimportedModules []UnimportedModule  `json:"unimported_modules,omitempty"`
		TheoremAxioms     map[string][]string `json:"theorem_axioms,omitempty"`
		WitnessesVerified []string            `json:"witnesses_verified,omitempty"`
	}{
		Files:             files,
		Toolchain:         proj.toolchain,
		ApprovedAxioms:    slices.Clone(approvedAxioms),
		RootModules:       slices.Clone(modAudit.rootModules),
		UnimportedModules: slices.Clone(modAudit.unimported),
		TheoremAxioms:     parsedAxioms,
		WitnessesVerified: slices.Clone(witnessesVerified),
	}
	digest, err := receipt.CanonicalDigest(payload)
	if err != nil {
		return ""
	}
	return digest
}
