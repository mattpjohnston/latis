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
	maxCapturedCmdBytes = 4 * 1024 * 1024
	cmdWaitDelay        = 5 * time.Second
	maxErrorLineBytes   = 512
)

var newlineNormalizer = strings.NewReplacer("\r\n", "\n", "\r", "\n")

type loadedLeanFile struct {
	relPath string
	digest  string
	parsed  ParsedFile
}

type loadedFileDigest struct {
	relPath string
	digest  string
}

type loadedProject struct {
	files                []loadedLeanFile
	lakefiles            []loadedFileDigest
	hasLakefileLean      bool
	rootLakeLeanBytes    []byte
	hasLakefileTOML      bool
	rootLakeTOMLStripped string
	lakeConfig           lakeProjectConfig
	decls                []Declaration
	sorries              []SorryMatch
	forbiddenMeta        []ForbiddenConstruct
	toolchain            string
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

	var modAudit moduleAuditResult
	var declsAudited int
	var witnessesVerified []string

	finalize := func(
		outcome model.CheckOutcome,
		reason model.ReasonCode,
		summary string,
		toolchain string,
		filesChecked int,
		theoremsChecked int,
		drift []DriftViolation,
		axiomViolations []AxiomViolation,
		ce *model.Counterexample,
		buildOut string,
		complete bool,
		unsupported []string,
		evidenceDigest string,
	) Result {
		assumptions := buildAssumptions(approvedAxioms, toolchain, opts.RootModules, opts.RequireWitnesses)
		ob := receipt.ObligationEntry{
			ID:              obligationID,
			ProvenanceClass: model.ProvenanceIndependentlyVerified,
			Method:          model.MethodWorkingDirCommand,
			Outcome:         outcome,
			ReasonCode:      reason,
			Scope:           "lean4-project/v1",
			Engine: receipt.ObligationEngine{
				Name:    "lean4",
				Version: toolchain,
			},
			Coverage: receipt.ObligationCoverage{
				CompleteForScope: complete,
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
			Schema:              SchemaVersion,
			Outcome:             outcome,
			ReasonCode:          reason,
			Summary:             summary,
			Toolchain:           toolchain,
			ApprovedAxioms:      approvedAxioms,
			RootModules:         slices.Clone(modAudit.rootModules),
			UnimportedModules:   slices.Clone(modAudit.unimported),
			TheoremsChecked:     theoremsChecked,
			DeclarationsAudited: declsAudited,
			FilesChecked:        filesChecked,
			WitnessesVerified:   slices.Clone(witnessesVerified),
			DriftViolations:     drift,
			AxiomViolations:     axiomViolations,
			Counterexample:      ce,
			BuildOutput:         model.TruncateUTF8(buildOut, MaxBuildOutputBytes, "\n... (output truncated)"),
			ElapsedMS:           float64(time.Since(start).Microseconds()) / 1000.0,
			Obligation:          ob,
		}
	}

	if axiomCfgErr != nil {
		return finalize(
			model.OutcomeFailed, model.ReasonCertificateInvalid,
			axiomCfgErr.Error(),
			"", 0, 0, nil, nil, nil, "", false, nil, "",
		)
	}

	hasRepo := strings.TrimSpace(opts.RepoRoot) != ""
	hasBase := strings.TrimSpace(opts.BaseSHA) != ""
	hasHead := strings.TrimSpace(opts.HeadSHA) != ""
	gitMode := hasRepo && hasBase && hasHead

	if (hasBase || hasHead) && !gitMode {
		return finalize(
			model.OutcomeError, model.ReasonIncompleteInputs,
			"git anti-drift requires repo_root, base_sha, and head_sha together",
			"", 0, 0, nil, nil, nil, "", false, nil, "",
		)
	}

	var baseProj, headProj loadedProject
	var err error
	if gitMode {
		relDir, relErr := normalizeOptionalRelDir(opts.RelDir)
		if relErr != nil {
			return finalize(
				model.OutcomeError, model.ReasonIncompleteInputs,
				fmt.Sprintf("invalid lean project rel_dir: %v", relErr),
				"", 0, 0, nil, nil, nil, "", false, nil, "",
			)
		}
		baseProj, err = loadProjectFromGitTree(ctx, opts.RepoRoot, opts.BaseSHA, relDir, false)
		if err != nil {
			return finalize(
				model.OutcomeError, model.ReasonIncompleteInputs,
				fmt.Sprintf("load base lean project at %s: %v", gitutil.ShortSHA(opts.BaseSHA), err),
				"", 0, 0, nil, nil, nil, "", false, nil, "",
			)
		}
		headProj, err = loadProjectFromGitTree(ctx, opts.RepoRoot, opts.HeadSHA, relDir, true)
		if err != nil {
			return finalize(
				model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("load head lean project at %s: %v", gitutil.ShortSHA(opts.HeadSHA), err),
				"", 0, 0, nil, nil, nil, "", false, nil, "",
			)
		}
	} else {
		if strings.TrimSpace(opts.ProjectDir) == "" {
			return finalize(
				model.OutcomeError, model.ReasonIncompleteInputs,
				"lean4 project directory is empty",
				"", 0, 0, nil, nil, nil, "", false, nil, "",
			)
		}
		headProj, err = loadProjectFromDir(opts.ProjectDir)
		if err != nil {
			return finalize(
				model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("load lean project %q: %v", opts.ProjectDir, err),
				"", 0, 0, nil, nil, nil, "", false, nil, "",
			)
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
				headProj.toolchain, len(headProj.files), 0, drift, nil, ce, "", false, nil,
				computeEvidenceDigest(headProj, approvedAxioms, nil, modAudit, nil),
			)
		}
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
		return finalize(
			model.OutcomeFailed, model.ReasonCertificateInvalid,
			summary,
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, "", false, nil,
			computeEvidenceDigest(headProj, approvedAxioms, nil, modAudit, nil),
		)
	}
	if len(headProj.forbiddenMeta) > 0 {
		first := headProj.forbiddenMeta[0]
		summary := fmt.Sprintf("forbidden metaprogramming/init construct %q found in %s:%d", first.Token, first.File, first.Line)
		if first.Snippet != "" {
			summary = fmt.Sprintf("%s (%s)", summary, first.Snippet)
		}
		if len(headProj.forbiddenMeta) > 1 {
			summary = fmt.Sprintf("%s (+%d more)", summary, len(headProj.forbiddenMeta)-1)
		}
		return finalize(
			model.OutcomeFailed, model.ReasonCertificateInvalid,
			summary,
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, "", false, nil,
			computeEvidenceDigest(headProj, approvedAxioms, nil, modAudit, nil),
		)
	}

	if len(headProj.files) == 0 {
		return finalize(
			model.OutcomeUnknown, model.ReasonIncompleteInputs,
			"no .lean files found in project",
			headProj.toolchain, 0, 0, nil, nil, nil, "", false, []string{"no_lean_files"}, "",
		)
	}

	// Step C2: Enforce full-tree module import completeness statically (before NoExec or lake).
	if modAudit.errDetail != "" {
		return finalize(
			model.OutcomeFailed, model.ReasonCertificateInvalid,
			modAudit.errDetail,
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, "", false, nil,
			computeEvidenceDigest(headProj, approvedAxioms, nil, modAudit, nil),
		)
	}
	if len(modAudit.unimported) > 0 {
		parts := make([]string, len(modAudit.unimported))
		for i, u := range modAudit.unimported {
			parts[i] = fmt.Sprintf("%s (%s)", u.Module, u.File)
		}
		return finalize(
			model.OutcomeFailed, model.ReasonCertificateInvalid,
			fmt.Sprintf("unimported Lean module(s) not reachable from verified root(s) [%s]: %s",
				strings.Join(modAudit.rootModules, ", "), strings.Join(parts, ", ")),
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, "", false, nil,
			computeEvidenceDigest(headProj, approvedAxioms, nil, modAudit, nil),
		)
	}

	// Step C3: Preliminary static check for --require-witnesses (authoritative
	// elaborated Expr witness verification runs in Lean's Environment in Step G1).
	if opts.RequireWitnesses && !hasStaticWitnessCandidate(headProj.decls) {
		return finalize(
			model.OutcomeFailed, model.ReasonCertificateInvalid,
			"--require-witnesses enabled: no public unconditional witness theorem candidate found",
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, "", false, nil,
			computeEvidenceDigest(headProj, approvedAxioms, nil, modAudit, nil),
		)
	}

	// Step D: Respect NoExec after static anti-drift, sorry/admit, module completeness, and witness checks.
	if opts.NoExec {
		return finalize(
			model.OutcomeUnknown, model.ReasonExecDisabled,
			"execution disabled; static anti-drift and sorry/admit checks passed, lake build and #print axioms not run",
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, "", false, []string{"exec_disabled"},
			computeEvidenceDigest(headProj, approvedAxioms, nil, modAudit, nil),
		)
	}

	// Step E: Locate lake binary via LookPath.
	lakePath, lookErr := lookPath("lake")
	if lookErr != nil || strings.TrimSpace(lakePath) == "" {
		return finalize(
			model.OutcomeUnknown, model.ReasonCheckerUnavailable,
			"lake executable not found in PATH",
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, "", false, []string{"lake_unavailable"},
			computeEvidenceDigest(headProj, approvedAxioms, nil, modAudit, nil),
		)
	}

	workDir := strings.TrimSpace(opts.ProjectDir)
	if workDir == "" && gitMode {
		relDir, _ := normalizeOptionalRelDir(opts.RelDir)
		workDir = filepath.Join(opts.RepoRoot, filepath.FromSlash(relDir))
	}
	info, statErr := os.Stat(workDir)
	if statErr != nil || !info.IsDir() {
		return finalize(
			model.OutcomeError, model.ReasonIncompleteInputs,
			fmt.Sprintf("lean project build directory %q is unavailable", workDir),
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, "", false, nil, "",
		)
	}

	// Step F: Invoke `lake build <targets...>` with bounded timeout and explicit arg slice.
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	buildArgs := append([]string{"build"}, modAudit.buildTargets...)
	buildOut, buildTruncated, buildSawSorry, buildErr := runBoundedCombined(runCtx, workDir, lakePath, buildArgs...)
	if errors.Is(ctx.Err(), context.Canceled) {
		return finalize(
			model.OutcomeError, model.ReasonIncompleteInputs,
			"lean4 verification canceled",
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, buildOut, false, nil, "",
		)
	}
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return finalize(
			model.OutcomeUnknown, model.ReasonSolverBudgetExhausted,
			fmt.Sprintf("lake build timed out after %s", timeout),
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, buildOut, false, []string{"lake_build_timeout"}, "",
		)
	}

	if buildSawSorry || containsDeclarationUsesSorry(buildOut) {
		return finalize(
			model.OutcomeFailed, model.ReasonCertificateInvalid,
			"lake build output reported declaration uses 'sorry' or 'admit'",
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, buildOut, false, nil, "",
		)
	}

	if errLine := firstLeanErrorLine(buildOut); errLine != "" {
		return finalize(
			model.OutcomeFailed, model.ReasonCertificateInvalid,
			errorLineSummary("lake build", buildErr, errLine),
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, buildOut, false, nil, "",
		)
	}
	if errors.Is(buildErr, exec.ErrWaitDelay) {
		return finalize(
			model.OutcomeUnknown, model.ReasonIncompleteInputs,
			"lake build exited 0 but output pipes remained open past wait delay",
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, buildOut, false, []string{"incomplete_checker_output"}, "",
		)
	}
	if buildErr != nil {
		return finalize(
			model.OutcomeFailed, model.ReasonCertificateInvalid,
			fmt.Sprintf("lake build failed: %v", buildErr),
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, buildOut, false, nil, "",
		)
	}
	if buildTruncated {
		return finalize(
			model.OutcomeFailed, model.ReasonCertificateInvalid,
			fmt.Sprintf("lake build output exceeded max capture size of %d bytes", maxCapturedCmdBytes),
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, buildOut, false, nil, "",
		)
	}
	if shadowErr := checkLakeToolchainShadowing(workDir); shadowErr != nil {
		return finalize(
			model.OutcomeFailed, model.ReasonCertificateInvalid,
			shadowErr.Error(),
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, buildOut, false, nil, "",
		)
	}

	// Step G1: Ephemeral all-declaration transitive axiom audit via `lake env lean --stdin`
	// importing all verified project modules and sweeping Lean.collectAxioms across all
	// declarations (including private theorems/lemmas/defs and generated helpers).
	runStdinAudit := func(script string) (stdout, combined string, early *Result) {
		out, errOut, ioTruncated, sawSorry, leanErr := runBoundedStdio(runCtx, workDir, script, lakePath, "env", "lean", "--stdin")
		comb := joinNonEmpty(buildOut, out, errOut)
		if errors.Is(ctx.Err(), context.Canceled) {
			r := finalize(
				model.OutcomeError, model.ReasonIncompleteInputs,
				"lean4 verification canceled during axiom check",
				headProj.toolchain, len(headProj.files), 0, nil, nil, nil, comb, false, nil, "",
			)
			return "", comb, &r
		}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			r := finalize(
				model.OutcomeUnknown, model.ReasonSolverBudgetExhausted,
				fmt.Sprintf("lake env lean axiom check timed out after %s", timeout),
				headProj.toolchain, len(headProj.files), 0, nil, nil, nil, comb, false, []string{"lean_axiom_timeout"}, "",
			)
			return "", comb, &r
		}
		if sawSorry || containsDeclarationUsesSorry(out) || containsDeclarationUsesSorry(errOut) {
			r := finalize(
				model.OutcomeFailed, model.ReasonCertificateInvalid,
				"lean axiom check reported declaration uses 'sorry' or 'admit'",
				headProj.toolchain, len(headProj.files), 0, nil, nil, nil, comb, false, nil, "",
			)
			return "", comb, &r
		}
		// Lean writes diagnostics to stdout as well as stderr.
		if errLine := firstLeanErrorLine(joinNonEmpty(errOut, out)); errLine != "" {
			r := finalize(
				model.OutcomeFailed, model.ReasonCertificateInvalid,
				errorLineSummary("lean axiom check", leanErr, errLine),
				headProj.toolchain, len(headProj.files), 0, nil, nil, nil, comb, false, nil, "",
			)
			return "", comb, &r
		}
		if errors.Is(leanErr, exec.ErrWaitDelay) {
			if captured := capturedAxiomViolations(out, approvedAxioms); len(captured) > 0 {
				r := finalize(
					model.OutcomeFailed, model.ReasonCertificateInvalid,
					fmt.Sprintf("axiom check failed (%d violation(s)): %s", len(captured), captured[0].Detail),
					headProj.toolchain, len(headProj.files), 0, nil, captured, nil, comb, false, nil, "",
				)
				return "", comb, &r
			}
			r := finalize(
				model.OutcomeUnknown, model.ReasonIncompleteInputs,
				"lake env lean axiom check exited 0 but output pipes remained open past wait delay",
				headProj.toolchain, len(headProj.files), 0, nil, nil, nil, comb, false, []string{"incomplete_checker_output"}, "",
			)
			return "", comb, &r
		}
		if leanErr != nil {
			r := finalize(
				model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("lake env lean axiom check failed: %v", leanErr),
				headProj.toolchain, len(headProj.files), 0, nil, nil, nil, comb, false, nil, "",
			)
			return "", comb, &r
		}
		if ioTruncated {
			r := finalize(
				model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("#print axioms output exceeded max capture size of %d bytes", maxCapturedCmdBytes),
				headProj.toolchain, len(headProj.files), 0, nil, nil, nil, comb, false, nil, "",
			)
			return "", comb, &r
		}
		return out, comb, nil
	}

	auditAxioms := map[string][]string{}
	var auditMeta auditSummaryMeta
	if len(modAudit.allModules) > 0 {
		auditScript, auditScriptErr := buildAllDeclAuditScript(modAudit.allModules, approvedAxioms, opts.RequireWitnesses)
		if auditScriptErr != nil {
			return finalize(
				model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("build all-declaration axiom audit script: %v", auditScriptErr),
				headProj.toolchain, len(headProj.files), 0, nil, nil, nil, buildOut, false, nil, "",
			)
		}
		auditStdout, combinedAuditOut, early := runStdinAudit(auditScript)
		if early != nil {
			return *early
		}
		var auditParseErr error
		auditAxioms, auditMeta, auditParseErr = parseAllDeclAuditOutput(auditStdout)
		if auditParseErr != nil {
			return finalize(
				model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("parse all-declaration axiom audit output: %v", auditParseErr),
				headProj.toolchain, len(headProj.files), 0, nil, nil, nil, combinedAuditOut, false, nil, "",
			)
		}
		if !auditMeta.hasSummary {
			return finalize(
				model.OutcomeFailed, model.ReasonCertificateInvalid,
				"all-declaration axiom audit missing terminal latis-audit-complete summary",
				headProj.toolchain, len(headProj.files), 0, nil, nil, nil, combinedAuditOut, false, nil, "",
			)
		}
		if auditMeta.modules != len(modAudit.allModules) {
			return finalize(
				model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("all-declaration axiom audit covered %d of %d project module(s)", auditMeta.modules, len(modAudit.allModules)),
				headProj.toolchain, len(headProj.files), 0, nil, nil, nil, combinedAuditOut, false, nil, "",
			)
		}
		staticProjectDecls := countProjectDeclarations(headProj.decls, modAudit.fileModules)
		if auditMeta.declarations <= 0 {
			return finalize(
				model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("all-declaration axiom audit reported 0 declarations across %d project module(s)", len(modAudit.allModules)),
				headProj.toolchain, len(headProj.files), 0, nil, nil, nil, combinedAuditOut, false, nil, "",
			)
		}
		if auditMeta.declarations < len(auditAxioms) || auditMeta.declarations < staticProjectDecls {
			return finalize(
				model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("all-declaration axiom audit understated declaration count (%d reported summary vs %d emitted, %d static)",
					auditMeta.declarations, len(auditAxioms), staticProjectDecls),
				headProj.toolchain, len(headProj.files), 0, nil, nil, nil, combinedAuditOut, false, nil, "",
			)
		}
		declsAudited = auditMeta.declarations
	}

	// Step G2: Verify `#print axioms` for every declared public theorem/lemma via `lake env lean --stdin`.
	script, publicTheorems, scriptErr := buildAxiomCheckScript(headProj.decls, modAudit.fileModules)
	if scriptErr != nil {
		return finalize(
			model.OutcomeFailed, model.ReasonCertificateInvalid,
			fmt.Sprintf("build #print axioms script: %v", scriptErr),
			headProj.toolchain, len(headProj.files), 0, nil, nil, nil, buildOut, false, nil, "",
		)
	}
	publicCount := len(publicTheorems)
	declaredPublicSet := make(map[string]bool, publicCount)
	for _, name := range publicTheorems {
		declaredPublicSet[name] = true
	}

	parsedAxioms := map[string][]string{}
	if publicCount > 0 {
		stdout, combinedAxiomOut, early := runStdinAudit(script)
		if early != nil {
			return *early
		}
		var parseErr error
		parsedAxioms, parseErr = ParsePrintAxiomsOutput(stdout)
		if parseErr != nil {
			return finalize(
				model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("parse #print axioms output: %v", parseErr),
				headProj.toolchain, len(headProj.files), 0, nil, nil, nil, combinedAxiomOut, false, nil, "",
			)
		}
		unexpected := make([]string, 0)
		for name := range parsedAxioms {
			if !declaredPublicSet[name] {
				unexpected = append(unexpected, name)
			}
		}
		if len(unexpected) > 0 {
			sort.Strings(unexpected)
			return finalize(
				model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("#print axioms output reported unexpected undeclared theorem(s): %s", strings.Join(unexpected, ", ")),
				headProj.toolchain, len(headProj.files), 0, nil, nil, nil, combinedAxiomOut, false, nil, "",
			)
		}
	}

	evidenceAxioms := mergeAxiomMaps(parsedAxioms, auditAxioms)
	axiomViolations, hasHardAxiomFailure, verifiedTheorems := validateAxioms(
		headProj.decls, modAudit.fileModules, parsedAxioms, auditAxioms, approvedAxioms,
	)
	if hasHardAxiomFailure {
		return finalize(
			model.OutcomeFailed, model.ReasonCertificateInvalid,
			fmt.Sprintf("axiom check failed (%d violation(s)): %s", len(axiomViolations), axiomViolations[0].Detail),
			headProj.toolchain, len(headProj.files), verifiedTheorems, nil, axiomViolations, nil, buildOut, false, nil,
			computeEvidenceDigest(headProj, approvedAxioms, evidenceAxioms, modAudit, nil),
		)
	}
	if !opts.RequireWitnesses && len(auditMeta.witnesses) > 0 {
		return finalize(
			model.OutcomeFailed, model.ReasonCertificateInvalid,
			fmt.Sprintf("unexpected latis-audit-witness record(s) when --require-witnesses is disabled: %s", strings.Join(auditMeta.witnesses, ", ")),
			headProj.toolchain, len(headProj.files), verifiedTheorems, nil, nil, nil, buildOut, false, nil,
			computeEvidenceDigest(headProj, approvedAxioms, evidenceAxioms, modAudit, nil),
		)
	}
	// Restore the publicCount == 0 fail-closed guard after checking all private declarations for violations.
	if publicCount == 0 {
		return finalize(
			model.OutcomeUnknown, model.ReasonIncompleteInputs,
			"no public theorems or lemmas found to verify via #print axioms",
			headProj.toolchain, len(headProj.files), verifiedTheorems, nil, nil, nil, buildOut, false, []string{"no_public_theorems"},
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
			return finalize(
				model.OutcomeFailed, model.ReasonCertificateInvalid, witnessErr,
				headProj.toolchain, len(headProj.files), verifiedTheorems, nil, nil, nil, buildOut, false, nil,
				computeEvidenceDigest(headProj, approvedAxioms, evidenceAxioms, modAudit, nil),
			)
		}
	}

	// Step H: All checks passed.
	return finalize(
		model.OutcomeProven, model.ReasonNone,
		fmt.Sprintf("lake build and #print axioms verified %s across %s",
			model.FormatCount(verifiedTheorems, "theorem", "theorems"),
			model.FormatCount(len(headProj.files), "file", "files")),
		headProj.toolchain, len(headProj.files), verifiedTheorems, nil, nil, nil, buildOut, true, nil,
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

func countProjectDeclarations(decls []Declaration, fileModules map[string]string) int {
	seen := make(map[string]bool, len(decls))
	count := 0
	for _, d := range decls {
		if _, ok := fileModules[d.File]; !ok {
			continue
		}
		key := d.File + "\x00" + string(d.Kind) + "\x00" + d.FullName
		if d.Private {
			key += "\x00priv"
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		count++
	}
	return count
}

func mergeAxiomMaps(publicAxioms, auditAxioms map[string][]string) map[string][]string {
	if len(publicAxioms) == 0 && len(auditAxioms) == 0 {
		return nil
	}
	out := make(map[string][]string, len(publicAxioms)+len(auditAxioms))
	for k, v := range auditAxioms {
		out[k] = slices.Clone(v)
	}
	for k, v := range publicAxioms {
		out[k] = slices.Clone(v)
	}
	return out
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

func hasPathSegment(relPath, target string) bool {
	for _, seg := range strings.Split(relPath, "/") {
		if seg == target {
			return true
		}
	}
	return false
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
		if hasPathSegment(localRel, ".lake") {
			return loadedProject{}, fmt.Errorf("tracked .lake artifact %q is forbidden in git-verified lean project", localRel)
		}
		if hasPathSegment(localRel, ".git") {
			continue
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
			lakeForbidden, strippedTOML, lakeErr := scanLakefileTOMLStripped(localRel, data)
			if lakeErr != nil {
				return loadedProject{}, lakeErr
			}
			proj.lakefiles = append(proj.lakefiles, loadedFileDigest{
				relPath: localRel,
				digest:  receipt.SHA256Digest(data),
			})
			proj.forbiddenMeta = append(proj.forbiddenMeta, lakeForbidden...)
			if path.Clean(localRel) == "lakefile.toml" {
				proj.hasLakefileTOML = true
				proj.rootLakeTOMLStripped = strippedTOML
			}
			continue
		}
		if !strings.HasSuffix(localRel, ".lean") {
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
		parsed, parseErr := ExtractDeclarations(localRel, data)
		if parseErr != nil {
			return loadedProject{}, parseErr
		}
		proj.files = append(proj.files, loadedLeanFile{
			relPath: localRel,
			digest:  receipt.SHA256Digest(data),
			parsed:  parsed,
		})
		proj.decls = append(proj.decls, parsed.Declarations...)
		proj.sorries = append(proj.sorries, parsed.SorryMatches...)
		proj.forbiddenMeta = append(proj.forbiddenMeta, parsed.ForbiddenConstructs...)
		if readToolchain && path.Base(localRel) == "lakefile.lean" {
			lakeForbidden, lakeErr := scanLakefileLean(localRel, data)
			if lakeErr != nil {
				return loadedProject{}, lakeErr
			}
			proj.forbiddenMeta = append(proj.forbiddenMeta, lakeForbidden...)
			if path.Clean(localRel) == "lakefile.lean" {
				proj.hasLakefileLean = true
				proj.rootLakeLeanBytes = data
			}
		}
	}

	if readToolchain {
		if cfgErr := resolveActiveLakeConfig(&proj); cfgErr != nil {
			return loadedProject{}, cfgErr
		}
	}
	return proj, nil
}

func loadProjectFromDir(projectDir string) (loadedProject, error) {
	if strings.ContainsRune(projectDir, 0) {
		return loadedProject{}, errors.New("project directory contains NUL byte")
	}
	cleanRoot := filepath.Clean(projectDir)
	rootInfo, err := os.Lstat(cleanRoot)
	if err != nil {
		return loadedProject{}, fmt.Errorf("stat project directory %q: %w", projectDir, err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return loadedProject{}, fmt.Errorf("project directory %q must be a real directory", projectDir)
	}

	root, err := os.OpenRoot(cleanRoot)
	if err != nil {
		return loadedProject{}, fmt.Errorf("open project root %q: %w", projectDir, err)
	}
	defer func() { _ = root.Close() }()

	openedInfo, err := root.Stat(".")
	if err != nil {
		return loadedProject{}, fmt.Errorf("stat opened project root %q: %w", projectDir, err)
	}
	if !openedInfo.IsDir() || !os.SameFile(rootInfo, openedInfo) {
		return loadedProject{}, fmt.Errorf("project directory %q changed during open", projectDir)
	}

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
	} else if !errors.Is(tcStatErr, os.ErrNotExist) {
		return loadedProject{}, fmt.Errorf("stat lean-toolchain: %w", tcStatErr)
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
	dirFile, err := cur.Open(".")
	if err != nil {
		return fmt.Errorf("open directory %q: %w", relPrefix, err)
	}
	entries, readDirErr := dirFile.ReadDir(-1)
	closeErr := dirFile.Close()
	if readDirErr != nil {
		return fmt.Errorf("read directory %q: %w", relPrefix, readDirErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close directory %q: %w", relPrefix, closeErr)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	for _, entry := range entries {
		name := entry.Name()
		if name == ".lake" || name == ".git" {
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
		if info.IsDir() {
			if subErr := walkSubdir(cur, name, rel, info, proj); subErr != nil {
				return subErr
			}
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if name == "lakefile.toml" {
			data, readErr := readRegularFileFromRoot(cur, name, info, MaxLeanFileBytes)
			if readErr != nil {
				return fmt.Errorf("read %q: %w", rel, readErr)
			}
			lakeForbidden, strippedTOML, lakeErr := scanLakefileTOMLStripped(rel, data)
			if lakeErr != nil {
				return lakeErr
			}
			proj.lakefiles = append(proj.lakefiles, loadedFileDigest{
				relPath: rel,
				digest:  receipt.SHA256Digest(data),
			})
			proj.forbiddenMeta = append(proj.forbiddenMeta, lakeForbidden...)
			if path.Clean(rel) == "lakefile.toml" {
				proj.hasLakefileTOML = true
				proj.rootLakeTOMLStripped = strippedTOML
			}
			continue
		}
		if !strings.HasSuffix(name, ".lean") {
			continue
		}
		if len(proj.files) >= MaxLeanFiles {
			return fmt.Errorf("lean project exceeds max file count of %d", MaxLeanFiles)
		}
		data, readErr := readRegularFileFromRoot(cur, name, info, MaxLeanFileBytes)
		if readErr != nil {
			return fmt.Errorf("read %q: %w", rel, readErr)
		}
		parsed, parseErr := ExtractDeclarations(rel, data)
		if parseErr != nil {
			return parseErr
		}
		proj.files = append(proj.files, loadedLeanFile{
			relPath: rel,
			digest:  receipt.SHA256Digest(data),
			parsed:  parsed,
		})
		proj.decls = append(proj.decls, parsed.Declarations...)
		proj.sorries = append(proj.sorries, parsed.SorryMatches...)
		proj.forbiddenMeta = append(proj.forbiddenMeta, parsed.ForbiddenConstructs...)
		if name == "lakefile.lean" {
			lakeForbidden, lakeErr := scanLakefileLean(rel, data)
			if lakeErr != nil {
				return lakeErr
			}
			proj.forbiddenMeta = append(proj.forbiddenMeta, lakeForbidden...)
			if path.Clean(rel) == "lakefile.lean" {
				proj.hasLakefileLean = true
				proj.rootLakeLeanBytes = data
			}
		}
	}
	return nil
}

func walkSubdir(parent *os.Root, name, rel string, expectedInfo os.FileInfo, proj *loadedProject) error {
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return fmt.Errorf("open subdirectory %q: %w", rel, err)
	}
	defer func() { _ = sub.Close() }()

	subInfo, err := sub.Stat(".")
	if err != nil {
		return fmt.Errorf("stat opened subdirectory %q: %w", rel, err)
	}
	if !subInfo.IsDir() || !os.SameFile(expectedInfo, subInfo) {
		return fmt.Errorf("subdirectory %q changed during open", rel)
	}
	return walkConfinedLeanRoot(sub, rel, proj)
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
func runBoundedCombined(ctx context.Context, workDir, exe string, args ...string) (outStr string, truncated, sawSorry bool, err error) {
	cmd := newLakeCmd(ctx, workDir, exe, args...)
	budget := &captureBudget{remaining: maxCapturedCmdBytes}
	outBuf, errBuf := &boundedBuffer{budget: budget}, &boundedBuffer{budget: budget}
	runErr := supervisedRunner{}.run(ctx, cmd, outBuf, errBuf)
	outText, trunc, outSorry := outBuf.snapshot()
	errText, _, errSorry := errBuf.snapshot()
	return joinNonEmpty(outText, errText), trunc, outSorry || errSorry, runErr
}

func runBoundedStdio(ctx context.Context, workDir, stdin, exe string, args ...string) (stdout, stderr string, truncated, sawSorry bool, err error) {
	cmd := newLakeCmd(ctx, workDir, exe, args...)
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
	files := make([]fileDigest, 0, len(proj.files)+len(proj.lakefiles))
	seen := make(map[string]bool, len(proj.files)+len(proj.lakefiles))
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
