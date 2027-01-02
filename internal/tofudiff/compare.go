package tofudiff

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

// ComparePlanBytes evaluates semantic non-regression (H ⊆ B) for a single rendered
// `tofu show -json` plan (or binary `.tfplan` when NoExec is false).
func ComparePlanBytes(planBytes []byte, opts Options) Result {
	return comparePlanSource("", planBytes, opts)
}

// ComparePlanFile reads planPath with bounded regular-file checks and evaluates semantic
// non-regression (H ⊆ B). Binary `.tfplan` files invoke `tofu show -json` when NoExec is false.
func ComparePlanFile(planPath string, opts Options) Result {
	start := time.Now()
	raw, err := readBoundedRegularFile(planPath, MaxPlanBytes)
	if err != nil {
		r := errorResult(planPath, "", err, start, opts, false, "", "")
		if !errors.Is(err, errBudgetExceeded) {
			r.IOError = true
		}
		return r
	}
	return comparePlanSource(planPath, raw, opts)
}

// CompareTwoPlanBytes evaluates semantic non-regression (H ⊆ B) comparing two rendered
// `tofu show -json` plans or state snapshots.
func CompareTwoPlanBytes(baseBytes, headBytes []byte, opts Options) Result {
	opts.verify = model.ProofCommand{Name: "tofu-diff", NoExec: opts.NoExec, ObligationID: opts.ObligationID}.Rerun("--base-plan", "base.json", "--head-plan", "head.json")
	return compareTwoPlanSources("", "", baseBytes, headBytes, opts)
}

// CompareTwoPlanFiles reads basePath and headPath with bounded regular-file checks and
// evaluates semantic non-regression (H ⊆ B).
func CompareTwoPlanFiles(basePath, headPath string, opts Options) Result {
	start := time.Now()
	baseRaw, err := readBoundedRegularFile(basePath, MaxPlanBytes)
	if err != nil {
		r := errorResult(headPath, basePath, err, start, opts, false, "", "")
		if !errors.Is(err, errBudgetExceeded) {
			r.IOError = true
		}
		return r
	}
	headRaw, err := readBoundedRegularFile(headPath, MaxPlanBytes)
	if err != nil {
		r := errorResult(headPath, basePath, err, start, opts, false, receipt.SHA256Digest(baseRaw), "")
		if !errors.Is(err, errBudgetExceeded) {
			r.IOError = true
		}
		return r
	}
	return compareTwoPlanSources(basePath, headPath, baseRaw, headRaw, opts)
}

// EvaluateGitRange compares a committed OpenTofu plan or state file at BaseSHA and HeadSHA
// inside RepoRoot via hook-free git plumbing.
func EvaluateGitRange(ctx context.Context, opts RangeOptions) Result {
	start := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}
	cleanRel, relErr := validateRepoRelPlanPath(opts.RelPath)
	cmpOpts := Options{
		Context:      ctx,
		ObligationID: opts.ObligationID,
		LatisVersion: opts.LatisVersion,
		NoExec:       opts.NoExec,
		LookPath:     opts.LookPath,
		ExecCmd:      opts.ExecCmd,
	}
	cmd := model.ProofCommand{Name: "tofu-diff", Repo: opts.RepoRoot, Base: opts.BaseSHA, Head: opts.HeadSHA, NoExec: opts.NoExec, ObligationID: opts.ObligationID}
	cmpOpts.verify = cmd.Rerun("--plan", opts.RelPath)
	res := Result{
		Schema:  SchemaVersion,
		Repo:    strings.TrimSpace(opts.RepoRoot),
		File:    cleanRel,
		BaseSHA: strings.TrimSpace(opts.BaseSHA),
		HeadSHA: strings.TrimSpace(opts.HeadSHA),
	}
	if relErr != nil {
		res.File = strings.TrimSpace(opts.RelPath)
		return finalizeResult(res, start, cmpOpts, model.OutcomeFailed, model.ReasonIncompleteInputs, "invalid OpenTofu plan path", relErr.Error(), false, nil)
	}
	repoRoot := strings.TrimSpace(opts.RepoRoot)
	if repoRoot == "" {
		return finalizeResult(res, start, cmpOpts, model.OutcomeFailed, model.ReasonIncompleteInputs, "repository root is required", "empty repo root", false, nil)
	}
	baseSHA, baseErr := gitutil.ResolveCommitRef(ctx, repoRoot, opts.BaseSHA)
	if baseErr != nil {
		res.IOError = true
		return finalizeResult(res, start, cmpOpts, model.OutcomeUnknown, model.ReasonIncompleteInputs, "failed to resolve base git revision", baseErr.Error(), false, nil)
	}
	res.BaseSHA = baseSHA
	headSHA, headErr := gitutil.ResolveCommitRef(ctx, repoRoot, opts.HeadSHA)
	if headErr != nil {
		res.IOError = true
		return finalizeResult(res, start, cmpOpts, model.OutcomeFailed, model.ReasonIncompleteInputs, "failed to resolve head git revision", headErr.Error(), false, nil)
	}
	res.HeadSHA = headSHA

	diffOut, diffErr := gitutil.Command(ctx, repoRoot, "diff", "--name-only", "-z", "--no-renames", baseSHA, headSHA).Output()
	if diffErr != nil {
		res.IOError = true
		return finalizeResult(res, start, cmpOpts, model.OutcomeUnknown, model.ReasonIncompleteInputs, "failed to inspect changed files between base and head", diffErr.Error(), false, nil)
	}
	for _, entry := range bytes.Split(diffOut, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		if IsIaCSourcePath(string(entry)) {
			return finalizeResult(
				res, start, cmpOpts,
				model.OutcomeUnknown,
				model.ReasonIncompleteInputs,
				"committed OpenTofu plan cannot prove safety for modified .tf/.tofu/.tfvars source files in this commit range",
				"",
				false,
				[]string{"committed_plan_unverified_against_iac_source_changes"},
			)
		}
	}

	if planDir := path.Dir(cleanRel); planDir != "" {
		candDir := repoRoot
		if planDir != "." {
			candDir = filepath.Join(repoRoot, filepath.FromSlash(planDir))
		}
		if info, statErr := os.Stat(candDir); statErr == nil && info.IsDir() {
			absRepo, rErr := filepath.Abs(repoRoot)
			absCand, cErr := filepath.Abs(candDir)
			if rErr == nil && cErr == nil {
				if rel, relErr := filepath.Rel(absRepo, absCand); relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
					cmpOpts.WorkDir = absCand
				}
			}
		}
	}

	headTree := gitutil.NewSSHTree(ctx, repoRoot, headSHA)
	headBytes, headIsLink, _, headReadErr := headTree.ReadEntryBounded(cleanRel, MaxPlanBytes)
	if headReadErr != nil {
		if errors.Is(headReadErr, gitutil.ErrTooLarge) {
			return finalizeResult(res, start, cmpOpts, model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, fmt.Sprintf("head plan %s exceeds max size of %d bytes", cleanRel, MaxPlanBytes), "", false, nil)
		}
		res.IOError = true
		return finalizeResult(res, start, cmpOpts, model.OutcomeFailed, model.ReasonIncompleteInputs, fmt.Sprintf("read head plan %s failed", cleanRel), headReadErr.Error(), false, nil)
	}
	if headIsLink {
		res.IOError = true
		return finalizeResult(res, start, cmpOpts, model.OutcomeFailed, model.ReasonIncompleteInputs, fmt.Sprintf("head plan %s must not be a symlink", cleanRel), "symlink rejected", false, nil)
	}

	baseTree := gitutil.NewSSHTree(ctx, repoRoot, baseSHA)
	baseBytes, baseIsLink, _, baseReadErr := baseTree.ReadEntryBounded(cleanRel, MaxPlanBytes)
	if baseReadErr != nil {
		if errors.Is(baseReadErr, gitutil.ErrTooLarge) {
			return finalizeResult(res, start, cmpOpts, model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, fmt.Sprintf("base plan %s exceeds max size of %d bytes", cleanRel, MaxPlanBytes), "", false, nil)
		}
		if !errors.Is(baseReadErr, gitutil.ErrNotFound) {
			res.IOError = true
			return finalizeResult(res, start, cmpOpts, model.OutcomeUnknown, model.ReasonIncompleteInputs, fmt.Sprintf("read base plan %s failed", cleanRel), baseReadErr.Error(), false, nil)
		}
		// New plan added at head: evaluate it as a single rendered plan.
		r := comparePlanSource(cleanRel, headBytes, cmpOpts)
		r.Repo = repoRoot
		r.File = cleanRel
		r.BaseSHA = baseSHA
		r.HeadSHA = headSHA
		r.Obligation = buildObligation(cmpOpts, r.baseDigest, r.headDigest, r.Outcome, r.ReasonCode, r.Obligation.Coverage.CompleteForScope, r.Unsupported, r.Counterexample, r.UsedExec)
		return r
	}
	if baseIsLink {
		res.IOError = true
		return finalizeResult(res, start, cmpOpts, model.OutcomeUnknown, model.ReasonIncompleteInputs, fmt.Sprintf("base plan %s must not be a symlink", cleanRel), "symlink rejected", false, nil)
	}

	r := compareTwoPlanSources(cleanRel, cleanRel, baseBytes, headBytes, cmpOpts)
	r.Repo = repoRoot
	r.File = cleanRel
	r.BaseSHA = baseSHA
	r.HeadSHA = headSHA
	r.Obligation = buildObligation(cmpOpts, r.baseDigest, r.headDigest, r.Outcome, r.ReasonCode, r.Obligation.Coverage.CompleteForScope, r.Unsupported, r.Counterexample, r.UsedExec)
	return r
}

// IsIaCSourcePath reports whether p is an OpenTofu/Terraform source or variable file
// whose edits cannot be proven safe by a caller-supplied committed rendered plan alone.
func IsIaCSourcePath(p string) bool {
	lower := strings.ToLower(p)
	for _, suf := range []string{".tf", ".tofu", ".tf.json", ".tofu.json", ".tfvars", ".tfvars.json"} {
		if strings.HasSuffix(lower, suf) {
			return true
		}
	}
	return false
}

func comparePlanSource(filePath string, raw []byte, opts Options) Result {
	start := time.Now()
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}
	if len(raw) > MaxPlanBytes {
		return errorResult(filePath, "", fmt.Errorf("%w: plan input exceeds max size of %d bytes", errBudgetExceeded, MaxPlanBytes), start, opts, false, "", "")
	}
	rendered, usedExec, err := maybeRenderPlanBytes(ctx, filePath, raw, opts)
	if err != nil {
		return errorResult(filePath, "", err, start, opts, usedExec, "", receipt.SHA256Digest(raw))
	}
	headDigest := receipt.SHA256Digest(rendered)
	doc, err := parsePlanDocument(rendered)
	if err != nil {
		return errorResult(filePath, "", err, start, opts, usedExec, "", headDigest)
	}
	pairs, err := extractSinglePlanPairs(doc)
	if err != nil {
		return errorResult(filePath, "", err, start, opts, usedExec, "", headDigest)
	}
	return evaluatePairs(filePath, "", doc.TerraformVersion, "", headDigest, usedExec, pairs, start, opts)
}

func compareTwoPlanSources(basePath, headPath string, baseRaw, headRaw []byte, opts Options) Result {
	start := time.Now()
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}
	if len(baseRaw) > MaxPlanBytes {
		return errorResult(headPath, basePath, fmt.Errorf("%w: base plan exceeds max size of %d bytes", errBudgetExceeded, MaxPlanBytes), start, opts, false, "", "")
	}
	if len(headRaw) > MaxPlanBytes {
		return errorResult(headPath, basePath, fmt.Errorf("%w: head plan exceeds max size of %d bytes", errBudgetExceeded, MaxPlanBytes), start, opts, false, receipt.SHA256Digest(baseRaw), "")
	}
	baseRendered, baseExec, err := maybeRenderPlanBytes(ctx, basePath, baseRaw, opts)
	if err != nil {
		return errorResult(headPath, basePath, err, start, opts, baseExec, receipt.SHA256Digest(baseRaw), "")
	}
	headRendered, headExec, err := maybeRenderPlanBytes(ctx, headPath, headRaw, opts)
	usedExec := baseExec || headExec
	baseDigest := receipt.SHA256Digest(baseRendered)
	if err != nil {
		return errorResult(headPath, basePath, err, start, opts, usedExec, baseDigest, receipt.SHA256Digest(headRaw))
	}
	headDigest := receipt.SHA256Digest(headRendered)

	baseDoc, err := parsePlanDocument(baseRendered)
	if err != nil {
		return errorResult(headPath, basePath, fmt.Errorf("base plan: %w", err), start, opts, usedExec, baseDigest, headDigest)
	}
	headDoc, err := parsePlanDocument(headRendered)
	if err != nil {
		return errorResult(headPath, basePath, fmt.Errorf("head plan: %w", err), start, opts, usedExec, baseDigest, headDigest)
	}

	pairs, err := extractTwoPlanPairs(baseDoc, headDoc)
	if err != nil {
		return errorResult(headPath, basePath, err, start, opts, usedExec, baseDigest, headDigest)
	}
	tfVer := headDoc.TerraformVersion
	if tfVer == "" {
		tfVer = baseDoc.TerraformVersion
	}
	return evaluatePairs(headPath, basePath, tfVer, baseDigest, headDigest, usedExec, pairs, start, opts)
}

func evaluatePairs(
	filePath, baseFile, tfVersion, baseDigest, headDigest string,
	usedExec bool,
	pairs []resourcePair,
	start time.Time,
	opts Options,
) Result {
	st := newDiffState(strings.TrimSpace(opts.ObligationID))
	for _, pair := range pairs {
		if !compareModeledResource(pair, st) {
			if !isKnownBenignUtilityResourceType(pair.Type) && resourceChanged(pair) {
				st.addUnsupported("unmodeled_security_resource:"+pair.Type, false)
			}
		}
	}

	var unsupported []string
	if len(st.unsupported) > 0 {
		unsupported = make([]string, 0, len(st.unsupported))
		for k := range st.unsupported {
			unsupported = append(unsupported, k)
		}
		sort.Strings(unsupported)
	}

	res := Result{
		Schema:           SchemaVersion,
		File:             filePath,
		BaseFile:         baseFile,
		TerraformVersion: tfVersion,
		ResourcesChecked: len(pairs),
		UsedExec:         usedExec,
		Regressions:      st.regressions,
		Counterexample:   st.counterexample,
		Unsupported:      unsupported,
		baseDigest:       baseDigest,
		headDigest:       headDigest,
	}

	switch {
	case len(st.regressions) > 0:
		// Disproven outranks unknown: a concrete regression witness refutes non-regression.
		return finalizeResult(
			res, start, opts,
			model.OutcomeDisproven,
			model.ReasonCounterexampleFound,
			st.regressions[0].Summary,
			"",
			len(unsupported) == 0,
			unsupported,
		)
	case st.budgetExceeded:
		return finalizeResult(
			res, start, opts,
			model.OutcomeUnknown,
			model.ReasonSolverBudgetExhausted,
			fmt.Sprintf("plan non-regression unproven: solver rule budget exceeded (%s)", strings.Join(unsupported, ", ")),
			"",
			false,
			unsupported,
		)
	case st.hasIncomplete:
		return finalizeResult(
			res, start, opts,
			model.OutcomeUnknown,
			model.ReasonIncompleteInputs,
			fmt.Sprintf("plan non-regression unproven: incomplete inputs (%s)", strings.Join(unsupported, ", ")),
			"",
			false,
			unsupported,
		)
	case st.hasUnsupportedSem || len(unsupported) > 0:
		return finalizeResult(
			res, start, opts,
			model.OutcomeUnknown,
			model.ReasonUnsupportedSemantics,
			fmt.Sprintf("plan non-regression unproven: unsupported security semantics (%s)", strings.Join(unsupported, ", ")),
			"",
			false,
			unsupported,
		)
	default:
		return finalizeResult(
			res, start, opts,
			model.OutcomeProven,
			model.ReasonNone,
			fmt.Sprintf("OpenTofu plan satisfies semantic non-regression (H ⊆ B) across %d managed resource(s)", len(pairs)),
			"",
			true,
			nil,
		)
	}
}

func jsonEqualCanonical(a, b any) bool {
	ac, aErr := receipt.CanonicalJSON(a)
	bc, bErr := receipt.CanonicalJSON(b)
	if aErr != nil || bErr != nil {
		return false
	}
	return string(ac) == string(bc)
}

func resourceChanged(pair resourcePair) bool {
	if hasAnyTrueLeaf(pair.AfterUnknown) || hasAnyTrueLeaf(pair.BaseUnknown) {
		return true
	}
	return !jsonEqualCanonical(pair.Before, pair.After)
}

func errorResult(filePath, baseFile string, err error, start time.Time, opts Options, usedExec bool, baseDigest, headDigest string) Result {
	res := Result{
		Schema:     SchemaVersion,
		File:       filePath,
		BaseFile:   baseFile,
		UsedExec:   usedExec,
		baseDigest: baseDigest,
		headDigest: headDigest,
	}
	switch {
	case errors.Is(err, errExecDisabled):
		return finalizeResult(res, start, opts, model.OutcomeUnknown, model.ReasonExecDisabled, err.Error(), "", false, nil)
	case errors.Is(err, errCheckerUnavailable):
		return finalizeResult(res, start, opts, model.OutcomeUnknown, model.ReasonCheckerUnavailable, "tofu binary unavailable to render binary .tfplan", err.Error(), false, nil)
	case errors.Is(err, errBudgetExceeded):
		return finalizeResult(res, start, opts, model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, err.Error(), "", false, nil)
	case errors.Is(err, errUnsupportedFormat):
		return finalizeResult(res, start, opts, model.OutcomeUnknown, model.ReasonUnsupportedSemantics, err.Error(), err.Error(), false, nil)
	case errors.Is(err, errIncompletePlan):
		return finalizeResult(res, start, opts, model.OutcomeUnknown, model.ReasonIncompleteInputs, err.Error(), err.Error(), false, nil)
	default:
		return finalizeResult(res, start, opts, model.OutcomeFailed, model.ReasonIncompleteInputs, err.Error(), err.Error(), false, nil)
	}
}

func finalizeResult(
	res Result,
	start time.Time,
	opts Options,
	outcome model.CheckOutcome,
	reason model.ReasonCode,
	summary, errMsg string,
	complete bool,
	unsupported []string,
) Result {
	res.Outcome = outcome
	res.ReasonCode = reason
	res.Summary = summary
	res.Error = errMsg
	res.Unsupported = unsupported
	res.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
	if !outcome.IsSatisfied() {
		res.Verify = opts.verify
		if res.Verify == "" {
			cmd := model.ProofCommand{Name: "tofu-diff", NoExec: opts.NoExec, ObligationID: opts.ObligationID}
			if res.BaseFile != "" {
				res.Verify = cmd.Rerun("--base-plan", res.BaseFile, "--head-plan", res.File)
			} else {
				res.Verify = cmd.Rerun("--plan", cmp.Or(res.File, "plan.json"))
			}
		}
		res.Triage = model.TriageSolverUnknown
		switch {
		case outcome == model.OutcomeDisproven:
			res.Triage = model.TriageReachableViolation
			res.Fix = "Restore the resource's base access and protection settings in source, then regenerate the plan."
			res.Breaks = "New connections may fail or a resource may need replacement."
		case reason == model.ReasonCheckerUnavailable || reason == model.ReasonExecDisabled:
			res.Fix = "Render the binary plan with tofu show -json in a trusted environment and supply the JSON."
			res.Breaks = "Rendered plans can expose sensitive values."
		default:
			res.Fix = "Regenerate a complete JSON plan with the reported resource values resolved."
			res.Breaks = "Resolving unknown values may require provider access."
		}
	}
	res.Obligation = buildObligation(opts, res.baseDigest, res.headDigest, outcome, reason, complete, unsupported, res.Counterexample, res.UsedExec)
	return res
}

func validateRepoRelPlanPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("plan relative path is empty")
	}
	if strings.ContainsRune(raw, 0) || strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("unsafe plan path %q", raw)
	}
	if strings.HasPrefix(trimmed, "/") || filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("plan path %q must be repository-relative", raw)
	}
	if len(trimmed) >= 2 && ((trimmed[0] >= 'a' && trimmed[0] <= 'z') || (trimmed[0] >= 'A' && trimmed[0] <= 'Z')) && trimmed[1] == ':' {
		return "", fmt.Errorf("plan path %q must not contain a drive prefix", raw)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", fmt.Errorf("plan path %q escapes repository root", raw)
		}
	}
	clean := path.Clean(trimmed)
	if clean == "." || clean == "" || clean == ".." || strings.HasPrefix(clean, "../") || clean == ".git" || strings.HasPrefix(clean, ".git/") {
		return "", fmt.Errorf("invalid plan path %q", raw)
	}
	return clean, nil
}
