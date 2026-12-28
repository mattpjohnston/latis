package rustproof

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
	maxCapturedBytes = 4 * 1024 * 1024
	execWaitDelay    = 500 * time.Millisecond
)

var (
	errRustProjectIO = errors.New("rust proof project I/O error")

	verusResultsRe = regexp.MustCompile(`(?i)(?:^|[^\w-])([0-9]+)\s+verified,\s+([0-9]+)\s+errors?(?:$|[^\w-])`)
	verusAdmitRe   = regexp.MustCompile(`(?i)\b(?:admit|assume)\b`)
	verusErrLineRe = regexp.MustCompile(`(?i)(?:^\s*error(?:\[[^\]]+\]|\s*:)|\bverification\s+failed\b|\bpanicked\s+at\b|\bexternal_body\b)`)
	verusTimeoutRe = regexp.MustCompile(`(?i)(?:\brlimit\s+exceeded\b|\btimed\s+out\b|\btimeout\s+exceeded\b|\bresource\s+limit\b)`)

	kaniSuccessRe   = regexp.MustCompile(`(?m)^\s*VERIFICATION:-\s+SUCCESSFUL\s*$`)
	kaniFailRe      = regexp.MustCompile(`(?i)(?:VERIFICATION:-\s+FAILED\b|\bStatus:\s*FAIL(?:ED|URE)\b|\b[1-9]\d*\s+of\s+\d+\s+failed\b)`)
	kaniUndetRe     = regexp.MustCompile(`(?i)(?:VERIFICATION:-\s+UNDETERMINED\b|\bStatus:\s*UNDETERMINED\b)`)
	kaniUnreachRe   = regexp.MustCompile(`(?i)(?:VERIFICATION:-\s+UNREACHABLE\b|\bStatus:\s*UNREACHABLE\b)`)
	kaniSummaryRe   = regexp.MustCompile(`(?i)\b([0-9]+)\s+successfully\s+verified\s+harnesses?,\s+([0-9]+)\s+failures?,\s+([0-9]+)\s+total\b`)
	kaniBadWordRe   = regexp.MustCompile(`(?i)\b(?:FAILED|UNDETERMINED|UNREACHABLE)\b`)
	kaniZeroAllowRe = regexp.MustCompile(`(?i)\b(?:0\s+(?:of\s+\d+\s+)?(?:failed|failures|undetermined|unreachable)|no\s+(?:failed|failures|undetermined|unreachable))\b`)
	kaniTimeoutRe   = regexp.MustCompile(`(?i)(?:\btimed\s+out\b|\btimeout\s+exceeded\b|\bout\s+of\s+memory\b|\bpanicked\s+at\b)`)
)

type loadedRustFile struct {
	relPath string
	digest  string
	raw     []byte
	parsed  ParsedFile
}

type loadedRustMeta struct {
	relPath string
	raw     []byte
}

type loadedCrate struct {
	files     []loadedRustFile
	metaFiles []loadedRustMeta
	parsed    []ParsedFile
}

func (c loadedCrate) hasCargoTOML() bool {
	for _, m := range c.metaFiles {
		if m.relPath == "Cargo.toml" {
			return true
		}
	}
	return false
}

// VerifyProject runs base-ref anti-drift (when RepoRoot, BaseSHA, and HeadSHA are set),
// static trust-hole and vacuity checks, optional execution control (--no-exec), and
// external `verus` or `cargo-kani`/`kani` verification inside an isolated snapshot.
func VerifyProject(ctx context.Context, opts Options) Result {
	start := time.Now()

	mode := opts.Mode
	if !mode.IsValid() {
		return Result{
			Schema:     SchemaVersion,
			Mode:       mode,
			Outcome:    model.OutcomeError,
			ReasonCode: model.ReasonIncompleteInputs,
			Summary:    fmt.Sprintf("unsupported rust proof mode %q (want verus or kani)", mode),
			ElapsedMS:  float64(time.Since(start).Microseconds()) / 1000.0,
		}
	}

	obID := strings.TrimSpace(opts.ObligationID)
	scope := VerusScope
	engineName := "verus"
	if mode == ModeKani {
		scope = KaniScope
		engineName = "kani"
		if obID == "" {
			obID = DefaultKaniObligationID
		}
	} else if obID == "" {
		obID = DefaultVerusObligationID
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
		execCmd = execBoundedCombined
	}

	hasRepo := strings.TrimSpace(opts.RepoRoot) != ""
	hasBase := strings.TrimSpace(opts.BaseSHA) != ""
	hasHead := strings.TrimSpace(opts.HeadSHA) != ""
	gitMode := hasRepo && hasBase && hasHead
	resBaseSHA, resHeadSHA, resCratePath := "", "", ""
	if gitMode {
		resBaseSHA = strings.TrimSpace(opts.BaseSHA)
		resHeadSHA = strings.TrimSpace(opts.HeadSHA)
		rawRel := strings.TrimSpace(opts.RelDir)
		if rawRel == "" || rawRel == "." {
			resCratePath = "."
		} else if cleanRel, relErr := receipt.ValidateConfinedRelPath(rawRel); relErr == nil {
			resCratePath = cleanRel
		}
	}

	buildResult := func(
		outcome model.CheckOutcome,
		reason model.ReasonCode,
		method model.EvidenceMethod,
		evKind model.EvidenceKind,
		summary string,
		filesChecked int,
		itemsChecked int,
		verifiedCount int,
		drift []DriftViolation,
		holes []TrustHole,
		ce *model.Counterexample,
		out string,
		complete bool,
		unsupported []string,
		digest string,
	) Result {
		assumptions := []string{
			"checker:" + engineName,
			"external_crate_macro_trait_deps_untracked",
		}
		if mode == ModeVerus {
			assumptions = append(assumptions, "mode:verus_verify")
		} else {
			assumptions = append(assumptions, "mode:kani_bmc_harness")
		}
		sort.Strings(assumptions)
		ob := receipt.ObligationEntry{
			ID:              obID,
			ProvenanceClass: model.ProvenanceIndependentlyVerified,
			Method:          method,
			Outcome:         outcome,
			ReasonCode:      reason,
			Scope:           scope,
			Engine: receipt.ObligationEngine{
				Name: engineName,
			},
			Coverage: receipt.ObligationCoverage{
				CompleteForScope: complete,
				Unsupported:      unsupported,
			},
			Assumptions: assumptions,
			Evidence: receipt.ObligationEvidence{
				Kind:   evKind,
				Digest: digest,
			},
		}
		if ce != nil {
			if d, err := receipt.CanonicalDigest(ce); err == nil {
				ob.CounterexampleDigest = d
			}
		}
		return Result{
			Schema:          SchemaVersion,
			Mode:            mode,
			BaseSHA:         resBaseSHA,
			HeadSHA:         resHeadSHA,
			CratePath:       resCratePath,
			Outcome:         outcome,
			ReasonCode:      reason,
			Summary:         summary,
			FilesChecked:    filesChecked,
			ItemsChecked:    itemsChecked,
			VerifiedCount:   verifiedCount,
			DriftViolations: drift,
			TrustHoles:      holes,
			Counterexample:  ce,
			BuildOutput:     model.TruncateUTF8(out, MaxBuildOutputBytes, "\n... (output truncated)"),
			ElapsedMS:       float64(time.Since(start).Microseconds()) / 1000.0,
			Obligation:      ob,
		}
	}

	// Validate entries/harnesses upfront.
	entries, entryErr := validateEntries(opts.Entries)
	if entryErr != nil {
		return buildResult(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, model.EvidenceReplayableObligation,
			entryErr.Error(), 0, 0, 0, nil, nil, nil, "", false, nil, "")
	}
	harnesses, harErr := validateHarnesses(opts.Harnesses)
	if harErr != nil {
		return buildResult(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, model.EvidenceReplayableObligation,
			harErr.Error(), 0, 0, 0, nil, nil, nil, "", false, nil, "")
	}

	if (hasBase || hasHead) && !gitMode {
		return buildResult(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, model.EvidenceReplayableObligation,
			"git anti-drift requires repo_root, base_sha, and head_sha together", 0, 0, 0, nil, nil, nil, "", false, nil, "")
	}

	var baseCrate, headCrate loadedCrate
	var loadErr error
	if gitMode {
		relDir := strings.TrimSpace(opts.RelDir)
		if relDir == "." {
			relDir = ""
		} else if relDir != "" {
			var relErr error
			relDir, relErr = receipt.ValidateConfinedRelPath(relDir)
			if relErr != nil {
				return buildResult(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, model.EvidenceReplayableObligation,
					fmt.Sprintf("invalid rel_dir: %v", relErr), 0, 0, 0, nil, nil, nil, "", false, nil, "")
			}
		}
		baseCrate, loadErr = loadCrateFromGit(ctx, opts.RepoRoot, opts.BaseSHA, relDir)
		if loadErr != nil {
			return buildResult(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, model.EvidenceReplayableObligation,
				fmt.Sprintf("load base %s crate at %s: %v", mode, gitutil.ShortSHA(opts.BaseSHA), loadErr), 0, 0, 0, nil, nil, nil, "", false, nil, "")
		}
		headCrate, loadErr = loadCrateFromGit(ctx, opts.RepoRoot, opts.HeadSHA, relDir)
		if loadErr != nil {
			outcome := model.OutcomeFailed
			reason := model.ReasonCertificateInvalid
			if errors.Is(loadErr, gitutil.ErrTreeIO) {
				outcome = model.OutcomeError
				reason = model.ReasonIncompleteInputs
			}
			return buildResult(outcome, reason, model.MethodDeterministicGitTree, model.EvidenceReplayableObligation,
				fmt.Sprintf("load head %s crate at %s: %v", mode, gitutil.ShortSHA(opts.HeadSHA), loadErr), 0, 0, 0, nil, nil, nil, "", false, nil, "")
		}
	} else {
		if strings.TrimSpace(opts.ProjectDir) == "" {
			return buildResult(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, model.EvidenceReplayableObligation,
				fmt.Sprintf("%s project directory is empty", mode), 0, 0, 0, nil, nil, nil, "", false, nil, "")
		}
		headCrate, loadErr = loadCrateFromDir(opts.ProjectDir)
		if loadErr != nil {
			outcome := model.OutcomeFailed
			reason := model.ReasonCertificateInvalid
			if errors.Is(loadErr, errRustProjectIO) {
				outcome = model.OutcomeError
				reason = model.ReasonIncompleteInputs
			}
			return buildResult(outcome, reason, model.MethodDeterministicGitTree, model.EvidenceReplayableObligation,
				fmt.Sprintf("load %s crate %q: %v", mode, opts.ProjectDir, loadErr), 0, 0, 0, nil, nil, nil, "", false, nil, "")
		}
	}

	itemsChecked := countItems(headCrate.parsed, mode)
	digest := digestCrate(mode, headCrate, entries, harnesses)

	// Step 1: Base-ref anti-drift runs FIRST before trust-hole checks, --no-exec, or binary lookup.
	if gitMode {
		baseRoots := computeCargoTargetRootsFromMeta(baseCrate.metaFiles, baseCrate.parsed)
		headRoots := computeCargoTargetRootsFromMeta(headCrate.metaFiles, headCrate.parsed)
		drift := compareSpecsWithOptions(mode, baseCrate.parsed, headCrate.parsed, entries, mode == ModeKani && !headCrate.hasCargoTOML(), baseRoots, headRoots)
		if mode == ModeKani {
			drift = append(drift, compareKaniCargoMeta(baseCrate, headCrate)...)
		}
		drift = append(drift, compareCargoConfigDrift(baseCrate, headCrate)...)
		if len(drift) > 0 {
			ce := newDriftCounterexample(drift)
			return buildResult(model.OutcomeDisproven, model.ReasonSpecWeakened, model.MethodDeterministicGitTree, model.EvidenceReplayableObligation,
				fmt.Sprintf("%s anti-drift failed (%d violation(s)): %s", mode, len(drift), drift[0].Detail),
				len(headCrate.files), itemsChecked, 0, drift, nil, ce, "", false, nil, digest)
		}
	}

	// Step 2: Static trust-hole and vacuity checks run even under --no-exec.
	holes := FilterTrustHoles(headCrate.parsed, mode)
	if mode == ModeKani {
		holes = append(holes, inspectKaniCargoMeta(headCrate)...)
	}
	if len(holes) > 0 {
		first := holes[0]
		summary := fmt.Sprintf("%s static trust-hole/vacuity check failed (%d finding(s)): %s at %s:%d",
			mode, len(holes), first.Token, first.File, first.Line)
		return buildResult(model.OutcomeFailed, model.ReasonCertificateInvalid, model.MethodDeterministicGitTree, model.EvidenceReplayableObligation,
			summary, len(headCrate.files), itemsChecked, 0, nil, holes, nil, "", false, nil, digest)
	}

	if len(headCrate.files) == 0 {
		return buildResult(model.OutcomeUnknown, model.ReasonIncompleteInputs, model.MethodDeterministicGitTree, model.EvidenceReplayableObligation,
			"no .rs files found in project", 0, 0, 0, nil, nil, nil, "", false, []string{"no_rust_files"}, "")
	}

	// Step 3: Resolve invocation targets deterministically.
	invocations, selErr := planInvocations(mode, headCrate, entries, harnesses)
	if selErr != nil {
		return buildResult(model.OutcomeFailed, model.ReasonCertificateInvalid, model.MethodDeterministicGitTree, model.EvidenceReplayableObligation,
			selErr.Error(), len(headCrate.files), itemsChecked, 0, nil, nil, nil, "", false, nil, digest)
	}

	// Step 4: Respect --no-exec after anti-drift and static trust-hole checks.
	if opts.NoExec {
		return buildResult(model.OutcomeUnknown, model.ReasonExecDisabled, model.MethodWorkingDirCommand, model.EvidenceReplayableObligation,
			fmt.Sprintf("execution disabled; static anti-drift and trust-hole checks passed, %s not run", engineName),
			len(headCrate.files), itemsChecked, 0, nil, nil, nil, "", false, []string{"exec_disabled"}, digest)
	}

	// Step 5: Locate external verifier binary matching project layout (Cargo.toml vs standalone).
	hasCargo := headCrate.hasCargoTOML()
	exePath, useStandaloneKani, lookErr := resolveCheckerBinary(mode, hasCargo, lookPath)
	if lookErr != nil {
		return buildResult(model.OutcomeUnknown, model.ReasonCheckerUnavailable, model.MethodWorkingDirCommand, model.EvidenceReplayableObligation,
			lookErr.Error(), len(headCrate.files), itemsChecked, 0, nil, nil, nil, "", false, []string{engineName + "_unavailable"}, digest)
	}

	if len(invocations) == 0 {
		return buildResult(model.OutcomeUnknown, model.ReasonIncompleteInputs, model.MethodWorkingDirCommand, model.EvidenceReplayableObligation,
			fmt.Sprintf("no %s verification targets selected", mode),
			len(headCrate.files), itemsChecked, 0, nil, nil, nil, "", false, []string{"no_targets_selected"}, digest)
	}

	// Step 6: Materialize an isolated snapshot strictly from inspected bytes.
	snapDir, snapErr := writeCrateSnapshot(headCrate)
	if snapErr != nil {
		return buildResult(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodWorkingDirCommand, model.EvidenceReplayableObligation,
			fmt.Sprintf("materialize isolated %s snapshot: %v", mode, snapErr),
			len(headCrate.files), itemsChecked, 0, nil, nil, nil, "", false, nil, "")
	}
	defer func() { _ = os.RemoveAll(snapDir) }()

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var combined strings.Builder
	totalVerified := 0
	for _, inv := range invocations {
		args := inv.args(mode, useStandaloneKani)
		out, runErr := execCmd(runCtx, snapDir, exePath, args...)
		if strings.TrimSpace(out) != "" {
			if combined.Len() > 0 {
				combined.WriteByte('\n')
			}
			combined.WriteString(strings.TrimSpace(out))
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			return buildResult(model.OutcomeError, model.ReasonIncompleteInputs, model.MethodWorkingDirCommand, model.EvidenceReplayableObligation,
				fmt.Sprintf("%s verification canceled", mode),
				len(headCrate.files), itemsChecked, totalVerified, nil, nil, nil, combined.String(), false, nil, "")
		}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) || errors.Is(runErr, context.DeadlineExceeded) || isTimeoutOutput(mode, out) {
			return buildResult(model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, model.MethodWorkingDirCommand, model.EvidenceReplayableObligation,
				fmt.Sprintf("%s timed out or hit resource limit after %s", mode, timeout),
				len(headCrate.files), itemsChecked, totalVerified, nil, nil, nil, combined.String(), false, []string{engineName + "_timeout"}, "")
		}

		var count int
		var outcome model.CheckOutcome
		var reason model.ReasonCode
		var msg string
		if mode == ModeVerus {
			count, outcome, reason, msg = evaluateVerusOutput(inv.target, out, runErr)
		} else {
			count, outcome, reason, msg = evaluateKaniOutput(inv.target, out, runErr)
		}
		if outcome != model.OutcomeProven {
			return buildResult(outcome, reason, model.MethodWorkingDirCommand, model.EvidenceReplayableObligation,
				msg, len(headCrate.files), itemsChecked, totalVerified, nil, nil, nil, combined.String(), false, nil, digest)
		}
		totalVerified += count
	}

	if totalVerified < 1 {
		return buildResult(model.OutcomeUnknown, model.ReasonIncompleteInputs, model.MethodWorkingDirCommand, model.EvidenceReplayableObligation,
			fmt.Sprintf("%s reported 0 verified items", mode),
			len(headCrate.files), itemsChecked, 0, nil, nil, nil, combined.String(), false, []string{"zero_verified"}, digest)
	}

	summary := fmt.Sprintf("%s verified %d %s across %s",
		mode, totalVerified, pluralizeItem(mode, totalVerified), model.FormatCount(len(headCrate.files), "file", "files"))
	return buildResult(model.OutcomeProven, model.ReasonNone, model.MethodWorkingDirCommand, model.EvidenceCheckedProofCertificate,
		summary, len(headCrate.files), itemsChecked, totalVerified, nil, nil, nil, combined.String(), true, nil, digest)
}

func pluralizeItem(mode Mode, n int) string {
	if mode == ModeKani {
		if n == 1 {
			return "harness"
		}
		return "harnesses"
	}
	if n == 1 {
		return "item"
	}
	return "items"
}

type checkerInvocation struct {
	target    string
	relFile   string
	hasMainFn bool
}

func (iv checkerInvocation) args(mode Mode, standaloneKani bool) []string {
	if mode == ModeVerus {
		if !iv.hasMainFn {
			return []string{"--no-cheating", "--crate-type=lib", filepath.FromSlash(iv.relFile)}
		}
		return []string{"--no-cheating", filepath.FromSlash(iv.relFile)}
	}
	args := make([]string, 0, 4)
	if standaloneKani && iv.relFile != "" {
		args = append(args, filepath.FromSlash(iv.relFile))
	}
	args = append(args, "--harness", iv.target, "--exact")
	return args
}

func resolveCheckerBinary(mode Mode, hasCargoTOML bool, lookPath func(string) (string, error)) (exePath string, standaloneKani bool, err error) {
	if mode == ModeVerus {
		p, lErr := lookPath("verus")
		if lErr != nil || strings.TrimSpace(p) == "" {
			return "", false, errors.New("verus executable not found in PATH")
		}
		return p, false, nil
	}
	if hasCargoTOML {
		if p, lErr := lookPath("cargo-kani"); lErr == nil && strings.TrimSpace(p) != "" {
			return p, false, nil
		}
		return "", false, errors.New("cargo-kani executable not found in PATH for Cargo.toml project")
	}
	if p, lErr := lookPath("kani"); lErr == nil && strings.TrimSpace(p) != "" {
		return p, true, nil
	}
	return "", false, errors.New("standalone kani executable not found in PATH")
}

func planInvocations(mode Mode, crate loadedCrate, entries, harnesses []string) ([]checkerInvocation, error) {
	presentFiles := make(map[string]ParsedFile, len(crate.files))
	for _, f := range crate.files {
		presentFiles[f.relPath] = f.parsed
	}

	if mode == ModeVerus {
		if len(entries) > 0 {
			out := make([]checkerInvocation, 0, len(entries))
			for _, e := range entries {
				pf, ok := presentFiles[e]
				if !ok {
					return nil, fmt.Errorf("requested verus entry %q not found in project", e)
				}
				out = append(out, checkerInvocation{target: e, relFile: e, hasMainFn: pf.HasMainFn})
			}
			return out, nil
		}
		if len(crate.files) == 1 {
			f := crate.files[0]
			return []checkerInvocation{{target: f.relPath, relFile: f.relPath, hasMainFn: f.parsed.HasMainFn}}, nil
		}
		for _, candidate := range []string{"src/lib.rs", "src/main.rs", "lib.rs", "main.rs"} {
			if pf, ok := presentFiles[candidate]; ok {
				return []checkerInvocation{{target: candidate, relFile: candidate, hasMainFn: pf.HasMainFn}}, nil
			}
		}
		return nil, errors.New("multiple .rs files found; specify --verus-entries explicitly")
	}

	// Kani mode: resolve requested or discovered #[kani::proof] harnesses using
	// logical module paths derived from the Cargo target graph (or standalone file root).
	standalone := !crate.hasCargoTOML()
	logicalModPaths := map[string][]string{}
	if !standalone {
		cargoRoots := computeCargoTargetRootsFromMeta(crate.metaFiles, crate.parsed)
		var modErr error
		logicalModPaths, modErr = computeCargoKaniLogicalModPaths(crate.parsed, cargoRoots)
		if modErr != nil {
			return nil, modErr
		}
	}
	invokeTargets := func(h KaniHarness) []string {
		local := h.Name
		if h.Scope != "" {
			local = h.Scope + "::" + h.Name
		}
		if standalone {
			return []string{local}
		}
		if modPaths, ok := logicalModPaths[h.File]; ok && len(modPaths) > 0 {
			out := make([]string, 0, len(modPaths))
			for _, mp := range modPaths {
				if mp != "" {
					out = append(out, mp+"::"+local)
				} else {
					out = append(out, local)
				}
			}
			return out
		}
		return []string{h.FullName}
	}
	logicalLookup := make(map[string][]KaniHarness)
	aliasLookup := make(map[string][]KaniHarness)
	harnessShort := make(map[string][]KaniHarness)
	for _, pf := range crate.parsed {
		for _, h := range pf.KaniHarnesses {
			aliasAdded := false
			for _, tgt := range invokeTargets(h) {
				logicalLookup[tgt] = append(logicalLookup[tgt], h)
				if h.FullName != tgt && !aliasAdded {
					aliasLookup[h.FullName] = append(aliasLookup[h.FullName], h)
					aliasAdded = true
				}
			}
			harnessShort[h.Name] = append(harnessShort[h.Name], h)
		}
	}

	if len(harnesses) > 0 {
		out := make([]checkerInvocation, 0, len(harnesses))
		seen := make(map[string]bool, len(harnesses))
		for _, req := range harnesses {
			if hs, ok := logicalLookup[req]; ok {
				files := make([]string, 0, len(hs))
				for _, h := range hs {
					if !slices.Contains(files, h.File) {
						files = append(files, h.File)
					}
				}
				if len(files) > 1 {
					return nil, fmt.Errorf("ambiguous Kani harness name %q found in multiple files: %s", req, strings.Join(files, ", "))
				}
				if !standalone && len(hs) > 1 {
					return nil, fmt.Errorf("ambiguous Kani harness name %q in %s", req, files[0])
				}
				tgt := req
				key := tgt
				if standalone {
					key = files[0] + "::" + tgt
				}
				if !seen[key] {
					seen[key] = true
					out = append(out, checkerInvocation{target: tgt, relFile: files[0]})
				}
				continue
			}
			if hs, ok := aliasLookup[req]; ok {
				if len(hs) > 1 {
					return nil, fmt.Errorf("ambiguous Kani harness alias %q; qualify with logical target module path", req)
				}
				h := hs[0]
				for _, tgt := range invokeTargets(h) {
					if lMatches := logicalLookup[tgt]; len(lMatches) > 1 {
						files := make([]string, 0, len(lMatches))
						for _, lm := range lMatches {
							if !slices.Contains(files, lm.File) {
								files = append(files, lm.File)
							}
						}
						if len(files) > 1 || !standalone {
							return nil, fmt.Errorf("ambiguous Kani harness alias %q resolves to shared target %q across %s", req, tgt, strings.Join(files, ", "))
						}
					}
					key := tgt
					if standalone {
						key = h.File + "::" + tgt
					}
					if !seen[key] {
						seen[key] = true
						out = append(out, checkerInvocation{target: tgt, relFile: h.File})
					}
				}
				continue
			}
			if !strings.Contains(req, "::") && len(harnessShort[req]) == 1 {
				h := harnessShort[req][0]
				for _, tgt := range invokeTargets(h) {
					key := tgt
					if standalone {
						key = h.File + "::" + tgt
					}
					if !seen[key] {
						seen[key] = true
						out = append(out, checkerInvocation{target: tgt, relFile: h.File})
					}
				}
				continue
			}
			if !strings.Contains(req, "::") && len(harnessShort[req]) > 1 {
				return nil, fmt.Errorf("ambiguous Kani harness name %q; qualify with module path", req)
			}
			return nil, fmt.Errorf("requested Kani harness %q was not found in any .rs file", req)
		}
		return out, nil
	}

	type invKey struct {
		file   string
		target string
	}
	seen := make(map[invKey]bool)
	cargoTargetFiles := make(map[string][]string)
	var out []checkerInvocation
	for _, pf := range crate.parsed {
		for _, h := range pf.KaniHarnesses {
			for _, tgt := range invokeTargets(h) {
				if !standalone {
					if !slices.Contains(cargoTargetFiles[tgt], h.File) {
						cargoTargetFiles[tgt] = append(cargoTargetFiles[tgt], h.File)
					}
					if len(cargoTargetFiles[tgt]) > 1 {
						return nil, fmt.Errorf("ambiguous Kani harness target %q across multiple Cargo files: %s", tgt, strings.Join(cargoTargetFiles[tgt], ", "))
					}
				}
				k := invKey{target: tgt}
				if standalone {
					k.file = h.File
				}
				if seen[k] {
					continue
				}
				seen[k] = true
				out = append(out, checkerInvocation{target: tgt, relFile: h.File})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].relFile != out[j].relFile {
			return out[i].relFile < out[j].relFile
		}
		return out[i].target < out[j].target
	})
	return out, nil
}

func isTimeoutOutput(mode Mode, out string) bool {
	if mode == ModeVerus {
		return verusTimeoutRe.MatchString(out)
	}
	return kaniTimeoutRe.MatchString(out)
}

func evaluateVerusOutput(target, out string, runErr error) (verified int, outcome model.CheckOutcome, reason model.ReasonCode, msg string) {
	if runErr != nil {
		return 0, model.OutcomeFailed, model.ReasonCertificateInvalid,
			fmt.Sprintf("verus %s failed: %v", target, runErr)
	}
	matches := verusResultsRe.FindAllStringSubmatch(out, -1)
	if len(matches) == 0 {
		return 0, model.OutcomeUnknown, model.ReasonIncompleteInputs,
			fmt.Sprintf("verus %s exited 0 without recognized verification summary", target)
	}
	// Reject admit/assume/error lines even on exit 0.
	normalized := strings.ReplaceAll(out, "\r\n", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		scrubbed := verusResultsRe.ReplaceAllString(line, "")
		if verusAdmitRe.MatchString(scrubbed) || verusErrLineRe.MatchString(scrubbed) {
			return 0, model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("verus %s output contains disqualifying admit/assume/error marker", target)
		}
		if strings.Contains(strings.ToLower(scrubbed), "warning") &&
			(strings.Contains(strings.ToLower(scrubbed), "error") || strings.Contains(strings.ToLower(scrubbed), "unverified") || strings.Contains(strings.ToLower(scrubbed), "skipped")) {
			return 0, model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("verus %s output contains disqualifying verification warning", target)
		}
	}

	totalVerified := 0
	for _, m := range matches {
		vCount, vErr := strconv.Atoi(m[1])
		eCount, eErr := strconv.Atoi(m[2])
		if vErr != nil || eErr != nil {
			return 0, model.OutcomeUnknown, model.ReasonIncompleteInputs,
				fmt.Sprintf("verus %s summary counts overflowed or failed to parse", target)
		}
		if eCount > 0 {
			return 0, model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("verus %s reported %d error(s)", target, eCount)
		}
		if vCount < 1 {
			return 0, model.OutcomeUnknown, model.ReasonIncompleteInputs,
				fmt.Sprintf("verus %s reported 0 verified items", target)
		}
		totalVerified += vCount
	}
	if totalVerified < 1 {
		return 0, model.OutcomeUnknown, model.ReasonIncompleteInputs,
			fmt.Sprintf("verus %s verified 0 items", target)
	}
	return totalVerified, model.OutcomeProven, model.ReasonNone, ""
}

func evaluateKaniOutput(target, out string, runErr error) (verified int, outcome model.CheckOutcome, reason model.ReasonCode, msg string) {
	if kaniFailRe.MatchString(out) {
		return 0, model.OutcomeDisproven, model.ReasonCounterexampleFound,
			fmt.Sprintf("kani harness %s reported verification failure", target)
	}
	if kaniUnreachRe.MatchString(out) {
		return 0, model.OutcomeFailed, model.ReasonCertificateInvalid,
			fmt.Sprintf("kani harness %s reported UNREACHABLE check", target)
	}
	if kaniUndetRe.MatchString(out) {
		return 0, model.OutcomeUnknown, model.ReasonIncompleteInputs,
			fmt.Sprintf("kani harness %s reported UNDETERMINED verification result", target)
	}
	if runErr != nil {
		return 0, model.OutcomeFailed, model.ReasonCertificateInvalid,
			fmt.Sprintf("kani harness %s failed: %v", target, runErr)
	}

	normalized := strings.ReplaceAll(out, "\r\n", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		scrubbed := kaniZeroAllowRe.ReplaceAllString(line, "")
		if kaniBadWordRe.MatchString(scrubbed) {
			return 0, model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("kani harness %s output contains disqualifying status marker", target)
		}
	}

	successMatches := kaniSuccessRe.FindAllString(normalized, -1)
	if len(successMatches) == 0 {
		return 0, model.OutcomeUnknown, model.ReasonIncompleteInputs,
			fmt.Sprintf("kani harness %s exited 0 without VERIFICATION:- SUCCESSFUL", target)
	}

	if sm := kaniSummaryRe.FindStringSubmatch(normalized); sm != nil {
		vCount, vErr := strconv.Atoi(sm[1])
		fCount, fErr := strconv.Atoi(sm[2])
		tCount, tErr := strconv.Atoi(sm[3])
		if vErr != nil || fErr != nil || tErr != nil || fCount > 0 || tCount != vCount {
			return 0, model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("kani harness %s summary did not confirm clean verification (%s)", target, sm[0])
		}
		if vCount < 1 {
			return 0, model.OutcomeUnknown, model.ReasonIncompleteInputs,
				fmt.Sprintf("kani harness %s reported 0 verified harnesses (%s)", target, sm[0])
		}
		return vCount, model.OutcomeProven, model.ReasonNone, ""
	}
	return len(successMatches), model.OutcomeProven, model.ReasonNone, ""
}

func newDriftCounterexample(drift []DriftViolation) *model.Counterexample {
	first := drift[0]
	head := first.HeadSignature
	if head == "" {
		head = "<deleted>"
	}
	return &model.Counterexample{
		ObligationID: AntiDriftObligationID,
		Summary:      fmt.Sprintf("%s: %s", first.Name, first.Detail),
		Input: map[string]any{
			"kind":       first.Kind,
			"name":       first.Name,
			"decl_kind":  first.DeclKind,
			"base_file":  first.BaseFile,
			"head_file":  first.HeadFile,
			"violations": len(drift),
		},
		BaseResult:              first.BaseSignature,
		HeadResult:              head,
		ReproducibleInEvaluator: true,
	}
}

func countItems(files []ParsedFile, mode Mode) int {
	total := 0
	for _, f := range files {
		if mode == ModeKani {
			total += len(f.KaniHarnesses) + len(f.KaniContracts)
		} else {
			for _, d := range f.VerusDecls {
				if isTrackedVerusDecl(d) {
					total++
				}
			}
		}
	}
	return total
}

func validateEntries(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, item := range raw {
		clean, err := receipt.ValidateConfinedRelPath(item)
		if err != nil {
			return nil, fmt.Errorf("invalid verus entry %q: %w", item, err)
		}
		if !strings.HasSuffix(clean, ".rs") {
			return nil, fmt.Errorf("verus entry %q must end with .rs", item)
		}
		if seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	sort.Strings(out)
	return out, nil
}

func validateHarnesses(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, item := range raw {
		if err := ValidateHarnessName(item); err != nil {
			return nil, err
		}
		trimmed := strings.TrimSpace(item)
		if seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out, nil
}

func isCargoConfigPath(rel string) bool {
	return rel == ".cargo/config.toml" || rel == ".cargo/config" ||
		strings.HasSuffix(rel, "/.cargo/config.toml") || strings.HasSuffix(rel, "/.cargo/config")
}

func compareCargoConfigDrift(baseCrate, headCrate loadedCrate) []DriftViolation {
	collect := func(c loadedCrate) map[string]string {
		m := make(map[string]string)
		for _, mf := range c.metaFiles {
			if isCargoConfigPath(mf.relPath) {
				m[mf.relPath] = receipt.SHA256Digest(mf.raw)
			}
		}
		return m
	}
	baseCfg := collect(baseCrate)
	headCfg := collect(headCrate)
	pathSet := make(map[string]bool, len(baseCfg)+len(headCfg))
	for p := range baseCfg {
		pathSet[p] = true
	}
	for p := range headCfg {
		pathSet[p] = true
	}
	paths := make([]string, 0, len(pathSet))
	for p := range pathSet {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var out []DriftViolation
	for _, p := range paths {
		bd, inBase := baseCfg[p]
		hd, inHead := headCfg[p]
		if inBase && inHead && bd == hd {
			continue
		}
		bSig, hSig := bd, hd
		if !inBase {
			bSig = "<none>"
		}
		if !inHead {
			hSig = "<deleted>"
		}
		out = append(out, DriftViolation{
			Kind:          "cargo_config_changed",
			Name:          p,
			DeclKind:      "cargo_config",
			BaseFile:      p,
			HeadFile:      p,
			BaseSignature: bSig,
			HeadSignature: hSig,
			Detail:        fmt.Sprintf("Cargo config %s changed between base and head", p),
		})
	}
	return out
}

func isCrateMetaFile(rel string) bool {
	switch rel {
	case "Cargo.toml", "Cargo.lock", ".cargo/config.toml", ".cargo/config", "rust-toolchain", "rust-toolchain.toml":
		return true
	}
	base := path.Base(rel)
	return base == "Cargo.toml" || base == "Cargo.lock" ||
		strings.HasSuffix(rel, "/.cargo/config.toml") || strings.HasSuffix(rel, "/.cargo/config") ||
		base == "rust-toolchain" || base == "rust-toolchain.toml"
}

func loadCrateFromGit(ctx context.Context, repoRoot, treeRef, relDir string) (loadedCrate, error) {
	tree := gitutil.NewSSHTree(ctx, repoRoot, treeRef)
	paths, err := tree.ListPaths()
	if err != nil {
		return loadedCrate{}, err
	}
	prefix := ""
	if relDir != "" {
		prefix = relDir + "/"
	}

	var crate loadedCrate
	for _, p := range paths {
		if prefix != "" && !strings.HasPrefix(p, prefix) {
			continue
		}
		localRel := strings.TrimPrefix(p, prefix)
		segs := strings.Split(localRel, "/")
		if slices.Contains(segs, ".git") || slices.Contains(segs, "target") {
			continue
		}
		if isCrateMetaFile(localRel) {
			data, isSym, _, readErr := tree.ReadEntryBounded(p, MaxManifestFileBytes)
			if readErr != nil {
				return loadedCrate{}, fmt.Errorf("read %s: %w", p, readErr)
			}
			if isSym {
				return loadedCrate{}, fmt.Errorf("crate file %q must not be a symlink", localRel)
			}
			crate.metaFiles = append(crate.metaFiles, loadedRustMeta{relPath: localRel, raw: data})
			continue
		}
		if !strings.HasSuffix(localRel, ".rs") {
			continue
		}
		if len(crate.files) >= MaxRustFiles {
			return loadedCrate{}, fmt.Errorf("rust project exceeds max file count of %d", MaxRustFiles)
		}
		data, isSym, _, readErr := tree.ReadEntryBounded(p, MaxRustFileBytes)
		if readErr != nil {
			return loadedCrate{}, fmt.Errorf("read %s: %w", p, readErr)
		}
		if isSym {
			return loadedCrate{}, fmt.Errorf("rust source %q must not be a symlink", localRel)
		}
		parsed, parseErr := ParseFile(localRel, data)
		if parseErr != nil {
			return loadedCrate{}, parseErr
		}
		crate.files = append(crate.files, loadedRustFile{
			relPath: localRel,
			digest:  receipt.SHA256Digest(data),
			raw:     data,
			parsed:  parsed,
		})
		crate.parsed = append(crate.parsed, parsed)
	}
	sort.Slice(crate.files, func(i, j int) bool { return crate.files[i].relPath < crate.files[j].relPath })
	sort.Slice(crate.metaFiles, func(i, j int) bool { return crate.metaFiles[i].relPath < crate.metaFiles[j].relPath })
	sort.Slice(crate.parsed, func(i, j int) bool { return crate.parsed[i].RelPath < crate.parsed[j].RelPath })
	return crate, nil
}

func loadCrateFromDir(projectDir string) (loadedCrate, error) {
	if strings.ContainsRune(projectDir, 0) {
		return loadedCrate{}, errors.New("project directory contains NUL byte")
	}
	cleanDir := filepath.Clean(projectDir)
	dirInfo, err := os.Lstat(cleanDir)
	if err != nil {
		return loadedCrate{}, fmt.Errorf("%w: stat %q: %w", errRustProjectIO, projectDir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return loadedCrate{}, fmt.Errorf("project directory %q must be a real directory", projectDir)
	}

	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		return loadedCrate{}, fmt.Errorf("%w: open root %q: %w", errRustProjectIO, projectDir, err)
	}
	defer func() { _ = root.Close() }()

	stat, err := root.Stat(".")
	if err != nil {
		return loadedCrate{}, fmt.Errorf("%w: stat opened root %q: %w", errRustProjectIO, projectDir, err)
	}
	if !stat.IsDir() || !os.SameFile(dirInfo, stat) {
		return loadedCrate{}, fmt.Errorf("project directory %q changed during open", projectDir)
	}

	var crate loadedCrate
	if walkErr := scanRustRoot(root, "", &crate); walkErr != nil {
		return loadedCrate{}, walkErr
	}
	sort.Slice(crate.files, func(i, j int) bool { return crate.files[i].relPath < crate.files[j].relPath })
	sort.Slice(crate.metaFiles, func(i, j int) bool { return crate.metaFiles[i].relPath < crate.metaFiles[j].relPath })
	sort.Slice(crate.parsed, func(i, j int) bool { return crate.parsed[i].RelPath < crate.parsed[j].RelPath })
	return crate, nil
}

func scanRustRoot(cur *os.Root, prefix string, crate *loadedCrate) error {
	df, err := cur.Open(".")
	if err != nil {
		return fmt.Errorf("%w: open dir %q: %w", errRustProjectIO, prefix, err)
	}
	entries, rdErr := df.ReadDir(-1)
	clErr := df.Close()
	if rdErr != nil {
		return fmt.Errorf("%w: read dir %q: %w", errRustProjectIO, prefix, rdErr)
	}
	if clErr != nil {
		return fmt.Errorf("%w: close dir %q: %w", errRustProjectIO, prefix, clErr)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	for _, entry := range entries {
		name := entry.Name()
		if name == ".git" || name == "target" {
			continue
		}
		rel := name
		if prefix != "" {
			rel = prefix + "/" + name
		}
		info, statErr := cur.Lstat(name)
		if statErr != nil {
			return fmt.Errorf("%w: lstat %q: %w", errRustProjectIO, rel, statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink %q rejected inside confined rust project root", rel)
		}
		if info.IsDir() {
			sub, openErr := cur.OpenRoot(name)
			if openErr != nil {
				return fmt.Errorf("%w: open subdir %q: %w", errRustProjectIO, rel, openErr)
			}
			subStat, ssErr := sub.Stat(".")
			if ssErr != nil || !subStat.IsDir() || !os.SameFile(info, subStat) {
				_ = sub.Close()
				return fmt.Errorf("subdirectory %q changed during open", rel)
			}
			subErr := scanRustRoot(sub, rel, crate)
			_ = sub.Close()
			if subErr != nil {
				return subErr
			}
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if isCrateMetaFile(rel) {
			data, rErr := readRootFileBounded(cur, name, rel, info, MaxManifestFileBytes)
			if rErr != nil {
				return rErr
			}
			crate.metaFiles = append(crate.metaFiles, loadedRustMeta{relPath: rel, raw: data})
			continue
		}
		if !strings.HasSuffix(name, ".rs") {
			continue
		}
		if len(crate.files) >= MaxRustFiles {
			return fmt.Errorf("rust project exceeds max file count of %d", MaxRustFiles)
		}
		data, rErr := readRootFileBounded(cur, name, rel, info, MaxRustFileBytes)
		if rErr != nil {
			return rErr
		}
		parsed, pErr := ParseFile(rel, data)
		if pErr != nil {
			return pErr
		}
		crate.files = append(crate.files, loadedRustFile{
			relPath: rel,
			digest:  receipt.SHA256Digest(data),
			raw:     data,
			parsed:  parsed,
		})
		crate.parsed = append(crate.parsed, parsed)
	}
	return nil
}

func readRootFileBounded(root *os.Root, name, rel string, expected os.FileInfo, maxBytes int64) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("%w: open %q: %w", errRustProjectIO, rel, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: stat %q: %w", errRustProjectIO, rel, err)
	}
	if !fi.Mode().IsRegular() || !os.SameFile(expected, fi) {
		return nil, fmt.Errorf("%q changed or is not regular", rel)
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("%q exceeds max size of %d bytes", rel, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read %q: %w", errRustProjectIO, rel, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%q exceeds max size of %d bytes", rel, maxBytes)
	}
	return data, nil
}

func writeCrateSnapshot(crate loadedCrate) (string, error) {
	dir, err := os.MkdirTemp("", "latis-rustproof-snap-*")
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(dir)
		}
	}()
	writeOne := func(rel string, data []byte) error {
		clean, vErr := receipt.ValidateConfinedRelPath(rel)
		if vErr != nil {
			return fmt.Errorf("invalid snapshot path %q: %w", rel, vErr)
		}
		dest := filepath.Join(dir, filepath.FromSlash(clean))
		if mkErr := os.MkdirAll(filepath.Dir(dest), 0o700); mkErr != nil {
			return mkErr
		}
		return os.WriteFile(dest, data, 0o600)
	}
	for _, m := range crate.metaFiles {
		if err := writeOne(m.relPath, m.raw); err != nil {
			return "", err
		}
	}
	for _, f := range crate.files {
		if err := writeOne(f.relPath, f.raw); err != nil {
			return "", err
		}
	}
	ok = true
	return dir, nil
}

type cappedOutput struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	capN int
}

func (c *cappedOutput) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if rem := c.capN - c.buf.Len(); rem > 0 {
		chunk := p
		if len(chunk) > rem {
			chunk = chunk[:rem]
		}
		_, _ = c.buf.Write(chunk)
	}
	return len(p), nil
}

func (c *cappedOutput) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func execBoundedCombined(ctx context.Context, workDir, exe string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = workDir
	cmd.WaitDelay = execWaitDelay
	setupProcessGroup(cmd)
	out := &cappedOutput{capN: maxCapturedBytes}
	cmd.Stdout = out
	cmd.Stderr = out
	err := cmd.Run()
	killProcessGroup(cmd)
	return out.String(), err
}

func digestCrate(mode Mode, crate loadedCrate, entries, harnesses []string) string {
	type fileHash struct {
		Path   string `json:"path"`
		Digest string `json:"digest"`
	}
	hashes := make([]fileHash, len(crate.files))
	for i, f := range crate.files {
		hashes[i] = fileHash{Path: f.relPath, Digest: f.digest}
	}
	sort.Slice(hashes, func(i, j int) bool { return hashes[i].Path < hashes[j].Path })
	var metaHashes []fileHash
	for _, m := range crate.metaFiles {
		metaHashes = append(metaHashes, fileHash{Path: m.relPath, Digest: receipt.SHA256Digest(m.raw)})
	}
	sort.Slice(metaHashes, func(i, j int) bool { return metaHashes[i].Path < metaHashes[j].Path })
	payload := struct {
		Mode      Mode       `json:"mode"`
		Files     []fileHash `json:"files"`
		MetaFiles []fileHash `json:"meta_files,omitempty"`
		Entries   []string   `json:"entries,omitempty"`
		Harnesses []string   `json:"harnesses,omitempty"`
	}{
		Mode:      mode,
		Files:     hashes,
		MetaFiles: metaHashes,
		Entries:   slices.Clone(entries),
		Harnesses: slices.Clone(harnesses),
	}
	digest, err := receipt.CanonicalDigest(payload)
	if err != nil {
		return ""
	}
	return digest
}
