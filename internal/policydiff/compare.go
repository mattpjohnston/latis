package policydiff

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

type scopeMode int

const (
	scopeComplete scopeMode = iota
	scopeStandaloneSingleFile
	scopeIncompleteTree
)

const maxInspectedRegoSiblings = MaxPolicyFiles * 4

var (
	errTargetIsDir     = errors.New("policy file target is a directory")
	errTargetSubmodule = errors.New("policy path overlaps git submodule")
)

// CompareBytes evaluates semantic containment (H ⊆ B) for single base and head policy contents.
func CompareBytes(format Format, baseName string, baseBytes []byte, headName string, headBytes []byte, opts Options) Result {
	opts.Format = format
	if opts.verify == "" {
		opts.verify = opts.fileCommand(baseName, headName)
	}
	start := time.Now()
	fmtSel, err := resolveFormat(format, baseName, headName)
	if err != nil {
		res := Result{Schema: SchemaVersion, BaseFile: baseName, HeadFile: headName, Format: format}
		return finalizeResult(res, start, opts, model.OutcomeUnknown, model.ReasonUnsupportedSemantics, err.Error(), "", false, []string{err.Error()})
	}
	baseFiles := map[string]string{}
	headFiles := map[string]string{}
	if len(baseBytes) > 0 || baseName != "" {
		baseFiles[baseName] = string(baseBytes)
	}
	if len(headBytes) > 0 || headName != "" {
		headFiles[headName] = string(headBytes)
	}
	cedarScope := scopeComplete
	regoScope := scopeComplete
	switch fmtSel {
	case FormatCedar:
		cedarScope = scopeStandaloneSingleFile
	case FormatRego:
		regoScope = scopeStandaloneSingleFile
	case FormatAuto:
	}
	res := compareFileMaps(fmtSel, baseFiles, headFiles, opts, start, cedarScope, regoScope)
	res.BaseFile = baseName
	res.HeadFile = headName
	return res
}

func (o *Options) fileCommand(base, head string) string {
	cmd := model.ProofCommand{Name: "policy-diff", ObligationID: o.ObligationID}
	return cmd.Rerun("--base-file", base, "--head-file", head)
}

// CompareFiles reads basePath and headPath with symlink rejection and bounded regular-file
// checks via os.OpenRoot, then evaluates semantic containment (H ⊆ B).
func CompareFiles(basePath, headPath string, opts Options) Result {
	opts.verify = opts.fileCommand(basePath, headPath)
	start := time.Now()
	baseBytes, err := readSingleLocalFile(basePath, MaxPolicyBytes)
	if err != nil {
		r := Result{Schema: SchemaVersion, BaseFile: basePath, HeadFile: headPath, Format: opts.Format, IOError: !errors.Is(err, errBudgetExceeded)}
		reason := model.ReasonIncompleteInputs
		if errors.Is(err, errBudgetExceeded) {
			reason = model.ReasonSolverBudgetExhausted
		}
		return finalizeResult(r, start, opts, model.OutcomeUnknown, reason, fmt.Sprintf("read base policy %s failed", basePath), err.Error(), false, nil)
	}
	headBytes, err := readSingleLocalFile(headPath, MaxPolicyBytes)
	if err != nil {
		r := Result{Schema: SchemaVersion, BaseFile: basePath, HeadFile: headPath, Format: opts.Format, IOError: !errors.Is(err, errBudgetExceeded)}
		reason := model.ReasonIncompleteInputs
		if errors.Is(err, errBudgetExceeded) {
			reason = model.ReasonSolverBudgetExhausted
		}
		return finalizeResult(r, start, opts, model.OutcomeUnknown, reason, fmt.Sprintf("read head policy %s failed", headPath), err.Error(), false, nil)
	}
	fmtSel := opts.Format
	if fmtSel == "" {
		fmtSel = FormatAuto
	}
	return CompareBytes(fmtSel, basePath, baseBytes, headPath, headBytes, opts)
}

// EvaluateGitRange compares a committed policy file or directory at BaseSHA and HeadSHA
// inside RepoRoot using immutable hook-free git plumbing.
func EvaluateGitRange(ctx context.Context, opts RangeOptions) Result {
	start := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}
	cmpOpts := Options{
		Format:       opts.Format,
		ObligationID: opts.ObligationID,
		LatisVersion: opts.LatisVersion,
	}
	if cmpOpts.Format == "" {
		cmpOpts.Format = FormatAuto
	}
	cmd := model.ProofCommand{Name: "policy-diff", Path: opts.RepoRoot, Base: opts.BaseSHA, Head: opts.HeadSHA, ObligationID: opts.ObligationID}
	cmpOpts.verify = cmd.Rerun("--path", opts.RelPath)
	cleanRel, relErr := validateRepoRelTarget(opts.RelPath)
	res := Result{
		Schema:  SchemaVersion,
		Repo:    strings.TrimSpace(opts.RepoRoot),
		Path:    cleanRel,
		BaseSHA: strings.TrimSpace(opts.BaseSHA),
		HeadSHA: strings.TrimSpace(opts.HeadSHA),
		Format:  cmpOpts.Format,
	}
	if relErr != nil {
		res.Path = strings.TrimSpace(opts.RelPath)
		res.IOError = true
		return finalizeResult(res, start, cmpOpts, model.OutcomeFailed, model.ReasonIncompleteInputs, "invalid policy path", relErr.Error(), false, nil)
	}
	repoRoot := strings.TrimSpace(opts.RepoRoot)
	if repoRoot == "" {
		res.IOError = true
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

	baseFiles, headFiles, cedarScope, regoScope, side, readErr := readGitPolicyScopePair(ctx, repoRoot, baseSHA, headSHA, cleanRel, cmpOpts.Format)
	if readErr != nil {
		return gitReadErrorResult(res, start, cmpOpts, side, readErr)
	}

	out := compareScopedFileMaps(cmpOpts.Format, baseFiles, headFiles, cmpOpts, start, cedarScope, regoScope)
	out.Repo = repoRoot
	out.Path = cleanRel
	out.BaseSHA = baseSHA
	out.HeadSHA = headSHA
	out.Obligation = buildObligation(cmpOpts, out.baseDigest, out.headDigest, out.Outcome, out.ReasonCode, out.Obligation.Coverage.CompleteForScope, out.Unsupported, assumptionsForResult(out), out.Counterexample)
	return out
}

func gitReadErrorResult(res Result, start time.Time, opts Options, side string, err error) Result {
	if errors.Is(err, errTargetSubmodule) {
		return finalizeResult(res, start, opts, model.OutcomeUnknown, model.ReasonIncompleteInputs, fmt.Sprintf("%s policy scope overlaps git submodule", side), err.Error(), false, []string{"policy_target_submodule"})
	}
	if errors.Is(err, errTargetIsDir) {
		return finalizeResult(res, start, opts, model.OutcomeUnknown, model.ReasonIncompleteInputs, fmt.Sprintf("%s policy target %s is a directory, not a file", side, res.Path), err.Error(), false, []string{"policy_target_is_directory"})
	}
	if errors.Is(err, errBudgetExceeded) || errors.Is(err, gitutil.ErrTooLarge) {
		return finalizeResult(res, start, opts, model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, fmt.Sprintf("%s policy scope exceeded limit: %v", side, err), err.Error(), false, []string{"policy_budget_exceeded"})
	}
	if errors.Is(err, errSymlink) {
		return finalizeResult(res, start, opts, model.OutcomeFailed, model.ReasonIncompleteInputs, fmt.Sprintf("%s policy scope contains symlink", side), err.Error(), false, []string{"policy_symlink_rejected"})
	}
	res.IOError = true
	return finalizeResult(res, start, opts, model.OutcomeFailed, model.ReasonIncompleteInputs, fmt.Sprintf("read %s policy scope failed", side), err.Error(), false, nil)
}

func hasTreeDirPrefix(allPaths []string, cleanRel string) bool {
	if cleanRel == "." {
		return len(allPaths) > 0
	}
	prefix := cleanRel + "/"
	for _, p := range allPaths {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func submoduleOverlapsTarget(submodules map[string]string, cleanRel string) (string, bool) {
	for _, sm := range slices.Sorted(maps.Keys(submodules)) {
		if cleanRel == "." || sm == cleanRel || strings.HasPrefix(sm, cleanRel+"/") || strings.HasPrefix(cleanRel, sm+"/") {
			return sm, true
		}
	}
	return "", false
}

func readGitPolicyScopePair(ctx context.Context, repoRoot, baseSHA, headSHA, cleanRel string, format Format) (baseOut, headOut map[string]string, cedarScope, regoScope scopeMode, side string, err error) {
	baseTree := gitutil.NewSSHTree(ctx, repoRoot, baseSHA)
	baseAll, err := baseTree.ListPaths()
	if err != nil {
		return nil, nil, scopeComplete, scopeComplete, "base", err
	}
	baseSubs, err := baseTree.SubmodulePaths()
	if err != nil {
		return nil, nil, scopeComplete, scopeComplete, "base", err
	}
	headTree := gitutil.NewSSHTree(ctx, repoRoot, headSHA)
	headAll, err := headTree.ListPaths()
	if err != nil {
		return nil, nil, scopeComplete, scopeComplete, "head", err
	}
	headSubs, err := headTree.SubmodulePaths()
	if err != nil {
		return nil, nil, scopeComplete, scopeComplete, "head", err
	}

	if sm, ok := submoduleOverlapsTarget(baseSubs, cleanRel); ok {
		return nil, nil, scopeComplete, scopeComplete, "base", fmt.Errorf("%w: %s", errTargetSubmodule, sm)
	}
	if sm, ok := submoduleOverlapsTarget(headSubs, cleanRel); ok {
		return nil, nil, scopeComplete, scopeComplete, "head", fmt.Errorf("%w: %s", errTargetSubmodule, sm)
	}
	hasExternalSubmodules := len(baseSubs) > 0 || len(headSubs) > 0
	submodulesChanged := !maps.Equal(baseSubs, headSubs)

	targetFmt, isSinglePolicyFile := formatForPath(cleanRel)
	if isSinglePolicyFile {
		// Reject file-to-directory or directory-to-file transitions on policy-extension paths.
		if hasTreeDirPrefix(baseAll, cleanRel) {
			return nil, nil, scopeComplete, scopeComplete, "base", fmt.Errorf("%w: %s", errTargetIsDir, cleanRel)
		}
		if hasTreeDirPrefix(headAll, cleanRel) {
			return nil, nil, scopeComplete, scopeComplete, "head", fmt.Errorf("%w: %s", errTargetIsDir, cleanRel)
		}
	}

	if isSinglePolicyFile && targetFmt == FormatRego && format != FormatCedar {
		var regoInc bool
		baseOut, headOut, regoInc, side, err = readGitRegoTargetPairFromTrees(baseTree, baseAll, headTree, headAll, cleanRel)
		if err != nil {
			return nil, nil, scopeComplete, scopeComplete, side, err
		}
		switch {
		case regoInc || submodulesChanged:
			regoScope = scopeIncompleteTree
		case hasExternalSubmodules:
			regoScope = scopeStandaloneSingleFile
		}
		return baseOut, headOut, scopeComplete, regoScope, "", nil
	}

	baseOut, baseExtCedar, baseErr := readGitPolicyScopeFromTree(baseTree, baseAll, cleanRel)
	if baseErr != nil {
		return nil, nil, scopeComplete, scopeComplete, "base", baseErr
	}
	headOut, headExtCedar, headErr := readGitPolicyScopeFromTree(headTree, headAll, cleanRel)
	if headErr != nil {
		return nil, nil, scopeComplete, scopeComplete, "head", headErr
	}
	if baseExtCedar || headExtCedar || hasExternalSubmodules {
		cedarScope = scopeStandaloneSingleFile
	}

	if format != FormatCedar {
		baseRegos, _ := collectRegoPaths(baseAll, cleanRel)
		headRegos, _ := collectRegoPaths(headAll, cleanRel)
		targetPkgs := make(map[string]bool)
		targetExtractFailed := false
		baseInScope := make(map[string]bool)
		headInScope := make(map[string]bool)
		var baseBytes, headBytes int64
		for rel, content := range baseOut {
			baseBytes += int64(len(content))
			if f, ok := formatForPath(rel); ok && f == FormatRego {
				baseInScope[rel] = true
				if pkg, ok := extractRegoPackage(content); ok {
					targetPkgs[pkg] = true
				} else {
					targetExtractFailed = true
				}
			}
		}
		for rel, content := range headOut {
			headBytes += int64(len(content))
			if f, ok := formatForPath(rel); ok && f == FormatRego {
				headInScope[rel] = true
				if pkg, ok := extractRegoPackage(content); ok {
					targetPkgs[pkg] = true
				} else {
					targetExtractFailed = true
				}
			}
		}
		if len(baseInScope) > 0 || len(headInScope) > 0 {
			regoInc := targetExtractFailed || submodulesChanged
			if len(targetPkgs) > 0 {
				if expandGitRegoSiblings(baseTree, baseRegos, baseInScope, targetPkgs, baseOut, baseBytes) {
					regoInc = true
				}
				if expandGitRegoSiblings(headTree, headRegos, headInScope, targetPkgs, headOut, headBytes) {
					regoInc = true
				}
			}
			switch {
			case regoInc:
				regoScope = scopeIncompleteTree
			case hasExternalSubmodules:
				regoScope = scopeStandaloneSingleFile
			}
		}
	}

	return baseOut, headOut, cedarScope, regoScope, "", nil
}

func readGitPolicyScopeFromTree(tree *gitutil.SSHTree, allPaths []string, cleanRel string) (map[string]string, bool, error) {
	targetFmt, isSinglePolicyFile := formatForPath(cleanRel)
	singleCedar := isSinglePolicyFile && targetFmt == FormatCedar
	scopeDir := cleanRel
	if singleCedar {
		// Expand single .cedar targets to their enclosing directory so sibling
		// permits/forbids are evaluated together as a single policy set.
		scopeDir = path.Dir(cleanRel)
	}
	prefix := cleanRel + "/"
	dirPrefix := scopeDir + "/"
	var selected []string
	hasExternalCedar := false
	for _, p := range allPaths {
		isCedar := strings.HasSuffix(strings.ToLower(p), ".cedar")
		if singleCedar {
			inDir := scopeDir == "." || strings.HasPrefix(p, dirPrefix)
			if inDir && isCedar {
				selected = append(selected, p)
			} else if !inDir && isCedar {
				hasExternalCedar = true
			}
			continue
		}
		inScope := cleanRel == "." || p == cleanRel || strings.HasPrefix(p, prefix)
		if inScope {
			if p == cleanRel && !IsPolicySourcePath(p) {
				// Single non-policy file targeted directly.
				selected = append(selected, p)
				continue
			}
			if IsPolicySourcePath(p) {
				selected = append(selected, p)
			}
		} else if isCedar {
			// Track sibling/other-directory .cedar files so removed/narrowed
			// forbids cannot silently report proven against unseen permits.
			hasExternalCedar = true
		}
	}
	if len(selected) > MaxPolicyFiles {
		return nil, hasExternalCedar, fmt.Errorf("%w: %d policy files exceeds max of %d", errBudgetExceeded, len(selected), MaxPolicyFiles)
	}
	out := make(map[string]string, len(selected))
	var totalBytes int64
	for _, rel := range selected {
		remaining := MaxTotalPolicyBytes - totalBytes
		if remaining <= 0 {
			return nil, hasExternalCedar, fmt.Errorf("%w: total policy size exceeds %d bytes", errBudgetExceeded, MaxTotalPolicyBytes)
		}
		perFileLimit := min(int64(MaxPolicyBytes), remaining)
		data, isLink, _, readErr := tree.ReadEntryBounded(rel, perFileLimit)
		if readErr != nil {
			return nil, hasExternalCedar, readErr
		}
		if isLink {
			return nil, hasExternalCedar, fmt.Errorf("%w: %s", errSymlink, rel)
		}
		totalBytes += int64(len(data))
		out[rel] = string(data)
	}
	return out, hasExternalCedar, nil
}

// readGitRegoTargetPairFromTrees expands a single `.rego` target across base and head to all `.rego`
// files in each revision's tree declaring the same package, matching OPA multi-file evaluation.
func readGitRegoTargetPairFromTrees(baseTree *gitutil.SSHTree, baseAll []string, headTree *gitutil.SSHTree, headAll []string, cleanRel string) (baseOut, headOut map[string]string, incomplete bool, side string, err error) {
	baseRegos, baseHasTarget := collectRegoPaths(baseAll, cleanRel)
	headRegos, headHasTarget := collectRegoPaths(headAll, cleanRel)

	baseOut = make(map[string]string)
	headOut = make(map[string]string)
	targetPkgs := make(map[string]bool)
	targetExtractFailed := false
	var baseTargetBytes, headTargetBytes int64

	if baseHasTarget {
		content, readErr := readGitTargetFile(baseTree, cleanRel)
		if readErr != nil {
			return nil, nil, false, "base", readErr
		}
		baseOut[cleanRel] = content
		baseTargetBytes = int64(len(content))
		if pkg, ok := extractRegoPackage(content); ok {
			targetPkgs[pkg] = true
		} else {
			targetExtractFailed = true
		}
	}
	if headHasTarget {
		content, readErr := readGitTargetFile(headTree, cleanRel)
		if readErr != nil {
			return nil, nil, false, "head", readErr
		}
		headOut[cleanRel] = content
		headTargetBytes = int64(len(content))
		if pkg, ok := extractRegoPackage(content); ok {
			targetPkgs[pkg] = true
		} else {
			targetExtractFailed = true
		}
	}
	if len(targetPkgs) == 0 {
		return baseOut, headOut, targetExtractFailed, "", nil
	}

	inScope := map[string]bool{cleanRel: true}
	baseInc := expandGitRegoSiblings(baseTree, baseRegos, inScope, targetPkgs, baseOut, baseTargetBytes)
	headInc := expandGitRegoSiblings(headTree, headRegos, inScope, targetPkgs, headOut, headTargetBytes)
	return baseOut, headOut, targetExtractFailed || baseInc || headInc, "", nil
}

func collectRegoPaths(allPaths []string, cleanRel string) ([]string, bool) {
	var regos []string
	hasTarget := false
	for _, p := range allPaths {
		if f, ok := formatForPath(p); ok && f == FormatRego {
			regos = append(regos, p)
			if p == cleanRel {
				hasTarget = true
			}
		}
	}
	slices.Sort(regos)
	return regos, hasTarget
}

func readGitTargetFile(tree *gitutil.SSHTree, rel string) (string, error) {
	data, isLink, _, err := tree.ReadEntryBounded(rel, MaxPolicyBytes)
	if err != nil {
		return "", err
	}
	if isLink {
		return "", fmt.Errorf("%w: %s", errSymlink, rel)
	}
	return string(data), nil
}

func isAncestorRegoPackage(candidatePkg string, targetPkgs map[string]bool) bool {
	prefix := candidatePkg + "."
	for tp := range targetPkgs {
		if strings.HasPrefix(tp, prefix) {
			return true
		}
	}
	return false
}

func expandGitRegoSiblings(tree *gitutil.SSHTree, regoPaths []string, inScope map[string]bool, targetPkgs map[string]bool, out map[string]string, initialBytes int64) bool {
	totalBytes := initialBytes
	samePkgCount := len(out)
	inspected := 0
	for _, rel := range regoPaths {
		if inScope[rel] {
			continue
		}
		if inspected >= maxInspectedRegoSiblings {
			return true
		}
		inspected++
		remaining := MaxTotalPolicyBytes - totalBytes
		if remaining <= 0 {
			return true
		}
		perFileLimit := min(int64(MaxPolicyBytes), remaining)
		data, isLink, _, readErr := tree.ReadEntryBounded(rel, perFileLimit)
		if readErr != nil || isLink {
			return true
		}
		totalBytes += int64(len(data))
		if totalBytes > MaxTotalPolicyBytes {
			return true
		}
		pkg, ok := extractRegoPackage(string(data))
		if !ok {
			return true
		}
		if isAncestorRegoPackage(pkg, targetPkgs) {
			// Parent-package files can contribute rules into child packages via ref heads.
			return true
		}
		if targetPkgs[pkg] {
			samePkgCount++
			if samePkgCount > MaxPolicyFiles {
				return true
			}
			out[rel] = string(data)
		}
	}
	return false
}

// ReadConfinedPolicyDir reads all .cedar/.rego files under relDir inside rootDir
// using step-by-step os.OpenRoot confinement with symlink rejection and bounded file/size limits.
func ReadConfinedPolicyDir(rootDir, relDir string) (map[string]string, error) {
	cleanRoot := filepath.Clean(strings.TrimSpace(rootDir))
	if cleanRoot == "" || strings.ContainsRune(rootDir, 0) {
		return nil, errors.New("invalid confined root directory")
	}
	cleanRel, err := validateRepoRelTarget(relDir)
	if err != nil {
		return nil, err
	}
	rootInfo, err := os.Lstat(cleanRoot)
	if err != nil {
		return nil, err
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return nil, fmt.Errorf("%w: root %q must be a real directory", errSymlink, rootDir)
	}
	curRoot, err := os.OpenRoot(cleanRoot)
	if err != nil {
		return nil, err
	}
	defer func() {
		if curRoot != nil {
			_ = curRoot.Close()
		}
	}()
	if cleanRel != "." {
		for _, seg := range strings.Split(cleanRel, "/") {
			fi, statErr := curRoot.Lstat(seg)
			if statErr != nil {
				return nil, statErr
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("%w: %s", errSymlink, cleanRel)
			}
			if !fi.IsDir() {
				// Single file target.
				if !IsPolicySourcePath(cleanRel) {
					return nil, fmt.Errorf("unsupported policy file extension %q", cleanRel)
				}
				_ = curRoot.Close()
				curRoot = nil
				data, readErr := receipt.ReadConfinedFile(cleanRoot, cleanRel, MaxPolicyBytes)
				if readErr != nil {
					if strings.Contains(readErr.Error(), "exceeds max size") {
						return nil, fmt.Errorf("%w: %w", errBudgetExceeded, readErr)
					}
					return nil, readErr
				}
				return map[string]string{cleanRel: string(data)}, nil
			}
			nextRoot, openErr := curRoot.OpenRoot(seg)
			if openErr != nil {
				return nil, openErr
			}
			_ = curRoot.Close()
			curRoot = nextRoot
		}
	}

	out := make(map[string]string)
	var totalBytes int64
	prefix := ""
	if cleanRel != "." {
		prefix = cleanRel
	}
	if walkErr := walkOpenRootPolicies(curRoot, prefix, out, &totalBytes); walkErr != nil {
		return nil, walkErr
	}
	return out, nil
}

func walkOpenRootPolicies(dir *os.Root, relPrefix string, out map[string]string, totalBytes *int64) error {
	f, err := dir.Open(".")
	if err != nil {
		return err
	}
	entries, readErr := f.ReadDir(-1)
	_ = f.Close()
	if readErr != nil {
		return readErr
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		if name == ".git" {
			continue
		}
		rel := name
		if relPrefix != "" {
			rel = relPrefix + "/" + name
		}
		info, statErr := dir.Lstat(name)
		if statErr != nil {
			return statErr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", errSymlink, rel)
		}
		if info.IsDir() {
			sub, openErr := dir.OpenRoot(name)
			if openErr != nil {
				return openErr
			}
			err := walkOpenRootPolicies(sub, rel, out, totalBytes)
			_ = sub.Close()
			if err != nil {
				return err
			}
			continue
		}
		if !IsPolicySourcePath(name) {
			continue
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("policy path %s is not a regular file", rel)
		}
		if len(out) >= MaxPolicyFiles {
			return fmt.Errorf("%w: more than %d policy files", errBudgetExceeded, MaxPolicyFiles)
		}
		data, fileErr := readRootFileBounded(dir, name, MaxPolicyBytes)
		if fileErr != nil {
			return fileErr
		}
		*totalBytes += int64(len(data))
		if *totalBytes > MaxTotalPolicyBytes {
			return fmt.Errorf("%w: total policy size exceeds %d bytes", errBudgetExceeded, MaxTotalPolicyBytes)
		}
		out[rel] = string(data)
	}
	return nil
}

func readSingleLocalFile(filePath string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(filePath) == "" || strings.ContainsRune(filePath, 0) {
		return nil, errors.New("policy file path is empty or contains NUL byte")
	}
	abs, err := filepath.Abs(filePath)
	if err != nil {
		return nil, err
	}
	parent := filepath.Dir(abs)
	base := filepath.Base(abs)
	root, err := os.OpenRoot(parent)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return readRootFileBounded(root, base, maxBytes)
}

func readRootFileBounded(root *os.Root, name string, maxBytes int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", errSymlink, name)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("policy path %s is not a regular file", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("policy path %s changed during open", name)
	}
	if opened.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds max size of %d bytes", errBudgetExceeded, name, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds max size of %d bytes", errBudgetExceeded, name, maxBytes)
	}
	return data, nil
}

func compareScopedFileMaps(format Format, baseFiles, headFiles map[string]string, opts Options, start time.Time, cedarScope, regoScope scopeMode) Result {
	if format == "" {
		format = FormatAuto
	}
	if format == FormatCedar || format == FormatRego {
		bFilt := filterFilesByFormat(baseFiles, format)
		hFilt := filterFilesByFormat(headFiles, format)
		if len(bFilt) == 0 && len(hFilt) == 0 {
			r := Result{Schema: SchemaVersion, Format: format}
			return finalizeResult(r, start, opts, model.OutcomeUnknown, model.ReasonIncompleteInputs, "no matching policy files found", "", false, []string{"no_policy_files_found"})
		}
		return compareFileMaps(format, bFilt, hFilt, opts, start, cedarScope, regoScope)
	}

	bCedar := filterFilesByFormat(baseFiles, FormatCedar)
	hCedar := filterFilesByFormat(headFiles, FormatCedar)
	bRego := filterFilesByFormat(baseFiles, FormatRego)
	hRego := filterFilesByFormat(headFiles, FormatRego)

	hasCedar := len(bCedar) > 0 || len(hCedar) > 0
	hasRego := len(bRego) > 0 || len(hRego) > 0

	if !hasCedar && !hasRego {
		r := Result{Schema: SchemaVersion, Format: FormatAuto}
		return finalizeResult(r, start, opts, model.OutcomeUnknown, model.ReasonIncompleteInputs, "no .cedar or .rego policy files found in scope", "", false, []string{"no_policy_files_found"})
	}
	if hasCedar && !hasRego {
		return compareFileMaps(FormatCedar, bCedar, hCedar, opts, start, cedarScope, scopeComplete)
	}
	if hasRego && !hasCedar {
		return compareFileMaps(FormatRego, bRego, hRego, opts, start, scopeComplete, regoScope)
	}

	// Both Cedar and Rego policies exist: check each independently and merge fail-closed.
	cedarRes := compareFileMaps(FormatCedar, bCedar, hCedar, opts, start, cedarScope, scopeComplete)
	regoRes := compareFileMaps(FormatRego, bRego, hRego, opts, start, scopeComplete, regoScope)

	combinedBaseDigest := digestFileMap(baseFiles)
	combinedHeadDigest := digestFileMap(headFiles)
	merged := Result{
		Schema:       SchemaVersion,
		Format:       FormatAuto,
		PoliciesBase: cedarRes.PoliciesBase + regoRes.PoliciesBase,
		PoliciesHead: cedarRes.PoliciesHead + regoRes.PoliciesHead,
		baseDigest:   combinedBaseDigest,
		headDigest:   combinedHeadDigest,
		hasRego:      true,
	}
	allUnsupported := make([]string, 0, len(cedarRes.Unsupported)+len(regoRes.Unsupported))
	allUnsupported = append(allUnsupported, cedarRes.Unsupported...)
	allUnsupported = append(allUnsupported, regoRes.Unsupported...)
	slices.Sort(allUnsupported)
	allUnsupported = slices.Compact(allUnsupported)

	// Fail closed on unknown before declaring proven; surface disproven only when neither side is incomplete.
	switch {
	case cedarRes.Outcome == model.OutcomeUnknown || regoRes.Outcome == model.OutcomeUnknown:
		reason := cedarRes.ReasonCode
		summary := cedarRes.Summary
		if cedarRes.Outcome != model.OutcomeUnknown {
			reason = regoRes.ReasonCode
			summary = regoRes.Summary
		}
		if reason == "" {
			reason = model.ReasonUnsupportedSemantics
		}
		return finalizeResult(merged, start, opts, model.OutcomeUnknown, reason, summary, "", false, allUnsupported)
	case cedarRes.Outcome == model.OutcomeDisproven:
		merged.Counterexample = cedarRes.Counterexample
		return finalizeResult(merged, start, opts, model.OutcomeDisproven, cedarRes.ReasonCode, cedarRes.Summary, "", true, nil)
	case regoRes.Outcome == model.OutcomeDisproven:
		merged.Counterexample = regoRes.Counterexample
		return finalizeResult(merged, start, opts, model.OutcomeDisproven, regoRes.ReasonCode, regoRes.Summary, "", true, nil)
	default:
		return finalizeResult(merged, start, opts, model.OutcomeProven, model.ReasonNone, "Cedar and OPA/Rego policies satisfy semantic containment (H ⊆ B)", "", true, nil)
	}
}

func compareFileMaps(format Format, baseFiles, headFiles map[string]string, opts Options, start time.Time, cedarScope, regoScope scopeMode) Result {
	baseDigest := digestFileMap(baseFiles)
	headDigest := digestFileMap(headFiles)

	baseBundle := parseBundle(format, baseFiles)
	headBundle := parseBundle(format, headFiles)

	res := Result{
		Schema:       SchemaVersion,
		Format:       format,
		PoliciesBase: baseBundle.ruleCount(),
		PoliciesHead: headBundle.ruleCount(),
		baseDigest:   baseDigest,
		headDigest:   headDigest,
		hasRego:      format == FormatRego,
	}

	var unsupported []string
	unsupported = append(unsupported, baseBundle.Unsupported...)
	unsupported = append(unsupported, headBundle.Unsupported...)
	if format == FormatRego && baseBundle.PackageName != "" && headBundle.PackageName != "" && baseBundle.PackageName != headBundle.PackageName {
		unsupported = append(unsupported, "rego_package_mismatch")
		headBundle.Incomplete = true
	}
	if format == FormatRego && len(unsupported) == 0 && baseBundle.ruleCount() == 0 && headBundle.ruleCount() == 0 {
		unsupported = append(unsupported, "rego_no_allow_or_deny_rules")
		headBundle.Incomplete = true
	}
	slices.Sort(unsupported)
	unsupported = slices.Compact(unsupported)

	// Fail closed whenever any construct in base or head is unsupported or unparsed.
	if len(unsupported) > 0 {
		reason := model.ReasonUnsupportedSemantics
		if baseBundle.Incomplete || headBundle.Incomplete {
			reason = model.ReasonIncompleteInputs
		}
		summary := fmt.Sprintf("policy containment unproven: unsupported or incomplete semantics (%s)", strings.Join(unsupported, ", "))
		return finalizeResult(res, start, opts, model.OutcomeUnknown, reason, summary, "", false, unsupported)
	}
	if format == FormatRego && regoScope == scopeIncompleteTree {
		return finalizeResult(
			res, start, opts,
			model.OutcomeUnknown,
			model.ReasonIncompleteInputs,
			"Rego diff could not inspect all sibling .rego files within bounds",
			"",
			false,
			[]string{"rego_incomplete_package_scope"},
		)
	}

	obID := strings.TrimSpace(opts.ObligationID)
	if obID == "" {
		obID = DefaultObligationID
	}

	var baseDenyOnly, headDenyOnly bool
	if format == FormatRego {
		// Determine deny-only mode jointly so dropping the last deny rule stays in deny-only mode.
		baseDenyOnly = baseBundle.isRegoDenyOnly()
		headDenyOnly = headBundle.isRegoDenyOnly() || (baseDenyOnly && !headBundle.HasAllowDecl && !headBundle.HasAllowRule)
	}

	ce, disproven, err := checkContainment(baseBundle, headBundle, obID, baseDenyOnly, headDenyOnly)
	if err != nil {
		reason := model.ReasonSolverBudgetExhausted
		tag := "solver_budget_exceeded"
		if errors.Is(err, errModelMismatch) {
			reason = model.ReasonModelMismatch
			tag = "counterexample_reproduction_failed"
		}
		return finalizeResult(res, start, opts, model.OutcomeUnknown, reason, err.Error(), "", false, []string{tag})
	}
	if disproven {
		res.Counterexample = ce
		return finalizeResult(res, start, opts, model.OutcomeDisproven, model.ReasonCounterexampleFound, ce.Summary, "", true, nil)
	}
	if format == FormatRego && baseDenyOnly && !headBundle.isRegoDenyOnly() {
		// Base is deny-only while head switched out of deny-only mode (e.g., dropped all deny rules
		// and added `default allow := false`). Check deny non-weakening (B_deny <= H_deny) and never
		// report proven across a deny-only to allow-mode transition.
		denyCE, denyWeakened, denyErr := checkRegoDenyNonWeakening(baseBundle, headBundle, obID)
		if denyErr != nil {
			reason := model.ReasonSolverBudgetExhausted
			tag := "solver_budget_exceeded"
			if errors.Is(denyErr, errModelMismatch) {
				reason = model.ReasonModelMismatch
				tag = "counterexample_reproduction_failed"
			}
			return finalizeResult(res, start, opts, model.OutcomeUnknown, reason, denyErr.Error(), "", false, []string{tag})
		}
		if denyWeakened {
			res.Counterexample = denyCE
			return finalizeResult(res, start, opts, model.OutcomeDisproven, model.ReasonCounterexampleFound, denyCE.Summary, "", true, nil)
		}
		return finalizeResult(
			res, start, opts,
			model.OutcomeUnknown,
			model.ReasonUnsupportedSemantics,
			"Rego policy transitioned from deny-only mode to allow mode; containment across modes is unproven",
			"",
			false,
			[]string{"rego_deny_only_mode_mismatch"},
		)
	}
	if format == FormatRego && regoScope == scopeStandaloneSingleFile {
		_, denyWeakened, denyErr := checkRegoDenyNonWeakening(baseBundle, headBundle, obID)
		if denyErr != nil {
			reason := model.ReasonSolverBudgetExhausted
			tag := "solver_budget_exceeded"
			if errors.Is(denyErr, errModelMismatch) {
				reason = model.ReasonModelMismatch
				tag = "counterexample_reproduction_failed"
			}
			return finalizeResult(res, start, opts, model.OutcomeUnknown, reason, denyErr.Error(), "", false, []string{tag})
		}
		if denyWeakened {
			return finalizeResult(
				res, start, opts,
				model.OutcomeUnknown,
				model.ReasonIncompleteInputs,
				"Rego diff removes or narrows a deny rule without full package-set allows in scope",
				"",
				false,
				[]string{"single_file_rego_deny_removed_or_narrowed"},
			)
		}
	}
	if format == FormatCedar && cedarScope != scopeComplete {
		dropped, fErr := hasRemovedOrNarrowedForbid(baseBundle, headBundle, obID)
		if fErr != nil {
			reason := model.ReasonSolverBudgetExhausted
			tag := "solver_budget_exceeded"
			if errors.Is(fErr, errModelMismatch) {
				reason = model.ReasonModelMismatch
				tag = "counterexample_reproduction_failed"
			}
			return finalizeResult(res, start, opts, model.OutcomeUnknown, reason, fErr.Error(), "", false, []string{tag})
		}
		if dropped {
			return finalizeResult(
				res, start, opts,
				model.OutcomeUnknown,
				model.ReasonIncompleteInputs,
				"Cedar diff removes or narrows a forbid rule without full policy-set permits in scope",
				"",
				false,
				[]string{"single_file_cedar_forbid_removed_or_narrowed"},
			)
		}
	}
	return finalizeResult(res, start, opts, model.OutcomeProven, model.ReasonNone, fmt.Sprintf("%s policy satisfies semantic containment (H ⊆ B)", format), "", true, nil)
}

func checkRegoDenyNonWeakening(base, head *policyBundle, obligationID string) (*model.Counterexample, bool, error) {
	if !base.DefaultDeny && !base.HasDenyRule {
		return nil, false, nil
	}
	if head.DefaultDeny {
		return nil, false, nil
	}
	baseDenies := &policyBundle{Format: FormatRego, DefaultAllow: base.DefaultDeny}
	headDenies := &policyBundle{Format: FormatRego, DefaultAllow: head.DefaultDeny}
	for _, r := range base.Rules {
		if r.Effect == EffectForbid {
			cp := r
			cp.Effect = EffectPermit
			baseDenies.Rules = append(baseDenies.Rules, cp)
		}
	}
	for _, r := range head.Rules {
		if r.Effect == EffectForbid {
			cp := r
			cp.Effect = EffectPermit
			headDenies.Rules = append(headDenies.Rules, cp)
		}
	}
	ce, weakened, err := checkContainment(headDenies, baseDenies, obligationID, false, false)
	if err != nil || !weakened {
		return nil, false, err
	}
	ce.Summary = "head policy removes or narrows base deny rule (base denies request, head does not)"
	ce.BaseResult = "deny"
	ce.HeadResult = "not_denied"
	return ce, true, nil
}

func parseBundle(format Format, files map[string]string) *policyBundle {
	b := &policyBundle{Format: format}
	names := slices.Sorted(maps.Keys(files))
	if len(names) == 0 {
		return b
	}
	if format == FormatCedar {
		for _, name := range names {
			parseCedarFile(name, files[name], b)
		}
		return b
	}
	parseRegoFiles(files, b, names)
	return b
}

func filterFilesByFormat(files map[string]string, format Format) map[string]string {
	out := make(map[string]string)
	for k, v := range files {
		if f, ok := formatForPath(k); ok && f == format {
			out[k] = v
		}
	}
	return out
}

func resolveFormat(format Format, baseName, headName string) (Format, error) {
	if format == FormatCedar || format == FormatRego {
		if baseName != "" {
			if bf, ok := formatForPath(baseName); ok && bf != format {
				return "", fmt.Errorf("format_mismatch:%s_vs_%s", format, bf)
			}
		}
		if headName != "" {
			if hf, ok := formatForPath(headName); ok && hf != format {
				return "", fmt.Errorf("format_mismatch:%s_vs_%s", format, hf)
			}
		}
		return format, nil
	}
	bf, bOK := formatForPath(baseName)
	hf, hOK := formatForPath(headName)
	switch {
	case bOK && hOK && bf != hf:
		return "", fmt.Errorf("format_mismatch:%s_vs_%s", bf, hf)
	case hOK:
		return hf, nil
	case bOK:
		return bf, nil
	default:
		return "", errors.New("unsupported_policy_extension")
	}
}

func digestFileMap(files map[string]string) string {
	canon, err := receipt.CanonicalDigest(files)
	if err != nil {
		return receipt.SHA256Digest(nil)
	}
	return canon
}

func validateRepoRelTarget(raw string) (string, error) {
	if strings.TrimSpace(raw) == "." {
		return ".", nil
	}
	clean, err := receipt.ValidateConfinedRelPath(raw)
	if err != nil {
		return "", err
	}
	if clean == ".git" || strings.HasPrefix(clean, ".git/") {
		return "", fmt.Errorf("invalid policy path %q", raw)
	}
	return clean, nil
}

func assumptionsForResult(res Result) []string {
	if res.Format == FormatRego || res.hasRego {
		return []string{"rego_deny_overrides_allow"}
	}
	return nil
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
		if opts.Format != "" && opts.Format != FormatAuto {
			res.Verify += " --format " + model.ShellArg(string(opts.Format))
		}
		if outcome == model.OutcomeDisproven {
			res.Triage = model.TriageReachableViolation
			res.Fix = "Narrow the matching grant or restore the base denial for this request."
			res.Breaks = "Callers relying on the new access may be denied."
		} else {
			res.Triage = model.TriageSolverUnknown
			res.Fix = "Check the complete policy set and rewrite unsupported rules without changing their meaning."
			res.Breaks = "A wider policy scope may require reviewing additional grants."
		}
	}
	res.Obligation = buildObligation(opts, res.baseDigest, res.headDigest, outcome, reason, complete, unsupported, assumptionsForResult(res), res.Counterexample)
	return res
}
