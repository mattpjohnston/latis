package sshdiff

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/scanner"
	"github.com/mattpjohnston/latis/internal/verify"
)

// EvaluateGitRange resolves opts.RelPath from immutable BaseSHA and HeadSHA git trees,
// materializes confined configuration snapshots, renders effective sshd -T outputs,
// evaluates semantic non-regression (H ⊆ B), and emits a replayable obligation entry.
func EvaluateGitRange(ctx context.Context, opts RangeOptions) Result {
	start := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}

	pol := ensureEffectivePolicy(opts.Policy)
	policyName := string(pol.Profile)
	policyDigest := pol.CanonicalDigest()

	matchCtx := strings.TrimSpace(opts.MatchContext)
	if matchCtx == "" {
		matchCtx = verify.DefaultSSHDMatchContext
	}
	obligationID := strings.TrimSpace(opts.ObligationID)
	if obligationID == "" {
		obligationID = DefaultObligationID
	}
	renderFn := opts.Render
	if renderFn == nil {
		renderFn = verify.RenderSSHDConfig
	}

	res := Result{
		Schema:                SchemaVersion,
		Repo:                  strings.TrimSpace(opts.RepoRoot),
		File:                  strings.TrimSpace(opts.RelPath),
		BaseSHA:               strings.TrimSpace(opts.BaseSHA),
		HeadSHA:               strings.TrimSpace(opts.HeadSHA),
		Policy:                policyName,
		PolicyDigest:          policyDigest,
		MatchContext:          matchCtx,
		StrictAlgorithmSubset: opts.StrictAlgorithmSubset,
	}

	finalize := func(outcome model.CheckOutcome, reason model.ReasonCode, summary, errMsg string, complete bool, unsupported []string) Result {
		res.Outcome = outcome
		res.ReasonCode = reason
		res.Summary = summary
		res.Error = errMsg
		res.Unsupported = unsupported
		res.ElapsedMS = durationMillis(time.Since(start))
		res.Obligation = buildObligation(obligationBuildInput{
			id:                    obligationID,
			outcome:               outcome,
			reasonCode:            reason,
			policyDigest:          policyDigest,
			relPath:               res.File,
			baseSHA:               res.BaseSHA,
			headSHA:               res.HeadSHA,
			matchContext:          matchCtx,
			strictAlgorithmSubset: opts.StrictAlgorithmSubset,
			sshdVersion:           res.SSHDVersion,
			completeForScope:      complete,
			unsupported:           unsupported,
			baseModel:             res.BaseModel,
			headModel:             res.HeadModel,
			counterexample:        res.Counterexample,
		})
		return res
	}

	cleanRel, relErr := validateRepoRelSSHPath(opts.RelPath)
	if relErr != nil {
		return finalize(model.OutcomeFailed, model.ReasonIncompleteInputs, "invalid sshd config path", relErr.Error(), false, nil)
	}
	res.File = cleanRel

	repoRoot := strings.TrimSpace(opts.RepoRoot)
	if repoRoot == "" {
		return finalize(model.OutcomeFailed, model.ReasonIncompleteInputs, "repository root is required", "empty repo root", false, nil)
	}

	headRef, headRefErr := resolveCommitRef(ctx, repoRoot, opts.HeadSHA)
	if headRefErr != nil {
		return finalize(model.OutcomeFailed, model.ReasonIncompleteInputs, "failed to resolve head git revision", headRefErr.Error(), false, nil)
	}
	res.HeadSHA = headRef

	var baseRef string
	baseRef, baseRefErr := resolveCommitRef(ctx, repoRoot, opts.BaseSHA)
	if baseRefErr == nil {
		res.BaseSHA = baseRef
	}

	unsupportedSet := map[string]bool{}

	headResolved, headUnsupported, headResolveErr := resolveConfinedSSHFromGit(ctx, repoRoot, headRef, cleanRel)
	for _, u := range headUnsupported {
		unsupportedSet[u] = true
	}

	var baseResolved *scanner.ResolvedSSHFile
	var baseResolveErr error
	if baseRefErr != nil {
		baseResolveErr = baseRefErr
	} else {
		var baseUnsupported []string
		baseResolved, baseUnsupported, baseResolveErr = resolveConfinedSSHFromGit(ctx, repoRoot, baseRef, cleanRel)
		for _, u := range baseUnsupported {
			unsupportedSet[u] = true
		}
	}

	unsupported := sortedSetKeys(unsupportedSet)

	if headResolveErr != nil {
		return finalize(
			model.OutcomeFailed,
			model.ReasonIncompleteInputs,
			fmt.Sprintf("head sshd config %s failed tree resolution", cleanRel),
			headResolveErr.Error(),
			false,
			unsupported,
		)
	}

	headRaw, headVer, headMS, headRenderErr := materializeAndRender(ctx, headResolved, matchCtx, renderFn)
	res.RenderHeadMS = headMS
	if headVer != "" {
		res.SSHDVersion = headVer
	}
	if headRenderErr != nil {
		if errors.Is(headRenderErr, verify.ErrSSHDUnavailable) {
			return finalize(
				model.OutcomeUnknown,
				model.ReasonCheckerUnavailable,
				"sshd binary unavailable to render effective configuration",
				headRenderErr.Error(),
				false,
				unsupported,
			)
		}
		return finalize(
			model.OutcomeFailed,
			model.ReasonIncompleteInputs,
			fmt.Sprintf("head sshd config %s failed sshd -T validation", cleanRel),
			headRenderErr.Error(),
			false,
			unsupported,
		)
	}

	headModel, headParseErr := ParseEffectiveOutput(headRaw)
	if headParseErr != nil {
		return finalize(
			model.OutcomeFailed,
			model.ReasonIncompleteInputs,
			fmt.Sprintf("head sshd -T output for %s could not be modeled", cleanRel),
			headParseErr.Error(),
			false,
			unsupported,
		)
	}
	res.HeadModel = &headModel

	if baseResolveErr != nil {
		return finalize(
			model.OutcomeUnknown,
			model.ReasonIncompleteInputs,
			fmt.Sprintf("base sshd config %s unavailable or unresolved at %s", cleanRel, gitutil.ShortSHA(res.BaseSHA)),
			baseResolveErr.Error(),
			false,
			unsupported,
		)
	}

	baseRaw, baseVer, baseMS, baseRenderErr := materializeAndRender(ctx, baseResolved, matchCtx, renderFn)
	res.RenderBaseMS = baseMS
	if res.SSHDVersion == "" && baseVer != "" {
		res.SSHDVersion = baseVer
	}
	if baseRenderErr != nil {
		if errors.Is(baseRenderErr, verify.ErrSSHDUnavailable) {
			return finalize(
				model.OutcomeUnknown,
				model.ReasonCheckerUnavailable,
				"sshd binary unavailable to render effective configuration",
				baseRenderErr.Error(),
				false,
				unsupported,
			)
		}
		return finalize(
			model.OutcomeUnknown,
			model.ReasonIncompleteInputs,
			fmt.Sprintf("base sshd config %s failed sshd -T rendering", cleanRel),
			baseRenderErr.Error(),
			false,
			unsupported,
		)
	}
	if res.SSHDVersion != "" && baseVer != "" && res.SSHDVersion != baseVer {
		return finalize(
			model.OutcomeUnknown,
			model.ReasonModelMismatch,
			fmt.Sprintf("mismatched sshd versions across base (%s) and head (%s)", baseVer, res.SSHDVersion),
			"",
			false,
			unsupported,
		)
	}

	baseModel, baseParseErr := ParseEffectiveOutput(baseRaw)
	if baseParseErr != nil {
		return finalize(
			model.OutcomeUnknown,
			model.ReasonIncompleteInputs,
			fmt.Sprintf("base sshd -T output for %s could not be modeled", cleanRel),
			baseParseErr.Error(),
			false,
			unsupported,
		)
	}
	res.BaseModel = &baseModel

	cmpStart := time.Now()
	cmp := CompareEffectiveModels(baseModel, headModel, pol, CompareOptions{
		StrictAlgorithmSubset: opts.StrictAlgorithmSubset,
		ObligationID:          obligationID,
	})
	res.CompareMS = durationMillis(time.Since(cmpStart))
	res.Regressions = cmp.Regressions
	res.AuthorizedAdditions = cmp.AuthorizedAdditions
	res.Counterexample = cmp.Counterexample

	for _, u := range cmp.Unsupported {
		unsupportedSet[u] = true
	}
	unsupported = sortedSetKeys(unsupportedSet)

	// Disproven beats unknown: a concrete regression witness in the evaluated context
	// refutes non-regression even when uncovered Match, external Include, or changed
	// unmodeled directives exist.
	if cmp.Outcome == model.OutcomeDisproven {
		return finalize(
			model.OutcomeDisproven,
			model.ReasonCounterexampleFound,
			cmp.Summary,
			"",
			len(unsupported) == 0,
			unsupported,
		)
	}
	if cmp.Outcome != model.OutcomeProven && (cmp.Outcome != model.OutcomeUnknown || cmp.ReasonCode != model.ReasonIncompleteInputs) {
		return finalize(cmp.Outcome, cmp.ReasonCode, cmp.Summary, "", false, unsupported)
	}
	if len(unsupported) > 0 {
		return finalize(
			model.OutcomeUnknown,
			model.ReasonIncompleteInputs,
			fmt.Sprintf("effective non-regression unproven: %d uncovered construct(s) (%s)", len(unsupported), strings.Join(unsupported, ", ")),
			"",
			false,
			unsupported,
		)
	}
	return finalize(model.OutcomeProven, model.ReasonNone, cmp.Summary, "", true, nil)
}

func durationMillis(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000.0
}

func validateRepoRelSSHPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("sshd config relative path is empty")
	}
	if strings.ContainsRune(raw, 0) || strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("unsafe sshd config path %q", raw)
	}
	if strings.HasPrefix(trimmed, "/") || filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("sshd config path %q must be repository-relative", raw)
	}
	if len(trimmed) >= 2 && ((trimmed[0] >= 'a' && trimmed[0] <= 'z') || (trimmed[0] >= 'A' && trimmed[0] <= 'Z')) && trimmed[1] == ':' {
		return "", fmt.Errorf("sshd config path %q must not contain a drive prefix", raw)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", fmt.Errorf("sshd config path %q escapes repository root", raw)
		}
	}
	clean := path.Clean(trimmed)
	if clean == "." || clean == "" || clean == ".." || strings.HasPrefix(clean, "../") || clean == ".git" || strings.HasPrefix(clean, ".git/") {
		return "", fmt.Errorf("invalid sshd config path %q", raw)
	}
	return clean, nil
}

func resolveCommitRef(ctx context.Context, repoRoot, rawRef string) (string, error) {
	ref := strings.TrimSpace(rawRef)
	if ref == "" {
		return "", errors.New("git revision is empty")
	}
	if strings.HasPrefix(ref, "-") {
		return "", fmt.Errorf("invalid git revision %q", rawRef)
	}
	for _, r := range ref {
		if r <= 0x20 || r == 0x7f {
			return "", fmt.Errorf("invalid git revision %q", rawRef)
		}
	}
	out, err := gitutil.Command(ctx, repoRoot, "rev-parse", "--verify", "--quiet", ref+"^{commit}").Output()
	if err != nil {
		return "", fmt.Errorf("resolve git commit %q: %w", ref, err)
	}
	sha := strings.TrimSpace(string(out))
	if sha == "" {
		return "", fmt.Errorf("git commit %q resolved to empty SHA", ref)
	}
	return sha, nil
}

func materializeAndRender(
	ctx context.Context,
	resolved *scanner.ResolvedSSHFile,
	matchCtx string,
	renderFn RenderFunc,
) (rawOut string, sshdVer string, renderMS float64, err error) {
	tmpDir, mkErr := os.MkdirTemp("", "latis-sshdiff-cfg-*")
	if mkErr != nil {
		return "", "", 0, fmt.Errorf("create temp config dir: %w", mkErr)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	cfgPath, matErr := resolved.Materialize(tmpDir)
	if matErr != nil {
		return "", "", 0, matErr
	}

	t0 := time.Now()
	rawOut, sshdVer, err = renderFn(ctx, cfgPath, matchCtx)
	renderMS = durationMillis(time.Since(t0))
	return rawOut, sshdVer, renderMS, err
}

func resolveConfinedSSHFromGit(
	ctx context.Context,
	repoRoot, commitSHA, entryRel string,
) (*scanner.ResolvedSSHFile, []string, error) {
	gitTree := gitutil.NewSSHTree(ctx, repoRoot, commitSHA)
	sanitized := &externalIncludeSanitizingTree{
		base:     gitTree,
		flat:     flatProbeSSHTree{base: gitTree},
		entryRel: entryRel,
		external: map[string]bool{},
		cache:    map[string][]byte{},
	}
	resolved, err := scanner.ResolveSSHConfigFromTree(entryRel, sanitized)
	unsupportedSet := map[string]bool{}
	for ext := range sanitized.external {
		unsupportedSet["external_include:"+ext] = true
	}
	if resolved != nil {
		collectConditionalMatchBlocks(resolved, unsupportedSet)
	}
	return resolved, sortedSetKeys(unsupportedSet), err
}

type flatProbeSSHTree struct {
	base scanner.SSHFileTree
}

func (f flatProbeSSHTree) ListPaths() ([]string, error) {
	return f.base.ListPaths()
}

func (f flatProbeSSHTree) ReadEntry(rel string) ([]byte, bool, string, error) {
	_, isLink, linkTarget, err := f.base.ReadEntry(rel)
	if err != nil || isLink {
		return nil, isLink, linkTarget, err
	}
	return []byte{}, false, "", nil
}

type externalIncludeSanitizingTree struct {
	base     scanner.SSHFileTree
	flat     flatProbeSSHTree
	entryRel string
	external map[string]bool
	cache    map[string][]byte
}

func (t *externalIncludeSanitizingTree) ListPaths() ([]string, error) {
	return t.base.ListPaths()
}

func (t *externalIncludeSanitizingTree) ReadEntry(rel string) ([]byte, bool, string, error) {
	data, isLink, linkTarget, err := t.base.ReadEntry(rel)
	if err != nil || isLink {
		return data, isLink, linkTarget, err
	}
	if cached, ok := t.cache[rel]; ok {
		return cached, false, "", nil
	}
	rewritten := t.rewriteExternalIncludes(data)
	t.cache[rel] = rewritten
	return rewritten, false, "", nil
}

func (t *externalIncludeSanitizingTree) rewriteExternalIncludes(data []byte) []byte {
	lines := strings.Split(string(data), "\n")
	changed := false
	for i, line := range lines {
		patterns, ok := parseValidIncludeTokens(line)
		if !ok {
			continue
		}
		var kept []string
		droppedAny := false
		for _, pat := range patterns {
			if t.isHostExternalIncludeOutsideTree(pat) {
				t.external[pat] = true
				droppedAny = true
				continue
			}
			kept = append(kept, strconv.Quote(pat))
		}
		if !droppedAny {
			continue
		}
		changed = true
		if len(kept) == 0 {
			lines[i] = "# omitted external host include"
		} else {
			lines[i] = "Include " + strings.Join(kept, " ")
		}
	}
	if !changed {
		return data
	}
	return []byte(strings.Join(lines, "\n"))
}

func (t *externalIncludeSanitizingTree) isHostExternalIncludeOutsideTree(pat string) bool {
	if !strings.HasPrefix(pat, "/") || strings.Contains(pat, "\\") {
		return false
	}
	for _, seg := range strings.Split(pat, "/") {
		if seg == ".." {
			return false
		}
		if strings.ContainsAny(seg, "*?[") {
			if _, globErr := path.Match(seg, ""); globErr != nil {
				return false
			}
		}
	}
	probeLine := "Include " + strconv.Quote(pat) + "\n"
	_, err := scanner.ResolveSSHConfig(t.entryRel, []byte(probeLine), t.flat)
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "points outside /etc/ssh") ||
		errors.Is(err, gitutil.ErrNotFound) ||
		strings.Contains(msg, "matched no files in verified tree")
}

func parseValidIncludeTokens(line string) ([]string, bool) {
	trimmed := strings.TrimFunc(line, isHorizontalOrLineSpace)
	kw, rest, quoted, ok := scanner.SplitSSHKeyword(trimmed)
	if !ok || !strings.EqualFold(kw, "include") {
		return nil, false
	}
	for i := range len(trimmed) {
		b := trimmed[i]
		if (b < 0x20 && b != '\t' && b != '\r') || b == 0x7f {
			return nil, false
		}
	}
	if rest == "" {
		return nil, false
	}
	if !quoted && rest[0] != ' ' && rest[0] != '\t' && rest[0] != '=' {
		return nil, false
	}
	rest = strings.TrimLeft(rest, " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	if rest == "" {
		return nil, false
	}

	var out []string
	for len(rest) > 0 {
		rest = strings.TrimLeft(rest, " \t")
		if rest == "" {
			break
		}
		switch rest[0] {
		case '#', '\'':
			return nil, false
		case '"':
			end := strings.IndexByte(rest[1:], '"')
			if end <= 0 {
				return nil, false
			}
			pat := rest[1 : 1+end]
			rest = rest[end+2:]
			if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
				return nil, false
			}
			out = append(out, pat)
		default:
			end := 0
			for end < len(rest) && rest[end] != ' ' && rest[end] != '\t' {
				if rest[end] == '#' || rest[end] == '\'' || rest[end] == '"' {
					return nil, false
				}
				end++
			}
			out = append(out, rest[:end])
			rest = rest[end:]
		}
	}
	return out, len(out) > 0
}

func collectConditionalMatchBlocks(node *scanner.ResolvedSSHFile, out map[string]bool) {
	if node == nil {
		return
	}
	for idx, line := range node.Lines {
		if criteria, isMatch, isAll := parseSSHMatchLine(line); isMatch && !isAll {
			out["conditional_match:"+criteria] = true
		}
		for _, child := range node.Includes[idx] {
			collectConditionalMatchBlocks(child, out)
		}
	}
}

func parseSSHMatchLine(line string) (criteria string, isMatch bool, isUnconditionalAll bool) {
	s := strings.TrimFunc(line, isHorizontalOrLineSpace)
	kw, rest, _, ok := scanner.SplitSSHKeyword(s)
	if !ok || !strings.EqualFold(kw, "match") {
		return "", false, false
	}
	rest = strings.TrimLeft(rest, " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}

	var tokens []string
	for len(rest) > 0 {
		rest = strings.TrimLeft(rest, " \t")
		if rest == "" || rest[0] == '#' {
			break
		}
		if rest[0] == '"' {
			end := strings.IndexByte(rest[1:], '"')
			if end >= 0 {
				tokens = append(tokens, rest[1:1+end])
				rest = rest[end+2:]
				continue
			}
			tokens = append(tokens, rest[1:])
			break
		}
		end := 0
		for end < len(rest) && rest[end] != ' ' && rest[end] != '\t' && rest[end] != '#' {
			end++
		}
		tokens = append(tokens, rest[:end])
		rest = rest[end:]
	}

	if len(tokens) == 0 {
		return "<empty>", true, false
	}
	if len(tokens) == 1 && strings.EqualFold(tokens[0], "all") {
		return "all", true, true
	}
	return strings.Join(tokens, " "), true, false
}

func isHorizontalOrLineSpace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\r' || r == '\n'
}

func sortedSetKeys(set map[string]bool) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return slices.Compact(out)
}
