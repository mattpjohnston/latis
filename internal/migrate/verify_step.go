package migrate

import (
	"context"
	"encoding/json"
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
	"unicode"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/receipt"
)

// VerifyStepSchemaVersion identifies the versioned JSON contract of latis verify-step.
const VerifyStepSchemaVersion = "latis-verify-step/v1"

// adHocStepID labels a verification that was not bound to any plan step.
const adHocStepID = "verify-step"

// VerifyStepOptions configures standalone verification of an independently authored change.
type VerifyStepOptions struct {
	RepoRoot                string
	Policy                  policy.Policy
	PlanPath                string
	LoadedPlan              *plan.Plan // optional pre-decoded plan; avoids re-reading PlanPath (e.g. /dev/stdin)
	StepID                  string
	BaseRef                 string
	HeadRef                 string
	Targets                 []string
	Rules                   []model.RuleID
	NoExec                  bool
	ApproveModelChanges     bool
	Challenger              string
	ChallengerCmd           string
	ChallengerModel         string
	AgentTimeout            time.Duration
	RequiredManifestPath    string
	ReceiptPath             string
	LatisVersion            string
	EvalNow                 time.Time
	LRATCNFPath             string
	LRATProofPath           string
	LRATObligationID        string
	SMTProblemPath          string
	SMTProofPath            string
	SMTFormat               string
	SMTObligationID         string
	LeanDir                 string
	LeanApprovedAxioms      []string
	QuintDir                string
	QuintInvariants         []string
	QuintMaxSteps           int
	QuintInductiveInvariant string
	VerusDir                string
	VerusEntries            []string
	KaniDir                 string
	KaniHarnesses           []string
	SSHDSemanticDiff        bool
	SSHDMatchContext        string
	SSHDStrictAlgSubset     bool
	TofuPlanPath            string
	TofuBasePlanPath        string
	TofuObligationID        string
	PolicyDiffPath          string
	PolicyDiffFormat        string
	PolicyDiffObligationID  string

	// Optional dependency hooks for hermetic testing. Nil uses standard OS defaults.
	ChallengerRunner AgentRunner
	LookPath         func(file string) (string, error)
	Getenv           func(key string) string
}

// VerifyStepReport is the structured result emitted by RunVerifyStep and latis verify-step.
type VerifyStepReport struct {
	SchemaVersion    string                     `json:"schema_version"`
	Verdict          model.VerifyVerdict        `json:"verdict"`
	ExecutionMode    string                     `json:"execution_mode"`
	Policy           string                     `json:"policy"`
	Pack             model.PackID               `json:"pack"`
	Repo             string                     `json:"repo"`
	BaseRef          string                     `json:"base_ref"`
	HeadRef          string                     `json:"head_ref"`
	BaseSHA          string                     `json:"base_sha"`
	HeadCommitSHA    string                     `json:"head_commit_sha"`
	HeadTreeSHA      string                     `json:"head_tree_sha"`
	StepID           string                     `json:"step_id,omitempty"`
	ReceiptID        string                     `json:"receipt_id,omitempty"`
	ReceiptPath      string                     `json:"receipt_path,omitempty"`
	Scope            plan.Scope                 `json:"scope,omitempty"`
	Rules            []model.RuleID             `json:"rules,omitempty"`
	VerifyCmds       []string                   `json:"verify_cmds,omitempty"`
	StepFindings     []receipt.FindingRef       `json:"step_findings,omitempty"`
	ApprovedTargets  []string                   `json:"approved_targets,omitempty"`
	EffectiveTargets []string                   `json:"effective_targets,omitempty"`
	ScopeOverridden  bool                       `json:"scope_overridden,omitempty"`
	ChangedFiles     []string                   `json:"changed_files"`
	ProofConfig      *receipt.ProofConfig       `json:"proof_config,omitempty"`
	ModelChanges     json.RawMessage            `json:"model_changes,omitempty"`
	Checks           []CheckResult              `json:"checks"`
	Challenger       *ChallengerResult          `json:"challenger,omitempty"`
	AgentActions     *receipt.AgentActionsEntry `json:"agent_actions,omitempty"`
	RetryCommand     string                     `json:"retry_command,omitempty"`
	inMemoryPlan     bool
	ElapsedMS        float64 `json:"elapsed_ms"`
}

// RunVerifyStep verifies base..head inside repoRoot using the exact immutable-object
// checks enforced by latis migrate without requiring migration orchestration.
// When NoExec is true, working-directory build/test/custom/probe commands are skipped
// and emitted as unknown checks with reason_code exec_disabled.
func RunVerifyStep(ctx context.Context, opts VerifyStepOptions) (*VerifyStepReport, error) {
	start := time.Now()

	hasChallenger := opts.ChallengerRunner != nil || strings.TrimSpace(opts.Challenger) != "" || strings.TrimSpace(opts.ChallengerCmd) != ""
	if opts.NoExec && hasChallenger {
		return nil, errors.New("--no-exec cannot be combined with --challenger")
	}
	if strings.TrimSpace(opts.Challenger) != "" && strings.TrimSpace(opts.ChallengerCmd) != "" {
		return nil, errors.New("--challenger and --challenger-cmd are mutually exclusive")
	}
	if strings.TrimSpace(opts.ChallengerModel) != "" && !hasChallenger {
		return nil, errors.New("--challenger-model requires --challenger or --challenger-cmd")
	}
	if opts.ReceiptPath != "" && strings.TrimSpace(opts.ReceiptPath) == "" {
		return nil, errors.New("invalid --receipt path: must not be whitespace-only")
	}
	if opts.RequiredManifestPath != "" && strings.TrimSpace(opts.RequiredManifestPath) == "" {
		return nil, errors.New("invalid --required-manifest path: must not be whitespace-only")
	}
	proofCfg, proofCfgErr := buildProofConfigFromOptions(opts)
	if proofCfgErr != nil {
		return nil, proofCfgErr
	}
	var (
		explicitManifest       *receipt.RequiredManifest
		requiredManifestDigest string
	)
	if opts.RequiredManifestPath != "" {
		var manifestErr error
		explicitManifest, requiredManifestDigest, manifestErr = loadRequiredManifestFile(opts.RequiredManifestPath)
		if manifestErr != nil {
			return nil, manifestErr
		}
	}
	if len(opts.Rules) > 0 {
		validRules, ruleErr := validateCanonicalRuleIDs(opts.Rules)
		if ruleErr != nil {
			return nil, ruleErr
		}
		opts.Rules = validRules
	}

	if strings.TrimSpace(opts.RepoRoot) == "" {
		opts.RepoRoot = "."
	}
	absRepo, err := filepath.Abs(opts.RepoRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve repo root: %w", err)
	}
	opts.RepoRoot = absRepo

	if opts.Policy.Pack != "" && !opts.Policy.Pack.IsValid() {
		return nil, fmt.Errorf("invalid policy pack %q", opts.Policy.Pack)
	}
	if opts.Policy.Profile == "" {
		pack := opts.Policy.Pack
		pol, polErr := policy.Default("")
		if polErr != nil {
			return nil, polErr
		}
		pol.Pack = pack
		opts.Policy = pol
	}

	baseRef := strings.TrimSpace(opts.BaseRef)
	headRef := strings.TrimSpace(opts.HeadRef)
	if headRef == "" {
		headRef = "HEAD"
	}

	var step plan.Step
	hasStep := false
	var loadedPlan *plan.Plan
	var deferredLiveStepLookup bool
	if opts.LoadedPlan != nil || opts.PlanPath != "" {
		migOpts := Options{
			RepoRoot:   opts.RepoRoot,
			Policy:     opts.Policy,
			BaseBranch: baseRef,
			PlanPath:   opts.PlanPath,
			LoadedPlan: opts.LoadedPlan,
		}
		if migOpts.BaseBranch == "" {
			migOpts.BaseBranch = "main"
		}
		remPlan, _, planErr := loadOrBuildPlan(ctx, migOpts)
		if planErr != nil {
			return nil, planErr
		}
		resolvedPack, packErr := reconcilePolicyPackWithPlan(opts.Policy.Pack, remPlan)
		if packErr != nil {
			return nil, packErr
		}
		opts.Policy.Pack = resolvedPack
		loadedPlan = remPlan
		switch {
		case opts.StepID != "":
			filtered, filtErr := filterPlanSteps(remPlan.Steps, 0, opts.StepID, nil)
			if filtErr != nil {
				return nil, filtErr
			}
			step = filtered[0]
			hasStep = true
		case len(remPlan.Steps) == 1:
			step = remPlan.Steps[0]
			hasStep = true
		default:
			return nil, fmt.Errorf("--plan %s contains %d steps; pass --step <id>", planSourceLabel(opts.PlanPath), len(remPlan.Steps))
		}
		if baseRef == "" && strings.TrimSpace(step.BaseBranch) != "" {
			baseRef = step.BaseBranch
		}
		if baseRef == "" && strings.TrimSpace(remPlan.BaseBranch) != "" {
			baseRef = remPlan.BaseBranch
		}
	} else if opts.StepID != "" {
		deferredLiveStepLookup = true
	}
	if baseRef == "" {
		baseRef = "main"
	}
	if err = validateGitRefArg("base ref", baseRef); err != nil {
		return nil, err
	}
	if err = validateGitRefArg("head ref", headRef); err != nil {
		return nil, err
	}

	// Peel annotated tags (e.g. v0.3.0-rc.1) to underlying commit SHAs for stable identities.
	baseSHA, err := gitRevParse(ctx, opts.RepoRoot, baseRef+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("resolve base ref %q: %w", baseRef, err)
	}
	headCommitSHA, err := gitRevParse(ctx, opts.RepoRoot, headRef+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("resolve head ref %q: %w", headRef, err)
	}
	headTreeSHA, err := gitRevParse(ctx, opts.RepoRoot, headCommitSHA+"^{tree}")
	if err != nil {
		return nil, fmt.Errorf("resolve head tree for %q: %w", headRef, err)
	}

	// For live-plan lookups (no --plan JSON), build the plan against baseSHA in a detached
	// temp worktree so steps already fixed on headRef do not disappear from the plan.
	if deferredLiveStepLookup {
		baseWT, mkErr := os.MkdirTemp("", "latis-verify-base-wt-*")
		if mkErr != nil {
			return nil, fmt.Errorf("create temp base worktree dir: %w", mkErr)
		}
		baseDir := filepath.Join(baseWT, filepath.Base(baseWT))
		defer func() {
			gitRemoveWorktree(context.Background(), opts.RepoRoot, baseDir)
			_ = os.RemoveAll(baseWT)
		}()
		if wtErr := gitAddDetachedWorktreeWithRetry(ctx, opts.RepoRoot, baseDir, baseSHA); wtErr != nil {
			return nil, fmt.Errorf("checkout detached base worktree at %s: %w", gitutil.ShortSHA(baseSHA), wtErr)
		}
		remPlan, _, planErr := loadOrBuildPlan(ctx, Options{
			RepoRoot:   baseDir,
			Policy:     opts.Policy,
			BaseBranch: baseRef,
		})
		if planErr != nil {
			return nil, planErr
		}
		filtered, filtErr := filterPlanSteps(remPlan.Steps, 0, opts.StepID, nil)
		if filtErr != nil {
			return nil, filtErr
		}
		step = filtered[0]
		hasStep = true
	}

	changes, err := gitDiffNameStatus(ctx, opts.RepoRoot, baseSHA, headCommitSHA)
	if err != nil {
		return nil, err
	}
	var approvedTargets []string
	if hasStep {
		approvedTargets = slices.Clone(step.Files)
		sort.Strings(approvedTargets)
	}
	if !hasStep {
		step = plan.Step{
			ID:         adHocStepID,
			BaseBranch: baseRef,
			Rules:      opts.Rules,
		}
		if len(opts.Targets) > 0 {
			step.Files = resolveTargetPatternsForChanges(ctx, opts.RepoRoot, baseSHA, headCommitSHA, changes, opts.Targets)
		} else {
			for _, ch := range changes {
				if !strings.HasPrefix(ch.Status, "D") {
					step.Files = append(step.Files, filepath.ToSlash(ch.Path))
				}
			}
		}
	} else if len(opts.Targets) > 0 {
		step.Files = resolveTargetPatternsForChanges(ctx, opts.RepoRoot, baseSHA, headCommitSHA, changes, opts.Targets)
	}
	effectiveTargets := slices.Clone(step.Files)
	sort.Strings(effectiveTargets)
	scopeOverridden := hasStep && len(opts.Targets) > 0 && !slices.Equal(approvedTargets, effectiveTargets)
	if scopeOverridden && len(step.Findings) > 0 {
		effectiveSet := make(map[string]bool, len(effectiveTargets))
		for _, target := range effectiveTargets {
			effectiveSet[filepath.ToSlash(target)] = true
		}
		filtered := make([]model.Finding, 0, len(step.Findings))
		for _, f := range step.Findings {
			if effectiveSet[filepath.ToSlash(f.File)] {
				filtered = append(filtered, f)
			}
		}
		step.Findings = filtered
	}
	if len(opts.Rules) > 0 && hasStep {
		step.Rules = opts.Rules
	}
	if step.BaseBranch == "" {
		step.BaseBranch = baseRef
	}
	if step.Scope == "" {
		switch opts.Policy.EffectivePack() {
		case model.PackHardening:
			if loadedPlan == nil {
				step.Scope = plan.ScopeRepoHardening
			}
		case model.PackAgentSec:
			if loadedPlan == nil {
				step.Scope = plan.ScopeRepoAgentSec
			}
		case model.PackSupplyChain:
			if loadedPlan == nil {
				step.Scope = plan.ScopeRepoSupplyChain
			}
		case model.PackPQC:
			step.Scope = plan.ScopeRepoRuntime
		default:
		}
	}

	var challengerRunner AgentRunner
	if hasChallenger {
		migOpts := Options{
			RepoRoot:         opts.RepoRoot,
			Policy:           opts.Policy,
			Challenger:       opts.Challenger,
			ChallengerCmd:    opts.ChallengerCmd,
			ChallengerModel:  opts.ChallengerModel,
			AgentTimeout:     opts.AgentTimeout,
			ChallengerRunner: opts.ChallengerRunner,
			LookPath:         opts.LookPath,
			Getenv:           opts.Getenv,
		}
		challengerRunner, err = ResolveChallengerRunner(migOpts)
		if err != nil {
			return nil, err
		}
	}

	// Verify inside a detached temporary worktree whenever headCommitSHA differs
	// from the repository's current working tree so immutable commit checks never
	// fail spuriously or mutate the caller's checkout.
	verifyDir := opts.RepoRoot
	if !gitWorkingTreeMatchesCommit(ctx, opts.RepoRoot, headCommitSHA) {
		wtParent, mkErr := os.MkdirTemp("", "latis-verify-step-wt-*")
		if mkErr != nil {
			return nil, fmt.Errorf("create temp verify worktree dir: %w", mkErr)
		}
		wtDir := filepath.Join(wtParent, filepath.Base(wtParent))
		defer func() {
			gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
			_ = os.RemoveAll(wtParent)
		}()
		if wtErr := gitAddDetachedWorktreeWithRetry(ctx, opts.RepoRoot, wtDir, headCommitSHA); wtErr != nil {
			return nil, fmt.Errorf("checkout detached verify worktree at %s: %w", gitutil.ShortSHA(headCommitSHA), wtErr)
		}
		verifyDir = wtDir
	}

	evalNow := opts.EvalNow
	if evalNow.IsZero() {
		evalNow = time.Now().UTC()
	} else {
		evalNow = evalNow.UTC()
	}

	checks, changed, allPassed := verifyStepAtCommitWithOptions(ctx, verifyDir, step, opts.Policy, baseSHA, headCommitSHA, headTreeSHA, verifyStepOptions{
		noExec:              opts.NoExec,
		approveModelChanges: opts.ApproveModelChanges,
		evalNow:             evalNow,
		requiredManifest:    explicitManifest,
		proofConfig:         cloneProofConfig(proofCfg),
		latisVersion:        opts.LatisVersion,
		lookPath:            opts.LookPath,
	})
	if proofCfg != nil && proofCfg.SSHDSemanticDiff {
		proofCfg.SSHDConfigs = extractSSHDSemanticDiffConfigs(checks)
	}
	if proofCfg != nil && proofCfg.TofuPlanPath != "" && !proofCfg.TofuExternal {
		proofCfg.TofuBinaryExec = extractTofuBinaryExec(checks)
	}

	var chalRes *ChallengerResult
	if !opts.NoExec && allPassed && challengerRunner != nil {
		migOpts := Options{
			RepoRoot:        opts.RepoRoot,
			Policy:          opts.Policy,
			ChallengerModel: opts.ChallengerModel,
			AgentTimeout:    opts.AgentTimeout,
		}
		basePol := loadBaseAgentPolicyAtCommit(ctx, opts.RepoRoot, baseSHA)
		cr, chalCheck := runChallengerAtCommit(ctx, migOpts, challengerRunner, step, 1, baseSHA, headCommitSHA, checks, basePol)
		chalRes = &cr
		checks = append(checks, chalCheck)
	}

	mode := "exec_enabled"
	if opts.NoExec {
		mode = "passive"
	}
	if changed == nil {
		changed = []string{}
	}

	modelChanges, mcErr := canonicalModelChanges(nil, checks)
	if mcErr != nil {
		return nil, fmt.Errorf("encode model_changes: %w", mcErr)
	}

	rep := &VerifyStepReport{
		SchemaVersion:    VerifyStepSchemaVersion,
		Verdict:          computeVerifyVerdict(checks),
		ExecutionMode:    mode,
		Policy:           string(opts.Policy.Profile),
		Pack:             opts.Policy.EffectivePack(),
		Repo:             opts.RepoRoot,
		BaseRef:          baseRef,
		HeadRef:          headRef,
		BaseSHA:          baseSHA,
		HeadCommitSHA:    headCommitSHA,
		HeadTreeSHA:      headTreeSHA,
		StepID:           step.ID,
		Scope:            step.Scope,
		Rules:            slices.Clone(step.Rules),
		VerifyCmds:       slices.Clone(step.VerifyCmds),
		StepFindings:     toFindingRefs(step.Findings),
		ApprovedTargets:  approvedTargets,
		EffectiveTargets: effectiveTargets,
		ScopeOverridden:  scopeOverridden,
		ChangedFiles:     changed,
		ProofConfig:      cloneProofConfig(proofCfg),
		ModelChanges:     modelChanges,
		Checks:           checks,
		Challenger:       chalRes,
		ElapsedMS:        elapsedMS(start),
	}

	if opts.NoExec && hasCheckWithReason(checks, model.ReasonExecDisabled) {
		if opts.LoadedPlan != nil && opts.PlanPath == "" {
			rep.inMemoryPlan = true
		} else {
			retry := opts
			retry.BaseRef, retry.HeadRef = baseRef, headRef
			if hasStep {
				retry.StepID = step.ID
			}
			rep.RetryCommand = verifyStepRetryCommand(retry, hasStep)
		}
	}

	if opts.ReceiptPath != "" {
		manifestDigest := requiredManifestDigest
		if manifestDigest == "" {
			if baseRaw, present, readErr := readGitRegularBlob(ctx, opts.RepoRoot, baseSHA, receipt.DefaultManifestRelPath); readErr == nil && present {
				if _, parseErr := receipt.ParseRequiredManifest(baseRaw); parseErr == nil {
					manifestDigest = receipt.SHA256Digest(baseRaw)
				}
			}
		}
		rcpt, buildErr := BuildReceiptFromVerifyStep(rep, opts.Policy, opts.LatisVersion, evalNow, manifestDigest)
		if buildErr != nil {
			return nil, fmt.Errorf("build verification receipt: %w", buildErr)
		}
		if writeErr := WriteReceiptAtomic(opts.ReceiptPath, rcpt); writeErr != nil {
			return nil, fmt.Errorf("write verification receipt: %w", writeErr)
		}
		rep.ReceiptID = rcpt.ReceiptID
		rep.ReceiptPath = opts.ReceiptPath
	}

	return rep, nil
}

func parseVerifyTargetTokens(raw []string) []string {
	out := []string{}
	for _, item := range raw {
		for _, tok := range strings.Split(item, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			slash := filepath.ToSlash(tok)
			trailingSlash := strings.HasSuffix(slash, "/")
			cleaned := path.Clean(slash)
			if cleaned == "." {
				out = append(out, ".")
				continue
			}
			if trailingSlash && !strings.HasSuffix(cleaned, "/") {
				out = append(out, cleaned+"/")
				continue
			}
			out = append(out, cleaned)
		}
	}
	return out
}

func resolveTargetPatternsForChanges(ctx context.Context, repoRoot, baseSHA, headCommitSHA string, changes []gitFileChange, rawTargets []string) []string {
	patterns := parseVerifyTargetTokens(rawTargets)
	if len(patterns) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var candidates []string
	for _, ch := range changes {
		if strings.HasPrefix(ch.Status, "D") {
			continue
		}
		norm := strings.TrimPrefix(filepath.ToSlash(ch.Path), "./")
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		candidates = append(candidates, norm)
	}

	resolved := []string{}
	added := map[string]bool{}
	addRes := func(p string) {
		if p == "" || added[p] {
			return
		}
		added[p] = true
		resolved = append(resolved, p)
	}
	for _, pat := range patterns {
		if pat == "." {
			for _, cand := range candidates {
				addRes(cand)
			}
			continue
		}
		dirOnly := strings.HasSuffix(pat, "/")
		trimmed := strings.TrimSuffix(pat, "/")
		hasGlob := strings.ContainsAny(pat, "*?[")
		hasSlash := strings.Contains(pat, "/")
		matchedAny := false
		for _, cand := range candidates {
			switch {
			case dirOnly:
				if strings.HasPrefix(cand, trimmed+"/") {
					addRes(cand)
					matchedAny = true
				}
			case !hasGlob:
				if cand == trimmed || strings.HasPrefix(cand, trimmed+"/") {
					addRes(cand)
					matchedAny = true
				}
			default:
				if ok, _ := path.Match(pat, cand); ok {
					addRes(cand)
					matchedAny = true
					continue
				}
				if !hasSlash {
					if ok, _ := path.Match(pat, path.Base(cand)); ok {
						addRes(cand)
						matchedAny = true
					}
				}
			}
		}
		if !matchedAny && !dirOnly && !hasGlob && trimmed != "" {
			if mode, ok := gitTreeEntryMode(ctx, repoRoot, baseSHA, trimmed); ok && mode == "040000" {
				continue
			}
			if mode, ok := gitTreeEntryMode(ctx, repoRoot, headCommitSHA, trimmed); ok && mode == "040000" {
				continue
			}
			addRes(trimmed)
		}
	}
	sort.Strings(resolved)
	return resolved
}

func validateGitRefArg(label, ref string) error {
	if ref == "" {
		return fmt.Errorf("empty %s", label)
	}
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("invalid %s %q: leading '-' is not allowed", label, ref)
	}
	for _, r := range ref {
		if r == 0 || r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return fmt.Errorf("invalid %s %q: contains control or whitespace character", label, ref)
		}
	}
	return nil
}

func computeVerifyVerdict(checks []CheckResult) model.VerifyVerdict {
	sawUnknown := false
	for _, chk := range checks {
		switch chk.Outcome {
		case model.OutcomeFailed, model.OutcomeDisproven, model.OutcomeError:
			return model.VerifyVerdictFailed
		case model.OutcomeUnknown:
			sawUnknown = true
		case model.OutcomePassed, model.OutcomeProven:
			if !chk.Passed {
				return model.VerifyVerdictFailed
			}
		default:
			if !chk.Passed {
				return model.VerifyVerdictFailed
			}
		}
	}
	if sawUnknown {
		return model.VerifyVerdictReviewRequired
	}
	return model.VerifyVerdictPassed
}

// RenderVerifyStepMarkdown renders a concise human-readable summary of a VerifyStepReport.
func RenderVerifyStepMarkdown(r *VerifyStepReport) string {
	var passed, failed, pending int
	for _, chk := range r.Checks {
		switch chk.Outcome {
		case model.OutcomeFailed, model.OutcomeDisproven, model.OutcomeError:
			failed++
		case model.OutcomeUnknown:
			pending++
		case model.OutcomePassed, model.OutcomeProven:
			if chk.Passed {
				passed++
			} else {
				failed++
			}
		default:
			if chk.Passed {
				passed++
			} else {
				failed++
			}
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# Latis Step Verification: %s (%d passed, %d failed, %d pending)\n\n",
		model.SanitizeDisplayText(string(r.Verdict)), passed, failed, pending)
	if r.Repo != "" {
		fmt.Fprintf(&b, "- Target: %s\n", safeVerifySpan(r.Repo))
	}
	if r.StepID != "" {
		fmt.Fprintf(&b, "- Step: %s\n", safeVerifySpan(r.StepID))
	}
	switch {
	case r.ReceiptPath != "" && r.ReceiptID != "":
		fmt.Fprintf(&b, "- Receipt: %s (%s)\n", safeVerifySpan(r.ReceiptPath), safeVerifySpan(r.ReceiptID))
	case r.ReceiptID != "":
		fmt.Fprintf(&b, "- Receipt: %s\n", safeVerifySpan(r.ReceiptID))
	}
	fmt.Fprintf(&b, "- Schema: %s\n", safeVerifySpan(r.SchemaVersion))
	fmt.Fprintf(&b, "- Execution mode: %s\n", safeVerifySpan(r.ExecutionMode))
	fmt.Fprintf(&b, "- Policy / Pack: %s / %s\n", safeVerifySpan(r.Policy), safeVerifySpan(string(r.Pack)))
	fmt.Fprintf(&b, "- Base: %s (%s)\n", safeVerifySpan(r.BaseRef), safeVerifySpan(r.BaseSHA))
	fmt.Fprintf(&b, "- Head: %s (%s)\n", safeVerifySpan(r.HeadRef), safeVerifySpan(r.HeadCommitSHA))
	fmt.Fprintf(&b, "- Head tree: %s\n", safeVerifySpan(r.HeadTreeSHA))
	if r.ScopeOverridden {
		fmt.Fprintf(&b, "- Scope overridden: approved %s, effective %s\n",
			formatMDCodeList(r.ApprovedTargets), formatMDCodeList(r.EffectiveTargets))
	}
	fmt.Fprintf(&b, "- Changed files: %d\n", len(r.ChangedFiles))
	const maxChangedFiles = 10
	for i := range min(len(r.ChangedFiles), maxChangedFiles) {
		fmt.Fprintf(&b, "  - %s\n", safeVerifySpan(r.ChangedFiles[i]))
	}
	if len(r.ChangedFiles) > maxChangedFiles {
		fmt.Fprintf(&b, "  - ... and %d more file(s)\n", len(r.ChangedFiles)-maxChangedFiles)
	}
	b.WriteString("\n")

	b.WriteString("| Check | Outcome | Code | Method |\n")
	b.WriteString("| --- | --- | --- | --- |\n")
	for _, chk := range r.Checks {
		code := string(chk.FailureCode)
		if code == "" {
			code = string(chk.ReasonCode)
		}
		codeCell := "-"
		if code != "" {
			codeCell = mdTableCodeSpan(model.SanitizeDisplayText(code))
		}
		methodCell := "-"
		if chk.EvidenceMethod != "" {
			methodCell = mdTableCodeSpan(model.SanitizeDisplayText(string(chk.EvidenceMethod)))
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
			mdTableCodeSpan(model.SanitizeDisplayText(chk.Name)), mdTableCodeSpan(model.SanitizeDisplayText(string(chk.Outcome))), codeCell, methodCell)
	}

	var detailChecks []CheckResult
	for _, chk := range r.Checks {
		if !chk.Passed || chk.Outcome == model.OutcomeUnknown || chk.Command != "" || chk.Enforcement != "" || chk.Counterexample != nil || len(chk.Findings) > 0 || chk.Error != "" || chk.Output != "" {
			detailChecks = append(detailChecks, chk)
		}
	}
	if len(detailChecks) > 0 {
		b.WriteString("\n## Check details\n\n")
		const maxFindings = 10
		for _, chk := range detailChecks {
			code := string(chk.FailureCode)
			if code == "" {
				code = string(chk.ReasonCode)
			}
			var meta []string
			meta = append(meta, safeVerifySpan(string(chk.Outcome)))
			if code != "" {
				meta = append(meta, "code "+safeVerifySpan(code))
			}
			if chk.EvidenceMethod != "" {
				meta = append(meta, "method "+safeVerifySpan(string(chk.EvidenceMethod)))
			}
			fmt.Fprintf(&b, "- **%s** (%s)\n", safeVerifySpan(chk.Name), strings.Join(meta, ", "))
			if chk.Enforcement != "" {
				fmt.Fprintf(&b, "  - Enforcement: %s\n", safeVerifySpan(chk.Enforcement))
			}
			if chk.Command != "" {
				fmt.Fprintf(&b, "  - Command: %s\n", safeVerifySpan(chk.Command))
			}
			detail := safeVerifyCompact(chk.Error, 240)
			if detail == "" {
				detail = safeVerifyCompact(chk.Output, 240)
			}
			if detail != "" {
				fmt.Fprintf(&b, "  - Detail: %s\n", detail)
			}
			if chk.Counterexample != nil {
				renderCounterexampleMarkdown(&b, chk.Counterexample)
			}
			if chk.Name == "agent-policy-diff" && chk.Outcome == model.OutcomeUnknown {
				b.WriteString("  - Guidance: Semantic non-expansion (H ⊆ B) cannot be proven automatically against a malformed or incomplete base `.latis/agent-policy.json`; perform human review and manual merge.\n")
			}
			for i := range min(len(chk.Findings), maxFindings) {
				f := chk.Findings[i]
				loc := formatFindingLocation(f.File, f.Line)
				if f.Fingerprint != "" {
					fmt.Fprintf(&b, "  - Finding: %s %s (%s): %s\n", safeVerifySpan(string(f.RuleID)), safeVerifySpan(loc), safeVerifySpan(string(f.Fingerprint)), safeVerifyCompact(f.Message, 180))
				} else {
					fmt.Fprintf(&b, "  - Finding: %s %s: %s\n", safeVerifySpan(string(f.RuleID)), safeVerifySpan(loc), safeVerifyCompact(f.Message, 180))
				}
				if f.SourceFingerprint != "" {
					fmt.Fprintf(&b, "    - Source finding: %s\n", safeVerifySpan(string(f.SourceFingerprint)))
				}
				if auditLine := formatAuditProvenance(f.AuditStatus, f.EvidenceSource); auditLine != "" {
					fmt.Fprintf(&b, "    - Audit: %s\n", auditLine)
				}
				if f.Remediation != "" {
					fmt.Fprintf(&b, "    - Next: %s\n", safeVerifyCompact(f.Remediation, 180))
				}
			}
			if len(chk.Findings) > maxFindings {
				fmt.Fprintf(&b, "  - ... and %d more finding(s)\n", len(chk.Findings)-maxFindings)
			}
		}
	}

	if resolved := resolvedStepFindings(r.StepFindings, r.Checks, r.Verdict); len(resolved) > 0 {
		b.WriteString("\n## Resolved findings\n\n")
		const maxResolved = 10
		for i := range min(len(resolved), maxResolved) {
			ref := resolved[i]
			loc := formatFindingLocation(ref.File, ref.Line)
			var refs []string
			if ref.Fingerprint != "" {
				refs = append(refs, safeVerifySpan(string(ref.Fingerprint)))
			}
			if ref.OccurrenceID != "" {
				refs = append(refs, "occurrence "+safeVerifySpan(ref.OccurrenceID))
			}
			msgPart := ""
			if ref.Message != "" {
				msgPart = ": " + safeVerifyCompact(ref.Message, 180)
			}
			if len(refs) > 0 {
				fmt.Fprintf(&b, "- %s %s (%s)%s\n", safeVerifySpan(string(ref.RuleID)), safeVerifySpan(loc), strings.Join(refs, ", "), msgPart)
			} else {
				fmt.Fprintf(&b, "- %s %s%s\n", safeVerifySpan(string(ref.RuleID)), safeVerifySpan(loc), msgPart)
			}
			if auditLine := formatAuditProvenance(ref.AuditStatus, ref.EvidenceSource); auditLine != "" {
				fmt.Fprintf(&b, "  - Audit: %s\n", auditLine)
			}
		}
		if len(resolved) > maxResolved {
			fmt.Fprintf(&b, "- ... and %d more resolved finding(s)\n", len(resolved)-maxResolved)
		}
	}

	if r.Challenger != nil {
		b.WriteString("\n## Challenger review\n\n")
		if r.Challenger.Runner != "" {
			fmt.Fprintf(&b, "- Runner: %s\n", safeVerifySpan(r.Challenger.Runner))
		}
		if r.Challenger.Model != "" {
			fmt.Fprintf(&b, "- Model: %s\n", safeVerifySpan(r.Challenger.Model))
		}
		fmt.Fprintf(&b, "- Verdict: %s\n", safeVerifySpan(string(r.Challenger.Verdict)))
		if r.Challenger.Summary != "" {
			fmt.Fprintf(&b, "- Summary: %s\n", safeVerifyCompact(r.Challenger.Summary, 240))
		}
		if r.Challenger.Error != "" {
			fmt.Fprintf(&b, "- Error: %s\n", safeVerifyCompact(r.Challenger.Error, 240))
		}
		for _, issue := range r.Challenger.Issues {
			loc := formatFindingLocation(issue.File, issue.Line)
			if loc != "" {
				fmt.Fprintf(&b, "- %s: %s\n", safeVerifySpan(loc), safeVerifyCompact(issue.Issue, 200))
			} else {
				fmt.Fprintf(&b, "- %s\n", safeVerifyCompact(issue.Issue, 200))
			}
			if issue.Evidence != "" {
				fmt.Fprintf(&b, "  - Evidence: %s\n", safeVerifyCompact(issue.Evidence, 200))
			}
		}
	}

	if r.Verdict == model.VerifyVerdictReviewRequired {
		if hasUnknownAgentPolicyDiff(r.Checks) {
			b.WriteString("\nNext: review the repaired `.latis/agent-policy.json` with a human reviewer and merge manually (automatic non-expansion proof requires a valid base policy).\n")
		}
		if len(r.ModelChanges) > 0 {
			b.WriteString("\nNext: proof model declarations changed since base; inspect `model_changes` and re-run with `--approve-model-changes` only after owner review.\n")
		}
		if r.ExecutionMode == "passive" && hasCheckWithReason(r.Checks, model.ReasonExecDisabled) {
			if r.RetryCommand == "" && r.inMemoryPlan {
				b.WriteString("\nNext: review the pending checks above or re-run without `--no-exec` in an authorized environment with the original plan file.\n")
			} else {
				retryCmd := r.RetryCommand
				if retryCmd == "" {
					retryCmd = verifyStepRetryCommand(VerifyStepOptions{
						RepoRoot:    r.Repo,
						Policy:      policy.Policy{Profile: policy.ProfileName(r.Policy), Pack: r.Pack},
						StepID:      r.StepID,
						BaseRef:     r.BaseRef,
						HeadRef:     r.HeadRef,
						ReceiptPath: r.ReceiptPath,
					}, r.StepID != "" && r.StepID != adHocStepID)
				}
				fmt.Fprintf(&b, "\nNext: review the pending checks above or re-run without `--no-exec` in an authorized environment to execute them: %s\n", safeVerifySpan(retryCmd))
			}
		}
	}
	if r.ReceiptPath != "" && r.ReceiptID != "" {
		repoArg := strings.TrimSpace(r.Repo)
		if repoArg == "" {
			repoArg = "."
		}
		execFlag := ""
		if hasEnvironmentalCheckResults(r.Checks) {
			execFlag = " --allow-exec"
		}
		nextCmd := fmt.Sprintf("latis receipt verify %s --repo %s --replay%s --require-verified",
			shellQuoteWorktreeArg(r.ReceiptPath), shellQuoteWorktreeArg(repoArg), execFlag)
		fmt.Fprintf(&b, "\nNext: %s\n", safeVerifySpan(nextCmd))
	}
	return b.String()
}

// verifyStepRetryCommand renders the exec-enabled equivalent of a passive run. Every option that
// changes what is verified is kept, so the retry cannot silently check something else.
func verifyStepRetryCommand(opts VerifyStepOptions, hasStep bool) string {
	repo := opts.RepoRoot
	if repo == "" {
		repo = "."
	}
	args := []string{"latis", "verify-step", shellQuoteWorktreeArg(repo)}
	add := func(flag, value string) {
		if value != "" {
			args = append(args, flag, shellQuoteWorktreeArg(value))
		}
	}
	add("--plan", opts.PlanPath)
	if hasStep {
		add("--step", opts.StepID)
	}
	add("--base", opts.BaseRef)
	add("--head", opts.HeadRef)
	if opts.Policy.Profile != policy.ProfileNSAHybrid2026 {
		add("--policy", string(opts.Policy.Profile))
	}
	if pack := opts.Policy.EffectivePack(); pack != model.PackPQC {
		add("--pack", string(pack))
	}
	add("--targets", strings.Join(opts.Targets, ","))
	add("--rules", strings.Join(stringsFromRules(opts.Rules), ","))
	add("--required-manifest", opts.RequiredManifestPath)
	add("--lrat-cnf", opts.LRATCNFPath)
	add("--lrat-proof", opts.LRATProofPath)
	add("--lrat-obligation-id", opts.LRATObligationID)
	add("--smt-problem", opts.SMTProblemPath)
	add("--smt-proof", opts.SMTProofPath)
	add("--smt-format", opts.SMTFormat)
	add("--smt-obligation-id", opts.SMTObligationID)
	add("--lean-dir", opts.LeanDir)
	add("--lean-axioms", strings.Join(opts.LeanApprovedAxioms, ","))
	add("--quint-dir", opts.QuintDir)
	add("--quint-invariants", strings.Join(opts.QuintInvariants, ","))
	if opts.QuintMaxSteps > 0 {
		add("--quint-max-steps", strconv.Itoa(opts.QuintMaxSteps))
	}
	add("--quint-inductive-invariant", opts.QuintInductiveInvariant)
	add("--verus-dir", opts.VerusDir)
	add("--verus-entries", strings.Join(opts.VerusEntries, ","))
	add("--kani-dir", opts.KaniDir)
	add("--kani-harnesses", strings.Join(opts.KaniHarnesses, ","))
	if opts.SSHDSemanticDiff {
		args = append(args, "--sshd-semantic-diff")
	}
	add("--sshd-match-context", opts.SSHDMatchContext)
	if opts.SSHDStrictAlgSubset {
		args = append(args, "--sshd-strict-alg-subset")
	}
	add("--tofu-plan", opts.TofuPlanPath)
	add("--tofu-base-plan", opts.TofuBasePlanPath)
	add("--tofu-obligation-id", opts.TofuObligationID)
	add("--policy-diff-path", opts.PolicyDiffPath)
	add("--policy-diff-format", opts.PolicyDiffFormat)
	add("--policy-diff-obligation-id", opts.PolicyDiffObligationID)
	if opts.ApproveModelChanges {
		args = append(args, "--approve-model-changes")
	}
	add("--receipt", opts.ReceiptPath)
	return strings.Join(args, " ")
}

func renderCounterexampleMarkdown(b *strings.Builder, ce *model.Counterexample) {
	if ce == nil {
		return
	}
	if ce.ObligationID != "" {
		fmt.Fprintf(b, "  - Counterexample (%s):\n", safeVerifySpan(ce.ObligationID))
	} else {
		b.WriteString("  - Counterexample:\n")
	}
	if tool, ok := counterexampleStringInput(ce.Input, "tool"); ok {
		fmt.Fprintf(b, "    - Tool: %s\n", safeVerifySpan(tool))
	}
	if targetPath, ok := counterexampleStringInput(ce.Input, "path"); ok {
		fmt.Fprintf(b, "    - Path: %s\n", safeVerifySpan(targetPath))
	}
	if inputJSON := model.FormatCounterexampleInputJSON(ce.Input, model.MaxCounterexampleInputJSONBytes); inputJSON != "" {
		fmt.Fprintf(b, "    - Input: %s\n", safeVerifySpan(inputJSON))
	}
	if ce.BaseResult != "" || ce.HeadResult != "" {
		fmt.Fprintf(b, "    - Result: %s\n", safeVerifySpan(ce.BaseResult+" -> "+ce.HeadResult))
	}
	fmt.Fprintf(b, "    - Reproducible: %s\n", safeVerifySpan(strconv.FormatBool(ce.ReproducibleInEvaluator)))
}

func counterexampleStringInput(input map[string]any, key string) (string, bool) {
	if len(input) == 0 {
		return "", false
	}
	raw, exists := input[key]
	if !exists {
		return "", false
	}
	val, ok := raw.(string)
	if !ok || strings.TrimSpace(val) == "" {
		return "", false
	}
	return val, true
}

func formatAuditProvenance(status model.AuditStatus, source model.EvidenceSource) string {
	switch {
	case status != "" && source != "":
		return fmt.Sprintf("%s (%s)", safeVerifySpan(string(status)), safeVerifySpan(string(source)))
	case status != "":
		return safeVerifySpan(string(status))
	case source != "":
		return safeVerifySpan(string(source))
	default:
		return ""
	}
}

func resolvedStepFindings(stepFindings []receipt.FindingRef, checks []CheckResult, verdict model.VerifyVerdict) []receipt.FindingRef {
	if len(stepFindings) == 0 {
		return nil
	}
	var tfCheck *CheckResult
	for i := range checks {
		if checks[i].Name == "target-findings" {
			tfCheck = &checks[i]
			break
		}
	}
	if tfCheck == nil {
		if verdict != model.VerifyVerdictPassed {
			return nil
		}
		return stepFindings
	}
	if tfCheck.Outcome == model.OutcomeError {
		return nil
	}
	type fileRule struct {
		file string
		rule model.RuleID
	}
	unresolvedFPs := make(map[model.Fingerprint]bool, len(tfCheck.Findings))
	unresolvedPairs := make(map[fileRule]bool, len(tfCheck.Findings))
	for _, f := range tfCheck.Findings {
		if f.Fingerprint != "" {
			unresolvedFPs[f.Fingerprint] = true
		}
		unresolvedPairs[fileRule{file: filepath.ToSlash(f.File), rule: f.RuleID}] = true
	}
	resolved := make([]receipt.FindingRef, 0, len(stepFindings))
	for _, ref := range stepFindings {
		if ref.Fingerprint != "" && unresolvedFPs[ref.Fingerprint] {
			continue
		}
		if unresolvedPairs[fileRule{file: filepath.ToSlash(ref.File), rule: ref.RuleID}] {
			continue
		}
		resolved = append(resolved, ref)
	}
	return resolved
}

func hasCheckWithReason(checks []CheckResult, reason model.ReasonCode) bool {
	for _, chk := range checks {
		if chk.ReasonCode == reason {
			return true
		}
	}
	return false
}

func hasUnknownAgentPolicyDiff(checks []CheckResult) bool {
	for _, chk := range checks {
		if chk.Name == "agent-policy-diff" && chk.Outcome == model.OutcomeUnknown {
			return true
		}
	}
	return false
}

func hasEnvironmentalCheckResults(checks []CheckResult) bool {
	for _, chk := range checks {
		if isEnvironmentalEvidenceMethod(chk.EvidenceMethod) {
			return true
		}
	}
	return false
}

func safeVerifySpan(s string) string {
	return mdCodeSpan(model.SanitizeDisplayText(s))
}

func safeVerifyCompact(s string, maxLen int) string {
	return compactEvidenceLine(s, maxLen)
}

func formatMDCodeList(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = safeVerifySpan(item)
	}
	return strings.Join(parts, ", ")
}

func cleanCommittedRepoRelPath(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsRune(raw, 0) || strings.ContainsRune(raw, '\\') {
		return "", false
	}
	if len(trimmed) >= 2 && ((trimmed[0] >= 'a' && trimmed[0] <= 'z') || (trimmed[0] >= 'A' && trimmed[0] <= 'Z')) && trimmed[1] == ':' {
		return "", false
	}
	if strings.HasPrefix(trimmed, "/") || filepath.IsAbs(trimmed) {
		return "", false
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", false
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == "" || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") || cleaned == ".git" || strings.HasPrefix(cleaned, ".git/") {
		return "", false
	}
	return cleaned, true
}

func resolveExternalProofPath(raw string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", errors.New("proof path contains NUL byte")
	}
	if filepath.IsAbs(raw) {
		return filepath.Clean(raw), nil
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", fmt.Errorf("resolve external proof path %q: %w", raw, err)
	}
	return abs, nil
}

func buildProofConfigFromOptions(opts VerifyStepOptions) (*receipt.ProofConfig, error) {
	if opts.LRATCNFPath != "" && strings.TrimSpace(opts.LRATCNFPath) == "" {
		return nil, errors.New("invalid --lrat-cnf path: must not be whitespace-only")
	}
	if opts.LRATProofPath != "" && strings.TrimSpace(opts.LRATProofPath) == "" {
		return nil, errors.New("invalid --lrat-proof path: must not be whitespace-only")
	}
	if opts.LRATObligationID != "" && strings.TrimSpace(opts.LRATObligationID) == "" {
		return nil, errors.New("invalid --lrat-obligation-id: must not be whitespace-only")
	}
	if opts.SMTProblemPath != "" && strings.TrimSpace(opts.SMTProblemPath) == "" {
		return nil, errors.New("invalid --smt-problem path: must not be whitespace-only")
	}
	if opts.SMTProofPath != "" && strings.TrimSpace(opts.SMTProofPath) == "" {
		return nil, errors.New("invalid --smt-proof path: must not be whitespace-only")
	}
	if opts.SMTFormat != "" && strings.TrimSpace(opts.SMTFormat) == "" {
		return nil, errors.New("invalid --smt-format: must not be whitespace-only")
	}
	if opts.SMTObligationID != "" && strings.TrimSpace(opts.SMTObligationID) == "" {
		return nil, errors.New("invalid --smt-obligation-id: must not be whitespace-only")
	}
	if opts.LeanDir != "" && strings.TrimSpace(opts.LeanDir) == "" {
		return nil, errors.New("invalid --lean-dir: must not be whitespace-only")
	}
	if opts.QuintDir != "" && strings.TrimSpace(opts.QuintDir) == "" {
		return nil, errors.New("invalid --quint-dir: must not be whitespace-only")
	}
	if opts.QuintInductiveInvariant != "" && strings.TrimSpace(opts.QuintInductiveInvariant) == "" {
		return nil, errors.New("invalid --quint-inductive-invariant: must not be whitespace-only")
	}
	if opts.QuintMaxSteps < 0 {
		return nil, fmt.Errorf("invalid --quint-max-steps %d: must be >= 0", opts.QuintMaxSteps)
	}
	if opts.VerusDir != "" && strings.TrimSpace(opts.VerusDir) == "" {
		return nil, errors.New("invalid --verus-dir: must not be whitespace-only")
	}
	if opts.KaniDir != "" && strings.TrimSpace(opts.KaniDir) == "" {
		return nil, errors.New("invalid --kani-dir: must not be whitespace-only")
	}
	if opts.SSHDMatchContext != "" && strings.TrimSpace(opts.SSHDMatchContext) == "" {
		return nil, errors.New("invalid --sshd-match-context: must not be whitespace-only")
	}
	if opts.TofuPlanPath != "" && strings.TrimSpace(opts.TofuPlanPath) == "" {
		return nil, errors.New("invalid --tofu-plan path: must not be whitespace-only")
	}
	if opts.TofuBasePlanPath != "" && strings.TrimSpace(opts.TofuBasePlanPath) == "" {
		return nil, errors.New("invalid --tofu-base-plan path: must not be whitespace-only")
	}
	if opts.TofuObligationID != "" && strings.TrimSpace(opts.TofuObligationID) == "" {
		return nil, errors.New("invalid --tofu-obligation-id: must not be whitespace-only")
	}
	if opts.PolicyDiffPath != "" && strings.TrimSpace(opts.PolicyDiffPath) == "" {
		return nil, errors.New("invalid --policy-diff-path: must not be whitespace-only")
	}
	if opts.PolicyDiffFormat != "" && strings.TrimSpace(opts.PolicyDiffFormat) == "" {
		return nil, errors.New("invalid --policy-diff-format: must not be whitespace-only")
	}
	if opts.PolicyDiffObligationID != "" && strings.TrimSpace(opts.PolicyDiffObligationID) == "" {
		return nil, errors.New("invalid --policy-diff-obligation-id: must not be whitespace-only")
	}
	if strings.ContainsRune(opts.LRATCNFPath, 0) ||
		strings.ContainsRune(opts.LRATProofPath, 0) ||
		strings.ContainsRune(opts.LRATObligationID, 0) ||
		strings.ContainsRune(opts.SMTProblemPath, 0) ||
		strings.ContainsRune(opts.SMTProofPath, 0) ||
		strings.ContainsRune(opts.SMTFormat, 0) ||
		strings.ContainsRune(opts.SMTObligationID, 0) ||
		strings.ContainsRune(opts.LeanDir, 0) ||
		strings.ContainsRune(opts.QuintDir, 0) ||
		strings.ContainsRune(opts.QuintInductiveInvariant, 0) ||
		strings.ContainsRune(opts.VerusDir, 0) ||
		strings.ContainsRune(opts.KaniDir, 0) ||
		strings.ContainsRune(opts.SSHDMatchContext, 0) ||
		strings.ContainsRune(opts.TofuPlanPath, 0) ||
		strings.ContainsRune(opts.TofuBasePlanPath, 0) ||
		strings.ContainsRune(opts.TofuObligationID, 0) ||
		strings.ContainsRune(opts.PolicyDiffPath, 0) ||
		strings.ContainsRune(opts.PolicyDiffFormat, 0) ||
		strings.ContainsRune(opts.PolicyDiffObligationID, 0) {
		return nil, errors.New("proof options must not contain NUL bytes")
	}
	if (opts.LRATCNFPath == "") != (opts.LRATProofPath == "") {
		return nil, errors.New("--lrat-cnf and --lrat-proof must be specified together")
	}
	if opts.LRATObligationID != "" && opts.LRATCNFPath == "" {
		return nil, errors.New("--lrat-obligation-id requires --lrat-cnf and --lrat-proof")
	}
	if (opts.SMTProblemPath == "") != (opts.SMTProofPath == "") {
		return nil, errors.New("--smt-problem and --smt-proof must be specified together")
	}
	if opts.SMTFormat != "" && opts.SMTProblemPath == "" {
		return nil, errors.New("--smt-format requires --smt-problem and --smt-proof")
	}
	if opts.SMTObligationID != "" && opts.SMTProblemPath == "" {
		return nil, errors.New("--smt-obligation-id requires --smt-problem and --smt-proof")
	}
	if len(opts.LeanApprovedAxioms) > 0 && opts.LeanDir == "" {
		return nil, errors.New("--lean-axioms requires --lean-dir")
	}
	if (len(opts.QuintInvariants) > 0 || opts.QuintMaxSteps > 0 || opts.QuintInductiveInvariant != "") && opts.QuintDir == "" {
		return nil, errors.New("--quint-invariants, --quint-max-steps, and --quint-inductive-invariant require --quint-dir")
	}
	if len(opts.VerusEntries) > 0 && opts.VerusDir == "" {
		return nil, errors.New("--verus-entries requires --verus-dir")
	}
	if len(opts.KaniHarnesses) > 0 && opts.KaniDir == "" {
		return nil, errors.New("--kani-harnesses requires --kani-dir")
	}
	if (opts.SSHDMatchContext != "" || opts.SSHDStrictAlgSubset) && !opts.SSHDSemanticDiff {
		return nil, errors.New("--sshd-match-context and --sshd-strict-alg-subset require --sshd-semantic-diff")
	}
	if opts.TofuBasePlanPath != "" && opts.TofuPlanPath == "" {
		return nil, errors.New("--tofu-base-plan requires --tofu-plan")
	}
	if opts.TofuObligationID != "" && opts.TofuPlanPath == "" {
		return nil, errors.New("--tofu-obligation-id requires --tofu-plan")
	}
	if opts.PolicyDiffFormat != "" && opts.PolicyDiffPath == "" {
		return nil, errors.New("--policy-diff-format requires --policy-diff-path")
	}
	if opts.PolicyDiffObligationID != "" && opts.PolicyDiffPath == "" {
		return nil, errors.New("--policy-diff-obligation-id requires --policy-diff-path")
	}

	if opts.LRATCNFPath == "" && opts.SMTProblemPath == "" && opts.LeanDir == "" && opts.QuintDir == "" && opts.VerusDir == "" && opts.KaniDir == "" && !opts.SSHDSemanticDiff && opts.TofuPlanPath == "" && opts.PolicyDiffPath == "" {
		return nil, nil
	}

	cfg := &receipt.ProofConfig{}

	if opts.LRATCNFPath != "" {
		cleanCNF, cnfRelOK := cleanCommittedRepoRelPath(opts.LRATCNFPath)
		cleanProof, proofRelOK := cleanCommittedRepoRelPath(opts.LRATProofPath)
		if cnfRelOK && proofRelOK {
			cfg.LRATCNFPath = cleanCNF
			cfg.LRATProofPath = cleanProof
			cfg.LRATExternal = false
		} else {
			extCNF, cnfErr := resolveExternalProofPath(opts.LRATCNFPath)
			if cnfErr != nil {
				return nil, cnfErr
			}
			extProof, proofErr := resolveExternalProofPath(opts.LRATProofPath)
			if proofErr != nil {
				return nil, proofErr
			}
			cfg.LRATCNFPath = extCNF
			cfg.LRATProofPath = extProof
			cfg.LRATExternal = true
		}
		obID := strings.TrimSpace(opts.LRATObligationID)
		if !receipt.IsValidLRATObligationID(obID) {
			return nil, fmt.Errorf("invalid --lrat-obligation-id %q: must be \"sat.lrat.unsat\" or use prefix \"sat.lrat.\" with a non-empty suffix", opts.LRATObligationID)
		}
		cfg.LRATObligationID = obID
	}

	if opts.SMTProblemPath != "" {
		cleanProblem, probRelOK := cleanCommittedRepoRelPath(opts.SMTProblemPath)
		cleanProof, proofRelOK := cleanCommittedRepoRelPath(opts.SMTProofPath)
		if probRelOK && proofRelOK {
			cfg.SMTProblemPath = cleanProblem
			cfg.SMTProofPath = cleanProof
			cfg.SMTExternal = false
		} else {
			extProb, probErr := resolveExternalProofPath(opts.SMTProblemPath)
			if probErr != nil {
				return nil, probErr
			}
			extProof, proofErr := resolveExternalProofPath(opts.SMTProofPath)
			if proofErr != nil {
				return nil, proofErr
			}
			cfg.SMTProblemPath = extProb
			cfg.SMTProofPath = extProof
			cfg.SMTExternal = true
		}
		if opts.SMTFormat != "" {
			normFmt := strings.ToLower(strings.TrimSpace(opts.SMTFormat))
			switch normFmt {
			case "auto", "alethe", "cpc":
				cfg.SMTFormat = normFmt
			default:
				return nil, fmt.Errorf("invalid --smt-format %q (valid: auto, alethe, cpc)", opts.SMTFormat)
			}
		}
		obID := strings.TrimSpace(opts.SMTObligationID)
		if !receipt.IsValidSMTCertObligationID(obID) {
			return nil, fmt.Errorf("invalid --smt-obligation-id %q: must be \"smt.cert.unsat\" or use prefix \"smt.cert.\" with a non-empty suffix", opts.SMTObligationID)
		}
		cfg.SMTObligationID = obID
	}

	if opts.LeanDir != "" {
		trimmed := strings.TrimSpace(opts.LeanDir)
		if trimmed == "." {
			cfg.LeanDir = "."
		} else {
			cleanDir, ok := cleanCommittedRepoRelPath(trimmed)
			if !ok {
				return nil, fmt.Errorf("invalid --lean-dir %q: must be '.' or a repository-relative path", opts.LeanDir)
			}
			cfg.LeanDir = cleanDir
		}
		if len(opts.LeanApprovedAxioms) > 0 {
			var axioms []string
			for _, rawAx := range opts.LeanApprovedAxioms {
				if strings.ContainsRune(rawAx, 0) {
					return nil, errors.New("invalid --lean-axioms: contains NUL byte")
				}
				ax := strings.TrimSpace(rawAx)
				if ax == "" {
					return nil, errors.New("invalid --lean-axioms: must not contain empty axiom names")
				}
				if strings.TrimPrefix(ax, "_root_.") == "sorryAx" {
					return nil, fmt.Errorf("invalid --lean-axioms: forbidden axiom %q is never allowed", ax)
				}
				axioms = append(axioms, ax)
			}
			cfg.LeanApprovedAxioms = sortedUniqueStrings(axioms)
		}
	}

	if opts.QuintDir != "" {
		trimmed := strings.TrimSpace(opts.QuintDir)
		if trimmed == "." {
			cfg.QuintDir = "."
		} else {
			cleanDir, ok := cleanCommittedRepoRelPath(trimmed)
			if !ok {
				return nil, fmt.Errorf("invalid --quint-dir %q: must be '.' or a repository-relative path", opts.QuintDir)
			}
			cfg.QuintDir = cleanDir
		}
		if len(opts.QuintInvariants) > 0 {
			var invs []string
			for _, rawInv := range opts.QuintInvariants {
				if strings.ContainsRune(rawInv, 0) {
					return nil, errors.New("invalid --quint-invariants: contains NUL byte")
				}
				inv := strings.TrimSpace(rawInv)
				if inv == "" {
					return nil, errors.New("invalid --quint-invariants: must not contain empty invariant names")
				}
				if strings.IndexFunc(inv, unicode.IsSpace) >= 0 {
					return nil, fmt.Errorf("invalid --quint-invariants: invariant name %q must not contain whitespace", rawInv)
				}
				invs = append(invs, inv)
			}
			cfg.QuintInvariants = sortedUniqueStrings(invs)
		}
		cfg.QuintMaxSteps = opts.QuintMaxSteps
		if opts.QuintInductiveInvariant != "" {
			ind := strings.TrimSpace(opts.QuintInductiveInvariant)
			if strings.IndexFunc(ind, unicode.IsSpace) >= 0 {
				return nil, fmt.Errorf("invalid --quint-inductive-invariant %q: must not contain whitespace", opts.QuintInductiveInvariant)
			}
			cfg.QuintInductiveInvariant = ind
		}
	}

	if opts.VerusDir != "" {
		trimmed := strings.TrimSpace(opts.VerusDir)
		if trimmed == "." {
			cfg.VerusDir = "."
		} else {
			cleanDir, ok := cleanCommittedRepoRelPath(trimmed)
			if !ok {
				return nil, fmt.Errorf("invalid --verus-dir %q: must be '.' or a repository-relative path", opts.VerusDir)
			}
			cfg.VerusDir = cleanDir
		}
		if len(opts.VerusEntries) > 0 {
			var entries []string
			for _, rawEntry := range opts.VerusEntries {
				if strings.ContainsRune(rawEntry, 0) {
					return nil, errors.New("invalid --verus-entries: contains NUL byte")
				}
				cleanEntry, ok := cleanCommittedRepoRelPath(strings.TrimSpace(rawEntry))
				if !ok || !strings.HasSuffix(cleanEntry, ".rs") {
					return nil, fmt.Errorf("invalid --verus-entries item %q: must be a .rs path relative to --verus-dir", rawEntry)
				}
				entries = append(entries, cleanEntry)
			}
			cfg.VerusEntries = sortedUniqueStrings(entries)
		}
	}

	if opts.KaniDir != "" {
		trimmed := strings.TrimSpace(opts.KaniDir)
		if trimmed == "." {
			cfg.KaniDir = "."
		} else {
			cleanDir, ok := cleanCommittedRepoRelPath(trimmed)
			if !ok {
				return nil, fmt.Errorf("invalid --kani-dir %q: must be '.' or a repository-relative path", opts.KaniDir)
			}
			cfg.KaniDir = cleanDir
		}
		if len(opts.KaniHarnesses) > 0 {
			var harnesses []string
			for _, rawH := range opts.KaniHarnesses {
				if strings.ContainsRune(rawH, 0) {
					return nil, errors.New("invalid --kani-harnesses: contains NUL byte")
				}
				h := strings.TrimSpace(rawH)
				if h == "" || strings.HasPrefix(h, "-") || strings.IndexFunc(h, unicode.IsSpace) >= 0 {
					return nil, fmt.Errorf("invalid --kani-harnesses item %q: must be a non-empty, whitespace-free harness name not starting with '-'", rawH)
				}
				harnesses = append(harnesses, h)
			}
			cfg.KaniHarnesses = sortedUniqueStrings(harnesses)
		}
	}

	if opts.SSHDSemanticDiff {
		cfg.SSHDSemanticDiff = true
		cfg.SSHDMatchContext = strings.TrimSpace(opts.SSHDMatchContext)
		cfg.SSHDStrictAlgSubset = opts.SSHDStrictAlgSubset
	}

	if opts.TofuPlanPath != "" {
		cleanPlan, planRelOK := cleanCommittedRepoRelPath(opts.TofuPlanPath)
		baseSet := opts.TofuBasePlanPath != ""
		cleanBase, baseRelOK := cleanCommittedRepoRelPath(opts.TofuBasePlanPath)
		if planRelOK && (!baseSet || baseRelOK) {
			cfg.TofuPlanPath = cleanPlan
			if baseSet {
				cfg.TofuBasePlanPath = cleanBase
			}
			cfg.TofuExternal = false
		} else {
			extPlan, planErr := resolveExternalProofPath(opts.TofuPlanPath)
			if planErr != nil {
				return nil, planErr
			}
			cfg.TofuPlanPath = extPlan
			if baseSet {
				extBase, baseErr := resolveExternalProofPath(opts.TofuBasePlanPath)
				if baseErr != nil {
					return nil, baseErr
				}
				cfg.TofuBasePlanPath = extBase
			}
			cfg.TofuExternal = true
		}
		obID := strings.TrimSpace(opts.TofuObligationID)
		if !receipt.IsValidTofuObligationID(obID) {
			return nil, fmt.Errorf("invalid --tofu-obligation-id %q: must be \"tofu.effective_plan.non_regression\" or use prefix \"tofu.\" with a non-empty suffix", opts.TofuObligationID)
		}
		cfg.TofuObligationID = obID
	}

	if opts.PolicyDiffPath != "" {
		trimmed := strings.TrimSpace(opts.PolicyDiffPath)
		if trimmed == "." {
			cfg.PolicyDiffPath = "."
		} else {
			cleanPath, ok := cleanCommittedRepoRelPath(trimmed)
			if !ok {
				return nil, fmt.Errorf("invalid --policy-diff-path %q: must be '.' or a repository-relative path", opts.PolicyDiffPath)
			}
			cfg.PolicyDiffPath = cleanPath
		}
		if opts.PolicyDiffFormat != "" {
			normFmt := strings.ToLower(strings.TrimSpace(opts.PolicyDiffFormat))
			switch normFmt {
			case "auto", "cedar", "rego":
				cfg.PolicyDiffFormat = normFmt
			default:
				return nil, fmt.Errorf("invalid --policy-diff-format %q (valid: auto, cedar, rego)", opts.PolicyDiffFormat)
			}
		}
		obID := strings.TrimSpace(opts.PolicyDiffObligationID)
		if !receipt.IsValidPolicyDiffObligationID(obID) {
			return nil, fmt.Errorf("invalid --policy-diff-obligation-id %q: must be \"policydiff.containment\" or use prefix \"policydiff.\" or \"policy-diff:\" with a non-empty suffix", opts.PolicyDiffObligationID)
		}
		cfg.PolicyDiffObligationID = obID
	}

	return cfg, nil
}

func extractSSHDSemanticDiffConfigs(checks []CheckResult) []string {
	const prefix = "sshd-semantic-diff:"
	var configs []string
	for _, chk := range checks {
		if strings.HasPrefix(chk.Name, prefix) {
			rel := strings.TrimPrefix(chk.Name, prefix)
			if rel != "" {
				configs = append(configs, rel)
			}
		}
	}
	return sortedUniqueStrings(configs)
}

func extractTofuBinaryExec(checks []CheckResult) bool {
	for _, chk := range checks {
		if chk.Name == "tofu-diff" && chk.EvidenceMethod == model.MethodWorkingDirCommand {
			return true
		}
	}
	return false
}
