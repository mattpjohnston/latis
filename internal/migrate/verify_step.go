package migrate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
)

// VerifyStepSchemaVersion identifies the versioned JSON contract of latis verify-step.
const VerifyStepSchemaVersion = "latis-verify-step/v1"

// VerifyStepOptions configures standalone verification of an independently authored change.
type VerifyStepOptions struct {
	RepoRoot        string
	Policy          policy.Policy
	PlanPath        string
	StepID          string
	BaseRef         string
	HeadRef         string
	Targets         []string
	Rules           []model.RuleID
	NoExec          bool
	Challenger      string
	ChallengerCmd   string
	ChallengerModel string
	AgentTimeout    time.Duration

	// Optional dependency hooks for hermetic testing. Nil uses standard OS defaults.
	ChallengerRunner AgentRunner
	LookPath         func(file string) (string, error)
	Getenv           func(key string) string
}

// VerifyStepReport is the structured result emitted by RunVerifyStep and latis verify-step.
type VerifyStepReport struct {
	SchemaVersion string              `json:"schema_version"`
	Verdict       model.VerifyVerdict `json:"verdict"`
	ExecutionMode string              `json:"execution_mode"`
	Policy        string              `json:"policy"`
	Pack          model.PackID        `json:"pack"`
	Repo          string              `json:"repo"`
	BaseRef       string              `json:"base_ref"`
	HeadRef       string              `json:"head_ref"`
	BaseSHA       string              `json:"base_sha"`
	HeadCommitSHA string              `json:"head_commit_sha"`
	HeadTreeSHA   string              `json:"head_tree_sha"`
	StepID        string              `json:"step_id,omitempty"`
	ChangedFiles  []string            `json:"changed_files"`
	Checks        []CheckResult       `json:"checks"`
	Challenger    *ChallengerResult   `json:"challenger,omitempty"`
	ElapsedMS     float64             `json:"elapsed_ms"`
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
	if opts.PlanPath != "" || opts.StepID != "" {
		migOpts := Options{
			RepoRoot:   opts.RepoRoot,
			Policy:     opts.Policy,
			BaseBranch: baseRef,
			PlanPath:   opts.PlanPath,
		}
		if migOpts.BaseBranch == "" {
			migOpts.BaseBranch = "main"
		}
		remPlan, _, planErr := loadOrBuildPlan(ctx, migOpts)
		if planErr != nil {
			return nil, planErr
		}
		if opts.PlanPath != "" {
			resolvedPack, packErr := reconcilePolicyPackWithPlan(opts.Policy.Pack, remPlan)
			if packErr != nil {
				return nil, packErr
			}
			opts.Policy.Pack = resolvedPack
		}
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
			return nil, fmt.Errorf("--plan %s contains %d steps; pass --step <id>", opts.PlanPath, len(remPlan.Steps))
		}
		if baseRef == "" && strings.TrimSpace(step.BaseBranch) != "" {
			baseRef = step.BaseBranch
		}
		if baseRef == "" && strings.TrimSpace(remPlan.BaseBranch) != "" {
			baseRef = remPlan.BaseBranch
		}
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

	baseSHA, err := gitRevParse(ctx, opts.RepoRoot, baseRef)
	if err != nil {
		return nil, fmt.Errorf("resolve base ref %q: %w", baseRef, err)
	}
	headCommitSHA, err := gitRevParse(ctx, opts.RepoRoot, headRef)
	if err != nil {
		return nil, fmt.Errorf("resolve head ref %q: %w", headRef, err)
	}
	headTreeSHA, err := gitRevParse(ctx, opts.RepoRoot, headCommitSHA+"^{tree}")
	if err != nil {
		return nil, fmt.Errorf("resolve head tree for %q: %w", headRef, err)
	}

	if !hasStep {
		step = plan.Step{
			ID:         "verify-step",
			BaseBranch: baseRef,
			Rules:      opts.Rules,
			Files:      normalizeTargets(opts.Targets),
		}
		if len(step.Files) == 0 {
			changes, diffErr := gitDiffNameStatus(ctx, opts.RepoRoot, baseSHA, headCommitSHA)
			if diffErr != nil {
				return nil, diffErr
			}
			for _, ch := range changes {
				if !strings.HasPrefix(ch.Status, "D") {
					step.Files = append(step.Files, filepath.ToSlash(ch.Path))
				}
			}
		}
	} else if len(opts.Targets) > 0 {
		step.Files = normalizeTargets(opts.Targets)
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
			step.Scope = plan.ScopeRepoHardening
		default:
			step.Scope = plan.ScopeRepoRuntime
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
		wtDir := filepath.Join(wtParent, "checkout")
		defer func() {
			gitRemoveWorktree(context.Background(), opts.RepoRoot, wtDir)
			_ = os.RemoveAll(wtParent)
		}()
		if _, wtErr := runGit(ctx, opts.RepoRoot, "worktree", "add", "--detach", wtDir, headCommitSHA); wtErr != nil {
			return nil, fmt.Errorf("checkout detached verify worktree at %s: %w", gitutil.ShortSHA(headCommitSHA), wtErr)
		}
		verifyDir = wtDir
	}

	checks, changed, allPassed := verifyStepAtCommitWithMode(ctx, verifyDir, step, opts.Policy, baseSHA, headCommitSHA, headTreeSHA, opts.NoExec)

	var chalRes *ChallengerResult
	if !opts.NoExec && allPassed && challengerRunner != nil {
		migOpts := Options{
			RepoRoot:        opts.RepoRoot,
			Policy:          opts.Policy,
			ChallengerModel: opts.ChallengerModel,
			AgentTimeout:    opts.AgentTimeout,
		}
		cr, chalCheck := runChallengerAtCommit(ctx, migOpts, challengerRunner, step, 1, baseSHA, headCommitSHA, checks)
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

	return &VerifyStepReport{
		SchemaVersion: VerifyStepSchemaVersion,
		Verdict:       computeVerifyVerdict(checks),
		ExecutionMode: mode,
		Policy:        string(opts.Policy.Profile),
		Pack:          opts.Policy.EffectivePack(),
		Repo:          opts.RepoRoot,
		BaseRef:       baseRef,
		HeadRef:       headRef,
		BaseSHA:       baseSHA,
		HeadCommitSHA: headCommitSHA,
		HeadTreeSHA:   headTreeSHA,
		StepID:        step.ID,
		ChangedFiles:  changed,
		Checks:        checks,
		Challenger:    chalRes,
		ElapsedMS:     elapsedMS(start),
	}, nil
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
	var b strings.Builder
	fmt.Fprintf(&b, "# Latis Step Verification (%s)\n\n", r.Verdict)
	fmt.Fprintf(&b, "- Schema: `%s`\n", r.SchemaVersion)
	fmt.Fprintf(&b, "- Execution mode: `%s`\n", r.ExecutionMode)
	fmt.Fprintf(&b, "- Policy / Pack: `%s` / `%s`\n", r.Policy, r.Pack)
	fmt.Fprintf(&b, "- Range: `%s` (`%s`) .. `%s` (`%s`, tree `%s`)\n",
		r.BaseRef, gitutil.ShortSHA(r.BaseSHA), r.HeadRef, gitutil.ShortSHA(r.HeadCommitSHA), gitutil.ShortSHA(r.HeadTreeSHA))
	if r.StepID != "" {
		fmt.Fprintf(&b, "- Step: `%s`\n", r.StepID)
	}
	fmt.Fprintf(&b, "- Changed files: %d\n\n", len(r.ChangedFiles))
	b.WriteString("| Check | Outcome | Code | Method | Detail |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, chk := range r.Checks {
		code := string(chk.FailureCode)
		if code == "" {
			code = string(chk.ReasonCode)
		}
		detail := compactEvidenceLine(chk.Error, 160)
		if detail == "" {
			detail = compactEvidenceLine(chk.Output, 160)
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | `%s` | %s |\n",
			chk.Name, chk.Outcome, code, chk.EvidenceMethod, detail)
	}
	return b.String()
}
