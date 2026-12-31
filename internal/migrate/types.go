// Package migrate executes bounded, adversarially verified post-quantum remediation waves.
package migrate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/agentpolicy"
	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/receipt"
)

// DefaultMaxRetries is the default retry budget per wave step before plateau escalation.
const DefaultMaxRetries = 2

// DefaultAgentTimeout is the default per-attempt timeout for each agent invocation.
const DefaultAgentTimeout = 5 * time.Minute

// StepStatus captures the deterministic outcome of one remediation step.
type StepStatus string

// Supported StepStatus values.
const (
	StatusVerified        StepStatus = "verified"
	StatusDryRun          StepStatus = "dry_run"
	StatusPlateau         StepStatus = "plateau"
	StatusFailed          StepStatus = "failed"
	StatusSkipped         StepStatus = "skipped"
	StatusAwaitingRollout StepStatus = "awaiting_rollout"
	StatusRuntimeVerified StepStatus = "runtime_verified"
)

// IsValid reports whether s is a defined StepStatus value.
func (s StepStatus) IsValid() bool {
	switch s {
	case StatusVerified, StatusDryRun, StatusPlateau, StatusFailed, StatusSkipped, StatusAwaitingRollout, StatusRuntimeVerified:
		return true
	default:
		return false
	}
}

// ChallengerVerdict captures the structured decision from a fresh-context adversarial challenger.
type ChallengerVerdict string

// Supported ChallengerVerdict values.
const (
	VerdictConfirmed    ChallengerVerdict = "confirmed"
	VerdictRejected     ChallengerVerdict = "rejected"
	VerdictInconclusive ChallengerVerdict = "inconclusive"
)

// ChallengerFinding records one concrete issue raised by the adversarial challenger.
type ChallengerFinding struct {
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Issue    string `json:"issue"`
	Evidence string `json:"evidence,omitempty"`
}

// ChallengerResult preserves the verdict and evidence from a fresh-context challenger review.
type ChallengerResult struct {
	Runner    string              `json:"runner,omitempty"`
	Model     string              `json:"model,omitempty"`
	Verdict   ChallengerVerdict   `json:"verdict"`
	Summary   string              `json:"summary,omitempty"`
	Issues    []ChallengerFinding `json:"issues,omitempty"`
	RawOutput string              `json:"raw_output,omitempty"`
	Error     string              `json:"error,omitempty"`
}

// AgentRequest carries the factual-tier step brief and execution bounds to an AgentRunner.
type AgentRequest struct {
	RepoRoot                string
	Step                    plan.Step
	Attempt                 int
	Prompt                  string
	Model                   string
	BaseAgentPolicyResolved bool
	BaseAgentPolicyPresent  bool
	BaseAgentPolicy         *agentpolicy.Policy
	BaseAgentPolicyErr      error
}

// AgentResponse captures the output text returned by an AgentRunner attempt.
type AgentResponse struct {
	Output          string
	Stdout          string
	StdoutSeparated bool
	Truncated       bool
	Model           string
	AgentActions    *agentpolicy.ActionSummary
}

// AgentRunner executes one bounded remediation attempt inside a repository checkout.
type AgentRunner interface {
	Name() string
	Run(ctx context.Context, req AgentRequest) (AgentResponse, error)
}

// ExistingPR identifies a previously tracked open pull request whose branch can be updated in place
// using compare-and-swap --force-with-lease when origin still matches ExpectedRemoteSHA.
// gh pr create is still attempted so merged or closed PRs open a new PR; PRURL is reused only
// when gh reports that an open PR for the branch already exists.
type ExistingPR struct {
	PRURL             string
	ExpectedRemoteSHA string
}

// PendingPRInfo describes a verified branch about to invoke `gh pr create`, enabling callers
// such as `latis fleet` to durably persist a pending PR reservation before external side effects.
type PendingPRInfo struct {
	StepID          string
	Wave            int
	Branch          string
	BaseBranch      string
	CommitSHA       string
	PushedCommitSHA string
	VerifiedTreeSHA string
	OriginRemoteURL string
}

// Options configures a latis migrate run.
type Options struct {
	RepoRoot               string
	Policy                 policy.Policy
	BaseBranch             string
	PlanPath               string
	LoadedPlan             *plan.Plan // optional pre-decoded plan; avoids re-reading PlanPath (e.g. /dev/stdin)
	Wave                   int
	StepID                 string
	Targets                []string
	DryRun                 bool
	Resume                 bool // verify an existing step branch ahead of its base; skip the agent if it passes
	MaxRetries             int
	AgentTimeout           time.Duration
	OpenPRs                bool
	ExistingOpenPRs        map[string]ExistingPR
	BeforePRCreate         func(ctx context.Context, info PendingPRInfo) error
	InstallGate            bool
	InstallGateOnly        bool
	GateReleaseVersion     string
	Agent                  string
	AgentCmd               string
	Model                  string
	Challenger             string
	ChallengerCmd          string
	ChallengerModel        string
	PromptFile             string
	ReportPath             string
	ReceiptDir             string
	LatisVersion           string
	RequiredManifestPath   string
	RequireRuntimeVerified bool
	Progress               io.Writer
	EventWriter            io.Writer
	Emitter                *EventEmitter
	EventRepo              string // optional canonical repo identity emitted in NDJSON events (defaults to RepoRoot)
	RunID                  string
	Nested                 bool

	// Optional dependency hooks for hermetic testing. Nil uses standard OS defaults.
	Runner           AgentRunner
	ChallengerRunner AgentRunner
	LookPath         func(file string) (string, error)
	Getenv           func(key string) string
}

// CheckResult records one deterministic verification gate result for an attempt.
type CheckResult struct {
	Name             string                `json:"name"`
	Command          string                `json:"command,omitempty"`
	Passed           bool                  `json:"passed"`
	Outcome          model.CheckOutcome    `json:"outcome,omitempty"`
	FailureCode      model.FailureCode     `json:"failure_code,omitempty"`
	ReasonCode       model.ReasonCode      `json:"reason_code,omitempty"`
	EvidenceMethod   model.EvidenceMethod  `json:"evidence_method,omitempty"`
	Enforcement      string                `json:"enforcement,omitempty"`
	Counterexample   *model.Counterexample `json:"counterexample,omitempty"`
	Findings         []model.Finding       `json:"findings,omitempty"`
	Output           string                `json:"output,omitempty"`
	Error            string                `json:"error,omitempty"`
	rawOutput        string
	basePolicyDigest string
	headPolicyDigest string
	obligation       *receipt.ObligationEntry
	modelChanges     json.RawMessage
}

// AttemptTrace preserves the full factual evidence trace of a single remediation attempt.
type AttemptTrace struct {
	Attempt            int                        `json:"attempt"`
	AgentOutput        string                     `json:"agent_output,omitempty"`
	AgentError         string                     `json:"agent_error,omitempty"`
	ChangedFiles       []string                   `json:"changed_files,omitempty"`
	Checks             []CheckResult              `json:"checks"`
	Challenger         *ChallengerResult          `json:"challenger,omitempty"`
	AgentActions       *agentpolicy.ActionSummary `json:"agent_actions,omitempty"`
	FailureFingerprint string                     `json:"failure_fingerprint,omitempty"`
	FailureSummary     string                     `json:"failure_summary,omitempty"`
	Passed             bool                       `json:"passed"`
}

// StepReport captures the deterministic outcome and evidence trace for one plan step.
type StepReport struct {
	ID                    string         `json:"id"`
	Wave                  int            `json:"wave"`
	Scope                 plan.Scope     `json:"scope"`
	Title                 string         `json:"title"`
	Branch                string         `json:"branch,omitempty"`
	BaseBranch            string         `json:"base_branch,omitempty"`
	DependsOn             []string       `json:"depends_on"`
	Files                 []string       `json:"files"`
	VerifyCmds            []string       `json:"verify_cmds,omitempty"`
	Status                StepStatus     `json:"status"`
	Verified              bool           `json:"verified"`
	Resumed               bool           `json:"resumed,omitempty"`
	Plateaued             bool           `json:"plateaued,omitempty"`
	PlateauReason         string         `json:"plateau_reason,omitempty"`
	SkipReason            string         `json:"skip_reason,omitempty"`
	ObservedAt            string         `json:"observed_at,omitempty"`
	ObservationAgeSeconds *int64         `json:"observation_age_seconds,omitempty"`
	ObservationStale      bool           `json:"observation_stale,omitempty"`
	CommitSHA             string         `json:"commit_sha,omitempty"`
	PushedCommitSHA       string         `json:"pushed_commit_sha,omitempty"`
	VerifiedTreeSHA       string         `json:"verified_tree_sha,omitempty"`
	PRURL                 string         `json:"pr_url,omitempty"`
	PRReused              bool           `json:"pr_reused,omitempty"`
	PromptPreview         string         `json:"prompt_preview,omitempty"`
	Attempts              []AttemptTrace `json:"attempts,omitempty"`
}

// ReportSummary aggregates step counts across a migration run.
type ReportSummary struct {
	Total           int `json:"total"`
	Verified        int `json:"verified"`
	DryRun          int `json:"dry_run"`
	Plateau         int `json:"plateau"`
	Failed          int `json:"failed"`
	Skipped         int `json:"skipped"`
	AwaitingRollout int `json:"awaiting_rollout"`
	RuntimeVerified int `json:"runtime_verified"`
	PRsOpened       int `json:"prs_opened"`
}

// Report is the structured JSON output of latis migrate.
type Report struct {
	Repo                   string        `json:"repo"`
	Policy                 string        `json:"policy"`
	Pack                   model.PackID  `json:"pack,omitempty"`
	BaseBranch             string        `json:"base_branch"`
	Runner                 string        `json:"runner"`
	Challenger             string        `json:"challenger,omitempty"`
	PolicyEnforcement      string        `json:"policy_enforcement,omitempty"`
	DryRun                 bool          `json:"dry_run"`
	RequireRuntimeVerified bool          `json:"require_runtime_verified,omitempty"`
	MaxRetries             int           `json:"max_retries"`
	InstallGateBranch      string        `json:"install_gate_branch,omitempty"`
	InstallGateCommitSHA   string        `json:"install_gate_commit_sha,omitempty"`
	InstallGatePushedSHA   string        `json:"install_gate_pushed_sha,omitempty"`
	InstallGateFiles       []string      `json:"install_gate_files,omitempty"`
	InstallGatePRURL       string        `json:"install_gate_pr_url,omitempty"`
	InstallGatePRReused    bool          `json:"install_gate_pr_reused,omitempty"`
	Steps                  []StepReport  `json:"steps"`
	Summary                ReportSummary `json:"summary"`
	ElapsedMS              float64       `json:"elapsed_ms"`
}

// HasPendingRollout reports whether any live-infrastructure step is awaiting runtime verification.
func (r *Report) HasPendingRollout() bool {
	if r == nil {
		return false
	}
	if r.Summary.AwaitingRollout > 0 {
		return true
	}
	for _, s := range r.Steps {
		if s.Status == StatusAwaitingRollout {
			return true
		}
		if !r.DryRun && s.Scope == plan.ScopeLiveInfra && (s.Status != StatusRuntimeVerified || s.ObservationStale) {
			return true
		}
	}
	return false
}

// HasFailures reports whether any step failed, hit a plateau stop, skipped a repository step,
// or left live-infra rollout steps unverified when RequireRuntimeVerified is enabled.
func (r *Report) HasFailures() bool {
	if r == nil {
		return false
	}
	if r.Summary.Failed > 0 || r.Summary.Plateau > 0 {
		return true
	}
	if r.RequireRuntimeVerified && r.HasPendingRollout() {
		return true
	}
	for _, s := range r.Steps {
		if s.Status == StatusSkipped && s.Scope != plan.ScopeLiveInfra {
			return true
		}
	}
	return false
}

// RenderMarkdown formats a migration Report for human-readable CLI output.
func RenderMarkdown(r *Report) string {
	var b strings.Builder
	mode := "execute"
	if r.DryRun {
		mode = "dry-run"
	}
	title := "Latis PQC Migration Report"
	switch r.Pack {
	case model.PackHardening:
		title = "Latis Security Hardening Migration Report"
	case model.PackSupplyChain:
		title = "Latis Supply Chain Migration Report"
	case model.PackAgentSec:
		title = "Latis Agent Security Migration Report"
	case model.PackAll:
		title = "Latis PQC & Hardening Migration Report"
	default:
	}
	fmt.Fprintf(&b, "# %s (%s)\n\n", title, mode)
	rolloutSummary := ""
	if r.Summary.AwaitingRollout > 0 || r.Summary.RuntimeVerified > 0 {
		rolloutSummary = fmt.Sprintf(", %d awaiting rollout, %d runtime-verified", r.Summary.AwaitingRollout, r.Summary.RuntimeVerified)
	}
	fmt.Fprintf(&b, "Status: %d verified, %d failed, %d plateau, %d dry-run, %d skipped%s (%d total)\n\n",
		r.Summary.Verified, r.Summary.Failed, r.Summary.Plateau, r.Summary.DryRun, r.Summary.Skipped, rolloutSummary, r.Summary.Total)
	fmt.Fprintf(&b, "- Repository: %s\n", mdCodeSpan(r.Repo))
	fmt.Fprintf(&b, "- Policy: %s\n", mdCodeSpan(r.Policy))
	if isNonPQCAtomicPack(r.Pack) || r.Pack == model.PackAll {
		fmt.Fprintf(&b, "- Pack: %s\n", mdCodeSpan(string(r.Pack)))
	}
	fmt.Fprintf(&b, "- Base branch: %s\n", mdCodeSpan(r.BaseBranch))
	fmt.Fprintf(&b, "- Runner: %s\n", mdCodeSpan(r.Runner))
	if r.Challenger != "" {
		fmt.Fprintf(&b, "- Challenger: %s\n", mdCodeSpan(r.Challenger))
	}
	if r.PolicyEnforcement != "" {
		fmt.Fprintf(&b, "- Policy enforcement: %s\n", mdCodeSpan(r.PolicyEnforcement))
	}
	fmt.Fprintf(&b, "- Max retries: %d\n", r.MaxRetries)
	fmt.Fprintf(&b, "- Steps: %d total (%d verified, %d dry-run, %d plateau, %d failed, %d skipped%s)\n",
		r.Summary.Total, r.Summary.Verified, r.Summary.DryRun, r.Summary.Plateau, r.Summary.Failed, r.Summary.Skipped, rolloutSummary)
	if len(r.InstallGateFiles) > 0 {
		fmt.Fprintf(&b, "- Gate installed on %s: %s\n", mdCodeSpan(r.InstallGateBranch), strings.Join(wrapCodeSpans(r.InstallGateFiles), ", "))
	}
	b.WriteString("\n")

	if len(r.Steps) == 0 {
		b.WriteString("No migration steps matched the selected filters.\n")
		return b.String()
	}

	b.WriteString("| Wave | Step | Status | Attempts | Revision / PR |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, s := range r.Steps {
		ref := "-"
		switch {
		case s.PRURL != "":
			ref = strings.ReplaceAll(normalizeMDLine(s.PRURL), "|", "\\|")
		case s.CommitSHA != "":
			ref = mdTableCodeSpan(gitutil.ShortSHA(s.CommitSHA))
		}
		fmt.Fprintf(&b, "| %d | %s | %s | %d | %s |\n",
			s.Wave, mdTableCodeSpan(s.ID), mdTableCodeSpan(string(s.Status)), len(s.Attempts), ref)
	}

	b.WriteString("\n## Step Details\n")
	for _, s := range r.Steps {
		fmt.Fprintf(&b, "\n### %s (%s)\n", mdCodeSpan(s.ID), mdCodeSpan(string(s.Status)))
		if s.Branch != "" {
			fmt.Fprintf(&b, "- Branch: %s (base: %s)\n", mdCodeSpan(s.Branch), mdCodeSpan(s.BaseBranch))
		} else if s.Scope == plan.ScopeLiveInfra {
			b.WriteString("- Rollout: live infrastructure\n")
		}
		if len(s.DependsOn) > 0 {
			fmt.Fprintf(&b, "- Depends on: %s\n", strings.Join(wrapCodeSpans(s.DependsOn), ", "))
		}
		if len(s.Files) > 0 {
			fmt.Fprintf(&b, "- Targets: %s\n", strings.Join(wrapCodeSpans(s.Files), ", "))
		}
		if s.CommitSHA != "" {
			fmt.Fprintf(&b, "- Commit: %s\n", mdCodeSpan(s.CommitSHA))
		}
		if s.Resumed {
			b.WriteString("- Resumed: existing branch verified; agent not invoked\n")
		}
		if s.VerifiedTreeSHA != "" {
			fmt.Fprintf(&b, "- Verified tree: %s\n", mdCodeSpan(s.VerifiedTreeSHA))
		}
		if s.PRURL != "" {
			fmt.Fprintf(&b, "- PR: %s\n", normalizeMDLine(s.PRURL))
		}
		if s.SkipReason != "" {
			fmt.Fprintf(&b, "- Skip reason: %s\n", normalizeMDLine(s.SkipReason))
		}
		if s.ObservedAt != "" {
			obsDetail := mdCodeSpan(s.ObservedAt)
			if s.ObservationAgeSeconds != nil {
				obsDetail += fmt.Sprintf(" (age %ds)", *s.ObservationAgeSeconds)
			}
			if s.ObservationStale {
				obsDetail += " [stale]"
			}
			fmt.Fprintf(&b, "- Observed at: %s\n", obsDetail)
		}
		if s.PlateauReason != "" {
			fmt.Fprintf(&b, "- Plateau: %s\n", normalizeMDLine(s.PlateauReason))
		}
	}

	var problemSteps []StepReport
	for _, s := range r.Steps {
		if s.Status == StatusFailed || s.Status == StatusPlateau {
			problemSteps = append(problemSteps, s)
		}
	}
	if len(problemSteps) > 0 {
		b.WriteString("\n## Failure & Plateau Evidence\n")
		for _, s := range problemSteps {
			fmt.Fprintf(&b, "\n### %s (%s)\n", mdCodeSpan(s.ID), mdCodeSpan(string(s.Status)))
			if s.PlateauReason != "" {
				fmt.Fprintf(&b, "- Plateau: %s\n", normalizeMDLine(s.PlateauReason))
			}
			for _, att := range s.Attempts {
				fpNote := ""
				if att.FailureFingerprint != "" {
					fpNote = fmt.Sprintf(" (fingerprint %s)", mdCodeSpan(att.FailureFingerprint))
				}
				fmt.Fprintf(&b, "- Attempt %d%s:\n", att.Attempt, fpNote)
				if att.AgentError != "" {
					fmt.Fprintf(&b, "  - agent error: %s\n", compactEvidenceLine(att.AgentError, 240))
				}
				wroteCheck := false
				for _, chk := range att.Checks {
					if chk.Passed {
						continue
					}
					wroteCheck = true
					detail := compactEvidenceLine(chk.Error, 240)
					if detail == "" {
						detail = compactEvidenceLine(chk.Output, 240)
					}
					if detail == "" {
						detail = "failed"
					}
					fmt.Fprintf(&b, "  - %s: %s\n", mdCodeSpan(chk.Name), detail)
					if chk.Command != "" {
						fmt.Fprintf(&b, "    - Command: %s\n", mdCodeSpan(compactEvidenceLine(chk.Command, 240)))
					}
					if tail := lastOutputLines(chk.Output, maxEvidenceOutputLines); len(tail) > 0 {
						b.WriteString("    - Output (last lines):\n")
						for _, line := range tail {
							fmt.Fprintf(&b, "      - %s\n", mdCodeSpan(line))
						}
					}
					limit := min(len(chk.Findings), 5)
					for i := range limit {
						f := chk.Findings[i]
						loc := formatFindingLocation(f.File, f.Line)
						if f.Fingerprint != "" {
							fmt.Fprintf(&b, "    - %s %s (%s): %s\n", mdCodeSpan("["+string(f.RuleID)+"]"), mdCodeSpan(loc), mdCodeSpan(string(f.Fingerprint)), compactEvidenceLine(f.Message, 180))
						} else {
							fmt.Fprintf(&b, "    - %s %s: %s\n", mdCodeSpan("["+string(f.RuleID)+"]"), mdCodeSpan(loc), compactEvidenceLine(f.Message, 180))
						}
						if f.Remediation != "" {
							fmt.Fprintf(&b, "      - Next: %s\n", compactEvidenceLine(f.Remediation, 180))
						}
					}
					if len(chk.Findings) > limit {
						fmt.Fprintf(&b, "    - ... and %d more finding(s)\n", len(chk.Findings)-limit)
					}
				}
				if !wroteCheck && att.FailureSummary != "" {
					fmt.Fprintf(&b, "  - summary: %s\n", compactEvidenceLine(att.FailureSummary, 240))
				}
			}
		}
	}
	return b.String()
}

const maxEvidenceOutputLines = 5

// lastOutputLines returns up to limit trailing non-blank lines, each sanitized and length-capped.
func lastOutputLines(output string, limit int) []string {
	var tail []string
	for line := range strings.Lines(output) {
		if clean := compactEvidenceLine(line, 200); clean != "" {
			tail = append(tail, clean)
		}
	}
	return tail[max(0, len(tail)-limit):]
}

func formatFindingLocation(file string, line int) string {
	if line > 0 {
		return fmt.Sprintf("%s:%d", file, line)
	}
	return file
}

func normalizeMDLine(s string) string {
	return model.SanitizeDisplayText(s)
}

func mdCodeSpan(s string) string {
	s = normalizeMDLine(s)
	maxRun := 0
	curRun := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			curRun++
			if curRun > maxRun {
				maxRun = curRun
			}
		} else {
			curRun = 0
		}
	}
	delim := strings.Repeat("`", maxRun+1)
	needsPad := strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") ||
		(strings.HasPrefix(s, " ") && strings.HasSuffix(s, " ") && strings.Trim(s, " ") != "")
	if needsPad {
		return delim + " " + s + " " + delim
	}
	return delim + s + delim
}

func mdTableCodeSpan(s string) string {
	return mdCodeSpan(strings.ReplaceAll(normalizeMDLine(s), "|", "\\|"))
}

func wrapCodeSpans(items []string) []string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = mdCodeSpan(s)
	}
	return out
}

func compactEvidenceLine(s string, maxLen int) string {
	collapsed := model.SanitizeDisplayText(strings.Join(strings.Fields(s), " "))
	runes := []rune(collapsed)
	if len(runes) <= maxLen {
		return collapsed
	}
	return string(runes[:maxLen]) + "..."
}
