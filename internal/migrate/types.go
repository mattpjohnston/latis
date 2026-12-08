// Package migrate executes bounded, adversarially verified post-quantum remediation waves.
package migrate

import (
	"context"
	"fmt"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
)

// DefaultMaxRetries is the default retry budget per wave step before plateau escalation.
const DefaultMaxRetries = 2

// StepStatus captures the deterministic outcome of one remediation step.
type StepStatus string

// Supported StepStatus values.
const (
	StatusVerified StepStatus = "verified"
	StatusDryRun   StepStatus = "dry_run"
	StatusPlateau  StepStatus = "plateau"
	StatusFailed   StepStatus = "failed"
	StatusSkipped  StepStatus = "skipped"
)

// AgentRequest carries the factual-tier step brief and execution bounds to an AgentRunner.
type AgentRequest struct {
	RepoRoot string
	Step     plan.Step
	Attempt  int
	Prompt   string
	Model    string
}

// AgentResponse captures the output text returned by an AgentRunner attempt.
type AgentResponse struct {
	Output string
}

// AgentRunner executes one bounded remediation attempt inside a repository checkout.
type AgentRunner interface {
	Name() string
	Run(ctx context.Context, req AgentRequest) (AgentResponse, error)
}

// Options configures a latis migrate run.
type Options struct {
	RepoRoot    string
	Policy      policy.Policy
	BaseBranch  string
	PlanPath    string
	Wave        int
	StepID      string
	Targets     []string
	DryRun      bool
	MaxRetries  int
	OpenPRs     bool
	InstallGate bool
	Agent       string
	AgentCmd    string
	Model       string
	PromptFile  string

	// Optional dependency hooks for hermetic testing. Nil uses standard OS defaults.
	Runner   AgentRunner
	LookPath func(file string) (string, error)
	Getenv   func(key string) string
}

// CheckResult records one deterministic verification gate result for an attempt.
type CheckResult struct {
	Name      string          `json:"name"`
	Command   string          `json:"command,omitempty"`
	Passed    bool            `json:"passed"`
	Findings  []model.Finding `json:"findings,omitempty"`
	Output    string          `json:"output,omitempty"`
	Error     string          `json:"error,omitempty"`
	rawOutput string
}

// AttemptTrace preserves the full factual evidence trace of a single remediation attempt.
type AttemptTrace struct {
	Attempt            int           `json:"attempt"`
	AgentOutput        string        `json:"agent_output,omitempty"`
	AgentError         string        `json:"agent_error,omitempty"`
	ChangedFiles       []string      `json:"changed_files,omitempty"`
	Checks             []CheckResult `json:"checks"`
	FailureFingerprint string        `json:"failure_fingerprint,omitempty"`
	FailureSummary     string        `json:"failure_summary,omitempty"`
	Passed             bool          `json:"passed"`
}

// StepReport captures the deterministic outcome and evidence trace for one plan step.
type StepReport struct {
	ID              string         `json:"id"`
	Wave            int            `json:"wave"`
	Scope           plan.Scope     `json:"scope"`
	Title           string         `json:"title"`
	Branch          string         `json:"branch,omitempty"`
	BaseBranch      string         `json:"base_branch,omitempty"`
	DependsOn       []string       `json:"depends_on"`
	Files           []string       `json:"files"`
	VerifyCmds      []string       `json:"verify_cmds,omitempty"`
	Status          StepStatus     `json:"status"`
	Verified        bool           `json:"verified"`
	Plateaued       bool           `json:"plateaued,omitempty"`
	PlateauReason   string         `json:"plateau_reason,omitempty"`
	SkipReason      string         `json:"skip_reason,omitempty"`
	CommitSHA       string         `json:"commit_sha,omitempty"`
	VerifiedTreeSHA string         `json:"verified_tree_sha,omitempty"`
	PRURL           string         `json:"pr_url,omitempty"`
	PromptPreview   string         `json:"prompt_preview,omitempty"`
	Attempts        []AttemptTrace `json:"attempts,omitempty"`
}

// ReportSummary aggregates step counts across a migration run.
type ReportSummary struct {
	Total     int `json:"total"`
	Verified  int `json:"verified"`
	DryRun    int `json:"dry_run"`
	Plateau   int `json:"plateau"`
	Failed    int `json:"failed"`
	Skipped   int `json:"skipped"`
	PRsOpened int `json:"prs_opened"`
}

// Report is the structured JSON output of latis migrate.
type Report struct {
	Repo              string        `json:"repo"`
	Policy            string        `json:"policy"`
	BaseBranch        string        `json:"base_branch"`
	Runner            string        `json:"runner"`
	DryRun            bool          `json:"dry_run"`
	MaxRetries        int           `json:"max_retries"`
	InstallGateBranch string        `json:"install_gate_branch,omitempty"`
	InstallGateFiles  []string      `json:"install_gate_files,omitempty"`
	InstallGatePRURL  string        `json:"install_gate_pr_url,omitempty"`
	Steps             []StepReport  `json:"steps"`
	Summary           ReportSummary `json:"summary"`
	ElapsedMS         float64       `json:"elapsed_ms"`
}

// HasFailures reports whether any step failed, hit a plateau stop, or skipped a repository step.
func (r *Report) HasFailures() bool {
	if r == nil {
		return false
	}
	if r.Summary.Failed > 0 || r.Summary.Plateau > 0 {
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
	fmt.Fprintf(&b, "# Latis PQC Migration Report (%s)\n\n", mode)
	fmt.Fprintf(&b, "- Repository: `%s`\n", r.Repo)
	fmt.Fprintf(&b, "- Policy: `%s`\n", r.Policy)
	fmt.Fprintf(&b, "- Base branch: `%s`\n", r.BaseBranch)
	fmt.Fprintf(&b, "- Runner: `%s`\n", r.Runner)
	fmt.Fprintf(&b, "- Max retries: %d\n", r.MaxRetries)
	fmt.Fprintf(&b, "- Steps: %d total (%d verified, %d dry-run, %d plateau, %d failed, %d skipped)\n",
		r.Summary.Total, r.Summary.Verified, r.Summary.DryRun, r.Summary.Plateau, r.Summary.Failed, r.Summary.Skipped)
	if len(r.InstallGateFiles) > 0 {
		fmt.Fprintf(&b, "- Gate installed on `%s`: %s\n", r.InstallGateBranch, strings.Join(r.InstallGateFiles, ", "))
	}
	b.WriteString("\n")

	if len(r.Steps) == 0 {
		b.WriteString("No migration steps matched the selected filters.\n")
		return b.String()
	}

	b.WriteString("| Wave | Step | Branch / Base | Status | Attempts | Details |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	for _, s := range r.Steps {
		branchCol := "live rollout"
		if s.Branch != "" {
			branchCol = fmt.Sprintf("`%s` on `%s`", s.Branch, s.BaseBranch)
		}
		detail := s.SkipReason
		if detail == "" {
			detail = s.PlateauReason
		}
		if detail == "" && s.PRURL != "" {
			detail = s.PRURL
		}
		if detail == "" && s.CommitSHA != "" {
			shortSHA := s.CommitSHA
			if len(shortSHA) > 10 {
				shortSHA = shortSHA[:10]
			}
			detail = "commit `" + shortSHA + "`"
		}
		if detail == "" && s.Status == StatusDryRun {
			detail = fmt.Sprintf("%d target file(s)", len(s.Files))
		}
		fmt.Fprintf(&b, "| %d | `%s` | %s | `%s` | %d | %s |\n",
			s.Wave, s.ID, branchCol, s.Status, len(s.Attempts), detail)
	}
	return b.String()
}
