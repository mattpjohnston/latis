// Package fleet orchestrates multi-repository scanning, endpoint discovery/probing,
// DuckDB estate CBOM rollup, budgeted wave remediation, resumable checkpoints, and
// centralized pull request tracking.
package fleet

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/probe"
	"github.com/mattpjohnston/latis/internal/rollup"
)

// DefaultStateDir is the default directory for resumable fleet checkpoints and artifacts.
const DefaultStateDir = ".latis-fleet"

const (
	// stateDirLockRelPath serializes brief atomic checkpoint read-merge-write transactions.
	stateDirLockRelPath = ".latis-fleet.lock"
	// stateDirRunLockRelPath serializes long-running fleet orchestrator runs without blocking lease commands.
	stateDirRunLockRelPath = ".latis-fleet.run.lock"
)

// CheckpointVersion is the canonical schema version for checkpoint.json.
const CheckpointVersion = "1"

// ManifestVersion is the canonical schema version for fleet manifest JSON files.
const ManifestVersion = "1"

// RepoStatus captures the lifecycle state of one repository in a fleet run.
type RepoStatus string

// Supported RepoStatus values.
const (
	RepoPending         RepoStatus = "pending"
	RepoCompleted       RepoStatus = "completed"
	RepoBudgetDeferred  RepoStatus = "budget_deferred"
	RepoPlateau         RepoStatus = "plateau"
	RepoFailed          RepoStatus = "failed"
	RepoAwaitingRollout RepoStatus = "awaiting_rollout"
	RepoRuntimeVerified RepoStatus = "runtime_verified"
)

// IsValid reports whether s is a defined RepoStatus value.
func (s RepoStatus) IsValid() bool {
	switch s {
	case RepoPending, RepoCompleted, RepoBudgetDeferred, RepoPlateau, RepoFailed, RepoAwaitingRollout, RepoRuntimeVerified:
		return true
	default:
		return false
	}
}

// PRStatus captures the lifecycle state of a centralized tracked remediation PR or branch.
type PRStatus string

// Supported PRStatus values.
const (
	PRStatusLocalBranch PRStatus = "local_branch"
	PRStatusOpened      PRStatus = "opened"
	PRStatusMerged      PRStatus = "merged"
	PRStatusClosed      PRStatus = "closed"
)

// IsValid reports whether s is a defined PRStatus value.
func (s PRStatus) IsValid() bool {
	switch s {
	case PRStatusLocalBranch, PRStatusOpened, PRStatusMerged, PRStatusClosed:
		return true
	default:
		return false
	}
}

// Manifest declares a multi-repository fleet for deterministic orchestration.
type Manifest struct {
	Version    string       `json:"version"`
	Name       string       `json:"name,omitempty"`
	Policy     string       `json:"policy,omitempty"`
	Pack       model.PackID `json:"pack,omitempty"`
	BaseBranch string       `json:"base_branch,omitempty"`
	Repos      []RepoTarget `json:"repos"`
}

// RepoTarget defines one repository managed inside a fleet manifest.
type RepoTarget struct {
	ID         string       `json:"id"`
	Path       string       `json:"path"`
	BaseBranch string       `json:"base_branch,omitempty"`
	Policy     string       `json:"policy,omitempty"`
	Pack       model.PackID `json:"pack,omitempty"`
	Priority   int          `json:"priority,omitempty"`
	Tags       []string     `json:"tags,omitempty"`
	Wave       int          `json:"wave,omitempty"`
	Targets    []string     `json:"targets,omitempty"`
}

// Budget bounds fleet-scale migration blast radius across repositories, waves, steps, and open PRs.
// Zero means unbounded for that dimension (except MaxWave where 0 means all waves 1..3).
type Budget struct {
	MaxWave    int `json:"max_wave,omitempty"`
	MaxRepos   int `json:"max_repos,omitempty"`
	MaxSteps   int `json:"max_steps,omitempty"`
	MaxOpenPRs int `json:"max_open_prs,omitempty"`
}

// Validate checks Budget bounds at the system boundary.
func (b Budget) Validate() error {
	if b.MaxWave < 0 || b.MaxWave > 3 {
		return fmt.Errorf("invalid --max-wave %d (valid: 0..3)", b.MaxWave)
	}
	if b.MaxRepos < 0 {
		return fmt.Errorf("invalid --max-repos %d (must be >= 0)", b.MaxRepos)
	}
	if b.MaxSteps < 0 {
		return fmt.Errorf("invalid --max-steps %d (must be >= 0)", b.MaxSteps)
	}
	if b.MaxOpenPRs < 0 {
		return fmt.Errorf("invalid --max-open-prs %d (must be >= 0)", b.MaxOpenPRs)
	}
	return nil
}

// BudgetUsage records actual budget consumption during a fleet run.
type BudgetUsage struct {
	ReposMigrated int `json:"repos_migrated"`
	StepsExecuted int `json:"steps_executed"`
	PRsOpened     int `json:"prs_opened"`
	ReposDeferred int `json:"repos_deferred"`
}

// ScanSummary records deterministic static scan metrics and artifact paths for one repository.
type ScanSummary struct {
	FilesScanned   int    `json:"files_scanned"`
	ActiveFindings int    `json:"active_findings"`
	ErrorFindings  int    `json:"error_findings"`
	AuditSkipped   int    `json:"audit_skipped,omitempty"`
	AssetsCount    int    `json:"assets_count"`
	CBOMPath       string `json:"cbom_path,omitempty"`
	CBOMSHA256     string `json:"cbom_sha256,omitempty"`
	SARIFPath      string `json:"sarif_path,omitempty"`
	SARIFSHA256    string `json:"sarif_sha256,omitempty"`
}

// ProbeSummary records endpoint discovery and optional live probe results for one repository.
type ProbeSummary struct {
	EndpointsDiscovered      int      `json:"endpoints_discovered"`
	TargetsProbed            int      `json:"targets_probed,omitempty"`
	Reachable                int      `json:"reachable,omitempty"`
	Unreachable              int      `json:"unreachable,omitempty"`
	DriftFindings            int      `json:"drift_findings,omitempty"`
	ActiveFindings           int      `json:"active_findings,omitempty"`
	FindingRules             []string `json:"finding_rules,omitempty"`
	ObservedAt               string   `json:"observed_at,omitempty"`
	ObservationMaxAgeSeconds int64    `json:"observation_max_age_seconds,omitempty"`
	Stale                    bool     `json:"stale,omitempty"`
	InsecureSkipVerify       bool     `json:"insecure_skip_verify,omitempty"`
	Vantage                  string   `json:"vantage,omitempty"`
	TargetSpecs              []string `json:"target_specs,omitempty"`
	CBOMPath                 string   `json:"cbom_path,omitempty"`
	CBOMSHA256               string   `json:"cbom_sha256,omitempty"`
	SARIFPath                string   `json:"sarif_path,omitempty"`
	SARIFSHA256              string   `json:"sarif_sha256,omitempty"`
}

// RolloutVerification records a fresh, reachable, zero-finding live probe verification
// that promoted a repository from awaiting_rollout to runtime_verified.
type RolloutVerification struct {
	VerifiedAt                string   `json:"verified_at"`
	ObservedAt                string   `json:"observed_at"`
	VerifiedForHeadSHA        string   `json:"verified_for_head_sha,omitempty"`
	RepoCommitTime            string   `json:"repo_commit_time,omitempty"`
	Vantage                   string   `json:"vantage,omitempty"`
	MaxAgeSeconds             int64    `json:"max_age_seconds"`
	TargetsProbed             int      `json:"targets_probed"`
	Reachable                 int      `json:"reachable"`
	InsecureSkipVerify        bool     `json:"insecure_skip_verify,omitempty"`
	VerifiedSteps             []string `json:"verified_steps,omitempty"`
	VerifiedObservationDigest string   `json:"verified_observation_digest"`
}

// MigrateSummary records bounded remediation metrics for one repository.
type MigrateSummary struct {
	Runner        string `json:"runner,omitempty"`
	Challenger    string `json:"challenger,omitempty"`
	DryRun        bool   `json:"dry_run,omitempty"`
	StepsTotal    int    `json:"steps_total"`
	StepsVerified int    `json:"steps_verified"`
	StepsDryRun   int    `json:"steps_dry_run,omitempty"`
	StepsPlateau  int    `json:"steps_plateau,omitempty"`
	StepsFailed   int    `json:"steps_failed,omitempty"`
	StepsSkipped  int    `json:"steps_skipped,omitempty"`
	ReportPath    string `json:"report_path,omitempty"`
	ReportSHA256  string `json:"report_sha256,omitempty"`
}

// MigrationInputKey captures the exact committed git, policy, tool, option, target, and
// waiver/audit inputs that determine whether a verified remediation step or gate PR remains valid.
type MigrationInputKey struct {
	RepoPath       string   `json:"repo_path,omitempty"`
	BaseBranch     string   `json:"base_branch,omitempty"`
	BaseBranchSHA  string   `json:"base_branch_sha,omitempty"`
	Policy         string   `json:"policy,omitempty"`
	PolicyDigest   string   `json:"policy_digest,omitempty"`
	HeadSHA        string   `json:"head_sha,omitempty"`
	TreeSHA        string   `json:"tree_sha,omitempty"`
	ToolVersion    string   `json:"tool_version,omitempty"`
	IncludeTests   bool     `json:"include_tests,omitempty"`
	UseAuditState  bool     `json:"use_audit_state,omitempty"`
	Targets        []string `json:"targets,omitempty"`
	FeedbackHash   string   `json:"feedback_hash,omitempty"`
	AuditStateHash string   `json:"audit_state_hash,omitempty"`
	ChallengerKey  string   `json:"challenger_key,omitempty"`
}

// RepoResumeKey captures every deterministic input that can change a repository's
// scan, endpoint discovery/probe, remediation plan, or migration outcome.
type RepoResumeKey struct {
	RepoPath          string        `json:"repo_path,omitempty"`
	BaseBranch        string        `json:"base_branch,omitempty"`
	BaseBranchSHA     string        `json:"base_branch_sha,omitempty"`
	Policy            string        `json:"policy,omitempty"`
	PolicyDigest      string        `json:"policy_digest,omitempty"`
	HeadSHA           string        `json:"head_sha,omitempty"`
	TreeSHA           string        `json:"tree_sha,omitempty"`
	ContentDigest     string        `json:"content_digest,omitempty"`
	ToolVersion       string        `json:"tool_version,omitempty"`
	IncludeTests      bool          `json:"include_tests,omitempty"`
	UseAuditState     bool          `json:"use_audit_state,omitempty"`
	SaveAuditState    bool          `json:"save_audit_state,omitempty"`
	DiscoverEndpoints bool          `json:"discover_endpoints,omitempty"`
	ProbeLive         bool          `json:"probe_live,omitempty"`
	ProbeInsecure     bool          `json:"probe_insecure,omitempty"`
	ProbeVantage      probe.Vantage `json:"probe_vantage,omitempty"`
	ProbeTimeoutNS    int64         `json:"probe_timeout_ns,omitempty"`
	Targets           []string      `json:"targets,omitempty"`
	FeedbackHash      string        `json:"feedback_hash,omitempty"`
	AuditStateHash    string        `json:"audit_state_hash,omitempty"`
	ChallengerKey     string        `json:"challenger_key,omitempty"`
}

// RepoCheckpoint persists the resumable per-repository orchestration state.
type RepoCheckpoint struct {
	RepoID               string               `json:"repo_id"`
	RepoPath             string               `json:"repo_path"`
	BaseBranch           string               `json:"base_branch"`
	Policy               string               `json:"policy"`
	Pack                 model.PackID         `json:"pack,omitempty"`
	Priority             int                  `json:"priority,omitempty"`
	Tags                 []string             `json:"tags,omitempty"`
	HeadSHA              string               `json:"head_sha,omitempty"`
	StalledHeadSHA       string               `json:"stalled_head_sha,omitempty"`
	ResumeKey            *RepoResumeKey       `json:"resume_key,omitempty"`
	Status               RepoStatus           `json:"status"`
	ResumedFromCache     bool                 `json:"resumed_from_cache,omitempty"`
	Scan                 *ScanSummary         `json:"scan,omitempty"`
	Probe                *ProbeSummary        `json:"probe,omitempty"`
	PlanSteps            int                  `json:"plan_steps"`
	LivePlanSteps        int                  `json:"live_plan_steps,omitempty"`
	RolloutPending       bool                 `json:"rollout_pending,omitempty"`
	AwaitingRolloutSteps []string             `json:"awaiting_rollout_steps,omitempty"`
	RuntimeVerifiedSteps []string             `json:"runtime_verified_steps,omitempty"`
	RolloutVerification  *RolloutVerification `json:"rollout_verification,omitempty"`
	PlanStepBranches     map[string]string    `json:"plan_step_branches,omitempty"`
	WaveCounts           map[int]int          `json:"wave_counts,omitempty"`
	Migrate              *MigrateSummary      `json:"migrate,omitempty"`
	Error                string               `json:"error,omitempty"`
	UpdatedAt            string               `json:"updated_at"`
}

// HistoricalPR retains the identity of a prior PR URL and base branch replaced on the
// same repository and head branch so reopening an older PR still counts against --max-open-prs.
type HistoricalPR struct {
	URL        string `json:"url"`
	BaseBranch string `json:"base_branch,omitempty"`
}

// TrackedPR records one verified remediation branch or pull request tracked centrally across the fleet.
type TrackedPR struct {
	Key                   string             `json:"key"`
	RepoID                string             `json:"repo_id"`
	RepoPath              string             `json:"repo_path"`
	Policy                string             `json:"policy,omitempty"`
	Pack                  model.PackID       `json:"pack,omitempty"`
	GateReleaseVersion    string             `json:"gate_release_version,omitempty"`
	BaseCommitSHA         string             `json:"base_commit_sha,omitempty"`
	StepID                string             `json:"step_id"`
	Wave                  int                `json:"wave"`
	Branch                string             `json:"branch"`
	BaseBranch            string             `json:"base_branch"`
	CommitSHA             string             `json:"commit_sha,omitempty"`
	OriginCommitSHA       string             `json:"origin_commit_sha,omitempty"`
	OriginRemoteURL       string             `json:"origin_remote_url,omitempty"`
	PendingCreateSHA      string             `json:"pending_create_sha,omitempty"`
	PendingUpdateSHA      string             `json:"pending_update_sha,omitempty"`
	PriorClosedPRURL      string             `json:"prior_closed_pr_url,omitempty"`
	PriorClosedBaseBranch string             `json:"prior_closed_base_branch,omitempty"`
	HistoricalPRs         []HistoricalPR     `json:"historical_prs,omitempty"`
	LastRemotePRNum       int                `json:"last_remote_pr_num,omitempty"`
	VerifiedTreeSHA       string             `json:"verified_tree_sha,omitempty"`
	StepScopeDigest       string             `json:"step_scope_digest,omitempty"`
	VerifiedInputs        *MigrationInputKey `json:"verified_inputs,omitempty"`
	ReceiptSHA256         string             `json:"receipt_sha256,omitempty"`
	PRURL                 string             `json:"pr_url,omitempty"`
	Status                PRStatus           `json:"status"`
	UpdatedAt             string             `json:"updated_at"`
}

// RollupArtifacts holds the multi-repo CycloneDX estate rollup and DuckDB SQL paths.
type RollupArtifacts struct {
	Summary     *rollup.Summary `json:"summary,omitempty"`
	NDJSONPath  string          `json:"ndjson_path,omitempty"`
	SQLPath     string          `json:"sql_path,omitempty"`
	SummaryPath string          `json:"summary_path,omitempty"`
	CBOMFiles   []string        `json:"cbom_files,omitempty"`
}

// TaskLease records an exclusive, fenced, expiring lease over a fleet task (repo_id/step_id)
// together with its reserved share of fleet budget counters.
type TaskLease struct {
	TaskID        string `json:"task_id"`
	RepoID        string `json:"repo_id"`
	StepID        string `json:"step_id"`
	OwnerID       string `json:"owner_id"`
	FencingToken  uint64 `json:"fencing_token"`
	AcquiredAt    string `json:"acquired_at"`
	ExpiresAt     string `json:"expires_at"`
	ReservedRepos int    `json:"reserved_repos,omitempty"`
	ReservedSteps int    `json:"reserved_steps,omitempty"`
	ReservedPRs   int    `json:"reserved_prs,omitempty"`
	WorktreePath  string `json:"worktree_path,omitempty"`
	Internal      bool   `json:"internal,omitempty"`
}

// Checkpoint is the atomic, resumable fleet state persisted at <state-dir>/checkpoint.json.
type Checkpoint struct {
	Version             string                    `json:"version"`
	FleetName           string                    `json:"fleet_name,omitempty"`
	Policy              string                    `json:"policy,omitempty"`
	Pack                model.PackID              `json:"pack,omitempty"`
	StateDir            string                    `json:"state_dir,omitempty"`
	MigrateEnabled      bool                      `json:"migrate_enabled,omitempty"`
	DryRun              bool                      `json:"dry_run,omitempty"`
	CreatedAt           string                    `json:"created_at,omitempty"`
	UpdatedAt           string                    `json:"updated_at,omitempty"`
	Budget              Budget                    `json:"budget"`
	Usage               BudgetUsage               `json:"usage"`
	Repos               map[string]RepoCheckpoint `json:"repos"`
	PRs                 map[string]TrackedPR      `json:"prs"`
	Leases              map[string]TaskLease      `json:"leases,omitempty"`
	NextFencingToken    uint64                    `json:"next_fencing_token,omitempty"`
	StandalonePRsOpened int                       `json:"standalone_prs_opened,omitempty"`
	Rollup              *RollupArtifacts          `json:"rollup,omitempty"`
}

// Options configures a `latis fleet run` orchestration pass.
type Options struct {
	ManifestPath       string
	ReposDir           string
	RepoPaths          []string
	Tags               []string
	FleetName          string
	StateDir           string
	Resume             bool
	PolicyName         string
	Pack               model.PackID
	BaseBranch         string
	IncludeTests       bool
	UseAuditState      bool
	SaveAuditState     bool
	DiscoverEndpoints  bool
	ProbeLive          bool
	ProbeInsecure      bool
	ProbeVantage       probe.Vantage
	ProbeTimeout       time.Duration
	ProbeConcurrency   int
	Concurrency        int
	Migrate            bool
	DryRun             bool
	Budget             Budget
	MaxRetries         int
	AgentTimeout       time.Duration
	OpenPRs            bool
	InstallGate        bool
	GateReleaseVersion string
	Agent              string
	AgentCmd           string
	Model              string
	Challenger         string
	ChallengerCmd      string
	ChallengerModel    string
	PromptFile         string
	ReportPath         string
	FailFast           bool
	Version            string
	Progress           io.Writer
	EventWriter        io.Writer
	Emitter            *migrate.EventEmitter
	RunID              string

	// Optional dependency hooks for hermetic testing. Nil uses standard OS defaults.
	Runner           migrate.AgentRunner
	ChallengerRunner migrate.AgentRunner
	LookPath         func(file string) (string, error)
	Getenv           func(key string) string
	Now              func() time.Time
}

// Summary aggregates portfolio counts across all fleet repositories and tracked PRs.
type Summary struct {
	TotalRepos               int     `json:"total_repos"`
	Completed                int     `json:"completed"`
	Resumed                  int     `json:"resumed"`
	BudgetDeferred           int     `json:"budget_deferred"`
	Plateau                  int     `json:"plateau"`
	Failed                   int     `json:"failed"`
	Pending                  int     `json:"pending"`
	AwaitingRollout          int     `json:"awaiting_rollout"`
	RuntimeVerified          int     `json:"runtime_verified"`
	TotalFindings            int     `json:"total_findings"`
	ErrorFindings            int     `json:"error_findings"`
	EndpointsDiscovered      int     `json:"endpoints_discovered"`
	TotalTrackedPRs          int     `json:"total_tracked_prs"`
	OpenedPRs                int     `json:"opened_prs"`
	LocalBranches            int     `json:"local_branches"`
	MergedPRs                int     `json:"merged_prs"`
	ClosedPRs                int     `json:"closed_prs"`
	EstateReadinessAvailable bool    `json:"estate_readiness_available"`
	EstateReadinessPct       float64 `json:"estate_readiness_pct"`
}

// Report is the structured JSON output of `latis fleet run` and `latis fleet status`.
type Report struct {
	FleetName      string           `json:"fleet_name"`
	StateDir       string           `json:"state_dir"`
	Policy         string           `json:"policy"`
	Pack           model.PackID     `json:"pack,omitempty"`
	Resumed        bool             `json:"resumed"`
	MigrateEnabled bool             `json:"migrate_enabled"`
	DryRun         bool             `json:"dry_run,omitempty"`
	Budget         Budget           `json:"budget"`
	Usage          BudgetUsage      `json:"usage"`
	Summary        Summary          `json:"summary"`
	Repos          []RepoCheckpoint `json:"repos"`
	PRs            []TrackedPR      `json:"prs"`
	Rollup         *RollupArtifacts `json:"rollup,omitempty"`
	ElapsedMS      float64          `json:"elapsed_ms,omitempty"`
}

// hasUnreachableProbe reports whether the latest recorded probe observation saw unreachable targets.
func (rc RepoCheckpoint) hasUnreachableProbe() bool {
	return rc.Probe != nil && rc.Probe.TargetsProbed > 0 &&
		(rc.Probe.Unreachable > 0 || rc.Probe.Reachable < rc.Probe.TargetsProbed)
}

// hasPendingRollout reports whether this repo carries an unresolved live-infra rollout obligation.
func (rc RepoCheckpoint) hasPendingRollout() bool {
	return rc.RolloutPending || rc.Status == RepoAwaitingRollout || len(rc.AwaitingRolloutSteps) > 0 || rc.hasUnreachableProbe()
}

// HasPendingRollout reports whether any repository has unresolved live-infra rollout steps.
func (r *Report) HasPendingRollout() bool {
	if r == nil {
		return false
	}
	if r.Summary.AwaitingRollout > 0 {
		return true
	}
	for _, repo := range r.Repos {
		if repo.hasPendingRollout() {
			return true
		}
	}
	return false
}

// HasFailures reports whether any repository failed or hit a plateau stop.
// Budget-deferred repositories are expected resumable outcomes, not failures.
func (r *Report) HasFailures() bool {
	if r == nil {
		return false
	}
	return r.Summary.Failed > 0 || r.Summary.Plateau > 0
}

// RenderMarkdown formats a fleet orchestration Report for human-readable CLI output.
func RenderMarkdown(r *Report) string {
	var b strings.Builder
	mode := "inventory"
	if r.MigrateEnabled {
		if r.DryRun {
			mode = "migrate dry-run"
		} else {
			mode = "migrate"
		}
	}
	fleetPack := effectivePack(r.Pack)
	packOverrides := []string{}
	for _, repo := range r.Repos {
		if repo.Pack != "" && effectivePack(repo.Pack) != fleetPack {
			packOverrides = append(packOverrides, safeFleetSpan(fmt.Sprintf("%s=%s", repo.RepoID, effectivePack(repo.Pack))))
		}
	}
	rolloutNote := ""
	if r.Summary.AwaitingRollout > 0 || r.Summary.RuntimeVerified > 0 {
		rolloutNote = fmt.Sprintf(", %d awaiting rollout, %d runtime-verified", r.Summary.AwaitingRollout, r.Summary.RuntimeVerified)
	}
	fmt.Fprintf(&b, "# Latis Fleet Report (%s)\n\n", mode)
	fmt.Fprintf(&b, "Summary: %d/%d completed, %d failed, %d plateau, %d budget-deferred%s\n\n",
		r.Summary.Completed, r.Summary.TotalRepos, r.Summary.Failed, r.Summary.Plateau, r.Summary.BudgetDeferred, rolloutNote)
	fmt.Fprintf(&b, "- Fleet: %s\n", safeFleetSpan(r.FleetName))
	fmt.Fprintf(&b, "- Policy: %s\n", safeFleetSpan(r.Policy))
	if r.Pack != "" && r.Pack != model.PackPQC {
		fmt.Fprintf(&b, "- Pack: %s\n", safeFleetSpan(string(r.Pack)))
	}
	if len(packOverrides) > 0 {
		fmt.Fprintf(&b, "- Pack overrides: %s\n", strings.Join(packOverrides, ", "))
	}
	fmt.Fprintf(&b, "- State directory: %s\n", safeFleetSpan(r.StateDir))
	fmt.Fprintf(&b, "- Repositories: %d total (%d completed, %d resumed, %d budget-deferred, %d plateau, %d failed%s)\n",
		r.Summary.TotalRepos, r.Summary.Completed, r.Summary.Resumed, r.Summary.BudgetDeferred, r.Summary.Plateau, r.Summary.Failed, rolloutNote)
	endpointWord := "endpoints"
	if r.Summary.EndpointsDiscovered == 1 {
		endpointWord = "endpoint"
	}
	fmt.Fprintf(&b, "- Findings: %d active (%d error), %d discovered %s\n",
		r.Summary.TotalFindings, r.Summary.ErrorFindings, r.Summary.EndpointsDiscovered, endpointWord)
	if r.Rollup != nil && r.Rollup.Summary != nil {
		cbomWord := "CBOMs"
		if r.Rollup.Summary.TotalRepos == 1 {
			cbomWord = "CBOM"
		}
		if r.Rollup.Summary.TotalAssets == 0 {
			fmt.Fprintf(&b, "- PQC CBOM readiness: n/a (0 cryptographic assets across %d %s)\n",
				r.Rollup.Summary.TotalRepos, cbomWord)
		} else {
			assetWord := "assets"
			if r.Rollup.Summary.TotalAssets == 1 {
				assetWord = "asset"
			}
			fmt.Fprintf(&b, "- Estate readiness: %.1f%% (%d %s across %d %s)\n",
				r.Rollup.Summary.ReadinessPct, r.Rollup.Summary.TotalAssets, assetWord, r.Rollup.Summary.TotalRepos, cbomWord)
		}
		if r.Rollup.SQLPath != "" {
			fmt.Fprintf(&b, "- DuckDB estate SQL: %s (NDJSON: %s)\n", safeFleetSpan(r.Rollup.SQLPath), safeFleetSpan(r.Rollup.NDJSONPath))
		}
	}
	if r.MigrateEnabled || r.Summary.TotalTrackedPRs > 0 {
		fmt.Fprintf(&b, "- Budget usage: repos=%d steps=%d opened_prs=%d deferred=%d\n",
			r.Usage.ReposMigrated, r.Usage.StepsExecuted, r.Usage.PRsOpened, r.Usage.ReposDeferred)
		fmt.Fprintf(&b, "- Tracked PRs: %d total (%d opened, %d local branches, %d merged, %d closed)\n",
			r.Summary.TotalTrackedPRs, r.Summary.OpenedPRs, r.Summary.LocalBranches, r.Summary.MergedPRs, r.Summary.ClosedPRs)
	}
	b.WriteString("\n")

	if len(r.Repos) == 0 {
		b.WriteString("No repositories matched the fleet manifest or filters.\n")
		return b.String()
	}

	b.WriteString("| Repo | Status | Findings (Err) | Endpoints | Plan Steps | Migrate | Details |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, repo := range r.Repos {
		findingsCol := "0 (0)"
		if repo.Scan != nil {
			findingsCol = fmt.Sprintf("%d (%d)", repo.Scan.ActiveFindings, repo.Scan.ErrorFindings)
		}
		endpoints := 0
		if repo.Probe != nil {
			endpoints = repo.Probe.EndpointsDiscovered
		}
		migCol := "-"
		if repo.Migrate != nil {
			migCol = fmt.Sprintf("%d/%d ok", repo.Migrate.StepsVerified, repo.Migrate.StepsTotal)
			if repo.Migrate.DryRun {
				migCol = fmt.Sprintf("%d dry-run", repo.Migrate.StepsDryRun)
			}
		}
		detail := ""
		if repo.Error != "" {
			detail = "error (see provenance)"
		}
		if detail == "" && repo.ResumedFromCache {
			detail = "resumed from checkpoint"
		}
		if detail == "" && repo.Status == RepoBudgetDeferred {
			detail = "deferred by wave/step/PR budget"
		}
		if detail == "" && repo.Status == RepoAwaitingRollout {
			detail = "awaiting live rollout verification"
		}
		if detail == "" && repo.Status == RepoRuntimeVerified {
			detail = "runtime verified"
		}
		if repo.Pack != "" && effectivePack(repo.Pack) != fleetPack {
			overrideNote := fmt.Sprintf("pack=%s", effectivePack(repo.Pack))
			if detail == "" {
				detail = overrideNote
			} else {
				detail = overrideNote + "; " + detail
			}
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %d | %s | %s |\n",
			safeFleetTableSpan(repo.RepoID), safeFleetTableSpan(string(repo.Status)), findingsCol, endpoints, repo.PlanSteps, migCol, safeFleetTableText(detail))
	}

	var provRepos []RepoCheckpoint
	for _, repo := range r.Repos {
		if repo.Error != "" || repo.HeadSHA != "" || repo.UpdatedAt != "" || repo.StalledHeadSHA != "" || (repo.Probe != nil && repo.Probe.TargetsProbed > 0) || len(repo.AwaitingRolloutSteps) > 0 || repo.RolloutVerification != nil {
			provRepos = append(provRepos, repo)
		}
	}
	if len(provRepos) > 0 {
		b.WriteString("\n## Repository Provenance\n\n")
		for _, repo := range provRepos {
			fmt.Fprintf(&b, "- **%s** (%s)\n", safeFleetSpan(repo.RepoID), safeFleetSpan(string(repo.Status)))
			if repo.Error != "" {
				fmt.Fprintf(&b, "  - Error: %s\n", model.SanitizeDisplayText(repo.Error))
			}
			if repo.BaseBranch != "" {
				fmt.Fprintf(&b, "  - Base branch: %s\n", safeFleetSpan(repo.BaseBranch))
			}
			if repo.HeadSHA != "" {
				fmt.Fprintf(&b, "  - Head: %s\n", safeFleetSpan(repo.HeadSHA))
			}
			if repo.StalledHeadSHA != "" {
				fmt.Fprintf(&b, "  - Stalled head: %s\n", safeFleetSpan(repo.StalledHeadSHA))
			}
			if repo.UpdatedAt != "" {
				fmt.Fprintf(&b, "  - Updated: %s\n", safeFleetSpan(repo.UpdatedAt))
			}
			if repo.Probe != nil && repo.Probe.TargetsProbed > 0 {
				fmt.Fprintf(&b, "  - Live probe: %d probed (%d reachable, %d unreachable)\n",
					repo.Probe.TargetsProbed, repo.Probe.Reachable, repo.Probe.Unreachable)
				if repo.Probe.ObservedAt != "" {
					staleTag := ""
					if repo.Probe.Stale {
						staleTag = " [stale]"
					}
					fmt.Fprintf(&b, "  - Probe observed: %s%s\n", safeFleetSpan(repo.Probe.ObservedAt), staleTag)
				}
			}
			if len(repo.AwaitingRolloutSteps) > 0 {
				steps := make([]string, len(repo.AwaitingRolloutSteps))
				for i, sid := range repo.AwaitingRolloutSteps {
					steps[i] = safeFleetSpan(sid)
				}
				fmt.Fprintf(&b, "  - Awaiting rollout steps: %s\n", strings.Join(steps, ", "))
			}
			if repo.RolloutVerification != nil {
				fmt.Fprintf(&b, "  - Rollout verified: %s (digest %s)\n",
					safeFleetSpan(repo.RolloutVerification.VerifiedAt),
					safeFleetSpan(repo.RolloutVerification.VerifiedObservationDigest))
			}
		}
	}

	if len(r.PRs) > 0 {
		b.WriteString("\n## Centralized PR Tracker\n\n")
		b.WriteString(RenderPRsMarkdown(r.PRs))
	}

	return b.String()
}

func mdCodeSpan(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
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

func safeFleetSpan(s string) string {
	if s == "" {
		return "``"
	}
	return mdCodeSpan(model.SanitizeDisplayText(s))
}

func safeFleetTableSpan(s string) string {
	return mdCodeSpan(strings.ReplaceAll(model.SanitizeDisplayText(s), "|", "\\|"))
}

func safeFleetTableText(s string) string {
	return strings.ReplaceAll(model.SanitizeDisplayText(s), "|", "\\|")
}

// RenderPRsMarkdown renders the centralized fleet PR table.
func RenderPRsMarkdown(prs []TrackedPR) string {
	if len(prs) == 0 {
		return "No tracked branches or pull requests.\n"
	}
	sorted := append([]TrackedPR{}, prs...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].RepoID != sorted[j].RepoID {
			return sorted[i].RepoID < sorted[j].RepoID
		}
		if sorted[i].Wave != sorted[j].Wave {
			return sorted[i].Wave < sorted[j].Wave
		}
		return sorted[i].StepID < sorted[j].StepID
	})

	var b strings.Builder
	b.WriteString("| Repo | Wave | Step | Branch -> Base | Status | PR / Commit |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	for _, pr := range sorted {
		ref := safeFleetTableText(pr.PRURL)
		if pr.PRURL == "" && pr.CommitSHA != "" {
			sha := pr.CommitSHA
			if len(sha) > 8 {
				sha = sha[:8]
			}
			ref = safeFleetTableSpan(sha)
		}
		fmt.Fprintf(&b, "| %s | %d | %s | %s -> %s | %s | %s |\n",
			safeFleetTableSpan(pr.RepoID), pr.Wave, safeFleetTableSpan(pr.StepID), safeFleetTableSpan(pr.Branch), safeFleetTableSpan(pr.BaseBranch), safeFleetTableSpan(string(pr.Status)), ref)
	}
	return b.String()
}
