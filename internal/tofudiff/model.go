// Package tofudiff evaluates semantic non-regression (H ⊆ B) for rendered
// OpenTofu and Terraform plans and states.
package tofudiff

import (
	"context"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const (
	// SchemaVersion identifies the versioned JSON schema for OpenTofu semantic diff reports.
	SchemaVersion = "latis-tofu-diff/v1"
	// DefaultObligationID is the canonical obligation identifier for OpenTofu plan non-regression.
	DefaultObligationID = "tofu.effective_plan.non_regression"
	// ObligationScope identifies the rendered OpenTofu plan evaluation semantics version.
	ObligationScope = "tofu-plan/v1"
	// EngineName identifies this semantic plan verifier engine in receipt obligations.
	EngineName = "latis-tofu-diff"
	// MaxPlanBytes caps the maximum size of a rendered or binary OpenTofu plan input in bytes.
	MaxPlanBytes = 16 * 1024 * 1024
	// MaxIngressRulesPerResource caps normalized allow or deny ingress rules checked per resource.
	MaxIngressRulesPerResource = 2048
	// MaxTotalIngressRules caps total normalized ingress rules checked across a plan.
	MaxTotalIngressRules = 8192
)

// LookPathFunc resolves an executable name on PATH (injectable for hermetic tests).
type LookPathFunc func(file string) (string, error)

// ExecCmdFunc executes an external command (such as `tofu show -json <plan>`) and returns
// its bounded stdout output.
type ExecCmdFunc func(ctx context.Context, binary string, dir string, args ...string) ([]byte, error)

// Options configures OpenTofu/Terraform plan semantic non-regression evaluation.
type Options struct {
	verify       string
	Context      context.Context
	ObligationID string
	LatisVersion string
	WorkDir      string
	NoExec       bool
	LookPath     LookPathFunc
	ExecCmd      ExecCmdFunc
}

// RangeOptions configures git-range comparison of a committed plan or state file.
type RangeOptions struct {
	RepoRoot     string
	RelPath      string
	BaseSHA      string
	HeadSHA      string
	ObligationID string
	LatisVersion string
	NoExec       bool
	LookPath     LookPathFunc
	ExecCmd      ExecCmdFunc
}

// Regression describes one semantic security weakening detected in head relative to base.
type Regression struct {
	Resource  string `json:"resource"`
	Type      string `json:"type"`
	Category  string `json:"category"`
	Attribute string `json:"attribute,omitempty"`
	BaseValue string `json:"base_value,omitempty"`
	HeadValue string `json:"head_value,omitempty"`
	Summary   string `json:"summary"`
}

// Result is the complete `latis-tofu-diff/v1` evaluation report and receipt-compatible obligation.
type Result struct {
	model.RepairHints
	Schema           string                  `json:"schema"`
	Repo             string                  `json:"repo,omitempty"`
	File             string                  `json:"file,omitempty"`
	BaseFile         string                  `json:"base_file,omitempty"`
	BaseSHA          string                  `json:"base_sha,omitempty"`
	HeadSHA          string                  `json:"head_sha,omitempty"`
	TerraformVersion string                  `json:"terraform_version,omitempty"`
	ResourcesChecked int                     `json:"resources_checked"`
	UsedExec         bool                    `json:"used_exec,omitempty"`
	Outcome          model.CheckOutcome      `json:"outcome"`
	ReasonCode       model.ReasonCode        `json:"reason_code,omitempty"`
	Summary          string                  `json:"summary"`
	Regressions      []Regression            `json:"regressions,omitempty"`
	Counterexample   *model.Counterexample   `json:"counterexample,omitempty"`
	Unsupported      []string                `json:"unsupported,omitempty"`
	Obligation       receipt.ObligationEntry `json:"obligation"`
	ElapsedMS        float64                 `json:"elapsed_ms"`
	Error            string                  `json:"error,omitempty"`
	IOError          bool                    `json:"-"`
	baseDigest       string
	headDigest       string
}

// PlanDocument captures the subset of `tofu show -json` plan and state schemas modeled by tofudiff.
type PlanDocument struct {
	FormatVersion    string           `json:"format_version,omitempty"`
	TerraformVersion string           `json:"terraform_version,omitempty"`
	Errored          *bool            `json:"errored,omitempty"`
	Complete         *bool            `json:"complete,omitempty"`
	ResourceChanges  []ResourceChange `json:"resource_changes,omitempty"`
	PlannedValues    *StateValues     `json:"planned_values,omitempty"`
	Values           *StateValues     `json:"values,omitempty"`
	PriorState       *PriorState      `json:"prior_state,omitempty"`
}

// PriorState wraps the prior_state.values object emitted by `tofu show -json <plan>`.
type PriorState struct {
	Values *StateValues `json:"values,omitempty"`
}

// StateValues represents planned_values or state values containing a root module tree.
type StateValues struct {
	RootModule *StateModule `json:"root_module,omitempty"`
}

// StateModule represents a module node in rendered OpenTofu state values.
type StateModule struct {
	Address      string          `json:"address,omitempty"`
	Resources    []StateResource `json:"resources,omitempty"`
	ChildModules []StateModule   `json:"child_modules,omitempty"`
}

// StateResource captures a single managed or data resource in rendered state values.
type StateResource struct {
	Address    string         `json:"address"`
	Mode       string         `json:"mode"`
	Type       string         `json:"type"`
	Name       string         `json:"name"`
	DeposedKey string         `json:"deposed_key,omitempty"`
	Values     map[string]any `json:"values,omitempty"`
}

// ResourceChange captures a single entry in `resource_changes`.
type ResourceChange struct {
	Address string  `json:"address"`
	Mode    string  `json:"mode"`
	Type    string  `json:"type"`
	Name    string  `json:"name"`
	Deposed string  `json:"deposed,omitempty"`
	Change  *Change `json:"change"`
}

// Change captures the before, after, and after_unknown objects of a resource change.
type Change struct {
	Actions      []string       `json:"actions"`
	Before       map[string]any `json:"before"`
	After        map[string]any `json:"after"`
	AfterUnknown map[string]any `json:"after_unknown"`
}

type resourcePair struct {
	Address      string
	Type         string
	Actions      []string
	Before       map[string]any
	After        map[string]any
	AfterUnknown map[string]any
	BaseUnknown  map[string]any
}

type diffState struct {
	obligationID      string
	regressions       []Regression
	counterexample    *model.Counterexample
	unsupported       map[string]bool
	hasIncomplete     bool
	hasUnsupportedSem bool
	budgetExceeded    bool
	totalIngressRules int
}

func newDiffState(obligationID string) *diffState {
	if obligationID == "" {
		obligationID = DefaultObligationID
	}
	return &diffState{
		obligationID: obligationID,
		unsupported:  make(map[string]bool),
	}
}

func (s *diffState) addUnsupported(key string, incomplete bool) {
	s.unsupported[key] = true
	if incomplete {
		s.hasIncomplete = true
	} else {
		s.hasUnsupportedSem = true
	}
}

func (s *diffState) addRegression(reg Regression, ce *model.Counterexample) {
	s.regressions = append(s.regressions, reg)
	if s.counterexample == nil && ce != nil {
		s.counterexample = ce
	}
}
