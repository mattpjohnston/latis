// Package sshdiff evaluates semantic effective-configuration non-regression (H ⊆ B)
// for OpenSSH server configurations rendered via `sshd -T`.
package sshdiff

import (
	"context"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const (
	// SchemaVersion identifies the versioned JSON schema for sshd semantic diff reports.
	SchemaVersion = "latis-sshd-diff/v1"
	// DefaultObligationID is the canonical obligation identifier for sshd effective non-regression.
	DefaultObligationID = "sshd.effective_config.non_regression"
	// ObligationScope identifies the rendered effective-config evaluation semantics version.
	ObligationScope = "sshd-rendered/v1"
)

// EffectiveModel captures the normalized security-relevant surface of `sshd -T` output.
type EffectiveModel struct {
	KexAlgorithms            []string `json:"kex_algorithms,omitempty"`
	HostKeyAlgorithms        []string `json:"host_key_algorithms,omitempty"`
	PubkeyAcceptedAlgorithms []string `json:"pubkey_accepted_algorithms,omitempty"`
	Ciphers                  []string `json:"ciphers,omitempty"`
	MACs                     []string `json:"macs,omitempty"`
	CASignatureAlgorithms    []string `json:"ca_signature_algorithms,omitempty"`

	PermitRootLogin              string `json:"permit_root_login,omitempty"`
	PasswordAuthentication       string `json:"password_authentication,omitempty"`
	PermitEmptyPasswords         string `json:"permit_empty_passwords,omitempty"`
	KbdInteractiveAuthentication string `json:"kbd_interactive_authentication,omitempty"`
	AllowAgentForwarding         string `json:"allow_agent_forwarding,omitempty"`
	AllowTCPForwarding           string `json:"allow_tcp_forwarding,omitempty"`
	GatewayPorts                 string `json:"gateway_ports,omitempty"`
	X11Forwarding                string `json:"x11_forwarding,omitempty"`
	// PermitUserEnvironment is "no", "yes", or a sorted, deduplicated comma-separated
	// case-sensitive OpenSSH environment variable pattern list (e.g. "LANG,LC_*").
	PermitUserEnvironment string `json:"permit_user_environment,omitempty"`
	StrictModes           string `json:"strict_modes,omitempty"`
	WarnWeakCrypto        string `json:"warn_weak_crypto,omitempty"`

	MaxAuthTries   *int `json:"max_auth_tries,omitempty"`
	MaxSessions    *int `json:"max_sessions,omitempty"`
	LoginGraceTime *int `json:"login_grace_time,omitempty"`

	Unmodeled map[string][]string `json:"unmodeled,omitempty"`
}

// Regression describes one semantic security weakening in head relative to base.
type Regression struct {
	Directive string   `json:"directive"`
	Kind      string   `json:"kind"`
	BaseValue string   `json:"base_value"`
	HeadValue string   `json:"head_value"`
	Added     []string `json:"added,omitempty"`
	Removed   []string `json:"removed,omitempty"`
	Summary   string   `json:"summary"`
}

// AuthorizedAddition records policy-compliant PQC or strong-AEAD algorithms newly enabled in head.
type AuthorizedAddition struct {
	Directive  string   `json:"directive"`
	Algorithms []string `json:"algorithms"`
}

// CompareOptions configures pure-Go effective sshd model comparison.
type CompareOptions struct {
	StrictAlgorithmSubset bool
	ObligationID          string
}

// CompareResult records the semantic non-regression verdict comparing head against base (H ⊆ B).
type CompareResult struct {
	model.RepairHints
	Outcome             model.CheckOutcome    `json:"outcome"`
	ReasonCode          model.ReasonCode      `json:"reason_code,omitempty"`
	Summary             string                `json:"summary"`
	Regressions         []Regression          `json:"regressions,omitempty"`
	AuthorizedAdditions []AuthorizedAddition  `json:"authorized_additions,omitempty"`
	Counterexample      *model.Counterexample `json:"counterexample,omitempty"`
	Unsupported         []string              `json:"unsupported,omitempty"`
}

// RenderFunc executes `sshd -T` (or a deterministic test double) on a materialized config path.
type RenderFunc func(ctx context.Context, cfgFile, matchCtx string) (rawOutput string, sshdVersion string, err error)

// RangeOptions configures git-range semantic sshd effective configuration comparison.
type RangeOptions struct {
	RepoRoot              string
	RelPath               string
	BaseSHA               string
	HeadSHA               string
	Policy                policy.Policy
	MatchContext          string
	StrictAlgorithmSubset bool
	ObligationID          string
	LatisVersion          string
	Render                RenderFunc
}

// Result is the complete `latis-sshd-diff/v1` evaluation report and replayable obligation entry.
type Result struct {
	model.RepairHints
	Schema                string                  `json:"schema"`
	Repo                  string                  `json:"repo,omitempty"`
	File                  string                  `json:"file"`
	BaseSHA               string                  `json:"base_sha"`
	HeadSHA               string                  `json:"head_sha"`
	Policy                string                  `json:"policy"`
	PolicyDigest          string                  `json:"policy_digest"`
	MatchContext          string                  `json:"match_context"`
	SSHDVersion           string                  `json:"sshd_version,omitempty"`
	StrictAlgorithmSubset bool                    `json:"strict_algorithm_subset,omitempty"`
	Outcome               model.CheckOutcome      `json:"outcome"`
	ReasonCode            model.ReasonCode        `json:"reason_code,omitempty"`
	Summary               string                  `json:"summary"`
	BaseModel             *EffectiveModel         `json:"base_model,omitempty"`
	HeadModel             *EffectiveModel         `json:"head_model,omitempty"`
	Regressions           []Regression            `json:"regressions,omitempty"`
	AuthorizedAdditions   []AuthorizedAddition    `json:"authorized_additions,omitempty"`
	Counterexample        *model.Counterexample   `json:"counterexample,omitempty"`
	Unsupported           []string                `json:"unsupported,omitempty"`
	Obligation            receipt.ObligationEntry `json:"obligation"`
	RenderBaseMS          float64                 `json:"render_base_ms"`
	RenderHeadMS          float64                 `json:"render_head_ms"`
	CompareMS             float64                 `json:"compare_ms"`
	ElapsedMS             float64                 `json:"elapsed_ms"`
	Error                 string                  `json:"error,omitempty"`
}
