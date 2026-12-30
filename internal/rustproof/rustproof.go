// Package rustproof implements a pure-Go Verus and Kani Rust proof-gate adapter
// providing a comment/raw-string/nested-block-comment-aware Rust tokenizer,
// base-ref specification anti-drift checks, static trust-hole and vacuity guards,
// and optional bounded execution of external `verus` and `cargo-kani`/`kani` checkers.
package rustproof

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const (
	// SchemaVersion identifies the versioned JSON schema for Rust proof-gate results.
	SchemaVersion = "latis-rust-proof-gate/v1"
	// DefaultVerusObligationID is the default receipt obligation ID for Verus verification.
	DefaultVerusObligationID = "verus.spec.verify"
	// DefaultKaniObligationID is the default receipt obligation ID for Kani verification.
	DefaultKaniObligationID = "kani.harness.verify"
	// AntiDriftObligationID is the counterexample obligation ID for anti-drift violations.
	AntiDriftObligationID = "rustproof.spec.anti_drift"
	// VerusScope identifies the receipt obligation scope for Verus proof obligations.
	VerusScope = "verus-spec/v1"
	// KaniScope identifies the receipt obligation scope for Kani harness obligations.
	KaniScope = "kani-harness/v1"
	// DefaultTimeout bounds external verifier execution when Options.Timeout is zero.
	DefaultTimeout = 5 * time.Minute
	// MaxRustFileBytes caps the maximum size of a single .rs file inspected by Latis.
	MaxRustFileBytes int64 = 4 * 1024 * 1024
	// MaxRustFiles caps the maximum number of .rs files inspected in a single project.
	MaxRustFiles = 4096
	// MaxManifestFileBytes caps the maximum size of auxiliary Cargo/toolchain metadata files copied into snapshots.
	MaxManifestFileBytes int64 = 1 * 1024 * 1024
	// MaxBuildOutputBytes caps checker output retained in Result.BuildOutput.
	MaxBuildOutputBytes = 64 * 1024
)

// Mode selects the Rust proof system evaluated by VerifyProject.
type Mode string

// Mode values.
const (
	ModeVerus Mode = "verus"
	ModeKani  Mode = "kani"
)

// IsValid reports whether m is a supported Rust proof mode.
func (m Mode) IsValid() bool {
	return m == ModeVerus || m == ModeKani
}

// VerusDeclKind classifies a Verus function declaration.
type VerusDeclKind string

// VerusDeclKind values.
const (
	VerusSpecFn  VerusDeclKind = "spec_fn"
	VerusProofFn VerusDeclKind = "proof_fn"
	VerusExecFn  VerusDeclKind = "exec_fn"
)

// VerusDecl represents a parsed Verus spec/proof/exec function declaration and its contracts.
type VerusDecl struct {
	File                string        `json:"file"`
	Line                int           `json:"line"`
	Scope               string        `json:"scope,omitempty"`
	Kind                VerusDeclKind `json:"kind"`
	Name                string        `json:"name"`
	FullName            string        `json:"full_name"`
	Modifiers           []string      `json:"modifiers,omitempty"`
	SignatureNormalized string        `json:"signature_normalized"`
	BodyNormalized      string        `json:"body_normalized,omitempty"`
	Requires            []string      `json:"requires,omitempty"`
	Ensures             []string      `json:"ensures,omitempty"`
	Invariants          []string      `json:"invariants,omitempty"`
	Recommends          []string      `json:"recommends,omitempty"`
	Decreases           []string      `json:"decreases,omitempty"`
	Returns             []string      `json:"returns,omitempty"`
	VerusSpecAttrs      []string      `json:"verus_spec_attrs,omitempty"`
	CfgAttrs            []string      `json:"cfg_attrs,omitempty"`
}

// KaniHarness represents a parsed #[kani::proof] or #[kani::proof_for_contract(...)] harness
// and its contracts, unwind, assertions, cfg guards, and normalized body.
type KaniHarness struct {
	File                string   `json:"file"`
	Line                int      `json:"line"`
	Scope               string   `json:"scope,omitempty"`
	Name                string   `json:"name"`
	FullName            string   `json:"full_name"`
	IsContractHarness   bool     `json:"is_contract_harness,omitempty"`
	ContractTarget      string   `json:"contract_target,omitempty"`
	SignatureNormalized string   `json:"signature_normalized"`
	BodyNormalized      string   `json:"body_normalized,omitempty"`
	Requires            []string `json:"requires,omitempty"`
	Ensures             []string `json:"ensures,omitempty"`
	Modifies            []string `json:"modifies,omitempty"`
	HasRecursion        bool     `json:"has_recursion,omitempty"`
	HasUnwind           bool     `json:"has_unwind,omitempty"`
	UnwindValue         int      `json:"unwind_value,omitempty"`
	UnwindNumeric       bool     `json:"unwind_numeric,omitempty"`
	UnwindRaw           string   `json:"unwind_raw,omitempty"`
	ShouldPanic         bool     `json:"should_panic,omitempty"`
	ShouldPanicRaw      string   `json:"should_panic_raw,omitempty"`
	Assertions          []string `json:"assertions,omitempty"`
	CfgAttrs            []string `json:"cfg_attrs,omitempty"`
}

// KaniContract represents a non-harness function carrying Kani contract attributes
// (#[kani::requires], #[kani::ensures], #[kani::modifies], or #[kani::recursion]).
type KaniContract struct {
	File                string   `json:"file"`
	Line                int      `json:"line"`
	Scope               string   `json:"scope,omitempty"`
	Name                string   `json:"name"`
	FullName            string   `json:"full_name"`
	SignatureNormalized string   `json:"signature_normalized"`
	Requires            []string `json:"requires,omitempty"`
	Ensures             []string `json:"ensures,omitempty"`
	Modifies            []string `json:"modifies,omitempty"`
	HasRecursion        bool     `json:"has_recursion,omitempty"`
	CfgAttrs            []string `json:"cfg_attrs,omitempty"`
}

// ModDecl represents an out-of-line `mod <name>;` declaration used for module reachability and cfg anti-drift.
type ModDecl struct {
	File           string   `json:"file"`
	Line           int      `json:"line"`
	Scope          string   `json:"scope,omitempty"`
	LogicalScope   string   `json:"logical_scope,omitempty"`
	InlinePathRoot bool     `json:"inline_path_root,omitempty"`
	Name           string   `json:"name"`
	PathAttr       string   `json:"path_attr,omitempty"`
	CondPathAttrs  []string `json:"cond_path_attrs,omitempty"`
	CfgAttrs       []string `json:"cfg_attrs,omitempty"`
}

// TrackedItem represents a const or type declaration guarded against drift in tracked spec/harness files.
type TrackedItem struct {
	File                string   `json:"file"`
	Line                int      `json:"line"`
	Scope               string   `json:"scope,omitempty"`
	Kind                string   `json:"kind"` // "const" or "type"
	Name                string   `json:"name"`
	FullName            string   `json:"full_name"`
	SignatureNormalized string   `json:"signature_normalized"`
	CfgAttrs            []string `json:"cfg_attrs,omitempty"`
}

// TrustHole describes a static proof bypass, stub, unsafe-in-proof, or vacuous clause/assertion.
type TrustHole struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Mode   Mode   `json:"mode,omitempty"` // empty means applies to both modes
	Kind   string `json:"kind"`
	Token  string `json:"token"`
	Detail string `json:"detail"`
}

// ParsedFile holds extracted Verus declarations, Kani harnesses, contracts, module links,
// tracked const/type items, and static trust holes for one .rs file.
type ParsedFile struct {
	RelPath       string         `json:"rel_path"`
	HasMainFn     bool           `json:"has_main_fn,omitempty"`
	HasVerusMacro bool           `json:"has_verus_macro,omitempty"`
	HasKaniItems  bool           `json:"has_kani_items,omitempty"`
	FileCfgAttrs  []string       `json:"file_cfg_attrs,omitempty"`
	ModDecls      []ModDecl      `json:"mod_decls,omitempty"`
	TrackedItems  []TrackedItem  `json:"tracked_items,omitempty"`
	VerusDecls    []VerusDecl    `json:"verus_decls,omitempty"`
	KaniHarnesses []KaniHarness  `json:"kani_harnesses,omitempty"`
	KaniContracts []KaniContract `json:"kani_contracts,omitempty"`
	TrustHoles    []TrustHole    `json:"trust_holes,omitempty"`
}

// DriftViolation describes a base-vs-head weakening or deletion of a tracked Rust proof spec.
type DriftViolation struct {
	Kind          string `json:"kind"`
	Name          string `json:"name"`
	DeclKind      string `json:"decl_kind"`
	BaseFile      string `json:"base_file,omitempty"`
	HeadFile      string `json:"head_file,omitempty"`
	BaseSignature string `json:"base_signature,omitempty"`
	HeadSignature string `json:"head_signature,omitempty"`
	Detail        string `json:"detail"`
}

// ExecCmdFunc invokes an external verifier binary and returns combined stdout/stderr output.
type ExecCmdFunc func(ctx context.Context, workDir, exe string, args ...string) (output string, err error)

// Options configures Verus or Kani proof-gate evaluation.
//
// When RepoRoot, BaseSHA, and HeadSHA are all set, base-ref anti-drift reads immutable git
// blobs via gitutil and executes before static trust-hole checks, NoExec, or binary lookup.
type Options struct {
	Mode         Mode
	ProjectDir   string
	RepoRoot     string
	RelDir       string
	BaseSHA      string
	HeadSHA      string
	Entries      []string // Verus root entry .rs files (relative to project dir)
	Harnesses    []string // Kani harness names
	NoExec       bool
	Timeout      time.Duration
	ObligationID string
	LatisVersion string
	LookPath     func(string) (string, error)
	ExecCmd      ExecCmdFunc
}

// Result captures the full Verus or Kani proof-gate evaluation and receipt-ready obligation entry.
type Result struct {
	model.RepairHints
	Schema          string                  `json:"schema"`
	Mode            Mode                    `json:"mode"`
	BaseSHA         string                  `json:"base_sha,omitempty"`
	HeadSHA         string                  `json:"head_sha,omitempty"`
	CratePath       string                  `json:"crate_path,omitempty"`
	Outcome         model.CheckOutcome      `json:"outcome"`
	ReasonCode      model.ReasonCode        `json:"reason_code,omitempty"`
	Summary         string                  `json:"summary"`
	FilesChecked    int                     `json:"files_checked"`
	ItemsChecked    int                     `json:"items_checked"`
	VerifiedCount   int                     `json:"verified_count,omitempty"`
	DriftViolations []DriftViolation        `json:"drift_violations,omitempty"`
	TrustHoles      []TrustHole             `json:"trust_holes,omitempty"`
	Counterexample  *model.Counterexample   `json:"counterexample,omitempty"`
	BuildOutput     string                  `json:"build_output,omitempty"`
	ElapsedMS       float64                 `json:"elapsed_ms"`
	Obligation      receipt.ObligationEntry `json:"obligation"`
}

// ValidateHarnessName rejects empty, NUL, whitespace-containing, or flag-like Kani harness names.
func ValidateHarnessName(name string) error {
	if strings.ContainsRune(name, 0) {
		return errors.New("harness name contains NUL byte")
	}
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return errors.New("harness name must not be empty")
	}
	if strings.HasPrefix(trimmed, "-") {
		return fmt.Errorf("harness name %q must not start with '-'", name)
	}
	if strings.IndexFunc(name, unicode.IsSpace) >= 0 {
		return fmt.Errorf("harness name %q must not contain whitespace", name)
	}
	return nil
}

// RenderText formats a Rust proof-gate Result as concise, decision-first plain text.
func RenderText(res Result) string {
	var b strings.Builder

	label := "Rust Proof"
	switch res.Mode {
	case ModeVerus:
		label = "Verus"
	case ModeKani:
		label = "Kani"
	}

	decision := model.SanitizeDisplayText(strings.ToUpper(string(res.Outcome)))
	if decision == "" {
		decision = "UNKNOWN"
	}

	itemSingular, itemPlural := "item", "items"
	if res.Mode == ModeKani {
		itemSingular, itemPlural = "harness", "harnesses"
	}
	parts := make([]string, 0, 5)
	if res.ReasonCode != model.ReasonNone {
		parts = append(parts, model.SanitizeDisplayText(string(res.ReasonCode)))
	}
	parts = append(parts,
		model.FormatCount(res.ItemsChecked, itemSingular, itemPlural),
		model.FormatCount(res.FilesChecked, "file", "files"),
	)
	if len(res.DriftViolations) > 0 {
		parts = append(parts, fmt.Sprintf("%d drift", len(res.DriftViolations)))
	}
	if len(res.TrustHoles) > 0 {
		parts = append(parts, model.FormatCount(len(res.TrustHoles), "trust hole", "trust holes"))
	}
	fmt.Fprintf(&b, "%s Gate: %s (%s)\n", label, decision, strings.Join(parts, ", "))

	if res.Summary != "" {
		fmt.Fprintf(&b, "Summary: %s\n", model.SanitizeDisplayText(res.Summary))
	}
	if res.CratePath != "" {
		fmt.Fprintf(&b, "Crate path: %s\n", model.SanitizeDisplayText(res.CratePath))
	}
	if res.BaseSHA != "" {
		fmt.Fprintf(&b, "Base SHA: %s\n", model.SanitizeDisplayText(res.BaseSHA))
	}
	if res.HeadSHA != "" {
		fmt.Fprintf(&b, "Head SHA: %s\n", model.SanitizeDisplayText(res.HeadSHA))
	}
	if res.Obligation.ID != "" {
		fmt.Fprintf(&b, "Obligation: %s (%s, %s)\n",
			model.SanitizeDisplayText(res.Obligation.ID),
			model.SanitizeDisplayText(string(res.Obligation.Method)),
			model.SanitizeDisplayText(string(res.Obligation.Evidence.Kind)))
	}
	if res.VerifiedCount > 0 {
		fmt.Fprintf(&b, "Verified: %d\n", res.VerifiedCount)
	}
	fmt.Fprintf(&b, "Elapsed: %.1f ms\n", res.ElapsedMS)

	if len(res.DriftViolations) > 0 {
		b.WriteString("\nDrift violations:\n")
		for _, v := range res.DriftViolations {
			fmt.Fprintf(&b, "- [%s] %s (%s): %s\n",
				model.SanitizeDisplayText(v.Kind),
				model.SanitizeDisplayText(v.Name),
				model.SanitizeDisplayText(v.DeclKind),
				model.SanitizeDisplayText(v.Detail))
			if v.BaseSignature != "" {
				fmt.Fprintf(&b, "  base (%s): %s\n", model.SanitizeDisplayText(v.BaseFile), model.SanitizeDisplayText(v.BaseSignature))
			}
			if v.HeadSignature != "" {
				fmt.Fprintf(&b, "  head (%s): %s\n", model.SanitizeDisplayText(v.HeadFile), model.SanitizeDisplayText(v.HeadSignature))
			}
		}
	}

	if len(res.TrustHoles) > 0 {
		b.WriteString("\nTrust holes / vacuity:\n")
		for _, h := range res.TrustHoles {
			fmt.Fprintf(&b, "- [%s] %s (%s:%d): %s\n",
				model.SanitizeDisplayText(h.Kind),
				model.SanitizeDisplayText(h.Token),
				model.SanitizeDisplayText(h.File),
				h.Line,
				model.SanitizeDisplayText(h.Detail))
		}
	}

	if res.Counterexample != nil {
		fmt.Fprintf(&b, "\nCounterexample (%s): %s\n",
			model.SanitizeDisplayText(res.Counterexample.ObligationID),
			model.SanitizeDisplayText(res.Counterexample.Summary))
		if res.Counterexample.BaseResult != "" {
			fmt.Fprintf(&b, "  base: %s\n", model.SanitizeDisplayText(res.Counterexample.BaseResult))
		}
		if res.Counterexample.HeadResult != "" {
			fmt.Fprintf(&b, "  head: %s\n", model.SanitizeDisplayText(res.Counterexample.HeadResult))
		}
	}

	res.WriteRepairText(&b)
	return b.String()
}
