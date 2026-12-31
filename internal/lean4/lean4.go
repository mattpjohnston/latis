// Package lean4 implements a pure-Go Lean 4 theorem-signature anti-drift gate,
// static sorry/admit detector, #print axioms verifier, and lake build runner.
package lean4

import (
	"fmt"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const (
	// SchemaVersion identifies the versioned JSON schema for Lean 4 gate results.
	SchemaVersion = "latis-lean4-gate/v1"
	// DefaultObligationID is the default receipt obligation ID for Lean 4 verification.
	DefaultObligationID = "lean4.lake_build"
	// AntiDriftObligationID is the counterexample obligation ID for theorem-signature anti-drift.
	AntiDriftObligationID = "lean4.theorem_signature.anti_drift"
	// DefaultTimeout bounds lake build and axiom checking when Options.Timeout is zero.
	DefaultTimeout = 5 * time.Minute
	// MaxLeanFileBytes caps the maximum size of a single .lean source file parsed by Latis.
	MaxLeanFileBytes int64 = 2 * 1024 * 1024
	// MaxLeanFiles caps the maximum number of .lean files inspected in a single project.
	MaxLeanFiles = 4096
	// MaxToolchainBytes caps the maximum size of a lean-toolchain file.
	MaxToolchainBytes int64 = 4096
	// MaxBuildOutputBytes caps the build output retained in Result.BuildOutput.
	MaxBuildOutputBytes = 64 * 1024
)

// DeclarationKind classifies a Lean 4 declaration tracked for anti-drift and axiom checks.
type DeclarationKind string

// DeclarationKind values.
const (
	DeclTheorem DeclarationKind = "theorem"
	DeclLemma   DeclarationKind = "lemma"
	DeclAxiom   DeclarationKind = "axiom"
)

// Declaration represents an extracted Lean 4 theorem, lemma, or axiom declaration.
type Declaration struct {
	File                string          `json:"file"`
	Line                int             `json:"line"`
	Kind                DeclarationKind `json:"kind"`
	Name                string          `json:"name"`
	FullName            string          `json:"full_name"`
	Private             bool            `json:"private,omitempty"`
	SignatureNormalized string          `json:"signature_normalized"`
}

// SorryMatch records an occurrence of sorry or admit outside comments and string literals.
type SorryMatch struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Token   string `json:"token"`
	Snippet string `json:"snippet"`
}

// ForbiddenConstruct records a disallowed Lean 4 metaprogramming, init-hook, or FFI override
// construct outside comments and string literals that could spoof `#print axioms` or bypass proof checks.
type ForbiddenConstruct struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Token   string `json:"token"`
	Snippet string `json:"snippet"`
}

// ParsedFile holds extracted declarations, imports, sorry/admit findings, and forbidden constructs for one Lean 4 source file.
type ParsedFile struct {
	RelPath             string               `json:"rel_path"`
	Imports             []string             `json:"imports,omitempty"`
	Declarations        []Declaration        `json:"declarations,omitempty"`
	HasSorryOrAdmit     bool                 `json:"has_sorry_or_admit"`
	SorryMatches        []SorryMatch         `json:"sorry_matches,omitempty"`
	ForbiddenConstructs []ForbiddenConstruct `json:"forbidden_constructs,omitempty"`
	modelDecls          []modelDecl
	importSpecs         []string
	nonProofSeq         []seqItem
	theoremContexts     []theoremContext
}

// ModelChange describes a base-vs-head change to a non-theorem Lean 4 model
// declaration (such as def, abbrev, opaque, structure, inductive, coinductive,
// class, instance, deriving, open, export, variable, universe, or import).
type ModelChange struct {
	Kind          string `json:"kind"`
	QualifiedName string `json:"qualified_name"`
	DeclKind      string `json:"decl_kind,omitempty"`
	BaseFile      string `json:"base_file,omitempty"`
	HeadFile      string `json:"head_file,omitempty"`
	BaseDigest    string `json:"base_digest,omitempty"`
	HeadDigest    string `json:"head_digest,omitempty"`
	BaseSummary   string `json:"base_summary,omitempty"`
	HeadSummary   string `json:"head_summary,omitempty"`
	Detail        string `json:"detail"`
}

// UnimportedModule records a Lean 4 source file present under the project root that
// is not transitively imported by any verified entry root module.
type UnimportedModule struct {
	File   string `json:"file"`
	Module string `json:"module"`
}

// DriftViolation describes a base-vs-head theorem signature drift or unapproved axiom introduction.
type DriftViolation struct {
	Kind          string `json:"kind"`
	Name          string `json:"name"`
	BaseFile      string `json:"base_file,omitempty"`
	HeadFile      string `json:"head_file,omitempty"`
	BaseSignature string `json:"base_signature,omitempty"`
	HeadSignature string `json:"head_signature,omitempty"`
	Detail        string `json:"detail"`
}

// AxiomViolation describes a forbidden, unapproved, missing, or uncheckable theorem axiom report.
type AxiomViolation struct {
	Theorem string `json:"theorem"`
	Axiom   string `json:"axiom,omitempty"`
	Kind    string `json:"kind"`
	Detail  string `json:"detail"`
}

// Options configures Lean 4 proof and theorem-signature anti-drift verification.
//
// When RepoRoot, BaseSHA, and HeadSHA are all set, base-vs-head theorem-signature
// anti-drift reads immutable git trees via gitutil and executes before any build step.
// In execution mode (NoExec == false), ProjectDir must point to the checked-out
// Lean project directory to build (callers verifying a HeadSHA different from the
// working tree should check out a detached worktree and pass its path as ProjectDir).
type Options struct {
	ProjectDir       string
	RepoRoot         string
	RelDir           string
	BaseSHA          string
	HeadSHA          string
	ApprovedAxioms   []string
	RootModules      []string
	RequireWitnesses bool
	NoExec           bool
	Timeout          time.Duration
	ObligationID     string
	LatisVersion     string
	LookPath         func(string) (string, error)
}

// Result captures the full Lean 4 gate evaluation, violations, counterexample, and obligation entry.
type Result struct {
	model.RepairHints
	Schema              string                  `json:"schema"`
	Outcome             model.CheckOutcome      `json:"outcome"`
	ReasonCode          model.ReasonCode        `json:"reason_code,omitempty"`
	Summary             string                  `json:"summary"`
	Toolchain           string                  `json:"toolchain,omitempty"`
	ApprovedAxioms      []string                `json:"approved_axioms,omitempty"`
	RootModules         []string                `json:"root_modules,omitempty"`
	UnimportedModules   []UnimportedModule      `json:"unimported_modules,omitempty"`
	TheoremsChecked     int                     `json:"theorems_checked"`
	DeclarationsAudited int                     `json:"declarations_audited,omitempty"`
	FilesChecked        int                     `json:"files_checked"`
	WitnessesVerified   []string                `json:"witnesses_verified,omitempty"`
	DriftViolations     []DriftViolation        `json:"drift_violations,omitempty"`
	AxiomViolations     []AxiomViolation        `json:"axiom_violations,omitempty"`
	ModelChanges        []ModelChange           `json:"model_changes,omitempty"`
	Counterexample      *model.Counterexample   `json:"counterexample,omitempty"`
	BuildOutput         string                  `json:"build_output,omitempty"`
	ElapsedMS           float64                 `json:"elapsed_ms"`
	Obligation          receipt.ObligationEntry `json:"obligation"`
}

// RenderText formats a Lean 4 gate Result as concise, decision-first plain text
// legible at 80 columns without relying on ANSI color or column padding.
func RenderText(res Result) string {
	var b strings.Builder

	decision := model.SanitizeDisplayText(strings.ToUpper(string(res.Outcome)))
	if decision == "" {
		decision = "UNKNOWN"
	}

	var headlineParts []string
	if res.ReasonCode != model.ReasonNone {
		headlineParts = append(headlineParts, model.SanitizeDisplayText(string(res.ReasonCode)))
	}
	headlineParts = append(headlineParts,
		model.FormatCount(res.TheoremsChecked, "theorem", "theorems"),
		model.FormatCount(res.FilesChecked, "file", "files"),
	)
	if len(res.DriftViolations) > 0 {
		headlineParts = append(headlineParts, fmt.Sprintf("%d drift", len(res.DriftViolations)))
	}
	if len(res.UnimportedModules) > 0 {
		headlineParts = append(headlineParts, model.FormatCount(len(res.UnimportedModules), "unimported module", "unimported modules"))
	}
	if len(res.AxiomViolations) > 0 {
		headlineParts = append(headlineParts, model.FormatCount(len(res.AxiomViolations), "axiom violation", "axiom violations"))
	}
	if len(res.ModelChanges) > 0 {
		headlineParts = append(headlineParts, model.FormatCount(len(res.ModelChanges), "model change", "model changes"))
	}
	fmt.Fprintf(&b, "Lean 4 Gate: %s (%s)\n", decision, strings.Join(headlineParts, ", "))

	if len(res.ModelChanges) > 0 {
		b.WriteString("WARNING: Model changed since base (result covers head model only; owner review required)\n")
	}

	if res.Summary != "" {
		fmt.Fprintf(&b, "Summary: %s\n", model.SanitizeDisplayText(res.Summary))
	}
	if res.Obligation.ID != "" {
		fmt.Fprintf(&b, "Obligation: %s (%s, %s)\n",
			model.SanitizeDisplayText(res.Obligation.ID),
			model.SanitizeDisplayText(string(res.Obligation.Method)),
			model.SanitizeDisplayText(string(res.Obligation.Evidence.Kind)))
	}
	if res.Toolchain != "" {
		fmt.Fprintf(&b, "Toolchain: %s\n", model.SanitizeDisplayText(res.Toolchain))
	}
	if len(res.RootModules) > 0 {
		roots := make([]string, len(res.RootModules))
		for i, r := range res.RootModules {
			roots[i] = model.SanitizeDisplayText(r)
		}
		fmt.Fprintf(&b, "Root modules: %s\n", strings.Join(roots, ", "))
	}
	if res.DeclarationsAudited > 0 {
		fmt.Fprintf(&b, "Declarations audited: %d\n", res.DeclarationsAudited)
	}
	if len(res.WitnessesVerified) > 0 {
		witnesses := make([]string, len(res.WitnessesVerified))
		for i, w := range res.WitnessesVerified {
			witnesses[i] = model.SanitizeDisplayText(w)
		}
		fmt.Fprintf(&b, "Verified witnesses: %s\n", strings.Join(witnesses, ", "))
	}
	if len(res.ApprovedAxioms) > 0 {
		axioms := make([]string, len(res.ApprovedAxioms))
		for i, ax := range res.ApprovedAxioms {
			axioms[i] = model.SanitizeDisplayText(ax)
		}
		fmt.Fprintf(&b, "Allowed axioms: %s\n", strings.Join(axioms, ", "))
	}
	fmt.Fprintf(&b, "Elapsed: %.1f ms\n", res.ElapsedMS)

	if len(res.UnimportedModules) > 0 {
		b.WriteString("\nUnimported modules:\n")
		for _, u := range res.UnimportedModules {
			fmt.Fprintf(&b, "- %s (%s)\n",
				model.SanitizeDisplayText(u.Module),
				model.SanitizeDisplayText(u.File))
		}
	}

	if len(res.DriftViolations) > 0 {
		b.WriteString("\nDrift violations:\n")
		for _, v := range res.DriftViolations {
			fmt.Fprintf(&b, "- [%s] %s: %s\n",
				model.SanitizeDisplayText(v.Kind),
				model.SanitizeDisplayText(v.Name),
				model.SanitizeDisplayText(v.Detail))
			if v.BaseSignature != "" {
				fmt.Fprintf(&b, "  base (%s): %s\n", model.SanitizeDisplayText(v.BaseFile), model.SanitizeDisplayText(v.BaseSignature))
			}
			if v.HeadSignature != "" {
				fmt.Fprintf(&b, "  head (%s): %s\n", model.SanitizeDisplayText(v.HeadFile), model.SanitizeDisplayText(v.HeadSignature))
			}
		}
	}

	if len(res.AxiomViolations) > 0 {
		b.WriteString("\nAxiom violations:\n")
		for _, v := range res.AxiomViolations {
			if v.Axiom != "" {
				fmt.Fprintf(&b, "- [%s] %s (%s): %s\n",
					model.SanitizeDisplayText(v.Kind),
					model.SanitizeDisplayText(v.Theorem),
					model.SanitizeDisplayText(v.Axiom),
					model.SanitizeDisplayText(v.Detail))
			} else {
				fmt.Fprintf(&b, "- [%s] %s: %s\n",
					model.SanitizeDisplayText(v.Kind),
					model.SanitizeDisplayText(v.Theorem),
					model.SanitizeDisplayText(v.Detail))
			}
		}
	}

	if len(res.ModelChanges) > 0 {
		b.WriteString("\nModel changes:\n")
		for i := range res.ModelChanges {
			mc := &res.ModelChanges[i]
			if mc.DeclKind != "" {
				fmt.Fprintf(&b, "- [%s] %s (%s): %s\n",
					model.SanitizeDisplayText(mc.Kind),
					model.SanitizeDisplayText(mc.QualifiedName),
					model.SanitizeDisplayText(mc.DeclKind),
					model.SanitizeDisplayText(mc.Detail))
			} else {
				fmt.Fprintf(&b, "- [%s] %s: %s\n",
					model.SanitizeDisplayText(mc.Kind),
					model.SanitizeDisplayText(mc.QualifiedName),
					model.SanitizeDisplayText(mc.Detail))
			}
			if mc.BaseSummary != "" {
				fmt.Fprintf(&b, "  base (%s): %s\n", model.SanitizeDisplayText(mc.BaseFile), model.SanitizeDisplayText(mc.BaseSummary))
			}
			if mc.HeadSummary != "" {
				fmt.Fprintf(&b, "  head (%s): %s\n", model.SanitizeDisplayText(mc.HeadFile), model.SanitizeDisplayText(mc.HeadSummary))
			}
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
