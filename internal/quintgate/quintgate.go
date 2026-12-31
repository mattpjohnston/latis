// Package quintgate implements a pure-Go Quint (.qnt) specification parser,
// base-ref invariant anti-drift guard, static vacuity checker, and optional
// external `quint` typecheck/verify runner.
package quintgate

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const (
	// SchemaVersion identifies the versioned JSON schema for Quint gate results.
	SchemaVersion = "latis-quint-gate/v1"
	// DefaultObligationID is the default receipt obligation ID for Quint verification.
	DefaultObligationID = "quint.spec.verify"
	// AntiDriftObligationID is the counterexample obligation ID for Quint anti-drift and vacuity violations.
	AntiDriftObligationID = "quint.spec.anti_drift"
	// DefaultTimeout bounds external quint execution when Options.Timeout is zero.
	DefaultTimeout = 5 * time.Minute
	// MaxSpecFileBytes caps the maximum size of a single .qnt specification file parsed by Latis.
	MaxSpecFileBytes int64 = 4 * 1024 * 1024
	// MaxSpecFiles caps the maximum number of .qnt files inspected in a single project.
	MaxSpecFiles = 4096
	// MaxBuildOutputBytes caps the checker output retained in Result.BuildOutput.
	MaxBuildOutputBytes = 64 * 1024
)

// DeclarationKind classifies a Quint module-level declaration extracted by ParseSpec.
type DeclarationKind string

// DeclarationKind values.
const (
	DeclVal       DeclarationKind = "val"
	DeclInvariant DeclarationKind = "invariant"
	DeclTemporal  DeclarationKind = "temporal"
	DeclAssume    DeclarationKind = "assume"
	DeclDef       DeclarationKind = "def"
	DeclAction    DeclarationKind = "action"
)

// Declaration represents an extracted Quint module-level declaration with normalized token bodies.
type Declaration struct {
	File                string          `json:"file"`
	Line                int             `json:"line"`
	Kind                DeclarationKind `json:"kind"`
	Module              string          `json:"module,omitempty"`
	Name                string          `json:"name"`
	FullName            string          `json:"full_name"`
	Pure                bool            `json:"pure,omitempty"`
	ParamsNormalized    string          `json:"params_normalized,omitempty"`
	TypeNormalized      string          `json:"type_normalized,omitempty"`
	BodyNormalized      string          `json:"body_normalized"`
	SignatureNormalized string          `json:"signature_normalized"`
}

// ParsedFile holds extracted declarations and relative import sources for a single Quint source file.
type ParsedFile struct {
	RelPath      string        `json:"rel_path"`
	Declarations []Declaration `json:"declarations,omitempty"`
	Imports      []string      `json:"imports,omitempty"`
	modules      []string
	modelExtras  []string // "module\x00kind\x00name\x00sigNormalized" for const/var/type
	rawImports   []string // "ownerModule\x00fromPath\x00stmtNormalized"
}

// ModelChange describes a base-vs-head change to a non-requirement Quint declaration
// (such as init, step, an action, helper def, val, or module instantiation) transitively
// reachable from the verified roots.
type ModelChange struct {
	Kind          string          `json:"kind"`
	QualifiedName string          `json:"qualified_name"`
	DeclKind      DeclarationKind `json:"decl_kind,omitempty"`
	BaseFile      string          `json:"base_file,omitempty"`
	HeadFile      string          `json:"head_file,omitempty"`
	BaseDigest    string          `json:"base_digest,omitempty"`
	HeadDigest    string          `json:"head_digest,omitempty"`
	BaseSummary   string          `json:"base_summary,omitempty"`
	HeadSummary   string          `json:"head_summary,omitempty"`
	Detail        string          `json:"detail"`
}

// DriftViolation describes a base-vs-head deletion or expression change in a tracked Quint declaration.
type DriftViolation struct {
	Kind          string          `json:"kind"`
	Name          string          `json:"name"`
	DeclKind      DeclarationKind `json:"decl_kind"`
	BaseFile      string          `json:"base_file,omitempty"`
	HeadFile      string          `json:"head_file,omitempty"`
	BaseSignature string          `json:"base_signature,omitempty"`
	HeadSignature string          `json:"head_signature,omitempty"`
	Detail        string          `json:"detail"`
}

// VacuityViolation describes a missing explicitly requested invariant or trivially vacuous specification.
type VacuityViolation struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
	Body   string `json:"body,omitempty"`
	Detail string `json:"detail"`
}

// ExecCmdFunc invokes the external `quint` executable and returns combined stdout/stderr output.
type ExecCmdFunc func(ctx context.Context, workDir, exe string, args ...string) (output string, err error)

// Options configures Quint specification anti-drift, static vacuity, and optional model checking.
//
// When RepoRoot, BaseSHA, and HeadSHA are all set, base-ref anti-drift reads immutable git
// blobs via gitutil and executes before static vacuity, NoExec, or quint lookup.
type Options struct {
	ProjectDir         string
	RepoRoot           string
	RelDir             string
	BaseSHA            string
	HeadSHA            string
	Invariants         []string
	MaxSteps           int
	InductiveInvariant string
	NoExec             bool
	Timeout            time.Duration
	ObligationID       string
	LatisVersion       string
	LookPath           func(string) (string, error)
	ExecCmd            ExecCmdFunc
}

// Result captures the full Quint gate evaluation, violations, counterexample, and obligation entry.
type Result struct {
	model.RepairHints
	Schema              string                  `json:"schema"`
	Outcome             model.CheckOutcome      `json:"outcome"`
	ReasonCode          model.ReasonCode        `json:"reason_code,omitempty"`
	Summary             string                  `json:"summary"`
	VerificationMode    string                  `json:"verification_mode,omitempty"`
	Invariants          []string                `json:"invariants,omitempty"`
	MaxSteps            int                     `json:"max_steps,omitempty"`
	InductiveInvariant  string                  `json:"inductive_invariant,omitempty"`
	FilesChecked        int                     `json:"files_checked"`
	DeclarationsChecked int                     `json:"declarations_checked"`
	DriftViolations     []DriftViolation        `json:"drift_violations,omitempty"`
	VacuityViolations   []VacuityViolation      `json:"vacuity_violations,omitempty"`
	ModelChanges        []ModelChange           `json:"model_changes,omitempty"`
	Counterexample      *model.Counterexample   `json:"counterexample,omitempty"`
	BuildOutput         string                  `json:"build_output,omitempty"`
	ElapsedMS           float64                 `json:"elapsed_ms"`
	Obligation          receipt.ObligationEntry `json:"obligation"`
}

// RenderText formats a Quint gate Result as concise, decision-first plain text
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
		model.FormatCount(res.DeclarationsChecked, "declaration", "declarations"),
		model.FormatCount(res.FilesChecked, "file", "files"),
	)
	if len(res.DriftViolations) > 0 {
		headlineParts = append(headlineParts, fmt.Sprintf("%d drift", len(res.DriftViolations)))
	}
	if len(res.VacuityViolations) > 0 {
		headlineParts = append(headlineParts, model.FormatCount(len(res.VacuityViolations), "vacuity violation", "vacuity violations"))
	}
	if len(res.ModelChanges) > 0 {
		headlineParts = append(headlineParts, model.FormatCount(len(res.ModelChanges), "model change", "model changes"))
	}
	fmt.Fprintf(&b, "Quint Gate: %s (%s)\n", decision, strings.Join(headlineParts, ", "))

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
	if res.VerificationMode != "" {
		fmt.Fprintf(&b, "Mode: %s\n", model.SanitizeDisplayText(res.VerificationMode))
	}
	if len(res.Invariants) > 0 {
		invs := make([]string, len(res.Invariants))
		for i, inv := range res.Invariants {
			invs[i] = model.SanitizeDisplayText(inv)
		}
		fmt.Fprintf(&b, "Invariants: %s\n", strings.Join(invs, ", "))
	}
	if res.InductiveInvariant != "" {
		fmt.Fprintf(&b, "Inductive invariant: %s\n", model.SanitizeDisplayText(res.InductiveInvariant))
	}
	if res.MaxSteps > 0 {
		fmt.Fprintf(&b, "Max steps: %d\n", res.MaxSteps)
	}
	fmt.Fprintf(&b, "Elapsed: %.1f ms\n", res.ElapsedMS)

	writeDiffEntry := func(kind, name, declKind, detail, baseFile, baseSig, headFile, headSig string) {
		if declKind != "" {
			fmt.Fprintf(&b, "- [%s] %s (%s): %s\n", model.SanitizeDisplayText(kind), model.SanitizeDisplayText(name), model.SanitizeDisplayText(declKind), model.SanitizeDisplayText(detail))
		} else {
			fmt.Fprintf(&b, "- [%s] %s: %s\n", model.SanitizeDisplayText(kind), model.SanitizeDisplayText(name), model.SanitizeDisplayText(detail))
		}
		if baseSig != "" {
			fmt.Fprintf(&b, "  base (%s): %s\n", model.SanitizeDisplayText(baseFile), model.SanitizeDisplayText(baseSig))
		}
		if headSig != "" {
			fmt.Fprintf(&b, "  head (%s): %s\n", model.SanitizeDisplayText(headFile), model.SanitizeDisplayText(headSig))
		}
	}

	if len(res.DriftViolations) > 0 {
		b.WriteString("\nDrift violations:\n")
		for i := range res.DriftViolations {
			v := &res.DriftViolations[i]
			writeDiffEntry(v.Kind, v.Name, string(v.DeclKind), v.Detail, v.BaseFile, v.BaseSignature, v.HeadFile, v.HeadSignature)
		}
	}

	if len(res.VacuityViolations) > 0 {
		b.WriteString("\nVacuity violations:\n")
		for _, v := range res.VacuityViolations {
			if v.File != "" {
				fmt.Fprintf(&b, "- [%s] %s (%s:%d): %s\n",
					model.SanitizeDisplayText(v.Kind),
					model.SanitizeDisplayText(v.Name),
					model.SanitizeDisplayText(v.File),
					v.Line,
					model.SanitizeDisplayText(v.Detail))
			} else {
				fmt.Fprintf(&b, "- [%s] %s: %s\n",
					model.SanitizeDisplayText(v.Kind),
					model.SanitizeDisplayText(v.Name),
					model.SanitizeDisplayText(v.Detail))
			}
		}
	}

	if len(res.ModelChanges) > 0 {
		b.WriteString("\nModel changes:\n")
		for i := range res.ModelChanges {
			mc := &res.ModelChanges[i]
			writeDiffEntry(mc.Kind, mc.QualifiedName, string(mc.DeclKind), mc.Detail, mc.BaseFile, mc.BaseSummary, mc.HeadFile, mc.HeadSummary)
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
		if fmtName, _ := res.Counterexample.Input["trace_format"].(string); fmtName == "itf" {
			if traceText, _ := res.Counterexample.Input["trace"].(string); strings.TrimSpace(traceText) != "" {
				b.WriteString("  trace (ITF delta):\n")
				for _, line := range strings.Split(strings.TrimRight(traceText, "\n"), "\n") {
					fmt.Fprintf(&b, "    %s\n", model.SanitizeDisplayText(line))
				}
			}
		}
	}

	res.WriteRepairText(&b)
	return b.String()
}
