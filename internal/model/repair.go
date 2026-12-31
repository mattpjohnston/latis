package model

import (
	"fmt"
	"strings"
)

// TriageKind classifies what the evidence establishes. An inconclusive check
// cannot diagnose an induction gap without a separate bounded check.
type TriageKind string

// TriageKind values.
const (
	TriageReachableViolation           TriageKind = "reachable_violation"
	TriageInductiveStrengtheningNeeded TriageKind = "inductive_strengthening_needed"
	TriageSpecWeakened                 TriageKind = "spec_weakened"
	TriageModelChanged                 TriageKind = "model_changed"
	TriageSolverUnknown                TriageKind = "solver_unknown"
)

// IsValid reports whether k is a defined triage classification.
func (k TriageKind) IsValid() bool {
	switch k {
	case TriageReachableViolation, TriageInductiveStrengtheningNeeded, TriageSpecWeakened, TriageModelChanged, TriageSolverUnknown:
		return true
	default:
		return false
	}
}

// RepairHints belong to the report. The counterexample itself is hashed into
// receipts and must remain independent of local paths and advice wording.
type RepairHints struct {
	Fix    string     `json:"fix,omitempty"`
	Verify string     `json:"verify,omitempty"`
	Breaks string     `json:"breaks,omitempty"`
	Triage TriageKind `json:"triage,omitempty"`
}

// WriteRepairText keeps the rerun command on one copyable line.
func (h RepairHints) WriteRepairText(b *strings.Builder) {
	for _, field := range [...]struct{ label, value string }{
		{"Triage", string(h.Triage)}, {"Fix", h.Fix}, {"Breaks", h.Breaks}, {"Verify", h.Verify},
	} {
		if field.value != "" {
			fmt.Fprintf(b, "  %s: %s\n", field.label, SanitizeDisplayText(field.value))
		}
	}
}

// ShellArg quotes one literal POSIX shell argument for a suggested command.
func ShellArg(s string) string {
	safe := s != ""
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '/' || c == '.' || c == '_' || c == '-' || c == ':' {
			continue
		}
		safe = false
		break
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ProofCommand retains the input scope and execution boundary of a proof run.
// Output paths are deliberately excluded so reruns cannot overwrite artifacts.
type ProofCommand struct {
	Name, Path, Repo, Base, Head, ObligationID string
	NoExec                                     bool
}

// Rerun returns a command with each adapter-specific argument quoted separately.
func (c ProofCommand) Rerun(args ...string) string {
	var b strings.Builder
	b.WriteString("latis proof ")
	b.WriteString(ShellArg(c.Name))
	if p := c.Path; p != "" {
		if p == "help" || strings.HasPrefix(p, "-") {
			p = "./" + p
		}
		b.WriteByte(' ')
		b.WriteString(ShellArg(p))
	}
	for _, arg := range args {
		b.WriteByte(' ')
		b.WriteString(ShellArg(arg))
	}
	for _, flag := range [...]struct{ name, value string }{
		{" --repo ", c.Repo}, {" --base ", c.Base}, {" --head ", c.Head}, {" --obligation-id ", c.ObligationID},
	} {
		if flag.value != "" {
			b.WriteString(flag.name)
			b.WriteString(ShellArg(flag.value))
		}
	}
	if c.NoExec {
		b.WriteString(" --no-exec")
	}
	return b.String()
}
