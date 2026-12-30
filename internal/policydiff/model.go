// Package policydiff evaluates semantic containment (H ⊆ B) for Cedar (.cedar)
// and OPA/Rego (.rego) authorization policies using a pure-Go canonical lattice
// and exact finite-domain + sentinel-witness solver.
package policydiff

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const (
	// SchemaVersion identifies the versioned JSON schema for policy-diff reports.
	SchemaVersion = "latis-policy-diff/v1"
	// DefaultObligationID is the canonical obligation identifier for policy containment.
	DefaultObligationID = "policydiff.containment"
	// ObligationScope identifies the policy containment evaluation semantics version.
	ObligationScope = "policy-containment/v1"
	// EngineName identifies this semantic policy verifier engine in receipt obligations.
	EngineName = "latis-policy-diff"
	// MaxPolicyBytes caps the maximum size of a single .cedar or .rego file in bytes.
	MaxPolicyBytes = 4 * 1024 * 1024
	// MaxPolicyFiles caps the maximum number of policy files scanned in a directory.
	MaxPolicyFiles = 128
	// MaxTotalPolicyBytes caps total policy bytes read across a single comparison side.
	MaxTotalPolicyBytes = 16 * 1024 * 1024
	// MaxSolverNodes caps backtracking nodes per containment query before failing closed.
	MaxSolverNodes = 100000

	sentinelType = "__latis_sentinel_type__"
	sentinelID   = "__latis_sentinel__"
)

var (
	errBudgetExceeded = errors.New("policy containment solver budget exceeded")
	errSymlink        = errors.New("policy path must not be a symlink")
)

// Format selects the authorization policy language evaluated by policydiff.
type Format string

// Format values.
const (
	FormatAuto  Format = "auto"
	FormatCedar Format = "cedar"
	FormatRego  Format = "rego"
)

// ParseFormat parses and validates a policy format flag value.
func ParseFormat(raw string) (Format, error) {
	switch Format(strings.ToLower(strings.TrimSpace(raw))) {
	case "", FormatAuto:
		return FormatAuto, nil
	case FormatCedar:
		return FormatCedar, nil
	case FormatRego:
		return FormatRego, nil
	default:
		return "", fmt.Errorf("invalid policy format %q (valid: auto, cedar, rego)", raw)
	}
}

// IsPolicySourcePath reports whether p is a Cedar (.cedar) or OPA/Rego (.rego) policy file.
func IsPolicySourcePath(p string) bool {
	lower := strings.ToLower(strings.TrimSpace(p))
	return strings.HasSuffix(lower, ".cedar") || strings.HasSuffix(lower, ".rego")
}

// formatForPath infers the policy language from a file extension.
func formatForPath(p string) (Format, bool) {
	lower := strings.ToLower(strings.TrimSpace(p))
	switch {
	case strings.HasSuffix(lower, ".cedar"):
		return FormatCedar, true
	case strings.HasSuffix(lower, ".rego"):
		return FormatRego, true
	default:
		return "", false
	}
}

// Options configures policy containment evaluation.
type Options struct {
	verify       string
	Format       Format
	ObligationID string
	LatisVersion string
}

// RangeOptions configures git-range policy containment evaluation across BaseSHA..HeadSHA.
type RangeOptions struct {
	RepoRoot     string
	RelPath      string
	Format       Format
	BaseSHA      string
	HeadSHA      string
	ObligationID string
	LatisVersion string
}

// Result is the complete `latis-policy-diff/v1` evaluation report and receipt obligation.
type Result struct {
	model.RepairHints
	Schema         string                  `json:"schema"`
	Repo           string                  `json:"repo,omitempty"`
	Path           string                  `json:"path,omitempty"`
	BaseFile       string                  `json:"base_file,omitempty"`
	HeadFile       string                  `json:"head_file,omitempty"`
	BaseSHA        string                  `json:"base_sha,omitempty"`
	HeadSHA        string                  `json:"head_sha,omitempty"`
	Format         Format                  `json:"format"`
	PoliciesBase   int                     `json:"policies_base"`
	PoliciesHead   int                     `json:"policies_head"`
	Outcome        model.CheckOutcome      `json:"outcome"`
	ReasonCode     model.ReasonCode        `json:"reason_code,omitempty"`
	Summary        string                  `json:"summary"`
	Counterexample *model.Counterexample   `json:"counterexample,omitempty"`
	Unsupported    []string                `json:"unsupported,omitempty"`
	Obligation     receipt.ObligationEntry `json:"obligation"`
	ElapsedMS      float64                 `json:"elapsed_ms"`
	Error          string                  `json:"error,omitempty"`
	IOError        bool                    `json:"-"`
	baseDigest     string
	headDigest     string
	hasRego        bool
}

// Effect represents the authorization decision effect of a single policy rule.
type Effect string

// Effect values.
const (
	EffectPermit Effect = "permit"
	EffectForbid Effect = "forbid"
)

// Slot identifies a Cedar request entity slot.
type Slot string

// Slot values.
const (
	SlotPrincipal Slot = "principal"
	SlotAction    Slot = "action"
	SlotResource  Slot = "resource"
)

var allSlots = [3]Slot{SlotPrincipal, SlotAction, SlotResource}

func slotIndex(s Slot) int {
	switch s {
	case SlotPrincipal:
		return 0
	case SlotAction:
		return 1
	case SlotResource:
		return 2
	default:
		return -1
	}
}

// Entity represents a typed Cedar entity identifier (e.g. User::"alice").
type Entity struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

func (e Entity) String() string {
	return fmt.Sprintf("%s::%q", e.Type, e.ID)
}

// ValueKind discriminates canonical typed attribute values.
type ValueKind int

// ValueKind values.
const (
	ValueMissing ValueKind = iota
	ValueSentinel
	ValueBool
	ValueInt
	ValueString
	ValueEntity
)

// Value represents a typed scalar or entity value inside policy predicates and witnesses.
type Value struct {
	Kind   ValueKind
	Bool   bool
	Int    int64
	Str    string
	Entity Entity
}

var missingValue = Value{Kind: ValueMissing}

func boolValue(b bool) Value     { return Value{Kind: ValueBool, Bool: b} }
func intValue(n int64) Value     { return Value{Kind: ValueInt, Int: n} }
func stringValue(s string) Value { return Value{Kind: ValueString, Str: s} }
func entityValue(e Entity) Value { return Value{Kind: ValueEntity, Entity: e} }

// encodeAttrKey encodes structured attribute path segments using collision-free
// byte-length prefixing (`len:seg;...`) so quoted names like "profile.name" never
// collide with nested .profile.name paths or invalid UTF-8 sequences.
func encodeAttrKey(segs []string) string {
	var b strings.Builder
	for _, s := range segs {
		fmt.Fprintf(&b, "%d:%s;", len(s), s)
	}
	return b.String()
}

func decodeAttrKey(encoded string) ([]string, bool) {
	if encoded == "" {
		return nil, false
	}
	var segs []string
	rest := encoded
	for len(rest) > 0 {
		colon := strings.IndexByte(rest, ':')
		if colon <= 0 {
			return nil, false
		}
		n, err := strconv.Atoi(rest[:colon])
		if err != nil || n < 0 {
			return nil, false
		}
		rest = rest[colon+1:]
		if len(rest) < n+1 || rest[n] != ';' {
			return nil, false
		}
		segs = append(segs, rest[:n])
		rest = rest[n+1:]
	}
	if len(segs) == 0 {
		return nil, false
	}
	return segs, true
}

func freshIdentifier(base string, used map[string]bool) string {
	if !used[base] {
		return base
	}
	for i := 1; ; i++ {
		cand := fmt.Sprintf("%s_%d", base, i)
		if !used[cand] {
			return cand
		}
	}
}

func (v Value) equal(other Value) bool {
	if v.Kind != other.Kind {
		return false
	}
	switch v.Kind {
	case ValueMissing, ValueSentinel:
		return true
	case ValueBool:
		return v.Bool == other.Bool
	case ValueInt:
		return v.Int == other.Int
	case ValueString:
		return v.Str == other.Str
	case ValueEntity:
		return v.Entity == other.Entity
	default:
		return false
	}
}

func (v Value) key() string {
	switch v.Kind {
	case ValueMissing:
		return "M"
	case ValueSentinel:
		return "X"
	case ValueBool:
		if v.Bool {
			return "B:1"
		}
		return "B:0"
	case ValueInt:
		return fmt.Sprintf("I:%d", v.Int)
	case ValueString:
		return "S:" + v.Str
	case ValueEntity:
		return "E:" + encodeAttrKey([]string{v.Entity.Type, v.Entity.ID})
	default:
		return "?"
	}
}

func (v Value) display() any {
	switch v.Kind {
	case ValueMissing:
		return "<missing>"
	case ValueSentinel:
		if v.Str != "" {
			return v.Str
		}
		return sentinelID
	case ValueBool:
		return v.Bool
	case ValueInt:
		return v.Int
	case ValueString:
		return v.Str
	case ValueEntity:
		return v.Entity.String()
	default:
		return "<unknown>"
	}
}

// slotConstraint models one Cedar header constraint for principal, action, or resource.
type slotConstraint struct {
	Slot     Slot
	HasIs    bool
	IsType   string
	Op       slotOp
	Entities []Entity
}

type slotOp int

const (
	slotOpAny slotOp = iota
	slotOpEq
	slotOpIn
)

type exprKind int

const (
	exprBool exprKind = iota
	exprNot
	exprAnd
	exprOr
	exprSlotEq
	exprSlotIn
	exprSlotIs
	exprAttrEq
	exprAttrNeq
	exprAttrIn
	exprAttrHas
	exprAttrBareBool
)

// expr represents a canonical modeled boolean predicate inside Cedar when/unless or Rego bodies.
type expr struct {
	Kind     exprKind
	BoolVal  bool
	Left     *expr
	Right    *expr
	Slot     Slot
	Entity   Entity
	Entities []Entity
	TypeName string
	AttrKey  string
	Value    Value
	Values   []Value
}

// rule represents a single normalized permit/allow or forbid/deny rule.
type rule struct {
	ID          string
	Effect      Effect
	Constraints [3]slotConstraint // used for Cedar
	When        []*expr           // Cedar: all must be triTrue; Rego: all must be true
	Unless      []*expr           // Cedar: all must be triFalse
}

// policyBundle holds the parsed canonical rules and diagnostics for one side (base or head).
type policyBundle struct {
	Format       Format
	PackageName  string
	Rules        []rule
	DefaultAllow bool
	HasAllowDecl bool
	DefaultDeny  bool
	HasDenyDecl  bool
	HasAllowRule bool
	HasDenyRule  bool
	Unsupported  []string
	Incomplete   bool
	Files        int
}

func (b *policyBundle) isRegoDenyOnly() bool {
	return b.Format == FormatRego && !b.HasAllowDecl && !b.HasAllowRule && (b.HasDenyRule || b.HasDenyDecl)
}

func (b *policyBundle) ruleCount() int {
	n := len(b.Rules)
	if b.Format == FormatRego && b.HasAllowDecl {
		n++
	}
	if b.Format == FormatRego && b.HasDenyDecl {
		n++
	}
	return n
}

func (b *policyBundle) addUnsupported(tag string, incomplete bool) {
	b.Unsupported = append(b.Unsupported, tag)
	if incomplete {
		b.Incomplete = true
	}
}

// slotValue holds a concrete entity and its ancestor set for evaluation and witness output.
type slotValue struct {
	Entity  Entity
	Parents []Entity
}

func (sv slotValue) matchesIn(target Entity) bool {
	return sv.Entity == target || slices.Contains(sv.Parents, target)
}

// request is a concrete authorization request evaluated directly by evalCedar/evalRego.
type request struct {
	Slots [3]slotValue
	Attrs map[string]Value
}

// decision records the authorization verdict from evaluating a policyBundle on a request.
type decision struct {
	Allowed         bool
	MatchedPermitID string
	MatchedForbidID string
}

type obligationDigestPayload struct {
	ID         string `json:"id"`
	Version    int    `json:"version"`
	Scope      string `json:"scope"`
	BaseDigest string `json:"base_digest,omitempty"`
	HeadDigest string `json:"head_digest,omitempty"`
}

type evidenceDigestPayload struct {
	ObligationDigest     string                     `json:"obligation_digest"`
	Outcome              model.CheckOutcome         `json:"outcome"`
	ReasonCode           model.ReasonCode           `json:"reason_code,omitempty"`
	Coverage             receipt.ObligationCoverage `json:"coverage"`
	Assumptions          []string                   `json:"assumptions,omitempty"`
	CounterexampleDigest string                     `json:"counterexample_digest,omitempty"`
}

func buildObligation(
	opts Options,
	baseDigest, headDigest string,
	outcome model.CheckOutcome,
	reason model.ReasonCode,
	complete bool,
	unsupported []string,
	assumptions []string,
	ce *model.Counterexample,
) receipt.ObligationEntry {
	id := strings.TrimSpace(opts.ObligationID)
	if id == "" {
		id = DefaultObligationID
	}

	coverage := receipt.ObligationCoverage{
		CompleteForScope: complete,
		Unsupported:      unsupported,
	}

	var normAssumptions []string
	if len(assumptions) > 0 {
		normAssumptions = slices.Clone(assumptions)
		slices.Sort(normAssumptions)
		normAssumptions = slices.Compact(normAssumptions)
	}

	semanticsDigest := receipt.SHA256Digest([]byte(ObligationScope))
	obDigest, err := receipt.CanonicalDigest(obligationDigestPayload{
		ID:         id,
		Version:    1,
		Scope:      ObligationScope,
		BaseDigest: baseDigest,
		HeadDigest: headDigest,
	})
	if err != nil {
		obDigest = receipt.SHA256Digest([]byte(id + "|" + baseDigest + "|" + headDigest))
	}

	var ceDigest string
	if ce != nil {
		if d, ceErr := receipt.CanonicalDigest(ce); ceErr == nil {
			ceDigest = d
		}
	}

	evDigest, err := receipt.CanonicalDigest(evidenceDigestPayload{
		ObligationDigest:     obDigest,
		Outcome:              outcome,
		ReasonCode:           reason,
		Coverage:             coverage,
		Assumptions:          normAssumptions,
		CounterexampleDigest: ceDigest,
	})
	if err != nil {
		evDigest = receipt.SHA256Digest([]byte(obDigest + "|" + string(outcome)))
	}

	return receipt.ObligationEntry{
		ID:               id,
		Version:          1,
		ProvenanceClass:  model.ProvenanceIndependentlyVerified,
		Method:           model.MethodSymbolicContainment,
		Outcome:          outcome,
		ReasonCode:       reason,
		Scope:            ObligationScope,
		SemanticsDigest:  semanticsDigest,
		ObligationDigest: obDigest,
		Engine: receipt.ObligationEngine{
			Name:    EngineName,
			Version: strings.TrimSpace(opts.LatisVersion),
		},
		Coverage:    coverage,
		Assumptions: normAssumptions,
		Evidence: receipt.ObligationEvidence{
			Kind:   model.EvidenceReplayableObligation,
			Digest: evDigest,
		},
		CounterexampleDigest: ceDigest,
	}
}

// RenderText formats a policy-diff Result as plain decision-first terminal text
// legible within 80 columns without ANSI escape sequences.
func RenderText(res Result) string {
	var b strings.Builder

	outcomeLabel := model.SanitizeDisplayText(strings.ToUpper(string(res.Outcome)))
	if outcomeLabel == "" {
		outcomeLabel = "UNKNOWN"
	}

	switch res.Outcome {
	case model.OutcomeProven:
		fmt.Fprintf(&b, "Policy containment diff: %s (H ⊆ B)\n", outcomeLabel)
	case model.OutcomeDisproven:
		fmt.Fprintf(&b, "Policy containment diff: %s (widening found)\n", outcomeLabel)
	default:
		if res.ReasonCode != "" {
			fmt.Fprintf(&b, "Policy containment diff: %s (reason=%s)\n", outcomeLabel, model.SanitizeDisplayText(string(res.ReasonCode)))
		} else {
			fmt.Fprintf(&b, "Policy containment diff: %s\n", outcomeLabel)
		}
	}

	if res.Format != "" {
		fmt.Fprintf(&b, "Format: %s\n", model.SanitizeDisplayText(string(res.Format)))
	}
	if res.Path != "" {
		fmt.Fprintf(&b, "Path: %s\n", model.SanitizeDisplayText(res.Path))
	}
	if res.BaseFile != "" {
		fmt.Fprintf(&b, "Base file: %s\n", model.SanitizeDisplayText(res.BaseFile))
	}
	if res.HeadFile != "" {
		fmt.Fprintf(&b, "Head file: %s\n", model.SanitizeDisplayText(res.HeadFile))
	}
	if res.BaseSHA != "" {
		fmt.Fprintf(&b, "Base SHA: %s\n", model.SanitizeDisplayText(res.BaseSHA))
	}
	if res.HeadSHA != "" {
		fmt.Fprintf(&b, "Head SHA: %s\n", model.SanitizeDisplayText(res.HeadSHA))
	}
	obID := res.Obligation.ID
	if obID == "" {
		obID = DefaultObligationID
	}
	fmt.Fprintf(&b, "Obligation: %s\n", model.SanitizeDisplayText(obID))
	fmt.Fprintf(&b, "Rules: base=%d head=%d (%.1f ms)\n", res.PoliciesBase, res.PoliciesHead, res.ElapsedMS)

	switch {
	case res.Obligation.Coverage.CompleteForScope:
		b.WriteString("Coverage: complete\n")
	case len(res.Unsupported) > 0:
		fmt.Fprintf(&b, "Coverage: incomplete (%d unsupported)\n", len(res.Unsupported))
		for _, u := range res.Unsupported {
			fmt.Fprintf(&b, "  - %s\n", model.SanitizeDisplayText(u))
		}
	default:
		b.WriteString("Coverage: incomplete\n")
	}

	if res.Summary != "" && res.Outcome != model.OutcomeProven {
		fmt.Fprintf(&b, "Summary: %s\n", model.SanitizeDisplayText(res.Summary))
	}
	if res.Error != "" {
		fmt.Fprintf(&b, "Error: %s\n", model.SanitizeDisplayText(res.Error))
	}

	if res.Counterexample != nil {
		b.WriteString("\nCounterexample:\n")
		fmt.Fprintf(&b, "  Summary: %s\n", model.SanitizeDisplayText(res.Counterexample.Summary))
		if inputJSON := model.FormatCounterexampleInputJSON(res.Counterexample.Input, model.MaxCounterexampleInputJSONBytes); inputJSON != "" {
			fmt.Fprintf(&b, "  Input: %s\n", model.SanitizeDisplayText(inputJSON))
		}
		if res.Counterexample.BaseResult != "" {
			fmt.Fprintf(&b, "  Base: %s\n", model.SanitizeDisplayText(res.Counterexample.BaseResult))
		}
		if res.Counterexample.HeadResult != "" {
			fmt.Fprintf(&b, "  Head: %s\n", model.SanitizeDisplayText(res.Counterexample.HeadResult))
		}
		fmt.Fprintf(&b, "  Reproducible: %t\n", res.Counterexample.ReproducibleInEvaluator)
	}
	res.WriteRepairText(&b)
	return b.String()
}
