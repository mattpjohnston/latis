package agentpolicy

import (
	"slices"
	"strings"
)

// Decision reason codes returned by CompiledPolicy.Evaluate.
const (
	ReasonAllowed              = "allowed"
	ReasonInvalidPolicy        = "invalid_policy"
	ReasonUnknownTool          = "unknown_tool"
	ReasonMaxToolCallsExceeded = "max_tool_calls_exceeded"
	ReasonReadOnly             = "read_only"
	ReasonToolDenied           = "tool_denied"
	ReasonToolNotAllowed       = "tool_not_allowed"
	ReasonInvalidPath          = "invalid_path"
	ReasonOutsideWriteScope    = "outside_write_scope"
	ReasonMaxFileBytesExceeded = "max_file_bytes_exceeded"
	ReasonApprovalRequired     = "approval_required"
)

// RuleStep identifies a numbered step in the fail-closed policy evaluation precedence.
type RuleStep int

// Ordered policy evaluation precedence steps (1 through 11).
const (
	StepInvalidPolicy RuleStep = iota + 1
	StepUnknownTool
	StepMaxToolCalls
	StepReadOnly
	StepToolDenied
	StepToolNotAllowed
	StepInvalidPath
	StepOutsideWriteScope
	StepMaxFileBytes
	StepApprovalRequired
	StepAllow
)

type decisionRuleSpec struct {
	step       RuleStep
	reasonCode string
	allowed    bool
	smtIdent   string
	smtCond    string
}

// decisionRuleTable is the single source of truth for policy decision precedence,
// reason codes, and automated SMT-LIB emission in EmitProof8cSMTLIB.
var decisionRuleTable = []decisionRuleSpec{
	{
		step:       StepInvalidPolicy,
		reasonCode: ReasonInvalidPolicy,
		allowed:    false,
		smtIdent:   "ap_r_invalid_policy",
		smtCond:    "(not policy_valid)",
	},
	{
		step:       StepUnknownTool,
		reasonCode: ReasonUnknownTool,
		allowed:    false,
		smtIdent:   "ap_r_unknown_tool",
		smtCond:    "(not (ap_is_known_tool tool))",
	},
	{
		step:       StepMaxToolCalls,
		reasonCode: ReasonMaxToolCallsExceeded,
		allowed:    false,
		smtIdent:   "ap_r_max_tool_calls_exceeded",
		smtCond:    "(or (<= call_index 0) (> call_index eff_max_calls))",
	},
	{
		step:       StepReadOnly,
		reasonCode: ReasonReadOnly,
		allowed:    false,
		smtIdent:   "ap_r_read_only",
		smtCond:    "(and read_only (ap_is_mutating_tool tool))",
	},
	{
		step:       StepToolDenied,
		reasonCode: ReasonToolDenied,
		allowed:    false,
		smtIdent:   "ap_r_tool_denied",
		smtCond:    "tool_denied",
	},
	{
		step:       StepToolNotAllowed,
		reasonCode: ReasonToolNotAllowed,
		allowed:    false,
		smtIdent:   "ap_r_tool_not_allowed",
		smtCond:    "(and has_allowlist (not tool_allowed))",
	},
	{
		step:       StepInvalidPath,
		reasonCode: ReasonInvalidPath,
		allowed:    false,
		smtIdent:   "ap_r_invalid_path",
		smtCond:    "(and (ap_is_path_bearing tool has_target_path) (not path_valid))",
	},
	{
		step:       StepOutsideWriteScope,
		reasonCode: ReasonOutsideWriteScope,
		allowed:    false,
		smtIdent:   "ap_r_outside_write_scope",
		smtCond:    "(and (ap_is_file_mutating_tool tool) (not in_write_scope))",
	},
	{
		step:       StepMaxFileBytes,
		reasonCode: ReasonMaxFileBytesExceeded,
		allowed:    false,
		smtIdent:   "ap_r_max_file_bytes_exceeded",
		smtCond:    "(or (< file_bytes 0) (> file_bytes eff_max_bytes))",
	},
	{
		step:       StepApprovalRequired,
		reasonCode: ReasonApprovalRequired,
		allowed:    false,
		smtIdent:   "ap_r_approval_required",
		smtCond:    "(and approval_required (not approved))",
	},
	{
		step:       StepAllow,
		reasonCode: ReasonAllowed,
		allowed:    true,
		smtIdent:   "ap_r_allowed",
		smtCond:    "",
	},
}

func isKnownReasonCode(code string) bool {
	for _, r := range decisionRuleTable {
		if r.reasonCode == code {
			return true
		}
	}
	return false
}

// CompiledPolicy is an immutable, pre-validated policy ready for fail-closed evaluation.
type CompiledPolicy struct {
	compiled              bool
	policy                Policy
	readOnly              bool
	hasAllowlist          bool
	allowedTools          map[string]bool
	deniedTools           map[string]bool
	requireApprovalFor    map[string]bool
	writeGlobs            []string
	writeGlobSegs         [][]string
	effectiveMaxFileBytes int
	effectiveMaxToolCalls int
}

// Compile validates p and returns an immutable CompiledPolicy for runtime evaluation.
func Compile(p Policy) (*CompiledPolicy, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}

	effBytes := p.MaxFileBytes
	if effBytes == 0 {
		effBytes = DefaultMaxFileBytes
	}
	effCalls := p.MaxToolCalls
	if effCalls == 0 {
		effCalls = DefaultMaxToolCalls
	}

	allowed := make(map[string]bool, len(p.AllowedTools))
	for _, t := range p.AllowedTools {
		allowed[t] = true
	}
	denied := make(map[string]bool, len(p.DeniedTools))
	for _, t := range p.DeniedTools {
		denied[t] = true
	}
	approval := make(map[string]bool, len(p.RequireApprovalFor))
	for _, t := range p.RequireApprovalFor {
		approval[t] = true
	}

	globs := canonicalSortedSet(p.WriteGlobs)
	globSegs := make([][]string, len(globs))
	for i, g := range globs {
		globSegs[i] = strings.Split(g, "/")
	}

	copied := Policy{
		Schema:             p.Schema,
		ReadOnly:           p.ReadOnly,
		AllowedTools:       slices.Clone(p.AllowedTools),
		DeniedTools:        slices.Clone(p.DeniedTools),
		WriteGlobs:         slices.Clone(p.WriteGlobs),
		RequireApprovalFor: slices.Clone(p.RequireApprovalFor),
		MaxFileBytes:       p.MaxFileBytes,
		MaxToolCalls:       p.MaxToolCalls,
	}

	return &CompiledPolicy{
		compiled:              true,
		policy:                copied,
		readOnly:              p.ReadOnly,
		hasAllowlist:          len(allowed) > 0,
		allowedTools:          allowed,
		deniedTools:           denied,
		requireApprovalFor:    approval,
		writeGlobs:            globs,
		writeGlobSegs:         globSegs,
		effectiveMaxFileBytes: effBytes,
		effectiveMaxToolCalls: effCalls,
	}, nil
}

// Policy returns a defensive copy of the underlying Policy.
func (c *CompiledPolicy) Policy() Policy {
	if c == nil || !c.compiled {
		return Policy{}
	}
	return Policy{
		Schema:             c.policy.Schema,
		ReadOnly:           c.policy.ReadOnly,
		AllowedTools:       slices.Clone(c.policy.AllowedTools),
		DeniedTools:        slices.Clone(c.policy.DeniedTools),
		WriteGlobs:         slices.Clone(c.policy.WriteGlobs),
		RequireApprovalFor: slices.Clone(c.policy.RequireApprovalFor),
		MaxFileBytes:       c.policy.MaxFileBytes,
		MaxToolCalls:       c.policy.MaxToolCalls,
	}
}

// EffectiveMaxFileBytes returns the effective per-action file byte limit (defaulting to DefaultMaxFileBytes).
func (c *CompiledPolicy) EffectiveMaxFileBytes() int {
	if c == nil || !c.compiled {
		return 0
	}
	return c.effectiveMaxFileBytes
}

// EffectiveMaxToolCalls returns the effective per-run tool call limit (defaulting to DefaultMaxToolCalls).
func (c *CompiledPolicy) EffectiveMaxToolCalls() int {
	if c == nil || !c.compiled {
		return 0
	}
	return c.effectiveMaxToolCalls
}

// Evaluate applies the fail-closed 11-step precedence table to req.
func (c *CompiledPolicy) Evaluate(req ActionRequest) Decision {
	for _, rule := range decisionRuleTable {
		if c.matchesRule(rule.step, req) {
			return Decision{Allowed: rule.allowed, ReasonCode: rule.reasonCode}
		}
	}
	return Decision{Allowed: false, ReasonCode: ReasonInvalidPolicy}
}

func (c *CompiledPolicy) matchesRule(step RuleStep, req ActionRequest) bool {
	switch step {
	case StepInvalidPolicy:
		return c == nil || !c.compiled
	case StepUnknownTool:
		return !IsKnownTool(req.Tool)
	case StepMaxToolCalls:
		return req.CallIndex <= 0 || req.CallIndex > c.effectiveMaxToolCalls
	case StepReadOnly:
		return c.readOnly && IsMutatingTool(req.Tool)
	case StepToolDenied:
		return c.deniedTools[req.Tool]
	case StepToolNotAllowed:
		return c.hasAllowlist && !c.allowedTools[req.Tool]
	case StepInvalidPath:
		if !isPathBearingTool(req.Tool, req.TargetPath) {
			return false
		}
		_, err := NormalizeRelPath(req.TargetPath)
		return err != nil
	case StepOutsideWriteScope:
		if !IsFileMutatingTool(req.Tool) {
			return false
		}
		return !c.matchesWriteScope(req.TargetPath)
	case StepMaxFileBytes:
		return req.FileBytes < 0 || req.FileBytes > c.effectiveMaxFileBytes
	case StepApprovalRequired:
		return c.requireApprovalFor[req.Tool] && !req.Approved
	case StepAllow:
		return true
	default:
		return false
	}
}

func (c *CompiledPolicy) matchesWriteScope(normPath string) bool {
	if len(c.writeGlobSegs) == 0 {
		return false
	}
	pathSegs := strings.Split(normPath, "/")
	for _, patSegs := range c.writeGlobSegs {
		if matchSegments(patSegs, pathSegs) {
			return true
		}
	}
	return false
}

func (c *CompiledPolicy) toolEnabled(tool string) bool {
	if c == nil || !c.compiled || !IsKnownTool(tool) {
		return false
	}
	if c.readOnly && IsMutatingTool(tool) {
		return false
	}
	if c.deniedTools[tool] {
		return false
	}
	if c.hasAllowlist && !c.allowedTools[tool] {
		return false
	}
	return true
}
