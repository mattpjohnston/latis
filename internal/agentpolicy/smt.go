package agentpolicy

import (
	"fmt"
	"strings"
)

// EmitProof8cSMTLIB generates the SMT-LIB 2.6 formal specification fragment for Proof 8c
// directly from the canonical tool definitions and decisionRuleTable in decision.go.
// Each obligation is isolated in a (push)/(pop) scope so the block embeds cleanly into
// formal/policy_invariants.smt2 or executes standalone when prefixed with (set-logic ALL).
func EmitProof8cSMTLIB() string {
	var b strings.Builder

	b.WriteString("; BEGIN GENERATED: proof_8c\n")
	b.WriteString("; =============================================================================\n")
	b.WriteString("; THEOREM 8c: Agent Policy Fail-Closed Evaluation & Semantic Non-Expansion\n")
	b.WriteString("; Source: internal/agentpolicy/decision.go (decisionRuleTable, Evaluate),\n")
	b.WriteString(";         internal/agentpolicy/diff.go (ComparePolicies)\n")
	b.WriteString("; =============================================================================\n\n")

	// Emit APTool datatype directly from canonicalKnownTools.
	b.WriteString("(declare-datatype APTool (\n")
	for _, tool := range canonicalKnownTools {
		fmt.Fprintf(&b, "  (ap_tool_%s)\n", tool)
	}
	b.WriteString("  (ap_tool_unknown)\n")
	b.WriteString("))\n\n")

	// Emit APReason datatype directly from decisionRuleTable.
	b.WriteString("(declare-datatype APReason (\n")
	for _, rule := range decisionRuleTable {
		fmt.Fprintf(&b, "  (%s)\n", rule.smtIdent)
	}
	b.WriteString("))\n\n")

	// Emit tool classification helpers directly from Go predicates.
	b.WriteString("(define-fun ap_is_known_tool ((t APTool)) Bool\n")
	b.WriteString("  (not (= t ap_tool_unknown)))\n\n")

	writeToolPredicate(&b, "ap_is_mutating_tool", IsMutatingTool)
	writeToolPredicate(&b, "ap_is_file_mutating_tool", IsFileMutatingTool)

	b.WriteString("(define-fun ap_is_path_bearing ((t APTool) (has_target_path Bool)) Bool\n")
	b.WriteString("  (or")
	for _, tool := range canonicalKnownTools {
		if isPathBearingTool(tool, "") {
			fmt.Fprintf(&b, "\n      (= t ap_tool_%s)", tool)
		}
	}
	fmt.Fprintf(&b, "\n      (and (= t ap_tool_%s) has_target_path)))\n\n", toolListFiles)

	fmt.Fprintf(&b, "(define-fun ap_effective_max_bytes ((raw Int)) Int\n  (ite (= raw 0) %d raw))\n\n", DefaultMaxFileBytes)
	fmt.Fprintf(&b, "(define-fun ap_effective_max_calls ((raw Int)) Int\n  (ite (= raw 0) %d raw))\n\n", DefaultMaxToolCalls)

	// Emit ap_eval_reason directly from decisionRuleTable in exact precedence order.
	b.WriteString("(define-fun ap_eval_reason\n")
	b.WriteString("  ((policy_valid Bool)\n")
	b.WriteString("   (read_only Bool)\n")
	b.WriteString("   (has_allowlist Bool)\n")
	b.WriteString("   (tool_allowed Bool)\n")
	b.WriteString("   (tool_denied Bool)\n")
	b.WriteString("   (in_write_scope Bool)\n")
	b.WriteString("   (approval_required Bool)\n")
	b.WriteString("   (max_file_bytes Int)\n")
	b.WriteString("   (max_tool_calls Int)\n")
	b.WriteString("   (tool APTool)\n")
	b.WriteString("   (has_target_path Bool)\n")
	b.WriteString("   (path_valid Bool)\n")
	b.WriteString("   (file_bytes Int)\n")
	b.WriteString("   (call_index Int)\n")
	b.WriteString("   (approved Bool)) APReason\n")
	b.WriteString("  (let ((eff_max_bytes (ap_effective_max_bytes max_file_bytes))\n")
	b.WriteString("        (eff_max_calls (ap_effective_max_calls max_tool_calls)))\n")
	writeDecisionRuleITE(&b, decisionRuleTable)
	b.WriteString("))\n\n")

	b.WriteString("(define-fun ap_allows\n")
	b.WriteString("  ((policy_valid Bool)\n")
	b.WriteString("   (read_only Bool)\n")
	b.WriteString("   (has_allowlist Bool)\n")
	b.WriteString("   (tool_allowed Bool)\n")
	b.WriteString("   (tool_denied Bool)\n")
	b.WriteString("   (in_write_scope Bool)\n")
	b.WriteString("   (approval_required Bool)\n")
	b.WriteString("   (max_file_bytes Int)\n")
	b.WriteString("   (max_tool_calls Int)\n")
	b.WriteString("   (tool APTool)\n")
	b.WriteString("   (has_target_path Bool)\n")
	b.WriteString("   (path_valid Bool)\n")
	b.WriteString("   (file_bytes Int)\n")
	b.WriteString("   (call_index Int)\n")
	b.WriteString("   (approved Bool)) Bool\n")
	b.WriteString("  (= (ap_eval_reason policy_valid read_only has_allowlist tool_allowed tool_denied\n")
	b.WriteString("                     in_write_scope approval_required max_file_bytes max_tool_calls\n")
	b.WriteString("                     tool has_target_path path_valid file_bytes call_index approved)\n")
	b.WriteString("     ap_r_allowed))\n\n")

	b.WriteString("(define-fun ap_tool_enabled\n")
	b.WriteString("  ((read_only Bool)\n")
	b.WriteString("   (has_allowlist Bool)\n")
	b.WriteString("   (tool_allowed Bool)\n")
	b.WriteString("   (tool_denied Bool)\n")
	b.WriteString("   (tool APTool)) Bool\n")
	b.WriteString("  (and (ap_is_known_tool tool)\n")
	b.WriteString("       (not (and read_only (ap_is_mutating_tool tool)))\n")
	b.WriteString("       (not tool_denied)\n")
	b.WriteString("       (or (not has_allowlist) tool_allowed)))\n\n")

	// Obligation 1: Reachability witness (sat).
	b.WriteString("; Context 8c: Reachability witness confirming allowed and denied paths are non-vacuous.\n")
	b.WriteString("(push)\n")
	b.WriteString("(assert (and\n")
	b.WriteString("  (ap_allows true true false false false false false 0 0 ap_tool_read_file true true 1024 1 false)\n")
	b.WriteString("  (ap_allows true false true true false true true 0 0 ap_tool_write_file true true 1024 1 true)\n")
	b.WriteString("  (ap_allows true true false false false false false 0 0 ap_tool_list_files false false 0 1 false)\n")
	b.WriteString("  (= (ap_eval_reason true false true true true true false 0 0 ap_tool_write_file true true 10 1 true)\n")
	b.WriteString("     ap_r_tool_denied)\n")
	b.WriteString("  (= (ap_eval_reason true true false false false false false 0 0 ap_tool_shell_exec false false 0 1 true)\n")
	b.WriteString("     ap_r_read_only)))\n")
	b.WriteString("(echo \"OBLIGATION:ctx_8c_agent_policy_witness\")\n")
	b.WriteString("(check-sat)\n")
	b.WriteString("(pop)\n\n")

	// Obligation 2: Fail-closed soundness (unsat).
	b.WriteString("; Proof 8c-1: Every fail-closed rule in decisionRuleTable always denies, and allow implies all guards pass.\n")
	b.WriteString("(push)\n")
	b.WriteString("(declare-const policy_valid Bool)\n")
	b.WriteString("(declare-const read_only Bool)\n")
	b.WriteString("(declare-const has_allowlist Bool)\n")
	b.WriteString("(declare-const tool_allowed Bool)\n")
	b.WriteString("(declare-const tool_denied Bool)\n")
	b.WriteString("(declare-const in_write_scope Bool)\n")
	b.WriteString("(declare-const approval_required Bool)\n")
	b.WriteString("(declare-const max_file_bytes Int)\n")
	b.WriteString("(declare-const max_tool_calls Int)\n")
	b.WriteString("(declare-const tool APTool)\n")
	b.WriteString("(declare-const has_target_path Bool)\n")
	b.WriteString("(declare-const path_valid Bool)\n")
	b.WriteString("(declare-const file_bytes Int)\n")
	b.WriteString("(declare-const call_index Int)\n")
	b.WriteString("(declare-const approved Bool)\n\n")
	b.WriteString("(define-fun eff_max_bytes () Int (ap_effective_max_bytes max_file_bytes))\n")
	b.WriteString("(define-fun eff_max_calls () Int (ap_effective_max_calls max_tool_calls))\n")
	b.WriteString("(define-fun allows () Bool\n")
	b.WriteString("  (ap_allows policy_valid read_only has_allowlist tool_allowed tool_denied\n")
	b.WriteString("             in_write_scope approval_required max_file_bytes max_tool_calls\n")
	b.WriteString("             tool has_target_path path_valid file_bytes call_index approved))\n\n")
	b.WriteString("(assert (not\n")
	b.WriteString("  (and\n")
	for _, rule := range decisionRuleTable {
		if rule.allowed {
			continue
		}
		fmt.Fprintf(&b, "    (=> %s (not allows))\n", rule.smtCond)
	}
	b.WriteString("    (=> allows\n")
	b.WriteString("        (and")
	for _, rule := range decisionRuleTable {
		if rule.allowed {
			continue
		}
		fmt.Fprintf(&b, "\n          (not %s)", rule.smtCond)
	}
	b.WriteString(")))))\n")
	b.WriteString("(echo \"OBLIGATION:proof_8c_agent_policy_fail_closed\")\n")
	b.WriteString("(check-sat)\n")
	b.WriteString("(pop)\n\n")

	// Obligation 3: Semantic non-expansion soundness (unsat).
	b.WriteString("; Proof 8c-2: Non-expansion predicates guarantee (head_allows => base_allows) for all concrete requests.\n")
	b.WriteString("(push)\n")
	b.WriteString("(declare-const base_valid Bool)\n")
	b.WriteString("(declare-const base_read_only Bool)\n")
	b.WriteString("(declare-const base_has_allowlist Bool)\n")
	b.WriteString("(declare-const base_tool_allowed Bool)\n")
	b.WriteString("(declare-const base_tool_denied Bool)\n")
	b.WriteString("(declare-const base_in_write_scope Bool)\n")
	b.WriteString("(declare-const base_approval_required Bool)\n")
	b.WriteString("(declare-const base_max_file_bytes Int)\n")
	b.WriteString("(declare-const base_max_tool_calls Int)\n")
	b.WriteString("(declare-const head_valid Bool)\n")
	b.WriteString("(declare-const head_read_only Bool)\n")
	b.WriteString("(declare-const head_has_allowlist Bool)\n")
	b.WriteString("(declare-const head_tool_allowed Bool)\n")
	b.WriteString("(declare-const head_tool_denied Bool)\n")
	b.WriteString("(declare-const head_in_write_scope Bool)\n")
	b.WriteString("(declare-const head_approval_required Bool)\n")
	b.WriteString("(declare-const head_max_file_bytes Int)\n")
	b.WriteString("(declare-const head_max_tool_calls Int)\n")
	b.WriteString("(declare-const tool APTool)\n")
	b.WriteString("(declare-const has_target_path Bool)\n")
	b.WriteString("(declare-const path_valid Bool)\n")
	b.WriteString("(declare-const file_bytes Int)\n")
	b.WriteString("(declare-const call_index Int)\n")
	b.WriteString("(declare-const approved Bool)\n\n")
	b.WriteString("(define-fun base_enabled () Bool\n")
	b.WriteString("  (ap_tool_enabled base_read_only base_has_allowlist base_tool_allowed base_tool_denied tool))\n")
	b.WriteString("(define-fun head_enabled () Bool\n")
	b.WriteString("  (ap_tool_enabled head_read_only head_has_allowlist head_tool_allowed head_tool_denied tool))\n")
	b.WriteString("(define-fun base_allows () Bool\n")
	b.WriteString("  (ap_allows base_valid base_read_only base_has_allowlist base_tool_allowed base_tool_denied\n")
	b.WriteString("             base_in_write_scope base_approval_required base_max_file_bytes base_max_tool_calls\n")
	b.WriteString("             tool has_target_path path_valid file_bytes call_index approved))\n")
	b.WriteString("(define-fun head_allows () Bool\n")
	b.WriteString("  (ap_allows head_valid head_read_only head_has_allowlist head_tool_allowed head_tool_denied\n")
	b.WriteString("             head_in_write_scope head_approval_required head_max_file_bytes head_max_tool_calls\n")
	b.WriteString("             tool has_target_path path_valid file_bytes call_index approved))\n")
	b.WriteString("(define-fun per_tool_non_expansion () Bool\n")
	b.WriteString("  (and base_valid\n")
	b.WriteString("       head_valid\n")
	b.WriteString("       (>= base_max_file_bytes 0)\n")
	b.WriteString("       (>= head_max_file_bytes 0)\n")
	b.WriteString("       (>= base_max_tool_calls 0)\n")
	b.WriteString("       (>= head_max_tool_calls 0)\n")
	b.WriteString("       (=> head_enabled base_enabled)\n")
	b.WriteString("       (=> head_enabled (=> (ap_is_file_mutating_tool tool) (=> head_in_write_scope base_in_write_scope)))\n")
	b.WriteString("       (=> head_enabled (=> base_approval_required head_approval_required))\n")
	b.WriteString("       (=> head_enabled (<= (ap_effective_max_bytes head_max_file_bytes) (ap_effective_max_bytes base_max_file_bytes)))\n")
	b.WriteString("       (=> head_enabled (<= (ap_effective_max_calls head_max_tool_calls) (ap_effective_max_calls base_max_tool_calls)))))\n")
	b.WriteString("(define-fun global_monotonic_refinement () Bool\n")
	b.WriteString("  (and base_valid\n")
	b.WriteString("       head_valid\n")
	b.WriteString("       (>= base_max_file_bytes 0)\n")
	b.WriteString("       (>= head_max_file_bytes 0)\n")
	b.WriteString("       (>= base_max_tool_calls 0)\n")
	b.WriteString("       (>= head_max_tool_calls 0)\n")
	b.WriteString("       (=> base_read_only head_read_only)\n")
	b.WriteString("       (=> base_tool_denied head_tool_denied)\n")
	b.WriteString("       (=> (or (not head_has_allowlist) head_tool_allowed)\n")
	b.WriteString("           (or (not base_has_allowlist) base_tool_allowed))\n")
	b.WriteString("       (=> head_in_write_scope base_in_write_scope)\n")
	b.WriteString("       (=> base_approval_required head_approval_required)\n")
	b.WriteString("       (<= (ap_effective_max_bytes head_max_file_bytes) (ap_effective_max_bytes base_max_file_bytes))\n")
	b.WriteString("       (<= (ap_effective_max_calls head_max_tool_calls) (ap_effective_max_calls base_max_tool_calls))))\n\n")
	b.WriteString("(assert (not\n")
	b.WriteString("  (and\n")
	b.WriteString("    (=> per_tool_non_expansion (=> head_allows base_allows))\n")
	b.WriteString("    (=> global_monotonic_refinement per_tool_non_expansion)\n")
	b.WriteString("    (=> global_monotonic_refinement (=> head_allows base_allows)))))\n")
	b.WriteString("(echo \"OBLIGATION:proof_8c_non_expansion_soundness\")\n")
	b.WriteString("(check-sat)\n")
	b.WriteString("(pop)\n")
	b.WriteString("; END GENERATED: proof_8c\n")

	return b.String()
}

func writeToolPredicate(b *strings.Builder, name string, pred func(string) bool) {
	fmt.Fprintf(b, "(define-fun %s ((t APTool)) Bool\n  (or", name)
	for _, tool := range canonicalKnownTools {
		if pred(tool) {
			fmt.Fprintf(b, "\n      (= t ap_tool_%s)", tool)
		}
	}
	b.WriteString("))\n\n")
}

func writeDecisionRuleITE(b *strings.Builder, rules []decisionRuleSpec) {
	depth := 0
	for _, rule := range rules {
		if rule.allowed {
			fmt.Fprintf(b, "    %s", rule.smtIdent)
			break
		}
		fmt.Fprintf(b, "    (ite %s %s\n", rule.smtCond, rule.smtIdent)
		depth++
	}
	for range depth {
		b.WriteByte(')')
	}
}
