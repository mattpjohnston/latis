package output

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// RenderScanText formats a ScanResult as plain native terminal text without ANSI colour
// or column alignment dependencies.
func RenderScanText(res *model.ScanResult) string {
	var b strings.Builder
	exclusions := scanExclusionParts(res)
	if len(res.ActiveFindings) == 0 {
		if len(exclusions) > 0 {
			fmt.Fprintf(&b, "Clean: 0 active findings (%s)\n", strings.Join(exclusions, ", "))
		} else {
			b.WriteString("Clean: 0 active findings\n")
		}
	} else {
		var errCount, warnCount, noteCount int
		for _, f := range res.ActiveFindings {
			switch f.Severity {
			case model.SeverityError:
				errCount++
			case model.SeverityWarning:
				warnCount++
			case model.SeverityNote:
				noteCount++
			default:
			}
		}
		var parts []string
		if errCount > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", errCount, pluralize(errCount, "error", "errors")))
		}
		if warnCount > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", warnCount, pluralize(warnCount, "warning", "warnings")))
		}
		if noteCount > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", noteCount, pluralize(noteCount, "note", "notes")))
		}
		if len(parts) > 0 {
			fmt.Fprintf(&b, "Findings: %d active (%s)\n", len(res.ActiveFindings), strings.Join(parts, ", "))
		} else {
			fmt.Fprintf(&b, "Findings: %d active\n", len(res.ActiveFindings))
		}
	}

	if res.Repo != "" {
		fmt.Fprintf(&b, "Target: %s\n", model.SanitizeDisplayText(res.Repo))
	}
	switch {
	case res.CommitSHA != "" && res.WorkingTreeDirty:
		fmt.Fprintf(&b, "Revision: %s (working tree dirty)\n", model.SanitizeDisplayText(res.CommitSHA))
	case res.CommitSHA != "":
		fmt.Fprintf(&b, "Revision: %s\n", model.SanitizeDisplayText(res.CommitSHA))
	case res.WorkingTreeDirty:
		b.WriteString("Revision: uncommitted (working tree dirty)\n")
	}
	if res.Policy != "" {
		if res.Pack != "" {
			fmt.Fprintf(&b, "Policy: %s, pack: %s\n", model.SanitizeDisplayText(res.Policy), model.SanitizeDisplayText(string(res.Pack)))
		} else {
			fmt.Fprintf(&b, "Policy: %s\n", model.SanitizeDisplayText(res.Policy))
		}
	} else if res.Pack != "" {
		fmt.Fprintf(&b, "Pack: %s\n", model.SanitizeDisplayText(string(res.Pack)))
	}

	scope := fmt.Sprintf("%d %s", res.FilesScanned, pluralize(res.FilesScanned, "file", "files"))
	if len(exclusions) > 0 {
		scope += ", " + strings.Join(exclusions, ", ")
	}
	if (res.Pack != model.PackHardening && res.Pack != model.PackAgentSec && res.Pack != model.PackSupplyChain) || res.CertsInspected > 0 || len(res.Assets) > 0 {
		scope += fmt.Sprintf(", %d %s, %d CBOM %s",
			res.CertsInspected, pluralize(res.CertsInspected, "cert", "certs"),
			len(res.Assets), pluralize(len(res.Assets), "asset", "assets"))
	}
	fmt.Fprintf(&b, "Scope: %s (%.1f ms)\n", scope, res.ElapsedMS)
	if len(res.SizeSkippedFiles) > 0 {
		fmt.Fprintf(&b, "Skipped >2 MiB: %s\n", formatTextCappedPaths(res.SizeSkippedFiles, res.SizeSkipped))
	}
	if len(res.ParseErrorFiles) > 0 {
		fmt.Fprintf(&b, "Parse error files: %s\n", formatTextCappedPaths(res.ParseErrorFiles, res.ParseErrors))
	}

	for _, f := range res.ActiveFindings {
		b.WriteString("\n")
		writeTextFinding(&b, f)
	}

	if len(res.ActiveFindings) > 0 {
		includeTests := false
		for _, f := range res.ActiveFindings {
			if f.IsTest {
				includeTests = true
				break
			}
		}
		fmt.Fprintf(&b, "\nNext: %s\n", model.SanitizeDisplayText(planCommandForContext(res.Repo, res.Policy, res.Pack, "", includeTests)))
	}
	return b.String()
}

func scanExclusionParts(res *model.ScanResult) []string {
	var parts []string
	if res.ExemptedCount > 0 {
		parts = append(parts, fmt.Sprintf("%d exempted", res.ExemptedCount))
	}
	if res.TestSuppressed > 0 {
		parts = append(parts, fmt.Sprintf("%d test-suppressed", res.TestSuppressed))
	}
	if res.FeedbackMuted > 0 {
		parts = append(parts, fmt.Sprintf("%d feedback-muted", res.FeedbackMuted))
	}
	if res.ExpiredWaivers > 0 {
		parts = append(parts, fmt.Sprintf("%d expired %s", res.ExpiredWaivers, pluralize(res.ExpiredWaivers, "waiver", "waivers")))
	}
	if res.AuditSkipped > 0 {
		parts = append(parts, fmt.Sprintf("%d audit-skipped", res.AuditSkipped))
	}
	if res.SizeSkipped > 0 {
		parts = append(parts, fmt.Sprintf("%d skipped >2 MiB", res.SizeSkipped))
	}
	if res.NonRegularSkipped > 0 {
		parts = append(parts, fmt.Sprintf("%d non-regular skipped", res.NonRegularSkipped))
	}
	if res.ParseErrors > 0 {
		parts = append(parts, fmt.Sprintf("%d parse %s", res.ParseErrors, pluralize(res.ParseErrors, "error", "errors")))
	}
	return parts
}

func formatTextCappedPaths(files []string, total int) string {
	clean := make([]string, len(files))
	for i, f := range files {
		clean[i] = model.SanitizeDisplayText(f)
	}
	out := strings.Join(clean, ", ")
	if total > len(files) {
		out += fmt.Sprintf(" (+%d more)", total-len(files))
	}
	return out
}

func formatDiffFailSummary(res *model.DiffResult) string {
	if isUnknownAgentPolicyOnlyDiff(res) {
		if isMalformedBaseAgentPolicyRepair(res.AgentPolicyDiff) {
			return "agent policy verification unknown — malformed base policy; human review required"
		}
		return "agent policy verification unknown — human review required"
	}
	if len(res.Regressions) == 0 && len(res.CompatIssues) == 0 && res.SizeSkipped > 0 {
		return fmt.Sprintf("coverage gap: %d changed %s skipped >2 MiB",
			res.SizeSkipped, pluralize(res.SizeSkipped, "file", "files"))
	}
	regCount := len(res.Regressions)
	hasUnknownPolicy := res.AgentPolicyDiff != nil && res.AgentPolicyDiff.Outcome == model.OutcomeUnknown
	if hasUnknownPolicy {
		regCount = 0
		for _, r := range res.Regressions {
			if !isAgentPolicySyntheticGateFinding(r) {
				regCount++
			}
		}
	}
	var parts []string
	if !hasUnknownPolicy || regCount > 0 {
		parts = append(parts, fmt.Sprintf("%d %s", regCount, pluralize(regCount, "regression", "regressions")))
	}
	if hasUnknownPolicy {
		parts = append(parts, "agent policy verification unknown (human review required)")
	}
	if len(res.CompatIssues) > 0 {
		parts = append(parts, fmt.Sprintf("%d compatibility %s", len(res.CompatIssues), pluralize(len(res.CompatIssues), "warning", "warnings")))
	}
	if res.SizeSkipped > 0 {
		parts = append(parts, fmt.Sprintf("%d changed %s skipped >2 MiB", res.SizeSkipped, pluralize(res.SizeSkipped, "file", "files")))
	}
	return strings.Join(parts, ", ")
}

// RenderDiffText formats a DiffResult as plain native terminal text without ANSI colour
// or column alignment dependencies.
func RenderDiffText(res *model.DiffResult) string {
	var b strings.Builder
	title := gateTitleForPack(res.Pack)
	decision := effectiveDiffDecision(res)
	switch {
	case decision == model.GatePass && len(res.CompatIssues) == 0:
		if res.Pack == model.PackHardening || res.Pack == model.PackAgentSec || res.Pack == model.PackSupplyChain {
			fmt.Fprintf(&b, "%s: PASS (0 regressions)\n", title)
		} else {
			fmt.Fprintf(&b, "%s: PASS (0 regressions, 0 compatibility warnings)\n", title)
		}
	case decision == model.GateFail:
		fmt.Fprintf(&b, "%s: FAIL (%s)\n", title, formatDiffFailSummary(res))
	default:
		fmt.Fprintf(&b, "%s: PASS with %d runtime compatibility %s\n",
			title, len(res.CompatIssues), pluralize(len(res.CompatIssues), "warning", "warnings"))
	}

	if res.Repo != "" {
		fmt.Fprintf(&b, "Target: %s\n", model.SanitizeDisplayText(res.Repo))
	}
	if res.Range != "" {
		fmt.Fprintf(&b, "Range: %s\n", model.SanitizeDisplayText(res.Range))
	}
	if res.BaseSHA != "" {
		fmt.Fprintf(&b, "Base SHA: %s\n", model.SanitizeDisplayText(res.BaseSHA))
	}
	if res.HeadSHA != "" {
		fmt.Fprintf(&b, "Head SHA: %s\n", model.SanitizeDisplayText(res.HeadSHA))
	}
	if res.Policy != "" {
		if res.Pack != "" {
			fmt.Fprintf(&b, "Policy: %s, pack: %s\n", model.SanitizeDisplayText(res.Policy), model.SanitizeDisplayText(string(res.Pack)))
		} else {
			fmt.Fprintf(&b, "Policy: %s\n", model.SanitizeDisplayText(res.Policy))
		}
	} else if res.Pack != "" {
		fmt.Fprintf(&b, "Pack: %s\n", model.SanitizeDisplayText(string(res.Pack)))
	}
	fmt.Fprintf(&b, "Changed files: %d (%.1f ms)\n", len(res.ChangedFiles), res.ElapsedMS)
	if res.SizeSkipped > 0 {
		if len(res.SizeSkippedFiles) > 0 {
			fmt.Fprintf(&b, "Skipped >2 MiB: %d (%s)\n", res.SizeSkipped, formatTextCappedPaths(res.SizeSkippedFiles, res.SizeSkipped))
		} else {
			fmt.Fprintf(&b, "Skipped >2 MiB: %d\n", res.SizeSkipped)
		}
	}
	if res.ParseErrors > 0 {
		if len(res.ParseErrorFiles) > 0 {
			fmt.Fprintf(&b, "Parse errors: %d (%s)\n", res.ParseErrors, formatTextCappedPaths(res.ParseErrorFiles, res.ParseErrors))
		} else {
			fmt.Fprintf(&b, "Parse errors: %d\n", res.ParseErrors)
		}
	}
	if res.AgentPolicyDiff != nil {
		writeTextAgentPolicyVerification(&b, res.AgentPolicyDiff)
	}
	if res.MCPManifestDiff != nil {
		fmt.Fprintf(&b, "MCP manifest: %s\n", model.SanitizeDisplayText(res.MCPManifestDiff.Relation))
	}

	unknownOnly := isUnknownAgentPolicyOnlyDiff(res)
	if len(res.Regressions) > 0 {
		if unknownOnly {
			b.WriteString("\nVerification required (fail-closed):\n")
		} else {
			b.WriteString("\nRegressions:\n")
		}
		for _, r := range res.Regressions {
			b.WriteString("\n")
			writeTextFinding(&b, r)
		}
	}
	if len(res.CompatIssues) > 0 {
		if compatWarningsNonBlocking(res) {
			b.WriteString("\nRuntime compatibility warnings (non-blocking; pass --fail-on-compat to enforce):\n")
		} else {
			b.WriteString("\nRuntime compatibility warnings:\n")
		}
		for _, c := range res.CompatIssues {
			b.WriteString("\n")
			writeTextFinding(&b, c)
		}
	}
	switch {
	case unknownOnly:
		if isMalformedBaseAgentPolicyRepair(res.AgentPolicyDiff) {
			writeWrappedText(&b, "\nNext: ", "head .latis/agent-policy.json is valid, but semantic non-expansion (H ⊆ B) cannot be proven automatically against the malformed base policy; perform human review of .latis/agent-policy.json and use manual merge approval once verified.")
		} else {
			writeWrappedText(&b, "\nNext: ", "semantic non-expansion (H ⊆ B) returned unknown and fails closed; perform human review and manual merge, or simplify .latis/agent-policy.json globs or rules and re-run:")
			writeTextCommand(&b, diffCommandForContext(res.Repo, res.Policy, res.Pack, res.Range))
		}
	case isPureAgentPolicyExpansionDiff(res):
		writeWrappedText(&b, "\nNext: ", "narrow write_globs, allowed_tools, or resource caps, or restore/extend require_approval_for in .latis/agent-policy.json so every head action is permitted by base (H ⊆ B), then re-run:")
		writeTextCommand(&b, diffCommandForContext(res.Repo, res.Policy, res.Pack, res.Range))
	case len(res.Regressions) > 0 || len(res.CompatIssues) > 0:
		b.WriteString("\nNext (run from a checkout of the compared head revision):\n")
		writeTextCommand(&b, planCommandForContext(res.Repo, res.Policy, res.Pack, res.Range, false))
		if fp := waivableFingerprint(res); fp != "" {
			writeWrappedText(&b, "Waivers: ", "eligible waivers for scan findings require the underlying scan finding fingerprint (not a LATIS-GATE-* regression fingerprint) in base .latis/feedback.json, for example:")
			writeTextCommand(&b, waiverCommand(res.Repo, fp))
		}
	}
	return b.String()
}

// writeWrappedText writes label followed by prose soft-wrapped to TextWidth.
func writeWrappedText(b *strings.Builder, label, prose string) {
	lead := strings.TrimLeft(label, "\n")
	b.WriteString(label[:len(label)-len(lead)])
	b.WriteString(WrapText(prose, TextWidth, lead, "  ") + "\n")
}

// writeTextCommand writes a copyable command unbroken on its own line.
func writeTextCommand(b *strings.Builder, cmd string) {
	fmt.Fprintf(b, "  %s\n", model.SanitizeDisplayText(cmd))
}

func compatWarningsNonBlocking(res *model.DiffResult) bool {
	return res.EvaluatedOptions != nil && !res.EvaluatedOptions.FailOnCompat
}

func isInlineExemptionFinding(f model.Finding) bool {
	return strings.Contains(f.Message, "inline hardening exemption") || strings.Contains(f.Message, "inline agent-security exemption") || strings.Contains(f.Message, "inline supply-chain exemption")
}

// waivableFingerprint returns the scan fingerprint to show in the waiver example, preferring
// regressions that can be waived without first removing an inline exemption. It returns ""
// when no regression has an underlying scan finding.
func waivableFingerprint(res *model.DiffResult) model.Fingerprint {
	var fallback model.Fingerprint
	for _, r := range res.Regressions {
		if r.SourceFingerprint == "" {
			continue
		}
		if !isInlineExemptionFinding(r) {
			return r.SourceFingerprint
		}
		if fallback == "" {
			fallback = r.SourceFingerprint
		}
	}
	return fallback
}

func waiverCommand(repo string, fp model.Fingerprint) string {
	target := "."
	if strings.TrimSpace(repo) != "" {
		target = shellQuoteIfNeeded(repo)
	}
	return fmt.Sprintf("latis feedback set --repo %s --fingerprint %s --status false_positive --reason \"...\"",
		target, shellQuoteIfNeeded(string(fp)))
}

func writeTextAgentPolicyVerification(b *strings.Builder, apd *model.AgentPolicyDiffSummary) {
	if apd == nil {
		return
	}
	b.WriteString("\nAgent policy verification:\n")
	fmt.Fprintf(b, "  outcome: %s\n", model.SanitizeDisplayText(string(apd.Outcome)))
	if apd.ReasonCode != "" {
		fmt.Fprintf(b, "  reason_code: %s\n", model.SanitizeDisplayText(string(apd.ReasonCode)))
	}
	if agentPolicyStaticComparisonCompleted(apd) {
		b.WriteString("  enforcement: evaluated\n")
	}
	if apd.BaseDigest != "" {
		fmt.Fprintf(b, "  base_digest: %s\n", model.SanitizeDisplayText(apd.BaseDigest))
	}
	if apd.HeadDigest != "" {
		fmt.Fprintf(b, "  head_digest: %s\n", model.SanitizeDisplayText(apd.HeadDigest))
	}
	if apd.Summary != "" {
		fmt.Fprintf(b, "  summary: %s\n", model.SanitizeDisplayText(apd.Summary))
	}
	if ce := apd.Counterexample; ce != nil {
		if ce.ObligationID != "" {
			fmt.Fprintf(b, "  counterexample (%s):\n", model.SanitizeDisplayText(ce.ObligationID))
		} else {
			b.WriteString("  counterexample:\n")
		}
		if tool, ok := counterexampleFieldString(ce.Input, "tool"); ok && tool != "" {
			fmt.Fprintf(b, "    tool: %s\n", model.SanitizeDisplayText(tool))
		}
		if p, ok := counterexampleFieldString(ce.Input, "path"); ok {
			if p == "" {
				b.WriteString("    path: (none)\n")
			} else {
				fmt.Fprintf(b, "    path: %s\n", model.SanitizeDisplayText(p))
			}
		}
		if ce.BaseResult != "" || ce.HeadResult != "" {
			fmt.Fprintf(b, "    result: %s -> %s\n",
				model.SanitizeDisplayText(ce.BaseResult), model.SanitizeDisplayText(ce.HeadResult))
		}
		fmt.Fprintf(b, "    reproducible: %s\n", strconv.FormatBool(ce.ReproducibleInEvaluator))
	}
}

func writeTextFinding(b *strings.Builder, f model.Finding) {
	loc := model.SanitizeDisplayText(formatLocation(f.File, f.Line))
	header := fmt.Sprintf("[%s] %s %s", strings.ToUpper(model.SanitizeDisplayText(string(f.Severity))), model.SanitizeDisplayText(string(f.RuleID)), loc)
	if f.Fingerprint != "" {
		header += fmt.Sprintf(" (%s)", model.SanitizeDisplayText(string(f.Fingerprint)))
	}
	b.WriteString(header + "\n")
	if f.OccurrenceID != "" {
		fmt.Fprintf(b, "  Occurrence: %s\n", model.SanitizeDisplayText(f.OccurrenceID))
	}
	if f.PlanStepID != "" {
		fmt.Fprintf(b, "  Plan step: %s\n", model.SanitizeDisplayText(f.PlanStepID))
	}
	if ev := formatFindingEvidence(f); ev != "" {
		fmt.Fprintf(b, "  Evidence: %s\n", model.SanitizeDisplayText(ev))
	}
	if f.ExpiredWaiverDate != "" {
		fmt.Fprintf(b, "  Waiver expired: %s\n", model.SanitizeDisplayText(f.ExpiredWaiverDate))
	}
	if f.SourceFingerprint != "" {
		safeSrcFP := model.SanitizeDisplayText(string(f.SourceFingerprint))
		if isInlineExemptionFinding(f) {
			fmt.Fprintf(b, "  Source fingerprint (remove inline exemption before waiving): %s\n", safeSrcFP)
		} else {
			fmt.Fprintf(b, "  Waiver fingerprint: %s\n", safeSrcFP)
		}
	}
	fmt.Fprintf(b, "  Finding: %s\n", model.SanitizeDisplayText(f.Message))
	if f.Remediation != "" {
		b.WriteString(WrapText(model.SanitizeDisplayText(f.Remediation), TextWidth, "  Next: ", "    ") + "\n")
	}
}

func effectiveDiffDecision(res *model.DiffResult) model.GateStatus {
	if res.Decision != "" {
		return res.Decision
	}
	return res.GateStatus
}

func gateTitleForPack(pack model.PackID) string {
	switch pack {
	case model.PackPQC:
		return "Latis PQC gate"
	case model.PackHardening:
		return "Latis hardening gate"
	case model.PackAgentSec:
		return "Latis agent-sec gate"
	case model.PackSupplyChain:
		return "Latis supply-chain gate"
	case model.PackAll:
		return "Latis Security gate"
	default:
		return "Latis PQC gate"
	}
}

func isAgentPolicySyntheticGateFinding(f model.Finding) bool {
	return f.RuleID == policy.RuleGateAgentSecRegression &&
		f.File == ".latis/agent-policy.json" &&
		f.SourceFingerprint == ""
}

func isUnknownAgentPolicyOnlyDiff(res *model.DiffResult) bool {
	if res == nil || res.AgentPolicyDiff == nil || res.AgentPolicyDiff.Outcome != model.OutcomeUnknown {
		return false
	}
	if len(res.CompatIssues) > 0 || res.SizeSkipped > 0 {
		return false
	}
	for _, r := range res.Regressions {
		if !isAgentPolicySyntheticGateFinding(r) {
			return false
		}
	}
	return true
}

func isMalformedBaseAgentPolicyRepair(apd *model.AgentPolicyDiffSummary) bool {
	return apd != nil && apd.Outcome == model.OutcomeUnknown && apd.BaseDigest == "" && apd.HeadDigest != ""
}

func isPureAgentPolicyExpansionDiff(res *model.DiffResult) bool {
	if res == nil || res.AgentPolicyDiff == nil || res.AgentPolicyDiff.Outcome != model.OutcomeDisproven {
		return false
	}
	if len(res.CompatIssues) > 0 || res.SizeSkipped > 0 || len(res.Regressions) == 0 {
		return false
	}
	for _, r := range res.Regressions {
		if !isAgentPolicySyntheticGateFinding(r) {
			return false
		}
	}
	return true
}

func agentPolicyStaticComparisonCompleted(apd *model.AgentPolicyDiffSummary) bool {
	if apd == nil {
		return false
	}
	return apd.Outcome == model.OutcomeProven ||
		apd.Outcome == model.OutcomeDisproven ||
		apd.Outcome == model.OutcomePassed
}

func counterexampleFieldString(in map[string]any, key string) (string, bool) {
	if len(in) == 0 {
		return "", false
	}
	raw, ok := in[key]
	if !ok || raw == nil {
		return "", false
	}
	if s, isStr := raw.(string); isStr {
		return s, true
	}
	return fmt.Sprintf("%v", raw), true
}

func diffCommandForContext(repo, pol string, pack model.PackID, gitRange string) string {
	target := "."
	if strings.TrimSpace(repo) != "" {
		target = shellQuoteIfNeeded(repo)
	}
	parts := []string{"latis", "diff", target}
	if trimmedRange := strings.TrimSpace(gitRange); trimmedRange != "" && trimmedRange != "main..HEAD" {
		parts = append(parts, "--range", shellQuoteIfNeeded(trimmedRange))
	}
	if pol != "" && pol != string(policy.ProfileNSAHybrid2026) {
		parts = append(parts, "--policy", shellQuoteIfNeeded(pol))
	}
	if pack == model.PackHardening || pack == model.PackAgentSec || pack == model.PackSupplyChain || pack == model.PackAll {
		parts = append(parts, "--pack", string(pack))
	}
	return strings.Join(parts, " ")
}

func formatFindingEvidence(f model.Finding) string {
	ev := formatEvidence(f.AuditStatus, f.EvidenceSource)
	if f.ManualAssertion || strings.EqualFold(strings.TrimSpace(f.Origin), "manual") {
		if ev != "" {
			ev += " (manual assertion)"
		} else {
			ev = "(manual assertion)"
		}
		if f.EvidenceCommitSHA != "" {
			ev += " @ " + f.EvidenceCommitSHA
		}
	}
	return ev
}

func planCommandForContext(repo, pol string, pack model.PackID, gitRange string, includeTests bool) string {
	target := "."
	if strings.TrimSpace(repo) != "" {
		target = shellQuoteIfNeeded(repo)
	}
	parts := []string{"latis", "plan", target}
	if base := baseRefFromRange(gitRange); base != "" && base != "main" {
		parts = append(parts, "--base", shellQuoteIfNeeded(base))
	}
	if pol != "" && pol != string(policy.ProfileNSAHybrid2026) {
		parts = append(parts, "--policy", shellQuoteIfNeeded(pol))
	}
	if pack == model.PackHardening || pack == model.PackAgentSec || pack == model.PackSupplyChain || pack == model.PackAll {
		parts = append(parts, "--pack", string(pack))
	}
	if includeTests {
		parts = append(parts, "--include-tests")
	}
	parts = append(parts, "--markdown", "plan.md", "--json=false")
	return strings.Join(parts, " ")
}

func baseRefFromRange(gitRange string) string {
	var base string
	switch {
	case strings.Contains(gitRange, "..."):
		base, _, _ = strings.Cut(gitRange, "...")
	case strings.Contains(gitRange, ".."):
		base, _, _ = strings.Cut(gitRange, "..")
	}
	return strings.TrimSpace(base)
}

func shellQuoteIfNeeded(s string) string {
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

func formatLocation(file string, line int) string {
	if line > 0 {
		return fmt.Sprintf("%s:%d", file, line)
	}
	return file
}

func formatEvidence(status model.AuditStatus, source model.EvidenceSource) string {
	switch {
	case status != "" && source != "":
		return fmt.Sprintf("%s (%s)", status, source)
	case status != "":
		return string(status)
	case source != "":
		return string(source)
	default:
		return ""
	}
}

func pluralize(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}
