package output

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// RenderPRMarkdown builds a concise zero-GHAS PR comment summarizing regressions and
// cross-file runtime compatibility warnings (usable with GITHUB_TOKEN on private repos).
func RenderPRMarkdown(res *model.DiffResult) string {
	var b strings.Builder
	marker := "<!-- latis-pqc-gate -->"
	switch res.Pack {
	case model.PackHardening:
		marker = "<!-- latis-hardening-gate -->"
	case model.PackAgentSec:
		marker = "<!-- latis-agent-sec-gate -->"
	case model.PackSupplyChain:
		marker = "<!-- latis-supply-chain-gate -->"
	case model.PackPQC, model.PackAll:
	default:
	}
	title := gateTitleForPack(res.Pack)
	decision := effectiveDiffDecision(res)
	b.WriteString(marker + "\n")

	if decision == model.GatePass && len(res.CompatIssues) == 0 {
		if res.Pack == model.PackHardening || res.Pack == model.PackAgentSec || res.Pack == model.PackSupplyChain {
			fmt.Fprintf(&b, "### %s: PASS (0 regressions)\n\n", title)
		} else {
			fmt.Fprintf(&b, "### %s: PASS (0 regressions, 0 compatibility warnings)\n\n", title)
		}
		writeDiffMarkdownMeta(&b, res)
		b.WriteString("\n")
		if res.AgentPolicyDiff != nil {
			writePRAgentPolicyVerification(&b, res.AgentPolicyDiff)
			b.WriteString("\n")
		}
		switch res.Pack {
		case model.PackPQC:
			fmt.Fprintf(&b, "No post-quantum cryptography downgrades or runtime compatibility regressions found across %d changed %s (%.1f ms).\n",
				len(res.ChangedFiles), pluralize(len(res.ChangedFiles), "file", "files"), res.ElapsedMS)
		case model.PackHardening:
			fmt.Fprintf(&b, "No security hardening regressions found across %d changed %s (%.1f ms).\n",
				len(res.ChangedFiles), pluralize(len(res.ChangedFiles), "file", "files"), res.ElapsedMS)
		case model.PackAgentSec:
			fmt.Fprintf(&b, "No agent security regressions found across %d changed %s (%.1f ms).\n",
				len(res.ChangedFiles), pluralize(len(res.ChangedFiles), "file", "files"), res.ElapsedMS)
		case model.PackSupplyChain:
			fmt.Fprintf(&b, "No supply-chain regressions found across %d changed %s (%.1f ms).\n",
				len(res.ChangedFiles), pluralize(len(res.ChangedFiles), "file", "files"), res.ElapsedMS)
		case model.PackAll:
			fmt.Fprintf(&b, "No PQC, security hardening, agent security, or supply-chain regressions or runtime compatibility warnings found across %d changed %s (%.1f ms).\n",
				len(res.ChangedFiles), pluralize(len(res.ChangedFiles), "file", "files"), res.ElapsedMS)
		default:
			fmt.Fprintf(&b, "No post-quantum cryptography downgrades or runtime compatibility regressions found across %d changed %s (%.1f ms).\n",
				len(res.ChangedFiles), pluralize(len(res.ChangedFiles), "file", "files"), res.ElapsedMS)
		}
		return b.String()
	}

	if decision == model.GateFail {
		fmt.Fprintf(&b, "### %s: FAIL (%s)\n\n", title, formatDiffFailSummary(res))
	} else {
		fmt.Fprintf(&b, "### %s: PASS with %d runtime compatibility %s\n\n",
			title, len(res.CompatIssues), pluralize(len(res.CompatIssues), "warning", "warnings"))
	}

	writeDiffMarkdownMeta(&b, res)
	b.WriteString("\n")

	if res.SizeSkipped > 0 {
		if len(res.SizeSkippedFiles) > 0 {
			fmt.Fprintf(&b, "Coverage gap: %d changed %s exceeded the 2 MiB static scan limit (%s) and could not be verified.\n\n",
				res.SizeSkipped, pluralize(res.SizeSkipped, "file", "files"), formatMDCappedPaths(res.SizeSkippedFiles, res.SizeSkipped))
		} else {
			fmt.Fprintf(&b, "Coverage gap: %d changed %s exceeded the 2 MiB static scan limit and could not be verified.\n\n",
				res.SizeSkipped, pluralize(res.SizeSkipped, "file", "files"))
		}
	}

	if res.AgentPolicyDiff != nil {
		writePRAgentPolicyVerification(&b, res.AgentPolicyDiff)
		b.WriteString("\n")
	}

	unknownOnly := isUnknownAgentPolicyOnlyDiff(res)
	if len(res.Regressions) > 0 || len(res.CompatIssues) > 0 {
		b.WriteString("|Kind|Rule|Location|Finding|\n")
		b.WriteString("|:---|:---|:---|:---|\n")
		regKind := "regression"
		if unknownOnly {
			regKind = "unknown"
		}
		for _, r := range res.Regressions {
			writePRIndexRow(&b, regKind, r)
		}
		for _, c := range res.CompatIssues {
			writePRIndexRow(&b, "compat", c)
		}
		b.WriteString("\n")
	}

	repoDiff := policy.DiffCommand(res.Repo, "", "", "")
	if len(res.Regressions) > 0 {
		if unknownOnly {
			b.WriteString("#### Manual review required (fail-closed)\n\n")
		} else {
			b.WriteString("#### Regressions\n\n")
		}
		for _, r := range res.Regressions {
			writePRFindingDetail(&b, r, repoDiff)
		}
		b.WriteString("\n")
	}

	if len(res.CompatIssues) > 0 {
		b.WriteString("#### Runtime compatibility warnings\n\n")
		if compatWarningsNonBlocking(res) {
			b.WriteString("Non-blocking; pass `--fail-on-compat` to enforce.\n\n")
		}
		for _, c := range res.CompatIssues {
			writePRFindingDetail(&b, c, repoDiff)
		}
		b.WriteString("\n")
	}

	switch {
	case unknownOnly:
		if isMalformedBaseAgentPolicyRepair(res.AgentPolicyDiff) {
			b.WriteString("_Human review required: head `.latis/agent-policy.json` is valid, but semantic non-expansion (H ⊆ B) cannot be proven automatically against the malformed base policy. Review `.latis/agent-policy.json` manually and use manual merge approval once verified._\n")
		} else {
			fmt.Fprintf(&b, "_Human review required: semantic non-expansion (H ⊆ B) returned `unknown` and fails closed. Simplify `.latis/agent-policy.json` globs or rules and re-run %s, or perform human review and manual merge._\n",
				safePRSpan(policy.DiffCommand(".", res.Policy, res.Pack, res.Range)))
		}
	case isPureAgentPolicyExpansionDiff(res):
		fmt.Fprintf(&b, "_Remediate policy expansion: narrow `write_globs`, `allowed_tools`, or resource caps, or restore/extend `require_approval_for` in `.latis/agent-policy.json` so every head action is permitted by base (H ⊆ B), then re-run %s._\n",
			safePRSpan(policy.DiffCommand(".", res.Policy, res.Pack, res.Range)))
	case len(res.Regressions) > 0 || len(res.CompatIssues) > 0:
		writePRRemediationFooter(&b, res)
	}
	return b.String()
}

func writePRRemediationFooter(b *strings.Builder, res *model.DiffResult) {
	planCmd := planCommandForContext(".", res.Policy, res.Pack, res.Range, false)
	fmt.Fprintf(b, "_Plan remediation (run from a checkout of the compared head revision): %s._\n", safePRSpan(planCmd))
	if fp := waivableFingerprint(res); fp != "" {
		fmt.Fprintf(b, "_Eligible waivers for scan findings require the underlying scan finding fingerprint (not a `LATIS-GATE-*` regression fingerprint) in the base-branch `.latis/feedback.json` ledger, for example %s._\n",
			safePRSpan(waiverCommand(".", fp)))
	}
}

func writePRAgentPolicyVerification(b *strings.Builder, apd *model.AgentPolicyDiffSummary) {
	if apd == nil {
		return
	}
	b.WriteString("#### Agent policy verification\n\n")
	if apd.Outcome != "" {
		fmt.Fprintf(b, "- outcome: %s\n", safePRSpan(string(apd.Outcome)))
	}
	if apd.ReasonCode != "" {
		fmt.Fprintf(b, "- reason_code: %s\n", safePRSpan(string(apd.ReasonCode)))
	}
	if agentPolicyStaticComparisonCompleted(apd) {
		b.WriteString("- enforcement: `evaluated`\n")
	}
	if apd.BaseDigest != "" {
		fmt.Fprintf(b, "- base_digest: %s\n", safePRSpan(apd.BaseDigest))
	}
	if apd.HeadDigest != "" {
		fmt.Fprintf(b, "- head_digest: %s\n", safePRSpan(apd.HeadDigest))
	}
	if apd.Summary != "" {
		fmt.Fprintf(b, "- summary: %s\n", safePRLine(apd.Summary))
	}
	if ce := apd.Counterexample; ce != nil {
		if ce.ObligationID != "" {
			fmt.Fprintf(b, "- counterexample (%s):\n", safePRSpan(ce.ObligationID))
		} else {
			b.WriteString("- counterexample:\n")
		}
		if tool, ok := counterexampleFieldString(ce.Input, "tool"); ok && tool != "" {
			fmt.Fprintf(b, "  - tool: %s\n", safePRSpan(tool))
		}
		if p, ok := counterexampleFieldString(ce.Input, "path"); ok {
			if p == "" {
				b.WriteString("  - path: (none)\n")
			} else {
				fmt.Fprintf(b, "  - path: %s\n", safePRSpan(p))
			}
		}
		if ce.BaseResult != "" || ce.HeadResult != "" {
			fmt.Fprintf(b, "  - result: %s\n", safePRSpan(ce.BaseResult+" -> "+ce.HeadResult))
		}
		fmt.Fprintf(b, "  - reproducible: %s\n", safePRSpan(strconv.FormatBool(ce.ReproducibleInEvaluator)))
	}
}

func writeDiffMarkdownMeta(b *strings.Builder, res *model.DiffResult) {
	if res.MCPManifestDiff != nil {
		fmt.Fprintf(b, "- MCP manifest: %s\n", safePRSpan(res.MCPManifestDiff.Relation))
	}
	if res.Repo != "" {
		fmt.Fprintf(b, "- Target: %s\n", safePRSpan(res.Repo))
	}
	if res.Range != "" {
		fmt.Fprintf(b, "- Range: %s\n", safePRSpan(res.Range))
	}
	if res.BaseSHA != "" {
		fmt.Fprintf(b, "- Base SHA: %s\n", safePRSpan(res.BaseSHA))
	}
	if res.HeadSHA != "" {
		fmt.Fprintf(b, "- Head SHA: %s\n", safePRSpan(res.HeadSHA))
	}
	if res.Policy != "" {
		fmt.Fprintf(b, "- Policy: %s\n", safePRSpan(res.Policy))
	}
	if res.Pack == model.PackHardening || res.Pack == model.PackAgentSec || res.Pack == model.PackSupplyChain || res.Pack == model.PackAll {
		fmt.Fprintf(b, "- Pack: %s\n", safePRSpan(string(res.Pack)))
	}
	if len(res.ChangedFiles) > 0 {
		fmt.Fprintf(b, "- Changed files: %d (%.1f ms)\n", len(res.ChangedFiles), res.ElapsedMS)
	}
	if res.SizeSkipped > 0 {
		if len(res.SizeSkippedFiles) > 0 {
			fmt.Fprintf(b, "- Skipped (>2 MiB): %d (%s)\n", res.SizeSkipped, formatMDCappedPaths(res.SizeSkippedFiles, res.SizeSkipped))
		} else {
			fmt.Fprintf(b, "- Skipped (>2 MiB): %d\n", res.SizeSkipped)
		}
	}
	if res.ParseErrors > 0 {
		if len(res.ParseErrorFiles) > 0 {
			fmt.Fprintf(b, "- Parse errors: %d (%s)\n", res.ParseErrors, formatMDCappedPaths(res.ParseErrorFiles, res.ParseErrors))
		} else {
			fmt.Fprintf(b, "- Parse errors: %d\n", res.ParseErrors)
		}
	}
}

func formatMDCappedPaths(files []string, total int) string {
	spans := make([]string, len(files))
	for i, f := range files {
		spans[i] = safePRSpan(f)
	}
	out := strings.Join(spans, ", ")
	if total > len(files) {
		out += fmt.Sprintf(", +%d more", total-len(files))
	}
	return out
}

func safePRLine(s string) string {
	return normalizeMDLine(model.SanitizeDisplayText(s))
}

func safePRSpan(s string) string {
	return mdCodeSpan(model.SanitizeDisplayText(s))
}

func safePRTableSpan(s string) string {
	return mdTableCodeSpan(model.SanitizeDisplayText(s))
}

func writePRIndexRow(b *strings.Builder, kind string, f model.Finding) {
	fpCell := "-"
	if f.Fingerprint != "" {
		fpCell = safePRTableSpan(string(f.Fingerprint))
	}
	fmt.Fprintf(b, "|%s|%s|%s|%s|\n",
		kind,
		safePRTableSpan(string(f.RuleID)),
		safePRTableSpan(formatLocation(f.File, f.Line)),
		fpCell)
}

func writePRFindingDetail(b *strings.Builder, f model.Finding, repoDiff string) {
	loc := formatLocation(f.File, f.Line)
	if f.Fingerprint != "" {
		fmt.Fprintf(b, "- **%s** %s (%s)\n", safePRSpan(string(f.RuleID)), safePRSpan(loc), safePRSpan(string(f.Fingerprint)))
	} else {
		fmt.Fprintf(b, "- **%s** %s\n", safePRSpan(string(f.RuleID)), safePRSpan(loc))
	}
	if f.OccurrenceID != "" {
		fmt.Fprintf(b, "  - Occurrence: %s\n", safePRSpan(f.OccurrenceID))
	}
	if f.PlanStepID != "" {
		fmt.Fprintf(b, "  - Plan step: %s\n", safePRSpan(f.PlanStepID))
	}
	if ev := formatFindingEvidence(f); ev != "" {
		fmt.Fprintf(b, "  - Evidence: %s\n", safePRLine(ev))
	}
	if f.ExpiredWaiverDate != "" {
		fmt.Fprintf(b, "  - Waiver expired: %s\n", safePRLine(f.ExpiredWaiverDate))
	}
	if f.SourceFingerprint != "" {
		if isInlineExemptionFinding(f) {
			fmt.Fprintf(b, "  - Source fingerprint (remove inline exemption before waiving): %s\n", safePRSpan(string(f.SourceFingerprint)))
		} else {
			fmt.Fprintf(b, "  - Waiver fingerprint: %s\n", safePRSpan(string(f.SourceFingerprint)))
		}
	}
	fmt.Fprintf(b, "  - Finding: %s\n", safePRLine(f.Message))
	if f.DriftDetails != nil && f.RepairHints != (model.RepairHints{}) {
		if f.Triage != "" {
			fmt.Fprintf(b, "  - Triage: %s\n", safePRSpan(string(f.Triage)))
		}
		if f.Fix != "" {
			fmt.Fprintf(b, "  - Fix: %s\n", safePRLine(f.Fix))
		}
		if f.Breaks != "" {
			fmt.Fprintf(b, "  - Breaks: %s\n", safePRLine(f.Breaks))
		}
		if verify := f.Verify; verify != "" {
			// Replace only the runner's checkout path, keeping the finding's own flags and range.
			if flags, ok := strings.CutPrefix(verify, repoDiff); ok && (flags == "" || strings.HasPrefix(flags, " ")) {
				verify = "latis diff ." + flags
			}
			fmt.Fprintf(b, "  - Verify: %s\n", safePRSpan(verify))
		}
	} else if f.Remediation != "" {
		fmt.Fprintf(b, "  - Next: %s\n", safePRLine(f.Remediation))
	}
}

func normalizeMDLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.ReplaceAll(s, "\n", " ")
}

func mdCodeSpan(s string) string {
	s = normalizeMDLine(s)
	maxRun := 0
	curRun := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			curRun++
			if curRun > maxRun {
				maxRun = curRun
			}
		} else {
			curRun = 0
		}
	}
	delim := strings.Repeat("`", maxRun+1)
	needsPad := strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") ||
		(strings.HasPrefix(s, " ") && strings.HasSuffix(s, " ") && strings.Trim(s, " ") != "")
	if needsPad {
		return delim + " " + s + " " + delim
	}
	return delim + s + delim
}

func mdTableCodeSpan(s string) string {
	return mdCodeSpan(escapePipe(normalizeMDLine(s)))
}

func escapePipe(s string) string {
	return strings.ReplaceAll(s, "|", "\\|")
}
