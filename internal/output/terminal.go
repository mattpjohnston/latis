package output

import (
	"fmt"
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
		fmt.Fprintf(&b, "Target: %s\n", res.Repo)
	}
	if res.CommitSHA != "" {
		fmt.Fprintf(&b, "Revision: %s\n", res.CommitSHA)
	}
	if res.Policy != "" {
		if res.Pack != "" {
			fmt.Fprintf(&b, "Policy: %s, pack: %s\n", res.Policy, res.Pack)
		} else {
			fmt.Fprintf(&b, "Policy: %s\n", res.Policy)
		}
	} else if res.Pack != "" {
		fmt.Fprintf(&b, "Pack: %s\n", res.Pack)
	}

	scope := fmt.Sprintf("%d %s", res.FilesScanned, pluralize(res.FilesScanned, "file", "files"))
	if len(exclusions) > 0 {
		scope += ", " + strings.Join(exclusions, ", ")
	}
	if (res.Pack != model.PackHardening && res.Pack != model.PackAgentSec) || res.CertsInspected > 0 || len(res.Assets) > 0 {
		scope += fmt.Sprintf(", %d %s, %d CBOM %s",
			res.CertsInspected, pluralize(res.CertsInspected, "cert", "certs"),
			len(res.Assets), pluralize(len(res.Assets), "asset", "assets"))
	}
	fmt.Fprintf(&b, "Scope: %s (%.1f ms)\n", scope, res.ElapsedMS)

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
		fmt.Fprintf(&b, "\nNext: %s\n", planCommandForContext(res.Repo, res.Policy, res.Pack, "", includeTests))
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
	if res.AuditSkipped > 0 {
		parts = append(parts, fmt.Sprintf("%d audit-skipped", res.AuditSkipped))
	}
	if res.SizeSkipped > 0 {
		parts = append(parts, fmt.Sprintf("%d skipped >2 MiB", res.SizeSkipped))
	}
	return parts
}

// RenderDiffText formats a DiffResult as plain native terminal text without ANSI colour
// or column alignment dependencies.
func RenderDiffText(res *model.DiffResult) string {
	var b strings.Builder
	title := gateTitleForPack(res.Pack)
	decision := effectiveDiffDecision(res)
	switch {
	case decision == model.GatePass && len(res.CompatIssues) == 0:
		if res.Pack == model.PackHardening || res.Pack == model.PackAgentSec {
			fmt.Fprintf(&b, "%s: PASS (0 regressions)\n", title)
		} else {
			fmt.Fprintf(&b, "%s: PASS (0 regressions, 0 compatibility warnings)\n", title)
		}
	case decision == model.GateFail:
		summary := fmt.Sprintf("%d %s", len(res.Regressions), pluralize(len(res.Regressions), "regression", "regressions"))
		if len(res.CompatIssues) > 0 {
			summary += fmt.Sprintf(", %d compatibility %s", len(res.CompatIssues), pluralize(len(res.CompatIssues), "warning", "warnings"))
		}
		fmt.Fprintf(&b, "%s: FAIL (%s)\n", title, summary)
	default:
		fmt.Fprintf(&b, "%s: PASS with %d runtime compatibility %s\n",
			title, len(res.CompatIssues), pluralize(len(res.CompatIssues), "warning", "warnings"))
	}

	if res.Repo != "" {
		fmt.Fprintf(&b, "Target: %s\n", res.Repo)
	}
	if res.Range != "" {
		fmt.Fprintf(&b, "Range: %s\n", res.Range)
	}
	if res.BaseSHA != "" {
		fmt.Fprintf(&b, "Base SHA: %s\n", res.BaseSHA)
	}
	if res.HeadSHA != "" {
		fmt.Fprintf(&b, "Head SHA: %s\n", res.HeadSHA)
	}
	if res.Policy != "" {
		if res.Pack != "" {
			fmt.Fprintf(&b, "Policy: %s, pack: %s\n", res.Policy, res.Pack)
		} else {
			fmt.Fprintf(&b, "Policy: %s\n", res.Policy)
		}
	} else if res.Pack != "" {
		fmt.Fprintf(&b, "Pack: %s\n", res.Pack)
	}
	fmt.Fprintf(&b, "Changed files: %d (%.1f ms)\n", len(res.ChangedFiles), res.ElapsedMS)

	if len(res.Regressions) > 0 {
		b.WriteString("\nRegressions:\n")
		for _, r := range res.Regressions {
			b.WriteString("\n")
			writeTextFinding(&b, r)
		}
	}
	if len(res.CompatIssues) > 0 {
		b.WriteString("\nRuntime compatibility warnings:\n")
		for _, c := range res.CompatIssues {
			b.WriteString("\n")
			writeTextFinding(&b, c)
		}
	}
	if len(res.Regressions) > 0 || len(res.CompatIssues) > 0 {
		target := "."
		if strings.TrimSpace(res.Repo) != "" {
			target = shellQuoteIfNeeded(res.Repo)
		}
		fmt.Fprintf(&b, "\nNext (run from a checkout of the compared head revision): %s\n", planCommandForContext(res.Repo, res.Policy, res.Pack, res.Range, false))
		fmt.Fprintf(&b, "Waivers: eligible waivers require the underlying scan finding fingerprint (not a LATIS-GATE-* regression fingerprint) in base .latis/feedback.json via latis feedback set --repo %s --fingerprint <scan-fingerprint> --status false_positive --reason \"...\"\n", target)
	}
	return b.String()
}

func writeTextFinding(b *strings.Builder, f model.Finding) {
	header := fmt.Sprintf("[%s] %s %s", strings.ToUpper(string(f.Severity)), f.RuleID, formatLocation(f.File, f.Line))
	if f.Fingerprint != "" {
		header += fmt.Sprintf(" (%s)", f.Fingerprint)
	}
	b.WriteString(header + "\n")
	if ev := formatEvidence(f.AuditStatus, f.EvidenceSource); ev != "" {
		fmt.Fprintf(b, "  Evidence: %s\n", ev)
	}
	if f.SourceFingerprint != "" {
		if strings.Contains(f.Message, "inline hardening exemption") || strings.Contains(f.Message, "inline agent-security exemption") {
			fmt.Fprintf(b, "  Source fingerprint (remove inline exemption before waiving): %s\n", f.SourceFingerprint)
		} else {
			fmt.Fprintf(b, "  Waiver fingerprint: %s\n", f.SourceFingerprint)
		}
	}
	fmt.Fprintf(b, "  Finding: %s\n", f.Message)
	if f.Remediation != "" {
		fmt.Fprintf(b, "  Next: %s\n", f.Remediation)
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
	case model.PackAll:
		return "Latis PQC & hardening gate"
	default:
		return "Latis PQC gate"
	}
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
	if pack == model.PackHardening || pack == model.PackAgentSec || pack == model.PackAll {
		parts = append(parts, "--pack", string(pack))
	}
	if includeTests {
		parts = append(parts, "--include-tests")
	}
	parts = append(parts, "--markdown", "plan.md")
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
