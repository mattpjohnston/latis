package output

import (
	"fmt"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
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
	case model.PackPQC, model.PackAll:
	default:
	}
	title := gateTitleForPack(res.Pack)
	decision := effectiveDiffDecision(res)
	b.WriteString(marker + "\n")

	if decision == model.GatePass && len(res.CompatIssues) == 0 {
		if res.Pack == model.PackHardening || res.Pack == model.PackAgentSec {
			fmt.Fprintf(&b, "### %s: PASS (0 regressions)\n\n", title)
		} else {
			fmt.Fprintf(&b, "### %s: PASS (0 regressions, 0 compatibility warnings)\n\n", title)
		}
		writeDiffMarkdownMeta(&b, res)
		b.WriteString("\n")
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
		case model.PackAll:
			fmt.Fprintf(&b, "No PQC or security hardening regressions or runtime compatibility warnings found across %d changed %s (%.1f ms).\n",
				len(res.ChangedFiles), pluralize(len(res.ChangedFiles), "file", "files"), res.ElapsedMS)
		default:
			fmt.Fprintf(&b, "No post-quantum cryptography downgrades or runtime compatibility regressions found across %d changed %s (%.1f ms).\n",
				len(res.ChangedFiles), pluralize(len(res.ChangedFiles), "file", "files"), res.ElapsedMS)
		}
		return b.String()
	}

	if decision == model.GateFail {
		summary := fmt.Sprintf("%d %s", len(res.Regressions), pluralize(len(res.Regressions), "regression", "regressions"))
		if len(res.CompatIssues) > 0 {
			summary += fmt.Sprintf(", %d compatibility %s", len(res.CompatIssues), pluralize(len(res.CompatIssues), "warning", "warnings"))
		}
		fmt.Fprintf(&b, "### %s: FAIL (%s)\n\n", title, summary)
	} else {
		fmt.Fprintf(&b, "### %s: PASS with %d runtime compatibility %s\n\n",
			title, len(res.CompatIssues), pluralize(len(res.CompatIssues), "warning", "warnings"))
	}

	writeDiffMarkdownMeta(&b, res)
	b.WriteString("\n")

	b.WriteString("|Kind|Rule|Location|Finding|\n")
	b.WriteString("|:---|:---|:---|:---|\n")
	for _, r := range res.Regressions {
		writePRIndexRow(&b, "regression", r)
	}
	for _, c := range res.CompatIssues {
		writePRIndexRow(&b, "compat", c)
	}
	b.WriteString("\n")

	if len(res.Regressions) > 0 {
		b.WriteString("#### Regressions\n\n")
		for _, r := range res.Regressions {
			writePRFindingDetail(&b, r)
		}
		b.WriteString("\n")
	}

	if len(res.CompatIssues) > 0 {
		b.WriteString("#### Runtime compatibility warnings\n\n")
		for _, c := range res.CompatIssues {
			writePRFindingDetail(&b, c)
		}
		b.WriteString("\n")
	}

	fmt.Fprintf(&b, "_Plan remediation (run from a checkout of the compared head revision): %s._\n", mdCodeSpan(planCommandForContext(".", res.Policy, res.Pack, res.Range, false)))
	b.WriteString("_Eligible waivers require the underlying scan finding fingerprint (not a `LATIS-GATE-*` regression fingerprint) in the base-branch `.latis/feedback.json` ledger via `latis feedback set --fingerprint <scan-fingerprint> --status false_positive --reason \"...\"`._\n")
	return b.String()
}

func writeDiffMarkdownMeta(b *strings.Builder, res *model.DiffResult) {
	if res.Repo != "" {
		fmt.Fprintf(b, "- Target: %s\n", mdCodeSpan(res.Repo))
	}
	if res.Range != "" {
		fmt.Fprintf(b, "- Range: %s\n", mdCodeSpan(res.Range))
	}
	if res.BaseSHA != "" {
		fmt.Fprintf(b, "- Base SHA: %s\n", mdCodeSpan(res.BaseSHA))
	}
	if res.HeadSHA != "" {
		fmt.Fprintf(b, "- Head SHA: %s\n", mdCodeSpan(res.HeadSHA))
	}
	if res.Policy != "" {
		fmt.Fprintf(b, "- Policy: %s\n", mdCodeSpan(res.Policy))
	}
	if res.Pack == model.PackHardening || res.Pack == model.PackAgentSec || res.Pack == model.PackAll {
		fmt.Fprintf(b, "- Pack: %s\n", mdCodeSpan(string(res.Pack)))
	}
	if len(res.ChangedFiles) > 0 {
		fmt.Fprintf(b, "- Changed files: %d (%.1f ms)\n", len(res.ChangedFiles), res.ElapsedMS)
	}
}

func writePRIndexRow(b *strings.Builder, kind string, f model.Finding) {
	fpCell := "-"
	if f.Fingerprint != "" {
		fpCell = mdTableCodeSpan(string(f.Fingerprint))
	}
	fmt.Fprintf(b, "|%s|%s|%s|%s|\n",
		kind,
		mdTableCodeSpan(string(f.RuleID)),
		mdTableCodeSpan(formatLocation(f.File, f.Line)),
		fpCell)
}

func writePRFindingDetail(b *strings.Builder, f model.Finding) {
	loc := formatLocation(f.File, f.Line)
	if f.Fingerprint != "" {
		fmt.Fprintf(b, "- **%s** %s (%s)\n", mdCodeSpan(string(f.RuleID)), mdCodeSpan(loc), mdCodeSpan(string(f.Fingerprint)))
	} else {
		fmt.Fprintf(b, "- **%s** %s\n", mdCodeSpan(string(f.RuleID)), mdCodeSpan(loc))
	}
	if ev := formatEvidence(f.AuditStatus, f.EvidenceSource); ev != "" {
		fmt.Fprintf(b, "  - Evidence: %s\n", normalizeMDLine(ev))
	}
	if f.SourceFingerprint != "" {
		if strings.Contains(f.Message, "inline hardening exemption") || strings.Contains(f.Message, "inline agent-security exemption") {
			fmt.Fprintf(b, "  - Source fingerprint (remove inline exemption before waiving): %s\n", mdCodeSpan(string(f.SourceFingerprint)))
		} else {
			fmt.Fprintf(b, "  - Waiver fingerprint: %s\n", mdCodeSpan(string(f.SourceFingerprint)))
		}
	}
	fmt.Fprintf(b, "  - Finding: %s\n", normalizeMDLine(f.Message))
	if f.Remediation != "" {
		fmt.Fprintf(b, "  - Next: %s\n", normalizeMDLine(f.Remediation))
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
