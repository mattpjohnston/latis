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
	b.WriteString("<!-- latis-pqc-gate -->\n")
	if res.GateStatus == model.GatePass && len(res.CompatIssues) == 0 {
		fmt.Fprintf(&b, "### Latis PQC Gate: PASS (`%s`)\n\nNo post-quantum cryptography downgrades or runtime compatibility regressions detected across %d changed file(s) (%.1f ms).\n", res.Policy, len(res.ChangedFiles), res.ElapsedMS)
		return b.String()
	}

	if res.GateStatus == model.GateFail {
		fmt.Fprintf(&b, "### Latis PQC Gate: FAIL — %d regression(s) (`%s`)\n\n", len(res.Regressions), res.Policy)
		b.WriteString("| Rule | Location | Finding | Remediation |\n")
		b.WriteString("| :--- | :--- | :--- | :--- |\n")
		for _, r := range res.Regressions {
			fmt.Fprintf(&b, "| `%s` | `%s:%d` | %s | %s |\n", r.RuleID, r.File, r.Line, escapePipe(r.Message), escapePipe(r.Remediation))
		}
		b.WriteString("\n")
	} else {
		fmt.Fprintf(&b, "### Latis PQC Gate: PASS with %d runtime compatibility warning(s) (`%s`)\n\n", len(res.CompatIssues), res.Policy)
	}

	if len(res.CompatIssues) > 0 {
		b.WriteString("#### Cross-file runtime compatibility warnings\n\n")
		for _, c := range res.CompatIssues {
			fmt.Fprintf(&b, "- **`%s` (`%s`)**: %s %s\n", c.RuleID, c.File, c.Message, c.Remediation)
		}
		b.WriteString("\n")
	}

	b.WriteString("_To record a dated false-positive or stopgap waiver, run `latis feedback set <fingerprint> --status false_positive --reason \"...\"`._\n")
	return b.String()
}

func escapePipe(s string) string {
	return strings.ReplaceAll(s, "|", "\\|")
}
