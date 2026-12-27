package output_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/output"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestWrapText(t *testing.T) {
	t.Parallel()
	const (
		sha  = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
		url  = "https://example.com/a/very/long/path/that/is/wider/than/the/whole/line/budget"
		span = "`latis diff . --range main..HEAD`"
	)
	got := output.WrapText("see commit "+sha+" and run "+span+" or read "+url+" for the ⊆ rule", 40, "Next: ", "  ")
	for _, atom := range []string{sha, url, span} {
		if !strings.Contains(got, atom) {
			t.Errorf("wrapping split %q:\n%s", atom, got)
		}
	}
	for _, line := range strings.Split(got, "\n") {
		if utf8.RuneCountInString(line) > 40 && !strings.Contains(line, sha) && !strings.Contains(line, url) {
			t.Errorf("line exceeds width without an unbreakable token: %q", line)
		}
	}

	stray := output.WrapText("a stray ` backtick still wraps here", 12, "", "")
	for _, line := range strings.Split(stray, "\n") {
		if len(line) > 12 {
			t.Errorf("unterminated span disabled wrapping: %q", line)
		}
	}
	if got := output.WrapText("", 80, "x: ", ""); got != "x: " {
		t.Errorf("empty text: got %q", got)
	}
}

func TestDiffFootersFollowEvaluatedGate(t *testing.T) {
	t.Parallel()
	build := func(source model.Fingerprint, failOnCompat bool) *model.DiffResult {
		res := &model.DiffResult{
			GateStatus:   model.GateFail,
			Range:        "main..HEAD",
			Regressions:  []model.Finding{{Fingerprint: "latis-1", SourceFingerprint: source, RuleID: policy.RuleGateNewClassical, File: "a.conf", Message: "m"}},
			CompatIssues: []model.Finding{{Fingerprint: "latis-2", RuleID: policy.RuleCompatMismatch, File: "a.conf", Message: "m"}},
		}
		res.ComputeDecision(failOnCompat)
		return res
	}

	waivable := build("latis-0123456789abcdef", false)
	plain := build("", true)
	for name, render := range map[string]func(*model.DiffResult) string{"text": output.RenderDiffText, "pr": output.RenderPRMarkdown} {
		with, without := render(waivable), render(plain)
		if !strings.Contains(with, "--fingerprint latis-0123456789abcdef --status false_positive") {
			t.Errorf("%s: missing concrete waiver command:\n%s", name, with)
		}
		if strings.Contains(without, "feedback set") || strings.Contains(strings.ToLower(without), "eligible waivers") {
			t.Errorf("%s: waiver footer shown with nothing waivable:\n%s", name, without)
		}
		if strings.Contains(with, "<scan-fingerprint>") || !strings.Contains(with, "--markdown plan.md --json=false") {
			t.Errorf("%s: footer is not copyable:\n%s", name, with)
		}
		if !strings.Contains(with, "--fail-on-compat") || strings.Contains(without, "--fail-on-compat") {
			t.Errorf("%s: non-blocking note must appear only when compat does not block", name)
		}
	}
}
