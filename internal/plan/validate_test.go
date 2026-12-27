package plan_test

import (
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestValidatePlan(t *testing.T) {
	t.Parallel()
	step := func(id string, deps []string, files ...string) plan.Step {
		return plan.Step{ID: id, DependsOn: deps, Files: files}
	}
	for name, tc := range map[string]struct {
		steps []plan.Step
		want  string
	}{
		"valid":                {[]plan.Step{step("a", nil, "nginx/a.conf", "./b..c"), step("b", []string{"a"}, "tls://h:443", "x/../y")}, ""},
		"duplicate":            {[]plan.Step{step("a", nil, "x"), step("a", nil, "y")}, "duplicate step ID"},
		"unknown_dependency":   {[]plan.Step{step("a", []string{"z"}, "x")}, "unknown step"},
		"parent":               {[]plan.Step{step("a", nil, "../x")}, "escapes"},
		"nested_parent":        {[]plan.Step{step("a", nil, "x/../../y")}, "escapes"},
		"absolute":             {[]plan.Step{step("a", nil, "/etc/passwd")}, "escapes"},
		"backslash_parent":     {[]plan.Step{step("a", nil, `..\x`)}, "escapes"},
		"drive_letter":         {[]plan.Step{step("a", nil, `C:\x`)}, "escapes"},
		"uri_with_parent_path": {[]plan.Step{step("a", nil, "tls://../../etc/passwd")}, "traversal"},
		"nul":                  {[]plan.Step{step("a", nil, "x\x00y")}, "NUL"},
		"empty_target":         {[]plan.Step{step("a", nil, "")}, "empty target"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := plan.ValidatePlan(&plan.Plan{Steps: tc.steps})
			if tc.want == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestStepIDForGateFinding(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		finding model.Finding
		want    string
	}{
		"recorded":        {model.Finding{PlanStepID: "w9", RuleID: policy.RuleGateTLSDowngrade}, "w9"},
		"tls_proxy":       {model.Finding{RuleID: policy.RuleGateTLSDowngrade, File: "nginx.conf"}, "w2-tls-proxy"},
		"tls_go":          {model.Finding{RuleID: policy.RuleGateTLSDowngrade, File: "tls.go"}, "w2-tls-go"},
		"ssh":             {model.Finding{RuleID: policy.RuleGateSSHDowngrade, SourceFingerprint: "latis-0123456789abcdef"}, "w2-ssh-kex"},
		"ssh_no_source":   {model.Finding{RuleID: policy.RuleGateSSHDowngrade}, ""},
		"compat":          {model.Finding{RuleID: policy.RuleCompatMismatch, File: "nginx.conf"}, "w1-runtime-floors"},
		"new_classical":   {model.Finding{RuleID: policy.RuleGateNewClassical, Message: "New classical/vulnerable crypto introduced (LATIS-CERT-001): x"}, "w3-repo-certs"},
		"hardening":       {model.Finding{RuleID: policy.RuleGateHardeningRegression, Message: "New hardening violation introduced (LATIS-HARD-001): x"}, "w2-harden-edge"},
		"control_removed": {model.Finding{RuleID: policy.RuleGateHardeningRegression, Message: "WAF removed in x (LATIS-HARD-001): y"}, ""},
		"policy_expanded": {model.Finding{RuleID: policy.RuleGateAgentSecRegression, Message: "Agent execution policy expanded"}, ""},
	} {
		if got := plan.StepIDForGateFinding(tc.finding); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestRenderMarkdownShowsOccurrenceID(t *testing.T) {
	t.Parallel()
	md := plan.RenderMarkdown(plan.Build(&model.ScanResult{ActiveFindings: []model.Finding{
		{Fingerprint: "latis-0123456789abcdef", OccurrenceID: "occ-1", RuleID: policy.RuleTLSKEX, File: "nginx.conf", Severity: model.SeverityError},
	}}, "main"))
	if !strings.Contains(md, "    - Occurrence: `occ-1`\n") {
		t.Fatalf("plan markdown missing occurrence:\n%s", md)
	}
}
