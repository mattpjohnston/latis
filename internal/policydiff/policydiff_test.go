package policydiff

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
)

func TestCompareCedarContainment(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		base            string
		head            string
		wantOutcome     model.CheckOutcome
		wantReason      model.ReasonCode
		wantComplete    bool
		wantUnsupported string
		wantSentinel    bool
	}{
		{
			name: "equivalent_with_comments_and_annotations",
			base: `
// baseline policy
@id("allow-alice")
permit(principal == User::"alice", action == Action::"read", resource == Doc::"1");
`,
			head: `
@id("allow-alice-v2")
@description("renamed annotation")
permit(principal == User::"alice", action == Action::"read", resource == Doc::"1");
`,
			wantOutcome:  model.OutcomeProven,
			wantComplete: true,
		},
		{
			name:         "narrow_with_when_mfa",
			base:         `permit(principal in Group::"eng", action == Action::"read", resource in Folder::"docs");`,
			head:         `permit(principal in Group::"eng", action == Action::"read", resource in Folder::"docs") when { principal.mfa == true };`,
			wantOutcome:  model.OutcomeProven,
			wantComplete: true,
		},
		{
			name:         "narrow_action_list_to_single_eq",
			base:         `permit(principal == User::"alice", action in [Action::"read", Action::"list"], resource == Doc::"1");`,
			head:         `permit(principal == User::"alice", action == Action::"read", resource == Doc::"1");`,
			wantOutcome:  model.OutcomeProven,
			wantComplete: true,
		},
		{
			name:         "narrow_with_added_forbid",
			base:         `permit(principal, action == Action::"read", resource);`,
			head:         `permit(principal, action == Action::"read", resource); forbid(principal == User::"bob", action, resource);`,
			wantOutcome:  model.OutcomeProven,
			wantComplete: true,
		},
		{
			name:         "narrow_wildcard_to_is_type",
			base:         `permit(principal, action == Action::"read", resource);`,
			head:         `permit(principal is User, action == Action::"read", resource);`,
			wantOutcome:  model.OutcomeProven,
			wantComplete: true,
		},
		{
			name:         "widen_eq_to_unconstrained_wildcard_sentinel",
			base:         `permit(principal == User::"alice", action == Action::"read", resource == Doc::"1");`,
			head:         `permit(principal, action == Action::"read", resource == Doc::"1");`,
			wantOutcome:  model.OutcomeDisproven,
			wantReason:   model.ReasonCounterexampleFound,
			wantComplete: true,
			wantSentinel: true,
		},
		{
			name:         "widen_drop_forbid_overrides_permit",
			base:         `permit(principal in Group::"eng", action == Action::"read", resource == Doc::"1"); forbid(principal == User::"bob", action == Action::"read", resource == Doc::"1");`,
			head:         `permit(principal in Group::"eng", action == Action::"read", resource == Doc::"1");`,
			wantOutcome:  model.OutcomeDisproven,
			wantReason:   model.ReasonCounterexampleFound,
			wantComplete: true,
		},
		{
			name:         "widen_add_permit",
			base:         `permit(principal == User::"alice", action == Action::"read", resource == Doc::"1");`,
			head:         `permit(principal == User::"alice", action == Action::"read", resource == Doc::"1"); permit(principal == User::"bob", action == Action::"write", resource == Doc::"2");`,
			wantOutcome:  model.OutcomeDisproven,
			wantReason:   model.ReasonCounterexampleFound,
			wantComplete: true,
		},
		{
			name:         "widen_eq_to_is_type_sentinel",
			base:         `permit(principal == User::"alice", action == Action::"read", resource == Doc::"1");`,
			head:         `permit(principal is User, action == Action::"read", resource == Doc::"1");`,
			wantOutcome:  model.OutcomeDisproven,
			wantReason:   model.ReasonCounterexampleFound,
			wantComplete: true,
			wantSentinel: true,
		},
		{
			name:         "widen_in_group_to_eq_without_hierarchy_proof",
			base:         `permit(principal in Group::"eng", action == Action::"read", resource == Doc::"1");`,
			head:         `permit(principal == User::"alice", action == Action::"read", resource == Doc::"1");`,
			wantOutcome:  model.OutcomeDisproven,
			wantReason:   model.ReasonCounterexampleFound,
			wantComplete: true,
		},
		{
			name:         "widen_neq_attr_uses_sentinel",
			base:         `permit(principal, action == Action::"read", resource) when { principal.role == "admin" };`,
			head:         `permit(principal, action == Action::"read", resource) when { principal.role != "guest" };`,
			wantOutcome:  model.OutcomeDisproven,
			wantReason:   model.ReasonCounterexampleFound,
			wantComplete: true,
		},
		{
			name:         "narrow_with_unless_error_semantics",
			base:         `permit(principal, action, resource) when { principal has mfa && principal.mfa };`,
			head:         `permit(principal, action, resource) when { principal.mfa == true };`,
			wantOutcome:  model.OutcomeProven,
			wantComplete: true,
		},
		{
			name:         "literal_contains_membership_narrow",
			base:         `permit(principal, action, resource) when { ["eng", "sec"].contains(principal.dept) };`,
			head:         `permit(principal, action, resource) when { principal.dept == "eng" };`,
			wantOutcome:  model.OutcomeProven,
			wantComplete: true,
		},
		{
			name:            "unsupported_like_pattern",
			base:            `permit(principal, action, resource);`,
			head:            `permit(principal, action, resource) when { principal.name like "admin*" };`,
			wantOutcome:     model.OutcomeUnknown,
			wantReason:      model.ReasonUnsupportedSemantics,
			wantUnsupported: "cedar_like_pattern",
		},
		{
			name:            "unsupported_context_expression",
			base:            `permit(principal, action, resource);`,
			head:            `permit(principal, action, resource) when { context.mfa == true };`,
			wantOutcome:     model.OutcomeUnknown,
			wantReason:      model.ReasonUnsupportedSemantics,
			wantUnsupported: "cedar_context_expression",
		},
		{
			name:            "unsupported_template_slot",
			base:            `permit(principal, action, resource);`,
			head:            `permit(principal == ?principal, action, resource);`,
			wantOutcome:     model.OutcomeUnknown,
			wantReason:      model.ReasonUnsupportedSemantics,
			wantUnsupported: "cedar_template_slot",
		},
		{
			name:            "unsupported_extension_ip",
			base:            `permit(principal, action, resource);`,
			head:            `permit(principal, action, resource) when { ip("10.0.0.0/8").isInRange(principal.ip) };`,
			wantOutcome:     model.OutcomeUnknown,
			wantReason:      model.ReasonUnsupportedSemantics,
			wantUnsupported: "cedar_extension:ip",
		},
		{
			name:            "unsupported_syntax_error_missing_semi",
			base:            `permit(principal, action, resource);`,
			head:            `permit(principal, action, resource)`,
			wantOutcome:     model.OutcomeUnknown,
			wantReason:      model.ReasonIncompleteInputs,
			wantUnsupported: "cedar_syntax_error",
		},
		{
			name:            "unsupported_in_base_forbid_never_collapses_to_disproven",
			base:            `permit(principal, action, resource); forbid(principal, action, resource) when { principal.name like "bot*" };`,
			head:            `permit(principal, action, resource);`,
			wantOutcome:     model.OutcomeUnknown,
			wantReason:      model.ReasonUnsupportedSemantics,
			wantUnsupported: "cedar_like_pattern",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := CompareBytes(FormatAuto, "authz.cedar", []byte(tc.base), "authz.cedar", []byte(tc.head), Options{})
			if res.Outcome != tc.wantOutcome {
				t.Fatalf("outcome=%s (reason=%s, unsupported=%v, summary=%s), want %s",
					res.Outcome, res.ReasonCode, res.Unsupported, res.Summary, tc.wantOutcome)
			}
			if tc.wantReason != "" && res.ReasonCode != tc.wantReason {
				t.Fatalf("reason=%s, want %s", res.ReasonCode, tc.wantReason)
			}
			if res.Obligation.Coverage.CompleteForScope != tc.wantComplete {
				t.Fatalf("complete_for_scope=%t, want %t", res.Obligation.Coverage.CompleteForScope, tc.wantComplete)
			}
			if tc.wantOutcome == model.OutcomeDisproven {
				if res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator {
					t.Fatalf("expected reproducible counterexample, got %+v", res.Counterexample)
				}
				if res.Counterexample.BaseResult != "deny" || res.Counterexample.HeadResult != "allow" {
					t.Fatalf("unexpected counterexample base/head: %+v", res.Counterexample)
				}
				if tc.wantSentinel && !strings.Contains(renderAny(res.Counterexample.Input), sentinelID) {
					t.Fatalf("expected fresh sentinel witness in counterexample input, got %+v", res.Counterexample.Input)
				}
			}
			if tc.wantUnsupported != "" {
				if len(res.Unsupported) == 0 || !strings.Contains(strings.Join(res.Unsupported, ","), tc.wantUnsupported) {
					t.Fatalf("expected unsupported containing %q, got %v", tc.wantUnsupported, res.Unsupported)
				}
			}
			if res.Outcome == model.OutcomeProven {
				if res.Obligation.Evidence.Kind != model.EvidenceReplayableObligation {
					t.Fatalf("expected replayable_obligation evidence kind, got %s", res.Obligation.Evidence.Kind)
				}
			}
		})
	}
}

func TestCompareRegoContainment(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		base            string
		head            string
		wantOutcome     model.CheckOutcome
		wantReason      model.ReasonCode
		wantComplete    bool
		wantUnsupported string
	}{
		{
			name: "narrow_add_mfa_condition",
			base: `
package authz
import rego.v1
default allow := false
allow if {
  input.role == "admin"
}
`,
			head: `
package authz
import rego.v1
default allow := false
allow if {
  input.role == "admin"
  input.mfa == true
}
`,
			wantOutcome:  model.OutcomeProven,
			wantComplete: true,
		},
		{
			name: "narrow_helper_set_and_raw_string_comment",
			base: `
package authz
import rego.v1
# allow readers and editors
roles := {"reader", "editor"}
default allow := false
allow if {
  input.role in roles
}
`,
			head: `
package authz
import rego.v1
roles := {"reader"}
default allow := false
allow if {
  input.role in roles
  input.path != ` + "`/secret`" + `
}
`,
			wantOutcome:  model.OutcomeProven,
			wantComplete: true,
		},
		{
			name: "rego_v0_syntax_equivalent",
			base: `
package authz
default allow = false
admins = {"alice", "bob"}
allow {
  admins[input.user]
}
deny["blocked"] {
  input.suspended == true
}
`,
			head: `
package authz
import rego.v1
default allow := false
admins := {"alice", "bob"}
allow if {
  input.user in admins
}
deny contains msg if {
  input.suspended == true
  msg := "blocked"
}
`,
			wantOutcome:  model.OutcomeProven,
			wantComplete: true,
		},
		{
			name: "widen_default_allow_true",
			base: `
package authz
import rego.v1
default allow := false
allow if {
  input.user == "alice"
}
`,
			head: `
package authz
import rego.v1
default allow := true
allow if {
  input.user == "alice"
}
`,
			wantOutcome:  model.OutcomeDisproven,
			wantReason:   model.ReasonCounterexampleFound,
			wantComplete: true,
		},
		{
			name: "widen_drop_deny_contains",
			base: `
package authz
import rego.v1
default allow := false
allow if {
  input.role == "eng"
}
deny contains "suspended" if {
  input.suspended == true
}
`,
			head: `
package authz
import rego.v1
default allow := false
allow if {
  input.role == "eng"
}
`,
			wantOutcome:  model.OutcomeDisproven,
			wantReason:   model.ReasonCounterexampleFound,
			wantComplete: true,
		},
		{
			name: "deny_only_drop_deny_caught",
			base: `
package authz
import rego.v1
deny contains "no root" if {
  input.user == "root"
}
`,
			head: `
package authz
import rego.v1
deny contains "no guest" if {
  input.user == "guest"
}
`,
			wantOutcome:  model.OutcomeDisproven,
			wantReason:   model.ReasonCounterexampleFound,
			wantComplete: true,
		},
		{
			name: "widen_missing_semantics_not_eq_vs_neq",
			base: `
package authz
import rego.v1
default allow := false
allow if {
  input.role != "guest"
}
`,
			head: `
package authz
import rego.v1
default allow := false
allow if {
  not input.role == "guest"
}
`,
			wantOutcome:  model.OutcomeDisproven,
			wantReason:   model.ReasonCounterexampleFound,
			wantComplete: true,
		},
		{
			name: "widen_bare_truthiness_vs_bool_true",
			base: `
package authz
import rego.v1
default allow := false
allow if {
  input.mfa == true
}
`,
			head: `
package authz
import rego.v1
default allow := false
allow if {
  input.mfa
}
`,
			wantOutcome:  model.OutcomeDisproven,
			wantReason:   model.ReasonCounterexampleFound,
			wantComplete: true,
		},
		{
			name: "unsupported_dynamic_data_ref",
			base: `
package authz
import rego.v1
default allow := false
allow if { input.user == "alice" }
`,
			head: `
package authz
import rego.v1
default allow := false
allow if { data.admins[input.user] }
`,
			wantOutcome:     model.OutcomeUnknown,
			wantReason:      model.ReasonUnsupportedSemantics,
			wantUnsupported: "rego_dynamic_data",
		},
		{
			name: "unsupported_http_send",
			base: `
package authz
import rego.v1
default allow := false
allow if { input.user == "alice" }
`,
			head: `
package authz
import rego.v1
default allow := false
allow if { http.send({"url": "https://example.com"}) }
`,
			wantOutcome:     model.OutcomeUnknown,
			wantReason:      model.ReasonUnsupportedSemantics,
			wantUnsupported: "rego_call:http.send",
		},
		{
			name: "unsupported_regex_match",
			base: `
package authz
import rego.v1
default allow := false
allow if { input.user == "alice" }
`,
			head: `
package authz
import rego.v1
default allow := false
allow if { regex.match("^admin", input.user) }
`,
			wantOutcome:     model.OutcomeUnknown,
			wantReason:      model.ReasonUnsupportedSemantics,
			wantUnsupported: "rego_call:regex.match",
		},
		{
			name: "unsupported_comprehension",
			base: `
package authz
import rego.v1
default allow := false
allow if { input.user == "alice" }
`,
			head: `
package authz
import rego.v1
default allow := false
roles := {r | r := input.roles}
allow if { input.role in roles }
`,
			wantOutcome:     model.OutcomeUnknown,
			wantReason:      model.ReasonUnsupportedSemantics,
			wantUnsupported: "rego_comprehension",
		},
		{
			name: "unsupported_arithmetic",
			base: `
package authz
import rego.v1
default allow := false
allow if { input.level == 1 }
`,
			head: `
package authz
import rego.v1
default allow := false
allow if { input.level > 0 }
`,
			wantOutcome:     model.OutcomeUnknown,
			wantReason:      model.ReasonUnsupportedSemantics,
			wantUnsupported: "rego_arithmetic_or_comparison:>",
		},
		{
			name: "unsupported_package_mismatch",
			base: `
package authz
import rego.v1
default allow := false
allow if { input.user == "alice" }
`,
			head: `
package billing
import rego.v1
default allow := false
allow if { input.user == "alice" }
`,
			wantOutcome:     model.OutcomeUnknown,
			wantReason:      model.ReasonIncompleteInputs,
			wantUnsupported: "rego_package_mismatch",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := CompareBytes(FormatAuto, "authz.rego", []byte(tc.base), "authz.rego", []byte(tc.head), Options{})
			if res.Outcome != tc.wantOutcome {
				t.Fatalf("outcome=%s (reason=%s, unsupported=%v, summary=%s), want %s",
					res.Outcome, res.ReasonCode, res.Unsupported, res.Summary, tc.wantOutcome)
			}
			if tc.wantReason != "" && res.ReasonCode != tc.wantReason {
				t.Fatalf("reason=%s, want %s", res.ReasonCode, tc.wantReason)
			}
			if res.Obligation.Coverage.CompleteForScope != tc.wantComplete {
				t.Fatalf("complete_for_scope=%t, want %t", res.Obligation.Coverage.CompleteForScope, tc.wantComplete)
			}
			if tc.wantOutcome == model.OutcomeDisproven {
				if res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator {
					t.Fatalf("expected reproducible counterexample, got %+v", res.Counterexample)
				}
			}
			if tc.wantUnsupported != "" {
				if len(res.Unsupported) == 0 || !strings.Contains(strings.Join(res.Unsupported, ","), tc.wantUnsupported) {
					t.Fatalf("expected unsupported containing %q, got %v", tc.wantUnsupported, res.Unsupported)
				}
			}
		})
	}
}

func TestEvaluateGitRangeDirectoryAndDeletedForbid(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mustGit("init", "-b", "main")
	write("policies/01-allow.cedar", `permit(principal in Group::"eng", action == Action::"read", resource == Doc::"1");`+"\n")
	write("policies/02-forbid.cedar", `forbid(principal == User::"bob", action == Action::"read", resource == Doc::"1");`+"\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "base policies")

	// Branch deleting forbid file must be caught as disproven.
	mustGit("checkout", "-b", "delete-forbid")
	if err := os.Remove(filepath.Join(dir, "policies", "02-forbid.cedar")); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "-A")
	mustGit("commit", "-m", "delete forbid file")

	res := EvaluateGitRange(context.Background(), RangeOptions{
		RepoRoot: dir,
		RelPath:  "policies",
		Format:   FormatAuto,
		BaseSHA:  "main",
		HeadSHA:  "delete-forbid",
	})
	if res.Outcome != model.OutcomeDisproven || res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator {
		t.Fatalf("expected disproven on deleted forbid file, got %+v", res)
	}

	// Branch adding a symlink inside policy directory must fail closed.
	mustGit("checkout", "main")
	mustGit("checkout", "-b", "symlink-policy")
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "policies", "evil.cedar")); err != nil {
		t.Fatal(err)
	}
	mustGit("add", ".")
	mustGit("commit", "-m", "add symlink")
	symRes := EvaluateGitRange(context.Background(), RangeOptions{
		RepoRoot: dir,
		RelPath:  "policies",
		Format:   FormatAuto,
		BaseSHA:  "main",
		HeadSHA:  "symlink-policy",
	})
	if symRes.Outcome != model.OutcomeFailed {
		t.Fatalf("expected failed on symlink policy blob, got %+v", symRes)
	}
}

func TestReadConfinedPolicyDirRejectsSymlinkAndTraversal(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	polDir := filepath.Join(dir, "policies")
	if err := os.MkdirAll(polDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(polDir, "a.cedar"), []byte("permit(principal, action, resource);\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadConfinedPolicyDir(dir, "../escape"); err == nil {
		t.Fatal("expected traversal path rejected")
	}
	got, err := ReadConfinedPolicyDir(dir, "policies")
	if err != nil || len(got) != 1 {
		t.Fatalf("expected 1 confined policy file, got %v err=%v", got, err)
	}
	if err := os.Symlink(filepath.Join(polDir, "a.cedar"), filepath.Join(polDir, "link.cedar")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadConfinedPolicyDir(dir, "policies"); err == nil {
		t.Fatal("expected symlink inside policy dir rejected")
	}
}

func TestBuildVerifiedCERejectsModelMismatch(t *testing.T) {
	t.Parallel()
	base := &policyBundle{
		Format: FormatCedar,
		Rules: []rule{{
			ID:     "allow-all",
			Effect: EffectPermit,
		}},
	}
	head := &policyBundle{
		Format: FormatCedar,
		Rules: []rule{{
			ID:     "allow-all",
			Effect: EffectPermit,
		}},
	}
	_, ok, err := buildVerifiedCE(base, head, request{}, DefaultObligationID, "allow-all", "bogus", false, false)
	if ok || err == nil || !strings.Contains(err.Error(), "evaluator reproduction") {
		t.Fatalf("expected model mismatch error when base allows candidate witness, got ok=%t err=%v", ok, err)
	}
}

func TestCompareFilesAndRenderText(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	baseFile := filepath.Join(dir, "base.cedar")
	headFile := filepath.Join(dir, "head.cedar")
	if err := os.WriteFile(baseFile, []byte(`permit(principal == User::"alice", action == Action::"read", resource == Doc::"1");`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(headFile, []byte(`permit(principal, action == Action::"read", resource == Doc::"1");`), 0o600); err != nil {
		t.Fatal(err)
	}
	res := CompareFiles(baseFile, headFile, Options{Format: FormatCedar})
	if res.Outcome != model.OutcomeDisproven || res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator {
		t.Fatalf("unexpected CompareFiles result: %+v", res)
	}
	txt := RenderText(res)
	if !strings.Contains(txt, "DISPROVEN") || !strings.Contains(txt, "Reproducible: true") {
		t.Fatalf("unexpected RenderText output:\n%s", txt)
	}
	// Format mismatch fails closed.
	regoFile := filepath.Join(dir, "head.rego")
	if err := os.WriteFile(regoFile, []byte("package authz\ndefault allow := false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mismatch := CompareFiles(baseFile, regoFile, Options{Format: FormatAuto})
	if mismatch.Outcome != model.OutcomeUnknown || mismatch.ReasonCode != model.ReasonUnsupportedSemantics {
		t.Fatalf("expected unknown/unsupported_semantics on format mismatch, got %+v", mismatch)
	}
	// Symlink file rejected.
	symFile := filepath.Join(dir, "sym.cedar")
	if err := os.Symlink(baseFile, symFile); err != nil {
		t.Fatal(err)
	}
	symRes := CompareFiles(symFile, headFile, Options{Format: FormatCedar})
	if symRes.Outcome != model.OutcomeUnknown || !symRes.IOError {
		t.Fatalf("expected IOError on symlink input, got %+v", symRes)
	}
}

func renderAny(m map[string]any) string {
	var b strings.Builder
	for k, v := range m {
		b.WriteString(k)
		b.WriteByte('=')
		switch x := v.(type) {
		case string:
			b.WriteString(x)
		case map[string]any:
			b.WriteString(renderAny(x))
		}
		b.WriteByte(' ')
	}
	return b.String()
}

func TestPolicyDiffForbidAndPathContainmentEdgeCases(t *testing.T) {
	t.Parallel()

	// P1 #1: standalone single-file Cedar diff removing/narrowing forbid without permits fails closed.
	singleDrop := CompareBytes(
		FormatCedar,
		"restrictions.cedar",
		[]byte(`forbid(principal == User::"bob", action == Action::"read", resource == Doc::"1");`),
		"restrictions.cedar",
		[]byte(``),
		Options{},
	)
	if singleDrop.Outcome != model.OutcomeUnknown || singleDrop.ReasonCode != model.ReasonIncompleteInputs {
		t.Fatalf("expected unknown/incomplete_inputs for single-file forbid removal, got %+v", singleDrop)
	}
	if !strings.Contains(strings.Join(singleDrop.Unsupported, ","), "single_file_cedar_forbid_removed_or_narrowed") {
		t.Fatalf("expected single_file_cedar_forbid_removed_or_narrowed, got %v", singleDrop.Unsupported)
	}

	// P1 #1 (git range): unchanged sibling allow.cedar + dropped restrictions.cedar returns disproven,
	// and cross-directory other/allow.cedar with dropped restrictions.cedar fails closed as unknown.
	t.Run("git_single_cedar_sibling_and_cross_dir", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		mustGit := func(args ...string) {
			t.Helper()
			cmd := exec.CommandContext(context.Background(), "git", args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
				"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, string(out))
			}
		}
		write := func(rel, content string) {
			t.Helper()
			full := filepath.Join(dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		mustGit("init", "-b", "main")
		write("policies/allow.cedar", `permit(principal in Group::"eng", action == Action::"read", resource == Doc::"1");`+"\n")
		write("policies/restrictions.cedar", `forbid(principal == User::"bob", action == Action::"read", resource == Doc::"1");`+"\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "base sibling cedar")
		mustGit("checkout", "-b", "drop-restriction")
		if err := os.Remove(filepath.Join(dir, "policies", "restrictions.cedar")); err != nil {
			t.Fatal(err)
		}
		mustGit("add", "-A")
		mustGit("commit", "-m", "remove restrictions.cedar")

		res := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir,
			RelPath:  "policies/restrictions.cedar",
			Format:   FormatCedar,
			BaseSHA:  "main",
			HeadSHA:  "drop-restriction",
		})
		if res.Outcome != model.OutcomeDisproven || res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator {
			t.Fatalf("expected disproven via enclosing sibling allow.cedar, got %+v", res)
		}

		// Cross-directory case: other/allow.cedar exists outside policies/.
		mustGit("checkout", "main")
		mustGit("checkout", "-b", "cross-dir-base")
		if err := os.Remove(filepath.Join(dir, "policies", "allow.cedar")); err != nil {
			t.Fatal(err)
		}
		write("other/allow.cedar", `permit(principal in Group::"eng", action == Action::"read", resource == Doc::"1");`+"\n")
		mustGit("add", "-A")
		mustGit("commit", "-m", "move allow to other dir")
		mustGit("checkout", "-b", "cross-dir-drop")
		write("policies/restrictions.cedar", "")
		mustGit("add", "-A")
		mustGit("commit", "-m", "empty restrictions.cedar")
		crossRes := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir,
			RelPath:  "policies/restrictions.cedar",
			Format:   FormatCedar,
			BaseSHA:  "cross-dir-base",
			HeadSHA:  "cross-dir-drop",
		})
		if crossRes.Outcome != model.OutcomeUnknown || crossRes.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected unknown/incomplete_inputs when external .cedar exists and forbid removed, got %+v", crossRes)
		}
	})

	// P1 #2: dropping the last Rego deny rule keeps deny-only mode jointly and returns disproven.
	lastDenyDrop := CompareBytes(
		FormatRego,
		"authz.rego",
		[]byte("package authz\nimport rego.v1\ndeny contains \"no root\" if {\n  input.user == \"root\"\n}\n"),
		"authz.rego",
		[]byte("package authz\nimport rego.v1\n"),
		Options{},
	)
	if lastDenyDrop.Outcome != model.OutcomeDisproven || lastDenyDrop.Counterexample == nil || !lastDenyDrop.Counterexample.ReproducibleInEvaluator {
		t.Fatalf("expected disproven when dropping last Rego deny rule, got %+v", lastDenyDrop)
	}

	// P1 #3: fresh Cedar sentinel does not collide with literal User::"__latis_sentinel__".
	collidingSent := CompareBytes(
		FormatCedar,
		"authz.cedar",
		[]byte(`permit(principal == User::"__latis_sentinel__", action == Action::"read", resource == Doc::"1");`),
		"authz.cedar",
		[]byte(`permit(principal is User, action == Action::"read", resource == Doc::"1");`),
		Options{},
	)
	if collidingSent.Outcome != model.OutcomeDisproven || collidingSent.Counterexample == nil || !collidingSent.Counterexample.ReproducibleInEvaluator {
		t.Fatalf("expected disproven even when base uses literal sentinel ID, got %+v", collidingSent)
	}
	pMap, ok := collidingSent.Counterexample.Input["principal"].(map[string]any)
	if !ok || pMap["id"] == sentinelID {
		t.Fatalf("expected fresh non-colliding sentinel ID, got %+v", collidingSent.Counterexample.Input["principal"])
	}

	// P1 #4: Cedar attribute `in` with entities fails closed.
	for _, expr := range []string{
		`permit(principal, action, resource) when { principal.department in [Group::"eng"] };`,
		`permit(principal, action, resource) when { principal.department in Group::"eng" };`,
	} {
		r := CompareBytes(
			FormatCedar,
			"authz.cedar",
			[]byte(`permit(principal, action, resource) when { principal.department == Group::"eng" };`),
			"authz.cedar",
			[]byte(expr),
			Options{},
		)
		if r.Outcome != model.OutcomeUnknown || r.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected unknown/unsupported_semantics for %q, got %+v", expr, r)
		}
		if !strings.Contains(strings.Join(r.Unsupported, ","), "cedar_attr_entity_hierarchy_in") {
			t.Fatalf("expected cedar_attr_entity_hierarchy_in, got %v", r.Unsupported)
		}
	}

	// P1 #5: Rego array indexing fails closed instead of being modeled as set membership.
	for _, rego := range []string{
		"package authz\nimport rego.v1\nslots := [1]\ndefault allow := false\nallow if { slots[input.i] }\n",
		"package authz\nimport rego.v1\ndefault allow := false\nallow if { [1][input.i] }\n",
	} {
		r := CompareBytes(
			FormatRego,
			"authz.rego",
			[]byte("package authz\nimport rego.v1\ndefault allow := false\nallow if { input.i == 1 }\n"),
			"authz.rego",
			[]byte(rego),
			Options{},
		)
		if r.Outcome != model.OutcomeUnknown || r.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected unknown/unsupported_semantics for Rego array indexing, got %+v", r)
		}
		if !strings.Contains(strings.Join(r.Unsupported, ","), "rego_dynamic_array_index") {
			t.Fatalf("expected rego_dynamic_array_index, got %v", r.Unsupported)
		}
	}

	// P1 #6: Cedar quoted attribute names never collide with nested attribute paths.
	quotedVsNested := CompareBytes(
		FormatCedar,
		"authz.cedar",
		[]byte(`permit(principal, action, resource) when { principal has "profile.name" };`),
		"authz.cedar",
		[]byte(`permit(principal, action, resource) when { principal.profile.name == "Alice" };`),
		Options{},
	)
	if quotedVsNested.Outcome != model.OutcomeDisproven || quotedVsNested.Counterexample == nil {
		t.Fatalf("expected disproven distinguishing \"profile.name\" from .profile.name, got %+v", quotedVsNested)
	}

	// P2 #7: invalid Cedar scopes fail closed as unknown/incomplete_inputs.
	for _, badScope := range []string{
		`permit(principal, action is ActionType, resource);`,
		`permit(principal in [Group::"a"], action, resource);`,
		`permit(principal, action, resource in [Doc::"1"]);`,
	} {
		r := CompareBytes(FormatCedar, "authz.cedar", []byte(`permit(principal, action, resource);`), "authz.cedar", []byte(badScope), Options{})
		if r.Outcome != model.OutcomeUnknown || r.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected unknown/incomplete_inputs for invalid Cedar scope %q, got %+v", badScope, r)
		}
	}

	// P2 #8: Rego v1 requires `if`, forbids legacy bracket deny sets, and rejects empty rule bodies.
	for _, badRego := range []string{
		"package authz\nimport rego.v1\ndefault allow := false\nallow { input.user == \"alice\" }\n",
		"package authz\nimport rego.v1\ndeny[\"msg\"] if { input.user == \"eve\" }\n",
		"package authz\nimport rego.v1\ndefault allow := false\nallow if {}\n",
		"package authz\ndefault allow = false\nallow {}\n",
	} {
		r := CompareBytes(FormatRego, "authz.rego", []byte("package authz\nimport rego.v1\ndefault allow := false\n"), "authz.rego", []byte(badRego), Options{})
		if r.Outcome != model.OutcomeUnknown || r.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected unknown/incomplete_inputs for invalid Rego %q, got %+v", badRego, r)
		}
	}

	// P2 #9: Rego nested witness structure preserves nested JSON maps.
	nestedWitness := CompareBytes(
		FormatRego,
		"authz.rego",
		[]byte("package authz\nimport rego.v1\ndefault allow := false\nallow if { input.user.role == \"admin\" }\n"),
		"authz.rego",
		[]byte("package authz\nimport rego.v1\ndefault allow := false\nallow if { input.user.role == \"reader\" }\n"),
		Options{},
	)
	if nestedWitness.Outcome != model.OutcomeDisproven || nestedWitness.Counterexample == nil {
		t.Fatalf("expected disproven for nested Rego input, got %+v", nestedWitness)
	}
	rootInput, ok := nestedWitness.Counterexample.Input["input"].(map[string]any)
	if !ok {
		t.Fatalf("expected nested map input, got %+v", nestedWitness.Counterexample.Input)
	}
	if _, flat := rootInput["user.role"]; flat {
		t.Fatalf("unexpected flat key user.role in witness: %+v", rootInput)
	}
	userObj, ok := rootInput["user"].(map[string]any)
	if !ok || userObj["role"] != "reader" {
		t.Fatalf("expected nested user.role=reader, got %+v", rootInput)
	}

	// P2 #10: Cedar witness & digests are strictly deterministic across repeated runs.
	baseMulti := `permit(principal == User::"a", action == Action::"read", resource == Doc::"1");`
	headMulti := `permit(principal is Admin, action == Action::"read", resource == Doc::"1"); permit(principal is Staff, action == Action::"read", resource == Doc::"1"); permit(principal is Guest, action == Action::"read", resource == Doc::"1");`
	first := CompareBytes(FormatCedar, "authz.cedar", []byte(baseMulti), "authz.cedar", []byte(headMulti), Options{})
	for i := range 49 {
		cur := CompareBytes(FormatCedar, "authz.cedar", []byte(baseMulti), "authz.cedar", []byte(headMulti), Options{})
		if cur.Obligation.ObligationDigest != first.Obligation.ObligationDigest ||
			cur.Obligation.Evidence.Digest != first.Obligation.Evidence.Digest ||
			cur.Obligation.CounterexampleDigest != first.Obligation.CounterexampleDigest {
			t.Fatalf("iteration %d produced nondeterministic digests: got %+v want %+v", i, cur.Obligation, first.Obligation)
		}
	}
}

func TestPolicyDiffExternalFilesWildcardsAndEncoding(t *testing.T) {
	t.Parallel()

	// #1 (P1): explicit directory target must detect external .cedar files and fail closed on forbid removal.
	t.Run("explicit_dir_target_detects_external_cedar", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		mustGit := func(args ...string) {
			t.Helper()
			cmd := exec.CommandContext(context.Background(), "git", args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
				"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, string(out))
			}
		}
		write := func(rel, content string) {
			t.Helper()
			full := filepath.Join(dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		mustGit("init", "-b", "main")
		write("other/allow.cedar", `permit(principal, action == Action::"read", resource == Doc::"1");`+"\n")
		write("policies/restrict.cedar", `forbid(principal == User::"bob", action == Action::"read", resource == Doc::"1");`+"\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "base")
		mustGit("checkout", "-b", "drop-forbid")
		write("policies/restrict.cedar", "")
		mustGit("add", ".")
		mustGit("commit", "-m", "remove forbid in dir")

		res := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir,
			RelPath:  "policies",
			Format:   FormatCedar,
			BaseSHA:  "main",
			HeadSHA:  "drop-forbid",
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected unknown/incomplete_inputs for dir forbid removal with external .cedar, got %+v", res)
		}
	})

	// #2 (P1): Value.display() preserves fresh attribute sentinel value in serialized witnesses.
	attrSent := CompareBytes(
		FormatRego,
		"authz.rego",
		[]byte("package authz\nimport rego.v1\ndefault allow := false\nallow if { input.role == \"__latis_sentinel__\" }\n"),
		"authz.rego",
		[]byte("package authz\nimport rego.v1\ndefault allow := false\nallow if { input.role != \"guest\" }\n"),
		Options{},
	)
	if attrSent.Outcome != model.OutcomeDisproven || attrSent.Counterexample == nil {
		t.Fatalf("expected disproven for colliding attribute sentinel, got %+v", attrSent)
	}
	regIn, ok := attrSent.Counterexample.Input["input"].(map[string]any)
	if !ok || regIn["role"] == sentinelID || regIn["role"] == "" {
		t.Fatalf("expected fresh non-colliding attribute sentinel in witness, got %+v", attrSent.Counterexample.Input)
	}

	// #3 (P1): bare wildcard [_] fails closed instead of conflating iterations.
	for _, src := range []string{
		"package authz\nimport rego.v1\nroles := {\"a\", \"b\"}\ndefault allow := false\nallow if { input.role == roles[_] }\n",
		"package authz\nimport rego.v1\ndefault allow := false\nallow if { input.role == [\"a\", \"b\"][_] }\n",
	} {
		res := CompareBytes(
			FormatRego,
			"authz.rego",
			[]byte("package authz\nimport rego.v1\ndefault allow := false\nallow if { input.role == \"a\" }\n"),
			"authz.rego",
			[]byte(src),
			Options{},
		)
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected unknown/unsupported_semantics for wildcard [_], got %+v", res)
		}
		if !strings.Contains(strings.Join(res.Unsupported, ","), "rego_wildcard_array_index") {
			t.Fatalf("expected rego_wildcard_array_index, got %v", res.Unsupported)
		}
	}

	// #4 (P2): reject invalid \xNN raw byte escapes (>0x7f) and verify length-prefixed attr keys.
	badEscape := CompareBytes(
		FormatCedar,
		"authz.cedar",
		[]byte(`permit(principal, action, resource);`),
		"authz.cedar",
		[]byte("permit(principal, action, resource) when { principal has \"\\x80\" };"),
		Options{},
	)
	if badEscape.Outcome != model.OutcomeUnknown || badEscape.ReasonCode != model.ReasonIncompleteInputs {
		t.Fatalf("expected unknown/incomplete_inputs on invalid \\x80 escape, got %+v", badEscape)
	}
	k1 := encodeAttrKey([]string{"principal", "profile.name"})
	k2 := encodeAttrKey([]string{"principal", "profile", "name"})
	k3 := encodeAttrKey([]string{"principal", "a:b;c"})
	if k1 == k2 {
		t.Fatalf("expected distinct keys for %q vs %q", k1, k2)
	}
	if segs, ok := decodeAttrKey(k3); !ok || len(segs) != 2 || segs[1] != "a:b;c" {
		t.Fatalf("unexpected decodeAttrKey round-trip for %q: segs=%v ok=%t", k3, segs, ok)
	}

	// #5 (P2): deny contains msg if { msg := "blocked" } counts as a non-empty rule body.
	denyMsgOnly := CompareBytes(
		FormatRego,
		"authz.rego",
		[]byte("package authz\nimport rego.v1\ndefault allow := false\nallow if { input.user == \"alice\" }\ndeny contains msg if { msg := \"blocked\" }\n"),
		"authz.rego",
		[]byte("package authz\nimport rego.v1\ndefault allow := false\nallow if { input.user == \"alice\" }\ndeny contains msg if { msg := \"blocked\" }\n"),
		Options{},
	)
	if denyMsgOnly.Outcome != model.OutcomeProven {
		t.Fatalf("expected proven for deny contains msg if { msg := \"blocked\" }, got %+v", denyMsgOnly)
	}

	// #6 (P2): Rego parent-missing + child-present conflicts are rejected by both solver and buildVerifiedCE.
	nestedMissing := CompareBytes(
		FormatRego,
		"authz.rego",
		[]byte("package authz\nimport rego.v1\ndefault allow := false\nallow if { not input.user }\n"),
		"authz.rego",
		[]byte("package authz\nimport rego.v1\ndefault allow := false\nallow if { input.user.role == \"reader\" }\n"),
		Options{},
	)
	if nestedMissing.Outcome != model.OutcomeDisproven || nestedMissing.Counterexample == nil || !nestedMissing.Counterexample.ReproducibleInEvaluator {
		t.Fatalf("expected valid disproven witness without parent-missing conflict, got %+v", nestedMissing)
	}
	// Direct unit check on buildVerifiedCE catching an invalid parent-missing + child-present request.
	parentKey := encodeAttrKey([]string{"user"})
	childKey := encodeAttrKey([]string{"user", "role"})
	regoBase := &policyBundle{Format: FormatRego, HasAllowDecl: true, HasAllowRule: true, Rules: []rule{{
		ID:     "base",
		Effect: EffectPermit,
		When:   []*expr{{Kind: exprAttrEq, AttrKey: parentKey, Value: stringValue("alice")}},
	}}}
	regoHead := &policyBundle{Format: FormatRego, HasAllowDecl: true, HasAllowRule: true, Rules: []rule{{
		ID:     "head",
		Effect: EffectPermit,
		When:   []*expr{{Kind: exprAttrEq, AttrKey: childKey, Value: stringValue("reader")}},
	}}}
	_, ceOK, ceErr := buildVerifiedCE(regoBase, regoHead, request{
		Attrs: map[string]Value{
			parentKey: missingValue,
			childKey:  stringValue("reader"),
		},
	}, DefaultObligationID, "head", "conflict", false, false)
	if ceOK || ceErr == nil || !strings.Contains(ceErr.Error(), "missing while child") {
		t.Fatalf("expected buildVerifiedCE to reject parent-missing/child-present conflict, got ok=%t err=%v", ceOK, ceErr)
	}
}
