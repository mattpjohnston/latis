package policydiff

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/testutil"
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
	headFile := filepath.Join(dir, "team's $(id).cedar")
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
	testutil.CheckRepair(t, res, "reachable_violation", "proof policy-diff", "--base-file", "--head-file '", `team'\''s $(id).cedar'`)
	testutil.CheckRepair(t, CompareFiles(baseFile, baseFile, Options{}), "")
	txt := RenderText(res)
	for _, label := range []string{"Fix: " + res.Fix, "Verify: " + res.Verify, "Breaks: " + res.Breaks, "Triage: reachable_violation"} {
		if !strings.Contains(txt, label) {
			t.Fatalf("missing %q in %s", label, txt)
		}
	}
	if !strings.Contains(txt, "DISPROVEN") || !strings.Contains(txt, "Reproducible: true") {
		t.Fatalf("unexpected RenderText output:\n%s", txt)
	}
	// Format mismatch fails closed.
	regoFile := filepath.Join(dir, "head.rego")
	if err := os.WriteFile(regoFile, []byte("package authz\ndefault allow := false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mismatch := CompareFiles(baseFile, regoFile, Options{Format: FormatAuto})
	testutil.CheckRepair(t, mismatch, "solver_unknown", "--head-file")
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

func TestPolicyDiffCedarCommentPrecedenceListAndEntityKeys(t *testing.T) {
	t.Parallel()

	t.Run("bare_cr_ends_line_comment", func(t *testing.T) {
		t.Parallel()
		base := `permit(principal == User::"alice", action == Action::"read", resource == Doc::"1");`
		for _, sep := range []string{"\r", "\r\n"} {
			head := base + "\n// note" + sep + `permit(principal, action, resource);`
			res := CompareBytes(FormatCedar, "authz.cedar", []byte(base), "authz.cedar", []byte(head), Options{})
			if res.Outcome != model.OutcomeDisproven || res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator {
				t.Fatalf("sep=%q: expected disproven on uncommented permit, got %+v", sep, res)
			}
			if slices.Contains(res.Obligation.Assumptions, "rego_deny_overrides_allow") {
				t.Fatalf("cedar obligation must not include rego_deny_overrides_allow: %v", res.Obligation.Assumptions)
			}
		}
	})

	t.Run("unary_bang_precedence_fails_closed_on_unparenthesized_relations", func(t *testing.T) {
		t.Parallel()
		base := `permit(principal, action, resource); forbid(principal, action, resource) when { !(resource.class == "public") };`
		for _, expr := range []string{
			`!resource.class == "public"`,
			`!resource.class != "public"`,
			`!resource.level < 3`,
			`!resource.level <= 3`,
			`!resource.level > 3`,
			`!resource.level >= 3`,
			`!principal in Group::"eng"`,
			`!principal has mfa`,
			`!principal is User`,
			`!principal.name like "admin*"`,
			`!!resource.class == "public"`,
			`!(resource.class) == "public"`,
			`!["a"].contains(principal.role) == true`,
		} {
			head := `permit(principal, action, resource); forbid(principal, action, resource) when { ` + expr + ` };`
			res := CompareBytes(FormatCedar, "authz.cedar", []byte(base), "authz.cedar", []byte(head), Options{})
			if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonUnsupportedSemantics {
				t.Fatalf("expr=%q: expected unknown/unsupported_semantics, got %+v", expr, res)
			}
			if !slices.Contains(res.Unsupported, "cedar_unary_bang_precedence") {
				t.Fatalf("expr=%q: expected cedar_unary_bang_precedence, got %v", expr, res.Unsupported)
			}
		}

		// Valid negated forms stay supported.
		for _, tc := range []struct {
			name string
			base string
			head string
		}{
			{
				name: "parenthesized_relation",
				base: `permit(principal, action, resource); forbid(principal, action, resource) when { !(resource.class == "public") };`,
				head: `permit(principal, action, resource); forbid(principal, action, resource) when { !(resource.class == "public") };`,
			},
			{
				name: "bare_bool_negation_with_and",
				base: `permit(principal, action, resource) when { !principal.mfa };`,
				head: `permit(principal, action, resource) when { !principal.mfa && principal.active };`,
			},
			{
				name: "negated_contains_method",
				base: `permit(principal, action, resource) when { !["guest"].contains(principal.role) };`,
				head: `permit(principal, action, resource) when { !["guest", "anon"].contains(principal.role) };`,
			},
		} {
			res := CompareBytes(FormatCedar, "authz.cedar", []byte(tc.base), "authz.cedar", []byte(tc.head), Options{})
			if res.Outcome != model.OutcomeProven {
				t.Fatalf("%s: expected proven, got %+v", tc.name, res)
			}
		}
	})

	t.Run("attr_in_literal_list_rejected_while_contains_works", func(t *testing.T) {
		t.Parallel()
		base := `permit(principal, action, resource); forbid(principal, action, resource) when { resource.class == "secret" };`
		for _, expr := range []string{
			`resource.class in ["secret"]`,
			`resource.class in ["secret", "internal"]`,
			`resource.class in []`,
		} {
			head := `permit(principal, action, resource); forbid(principal, action, resource) when { ` + expr + ` };`
			res := CompareBytes(FormatCedar, "authz.cedar", []byte(base), "authz.cedar", []byte(head), Options{})
			if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonUnsupportedSemantics {
				t.Fatalf("expr=%q: expected unknown/unsupported_semantics, got %+v", expr, res)
			}
			if !slices.Contains(res.Unsupported, "cedar_attr_literal_list_in") {
				t.Fatalf("expr=%q: expected cedar_attr_literal_list_in, got %v", expr, res.Unsupported)
			}
		}

		okRes := CompareBytes(
			FormatCedar,
			"authz.cedar",
			[]byte(`permit(principal, action, resource) when { ["secret", "internal"].contains(resource.class) };`),
			"authz.cedar",
			[]byte(`permit(principal, action, resource) when { resource.class == "secret" };`),
			Options{},
		)
		if okRes.Outcome != model.OutcomeProven {
			t.Fatalf("expected literal contains narrowing proven, got %+v", okRes)
		}
	})

	t.Run("entity_value_keys_do_not_collide", func(t *testing.T) {
		t.Parallel()
		e1 := entityValue(Entity{Type: "A", ID: "B::x"})
		e2 := entityValue(Entity{Type: "A::B", ID: "x"})
		if e1.key() == e2.key() {
			t.Fatalf("entity keys collided: %q", e1.key())
		}
		base := `permit(principal, action, resource); forbid(principal, action, resource) when { resource.owner == A::"B::x" };`
		head := `permit(principal, action, resource); forbid(principal, action, resource) when { resource.owner == A::B::"x" };`
		res := CompareBytes(FormatCedar, "authz.cedar", []byte(base), "authz.cedar", []byte(head), Options{})
		if res.Outcome != model.OutcomeDisproven || res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator {
			t.Fatalf("expected disproven distinguishing A::\"B::x\" from A::B::\"x\", got %+v", res)
		}
	})
}

func TestPolicyDiffRegoModesKeywordsSetsAndAssumptions(t *testing.T) {
	t.Parallel()

	t.Run("deny_only_to_allow_mode_checks_deny_non_weakening", func(t *testing.T) {
		t.Parallel()
		base := "package authz\nimport rego.v1\ndeny contains \"no root\" if {\n  input.user == \"root\"\n}\n"

		dropped := CompareBytes(FormatRego, "authz.rego", []byte(base), "authz.rego", []byte("package authz\nimport rego.v1\ndefault allow := false\n"), Options{})
		if dropped.Outcome != model.OutcomeDisproven || dropped.Counterexample == nil || !dropped.Counterexample.ReproducibleInEvaluator {
			t.Fatalf("expected disproven on dropped deny with default allow := false, got %+v", dropped)
		}
		if dropped.Counterexample.BaseResult != "deny" || dropped.Counterexample.HeadResult != "not_denied" {
			t.Fatalf("unexpected counterexample verdicts: %+v", dropped.Counterexample)
		}
		if !slices.Contains(dropped.Obligation.Assumptions, "rego_deny_overrides_allow") {
			t.Fatalf("missing rego_deny_overrides_allow assumption: %v", dropped.Obligation.Assumptions)
		}

		narrowed := CompareBytes(
			FormatRego,
			"authz.rego",
			[]byte(base),
			"authz.rego",
			[]byte("package authz\nimport rego.v1\ndefault allow := false\ndeny contains \"no root\" if {\n  input.user == \"root\"\n  input.env == \"prod\"\n}\n"),
			Options{},
		)
		if narrowed.Outcome != model.OutcomeDisproven || narrowed.Counterexample == nil || !narrowed.Counterexample.ReproducibleInEvaluator {
			t.Fatalf("expected disproven on narrowed deny with default allow := false, got %+v", narrowed)
		}

		preserved := CompareBytes(
			FormatRego,
			"authz.rego",
			[]byte(base),
			"authz.rego",
			[]byte("package authz\nimport rego.v1\ndefault allow := false\ndeny contains \"no root\" if {\n  input.user == \"root\"\n}\n"),
			Options{},
		)
		if preserved.Outcome != model.OutcomeUnknown || preserved.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected unknown/unsupported_semantics across deny-only to allow mode switch, got %+v", preserved)
		}
		if !slices.Contains(preserved.Unsupported, "rego_deny_only_mode_mismatch") {
			t.Fatalf("expected rego_deny_only_mode_mismatch, got %v", preserved.Unsupported)
		}

		allowTrue := CompareBytes(FormatRego, "authz.rego", []byte(base), "authz.rego", []byte("package authz\nimport rego.v1\ndefault allow := true\n"), Options{})
		if allowTrue.Outcome != model.OutcomeDisproven || allowTrue.Counterexample == nil || allowTrue.Counterexample.HeadResult != "allow" {
			t.Fatalf("expected disproven with head=allow on default allow := true, got %+v", allowTrue)
		}
	})

	t.Run("else_after_newline_or_comment_and_reserved_keywords_fail_closed", func(t *testing.T) {
		t.Parallel()
		base := "package authz\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n}\n"
		for _, head := range []string{
			base + "\n# trailing comment\nelse := {\"granted\"}\n",
			"package authz\nallow = true\n# comment\nelse := {\"granted\"}\n",
			base + "; else := {\"granted\"}\n",
		} {
			res := CompareBytes(FormatRego, "authz.rego", []byte(base), "authz.rego", []byte(head), Options{})
			if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonUnsupportedSemantics {
				t.Fatalf("expected unknown/unsupported_semantics for else clause in %q, got %+v", head, res)
			}
			if !slices.Contains(res.Unsupported, "rego_else_clause") {
				t.Fatalf("expected rego_else_clause, got %v", res.Unsupported)
			}
		}

		keywords := []string{"else", "default", "import", "package", "if", "in", "not", "some", "with", "as", "every", "contains", "null", "true", "false"}
		for _, kw := range keywords {
			head := base + "\n" + kw + " := {\"granted\"}\n"
			res := CompareBytes(FormatRego, "authz.rego", []byte(base), "authz.rego", []byte(head), Options{})
			wantReason := model.ReasonUnsupportedSemantics
			if kw == "default" || kw == "import" {
				// Top-level `default`/`import` dispatch fails closed as syntax error (incomplete_inputs).
				wantReason = model.ReasonIncompleteInputs
			}
			if res.Outcome != model.OutcomeUnknown || res.ReasonCode != wantReason {
				t.Fatalf("keyword %q: expected unknown/%s, got %+v", kw, wantReason, res)
			}
		}
		// Reserved keyword `else` before any allow/deny rule also hits parseRuleOrHelper directly.
		leadingElse := "package authz\nimport rego.v1\nelse := {\"granted\"}\ndefault allow := false\n"
		res := CompareBytes(FormatRego, "authz.rego", []byte(base), "authz.rego", []byte(leadingElse), Options{})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonUnsupportedSemantics || !slices.Contains(res.Unsupported, "rego_reserved_keyword:else") {
			t.Fatalf("leading else: expected unknown/unsupported_semantics (rego_reserved_keyword:else), got %+v", res)
		}
	})

	t.Run("indexed_set_lookup_with_false_or_null_fails_closed", func(t *testing.T) {
		t.Parallel()
		base := "package authz\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n}\n"
		for _, body := range []string{
			"f := {false}\ndeny if {\n  f[input.mfa]\n}\n",
			"f := {true, false}\ndeny if {\n  f[input.mfa]\n}\n",
			"deny if {\n  {false}[input.mfa]\n}\n",
			"f := {null}\ndeny if {\n  f[input.mfa]\n}\n",
		} {
			res := CompareBytes(FormatRego, "authz.rego", []byte(base), "authz.rego", []byte(base+body), Options{})
			if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonUnsupportedSemantics {
				t.Fatalf("body=%q: expected unknown/unsupported_semantics, got %+v", body, res)
			}
		}

		// Membership test (`in`) remains valid even when the set contains `false`.
		inFalse := base + "deny if {\n  input.mfa in {false}\n}\n"
		res := CompareBytes(FormatRego, "authz.rego", []byte(inFalse), "authz.rego", []byte(inFalse), Options{})
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("expected proven for `input.mfa in {false}`, got %+v", res)
		}
		if !slices.Contains(res.Obligation.Assumptions, "rego_deny_overrides_allow") {
			t.Fatalf("expected rego_deny_overrides_allow assumption, got %v", res.Obligation.Assumptions)
		}
	})
}

func TestEvaluateGitRangeRegoSiblingExpansionAndBounds(t *testing.T) {
	t.Parallel()

	initRepo := func(t *testing.T) (string, func(...string), func(string, string)) {
		t.Helper()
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
		write("policies/authz.rego", "package authz\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n}\n")
		write("other/billing.rego", "package billing\nimport rego.v1\ndefault allow := true\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "base rego")
		return dir, mustGit, write
	}

	t.Run("catches_same_package_sibling_allow_and_ignores_other_package", func(t *testing.T) {
		t.Parallel()
		dir, mustGit, write := initRepo(t)

		mustGit("checkout", "-b", "narrow-only")
		write("policies/authz.rego", "package authz\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n  input.mfa == true\n}\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "narrow authz")
		narrow := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/authz.rego", Format: FormatAuto, BaseSHA: "main", HeadSHA: "narrow-only",
		})
		if narrow.Outcome != model.OutcomeProven {
			t.Fatalf("expected proven ignoring billing package, got %+v", narrow)
		}
		if !slices.Contains(narrow.Obligation.Assumptions, "rego_deny_overrides_allow") {
			t.Fatalf("expected rego_deny_overrides_allow preserved in Git mode, got %v", narrow.Obligation.Assumptions)
		}

		mustGit("checkout", "main")
		mustGit("checkout", "-b", "sibling-allow")
		write("other/override.rego", "package authz\nimport rego.v1\nallow := true\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "add sibling allow in same package")
		widen := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/authz.rego", Format: FormatAuto, BaseSHA: "main", HeadSHA: "sibling-allow",
		})
		if widen.Outcome != model.OutcomeDisproven || widen.Counterexample == nil || !widen.Counterexample.ReproducibleInEvaluator {
			t.Fatalf("expected disproven from same-package sibling allow := true, got %+v", widen)
		}
	})

	t.Run("marks_incomplete_when_sibling_count_size_or_symlink_exceeds_bounds", func(t *testing.T) {
		t.Parallel()

		t.Run("max_files_bound", func(t *testing.T) {
			t.Parallel()
			dir, mustGit, write := initRepo(t)
			mustGit("checkout", "-b", "many-unrelated")
			for i := range MaxPolicyFiles {
				write(fmt.Sprintf("unrelated/u%03d.rego", i), fmt.Sprintf("package u%03d\nimport rego.v1\ndefault allow := false\n", i))
			}
			mustGit("add", ".")
			mustGit("commit", "-m", "add max unrelated packages")
			unrelatedRes := EvaluateGitRange(context.Background(), RangeOptions{
				RepoRoot: dir, RelPath: "policies/authz.rego", Format: FormatRego, BaseSHA: "main", HeadSHA: "many-unrelated",
			})
			if unrelatedRes.Outcome != model.OutcomeProven {
				t.Fatalf("expected proven when unrelated packages stay within inspection cap, got %+v", unrelatedRes)
			}

			mustGit("checkout", "main")
			mustGit("checkout", "-b", "many-same-package")
			for i := range MaxPolicyFiles {
				write(fmt.Sprintf("same/p%03d.rego", i), "package authz\nimport rego.v1\n")
			}
			mustGit("add", ".")
			mustGit("commit", "-m", "exceed max same-package policy files")
			res := EvaluateGitRange(context.Background(), RangeOptions{
				RepoRoot: dir, RelPath: "policies/authz.rego", Format: FormatRego, BaseSHA: "main", HeadSHA: "many-same-package",
			})
			if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(res.Unsupported, "rego_incomplete_package_scope") {
				t.Fatalf("expected unknown/incomplete_inputs on same-package count bound, got %+v", res)
			}
		})

		t.Run("aggregate_byte_budget_stops_siblings", func(t *testing.T) {
			t.Parallel()
			dir, mustGit, write := initRepo(t)
			mustGit("checkout", "-b", "huge-aggregate")
			chunk := "package other\n# " + strings.Repeat("y", MaxPolicyBytes-64) + "\n"
			for i := range 5 {
				write(fmt.Sprintf("other/big%d.rego", i), chunk)
			}
			mustGit("add", ".")
			mustGit("commit", "-m", "exceed aggregate rego byte limit")
			res := EvaluateGitRange(context.Background(), RangeOptions{
				RepoRoot: dir, RelPath: "policies/authz.rego", Format: FormatRego, BaseSHA: "main", HeadSHA: "huge-aggregate",
			})
			if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(res.Unsupported, "rego_incomplete_package_scope") {
				t.Fatalf("expected unknown/incomplete_inputs on aggregate byte budget, got %+v", res)
			}
		})

		t.Run("oversized_sibling", func(t *testing.T) {
			t.Parallel()
			dir, mustGit, write := initRepo(t)
			mustGit("checkout", "-b", "huge-sibling")
			write("other/huge.rego", "package other\n# "+strings.Repeat("x", MaxPolicyBytes+1)+"\n")
			mustGit("add", ".")
			mustGit("commit", "-m", "add oversized sibling")
			res := EvaluateGitRange(context.Background(), RangeOptions{
				RepoRoot: dir, RelPath: "policies/authz.rego", Format: FormatRego, BaseSHA: "main", HeadSHA: "huge-sibling",
			})
			if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(res.Unsupported, "rego_incomplete_package_scope") {
				t.Fatalf("expected unknown/incomplete_inputs on oversized sibling, got %+v", res)
			}
		})

		t.Run("symlink_sibling", func(t *testing.T) {
			t.Parallel()
			dir, mustGit, _ := initRepo(t)
			mustGit("checkout", "-b", "symlink-sibling")
			if err := os.Symlink("/etc/passwd", filepath.Join(dir, "other", "link.rego")); err != nil {
				t.Fatal(err)
			}
			mustGit("add", ".")
			mustGit("commit", "-m", "add symlink sibling")
			res := EvaluateGitRange(context.Background(), RangeOptions{
				RepoRoot: dir, RelPath: "policies/authz.rego", Format: FormatRego, BaseSHA: "main", HeadSHA: "symlink-sibling",
			})
			if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(res.Unsupported, "rego_incomplete_package_scope") {
				t.Fatalf("expected unknown/incomplete_inputs on symlink sibling, got %+v", res)
			}
		})
	})

	t.Run("deleting_sibling_deny_file_caught_as_disproven", func(t *testing.T) {
		t.Parallel()
		dir, mustGit, write := initRepo(t)
		write("policies/deny.rego", "package authz\nimport rego.v1\ndeny contains \"no root\" if {\n  input.user == \"root\"\n}\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "add deny sibling")
		mustGit("checkout", "-b", "drop-deny")
		if err := os.Remove(filepath.Join(dir, "policies", "deny.rego")); err != nil {
			t.Fatal(err)
		}
		mustGit("add", "-A")
		mustGit("commit", "-m", "remove deny sibling")
		res := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/deny.rego", Format: FormatRego, BaseSHA: "main", HeadSHA: "drop-deny",
		})
		if res.Outcome != model.OutcomeDisproven || res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator {
			t.Fatalf("expected disproven deleting sibling deny file, got %+v", res)
		}
	})
}

func TestRenderTextIncludesDeterministicBoundedCounterexampleInput(t *testing.T) {
	t.Parallel()

	regoRes := CompareBytes(
		FormatRego,
		"authz.rego",
		[]byte("package authz\nimport rego.v1\ndefault allow := false\nallow if { input.user == \"alice\" }\n"),
		"authz.rego",
		[]byte("package authz\nimport rego.v1\ndefault allow := false\nallow if { input.user == \"root\" }\n"),
		Options{},
	)
	txt := RenderText(regoRes)
	if !strings.Contains(txt, `  Input: {"input":{"user":"root"}}`) {
		t.Fatalf("expected deterministic JSON counterexample input in RenderText:\n%s", txt)
	}

	// Oversized structured inputs are truncated cleanly and preserve unescaped angle brackets.
	longRes := regoRes
	ceCopy := *regoRes.Counterexample
	ceCopy.Input = map[string]any{
		"a_key": "<missing>",
		"z_key": strings.Repeat("v", model.MaxCounterexampleInputJSONBytes+100),
	}
	longRes.Counterexample = &ceCopy
	longTxt := RenderText(longRes)
	if !strings.Contains(longTxt, `  Input: {"a_key":"<missing>","z_key":"`) || !strings.Contains(longTxt, `...`) {
		t.Fatalf("expected truncated deterministic JSON counterexample input:\n%s", longTxt)
	}
	if strings.Contains(longTxt, `\u003c`) {
		t.Fatalf("expected unescaped angle brackets in counterexample JSON:\n%s", longTxt)
	}
	for _, line := range strings.Split(longTxt, "\n") {
		if after, ok := strings.CutPrefix(line, "  Input: "); ok && len(after) > model.MaxCounterexampleInputJSONBytes {
			t.Fatalf("Input JSON line length %d exceeds max %d: %s", len(after), model.MaxCounterexampleInputJSONBytes, after)
		}
	}

	// Cedar counterexample input decodes length-prefixed attribute keys for display.
	cedarRes := CompareBytes(
		FormatCedar,
		"authz.cedar",
		[]byte(`permit(principal, action, resource) when { principal.role == "admin" && principal has "profile.name" };`),
		"authz.cedar",
		[]byte(`permit(principal, action, resource) when { principal.role == "viewer" && principal has "profile.name" };`),
		Options{},
	)
	if cedarRes.Outcome != model.OutcomeDisproven || cedarRes.Counterexample == nil {
		t.Fatalf("expected disproven cedar result, got %+v", cedarRes)
	}
	attrs, ok := cedarRes.Counterexample.Input["attrs"].(map[string]any)
	if !ok {
		t.Fatalf("expected attrs map in cedar counterexample, got %+v", cedarRes.Counterexample.Input)
	}
	if _, raw := attrs[encodeAttrKey([]string{"principal", "role"})]; raw {
		t.Fatalf("unexpected raw encoded attr key in cedar counterexample: %+v", attrs)
	}
	if attrs["principal.role"] != "viewer" {
		t.Fatalf("expected decoded principal.role=viewer, got %+v", attrs)
	}
	if _, quotedOK := attrs[`principal["profile.name"]`]; !quotedOK {
		t.Fatalf("expected decoded principal[\"profile.name\"] key, got %+v", attrs)
	}
}

func TestPolicyDiffHeaderAgreementDirectoryScopeAndShadowing(t *testing.T) {
	t.Parallel()

	initRepo := func(t *testing.T) (string, func(...string), func(string, string)) {
		t.Helper()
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
		return dir, mustGit, write
	}

	t.Run("package_whitespace_around_dot_matches_full_parser", func(t *testing.T) {
		t.Parallel()
		dir, mustGit, write := initRepo(t)
		write("policies/authz.rego", "package authz. api\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n}\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "base spaced package")
		mustGit("checkout", "-b", "sibling-spaced")
		write("other/allow.rego", "package authz.api\nimport rego.v1\nallow := true\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "add sibling in authz.api")
		res := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/authz.rego", Format: FormatRego, BaseSHA: "main", HeadSHA: "sibling-spaced",
		})
		if res.Outcome != model.OutcomeDisproven || res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator {
			t.Fatalf("expected disproven matching spaced package header, got %+v", res)
		}

		// Failed target header extraction marks incomplete rather than skipping expansion.
		mustGit("checkout", "main")
		mustGit("checkout", "-b", "bad-target-header")
		write("policies/authz.rego", "package authz.\n")
		write("other/x.rego", "package billing\ndefault allow := false\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "malformed target package")
		badRes := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/authz.rego", Format: FormatRego, BaseSHA: "main", HeadSHA: "bad-target-header",
		})
		if badRes.Outcome != model.OutcomeUnknown {
			t.Fatalf("expected unknown on malformed target header, got %+v", badRes)
		}
	})

	t.Run("file_to_directory_transition_fails_closed", func(t *testing.T) {
		t.Parallel()
		dir, mustGit, write := initRepo(t)
		write("policies/authz.rego", "package authz\nimport rego.v1\ndefault allow := false\n")
		write("policies/authz.cedar", `permit(principal == User::"alice", action, resource);`+"\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "base files")

		mustGit("checkout", "-b", "rego-to-dir")
		if err := os.Remove(filepath.Join(dir, "policies", "authz.rego")); err != nil {
			t.Fatal(err)
		}
		write("policies/authz.rego/other.rego", "package billing\nimport rego.v1\ndefault allow := true\n")
		mustGit("add", "-A")
		mustGit("commit", "-m", "replace rego file with directory")
		regoRes := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/authz.rego", Format: FormatAuto, BaseSHA: "main", HeadSHA: "rego-to-dir",
		})
		if regoRes.Outcome != model.OutcomeUnknown || regoRes.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(regoRes.Unsupported, "policy_target_is_directory") {
			t.Fatalf("expected unknown/policy_target_is_directory for rego file->dir, got %+v", regoRes)
		}

		mustGit("checkout", "main")
		mustGit("checkout", "-b", "cedar-to-dir")
		if err := os.Remove(filepath.Join(dir, "policies", "authz.cedar")); err != nil {
			t.Fatal(err)
		}
		write("policies/authz.cedar/other.cedar", `permit(principal, action, resource);`+"\n")
		mustGit("add", "-A")
		mustGit("commit", "-m", "replace cedar file with directory")
		cedarRes := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/authz.cedar", Format: FormatAuto, BaseSHA: "main", HeadSHA: "cedar-to-dir",
		})
		if cedarRes.Outcome != model.OutcomeUnknown || cedarRes.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(cedarRes.Unsupported, "policy_target_is_directory") {
			t.Fatalf("expected unknown/policy_target_is_directory for cedar file->dir, got %+v", cedarRes)
		}
	})

	t.Run("directory_rego_expands_external_same_package_and_ignores_unrelated_cedar", func(t *testing.T) {
		t.Parallel()
		dir, mustGit, write := initRepo(t)
		write("policies/guard.rego", "package authz\nimport rego.v1\ndefault allow := false\ndeny if {\n  input.user == \"root\"\n}\n")
		write("other/allow.rego", "package authz\nimport rego.v1\nallow if {\n  input.role == \"eng\"\n}\n")
		write("infra/net.cedar", `permit(principal, action, resource);`+"\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "base dir rego with external same package and cedar")

		mustGit("checkout", "-b", "drop-guard-deny")
		write("policies/guard.rego", "package authz\nimport rego.v1\ndefault allow := false\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "drop deny in guard.rego")
		res := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies", Format: FormatAuto, BaseSHA: "main", HeadSHA: "drop-guard-deny",
		})
		if res.Outcome != model.OutcomeDisproven || res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator {
			t.Fatalf("expected disproven via external same-package allow.rego, got %+v", res)
		}

		// Unrelated external .cedar must not fail a clean Rego directory comparison.
		mustGit("checkout", "main")
		mustGit("checkout", "-b", "clean-rego-dir")
		write("policies/guard.rego", "package authz\nimport rego.v1\ndefault allow := false\ndeny if {\n  input.user == \"root\"\n}\ndeny if {\n  input.user == \"eve\"\n}\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "add extra deny in guard.rego")
		cleanRes := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies", Format: FormatAuto, BaseSHA: "main", HeadSHA: "clean-rego-dir",
		})
		if cleanRes.Outcome != model.OutcomeProven {
			t.Fatalf("expected proven despite unrelated infra/net.cedar, got %+v", cleanRes)
		}
	})

	t.Run("standalone_rego_deny_removal_with_default_allow_false_fails_closed", func(t *testing.T) {
		t.Parallel()
		base := "package authz\nimport rego.v1\ndefault allow := false\ndeny if {\n  input.user == \"root\"\n}\n"
		head := "package authz\nimport rego.v1\ndefault allow := false\n"
		res := CompareBytes(FormatRego, "guard.rego", []byte(base), "guard.rego", []byte(head), Options{})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(res.Unsupported, "single_file_rego_deny_removed_or_narrowed") {
			t.Fatalf("expected unknown/incomplete_inputs on standalone rego deny removal, got %+v", res)
		}
	})

	t.Run("parent_package_sibling_marks_incomplete_scope", func(t *testing.T) {
		t.Parallel()
		dir, mustGit, write := initRepo(t)
		write("policies/rules.rego", "package authz.rules\nimport rego.v1\ndefault allow := false\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "base child package")
		mustGit("checkout", "-b", "parent-ref-head")
		write("other/parent.rego", "package authz\nimport rego.v1\nrules.allow if { true }\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "add parent package ref head")
		res := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/rules.rego", Format: FormatRego, BaseSHA: "main", HeadSHA: "parent-ref-head",
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(res.Unsupported, "rego_incomplete_package_scope") {
			t.Fatalf("expected unknown/incomplete_inputs on parent-package sibling, got %+v", res)
		}
	})

	t.Run("deny_message_var_shadowing_helper_fails_closed", func(t *testing.T) {
		t.Parallel()
		base := "package authz\nimport rego.v1\nadmins := {\"root\"}\ndefault allow := false\ndeny contains msg if {\n  msg := \"no\"\n  input.user in admins\n}\n"
		cases := []struct {
			name string
			head string
		}{
			{
				name: "helper_before_rule",
				head: "package authz\nimport rego.v1\nadmins := {\"root\"}\ndefault allow := false\ndeny contains admins if {\n  admins := \"no\"\n  input.user in admins\n}\n",
			},
			{
				name: "rule_before_helper",
				head: "package authz\nimport rego.v1\ndefault allow := false\ndeny contains admins if {\n  admins := \"no\"\n  input.user == \"root\"\n}\nadmins := {\"root\"}\n",
			},
			{
				name: "legacy_bracket_shadow",
				head: "package authz\nadmins = {\"root\"}\ndefault allow = false\ndeny[admins] {\n  admins := \"no\"\n  input.user in admins\n}\n",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				res := CompareBytes(FormatRego, "authz.rego", []byte(base), "authz.rego", []byte(tc.head), Options{})
				if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonUnsupportedSemantics || !slices.Contains(res.Unsupported, "rego_shadowed_helper:admins") {
					t.Fatalf("expected unknown/rego_shadowed_helper:admins, got %+v", res)
				}
			})
		}
	})

	t.Run("package_unicode_whitespace_matches_full_parser", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			ws   string
		}{
			{name: "nbsp", ws: "\u00a0"},
			{name: "vertical_tab", ws: "\v"},
			{name: "form_feed", ws: "\f"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				dir, mustGit, write := initRepo(t)
				write("policies/authz.rego", "package authz"+tc.ws+".api\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n}\n")
				mustGit("add", ".")
				mustGit("commit", "-m", "base ws package")
				mustGit("checkout", "-b", "sibling-ws")
				write("other/allow.rego", "package authz.api\nimport rego.v1\nallow := true\n")
				mustGit("add", ".")
				mustGit("commit", "-m", "add sibling allow in authz.api")
				res := EvaluateGitRange(context.Background(), RangeOptions{
					RepoRoot: dir, RelPath: "policies/authz.rego", Format: FormatRego, BaseSHA: "main", HeadSHA: "sibling-ws",
				})
				if res.Outcome != model.OutcomeDisproven || res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator {
					t.Fatalf("ws=%q: expected disproven matching package header, got %+v", tc.ws, res)
				}
			})
		}
	})

	t.Run("submodule_overlap_and_external_submodule_change_fail_closed", func(t *testing.T) {
		t.Parallel()
		dir, mustGit, write := initRepo(t)
		write("policies/authz.rego", "package authz\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n}\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "base rego")
		baseCommitCmd := exec.CommandContext(context.Background(), "git", "rev-parse", "HEAD")
		baseCommitCmd.Dir = dir
		shaBytes, err := baseCommitCmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		commitSHA := strings.TrimSpace(string(shaBytes))

		// Replace single file with gitlink (mode 160000).
		mustGit("checkout", "-b", "file-to-submodule")
		mustGit("rm", "policies/authz.rego")
		mustGit("update-index", "--add", "--cacheinfo", "160000,"+commitSHA+",policies/authz.rego")
		mustGit("commit", "-m", "replace file with submodule")
		fileSubRes := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/authz.rego", Format: FormatAuto, BaseSHA: "main", HeadSHA: "file-to-submodule",
		})
		if fileSubRes.Outcome != model.OutcomeUnknown || fileSubRes.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(fileSubRes.Unsupported, "policy_target_submodule") {
			t.Fatalf("expected unknown/policy_target_submodule on file->submodule, got %+v", fileSubRes)
		}

		// Replace enclosing directory with gitlink (mode 160000).
		mustGit("checkout", "main")
		mustGit("checkout", "-b", "dir-to-submodule")
		mustGit("rm", "-r", "policies")
		mustGit("update-index", "--add", "--cacheinfo", "160000,"+commitSHA+",policies")
		mustGit("commit", "-m", "replace dir with submodule")
		dirSubRes := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies", Format: FormatAuto, BaseSHA: "main", HeadSHA: "dir-to-submodule",
		})
		if dirSubRes.Outcome != model.OutcomeUnknown || dirSubRes.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(dirSubRes.Unsupported, "policy_target_submodule") {
			t.Fatalf("expected unknown/policy_target_submodule on dir->submodule, got %+v", dirSubRes)
		}
		aboveSubRes := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/authz.rego", Format: FormatAuto, BaseSHA: "main", HeadSHA: "dir-to-submodule",
		})
		if aboveSubRes.Outcome != model.OutcomeUnknown || aboveSubRes.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(aboveSubRes.Unsupported, "policy_target_submodule") {
			t.Fatalf("expected unknown/policy_target_submodule on submodule above target, got %+v", aboveSubRes)
		}

		// Adding a submodule elsewhere invalidates complete Rego package scope.
		mustGit("checkout", "main")
		mustGit("checkout", "-b", "external-submodule")
		mustGit("update-index", "--add", "--cacheinfo", "160000,"+commitSHA+",ext/sub")
		mustGit("commit", "-m", "add external submodule")
		extSubRes := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/authz.rego", Format: FormatRego, BaseSHA: "main", HeadSHA: "external-submodule",
		})
		if extSubRes.Outcome != model.OutcomeUnknown || extSubRes.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(extSubRes.Unsupported, "rego_incomplete_package_scope") {
			t.Fatalf("expected unknown/rego_incomplete_package_scope on external submodule add, got %+v", extSubRes)
		}

		// Unchanged external submodule: dropped Cedar forbid or Rego deny fails closed,
		// while pure narrowing diffs stay proven for both file and directory targets.
		mustGit("checkout", "main")
		mustGit("checkout", "-b", "unchanged-sub-base")
		write("policies/guard.rego", "package guard\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n}\ndeny if {\n  input.user == \"root\"\n}\n")
		write("policies/restrict.cedar", `forbid(principal == User::"bob", action == Action::"read", resource == Doc::"1");`+"\n")
		mustGit("add", ".")
		mustGit("update-index", "--add", "--cacheinfo", "160000,"+commitSHA+",ext/sub")
		mustGit("commit", "-m", "base with unchanged external submodule")

		mustGit("checkout", "-b", "unchanged-sub-drop-cedar-forbid")
		write("policies/restrict.cedar", "")
		mustGit("add", ".")
		mustGit("commit", "-m", "drop cedar forbid with unchanged submodule")
		cedarDropSub := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/restrict.cedar", Format: FormatCedar, BaseSHA: "unchanged-sub-base", HeadSHA: "unchanged-sub-drop-cedar-forbid",
		})
		if cedarDropSub.Outcome != model.OutcomeUnknown || cedarDropSub.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(cedarDropSub.Unsupported, "single_file_cedar_forbid_removed_or_narrowed") {
			t.Fatalf("expected unknown/single_file_cedar_forbid_removed_or_narrowed with unchanged submodule, got %+v", cedarDropSub)
		}

		mustGit("checkout", "unchanged-sub-base")
		mustGit("checkout", "-b", "unchanged-sub-cedar-narrow-base")
		write("policies/allow.cedar", `permit(principal, action == Action::"read", resource == Doc::"1");`+"\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "add cedar permit with unchanged submodule")

		mustGit("checkout", "-b", "unchanged-sub-narrow-cedar-only")
		write("policies/allow.cedar", `permit(principal == User::"alice", action == Action::"read", resource == Doc::"1");`+"\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "narrow cedar permit with unchanged submodule")
		cedarNarrowFileSub := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/allow.cedar", Format: FormatCedar, BaseSHA: "unchanged-sub-cedar-narrow-base", HeadSHA: "unchanged-sub-narrow-cedar-only",
		})
		if cedarNarrowFileSub.Outcome != model.OutcomeProven {
			t.Fatalf("expected proven for pure Cedar file narrowing with unchanged submodule, got %+v", cedarNarrowFileSub)
		}
		cedarNarrowDirSub := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies", Format: FormatCedar, BaseSHA: "unchanged-sub-cedar-narrow-base", HeadSHA: "unchanged-sub-narrow-cedar-only",
		})
		if cedarNarrowDirSub.Outcome != model.OutcomeProven {
			t.Fatalf("expected proven for pure Cedar directory narrowing with unchanged submodule, got %+v", cedarNarrowDirSub)
		}

		mustGit("checkout", "unchanged-sub-base")
		mustGit("checkout", "-b", "unchanged-sub-drop-rego-deny")
		write("policies/guard.rego", "package guard\nimport rego.v1\ndefault allow := false\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "drop rego deny with unchanged submodule")
		regoDropSub := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/guard.rego", Format: FormatRego, BaseSHA: "unchanged-sub-base", HeadSHA: "unchanged-sub-drop-rego-deny",
		})
		if regoDropSub.Outcome != model.OutcomeUnknown || regoDropSub.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(regoDropSub.Unsupported, "single_file_rego_deny_removed_or_narrowed") {
			t.Fatalf("expected unknown/single_file_rego_deny_removed_or_narrowed with unchanged submodule, got %+v", regoDropSub)
		}

		mustGit("checkout", "unchanged-sub-base")
		mustGit("checkout", "-b", "unchanged-sub-narrow-only")
		write("policies/guard.rego", "package guard\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n  input.mfa == true\n}\ndeny if {\n  input.user == \"root\"\n}\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "narrow rego allow with unchanged submodule")
		regoNarrowSub := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/guard.rego", Format: FormatRego, BaseSHA: "unchanged-sub-base", HeadSHA: "unchanged-sub-narrow-only",
		})
		if regoNarrowSub.Outcome != model.OutcomeProven {
			t.Fatalf("expected proven for pure narrowing with unchanged submodule, got %+v", regoNarrowSub)
		}

		// Directory-target Rego under an unchanged external submodule uses a single-package directory.
		mustGit("checkout", "unchanged-sub-base")
		mustGit("checkout", "-b", "unchanged-sub-rego-dir-base")
		write("rego_guard/guard.rego", "package guard_dir\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n}\ndeny if {\n  input.user == \"root\"\n}\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "single-package rego dir with unchanged submodule")

		mustGit("checkout", "-b", "unchanged-sub-rego-dir-drop-deny")
		write("rego_guard/guard.rego", "package guard_dir\nimport rego.v1\ndefault allow := false\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "drop rego deny in dir with unchanged submodule")
		regoDropDirSub := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "rego_guard", Format: FormatRego, BaseSHA: "unchanged-sub-rego-dir-base", HeadSHA: "unchanged-sub-rego-dir-drop-deny",
		})
		if regoDropDirSub.Outcome != model.OutcomeUnknown || regoDropDirSub.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(regoDropDirSub.Unsupported, "single_file_rego_deny_removed_or_narrowed") {
			t.Fatalf("expected unknown/single_file_rego_deny_removed_or_narrowed for Rego dir with unchanged submodule, got %+v", regoDropDirSub)
		}

		mustGit("checkout", "unchanged-sub-rego-dir-base")
		mustGit("checkout", "-b", "unchanged-sub-rego-dir-narrow-only")
		write("rego_guard/guard.rego", "package guard_dir\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n  input.mfa == true\n}\ndeny if {\n  input.user == \"root\"\n}\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "narrow rego allow in dir with unchanged submodule")
		regoNarrowDirSub := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "rego_guard", Format: FormatRego, BaseSHA: "unchanged-sub-rego-dir-base", HeadSHA: "unchanged-sub-rego-dir-narrow-only",
		})
		if regoNarrowDirSub.Outcome != model.OutcomeProven {
			t.Fatalf("expected proven for pure Rego directory narrowing with unchanged submodule, got %+v", regoNarrowDirSub)
		}
	})

	t.Run("mixed_cedar_bytes_count_toward_rego_sibling_budget", func(t *testing.T) {
		t.Parallel()
		dir, mustGit, write := initRepo(t)
		cedarChunk := "// " + strings.Repeat("a", MaxPolicyBytes-64) + "\n"
		for i := range 4 {
			write(fmt.Sprintf("policies/c%d.cedar", i), cedarChunk)
		}
		write("policies/authz.rego", "package authz\nimport rego.v1\ndefault allow := false\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "base mixed scope near byte cap")

		mustGit("checkout", "-b", "add-external-rego-over-cap")
		write("other/extra.rego", "package other\n# "+strings.Repeat("b", 1024)+"\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "push aggregate bytes past MaxTotalPolicyBytes")

		res := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies", Format: FormatAuto, BaseSHA: "main", HeadSHA: "add-external-rego-over-cap",
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(res.Unsupported, "rego_incomplete_package_scope") {
			t.Fatalf("expected unknown/rego_incomplete_package_scope when cedar+rego exceed MaxTotalPolicyBytes, got %+v", res)
		}
	})

	t.Run("sibling_inspection_cap_at_512", func(t *testing.T) {
		t.Parallel()
		dir, mustGit, write := initRepo(t)
		write("policies/authz.rego", "package authz\nimport rego.v1\ndefault allow := false\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "base rego")

		mustGit("checkout", "-b", "at-inspection-cap")
		for i := range maxInspectedRegoSiblings {
			write(fmt.Sprintf("unrelated/u%03d.rego", i), fmt.Sprintf("package u%03d\n", i))
		}
		mustGit("add", ".")
		mustGit("commit", "-m", "512 unrelated siblings")
		atCapRes := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/authz.rego", Format: FormatRego, BaseSHA: "main", HeadSHA: "at-inspection-cap",
		})
		if atCapRes.Outcome != model.OutcomeProven {
			t.Fatalf("expected proven at exact 512-sibling cap, got %+v", atCapRes)
		}

		mustGit("checkout", "-b", "over-inspection-cap")
		write(fmt.Sprintf("unrelated/u%03d.rego", maxInspectedRegoSiblings), fmt.Sprintf("package u%03d\n", maxInspectedRegoSiblings))
		mustGit("add", ".")
		mustGit("commit", "-m", "513 unrelated siblings")
		overCapRes := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: dir, RelPath: "policies/authz.rego", Format: FormatRego, BaseSHA: "main", HeadSHA: "over-inspection-cap",
		})
		if overCapRes.Outcome != model.OutcomeUnknown || overCapRes.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(overCapRes.Unsupported, "rego_incomplete_package_scope") {
			t.Fatalf("expected unknown/rego_incomplete_package_scope at 513 siblings, got %+v", overCapRes)
		}
	})

	t.Run("rejects_subdirectory_repo_root", func(t *testing.T) {
		t.Parallel()
		dir, mustGit, write := initRepo(t)
		write("policies/x.rego", "package authz\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n}\n")
		write("services/a/policies/x.rego", "package authz\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n}\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "base root and subdir policies")

		mustGit("checkout", "-b", "subdir-widens-root-narrows")
		// Root policy narrows safely while subdir policy widens access.
		write("policies/x.rego", "package authz\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n  input.mfa == true\n}\n")
		write("services/a/policies/x.rego", "package authz\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n}\nallow if {\n  input.role == \"guest\"\n}\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "narrow root policy and widen subdir policy")

		res := EvaluateGitRange(context.Background(), RangeOptions{
			RepoRoot: filepath.Join(dir, "services", "a"),
			RelPath:  "policies/x.rego",
			Format:   FormatRego,
			BaseSHA:  "main",
			HeadSHA:  "subdir-widens-root-narrows",
		})
		if !res.IOError || res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonIncompleteInputs || !strings.Contains(res.Error, "subdirectory") {
			t.Fatalf("expected IOError/failed/incomplete_inputs mentioning subdirectory for subdirectory RepoRoot, got %+v", res)
		}
	})
}
