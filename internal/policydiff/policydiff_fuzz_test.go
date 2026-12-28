package policydiff

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
)

func FuzzParseCedarPolicy(f *testing.F) {
	f.Add(`permit(principal == User::"alice", action == Action::"read", resource == Doc::"1");`)
	f.Add(`permit(principal in Group::"eng", action, resource) when { principal.mfa == true } unless { principal.suspended };`)
	f.Add(`forbid(principal == User::"bob", action, resource) when { principal.name like "bot*" };`)
	f.Add(`@id("p1") permit(principal is User, action in [Action::"read"], resource) when { context.ip == "1.2.3.4" };`)
	f.Add(`permit(principal == ?principal, action, resource);`)
	f.Add(`/* invalid block comment */`)

	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > 64*1024 {
			return
		}
		res := CompareBytes(FormatCedar, "fuzz.cedar", []byte(data), "fuzz.cedar", []byte(data), Options{})
		if !res.Outcome.IsValid() {
			t.Fatalf("invalid outcome %q", res.Outcome)
		}
		if res.Outcome == model.OutcomeProven && !res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("proven result must have complete_for_scope=true")
		}
		if res.Outcome == model.OutcomeUnknown && res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("unknown result must have complete_for_scope=false")
		}
		if res.Outcome == model.OutcomeDisproven {
			if res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator {
				t.Fatalf("disproven self-comparison must never lack reproducible counterexample")
			}
			t.Fatalf("identical policy compared to itself must not be disproven: %+v", res)
		}
	})
}

func FuzzParseRegoPolicy(f *testing.F) {
	f.Add("package authz\nimport rego.v1\ndefault allow := false\nallow if { input.user == \"alice\" }\n")
	f.Add("package authz\ndefault allow = false\nadmins = {\"a\", \"b\"}\nallow { admins[input.user] }\ndeny[\"no\"] { input.suspended }\n")
	f.Add("package authz\nimport rego.v1\ndefault allow := true\ndeny contains msg if { input.role == \"guest\"; msg := \"denied\" }\n")
	f.Add("package authz\nimport rego.v1\nallow if { data.admins[input.user] }\n")
	f.Add("package authz\nimport rego.v1\nallow if { http.send({\"url\": \"x\"}) }\n")
	f.Add("package authz\nimport rego.v1\nroles := {r | r := input.roles}\nallow if { input.role in roles }\n")

	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > 64*1024 {
			return
		}
		res := CompareBytes(FormatRego, "fuzz.rego", []byte(data), "fuzz.rego", []byte(data), Options{})
		if !res.Outcome.IsValid() {
			t.Fatalf("invalid outcome %q", res.Outcome)
		}
		if res.Outcome == model.OutcomeProven && !res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("proven result must have complete_for_scope=true")
		}
		if res.Outcome == model.OutcomeUnknown && res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("unknown result must have complete_for_scope=false")
		}
		if res.Outcome == model.OutcomeDisproven {
			t.Fatalf("identical rego policy compared to itself must not be disproven: %+v", res)
		}
	})
}
