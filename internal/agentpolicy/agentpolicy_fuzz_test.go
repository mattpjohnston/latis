package agentpolicy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
)

func FuzzParseAgentPolicy(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"schema":"latis-agent-policy/v1"}`),
		[]byte(`{"schema":"latis-agent-policy/v1","read_only":true,"denied_tools":["shell_exec"]}`),
		[]byte(`{"schema":"latis-agent-policy/v1","allowed_tools":["read_file","write_file"],"write_globs":["internal/**","cmd/**/*.go"],"require_approval_for":["write_file"],"max_file_bytes":1024,"max_tool_calls":10}`),
		[]byte(`{"schema":"latis-agent-policy/v1","read_only":true,"READ_ONLY":false}`),
		[]byte(`{"schema":"latis-agent-policy/v1","write_globs":[".git/**"]}`),
		[]byte(`{"schema":"latis-agent-policy/v1","write_globs":["a?.go"]}`),
		[]byte(`{"schema":"latis-agent-policy/v1"} {}`),
		[]byte(""),
		[]byte("null"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := ParseStrict(raw)
		if err != nil {
			return
		}
		if valErr := p.Validate(); valErr != nil {
			t.Fatalf("parsed policy failed Validate(): %v", valErr)
		}
		cp, compErr := Compile(p)
		if compErr != nil {
			t.Fatalf("parsed policy failed Compile(): %v", compErr)
		}
		digest := p.CanonicalDigest()
		if !strings.HasPrefix(digest, "sha256:") {
			t.Fatalf("invalid canonical digest %q", digest)
		}

		rtBytes, marshalErr := json.Marshal(p)
		if marshalErr != nil {
			t.Fatalf("json.Marshal(parsed): %v", marshalErr)
		}
		rtPolicy, rtErr := ParseStrict(rtBytes)
		if rtErr != nil {
			t.Fatalf("round-trip ParseStrict failed: %v", rtErr)
		}
		if rtPolicy.CanonicalDigest() != digest {
			t.Fatalf("round-trip digest mismatch: %s != %s", rtPolicy.CanonicalDigest(), digest)
		}

		// Fail-closed sanity checks on invalid inputs.
		if cp.Evaluate(ActionRequest{Tool: "unknown", CallIndex: 1}).Allowed {
			t.Fatal("unknown tool must never be allowed")
		}
		if cp.Evaluate(ActionRequest{Tool: "read_file", TargetPath: ".git/config", CallIndex: 1}).Allowed {
			t.Fatal(".git path must never be allowed")
		}
		if cp.Evaluate(ActionRequest{Tool: "read_file", TargetPath: "a", CallIndex: 0}).Allowed {
			t.Fatal("call_index=0 must never be allowed")
		}
	})
}

func FuzzAgentPolicyDiff(f *testing.F) {
	f.Add(
		[]byte(`{"schema":"latis-agent-policy/v1","write_globs":["internal/**"],"max_file_bytes":1024,"max_tool_calls":16}`),
		[]byte(`{"schema":"latis-agent-policy/v1","write_globs":["**"],"max_file_bytes":2048,"max_tool_calls":32}`),
	)
	f.Add(
		[]byte(`{"schema":"latis-agent-policy/v1","read_only":true}`),
		[]byte(`{"schema":"latis-agent-policy/v1","read_only":false}`),
	)
	f.Add(
		[]byte(`{"schema":"latis-agent-policy/v1","write_globs":["dir/*/*.go"]}`),
		[]byte(`{"schema":"latis-agent-policy/v1","write_globs":["dir/**/*.go"]}`),
	)
	f.Add(
		[]byte(`{"schema":"latis-agent-policy/v1","write_globs":[".github/**"]}`),
		[]byte(`{"schema":"latis-agent-policy/v1","write_globs":[".git*"]}`),
	)

	f.Fuzz(func(t *testing.T, baseRaw, headRaw []byte) {
		base, baseErr := ParseStrict(baseRaw)
		head, headErr := ParseStrict(headRaw)
		if baseErr != nil || headErr != nil {
			res := ComparePolicies(base, head)
			if res.Outcome == model.OutcomeDisproven && res.Counterexample != nil {
				// Both valid only if zero-value Policy passed? Zero schema is invalid, so cannot be valid.
				t.Fatalf("unexpected disproof when ParseStrict failed: %+v", res)
			}
			return
		}

		// Reflexivity: every valid policy is trivially contained in itself.
		selfRes := ComparePolicies(base, base)
		if selfRes.Outcome != model.OutcomeProven {
			t.Fatalf("reflexivity failed: %+v", selfRes)
		}

		res := ComparePolicies(base, head)
		switch res.Outcome {
		case model.OutcomeProven:
			if res.Counterexample != nil {
				t.Fatalf("OutcomeProven must not carry counterexample: %+v", res)
			}
		case model.OutcomeUnknown:
			if res.Counterexample != nil {
				t.Fatalf("OutcomeUnknown must not carry counterexample: %+v", res)
			}
		case model.OutcomeDisproven:
			if res.Counterexample == nil {
				t.Fatal("OutcomeDisproven missing counterexample")
			}
			if err := res.Counterexample.ValidateInvariants(); err != nil {
				t.Fatalf("invalid counterexample: %v", err)
			}
			if !res.Counterexample.ReproducibleInEvaluator {
				t.Fatal("counterexample must be marked ReproducibleInEvaluator")
			}
			in := res.Counterexample.Input
			witness := ActionRequest{
				Tool:       in["tool"].(string),
				TargetPath: in["path"].(string),
				FileBytes:  in["bytes"].(int),
				CallIndex:  in["call_index"].(int),
				Approved:   in["approved"].(bool),
			}
			bc, err := Compile(base)
			if err != nil {
				t.Fatalf("Compile(base): %v", err)
			}
			hc, err := Compile(head)
			if err != nil {
				t.Fatalf("Compile(head): %v", err)
			}
			if bc.Evaluate(witness).Allowed || !hc.Evaluate(witness).Allowed {
				t.Fatalf("fuzz counterexample failed evaluator replay: witness=%+v base=%+v head=%+v",
					witness, bc.Evaluate(witness), hc.Evaluate(witness))
			}
		case model.OutcomePassed, model.OutcomeFailed, model.OutcomeError:
			t.Fatalf("unexpected ComparePolicies outcome %q", res.Outcome)
		}
	})
}
