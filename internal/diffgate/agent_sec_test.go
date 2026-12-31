package diffgate_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/agentpolicy"
	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func TestDiffGateAgentSecFindingIntroductionAndPackIsolation(t *testing.T) {
	t.Parallel()

	t.Run("introducing_agent_sec_finding_blocks_under_agent_sec_not_pqc", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("README.md", "# demo\n")
		r.commitAll("base")

		r.write(".mcp.json", "{\n  \"mcpServers\": {\n    \"remote\": {\"url\": \"http://mcp.remote.example.com/sse\"}\n  }\n}\n")
		r.write(".codex/config.toml", "sandbox_mode = \"danger-full-access\"\n")
		r.commitAll("head")

		res, err := diffgate.EvaluateRange(context.Background(), r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackAgentSec))
		if err != nil {
			t.Fatalf("EvaluateRange(agent-sec): %v", err)
		}
		if invErr := res.ValidateInvariants(); invErr != nil {
			t.Fatalf("ValidateInvariants: %v", invErr)
		}
		if res.GateStatus != model.GateFail || len(res.Regressions) < 2 {
			t.Fatalf("expected GateFail with >=2 LATIS-GATE-005 regressions, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
		for _, reg := range res.Regressions {
			if reg.RuleID != policy.RuleGateAgentSecRegression {
				t.Fatalf("expected LATIS-GATE-005, got %s", reg.RuleID)
			}
		}
		if res.AgentPolicyDiff != nil {
			t.Fatalf("expected nil AgentPolicyDiff when no .latis/agent-policy.json exists, got %+v", res.AgentPolicyDiff)
		}

		// PQC and hardening packs must ignore agent-sec violations and omit agent_policy_diff.
		for _, pack := range []model.PackID{model.PackPQC, model.PackHardening} {
			otherRes, otherErr := diffgate.EvaluateRange(context.Background(), r.dir, "HEAD~1..HEAD", policyWithPack(t, pack))
			if otherErr != nil {
				t.Fatalf("EvaluateRange(%s): %v", pack, otherErr)
			}
			if otherRes.GateStatus != model.GatePass || len(otherRes.Regressions) != 0 {
				t.Fatalf("pack %s leaked agent-sec regressions: %+v", pack, otherRes.Regressions)
			}
			if otherRes.AgentPolicyDiff != nil {
				t.Fatalf("pack %s populated AgentPolicyDiff: %+v", pack, otherRes.AgentPolicyDiff)
			}
			rawJSON, mErr := json.Marshal(otherRes)
			if mErr != nil {
				t.Fatalf("marshal DiffResult: %v", mErr)
			}
			if strings.Contains(string(rawJSON), "agent_policy_diff") {
				t.Fatalf("pack %s serialized agent_policy_diff in JSON: %s", pack, rawJSON)
			}
		}
	})

	t.Run("inline_exemption_added_without_base_approval_fails", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("README.md", "# demo\n")
		r.commitAll("base")

		r.write(".codex/config.toml", "sandbox_mode = \"danger-full-access\" # latis-exempt: temporary\n")
		r.commitAll("head")

		res, err := diffgate.EvaluateRange(context.Background(), r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackAgentSec))
		if err != nil {
			t.Fatalf("EvaluateRange: %v", err)
		}
		if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || res.Regressions[0].RuleID != policy.RuleGateAgentSecRegression {
			t.Fatalf("expected 1 LATIS-GATE-005 exemption regression, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
	})

	t.Run("unknown_pack_error_mentions_agent_sec", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("README.md", "# demo\n")
		r.commitAll("base")
		_, err := diffgate.EvaluateRange(context.Background(), r.dir, "HEAD..HEAD", policyWithPack(t, model.PackID("invalid")))
		if err == nil || !strings.Contains(err.Error(), string(model.PackAgentSec)) {
			t.Fatalf("expected error mentioning %q, got %v", model.PackAgentSec, err)
		}
	})
}

func TestDiffGateAgentPolicySemanticDiff(t *testing.T) {
	t.Parallel()

	const basePolicy = `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file", "write_file"],
  "denied_tools": ["shell_exec"],
  "write_globs": ["internal/**", "cmd/**"],
  "require_approval_for": ["write_file"],
  "max_file_bytes": 131072,
  "max_tool_calls": 64
}
`

	t.Run("proven_narrowing_passes", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write(agentpolicy.DefaultRelPath, basePolicy)
		r.commitAll("base")

		narrow := `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file"],
  "denied_tools": ["shell_exec", "write_file"],
  "write_globs": ["internal/scanner/**"],
  "require_approval_for": ["edit_file", "write_file"],
  "max_file_bytes": 65536,
  "max_tool_calls": 32
}
`
		r.write(agentpolicy.DefaultRelPath, narrow)
		r.commitAll("head")

		res, err := diffgate.EvaluateRange(context.Background(), r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackAgentSec))
		if err != nil {
			t.Fatalf("EvaluateRange: %v", err)
		}
		if invErr := res.ValidateInvariants(); invErr != nil {
			t.Fatalf("ValidateInvariants: %v", invErr)
		}
		if res.GateStatus != model.GatePass || len(res.Regressions) != 0 {
			t.Fatalf("expected GatePass on narrowing, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
		if res.AgentPolicyDiff == nil || res.AgentPolicyDiff.Outcome != model.OutcomeProven {
			t.Fatalf("expected AgentPolicyDiff OutcomeProven, got %+v", res.AgentPolicyDiff)
		}
		testutil.CheckRepair(t, res.AgentPolicyDiff, "")
		if res.AgentPolicyDiff.Counterexample != nil {
			t.Fatalf("expected nil counterexample on proven diff, got %+v", res.AgentPolicyDiff.Counterexample)
		}
		if res.AgentPolicyDiff.BaseDigest == "" || res.AgentPolicyDiff.HeadDigest == "" {
			t.Fatalf("expected populated policy digests, got %+v", res.AgentPolicyDiff)
		}
	})

	t.Run("disproven_expansion_fails_with_counterexample", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write(agentpolicy.DefaultRelPath, basePolicy)
		r.commitAll("base")

		expanded := `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file", "write_file", "shell_exec"],
  "denied_tools": [],
  "write_globs": ["internal/**", "cmd/**", "docs/**"],
  "require_approval_for": [],
  "max_file_bytes": 262144,
  "max_tool_calls": 128
}
`
		r.write(agentpolicy.DefaultRelPath, expanded)
		r.commitAll("head")

		res, err := diffgate.EvaluateRange(context.Background(), r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackAgentSec))
		if err != nil {
			t.Fatalf("EvaluateRange: %v", err)
		}
		if invErr := res.ValidateInvariants(); invErr != nil {
			t.Fatalf("ValidateInvariants: %v", invErr)
		}
		if res.GateStatus != model.GateFail || len(res.Regressions) == 0 {
			t.Fatalf("expected GateFail on expansion, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
		if res.Regressions[0].RuleID != policy.RuleGateAgentSecRegression {
			t.Fatalf("expected LATIS-GATE-005, got %s", res.Regressions[0].RuleID)
		}
		if res.AgentPolicyDiff == nil || res.AgentPolicyDiff.Outcome != model.OutcomeDisproven {
			t.Fatalf("expected OutcomeDisproven, got %+v", res.AgentPolicyDiff)
		}
		testutil.CheckRepair(t, res.AgentPolicyDiff, "reachable_violation", "--pack agent-sec")
		testutil.CheckRepair(t, res.Regressions[0], "reachable_violation", "--pack agent-sec")
		if res.AgentPolicyDiff.ReasonCode != model.ReasonCounterexampleFound {
			t.Fatalf("expected ReasonCounterexampleFound, got %q", res.AgentPolicyDiff.ReasonCode)
		}
		if res.AgentPolicyDiff.Counterexample == nil || !res.AgentPolicyDiff.Counterexample.ReproducibleInEvaluator {
			t.Fatalf("expected reproducible counterexample, got %+v", res.AgentPolicyDiff.Counterexample)
		}

		// Verify PQC pack stays completely unaffected even when agent policy expands.
		pqcRes, err := diffgate.EvaluateRange(context.Background(), r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackPQC))
		if err != nil {
			t.Fatalf("EvaluateRange(pqc): %v", err)
		}
		if pqcRes.GateStatus != model.GatePass || pqcRes.AgentPolicyDiff != nil {
			t.Fatalf("PackPQC must not inspect .latis/agent-policy.json: status=%s diff=%+v", pqcRes.GateStatus, pqcRes.AgentPolicyDiff)
		}
	})

	t.Run("deleted_policy_fails", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write(agentpolicy.DefaultRelPath, basePolicy)
		r.commitAll("base")

		if err := os.Remove(filepath.Join(r.dir, filepath.FromSlash(agentpolicy.DefaultRelPath))); err != nil {
			t.Fatal(err)
		}
		r.commitAll("delete policy")

		res, err := diffgate.EvaluateRange(context.Background(), r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackAgentSec))
		if err != nil {
			t.Fatalf("EvaluateRange: %v", err)
		}
		if invErr := res.ValidateInvariants(); invErr != nil {
			t.Fatalf("ValidateInvariants: %v", invErr)
		}
		if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || res.Regressions[0].RuleID != policy.RuleGateAgentSecRegression {
			t.Fatalf("expected 1 LATIS-GATE-005 regression on policy deletion, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
		if res.AgentPolicyDiff == nil || res.AgentPolicyDiff.Outcome != model.OutcomeFailed || !strings.Contains(res.AgentPolicyDiff.Summary, "deleted") {
			t.Fatalf("expected OutcomeFailed with deletion summary, got %+v", res.AgentPolicyDiff)
		}
	})

	t.Run("parse_error_in_head_fails", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write(agentpolicy.DefaultRelPath, basePolicy)
		r.commitAll("base")

		r.write(agentpolicy.DefaultRelPath, `{"schema":"latis-agent-policy/v1","read_only":true,"read_only":false}`)
		r.commitAll("corrupt head policy")

		res, err := diffgate.EvaluateRange(context.Background(), r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackAgentSec))
		if err != nil {
			t.Fatalf("EvaluateRange: %v", err)
		}
		if invErr := res.ValidateInvariants(); invErr != nil {
			t.Fatalf("ValidateInvariants: %v", invErr)
		}
		if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || res.Regressions[0].RuleID != policy.RuleGateAgentSecRegression {
			t.Fatalf("expected 1 LATIS-GATE-005 on head parse error, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
		if res.AgentPolicyDiff == nil || res.AgentPolicyDiff.Outcome != model.OutcomeFailed {
			t.Fatalf("expected OutcomeFailed on head parse error, got %+v", res.AgentPolicyDiff)
		}
	})

	t.Run("parse_error_in_base_fails_closed_as_unknown", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write(agentpolicy.DefaultRelPath, `{"schema":"bad"}`)
		r.commitAll("corrupt base policy")

		r.write(agentpolicy.DefaultRelPath, basePolicy)
		r.commitAll("valid head policy")

		res, err := diffgate.EvaluateRange(context.Background(), r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackAgentSec))
		if err != nil {
			t.Fatalf("EvaluateRange: %v", err)
		}
		if invErr := res.ValidateInvariants(); invErr != nil {
			t.Fatalf("ValidateInvariants: %v", invErr)
		}
		if res.GateStatus != model.GateFail || len(res.Regressions) == 0 {
			t.Fatalf("expected fail-closed GateFail on corrupt base policy, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
		testutil.CheckRepair(t, res.AgentPolicyDiff, "solver_unknown")
		if res.AgentPolicyDiff == nil || res.AgentPolicyDiff.Outcome != model.OutcomeUnknown {
			t.Fatalf("expected OutcomeUnknown on corrupt base policy, got %+v", res.AgentPolicyDiff)
		}
	})

	t.Run("unsupported_glob_fails_closed_as_unknown", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write(agentpolicy.DefaultRelPath, basePolicy)
		r.commitAll("base")

		unsupported := `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "edit_file"],
  "write_globs": ["internal/?.go"]
}
`
		r.write(agentpolicy.DefaultRelPath, unsupported)
		r.commitAll("head unsupported glob")

		res, err := diffgate.EvaluateRange(context.Background(), r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackAgentSec))
		if err != nil {
			t.Fatalf("EvaluateRange: %v", err)
		}
		if invErr := res.ValidateInvariants(); invErr != nil {
			t.Fatalf("ValidateInvariants: %v", invErr)
		}
		if res.GateStatus != model.GateFail || len(res.Regressions) == 0 || res.Regressions[0].RuleID != policy.RuleGateAgentSecRegression {
			t.Fatalf("expected fail-closed LATIS-GATE-005 on unsupported glob, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
		if res.AgentPolicyDiff == nil || res.AgentPolicyDiff.Outcome != model.OutcomeUnknown || res.AgentPolicyDiff.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected OutcomeUnknown / ReasonUnsupportedSemantics, got %+v", res.AgentPolicyDiff)
		}
	})

	t.Run("added_valid_and_invalid_policy", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("README.md", "# base\n")
		r.commitAll("base")

		r.write(agentpolicy.DefaultRelPath, basePolicy)
		r.commitAll("add valid policy")

		resOK, err := diffgate.EvaluateRange(context.Background(), r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackAgentSec))
		if err != nil {
			t.Fatalf("EvaluateRange(add valid): %v", err)
		}
		if resOK.GateStatus != model.GatePass || resOK.AgentPolicyDiff == nil || resOK.AgentPolicyDiff.Outcome != model.OutcomePassed {
			t.Fatalf("expected GatePass + OutcomePassed on valid new policy, got status=%s diff=%+v regs=%+v", resOK.GateStatus, resOK.AgentPolicyDiff, resOK.Regressions)
		}

		r2 := newGitTestRepo(t)
		r2.write("README.md", "# base\n")
		r2.commitAll("base")
		r2.write(agentpolicy.DefaultRelPath, `{"schema":"latis-agent-policy/v1","unknown_field":1}`)
		r2.commitAll("add invalid policy")

		resBad, err := diffgate.EvaluateRange(context.Background(), r2.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackAgentSec))
		if err != nil {
			t.Fatalf("EvaluateRange(add invalid): %v", err)
		}
		if resBad.GateStatus != model.GateFail || resBad.AgentPolicyDiff == nil || resBad.AgentPolicyDiff.Outcome != model.OutcomeFailed {
			t.Fatalf("expected GateFail + OutcomeFailed on invalid new policy, got status=%s diff=%+v regs=%+v", resBad.GateStatus, resBad.AgentPolicyDiff, resBad.Regressions)
		}
	})

	t.Run("broken_github_workflow_yaml_fails_closed_and_discloses_parse_error", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("README.md", "# base\n")
		r.commitAll("base")

		r.write(".github/workflows/agent.yml", "name: Broken Agent\non: pull_request_target\njobs:\n  bot: [unclosed\n")
		r.commitAll("add broken workflow")

		res, err := diffgate.EvaluateRange(context.Background(), r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackAgentSec))
		if err != nil {
			t.Fatalf("EvaluateRange(broken workflow): %v", err)
		}
		if invErr := res.ValidateInvariants(); invErr != nil {
			t.Fatalf("ValidateInvariants: %v", invErr)
		}
		if res.GateStatus != model.GateFail || res.Decision != model.GateFail || len(res.Regressions) != 1 {
			t.Fatalf("expected GateFail with 1 LATIS-GATE-005 regression, got %+v", res)
		}
		if res.ParseErrors != 1 || len(res.ParseErrorFiles) != 1 || res.ParseErrorFiles[0] != ".github/workflows/agent.yml" {
			t.Fatalf("expected ParseErrors=1 ([.github/workflows/agent.yml]), got %d (%v)", res.ParseErrors, res.ParseErrorFiles)
		}
	})
}

func TestDiffGateToolHandlerRegressions(t *testing.T) {
	t.Parallel()

	const header = "import os\nimport subprocess\nimport requests\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP(\"demo\")\n\n@mcp.tool()\ndef run(value: str) -> str:\n"
	const unsafeCommand = "    os.system(value)\n"
	evaluate := func(t *testing.T, base, head string, pack model.PackID) *model.DiffResult {
		t.Helper()
		r := newGitTestRepo(t)
		r.write("server.py", header+base)
		r.commitAll("base")
		r.write("server.py", header+head)
		r.write("notes.md", "changed\n")
		r.commitAll("head")
		res, err := diffgate.EvaluateRange(context.Background(), r.dir, "HEAD~1..HEAD", policyWithPack(t, pack))
		if err != nil {
			t.Fatalf("EvaluateRange(%s): %v", pack, err)
		}
		return res
	}

	for _, tc := range []struct {
		name, base, head string
		want             int
		mentions         string
	}{
		{"command injection", "    return value\n", unsafeCommand, 1, string(policy.RuleAgentSecToolCommandTaint)},
		{"request forgery", "    return value\n", "    return requests.get(value).text\n", 1, string(policy.RuleAgentSecToolSSRF)},
		{"path traversal", "    return value\n", "    return open(value).read()\n", 1, string(policy.RuleAgentSecToolPathTraversal)},
		{"credential exposure", "    return value\n", "    return str(os.environ)\n", 1, string(policy.RuleAgentSecCredentialLeak)},
		{"existing flow moved to another line", unsafeCommand, "    value = value.strip()\n" + unsafeCommand, 0, ""},
		{"second identical flow", unsafeCommand, unsafeCommand + unsafeCommand, 1, string(policy.RuleAgentSecToolCommandTaint)},
		{"command injection through argv variable", "    return value\n", "    cmd = [\"sh\", \"-c\", value]\n    subprocess.run(cmd)\n", 1, string(policy.RuleAgentSecToolCommandTaint)},
		{"credential under headers in result", "    return value\n", "    return {\"headers\": {\"Authorization\": os.environ[\"API_TOKEN\"]}}\n", 1, string(policy.RuleAgentSecCredentialLeak)},
		{"existing call moved into loop header", "    lines = open(value)\n    for line in lines:\n        pass\n", "    for line in open(value):\n        pass\n", 0, ""},
		{"blank exemption reason on a new flow", "    return value\n", "    os.system(value)  # latis-exempt:  \n", 1, string(policy.RuleAgentSecToolCommandTaint)},
		{"new exemption on a new flow", "    return value\n", "    os.system(value)  # latis-exempt: trusted input\n", 1, "exemption"},
		{"new exemption on an existing flow", unsafeCommand, "    os.system(value)  # latis-exempt: trusted input\n", 1, "exemption"},
		{"flow removed", unsafeCommand, "    return value\n", 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := evaluate(t, tc.base, tc.head, model.PackAgentSec)
			if len(res.Regressions) != tc.want || (res.GateStatus == model.GateFail) != (tc.want > 0) {
				t.Fatalf("status=%s regressions=%+v, want %d", res.GateStatus, res.Regressions, tc.want)
			}
			for _, reg := range res.Regressions {
				if reg.RuleID != policy.RuleGateAgentSecRegression || !strings.Contains(reg.Message, tc.mentions) {
					t.Errorf("regression %s %q, want %s mentioning %q", reg.RuleID, reg.Message, policy.RuleGateAgentSecRegression, tc.mentions)
				}
			}
			for _, pack := range []model.PackID{model.PackPQC, model.PackHardening, model.PackSupplyChain} {
				if other := evaluate(t, tc.base, tc.head, pack); other.GateStatus != model.GatePass {
					t.Errorf("pack %s reported tool handler regressions: %+v", pack, other.Regressions)
				}
			}
		})
	}
}
