package main_test

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const (
	cliAgentPolicyBase = `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file"],
  "write_globs": ["src/**"],
  "max_file_bytes": 65536,
  "max_tool_calls": 16
}
`
	cliAgentPolicyNarrow = `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file"],
  "write_globs": ["src/app/**"],
  "max_file_bytes": 32768,
  "max_tool_calls": 8
}
`
	cliAgentPolicyExpand = `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file", "write_file"],
  "write_globs": ["src/**", "ops/**"],
  "max_file_bytes": 65536,
  "max_tool_calls": 16
}
`
	cliAgentPolicyOverbroad = `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "write_file"],
  "write_globs": ["**"],
  "max_file_bytes": 65536,
  "max_tool_calls": 16
}
`
)

func TestAgentSecCLIScanAndPlan(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repo := filepath.Join(workDir, "agent-sec-repo")
	syntheticOpenAIKey := "sk" + "-proj-1234567890" + "abcdefghijklmnop"
	writeTestFile(t, repo, ".mcp.json", `{
  "mcpServers": {
    "remote": {
      "url": "http://mcp.example.com/sse",
      "env": {
        "OPENAI_API_KEY": "`+syntheticOpenAIKey+`"
      }
    }
  }
}
`)
	writeTestFile(t, repo, ".latis/agent-policy.json", cliAgentPolicyOverbroad)

	t.Run("agent_sec_pack_catches_agent_findings_and_builds_plan", func(t *testing.T) {
		scanRes := runLatis(t, workDir, "scan", repo, "--pack", "agent-sec", "--fail-on-error")
		assertExitCode(t, scanRes, 1)
		var out struct {
			Pack     string `json:"pack"`
			Findings []struct {
				RuleID string `json:"rule_id"`
			} `json:"findings"`
		}
		if err := json.Unmarshal([]byte(scanRes.stdout), &out); err != nil {
			t.Fatalf("parse agent-sec scan JSON: %v\n%s", err, scanRes.stdout)
		}
		if out.Pack != "agent-sec" {
			t.Fatalf("scan pack = %q, want agent-sec", out.Pack)
		}
		rules := map[string]bool{}
		for _, f := range out.Findings {
			rules[f.RuleID] = true
		}
		if !rules["LATIS-AGENT-001"] || !rules["LATIS-AGENT-002"] || !rules["LATIS-AGENT-004"] {
			t.Fatalf("expected LATIS-AGENT-001/002/004 findings, got %+v", out.Findings)
		}

		planRes := runLatis(t, workDir, "plan", repo, "--pack", "agent-sec")
		assertExitCode(t, planRes, 0)
		var planOut struct {
			Pack  string `json:"pack"`
			Steps []struct {
				ID    string `json:"id"`
				Scope string `json:"scope"`
			} `json:"steps"`
		}
		if err := json.Unmarshal([]byte(planRes.stdout), &planOut); err != nil {
			t.Fatalf("parse agent-sec plan JSON: %v\n%s", err, planRes.stdout)
		}
		if planOut.Pack != "agent-sec" || len(planOut.Steps) == 0 || planOut.Steps[0].ID != "w1-agent-sec" || planOut.Steps[0].Scope != "repo-agent-sec" {
			t.Fatalf("unexpected agent-sec plan output: %+v", planOut)
		}
	})

	t.Run("pqc_pack_ignores_agent_sec_fixtures", func(t *testing.T) {
		pqcRes := runLatis(t, workDir, "scan", repo, "--pack", "pqc", "--fail-on-error")
		assertExitCode(t, pqcRes, 0)
		var out struct {
			Pack     string `json:"pack"`
			Findings []any  `json:"findings"`
		}
		if err := json.Unmarshal([]byte(pqcRes.stdout), &out); err != nil {
			t.Fatalf("parse pqc scan JSON: %v\n%s", err, pqcRes.stdout)
		}
		if out.Pack != "pqc" || len(out.Findings) != 0 {
			t.Fatalf("expected 0 findings under --pack pqc, got %+v", out)
		}
	})
}

func TestAgentSecCLIDiffVerifyStepAndReceiptReplay(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repo := filepath.Join(workDir, "policy-repo")
	mustGit := initTestGitRepo(t, repo)

	writeTestFile(t, repo, ".latis/agent-policy.json", cliAgentPolicyBase)
	mustGit("add", ".")
	mustGit("commit", "-m", "baseline agent policy")

	mustGit("checkout", "-b", "narrow")
	writeTestFile(t, repo, ".latis/agent-policy.json", cliAgentPolicyNarrow)
	mustGit("add", ".latis/agent-policy.json")
	mustGit("commit", "-m", "narrow agent policy")

	mustGit("checkout", "-b", "expand", "main")
	writeTestFile(t, repo, ".latis/agent-policy.json", cliAgentPolicyExpand)
	mustGit("add", ".latis/agent-policy.json")
	mustGit("commit", "-m", "expand agent policy")
	mustGit("checkout", "main")

	t.Run("diff_reports_proven_on_narrowing_and_disproven_with_counterexample_on_expansion", func(t *testing.T) {
		narrowDiff := runLatis(t, workDir, "diff", repo, "--pack", "agent-sec", "--range", "main..narrow")
		assertExitCode(t, narrowDiff, 0)
		var narrowOut model.DiffResult
		if err := json.Unmarshal([]byte(narrowDiff.stdout), &narrowOut); err != nil {
			t.Fatalf("parse narrow diff JSON: %v\n%s", err, narrowDiff.stdout)
		}
		if narrowOut.Decision != model.GatePass || narrowOut.AgentPolicyDiff == nil || narrowOut.AgentPolicyDiff.Outcome != model.OutcomeProven {
			t.Fatalf("expected PASS + proven agent_policy_diff, got %+v", narrowOut)
		}

		expandDiff := runLatis(t, workDir, "diff", repo, "--pack", "agent-sec", "--range", "main..expand")
		assertExitCode(t, expandDiff, 1)
		var expandOut model.DiffResult
		if err := json.Unmarshal([]byte(expandDiff.stdout), &expandOut); err != nil {
			t.Fatalf("parse expand diff JSON: %v\n%s", err, expandDiff.stdout)
		}
		if expandOut.Decision != model.GateFail ||
			expandOut.AgentPolicyDiff == nil ||
			expandOut.AgentPolicyDiff.Outcome != model.OutcomeDisproven ||
			expandOut.AgentPolicyDiff.Counterexample == nil ||
			!expandOut.AgentPolicyDiff.Counterexample.ReproducibleInEvaluator {
			t.Fatalf("expected FAIL + disproven agent_policy_diff with counterexample, got %+v", expandOut)
		}
	})

	t.Run("verify_step_and_receipt_verify_replay_for_proven_and_disproven", func(t *testing.T) {
		provenReceipt := filepath.Join(workDir, "proven.receipt.json")
		vsProven := runLatis(t, workDir,
			"verify-step", repo,
			"--pack", "agent-sec",
			"--base", "main",
			"--head", "narrow",
			"--no-exec",
			"--receipt", provenReceipt,
		)
		assertExitCode(t, vsProven, 0)

		// Without --replay, --require-verified MUST fail.
		noReplay := runLatis(t, workDir, "receipt", "verify", provenReceipt, "--require-verified")
		assertExitCode(t, noReplay, 1)
		if !strings.Contains(noReplay.stdout, "Change accepted:    no") {
			t.Fatalf("expected Change accepted: no without --replay, got:\n%s", noReplay.stdout)
		}

		// With --repo and --replay, --require-verified MUST pass.
		withReplay := runLatis(t, workDir, "receipt", "verify", provenReceipt, "--repo", repo, "--replay", "--require-verified", "--json")
		assertExitCode(t, withReplay, 0)
		var vrProven receipt.VerifyResult
		if err := json.Unmarshal([]byte(withReplay.stdout), &vrProven); err != nil {
			t.Fatalf("parse proven VerifyResult JSON: %v\n%s", err, withReplay.stdout)
		}
		if vrProven.Integrity != receipt.IntegrityValid ||
			vrProven.GitBinding != receipt.GitBindingValid ||
			vrProven.Replay != receipt.ReplayMatched ||
			!vrProven.ChangeAccepted {
			t.Fatalf("expected proven agent-sec receipt accepted on replay, got %+v", vrProven)
		}

		// Disproven expansion emits a failing receipt that MUST be rejected by --require-verified even with --replay.
		disprovenReceipt := filepath.Join(workDir, "disproven.receipt.json")
		vsDisproven := runLatis(t, workDir,
			"verify-step", repo,
			"--pack", "agent-sec",
			"--base", "main",
			"--head", "expand",
			"--no-exec",
			"--receipt", disprovenReceipt,
		)
		assertExitCode(t, vsDisproven, 1)

		disprovenVerify := runLatis(t, workDir, "receipt", "verify", disprovenReceipt, "--repo", repo, "--replay", "--require-verified", "--json")
		assertExitCode(t, disprovenVerify, 1)
		var vrDisproven receipt.VerifyResult
		if err := json.Unmarshal([]byte(disprovenVerify.stdout), &vrDisproven); err != nil {
			t.Fatalf("parse disproven VerifyResult JSON: %v\n%s", err, disprovenVerify.stdout)
		}
		if vrDisproven.ChangeAccepted {
			t.Fatalf("disproven agent-sec receipt must not be accepted: %+v", vrDisproven)
		}
	})
}
