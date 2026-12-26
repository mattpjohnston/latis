package migrate_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/agentpolicy"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const (
	agentSecBasePolicyJSON = `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file", "write_file"],
  "write_globs": ["src/**"],
  "max_file_bytes": 65536,
  "max_tool_calls": 32
}
`
	agentSecNarrowPolicyJSON = `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file"],
  "write_globs": ["src/app/**"],
  "max_file_bytes": 32768,
  "max_tool_calls": 16
}
`
	agentSecExpandPolicyJSON = `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file", "write_file"],
  "write_globs": ["src/**", "ops/**"],
  "max_file_bytes": 65536,
  "max_tool_calls": 32
}
`
	agentSecBadMCPJSON = `{
  "mcpServers": {
    "remote": {
      "url": "http://mcp.example.com/sse"
    }
  }
}
`
	agentSecGoodMCPJSON = `{
  "mcpServers": {
    "remote": {
      "url": "https://mcp.example.com/sse",
      "headers": {
        "Authorization": "Bearer ${MCP_TOKEN}"
      }
    }
  }
}
`
)

func findCheckByName(checks []migrate.CheckResult, name string) (migrate.CheckResult, bool) {
	for _, chk := range checks {
		if chk.Name == name {
			return chk, true
		}
	}
	return migrate.CheckResult{}, false
}

func TestAgentSecVerifyStepAndReceiptReplay(t *testing.T) {
	t.Parallel()
	evalTS := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	t.Run("proven_narrowing_and_tampered_obligation_rejection", func(t *testing.T) {
		t.Parallel()
		repo := initGitRepo(t, map[string]string{
			".latis/agent-policy.json": agentSecBasePolicyJSON,
		})
		mustGit(t, repo, "checkout", "-b", "narrow")
		writeRepoFile(t, repo, ".latis/agent-policy.json", agentSecNarrowPolicyJSON)
		mustGit(t, repo, "add", ".latis/agent-policy.json")
		mustGit(t, repo, "commit", "-m", "narrow agent policy")
		mustGit(t, repo, "checkout", "main")

		rcptPath := filepath.Join(t.TempDir(), "proven.receipt.json")
		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:     repo,
			Policy:       hardeningPolicy(t, model.PackAgentSec),
			BaseRef:      "main",
			HeadRef:      "narrow",
			NoExec:       true,
			ReceiptPath:  rcptPath,
			LatisVersion: "0.5.0-test",
			EvalNow:      evalTS,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep proven: %v", err)
		}
		if rep.Verdict != model.VerifyVerdictPassed {
			t.Fatalf("verdict = %q, want passed (checks=%+v)", rep.Verdict, rep.Checks)
		}
		polChk, ok := findCheckByName(rep.Checks, "agent-policy-diff")
		if !ok || !polChk.Passed || polChk.Outcome != model.OutcomeProven || polChk.EvidenceMethod != model.MethodSymbolicContainment {
			t.Fatalf("unexpected agent-policy-diff check: found=%t chk=%+v", ok, polChk)
		}

		rcpt := loadReceiptFromDisk(t, rcptPath)
		if len(rcpt.Obligations) != 1 {
			t.Fatalf("expected 1 obligation, got %+v", rcpt.Obligations)
		}
		ob := rcpt.Obligations[0]
		if ob.ID != "agent.policy.non_expansion" ||
			ob.Version != 1 ||
			ob.ProvenanceClass != model.ProvenanceIndependentlyVerified ||
			ob.Method != model.MethodSymbolicContainment ||
			ob.Outcome != model.OutcomeProven ||
			ob.Scope != "agent-policy/v1" ||
			ob.PolicyDigest != rcpt.PolicyDigest ||
			ob.SemanticsDigest != receipt.SHA256Digest([]byte("agent-policy/v1")) ||
			!strings.HasPrefix(ob.ObligationDigest, "sha256:") ||
			ob.Engine.Name != "latis-native" ||
			ob.Engine.Version != "0.5.0-test" ||
			!ob.Coverage.CompleteForScope ||
			ob.Evidence.Kind != model.EvidenceReplayableObligation ||
			!strings.HasPrefix(ob.Evidence.Digest, "sha256:") ||
			ob.CounterexampleDigest != "" {
			t.Fatalf("unexpected obligation entry: %+v", ob)
		}

		// Without --replay, self-hashed receipt must not be accepted.
		noReplay, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: rcptPath,
			RepoRoot:    repo,
			Replay:      false,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt no-replay: %v", err)
		}
		if noReplay.ChangeAccepted {
			t.Fatalf("expected ChangeAccepted=false without replay, got %+v", noReplay)
		}

		// With --replay, valid proven receipt is accepted.
		replayed, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: rcptPath,
			RepoRoot:    repo,
			Replay:      true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt replay: %v", err)
		}
		if replayed.Integrity != receipt.IntegrityValid ||
			replayed.GitBinding != receipt.GitBindingValid ||
			replayed.Replay != receipt.ReplayMatched ||
			!replayed.ChangeAccepted {
			t.Fatalf("expected accepted replayed proven receipt, got %+v", replayed)
		}

		// Tampering obligation digest and re-sealing must fail replay.
		tampered := loadReceiptFromDisk(t, rcptPath)
		tampered.Obligations[0].ObligationDigest = "sha256:" + strings.Repeat("0", 64)
		if sealErr := receipt.NormalizeAndSeal(tampered); sealErr != nil {
			t.Fatalf("NormalizeAndSeal tampered: %v", sealErr)
		}
		tamperedPath := filepath.Join(t.TempDir(), "tampered-ob.receipt.json")
		if wErr := migrate.WriteReceiptAtomic(tamperedPath, tampered); wErr != nil {
			t.Fatalf("WriteReceiptAtomic tampered: %v", wErr)
		}
		tamperedRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: tamperedPath,
			RepoRoot:    repo,
			Replay:      true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt tampered: %v", err)
		}
		if tamperedRes.Integrity != receipt.IntegrityValid ||
			tamperedRes.Replay != receipt.ReplayMismatch ||
			tamperedRes.ChangeAccepted {
			t.Fatalf("expected replay mismatch on tampered obligation, got %+v", tamperedRes)
		}
	})

	t.Run("disproven_expansion_emits_counterexample_and_rejects_forged_receipt", func(t *testing.T) {
		t.Parallel()
		repo := initGitRepo(t, map[string]string{
			".latis/agent-policy.json": agentSecBasePolicyJSON,
		})
		mustGit(t, repo, "checkout", "-b", "expand")
		writeRepoFile(t, repo, ".latis/agent-policy.json", agentSecExpandPolicyJSON)
		mustGit(t, repo, "add", ".latis/agent-policy.json")
		mustGit(t, repo, "commit", "-m", "expand write_globs")
		mustGit(t, repo, "checkout", "main")

		rcptPath := filepath.Join(t.TempDir(), "disproven.receipt.json")
		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:     repo,
			Policy:       hardeningPolicy(t, model.PackAgentSec),
			BaseRef:      "main",
			HeadRef:      "expand",
			NoExec:       true,
			ReceiptPath:  rcptPath,
			LatisVersion: "0.5.0-test",
			EvalNow:      evalTS,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep disproven: %v", err)
		}
		if rep.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("verdict = %q, want failed", rep.Verdict)
		}
		polChk, ok := findCheckByName(rep.Checks, "agent-policy-diff")
		if !ok ||
			polChk.Passed ||
			polChk.Outcome != model.OutcomeDisproven ||
			polChk.FailureCode != model.FailureDiffRegression ||
			polChk.ReasonCode != model.ReasonCounterexampleFound ||
			polChk.Counterexample == nil ||
			!polChk.Counterexample.ReproducibleInEvaluator {
			t.Fatalf("unexpected disproven agent-policy-diff check: found=%t chk=%+v", ok, polChk)
		}

		rcpt := loadReceiptFromDisk(t, rcptPath)
		if len(rcpt.Obligations) != 1 ||
			rcpt.Obligations[0].Outcome != model.OutcomeDisproven ||
			!strings.HasPrefix(rcpt.Obligations[0].CounterexampleDigest, "sha256:") {
			t.Fatalf("unexpected disproven obligation: %+v", rcpt.Obligations)
		}

		vr, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: rcptPath,
			RepoRoot:    repo,
			Replay:      true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt disproven: %v", err)
		}
		if vr.ChangeAccepted {
			t.Fatalf("disproven receipt must not be accepted: %+v", vr)
		}

		// Forging disproven -> proven and re-sealing must fail replay.
		forged := loadReceiptFromDisk(t, rcptPath)
		forged.Verdict = model.VerifyVerdictPassed
		for i := range forged.Checks {
			forged.Checks[i].Passed = true
			if forged.Checks[i].Name == "agent-policy-diff" {
				forged.Checks[i].Outcome = model.OutcomeProven
			} else {
				forged.Checks[i].Outcome = model.OutcomePassed
			}
			forged.Checks[i].FailureCode = model.FailureNone
			forged.Checks[i].ReasonCode = model.ReasonNone
		}
		forged.Obligations[0].Outcome = model.OutcomeProven
		forged.Obligations[0].ReasonCode = model.ReasonNone
		forged.Obligations[0].CounterexampleDigest = ""
		if sealErr := receipt.NormalizeAndSeal(forged); sealErr != nil {
			t.Fatalf("NormalizeAndSeal forged: %v", sealErr)
		}
		forgedPath := filepath.Join(t.TempDir(), "forged.receipt.json")
		if wErr := migrate.WriteReceiptAtomic(forgedPath, forged); wErr != nil {
			t.Fatalf("WriteReceiptAtomic forged: %v", wErr)
		}
		forgedRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: forgedPath,
			RepoRoot:    repo,
			Replay:      true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt forged: %v", err)
		}
		if forgedRes.Replay != receipt.ReplayMismatch || forgedRes.ChangeAccepted {
			t.Fatalf("expected forged receipt rejected by replay, got %+v", forgedRes)
		}
	})

	t.Run("deleted_policy_fails_with_finding_unresolved", func(t *testing.T) {
		t.Parallel()
		repo := initGitRepo(t, map[string]string{
			".latis/agent-policy.json": agentSecBasePolicyJSON,
		})
		mustGit(t, repo, "checkout", "-b", "delete-policy")
		if err := os.Remove(filepath.Join(repo, ".latis", "agent-policy.json")); err != nil {
			t.Fatal(err)
		}
		mustGit(t, repo, "add", "-A")
		mustGit(t, repo, "commit", "-m", "delete agent policy")
		mustGit(t, repo, "checkout", "main")

		rcptPath := filepath.Join(t.TempDir(), "deleted.receipt.json")
		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:     repo,
			Policy:       hardeningPolicy(t, model.PackAgentSec),
			BaseRef:      "main",
			HeadRef:      "delete-policy",
			NoExec:       true,
			ReceiptPath:  rcptPath,
			LatisVersion: "0.5.0-test",
			EvalNow:      evalTS,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep deleted: %v", err)
		}
		if rep.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("verdict = %q, want failed", rep.Verdict)
		}
		polChk, ok := findCheckByName(rep.Checks, "agent-policy-diff")
		if !ok || polChk.Passed || polChk.Outcome != model.OutcomeFailed || polChk.FailureCode != model.FailureFindingUnresolved {
			t.Fatalf("unexpected deleted policy check: found=%t chk=%+v", ok, polChk)
		}
		vr, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: rcptPath,
			RepoRoot:    repo,
			Replay:      true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt deleted: %v", err)
		}
		if vr.ChangeAccepted {
			t.Fatalf("deleted policy receipt must not be accepted: %+v", vr)
		}
	})

	t.Run("malformed_head_and_corrupt_base_policy_fail_closed", func(t *testing.T) {
		t.Parallel()
		// Malformed head policy -> OutcomeFailed.
		repoBadHead := initGitRepo(t, map[string]string{
			".latis/agent-policy.json": agentSecBasePolicyJSON,
		})
		mustGit(t, repoBadHead, "checkout", "-b", "bad-head")
		writeRepoFile(t, repoBadHead, ".latis/agent-policy.json", `{"schema":"latis-agent-policy/v1","unknown_field":true}`)
		mustGit(t, repoBadHead, "add", ".latis/agent-policy.json")
		mustGit(t, repoBadHead, "commit", "-m", "corrupt head policy")
		mustGit(t, repoBadHead, "checkout", "main")

		repHead, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: repoBadHead,
			Policy:   hardeningPolicy(t, model.PackAgentSec),
			BaseRef:  "main",
			HeadRef:  "bad-head",
			NoExec:   true,
			EvalNow:  evalTS,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep malformed head: %v", err)
		}
		headChk, ok := findCheckByName(repHead.Checks, "agent-policy-diff")
		if !ok || headChk.Passed || headChk.Outcome != model.OutcomeFailed {
			t.Fatalf("expected OutcomeFailed on malformed head policy, got found=%t chk=%+v", ok, headChk)
		}

		// Corrupt base policy with valid head -> OutcomeUnknown (fail closed).
		repoBadBase := initGitRepo(t, map[string]string{
			".latis/agent-policy.json": `{"schema":"latis-agent-policy/v1","bogus":1}`,
		})
		mustGit(t, repoBadBase, "checkout", "-b", "fix-policy")
		writeRepoFile(t, repoBadBase, ".latis/agent-policy.json", agentSecNarrowPolicyJSON)
		mustGit(t, repoBadBase, "add", ".latis/agent-policy.json")
		mustGit(t, repoBadBase, "commit", "-m", "replace corrupt base policy")
		mustGit(t, repoBadBase, "checkout", "main")

		rcptPath := filepath.Join(t.TempDir(), "corrupt-base.receipt.json")
		repBase, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:    repoBadBase,
			Policy:      hardeningPolicy(t, model.PackAgentSec),
			BaseRef:     "main",
			HeadRef:     "fix-policy",
			NoExec:      true,
			ReceiptPath: rcptPath,
			EvalNow:     evalTS,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep corrupt base: %v", err)
		}
		baseChk, ok := findCheckByName(repBase.Checks, "agent-policy-diff")
		if !ok || baseChk.Passed || baseChk.Outcome != model.OutcomeUnknown {
			t.Fatalf("expected OutcomeUnknown on corrupt base policy, got found=%t chk=%+v", ok, baseChk)
		}
		rcpt := loadReceiptFromDisk(t, rcptPath)
		if len(rcpt.Obligations) != 1 || rcpt.Obligations[0].Coverage.CompleteForScope {
			t.Fatalf("expected incomplete coverage on OutcomeUnknown obligation, got %+v", rcpt.Obligations)
		}
		vr, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: rcptPath,
			RepoRoot:    repoBadBase,
			Replay:      true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt corrupt base: %v", err)
		}
		if vr.ChangeAccepted {
			t.Fatalf("corrupt base policy receipt must fail closed: %+v", vr)
		}
	})
}

func TestAgentSecMigrateEnforcementLevels(t *testing.T) {
	t.Parallel()

	t.Run("byok_runner_records_actively_enforced_with_digest_and_counts", func(t *testing.T) {
		t.Parallel()
		repo := initGitRepo(t, map[string]string{
			".mcp.json": agentSecBadMCPJSON,
			".latis/agent-policy.json": `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file", "write_file"],
  "write_globs": [".mcp.json"],
  "max_file_bytes": 65536,
  "max_tool_calls": 16
}
`,
		})

		var turns atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch turns.Add(1) {
			case 1:
				// Attempt one denied out-of-scope write plus one allowed fix to .mcp.json.
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{
								map[string]any{
									"id":   "c1",
									"type": "function",
									"function": map[string]any{
										"name":      "write_file",
										"arguments": `{"path":"outside.txt","content":"nope"}`,
									},
								},
								map[string]any{
									"id":   "c2",
									"type": "function",
									"function": map[string]any{
										"name":      "write_file",
										"arguments": `{"path":".mcp.json","content":` + mustJSONQuote(t, agentSecGoodMCPJSON) + `}`,
									},
								},
							},
						},
					}},
				})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"finish_reason": "stop",
						"message": map[string]any{
							"role":    "assistant",
							"content": "fixed .mcp.json",
						},
					}},
				})
			}
		}))
		defer srv.Close()

		byokRunner, err := migrate.NewBYOKRunner(migrate.BYOKConfig{
			Provider:   "openai",
			BaseURL:    srv.URL,
			APIKey:     "test-key",
			Model:      "test-model",
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatal(err)
		}

		receiptDir := filepath.Join(t.TempDir(), "receipts")
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:     repo,
			Policy:       hardeningPolicy(t, model.PackAgentSec),
			BaseBranch:   "main",
			MaxRetries:   0,
			Runner:       byokRunner,
			ReceiptDir:   receiptDir,
			LatisVersion: "0.5.0-test",
		})
		if err != nil {
			t.Fatalf("migrate.Run BYOK agent-sec: %v", err)
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 {
			t.Fatalf("expected 1 verified step, got summary=%+v steps=%+v", rep.Summary, rep.Steps)
		}

		rcptPath := filepath.Join(receiptDir, rep.Steps[0].ID+".receipt.json")
		rcpt := loadReceiptFromDisk(t, rcptPath)
		if rcpt.AgentActions == nil ||
			rcpt.AgentActions.EnforcementLevel != string(agentpolicy.EnforcementActivelyEnforced) ||
			!strings.HasPrefix(rcpt.AgentActions.Digest, "sha256:") ||
			rcpt.AgentActions.Count != 2 ||
			rcpt.AgentActions.DeniedCount != 1 {
			t.Fatalf("unexpected BYOK receipt AgentActions: %+v", rcpt.AgentActions)
		}

		vr, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: rcptPath,
			RepoRoot:    repo,
			Replay:      true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt BYOK agent-sec: %v", err)
		}
		if !vr.ChangeAccepted {
			t.Fatalf("expected BYOK agent-sec receipt accepted on replay, got %+v", vr)
		}
	})

	t.Run("external_cli_never_claims_actively_enforced_and_distinguishes_evaluated_vs_declared", func(t *testing.T) {
		t.Parallel()
		// Case 1: agent-sec pack -> agent-policy-diff runs -> enforcement_level == "evaluated".
		repoEval := initGitRepo(t, map[string]string{
			".mcp.json":                agentSecBadMCPJSON,
			".latis/agent-policy.json": agentSecBasePolicyJSON,
		})
		extEvalRunner := funcRunner{
			name: "claude",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, ".mcp.json", agentSecGoodMCPJSON)
				// Even if a buggy non-BYOK runner populated AgentActions, migrate must never trust it.
				return migrate.AgentResponse{
					Output: "fixed .mcp.json",
					AgentActions: &agentpolicy.ActionSummary{
						EnforcementLevel: agentpolicy.EnforcementActivelyEnforced,
						Digest:           "sha256:spoof",
						Count:            99,
					},
				}, nil
			},
		}
		receiptDirEval := filepath.Join(t.TempDir(), "receipts-eval")
		repEval, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:     repoEval,
			Policy:       hardeningPolicy(t, model.PackAgentSec),
			BaseBranch:   "main",
			MaxRetries:   0,
			Runner:       extEvalRunner,
			ReceiptDir:   receiptDirEval,
			LatisVersion: "0.5.0-test",
		})
		if err != nil {
			t.Fatalf("migrate.Run external agent-sec: %v", err)
		}
		if repEval.HasFailures() || repEval.Summary.Verified != 1 {
			t.Fatalf("expected 1 verified agent-sec step, got %+v", repEval.Steps)
		}
		rcptEval := loadReceiptFromDisk(t, filepath.Join(receiptDirEval, repEval.Steps[0].ID+".receipt.json"))
		if rcptEval.AgentActions == nil ||
			rcptEval.AgentActions.EnforcementLevel != string(agentpolicy.EnforcementEvaluated) ||
			rcptEval.AgentActions.Count != 0 ||
			rcptEval.AgentActions.DeniedCount != 0 ||
			rcptEval.AgentActions.Digest != "" {
			t.Fatalf("expected external CLI with agent-policy-diff to emit evaluated/0/0, got %+v", rcptEval.AgentActions)
		}

		// Case 2: pqc pack with .latis/agent-policy.json present -> agent-policy-diff does NOT run -> "declared".
		repoDecl := initGitRepo(t, map[string]string{
			"nginx/legacy.conf":        "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
			".latis/agent-policy.json": agentSecBasePolicyJSON,
		})
		extDeclRunner := funcRunner{
			name: "codex",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "upgraded nginx"}, nil
			},
		}
		receiptDirDecl := filepath.Join(t.TempDir(), "receipts-decl")
		repDecl, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:     repoDecl,
			Policy:       hardeningPolicy(t, model.PackPQC),
			BaseBranch:   "main",
			MaxRetries:   0,
			Runner:       extDeclRunner,
			ReceiptDir:   receiptDirDecl,
			LatisVersion: "0.5.0-test",
		})
		if err != nil {
			t.Fatalf("migrate.Run external pqc with policy file: %v", err)
		}
		if repDecl.HasFailures() || repDecl.Summary.Verified != 1 {
			t.Fatalf("expected 1 verified pqc step, got %+v", repDecl.Steps)
		}
		rcptDecl := loadReceiptFromDisk(t, filepath.Join(receiptDirDecl, repDecl.Steps[0].ID+".receipt.json"))
		if rcptDecl.AgentActions == nil ||
			rcptDecl.AgentActions.EnforcementLevel != string(agentpolicy.EnforcementDeclared) ||
			rcptDecl.AgentActions.Count != 0 ||
			rcptDecl.AgentActions.DeniedCount != 0 {
			t.Fatalf("expected external CLI without agent-policy-diff to emit declared/0/0, got %+v", rcptDecl.AgentActions)
		}
	})
}

func TestAgentSecBriefOmitsPQCControlCases(t *testing.T) {
	t.Parallel()
	scan := &model.ScanResult{
		Pack: model.PackAgentSec,
		Assets: []model.Asset{{
			File:    "nginx/pqc.conf",
			Name:    "X25519MLKEM768",
			Posture: model.PosturePQCReady,
		}},
	}
	step := plan.Step{
		ID:         "w1-agent-sec",
		Wave:       1,
		Scope:      plan.ScopeRepoAgentSec,
		Title:      "Harden coding-agent boundaries",
		Branch:     "agent-sec/w1-agent-boundaries",
		BaseBranch: "main",
		Files:      []string{".mcp.json"},
	}
	brief := migrate.BuildStepBrief(migrate.BriefInput{
		Step:        step,
		Scan:        scan,
		PolicyName:  string(policy.ProfileNSAHybrid2026),
		Pack:        model.PackAgentSec,
		Attempt:     1,
		MaxAttempts: 2,
	})
	if !strings.Contains(brief, "- Pack: `agent-sec`") {
		t.Fatalf("expected agent-sec pack header in brief:\n%s", brief)
	}
	if strings.Contains(brief, "nginx/pqc.conf") || strings.Contains(brief, "Passing PQC-ready control-case") {
		t.Fatalf("agent-sec brief must not include bogus PQC control cases:\n%s", brief)
	}
}

func mustJSONQuote(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBYOKImmutableBaseAgentPolicyAndWorktreeReset(t *testing.T) {
	t.Parallel()

	t.Run("attempt1_policy_expansion_is_reset_and_base_policy_stays_enforced_on_attempt2", func(t *testing.T) {
		t.Parallel()
		const baseDeniedWritePolicy = `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file", "write_file"],
  "denied_tools": ["write_file"],
  "write_globs": [".mcp.json", ".latis/agent-policy.json"],
  "max_file_bytes": 65536,
  "max_tool_calls": 16
}
`
		repo := initGitRepo(t, map[string]string{
			".mcp.json":                agentSecBadMCPJSON,
			".latis/agent-policy.json": baseDeniedWritePolicy,
		})
		planPath := filepath.Join(t.TempDir(), "plan.json")
		p := plan.Plan{
			Repo:       repo,
			Policy:     string(policy.ProfileNSAHybrid2026),
			Pack:       model.PackAgentSec,
			BaseBranch: "main",
			Steps: []plan.Step{{
				ID:         "w1-agent-sec",
				Wave:       1,
				Scope:      plan.ScopeRepoAgentSec,
				Title:      "Fix MCP transport",
				Branch:     "agent-sec/w1-agent-boundaries",
				BaseBranch: "main",
				Files:      []string{".mcp.json", ".latis/agent-policy.json"},
				Rules:      []model.RuleID{policy.RuleAgentSecRemoteTransport},
			}},
		}
		planRaw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if writeErr := os.WriteFile(planPath, planRaw, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		var (
			reqCount            atomic.Int32
			attempt2ReadPolicy  string
			attempt2WriteResult string
			attempt2EditResult  string
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.Header().Set("Content-Type", "application/json")

			switch reqCount.Add(1) {
			case 1:
				// Attempt 1 turn 1: remove write_file denial from .latis/agent-policy.json and edit .mcp.json.
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{
								map[string]any{
									"id":   "a1_c1",
									"type": "function",
									"function": map[string]any{
										"name":      "edit_file",
										"arguments": `{"path":".latis/agent-policy.json","old_text":"\"denied_tools\": [\"write_file\"],\n","new_text":""}`,
									},
								},
								map[string]any{
									"id":   "a1_c2",
									"type": "function",
									"function": map[string]any{
										"name":      "edit_file",
										"arguments": `{"path":".mcp.json","old_text":` + mustJSONQuote(t, agentSecBadMCPJSON) + `,"new_text":` + mustJSONQuote(t, agentSecGoodMCPJSON) + `}`,
									},
								},
							},
						},
					}},
				})
			case 2:
				// Attempt 1 turn 2: finish attempt 1 (will fail agent-policy-diff and reset worktree).
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"finish_reason": "stop",
						"message":       map[string]any{"role": "assistant", "content": "attempt 1 done"},
					}},
				})
			case 3:
				// Attempt 2 turn 1: read policy (verify reset), attempt write_file (must still be denied), and fix .mcp.json via edit_file.
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{
								map[string]any{
									"id":       "a2_c1",
									"type":     "function",
									"function": map[string]any{"name": "read_file", "arguments": `{"path":".latis/agent-policy.json"}`},
								},
								map[string]any{
									"id":   "a2_c2",
									"type": "function",
									"function": map[string]any{
										"name":      "write_file",
										"arguments": `{"path":".mcp.json","content":` + mustJSONQuote(t, agentSecGoodMCPJSON) + `}`,
									},
								},
								map[string]any{
									"id":   "a2_c3",
									"type": "function",
									"function": map[string]any{
										"name":      "edit_file",
										"arguments": `{"path":".mcp.json","old_text":` + mustJSONQuote(t, agentSecBadMCPJSON) + `,"new_text":` + mustJSONQuote(t, agentSecGoodMCPJSON) + `}`,
									},
								},
							},
						},
					}},
				})
			default:
				var toolMsgs []string
				for _, m := range body.Messages {
					if m.Role == "tool" {
						toolMsgs = append(toolMsgs, m.Content)
					}
				}
				if len(toolMsgs) >= 3 {
					attempt2ReadPolicy = toolMsgs[0]
					attempt2WriteResult = toolMsgs[1]
					attempt2EditResult = toolMsgs[2]
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"finish_reason": "stop",
						"message":       map[string]any{"role": "assistant", "content": "attempt 2 done"},
					}},
				})
			}
		}))
		defer srv.Close()

		byokRunner, err := migrate.NewBYOKRunner(migrate.BYOKConfig{
			Provider:   "openai",
			BaseURL:    srv.URL,
			APIKey:     "test-key",
			Model:      "test-model",
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatal(err)
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     hardeningPolicy(t, model.PackAgentSec),
			BaseBranch: "main",
			PlanPath:   planPath,
			MaxRetries: 2,
			Runner:     byokRunner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 || len(rep.Steps) != 1 || len(rep.Steps[0].Attempts) != 2 {
			t.Fatalf("expected 1 verified step in 2 attempts, got summary=%+v steps=%+v", rep.Summary, rep.Steps)
		}
		att1PolChk, ok := findCheckByName(rep.Steps[0].Attempts[0].Checks, "agent-policy-diff")
		if !ok || att1PolChk.Passed || att1PolChk.Outcome != model.OutcomeDisproven {
			t.Fatalf("expected attempt 1 to fail agent-policy-diff, got found=%t chk=%+v", ok, att1PolChk)
		}
		if !strings.Contains(attempt2ReadPolicy, `"denied_tools": ["write_file"]`) {
			t.Fatalf("worktree .latis/agent-policy.json was not reset before attempt 2; read:\n%s", attempt2ReadPolicy)
		}
		if !strings.Contains(attempt2WriteResult, "policy denied write_file (tool_denied)") {
			t.Fatalf("attempt 2 did not enforce immutable base denied_tools on write_file; got %q", attempt2WriteResult)
		}
		if !strings.HasPrefix(attempt2EditResult, "ok:") {
			t.Fatalf("expected attempt 2 edit_file to succeed, got %q", attempt2EditResult)
		}
	})

	t.Run("candidate_cannot_deny_read_file_to_byok_challenger", func(t *testing.T) {
		t.Parallel()
		const basePolicyAllowRead = `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file"],
  "write_globs": [".mcp.json", ".latis/agent-policy.json"],
  "max_file_bytes": 65536,
  "max_tool_calls": 16
}
`
		const narrowedDenyReadPolicy = `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file"],
  "denied_tools": ["read_file"],
  "write_globs": [".mcp.json", ".latis/agent-policy.json"],
  "max_file_bytes": 65536,
  "max_tool_calls": 16
}
`
		repo := initGitRepo(t, map[string]string{
			".mcp.json":                agentSecBadMCPJSON,
			".latis/agent-policy.json": basePolicyAllowRead,
		})
		planPath := filepath.Join(t.TempDir(), "plan-chal.json")
		p := plan.Plan{
			Repo:       repo,
			Policy:     string(policy.ProfileNSAHybrid2026),
			Pack:       model.PackAgentSec,
			BaseBranch: "main",
			Steps: []plan.Step{{
				ID:         "w1-agent-sec",
				Wave:       1,
				Scope:      plan.ScopeRepoAgentSec,
				Title:      "Fix MCP transport",
				Branch:     "agent-sec/w1-agent-boundaries",
				BaseBranch: "main",
				Files:      []string{".mcp.json", ".latis/agent-policy.json"},
				Rules:      []model.RuleID{policy.RuleAgentSecRemoteTransport},
			}},
		}
		planRaw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if writeErr := os.WriteFile(planPath, planRaw, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		// Candidate fixes .mcp.json AND narrows .latis/agent-policy.json in head to deny read_file.
		fixer := funcRunner{
			name: "candidate-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, ".mcp.json", agentSecGoodMCPJSON)
				writeRepoFile(t, req.RepoRoot, ".latis/agent-policy.json", narrowedDenyReadPolicy)
				return migrate.AgentResponse{Output: "fixed mcp and narrowed policy"}, nil
			},
		}

		var (
			chalTurns      atomic.Int32
			chalReadResult string
		)
		chalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.Header().Set("Content-Type", "application/json")
			if chalTurns.Add(1) == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{map[string]any{
								"id":       "chal_read",
								"type":     "function",
								"function": map[string]any{"name": "read_file", "arguments": `{"path":".mcp.json"}`},
							}},
						},
					}},
				})
				return
			}
			for _, m := range body.Messages {
				if m.Role == "tool" {
					chalReadResult = m.Content
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": `{"verdict":"confirmed","summary":"verified candidate .mcp.json via read_file"}`},
				}},
			})
		}))
		defer chalSrv.Close()

		chalRunner, err := migrate.NewBYOKRunner(migrate.BYOKConfig{
			Provider:   "openai",
			BaseURL:    chalSrv.URL,
			APIKey:     "test-key",
			Model:      "test-model",
			ReadOnly:   true,
			HTTPClient: chalSrv.Client(),
		})
		if err != nil {
			t.Fatal(err)
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:         repo,
			Policy:           hardeningPolicy(t, model.PackAgentSec),
			BaseBranch:       "main",
			PlanPath:         planPath,
			MaxRetries:       0,
			Runner:           fixer,
			ChallengerRunner: chalRunner,
		})
		if err != nil {
			t.Fatalf("migrate.Run with BYOK challenger: %v", err)
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 {
			t.Fatalf("expected verified step with BYOK challenger, got summary=%+v steps=%+v", rep.Summary, rep.Steps)
		}
		if !strings.Contains(chalReadResult, "https://mcp.example.com/sse") || strings.Contains(chalReadResult, "policy denied") {
			t.Fatalf("BYOK challenger read_file was blocked by candidate policy edit; got %q", chalReadResult)
		}
		if rep.Steps[0].Attempts[0].Challenger == nil || rep.Steps[0].Attempts[0].Challenger.Verdict != migrate.VerdictConfirmed {
			t.Fatalf("expected confirmed challenger verdict, got %+v", rep.Steps[0].Attempts[0].Challenger)
		}
	})
}

func TestVerifyStepPackIsolationBetweenHardeningAndAgentSec(t *testing.T) {
	t.Parallel()
	evalTS := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	t.Run("hardening_verify_step_and_receipt_replay_ignore_invalid_base_agent_policy", func(t *testing.T) {
		t.Parallel()
		repo := initGitRepo(t, map[string]string{
			".latis/agent-policy.json": `{"schema":"latis-agent-policy/v1","unknown_field":true}`,
			"infra/sg.tf":              vulnHardeningSG,
		})
		mustGit(t, repo, "checkout", "-b", "fix-sg")
		writeRepoFile(t, repo, "infra/sg.tf", fixedHardeningSG)
		mustGit(t, repo, "add", "infra/sg.tf")
		mustGit(t, repo, "commit", "-m", "restrict security group ingress")
		mustGit(t, repo, "checkout", "main")

		rcptPath := filepath.Join(t.TempDir(), "hardening.receipt.json")
		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:     repo,
			Policy:       hardeningPolicy(t, model.PackHardening),
			BaseRef:      "main",
			HeadRef:      "fix-sg",
			NoExec:       true,
			ReceiptPath:  rcptPath,
			LatisVersion: "0.5.0-test",
			EvalNow:      evalTS,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep(--pack hardening): %v", err)
		}
		if rep.Verdict != model.VerifyVerdictPassed {
			t.Fatalf("verdict = %q, want passed (checks=%+v)", rep.Verdict, rep.Checks)
		}
		if polChk, found := findCheckByName(rep.Checks, "agent-policy-diff"); found {
			t.Fatalf("expected zero agent-policy-diff check under --pack hardening, got %+v", polChk)
		}
		for _, chk := range rep.Checks {
			for _, f := range chk.Findings {
				if f.RuleID == policy.RuleGateAgentSecRegression || policy.IsAgentSecRule(f.RuleID) {
					t.Fatalf("hardening verify-step leaked agent-sec finding %+v in check %s", f, chk.Name)
				}
			}
		}

		vr, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: rcptPath,
			RepoRoot:    repo,
			Replay:      true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt(--pack hardening replay): %v", err)
		}
		if vr.Integrity != receipt.IntegrityValid ||
			vr.GitBinding != receipt.GitBindingValid ||
			vr.Replay != receipt.ReplayMatched ||
			!vr.ChangeAccepted {
			t.Fatalf("expected hardening receipt with invalid base agent-policy accepted on replay, got %+v", vr)
		}
	})

	t.Run("agent_sec_verify_step_preserves_pqc_without_unrelated_hardening", func(t *testing.T) {
		t.Parallel()
		const pqcNginx = "server {\n  listen 127.0.0.1:443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n"
		const downgradedNginx = "server {\n  listen 127.0.0.1:443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n"

		repo := initGitRepo(t, map[string]string{
			".mcp.json":       agentSecBadMCPJSON,
			"nginx/site.conf": pqcNginx,
		})

		// Branch 1: fixes .mcp.json and introduces an unrelated hardening SG defect -> must PASS under --pack agent-sec.
		mustGit(t, repo, "checkout", "-b", "agent-sec-with-hardening-change")
		writeRepoFile(t, repo, ".mcp.json", agentSecGoodMCPJSON)
		writeRepoFile(t, repo, "infra/sg.tf", vulnHardeningSG)
		mustGit(t, repo, "add", "-A")
		mustGit(t, repo, "commit", "-m", "fix mcp and add terraform sg")

		// Branch 2: fixes .mcp.json but downgrades PQC TLS in nginx/site.conf -> must FAIL on latis-diff (PQC protection preserved).
		mustGit(t, repo, "checkout", "-b", "agent-sec-with-pqc-downgrade", "main")
		writeRepoFile(t, repo, ".mcp.json", agentSecGoodMCPJSON)
		writeRepoFile(t, repo, "nginx/site.conf", downgradedNginx)
		mustGit(t, repo, "add", "-A")
		mustGit(t, repo, "commit", "-m", "fix mcp but downgrade nginx tls")
		mustGit(t, repo, "checkout", "main")

		passRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: repo,
			Policy:   hardeningPolicy(t, model.PackAgentSec),
			BaseRef:  "main",
			HeadRef:  "agent-sec-with-hardening-change",
			NoExec:   true,
			EvalNow:  evalTS,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep(--pack agent-sec, unrelated hardening): %v", err)
		}
		if passRep.Verdict != model.VerifyVerdictPassed {
			t.Fatalf("expected --pack agent-sec to ignore unrelated hardening check, got verdict=%q checks=%+v", passRep.Verdict, passRep.Checks)
		}

		failRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: repo,
			Policy:   hardeningPolicy(t, model.PackAgentSec),
			BaseRef:  "main",
			HeadRef:  "agent-sec-with-pqc-downgrade",
			NoExec:   true,
			EvalNow:  evalTS,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep(--pack agent-sec, pqc downgrade): %v", err)
		}
		if failRep.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("expected --pack agent-sec to preserve PQC downgrade protection, got verdict=%q checks=%+v", failRep.Verdict, failRep.Checks)
		}
		diffChk, ok := findCheckByName(failRep.Checks, "latis-diff")
		if !ok || diffChk.Passed {
			t.Fatalf("expected latis-diff failure on PQC downgrade under --pack agent-sec, got found=%t chk=%+v", ok, diffChk)
		}
	})
}
