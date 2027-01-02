package migrate_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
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
