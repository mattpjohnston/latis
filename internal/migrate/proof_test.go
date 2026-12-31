package migrate_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const (
	proofPHP32CNF = `c Pigeonhole principle: 3 pigeons into 2 holes (UNSAT)
p cnf 6 9
1 2 0
3 4 0
5 6 0
-1 -3 0
-1 -5 0
-3 -5 0
-2 -4 0
-2 -6 0
-4 -6 0
`
	proofPHP32LRAT = `10 2 4 0 1 2 4 0
11 2 6 0 1 3 5 0
12 4 6 0 2 3 6 0
12 d 1 2 3 4 5 6 0
13 6 0 11 12 7 0
14 0 13 8 9 10 0
`
	proofPHP32TamperedLRAT = `10 2 4 0 1 2 4 0
11 2 6 0 1 3 5 0
12 4 6 0 2 3 6 0
13 6 0 11 12 7 0
14 0 13 8 0
`
	proofBadNginx = `http {
  server {
    listen 80;
    location / {
      proxy_pass http://127.0.0.1:8080;
    }
  }
}
`
	proofGoodNginx = `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 80;
    location / {
      limit_req zone=api burst=20 nodelay;
      proxy_pass http://127.0.0.1:8080;
    }
  }
}
`
)

func TestProofCommittedLRATVerifyStepAndReplay(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"nginx.conf": proofBadNginx,
	})
	mustGit(t, dir, "checkout", "-B", "fix-lrat")
	writeRepoFile(t, dir, "nginx.conf", proofGoodNginx)
	writeRepoFile(t, dir, "proofs/php.cnf", proofPHP32CNF)
	writeRepoFile(t, dir, "proofs/php.lrat", proofPHP32LRAT)
	mustGit(t, dir, "add", ".")
	mustGit(t, dir, "commit", "-m", "harden nginx and commit LRAT proof")
	mustGit(t, dir, "checkout", "main")

	pol := hardeningPolicy(t, model.PackHardening)
	rcptPath := filepath.Join(t.TempDir(), "lrat.receipt.json")

	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:         dir,
		Policy:           pol,
		BaseRef:          "main",
		HeadRef:          "fix-lrat",
		NoExec:           true,
		ReceiptPath:      rcptPath,
		LatisVersion:     "0.4.0-test",
		LRATCNFPath:      "proofs/php.cnf",
		LRATProofPath:    "proofs/php.lrat",
		LRATObligationID: "sat.lrat.php32.unsat",
	})
	if err != nil {
		t.Fatalf("RunVerifyStep: %v", err)
	}
	if rep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected Verdict=passed, got %q (checks=%+v)", rep.Verdict, rep.Checks)
	}
	lratChk, ok := findCheckByName(rep.Checks, "lrat-proof")
	if !ok || !lratChk.Passed || lratChk.Outcome != model.OutcomeProven || lratChk.EvidenceMethod != model.MethodSATSMT {
		t.Fatalf("unexpected lrat-proof check: found=%t check=%+v", ok, lratChk)
	}
	if rep.ProofConfig == nil || rep.ProofConfig.LRATExternal || rep.ProofConfig.LRATCNFPath != "proofs/php.cnf" {
		t.Fatalf("unexpected ProofConfig: %+v", rep.ProofConfig)
	}

	rcpt := loadReceiptFromDisk(t, rcptPath)
	if rcpt.ExecutionContext.HasEnvironmentalChecks {
		t.Fatalf("expected committed LRAT receipt to have HasEnvironmentalChecks=false, got %+v", rcpt.ExecutionContext)
	}
	if len(rcpt.Obligations) != 1 {
		t.Fatalf("expected 1 obligation, got %+v", rcpt.Obligations)
	}
	ob := rcpt.Obligations[0]
	if ob.ID != "sat.lrat.php32.unsat" ||
		ob.Outcome != model.OutcomeProven ||
		ob.Evidence.Kind != model.EvidenceCheckedProofCertificate ||
		!ob.Coverage.CompleteForScope {
		t.Fatalf("unexpected LRAT obligation: %+v", ob)
	}

	ver, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: rcptPath,
		RepoRoot:    dir,
		Replay:      true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt: %v", err)
	}
	if !ver.ChangeAccepted || ver.Replay != receipt.ReplayMatched || ver.Integrity != receipt.IntegrityValid {
		t.Fatalf("expected ChangeAccepted=true and ReplayMatched, got %+v", ver)
	}
}

func TestProofTamperedCommittedLRATAndForgedReceiptReplay(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"nginx.conf": proofBadNginx,
	})
	mustGit(t, dir, "checkout", "-B", "bad-lrat")
	writeRepoFile(t, dir, "nginx.conf", proofGoodNginx)
	writeRepoFile(t, dir, "proofs/php.cnf", proofPHP32CNF)
	writeRepoFile(t, dir, "proofs/php.lrat", proofPHP32TamperedLRAT)
	mustGit(t, dir, "add", ".")
	mustGit(t, dir, "commit", "-m", "commit tampered LRAT proof")
	mustGit(t, dir, "checkout", "main")

	pol := hardeningPolicy(t, model.PackHardening)
	rcptPath := filepath.Join(t.TempDir(), "bad-lrat.receipt.json")

	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:      dir,
		Policy:        pol,
		BaseRef:       "main",
		HeadRef:       "bad-lrat",
		NoExec:        true,
		ReceiptPath:   rcptPath,
		LRATCNFPath:   "proofs/php.cnf",
		LRATProofPath: "proofs/php.lrat",
	})
	if err != nil {
		t.Fatalf("RunVerifyStep: %v", err)
	}
	if rep.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("expected Verdict=failed, got %q", rep.Verdict)
	}
	lratChk, ok := findCheckByName(rep.Checks, "lrat-proof")
	if !ok || lratChk.Passed || lratChk.Outcome != model.OutcomeFailed || lratChk.ReasonCode != model.ReasonCertificateInvalid {
		t.Fatalf("expected failed/certificate_invalid lrat-proof check, got %+v", lratChk)
	}

	// Forge the sealed receipt to claim lrat-proof and its obligation were proven, then replay.
	forged := loadReceiptFromDisk(t, rcptPath)
	for i := range forged.Checks {
		if forged.Checks[i].Name == "lrat-proof" {
			forged.Checks[i].Passed = true
			forged.Checks[i].Outcome = model.OutcomeProven
			forged.Checks[i].ReasonCode = model.ReasonNone
		}
	}
	for i := range forged.Obligations {
		forged.Obligations[i].Outcome = model.OutcomeProven
		forged.Obligations[i].ReasonCode = model.ReasonNone
		forged.Obligations[i].Coverage.CompleteForScope = true
	}
	forged.Verdict = model.VerifyVerdictPassed
	if sealErr := receipt.NormalizeAndSeal(forged); sealErr != nil {
		t.Fatalf("NormalizeAndSeal forged receipt: %v", sealErr)
	}
	forgedPath := filepath.Join(t.TempDir(), "forged-lrat.receipt.json")
	if writeErr := migrate.WriteReceiptAtomic(forgedPath, forged); writeErr != nil {
		t.Fatalf("WriteReceiptAtomic forged receipt: %v", writeErr)
	}

	ver, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: forgedPath,
		RepoRoot:    dir,
		Replay:      true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt forged: %v", err)
	}
	if ver.Replay != receipt.ReplayMismatch || ver.ChangeAccepted {
		t.Fatalf("expected ReplayMismatch and ChangeAccepted=false on forged LRAT receipt, got %+v", ver)
	}
}

func TestProofExternalLRATEnvironmentalAndPassiveReplaySkip(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"nginx.conf": proofBadNginx,
	})
	commitFile(t, dir, "fix-nginx", "nginx.conf", proofGoodNginx, "harden nginx")
	mustGit(t, dir, "checkout", "main")

	extDir := t.TempDir()
	extCNF := filepath.Join(extDir, "php.cnf")
	extProof := filepath.Join(extDir, "php.lrat")
	if err := os.WriteFile(extCNF, []byte(proofPHP32CNF), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extProof, []byte(proofPHP32LRAT), 0o600); err != nil {
		t.Fatal(err)
	}

	pol := hardeningPolicy(t, model.PackHardening)

	// Under NoExec, external LRAT files are not read and emit unknown/exec_disabled.
	passiveRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:      dir,
		Policy:        pol,
		BaseRef:       "main",
		HeadRef:       "fix-nginx",
		NoExec:        true,
		LRATCNFPath:   extCNF,
		LRATProofPath: extProof,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep passive external LRAT: %v", err)
	}
	if passiveRep.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("expected review_required in passive mode, got %q", passiveRep.Verdict)
	}
	passiveChk, ok := findCheckByName(passiveRep.Checks, "lrat-proof")
	if !ok || passiveChk.Outcome != model.OutcomeUnknown || passiveChk.ReasonCode != model.ReasonExecDisabled {
		t.Fatalf("expected unknown/exec_disabled for passive external LRAT, got %+v", passiveChk)
	}

	// Under exec mode, external LRAT files verify and mark the receipt environmental.
	rcptPath := filepath.Join(t.TempDir(), "ext-lrat.receipt.json")
	execRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:      dir,
		Policy:        pol,
		BaseRef:       "main",
		HeadRef:       "fix-nginx",
		NoExec:        false,
		ReceiptPath:   rcptPath,
		LRATCNFPath:   extCNF,
		LRATProofPath: extProof,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep exec external LRAT: %v", err)
	}
	if execRep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected passed verdict for exec external LRAT, got %q (checks=%+v)", execRep.Verdict, execRep.Checks)
	}
	rcpt := loadReceiptFromDisk(t, rcptPath)
	if !rcpt.ExecutionContext.HasEnvironmentalChecks ||
		!slices.Contains(rcpt.ExecutionContext.Assumptions, "external_lrat_files") ||
		rcpt.ProofConfig == nil || !rcpt.ProofConfig.LRATExternal {
		t.Fatalf("expected environmental external LRAT metadata, got ctx=%+v cfg=%+v", rcpt.ExecutionContext, rcpt.ProofConfig)
	}

	// Passive replay skips external LRAT files honestly and rejects acceptance even if manifest allows environmental skip.
	allowEnvManifestPath := filepath.Join(t.TempDir(), "required-checks.json")
	if writeErr := os.WriteFile(allowEnvManifestPath, []byte(`{"schema":"latis-required-checks/v1","allow_environmental_skip":true}`), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	passiveVer, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:          rcptPath,
		RepoRoot:             dir,
		RequiredManifestPath: allowEnvManifestPath,
		Replay:               true,
		AllowExec:            false,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt passive external LRAT: %v", err)
	}
	if passiveVer.Replay != receipt.ReplayEnvironmentalSkipped || passiveVer.ChangeAccepted {
		t.Fatalf("expected ReplayEnvironmentalSkipped and ChangeAccepted=false even with allow_environmental_skip, got %+v", passiveVer)
	}

	// Exec-enabled replay refuses external LRAT files so untrusted receipts cannot trigger host file reads outside --repo.
	execVer, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: rcptPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt exec external LRAT: %v", err)
	}
	if execVer.Replay != receipt.ReplayMismatch || execVer.ChangeAccepted {
		t.Fatalf("expected ReplayMismatch and ChangeAccepted=false on external LRAT replay, got %+v", execVer)
	}
	if !strings.Contains(strings.Join(execVer.Reasons, "\n"), "external LRAT files cannot satisfy git-bound receipt replay") {
		t.Fatalf("expected explicit external LRAT replay rejection reason, got %v", execVer.Reasons)
	}
}

func TestProofLean4AntiDriftCaughtUnderNoExecAndPassiveReplay(t *testing.T) {
	t.Parallel()

	baseLean := "theorem add_comm_demo (a b : Nat) : a + b = b + a := by\n  omega\n"
	weakenedLean := "theorem add_comm_demo (a b : Nat) : a + b = a + b := by\n  rfl\n"

	dir := initGitRepo(t, map[string]string{
		"formal/Main.lean": baseLean,
	})
	commitFile(t, dir, "drift-lean", "formal/Main.lean", weakenedLean, "weaken theorem signature")
	mustGit(t, dir, "checkout", "main")

	pol := defaultPolicy(t)
	rcptPath := filepath.Join(t.TempDir(), "lean-drift.receipt.json")

	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    dir,
		Policy:      pol,
		BaseRef:     "main",
		HeadRef:     "drift-lean",
		NoExec:      true,
		ReceiptPath: rcptPath,
		LeanDir:     "formal",
	})
	if err != nil {
		t.Fatalf("RunVerifyStep lean drift: %v", err)
	}
	if rep.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("expected Verdict=failed on Lean anti-drift, got %q (checks=%+v)", rep.Verdict, rep.Checks)
	}
	leanChk, ok := findCheckByName(rep.Checks, "lean4-gate")
	if !ok || leanChk.Passed ||
		leanChk.Outcome != model.OutcomeDisproven ||
		leanChk.ReasonCode != model.ReasonSpecWeakened ||
		leanChk.Counterexample == nil {
		t.Fatalf("expected disproven/spec_weakened lean4-gate with counterexample, got %+v", leanChk)
	}

	// Forging the receipt to claim lean4-gate passed must still be caught under passive replay.
	forged := loadReceiptFromDisk(t, rcptPath)
	for i := range forged.Checks {
		if forged.Checks[i].Name == "lean4-gate" {
			forged.Checks[i].Passed = true
			forged.Checks[i].Outcome = model.OutcomeProven
			forged.Checks[i].FailureCode = model.FailureNone
			forged.Checks[i].ReasonCode = model.ReasonNone
		}
	}
	for i := range forged.Obligations {
		forged.Obligations[i].Outcome = model.OutcomeProven
		forged.Obligations[i].ReasonCode = model.ReasonNone
		forged.Obligations[i].Coverage.CompleteForScope = true
	}
	forged.Verdict = model.VerifyVerdictPassed
	if sealErr := receipt.NormalizeAndSeal(forged); sealErr != nil {
		t.Fatalf("NormalizeAndSeal forged lean receipt: %v", sealErr)
	}
	forgedPath := filepath.Join(t.TempDir(), "forged-lean.receipt.json")
	if writeErr := migrate.WriteReceiptAtomic(forgedPath, forged); writeErr != nil {
		t.Fatalf("WriteReceiptAtomic forged lean receipt: %v", writeErr)
	}

	ver, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: forgedPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   false,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt forged lean: %v", err)
	}
	if ver.Replay != receipt.ReplayMismatch || ver.ChangeAccepted {
		t.Fatalf("expected passive replay to refute forged Lean anti-drift receipt, got %+v", ver)
	}
}

func TestProofReceiptReplayRejectsNonDefaultLeanAxiomsAndPassiveOutcomeError(t *testing.T) {
	t.Parallel()

	t.Run("non_default_lean_approved_axioms_rejected_during_replay", func(t *testing.T) {
		t.Parallel()
		dir := initGitRepo(t, map[string]string{
			"formal/Main.lean": "theorem id_eq (a : Nat) : a = a := rfl\n",
		})
		commitFile(t, dir, "edit-lean", "formal/Main.lean", "theorem id_eq (a : Nat) : a = a := by\n  rfl\n", "proof edit")
		mustGit(t, dir, "checkout", "main")

		rcptPath := filepath.Join(t.TempDir(), "lean-custom-ax.receipt.json")
		_, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:           dir,
			Policy:             defaultPolicy(t),
			BaseRef:            "main",
			HeadRef:            "edit-lean",
			NoExec:             true,
			ReceiptPath:        rcptPath,
			LeanDir:            "formal",
			LeanApprovedAxioms: []string{"propext", "Lean.ofReduceBool", "Lean.trustCompiler"},
		})
		if err != nil {
			t.Fatalf("RunVerifyStep: %v", err)
		}

		// Forging receipt to claim proven with self-approved Lean.ofReduceBool must fail replay.
		forged := loadReceiptFromDisk(t, rcptPath)
		for i := range forged.Checks {
			if forged.Checks[i].Name == "lean4-gate" {
				forged.Checks[i].Passed = true
				forged.Checks[i].Outcome = model.OutcomeProven
				forged.Checks[i].ReasonCode = model.ReasonNone
			}
		}
		for i := range forged.Obligations {
			forged.Obligations[i].Outcome = model.OutcomeProven
			forged.Obligations[i].ReasonCode = model.ReasonNone
			forged.Obligations[i].Coverage.CompleteForScope = true
		}
		forged.Verdict = model.VerifyVerdictPassed
		if sealErr := receipt.NormalizeAndSeal(forged); sealErr != nil {
			t.Fatalf("NormalizeAndSeal: %v", sealErr)
		}
		forgedPath := filepath.Join(t.TempDir(), "forged-custom-ax.receipt.json")
		if writeErr := migrate.WriteReceiptAtomic(forgedPath, forged); writeErr != nil {
			t.Fatalf("WriteReceiptAtomic: %v", writeErr)
		}

		allowEnvManifest := filepath.Join(t.TempDir(), "manifest.json")
		if writeErr := os.WriteFile(allowEnvManifest, []byte(`{"schema":"latis-required-checks/v1","allow_environmental_skip":true}`), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		ver, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath:          forgedPath,
			RepoRoot:             dir,
			RequiredManifestPath: allowEnvManifest,
			Replay:               true,
			AllowExec:            false,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt: %v", err)
		}
		if ver.Replay != receipt.ReplayMismatch || ver.ChangeAccepted {
			t.Fatalf("expected ReplayMismatch and ChangeAccepted=false for non-default LeanApprovedAxioms, got %+v", ver)
		}
	})

	t.Run("passive_replay_outcome_error_refutes_forged_environmental_receipt", func(t *testing.T) {
		t.Parallel()
		// Corrupt base .lean file containing a NUL byte causes passive lean4 replay to emit OutcomeError.
		dir := initGitRepo(t, map[string]string{
			"formal/Main.lean": "theorem ok : True := trivial\x00\n",
		})
		commitFile(t, dir, "fix-lean", "formal/Main.lean", "theorem ok : True := trivial\n", "remove nul byte")
		mustGit(t, dir, "checkout", "main")

		rcptPath := filepath.Join(t.TempDir(), "lean-err.receipt.json")
		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:    dir,
			Policy:      defaultPolicy(t),
			BaseRef:     "main",
			HeadRef:     "fix-lean",
			NoExec:      true,
			ReceiptPath: rcptPath,
			LeanDir:     "formal",
		})
		if err != nil {
			t.Fatalf("RunVerifyStep: %v", err)
		}
		leanChk, ok := findCheckByName(rep.Checks, "lean4-gate")
		if !ok || leanChk.Outcome != model.OutcomeError {
			t.Fatalf("expected OutcomeError on corrupt base .lean file, got %+v", leanChk)
		}

		// Forge receipt to claim lean4-gate passed and replay passively with allow_environmental_skip=true.
		forged := loadReceiptFromDisk(t, rcptPath)
		for i := range forged.Checks {
			if forged.Checks[i].Name == "lean4-gate" {
				forged.Checks[i].Passed = true
				forged.Checks[i].Outcome = model.OutcomeProven
				forged.Checks[i].ReasonCode = model.ReasonNone
			}
		}
		for i := range forged.Obligations {
			forged.Obligations[i].Outcome = model.OutcomeProven
			forged.Obligations[i].ReasonCode = model.ReasonNone
			forged.Obligations[i].Coverage.CompleteForScope = true
		}
		forged.Verdict = model.VerifyVerdictPassed
		if sealErr := receipt.NormalizeAndSeal(forged); sealErr != nil {
			t.Fatalf("NormalizeAndSeal: %v", sealErr)
		}
		forgedPath := filepath.Join(t.TempDir(), "forged-err.receipt.json")
		if writeErr := migrate.WriteReceiptAtomic(forgedPath, forged); writeErr != nil {
			t.Fatalf("WriteReceiptAtomic: %v", writeErr)
		}

		allowEnvManifest := filepath.Join(t.TempDir(), "manifest.json")
		if writeErr := os.WriteFile(allowEnvManifest, []byte(`{"schema":"latis-required-checks/v1","allow_environmental_skip":true}`), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		ver, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath:          forgedPath,
			RepoRoot:             dir,
			RequiredManifestPath: allowEnvManifest,
			Replay:               true,
			AllowExec:            false,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt: %v", err)
		}
		if ver.Replay != receipt.ReplayMismatch || ver.ChangeAccepted {
			t.Fatalf("expected passive replay OutcomeError to refute forged receipt, got %+v", ver)
		}
	})
}

func TestProofSSHDSemanticDiffRealSSHD(t *testing.T) {
	t.Parallel()
	if _, lookErr := exec.LookPath("sshd"); lookErr != nil {
		t.Skip("sshd binary not available on host")
	}

	pqcPol := defaultPolicy(t)
	pqcPol.Pack = model.PackPQC

	t.Run("permit_root_login_regression_disproven_with_counterexample", func(t *testing.T) {
		t.Parallel()
		dir := initGitRepo(t, map[string]string{
			"ssh/sshd_config": "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nPermitRootLogin no\n",
		})
		commitFile(t, dir, "regress-root", "ssh/sshd_config",
			"KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nPermitRootLogin yes\n",
			"enable root login",
		)
		mustGit(t, dir, "checkout", "main")

		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:         dir,
			Policy:           pqcPol,
			BaseRef:          "main",
			HeadRef:          "regress-root",
			NoExec:           false,
			SSHDSemanticDiff: true,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep sshd regression: %v", err)
		}
		if rep.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("expected Verdict=failed, got %q (checks=%+v)", rep.Verdict, rep.Checks)
		}
		chk, ok := findCheckByName(rep.Checks, "sshd-semantic-diff:ssh/sshd_config")
		if !ok || chk.Passed || chk.Outcome != model.OutcomeDisproven ||
			chk.ReasonCode != model.ReasonCounterexampleFound || chk.Counterexample == nil {
			t.Fatalf("expected disproven sshd-semantic-diff check with counterexample, got %+v", chk)
		}
	})

	t.Run("pqc_kex_strengthening_proven_and_replayed", func(t *testing.T) {
		t.Parallel()
		dir := initGitRepo(t, map[string]string{
			"ssh/sshd_config": "KexAlgorithms curve25519-sha256\nPermitRootLogin no\n",
		})
		commitFile(t, dir, "strengthen-pqc", "ssh/sshd_config",
			"KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nPermitRootLogin no\n",
			"add hybrid ML-KEM KEX",
		)
		mustGit(t, dir, "checkout", "main")

		rcptPath := filepath.Join(t.TempDir(), "sshd-pqc.receipt.json")
		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:         dir,
			Policy:           pqcPol,
			BaseRef:          "main",
			HeadRef:          "strengthen-pqc",
			NoExec:           false,
			ReceiptPath:      rcptPath,
			SSHDSemanticDiff: true,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep sshd pqc: %v", err)
		}
		if rep.Verdict != model.VerifyVerdictPassed {
			t.Fatalf("expected Verdict=passed, got %q (checks=%+v)", rep.Verdict, rep.Checks)
		}
		chk, ok := findCheckByName(rep.Checks, "sshd-semantic-diff:ssh/sshd_config")
		if !ok || !chk.Passed || chk.Outcome != model.OutcomeProven {
			t.Fatalf("expected proven sshd-semantic-diff check, got %+v", chk)
		}

		rcpt := loadReceiptFromDisk(t, rcptPath)
		if rcpt.ProofConfig == nil || !rcpt.ProofConfig.SSHDSemanticDiff ||
			!slices.Equal(rcpt.ProofConfig.SSHDConfigs, []string{"ssh/sshd_config"}) {
			t.Fatalf("unexpected receipt ProofConfig: %+v", rcpt.ProofConfig)
		}
		if len(rcpt.Obligations) != 1 ||
			rcpt.Obligations[0].ID != "sshd.effective_config.non_regression:ssh/sshd_config" ||
			rcpt.Obligations[0].Evidence.Kind != model.EvidenceReplayableObligation {
			t.Fatalf("unexpected sshd obligations: %+v", rcpt.Obligations)
		}

		// Passive replay skips environmental sshd -T honestly.
		passiveVer, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: rcptPath,
			RepoRoot:    dir,
			Replay:      true,
			AllowExec:   false,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt passive sshd: %v", err)
		}
		if passiveVer.Replay != receipt.ReplayEnvironmentalSkipped || passiveVer.ChangeAccepted {
			t.Fatalf("expected ReplayEnvironmentalSkipped, got %+v", passiveVer)
		}

		// Exec-enabled replay reproduces sshd -T and accepts.
		execVer, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: rcptPath,
			RepoRoot:    dir,
			Replay:      true,
			AllowExec:   true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt exec sshd: %v", err)
		}
		if execVer.Replay != receipt.ReplayMatched || !execVer.ChangeAccepted {
			t.Fatalf("expected ReplayMatched and ChangeAccepted=true, got %+v", execVer)
		}
	})

	t.Run("no_exec_emits_unknown_exec_disabled", func(t *testing.T) {
		t.Parallel()
		dir := initGitRepo(t, map[string]string{
			"ssh/sshd_config": "KexAlgorithms curve25519-sha256\nPermitRootLogin no\n",
		})
		commitFile(t, dir, "strengthen-pqc", "ssh/sshd_config",
			"KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nPermitRootLogin no\n",
			"add hybrid ML-KEM KEX",
		)
		mustGit(t, dir, "checkout", "main")

		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:         dir,
			Policy:           pqcPol,
			BaseRef:          "main",
			HeadRef:          "strengthen-pqc",
			NoExec:           true,
			SSHDSemanticDiff: true,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep sshd no-exec: %v", err)
		}
		if rep.Verdict != model.VerifyVerdictReviewRequired {
			t.Fatalf("expected Verdict=review_required, got %q", rep.Verdict)
		}
		chk, ok := findCheckByName(rep.Checks, "sshd-semantic-diff:ssh/sshd_config")
		if !ok || chk.Passed || chk.Outcome != model.OutcomeUnknown || chk.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected unknown/exec_disabled sshd-semantic-diff check, got %+v", chk)
		}
	})

	t.Run("drop_in_regression_discovers_parent_sshd_config", func(t *testing.T) {
		t.Parallel()
		dir := initGitRepo(t, map[string]string{
			"ssh/sshd_config":                  "Include /etc/ssh/sshd_config.d/*.conf\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
			"ssh/sshd_config.d/10-policy.conf": "PermitRootLogin no\n",
		})
		commitFile(t, dir, "dropin-regress", "ssh/sshd_config.d/10-policy.conf",
			"PermitRootLogin yes\n",
			"weaken drop-in PermitRootLogin",
		)
		mustGit(t, dir, "checkout", "main")

		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:         dir,
			Policy:           pqcPol,
			BaseRef:          "main",
			HeadRef:          "dropin-regress",
			NoExec:           false,
			SSHDSemanticDiff: true,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep drop-in sshd regression: %v", err)
		}
		if rep.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("expected Verdict=failed on drop-in regression, got %q (checks=%+v)", rep.Verdict, rep.Checks)
		}
		chk, ok := findCheckByName(rep.Checks, "sshd-semantic-diff:ssh/sshd_config")
		if !ok || chk.Passed || chk.Outcome != model.OutcomeDisproven || chk.Counterexample == nil {
			t.Fatalf("expected disproven sshd-semantic-diff on parent config, got %+v", chk)
		}
	})

	t.Run("included_non_dropin_file_in_hardening_step_discovers_parent_sshd_config", func(t *testing.T) {
		t.Parallel()
		dir := initGitRepo(t, map[string]string{
			"etc/ssh/sshd_config":    "Include hardening.conf\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
			"etc/ssh/hardening.conf": "PermitRootLogin no\n",
		})
		commitFile(t, dir, "hardening-regress", "etc/ssh/hardening.conf",
			"PermitRootLogin yes\n",
			"weaken included hardening.conf",
		)
		mustGit(t, dir, "checkout", "main")

		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:         dir,
			Policy:           hardeningPolicy(t, model.PackHardening),
			BaseRef:          "main",
			HeadRef:          "hardening-regress",
			NoExec:           false,
			SSHDSemanticDiff: true,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep included hardening.conf: %v", err)
		}
		if rep.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("expected Verdict=failed on included hardening.conf regression, got %q (checks=%+v)", rep.Verdict, rep.Checks)
		}
		chk, ok := findCheckByName(rep.Checks, "sshd-semantic-diff:etc/ssh/sshd_config")
		if !ok || chk.Passed || chk.Outcome != model.OutcomeDisproven || chk.Counterexample == nil {
			t.Fatalf("expected disproven sshd-semantic-diff:etc/ssh/sshd_config, got %+v", chk)
		}
	})

	t.Run("sshd_semantic_diff_with_zero_targets_emits_unknown_incomplete_inputs", func(t *testing.T) {
		t.Parallel()
		dir := initGitRepo(t, map[string]string{
			"nginx.conf": proofBadNginx,
		})
		commitFile(t, dir, "fix-nginx", "nginx.conf", proofGoodNginx, "harden nginx")
		mustGit(t, dir, "checkout", "main")

		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:         dir,
			Policy:           hardeningPolicy(t, model.PackHardening),
			BaseRef:          "main",
			HeadRef:          "fix-nginx",
			NoExec:           true,
			SSHDSemanticDiff: true,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep zero sshd targets: %v", err)
		}
		if rep.Verdict != model.VerifyVerdictReviewRequired {
			t.Fatalf("expected Verdict=review_required when --sshd-semantic-diff finds 0 targets, got %q (checks=%+v)", rep.Verdict, rep.Checks)
		}
		chk, ok := findCheckByName(rep.Checks, "sshd-semantic-diff")
		if !ok || chk.Passed || chk.Outcome != model.OutcomeUnknown || chk.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected unknown/incomplete_inputs sshd-semantic-diff check, got %+v", chk)
		}
	})
}

func TestProofStepOptionValidation(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{"nginx.conf": proofBadNginx})
	pol := defaultPolicy(t)

	cases := []struct {
		name string
		opts migrate.VerifyStepOptions
		want string
	}{
		{
			name: "unpaired_lrat_cnf",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, LRATCNFPath: "a.cnf"},
			want: "together",
		},
		{
			name: "unpaired_lrat_proof",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, LRATProofPath: "a.lrat"},
			want: "together",
		},
		{
			name: "whitespace_lrat_cnf",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, LRATCNFPath: "   ", LRATProofPath: "a.lrat"},
			want: "whitespace",
		},
		{
			name: "escaping_lean_dir",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, LeanDir: "../outside"},
			want: "repository-relative",
		},
		{
			name: "lean_axioms_without_dir",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, LeanApprovedAxioms: []string{"propext"}},
			want: "--lean-dir",
		},
		{
			name: "sshd_strict_without_semantic_diff",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, SSHDStrictAlgSubset: true},
			want: "--sshd-semantic-diff",
		},
		{
			name: "lrat_obligation_id_spoofs_lean4",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, LRATCNFPath: "a.cnf", LRATProofPath: "a.lrat", LRATObligationID: "lean4.lake_build"},
			want: "sat.lrat.",
		},
		{
			name: "lrat_obligation_id_spoofs_agent_policy",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, LRATCNFPath: "a.cnf", LRATProofPath: "a.lrat", LRATObligationID: "agent.policy.non_expansion"},
			want: "sat.lrat.",
		},
		{
			name: "lean_axioms_forbids_sorry_ax",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, LeanDir: "formal", LeanApprovedAxioms: []string{"propext", "sorryAx"}},
			want: "sorryAx",
		},
		{
			name: "tofu_base_plan_without_plan",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, TofuBasePlanPath: "infra/base.json"},
			want: "--tofu-plan",
		},
		{
			name: "tofu_obligation_id_without_plan",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, TofuObligationID: "tofu.effective_plan.non_regression"},
			want: "--tofu-plan",
		},
		{
			name: "tofu_obligation_id_spoofs_lrat",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, TofuPlanPath: "infra/plan.json", TofuObligationID: "sat.lrat.unsat"},
			want: "tofu.",
		},
		{
			name: "unpaired_smt_problem",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, SMTProblemPath: "a.smt2"},
			want: "together",
		},
		{
			name: "unpaired_smt_proof",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, SMTProofPath: "a.alethe"},
			want: "together",
		},
		{
			name: "smt_format_without_paths",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, SMTFormat: "alethe"},
			want: "--smt-problem",
		},
		{
			name: "smt_invalid_format",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, SMTProblemPath: "a.smt2", SMTProofPath: "a.alethe", SMTFormat: "drat"},
			want: "--smt-format",
		},
		{
			name: "smt_obligation_id_outside_namespace",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, SMTProblemPath: "a.smt2", SMTProofPath: "a.alethe", SMTObligationID: "sat.lrat.unsat"},
			want: "smt.cert.",
		},
		{
			name: "escaping_quint_dir",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, QuintDir: "../outside"},
			want: "repository-relative",
		},
		{
			name: "quint_invariants_without_dir",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, QuintInvariants: []string{"safetyInv"}},
			want: "--quint-dir",
		},
		{
			name: "quint_negative_max_steps",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, QuintDir: "specs", QuintMaxSteps: -1},
			want: ">= 0",
		},
		{
			name: "quint_inductive_without_dir",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, QuintInductiveInvariant: "indInv"},
			want: "--quint-dir",
		},
		{
			name: "escaping_verus_dir",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, VerusDir: "../outside"},
			want: "repository-relative",
		},
		{
			name: "verus_entries_without_dir",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, VerusEntries: []string{"src/lib.rs"}},
			want: "--verus-dir",
		},
		{
			name: "verus_entry_non_rs",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, VerusDir: "verus", VerusEntries: []string{"Cargo.toml"}},
			want: ".rs",
		},
		{
			name: "escaping_kani_dir",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, KaniDir: "../outside"},
			want: "repository-relative",
		},
		{
			name: "kani_harnesses_without_dir",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, KaniHarnesses: []string{"check_add"}},
			want: "--kani-dir",
		},
		{
			name: "kani_harness_flag_like",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, KaniDir: "kani", KaniHarnesses: []string{"--bad"}},
			want: "not starting with '-'",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := migrate.RunVerifyStep(t.Context(), tc.opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("RunVerifyStep(%s) err = %v, want substring %q", tc.name, err, tc.want)
			}
		})
	}
}

func TestProofCommittedTofuPlanVerifyStepReplayAndExternalGuards(t *testing.T) {
	t.Parallel()

	narrowPlan := `{"format_version":"1.2","terraform_version":"1.13.13","resource_changes":[{"address":"aws_security_group.web","mode":"managed","type":"aws_security_group","name":"web","change":{"actions":["update"],"before":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["0.0.0.0/0"]}]},"after":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["10.0.0.0/8"]}]},"after_unknown":{}}}]}`
	widenPlan := `{"format_version":"1.2","terraform_version":"1.13.13","resource_changes":[{"address":"aws_security_group.web","mode":"managed","type":"aws_security_group","name":"web","change":{"actions":["update"],"before":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["10.0.0.0/8"]}]},"after":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["0.0.0.0/0"]}]},"after_unknown":{}}}]}`

	dir := initGitRepo(t, map[string]string{
		"nginx.conf": proofBadNginx,
	})
	mustGit(t, dir, "checkout", "-B", "fix-tofu")
	writeRepoFile(t, dir, "nginx.conf", proofGoodNginx)
	writeRepoFile(t, dir, "infra/plan.json", narrowPlan)
	mustGit(t, dir, "add", ".")
	mustGit(t, dir, "commit", "-m", "harden nginx and commit tofu plan")
	mustGit(t, dir, "checkout", "main")

	pol := hardeningPolicy(t, model.PackHardening)
	rcptPath := filepath.Join(t.TempDir(), "tofu.receipt.json")

	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:         dir,
		Policy:           pol,
		BaseRef:          "main",
		HeadRef:          "fix-tofu",
		NoExec:           true,
		ReceiptPath:      rcptPath,
		LatisVersion:     "0.4.0-test",
		TofuPlanPath:     "infra/plan.json",
		TofuObligationID: "tofu.sg.web",
	})
	if err != nil {
		t.Fatalf("RunVerifyStep committed tofu plan: %v", err)
	}
	if rep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected Verdict=passed, got %q (checks=%+v)", rep.Verdict, rep.Checks)
	}
	chk, ok := findCheckByName(rep.Checks, "tofu-diff")
	if !ok || !chk.Passed || chk.Outcome != model.OutcomeProven || chk.EvidenceMethod != model.MethodSymbolicContainment {
		t.Fatalf("unexpected tofu-diff check: found=%t check=%+v", ok, chk)
	}
	if rep.ProofConfig == nil || rep.ProofConfig.TofuExternal || rep.ProofConfig.TofuPlanPath != "infra/plan.json" {
		t.Fatalf("unexpected ProofConfig: %+v", rep.ProofConfig)
	}

	rcpt := loadReceiptFromDisk(t, rcptPath)
	if rcpt.ExecutionContext.HasEnvironmentalChecks {
		t.Fatalf("expected committed JSON tofu plan receipt to have HasEnvironmentalChecks=false, got %+v", rcpt.ExecutionContext)
	}
	verRes, verErr := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: rcptPath,
		RepoRoot:    dir,
		Replay:      true,
	})
	if verErr != nil {
		t.Fatalf("VerifyReceipt: %v", verErr)
	}
	if !verRes.ChangeAccepted || verRes.Replay != receipt.ReplayMatched {
		t.Fatalf("expected ChangeAccepted=true and Replay=matched, got %+v", verRes)
	}

	// External tofu plan file: passive mode reports exec_disabled and HasEnvironmentalChecks=true;
	// exec-enabled receipt is rejected for git-bound replay acceptance.
	extPlan := filepath.Join(t.TempDir(), "ext-plan.json")
	if wErr := os.WriteFile(extPlan, []byte(widenPlan), 0o600); wErr != nil {
		t.Fatalf("write ext plan: %v", wErr)
	}
	extNoExecRep, extErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:     dir,
		Policy:       pol,
		BaseRef:      "main",
		HeadRef:      "fix-tofu",
		NoExec:       true,
		TofuPlanPath: extPlan,
	})
	if extErr != nil {
		t.Fatalf("RunVerifyStep external tofu no-exec: %v", extErr)
	}
	extChk, ok := findCheckByName(extNoExecRep.Checks, "tofu-diff")
	if !ok || extChk.Outcome != model.OutcomeUnknown || extChk.ReasonCode != model.ReasonExecDisabled || extChk.EvidenceMethod != model.MethodWorkingDirCommand {
		t.Fatalf("expected unknown/exec_disabled/working_dir_command for external tofu under --no-exec, got %+v", extChk)
	}
	if extNoExecRep.ProofConfig == nil || !extNoExecRep.ProofConfig.TofuExternal {
		t.Fatalf("expected TofuExternal=true, got %+v", extNoExecRep.ProofConfig)
	}

	extNarrow := filepath.Join(t.TempDir(), "ext-narrow.json")
	if wErr := os.WriteFile(extNarrow, []byte(narrowPlan), 0o600); wErr != nil {
		t.Fatalf("write ext narrow: %v", wErr)
	}
	extRcptPath := filepath.Join(t.TempDir(), "ext-tofu.receipt.json")
	extExecRep, extExecErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:     dir,
		Policy:       pol,
		BaseRef:      "main",
		HeadRef:      "fix-tofu",
		NoExec:       false,
		ReceiptPath:  extRcptPath,
		TofuPlanPath: extNarrow,
	})
	if extExecErr != nil {
		t.Fatalf("RunVerifyStep external tofu exec: %v", extExecErr)
	}
	if extExecRep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected external narrow plan pass, got %+v", extExecRep.Checks)
	}
	extVer, extVerErr := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: extRcptPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   true,
	})
	if extVerErr != nil {
		t.Fatalf("VerifyReceipt external tofu: %v", extVerErr)
	}
	if extVer.ChangeAccepted || extVer.Replay != receipt.ReplayMismatch {
		t.Fatalf("expected external tofu receipt rejected during allowExec replay, got %+v", extVer)
	}

	// Regression test: explicit --tofu-base-plan must be read from baseSHA, not headTreeSHA.
	baseState10 := `{"format_version":"1.0","values":{"root_module":{"resources":[{"address":"aws_security_group.web","mode":"managed","type":"aws_security_group","name":"web","values":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["10.0.0.0/8"]}]}}]}}}`
	headBaseWrong := `{"format_version":"1.0","values":{"root_module":{"resources":[{"address":"aws_security_group.web","mode":"managed","type":"aws_security_group","name":"web","values":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["192.168.0.0/16"]}]}}]}}}`
	headStateSub := `{"format_version":"1.0","values":{"root_module":{"resources":[{"address":"aws_security_group.web","mode":"managed","type":"aws_security_group","name":"web","values":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["10.1.0.0/16"]}]}}]}}}`
	baseRepo := initGitRepo(t, map[string]string{
		"nginx.conf":      proofBadNginx,
		"infra/base.json": baseState10,
	})
	mustGit(t, baseRepo, "checkout", "-B", "explicit-base")
	writeRepoFile(t, baseRepo, "nginx.conf", proofGoodNginx)
	writeRepoFile(t, baseRepo, "infra/base.json", headBaseWrong)
	writeRepoFile(t, baseRepo, "infra/head.json", headStateSub)
	mustGit(t, baseRepo, "add", ".")
	mustGit(t, baseRepo, "commit", "-m", "update explicit base and head plans")
	mustGit(t, baseRepo, "checkout", "main")

	expRep, expErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:         baseRepo,
		Policy:           pol,
		BaseRef:          "main",
		HeadRef:          "explicit-base",
		NoExec:           true,
		TofuBasePlanPath: "infra/base.json",
		TofuPlanPath:     "infra/head.json",
	})
	if expErr != nil {
		t.Fatalf("RunVerifyStep explicit base plan: %v", expErr)
	}
	if expRep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected explicit base plan read from baseSHA to pass, got %q (checks=%+v)", expRep.Verdict, expRep.Checks)
	}

	// Regression test: modifying infra/sg.tf (RFC1918 edit so static hardening checks pass)
	// alongside an empty committed plan.json must still fail closed as review_required.
	emptyPlan := `{"format_version":"1.2","terraform_version":"1.13.13","resource_changes":[]}`
	iacRepo := initGitRepo(t, map[string]string{
		"nginx.conf":  proofBadNginx,
		"infra/sg.tf": "resource \"aws_security_group\" \"web\" {\n  ingress {\n    from_port = 443\n    to_port = 443\n    protocol = \"tcp\"\n    cidr_blocks = [\"10.0.0.0/8\"]\n  }\n}\n",
	})
	mustGit(t, iacRepo, "checkout", "-B", "iac-stale-plan")
	writeRepoFile(t, iacRepo, "nginx.conf", proofGoodNginx)
	writeRepoFile(t, iacRepo, "infra/sg.tf", "resource \"aws_security_group\" \"web\" {\n  ingress {\n    from_port = 443\n    to_port = 443\n    protocol = \"tcp\"\n    cidr_blocks = [\"10.0.0.0/8\", \"172.16.0.0/12\"]\n  }\n}\n")
	writeRepoFile(t, iacRepo, "infra/plan.json", emptyPlan)
	mustGit(t, iacRepo, "add", ".")
	mustGit(t, iacRepo, "commit", "-m", "widen sg.tf with empty committed plan.json")
	mustGit(t, iacRepo, "checkout", "main")

	iacRcptPath := filepath.Join(t.TempDir(), "iac.receipt.json")
	iacRep, iacErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:     iacRepo,
		Policy:       pol,
		BaseRef:      "main",
		HeadRef:      "iac-stale-plan",
		NoExec:       true,
		ReceiptPath:  iacRcptPath,
		TofuPlanPath: "infra/plan.json",
	})
	if iacErr != nil {
		t.Fatalf("RunVerifyStep stale plan with changed sg.tf: %v", iacErr)
	}
	if iacRep.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("expected Verdict=review_required when .tf changed with committed plan, got %q (checks=%+v)", iacRep.Verdict, iacRep.Checks)
	}
	iacChk, ok := findCheckByName(iacRep.Checks, "tofu-diff")
	if !ok || iacChk.Outcome != model.OutcomeUnknown || iacChk.ReasonCode != model.ReasonIncompleteInputs {
		t.Fatalf("expected unknown/incomplete_inputs tofu-diff check, got found=%t chk=%+v", ok, iacChk)
	}
	iacVer, iacVerErr := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: iacRcptPath,
		RepoRoot:    iacRepo,
		Replay:      true,
	})
	if iacVerErr != nil {
		t.Fatalf("VerifyReceipt stale plan: %v", iacVerErr)
	}
	if iacVer.ChangeAccepted {
		t.Fatalf("expected ChangeAccepted=false when .tf changed alongside committed plan, got %+v", iacVer)
	}
}

const (
	proofSMTBaseProblem = `(declare-const p Bool)
(assert p)
(assert (not p))
(check-sat)
`
	proofSMTAletheValid = `(assume a1 p)
(assume a2 (not p))
(step t1 (cl) :rule resolution :premises (a1 a2))
`
	proofSMTAletheHole = `(assume a1 p)
(step t1 (cl) :rule hole :premises (a1))
`
)

func TestVerifyStepSMTCertPassiveAntiDriftAndExternal(t *testing.T) {
	t.Parallel()

	t.Run("committed_valid_syntax_returns_exec_disabled_and_retry_command", func(t *testing.T) {
		t.Parallel()
		dir := initGitRepo(t, map[string]string{
			"nginx.conf":          proofBadNginx,
			"proofs/model.smt2":   proofSMTBaseProblem,
			"proofs/model.alethe": proofSMTAletheValid,
		})
		pol := hardeningPolicy(t, model.PackHardening)
		mustGit(t, dir, "checkout", "-B", "smt-ok")
		writeRepoFile(t, dir, "nginx.conf", proofGoodNginx)
		mustGit(t, dir, "add", ".")
		mustGit(t, dir, "commit", "-m", "harden nginx with preserved smt proof")

		rcptPath := filepath.Join(t.TempDir(), "smt.receipt.json")
		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:        dir,
			Policy:          pol,
			BaseRef:         "main",
			HeadRef:         "smt-ok",
			NoExec:          true,
			SMTProblemPath:  "proofs/model.smt2",
			SMTProofPath:    "proofs/model.alethe",
			SMTFormat:       "alethe",
			SMTObligationID: "smt.cert.model",
			ReceiptPath:     rcptPath,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep: %v", err)
		}
		chk, ok := findCheckByName(rep.Checks, "smt-cert")
		if !ok || chk.Passed || chk.Outcome != model.OutcomeUnknown || chk.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected unknown/exec_disabled smt-cert check, got found=%t chk=%+v", ok, chk)
		}
		for _, wantFlag := range []string{"--smt-problem", "--smt-proof", "--smt-format", "--smt-obligation-id"} {
			if !strings.Contains(rep.RetryCommand, wantFlag) {
				t.Fatalf("expected retry command %q to include %s", rep.RetryCommand, wantFlag)
			}
		}
		if rep.ProofConfig == nil || rep.ProofConfig.SMTExternal || rep.ProofConfig.SMTFormat != "alethe" {
			t.Fatalf("unexpected ProofConfig: %+v", rep.ProofConfig)
		}
		// Passive replay with allow_environmental_skip=true must still NOT accept unverified smt.cert.*.
		manifestPath := filepath.Join(t.TempDir(), "required.json")
		writeRepoFile(t, filepath.Dir(manifestPath), filepath.Base(manifestPath), `{"schema":"latis-required-checks/v1","allow_environmental_skip":true}`)
		ver, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath:          rcptPath,
			RepoRoot:             dir,
			RequiredManifestPath: manifestPath,
			Replay:               true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt: %v", err)
		}
		if ver.ChangeAccepted || ver.Replay != receipt.ReplayEnvironmentalSkipped {
			t.Fatalf("expected unaccepted environmental_skipped passive replay, got %+v", ver)
		}

		// Forging proven on smt-cert must mismatch under passive replay even with allow_environmental_skip=true.
		raw, err := os.ReadFile(rcptPath)
		if err != nil {
			t.Fatalf("read receipt: %v", err)
		}
		forged, err := receipt.ParseReceipt(raw)
		if err != nil {
			t.Fatalf("parse receipt: %v", err)
		}
		forged.Verdict = model.VerifyVerdictPassed
		for i := range forged.Checks {
			if forged.Checks[i].Name == "smt-cert" {
				forged.Checks[i].Passed = true
				forged.Checks[i].Outcome = model.OutcomeProven
				forged.Checks[i].ReasonCode = model.ReasonNone
			}
		}
		for i := range forged.Obligations {
			if forged.Obligations[i].ID == "smt.cert.model" {
				forged.Obligations[i].Outcome = model.OutcomeProven
				forged.Obligations[i].ReasonCode = model.ReasonNone
				forged.Obligations[i].Engine.Name = "carcara"
				forged.Obligations[i].Coverage.CompleteForScope = true
				forged.Obligations[i].Evidence.Kind = model.EvidenceCheckedProofCertificate
			}
		}
		if sealErr := receipt.NormalizeAndSeal(forged); sealErr != nil {
			t.Fatalf("seal forged receipt: %v", sealErr)
		}
		forgedPath := filepath.Join(t.TempDir(), "forged-smt.receipt.json")
		if writeErr := migrate.WriteReceiptAtomic(forgedPath, forged); writeErr != nil {
			t.Fatalf("write forged receipt: %v", writeErr)
		}
		forgedVer, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath:          forgedPath,
			RepoRoot:             dir,
			RequiredManifestPath: manifestPath,
			Replay:               true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt forged: %v", err)
		}
		if forgedVer.ChangeAccepted || forgedVer.Replay != receipt.ReplayMismatch {
			t.Fatalf("expected forged smt-cert passive replay mismatch/unaccepted, got %+v", forgedVer)
		}
	})

	t.Run("trust_hole_and_base_antidrift_fail_even_under_no_exec", func(t *testing.T) {
		t.Parallel()
		dir := initGitRepo(t, map[string]string{
			"nginx.conf":          proofBadNginx,
			"proofs/model.smt2":   proofSMTBaseProblem,
			"proofs/model.alethe": proofSMTAletheValid,
		})
		pol := hardeningPolicy(t, model.PackHardening)

		mustGit(t, dir, "checkout", "-B", "smt-hole")
		writeRepoFile(t, dir, "nginx.conf", proofGoodNginx)
		writeRepoFile(t, dir, "proofs/model.alethe", proofSMTAletheHole)
		mustGit(t, dir, "add", ".")
		mustGit(t, dir, "commit", "-m", "introduce trust hole")

		holeRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:       dir,
			Policy:         pol,
			BaseRef:        "main",
			HeadRef:        "smt-hole",
			NoExec:         true,
			SMTProblemPath: "proofs/model.smt2",
			SMTProofPath:   "proofs/model.alethe",
		})
		if err != nil {
			t.Fatalf("RunVerifyStep hole: %v", err)
		}
		holeChk, ok := findCheckByName(holeRep.Checks, "smt-cert")
		if !ok || holeChk.Outcome != model.OutcomeFailed || holeChk.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("expected failed/certificate_invalid for hole proof, got %+v", holeChk)
		}

		mustGit(t, dir, "checkout", "main")
		mustGit(t, dir, "checkout", "-B", "smt-drift")
		writeRepoFile(t, dir, "nginx.conf", proofGoodNginx)
		writeRepoFile(t, dir, "proofs/model.smt2", "(declare-const p Bool)\n(assert p)\n(check-sat)\n")
		mustGit(t, dir, "add", ".")
		mustGit(t, dir, "commit", "-m", "delete base assertion")

		driftRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:       dir,
			Policy:         pol,
			BaseRef:        "main",
			HeadRef:        "smt-drift",
			NoExec:         true,
			SMTProblemPath: "proofs/model.smt2",
			SMTProofPath:   "proofs/model.alethe",
		})
		if err != nil {
			t.Fatalf("RunVerifyStep drift: %v", err)
		}
		driftChk, ok := findCheckByName(driftRep.Checks, "smt-cert")
		if !ok || driftChk.Outcome != model.OutcomeDisproven || driftChk.ReasonCode != model.ReasonSpecWeakened || driftChk.Counterexample == nil {
			t.Fatalf("expected disproven/spec_weakened with counterexample, got %+v", driftChk)
		}
	})

	t.Run("external_smt_files_rejected_for_receipt_acceptance_and_exec_replay", func(t *testing.T) {
		t.Parallel()
		dir := initGitRepo(t, map[string]string{"nginx.conf": proofBadNginx})
		pol := hardeningPolicy(t, model.PackHardening)
		mustGit(t, dir, "checkout", "-B", "ext-smt")
		writeRepoFile(t, dir, "nginx.conf", proofGoodNginx)
		mustGit(t, dir, "add", ".")
		mustGit(t, dir, "commit", "-m", "harden nginx")

		extDir := t.TempDir()
		extProb := filepath.Join(extDir, "m.smt2")
		extProof := filepath.Join(extDir, "m.alethe")
		writeRepoFile(t, extDir, "m.smt2", proofSMTBaseProblem)
		writeRepoFile(t, extDir, "m.alethe", proofSMTAletheValid)

		rcptPath := filepath.Join(t.TempDir(), "ext-smt.receipt.json")
		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:       dir,
			Policy:         pol,
			BaseRef:        "main",
			HeadRef:        "ext-smt",
			NoExec:         true,
			SMTProblemPath: extProb,
			SMTProofPath:   extProof,
			ReceiptPath:    rcptPath,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep external: %v", err)
		}
		if rep.ProofConfig == nil || !rep.ProofConfig.SMTExternal {
			t.Fatalf("expected SMTExternal=true, got %+v", rep.ProofConfig)
		}
		chk, ok := findCheckByName(rep.Checks, "smt-cert")
		if !ok || chk.Outcome != model.OutcomeUnknown || chk.ReasonCode != model.ReasonExecDisabled || chk.EvidenceMethod != model.MethodWorkingDirCommand {
			t.Fatalf("unexpected external passive smt-cert check: %+v", chk)
		}
		raw, err := os.ReadFile(rcptPath)
		if err != nil {
			t.Fatalf("read receipt: %v", err)
		}
		rcpt, err := receipt.ParseReceipt(raw)
		if err != nil {
			t.Fatalf("parse receipt: %v", err)
		}
		if !slices.Contains(rcpt.ExecutionContext.Assumptions, "external_smt_files") || !rcpt.ExecutionContext.HasEnvironmentalChecks {
			t.Fatalf("expected external_smt_files assumption and HasEnvironmentalChecks=true, got %+v", rcpt.ExecutionContext)
		}
		ver, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: rcptPath,
			RepoRoot:    dir,
			Replay:      true,
			AllowExec:   true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt exec replay: %v", err)
		}
		if ver.ChangeAccepted || ver.Replay != receipt.ReplayMismatch {
			t.Fatalf("expected external SMT exec replay mismatch/unaccepted, got %+v", ver)
		}
	})
}

func TestVerifyStepSMTCertFakeCarcaraExecReplayAccepts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fixture test requires POSIX shell")
	}
	binDir := t.TempDir()
	carcaraScript := filepath.Join(binDir, "carcara")
	scriptBody := "#!/bin/sh\n" +
		"if [ \"$1\" = \"--version\" ]; then echo \"carcara 1.1.0-fake\"; exit 0; fi\n" +
		"if [ \"$1\" != \"check\" ] || [ ! -f \"$2\" ] || [ ! -f \"$3\" ]; then exit 2; fi\n" +
		"echo \"valid\"\n"
	if err := os.WriteFile(carcaraScript, []byte(scriptBody), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	dir := initGitRepo(t, map[string]string{
		"nginx.conf":          proofBadNginx,
		"proofs/model.smt2":   proofSMTBaseProblem,
		"proofs/model.alethe": proofSMTAletheValid,
	})
	pol := hardeningPolicy(t, model.PackHardening)
	mustGit(t, dir, "checkout", "-B", "smt-exec-ok")
	writeRepoFile(t, dir, "nginx.conf", proofGoodNginx)
	mustGit(t, dir, "add", ".")
	mustGit(t, dir, "commit", "-m", "harden nginx with valid smt proof")

	rcptPath := filepath.Join(t.TempDir(), "smt-exec.receipt.json")
	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:        dir,
		Policy:          pol,
		BaseRef:         "main",
		HeadRef:         "smt-exec-ok",
		SMTProblemPath:  "proofs/model.smt2",
		SMTProofPath:    "proofs/model.alethe",
		SMTFormat:       "alethe",
		SMTObligationID: "smt.cert.model",
		ReceiptPath:     rcptPath,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep: %v", err)
	}
	chk, ok := findCheckByName(rep.Checks, "smt-cert")
	if !ok || !chk.Passed || chk.Outcome != model.OutcomeProven {
		t.Fatalf("expected proven smt-cert check, got found=%t chk=%+v", ok, chk)
	}

	ver, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: rcptPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt allowExec: %v", err)
	}
	if !ver.ChangeAccepted || ver.Replay != receipt.ReplayMatched {
		t.Fatalf("expected ChangeAccepted=true and Replay=matched, got %+v", ver)
	}
}

func TestProofQuintAntiDriftAndVacuityUnderNoExecAndPassiveReplay(t *testing.T) {
	t.Parallel()

	baseQnt := "module Spec {\n  var count: int\n  val safetyInv = count >= 0\n  action step = count' = count + 1\n}\n"
	weakQnt := "module Spec {\n  var count: int\n  val safetyInv = count >= -1\n  action step = count' = count + 1\n}\n"
	vacQnt := "module Spec {\n  var count: int\n  val safetyInv = (true)\n  action step = count' = count + 1\n}\n"

	dir := initGitRepo(t, map[string]string{
		"specs/Spec.qnt": baseQnt,
	})
	commitFile(t, dir, "drift-quint", "specs/Spec.qnt", weakQnt, "weaken quint invariant")
	mustGit(t, dir, "checkout", "main")
	commitFile(t, dir, "vacuous-quint", "specs/Spec.qnt", vacQnt, "vacuous true quint invariant")
	mustGit(t, dir, "checkout", "main")

	pol := defaultPolicy(t)
	for _, tc := range []struct {
		branch string
		name   string
	}{
		{"drift-quint", "anti_drift"},
		{"vacuous-quint", "vacuous_true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rcptPath := filepath.Join(t.TempDir(), "quint.receipt.json")
			rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
				RepoRoot:        dir,
				Policy:          pol,
				BaseRef:         "main",
				HeadRef:         tc.branch,
				NoExec:          true,
				ReceiptPath:     rcptPath,
				QuintDir:        "specs",
				QuintInvariants: []string{"safetyInv"},
				QuintMaxSteps:   10,
			})
			if err != nil {
				t.Fatalf("RunVerifyStep quint %s: %v", tc.name, err)
			}
			if rep.Verdict != model.VerifyVerdictFailed {
				t.Fatalf("expected Verdict=failed, got %q (checks=%+v)", rep.Verdict, rep.Checks)
			}
			qChk, ok := findCheckByName(rep.Checks, "quint-gate")
			if !ok || qChk.Passed ||
				qChk.Outcome != model.OutcomeDisproven ||
				qChk.ReasonCode != model.ReasonSpecWeakened ||
				qChk.EvidenceMethod != model.MethodDeterministicGitTree ||
				qChk.Counterexample == nil {
				t.Fatalf("expected deterministic disproven/spec_weakened quint-gate with counterexample, got %+v", qChk)
			}

			// Forging the receipt to claim quint-gate passed must still be caught under passive replay.
			forged := loadReceiptFromDisk(t, rcptPath)
			for i := range forged.Checks {
				if forged.Checks[i].Name == "quint-gate" {
					forged.Checks[i].Passed = true
					forged.Checks[i].Outcome = model.OutcomeProven
					forged.Checks[i].FailureCode = model.FailureNone
					forged.Checks[i].ReasonCode = model.ReasonNone
				}
			}
			for i := range forged.Obligations {
				forged.Obligations[i].Outcome = model.OutcomeProven
				forged.Obligations[i].ReasonCode = model.ReasonNone
				forged.Obligations[i].Coverage.CompleteForScope = true
			}
			forged.Verdict = model.VerifyVerdictPassed
			if sealErr := receipt.NormalizeAndSeal(forged); sealErr != nil {
				t.Fatalf("NormalizeAndSeal forged quint receipt: %v", sealErr)
			}
			forgedPath := filepath.Join(t.TempDir(), "forged-quint.receipt.json")
			if writeErr := migrate.WriteReceiptAtomic(forgedPath, forged); writeErr != nil {
				t.Fatalf("WriteReceiptAtomic forged quint receipt: %v", writeErr)
			}
			ver, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
				ReceiptPath: forgedPath,
				RepoRoot:    dir,
				Replay:      true,
				AllowExec:   false,
			})
			if err != nil {
				t.Fatalf("VerifyReceipt forged quint: %v", err)
			}
			if ver.Replay != receipt.ReplayMismatch || ver.ChangeAccepted {
				t.Fatalf("expected passive replay to refute forged Quint receipt, got %+v", ver)
			}
		})
	}

	// Clean action-only edit under --no-exec emits environmental MethodWorkingDirCommand and suggests --allow-exec.
	actionQnt := "module Spec {\n  var count: int\n  val safetyInv = count >= 0\n  action step = count' = count + 2\n}\n"
	commitFile(t, dir, "action-quint", "specs/Spec.qnt", actionQnt, "edit action body")
	mustGit(t, dir, "checkout", "main")
	cleanRcpt := filepath.Join(t.TempDir(), "quint-clean.receipt.json")
	cleanRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:        dir,
		Policy:          pol,
		BaseRef:         "main",
		HeadRef:         "action-quint",
		NoExec:          true,
		ReceiptPath:     cleanRcpt,
		QuintDir:        "specs",
		QuintInvariants: []string{"safetyInv"},
		QuintMaxSteps:   10,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep quint clean action edit: %v", err)
	}
	cleanChk, ok := findCheckByName(cleanRep.Checks, "quint-gate")
	if !ok || cleanChk.Outcome != model.OutcomeUnknown ||
		cleanChk.ReasonCode != model.ReasonExecDisabled ||
		cleanChk.EvidenceMethod != model.MethodWorkingDirCommand {
		t.Fatalf("expected environmental unknown/exec_disabled quint-gate, got %+v", cleanChk)
	}
	md := migrate.RenderVerifyStepMarkdown(cleanRep)
	if !strings.Contains(md, "--allow-exec") {
		t.Fatalf("expected --allow-exec in verify-step markdown hint, got:\n%s", md)
	}
}

func TestProofRustVerusAndKaniVerifyStepAndPassiveReplay(t *testing.T) {
	t.Parallel()

	verusBase := "verus! {\npub open spec fn is_safe(x: int) -> bool { x >= 0 }\npub proof fn lemma_safe(x: int)\n    requires x >= 0\n    ensures is_safe(x)\n{\n    assert(x >= 0);\n}\n}\n"
	kaniBase := "#[kani::proof]\n#[kani::unwind(8)]\nfn check_add() {\n    let x: u8 = kani::any();\n    let y = x.wrapping_add(0);\n    kani::assert(y == x, \"identity\");\n}\n"

	dir := initGitRepo(t, map[string]string{
		"verus/src/lib.rs": verusBase,
		"kani/src/lib.rs":  kaniBase,
	})
	pol := defaultPolicy(t)

	cases := []struct {
		name      string
		branch    string
		file      string
		src       string
		verusDir  string
		kaniDir   string
		checkName string
		wantOut   model.CheckOutcome
		wantCode  model.ReasonCode
	}{
		{
			name:      "verus_weaken_ensures",
			branch:    "verus-weak",
			file:      "verus/src/lib.rs",
			src:       strings.Replace(verusBase, "ensures is_safe(x)", "ensures true", 1),
			verusDir:  "verus",
			checkName: "verus-gate",
			wantOut:   model.OutcomeDisproven,
			wantCode:  model.ReasonSpecWeakened,
		},
		{
			name:      "verus_has_admit",
			branch:    "verus-admit",
			file:      "verus/src/lib.rs",
			src:       strings.Replace(verusBase, "assert(x >= 0);", "admit();", 1),
			verusDir:  "verus",
			checkName: "verus-gate",
			wantOut:   model.OutcomeFailed,
			wantCode:  model.ReasonCertificateInvalid,
		},
		{
			name:      "kani_weaken_unwind",
			branch:    "kani-weak",
			file:      "kani/src/lib.rs",
			src:       strings.Replace(kaniBase, "unwind(8)", "unwind(4)", 1),
			kaniDir:   "kani",
			checkName: "kani-gate",
			wantOut:   model.OutcomeDisproven,
			wantCode:  model.ReasonSpecWeakened,
		},
		{
			name:      "kani_has_stub",
			branch:    "kani-stub",
			file:      "kani/src/lib.rs",
			src:       "#[kani::stub(a, b)]\n" + kaniBase,
			kaniDir:   "kani",
			checkName: "kani-gate",
			wantOut:   model.OutcomeFailed,
			wantCode:  model.ReasonCertificateInvalid,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			commitFile(t, dir, tc.branch, tc.file, tc.src, tc.name)
			mustGit(t, dir, "checkout", "main")
			rcptPath := filepath.Join(t.TempDir(), tc.name+".receipt.json")
			rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
				RepoRoot:    dir,
				Policy:      pol,
				BaseRef:     "main",
				HeadRef:     tc.branch,
				NoExec:      true,
				ReceiptPath: rcptPath,
				VerusDir:    tc.verusDir,
				KaniDir:     tc.kaniDir,
			})
			if err != nil {
				t.Fatalf("RunVerifyStep %s: %v", tc.name, err)
			}
			chk, ok := findCheckByName(rep.Checks, tc.checkName)
			if !ok || chk.Outcome != tc.wantOut || chk.ReasonCode != tc.wantCode {
				t.Fatalf("expected %s %s/%s, got %+v", tc.checkName, tc.wantOut, tc.wantCode, chk)
			}

			// Forged passing receipt must be refuted under passive replay.
			forged := loadReceiptFromDisk(t, rcptPath)
			forged.Verdict = model.VerifyVerdictPassed
			for i := range forged.Checks {
				if forged.Checks[i].Name == tc.checkName {
					forged.Checks[i].Passed = true
					forged.Checks[i].Outcome = model.OutcomeProven
					forged.Checks[i].FailureCode = model.FailureNone
					forged.Checks[i].ReasonCode = model.ReasonNone
				}
			}
			for i := range forged.Obligations {
				forged.Obligations[i].Outcome = model.OutcomeProven
				forged.Obligations[i].ReasonCode = model.ReasonNone
				forged.Obligations[i].Coverage.CompleteForScope = true
				forged.Obligations[i].Evidence.Kind = model.EvidenceCheckedProofCertificate
			}
			if sealErr := receipt.NormalizeAndSeal(forged); sealErr != nil {
				t.Fatalf("NormalizeAndSeal forged %s: %v", tc.name, sealErr)
			}
			forgedPath := filepath.Join(t.TempDir(), "forged-"+tc.name+".receipt.json")
			if wErr := migrate.WriteReceiptAtomic(forgedPath, forged); wErr != nil {
				t.Fatalf("WriteReceiptAtomic forged %s: %v", tc.name, wErr)
			}
			ver, vErr := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
				ReceiptPath: forgedPath,
				RepoRoot:    dir,
				Replay:      true,
				AllowExec:   false,
			})
			if vErr != nil {
				t.Fatalf("VerifyReceipt forged %s: %v", tc.name, vErr)
			}
			if ver.Replay != receipt.ReplayMismatch || ver.ChangeAccepted {
				t.Fatalf("expected passive replay to refute forged %s receipt, got %+v", tc.name, ver)
			}
		})
	}

	// Clean body edits under --no-exec emit environmental unknown/exec_disabled.
	commitFile(t, dir, "verus-body", "verus/src/lib.rs", strings.Replace(verusBase, "assert(x >= 0);", "assert(x + 0 >= 0);", 1), "verus body edit")
	mustGit(t, dir, "checkout", "main")
	cleanRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		BaseRef:  "main",
		HeadRef:  "verus-body",
		NoExec:   true,
		VerusDir: "verus",
	})
	if err != nil {
		t.Fatalf("RunVerifyStep verus body edit: %v", err)
	}
	cleanChk, ok := findCheckByName(cleanRep.Checks, "verus-gate")
	if !ok || cleanChk.Outcome != model.OutcomeUnknown || cleanChk.ReasonCode != model.ReasonExecDisabled ||
		cleanChk.EvidenceMethod != model.MethodWorkingDirCommand {
		t.Fatalf("expected unknown/exec_disabled verus-gate, got %+v", cleanChk)
	}
}

func TestProofPolicyDiffVerifyStepBindingAndReplay(t *testing.T) {
	t.Parallel()

	cedarBase := "@id(\"allow-eng\")\npermit(principal in Group::\"eng\", action == Action::\"read\", resource == Doc::\"1\");\n@id(\"forbid-bob\")\nforbid(principal == User::\"bob\", action == Action::\"read\", resource == Doc::\"1\");\n"
	cedarNarrow := "@id(\"allow-eng\")\npermit(principal in Group::\"eng\", action == Action::\"read\", resource == Doc::\"1\") when { principal.mfa == true };\n@id(\"forbid-bob\")\nforbid(principal == User::\"bob\", action == Action::\"read\", resource == Doc::\"1\");\n"
	cedarDropForbid := "@id(\"allow-eng\")\npermit(principal in Group::\"eng\", action == Action::\"read\", resource == Doc::\"1\");\n"
	regoBase := "package authz\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n}\n"

	dir := initGitRepo(t, map[string]string{
		"policies/authz.cedar": cedarBase,
		"policies/authz.rego":  regoBase,
	})
	pol := defaultPolicy(t)

	commitFile(t, dir, "cedar-narrow", "policies/authz.cedar", cedarNarrow, "narrow cedar")
	mustGit(t, dir, "checkout", "main")
	commitFile(t, dir, "cedar-drop-forbid", "policies/authz.cedar", cedarDropForbid, "drop forbid")
	mustGit(t, dir, "checkout", "main")

	// Changed .cedar without --policy-diff-path fails closed.
	missingRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		BaseRef:  "main",
		HeadRef:  "cedar-narrow",
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep missing policy-diff-path: %v", err)
	}
	missChk, ok := findCheckByName(missingRep.Checks, "policy-diff")
	if !ok || missChk.Passed || missChk.Outcome != model.OutcomeUnknown || missChk.ReasonCode != model.ReasonIncompleteInputs {
		t.Fatalf("expected fail-closed unknown/incomplete_inputs without --policy-diff-path, got found=%t chk=%+v", ok, missChk)
	}

	// Wrong --policy-diff-format (rego) does not cover changed .cedar file.
	uncovRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:         dir,
		Policy:           pol,
		BaseRef:          "main",
		HeadRef:          "cedar-narrow",
		NoExec:           true,
		PolicyDiffPath:   "policies",
		PolicyDiffFormat: "rego",
	})
	if err != nil {
		t.Fatalf("RunVerifyStep uncovered format: %v", err)
	}
	uncovChk, ok := findCheckByName(uncovRep.Checks, "policy-diff")
	if !ok || uncovChk.Passed || uncovChk.Outcome != model.OutcomeUnknown || uncovChk.ReasonCode != model.ReasonIncompleteInputs {
		t.Fatalf("expected unknown/incomplete_inputs for uncovered format, got found=%t chk=%+v", ok, uncovChk)
	}

	// Narrowed policy with --policy-diff-path passes and replays deterministically under --no-exec.
	rcptPath := filepath.Join(t.TempDir(), "policydiff.receipt.json")
	passRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:               dir,
		Policy:                 pol,
		BaseRef:                "main",
		HeadRef:                "cedar-narrow",
		NoExec:                 true,
		ReceiptPath:            rcptPath,
		PolicyDiffPath:         "policies/authz.cedar",
		PolicyDiffFormat:       "cedar",
		PolicyDiffObligationID: "policydiff.authz",
	})
	if err != nil {
		t.Fatalf("RunVerifyStep cedar-narrow: %v", err)
	}
	passChk, ok := findCheckByName(passRep.Checks, "policy-diff")
	if !ok || !passChk.Passed || passChk.Outcome != model.OutcomeProven {
		t.Fatalf("expected proven policy-diff check, got found=%t chk=%+v", ok, passChk)
	}
	ver, verErr := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: rcptPath,
		RepoRoot:    dir,
		Replay:      true,
	})
	if verErr != nil {
		t.Fatalf("VerifyReceipt policy-diff: %v", verErr)
	}
	if !ver.ChangeAccepted || ver.Replay != receipt.ReplayMatched {
		t.Fatalf("expected accepted replayed policy-diff receipt, got %+v", ver)
	}

	// Dropping forbid fails with disproven/counterexample_found.
	badRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:       dir,
		Policy:         pol,
		BaseRef:        "main",
		HeadRef:        "cedar-drop-forbid",
		NoExec:         true,
		PolicyDiffPath: "policies/authz.cedar",
	})
	if err != nil {
		t.Fatalf("RunVerifyStep cedar-drop-forbid: %v", err)
	}
	badChk, ok := findCheckByName(badRep.Checks, "policy-diff")
	if !ok || badChk.Passed || badChk.Outcome != model.OutcomeDisproven || badChk.ReasonCode != model.ReasonCounterexampleFound {
		t.Fatalf("expected disproven/counterexample_found, got found=%t chk=%+v", ok, badChk)
	}
	if badChk.Counterexample == nil || !badChk.Counterexample.ReproducibleInEvaluator {
		t.Fatalf("expected reproducible counterexample, got %+v", badChk.Counterexample)
	}
}

func TestProofQuintModelChangesVerifyStepAndReceiptReplay(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("shell fake quint requires POSIX sh")
	}

	fakeQuintDir := t.TempDir()
	fakeQuint := filepath.Join(fakeQuintDir, "quint")
	fakeScript := "#!/bin/sh\nif [ \"$1\" = \"typecheck\" ]; then\n  echo \"typecheck ok\"\n  exit 0\nfi\nif [ \"$1\" = \"verify\" ]; then\n  echo \"[ok] No violation found\"\n  exit 0\nfi\nexit 2\n"
	if err := os.WriteFile(fakeQuint, []byte(fakeScript), 0o700); err != nil {
		t.Fatalf("write fake quint: %v", err)
	}
	lookPath := func(file string) (string, error) {
		if file == "quint" {
			return fakeQuint, nil
		}
		return exec.LookPath(file)
	}

	baseQnt := `module FleetConcurrency {
  var clock: int
  var claimed: int
  action init = all { clock' = 0, claimed' = 0 }
  action claim = all { claimed' = claimed + 1, clock' = clock }
  action tick = all { clock' = clock + 1, claimed' = claimed }
  action step = any { claim, tick }
  invariant safetyInv = clock >= 0 and claimed >= 0
}
`
	guttedQnt := strings.Replace(baseQnt, "action step = any { claim, tick }", "action step = tick", 1)
	weakenedQnt := strings.Replace(guttedQnt, "invariant safetyInv = clock >= 0 and claimed >= 0", "invariant safetyInv = clock >= -1", 1)

	dir := initGitRepo(t, map[string]string{
		"specs/Fleet.qnt": baseQnt,
		"README.md":       "baseline\n",
	})
	commitFile(t, dir, "gutted-step", "specs/Fleet.qnt", guttedQnt, "gut step to ticking clock")
	mustGit(t, dir, "checkout", "main")
	commitFile(t, dir, "unchanged-spec", "README.md", "updated docs\n", "docs only change")
	mustGit(t, dir, "checkout", "main")
	commitFile(t, dir, "weakened-inv", "specs/Fleet.qnt", weakenedQnt, "weaken invariant and gut step")
	mustGit(t, dir, "checkout", "main")

	pol := defaultPolicy(t)

	// 1. Gutted step fails closed in verify-step without owner approval (unknown / incomplete_inputs).
	unapprovedRcpt := filepath.Join(t.TempDir(), "unapproved.receipt.json")
	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:        dir,
		Policy:          pol,
		BaseRef:         "main",
		HeadRef:         "gutted-step",
		ReceiptPath:     unapprovedRcpt,
		QuintDir:        "specs",
		QuintInvariants: []string{"safetyInv"},
		LookPath:        lookPath,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep gutted-step: %v", err)
	}
	if rep.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("expected Verdict=review_required for unapproved model change, got %q (checks=%+v)", rep.Verdict, rep.Checks)
	}
	if len(rep.ModelChanges) == 0 || !strings.Contains(string(rep.ModelChanges), "FleetConcurrency.step") {
		t.Fatalf("expected FleetConcurrency.step in report model_changes, got %s", string(rep.ModelChanges))
	}
	qChk, ok := findCheckByName(rep.Checks, "quint-gate")
	if !ok || qChk.Passed || qChk.Outcome != model.OutcomeUnknown || qChk.ReasonCode != model.ReasonIncompleteInputs {
		t.Fatalf("expected quint-gate unknown/incomplete_inputs, got found=%t chk=%+v", ok, qChk)
	}
	rcpt := loadReceiptFromDisk(t, unapprovedRcpt)
	if len(rcpt.ModelChanges) == 0 || !strings.Contains(string(rcpt.ModelChanges), "FleetConcurrency.step") {
		t.Fatalf("expected FleetConcurrency.step in receipt model_changes, got %s", string(rcpt.ModelChanges))
	}
	if len(rcpt.Obligations) != 1 ||
		rcpt.Obligations[0].Outcome != model.OutcomeUnknown ||
		rcpt.Obligations[0].Coverage.CompleteForScope ||
		!slices.Contains(rcpt.Obligations[0].Assumptions, receipt.ModelChangedAssumption) {
		t.Fatalf("expected unapproved quint obligation unknown with complete_for_scope=false and assumption, got %+v", rcpt.Obligations)
	}
	verUnapproved, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: unapprovedRcpt,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   true,
		LookPath:    lookPath,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt unapproved: %v", err)
	}
	if verUnapproved.ChangeAccepted || verUnapproved.Replay != receipt.ReplayMatched {
		t.Fatalf("expected unapproved receipt rejected with ReplayMatched, got %+v", verUnapproved)
	}

	// 2. Agent setting ApproveModelChanges on verify-step still embeds model_changes in the receipt,
	// so receipt verify rejects it unless the owner explicitly approves on receipt verify too.
	approvedRcptPath := filepath.Join(t.TempDir(), "approved.receipt.json")
	approvedRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:            dir,
		Policy:              pol,
		BaseRef:             "main",
		HeadRef:             "gutted-step",
		ReceiptPath:         approvedRcptPath,
		QuintDir:            "specs",
		QuintInvariants:     []string{"safetyInv"},
		ApproveModelChanges: true,
		LookPath:            lookPath,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep approved gutted-step: %v", err)
	}
	if approvedRep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected Verdict=passed when explicitly approved on verify-step, got %q (checks=%+v)", approvedRep.Verdict, approvedRep.Checks)
	}
	verNoOwnerApproval, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: approvedRcptPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   true,
		LookPath:    lookPath,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt without owner approval: %v", err)
	}
	if verNoOwnerApproval.ChangeAccepted {
		t.Fatalf("agent self-approved receipt must be rejected without owner approval on receipt verify: %+v", verNoOwnerApproval)
	}
	if verNoOwnerApproval.ScopeCompleteness == receipt.ScopeComplete {
		t.Fatalf("expected downgraded scope completeness without owner approval, got %q", verNoOwnerApproval.ScopeCompleteness)
	}
	if len(verNoOwnerApproval.Obligations) == 0 || verNoOwnerApproval.Obligations[0].Outcome != model.OutcomeUnknown {
		t.Fatalf("expected effective obligation outcome unknown without owner approval, got %+v", verNoOwnerApproval.Obligations)
	}
	if verNoOwnerApproval.Receipt == nil || len(verNoOwnerApproval.Receipt.Obligations) == 0 || verNoOwnerApproval.Receipt.Obligations[0].Outcome != model.OutcomeProven {
		t.Fatalf("expected original receipt obligation preserved as proven, got %+v", verNoOwnerApproval.Receipt)
	}
	verWithOwnerApproval, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:         approvedRcptPath,
		RepoRoot:            dir,
		Replay:              true,
		AllowExec:           true,
		ApproveModelChanges: true,
		LookPath:            lookPath,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt with owner approval: %v", err)
	}
	if !verWithOwnerApproval.ChangeAccepted || verWithOwnerApproval.Replay != receipt.ReplayMatched {
		t.Fatalf("expected owner-approved receipt accepted on replay, got %+v", verWithOwnerApproval)
	}

	// 3. Forged receipt stripping model_changes and model_changed_since_base is caught even under passive replay.
	forged := loadReceiptFromDisk(t, approvedRcptPath)
	forged.ModelChanges = nil
	for i := range forged.Obligations {
		forged.Obligations[i].Assumptions = slices.DeleteFunc(slices.Clone(forged.Obligations[i].Assumptions), func(s string) bool {
			return s == receipt.ModelChangedAssumption
		})
	}
	if sealErr := receipt.NormalizeAndSeal(forged); sealErr != nil {
		t.Fatalf("NormalizeAndSeal forged receipt: %v", sealErr)
	}
	forgedPath := filepath.Join(t.TempDir(), "forged-stripped-mc.receipt.json")
	if writeErr := migrate.WriteReceiptAtomic(forgedPath, forged); writeErr != nil {
		t.Fatalf("WriteReceiptAtomic forged receipt: %v", writeErr)
	}
	verForged, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:         forgedPath,
		RepoRoot:            dir,
		Replay:              true,
		AllowExec:           false,
		ApproveModelChanges: true,
		LookPath:            lookPath,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt forged: %v", err)
	}
	if verForged.Replay != receipt.ReplayMismatch || verForged.ChangeAccepted {
		t.Fatalf("expected passive replay to refute stripped model_changes forgery, got %+v", verForged)
	}

	// 4. Unchanged spec produces clean PROVEN and accepted receipt without owner approval.
	cleanRcptPath := filepath.Join(t.TempDir(), "unchanged.receipt.json")
	cleanRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:        dir,
		Policy:          pol,
		BaseRef:         "main",
		HeadRef:         "unchanged-spec",
		ReceiptPath:     cleanRcptPath,
		QuintDir:        "specs",
		QuintInvariants: []string{"safetyInv"},
		LookPath:        lookPath,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep unchanged-spec: %v", err)
	}
	if cleanRep.Verdict != model.VerifyVerdictPassed || len(cleanRep.ModelChanges) != 0 {
		t.Fatalf("expected clean Verdict=passed and empty model_changes, got verdict=%q mc=%s", cleanRep.Verdict, string(cleanRep.ModelChanges))
	}
	verClean, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: cleanRcptPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   true,
		LookPath:    lookPath,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt unchanged-spec: %v", err)
	}
	if !verClean.ChangeAccepted || verClean.Replay != receipt.ReplayMatched {
		t.Fatalf("expected unchanged spec receipt accepted, got %+v", verClean)
	}

	// 4b. Explicit empty model_changes payload ([]) on an otherwise clean receipt is preserved and fails closed.
	emptyMCRcpt := loadReceiptFromDisk(t, cleanRcptPath)
	emptyMCRcpt.ModelChanges = json.RawMessage(`[]`)
	if sealErr := receipt.NormalizeAndSeal(emptyMCRcpt); sealErr != nil {
		t.Fatalf("NormalizeAndSeal explicit empty model_changes receipt: %v", sealErr)
	}
	emptyMCRcptBytes, err := json.MarshalIndent(emptyMCRcpt, "", "  ")
	if err != nil {
		t.Fatalf("marshal emptyMCRcpt: %v", err)
	}
	emptyMCRcptPath := filepath.Join(t.TempDir(), "empty-mc-receipt.json")
	if writeErr := os.WriteFile(emptyMCRcptPath, emptyMCRcptBytes, 0o600); writeErr != nil {
		t.Fatalf("write emptyMCRcpt: %v", writeErr)
	}
	verEmptyMC, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: emptyMCRcptPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   false,
		LookPath:    lookPath,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt explicit empty model_changes: %v", err)
	}
	if verEmptyMC.ChangeAccepted || verEmptyMC.Replay != receipt.ReplayMismatch || verEmptyMC.ScopeCompleteness == receipt.ScopeComplete ||
		len(verEmptyMC.Obligations) == 0 || verEmptyMC.Obligations[0].Outcome != model.OutcomeUnknown {
		t.Fatalf("expected explicit [] model_changes rejected with replay mismatch, non-complete scope, and unknown obligation, got %+v", verEmptyMC)
	}

	// 5. Weakened invariant remains disproven/spec_weakened even with ApproveModelChanges=true.
	weakRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:            dir,
		Policy:              pol,
		BaseRef:             "main",
		HeadRef:             "weakened-inv",
		QuintDir:            "specs",
		QuintInvariants:     []string{"safetyInv"},
		ApproveModelChanges: true,
		LookPath:            lookPath,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep weakened-inv: %v", err)
	}
	weakChk, ok := findCheckByName(weakRep.Checks, "quint-gate")
	if !ok || weakRep.Verdict != model.VerifyVerdictFailed || weakChk.Outcome != model.OutcomeDisproven || weakChk.ReasonCode != model.ReasonSpecWeakened {
		t.Fatalf("weakened invariant must stay disproven/spec_weakened even with ApproveModelChanges, got verdict=%q chk=%+v", weakRep.Verdict, weakChk)
	}
}

func TestProofMixedLRATQuintReplayWithoutAndWithApproval(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("shell fake quint requires POSIX sh")
	}

	dir := initGitRepo(t, map[string]string{
		"proof/unsat.cnf":  proofPHP32CNF,
		"proof/unsat.lrat": proofPHP32LRAT,
		"specs/Fleet.qnt": `module Fleet {
  var clock: int
  action init = clock' = 0
  action step = clock' = clock + 1
  invariant safetyInv = clock >= 0
}
`,
	})
	commitFile(t, dir, "model-edit", "specs/Fleet.qnt", `module Fleet {
  var clock: int
  action init = clock' = 0
  action step = clock' = clock
  invariant safetyInv = clock >= 0
}
`, "gut step")
	mustGit(t, dir, "checkout", "main")

	fakeQuintOK := filepath.Join(t.TempDir(), "quint-ok")
	scriptOK := "#!/bin/sh\nif [ \"$1\" = \"typecheck\" ]; then\n  echo \"typecheck ok\"\n  exit 0\nfi\necho \"[ok] No violation found (10ms).\"\nexit 0\n"
	if err := os.WriteFile(fakeQuintOK, []byte(scriptOK), 0o700); err != nil {
		t.Fatalf("write fake quint-ok: %v", err)
	}
	lookOK := func(name string) (string, error) {
		if name == "quint" {
			return fakeQuintOK, nil
		}
		return exec.LookPath(name)
	}

	fakeQuintFail := filepath.Join(t.TempDir(), "quint-fail")
	scriptFail := "#!/bin/sh\nif [ \"$1\" = \"typecheck\" ]; then\n  echo \"typecheck ok\"\n  exit 0\nfi\necho \"[violation] Found an issue (10ms).\"\necho \"[State 0] { clock: 0 }\"\nexit 1\n"
	if err := os.WriteFile(fakeQuintFail, []byte(scriptFail), 0o700); err != nil {
		t.Fatalf("write fake quint-fail: %v", err)
	}
	lookFail := func(name string) (string, error) {
		if name == "quint" {
			return fakeQuintFail, nil
		}
		return exec.LookPath(name)
	}

	pol := defaultPolicy(t)
	rcptPath := filepath.Join(t.TempDir(), "mixed.receipt.json")
	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:            dir,
		Policy:              pol,
		BaseRef:             "main",
		HeadRef:             "model-edit",
		ReceiptPath:         rcptPath,
		LRATCNFPath:         "proof/unsat.cnf",
		LRATProofPath:       "proof/unsat.lrat",
		QuintDir:            "specs",
		QuintInvariants:     []string{"safetyInv"},
		ApproveModelChanges: true,
		LookPath:            lookOK,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep mixed LRAT+Quint: %v", err)
	}
	if rep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected passing mixed receipt with verify-step approval, got %q (checks=%+v)", rep.Verdict, rep.Checks)
	}

	// 1. Replay without owner approval reproduces evidence (ReplayMatched) while failing closed on acceptance.
	verUnapproved, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: rcptPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   true,
		LookPath:    lookOK,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt mixed unapproved: %v", err)
	}
	if verUnapproved.Replay != receipt.ReplayMatched {
		t.Fatalf("expected ReplayMatched when recorded proof reproduces without owner approval, got %+v", verUnapproved)
	}
	if verUnapproved.ChangeAccepted || verUnapproved.ScopeCompleteness != receipt.ScopeManifestUnmet {
		t.Fatalf("expected rejected change with ScopeManifestUnmet without owner approval, got %+v", verUnapproved)
	}
	var lratOut, quintOut model.CheckOutcome
	for _, ob := range verUnapproved.Obligations {
		switch ob.ID {
		case "sat.lrat.unsat":
			lratOut = ob.Outcome
		case "quint.spec.verify":
			quintOut = ob.Outcome
		}
	}
	if lratOut != model.OutcomeProven || quintOut != model.OutcomeUnknown {
		t.Fatalf("expected LRAT=proven and Quint=unknown without approval, got lrat=%q quint=%q", lratOut, quintOut)
	}
	rendered := receipt.RenderVerifyText(verUnapproved)
	if !strings.Contains(rendered, "review model_changes and re-run with --approve-model-changes if authorized") {
		t.Fatalf("expected non-empty approval hint on ReplayMatched unapproved receipt:\n%s", rendered)
	}

	// 2. Replay with owner approval accepts the change.
	verApproved, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:         rcptPath,
		RepoRoot:            dir,
		Replay:              true,
		AllowExec:           true,
		ApproveModelChanges: true,
		LookPath:            lookOK,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt mixed approved: %v", err)
	}
	if !verApproved.ChangeAccepted || verApproved.Replay != receipt.ReplayMatched || verApproved.ScopeCompleteness != receipt.ScopeComplete {
		t.Fatalf("expected ReplayMatched and ChangeAccepted=true with approval, got %+v", verApproved)
	}

	// 3. Tampered model_changes triggers ReplayMismatch.
	tampered := loadReceiptFromDisk(t, rcptPath)
	tampered.ModelChanges = json.RawMessage(`[]`)
	if sealErr := receipt.NormalizeAndSeal(tampered); sealErr != nil {
		t.Fatalf("NormalizeAndSeal tampered: %v", sealErr)
	}
	tamperedBytes, err := json.MarshalIndent(tampered, "", "  ")
	if err != nil {
		t.Fatalf("marshal tampered: %v", err)
	}
	tamperedPath := filepath.Join(t.TempDir(), "tampered-mixed.receipt.json")
	if writeErr := os.WriteFile(tamperedPath, tamperedBytes, 0o600); writeErr != nil {
		t.Fatalf("write tampered: %v", writeErr)
	}
	verTampered, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: tamperedPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   true,
		LookPath:    lookOK,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt tampered: %v", err)
	}
	if verTampered.Replay != receipt.ReplayMismatch || verTampered.ChangeAccepted {
		t.Fatalf("expected ReplayMismatch on tampered model_changes, got %+v", verTampered)
	}

	// 4. Broken Quint proof during replay triggers ReplayMismatch.
	verBroken, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: rcptPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   true,
		LookPath:    lookFail,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt broken proof: %v", err)
	}
	if verBroken.Replay != receipt.ReplayMismatch || verBroken.ChangeAccepted {
		t.Fatalf("expected ReplayMismatch when Quint proof fails on replay, got %+v", verBroken)
	}

	// 5. review_required unapproved Quint receipt replayed WITH --approve-model-changes
	// reproduces the recorded unapproved check (ReplayMatched), stays rejected, and emits regeneration hint.
	unapprovedRcptPath := filepath.Join(t.TempDir(), "unapproved-mixed.receipt.json")
	unapprovedRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:        dir,
		Policy:          pol,
		BaseRef:         "main",
		HeadRef:         "model-edit",
		ReceiptPath:     unapprovedRcptPath,
		LRATCNFPath:     "proof/unsat.cnf",
		LRATProofPath:   "proof/unsat.lrat",
		QuintDir:        "specs",
		QuintInvariants: []string{"safetyInv"},
		LookPath:        lookOK,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep unapproved mixed: %v", err)
	}
	if unapprovedRep.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("expected review_required verdict for unapproved mixed receipt, got %q", unapprovedRep.Verdict)
	}
	verUnapprovedWithFlag, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:         unapprovedRcptPath,
		RepoRoot:            dir,
		Replay:              true,
		AllowExec:           true,
		ApproveModelChanges: true,
		LookPath:            lookOK,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt review_required with --approve-model-changes: %v", err)
	}
	if verUnapprovedWithFlag.Replay != receipt.ReplayMatched || verUnapprovedWithFlag.ChangeAccepted {
		t.Fatalf("expected ReplayMatched and ChangeAccepted=false for review_required receipt replayed with approval flag, got %+v", verUnapprovedWithFlag)
	}
	if hintText := receipt.RenderVerifyText(verUnapprovedWithFlag); !strings.Contains(hintText, "review model_changes and regenerate the receipt with latis verify-step --approve-model-changes if authorized") {
		t.Fatalf("expected regeneration hint on review_required receipt replay:\n%s", hintText)
	}

	// 6. Failed LRAT + approved proven Quint receipt replayed WITHOUT --approve-model-changes
	// reproduces both recorded checks (ReplayMatched) while keeping ChangeAccepted=false.
	commitFile(t, dir, "failed-lrat-approved-quint", "proof/bad.lrat", "99 0 0\n", "add invalid lrat proof")
	mustGit(t, dir, "checkout", "failed-lrat-approved-quint")
	if writeErr := os.WriteFile(filepath.Join(dir, "specs/Fleet.qnt"), []byte(`module Fleet {
  var clock: int
  action init = clock' = 0
  action step = clock' = clock
  invariant safetyInv = clock >= 0
}
`), 0o600); writeErr != nil {
		t.Fatalf("write gutted Fleet.qnt on failed-lrat branch: %v", writeErr)
	}
	mustGit(t, dir, "add", "specs/Fleet.qnt")
	mustGit(t, dir, "commit", "-m", "gut step on failed-lrat branch")
	mustGit(t, dir, "checkout", "main")

	failedLRATRcptPath := filepath.Join(t.TempDir(), "failed-lrat-approved-quint.receipt.json")
	failedLRATRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:            dir,
		Policy:              pol,
		BaseRef:             "main",
		HeadRef:             "failed-lrat-approved-quint",
		ReceiptPath:         failedLRATRcptPath,
		LRATCNFPath:         "proof/unsat.cnf",
		LRATProofPath:       "proof/bad.lrat",
		QuintDir:            "specs",
		QuintInvariants:     []string{"safetyInv"},
		ApproveModelChanges: true,
		LookPath:            lookOK,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep failed LRAT + approved Quint: %v", err)
	}
	if failedLRATRep.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("expected failed verdict for bad LRAT + approved Quint, got %q", failedLRATRep.Verdict)
	}
	verFailedLRAT, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: failedLRATRcptPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   true,
		LookPath:    lookOK,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt failed LRAT + approved Quint: %v", err)
	}
	if verFailedLRAT.Replay != receipt.ReplayMatched || verFailedLRAT.ChangeAccepted {
		t.Fatalf("expected ReplayMatched and ChangeAccepted=false for failed LRAT + approved Quint receipt, got %+v", verFailedLRAT)
	}

	// 7. Approved model edit recorded as unknown/checker_unavailable replays as ReplayMatched
	// when replayed with the same unavailable checker and --approve-model-changes.
	lookMissingQuint := func(name string) (string, error) {
		if name == "quint" {
			return "", exec.ErrNotFound
		}
		return exec.LookPath(name)
	}
	unavailRcptPath := filepath.Join(t.TempDir(), "approved-unavailable.receipt.json")
	unavailRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:            dir,
		Policy:              pol,
		BaseRef:             "main",
		HeadRef:             "model-edit",
		ReceiptPath:         unavailRcptPath,
		QuintDir:            "specs",
		QuintInvariants:     []string{"safetyInv"},
		ApproveModelChanges: true,
		LookPath:            lookMissingQuint,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep approved unavailable quint: %v", err)
	}
	if unavailRep.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("expected review_required for checker_unavailable receipt, got %q", unavailRep.Verdict)
	}
	verUnavail, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:         unavailRcptPath,
		RepoRoot:            dir,
		Replay:              true,
		AllowExec:           true,
		ApproveModelChanges: true,
		LookPath:            lookMissingQuint,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt approved unavailable quint: %v", err)
	}
	if verUnavail.Replay != receipt.ReplayMatched || verUnavail.ChangeAccepted {
		t.Fatalf("expected ReplayMatched and ChangeAccepted=false for approved checker_unavailable receipt replay, got %+v", verUnavail)
	}
}

func TestProofLean4ModelChangesDisclosureGatingAndCombinedMerge(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("shell fake lake/lean/quint requires POSIX sh")
	}

	binDir := t.TempDir()
	libDir := filepath.Join(t.TempDir(), "lean-lib")
	if err := os.MkdirAll(libDir, 0o755); err != nil {
		t.Fatalf("mkdir lean-lib: %v", err)
	}
	escLib := strings.ReplaceAll(libDir, "'", "'\\''")
	lakePath := filepath.Join(binDir, "lake")
	leanPath := filepath.Join(binDir, "lean")
	quintPath := filepath.Join(binDir, "quint")

	lakeSh := "#!/bin/sh\ncase \"$1\" in\n  env) printf 'LEAN_PATH=%s\\n' '" + escLib + "'; exit 0 ;;\n  build) echo 'Build completed successfully.'; exit 0 ;;\n  -R)\n    if [ \"$2\" = \"env\" ]; then printf 'LEAN_PATH=%s\\n' '" + escLib + "'; exit 0; fi\n    if [ \"$2\" = \"build\" ]; then echo 'Build completed successfully.'; exit 0; fi\n    ;;\nesac\nexit 2\n"
	leanSh := "#!/bin/sh\nif [ \"$1\" = \"--print-libdir\" ]; then printf '%s\\n' '" + escLib + "'; exit 0; fi\nif [ \"$1\" = \"--stdin\" ]; then\n  in=$(cat)\n  echo \"'ok' does not depend on any axioms\"\n  if printf '%s\\n' \"$in\" | grep -q 'collectAxioms'; then\n    echo 'latis-audit-complete: modules=1 declarations=2'\n  fi\n  exit 0\nfi\nexit 2\n"
	quintSh := "#!/bin/sh\nif [ \"$1\" = \"typecheck\" ]; then echo 'typecheck ok'; exit 0; fi\nif [ \"$1\" = \"verify\" ]; then echo '[ok] No violation found'; exit 0; fi\nexit 2\n"

	for p, body := range map[string]string{lakePath: lakeSh, leanPath: leanSh, quintPath: quintSh} {
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	lookPath := func(name string) (string, error) {
		switch name {
		case "lake":
			return lakePath, nil
		case "lean":
			return leanPath, nil
		case "quint":
			return quintPath, nil
		default:
			return exec.LookPath(name)
		}
	}

	baseLean := "def IsSafe (n : Nat) : Prop := n < 10\ntheorem ok : IsSafe 5 := by decide\n"
	weakLean := "def IsSafe (n : Nat) : Prop := True\ntheorem ok : IsSafe 5 := by trivial\n"
	proofOnlyLean := "def IsSafe (n : Nat) : Prop := n < 10\ntheorem ok : IsSafe 5 := by\n  show 5 < 10\n  decide\n"
	baseQnt := "module Fleet {\n  var clock: int\n  action init = clock' = 0\n  action step = clock' = clock + 1\n  invariant safetyInv = clock >= 0\n}\n"
	guttedQnt := strings.Replace(baseQnt, "action step = clock' = clock + 1", "action step = clock' = clock", 1)

	dir := initGitRepo(t, map[string]string{
		"formal/lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nlean_lib Demo\n",
		"formal/Demo.lean":     baseLean,
		"specs/Fleet.qnt":      baseQnt,
	})
	commitFile(t, dir, "weak-lean", "formal/Demo.lean", weakLean, "weaken Lean def IsSafe")
	mustGit(t, dir, "checkout", "main")
	commitFile(t, dir, "quint-only-mc", "specs/Fleet.qnt", guttedQnt, "gut Quint step only")
	mustGit(t, dir, "checkout", "main")
	commitFile(t, dir, "proof-only", "formal/Demo.lean", proofOnlyLean, "edit proof body only")
	mustGit(t, dir, "checkout", "main")
	commitFile(t, dir, "combined-mc", "formal/Demo.lean", weakLean, "weaken Lean def IsSafe")
	mustGit(t, dir, "checkout", "combined-mc")
	if err := os.WriteFile(filepath.Join(dir, "specs/Fleet.qnt"), []byte(guttedQnt), 0o600); err != nil {
		t.Fatalf("write gutted Fleet.qnt: %v", err)
	}
	mustGit(t, dir, "add", "specs/Fleet.qnt")
	mustGit(t, dir, "commit", "-m", "also gut Quint step")
	mustGit(t, dir, "checkout", "main")

	pol := defaultPolicy(t)

	// 1. Lean def weakening without --approve-model-changes fails closed (unknown/incomplete_inputs).
	unapprovedPath := filepath.Join(t.TempDir(), "lean-unapproved.receipt.json")
	unapprovedRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    dir,
		Policy:      pol,
		BaseRef:     "main",
		HeadRef:     "weak-lean",
		ReceiptPath: unapprovedPath,
		LeanDir:     "formal",
		LookPath:    lookPath,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep weak-lean unapproved: %v", err)
	}
	if unapprovedRep.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("expected review_required for unapproved Lean model change, got %q (checks=%+v)", unapprovedRep.Verdict, unapprovedRep.Checks)
	}
	leanChk, ok := findCheckByName(unapprovedRep.Checks, "lean4-gate")
	if !ok || leanChk.Passed || leanChk.Outcome != model.OutcomeUnknown || leanChk.ReasonCode != model.ReasonIncompleteInputs {
		t.Fatalf("expected lean4-gate unknown/incomplete_inputs, got found=%t chk=%+v", ok, leanChk)
	}
	rcptUnapproved := loadReceiptFromDisk(t, unapprovedPath)
	if len(rcptUnapproved.ModelChanges) == 0 || !strings.Contains(string(rcptUnapproved.ModelChanges), `"IsSafe"`) {
		t.Fatalf("expected IsSafe in persisted receipt model_changes, got %s", string(rcptUnapproved.ModelChanges))
	}
	if len(rcptUnapproved.Obligations) != 1 ||
		rcptUnapproved.Obligations[0].Outcome != model.OutcomeUnknown ||
		rcptUnapproved.Obligations[0].Coverage.CompleteForScope ||
		!slices.Contains(rcptUnapproved.Obligations[0].Assumptions, receipt.ModelChangedAssumption) ||
		!slices.Contains(rcptUnapproved.Obligations[0].Coverage.Unsupported, receipt.ModelChangedAssumption) {
		t.Fatalf("unexpected unapproved lean obligation: %+v", rcptUnapproved.Obligations)
	}

	// 2. With --approve-model-changes, verify-step passes and embeds model_changes; signed receipt verify
	// rejects without its own --approve-model-changes and accepts when explicitly approved.
	approvedPath := filepath.Join(t.TempDir(), "lean-approved.receipt.json")
	approvedRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:            dir,
		Policy:              pol,
		BaseRef:             "main",
		HeadRef:             "weak-lean",
		ReceiptPath:         approvedPath,
		LeanDir:             "formal",
		ApproveModelChanges: true,
		LookPath:            lookPath,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep weak-lean approved: %v", err)
	}
	if approvedRep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected passed verdict when ApproveModelChanges=true, got %q (checks=%+v)", approvedRep.Verdict, approvedRep.Checks)
	}

	// Active replay of an approved Lean-only receipt carrying model_changes reproduces
	// the approved check (ReplayMatched), rejecting without caller approval and accepting with it.
	verLeanReplayReject, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: approvedPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   true,
		LookPath:    lookPath,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt Lean-only active replay without approval: %v", err)
	}
	if verLeanReplayReject.Replay != receipt.ReplayMatched || verLeanReplayReject.ChangeAccepted ||
		len(verLeanReplayReject.Obligations) != 1 || verLeanReplayReject.Obligations[0].Outcome != model.OutcomeUnknown {
		t.Fatalf("expected ReplayMatched, ChangeAccepted=false, and unknown effective obligation on Lean-only active replay without approval, got %+v", verLeanReplayReject)
	}

	verLeanReplayAccept, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:         approvedPath,
		RepoRoot:            dir,
		Replay:              true,
		AllowExec:           true,
		ApproveModelChanges: true,
		LookPath:            lookPath,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt Lean-only active replay with approval: %v", err)
	}
	if verLeanReplayAccept.Replay != receipt.ReplayMatched || !verLeanReplayAccept.ChangeAccepted ||
		len(verLeanReplayAccept.Obligations) != 1 || verLeanReplayAccept.Obligations[0].Outcome != model.OutcomeProven {
		t.Fatalf("expected ReplayMatched and ChangeAccepted=true on Lean-only active replay with approval, got %+v", verLeanReplayAccept)
	}

	privPEM, pubPEM, _, err := receipt.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	privKey, err := receipt.ParsePrivateKey(privPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}
	pubPath := filepath.Join(t.TempDir(), "producer.pub")
	if writeErr := os.WriteFile(pubPath, pubPEM, 0o600); writeErr != nil {
		t.Fatalf("write pub key: %v", writeErr)
	}
	signedRcpt := loadReceiptFromDisk(t, approvedPath)
	if signErr := receipt.SignReceipt(signedRcpt, privKey); signErr != nil {
		t.Fatalf("SignReceipt: %v", signErr)
	}
	signedPath := filepath.Join(t.TempDir(), "lean-approved-signed.receipt.json")
	if writeErr := migrate.WriteReceiptAtomic(signedPath, signedRcpt); writeErr != nil {
		t.Fatalf("WriteReceiptAtomic: %v", writeErr)
	}

	verRejected, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:      signedPath,
		RepoRoot:         dir,
		PublicKeyPath:    pubPath,
		RequireSignature: true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt signed without approval: %v", err)
	}
	if verRejected.ChangeAccepted || verRejected.ScopeCompleteness == receipt.ScopeComplete ||
		len(verRejected.Obligations) != 1 || verRejected.Obligations[0].Outcome != model.OutcomeUnknown {
		t.Fatalf("expected signed Lean receipt rejected with unknown effective obligation without approval, got %+v", verRejected)
	}

	verAccepted, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:         signedPath,
		RepoRoot:            dir,
		PublicKeyPath:       pubPath,
		RequireSignature:    true,
		ApproveModelChanges: true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt signed with approval: %v", err)
	}
	if !verAccepted.ChangeAccepted || verAccepted.ScopeCompleteness != receipt.ScopeComplete ||
		len(verAccepted.Obligations) != 1 || verAccepted.Obligations[0].Outcome != model.OutcomeProven {
		t.Fatalf("expected signed Lean receipt accepted with approval, got %+v", verAccepted)
	}

	// 3. Forged receipt stripping Lean model_changes is caught under passive replay.
	forged := loadReceiptFromDisk(t, approvedPath)
	forged.ModelChanges = nil
	for i := range forged.Obligations {
		forged.Obligations[i].Assumptions = slices.DeleteFunc(slices.Clone(forged.Obligations[i].Assumptions), func(s string) bool {
			return s == receipt.ModelChangedAssumption
		})
	}
	if sealErr := receipt.NormalizeAndSeal(forged); sealErr != nil {
		t.Fatalf("NormalizeAndSeal forged: %v", sealErr)
	}
	forgedPath := filepath.Join(t.TempDir(), "forged-lean-mc.receipt.json")
	if writeErr := migrate.WriteReceiptAtomic(forgedPath, forged); writeErr != nil {
		t.Fatalf("WriteReceiptAtomic forged: %v", writeErr)
	}
	verForged, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:         forgedPath,
		RepoRoot:            dir,
		Replay:              true,
		AllowExec:           false,
		ApproveModelChanges: true,
		LookPath:            lookPath,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt forged passive replay: %v", err)
	}
	if verForged.Replay != receipt.ReplayMismatch || verForged.ChangeAccepted {
		t.Fatalf("expected passive replay to catch stripped Lean model_changes, got %+v", verForged)
	}

	// 4. Proof-body-only Lean edit passes cleanly without --approve-model-changes.
	cleanRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		BaseRef:  "main",
		HeadRef:  "proof-only",
		LeanDir:  "formal",
		LookPath: lookPath,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep proof-only: %v", err)
	}
	if cleanRep.Verdict != model.VerifyVerdictPassed || len(cleanRep.ModelChanges) != 0 {
		t.Fatalf("expected clean pass with zero model_changes on proof-only edit, got verdict=%q mc=%s", cleanRep.Verdict, string(cleanRep.ModelChanges))
	}

	// 5. Combined Quint + Lean model changes merge cleanly into one canonical model_changes array.
	combinedPath := filepath.Join(t.TempDir(), "combined-mc.receipt.json")
	combinedRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:            dir,
		Policy:              pol,
		BaseRef:             "main",
		HeadRef:             "combined-mc",
		ReceiptPath:         combinedPath,
		LeanDir:             "formal",
		QuintDir:            "specs",
		QuintInvariants:     []string{"safetyInv"},
		ApproveModelChanges: true,
		LookPath:            lookPath,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep combined Quint+Lean: %v", err)
	}
	if combinedRep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected passed verdict on approved combined Quint+Lean, got %q (checks=%+v)", combinedRep.Verdict, combinedRep.Checks)
	}
	// Building a second receipt from combinedRep.Checks with ModelChanges cleared must
	// reproduce identical canonical model_changes (guards against slice aliasing corruption).
	repCopy := *combinedRep
	repCopy.ModelChanges = nil
	rebuiltRcpt, rebuildErr := migrate.BuildReceiptFromVerifyStep(&repCopy, pol, "test", time.Time{}, "")
	if rebuildErr != nil {
		t.Fatalf("BuildReceiptFromVerifyStep second pass on combined checks: %v", rebuildErr)
	}
	if string(rebuiltRcpt.ModelChanges) != string(combinedRep.ModelChanges) {
		t.Fatalf("rebuilt combined model_changes diverged (slice aliasing?):\ngot:  %s\nwant: %s", string(rebuiltRcpt.ModelChanges), string(combinedRep.ModelChanges))
	}
	combinedRcpt := loadReceiptFromDisk(t, combinedPath)
	var merged []map[string]any
	if unmarshalErr := json.Unmarshal(combinedRcpt.ModelChanges, &merged); unmarshalErr != nil {
		t.Fatalf("unmarshal merged Quint+Lean model_changes: %v\n%s", unmarshalErr, string(combinedRcpt.ModelChanges))
	}
	var sawLean, sawQuint bool
	for _, entry := range merged {
		switch entry["qualified_name"] {
		case "IsSafe":
			sawLean = true
		case "Fleet.step":
			sawQuint = true
		}
	}
	if !sawLean || !sawQuint || len(merged) != 2 {
		t.Fatalf("expected merged model_changes with both Lean IsSafe and Quint Fleet.step, got %s", string(combinedRcpt.ModelChanges))
	}

	verCombinedReject, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: combinedPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   true,
		LookPath:    lookPath,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt combined unapproved: %v", err)
	}
	if verCombinedReject.ChangeAccepted || verCombinedReject.Replay != receipt.ReplayMatched {
		t.Fatalf("expected ReplayMatched and ChangeAccepted=false without approval on combined receipt, got %+v", verCombinedReject)
	}
	for _, ob := range verCombinedReject.Obligations {
		if (ob.ID == "lean4.lake_build" || ob.ID == "quint.spec.verify") && ob.Outcome != model.OutcomeUnknown {
			t.Fatalf("expected %s downgraded to unknown without approval, got %+v", ob.ID, ob)
		}
	}

	verCombinedAccept, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:         combinedPath,
		RepoRoot:            dir,
		Replay:              true,
		AllowExec:           true,
		ApproveModelChanges: true,
		LookPath:            lookPath,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt combined approved: %v", err)
	}
	if !verCombinedAccept.ChangeAccepted || verCombinedAccept.Replay != receipt.ReplayMatched {
		t.Fatalf("expected combined Quint+Lean receipt accepted on replay with approval, got %+v", verCombinedAccept)
	}

	// 6. Asymmetric mixed receipts where one gate has unapproved model changes and the other
	// has none must NOT falsely infer replayApproveModelChanges=true during active replay.
	for _, tc := range []struct {
		name    string
		headRef string
	}{
		{name: "quint_unapproved_lean_clean", headRef: "quint-only-mc"},
		{name: "lean_unapproved_quint_clean", headRef: "weak-lean"},
	} {
		rcptPath := filepath.Join(t.TempDir(), tc.name+".receipt.json")
		mixRep, mixErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:        dir,
			Policy:          pol,
			BaseRef:         "main",
			HeadRef:         tc.headRef,
			ReceiptPath:     rcptPath,
			LeanDir:         "formal",
			QuintDir:        "specs",
			QuintInvariants: []string{"safetyInv"},
			LookPath:        lookPath,
		})
		if mixErr != nil {
			t.Fatalf("RunVerifyStep %s: %v", tc.name, mixErr)
		}
		if mixRep.Verdict != model.VerifyVerdictReviewRequired {
			t.Fatalf("%s: expected review_required verdict, got %q (checks=%+v)", tc.name, mixRep.Verdict, mixRep.Checks)
		}
		for _, callerApprove := range []bool{false, true} {
			verMix, verErr := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
				ReceiptPath:         rcptPath,
				RepoRoot:            dir,
				Replay:              true,
				AllowExec:           true,
				ApproveModelChanges: callerApprove,
				LookPath:            lookPath,
			})
			if verErr != nil {
				t.Fatalf("VerifyReceipt %s (callerApprove=%t): %v", tc.name, callerApprove, verErr)
			}
			if verMix.Replay != receipt.ReplayMatched || verMix.ChangeAccepted {
				t.Fatalf("%s (callerApprove=%t): expected ReplayMatched and ChangeAccepted=false, got %+v", tc.name, callerApprove, verMix)
			}
		}
	}
}
