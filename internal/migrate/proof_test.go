package migrate_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const (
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
			name: "sshd_strict_without_semantic_diff",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, SSHDStrictAlgSubset: true},
			want: "--sshd-semantic-diff",
		},
		{
			name: "sshd_match_context_without_semantic_diff",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, SSHDMatchContext: "user=alice"},
			want: "--sshd-semantic-diff",
		},
		{
			name: "whitespace_sshd_match_context",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, SSHDSemanticDiff: true, SSHDMatchContext: "   "},
			want: "whitespace",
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
			name: "tofu_obligation_id_outside_namespace",
			opts: migrate.VerifyStepOptions{RepoRoot: dir, Policy: pol, TofuPlanPath: "infra/plan.json", TofuObligationID: "sat.lrat.unsat"},
			want: "tofu.",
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

func TestLegacyRetiredProofConfigReceiptParsesAndFailsClosedOnReplay(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"nginx.conf": proofBadNginx,
	})
	commitFile(t, dir, "fix", "nginx.conf", proofGoodNginx, "harden nginx")
	mustGit(t, dir, "checkout", "main")

	pol := hardeningPolicy(t, model.PackHardening)
	rcptPath := filepath.Join(t.TempDir(), "legacy.receipt.json")
	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    dir,
		Policy:      pol,
		BaseRef:     "main",
		HeadRef:     "fix",
		NoExec:      true,
		ReceiptPath: rcptPath,
	})
	if err != nil || rep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("seed receipt failed: err=%v verdict=%q", err, rep.Verdict)
	}

	// Inject a legacy retired proof_config (lean_dir), sign with an Ed25519 producer key,
	// and verify backward-compatible parsing + signature verification without replay,
	// as well as fail-closed ReplayMismatch when replay is requested (before touching git worktrees).
	legacy := loadReceiptFromDisk(t, rcptPath)
	legacy.ProofConfig = &receipt.ProofConfig{LeanDir: "formal"}
	if sealErr := receipt.NormalizeAndSeal(legacy); sealErr != nil {
		t.Fatalf("seal legacy receipt: %v", sealErr)
	}
	privPEM, pubPEM, _, keyErr := receipt.GenerateKeyPair()
	if keyErr != nil {
		t.Fatalf("GenerateKeyPair: %v", keyErr)
	}
	privKey, parseKeyErr := receipt.ParsePrivateKey(privPEM)
	if parseKeyErr != nil {
		t.Fatalf("ParsePrivateKey: %v", parseKeyErr)
	}
	if signErr := receipt.SignReceipt(legacy, privKey); signErr != nil {
		t.Fatalf("SignReceipt: %v", signErr)
	}
	keyDir := t.TempDir()
	pubPath := filepath.Join(keyDir, "producer.pem")
	if writeKeyErr := os.WriteFile(pubPath, pubPEM, 0o600); writeKeyErr != nil {
		t.Fatalf("write public key: %v", writeKeyErr)
	}
	legacyPath := filepath.Join(keyDir, "legacy-lean.receipt.json")
	if writeErr := migrate.WriteReceiptAtomic(legacyPath, legacy); writeErr != nil {
		t.Fatalf("write legacy receipt: %v", writeErr)
	}

	noReplayVer, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:      legacyPath,
		RepoRoot:         dir,
		PublicKeyPath:    pubPath,
		RequireSignature: true,
		Replay:           false,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt(no replay): %v", err)
	}
	if noReplayVer.Integrity != receipt.IntegrityValid || noReplayVer.GitBinding != receipt.GitBindingValid || noReplayVer.TrustedProducer != receipt.ProducerVerified {
		t.Fatalf("expected signed legacy receipt to parse and verify integrity, git binding, and signature, got %+v", noReplayVer)
	}

	// Make .git read-only (when non-root) so any attempt to create a replay worktree would fail
	// with an OS/git error rather than returning ReplayMismatch directly.
	gitDir := filepath.Join(dir, ".git")
	if os.Geteuid() != 0 {
		if chmodErr := os.Chmod(gitDir, 0o555); chmodErr != nil {
			t.Fatalf("chmod .git read-only: %v", chmodErr)
		}
		t.Cleanup(func() { _ = os.Chmod(gitDir, 0o755) })
	}

	replayVer, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:      legacyPath,
		RepoRoot:         dir,
		PublicKeyPath:    pubPath,
		RequireSignature: true,
		Replay:           true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt(replay on read-only repo): %v", err)
	}
	if replayVer.Replay != receipt.ReplayMismatch || replayVer.ChangeAccepted || !strings.Contains(strings.Join(replayVer.Reasons, " "), "retired proof_config") {
		t.Fatalf("expected retired proof_config to fail closed before worktree creation, got %+v", replayVer)
	}
}
