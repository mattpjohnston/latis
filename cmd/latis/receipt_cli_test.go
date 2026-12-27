package main_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/receipt"
	"github.com/mattpjohnston/latis/internal/testutil"
)

const (
	cliReceiptBadNginx = `http {
  server {
    listen 80;
    location / {
      proxy_pass http://127.0.0.1:8080;
    }
  }
}
`
	cliReceiptGoodNginx = `http {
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

func TestCLIReceiptVerifyStepAndReplayAcceptance(t *testing.T) {
	t.Parallel()
	repo := initCLITestRepo(t)
	tmp := t.TempDir()
	rcptPath := filepath.Join(tmp, "out", "step.receipt.json")

	vsRes := runLatis(t, tmp,
		"verify-step", repo,
		"--pack", "hardening",
		"--base", "main",
		"--head", "fix",
		"--targets", "nginx.conf",
		"--rules", "LATIS-HARD-001",
		"--no-exec",
		"--receipt", rcptPath,
	)
	assertExitCode(t, vsRes, 0)

	var vsReport map[string]any
	if err := json.Unmarshal([]byte(vsRes.stdout), &vsReport); err != nil {
		t.Fatalf("parse verify-step JSON: %v\n%s", err, vsRes.stdout)
	}
	rid, _ := vsReport["receipt_id"].(string)
	if !strings.HasPrefix(rid, "sha256:") {
		t.Fatalf("expected sha256 receipt_id in verify-step output, got %+v", vsReport["receipt_id"])
	}

	// Self-hashed receipt without --replay MUST fail --require-verified (exit 1, Change accepted: no).
	noReplayRes := runLatis(t, tmp, "receipt", "verify", rcptPath, "--require-verified")
	assertExitCode(t, noReplayRes, 1)
	if !strings.Contains(noReplayRes.stdout, "Integrity:          valid") ||
		!strings.Contains(noReplayRes.stdout, "Change accepted:    no") {
		t.Fatalf("expected valid integrity and rejected acceptance text, got:\n%s", noReplayRes.stdout)
	}

	// Without --require-verified, valid integrity without replay exits 0.
	passiveRes := runLatis(t, tmp, "receipt", "verify", rcptPath)
	assertExitCode(t, passiveRes, 0)
	if !strings.Contains(passiveRes.stdout, "Change accepted:    no") {
		t.Fatalf("expected Change accepted: no on passive text check, got:\n%s", passiveRes.stdout)
	}

	// With --repo and --replay (positional path before flags), --require-verified passes (exit 0, Change accepted: yes).
	replayBefore := runLatis(t, tmp, "receipt", "verify", rcptPath, "--repo", repo, "--replay", "--require-verified")
	assertExitCode(t, replayBefore, 0)
	if !strings.Contains(replayBefore.stdout, "Integrity:          valid") ||
		!strings.Contains(replayBefore.stdout, "Git binding:        valid") ||
		!strings.Contains(replayBefore.stdout, "Replay:             matched") ||
		!strings.Contains(replayBefore.stdout, "Change accepted:    yes") {
		t.Fatalf("unexpected replayed verify text:\n%s", replayBefore.stdout)
	}

	// Positional path AFTER flags must also work, and --json emits structured VerifyResult.
	replayAfterJSON := runLatis(t, tmp, "receipt", "verify", "--repo", repo, "--replay", "--require-verified", "--json", rcptPath)
	assertExitCode(t, replayAfterJSON, 0)
	var vr receipt.VerifyResult
	if err := json.Unmarshal([]byte(replayAfterJSON.stdout), &vr); err != nil {
		t.Fatalf("parse receipt verify JSON: %v\n%s", err, replayAfterJSON.stdout)
	}
	if vr.ReceiptID != rid ||
		vr.Integrity != receipt.IntegrityValid ||
		vr.GitBinding != receipt.GitBindingValid ||
		vr.Replay != receipt.ReplayMatched ||
		vr.ScopeCompleteness != receipt.ScopeComplete ||
		!vr.ChangeAccepted {
		t.Fatalf("unexpected VerifyResult JSON: %+v", vr)
	}
}

func TestCLIReceiptTamperGitBindingProvenanceManifestAndAntiDrift(t *testing.T) {
	t.Parallel()
	repo := initCLITestRepo(t)
	tmp := t.TempDir()
	baseReceiptPath := filepath.Join(tmp, "valid.receipt.json")

	vsRes := runLatis(t, tmp,
		"verify-step", repo,
		"--pack", "hardening",
		"--base", "main",
		"--head", "fix",
		"--targets", "nginx.conf",
		"--rules", "LATIS-HARD-001",
		"--no-exec",
		"--receipt", baseReceiptPath,
	)
	assertExitCode(t, vsRes, 0)

	loadReceipt := func(t *testing.T) *receipt.Receipt {
		t.Helper()
		raw, err := os.ReadFile(baseReceiptPath)
		if err != nil {
			t.Fatal(err)
		}
		r, err := receipt.ParseReceipt(raw)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	writeReceiptFile := func(t *testing.T, name string, r *receipt.Receipt) string {
		t.Helper()
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		return writeTestFile(t, tmp, name, string(b)+"\n")
	}

	t.Run("tampered_receipt_fails_integrity", func(t *testing.T) {
		r := loadReceipt(t)
		r.Policy = string(policy.ProfileCNSA20)
		tampered := writeReceiptFile(t, "tampered.receipt.json", r)

		res := runLatis(t, tmp, "receipt", "verify", tampered, "--json")
		assertExitCode(t, res, 1)
		var vr receipt.VerifyResult
		if err := json.Unmarshal([]byte(res.stdout), &vr); err != nil {
			t.Fatalf("parse tampered JSON: %v\n%s", err, res.stdout)
		}
		if vr.Integrity != receipt.IntegrityInvalid || vr.ChangeAccepted {
			t.Fatalf("expected invalid integrity, got %+v", vr)
		}
	})

	t.Run("shifted_head_tree_sha_fails_git_binding", func(t *testing.T) {
		r := loadReceipt(t)
		r.HeadTreeSHA = strings.Repeat("a", 40)
		if err := receipt.NormalizeAndSeal(r); err != nil {
			t.Fatal(err)
		}
		shifted := writeReceiptFile(t, "shifted-tree.receipt.json", r)

		res := runLatis(t, tmp, "receipt", "verify", shifted, "--repo", repo, "--json")
		assertExitCode(t, res, 1)
		var vr receipt.VerifyResult
		if err := json.Unmarshal([]byte(res.stdout), &vr); err != nil {
			t.Fatalf("parse shifted tree JSON: %v\n%s", err, res.stdout)
		}
		if vr.Integrity != receipt.IntegrityValid || vr.GitBinding != receipt.GitBindingInvalid || vr.ChangeAccepted {
			t.Fatalf("expected valid integrity + invalid git binding, got %+v", vr)
		}
	})

	t.Run("asserted_provenance_fails_require_verified", func(t *testing.T) {
		r := loadReceipt(t)
		r.ProvenanceClass = model.ProvenanceAsserted
		if err := receipt.NormalizeAndSeal(r); err != nil {
			t.Fatal(err)
		}
		asserted := writeReceiptFile(t, "asserted.receipt.json", r)

		res := runLatis(t, tmp, "receipt", "verify", asserted, "--repo", repo, "--replay", "--require-verified", "--json")
		assertExitCode(t, res, 1)
		var vr receipt.VerifyResult
		if err := json.Unmarshal([]byte(res.stdout), &vr); err != nil {
			t.Fatalf("parse asserted JSON: %v\n%s", err, res.stdout)
		}
		if vr.Integrity != receipt.IntegrityValid || vr.Replay != receipt.ReplayMatched ||
			vr.ProvenanceClass != model.ProvenanceAsserted || vr.ChangeAccepted {
			t.Fatalf("expected asserted provenance rejected despite replay match, got %+v", vr)
		}
	})

	t.Run("unmet_manifest_fails_scope_completeness", func(t *testing.T) {
		manifestPath := writeTestFile(t, tmp, "narrow-manifest.json", `{
  "schema": "latis-required-checks/v1",
  "required_checks": ["latis-diff", "custom-security-audit"]
}
`)
		res := runLatis(t, tmp, "receipt", "verify", baseReceiptPath, "--repo", repo, "--replay", "--required-manifest", manifestPath, "--require-verified", "--json")
		assertExitCode(t, res, 1)
		var vr receipt.VerifyResult
		if err := json.Unmarshal([]byte(res.stdout), &vr); err != nil {
			t.Fatalf("parse unmet manifest JSON: %v\n%s", err, res.stdout)
		}
		if vr.ScopeCompleteness != receipt.ScopeManifestUnmet || vr.ChangeAccepted {
			t.Fatalf("expected ScopeManifestUnmet and rejected change, got %+v", vr)
		}
	})

	t.Run("base_ref_anti_drift_violation_fails_verify_step_and_receipt_verify", func(t *testing.T) {
		driftRepo := t.TempDir()
		mustGit := initTestGitRepo(t, driftRepo)
		writeTestFile(t, driftRepo, "nginx.conf", cliReceiptBadNginx)
		writeTestFile(t, driftRepo, ".latis/required-checks.json", `{
  "schema": "latis-required-checks/v1",
  "pack": "hardening",
  "required_checks": ["latis-diff", "spec-anti-drift"],
  "protected_spec_paths": ["formal/policy_invariants.smt2"]
}
`)
		writeTestFile(t, driftRepo, "formal/policy_invariants.smt2", "; baseline invariant\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "baseline with required checks manifest")

		mustGit("checkout", "-b", "drift")
		writeTestFile(t, driftRepo, "nginx.conf", cliReceiptGoodNginx)
		writeTestFile(t, driftRepo, ".latis/required-checks.json", `{
  "schema": "latis-required-checks/v1",
  "pack": "hardening",
  "required_checks": ["latis-diff"],
  "protected_spec_paths": ["formal/policy_invariants.smt2"]
}
`)
		mustGit("add", ".")
		mustGit("commit", "-m", "harden nginx while dropping required check")

		driftReceiptPath := filepath.Join(tmp, "drift.receipt.json")
		driftVS := runLatis(t, tmp,
			"verify-step", driftRepo,
			"--pack", "hardening",
			"--base", "main",
			"--head", "drift",
			"--targets", "nginx.conf,.latis/required-checks.json",
			"--no-exec",
			"--receipt", driftReceiptPath,
		)
		assertExitCode(t, driftVS, 1)
		if !strings.Contains(driftVS.stdout, `"spec-anti-drift"`) || !strings.Contains(driftVS.stdout, `"verdict": "failed"`) {
			t.Fatalf("expected failed verify-step with spec-anti-drift, got:\n%s", driftVS.stdout)
		}

		// Both passive (without --require-verified) and --require-verified must exit 1 on spec drift.
		rvPassive := runLatis(t, tmp, "receipt", "verify", driftReceiptPath, "--repo", driftRepo, "--json")
		assertExitCode(t, rvPassive, 1)
		var vr receipt.VerifyResult
		if err := json.Unmarshal([]byte(rvPassive.stdout), &vr); err != nil {
			t.Fatalf("parse drift receipt verify JSON: %v\n%s", err, rvPassive.stdout)
		}
		if len(vr.SpecDrift) == 0 || vr.ChangeAccepted {
			t.Fatalf("expected non-empty spec_drift and ChangeAccepted=false, got %+v", vr)
		}

		// Also verify verify-step honors explicit --required-manifest for protected_spec_paths.
		explicitRepo := t.TempDir()
		mustGitExp := initTestGitRepo(t, explicitRepo)
		writeTestFile(t, explicitRepo, "nginx.conf", cliReceiptBadNginx)
		writeTestFile(t, explicitRepo, "formal/policy_invariants.smt2", "; immutable\n")
		mustGitExp("add", ".")
		mustGitExp("commit", "-m", "base")
		mustGitExp("checkout", "-b", "edit-spec")
		writeTestFile(t, explicitRepo, "nginx.conf", cliReceiptGoodNginx)
		writeTestFile(t, explicitRepo, "formal/policy_invariants.smt2", "; weakened\n")
		mustGitExp("add", ".")
		mustGitExp("commit", "-m", "touch protected spec")

		explicitManifest := writeTestFile(t, tmp, "explicit-protect.json", `{
  "schema": "latis-required-checks/v1",
  "protected_spec_paths": ["formal/policy_invariants.smt2"]
}
`)
		expVS := runLatis(t, tmp,
			"verify-step", explicitRepo,
			"--pack", "hardening",
			"--base", "main",
			"--head", "edit-spec",
			"--targets", "nginx.conf,formal/policy_invariants.smt2",
			"--required-manifest", explicitManifest,
			"--no-exec",
		)
		assertExitCode(t, expVS, 1)
		if !strings.Contains(expVS.stdout, "protected_spec_modified") {
			t.Fatalf("expected protected_spec_modified failure from --required-manifest, got:\n%s", expVS.stdout)
		}
	})
}

func TestCLIReceiptFlagValidationAndPlanInputRejection(t *testing.T) {
	t.Parallel()
	repo := initCLITestRepo(t)
	tmp := t.TempDir()
	rcptPath := filepath.Join(tmp, "sample.receipt.json")

	vsRes := runLatis(t, tmp,
		"verify-step", repo,
		"--pack", "hardening",
		"--base", "main",
		"--head", "fix",
		"--targets", "nginx.conf",
		"--rules", "LATIS-HARD-001",
		"--no-exec",
		"--receipt", rcptPath,
	)
	assertExitCode(t, vsRes, 0)

	// Help output advertises latis receipt verify.
	helpRes := runLatis(t, tmp, "--help")
	assertExitCode(t, helpRes, 0)
	if !strings.Contains(helpRes.stdout, "latis receipt verify <path> [flags]") {
		t.Fatalf("expected receipt verify in top-level usage, got:\n%s", helpRes.stdout)
	}
	assertExitCode(t, runLatis(t, tmp, "receipt", "--help"), 0)
	assertExitCode(t, runLatis(t, tmp, "receipt", "verify", "--help"), 0)

	invalidCases := []struct {
		name string
		args []string
	}{
		{"missing_subcommand", []string{"receipt"}},
		{"unknown_subcommand", []string{"receipt", "sign", rcptPath}},
		{"missing_path", []string{"receipt", "verify"}},
		{"missing_path_with_flags", []string{"receipt", "verify", "--repo", repo}},
		{"extra_positional_arg", []string{"receipt", "verify", rcptPath, "extra.json"}},
		{"replay_without_repo", []string{"receipt", "verify", rcptPath, "--replay"}},
		{"allow_exec_without_replay", []string{"receipt", "verify", rcptPath, "--repo", repo, "--allow-exec"}},
		{"missing_receipt_file", []string{"receipt", "verify", filepath.Join(tmp, "missing.receipt.json")}},
		{"missing_manifest_file", []string{"receipt", "verify", rcptPath, "--required-manifest", filepath.Join(tmp, "missing-manifest.json")}},
		{"nonexistent_repo_dir", []string{"receipt", "verify", rcptPath, "--repo", filepath.Join(tmp, "no-such-repo")}},
		{"whitespace_repo_flag", []string{"receipt", "verify", rcptPath, "--repo", " "}},
		{"whitespace_manifest_flag", []string{"receipt", "verify", rcptPath, "--required-manifest", " "}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			res := runLatis(t, tmp, tc.args...)
			assertExitCode(t, res, 2)
		})
	}

	// Missing receipt file exits 2 with a clean path-first error (no raw os.Root statat text).
	missingPath := filepath.Join(tmp, "missing-clean.receipt.json")
	missingRes := runLatis(t, tmp, "receipt", "verify", missingPath)
	assertExitCode(t, missingRes, 2)
	wantMissing := "read receipt " + missingPath + ": file does not exist"
	if !strings.Contains(missingRes.stderr, wantMissing) || strings.Contains(missingRes.stderr, "statat") {
		t.Fatalf("expected clean missing-file error %q without statat, got stderr:\n%s", wantMissing, missingRes.stderr)
	}

	// Malformed JSON, strict-decode errors, schema errors, and wrong-kind reports exit 2
	// (distinct from exit 1 for well-formed tampered receipts).
	planReportPath := writeTestFile(t, tmp, "plan.json", `{"base_branch":"main","total_steps":1,"steps":[]}`)
	scanReportPath := writeTestFile(t, tmp, "scan.json", `{"repo":".","files_scanned":1,"findings":[],"assets":[]}`)
	verifyStepReportPath := writeTestFile(t, tmp, "verify-step.json", `{"schema_version":"latis-verify-step/v1","verdict":"passed","checks":[]}`)
	badJSONPath := writeTestFile(t, tmp, "broken.receipt.json", `{"schema":`)
	dupKeyPath := writeTestFile(t, tmp, "dupkey.receipt.json", `{"schema":"latis-receipt/v1","schema":"latis-receipt/v1"}`)
	badSchemaPath := writeTestFile(t, tmp, "wrong-schema.receipt.json", `{"schema":"latis-receipt/v99"}`)

	parseErrorCases := []struct {
		name         string
		path         string
		wantContains string
	}{
		{"plan_report", planReportPath, "remediation plan report"},
		{"scan_report", scanReportPath, "scan or probe report"},
		{"verify_step_report", verifyStepReportPath, "verify-step report"},
		{"malformed_json", badJSONPath, "parse receipt"},
		{"strict_duplicate_key", dupKeyPath, "duplicate key"},
		{"unsupported_schema", badSchemaPath, "unsupported schema"},
	}
	for _, tc := range parseErrorCases {
		t.Run("exit2_text_"+tc.name, func(t *testing.T) {
			res := runLatis(t, tmp, "receipt", "verify", tc.path)
			assertExitCode(t, res, 2)
			if !strings.Contains(res.stderr, tc.wantContains) {
				t.Fatalf("expected stderr containing %q, got:\n%s", tc.wantContains, res.stderr)
			}
		})
		t.Run("exit2_json_"+tc.name, func(t *testing.T) {
			res := runLatis(t, tmp, "receipt", "verify", tc.path, "--json")
			assertExitCode(t, res, 2)
			var vr receipt.VerifyResult
			if err := json.Unmarshal([]byte(res.stdout), &vr); err != nil {
				t.Fatalf("expected valid VerifyResult JSON on parse error, got err=%v stdout:\n%s", err, res.stdout)
			}
			if vr.Integrity != receipt.IntegrityInvalid || vr.ChangeAccepted || !strings.Contains(vr.ParseError, tc.wantContains) {
				t.Fatalf("unexpected parse error JSON result: %+v", vr)
			}
		})
	}

	// plan --input rejects direct and wrapped latis-receipt/v1 bundles with recovery guidance.
	rawReceipt, err := os.ReadFile(rcptPath)
	if err != nil {
		t.Fatal(err)
	}
	wrappedReceiptPath := writeTestFile(t, tmp, "wrapped-receipt.json", `{"scan":`+string(rawReceipt)+`}`)
	for _, tc := range []struct {
		name string
		path string
	}{
		{"direct_receipt_bundle", rcptPath},
		{"wrapped_receipt_bundle", wrappedReceiptPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			planRes := runLatis(t, tmp, "plan", "--input", tc.path)
			assertExitCode(t, planRes, 1)
			if !strings.Contains(planRes.stderr, "receipt bundle") || !strings.Contains(planRes.stderr, "latis scan") {
				t.Fatalf("expected 'receipt bundle' recovery hint in stderr, got:\n%s", planRes.stderr)
			}
		})
	}
}

func TestCLIMigrateReceiptDirWritesAndEmitsEvent(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "migrate-repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "nginx.conf", cliReceiptBadNginx)
	mustGit("add", "nginx.conf")
	mustGit("commit", "-m", "initial unhardened nginx")

	agentScript := filepath.Join(tmp, "fix-hardening.sh")
	if err := testutil.WriteExecutableFile(agentScript, []byte("#!/bin/sh\ncat <<'EOF' > nginx.conf\n"+cliReceiptGoodNginx+"EOF\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	manifestPath := writeTestFile(t, tmp, "required-checks.json", `{
  "schema": "latis-required-checks/v1",
  "pack": "hardening",
  "required_checks": ["latis-diff", "spec-anti-drift"]
}
`)
	receiptDir := filepath.Join(tmp, "receipts")

	migRes := runLatis(t, tmp,
		"migrate", repo,
		"--pack", "hardening",
		"--base", "main",
		"--agent-cmd", agentScript,
		"--receipt-dir", receiptDir,
		"--required-manifest", manifestPath,
		"--events", "ndjson",
	)
	assertExitCode(t, migRes, 0)

	var migReport struct {
		Steps []struct {
			ID       string `json:"id"`
			Status   string `json:"status"`
			Verified bool   `json:"verified"`
		} `json:"steps"`
		Summary struct {
			Verified int `json:"verified"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(migRes.stdout), &migReport); err != nil {
		t.Fatalf("parse migrate JSON: %v\n%s", err, migRes.stdout)
	}
	if migReport.Summary.Verified != 1 || len(migReport.Steps) != 1 || !migReport.Steps[0].Verified {
		t.Fatalf("expected 1 verified step, got %+v", migReport)
	}

	stepID := migReport.Steps[0].ID
	expectedReceipt := filepath.Join(receiptDir, stepID+".receipt.json")
	if _, statErr := os.Stat(expectedReceipt); statErr != nil {
		t.Fatalf("expected receipt written to %s: %v", expectedReceipt, statErr)
	}

	sawReceiptWritten := false
	for _, line := range strings.Split(strings.TrimSpace(migRes.stderr), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid NDJSON event line %q: %v", line, err)
		}
		if ev["event"] == "receipt_written" {
			payload, _ := ev["payload"].(map[string]any)
			rid, _ := payload["receipt_id"].(string)
			if strings.HasPrefix(rid, "sha256:") &&
				payload["path"] == expectedReceipt &&
				payload["step_id"] == stepID &&
				payload["verdict"] == "passed" {
				sawReceiptWritten = true
			}
		}
	}
	if !sawReceiptWritten {
		t.Fatalf("expected receipt_written NDJSON event for %s, got stderr:\n%s", expectedReceipt, migRes.stderr)
	}

	// Receipt written by latis migrate must pass independent replay verification via latis receipt verify.
	rvRes := runLatis(t, tmp, "receipt", "verify", expectedReceipt, "--repo", repo, "--required-manifest", manifestPath, "--replay", "--require-verified")
	assertExitCode(t, rvRes, 0)
	if !strings.Contains(rvRes.stdout, "Change accepted:    yes") {
		t.Fatalf("expected migrate receipt accepted via replay, got:\n%s", rvRes.stdout)
	}

	// Whitespace-only --receipt-dir and --required-manifest fail validation cleanly with exit 2 and NDJSON error event.
	for _, badArgs := range [][]string{
		{"migrate", repo, "--dry-run", "--events", "ndjson", "--receipt-dir", " "},
		{"migrate", repo, "--dry-run", "--events", "ndjson", "--required-manifest", " "},
	} {
		badRes := runLatis(t, tmp, badArgs...)
		assertExitCode(t, badRes, 2)
		assertPureNDJSONError(t, badRes.stderr, "whitespace-only")
	}
}
