package main_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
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
		mapped := runLatis(t, tmp, "receipt", "map", "--receipt", baseReceiptPath, "--repo", repo, "--replay", "--required-manifest", manifestPath, "--json")
		assertExitCode(t, mapped, 0)
		var report receipt.ComplianceReport
		if err := json.Unmarshal([]byte(mapped.stdout), &report); err != nil || report.ChangeAccepted != vr.ChangeAccepted ||
			!strings.Contains(strings.Join(report.Reasons, "\n"), "custom-security-audit") {
			t.Fatalf("expected map to explain the unmet manifest: %s", mapped.stdout)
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
	receiptHelp := runLatis(t, tmp, "receipt", "--help")
	assertExitCode(t, receiptHelp, 0)
	normalizedHelp := strings.Join(strings.Fields(receiptHelp.stdout), " ")
	if !strings.Contains(normalizedHelp, "Map verified evidence to framework controls") ||
		strings.Contains(receiptHelp.stdout, "--required-manifest") {
		t.Fatalf("unexpected receipt map summary in receipt --help:\n%s", receiptHelp.stdout)
	}
	assertExitCode(t, runLatis(t, tmp, "receipt", "verify", "--help"), 0)

	invalidCases := []struct {
		name string
		args []string
	}{
		{"missing_subcommand", []string{"receipt"}},
		{"unknown_subcommand", []string{"receipt", "unknown", rcptPath}},
		{"missing_key", []string{"receipt", "sign", "--receipt", rcptPath}},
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
		{"map_whitespace_manifest_flag", []string{"receipt", "map", "--receipt", rcptPath, "--repo", repo, "--required-manifest", " "}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			res := runLatis(t, tmp, tc.args...)
			assertExitCode(t, res, 2)
		})
	}

	// Whitespace-only --required-manifest produces aligned error wording across receipt verify and receipt map.
	const wantWSManifestErr = "invalid --required-manifest path: must not be whitespace-only"
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"verify", []string{"receipt", "verify", rcptPath, "--required-manifest", " "}},
		{"map", []string{"receipt", "map", "--receipt", rcptPath, "--repo", repo, "--required-manifest", " "}},
	} {
		t.Run("whitespace_manifest_wording_"+tc.name, func(t *testing.T) {
			res := runLatis(t, tmp, tc.args...)
			assertExitCode(t, res, 2)
			if !strings.Contains(res.stderr, wantWSManifestErr) {
				t.Fatalf("expected stderr containing %q, got:\n%s", wantWSManifestErr, res.stderr)
			}
		})
	}

	// Unsigned receipt with a recorded failed verdict must not suggest --replay.
	failedRaw, readErr := os.ReadFile(rcptPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	failedReceipt, parseErr := receipt.ParseReceipt(failedRaw)
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	failedReceipt.Verdict = model.VerifyVerdictFailed
	if sealErr := receipt.NormalizeAndSeal(failedReceipt); sealErr != nil {
		t.Fatal(sealErr)
	}
	failedBytes, marshalErr := json.MarshalIndent(failedReceipt, "", "  ")
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	failedPath := writeTestFile(t, tmp, "failed-verdict.receipt.json", string(failedBytes)+"\n")
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"passive", []string{"receipt", "verify", failedPath}},
		{"with_repo", []string{"receipt", "verify", failedPath, "--repo", repo}},
	} {
		t.Run("unsigned_failed_verdict_no_replay_hint_"+tc.name, func(t *testing.T) {
			res := runLatis(t, tmp, tc.args...)
			assertExitCode(t, res, 0)
			if !strings.Contains(res.stdout, "Change accepted:    no") ||
				!strings.Contains(res.stdout, `Limiting reason:    receipt verdict is "failed"`) {
				t.Fatalf("expected rejected failed-verdict text, got:\n%s", res.stdout)
			}
			if strings.Contains(res.stdout, "--replay") {
				t.Fatalf("failed-verdict receipt must not suggest --replay, got:\n%s", res.stdout)
			}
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

func TestCLIReceiptKeypairPublication(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	private, public := filepath.Join(dir, "producer.key"), filepath.Join(dir, "producer.pem")
	keygen := []string{"receipt", "keygen", "--out-private", private, "--out-public", public, "--json"}
	generate := func(args ...string) string {
		t.Helper()
		res := runLatis(t, dir, args...)
		assertExitCode(t, res, 0)
		var key struct {
			ID string `json:"key_id"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &key); err != nil || !strings.HasPrefix(key.ID, "sha256:") || strings.Contains(res.stdout, "PRIVATE KEY") {
			t.Fatalf("unexpected key metadata: %s", res.stdout)
		}
		return key.ID
	}
	first := generate(keygen...)
	for path, mode := range map[string]os.FileMode{private: 0o600, public: 0o644} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("want %s mode %o, got %v, %v", path, mode, info, err)
		}
	}
	assertExitCode(t, runLatis(t, dir, keygen...), 2)
	assertExitCode(t, runLatis(t, dir, "receipt", "keygen", "--out-private", private, "--out-public", private, "--force"), 2)
	saved, err := os.ReadFile(private)
	if err != nil {
		t.Fatal(err)
	}
	assertExitCode(t, runLatis(t, dir, "receipt", "keygen", "--out-private", private, "--out-public", dir, "--force"), 2)
	if got, err := os.ReadFile(private); err != nil || string(saved) != string(got) {
		t.Fatal("failed key generation changed the private key")
	}
	if generate(append(keygen, "--force")...) == first {
		t.Fatal("expected new key after --force")
	}
}

func TestCLIReceiptSignatureAndMapping(t *testing.T) {
	t.Parallel()
	repo, dir := initCLITestRepo(t), t.TempDir()
	path := filepath.Join(dir, "receipt.json")
	assertExitCode(t, runLatis(t, dir, "verify-step", repo, "--pack", "hardening", "--base", "main", "--head", "fix", "--targets", "nginx.conf", "--rules", "LATIS-HARD-001", "--no-exec", "--receipt", path), 0)
	run := func(code int, args ...string) string {
		t.Helper()
		res := runLatis(t, repo, append([]string{"receipt"}, args...)...)
		assertExitCode(t, res, code)
		return res.stdout
	}
	private, public := filepath.Join(dir, "sign.key"), filepath.Join(dir, "keys", "sign.pem")
	run(0, "keygen", "--out-private", private, "--out-public", public)
	run(1, "verify", path, "--repo", repo, "--replay", "--require-signature")
	copyPath := filepath.Join(dir, "copy.json")
	run(0, "sign", "--receipt", path, "--key", private, "--out", copyPath, "--json")
	run(1, "verify", path, "--public-key", public, "--require-signature")
	run(0, "sign", "--receipt", path, "--key", private)
	run(1, "verify", path, "--repo", repo, "--replay")
	run(1, "verify", path, "--public-key", public, "--require-verified")
	var result receipt.VerifyResult
	out := run(0, "verify", path, "--public-key", filepath.Dir(public), "--require-signature", "--repo", repo, "--require-verified", "--json")
	if err := json.Unmarshal([]byte(out), &result); err != nil || !result.ChangeAccepted || result.TrustedProducer != receipt.ProducerVerified || result.Replay != receipt.ReplayNotPerformed {
		t.Fatalf("signed acceptance: %s", out)
	}
	mapArgs := []string{"map", "--receipt", path, "--framework", "soc2", "--public-key", public, "--json"}
	report := run(0, mapArgs...)
	if strings.Contains(report, `"skipped_checks"`) {
		t.Fatal("expected empty skipped checks to be omitted")
	}
	if report != run(0, mapArgs...) || !strings.Contains(report, result.ReceiptID) || !strings.Contains(report, `"satisfied"`) || strings.Contains(report, `"dora"`) {
		t.Fatalf("unexpected mapping: %s", report)
	}
	run(2, append(mapArgs, "--framework", "soc2,unknown")...)
	run(2, append(mapArgs, "--audit-state", private)...)
	run(2, "sign", "--receipt", path, "--key", private, "--out", private)
	audit := policy.NewAuditStateLedger()
	audit.Policy = result.Policy
	audit.Findings["nginx"] = policy.AuditFindingRecord{
		RuleID: "LATIS-HARD-001", Status: model.AuditConfirmed, EvidenceSource: model.EvidenceStatic, CommitSHA: result.HeadCommitSHA,
	}
	if err := audit.Save(dir); err != nil {
		t.Fatal(err)
	}
	table := run(0, append(mapArgs, "--audit-state", policy.AuditStatePath(dir), "--json=false")...)
	if !strings.Contains(table, "| soc2 | CC6.6 | unsatisfied |") || !strings.Contains(table, "LATIS-HARD-001 (active)") || !strings.Contains(table, "| CC8.1-attestation | satisfied |") {
		t.Fatalf("unexpected audit mapping: %s", table)
	}
	data, err := os.ReadFile(copyPath)
	if err != nil {
		t.Fatal(err)
	}
	r, err := receipt.ParseReceipt(data)
	if err != nil {
		t.Fatal(err)
	}
	r.Signature = nil
	r.Repo = ""
	base, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	r.Repo = strings.Repeat("x", receipt.MaxReceiptBytes-len(base)-60)
	if sealErr := receipt.NormalizeAndSeal(r); sealErr != nil {
		t.Fatal(sealErr)
	}
	large, err := json.MarshalIndent(r, "", "  ")
	if err != nil || len(large) > receipt.MaxReceiptBytes || len(large) < receipt.MaxReceiptBytes-400 {
		t.Fatalf("bad size fixture: %d, %v", len(large), err)
	}
	largePath := writeTestFile(t, dir, "large.json", string(large))
	run(2, "sign", "--receipt", largePath, "--key", private)
	if got, err := os.ReadFile(largePath); err != nil || !bytes.Equal(got, large) {
		t.Fatal("oversized output replaced the original")
	}
	tampered := strings.Replace(string(data), result.ReceiptID, "sha256:"+strings.Repeat("0", 64), 1)
	writeTestFile(t, dir, "copy.json", tampered)
	run(2, "sign", "--receipt", copyPath, "--key", private)
	if got, err := os.ReadFile(copyPath); err != nil || string(got) != tampered {
		t.Fatal("failed signing changed the input")
	}
	run(1, "verify", copyPath, "--public-key", public)
	if strings.Contains(run(0, "map", "--receipt", copyPath, "--public-key", public, "--json"), `"satisfied"`) {
		t.Fatal("tampered receipt satisfied a control")
	}
}

func TestCLIReceiptExportAndVerify(t *testing.T) {
	t.Parallel()
	repo, dir := initCLITestRepo(t), t.TempDir()
	input := filepath.Join(dir, "receipt.json")
	issued := runLatis(t, dir, "verify-step", repo, "--pack", "hardening", "--base", "main", "--head", "fix",
		"--targets", "nginx.conf", "--rules", "LATIS-HARD-001", "--no-exec", "--receipt", input)
	assertExitCode(t, issued, 0)
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	original := read(input)
	var source receipt.Receipt
	if err := json.Unmarshal([]byte(original), &source); err != nil {
		t.Fatal(err)
	}
	run := func(code int, args ...string) string {
		t.Helper()
		res := runLatis(t, dir, append([]string{"receipt"}, args...)...)
		assertExitCode(t, res, code)
		return res.stdout
	}
	verify := func(code int, path string, flags ...string) receipt.VerifyResult {
		t.Helper()
		out := run(code, append([]string{"verify", path, "--json", "--repo", repo}, flags...)...)
		var result receipt.VerifyResult
		if err := json.Unmarshal([]byte(out), &result); err != nil || result.ReceiptID != source.ReceiptID {
			t.Fatalf("expected verification of %s, got %s", source.ReceiptID, out)
		}
		return result
	}

	key, pub := filepath.Join(dir, "producer.key"), filepath.Join(dir, "producer.pem")
	run(0, "keygen", "--out-private", key, "--out-public", pub)
	envelope := run(0, "export", "--receipt", input, "--key", key, "--format", "dsse")
	var header struct {
		PayloadType string `json:"payloadType"`
	}
	if err := json.Unmarshal([]byte(envelope), &header); err != nil || header.PayloadType != "application/vnd.in-toto+json" {
		t.Fatalf("expected DSSE on stdout, got %s", envelope)
	}
	dsse := writeTestFile(t, dir, "envelope.json", envelope)
	if got := run(0, "export", "--receipt", input, "--key", key, "--format", "dsse", "--json"); got != envelope {
		t.Fatal("repeated export changed the envelope on stdout")
	}
	bundle := filepath.Join(dir, "bundle.json")
	out := run(0, "export", "--receipt", input, "--key", key, "--format", "sigstore-bundle", "--out", bundle, "--json")
	var metadata struct {
		ReceiptID string `json:"receipt_id"`
		Path      string `json:"path"`
	}
	if err := json.Unmarshal([]byte(out), &metadata); err != nil || metadata.ReceiptID != source.ReceiptID ||
		metadata.Path != bundle || !strings.Contains(read(bundle), "application/vnd.dev.sigstore.bundle.v0.3+json") {
		t.Fatalf("unexpected bundle export: %s", out)
	}
	for _, path := range []string{dsse, bundle} {
		got := verify(0, path, "--public-key", pub, "--require-signature", "--require-verified")
		if got.SignatureStatus != receipt.SignatureVerified || got.GitBinding != receipt.GitBindingValid ||
			got.ScopeCompleteness != receipt.ScopeComplete || !got.ChangeAccepted || got.Replay != receipt.ReplayNotPerformed {
			t.Fatalf("expected signed acceptance of %s, got %+v", path, got)
		}
	}
	mapArgs := []string{"map", "--receipt", bundle, "--repo", repo, "--public-key", pub, "--framework", "soc2"}
	table := run(0, mapArgs...)
	if !strings.Contains(table, "Signing key: sha256:") || !strings.Contains(table, "| soc2 | CC8.1-attestation | satisfied |") {
		t.Fatalf("expected a trusted bundle attestation: %s", table)
	}
	mapped := run(0, append(mapArgs, "--json")...)
	var report receipt.ComplianceReport
	if err := json.Unmarshal([]byte(mapped), &report); err != nil || !report.ChangeAccepted || report.ReceiptID != source.ReceiptID {
		t.Fatalf("expected mapping for the accepted bundle receipt: %s", mapped)
	}
	run(1, "verify", dsse, "--public-key", pub, "--require-verified")
	badType := writeTestFile(t, dir, "wrong-type.json", strings.Replace(envelope, header.PayloadType, "application/json", 1))
	invalid := runLatis(t, dir, "receipt", "verify", badType, "--public-key", pub, "--require-signature")
	assertExitCode(t, invalid, 2)
	if !strings.Contains(invalid.stderr, "parse receipt "+badType+":") {
		t.Fatalf("expected the malformed attestation path in stderr: %s", invalid.stderr)
	}
	manifest := writeTestFile(t, dir, "required.json", `{"schema":"latis-required-checks/v1","required_obligations":["sat.lrat.unsat"]}`)
	unmet := verify(1, bundle, "--public-key", pub, "--required-manifest", manifest, "--require-verified")
	if unmet.SignatureStatus != receipt.SignatureVerified || unmet.ScopeCompleteness != receipt.ScopeManifestUnmet ||
		unmet.ChangeAccepted || !strings.Contains(strings.Join(unmet.Reasons, " "), "sat.lrat.unsat") {
		t.Fatalf("expected a verified signature and an unmet obligation, got %+v", unmet)
	}
	wrong := filepath.Join(dir, "other.pem")
	run(0, "keygen", "--out-private", filepath.Join(dir, "other.key"), "--out-public", wrong)
	for _, rejected := range []receipt.VerifyResult{
		verify(1, dsse, "--replay", "--public-key", wrong),
		verify(1, bundle, "--replay"),
	} {
		if rejected.SignatureStatus != receipt.SignatureRejected || rejected.Replay != receipt.ReplayMatched || rejected.ChangeAccepted {
			t.Fatalf("replay must not excuse an untrusted signature: %+v", rejected)
		}
	}
	if got := verify(1, input, "--public-key", pub, "--require-signature"); got.SignatureStatus != receipt.SignatureRequired || read(input) != original {
		t.Fatal("export should leave the original receipt unsigned and unchanged")
	}
	run(2, "verify", filepath.Join(dir, "missing.json"), "--public-key", pub, "--require-signature")

	run(2, "export", "--receipt", input, "--key", key)
	run(2, "export", "--receipt", input, "--key", key, "--format", "unknown")
	run(2, "export", "--receipt", input, "--format", "dsse")
	savedKey, savedBundle := read(key), read(bundle)
	run(2, "export", "--receipt", input, "--key", key, "--format", "dsse", "--out", key)
	run(2, "export", "--receipt", input, "--key", key, "--format", "dsse", "--out", input)
	malformed := writeTestFile(t, dir, "duplicate.json", strings.Replace(original, "{", `{"verdict":"passed",`, 1))
	run(2, "export", "--receipt", malformed, "--key", key, "--format", "dsse", "--out", bundle)
	tampered := writeTestFile(t, dir, "tampered.json", strings.Replace(original, source.ReceiptID, "sha256:"+strings.Repeat("0", 64), 1))
	run(2, "export", "--receipt", tampered, "--key", key, "--format", "dsse", "--out", bundle)
	if read(input) != original || read(key) != savedKey || read(bundle) != savedBundle {
		t.Fatal("failed export replaced the receipt, signing key, or previous bundle")
	}
}

func TestCLIReceiptMapSkippedChecks(t *testing.T) {
	t.Parallel()
	repo, dir := initCLITestRepo(t), t.TempDir()
	planPath := writeTestFile(t, dir, "plan.json", `{
  "pack": "hardening",
  "steps": [{"id":"waf","files":["nginx.conf"],"rules":["LATIS-HARD-001"],"verify_cmds":["true"]}]
}`)
	path := filepath.Join(dir, "receipt.json")
	assertExitCode(t, runLatis(t, repo, "verify-step", ".", "--plan", planPath, "--base", "main", "--head", "fix", "--receipt", path), 0)
	args := []string{"receipt", "map", "--receipt", path, "--replay", "--framework", "soc2"}
	table := runLatis(t, repo, args...)
	assertExitCode(t, table, 0)
	if !strings.Contains(table.stdout, "Change accepted: false") || !strings.Contains(table.stdout, "Skipped checks: build-test") {
		t.Errorf("expected a rejected replay with a skipped build: %s", table.stdout)
	}
	manifest := writeTestFile(t, dir, "required.json", `{"schema":"latis-required-checks/v1","allow_environmental_skip":true}`)
	mapped := runLatis(t, repo, append(args, "--required-manifest", manifest, "--json")...)
	assertExitCode(t, mapped, 0)
	var report struct {
		Accepted bool     `json:"change_accepted"`
		Skipped  []string `json:"skipped_checks"`
	}
	if err := json.Unmarshal([]byte(mapped.stdout), &report); err != nil || !report.Accepted ||
		len(report.Skipped) != 1 || report.Skipped[0] != "build-test" {
		t.Fatalf("expected accepted replay to disclose the skipped build: %s", mapped.stdout)
	}
}

func TestCLIReceiptMapReplayedTargets(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	git := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "nginx.conf", cliReceiptBadNginx)
	writeTestFile(t, repo, "legacy/nginx.conf", cliReceiptGoodNginx)
	git("add", ".")
	git("commit", "-m", "add nginx configs")
	git("checkout", "-b", "fix")
	writeTestFile(t, repo, "nginx.conf", cliReceiptGoodNginx)
	git("commit", "-am", "add rate limit")
	git("checkout", "-b", "route")
	writeTestFile(t, repo, "app/[id]/route.ts", "export const GET = () => new Response()\n")
	git("add", ".")
	git("commit", "-m", "add dynamic route")

	for _, tc := range []struct {
		head   string
		target string
		source model.EvidenceSource
		exit   int
		status receipt.ComplianceStatus
	}{
		{"route", "app/[id]/route.ts", model.EvidenceStatic, 0, receipt.CompliancePartial},
		{"fix", "legacy/*", model.EvidenceStatic, 1, ""},
		{"fix", "legacy/nginx.conf", model.EvidenceStatic, 0, receipt.ComplianceSatisfied},
		{"fix", "nope", model.EvidenceWire, 0, receipt.CompliancePartial},
	} {
		t.Run(tc.target, func(t *testing.T) {
			dir := t.TempDir()
			data, err := json.Marshal(plan.Plan{Pack: model.PackHardening, Steps: []plan.Step{{
				ID:    "waf",
				Files: []string{"nginx.conf", tc.target},
				Rules: []model.RuleID{policy.RuleHardeningWAF},
				Findings: []model.Finding{
					{File: "nginx.conf", RuleID: policy.RuleHardeningWAF},
					{File: tc.target, RuleID: policy.RuleHardeningWAF, EvidenceSource: tc.source},
				},
			}}})
			if err != nil {
				t.Fatal(err)
			}
			planPath := writeTestFile(t, dir, "plan.json", string(data))
			path := filepath.Join(dir, "receipt.json")
			step := runLatis(t, repo, "verify-step", ".", "--plan", planPath, "--base", "main", "--head", tc.head, "--no-exec", "--receipt", path)
			assertExitCode(t, step, tc.exit)
			if tc.exit != 0 {
				if !strings.Contains(step.stdout, "target_integrity") {
					t.Fatalf("expected target integrity failure: %s", step.stdout)
				}
				return
			}
			res := runLatis(t, repo, "receipt", "map", "--receipt", path, "--replay", "--framework", "soc2")
			assertExitCode(t, res, 0)
			if !strings.Contains(res.stdout, "Change accepted: true") || !strings.Contains(res.stdout, "| CC6.6 | "+string(tc.status)+" |") {
				t.Fatalf("expected accepted replay with CC6.6 %s: %s", tc.status, res.stdout)
			}
			if tc.head == "route" && !strings.Contains(res.stdout, "target path contains glob metacharacters and is conservatively held at partial") {
				t.Fatalf("missing reason for the literal route path: %s", res.stdout)
			}
		})
	}
}

func TestCLIReceiptMapReportsPartialTargetCoverage(t *testing.T) {
	t.Parallel()
	repo, dir := t.TempDir(), t.TempDir()
	git := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "Dockerfile", "FROM node:18\n")
	writeTestFile(t, repo, "legacy/Dockerfile", "FROM node:18\n")
	git("add", ".")
	git("commit", "-m", "two old runtimes")
	git("checkout", "-b", "update")
	writeTestFile(t, repo, "Dockerfile", "FROM node:24\n")
	git("commit", "-am", "upgrade one runtime")

	scan := runLatis(t, repo, "scan", ".", "--json=false")
	assertExitCode(t, scan, 0)
	if !strings.Contains(scan.stdout, "[WARNING] LATIS-DEP-001") || !strings.Contains(scan.stdout, "legacy/Dockerfile") {
		t.Fatalf("expected an active warning on the legacy runtime: %s", scan.stdout)
	}

	plan := writeTestFile(t, dir, "plan.json", `{
  "steps": [{
    "id": "runtime", "files": ["Dockerfile", "legacy/Dockerfile"], "rules": ["LATIS-COMPAT-001", "LATIS-DEP-001"],
    "findings": [
      {"file": "Dockerfile", "rule_id": "LATIS-COMPAT-001"},
      {"file": "Dockerfile", "rule_id": "LATIS-DEP-001"}
    ]
  }]
}`)
	path := filepath.Join(dir, "change.json")
	assertExitCode(t, runLatis(t, repo, "verify-step", ".", "--plan", plan, "--step", "runtime",
		"--base", "main", "--head", "HEAD", "--no-exec", "--receipt", path), 0)
	res := runLatis(t, repo, "receipt", "map", "--receipt", path, "--replay", "--framework", "nist-ir-8547")
	assertExitCode(t, res, 0)
	if !strings.Contains(res.stdout, "Change accepted: true") || !strings.Contains(res.stdout, "| transition-readiness | partial |") {
		t.Fatalf("expected partial coverage with legacy/Dockerfile unchecked: %s", res.stdout)
	}
}

func TestCLIReceiptMapRequiresEvidenceBeyondSelectedRules(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	git := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "Dockerfile", "FROM node:18\n")
	git("add", "Dockerfile")
	git("commit", "-m", "initial runtime")
	git("checkout", "-b", "update")
	writeTestFile(t, repo, "Dockerfile", "FROM node:18\nWORKDIR /app\n")
	git("commit", "-am", "set working directory")

	scan := runLatis(t, repo, "scan", ".", "--json=false")
	assertExitCode(t, scan, 0)
	if !strings.Contains(scan.stdout, "[WARNING] LATIS-DEP-001") {
		t.Fatalf("fixture lacks active runtime warning: %s", scan.stdout)
	}
	path := filepath.Join(t.TempDir(), "change.json")
	assertExitCode(t, runLatis(t, repo, "verify-step", ".", "--base", "main", "--head", "HEAD", "--targets", "Dockerfile",
		"--rules", "LATIS-COMPAT-001,LATIS-DEP-001", "--no-exec", "--receipt", path), 0)
	res := runLatis(t, repo, "receipt", "map", "--receipt", path, "--replay", "--framework", "nist-ir-8547")
	assertExitCode(t, res, 0)
	if !strings.Contains(res.stdout, "Change accepted: true") || !strings.Contains(res.stdout, "| transition-readiness | partial |") {
		t.Fatalf("selecting rules does not establish a warning-free target: %s", res.stdout)
	}
}
