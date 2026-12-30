package main_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
)

func TestCLIPresentationAndUnchangedJSON(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repo := filepath.Join(workDir, "repo")
	mustGit := initTestGitRepo(t, repo)

	writeTestFile(t, repo, "nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "base")

	mustGit("checkout", "-b", "pr-downgrade")
	writeTestFile(t, repo, "nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ecdh_curve prime256v1:X25519;\n}\n")
	mustGit("commit", "-am", "downgrade")

	t.Run("diff_human_text_and_unchanged_json", func(t *testing.T) {
		jsonRes := runLatis(t, workDir, "diff", repo, "--range", "main..pr-downgrade")
		assertExitCode(t, jsonRes, 1)
		var parsed map[string]any
		if err := json.Unmarshal([]byte(jsonRes.stdout), &parsed); err != nil {
			t.Fatalf("default diff stdout is not valid JSON: %v\n%s", err, jsonRes.stdout)
		}
		if parsed["gate_status"] != "FAIL" {
			t.Fatalf("expected gate_status=FAIL, got %v", parsed["gate_status"])
		}

		textRes := runLatis(t, workDir, "diff", repo, "--range", "main..pr-downgrade", "--json=false")
		assertExitCode(t, textRes, 1)
		for _, want := range []string{
			"Latis PQC gate: FAIL",
			"Range: main..pr-downgrade",
			"Regressions:",
			"LATIS-GATE-",
			"nginx/pqc.conf",
			"run from a checkout of the compared head revision",
			"  Occurrence: occ-",
			"  Plan step: w2-tls-proxy",
		} {
			if !strings.Contains(textRes.stdout, want) {
				t.Errorf("diff --json=false missing %q:\n%s", want, textRes.stdout)
			}
		}
		if strings.Contains(textRes.stdout, "Waivers:") {
			t.Errorf("diff offered a waiver for a downgrade that has no scan fingerprint:\n%s", textRes.stdout)
		}
	})

	t.Run("diff_waiver_command_uses_the_scan_fingerprint", func(t *testing.T) {
		waiverRepo := filepath.Join(workDir, "waiver-repo")
		wGit := initTestGitRepo(t, waiverRepo)
		wGit("commit", "--allow-empty", "-m", "base")
		wGit("checkout", "-b", "pr-new-classical")
		writeTestFile(t, waiverRepo, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
		wGit("add", ".")
		wGit("commit", "-m", "add classical listener")

		res := runLatis(t, workDir, "diff", waiverRepo, "--range", "main..pr-new-classical", "--json=false")
		assertExitCode(t, res, 1)
		_, after, ok := strings.Cut(res.stdout, "  latis feedback set --repo "+waiverRepo+" --fingerprint ")
		if !ok {
			t.Fatalf("missing waiver command:\n%s", res.stdout)
		}
		fp, _, _ := strings.Cut(after, " ")
		scanRes := runLatis(t, workDir, "scan", waiverRepo)
		if !strings.Contains(scanRes.stdout, `"fingerprint": "`+fp+`"`) {
			t.Fatalf("waiver fingerprint %q is not a scan fingerprint:\n%s", fp, scanRes.stdout)
		}
	})

	t.Run("diff_fail_on_compat_matches_exit_code_in_human_output_without_changing_json", func(t *testing.T) {
		compatRepo := filepath.Join(workDir, "compat repo")
		cGit := initTestGitRepo(t, compatRepo)
		writeTestFile(t, compatRepo, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
		writeTestFile(t, compatRepo, "deploy/Dockerfile.legacy", "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n")
		cGit("add", ".")
		cGit("commit", "-m", "base")
		cGit("checkout", "-b", "pr-compat")
		writeTestFile(t, compatRepo, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
		cGit("commit", "-am", "upgrade without openssl bump")

		jsonRes := runLatis(t, workDir, "diff", compatRepo, "--range", "main..pr-compat", "--fail-on-compat")
		assertExitCode(t, jsonRes, 1)
		var parsed map[string]any
		if err := json.Unmarshal([]byte(jsonRes.stdout), &parsed); err != nil {
			t.Fatalf("parse compat diff JSON: %v\n%s", err, jsonRes.stdout)
		}
		if parsed["gate_status"] != "PASS" {
			t.Fatalf("JSON gate_status must stay PASS for compatibility-only diff, got %v", parsed["gate_status"])
		}
		if parsed["decision"] != "FAIL" {
			t.Fatalf("JSON decision must be FAIL under --fail-on-compat, got %v", parsed["decision"])
		}
		if parsed["base_sha"] == "" || parsed["head_sha"] == "" {
			t.Fatalf("expected resolved base_sha and head_sha in diff JSON, got %+v", parsed)
		}
		reasons, _ := parsed["blocking_reasons"].([]any)
		if len(reasons) != 1 || reasons[0] != "compat_issues" {
			t.Fatalf("expected blocking_reasons=[compat_issues], got %+v", parsed["blocking_reasons"])
		}
		evalOpts, _ := parsed["evaluated_options"].(map[string]any)
		if evalOpts["fail_on_compat"] != true {
			t.Fatalf("expected evaluated_options.fail_on_compat=true, got %+v", evalOpts)
		}

		mdPath := filepath.Join(workDir, "compat-pr.md")
		textRes := runLatis(t, workDir, "diff", compatRepo, "--range", "main..pr-compat", "--fail-on-compat", "--json=false", "--pr-comment", mdPath)
		assertExitCode(t, textRes, 1)
		if !strings.Contains(textRes.stdout, "Latis PQC gate: FAIL (0 regressions, 1 compatibility warning)") {
			t.Fatalf("expected FAIL summary matching exit code 1 under --fail-on-compat, got:\n%s", textRes.stdout)
		}
		mdBytes, err := os.ReadFile(mdPath)
		if err != nil {
			t.Fatalf("read compat PR comment: %v", err)
		}
		const flags = " --range main..pr-compat --fail-on-compat"
		localRerun := "latis diff " + model.ShellArg(compatRepo) + flags
		quotedRerun, err := json.Marshal(localRerun)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(jsonRes.stdout, string(quotedRerun)) || !strings.Contains(textRes.stdout, "Verify: "+localRerun+"\n") {
			t.Errorf("expected local rerun %q in JSON and text:\n%s\n%s", localRerun, jsonRes.stdout, textRes.stdout)
		}
		if !strings.Contains(string(mdBytes), "Verify: `latis diff ."+flags+"`") {
			t.Errorf("expected a checkout-relative rerun in PR comment:\n%s", mdBytes)
		}
		for _, label := range []string{"Triage:", "reachable_violation", "Fix:", "Breaks:"} {
			if !strings.Contains(textRes.stdout, label) || !strings.Contains(string(mdBytes), label) {
				t.Errorf("missing %q in terminal or PR diagnostic", label)
			}
		}
		if !strings.Contains(string(mdBytes), "### Latis PQC gate: FAIL (0 regressions, 1 compatibility warning)") {
			t.Fatalf("expected PR comment FAIL heading matching exit code 1 under --fail-on-compat, got:\n%s", string(mdBytes))
		}
	})

	t.Run("scan_human_text", func(t *testing.T) {
		res := runLatis(t, workDir, "scan", repo, "--json=false")
		assertExitCode(t, res, 0)
		for _, want := range []string{
			"Findings:",
			"Policy: nsa-hybrid-2026, pack: pqc",
			"Revision:",
			"Scope:",
			"LATIS-",
			"Next: latis plan " + repo + " --markdown plan.md --json=false",
		} {
			if !strings.Contains(res.stdout, want) {
				t.Errorf("scan --json=false missing %q:\n%s", want, res.stdout)
			}
		}
	})

	t.Run("scan_human_text_preserves_target_and_non_default_policy", func(t *testing.T) {
		res := runLatis(t, workDir, "scan", repo, "--policy", "cnsa-2.0", "--json=false")
		assertExitCode(t, res, 0)
		wantNext := "Next: latis plan " + repo + " --policy cnsa-2.0 --markdown plan.md --json=false"
		if !strings.Contains(res.stdout, wantNext) {
			t.Errorf("scan --policy cnsa-2.0 --json=false missing %q:\n%s", wantNext, res.stdout)
		}
	})

	t.Run("scan_include_tests_and_diff_non_default_base", func(t *testing.T) {
		testOnlyRepo := filepath.Join(workDir, "test-only-repo")
		tGit := initTestGitRepo(t, testOnlyRepo)
		writeTestFile(t, testOnlyRepo, "tls_test.go", "package p\nimport \"crypto/tls\"\nfunc f() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }\n")
		tGit("add", ".")
		tGit("commit", "-m", "base")

		scanRes := runLatis(t, workDir, "scan", testOnlyRepo, "--include-tests", "--json=false")
		assertExitCode(t, scanRes, 0)
		wantScanNext := "Next: latis plan " + testOnlyRepo + " --include-tests --markdown plan.md --json=false"
		if !strings.Contains(scanRes.stdout, wantScanNext) {
			t.Errorf("scan --include-tests missing %q:\n%s", wantScanNext, scanRes.stdout)
		}

		relRepo := filepath.Join(workDir, "rel-repo")
		rGit := initTestGitRepo(t, relRepo)
		writeTestFile(t, relRepo, "nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
		rGit("add", ".")
		rGit("commit", "-m", "base")
		rGit("checkout", "-b", "release")
		rGit("checkout", "-b", "feat")
		writeTestFile(t, relRepo, "nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
		rGit("commit", "-am", "downgrade")

		mdPath := filepath.Join(workDir, "rel-pr.md")
		diffRes := runLatis(t, workDir, "diff", relRepo, "--range", "release..feat", "--json=false", "--pr-comment", mdPath)
		assertExitCode(t, diffRes, 1)
		if !strings.Contains(diffRes.stdout, "latis plan "+relRepo+" --base release --markdown plan.md --json=false") {
			t.Errorf("diff --range release..feat missing --base release:\n%s", diffRes.stdout)
		}
		mdBytes, err := os.ReadFile(mdPath)
		if err != nil {
			t.Fatalf("read rel PR comment: %v", err)
		}
		if !strings.Contains(string(mdBytes), "`latis plan . --base release --markdown plan.md --json=false`") {
			t.Errorf("PR comment missing --base release:\n%s", string(mdBytes))
		}
	})

	t.Run("audit_status_empty_dir_no_ledger", func(t *testing.T) {
		emptyDir := t.TempDir()
		res := runLatis(t, workDir, "audit", "status", emptyDir, "--json=false")
		assertExitCode(t, res, 0)
		if strings.Contains(res.stdout, "latis audit ()") {
			t.Fatalf("empty audit status printed blank parens:\n%s", res.stdout)
		}
		if !strings.Contains(res.stdout, "latis audit (no ledger):") {
			t.Fatalf("expected 'no ledger' label, got:\n%s", res.stdout)
		}
	})
}
