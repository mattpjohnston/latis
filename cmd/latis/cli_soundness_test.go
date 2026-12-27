package main_test

import (
	"crypto/elliptic"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestCLIExtraPositionalsAndInterleavedFlags(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()

	vulnRepo := filepath.Join(workDir, "vuln")
	mustVulnGit := initTestGitRepo(t, vulnRepo)
	writeTestFile(t, vulnRepo, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	mustVulnGit("add", ".")
	mustVulnGit("commit", "-m", "base")

	otherDir := filepath.Join(workDir, "other")
	if err := os.MkdirAll(otherDir, 0o750); err != nil {
		t.Fatal(err)
	}

	t.Run("scan_interleaved_flags_after_positional_fail_on_error_exit_1", func(t *testing.T) {
		res := runLatis(t, workDir, "scan", vulnRepo, "--fail-on-error", "--json=false")
		assertExitCode(t, res, 1)
		if strings.HasPrefix(strings.TrimSpace(res.stdout), "{") {
			t.Fatalf("expected human text output with --json=false, got JSON:\n%s", res.stdout)
		}
	})

	t.Run("scan_flags_before_positional_fail_on_error_exit_1", func(t *testing.T) {
		res := runLatis(t, workDir, "scan", "--fail-on-error", "--json=false", vulnRepo)
		assertExitCode(t, res, 1)
		if strings.HasPrefix(strings.TrimSpace(res.stdout), "{") {
			t.Fatalf("expected human text output with --json=false, got JSON:\n%s", res.stdout)
		}
	})

	extraPositionalCases := []struct {
		name string
		args []string
	}{
		{name: "scan_two_paths", args: []string{"scan", vulnRepo, otherDir, "--fail-on-error"}},
		{name: "scan_bool_flag_space_false", args: []string{"scan", vulnRepo, "--json", "false"}},
		{name: "diff_two_paths", args: []string{"diff", vulnRepo, otherDir}},
		{name: "diff_two_paths_with_range", args: []string{"diff", vulnRepo, otherDir, "--range", "main..HEAD"}},
		{name: "plan_two_paths", args: []string{"plan", vulnRepo, otherDir}},
		{name: "verify_step_two_paths", args: []string{"verify-step", vulnRepo, otherDir}},
		{name: "init_two_paths", args: []string{"init", vulnRepo, otherDir}},
		{name: "migrate_two_paths", args: []string{"migrate", vulnRepo, otherDir, "--dry-run"}},
		{name: "feedback_set_positional", args: []string{"feedback", "set", otherDir, "--repo", vulnRepo, "--fingerprint", "latis-0000000000000001", "--status", "useful"}},
	}

	for _, tc := range extraPositionalCases {
		t.Run(tc.name, func(t *testing.T) {
			res := runLatis(t, workDir, tc.args...)
			assertExitCode(t, res, 2)
			if !strings.Contains(res.stderr, "unexpected positional arguments") {
				t.Fatalf("expected stderr to mention unexpected positional arguments, got:\n%s", res.stderr)
			}
		})
	}

	t.Run("probe_interleaved_flags_around_target_exit_0", func(t *testing.T) {
		p384Cert := generateLoopbackCert(t, elliptic.P384(), "interleaved.local")
		pqcLn := startLoopbackTLS(t, p384Cert, []tls.CurveID{tls.X25519MLKEM768})
		res := runLatis(t, workDir, "probe", "--insecure", "tls://"+pqcLn.Addr().String(), "--fail-on-error")
		assertExitCode(t, res, 0)
	})

	t.Run("rollup_flag_after_positional_file_exit_0", func(t *testing.T) {
		cbomPath := filepath.Join(workDir, "interleaved.cbom.json")
		assertExitCode(t, runLatis(t, workDir, "scan", vulnRepo, "--cbom", cbomPath), 0)
		ndjsonPath := filepath.Join(workDir, "interleaved.ndjson")
		res := runLatis(t, workDir, "rollup", cbomPath, "--ndjson", ndjsonPath)
		assertExitCode(t, res, 0)
		if _, err := os.Stat(ndjsonPath); err != nil {
			t.Fatalf("expected rollup --ndjson output after positional file: %v", err)
		}
	})
}

func TestCLIVerifyRejectsPositionalsBlankTLSAndZeroChecks(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()

	t.Run("positional_host_rejected_with_tls_hint", func(t *testing.T) {
		for _, args := range [][]string{
			{"verify", "example.com:443"},
			{"verify", "--insecure", "example.com:443"},
			{"verify", "example.com:443", "--insecure"},
		} {
			res := runLatis(t, workDir, args...)
			assertExitCode(t, res, 2)
			if !strings.Contains(res.stderr, "--tls") {
				t.Fatalf("verify %v stderr should hint --tls, got:\n%s", args, res.stderr)
			}
		}
	})

	t.Run("blank_and_whitespace_tls_rejected", func(t *testing.T) {
		for _, args := range [][]string{
			{"verify", "--tls", ""},
			{"verify", "--tls", "   "},
			{"verify", "--tls="},
			{"verify", "--tls=,"},
			{"verify", "--tls", " , "},
		} {
			res := runLatis(t, workDir, args...)
			assertExitCode(t, res, 2)
		}
	})

	t.Run("zero_checks_ran_exits_2", func(t *testing.T) {
		res := runLatis(t, workDir, "verify", "--loopback=false")
		assertExitCode(t, res, 2)
		if strings.TrimSpace(res.stdout) != "" {
			t.Fatalf("expected no JSON pass report when zero checks ran, got stdout:\n%s", res.stdout)
		}
	})
}

func TestCLIConcurrentLedgersAndFeedbackConfinement(t *testing.T) {
	t.Parallel()

	t.Run("twelve_parallel_audit_set_processes_keep_all_entries", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		const workers = 12
		results := make([]cliResult, workers)
		start := make(chan struct{})
		var ready, wg sync.WaitGroup
		ready.Add(workers)
		wg.Add(workers)

		for i := range workers {
			go func(idx int) {
				defer wg.Done()
				ready.Done()
				<-start
				results[idx] = runLatis(t, repo,
					"audit", "set",
					"--repo", repo,
					"--fingerprint", fmt.Sprintf("latis-%016x", idx),
					"--status", "confirmed",
					"--evidence", "human",
					"--reason", fmt.Sprintf("proc-%d", idx),
				)
			}(i)
		}
		ready.Wait()
		close(start)
		wg.Wait()

		for i, res := range results {
			assertExitCode(t, res, 0)
			_ = i
		}
		raw, err := os.ReadFile(filepath.Join(repo, ".latis", "audit-state.json"))
		if err != nil {
			t.Fatalf("read audit-state.json: %v", err)
		}
		var doc struct {
			Findings map[string]any `json:"findings"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("parse audit-state.json: %v\n%s", err, string(raw))
		}
		if len(doc.Findings) != workers {
			t.Fatalf("got %d findings after parallel audit set, want %d", len(doc.Findings), workers)
		}
	})

	t.Run("twelve_parallel_feedback_set_processes_keep_all_entries", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		const workers = 12
		results := make([]cliResult, workers)
		start := make(chan struct{})
		var ready, wg sync.WaitGroup
		ready.Add(workers)
		wg.Add(workers)

		for i := range workers {
			go func(idx int) {
				defer wg.Done()
				ready.Done()
				<-start
				results[idx] = runLatis(t, repo,
					"feedback", "set",
					"--repo", repo,
					"--fingerprint", fmt.Sprintf("latis-%016x", idx),
					"--status", "useful",
					"--reason", fmt.Sprintf("proc-%d", idx),
				)
			}(i)
		}
		ready.Wait()
		close(start)
		wg.Wait()

		for _, res := range results {
			assertExitCode(t, res, 0)
		}
		raw, err := os.ReadFile(filepath.Join(repo, ".latis", "feedback.json"))
		if err != nil {
			t.Fatalf("read feedback.json: %v", err)
		}
		var doc struct {
			Entries []any `json:"entries"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("parse feedback.json: %v\n%s", err, string(raw))
		}
		if len(doc.Entries) != workers {
			t.Fatalf("got %d entries after parallel feedback set, want %d", len(doc.Entries), workers)
		}
	})

	t.Run("feedback_set_rejects_symlinked_dot_latis", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(repo, ".latis")); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		res := runLatis(t, repo,
			"feedback", "set",
			"--repo", repo,
			"--fingerprint", "latis-0000000000000001",
			"--status", "useful",
		)
		assertExitCode(t, res, 1)
		if _, err := os.Stat(filepath.Join(outside, "feedback.json")); !os.IsNotExist(err) {
			t.Fatal("feedback set wrote outside repo through .latis symlink")
		}
	})
}

func TestCLIExplicitBlankPolicyPackAndStrictFleetManifest(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()

	repo := filepath.Join(workDir, "repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	writeTestFile(t, repo, "ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "base")

	blankCases := []struct {
		name string
		args []string
	}{
		{name: "scan_blank_pack", args: []string{"scan", repo, "--pack", ""}},
		{name: "scan_space_pack", args: []string{"scan", repo, "--pack", " "}},
		{name: "scan_blank_policy", args: []string{"scan", repo, "--policy", ""}},
		{name: "scan_space_policy", args: []string{"scan", repo, "--policy", " "}},
		{name: "diff_blank_pack", args: []string{"diff", repo, "--range", "main..HEAD", "--pack", ""}},
		{name: "diff_blank_policy", args: []string{"diff", repo, "--range", "main..HEAD", "--policy", " "}},
		{name: "probe_blank_pack", args: []string{"probe", "--discover", repo, "--discover-only", "--pack", ""}},
		{name: "probe_blank_policy", args: []string{"probe", "--discover", repo, "--discover-only", "--policy", " "}},
		{name: "plan_blank_pack", args: []string{"plan", repo, "--pack", ""}},
		{name: "plan_blank_policy", args: []string{"plan", repo, "--policy", " "}},
		{name: "migrate_blank_pack", args: []string{"migrate", repo, "--dry-run", "--pack", ""}},
		{name: "migrate_blank_policy", args: []string{"migrate", repo, "--dry-run", "--policy", " "}},
		{name: "init_blank_pack", args: []string{"init", repo, "--pack", ""}},
		{name: "init_space_pack", args: []string{"init", repo, "--pack", " "}},
		{name: "verify_step_blank_pack", args: []string{"verify-step", repo, "--pack", ""}},
		{name: "verify_step_blank_policy", args: []string{"verify-step", repo, "--policy", " "}},
		{name: "mcp_blank_pack", args: []string{"mcp", "--repo", repo, "--pack", ""}},
		{name: "mcp_blank_policy", args: []string{"mcp", "--repo", repo, "--policy", " "}},
		{name: "fleet_run_blank_pack", args: []string{"fleet", "run", "--repos", repo, "--pack", ""}},
		{name: "fleet_run_space_pack", args: []string{"fleet", "run", "--repos", repo, "--pack", " "}},
		{name: "fleet_run_blank_policy", args: []string{"fleet", "run", "--repos", repo, "--policy", ""}},
		{name: "fleet_run_space_policy", args: []string{"fleet", "run", "--repos", repo, "--policy", " "}},
		{name: "proof_sshd_diff_blank_policy", args: []string{"proof", "sshd-diff", repo, "--config", "ssh/sshd_config", "--base", "main", "--head", "HEAD", "--policy", ""}},
	}

	for _, tc := range blankCases {
		t.Run(tc.name, func(t *testing.T) {
			res := runLatis(t, workDir, tc.args...)
			assertExitCode(t, res, 2)
		})
	}

	t.Run("fleet_run_rejects_misspelled_manifest_keys_exit_2", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{
				name: "misspelled_polcy",
				body: fmt.Sprintf(`{"version":"1","polcy":"cnsa-2.0","repos":[{"id":"repo","path":%q}]}`, repo),
			},
			{
				name: "misspelled_pck",
				body: fmt.Sprintf(`{"version":"1","pck":"hardening","repos":[{"id":"repo","path":%q}]}`, repo),
			},
			{
				name: "trailing_tokens",
				body: fmt.Sprintf(`{"version":"1","repos":[{"id":"repo","path":%q}]} {"extra":1}`, repo),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				manifestPath := writeTestFile(t, t.TempDir(), "fleet.json", tc.body)
				res := runLatis(t, workDir, "fleet", "run", "--manifest", manifestPath, "--state-dir", filepath.Join(t.TempDir(), "state"))
				assertExitCode(t, res, 2)
			})
		}
	})
}
