package main_test

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIFleet(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()

	t.Run("help_exit_0", func(t *testing.T) {
		res := runLatis(t, workDir, "fleet", "--help")
		assertExitCode(t, res, 0)
		for _, want := range []string{"latis fleet run", "latis fleet status", "latis fleet prs", "latis fleet verify-rollout"} {
			if !strings.Contains(res.stdout, want) {
				t.Fatalf("expected fleet --help output on stdout to contain %q, got:\n%s", want, res.stdout)
			}
		}
	})

	t.Run("missing_and_unknown_subcommand_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "fleet"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "unknown-subcmd"), 2)
	})

	t.Run("inventory_markdown_and_duckdb_sql_exit_0", func(t *testing.T) {
		repoEdge := filepath.Join(workDir, "cli-edge")
		mustEdge := initTestGitRepo(t, repoEdge)
		writeTestFile(t, repoEdge, "nginx/edge.conf", strings.Join([]string{
			"server {",
			"  listen 443 ssl;",
			"  server_name edge.example.com;",
			"  ssl_protocols TLSv1.2;",
			"  ssl_ecdh_curve prime256v1;",
			"}",
			"",
		}, "\n"))
		mustEdge("add", ".")
		mustEdge("commit", "-m", "initial")

		repoSSH := filepath.Join(workDir, "cli-ssh")
		mustSSH := initTestGitRepo(t, repoSSH)
		writeTestFile(t, repoSSH, "etc/ssh/sshd_config", strings.Join([]string{
			"KexAlgorithms curve25519-sha256",
			"HostKeyAlgorithms ecdsa-sha2-nistp384",
			"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384",
			"",
		}, "\n"))
		mustSSH("add", ".")
		mustSSH("commit", "-m", "initial")

		stateDir := filepath.Join(workDir, "inventory-state")
		res := runLatis(t, workDir, "fleet", "run",
			"--repos", repoEdge+","+repoSSH,
			"--state-dir", stateDir,
			"--json=false",
		)
		assertExitCode(t, res, 0)

		for _, want := range []string{
			"# Latis Fleet Report (inventory)",
			"DuckDB estate SQL",
			"estate.sql",
			"`cli-edge`",
			"`cli-ssh`",
		} {
			if !strings.Contains(res.stdout, want) {
				t.Fatalf("expected fleet run Markdown output to contain %q, got:\n%s", want, res.stdout)
			}
		}

		for _, rel := range []string{
			"checkpoint.json",
			"estate.sql",
			"estate-assets.ndjson",
			"estate-summary.json",
			filepath.Join("cboms", "cli-edge.cbom.json"),
			filepath.Join("cboms", "cli-ssh.cbom.json"),
			filepath.Join("sarif", "cli-edge.sarif"),
			filepath.Join("sarif", "cli-ssh.sarif"),
		} {
			if _, err := os.Stat(filepath.Join(stateDir, rel)); err != nil {
				t.Fatalf("expected fleet artifact %s to exist: %v", rel, err)
			}
		}
	})

	t.Run("migrate_budget_deferral_status_prs_and_resume_exit_0", func(t *testing.T) {
		repoNginx := filepath.Join(workDir, "mig-nginx")
		mustNginx := initTestGitRepo(t, repoNginx)
		writeTestFile(t, repoNginx, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
		mustNginx("add", ".")
		mustNginx("commit", "-m", "initial")

		repoSSH := filepath.Join(workDir, "mig-ssh")
		mustSSH := initTestGitRepo(t, repoSSH)
		writeTestFile(t, repoSSH, "etc/ssh/sshd_config", strings.Join([]string{
			"KexAlgorithms curve25519-sha256",
			"HostKeyAlgorithms ecdsa-sha2-nistp384",
			"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384",
			"",
		}, "\n"))
		mustSSH("add", ".")
		mustSSH("commit", "-m", "initial")

		stateDir := filepath.Join(workDir, "migrate-state")
		reportPath := filepath.Join(workDir, "fleet-report.json")
		fixCmd := `if [ "$LATIS_STEP_ID" = "w2-tls-proxy" ]; then printf 'server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n' > nginx/site.conf; elif [ "$LATIS_STEP_ID" = "w2-ssh-kex" ]; then printf 'KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n' > etc/ssh/sshd_config; fi`

		// Pass 1: --max-steps 1 migrates 1 repo and defers the sibling (exit 0).
		res1 := runLatis(t, workDir, "fleet", "run",
			"--repos", repoNginx+","+repoSSH,
			"--state-dir", stateDir,
			"--migrate",
			"--max-steps", "1",
			"--max-retries", "1",
			"--agent-cmd", fixCmd,
			"--report", reportPath,
		)
		assertExitCode(t, res1, 0)

		type fleetJSONReport struct {
			Resumed bool `json:"resumed"`
			Usage   struct {
				ReposMigrated int `json:"repos_migrated"`
				StepsExecuted int `json:"steps_executed"`
				ReposDeferred int `json:"repos_deferred"`
			} `json:"usage"`
			Summary struct {
				TotalRepos     int `json:"total_repos"`
				Completed      int `json:"completed"`
				Resumed        int `json:"resumed"`
				BudgetDeferred int `json:"budget_deferred"`
				LocalBranches  int `json:"local_branches"`
			} `json:"summary"`
			PRs []struct {
				RepoID string `json:"repo_id"`
				StepID string `json:"step_id"`
				Status string `json:"status"`
			} `json:"prs"`
		}

		var rep1 fleetJSONReport
		if err := json.Unmarshal([]byte(res1.stdout), &rep1); err != nil {
			t.Fatalf("parse Pass 1 JSON: %v\n%s", err, res1.stdout)
		}
		if rep1.Summary.TotalRepos != 2 || rep1.Summary.Completed != 1 || rep1.Summary.BudgetDeferred != 1 ||
			rep1.Usage.StepsExecuted != 1 || rep1.Summary.LocalBranches != 1 {
			t.Fatalf("unexpected Pass 1 fleet report: %+v", rep1)
		}
		if _, err := os.Stat(filepath.Join(stateDir, "checkpoint.json")); err != nil {
			t.Fatalf("expected checkpoint.json saved: %v", err)
		}
		if _, err := os.Stat(reportPath); err != nil {
			t.Fatalf("expected --report file written: %v", err)
		}

		// `latis fleet status` reflects persisted checkpoint.
		statusRes := runLatis(t, workDir, "fleet", "status", "--state-dir", stateDir)
		assertExitCode(t, statusRes, 0)
		var statusRep fleetJSONReport
		if err := json.Unmarshal([]byte(statusRes.stdout), &statusRep); err != nil {
			t.Fatalf("parse fleet status JSON: %v\n%s", err, statusRes.stdout)
		}
		if statusRep.Summary.TotalRepos != 2 || statusRep.Summary.Completed != 1 || statusRep.Summary.BudgetDeferred != 1 || statusRep.Summary.LocalBranches != 1 {
			t.Fatalf("unexpected fleet status JSON: %+v", statusRep)
		}

		// `latis fleet prs --status local_branch --json=false` renders Markdown table.
		prsMDRes := runLatis(t, workDir, "fleet", "prs", "--state-dir", stateDir, "--status", "local_branch", "--json=false")
		assertExitCode(t, prsMDRes, 0)
		if !strings.Contains(prsMDRes.stdout, "| Repo | Wave | Step | Branch -> Base | Status | PR / Commit |") ||
			!strings.Contains(prsMDRes.stdout, "`local_branch`") {
			t.Fatalf("unexpected fleet prs Markdown output:\n%s", prsMDRes.stdout)
		}

		// Pass 2: `--resume --migrate` skips completed repo and finishes remaining deferred repo.
		res2 := runLatis(t, workDir, "fleet", "run",
			"--repos", repoNginx+","+repoSSH,
			"--state-dir", stateDir,
			"--resume",
			"--migrate",
			"--max-retries", "1",
			"--agent-cmd", fixCmd,
		)
		assertExitCode(t, res2, 0)

		var rep2 fleetJSONReport
		if err := json.Unmarshal([]byte(res2.stdout), &rep2); err != nil {
			t.Fatalf("parse Pass 2 JSON: %v\n%s", err, res2.stdout)
		}
		if !rep2.Resumed || rep2.Summary.Completed != 2 || rep2.Summary.Resumed != 1 ||
			rep2.Summary.BudgetDeferred != 0 || rep2.Summary.LocalBranches != 2 || len(rep2.PRs) != 2 {
			t.Fatalf("unexpected Pass 2 resumed fleet report: %+v", rep2)
		}

		// `latis fleet prs` JSON lists both verified local branches.
		prsJSONRes := runLatis(t, workDir, "fleet", "prs", "--state-dir", stateDir, "--status", "local_branch")
		assertExitCode(t, prsJSONRes, 0)
		var prsList []struct {
			RepoID string `json:"repo_id"`
			Status string `json:"status"`
		}
		if err := json.Unmarshal([]byte(prsJSONRes.stdout), &prsList); err != nil {
			t.Fatalf("parse fleet prs JSON: %v\n%s", err, prsJSONRes.stdout)
		}
		if len(prsList) != 2 {
			t.Fatalf("expected 2 local_branch PRs after resume, got %+v", prsList)
		}

		// Plain non-resume inventory run against the same state-dir preserves tracked PRs (F4).
		invRes := runLatis(t, workDir, "fleet", "run",
			"--repos", repoNginx+","+repoSSH,
			"--state-dir", stateDir,
		)
		assertExitCode(t, invRes, 0)
		prsAfterInv := runLatis(t, workDir, "fleet", "prs", "--state-dir", stateDir, "--status", "local_branch")
		assertExitCode(t, prsAfterInv, 0)
		var prsAfterList []struct {
			RepoID string `json:"repo_id"`
			Status string `json:"status"`
		}
		if err := json.Unmarshal([]byte(prsAfterInv.stdout), &prsAfterList); err != nil {
			t.Fatalf("parse fleet prs JSON after inventory: %v\n%s", err, prsAfterInv.stdout)
		}
		if len(prsAfterList) != 2 {
			t.Fatalf("expected non-resume inventory run to preserve 2 tracked PRs, got %+v", prsAfterList)
		}
	})

	t.Run("resume_rescans_dirty_worktree_cli_e2e", func(t *testing.T) {
		repoDirty := filepath.Join(workDir, "cli-dirty")
		mustDirty := initTestGitRepo(t, repoDirty)
		writeTestFile(t, repoDirty, "main.go", "package main\n\nfunc main() {}\n")
		mustDirty("add", ".")
		mustDirty("commit", "-m", "initial")

		stateDir := filepath.Join(workDir, "dirty-state")
		res1 := runLatis(t, workDir, "fleet", "run", "--repos", repoDirty, "--state-dir", stateDir, "--discover=false")
		assertExitCode(t, res1, 0)

		writeTestFile(t, repoDirty, "sshd_config", "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\nCiphers aes128-cbc\n")
		res2 := runLatis(t, workDir, "fleet", "run", "--repos", repoDirty, "--state-dir", stateDir, "--discover=false", "--resume")
		assertExitCode(t, res2, 0)

		var rep struct {
			Repos []struct {
				ResumedFromCache bool `json:"resumed_from_cache"`
				Scan             *struct {
					ActiveFindings int `json:"active_findings"`
					ErrorFindings  int `json:"error_findings"`
				} `json:"scan"`
			} `json:"repos"`
		}
		if err := json.Unmarshal([]byte(res2.stdout), &rep); err != nil {
			t.Fatalf("parse resumed JSON: %v\n%s", err, res2.stdout)
		}
		if len(rep.Repos) != 1 || rep.Repos[0].ResumedFromCache || rep.Repos[0].Scan == nil ||
			rep.Repos[0].Scan.ActiveFindings != 2 || rep.Repos[0].Scan.ErrorFindings != 1 {
			t.Fatalf("expected dirty worktree CLI --resume to rescan and find 2 active (1 error), got %s", res2.stdout)
		}
	})

	t.Run("boundary_errors_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "fleet", "run"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--policy", "bogus-policy", "--repos", workDir), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--probe-timeout", "0s", "--repos", workDir), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--probe-concurrency", "0", "--repos", workDir), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--probe-live", "--discover=false", "--repos", workDir), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--probe-insecure", "--repos", workDir), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--open-prs", "--repos", workDir), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--install-gate", "--repos", workDir), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--max-wave", "4"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--max-wave", "-1"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--max-steps", "-1"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--max-repos", "-1"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--max-open-prs", "-1"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--max-retries", "-1"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--agent-timeout", "0s"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--save-audit-state", "--migrate"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--challenger", "agy", "--challenger-cmd", "cat"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--challenger-model", "gemini-4"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "unexpected-positional"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "status", "unexpected-positional"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "prs", "--status", "bogus"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "prs", "unexpected-positional"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "verify-rollout", "--max-age", "500ms"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "verify-rollout", "--timeout", "0s"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "verify-rollout", "--concurrency", "0"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "verify-rollout", "--vantage", "bogus"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "verify-rollout", "unexpected-positional"), 2)
		assertExitCode(t, runLatis(t, workDir, "help", "fleet", "verify-rollout"), 0)
	})

	t.Run("verify_rollout_fails_closed_and_migrate_require_runtime_verified", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("cleartext"))
		})
		host := ""
		var srv *httptest.Server
		if ips, err := net.DefaultResolver.LookupIP(t.Context(), "ip4", "localhost4"); err == nil {
			for _, ip := range ips {
				if ip.Equal(net.IPv4(127, 0, 0, 1)) {
					srv = httptest.NewServer(handler)
					host = "localhost4"
					break
				}
			}
		}
		if srv == nil {
			if addrs, err := net.InterfaceAddrs(); err == nil {
				lc := &net.ListenConfig{}
				for _, addr := range addrs {
					ipNet, ok := addr.(*net.IPNet)
					if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsUnspecified() || ipNet.IP.IsLinkLocalUnicast() || ipNet.IP.IsLinkLocalMulticast() || ipNet.IP.IsMulticast() {
						continue
					}
					ln, lErr := lc.Listen(t.Context(), "tcp", net.JoinHostPort(ipNet.IP.String(), "0"))
					if lErr != nil {
						continue
					}
					srv = httptest.NewUnstartedServer(handler)
					srv.Listener = ln
					srv.Start()
					host = ipNet.IP.String()
					break
				}
			}
		}
		if srv == nil {
			t.Skip("no discoverable local IP available for live probe CLI test")
		}
		defer srv.Close()
		_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}

		repoLive := filepath.Join(workDir, "cli-live-rollout")
		mustLive := initTestGitRepo(t, repoLive)
		writeTestFile(t, repoLive, "nginx/live.conf", "http {\n  server {\n    listen 127.0.0.1:"+port+" ssl;\n    server_name "+host+";\n    location / { return 200 \"ok\"; }\n  }\n}\n")
		mustLive("add", ".")
		mustLive("commit", "-m", "initial live fixture")

		liveState := filepath.Join(workDir, "live-rollout-state")
		runRes := runLatis(t, workDir, "fleet", "run",
			"--repos", repoLive,
			"--state-dir", liveState,
			"--pack", "hardening",
			"--discover=true",
			"--probe-live=true",
			"--probe-insecure=true",
			"--probe-vantage", "internal",
		)
		assertExitCode(t, runRes, 0)
		var runRep struct {
			Summary struct {
				AwaitingRollout int `json:"awaiting_rollout"`
				Completed       int `json:"completed"`
			} `json:"summary"`
		}
		if err := json.Unmarshal([]byte(runRes.stdout), &runRep); err != nil {
			t.Fatalf("parse fleet run live JSON: %v\n%s", err, runRes.stdout)
		}
		if runRep.Summary.AwaitingRollout != 1 || runRep.Summary.Completed != 0 {
			t.Fatalf("expected 1 awaiting_rollout and 0 completed, got %+v", runRep.Summary)
		}

		eventsFile := filepath.Join(workDir, "verify-rollout-events.ndjson")
		vrRes := runLatis(t, workDir, "fleet", "verify-rollout",
			"--state-dir", liveState,
			"--repo", "cli-live-rollout",
			"--vantage", "internal",
			"--insecure",
			"--events", "ndjson",
			"--events-file", eventsFile,
		)
		assertExitCode(t, vrRes, 1)
		var vrRep struct {
			ReposVerified   int `json:"repos_verified"`
			ReposUnverified int `json:"repos_unverified"`
			Outcomes        []struct {
				Status            string `json:"status"`
				RemainingFindings int    `json:"remaining_findings"`
			} `json:"outcomes"`
		}
		if err := json.Unmarshal([]byte(vrRes.stdout), &vrRep); err != nil {
			t.Fatalf("parse verify-rollout JSON: %v\n%s", err, vrRes.stdout)
		}
		if vrRep.ReposVerified != 0 || vrRep.ReposUnverified != 1 || len(vrRep.Outcomes) != 1 ||
			vrRep.Outcomes[0].Status != "awaiting_rollout" || vrRep.Outcomes[0].RemainingFindings < 1 {
			t.Fatalf("unexpected verify-rollout JSON: %+v", vrRep)
		}
		evRaw, evErr := os.ReadFile(eventsFile)
		if evErr != nil {
			t.Fatalf("read verify-rollout events: %v", evErr)
		}
		if strings.Contains(string(evRaw), `"rollout_verified"`) {
			t.Fatalf("rollout_verified must not be emitted on failing verify-rollout:\n%s", string(evRaw))
		}

		livePlan := filepath.Join(workDir, "live-plan.json")
		writeTestFile(t, workDir, "live-plan.json", `{
  "repo": "`+repoLive+`",
  "policy": "nsa-hybrid-2026",
  "pack": "pqc",
  "base_branch": "main",
  "steps": [
    {
      "id": "w2-live-tls",
      "wave": 2,
      "scope": "live-infra",
      "title": "Live TLS rollout",
      "depends_on": [],
      "files": ["tls://api.example.com:443"],
      "rules": ["LATIS-TLS-002"],
      "finding_count": 1,
      "findings": [],
      "verify_cmds": []
    }
  ]
}
`)
		migDefault := runLatis(t, workDir, "migrate", repoLive, "--plan", livePlan)
		assertExitCode(t, migDefault, 0)
		var migRep struct {
			Summary struct {
				AwaitingRollout int `json:"awaiting_rollout"`
				Skipped         int `json:"skipped"`
			} `json:"summary"`
		}
		if err := json.Unmarshal([]byte(migDefault.stdout), &migRep); err != nil {
			t.Fatalf("parse migrate JSON: %v\n%s", err, migDefault.stdout)
		}
		if migRep.Summary.AwaitingRollout != 1 || migRep.Summary.Skipped != 0 {
			t.Fatalf("expected 1 awaiting_rollout and 0 skipped, got %+v", migRep.Summary)
		}
		migStrict := runLatis(t, workDir, "migrate", repoLive, "--plan", livePlan, "--require-runtime-verified")
		assertExitCode(t, migStrict, 1)
		migDryStrict := runLatis(t, workDir, "migrate", repoLive, "--plan", livePlan, "--dry-run", "--require-runtime-verified")
		assertExitCode(t, migDryStrict, 2)
	})
}
