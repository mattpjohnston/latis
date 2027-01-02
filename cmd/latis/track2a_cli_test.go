package main_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func initCLITestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	mustGit := initTestGitRepo(t, dir)
	write := func(rel, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("nginx.conf", "http { server { listen 80; location / { proxy_pass http://127.0.0.1:8080; } } }\n")
	mustGit("add", "nginx.conf")
	mustGit("commit", "-m", "init")
	mustGit("checkout", "-b", "fix")
	write("nginx.conf", `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 80;
    location / {
      limit_req zone=api burst=20 nodelay;
      proxy_pass http://127.0.0.1:8080;
    }
  }
}
`)
	mustGit("add", "nginx.conf")
	mustGit("commit", "-m", "harden")
	return dir
}

func TestCLITrack2AVerifyStepEventsMCPAndHooks(t *testing.T) {
	t.Parallel()
	bin := latisBin
	repo := initCLITestRepo(t)

	// 1. latis verify-step passing change -> exit 0, latis-verify-step/v1 JSON.
	cmd := exec.CommandContext(t.Context(), bin, "verify-step", repo, "--pack", "hardening", "--base", "main", "--head", "fix", "--targets", "nginx.conf", "--rules", "LATIS-HARD-001", "--no-exec")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("verify-step pass failed: %v\n%s", err, string(out))
	}
	var vs map[string]any
	if err := json.Unmarshal(out, &vs); err != nil {
		t.Fatalf("invalid verify-step JSON: %v\n%s", err, string(out))
	}
	if vs["schema_version"] != "latis-verify-step/v1" || vs["verdict"] != "passed" {
		t.Fatalf("unexpected verify-step payload: %+v", vs)
	}

	// 2. latis verify-step with no changes -> exit 1.
	cmdFail := exec.CommandContext(t.Context(), bin, "verify-step", repo, "--pack", "hardening", "--base", "main", "--head", "main")
	if outFail, errFail := cmdFail.CombinedOutput(); errFail == nil || cmdFail.ProcessState.ExitCode() != 1 {
		t.Fatalf("expected exit 1 on no changes, err=%v code=%d out=%s", errFail, cmdFail.ProcessState.ExitCode(), string(outFail))
	}

	// 3. latis verify-step invalid flags -> exit 2.
	cmdBad := exec.CommandContext(t.Context(), bin, "verify-step", repo, "--unknown-flag")
	if outBad, errBad := cmdBad.CombinedOutput(); errBad == nil || cmdBad.ProcessState.ExitCode() != 2 {
		t.Fatalf("expected exit 2 on invalid flags, err=%v code=%d out=%s", errBad, cmdBad.ProcessState.ExitCode(), string(outBad))
	}

	// 4. latis mcp over real stdin/stdout pipes.
	cmdMCP := exec.CommandContext(t.Context(), bin, "mcp", "--repo", repo, "--pack", "hardening")
	cmdMCP.Stdin = strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n" +
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"latis_scan","arguments":{"pack":"hardening"}}}` + "\n" +
			`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"latis_probe","arguments":{"discover_only":false,"targets":["tls://127.0.0.1:1"]}}}` + "\n",
	)
	var mcpOut bytes.Buffer
	cmdMCP.Stdout = &mcpOut
	if err := cmdMCP.Run(); err != nil {
		t.Fatalf("latis mcp failed: %v\n%s", err, mcpOut.String())
	}
	mcpLines := strings.Split(strings.TrimSpace(mcpOut.String()), "\n")
	if len(mcpLines) != 4 {
		t.Fatalf("expected 4 MCP replies, got %d:\n%s", len(mcpLines), mcpOut.String())
	}
	if !strings.Contains(mcpLines[3], "network_disabled") {
		t.Fatalf("expected passive latis mcp to refuse live latis_probe with network_disabled, got:\n%s", mcpLines[3])
	}

	// 5b. latis mcp --allow-probe passes the passive gate (still blocks loopback under default external vantage).
	cmdMCPProbe := exec.CommandContext(t.Context(), bin, "mcp", "--repo", repo, "--pack", "hardening", "--allow-probe")
	cmdMCPProbe.Stdin = strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latis_probe","arguments":{"discover_only":false,"targets":["tls://127.0.0.1:1"]}}}` + "\n",
	)
	var mcpProbeOut bytes.Buffer
	cmdMCPProbe.Stdout = &mcpProbeOut
	if err := cmdMCPProbe.Run(); err != nil {
		t.Fatalf("latis mcp --allow-probe failed: %v\n%s", err, mcpProbeOut.String())
	}
	if strings.Contains(mcpProbeOut.String(), "network_disabled") {
		t.Fatalf("expected --allow-probe to bypass passive network_disabled gate, got:\n%s", mcpProbeOut.String())
	}
	if !strings.Contains(mcpProbeOut.String(), "disallowed") {
		t.Fatalf("expected --allow-probe external vantage to block loopback target, got:\n%s", mcpProbeOut.String())
	}

	// 6. latis init --hooks --pack hardening, then actually execute the generated hook.
	cmdInit := exec.CommandContext(t.Context(), bin, "init", repo, "--target", "codex", "--pack", "hardening", "--hooks")
	if outInit, err := cmdInit.CombinedOutput(); err != nil {
		t.Fatalf("latis init --hooks failed: %v\n%s", err, string(outInit))
	}
	for _, rel := range []string{".latis/hooks/pre-commit-verify.sh", ".latis/mcp.example.json", ".mcp.json"} {
		if _, err := os.Stat(filepath.Join(repo, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("expected %s created by init --hooks: %v", rel, err)
		}
	}
	hookPath := filepath.Join(repo, ".latis", "hooks", "pre-commit-verify.sh")
	hookEnv := append(os.Environ(), "PATH="+filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))

	// Clean index -> hook exits 0.
	cmdHookClean := exec.CommandContext(t.Context(), hookPath)
	cmdHookClean.Dir = repo
	cmdHookClean.Env = hookEnv
	if outClean, err := cmdHookClean.CombinedOutput(); err != nil {
		t.Fatalf("generated hook failed on clean index: %v\n%s", err, string(outClean))
	}

	// Stage a hardening regression (remove limit_req) -> hook exits non-zero.
	if err := os.WriteFile(filepath.Join(repo, "nginx.conf"), []byte("http { server { listen 80; location / { proxy_pass http://127.0.0.1:8080; } } }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if outAdd, err := exec.CommandContext(t.Context(), "git", "-C", repo, "add", "nginx.conf").CombinedOutput(); err != nil {
		t.Fatalf("git add regression: %v\n%s", err, string(outAdd))
	}
	cmdHookBad := exec.CommandContext(t.Context(), hookPath)
	cmdHookBad.Dir = repo
	cmdHookBad.Env = hookEnv
	if outBad, err := cmdHookBad.CombinedOutput(); err == nil {
		t.Fatalf("expected generated hook to reject staged hardening regression, out=%s", string(outBad))
	}
}

func TestCLIVerifyAndVerifyStepFlagValidation(t *testing.T) {
	t.Parallel()
	bin := latisBin
	repo := initCLITestRepo(t)

	// Standalone latis verify rejects empty, equals-empty, and comma-only --sshd-config arguments.
	for _, verifyArgs := range [][]string{
		{"verify", "--sshd-config", ""},
		{"verify", "--sshd-config="},
		{"verify", "--sshd-config=,"},
	} {
		cmd := exec.CommandContext(t.Context(), bin, verifyArgs...)
		out, err := cmd.CombinedOutput()
		if err == nil || cmd.ProcessState.ExitCode() != 2 {
			t.Fatalf("expected exit 2 for %v, got err=%v code=%d out=%s",
				verifyArgs, err, cmd.ProcessState.ExitCode(), string(out))
		}
	}

	// verify-step rejects unknown, empty, trailing-comma --rules IDs, and malformed custom plans with exit 2.
	for _, rulesArg := range []string{"LATIS-HARD-01", ",", "LATIS-HARD-001,"} {
		cmd := exec.CommandContext(t.Context(), bin, "verify-step", repo, "--pack", "hardening", "--base", "main", "--head", "fix", "--targets", "nginx.conf", "--rules", rulesArg, "--no-exec")
		out, err := cmd.CombinedOutput()
		if err == nil || cmd.ProcessState.ExitCode() != 2 {
			t.Fatalf("expected exit 2 for --rules %q, got err=%v code=%d out=%s",
				rulesArg, err, cmd.ProcessState.ExitCode(), string(out))
		}
	}
	badPlanPath := filepath.Join(t.TempDir(), "bad-plan.json")
	if wErr := os.WriteFile(badPlanPath, []byte(`{"pack":"hardening","steps":[{"id":"custom","files":["nginx.conf"],"rules":["LATIS-HARD-01"]}]}`), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	cmdBadPlan := exec.CommandContext(t.Context(), bin, "verify-step", repo, "--plan", badPlanPath, "--step", "custom", "--base", "main", "--head", "fix", "--no-exec")
	if outBadPlan, errBadPlan := cmdBadPlan.CombinedOutput(); errBadPlan == nil || cmdBadPlan.ProcessState.ExitCode() != 2 {
		t.Fatalf("expected exit 2 for malformed plan rule, err=%v code=%d out=%s", errBadPlan, cmdBadPlan.ProcessState.ExitCode(), string(outBadPlan))
	}
}

func TestCLIPreCommitHookPQCWaiverTrust(t *testing.T) {
	t.Parallel()
	bin := latisBin
	repo := t.TempDir()
	runGit := initTestGitRepo(t, repo)
	weakNginx := "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n"

	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "initial commit")

	if out, err := exec.CommandContext(t.Context(), bin, "init", repo, "--target", "codex", "--pack", "pqc", "--hooks").CombinedOutput(); err != nil {
		t.Fatalf("latis init --hooks --pack pqc: %v\n%s", err, string(out))
	}
	hookPath := filepath.Join(repo, ".latis", "hooks", "pre-commit-verify.sh")
	hookEnv := append(os.Environ(), "PATH="+filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))

	// Stage a newly added classical TLS file (triggers LATIS-GATE-003) and collect its fingerprint(s).
	if err := os.WriteFile(filepath.Join(repo, "nginx.conf"), []byte(weakNginx), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "nginx.conf")

	runHook := func() error {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), hookPath)
		cmd.Dir = repo
		cmd.Env = hookEnv
		return cmd.Run()
	}
	if err := runHook(); err == nil {
		t.Fatal("expected PQC hook to reject staged classical TLS regression")
	}

	scanOut, err := exec.CommandContext(t.Context(), bin, "scan", repo, "--pack", "pqc", "--json").CombinedOutput()
	if err != nil {
		t.Fatalf("latis scan: %v\n%s", err, string(scanOut))
	}
	var scanRep struct {
		Findings []struct {
			Fingerprint string `json:"fingerprint"`
			RuleID      string `json:"rule_id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(scanOut, &scanRep); err != nil {
		t.Fatalf("unmarshal scan output: %v\n%s", err, string(scanOut))
	}
	if len(scanRep.Findings) == 0 {
		t.Fatalf("expected PQC findings for weak nginx, got %s", string(scanOut))
	}
	for _, f := range scanRep.Findings {
		if out, err := exec.CommandContext(
			t.Context(),
			bin, "feedback", "set",
			"--repo", repo,
			"--fingerprint", f.Fingerprint,
			"--rule", f.RuleID,
			"--file", "nginx.conf",
			"--status", "false_positive",
			"--expires", "2027-12-31",
			"--reason", "test waiver trust policy",
		).CombinedOutput(); err != nil {
			t.Fatalf("latis feedback set: %v\n%s", err, string(out))
		}
	}

	// Unstaged local waiver MUST NOT flip the staged hook verdict.
	if err := runHook(); err == nil {
		t.Fatal("expected unstaged .latis/feedback.json waiver to be rejected by staged PQC hook")
	}

	// Self-staged waiver in the same index MUST NOT flip the staged hook verdict.
	runGit("add", ".latis/feedback.json")
	if err := runHook(); err == nil {
		t.Fatal("expected self-staged .latis/feedback.json waiver to be rejected by staged PQC hook")
	}

	// Commit the waiver on HEAD (without nginx.conf), then re-stage weak nginx -> PASS.
	runGit("reset", "HEAD", "--", "nginx.conf")
	if err := os.Remove(filepath.Join(repo, "nginx.conf")); err != nil {
		t.Fatal(err)
	}
	runGit("commit", "-m", "commit approved waiver on HEAD")
	if err := os.WriteFile(filepath.Join(repo, "nginx.conf"), []byte(weakNginx), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "nginx.conf")
	if err := runHook(); err != nil {
		t.Fatalf("expected hook to pass when waiver is committed on HEAD: %v", err)
	}
}

func TestCLIPlanInputRejectsIncompatibleReports(t *testing.T) {
	t.Parallel()
	repo := initCLITestRepo(t)
	tmp := t.TempDir()

	writeFile := func(name, body string) string {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	diffRes := runLatis(t, tmp, "diff", repo, "--range", "main..fix", "--pack", "hardening")
	diffPath := writeFile("diff.json", diffRes.stdout)
	wrappedDiffPath := writeFile("wrapped-diff.json", `{"scan":`+diffRes.stdout+`}`)
	wrappedEmptyPath := writeFile("wrapped-empty.json", `{"scan":{}}`)
	planRes := runLatis(t, tmp, "plan", repo, "--pack", "hardening")
	planPath := writeFile("plan.json", planRes.stdout)
	vsRes := runLatis(t, tmp, "verify-step", repo, "--pack", "hardening", "--base", "main", "--head", "fix", "--targets", "nginx.conf", "--rules", "LATIS-HARD-001", "--no-exec")
	vsPath := writeFile("verify-step.json", vsRes.stdout)

	for _, tc := range []struct {
		name      string
		path      string
		wantError string
	}{
		{"diff_report", diffPath, "diff gate report"},
		{"wrapped_diff_report", wrappedDiffPath, "diff gate report"},
		{"wrapped_empty_scan", wrappedEmptyPath, "does not contain a Latis scan or probe report"},
		{"plan_report", planPath, "remediation plan report"},
		{"verify_step_report", vsPath, "verify-step report"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := runLatis(t, tmp, "plan", "--input", tc.path)
			assertExitCode(t, res, 1)
			if !strings.Contains(res.stderr, tc.wantError) || !strings.Contains(res.stderr, "latis scan") {
				t.Fatalf("expected %q and recovery hint in stderr, got:\n%s", tc.wantError, res.stderr)
			}
		})
	}

	// Clean zero-finding scan report must still be accepted by plan --input.
	cleanRepo := t.TempDir()
	cleanGit := initTestGitRepo(t, cleanRepo)
	writeTestFile(t, cleanRepo, "main.go", "package main\nfunc main() {}\n")
	cleanGit("add", "main.go")
	cleanGit("commit", "-m", "clean")
	cleanScan := runLatis(t, tmp, "scan", cleanRepo)
	assertExitCode(t, cleanScan, 0)
	cleanScanPath := writeFile("clean-scan.json", cleanScan.stdout)
	cleanPlan := runLatis(t, tmp, "plan", "--input", cleanScanPath)
	assertExitCode(t, cleanPlan, 0)
	var cleanPlanObj map[string]any
	if err := json.Unmarshal([]byte(cleanPlan.stdout), &cleanPlanObj); err != nil {
		t.Fatalf("invalid clean plan JSON: %v\n%s", err, cleanPlan.stdout)
	}
	if cleanPlanObj["total_steps"] != float64(0) {
		t.Fatalf("expected 0 steps from clean scan, got %+v", cleanPlanObj)
	}
}
