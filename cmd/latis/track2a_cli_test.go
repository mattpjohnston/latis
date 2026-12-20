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

func buildLatisBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "latis")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/latis: %v\n%s", err, string(out))
	}
	return bin
}

func initCLITestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Latis Test",
			"GIT_AUTHOR_EMAIL=test@latis.invalid",
			"GIT_COMMITTER_NAME=Latis Test",
			"GIT_COMMITTER_EMAIL=test@latis.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	write := func(rel, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run("init", "-b", "main")
	write("nginx.conf", "http { server { listen 80; location / { proxy_pass http://127.0.0.1:8080; } } }\n")
	run("add", "nginx.conf")
	run("commit", "-m", "init")
	run("checkout", "-b", "fix")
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
	run("add", "nginx.conf")
	run("commit", "-m", "harden")
	return dir
}

func TestCLITrack2AVerifyStepEventsMCPAndHooks(t *testing.T) {
	bin := buildLatisBinary(t)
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

	// 3. latis verify-step invalid flags (--no-exec + --challenger) -> exit 2.
	cmdBad := exec.CommandContext(t.Context(), bin, "verify-step", repo, "--no-exec", "--challenger", "codex")
	if outBad, errBad := cmdBad.CombinedOutput(); errBad == nil || cmdBad.ProcessState.ExitCode() != 2 {
		t.Fatalf("expected exit 2 on invalid flags, err=%v code=%d out=%s", errBad, cmdBad.ProcessState.ExitCode(), string(outBad))
	}

	// 4. latis migrate --dry-run --events ndjson -> JSON stdout + NDJSON stderr.
	cmdEv := exec.CommandContext(t.Context(), bin, "migrate", repo, "--pack", "hardening", "--base", "main", "--dry-run", "--events", "ndjson")
	var stdout, stderr bytes.Buffer
	cmdEv.Stdout = &stdout
	cmdEv.Stderr = &stderr
	if err := cmdEv.Run(); err != nil {
		t.Fatalf("migrate --events ndjson failed: %v\nstderr=%s", err, stderr.String())
	}
	var migRep map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &migRep); err != nil {
		t.Fatalf("invalid migrate stdout JSON: %v\n%s", err, stdout.String())
	}
	evLines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
	if len(evLines) < 2 {
		t.Fatalf("expected NDJSON events on stderr, got %q", stderr.String())
	}
	for _, line := range evLines {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid NDJSON event on stderr %q: %v", line, err)
		}
		if ev["schema"] != "latis-event/v1" {
			t.Fatalf("unexpected event schema: %+v", ev)
		}
	}

	// 5. latis mcp over real stdin/stdout pipes.
	cmdMCP := exec.CommandContext(t.Context(), bin, "mcp", "--repo", repo, "--pack", "hardening")
	cmdMCP.Stdin = strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n" +
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"latis_scan","arguments":{"pack":"hardening"}}}` + "\n",
	)
	var mcpOut bytes.Buffer
	cmdMCP.Stdout = &mcpOut
	if err := cmdMCP.Run(); err != nil {
		t.Fatalf("latis mcp failed: %v\n%s", err, mcpOut.String())
	}
	mcpLines := strings.Split(strings.TrimSpace(mcpOut.String()), "\n")
	if len(mcpLines) != 3 {
		t.Fatalf("expected 3 MCP replies, got %d:\n%s", len(mcpLines), mcpOut.String())
	}

	// 6. latis init --hooks --pack hardening.
	cmdInit := exec.CommandContext(t.Context(), bin, "init", repo, "--target", "codex", "--pack", "hardening", "--hooks")
	if outInit, err := cmdInit.CombinedOutput(); err != nil {
		t.Fatalf("latis init --hooks failed: %v\n%s", err, string(outInit))
	}
	for _, rel := range []string{".latis/hooks/pre-commit-verify.sh", ".latis/mcp.example.json", ".mcp.json"} {
		if _, err := os.Stat(filepath.Join(repo, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("expected %s created by init --hooks: %v", rel, err)
		}
	}
}
