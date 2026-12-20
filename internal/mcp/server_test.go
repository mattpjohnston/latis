package mcp_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/mcp"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
)

func initMCPRepo(t *testing.T) (repoDir, outsideDir string) {
	t.Helper()
	repoDir = t.TempDir()
	outsideDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "secret.txt"), []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(rel, body string) {
		t.Helper()
		full := filepath.Join(repoDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = repoDir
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
	run("init", "-b", "main")
	write("nginx.conf", "http { server { listen 80; location / { proxy_pass http://127.0.0.1:8080; } } }\n")
	if err := os.Symlink(filepath.Join(outsideDir, "secret.txt"), filepath.Join(repoDir, "escape.conf")); err != nil {
		t.Fatal(err)
	}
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
	return repoDir, outsideDir
}

func sendRPC(t *testing.T, srv *mcp.Server, lines ...string) []map[string]any {
	t.Helper()
	var in bytes.Buffer
	for _, l := range lines {
		in.WriteString(l + "\n")
	}
	var out bytes.Buffer
	if err := srv.Serve(t.Context(), &in, &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	var replies []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("invalid JSON-RPC response %q: %v", line, err)
		}
		replies = append(replies, m)
	}
	return replies
}

func toolJSON(t *testing.T, reply map[string]any) (map[string]any, bool) {
	t.Helper()
	res, ok := reply["result"].(map[string]any)
	if !ok {
		t.Fatalf("expected result map, got %+v", reply)
	}
	isErr, _ := res["isError"].(bool)
	content := res["content"].([]any)
	txt := content[0].(map[string]any)["text"].(string)
	var payload map[string]any
	if err := json.Unmarshal([]byte(txt), &payload); err != nil {
		t.Fatalf("invalid tool JSON %q: %v", txt, err)
	}
	return payload, isErr
}

func TestMCPHandshakeToolsConfinementAndPassiveExec(t *testing.T) {
	repoDir, outsideDir := initMCPRepo(t)
	marker := filepath.Join(outsideDir, "exec-marker")
	planObj := plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackHardening,
		Steps: []plan.Step{{
			ID:         "w1-nginx",
			Wave:       1,
			Scope:      plan.ScopeRepoHardening,
			BaseBranch: "main",
			Branch:     "fix",
			Files:      []string{"nginx.conf"},
			Rules:      []model.RuleID{policy.RuleHardeningWAF},
			VerifyCmds: []string{"touch " + marker},
		}},
	}
	planBytes, _ := json.Marshal(planObj)
	if err := os.WriteFile(filepath.Join(repoDir, "plan.json"), planBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	srv, err := mcp.NewServer(mcp.Config{
		RepoRoot:  repoDir,
		Pack:      model.PackHardening,
		Version:   "0.3.0-test",
		AllowExec: false,
	})
	if err != nil {
		t.Fatal(err)
	}

	replies := sendRPC(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"latis_scan","arguments":{"pack":"hardening","limit":10}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"latis_diff","arguments":{"range":"main..fix","pack":"hardening"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"latis_plan","arguments":{"base":"main","pack":"hardening"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"latis_probe","arguments":{"discover_only":true,"pack":"hardening"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"latis_audit_status","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"plan_path":"plan.json","step_id":"w1-nginx","base":"main","head":"fix","allow_exec":false}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"plan_path":"plan.json","step_id":"w1-nginx","base":"main","head":"fix","allow_exec":true}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"latis_scan","arguments":{"subpath":"../outside"}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"latis_scan","arguments":{"subpath":"escape.conf"}}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"plan_path":"escape.conf"}}}`,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"latis_diff","arguments":{"range":"--all..HEAD"}}}`,
		`{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"base":"--all","head":"fix"}}}`,
		`{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"latis_plan","arguments":{"base":"--all"}}}`,
	)
	if len(replies) != 16 {
		t.Fatalf("expected 16 replies (no reply for notification), got %d", len(replies))
	}

	initRes := replies[0]["result"].(map[string]any)
	if initRes["protocolVersion"] != mcp.ProtocolVersion {
		t.Fatalf("unexpected protocolVersion: %+v", initRes)
	}
	if initRes["serverInfo"].(map[string]any)["execution_mode"] != "passive" {
		t.Fatalf("expected passive execution_mode, got %+v", initRes)
	}

	tools := replies[2]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 6 {
		t.Fatalf("expected 6 read-only/verification tools, got %d", len(tools))
	}
	for _, rawT := range tools {
		name := rawT.(map[string]any)["name"].(string)
		if strings.Contains(name, "write") || strings.Contains(name, "edit") || strings.Contains(name, "migrate") {
			t.Fatalf("unexpected ambient write tool %q", name)
		}
	}

	auditPayload, isErr := toolJSON(t, replies[7])
	if isErr || !strings.Contains(auditPayload["epistemic_note"].(string), "not independently replayable") {
		t.Fatalf("unexpected audit_status payload: err=%v payload=%+v", isErr, auditPayload)
	}

	verifyPayload, isErr := toolJSON(t, replies[8])
	if isErr {
		t.Fatalf("passive latis_verify_step failed: %+v", verifyPayload)
	}
	if verifyPayload["verdict"] != "review_required" || verifyPayload["execution_mode"] != "passive" {
		t.Fatalf("expected passive review_required, got %+v", verifyPayload)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("passive MCP server executed verify command and created %s", marker)
	}

	// allow_exec:true MUST be rejected when server started passive.
	if errPayload, errFlag := toolJSON(t, replies[9]); !errFlag || !strings.Contains(errPayload["error"].(string), "disabled") {
		t.Fatalf("expected allow_exec rejection, got err=%v payload=%+v", errFlag, errPayload)
	}

	// Confinement & option-injection checks: traversal, symlink escape, and leading-dash refs MUST fail closed.
	for _, idx := range []int{10, 11, 12, 13, 14, 15} {
		if _, errFlag := toolJSON(t, replies[idx]); !errFlag {
			t.Fatalf("expected error for reply index %d: %+v", idx, replies[idx])
		}
	}
}

func TestMCPOversizedRequestAndResponseTruncation(t *testing.T) {
	repoDir, _ := initMCPRepo(t)
	srv, err := mcp.NewServer(mcp.Config{
		RepoRoot:         repoDir,
		MaxRequestBytes:  256,
		MaxResponseBytes: 128,
	})
	if err != nil {
		t.Fatal(err)
	}
	huge := `{"jsonrpc":"2.0","id":1,"method":"ping","pad":"` + strings.Repeat("a", 512) + `"}`
	replies := sendRPC(t, srv, huge, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"latis_diff","arguments":{"range":"main..fix","pack":"hardening"}}}`)
	if len(replies) != 3 {
		t.Fatalf("expected 3 replies, got %d", len(replies))
	}
	if replies[0]["error"] == nil || int(replies[0]["error"].(map[string]any)["code"].(float64)) != -32600 {
		t.Fatalf("expected -32600 oversized error, got %+v", replies[0])
	}
	if replies[1]["result"] == nil {
		t.Fatalf("expected server to keep serving after oversized request, got %+v", replies[1])
	}
	truncPayload, isErr := toolJSON(t, replies[2])
	if isErr || truncPayload["truncated"] != true {
		t.Fatalf("expected truncated response fallback, got err=%v payload=%+v", isErr, truncPayload)
	}
}
