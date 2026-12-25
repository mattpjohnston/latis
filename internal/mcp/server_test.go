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
	res2 := replies[2]["result"].(map[string]any)
	rawText2 := res2["content"].([]any)[0].(map[string]any)["text"].(string)
	if len(rawText2) > 128 {
		t.Fatalf("expected truncated fallback <= 128 bytes, got %d bytes: %s", len(rawText2), rawText2)
	}
	truncPayload, isErr := toolJSON(t, replies[2])
	if isErr || truncPayload["truncated"] != true {
		t.Fatalf("expected truncated response fallback, got err=%v payload=%+v", isErr, truncPayload)
	}

	// Minimum supported response limit is enforced in NewServer.
	for _, badLimit := range []int{-1, 1, 16, 17, mcp.MinResponseBytes - 1} {
		if _, badErr := mcp.NewServer(mcp.Config{RepoRoot: repoDir, MaxResponseBytes: badLimit}); badErr == nil {
			t.Fatalf("expected NewServer to reject MaxResponseBytes=%d", badLimit)
		}
	}

	// At MinResponseBytes (64), both normal and error payloads stay strictly bounded.
	minSrv, minErr := mcp.NewServer(mcp.Config{RepoRoot: repoDir, MaxResponseBytes: mcp.MinResponseBytes})
	if minErr != nil {
		t.Fatalf("expected NewServer to accept MinResponseBytes=%d: %v", mcp.MinResponseBytes, minErr)
	}
	longTool := strings.Repeat("x", 200)
	minReplies := sendRPC(
		t,
		minSrv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latis_diff","arguments":{"range":"main..fix","pack":"hardening"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"`+longTool+`","arguments":{}}}`,
	)
	if len(minReplies) != 2 {
		t.Fatalf("expected 2 replies from minSrv, got %d", len(minReplies))
	}
	for i, reply := range minReplies {
		res := reply["result"].(map[string]any)
		raw := res["content"].([]any)[0].(map[string]any)["text"].(string)
		if len(raw) > mcp.MinResponseBytes {
			t.Fatalf("reply %d exceeded MinResponseBytes (%d > %d): %s", i, len(raw), mcp.MinResponseBytes, raw)
		}
		payload, errFlag := toolJSON(t, reply)
		if payload["truncated"] != true {
			t.Fatalf("reply %d expected truncated=true, got %+v", i, payload)
		}
		if i == 1 && !errFlag {
			t.Fatalf("expected oversized error response to preserve isError=true, got %+v", reply)
		}
	}
}

func TestMCPJSONRPC2Conformance(t *testing.T) {
	repoDir, _ := initMCPRepo(t)
	srv, err := mcp.NewServer(mcp.Config{RepoRoot: repoDir})
	if err != nil {
		t.Fatal(err)
	}

	var in bytes.Buffer
	lines := []string{
		`{"jsonrpc":"2.0","method":"ping"}`,           // notification (absent id) -> no reply
		`{"jsonrpc":"2.0","id":1,"method":123}`,       // valid JSON, numeric method -> -32600
		`{"jsonrpc":"2.0","id":true,"method":"ping"}`, // invalid id -> -32600
		`[]`,                                  // empty batch -> -32600
		`[{"jsonrpc":"2.0","method":"ping"}]`, // notification-only batch -> no reply
		`[{"jsonrpc":"2.0","id":10,"method":"ping"},{"jsonrpc":"2.0","method":"x"}]`, // mixed batch -> 1-elem array
		`123`,       // non-object value -> -32600
		`{bad json`, // syntax error -> -32700
	}
	for _, l := range lines {
		in.WriteString(l + "\n")
	}
	var out bytes.Buffer
	if err := srv.Serve(t.Context(), &in, &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	outLines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(outLines) != 6 {
		t.Fatalf("expected 6 JSON-RPC reply lines, got %d:\n%s", len(outLines), out.String())
	}

	// Check error codes on lines 0, 1, 2, 4, 5.
	wantCode := func(idx int, code int) {
		t.Helper()
		var obj map[string]any
		if err := json.Unmarshal([]byte(outLines[idx]), &obj); err != nil {
			t.Fatalf("line %d invalid JSON %q: %v", idx, outLines[idx], err)
		}
		errMap, ok := obj["error"].(map[string]any)
		if !ok || int(errMap["code"].(float64)) != code {
			t.Fatalf("line %d expected error code %d, got %+v", idx, code, obj)
		}
	}
	wantCode(0, -32600)
	wantCode(1, -32600)
	wantCode(2, -32600)
	var batch []map[string]any
	if err := json.Unmarshal([]byte(outLines[3]), &batch); err != nil || len(batch) != 1 || int(batch[0]["id"].(float64)) != 10 {
		t.Fatalf("line 3 expected 1-element batch reply for id=10, got %q (err=%v)", outLines[3], err)
	}
	wantCode(4, -32600)
	wantCode(5, -32700)
}

func TestMCPVerifyStepRejectsUnknownRuleID(t *testing.T) {
	repoDir, _ := initMCPRepo(t)
	badPlan := `{"pack":"hardening","steps":[{"id":"custom","files":["edge/nginx.conf"],"rules":["LATIS-HARD-01"]}]}`
	if wErr := os.WriteFile(filepath.Join(repoDir, "bad-plan.json"), []byte(badPlan), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	srv, err := mcp.NewServer(mcp.Config{RepoRoot: repoDir})
	if err != nil {
		t.Fatal(err)
	}
	replies := sendRPC(
		t,
		srv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"base":"main","head":"fix","pack":"hardening","targets":["edge/"],"rules":["LATIS-HARD-01"]}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"base":"main","head":"fix","pack":"hardening","targets":["edge/"],"rules":[""]}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"base":"main","head":"fix","pack":"hardening","targets":["edge/"],"rules":[" "]}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"base":"main","head":"fix","pack":"hardening","targets":["edge/"],"rules":["","LATIS-HARD-001"]}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"base":"main","head":"fix","plan_path":"bad-plan.json","step_id":"custom"}}}`,
	)
	if len(replies) != 5 {
		t.Fatalf("expected 5 replies, got %d", len(replies))
	}
	for i, reply := range replies {
		payload, isErr := toolJSON(t, reply)
		if !isErr {
			t.Fatalf("reply %d expected isError=true for invalid rule ID, got %+v", i, payload)
		}
		errMsg, _ := payload["error"].(string)
		if !strings.Contains(errMsg, "unknown rule ID") {
			t.Fatalf("reply %d expected unknown rule ID error message, got %q", i, errMsg)
		}
	}
}

func TestMCPDiffDefaultsAndEffectiveDecisionParity(t *testing.T) {
	repoDir := t.TempDir()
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
	run("init", "-b", "main")
	write("nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	write("deploy/Dockerfile.legacy", "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n")
	run("add", ".")
	run("commit", "-m", "base")
	run("checkout", "-b", "feat")
	write("nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	run("commit", "-am", "upgrade without openssl bump")

	srv, err := mcp.NewServer(mcp.Config{RepoRoot: repoDir, Pack: model.PackPQC})
	if err != nil {
		t.Fatal(err)
	}
	replies := sendRPC(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latis_diff","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"latis_diff","arguments":{"fail_on_compat":true}}}`,
	)
	if len(replies) != 2 {
		t.Fatalf("expected 2 replies, got %d", len(replies))
	}

	defPayload, isErr := toolJSON(t, replies[0])
	if isErr {
		t.Fatalf("default latis_diff failed: %+v", defPayload)
	}
	if defPayload["range"] != "main..HEAD" {
		t.Fatalf("expected default range main..HEAD, got %v", defPayload["range"])
	}
	if defPayload["gate_status"] != "PASS" || defPayload["decision"] != "PASS" {
		t.Fatalf("expected default compat-only gate_status=PASS decision=PASS, got %+v", defPayload)
	}
	if defPayload["base_sha"] == "" || defPayload["head_sha"] == "" {
		t.Fatalf("expected resolved base_sha and head_sha, got %+v", defPayload)
	}
	evalOpts, _ := defPayload["evaluated_options"].(map[string]any)
	if evalOpts["fail_on_compat"] != false {
		t.Fatalf("expected default fail_on_compat=false, got %+v", evalOpts)
	}

	strictPayload, isErr := toolJSON(t, replies[1])
	if isErr {
		t.Fatalf("strict latis_diff failed: %+v", strictPayload)
	}
	if strictPayload["gate_status"] != "PASS" || strictPayload["decision"] != "FAIL" {
		t.Fatalf("expected fail_on_compat=true gate_status=PASS decision=FAIL, got %+v", strictPayload)
	}
	reasons, _ := strictPayload["blocking_reasons"].([]any)
	if len(reasons) != 1 || reasons[0] != "compat_issues" {
		t.Fatalf("expected blocking_reasons=[compat_issues], got %+v", strictPayload["blocking_reasons"])
	}
}
