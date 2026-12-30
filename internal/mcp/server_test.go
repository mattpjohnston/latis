package mcp_test

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mattpjohnston/latis/internal/mcp"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/receipt"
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
	if len(tools) != 7 {
		t.Fatalf("expected 7 read-only/verification tools, got %d", len(tools))
	}
	sawReceiptVerify := false
	for _, rawT := range tools {
		toolMap := rawT.(map[string]any)
		name := toolMap["name"].(string)
		if name == "latis_receipt_verify" {
			sawReceiptVerify = true
			props := toolMap["inputSchema"].(map[string]any)["properties"].(map[string]any)
			if props["public_key"] == nil || props["require_signature"] == nil {
				t.Fatalf("receipt verify schema is missing signature options: %+v", props)
			}
		}
		if name == "latis_verify_step" {
			schema := toolMap["inputSchema"].(map[string]any)
			props := schema["properties"].(map[string]any)
			if _, hasWriteFlag := props["receipt_path"]; hasWriteFlag {
				t.Fatalf("latis_verify_step must not expose ambient write parameter receipt_path: %+v", props)
			}
		}
		if strings.Contains(name, "write") || strings.Contains(name, "edit") || strings.Contains(name, "migrate") {
			t.Fatalf("unexpected ambient write tool %q", name)
		}
	}
	if !sawReceiptVerify {
		t.Fatalf("expected latis_receipt_verify in tools/list, got %+v", tools)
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

func TestMCPReceiptVerifyAndVerifyStepAntiDrift(t *testing.T) {
	repoDir, outsideDir := initMCPRepo(t)

	// Add a protected spec file on main and modify it on a separate drift branch for anti-drift verification.
	runGit := func(args ...string) {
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
	writeRepo := func(rel, body string) string {
		t.Helper()
		full := filepath.Join(repoDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return full
	}

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackHardening

	// Generate a canonical valid receipt for main..fix inside repoDir.
	validReceiptAbs := filepath.Join(repoDir, ".latis", "valid.receipt.json")
	vsRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:     repoDir,
		Policy:       pol,
		BaseRef:      "main",
		HeadRef:      "fix",
		Targets:      []string{"nginx.conf"},
		Rules:        []model.RuleID{policy.RuleHardeningWAF},
		NoExec:       true,
		ReceiptPath:  validReceiptAbs,
		LatisVersion: "0.4.0-mcp-test",
	})
	if err != nil || vsRep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("RunVerifyStep valid receipt failed: err=%v rep=%+v", err, vsRep)
	}

	// Write a tampered receipt inside repoDir.
	rawValid, err := os.ReadFile(validReceiptAbs)
	if err != nil {
		t.Fatal(err)
	}
	tamperedRcpt, err := receipt.ParseReceipt(rawValid)
	if err != nil {
		t.Fatal(err)
	}
	tamperedRcpt.Policy = string(policy.ProfileCNSA20)
	tamperedBytes, err := json.MarshalIndent(tamperedRcpt, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeRepo(".latis/tampered.receipt.json", string(tamperedBytes)+"\n")

	// Write a receipt with an environmental verify command to prove MCP receipt replay stays strictly passive.
	marker := filepath.Join(outsideDir, "receipt-replay-exec-marker")
	envPlanBytes, err := json.Marshal(plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackHardening,
		Steps: []plan.Step{{
			ID:         "w1-env",
			Wave:       1,
			Scope:      plan.ScopeRepoHardening,
			BaseBranch: "main",
			Branch:     "fix",
			Files:      []string{"nginx.conf"},
			Rules:      []model.RuleID{policy.RuleHardeningWAF},
			VerifyCmds: []string{"touch " + marker},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	envPlanPath := writeRepo(".latis/env-plan.json", string(envPlanBytes))
	envReceiptAbs := filepath.Join(repoDir, ".latis", "env.receipt.json")
	if _, envErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:     repoDir,
		Policy:       pol,
		PlanPath:     envPlanPath,
		StepID:       "w1-env",
		BaseRef:      "main",
		HeadRef:      "fix",
		NoExec:       false,
		ReceiptPath:  envReceiptAbs,
		LatisVersion: "0.4.0-mcp-test",
	}); envErr != nil {
		t.Fatalf("RunVerifyStep env receipt: %v", envErr)
	}
	// Remove marker created during receipt authoring so we can prove MCP replay never recreates it.
	_ = os.Remove(marker)

	// Prepare outside receipt/manifest + symlink escapes inside repoDir.
	outsideReceipt := filepath.Join(outsideDir, "outside.receipt.json")
	if wErr := os.WriteFile(outsideReceipt, rawValid, 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	outsideManifest := filepath.Join(outsideDir, "outside-manifest.json")
	if wErr := os.WriteFile(outsideManifest, []byte(`{"schema":"latis-required-checks/v1"}`), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	if sErr := os.Symlink(outsideReceipt, filepath.Join(repoDir, "escape-receipt.json")); sErr != nil {
		t.Fatal(sErr)
	}
	if sErr := os.Symlink(outsideManifest, filepath.Join(repoDir, "escape-manifest.json")); sErr != nil {
		t.Fatal(sErr)
	}

	// Prepare a confined required-checks manifest that protects formal/policy_invariants.smt2,
	// plus a branch that edits that protected spec file alongside hardening nginx.conf.
	runGit("checkout", "main")
	writeRepo("formal/policy_invariants.smt2", "; baseline invariant\n")
	runGit("add", "formal/policy_invariants.smt2")
	runGit("commit", "-m", "add formal invariant")
	runGit("checkout", "-b", "drift-spec")
	writeRepo("nginx.conf", `http {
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
	writeRepo("formal/policy_invariants.smt2", "; weakened invariant\n")
	runGit("add", "nginx.conf", "formal/policy_invariants.smt2")
	runGit("commit", "-m", "modify protected spec")
	runGit("checkout", "fix")

	writeRepo(".latis/protect-spec.json", `{
  "schema": "latis-required-checks/v1",
  "pack": "hardening",
  "required_checks": ["latis-diff", "spec-anti-drift"],
  "protected_spec_paths": ["formal/policy_invariants.smt2"]
}
`)

	// Even with AllowExec: true on the server, latis_receipt_verify MUST remain strictly passive.
	srv, err := mcp.NewServer(mcp.Config{
		RepoRoot:  repoDir,
		Pack:      model.PackHardening,
		Version:   "0.4.0-mcp-test",
		AllowExec: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	replies := sendRPC(t, srv,
		// 0: passive integrity check with require_verified=true, replay=false -> satisfied:false
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":".latis/valid.receipt.json","require_verified":true,"replay":false}}}`,
		// 1: replay=true, require_verified=true -> change_accepted:true, satisfied:true
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":".latis/valid.receipt.json","require_verified":true,"replay":true}}}`,
		// 2: tampered receipt -> isError:false, integrity:invalid, change_accepted:false, satisfied:false
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":".latis/tampered.receipt.json","require_verified":true}}}`,
		// 3: passive replay on environmental receipt -> environmental_skipped, marker not created
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":".latis/env.receipt.json","replay":true,"require_verified":true}}}`,
		// 4: empty receipt_path -> isError:true
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":""}}}`,
		// 5: traversal escape receipt_path -> isError:true
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":"../outside.receipt.json"}}}`,
		// 6: symlink escape receipt_path -> isError:true
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":"escape-receipt.json"}}}`,
		// 7: traversal escape required_manifest_path on latis_receipt_verify -> isError:true
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":".latis/valid.receipt.json","required_manifest_path":"../outside-manifest.json"}}}`,
		// 8: symlink escape required_manifest_path on latis_receipt_verify -> isError:true
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":".latis/valid.receipt.json","required_manifest_path":"escape-manifest.json"}}}`,
		// 9: latis_verify_step with confined required_manifest_path blocks protected-spec weakening
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"base":"main","head":"drift-spec","pack":"hardening","targets":["nginx.conf","formal/policy_invariants.smt2"],"required_manifest_path":".latis/protect-spec.json","allow_exec":false}}}`,
		// 10: latis_verify_step rejects symlink escape required_manifest_path -> isError:true
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"base":"main","head":"fix","pack":"hardening","required_manifest_path":"escape-manifest.json"}}}`,
		// 11: latis_verify_step rejects traversal escape required_manifest_path -> isError:true
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"base":"main","head":"fix","pack":"hardening","required_manifest_path":"../outside-manifest.json"}}}`,
	)
	if len(replies) != 12 {
		t.Fatalf("expected 12 replies, got %d", len(replies))
	}

	// 0: passive without replay -> satisfied: false.
	p0, err0 := toolJSON(t, replies[0])
	if err0 {
		t.Fatalf("passive latis_receipt_verify returned isError=true: %+v", p0)
	}
	if p0["integrity"] != "valid" || p0["git_binding"] != "valid" || p0["replay"] != "not_performed" ||
		p0["change_accepted"] != false || p0["require_verified"] != true || p0["satisfied"] != false {
		t.Fatalf("unexpected passive verify payload: %+v", p0)
	}

	// 1: replay:true -> change_accepted:true, satisfied:true.
	p1, err1 := toolJSON(t, replies[1])
	if err1 {
		t.Fatalf("replayed latis_receipt_verify returned isError=true: %+v", p1)
	}
	if p1["integrity"] != "valid" || p1["git_binding"] != "valid" || p1["replay"] != "matched" ||
		p1["change_accepted"] != true || p1["require_verified"] != true || p1["satisfied"] != true {
		t.Fatalf("unexpected replayed verify payload: %+v", p1)
	}

	// 2: tampered receipt -> isError:false, integrity:invalid.
	p2, err2 := toolJSON(t, replies[2])
	if err2 {
		t.Fatalf("tampered latis_receipt_verify should return structured result with isError=false, got %+v", p2)
	}
	if p2["integrity"] != "invalid" || p2["change_accepted"] != false || p2["satisfied"] != false {
		t.Fatalf("unexpected tampered verify payload: %+v", p2)
	}

	// 3: environmental receipt replay stays passive (marker never recreated).
	p3, err3 := toolJSON(t, replies[3])
	if err3 {
		t.Fatalf("environmental receipt replay returned isError=true: %+v", p3)
	}
	if p3["replay"] != "environmental_skipped" || p3["change_accepted"] != false || p3["satisfied"] != false {
		t.Fatalf("expected environmental_skipped + not accepted, got %+v", p3)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("latis_receipt_verify executed environmental command and created %s", marker)
	}

	// 4..8 and 10..11: input/confinement errors -> isError:true.
	for _, idx := range []int{4, 5, 6, 7, 8, 10, 11} {
		if payload, isErr := toolJSON(t, replies[idx]); !isErr {
			t.Fatalf("expected isError=true for reply index %d, got %+v", idx, payload)
		}
	}

	// 9: latis_verify_step with confined required_manifest_path catches protected spec modification.
	p9, err9 := toolJSON(t, replies[9])
	if err9 {
		t.Fatalf("latis_verify_step with confined manifest returned isError=true: %+v", p9)
	}
	if p9["verdict"] != "failed" {
		t.Fatalf("expected verdict=failed on protected spec modification, got %+v", p9)
	}
	checks, _ := p9["checks"].([]any)
	sawDriftFail := false
	for _, rawChk := range checks {
		chk, _ := rawChk.(map[string]any)
		if chk["name"] == "spec-anti-drift" && chk["passed"] == false {
			sawDriftFail = true
		}
	}
	if !sawDriftFail {
		t.Fatalf("expected failing spec-anti-drift check, got %+v", p9["checks"])
	}
}

func TestMCPAgentSecScanAndDiff(t *testing.T) {
	repoDir := t.TempDir()
	runGit := func(args ...string) {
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
	writeFile := func(rel, body string) {
		t.Helper()
		full := filepath.Join(repoDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	const basePolicy = `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file"],
  "write_globs": ["src/**"],
  "max_file_bytes": 65536,
  "max_tool_calls": 16
}
`
	const narrowPolicy = `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file"],
  "write_globs": ["src/app/**"],
  "max_file_bytes": 32768,
  "max_tool_calls": 8
}
`
	const expandPolicy = `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file", "write_file"],
  "write_globs": ["src/**", "ops/**"],
  "max_file_bytes": 65536,
  "max_tool_calls": 16
}
`

	runGit("init", "-b", "main")
	writeFile(".mcp.json", `{"mcpServers":{"remote":{"url":"http://mcp.example.com/sse"}}}`)
	writeFile(".latis/agent-policy.json", basePolicy)
	runGit("add", ".")
	runGit("commit", "-m", "base agent-sec repo")

	runGit("checkout", "-b", "narrow")
	writeFile(".latis/agent-policy.json", narrowPolicy)
	runGit("add", ".latis/agent-policy.json")
	runGit("commit", "-m", "narrow agent policy")

	runGit("checkout", "-b", "expand", "main")
	writeFile(".latis/agent-policy.json", expandPolicy)
	writeFile(".latis/mcp-manifest.json", `{"tools":[{"name":"write","inputSchema":{}}]}`)
	runGit("add", ".latis/agent-policy.json", ".latis/mcp-manifest.json")
	runGit("commit", "-m", "expand agent policy")
	runGit("checkout", "main")

	srv, err := mcp.NewServer(mcp.Config{RepoRoot: repoDir, Pack: model.PackAgentSec})
	if err != nil {
		t.Fatal(err)
	}
	replies := sendRPC(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"latis_scan","arguments":{"pack":"agent-sec"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"latis_scan","arguments":{"pack":"pqc"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"latis_diff","arguments":{"range":"main..narrow","pack":"agent-sec"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"latis_diff","arguments":{"range":"main..expand","pack":"agent-sec"}}}`,
	)
	if len(replies) != 5 {
		t.Fatalf("expected 5 replies, got %d", len(replies))
	}

	toolsList := replies[0]["result"].(map[string]any)["tools"].([]any)
	for _, rawT := range toolsList {
		tm := rawT.(map[string]any)
		name := tm["name"].(string)
		if name == "latis_scan" || name == "latis_diff" {
			props := tm["inputSchema"].(map[string]any)["properties"].(map[string]any)
			packDesc := props["pack"].(map[string]any)["description"].(string)
			if !strings.Contains(packDesc, "agent-sec") {
				t.Fatalf("%s pack schema description missing agent-sec: %q", name, packDesc)
			}
		}
	}

	scanAgentSec, isErr := toolJSON(t, replies[1])
	if isErr || scanAgentSec["pack"] != "agent-sec" || int(scanAgentSec["total_findings"].(float64)) == 0 {
		t.Fatalf("expected agent-sec scan findings, got err=%v payload=%+v", isErr, scanAgentSec)
	}
	scanPQC, isErr := toolJSON(t, replies[2])
	if isErr || scanPQC["pack"] != "pqc" || int(scanPQC["total_findings"].(float64)) != 0 {
		t.Fatalf("expected pqc scan to ignore agent-sec fixtures, got err=%v payload=%+v", isErr, scanPQC)
	}

	diffNarrow, isErr := toolJSON(t, replies[3])
	if isErr || diffNarrow["decision"] != "PASS" {
		t.Fatalf("expected narrowed policy diff PASS, got err=%v payload=%+v", isErr, diffNarrow)
	}
	narrowPolDiff, _ := diffNarrow["agent_policy_diff"].(map[string]any)
	if narrowPolDiff["outcome"] != "proven" {
		t.Fatalf("expected narrowed agent_policy_diff outcome=proven, got %+v", diffNarrow["agent_policy_diff"])
	}

	diffExpand, isErr := toolJSON(t, replies[4])
	if isErr || diffExpand["decision"] != "FAIL" {
		t.Fatalf("expected expanded policy diff FAIL, got err=%v payload=%+v", isErr, diffExpand)
	}
	manifest, _ := diffExpand["mcp_manifest_diff"].(map[string]any)
	if manifest["relation"] != "expanded" || diffNarrow["mcp_manifest_diff"] != nil {
		t.Fatalf("unexpected manifest projection: expand=%v narrow=%v", manifest, diffNarrow["mcp_manifest_diff"])
	}
	expandPolDiff, _ := diffExpand["agent_policy_diff"].(map[string]any)
	if expandPolDiff["outcome"] != "disproven" || expandPolDiff["counterexample"] == nil {
		t.Fatalf("expected expanded agent_policy_diff outcome=disproven with counterexample, got %+v", diffExpand["agent_policy_diff"])
	}
}

func TestMCPReceiptVerifyValidAndSatisfiedSemantics(t *testing.T) {
	repoDir, _ := initMCPRepo(t)
	runGit := func(args ...string) {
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
	writeRepo := func(rel, body string) {
		t.Helper()
		full := filepath.Join(repoDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackHardening

	// 1. Valid canonical receipt for main..fix.
	validPath := filepath.Join(repoDir, ".latis", "valid.receipt.json")
	if _, vErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:     repoDir,
		Policy:       pol,
		BaseRef:      "main",
		HeadRef:      "fix",
		Targets:      []string{"nginx.conf"},
		Rules:        []model.RuleID{policy.RuleHardeningWAF},
		NoExec:       true,
		ReceiptPath:  validPath,
		LatisVersion: "0.4.0-test",
	}); vErr != nil {
		t.Fatalf("RunVerifyStep valid receipt: %v", vErr)
	}

	rawValid, err := os.ReadFile(validPath)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Tampered receipt (mutated policy without recomputing receipt_id).
	tampered, err := receipt.ParseReceipt(rawValid)
	if err != nil {
		t.Fatal(err)
	}
	tampered.Policy = string(policy.ProfileCNSA20)
	tamperedBytes, err := json.MarshalIndent(tampered, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeRepo(".latis/tampered.receipt.json", string(tamperedBytes)+"\n")

	// 3. Intact receipt with invalid git binding (forged commit SHA, recomputed receipt_id).
	badGit, err := receipt.ParseReceipt(rawValid)
	if err != nil {
		t.Fatal(err)
	}
	badGit.HeadCommitSHA = strings.Repeat("a", 40)
	badGit.ReceiptID = ""
	badGit.Signature = nil
	recomputedID, err := receipt.CanonicalDigest(badGit)
	if err != nil {
		t.Fatal(err)
	}
	badGit.ReceiptID = recomputedID
	badGitBytes, err := json.MarshalIndent(badGit, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeRepo(".latis/bad-git.receipt.json", string(badGitBytes)+"\n")

	// 4. Intact receipt on a branch with spec drift when verified against protect-spec manifest.
	runGit("checkout", "main")
	writeRepo("formal/spec.smt2", "; baseline\n")
	runGit("add", "formal/spec.smt2")
	runGit("commit", "-m", "add formal spec")
	runGit("checkout", "-b", "drift-branch")
	writeRepo("nginx.conf", `http {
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
	writeRepo("formal/spec.smt2", "; weakened\n")
	runGit("add", "nginx.conf", "formal/spec.smt2")
	runGit("commit", "-m", "weaken formal spec")
	runGit("checkout", "fix")

	driftReceiptPath := filepath.Join(repoDir, ".latis", "drift.receipt.json")
	if _, dErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:     repoDir,
		Policy:       pol,
		BaseRef:      "main",
		HeadRef:      "drift-branch",
		Targets:      []string{"nginx.conf", "formal/spec.smt2"},
		Rules:        []model.RuleID{policy.RuleHardeningWAF},
		NoExec:       true,
		ReceiptPath:  driftReceiptPath,
		LatisVersion: "0.4.0-test",
	}); dErr != nil {
		t.Fatalf("RunVerifyStep drift receipt: %v", dErr)
	}
	writeRepo(".latis/protect-spec.json", `{
  "schema": "latis-required-checks/v1",
  "pack": "hardening",
  "required_checks": ["latis-diff", "spec-anti-drift"],
  "protected_spec_paths": ["formal/spec.smt2"]
}
`)

	srv, err := mcp.NewServer(mcp.Config{RepoRoot: repoDir, Pack: model.PackHardening})
	if err != nil {
		t.Fatal(err)
	}

	replies := sendRPC(t, srv,
		// 0: tampered + require_verified=false -> valid:false, satisfied:false
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":".latis/tampered.receipt.json","require_verified":false}}}`,
		// 1: spec-drift + require_verified=false -> valid:false, satisfied:false
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":".latis/drift.receipt.json","required_manifest_path":".latis/protect-spec.json","require_verified":false}}}`,
		// 2: invalid git binding + require_verified=false -> valid:false, satisfied:false
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":".latis/bad-git.receipt.json","require_verified":false}}}`,
		// 3: valid un-replayed + require_verified=false -> valid:true, satisfied:true
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":".latis/valid.receipt.json","require_verified":false}}}`,
		// 4: valid un-replayed + require_verified=true -> valid:true, satisfied:false
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":".latis/valid.receipt.json","require_verified":true}}}`,
	)
	if len(replies) != 5 {
		t.Fatalf("expected 5 replies, got %d", len(replies))
	}

	check := func(idx int, label string, wantValid, wantSatisfied bool) map[string]any {
		t.Helper()
		payload, isErr := toolJSON(t, replies[idx])
		if isErr {
			t.Fatalf("%s: unexpected isError=true: %+v", label, payload)
		}
		if payload["valid"] != wantValid || payload["satisfied"] != wantSatisfied {
			t.Fatalf("%s: got valid=%v satisfied=%v, want valid=%v satisfied=%v (payload=%+v)",
				label, payload["valid"], payload["satisfied"], wantValid, wantSatisfied, payload)
		}
		return payload
	}

	pTampered := check(0, "tampered", false, false)
	if pTampered["integrity"] != string(receipt.IntegrityInvalid) {
		t.Fatalf("expected integrity=invalid on tampered receipt, got %+v", pTampered)
	}
	pDrift := check(1, "spec-drift", false, false)
	if pDrift["integrity"] != string(receipt.IntegrityValid) || pDrift["spec_drift"] == nil {
		t.Fatalf("expected intact receipt with spec_drift populated, got %+v", pDrift)
	}
	pBadGit := check(2, "bad-git-binding", false, false)
	if pBadGit["integrity"] != string(receipt.IntegrityValid) || pBadGit["git_binding"] != string(receipt.GitBindingInvalid) {
		t.Fatalf("expected integrity=valid git_binding=invalid, got %+v", pBadGit)
	}
	check(3, "valid-unreplayed-lenient", true, true)
	pStrict := check(4, "valid-unreplayed-strict", true, false)
	if pStrict["change_accepted"] != false {
		t.Fatalf("expected change_accepted=false without replay, got %+v", pStrict)
	}
}

func TestMCPReceiptSignatureAndKeyConfinement(t *testing.T) {
	repoDir, outsideDir := initMCPRepo(t)
	pol, policyErr := policy.Default("")
	if policyErr != nil {
		t.Fatal(policyErr)
	}
	pol.Pack = model.PackHardening
	receiptPath := filepath.Join(repoDir, "receipt.json")
	if _, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    repoDir,
		Policy:      pol,
		BaseRef:     "main",
		HeadRef:     "fix",
		Targets:     []string{"nginx.conf"},
		Rules:       []model.RuleID{policy.RuleHardeningWAF},
		NoExec:      true,
		ReceiptPath: receiptPath,
	}); runErr != nil {
		t.Fatal(runErr)
	}
	raw, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	r, err := receipt.ParseReceipt(raw)
	if err != nil {
		t.Fatal(err)
	}
	privatePEM, publicPEM, _, err := receipt.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := receipt.ParsePrivateKey(privatePEM)
	if err != nil {
		t.Fatal(err)
	}
	if signErr := receipt.SignReceipt(r, privateKey); signErr != nil {
		t.Fatal(signErr)
	}
	if writeErr := migrate.WriteReceiptAtomic(filepath.Join(repoDir, "signed.json"), r); writeErr != nil {
		t.Fatal(writeErr)
	}
	if writeErr := os.WriteFile(filepath.Join(repoDir, "trusted.pem"), publicPEM, 0o644); writeErr != nil {
		t.Fatal(writeErr)
	}
	outsideKey := filepath.Join(outsideDir, "outside.pem")
	if writeErr := os.WriteFile(outsideKey, publicPEM, 0o644); writeErr != nil {
		t.Fatal(writeErr)
	}
	keysDir := filepath.Join(repoDir, "keys")
	if mkdirErr := os.Mkdir(keysDir, 0o750); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	if linkErr := os.Symlink(outsideKey, filepath.Join(keysDir, "escape.pem")); linkErr != nil {
		t.Fatal(linkErr)
	}

	srv, err := mcp.NewServer(mcp.Config{RepoRoot: repoDir, Pack: model.PackHardening})
	if err != nil {
		t.Fatal(err)
	}
	replies := sendRPC(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":"signed.json","public_key":"trusted.pem","require_signature":true,"require_verified":true}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":"signed.json","replay":true}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":"receipt.json","require_signature":true,"replay":true}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":"signed.json","public_key":"keys/escape.pem"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":"signed.json","public_key":"keys"}}}`,
	)
	for i, status := range []string{"verified", "rejected", "required"} {
		payload, isErr := toolJSON(t, replies[i])
		accepted := status == "verified"
		if isErr || payload["signature_status"] != status || payload["valid"] != accepted ||
			payload["satisfied"] != accepted || payload["change_accepted"] != accepted {
			t.Errorf("signature %s: isError=%v, payload=%+v", status, isErr, payload)
		}
	}
	for _, response := range replies[3:] {
		if payload, isErr := toolJSON(t, response); !isErr {
			t.Errorf("escaped public key was accessible: %+v", payload)
		}
	}
}

func TestMCPStrictArgumentsSchemaAndErrorCodes(t *testing.T) {
	repoDir, _ := initMCPRepo(t)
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
		}},
	}
	planBytes, _ := json.Marshal(planObj)
	if err := os.WriteFile(filepath.Join(repoDir, "plan.json"), planBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	srv, err := mcp.NewServer(mcp.Config{
		RepoRoot:   repoDir,
		Pack:       model.PackHardening,
		AllowExec:  false,
		AllowProbe: false,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify all 7 tool schemas declare additionalProperties: false and latis_probe documents --allow-probe/--allow-exec.
	listReplies := sendRPC(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	tools := listReplies[0]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 7 {
		t.Fatalf("expected 7 tools, got %d", len(tools))
	}
	for _, rawT := range tools {
		tm := rawT.(map[string]any)
		name := tm["name"].(string)
		schema := tm["inputSchema"].(map[string]any)
		addl, hasAddl := schema["additionalProperties"]
		if !hasAddl || addl != false {
			t.Fatalf("tool %q inputSchema must set additionalProperties: false, got %+v", name, schema)
		}
		if name == "latis_probe" {
			desc := tm["description"].(string)
			if !strings.Contains(desc, "--allow-probe") || !strings.Contains(desc, "--allow-exec") {
				t.Fatalf("latis_probe description must document --allow-probe and --allow-exec, got %q", desc)
			}
		}
	}

	// Strict unknown-field rejections, type sanitization, and error_code coverage.
	cases := []struct {
		name           string
		req            string
		wantCode       string
		wantContains   []string
		wantNotContain []string
	}{
		{
			name:         "verify_step_rejects_step_alias",
			req:          `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"step":"w1-nginx"}}}`,
			wantCode:     "invalid_argument",
			wantContains: []string{`unknown argument "step"`, "step_id", "plan_path"},
		},
		{
			name:         "verify_step_rejects_plan_alias",
			req:          `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"plan":"plan.json"}}}`,
			wantCode:     "invalid_argument",
			wantContains: []string{`unknown argument "plan"`, "plan_path"},
		},
		{
			name:         "verify_step_rejects_required_manifest_alias",
			req:          `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"required_manifest":"m.json"}}}`,
			wantCode:     "invalid_argument",
			wantContains: []string{`unknown argument "required_manifest"`, "required_manifest_path"},
		},
		{
			name:         "diff_rejects_base_and_head",
			req:          `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"latis_diff","arguments":{"base":"main","head":"fix"}}}`,
			wantCode:     "invalid_argument",
			wantContains: []string{`unknown argument "base"`, "range"},
		},
		{
			name:         "scan_rejects_path",
			req:          `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"latis_scan","arguments":{"path":"nginx.conf"}}}`,
			wantCode:     "invalid_argument",
			wantContains: []string{`unknown argument "path"`, "subpath"},
		},
		{
			name:         "scan_rejects_sub_path",
			req:          `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"latis_scan","arguments":{"sub_path":"nginx.conf"}}}`,
			wantCode:     "invalid_argument",
			wantContains: []string{`unknown argument "sub_path"`, "subpath"},
		},
		{
			name:         "receipt_verify_rejects_allow_exec",
			req:          `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":"plan.json","allow_exec":true}}}`,
			wantCode:     "invalid_argument",
			wantContains: []string{`unknown argument "allow_exec"`, "receipt_path"},
		},
		{
			name:         "scan_rejects_duplicate_key",
			req:          `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"latis_scan","arguments":{"limit":5,"limit":10}}}`,
			wantCode:     "invalid_argument",
			wantContains: []string{`duplicate argument "limit"`},
		},
		{
			name:           "scan_sanitizes_limit_type_error",
			req:            `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"latis_scan","arguments":{"limit":"5"}}}`,
			wantCode:       "invalid_argument",
			wantContains:   []string{`invalid argument "limit": expected integer`},
			wantNotContain: []string{"Go struct field", "cannot unmarshal"},
		},
		{
			name:           "probe_sanitizes_bool_type_error",
			req:            `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"latis_probe","arguments":{"discover_only":"false"}}}`,
			wantCode:       "invalid_argument",
			wantContains:   []string{`invalid argument "discover_only": expected boolean`},
			wantNotContain: []string{"Go struct field", "cannot unmarshal"},
		},
		{
			name:           "verify_step_sanitizes_slice_type_error",
			req:            `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"targets":"nginx.conf"}}}`,
			wantCode:       "invalid_argument",
			wantContains:   []string{`invalid argument "targets": expected array of strings`},
			wantNotContain: []string{"Go struct field", "cannot unmarshal"},
		},
		{
			name:         "non_object_arguments_rejected",
			req:          `{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"latis_scan","arguments":[1,2,3]}}`,
			wantCode:     "invalid_argument",
			wantContains: []string{"expected JSON object"},
		},
		{
			name:         "exec_disabled_error_code",
			req:          `{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"base":"main","head":"fix","allow_exec":true}}}`,
			wantCode:     "exec_disabled",
			wantContains: []string{"--allow-exec"},
		},
		{
			name:         "network_disabled_error_code",
			req:          `{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"latis_probe","arguments":{"discover_only":false,"targets":["tls://example.com:443"]}}}`,
			wantCode:     "network_disabled",
			wantContains: []string{"--allow-probe", "--allow-exec"},
		},
		{
			name:         "path_escape_traversal_error_code",
			req:          `{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"latis_scan","arguments":{"subpath":"../outside"}}}`,
			wantCode:     "path_escape",
			wantContains: []string{"escapes repository root"},
		},
		{
			name:         "path_escape_symlink_error_code",
			req:          `{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"latis_scan","arguments":{"subpath":"escape.conf"}}}`,
			wantCode:     "path_escape",
			wantContains: []string{"escapes repository root"},
		},
		{
			name:         "unknown_tool_error_code",
			req:          `{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"latis_does_not_exist","arguments":{}}}`,
			wantCode:     "unknown_tool",
			wantContains: []string{"unknown tool"},
		},
		{
			name:         "bad_git_ref_option_injection_error_code",
			req:          `{"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"latis_diff","arguments":{"range":"--all..HEAD"}}}`,
			wantCode:     "bad_git_ref",
			wantContains: []string{"leading '-'"},
		},
		{
			name:         "bad_git_ref_missing_branch_error_code",
			req:          `{"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"latis_diff","arguments":{"range":"no-such-branch..HEAD"}}}`,
			wantCode:     "bad_git_ref",
			wantContains: []string{"no-such-branch"},
		},
		{
			name:         "step_not_found_error_code",
			req:          `{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"plan_path":"plan.json","step_id":"missing-step","base":"main","head":"fix"}}}`,
			wantCode:     "step_not_found",
			wantContains: []string{"not found in remediation plan"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			replies := sendRPC(t, srv, tc.req)
			if len(replies) != 1 {
				t.Fatalf("expected 1 reply, got %d", len(replies))
			}
			payload, isErr := toolJSON(t, replies[0])
			if !isErr {
				t.Fatalf("expected isError=true, got %+v", payload)
			}
			if payload["error_code"] != tc.wantCode {
				t.Fatalf("error_code = %v, want %q (payload=%+v)", payload["error_code"], tc.wantCode, payload)
			}
			errMsg, _ := payload["error"].(string)
			for _, sub := range tc.wantContains {
				if !strings.Contains(errMsg, sub) {
					t.Errorf("error %q missing expected substring %q", errMsg, sub)
				}
			}
			for _, bad := range tc.wantNotContain {
				if strings.Contains(errMsg, bad) {
					t.Errorf("error %q unexpectedly contains raw Go detail %q", errMsg, bad)
				}
			}
		})
	}
}

func TestMCPProbeNetworkGuardAndExternalSSRF(t *testing.T) {
	repoDir, _ := initMCPRepo(t)

	var httpHits atomic.Int32
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer httpSrv.Close()

	var sshHits atomic.Int32
	sshLn, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sshLn.Close() }()
	go func() {
		for {
			c, aErr := sshLn.Accept()
			if aErr != nil {
				return
			}
			sshHits.Add(1)
			_ = c.Close()
		}
	}()

	// 1. Passive MCP server rejects discover_only=false without dialing.
	passiveSrv, err := mcp.NewServer(mcp.Config{
		RepoRoot:   repoDir,
		Pack:       model.PackHardening,
		AllowExec:  false,
		AllowProbe: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	passiveReplies := sendRPC(t, passiveSrv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latis_probe","arguments":{"discover_only":false,"targets":["tls://`+httpSrv.Listener.Addr().String()+`"]}}}`,
	)
	pPassive, isErr := toolJSON(t, passiveReplies[0])
	if !isErr || pPassive["error_code"] != "network_disabled" {
		t.Fatalf("expected passive network_disabled error, got isErr=%v payload=%+v", isErr, pPassive)
	}
	if httpHits.Load() != 0 {
		t.Fatalf("passive MCP server dialed live target (%d hits)", httpHits.Load())
	}

	// 2. AllowProbe=true enables live probing (without enabling AllowExec) and enforces
	// external SSRF blocking on loopback/private + unconditional IMDS blocking.
	probeSrv, err := mcp.NewServer(mcp.Config{
		RepoRoot:   repoDir,
		Pack:       model.PackAll,
		AllowExec:  false,
		AllowProbe: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	probeReplies := sendRPC(t, probeSrv,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"base":"main","head":"fix","allow_exec":true}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"latis_probe","arguments":{"discover_only":false,"vantage":"external","targets":["tls://`+httpSrv.Listener.Addr().String()+`","ssh://`+sshLn.Addr().String()+`","tls://169.254.169.254:80","ssh://169.254.169.254:22","tls://metadata.google.internal:443","jwks://169.254.169.254/keys"]}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"latis_probe","arguments":{"discover_only":false,"vantage":"internal","targets":["tls://169.254.169.254:80","ssh://169.254.169.254:22"]}}}`,
	)
	if len(probeReplies) != 4 {
		t.Fatalf("expected 4 replies, got %d", len(probeReplies))
	}

	info := probeReplies[0]["result"].(map[string]any)["serverInfo"].(map[string]any)
	if info["execution_mode"] != "passive" || info["probe_enabled"] != true {
		t.Fatalf("unexpected serverInfo for AllowProbe server: %+v", info)
	}

	execDenied, execErr := toolJSON(t, probeReplies[1])
	if !execErr || execDenied["error_code"] != "exec_disabled" {
		t.Fatalf("AllowProbe must not enable AllowExec, got isErr=%v payload=%+v", execErr, execDenied)
	}

	extProbe, extErr := toolJSON(t, probeReplies[2])
	if extErr {
		t.Fatalf("expected structured probe report with refused targets, got isError=true: %+v", extProbe)
	}
	if int(extProbe["reachable"].(float64)) != 0 || int(extProbe["unreachable"].(float64)) != 6 {
		t.Fatalf("expected 0 reachable / 6 refused under MCP external vantage, got %+v", extProbe)
	}
	if httpHits.Load() != 0 || sshHits.Load() != 0 {
		t.Fatalf("MCP external vantage dialed loopback listeners: http=%d ssh=%d", httpHits.Load(), sshHits.Load())
	}

	intProbe, intErr := toolJSON(t, probeReplies[3])
	if intErr {
		t.Fatalf("expected structured probe report for internal IMDS check, got isError=true: %+v", intProbe)
	}
	if int(intProbe["reachable"].(float64)) != 0 || int(intProbe["unreachable"].(float64)) != 2 {
		t.Fatalf("expected IMDS targets to remain blocked under internal vantage, got %+v", intProbe)
	}
}

func TestMCPPaginationExclusionCountsAndUnifiedAuditStatus(t *testing.T) {
	t.Parallel()
	repoDir := t.TempDir()
	runGit := func(args ...string) {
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
	writeFile := func(rel, body string) {
		t.Helper()
		full := filepath.Join(repoDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	runGit("init", "-b", "main")
	writeFile("clean.go", "package demo\nfunc OK() {}\n")
	writeFile("go.mod", "module example.com/demo\n\ngo 1.22\n")
	writeFile("nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	writeFile("nginx/exempt.conf", "server {\n  ssl_protocols TLSv1.2; # latis-exempt: legacy partner\n}\n")
	writeFile("pkg/tls_test.go", "package pkg\nimport \"crypto/tls\"\nfunc f() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }\n")
	writeFile("ssh/sshd_config", "KexAlgorithms curve25519-sha256\nHostKeyAlgorithms rsa-sha2-256\n")
	runGit("add", ".")
	runGit("commit", "-m", "base")

	// Downgrade branch with multiple regressions and compat warning for latis_diff pagination.
	runGit("checkout", "-b", "downgrade")
	writeFile("nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	writeFile("deploy/Dockerfile", "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n")
	writeFile("app/jwt.py", "import jwt\ntoken = jwt.encode({}, 'k', algorithm='RS256')\n")
	runGit("add", ".")
	runGit("commit", "-m", "downgrades")
	runGit("checkout", "main")

	// Populate feedback ledger (1 active waiver, 1 expired waiver) and audit-state ledger (1 clean file + 1 manual assertion).
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	// Discover exact fingerprints from a live scan before adding waivers.
	srvInit, err := mcp.NewServer(mcp.Config{RepoRoot: repoDir, Policy: pol, Pack: model.PackPQC})
	if err != nil {
		t.Fatal(err)
	}
	initialScanReplies := sendRPC(t, srvInit, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latis_scan","arguments":{"pack":"pqc"}}}`)
	initScanPayload, initErr := toolJSON(t, initialScanReplies[0])
	if initErr {
		t.Fatalf("initial latis_scan failed: %+v", initScanPayload)
	}
	rawFindings := initScanPayload["findings"].([]any)
	if len(rawFindings) < 2 {
		t.Fatalf("expected >=2 findings in initial scan, got %+v", rawFindings)
	}
	var baseFpKex, baseFpDep model.Fingerprint
	for _, rf := range rawFindings {
		fm := rf.(map[string]any)
		switch model.RuleID(fm["rule_id"].(string)) {
		case policy.RuleSSHKEX:
			baseFpKex = model.Fingerprint(fm["fingerprint"].(string))
		case policy.RuleDepFloor:
			baseFpDep = model.Fingerprint(fm["fingerprint"].(string))
		}
	}
	if baseFpKex == "" || baseFpDep == "" {
		t.Fatalf("expected both LATIS-SSH-001 and LATIS-DEP-001 findings in initial scan, got %+v", rawFindings)
	}

	if _, fbErr := policy.UpdateFeedback(repoDir, func(l *policy.FeedbackLedger) error {
		if upErr := l.Upsert(policy.FeedbackEntry{
			Fingerprint: baseFpKex,
			Status:      model.FeedbackFalsePos,
			ExpiresAt:   "2099-01-01",
			Reason:      "active waiver",
		}); upErr != nil {
			return upErr
		}
		return l.Upsert(policy.FeedbackEntry{
			Fingerprint: baseFpDep,
			Status:      model.FeedbackUnimportant,
			ExpiresAt:   "2020-01-01",
			Reason:      "expired waiver",
		})
	}); fbErr != nil {
		t.Fatal(fbErr)
	}

	commitSHA := initScanPayload["commit_sha"].(string)
	if _, audErr := policy.UpdateAuditState(repoDir, func(l *policy.AuditStateLedger) error {
		l.Policy = pol.AuditScopeKey()
		l.CommitSHA = commitSHA
		if recErr := l.RecordFile(policy.AuditedFileRecord{
			File:          "clean.go",
			ContentSHA256: policy.ContentSHA256([]byte("package demo\nfunc OK() {}\n")),
			Policy:        pol.AuditScopeKey(),
			Clean:         true,
		}); recErr != nil {
			return recErr
		}
		return l.UpsertFinding(policy.AuditFindingRecord{
			Fingerprint:       baseFpDep,
			RuleID:            policy.RuleDepFloor,
			File:              "go.mod",
			Status:            model.AuditConfirmed,
			EvidenceSource:    model.EvidenceHuman,
			ManualAssertion:   true,
			Origin:            "manual",
			EvidenceCommitSHA: commitSHA,
			Reason:            "manual review",
		})
	}); audErr != nil {
		t.Fatal(audErr)
	}

	replies := sendRPC(t, srvInit,
		// 0: latis_scan exclusion counts
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latis_scan","arguments":{"pack":"pqc"}}}`,
		// 1: latis_plan default include_findings=false omits steps[*].findings
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"latis_plan","arguments":{"base":"main","pack":"pqc","limit":1,"offset":0}}}`,
		// 2: latis_plan include_findings=true + step_id filter
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"latis_plan","arguments":{"base":"main","pack":"pqc","include_findings":true,"step_id":"w1-runtime-floors"}}}`,
		// 3: latis_plan missing step_id -> step_not_found
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"latis_plan","arguments":{"base":"main","step_id":"no-such-step"}}}`,
		// 4: latis_plan unknown argument rejected (additionalProperties: false)
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"latis_plan","arguments":{"base":"main","extra_key":true}}}`,
		// 5: latis_diff paginated limit=1 offset=0
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"latis_diff","arguments":{"range":"main..downgrade","pack":"pqc","limit":1,"offset":0}}}`,
		// 6: latis_diff paginated limit=1 offset=1
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"latis_diff","arguments":{"range":"main..downgrade","pack":"pqc","limit":1,"offset":1}}}`,
		// 7: latis_audit_status unified summary + findings
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"latis_audit_status","arguments":{"limit":10,"offset":0}}}`,
	)
	if len(replies) != 8 {
		t.Fatalf("expected 8 replies, got %d", len(replies))
	}

	// 0: latis_scan exposes exempted_count, test_suppressed, feedback_muted, audit_skipped, expired_waivers.
	scanOut, isErr := toolJSON(t, replies[0])
	if isErr {
		t.Fatalf("latis_scan failed: %+v", scanOut)
	}
	if int(scanOut["exempted_count"].(float64)) < 1 ||
		int(scanOut["test_suppressed"].(float64)) < 1 ||
		int(scanOut["feedback_muted"].(float64)) != 1 ||
		int(scanOut["expired_waivers"].(float64)) != 1 {
		t.Fatalf("expected populated exclusion counts in latis_scan, got %+v", scanOut)
	}
	if _, hasAuditSkipped := scanOut["audit_skipped"]; !hasAuditSkipped {
		t.Fatalf("expected audit_skipped key in latis_scan output, got %+v", scanOut)
	}

	// 1: latis_plan default omits steps[*].findings and paginates steps.
	planCompact, isErr := toolJSON(t, replies[1])
	if isErr {
		t.Fatalf("compact latis_plan failed: %+v", planCompact)
	}
	if planCompact["include_findings"] != false || planCompact["truncated"] != true {
		t.Fatalf("expected include_findings=false and truncated=true for limit=1, got %+v", planCompact)
	}
	compactSteps := planCompact["steps"].([]any)
	if len(compactSteps) != 1 {
		t.Fatalf("expected 1 paginated step, got %d", len(compactSteps))
	}
	firstStep := compactSteps[0].(map[string]any)
	if _, hasFindings := firstStep["findings"]; hasFindings {
		t.Fatalf("default latis_plan must omit steps[*].findings, got %+v", firstStep)
	}
	for _, reqKey := range []string{"id", "wave", "branch", "base_branch", "depends_on", "files", "rules", "finding_count", "verify_cmds"} {
		if _, ok := firstStep[reqKey]; !ok {
			t.Errorf("compact latis_plan step missing required key %q: %+v", reqKey, firstStep)
		}
	}

	// 2: latis_plan include_findings=true + step_id filter includes findings.
	planFull, isErr := toolJSON(t, replies[2])
	if isErr {
		t.Fatalf("filtered latis_plan failed: %+v", planFull)
	}
	fullSteps := planFull["steps"].([]any)
	if len(fullSteps) != 1 || fullSteps[0].(map[string]any)["id"] != "w1-runtime-floors" {
		t.Fatalf("unexpected step_id filtered steps: %+v", fullSteps)
	}
	stepFindings, hasStepFindings := fullSteps[0].(map[string]any)["findings"].([]any)
	if !hasStepFindings || len(stepFindings) == 0 {
		t.Fatalf("expected non-empty steps[0].findings when include_findings=true, got %+v", fullSteps[0])
	}

	// 3 & 4: step_not_found and strict argument validation.
	if errOut, errFlag := toolJSON(t, replies[3]); !errFlag || errOut["error_code"] != "step_not_found" {
		t.Fatalf("expected step_not_found for missing step_id, got err=%v payload=%+v", errFlag, errOut)
	}
	if errOut, errFlag := toolJSON(t, replies[4]); !errFlag || errOut["error_code"] != "invalid_argument" {
		t.Fatalf("expected invalid_argument for unknown latis_plan key, got err=%v payload=%+v", errFlag, errOut)
	}

	// 5 & 6: latis_diff pagination over regressions.
	diffPage0, isErr := toolJSON(t, replies[5])
	if isErr {
		t.Fatalf("latis_diff page 0 failed: %+v", diffPage0)
	}
	totalRegs := int(diffPage0["total_regressions"].(float64))
	if totalRegs < 2 || diffPage0["truncated"] != true || len(diffPage0["regressions"].([]any)) != 1 {
		t.Fatalf("expected total_regressions>=2, truncated=true, len(regressions)=1 on page 0, got %+v", diffPage0)
	}
	diffPage1, isErr := toolJSON(t, replies[6])
	if isErr || len(diffPage1["regressions"].([]any)) != 1 || int(diffPage1["offset"].(float64)) != 1 {
		t.Fatalf("unexpected latis_diff page 1: err=%v payload=%+v", isErr, diffPage1)
	}
	fp0 := diffPage0["regressions"].([]any)[0].(map[string]any)["fingerprint"]
	fp1 := diffPage1["regressions"].([]any)[0].(map[string]any)["fingerprint"]
	if fp0 == fp1 {
		t.Fatalf("expected distinct paginated regressions across offset 0 and 1, got %v", fp0)
	}

	// 7: unified latis_audit_status summary counts + findings.
	auditOut, isErr := toolJSON(t, replies[7])
	if isErr {
		t.Fatalf("latis_audit_status failed: %+v", auditOut)
	}
	if auditOut["policy"] != pol.AuditScopeKey() ||
		auditOut["commit_sha"] != commitSHA ||
		int(auditOut["total_files"].(float64)) != 1 ||
		int(auditOut["file_count"].(float64)) != 1 ||
		int(auditOut["clean_files"].(float64)) != 1 ||
		int(auditOut["skippable_files"].(float64)) != 1 ||
		int(auditOut["total_findings"].(float64)) != 1 ||
		int(auditOut["confirmed"].(float64)) != 1 ||
		int(auditOut["manual_assertions"].(float64)) != 1 ||
		!strings.Contains(auditOut["epistemic_note"].(string), "not independently replayable") {
		t.Fatalf("unexpected unified latis_audit_status payload: %+v", auditOut)
	}
	auditFindings := auditOut["findings"].([]any)
	if len(auditFindings) != 1 || auditFindings[0].(map[string]any)["manual_assertion"] != true {
		t.Fatalf("expected manual_assertion=true in audit findings, got %+v", auditFindings)
	}
}

func TestToolsListConstraintsAndAnnotationsFollowServerConfig(t *testing.T) {
	t.Parallel()
	type tool struct {
		Name        string `json:"name"`
		InputSchema struct {
			Properties map[string]struct {
				Enum    []string `json:"enum"`
				Default any      `json:"default"`
			} `json:"properties"`
		} `json:"inputSchema"`
		Annotations map[string]bool `json:"annotations"`
	}
	list := func(cfg mcp.Config) map[string]tool {
		t.Helper()
		cfg.RepoRoot = t.TempDir()
		srv, err := mcp.NewServer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(sendRPC(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)[0]["result"])
		if err != nil {
			t.Fatal(err)
		}
		var result struct {
			Tools []tool `json:"tools"`
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		byName := map[string]tool{}
		for _, tl := range result.Tools {
			byName[tl.Name] = tl
		}
		return byName
	}

	passive := list(mcp.Config{Pack: model.PackHardening})
	for name, tl := range passive {
		if !tl.Annotations["readOnlyHint"] || tl.Annotations["destructiveHint"] {
			t.Errorf("passive %s annotations = %v, want read-only", name, tl.Annotations)
		}
		if pack, ok := tl.InputSchema.Properties["pack"]; ok && (!slices.Equal(pack.Enum, []string{"pqc", "hardening", "agent-sec", "supply-chain", "all"}) || pack.Default != "hardening") {
			t.Errorf("%s pack schema = %+v, want all five selections defaulting to the server pack", name, pack)
		}
		if pol, ok := tl.InputSchema.Properties["policy"]; ok && (len(pol.Enum) != 3 || pol.Default != "nsa-hybrid-2026") {
			t.Errorf("%s policy schema = %+v", name, pol)
		}
	}
	if v := passive["latis_probe"].InputSchema.Properties["vantage"]; len(v.Enum) != 2 || v.Default != "external" {
		t.Errorf("vantage schema = %+v", v)
	}

	probing := list(mcp.Config{AllowProbe: true})
	if probing["latis_probe"].Annotations["readOnlyHint"] || !probing["latis_verify_step"].Annotations["readOnlyHint"] {
		t.Error("--allow-probe must only change latis_probe hints")
	}
	exec := list(mcp.Config{AllowExec: true})
	if a := exec["latis_verify_step"].Annotations; a["readOnlyHint"] || !a["destructiveHint"] {
		t.Errorf("--allow-exec latis_verify_step annotations = %v", a)
	}
}

func TestMCPVerifyStepRejectsDuplicatePlanStepIDs(t *testing.T) {
	repo, _ := initMCPRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "dup-plan.json"), []byte(`{"steps":[{"id":"dup","files":["nginx.conf"]},{"id":"dup","files":["nginx.conf"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"plan_path":"dup-plan.json","step_id":"dup","base":"main","head":"main"}}}` + "\n"
	srv, err := mcp.NewServer(mcp.Config{RepoRoot: repo})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	var out bytes.Buffer
	if err := srv.Serve(t.Context(), strings.NewReader(req), &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	var resp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response %q: %v", out.String(), err)
	}
	if !resp.Result.IsError || len(resp.Result.Content) == 0 || !strings.Contains(resp.Result.Content[0].Text, "duplicate step ID") {
		t.Fatalf("expected duplicate step ID error from MCP latis_verify_step, got %s", out.String())
	}
}
