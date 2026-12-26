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
	runGit("add", ".latis/agent-policy.json")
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
	expandPolDiff, _ := diffExpand["agent_policy_diff"].(map[string]any)
	if expandPolDiff["outcome"] != "disproven" || expandPolDiff["counterexample"] == nil {
		t.Fatalf("expected expanded agent_policy_diff outcome=disproven with counterexample, got %+v", diffExpand["agent_policy_diff"])
	}
}
