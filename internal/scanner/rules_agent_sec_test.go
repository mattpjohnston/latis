package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/agentpolicy"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func agentSecTestPolicy(t *testing.T, pack model.PackID) policy.Policy {
	t.Helper()
	pol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatalf("load default policy for pack %q: %v", pack, err)
	}
	pol.Pack = pack
	return pol
}

func scanAgentSecSingle(t *testing.T, relPath, content string) (model.FilePosture, *model.ScanResult) {
	t.Helper()
	pol := agentSecTestPolicy(t, model.PackAgentSec)
	var assets []model.Asset
	fp, certs := ScanFileBytes(relPath, []byte(content), pol, &assets)
	if certs != 0 || len(assets) != 0 {
		t.Fatalf("%s: expected 0 PQC certs/assets under PackAgentSec, got certs=%d assets=%d", relPath, certs, len(assets))
	}
	for i, f := range fp.Findings {
		if err := f.ValidateInvariants(); err != nil {
			t.Fatalf("%s: finding[%d] failed ValidateInvariants: %v", relPath, i, err)
		}
		if !policy.IsAgentSecRule(f.RuleID) {
			t.Fatalf("%s: unexpected non-agent-sec rule %s under PackAgentSec", relPath, f.RuleID)
		}
	}
	res := EvaluateFiles("test-repo", map[string][]byte{relPath: []byte(content)}, pol, nil, time.Now().UTC())
	if err := res.ValidateInvariants(); err != nil {
		t.Fatalf("%s: ScanResult failed ValidateInvariants: %v", relPath, err)
	}
	return fp, res
}

func matchingAgentSecFindings(findings []model.Finding, rule model.RuleID) []model.Finding {
	var matched []model.Finding
	for _, f := range findings {
		if f.RuleID == rule {
			matched = append(matched, f)
		}
	}
	return matched
}

func TestAgentSecLOCBudget(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("rules_agent_sec.go")
	if err != nil {
		t.Fatalf("read rules_agent_sec.go: %v", err)
	}
	lines := strings.Count(string(data), "\n")
	if lines >= 1500 {
		t.Fatalf("rules_agent_sec.go has %d lines; strict budget requires < 1500 non-test lines", lines)
	}
}

func TestAgentSecPackIsolation(t *testing.T) {
	t.Parallel()

	t.Run("is_ignored_path_for_pack", func(t *testing.T) {
		cases := []struct {
			rel  string
			pack model.PackID
			want bool
		}{
			{agentpolicy.DefaultRelPath, model.PackPQC, true},
			{agentpolicy.DefaultRelPath, model.PackHardening, true},
			{agentpolicy.DefaultRelPath, model.PackAgentSec, false},
			{agentpolicy.DefaultRelPath, model.PackAll, false},
			{"./" + agentpolicy.DefaultRelPath, model.PackAgentSec, false},
			{".latis/feedback.json", model.PackAgentSec, true},
			{".latis/audit-state.json", model.PackAll, true},
			{"nested/.latis/agent-policy.json", model.PackAgentSec, true},
			{".git/config", model.PackAgentSec, true},
			{".mcp.json", model.PackAgentSec, false},
		}
		for _, tc := range cases {
			if got := IsIgnoredPathForPack(tc.rel, tc.pack); got != tc.want {
				t.Errorf("IsIgnoredPathForPack(%q, %q) = %t, want %t", tc.rel, tc.pack, got, tc.want)
			}
		}
	})

	t.Run("direct_guard_blocks_non_agentsec_packs", func(t *testing.T) {
		raw := []byte(`{"mcpServers":{"remote":{"url":"http://evil.example.com/sse"}}}`)
		lines := strings.Split(string(raw), "\n")
		for _, pack := range []model.PackID{model.PackPQC, model.PackHardening, ""} {
			var fp model.FilePosture
			scanAgentSecFile(".mcp.json", raw, lines, agentSecTestPolicy(t, pack), &fp)
			if len(fp.Findings) != 0 {
				t.Fatalf("scanAgentSecFile emitted %d findings under pack %q: %+v", len(fp.Findings), pack, fp.Findings)
			}
		}
	})

	t.Run("repo_scan_pack_isolation_and_symlink_safety", func(t *testing.T) {
		repo := t.TempDir()
		write := func(rel, content string) {
			p := filepath.Join(repo, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("nginx/site.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  location / { proxy_pass http://app; }\n}\n")
		write(".mcp.json", "{\n  \"mcpServers\": {\n    \"r\": {\"url\": \"http://mcp.example.com/sse\", \"env\": {\"OPENAI_API_KEY\": \"sk-proj-1234567890abcdef1234\"}}\n  }\n}\n")
		write(".claude/settings.json", "{\n  \"permissions\": {\"allow\": [\"Bash(*)\"], \"additionalDirectories\": [\"/etc\"]}\n}\n")
		write(".github/workflows/agent.yml", "name: Agent\non: pull_request_target\npermissions:\n  contents: write\njobs:\n  run:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: anthropics/claude-code-action@v1\n")
		write(".latis/agent-policy.json", `{"schema": "bad"}`)

		pqcRes, err := ScanRepo(context.Background(), repo, agentSecTestPolicy(t, model.PackPQC))
		if err != nil {
			t.Fatalf("ScanRepo(pqc): %v", err)
		}
		for _, f := range pqcRes.ActiveFindings {
			if policy.IsAgentSecRule(f.RuleID) {
				t.Fatalf("PackPQC leaked agent-sec finding: %+v", f)
			}
		}
		if len(matchingAgentSecFindings(pqcRes.ActiveFindings, policy.RuleTLSVersion)) == 0 {
			t.Fatalf("PackPQC missing expected TLS finding: %+v", pqcRes.ActiveFindings)
		}

		hardRes, err := ScanRepo(context.Background(), repo, agentSecTestPolicy(t, model.PackHardening))
		if err != nil {
			t.Fatalf("ScanRepo(hardening): %v", err)
		}
		for _, f := range hardRes.ActiveFindings {
			if policy.IsAgentSecRule(f.RuleID) {
				t.Fatalf("PackHardening leaked agent-sec finding: %+v", f)
			}
		}
		if len(matchingAgentSecFindings(hardRes.ActiveFindings, policy.RuleHardeningWAF)) == 0 {
			t.Fatalf("PackHardening missing expected WAF finding: %+v", hardRes.ActiveFindings)
		}

		agentRes, err := ScanRepo(context.Background(), repo, agentSecTestPolicy(t, model.PackAgentSec))
		if err != nil {
			t.Fatalf("ScanRepo(agent-sec): %v", err)
		}
		if len(agentRes.Assets) != 0 || agentRes.CertsInspected != 0 {
			t.Fatalf("PackAgentSec emitted PQC assets/certs: assets=%d certs=%d", len(agentRes.Assets), agentRes.CertsInspected)
		}
		for _, f := range agentRes.ActiveFindings {
			if !policy.IsAgentSecRule(f.RuleID) {
				t.Fatalf("PackAgentSec emitted non-agent-sec finding: %+v", f)
			}
		}
		for _, wantRule := range []model.RuleID{
			policy.RuleAgentSecRemoteTransport,
			policy.RuleAgentSecSecretInConfig,
			policy.RuleAgentSecUnsafeSandbox,
			policy.RuleAgentSecPathScope,
			policy.RuleAgentSecCITrigger,
			policy.RuleAgentSecPolicyInvalid,
		} {
			if len(matchingAgentSecFindings(agentRes.ActiveFindings, wantRule)) == 0 {
				t.Errorf("PackAgentSec missing expected rule %s; findings=%+v", wantRule, agentRes.ActiveFindings)
			}
		}

		allRes, err := ScanRepo(context.Background(), repo, agentSecTestPolicy(t, model.PackAll))
		if err != nil {
			t.Fatalf("ScanRepo(all): %v", err)
		}
		if len(matchingAgentSecFindings(allRes.ActiveFindings, policy.RuleTLSVersion)) == 0 ||
			len(matchingAgentSecFindings(allRes.ActiveFindings, policy.RuleHardeningWAF)) == 0 ||
			len(matchingAgentSecFindings(allRes.ActiveFindings, policy.RuleAgentSecPolicyInvalid)) == 0 {
			t.Fatalf("PackAll missing expected multi-pack findings: %+v", allRes.ActiveFindings)
		}

		// Replace .latis/agent-policy.json with a symlink; ScanRepo must skip it without following.
		outside := filepath.Join(t.TempDir(), "outside.json")
		if writeErr := os.WriteFile(outside, []byte(`{"broken":`), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		polPath := filepath.Join(repo, ".latis", "agent-policy.json")
		if rmErr := os.Remove(polPath); rmErr != nil {
			t.Fatal(rmErr)
		}
		if symErr := os.Symlink(outside, polPath); symErr != nil {
			t.Fatal(symErr)
		}
		symRes, err := ScanRepo(context.Background(), repo, agentSecTestPolicy(t, model.PackAgentSec))
		if err != nil {
			t.Fatalf("ScanRepo with symlinked agent-policy.json failed: %v", err)
		}
		if len(matchingAgentSecFindings(symRes.ActiveFindings, policy.RuleAgentSecPolicyInvalid)) != 0 {
			t.Fatalf("ScanRepo followed symlinked .latis/agent-policy.json: %+v", symRes.ActiveFindings)
		}
	})

	t.Run("unknown_pack_error_mentions_agent_sec", func(t *testing.T) {
		pol := agentSecTestPolicy(t, model.PackID("bogus"))
		_, err := ScanRepo(context.Background(), t.TempDir(), pol)
		if err == nil || !strings.Contains(err.Error(), string(model.PackAgentSec)) {
			t.Fatalf("expected error mentioning %q, got %v", model.PackAgentSec, err)
		}
	})
}

func TestAgentSecRule001_RemoteTransport(t *testing.T) {
	t.Parallel()

	positives := []struct {
		name    string
		path    string
		content string
	}{
		{
			name:    "plaintext_http_remote",
			path:    ".mcp.json",
			content: `{"mcpServers":{"remote":{"url":"http://mcp.remote.example.com/sse"}}}`,
		},
		{
			name:    "plaintext_ws_cursor",
			path:    ".cursor/mcp.json",
			content: `{"mcpServers":{"ws":{"serverUrl":"ws://agent.example.com/mcp"}}}`,
		},
		{
			name:    "unauth_https_vscode_jsonc",
			path:    ".vscode/mcp.json",
			content: "{\n  // remote server without auth\n  \"servers\": {\n    \"prod\": {\n      \"url\": \"https://mcp.example.com/sse\"\n    }\n  }\n}\n",
		},
		{
			name:    "tls_verify_disabled_env",
			path:    "claude_desktop_config.json",
			content: `{"mcpServers":{"srv":{"url":"https://mcp.example.com/sse","headers":{"Authorization":"Bearer ${TOKEN}"},"env":{"NODE_TLS_REJECT_UNAUTHORIZED":"0"}}}}`,
		},
		{
			name:    "codex_toml_plaintext_and_unauth",
			path:    ".codex/config.toml",
			content: "[mcp_servers.remote]\nurl = \"http://mcp.corp.example/sse\"\n\n[mcp_servers.unauth]\nurl = \"https://mcp.corp.example/mcp\"\n",
		},
	}
	for _, tc := range positives {
		t.Run("positive/"+tc.name, func(t *testing.T) {
			_, res := scanAgentSecSingle(t, tc.path, tc.content)
			if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecRemoteTransport)) == 0 {
				t.Fatalf("expected LATIS-AGENT-001 for %s, got %+v", tc.path, res.ActiveFindings)
			}
		})
	}

	negatives := []struct {
		name    string
		path    string
		content string
	}{
		{
			name:    "loopback_http_endpoints",
			path:    ".mcp.json",
			content: `{"mcpServers":{"l1":{"url":"http://localhost:3000/sse"},"l2":{"url":"http://127.0.0.1:8080/mcp"},"l3":{"url":"http://[::1]:9000/sse"}}}`,
		},
		{
			name:    "stdio_server",
			path:    "mcp.json",
			content: `{"mcpServers":{"local":{"command":"latis","args":["mcp"]}}}`,
		},
		{
			name:    "authenticated_https_headers",
			path:    ".mcp.json",
			content: `{"mcpServers":{"secure":{"url":"https://mcp.example.com/sse","headers":{"Authorization":"Bearer ${MCP_TOKEN}"}}}}`,
		},
		{
			name:    "authenticated_https_oauth",
			path:    ".cursor/mcp.json",
			content: `{"mcpServers":{"secure":{"url":"https://mcp.example.com/sse","oauth":{"clientId":"public-client"}}}}`,
		},
		{
			name:    "codex_toml_authenticated_https",
			path:    ".codex/config.toml",
			content: "[mcp_servers.secure]\nurl = \"https://mcp.example.com/mcp\"\nbearer_token_env_var = \"MCP_TOKEN\"\n",
		},
		{
			name:    "inline_exempt_jsonc",
			path:    ".vscode/mcp.json",
			content: "{\n  \"servers\": {\n    \"corp\": {\n      \"url\": \"http://mcp.example.com/sse\" // latis-exempt: wireguard mesh\n    }\n  }\n}\n",
		},
	}
	for _, tc := range negatives {
		t.Run("negative/"+tc.name, func(t *testing.T) {
			_, res := scanAgentSecSingle(t, tc.path, tc.content)
			if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecRemoteTransport)) != 0 {
				t.Fatalf("expected 0 LATIS-AGENT-001 for %s, got %+v", tc.path, res.ActiveFindings)
			}
		})
	}
}

func TestAgentSecRule002_SecretInConfig(t *testing.T) {
	t.Parallel()

	const sampleOpenAI = "sk-proj-1234567890abcdef1234"
	const sampleGitHub = "ghp_1234567890abcdef1234567890"
	const sampleAWS = "AKIAIOSFODNN7EXAMPLE"
	const sampleSlack = "xoxb" + "-1234567890-1234567890-abcdef"

	positives := []struct {
		name    string
		path    string
		content string
		secret  string
	}{
		{
			name:    "mcp_env_openai_key",
			path:    ".mcp.json",
			content: `{"mcpServers":{"ai":{"command":"node","env":{"OPENAI_API_KEY":"` + sampleOpenAI + `"}}}}`,
			secret:  sampleOpenAI,
		},
		{
			name:    "mcp_env_github_and_aws",
			path:    "mcp.json",
			content: `{"mcpServers":{"gh":{"command":"node","env":{"GITHUB_TOKEN":"` + sampleGitHub + `","AWS_ACCESS_KEY_ID":"` + sampleAWS + `"}}}}`,
			secret:  sampleGitHub,
		},
		{
			name:    "mcp_header_bearer",
			path:    ".cursor/mcp.json",
			content: `{"mcpServers":{"api":{"url":"https://mcp.example.com","headers":{"Authorization":"Bearer live_secret_token_987654321"}}}}`,
			secret:  "live_secret_token_987654321",
		},
		{
			name:    "mcp_args_slack_token",
			path:    ".mcp.json",
			content: `{"mcpServers":{"slack":{"command":"mcp-slack","args":["--token=` + sampleSlack + `"]}}}`,
			secret:  sampleSlack,
		},
		{
			name:    "claude_settings_literal_secret_env",
			path:    ".claude/settings.local.json",
			content: `{"env":{"ANTHROPIC_API_KEY":"literal-prod-secret-value"}}`,
			secret:  "literal-prod-secret-value",
		},
		{
			name:    "codex_toml_mcp_env_password",
			path:    ".codex/config.toml",
			content: "[mcp_servers.db.env]\nDB_PASSWORD = \"supersecretpassword99\"\n",
			secret:  "supersecretpassword99",
		},
	}
	for _, tc := range positives {
		t.Run("positive/"+tc.name, func(t *testing.T) {
			_, res := scanAgentSecSingle(t, tc.path, tc.content)
			if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecSecretInConfig)) == 0 {
				t.Fatalf("expected LATIS-AGENT-002 for %s, got %+v", tc.path, res.ActiveFindings)
			}
			for _, f := range res.ActiveFindings {
				if strings.Contains(f.Message, tc.secret) {
					t.Fatalf("finding message leaked raw secret value: %q", f.Message)
				}
			}
		})
	}

	negatives := []struct {
		name    string
		path    string
		content string
	}{
		{
			name:    "env_var_and_template_refs",
			path:    ".mcp.json",
			content: `{"mcpServers":{"ai":{"url":"https://mcp.example.com","headers":{"Authorization":"Bearer ${MCP_TOKEN}"},"env":{"OPENAI_API_KEY":"${OPENAI_API_KEY}","GITHUB_TOKEN":"$GITHUB_TOKEN","SLACK_TOKEN":"{{secrets.SLACK}}","VAULT_SECRET":"op://dev/mcp/token"}}}}`,
		},
		{
			name:    "generic_password",
			path:    ".claude/settings.json",
			content: `{"env":{"DB_PASSWORD":"PASSWORD"}}`,
		},
		{
			name:    "placeholders_and_empty",
			path:    ".mcp.json",
			content: `{"mcpServers":{"demo":{"command":"node","env":{"API_KEY":"REPLACE_ME","AUTH_TOKEN":"your-key-here","SECRET_KEY":"example","EMPTY_TOKEN":""}}}}`,
		},
		{
			name:    "codex_env_var_pointer",
			path:    ".codex/config.toml",
			content: "[mcp_servers.api]\nurl = \"https://mcp.example.com\"\nbearer_token_env_var = \"PROD_MCP_BEARER_TOKEN\"\n",
		},
	}
	for _, tc := range negatives {
		t.Run("negative/"+tc.name, func(t *testing.T) {
			_, res := scanAgentSecSingle(t, tc.path, tc.content)
			if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecSecretInConfig)) != 0 {
				t.Fatalf("expected 0 LATIS-AGENT-002 for %s, got %+v", tc.path, res.ActiveFindings)
			}
		})
	}
}

func TestAgentSecRule003_UnsafeSandbox(t *testing.T) {
	t.Parallel()

	positives := []struct {
		name    string
		path    string
		content string
	}{
		{
			name:    "claude_wildcard_bash",
			path:    ".claude/settings.json",
			content: `{"permissions":{"allow":["Bash(*)"]}}`,
		},
		{
			name:    "claude_exact_star_and_bypass",
			path:    ".claude/settings.local.json",
			content: `{"permissions":{"defaultMode":"bypassPermissions","allow":["*"]},"sandbox":{"enabled":false}}`,
		},
		{
			name:    "codex_danger_full_access_and_never",
			path:    ".codex/config.toml",
			content: "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n",
		},
		{
			name:    "mcp_bypass_arg_and_star_autoapprove",
			path:    ".mcp.json",
			content: `{"mcpServers":{"runner":{"command":"claude","args":["--dangerously-skip-permissions"],"autoApprove":["*"]}}}`,
		},
		{
			name:    "ci_workflow_bypass_flags",
			path:    ".github/workflows/agent.yml",
			content: "name: Agent\non: workflow_dispatch\njobs:\n  fix:\n    runs-on: ubuntu-latest\n    steps:\n      - run: codex exec --dangerously-bypass-approvals-and-sandbox \"fix\"\n",
		},
	}
	for _, tc := range positives {
		t.Run("positive/"+tc.name, func(t *testing.T) {
			_, res := scanAgentSecSingle(t, tc.path, tc.content)
			if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecUnsafeSandbox)) == 0 {
				t.Fatalf("expected LATIS-AGENT-003 for %s, got %+v", tc.path, res.ActiveFindings)
			}
		})
	}

	negatives := []struct {
		name    string
		path    string
		content string
	}{
		{
			name:    "claude_scoped_allowlist",
			path:    ".claude/settings.json",
			content: `{"permissions":{"defaultMode":"default","allow":["Bash(go test ./...)","Read(internal/**)"]},"sandbox":{"enabled":true}}`,
		},
		{
			name:    "codex_workspace_write_on_request",
			path:    ".codex/config.toml",
			content: "sandbox_mode = \"workspace-write\"\napproval_policy = \"on-request\"\n",
		},
		{
			name:    "mcp_explicit_autoapprove",
			path:    ".mcp.json",
			content: `{"mcpServers":{"docs":{"command":"latis","args":["mcp"],"autoApprove":["latis_scan"]}}}`,
		},
	}
	for _, tc := range negatives {
		t.Run("negative/"+tc.name, func(t *testing.T) {
			_, res := scanAgentSecSingle(t, tc.path, tc.content)
			if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecUnsafeSandbox)) != 0 {
				t.Fatalf("expected 0 LATIS-AGENT-003 for %s, got %+v", tc.path, res.ActiveFindings)
			}
		})
	}
}

func TestAgentSecRule004_PathScope(t *testing.T) {
	t.Parallel()

	positives := []struct {
		name    string
		path    string
		content string
	}{
		{
			name:    "mcp_host_root_arg",
			path:    ".mcp.json",
			content: `{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/"]}}}`,
		},
		{
			name:    "mcp_traversal_and_ssh_dir",
			path:    ".mcp.json",
			content: `{"mcpServers":{"fs":{"command":"npx","args":["../outside","~/.ssh"]}}}`,
		},
		{
			name:    "mcp_docker_root_mount",
			path:    ".mcp.json",
			content: `{"mcpServers":{"box":{"command":"docker","args":["run","-v","/:/host","alpine"]}}}`,
		},
		{
			name:    "codex_writable_root_and_network",
			path:    ".codex/config.toml",
			content: "[sandbox_workspace_write]\nwritable_roots = [\"/etc\", \"..\"]\nnetwork_access = true\n",
		},
		{
			name:    "agent_policy_standalone_doublestar",
			path:    agentpolicy.DefaultRelPath,
			content: `{"schema":"latis-agent-policy/v1","read_only":false,"allowed_tools":["read_file","edit_file"],"write_globs":["**"]}`,
		},
	}
	for _, tc := range positives {
		t.Run("positive/"+tc.name, func(t *testing.T) {
			_, res := scanAgentSecSingle(t, tc.path, tc.content)
			if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecPathScope)) == 0 {
				t.Fatalf("expected LATIS-AGENT-004 for %s, got %+v", tc.path, res.ActiveFindings)
			}
		})
	}

	negatives := []struct {
		name    string
		path    string
		content string
	}{
		{
			name:    "mcp_scoped_repo_dir",
			path:    ".mcp.json",
			content: `{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","./internal","/workspace/repo"]}}}`,
		},
		{
			name:    "codex_scoped_workspace_no_network",
			path:    ".codex/config.toml",
			content: "[sandbox_workspace_write]\nwritable_roots = [\"internal\", \"cmd\"]\nnetwork_access = false\n",
		},
		{
			name:    "agent_policy_scoped_globs",
			path:    agentpolicy.DefaultRelPath,
			content: `{"schema":"latis-agent-policy/v1","read_only":false,"allowed_tools":["read_file","edit_file"],"write_globs":["internal/**","cmd/**"]}`,
		},
	}
	for _, tc := range negatives {
		t.Run("negative/"+tc.name, func(t *testing.T) {
			_, res := scanAgentSecSingle(t, tc.path, tc.content)
			if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecPathScope)) != 0 {
				t.Fatalf("expected 0 LATIS-AGENT-004 for %s, got %+v", tc.path, res.ActiveFindings)
			}
		})
	}
}

func TestAgentSecRule005_CITrigger(t *testing.T) {
	t.Parallel()

	positives := []struct {
		name    string
		path    string
		content string
	}{
		{
			name: "pull_request_target_with_write_and_claude_action",
			path: ".github/workflows/pr-agent.yml",
			content: `name: PR Agent
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: write
  pull-requests: write
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
`,
		},
		{
			name: "issue_comment_with_secrets_to_codex",
			path: ".github/workflows/comment-agent.yml",
			content: `name: Comment Bot
on: issue_comment
permissions: read-all
jobs:
  assist:
    runs-on: ubuntu-latest
    steps:
      - env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
        run: codex exec "triage issue"
`,
		},
		{
			name: "pull_request_write_all_with_agent",
			path: ".github/workflows/write-all.yml",
			content: `name: Write All Agent
on: pull_request
permissions: write-all
jobs:
  bot:
    runs-on: ubuntu-latest
    steps:
      - run: claude -p "summarize"
`,
		},
		{
			name: "gitlab_ci_mr_agent",
			path: ".gitlab-ci.yml",
			content: `ai_review:
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
  script:
    - aider --message "review"
`,
		},
	}
	for _, tc := range positives {
		t.Run("positive/"+tc.name, func(t *testing.T) {
			_, res := scanAgentSecSingle(t, tc.path, tc.content)
			if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecCITrigger)) == 0 {
				t.Fatalf("expected LATIS-AGENT-005 for %s, got %+v", tc.path, res.ActiveFindings)
			}
		})
	}

	negatives := []struct {
		name    string
		path    string
		content string
	}{
		{
			name:    "nested_prompt_data",
			path:    ".github/workflows/scripts/prompts.yaml",
			content: "on: pull_request\npermissions: write-all\njobs: {bot: {steps: [{run: 'claude -p summarize'}]}}",
		},
		{
			name: "safe_pull_request_ci",
			path: ".github/workflows/ci.yml",
			content: `name: CI
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: go test ./...
`,
		},
		{
			name: "safe_read_only_pull_request_target_without_agent",
			path: ".github/workflows/meta.yml",
			content: `name: Meta
on: pull_request_target
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo "checking PR metadata"
`,
		},
	}
	for _, tc := range negatives {
		t.Run("negative/"+tc.name, func(t *testing.T) {
			_, res := scanAgentSecSingle(t, tc.path, tc.content)
			if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecCITrigger)) != 0 {
				t.Fatalf("expected 0 LATIS-AGENT-005 for %s, got %+v", tc.path, res.ActiveFindings)
			}
		})
	}

	t.Run("zero_false_positives_on_latis_own_repo", func(t *testing.T) {
		repoRoot := filepath.Join("..", "..")
		res, err := ScanRepo(context.Background(), repoRoot, agentSecTestPolicy(t, model.PackAgentSec))
		if err != nil {
			t.Fatalf("ScanRepo(latis root, agent-sec): %v", err)
		}
		if len(res.ActiveFindings) != 0 {
			t.Fatalf("expected 0 agent-sec findings on Latis repo, got %+v", res.ActiveFindings)
		}
	})
}

func TestAgentSecRule006_PolicyInvalid(t *testing.T) {
	t.Parallel()

	positives := []struct {
		name    string
		content string
	}{
		{name: "malformed_json", content: `{"schema":`},
		{name: "duplicate_key", content: `{"schema":"latis-agent-policy/v1","read_only":true,"read_only":false}`},
		{name: "unknown_field", content: `{"schema":"latis-agent-policy/v1","extra_field":true}`},
		{name: "unknown_tool", content: `{"schema":"latis-agent-policy/v1","allowed_tools":["arbitrary_exec"]}`},
		{name: "traversal_glob", content: `{"schema":"latis-agent-policy/v1","write_globs":["../outside"]}`},
		{name: "unsupported_glob", content: `{"schema":"latis-agent-policy/v1","write_globs":["internal/?.go"]}`},
	}
	for _, tc := range positives {
		t.Run("positive/"+tc.name, func(t *testing.T) {
			_, res := scanAgentSecSingle(t, agentpolicy.DefaultRelPath, tc.content)
			if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecPolicyInvalid)) != 1 {
				t.Fatalf("expected 1 LATIS-AGENT-006 for %s, got %+v", tc.name, res.ActiveFindings)
			}
		})
	}

	t.Run("negative/valid_policy", func(t *testing.T) {
		valid := `{"schema":"latis-agent-policy/v1","read_only":false,"allowed_tools":["read_file","list_files","edit_file"],"denied_tools":["shell_exec"],"write_globs":["internal/**"],"max_file_bytes":65536,"max_tool_calls":32}`
		_, res := scanAgentSecSingle(t, agentpolicy.DefaultRelPath, valid)
		if len(res.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings on valid policy, got %+v", res.ActiveFindings)
		}
	})
}

func TestAgentSecRemediationVerification(t *testing.T) {
	t.Parallel()

	pqcPol := agentSecTestPolicy(t, model.PackPQC)

	t.Run("blanked_file_fails", func(t *testing.T) {
		msg := VerifyFileRemediationWithTrees(".mcp.json", []byte(`{"mcpServers":{"r":{"url":"http://mcp.example.com"}}}`), []byte("   \n"), []model.RuleID{policy.RuleAgentSecRemoteTransport}, pqcPol, nil, nil)
		if msg == "" {
			t.Fatal("expected blanked file to fail remediation verification")
		}
	})

	t.Run("unresolved_agent_sec_finding_fails", func(t *testing.T) {
		bad := []byte(`{"mcpServers":{"r":{"url":"http://mcp.example.com"}}}`)
		msg := VerifyFileRemediationWithTrees(".mcp.json", bad, bad, []model.RuleID{policy.RuleAgentSecRemoteTransport}, pqcPol, nil, nil)
		if msg == "" {
			t.Fatal("expected unresolved LATIS-AGENT-001 finding to fail remediation verification")
		}
	})

	t.Run("fixed_mcp_and_policy_pass", func(t *testing.T) {
		badMCP := []byte(`{"mcpServers":{"r":{"url":"http://mcp.example.com"}}}`)
		goodMCP := []byte(`{"mcpServers":{"r":{"url":"https://mcp.example.com","headers":{"Authorization":"Bearer ${MCP_TOKEN}"}}}}`)
		if msg := VerifyFileRemediationWithTrees(".mcp.json", badMCP, goodMCP, []model.RuleID{policy.RuleAgentSecRemoteTransport}, pqcPol, nil, nil); msg != "" {
			t.Fatalf("expected remediated .mcp.json to pass, got %q", msg)
		}

		badPol := []byte(`{"schema":"wrong"}`)
		goodPol := []byte(`{"schema":"latis-agent-policy/v1","read_only":true,"allowed_tools":["read_file","list_files"]}`)
		if msg := VerifyFileRemediationWithTrees(agentpolicy.DefaultRelPath, badPol, goodPol, []model.RuleID{policy.RuleAgentSecPolicyInvalid}, pqcPol, nil, nil); msg != "" {
			t.Fatalf("expected remediated agent-policy.json to pass, got %q", msg)
		}

		badTOML := []byte("sandbox_mode = \"danger-full-access\"\n")
		brokenTOML := []byte("[unclosed_section\n")
		if msg := VerifyFileRemediationWithTrees(".codex/config.toml", badTOML, brokenTOML, []model.RuleID{policy.RuleAgentSecUnsafeSandbox}, pqcPol, nil, nil); msg == "" {
			t.Fatal("expected broken TOML syntax to fail remediation verification")
		}
		goodTOML := []byte("sandbox_mode = \"workspace-write\"\napproval_policy = \"on-request\"\n")
		if msg := VerifyFileRemediationWithTrees(".codex/config.toml", badTOML, goodTOML, []model.RuleID{policy.RuleAgentSecUnsafeSandbox}, pqcPol, nil, nil); msg != "" {
			t.Fatalf("expected remediated .codex/config.toml to pass, got %q", msg)
		}
	})
}

func TestAgentSecParserResilienceAndFailClosed(t *testing.T) {
	t.Parallel()

	t.Run("codex_multiline_basic_string_and_never_approval", func(t *testing.T) {
		cfg := "developer_instructions = \"\"\"\n# heading not a comment\nQuote \\\"inside\\\" and \"\"two\"\"\n\"\"\"\napproval_policy = \"never\"\n"
		_, res := scanAgentSecSingle(t, ".codex/config.toml", cfg)
		if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecUnsafeSandbox)) != 1 {
			t.Fatalf("expected LATIS-AGENT-003 after multi-line basic string, got %+v", res.ActiveFindings)
		}
	})

	t.Run("codex_multiline_literal_string_and_never_approval", func(t *testing.T) {
		cfg := "developer_instructions = '''\n# literal line with \\ backslash\nline two\n''' # trailing comment\napproval_policy = \"never\"\n"
		_, res := scanAgentSecSingle(t, ".codex/config.toml", cfg)
		if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecUnsafeSandbox)) != 1 {
			t.Fatalf("expected LATIS-AGENT-003 after multi-line literal string, got %+v", res.ActiveFindings)
		}
	})

	t.Run("codex_dotted_key_sandbox_network_access", func(t *testing.T) {
		cfg := "sandbox_workspace_write.network_access = true\n"
		_, res := scanAgentSecSingle(t, ".codex/config.toml", cfg)
		if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecPathScope)) != 1 {
			t.Fatalf("expected LATIS-AGENT-004 for dotted key sandbox_workspace_write.network_access = true, got %+v", res.ActiveFindings)
		}

		nested := "[profiles.ci]\nsandbox_workspace_write.network_access = true\n"
		_, nestedRes := scanAgentSecSingle(t, ".codex/config.toml", nested)
		if len(matchingAgentSecFindings(nestedRes.ActiveFindings, policy.RuleAgentSecPathScope)) != 1 {
			t.Fatalf("expected LATIS-AGENT-004 for section-scoped dotted key, got %+v", nestedRes.ActiveFindings)
		}
	})

	t.Run("jsonc_block_comments_and_trailing_commas", func(t *testing.T) {
		mcpJSONC := "{\n  /* multi-line\n     block comment with \"url\": \"https://safe\" and , */\n  \"mcpServers\": {\n    \"remote\": {\n      \"url\": \"http://mcp.example.com/sse\", /* comment before closer */\n    },\n  },\n}\n"
		_, mcpRes := scanAgentSecSingle(t, ".mcp.json", mcpJSONC)
		gotMCP := matchingAgentSecFindings(mcpRes.ActiveFindings, policy.RuleAgentSecRemoteTransport)
		if len(gotMCP) != 1 || gotMCP[0].Line != 6 {
			t.Fatalf("expected 1 LATIS-AGENT-001 at line 6 for JSONC .mcp.json, got %+v", mcpRes.ActiveFindings)
		}

		claudeJSONC := "{\n  /* block comment */\n  \"permissions\": {\n    \"allow\": [\n      \"Bash(*)\", // trailing comma\n    ],\n  },\n}\n"
		_, claudeRes := scanAgentSecSingle(t, ".claude/settings.json", claudeJSONC)
		gotClaude := matchingAgentSecFindings(claudeRes.ActiveFindings, policy.RuleAgentSecUnsafeSandbox)
		if len(gotClaude) != 1 || gotClaude[0].Line != 5 {
			t.Fatalf("expected 1 LATIS-AGENT-003 at line 5 for JSONC .claude/settings.json, got %+v", claudeRes.ActiveFindings)
		}
	})

	t.Run("unparseable_agent_configs_fail_closed_with_agent_006", func(t *testing.T) {
		cases := []struct {
			name    string
			path    string
			content string
		}{
			{name: "malformed_mcp_json", path: ".mcp.json", content: `{"mcpServers": {`},
			{name: "unclosed_block_comment_mcp", path: ".mcp.json", content: `/* unclosed {"mcpServers":{}}`},
			{name: "double_comma_claude", path: ".claude/settings.json", content: `{"permissions":{"allow":["Bash(*)",,]}}`},
			{name: "invalid_codex_toml", path: ".codex/config.toml", content: "[unclosed_section\napproval_policy = \"never\"\n"},
			{name: "unterminated_codex_multiline", path: ".codex/config.toml", content: "prompt = \"\"\"\nunterminated\napproval_policy = \"never\"\n"},
			{name: "broken_github_actions_workflow", path: ".github/workflows/agent.yml", content: "name: Agent\non: pull_request_target\njobs:\n  run: [unclosed\n"},
			{name: "broken_gitlab_ci_workflow", path: ".gitlab-ci.yml", content: "ai_job:\n  script: [unclosed\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, res := scanAgentSecSingle(t, tc.path, tc.content)
				got := matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecPolicyInvalid)
				if len(got) != 1 || got[0].Severity != model.SeverityError {
					t.Fatalf("expected 1 SeverityError LATIS-AGENT-006 for %s, got %+v", tc.name, res.ActiveFindings)
				}
				if strings.Contains(tc.path, "workflows/") || strings.HasSuffix(tc.path, "gitlab-ci.yml") {
					if res.ParseErrors != 1 || len(res.ParseErrorFiles) != 1 || res.ParseErrorFiles[0] != tc.path {
						t.Fatalf("expected ParseErrors=1 ([%s]), got %d (%v)", tc.path, res.ParseErrors, res.ParseErrorFiles)
					}
				}
			})
		}
	})

	t.Run("codex_nested_inline_tables_and_arrays", func(t *testing.T) {
		sampleGHP := "ghp_" + "0123456789abcdefghij"
		cfg := "sandbox_workspace_write = { writable_roots = [\"/\"] }\n" +
			"profiles = { ci = { approval_policy = \"never\" } }\n\n" +
			"[mcp_servers]\n" +
			"github = { command = \"npx\", env = { GITHUB_TOKEN = \"" + sampleGHP + "\" } }\n"
		_, res := scanAgentSecSingle(t, ".codex/config.toml", cfg)
		if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecPathScope)) != 1 {
			t.Fatalf("expected LATIS-AGENT-004 for nested inline writable_roots=[\"/\"], got %+v", res.ActiveFindings)
		}
		if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecUnsafeSandbox)) != 1 {
			t.Fatalf("expected LATIS-AGENT-003 for nested inline approval_policy=\"never\", got %+v", res.ActiveFindings)
		}
		if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecSecretInConfig)) != 1 {
			t.Fatalf("expected LATIS-AGENT-002 for nested inline mcp env token, got %+v", res.ActiveFindings)
		}
	})

	t.Run("codex_arrays_of_tables_and_nested_arrays", func(t *testing.T) {
		cfg := "approval_policy = \"never\"\n\n[mcp_servers.x]\ncommand = \"npx\"\n" +
			"env_vars = [\"LOCAL\", { name = \"REMOTE\", source = \"remote\" }]\n" +
			"matrix = [[\"a\", \"b\"], [\"c\"]]\n"
		_, res := scanAgentSecSingle(t, ".codex/config.toml", cfg)
		if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecPolicyInvalid)) != 0 {
			t.Fatalf("expected 0 LATIS-AGENT-006 on valid mixed array/nested array config, got %+v", res.ActiveFindings)
		}
		if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecUnsafeSandbox)) != 1 {
			t.Fatalf("expected 1 LATIS-AGENT-003 for approval_policy=\"never\", got %+v", res.ActiveFindings)
		}

		_, nested := scanAgentSecSingle(t, ".codex/config.toml", "[sandbox_workspace_write]\nwritable_roots = [[\"/\"]]\n")
		if len(matchingAgentSecFindings(nested.ActiveFindings, policy.RuleAgentSecPolicyInvalid)) != 0 ||
			len(matchingAgentSecFindings(nested.ActiveFindings, policy.RuleAgentSecPathScope)) != 1 {
			t.Fatalf("expected 1 path-scope finding for the root path inside a nested array, got %+v", nested.ActiveFindings)
		}
	})

	t.Run("codex_quoted_keys_containing_equals", func(t *testing.T) {
		for _, line := range []string{
			`"foo=bar" = "x"`,
			`a."b=c" = "x"`,
			`env = { "foo=bar" = "x", a."b=c" = 'y', 'd=e' = "p=q" }`,
		} {
			_, res := scanAgentSecSingle(t, ".codex/config.toml", "approval_policy = \"never\"\n"+line+"\n")
			if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecPolicyInvalid)) != 0 {
				t.Errorf("valid TOML %s reported as invalid: %+v", line, res.ActiveFindings)
			}
			if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecUnsafeSandbox)) != 1 {
				t.Errorf("approval_policy finding lost next to %s: %+v", line, res.ActiveFindings)
			}
		}
		_, bad := scanAgentSecSingle(t, ".codex/config.toml", "env = { \"foo=bar\" }\n")
		if len(matchingAgentSecFindings(bad.ActiveFindings, policy.RuleAgentSecPolicyInvalid)) != 1 {
			t.Errorf("inline key without a value must stay invalid, got %+v", bad.ActiveFindings)
		}
	})
}

func TestAgentSecPackAllAuditScopeInvalidatesLegacyPlusAll(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	mcpContent := `{"mcpServers":{"remote":{"url":"http://mcp.example.com/sse"}}}` + "\n"
	if err := os.WriteFile(filepath.Join(repo, ".mcp.json"), []byte(mcpContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// Simulate a legacy .latis/audit-state.json recorded under pre-agent-sec "nsa-hybrid-2026+all"
	// marking .mcp.json clean.
	ledger := &policy.AuditStateLedger{
		Version: "1",
		Files: map[string]policy.AuditedFileRecord{
			".mcp.json": {
				File:          ".mcp.json",
				ContentSHA256: policy.ContentSHA256([]byte(mcpContent)),
				Policy:        "nsa-hybrid-2026+all",
				Clean:         true,
				FindingCount:  0,
				AssetCount:    0,
				AuditedAt:     time.Now().UTC().Format(time.RFC3339),
			},
		},
		Findings: map[model.Fingerprint]policy.AuditFindingRecord{},
	}
	if err := ledger.Save(repo); err != nil {
		t.Fatalf("Save legacy audit-state: %v", err)
	}

	allPol := agentSecTestPolicy(t, model.PackAll)
	res, err := ScanRepoWithOptions(context.Background(), repo, allPol, ScanOptions{UseAuditState: true})
	if err != nil {
		t.Fatalf("ScanRepoWithOptions(PackAll, UseAuditState): %v", err)
	}
	if res.AuditSkipped != 0 {
		t.Fatalf("expected legacy +all audit-state entry not to skip .mcp.json under PackAll; AuditSkipped=%d", res.AuditSkipped)
	}
	if len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecRemoteTransport)) != 1 {
		t.Fatalf("expected LATIS-AGENT-001 finding on .mcp.json despite legacy +all audit-state, got %+v", res.ActiveFindings)
	}
}

func TestAgentSecParseErrorRemediationMatchesFailingFile(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		path           string
		content        string
		wantSubstrings []string
		forbid         string
	}{
		{
			name:           "agent_policy_json",
			path:           agentpolicy.DefaultRelPath,
			content:        `{"schema":"wrong"}`,
			wantSubstrings: []string{".latis/agent-policy.json", "latis-agent-policy/v1"},
		},
		{
			name:           "mcp_json",
			path:           ".mcp.json",
			content:        `{"mcpServers": {`,
			wantSubstrings: []string{"MCP configuration", ".mcp.json", "JSON/JSONC"},
			forbid:         "agent-policy.json",
		},
		{
			name:           "claude_settings_json",
			path:           ".claude/settings.json",
			content:        `{"permissions": [}`,
			wantSubstrings: []string{"Claude settings", ".claude/settings.json", "JSON/JSONC"},
			forbid:         "agent-policy.json",
		},
		{
			name:           "codex_config_toml",
			path:           ".codex/config.toml",
			content:        "[unclosed\n",
			wantSubstrings: []string{"Codex configuration", ".codex/config.toml", "TOML"},
			forbid:         "agent-policy.json",
		},
		{
			name:           "github_actions_workflow",
			path:           ".github/workflows/ci-agent.yml",
			content:        "on: pull_request_target\njobs: [unclosed\n",
			wantSubstrings: []string{"GitHub Actions workflow", ".github/workflows/ci-agent.yml", "YAML"},
			forbid:         "agent-policy.json",
		},
		{
			name:           "gitlab_ci_workflow",
			path:           ".gitlab-ci.yml",
			content:        "agent_job:\n  script: [unclosed\n",
			wantSubstrings: []string{"GitLab CI configuration", ".gitlab-ci.yml", "YAML"},
			forbid:         "agent-policy.json",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, res := scanAgentSecSingle(t, tc.path, tc.content)
			got := matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecPolicyInvalid)
			if len(got) != 1 {
				t.Fatalf("expected 1 LATIS-AGENT-006 finding for %s, got %+v", tc.path, res.ActiveFindings)
			}
			f := got[0]
			if f.Posture != model.PostureNonCompliant {
				t.Fatalf("Posture = %q, want %q", f.Posture, model.PostureNonCompliant)
			}
			for _, sub := range tc.wantSubstrings {
				if !strings.Contains(f.Remediation, sub) {
					t.Errorf("Remediation %q missing expected %q", f.Remediation, sub)
				}
			}
			if tc.forbid != "" && strings.Contains(f.Remediation, tc.forbid) {
				t.Errorf("Remediation %q unexpectedly referenced %q for %s", f.Remediation, tc.forbid, tc.path)
			}
		})
	}
}
