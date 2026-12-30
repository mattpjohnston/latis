package scanner

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/agentpolicy"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const maxAgentSecYAMLDepth = 64

var (
	reAgentEnvRef        = regexp.MustCompile(`^\$[A-Za-z_][A-Za-z0-9_]*$`)
	reAgentAWSKey        = regexp.MustCompile(`^(?:AKIA|ASIA)[0-9A-Z]{16}$`)
	reAgentCLICommand    = regexp.MustCompile(`(?i)(?:^|[\s;&|()])(?:claude|codex|copilot|opencode|agy|gemini|aider)(?:[\s]|$)`)
	reAgentSecretRefExpr = regexp.MustCompile(`\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}`)
	reAgentCISecretName  = regexp.MustCompile(`(?i)(?:ANTHROPIC|OPENAI|CLAUDE|CODEX|GEMINI|OPENROUTER|COPILOT)`)
	reAgentUnsafeYolo    = regexp.MustCompile(`(?i)\b(?:claude|codex|copilot|opencode|agy|gemini|aider)\b[^\n]*(?:--yolo\b|--approval-policy(?:=|\s+)never\b|--ask-for-approval(?:=|\s+)never\b|-a\s+never\b)`)
	reAgentPlaceholder   = regexp.MustCompile(`(?i)^(?:token|secret|key|password|api_?key|passwd|pwd|replace[-_]?me|your[-_]?(?:api[-_]?)?(?:key|token|secret|password)(?:[-_]?here)?|change[-_]?me|example(?:[-_]?(?:key|token|secret))?|dummy(?:[-_]?(?:key|token|secret))?|placeholder|todo|redacted|test[-_]?(?:key|token|secret)|fake[-_]?(?:key|token|secret)|sample[-_]?(?:key|token|secret)|none|null|true|false|[xX*._-]+)$`)
)

func scanAgentSecFile(relPath string, data []byte, lines []string, pol policy.Policy, fp *model.FilePosture) {
	if !pol.IncludesPack(model.PackAgentSec) {
		return
	}
	norm := normalizeAgentSecRelPath(relPath)
	em := &agentSecEmitter{fp: fp, relPath: relPath, exempts: newFileExemptionCache(lines)}

	switch {
	case norm == agentpolicy.DefaultRelPath:
		em.scanLatisAgentPolicy(data)
	case isMCPConfigPath(norm):
		em.scanMCPConfigFile(data)
	case isClaudeSettingsPath(norm):
		em.scanClaudeSettingsFile(data)
	case isCodexConfigPath(norm):
		em.scanCodexConfigFile(data)
	case isCIWorkflowPath(norm):
		em.scanCIWorkflowFile(norm, data)
	}
}

type agentSecEmitter struct {
	fp      *model.FilePosture
	relPath string
	exempts *fileExemptionCache
}

var agentSecRemediations = map[model.RuleID]string{
	policy.RuleAgentSecRemoteTransport:   "Use verified HTTPS/WSS transport with explicit authentication (headers/auth/oauth) for remote MCP servers, or confine local servers to loopback/stdio.",
	policy.RuleAgentSecSecretInConfig:    "Remove hardcoded credentials from agent configs and reference runtime environment variables (such as ${ENV_VAR}) or a secret store.",
	policy.RuleAgentSecUnsafeSandbox:     "Keep sandboxing enabled, remove bypass flags, and replace wildcard tool approvals with narrowly scoped explicit allowlists.",
	policy.RuleAgentSecPathScope:         "Confine agent filesystem and network scopes to explicit repository directories without '/', '..', home secret paths, or standalone '**' globs.",
	policy.RuleAgentSecToolCommandTaint:  "Run a constant binary with an argument vector (no shell, sh -c, or eval) and pass tool arguments as separate argv entries.",
	policy.RuleAgentSecToolSSRF:          "Pin the scheme and host, check the parsed host against an explicit allowlist, or reject private, loopback, and metadata addresses before sending the request.",
	policy.RuleAgentSecToolPathTraversal: "Resolve the path and confine it to an explicit root before use (os.OpenRoot, filepath.Rel plus a '..' check, startsWith(root + sep), or Path.resolve().is_relative_to(root)).",
	policy.RuleAgentSecCredentialLeak:    "Return, log, or send only the specific non-secret values the tool needs; never the whole environment or credential variables.",
	policy.RuleAgentSecCITrigger:         "Restrict untrusted pull_request_target/issue_comment/MR coding-agent workflows to read-only permissions or gated maintainer approval without exposing secrets.",
}

func agentSecRemediation(ruleID model.RuleID, relPath string) string {
	if ruleID == policy.RuleAgentSecPolicyInvalid {
		return agentSecPolicyInvalidRemediation(relPath)
	}
	if msg, ok := agentSecRemediations[ruleID]; ok {
		return msg
	}
	return "Remediate the agent-security configuration violation."
}

func (e *agentSecEmitter) emit(ruleID model.RuleID, key string, line int, msg string) {
	if line < 1 {
		line = 1
	}
	exempt, exemptNote := e.exempts.lookup(line)
	e.fp.Findings = append(e.fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(ruleID, e.relPath, key),
		RuleID:      ruleID,
		File:        e.relPath,
		Line:        line,
		Message:     sanitizeFindingText(msg),
		Remediation: agentSecRemediation(ruleID, e.relPath),
		Severity:    model.SeverityError,
		Posture:     model.PostureNonCompliant,
		Exempted:    exempt,
		ExemptNote:  exemptNote,
		IsTest:      isTestPath(e.relPath),
	})
}

func normalizeAgentSecRelPath(relPath string) string {
	return path.Clean(strings.TrimPrefix(filepath.ToSlash(relPath), "./"))
}

func isMCPConfigPath(norm string) bool {
	base := strings.ToLower(path.Base(norm))
	return base == ".mcp.json" || base == "mcp.json" || base == "claude_desktop_config.json"
}

func isClaudeSettingsPath(norm string) bool {
	lower := strings.ToLower(norm)
	return lower == ".claude/settings.json" || lower == ".claude/settings.local.json" ||
		strings.HasSuffix(lower, "/.claude/settings.json") || strings.HasSuffix(lower, "/.claude/settings.local.json")
}

func isCodexConfigPath(norm string) bool {
	lower := strings.ToLower(norm)
	return lower == ".codex/config.toml" || strings.HasSuffix(lower, "/.codex/config.toml")
}

func isCIWorkflowPath(norm string) bool {
	lower := strings.ToLower(norm)
	if path.Dir(lower) == ".github/workflows" && (strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")) {
		return true
	}
	return lower == ".gitlab-ci.yml" || lower == ".gitlab-ci.yaml"
}

func parseAgentSecJSONRoot(data []byte) (*yaml.Node, error) {
	doc, err := parseJSONToYAMLNode(data)
	if err != nil {
		if doc, err = parseJSONToYAMLNode(stripJSONC(stripUTF8BOM(data))); err != nil {
			return nil, err
		}
	}
	root := unwrapYAMLDocument(doc)
	if root == nil || root.Kind != yaml.MappingNode {
		return nil, errors.New("JSON root is not an object")
	}
	return root, nil
}

func skipJSONString(b []byte, i int) int {
	for i++; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return len(b)
}

func stripJSONC(src []byte) []byte {
	out := bytes.Clone(src)
	for i := 0; i < len(out); i++ {
		switch {
		case out[i] == '"':
			i = skipJSONString(out, i)
		case out[i] == '/' && i+1 < len(out) && out[i+1] == '/':
			for ; i < len(out) && out[i] != '\n' && out[i] != '\r'; i++ {
				out[i] = ' '
			}
		case out[i] == '/' && i+1 < len(out) && out[i+1] == '*':
			if end := bytes.Index(out[i+2:], []byte("*/")); end >= 0 {
				for stop := i + end + 4; i < stop; i++ {
					if out[i] != '\n' && out[i] != '\r' {
						out[i] = ' '
					}
				}
				i--
			}
		}
	}
	for i := 0; i < len(out); i++ {
		switch out[i] {
		case '"':
			i = skipJSONString(out, i)
		case ',':
			j := i + 1
			for j < len(out) && (out[j] == ' ' || out[j] == '\t' || out[j] == '\n' || out[j] == '\r') {
				j++
			}
			if j < len(out) && (out[j] == '}' || out[j] == ']') {
				out[i] = ' '
			}
		}
	}
	return out
}

func agentMappingEntries(m *yaml.Node) [][2]*yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	out := make([][2]*yaml.Node, 0, len(m.Content)/2)
	for i := 0; i+1 < len(m.Content); i += 2 {
		out = append(out, [2]*yaml.Node{m.Content[i], resolveYAMLAlias(m.Content[i+1])})
	}
	return out
}

func yamlScalarList(n *yaml.Node) []*yaml.Node {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.ScalarNode {
		return []*yaml.Node{n}
	}
	if n.Kind != yaml.SequenceNode {
		return nil
	}
	out := make([]*yaml.Node, 0, len(n.Content))
	for _, item := range n.Content {
		if item != nil && item.Kind == yaml.ScalarNode {
			out = append(out, item)
		}
	}
	return out
}

// --- Rule 6 & Rule 4: .latis/agent-policy.json ---

func (e *agentSecEmitter) scanLatisAgentPolicy(data []byte) {
	polDoc, err := agentpolicy.ParseStrict(data)
	if err != nil {
		e.emit(policy.RuleAgentSecPolicyInvalid, "invalid-agent-policy", 1,
			fmt.Sprintf("%s fails strict policy validation: %v", agentpolicy.DefaultRelPath, err))
		return
	}
	globLines := map[string]int{}
	if root, parseErr := parseAgentSecJSONRoot(data); parseErr == nil {
		for _, item := range yamlScalarList(yamlMappingValue(root, "write_globs")) {
			if globLines[item.Value] == 0 {
				globLines[item.Value] = item.Line
			}
		}
	}
	for _, g := range polDoc.WriteGlobs {
		if t := strings.TrimSpace(g); t == "**" || t == "**/*" {
			e.emit(policy.RuleAgentSecPathScope, "policy-write-glob:"+g, globLines[g],
				fmt.Sprintf("%s write_globs grants unrestricted repository-wide write glob %q", agentpolicy.DefaultRelPath, g))
		}
	}
}

// --- MCP Config Scanner ---

func (e *agentSecEmitter) scanMCPConfigFile(data []byte) {
	root, err := parseAgentSecJSONRoot(data)
	if err != nil {
		e.emit(policy.RuleAgentSecPolicyInvalid, "invalid-mcp-config", 1,
			fmt.Sprintf("MCP configuration %s fails strict JSON/JSONC parsing: %v", e.relPath, err))
		return
	}
	e.scanMCPServerMaps(root)
}

func (e *agentSecEmitter) scanMCPServerMaps(root *yaml.Node) {
	var maps []*yaml.Node
	for _, key := range []string{"mcpServers", "servers", "context_servers"} {
		if v := yamlMappingValue(root, key); v != nil && v.Kind == yaml.MappingNode {
			maps = append(maps, v)
		}
	}
	if mcpNode := yamlMappingValue(root, "mcp"); mcpNode != nil && mcpNode.Kind == yaml.MappingNode {
		if v := yamlMappingValue(mcpNode, "servers"); v != nil && v.Kind == yaml.MappingNode {
			maps = append(maps, v)
		}
	}
	for _, serversMap := range maps {
		for _, entry := range agentMappingEntries(serversMap) {
			if entry[0] != nil && entry[1] != nil && entry[1].Kind == yaml.MappingNode {
				e.scanMCPServerObject(entry[0].Value, entry[1])
			}
		}
	}
}

func (e *agentSecEmitter) scanMCPServerObject(serverName string, srv *yaml.Node) {
	hasAuth := mcpServerHasAuthConfig(srv)
	var args []*yaml.Node

	for _, pair := range agentMappingEntries(srv) {
		kNode, vNode := pair[0], pair[1]
		if kNode == nil || vNode == nil {
			continue
		}
		key, lowerKey := kNode.Value, strings.ToLower(kNode.Value)
		switch lowerKey {
		case "url", "serverurl", "server_url", "sse", "endpoint", "httpurl", "http_url", "baseurl", "base_url":
			if vNode.Kind == yaml.ScalarNode {
				e.checkRemoteMCPTransportURL(serverName, key, vNode.Value, vNode.Line, hasAuth)
			}
		case "insecure", "skiptlsverify", "skip_tls_verify", "allowinsecure", "allow_insecure":
			if b, ok := yamlPlainBoolScalar(vNode); ok && b {
				e.emit(policy.RuleAgentSecRemoteTransport, fmt.Sprintf("mcp-tls-disable:%s:%s", serverName, lowerKey), vNode.Line,
					fmt.Sprintf("MCP server %q disables TLS certificate verification via %s=true", serverName, key))
			}
		case "rejectunauthorized", "reject_unauthorized", "tlsverify", "tls_verify", "verifyssl", "verify_ssl":
			if b, ok := yamlPlainBoolScalar(vNode); ok && !b {
				e.emit(policy.RuleAgentSecRemoteTransport, fmt.Sprintf("mcp-tls-disable:%s:%s", serverName, lowerKey), vNode.Line,
					fmt.Sprintf("MCP server %q disables TLS certificate verification via %s=false", serverName, key))
			}
		case "env", "headers", "auth", "http_headers":
			e.scanSecretMapping("mcp:"+serverName+":"+lowerKey, vNode)
			if lowerKey == "env" {
				e.checkTLSDisableEnvMap(serverName, vNode)
			}
		case "args":
			if vNode.Kind == yaml.SequenceNode {
				args = vNode.Content
			}
		case "autoapprove", "auto_approve", "alwaysallow", "always_allow", "allowedtools", "allowed_tools":
			e.checkMCPAutoApproveNode(serverName, key, vNode)
		case "sandbox", "sandbox_mode", "sandboxmode":
			e.checkSandboxSettingNode("mcp:"+serverName, key, vNode)
		case "roots", "alloweddirectories", "allowed_directories", "allowedpaths", "allowed_paths",
			"directories", "paths", "workspace", "cwd", "workingdirectory", "working_directory", "volumes", "mounts":
			e.checkPathScopeNode("mcp:"+serverName+":"+lowerKey, vNode, true)
		case "alloweddomains", "allowed_domains", "network", "allowalldomains", "allow_all_domains":
			e.checkNetworkScopeNode("mcp:"+serverName+":"+lowerKey, key, vNode)
		default:
			if vNode.Kind == yaml.ScalarNode {
				e.checkSecretKeyValue("mcp:"+serverName+":"+lowerKey, key, vNode.Value, vNode.Line)
			}
		}
	}
	if len(args) > 0 {
		e.scanMCPArgs(serverName, args)
	}
}

func mcpServerHasAuthConfig(srv *yaml.Node) bool {
	for _, k := range []string{
		"headers", "auth", "oauth", "authorization", "token", "apikey", "api_key",
		"bearertoken", "bearer_token", "bearer_token_env_var", "http_headers",
		"env_http_headers", "credentials", "clientcertificate", "client_certificate", "mtls",
	} {
		v := yamlMappingValue(srv, k)
		if !yamlHasNonEmptyValue(v) {
			continue
		}
		if b, ok := yamlPlainBoolScalar(v); ok && !b {
			continue
		}
		return true
	}
	return false
}

func (e *agentSecEmitter) checkRemoteMCPTransportURL(serverName, field, rawURL string, line int, hasAuth bool) {
	trimmed := strings.TrimSpace(rawURL)
	if !strings.Contains(trimmed, "://") {
		return
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return
	}
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname())
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "127.0.0.1" || host == "::1" || host == "0:0:0:0:0:0:0:1" {
		return
	}
	switch scheme {
	case "http", "ws":
		e.emit(policy.RuleAgentSecRemoteTransport, fmt.Sprintf("mcp-plaintext:%s:%s:%s", serverName, field, host), line,
			fmt.Sprintf("Remote MCP server %q uses unencrypted %s transport to non-loopback host %q", serverName, scheme, host))
	case "https", "wss":
		if !hasAuth && !isTemplateOrPlaceholder(host) {
			e.emit(policy.RuleAgentSecRemoteTransport, fmt.Sprintf("mcp-unauth:%s:%s:%s", serverName, field, host), line,
				fmt.Sprintf("Remote MCP server %q connects to %s://%s without explicit authentication (headers/auth/oauth)", serverName, scheme, host))
		}
	}
}

func (e *agentSecEmitter) checkTLSDisableEnvMap(serverName string, envNode *yaml.Node) {
	for _, pair := range agentMappingEntries(envNode) {
		if pair[0] == nil || pair[1] == nil || pair[1].Kind != yaml.ScalarNode {
			continue
		}
		k, v := strings.ToUpper(strings.TrimSpace(pair[0].Value)), strings.TrimSpace(pair[1].Value)
		if (k == "NODE_TLS_REJECT_UNAUTHORIZED" && v == "0") ||
			(k == "PYTHONHTTPSVERIFY" && v == "0") ||
			(k == "CURL_INSECURE" && (v == "1" || strings.EqualFold(v, "true"))) {
			e.emit(policy.RuleAgentSecRemoteTransport, fmt.Sprintf("mcp-tls-env:%s:%s", serverName, k), pair[1].Line,
				fmt.Sprintf("MCP server %q disables TLS verification via %s=%s", serverName, k, v))
		}
	}
}

func (e *agentSecEmitter) scanMCPArgs(serverName string, args []*yaml.Node) {
	for i, argNode := range args {
		if argNode == nil || argNode.Kind != yaml.ScalarNode {
			continue
		}
		arg := strings.TrimSpace(argNode.Value)
		if arg == "" {
			continue
		}
		line := argNode.Line
		if strings.HasPrefix(strings.ToLower(arg), "http://") || strings.HasPrefix(strings.ToLower(arg), "ws://") {
			e.checkRemoteMCPTransportURL(serverName, fmt.Sprintf("arg[%d]", i), arg, line, true)
		}
		e.checkSecretInArg(serverName, i, arg, args, line)
		if reason, unsafe := matchUnsafeSandboxFlag(arg); unsafe {
			e.emit(policy.RuleAgentSecUnsafeSandbox, fmt.Sprintf("mcp-arg-sandbox:%s:%d:%s", serverName, i, reason), line,
				fmt.Sprintf("MCP server %q enables unsafe sandbox/approval bypass flag (%s)", serverName, reason))
		}
		if (arg == "-v" || arg == "--volume") && i+1 < len(args) && args[i+1] != nil && args[i+1].Kind == yaml.ScalarNode {
			hostPath, _, _ := strings.Cut(strings.TrimSpace(args[i+1].Value), ":")
			if reason, bad := classifyUnsafeAgentPath(hostPath, false); bad {
				e.emit(policy.RuleAgentSecPathScope, fmt.Sprintf("mcp-mount:%s:%d:%s", serverName, i+1, reason), args[i+1].Line,
					fmt.Sprintf("MCP server %q mounts unsafe host path (%s)", serverName, reason))
			}
			continue
		}
		if strings.HasPrefix(arg, "--mount=") {
			for _, part := range strings.Split(strings.TrimPrefix(arg, "--mount="), ",") {
				if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok && (strings.EqualFold(strings.TrimSpace(k), "source") || strings.EqualFold(strings.TrimSpace(k), "src")) {
					if reason, bad := classifyUnsafeAgentPath(v, false); bad {
						e.emit(policy.RuleAgentSecPathScope, fmt.Sprintf("mcp-mount:%s:%d:%s", serverName, i, reason), line,
							fmt.Sprintf("MCP server %q mounts unsafe host path (%s)", serverName, reason))
					}
				}
			}
			continue
		}
		candidate := arg
		if strings.HasPrefix(arg, "-") {
			var hasEq bool
			if _, candidate, hasEq = strings.Cut(arg, "="); !hasEq {
				continue
			}
		}
		if reason, bad := classifyUnsafeAgentPath(candidate, false); bad {
			e.emit(policy.RuleAgentSecPathScope, fmt.Sprintf("mcp-arg-path:%s:%d:%s", serverName, i, reason), line,
				fmt.Sprintf("MCP server %q grants excessive filesystem scope in argument (%s)", serverName, reason))
		}
	}
}

func (e *agentSecEmitter) checkMCPAutoApproveNode(serverName, key string, vNode *yaml.Node) {
	switch vNode.Kind {
	case yaml.ScalarNode:
		val := strings.TrimSpace(vNode.Value)
		if strings.EqualFold(val, "true") || isWildcardToolSpec(val) {
			e.emit(policy.RuleAgentSecUnsafeSandbox, fmt.Sprintf("mcp-autoapprove:%s:%s", serverName, strings.ToLower(key)), vNode.Line,
				fmt.Sprintf("MCP server %q enables unrestricted tool auto-approval (%s=%s)", serverName, key, val))
		}
	case yaml.SequenceNode:
		for _, elem := range yamlScalarList(vNode) {
			if isWildcardToolSpec(elem.Value) {
				e.emit(policy.RuleAgentSecUnsafeSandbox, fmt.Sprintf("mcp-autoapprove:%s:%s:%s", serverName, strings.ToLower(key), strings.TrimSpace(elem.Value)), elem.Line,
					fmt.Sprintf("MCP server %q grants wildcard tool approval %q in %s", serverName, strings.TrimSpace(elem.Value), key))
			}
		}
	default:
	}
}

func (e *agentSecEmitter) checkSandboxSettingNode(scope, key string, vNode *yaml.Node) {
	if vNode == nil {
		return
	}
	if vNode.Kind == yaml.MappingNode {
		if en := yamlMappingValue(vNode, "enabled"); en != nil {
			if b, ok := yamlPlainBoolScalar(en); ok && !b {
				e.emit(policy.RuleAgentSecUnsafeSandbox, "sandbox-disabled:"+scope, en.Line,
					fmt.Sprintf("Agent configuration (%s) disables sandbox enforcement (sandbox.enabled=false)", scope))
			}
		}
		return
	}
	if vNode.Kind != yaml.ScalarNode {
		return
	}
	val := strings.ToLower(strings.TrimSpace(vNode.Value))
	if val == "false" || val == "none" || val == "disabled" || val == "off" || val == "danger-full-access" {
		e.emit(policy.RuleAgentSecUnsafeSandbox, fmt.Sprintf("sandbox-unsafe:%s:%s:%s", scope, strings.ToLower(key), val), vNode.Line,
			fmt.Sprintf("Agent configuration (%s) disables or bypasses sandbox via %s=%q", scope, key, strings.TrimSpace(vNode.Value)))
	}
}

// --- Claude Settings Scanner ---

func (e *agentSecEmitter) scanClaudeSettingsFile(data []byte) {
	root, err := parseAgentSecJSONRoot(data)
	if err != nil {
		e.emit(policy.RuleAgentSecPolicyInvalid, "invalid-claude-settings", 1,
			fmt.Sprintf("Claude settings %s fails strict JSON/JSONC parsing: %v", e.relPath, err))
		return
	}
	e.scanMCPServerMaps(root)
	for _, pair := range agentMappingEntries(root) {
		kNode, vNode := pair[0], pair[1]
		if kNode == nil || vNode == nil {
			continue
		}
		lowerKey := strings.ToLower(kNode.Value)
		switch lowerKey {
		case "env":
			e.scanSecretMapping("claude:env", vNode)
		case "sandbox":
			e.checkSandboxSettingNode("claude", kNode.Value, vNode)
		case "dangerouslyskippermissions", "bypasspermissions", "autoapprove":
			if b, ok := yamlPlainBoolScalar(vNode); ok && b {
				e.emit(policy.RuleAgentSecUnsafeSandbox, "claude-bypass:"+lowerKey, vNode.Line,
					fmt.Sprintf("Claude settings enables unrestricted permission bypass (%s=true)", kNode.Value))
			}
		case "permissions":
			if vNode.Kind == yaml.MappingNode {
				e.scanClaudePermissions(vNode)
			}
		case "allowedtools", "alwaysallow":
			e.checkMCPAutoApproveNode("claude", kNode.Value, vNode)
		case "additionaldirectories", "alloweddirectories":
			e.checkPathScopeNode("claude:"+lowerKey, vNode, true)
		case "hooks":
			e.scanNodeForUnsafeCommandFlags("claude:hooks", vNode, 0)
		}
	}
}

func (e *agentSecEmitter) scanClaudePermissions(perms *yaml.Node) {
	if mode := yamlMappingValue(perms, "defaultMode"); mode != nil && mode.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(mode.Value), "bypassPermissions") {
		e.emit(policy.RuleAgentSecUnsafeSandbox, "claude-default-mode:bypassPermissions", mode.Line,
			"Claude permissions.defaultMode is set to bypassPermissions")
	}
	for _, elem := range yamlScalarList(yamlMappingValue(perms, "allow")) {
		raw := strings.TrimSpace(elem.Value)
		if isWildcardToolSpec(raw) {
			e.emit(policy.RuleAgentSecUnsafeSandbox, "claude-allow-wildcard:"+raw, elem.Line,
				fmt.Sprintf("Claude permissions.allow grants unrestricted wildcard tool access %q", raw))
			continue
		}
		if open := strings.IndexByte(raw, '('); open > 0 && strings.HasSuffix(raw, ")") {
			switch strings.ToLower(strings.TrimSpace(raw[:open])) {
			case "write", "edit", "multiedit", "read", "file", "fs":
				if reason, bad := classifyUnsafeAgentPath(raw[open+1:len(raw)-1], true); bad {
					e.emit(policy.RuleAgentSecPathScope, fmt.Sprintf("claude-allow-path:%s:%s", raw, reason), elem.Line,
						fmt.Sprintf("Claude permissions.allow rule %q grants excessive path scope (%s)", raw, reason))
				}
			}
		}
	}
	for _, dirKey := range []string{"additionalDirectories", "allowedDirectories", "writableRoots"} {
		if dirs := yamlMappingValue(perms, dirKey); dirs != nil {
			e.checkPathScopeNode("claude:permissions:"+strings.ToLower(dirKey), dirs, true)
		}
	}
}

func (e *agentSecEmitter) scanNodeForUnsafeCommandFlags(scope string, n *yaml.Node, depth int) {
	if n == nil || depth > maxAgentSecYAMLDepth {
		return
	}
	switch n.Kind {
	case yaml.ScalarNode:
		if reason, unsafe := matchUnsafeCommandLine(n.Value); unsafe {
			e.emit(policy.RuleAgentSecUnsafeSandbox, fmt.Sprintf("unsafe-cmd:%s:%d:%s", scope, n.Line, reason), n.Line,
				fmt.Sprintf("Agent hook/command in %s uses unsafe sandbox/approval bypass (%s)", scope, reason))
		}
	case yaml.MappingNode:
		for _, pair := range agentMappingEntries(n) {
			e.scanNodeForUnsafeCommandFlags(scope, pair[1], depth+1)
		}
	case yaml.SequenceNode:
		for _, elem := range n.Content {
			e.scanNodeForUnsafeCommandFlags(scope, elem, depth+1)
		}
	default:
	}
}

// --- Codex TOML Scanner (.codex/config.toml) ---

type tomlEntry struct {
	section string
	key     string
	values  []string
	line    int
}

func walkTOMLOutsideQuotes(s string, fn func(i int, ch byte) bool) {
	inD, inS := false, false
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case inD:
			if ch == '\\' && i+1 < len(s) {
				i++
			} else if ch == '"' {
				inD = false
			}
		case inS:
			if ch == '\'' {
				inS = false
			}
		case ch == '"':
			inD = true
		case ch == '\'':
			inS = true
		case fn(i, ch):
			return
		}
	}
}

func stripTOMLComment(line string) string {
	cut := len(line)
	walkTOMLOutsideQuotes(line, func(i int, ch byte) bool {
		if ch == '#' {
			cut = i
			return true
		}
		return false
	})
	return line[:cut]
}

func splitTOMLOutside(s string, sep byte, trackNesting bool) []string {
	var parts []string
	start, depth := 0, 0
	walkTOMLOutsideQuotes(s, func(i int, ch byte) bool {
		if trackNesting {
			if ch == '[' || ch == '{' {
				depth++
			} else if (ch == ']' || ch == '}') && depth > 0 {
				depth--
			}
		}
		if ch == sep && depth == 0 {
			parts = append(parts, s[start:i])
			start = i + 1
		}
		return false
	})
	return append(parts, s[start:])
}

func tomlArrayClosed(s string) bool {
	depth, closed := 0, false
	walkTOMLOutsideQuotes(s, func(_ int, ch byte) bool {
		switch ch {
		case '[':
			depth++
		case ']':
			if depth--; depth == 0 {
				closed = true
				return true
			}
		}
		return false
	})
	return closed
}

func parseTOMLScalar(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if s[0] == '"' || s[0] == '\'' {
		if len(s) < 2 || s[len(s)-1] != s[0] {
			return "", false
		}
		if s[0] == '"' {
			if u, err := strconv.Unquote(s); err == nil {
				return u, true
			}
		}
		return s[1 : len(s)-1], true
	}
	if s[0] == '{' || s[0] == '[' {
		return "", false
	}
	return s, true
}

func unquoteTOMLKey(raw string) string {
	if len(raw) >= 2 && ((raw[0] == '"' && raw[len(raw)-1] == '"') || (raw[0] == '\'' && raw[len(raw)-1] == '\'')) {
		return raw[1 : len(raw)-1]
	}
	return raw
}

func splitTOMLDottedKey(raw string) ([]string, bool) {
	rawParts := splitTOMLOutside(raw, '.', false)
	out := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		pt := strings.TrimSpace(p)
		if pt == "" {
			return nil, false
		}
		if pt[0] == '"' || pt[0] == '\'' {
			if len(pt) < 2 || pt[len(pt)-1] != pt[0] {
				return nil, false
			}
			pt = pt[1 : len(pt)-1]
		} else if strings.ContainsAny(pt, "\"' \t") {
			return nil, false
		}
		out = append(out, pt)
	}
	return out, len(out) > 0
}

// cutTOMLKeyValue splits a key/value pair at the first '=' outside quotes, because quoted
// TOML keys such as "a=b" may contain one.
func cutTOMLKeyValue(raw string) (key []string, val string, ok bool) {
	eqIdx := -1
	walkTOMLOutsideQuotes(raw, func(pos int, ch byte) bool {
		if ch == '=' {
			eqIdx = pos
		}
		return ch == '#' || ch == '='
	})
	if eqIdx <= 0 {
		return nil, "", false
	}
	key, ok = splitTOMLDottedKey(raw[:eqIdx])
	return key, raw[eqIdx+1:], ok
}

func joinTOMLSection(base string, segs []string) string {
	if len(segs) == 0 {
		return base
	}
	if base == "" {
		return strings.Join(segs, ".")
	}
	return base + "." + strings.Join(segs, ".")
}

func consumeTOMLMultilineString(firstRest string, rawLines []string, nextIdx int) (string, int, bool) {
	q, cur, idx, firstLine := firstRest[0], firstRest[3:], nextIdx, true
	var b strings.Builder
	for {
		for j := 0; j < len(cur); {
			if q == '"' && cur[j] == '\\' {
				if j+1 < len(cur) {
					b.WriteString(cur[j : j+2])
					j += 2
				} else {
					j++
				}
				continue
			}
			if cur[j] == q {
				run := 1
				for j+run < len(cur) && cur[j+run] == q {
					run++
				}
				if run >= 3 {
					if run > 5 || strings.TrimSpace(stripTOMLComment(cur[j+run:])) != "" {
						return "", idx, false
					}
					b.WriteString(cur[j : j+run-3])
					return b.String(), idx, true
				}
				b.WriteString(cur[j : j+run])
				j += run
				continue
			}
			b.WriteByte(cur[j])
			j++
		}
		if idx >= len(rawLines) {
			return "", idx, false
		}
		if !firstLine || len(cur) > 0 {
			b.WriteByte('\n')
		}
		firstLine, cur, idx = false, rawLines[idx], idx+1
	}
}

func parseSimpleTOML(data []byte) ([]tomlEntry, bool) {
	rawLines := strings.Split(strings.ReplaceAll(string(stripUTF8BOM(data)), "\r\n", "\n"), "\n")
	var entries []tomlEntry
	section := ""
	for i := 0; i < len(rawLines); {
		lineNo, rawLine := i+1, rawLines[i]
		i++
		trimmedRaw := strings.TrimSpace(rawLine)
		if trimmedRaw == "" || strings.HasPrefix(trimmedRaw, "#") {
			continue
		}
		if strings.HasPrefix(trimmedRaw, "[") {
			line := strings.TrimSpace(stripTOMLComment(rawLine))
			switch {
			case strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]"):
				section = strings.TrimSpace(line[2 : len(line)-2])
			case !strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]"):
				section = strings.TrimSpace(line[1 : len(line)-1])
			default:
				return nil, false
			}
			continue
		}
		keyParts, valRaw, keyOK := cutTOMLKeyValue(rawLine)
		if !keyOK {
			return nil, false
		}
		entrySec, key := joinTOMLSection(section, keyParts[:len(keyParts)-1]), keyParts[len(keyParts)-1]
		valRaw = strings.TrimLeft(valRaw, " \t")
		if strings.HasPrefix(valRaw, `"""`) || strings.HasPrefix(valRaw, `'''`) {
			mlVal, nextI, mlOK := consumeTOMLMultilineString(valRaw, rawLines, i)
			if !mlOK {
				return nil, false
			}
			i = nextI
			entries = append(entries, tomlEntry{section: entrySec, key: key, values: []string{mlVal}, line: lineNo})
			continue
		}
		val := strings.TrimSpace(stripTOMLComment(valRaw))
		if val == "" {
			return nil, false
		}
		if strings.HasPrefix(val, "[") {
			for !tomlArrayClosed(val) && i < len(rawLines) {
				val += " " + strings.TrimSpace(stripTOMLComment(rawLines[i]))
				i++
			}
			if !tomlArrayClosed(val) {
				return nil, false
			}
		}
		var ok bool
		if entries, ok = appendTOMLValue(entries, entrySec, key, val, lineNo, 0); !ok {
			return nil, false
		}
	}
	return entries, true
}

func appendTOMLValue(entries []tomlEntry, sec, key, raw string, lineNo, depth int) ([]tomlEntry, bool) {
	val := strings.TrimSpace(raw)
	if depth > 16 || val == "" {
		return nil, false
	}
	switch {
	case strings.HasPrefix(val, "["):
		if !strings.HasSuffix(val, "]") || !tomlArrayClosed(val) {
			return nil, false
		}
		var items []string
		before := len(entries)
		for _, p := range splitTOMLOutside(strings.TrimSpace(val[1:len(val)-1]), ',', true) {
			pt := strings.TrimSpace(p)
			if pt == "" {
				continue
			}
			var ok bool
			if pt[0] == '{' || pt[0] == '[' {
				entries, ok = appendTOMLValue(entries, sec, key, pt, lineNo, depth+1)
			} else {
				var s string
				s, ok = parseTOMLScalar(pt)
				items = append(items, s)
			}
			if !ok {
				return nil, false
			}
		}
		if len(items) > 0 || len(entries) == before {
			entries = append(entries, tomlEntry{section: sec, key: key, values: items, line: lineNo})
		}
		return entries, true
	case strings.HasPrefix(val, "{"):
		if !strings.HasSuffix(val, "}") {
			return nil, false
		}
		subSec := joinTOMLSection(sec, []string{key})
		for _, part := range splitTOMLOutside(strings.TrimSpace(val[1:len(val)-1]), ',', true) {
			pt := strings.TrimSpace(part)
			if pt == "" {
				continue
			}
			ikParts, iv, ok := cutTOMLKeyValue(pt)
			if !ok {
				return nil, false
			}
			if entries, ok = appendTOMLValue(entries, joinTOMLSection(subSec, ikParts[:len(ikParts)-1]), ikParts[len(ikParts)-1], iv, lineNo, depth+1); !ok {
				return nil, false
			}
		}
		return entries, true
	default:
		scalar, ok := parseTOMLScalar(val)
		if !ok {
			return nil, false
		}
		return append(entries, tomlEntry{section: sec, key: key, values: []string{scalar}, line: lineNo}), true
	}
}

func (e *agentSecEmitter) scanCodexConfigFile(data []byte) {
	entries, ok := parseSimpleTOML(data)
	if !ok {
		e.emit(policy.RuleAgentSecPolicyInvalid, "invalid-codex-config", 1,
			fmt.Sprintf("Codex configuration %s fails strict TOML parsing", e.relPath))
		return
	}
	mcpAuth := map[string]bool{}
	for _, ent := range entries {
		srvName, sub := codexMCPServerParts(ent.section)
		if srvName == "" {
			continue
		}
		lk := strings.ToLower(ent.key)
		if sub == "http_headers" || sub == "env_http_headers" || sub == "headers" || sub == "auth" || sub == "oauth" ||
			lk == "bearer_token_env_var" || lk == "http_headers" || lk == "env_http_headers" || lk == "headers" || lk == "auth" || lk == "oauth" || lk == "token" {
			mcpAuth[srvName] = true
		}
	}

	for _, ent := range entries {
		lk, secLower := strings.ToLower(ent.key), strings.ToLower(ent.section)
		firstVal := ""
		if len(ent.values) > 0 {
			firstVal = strings.TrimSpace(ent.values[0])
		}
		valLower := strings.ToLower(firstVal)

		switch lk {
		case "sandbox_mode", "sandbox":
			if valLower == "danger-full-access" || valLower == "none" || valLower == "disabled" || valLower == "false" {
				e.emit(policy.RuleAgentSecUnsafeSandbox, fmt.Sprintf("codex-sandbox:%s:%s", secLower, valLower), ent.line,
					fmt.Sprintf("Codex config sets %s = %q, disabling filesystem/process sandboxing", ent.key, firstVal))
			}
		case "approval_policy", "ask_for_approval":
			if valLower == "never" {
				e.emit(policy.RuleAgentSecUnsafeSandbox, fmt.Sprintf("codex-approval:%s:never", secLower), ent.line,
					fmt.Sprintf("Codex config sets %s = \"never\", allowing unrestricted unattended tool execution", ent.key))
			}
		case "dangerously_bypass_approvals_and_sandbox":
			if valLower == "true" {
				e.emit(policy.RuleAgentSecUnsafeSandbox, "codex-bypass:"+secLower, ent.line,
					"Codex config sets dangerously_bypass_approvals_and_sandbox = true")
			}
		case "writable_roots", "roots", "allowed_directories":
			for _, v := range ent.values {
				if reason, bad := classifyUnsafeAgentPath(v, true); bad {
					e.emit(policy.RuleAgentSecPathScope, fmt.Sprintf("codex-root:%s:%s", secLower, reason), ent.line,
						fmt.Sprintf("Codex config %s includes excessive path scope (%s)", ent.key, reason))
				}
			}
		case "network_access":
			if strings.Contains(secLower, "sandbox") && valLower == "true" {
				e.emit(policy.RuleAgentSecPathScope, "codex-network:"+secLower, ent.line,
					"Codex sandbox configuration enables unrestricted outbound network_access = true")
			}
		}

		if srvName, sub := codexMCPServerParts(ent.section); srvName != "" {
			if sub == "" && (lk == "url" || lk == "server_url" || lk == "endpoint" || lk == "sse") {
				e.checkRemoteMCPTransportURL(srvName, ent.key, firstVal, ent.line, mcpAuth[srvName])
			}
			if sub == "env" || sub == "http_headers" || sub == "headers" || sub == "auth" {
				e.checkSecretKeyValue(fmt.Sprintf("codex:mcp:%s:%s:%s", srvName, sub, lk), ent.key, firstVal, ent.line)
			}
			if sub == "" && lk == "args" {
				for idx, arg := range ent.values {
					if reason, unsafe := matchUnsafeSandboxFlag(arg); unsafe {
						e.emit(policy.RuleAgentSecUnsafeSandbox, fmt.Sprintf("codex-mcp-arg:%s:%d:%s", srvName, idx, reason), ent.line,
							fmt.Sprintf("Codex MCP server %q uses unsafe sandbox/approval flag (%s)", srvName, reason))
					}
					if reason, bad := classifyUnsafeAgentPath(arg, false); bad {
						e.emit(policy.RuleAgentSecPathScope, fmt.Sprintf("codex-mcp-path:%s:%d:%s", srvName, idx, reason), ent.line,
							fmt.Sprintf("Codex MCP server %q grants excessive filesystem scope (%s)", srvName, reason))
					}
					if matchesHardcodedSecretValue(arg) {
						e.emit(policy.RuleAgentSecSecretInConfig, fmt.Sprintf("codex-mcp-secret-arg:%s:%d", srvName, idx), ent.line,
							fmt.Sprintf("Codex MCP server %q embeds a hardcoded credential in args[%d]", srvName, idx))
					}
				}
			}
			continue
		}
		e.checkSecretKeyValue(fmt.Sprintf("codex:%s:%s", secLower, lk), ent.key, firstVal, ent.line)
	}
}

func codexMCPServerParts(section string) (string, string) {
	trimmed := strings.TrimSpace(section)
	const prefix = "mcp_servers."
	if len(trimmed) <= len(prefix) || !strings.EqualFold(trimmed[:len(prefix)], prefix) {
		return "", ""
	}
	rest := trimmed[len(prefix):]
	if name, sub, ok := strings.Cut(rest, "."); ok {
		return unquoteTOMLKey(name), strings.ToLower(strings.TrimSpace(sub))
	}
	return unquoteTOMLKey(rest), ""
}

// --- CI Workflow Scanner (.github/workflows/*.yml|*.yaml, .gitlab-ci.yml) ---

type workflowPermSummary struct {
	writeAll     bool
	writeScopes  []string
	readOnlyOnly bool
	line         int
}

func parseGHAPermissions(n *yaml.Node) workflowPermSummary {
	if n == nil {
		return workflowPermSummary{}
	}
	s := workflowPermSummary{line: n.Line}
	switch n.Kind {
	case yaml.ScalarNode:
		switch strings.ToLower(strings.TrimSpace(n.Value)) {
		case "write-all":
			s.writeAll = true
			s.writeScopes = []string{"write-all"}
		case "read-all":
			s.readOnlyOnly = true
		}
	case yaml.MappingNode:
		allSafe := true
		for _, pair := range agentMappingEntries(n) {
			if pair[0] == nil || pair[1] == nil || pair[1].Kind != yaml.ScalarNode {
				continue
			}
			access := strings.ToLower(strings.TrimSpace(pair[1].Value))
			if access == "write" {
				s.writeScopes = append(s.writeScopes, pair[0].Value+":write")
				allSafe = false
			} else if access != "read" && access != "none" {
				allSafe = false
			}
		}
		s.readOnlyOnly = allSafe && len(s.writeScopes) == 0
	default:
	}
	return s
}

func extractGHAUntrustedTrigger(root *yaml.Node) (string, int) {
	onNode := yamlMappingValue(root, "on")
	if onNode == nil {
		return "", 0
	}
	isUntrusted := func(v string) bool {
		lv := strings.ToLower(strings.TrimSpace(v))
		return lv == "pull_request_target" || lv == "issue_comment"
	}
	for _, item := range yamlScalarList(onNode) {
		if isUntrusted(item.Value) {
			return strings.ToLower(strings.TrimSpace(item.Value)), item.Line
		}
	}
	for _, pair := range agentMappingEntries(onNode) {
		if pair[0] != nil && isUntrusted(pair[0].Value) {
			return strings.ToLower(strings.TrimSpace(pair[0].Value)), pair[0].Line
		}
	}
	return "", 0
}

func (e *agentSecEmitter) scanGitHubActionsWorkflow(root *yaml.Node) {
	untrustedTrigger, triggerLine := extractGHAUntrustedTrigger(root)
	topPerm := parseGHAPermissions(yamlMappingValue(root, "permissions"))
	e.scanSecretMapping("gha:env", yamlMappingValue(root, "env"))

	jobsNode := yamlMappingValue(root, "jobs")
	if jobsNode == nil || jobsNode.Kind != yaml.MappingNode {
		if untrustedTrigger != "" && (topPerm.writeAll || len(topPerm.writeScopes) > 0) {
			e.emit(policy.RuleAgentSecCITrigger, "gha-trigger-write:"+untrustedTrigger, triggerLine,
				fmt.Sprintf("GitHub Actions workflow triggers on untrusted %s with write permissions (%s)", untrustedTrigger, strings.Join(topPerm.writeScopes, ", ")))
		}
		return
	}

	for _, jobPair := range agentMappingEntries(jobsNode) {
		if jobPair[0] == nil || jobPair[1] == nil || jobPair[1].Kind != yaml.MappingNode {
			continue
		}
		jobName, jobNode := jobPair[0].Value, jobPair[1]
		effPerm := topPerm
		if jobPermNode := yamlMappingValue(jobNode, "permissions"); jobPermNode != nil {
			effPerm = parseGHAPermissions(jobPermNode)
		}
		jobEnv := yamlMappingValue(jobNode, "env")
		e.scanSecretMapping("gha:job:"+jobName+":env", jobEnv)
		jobHasSecretEnv := nodeContainsSecretRef(jobEnv, 0)

		jobHasAgentStep, jobAgentWithSecret, agentLine := false, false, jobPair[0].Line
		if stepsNode := yamlMappingValue(jobNode, "steps"); stepsNode != nil && stepsNode.Kind == yaml.SequenceNode {
			for stepIdx, step := range stepsNode.Content {
				if step == nil || step.Kind != yaml.MappingNode {
					continue
				}
				e.scanSecretMapping(fmt.Sprintf("gha:job:%s:step:%d:env", jobName, stepIdx), yamlMappingValue(step, "env"))
				e.scanSecretMapping(fmt.Sprintf("gha:job:%s:step:%d:with", jobName, stepIdx), yamlMappingValue(step, "with"))
				e.scanCIUnsafeFlagsInStep(jobName, stepIdx, step)
				if isAgent, sLine := stepInvokesCodingAgent(step); isAgent {
					if !jobHasAgentStep {
						agentLine = sLine
					}
					jobHasAgentStep = true
					if jobHasSecretEnv || nodeContainsSecretRef(step, 0) {
						jobAgentWithSecret = true
					}
				}
			}
		}

		hasWrite := effPerm.writeAll || len(effPerm.writeScopes) > 0
		if untrustedTrigger != "" {
			switch {
			case jobHasAgentStep && (hasWrite || jobAgentWithSecret || !effPerm.readOnlyOnly):
				detail := "unrestricted token permissions"
				if hasWrite {
					detail = fmt.Sprintf("write permissions (%s)", strings.Join(effPerm.writeScopes, ", "))
				} else if jobAgentWithSecret {
					detail = "secrets exposed to coding-agent step"
				}
				e.emit(policy.RuleAgentSecCITrigger, fmt.Sprintf("gha-agent-trigger:%s:%s", untrustedTrigger, jobName), agentLine,
					fmt.Sprintf("CI job %q runs a coding-agent step on untrusted %s trigger with %s", jobName, untrustedTrigger, detail))
			case hasWrite:
				line := max(effPerm.line, 1)
				if effPerm.line < 1 {
					line = triggerLine
				}
				e.emit(policy.RuleAgentSecCITrigger, fmt.Sprintf("gha-trigger-write:%s:%s", untrustedTrigger, jobName), line,
					fmt.Sprintf("CI job %q runs on untrusted %s trigger with write permissions (%s)", jobName, untrustedTrigger, strings.Join(effPerm.writeScopes, ", ")))
			}
		} else if jobHasAgentStep && effPerm.writeAll {
			line := effPerm.line
			if line < 1 {
				line = agentLine
			}
			e.emit(policy.RuleAgentSecCITrigger, "gha-agent-write-all:"+jobName, line,
				fmt.Sprintf("CI job %q runs a coding-agent step with permissions: write-all", jobName))
		}
	}
}

func (e *agentSecEmitter) scanCIUnsafeFlagsInStep(jobName string, stepIdx int, step *yaml.Node) {
	if runNode := yamlMappingValue(step, "run"); runNode != nil && runNode.Kind == yaml.ScalarNode {
		e.checkMultilineCommandUnsafeFlags(fmt.Sprintf("ci:%s:step:%d", jobName, stepIdx), runNode.Value, runNode.Line)
	}
	for _, p := range agentMappingEntries(yamlMappingValue(step, "with")) {
		if p[1] != nil && p[1].Kind == yaml.ScalarNode {
			if reason, unsafe := matchUnsafeCommandLine(p[1].Value); unsafe {
				e.emit(policy.RuleAgentSecUnsafeSandbox, fmt.Sprintf("ci-with-sandbox:%s:%d:%s:%s", jobName, stepIdx, strings.ToLower(p[0].Value), reason), p[1].Line,
					fmt.Sprintf("CI job %q step %d passes unsafe sandbox/approval bypass (%s) via with.%s", jobName, stepIdx+1, reason, p[0].Value))
			}
		}
	}
}

func (e *agentSecEmitter) checkMultilineCommandUnsafeFlags(scope, cmd string, startLine int) {
	for idx, rawLine := range strings.Split(cmd, "\n") {
		if reason, unsafe := matchUnsafeCommandLine(rawLine); unsafe {
			line := startLine + idx
			if idx == 0 && strings.Contains(cmd, "\n") {
				line = startLine + 1
			}
			e.emit(policy.RuleAgentSecUnsafeSandbox, fmt.Sprintf("ci-run-sandbox:%s:%s", scope, reason), line,
				fmt.Sprintf("CI workflow step (%s) invokes coding agent with unsafe bypass flag (%s)", scope, reason))
		}
	}
}

func stepInvokesCodingAgent(step *yaml.Node) (bool, int) {
	if uses := yamlMappingValue(step, "uses"); uses != nil && uses.Kind == yaml.ScalarNode {
		lu := strings.ToLower(strings.TrimSpace(uses.Value))
		for _, marker := range []string{"claude-code-action", "claude-code", "codex-action", "copilot-swe-agent", "run-gemini-cli", "gemini-cli", "opencode", "aider"} {
			if strings.Contains(lu, marker) {
				return true, uses.Line
			}
		}
	}
	if runNode := yamlMappingValue(step, "run"); runNode != nil && runNode.Kind == yaml.ScalarNode && reAgentCLICommand.MatchString(runNode.Value) {
		return true, runNode.Line
	}
	for _, field := range []string{"env", "with"} {
		for _, p := range agentMappingEntries(yamlMappingValue(step, field)) {
			if p[0] != nil && p[1] != nil && p[1].Kind == yaml.ScalarNode &&
				reAgentSecretRefExpr.MatchString(p[1].Value) &&
				(reAgentCISecretName.MatchString(p[0].Value) || reAgentCISecretName.MatchString(p[1].Value)) {
				return true, p[1].Line
			}
		}
	}
	return false, 0
}

func nodeContainsSecretRef(n *yaml.Node, depth int) bool {
	if n == nil || depth > maxAgentSecYAMLDepth {
		return false
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return reAgentSecretRefExpr.MatchString(n.Value)
	case yaml.MappingNode:
		for _, p := range agentMappingEntries(n) {
			if nodeContainsSecretRef(p[1], depth+1) {
				return true
			}
		}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			if nodeContainsSecretRef(item, depth+1) {
				return true
			}
		}
	default:
	}
	return false
}

func (e *agentSecEmitter) scanGitLabCIWorkflow(root *yaml.Node) {
	e.scanSecretMapping("gitlab:variables", yamlMappingValue(root, "variables"))
	for _, pair := range agentMappingEntries(root) {
		if pair[0] == nil || pair[1] == nil || pair[1].Kind != yaml.MappingNode {
			continue
		}
		jobName, jobNode := pair[0].Value, pair[1]
		if strings.HasPrefix(jobName, ".") || strings.EqualFold(jobName, "variables") || strings.EqualFold(jobName, "workflow") || strings.EqualFold(jobName, "default") {
			continue
		}
		e.scanSecretMapping("gitlab:job:"+jobName+":variables", yamlMappingValue(jobNode, "variables"))
		hasAgent, agentLine := false, pair[0].Line
		for _, scriptKey := range []string{"before_script", "script", "after_script"} {
			for _, cmdNode := range yamlScalarList(yamlMappingValue(jobNode, scriptKey)) {
				e.checkMultilineCommandUnsafeFlags(fmt.Sprintf("gitlab:%s:%s", jobName, scriptKey), cmdNode.Value, cmdNode.Line)
				if reAgentCLICommand.MatchString(cmdNode.Value) {
					hasAgent, agentLine = true, cmdNode.Line
				}
			}
		}
		if gitlabJobHasMRTrigger(jobNode) && hasAgent {
			e.emit(policy.RuleAgentSecCITrigger, "gitlab-mr-agent:"+jobName, agentLine,
				fmt.Sprintf("GitLab CI job %q runs a coding agent on merge request pipeline events", jobName))
		}
	}
}

func gitlabJobHasMRTrigger(jobNode *yaml.Node) bool {
	for _, s := range yamlScalarList(yamlMappingValue(jobNode, "only")) {
		if lv := strings.ToLower(strings.TrimSpace(s.Value)); lv == "merge_requests" || lv == "external_pull_requests" {
			return true
		}
	}
	if rules := yamlMappingValue(jobNode, "rules"); rules != nil && rules.Kind == yaml.SequenceNode {
		for _, r := range rules.Content {
			if cond := yamlMappingValue(r, "if"); cond != nil && cond.Kind == yaml.ScalarNode {
				lc := strings.ToLower(cond.Value)
				if strings.Contains(lc, "merge_request_event") || strings.Contains(lc, "ci_merge_request") {
					return true
				}
			}
		}
	}
	return false
}

// --- Shared detectors for LATIS-AGENT-002, 003, 004 ---

func (e *agentSecEmitter) scanSecretMapping(scope string, m *yaml.Node) {
	for _, pair := range agentMappingEntries(m) {
		if pair[0] != nil && pair[1] != nil && pair[1].Kind == yaml.ScalarNode {
			e.checkSecretKeyValue(scope+":"+strings.ToLower(pair[0].Value), pair[0].Value, pair[1].Value, pair[1].Line)
		}
	}
}

func (e *agentSecEmitter) checkSecretKeyValue(fpKey, key, value string, line int) {
	val := strings.TrimSpace(value)
	if val == "" || isTemplateOrPlaceholder(val) {
		return
	}
	if matchesHardcodedSecretValue(val) {
		e.emit(policy.RuleAgentSecSecretInConfig, "secret-val:"+fpKey, line,
			fmt.Sprintf("Hardcoded credential or token embedded in agent configuration key %q", key))
		return
	}
	if isSecretKeyName(key) && len(val) >= 8 && !strings.EqualFold(val, "true") && !strings.EqualFold(val, "false") {
		if _, numErr := strconv.ParseFloat(val, 64); numErr != nil {
			e.emit(policy.RuleAgentSecSecretInConfig, "secret-key:"+fpKey, line,
				fmt.Sprintf("Literal secret value assigned to sensitive agent configuration key %q", key))
		}
	}
}

func (e *agentSecEmitter) checkSecretInArg(serverName string, idx int, arg string, args []*yaml.Node, line int) {
	if matchesHardcodedSecretValue(arg) {
		e.emit(policy.RuleAgentSecSecretInConfig, fmt.Sprintf("mcp-secret-arg:%s:%d", serverName, idx), line,
			fmt.Sprintf("MCP server %q embeds a hardcoded credential or token in args[%d]", serverName, idx))
		return
	}
	if flag, val, hasEq := strings.Cut(arg, "="); hasEq {
		flagName := strings.TrimLeft(flag, "-")
		e.checkSecretKeyValue(fmt.Sprintf("mcp:%s:argflag:%d:%s", serverName, idx, strings.ToLower(flagName)), flagName, val, line)
		return
	}
	switch strings.ToLower(strings.TrimSpace(arg)) {
	case "--api-key", "--apikey", "--token", "--auth-token", "--bearer", "--secret", "--password", "--passwd", "-h", "--header":
		if idx+1 < len(args) && args[idx+1] != nil && args[idx+1].Kind == yaml.ScalarNode {
			if nextVal := strings.TrimSpace(args[idx+1].Value); !strings.HasPrefix(nextVal, "-") {
				flagName := strings.TrimLeft(arg, "-")
				e.checkSecretKeyValue(fmt.Sprintf("mcp:%s:argpair:%d:%s", serverName, idx+1, strings.ToLower(flagName)), flagName, nextVal, args[idx+1].Line)
			}
		}
	}
}

func isTemplateOrPlaceholder(raw string) bool {
	s := strings.TrimSpace(raw)
	for _, pfx := range []string{"bearer ", "basic ", "token "} {
		if len(s) > len(pfx) && strings.EqualFold(s[:len(pfx)], pfx) {
			s = strings.TrimSpace(s[len(pfx):])
			break
		}
	}
	if s == "" || strings.Contains(s, "${") || strings.Contains(s, "{{") || reAgentEnvRef.MatchString(s) || (strings.HasPrefix(s, "<") && strings.HasSuffix(s, ">")) {
		return true
	}
	ls := strings.ToLower(s)
	return slices.ContainsFunc([]string{"env:", "op://", "vault://", "secret://", "aws-sm://", "gcp-sm://"}, func(p string) bool { return strings.HasPrefix(ls, p) }) || reAgentPlaceholder.MatchString(s)
}

func matchesHardcodedSecretValue(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || isTemplateOrPlaceholder(s) {
		return false
	}
	if strings.Contains(s, "-----BEGIN ") && strings.Contains(s, "PRIVATE KEY-----") {
		return true
	}
	checkTok := s
	if hdr, rest, ok := strings.Cut(s, ":"); ok && strings.EqualFold(strings.TrimSpace(hdr), "authorization") {
		checkTok = strings.TrimSpace(rest)
	}
	for _, pfx := range []string{"bearer ", "token "} {
		if len(checkTok) > len(pfx) && strings.EqualFold(checkTok[:len(pfx)], pfx) {
			tok := strings.TrimSpace(checkTok[len(pfx):])
			return len(tok) >= 12 && !strings.ContainsAny(tok, " \t") && !isTemplateOrPlaceholder(tok)
		}
	}
	if _, rhs, hasEq := strings.Cut(s, "="); hasEq && !strings.Contains(s, "://") {
		if rhs = strings.TrimSpace(rhs); rhs != "" && !isTemplateOrPlaceholder(rhs) && hasKnownSecretPrefix(rhs) {
			return true
		}
	}
	return hasKnownSecretPrefix(s)
}

func hasKnownSecretPrefix(s string) bool {
	if strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	if reAgentAWSKey.MatchString(s) || (strings.HasPrefix(s, "AIza") && len(s) >= 20) {
		return true
	}
	return len(s) >= 16 && slices.ContainsFunc([]string{"sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "glpat_", "npm_", "pypi-"}, func(p string) bool { return strings.HasPrefix(s, p) })
}

func isSecretKeyName(key string) bool {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(key), "-", "_"))
	if norm == "" {
		return false
	}
	for _, safeSuffix := range []string{"_ENV", "_ENV_VAR", "_VAR", "_FILE", "_PATH", "_DIR", "_URL", "_URI", "_HOST", "_PORT", "_ENABLED", "_MODE", "_TYPE", "_NAME", "_HEADER", "_PREFIX", "_TIMEOUT", "_TTL", "_EXPIRY", "_ISSUER", "_AUDIENCE", "_SCOPE", "_SCOPES"} {
		if strings.HasSuffix(norm, safeSuffix) {
			return false
		}
	}
	if slices.Contains([]string{"AUTHORIZATION", "X_API_KEY", "API_KEY", "APIKEY", "SECRET_KEY", "ACCESS_TOKEN", "AUTH_TOKEN", "BEARER_TOKEN", "PRIVATE_KEY", "PASSWORD", "PASSWD", "CLIENT_SECRET", "TOKEN", "SECRET"}, norm) {
		return true
	}
	return slices.ContainsFunc([]string{"_API_KEY", "_APIKEY", "_TOKEN", "_SECRET", "_SECRET_KEY", "_PASSWORD", "_PASSWD", "_PRIVATE_KEY", "_ACCESS_KEY", "_AUTH_TOKEN", "_CLIENT_SECRET"}, func(s string) bool {
		return strings.HasSuffix(norm, s)
	})
}

func isWildcardToolSpec(raw string) bool {
	return slices.Contains([]string{"*", "Bash(*)", "Bash(**)", "Bash", "Shell(*)", "Shell(**)", "bash(*)", "bash(**)"}, strings.TrimSpace(raw))
}

func matchCommonUnsafeBypass(ls string) (string, bool) {
	for _, flag := range []string{"--dangerously-bypass-approvals-and-sandbox", "--dangerously-skip-permissions", "danger-full-access"} {
		if strings.Contains(ls, flag) {
			return flag, true
		}
	}
	return "", false
}

func matchUnsafeSandboxFlag(raw string) (string, bool) {
	ls := strings.ToLower(strings.TrimSpace(raw))
	if flag, ok := matchCommonUnsafeBypass(ls); ok {
		return flag, true
	}
	if ls == "--privileged" || ls == "--no-sandbox" {
		return ls, true
	}
	return "", false
}

func matchUnsafeCommandLine(raw string) (string, bool) {
	if flag, ok := matchCommonUnsafeBypass(strings.ToLower(raw)); ok {
		return flag, true
	}
	if reAgentUnsafeYolo.MatchString(raw) {
		return "unattended-approval-bypass", true
	}
	return "", false
}

func (e *agentSecEmitter) checkPathScopeNode(scope string, n *yaml.Node, checkGlobs bool) {
	for _, item := range yamlScalarList(n) {
		raw := item.Value
		if strings.Contains(scope, "volume") || strings.Contains(scope, "mount") {
			raw, _, _ = strings.Cut(strings.TrimSpace(raw), ":")
		}
		if reason, bad := classifyUnsafeAgentPath(raw, checkGlobs); bad {
			e.emit(policy.RuleAgentSecPathScope, fmt.Sprintf("path-scope:%s:%s", scope, reason), item.Line,
				fmt.Sprintf("Agent configuration (%s) grants excessive path scope (%s)", scope, reason))
		}
	}
}

func (e *agentSecEmitter) checkNetworkScopeNode(scope, key string, n *yaml.Node) {
	if n == nil {
		return
	}
	switch n.Kind {
	case yaml.ScalarNode:
		v := strings.TrimSpace(n.Value)
		if v == "*" || strings.EqualFold(v, "all") || (strings.Contains(strings.ToLower(key), "allowall") && strings.EqualFold(v, "true")) {
			e.emit(policy.RuleAgentSecPathScope, "net-scope:"+scope, n.Line,
				fmt.Sprintf("Agent configuration (%s) grants unrestricted network scope (%s=%s)", scope, key, v))
		}
	case yaml.SequenceNode:
		for _, item := range yamlScalarList(n) {
			if strings.TrimSpace(item.Value) == "*" {
				e.emit(policy.RuleAgentSecPathScope, "net-scope:"+scope+":*", item.Line,
					fmt.Sprintf("Agent configuration (%s) grants wildcard network domain \"*\"", scope))
			}
		}
	default:
	}
}

func classifyUnsafeAgentPath(raw string, checkGlobs bool) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.Contains(s, "://") {
		return "", false
	}
	if checkGlobs && (s == "**" || s == "**/*" || s == "/**" || s == "/*") {
		return "wildcard-root:" + s, true
	}
	slash := strings.ReplaceAll(s, "\\", "/")
	if slash == "/" || slash == "/*" || slash == "/**" {
		return "host-root", true
	}
	if len(slash) >= 2 && ((slash[0] >= 'a' && slash[0] <= 'z') || (slash[0] >= 'A' && slash[0] <= 'Z')) && slash[1] == ':' {
		if rest := slash[2:]; rest == "" || rest == "/" || rest == "/*" {
			return "drive-root", true
		}
	}
	if slices.Contains(strings.Split(slash, "/"), "..") {
		return "parent-traversal", true
	}
	lower := strings.ToLower(slash)
	if slices.Contains([]string{"~", "~/", "$home", "${home}", "$home/", "${home}/"}, lower) {
		return "home-root", true
	}
	for _, sensitive := range []string{"/.ssh", "/.aws", "/.gnupg", "/.kube", "/.docker", "/.netrc", "/.npmrc", "/.pypirc", "/.git-credentials", "/.config/gcloud"} {
		if strings.Contains(lower, sensitive) {
			return "sensitive-home-path:" + sensitive, true
		}
	}
	for _, sysRoot := range []string{"/etc", "/root", "/proc", "/sys", "/var/run/docker.sock"} {
		if lower == sysRoot || strings.HasPrefix(lower, sysRoot+"/") {
			return "sensitive-system-path:" + sysRoot, true
		}
	}
	return "", false
}
