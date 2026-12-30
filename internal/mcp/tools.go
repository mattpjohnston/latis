package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/probe"
	"github.com/mattpjohnston/latis/internal/scanner"
)

const (
	errCodeExecDisabled    = "exec_disabled"
	errCodeNetworkDisabled = "network_disabled"
	errCodePathEscape      = "path_escape"
	errCodeInvalidArgument = "invalid_argument"
	errCodeUnknownTool     = "unknown_tool"
	errCodeBadGitRef       = "bad_git_ref"
	errCodeStepNotFound    = "step_not_found"
	errCodeInternalError   = "internal_error"

	maxToolArgJSONDepth = 64

	defaultPageLimit = 50
	maxPageLimit     = 200

	auditEpistemicNote = "audit-state records combine static observations and caller-supplied assertions; they are not independently replayable verification receipts"
)

type toolError struct {
	code string
	msg  string
}

func (e *toolError) Error() string {
	return e.msg
}

func newToolError(code, msg string) error {
	return &toolError{code: code, msg: msg}
}

func newToolErrorf(code, format string, args ...any) error {
	return &toolError{code: code, msg: fmt.Sprintf(format, args...)}
}

type toolDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations toolAnnotations `json:"annotations"`
}

// toolAnnotations carries the MCP 2025-03-26 behaviour hints. Every hint is explicit because
// the protocol defaults assume a destructive, open-world tool.
type toolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	OpenWorldHint   bool `json:"openWorldHint"`
}

var packEnum = []string{string(model.PackPQC), string(model.PackHardening), string(model.PackAgentSec), string(model.PackSupplyChain), string(model.PackAll)}

func (s *Server) policyProperty() map[string]any {
	return map[string]any{
		"type":        "string",
		"description": "Policy profile (default from server config).",
		"enum":        []string{string(policy.ProfileNSAHybrid2026), string(policy.ProfileQuantumLeap2027), string(policy.ProfileCNSA20)},
		"default":     string(s.cfg.Policy.Profile),
	}
}

func (s *Server) packProperty() map[string]any {
	return map[string]any{
		"type":        "string",
		"description": "Rule pack: pqc, hardening, agent-sec, supply-chain, or all (default from server config).",
		"enum":        packEnum,
		"default":     string(s.cfg.Policy.EffectivePack()),
	}
}

func limitProperty(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc, "default": defaultPageLimit}
}

func offsetProperty(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc, "default": 0}
}

func boolProperty(desc string, def bool) map[string]any {
	return map[string]any{"type": "boolean", "description": desc, "default": def}
}

func (s *Server) toolDefinitions() []toolDef {
	execDesc := "Request command execution during verification (rejected unless server started with --allow-exec)."
	if s.cfg.AllowExec {
		execDesc = "Request command execution during verification (defaults to false / passive mode)."
	}
	probeDesc := "Discover live endpoints from repository configs (default discover_only=true) or probe explicit targets with SSRF/IMDS dial guards. Live probing (discover_only=false) requires starting the server with --allow-probe or --allow-exec."
	liveProbe := s.cfg.AllowProbe || s.cfg.AllowExec
	if liveProbe {
		probeDesc = "Discover live endpoints from repository configs (default discover_only=true) or probe explicit targets with SSRF/IMDS dial guards (live probing enabled)."
	}
	return []toolDef{
		{
			Name:        "latis_scan",
			Annotations: toolAnnotations{ReadOnlyHint: true},
			Description: "Scan the confined repository (or optional subpath filter) deterministically under policy and pack, returning paginated findings.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"subpath":       map[string]any{"type": "string", "description": "Optional repo-relative directory or file filter."},
					"policy":        s.policyProperty(),
					"pack":          s.packProperty(),
					"include_tests": boolProperty("Include findings in test files.", false),
					"limit":         limitProperty("Maximum findings returned (default 50, max 200)."),
					"offset":        offsetProperty("Finding pagination offset."),
				},
			},
		},
		{
			Name:        "latis_diff",
			Annotations: toolAnnotations{ReadOnlyHint: true},
			Description: "Evaluate a git range (base..head) for posture regressions and cross-file runtime compatibility issues. Read 'decision' for the effective gate result ('gate_status' remains regression-only PASS/FAIL for compatibility).",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"range":          map[string]any{"type": "string", "description": "Git range base..head (default main..HEAD).", "default": "main..HEAD"},
					"policy":         s.policyProperty(),
					"pack":           s.packProperty(),
					"fail_on_compat": boolProperty("Include compatibility issues as blocking decision reasons (default false).", false),
					"limit":          limitProperty("Maximum regressions and compatibility issues returned per page (default 50, max 200)."),
					"offset":         offsetProperty("Pagination offset for regressions and compatibility issues."),
				},
			},
		},
		{
			Name:        "latis_plan",
			Annotations: toolAnnotations{ReadOnlyHint: true},
			Description: "Build a dependency-ordered remediation wave plan for the confined repository.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"base":             map[string]any{"type": "string", "description": "Base branch or ref (default main).", "default": "main"},
					"policy":           s.policyProperty(),
					"pack":             s.packProperty(),
					"include_findings": boolProperty("Include per-step finding arrays in steps (default false to keep step summaries compact).", false),
					"step_id":          map[string]any{"type": "string", "description": "Optional step ID filter."},
					"limit":            limitProperty("Maximum remediation steps returned (default 50, max 200)."),
					"offset":           offsetProperty("Step pagination offset."),
				},
			},
		},
		{
			Name:        "latis_verify_step",
			Annotations: toolAnnotations{ReadOnlyHint: !s.cfg.AllowExec, DestructiveHint: s.cfg.AllowExec, OpenWorldHint: s.cfg.AllowExec},
			Description: "Verify base..head against immutable git objects and return latis-verify-step/v1 results. Passive (no arbitrary command execution) by default.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"plan_path":              map[string]any{"type": "string", "description": "Optional repo-relative path to a wave plan JSON file."},
					"step_id":                map[string]any{"type": "string", "description": "Optional step ID within the plan."},
					"base":                   map[string]any{"type": "string", "description": "Base ref or commit SHA (default main)."},
					"head":                   map[string]any{"type": "string", "description": "Head ref or commit SHA (default HEAD).", "default": "HEAD"},
					"policy":                 s.policyProperty(),
					"pack":                   s.packProperty(),
					"targets":                map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional target file paths or globs."},
					"rules":                  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional expected rule IDs."},
					"required_manifest_path": map[string]any{"type": "string", "description": "Optional repo-relative path to a latis-required-checks/v1 required-checks manifest."},
					"allow_exec":             boolProperty(execDesc, false),
				},
			},
		},
		{
			Name:        "latis_probe",
			Annotations: toolAnnotations{ReadOnlyHint: !liveProbe, OpenWorldHint: liveProbe},
			Description: probeDesc,
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"targets":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional explicit probe targets (tls://, ssh://, jwks://, oidc://)."},
					"discover_only": boolProperty("Only discover endpoints without dialing network (default true; live probing with false requires --allow-probe or --allow-exec).", true),
					"policy":        s.policyProperty(),
					"pack":          s.packProperty(),
					"vantage":       map[string]any{"type": "string", "description": "Network vantage: external or internal (default external).", "enum": []string{string(probe.VantageExternal), string(probe.VantageInternal)}, "default": string(probe.VantageExternal)},
				},
			},
		},
		{
			Name:        "latis_audit_status",
			Annotations: toolAnnotations{ReadOnlyHint: true},
			Description: "Read .latis/audit-state.json coverage ledger records with explicit epistemic provenance labels.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"limit":  limitProperty("Maximum finding records returned (default 50, max 200)."),
					"offset": offsetProperty("Pagination offset."),
				},
			},
		},
		{
			Name:        "latis_receipt_verify",
			Annotations: toolAnnotations{ReadOnlyHint: true},
			Description: "Verify a latis-receipt/v1 receipt for integrity, git binding, anti-drift, scope, and optional signature and deterministic replay. Never executes repository commands.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"receipt_path"},
				"properties": map[string]any{
					"receipt_path":           map[string]any{"type": "string", "description": "Repo-relative path to a latis-receipt/v1 JSON receipt file."},
					"required_manifest_path": map[string]any{"type": "string", "description": "Optional repo-relative path to a latis-required-checks/v1 required-checks manifest."},
					"public_key":             map[string]any{"type": "string", "description": "Repo-relative trusted Ed25519 public key PEM file or directory of PEM keys, selected by the caller."},
					"require_signature":      boolProperty("Require a verified receipt signature (default false).", false),
					"replay":                 boolProperty("Independently replay deterministic checks against immutable git objects (default false; passive only).", false),
					"require_verified":       boolProperty("Require change_accepted=true for satisfied=true (default false still requires valid=true).", false),
				},
			},
		},
	}
}

func (s *Server) callTool(ctx context.Context, params toolCallParams) toolCallResult {
	var (
		payload any
		err     error
	)
	switch params.Name {
	case "latis_scan":
		payload, err = s.handleScan(ctx, params.Arguments)
	case "latis_diff":
		payload, err = s.handleDiff(ctx, params.Arguments)
	case "latis_plan":
		payload, err = s.handlePlan(ctx, params.Arguments)
	case "latis_verify_step":
		payload, err = s.handleVerifyStep(ctx, params.Arguments)
	case "latis_probe":
		payload, err = s.handleProbe(ctx, params.Arguments)
	case "latis_audit_status":
		payload, err = s.handleAuditStatus(params.Arguments)
	case "latis_receipt_verify":
		payload, err = s.handleReceiptVerify(ctx, params.Arguments)
	default:
		return s.errorToolResult(errCodeUnknownTool, fmt.Sprintf("unknown tool %q", params.Name))
	}
	if err != nil {
		code, msg := classifyToolError(err)
		return s.errorToolResult(code, msg)
	}
	return s.jsonToolResult(payload)
}

func classifyToolError(err error) (code, msg string) {
	if err == nil {
		return "", ""
	}
	var te *toolError
	if errors.As(err, &te) {
		return te.code, te.msg
	}
	msg = err.Error()
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "not found in remediation plan"):
		return errCodeStepNotFound, msg
	case strings.Contains(lower, "resolve base ref "),
		strings.Contains(lower, "resolve head ref "),
		strings.Contains(lower, "resolve base tree "),
		strings.Contains(lower, "resolve head tree "),
		strings.Contains(lower, "invalid git range "),
		strings.Contains(lower, "invalid git ref "),
		strings.Contains(lower, "invalid base ref "),
		strings.Contains(lower, "invalid head ref "),
		strings.Contains(lower, "invalid range "):
		return errCodeBadGitRef, msg
	case strings.Contains(lower, "escapes repository root"),
		strings.Contains(lower, "escapes from parent"):
		return errCodePathEscape, msg
	case strings.Contains(lower, "unknown rule id"),
		strings.Contains(lower, "unknown rule pack"),
		strings.Contains(lower, "invalid policy"),
		strings.Contains(lower, "invalid pack"),
		strings.Contains(lower, "invalid probe"),
		strings.Contains(lower, "unsupported probe"),
		strings.Contains(lower, "empty probe target"),
		strings.Contains(lower, "at least one probe target"),
		strings.Contains(lower, "parse --plan "),
		strings.Contains(lower, "missing a steps array"),
		strings.Contains(lower, "pass --step "),
		strings.Contains(lower, "must not be whitespace-only"),
		strings.Contains(lower, "receipt path is required"):
		return errCodeInvalidArgument, msg
	default:
		return errCodeInternalError, msg
	}
}

func utf8SafeTruncate(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func (s *Server) errorToolResult(code, msg string) toolCallResult {
	if strings.TrimSpace(code) == "" {
		code = errCodeInternalError
	}
	b, _ := json.Marshal(map[string]any{
		"error_code": code,
		"error":      msg,
	})
	if len(b) <= s.cfg.MaxResponseBytes {
		return toolCallResult{
			Content: []toolTextContent{{Type: "text", Text: string(b)}},
			IsError: true,
		}
	}
	minimal, _ := json.Marshal(map[string]any{
		"error_code": code,
		"error":      "truncated",
		"truncated":  true,
	})
	if len(minimal) > s.cfg.MaxResponseBytes {
		minimal, _ = json.Marshal(map[string]any{
			"error_code": code,
			"error":      "",
			"truncated":  true,
		})
	}
	if len(minimal) > s.cfg.MaxResponseBytes {
		minimal, _ = json.Marshal(map[string]any{"error": "truncated", "truncated": true})
	}
	fallback := minimal
	capBytes := min(s.cfg.MaxResponseBytes, len(msg))
	for capBytes > 0 {
		trimmed := utf8SafeTruncate(msg, capBytes)
		candidate, mErr := json.Marshal(map[string]any{
			"error_code": code,
			"error":      trimmed,
			"truncated":  true,
		})
		if mErr == nil && len(candidate) <= s.cfg.MaxResponseBytes {
			fallback = candidate
			break
		}
		if len(trimmed) <= 1 {
			break
		}
		capBytes = len(trimmed) / 2
	}
	return toolCallResult{
		Content: []toolTextContent{{Type: "text", Text: string(fallback)}},
		IsError: true,
	}
}

func (s *Server) jsonToolResult(payload any) toolCallResult {
	b, err := json.Marshal(payload)
	if err != nil {
		return s.errorToolResult(errCodeInternalError, "marshal tool output: "+err.Error())
	}
	if len(b) > s.cfg.MaxResponseBytes {
		minimal, _ := json.Marshal(map[string]any{"truncated": true})
		previewCap := min(max(s.cfg.MaxResponseBytes-len(minimal)-48, 0), len(b))
		fallback := minimal
		raw := string(b)
		for previewCap > 0 {
			trimmed := utf8SafeTruncate(raw, previewCap)
			candidate, mErr := json.Marshal(map[string]any{
				"truncated":    true,
				"total_bytes":  len(b),
				"max_bytes":    s.cfg.MaxResponseBytes,
				"preview_text": trimmed,
			})
			if mErr == nil && len(candidate) <= s.cfg.MaxResponseBytes {
				fallback = candidate
				break
			}
			if len(trimmed) <= 1 {
				break
			}
			previewCap = len(trimmed) / 2
		}
		if len(fallback) == 0 || len(fallback) > s.cfg.MaxResponseBytes {
			fallback = minimal
		}
		return toolCallResult{
			Content: []toolTextContent{{Type: "text", Text: string(fallback)}},
		}
	}
	return toolCallResult{
		Content: []toolTextContent{{Type: "text", Text: string(b)}},
	}
}

func (s *Server) resolvePolicy(polName, packName string) (policy.Policy, error) {
	pol := s.cfg.Policy
	if strings.TrimSpace(polName) != "" {
		resolved, err := policy.Default(polName)
		if err != nil {
			return policy.Policy{}, newToolError(errCodeInvalidArgument, err.Error())
		}
		resolved.Pack = pol.Pack
		pol = resolved
	}
	if strings.TrimSpace(packName) != "" {
		pack, err := policy.ParsePack(packName)
		if err != nil {
			return policy.Policy{}, newToolError(errCodeInvalidArgument, err.Error())
		}
		pol.Pack = pack
	}
	return pol, nil
}

func resolveConfinedRepoPath(repoRoot, rawRel string, requireRegular bool) (string, string, error) {
	trimmed := strings.TrimSpace(rawRel)
	if trimmed == "" || trimmed == "." {
		if requireRegular {
			return "", "", newToolError(errCodeInvalidArgument, "path must reference a regular file inside the repository")
		}
		return repoRoot, ".", nil
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", "", newToolError(errCodePathEscape, "path contains NUL byte")
	}
	if filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, `\`) {
		return "", "", newToolErrorf(errCodePathEscape, "absolute path %q is not allowed", rawRel)
	}
	slashed := filepath.ToSlash(trimmed)
	if strings.Contains(slashed, `\`) {
		return "", "", newToolErrorf(errCodePathEscape, "backslash path %q is not allowed", rawRel)
	}
	clean := path.Clean(slashed)
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", "", newToolErrorf(errCodePathEscape, "path %q escapes repository root", rawRel)
	}

	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return "", "", fmt.Errorf("open confined repo root: %w", err)
	}
	defer func() { _ = root.Close() }()

	info, err := root.Stat(clean)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "escape") {
			return "", "", newToolErrorf(errCodePathEscape, "path %q escapes repository root", rawRel)
		}
		if linfo, lErr := root.Lstat(clean); lErr == nil && linfo.Mode()&os.ModeSymlink != 0 {
			return "", "", newToolErrorf(errCodePathEscape, "path %q escapes repository root via symlink", rawRel)
		}
		return "", "", newToolErrorf(errCodeInvalidArgument, "path %q is inaccessible inside repository root: %v", rawRel, err)
	}
	if requireRegular && !info.Mode().IsRegular() {
		return "", "", newToolErrorf(errCodeInvalidArgument, "path %q must be a regular file", rawRel)
	}
	return filepath.Join(repoRoot, filepath.FromSlash(clean)), clean, nil
}

func toolArgFieldTypes(dst any) (map[string]reflect.Type, []string) {
	t := reflect.TypeOf(dst)
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil || t.Kind() != reflect.Struct {
		return nil, nil
	}
	fields := make(map[string]reflect.Type, t.NumField())
	names := make([]string, 0, t.NumField())
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name == "" {
			name = f.Name
		}
		fields[name] = f.Type
		names = append(names, name)
	}
	sort.Strings(names)
	return fields, names
}

func validateStrictToolArgsJSON(data []byte, validFields map[string]reflect.Type, validNames []string) error {
	if bytes.IndexByte(data, 0) >= 0 {
		return newToolError(errCodeInvalidArgument, "invalid arguments: contains NUL byte")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return newToolErrorf(errCodeInvalidArgument, "invalid arguments JSON: %v", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return newToolError(errCodeInvalidArgument, "invalid arguments: expected JSON object")
	}

	seenExact := make(map[string]bool)
	seenLower := make(map[string]bool)
	for dec.More() {
		keyTok, keyErr := dec.Token()
		if keyErr != nil {
			return newToolErrorf(errCodeInvalidArgument, "invalid arguments JSON: %v", keyErr)
		}
		key, isStr := keyTok.(string)
		if !isStr {
			return newToolError(errCodeInvalidArgument, "invalid arguments: object keys must be strings")
		}
		if seenExact[key] {
			return newToolErrorf(errCodeInvalidArgument, "duplicate argument %q", key)
		}
		lowerKey := strings.ToLower(key)
		if seenLower[lowerKey] {
			return newToolErrorf(errCodeInvalidArgument, "duplicate argument %q", key)
		}
		seenExact[key] = true
		seenLower[lowerKey] = true

		if _, known := validFields[key]; !known {
			return newToolErrorf(errCodeInvalidArgument, "unknown argument %q (valid fields: %s)", key, strings.Join(validNames, ", "))
		}
		if skipErr := skipStrictJSONValue(dec, 1); skipErr != nil {
			return skipErr
		}
	}

	endTok, endErr := dec.Token()
	if endErr != nil {
		return newToolErrorf(errCodeInvalidArgument, "invalid arguments JSON: %v", endErr)
	}
	if endTok != json.Delim('}') {
		return newToolError(errCodeInvalidArgument, "invalid arguments JSON: expected closing brace")
	}
	if _, trailErr := dec.Token(); !errors.Is(trailErr, io.EOF) {
		return newToolError(errCodeInvalidArgument, "invalid arguments: unexpected trailing JSON data")
	}
	return nil
}

func skipStrictJSONValue(dec *json.Decoder, depth int) error {
	if depth > maxToolArgJSONDepth {
		return newToolError(errCodeInvalidArgument, "invalid arguments: JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return newToolErrorf(errCodeInvalidArgument, "invalid arguments JSON: %v", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			kTok, kErr := dec.Token()
			if kErr != nil {
				return newToolErrorf(errCodeInvalidArgument, "invalid arguments JSON: %v", kErr)
			}
			k, isStr := kTok.(string)
			if !isStr {
				return newToolError(errCodeInvalidArgument, "invalid arguments: object keys must be strings")
			}
			if seen[k] {
				return newToolErrorf(errCodeInvalidArgument, "duplicate key %q in arguments", k)
			}
			seen[k] = true
			if vErr := skipStrictJSONValue(dec, depth+1); vErr != nil {
				return vErr
			}
		}
		endTok, endErr := dec.Token()
		if endErr != nil || endTok != json.Delim('}') {
			return newToolError(errCodeInvalidArgument, "invalid arguments JSON: expected closing brace")
		}
		return nil
	case '[':
		for dec.More() {
			if eErr := skipStrictJSONValue(dec, depth+1); eErr != nil {
				return eErr
			}
		}
		endTok, endErr := dec.Token()
		if endErr != nil || endTok != json.Delim(']') {
			return newToolError(errCodeInvalidArgument, "invalid arguments JSON: expected closing bracket")
		}
		return nil
	default:
		return newToolErrorf(errCodeInvalidArgument, "invalid arguments JSON: unexpected delimiter %q", delim)
	}
}

func expectedJSONTypeName(t reflect.Type) string {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil {
		return "valid value"
	}
	switch t.Kind() {
	case reflect.String:
		return "string"
	case reflect.Bool:
		return "boolean"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "integer"
	case reflect.Float32, reflect.Float64:
		return "number"
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.String {
			return "array of strings"
		}
		return "array"
	case reflect.Struct, reflect.Map:
		return "object"
	default:
		return "valid value"
	}
}

func formatDecodeArgError(err error, validFields map[string]reflect.Type, validNames []string) error {
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		field := strings.TrimPrefix(strings.TrimSpace(typeErr.Field), ".")
		if field == "" {
			return newToolError(errCodeInvalidArgument, "invalid arguments: expected JSON object")
		}
		wantType := expectedJSONTypeName(typeErr.Type)
		if fieldType, ok := validFields[field]; ok && fieldType.Kind() == reflect.Slice && typeErr.Type != fieldType {
			wantType = expectedJSONTypeName(fieldType)
		}
		return newToolErrorf(errCodeInvalidArgument, "invalid argument %q: expected %s", field, wantType)
	}
	var syntaxErr *json.SyntaxError
	if errors.As(err, &syntaxErr) {
		return newToolErrorf(errCodeInvalidArgument, "invalid arguments JSON: %v", syntaxErr)
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "json: unknown field ") {
		unknown := strings.TrimPrefix(msg, "json: unknown field ")
		return newToolErrorf(errCodeInvalidArgument, "unknown argument %s (valid fields: %s)", unknown, strings.Join(validNames, ", "))
	}
	return newToolErrorf(errCodeInvalidArgument, "invalid arguments: %s", msg)
}

func decodeToolArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	validFields, validNames := toolArgFieldTypes(dst)
	if err := validateStrictToolArgsJSON(trimmed, validFields, validNames); err != nil {
		return err
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return formatDecodeArgError(err, validFields, validNames)
	}
	if _, trailErr := dec.Token(); !errors.Is(trailErr, io.EOF) {
		return newToolError(errCodeInvalidArgument, "invalid arguments: unexpected trailing JSON data")
	}
	return nil
}

func validateSafeGitArg(label, val string) error {
	if strings.HasPrefix(val, "-") {
		return newToolErrorf(errCodeBadGitRef, "invalid %s %q: leading '-' is not allowed", label, val)
	}
	for _, r := range val {
		if r == 0 || r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return newToolErrorf(errCodeBadGitRef, "invalid %s %q: contains control or whitespace character", label, val)
		}
	}
	return nil
}

func paginateBounds(offset, limit int) (int, int) {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = defaultPageLimit
	}
	if limit > maxPageLimit {
		limit = maxPageLimit
	}
	return offset, limit
}

func (s *Server) handleScan(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Subpath      string `json:"subpath"`
		Policy       string `json:"policy"`
		Pack         string `json:"pack"`
		IncludeTests bool   `json:"include_tests"`
		Limit        int    `json:"limit"`
		Offset       int    `json:"offset"`
	}
	if err := decodeToolArgs(raw, &args); err != nil {
		return nil, err
	}
	pol, err := s.resolvePolicy(args.Policy, args.Pack)
	if err != nil {
		return nil, err
	}
	pol.FlagTestFiles = args.IncludeTests

	_, cleanSub, err := resolveConfinedRepoPath(s.cfg.RepoRoot, args.Subpath, false)
	if err != nil {
		return nil, err
	}
	res, err := scanner.ScanRepo(ctx, s.cfg.RepoRoot, pol)
	if err != nil {
		return nil, err
	}
	findings := res.ActiveFindings
	if cleanSub != "." {
		filtered := make([]model.Finding, 0)
		prefix := cleanSub + "/"
		for _, f := range findings {
			nf := filepath.ToSlash(f.File)
			if nf == cleanSub || strings.HasPrefix(nf, prefix) {
				filtered = append(filtered, f)
			}
		}
		findings = filtered
	}
	offset, limit := paginateBounds(args.Offset, args.Limit)
	total := len(findings)
	if offset > total {
		offset = total
	}
	end := min(offset+limit, total)
	out := map[string]any{
		"repo":            res.Repo,
		"policy":          res.Policy,
		"pack":            res.Pack,
		"commit_sha":      res.CommitSHA,
		"subpath":         cleanSub,
		"files_scanned":   res.FilesScanned,
		"certs_inspected": res.CertsInspected,
		"asset_count":     len(res.Assets),
		"exempted_count":  res.ExemptedCount,
		"test_suppressed": res.TestSuppressed,
		"feedback_muted":  res.FeedbackMuted,
		"audit_skipped":   res.AuditSkipped,
		"expired_waivers": res.ExpiredWaivers,
		"total_findings":  total,
		"offset":          offset,
		"limit":           limit,
		"truncated":       end < total,
		"findings":        findings[offset:end],
	}
	if res.WorkingTreeDirty {
		out["working_tree_dirty"] = true
	}
	if res.SizeSkipped > 0 {
		out["size_skipped"] = res.SizeSkipped
		out["size_skipped_files"] = res.SizeSkippedFiles
	}
	if res.NonRegularSkipped > 0 {
		out["non_regular_skipped"] = res.NonRegularSkipped
	}
	if res.ParseErrors > 0 {
		out["parse_errors"] = res.ParseErrors
		out["parse_error_files"] = res.ParseErrorFiles
	}
	return out, nil
}

func (s *Server) handleDiff(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Range        string `json:"range"`
		Policy       string `json:"policy"`
		Pack         string `json:"pack"`
		FailOnCompat *bool  `json:"fail_on_compat"`
		Limit        int    `json:"limit"`
		Offset       int    `json:"offset"`
	}
	if err := decodeToolArgs(raw, &args); err != nil {
		return nil, err
	}
	pol, err := s.resolvePolicy(args.Policy, args.Pack)
	if err != nil {
		return nil, err
	}
	gitRange := strings.TrimSpace(args.Range)
	if gitRange == "" {
		gitRange = "main..HEAD"
	}
	if err = validateSafeGitArg("range", gitRange); err != nil {
		return nil, err
	}
	if left, right, ok := strings.Cut(gitRange, ".."); ok {
		if strings.HasPrefix(left, "-") || strings.HasPrefix(strings.TrimPrefix(right, "."), "-") {
			return nil, newToolErrorf(errCodeBadGitRef, "invalid range %q: leading '-' is not allowed", gitRange)
		}
	}
	failCompat := false
	if args.FailOnCompat != nil {
		failCompat = *args.FailOnCompat
	}
	res, err := diffgate.EvaluateRangeWithOptions(ctx, s.cfg.RepoRoot, gitRange, pol, model.DiffEvalOptions{
		FailOnCompat: failCompat,
	})
	if err != nil {
		return nil, err
	}
	offset, limit := paginateBounds(args.Offset, args.Limit)
	totalReg := len(res.Regressions)
	totalCompat := len(res.CompatIssues)
	regStart := min(offset, totalReg)
	regEnd := min(regStart+limit, totalReg)
	compatStart := min(offset, totalCompat)
	compatEnd := min(compatStart+limit, totalCompat)
	effectiveOffset := min(offset, max(totalReg, totalCompat))

	out := map[string]any{
		"repo":                res.Repo,
		"policy":              res.Policy,
		"pack":                res.Pack,
		"range":               res.Range,
		"base_sha":            res.BaseSHA,
		"head_sha":            res.HeadSHA,
		"gate_status":         res.GateStatus,
		"decision":            res.Decision,
		"blocking_reasons":    res.BlockingReasons,
		"evaluated_options":   res.EvaluatedOptions,
		"changed_files":       res.ChangedFiles,
		"total_regressions":   totalReg,
		"total_compat_issues": totalCompat,
		"offset":              effectiveOffset,
		"limit":               limit,
		"truncated":           regEnd < totalReg || compatEnd < totalCompat,
		"regressions":         res.Regressions[regStart:regEnd],
		"compat_issues":       res.CompatIssues[compatStart:compatEnd],
	}
	if res.SizeSkipped > 0 {
		out["size_skipped"] = res.SizeSkipped
		out["size_skipped_files"] = res.SizeSkippedFiles
	}
	if res.ParseErrors > 0 {
		out["parse_errors"] = res.ParseErrors
		out["parse_error_files"] = res.ParseErrorFiles
	}
	if res.AgentPolicyDiff != nil {
		out["agent_policy_diff"] = res.AgentPolicyDiff
	}
	if res.MCPManifestDiff != nil {
		out["mcp_manifest_diff"] = res.MCPManifestDiff
	}
	return out, nil
}

type mcpPlanStep struct {
	ID           string           `json:"id"`
	Wave         int              `json:"wave"`
	Scope        plan.Scope       `json:"scope"`
	Title        string           `json:"title"`
	Branch       string           `json:"branch,omitempty"`
	BaseBranch   string           `json:"base_branch,omitempty"`
	DependsOn    []string         `json:"depends_on"`
	Files        []string         `json:"files"`
	Rules        []model.RuleID   `json:"rules"`
	FindingCount int              `json:"finding_count"`
	Findings     *[]model.Finding `json:"findings,omitempty"`
	VerifyCmds   []string         `json:"verify_cmds"`
}

func (s *Server) handlePlan(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Base            string `json:"base"`
		Policy          string `json:"policy"`
		Pack            string `json:"pack"`
		IncludeFindings bool   `json:"include_findings"`
		StepID          string `json:"step_id"`
		Limit           int    `json:"limit"`
		Offset          int    `json:"offset"`
	}
	if err := decodeToolArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.StepID != "" && strings.TrimSpace(args.StepID) == "" {
		return nil, newToolError(errCodeInvalidArgument, "step_id must not be whitespace-only")
	}
	pol, err := s.resolvePolicy(args.Policy, args.Pack)
	if err != nil {
		return nil, err
	}
	base := strings.TrimSpace(args.Base)
	if base == "" {
		base = "main"
	}
	if err = validateSafeGitArg("base", base); err != nil {
		return nil, err
	}
	scanRes, err := scanner.ScanRepo(ctx, s.cfg.RepoRoot, pol)
	if err != nil {
		return nil, err
	}
	built := plan.Build(scanRes, base)
	filteredSteps := built.Steps
	stepIDFilter := strings.TrimSpace(args.StepID)
	if stepIDFilter != "" {
		matched := make([]plan.Step, 0, 1)
		for _, st := range built.Steps {
			if st.ID == stepIDFilter {
				matched = append(matched, st)
			}
		}
		if len(matched) == 0 {
			return nil, newToolErrorf(errCodeStepNotFound, "step %q not found in remediation plan", stepIDFilter)
		}
		filteredSteps = matched
	}
	offset, limit := paginateBounds(args.Offset, args.Limit)
	totalFiltered := len(filteredSteps)
	if offset > totalFiltered {
		offset = totalFiltered
	}
	end := min(offset+limit, totalFiltered)
	projected := make([]mcpPlanStep, 0, end-offset)
	for _, st := range filteredSteps[offset:end] {
		item := mcpPlanStep{
			ID:           st.ID,
			Wave:         st.Wave,
			Scope:        st.Scope,
			Title:        st.Title,
			Branch:       st.Branch,
			BaseBranch:   st.BaseBranch,
			DependsOn:    st.DependsOn,
			Files:        st.Files,
			Rules:        st.Rules,
			FindingCount: st.FindingCount,
			VerifyCmds:   st.VerifyCmds,
		}
		if args.IncludeFindings {
			findingsCopy := st.Findings
			if findingsCopy == nil {
				findingsCopy = []model.Finding{}
			}
			item.Findings = &findingsCopy
		}
		projected = append(projected, item)
	}
	out := map[string]any{
		"repo":             built.Repo,
		"policy":           built.Policy,
		"base_branch":      built.BaseBranch,
		"total_findings":   built.TotalFindings,
		"total_steps":      built.TotalSteps,
		"include_findings": args.IncludeFindings,
		"offset":           offset,
		"limit":            limit,
		"truncated":        end < totalFiltered,
		"steps":            projected,
	}
	if built.Pack != "" {
		out["pack"] = built.Pack
	}
	if built.CommitSHA != "" {
		out["commit_sha"] = built.CommitSHA
	}
	if built.WorkingTreeDirty {
		out["working_tree_dirty"] = true
	}
	if built.SizeSkipped > 0 {
		out["size_skipped"] = built.SizeSkipped
		out["size_skipped_files"] = built.SizeSkippedFiles
	}
	if stepIDFilter != "" {
		out["step_id"] = stepIDFilter
	}
	return out, nil
}

func (s *Server) handleVerifyStep(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		PlanPath             string   `json:"plan_path"`
		StepID               string   `json:"step_id"`
		Base                 string   `json:"base"`
		Head                 string   `json:"head"`
		Policy               string   `json:"policy"`
		Pack                 string   `json:"pack"`
		Targets              []string `json:"targets"`
		Rules                []string `json:"rules"`
		RequiredManifestPath string   `json:"required_manifest_path"`
		AllowExec            bool     `json:"allow_exec"`
	}
	if err := decodeToolArgs(raw, &args); err != nil {
		return nil, err
	}
	if !s.cfg.AllowExec && args.AllowExec {
		return nil, newToolError(errCodeExecDisabled, "command execution is disabled on this MCP server (start with --allow-exec to permit)")
	}
	pol, err := s.resolvePolicy(args.Policy, args.Pack)
	if err != nil {
		return nil, err
	}
	baseRef := strings.TrimSpace(args.Base)
	if baseRef != "" {
		if refErr := validateSafeGitArg("base", baseRef); refErr != nil {
			return nil, refErr
		}
	}
	headRef := strings.TrimSpace(args.Head)
	if headRef != "" {
		if refErr := validateSafeGitArg("head", headRef); refErr != nil {
			return nil, refErr
		}
	}
	planAbs := ""
	if strings.TrimSpace(args.PlanPath) != "" {
		var pathErr error
		planAbs, _, pathErr = resolveConfinedRepoPath(s.cfg.RepoRoot, args.PlanPath, true)
		if pathErr != nil {
			return nil, pathErr
		}
	}
	manifestAbs := ""
	if args.RequiredManifestPath != "" {
		if strings.TrimSpace(args.RequiredManifestPath) == "" {
			return nil, newToolError(errCodeInvalidArgument, "required_manifest_path must not be whitespace-only")
		}
		var pathErr error
		manifestAbs, _, pathErr = resolveConfinedRepoPath(s.cfg.RepoRoot, args.RequiredManifestPath, true)
		if pathErr != nil {
			return nil, pathErr
		}
	}
	var rules []model.RuleID
	if len(args.Rules) > 0 {
		rules = make([]model.RuleID, 0, len(args.Rules))
		for _, r := range args.Rules {
			rules = append(rules, model.RuleID(r))
		}
	}
	noExec := !s.cfg.AllowExec || !args.AllowExec
	return migrate.RunVerifyStep(ctx, migrate.VerifyStepOptions{
		RepoRoot:             s.cfg.RepoRoot,
		Policy:               pol,
		PlanPath:             planAbs,
		StepID:               strings.TrimSpace(args.StepID),
		BaseRef:              baseRef,
		HeadRef:              headRef,
		Targets:              args.Targets,
		Rules:                rules,
		NoExec:               noExec,
		RequiredManifestPath: manifestAbs,
		LatisVersion:         s.cfg.Version,
	})
}

func (s *Server) handleReceiptVerify(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		ReceiptPath          string `json:"receipt_path"`
		RequiredManifestPath string `json:"required_manifest_path"`
		PublicKey            string `json:"public_key"`
		RequireSignature     bool   `json:"require_signature"`
		Replay               bool   `json:"replay"`
		RequireVerified      bool   `json:"require_verified"`
	}
	if err := decodeToolArgs(raw, &args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(args.ReceiptPath) == "" {
		return nil, newToolError(errCodeInvalidArgument, "receipt_path is required")
	}
	receiptAbs, _, err := resolveConfinedRepoPath(s.cfg.RepoRoot, args.ReceiptPath, true)
	if err != nil {
		return nil, err
	}
	manifestAbs := ""
	if args.RequiredManifestPath != "" {
		if strings.TrimSpace(args.RequiredManifestPath) == "" {
			return nil, newToolError(errCodeInvalidArgument, "required_manifest_path must not be whitespace-only")
		}
		var pathErr error
		manifestAbs, _, pathErr = resolveConfinedRepoPath(s.cfg.RepoRoot, args.RequiredManifestPath, true)
		if pathErr != nil {
			return nil, pathErr
		}
	}
	var keyRoot *os.Root
	var keyPath string
	if args.PublicKey != "" {
		if strings.TrimSpace(args.PublicKey) == "" {
			return nil, newToolError(errCodeInvalidArgument, "public_key must not be whitespace-only")
		}
		_, keyPath, err = resolveConfinedRepoPath(s.cfg.RepoRoot, args.PublicKey, false)
		if err != nil {
			return nil, err
		}
		keyRoot, err = os.OpenRoot(s.cfg.RepoRoot)
		if err != nil {
			return nil, fmt.Errorf("open confined repo root: %w", err)
		}
		defer func() { _ = keyRoot.Close() }()
	}
	res, err := migrate.VerifyReceipt(ctx, migrate.ReceiptVerifyOptions{
		ReceiptPath:          receiptAbs,
		RepoRoot:             s.cfg.RepoRoot,
		RequiredManifestPath: manifestAbs,
		PublicKeyPath:        keyPath,
		PublicKeyRoot:        keyRoot,
		RequireSignature:     args.RequireSignature,
		Replay:               args.Replay,
		AllowExec:            false,
	})
	if err != nil {
		return nil, err
	}
	// Canonical receipt status values compared directly to honor the .golangci.yml
	// mcp-boundary depguard allowlist without importing internal/receipt.
	baselineValid := res.ParseError == "" &&
		res.Integrity == "valid" &&
		res.GitBinding != "invalid" &&
		res.Replay != "mismatch" &&
		!res.SignatureFailed() &&
		len(res.SpecDrift) == 0
	out := map[string]any{
		"receipt_id":         res.ReceiptID,
		"provenance_class":   res.ProvenanceClass,
		"verdict":            res.Verdict,
		"integrity":          res.Integrity,
		"git_binding":        res.GitBinding,
		"replay":             res.Replay,
		"scope_completeness": res.ScopeCompleteness,
		"trusted_producer":   res.TrustedProducer,
		"change_accepted":    res.ChangeAccepted,
		"valid":              baselineValid,
		"require_verified":   args.RequireVerified,
		"satisfied":          baselineValid && (!args.RequireVerified || res.ChangeAccepted),
	}
	if res.StepID != "" {
		out["step_id"] = res.StepID
	}
	if res.SignatureStatus != "" {
		out["signature_status"] = res.SignatureStatus
	}
	if res.Policy != "" {
		out["policy"] = res.Policy
	}
	if res.Pack != "" {
		out["pack"] = res.Pack
	}
	if res.BaseSHA != "" {
		out["base_sha"] = res.BaseSHA
	}
	if res.HeadCommitSHA != "" {
		out["head_commit_sha"] = res.HeadCommitSHA
	}
	if res.HeadTreeSHA != "" {
		out["head_tree_sha"] = res.HeadTreeSHA
	}
	if res.CurrentHeadSHA != "" {
		out["current_head_sha"] = res.CurrentHeadSHA
	}
	if len(res.SkippedChecks) > 0 {
		out["skipped_checks"] = res.SkippedChecks
	}
	if len(res.Obligations) > 0 {
		out["obligations"] = res.Obligations
	}
	if res.ParseError != "" {
		out["parse_error"] = res.ParseError
	}
	if res.FreshnessWarning != "" {
		out["freshness_warning"] = res.FreshnessWarning
	}
	if len(res.SpecDrift) > 0 {
		out["spec_drift"] = res.SpecDrift
	}
	if len(res.Reasons) > 0 {
		out["reasons"] = res.Reasons
	}
	return out, nil
}

func (s *Server) handleProbe(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Targets      []string `json:"targets"`
		DiscoverOnly *bool    `json:"discover_only"`
		Policy       string   `json:"policy"`
		Pack         string   `json:"pack"`
		Vantage      string   `json:"vantage"`
	}
	if err := decodeToolArgs(raw, &args); err != nil {
		return nil, err
	}
	pol, err := s.resolvePolicy(args.Policy, args.Pack)
	if err != nil {
		return nil, err
	}
	discoverOnly := true
	if args.DiscoverOnly != nil {
		discoverOnly = *args.DiscoverOnly
	}
	vantage := probe.VantageExternal
	if strings.TrimSpace(args.Vantage) != "" {
		vantage = probe.Vantage(strings.ToLower(strings.TrimSpace(args.Vantage)))
		if !vantage.IsValid() {
			return nil, newToolErrorf(errCodeInvalidArgument, "invalid vantage %q (valid: external, internal)", args.Vantage)
		}
	}
	if discoverOnly {
		discovered, discErr := (probe.DiscoverOptions{Pack: pol.EffectivePack()}).Discover(s.cfg.RepoRoot)
		if discErr != nil {
			return nil, discErr
		}
		return map[string]any{
			"discover_only": true,
			"count":         len(discovered),
			"discovered":    discovered,
		}, nil
	}
	if !s.cfg.AllowExec && !s.cfg.AllowProbe {
		return nil, newToolError(errCodeNetworkDisabled, "live network probing is disabled in passive MCP mode; pass --allow-probe or --allow-exec")
	}
	var targets []probe.Target
	var discovered []probe.DiscoveredTarget
	if len(args.Targets) > 0 {
		for _, rawT := range args.Targets {
			t, tErr := probe.ParseTarget(rawT)
			if tErr != nil {
				return nil, newToolError(errCodeInvalidArgument, tErr.Error())
			}
			targets = append(targets, t)
		}
	} else {
		var discErr error
		discovered, discErr = (probe.DiscoverOptions{Pack: pol.EffectivePack()}).Discover(s.cfg.RepoRoot)
		if discErr != nil {
			return nil, discErr
		}
		for _, dt := range discovered {
			targets = append(targets, dt.Target)
		}
	}
	return probe.Run(ctx, targets, probe.Options{
		Name:                filepath.Base(s.cfg.RepoRoot),
		Timeout:             5 * time.Second,
		Concurrency:         4,
		Vantage:             vantage,
		Discovered:          discovered,
		EnforceExternalSSRF: true,
	}, pol)
}

func (s *Server) handleAuditStatus(raw json.RawMessage) (any, error) {
	var args struct {
		Limit  int `json:"limit"`
		Offset int `json:"offset"`
	}
	if err := decodeToolArgs(raw, &args); err != nil {
		return nil, err
	}
	ledger, err := policy.LoadAuditState(s.cfg.RepoRoot)
	if err != nil {
		return nil, err
	}
	sum := ledger.Summarize(s.cfg.RepoRoot)
	findings := make([]policy.AuditFindingRecord, 0, len(ledger.Findings))
	for _, rec := range ledger.Findings {
		findings = append(findings, rec)
	}
	sort.Slice(findings, func(i, j int) bool {
		return findings[i].Fingerprint < findings[j].Fingerprint
	})
	offset, limit := paginateBounds(args.Offset, args.Limit)
	total := len(findings)
	if offset > total {
		offset = total
	}
	end := min(offset+limit, total)
	out := map[string]any{
		"ledger_path":       ".latis/audit-state.json",
		"policy":            sum.Policy,
		"commit_sha":        sum.CommitSHA,
		"total_files":       sum.TotalFiles,
		"file_count":        sum.TotalFiles,
		"clean_files":       sum.CleanFiles,
		"skippable_files":   sum.SkippableFiles,
		"total_findings":    sum.TotalFindings,
		"confirmed":         sum.Confirmed,
		"needs_validation":  sum.NeedsValidation,
		"rejected":          sum.Rejected,
		"manual_assertions": sum.ManualAssertions,
		"epistemic_note":    auditEpistemicNote,
		"offset":            offset,
		"limit":             limit,
		"truncated":         end < total,
		"findings":          findings[offset:end],
	}
	if sum.UpdatedAt != "" {
		out["updated_at"] = sum.UpdatedAt
	}
	return out, nil
}
