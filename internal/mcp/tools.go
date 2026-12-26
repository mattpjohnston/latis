package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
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

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func (s *Server) toolDefinitions() []toolDef {
	execDesc := "Request command execution during verification (rejected unless server started with --allow-exec)."
	if s.cfg.AllowExec {
		execDesc = "Request command execution during verification (defaults to false / passive mode)."
	}
	return []toolDef{
		{
			Name:        "latis_scan",
			Description: "Scan the confined repository (or optional subpath filter) deterministically under policy and pack, returning paginated findings.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"subpath":       map[string]any{"type": "string", "description": "Optional repo-relative directory or file filter."},
					"policy":        map[string]any{"type": "string", "description": "Policy profile (default from server config)."},
					"pack":          map[string]any{"type": "string", "description": "Rule pack: pqc, hardening, agent-sec, or all."},
					"include_tests": map[string]any{"type": "boolean", "description": "Include findings in test files."},
					"limit":         map[string]any{"type": "integer", "description": "Maximum findings returned (default 50, max 200)."},
					"offset":        map[string]any{"type": "integer", "description": "Finding pagination offset."},
				},
			},
		},
		{
			Name:        "latis_diff",
			Description: "Evaluate a git range (base..head) for posture regressions and cross-file runtime compatibility issues. Read 'decision' for the effective gate result ('gate_status' remains regression-only PASS/FAIL for compatibility).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"range":          map[string]any{"type": "string", "description": "Git range base..head (default main..HEAD)."},
					"policy":         map[string]any{"type": "string", "description": "Policy profile."},
					"pack":           map[string]any{"type": "string", "description": "Rule pack: pqc, hardening, agent-sec, or all."},
					"fail_on_compat": map[string]any{"type": "boolean", "description": "Include compatibility issues as blocking decision reasons (default false)."},
				},
			},
		},
		{
			Name:        "latis_plan",
			Description: "Build a dependency-ordered remediation wave plan for the confined repository.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"base":   map[string]any{"type": "string", "description": "Base branch or ref (default main)."},
					"policy": map[string]any{"type": "string", "description": "Policy profile."},
					"pack":   map[string]any{"type": "string", "description": "Rule pack: pqc, hardening, agent-sec, or all."},
				},
			},
		},
		{
			Name:        "latis_verify_step",
			Description: "Verify base..head against immutable git objects and return latis-verify-step/v1 results. Passive (no arbitrary command execution) by default.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"plan_path":              map[string]any{"type": "string", "description": "Optional repo-relative path to a wave plan JSON file."},
					"step_id":                map[string]any{"type": "string", "description": "Optional step ID within the plan."},
					"base":                   map[string]any{"type": "string", "description": "Base ref or commit SHA (default main)."},
					"head":                   map[string]any{"type": "string", "description": "Head ref or commit SHA (default HEAD)."},
					"policy":                 map[string]any{"type": "string", "description": "Policy profile."},
					"pack":                   map[string]any{"type": "string", "description": "Rule pack: pqc, hardening, agent-sec, or all."},
					"targets":                map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional target file paths or globs."},
					"rules":                  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional expected rule IDs."},
					"required_manifest_path": map[string]any{"type": "string", "description": "Optional repo-relative path to a latis-required-checks/v1 required-checks manifest."},
					"allow_exec":             map[string]any{"type": "boolean", "description": execDesc},
				},
			},
		},
		{
			Name:        "latis_probe",
			Description: "Discover live endpoints from repository configs (default discover_only=true) or probe explicit targets with SSRF/IMDS dial guards.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"targets":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional explicit probe targets (tls://, ssh://, jwks://, oidc://)."},
					"discover_only": map[string]any{"type": "boolean", "description": "Only discover endpoints without dialing network (default true)."},
					"policy":        map[string]any{"type": "string", "description": "Policy profile."},
					"pack":          map[string]any{"type": "string", "description": "Rule pack: pqc, hardening, agent-sec, or all."},
					"vantage":       map[string]any{"type": "string", "description": "Network vantage: external or internal."},
				},
			},
		},
		{
			Name:        "latis_audit_status",
			Description: "Read .latis/audit-state.json coverage ledger records with explicit epistemic provenance labels.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit":  map[string]any{"type": "integer", "description": "Maximum finding records returned (default 50, max 200)."},
					"offset": map[string]any{"type": "integer", "description": "Pagination offset."},
				},
			},
		},
		{
			Name:        "latis_receipt_verify",
			Description: "Verify a canonical latis-receipt/v1 verification receipt (integrity, git binding, anti-drift, scope completeness, and optional passive deterministic replay). Strictly passive (never executes repository commands).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"receipt_path"},
				"properties": map[string]any{
					"receipt_path":           map[string]any{"type": "string", "description": "Repo-relative path to a latis-receipt/v1 JSON receipt file."},
					"required_manifest_path": map[string]any{"type": "string", "description": "Optional repo-relative path to a latis-required-checks/v1 required-checks manifest."},
					"replay":                 map[string]any{"type": "boolean", "description": "Independently replay deterministic checks against immutable git objects (default false; passive only)."},
					"require_verified":       map[string]any{"type": "boolean", "description": "Set satisfied=true only when change_accepted is true (default false)."},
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
		return s.errorToolResult(fmt.Sprintf("unknown tool %q", params.Name))
	}
	if err != nil {
		return s.errorToolResult(err.Error())
	}
	return s.jsonToolResult(payload)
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

func (s *Server) errorToolResult(msg string) toolCallResult {
	b, _ := json.Marshal(map[string]any{"error": msg})
	if len(b) <= s.cfg.MaxResponseBytes {
		return toolCallResult{
			Content: []toolTextContent{{Type: "text", Text: string(b)}},
			IsError: true,
		}
	}
	minimal, _ := json.Marshal(map[string]any{"error": "truncated", "truncated": true})
	fallback := minimal
	capBytes := min(s.cfg.MaxResponseBytes, len(msg))
	for capBytes > 0 {
		trimmed := utf8SafeTruncate(msg, capBytes)
		candidate, mErr := json.Marshal(map[string]any{
			"error":     trimmed,
			"truncated": true,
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
		return s.errorToolResult("marshal tool output: " + err.Error())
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
			return policy.Policy{}, err
		}
		resolved.Pack = pol.Pack
		pol = resolved
	}
	if strings.TrimSpace(packName) != "" {
		pack, err := policy.ParsePack(packName)
		if err != nil {
			return policy.Policy{}, err
		}
		pol.Pack = pack
	}
	return pol, nil
}

func resolveConfinedRepoPath(repoRoot, rawRel string, requireRegular bool) (string, string, error) {
	trimmed := strings.TrimSpace(rawRel)
	if trimmed == "" || trimmed == "." {
		if requireRegular {
			return "", "", errors.New("path must reference a regular file inside the repository")
		}
		return repoRoot, ".", nil
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", "", errors.New("path contains NUL byte")
	}
	if filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, `\`) {
		return "", "", fmt.Errorf("absolute path %q is not allowed", rawRel)
	}
	slashed := filepath.ToSlash(trimmed)
	if strings.Contains(slashed, `\`) {
		return "", "", fmt.Errorf("backslash path %q is not allowed", rawRel)
	}
	clean := path.Clean(slashed)
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", "", fmt.Errorf("path %q escapes repository root", rawRel)
	}

	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return "", "", fmt.Errorf("open confined repo root: %w", err)
	}
	defer func() { _ = root.Close() }()

	info, err := root.Stat(clean)
	if err != nil {
		return "", "", fmt.Errorf("path %q is inaccessible inside repository root: %w", rawRel, err)
	}
	if requireRegular && !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("path %q must be a regular file", rawRel)
	}
	return filepath.Join(repoRoot, filepath.FromSlash(clean)), clean, nil
}

func decodeToolArgs(raw json.RawMessage, dst any) error {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

func validateSafeGitArg(label, val string) error {
	if strings.HasPrefix(val, "-") {
		return fmt.Errorf("invalid %s %q: leading '-' is not allowed", label, val)
	}
	for _, r := range val {
		if r == 0 || r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return fmt.Errorf("invalid %s %q: contains control or whitespace character", label, val)
		}
	}
	return nil
}

func paginateBounds(offset, limit int) (int, int) {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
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
	return map[string]any{
		"repo":            res.Repo,
		"policy":          res.Policy,
		"pack":            res.Pack,
		"commit_sha":      res.CommitSHA,
		"subpath":         cleanSub,
		"files_scanned":   res.FilesScanned,
		"certs_inspected": res.CertsInspected,
		"asset_count":     len(res.Assets),
		"total_findings":  total,
		"offset":          offset,
		"limit":           limit,
		"truncated":       end < total,
		"findings":        findings[offset:end],
	}, nil
}

func (s *Server) handleDiff(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Range        string `json:"range"`
		Policy       string `json:"policy"`
		Pack         string `json:"pack"`
		FailOnCompat *bool  `json:"fail_on_compat"`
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
			return nil, fmt.Errorf("invalid range %q: leading '-' is not allowed", gitRange)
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
	out := map[string]any{
		"repo":              res.Repo,
		"policy":            res.Policy,
		"pack":              res.Pack,
		"range":             res.Range,
		"base_sha":          res.BaseSHA,
		"head_sha":          res.HeadSHA,
		"gate_status":       res.GateStatus,
		"decision":          res.Decision,
		"blocking_reasons":  res.BlockingReasons,
		"evaluated_options": res.EvaluatedOptions,
		"changed_files":     res.ChangedFiles,
		"regressions":       res.Regressions,
		"compat_issues":     res.CompatIssues,
	}
	if res.AgentPolicyDiff != nil {
		out["agent_policy_diff"] = res.AgentPolicyDiff
	}
	return out, nil
}

func (s *Server) handlePlan(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Base   string `json:"base"`
		Policy string `json:"policy"`
		Pack   string `json:"pack"`
	}
	if err := decodeToolArgs(raw, &args); err != nil {
		return nil, err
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
	return plan.Build(scanRes, base), nil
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
		return nil, errors.New("command execution is disabled on this MCP server (start with --allow-exec to permit)")
	}
	pol, err := s.resolvePolicy(args.Policy, args.Pack)
	if err != nil {
		return nil, err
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
			return nil, errors.New("required_manifest_path must not be whitespace-only")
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
		BaseRef:              strings.TrimSpace(args.Base),
		HeadRef:              strings.TrimSpace(args.Head),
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
		Replay               bool   `json:"replay"`
		RequireVerified      bool   `json:"require_verified"`
	}
	if err := decodeToolArgs(raw, &args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(args.ReceiptPath) == "" {
		return nil, errors.New("receipt_path is required")
	}
	receiptAbs, _, err := resolveConfinedRepoPath(s.cfg.RepoRoot, args.ReceiptPath, true)
	if err != nil {
		return nil, err
	}
	manifestAbs := ""
	if args.RequiredManifestPath != "" {
		if strings.TrimSpace(args.RequiredManifestPath) == "" {
			return nil, errors.New("required_manifest_path must not be whitespace-only")
		}
		var pathErr error
		manifestAbs, _, pathErr = resolveConfinedRepoPath(s.cfg.RepoRoot, args.RequiredManifestPath, true)
		if pathErr != nil {
			return nil, pathErr
		}
	}
	res, err := migrate.VerifyReceipt(ctx, migrate.ReceiptVerifyOptions{
		ReceiptPath:          receiptAbs,
		RepoRoot:             s.cfg.RepoRoot,
		RequiredManifestPath: manifestAbs,
		Replay:               args.Replay,
		AllowExec:            false,
	})
	if err != nil {
		return nil, err
	}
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
		"require_verified":   args.RequireVerified,
		"satisfied":          !args.RequireVerified || res.ChangeAccepted,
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
			return nil, fmt.Errorf("invalid vantage %q (valid: external, internal)", args.Vantage)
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
	var targets []probe.Target
	var discovered []probe.DiscoveredTarget
	if len(args.Targets) > 0 {
		for _, rawT := range args.Targets {
			t, tErr := probe.ParseTarget(rawT)
			if tErr != nil {
				return nil, tErr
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
		Name:        filepath.Base(s.cfg.RepoRoot),
		Timeout:     5 * time.Second,
		Concurrency: 4,
		Vantage:     vantage,
		Discovered:  discovered,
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
	return map[string]any{
		"epistemic_note": "audit-state records combine static observations and caller-supplied assertions; they are not independently replayable verification receipts",
		"file_count":     len(ledger.Files),
		"total_findings": total,
		"offset":         offset,
		"limit":          limit,
		"truncated":      end < total,
		"findings":       findings[offset:end],
	}, nil
}
