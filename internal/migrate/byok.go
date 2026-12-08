package migrate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	defaultOpenAIBaseURL      = "https://api.openai.com/v1"
	defaultOpenAIModel        = "gpt-4.1"
	defaultAnthropicBaseURL   = "https://api.anthropic.com/v1"
	defaultAnthropicModel     = "claude-sonnet-4-20250514"
	defaultAnthropicMaxTokens = 16384
	defaultBYOKMaxTurns       = 12
	byokMaxHTTPRetries        = 2
	maxToolFileBytes          = 256 * 1024
	maxHTTPResponseBytes      = 4 * 1024 * 1024
)

const byokSystemPrompt = `You are a constrained post-quantum cryptography remediation agent invoked by Latis.
Operate strictly on the target files and factual constraints in the step brief.
Use read_file, edit_file, write_file, and list_files to inspect and update repository files.
Never add inline exemption comments (pqc-exempt or latis-exempt) or modify .latis/feedback.json.
When your edits are complete, stop calling tools and summarize the exact files modified.`

// BYOKConfig configures the built-in stdlib HTTP agent runner.
type BYOKConfig struct {
	Provider   string // "openai" or "anthropic"
	BaseURL    string
	APIKey     string
	Model      string
	MaxTurns   int
	HTTPClient *http.Client
}

// BYOKRunner implements AgentRunner using Go stdlib net/http with a bounded file tool loop.
type BYOKRunner struct {
	cfg BYOKConfig
}

// NewBYOKRunner validates cfg at the boundary and returns a configured BYOKRunner.
func NewBYOKRunner(cfg BYOKConfig) (*BYOKRunner, error) {
	cfg.Provider = strings.ToLower(strings.TrimSpace(cfg.Provider))
	if cfg.Provider != "openai" && cfg.Provider != "anthropic" {
		return nil, fmt.Errorf("unsupported BYOK provider %q (valid: openai, anthropic)", cfg.Provider)
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return nil, fmt.Errorf("BYOK provider %q requires a non-empty API key", cfg.Provider)
	}
	if strings.TrimSpace(cfg.BaseURL) == "" {
		if cfg.Provider == "openai" {
			cfg.BaseURL = defaultOpenAIBaseURL
		} else {
			cfg.BaseURL = defaultAnthropicBaseURL
		}
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if strings.TrimSpace(cfg.Model) == "" {
		if cfg.Provider == "openai" {
			cfg.Model = defaultOpenAIModel
		} else {
			cfg.Model = defaultAnthropicModel
		}
	}
	if cfg.MaxTurns <= 0 {
		cfg.MaxTurns = defaultBYOKMaxTurns
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 60 * time.Second}
	}
	return &BYOKRunner{cfg: cfg}, nil
}

// ResolveBYOKRunner picks OpenAI-compatible first, then Anthropic, from environment variables.
func ResolveBYOKRunner(modelOverride string, getenv func(string) string, client *http.Client) (*BYOKRunner, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if strings.TrimSpace(getenv("OPENAI_API_KEY")) != "" {
		return NewOpenAIBYOKRunnerFromEnv(modelOverride, getenv, client)
	}
	if strings.TrimSpace(getenv("ANTHROPIC_API_KEY")) != "" {
		return NewAnthropicBYOKRunnerFromEnv(modelOverride, getenv, client)
	}
	return nil, errors.New("BYOK fallback requires OPENAI_API_KEY or ANTHROPIC_API_KEY")
}

// NewOpenAIBYOKRunnerFromEnv constructs an OpenAI-compatible BYOKRunner from environment variables.
func NewOpenAIBYOKRunnerFromEnv(modelOverride string, getenv func(string) string, client *http.Client) (*BYOKRunner, error) {
	return newBYOKRunnerFromEnv("openai", "OPENAI_API_KEY", "OPENAI_BASE_URL", modelOverride, getenv, client)
}

// NewAnthropicBYOKRunnerFromEnv constructs an Anthropic Messages BYOKRunner from environment variables.
func NewAnthropicBYOKRunnerFromEnv(modelOverride string, getenv func(string) string, client *http.Client) (*BYOKRunner, error) {
	return newBYOKRunnerFromEnv("anthropic", "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", modelOverride, getenv, client)
}

func newBYOKRunnerFromEnv(provider, apiKeyEnv, baseURLEnv, modelOverride string, getenv func(string) string, client *http.Client) (*BYOKRunner, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	key := strings.TrimSpace(getenv(apiKeyEnv))
	if key == "" {
		return nil, fmt.Errorf("%s is not set", apiKeyEnv)
	}
	modelName := strings.TrimSpace(modelOverride)
	if modelName == "" {
		modelName = strings.TrimSpace(getenv("LATIS_LLM_MODEL"))
	}
	baseURL := strings.TrimSpace(getenv("LATIS_LLM_BASE_URL"))
	if baseURL == "" && baseURLEnv != "" {
		baseURL = strings.TrimSpace(getenv(baseURLEnv))
	}
	return NewBYOKRunner(BYOKConfig{
		Provider:   provider,
		BaseURL:    baseURL,
		APIKey:     key,
		Model:      modelName,
		HTTPClient: client,
	})
}

// Name identifies the configured BYOK provider.
func (r *BYOKRunner) Name() string {
	return "byok-" + r.cfg.Provider
}

// Run executes a bounded read/edit tool loop against the configured HTTP LLM API.
func (r *BYOKRunner) Run(ctx context.Context, req AgentRequest) (AgentResponse, error) {
	root, err := os.OpenRoot(req.RepoRoot)
	if err != nil {
		return AgentResponse{}, fmt.Errorf("open confined repo root: %w", err)
	}
	defer func() { _ = root.Close() }()

	modelName := r.cfg.Model
	if strings.TrimSpace(req.Model) != "" {
		modelName = strings.TrimSpace(req.Model)
	}

	if r.cfg.Provider == "anthropic" {
		return r.runAnthropic(ctx, root, modelName, req.Prompt)
	}
	return r.runOpenAI(ctx, root, modelName, req.Prompt)
}

type openAIMessage struct {
	Role       string           `json:"role"`
	Content    string           `json:"content,omitempty"`
	ToolCalls  []openAIToolCall `json:"tool_calls,omitempty"`
	ToolCallID string           `json:"tool_call_id,omitempty"`
}

type openAIToolCall struct {
	ID       string             `json:"id"`
	Type     string             `json:"type"`
	Function openAIFunctionCall `json:"function"`
}

type openAIFunctionCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type openAIChatRequest struct {
	Model    string          `json:"model"`
	Messages []openAIMessage `json:"messages"`
	Tools    []any           `json:"tools"`
}

type openAIChatResponse struct {
	Choices []struct {
		FinishReason string        `json:"finish_reason"`
		Message      openAIMessage `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func (r *BYOKRunner) runOpenAI(ctx context.Context, root *os.Root, modelName, prompt string) (AgentResponse, error) {
	messages := []openAIMessage{
		{Role: "system", Content: byokSystemPrompt},
		{Role: "user", Content: prompt},
	}
	tools := openAIToolDefinitions()

	for range r.cfg.MaxTurns {
		payload := openAIChatRequest{
			Model:    modelName,
			Messages: messages,
			Tools:    tools,
		}
		var resp openAIChatResponse
		if err := r.postJSON(ctx, r.cfg.BaseURL+"/chat/completions", map[string]string{
			"Authorization": "Bearer " + r.cfg.APIKey,
		}, payload, &resp); err != nil {
			return AgentResponse{}, err
		}
		if resp.Error != nil && resp.Error.Message != "" {
			return AgentResponse{}, fmt.Errorf("openai API error: %s", resp.Error.Message)
		}
		if len(resp.Choices) == 0 {
			return AgentResponse{}, errors.New("openai API returned no choices")
		}
		if resp.Choices[0].FinishReason == "length" {
			return AgentResponse{}, errors.New("openai API response truncated (finish_reason=length)")
		}
		msg := resp.Choices[0].Message
		messages = append(messages, msg)

		if len(msg.ToolCalls) == 0 {
			return AgentResponse{Output: truncateText(msg.Content, 8192)}, nil
		}

		for _, tc := range msg.ToolCalls {
			result := executeRepoTool(root, tc.Function.Name, json.RawMessage(tc.Function.Arguments))
			messages = append(messages, openAIMessage{
				Role:       "tool",
				ToolCallID: tc.ID,
				Content:    result,
			})
		}
	}

	return AgentResponse{}, fmt.Errorf("byok-openai exceeded maximum tool turns (%d)", r.cfg.MaxTurns)
}

type anthropicBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Content   string          `json:"content,omitempty"`
}

type anthropicMessage struct {
	Role    string           `json:"role"`
	Content []anthropicBlock `json:"content"`
}

type anthropicRequest struct {
	Model     string             `json:"model"`
	MaxTokens int                `json:"max_tokens"`
	System    string             `json:"system"`
	Messages  []anthropicMessage `json:"messages"`
	Tools     []any              `json:"tools"`
}

type anthropicResponse struct {
	StopReason string           `json:"stop_reason"`
	Content    []anthropicBlock `json:"content"`
	Error      *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func (r *BYOKRunner) runAnthropic(ctx context.Context, root *os.Root, modelName, prompt string) (AgentResponse, error) {
	messages := []anthropicMessage{
		{
			Role:    "user",
			Content: []anthropicBlock{{Type: "text", Text: prompt}},
		},
	}
	tools := anthropicToolDefinitions()

	for range r.cfg.MaxTurns {
		payload := anthropicRequest{
			Model:     modelName,
			MaxTokens: defaultAnthropicMaxTokens,
			System:    byokSystemPrompt,
			Messages:  messages,
			Tools:     tools,
		}
		var resp anthropicResponse
		if err := r.postJSON(ctx, r.cfg.BaseURL+"/messages", map[string]string{
			"x-api-key":         r.cfg.APIKey,
			"anthropic-version": "2023-06-01",
		}, payload, &resp); err != nil {
			return AgentResponse{}, err
		}
		if resp.Error != nil && resp.Error.Message != "" {
			return AgentResponse{}, fmt.Errorf("anthropic API error: %s", resp.Error.Message)
		}
		if resp.StopReason == "max_tokens" {
			return AgentResponse{}, errors.New("anthropic API response truncated (stop_reason=max_tokens)")
		}

		messages = append(messages, anthropicMessage{
			Role:    "assistant",
			Content: resp.Content,
		})

		var toolResults []anthropicBlock
		var texts []string
		for _, blk := range resp.Content {
			switch blk.Type {
			case "text":
				if strings.TrimSpace(blk.Text) != "" {
					texts = append(texts, blk.Text)
				}
			case "tool_use":
				result := executeRepoTool(root, blk.Name, blk.Input)
				toolResults = append(toolResults, anthropicBlock{
					Type:      "tool_result",
					ToolUseID: blk.ID,
					Content:   result,
				})
			}
		}

		if len(toolResults) == 0 {
			return AgentResponse{Output: truncateText(strings.Join(texts, "\n"), 8192)}, nil
		}
		messages = append(messages, anthropicMessage{
			Role:    "user",
			Content: toolResults,
		})
	}

	return AgentResponse{}, fmt.Errorf("byok-anthropic exceeded maximum tool turns (%d)", r.cfg.MaxTurns)
}

func isRetryableHTTPStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (r *BYOKRunner) postJSON(ctx context.Context, endpoint string, headers map[string]string, payload, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal LLM request: %w", err)
	}

	var lastErr error
	for attempt := 0; attempt <= byokMaxHTTPRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(100*(1<<(attempt-1))) * time.Millisecond
			if waitErr := sleepWithContext(ctx, backoff); waitErr != nil {
				return fmt.Errorf("call %s API: %w", r.cfg.Provider, waitErr)
			}
		}

		statusCode, raw, reqErr := r.doJSONRequest(ctx, endpoint, headers, body)
		if reqErr != nil {
			return reqErr
		}
		if statusCode >= 200 && statusCode < 300 {
			if err := json.Unmarshal(raw, out); err != nil {
				return fmt.Errorf("decode %s API response: %w", r.cfg.Provider, err)
			}
			return nil
		}
		lastErr = fmt.Errorf("%s API returned HTTP %d: %s", r.cfg.Provider, statusCode, truncateText(string(raw), 512))
		if !isRetryableHTTPStatus(statusCode) {
			return lastErr
		}
	}
	return lastErr
}

func (r *BYOKRunner) doJSONRequest(ctx context.Context, endpoint string, headers map[string]string, body []byte) (int, []byte, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, fmt.Errorf("build LLM HTTP request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		httpReq.Header.Set(k, v)
	}

	resp, err := r.cfg.HTTPClient.Do(httpReq)
	if err != nil {
		return 0, nil, fmt.Errorf("call %s API: %w", r.cfg.Provider, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes))
	if err != nil {
		return 0, nil, fmt.Errorf("read %s API response: %w", r.cfg.Provider, err)
	}
	return resp.StatusCode, raw, nil
}

func fileModeForWrite(root *os.Root, rel string) fs.FileMode {
	if info, err := root.Lstat(rel); err == nil && info.Mode().IsRegular() {
		if perm := info.Mode().Perm(); perm != 0 {
			return perm
		}
	}
	return 0o644
}

func executeRepoTool(root *os.Root, name string, rawArgs json.RawMessage) string {
	switch name {
	case "read_file":
		var args struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "error: invalid read_file arguments: " + err.Error()
		}
		rel, err := sanitizeRepoRelPath(args.Path)
		if err != nil {
			return "error: " + err.Error()
		}
		data, err := root.ReadFile(rel)
		if err != nil {
			return "error: " + err.Error()
		}
		if len(data) > maxToolFileBytes {
			return string(data[:maxToolFileBytes]) + "\n... (truncated)"
		}
		return string(data)

	case "edit_file":
		var args struct {
			Path    string `json:"path"`
			OldText string `json:"old_text"`
			NewText string `json:"new_text"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "error: invalid edit_file arguments: " + err.Error()
		}
		rel, err := sanitizeRepoRelPath(args.Path)
		if err != nil {
			return "error: " + err.Error()
		}
		if args.OldText == "" {
			return "error: old_text is required"
		}
		data, err := root.ReadFile(rel)
		if err != nil {
			return "error: " + err.Error()
		}
		src := string(data)
		count := strings.Count(src, args.OldText)
		if count == 0 {
			return fmt.Sprintf("error: old_text not found in %s", rel)
		}
		if count > 1 {
			return fmt.Sprintf("error: old_text matched %d times in %s; provide more surrounding context", count, rel)
		}
		updated := strings.Replace(src, args.OldText, args.NewText, 1)
		if err := root.WriteFile(rel, []byte(updated), fileModeForWrite(root, rel)); err != nil {
			return "error: " + err.Error()
		}
		return fmt.Sprintf("ok: edited %s", rel)

	case "write_file":
		var args struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "error: invalid write_file arguments: " + err.Error()
		}
		rel, err := sanitizeRepoRelPath(args.Path)
		if err != nil {
			return "error: " + err.Error()
		}
		dir := filepath.Dir(rel)
		if dir != "." && dir != "" {
			if err := root.MkdirAll(dir, 0o750); err != nil {
				return "error: " + err.Error()
			}
		}
		if err := root.WriteFile(rel, []byte(args.Content), fileModeForWrite(root, rel)); err != nil {
			return "error: " + err.Error()
		}
		return fmt.Sprintf("ok: wrote %s (%d bytes)", rel, len(args.Content))

	case "list_files":
		var args struct {
			Dir string `json:"dir"`
		}
		if len(rawArgs) > 0 {
			if err := json.Unmarshal(rawArgs, &args); err != nil {
				return "error: invalid list_files arguments: " + err.Error()
			}
		}
		startDir := "."
		if strings.TrimSpace(args.Dir) != "" && strings.TrimSpace(args.Dir) != "." {
			rel, err := sanitizeRepoRelPath(args.Dir)
			if err != nil {
				return "error: " + err.Error()
			}
			startDir = filepath.ToSlash(rel)
		}
		files := []string{}
		err := fs.WalkDir(root.FS(), startDir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "vendor" {
					return fs.SkipDir
				}
				return nil
			}
			files = append(files, p)
			if len(files) >= 500 {
				return fs.SkipAll
			}
			return nil
		})
		if err != nil {
			return "error: " + err.Error()
		}
		sort.Strings(files)
		return strings.Join(files, "\n")

	default:
		return fmt.Sprintf("error: unknown tool %q", name)
	}
}

func sanitizeRepoRelPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("path is required")
	}
	if strings.HasPrefix(trimmed, "/") || filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("absolute path %q is not allowed", raw)
	}
	cleaned := path.Clean(strings.ReplaceAll(trimmed, "\\", "/"))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("path %q escapes repository root", raw)
	}
	if cleaned == ".git" || strings.HasPrefix(cleaned, ".git/") {
		return "", fmt.Errorf("modifying .git path %q is not allowed", raw)
	}
	return filepath.FromSlash(cleaned), nil
}

func toolSpecs() []struct {
	Name        string
	Description string
	Schema      map[string]any
} {
	return []struct {
		Name        string
		Description string
		Schema      map[string]any
	}{
		{
			Name:        "read_file",
			Description: "Read a text file relative to the repository root.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string", "description": "Repository-relative file path"},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "edit_file",
			Description: "Replace an exact unique substring inside a repository file.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":     map[string]any{"type": "string", "description": "Repository-relative file path"},
					"old_text": map[string]any{"type": "string", "description": "Exact existing text to replace"},
					"new_text": map[string]any{"type": "string", "description": "Replacement text"},
				},
				"required": []string{"path", "old_text", "new_text"},
			},
		},
		{
			Name:        "write_file",
			Description: "Write complete contents to a repository-relative file.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":    map[string]any{"type": "string", "description": "Repository-relative file path"},
					"content": map[string]any{"type": "string", "description": "Full file contents"},
				},
				"required": []string{"path", "content"},
			},
		},
		{
			Name:        "list_files",
			Description: "List files in the repository or a subdirectory.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"dir": map[string]any{"type": "string", "description": "Optional repository-relative directory"},
				},
			},
		},
	}
}

func openAIToolDefinitions() []any {
	specs := toolSpecs()
	out := make([]any, 0, len(specs))
	for _, s := range specs {
		out = append(out, map[string]any{
			"type": "function",
			"function": map[string]any{
				"name":        s.Name,
				"description": s.Description,
				"parameters":  s.Schema,
			},
		})
	}
	return out
}

func anthropicToolDefinitions() []any {
	specs := toolSpecs()
	out := make([]any, 0, len(specs))
	for _, s := range specs {
		out = append(out, map[string]any{
			"name":         s.Name,
			"description":  s.Description,
			"input_schema": s.Schema,
		})
	}
	return out
}
