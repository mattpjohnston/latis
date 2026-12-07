package migrate

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

// CanonicalCLIAdapters lists supported local coding-agent CLIs in auto-detection priority order.
var CanonicalCLIAdapters = []string{"claude", "codex", "opencode", "agy", "pi"}

// ResolveRunner selects an AgentRunner according to explicit flags, PATH auto-detection,
// and stdlib HTTP BYOK fallback.
func ResolveRunner(opts Options) (AgentRunner, error) {
	if opts.Runner != nil {
		return opts.Runner, nil
	}

	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	if strings.TrimSpace(opts.AgentCmd) != "" {
		return NewCommandRunner(opts.AgentCmd), nil
	}

	agent := strings.ToLower(strings.TrimSpace(opts.Agent))
	switch agent {
	case "", "auto":
		for _, name := range CanonicalCLIAdapters {
			if bin, err := lookPath(name); err == nil && bin != "" {
				return NewCLIRunner(name, bin), nil
			}
		}
		byok, err := ResolveBYOKRunner(opts.Model, getenv, nil)
		if err == nil {
			return byok, nil
		}
		return nil, fmt.Errorf(
			"no agent runner available: none of [%s] found on PATH, --agent-cmd not set, and neither OPENAI_API_KEY nor ANTHROPIC_API_KEY is configured",
			strings.Join(CanonicalCLIAdapters, ", "),
		)
	case "claude", "codex", "opencode", "agy", "pi":
		bin, err := lookPath(agent)
		if err != nil {
			return nil, fmt.Errorf("agent CLI %q not found on PATH: %w", agent, err)
		}
		return NewCLIRunner(agent, bin), nil
	case "byok":
		return ResolveBYOKRunner(opts.Model, getenv, nil)
	case "openai":
		return NewOpenAIBYOKRunnerFromEnv(opts.Model, getenv, nil)
	case "anthropic":
		return NewAnthropicBYOKRunnerFromEnv(opts.Model, getenv, nil)
	default:
		valid := append(slices.Clone(CanonicalCLIAdapters), "auto", "byok", "openai", "anthropic")
		return nil, fmt.Errorf("unknown --agent %q (valid: %s)", opts.Agent, strings.Join(valid, ", "))
	}
}

// CLIRunner invokes an installed local coding-agent CLI directly with explicit argument slices.
type CLIRunner struct {
	adapter string
	binPath string
}

// NewCLIRunner returns a native CLI adapter for one of CanonicalCLIAdapters.
func NewCLIRunner(adapter, binPath string) *CLIRunner {
	return &CLIRunner{
		adapter: adapter,
		binPath: binPath,
	}
}

// Name returns the CLI adapter name.
func (r *CLIRunner) Name() string {
	return r.adapter
}

// Run writes the step brief to a temporary file, sets structured environment variables,
// and executes the local agent CLI non-interactively in req.RepoRoot.
func (r *CLIRunner) Run(ctx context.Context, req AgentRequest) (AgentResponse, error) {
	promptPath, cleanup, err := writeTempPrompt(req.Prompt)
	if err != nil {
		return AgentResponse{}, err
	}
	defer cleanup()

	args := buildCLIArgs(r.adapter, req.Prompt, req.Model)
	cmd := exec.CommandContext(ctx, r.binPath, args...)
	cmd.Dir = req.RepoRoot
	cmd.Env = append(os.Environ(), stepEnv(req, promptPath)...)

	out, runErr := runAgentCommand(cmd)
	resp := AgentResponse{Output: truncateText(string(out), 8192)}
	if runErr != nil {
		return resp, fmt.Errorf("%s CLI failed: %w", r.adapter, runErr)
	}
	return resp, nil
}

func buildCLIArgs(adapter, prompt, modelName string) []string {
	var args []string
	switch adapter {
	case "codex":
		args = append(args, "exec")
		if modelName != "" {
			args = append(args, "--model", modelName)
		}
		args = append(args, prompt)
	case "opencode", "agy":
		args = append(args, "run")
		if modelName != "" {
			args = append(args, "--model", modelName)
		}
		args = append(args, prompt)
	default:
		// claude and pi accept -p <prompt> with optional --model.
		if modelName != "" {
			args = append(args, "--model", modelName)
		}
		args = append(args, "-p", prompt)
	}
	return args
}

// CommandRunner executes a user-supplied --agent-cmd template safely via environment expansion.
type CommandRunner struct {
	template string
}

// NewCommandRunner wraps a custom --agent-cmd command template.
func NewCommandRunner(template string) *CommandRunner {
	return &CommandRunner{template: template}
}

// Name identifies the custom command runner.
func (r *CommandRunner) Name() string {
	return "agent-cmd"
}

// Run substitutes template placeholders with environment-variable references and invokes the command.
func (r *CommandRunner) Run(ctx context.Context, req AgentRequest) (AgentResponse, error) {
	promptPath, cleanup, err := writeTempPrompt(req.Prompt)
	if err != nil {
		return AgentResponse{}, err
	}
	defer cleanup()

	hasPromptPlaceholder := strings.Contains(r.template, "{prompt_file}") || strings.Contains(r.template, "{prompt}")
	expanded := strings.NewReplacer(
		"{prompt_file}", `"$LATIS_PROMPT_FILE"`,
		"{prompt}", `"$LATIS_PROMPT"`,
		"{repo}", `"$LATIS_REPO_ROOT"`,
		"{step}", `"$LATIS_STEP_ID"`,
		"{wave}", `"$LATIS_STEP_WAVE"`,
		"{branch}", `"$LATIS_STEP_BRANCH"`,
		"{base}", `"$LATIS_STEP_BASE"`,
		"{model}", `"$LATIS_MODEL"`,
	).Replace(r.template)

	cmd := exec.CommandContext(ctx, "sh", "-c", expanded)
	cmd.Dir = req.RepoRoot
	cmd.Env = append(os.Environ(), stepEnv(req, promptPath)...)
	if !hasPromptPlaceholder {
		cmd.Stdin = bytes.NewBufferString(req.Prompt)
	}

	out, runErr := runAgentCommand(cmd)
	resp := AgentResponse{Output: truncateText(string(out), 8192)}
	if runErr != nil {
		return resp, fmt.Errorf("agent-cmd failed: %w", runErr)
	}
	return resp, nil
}

// runAgentCommand executes an agent command in its own process group and terminates
// the entire process group before returning so lingering child helpers cannot race
// with deterministic verification.
func runAgentCommand(cmd *exec.Cmd) ([]byte, error) {
	setAgentProcessGroup(cmd)
	cmd.Cancel = func() error {
		killAgentProcessGroup(cmd)
		return nil
	}
	cmd.WaitDelay = 2 * time.Second

	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out

	if err := cmd.Start(); err != nil {
		return nil, err
	}
	err := cmd.Wait()
	killAgentProcessGroup(cmd)
	return out.Bytes(), err
}

func stepEnv(req AgentRequest, promptPath string) []string {
	return []string{
		"LATIS_PROMPT_FILE=" + promptPath,
		"LATIS_PROMPT=" + req.Prompt,
		"LATIS_REPO_ROOT=" + req.RepoRoot,
		"LATIS_STEP_ID=" + req.Step.ID,
		"LATIS_STEP_WAVE=" + strconv.Itoa(req.Step.Wave),
		"LATIS_STEP_BRANCH=" + req.Step.Branch,
		"LATIS_STEP_BASE=" + req.Step.BaseBranch,
		"LATIS_ATTEMPT=" + strconv.Itoa(req.Attempt),
		"LATIS_MODEL=" + req.Model,
	}
}

func writeTempPrompt(prompt string) (string, func(), error) {
	f, err := os.CreateTemp("", "latis-brief-*.md")
	if err != nil {
		return "", nil, fmt.Errorf("create temp prompt file: %w", err)
	}
	path := f.Name()
	if _, err := f.WriteString(prompt); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", nil, fmt.Errorf("write temp prompt file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", nil, fmt.Errorf("close temp prompt file: %w", err)
	}
	return path, func() { _ = os.Remove(path) }, nil
}

func truncateText(s string, maxLen int) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) <= maxLen {
		return trimmed
	}
	return trimmed[:maxLen] + "\n... (truncated)"
}
