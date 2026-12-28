package migrate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// CanonicalCLIAdapters lists supported local coding-agent CLIs in auto-detection priority order.
var CanonicalCLIAdapters = []string{"claude", "codex", "opencode", "agy", "pi"}

// ErrInvalidOption marks a rejected option value so the CLI can exit 2 (usage) instead of 1.
var ErrInvalidOption = errors.New("invalid option")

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

	if err := ValidateAgentName(opts.Agent); err != nil {
		return nil, err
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
	case "byok":
		return ResolveBYOKRunner(opts.Model, getenv, nil)
	case "openai":
		return NewOpenAIBYOKRunnerFromEnv(opts.Model, getenv, nil)
	case "anthropic":
		return NewAnthropicBYOKRunnerFromEnv(opts.Model, getenv, nil)
	default:
		bin, err := lookPath(agent)
		if err != nil {
			return nil, fmt.Errorf("agent CLI %q not found on PATH: %w", agent, err)
		}
		return NewCLIRunner(agent, bin), nil
	}
}

// ValidateAgentName rejects unknown --agent values without probing PATH or credentials, so
// dry runs and preflight checks report a mistyped name on machines with no agent installed.
func ValidateAgentName(raw string) error {
	valid := append(slices.Clone(CanonicalCLIAdapters), "auto", "byok", "openai", "anthropic")
	name := strings.ToLower(strings.TrimSpace(raw))
	if name == "" || slices.Contains(valid, name) {
		return nil
	}
	return fmt.Errorf("%w: unknown --agent %q (valid: %s)", ErrInvalidOption, raw, strings.Join(valid, ", "))
}

// ResolveChallengerRunner selects an optional fresh-context adversarial challenger runner.
// Returns (nil, nil) when no challenger is configured.
func ResolveChallengerRunner(opts Options) (AgentRunner, error) {
	if opts.ChallengerRunner == nil && strings.TrimSpace(opts.Challenger) == "" && strings.TrimSpace(opts.ChallengerCmd) == "" {
		return nil, nil
	}
	if opts.ChallengerRunner != nil {
		return opts.ChallengerRunner, nil
	}
	if strings.TrimSpace(opts.Challenger) != "" && strings.TrimSpace(opts.ChallengerCmd) != "" {
		return nil, fmt.Errorf("--challenger and --challenger-cmd are mutually exclusive")
	}
	if strings.TrimSpace(opts.ChallengerCmd) != "" {
		return NewNamedCommandRunner("challenger-cmd", opts.ChallengerCmd), nil
	}

	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	challenger := strings.ToLower(strings.TrimSpace(opts.Challenger))
	switch challenger {
	case "claude", "codex", "opencode", "agy", "pi":
		bin, err := lookPath(challenger)
		if err != nil {
			return nil, fmt.Errorf("challenger CLI %q not found on PATH: %w", challenger, err)
		}
		return NewReadOnlyCLIRunner(challenger, bin), nil
	case "byok":
		r, err := ResolveBYOKRunner(opts.ChallengerModel, getenv, nil)
		if err != nil {
			return nil, err
		}
		r.cfg.ReadOnly = true
		return r, nil
	case "openai":
		r, err := NewOpenAIBYOKRunnerFromEnv(opts.ChallengerModel, getenv, nil)
		if err != nil {
			return nil, err
		}
		r.cfg.ReadOnly = true
		return r, nil
	case "anthropic":
		r, err := NewAnthropicBYOKRunnerFromEnv(opts.ChallengerModel, getenv, nil)
		if err != nil {
			return nil, err
		}
		r.cfg.ReadOnly = true
		return r, nil
	default:
		valid := append(slices.Clone(CanonicalCLIAdapters), "byok", "openai", "anthropic")
		return nil, fmt.Errorf("unknown --challenger %q (valid: %s)", opts.Challenger, strings.Join(valid, ", "))
	}
}

// ChallengerIdentity returns a canonical, credential-free descriptor of the resolved
// challenger runner and options (including resolved BYOK provider, model, and base URL)
// so fleet resume caches and PR receipts invalidate whenever the effective reviewer changes.
func ChallengerIdentity(r AgentRunner, opts Options) string {
	if r == nil && strings.TrimSpace(opts.Challenger) == "" && strings.TrimSpace(opts.ChallengerCmd) == "" {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "challenger=%s\x00cmd=%s\x00model=%s\x00",
		strings.ToLower(strings.TrimSpace(opts.Challenger)),
		strings.TrimSpace(opts.ChallengerCmd),
		strings.TrimSpace(opts.ChallengerModel),
	)
	if r != nil {
		name := strings.TrimSpace(r.Name())
		if name == "" {
			name = "custom"
		}
		fmt.Fprintf(&b, "runner=%s\x00", name)
		switch typed := r.(type) {
		case *BYOKRunner:
			fmt.Fprintf(&b, "byok_provider=%s\x00byok_model=%s\x00byok_base_url=%s\x00",
				typed.cfg.Provider, typed.cfg.Model, sanitizeURLForIdentity(typed.cfg.BaseURL))
		case *CLIRunner:
			fmt.Fprintf(&b, "cli_adapter=%s\x00cli_bin=%s\x00", typed.adapter, typed.binPath)
		}
	}
	return b.String()
}

func sanitizeURLForIdentity(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	u.User = nil
	return u.String()
}

// CLIRunner invokes an installed local coding-agent CLI directly with explicit argument slices.
type CLIRunner struct {
	adapter  string
	binPath  string
	readOnly bool
}

// NewCLIRunner returns a native CLI adapter for one of CanonicalCLIAdapters.
func NewCLIRunner(adapter, binPath string) *CLIRunner {
	return &CLIRunner{
		adapter: adapter,
		binPath: binPath,
	}
}

// NewReadOnlyCLIRunner returns a read-only native CLI adapter for adversarial challenger reviews.
func NewReadOnlyCLIRunner(adapter, binPath string) *CLIRunner {
	return &CLIRunner{
		adapter:  adapter,
		binPath:  binPath,
		readOnly: true,
	}
}

// Name returns the CLI adapter name.
func (r *CLIRunner) Name() string {
	return r.adapter
}

const (
	attachedBriefInstruction = "Follow the remediation brief in the attached file."
	readOnlyBriefInstruction = "Follow the read-only review brief in the attached file. Do not edit any files."
)

// Run writes the step brief to a temporary file, sets structured environment variables,
// and executes the local agent CLI non-interactively in req.RepoRoot.
func (r *CLIRunner) Run(ctx context.Context, req AgentRequest) (AgentResponse, error) {
	promptPath, cleanup, err := writeTempPrompt(req.Prompt)
	if err != nil {
		return AgentResponse{}, err
	}
	defer cleanup()

	args, useStdin := buildCLIInvocation(r.adapter, promptPath, req.Model, r.readOnly)
	cmd := exec.CommandContext(ctx, r.binPath, args...)
	cmd.Dir = req.RepoRoot
	cmd.Env = append(os.Environ(), stepEnv(req, promptPath, false)...)
	if useStdin {
		cmd.Stdin = strings.NewReader(req.Prompt)
	}

	stdout, stderr, stdoutTrunc, runErr := runAgentCommand(cmd)
	combined := combineStreams(stdout, stderr)
	resp := AgentResponse{
		Output:          truncateText(combined, 8192),
		Stdout:          string(stdout),
		StdoutSeparated: true,
		Truncated:       stdoutTrunc,
		Model:           req.Model,
	}
	if runErr != nil {
		return resp, fmt.Errorf("%s CLI failed: %w", r.adapter, runErr)
	}
	return resp, nil
}

func buildCLIInvocation(adapter, promptPath, modelName string, readOnly bool) ([]string, bool) {
	var args []string
	switch adapter {
	case "claude":
		permMode := "acceptEdits"
		if readOnly {
			permMode = "plan"
		}
		args = append(args, "-p", "--permission-mode", permMode, "--no-session-persistence")
		if modelName != "" {
			args = append(args, "--model", modelName)
		}
		return args, true
	case "codex":
		sandboxMode := "workspace-write"
		if readOnly {
			sandboxMode = "read-only"
		}
		args = append(args, "exec", "--sandbox", sandboxMode, "--ephemeral", "--skip-git-repo-check")
		if modelName != "" {
			args = append(args, "--model", modelName)
		}
		args = append(args, "-")
		return args, true
	case "opencode":
		if readOnly {
			args = append(args, "run", "--agent", "plan", "--archived")
		} else {
			args = append(args, "run", "--auto", "--archived")
		}
		if modelName != "" {
			args = append(args, "--model", modelName)
		}
		instruction := attachedBriefInstruction
		if readOnly {
			instruction = readOnlyBriefInstruction
		}
		args = append(args, "--file", promptPath, instruction)
		return args, false
	case "agy":
		if readOnly {
			args = append(args, "--mode", "plan", "--sandbox", "--disable-slash-commands")
		} else {
			args = append(args, "--mode", "accept-edits", "--disable-slash-commands")
		}
		if modelName != "" {
			args = append(args, "--model", modelName)
		}
		if readOnly {
			args = append(args, "-p", fmt.Sprintf("Read and follow the review brief at %s. Do not edit any files.", promptPath))
		} else {
			args = append(args, "-p", fmt.Sprintf("Read and follow the remediation brief at %s.", promptPath))
		}
		return args, false
	case "pi":
		args = append(args, "-p", "--no-session")
		if readOnly {
			args = append(args, "--tools", "read,grep,find,ls")
		}
		if modelName != "" {
			args = append(args, "--model", modelName)
		}
		instruction := attachedBriefInstruction
		if readOnly {
			instruction = readOnlyBriefInstruction
		}
		args = append(args, "--", "@"+promptPath, instruction)
		return args, false
	default:
		if modelName != "" {
			args = append(args, "--model", modelName)
		}
		args = append(args, "-p")
		return args, true
	}
}

// CommandRunner executes a user-supplied --agent-cmd or --challenger-cmd template safely via environment expansion.
type CommandRunner struct {
	name     string
	template string
}

// NewCommandRunner wraps a custom --agent-cmd command template.
func NewCommandRunner(template string) *CommandRunner {
	return NewNamedCommandRunner("agent-cmd", template)
}

// NewNamedCommandRunner wraps a custom command template under a specific runner label.
func NewNamedCommandRunner(name, template string) *CommandRunner {
	if strings.TrimSpace(name) == "" {
		name = "agent-cmd"
	}
	return &CommandRunner{name: name, template: template}
}

// Name identifies the custom command runner.
func (r *CommandRunner) Name() string {
	if r.name != "" {
		return r.name
	}
	return "agent-cmd"
}

// Run substitutes template placeholders with environment-variable references and invokes the command.
func (r *CommandRunner) Run(ctx context.Context, req AgentRequest) (AgentResponse, error) {
	promptPath, cleanup, err := writeTempPrompt(req.Prompt)
	if err != nil {
		return AgentResponse{}, err
	}
	defer cleanup()

	usesPromptEnv := strings.Contains(r.template, "{prompt}")
	hasPromptPlaceholder := strings.Contains(r.template, "{prompt_file}") || usesPromptEnv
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
	cmd.Env = append(os.Environ(), stepEnv(req, promptPath, usesPromptEnv)...)
	if !hasPromptPlaceholder {
		cmd.Stdin = bytes.NewBufferString(req.Prompt)
	}

	stdout, stderr, stdoutTrunc, runErr := runAgentCommand(cmd)
	combined := combineStreams(stdout, stderr)
	resp := AgentResponse{
		Output:          truncateText(combined, 8192),
		Stdout:          string(stdout),
		StdoutSeparated: true,
		Truncated:       stdoutTrunc,
		Model:           req.Model,
	}
	if runErr != nil {
		return resp, fmt.Errorf("%s failed: %w", r.Name(), runErr)
	}
	return resp, nil
}

const maxAgentStreamBytes = 2 * 1024 * 1024

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	remaining := b.limit - b.buf.Len()
	if remaining <= 0 {
		if origLen > 0 {
			b.truncated = true
		}
		return origLen, nil
	}
	if len(p) > remaining {
		b.truncated = true
		p = p[:remaining]
	}
	_, _ = b.buf.Write(p)
	return origLen, nil
}

func combineStreams(stdout, stderr []byte) string {
	switch {
	case len(stdout) == 0:
		return string(stderr)
	case len(stderr) == 0:
		return string(stdout)
	default:
		return strings.TrimRight(string(stdout), "\n") + "\n" + string(stderr)
	}
}

// runAgentCommand executes an agent command in its own process group and terminates
// the entire process group before returning so lingering child helpers cannot race
// with deterministic verification. Stdout and stderr are captured separately with
// bounded memory caps.
func runAgentCommand(cmd *exec.Cmd) ([]byte, []byte, bool, error) {
	setAgentProcessGroup(cmd)
	cmd.Cancel = func() error {
		killAgentProcessGroup(cmd)
		return nil
	}
	cmd.WaitDelay = 2 * time.Second

	stdoutBuf := &limitedBuffer{limit: maxAgentStreamBytes}
	stderrBuf := &limitedBuffer{limit: maxAgentStreamBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		return nil, nil, false, err
	}
	err := cmd.Wait()
	killAgentProcessGroup(cmd)
	return stdoutBuf.buf.Bytes(), stderrBuf.buf.Bytes(), stdoutBuf.truncated, err
}

func stepEnv(req AgentRequest, promptPath string, includePromptEnv bool) []string {
	env := []string{
		"LATIS_PROMPT_FILE=" + promptPath,
		"LATIS_REPO_ROOT=" + req.RepoRoot,
		"LATIS_STEP_ID=" + req.Step.ID,
		"LATIS_STEP_WAVE=" + strconv.Itoa(req.Step.Wave),
		"LATIS_STEP_BRANCH=" + req.Step.Branch,
		"LATIS_STEP_BASE=" + req.Step.BaseBranch,
		"LATIS_ATTEMPT=" + strconv.Itoa(req.Attempt),
		"LATIS_MODEL=" + req.Model,
	}
	if includePromptEnv {
		env = append(env, "LATIS_PROMPT="+req.Prompt)
	}
	return env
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
	if maxLen <= 0 {
		return ""
	}
	if len(trimmed) <= maxLen {
		return trimmed
	}
	const sep = "\n... (truncated) ...\n"
	if maxLen <= len(sep)+2 {
		start := len(trimmed) - maxLen
		for start < len(trimmed) && !utf8.RuneStart(trimmed[start]) {
			start++
		}
		return trimmed[start:]
	}
	headLen := (maxLen - len(sep)) / 2
	tailLen := maxLen - len(sep) - headLen
	for headLen > 0 && !utf8.RuneStart(trimmed[headLen]) {
		headLen--
	}
	tailStart := len(trimmed) - tailLen
	for tailStart < len(trimmed) && !utf8.RuneStart(trimmed[tailStart]) {
		tailStart++
	}
	return trimmed[:headLen] + sep + trimmed[tailStart:]
}
