package migrate_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/plan"
)

func TestResolveRunnerAutoDetectCLIAdapters(t *testing.T) {
	t.Run("prefers_priority_order_including_pi", func(t *testing.T) {
		for _, want := range []string{"claude", "codex", "opencode", "agy", "pi"} {
			t.Run(want, func(t *testing.T) {
				fakeDir := t.TempDir()
				binPath := writeFakeExecutable(t, fakeDir, want, "#!/bin/sh\necho ok-"+want+"\n")

				runner, err := migrate.ResolveRunner(migrate.Options{
					LookPath: func(file string) (string, error) {
						if file == want {
							return binPath, nil
						}
						return "", errors.New("not found")
					},
					Getenv: func(string) string { return "" },
				})
				if err != nil {
					t.Fatalf("ResolveRunner(%s): %v", want, err)
				}
				if runner.Name() != want {
					t.Fatalf("runner.Name() = %q, want %q", runner.Name(), want)
				}
			})
		}
	})

	t.Run("executes_fake_cli_script_from_test_path", func(t *testing.T) {
		binDir := t.TempDir()
		repoDir := t.TempDir()
		logPath := filepath.Join(t.TempDir(), "invoked.txt")
		script := "#!/bin/sh\n" +
			"printf 'STEP=%s\\nBRANCH=%s\\nARGS=%s\\n' \"$LATIS_STEP_ID\" \"$LATIS_STEP_BRANCH\" \"$*\" > " + logPath + "\n" +
			"cat \"$LATIS_PROMPT_FILE\" >> " + logPath + "\n" +
			"echo 'fake-pi-done'\n"
		writeFakeExecutable(t, binDir, "pi", script)

		// Restrict PATH strictly to our temp binDir plus /bin:/usr/bin so no real agent CLI can match.
		t.Setenv("PATH", binDir+":/bin:/usr/bin")

		runner, err := migrate.ResolveRunner(migrate.Options{
			Agent: "pi",
			LookPath: func(file string) (string, error) {
				if file == "pi" {
					return filepath.Join(binDir, "pi"), nil
				}
				return "", errors.New("not found")
			},
			Getenv: func(string) string { return "" },
		})
		if err != nil {
			t.Fatalf("ResolveRunner(pi): %v", err)
		}

		resp, err := runner.Run(t.Context(), migrate.AgentRequest{
			RepoRoot: repoDir,
			Step: plan.Step{
				ID:         "w2-tls-proxy",
				Wave:       2,
				Branch:     "pqc/w2-tls-proxy",
				BaseBranch: "main",
			},
			Attempt: 1,
			Prompt:  "factual-brief-body",
			Model:   "test-model",
		})
		if err != nil {
			t.Fatalf("CLIRunner.Run: %v", err)
		}
		if !strings.Contains(resp.Output, "fake-pi-done") {
			t.Fatalf("unexpected runner output: %q", resp.Output)
		}
		logged, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read invocation log: %v", err)
		}
		for _, want := range []string{"STEP=w2-tls-proxy", "BRANCH=pqc/w2-tls-proxy", "--model test-model", "factual-brief-body"} {
			if !strings.Contains(string(logged), want) {
				t.Fatalf("invocation log missing %q:\n%s", want, string(logged))
			}
		}
	})
}

func TestResolveRunnerFallsBackToBYOKAndErrorsWhenEmpty(t *testing.T) {
	noCLI := func(string) (string, error) { return "", errors.New("not found") }

	t.Run("openai_fallback", func(t *testing.T) {
		r, err := migrate.ResolveRunner(migrate.Options{
			LookPath: noCLI,
			Getenv: func(k string) string {
				if k == "OPENAI_API_KEY" {
					return "dummy-openai-key"
				}
				return ""
			},
		})
		if err != nil {
			t.Fatalf("expected openai BYOK fallback, got error: %v", err)
		}
		if r.Name() != "byok-openai" {
			t.Fatalf("runner.Name() = %q, want byok-openai", r.Name())
		}
	})

	t.Run("anthropic_fallback", func(t *testing.T) {
		r, err := migrate.ResolveRunner(migrate.Options{
			LookPath: noCLI,
			Getenv: func(k string) string {
				if k == "ANTHROPIC_API_KEY" {
					return "dummy-anthropic-key"
				}
				return ""
			},
		})
		if err != nil {
			t.Fatalf("expected anthropic BYOK fallback, got error: %v", err)
		}
		if r.Name() != "byok-anthropic" {
			t.Fatalf("runner.Name() = %q, want byok-anthropic", r.Name())
		}
	})

	t.Run("none_available_errors", func(t *testing.T) {
		_, err := migrate.ResolveRunner(migrate.Options{
			LookPath: noCLI,
			Getenv:   func(string) string { return "" },
		})
		if err == nil {
			t.Fatal("expected error when no CLI or BYOK key is configured")
		}
	})

	t.Run("unknown_agent_errors", func(t *testing.T) {
		_, err := migrate.ResolveRunner(migrate.Options{
			Agent:    "nonexistent-agent",
			LookPath: noCLI,
			Getenv:   func(string) string { return "" },
		})
		if err == nil {
			t.Fatal("expected error for unknown --agent")
		}
	})
}

func TestCommandRunnerSafePlaceholderAndStdin(t *testing.T) {
	repoDir := t.TempDir()
	outFile := filepath.Join(repoDir, "captured.txt")

	t.Run("placeholders_preserve_shell_metacharacters", func(t *testing.T) {
		runner := migrate.NewCommandRunner("printf '%s|%s|%s|' {step} {branch} {model} > captured.txt && cat {prompt_file} >> captured.txt")
		trickyPrompt := "brief with $(echo MUST_NOT_EXEC) and `uname` and 'quotes'"
		_, err := runner.Run(t.Context(), migrate.AgentRequest{
			RepoRoot: repoDir,
			Step:     plan.Step{ID: "w2-tls-proxy", Wave: 2, Branch: "pqc/w2-tls-proxy", BaseBranch: "main"},
			Attempt:  1,
			Prompt:   trickyPrompt,
			Model:    "m-1",
		})
		if err != nil {
			t.Fatalf("CommandRunner.Run: %v", err)
		}
		got, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatalf("read captured.txt: %v", err)
		}
		if !strings.Contains(string(got), "w2-tls-proxy|pqc/w2-tls-proxy|m-1|"+trickyPrompt) {
			t.Fatalf("unexpected captured content: %q", string(got))
		}
	})

	t.Run("stdin_fallback_without_placeholders", func(t *testing.T) {
		runner := migrate.NewCommandRunner("cat > stdin.txt")
		_, err := runner.Run(t.Context(), migrate.AgentRequest{
			RepoRoot: repoDir,
			Step:     plan.Step{ID: "w1-runtime-floors", Wave: 1},
			Attempt:  1,
			Prompt:   "hello-from-stdin",
		})
		if err != nil {
			t.Fatalf("CommandRunner stdin fallback: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(repoDir, "stdin.txt"))
		if err != nil {
			t.Fatalf("read stdin.txt: %v", err)
		}
		if string(got) != "hello-from-stdin" {
			t.Fatalf("stdin.txt = %q, want hello-from-stdin", string(got))
		}
	})
}

func writeFakeExecutable(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o700); err != nil {
		t.Fatalf("write executable %s: %v", p, err)
	}
	return p
}
