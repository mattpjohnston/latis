package migrate_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/testutil"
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

	t.Run("canonical_cli_invocations_args_stdin_and_env", func(t *testing.T) {
		type adapterCase struct {
			name        string
			model       string
			expectStdin bool
			wantArgs    func(promptFile string) []string
		}
		cases := []adapterCase{
			{
				name:        "claude",
				model:       "claude-sonnet",
				expectStdin: true,
				wantArgs: func(_ string) []string {
					return []string{"-p", "--permission-mode", "acceptEdits", "--no-session-persistence", "--model", "claude-sonnet"}
				},
			},
			{
				name:        "codex",
				model:       "gpt-5",
				expectStdin: true,
				wantArgs: func(_ string) []string {
					return []string{"exec", "--sandbox", "workspace-write", "--ephemeral", "--skip-git-repo-check", "--model", "gpt-5", "-"}
				},
			},
			{
				name:        "opencode",
				model:       "oc-model",
				expectStdin: false,
				wantArgs: func(pf string) []string {
					return []string{"run", "--auto", "--archived", "--model", "oc-model", "--file", pf, "Follow the remediation brief in the attached file."}
				},
			},
			{
				name:        "agy",
				model:       "agy-model",
				expectStdin: false,
				wantArgs: func(pf string) []string {
					return []string{"--mode", "accept-edits", "--disable-slash-commands", "--model", "agy-model", "-p", "Read and follow the remediation brief at " + pf + "."}
				},
			},
			{
				name:        "pi",
				model:       "pi-model",
				expectStdin: false,
				wantArgs: func(pf string) []string {
					return []string{"-p", "--no-session", "--model", "pi-model", "--", "@" + pf, "Follow the remediation brief in the attached file."}
				},
			},
			{
				name:        "codex",
				model:       "",
				expectStdin: true,
				wantArgs: func(_ string) []string {
					return []string{"exec", "--sandbox", "workspace-write", "--ephemeral", "--skip-git-repo-check", "-"}
				},
			},
		}

		for _, tc := range cases {
			label := tc.name
			if tc.model == "" {
				label += "_no_model"
			}
			t.Run(label, func(t *testing.T) {
				binDir := t.TempDir()
				repoDir := t.TempDir()
				argsFile := filepath.Join(t.TempDir(), "args.txt")
				envFile := filepath.Join(t.TempDir(), "env.txt")
				stdinFile := filepath.Join(t.TempDir(), "stdin.txt")
				promptCopy := filepath.Join(t.TempDir(), "prompt-copy.txt")

				script := "#!/bin/sh\n" +
					"for a in \"$@\"; do printf '%s\\n' \"$a\"; done > " + argsFile + "\n" +
					"printf 'STEP=%s\\nBRANCH=%s\\nPROMPT_FILE=%s\\nHAS_LATIS_PROMPT=%s\\n' \"$LATIS_STEP_ID\" \"$LATIS_STEP_BRANCH\" \"$LATIS_PROMPT_FILE\" \"${LATIS_PROMPT+yes}\" > " + envFile + "\n" +
					"cp \"$LATIS_PROMPT_FILE\" " + promptCopy + "\n"
				if tc.expectStdin {
					script += "cat > " + stdinFile + "\n"
				}
				script += "echo 'ok-" + tc.name + "'\n"
				writeFakeExecutable(t, binDir, tc.name, script)

				t.Setenv("PATH", binDir+":/bin:/usr/bin")

				runner, err := migrate.ResolveRunner(migrate.Options{
					Agent: tc.name,
					LookPath: func(file string) (string, error) {
						if file == tc.name {
							return filepath.Join(binDir, tc.name), nil
						}
						return "", errors.New("not found")
					},
					Getenv: func(string) string { return "" },
				})
				if err != nil {
					t.Fatalf("ResolveRunner(%s): %v", tc.name, err)
				}

				const promptBody = "factual-brief-body-for-"
				fullPrompt := promptBody + tc.name
				resp, err := runner.Run(t.Context(), migrate.AgentRequest{
					RepoRoot: repoDir,
					Step: plan.Step{
						ID:         "w2-tls-proxy",
						Wave:       2,
						Branch:     "pqc/w2-tls-proxy",
						BaseBranch: "main",
					},
					Attempt: 1,
					Prompt:  fullPrompt,
					Model:   tc.model,
				})
				if err != nil {
					t.Fatalf("CLIRunner(%s).Run: %v", tc.name, err)
				}
				if !strings.Contains(resp.Output, "ok-"+tc.name) {
					t.Fatalf("unexpected runner output: %q", resp.Output)
				}

				envRaw, err := os.ReadFile(envFile)
				if err != nil {
					t.Fatalf("read env file: %v", err)
				}
				envStr := string(envRaw)
				var promptFile string
				for _, line := range strings.Split(strings.TrimSpace(envStr), "\n") {
					if after, ok := strings.CutPrefix(line, "PROMPT_FILE="); ok {
						promptFile = after
					}
				}
				if promptFile == "" {
					t.Fatalf("LATIS_PROMPT_FILE was empty in env:\n%s", envStr)
				}
				if !strings.Contains(envStr, "STEP=w2-tls-proxy") || !strings.Contains(envStr, "BRANCH=pqc/w2-tls-proxy") {
					t.Fatalf("missing step/branch env:\n%s", envStr)
				}
				if !strings.Contains(envStr, "HAS_LATIS_PROMPT=\n") && !strings.HasSuffix(strings.TrimSpace(envStr), "HAS_LATIS_PROMPT=") {
					t.Fatalf("expected LATIS_PROMPT unset for canonical CLI adapter to avoid E2BIG, got:\n%s", envStr)
				}

				copiedPrompt, err := os.ReadFile(promptCopy)
				if err != nil {
					t.Fatalf("read copied prompt: %v", err)
				}
				if string(copiedPrompt) != fullPrompt {
					t.Fatalf("LATIS_PROMPT_FILE content = %q, want %q", string(copiedPrompt), fullPrompt)
				}

				argsRaw, err := os.ReadFile(argsFile)
				if err != nil {
					t.Fatalf("read args file: %v", err)
				}
				gotArgs := strings.Split(strings.TrimSuffix(string(argsRaw), "\n"), "\n")
				wantArgs := tc.wantArgs(promptFile)
				if len(gotArgs) != len(wantArgs) {
					t.Fatalf("%s argv = %q, want %q", tc.name, gotArgs, wantArgs)
				}
				for i := range wantArgs {
					if gotArgs[i] != wantArgs[i] {
						t.Fatalf("%s argv[%d] = %q, want %q (full=%q)", tc.name, i, gotArgs[i], wantArgs[i], gotArgs)
					}
				}

				if tc.expectStdin {
					stdinRaw, err := os.ReadFile(stdinFile)
					if err != nil {
						t.Fatalf("read stdin file: %v", err)
					}
					if string(stdinRaw) != fullPrompt {
						t.Fatalf("%s stdin = %q, want %q", tc.name, string(stdinRaw), fullPrompt)
					}
				}
			})
		}
	})
}

func TestResolveRunnerFallsBackToBYOKAndErrorsWhenEmpty(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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

	t.Run("prompt_placeholder_sets_latis_prompt_env", func(t *testing.T) {
		runner := migrate.NewCommandRunner("printf '%s' {prompt} > prompt-env.txt")
		_, err := runner.Run(t.Context(), migrate.AgentRequest{
			RepoRoot: repoDir,
			Step:     plan.Step{ID: "w1-runtime-floors", Wave: 1},
			Attempt:  1,
			Prompt:   "inline-prompt-value",
		})
		if err != nil {
			t.Fatalf("CommandRunner {prompt}: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(repoDir, "prompt-env.txt"))
		if err != nil {
			t.Fatalf("read prompt-env.txt: %v", err)
		}
		if string(got) != "inline-prompt-value" {
			t.Fatalf("prompt-env.txt = %q, want inline-prompt-value", string(got))
		}
	})

	t.Run("preserves_trailing_errors_on_long_runner_output", func(t *testing.T) {
		head := "OpenAI Codex banner\n" + strings.Repeat("prompt line\n", 900)
		tail := "\nERROR: You've hit your usage limit.\n"
		runner := migrate.NewCommandRunner("cat && printf '%s' " + shellQuoteForTest(head+tail))
		resp, err := runner.Run(t.Context(), migrate.AgentRequest{
			RepoRoot: repoDir,
			Step:     plan.Step{ID: "w1-runtime-floors", Wave: 1},
			Attempt:  1,
			Prompt:   "ignored",
		})
		if err != nil {
			t.Fatalf("CommandRunner long output: %v", err)
		}
		if !strings.Contains(resp.Output, "OpenAI Codex banner") || !strings.Contains(resp.Output, "ERROR: You've hit your usage limit.") {
			t.Fatalf("expected truncated output to retain head and tail error, got:\n%s", resp.Output)
		}
		if len(resp.Output) > 8192 {
			t.Fatalf("expected truncated output <= 8192 bytes, got %d", len(resp.Output))
		}
	})
}

func shellQuoteForTest(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func writeFakeExecutable(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := testutil.WriteExecutableFile(p, []byte(content), 0o700); err != nil {
		t.Fatalf("write executable %s: %v", p, err)
	}
	return p
}
