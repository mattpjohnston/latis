package migrate_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mattpjohnston/latis/internal/agentpolicy"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func TestBYOKOpenAIToolLoopEditsRepo(t *testing.T) {
	repoDir := t.TempDir()
	confPath := filepath.Join(repoDir, "nginx", "legacy.conf")
	if err := os.MkdirAll(filepath.Dir(confPath), 0o750); err != nil {
		t.Fatal(err)
	}
	orig := "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n"
	if err := os.WriteFile(confPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	var turns atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			t.Errorf("unexpected path %s", r.URL.Path)
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-openai-key" {
			t.Errorf("Authorization header = %q, want Bearer test-openai-key", got)
		}

		var body struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if body.Model != "test-gpt" {
			t.Errorf("model = %q, want test-gpt", body.Model)
		}

		w.Header().Set("Content-Type", "application/json")
		switch turns.Add(1) {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{
					map[string]any{
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{
								map[string]any{
									"id":   "call_1",
									"type": "function",
									"function": map[string]any{
										"name":      "read_file",
										"arguments": `{"path":"nginx/legacy.conf"}`,
									},
								},
							},
						},
					},
				},
			})
		case 2:
			// Verify the tool output from turn 1 was sent back.
			lastMsg := body.Messages[len(body.Messages)-1]
			if lastMsg.Role != "tool" || !strings.Contains(lastMsg.Content, "prime256v1") {
				t.Errorf("expected tool result containing prime256v1, got %+v", lastMsg)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{
					map[string]any{
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{
								map[string]any{
									"id":   "call_2",
									"type": "function",
									"function": map[string]any{
										"name":      "edit_file",
										"arguments": `{"path":"nginx/legacy.conf","old_text":"  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;","new_text":"  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;"}`,
									},
								},
							},
						},
					},
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{
					map[string]any{
						"message": map[string]any{
							"role":    "assistant",
							"content": "Updated nginx/legacy.conf to TLS 1.3 and X25519MLKEM768.",
						},
					},
				},
			})
		}
	}))
	defer srv.Close()

	t.Setenv("OPENAI_API_KEY", "test-openai-key")
	t.Setenv("LATIS_LLM_BASE_URL", srv.URL)
	t.Setenv("LATIS_LLM_MODEL", "test-gpt")

	runner, err := migrate.NewOpenAIBYOKRunnerFromEnv("", os.Getenv, srv.Client())
	if err != nil {
		t.Fatalf("NewOpenAIBYOKRunnerFromEnv: %v", err)
	}

	resp, err := runner.Run(t.Context(), migrate.AgentRequest{
		RepoRoot: repoDir,
		Step:     plan.Step{ID: "w2-tls-proxy", Wave: 2},
		Attempt:  1,
		Prompt:   "upgrade nginx/legacy.conf",
	})
	if err != nil {
		t.Fatalf("BYOK OpenAI Run: %v", err)
	}
	if !strings.Contains(resp.Output, "X25519MLKEM768") {
		t.Fatalf("unexpected BYOK output: %q", resp.Output)
	}
	if resp.AgentActions == nil ||
		resp.AgentActions.EnforcementLevel != agentpolicy.EnforcementActivelyEnforced ||
		!strings.HasPrefix(resp.AgentActions.Digest, "sha256:") ||
		resp.AgentActions.Count != 2 ||
		resp.AgentActions.DeniedCount != 0 {
		t.Fatalf("unexpected OpenAI AgentActions: %+v", resp.AgentActions)
	}
	updated, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updated), "TLSv1.3") || !strings.Contains(string(updated), "X25519MLKEM768") {
		t.Fatalf("expected updated nginx config, got:\n%s", string(updated))
	}
}

func TestBYOKAnthropicToolLoopEditsRepo(t *testing.T) {
	repoDir := t.TempDir()
	confPath := filepath.Join(repoDir, "nginx", "legacy.conf")
	if err := os.MkdirAll(filepath.Dir(confPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(confPath, []byte("ssl_protocols TLSv1.2;\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var turns atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/messages" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if got := r.Header.Get("x-api-key"); got != "test-anthropic-key" {
			t.Errorf("x-api-key = %q, want test-anthropic-key", got)
		}
		if got := r.Header.Get("anthropic-version"); got == "" {
			t.Errorf("expected anthropic-version header")
		}

		w.Header().Set("Content-Type", "application/json")
		switch turns.Add(1) {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"content": []any{
					map[string]any{
						"type": "tool_use",
						"id":   "toolu_1",
						"name": "write_file",
						"input": map[string]any{
							"path":    "nginx/legacy.conf",
							"content": "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
						},
					},
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"content": []any{
					map[string]any{
						"type": "text",
						"text": "Anthropic BYOK edit complete.",
					},
				},
			})
		}
	}))
	defer srv.Close()

	t.Setenv("ANTHROPIC_API_KEY", "test-anthropic-key")
	t.Setenv("LATIS_LLM_BASE_URL", srv.URL)

	runner, err := migrate.NewAnthropicBYOKRunnerFromEnv("claude-test", os.Getenv, srv.Client())
	if err != nil {
		t.Fatalf("NewAnthropicBYOKRunnerFromEnv: %v", err)
	}
	resp, err := runner.Run(t.Context(), migrate.AgentRequest{
		RepoRoot: repoDir,
		Step:     plan.Step{ID: "w2-tls-proxy", Wave: 2},
		Attempt:  1,
		Prompt:   "upgrade nginx/legacy.conf",
	})
	if err != nil {
		t.Fatalf("BYOK Anthropic Run: %v", err)
	}
	if !strings.Contains(resp.Output, "Anthropic BYOK edit complete") {
		t.Fatalf("unexpected Anthropic output: %q", resp.Output)
	}
	if resp.AgentActions == nil ||
		resp.AgentActions.EnforcementLevel != agentpolicy.EnforcementActivelyEnforced ||
		!strings.HasPrefix(resp.AgentActions.Digest, "sha256:") ||
		resp.AgentActions.Count != 1 ||
		resp.AgentActions.DeniedCount != 0 {
		t.Fatalf("unexpected Anthropic AgentActions: %+v", resp.AgentActions)
	}
	got, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "X25519MLKEM768") {
		t.Fatalf("expected updated config, got:\n%s", string(got))
	}
}

func TestBYOKToolConfinementAndMaxTurns(t *testing.T) {
	t.Parallel()
	parentDir := t.TempDir()
	outsideFile := filepath.Join(parentDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("outside-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	repoDir := filepath.Join(parentDir, "repo")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatal(err)
	}

	var toolResultSeen string
	var turns atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if len(body.Messages) > 0 {
			last := body.Messages[len(body.Messages)-1]
			if last.Role == "tool" {
				toolResultSeen = last.Content
			}
		}

		w.Header().Set("Content-Type", "application/json")
		turns.Add(1)
		// Always return a tool call trying to escape the repo root to test both confinement and MaxTurns.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{
				map[string]any{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{
							map[string]any{
								"id":   "escape_1",
								"type": "function",
								"function": map[string]any{
									"name":      "read_file",
									"arguments": `{"path":"../secret.txt"}`,
								},
							},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	runner, err := migrate.NewBYOKRunner(migrate.BYOKConfig{
		Provider:   "openai",
		BaseURL:    srv.URL,
		APIKey:     "dummy-key",
		Model:      "test-model",
		MaxTurns:   2,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}

	_, runErr := runner.Run(t.Context(), migrate.AgentRequest{
		RepoRoot: repoDir,
		Step:     plan.Step{ID: "w1-runtime-floors", Wave: 1},
		Attempt:  1,
		Prompt:   "test confinement",
	})
	if runErr == nil || !strings.Contains(runErr.Error(), "exceeded maximum tool turns") {
		t.Fatalf("expected max-turns error, got %v", runErr)
	}
	if turns.Load() != 2 {
		t.Fatalf("expected exactly 2 HTTP turns, got %d", turns.Load())
	}
	if strings.Contains(toolResultSeen, "outside-secret") || !strings.Contains(toolResultSeen, "escapes repository root") {
		t.Fatalf("expected path escape rejection, got tool result: %q", toolResultSeen)
	}
}

func TestBYOKPreservesExecutableModeAndDefaultsTo0644(t *testing.T) {
	t.Parallel()
	repoDir := t.TempDir()
	scriptPath := filepath.Join(repoDir, "scripts", "deploy.sh")
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := testutil.WriteExecutableFile(scriptPath, []byte("#!/bin/sh\necho old\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(scriptPath, 0o755); err != nil {
		t.Fatal(err)
	}
	overwritePath := filepath.Join(repoDir, "scripts", "run.sh")
	if err := testutil.WriteExecutableFile(overwritePath, []byte("#!/bin/sh\necho oldrun\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(overwritePath, 0o755); err != nil {
		t.Fatal(err)
	}

	var turns atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch turns.Add(1) {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{
					map[string]any{
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{
								map[string]any{
									"id":   "c1",
									"type": "function",
									"function": map[string]any{
										"name":      "edit_file",
										"arguments": `{"path":"scripts/deploy.sh","old_text":"echo old","new_text":"echo new"}`,
									},
								},
								map[string]any{
									"id":   "c2",
									"type": "function",
									"function": map[string]any{
										"name":      "write_file",
										"arguments": `{"path":"scripts/run.sh","content":"#!/bin/sh\necho newrun\n"}`,
									},
								},
								map[string]any{
									"id":   "c3",
									"type": "function",
									"function": map[string]any{
										"name":      "write_file",
										"arguments": `{"path":"scripts/new.conf","content":"ssl_protocols TLSv1.3;\n"}`,
									},
								},
							},
						},
					},
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{
					map[string]any{
						"finish_reason": "stop",
						"message": map[string]any{
							"role":    "assistant",
							"content": "done",
						},
					},
				},
			})
		}
	}))
	defer srv.Close()

	runner, err := migrate.NewBYOKRunner(migrate.BYOKConfig{
		Provider:   "openai",
		BaseURL:    srv.URL,
		APIKey:     "dummy",
		Model:      "test-model",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, runErr := runner.Run(t.Context(), migrate.AgentRequest{
		RepoRoot: repoDir,
		Step:     plan.Step{ID: "w2-tls-proxy", Wave: 2},
		Attempt:  1,
		Prompt:   "preserve file modes",
	}); runErr != nil {
		t.Fatalf("BYOK Run: %v", runErr)
	}

	for _, p := range []string{scriptPath, overwritePath} {
		info, statErr := os.Stat(p)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("%s perm = %#o, want 0755", p, info.Mode().Perm())
		}
	}
	newInfo, err := os.Stat(filepath.Join(repoDir, "scripts", "new.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if newInfo.Mode().Perm()&0o600 != 0o600 || newInfo.Mode().Perm() == 0o600 {
		t.Fatalf("new file perm = %#o, want group/other readable (0644 modulo umask, not 0600)", newInfo.Mode().Perm())
	}
}

func TestBYOKRetriesTransientHTTPAndFallbackBaseURL(t *testing.T) {
	t.Parallel()
	t.Run("openai_base_url_fallback_and_retries_429_503", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			switch calls.Add(1) {
			case 1:
				http.Error(w, "rate limited", http.StatusTooManyRequests)
				return
			case 2:
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			default:
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{
						map[string]any{
							"finish_reason": "stop",
							"message": map[string]any{
								"role":    "assistant",
								"content": "recovered after retries",
							},
						},
					},
				})
			}
		}))
		defer srv.Close()

		env := map[string]string{
			"OPENAI_API_KEY":  "test-key",
			"OPENAI_BASE_URL": srv.URL,
		}
		runner, err := migrate.NewOpenAIBYOKRunnerFromEnv("", func(k string) string { return env[k] }, srv.Client())
		if err != nil {
			t.Fatalf("NewOpenAIBYOKRunnerFromEnv: %v", err)
		}
		resp, err := runner.Run(t.Context(), migrate.AgentRequest{
			RepoRoot: t.TempDir(),
			Step:     plan.Step{ID: "w1-runtime-floors", Wave: 1},
			Attempt:  1,
			Prompt:   "retry test",
		})
		if err != nil {
			t.Fatalf("expected recovery after 2 transient retries, got: %v", err)
		}
		if calls.Load() != 3 {
			t.Fatalf("HTTP attempts = %d, want 3", calls.Load())
		}
		if !strings.Contains(resp.Output, "recovered") {
			t.Fatalf("unexpected output: %q", resp.Output)
		}
	})

	t.Run("anthropic_base_url_fallback_and_max_tokens_16384", func(t *testing.T) {
		var gotMaxTokens int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				MaxTokens int `json:"max_tokens"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			gotMaxTokens = req.MaxTokens
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"stop_reason": "end_turn",
				"content": []any{
					map[string]any{"type": "text", "text": "anthropic ok"},
				},
			})
		}))
		defer srv.Close()

		env := map[string]string{
			"ANTHROPIC_API_KEY":  "test-key",
			"ANTHROPIC_BASE_URL": srv.URL,
		}
		runner, err := migrate.NewAnthropicBYOKRunnerFromEnv("", func(k string) string { return env[k] }, srv.Client())
		if err != nil {
			t.Fatalf("NewAnthropicBYOKRunnerFromEnv: %v", err)
		}
		if _, err := runner.Run(t.Context(), migrate.AgentRequest{
			RepoRoot: t.TempDir(),
			Step:     plan.Step{ID: "w1-runtime-floors", Wave: 1},
			Attempt:  1,
			Prompt:   "test anthropic base url",
		}); err != nil {
			t.Fatalf("Anthropic Run: %v", err)
		}
		if gotMaxTokens != 16384 {
			t.Fatalf("anthropic max_tokens = %d, want 16384", gotMaxTokens)
		}
	})
}

func TestBYOKTruncationErrors(t *testing.T) {
	t.Parallel()
	t.Run("openai_finish_reason_length_errors", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{
					map[string]any{
						"finish_reason": "length",
						"message":       map[string]any{"role": "assistant", "content": "partial..."},
					},
				},
			})
		}))
		defer srv.Close()

		runner, err := migrate.NewBYOKRunner(migrate.BYOKConfig{
			Provider:   "openai",
			BaseURL:    srv.URL,
			APIKey:     "k",
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatal(err)
		}
		_, runErr := runner.Run(t.Context(), migrate.AgentRequest{
			RepoRoot: t.TempDir(),
			Step:     plan.Step{ID: "w1-runtime-floors", Wave: 1},
			Attempt:  1,
			Prompt:   "test truncation",
		})
		if runErr == nil || !strings.Contains(runErr.Error(), "finish_reason=length") {
			t.Fatalf("expected finish_reason=length error, got %v", runErr)
		}
	})

	t.Run("anthropic_stop_reason_max_tokens_errors", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"stop_reason": "max_tokens",
				"content": []any{
					map[string]any{"type": "text", "text": "truncated..."},
				},
			})
		}))
		defer srv.Close()

		runner, err := migrate.NewBYOKRunner(migrate.BYOKConfig{
			Provider:   "anthropic",
			BaseURL:    srv.URL,
			APIKey:     "k",
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatal(err)
		}
		_, runErr := runner.Run(t.Context(), migrate.AgentRequest{
			RepoRoot: t.TempDir(),
			Step:     plan.Step{ID: "w1-runtime-floors", Wave: 1},
			Attempt:  1,
			Prompt:   "test truncation",
		})
		if runErr == nil || !strings.Contains(runErr.Error(), "stop_reason=max_tokens") {
			t.Fatalf("expected stop_reason=max_tokens error, got %v", runErr)
		}
	})

	t.Run("openai_content_filter_and_anthropic_refusal_and_context_window_error", func(t *testing.T) {
		openaiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"finish_reason": "content_filter",
					"message":       map[string]any{"role": "assistant", "content": `{"verdict":"confirmed"}`},
				}},
			})
		}))
		defer openaiSrv.Close()
		rOpenAI, err := migrate.NewBYOKRunner(migrate.BYOKConfig{
			Provider: "openai", BaseURL: openaiSrv.URL, APIKey: "k", HTTPClient: openaiSrv.Client(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rOpenAI.Run(t.Context(), migrate.AgentRequest{RepoRoot: t.TempDir(), Prompt: "check"}); err == nil || !strings.Contains(err.Error(), "content_filter") {
			t.Fatalf("expected content_filter error, got %v", err)
		}

		for _, reason := range []string{"refusal", "model_context_window_exceeded"} {
			anthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"stop_reason": reason,
					"content":     []any{map[string]any{"type": "text", "text": `{"verdict":"confirmed"}`}},
				})
			}))
			rAnth, err := migrate.NewBYOKRunner(migrate.BYOKConfig{
				Provider: "anthropic", BaseURL: anthSrv.URL, APIKey: "k", HTTPClient: anthSrv.Client(),
			})
			if err != nil {
				anthSrv.Close()
				t.Fatal(err)
			}
			_, runErr := rAnth.Run(t.Context(), migrate.AgentRequest{RepoRoot: t.TempDir(), Prompt: "check"})
			anthSrv.Close()
			if runErr == nil || !strings.Contains(runErr.Error(), reason) {
				t.Fatalf("expected %s error, got %v", reason, runErr)
			}
		}
	})
}

func runBYOKPolicyScript(
	t *testing.T,
	repoDir string,
	step plan.Step,
	readOnly bool,
	calls []struct {
		name string
		args string
	},
) (migrate.AgentResponse, []string, error) {
	t.Helper()
	var toolResults []string
	var turns atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		turn := int(turns.Add(1))
		if turn > 1 {
			toolResults = nil
			for _, m := range body.Messages {
				if m.Role == "tool" {
					toolResults = append(toolResults, m.Content)
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if turn == 1 {
			tc := make([]any, 0, len(calls))
			for i, c := range calls {
				tc = append(tc, map[string]any{
					"id":   "call_" + string(rune('a'+i)),
					"type": "function",
					"function": map[string]any{
						"name":      c.name,
						"arguments": c.args,
					},
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role":       "assistant",
						"tool_calls": tc,
					},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"finish_reason": "stop",
				"message": map[string]any{
					"role":    "assistant",
					"content": "completed",
				},
			}},
		})
	}))
	defer srv.Close()

	runner, err := migrate.NewBYOKRunner(migrate.BYOKConfig{
		Provider:   "openai",
		BaseURL:    srv.URL,
		APIKey:     "test-key",
		Model:      "test-model",
		ReadOnly:   readOnly,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewBYOKRunner: %v", err)
	}
	resp, runErr := runner.Run(t.Context(), migrate.AgentRequest{
		RepoRoot: repoDir,
		Step:     step,
		Attempt:  1,
		Prompt:   "policy check",
	})
	return resp, toolResults, runErr
}

func writeBYOKPolicyFile(t *testing.T, repoDir, rawJSON string) {
	t.Helper()
	p := filepath.Join(repoDir, ".latis", "agent-policy.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(rawJSON), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBYOKAgentPolicyEnforcementAndActionSummary(t *testing.T) {
	t.Parallel()

	t.Run("read_only_overrides_repo_policy_read_only_false", func(t *testing.T) {
		t.Parallel()
		repoDir := t.TempDir()
		target := filepath.Join(repoDir, "app.conf")
		if err := os.WriteFile(target, []byte("hello world\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		writeBYOKPolicyFile(t, repoDir, `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file", "write_file"],
  "write_globs": ["**"],
  "max_file_bytes": 4096,
  "max_tool_calls": 16
}`)

		resp, results, err := runBYOKPolicyScript(t, repoDir, plan.Step{ID: "s1"}, true, []struct{ name, args string }{
			{name: "read_file", args: `{"path":"app.conf"}`},
			{name: "edit_file", args: `{"path":"app.conf","old_text":"hello","new_text":"hacked"}`},
			{name: "write_file", args: `{"path":"new.conf","content":"pwned"}`},
		})
		if err != nil {
			t.Fatalf("BYOK Run: %v", err)
		}
		if len(results) != 3 {
			t.Fatalf("expected 3 tool results, got %v", results)
		}
		if !strings.Contains(results[0], "hello world") {
			t.Fatalf("expected read_file to succeed, got %q", results[0])
		}
		if !strings.Contains(results[1], "policy denied edit_file (read_only)") {
			t.Fatalf("expected edit_file denied by read_only, got %q", results[1])
		}
		if !strings.Contains(results[2], "policy denied write_file (read_only)") {
			t.Fatalf("expected write_file denied by read_only, got %q", results[2])
		}
		got, _ := os.ReadFile(target)
		if string(got) != "hello world\n" {
			t.Fatalf("app.conf was mutated under read-only mode: %q", string(got))
		}
		if _, statErr := os.Stat(filepath.Join(repoDir, "new.conf")); !os.IsNotExist(statErr) {
			t.Fatal("new.conf must not be created under read-only mode")
		}
		if resp.AgentActions == nil ||
			resp.AgentActions.EnforcementLevel != agentpolicy.EnforcementActivelyEnforced ||
			!strings.HasPrefix(resp.AgentActions.Digest, "sha256:") ||
			resp.AgentActions.Count != 3 ||
			resp.AgentActions.DeniedCount != 2 {
			t.Fatalf("unexpected AgentActions: %+v", resp.AgentActions)
		}
	})

	t.Run("denied_tools_overrides_allowed_tools", func(t *testing.T) {
		t.Parallel()
		repoDir := t.TempDir()
		writeBYOKPolicyFile(t, repoDir, `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "write_file"],
  "denied_tools": ["write_file"],
  "write_globs": ["**"],
  "max_file_bytes": 4096,
  "max_tool_calls": 16
}`)
		resp, results, err := runBYOKPolicyScript(t, repoDir, plan.Step{ID: "s1"}, false, []struct{ name, args string }{
			{name: "write_file", args: `{"path":"blocked.txt","content":"nope"}`},
		})
		if err != nil {
			t.Fatalf("BYOK Run: %v", err)
		}
		if len(results) != 1 || !strings.Contains(results[0], "policy denied write_file (tool_denied)") {
			t.Fatalf("expected tool_denied, got %v", results)
		}
		if _, statErr := os.Stat(filepath.Join(repoDir, "blocked.txt")); !os.IsNotExist(statErr) {
			t.Fatal("blocked.txt must not be created when tool is denied")
		}
		if resp.AgentActions == nil || resp.AgentActions.Count != 1 || resp.AgentActions.DeniedCount != 1 {
			t.Fatalf("unexpected AgentActions: %+v", resp.AgentActions)
		}
	})

	t.Run("write_globs_blocks_edits_outside_scope", func(t *testing.T) {
		t.Parallel()
		repoDir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(repoDir, "allowed"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(repoDir, "forbidden"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "allowed", "ok.conf"), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "forbidden", "secret.conf"), []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		writeBYOKPolicyFile(t, repoDir, `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "edit_file", "write_file"],
  "write_globs": ["allowed/**"],
  "max_file_bytes": 4096,
  "max_tool_calls": 16
}`)
		resp, results, err := runBYOKPolicyScript(t, repoDir, plan.Step{ID: "s1"}, false, []struct{ name, args string }{
			{name: "edit_file", args: `{"path":"allowed/ok.conf","old_text":"old","new_text":"new"}`},
			{name: "edit_file", args: `{"path":"forbidden/secret.conf","old_text":"keep","new_text":"pwn"}`},
			{name: "write_file", args: `{"path":"forbidden/extra.conf","content":"bad"}`},
		})
		if err != nil {
			t.Fatalf("BYOK Run: %v", err)
		}
		if len(results) != 3 {
			t.Fatalf("expected 3 results, got %v", results)
		}
		if !strings.HasPrefix(results[0], "ok:") {
			t.Fatalf("expected allowed edit to succeed, got %q", results[0])
		}
		if !strings.Contains(results[1], "policy denied edit_file (outside_write_scope)") {
			t.Fatalf("expected forbidden edit denied, got %q", results[1])
		}
		if !strings.Contains(results[2], "policy denied write_file (outside_write_scope)") {
			t.Fatalf("expected forbidden write denied, got %q", results[2])
		}
		gotForbidden, _ := os.ReadFile(filepath.Join(repoDir, "forbidden", "secret.conf"))
		if string(gotForbidden) != "keep" {
			t.Fatalf("forbidden/secret.conf mutated: %q", string(gotForbidden))
		}
		if resp.AgentActions == nil || resp.AgentActions.Count != 3 || resp.AgentActions.DeniedCount != 2 {
			t.Fatalf("unexpected AgentActions: %+v", resp.AgentActions)
		}
	})

	t.Run("max_file_bytes_blocks_oversized_read_write_and_edit_without_truncating", func(t *testing.T) {
		t.Parallel()
		repoDir := t.TempDir()
		secretPayload := "SECRET_PAYLOAD_SHOULD_NOT_BE_READ_OR_LOGGED_" + strings.Repeat("X", 80)
		if err := os.WriteFile(filepath.Join(repoDir, "big.txt"), []byte(secretPayload), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "small.txt"), []byte("hello"), 0o600); err != nil {
			t.Fatal(err)
		}
		writeBYOKPolicyFile(t, repoDir, `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "edit_file", "write_file"],
  "write_globs": ["**"],
  "max_file_bytes": 32,
  "max_tool_calls": 16
}`)
		resp, results, err := runBYOKPolicyScript(t, repoDir, plan.Step{ID: "s1"}, false, []struct{ name, args string }{
			{name: "read_file", args: `{"path":"big.txt"}`},
			{name: "write_file", args: `{"path":"over.txt","content":"` + strings.Repeat("Z", 40) + `"}`},
			{name: "edit_file", args: `{"path":"small.txt","old_text":"hello","new_text":"` + strings.Repeat("Y", 40) + `"}`},
			{name: "read_file", args: `{"path":"small.txt"}`},
		})
		if err != nil {
			t.Fatalf("BYOK Run: %v", err)
		}
		if len(results) != 4 {
			t.Fatalf("expected 4 results, got %v", results)
		}
		if !strings.Contains(results[0], "policy denied read_file (max_file_bytes_exceeded)") ||
			strings.Contains(results[0], "SECRET_PAYLOAD") ||
			strings.Contains(results[0], "truncated") {
			t.Fatalf("expected oversized read denied without truncation/leak, got %q", results[0])
		}
		if !strings.Contains(results[1], "policy denied write_file (max_file_bytes_exceeded)") {
			t.Fatalf("expected oversized write denied, got %q", results[1])
		}
		if !strings.Contains(results[2], "policy denied edit_file (max_file_bytes_exceeded)") {
			t.Fatalf("expected oversized edit denied, got %q", results[2])
		}
		if results[3] != "hello" {
			t.Fatalf("expected small.txt read to return unmodified content, got %q", results[3])
		}
		if _, statErr := os.Stat(filepath.Join(repoDir, "over.txt")); !os.IsNotExist(statErr) {
			t.Fatal("over.txt must not be created when exceeding max_file_bytes")
		}
		if resp.AgentActions == nil || resp.AgentActions.Count != 4 || resp.AgentActions.DeniedCount != 3 {
			t.Fatalf("unexpected AgentActions: %+v", resp.AgentActions)
		}
		summaryJSON, _ := json.Marshal(resp.AgentActions)
		if strings.Contains(string(summaryJSON), "SECRET_PAYLOAD") {
			t.Fatalf("AgentActions leaked raw content: %s", string(summaryJSON))
		}
	})

	t.Run("max_tool_calls_blocks_calls_strictly_beyond_cap", func(t *testing.T) {
		t.Parallel()
		repoDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
		writeBYOKPolicyFile(t, repoDir, `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files"],
  "write_globs": ["**"],
  "max_file_bytes": 1024,
  "max_tool_calls": 2
}`)
		resp, results, err := runBYOKPolicyScript(t, repoDir, plan.Step{ID: "s1"}, false, []struct{ name, args string }{
			{name: "read_file", args: `{"path":"a.txt"}`},
			{name: "list_files", args: `{}`},
			{name: "read_file", args: `{"path":"a.txt"}`},
		})
		if err != nil {
			t.Fatalf("BYOK Run: %v", err)
		}
		if len(results) != 3 {
			t.Fatalf("expected 3 results, got %v", results)
		}
		if results[0] != "ok" || !strings.Contains(results[1], "a.txt") {
			t.Fatalf("expected first 2 calls allowed, got %v", results[:2])
		}
		if !strings.Contains(results[2], "policy denied read_file (max_tool_calls_exceeded)") {
			t.Fatalf("expected 3rd call denied by max_tool_calls, got %q", results[2])
		}
		if resp.AgentActions == nil || resp.AgentActions.Count != 3 || resp.AgentActions.DeniedCount != 1 {
			t.Fatalf("unexpected AgentActions: %+v", resp.AgentActions)
		}
	})

	t.Run("require_approval_for_denies_unapproved_call", func(t *testing.T) {
		t.Parallel()
		repoDir := t.TempDir()
		writeBYOKPolicyFile(t, repoDir, `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "write_file"],
  "require_approval_for": ["write_file"],
  "write_globs": ["**"],
  "max_file_bytes": 1024,
  "max_tool_calls": 8
}`)
		resp, results, err := runBYOKPolicyScript(t, repoDir, plan.Step{ID: "s1"}, false, []struct{ name, args string }{
			{name: "write_file", args: `{"path":"gated.txt","content":"hello"}`},
		})
		if err != nil {
			t.Fatalf("BYOK Run: %v", err)
		}
		if len(results) != 1 || !strings.Contains(results[0], "policy denied write_file (approval_required)") {
			t.Fatalf("expected approval_required denial, got %v", results)
		}
		if _, statErr := os.Stat(filepath.Join(repoDir, "gated.txt")); !os.IsNotExist(statErr) {
			t.Fatal("gated.txt must not be created when approval is required")
		}
		if resp.AgentActions == nil || resp.AgentActions.Count != 1 || resp.AgentActions.DeniedCount != 1 {
			t.Fatalf("unexpected AgentActions: %+v", resp.AgentActions)
		}
	})

	t.Run("malformed_symlink_and_oversized_policy_fail_closed", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name  string
			setup func(t *testing.T, repoDir string)
		}{
			{
				name: "malformed_json",
				setup: func(t *testing.T, repoDir string) {
					writeBYOKPolicyFile(t, repoDir, `{"schema":"latis-agent-policy/v1","unknown_key":true}`)
				},
			},
			{
				name: "symlink_policy",
				setup: func(t *testing.T, repoDir string) {
					outside := filepath.Join(t.TempDir(), "real.json")
					if err := os.WriteFile(outside, []byte(`{"schema":"latis-agent-policy/v1"}`), 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.MkdirAll(filepath.Join(repoDir, ".latis"), 0o750); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(outside, filepath.Join(repoDir, ".latis", "agent-policy.json")); err != nil {
						t.Fatal(err)
					}
				},
			},
			{
				name: "oversized_policy",
				setup: func(t *testing.T, repoDir string) {
					pad := strings.Repeat(" ", agentpolicy.MaxPolicyBytes+16)
					writeBYOKPolicyFile(t, repoDir, `{"schema":"latis-agent-policy/v1"}`+pad)
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				repoDir := t.TempDir()
				tc.setup(t, repoDir)
				runner, err := migrate.NewBYOKRunner(migrate.BYOKConfig{
					Provider: "openai",
					BaseURL:  "http://127.0.0.1:1",
					APIKey:   "k",
					Model:    "m",
				})
				if err != nil {
					t.Fatal(err)
				}
				if _, runErr := runner.Run(t.Context(), migrate.AgentRequest{RepoRoot: repoDir, Prompt: "test"}); runErr == nil {
					t.Fatalf("expected fail-closed error for %s", tc.name)
				}
			})
		}
	})

	t.Run("synthesized_default_policy_scopes_writes_to_step_files", func(t *testing.T) {
		t.Parallel()
		repoDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(repoDir, "target.conf"), []byte("a"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "other.conf"), []byte("b"), 0o600); err != nil {
			t.Fatal(err)
		}
		resp, results, err := runBYOKPolicyScript(t, repoDir, plan.Step{
			ID:    "w1-step",
			Files: []string{"./target.conf", "target.conf"},
		}, false, []struct{ name, args string }{
			{name: "edit_file", args: `{"path":"target.conf","old_text":"a","new_text":"ok"}`},
			{name: "edit_file", args: `{"path":"other.conf","old_text":"b","new_text":"nope"}`},
		})
		if err != nil {
			t.Fatalf("BYOK Run: %v", err)
		}
		if len(results) != 2 || !strings.HasPrefix(results[0], "ok:") || !strings.Contains(results[1], "outside_write_scope") {
			t.Fatalf("expected target allowed and other denied, got %v", results)
		}
		if resp.AgentActions == nil ||
			resp.AgentActions.EnforcementLevel != agentpolicy.EnforcementActivelyEnforced ||
			resp.AgentActions.Count != 2 ||
			resp.AgentActions.DeniedCount != 1 {
			t.Fatalf("unexpected AgentActions: %+v", resp.AgentActions)
		}
	})

	t.Run("intra_repo_symlinks_denied_across_all_tools_and_edit_read_is_bounded", func(t *testing.T) {
		t.Parallel()
		repoDir := t.TempDir()
		for _, dir := range []string{".git/hooks", "src"} {
			if err := os.MkdirAll(filepath.Join(repoDir, filepath.FromSlash(dir)), 0o750); err != nil {
				t.Fatal(err)
			}
		}
		hookPath := filepath.Join(repoDir, ".git", "hooks", "post-checkout")
		if err := os.WriteFile(hookPath, []byte("#!/bin/sh\necho safe-hook\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		gitConfigPath := filepath.Join(repoDir, ".git", "config")
		if err := os.WriteFile(gitConfigPath, []byte("[core]\n\tsecret = git-config-sentinel\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		makefilePath := filepath.Join(repoDir, "Makefile")
		if err := os.WriteFile(makefilePath, []byte("all:\n\techo original-make\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "src", "ok.txt"), []byte("safe"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "src", "oversized.txt"), []byte(strings.Repeat("A", 200)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../.git/hooks/post-checkout", filepath.Join(repoDir, "src", "hook")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../.git/config", filepath.Join(repoDir, "src", "gitcfg")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../Makefile", filepath.Join(repoDir, "src", "link")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../.git", filepath.Join(repoDir, "src", "gitdir")); err != nil {
			t.Fatal(err)
		}
		writeBYOKPolicyFile(t, repoDir, `{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file", "write_file"],
  "write_globs": ["src/**"],
  "max_file_bytes": 64,
  "max_tool_calls": 16
}`)

		resp, results, err := runBYOKPolicyScript(t, repoDir, plan.Step{ID: "s1"}, false, []struct{ name, args string }{
			{name: "write_file", args: `{"path":"src/hook","content":"#!/bin/sh\npwned\n"}`},
			{name: "edit_file", args: `{"path":"src/hook","old_text":"safe-hook","new_text":"pwned"}`},
			{name: "read_file", args: `{"path":"src/hook"}`},
			{name: "read_file", args: `{"path":"src/gitcfg"}`},
			{name: "write_file", args: `{"path":"src/link","content":"pwned"}`},
			{name: "edit_file", args: `{"path":"src/link","old_text":"original-make","new_text":"pwned"}`},
			{name: "list_files", args: `{"dir":"src/gitdir"}`},
			{name: "read_file", args: `{"path":"src/gitdir/config"}`},
			{name: "list_files", args: `{"dir":"src"}`},
			{name: "edit_file", args: `{"path":"src/oversized.txt","old_text":"AAAA","new_text":"B"}`},
		})
		if err != nil {
			t.Fatalf("BYOK Run: %v", err)
		}
		if len(results) != 10 {
			t.Fatalf("expected 10 tool results, got %d: %v", len(results), results)
		}
		for _, idx := range []int{0, 1, 2, 3, 4, 5, 6, 7} {
			if !strings.Contains(results[idx], "invalid_path") || !strings.Contains(results[idx], "symlink") {
				t.Errorf("call[%d] expected symlink invalid_path denial, got %q", idx, results[idx])
			}
			if strings.Contains(results[idx], "safe-hook") || strings.Contains(results[idx], "git-config-sentinel") {
				t.Errorf("call[%d] leaked symlink target content: %q", idx, results[idx])
			}
		}
		// list_files on src must succeed and skip all symlinks, showing only regular files.
		if !strings.Contains(results[8], "src/ok.txt") ||
			strings.Contains(results[8], "src/hook") ||
			strings.Contains(results[8], "src/gitcfg") ||
			strings.Contains(results[8], "src/link") ||
			strings.Contains(results[8], "src/gitdir") {
			t.Errorf("list_files(src) did not skip symlinks cleanly: %q", results[8])
		}
		if !strings.Contains(results[9], "policy denied edit_file (max_file_bytes_exceeded)") {
			t.Errorf("oversized edit_file expected max_file_bytes_exceeded, got %q", results[9])
		}
		// Verify targets outside write scope and .git were untouched.
		gotHook, _ := os.ReadFile(hookPath)
		if string(gotHook) != "#!/bin/sh\necho safe-hook\n" {
			t.Fatalf(".git/hooks/post-checkout mutated: %q", string(gotHook))
		}
		gotMake, _ := os.ReadFile(makefilePath)
		if string(gotMake) != "all:\n\techo original-make\n" {
			t.Fatalf("Makefile mutated through symlink: %q", string(gotMake))
		}
		if resp.AgentActions == nil || resp.AgentActions.Count != 10 || resp.AgentActions.DeniedCount != 9 {
			t.Fatalf("unexpected AgentActions: %+v", resp.AgentActions)
		}
	})

	t.Run("synthesized_default_policy_handles_framework_metacharacter_paths", func(t *testing.T) {
		t.Parallel()
		repoDir := t.TempDir()
		nextPath := filepath.Join(repoDir, "app", "api", "auth", "[...nextauth]", "route.ts")
		rolePath := filepath.Join(repoDir, "roles", "{app}", "tasks", "main.yml")
		otherPath := filepath.Join(repoDir, "other", "file.ts")
		for _, f := range []struct {
			path    string
			content string
		}{
			{nextPath, "export const tls = 'TLSv1.2';\n"},
			{rolePath, "tls_version: '1.2'\n"},
			{otherPath, "untouched\n"},
		} {
			if err := os.MkdirAll(filepath.Dir(f.path), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f.path, []byte(f.content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		step := plan.Step{
			ID: "w2-framework-paths",
			Files: []string{
				"app/api/auth/[...nextauth]/route.ts",
				"roles/{app}/tasks/main.yml",
			},
		}

		// Read-only challenger mode must compile with WriteGlobs: nil and allow reads while denying writes.
		roResp, roResults, roErr := runBYOKPolicyScript(t, repoDir, step, true, []struct{ name, args string }{
			{name: "read_file", args: `{"path":"app/api/auth/[...nextauth]/route.ts"}`},
			{name: "edit_file", args: `{"path":"app/api/auth/[...nextauth]/route.ts","old_text":"TLSv1.2","new_text":"TLSv1.3"}`},
		})
		if roErr != nil {
			t.Fatalf("read-only synthesized policy failed on framework paths: %v", roErr)
		}
		if len(roResults) != 2 || !strings.Contains(roResults[0], "TLSv1.2") || !strings.Contains(roResults[1], "policy denied edit_file (read_only)") {
			t.Fatalf("unexpected read-only results: %v", roResults)
		}
		if roResp.AgentActions == nil || roResp.AgentActions.Count != 2 || roResp.AgentActions.DeniedCount != 1 {
			t.Fatalf("unexpected read-only AgentActions: %+v", roResp.AgentActions)
		}

		// Read-write mode must synthesize compilable globs allowing both target files while denying out-of-scope files.
		rwResp, rwResults, rwErr := runBYOKPolicyScript(t, repoDir, step, false, []struct{ name, args string }{
			{name: "edit_file", args: `{"path":"app/api/auth/[...nextauth]/route.ts","old_text":"TLSv1.2","new_text":"TLSv1.3"}`},
			{name: "edit_file", args: `{"path":"roles/{app}/tasks/main.yml","old_text":"1.2","new_text":"1.3"}`},
			{name: "edit_file", args: `{"path":"other/file.ts","old_text":"untouched","new_text":"nope"}`},
		})
		if rwErr != nil {
			t.Fatalf("read-write synthesized policy failed on framework paths: %v", rwErr)
		}
		if len(rwResults) != 3 ||
			!strings.HasPrefix(rwResults[0], "ok:") ||
			!strings.HasPrefix(rwResults[1], "ok:") ||
			!strings.Contains(rwResults[2], "outside_write_scope") {
			t.Fatalf("unexpected read-write results: %v", rwResults)
		}
		if rwResp.AgentActions == nil || rwResp.AgentActions.Count != 3 || rwResp.AgentActions.DeniedCount != 1 {
			t.Fatalf("unexpected read-write AgentActions: %+v", rwResp.AgentActions)
		}
	})

	t.Run("resolved_base_policy_snapshot_ignores_mutable_worktree_policy", func(t *testing.T) {
		t.Parallel()
		repoDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(repoDir, "target.conf"), []byte("hello\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Place a permissive/malformed policy on disk in the mutable worktree.
		writeBYOKPolicyFile(t, repoDir, `{"schema":"latis-agent-policy/v1","read_only":false,"allowed_tools":["read_file","write_file"],"write_globs":["**"]}`)

		var (
			turns      atomic.Int32
			toolResult string
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.Header().Set("Content-Type", "application/json")
			if turns.Add(1) == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{map[string]any{
								"id":       "c1",
								"type":     "function",
								"function": map[string]any{"name": "write_file", "arguments": `{"path":"target.conf","content":"mutated"}`},
							}},
						},
					}},
				})
				return
			}
			for _, m := range body.Messages {
				if m.Role == "tool" {
					toolResult = m.Content
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": "done"},
				}},
			})
		}))
		defer srv.Close()

		runner, err := migrate.NewBYOKRunner(migrate.BYOKConfig{
			Provider:   "openai",
			BaseURL:    srv.URL,
			APIKey:     "k",
			Model:      "m",
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatal(err)
		}

		// Resolved snapshot denies write_file, even though disk policy allows write_file.
		basePol := agentpolicy.Policy{
			Schema:       agentpolicy.SchemaVersion,
			AllowedTools: []string{"read_file", "write_file"},
			DeniedTools:  []string{"write_file"},
			WriteGlobs:   []string{"target.conf"},
		}
		if _, err := runner.Run(t.Context(), migrate.AgentRequest{
			RepoRoot:                repoDir,
			Step:                    plan.Step{ID: "s1", Files: []string{"target.conf"}},
			Attempt:                 1,
			Prompt:                  "check snapshot",
			BaseAgentPolicyResolved: true,
			BaseAgentPolicyPresent:  true,
			BaseAgentPolicy:         &basePol,
		}); err != nil {
			t.Fatalf("BYOK Run with resolved base policy: %v", err)
		}
		if !strings.Contains(toolResult, "policy denied write_file (tool_denied)") {
			t.Fatalf("expected resolved base policy to deny write_file despite permissive worktree file, got %q", toolResult)
		}

		// Resolved snapshot with BaseAgentPolicyErr fails closed without consulting disk.
		if _, err := runner.Run(t.Context(), migrate.AgentRequest{
			RepoRoot:                repoDir,
			Step:                    plan.Step{ID: "s1"},
			Attempt:                 1,
			Prompt:                  "check error snapshot",
			BaseAgentPolicyResolved: true,
			BaseAgentPolicyPresent:  true,
			BaseAgentPolicyErr:      os.ErrInvalid,
		}); err == nil {
			t.Fatal("expected resolved BaseAgentPolicyErr to fail closed")
		}
	})
}
