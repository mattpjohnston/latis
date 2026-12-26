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
