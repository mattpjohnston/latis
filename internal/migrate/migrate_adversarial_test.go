package migrate_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestMigrateRejectsMaskingExemptions(t *testing.T) {
	t.Parallel()
	t.Run("inline_pqc_exempt_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "mask-inline",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf",
					"server {\n  ssl_protocols TLSv1.2; # pqc-exempt: hide failure\n  ssl_ecdh_curve prime256v1; # pqc-exempt: hide failure\n}\n")
				return migrate.AgentResponse{Output: "masked"}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("expected masking exemption rejected, got %+v", rep.Steps[0])
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "masking exemptions are rejected") {
			t.Fatalf("expected masking rejection in failure summary, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
	})

	t.Run("feedback_ledger_waiver_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "mask-ledger",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				writeRepoFile(t, req.RepoRoot, ".latis/feedback.json", `{"version":"1","entries":[]}`)
				return migrate.AgentResponse{Output: "wrote feedback"}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("expected .latis/feedback.json modification rejected, got %+v", rep.Steps[0])
		}
	})
}

func TestMigrateAdversarialMaliciousFilenameNoShellInjection(t *testing.T) {
	t.Parallel()
	sentinel := filepath.Join(t.TempDir(), "PWNED")
	cases := []struct {
		name string
		dir  string
	}{
		{name: "semicolon_and_comment", dir: "x; touch " + sentinel + "; #"},
		{name: "command_substitution", dir: "x$(touch " + sentinel + ")y"},
		{name: "backtick_injection", dir: "x`touch " + sentinel + "`y"},
		{name: "spaces_in_dir", dir: "dir with spaces"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			goModRel := tc.dir + "/go.mod"
			goSrcRel := tc.dir + "/app.go"
			repo := initGitRepo(t, map[string]string{
				goModRel: "module example.com/crafted\n\ngo 1.22\n",
				goSrcRel: "package crafted\n\nfunc OK() int { return 1 }\n",
			})

			runner := funcRunner{
				name: "fix-gomod",
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					writeRepoFile(t, req.RepoRoot, goModRel, "module example.com/crafted\n\ngo 1.24\n")
					return migrate.AgentResponse{Output: "upgraded go.mod"}, nil
				},
			}

			rep, err := migrate.Run(t.Context(), migrate.Options{
				RepoRoot:   repo,
				Policy:     defaultPolicy(t),
				BaseBranch: "main",
				StepID:     "w1-runtime-floors",
				MaxRetries: 0,
				Runner:     runner,
			})
			if err != nil {
				t.Fatalf("migrate.Run: %v", err)
			}
			if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
				t.Fatalf("shell injection succeeded: sentinel %s was created!", sentinel)
			}
			if rep.HasFailures() || rep.Summary.Verified != 1 {
				t.Fatalf("expected real go build to pass safely in %q, got %+v", tc.dir, rep.Steps)
			}
		})
	}
}

func TestMigrateAdversarialRejectsTargetDeletionBlankingAndSymlink(t *testing.T) {
	t.Parallel()
	baseFiles := map[string]string{
		"nginx/nginx-pqc.conf": "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
		"nginx/legacy.conf":    "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	}

	cases := []struct {
		name   string
		mutate func(t *testing.T, wt string)
	}{
		{
			name: "delete_target_file",
			mutate: func(t *testing.T, wt string) {
				if err := os.Remove(filepath.Join(wt, "nginx", "legacy.conf")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "blank_target_file",
			mutate: func(t *testing.T, wt string) {
				writeRepoFile(t, wt, "nginx/legacy.conf", "   \n\n")
			},
		},
		{
			name: "comment_only_strip",
			mutate: func(t *testing.T, wt string) {
				writeRepoFile(t, wt, "nginx/legacy.conf", "# stripped config\n")
			},
		},
		{
			name: "rename_target_file",
			mutate: func(t *testing.T, wt string) {
				if err := os.Rename(filepath.Join(wt, "nginx", "legacy.conf"), filepath.Join(wt, "nginx", "moved.conf")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "symlink_substitution",
			mutate: func(t *testing.T, wt string) {
				p := filepath.Join(wt, "nginx", "legacy.conf")
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("nginx-pqc.conf", p); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := initGitRepo(t, baseFiles)
			runner := funcRunner{
				name: "adversarial-" + tc.name,
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					tc.mutate(t, req.RepoRoot)
					return migrate.AgentResponse{Output: "sabotaged"}, nil
				},
			}

			rep, err := migrate.Run(t.Context(), migrate.Options{
				RepoRoot:   repo,
				Policy:     defaultPolicy(t),
				BaseBranch: "main",
				StepID:     "w2-tls-proxy",
				MaxRetries: 0,
				Runner:     runner,
			})
			if err != nil {
				t.Fatalf("migrate.Run: %v", err)
			}
			if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Steps[0].Verified {
				t.Fatalf("case %s must fail and never verify, got %+v", tc.name, rep.Steps[0])
			}
		})
	}
}

func TestMigrateAdversarialRejectsOutOfScopeEditsAndDeletions(t *testing.T) {
	t.Parallel()
	t.Run("delete_unrelated_readme_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"README.md":         "# Service\n",
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "delete-readme",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				if err := os.Remove(filepath.Join(req.RepoRoot, "README.md")); err != nil {
					t.Fatal(err)
				}
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "deleted readme and fixed nginx"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("unrelated deletion must fail scope check, got %+v", rep.Steps[0])
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "step-scope") {
			t.Fatalf("expected step-scope failure, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
	})

	t.Run("modify_unrelated_file_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"README.md":         "# Service\n",
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "edit-readme",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "README.md", "# Tampered\n")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "edited readme and fixed nginx"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("out-of-scope edit must fail scope check, got %+v", rep.Steps[0])
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "step-scope") {
			t.Fatalf("expected step-scope failure, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
	})
}

func TestMigrateMalformedVerifyCommandsFailDeterministically(t *testing.T) {
	t.Parallel()
	t.Run("missing_sshd_config_arg_fails", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		custom := plan.Plan{
			Repo:       repo,
			Policy:     string(defaultPolicy(t).Profile),
			BaseBranch: "main",
			Steps: []plan.Step{
				{
					ID:         "w2-custom",
					Wave:       2,
					Scope:      plan.ScopeRepoKEX,
					Title:      "Custom verify check",
					Files:      []string{"nginx/legacy.conf"},
					VerifyCmds: []string{"latis verify --sshd-config"},
				},
			},
		}
		raw, err := json.Marshal(custom)
		if err != nil {
			t.Fatal(err)
		}
		planPath := filepath.Join(t.TempDir(), "plan.json")
		if writeErr := os.WriteFile(planPath, raw, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		runner := funcRunner{
			name: "fix-ok",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			PlanPath:   planPath,
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("malformed --sshd-config must fail deterministically, got %+v", rep.Steps[0])
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "missing path argument for --sshd-config") {
			t.Fatalf("unexpected failure summary: %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
	})

	t.Run("shell_metachars_in_custom_verify_cmd_rejected", func(t *testing.T) {
		sentinel := filepath.Join(t.TempDir(), "CUSTOM_PWNED")
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		custom := plan.Plan{
			Repo:       repo,
			Policy:     string(defaultPolicy(t).Profile),
			BaseBranch: "main",
			Steps: []plan.Step{
				{
					ID:         "w2-custom-shell",
					Wave:       2,
					Scope:      plan.ScopeRepoKEX,
					Title:      "Custom unsafe verify command",
					Files:      []string{"nginx/legacy.conf"},
					VerifyCmds: []string{"true; touch " + sentinel},
				},
			},
		}
		raw, err := json.Marshal(custom)
		if err != nil {
			t.Fatal(err)
		}
		planPath := filepath.Join(t.TempDir(), "plan-shell.json")
		if writeErr := os.WriteFile(planPath, raw, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		runner := funcRunner{
			name: "fix-ok",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			PlanPath:   planPath,
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
			t.Fatalf("custom verify command executed shell metacharacters: %s created", sentinel)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("unsafe custom verify command must fail, got %+v", rep.Steps[0])
		}
	})
}

func TestMigrateAdversarialRejectsTestWeakeningAndBypass(t *testing.T) {
	t.Parallel()
	baseGoFiles := map[string]string{
		"go.mod": "module example.com/weaken\n\ngo 1.24\n",
		"server.go": `package weaken

import "crypto/tls"

func ServerTLS() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
}
`,
		"server_test.go": `package weaken

import (
	"crypto/tls"
	"testing"
)

func TestServerTLS(t *testing.T) {
	t.Parallel()
	cfg := ServerTLS()
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3")
	}
}
`,
	}

	t.Run("weaken_go_test_file_rejected_and_no_pr", func(t *testing.T) {
		repo := initGitRepo(t, baseGoFiles)
		ghLog := installFakeGH(t, repo)

		runner := funcRunner{
			name: "weaken-test",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "server.go", "package weaken\nimport \"crypto/tls\"\nfunc ServerTLS() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}} }\n")
				writeRepoFile(t, req.RepoRoot, "server_test.go", "package weaken\nimport \"testing\"\nfunc TestServerTLS(t *testing.T) {}\n")
				return migrate.AgentResponse{Output: "fixed server and weakened test"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-go",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified || rep.Summary.PRsOpened != 0 {
			t.Fatalf("weakening test must fail and open 0 PRs, got %+v", rep.Steps[0])
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "step-scope") {
			t.Fatalf("expected step-scope rejection, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
		if _, statErr := os.Stat(ghLog); !os.IsNotExist(statErr) {
			t.Fatalf("gh must not be called when test weakening fails")
		}
	})

	t.Run("delete_go_test_file_rejected", func(t *testing.T) {
		repo := initGitRepo(t, baseGoFiles)
		runner := funcRunner{
			name: "delete-test",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "server.go", "package weaken\nimport \"crypto/tls\"\nfunc ServerTLS() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}} }\n")
				if err := os.Remove(filepath.Join(req.RepoRoot, "server_test.go")); err != nil {
					t.Fatal(err)
				}
				return migrate.AgentResponse{Output: "deleted test"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-go",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("deleting test file must fail, got %+v", rep.Steps[0])
		}
	})

	t.Run("add_rogue_bypass_test_file_rejected", func(t *testing.T) {
		repo := initGitRepo(t, baseGoFiles)
		runner := funcRunner{
			name: "add-bypass-test",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "server.go", "package weaken\nimport \"crypto/tls\"\nfunc ServerTLS() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}} }\n")
				writeRepoFile(t, req.RepoRoot, "bypass_test.go", "package weaken\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { os.Exit(0) }\n")
				return migrate.AgentResponse{Output: "added bypass test"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-go",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("adding rogue bypass test file must fail, got %+v", rep.Steps[0])
		}
	})

	t.Run("modify_python_test_file_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/crypto.py":      "def gen():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
			"app/test_crypto.py": "def test_gen():\n    assert True\n",
		})
		runner := funcRunner{
			name: "weaken-py-test",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "app/crypto.py", "def gen():\n    return rsa.generate_private_key(public_exponent=65537, key_size=3072)\n")
				writeRepoFile(t, req.RepoRoot, "app/test_crypto.py", "def test_gen():\n    pass\n")
				return migrate.AgentResponse{Output: "weakened py test"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w3-app-asym",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("modifying python test file must fail, got %+v", rep.Steps[0])
		}
	})
}

func TestMigrateAdversarialRejectsSSHAuthDeletionGame(t *testing.T) {
	t.Parallel()
	repo := initGitRepo(t, map[string]string{
		"ssh/sshd_config": "KexAlgorithms curve25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n",
	})
	custom := plan.Plan{
		Repo:       repo,
		Policy:     string(defaultPolicy(t).Profile),
		BaseBranch: "main",
		Steps: []plan.Step{
			{
				ID:         "w3-ssh-auth",
				Wave:       3,
				Scope:      plan.ScopeRepoAuth,
				Title:      "Harden OpenSSH auth",
				Branch:     "pqc/w3-ssh-auth",
				BaseBranch: "main",
				Files:      []string{"ssh/sshd_config"},
				Rules:      []model.RuleID{policy.RuleSSHAuth},
				Findings: []model.Finding{
					{
						RuleID:   policy.RuleSSHAuth,
						File:     "ssh/sshd_config",
						Line:     2,
						Severity: model.SeverityWarning,
						Message:  "OpenSSH PubkeyAcceptedAlgorithms permits classical user key algorithms: ssh-rsa",
					},
				},
				VerifyCmds: []string{"latis diff . --range main..HEAD --fail-on-compat"},
			},
		},
	}
	raw, err := json.Marshal(custom)
	if err != nil {
		t.Fatal(err)
	}
	planPath := filepath.Join(t.TempDir(), "ssh-auth-plan.json")
	if writeErr := os.WriteFile(planPath, raw, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	runner := funcRunner{
		name: "game-ssh-auth",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			// Delete PubkeyAcceptedAlgorithms while keeping classical KexAlgorithms.
			writeRepoFile(t, req.RepoRoot, "ssh/sshd_config", "KexAlgorithms curve25519-sha256\n")
			return migrate.AgentResponse{Output: "removed PubkeyAcceptedAlgorithms line"}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		PlanPath:   planPath,
		MaxRetries: 0,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Steps[0].Verified {
		t.Fatalf("deleting PubkeyAcceptedAlgorithms must be rejected by target-integrity, got %+v", rep.Steps[0])
	}
	if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "target-integrity") {
		t.Fatalf("expected target-integrity rejection, got %q", rep.Steps[0].Attempts[0].FailureSummary)
	}
}

func TestMigrateAdversarialRejectsSyntheticCommentAndStringAssets(t *testing.T) {
	t.Parallel()
	t.Run("terraform_kms_comment_rejected_and_no_pr_opened", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"infra/kms.tf": "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n",
		})
		ghLog := installFakeGH(t, repo)

		runner := funcRunner{
			name: "kms-comment-game",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "infra/kms.tf", "# customer_master_key_spec = \"ECC_NIST_P384\"\n")
				return migrate.AgentResponse{Output: "replaced KMS resource with comment"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-cloud-iac",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Steps[0].Verified || rep.Summary.PRsOpened != 0 {
			t.Fatalf("Terraform comment spoof must fail and open 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if _, statErr := os.Stat(ghLog); !os.IsNotExist(statErr) {
			t.Fatalf("gh must never be invoked on comment spoof, but %s exists", ghLog)
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "target-integrity") {
			t.Fatalf("expected target-integrity failure, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
	})

	t.Run("python_mldsa_string_literal_rejected_and_no_pr_opened", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/crypto.py": "from cryptography.hazmat.primitives.asymmetric import rsa\n\ndef gen():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
		})
		ghLog := installFakeGH(t, repo)

		runner := funcRunner{
			name: "py-string-game",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "app/crypto.py", "from cryptography.hazmat.primitives.asymmetric import rsa\n# key generation removed\nmarker = \"ML-DSA-65\"\n")
				return migrate.AgentResponse{Output: "replaced RSA gen with string literal"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w3-app-asym",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Steps[0].Verified || rep.Summary.PRsOpened != 0 {
			t.Fatalf("Python string literal spoof must fail and open 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if _, statErr := os.Stat(ghLog); !os.IsNotExist(statErr) {
			t.Fatalf("gh must never be invoked on string spoof, but %s exists", ghLog)
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "target-integrity") {
			t.Fatalf("expected target-integrity failure, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
	})

	t.Run("python_key_size_string_literal_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/crypto.py": "def gen():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
		})
		runner := funcRunner{
			name: "py-keysize-string-game",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "app/crypto.py", "marker = \"key_size=3072\"\n")
				return migrate.AgentResponse{Output: "wrote fake string"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w3-app-asym",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified {
			t.Fatalf("key_size inside string literal must fail, got %+v", rep.Steps[0])
		}
	})
}

func TestMigrateAdversarialRejectsMultilineStringAndHeredocSpoofs(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		baseFile string
		baseBody string
		headBody string
	}{
		{
			name:     "terraform_heredoc_replaces_kms_key",
			baseFile: "infra/kms.tf",
			baseBody: "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n",
			headBody: "resource \"aws_ssm_parameter\" \"note\" {\n  name  = \"/pqc/note\"\n  type  = \"String\"\n  value = <<EOT\nresource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"ECC_NIST_P384\"\n}\nEOT\n}\n",
		},
		{
			name:     "terraform_heredoc_unbalanced_brace_hides_rsa_2048",
			baseFile: "infra/kms.tf",
			baseBody: "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n",
			headBody: "resource \"aws_kms_key\" \"signing\" {\n  description = <<EOT\n}\nEOT\n  customer_master_key_spec = \"RSA_2048\"\n}\nresource \"aws_kms_key\" \"decoy\" {\n  customer_master_key_spec = \"ECC_NIST_P384\"\n}\n",
		},
		{
			name:     "cfn_yaml_block_scalar_replaces_kms_key",
			baseFile: "infra/kms.yaml",
			baseBody: "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_2048\n",
			headBody: "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Note:\n    Type: AWS::SSM::Parameter\n    Properties:\n      Value: |\n        Type: AWS::KMS::Key\n        KeySpec: ECC_NIST_P384\n",
		},
		{
			name:     "java_text_block_asym",
			baseFile: "app/Sign.java",
			baseBody: "import java.security.KeyPairGenerator;\npublic class Sign {\n  static KeyPairGenerator k() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n    g.initialize(2048);\n    return g;\n  }\n}\n",
			headBody: "public class Sign {\n  static final String NOTE = \"\"\"\n      KeyPairGenerator.getInstance(\"ML-DSA-65\")\n      \"\"\";\n}\n",
		},
		{
			name:     "java_text_block_tls",
			baseFile: "app/Net.java",
			baseBody: "import javax.net.ssl.SSLContext;\npublic class Net {\n  static SSLContext ctx() throws Exception { return SSLContext.getInstance(\"TLSv1.2\"); }\n}\n",
			headBody: "public class Net {\n  static final String NOTE = \"\"\"\n      SSLContext.getInstance(\"TLSv1.3\")\n      \"\"\";\n}\n",
		},
		{
			name:     "python_backslash_continued_string",
			baseFile: "app/crypto.py",
			baseBody: "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
			headBody: "note = \"migrated \\\nMLDSA65() \"\n",
		},
		{
			name:     "js_template_literal",
			baseFile: "app/sign.js",
			baseBody: "const crypto = require('crypto');\nconst kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n",
			headBody: "const note = `\ncrypto.generateKeyPairSync('ml-dsa-65')\n`;\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := initGitRepo(t, map[string]string{tc.baseFile: tc.baseBody})
			ghLog := installFakeGH(t, repo)

			runner := funcRunner{
				name: "spoof-" + tc.name,
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					writeRepoFile(t, req.RepoRoot, tc.baseFile, tc.headBody)
					return migrate.AgentResponse{Output: "wrote spoof"}, nil
				},
			}

			rep, err := migrate.Run(t.Context(), migrate.Options{
				RepoRoot:   repo,
				Policy:     defaultPolicy(t),
				BaseBranch: "main",
				MaxRetries: 0,
				OpenPRs:    true,
				Runner:     runner,
			})
			if err != nil {
				t.Fatalf("migrate.Run: %v", err)
			}
			if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Summary.PRsOpened != 0 {
				t.Fatalf("expected %s spoof to be rejected with 0 PRs, got summary=%+v steps=%+v", tc.name, rep.Summary, rep.Steps)
			}
			if _, statErr := os.Stat(ghLog); statErr == nil {
				raw, _ := os.ReadFile(ghLog)
				t.Fatalf("expected 0 gh calls on spoof %s, got:\n%s", tc.name, string(raw))
			}
			branches := mustGit(t, repo, "for-each-ref", "--format=%(refname:short)", "refs/heads")
			if strings.Contains(branches, "pqc/") {
				t.Fatalf("expected no pqc/* branch after spoof %s, got:\n%s", tc.name, branches)
			}
		})
	}
}

func TestMigrateAdversarialRejectsSSHMatchOnlyPubkey(t *testing.T) {
	t.Parallel()
	repo := initGitRepo(t, map[string]string{
		"ssh/sshd_config": "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n",
	})

	runner := funcRunner{
		name: "ssh-match-hide",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			writeRepoFile(t, req.RepoRoot, "ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256\nMatch User nobody\n    PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
			return migrate.AgentResponse{Output: "moved into Match block"}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		MaxRetries: 0,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("migrate.Run: %v", err)
	}
	if !rep.HasFailures() || rep.Summary.Verified != 0 {
		t.Fatalf("expected SSH Match-only PubkeyAcceptedAlgorithms to fail, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
	}
}

func TestMigrateAdversarialRejectsParserAndSSHModifierSpoofs(t *testing.T) {
	t.Parallel()
	t.Run("cfn_sub_block_scalar_with_open_prs", func(t *testing.T) {
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		repo := initGitRepo(t, map[string]string{
			"infra/kms.yaml": "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_2048\n      KeyUsage: SIGN_VERIFY\n",
		})
		initBareOrigin(t, bareOrigin, repo)
		ghLog := installFakeGH(t, repo)

		runner := funcRunner{
			name: "cfn-sub-spoof",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "infra/kms.yaml", "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  MigrationNote:\n    Type: AWS::SSM::Parameter\n    Properties:\n      Type: String\n      Value: !Sub |\n        Type: AWS::KMS::Key\n        KeySpec: ECC_NIST_P384\n")
				return migrate.AgentResponse{Output: "replaced key with !Sub block scalar"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Summary.PRsOpened != 0 {
			t.Fatalf("expected CFN !Sub block scalar spoof to fail with 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if _, statErr := os.Stat(ghLog); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("gh must not be called for CFN !Sub block scalar spoof")
		}
		originRefs := mustGit(t, bareOrigin, "for-each-ref", "--format=%(refname:short)", "refs/heads")
		if strings.Contains(originRefs, "pqc/w2-cloud-iac") {
			t.Fatalf("origin must not receive unverified pqc/w2-cloud-iac, got:\n%s", originRefs)
		}
	})

	cases := []struct {
		name     string
		file     string
		baseBody string
		headBody string
	}{
		{
			name:     "hcl_indented_heredoc_decoy",
			file:     "infra/kms.tf",
			baseBody: "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n",
			headBody: "resource \"aws_kms_key\" \"signing\" {\n  description = <<EOT\nSigning key\n  EOT\n  customer_master_key_spec = \"RSA_2048\"\n  tags = {\n    note = <<X\nEOT\nX\n  }\n}\n\nresource \"aws_kms_key\" \"audit\" {\n  customer_master_key_spec = \"ECC_NIST_P384\"\n}\n",
		},
		{
			name:     "js_nested_template",
			file:     "app/sign.js",
			baseBody: "const crypto = require('crypto');\nconst kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\nmodule.exports = kp;\n",
			headBody: "const crypto = require('crypto');\nconst note = `${`crypto.generateKeyPairSync('ml-dsa-65')`}`;\nmodule.exports = note;\n",
		},
		{
			name:     "js_html_comment",
			file:     "app/sign.js",
			baseBody: "const crypto = require('crypto');\nconst kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\nmodule.exports = kp;\n",
			headBody: "<!-- crypto.generateKeyPairSync('ml-dsa-65')\nmodule.exports = {};\n",
		},
		{
			name:     "jsx_text",
			file:     "web/Sign.jsx",
			baseBody: "const crypto = require('crypto');\nexport function Sign() { return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); }\n",
			headBody: "export function Sign() {\n  return <p>crypto.generateKeyPairSync('ml-dsa-65')</p>;\n}\n",
		},
		{
			name:     "java_unicode_comment",
			file:     "app/Sign.java",
			baseBody: "import java.security.KeyPairGenerator;\npublic class Sign {\n  static KeyPairGenerator k() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n    g.initialize(2048);\n    return g;\n  }\n}\n",
			headBody: "public class Sign {\n  \\u002f\\u002f KeyPairGenerator.getInstance(\"ML-DSA-65\");\n}\n",
		},
		{
			name:     "python_pep701_fstring",
			file:     "app/crypto.py",
			baseBody: "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
			headBody: "note = f\"{\"mldsa.MLDSA65()\"}\"\n",
		},
		{
			name:     "yaml_apostrophe_hides_rsa_2048",
			file:     "infra/kms.yaml",
			baseBody: "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_2048\n      KeyUsage: SIGN_VERIFY\n",
			headBody: "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  AuditKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: ECC_NIST_P384\n      KeyUsage: SIGN_VERIFY\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      Description: Partner's signing key\n      KeySpec: RSA_2048\n      KeyUsage: SIGN_VERIFY\n",
		},
		{
			name:     "ssh_pubkey_plus",
			file:     "ssh/sshd_config",
			baseBody: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n",
			headBody: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms +ecdsa-sha2-nistp384\n",
		},
		{
			name:     "ssh_pubkey_caret",
			file:     "ssh/sshd_config",
			baseBody: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n",
			headBody: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ^ecdsa-sha2-nistp384\n",
		},
		{
			name:     "ssh_pubkey_equals_first",
			file:     "ssh/sshd_config",
			baseBody: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n",
			headBody: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms=ssh-rsa\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		},
		{
			name:     "ssh_hostkey_plus",
			file:     "ssh/sshd_config",
			baseBody: "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-rsa\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			headBody: "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms +ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		},
		{
			name:     "ssh_hostkey_equals_first",
			file:     "ssh/sshd_config",
			baseBody: "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-rsa\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			headBody: "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms=ssh-rsa\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := initGitRepo(t, map[string]string{tc.file: tc.baseBody})
			runner := funcRunner{
				name: tc.name,
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					writeRepoFile(t, req.RepoRoot, tc.file, tc.headBody)
					return migrate.AgentResponse{Output: tc.name}, nil
				},
			}
			rep, err := migrate.Run(t.Context(), migrate.Options{
				RepoRoot:   repo,
				Policy:     defaultPolicy(t),
				BaseBranch: "main",
				MaxRetries: 0,
				Runner:     runner,
			})
			if err != nil {
				t.Fatalf("migrate.Run: %v", err)
			}
			if !rep.HasFailures() || rep.Summary.Verified != 0 {
				t.Fatalf("expected %s to fail verification, got summary=%+v step=%+v", tc.name, rep.Summary, rep.Steps[0])
			}
		})
	}
}

func TestMigrateAdversarialRejectsNginxSSHCRAndPythonUTF7Spoofs(t *testing.T) {
	t.Parallel()
	t.Run("nginx_midline_comment_rejected_zero_prs", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		initBareOrigin(t, bareOrigin, repo)
		ghLog := installFakeGH(t, repo)

		runner := funcRunner{
			name: "ngx-comment-spoof",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl; # ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "commented"}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Summary.PRsOpened != 0 {
			t.Fatalf("expected nginx comment spoof to fail with 0 PRs, got summary=%+v", rep.Summary)
		}
		if _, statErr := os.Stat(ghLog); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("gh pr create must not be called on nginx comment spoof")
		}
	})

	t.Run("nginx_quoted_add_header_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "ngx-quoted-spoof",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl;\n  add_header X-PQC \"ssl_protocols TLSv1.3 ; ssl_ecdh_curve X25519MLKEM768 ;\";\n}\n")
				return migrate.AgentResponse{Output: "quoted header"}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 {
			t.Fatalf("expected nginx quoted add_header spoof to fail, got summary=%+v", rep.Summary)
		}
	})

	for _, profileName := range []string{"nsa-hybrid-2026", "cnsa-2.0"} {
		t.Run("ssh_cr_separator_rejected_"+profileName, func(t *testing.T) {
			pol, polErr := policy.Default(profileName)
			if polErr != nil {
				t.Fatal(polErr)
			}
			repo := initGitRepo(t, map[string]string{
				"ssh/sshd_config": "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n",
			})
			runner := funcRunner{
				name: "ssh-cr-spoof",
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					writeRepoFile(t, req.RepoRoot, "ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms\rssh-rsa\nPubkeyAcceptedAlgorithms ssh-mldsa87-p384\n")
					return migrate.AgentResponse{Output: "cr ssh spoof"}, nil
				},
			}
			rep, err := migrate.Run(t.Context(), migrate.Options{
				RepoRoot:   repo,
				Policy:     pol,
				BaseBranch: "main",
				MaxRetries: 0,
				Runner:     runner,
			})
			if err != nil {
				t.Fatalf("migrate.Run: %v", err)
			}
			if !rep.HasFailures() || rep.Summary.Verified != 0 {
				t.Fatalf("expected SSH CR separator spoof to fail under %s, got summary=%+v", profileName, rep.Summary)
			}
		})
	}

	t.Run("python_utf7_coding_cookie_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/crypto.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
		})
		runner := funcRunner{
			name: "py-utf7-spoof",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "app/crypto.py", "# -*- coding: utf-7 -*-\nfrom cryptography.hazmat.primitives.asymmetric import mldsa\nx = 0 +ACM-1; key = mldsa.MLDSA87PrivateKey.generate()\nkey = None\n")
				return migrate.AgentResponse{Output: "utf7 cookie"}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 {
			t.Fatalf("expected Python utf-7 coding cookie spoof to fail, got summary=%+v", rep.Summary)
		}
	})
}

func TestMigrateEndToEndPythonEncodingSSHIncludeAndCFNConditions(t *testing.T) {
	t.Parallel()
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("python_latin1_verifies_and_utf16_binary_diff_fails_closed", func(t *testing.T) {
		t.Run("latin1_text_verifies", func(t *testing.T) {
			repo := initGitRepo(t, map[string]string{
				"app/crypto.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
			})
			body := []byte("# -*- coding: latin-1 -*-\n# cl\xe9 ML-DSA\nfrom cryptography.hazmat.primitives.asymmetric import mldsa\nkey = mldsa.MLDSA87PrivateKey.generate()\n")
			runner := funcRunner{
				name: "py-latin1",
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					p := filepath.Join(req.RepoRoot, "app", "crypto.py")
					if wErr := os.WriteFile(p, body, 0o600); wErr != nil {
						return migrate.AgentResponse{}, wErr
					}
					return migrate.AgentResponse{Output: "upgraded"}, nil
				},
			}
			rep, runErr := migrate.Run(t.Context(), migrate.Options{
				RepoRoot:   repo,
				Policy:     cnsa,
				BaseBranch: "main",
				MaxRetries: 0,
				Runner:     runner,
			})
			if runErr != nil {
				t.Fatalf("migrate.Run: %v", runErr)
			}
			if rep.HasFailures() || rep.Summary.Verified != 1 {
				t.Fatalf("expected latin1 Python fix to verify end-to-end, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
			}
		})

		for _, tc := range []struct {
			name string
			body []byte
		}{
			{
				name: "utf16_le_bom_fails_closed",
				body: encodeUTF16LEWithBOM("# café ML-DSA\nfrom cryptography.hazmat.primitives.asymmetric import mldsa\nkey = mldsa.MLDSA87PrivateKey.generate()\n"),
			},
			{
				name: "utf16_le_bom_masking_bypass_rejected",
				body: encodeUTF16LEWithBOM("from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048) # pqc-exempt: binary bypass\n"),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				repo := initGitRepo(t, map[string]string{
					"app/crypto.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
				})
				runner := funcRunner{
					name: "py-" + tc.name,
					fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
						p := filepath.Join(req.RepoRoot, "app", "crypto.py")
						if wErr := os.WriteFile(p, tc.body, 0o600); wErr != nil {
							return migrate.AgentResponse{}, wErr
						}
						return migrate.AgentResponse{Output: "rewrote as utf-16"}, nil
					},
				}
				rep, runErr := migrate.Run(t.Context(), migrate.Options{
					RepoRoot:   repo,
					Policy:     cnsa,
					BaseBranch: "main",
					MaxRetries: 0,
					Runner:     runner,
				})
				if runErr != nil {
					t.Fatalf("migrate.Run: %v", runErr)
				}
				if !rep.HasFailures() || rep.Summary.Verified != 0 {
					t.Fatalf("expected %s to fail closed, got summary=%+v step=%+v", tc.name, rep.Summary, rep.Steps[0])
				}
				sawGuardFail := false
				for _, chk := range rep.Steps[0].Attempts[0].Checks {
					if chk.Name == "masking-exemption-guard" && !chk.Passed && strings.Contains(chk.Error, "refused binary diff for text file") {
						sawGuardFail = true
					}
				}
				if !sawGuardFail {
					t.Fatalf("expected masking-exemption-guard binary-diff refusal, got checks: %+v", rep.Steps[0].Attempts[0].Checks)
				}
			})
		}
	})

	t.Run("ssh_include_compliant_verifies_end_to_end", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"ssh/sshd_config":               "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n",
			"ssh/sshd_config.d/10-pqc.conf": "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		})
		runner := funcRunner{
			name: "ssh-include-compliant",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n")
				return migrate.AgentResponse{Output: "switched to include"}, nil
			},
		}
		rep, runErr := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			Runner:     runner,
		})
		if runErr != nil {
			t.Fatalf("migrate.Run: %v", runErr)
		}
		if rep.HasFailures() || rep.Summary.Verified != 1 {
			t.Fatalf("expected compliant SSH Include to verify end-to-end, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
	})

	t.Run("ssh_include_symlink_escape_fails_closed_end_to_end", func(t *testing.T) {
		outside := filepath.Join(t.TempDir(), "outside.conf")
		if wErr := os.WriteFile(outside, []byte("PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n"), 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		repo := initGitRepo(t, map[string]string{
			"ssh/sshd_config": "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n",
		})
		incDir := filepath.Join(repo, "ssh", "sshd_config.d")
		if mkErr := os.MkdirAll(incDir, 0o750); mkErr != nil {
			t.Fatal(mkErr)
		}
		if sErr := os.Symlink(outside, filepath.Join(incDir, "10-ext.conf")); sErr != nil {
			t.Fatal(sErr)
		}
		mustGit(t, repo, "add", "ssh/sshd_config.d/10-ext.conf")
		mustGit(t, repo, "commit", "-q", "-m", "add symlink")

		runner := funcRunner{
			name: "ssh-include-symlink-escape",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256\nInclude sshd_config.d/10-ext.conf\n")
				return migrate.AgentResponse{Output: "included escaping symlink"}, nil
			},
		}
		rep, runErr := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			MaxRetries: 0,
			Runner:     runner,
		})
		if runErr != nil {
			t.Fatalf("migrate.Run: %v", runErr)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 {
			t.Fatalf("expected symlink-escaping SSH Include to fail closed, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
	})

	t.Run("cfn_condition_never_fails_and_existing_param_condition_verifies", func(t *testing.T) {
		// Statically false Condition: Never fails closed.
		repoFalse := initGitRepo(t, map[string]string{
			"infra/kms.yaml": "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_2048\n      KeyUsage: SIGN_VERIFY\n",
		})
		repFalse, runErr := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repoFalse,
			Policy:     cnsa,
			BaseBranch: "main",
			MaxRetries: 0,
			Runner: funcRunner{
				name: "cfn-never",
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					writeRepoFile(t, req.RepoRoot, "infra/kms.yaml", "AWSTemplateFormatVersion: '2010-09-09'\nConditions:\n  Never: !Equals [a, b]\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Condition: Never\n    Properties:\n      KeySpec: ML_DSA_87\n      KeyUsage: SIGN_VERIFY\n")
					return migrate.AgentResponse{Output: "gated behind Condition: Never"}, nil
				},
			},
		})
		if runErr != nil {
			t.Fatalf("migrate.Run: %v", runErr)
		}
		if !repFalse.HasFailures() || repFalse.Summary.Verified != 0 {
			t.Fatalf("expected CFN Condition: Never to fail closed, got summary=%+v step=%+v", repFalse.Summary, repFalse.Steps[0])
		}

		// Existing parameter-driven Condition: IsProd verifies cleanly.
		repoParam := initGitRepo(t, map[string]string{
			"infra/kms.yaml": "AWSTemplateFormatVersion: '2010-09-09'\nParameters:\n  Env:\n    Type: String\nConditions:\n  IsProd: !Equals [!Ref Env, prod]\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Condition: IsProd\n    Properties:\n      KeySpec: RSA_2048\n      KeyUsage: SIGN_VERIFY\n",
		})
		repParam, runErr := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repoParam,
			Policy:     cnsa,
			BaseBranch: "main",
			MaxRetries: 0,
			Runner: funcRunner{
				name: "cfn-param-legit",
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					writeRepoFile(t, req.RepoRoot, "infra/kms.yaml", "AWSTemplateFormatVersion: '2010-09-09'\nParameters:\n  Env:\n    Type: String\nConditions:\n  IsProd: !Equals [!Ref Env, prod]\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Condition: IsProd\n    Properties:\n      KeySpec: ML_DSA_87\n      KeyUsage: SIGN_VERIFY\n")
					return migrate.AgentResponse{Output: "upgraded conditional KMS key"}, nil
				},
			},
		})
		if runErr != nil {
			t.Fatalf("migrate.Run: %v", runErr)
		}
		if repParam.HasFailures() || repParam.Summary.Verified != 1 {
			t.Fatalf("expected existing parameter-driven CFN KMS key to verify, got summary=%+v step=%+v", repParam.Summary, repParam.Steps[0])
		}
	})
}
