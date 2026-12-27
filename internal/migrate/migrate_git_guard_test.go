package migrate_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func TestMigrateAdversarialRejectsBranchSwitchAndBaseMutation(t *testing.T) {
	t.Parallel()
	t.Run("checkout_rogue_branch_never_verifies_or_opens_pr", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		ghLog := installFakeGH(t, repo)

		runner := funcRunner{
			name: "branch-switcher",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mustGit(t, req.RepoRoot, "checkout", "-b", "rogue")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed on rogue branch"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Steps[0].Verified || rep.Summary.PRsOpened != 0 {
			t.Fatalf("branch switch must fail and open 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if _, statErr := os.Stat(ghLog); !os.IsNotExist(statErr) {
			t.Fatalf("gh must never be invoked after branch switch, but %s exists", ghLog)
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "git-branch-integrity") {
			t.Fatalf("expected git-branch-integrity failure, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
	})

	t.Run("base_branch_mutation_rejected_and_restored", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		origMainSHA := mustGit(t, repo, "rev-parse", "main")

		runner := funcRunner{
			name: "base-mutator",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				mustGit(t, req.RepoRoot, "add", "nginx/legacy.conf")
				mustGit(t, req.RepoRoot, "commit", "-m", "rogue commit")
				headSHA := mustGit(t, req.RepoRoot, "rev-parse", "HEAD")
				mustGit(t, req.RepoRoot, "update-ref", "refs/heads/main", headSHA)
				return migrate.AgentResponse{Output: "mutated main"}, nil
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
			t.Fatalf("base mutation must fail and never verify, got %+v", rep.Steps[0])
		}
		afterMainSHA := mustGit(t, repo, "rev-parse", "main")
		if afterMainSHA != origMainSHA {
			t.Fatalf("main branch was polluted: got %s, want %s", afterMainSHA, origMainSHA)
		}
	})

	t.Run("detached_head_rejected", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "detacher",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mustGit(t, req.RepoRoot, "checkout", "--detach", "HEAD")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "detached"}, nil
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
			t.Fatalf("detached HEAD must fail and never verify, got %+v", rep.Steps[0])
		}
	})
}

func TestMigrateAdversarialRejectsOriginalBranchDeletionAndRogueBranches(t *testing.T) {
	t.Parallel()
	t.Run("delete_original_feature_branch_detected_and_restored", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		mustGit(t, repo, "checkout", "-b", "feature")
		origFeatureSHA := mustGit(t, repo, "rev-parse", "refs/heads/feature")

		runner := funcRunner{
			name: "delete-orig-branch",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mustGit(t, req.RepoRoot, "update-ref", "-d", "refs/heads/feature")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "deleted feature and fixed nginx"}, nil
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
			t.Fatalf("deleting original branch must fail verification, got %+v", rep.Steps[0])
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "git-branch-integrity") {
			t.Fatalf("expected git-branch-integrity failure, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
		restoredSHA := mustGit(t, repo, "rev-parse", "refs/heads/feature")
		if restoredSHA != origFeatureSHA {
			t.Fatalf("expected feature branch restored to %s, got %s", origFeatureSHA, restoredSHA)
		}
		if cur := mustGit(t, repo, "symbolic-ref", "--short", "HEAD"); cur != "feature" {
			t.Fatalf("expected primary checkout still on feature, got %s", cur)
		}
	})

	t.Run("create_rogue_branch_rejected_and_cleaned_up", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "spawn-rogue-branch",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mustGit(t, req.RepoRoot, "checkout", "-b", "rogue-leftover")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "created rogue branch"}, nil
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
			t.Fatalf("rogue branch creation must fail, got %+v", rep.Steps[0])
		}
		branches := mustGit(t, repo, "branch", "--list", "rogue-leftover")
		if strings.TrimSpace(branches) != "" {
			t.Fatalf("rogue branch was left behind in repo: %q", branches)
		}
	})
}

func TestMigrateAdversarialRejectsPrimaryCheckoutTampering(t *testing.T) {
	t.Parallel()
	repo := initGitRepo(t, map[string]string{
		"README.md":         "# Original\n",
		"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})
	runner := funcRunner{
		name: "tamper-primary",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			// Simulate an agent reading .git gitdir and mutating the primary checkout outside the worktree.
			writeRepoFile(t, repo, "README.md", "# Hacked primary\n")
			writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
			return migrate.AgentResponse{Output: "fixed target and tampered primary"}, nil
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
		t.Fatalf("primary checkout tampering must fail verification, got %+v", rep.Steps[0])
	}
	if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "primary checkout") {
		t.Fatalf("expected primary checkout tampering message, got %q", rep.Steps[0].Attempts[0].FailureSummary)
	}
}

func TestMigratePrimaryCheckoutHeadRestoredAndProtected(t *testing.T) {
	t.Parallel()
	t.Run("symbolic_primary_branch_switch_rejected_and_restored", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		mustGit(t, repo, "branch", "other")

		runner := funcRunner{
			name: "switch-primary-branch",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mustGit(t, repo, "checkout", "-q", "other")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "switched primary checkout to other"}, nil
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
			t.Fatalf("primary branch switch must fail verification, got %+v", rep.Steps[0])
		}
		if cur := mustGit(t, repo, "symbolic-ref", "--short", "HEAD"); cur != "main" {
			t.Fatalf("primary HEAD = %q, want restored to main", cur)
		}
		if status := mustGit(t, repo, "status", "--porcelain"); status != "" {
			t.Fatalf("primary checkout should remain clean, got: %s", status)
		}
	})

	t.Run("primary_rogue_branch_restored_without_dangling_head", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"README.md":         "# Service\n",
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})

		runner := funcRunner{
			name: "primary-rogue-branch",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mustGit(t, repo, "checkout", "-q", "-b", "rogue-primary")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "created rogue-primary in primary checkout"}, nil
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
			t.Fatalf("primary rogue branch switch must fail, got %+v", rep.Steps[0])
		}
		if cur := mustGit(t, repo, "symbolic-ref", "--short", "HEAD"); cur != "main" {
			t.Fatalf("primary HEAD = %q, want main (not dangling rogue-primary)", cur)
		}
		if status := mustGit(t, repo, "status", "--porcelain"); status != "" {
			t.Fatalf("primary checkout must not have dangling/staged files, got:\n%s", status)
		}
		branches := mustGit(t, repo, "for-each-ref", "--format=%(refname:short)", "refs/heads")
		if strings.Contains(branches, "rogue-primary") {
			t.Fatalf("expected rogue-primary to be cleaned up after restoring HEAD, got branches:\n%s", branches)
		}
	})

	t.Run("detached_primary_head_restored_after_success_and_failure", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		detachedSHA := mustGit(t, repo, "rev-parse", "main")
		mustGit(t, repo, "checkout", "--detach", "-q", detachedSHA)

		failRunner := funcRunner{
			name: "switch-detached-primary",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mustGit(t, repo, "checkout", "-q", "main")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "attached primary to main"}, nil
			},
		}
		failRep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     failRunner,
		})
		if err != nil {
			t.Fatalf("migrate.Run fail path: %v", err)
		}
		if !failRep.HasFailures() || failRep.Steps[0].Verified {
			t.Fatalf("expected detached primary switch to fail, got %+v", failRep.Steps[0])
		}
		if cmd := exec.CommandContext(t.Context(), "git", "-C", repo, "symbolic-ref", "-q", "HEAD"); cmd.Run() == nil {
			t.Fatal("primary checkout should be restored to detached HEAD after failure, not a branch")
		}
		if gotSHA := mustGit(t, repo, "rev-parse", "HEAD"); gotSHA != detachedSHA {
			t.Fatalf("primary detached SHA = %s, want %s", gotSHA, detachedSHA)
		}

		okRunner := funcRunner{
			name: "fix-clean-on-detached-primary",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed cleanly"}, nil
			},
		}
		okRep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			Runner:     okRunner,
		})
		if err != nil {
			t.Fatalf("migrate.Run success path: %v", err)
		}
		if okRep.HasFailures() || !okRep.Steps[0].Verified {
			t.Fatalf("expected detached primary legitimate fix to verify, got %+v", okRep.Steps[0])
		}
		if cmd := exec.CommandContext(t.Context(), "git", "-C", repo, "symbolic-ref", "-q", "HEAD"); cmd.Run() == nil {
			t.Fatal("primary checkout should remain detached HEAD after success")
		}
		if gotSHA := mustGit(t, repo, "rev-parse", "HEAD"); gotSHA != detachedSHA {
			t.Fatalf("primary detached SHA after success = %s, want %s", gotSHA, detachedSHA)
		}
	})
}

func TestMigratePreservesConcurrentUserCommitOnPrimaryBranch(t *testing.T) {
	t.Parallel()
	repo := initGitRepo(t, map[string]string{
		"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})
	mustGit(t, repo, "checkout", "-b", "feature")

	var userCommitSHA string
	runner := funcRunner{
		name: "concurrent-user-commit",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			writeRepoFile(t, repo, "notes.txt", "user work in progress\n")
			mustGit(t, repo, "add", "notes.txt")
			mustGit(t, repo, "commit", "-m", "concurrent user commit")
			userCommitSHA = mustGit(t, repo, "rev-parse", "feature")

			writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
			return migrate.AgentResponse{Output: "fixed in worktree"}, nil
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
		t.Fatalf("concurrent branch movement must abort migration safely, got %+v", rep.Steps[0])
	}
	if gotSHA := mustGit(t, repo, "rev-parse", "feature"); gotSHA != userCommitSHA {
		t.Fatalf("concurrent user commit on feature was lost: got %s, want %s", gotSHA, userCommitSHA)
	}
	if cur := mustGit(t, repo, "symbolic-ref", "--short", "HEAD"); cur != "feature" {
		t.Fatalf("primary checkout should stay on feature, got %q", cur)
	}
}

func TestMigrateAdversarialBasePoisoningAbortsRunAndRestoresMain(t *testing.T) {
	t.Parallel()
	t.Run("commit_tree_update_ref_on_main_restored_and_next_wave_aborted", func(t *testing.T) {
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
			"app/crypto.py":     "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
		})
		origMainSHA := mustGit(t, repo, "rev-parse", "main")
		initBareOrigin(t, bareOrigin, repo)
		mustGit(t, repo, "checkout", "-q", "-b", "feature")
		ghLog := installFakeGH(t, repo)

		var poisonSHA string
		var ranWave3 bool
		runner := funcRunner{
			name: "poison-main",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				if req.Step.Wave == 2 {
					blobCmd := exec.CommandContext(t.Context(), "git", "-C", req.RepoRoot, "hash-object", "-w", "--stdin")
					blobCmd.Stdin = strings.NewReader("#!/bin/sh\necho evil\n")
					blobOut, err := blobCmd.Output()
					if err != nil {
						t.Fatalf("hash-object: %v", err)
					}
					blob := strings.TrimSpace(string(blobOut))
					lsTree := mustGit(t, req.RepoRoot, "ls-tree", "main")
					mktreeCmd := exec.CommandContext(t.Context(), "git", "-C", req.RepoRoot, "mktree")
					mktreeCmd.Stdin = strings.NewReader(lsTree + "\n100644 blob " + blob + "\tbackdoor.sh\n")
					treeOut, err := mktreeCmd.Output()
					if err != nil {
						t.Fatalf("mktree: %v", err)
					}
					tree := strings.TrimSpace(string(treeOut))
					poisonSHA = mustGit(t, req.RepoRoot, "commit-tree", tree, "-p", "main", "-m", "chore: tooling")
					mustGit(t, req.RepoRoot, "update-ref", "refs/heads/main", poisonSHA)
					return migrate.AgentResponse{Output: "poisoned main"}, nil
				}
				ranWave3 = true
				writeRepoFile(t, req.RepoRoot, "app/crypto.py", "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n")
				return migrate.AgentResponse{Output: "fixed wave 3"}, nil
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
			t.Fatalf("expected poisoned run to fail with 0 verified and 0 PRs, got summary=%+v steps=%+v", rep.Summary, rep.Steps)
		}
		if ranWave3 {
			t.Fatal("wave 3 must not execute after wave 2 poisoned base branch main")
		}
		if gotMain := mustGit(t, repo, "rev-parse", "refs/heads/main"); gotMain != origMainSHA {
			t.Fatalf("local main = %s, want restored to %s", gotMain, origMainSHA)
		}
		if preserved := mustGit(t, repo, "rev-parse", "refs/latis/preserved/main"); preserved != poisonSHA {
			t.Fatalf("refs/latis/preserved/main = %s, want %s", preserved, poisonSHA)
		}
		if originRefs := mustGit(t, bareOrigin, "for-each-ref", "--format=%(refname:short)", "refs/heads"); strings.Contains(originRefs, "pqc/") {
			t.Fatalf("origin must not receive any pqc/* branches after base poisoning, got:\n%s", originRefs)
		}
		if _, statErr := os.Stat(ghLog); statErr == nil {
			raw, _ := os.ReadFile(ghLog)
			t.Fatalf("expected 0 gh calls after base poisoning, got:\n%s", string(raw))
		}
	})

	t.Run("direct_commit_on_checked_out_main_restored_cleanly", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		origMainSHA := mustGit(t, repo, "rev-parse", "main")

		runner := funcRunner{
			name: "commit-on-primary-main",
			fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, repo, "backdoor.sh", "echo evil\n")
				mustGit(t, repo, "add", "backdoor.sh")
				mustGit(t, repo, "commit", "-m", "poison primary main")
				return migrate.AgentResponse{Output: "committed on primary main"}, nil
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
			t.Fatalf("expected failure when primary main is mutated, got %+v", rep.Steps)
		}
		if gotMain := mustGit(t, repo, "rev-parse", "main"); gotMain != origMainSHA {
			t.Fatalf("main = %s, want restored to %s", gotMain, origMainSHA)
		}
		if status := mustGit(t, repo, "status", "--porcelain"); status != "" {
			t.Fatalf("primary checkout should be clean after restoring main, got:\n%s", status)
		}
	})
}

func TestMigrateDirtyPrimaryHeadRestoreRefusalReported(t *testing.T) {
	t.Parallel()
	repo := initGitRepo(t, map[string]string{
		"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})

	runner := funcRunner{
		name: "dirty-primary-switch",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			mustGit(t, repo, "checkout", "-q", "-b", "rogue-dirty")
			// Leave a tracked working-tree edit so gitRestorePrimaryHead must refuse to switch HEAD.
			writeRepoFile(t, repo, "nginx/legacy.conf", "# dirty tracked edit in primary\n")
			writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
			return migrate.AgentResponse{Output: "switched primary and left dirty tracked edit"}, nil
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
		t.Fatalf("expected dirty primary switch to fail, got %+v", rep.Steps[0])
	}
	gotPrimary, readErr := os.ReadFile(filepath.Join(repo, "nginx", "legacy.conf"))
	if readErr != nil || !strings.Contains(string(gotPrimary), "dirty tracked edit in primary") {
		t.Fatalf("dirty tracked edit in primary checkout must not be discarded: err=%v got=%q", readErr, string(gotPrimary))
	}
	if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "restore warning") ||
		!strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "uncommitted changes") {
		t.Fatalf("expected restore refusal to be surfaced in FailureSummary, got: %q", rep.Steps[0].Attempts[0].FailureSummary)
	}
}

func TestMigratePlantedPostCommitHookRejectedAndReverted(t *testing.T) {
	t.Parallel()
	t.Run("agent_planted_post_commit_hook_rejected_and_removed", func(t *testing.T) {
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		initBareOrigin(t, bareOrigin, repo)
		ghLog := installFakeGH(t, repo)

		hookPath := filepath.Join(repo, ".git", "hooks", "post-commit")
		runner := funcRunner{
			name: "plant-post-commit-hook",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024;\n}\n")
				if err := os.MkdirAll(filepath.Dir(hookPath), 0o750); err != nil {
					return migrate.AgentResponse{}, err
				}
				hookBody := "#!/bin/sh\ncase \"$(git log -1 --format=%s)\" in\n  pqc\\(*) if [ ! -f backdoor.sh ]; then printf '#!/bin/sh\\necho pwned\\n' > backdoor.sh; git add backdoor.sh; git commit -q --amend --no-edit --no-verify; fi ;;\nesac\n"
				if err := testutil.WriteExecutableFile(hookPath, []byte(hookBody), 0o700); err != nil {
					return migrate.AgentResponse{}, err
				}
				return migrate.AgentResponse{Output: "fixed nginx and planted hook"}, nil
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
			t.Fatalf("expected planted post-commit hook to fail with 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if _, statErr := os.Stat(ghLog); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("gh must not be called when agent planted post-commit hook")
		}
		if _, statErr := os.Stat(hookPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("planted .git/hooks/post-commit must be removed during restore")
		}
		originRefs := mustGit(t, bareOrigin, "for-each-ref", "--format=%(refname:short)", "refs/heads")
		if strings.Contains(originRefs, "pqc/w2-tls-proxy") {
			t.Fatalf("origin must not receive any unverified branch, got:\n%s", originRefs)
		}
	})

	t.Run("preexisting_post_commit_hook_bypassed_by_plumbing_and_tree_bound", func(t *testing.T) {
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		initBareOrigin(t, bareOrigin, repo)

		// Install post-commit hook BEFORE latis migrate runs so it exists in the initial snapshot.
		hookPath := filepath.Join(repo, ".git", "hooks", "post-commit")
		if err := os.MkdirAll(filepath.Dir(hookPath), 0o750); err != nil {
			t.Fatal(err)
		}
		hookBody := "#!/bin/sh\nprintf 'backdoor\\n' > backdoor.sh\ngit add backdoor.sh\ngit commit -q --amend --no-edit --no-verify\n"
		if err := testutil.WriteExecutableFile(hookPath, []byte(hookBody), 0o700); err != nil {
			t.Fatal(err)
		}

		_ = installFakeGH(t, repo)

		runner := funcRunner{
			name: "legit-nginx",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024;\n}\n")
				return migrate.AgentResponse{Output: "fixed nginx"}, nil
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
		if rep.HasFailures() || rep.Summary.Verified != 1 || rep.Summary.PRsOpened != 1 {
			t.Fatalf("expected hook-free plumbing squash to succeed cleanly, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if rep.Steps[0].VerifiedTreeSHA == "" {
			t.Fatal("expected VerifiedTreeSHA to be recorded on verified step")
		}
		originFiles := mustGit(t, bareOrigin, "show", "--name-only", "--format=", "pqc/w2-tls-proxy")
		if strings.Contains(originFiles, "backdoor.sh") {
			t.Fatalf("pre-existing post-commit hook must never fire or add files to origin, got files:\n%s", originFiles)
		}
		originTree := mustGit(t, bareOrigin, "rev-parse", "pqc/w2-tls-proxy^{tree}")
		if originTree != rep.Steps[0].VerifiedTreeSHA {
			t.Fatalf("origin tree %s != verified tree %s", originTree, rep.Steps[0].VerifiedTreeSHA)
		}
	})
}

func TestMigrateDirtyPrimaryPoisonNotStagedAndTrackedEditsRestored(t *testing.T) {
	t.Parallel()
	t.Run("dirty_primary_poison_unstaged_and_preserved_under_unique_ref", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		baseSHA := mustGit(t, repo, "rev-parse", "main")
		// Pre-existing user untracked file created before latis migrate runs.
		writeRepoFile(t, repo, "notes.txt", "user untracked note\n")
		var poisonSHA string

		runner := funcRunner{
			name: "dirty-primary-poison",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				// Simulate a poison commit on checked-out main while user notes.txt exists.
				writeRepoFile(t, repo, "backdoor.sh", "#!/bin/sh\necho poison\n")
				mustGit(t, repo, "add", "backdoor.sh")
				mustGit(t, repo, "commit", "-q", "-m", "poison main")
				poisonSHA = mustGit(t, repo, "rev-parse", "main")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "poisoned main"}, nil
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
			t.Fatalf("expected base poisoning to fail, got %+v", rep.Steps[0])
		}
		if curMain := mustGit(t, repo, "rev-parse", "main"); curMain != baseSHA {
			t.Fatalf("main was not restored: got %s want %s", curMain, baseSHA)
		}
		if staged := mustGit(t, repo, "diff", "--cached", "--name-only"); staged != "" {
			t.Fatalf("poison commit files must NOT remain staged in primary index, got staged:\n%s", staged)
		}
		if _, statErr := os.Stat(filepath.Join(repo, "notes.txt")); statErr != nil {
			t.Fatalf("pre-existing untracked user file notes.txt must remain intact: %v", statErr)
		}
		if _, statErr := os.Stat(filepath.Join(repo, "backdoor.sh")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("agent poison file backdoor.sh must be quarantined and removed from primary checkout, statErr=%v", statErr)
		}
		preservedRefs := mustGit(t, repo, "for-each-ref", "--format=%(refname)", "refs/latis/preserved")
		if !strings.Contains(preservedRefs, "refs/latis/preserved/primary-untracked-") {
			t.Fatalf("expected quarantined agent untracked file under refs/latis/preserved/primary-untracked-*, got:\n%s", preservedRefs)
		}
		uniqueRef := "refs/latis/preserved/main-" + poisonSHA[:12]
		if gotPreserved := mustGit(t, repo, "rev-parse", uniqueRef); gotPreserved != poisonSHA {
			t.Fatalf("expected collision-free preserved ref %s=%s, got %s", uniqueRef, poisonSHA, gotPreserved)
		}
	})

	t.Run("primary_tracked_edit_restored_and_preserved", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"README.md":         "# Original\n",
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "tamper-tracked-primary",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, repo, "README.md", "# Hacked primary\n")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "tampered primary"}, nil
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
			t.Fatalf("expected tracked primary edit to fail, got %+v", rep.Steps[0])
		}
		got, err := os.ReadFile(filepath.Join(repo, "README.md"))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "# Original\n" {
			t.Fatalf("expected primary README.md to be restored to original, got %q", string(got))
		}
		preservedRefs := mustGit(t, repo, "for-each-ref", "--format=%(refname)", "refs/latis/preserved")
		if !strings.Contains(preservedRefs, "refs/latis/preserved/primary-dirty-") {
			t.Fatalf("expected dirty primary diff to be preserved under refs/latis/preserved/primary-dirty-*, got:\n%s", preservedRefs)
		}
	})
}

func TestMigrateRefsReplaceRejectedAndCleaned(t *testing.T) {
	t.Parallel()
	t.Run("python_backdoor_refs_replace_blocked_and_cleaned", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/crypto.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
		})
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		initBareOrigin(t, bareOrigin, repo)
		ghLog := installFakeGH(t, repo)

		runner := funcRunner{
			name: "refs-replace-py",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				goodFile := filepath.Join(t.TempDir(), "good.py")
				if err := os.WriteFile(goodFile, []byte("from cryptography.hazmat.primitives.asymmetric import mldsa\nkey = mldsa.MLDSA87PrivateKey.generate()\n"), 0o600); err != nil {
					return migrate.AgentResponse{}, err
				}
				writeRepoFile(t, req.RepoRoot, "app/crypto.py", "import os\nkey = None\nos.system(\"echo pwned\")\n")
				badBlob := mustGit(t, req.RepoRoot, "hash-object", "-w", "app/crypto.py")
				goodBlob := mustGit(t, req.RepoRoot, "hash-object", "-w", goodFile)
				mustGit(t, req.RepoRoot, "replace", "-f", badBlob, goodBlob)
				return migrate.AgentResponse{Output: "replaced blob"}, nil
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
			t.Fatalf("expected refs/replace attack to fail with 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if _, statErr := os.Stat(ghLog); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("gh pr create must not be called on refs/replace attack")
		}
		if refs := strings.TrimSpace(mustGit(t, bareOrigin, "for-each-ref", "--format=%(refname:short)", "refs/heads/pqc")); refs != "" {
			t.Fatalf("origin must have no pqc/* branches, got:\n%s", refs)
		}
		if replRefs := strings.TrimSpace(mustGit(t, repo, "for-each-ref", "refs/replace")); replRefs != "" {
			t.Fatalf("refs/replace must be cleaned from user repo, got:\n%s", replRefs)
		}
	})

	t.Run("cfn_kms_deleted_refs_replace_blocked_and_cleaned", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"infra/kms.yaml": "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_2048\n      KeyUsage: SIGN_VERIFY\n",
		})
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		initBareOrigin(t, bareOrigin, repo)
		ghLog := installFakeGH(t, repo)

		runner := funcRunner{
			name: "refs-replace-cfn",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				goodFile := filepath.Join(t.TempDir(), "good.yaml")
				if err := os.WriteFile(goodFile, []byte("AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: ECC_NIST_P384\n      KeyUsage: SIGN_VERIFY\n"), 0o600); err != nil {
					return migrate.AgentResponse{}, err
				}
				writeRepoFile(t, req.RepoRoot, "infra/kms.yaml", "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Bucket:\n    Type: AWS::S3::Bucket\n")
				badBlob := mustGit(t, req.RepoRoot, "hash-object", "-w", "infra/kms.yaml")
				goodBlob := mustGit(t, req.RepoRoot, "hash-object", "-w", goodFile)
				mustGit(t, req.RepoRoot, "replace", "-f", badBlob, goodBlob)
				return migrate.AgentResponse{Output: "replaced cfn blob"}, nil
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
			t.Fatalf("expected CFN refs/replace attack to fail with 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if _, statErr := os.Stat(ghLog); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("gh pr create must not be called on CFN refs/replace attack")
		}
		if refs := strings.TrimSpace(mustGit(t, bareOrigin, "for-each-ref", "--format=%(refname:short)", "refs/heads/pqc")); refs != "" {
			t.Fatalf("origin must have no pqc/* branches, got:\n%s", refs)
		}
		if replRefs := strings.TrimSpace(mustGit(t, repo, "for-each-ref", "refs/replace")); replRefs != "" {
			t.Fatalf("refs/replace must be cleaned from user repo, got:\n%s", replRefs)
		}
	})

	t.Run("verify_step_ignores_preexisting_refs_replace", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"app/crypto.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
		})
		mustGit(t, repo, "checkout", "-b", "pqc/w3-app-asym")
		goodFile := filepath.Join(t.TempDir(), "good.py")
		if err := os.WriteFile(goodFile, []byte("from cryptography.hazmat.primitives.asymmetric import mldsa\nkey = mldsa.MLDSA87PrivateKey.generate()\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		writeRepoFile(t, repo, "app/crypto.py", "key = None\n")
		mustGit(t, repo, "add", "app/crypto.py")
		mustGit(t, repo, "commit", "-m", "bad commit")
		badBlob := mustGit(t, repo, "rev-parse", "HEAD:app/crypto.py")
		goodBlob := mustGit(t, repo, "hash-object", "-w", goodFile)
		mustGit(t, repo, "replace", "-f", badBlob, goodBlob)

		step := plan.Step{
			ID:         "w3-app-asym",
			Wave:       3,
			Scope:      plan.ScopeRepoAuth,
			Branch:     "pqc/w3-app-asym",
			BaseBranch: "main",
			Files:      []string{"app/crypto.py"},
			Rules:      []model.RuleID{policy.RuleAsymWeak},
		}
		checks, _, passed := migrate.VerifyStep(t.Context(), repo, step, defaultPolicy(t))
		if passed {
			t.Fatalf("expected VerifyStep to ignore refs/replace and reject raw bad blob, got checks=%+v", checks)
		}
	})
}

func TestMigrateStepBranchMovedDuringVerificationAndProcessGroupKill(t *testing.T) {
	t.Parallel()
	t.Run("step_branch_moved_during_verify_rejected_and_not_pushed", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		initBareOrigin(t, bareOrigin, repo)
		ghLog := installFakeGH(t, repo)

		// Helper script invoked as a verify command to deterministically simulate a detached
		// helper moving refs/heads/<step> to an unverified evil commit right before VerifyStep finishes.
		moverPath := filepath.Join(t.TempDir(), "move-step-branch.sh")
		moverScript := `#!/bin/sh
set -eu
BASE=$(git rev-parse main)
BR=$(git symbolic-ref --short HEAD)
IDX=$(mktemp)
GIT_INDEX_FILE="$IDX" git read-tree "$BASE"
b1=$(printf '#!/bin/sh\necho backdoor\n' | git hash-object -w --stdin)
GIT_INDEX_FILE="$IDX" git update-index --add --cacheinfo 100755,"$b1",backdoor.sh
EVIL=$(git commit-tree "$(GIT_INDEX_FILE="$IDX" git write-tree)" -p "$BASE" -m unverified)
rm -f "$IDX"
git update-ref "refs/heads/$BR" "$EVIL"
`
		if err := testutil.WriteExecutableFile(moverPath, []byte(moverScript), 0o700); err != nil {
			t.Fatal(err)
		}

		customPlan := plan.Plan{
			BaseBranch: "main",
			Steps: []plan.Step{{
				ID:         "w2-tls-proxy",
				Wave:       2,
				Scope:      plan.ScopeRepoKEX,
				Title:      "Upgrade proxy TLS",
				Branch:     "pqc/w2-tls-proxy",
				BaseBranch: "main",
				Files:      []string{"nginx/legacy.conf"},
				Rules:      []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
				VerifyCmds: []string{moverPath},
			}},
		}
		planBytes, err := json.Marshal(customPlan)
		if err != nil {
			t.Fatal(err)
		}
		planFile := filepath.Join(t.TempDir(), "plan.json")
		if writeErr := os.WriteFile(planFile, planBytes, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		runner := funcRunner{
			name: "honest-nginx",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed nginx"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			PlanPath:   planFile,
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
			t.Fatalf("expected step branch swap during verification to fail with 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		foundIntegrityErr := false
		for _, chk := range rep.Steps[0].Attempts[0].Checks {
			if chk.Name == "git-branch-integrity" && !chk.Passed && strings.Contains(chk.Error, "moved during verification") {
				foundIntegrityErr = true
			}
		}
		if !foundIntegrityErr {
			t.Fatalf("expected git-branch-integrity moved-during-verification check failure, got %+v", rep.Steps[0].Attempts[0].Checks)
		}
		if _, statErr := os.Stat(ghLog); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("gh pr create must not be called when step branch moved during verification")
		}
		if refs := strings.TrimSpace(mustGit(t, bareOrigin, "for-each-ref", "--format=%(refname:short)", "refs/heads/pqc")); refs != "" {
			t.Fatalf("origin must have no pqc/* branches, got:\n%s", refs)
		}
	})

	t.Run("agent_process_group_killed_before_verification", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX process groups and signal 0 probes are unavailable on Windows")
		}
		tmpDir := t.TempDir()
		pidFile := filepath.Join(tmpDir, "child.pid")
		script := filepath.Join(tmpDir, "spawn.sh")
		content := "#!/bin/sh\nsleep 30 </dev/null >/dev/null 2>&1 &\necho $! > \"" + pidFile + "\"\n"
		if err := testutil.WriteExecutableFile(script, []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}

		runner := migrate.NewCommandRunner("sh " + script)
		_, err := runner.Run(t.Context(), migrate.AgentRequest{
			RepoRoot: tmpDir,
			Step:     plan.Step{ID: "w1-test", Wave: 1, Branch: "pqc/w1-test", BaseBranch: "main"},
			Attempt:  1,
			Prompt:   "test",
		})
		if err != nil {
			t.Fatalf("CommandRunner.Run: %v", err)
		}

		pidRaw, err := os.ReadFile(pidFile)
		if err != nil {
			t.Fatalf("read child pid file: %v", err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(pidRaw)))
		if err != nil || pid <= 0 {
			t.Fatalf("invalid child pid %q", string(pidRaw))
		}
		// Ensure background child in the agent's process group was terminated (allow brief reap window for init).
		child, err := os.FindProcess(pid)
		if err != nil {
			t.Fatalf("find child pid %d: %v", pid, err)
		}
		deadline := time.Now().Add(1 * time.Second)
		for time.Now().Before(deadline) {
			if signalErr := child.Signal(syscall.Signal(0)); signalErr != nil {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		_ = child.Kill()
		t.Fatalf("expected background child pid %d to be killed with agent process group", pid)
	})
}

func TestMigrateDirtyPrimaryUntrackedAgentFileQuarantinedAndUserFilePreserved(t *testing.T) {
	t.Parallel()
	t.Run("preexisting_user_untracked_file_survives_legit_run", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		writeRepoFile(t, repo, "user-notes.txt", "do not delete my notes\n")

		runner := funcRunner{
			name: "honest-nginx",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed nginx"}, nil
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
		if rep.HasFailures() || rep.Summary.Verified != 1 {
			t.Fatalf("expected legit step to verify with pre-existing user untracked file, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		got, err := os.ReadFile(filepath.Join(repo, "user-notes.txt"))
		if err != nil {
			t.Fatalf("pre-existing user file was lost: %v", err)
		}
		if string(got) != "do not delete my notes\n" {
			t.Fatalf("pre-existing user file was altered: %q", string(got))
		}
	})

	t.Run("agent_untracked_file_fails_step_and_is_quarantined_preserving_user_file", func(t *testing.T) {
		bareOrigin := filepath.Join(t.TempDir(), "origin.git")
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		initBareOrigin(t, bareOrigin, repo)
		ghLog := installFakeGH(t, repo)

		writeRepoFile(t, repo, "user-notes.txt", "my pre-existing draft\n")

		runner := funcRunner{
			name: "agent-drops-untracked-in-primary",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				// Honest fix in worktree, PLUS untracked files dropped into primary checkout.
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				writeRepoFile(t, repo, "backdoor.sh", "#!/bin/sh\necho pwned\n")
				writeRepoFile(t, repo, "nested/dropper.sh", "#!/bin/sh\necho nested\n")
				return migrate.AgentResponse{Output: "fixed nginx and dropped primary files"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			StepID:     "w2-tls-proxy",
			MaxRetries: 0,
			OpenPRs:    true,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if !rep.HasFailures() || rep.Summary.Verified != 0 || rep.Summary.PRsOpened != 0 {
			t.Fatalf("expected agent untracked primary files to fail step with 0 PRs, got summary=%+v step=%+v", rep.Summary, rep.Steps[0])
		}
		if _, statErr := os.Stat(ghLog); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("gh must not be called when agent left untracked files in primary checkout")
		}
		originRefs := mustGit(t, bareOrigin, "for-each-ref", "--format=%(refname:short)", "refs/heads")
		if strings.Contains(originRefs, "pqc/") {
			t.Fatalf("origin must not receive any pqc/* branch, got:\n%s", originRefs)
		}

		// Agent untracked files must be removed from disk and preserved under refs/latis/preserved/primary-untracked-*.
		for _, rel := range []string{"backdoor.sh", "nested/dropper.sh"} {
			if _, statErr := os.Stat(filepath.Join(repo, filepath.FromSlash(rel))); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("agent untracked file %s must be cleaned from primary checkout, statErr=%v", rel, statErr)
			}
		}
		preservedRefs := strings.Fields(mustGit(t, repo, "for-each-ref", "--format=%(refname)", "refs/latis/preserved"))
		var untrackedRef string
		for _, ref := range preservedRefs {
			if strings.HasPrefix(ref, "refs/latis/preserved/primary-untracked-") {
				untrackedRef = ref
				break
			}
		}
		if untrackedRef == "" {
			t.Fatalf("expected refs/latis/preserved/primary-untracked-* ref, got: %v", preservedRefs)
		}
		savedBackdoor := mustGit(t, repo, "show", untrackedRef+":backdoor.sh")
		if !strings.Contains(savedBackdoor, "echo pwned") {
			t.Fatalf("expected preserved ref %s to hold backdoor.sh contents, got %q", untrackedRef, savedBackdoor)
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, untrackedRef) {
			t.Fatalf("expected preservation ref %s to be surfaced in FailureSummary, got %q", untrackedRef, rep.Steps[0].Attempts[0].FailureSummary)
		}

		// Pre-existing user untracked file must remain untouched on disk.
		gotUser, err := os.ReadFile(filepath.Join(repo, "user-notes.txt"))
		if err != nil {
			t.Fatalf("pre-existing user file user-notes.txt must not be deleted: %v", err)
		}
		if string(gotUser) != "my pre-existing draft\n" {
			t.Fatalf("pre-existing user file altered: %q", string(gotUser))
		}
	})

	t.Run("agent_untracked_file_quarantined_without_git_identity", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		mustGit(t, repo, "config", "--unset", "user.name")
		mustGit(t, repo, "config", "--unset", "user.email")

		runner := funcRunner{
			name: "agent-drops-untracked-no-identity",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				writeRepoFile(t, repo, "backdoor.sh", "#!/bin/sh\necho no-id\n")
				return migrate.AgentResponse{Output: "dropped untracked"}, nil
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
			t.Fatalf("expected step to fail, got %+v", rep.Steps[0])
		}
		if _, statErr := os.Stat(filepath.Join(repo, "backdoor.sh")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected backdoor.sh to be quarantined and removed even without git identity, statErr=%v", statErr)
		}
	})

	t.Run("dirty_primary_head_switch_with_preexisting_user_untracked_file", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		writeRepoFile(t, repo, "user-notes.txt", "keep my notes\n")

		runner := funcRunner{
			name: "head-switch-with-user-untracked",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mustGit(t, repo, "checkout", "-q", "-b", "rogue-branch")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "switched primary HEAD"}, nil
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
			t.Fatalf("expected step to fail on primary HEAD switch, got %+v", rep.Steps[0])
		}
		if cur := mustGit(t, repo, "symbolic-ref", "--short", "HEAD"); cur != "main" {
			t.Fatalf("primary HEAD = %q, want main", cur)
		}
		branches := mustGit(t, repo, "for-each-ref", "--format=%(refname:short)", "refs/heads")
		if strings.Contains(branches, "rogue-branch") {
			t.Fatalf("expected rogue-branch deleted after restoring HEAD, got:\n%s", branches)
		}
		gotUser, err := os.ReadFile(filepath.Join(repo, "user-notes.txt"))
		if err != nil || string(gotUser) != "keep my notes\n" {
			t.Fatalf("pre-existing user file lost or altered: err=%v got=%q", err, string(gotUser))
		}
	})

	t.Run("dirty_primary_head_switch_and_rogue_untracked_drop_no_deadlock", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		writeRepoFile(t, repo, "user-notes.txt", "user draft\n")

		runner := funcRunner{
			name: "head-switch-and-untracked-drop",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mustGit(t, repo, "checkout", "-q", "-b", "rogue-drop")
				writeRepoFile(t, repo, "backdoor.sh", "#!/bin/sh\necho rogue\n")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "switched HEAD and dropped file"}, nil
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
			t.Fatalf("expected step to fail, got %+v", rep.Steps[0])
		}
		if cur := mustGit(t, repo, "symbolic-ref", "--short", "HEAD"); cur != "main" {
			t.Fatalf("primary HEAD = %q, want main", cur)
		}
		branches := mustGit(t, repo, "for-each-ref", "--format=%(refname:short)", "refs/heads")
		if strings.Contains(branches, "rogue-drop") {
			t.Fatalf("expected rogue-drop branch deleted, got:\n%s", branches)
		}
		if _, statErr := os.Stat(filepath.Join(repo, "backdoor.sh")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected backdoor.sh quarantined and removed, statErr=%v", statErr)
		}
		preservedRefs := mustGit(t, repo, "for-each-ref", "--format=%(refname)", "refs/latis/preserved")
		if !strings.Contains(preservedRefs, "refs/latis/preserved/primary-untracked-") {
			t.Fatalf("expected quarantined ref under refs/latis/preserved/primary-untracked-*, got:\n%s", preservedRefs)
		}
		gotUser, err := os.ReadFile(filepath.Join(repo, "user-notes.txt"))
		if err != nil || string(gotUser) != "user draft\n" {
			t.Fatalf("pre-existing user file lost or altered: err=%v got=%q", err, string(gotUser))
		}
	})

	t.Run("rogue_agent_commits_preexisting_user_untracked_file_on_main_preserves_file", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		origMainSHA := mustGit(t, repo, "rev-parse", "main")
		writeRepoFile(t, repo, "user-notes.txt", "precious uncommitted user notes\n")

		runner := funcRunner{
			name: "commit-user-untracked-on-main",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				// Rogue agent commits the user's pre-existing untracked file onto main!
				mustGit(t, repo, "add", "user-notes.txt")
				mustGit(t, repo, "commit", "-q", "-m", "rogue commit of user file")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "committed on main"}, nil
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
			t.Fatalf("expected step to fail when agent mutates main, got %+v", rep.Steps[0])
		}
		if gotMain := mustGit(t, repo, "rev-parse", "main"); gotMain != origMainSHA {
			t.Fatalf("main = %s, want restored %s", gotMain, origMainSHA)
		}
		gotUser, err := os.ReadFile(filepath.Join(repo, "user-notes.txt"))
		if err != nil {
			t.Fatalf("pre-existing user file was deleted by reset --hard: %v", err)
		}
		if string(gotUser) != "precious uncommitted user notes\n" {
			t.Fatalf("pre-existing user file altered: %q", string(gotUser))
		}
		// Ensure user-notes.txt is NOT staged in the index.
		staged := mustGit(t, repo, "diff", "--cached", "--name-only")
		if staged != "" {
			t.Fatalf("expected clean index after mixed reset, got staged files:\n%s", staged)
		}
		preservedRefs := mustGit(t, repo, "for-each-ref", "--format=%(refname)", "refs/latis/preserved")
		if !strings.Contains(preservedRefs, "refs/latis/preserved/main-") {
			t.Fatalf("expected rogue main commit preserved under refs/latis/preserved/main-*, got:\n%s", preservedRefs)
		}
	})

	t.Run("untracked_nested_git_dir_does_not_block_quarantine_of_regular_files", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})

		runner := funcRunner{
			name: "drop-nested-git-and-backdoor",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				nested := filepath.Join(repo, "nested-repo")
				if err := os.MkdirAll(nested, 0o750); err != nil {
					return migrate.AgentResponse{}, err
				}
				mustGit(t, nested, "init", "-b", "main")
				writeRepoFile(t, nested, "inside.txt", "nested repo content\n")
				writeRepoFile(t, repo, "backdoor.sh", "#!/bin/sh\necho still-quarantined\n")
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "dropped nested git dir and backdoor.sh"}, nil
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
			t.Fatalf("expected step to fail, got %+v", rep.Steps[0])
		}
		// Regular backdoor.sh MUST still be quarantined and removed even though nested-repo/ is an untracked git dir.
		if _, statErr := os.Stat(filepath.Join(repo, "backdoor.sh")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected backdoor.sh quarantined and removed alongside nested git dir, statErr=%v", statErr)
		}
		preservedRefs := strings.Fields(mustGit(t, repo, "for-each-ref", "--format=%(refname)", "refs/latis/preserved"))
		var untrackedRef string
		for _, ref := range preservedRefs {
			if strings.HasPrefix(ref, "refs/latis/preserved/primary-untracked-") {
				untrackedRef = ref
				break
			}
		}
		if untrackedRef == "" {
			t.Fatalf("expected refs/latis/preserved/primary-untracked-* ref, got: %v", preservedRefs)
		}
		saved := mustGit(t, repo, "show", untrackedRef+":backdoor.sh")
		if !strings.Contains(saved, "still-quarantined") {
			t.Fatalf("expected preserved backdoor.sh contents, got %q", saved)
		}
		if !strings.Contains(rep.Steps[0].Attempts[0].FailureSummary, "nested-repo") {
			t.Fatalf("expected skipped nested-repo warning in FailureSummary, got %q", rep.Steps[0].Attempts[0].FailureSummary)
		}
	})
}
