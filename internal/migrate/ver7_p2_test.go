package migrate_test

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/policy"
)

func encodeUTF16LEWithBOM(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 2+len(units)*2)
	out[0], out[1] = 0xFF, 0xFE
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[2+i*2:4+i*2], u)
	}
	return out
}

func TestVer7P2DirtyPrimaryUntrackedAgentFileQuarantinedAndUserFilePreserved(t *testing.T) {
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
		ghLog := installFakeGH(t)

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

func TestVer7P2MigrateEndToEndPythonSSHAndCFN(t *testing.T) {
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
		// 1. Statically false Condition: Never fails closed.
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

		// 2. Existing parameter-driven Condition: IsProd verifies cleanly.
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
