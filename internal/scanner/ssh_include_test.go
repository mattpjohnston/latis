package scanner

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestVer7P2SSHIncludeCompliantVerifies(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	baseAuth := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n")
	baseBoth := []byte("KexAlgorithms curve25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n")

	cases := []struct {
		name     string
		pol      policy.Policy
		rules    []model.RuleID
		base     []byte
		mainPath string
		mainBody string
		tree     map[string][]byte
	}{
		{
			name:     "relative_glob_compliant_hybrid",
			pol:      hybrid,
			rules:    []model.RuleID{policy.RuleSSHKEX, policy.RuleSSHAuth},
			base:     baseBoth,
			mainPath: "ssh/sshd_config",
			mainBody: "Include sshd_config.d/*.conf\n",
			tree: map[string][]byte{
				"ssh/sshd_config.d/10-kex.conf":  []byte("KexAlgorithms mlkem768x25519-sha256\n"),
				"ssh/sshd_config.d/20-auth.conf": []byte("PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n"),
			},
		},
		{
			name:     "etc_ssh_virtual_root_path_in_tree",
			pol:      hybrid,
			rules:    []model.RuleID{policy.RuleSSHKEX, policy.RuleSSHAuth},
			base:     baseBoth,
			mainPath: "ssh/sshd_config",
			mainBody: "Include /etc/ssh/sshd_config.d/*.conf\n",
			tree: map[string][]byte{
				"ssh/sshd_config.d/00-pqc.conf": []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n"),
			},
		},
		{
			name:     "nested_includes_relative_to_ssh_root",
			pol:      cnsa,
			rules:    []model.RuleID{policy.RuleSSHKEX, policy.RuleSSHAuth},
			base:     baseBoth,
			mainPath: "ssh/sshd_config",
			mainBody: "Include sshd_config.d/00-entry.conf\n",
			tree: map[string][]byte{
				"ssh/sshd_config.d/00-entry.conf":       []byte("KexAlgorithms mlkem768x25519-sha256\nInclude sshd_config.d/nested/10-auth.conf\n"),
				"ssh/sshd_config.d/nested/10-auth.conf": []byte("PubkeyAcceptedAlgorithms ssh-mldsa87-p384@openssh.com\n"),
			},
		},
		{
			name:     "first_value_wins_with_all_compliant_includes",
			pol:      hybrid,
			rules:    []model.RuleID{policy.RuleSSHAuth},
			base:     baseAuth,
			mainPath: "ssh/sshd_config",
			mainBody: "KexAlgorithms mlkem768x25519-sha256\nInclude sshd_config.d/*.conf\n",
			tree: map[string][]byte{
				"ssh/sshd_config.d/01-first.conf":  []byte("PubkeyAcceptedAlgorithms ssh-mldsa87-p384@openssh.com\n"),
				"ssh/sshd_config.d/02-second.conf": []byte("PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n"),
			},
		},
		{
			name:     "included_file_match_block_resets_scope_for_main",
			pol:      hybrid,
			rules:    []model.RuleID{policy.RuleSSHAuth},
			base:     baseAuth,
			mainPath: "ssh/sshd_config",
			mainBody: "Include sshd_config.d/10-match.conf\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			tree: map[string][]byte{
				"ssh/sshd_config.d/10-match.conf": []byte("Match User deploy\n  PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n"),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := make(map[string][]byte, len(tc.tree)+1)
			for k, v := range tc.tree {
				files[k] = v
			}
			files[tc.mainPath] = []byte(tc.mainBody)
			tree := NewMapSSHTree(files)
			if msg := VerifyFileRemediationWithTree(tc.mainPath, tc.base, []byte(tc.mainBody), tc.rules, tc.pol, tree); msg != "" {
				t.Fatalf("expected %s to verify, got: %s", tc.name, msg)
			}
		})
	}
}

func TestVer7P2SSHIncludeFailsClosed(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	base := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n")
	rules := []model.RuleID{policy.RuleSSHAuth}

	// Build a 17-level deep include chain (exceeds OpenSSH MAX_INCLUDE_DEPTH = 16).
	deepFiles := map[string][]byte{}
	for i := 1; i <= maxSSHIncludeDepth+1; i++ {
		p := fmt.Sprintf("ssh/d/level_%02d.conf", i)
		if i <= maxSSHIncludeDepth {
			deepFiles[p] = []byte(fmt.Sprintf("Include d/level_%02d.conf\n", i+1))
		} else {
			deepFiles[p] = []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
		}
	}

	cases := []struct {
		name     string
		mainBody string
		tree     *MapSSHTree
	}{
		{
			name:     "missing_literal_file",
			mainBody: "Include sshd_config.d/does-not-exist.conf\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			tree:     NewMapSSHTree(map[string][]byte{}),
		},
		{
			name:     "unreadable_included_file",
			mainBody: "Include sshd_config.d/secret.conf\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			tree: &MapSSHTree{
				Files:      map[string][]byte{},
				Unreadable: map[string]bool{"ssh/sshd_config.d/secret.conf": true},
			},
		},
		{
			name:     "glob_with_no_match",
			mainBody: "Include sshd_config.d/*.conf\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			tree:     NewMapSSHTree(map[string][]byte{"ssh/sshd_config.d/readme.txt": []byte("# note\n")}),
		},
		{
			name:     "include_cycle_mutual",
			mainBody: "Include sshd_config.d/a.conf\n",
			tree: NewMapSSHTree(map[string][]byte{
				"ssh/sshd_config.d/a.conf": []byte("KexAlgorithms mlkem768x25519-sha256\nInclude sshd_config.d/b.conf\n"),
				"ssh/sshd_config.d/b.conf": []byte("PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\nInclude sshd_config.d/a.conf\n"),
			}),
		},
		{
			name:     "include_depth_exceeds_limit",
			mainBody: "Include d/level_01.conf\n",
			tree:     NewMapSSHTree(deepFiles),
		},
		{
			name:     "escape_by_dotdot_relative",
			mainBody: "Include ../outside.conf\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			tree:     NewMapSSHTree(map[string][]byte{"outside.conf": []byte("PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")}),
		},
		{
			name:     "escape_by_dotdot_under_etc_ssh",
			mainBody: "Include /etc/ssh/../crypto-policies/opensshserver.config\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			tree:     NewMapSSHTree(map[string][]byte{}),
		},
		{
			name:     "host_absolute_path_outside_etc_ssh",
			mainBody: "Include /etc/crypto-policies/back-ends/opensshserver.config\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			tree:     NewMapSSHTree(map[string][]byte{}),
		},
		{
			name:     "escape_by_relative_symlink",
			mainBody: "Include sshd_config.d/ext.conf\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			tree: &MapSSHTree{
				Files:    map[string][]byte{"outside.conf": []byte("PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")},
				Symlinks: map[string]string{"ssh/sshd_config.d/ext.conf": "../../outside.conf"},
			},
		},
		{
			name:     "escape_by_absolute_symlink",
			mainBody: "Include sshd_config.d/ext.conf\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			tree: &MapSSHTree{
				Files:    map[string][]byte{},
				Symlinks: map[string]string{"ssh/sshd_config.d/ext.conf": "/etc/ssh/sshd_config"},
			},
		},
		{
			name:     "included_file_overrides_to_weak_first_wins",
			mainBody: "Include sshd_config.d/01-weak.conf\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			tree: NewMapSSHTree(map[string][]byte{
				"ssh/sshd_config.d/01-weak.conf": []byte("PubkeyAcceptedAlgorithms ssh-rsa\n"),
			}),
		},
		{
			name:     "included_file_carries_non_compliant_directive_after_main",
			mainBody: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\nInclude sshd_config.d/99-weak.conf\n",
			tree: NewMapSSHTree(map[string][]byte{
				"ssh/sshd_config.d/99-weak.conf": []byte("PubkeyAcceptedAlgorithms ssh-rsa\n"),
			}),
		},
		{
			name:     "include_inside_match_block_cannot_satisfy_global",
			mainBody: "KexAlgorithms mlkem768x25519-sha256\nMatch User nobody\n  Include sshd_config.d/10-pqc.conf\n",
			tree: NewMapSSHTree(map[string][]byte{
				"ssh/sshd_config.d/10-pqc.conf": []byte("PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n"),
			}),
		},
		{
			name:     "included_file_match_block_carries_weak_directive",
			mainBody: "Include sshd_config.d/10-match-weak.conf\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			tree: NewMapSSHTree(map[string][]byte{
				"ssh/sshd_config.d/10-match-weak.conf": []byte("Match User legacy\n  PubkeyAcceptedAlgorithms ssh-rsa\n"),
			}),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.tree.Files == nil {
				tc.tree.Files = map[string][]byte{}
			}
			tc.tree.Files["ssh/sshd_config"] = []byte(tc.mainBody)
			if msg := VerifyFileRemediationWithTree("ssh/sshd_config", base, []byte(tc.mainBody), rules, hybrid, tc.tree); msg == "" {
				t.Fatalf("expected %s to fail closed, but it verified", tc.name)
			}
		})
	}

	// Verify disk-backed RootSSHTree also fails closed on real symlink escape and chmod 000 unreadable file.
	t.Run("disk_root_symlink_escape_and_unreadable", func(t *testing.T) {
		outsideDir := t.TempDir()
		outsideFile := filepath.Join(outsideDir, "outside.conf")
		if err := os.WriteFile(outsideFile, []byte("PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		repoDir := t.TempDir()
		incDir := filepath.Join(repoDir, "ssh", "sshd_config.d")
		if err := os.MkdirAll(incDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideFile, filepath.Join(incDir, "escape.conf")); err != nil {
			t.Fatal(err)
		}
		mainBody := []byte("Include sshd_config.d/escape.conf\nKexAlgorithms mlkem768x25519-sha256\n")
		if err := os.WriteFile(filepath.Join(repoDir, "ssh", "sshd_config"), mainBody, 0o600); err != nil {
			t.Fatal(err)
		}

		tree := NewRootSSHTree(repoDir)
		if msg := VerifyFileRemediationWithTree("ssh/sshd_config", base, mainBody, rules, hybrid, tree); msg == "" {
			t.Fatal("expected disk symlink escape to fail closed")
		}

		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			unreadable := filepath.Join(incDir, "unreadable.conf")
			if err := os.WriteFile(unreadable, []byte("PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n"), 0o000); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = os.Chmod(unreadable, 0o600) }()
			mainUnread := []byte("Include sshd_config.d/unreadable.conf\nKexAlgorithms mlkem768x25519-sha256\n")
			if msg := VerifyFileRemediationWithTree("ssh/sshd_config", base, mainUnread, rules, hybrid, tree); msg == "" {
				t.Fatal("expected unreadable included file on disk to fail closed")
			}
		}
	})
}
