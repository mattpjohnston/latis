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

func TestSSHIncludeCompliantVerifies(t *testing.T) {
	t.Parallel()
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
				"ssh/sshd_config.d/nested/10-auth.conf": []byte("PubkeyAcceptedAlgorithms ssh-mldsa87-p384\n"),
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
				"ssh/sshd_config.d/01-first.conf":  []byte("PubkeyAcceptedAlgorithms ssh-mldsa87-p384\n"),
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

func TestSSHIncludeFailsClosed(t *testing.T) {
	t.Parallel()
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
			name:     "double_quoted_include_external_host_file",
			mainBody: "\"Include\" /etc/host/file.conf\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			tree:     NewMapSSHTree(map[string][]byte{}),
		},
		{
			name:     "double_quoted_match_hides_global_directive",
			mainBody: "KexAlgorithms mlkem768x25519-sha256\n\"Match\" User root\n  PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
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

func TestSSHIncludeInlineHashQuotesDropInRootModifiersAndTreeCache(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	baseAuth := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n")
	baseKEX := []byte("KexAlgorithms curve25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")

	t.Run("include_inline_hash_and_quotes_fail_closed", func(t *testing.T) {
		pqcDropIn := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
		badMains := []struct {
			name string
			body string
		}{
			{
				name: "include_inline_hash_before_host_path",
				body: "Include # /etc/crypto-policies/back-ends/opensshserver.config\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			},
			{
				name: "include_equals_empty",
				body: "Include =\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
			},
			{
				name: "include_quoted_followed_by_hash_and_path",
				body: "Include \"sshd_config.d/10-pqc.conf\"# /etc/foo\n",
			},
			{
				name: "include_single_quoted",
				body: "Include 'sshd_config.d/10-pqc.conf'\n",
			},
		}

		for _, tc := range badMains {
			t.Run(tc.name, func(t *testing.T) {
				tree := NewMapSSHTree(map[string][]byte{
					"ssh/sshd_config":               []byte(tc.body),
					"ssh/sshd_config.d/10-pqc.conf": pqcDropIn,
				})
				if _, resErr := ResolveSSHConfig("ssh/sshd_config", []byte(tc.body), tree); resErr == nil {
					t.Fatalf("expected ResolveSSHConfig to reject %s", tc.name)
				}
				var assets []model.Asset
				fp, _ := ScanFileBytes("ssh/sshd_config", []byte(tc.body), hybrid, &assets)
				if !fp.SSH.HasInclude {
					t.Fatalf("expected HasInclude=true for %s so unresolved include cannot pass", tc.name)
				}
				if msg := VerifyFileRemediationWithTree("ssh/sshd_config", baseAuth, []byte(tc.body), []model.RuleID{policy.RuleSSHAuth}, hybrid, tree); msg == "" {
					t.Fatalf("expected VerifyFileRemediationWithTree to reject %s", tc.name)
				}
			})
		}
	})

	t.Run("dropin_entry_computes_parent_ssh_root", func(t *testing.T) {
		entry := []byte("KexAlgorithms mlkem768x25519-sha256\nInclude sshd_config.d/nested/*.conf\n")
		tree := NewMapSSHTree(map[string][]byte{
			"etc/ssh/sshd_config.d/00-entry.conf":       entry,
			"etc/ssh/sshd_config.d/nested/10-auth.conf": []byte("PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n"),
		})
		resolved, resErr := ResolveSSHConfig("etc/ssh/sshd_config.d/00-entry.conf", entry, tree)
		if resErr != nil {
			t.Fatalf("expected drop-in relative Include to resolve against etc/ssh, got: %v", resErr)
		}
		var assets []model.Asset
		eff := ScanResolvedSSHConfig(resolved, hybrid, &assets)
		if !eff.SSH.HasMLKEMKEX || !eff.SSH.HasCompliantPubkey || eff.SSH.HasWeakAuth {
			t.Fatalf("unexpected effective posture from drop-in root: %+v", eff.SSH)
		}
		if msg := VerifyFileRemediationWithTree("etc/ssh/sshd_config.d/00-entry.conf", baseAuth, entry, []model.RuleID{policy.RuleSSHAuth}, hybrid, tree); msg != "" {
			t.Fatalf("expected drop-in entry verification to pass, got: %s", msg)
		}
	})

	t.Run("kex_exclusion_and_modifier_prefixes_rejected", func(t *testing.T) {
		for _, val := range []string{
			"-mlkem768x25519-sha256",
			"+mlkem768x25519-sha256",
			"^mlkem768x25519-sha256",
		} {
			body := []byte("KexAlgorithms " + val + "\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
			var assets []model.Asset
			fp, _ := ScanFileBytes("ssh/sshd_config", body, hybrid, &assets)
			if fp.SSH.HasMLKEMKEX || !fp.SSH.HasClassicalOnlyKEX {
				t.Fatalf("KexAlgorithms %s must not grant HasMLKEMKEX and must flag HasClassicalOnlyKEX, got %+v", val, fp.SSH)
			}
			if msg := VerifyFileRemediation("ssh/sshd_config", baseKEX, body, []model.RuleID{policy.RuleSSHKEX}, hybrid); msg == "" {
				t.Fatalf("expected VerifyFileRemediation to reject KexAlgorithms %s", val)
			}
		}
	})

	t.Run("isSSHConfigPath_root_relative_and_not_proxy", func(t *testing.T) {
		for _, p := range []string{
			"ssh/sshd_config.d/10-pqc.conf",
			"etc/ssh/sshd_config.d/10-pqc.conf",
			"sshd_config.d/10-pqc.conf",
			"ssh_config.d/10-client.conf",
		} {
			if !isSSHConfigPath(p) {
				t.Fatalf("expected isSSHConfigPath(%q) = true", p)
			}
			if isProxyConfigPath(p) {
				t.Fatalf("expected isProxyConfigPath(%q) = false for SSH drop-in", p)
			}
		}
	})

	t.Run("root_ssh_tree_skips_node_modules_and_caches", func(t *testing.T) {
		repoDir := t.TempDir()
		mustWrite := func(rel, content string) {
			t.Helper()
			p := filepath.Join(repoDir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		mustWrite("ssh/sshd_config", "Include sshd_config.d/*.conf\n")
		mustWrite("ssh/sshd_config.d/10-pqc.conf", "KexAlgorithms mlkem768x25519-sha256\n")
		mustWrite("node_modules/pkg/sshd_config.d/bad.conf", "KexAlgorithms curve25519-sha256\n")
		mustWrite("vendor/pkg/bad.conf", "KexAlgorithms curve25519-sha256\n")

		tree := NewRootSSHTree(repoDir)
		paths1, err := tree.ListPaths()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range paths1 {
			if filepath.ToSlash(p) == "node_modules/pkg/sshd_config.d/bad.conf" || filepath.ToSlash(p) == "vendor/pkg/bad.conf" {
				t.Fatalf("expected RootSSHTree.ListPaths to skip node_modules/vendor, got %v", paths1)
			}
		}
		// Add a new file after the first walk; cached ListPaths must return the cached list.
		mustWrite("ssh/sshd_config.d/20-later.conf", "KexAlgorithms mlkem768x25519-sha256\n")
		paths2, err := tree.ListPaths()
		if err != nil {
			t.Fatal(err)
		}
		if len(paths2) != len(paths1) {
			t.Fatalf("expected cached ListPaths length %d, got %d (%v)", len(paths1), len(paths2), paths2)
		}
	})
}

func TestSSHMatchBlockAuthDoesNotSatisfyGlobalPosture(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	sshBase := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n")
	matchOnly := []byte("KexAlgorithms mlkem768x25519-sha256\nMatch User nobody\n    PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
	if msg := VerifyFileRemediation("ssh/sshd_config", sshBase, matchOnly, []model.RuleID{policy.RuleSSHAuth}, hybrid); msg == "" {
		t.Fatal("expected SSH PubkeyAcceptedAlgorithms moved inside Match block to be rejected")
	}

	hostKeyBase := []byte("KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-rsa\n")
	hostKeyMatchOnly := []byte("KexAlgorithms mlkem768x25519-sha256\nMatch Address 10.0.0.1\n    HostKeyAlgorithms ecdsa-sha2-nistp384\n")
	if msg := VerifyFileRemediation("ssh/sshd_config", hostKeyBase, hostKeyMatchOnly, []model.RuleID{policy.RuleSSHAuth}, hybrid); msg == "" {
		t.Fatal("expected SSH HostKeyAlgorithms moved inside Match block to be rejected")
	}

	weakInsideMatch := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\nMatch User legacy\n    PubkeyAcceptedAlgorithms ssh-rsa\n")
	var assets []model.Asset
	fp, _ := ScanFileBytes("ssh/sshd_config", weakInsideMatch, hybrid, &assets)
	if !fp.SSH.HasWeakAuth {
		t.Fatalf("expected weak PubkeyAcceptedAlgorithms inside Match block to still be flagged, got posture=%+v", fp.SSH)
	}

	globalFix := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
	if msg := VerifyFileRemediation("ssh/sshd_config", sshBase, globalFix, []model.RuleID{policy.RuleSSHAuth}, hybrid); msg != "" {
		t.Fatalf("expected global PubkeyAcceptedAlgorithms fix to be accepted, got: %s", msg)
	}
}

func TestSSHAuthModifiersEqualsAndFirstWins(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	pubkeyBase := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n")
	for _, tc := range []struct {
		name string
		head string
	}{
		{
			name: "pubkey_plus_prefix_rejected",
			head: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms +ecdsa-sha2-nistp384\n",
		},
		{
			name: "pubkey_caret_prefix_rejected",
			head: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ^ecdsa-sha2-nistp384\n",
		},
		{
			name: "pubkey_minus_prefix_rejected",
			head: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms -ssh-rsa\n",
		},
		{
			name: "pubkey_equals_first_value_wins_rejected",
			head: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms=ssh-rsa\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if msg := VerifyFileRemediation("ssh/sshd_config", pubkeyBase, []byte(tc.head), []model.RuleID{policy.RuleSSHAuth}, hybrid); msg == "" {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}

	hostKeyBase := []byte("KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-rsa\n")
	for _, tc := range []struct {
		name string
		head string
	}{
		{
			name: "hostkey_plus_prefix_rejected",
			head: "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms +ecdsa-sha2-nistp384\n",
		},
		{
			name: "hostkey_caret_prefix_rejected",
			head: "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ^ecdsa-sha2-nistp384\n",
		},
		{
			name: "hostkey_equals_first_value_wins_rejected",
			head: "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms=ssh-rsa\nHostKeyAlgorithms ecdsa-sha2-nistp384\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if msg := VerifyFileRemediation("ssh/sshd_config", hostKeyBase, []byte(tc.head), []model.RuleID{policy.RuleSSHAuth}, hybrid); msg == "" {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}
}

func TestSSHCRSeparatorControlCharAndInclude(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	base := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n")
	for _, pol := range []policy.Policy{hybrid, cnsa} {
		t.Run("cr_separated_ssh_rsa_first_wins_"+string(pol.Profile), func(t *testing.T) {
			head := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms\rssh-rsa\nPubkeyAcceptedAlgorithms ssh-mldsa87-p384\n")
			if msg := VerifyFileRemediation("ssh/sshd_config", base, head, []model.RuleID{policy.RuleSSHAuth}, pol); msg == "" {
				t.Fatalf("expected CR-separated ssh-rsa to be rejected under %s", pol.Profile)
			}
			var assets []model.Asset
			fp, _ := ScanFileBytes("ssh/sshd_config", head, pol, &assets)
			if !fp.SSH.HasWeakAuth || fp.SSH.HasCompliantPubkey {
				t.Fatalf("expected HasWeakAuth=true and HasCompliantPubkey=false under %s, got %+v", pol.Profile, fp.SSH)
			}
		})
	}

	t.Run("hostkey_cr_separator_detected", func(t *testing.T) {
		src := []byte("KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms\rssh-rsa\nPubkeyAcceptedAlgorithms\rssh-rsa\n")
		var assets []model.Asset
		fp, _ := ScanFileBytes("ssh/sshd_config", src, hybrid, &assets)
		if len(fp.Findings) != 2 {
			t.Fatalf("expected 2 findings for CR-separated HostKeyAlgorithms and PubkeyAcceptedAlgorithms, got %+v", fp.Findings)
		}
	})

	t.Run("embedded_cr_with_compliant_value_rejected", func(t *testing.T) {
		head := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms\rsshsig,ssh-mldsa87-p384\n")
		if msg := VerifyFileRemediation("ssh/sshd_config", base, head, []model.RuleID{policy.RuleSSHAuth}, hybrid); msg == "" {
			t.Fatal("expected embedded CR control character to be rejected")
		}
	})

	t.Run("ssh_include_host_file_rejected", func(t *testing.T) {
		head := []byte("Include /etc/crypto-policies/back-ends/opensshserver.config\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-mldsa87-p384\n")
		if msg := VerifyFileRemediation("ssh/sshd_config", base, head, []model.RuleID{policy.RuleSSHAuth}, hybrid); msg == "" {
			t.Fatal("expected SSH Include of host file to be rejected")
		}
	})

	t.Run("standard_crlf_legitimate_config_accepted", func(t *testing.T) {
		head := []byte("KexAlgorithms mlkem768x25519-sha256\r\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\r\n")
		if msg := VerifyFileRemediation("ssh/sshd_config", base, head, []model.RuleID{policy.RuleSSHAuth}, hybrid); msg != "" {
			t.Fatalf("expected standard CRLF sshd_config to pass, got: %s", msg)
		}
	})
}

func TestSSHMidKeywordQuotesStrdelimSemantics(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	splitCases := []struct {
		line       string
		wantKW     string
		wantRest   string
		wantQuoted bool
		wantOK     bool
	}{
		{line: `M"atch" User root`, wantKW: "Match", wantRest: " User root", wantQuoted: true, wantOK: true},
		{line: `M"atch" all`, wantKW: "Match", wantRest: " all", wantQuoted: true, wantOK: true},
		{line: `M"atch"User root`, wantKW: "Match", wantRest: "User root", wantQuoted: true, wantOK: true},
		{line: `I"nclude" /etc/shadow`, wantKW: "Include", wantRest: " /etc/shadow", wantQuoted: true, wantOK: true},
		{line: `I"nclude"/etc/shadow`, wantKW: "Include", wantRest: "/etc/shadow", wantQuoted: true, wantOK: true},
		{line: `""Match User root`, wantKW: "Match", wantRest: " User root", wantQuoted: false, wantOK: true},
		{line: `""Include /etc/shadow`, wantKW: "Include", wantRest: " /etc/shadow", wantQuoted: false, wantOK: true},
		{line: `Zzz"atch"`, wantKW: "Zzzatch", wantRest: "", wantQuoted: true, wantOK: true},
		{line: `Zzz"atch" User root`, wantKW: "Zzzatch", wantRest: " User root", wantQuoted: true, wantOK: true},
		{line: `M"atch`, wantKW: "", wantRest: "", wantQuoted: true, wantOK: false},
	}
	for _, tc := range splitCases {
		kw, rest, quoted, ok := SplitSSHKeyword(tc.line)
		if kw != tc.wantKW || rest != tc.wantRest || quoted != tc.wantQuoted || ok != tc.wantOK {
			t.Errorf("SplitSSHKeyword(%q) = (%q, %q, %t, %t), want (%q, %q, %t, %t)",
				tc.line, kw, rest, quoted, ok, tc.wantKW, tc.wantRest, tc.wantQuoted, tc.wantOK)
		}
	}

	if !isSSHIncludeLine(`I"nclude" /etc/shadow`, false) {
		t.Fatalf("expected isSSHIncludeLine to detect mid-keyword quoted Include with space")
	}
	if !isSSHIncludeLine(`I"nclude"/etc/shadow`, false) {
		t.Fatalf("expected isSSHIncludeLine to detect mid-keyword quoted Include without space")
	}
	if isSSHIncludeLine(`Zzz"atch" /etc/shadow`, false) {
		t.Fatalf("expected Zzz\"atch\" not to match Include")
	}

	base := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n")
	rules := []model.RuleID{policy.RuleSSHAuth}

	failClosedCases := []struct {
		name string
		body string
	}{
		{
			name: "mid_quoted_match_user_root_blocks_global_satisfaction",
			body: "KexAlgorithms mlkem768x25519-sha256\nM\"atch\" User root\n  PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		},
		{
			name: "mid_quoted_match_all_blocks_global_satisfaction",
			body: "KexAlgorithms mlkem768x25519-sha256\nM\"atch\" all\n  PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		},
		{
			name: "mid_quoted_include_with_space_external_path",
			body: "I\"nclude\" /etc/shadow\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		},
		{
			name: "mid_quoted_include_adjacent_external_path",
			body: "I\"nclude\"/etc/shadow\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		},
	}
	for _, tc := range failClosedCases {
		t.Run(tc.name, func(t *testing.T) {
			tree := NewMapSSHTree(map[string][]byte{
				"ssh/sshd_config": []byte(tc.body),
			})
			if msg := VerifyFileRemediationWithTree("ssh/sshd_config", base, []byte(tc.body), rules, hybrid, tree); msg == "" {
				t.Fatalf("expected %s to fail closed, but it verified", tc.name)
			}
		})
	}

	t.Run("non_match_non_include_mid_quoted_keyword_not_misclassified", func(t *testing.T) {
		body := []byte("Zzz\"atch\" foo\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
		var assets []model.Asset
		fp, _ := ScanFileBytes("ssh/sshd_config", body, hybrid, &assets)
		if fp.SSH.HasInclude {
			t.Fatalf("expected Zzz\"atch\" not to set HasInclude, got %+v", fp.SSH)
		}
		if !fp.SSH.HasCompliantPubkey {
			t.Fatalf("expected Zzz\"atch\" not to open a Match block, got %+v", fp.SSH)
		}
	})
}

func TestSSHLeadingEqualsStrdelimSemantics(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	splitCases := []struct {
		line       string
		wantKW     string
		wantRest   string
		wantQuoted bool
		wantOK     bool
	}{
		{line: "=Match User alice", wantKW: "Match", wantRest: " User alice", wantQuoted: false, wantOK: true},
		{line: " = Match User alice", wantKW: "Match", wantRest: " User alice", wantQuoted: false, wantOK: true},
		{line: "=Include /etc/hostname", wantKW: "Include", wantRest: " /etc/hostname", wantQuoted: false, wantOK: true},
		{line: " = Include /etc/hostname", wantKW: "Include", wantRest: " /etc/hostname", wantQuoted: false, wantOK: true},
		{line: "=Include=/etc/hostname", wantKW: "Include", wantRest: "=/etc/hostname", wantQuoted: false, wantOK: true},
		{line: "=PermitRootLogin yes", wantKW: "PermitRootLogin", wantRest: " yes", wantQuoted: false, wantOK: true},
		{line: `="Match" User alice`, wantKW: "Match", wantRest: " User alice", wantQuoted: true, wantOK: true},
		{line: `=M"atch" User alice`, wantKW: "Match", wantRest: " User alice", wantQuoted: true, wantOK: true},
		// OpenSSH servconf.c retries an empty first token at most once; two empty
		// leading tokens are ignored by sshd and must not spoof directives.
		{line: "==Match User alice", wantKW: "", wantRest: "", wantQuoted: false, wantOK: false},
		{line: `"" =Match User alice`, wantKW: "", wantRest: "", wantQuoted: false, wantOK: false},
		{line: `=""Match User alice`, wantKW: "", wantRest: "", wantQuoted: false, wantOK: false},
		{line: `"" ""Match User alice`, wantKW: "", wantRest: "", wantQuoted: false, wantOK: false},
		{line: "=#comment", wantKW: "", wantRest: "", wantQuoted: false, wantOK: false},
		{line: "=", wantKW: "", wantRest: "", wantQuoted: false, wantOK: false},
	}
	for _, tc := range splitCases {
		kw, rest, quoted, ok := SplitSSHKeyword(tc.line)
		if kw != tc.wantKW || rest != tc.wantRest || quoted != tc.wantQuoted || ok != tc.wantOK {
			t.Errorf("SplitSSHKeyword(%q) = (%q, %q, %t, %t), want (%q, %q, %t, %t)",
				tc.line, kw, rest, quoted, ok, tc.wantKW, tc.wantRest, tc.wantQuoted, tc.wantOK)
		}
	}

	if kw, val, ok := parseSSHDirective("=PermitRootLogin yes", false); !ok || kw != "permitrootlogin" || val != "yes" {
		t.Fatalf("parseSSHDirective(=PermitRootLogin yes) = (%q, %q, %t), want (permitrootlogin, yes, true)", kw, val, ok)
	}
	if pats, patErr := parseSSHIncludePatterns("=Include /etc/hostname", false); patErr != nil || len(pats) != 1 || pats[0] != "/etc/hostname" {
		t.Fatalf("parseSSHIncludePatterns(=Include /etc/hostname) = (%v, %v), want ([/etc/hostname], nil)", pats, patErr)
	}

	base := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n")
	rules := []model.RuleID{policy.RuleSSHAuth}

	failClosedCases := []struct {
		name string
		body string
	}{
		{
			name: "leading_equals_match_user_alice_blocks_global_satisfaction",
			body: "KexAlgorithms mlkem768x25519-sha256\n=Match User alice\n  PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		},
		{
			name: "spaced_leading_equals_match_user_alice_blocks_global_satisfaction",
			body: "KexAlgorithms mlkem768x25519-sha256\n = Match User alice\n  PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		},
		{
			name: "leading_equals_include_external_host_file",
			body: "=Include /etc/hostname\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		},
		{
			name: "double_leading_equals_cannot_spoof_compliant_pubkey",
			body: "KexAlgorithms mlkem768x25519-sha256\n==PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		},
	}
	for _, tc := range failClosedCases {
		t.Run(tc.name, func(t *testing.T) {
			tree := NewMapSSHTree(map[string][]byte{
				"ssh/sshd_config": []byte(tc.body),
			})
			if msg := VerifyFileRemediationWithTree("ssh/sshd_config", base, []byte(tc.body), rules, hybrid, tree); msg == "" {
				t.Fatalf("expected %s to fail closed, but it verified", tc.name)
			}
		})
	}
}

func TestSSHClientIndentedEmptyQuoteSemantics(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	splitCases := []struct {
		line       string
		isClient   bool
		wantKW     string
		wantRest   string
		wantQuoted bool
		wantOK     bool
	}{
		// Client ssh_config (readconf.c): leading whitespace uses up the single retry.
		{line: ` ""KexAlgorithms mlkem768x25519-sha256`, isClient: true, wantOK: false},
		{line: "\t\"\"KexAlgorithms mlkem768x25519-sha256", isClient: true, wantOK: false},
		{line: ` "" KexAlgorithms mlkem768x25519-sha256`, isClient: true, wantOK: false},
		{line: ` ""Include /etc/ssh/ssh_config.d/a.conf`, isClient: true, wantOK: false},
		{line: ` =""KexAlgorithms mlkem768x25519-sha256`, isClient: true, wantOK: false},
		{line: ` ==KexAlgorithms mlkem768x25519-sha256`, isClient: true, wantOK: false},
		// Client ssh_config: unindented ""Keyword and indented =Keyword execute.
		{line: `""KexAlgorithms mlkem768x25519-sha256`, isClient: true, wantKW: "KexAlgorithms", wantRest: " mlkem768x25519-sha256", wantOK: true},
		{line: ` =KexAlgorithms mlkem768x25519-sha256`, isClient: true, wantKW: "KexAlgorithms", wantRest: " mlkem768x25519-sha256", wantOK: true},
		{line: ` = KexAlgorithms mlkem768x25519-sha256`, isClient: true, wantKW: "KexAlgorithms", wantRest: " mlkem768x25519-sha256", wantOK: true},
		{line: ` ="KexAlgorithms" mlkem768x25519-sha256`, isClient: true, wantKW: "KexAlgorithms", wantRest: " mlkem768x25519-sha256", wantQuoted: true, wantOK: true},
		{line: ` KexAlgorithms mlkem768x25519-sha256`, isClient: true, wantKW: "KexAlgorithms", wantRest: " mlkem768x25519-sha256", wantOK: true},
		// Server sshd_config (servconf.c): trims leading whitespace first, so indented ""Keyword executes.
		{line: ` ""KexAlgorithms mlkem768x25519-sha256`, isClient: false, wantKW: "KexAlgorithms", wantRest: " mlkem768x25519-sha256", wantOK: true},
		{line: "\t\"\"KexAlgorithms mlkem768x25519-sha256", isClient: false, wantKW: "KexAlgorithms", wantRest: " mlkem768x25519-sha256", wantOK: true},
	}
	for _, tc := range splitCases {
		kw, rest, quoted, ok := splitSSHKeyword(tc.line, tc.isClient)
		if kw != tc.wantKW || rest != tc.wantRest || quoted != tc.wantQuoted || ok != tc.wantOK {
			t.Errorf("splitSSHKeyword(%q, isClient=%t) = (%q, %q, %t, %t), want (%q, %q, %t, %t)",
				tc.line, tc.isClient, kw, rest, quoted, ok, tc.wantKW, tc.wantRest, tc.wantQuoted, tc.wantOK)
		}
	}

	// Client ssh_config ignores indented `""KexAlgorithms`, so the following classical
	// KexAlgorithms line MUST become the effective global value and trigger a finding.
	for _, indent := range []string{" ", "\t"} {
		body := []byte(indent + "\"\"KexAlgorithms mlkem768x25519-sha256\nKexAlgorithms diffie-hellman-group14-sha1\n")
		var assets []model.Asset
		fp, _ := ScanFileBytes("ssh/ssh_config", body, hybrid, &assets)
		if fp.SSH.HasMLKEMKEX {
			t.Fatalf("indent %q: client ssh_config must ignore indented \"\"KexAlgorithms, got HasMLKEMKEX=true (%+v)", indent, fp.SSH)
		}
		if !fp.SSH.HasClassicalOnlyKEX {
			t.Fatalf("indent %q: client ssh_config must flag subsequent classical KexAlgorithms, got %+v", indent, fp.SSH)
		}
		foundKEX := false
		for _, f := range fp.Findings {
			if f.RuleID == policy.RuleSSHKEX {
				foundKEX = true
				break
			}
		}
		if !foundKEX {
			t.Fatalf("indent %q: expected LATIS-SSH-001 finding for classical KexAlgorithms, got %+v", indent, fp.Findings)
		}
		base := []byte("KexAlgorithms diffie-hellman-group14-sha1\n")
		if msg := VerifyFileRemediation("ssh/ssh_config", base, body, []model.RuleID{policy.RuleSSHKEX}, hybrid); msg == "" {
			t.Fatalf("indent %q: expected VerifyFileRemediation on ssh/ssh_config to fail closed", indent)
		}
	}

	// Server sshd_config continues to honor indented `""KexAlgorithms` matching sshd -G.
	srvBody := []byte(" \"\"KexAlgorithms mlkem768x25519-sha256\nKexAlgorithms diffie-hellman-group14-sha1\n")
	var srvAssets []model.Asset
	srvFP, _ := ScanFileBytes("ssh/sshd_config", srvBody, hybrid, &srvAssets)
	if !srvFP.SSH.HasMLKEMKEX || srvFP.SSH.HasClassicalOnlyKEX {
		t.Fatalf("server sshd_config should treat indented \"\"KexAlgorithms as winning global value, got %+v", srvFP.SSH)
	}
}
