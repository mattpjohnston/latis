package scanner_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestScanRepoThroughSymlinkRoot(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}

	parent := t.TempDir()
	realRepo := filepath.Join(parent, "real-repo")
	if err = os.MkdirAll(realRepo, 0o750); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(realRepo, "nginx.conf"), []byte("server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve X25519;\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Internal symlink escaping the repo must still be skipped even when scanning through a symlinked root.
	outsideFile := filepath.Join(parent, "outside.conf")
	if err = os.WriteFile(outsideFile, []byte("server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.0;\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(outsideFile, filepath.Join(realRepo, "escape.conf")); err != nil {
		t.Fatal(err)
	}

	linkRepo := filepath.Join(parent, "current-link")
	if err = os.Symlink(realRepo, linkRepo); err != nil {
		t.Fatal(err)
	}

	res, err := scanner.ScanRepoWithOptions(t.Context(), linkRepo, pol, scanner.ScanOptions{SaveAuditState: true})
	if err != nil {
		t.Fatalf("ScanRepo through symlink root failed: %v", err)
	}
	if res.FilesScanned != 1 {
		t.Fatalf("expected 1 file scanned through symlink root, got %d (findings=%+v)", res.FilesScanned, res.ActiveFindings)
	}
	if len(res.ActiveFindings) < 2 {
		t.Fatalf("expected TLS version + KEX findings through symlink root, got %+v", res.ActiveFindings)
	}
	for _, f := range res.ActiveFindings {
		if f.File == "escape.conf" {
			t.Fatalf("internal symlink escape.conf must not be scanned: %+v", f)
		}
	}

	// Broken symlink root and symlink to a regular file must fail closed.
	brokenLink := filepath.Join(parent, "broken-link")
	if err = os.Symlink(filepath.Join(parent, "does-not-exist"), brokenLink); err != nil {
		t.Fatal(err)
	}
	if _, err = scanner.ScanRepo(t.Context(), brokenLink, pol); err == nil {
		t.Fatal("expected error for broken symlink root")
	}

	fileLink := filepath.Join(parent, "file-link")
	if err = os.Symlink(outsideFile, fileLink); err != nil {
		t.Fatal(err)
	}
	if _, err = scanner.ScanRepo(t.Context(), fileLink, pol); err == nil {
		t.Fatal("expected error for symlink pointing to regular file")
	}
}

func TestScanGoGODEBUGMLKEMDisableVariants(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)

	positiveCases := []struct {
		name string
		file string
		body string
	}{
		{
			name: "os_setenv_simple",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"tlsmlkem=0\")\n}\n",
		},
		{
			name: "os_setenv_multi_setting",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"x509sha1=1,tlsmlkem=0\")\n}\n",
		},
		{
			name: "os_setenv_raw_string_and_concat",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc init() {\n\t_ = os.Setenv(`GODEBUG`, \"x509sha1=1,\"+\"tlsmlkem=0\")\n}\n",
		},
		{
			name: "os_setenv_last_wins_disabled",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"tlsmlkem=1,tlsmlkem=0\")\n}\n",
		},
		{
			name: "os_setenv_empty_then_disabled",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"tlsmlkem=,tlsmlkem=0\")\n}\n",
		},
		{
			name: "os_setenv_spaced_second_key_keeps_disable",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"tlsmlkem=0, tlsmlkem=1\")\n}\n",
		},
		{
			name: "os_setenv_bisect_unconditional_y_disables",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"tlsmlkem=0#y\")\n}\n",
		},
		{
			name: "os_setenv_bisect_unconditional_bang_n_disables",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"tlsmlkem=0#!n\")\n}\n",
		},
		{
			name: "os_setenv_bisect_invalid_pattern_disables_unconditionally",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"tlsmlkem=0#invalid\")\n}\n",
		},
		{
			name: "os_setenv_bisect_stack_dependent_conservatively_flagged",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"tlsmlkem=0#01\")\n}\n",
		},
		{
			name: "cmd_env_slice_last_entry_disabled",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = []string{\"GODEBUG=tlsmlkem=1\", \"GODEBUG=tlsmlkem=0\"}\n\treturn c\n}\n",
		},
		{
			name: "cmd_env_slice_unrelated_note_env_cannot_clear_disable",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = []string{\"GODEBUG=tlsmlkem=0\", \"NOTE=GODEBUG=tlsmlkem=1\"}\n\treturn c\n}\n",
		},
		{
			name: "cmd_env_append_unrelated_note_env_cannot_clear_disable",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = append(c.Env, \"GODEBUG=tlsmlkem=0\", \"NOTE=GODEBUG=tlsmlkem=1\")\n\treturn c\n}\n",
		},
		{
			name: "cmd_env_slice_keyed_index_order_last_disables",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = []string{1: \"GODEBUG=tlsmlkem=0\", 0: \"GODEBUG=tlsmlkem=1\"}\n\treturn c\n}\n",
		},
		{
			name: "cmd_env_slice_keyed_mixed_unkeyed_index_order_last_disables",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = []string{2: \"GODEBUG=tlsmlkem=0\", 0: \"GODEBUG=tlsmlkem=1\", \"GODEBUG=x509sha1=1\"}\n\treturn c\n}\n",
		},
		{
			name: "cmd_env_slice_const_key_with_spaced_intermediate_key_disables",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nconst last = 1\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = []string{last: \"GODEBUG=gctrace=1, http2debug=1,tlsmlkem=0\", 0: \"GODEBUG=tlsmlkem=1\"}\n\treturn c\n}\n",
		},
		{
			name: "cmd_env_slice_unresolved_external_key_with_spaced_value_fails_closed",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nfunc run(ext struct{ Last int }) *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = []string{ext.Last: \"GODEBUG=gctrace=1, http2debug=1,tlsmlkem=0\", 0: \"GODEBUG=tlsmlkem=1\"}\n\treturn c\n}\n",
		},
		{
			name: "cmd_env_slice_spaced_second_key_keeps_disable",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = []string{\"GODEBUG=tlsmlkem=0, tlsmlkem=1\"}\n\treturn c\n}\n",
		},
		{
			name: "argv_slice_shell_command_disables_mlkem",
			file: "main.go",
			body: "package main\n\nvar argv = []string{\"sh\", \"-c\", \"GODEBUG=tlsmlkem=0 ./app\"}\n",
		},
		{
			name: "go_debug_directive",
			file: "main.go",
			body: "//go:debug tlsmlkem=0\npackage main\n\nfunc main() {}\n",
		},
		{
			name: "go_debug_directive_multi",
			file: "main.go",
			body: "//go:debug x509sha1=1,tlsmlkem=0\npackage main\n\nfunc main() {}\n",
		},
		{
			name: "go_debug_directive_legacy_default",
			file: "main.go",
			body: "//go:debug default=go1.23\npackage main\n\nfunc main() {}\n",
		},
		{
			name: "cmd_env_literal",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = append(c.Env, \"GODEBUG=tlsmlkem=0\")\n\treturn c\n}\n",
		},
		{
			name: "go_mod_single_line",
			file: "go.mod",
			body: "module example.invalid/app\n\ngo 1.24\n\ngodebug tlsmlkem=0\n",
		},
		{
			name: "go_mod_block",
			file: "go.mod",
			body: "module example.invalid/app\n\ngo 1.24\n\ngodebug (\n\tx509sha1=1\n\ttlsmlkem=0\n)\n",
		},
		{
			name: "go_mod_default_go123",
			file: "go.mod",
			body: "module example.invalid/app\n\ngo 1.24\n\ngodebug default=go1.23\n",
		},
		{
			name: "dockerfile_env_equals",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV GODEBUG=tlsmlkem=0\n",
		},
		{
			name: "dockerfile_env_quoted_multi",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV FOO=1 GODEBUG=\"x509sha1=1,tlsmlkem=0\"\n",
		},
		{
			name: "dockerfile_env_legacy_space",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV GODEBUG tlsmlkem=0\n",
		},
		{
			name: "dockerfile_env_multiline_continuation",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV FOO=1 \\\n    GODEBUG=tlsmlkem=0\n",
		},
		{
			name: "dockerfile_env_appended_preserves_disable",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV GODEBUG=tlsmlkem=0\nENV GODEBUG=\"${GODEBUG},x509sha1=1\"\n",
		},
		{
			name: "dockerfile_env_spaced_second_key_keeps_disable",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV GODEBUG=\"tlsmlkem=0, tlsmlkem=1\"\n",
		},
		{
			name: "dockerfile_env_bisect_unconditional_y_disables",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV GODEBUG=\"tlsmlkem=0#y\"\n",
		},
		{
			name: "dockerfile_env_bisect_invalid_pattern_disables",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV GODEBUG=\"tlsmlkem=0#invalid\"\n",
		},
		{
			name: "dockerfile_env_bisect_stack_dependent_conservatively_flagged",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV GODEBUG=\"tlsmlkem=0#x1\"\n",
		},
		{
			name: "dockerfile_env_quoted_backslash_continuation_disables",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV GODEBUG=\"x509sha1=1,\\\ntlsmlkem=0\"\n",
		},
		{
			name: "dockerfile_env_quoted_continuation_with_comment_disables",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV GODEBUG=\"x509sha1=1,\\\n# comment inside continuation\ntlsmlkem=0\"\n",
		},
		{
			name: "dockerfile_env_continuation_preserves_space_before_backslash",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV GODEBUG=\"tlsmlkem=0, \\\ntlsmlkem=1\"\n",
		},
		{
			name: "dockerfile_env_backtick_escape_continuation_disables",
			file: "Dockerfile",
			body: "# escape=`\nFROM golang:1.24\nENV GODEBUG=\"x509sha1=1,`\ntlsmlkem=0\"\n",
		},
	}

	for _, tc := range positiveCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := scanner.EvaluateFiles("repo", map[string][]byte{tc.file: []byte(tc.body)}, pol, nil, now)
			var matched []model.Finding
			for _, f := range res.ActiveFindings {
				if f.RuleID == policy.RuleTLSKEX && f.Severity == model.SeverityError {
					matched = append(matched, f)
				}
			}
			if len(matched) != 1 {
				t.Fatalf("%s: expected 1 %s error finding, got %d (findings=%+v)", tc.name, policy.RuleTLSKEX, len(matched), res.ActiveFindings)
			}
			if strings.Contains(tc.name, "stack_dependent") && !strings.Contains(matched[0].Message, "conditionally") {
				t.Fatalf("%s: expected stack-dependent bisect finding to avoid claiming unconditional disablement, got %q", tc.name, matched[0].Message)
			}
		})
	}

	negativeCases := []struct {
		name string
		file string
		body string
	}{
		{
			name: "regular_comment_in_go",
			file: "main.go",
			body: "package main\n\n// GODEBUG=tlsmlkem=0 disables ML-KEM\nfunc main() {}\n",
		},
		{
			name: "os_setenv_tlsmlkem_enabled",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"tlsmlkem=1\")\n}\n",
		},
		{
			name: "os_setenv_overridden_enabled",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"tlsmlkem=0,tlsmlkem=1\")\n}\n",
		},
		{
			name: "os_setenv_overridden_empty_final_value",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"tlsmlkem=0,tlsmlkem=\")\n}\n",
		},
		{
			name: "os_setenv_bisect_never_n_is_clean",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"tlsmlkem=0#n\")\n}\n",
		},
		{
			name: "os_setenv_bisect_never_bang_y_is_clean",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"tlsmlkem=0#!y\")\n}\n",
		},
		{
			name: "os_setenv_bisect_never_qn_is_clean",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"tlsmlkem=0#qn\")\n}\n",
		},
		{
			name: "os_setenv_bisect_never_n_overrides_earlier_disable",
			file: "main.go",
			body: "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"tlsmlkem=0,tlsmlkem=0#n\")\n}\n",
		},
		{
			name: "cmd_env_overridden_enabled",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = append(c.Env, \"GODEBUG=tlsmlkem=0,tlsmlkem=1\")\n\treturn c\n}\n",
		},
		{
			name: "cmd_env_concat_overridden_enabled",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = append(c.Env, \"GODEBUG=tlsmlkem=0\"+\",tlsmlkem=1\")\n\treturn c\n}\n",
		},
		{
			name: "cmd_env_concat_overridden_empty_final",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = append(c.Env, \"GODEBUG=tlsmlkem=0\"+\",tlsmlkem=\")\n\treturn c\n}\n",
		},
		{
			name: "cmd_env_slice_repeated_entries_last_wins",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = []string{\"GODEBUG=tlsmlkem=0\", \"GODEBUG=tlsmlkem=1\"}\n\treturn c\n}\n",
		},
		{
			name: "cmd_env_append_repeated_entries_last_wins",
			file: "main.go",
			body: "package main\n\nimport (\n\t\"os\"\n\t\"os/exec\"\n)\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = append(os.Environ(), \"GODEBUG=tlsmlkem=0\", \"GODEBUG=tlsmlkem=1\")\n\treturn c\n}\n",
		},
		{
			name: "cmd_env_slice_overwritten_without_tlsmlkem",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = []string{\"GODEBUG=tlsmlkem=0\", \"GODEBUG=x509sha1=1\"}\n\treturn c\n}\n",
		},
		{
			name: "cmd_env_slice_unrelated_note_env_not_flagged",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = []string{\"NOTE=GODEBUG=tlsmlkem=0\"}\n\treturn c\n}\n",
		},
		{
			name: "standalone_unrelated_note_env_not_flagged",
			file: "main.go",
			body: "package main\n\nconst note = \"NOTE=GODEBUG=tlsmlkem=0\"\n",
		},
		{
			name: "cmd_env_slice_keyed_index_order_last_enables",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = []string{1: \"GODEBUG=tlsmlkem=1\", 0: \"GODEBUG=tlsmlkem=0\"}\n\treturn c\n}\n",
		},
		{
			name: "cmd_env_slice_const_key_index_order_last_enables",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nconst first = 0\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = []string{1: \"GODEBUG=tlsmlkem=1\", first: \"GODEBUG=tlsmlkem=0\"}\n\treturn c\n}\n",
		},
		{
			name: "cmd_env_slice_trailing_space_value_matches_go_runtime",
			file: "main.go",
			body: "package main\n\nimport \"os/exec\"\n\nfunc run() *exec.Cmd {\n\tc := exec.Command(\"app\")\n\tc.Env = []string{\"GODEBUG=tlsmlkem=0 \"}\n\treturn c\n}\n",
		},
		{
			name: "go_debug_directive_empty_final_override",
			file: "main.go",
			body: "//go:debug tlsmlkem=0,tlsmlkem=\npackage main\n\nfunc main() {}\n",
		},
		{
			name: "go_mod_empty_final_override",
			file: "go.mod",
			body: "module example.invalid/app\n\ngo 1.24\n\ngodebug (\n\ttlsmlkem=0\n\ttlsmlkem=\n)\n",
		},
		{
			name: "go_debug_directive_enabled",
			file: "main.go",
			body: "//go:debug tlsmlkem=1\npackage main\n\nfunc main() {}\n",
		},
		{
			name: "go_debug_directive_overridden_enabled",
			file: "main.go",
			body: "//go:debug tlsmlkem=0,tlsmlkem=1\npackage main\n\nfunc main() {}\n",
		},
		{
			name: "go_debug_directive_explicit_overrides_legacy_default",
			file: "main.go",
			body: "//go:debug default=go1.23\n//go:debug tlsmlkem=1\npackage main\n\nfunc main() {}\n",
		},
		{
			name: "go_mod_enabled_and_modern_default",
			file: "go.mod",
			body: "module example.invalid/app\n\ngo 1.24\n\ngodebug (\n\ttlsmlkem=1\n\tdefault=go1.24\n)\n",
		},
		{
			name: "go_mod_explicit_overrides_legacy_default_after",
			file: "go.mod",
			body: "module example.invalid/app\n\ngo 1.24\n\ngodebug (\n\tdefault=go1.23\n\ttlsmlkem=1\n)\n",
		},
		{
			name: "go_mod_explicit_overrides_legacy_default_before",
			file: "go.mod",
			body: "module example.invalid/app\n\ngo 1.24\n\ngodebug tlsmlkem=1\ngodebug default=go1.23\n",
		},
		{
			name: "go_mod_later_explicit_overrides_earlier",
			file: "go.mod",
			body: "module example.invalid/app\n\ngo 1.24\n\ngodebug tlsmlkem=0\ngodebug tlsmlkem=1\n",
		},
		{
			name: "dockerfile_enabled_and_commented",
			file: "Dockerfile",
			body: "FROM golang:1.24\n# ENV GODEBUG=tlsmlkem=0\nENV GODEBUG=tlsmlkem=1\n",
		},
		{
			name: "dockerfile_later_env_reenables",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV GODEBUG=tlsmlkem=0\nENV GODEBUG=tlsmlkem=1\n",
		},
		{
			name: "dockerfile_same_env_last_wins",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV GODEBUG=\"tlsmlkem=0,tlsmlkem=1\"\n",
		},
		{
			name: "dockerfile_later_env_overwrites_without_reference",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV GODEBUG=tlsmlkem=0\nENV GODEBUG=x509sha1=1\n",
		},
		{
			name: "dockerfile_env_bisect_never_n_is_clean",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV GODEBUG=\"tlsmlkem=0#n\"\n",
		},
		{
			name: "dockerfile_env_bisect_never_bang_y_is_clean",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV GODEBUG=\"tlsmlkem=0#!y\"\n",
		},
		{
			name: "dockerfile_env_quoted_continuation_override_enables",
			file: "Dockerfile",
			body: "FROM golang:1.24\nENV GODEBUG=\"tlsmlkem=0,\\\ntlsmlkem=1\"\n",
		},
	}

	for _, tc := range negativeCases {
		t.Run("negative_"+tc.name, func(t *testing.T) {
			t.Parallel()
			res := scanner.EvaluateFiles("repo", map[string][]byte{tc.file: []byte(tc.body)}, pol, nil, now)
			for _, f := range res.ActiveFindings {
				if f.RuleID == policy.RuleTLSKEX {
					t.Fatalf("%s: unexpected %s finding: %+v", tc.name, policy.RuleTLSKEX, f)
				}
			}
		})
	}
}

func TestScanGoTLSMaxVersionCap(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)

	legacyCases := []struct {
		name string
		body string
	}{
		{
			name: "struct_literal_tls12",
			body: "package srv\nimport \"crypto/tls\"\nvar c = &tls.Config{MaxVersion: tls.VersionTLS12}\n",
		},
		{
			name: "struct_literal_tls11",
			body: "package srv\nimport \"crypto/tls\"\nvar c = &tls.Config{MaxVersion: tls.VersionTLS11}\n",
		},
		{
			name: "struct_literal_tls10",
			body: "package srv\nimport \"crypto/tls\"\nvar c = &tls.Config{MaxVersion: tls.VersionTLS10}\n",
		},
		{
			name: "struct_literal_ssl30",
			body: "package srv\nimport \"crypto/tls\"\nvar c = &tls.Config{MaxVersion: tls.VersionSSL30}\n",
		},
		{
			name: "struct_literal_numeric_0x0303",
			body: "package srv\nimport \"crypto/tls\"\nvar c = &tls.Config{MaxVersion: 0x0303}\n",
		},
		{
			name: "struct_literal_uint16_cast",
			body: "package srv\nimport \"crypto/tls\"\nvar c = &tls.Config{MaxVersion: uint16(tls.VersionTLS12)}\n",
		},
		{
			name: "assignment_tls12",
			body: "package srv\nimport \"crypto/tls\"\nfunc f(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }\n",
		},
		{
			name: "assignment_numeric_0x0303_on_tls_config",
			body: "package srv\nimport \"crypto/tls\"\nfunc f(c *tls.Config) { c.MaxVersion = 0x0303 }\n",
		},
		{
			name: "assignment_numeric_0x0303_on_http_server_tlsconfig",
			body: "package srv\nimport (\n\t\"crypto/tls\"\n\t\"net/http\"\n)\nfunc f(s *http.Server) { s.TLSConfig = &tls.Config{}; s.TLSConfig.MaxVersion = 0x0303 }\n",
		},
		{
			name: "slice_elided_tls_config_numeric_0x0303",
			body: "package srv\nimport \"crypto/tls\"\nvar cfgs = []*tls.Config{{MaxVersion: 0x0303}}\n",
		},
		{
			name: "aliased_import_struct_literal_tls12",
			body: "package srv\nimport ctls \"crypto/tls\"\nvar c = &ctls.Config{MaxVersion: ctls.VersionTLS12}\n",
		},
		{
			name: "aliased_import_struct_literal_numeric_0x0303",
			body: "package srv\nimport ctls \"crypto/tls\"\nvar c = &ctls.Config{MaxVersion: 0x0303}\n",
		},
		{
			name: "aliased_import_assignment_numeric_0x0303",
			body: "package srv\nimport ctls \"crypto/tls\"\nfunc f(c *ctls.Config) { c.MaxVersion = 0x0303 }\n",
		},
		{
			name: "dot_import_struct_literal_tls12",
			body: "package srv\nimport . \"crypto/tls\"\nvar c = &Config{MaxVersion: VersionTLS12}\n",
		},
	}

	for _, tc := range legacyCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes("srv.go", []byte(tc.body), pol, &assets)
			if !fp.TLS.HasLegacyTLS {
				t.Fatalf("%s: expected HasLegacyTLS=true", tc.name)
			}
			found := 0
			for _, f := range fp.Findings {
				if f.RuleID == policy.RuleTLSVersion && f.Severity == model.SeverityError {
					found++
				}
			}
			if found != 1 {
				t.Fatalf("%s: expected 1 %s error finding, got %d (%+v)", tc.name, policy.RuleTLSVersion, found, fp.Findings)
			}
		})
	}

	t.Run("min_and_max_tls12_produce_distinct_fingerprints", func(t *testing.T) {
		t.Parallel()
		body := "package srv\nimport \"crypto/tls\"\nvar c = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}\n"
		res := scanner.EvaluateFiles("repo", map[string][]byte{"srv.go": []byte(body)}, pol, nil, now)
		if len(res.ActiveFindings) != 2 {
			t.Fatalf("expected 2 findings (MinVersion and MaxVersion), got %+v", res.ActiveFindings)
		}
		if res.ActiveFindings[0].Fingerprint == res.ActiveFindings[1].Fingerprint {
			t.Fatalf("expected distinct fingerprints for MinVersion and MaxVersion, got %s", res.ActiveFindings[0].Fingerprint)
		}
	})

	t.Run("max_version_tls13_is_clean_and_not_tls13_floor", func(t *testing.T) {
		t.Parallel()
		for _, body := range []string{
			"package srv\nimport \"crypto/tls\"\nvar c = &tls.Config{MaxVersion: tls.VersionTLS13}\n",
			"package srv\nimport \"crypto/tls\"\nvar c = &tls.Config{MaxVersion: 0x0304}\n",
		} {
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes("srv.go", []byte(body), pol, &assets)
			if fp.TLS.HasLegacyTLS || fp.TLS.HasTLS13 {
				t.Fatalf("MaxVersion=TLS1.3 alone must have HasLegacyTLS=false, HasTLS13=false; got %+v", fp.TLS)
			}
			for _, f := range fp.Findings {
				if f.RuleID == policy.RuleTLSVersion {
					t.Fatalf("unexpected %s finding for MaxVersion=TLS1.3: %+v", policy.RuleTLSVersion, f)
				}
			}
		}
	})

	t.Run("unrelated_structs_with_numeric_max_version_are_clean", func(t *testing.T) {
		t.Parallel()
		body := `package srv

import "crypto/tls"

type ProtocolRange struct {
	MaxVersion uint16
	MaxVer     uint16
}

func useTLSAndRange() (*tls.Config, ProtocolRange) {
	r := ProtocolRange{MaxVersion: 0x0303, MaxVer: 0x0303}
	r.MaxVersion = 0x0303
	r.MaxVer = 0x0302
	return &tls.Config{MinVersion: tls.VersionTLS13}, r
}
`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("srv.go", []byte(body), pol, &assets)
		if fp.TLS.HasLegacyTLS {
			t.Fatalf("unrelated ProtocolRange must not set HasLegacyTLS=true: %+v", fp.TLS)
		}
		for _, f := range fp.Findings {
			if f.RuleID == policy.RuleTLSVersion {
				t.Fatalf("unexpected %s finding on unrelated struct: %+v", policy.RuleTLSVersion, f)
			}
		}
	})

	t.Run("same_name_across_functions_and_inner_block_shadowing_do_not_leak", func(t *testing.T) {
		t.Parallel()
		cleanCrossFunc := `package srv

import "crypto/tls"

type ProtocolRange struct{ MaxVersion uint16 }

func configureTLS(cfg *tls.Config) {
	cfg.MinVersion = tls.VersionTLS13
}

func configureProtocol(cfg *ProtocolRange) {
	cfg.MaxVersion = 0x0303
}

func shadowInsideBlock(cfg *tls.Config, flag bool) {
	cfg.MinVersion = tls.VersionTLS13
	if flag {
		cfg := &ProtocolRange{}
		cfg.MaxVersion = 0x0303
	}
	if cfg := (&ProtocolRange{}); cfg != nil {
		cfg.MaxVersion = 0x0302
	}
}
`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("srv.go", []byte(cleanCrossFunc), pol, &assets)
		if fp.TLS.HasLegacyTLS {
			t.Fatalf("same-name/shadowed ProtocolRange must not leak TLS binding: %+v", fp.TLS)
		}
		for _, f := range fp.Findings {
			if f.RuleID == policy.RuleTLSVersion {
				t.Fatalf("unexpected %s finding across function/block scope boundary: %+v", policy.RuleTLSVersion, f)
			}
		}

		// After the shadowing block ends, the outer *tls.Config binding must still be detected.
		outerStillDetected := `package srv

import "crypto/tls"

type ProtocolRange struct{ MaxVersion uint16 }

func outerAfterShadow(cfg *tls.Config, flag bool) {
	if flag {
		cfg := &ProtocolRange{}
		cfg.MaxVersion = 0x0303
	}
	cfg.MaxVersion = 0x0303
}
`
		var assets2 []model.Asset
		fp2, _ := scanner.ScanFileBytes("srv.go", []byte(outerStillDetected), pol, &assets2)
		if !fp2.TLS.HasLegacyTLS || len(fp2.Findings) != 1 || fp2.Findings[0].Line != 12 {
			t.Fatalf("expected exactly 1 outer MaxVersion finding at line 12 after shadow block, got HasLegacyTLS=%t findings=%+v", fp2.TLS.HasLegacyTLS, fp2.Findings)
		}
		if !strings.Contains(fp2.Findings[0].Remediation, "MinVersion: tls.VersionTLS13") {
			t.Fatalf("expected numeric MaxVersion remediation to mention explicit MinVersion: tls.VersionTLS13, got %q", fp2.Findings[0].Remediation)
		}
	})

	t.Run("select_comm_clause_receive_binding_does_not_leak_to_other_clauses", func(t *testing.T) {
		t.Parallel()
		body := `package srv

import "crypto/tls"

type ProtocolRange struct{ MaxVersion uint16 }

func configure(cfg *tls.Config, ch <-chan *ProtocolRange) {
	select {
	case cfg := <-ch:
		cfg.MaxVersion = 0x0303
	default:
		cfg.MaxVersion = 0x0303
	}
}
`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("srv.go", []byte(body), pol, &assets)
		if !fp.TLS.HasLegacyTLS || len(fp.Findings) != 1 || fp.Findings[0].Line != 12 {
			t.Fatalf("expected exactly 1 finding on default clause line 12 (not masked by receive case), got HasLegacyTLS=%t findings=%+v", fp.TLS.HasLegacyTLS, fp.Findings)
		}
	})

	t.Run("local_type_config_shadows_dot_imported_crypto_tls", func(t *testing.T) {
		t.Parallel()
		body := `package srv

import . "crypto/tls"

func localShadowedConfig() {
	type Config struct {
		MaxVersion uint16
	}
	c := &Config{MaxVersion: 0x0303}
	c.MaxVersion = 0x0303
	cfgs := []Config{{MaxVersion: 0x0303}}
	_ = cfgs
}

func realDotImportedConfig() *Config {
	return &Config{MaxVersion: 0x0303}
}
`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("srv.go", []byte(body), pol, &assets)
		if !fp.TLS.HasLegacyTLS || len(fp.Findings) != 1 || fp.Findings[0].Line != 16 {
			t.Fatalf("expected exactly 1 finding on real dot-imported Config line 16 (not locally shadowed Config), got HasLegacyTLS=%t findings=%+v", fp.TLS.HasLegacyTLS, fp.Findings)
		}
	})

	t.Run("multi_result_function_tracks_tls_config_by_result_position", func(t *testing.T) {
		t.Parallel()
		cleanOtherResult := `package srv

import "crypto/tls"

type ProtocolRange struct{ MaxVersion uint16 }

func makePair() (*tls.Config, ProtocolRange) {
	return &tls.Config{MinVersion: tls.VersionTLS13}, ProtocolRange{}
}

func makePairRev() (ProtocolRange, *tls.Config) {
	return ProtocolRange{}, &tls.Config{MinVersion: tls.VersionTLS13}
}

func useClean() {
	cfg, pr := makePair()
	pr.MaxVersion = 0x0303
	cfg.MinVersion = tls.VersionTLS13

	pr2, cfg2 := makePairRev()
	pr2.MaxVersion = 0x0303
	cfg2.MinVersion = tls.VersionTLS13

	var cfg3, pr3 = makePair()
	pr3.MaxVersion = 0x0303
	cfg3.MinVersion = tls.VersionTLS13
}
`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("srv.go", []byte(cleanOtherResult), pol, &assets)
		if fp.TLS.HasLegacyTLS {
			t.Fatalf("non-TLS result in multi-result return must not be flagged: %+v", fp.Findings)
		}
		for _, f := range fp.Findings {
			if f.RuleID == policy.RuleTLSVersion {
				t.Fatalf("unexpected %s finding on non-TLS sibling result: %+v", policy.RuleTLSVersion, f)
			}
		}

		flaggedTLSResult := `package srv

import "crypto/tls"

type ProtocolRange struct{ MaxVersion uint16 }

func makePairRev() (ProtocolRange, *tls.Config) {
	return ProtocolRange{}, &tls.Config{}
}

func useFlagged() {
	pr, cfg := makePairRev()
	pr.MaxVersion = 0x0303
	cfg.MaxVersion = 0x0303
}
`
		var assets2 []model.Asset
		fp2, _ := scanner.ScanFileBytes("srv.go", []byte(flaggedTLSResult), pol, &assets2)
		if !fp2.TLS.HasLegacyTLS || len(fp2.Findings) != 1 || fp2.Findings[0].Line != 14 {
			t.Fatalf("expected exactly 1 finding on cfg.MaxVersion line 14, got HasLegacyTLS=%t findings=%+v", fp2.TLS.HasLegacyTLS, fp2.Findings)
		}
	})

	t.Run("parameter_named_tls_does_not_shadow_import_in_same_signature", func(t *testing.T) {
		t.Parallel()
		body := `package srv

import "crypto/tls"

type Server struct{}

func configure(tls bool, cfg *tls.Config) {
	_ = tls
	cfg.MaxVersion = 0x0303
}

func (tls *Server) serve(cfg *tls.Config) (out *tls.Config) {
	_ = tls
	cfg.MaxVersion = 0x0302
	return out
}

func closureCheck() {
	fn := func(tls bool, cfg *tls.Config) {
		_ = tls
		cfg.MaxVersion = 0x0301
	}
	_ = fn
}
`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("srv.go", []byte(body), pol, &assets)
		if !fp.TLS.HasLegacyTLS || len(fp.Findings) != 3 {
			t.Fatalf("expected 3 findings across FuncDecl param, receiver, and FuncLit param shadowing, got HasLegacyTLS=%t findings=%+v", fp.TLS.HasLegacyTLS, fp.Findings)
		}
		gotLines := []int{fp.Findings[0].Line, fp.Findings[1].Line, fp.Findings[2].Line}
		wantLines := []int{9, 14, 21}
		for i := range wantLines {
			if gotLines[i] != wantLines[i] {
				t.Fatalf("expected finding lines %v, got %v (findings=%+v)", wantLines, gotLines, fp.Findings)
			}
		}
	})
}

func TestScanRepoUpgradeInvalidatesLegacyPQCAndAllAuditScopes(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"srv.go":     "package srv\n\nimport \"crypto/tls\"\n\nvar Cfg = &tls.Config{MaxVersion: tls.VersionTLS12}\n",
		"main.go":    "package main\n\nimport \"os\"\n\nfunc main() { _ = os.Setenv(\"GODEBUG\", \"tlsmlkem=0\") }\n",
		"go.mod":     "module example.invalid/upgrade\n\ngo 1.24\n\ngodebug tlsmlkem=0\n",
		"Dockerfile": "FROM golang:1.24\nENV GODEBUG=tlsmlkem=0\n",
		"clean.go":   "package srv\n\nfunc Clean() int { return 1 }\n",
	}

	upgradeCases := []struct {
		name        string
		legacyScope string
		pack        model.PackID
	}{
		{name: "bare_pqc_profile", legacyScope: "nsa-hybrid-2026", pack: model.PackPQC},
		{name: "explicit_pqc_v1", legacyScope: "nsa-hybrid-2026+pqc", pack: model.PackPQC},
		{name: "all_v4", legacyScope: "nsa-hybrid-2026+all-v4", pack: model.PackAll},
	}

	for _, tc := range upgradeCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := t.TempDir()
			for rel, body := range files {
				if err := os.WriteFile(filepath.Join(repo, rel), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			legacy := policy.NewAuditStateLedger()
			legacy.Policy = tc.legacyScope
			for rel, body := range files {
				if err := legacy.RecordFile(policy.AuditedFileRecord{
					File:          rel,
					ContentSHA256: policy.ContentSHA256([]byte(body)),
					Policy:        tc.legacyScope,
					Clean:         true,
					AuditedAt:     "2026-01-01T00:00:00Z",
				}); err != nil {
					t.Fatalf("RecordFile(%s, %s): %v", rel, tc.legacyScope, err)
				}
			}
			if err := legacy.Save(repo); err != nil {
				t.Fatalf("save legacy audit-state ledger: %v", err)
			}

			pol, err := policy.Default("")
			if err != nil {
				t.Fatal(err)
			}
			pol.Pack = tc.pack

			fresh, err := scanner.ScanRepoWithOptions(t.Context(), repo, pol, scanner.ScanOptions{})
			if err != nil {
				t.Fatalf("fresh scan (%s): %v", tc.pack, err)
			}
			upgraded, err := scanner.ScanRepoWithOptions(t.Context(), repo, pol, scanner.ScanOptions{UseAuditState: true})
			if err != nil {
				t.Fatalf("upgraded scan (%s): %v", tc.pack, err)
			}
			if upgraded.AuditSkipped != 0 {
				t.Fatalf("%s: expected 0 skipped files when upgrading from %q, got %d", tc.name, tc.legacyScope, upgraded.AuditSkipped)
			}
			if len(upgraded.ActiveFindings) != len(fresh.ActiveFindings) || len(upgraded.ActiveFindings) < 4 {
				t.Fatalf("%s: upgraded findings (%d) != fresh findings (%d); upgraded=%+v", tc.name, len(upgraded.ActiveFindings), len(fresh.ActiveFindings), upgraded.ActiveFindings)
			}

			// Saving under the new scope enables skipping genuinely clean files and replaces the stale legacy scope entry.
			if _, err = scanner.ScanRepoWithOptions(t.Context(), repo, pol, scanner.ScanOptions{SaveAuditState: true}); err != nil {
				t.Fatalf("save upgraded audit state: %v", err)
			}
			resReuse, err := scanner.ScanRepoWithOptions(t.Context(), repo, pol, scanner.ScanOptions{UseAuditState: true})
			if err != nil {
				t.Fatalf("reuse upgraded audit state: %v", err)
			}
			if resReuse.AuditSkipped != 1 {
				t.Fatalf("%s: expected clean.go (1 file) skipped after saving upgraded scope, got %d", tc.name, resReuse.AuditSkipped)
			}
			reloaded, err := policy.LoadAuditState(repo)
			if err != nil {
				t.Fatalf("LoadAuditState: %v", err)
			}
			if _, stillLegacy := reloaded.Files["clean.go"].Scopes[tc.legacyScope]; stillLegacy {
				t.Fatalf("%s: expected legacy scope %q to be replaced by %q, got scopes=%+v", tc.name, tc.legacyScope, pol.AuditScopeKey(), reloaded.Files["clean.go"].Scopes)
			}
		})
	}
}
