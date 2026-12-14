package adapters_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/adapters"
)

func TestInitAllTargetsAndTemplateSubstitution(t *testing.T) {
	dir := t.TempDir()
	written, err := adapters.Init(dir, "all")
	if err != nil {
		t.Fatalf("Init(all) failed: %v", err)
	}
	if len(written) != 22 {
		t.Fatalf("expected 22 deduplicated adapter files, got %d: %v", len(written), written)
	}

	seen := map[string]bool{}
	for _, rel := range written {
		if seen[rel] {
			t.Fatalf("duplicate path emitted: %s", rel)
		}
		seen[rel] = true
		data, readErr := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if readErr != nil {
			t.Fatalf("missing generated file %s: %v", rel, readErr)
		}
		body := string(data)
		if strings.Contains(body, "__LATIS_") {
			t.Fatalf("unexpanded placeholder found in %s", rel)
		}
	}

	if !seen[".agents/skills/hardening-remediate/SKILL.md"] {
		t.Fatalf("expected .agents/skills/hardening-remediate/SKILL.md in generated files, got %v", written)
	}

	if _, err := adapters.Init(dir, "nonexistent"); err == nil {
		t.Fatal("expected error for unknown adapter target")
	}
}

func TestInitForPackWorkflowDiffFlags(t *testing.T) {
	cases := []struct {
		pack        string
		wantFlags   string
		forbidFlags string
	}{
		{pack: "", wantFlags: "--fail-on-compat", forbidFlags: "--pack"},
		{pack: "pqc", wantFlags: "--fail-on-compat", forbidFlags: "--pack"},
		{pack: "hardening", wantFlags: "--pack hardening", forbidFlags: "--fail-on-compat"},
		{pack: "all", wantFlags: "--pack all --fail-on-compat"},
	}

	for _, tc := range cases {
		t.Run("pack_"+tc.pack, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := adapters.InitForPack(dir, "github-actions", tc.pack); err != nil {
				t.Fatalf("InitForPack(github-actions, %q): %v", tc.pack, err)
			}
			if _, err := adapters.InitForPack(dir, "gitlab", tc.pack); err != nil {
				t.Fatalf("InitForPack(gitlab, %q): %v", tc.pack, err)
			}

			for _, rel := range []string{
				".github/workflows/latis-pqc-gate.yml",
				".gitlab/latis-pqc-gate.yml",
			} {
				raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
				if err != nil {
					t.Fatalf("read %s: %v", rel, err)
				}
				body := string(raw)
				if strings.Contains(body, "__LATIS_") {
					t.Fatalf("unexpanded placeholder in %s:\n%s", rel, body)
				}
				if !strings.Contains(body, tc.wantFlags) {
					t.Fatalf("%s missing expected diff flags %q:\n%s", rel, tc.wantFlags, body)
				}
				if tc.forbidFlags != "" && strings.Contains(body, tc.forbidFlags) {
					t.Fatalf("%s unexpectedly contained %q:\n%s", rel, tc.forbidFlags, body)
				}
			}
		})
	}

	if _, err := adapters.InitForPack(t.TempDir(), "github-actions", "bogus"); err == nil {
		t.Fatal("expected InitForPack to reject unknown pack")
	}
}
