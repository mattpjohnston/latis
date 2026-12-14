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
		if strings.Contains(body, "__LATIS_REPO__") || strings.Contains(body, "__LATIS_VERSION__") {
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
