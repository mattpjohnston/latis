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
		wantFiles   []string
		wantFlags   string
		forbidFlags string
	}{
		{
			pack:        "",
			wantFiles:   []string{".github/workflows/latis-pqc-gate.yml", ".gitlab/latis-pqc-gate.yml"},
			wantFlags:   "--fail-on-compat",
			forbidFlags: "--pack",
		},
		{
			pack:        "pqc",
			wantFiles:   []string{".github/workflows/latis-pqc-gate.yml", ".gitlab/latis-pqc-gate.yml"},
			wantFlags:   "--fail-on-compat",
			forbidFlags: "--pack",
		},
		{
			pack:        "hardening",
			wantFiles:   []string{".github/workflows/latis-hardening-gate.yml", ".gitlab/latis-hardening-gate.yml"},
			wantFlags:   "--pack hardening",
			forbidFlags: "--fail-on-compat",
		},
		{
			pack:      "all",
			wantFiles: []string{".github/workflows/latis-pqc-gate.yml", ".gitlab/latis-pqc-gate.yml"},
			wantFlags: "--pack all --fail-on-compat",
		},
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

			for _, rel := range tc.wantFiles {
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

func TestInitHardeningPreservesExistingPQCGate(t *testing.T) {
	dir := t.TempDir()

	// 1. Install PQC gates first.
	pqcGHFiles, err := adapters.InitForPack(dir, "github-actions", "pqc")
	if err != nil {
		t.Fatalf("InitForPack(github-actions, pqc): %v", err)
	}
	pqcGLFiles, err := adapters.InitForPack(dir, "gitlab", "pqc")
	if err != nil {
		t.Fatalf("InitForPack(gitlab, pqc): %v", err)
	}
	if len(pqcGHFiles) != 1 || pqcGHFiles[0] != ".github/workflows/latis-pqc-gate.yml" {
		t.Fatalf("unexpected PQC github-actions files: %v", pqcGHFiles)
	}
	if len(pqcGLFiles) != 1 || pqcGLFiles[0] != ".gitlab/latis-pqc-gate.yml" {
		t.Fatalf("unexpected PQC gitlab files: %v", pqcGLFiles)
	}

	pqcGHBefore, err := os.ReadFile(filepath.Join(dir, ".github", "workflows", "latis-pqc-gate.yml"))
	if err != nil {
		t.Fatalf("read PQC github workflow: %v", err)
	}
	pqcGLBefore, err := os.ReadFile(filepath.Join(dir, ".gitlab", "latis-pqc-gate.yml"))
	if err != nil {
		t.Fatalf("read PQC gitlab workflow: %v", err)
	}

	// 2. Install hardening gates next — MUST write separate files and NEVER overwrite PQC gates.
	hardGHFiles, err := adapters.InitForPack(dir, "github-actions", "hardening")
	if err != nil {
		t.Fatalf("InitForPack(github-actions, hardening): %v", err)
	}
	hardGLFiles, err := adapters.InitForPack(dir, "gitlab", "hardening")
	if err != nil {
		t.Fatalf("InitForPack(gitlab, hardening): %v", err)
	}
	if len(hardGHFiles) != 1 || hardGHFiles[0] != ".github/workflows/latis-hardening-gate.yml" {
		t.Fatalf("unexpected hardening github-actions files: %v", hardGHFiles)
	}
	if len(hardGLFiles) != 1 || hardGLFiles[0] != ".gitlab/latis-hardening-gate.yml" {
		t.Fatalf("unexpected hardening gitlab files: %v", hardGLFiles)
	}

	// 3. Assert PQC workflows survived byte-for-byte intact.
	pqcGHAfter, err := os.ReadFile(filepath.Join(dir, ".github", "workflows", "latis-pqc-gate.yml"))
	if err != nil {
		t.Fatalf("read PQC github workflow after hardening init: %v", err)
	}
	if string(pqcGHAfter) != string(pqcGHBefore) {
		t.Fatalf("hardening init modified existing latis-pqc-gate.yml")
	}
	pqcGLAfter, err := os.ReadFile(filepath.Join(dir, ".gitlab", "latis-pqc-gate.yml"))
	if err != nil {
		t.Fatalf("read PQC gitlab workflow after hardening init: %v", err)
	}
	if string(pqcGLAfter) != string(pqcGLBefore) {
		t.Fatalf("hardening init modified existing .gitlab/latis-pqc-gate.yml")
	}

	// 4. Assert hardening workflows have distinct titles, job names, comment markers, and --pack hardening.
	hardGH, err := os.ReadFile(filepath.Join(dir, ".github", "workflows", "latis-hardening-gate.yml"))
	if err != nil {
		t.Fatalf("read hardening github workflow: %v", err)
	}
	hardGHText := string(hardGH)
	for _, want := range []string{
		"name: Latis Hardening PR Gate",
		"latis-hardening-gate:",
		"<!-- latis-hardening-gate -->",
		"--pack hardening",
	} {
		if !strings.Contains(hardGHText, want) {
			t.Fatalf("latis-hardening-gate.yml missing %q:\n%s", want, hardGHText)
		}
	}
	if strings.Contains(hardGHText, "--fail-on-compat") {
		t.Fatalf("latis-hardening-gate.yml unexpectedly contains --fail-on-compat:\n%s", hardGHText)
	}

	hardGL, err := os.ReadFile(filepath.Join(dir, ".gitlab", "latis-hardening-gate.yml"))
	if err != nil {
		t.Fatalf("read hardening gitlab workflow: %v", err)
	}
	hardGLText := string(hardGL)
	for _, want := range []string{"latis-hardening-gate:", "--pack hardening"} {
		if !strings.Contains(hardGLText, want) {
			t.Fatalf(".gitlab/latis-hardening-gate.yml missing %q:\n%s", want, hardGLText)
		}
	}
}

func TestDefaultReleaseVersionSupportsPackFlags(t *testing.T) {
	if adapters.DefaultReleaseVersion == "0.1.0-rc.1" || adapters.DefaultReleaseVersion == "0.2.0-rc.1" {
		t.Fatalf("DefaultReleaseVersion=%q predates --pack support", adapters.DefaultReleaseVersion)
	}
	if !strings.HasPrefix(adapters.DefaultReleaseVersion, "0.3.") {
		t.Fatalf("DefaultReleaseVersion=%q must target >= 0.3.x release supporting --pack", adapters.DefaultReleaseVersion)
	}

	for _, tc := range []struct {
		pack string
		rel  string
	}{
		{pack: "hardening", rel: ".github/workflows/latis-hardening-gate.yml"},
		{pack: "all", rel: ".github/workflows/latis-pqc-gate.yml"},
	} {
		dir := t.TempDir()
		if _, err := adapters.InitForPack(dir, "github-actions", tc.pack); err != nil {
			t.Fatalf("InitForPack(%s): %v", tc.pack, err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(tc.rel)))
		if err != nil {
			t.Fatalf("read %s: %v", tc.rel, err)
		}
		body := string(raw)
		if !strings.Contains(body, "--pack "+tc.pack) {
			t.Fatalf("%s missing --pack %s", tc.rel, tc.pack)
		}
		if !strings.Contains(body, "LATIS_VERSION: "+adapters.DefaultReleaseVersion) {
			t.Fatalf("%s missing pinned LATIS_VERSION %s:\n%s", tc.rel, adapters.DefaultReleaseVersion, body)
		}
		if strings.Contains(body, "0.1.0-rc.1") || strings.Contains(body, "0.2.0-rc.1") {
			t.Fatalf("%s pins a release predating --pack:\n%s", tc.rel, body)
		}
	}
}
