package adapters_test

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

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

type parsedSemver struct {
	major, minor, patch int
	prerelease          string
}

func parseSemverForTest(t *testing.T, raw string) parsedSemver {
	t.Helper()
	v := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	core, pre, _ := strings.Cut(v, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		t.Fatalf("invalid semver %q: want major.minor.patch[-prerelease]", raw)
	}
	maj, err1 := strconv.Atoi(parts[0])
	minV, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || minV < 0 || pat < 0 {
		t.Fatalf("invalid semver numeric components in %q", raw)
	}
	return parsedSemver{major: maj, minor: minV, patch: pat, prerelease: pre}
}

func compareSemverForTest(a, b parsedSemver) int {
	for _, pair := range [][2]int{{a.major, b.major}, {a.minor, b.minor}, {a.patch, b.patch}} {
		if pair[0] != pair[1] {
			if pair[0] < pair[1] {
				return -1
			}
			return 1
		}
	}
	if a.prerelease == b.prerelease {
		return 0
	}
	if a.prerelease == "" {
		return 1
	}
	if b.prerelease == "" {
		return -1
	}
	aParts := strings.Split(a.prerelease, ".")
	bParts := strings.Split(b.prerelease, ".")
	for i := 0; i < len(aParts) && i < len(bParts); i++ {
		if aParts[i] == bParts[i] {
			continue
		}
		ai, aErr := strconv.Atoi(aParts[i])
		bi, bErr := strconv.Atoi(bParts[i])
		switch {
		case aErr == nil && bErr == nil:
			if ai < bi {
				return -1
			}
			return 1
		case aErr == nil:
			return -1
		case bErr == nil:
			return 1
		case aParts[i] < bParts[i]:
			return -1
		default:
			return 1
		}
	}
	if len(aParts) < len(bParts) {
		return -1
	}
	return 1
}

func TestDefaultReleaseVersionSupportsPackFlags(t *testing.T) {
	// DefaultReleaseVersion stays pinned to the latest published PQC GitHub release so default
	// --pack pqc and copilot-setup-steps.yml never fail on an unpublished tag.
	if adapters.DefaultReleaseVersion != "0.2.0-rc.1" {
		t.Fatalf("DefaultReleaseVersion=%q, want published release %q", adapters.DefaultReleaseVersion, "0.2.0-rc.1")
	}

	// DefaultPackReleaseVersion must satisfy semver >= 0.3.0-rc.1 for --pack hardening and --pack all gates.
	gotPackVer := parseSemverForTest(t, adapters.DefaultPackReleaseVersion)
	minPackVer := parseSemverForTest(t, "0.3.0-rc.1")
	if compareSemverForTest(gotPackVer, minPackVer) < 0 {
		t.Fatalf("DefaultPackReleaseVersion=%q must be >= 0.3.0-rc.1", adapters.DefaultPackReleaseVersion)
	}

	// Default Init (pqc) pins DefaultReleaseVersion on both PQC workflow and copilot-setup-steps.yml.
	pqcDir := t.TempDir()
	if _, err := adapters.Init(pqcDir, "all"); err != nil {
		t.Fatalf("Init(all): %v", err)
	}
	for _, rel := range []string{
		".github/workflows/latis-pqc-gate.yml",
		".gitlab/latis-pqc-gate.yml",
		".github/workflows/copilot-setup-steps.yml",
	} {
		raw, err := os.ReadFile(filepath.Join(pqcDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if !strings.Contains(string(raw), `LATIS_VERSION: "`+adapters.DefaultReleaseVersion+`"`) {
			t.Fatalf("%s missing quoted published DefaultReleaseVersion %s:\n%s", rel, adapters.DefaultReleaseVersion, string(raw))
		}
	}

	// Pack workflows (--pack hardening and --pack all) pin DefaultPackReleaseVersion while
	// copilot-setup-steps.yml keeps DefaultReleaseVersion unless explicitly overridden.
	for _, tc := range []struct {
		pack string
		rel  string
	}{
		{pack: "hardening", rel: ".github/workflows/latis-hardening-gate.yml"},
		{pack: "all", rel: ".github/workflows/latis-pqc-gate.yml"},
	} {
		dir := t.TempDir()
		if _, err := adapters.InitForPack(dir, "all", tc.pack); err != nil {
			t.Fatalf("InitForPack(all, %s): %v", tc.pack, err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(tc.rel)))
		if err != nil {
			t.Fatalf("read %s: %v", tc.rel, err)
		}
		body := string(raw)
		if !strings.Contains(body, "--pack "+tc.pack) {
			t.Fatalf("%s missing --pack %s", tc.rel, tc.pack)
		}
		if !strings.Contains(body, `LATIS_VERSION: "`+adapters.DefaultPackReleaseVersion+`"`) {
			t.Fatalf("%s missing quoted DefaultPackReleaseVersion %s:\n%s", tc.rel, adapters.DefaultPackReleaseVersion, body)
		}
		copilotRaw, err := os.ReadFile(filepath.Join(dir, ".github", "workflows", "copilot-setup-steps.yml"))
		if err != nil {
			t.Fatalf("read copilot-setup-steps.yml: %v", err)
		}
		if !strings.Contains(string(copilotRaw), `LATIS_VERSION: "`+adapters.DefaultReleaseVersion+`"`) {
			t.Fatalf("copilot-setup-steps.yml should stay pinned to quoted DefaultReleaseVersion %s:\n%s", adapters.DefaultReleaseVersion, string(copilotRaw))
		}
	}

	// Explicit ReleaseVersion override applies cleanly (stripping optional leading "v") and rejects invalid chars.
	overrideDir := t.TempDir()
	if _, err := adapters.InitWithOptions(overrideDir, "github-actions", adapters.InitOptions{
		Pack:           "hardening",
		ReleaseVersion: "v0.4.0",
	}); err != nil {
		t.Fatalf("InitWithOptions(override): %v", err)
	}
	overrideWF, err := os.ReadFile(filepath.Join(overrideDir, ".github", "workflows", "latis-hardening-gate.yml"))
	if err != nil {
		t.Fatalf("read overridden workflow: %v", err)
	}
	if !strings.Contains(string(overrideWF), `LATIS_VERSION: "0.4.0"`) {
		t.Fatalf("expected overridden quoted LATIS_VERSION: \"0.4.0\":\n%s", string(overrideWF))
	}
	for _, badVer := range []string{"v", "   ", "-1.0.0", ".1.0.0", "_1.0.0", "v-1.0.0", "v.1.0.0", "..", "0.3.0; rm -rf /", "0.3.0\nfoo"} {
		if _, err := adapters.InitWithOptions(t.TempDir(), "github-actions", adapters.InitOptions{
			Pack:           "pqc",
			ReleaseVersion: badVer,
		}); err == nil {
			t.Fatalf("expected InitWithOptions to reject invalid ReleaseVersion %q", badVer)
		}
	}
}

func TestInitWorkflowSARIFCategoriesAndSafeBaseRefEnv(t *testing.T) {
	dir := t.TempDir()
	if _, err := adapters.InitForPack(dir, "github-actions", "pqc"); err != nil {
		t.Fatalf("InitForPack(pqc): %v", err)
	}
	if _, err := adapters.InitForPack(dir, "github-actions", "hardening"); err != nil {
		t.Fatalf("InitForPack(hardening): %v", err)
	}
	if _, err := adapters.InitForPack(dir, "gitlab", "hardening"); err != nil {
		t.Fatalf("InitForPack(gitlab hardening): %v", err)
	}

	pqcWFBytes, err := os.ReadFile(filepath.Join(dir, ".github", "workflows", "latis-pqc-gate.yml"))
	if err != nil {
		t.Fatalf("read pqc workflow: %v", err)
	}
	hardWFBytes, err := os.ReadFile(filepath.Join(dir, ".github", "workflows", "latis-hardening-gate.yml"))
	if err != nil {
		t.Fatalf("read hardening workflow: %v", err)
	}
	pqcWF := string(pqcWFBytes)
	hardWF := string(hardWFBytes)

	if !strings.Contains(pqcWF, "category: latis-pqc") {
		t.Fatalf("pqc workflow missing distinct SARIF category latis-pqc:\n%s", pqcWF)
	}
	if !strings.Contains(hardWF, "category: latis-hardening") {
		t.Fatalf("hardening workflow missing distinct SARIF category latis-hardening:\n%s", hardWF)
	}
	for name, wf := range map[string]string{"pqc": pqcWF, "hardening": hardWF} {
		if strings.Contains(wf, "origin/${{ github.base_ref }}") {
			t.Fatalf("%s workflow must not inline-interpolate github.base_ref into shell:\n%s", name, wf)
		}
		if !strings.Contains(wf, "BASE_REF: ${{ github.base_ref }}") || !strings.Contains(wf, `origin/${BASE_REF}..HEAD`) {
			t.Fatalf("%s workflow missing env-bound BASE_REF:\n%s", name, wf)
		}
	}

	glHardBytes, err := os.ReadFile(filepath.Join(dir, ".gitlab", "latis-hardening-gate.yml"))
	if err != nil {
		t.Fatalf("read gitlab hardening workflow: %v", err)
	}
	if !strings.Contains(string(glHardBytes), "local: '.gitlab/latis-hardening-gate.yml'") {
		t.Fatalf("gitlab hardening template missing .gitlab-ci.yml include hint:\n%s", string(glHardBytes))
	}
}

func TestInitQuotesLatisVersionAndValidatesLeadingChar(t *testing.T) {
	// Confirm YAML-coercion-prone versions (float-like "1.20", bool-like "true") stay string scalars
	// across all 5 generated CI/setup workflow templates.
	for _, ver := range []string{"1.20", "true", "0.3.0-rc.1"} {
		t.Run("quoted_yaml_version_"+ver, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := adapters.InitWithOptions(dir, "all", adapters.InitOptions{
				Pack:           "pqc",
				ReleaseVersion: ver,
			}); err != nil {
				t.Fatalf("InitWithOptions(all, pqc, %q): %v", ver, err)
			}
			if _, err := adapters.InitWithOptions(dir, "github-actions", adapters.InitOptions{
				Pack:           "hardening",
				ReleaseVersion: ver,
			}); err != nil {
				t.Fatalf("InitWithOptions(github-actions, hardening, %q): %v", ver, err)
			}
			if _, err := adapters.InitWithOptions(dir, "gitlab", adapters.InitOptions{
				Pack:           "hardening",
				ReleaseVersion: ver,
			}); err != nil {
				t.Fatalf("InitWithOptions(gitlab, hardening, %q): %v", ver, err)
			}

			wantLine := `LATIS_VERSION: "` + ver + `"`
			allFive := []struct {
				rel     string
				varPath []string
			}{
				{rel: ".github/workflows/latis-pqc-gate.yml", varPath: []string{"env", "LATIS_VERSION"}},
				{rel: ".github/workflows/latis-hardening-gate.yml", varPath: []string{"env", "LATIS_VERSION"}},
				{rel: ".github/workflows/copilot-setup-steps.yml", varPath: []string{"env", "LATIS_VERSION"}},
				{rel: ".gitlab/latis-pqc-gate.yml", varPath: []string{"latis-pqc-gate", "variables", "LATIS_VERSION"}},
				{rel: ".gitlab/latis-hardening-gate.yml", varPath: []string{"latis-hardening-gate", "variables", "LATIS_VERSION"}},
			}
			for _, wf := range allFive {
				raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(wf.rel)))
				if err != nil {
					t.Fatalf("read %s: %v", wf.rel, err)
				}
				if !strings.Contains(string(raw), wantLine) {
					t.Fatalf("%s missing quoted %s:\n%s", wf.rel, wantLine, string(raw))
				}
				var parsed map[string]any
				if err := yaml.Unmarshal(raw, &parsed); err != nil {
					t.Fatalf("yaml.Unmarshal(%s): %v", wf.rel, err)
				}
				var cur any = parsed
				for _, key := range wf.varPath {
					m, ok := cur.(map[string]any)
					if !ok {
						t.Fatalf("%s: expected mapping at %q, got %T", wf.rel, key, cur)
					}
					cur = m[key]
				}
				gotStr, ok := cur.(string)
				if !ok || gotStr != ver {
					t.Fatalf("%s: YAML parsed LATIS_VERSION as %T(%v), want string(%q)", wf.rel, cur, cur, ver)
				}
			}
		})
	}

	// NormalizeReleaseVersion must reject leading punctuation / YAML-special characters and accept alphanumeric starts.
	for _, bad := range []string{
		"-1.0.0",
		".1.0.0",
		"_1.0.0",
		"v-1.0.0",
		"v.1.0.0",
		"v_1.0.0",
		"..",
		"-",
		"!",
		"@latest",
		"*anchor",
		"&alias",
		"v",
		"   ",
	} {
		if got, err := adapters.NormalizeReleaseVersion(bad); err == nil {
			t.Fatalf("NormalizeReleaseVersion(%q) = %q, want error", bad, got)
		}
	}
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{raw: "", want: ""},
		{raw: "0.3.0-rc.1", want: "0.3.0-rc.1"},
		{raw: "v0.3.0-rc.1", want: "0.3.0-rc.1"},
		{raw: " 1.20 ", want: "1.20"},
		{raw: "A1_2.3-beta.1", want: "A1_2.3-beta.1"},
	} {
		got, err := adapters.NormalizeReleaseVersion(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeReleaseVersion(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
	}
}

func TestInitHooksAndPackAwareReviewers(t *testing.T) {
	dir := t.TempDir()

	written, err := adapters.InitWithOptions(dir, "codex", adapters.InitOptions{
		Pack:  "hardening",
		Hooks: true,
	})
	if err != nil {
		t.Fatalf("InitWithOptions(hooks): %v", err)
	}
	seen := map[string]bool{}
	for _, rel := range written {
		seen[rel] = true
	}
	for _, want := range []string{".latis/hooks/pre-commit-verify.sh", ".latis/mcp.example.json", ".mcp.json"} {
		if !seen[want] {
			t.Fatalf("expected %s in written files, got %v", want, written)
		}
	}

	hookInfo, err := os.Stat(filepath.Join(dir, ".latis", "hooks", "pre-commit-verify.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if hookInfo.Mode().Perm()&0o100 == 0 {
		t.Fatalf("expected executable pre-commit-verify.sh, got mode %v", hookInfo.Mode())
	}
	hookBody, _ := os.ReadFile(filepath.Join(dir, ".latis", "hooks", "pre-commit-verify.sh"))
	if !strings.Contains(string(hookBody), "--pack hardening") || strings.Contains(string(hookBody), "__LATIS_") {
		t.Fatalf("unexpected hook contents:\n%s", string(hookBody))
	}
	mcpBody, _ := os.ReadFile(filepath.Join(dir, ".mcp.json"))
	if !strings.Contains(string(mcpBody), `"hardening"`) || strings.Contains(string(mcpBody), "__LATIS_") {
		t.Fatalf("unexpected .mcp.json contents:\n%s", string(mcpBody))
	}

	// Pre-existing .mcp.json must NEVER be overwritten.
	customMCP := `{"mcpServers":{"custom":{"command":"echo"}}}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(customMCP), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := adapters.InitWithOptions(dir, "claude", adapters.InitOptions{Pack: "all", Hooks: true}); err != nil {
		t.Fatalf("second InitWithOptions(hooks): %v", err)
	}
	afterMCP, _ := os.ReadFile(filepath.Join(dir, ".mcp.json"))
	if string(afterMCP) != customMCP {
		t.Fatalf("InitWithOptions overwrote pre-existing .mcp.json:\n%s", string(afterMCP))
	}

	// Reviewer templates must substitute pack-specific diff flags cleanly.
	for _, tc := range []struct {
		target string
		file   string
	}{
		{"claude", ".claude/agents/pqc-reviewer.md"},
		{"codex", ".codex/pqc-review.md"},
		{"grok-build", ".grok_build/SECURITY_REVIEW.md"},
		{"copilot", ".github/agents/pqc-reviewer.agent.md"},
	} {
		tmp := t.TempDir()
		if _, err := adapters.InitForPack(tmp, tc.target, "hardening"); err != nil {
			t.Fatalf("InitForPack(%s, hardening): %v", tc.target, err)
		}
		raw, err := os.ReadFile(filepath.Join(tmp, filepath.FromSlash(tc.file)))
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		if !strings.Contains(text, "--pack hardening") || strings.Contains(text, "__LATIS_") {
			t.Fatalf("%s did not render --pack hardening:\n%s", tc.file, text)
		}
	}
}

func TestInitPackAwareTemplatesAcrossPacks(t *testing.T) {
	files := []struct {
		target string
		file   string
	}{
		{"codex", ".codex/pqc-review.md"},
		{"claude", ".claude/agents/pqc-reviewer.md"},
		{"grok-build", ".grok_build/SECURITY_REVIEW.md"},
		{"copilot", ".github/agents/pqc-auditor.agent.md"},
		{"copilot", ".github/agents/pqc-reviewer.agent.md"},
		{"copilot", ".github/agents/pqc-remediator.agent.md"},
		{"copilot", ".github/instructions/pqc-crypto.instructions.md"},
	}
	packs := []struct {
		pack       string
		wantSubstr []string
		forbid     []string
	}{
		{
			pack:       "pqc",
			wantSubstr: []string{"post-quantum cryptography", "pqc-"},
			forbid:     []string{"--pack hardening", "--pack all", "__LATIS_", "  --json=false"},
		},
		{
			pack:       "hardening",
			wantSubstr: []string{"security hardening", "hardening-remediate/SKILL.md", "WAF and rate-limiting"},
			forbid:     []string{"--fail-on-compat", "computed OIDs", "__LATIS_", "  --json=false"},
		},
		{
			pack:       "all",
			wantSubstr: []string{"PQC and security hardening", "hardening-remediate/SKILL.md", "computed OIDs"},
			forbid:     []string{"__LATIS_", "  --json=false"},
		},
	}

	for _, p := range packs {
		for _, tc := range files {
			t.Run(p.pack+"_"+tc.target+"_"+filepath.Base(tc.file), func(t *testing.T) {
				tmp := t.TempDir()
				if _, err := adapters.InitForPack(tmp, tc.target, p.pack); err != nil {
					t.Fatalf("InitForPack(%s, %s): %v", tc.target, p.pack, err)
				}
				raw, err := os.ReadFile(filepath.Join(tmp, filepath.FromSlash(tc.file)))
				if err != nil {
					t.Fatal(err)
				}
				text := string(raw)
				for _, want := range p.wantSubstr {
					if !strings.Contains(text, want) {
						t.Errorf("%s (%s) missing %q:\n%s", tc.file, p.pack, want, text)
					}
				}
				for _, bad := range p.forbid {
					if strings.Contains(text, bad) {
						t.Errorf("%s (%s) unexpectedly contained %q:\n%s", tc.file, p.pack, bad, text)
					}
				}
				if strings.Contains(text, "SKILL.md and ") {
					t.Errorf("%s (%s) has malformed combined skill code span:\n%s", tc.file, p.pack, text)
				}
				if tc.file == ".github/agents/pqc-remediator.agent.md" {
					switch p.pack {
					case "hardening":
						if !strings.Contains(text, "`latis scan . --pack hardening --fail-on-error`") ||
							!strings.Contains(text, "latis probe --discover . --pack hardening --fail-on-error") {
							t.Errorf("hardening remediator missing fail-closed verify/probe commands:\n%s", text)
						}
					case "all":
						if !strings.Contains(text, "`latis scan . --pack all --fail-on-error && latis verify`") {
							t.Errorf("all remediator missing combined verify command:\n%s", text)
						}
					}
				}
				if tc.file == ".github/instructions/pqc-crypto.instructions.md" && (p.pack == "pqc" || p.pack == "all") {
					if !strings.Contains(text, "pqc-review/SKILL.md") || !strings.Contains(text, "Do not downgrade existing hybrid post-quantum key exchange") {
						t.Errorf("instructions (%s) missing restored PQC guardrails or pqc-review skill:\n%s", p.pack, text)
					}
				}
				if tc.file == ".grok_build/SECURITY_REVIEW.md" && (p.pack == "pqc" || p.pack == "all") {
					if !strings.Contains(text, "Do not dismiss newly added quantum-vulnerable signing helpers") {
						t.Errorf("grok-build (%s) missing restored helper guardrail:\n%s", p.pack, text)
					}
				}
				if tc.file == ".grok_build/SECURITY_REVIEW.md" && p.pack == "hardening" {
					if !strings.Contains(text, "Do not dismiss newly added permissive handlers") {
						t.Errorf("grok-build hardening missing permissive-handler guardrail:\n%s", text)
					}
				}
			})
		}
	}
}
