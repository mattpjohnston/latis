package adapters_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
	if len(written) != 25 {
		t.Fatalf("expected 25 deduplicated adapter files, got %d: %v", len(written), written)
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

	for _, want := range []string{".agents/skills/hardening-remediate/SKILL.md", ".agents/skills/agent-sec-remediate/SKILL.md"} {
		if !seen[want] {
			t.Fatalf("expected %s in generated files, got %v", want, written)
		}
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
			pack:        "agent-sec",
			wantFiles:   []string{".github/workflows/latis-agent-sec-gate.yml", ".gitlab/latis-agent-sec-gate.yml"},
			wantFlags:   "--pack agent-sec",
			forbidFlags: "--fail-on-compat",
		},
		{
			pack:      "all",
			wantFiles: []string{".github/workflows/latis-security-gate.yml", ".gitlab/latis-security-gate.yml"},
			wantFlags: "--pack all --fail-on-compat",
		},
	}

	for _, tc := range cases {
		t.Run("pack_"+tc.pack, func(t *testing.T) {
			dir := t.TempDir()
			opts := adapters.InitOptions{Pack: tc.pack}
			if tc.pack == "agent-sec" || tc.pack == "all" {
				opts.ReleaseVersion = adapters.MinAgentSecReleaseVersion
			}
			if _, err := adapters.InitWithOptions(dir, "github-actions", opts); err != nil {
				t.Fatalf("InitWithOptions(github-actions, %q): %v", tc.pack, err)
			}
			if _, err := adapters.InitWithOptions(dir, "gitlab", opts); err != nil {
				t.Fatalf("InitWithOptions(gitlab, %q): %v", tc.pack, err)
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
				if strings.HasPrefix(rel, ".github/workflows/") && !strings.Contains(body, "persist-credentials: false") {
					t.Fatalf("%s missing persist-credentials: false:\n%s", rel, body)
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
	// DefaultReleaseVersion stays pinned to the latest published GitHub release, which must also support --pack.
	if adapters.DefaultReleaseVersion != "0.4.0-rc.3" {
		t.Fatalf("DefaultReleaseVersion=%q, want published release %q", adapters.DefaultReleaseVersion, "0.4.0-rc.3")
	}
	if compareSemverForTest(parseSemverForTest(t, adapters.DefaultReleaseVersion), parseSemverForTest(t, "0.3.0-rc.1")) < 0 {
		t.Fatalf("DefaultReleaseVersion=%q must be >= 0.3.0-rc.1 to support --pack", adapters.DefaultReleaseVersion)
	}
	if adapters.MinAgentSecReleaseVersion != "0.3.0-rc.3" {
		t.Fatalf("MinAgentSecReleaseVersion=%q, want %q", adapters.MinAgentSecReleaseVersion, "0.3.0-rc.3")
	}

	// Default Init (pqc) pins DefaultReleaseVersion and SHA256SUMS.txt on both PQC workflow and copilot-setup-steps.yml.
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
		if !strings.Contains(string(raw), "SHA256SUMS.txt") || strings.Contains(string(raw), "checksums.txt") {
			t.Fatalf("%s for %s should use SHA256SUMS.txt:\n%s", rel, adapters.DefaultReleaseVersion, string(raw))
		}
	}

	// Hardening CI workflows and copilot-setup-steps.yml share the same zero-config release pin.
	hardDir := t.TempDir()
	if _, err := adapters.InitForPack(hardDir, "all", "hardening"); err != nil {
		t.Fatalf("InitForPack(all, hardening): %v", err)
	}
	hardRaw, hardErr := os.ReadFile(filepath.Join(hardDir, ".github", "workflows", "latis-hardening-gate.yml"))
	if hardErr != nil {
		t.Fatalf("read latis-hardening-gate.yml: %v", hardErr)
	}
	hardBody := string(hardRaw)
	if !strings.Contains(hardBody, "--pack hardening") ||
		!strings.Contains(hardBody, `LATIS_VERSION: "`+adapters.DefaultReleaseVersion+`"`) ||
		!strings.Contains(hardBody, "SHA256SUMS.txt") ||
		strings.Contains(hardBody, "checksums.txt") {
		t.Fatalf("unexpected hardening workflow contents:\n%s", hardBody)
	}
	copilotRaw, copilotErr := os.ReadFile(filepath.Join(hardDir, ".github", "workflows", "copilot-setup-steps.yml"))
	if copilotErr != nil {
		t.Fatalf("read copilot-setup-steps.yml: %v", copilotErr)
	}
	if !strings.Contains(string(copilotRaw), `LATIS_VERSION: "`+adapters.DefaultReleaseVersion+`"`) ||
		!strings.Contains(string(copilotRaw), "SHA256SUMS.txt") {
		t.Fatalf("copilot-setup-steps.yml should stay pinned to DefaultReleaseVersion + SHA256SUMS.txt:\n%s", string(copilotRaw))
	}

	// --pack agent-sec and --pack all CI workflow generation succeed zero-config (pinning DefaultReleaseVersion)
	// and still reject explicit release versions older than MinAgentSecReleaseVersion.
	for _, tc := range []struct {
		pack string
		rel  string
	}{
		{pack: "agent-sec", rel: ".github/workflows/latis-agent-sec-gate.yml"},
		{pack: "all", rel: ".github/workflows/latis-security-gate.yml"},
	} {
		for _, target := range []string{"github-actions", "gitlab", "all"} {
			if _, initErr := adapters.InitForPack(t.TempDir(), target, tc.pack); initErr != nil {
				t.Fatalf("InitForPack(%s, %s) zero-config: %v", target, tc.pack, initErr)
			}
			for _, oldVer := range []string{"0.2.0-rc.1", "0.3.0-rc.1", "0.3.0-rc.2"} {
				if _, oldErr := adapters.InitWithOptions(t.TempDir(), target, adapters.InitOptions{
					Pack:           tc.pack,
					ReleaseVersion: oldVer,
				}); oldErr == nil || !strings.Contains(oldErr.Error(), "predates") {
					t.Fatalf("InitWithOptions(%s, %s, %s): expected predates error, got %v", target, tc.pack, oldVer, oldErr)
				}
			}
		}

		dir := t.TempDir()
		if _, initErr := adapters.InitForPack(dir, "all", tc.pack); initErr != nil {
			t.Fatalf("InitForPack(all, %s): %v", tc.pack, initErr)
		}
		raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(tc.rel)))
		if err != nil {
			t.Fatalf("read %s: %v", tc.rel, err)
		}
		body := string(raw)
		if !strings.Contains(body, "--pack "+tc.pack) ||
			!strings.Contains(body, `LATIS_VERSION: "`+adapters.DefaultReleaseVersion+`"`) ||
			!strings.Contains(body, "SHA256SUMS.txt") ||
			strings.Contains(body, "checksums.txt") {
			t.Fatalf("%s missing expected pack/version/SHA256SUMS.txt:\n%s", tc.rel, body)
		}
	}

	// Explicit ReleaseVersion selects checksums.txt for <= 0.3.0-rc.1 and SHA256SUMS.txt for >= 0.3.0-rc.2.
	for _, tc := range []struct {
		ver      string
		wantSums string
	}{
		{ver: "0.2.0-rc.1", wantSums: "checksums.txt"},
		{ver: "0.3.0-rc.1", wantSums: "checksums.txt"},
		{ver: "0.3.0-rc.2", wantSums: "SHA256SUMS.txt"},
		{ver: "0.3.0-rc.3", wantSums: "SHA256SUMS.txt"},
		{ver: "v0.4.0", wantSums: "SHA256SUMS.txt"},
	} {
		dir := t.TempDir()
		if _, err := adapters.InitWithOptions(dir, "all", adapters.InitOptions{
			Pack:           "pqc",
			ReleaseVersion: tc.ver,
		}); err != nil {
			t.Fatalf("InitWithOptions(all, pqc, %s): %v", tc.ver, err)
		}
		for _, rel := range []string{
			".github/workflows/latis-pqc-gate.yml",
			".gitlab/latis-pqc-gate.yml",
			".github/workflows/copilot-setup-steps.yml",
		} {
			raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
			if err != nil {
				t.Fatalf("read %s: %v", rel, err)
			}
			if !strings.Contains(string(raw), tc.wantSums) {
				t.Fatalf("%s for %s missing %s:\n%s", rel, tc.ver, tc.wantSums, string(raw))
			}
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
	if !strings.Contains(string(overrideWF), `LATIS_VERSION: "0.4.0"`) || !strings.Contains(string(overrideWF), "SHA256SUMS.txt") {
		t.Fatalf("expected overridden quoted LATIS_VERSION: \"0.4.0\" and SHA256SUMS.txt:\n%s", string(overrideWF))
	}
	for _, badVer := range []string{"v", "   ", "-1.0.0", ".1.0.0", "_1.0.0", "v-1.0.0", "v.1.0.0", "..", "0.3.0; rm -rf /", "0.3.0\nfoo", "0.3.0\n", "banana", "true", "1.20", "0.3.0-", "0.3.0-rc..1", "0.3.0-$(id)", " 0.3.0"} {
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
	// Versions must stay YAML string scalars across all 5 generated CI/setup workflow templates.
	for _, ver := range []string{"1.20.0", "0.3.0-rc.1"} {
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

	// NormalizeReleaseVersion accepts only [v]X.Y.Z[-prerelease].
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
		{raw: "1.20.0-beta-2.x", want: "1.20.0-beta-2.x"},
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
			pack:       "agent-sec",
			wantSubstr: []string{"agent security", "agent-sec-remediate/SKILL.md", "agent-policy.json"},
			forbid:     []string{"hardening-remediate", "--fail-on-compat", "computed OIDs", "__LATIS_", "  --json=false"},
		},
		{
			pack:       "all",
			wantSubstr: []string{"PQC, security hardening, agent security, and supply-chain security", "hardening-remediate/SKILL.md", "agent-sec-remediate/SKILL.md", "computed OIDs", "agent-policy.json"},
			forbid:     []string{"__LATIS_", "  --json=false"},
		},
	}

	for _, p := range packs {
		for _, tc := range files {
			t.Run(p.pack+"_"+tc.target+"_"+filepath.Base(tc.file), func(t *testing.T) {
				tmp := t.TempDir()
				opts := adapters.InitOptions{Pack: p.pack}
				if tc.target == "copilot" && (p.pack == "agent-sec" || p.pack == "all") {
					opts.ReleaseVersion = adapters.MinAgentSecReleaseVersion
				}
				if _, err := adapters.InitWithResult(tmp, tc.target, opts); err != nil {
					t.Fatalf("InitWithResult(%s, %s): %v", tc.target, p.pack, err)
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
					case "agent-sec":
						if !strings.Contains(text, "`latis scan . --pack agent-sec --fail-on-error`") {
							t.Errorf("agent-sec remediator missing fail-closed verify command:\n%s", text)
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

func TestInitAgentSecPreservesPQCAndHardeningGates(t *testing.T) {
	dir := t.TempDir()

	if _, err := adapters.InitForPack(dir, "github-actions", "pqc"); err != nil {
		t.Fatalf("InitForPack(github-actions, pqc): %v", err)
	}
	if _, err := adapters.InitForPack(dir, "gitlab", "pqc"); err != nil {
		t.Fatalf("InitForPack(gitlab, pqc): %v", err)
	}
	if _, err := adapters.InitForPack(dir, "github-actions", "hardening"); err != nil {
		t.Fatalf("InitForPack(github-actions, hardening): %v", err)
	}
	if _, err := adapters.InitForPack(dir, "gitlab", "hardening"); err != nil {
		t.Fatalf("InitForPack(gitlab, hardening): %v", err)
	}

	pqcGHBefore, err := os.ReadFile(filepath.Join(dir, ".github", "workflows", "latis-pqc-gate.yml"))
	if err != nil {
		t.Fatalf("read PQC github workflow: %v", err)
	}
	hardGHBefore, err := os.ReadFile(filepath.Join(dir, ".github", "workflows", "latis-hardening-gate.yml"))
	if err != nil {
		t.Fatalf("read hardening github workflow: %v", err)
	}

	agentGHFiles, err := adapters.InitWithOptions(dir, "github-actions", adapters.InitOptions{
		Pack:           "agent-sec",
		ReleaseVersion: adapters.MinAgentSecReleaseVersion,
		Hooks:          true,
	})
	if err != nil {
		t.Fatalf("InitWithOptions(github-actions, agent-sec): %v", err)
	}
	agentGLFiles, err := adapters.InitWithOptions(dir, "gitlab", adapters.InitOptions{
		Pack:           "agent-sec",
		ReleaseVersion: adapters.MinAgentSecReleaseVersion,
	})
	if err != nil {
		t.Fatalf("InitWithOptions(gitlab, agent-sec): %v", err)
	}
	if agentGHFiles[0] != ".github/workflows/latis-agent-sec-gate.yml" {
		t.Fatalf("unexpected agent-sec github-actions workflow path: %v", agentGHFiles)
	}
	if len(agentGLFiles) != 1 || agentGLFiles[0] != ".gitlab/latis-agent-sec-gate.yml" {
		t.Fatalf("unexpected agent-sec gitlab workflow path: %v", agentGLFiles)
	}

	pqcGHAfter, _ := os.ReadFile(filepath.Join(dir, ".github", "workflows", "latis-pqc-gate.yml"))
	hardGHAfter, _ := os.ReadFile(filepath.Join(dir, ".github", "workflows", "latis-hardening-gate.yml"))
	if string(pqcGHAfter) != string(pqcGHBefore) || string(hardGHAfter) != string(hardGHBefore) {
		t.Fatal("agent-sec init modified existing PQC or hardening GitHub workflow")
	}

	agentGH, err := os.ReadFile(filepath.Join(dir, ".github", "workflows", "latis-agent-sec-gate.yml"))
	if err != nil {
		t.Fatalf("read agent-sec github workflow: %v", err)
	}
	agentGHText := string(agentGH)
	for _, want := range []string{
		"name: Latis Agent-Sec PR Gate",
		"latis-agent-sec-gate:",
		"category: latis-agent-sec",
		"<!-- latis-agent-sec-gate -->",
		"--pack agent-sec",
		"SHA256SUMS.txt",
		"BASE_REF: ${{ github.base_ref }}",
	} {
		if !strings.Contains(agentGHText, want) {
			t.Fatalf("latis-agent-sec-gate.yml missing %q:\n%s", want, agentGHText)
		}
	}
	if strings.Contains(agentGHText, "hardening") || strings.Contains(agentGHText, "--fail-on-compat") {
		t.Fatalf("latis-agent-sec-gate.yml leaked hardening or --fail-on-compat:\n%s", agentGHText)
	}
	var parsedGH map[string]any
	if unmarshalErr := yaml.Unmarshal(agentGH, &parsedGH); unmarshalErr != nil {
		t.Fatalf("yaml.Unmarshal(latis-agent-sec-gate.yml): %v", unmarshalErr)
	}

	agentGL, err := os.ReadFile(filepath.Join(dir, ".gitlab", "latis-agent-sec-gate.yml"))
	if err != nil {
		t.Fatalf("read agent-sec gitlab workflow: %v", err)
	}
	agentGLText := string(agentGL)
	for _, want := range []string{
		"local: '.gitlab/latis-agent-sec-gate.yml'",
		"latis-agent-sec-gate:",
		"latis-agent-sec-mr.sarif",
		"SHA256SUMS.txt",
		"--pack agent-sec",
	} {
		if !strings.Contains(agentGLText, want) {
			t.Fatalf(".gitlab/latis-agent-sec-gate.yml missing %q:\n%s", want, agentGLText)
		}
	}
	if strings.Contains(agentGLText, "hardening") {
		t.Fatalf(".gitlab/latis-agent-sec-gate.yml leaked hardening:\n%s", agentGLText)
	}

	hookRaw, err := os.ReadFile(filepath.Join(dir, ".latis", "hooks", "pre-commit-verify.sh"))
	if err != nil {
		t.Fatalf("read pre-commit hook: %v", err)
	}
	if !strings.Contains(string(hookRaw), "--pack agent-sec") {
		t.Fatalf("expected --pack agent-sec in hook:\n%s", string(hookRaw))
	}
	mcpRaw, err := os.ReadFile(filepath.Join(dir, ".mcp.json"))
	if err != nil {
		t.Fatalf("read .mcp.json: %v", err)
	}
	if !strings.Contains(string(mcpRaw), `"agent-sec"`) {
		t.Fatalf("expected agent-sec pack in .mcp.json:\n%s", string(mcpRaw))
	}
}

func readGenerated(t *testing.T, dir, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(raw)
}

func TestInitReleaseVersionErrorsNameCallerFlag(t *testing.T) {
	for _, tc := range []struct{ flag, want string }{
		{flag: "", want: "--release-version"},
		{flag: "--gate-release-version", want: "--gate-release-version"},
	} {
		dir := t.TempDir()
		if _, err := adapters.InitWithResult(dir, "github-actions", adapters.InitOptions{
			Pack: "all", ReleaseVersion: "", ReleaseVersionFlag: tc.flag,
		}); err != nil {
			t.Fatalf("flag %q default version: unexpected error %v", tc.flag, err)
		}
		wf := readGenerated(t, dir, ".github/workflows/latis-security-gate.yml")
		if !strings.Contains(wf, `LATIS_VERSION: "`+adapters.DefaultReleaseVersion+`"`) {
			t.Fatalf("flag %q default version did not pin %s:\n%s", tc.flag, adapters.DefaultReleaseVersion, wf)
		}
		for _, ver := range []string{"0.3.0-rc.1", "0.3.0-rc.2"} {
			_, err := adapters.InitWithResult(t.TempDir(), "github-actions", adapters.InitOptions{
				Pack: "all", ReleaseVersion: ver, ReleaseVersionFlag: tc.flag,
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), adapters.MinAgentSecReleaseVersion) {
				t.Errorf("flag %q version %q: error = %v, want %s and the minimum version", tc.flag, ver, err, tc.want)
			}
			if tc.flag != "" && err != nil && strings.Contains(err.Error(), " --release-version") {
				t.Errorf("error names a flag the caller does not have: %v", err)
			}
		}
	}
}

func TestInitAllPackUsesSecurityGateNaming(t *testing.T) {
	dir := t.TempDir()
	opts := adapters.InitOptions{Pack: "all", ReleaseVersion: adapters.MinAgentSecReleaseVersion}
	for _, target := range []string{"github-actions", "gitlab"} {
		if _, err := adapters.InitWithResult(dir, target, opts); err != nil {
			t.Fatal(err)
		}
	}
	gh := readGenerated(t, dir, ".github/workflows/latis-security-gate.yml")
	for _, want := range []string{"name: Latis Security PR Gate", "latis-security-gate:", "category: latis-security\n", "const marker = '<!-- latis-security-gate -->'"} {
		if !strings.Contains(gh, want) {
			t.Errorf("security workflow missing %q:\n%s", want, gh)
		}
	}
	gl := readGenerated(t, dir, ".gitlab/latis-security-gate.yml")
	if !strings.Contains(gl, "local: '.gitlab/latis-security-gate.yml'") {
		t.Errorf("GitLab include hint does not name the generated file:\n%s", gl)
	}
	for name, body := range map[string]string{"github": gh, "gitlab": gl} {
		if strings.Contains(strings.ToLower(body), "hardening") {
			t.Errorf("%s security gate leaked hardening naming:\n%s", name, body)
		}
		var parsed map[string]any
		if err := yaml.Unmarshal([]byte(body), &parsed); err != nil {
			t.Errorf("%s security gate is not valid YAML: %v", name, err)
		}
	}
	for _, rel := range []string{".github/workflows/latis-pqc-gate.yml", ".gitlab/latis-pqc-gate.yml"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); !os.IsNotExist(err) {
			t.Errorf("--pack all wrote %s (stat err %v)", rel, err)
		}
	}
}

func TestInitPreservesCustomizedFilesUnlessForced(t *testing.T) {
	dir := t.TempDir()
	opts := adapters.InitOptions{Pack: "pqc", Hooks: true}
	first, err := adapters.InitWithResult(dir, "codex", opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.SkippedFiles) != 0 || len(first.UnchangedFiles) != 0 {
		t.Fatalf("fresh init skipped or reused files: %+v", first)
	}

	again, err := adapters.InitWithResult(dir, "codex", opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.WrittenFiles) != 0 || len(again.SkippedFiles) != 0 || !slices.Equal(again.UnchangedFiles, first.WrittenFiles) {
		t.Fatalf("identical re-run should only report unchanged files: %+v", again)
	}

	const review, mcp = ".codex/pqc-review.md", ".mcp.json"
	generated := readGenerated(t, dir, review)
	for _, rel := range []string{review, mcp} {
		if writeErr := os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), []byte("custom\n"), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	kept, err := adapters.InitWithResult(dir, "codex", opts)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(kept.SkippedFiles, []string{review, mcp}) || len(kept.WrittenFiles) != 0 {
		t.Fatalf("customized files must be skipped: %+v", kept)
	}
	if got := readGenerated(t, dir, review); got != "custom\n" {
		t.Fatalf("customized review file was overwritten: %q", got)
	}

	opts.Force = true
	forced, err := adapters.InitWithResult(dir, "codex", opts)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(forced.WrittenFiles, []string{review}) || !slices.Equal(forced.SkippedFiles, []string{mcp}) {
		t.Fatalf("Force must rewrite the review file and still skip .mcp.json: %+v", forced)
	}
	if got := readGenerated(t, dir, review); got != generated {
		t.Fatalf("Force did not restore generated content: %q", got)
	}
	if got := readGenerated(t, dir, mcp); got != "custom\n" {
		t.Fatalf("Force overwrote .mcp.json: %q", got)
	}
}

func TestInitNeverWritesThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.md")
	if err := os.Mkdir(filepath.Join(dir, ".codex"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, ".codex", "pqc-review.md")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	res, err := adapters.InitWithResult(dir, "codex", adapters.InitOptions{})
	if err != nil || !slices.Contains(res.SkippedFiles, ".codex/pqc-review.md") {
		t.Fatalf("symlinked destination should be skipped: res=%+v err=%v", res, err)
	}
	if _, err := adapters.InitWithResult(dir, "codex", adapters.InitOptions{Force: true}); err == nil {
		t.Fatal("Force must refuse a symlinked destination")
	}
	if _, err := os.Lstat(outside); !os.IsNotExist(err) {
		t.Fatalf("init wrote through the symlink (lstat err %v)", err)
	}
}

func TestInitRequiresExistingTargetDirectory(t *testing.T) {
	parent := t.TempDir()
	missing := filepath.Join(parent, "help")
	if _, err := adapters.InitWithResult(missing, "codex", adapters.InitOptions{}); err == nil || !strings.Contains(err.Error(), "must exist") {
		t.Fatalf("missing directory: error = %v", err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("init created the missing directory (stat err %v)", err)
	}
	file := filepath.Join(parent, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := adapters.InitWithResult(file, "codex", adapters.InitOptions{}); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("file target: error = %v", err)
	}
}

// TestInitHookRunsFromActivationHint runs the generated hook through real git commits, with a stub
// latis that records its arguments and exits with $STUB_EXIT.
func TestInitHookRunsFromActivationHint(t *testing.T) {
	for _, tool := range []string{"git", "bash", "sh"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s unavailable: %v", tool, err)
		}
	}
	dir, binDir := t.TempDir(), t.TempDir()
	argsFile := filepath.Join(binDir, "args")
	stub := "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$STUB_ARGS\"\necho 'stub gate report'\nexit \"$STUB_EXIT\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "latis"), []byte(stub), 0o700); err != nil { //nolint:gosec // 2026-12-27: test stub must be executable
		t.Fatal(err)
	}
	run := func(stubExit string, name string, args ...string) (stdout, stderr string, err error) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), name, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"STUB_ARGS="+argsFile, "STUB_EXIT="+stubExit,
			"GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@example.invalid",
			"GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@example.invalid",
		)
		var outBuf, errBuf strings.Builder
		cmd.Stdout, cmd.Stderr = &outBuf, &errBuf
		err = cmd.Run()
		return outBuf.String(), errBuf.String(), err
	}
	mustRun := func(name string, args ...string) {
		t.Helper()
		if out, errOut, err := run("0", name, args...); err != nil {
			t.Fatalf("%s %v: %v\n%s%s", name, args, err, out, errOut)
		}
	}

	mustRun("git", "init", "-q")
	mustRun("git", "commit", "-q", "--allow-empty", "-m", "base")
	res, err := adapters.InitWithResult(dir, "codex", adapters.InitOptions{Pack: "hardening", Hooks: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := "ln -sf ../../.latis/hooks/pre-commit-verify.sh .git/hooks/pre-commit"; res.HookActivationHint != want {
		t.Fatalf("HookActivationHint = %q, want %q", res.HookActivationHint, want)
	}
	noHooks, err := adapters.InitWithResult(t.TempDir(), "codex", adapters.InitOptions{})
	if err != nil || noHooks.HookActivationHint != "" {
		t.Fatalf("hint without Hooks = %q, err %v", noHooks.HookActivationHint, err)
	}

	hook := filepath.Join(dir, ".latis", "hooks", "pre-commit-verify.sh")
	stdout, stderr, err := run("1", hook)
	if err != nil || stdout != "" || stderr != "latis hook: nothing staged; skipping\n" {
		t.Fatalf("empty index: stdout=%q stderr=%q err=%v", stdout, stderr, err)
	}

	mustRun("sh", "-c", "mkdir -p .git/hooks && "+res.HookActivationHint)
	mustRun("git", "add", ".codex")
	stdout, stderr, err = run("1", "git", "commit", "-q", "-m", "blocked")
	if err == nil || stdout != "" || stderr != "stub gate report\n" {
		t.Fatalf("failing gate must block the commit and report on stderr: stdout=%q stderr=%q err=%v", stdout, stderr, err)
	}
	stdout, stderr, err = run("0", "git", "commit", "-q", "-m", "allowed")
	if err != nil || stdout != "" || stderr != "" {
		t.Fatalf("passing gate must be silent: stdout=%q stderr=%q err=%v", stdout, stderr, err)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"diff . --range HEAD..", "--json=false", "--pack hardening"} {
		if !strings.Contains(string(args), want) {
			t.Errorf("hook ran latis %q, missing %q", string(args), want)
		}
	}
}

func TestInitCopilotHardeningKeepsGuardrails(t *testing.T) {
	dir := t.TempDir()
	if _, err := adapters.InitForPack(dir, "copilot", "hardening"); err != nil {
		t.Fatal(err)
	}
	const (
		diffGate = "latis diff . --range origin/main..HEAD --pack hardening"
		skillRef = ".github/skills/hardening-remediate/SKILL.md"
	)
	for rel, wants := range map[string][]string{
		".github/instructions/pqc-crypto.instructions.md": {
			"Do not remove WAF or rate-limiting controls",
			"weaken mTLS/IAM/ingress restrictions",
			"relax OpenAPI schemas or HTTPS transport",
			"add inline exemptions to bypass a failing gate",
			"Do not dismiss newly added permissive handlers or policies",
			diffGate, skillRef, "latis scan . --pack hardening --fail-on-error",
		},
		".github/agents/pqc-auditor.agent.md":    {"tools: ['read', 'search']", "without editing files", "latis plan . --pack hardening", skillRef},
		".github/agents/pqc-reviewer.agent.md":   {"tools: ['read', 'search']", diffGate, skillRef, "masking exemptions"},
		".github/agents/pqc-remediator.agent.md": {diffGate, "latis scan . --pack hardening --fail-on-error", "before declaring done", skillRef},
	} {
		body := readGenerated(t, dir, rel)
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s missing %q:\n%s", rel, want, body)
			}
		}
	}

	_, rest, _ := strings.Cut(readGenerated(t, dir, ".github/instructions/pqc-crypto.instructions.md"), "{")
	globs, _, _ := strings.Cut(rest, "}")
	exts := strings.Split(globs, ",")
	for _, ext := range []string{"conf", "tf", "yaml", "yml", "json", "jsonc", "toml"} {
		if !slices.Contains(exts, ext) {
			t.Errorf("applyTo extensions %v missing %q", exts, ext)
		}
	}
	if skill := readGenerated(t, dir, skillRef); !strings.Contains(skill, "Never fix a finding by deleting the resource") {
		t.Errorf("hardening skill lost its deletion guard:\n%s", skill)
	}
}

func TestInitCopilotRequiresAgentSecReleaseVersion(t *testing.T) {
	for _, pack := range []string{"agent-sec", "all"} {
		t.Run(pack, func(t *testing.T) {
			dir := t.TempDir()
			resDefault, err := adapters.InitForPack(dir, "copilot", pack)
			if err != nil {
				t.Fatalf("InitForPack(copilot, %s) without version: %v", pack, err)
			}
			if len(resDefault) == 0 {
				t.Fatalf("expected files written for copilot/%s default version", pack)
			}
			copilotWF := readGenerated(t, dir, ".github/workflows/copilot-setup-steps.yml")
			if !strings.Contains(copilotWF, `LATIS_VERSION: "`+adapters.DefaultReleaseVersion+`"`) ||
				!strings.Contains(copilotWF, "SHA256SUMS.txt") {
				t.Fatalf("copilot-setup-steps.yml should pin DefaultReleaseVersion + SHA256SUMS.txt:\n%s", copilotWF)
			}
			if _, oldErr := adapters.InitWithResult(t.TempDir(), "copilot", adapters.InitOptions{
				Pack:           pack,
				ReleaseVersion: "0.3.0-rc.2",
			}); oldErr == nil || !strings.Contains(oldErr.Error(), adapters.MinAgentSecReleaseVersion) {
				t.Fatalf("InitForPack(copilot, %s, 0.3.0-rc.2) = %v, want min version error", pack, oldErr)
			}
			res, err := adapters.InitWithResult(t.TempDir(), "copilot", adapters.InitOptions{
				Pack:           pack,
				ReleaseVersion: adapters.MinAgentSecReleaseVersion,
			})
			if err != nil {
				t.Fatalf("InitForPack(copilot, %s, %s): %v", pack, adapters.MinAgentSecReleaseVersion, err)
			}
			if len(res.WrittenFiles) == 0 {
				t.Fatalf("expected files written for copilot/%s", pack)
			}
		})
	}
}

func TestInitHookActivationAndModeRestoration(t *testing.T) {
	dir := t.TempDir()
	hookPath := filepath.Join(dir, ".latis", "hooks", "pre-commit-verify.sh")
	if err := os.MkdirAll(filepath.Dir(hookPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hookPath, []byte("#!/bin/sh\necho custom\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	skipRes, err := adapters.InitWithResult(dir, "github-actions", adapters.InitOptions{Pack: "pqc", Hooks: true})
	if err != nil {
		t.Fatal(err)
	}
	if skipRes.HookActivationHint != "" {
		t.Fatalf("skipped hook must not emit activation hint, got %q", skipRes.HookActivationHint)
	}

	forceRes, err := adapters.InitWithResult(dir, "github-actions", adapters.InitOptions{Pack: "pqc", Hooks: true, Force: true})
	if err != nil {
		t.Fatal(err)
	}
	if forceRes.HookActivationHint == "" {
		t.Fatal("forced hook rewrite should emit activation hint")
	}
	info, err := os.Lstat(hookPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&0o111 == 0 {
		t.Fatalf("forced hook rewrite left hook non-executable: mode=%v", info.Mode())
	}

	// Same content with non-executable mode must skip without --force and chmod with --force.
	if chmodErr := os.Chmod(hookPath, 0o600); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	noExecSkip, err := adapters.InitWithResult(dir, "github-actions", adapters.InitOptions{Pack: "pqc", Hooks: true})
	if err != nil {
		t.Fatal(err)
	}
	if noExecSkip.HookActivationHint != "" || !slices.Contains(noExecSkip.SkippedFiles, ".latis/hooks/pre-commit-verify.sh") {
		t.Fatalf("non-executable identical hook must be skipped with no hint, got %+v", noExecSkip)
	}
	chmodRes, err := adapters.InitWithResult(dir, "github-actions", adapters.InitOptions{Pack: "pqc", Hooks: true, Force: true})
	if err != nil {
		t.Fatal(err)
	}
	if chmodRes.HookActivationHint == "" {
		t.Fatal("forced repair of non-executable identical hook should emit activation hint")
	}
	infoAfter, err := os.Lstat(hookPath)
	if err != nil {
		t.Fatal(err)
	}
	if infoAfter.Mode()&0o100 == 0 {
		t.Fatalf("forced repair left identical hook non-executable for owner: mode=%v", infoAfter.Mode())
	}

	// Group-executable only (0650) is not executable by owner, so it must skip without --force and chmod with --force.
	if chmodErr := os.Chmod(hookPath, 0o650); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	groupOnlySkip, err := adapters.InitWithResult(dir, "github-actions", adapters.InitOptions{Pack: "pqc", Hooks: true})
	if err != nil {
		t.Fatal(err)
	}
	if groupOnlySkip.HookActivationHint != "" || !slices.Contains(groupOnlySkip.SkippedFiles, ".latis/hooks/pre-commit-verify.sh") {
		t.Fatalf("0650 identical hook must be skipped with no hint, got %+v", groupOnlySkip)
	}
	groupOnlyFix, err := adapters.InitWithResult(dir, "github-actions", adapters.InitOptions{Pack: "pqc", Hooks: true, Force: true})
	if err != nil {
		t.Fatal(err)
	}
	if groupOnlyFix.HookActivationHint == "" {
		t.Fatal("forced repair of 0650 identical hook should emit activation hint")
	}
	infoGroupFix, err := os.Lstat(hookPath)
	if err != nil {
		t.Fatal(err)
	}
	if infoGroupFix.Mode()&0o100 == 0 {
		t.Fatalf("forced repair of 0650 left hook non-executable for owner: mode=%v", infoGroupFix.Mode())
	}
}
