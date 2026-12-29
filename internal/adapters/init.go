package adapters

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/skills"
)

// Default release coordinates interpolated into generated CI workflows.
const (
	DefaultReleaseRepo = "mattpjohnston/latis"
	// DefaultReleaseVersion pins generated CI workflows and setup steps to the latest
	// published GitHub release so default `latis init` never fails on an unpublished tag.
	DefaultReleaseVersion = "0.4.0-rc.2"
	// MinAgentSecReleaseVersion is the minimum Latis release version required for
	// --pack agent-sec and --pack all CI gate workflows.
	MinAgentSecReleaseVersion = "0.3.0-rc.3"
	// MinSupplyChainReleaseVersion is the first release reserved for supply-chain CI gates.
	// The default installer stays on the published release for existing pack selections.
	MinSupplyChainReleaseVersion = "0.4.0-rc.3"

	minSHA256SumsReleaseVersion = "0.3.0-rc.2"
	defaultReleaseVersionFlag   = "--release-version"
	hookScriptPath              = ".latis/hooks/pre-commit-verify.sh"
	hookActivationHint          = "ln -sf ../../" + hookScriptPath + " .git/hooks/pre-commit"
)

var reReleaseVersion = regexp.MustCompile(`^v?([0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?)$`)

// InitOptions configures adapter and CI workflow generation.
type InitOptions struct {
	Pack           string
	ReleaseVersion string
	// ReleaseVersionFlag names the caller's CLI flag for ReleaseVersion in error messages
	// (default "--release-version").
	ReleaseVersionFlag string
	Hooks              bool
	// Force overwrites existing files that differ from the generated content, except .mcp.json.
	Force bool
}

// InitResult lists repository-relative paths by what InitWithResult did with them.
type InitResult struct {
	WrittenFiles   []string
	UnchangedFiles []string
	// SkippedFiles already exist with different content and were left untouched.
	SkippedFiles []string
	// HookActivationHint is the command that activates the generated hook, set when Hooks is true.
	HookActivationHint string
}

//go:embed templates/*
var templateFS embed.FS

// ValidTargets enumerates supported peer platform adapters.
var ValidTargets = []string{
	"all",
	"agentskills",
	"codex",
	"claude",
	"agy",
	"copilot",
	"github-actions",
	"gitlab",
	"grok-build",
}

type fileMapping struct {
	tmpl string
	dest string
}

var targetFiles = map[string][]fileMapping{
	"codex": {
		{tmpl: "templates/codex-pqc-review.md", dest: ".codex/pqc-review.md"},
	},
	"claude": {
		{tmpl: "templates/claude-pqc-reviewer.md", dest: ".claude/agents/pqc-reviewer.md"},
	},
	"copilot": {
		{tmpl: "templates/copilot-pqc-crypto.instructions.md", dest: ".github/instructions/pqc-crypto.instructions.md"},
		{tmpl: "templates/copilot-pqc-auditor.agent.md", dest: ".github/agents/pqc-auditor.agent.md"},
		{tmpl: "templates/copilot-pqc-reviewer.agent.md", dest: ".github/agents/pqc-reviewer.agent.md"},
		{tmpl: "templates/copilot-pqc-remediator.agent.md", dest: ".github/agents/pqc-remediator.agent.md"},
		{tmpl: "templates/copilot-setup-steps.yml", dest: ".github/workflows/copilot-setup-steps.yml"},
	},
	"github-actions": {
		{tmpl: "templates/github-actions-pqc-gate.yml", dest: ".github/workflows/latis-pqc-gate.yml"},
	},
	"gitlab": {
		{tmpl: "templates/gitlab-pqc-gate.yml", dest: ".gitlab/latis-pqc-gate.yml"},
	},
	"grok-build": {
		{tmpl: "templates/grok-build-security-review.md", dest: ".grok_build/SECURITY_REVIEW.md"},
	},
}

var targetSkillPrefix = map[string]string{
	"agentskills": ".agents/skills",
	"agy":         ".agents/skills",
	"codex":       ".agents/skills",
	"claude":      ".claude/skills",
	"copilot":     ".github/skills",
}

// Init generates thin, zero-duplication adapter files for the chosen target using the default PQC pack.
func Init(repoRoot string, target string) ([]string, error) {
	return InitWithOptions(repoRoot, target, InitOptions{Pack: "pqc"})
}

// InitForPack generates thin, zero-duplication adapter files for target tailored to pack ("pqc", "hardening", "agent-sec", "supply-chain", or "all").
// Every pack other than pqc writes its CI gate to a dedicated workflow file so an existing PQC downgrade gate is never replaced.
func InitForPack(repoRoot string, target string, pack string) ([]string, error) {
	return InitWithOptions(repoRoot, target, InitOptions{Pack: pack})
}

// NormalizeReleaseVersion validates a vX.Y.Z[-prerelease] release version and strips the optional
// leading "v". An empty string means "not set" and is returned unchanged.
func NormalizeReleaseVersion(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	m := reReleaseVersion.FindStringSubmatch(raw)
	if m == nil {
		return "", fmt.Errorf("invalid release version %q (want X.Y.Z or X.Y.Z-prerelease, e.g. %s)", raw, DefaultReleaseVersion)
	}
	return m[1], nil
}

// InitWithOptions is InitWithResult for callers that only need the written paths.
func InitWithOptions(repoRoot string, target string, opts InitOptions) ([]string, error) {
	res, err := InitWithResult(repoRoot, target, opts)
	return res.WrittenFiles, err
}

// InitWithResult generates thin, zero-duplication adapter files for target inside the existing directory repoRoot.
// Workflows pin DefaultReleaseVersion unless ReleaseVersion is set. Supply-chain
// CI gates require MinSupplyChainReleaseVersion. Existing all-pack installers
// retain their published default and need MinSupplyChainReleaseVersion to run the new checks.
// Existing files that differ are skipped unless Force is set.
func InitWithResult(repoRoot string, target string, opts InitOptions) (InitResult, error) {
	res := InitResult{WrittenFiles: []string{}}
	normPack, diffFlags, err := diffFlagsForPack(opts.Pack)
	if err != nil {
		return res, err
	}
	explicitVersion, err := NormalizeReleaseVersion(opts.ReleaseVersion)
	if err != nil {
		return res, err
	}
	versionFlag := opts.ReleaseVersionFlag
	if versionFlag == "" {
		versionFlag = defaultReleaseVersionFlag
	}
	rootInfo, err := os.Stat(repoRoot)
	if err != nil {
		return res, fmt.Errorf("target directory %q must exist: %w", repoRoot, err)
	}
	if !rootInfo.IsDir() {
		return res, fmt.Errorf("target path %q is not a directory", repoRoot)
	}

	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		t = "all"
	}

	seen := map[string]bool{}
	emit := func(rel string, data []byte, mode os.FileMode, force bool) error {
		if seen[rel] {
			return nil
		}
		seen[rel] = true
		outcome, writeErr := writeGenerated(filepath.Join(repoRoot, filepath.FromSlash(rel)), data, mode, force)
		if writeErr != nil {
			return writeErr
		}
		switch outcome {
		case fileWritten:
			res.WrittenFiles = append(res.WrittenFiles, rel)
		case fileUnchanged:
			res.UnchangedFiles = append(res.UnchangedFiles, rel)
		case fileSkipped:
			res.SkippedFiles = append(res.SkippedFiles, rel)
		}
		return nil
	}
	write := func(rel string, data []byte) error {
		return emit(rel, data, 0o600, opts.Force)
	}

	targets := []string{t}
	if t == "all" {
		targets = []string{"agentskills", "codex", "claude", "copilot", "github-actions", "gitlab", "grok-build"}
	}

	for _, cur := range targets {
		_, hasSkills := targetSkillPrefix[cur]
		_, hasFiles := targetFilesForPack(cur, normPack)
		if !hasSkills && !hasFiles {
			return res, fmt.Errorf("unknown adapter target %q (valid: %s)", cur, strings.Join(ValidTargets, ", "))
		}
		if cur == "github-actions" || cur == "gitlab" || cur == "copilot" {
			minVersion := ""
			switch normPack {
			case "agent-sec", "all":
				minVersion = MinAgentSecReleaseVersion
			case "supply-chain":
				minVersion = MinSupplyChainReleaseVersion
			}
			effectiveVersion := explicitVersion
			if effectiveVersion == "" {
				effectiveVersion = DefaultReleaseVersion
			}
			if minVersion != "" && !releaseAtLeast(effectiveVersion, minVersion) {
				if explicitVersion == "" {
					return res, fmt.Errorf("CI workflow generation for --pack %s requires %s (minimum %s; default %s predates support)", normPack, versionFlag, minVersion, effectiveVersion)
				}
				return res, fmt.Errorf("%s %q predates --pack %s support (minimum %s)", versionFlag, explicitVersion, normPack, minVersion)
			}
		}
	}

	for _, cur := range targets {
		prefix, hasSkills := targetSkillPrefix[cur]
		files, _ := targetFilesForPack(cur, normPack)
		if hasSkills {
			err := fs.WalkDir(skills.FS, ".", func(path string, d fs.DirEntry, inErr error) error {
				if inErr != nil || d.IsDir() || !strings.HasSuffix(path, "SKILL.md") {
					return inErr
				}
				if path == "supply-chain-remediate/SKILL.md" && normPack != "supply-chain" && normPack != "all" {
					return nil
				}
				b, readErr := skills.FS.ReadFile(path)
				if readErr != nil {
					return readErr
				}
				return write(prefix+"/"+path, b)
			})
			if err != nil {
				return res, err
			}
		}
		releaseVersion := explicitVersion
		if releaseVersion == "" {
			releaseVersion = DefaultReleaseVersion
		}
		packCopy := packTemplateValues(cur, normPack)
		replacer := strings.NewReplacer(
			"__LATIS_REPO__", DefaultReleaseRepo,
			"__LATIS_VERSION__", releaseVersion,
			"__LATIS_CHECKSUMS_FILE__", checksumFileForReleaseVersion(releaseVersion),
			"__LATIS_DIFF_FLAGS__", diffFlags,
			"__LATIS_PACK__", normPack,
			"__LATIS_SCAN_FLAGS__", packCopy.scanFlags,
			"__LATIS_PLAN_FLAGS__", packCopy.planFlags,
			"__LATIS_PACK_SCOPE__", packCopy.scopeLabel,
			"__LATIS_PACK_FOCUS__", packCopy.focus,
			"__LATIS_PACK_GUARDRAILS__", packCopy.guardrails,
			"__LATIS_REVIEW_SKILLS__", packCopy.reviewSkills,
			"__LATIS_REMEDIATE_SKILLS__", packCopy.remediateSkills,
			"__LATIS_AUDIT_SKILLS__", packCopy.auditSkills,
			"__LATIS_REMEDIATE_AND_REVIEW_SKILLS__", packCopy.remediateAndReviewSkills,
			"__LATIS_VERIFY_STEP__", packCopy.verifyCmd,
			"__LATIS_DEPLOYED_VERIFY_NOTE__", packCopy.deployedVerifyNote,
		)
		for _, fm := range files {
			raw, err := templateFS.ReadFile(fm.tmpl)
			if err != nil {
				return res, err
			}
			rendered := replacer.Replace(string(raw))
			if wf, ok := workflowReplacers[normPack]; ok && (cur == "github-actions" || cur == "gitlab") {
				rendered = wf.Replace(rendered)
			}
			if (normPack == "supply-chain" || normPack == "all") && strings.HasSuffix(fm.tmpl, ".yml") {
				rendered = supplyChainWorkflowPins.Replace(rendered)
			}
			if err := write(fm.dest, []byte(rendered)); err != nil {
				return res, err
			}
		}
	}

	if opts.Hooks {
		hookReplacer := strings.NewReplacer(
			"__LATIS_DIFF_FLAGS__", diffFlags,
			"__LATIS_PACK__", normPack,
		)
		hookRaw, hookReadErr := templateFS.ReadFile("templates/hook-pre-commit-verify.sh")
		if hookReadErr != nil {
			return res, hookReadErr
		}
		hookDst := filepath.Join(repoRoot, filepath.FromSlash(hookScriptPath))
		if writeErr := emit(hookScriptPath, []byte(hookReplacer.Replace(string(hookRaw))), 0o750, opts.Force); writeErr != nil {
			return res, writeErr
		}
		if !slices.Contains(res.SkippedFiles, hookScriptPath) {
			if info, statErr := os.Lstat(hookDst); statErr == nil && info.Mode().IsRegular() && info.Mode()&0o100 != 0 {
				res.HookActivationHint = hookActivationHint
			}
		}
		mcpRaw, mcpReadErr := templateFS.ReadFile("templates/mcp-config.json")
		if mcpReadErr != nil {
			return res, mcpReadErr
		}
		mcpRendered := []byte(hookReplacer.Replace(string(mcpRaw)))
		if writeErr := write(".latis/mcp.example.json", mcpRendered); writeErr != nil {
			return res, writeErr
		}
		// .mcp.json holds the user's other MCP servers, so Force never applies to it.
		if writeErr := emit(".mcp.json", mcpRendered, 0o600, false); writeErr != nil {
			return res, writeErr
		}
	}

	return res, nil
}

type fileOutcome int

const (
	fileWritten fileOutcome = iota
	fileUnchanged
	fileSkipped
)

func writeGenerated(dst string, data []byte, mode os.FileMode, force bool) (fileOutcome, error) {
	info, err := os.Lstat(dst)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if mkErr := os.MkdirAll(filepath.Dir(dst), 0o750); mkErr != nil {
			return fileSkipped, mkErr
		}
	case err != nil:
		return fileSkipped, err
	case !info.Mode().IsRegular():
		// Writing through a symlink could modify a file outside the repository.
		if force {
			return fileSkipped, fmt.Errorf("refusing to overwrite %s: not a regular file", dst)
		}
		return fileSkipped, nil
	default:
		existing, readErr := os.ReadFile(dst)
		if readErr != nil {
			return fileSkipped, readErr
		}
		if bytes.Equal(existing, data) {
			if mode&0o100 != 0 && info.Mode()&0o100 == 0 {
				if !force {
					return fileSkipped, nil
				}
				if chmodErr := os.Chmod(dst, mode); chmodErr != nil {
					return fileSkipped, chmodErr
				}
				return fileWritten, nil
			}
			return fileUnchanged, nil
		}
		if !force {
			return fileSkipped, nil
		}
	}
	if err := os.WriteFile(dst, data, mode); err != nil {
		return fileSkipped, err
	}
	if err := os.Chmod(dst, mode); err != nil {
		return fileSkipped, err
	}
	return fileWritten, nil
}

// workflowReplacers rename the hardening CI templates for the packs that share their structure.
var workflowReplacers = map[string]*strings.Replacer{
	"agent-sec": strings.NewReplacer(
		"name: Latis Hardening PR Gate", "name: Latis Agent-Sec PR Gate",
		"Run deterministic hardening posture-delta gate", "Run deterministic agent-sec posture-delta gate",
		"latis-hardening", "latis-agent-sec",
	),
	"supply-chain": strings.NewReplacer(
		"name: Latis Hardening PR Gate", "name: Latis Supply Chain PR Gate",
		"Run deterministic hardening posture-delta gate", "Run deterministic supply-chain posture-delta gate",
		"latis-hardening", "latis-supply-chain",
	),
	"all": strings.NewReplacer(
		"name: Latis Hardening PR Gate", "name: Latis Security PR Gate",
		"Run deterministic hardening posture-delta gate", "Run deterministic security posture-delta gate",
		"latis-hardening", "latis-security",
	),
}

// Pin workflow dependencies for the packs that enforce immutable references.
var supplyChainWorkflowPins = strings.NewReplacer(
	"actions/checkout@v7", "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
	"actions/github-script@v7", "actions/github-script@f28e40c7f34bde8b3046d885e986cb6290c5673b # v7.1.0",
	"github/codeql-action/upload-sarif@v4", "github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4",
	"image: alpine:3.22", "image: alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f",
	"permissions:\n  contents: read\n  pull-requests: write\n  security-events: write\n", "permissions:\n  contents: read\n",
	"on:\n  workflow_dispatch:\n\nenv:", "on:\n  workflow_dispatch:\n\npermissions:\n  contents: read\n\nenv:",
	"-gate:\n    runs-on:", "-gate:\n    permissions:\n      contents: read\n      pull-requests: write\n      security-events: write\n    runs-on:",
)

type releaseSemver struct {
	major, minor, patch int
	prerelease          string
}

func parseReleaseSemver(raw string) (releaseSemver, bool) {
	v := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	core, pre, hasDash := strings.Cut(v, "-")
	if hasDash && pre == "" {
		return releaseSemver{}, false
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return releaseSemver{}, false
	}
	var nums [3]int
	for i, part := range parts {
		if part == "" {
			return releaseSemver{}, false
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return releaseSemver{}, false
		}
		nums[i] = n
	}
	return releaseSemver{major: nums[0], minor: nums[1], patch: nums[2], prerelease: pre}, true
}

func compareReleasePrerelease(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return 1
	}
	if b == "" {
		return -1
	}
	aSegs := strings.Split(a, ".")
	bSegs := strings.Split(b, ".")
	for i := 0; i < len(aSegs) && i < len(bSegs); i++ {
		if aSegs[i] == bSegs[i] {
			continue
		}
		an, aErr := strconv.Atoi(aSegs[i])
		bn, bErr := strconv.Atoi(bSegs[i])
		aNum := aErr == nil && an >= 0
		bNum := bErr == nil && bn >= 0
		if aNum && bNum {
			if an < bn {
				return -1
			}
			return 1
		}
		if aNum {
			return -1
		}
		if bNum {
			return 1
		}
		if aSegs[i] < bSegs[i] {
			return -1
		}
		return 1
	}
	if len(aSegs) < len(bSegs) {
		return -1
	}
	return 1
}

func releaseAtLeast(ver, minVer string) bool {
	got, ok := parseReleaseSemver(ver)
	if !ok {
		return false
	}
	want, ok := parseReleaseSemver(minVer)
	if !ok {
		return false
	}
	if got.major != want.major {
		return got.major > want.major
	}
	if got.minor != want.minor {
		return got.minor > want.minor
	}
	if got.patch != want.patch {
		return got.patch > want.patch
	}
	return compareReleasePrerelease(got.prerelease, want.prerelease) >= 0
}

func checksumFileForReleaseVersion(ver string) string {
	if releaseAtLeast(ver, minSHA256SumsReleaseVersion) {
		return "SHA256SUMS.txt"
	}
	return "checksums.txt"
}

func targetFilesForPack(target, normPack string) ([]fileMapping, bool) {
	gate := map[string]string{"hardening": "hardening", "agent-sec": "agent-sec", "supply-chain": "supply-chain", "all": "security"}[normPack]
	if gate != "" {
		switch target {
		case "github-actions":
			return []fileMapping{{tmpl: "templates/github-actions-hardening-gate.yml", dest: ".github/workflows/latis-" + gate + "-gate.yml"}}, true
		case "gitlab":
			return []fileMapping{{tmpl: "templates/gitlab-hardening-gate.yml", dest: ".gitlab/latis-" + gate + "-gate.yml"}}, true
		}
	}
	files, ok := targetFiles[target]
	return files, ok
}

type packTemplateCopy struct {
	scanFlags                string
	planFlags                string
	scopeLabel               string
	focus                    string
	guardrails               string
	reviewSkills             string
	remediateSkills          string
	auditSkills              string
	remediateAndReviewSkills string
	verifyCmd                string
	deployedVerifyNote       string
}

func targetSkillDir(curTarget string) string {
	if prefix, ok := targetSkillPrefix[curTarget]; ok {
		return prefix
	}
	return ".agents/skills"
}

func formatSkillRefs(prefix string, names ...string) string {
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = "`" + prefix + "/" + n + "/SKILL.md`"
	}
	return strings.Join(parts, " and ")
}

const (
	agentSecFocus         = "MCP and coding-agent remote transport TLS, hardcoded secrets in agent configs, sandbox and auto-approval boundaries, confined repository path scopes, CI workflow triggers and permissions, and strict .latis/agent-policy.json non-expansion"
	supplyChainFocus      = "immutable references for CI actions and container images, job-scoped token permissions, verified remote artifacts, managed credentials, and registry certificate validation"
	supplyChainGuardrails = "Verify pins against the intended publisher. Keep writes scoped to the jobs that need them, preserve verification on downloaded artifacts, and avoid exposing credentials in source or reports."
	agentSecGuardrails    = "Do not enable unencrypted remote MCP transports, commit inline credentials in agent configs, weaken sandbox or approval boundaries, widen filesystem scopes or .latis/agent-policy.json permissions, expose privileged CI triggers to untrusted inputs, or add inline exemptions to bypass a failing gate."
)

func packTemplateValues(curTarget, normPack string) packTemplateCopy {
	skillDir := targetSkillDir(curTarget)
	switch normPack {
	case "hardening":
		return packTemplateCopy{
			scanFlags:                " --pack hardening",
			planFlags:                " --pack hardening",
			scopeLabel:               "security hardening",
			focus:                    "WAF and rate-limiting on edge listeners, mTLS/least-privilege IAM and restricted ingress CIDRs, strict OpenAPI schemas and HTTPS transport, live exposure drift, and masking exemptions",
			guardrails:               "Do not remove WAF or rate-limiting controls, weaken mTLS/IAM/ingress restrictions, relax OpenAPI schemas or HTTPS transport, or add inline exemptions to bypass a failing gate. Do not dismiss newly added permissive handlers or policies because no route exposes them yet.",
			reviewSkills:             formatSkillRefs(skillDir, "hardening-remediate"),
			remediateSkills:          formatSkillRefs(skillDir, "hardening-remediate"),
			auditSkills:              formatSkillRefs(skillDir, "hardening-remediate"),
			remediateAndReviewSkills: formatSkillRefs(skillDir, "hardening-remediate"),
			verifyCmd:                "latis scan . --pack hardening --fail-on-error",
			deployedVerifyNote:       " For deployed endpoints, run `latis probe --discover . --pack hardening --fail-on-error`.",
		}
	case "agent-sec":
		return packTemplateCopy{
			scanFlags:                " --pack agent-sec",
			planFlags:                " --pack agent-sec",
			scopeLabel:               "agent security",
			focus:                    agentSecFocus,
			guardrails:               agentSecGuardrails,
			reviewSkills:             formatSkillRefs(skillDir, "agent-sec-remediate"),
			remediateSkills:          formatSkillRefs(skillDir, "agent-sec-remediate"),
			auditSkills:              formatSkillRefs(skillDir, "agent-sec-remediate"),
			remediateAndReviewSkills: formatSkillRefs(skillDir, "agent-sec-remediate"),
			verifyCmd:                "latis scan . --pack agent-sec --fail-on-error",
			deployedVerifyNote:       "",
		}
	case "supply-chain":
		skill := formatSkillRefs(skillDir, "supply-chain-remediate")
		return packTemplateCopy{
			scanFlags:                " --pack supply-chain",
			planFlags:                " --pack supply-chain",
			scopeLabel:               "supply-chain security",
			focus:                    supplyChainFocus,
			guardrails:               supplyChainGuardrails,
			reviewSkills:             skill,
			remediateSkills:          skill,
			auditSkills:              skill,
			remediateAndReviewSkills: skill,
			verifyCmd:                "latis scan . --pack supply-chain --fail-on-error",
		}
	case "all":
		return packTemplateCopy{
			scanFlags:                " --pack all",
			planFlags:                " --pack all",
			scopeLabel:               "PQC, security hardening, and agent security plus supply-chain security",
			focus:                    "hybrid PQC downgrades, indirect TLS/group constants, computed OIDs, cross-file runtime mismatches, WAF and rate-limiting, mTLS/IAM/ingress controls, strict OpenAPI schemas and HTTPS, live exposure drift, masking exemptions, " + agentSecFocus + ", and " + supplyChainFocus,
			guardrails:               "Do not downgrade existing hybrid post-quantum key exchange, introduce new quantum-vulnerable signing or key exchange on production paths, remove WAF or rate-limiting controls, weaken mTLS/IAM/ingress restrictions, relax OpenAPI schemas or HTTPS transport, or add masking exemptions to bypass a failing gate. Do not dismiss newly added quantum-vulnerable signing helpers or permissive policies because no route exposes them yet. " + agentSecGuardrails + " " + supplyChainGuardrails,
			reviewSkills:             formatSkillRefs(skillDir, "pqc-review", "hardening-remediate", "agent-sec-remediate", "supply-chain-remediate"),
			remediateSkills:          formatSkillRefs(skillDir, "pqc-remediate", "hardening-remediate", "agent-sec-remediate", "supply-chain-remediate"),
			auditSkills:              formatSkillRefs(skillDir, "pqc-audit", "hardening-remediate", "agent-sec-remediate", "supply-chain-remediate"),
			remediateAndReviewSkills: formatSkillRefs(skillDir, "pqc-remediate", "pqc-review", "hardening-remediate", "agent-sec-remediate", "supply-chain-remediate"),
			verifyCmd:                "latis scan . --pack all --fail-on-error && latis verify",
			deployedVerifyNote:       " For deployed endpoints, run `latis probe --discover . --pack all --fail-on-error`.",
		}
	default:
		return packTemplateCopy{
			scanFlags:                "",
			planFlags:                "",
			scopeLabel:               "post-quantum cryptography",
			focus:                    "indirect TLS or group constants, computed OIDs, cross-file wrappers, runtime version mismatches, and masking exemptions",
			guardrails:               "Do not downgrade existing hybrid post-quantum key exchange, introduce new quantum-vulnerable signing or key exchange on production paths, or add masking exemptions to bypass a failing gate. Do not dismiss newly added quantum-vulnerable signing helpers because no HTTP route calls them yet.",
			reviewSkills:             formatSkillRefs(skillDir, "pqc-review"),
			remediateSkills:          formatSkillRefs(skillDir, "pqc-remediate"),
			auditSkills:              formatSkillRefs(skillDir, "pqc-audit"),
			remediateAndReviewSkills: formatSkillRefs(skillDir, "pqc-remediate", "pqc-review"),
			verifyCmd:                "latis verify",
			deployedVerifyNote:       "",
		}
	}
}

func diffFlagsForPack(pack string) (string, string, error) {
	switch strings.ToLower(strings.TrimSpace(pack)) {
	case "", "pqc":
		return "pqc", "--fail-on-compat", nil
	case "hardening":
		return "hardening", "--pack hardening", nil
	case "agent-sec":
		return "agent-sec", "--pack agent-sec", nil
	case "supply-chain":
		return "supply-chain", "--pack supply-chain", nil
	case "all":
		return "all", "--pack all --fail-on-compat", nil
	default:
		return "", "", fmt.Errorf("unknown adapter pack %q (valid: pqc, hardening, agent-sec, supply-chain, all)", pack)
	}
}
