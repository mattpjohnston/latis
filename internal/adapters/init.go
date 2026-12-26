package adapters

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/skills"
)

// Default release coordinates interpolated into generated CI workflows.
const (
	DefaultReleaseRepo = "mattpjohnston/latis"
	// DefaultReleaseVersion pins default PQC workflows and setup steps to the latest
	// published GitHub release so default `latis init` never fails on an unpublished tag.
	DefaultReleaseVersion = "0.2.0-rc.1"
	// DefaultPackReleaseVersion pins --pack hardening CI gate workflows to the first
	// published release supporting --pack flags (override via InitOptions.ReleaseVersion).
	DefaultPackReleaseVersion = "0.3.0-rc.1"
	// MinAgentSecReleaseVersion is the minimum Latis release version required for
	// --pack agent-sec and --pack all CI gate workflows.
	MinAgentSecReleaseVersion = "0.3.0-rc.3"

	minSHA256SumsReleaseVersion = "0.3.0-rc.2"
)

// InitOptions configures adapter and CI workflow generation.
type InitOptions struct {
	Pack           string
	ReleaseVersion string
	Hooks          bool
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

// InitForPack generates thin, zero-duplication adapter files for target tailored to pack ("pqc", "hardening", "agent-sec", or "all").
// Hardening-only and agent-sec-only CI gates are written to dedicated workflow files so an existing PQC downgrade gate is never overwritten.
func InitForPack(repoRoot string, target string, pack string) ([]string, error) {
	return InitWithOptions(repoRoot, target, InitOptions{Pack: pack})
}

// NormalizeReleaseVersion trims whitespace and an optional leading "v" prefix, validating that a
// non-empty release version starts with [0-9A-Za-z] and contains only safe release-tag characters ([0-9A-Za-z._-]).
func NormalizeReleaseVersion(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	v := strings.TrimSpace(raw)
	v = strings.TrimPrefix(v, "v")
	if v == "" {
		return "", fmt.Errorf("invalid release version %q (must be non-empty)", raw)
	}
	first := v[0]
	isFirstAlnum := (first >= '0' && first <= '9') || (first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z')
	if !isFirstAlnum {
		return "", fmt.Errorf("invalid release version %q (must start with [0-9A-Za-z])", raw)
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		isAllowed := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '.' || c == '-' || c == '_'
		if !isAllowed {
			return "", fmt.Errorf("invalid release version %q (allowed characters: [0-9A-Za-z._-])", raw)
		}
	}
	return v, nil
}

// InitWithOptions generates thin, zero-duplication adapter files for target with pack and release-version controls.
// Default PQC workflows and copilot-setup-steps.yml stay pinned to DefaultReleaseVersion (the latest published
// GitHub release) unless ReleaseVersion is explicitly overridden, --pack hardening CI gates default to
// DefaultPackReleaseVersion, and --pack agent-sec / --pack all CI gates require an explicit ReleaseVersion >= MinAgentSecReleaseVersion.
func InitWithOptions(repoRoot string, target string, opts InitOptions) ([]string, error) {
	normPack, diffFlags, err := diffFlagsForPack(opts.Pack)
	if err != nil {
		return nil, err
	}
	explicitVersion, err := NormalizeReleaseVersion(opts.ReleaseVersion)
	if err != nil {
		return nil, err
	}

	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		t = "all"
	}

	written := []string{}
	seen := map[string]bool{}
	writeWithMode := func(rel string, data []byte, mode os.FileMode) error {
		if seen[rel] {
			return nil
		}
		seen[rel] = true
		dst := filepath.Join(repoRoot, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, mode); err != nil {
			return err
		}
		written = append(written, rel)
		return nil
	}
	write := func(rel string, data []byte) error {
		return writeWithMode(rel, data, 0o600)
	}

	targets := []string{t}
	if t == "all" {
		targets = []string{"agentskills", "codex", "claude", "copilot", "github-actions", "gitlab", "grok-build"}
	}

	for _, cur := range targets {
		_, hasSkills := targetSkillPrefix[cur]
		_, hasFiles := targetFilesForPack(cur, normPack)
		if !hasSkills && !hasFiles {
			return written, fmt.Errorf("unknown adapter target %q (valid: %s)", cur, strings.Join(ValidTargets, ", "))
		}
		if (cur == "github-actions" || cur == "gitlab") && (normPack == "agent-sec" || normPack == "all") {
			if explicitVersion == "" {
				return nil, fmt.Errorf("CI workflow generation for --pack %s requires --release-version (minimum %s; no published release includes agent-sec yet)", normPack, MinAgentSecReleaseVersion)
			}
			if !releaseAtLeast(explicitVersion, MinAgentSecReleaseVersion) {
				return nil, fmt.Errorf("release version %q predates --pack %s support (minimum %s)", explicitVersion, normPack, MinAgentSecReleaseVersion)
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
				b, readErr := skills.FS.ReadFile(path)
				if readErr != nil {
					return readErr
				}
				return write(prefix+"/"+path, b)
			})
			if err != nil {
				return written, err
			}
		}
		releaseVersion := releaseVersionForTarget(cur, normPack, explicitVersion)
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
				return written, err
			}
			rendered := replacer.Replace(string(raw))
			if normPack == "agent-sec" && (cur == "github-actions" || cur == "gitlab") {
				rendered = agentSecWorkflowReplacer.Replace(rendered)
			}
			if err := write(fm.dest, []byte(rendered)); err != nil {
				return written, err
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
			return written, hookReadErr
		}
		if writeErr := writeWithMode(".latis/hooks/pre-commit-verify.sh", []byte(hookReplacer.Replace(string(hookRaw))), 0o750); writeErr != nil {
			return written, writeErr
		}
		mcpRaw, mcpReadErr := templateFS.ReadFile("templates/mcp-config.json")
		if mcpReadErr != nil {
			return written, mcpReadErr
		}
		mcpRendered := []byte(hookReplacer.Replace(string(mcpRaw)))
		if writeErr := write(".latis/mcp.example.json", mcpRendered); writeErr != nil {
			return written, writeErr
		}
		// Never clobber a pre-existing user .mcp.json configuration.
		if _, statErr := os.Lstat(filepath.Join(repoRoot, ".mcp.json")); os.IsNotExist(statErr) {
			if writeErr := write(".mcp.json", mcpRendered); writeErr != nil {
				return written, writeErr
			}
		}
	}

	return written, nil
}

var agentSecWorkflowReplacer = strings.NewReplacer(
	"name: Latis Hardening PR Gate", "name: Latis Agent-Sec PR Gate",
	"Run deterministic hardening posture-delta gate", "Run deterministic agent-sec posture-delta gate",
	"latis-hardening", "latis-agent-sec",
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

func releaseVersionForTarget(curTarget, normPack, explicitVersion string) string {
	if explicitVersion != "" {
		return explicitVersion
	}
	if (curTarget == "github-actions" || curTarget == "gitlab") && normPack == "hardening" {
		return DefaultPackReleaseVersion
	}
	return DefaultReleaseVersion
}

func targetFilesForPack(target, normPack string) ([]fileMapping, bool) {
	switch normPack {
	case "hardening":
		switch target {
		case "github-actions":
			return []fileMapping{
				{tmpl: "templates/github-actions-hardening-gate.yml", dest: ".github/workflows/latis-hardening-gate.yml"},
			}, true
		case "gitlab":
			return []fileMapping{
				{tmpl: "templates/gitlab-hardening-gate.yml", dest: ".gitlab/latis-hardening-gate.yml"},
			}, true
		}
	case "agent-sec":
		switch target {
		case "github-actions":
			return []fileMapping{
				{tmpl: "templates/github-actions-hardening-gate.yml", dest: ".github/workflows/latis-agent-sec-gate.yml"},
			}, true
		case "gitlab":
			return []fileMapping{
				{tmpl: "templates/gitlab-hardening-gate.yml", dest: ".gitlab/latis-agent-sec-gate.yml"},
			}, true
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
			focus:                    "MCP and coding-agent remote transport TLS, hardcoded secrets in agent configs, sandbox and auto-approval boundaries, confined repository path scopes, CI workflow triggers and permissions, and strict .latis/agent-policy.json non-expansion",
			guardrails:               "Do not enable unencrypted remote MCP transports, commit inline credentials in agent configs, weaken sandbox or approval boundaries, widen filesystem scopes or .latis/agent-policy.json permissions, expose privileged CI triggers to untrusted inputs, or add inline exemptions to bypass a failing gate.",
			reviewSkills:             formatSkillRefs(skillDir, "hardening-remediate"),
			remediateSkills:          formatSkillRefs(skillDir, "hardening-remediate"),
			auditSkills:              formatSkillRefs(skillDir, "hardening-remediate"),
			remediateAndReviewSkills: formatSkillRefs(skillDir, "hardening-remediate"),
			verifyCmd:                "latis scan . --pack agent-sec --fail-on-error",
			deployedVerifyNote:       "",
		}
	case "all":
		return packTemplateCopy{
			scanFlags:                " --pack all",
			planFlags:                " --pack all",
			scopeLabel:               "PQC and security hardening",
			focus:                    "hybrid PQC downgrades, indirect TLS/group constants, computed OIDs, cross-file runtime mismatches, WAF and rate-limiting, mTLS/IAM/ingress controls, strict OpenAPI schemas and HTTPS, live exposure drift, and masking exemptions",
			guardrails:               "Do not downgrade existing hybrid post-quantum key exchange, introduce new quantum-vulnerable signing or key exchange on production paths, remove WAF or rate-limiting controls, weaken mTLS/IAM/ingress restrictions, relax OpenAPI schemas or HTTPS transport, or add masking exemptions to bypass a failing gate. Do not dismiss newly added quantum-vulnerable signing helpers or permissive policies because no route exposes them yet.",
			reviewSkills:             formatSkillRefs(skillDir, "pqc-review", "hardening-remediate"),
			remediateSkills:          formatSkillRefs(skillDir, "pqc-remediate", "hardening-remediate"),
			auditSkills:              formatSkillRefs(skillDir, "pqc-audit", "hardening-remediate"),
			remediateAndReviewSkills: formatSkillRefs(skillDir, "pqc-remediate", "pqc-review", "hardening-remediate"),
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
	case "all":
		return "all", "--pack all --fail-on-compat", nil
	default:
		return "", "", fmt.Errorf("unknown adapter pack %q (valid: pqc, hardening, agent-sec, all)", pack)
	}
}
