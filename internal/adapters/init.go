package adapters

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/mattpjohnston/latis/skills"
)

// Default release coordinates interpolated into generated CI workflows.
const (
	DefaultReleaseRepo = "mattpjohnston/latis"
	// DefaultReleaseVersion pins default PQC workflows and setup steps to the latest
	// published GitHub release so default `latis init` never fails on an unpublished tag.
	DefaultReleaseVersion = "0.2.0-rc.1"
	// DefaultPackReleaseVersion pins --pack hardening and --pack all CI gate workflows to the
	// first release supporting --pack flags (override via InitOptions.ReleaseVersion).
	DefaultPackReleaseVersion = "0.3.0-rc.1"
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

// InitForPack generates thin, zero-duplication adapter files for target tailored to pack ("pqc", "hardening", or "all").
// Hardening-only CI gates are written to dedicated workflow files so an existing PQC downgrade gate is never overwritten.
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
// GitHub release) unless ReleaseVersion is explicitly overridden, while --pack hardening and --pack all CI gates
// use DefaultPackReleaseVersion so they target a --pack-capable release.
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
		prefix, hasSkills := targetSkillPrefix[cur]
		files, hasFiles := targetFilesForPack(cur, normPack)
		if !hasSkills && !hasFiles {
			return written, fmt.Errorf("unknown adapter target %q (valid: %s)", cur, strings.Join(ValidTargets, ", "))
		}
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

func releaseVersionForTarget(curTarget, normPack, explicitVersion string) string {
	if explicitVersion != "" {
		return explicitVersion
	}
	if (curTarget == "github-actions" || curTarget == "gitlab") && (normPack == "hardening" || normPack == "all") {
		return DefaultPackReleaseVersion
	}
	return DefaultReleaseVersion
}

func targetFilesForPack(target, normPack string) ([]fileMapping, bool) {
	if normPack == "hardening" {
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
	case "all":
		return "all", "--pack all --fail-on-compat", nil
	default:
		return "", "", fmt.Errorf("unknown adapter pack %q (valid: pqc, hardening, all)", pack)
	}
}
