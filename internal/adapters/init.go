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
	DefaultReleaseRepo    = "mattpjohnston/latis"
	DefaultReleaseVersion = "0.3.0-rc.1"
)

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
	return InitForPack(repoRoot, target, "pqc")
}

// InitForPack generates thin, zero-duplication adapter files for target tailored to pack ("pqc", "hardening", or "all").
// Hardening-only CI gates are written to dedicated workflow files so an existing PQC downgrade gate is never overwritten.
func InitForPack(repoRoot string, target string, pack string) ([]string, error) {
	normPack, diffFlags, err := diffFlagsForPack(pack)
	if err != nil {
		return nil, err
	}

	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		t = "all"
	}

	written := []string{}
	seen := map[string]bool{}
	write := func(rel string, data []byte) error {
		if seen[rel] {
			return nil
		}
		seen[rel] = true
		dst := filepath.Join(repoRoot, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			return err
		}
		written = append(written, rel)
		return nil
	}

	targets := []string{t}
	if t == "all" {
		targets = []string{"agentskills", "codex", "claude", "copilot", "github-actions", "gitlab", "grok-build"}
	}

	replacer := strings.NewReplacer(
		"__LATIS_REPO__", DefaultReleaseRepo,
		"__LATIS_VERSION__", DefaultReleaseVersion,
		"__LATIS_DIFF_FLAGS__", diffFlags,
	)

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

	return written, nil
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
