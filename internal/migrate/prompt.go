package migrate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/skills"
)

const repoPromptRelPath = ".latis/prompts/remediate.md"

// PromptLayers holds the resolved prose skill and optional user prompt overrides.
type PromptLayers struct {
	EmbeddedSkill    string
	HardeningSkill   string
	AgentSecSkill    string
	SupplyChainSkill string
	RepoOverride     string
	RepoPath         string
	FileOverride     string
	FilePath         string
}

// LoadPromptLayers reads the embedded pqc-remediate skill, auto-layers .latis/prompts/remediate.md
// when present in repoRoot, and loads explicit --prompt-file when provided.
func LoadPromptLayers(repoRoot, promptFile string) (PromptLayers, error) {
	skillBytes, err := skills.FS.ReadFile("pqc-remediate/SKILL.md")
	if err != nil {
		return PromptLayers{}, fmt.Errorf("read embedded pqc-remediate skill: %w", err)
	}
	layers := PromptLayers{
		EmbeddedSkill: strings.TrimSpace(string(skillBytes)),
	}
	return loadPromptOverrides(repoRoot, promptFile, layers)
}

func loadPromptLayersForPack(repoRoot, promptFile string, pack model.PackID) (PromptLayers, error) {
	if pack == "" || pack == model.PackPQC {
		return LoadPromptLayers(repoRoot, promptFile)
	}

	var layers PromptLayers
	if pack.Includes(model.PackPQC) {
		skillBytes, err := skills.FS.ReadFile("pqc-remediate/SKILL.md")
		if err != nil {
			return PromptLayers{}, fmt.Errorf("read embedded pqc-remediate skill: %w", err)
		}
		layers.EmbeddedSkill = strings.TrimSpace(string(skillBytes))
	}
	if pack.Includes(model.PackHardening) {
		skillBytes, err := skills.FS.ReadFile("hardening-remediate/SKILL.md")
		if err != nil {
			return PromptLayers{}, fmt.Errorf("read embedded hardening-remediate skill: %w", err)
		}
		layers.HardeningSkill = strings.TrimSpace(string(skillBytes))
	}
	if pack.Includes(model.PackAgentSec) {
		skillBytes, err := skills.FS.ReadFile("agent-sec-remediate/SKILL.md")
		if err != nil {
			return PromptLayers{}, fmt.Errorf("read embedded agent-sec-remediate skill: %w", err)
		}
		layers.AgentSecSkill = strings.TrimSpace(string(skillBytes))
	}
	if pack.Includes(model.PackSupplyChain) {
		skillBytes, err := skills.FS.ReadFile("supply-chain-remediate/SKILL.md")
		if err != nil {
			return PromptLayers{}, fmt.Errorf("read embedded supply-chain-remediate skill: %w", err)
		}
		layers.SupplyChainSkill = strings.TrimSpace(string(skillBytes))
	}
	return loadPromptOverrides(repoRoot, promptFile, layers)
}

func loadPromptOverrides(repoRoot, promptFile string, layers PromptLayers) (PromptLayers, error) {
	repoOverridePath := filepath.Join(repoRoot, filepath.FromSlash(repoPromptRelPath))
	if data, readErr := os.ReadFile(repoOverridePath); readErr == nil {
		layers.RepoOverride = strings.TrimSpace(string(data))
		layers.RepoPath = repoPromptRelPath
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return PromptLayers{}, fmt.Errorf("read %s: %w", repoOverridePath, readErr)
	}

	if strings.TrimSpace(promptFile) != "" {
		data, readErr := os.ReadFile(promptFile)
		if readErr != nil {
			return PromptLayers{}, fmt.Errorf("read --prompt-file %s: %w", promptFile, readErr)
		}
		layers.FileOverride = strings.TrimSpace(string(data))
		layers.FilePath = promptFile
	}

	return layers, nil
}

// BriefInput provides deterministic factual-tier inputs for rendering a step brief.
type BriefInput struct {
	Step              plan.Step
	Scan              *model.ScanResult
	PolicyName        string
	Pack              model.PackID
	PolicyEnforcement string
	Attempt           int
	MaxAttempts       int
	PriorTrace        *AttemptTrace
	Prompts           PromptLayers
}

// BuildStepBrief renders the factual-tier step brief with observed facts first,
// followed by deterministic gate expectations, prior failure trace (on retries),
// embedded remediation skill, and layered custom prompt overrides with contiguous section numbers.
func BuildStepBrief(in BriefInput) string {
	var b strings.Builder
	sec := 1
	writeSection := func(title string) {
		fmt.Fprintf(&b, "\n## %d. %s\n\n", sec, title)
		sec++
	}

	b.WriteString("# Latis Factual-Tier Remediation Brief\n\n")
	fmt.Fprintf(&b, "- Step ID: `%s`\n", sanitizePromptCodeSpan(in.Step.ID))
	fmt.Fprintf(&b, "- Wave: %d\n", in.Step.Wave)
	fmt.Fprintf(&b, "- Scope: `%s`\n", sanitizePromptCodeSpan(string(in.Step.Scope)))
	fmt.Fprintf(&b, "- Title: %s\n", sanitizePromptText(in.Step.Title))
	if in.Step.Branch != "" {
		fmt.Fprintf(&b, "- Branch: `%s` (base: `%s`)\n", sanitizePromptCodeSpan(in.Step.Branch), sanitizePromptCodeSpan(in.Step.BaseBranch))
	}
	if len(in.Step.DependsOn) > 0 {
		deps := make([]string, len(in.Step.DependsOn))
		for i, dep := range in.Step.DependsOn {
			deps[i] = sanitizePromptText(dep)
		}
		fmt.Fprintf(&b, "- Depends on: %s\n", strings.Join(deps, ", "))
	}
	if in.PolicyName != "" {
		fmt.Fprintf(&b, "- Policy: `%s`\n", sanitizePromptCodeSpan(in.PolicyName))
	}
	if isNonPQCAtomicPack(in.Pack) || in.Pack == model.PackAll {
		fmt.Fprintf(&b, "- Pack: `%s`\n", in.Pack)
	}
	if in.PolicyEnforcement != "" {
		fmt.Fprintf(&b, "- Policy enforcement: `%s`\n", sanitizePromptCodeSpan(in.PolicyEnforcement))
	}
	if in.MaxAttempts > 0 {
		fmt.Fprintf(&b, "- Attempt: %d of %d\n", in.Attempt, in.MaxAttempts)
	}

	writeSection("Hard observed findings")
	if len(in.Step.Findings) == 0 {
		b.WriteString("No pre-populated findings attached to this custom step; resolve all active Latis findings on the target files.\n")
	} else {
		for _, f := range in.Step.Findings {
			safeFile := sanitizePromptCodeSpan(f.File)
			loc := safeFile
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", safeFile, f.Line)
			}
			posture := formatBriefFindingPosture(f, in.Pack)
			if posture != "" {
				fmt.Fprintf(&b, "- `%s` [%s / %s / %s] `%s`: %s\n",
					loc, sanitizePromptText(string(f.RuleID)), sanitizePromptText(string(f.Severity)), sanitizePromptText(posture), sanitizePromptCodeSpan(string(f.Fingerprint)), sanitizePromptText(f.Message))
			} else {
				fmt.Fprintf(&b, "- `%s` [%s / %s] `%s`: %s\n",
					loc, sanitizePromptText(string(f.RuleID)), sanitizePromptText(string(f.Severity)), sanitizePromptCodeSpan(string(f.Fingerprint)), sanitizePromptText(f.Message))
			}
			if f.Remediation != "" {
				fmt.Fprintf(&b, "  - Required direction: %s\n", sanitizePromptText(f.Remediation))
			}
		}
	}

	writeSection("Cross-file runtime constraints and control cases")
	runtimeFacts := extractRuntimeConstraints(in.Scan)
	if len(runtimeFacts) == 0 {
		b.WriteString("- No active cross-file runtime pin or compatibility conflicts detected in the repository.\n")
	} else {
		for _, line := range runtimeFacts {
			fmt.Fprintf(&b, "- %s\n", line)
		}
	}
	controls, heading := extractControlCasesForPack(in.Scan, in.Step.Files, in.Pack)
	if len(controls) > 0 {
		b.WriteString("\n" + heading + "\n")
		for _, c := range controls {
			fmt.Fprintf(&b, "- %s\n", c)
		}
	}

	writeSection("Target files")
	for _, f := range in.Step.Files {
		fmt.Fprintf(&b, "- `%s`\n", sanitizePromptCodeSpan(f))
	}

	writeSection("Control-case diff and adversarial verification expectations")
	if in.Step.BaseBranch != "" {
		safeBranch := sanitizePromptCodeSpan(in.Step.Branch)
		safeBase := sanitizePromptCodeSpan(in.Step.BaseBranch)
		fmt.Fprintf(&b, "- Stay on branch `%s`; do not switch branches, detach HEAD, or mutate `%s`.\n", safeBranch, safeBase)
		switch in.Pack {
		case model.PackHardening:
			fmt.Fprintf(&b, "- `latis diff . --range %s..HEAD --pack hardening` must return `PASS` with 0 regressions.\n", safeBase)
		case model.PackAgentSec:
			fmt.Fprintf(&b, "- `latis diff . --range %s..HEAD --pack agent-sec` must return `PASS` with 0 regressions and no `.latis/agent-policy.json` permission expansion.\n", safeBase)
		case model.PackSupplyChain:
			fmt.Fprintf(&b, "- `latis diff . --range %s..HEAD --pack supply-chain` must return `PASS` with 0 regressions.\n", safeBase)
		case model.PackAll:
			fmt.Fprintf(&b, "- `latis diff . --range %s..HEAD --pack all --fail-on-compat` must return `PASS` with 0 regressions and 0 cross-file runtime compatibility issues.\n", safeBase)
		default:
			fmt.Fprintf(&b, "- `latis diff . --range %s..HEAD --fail-on-compat` must return `PASS` with 0 regressions and 0 cross-file runtime compatibility issues.\n", safeBase)
		}
	}
	b.WriteString("- Edit only the target files listed above (and directly paired lockfiles for runtime-floor steps); out-of-scope edits, test-file modifications, and file deletions are rejected.\n")
	switch in.Pack {
	case model.PackHardening:
		b.WriteString("- Target files must remain present, regular, non-empty files with positive hardening posture; deleting, blanking, renaming, or symlinking targets is rejected.\n")
	case model.PackAgentSec:
		b.WriteString("- Target files must remain present, regular, non-empty files with least-privilege agent security posture; deleting, blanking, renaming, symlinking targets, or expanding `.latis/agent-policy.json` is rejected.\n")
	case model.PackSupplyChain:
		b.WriteString("- Target files must remain present, regular, non-empty files. Preserve the CI or build behavior and verify each new immutable reference.\n")
	case model.PackAll:
		b.WriteString("- Target files must remain present, regular, non-empty files with positive post-quantum and hardening posture; deleting, blanking, renaming, or symlinking targets is rejected.\n")
	default:
		b.WriteString("- Target files must remain present, regular, non-empty files with positive post-quantum or compliant stopgap posture; deleting, blanking, renaming, or symlinking targets is rejected.\n")
	}
	b.WriteString("- All target findings listed in Section 1 must be resolved in a fresh deterministic `latis scan`.\n")
	b.WriteString("- Masking exemptions (`pqc-exempt:`, `latis-exempt:`, or edits to `.latis/feedback.json` or `.latis/audit-state.json`) are deterministically rejected.\n")
	if len(in.Step.VerifyCmds) > 0 {
		b.WriteString("- Required verification commands:\n")
		for _, cmd := range in.Step.VerifyCmds {
			fmt.Fprintf(&b, "  - `%s`\n", sanitizePromptCodeSpan(cmd))
		}
	}

	if in.PriorTrace != nil && !in.PriorTrace.Passed {
		writeSection("Prior attempt deterministic failure trace (resolve these constraints)")
		fmt.Fprintf(&b, "- Previous attempt: %d\n", in.PriorTrace.Attempt)
		if in.PriorTrace.FailureFingerprint != "" {
			fmt.Fprintf(&b, "- Failure fingerprint: `%s` (repeating the identical failure triggers immediate plateau stop)\n", sanitizePromptCodeSpan(in.PriorTrace.FailureFingerprint))
		}
		if in.PriorTrace.AgentError != "" {
			fmt.Fprintf(&b, "- Runner error: %s\n", sanitizePromptText(in.PriorTrace.AgentError))
		}
		for _, chk := range in.PriorTrace.Checks {
			if chk.Passed {
				continue
			}
			fmt.Fprintf(&b, "- Failed check `%s`", sanitizePromptCodeSpan(chk.Name))
			if chk.Command != "" {
				fmt.Fprintf(&b, " (`%s`)", sanitizePromptCodeSpan(chk.Command))
			}
			b.WriteString(":\n")
			if chk.Error != "" {
				fmt.Fprintf(&b, "  - Error: %s\n", sanitizePromptText(chk.Error))
			}
			for _, f := range chk.Findings {
				safeFile := sanitizePromptCodeSpan(f.File)
				loc := safeFile
				if f.Line > 0 {
					loc = fmt.Sprintf("%s:%d", safeFile, f.Line)
				}
				fmt.Fprintf(&b, "  - Finding `%s` at `%s`: %s\n", sanitizePromptCodeSpan(string(f.RuleID)), loc, sanitizePromptText(f.Message))
			}
			if chk.Output != "" {
				trimmedOut := sanitizePromptMultiline(truncateText(chk.Output, 2048))
				fence := safeMarkdownFence(trimmedOut)
				fmt.Fprintf(&b, "  - Output:\n%s\n%s\n%s\n", fence, trimmedOut, fence)
			}
		}
	}

	if in.Prompts.EmbeddedSkill != "" {
		writeSection("Embedded remediation skill (`skills/pqc-remediate/SKILL.md`)")
		b.WriteString(in.Prompts.EmbeddedSkill)
		b.WriteString("\n")
	}

	if in.Prompts.HardeningSkill != "" {
		writeSection("Embedded hardening remediation skill (`skills/hardening-remediate/SKILL.md`)")
		b.WriteString(in.Prompts.HardeningSkill)
		b.WriteString("\n")
	}

	if in.Prompts.AgentSecSkill != "" {
		writeSection("Embedded agent-security remediation skill (`skills/agent-sec-remediate/SKILL.md`)")
		b.WriteString(in.Prompts.AgentSecSkill)
		b.WriteString("\n")
	}

	if in.Prompts.SupplyChainSkill != "" {
		writeSection("Embedded supply-chain remediation skill (`skills/supply-chain-remediate/SKILL.md`)")
		b.WriteString(in.Prompts.SupplyChainSkill)
		b.WriteString("\n")
	}
	if in.Prompts.RepoOverride != "" {
		writeSection(fmt.Sprintf("Repository prompt override (`%s`)", sanitizePromptCodeSpan(in.Prompts.RepoPath)))
		b.WriteString(in.Prompts.RepoOverride)
		b.WriteString("\n")
	}

	if in.Prompts.FileOverride != "" {
		writeSection(fmt.Sprintf("Explicit prompt override (`%s`)", sanitizePromptCodeSpan(in.Prompts.FilePath)))
		b.WriteString(in.Prompts.FileOverride)
		b.WriteString("\n")
	}

	return b.String()
}

func extractRuntimeConstraints(scan *model.ScanResult) []string {
	if scan == nil {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	for _, f := range scan.ActiveFindings {
		if f.RuleID != policy.RuleDepFloor && f.RuleID != policy.RuleCompatMismatch {
			continue
		}
		safeFile := sanitizePromptCodeSpan(f.File)
		loc := safeFile
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", safeFile, f.Line)
		}
		entry := fmt.Sprintf("`%s` (`%s`): %s", loc, sanitizePromptCodeSpan(string(f.RuleID)), sanitizePromptText(f.Message))
		if !seen[entry] {
			seen[entry] = true
			out = append(out, entry)
		}
	}
	sort.Strings(out)
	return out
}

func extractControlCasesForPack(scan *model.ScanResult, stepFiles []string, pack model.PackID) ([]string, string) {
	if scan == nil {
		return nil, ""
	}
	stepSet := map[string]bool{}
	for _, f := range stepFiles {
		stepSet[f] = true
	}
	collectPQC := func() []string {
		byFile := map[string][]string{}
		for _, a := range scan.Assets {
			if a.Posture != model.PosturePQCReady {
				continue
			}
			if stepSet[a.File] || strings.HasPrefix(a.File, "tls://") || strings.HasPrefix(a.File, "ssh://") {
				continue
			}
			byFile[sanitizePromptCodeSpan(a.File)] = append(byFile[sanitizePromptCodeSpan(a.File)], sanitizePromptText(a.Name))
		}
		files := make([]string, 0, len(byFile))
		for f := range byFile {
			files = append(files, f)
		}
		sort.Strings(files)
		out := make([]string, 0, len(files))
		for _, f := range files {
			names := uniqueStrings(byFile[f])
			out = append(out, fmt.Sprintf("`%s` (%s)", f, strings.Join(names, ", ")))
		}
		return out
	}
	collectHardening := func() []string {
		if len(scan.HardeningControls) == 0 {
			return nil
		}
		files := make([]string, 0, len(scan.HardeningControls))
		for f := range scan.HardeningControls {
			if stepSet[f] || strings.HasPrefix(f, "tls://") || strings.HasPrefix(f, "ssh://") {
				continue
			}
			files = append(files, f)
		}
		sort.Strings(files)
		out := make([]string, 0, len(files))
		for _, f := range files {
			rawKeys := scan.HardeningControls[f]
			safeKeys := make([]string, 0, len(rawKeys))
			for _, k := range rawKeys {
				safeKeys = append(safeKeys, sanitizePromptText(k))
			}
			out = append(out, fmt.Sprintf("`%s` (%s)", sanitizePromptCodeSpan(f), strings.Join(uniqueStrings(safeKeys), ", ")))
		}
		return out
	}

	switch pack {
	case model.PackHardening:
		return collectHardening(), "Passing hardening control-case files already present in this repository for direct comparison:"
	case model.PackAgentSec, model.PackSupplyChain:
		return nil, ""
	case model.PackAll:
		combined := append(collectPQC(), collectHardening()...)
		sort.Strings(combined)
		return combined, "Passing control-case files already present in this repository for direct comparison:"
	default:
		return collectPQC(), "Passing PQC-ready control-case files already present in this repository for direct comparison:"
	}
}

// sanitizePromptText neutralizes untrusted config/finding text interpolated into single-line
// agent brief bullets by collapsing newlines/tabs into single spaces, stripping ASCII/Unicode
// control and format characters (including ESC, NUL, bidi overrides, and Unicode tag chars),
// and neutralizing triple-backtick/tilde code fences so scanned files cannot inject directives.
func sanitizePromptText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	prevSpace := false
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t' || r == '\u2028' || r == '\u2029':
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
		case r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			continue
		default:
			b.WriteRune(r)
			prevSpace = false
		}
	}
	out := strings.TrimSpace(b.String())
	for strings.Contains(out, "```") {
		out = strings.ReplaceAll(out, "```", "` ` `")
	}
	for strings.Contains(out, "~~~") {
		out = strings.ReplaceAll(out, "~~~", "~ ~ ~")
	}
	return out
}

// sanitizePromptCodeSpan sanitizes untrusted text interpolated inside inline Markdown backtick
// spans (`...`), additionally replacing single backticks so values cannot break out of the span.
func sanitizePromptCodeSpan(s string) string {
	return strings.ReplaceAll(sanitizePromptText(s), "`", "'")
}

// sanitizePromptMultiline strips control and Unicode format (Cf) characters (such as bidi
// overrides and ANSI escapes) from multiline untrusted blocks while preserving line structure.
func sanitizePromptMultiline(s string) string {
	normalized := strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	b.Grow(len(normalized))
	for _, r := range normalized {
		switch {
		case r == '\r':
			b.WriteByte(' ')
		case r == '\u2028' || r == '\u2029':
			b.WriteByte('\n')
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isNonPQCRuleID(id model.RuleID) bool {
	if pack, ok := canonicalRulePacks[id]; ok {
		return isNonPQCAtomicPack(pack)
	}
	s := string(id)
	return strings.HasPrefix(s, "LATIS-HARD-") ||
		strings.HasPrefix(s, "LATIS-AGENT-") ||
		strings.HasPrefix(s, "LATIS-SC-") ||
		id == policy.RuleGateHardeningRegression ||
		id == policy.RuleGateAgentSecRegression || id == policy.RuleGateSupplyChainRegression
}

func formatBriefFindingPosture(f model.Finding, pack model.PackID) string {
	if f.Posture == "" {
		return ""
	}
	if f.Posture == model.PostureQuantumVulnerable &&
		(isNonPQCRuleID(f.RuleID) || isNonPQCAtomicPack(pack)) {
		return ""
	}
	return string(f.Posture)
}

func uniqueStrings(items []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, s := range items {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
