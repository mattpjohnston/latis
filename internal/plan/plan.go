package plan

import (
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// Scope identifies whether a remediation step targets repository code, cloud IaC, or live infrastructure.
type Scope string

// Supported Scope values.
const (
	ScopeRepoRuntime     Scope = "repo-runtime"
	ScopeRepoKEX         Scope = "repo-kex"
	ScopeCloudIaC        Scope = "cloud-iac"
	ScopeRepoAuth        Scope = "repo-auth"
	ScopeRepoHardening   Scope = "repo-hardening"
	ScopeRepoAgentSec    Scope = "repo-agent-sec"
	ScopeRepoSupplyChain Scope = "repo-supply-chain"
	ScopeLiveInfra       Scope = "live-infra"
)

// Step describes one bounded, dependency-ordered remediation unit (a stacked PR or infra rollout step).
type Step struct {
	ID           string          `json:"id"`
	Wave         int             `json:"wave"`
	Scope        Scope           `json:"scope"`
	Title        string          `json:"title"`
	Branch       string          `json:"branch,omitempty"`
	BaseBranch   string          `json:"base_branch,omitempty"`
	DependsOn    []string        `json:"depends_on"`
	Files        []string        `json:"files"`
	Rules        []model.RuleID  `json:"rules"`
	FindingCount int             `json:"finding_count"`
	Findings     []model.Finding `json:"findings"`
	VerifyCmds   []string        `json:"verify_cmds"`
}

// Plan holds a deterministic wave-ordered remediation stack derived from a ScanResult.
type Plan struct {
	Repo             string       `json:"repo"`
	Policy           string       `json:"policy"`
	Pack             model.PackID `json:"pack,omitempty"`
	CommitSHA        string       `json:"commit_sha,omitempty"`
	WorkingTreeDirty bool         `json:"working_tree_dirty,omitempty"`
	BaseBranch       string       `json:"base_branch"`
	SizeSkipped      int          `json:"size_skipped,omitempty"`
	SizeSkippedFiles []string     `json:"size_skipped_files,omitempty"`
	TotalFindings    int          `json:"total_findings"`
	TotalSteps       int          `json:"total_steps"`
	Steps            []Step       `json:"steps"`
}

type bucketDef struct {
	id     string
	wave   int
	scope  Scope
	title  string
	branch string
}

var canonicalBuckets = []bucketDef{
	{id: "w1-runtime-floors", wave: 1, scope: ScopeRepoRuntime, title: "Upgrade runtime, container, and dependency PQC floors", branch: "pqc/w1-runtime-floors"},
	{id: "w1-harden-access", wave: 1, scope: ScopeRepoHardening, title: "Harden permissive ingress, wildcard IAM, and mTLS/auth controls", branch: "harden/w1-access-controls"},
	{id: "w1-agent-sec", wave: 1, scope: ScopeRepoAgentSec, title: "Harden coding-agent, MCP, and CI workflow security boundaries", branch: "agent-sec/w1-agent-boundaries"},
	{id: "w1-supply-chain", wave: 1, scope: ScopeRepoSupplyChain, title: "Secure CI workflow and container supply chains", branch: "supply-chain/w1-ci-and-builds"},
	{id: "w2-tls-go", wave: 2, scope: ScopeRepoKEX, title: "Upgrade Go TLS 1.3 and hybrid ML-KEM key exchange", branch: "pqc/w2-tls-go"},
	{id: "w2-tls-proxy", wave: 2, scope: ScopeRepoKEX, title: "Upgrade proxy and server TLS 1.3 ML-KEM key exchange", branch: "pqc/w2-tls-proxy"},
	{id: "w2-ssh-kex", wave: 2, scope: ScopeRepoKEX, title: "Upgrade OpenSSH KexAlgorithms to ML-KEM hybrid", branch: "pqc/w2-ssh-kex"},
	{id: "w2-cloud-iac", wave: 2, scope: ScopeCloudIaC, title: "Pin cloud and Kubernetes IaC TLS listeners to PQC policies", branch: "pqc/w2-cloud-iac"},
	{id: "w2-live-tls", wave: 2, scope: ScopeLiveInfra, title: "Enable TLS 1.3 ML-KEM hybrid KEX on live TLS endpoints"},
	{id: "w2-live-ssh", wave: 2, scope: ScopeLiveInfra, title: "Enable ML-KEM hybrid KEX on live SSH endpoints"},
	{id: "w2-harden-edge", wave: 2, scope: ScopeRepoHardening, title: "Enforce edge WAF and rate-limiting controls", branch: "harden/w2-edge-waf-ratelimit"},
	{id: "w2-harden-api-schema", wave: 2, scope: ScopeRepoHardening, title: "Enforce strict OpenAPI schema, authentication, and HTTPS transport", branch: "harden/w2-api-schema"},
	{id: "w3-repo-certs", wave: 3, scope: ScopeRepoAuth, title: "Rotate quantum-vulnerable repository certificates", branch: "pqc/w3-repo-certs"},
	{id: "w3-ssh-auth", wave: 3, scope: ScopeRepoAuth, title: "Harden OpenSSH host and user key algorithms", branch: "pqc/w3-ssh-auth"},
	{id: "w3-app-asym", wave: 3, scope: ScopeRepoAuth, title: "Migrate classical asymmetric application cryptography", branch: "pqc/w3-app-asym"},
	{id: "w3-live-certs", wave: 3, scope: ScopeLiveInfra, title: "Rotate quantum-vulnerable certificates on live TLS endpoints"},
	{id: "w3-live-ssh-auth", wave: 3, scope: ScopeLiveInfra, title: "Harden host key algorithms on live SSH endpoints"},
	{id: "w3-live-jwks", wave: 3, scope: ScopeLiveInfra, title: "Rotate classical signing keys on live JWKS and OIDC endpoints"},
	{id: "w3-live-exposure-drift", wave: 3, scope: ScopeLiveInfra, title: "Resolve live network exposure drift against declared IaC/proxy posture"},
}

// Build constructs a deterministic, dependency-ordered remediation plan from a ScanResult.
func Build(res *model.ScanResult, baseBranch string) *Plan {
	if strings.TrimSpace(baseBranch) == "" {
		baseBranch = "main"
	}
	sizeSkipped := res.SizeSkipped
	sizeSkippedFiles := slices.Clone(res.SizeSkippedFiles)
	if len(sizeSkippedFiles) > model.MaxDisclosedPaths {
		sizeSkippedFiles = sizeSkippedFiles[:model.MaxDisclosedPaths:model.MaxDisclosedPaths]
	}
	out := &Plan{
		Repo:             res.Repo,
		Policy:           res.Policy,
		Pack:             res.Pack,
		CommitSHA:        res.CommitSHA,
		WorkingTreeDirty: res.WorkingTreeDirty,
		BaseBranch:       baseBranch,
		SizeSkipped:      sizeSkipped,
		SizeSkippedFiles: sizeSkippedFiles,
		Steps:            []Step{},
	}

	grouped := map[string][]model.Finding{}
	hasWave1Dep := false
	hasCompat := false
	for _, f := range res.ActiveFindings {
		if f.RuleID == policy.RuleDepFloor {
			hasWave1Dep = true
		}
		if f.RuleID == policy.RuleCompatMismatch {
			hasCompat = true
		}
	}

	for _, f := range res.ActiveFindings {
		if f.Severity == model.SeverityNote {
			continue
		}
		bucketID := classifyFinding(f, hasWave1Dep || hasCompat)
		grouped[bucketID] = append(grouped[bucketID], f)
	}

	wave1Present := len(grouped["w1-runtime-floors"]) > 0
	hardenAccessPresent := len(grouped["w1-harden-access"]) > 0
	sshKexPresent := len(grouped["w2-ssh-kex"]) > 0
	liveTLSPresent := len(grouped["w2-live-tls"]) > 0
	liveSSHPresent := len(grouped["w2-live-ssh"]) > 0

	branchByID := map[string]string{}
	totalRepoSteps := 0
	repoDepsByID := map[string][]string{}
	for _, def := range canonicalBuckets {
		if def.branch != "" {
			branchByID[def.id] = def.branch
		}
		if len(grouped[def.id]) > 0 && def.scope != ScopeLiveInfra {
			totalRepoSteps++
			repoDepsByID[def.id] = computeDeps(def.id, wave1Present, hardenAccessPresent, sshKexPresent, liveTLSPresent, liveSSHPresent)
		}
	}
	repoChainCount := func(id string) int {
		seen := map[string]bool{id: true}
		queue := slices.Clone(repoDepsByID[id])
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if seen[cur] {
				continue
			}
			if _, isRepoStep := repoDepsByID[cur]; !isRepoStep {
				continue
			}
			seen[cur] = true
			queue = append(queue, repoDepsByID[cur]...)
		}
		return len(seen)
	}

	for _, def := range canonicalBuckets {
		findings := grouped[def.id]
		if len(findings) == 0 {
			continue
		}

		sort.Slice(findings, func(i, j int) bool {
			if findings[i].File != findings[j].File {
				return findings[i].File < findings[j].File
			}
			if findings[i].Line != findings[j].Line {
				return findings[i].Line < findings[j].Line
			}
			return findings[i].RuleID < findings[j].RuleID
		})

		files := uniqueFiles(findings)
		rules := uniqueRules(findings)
		deps := computeDeps(def.id, wave1Present, hardenAccessPresent, sshKexPresent, liveTLSPresent, liveSSHPresent)
		linkedFindings := make([]model.Finding, len(findings))
		for i, f := range findings {
			f.PlanStepID = def.id
			linkedFindings[i] = f
		}

		stepBase := ""
		if def.scope != ScopeLiveInfra {
			stepBase = baseBranch
			for _, depID := range deps {
				if depBranch := branchByID[depID]; depBranch != "" {
					stepBase = depBranch
					break
				}
			}
		}

		isFinalRepoStep := def.scope != ScopeLiveInfra && repoChainCount(def.id) == totalRepoSteps
		step := Step{
			ID:           def.id,
			Wave:         def.wave,
			Scope:        def.scope,
			Title:        def.title,
			Branch:       def.branch,
			BaseBranch:   stepBase,
			DependsOn:    deps,
			Files:        files,
			Rules:        rules,
			FindingCount: len(linkedFindings),
			Findings:     linkedFindings,
			VerifyCmds:   buildVerifyCmds(def.id, def.scope, stepBase, files, res.Policy, res.Pack, isFinalRepoStep),
		}
		out.Steps = append(out.Steps, step)
		out.TotalFindings += len(findings)
	}

	out.TotalSteps = len(out.Steps)
	return out
}

// RenderMarkdown formats a Plan as an actionable stacked-PR and infra rollout checklist.
func RenderMarkdown(p *Plan) string {
	var b strings.Builder
	title := "PQC Remediation Plan"
	switch p.Pack {
	case model.PackPQC:
		title = "PQC Remediation Plan"
	case model.PackHardening:
		title = "Security Hardening Remediation Plan"
	case model.PackAgentSec:
		title = "Agent Security Remediation Plan"
	case model.PackSupplyChain:
		title = "Supply Chain Remediation Plan"
	case model.PackAll:
		title = "Security Remediation Plan"
	default:
	}
	fmt.Fprintf(&b, "# Latis %s\n\n", title)
	switch {
	case len(p.Steps) == 0 && p.SizeSkipped > 0:
		fmt.Fprintf(&b, "Incomplete coverage: 0 steps (0 actionable findings; %d %s skipped >2 MiB)\n\n",
			p.SizeSkipped, pluralize(p.SizeSkipped, "file", "files"))
	case len(p.Steps) == 0:
		b.WriteString("Clean: 0 steps (0 actionable findings)\n\n")
	default:
		fmt.Fprintf(&b, "Action required: %d %s (%d actionable %s)\n\n",
			p.TotalSteps, pluralize(p.TotalSteps, "step", "steps"),
			p.TotalFindings, pluralize(p.TotalFindings, "finding", "findings"))
	}
	fmt.Fprintf(&b, "- Target: %s\n", safePlanSpan(p.Repo))
	fmt.Fprintf(&b, "- Policy: %s\n", safePlanSpan(p.Policy))
	if p.Pack == model.PackHardening || p.Pack == model.PackAgentSec || p.Pack == model.PackSupplyChain || p.Pack == model.PackAll {
		fmt.Fprintf(&b, "- Pack: %s\n", safePlanSpan(string(p.Pack)))
	}
	fmt.Fprintf(&b, "- Base branch: %s\n", safePlanSpan(p.BaseBranch))
	switch {
	case p.CommitSHA != "" && p.WorkingTreeDirty:
		fmt.Fprintf(&b, "- Revision: %s (working tree dirty)\n", safePlanSpan(p.CommitSHA))
	case p.CommitSHA != "":
		fmt.Fprintf(&b, "- Revision: %s\n", safePlanSpan(p.CommitSHA))
	case p.WorkingTreeDirty:
		b.WriteString("- Revision: uncommitted (working tree dirty)\n")
	}
	if p.SizeSkipped > 0 {
		fmt.Fprintf(&b, "- Skipped (>2 MiB): %s\n", formatPlanSkippedFiles(p.SizeSkippedFiles, p.SizeSkipped))
	}
	fmt.Fprintf(&b, "- Planned steps: %d (%d actionable findings)\n\n", p.TotalSteps, p.TotalFindings)

	if len(p.Steps) == 0 {
		if p.SizeSkipped > 0 {
			fmt.Fprintf(&b, "Warning: %d %s exceeded the 2 MiB static scan limit and could not be verified.\n",
				p.SizeSkipped, pluralize(p.SizeSkipped, "file", "files"))
		} else {
			b.WriteString("No actionable remediation steps required.\n")
		}
		return b.String()
	}

	b.WriteString("| Wave | Step | Depends on | Findings |\n")
	b.WriteString("| --- | --- | --- | --- |\n")
	for _, s := range p.Steps {
		depsCol := "none"
		if len(s.DependsOn) > 0 {
			depsCol = strings.Join(formatTableCodeList(sanitizePlanItems(s.DependsOn)), ", ")
		}
		fmt.Fprintf(&b, "| %d | %s | %s | %d |\n",
			s.Wave, mdTableCodeSpan(model.SanitizeDisplayText(s.ID)), depsCol, s.FindingCount)
	}

	for _, s := range p.Steps {
		fmt.Fprintf(&b, "\n## Wave %d: %s (%s)\n\n", s.Wave, safePlanLine(s.Title), safePlanSpan(s.ID))
		fmt.Fprintf(&b, "- Scope: %s\n", safePlanSpan(string(s.Scope)))
		switch {
		case s.Branch != "":
			fmt.Fprintf(&b, "- Branch: %s (base: %s)\n", safePlanSpan(s.Branch), safePlanSpan(s.BaseBranch))
		case s.Scope == ScopeLiveInfra:
			b.WriteString("- Rollout: live infrastructure\n")
		}
		if len(s.DependsOn) > 0 {
			fmt.Fprintf(&b, "- Depends on: %s\n", strings.Join(formatCodeList(sanitizePlanItems(s.DependsOn)), ", "))
		} else {
			b.WriteString("- Depends on: none\n")
		}
		fmt.Fprintf(&b, "- Targets: %s\n", strings.Join(formatCodeList(sanitizePlanItems(s.Files)), ", "))
		b.WriteString("- Findings:\n")
		for _, f := range s.Findings {
			loc := formatPlanLocation(f.File, f.Line)
			if f.Fingerprint != "" {
				fmt.Fprintf(&b, "  - **%s** (%s) %s (%s)\n", safePlanSpan(string(f.RuleID)), safePlanLine(string(f.Severity)), safePlanSpan(loc), safePlanSpan(string(f.Fingerprint)))
			} else {
				fmt.Fprintf(&b, "  - **%s** (%s) %s\n", safePlanSpan(string(f.RuleID)), safePlanLine(string(f.Severity)), safePlanSpan(loc))
			}
			if f.OccurrenceID != "" {
				fmt.Fprintf(&b, "    - Occurrence: %s\n", safePlanSpan(f.OccurrenceID))
			}
			ev := formatPlanEvidence(f.AuditStatus, f.EvidenceSource)
			if f.ManualAssertion || strings.EqualFold(strings.TrimSpace(f.Origin), "manual") {
				if ev != "" {
					ev += " (manual assertion)"
				} else {
					ev = "(manual assertion)"
				}
				if f.EvidenceCommitSHA != "" {
					ev += " @ " + f.EvidenceCommitSHA
				}
			}
			if ev != "" {
				fmt.Fprintf(&b, "    - Evidence: %s\n", safePlanLine(ev))
			}
			fmt.Fprintf(&b, "    - Finding: %s\n", safePlanLine(f.Message))
			if f.Remediation != "" {
				fmt.Fprintf(&b, "    - Next: %s\n", safePlanLine(f.Remediation))
			}
		}
		if len(s.VerifyCmds) > 0 {
			b.WriteString("- Verify:\n")
			for _, cmd := range s.VerifyCmds {
				fmt.Fprintf(&b, "  - %s\n", safePlanSpan(cmd))
			}
		}
	}
	return b.String()
}

func safePlanLine(s string) string {
	return normalizeMDLine(model.SanitizeDisplayText(s))
}

func safePlanSpan(s string) string {
	return mdCodeSpan(model.SanitizeDisplayText(s))
}

func sanitizePlanItems(items []string) []string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = model.SanitizeDisplayText(s)
	}
	return out
}

func formatPlanSkippedFiles(files []string, total int) string {
	if len(files) == 0 {
		return fmt.Sprintf("%d", total)
	}
	spans := formatCodeList(sanitizePlanItems(files))
	summary := fmt.Sprintf("%d (%s", total, strings.Join(spans, ", "))
	if total > len(files) {
		summary += fmt.Sprintf(", +%d more", total-len(files))
	}
	return summary + ")"
}

func normalizeMDLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.ReplaceAll(s, "\n", " ")
}

func mdCodeSpan(s string) string {
	s = normalizeMDLine(s)
	maxRun := 0
	curRun := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			curRun++
			if curRun > maxRun {
				maxRun = curRun
			}
		} else {
			curRun = 0
		}
	}
	delim := strings.Repeat("`", maxRun+1)
	needsPad := strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") ||
		(strings.HasPrefix(s, " ") && strings.HasSuffix(s, " ") && strings.Trim(s, " ") != "")
	if needsPad {
		return delim + " " + s + " " + delim
	}
	return delim + s + delim
}

func mdTableCodeSpan(s string) string {
	return mdCodeSpan(strings.ReplaceAll(normalizeMDLine(s), "|", "\\|"))
}

func formatTableCodeList(items []string) []string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = mdTableCodeSpan(s)
	}
	return out
}

func formatPlanLocation(file string, line int) string {
	if line > 0 {
		return fmt.Sprintf("%s:%d", file, line)
	}
	return file
}

func formatPlanEvidence(status model.AuditStatus, source model.EvidenceSource) string {
	switch {
	case status != "" && source != "":
		return fmt.Sprintf("%s (%s)", status, source)
	case status != "":
		return string(status)
	case source != "":
		return string(source)
	default:
		return ""
	}
}

func pluralize(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}

func classifyFinding(f model.Finding, hasRuntimeWave bool) string {
	isLiveTLS := strings.HasPrefix(f.File, "tls://")
	isLiveSSH := strings.HasPrefix(f.File, "ssh://")
	isLiveJWKS := strings.HasPrefix(f.File, "jwks://") || strings.HasPrefix(f.File, "oidc://")

	switch f.RuleID {
	case policy.RuleDepFloor:
		return "w1-runtime-floors"
	case policy.RuleCompatMismatch:
		if hasRuntimeWave {
			return "w1-runtime-floors"
		}
		if strings.HasSuffix(strings.ToLower(f.File), ".go") {
			return "w2-tls-go"
		}
		return "w2-tls-proxy"
	case policy.RuleTLSVersion, policy.RuleTLSKEX:
		if isLiveTLS {
			return "w2-live-tls"
		}
		if strings.HasSuffix(strings.ToLower(f.File), ".go") {
			return "w2-tls-go"
		}
		return "w2-tls-proxy"
	case policy.RuleSSHKEX:
		if isLiveSSH {
			return "w2-live-ssh"
		}
		return "w2-ssh-kex"
	case policy.RuleIaCWeak:
		return "w2-cloud-iac"
	case policy.RuleCertWeak:
		if isLiveTLS {
			return "w3-live-certs"
		}
		return "w3-repo-certs"
	case policy.RuleSSHAuth:
		if isLiveSSH {
			return "w3-live-ssh-auth"
		}
		return "w3-ssh-auth"
	case policy.RuleAsymWeak:
		if isLiveJWKS {
			return "w3-live-jwks"
		}
		return "w3-app-asym"
	case policy.RuleHardeningAccess:
		return "w1-harden-access"
	case policy.RuleHardeningWAF:
		return "w2-harden-edge"
	case policy.RuleHardeningAPISchema:
		return "w2-harden-api-schema"
	case policy.RuleHardeningExposureDrift:
		return "w3-live-exposure-drift"
	case policy.RuleAgentSecRemoteTransport,
		policy.RuleAgentSecSecretInConfig,
		policy.RuleAgentSecUnsafeSandbox,
		policy.RuleAgentSecPathScope,
		policy.RuleAgentSecCITrigger,
		policy.RuleAgentSecPolicyInvalid,
		policy.RuleGateAgentSecRegression:
		return "w1-agent-sec"
	case policy.RuleSupplyChainUnpinnedAction,
		policy.RuleSupplyChainUnpinnedImage,
		policy.RuleSupplyChainExcessiveTokenScope,
		policy.RuleSupplyChainUnsafeRemoteExec,
		policy.RuleSupplyChainTokenExposure,
		policy.RuleSupplyChainTemplateInjection,
		policy.RuleSupplyChainPersistedCredentials,
		policy.RuleGateSupplyChainRegression:
		return "w1-supply-chain"
	default:
		return "w3-app-asym"
	}
}

func computeDeps(id string, wave1Present, hardenAccessPresent, sshKexPresent, liveTLSPresent, liveSSHPresent bool) []string {
	deps := []string{}
	switch id {
	case "w2-tls-go", "w2-tls-proxy", "w3-repo-certs", "w3-app-asym":
		if wave1Present {
			deps = append(deps, "w1-runtime-floors")
		}
	case "w2-harden-edge", "w2-harden-api-schema":
		if hardenAccessPresent {
			deps = append(deps, "w1-harden-access")
		}
	case "w3-ssh-auth":
		if sshKexPresent {
			deps = append(deps, "w2-ssh-kex")
		}
	case "w3-live-certs":
		if liveTLSPresent {
			deps = append(deps, "w2-live-tls")
		}
	case "w3-live-ssh-auth":
		if liveSSHPresent {
			deps = append(deps, "w2-live-ssh")
		}
	}
	return deps
}

func allLiveProbeURIs(files []string) bool {
	if len(files) == 0 {
		return false
	}
	for _, f := range files {
		if !policy.IsLiveWireFileRef(f) {
			return false
		}
	}
	return true
}

func buildVerifyCmds(id string, scope Scope, baseBranch string, files []string, pol string, pack model.PackID, isFinalRepoStep bool) []string {
	policyFlag := ""
	if pol != "" && pol != string(policy.ProfileNSAHybrid2026) {
		policyFlag = " --policy " + shellQuoteIfNeeded(pol)
	}
	if scope == ScopeLiveInfra {
		if id == "w3-live-exposure-drift" {
			if allLiveProbeURIs(files) {
				quoted := make([]string, 0, len(files))
				for _, f := range files {
					quoted = append(quoted, shellQuoteIfNeeded(f))
				}
				return []string{fmt.Sprintf("latis probe %s%s --pack hardening --fail-on-error", strings.Join(quoted, " "), policyFlag)}
			}
			return []string{fmt.Sprintf("latis probe --discover .%s --pack hardening --fail-on-error", policyFlag)}
		}
		quoted := make([]string, 0, len(files))
		for _, f := range files {
			quoted = append(quoted, shellQuoteIfNeeded(f))
		}
		return []string{fmt.Sprintf("latis probe %s%s --fail-on-error", strings.Join(quoted, " "), policyFlag)}
	}
	rangeArg := shellQuoteIfNeeded(baseBranch + "..HEAD")
	stepArg := shellQuoteIfNeeded(id)
	baseArg := shellQuoteIfNeeded(baseBranch)
	stepPostCmd := func(packFlag string) string {
		if isFinalRepoStep {
			return fmt.Sprintf("latis scan .%s%s --fail-on-error", policyFlag, packFlag)
		}
		return fmt.Sprintf("latis verify-step . --step %s --base %s --head HEAD%s%s", stepArg, baseArg, policyFlag, packFlag)
	}
	var scopePack model.PackID
	switch scope {
	case ScopeRepoHardening:
		scopePack = model.PackHardening
	case ScopeRepoAgentSec:
		scopePack = model.PackAgentSec
	case ScopeRepoSupplyChain:
		scopePack = model.PackSupplyChain
	default:
	}
	if scopePack != "" {
		if pack == model.PackAll {
			return []string{
				fmt.Sprintf("latis diff . --range %s%s --pack all --fail-on-compat", rangeArg, policyFlag),
				stepPostCmd(" --pack all"),
			}
		}
		return []string{
			fmt.Sprintf("latis diff . --range %s%s --pack %s", rangeArg, policyFlag, scopePack),
			stepPostCmd(" --pack " + string(scopePack)),
		}
	}
	diffCmd := fmt.Sprintf("latis diff . --range %s%s --fail-on-compat", rangeArg, policyFlag)
	postCmd := stepPostCmd("")
	switch pack {
	case model.PackAgentSec, model.PackSupplyChain:
		diffCmd = fmt.Sprintf("latis diff . --range %s%s --pack %s", rangeArg, policyFlag, pack)
		postCmd = stepPostCmd(" --pack " + string(pack))
	case model.PackAll:
		diffCmd = fmt.Sprintf("latis diff . --range %s%s --pack all --fail-on-compat", rangeArg, policyFlag)
		postCmd = stepPostCmd(" --pack all")
	case model.PackPQC, model.PackHardening:
	default:
	}
	switch id {
	case "w1-runtime-floors":
		cmds := []string{diffCmd}
		for _, f := range files {
			if strings.HasSuffix(strings.ToLower(f), "go.mod") {
				dir := filepath.Dir(f)
				if dir == "." {
					cmds = append(cmds, "go build ./...")
				} else {
					cmds = append(cmds, fmt.Sprintf("cd %s && go build ./...", shellQuoteIfNeeded(filepath.ToSlash(dir))))
				}
				break
			}
		}
		return cmds
	case "w2-tls-go":
		cmds := []string{}
		if dir := commonGoDir(files); dir != "" && dir != "." {
			cmds = append(cmds, fmt.Sprintf("cd %s && go build ./... && go test ./...", shellQuoteIfNeeded(dir)))
		} else {
			cmds = append(cmds, "go build ./... && go test ./...")
		}
		cmds = append(cmds, diffCmd, "latis verify --loopback")
		return cmds
	case "w2-ssh-kex":
		cmds := []string{}
		for _, f := range files {
			if strings.Contains(strings.ToLower(filepath.Base(f)), "sshd_config") {
				cmds = append(cmds, fmt.Sprintf("latis verify --sshd-config %s", shellQuoteIfNeeded(f)))
			}
		}
		cmds = append(cmds, diffCmd)
		return cmds
	case "w3-ssh-auth":
		cmds := []string{}
		for _, f := range files {
			if strings.Contains(strings.ToLower(filepath.Base(f)), "sshd_config") {
				cmds = append(cmds, fmt.Sprintf("latis verify --sshd-config %s", shellQuoteIfNeeded(f)))
			}
		}
		cmds = append(cmds, diffCmd, postCmd)
		return cmds
	default:
		return []string{diffCmd, postCmd}
	}
}

func commonGoDir(files []string) string {
	dirs := map[string]bool{}
	for _, f := range files {
		dirs[filepath.ToSlash(filepath.Dir(f))] = true
	}
	if len(dirs) == 1 {
		for d := range dirs {
			return d
		}
	}
	return "."
}

func uniqueFiles(findings []model.Finding) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		if !seen[f.File] {
			seen[f.File] = true
			out = append(out, f.File)
		}
	}
	sort.Strings(out)
	return out
}

func uniqueRules(findings []model.Finding) []model.RuleID {
	seen := map[model.RuleID]bool{}
	out := make([]model.RuleID, 0, len(findings))
	for _, f := range findings {
		if !seen[f.RuleID] {
			seen[f.RuleID] = true
			out = append(out, f.RuleID)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func formatCodeList(items []string) []string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = mdCodeSpan(s)
	}
	return out
}

func shellQuoteIfNeeded(s string) string {
	safe := s != ""
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '/' || c == '.' || c == '_' || c == '-' || c == ':' {
			continue
		}
		safe = false
		break
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
