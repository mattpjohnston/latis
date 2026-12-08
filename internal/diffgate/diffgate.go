package diffgate

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

// EvaluateRange runs deterministic posture-delta PR downgrade gating across base..head.
func EvaluateRange(ctx context.Context, repoRoot, gitRange string, pol policy.Policy) (*model.DiffResult, error) {
	start := time.Now()
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, err
	}

	baseRef, headRef, err := splitRange(gitRange)
	if err != nil {
		return nil, err
	}

	ledger, err := policy.LoadFeedback(absRoot)
	if err != nil {
		return nil, err
	}

	changed, err := gitChangedFiles(ctx, absRoot, baseRef, headRef)
	if err != nil {
		return nil, err
	}

	regressions := []model.Finding{}
	now := time.Now().UTC()
	baseTree := newDiffGitSSHTree(ctx, absRoot, baseRef)
	headTree := newDiffGitSSHTree(ctx, absRoot, headRef)

	evalTargets := append(slices.Clone(changed), discoverAffectedSSHParents(changed, baseTree, headTree)...)

	for _, rel := range evalTargets {
		rel = filepath.ToSlash(rel)
		baseBytes, baseExists := gitShowFile(ctx, absRoot, baseRef, rel)
		headBytes, headExists := gitShowFile(ctx, absRoot, headRef, rel)
		if !headExists {
			continue
		}

		var baseAssets, headAssets []model.Asset
		var baseP model.FilePosture
		if baseExists {
			baseP, _ = scanner.ScanFileBytesWithTree(rel, baseBytes, pol, &baseAssets, baseTree)
		}
		headP, _ := scanner.ScanFileBytesWithTree(rel, headBytes, pol, &headAssets, headTree)

		if baseP.TLS.HasHybridKEX && !headP.TLS.HasHybridKEX {
			regressions = append(regressions, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleGateTLSDowngrade, rel, "tls-pqc-removed"),
				RuleID:      policy.RuleGateTLSDowngrade,
				File:        rel,
				Line:        firstFindingLine(headP.Findings, 1),
				Message:     fmt.Sprintf("PQC TLS key exchange (ML-KEM hybrid) removed in %s", rel),
				Remediation: "Preserve `X25519MLKEM768` (and/or `SecP384r1MLKEM1024`) as the preferred group; if legacy compatibility is required, append classical fallback rather than deleting hybrid groups.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			})
		} else if baseP.TLS.HasTLS13 && !baseP.TLS.HasLegacyTLS && headP.TLS.HasLegacyTLS {
			regressions = append(regressions, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleGateTLSDowngrade, rel, "tls-version-downgrade"),
				RuleID:      policy.RuleGateTLSDowngrade,
				File:        rel,
				Line:        firstFindingLine(headP.Findings, 1),
				Message:     fmt.Sprintf("TLS protocol downgraded to allow classical TLS < 1.3 in %s", rel),
				Remediation: "Keep TLS 1.3 minimum on upgraded endpoints.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			})
		}

		if baseP.SSH.HasMLKEMKEX && !headP.SSH.HasMLKEMKEX {
			regressions = append(regressions, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleGateSSHDowngrade, rel, "ssh-pqc-removed"),
				RuleID:      policy.RuleGateSSHDowngrade,
				File:        rel,
				Line:        firstFindingLine(headP.Findings, 1),
				Message:     fmt.Sprintf("OpenSSH PQC KexAlgorithms removed/downgraded to classical-only in %s", rel),
				Remediation: "Keep `mlkem768x25519-sha256` first in `KexAlgorithms` (append classical compatibility only if strictly required and waived).",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			})
		}

		baseFPs := map[model.Fingerprint]bool{}
		for _, f := range baseP.Findings {
			if !f.Exempted && (!f.IsTest || pol.FlagTestFiles) {
				baseFPs[f.Fingerprint] = true
			}
		}
		alreadyGatedTLSOrSSH := (baseP.TLS.HasHybridKEX && !headP.TLS.HasHybridKEX) || (baseP.SSH.HasMLKEMKEX && !headP.SSH.HasMLKEMKEX)
		for _, f := range headP.Findings {
			if f.Exempted || (f.IsTest && !pol.FlagTestFiles) || f.Severity == model.SeverityNote {
				continue
			}
			if alreadyGatedTLSOrSSH && (f.RuleID == policy.RuleTLSVersion || f.RuleID == policy.RuleTLSKEX || f.RuleID == policy.RuleSSHKEX) {
				continue
			}
			if baseFPs[f.Fingerprint] {
				continue
			}
			if fb, ok := ledger.Lookup(f.Fingerprint, now); ok && (fb.Status == model.FeedbackFalsePos || fb.Status == model.FeedbackUnimportant) {
				continue
			}
			regressions = append(regressions, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleGateNewClassical, rel, string(f.Fingerprint)),
				RuleID:      policy.RuleGateNewClassical,
				File:        rel,
				Line:        f.Line,
				Message:     fmt.Sprintf("New classical/vulnerable crypto introduced (%s): %s", f.RuleID, f.Message),
				Remediation: f.Remediation,
				Severity:    model.SeverityError,
				Posture:     f.Posture,
			})
		}
	}

	compatIssues := evaluateCrossFileDelta(ctx, absRoot, baseRef, headRef, changed, pol, baseTree, headTree)

	status := model.GatePass
	if len(regressions) > 0 {
		status = model.GateFail
	}

	return &model.DiffResult{
		Repo:         absRoot,
		Policy:       string(pol.Profile),
		Range:        gitRange,
		ElapsedMS:    float64(time.Since(start).Microseconds()) / 1000.0,
		GateStatus:   status,
		Regressions:  regressions,
		CompatIssues: compatIssues,
		ChangedFiles: changed,
	}, nil
}

func isSSHParentConfigName(rel string) bool {
	base := strings.ToLower(path.Base(filepath.ToSlash(rel)))
	return strings.HasPrefix(base, "sshd_config") || strings.HasPrefix(base, "ssh_config")
}

func isSSHDropInCandidate(rel string) bool {
	lower := strings.ToLower(filepath.ToSlash(rel))
	return strings.HasPrefix(lower, "ssh/") ||
		strings.Contains(lower, "/ssh/") ||
		strings.HasPrefix(lower, "sshd_config.d/") ||
		strings.Contains(lower, "/sshd_config.d/") ||
		strings.HasPrefix(lower, "ssh_config.d/") ||
		strings.Contains(lower, "/ssh_config.d/") ||
		strings.HasSuffix(lower, ".conf")
}

// discoverAffectedSSHParents finds parent sshd_config/ssh_config files in baseTree or headTree
// whose directory encloses any modified, added, or deleted SSH drop-in file in changed, so
// drop-in regressions (including deletions or newly added higher-precedence drop-ins) cannot
// bypass diffgate when the parent config itself was not edited.
func discoverAffectedSSHParents(changed []string, baseTree, headTree *diffGitSSHTree) []string {
	changedSet := make(map[string]bool, len(changed))
	var sshChanges []string
	for _, c := range changed {
		norm := strings.TrimPrefix(filepath.ToSlash(c), "./")
		changedSet[norm] = true
		if isSSHDropInCandidate(norm) {
			sshChanges = append(sshChanges, norm)
		}
	}
	if len(sshChanges) == 0 {
		return nil
	}

	candidates := map[string]bool{}
	for _, tree := range []*diffGitSSHTree{baseTree, headTree} {
		if tree == nil {
			continue
		}
		paths, err := tree.ListPaths()
		if err != nil {
			continue
		}
		for _, p := range paths {
			if changedSet[p] || !isSSHParentConfigName(p) {
				continue
			}
			parentDir := path.Dir(p)
			for _, c := range sshChanges {
				if parentDir == "." {
					lower := strings.ToLower(c)
					if strings.HasPrefix(lower, "sshd_config.d/") || strings.HasPrefix(lower, "ssh_config.d/") {
						candidates[p] = true
						break
					}
					continue
				}
				if strings.HasPrefix(c, parentDir+"/") {
					candidates[p] = true
					break
				}
			}
		}
	}

	if len(candidates) == 0 {
		return nil
	}
	out := make([]string, 0, len(candidates))
	for p := range candidates {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func evaluateCrossFileDelta(ctx context.Context, repoRoot, baseRef, headRef string, changed []string, pol policy.Policy, baseTree, headTree *diffGitSSHTree) []model.Finding {
	headTreeFiles, err := headTree.ListPaths()
	if err != nil {
		return []model.Finding{}
	}
	baseTreeFiles, err := baseTree.ListPaths()
	if err != nil {
		return []model.Finding{}
	}

	changedSet := map[string]bool{}
	for _, c := range changed {
		changedSet[filepath.ToSlash(c)] = true
	}

	scanTree := func(ref string, files []string, tree *diffGitSSHTree) []model.FilePosture {
		var postures []model.FilePosture
		var dummyAssets []model.Asset
		for _, f := range files {
			if !scanner.ShouldScanPath(f) {
				continue
			}
			b, ok := gitShowFile(ctx, repoRoot, ref, f)
			if !ok {
				continue
			}
			p, _ := scanner.ScanFileBytesWithTree(f, b, pol, &dummyAssets, tree)
			postures = append(postures, p)
		}
		return postures
	}

	basePostures := scanTree(baseRef, baseTreeFiles, baseTree)
	headPostures := scanTree(headRef, headTreeFiles, headTree)

	baseIssues := map[model.Fingerprint]bool{}
	for _, i := range scanner.CheckCrossFileCompat(basePostures) {
		baseIssues[i.Fingerprint] = true
	}

	out := []model.Finding{}
	for _, i := range scanner.CheckCrossFileCompat(headPostures) {
		if !baseIssues[i.Fingerprint] || changedSet[i.File] {
			out = append(out, i)
		}
	}
	return out
}

func splitRange(r string) (string, string, error) {
	if strings.Contains(r, "...") {
		parts := strings.SplitN(r, "...", 2)
		return parts[0], parts[1], nil
	}
	if strings.Contains(r, "..") {
		parts := strings.SplitN(r, "..", 2)
		return parts[0], parts[1], nil
	}
	return "", "", fmt.Errorf("invalid git range %q (expected base..head or base...head)", r)
}

func gitCommand(ctx context.Context, repoRoot string, args ...string) *exec.Cmd {
	fullArgs := make([]string, 0, len(args)+5)
	fullArgs = append(fullArgs, "--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-C", repoRoot)
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Env = append(os.Environ(), "GIT_NO_REPLACE_OBJECTS=1")
	return cmd
}

func gitChangedFiles(ctx context.Context, repoRoot, baseRef, headRef string) ([]string, error) {
	cmd := gitCommand(ctx, repoRoot, "diff", "--name-only", "-z", baseRef+".."+headRef)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git diff --name-only -z %s..%s: %w", baseRef, headRef, err)
	}
	files := []string{}
	for _, raw := range bytes.Split(out, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		files = append(files, string(raw))
	}
	return files, nil
}

func gitShowFile(ctx context.Context, repoRoot, ref, relPath string) ([]byte, bool) {
	cmd := gitCommand(ctx, repoRoot, "show", ref+":"+filepath.ToSlash(relPath))
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, false
	}
	return stdout.Bytes(), true
}

func firstFindingLine(findings []model.Finding, fallback int) int {
	for _, f := range findings {
		if f.Line > 0 {
			return f.Line
		}
	}
	return fallback
}

type diffGitSSHTree struct {
	ctx      context.Context
	repoRoot string
	ref      string
	loaded   bool
	modes    map[string]string
	paths    []string
}

func newDiffGitSSHTree(ctx context.Context, repoRoot, ref string) *diffGitSSHTree {
	return &diffGitSSHTree{ctx: ctx, repoRoot: repoRoot, ref: ref}
}

func (g *diffGitSSHTree) load() error {
	if g.loaded {
		return nil
	}
	cmd := gitCommand(g.ctx, g.repoRoot, "ls-tree", "-r", "-z", g.ref)
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("git ls-tree %s: %w", g.ref, err)
	}
	g.modes = map[string]string{}
	g.paths = nil
	for _, entry := range bytes.Split(out, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		tabIdx := bytes.IndexByte(entry, '\t')
		if tabIdx <= 0 || tabIdx+1 >= len(entry) {
			continue
		}
		meta := strings.Fields(string(entry[:tabIdx]))
		if len(meta) < 2 || meta[1] != "blob" {
			continue
		}
		rel := strings.TrimPrefix(filepath.ToSlash(string(entry[tabIdx+1:])), "./")
		if rel == "" {
			continue
		}
		g.modes[rel] = meta[0]
		g.paths = append(g.paths, rel)
	}
	sort.Strings(g.paths)
	g.loaded = true
	return nil
}

func (g *diffGitSSHTree) ListPaths() ([]string, error) {
	if err := g.load(); err != nil {
		return nil, err
	}
	return g.paths, nil
}

func (g *diffGitSSHTree) ReadEntry(rel string) ([]byte, bool, string, error) {
	if err := g.load(); err != nil {
		return nil, false, "", err
	}
	norm := strings.TrimPrefix(filepath.ToSlash(rel), "./")
	mode, ok := g.modes[norm]
	if !ok {
		return nil, false, "", fmt.Errorf("file %s does not exist in git ref %s", norm, g.ref)
	}
	data, showOK := gitShowFile(g.ctx, g.repoRoot, g.ref, norm)
	if !showOK {
		return nil, false, "", fmt.Errorf("unable to read %s from git ref %s", norm, g.ref)
	}
	if mode == "120000" {
		return nil, true, string(data), nil
	}
	if mode != "100644" && mode != "100755" {
		return nil, false, "", fmt.Errorf("unsupported git mode %s for %s", mode, norm)
	}
	return data, false, "", nil
}
