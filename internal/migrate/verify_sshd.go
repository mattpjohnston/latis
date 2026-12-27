package migrate

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/receipt"
	"github.com/mattpjohnston/latis/internal/scanner"
	"github.com/mattpjohnston/latis/internal/verify"
)

type latisVerifyActionKind int

const (
	latisVerifyActionLoopback latisVerifyActionKind = iota
	latisVerifyActionSSHD
	latisVerifyActionError
)

type latisVerifyAction struct {
	kind     latisVerifyActionKind
	name     string
	cmdLabel string
	rawPath  string
	normPath string
	errMsg   string
}

// sshdVerifyCommand returns a copy-pasteable command for one sshd_config. A bare
// `sshd -T -f` needs host keys and root, so it usually fails when a reader tries it.
func sshdVerifyCommand(rel string) string {
	return "latis verify --sshd-config " + shellQuoteWorktreeArg(rel)
}

// sshdSemanticDiffCommand renders a copy-pasteable `latis proof sshd-diff` command matching
// the evaluated git range and semantic comparison options.
func sshdSemanticDiffCommand(rel, baseSHA, headCommitSHA string, pol policy.ProfileName, cfg *receipt.ProofConfig) string {
	args := []string{
		"latis", "proof", "sshd-diff", ".",
		"--config", shellQuoteWorktreeArg(rel),
		"--base", gitutil.ShortSHA(baseSHA),
		"--head", gitutil.ShortSHA(headCommitSHA),
	}
	if pol != "" && pol != policy.ProfileNSAHybrid2026 {
		args = append(args, "--policy", shellQuoteWorktreeArg(string(pol)))
	}
	if cfg != nil {
		if cfg.SSHDMatchContext != "" {
			args = append(args, "--match-context", shellQuoteWorktreeArg(cfg.SSHDMatchContext))
		}
		if cfg.SSHDStrictAlgSubset {
			args = append(args, "--strict-alg-subset")
		}
	}
	return strings.Join(args, " ")
}

func normalizeSSHDCheckKey(rel string) string {
	if safeRel, err := sanitizeRepoRelPath(rel); err == nil {
		return filepath.ToSlash(safeRel)
	}
	return path.Clean(filepath.ToSlash(strings.TrimSpace(rel)))
}

// sanitizeGitTreePath validates an immutable Git tree path without trimming
// leading or trailing whitespace or rewriting literal backslashes so POSIX
// filenames keep exact identity.
func sanitizeGitTreePath(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("path is required")
	}
	if strings.HasPrefix(raw, "/") || filepath.IsAbs(raw) {
		return "", fmt.Errorf("absolute path %q is not allowed", raw)
	}
	cleaned := path.Clean(raw)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("path %q escapes repository root", raw)
	}
	if cleaned == ".git" || strings.HasPrefix(cleaned, ".git/") {
		return "", fmt.Errorf("modifying .git path %q is not allowed", raw)
	}
	return cleaned, nil
}

func normalizeGitTreePath(rel string) string {
	if safe, err := sanitizeGitTreePath(rel); err == nil {
		return safe
	}
	return strings.TrimPrefix(path.Clean(rel), "./")
}

func parseLatisVerifyCmd(cmdStr string) []latisVerifyAction {
	fields, parseErr := splitCommandArgs(cmdStr)
	if parseErr != nil {
		return []latisVerifyAction{{
			kind:     latisVerifyActionError,
			name:     "latis-verify",
			cmdLabel: cmdStr,
			errMsg:   fmt.Sprintf("invalid latis verify command: %v", parseErr),
		}}
	}

	var actions []latisVerifyAction
	hasSpecific := false
	for i := 2; i < len(fields); i++ {
		field := fields[i]
		switch {
		case field == "--loopback":
			hasSpecific = true
			actions = append(actions, latisVerifyAction{
				kind:     latisVerifyActionLoopback,
				name:     "latis-verify-loopback",
				cmdLabel: "latis verify --loopback",
			})
		case field == "--sshd-config" || strings.HasPrefix(field, "--sshd-config="):
			hasSpecific = true
			var rawArg string
			if strings.HasPrefix(field, "--sshd-config=") {
				rawArg = strings.TrimPrefix(field, "--sshd-config=")
			} else {
				if i+1 >= len(fields) || strings.HasPrefix(fields[i+1], "-") {
					actions = append(actions, latisVerifyAction{
						kind:     latisVerifyActionError,
						name:     "latis-verify-sshd",
						cmdLabel: cmdStr,
						errMsg:   "missing path argument for --sshd-config",
					})
					continue
				}
				i++
				rawArg = fields[i]
			}
			added := 0
			for _, rel := range strings.Split(rawArg, ",") {
				rel = strings.TrimSpace(rel)
				if rel == "" {
					continue
				}
				added++
				norm := normalizeSSHDCheckKey(rel)
				actions = append(actions, latisVerifyAction{
					kind:     latisVerifyActionSSHD,
					name:     "latis-verify-sshd",
					cmdLabel: sshdVerifyCommand(norm),
					rawPath:  rel,
					normPath: norm,
				})
			}
			if added == 0 {
				actions = append(actions, latisVerifyAction{
					kind:     latisVerifyActionError,
					name:     "latis-verify-sshd",
					cmdLabel: cmdStr,
					errMsg:   "empty path argument for --sshd-config",
				})
			}
		default:
			hasSpecific = true
			actions = append(actions, latisVerifyAction{
				kind:     latisVerifyActionError,
				name:     "latis-verify",
				cmdLabel: cmdStr,
				errMsg:   fmt.Sprintf("unsupported latis verify flag %q in offline migration verification", field),
			})
		}
	}
	if !hasSpecific {
		actions = append(actions, latisVerifyAction{
			kind:     latisVerifyActionLoopback,
			name:     "latis-verify-loopback",
			cmdLabel: "latis verify --loopback",
		})
	}
	return actions
}

func runLatisVerifyCmd(ctx context.Context, repoRoot, cmdStr string, step plan.Step, pol policy.Policy, headTreeSHA string, checkedSSHD map[string]bool) []CheckResult {
	results := []CheckResult{}
	for _, act := range parseLatisVerifyCmd(cmdStr) {
		switch act.kind {
		case latisVerifyActionLoopback:
			results = append(results, runLoopbackCheck(ctx))
		case latisVerifyActionSSHD:
			if checkedSSHD != nil {
				if checkedSSHD[act.normPath] {
					continue
				}
				checkedSSHD[act.normPath] = true
			}
			results = append(results, verifySSHDConfigCheckAtTree(ctx, repoRoot, act.rawPath, step, pol, headTreeSHA))
		case latisVerifyActionError:
			results = append(results, CheckResult{
				Name:           act.name,
				Command:        act.cmdLabel,
				Passed:         false,
				Outcome:        model.OutcomeFailed,
				FailureCode:    model.FailureVerifyCmdFailed,
				EvidenceMethod: model.MethodWorkingDirCommand,
				Error:          act.errMsg,
			})
		}
	}
	return results
}

func verifySSHDConfigCheckAtTree(ctx context.Context, repoRoot, rel string, step plan.Step, pol policy.Policy, headTreeSHA string) CheckResult {
	norm, relErr := sanitizeGitTreePath(rel)
	if relErr != nil {
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   relErr.Error(),
		}
	}

	// Resolve the exact committed sshd_config (following safe in-tree parent symlinks
	// and tree-confined Include files) from headTreeSHA so sshd -T inspects only the
	// immutable bound tree snapshot.
	sshTree := gitutil.NewSSHTree(ctx, repoRoot, headTreeSHA)
	resolved, resErr := scanner.ResolveSSHConfigFromTree(norm, sshTree)
	if resErr != nil {
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   fmt.Sprintf("%s failed SSH Include resolution: %v", rel, resErr),
		}
	}

	var effAssets []model.Asset
	effFP := scanner.ScanResolvedSSHConfig(resolved, pol, &effAssets)
	if effFP.SSH.HasControlChar {
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   fmt.Sprintf("%s (or an included file) contains unsafe control characters in SSH directives", rel),
		}
	}

	resolvedPaths := map[string]bool{norm: true}
	collectResolvedSSHPaths(resolved, resolvedPaths)
	sshRoot := path.Dir(norm)

	needKEX := step.ID == "w2-ssh-kex" || slices.Contains(step.Rules, policy.RuleSSHKEX)
	needHostKey := false
	needPubkey := false
	for _, f := range step.Findings {
		fRel := strings.TrimPrefix(filepath.ToSlash(f.File), "./")
		matchesConfig := fRel == norm || resolvedPaths[fRel] ||
			(sshRoot != "." && strings.HasPrefix(fRel, sshRoot+"/")) ||
			(sshRoot == "." && strings.HasPrefix(fRel, "sshd_config.d/"))
		if !matchesConfig {
			continue
		}
		if f.RuleID == policy.RuleSSHKEX {
			needKEX = true
		}
		if f.RuleID == policy.RuleSSHAuth && f.Severity != model.SeverityNote {
			if strings.Contains(f.Message, "HostKeyAlgorithms") {
				needHostKey = true
			}
			if strings.Contains(f.Message, "PubkeyAcceptedAlgorithms") {
				needPubkey = true
			}
		}
	}
	if (step.ID == "w3-ssh-auth" || slices.Contains(step.Rules, policy.RuleSSHAuth)) && !needHostKey && !needPubkey {
		needPubkey = true
	}
	if !needKEX && !needHostKey && !needPubkey {
		needKEX = true
	}

	if effFP.SSH.HasWarnWeakCryptoDisabled {
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   fmt.Sprintf("%s (or an included file) disables OpenSSH WarnWeakCrypto", rel),
		}
	}
	if needKEX && effFP.SSH.HasClassicalOnlyKEX {
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   fmt.Sprintf("%s (or an included file) contains classical-only KexAlgorithms", rel),
		}
	}
	if (needHostKey || needPubkey) && effFP.SSH.HasWeakAuth {
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   fmt.Sprintf("%s (or an included file) permits non-compliant SSH authentication algorithms under %s", rel, pol.Profile),
		}
	}

	tmpDir, tmpErr := os.MkdirTemp("", "latis-sshd-tree-*")
	if tmpErr != nil {
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   fmt.Sprintf("create temp sshd_config dir: %v", tmpErr),
		}
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	tmpPath, matErr := resolved.Materialize(tmpDir)
	if matErr != nil {
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   fmt.Sprintf("materialize sshd_config snapshot: %v", matErr),
		}
	}

	sshRes := verify.SSHConfig(ctx, tmpPath)
	if sshRes.Error != "" {
		// Older OpenSSH (< 10.6) rejects composite ML-DSA key types (OpenSSH 10.6 accepts
		// ssh-mldsa44-ed25519 and ssh-mldsa44-ed25519-cert only) with "Bad key types". And hosts without openssh-server lack the sshd binary altogether.
		// For SSH auth steps, fall back to our resolved static OpenSSH parser (which enforces '=',
		// first-value-wins, '+'/'^'/'-' modifiers, Match scoping, tree-confined Includes, and no
		// control characters) only in those two cases.
		if !needKEX && (isFutureMLDSASSHDError(sshRes.Error) || isSSHDUnavailableError(sshRes.Error)) {
			hostOK := !needHostKey || effFP.SSH.HasCompliantHostKey
			pubOK := !needPubkey || (effFP.SSH.HasCompliantPubkey && !effFP.SSH.PubkeyOmitted)
			if !effFP.SSH.HasWeakAuth && !effFP.SSH.HasControlChar && hostOK && pubOK && (isSSHDUnavailableError(sshRes.Error) || hasMLDSASSHAsset(effAssets)) {
				return CheckResult{
					Name:    "latis-verify-sshd",
					Command: "latis verify --sshd-config " + rel,
					Passed:  true,
					Output:  "validated via static OpenSSH parser (sshd -T unavailable or predates ML-DSA key types)",
				}
			}
		}
		return CheckResult{
			Name:    "latis-verify-sshd",
			Command: "latis verify --sshd-config " + rel,
			Passed:  false,
			Error:   sshRes.Error,
		}
	}

	var failures []string
	var outputs []string
	if needKEX {
		outputs = append(outputs, "kex="+strings.Join(sshRes.EffectiveKEX, ","))
		if !sshRes.PQCKEXActive {
			failures = append(failures, fmt.Sprintf("effective KexAlgorithms in %s lacks ML-KEM hybrid KEX: %s", rel, strings.Join(sshRes.EffectiveKEX, ",")))
		}
	}
	if needHostKey {
		hkJoined := strings.Join(sshRes.EffectiveHostKey, ",")
		outputs = append(outputs, "hostkey="+hkJoined)
		d := pol.EvaluateSSHHostKey(hkJoined)
		if d.Reason != "" || !pol.IsCompliantPosture(d.Posture) {
			reason := d.Reason
			if reason == "" {
				reason = fmt.Sprintf("non-compliant effective HostKeyAlgorithms under %s: %s", pol.Profile, hkJoined)
			}
			failures = append(failures, fmt.Sprintf("effective HostKeyAlgorithms in %s failed policy: %s", rel, reason))
		}
	}
	if needPubkey {
		pkJoined := strings.Join(sshRes.EffectivePubkey, ",")
		outputs = append(outputs, "pubkey="+pkJoined)
		d := pol.EvaluateSSHPubkey(pkJoined)
		if d.Reason != "" || !pol.IsCompliantPosture(d.Posture) {
			reason := d.Reason
			if reason == "" {
				reason = fmt.Sprintf("non-compliant effective PubkeyAcceptedAlgorithms under %s: %s", pol.Profile, pkJoined)
			}
			failures = append(failures, fmt.Sprintf("effective PubkeyAcceptedAlgorithms in %s failed policy: %s", rel, reason))
		}
	}

	return CheckResult{
		Name:    "latis-verify-sshd",
		Command: "latis verify --sshd-config " + rel,
		Passed:  len(failures) == 0,
		Output:  strings.Join(outputs, "; "),
		Error:   strings.Join(failures, "; "),
	}
}

func collectResolvedSSHPaths(node *scanner.ResolvedSSHFile, out map[string]bool) {
	if node == nil {
		return
	}
	if node.RelPath != "" {
		out[strings.TrimPrefix(filepath.ToSlash(node.RelPath), "./")] = true
	}
	for _, group := range node.Includes {
		for _, child := range group {
			collectResolvedSSHPaths(child, out)
		}
	}
}

func isFutureMLDSASSHDError(errMsg string) bool {
	lower := strings.ToLower(errMsg)
	return strings.Contains(lower, "bad key types") && strings.Contains(lower, "mldsa")
}

func isSSHDUnavailableError(errMsg string) bool {
	lower := strings.ToLower(errMsg)
	return strings.Contains(lower, "executable file not found") || strings.Contains(lower, "no such file or directory")
}

func hasMLDSASSHAsset(assets []model.Asset) bool {
	for _, a := range assets {
		if (strings.HasSuffix(a.BomRef, ":ssh-hostkey") || strings.HasSuffix(a.BomRef, ":ssh-pubkey")) &&
			policy.HasValidSSHMLDSA(a.Name) {
			return true
		}
	}
	return false
}

func runLoopbackCheck(ctx context.Context) CheckResult {
	pqcRes, classicRes, err := verify.LoopbackSelfTest(ctx)
	if err != nil {
		return CheckResult{
			Name:    "latis-verify-loopback",
			Command: "latis verify --loopback",
			Passed:  false,
			Error:   err.Error(),
		}
	}
	if !pqcRes.PQCKEXActive || classicRes.PQCKEXActive {
		return CheckResult{
			Name:    "latis-verify-loopback",
			Command: "latis verify --loopback",
			Passed:  false,
			Error:   fmt.Sprintf("loopback self-test failed: pqc_active=%t classic_active=%t", pqcRes.PQCKEXActive, classicRes.PQCKEXActive),
		}
	}
	return CheckResult{
		Name:    "latis-verify-loopback",
		Command: "latis verify --loopback",
		Passed:  true,
		Output:  fmt.Sprintf("negotiated=%s", pqcRes.NegotiatedGroup),
	}
}
