package diffgate

import (
	"bytes"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/latis-sh/latis/internal/model"
	"github.com/latis-sh/latis/internal/policy"
	"github.com/latis-sh/latis/internal/scanner"
)

// EvaluateRange runs deterministic posture-delta PR downgrade gating across base..head.
func EvaluateRange(repoRoot, gitRange string, cfg policy.Config) (*model.DiffResult, error) {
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

	changed, err := gitChangedFiles(absRoot, baseRef, headRef)
	if err != nil {
		return nil, err
	}

	regressions := []model.Finding{}
	now := time.Now().UTC()

	for _, rel := range changed {
		rel = filepath.ToSlash(rel)
		baseBytes, baseExists := gitShowFile(absRoot, baseRef, rel)
		headBytes, headExists := gitShowFile(absRoot, headRef, rel)
		if !headExists {
			continue // deleted file cannot introduce a regression
		}

		var baseAssets, headAssets []model.Asset
		var baseP model.FilePosture
		if baseExists {
			baseP, _ = scanner.ScanFileBytes(rel, baseBytes, cfg, &baseAssets)
		}
		headP, _ := scanner.ScanFileBytes(rel, headBytes, cfg, &headAssets)

		// 1. TLS PQC KEX removed or downgraded to TLS < 1.3 / classical-only
		if baseP.HasPQCKEX && !headP.HasPQCKEX {
			regressions = append(regressions, model.Finding{
				Fingerprint: policy.Fingerprint("LATIS-GATE-001", rel, "tls-pqc-removed"),
				RuleID:      "LATIS-GATE-001",
				File:        rel,
				Line:        firstFindingLine(headP.Findings, 1),
				Message:     fmt.Sprintf("PQC TLS key exchange (ML-KEM hybrid) removed in %s", rel),
				Remediation: "Preserve `X25519MLKEM768` (and/or `SecP384r1MLKEM1024`) as the preferred group; if legacy compatibility is required, append classical fallback rather than deleting hybrid groups.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			})
		} else if baseP.HasTLS13 && !baseP.HasLegacyTLS && headP.HasLegacyTLS {
			regressions = append(regressions, model.Finding{
				Fingerprint: policy.Fingerprint("LATIS-GATE-001", rel, "tls-version-downgrade"),
				RuleID:      "LATIS-GATE-001",
				File:        rel,
				Line:        firstFindingLine(headP.Findings, 1),
				Message:     fmt.Sprintf("TLS protocol downgraded to allow classical TLS < 1.3 in %s", rel),
				Remediation: "Keep TLS 1.3 minimum on upgraded endpoints.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			})
		}

		// 2. OpenSSH ML-KEM hybrid KEX removed
		if baseP.HasSSHPQCKEX && !headP.HasSSHPQCKEX {
			regressions = append(regressions, model.Finding{
				Fingerprint: policy.Fingerprint("LATIS-GATE-002", rel, "ssh-pqc-removed"),
				RuleID:      "LATIS-GATE-002",
				File:        rel,
				Line:        firstFindingLine(headP.Findings, 1),
				Message:     fmt.Sprintf("OpenSSH PQC KexAlgorithms removed/downgraded to classical-only in %s", rel),
				Remediation: "Keep `mlkem768x25519-sha256` first in `KexAlgorithms` (append classical compatibility only if strictly required and waived).",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			})
		}

		// 3. Net-new quantum-vulnerable findings introduced in head that did not exist in base
		baseFPs := map[string]bool{}
		for _, f := range baseP.Findings {
			if !f.Exempted && (!f.IsTest || cfg.FlagTestFiles) {
				baseFPs[f.Fingerprint] = true
			}
		}
		alreadyGatedTLSOrSSH := (baseP.HasPQCKEX && !headP.HasPQCKEX) || (baseP.HasSSHPQCKEX && !headP.HasSSHPQCKEX)
		for _, f := range headP.Findings {
			if f.Exempted || (f.IsTest && !cfg.FlagTestFiles) || f.Severity == model.SeverityNote {
				continue
			}
			if alreadyGatedTLSOrSSH && (f.RuleID == "LATIS-TLS-001" || f.RuleID == "LATIS-TLS-002" || f.RuleID == "LATIS-SSH-001") {
				continue // avoid duplicate alert when LATIS-GATE-001/002 already fired for the same downgrade
			}
			if baseFPs[f.Fingerprint] {
				continue // pre-existing issue, not introduced by this PR
			}
			if fb, ok := ledger.Lookup(f.Fingerprint, now); ok && (fb.Status == policy.FeedbackFalsePos || fb.Status == policy.FeedbackUnimportant) {
				continue
			}
			regressions = append(regressions, model.Finding{
				Fingerprint: policy.Fingerprint("LATIS-GATE-003", rel, f.Fingerprint),
				RuleID:      "LATIS-GATE-003",
				File:        rel,
				Line:        f.Line,
				Message:     fmt.Sprintf("New classical/vulnerable crypto introduced (%s): %s", f.RuleID, f.Message),
				Remediation: f.Remediation,
				Severity:    model.SeverityError,
				Posture:     f.Posture,
			})
		}
	}

	// 4. Cross-file runtime-compatibility check on head tree vs base tree
	// Only surfaces NEW runtime mismatches caused by this PR (e.g. PR #4 enabling nginx X25519MLKEM768 while Dockerfile pins OpenSSL 3.0).
	compatIssues := evaluateCrossFileDelta(absRoot, baseRef, headRef, changed, cfg)

	status := "PASS"
	if len(regressions) > 0 {
		status = "FAIL"
	}

	return &model.DiffResult{
		Repo:         absRoot,
		Policy:       string(cfg.Profile),
		Range:        gitRange,
		ElapsedMS:    float64(time.Since(start).Microseconds()) / 1000.0,
		GateStatus:   status,
		Regressions:  regressions,
		CompatIssues: compatIssues,
		ChangedFiles: changed,
	}, nil
}

func evaluateCrossFileDelta(repoRoot, baseRef, headRef string, changed []string, cfg policy.Config) []model.Finding {
	headTreeFiles, err := gitListTree(repoRoot, headRef)
	if err != nil {
		return nil
	}
	baseTreeFiles, err := gitListTree(repoRoot, baseRef)
	if err != nil {
		return nil
	}

	changedSet := map[string]bool{}
	for _, c := range changed {
		changedSet[filepath.ToSlash(c)] = true
	}

	scanTree := func(ref string, files []string) []model.FilePosture {
		var postures []model.FilePosture
		var dummyAssets []model.Asset
		for _, f := range files {
			lower := strings.ToLower(filepath.Base(f))
			ext := strings.ToLower(filepath.Ext(f))
			if !(strings.HasPrefix(lower, "dockerfile") || lower == "go.mod" || ext == ".conf" || ext == ".go" || ext == ".pem") {
				continue
			}
			b, ok := gitShowFile(repoRoot, ref, f)
			if !ok {
				continue
			}
			p, _ := scanner.ScanFileBytes(f, b, cfg, &dummyAssets)
			postures = append(postures, p)
		}
		return postures
	}

	basePostures := scanTree(baseRef, baseTreeFiles)
	headPostures := scanTree(headRef, headTreeFiles)

	baseIssues := map[string]bool{}
	for _, i := range scanner.CheckCrossFileCompat(basePostures) {
		baseIssues[i.Fingerprint] = true
	}

	// Flag cross-file mismatches newly introduced or directly touching a changed file where PQC was just enabled.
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

func gitChangedFiles(repoRoot, baseRef, headRef string) ([]string, error) {
	cmd := exec.Command("git", "-C", repoRoot, "diff", "--name-only", baseRef+".."+headRef)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git diff --name-only %s..%s: %w", baseRef, headRef, err)
	}
	var files []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			files = append(files, line)
		}
	}
	return files, nil
}

func gitShowFile(repoRoot, ref, relPath string) ([]byte, bool) {
	cmd := exec.Command("git", "-C", repoRoot, "show", ref+":"+filepath.ToSlash(relPath))
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, false
	}
	return stdout.Bytes(), true
}

func gitListTree(repoRoot, ref string) ([]string, error) {
	cmd := exec.Command("git", "-C", repoRoot, "ls-tree", "-r", "--name-only", ref)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var files []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line != "" {
			files = append(files, line)
		}
	}
	return files, nil
}

func firstFindingLine(findings []model.Finding, fallback int) int {
	for _, f := range findings {
		if f.Line > 0 {
			return f.Line
		}
	}
	return fallback
}
