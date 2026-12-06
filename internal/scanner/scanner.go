package scanner

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/latis-sh/latis/internal/model"
	"github.com/latis-sh/latis/internal/policy"
)

var (
	skipDirs = map[string]bool{
		".git": true, "node_modules": true, "vendor": true, ".venv": true,
		"dist": true, "build": true, "target": true, ".latis": true,
	}
	reExempt = regexp.MustCompile(`(?i)(?:pqc|latis)-exempt\s*:\s*(.+)`)
)

// ScanRepo performs a deterministic full-repository cryptographic inventory & audit.
func ScanRepo(repoRoot string, cfg policy.Config) (*model.ScanResult, error) {
	start := time.Now()
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, err
	}

	ledger, err := policy.LoadFeedback(absRoot)
	if err != nil {
		return nil, err
	}

	var (
		filesScanned   int
		certsInspected int
		postures       []model.FilePosture
		assets         []model.Asset
		allFindings    []model.Finding
	)

	err = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 2*1024*1024 {
			return nil
		}
		rel, err := filepath.Rel(absRoot, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !shouldScanPath(rel) {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		filesScanned++
		fp, cCount := ScanFileBytes(rel, data, cfg, &assets)
		certsInspected += cCount
		postures = append(postures, fp)
		allFindings = append(allFindings, fp.Findings...)
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Cross-file runtime compatibility checks (OpenSSL 3.0 vs nginx PQC, Go 1.22 vs X25519MLKEM768).
	allFindings = append(allFindings, CheckCrossFileCompat(postures)...)

	now := time.Now().UTC()
	active := []model.Finding{}
	var (
		exemptedCount  int
		testSuppressed int
		feedbackMuted  int
	)
	for _, f := range allFindings {
		if f.Exempted {
			exemptedCount++
			continue
		}
		if f.IsTest && !cfg.FlagTestFiles {
			testSuppressed++
			continue
		}
		if fb, ok := ledger.Lookup(f.Fingerprint, now); ok {
			f.Feedback = string(fb.Status)
			if fb.Status == policy.FeedbackFalsePos || fb.Status == policy.FeedbackUnimportant {
				feedbackMuted++
				continue
			}
		}
		active = append(active, f)
	}

	sort.Slice(active, func(i, j int) bool {
		if active[i].File != active[j].File {
			return active[i].File < active[j].File
		}
		if active[i].Line != active[j].Line {
			return active[i].Line < active[j].Line
		}
		return active[i].RuleID < active[j].RuleID
	})
	sort.Slice(assets, func(i, j int) bool {
		return assets[i].BomRef < assets[j].BomRef
	})

	return &model.ScanResult{
		Repo:           absRoot,
		Policy:         string(cfg.Profile),
		CommitSHA:      gitHeadSHA(absRoot),
		ElapsedMS:      float64(time.Since(start).Microseconds()) / 1000.0,
		FilesScanned:   filesScanned,
		CertsInspected: certsInspected,
		ActiveFindings: active,
		ExemptedCount:  exemptedCount,
		TestSuppressed: testSuppressed,
		FeedbackMuted:  feedbackMuted,
		Assets:         assets,
	}, nil
}

// ScanFileBytes evaluates a single file's contents in memory (shared by ScanRepo and DiffGate).
func ScanFileBytes(relPath string, data []byte, cfg policy.Config, assets *[]model.Asset) (model.FilePosture, int) {
	relPath = filepath.ToSlash(relPath)
	fp := model.FilePosture{File: relPath}
	ext := strings.ToLower(filepath.Ext(relPath))

	if ext == ".pem" || ext == ".crt" || ext == ".cer" {
		c := scanCertFile(relPath, data, cfg, &fp, assets)
		return fp, c
	}

	content := string(data)
	lines := strings.Split(content, "\n")

	if isProxyConfigPath(relPath) {
		scanProxyTLSConfig(relPath, lines, cfg, &fp, assets)
	}
	if isSSHConfigPath(relPath) {
		scanSSHConfig(relPath, lines, cfg, &fp, assets)
	}
	if ext == ".go" {
		scanGoFile(relPath, content, lines, cfg, &fp, assets)
	}
	scanAppSource(relPath, lines, cfg, &fp, assets)
	scanInfraAndManifest(relPath, content, lines, cfg, &fp, assets)

	return fp, 0
}

func shouldScanPath(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	ext := strings.ToLower(filepath.Ext(rel))
	if strings.HasPrefix(base, "dockerfile") || strings.HasPrefix(base, "sshd_config") || strings.HasPrefix(base, "ssh_config") {
		return true
	}
	switch base {
	case "go.mod", "package.json", "cargo.toml":
		return true
	}
	switch ext {
	case ".pem", ".crt", ".cer", ".conf", ".go", ".py", ".js", ".ts", ".mjs", ".cjs", ".java", ".kt", ".rs", ".tf", ".yaml", ".yml":
		return true
	}
	return false
}

func isTestPath(rel string) bool {
	lower := strings.ToLower(filepath.ToSlash(rel))
	return strings.HasPrefix(lower, "test/") ||
		strings.HasPrefix(lower, "tests/") ||
		strings.Contains(lower, "/test/") ||
		strings.Contains(lower, "/tests/") ||
		strings.Contains(lower, "/testdata/") ||
		strings.HasPrefix(filepath.Base(lower), "test_") ||
		strings.HasSuffix(lower, "_test.go") ||
		strings.HasSuffix(lower, ".test.ts") ||
		strings.HasSuffix(lower, ".spec.ts")
}

func hasInlineExemption(line string) (bool, string) {
	if m := reExempt.FindStringSubmatch(line); m != nil {
		return true, strings.TrimSpace(m[1])
	}
	return false, ""
}

func addFinding(fp *model.FilePosture, f model.Finding) {
	fp.Findings = append(fp.Findings, f)
}

func gitHeadSHA(repoRoot string) string {
	cmd := exec.Command("git", "-C", repoRoot, "rev-parse", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
