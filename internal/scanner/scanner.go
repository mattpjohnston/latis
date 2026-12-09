package scanner

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	skipDirs = map[string]bool{
		".git": true, "node_modules": true, "vendor": true, ".venv": true,
		"dist": true, "build": true, "target": true, ".latis": true,
	}
	reExempt       = regexp.MustCompile(`(?i)(?:pqc|latis)-exempt\s*:\s*(.+)`)
	reExemptMarker = regexp.MustCompile(`(?i)(?:pqc|latis)-exempt\s*:`)
)

// HasExemptionMarker reports whether line contains any inline Latis/PQC exemption marker,
// including bare markers without a note.
func HasExemptionMarker(line string) bool {
	return reExemptMarker.MatchString(line)
}

// ScanRepo reads a repository through a symlink-confined os.Root and evaluates PQC posture.
func ScanRepo(ctx context.Context, repoRoot string, pol policy.Policy) (*model.ScanResult, error) {
	start := time.Now()
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, err
	}

	ledger, err := policy.LoadFeedback(absRoot)
	if err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	files := map[string][]byte{}
	walkErr := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, inErr error) error {
		if inErr != nil {
			return inErr
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return infoErr
		}
		if info.Size() > 2*1024*1024 {
			return nil
		}
		rel, relErr := filepath.Rel(absRoot, path)
		if relErr != nil {
			return relErr
		}
		relSlash := filepath.ToSlash(rel)
		if !ShouldScanPath(relSlash) {
			return nil
		}
		data, readErr := root.ReadFile(rel)
		if readErr != nil {
			return readErr
		}
		files[relSlash] = data
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}

	res := evaluateFilesWithTree(absRoot, files, pol, ledger, time.Now().UTC(), NewRootSSHTree(absRoot))
	res.CommitSHA = gitHeadSHA(ctx, absRoot)
	res.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
	return res, nil
}

// EvaluateFiles is the pure core engine over an in-memory file map with no filesystem or git I/O.
func EvaluateFiles(repoLabel string, files map[string][]byte, pol policy.Policy, ledger *policy.FeedbackLedger, now time.Time) *model.ScanResult {
	return evaluateFilesWithTree(repoLabel, files, pol, ledger, now, NewMapSSHTree(files))
}

func evaluateFilesWithTree(repoLabel string, files map[string][]byte, pol policy.Policy, ledger *policy.FeedbackLedger, now time.Time, sshTree SSHFileTree) *model.ScanResult {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var (
		certsInspected int
		postures       = make([]model.FilePosture, 0, len(paths))
		assets         = []model.Asset{}
		allFindings    = []model.Finding{}
	)

	for _, rel := range paths {
		var fileAssets []model.Asset
		fp, cCount := ScanFileBytesWithTree(rel, files[rel], pol, &fileAssets, sshTree)
		certsInspected += cCount
		postures = append(postures, fp)
		assets = append(assets, fileAssets...)
		allFindings = append(allFindings, fp.Findings...)
	}

	allFindings = append(allFindings, CheckCrossFileCompat(postures)...)

	type findingKey struct {
		rule model.RuleID
		file string
		line int
		fp   model.Fingerprint
	}
	seenFinding := make(map[findingKey]bool, len(allFindings))
	active := []model.Finding{}
	var (
		exemptedCount  int
		testSuppressed int
		feedbackMuted  int
	)
	for _, f := range allFindings {
		fk := findingKey{rule: f.RuleID, file: f.File, line: f.Line, fp: f.Fingerprint}
		if seenFinding[fk] {
			continue
		}
		seenFinding[fk] = true
		if f.Exempted {
			exemptedCount++
			continue
		}
		if f.IsTest && !pol.FlagTestFiles {
			testSuppressed++
			continue
		}
		if fb, ok := ledger.Lookup(f.Fingerprint, now); ok {
			f.Feedback = fb.Status
			if fb.Status == model.FeedbackFalsePos || fb.Status == model.FeedbackUnimportant {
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
		Repo:           repoLabel,
		Policy:         string(pol.Profile),
		FilesScanned:   len(paths),
		CertsInspected: certsInspected,
		ActiveFindings: active,
		ExemptedCount:  exemptedCount,
		TestSuppressed: testSuppressed,
		FeedbackMuted:  feedbackMuted,
		Assets:         assets,
	}
}

// ScanFileBytes evaluates a single file's contents in memory (shared by EvaluateFiles and diffgate).
func ScanFileBytes(relPath string, data []byte, pol policy.Policy, assets *[]model.Asset) (model.FilePosture, int) {
	return ScanFileBytesWithTree(relPath, data, pol, assets, nil)
}

// ScanFileBytesWithTree evaluates a file's contents in memory and, when sshTree is non-nil,
// resolves OpenSSH Include directives strictly within that verified tree.
func ScanFileBytesWithTree(relPath string, data []byte, pol policy.Policy, assets *[]model.Asset, sshTree SSHFileTree) (model.FilePosture, int) {
	relPath = filepath.ToSlash(relPath)
	fp := model.FilePosture{File: relPath}
	ext := strings.ToLower(filepath.Ext(relPath))

	if ext == ".pem" || ext == ".crt" || ext == ".cer" {
		c := scanCertFile(relPath, data, pol, &fp, assets)
		return fp, c
	}

	content := string(data)
	lines := strings.Split(content, "\n")

	if isProxyConfigPath(relPath) {
		scanProxyTLSConfig(relPath, data, lines, &fp, assets)
	}
	if isSSHConfigPath(relPath) {
		var sshAssets []model.Asset
		sshFP := model.FilePosture{File: relPath}
		scanSSHConfig(relPath, lines, pol, &sshFP, &sshAssets)
		if sshFP.SSH.HasInclude && sshTree != nil {
			if resolved, resErr := ResolveSSHConfig(relPath, data, sshTree); resErr == nil {
				var resolvedAssets []model.Asset
				effFP := ScanResolvedSSHConfig(resolved, pol, &resolvedAssets)
				sshFP.SSH = effFP.SSH
				sshFP.Findings = effFP.Findings
				sshAssets = resolvedAssets
			}
		}
		fp.SSH = sshFP.SSH
		fp.Findings = append(fp.Findings, sshFP.Findings...)
		if assets != nil {
			*assets = append(*assets, sshAssets...)
		}
	}
	if ext == ".go" {
		scanGoFile(relPath, content, lines, pol, &fp, assets)
	}
	scanAppSource(relPath, data, lines, pol, &fp, assets)
	scanRuntimeManifest(relPath, lines, pol, &fp)
	scanIaCAndK8s(relPath, data, lines, pol, &fp, assets)

	return fp, 0
}

// ShouldScanPath reports whether relPath is in scope for PQC static analysis.
func ShouldScanPath(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	ext := strings.ToLower(filepath.Ext(rel))
	if strings.HasPrefix(base, "dockerfile") || strings.HasPrefix(base, "sshd_config") || strings.HasPrefix(base, "ssh_config") {
		return true
	}
	switch base {
	case "go.mod", "package.json", "cargo.toml":
		return true
	case "package-lock.json", "tsconfig.json", "composer.lock":
		return false
	}
	switch ext {
	case ".pem", ".crt", ".cer", ".conf", ".cfg", ".haproxy", ".hcl", ".toml", ".go", ".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".java", ".kt", ".rs", ".tf", ".yaml", ".yml", ".json", ".tpl":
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

type lineExemption struct {
	exempt bool
	note   string
}

// fileExemptionCache computes inline exemption annotations at most once per source line
// so AST walks over single-line or minified files remain O(file_bytes) instead of quadratic.
type fileExemptionCache struct {
	lines []string
	cache map[int]lineExemption
}

func newFileExemptionCache(lines []string) *fileExemptionCache {
	return &fileExemptionCache{lines: lines}
}

func (c *fileExemptionCache) lookup(lineNo int) (bool, string) {
	if c == nil || lineNo < 1 || lineNo > len(c.lines) {
		return false, ""
	}
	if c.cache != nil {
		if hit, ok := c.cache[lineNo]; ok {
			return hit.exempt, hit.note
		}
	} else {
		c.cache = make(map[int]lineExemption, 4)
	}
	ex, note := hasInlineExemption(c.lines[lineNo-1])
	c.cache[lineNo] = lineExemption{exempt: ex, note: note}
	return ex, note
}

func gitHeadSHA(ctx context.Context, repoRoot string) string {
	cmd := exec.CommandContext(ctx, "git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-C", repoRoot, "rev-parse", "HEAD")
	cmd.Env = append(os.Environ(), "GIT_NO_REPLACE_OBJECTS=1")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
