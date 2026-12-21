package governance_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const reviewRoundBaselineRelPath = "internal/governance/testdata/review_round_names.baseline"

func TestNoReviewRoundNames(t *testing.T) {
	t.Parallel()

	root := findRepoRoot(t)
	baselinePath := filepath.Join(root, filepath.FromSlash(reviewRoundBaselineRelPath))
	violations, stale, err := checkReviewRoundNames(root, baselinePath)
	if err != nil {
		t.Fatalf("review-round name check failed: %v", err)
	}
	for _, msg := range violations {
		t.Error(msg)
	}
	for _, msg := range stale {
		t.Error(msg)
	}
}

func TestReviewRoundNameChecker(t *testing.T) {
	t.Parallel()

	t.Run("accepts behavioural names and domain tokens", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureFile(t, dir, "internal/example/behaviour_test.go", `package example_test

import "testing"

func helperLoop4() {}

func TestLoopbackSelfTest(t *testing.T) {}
func TestAuditLedgerRoundTrip(t *testing.T) {}
func TestBackground2Worker(t *testing.T) {}
func TestWorkaround2Fallback(t *testing.T) {}
func TestSurround2Delimiter(t *testing.T) {}
func TestProbeTLSTLS12Downgrade(t *testing.T) {}
func TestOpenAPIV3Schema(t *testing.T) {}
func TestSchemaV2Validation(t *testing.T) {}
func TestX509V3Extensions(t *testing.T) {}
func TestProxyProtocolV2(t *testing.T) {}
func TestOAuthV2Flow(t *testing.T) {}
func TestP12CertificateParsing(t *testing.T) {}
func TestWAFV2Association(t *testing.T) {}
func TestAWSS3BucketPolicy(t *testing.T) {}
func TestScanS3Bucket(t *testing.T) {}
func TestDiscoverK8sIngress(t *testing.T) {}
func TestEnvoyL7RateLimit(t *testing.T) {}
func TestHTTP2Cleartext(t *testing.T) {}
func TestNISTP256Curve(t *testing.T) {}
func TestX509Certificate(t *testing.T) {}
func TestMigrateStackedBranchesWave1ToWave2(t *testing.T) {}
func TestHardeningPillar1_EdgeWAF(t *testing.T) {}
func TestCLITrack2AVerify(t *testing.T) {}
`)
		writeFixtureFile(t, dir, "internal/example/openapi_v3_test.go", "package example_test\n")
		writeFixtureFile(t, dir, "internal/example/waf_v2_test.go", "package example_test\n")
		writeFixtureFile(t, dir, "internal/example/p12_test.go", "package example_test\n")
		writeFixtureFile(t, dir, "internal/example/topic_track1b_test.go", `package example_test

import "testing"

func TestTopicTrack1b_ParamCaseSensitivity(t *testing.T) {}
`)
		baseline := writeFixtureFile(t, dir, "baseline.txt", "# shrink-only baseline\n")

		violations, stale, err := checkReviewRoundNames(dir, baseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(violations) != 0 {
			t.Fatalf("expected no violations, got %v", violations)
		}
		if len(stale) != 0 {
			t.Fatalf("expected no stale entries, got %v", stale)
		}
	})

	t.Run("rejects review markers and finding IDs with fix guidance", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureFile(t, dir, "internal/fleet/resume_round2_test.go", `package fleet_test

import "testing"

func TestFleetResumeCleanName(t *testing.T) {}
`)
		writeFixtureFile(t, dir, "internal/fleet/resume_loop12_test.go", `package fleet_test

import "testing"

func TestFleetW1MergedPRReopens(t *testing.T) {}
func TestFleetW5AndV5Residual(t *testing.T) {}
func TestHardeningRemediationTrack1b_B3(t *testing.T) {}
func TestHardeningFixRound3_Blocking(t *testing.T) {}
func TestProbeNit5_TargetOrder(t *testing.T) {}
func TestScannerBlocking19_Timeout(t *testing.T) {}
func TestDiffGateFinding4_Allowlist(t *testing.T) {}
`)
		writeFixtureFile(t, dir, "internal/fleet/fleet_b3_test.go", `package fleet_test

import "testing"

func TestFleetLoop_4_SplitToken(t *testing.T) {}
func TestPRLOOP4Uppercase(t *testing.T) {}
func TestPRROUND2Uppercase(t *testing.T) {}
func TestTLSROUND2Uppercase(t *testing.T) {}
func TestFleetRound2bSuffix(t *testing.T) {}
`)
		writeFixtureFile(t, dir, "internal/fleet/hardeningloop4_test.go", "package fleet_test\n")
		writeFixtureFile(t, dir, "internal/fleet/hardeninground2_test.go", "package fleet_test\n")
		writeFixtureFile(t, dir, "internal/fleet/schemaround2_test.go", "package fleet_test\n")
		writeFixtureFile(t, dir, "internal/fleet/round2fix_test.go", "package fleet_test\n")
		baseline := writeFixtureFile(t, dir, "baseline.txt", "")

		violations, stale, err := checkReviewRoundNames(dir, baseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(stale) != 0 {
			t.Fatalf("expected no stale entries, got %v", stale)
		}

		expected := []string{
			"internal/fleet/fleet_b3_test.go:",
			"internal/fleet/hardeningloop4_test.go:",
			"internal/fleet/hardeninground2_test.go:",
			"internal/fleet/resume_loop12_test.go:",
			"internal/fleet/resume_round2_test.go:",
			"internal/fleet/round2fix_test.go:",
			"internal/fleet/schemaround2_test.go:",
			"TestFleetLoop_4_SplitToken",
			"TestPRLOOP4Uppercase",
			"TestPRROUND2Uppercase",
			"TestTLSROUND2Uppercase",
			"TestFleetRound2bSuffix",
			"TestFleetW1MergedPRReopens",
			"TestFleetW5AndV5Residual",
			"TestHardeningRemediationTrack1b_B3",
			"TestHardeningFixRound3_Blocking",
			"TestProbeNit5_TargetOrder",
			"TestScannerBlocking19_Timeout",
			"TestDiffGateFinding4_Allowlist",
		}
		if len(violations) != len(expected) {
			t.Fatalf("expected %d violations, got %d:\n%s", len(expected), len(violations), strings.Join(violations, "\n"))
		}
		joined := strings.Join(violations, "\n")
		for _, want := range expected {
			if !strings.Contains(joined, want) {
				t.Errorf("expected violation mentioning %q, got:\n%s", want, joined)
			}
		}
		for _, msg := range violations {
			if !strings.Contains(msg, "add the case as a table row in <topic>_test.go and name the test after the behaviour") {
				t.Errorf("violation missing fix guidance: %s", msg)
			}
		}
	})

	t.Run("shrink-only baseline passes exact entries and fails on stale or new entries", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureFile(t, dir, "internal/fleet/resume_round2_test.go", `package fleet_test

import "testing"

func TestFleetW1Example(t *testing.T) {}
`)
		exactBaseline := writeFixtureFile(t, dir, "exact.baseline", strings.Join([]string{
			"# comment",
			"file:internal/fleet/resume_round2_test.go",
			"func:internal/fleet/resume_round2_test.go:TestFleetW1Example",
		}, "\n")+"\n")

		violations, stale, err := checkReviewRoundNames(dir, exactBaseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(violations) != 0 || len(stale) != 0 {
			t.Fatalf("expected clean baseline pass, got violations=%v stale=%v", violations, stale)
		}

		staleBaseline := writeFixtureFile(t, dir, "stale.baseline", strings.Join([]string{
			"file:internal/fleet/resume_round2_test.go",
			"func:internal/fleet/resume_round2_test.go:TestFleetW1Example",
			"func:internal/fleet/resume_round2_test.go:TestFleetW2Gone",
		}, "\n")+"\n")

		violations, stale, err = checkReviewRoundNames(dir, staleBaseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(violations) != 0 {
			t.Fatalf("expected no new violations, got %v", violations)
		}
		if len(stale) != 1 || !strings.Contains(stale[0], "TestFleetW2Gone") || !strings.Contains(stale[0], "delete it") {
			t.Fatalf("expected stale entry instructing deletion, got %v", stale)
		}
	})

	t.Run("fails loudly on missing unreadable or malformed baseline", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureFile(t, dir, "internal/example/ok_test.go", "package example_test\n")

		if _, _, err := checkReviewRoundNames(dir, filepath.Join(dir, "does_not_exist.baseline")); err == nil {
			t.Error("expected error for missing baseline file")
		}
		if _, _, err := checkReviewRoundNames(dir, dir); err == nil {
			t.Error("expected error for unreadable directory baseline")
		}

		malformedCases := []struct {
			name    string
			content string
		}{
			{name: "unknown_prefix", content: "other:internal/example/ok_test.go\n"},
			{name: "missing_func_name", content: "func:internal/example/ok_test.go\n"},
			{name: "non_test_file_path", content: "file:internal/example/ok.go\n"},
			{name: "non_test_func_name", content: "func:internal/example/ok_test.go:helperFn\n"},
			{name: "path_traversal", content: "file:../outside_test.go\n"},
			{name: "duplicate_entry", content: "file:internal/example/ok_test.go\nfile:internal/example/ok_test.go\n"},
			{name: "leading_space", content: " file:internal/example/ok_test.go\n"},
		}
		for _, tc := range malformedCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				path := writeFixtureFile(t, dir, tc.name+".baseline", tc.content)
				if _, _, err := checkReviewRoundNames(dir, path); err == nil {
					t.Errorf("expected malformed baseline %q to fail", tc.name)
				}
			})
		}
	})
}

func checkReviewRoundNames(root, baselinePath string) ([]string, []string, error) {
	baseline, err := loadReviewRoundBaseline(baselinePath)
	if err != nil {
		return nil, nil, err
	}

	fset := token.NewFileSet()
	observed := make(map[string]bool)
	var violations []string

	err = walkRepoGoFiles(root, true, func(relPath, absPath string) error {
		if marker, bad := reviewRoundMarker(filepath.Base(relPath), true); bad {
			key := "file:" + relPath
			observed[key] = true
			if !baseline[key] {
				violations = append(violations, fmt.Sprintf(
					"%s: test file name carries review marker %q; add the case as a table row in <topic>_test.go and name the test after the behaviour",
					relPath, marker,
				))
			}
		}

		f, parseErr := parser.ParseFile(fset, absPath, nil, 0)
		if parseErr != nil {
			return fmt.Errorf("%s: parse AST: %w", relPath, parseErr)
		}

		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Test") {
				continue
			}
			marker, bad := reviewRoundMarker(fn.Name.Name, false)
			if !bad {
				continue
			}
			key := "func:" + relPath + ":" + fn.Name.Name
			observed[key] = true
			if !baseline[key] {
				line := fset.Position(fn.Pos()).Line
				violations = append(violations, fmt.Sprintf(
					"%s:%d: test function %s carries review marker %q; add the case as a table row in <topic>_test.go and name the test after the behaviour",
					relPath, line, fn.Name.Name, marker,
				))
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	displayBaseline := baselineDisplayPath(root, baselinePath)
	var stale []string
	for _, entry := range sortedKeys(baseline) {
		if !observed[entry] {
			stale = append(stale, fmt.Sprintf(
				"stale baseline entry %q in %s no longer matches any violation; delete it from the baseline",
				entry, displayBaseline,
			))
		}
	}

	return violations, stale, nil
}

func loadReviewRoundBaseline(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read review-round baseline %s: %w", path, err)
	}

	entries := make(map[string]bool)
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for idx, line := range lines {
		lineNo := idx + 1
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.TrimSpace(line) != line {
			return nil, fmt.Errorf("%s:%d: malformed baseline line has surrounding whitespace %q", path, lineNo, line)
		}

		parts := strings.Split(line, ":")
		switch parts[0] {
		case "file":
			if len(parts) != 2 || !isValidBaselineRelPath(parts[1], true) {
				return nil, fmt.Errorf("%s:%d: malformed file baseline entry %q", path, lineNo, line)
			}
		case "func":
			if len(parts) != 3 || !isValidBaselineRelPath(parts[1], true) || !strings.HasPrefix(parts[2], "Test") || !token.IsIdentifier(parts[2]) {
				return nil, fmt.Errorf("%s:%d: malformed func baseline entry %q", path, lineNo, line)
			}
		default:
			return nil, fmt.Errorf("%s:%d: unknown baseline entry prefix in %q", path, lineNo, line)
		}

		if entries[line] {
			return nil, fmt.Errorf("%s:%d: duplicate baseline entry %q", path, lineNo, line)
		}
		entries[line] = true
	}

	return entries, nil
}

func reviewRoundMarker(name string, isFile bool) (string, bool) {
	stem := name
	if isFile {
		if !strings.HasSuffix(stem, "_test.go") {
			return "", false
		}
		stem = strings.TrimSuffix(stem, "_test.go")
	}

	tokens := splitNameTokens(stem)
	for i, tok := range tokens {
		low := strings.ToLower(tok)
		if isReviewKeywordWithDigits(low) {
			return tok, true
		}
		if marker, ok := embeddedLoopOrRoundMarker(tok, low); ok {
			return marker, true
		}
		if isReviewKeyword(low) && i+1 < len(tokens) && isAllASCII(tokens[i+1], isASCIIDigit) {
			return tok + "_" + tokens[i+1], true
		}
		if isFindingIDToken(tok) {
			return tok, true
		}
	}
	return "", false
}

func embeddedLoopOrRoundMarker(tok, low string) (string, bool) {
	for _, kw := range []string{"loop", "round"} {
		offset := 0
		for offset < len(low) {
			idx := strings.Index(low[offset:], kw)
			if idx < 0 {
				break
			}
			pos := offset + idx
			after := pos + len(kw)
			if after < len(low) && isASCIIDigit(low[after]) {
				if kw == "round" && isEnglishRoundWordPrefix(low[:pos]) {
					offset = after
					continue
				}
				end := after
				for end < len(low) && isASCIIDigit(low[end]) {
					end++
				}
				return tok[pos:end], true
			}
			offset = after
		}
	}
	return "", false
}

func isEnglishRoundWordPrefix(prefix string) bool {
	if prefix == "" {
		return false
	}
	switch prefix {
	case "a", "ag", "g":
		return true
	}
	for _, stem := range []string{"backg", "foreg", "playg", "underg", "worka", "turna", "wrapa", "sur"} {
		if strings.HasSuffix(prefix, stem) {
			return true
		}
	}
	return false
}

func splitNameTokens(s string) []string {
	var tokens []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '_' || r == '-' }) {
		if part == "" {
			continue
		}
		start := 0
		for i := 1; i < len(part); i++ {
			prev := part[i-1]
			cur := part[i]
			nextIsLower := i+1 < len(part) && isASCIILower(part[i+1])
			boundary := (isASCIILower(prev) && isASCIIUpper(cur)) ||
				(isASCIIDigit(prev) && isASCIIUpper(cur)) ||
				(isASCIIUpper(prev) && isASCIIUpper(cur) && nextIsLower)
			if boundary {
				tokens = append(tokens, part[start:i])
				start = i
			}
		}
		tokens = append(tokens, part[start:])
	}
	return tokens
}

func isReviewKeyword(low string) bool {
	switch low {
	case "loop", "round", "nit", "nits", "blocking", "finding":
		return true
	default:
		return false
	}
}

func isReviewKeywordWithDigits(low string) bool {
	for _, prefix := range []string{"loop", "round", "nits", "nit", "blocking", "finding"} {
		if strings.HasPrefix(low, prefix) && len(low) > len(prefix) && isASCIIDigit(low[len(prefix)]) {
			return true
		}
	}
	return false
}

func isFindingIDToken(tok string) bool {
	if len(tok) < 2 || len(tok) > 3 {
		return false
	}
	switch strings.ToUpper(tok[:1]) {
	case "B", "C", "F", "M", "N", "W":
		return isAllASCII(tok[1:], isASCIIDigit)
	default:
		return false
	}
}

func isASCIILower(b byte) bool { return b >= 'a' && b <= 'z' }
func isASCIIUpper(b byte) bool { return b >= 'A' && b <= 'Z' }
func isASCIIDigit(b byte) bool { return b >= '0' && b <= '9' }

func isAllASCII(s string, pred func(byte) bool) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !pred(s[i]) {
			return false
		}
	}
	return true
}

func isValidBaselineRelPath(rel string, requireTestSuffix bool) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\\ \t\r\n:") {
		return false
	}
	if filepath.ToSlash(filepath.Clean(rel)) != rel {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, "../") {
		return false
	}
	if requireTestSuffix {
		return strings.HasSuffix(rel, "_test.go")
	}
	return strings.HasSuffix(rel, ".go")
}

func walkRepoGoFiles(root string, testsOnly bool, fn func(relPath, absPath string) error) error {
	type fileEntry struct {
		relPath string
		absPath string
	}
	var files []fileEntry
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "testdata", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") {
			return nil
		}
		if testsOnly && !strings.HasSuffix(name, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files = append(files, fileEntry{
			relPath: filepath.ToSlash(rel),
			absPath: path,
		})
		return nil
	})
	if err != nil {
		return fmt.Errorf("walk %s: %w", root, err)
	}

	sort.Slice(files, func(i, j int) bool {
		return files[i].relPath < files[j].relPath
	})
	for _, entry := range files {
		if err := fn(entry.relPath, entry.absPath); err != nil {
			return err
		}
	}
	return nil
}

func baselineDisplayPath(root, baselinePath string) string {
	if rel, err := filepath.Rel(root, baselinePath); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(baselinePath)
}

func writeFixtureFile(t *testing.T, root, relPath, content string) string {
	t.Helper()
	absPath := filepath.Join(root, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(absPath), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(absPath), err)
	}
	if err := os.WriteFile(absPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", absPath, err)
	}
	return absPath
}
