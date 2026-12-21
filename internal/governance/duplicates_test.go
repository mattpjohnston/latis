package governance_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const (
	duplicateBodiesBaselineRelPath = "internal/governance/testdata/duplicate_function_bodies.baseline"
	minDuplicateFuncLines          = 5
)

type plainFuncRecord struct {
	relPath   string
	name      string
	line      int
	normLines int
	hash      string
}

func TestNoDuplicateFunctionBodies(t *testing.T) {
	t.Parallel()

	root := findRepoRoot(t)
	baselinePath := filepath.Join(root, filepath.FromSlash(duplicateBodiesBaselineRelPath))
	violations, stale, err := checkDuplicateFunctionBodies(root, baselinePath)
	if err != nil {
		t.Fatalf("duplicate function body check failed: %v", err)
	}
	for _, msg := range violations {
		t.Error(msg)
	}
	for _, msg := range stale {
		t.Error(msg)
	}
}

func TestDuplicateFunctionBodyChecker(t *testing.T) {
	t.Parallel()

	t.Run("accepts distinct functions short duplicates and identical methods", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureFile(t, dir, "internal/alpha/alpha.go", `package alpha

type A struct{}

func shortOne(x int) int {
	y := x + 1
	return y
}

func (A) Process(x int) int {
	if x < 0 {
		return -x
	}
	if x == 0 {
		return 1
	}
	return x * 2
}

func distinctOne(x int) int {
	if x < 0 {
		return -x
	}
	if x == 0 {
		return 1
	}
	return x + 10
}
`)
		writeFixtureFile(t, dir, "internal/beta/beta.go", `package beta

type B struct{}

func shortTwo(x int) int {
	y := x + 1
	return y
}

func (B) Handle(x int) int {
	if x < 0 {
		return -x
	}
	if x == 0 {
		return 1
	}
	return x * 2
}

func distinctTwo(x int) int {
	if x < 0 {
		return -x
	}
	if x == 0 {
		return 2
	}
	return x + 10
}
`)
		baseline := writeFixtureFile(t, dir, "baseline.txt", "# shrink-only baseline\n")

		violations, stale, err := checkDuplicateFunctionBodies(dir, baseline)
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

	t.Run("rejects renamed and reformatted 5-line plain function duplicates", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureFile(t, dir, "internal/alpha/helper_test.go", `package alpha_test

func exactFiveA(x int) int {
	a := x + 1
	b := a * 2
	return b
}

func firstCopy(items []string, target string) int {
	// comment ignored during AST normalisation
	count := 0

	for _, item := range items {
		if item == target {
			count++
		}
	}
	return count
}
`)
		writeFixtureFile(t, dir, "internal/beta/helper_test.go", `package beta_test

func exactFiveB(x int) int {
	a := x + 1
	b := a * 2
	return b
}

func secondCopy(
	items []string,
	target string,
) int {
	count := 0
	for _, item := range items { if item == target { count++ } }
	return count
}
`)
		writeFixtureFile(t, dir, "internal/alpha/literal_test.go", `package alpha_test

type sampleCfg struct {
	Host string
	Port int
	Mode string
}

func buildFirstConfig() sampleCfg {
	return sampleCfg{
		Host: "localhost",
		Port: 8443,
		Mode: "strict",
	}
}
`)
		writeFixtureFile(t, dir, "internal/beta/literal_test.go", `package beta_test

type sampleCfg struct {
	Host string
	Port int
	Mode string
}

func buildSecondConfig() sampleCfg {
	return sampleCfg{Host: "localhost", Port: 8443, Mode: "strict"}
}
`)
		baseline := writeFixtureFile(t, dir, "baseline.txt", "")

		violations, stale, err := checkDuplicateFunctionBodies(dir, baseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(stale) != 0 {
			t.Fatalf("expected no stale entries, got %v", stale)
		}
		if len(violations) != 3 {
			t.Fatalf("expected 3 violations, got %d: %v", len(violations), violations)
		}
		joined := strings.Join(violations, "\n")
		for _, want := range []string{
			"internal/beta/helper_test.go:",
			"exactFiveB (5 lines) matches internal/alpha/helper_test.go:exactFiveA",
			"secondCopy (9 lines) matches internal/alpha/helper_test.go:firstCopy",
			"buildSecondConfig (7 lines) matches internal/alpha/literal_test.go:buildFirstConfig",
			"internal/testutil",
			"owning package",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("violations %q missing %q", joined, want)
			}
		}
	})

	t.Run("shrink-only baseline passes exact copy and rejects extra or stale copies", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureFile(t, dir, "internal/alpha/helper.go", `package alpha

func countMatches(items []string, target string) int {
	count := 0
	for _, item := range items {
		if item == target {
			count++
		}
	}
	return count
}
`)
		writeFixtureFile(t, dir, "internal/beta/helper.go", `package beta

func countMatchingItems(items []string, target string) int {
	count := 0
	for _, item := range items {
		if item == target {
			count++
		}
	}
	return count
}
`)
		records, err := collectDuplicatePlainFuncs(dir)
		if err != nil {
			t.Fatalf("collect duplicates: %v", err)
		}
		if len(records) != 1 || len(records[0]) != 2 {
			t.Fatalf("expected 1 group of 2 records, got %+v", records)
		}
		dup := records[0][1]
		exactLine := dup.hash + " " + dup.relPath + ":" + dup.name

		exactBaseline := writeFixtureFile(t, dir, "exact.baseline", exactLine+"\n")
		violations, stale, err := checkDuplicateFunctionBodies(dir, exactBaseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(violations) != 0 || len(stale) != 0 {
			t.Fatalf("expected clean baseline pass, got violations=%v stale=%v", violations, stale)
		}

		writeFixtureFile(t, dir, "internal/gamma/helper.go", `package gamma

func thirdCopy(items []string, target string) int {
	count := 0
	for _, item := range items {
		if item == target {
			count++
		}
	}
	return count
}
`)
		violations, stale, err = checkDuplicateFunctionBodies(dir, exactBaseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(stale) != 0 {
			t.Fatalf("expected no stale entries, got %v", stale)
		}
		if len(violations) != 1 || !strings.Contains(violations[0], "internal/gamma/helper.go:") || !strings.Contains(violations[0], "thirdCopy") {
			t.Fatalf("expected violation for unbaselined third copy, got %v", violations)
		}

		staleBaseline := writeFixtureFile(t, dir, "stale.baseline", strings.Join([]string{
			exactLine,
			dup.hash + " internal/gamma/helper.go:thirdCopy",
			strings.Repeat("a", 64) + " internal/deleted/old.go:oldCopy",
		}, "\n")+"\n")
		violations, stale, err = checkDuplicateFunctionBodies(dir, staleBaseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(violations) != 0 {
			t.Fatalf("expected no violations, got %v", violations)
		}
		if len(stale) != 1 || !strings.Contains(stale[0], "internal/deleted/old.go:oldCopy") || !strings.Contains(stale[0], "delete it") {
			t.Fatalf("expected stale entry instructing deletion, got %v", stale)
		}
	})

	t.Run("fails loudly on missing unreadable or malformed baseline", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureFile(t, dir, "internal/example/ok.go", "package example\n")

		if _, _, err := checkDuplicateFunctionBodies(dir, filepath.Join(dir, "missing.baseline")); err == nil {
			t.Error("expected error for missing baseline file")
		}
		if _, _, err := checkDuplicateFunctionBodies(dir, dir); err == nil {
			t.Error("expected error for unreadable directory baseline")
		}

		validHash := strings.Repeat("0", 64)
		malformedCases := []struct {
			name    string
			content string
		}{
			{name: "short_hash", content: "abcd internal/example/ok.go:foo\n"},
			{name: "uppercase_hash", content: strings.Repeat("A", 64) + " internal/example/ok.go:foo\n"},
			{name: "missing_location", content: validHash + "\n"},
			{name: "extra_field", content: validHash + " internal/example/ok.go:foo extra\n"},
			{name: "missing_func", content: validHash + " internal/example/ok.go\n"},
			{name: "non_go_path", content: validHash + " internal/example/ok.txt:foo\n"},
			{name: "invalid_ident", content: validHash + " internal/example/ok.go:123bad\n"},
			{name: "duplicate_entry", content: validHash + " internal/example/ok.go:foo\n" + validHash + " internal/example/ok.go:foo\n"},
		}
		for _, tc := range malformedCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				path := writeFixtureFile(t, dir, tc.name+".baseline", tc.content)
				if _, _, err := checkDuplicateFunctionBodies(dir, path); err == nil {
					t.Errorf("expected malformed baseline %q to fail", tc.name)
				}
			})
		}
	})
}

func checkDuplicateFunctionBodies(root, baselinePath string) ([]string, []string, error) {
	baseline, err := loadDuplicateBodiesBaseline(baselinePath)
	if err != nil {
		return nil, nil, err
	}

	groups, err := collectDuplicatePlainFuncs(root)
	if err != nil {
		return nil, nil, err
	}

	observed := make(map[string]bool)
	var violations []string
	for _, group := range groups {
		first := group[0]
		for _, dup := range group[1:] {
			key := dup.hash + " " + dup.relPath + ":" + dup.name
			observed[key] = true
			if !baseline[key] {
				violations = append(violations, fmt.Sprintf(
					"%s:%d: duplicate function body %s (%d lines) matches %s:%s; move shared helpers to internal/testutil (or the owning package for production code)",
					dup.relPath, dup.line, dup.name, dup.normLines, first.relPath, first.name,
				))
			}
		}
	}

	displayBaseline := baselineDisplayPath(root, baselinePath)
	var stale []string
	for _, entry := range sortedKeys(baseline) {
		if !observed[entry] {
			stale = append(stale, fmt.Sprintf(
				"stale baseline entry %q in %s no longer matches any duplicate function body; delete it from the baseline",
				entry, displayBaseline,
			))
		}
	}

	return violations, stale, nil
}

func collectDuplicatePlainFuncs(root string) ([][]plainFuncRecord, error) {
	fset := token.NewFileSet()
	byHash := make(map[string][]plainFuncRecord)

	err := walkRepoGoFiles(root, false, func(relPath, absPath string) error {
		f, parseErr := parser.ParseFile(fset, absPath, nil, 0)
		if parseErr != nil {
			return fmt.Errorf("%s: parse AST: %w", relPath, parseErr)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Body == nil {
				continue
			}
			hash, lines, canonErr := canonicalPlainFunc(fset, fn)
			if canonErr != nil {
				return fmt.Errorf("%s:%s: canonicalise AST: %w", relPath, fn.Name.Name, canonErr)
			}
			byHash[hash] = append(byHash[hash], plainFuncRecord{
				relPath:   relPath,
				name:      fn.Name.Name,
				line:      fset.Position(fn.Pos()).Line,
				normLines: lines,
				hash:      hash,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	var groups [][]plainFuncRecord
	for _, records := range byHash {
		if len(records) < 2 {
			continue
		}
		maxLines := 0
		for _, r := range records {
			if r.normLines > maxLines {
				maxLines = r.normLines
			}
		}
		if maxLines < minDuplicateFuncLines {
			continue
		}
		for i := range records {
			records[i].normLines = maxLines
		}
		sort.Slice(records, func(i, j int) bool {
			if records[i].relPath != records[j].relPath {
				return records[i].relPath < records[j].relPath
			}
			if records[i].name != records[j].name {
				return records[i].name < records[j].name
			}
			return records[i].line < records[j].line
		})
		groups = append(groups, records)
	}

	sort.Slice(groups, func(i, j int) bool {
		a, b := groups[i][0], groups[j][0]
		if a.relPath != b.relPath {
			return a.relPath < b.relPath
		}
		if a.name != b.name {
			return a.name < b.name
		}
		if a.line != b.line {
			return a.line < b.line
		}
		return a.hash < b.hash
	})

	return groups, nil
}

func canonicalPlainFunc(fset *token.FileSet, fn *ast.FuncDecl) (string, int, error) {
	norm := &ast.FuncDecl{
		Name: ast.NewIdent("_"),
		Type: fn.Type,
		Body: fn.Body,
	}
	var canonBuf bytes.Buffer
	if err := printer.Fprint(&canonBuf, token.NewFileSet(), norm); err != nil {
		return "", 0, err
	}
	rendered := strings.TrimSpace(canonBuf.String())
	lines := strings.Count(rendered, "\n") + 1

	var srcBuf bytes.Buffer
	if err := printer.Fprint(&srcBuf, fset, fn.Body); err != nil {
		return "", 0, err
	}
	formattedLines := 0
	for _, line := range strings.Split(srcBuf.String(), "\n") {
		if strings.TrimSpace(line) != "" {
			formattedLines++
		}
	}
	if formattedLines > lines {
		lines = formattedLines
	}

	sum := sha256.Sum256([]byte(rendered))
	return hex.EncodeToString(sum[:]), lines, nil
}

func loadDuplicateBodiesBaseline(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read duplicate-bodies baseline %s: %w", path, err)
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

		fields := strings.Split(line, " ")
		if len(fields) != 2 || !isLowerHex64(fields[0]) {
			return nil, fmt.Errorf("%s:%d: malformed duplicate-body baseline entry %q", path, lineNo, line)
		}
		loc := strings.Split(fields[1], ":")
		if len(loc) != 2 || !isValidBaselineRelPath(loc[0], false) || !token.IsIdentifier(loc[1]) {
			return nil, fmt.Errorf("%s:%d: malformed duplicate-body baseline location %q", path, lineNo, line)
		}
		if entries[line] {
			return nil, fmt.Errorf("%s:%d: duplicate baseline entry %q", path, lineNo, line)
		}
		entries[line] = true
	}

	return entries, nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b < '0' || b > '9') && (b < 'a' || b > 'f') {
			return false
		}
	}
	return true
}
