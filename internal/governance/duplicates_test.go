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
		writeFixtureTree(t, dir, map[string]string{
			"internal/alpha/alpha.go": `package alpha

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
`,
			"internal/beta/beta.go": `package beta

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
`,
			"baseline.txt": "# reviewed baseline\n",
		})

		violations, stale, err := checkDuplicateFunctionBodies(dir, filepath.Join(dir, "baseline.txt"))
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
		writeFixtureTree(t, dir, map[string]string{
			"internal/alpha/helper_test.go": `package alpha_test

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
`,
			"internal/alpha/sibling_test.go": `package alpha_test

func exactFiveSibling(x int) int {
	a := x + 1
	b := a * 2
	return b
}
`,
			"internal/beta/helper_test.go": `package beta_test

func secondCopy(
	items []string,
	target string,
) int {
	count := 0
	for _, item := range items { if item == target { count++ } }
	return count
}
`,
			"internal/alpha/literal_test.go": `package alpha_test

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
`,
			"internal/beta/literal_test.go": `package beta_test

type sampleCfg struct {
	Host string
	Port int
	Mode string
}

func buildSecondConfig() sampleCfg {
	return sampleCfg{Host: "localhost", Port: 8443, Mode: "strict"}
}
`,
			"baseline.txt": "",
		})

		violations, stale, err := checkDuplicateFunctionBodies(dir, filepath.Join(dir, "baseline.txt"))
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
			"internal/alpha/sibling_test.go:3: duplicate function body exactFiveSibling (5 lines) matches internal/alpha/helper_test.go:exactFiveA; consolidate into one shared helper in internal/alpha",
			"secondCopy (9 lines) matches internal/alpha/helper_test.go:firstCopy",
			"buildSecondConfig (7 lines) matches internal/alpha/literal_test.go:buildFirstConfig",
			"owning package",
			"packageDAGRules",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("violations %q missing %q", joined, want)
			}
		}
		if strings.Contains(joined, "internal/testutil") {
			t.Errorf("violations must not advise unregistered internal/testutil:\n%s", joined)
		}
	})

	t.Run("baseline passes exact copy and rejects extra or stale copies", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureTree(t, dir, map[string]string{
			"internal/alpha/helper.go": `package alpha

func countMatches(items []string, target string) int {
	count := 0
	for _, item := range items {
		if item == target {
			count++
		}
	}
	return count
}
`,
			"internal/beta/helper.go": `package beta

func countMatchingItems(items []string, target string) int {
	count := 0
	for _, item := range items {
		if item == target {
			count++
		}
	}
	return count
}
`,
		})
		records, err := collectDuplicatePlainFuncs(dir)
		if err != nil {
			t.Fatalf("collect duplicates: %v", err)
		}
		if len(records) != 1 || len(records[0]) != 2 {
			t.Fatalf("expected 1 group of 2 records, got %+v", records)
		}
		dup := records[0][1]
		exactLine := dup.hash + " " + dup.relPath + ":" + dup.name

		writeFixtureTree(t, dir, map[string]string{"exact.baseline": exactLine + "\n"})
		exactBaseline := filepath.Join(dir, "exact.baseline")
		violations, stale, err := checkDuplicateFunctionBodies(dir, exactBaseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(violations) != 0 || len(stale) != 0 {
			t.Fatalf("expected clean baseline pass, got violations=%v stale=%v", violations, stale)
		}

		writeFixtureTree(t, dir, map[string]string{
			"internal/gamma/helper.go": `package gamma

func thirdCopy(items []string, target string) int {
	count := 0
	for _, item := range items {
		if item == target {
			count++
		}
	}
	return count
}
`,
		})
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

		writeFixtureTree(t, dir, map[string]string{
			"stale.baseline": strings.Join([]string{
				exactLine,
				dup.hash + " internal/gamma/helper.go:thirdCopy",
				strings.Repeat("a", 64) + " internal/deleted/old.go:oldCopy",
			}, "\n") + "\n",
		})
		violations, stale, err = checkDuplicateFunctionBodies(dir, filepath.Join(dir, "stale.baseline"))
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
		writeFixtureTree(t, dir, map[string]string{
			"internal/example/ok.go": "package example\n",
		})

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
				writeFixtureTree(t, dir, map[string]string{tc.name + ".baseline": tc.content})
				path := filepath.Join(dir, tc.name+".baseline")
				if _, _, err := checkDuplicateFunctionBodies(dir, path); err == nil {
					t.Errorf("expected malformed baseline %q to fail", tc.name)
				}
			})
		}
	})

	t.Run("detects alpha-renamed params locals grouped params and package-level var funcs", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureTree(t, dir, map[string]string{
			"internal/alpha/alpha.go": `package alpha

import "strings"

type cfg struct {
	Pack string
	Mode string
}

func countRuleA(findings []string, ruleID string) int {
	n := 0
	for _, f := range findings {
		if f == ruleID {
			n++
		}
	}
	return n
}

func groupedParams(x, y int) int {
	sum := x + y
	if sum < 0 {
		return -sum
	}
	return sum
}

func distinctFieldA(v string) cfg {
	s := strings.TrimSpace(v)
	if s == "" {
		s = "default"
	}
	return cfg{Pack: s}
}

func distinctPkgCallA(v string) string {
	s := strings.TrimSpace(v)
	if s == "" {
		return ""
	}
	return strings.ToLower(s)
}
`,
			"internal/beta/beta.go": `package beta

import "strings"

type cfg struct {
	Pack string
	Mode string
}

func countRuleB(items []string, target string) int {
	total := 0
	for _, item := range items {
		if item == target {
			total++
		}
	}
	return total
}

var splitParamsVar = func(a int, b int) int {
	res := a + b
	if res < 0 {
		return -res
	}
	return res
}

func distinctFieldB(v string) cfg {
	s := strings.TrimSpace(v)
	if s == "" {
		s = "default"
	}
	return cfg{Mode: s}
}

func distinctPkgCallB(v string) string {
	s := strings.TrimSpace(v)
	if s == "" {
		return ""
	}
	return strings.ToUpper(s)
}
`,
			"_fixtures/ignored_dup.go": `package fixtures

func ignoredCopy(items []string, target string) int {
	total := 0
	for _, item := range items {
		if item == target {
			total++
		}
	}
	return total
}
`,
			"baseline.txt": "",
		})

		violations, stale, err := checkDuplicateFunctionBodies(dir, filepath.Join(dir, "baseline.txt"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(stale) != 0 {
			t.Fatalf("expected no stale entries, got %v", stale)
		}
		joined := strings.Join(violations, "\n")
		if len(violations) != 2 {
			t.Fatalf("expected 2 violations, got %d:\n%s", len(violations), joined)
		}
		for _, want := range []string{
			"internal/beta/beta.go:",
			"countRuleB",
			"internal/alpha/alpha.go:countRuleA",
			"splitParamsVar",
			"internal/alpha/alpha.go:groupedParams",
			"packageDAGRules",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("expected violation mentioning %q, got:\n%s", want, joined)
			}
		}
		if strings.Contains(joined, "internal/testutil") {
			t.Errorf("remediation advice must not point at unregistered internal/testutil:\n%s", joined)
		}
	})

	t.Run("handles signature type shadowing grouped callbacks and nested or named map literals", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureTree(t, dir, map[string]string{
			"internal/alpha/alpha.go": `package alpha

import (
	"net/http"
	"net/url"
	"strings"
	"text/template"
)

type customMap map[string]int
type funcAlias = template.FuncMap
type table[T any] []T

type pair struct {
	Pack string
	Mode string
}

func stripA(url url.URL) url.URL {
	url.Fragment = ""
	url.RawQuery = ""
	return url
}

func callA(read, write func(p []byte)) {
	read(nil)
	write(nil)
	read(nil)
}

func nestedMapA(k string) []map[string]int {
	if k == "" {
		return nil
	}
	return []map[string]int{{k: 1}}
}

func headerMapA(key, value string) http.Header {
	if key == "" {
		return nil
	}
	return http.Header{key: {value}}
}

func namedMapA(k string) customMap {
	if k == "" {
		return nil
	}
	return customMap{k: 1}
}

func aliasMapA(k string) funcAlias {
	if k == "" {
		return nil
	}
	return funcAlias{k: strings.TrimSpace}
}

func genericTableA(k string) table[map[string]int] {
	if k == "" {
		return nil
	}
	return table[map[string]int]{{k: 1}}
}

func constrainedMapA[T ~map[string]int](k string) T {
	if k == "" {
		return nil
	}
	return T{k: 1}
}

func typeSwitchA(x any) string {
	switch url := x.(type) {
	case url.URL:
		return url.Host
	}
	return ""
}

func structFieldShadowA(Pack string) pair {
	if Pack == "" {
		return pair{}
	}
	return pair{Pack: Pack}
}
`,
			"internal/beta/beta.go": `package beta

import (
	"net/http"
	"net/url"
	"strings"
	"text/template"
)

type customMap map[string]int
type funcAlias = template.FuncMap
type table[T any] []T

type pair struct {
	Pack string
	Mode string
}

func stripB(u url.URL) url.URL {
	u.Fragment = ""
	u.RawQuery = ""
	return u
}

func callB(read func(q []byte), write func(r []byte)) {
	read(nil)
	write(nil)
	read(nil)
}

func nestedMapB(key string) []map[string]int {
	if key == "" {
		return nil
	}
	return []map[string]int{{key: 1}}
}

func headerMapB(h, v string) http.Header {
	if h == "" {
		return nil
	}
	return http.Header{h: {v}}
}

func namedMapB(item string) customMap {
	if item == "" {
		return nil
	}
	return customMap{item: 1}
}

func aliasMapB(key string) funcAlias {
	if key == "" {
		return nil
	}
	return funcAlias{key: strings.TrimSpace}
}

func genericTableB(key string) table[map[string]int] {
	if key == "" {
		return nil
	}
	return table[map[string]int]{{key: 1}}
}

func constrainedMapB[M ~map[string]int](item string) M {
	if item == "" {
		return nil
	}
	return M{item: 1}
}

func typeSwitchB(x any) string {
	switch u := x.(type) {
	case url.URL:
		return u.Host
	}
	return ""
}

func structFieldShadowB(Mode string) pair {
	if Mode == "" {
		return pair{}
	}
	return pair{Mode: Mode}
}
`,
			"baseline.txt": "",
		})

		violations, stale, err := checkDuplicateFunctionBodies(dir, filepath.Join(dir, "baseline.txt"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(stale) != 0 {
			t.Fatalf("expected no stale entries, got %v", stale)
		}
		joined := strings.Join(violations, "\n")
		expected := []string{
			"stripB",
			"callB",
			"nestedMapB",
			"headerMapB",
			"namedMapB",
			"aliasMapB",
			"genericTableB",
			"constrainedMapB",
			"typeSwitchB",
		}
		for _, want := range expected {
			if !strings.Contains(joined, want) {
				t.Errorf("expected violation mentioning %q, got:\n%s", want, joined)
			}
		}
		if strings.Contains(joined, "structFieldShadowB") {
			t.Errorf("distinct struct fields shadowed by params must not collide:\n%s", joined)
		}
		if len(violations) != len(expected) {
			t.Fatalf("expected %d violations, got %d:\n%s", len(expected), len(violations), joined)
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
				advice := duplicateRemediationAdvice(first.relPath, dup.relPath)
				violations = append(violations, fmt.Sprintf(
					"%s:%d: duplicate function body %s (%d lines) matches %s:%s; %s",
					dup.relPath, dup.line, dup.name, dup.normLines, first.relPath, first.name, advice,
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

func duplicateRemediationAdvice(firstRelPath, dupRelPath string) string {
	firstDir := filepath.ToSlash(filepath.Dir(firstRelPath))
	dupDir := filepath.ToSlash(filepath.Dir(dupRelPath))
	if firstDir == dupDir {
		return fmt.Sprintf("consolidate into one shared helper in %s", dupDir)
	}
	return "move the shared helper to the owning package (or a shared package registered in packageDAGRules in internal/governance/arch_test.go)"
}

func collectDuplicatePlainFuncs(root string) ([][]plainFuncRecord, error) {
	fset := token.NewFileSet()
	type parsedFile struct {
		relPath string
		pkgKey  string
		file    *ast.File
	}
	var parsed []parsedFile
	pkgTypes := make(map[string]map[string]declaredType)

	err := walkRepoGoFiles(root, false, func(relPath, absPath string) error {
		f, parseErr := parser.ParseFile(fset, absPath, nil, 0)
		if parseErr != nil {
			return fmt.Errorf("%s: parse AST: %w", relPath, parseErr)
		}
		pkgKey := filepath.ToSlash(filepath.Dir(relPath)) + ":" + f.Name.Name
		if pkgTypes[pkgKey] == nil {
			pkgTypes[pkgKey] = make(map[string]declaredType)
		}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				if ts, ok := spec.(*ast.TypeSpec); ok && ts.Name != nil && ts.Name.Name != "_" {
					pkgTypes[pkgKey][ts.Name.Name] = declaredType{
						typeParams: extractTypeParamNames(ts.TypeParams),
						underlying: ts.Type,
					}
				}
			}
		}
		parsed = append(parsed, parsedFile{
			relPath: relPath,
			pkgKey:  pkgKey,
			file:    f,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	byHash := make(map[string][]plainFuncRecord)
	for _, pf := range parsed {
		relPath := pf.relPath
		filePkgTypes := pkgTypes[pf.pkgKey]
		recordFunc := func(name string, pos token.Pos, ft *ast.FuncType, body *ast.BlockStmt) error {
			hash, lines, canonErr := canonicalPlainFunc(fset, ft, body, filePkgTypes)
			if canonErr != nil {
				return fmt.Errorf("%s:%s: canonicalise AST: %w", relPath, name, canonErr)
			}
			byHash[hash] = append(byHash[hash], plainFuncRecord{
				relPath:   relPath,
				name:      name,
				line:      fset.Position(pos).Line,
				normLines: lines,
				hash:      hash,
			})
			return nil
		}
		for _, decl := range pf.file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv != nil || d.Body == nil {
					continue
				}
				if err := recordFunc(d.Name.Name, d.Pos(), d.Type, d.Body); err != nil {
					return nil, err
				}
			case *ast.GenDecl:
				if d.Tok != token.VAR {
					continue
				}
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, name := range vs.Names {
						if i >= len(vs.Values) {
							continue
						}
						fl := unwrapFuncLit(vs.Values[i])
						if fl == nil || fl.Body == nil {
							continue
						}
						if err := recordFunc(name.Name, name.Pos(), fl.Type, fl.Body); err != nil {
							return nil, err
						}
					}
				}
			}
		}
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

func unwrapFuncLit(expr ast.Expr) *ast.FuncLit {
	for {
		paren, ok := expr.(*ast.ParenExpr)
		if !ok {
			break
		}
		expr = paren.X
	}
	fl, _ := expr.(*ast.FuncLit)
	return fl
}

type declaredType struct {
	typeParams []string
	underlying ast.Expr
}

type typeRef struct {
	expr  ast.Expr
	subst map[string]typeRef
}

func extractTypeParamNames(fl *ast.FieldList) []string {
	if fl == nil {
		return nil
	}
	var names []string
	for _, f := range fl.List {
		for _, n := range f.Names {
			names = append(names, n.Name)
		}
	}
	return names
}

func canonicalPlainFunc(fset *token.FileSet, ft *ast.FuncType, body *ast.BlockStmt, pkgTypes map[string]declaredType) (string, int, error) {
	var srcBuf bytes.Buffer
	if err := printer.Fprint(&srcBuf, fset, body); err != nil {
		return "", 0, err
	}
	formattedLines := 0
	for _, line := range strings.Split(srcBuf.String(), "\n") {
		if strings.TrimSpace(line) != "" {
			formattedLines++
		}
	}

	alpha := &alphaNormaliser{pkgTypes: pkgTypes}
	alpha.pushScope()
	normType := alpha.normaliseFuncType(ft)
	alpha.visitStmts(body.List)
	alpha.popScope()

	norm := &ast.FuncDecl{
		Name: ast.NewIdent("_"),
		Type: normType,
		Body: body,
	}
	var canonBuf bytes.Buffer
	if err := printer.Fprint(&canonBuf, token.NewFileSet(), norm); err != nil {
		return "", 0, err
	}
	rendered := strings.TrimSpace(canonBuf.String())
	lines := strings.Count(rendered, "\n") + 1
	if formattedLines > lines {
		lines = formattedLines
	}

	sum := sha256.Sum256([]byte(rendered))
	return hex.EncodeToString(sum[:]), lines, nil
}

type alphaNormaliser struct {
	scopes     []map[string]string
	typeScopes []map[string]declaredType
	pkgTypes   map[string]declaredType
	counter    int
}

func (a *alphaNormaliser) pushScope() {
	a.scopes = append(a.scopes, make(map[string]string))
	a.typeScopes = append(a.typeScopes, make(map[string]declaredType))
}

func (a *alphaNormaliser) popScope() {
	a.scopes = a.scopes[:len(a.scopes)-1]
	a.typeScopes = a.typeScopes[:len(a.typeScopes)-1]
}

func (a *alphaNormaliser) lookupType(name string) (declaredType, bool) {
	for i := len(a.typeScopes) - 1; i >= 0; i-- {
		if t, ok := a.typeScopes[i][name]; ok {
			return t, true
		}
	}
	if t, ok := a.pkgTypes[name]; ok {
		return t, true
	}
	return declaredType{}, false
}

func (a *alphaNormaliser) nextCanonName() string {
	canon := fmt.Sprintf("v%d", a.counter)
	a.counter++
	return canon
}

func (a *alphaNormaliser) bind(name string) string {
	if name == "" || name == "_" {
		return name
	}
	top := a.scopes[len(a.scopes)-1]
	if existing, ok := top[name]; ok {
		return existing
	}
	canon := a.nextCanonName()
	top[name] = canon
	return canon
}

func (a *alphaNormaliser) lookup(name string) (string, bool) {
	for i := len(a.scopes) - 1; i >= 0; i-- {
		if canon, ok := a.scopes[i][name]; ok {
			return canon, true
		}
	}
	return "", false
}

func (a *alphaNormaliser) renameIdent(id *ast.Ident) {
	if id == nil || id.Name == "_" {
		return
	}
	if canon, ok := a.lookup(id.Name); ok {
		id.Name = canon
	}
}

func (a *alphaNormaliser) expandTypeParams(fl *ast.FieldList) *ast.FieldList {
	if fl == nil {
		return nil
	}
	out := &ast.FieldList{}
	var boundNames []string
	var boundConstraints []ast.Expr
	for _, f := range fl.List {
		if len(f.Names) == 0 {
			out.List = append(out.List, &ast.Field{Type: f.Type, Tag: f.Tag})
			continue
		}
		for _, n := range f.Names {
			newName := a.bind(n.Name)
			boundNames = append(boundNames, newName)
			boundConstraints = append(boundConstraints, f.Type)
			out.List = append(out.List, &ast.Field{
				Names: []*ast.Ident{ast.NewIdent(newName)},
				Type:  f.Type,
				Tag:   f.Tag,
			})
		}
	}
	for _, f := range fl.List {
		a.visitExpr(f.Type)
	}
	topTypes := a.typeScopes[len(a.typeScopes)-1]
	for i, name := range boundNames {
		topTypes[name] = declaredType{underlying: boundConstraints[i]}
	}
	return out
}

func (a *alphaNormaliser) visitFieldListTypes(fl *ast.FieldList) {
	if fl == nil {
		return
	}
	for _, f := range fl.List {
		a.visitExpr(f.Type)
	}
}

func (a *alphaNormaliser) bindFieldListNames(fl *ast.FieldList) *ast.FieldList {
	if fl == nil {
		return nil
	}
	out := &ast.FieldList{}
	for _, f := range fl.List {
		if len(f.Names) == 0 {
			out.List = append(out.List, &ast.Field{Type: f.Type, Tag: f.Tag})
			continue
		}
		for _, n := range f.Names {
			newName := a.bind(n.Name)
			out.List = append(out.List, &ast.Field{
				Names: []*ast.Ident{ast.NewIdent(newName)},
				Type:  f.Type,
				Tag:   f.Tag,
			})
		}
	}
	return out
}

func (a *alphaNormaliser) normaliseUnnamedFieldList(fl *ast.FieldList) *ast.FieldList {
	if fl == nil {
		return nil
	}
	out := &ast.FieldList{}
	for _, f := range fl.List {
		a.visitExpr(f.Type)
		count := len(f.Names)
		if count == 0 {
			count = 1
		}
		for i := 0; i < count; i++ {
			out.List = append(out.List, &ast.Field{Type: f.Type, Tag: f.Tag})
		}
	}
	return out
}

func (a *alphaNormaliser) normaliseFuncType(ft *ast.FuncType) *ast.FuncType {
	if ft == nil {
		return nil
	}
	typeParams := a.expandTypeParams(ft.TypeParams)
	// In Go, parameter and result value identifiers are scoped to the function body,
	// never to parameter or result type expressions.
	a.visitFieldListTypes(ft.Params)
	a.visitFieldListTypes(ft.Results)
	return &ast.FuncType{
		TypeParams: typeParams,
		Params:     a.bindFieldListNames(ft.Params),
		Results:    a.bindFieldListNames(ft.Results),
	}
}

func (a *alphaNormaliser) normaliseTypePositionFuncType(ft *ast.FuncType) *ast.FuncType {
	if ft == nil {
		return nil
	}
	return &ast.FuncType{
		TypeParams: a.expandTypeParams(ft.TypeParams),
		Params:     a.normaliseUnnamedFieldList(ft.Params),
		Results:    a.normaliseUnnamedFieldList(ft.Results),
	}
}

func (a *alphaNormaliser) visitStmts(stmts []ast.Stmt) {
	for _, stmt := range stmts {
		a.visitStmt(stmt)
	}
}

func (a *alphaNormaliser) visitStmt(stmt ast.Stmt) {
	if stmt == nil {
		return
	}
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		a.pushScope()
		a.visitStmts(s.List)
		a.popScope()
	case *ast.ExprStmt:
		a.visitExpr(s.X)
	case *ast.SendStmt:
		a.visitExpr(s.Chan)
		a.visitExpr(s.Value)
	case *ast.IncDecStmt:
		a.visitExpr(s.X)
	case *ast.AssignStmt:
		for _, r := range s.Rhs {
			a.visitExpr(r)
		}
		if s.Tok == token.DEFINE {
			for _, l := range s.Lhs {
				if id, ok := l.(*ast.Ident); ok && id.Name != "_" {
					id.Name = a.bind(id.Name)
				} else {
					a.visitExpr(l)
				}
			}
		} else {
			for _, l := range s.Lhs {
				a.visitExpr(l)
			}
		}
	case *ast.GoStmt:
		a.visitExpr(s.Call)
	case *ast.DeferStmt:
		a.visitExpr(s.Call)
	case *ast.ReturnStmt:
		for _, r := range s.Results {
			a.visitExpr(r)
		}
	case *ast.BranchStmt:
	case *ast.LabeledStmt:
		a.visitStmt(s.Stmt)
	case *ast.IfStmt:
		a.pushScope()
		a.visitStmt(s.Init)
		a.visitExpr(s.Cond)
		a.visitStmt(s.Body)
		a.visitStmt(s.Else)
		a.popScope()
	case *ast.SwitchStmt:
		a.pushScope()
		a.visitStmt(s.Init)
		a.visitExpr(s.Tag)
		if s.Body != nil {
			for _, c := range s.Body.List {
				a.visitStmt(c)
			}
		}
		a.popScope()
	case *ast.TypeSwitchStmt:
		a.pushScope()
		a.visitStmt(s.Init)
		guardOrig := ""
		guardCanon := ""
		if as, ok := s.Assign.(*ast.AssignStmt); ok && as.Tok == token.DEFINE {
			for _, r := range as.Rhs {
				a.visitExpr(r)
			}
			for _, l := range as.Lhs {
				if id, ok := l.(*ast.Ident); ok && id.Name != "_" {
					guardOrig = id.Name
					guardCanon = a.nextCanonName()
					id.Name = guardCanon
				} else {
					a.visitExpr(l)
				}
			}
		} else {
			a.visitStmt(s.Assign)
		}
		if s.Body != nil {
			for _, c := range s.Body.List {
				cc, ok := c.(*ast.CaseClause)
				if !ok {
					a.visitStmt(c)
					continue
				}
				// In Go, the type-switch guard variable enters scope inside each case body,
				// not inside the case clause type expressions.
				for _, e := range cc.List {
					a.visitExpr(e)
				}
				a.pushScope()
				if guardOrig != "" {
					a.scopes[len(a.scopes)-1][guardOrig] = guardCanon
				}
				a.visitStmts(cc.Body)
				a.popScope()
			}
		}
		a.popScope()
	case *ast.CaseClause:
		for _, e := range s.List {
			a.visitExpr(e)
		}
		a.pushScope()
		a.visitStmts(s.Body)
		a.popScope()
	case *ast.SelectStmt:
		if s.Body != nil {
			for _, c := range s.Body.List {
				a.visitStmt(c)
			}
		}
	case *ast.CommClause:
		a.pushScope()
		a.visitStmt(s.Comm)
		a.visitStmts(s.Body)
		a.popScope()
	case *ast.ForStmt:
		a.pushScope()
		a.visitStmt(s.Init)
		a.visitExpr(s.Cond)
		a.visitStmt(s.Post)
		a.visitStmt(s.Body)
		a.popScope()
	case *ast.RangeStmt:
		a.visitExpr(s.X)
		a.pushScope()
		if s.Tok == token.DEFINE {
			if id, ok := s.Key.(*ast.Ident); ok && id.Name != "_" {
				id.Name = a.bind(id.Name)
			} else {
				a.visitExpr(s.Key)
			}
			if id, ok := s.Value.(*ast.Ident); ok && id.Name != "_" {
				id.Name = a.bind(id.Name)
			} else {
				a.visitExpr(s.Value)
			}
		} else {
			a.visitExpr(s.Key)
			a.visitExpr(s.Value)
		}
		a.visitStmt(s.Body)
		a.popScope()
	case *ast.DeclStmt:
		gd, ok := s.Decl.(*ast.GenDecl)
		if !ok {
			return
		}
		for _, spec := range gd.Specs {
			switch sp := spec.(type) {
			case *ast.ValueSpec:
				a.visitExpr(sp.Type)
				for _, v := range sp.Values {
					a.visitExpr(v)
				}
				for _, n := range sp.Names {
					if n.Name != "_" {
						n.Name = a.bind(n.Name)
					}
				}
			case *ast.TypeSpec:
				typeParams := extractTypeParamNames(sp.TypeParams)
				if sp.Name.Name != "_" {
					sp.Name.Name = a.bind(sp.Name.Name)
					a.typeScopes[len(a.typeScopes)-1][sp.Name.Name] = declaredType{
						typeParams: typeParams,
						underlying: sp.Type,
					}
				}
				if sp.TypeParams != nil {
					a.pushScope()
					sp.TypeParams = a.expandTypeParams(sp.TypeParams)
					a.visitExpr(sp.Type)
					a.popScope()
				} else {
					a.visitExpr(sp.Type)
				}
			}
		}
	}
}

func isMapOrSliceLitType(t ast.Expr) bool {
	switch t.(type) {
	case *ast.MapType, *ast.ArrayType, *ast.Ellipsis:
		return true
	default:
		return false
	}
}

func unwrapTypeWrappers(expr ast.Expr) ast.Expr {
	for expr != nil {
		switch t := expr.(type) {
		case *ast.ParenExpr:
			expr = t.X
		case *ast.StarExpr:
			expr = t.X
		case *ast.UnaryExpr:
			if t.Op == token.TILDE {
				expr = t.X
				continue
			}
			return expr
		case *ast.IndexExpr:
			expr = t.X
		case *ast.IndexListExpr:
			expr = t.X
		default:
			return expr
		}
	}
	return nil
}

func knownStdlibCompositeType(sel *ast.SelectorExpr) ast.Expr {
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return nil
	}
	switch pkg.Name + "." + sel.Sel.Name {
	case "http.Header", "url.Values", "textproto.MIMEHeader", "mail.Header":
		return &ast.MapType{
			Key:   ast.NewIdent("string"),
			Value: &ast.ArrayType{Elt: ast.NewIdent("string")},
		}
	default:
		return nil
	}
}

func (a *alphaNormaliser) resolveType(ref typeRef) (ast.Expr, map[string]typeRef) {
	cur := ref.expr
	subst := ref.subst
	for depth := 0; depth < 16 && cur != nil; depth++ {
		var typeArgs []ast.Expr
		unwrapped := true
		for unwrapped && cur != nil {
			unwrapped = false
			switch t := cur.(type) {
			case *ast.ParenExpr:
				cur = t.X
				unwrapped = true
			case *ast.StarExpr:
				cur = t.X
				unwrapped = true
			case *ast.UnaryExpr:
				if t.Op == token.TILDE {
					cur = t.X
					unwrapped = true
				}
			case *ast.InterfaceType:
				if t.Methods != nil && len(t.Methods.List) == 1 && len(t.Methods.List[0].Names) == 0 {
					cur = t.Methods.List[0].Type
					unwrapped = true
				}
			case *ast.IndexExpr:
				if len(typeArgs) == 0 {
					typeArgs = []ast.Expr{t.Index}
				}
				cur = t.X
				unwrapped = true
			case *ast.IndexListExpr:
				if len(typeArgs) == 0 {
					typeArgs = t.Indices
				}
				cur = t.X
				unwrapped = true
			}
		}
		switch t := cur.(type) {
		case *ast.Ident:
			if sub, ok := subst[t.Name]; ok {
				cur = sub.expr
				subst = sub.subst
				continue
			}
			decl, ok := a.lookupType(t.Name)
			if !ok {
				return cur, subst
			}
			var nextSubst map[string]typeRef
			if len(decl.typeParams) > 0 && len(typeArgs) == len(decl.typeParams) {
				nextSubst = make(map[string]typeRef, len(decl.typeParams))
				for i, p := range decl.typeParams {
					nextSubst[p] = typeRef{expr: typeArgs[i], subst: subst}
				}
			}
			cur = decl.underlying
			subst = nextSubst
		case *ast.SelectorExpr:
			if synth := knownStdlibCompositeType(t); synth != nil {
				return synth, nil
			}
			return cur, subst
		default:
			return cur, subst
		}
	}
	return cur, subst
}

func (a *alphaNormaliser) isMapOrSliceType(ref typeRef, depth int) bool {
	if depth >= 16 || ref.expr == nil {
		return false
	}
	resolved, subst := a.resolveType(ref)
	if isMapOrSliceLitType(resolved) {
		return true
	}
	if bin, ok := resolved.(*ast.BinaryExpr); ok && bin.Op == token.OR {
		return a.isMapOrSliceType(typeRef{expr: bin.X, subst: subst}, depth+1) &&
			a.isMapOrSliceType(typeRef{expr: bin.Y, subst: subst}, depth+1)
	}
	return false
}

func (a *alphaNormaliser) visitExprWithExpectedType(expr ast.Expr, expected typeRef) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *ast.CompositeLit:
		a.visitCompositeLit(e, expected)
	case *ast.ParenExpr:
		a.visitExprWithExpectedType(e.X, expected)
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			if cl, ok := e.X.(*ast.CompositeLit); ok {
				a.visitCompositeLit(cl, expected)
				return
			}
		}
		a.visitExpr(e)
	default:
		a.visitExpr(e)
	}
}

func (a *alphaNormaliser) visitCompositeLit(e *ast.CompositeLit, expected typeRef) {
	if e.Type != nil {
		a.visitExpr(e.Type)
	}
	litRef := expected
	if e.Type != nil {
		litRef = typeRef{expr: e.Type}
	}
	resolved, subst := a.resolveType(litRef)
	keyIsExpr := a.isMapOrSliceType(typeRef{expr: resolved, subst: subst}, 0)
	var keyExpected, elemExpected typeRef
	switch rt := resolved.(type) {
	case *ast.MapType:
		keyExpected = typeRef{expr: rt.Key, subst: subst}
		elemExpected = typeRef{expr: rt.Value, subst: subst}
	case *ast.ArrayType:
		elemExpected = typeRef{expr: rt.Elt, subst: subst}
	case *ast.Ellipsis:
		elemExpected = typeRef{expr: rt.Elt, subst: subst}
	}
	if !keyIsExpr {
		for _, elt := range e.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				if _, isBareIdent := kv.Key.(*ast.Ident); !isBareIdent {
					keyIsExpr = true
					break
				}
			}
		}
	}
	_, isImportedType := unwrapTypeWrappers(resolved).(*ast.SelectorExpr)
	for _, elt := range e.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			visitKey := keyIsExpr
			if !visitKey {
				if id, isBareIdent := kv.Key.(*ast.Ident); !isBareIdent {
					visitKey = true
				} else if isImportedType && !ast.IsExported(id.Name) {
					visitKey = true
				}
			}
			if visitKey {
				a.visitExprWithExpectedType(kv.Key, keyExpected)
			}
			a.visitExprWithExpectedType(kv.Value, elemExpected)
		} else {
			a.visitExprWithExpectedType(elt, elemExpected)
		}
	}
}

func (a *alphaNormaliser) visitExpr(expr ast.Expr) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *ast.Ident:
		a.renameIdent(e)
	case *ast.ParenExpr:
		a.visitExpr(e.X)
	case *ast.SelectorExpr:
		a.visitExpr(e.X)
	case *ast.IndexExpr:
		a.visitExpr(e.X)
		a.visitExpr(e.Index)
	case *ast.IndexListExpr:
		a.visitExpr(e.X)
		for _, idx := range e.Indices {
			a.visitExpr(idx)
		}
	case *ast.SliceExpr:
		a.visitExpr(e.X)
		a.visitExpr(e.Low)
		a.visitExpr(e.High)
		a.visitExpr(e.Max)
	case *ast.TypeAssertExpr:
		a.visitExpr(e.X)
		a.visitExpr(e.Type)
	case *ast.CallExpr:
		a.visitExpr(e.Fun)
		for _, arg := range e.Args {
			a.visitExpr(arg)
		}
	case *ast.StarExpr:
		a.visitExpr(e.X)
	case *ast.UnaryExpr:
		a.visitExpr(e.X)
	case *ast.BinaryExpr:
		a.visitExpr(e.X)
		a.visitExpr(e.Y)
	case *ast.KeyValueExpr:
		a.visitExpr(e.Key)
		a.visitExpr(e.Value)
	case *ast.CompositeLit:
		a.visitCompositeLit(e, typeRef{})
	case *ast.FuncLit:
		a.pushScope()
		e.Type = a.normaliseFuncType(e.Type)
		if e.Body != nil {
			a.visitStmts(e.Body.List)
		}
		a.popScope()
	case *ast.ArrayType:
		a.visitExpr(e.Len)
		a.visitExpr(e.Elt)
	case *ast.MapType:
		a.visitExpr(e.Key)
		a.visitExpr(e.Value)
	case *ast.ChanType:
		a.visitExpr(e.Value)
	case *ast.Ellipsis:
		a.visitExpr(e.Elt)
	case *ast.FuncType:
		*e = *a.normaliseTypePositionFuncType(e)
	case *ast.StructType:
		if e.Fields != nil {
			for _, f := range e.Fields.List {
				a.visitExpr(f.Type)
			}
		}
	case *ast.InterfaceType:
		if e.Methods != nil {
			for _, f := range e.Methods.List {
				a.visitExpr(f.Type)
			}
		}
	}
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
