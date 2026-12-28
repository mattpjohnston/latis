package governance_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const modulePath = "github.com/mattpjohnston/latis"

var (
	verifiedPermissiveThirdPartyImports = map[string]bool{
		"github.com/nginxinc/nginx-go-crossplane":               true,
		"github.com/odvcencio/gotreesitter":                     true,
		"github.com/odvcencio/gotreesitter/grammars/python":     true,
		"github.com/odvcencio/gotreesitter/grammars/java":       true,
		"github.com/odvcencio/gotreesitter/grammars/kotlin":     true,
		"github.com/odvcencio/gotreesitter/grammars/rust":       true,
		"github.com/odvcencio/gotreesitter/grammars/javascript": true,
		"github.com/odvcencio/gotreesitter/grammars/typescript": true,
		"github.com/odvcencio/gotreesitter/grammars/tsx":        true,
		"github.com/odvcencio/gotreesitter/grammars/hcl":        true,
		"go.yaml.in/yaml/v3":                                    true,
		"golang.org/x/text/encoding/charmap":                    true,
		"golang.org/x/text/unicode/norm":                        true,
	}

	verifiedPermissiveGoModDirectDeps = map[string]bool{
		"github.com/nginxinc/nginx-go-crossplane": true,
		"github.com/odvcencio/gotreesitter":       true,
		"go.yaml.in/yaml/v3":                      true,
		"golang.org/x/text":                       true,
	}

	verifiedPermissiveGoModIndirectDeps = map[string]bool{
		"github.com/jstemmer/go-junit-report": true,
		"golang.org/x/mod":                    true,
		"golang.org/x/sync":                   true,
		"golang.org/x/tools":                  true,
	}

	forbiddenModulePrefixes = []string{
		"github.com/hashicorp/hcl",
	}
)

type packageLayerRule struct {
	allowedInternal           map[string]bool
	allowedStdlib             map[string]bool // nil means any stdlib package is allowed
	allowPermissiveThirdParty bool
}

func strSet(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

var packageDAGRules = map[string]packageLayerRule{
	"internal/model": {
		allowedInternal: strSet(),
	},
	"skills": {
		allowedInternal: strSet(),
		allowedStdlib:   strSet("embed"),
	},
	"internal/gitutil": {
		allowedInternal: strSet(),
	},
	"internal/rollup": {
		allowedInternal: strSet(),
	},
	"internal/adapters": {
		allowedInternal: strSet("skills"),
	},
	"internal/agentpolicy": {
		allowedInternal: strSet("internal/model"),
	},
	"internal/policy": {
		allowedInternal: strSet("internal/model"),
	},
	"internal/receipt": {
		allowedInternal: strSet("internal/model"),
	},
	"internal/lrat": {
		allowedInternal: strSet("internal/model", "internal/receipt"),
	},
	"internal/lean4": {
		allowedInternal: strSet("internal/gitutil", "internal/model", "internal/receipt"),
	},
	"internal/smtcert": {
		allowedInternal: strSet("internal/gitutil", "internal/model", "internal/receipt"),
	},
	"internal/quintgate": {
		allowedInternal: strSet("internal/gitutil", "internal/model", "internal/receipt"),
	},
	"internal/rustproof": {
		allowedInternal: strSet("internal/gitutil", "internal/model", "internal/receipt"),
	},
	"internal/tofudiff": {
		allowedInternal: strSet("internal/gitutil", "internal/model", "internal/receipt"),
	},
	"internal/policydiff": {
		allowedInternal: strSet("internal/gitutil", "internal/model", "internal/receipt"),
	},
	"internal/output": {
		allowedInternal: strSet("internal/model", "internal/policy"),
	},
	"internal/plan": {
		allowedInternal: strSet("internal/model", "internal/policy"),
	},
	"internal/scanner": {
		allowedInternal:           strSet("internal/agentpolicy", "internal/gitutil", "internal/model", "internal/policy"),
		allowPermissiveThirdParty: true,
	},
	"internal/verify": {
		allowedInternal: strSet("internal/model", "internal/policy", "internal/scanner"),
	},
	"internal/sshdiff": {
		allowedInternal: strSet("internal/gitutil", "internal/model", "internal/policy", "internal/receipt", "internal/scanner", "internal/verify"),
	},
	"internal/diffgate": {
		allowedInternal: strSet("internal/agentpolicy", "internal/gitutil", "internal/model", "internal/policy", "internal/scanner"),
	},
	"internal/probe": {
		allowedInternal:           strSet("internal/model", "internal/policy", "internal/scanner", "internal/verify"),
		allowPermissiveThirdParty: true,
	},
	"internal/migrate": {
		allowedInternal: strSet(
			"internal/adapters",
			"internal/agentpolicy",
			"internal/diffgate",
			"internal/gitutil",
			"internal/lean4",
			"internal/lrat",
			"internal/model",
			"internal/plan",
			"internal/policy",
			"internal/policydiff",
			"internal/quintgate",
			"internal/receipt",
			"internal/rustproof",
			"internal/scanner",
			"internal/smtcert",
			"internal/sshdiff",
			"internal/tofudiff",
			"internal/verify",
			"skills",
		),
	},
	"internal/fleet": {
		allowedInternal: strSet(
			"internal/gitutil",
			"internal/migrate",
			"internal/model",
			"internal/output",
			"internal/plan",
			"internal/policy",
			"internal/policydiff",
			"internal/probe",
			"internal/rollup",
			"internal/scanner",
		),
	},
	"internal/bench": {
		allowedInternal: strSet(),
	},
	"internal/testutil": {
		allowedInternal: strSet(),
	},
	"internal/mcp": {
		allowedInternal: strSet(
			"internal/diffgate",
			"internal/migrate",
			"internal/model",
			"internal/plan",
			"internal/policy",
			"internal/policydiff",
			"internal/probe",
			"internal/quintgate",
			"internal/receipt",
			"internal/scanner",
		),
	},
	"cmd/latis": {
		allowedInternal: strSet(
			"internal/adapters",
			"internal/agentpolicy",
			"internal/diffgate",
			"internal/fleet",
			"internal/gitutil",
			"internal/lean4",
			"internal/lrat",
			"internal/mcp",
			"internal/migrate",
			"internal/model",
			"internal/output",
			"internal/plan",
			"internal/policy",
			"internal/policydiff",
			"internal/probe",
			"internal/quintgate",
			"internal/receipt",
			"internal/rollup",
			"internal/rustproof",
			"internal/scanner",
			"internal/smtcert",
			"internal/sshdiff",
			"internal/tofudiff",
			"internal/verify",
			"skills",
		),
	},
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not locate repository root containing go.mod")
		}
		dir = parent
	}
}

func isStdlibImport(impPath string) bool {
	if impPath == "C" {
		return false
	}
	first := impPath
	if idx := strings.IndexByte(impPath, '/'); idx >= 0 {
		first = impPath[:idx]
	}
	return !strings.Contains(first, ".")
}

func walkGoFiles(t *testing.T, root string, subdirs []string, includeTests bool, fn func(relPath, pkgDir string)) {
	t.Helper()
	for _, sub := range subdirs {
		base := filepath.Join(root, sub)
		if _, err := os.Stat(base); err != nil {
			continue
		}
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, walkErr error) error {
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
			if !includeTests && strings.HasSuffix(name, "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			relSlash := filepath.ToSlash(rel)
			pkgDir := filepath.ToSlash(filepath.Dir(rel))
			fn(relSlash, pkgDir)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", base, err)
		}
	}
}

func TestPackageDependencyDAG(t *testing.T) {
	t.Parallel()

	root := findRepoRoot(t)
	fset := token.NewFileSet()
	edges := make(map[string]map[string]bool)
	seenPackages := make(map[string]bool)

	walkGoFiles(t, root, []string{"cmd", "internal", "skills"}, false, func(relPath, pkgDir string) {
		seenPackages[pkgDir] = true
		rule, ok := packageDAGRules[pkgDir]
		if !ok {
			t.Errorf("%s: package %q is not registered in packageDAGRules; declare its architectural layer", relPath, pkgDir)
			return
		}

		f, err := parser.ParseFile(fset, filepath.Join(root, filepath.FromSlash(relPath)), nil, parser.ImportsOnly)
		if err != nil {
			t.Errorf("%s: parse imports: %v", relPath, err)
			return
		}

		if edges[pkgDir] == nil {
			edges[pkgDir] = make(map[string]bool)
		}

		modulePrefix := modulePath + "/"
		for _, imp := range f.Imports {
			impPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Errorf("%s: invalid import literal %s: %v", relPath, imp.Path.Value, err)
				continue
			}

			switch {
			case impPath == "C":
				t.Errorf("%s: forbidden cgo import %q", relPath, impPath)
			case impPath == modulePath || strings.HasPrefix(impPath, modulePrefix):
				depPkg := strings.TrimPrefix(impPath, modulePrefix)
				edges[pkgDir][depPkg] = true
				if !rule.allowedInternal[depPkg] {
					t.Errorf("%s: package %q is not allowed to import internal package %q", relPath, pkgDir, depPkg)
				}
			case isStdlibImport(impPath):
				if rule.allowedStdlib != nil && !rule.allowedStdlib[impPath] {
					t.Errorf("%s: package %q is only allowed stdlib imports %v, got %q", relPath, pkgDir, sortedKeys(rule.allowedStdlib), impPath)
				}
			default:
				if !rule.allowPermissiveThirdParty {
					t.Errorf("%s: package %q forbids third-party imports, got %q", relPath, pkgDir, impPath)
				} else if !verifiedPermissiveThirdPartyImports[impPath] {
					t.Errorf("%s: package %q imports unapproved third-party package %q", relPath, pkgDir, impPath)
				}
			}
		}
	})

	if len(seenPackages) == 0 {
		t.Fatal("expected to inspect at least one Go package")
	}

	// Verify both the declared packageDAGRules and observed internal dependency graph are strictly acyclic.
	checkAcyclic := func(label string, graph map[string]map[string]bool, nodes []string) {
		const (
			unvisited = 0
			visiting  = 1
			visited   = 2
		)
		color := make(map[string]int, len(nodes))
		var visit func(node string, stack []string)
		visit = func(node string, stack []string) {
			color[node] = visiting
			for _, dep := range sortedKeys(graph[node]) {
				switch color[dep] {
				case visiting:
					t.Errorf("%s dependency cycle detected: %s -> %s", label, strings.Join(append(stack, node), " -> "), dep)
				case unvisited:
					visit(dep, append(stack, node))
				}
			}
			color[node] = visited
		}
		for _, pkg := range nodes {
			if color[pkg] == unvisited {
				visit(pkg, nil)
			}
		}
	}

	declaredGraph := make(map[string]map[string]bool, len(packageDAGRules))
	declaredNodes := make([]string, 0, len(packageDAGRules))
	for pkg, rule := range packageDAGRules {
		declaredGraph[pkg] = rule.allowedInternal
		declaredNodes = append(declaredNodes, pkg)
	}
	sort.Strings(declaredNodes)
	checkAcyclic("declared packageDAGRules", declaredGraph, declaredNodes)
	checkAcyclic("observed package", edges, sortedKeys(seenPackages))
}

func TestNoCGOAndDependencyLicenseAllowlist(t *testing.T) {
	t.Parallel()

	root := findRepoRoot(t)
	fset := token.NewFileSet()
	goFiles := 0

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
		if filepath.Ext(path) != ".go" {
			return nil
		}

		goFiles++
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Errorf("%s: parse imports: %v", path, err)
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)

		for _, imp := range f.Imports {
			impPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Errorf("%s: invalid import literal %s: %v", rel, imp.Path.Value, err)
				continue
			}
			if impPath == "C" {
				t.Errorf("%s: forbidden cgo import \"C\" violates CGO_ENABLED=0 static binary invariant", rel)
			}
			if impPath == "github.com/odvcencio/gotreesitter/grammars" {
				t.Errorf("%s: forbidden aggregate gotreesitter/grammars import (bundles non-permissive GPL/MPL grammars)", rel)
			}
			if strings.HasPrefix(impPath, "github.com/odvcencio/gotreesitter/grammars/") && !verifiedPermissiveThirdPartyImports[impPath] {
				t.Errorf("%s: unverified gotreesitter grammar import %q", rel, impPath)
			}
			for _, bad := range forbiddenModulePrefixes {
				if impPath == bad || strings.HasPrefix(impPath, bad+"/") {
					t.Errorf("%s: forbidden MPL/GPL import %q", rel, impPath)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
	if goFiles == 0 {
		t.Fatal("expected to scan at least one .go file")
	}

	// Parse go.mod directly and verify direct dependencies match the exact verified permissive allowlist.
	modBytes, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	directDeps, allDeps := parseGoModRequires(string(modBytes))

	for dep := range directDeps {
		if !verifiedPermissiveGoModDirectDeps[dep] {
			t.Errorf("go.mod: unexpected direct dependency %q (not in verified permissive allowlist)", dep)
		}
	}
	for expected := range verifiedPermissiveGoModDirectDeps {
		if !directDeps[expected] {
			t.Errorf("go.mod: expected verified direct dependency %q not found", expected)
		}
	}
	for dep := range allDeps {
		if !verifiedPermissiveGoModDirectDeps[dep] && !verifiedPermissiveGoModIndirectDeps[dep] {
			t.Errorf("go.mod: unexpected indirect dependency %q (not in verified permissive allowlist)", dep)
		}
		for _, bad := range forbiddenModulePrefixes {
			if dep == bad || strings.HasPrefix(dep, bad+"/") {
				t.Errorf("go.mod: forbidden MPL/GPL module %q", dep)
			}
		}
	}
}

func parseGoModRequires(content string) (direct map[string]bool, all map[string]bool) {
	direct = make(map[string]bool)
	all = make(map[string]bool)

	inRequireBlock := false
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}

		isIndirect := false
		codePart := line
		if idx := strings.Index(line, "//"); idx >= 0 {
			comment := strings.ToLower(strings.TrimSpace(line[idx+2:]))
			if strings.Contains(comment, "indirect") {
				isIndirect = true
			}
			codePart = strings.TrimSpace(line[:idx])
		}
		if codePart == "" {
			continue
		}

		if inRequireBlock {
			if codePart == ")" {
				inRequireBlock = false
				continue
			}
			fields := strings.Fields(codePart)
			if len(fields) >= 2 {
				mod := fields[0]
				all[mod] = true
				if !isIndirect {
					direct[mod] = true
				}
			}
			continue
		}

		if strings.HasPrefix(codePart, "require") {
			rest := strings.TrimSpace(strings.TrimPrefix(codePart, "require"))
			if rest == "(" {
				inRequireBlock = true
				continue
			}
			fields := strings.Fields(rest)
			if len(fields) >= 2 {
				mod := fields[0]
				all[mod] = true
				if !isIndirect {
					direct[mod] = true
				}
			}
		}
	}
	return direct, all
}

func TestNoLibrarySideEffects(t *testing.T) {
	t.Parallel()

	root := findRepoRoot(t)
	fset := token.NewFileSet()

	forbiddenCalls := map[string]map[string]bool{
		"fmt": strSet("Print", "Println", "Printf"),
		"os":  strSet("Exit", "Setenv"),
		"log": strSet("Fatal", "Fatalln", "Fatalf"),
	}

	filesChecked := 0
	walkGoFiles(t, root, []string{"internal"}, false, func(relPath, _ string) {
		if relPath == "internal/bench/main.go" {
			return
		}
		filesChecked++
		f, err := parser.ParseFile(fset, filepath.Join(root, filepath.FromSlash(relPath)), nil, 0)
		if err != nil {
			t.Errorf("%s: parse AST: %v", relPath, err)
			return
		}

		aliasToPkg := make(map[string]string)
		dotImports := make(map[string]bool)
		for _, imp := range f.Imports {
			impPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if _, watched := forbiddenCalls[impPath]; !watched {
				continue
			}
			if imp.Name != nil {
				switch imp.Name.Name {
				case "_":
					continue
				case ".":
					dotImports[impPath] = true
				default:
					aliasToPkg[imp.Name.Name] = impPath
				}
			} else {
				aliasToPkg[impPath] = impPath
			}
		}
		if len(aliasToPkg) == 0 && len(dotImports) == 0 {
			return
		}

		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch fun := call.Fun.(type) {
			case *ast.SelectorExpr:
				ident, ok := fun.X.(*ast.Ident)
				if !ok {
					return true
				}
				if pkgPath, ok := aliasToPkg[ident.Name]; ok {
					if forbiddenCalls[pkgPath][fun.Sel.Name] {
						pos := fset.Position(call.Pos())
						t.Errorf("%s:%d: forbidden library side-effect call %s.%s", relPath, pos.Line, pkgPath, fun.Sel.Name)
					}
				}
			case *ast.Ident:
				for pkgPath := range dotImports {
					if forbiddenCalls[pkgPath][fun.Name] {
						pos := fset.Position(call.Pos())
						t.Errorf("%s:%d: forbidden library side-effect call %s.%s (via dot import)", relPath, pos.Line, pkgPath, fun.Name)
					}
				}
			}
			return true
		})
	})

	if filesChecked == 0 {
		t.Fatal("expected to inspect at least one internal Go file")
	}
}

func TestRuleCatalogCompleteness(t *testing.T) {
	t.Parallel()

	root := findRepoRoot(t)
	fset := token.NewFileSet()

	declaredConsts := make(map[model.RuleID]string)
	walkGoFiles(t, root, []string{"internal/policy"}, false, func(relPath, _ string) {
		f, err := parser.ParseFile(fset, filepath.Join(root, filepath.FromSlash(relPath)), nil, 0)
		if err != nil {
			t.Errorf("%s: parse AST: %v", relPath, err)
			return
		}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			lastTypeWasRuleID := false
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				isRuleID := false
				switch {
				case vs.Type != nil:
					if sel, ok := vs.Type.(*ast.SelectorExpr); ok {
						if x, ok := sel.X.(*ast.Ident); ok && x.Name == "model" && sel.Sel.Name == "RuleID" {
							isRuleID = true
						}
					}
					lastTypeWasRuleID = isRuleID
				case len(vs.Values) == 0:
					isRuleID = lastTypeWasRuleID
				default:
					lastTypeWasRuleID = false
				}
				for i, name := range vs.Names {
					if !strings.HasPrefix(name.Name, "Rule") {
						continue
					}
					if i >= len(vs.Values) {
						if isRuleID {
							t.Errorf("%s: Rule constant %s has no string literal value", relPath, name.Name)
						}
						continue
					}
					valExpr := vs.Values[i]
					convertedRuleID := false
					if call, ok := valExpr.(*ast.CallExpr); ok && len(call.Args) == 1 {
						if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
							if x, ok := sel.X.(*ast.Ident); ok && x.Name == "model" && sel.Sel.Name == "RuleID" {
								convertedRuleID = true
								valExpr = call.Args[0]
							}
						}
					}
					if !isRuleID && !convertedRuleID {
						continue
					}
					lit, ok := valExpr.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						t.Errorf("%s: Rule constant %s value is not a string literal", relPath, name.Name)
						continue
					}
					val, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Errorf("%s: Rule constant %s invalid string literal: %v", relPath, name.Name, err)
						continue
					}
					id := model.RuleID(val)
					if prev, dup := declaredConsts[id]; dup {
						t.Errorf("%s: duplicate model.RuleID constant value %q (%s and %s)", relPath, id, prev, name.Name)
					}
					declaredConsts[id] = name.Name
				}
			}
		}
	})

	if len(declaredConsts) == 0 {
		t.Fatal("expected to discover at least one Rule* constant of type model.RuleID in internal/policy")
	}

	catalog := policy.Rules()
	if len(catalog) == 0 {
		t.Fatal("policy.Rules() returned empty catalog")
	}

	seenCatalog := make(map[model.RuleID]bool, len(catalog))
	for _, meta := range catalog {
		if strings.TrimSpace(string(meta.ID)) == "" {
			t.Errorf("catalog entry %+v has empty ID", meta)
			continue
		}
		if seenCatalog[meta.ID] {
			t.Errorf("duplicate rule ID %q in policy.Rules()", meta.ID)
		}
		seenCatalog[meta.ID] = true

		if strings.TrimSpace(meta.Name) == "" {
			t.Errorf("rule %q has empty Name", meta.ID)
		}
		if strings.TrimSpace(meta.ShortDescription) == "" {
			t.Errorf("rule %q has empty ShortDescription", meta.ID)
		}
		if strings.TrimSpace(meta.FullDescription) == "" {
			t.Errorf("rule %q has empty FullDescription", meta.ID)
		}
		if !meta.DefaultSeverity.IsValid() {
			t.Errorf("rule %q has invalid DefaultSeverity %q", meta.ID, meta.DefaultSeverity)
		}
		if _, declared := declaredConsts[meta.ID]; !declared {
			t.Errorf("rule %q in policy.Rules() has no matching Rule* constant in internal/policy", meta.ID)
		}
	}

	for id, constName := range declaredConsts {
		if !seenCatalog[id] {
			t.Errorf("declared constant %s (%q) in internal/policy is missing from policy.Rules()", constName, id)
		}
	}
}

func TestPolicyProseSeparation(t *testing.T) {
	t.Parallel()

	root := findRepoRoot(t)
	ruleIDPattern := regexp.MustCompile(`\bLATIS-[A-Z]+-[0-9]{3}\b`)
	forbiddenThresholdPatterns := []*regexp.Regexp{
		regexp.MustCompile(`\bMinRSABits\b`),
		regexp.MustCompile(`\bMinPQCSigLevel\b`),
		regexp.MustCompile(`\bMinPQCKEMLevel\b`),
		regexp.MustCompile(`\bAllowClassicalStopgap\b`),
		regexp.MustCompile(`\bMinOpenSSLMinor\b`),
		regexp.MustCompile(`\bMinGoMinor\b`),
		regexp.MustCompile(`(?i)\bOpenSSL\s*>=\s*3\.5\b`),
		regexp.MustCompile(`(?i)\bGo\s*>=\s*1\.24\b`),
		regexp.MustCompile(`(?i)\bRSA\s*<\s*3072\b`),
	}

	checkedFiles := 0
	for _, dir := range []string{"skills", "internal/adapters"} {
		base := filepath.Join(root, filepath.FromSlash(dir))
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			if strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			if dir == "skills" && !strings.HasSuffix(d.Name(), ".md") {
				return nil
			}

			checkedFiles++
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			content := string(data)
			rel, relErr := filepath.Rel(root, path)
			if relErr != nil {
				rel = path
			}
			rel = filepath.ToSlash(rel)

			// Forbid markdown rule-catalog tables mentioning LATIS-* rule IDs.
			for lineNo, line := range strings.Split(content, "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "|") && ruleIDPattern.MatchString(trimmed) {
					t.Errorf("%s:%d: prose/adapter file embeds a LATIS rule catalog table row; keep canonical rules in internal/policy", rel, lineNo+1)
				}
			}

			// Forbid copying lists of multiple LATIS-* rule IDs into prose/adapters.
			distinctIDs := make(map[string]bool)
			for _, id := range ruleIDPattern.FindAllString(content, -1) {
				distinctIDs[id] = true
			}
			if len(distinctIDs) > 1 {
				t.Errorf("%s: embeds %d distinct LATIS-* rule IDs (%v); prose/adapters must delegate rule catalog to the CLI", rel, len(distinctIDs), sortedKeys(distinctIDs))
			}

			// Forbid copying raw policy threshold identifiers or threshold lists into prose/adapters.
			for _, pat := range forbiddenThresholdPatterns {
				if match := pat.FindString(content); match != "" {
					t.Errorf("%s: embeds raw policy threshold %q; keep policy thresholds single-sourced in internal/policy", rel, match)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", base, err)
		}
	}

	if checkedFiles == 0 {
		t.Fatal("expected to inspect at least one prose/adapter file")
	}
}

type exportedFuncDecl struct {
	pkgDir  string
	pkgName string
	name    string
	relPath string
	ident   *ast.Ident
}

func TestNoDeadInternalExportedFunctions(t *testing.T) {
	t.Parallel()

	// Explicitly documented pure-core library entrypoints that may have zero internal callers
	// when invoked directly by external harnesses or property/fuzz suites.
	allowedUnreferencedExports := map[string]string{
		"internal/scanner.EvaluateFiles": "documented pure in-memory scan engine entrypoint",
	}

	root := findRepoRoot(t)
	fset := token.NewFileSet()

	type parsedFile struct {
		relPath string
		pkgDir  string
		file    *ast.File
	}

	var allFiles []parsedFile
	var decls []exportedFuncDecl

	walkGoFiles(t, root, []string{"cmd", "internal", "skills"}, true, func(relPath, pkgDir string) {
		f, err := parser.ParseFile(fset, filepath.Join(root, filepath.FromSlash(relPath)), nil, 0)
		if err != nil {
			t.Errorf("%s: parse AST: %v", relPath, err)
			return
		}
		allFiles = append(allFiles, parsedFile{
			relPath: relPath,
			pkgDir:  pkgDir,
			file:    f,
		})

		if strings.HasSuffix(relPath, "_test.go") {
			return
		}
		if !strings.HasPrefix(pkgDir, "internal/") || pkgDir == "internal/bench" {
			return
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !ast.IsExported(fn.Name.Name) {
				continue
			}
			decls = append(decls, exportedFuncDecl{
				pkgDir:  pkgDir,
				pkgName: f.Name.Name,
				name:    fn.Name.Name,
				relPath: relPath,
				ident:   fn.Name,
			})
		}
	})

	if len(decls) == 0 {
		t.Fatal("expected to discover at least one exported function in internal/*")
	}

	// Build fast lookup of exported functions by (pkgDir, name).
	// Key: "<pkgDir>.<name>" -> referenced bool.
	refCount := make(map[string]int, len(decls))
	declIdentSet := make(map[*ast.Ident]bool, len(decls))
	declPkgNameByDir := make(map[string]string)
	for _, d := range decls {
		key := d.pkgDir + "." + d.name
		refCount[key] = 0
		declIdentSet[d.ident] = true
		declPkgNameByDir[d.pkgDir] = d.pkgName
	}

	modulePrefix := modulePath + "/"
	for _, pf := range allFiles {
		// Map local import alias -> internal pkgDir for imports in this file.
		aliasToInternalDir := make(map[string]string)
		dotInternalDirs := make(map[string]bool)
		for _, imp := range pf.file.Imports {
			impPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil || !strings.HasPrefix(impPath, modulePrefix) {
				continue
			}
			depDir := strings.TrimPrefix(impPath, modulePrefix)
			if imp.Name != nil {
				switch imp.Name.Name {
				case "_":
					continue
				case ".":
					dotInternalDirs[depDir] = true
				default:
					aliasToInternalDir[imp.Name.Name] = depDir
				}
			} else {
				// Default local name is the package's declared name (or last path segment).
				localName := declPkgNameByDir[depDir]
				if localName == "" {
					localName = filepath.Base(depDir)
				}
				aliasToInternalDir[localName] = depDir
			}
		}

		// Record identifiers in non-reference positions (SelectorExpr.Sel, KeyValueExpr.Key,
		// Field.Names, TypeSpec.Name, FuncDecl.Name) so same-package identifier scanning
		// never false-matches struct fields or method names.
		nonBareRefIdents := make(map[*ast.Ident]bool)
		ast.Inspect(pf.file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.SelectorExpr:
				nonBareRefIdents[node.Sel] = true
				if x, ok := node.X.(*ast.Ident); ok {
					if depDir, ok := aliasToInternalDir[x.Name]; ok {
						key := depDir + "." + node.Sel.Name
						if _, tracked := refCount[key]; tracked {
							refCount[key]++
						}
					}
				}
			case *ast.KeyValueExpr:
				if k, ok := node.Key.(*ast.Ident); ok {
					nonBareRefIdents[k] = true
				}
			case *ast.Field:
				for _, id := range node.Names {
					nonBareRefIdents[id] = true
				}
			case *ast.TypeSpec:
				nonBareRefIdents[node.Name] = true
			case *ast.FuncDecl:
				nonBareRefIdents[node.Name] = true
			}
			return true
		})

		samePkg := declPkgNameByDir[pf.pkgDir] != "" && pf.file.Name.Name == declPkgNameByDir[pf.pkgDir]
		if !samePkg && len(dotInternalDirs) == 0 {
			continue
		}

		for _, decl := range pf.file.Decls {
			selfKey := ""
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && samePkg {
				selfKey = pf.pkgDir + "." + fn.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if !ok || declIdentSet[id] || nonBareRefIdents[id] {
					return true
				}
				if samePkg {
					key := pf.pkgDir + "." + id.Name
					if key != selfKey {
						if _, tracked := refCount[key]; tracked {
							refCount[key]++
						}
					}
				}
				for depDir := range dotInternalDirs {
					key := depDir + "." + id.Name
					if _, tracked := refCount[key]; tracked {
						refCount[key]++
					}
				}
				return true
			})
		}
	}

	sort.Slice(decls, func(i, j int) bool {
		if decls[i].pkgDir != decls[j].pkgDir {
			return decls[i].pkgDir < decls[j].pkgDir
		}
		return decls[i].name < decls[j].name
	})

	for _, d := range decls {
		key := d.pkgDir + "." + d.name
		if refCount[key] == 0 {
			if _, allowed := allowedUnreferencedExports[key]; allowed {
				continue
			}
			t.Errorf("%s: dead exported function %s.%s has zero references across cmd/, internal/, and skills/", d.relPath, d.pkgDir, d.name)
		}
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
