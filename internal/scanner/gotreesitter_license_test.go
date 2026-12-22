package scanner_test

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	gotreesitterGrammarsPkg    = "github.com/odvcencio/gotreesitter/grammars"
	gotreesitterGrammarsPrefix = gotreesitterGrammarsPkg + "/"
)

// verifiedPermissiveGotreesitterGrammars is the explicit allow-list of standalone
// gotreesitter grammar packages whose upstream licenses are verified permissive
// (MIT / Apache-2.0). Never import the aggregate grammars package or any GPL/MPL
// grammar (such as caddy, disassembly, jq, or nim).
var verifiedPermissiveGotreesitterGrammars = map[string]bool{
	"python":     true,
	"java":       true,
	"kotlin":     true,
	"rust":       true,
	"javascript": true,
	"typescript": true,
	"tsx":        true,
	"hcl":        true,
}

func validateGotreesitterImport(impPath string) error {
	if impPath == gotreesitterGrammarsPkg {
		return fmt.Errorf("forbidden aggregate import %q (bundles non-permissive GPL/MPL grammars; import standalone verified grammars only)", impPath)
	}
	if strings.HasPrefix(impPath, gotreesitterGrammarsPrefix) {
		grammar := strings.TrimPrefix(impPath, gotreesitterGrammarsPrefix)
		if !verifiedPermissiveGotreesitterGrammars[grammar] {
			return fmt.Errorf("disallowed gotreesitter grammar %q (import %q): only verified permissive MIT/Apache-2.0 grammars are permitted", grammar, impPath)
		}
	}
	return nil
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

func TestGotreesitterGrammarImportsLicenseAllowlist(t *testing.T) {
	t.Parallel()
	root := findRepoRoot(t)
	fset := token.NewFileSet()

	var goFilesScanned int
	var grammarImportsSeen int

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

		goFilesScanned++
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Errorf("failed to parse imports in %s: %v", path, err)
			return nil
		}

		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}

		for _, imp := range f.Imports {
			impPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Errorf("%s: invalid import literal %s: %v", rel, imp.Path.Value, err)
				continue
			}
			if impPath == gotreesitterGrammarsPkg || strings.HasPrefix(impPath, gotreesitterGrammarsPrefix) {
				grammarImportsSeen++
				if err := validateGotreesitterImport(impPath); err != nil {
					t.Errorf("%s: %v", rel, err)
				}
			}
			if impPath == "github.com/hashicorp/hcl/v2" || strings.HasPrefix(impPath, "github.com/hashicorp/hcl/v2/") {
				t.Errorf("%s: forbidden MPL-2.0 import %q (use Apache-2.0 github.com/odvcencio/gotreesitter/grammars/hcl instead)", rel, impPath)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo %s: %v", root, err)
	}
	if goFilesScanned == 0 {
		t.Fatal("expected to scan at least one .go file")
	}
	if grammarImportsSeen == 0 {
		t.Fatal("expected to observe at least one gotreesitter grammar import across the repository")
	}

	// Self-check that forbidden aggregate and GPL/MPL grammars are rejected by the guard.
	for _, bad := range []string{
		"github.com/odvcencio/gotreesitter/grammars",
		"github.com/odvcencio/gotreesitter/grammars/caddy",
		"github.com/odvcencio/gotreesitter/grammars/disassembly",
		"github.com/odvcencio/gotreesitter/grammars/jq",
		"github.com/odvcencio/gotreesitter/grammars/nim",
	} {
		if err := validateGotreesitterImport(bad); err == nil {
			t.Fatalf("expected validateGotreesitterImport(%q) to reject forbidden import", bad)
		}
	}
	for grammar := range verifiedPermissiveGotreesitterGrammars {
		imp := gotreesitterGrammarsPrefix + grammar
		if err := validateGotreesitterImport(imp); err != nil {
			t.Fatalf("expected validateGotreesitterImport(%q) to allow verified grammar, got: %v", imp, err)
		}
	}
}
