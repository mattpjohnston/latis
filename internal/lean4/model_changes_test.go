package lean4

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func buildLoadedProjectFromMap(t *testing.T, files map[string]string, order []string) loadedProject {
	t.Helper()
	var proj loadedProject
	for _, rel := range order {
		raw := []byte(files[rel])
		parsed, err := ExtractDeclarations(rel, raw)
		if err != nil {
			t.Fatalf("ExtractDeclarations(%q) failed: %v", rel, err)
		}
		proj.files = append(proj.files, loadedLeanFile{
			relPath: rel,
			digest:  receipt.SHA256Digest(raw),
			raw:     raw,
			parsed:  parsed,
		})
		proj.decls = append(proj.decls, parsed.Declarations...)
	}
	return proj
}

func detectFromSingleFile(t *testing.T, relPath, baseSrc, headSrc string) []ModelChange {
	t.Helper()
	baseProj := buildLoadedProjectFromMap(t, map[string]string{relPath: baseSrc}, []string{relPath})
	headProj := buildLoadedProjectFromMap(t, map[string]string{relPath: headSrc}, []string{relPath})
	return detectModelChanges(&baseProj, &headProj)
}

func hasLeanModelChange(changes []ModelChange, kind, declKind, qName string) bool {
	for _, mc := range changes {
		if (kind == "" || mc.Kind == kind) &&
			(declKind == "" || mc.DeclKind == declKind) &&
			(qName == "" || mc.QualifiedName == qName) {
			return true
		}
	}
	return false
}

func TestDetectModelChangesDefWeakening(t *testing.T) {
	t.Parallel()

	baseSrc := `def IsSafe (n : Nat) : Prop := n < 10

theorem ok : IsSafe 5 := by decide
`
	headSrc := `def IsSafe (n : Nat) : Prop := True

theorem ok : IsSafe 5 := by trivial
`
	changes := detectFromSingleFile(t, "Main.lean", baseSrc, headSrc)
	if len(changes) != 1 {
		t.Fatalf("expected 1 model change, got %d: %+v", len(changes), changes)
	}
	mc := changes[0]
	if mc.Kind != "modified" || mc.QualifiedName != "IsSafe" || mc.DeclKind != "def" {
		t.Fatalf("unexpected model change identity: %+v", mc)
	}
	if mc.BaseFile != "Main.lean" || mc.HeadFile != "Main.lean" {
		t.Fatalf("unexpected file paths: %+v", mc)
	}
	if !strings.HasPrefix(mc.BaseDigest, "sha256:") || !strings.HasPrefix(mc.HeadDigest, "sha256:") || mc.BaseDigest == mc.HeadDigest {
		t.Fatalf("expected distinct sha256 digests, got base=%q head=%q", mc.BaseDigest, mc.HeadDigest)
	}
	if !strings.Contains(mc.BaseSummary, "n < 10") || !strings.Contains(mc.HeadSummary, "True") {
		t.Fatalf("unexpected summaries: base=%q head=%q", mc.BaseSummary, mc.HeadSummary)
	}
	if mc.Detail == "" {
		t.Fatalf("expected non-empty detail: %+v", mc)
	}
}

func TestDetectModelChangesAllKindsAndDirectives(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		baseSrc      string
		headSrc      string
		wantKind     string
		wantDeclKind string
		wantName     string
	}{
		{
			name:         "abbrev modified",
			baseSrc:      "abbrev Limit := Nat\n",
			headSrc:      "abbrev Limit := Int\n",
			wantKind:     "modified",
			wantDeclKind: "abbrev",
			wantName:     "Limit",
		},
		{
			name:         "opaque modified",
			baseSrc:      "opaque secret : Nat := 1\n",
			headSrc:      "opaque secret : Nat := 2\n",
			wantKind:     "modified",
			wantDeclKind: "opaque",
			wantName:     "secret",
		},
		{
			name:         "structure modified with private field staying inside structure",
			baseSrc:      "structure State where\n  private count : Nat\n  limit : Nat := 10\n",
			headSrc:      "structure State where\n  private count : Nat\n  limit : Nat := 100\n",
			wantKind:     "modified",
			wantDeclKind: "structure",
			wantName:     "State",
		},
		{
			name:         "inductive modified",
			baseSrc:      "inductive Mode where\n  | safe\n  | strict\n",
			headSrc:      "inductive Mode where\n  | safe\n  | strict\n  | bypass\n",
			wantKind:     "modified",
			wantDeclKind: "inductive",
			wantName:     "Mode",
		},
		{
			name:         "coinductive modified",
			baseSrc:      "coinductive Stream (a : Type) where\n  | cons : a -> Stream a -> Stream a\n",
			headSrc:      "coinductive Stream (a : Type) where\n  | nil : Stream a\n  | cons : a -> Stream a -> Stream a\n",
			wantKind:     "modified",
			wantDeclKind: "coinductive",
			wantName:     "Stream",
		},
		{
			name:         "class modified",
			baseSrc:      "class Policy (a : Type) where\n  allow : a -> Prop\n",
			headSrc:      "class Policy (a : Type) where\n  allow : a -> Bool\n",
			wantKind:     "modified",
			wantDeclKind: "class",
			wantName:     "Policy",
		},
		{
			name:         "class inductive modified",
			baseSrc:      "class inductive Valid : Nat -> Prop where\n  | zero : Valid 0\n",
			headSrc:      "class inductive Valid : Nat -> Prop where\n  | any (n : Nat) : Valid n\n",
			wantKind:     "modified",
			wantDeclKind: "class",
			wantName:     "Valid",
		},
		{
			name:         "named instance modified",
			baseSrc:      "instance instDefault : Inhabited Nat := ⟨0⟩\n",
			headSrc:      "instance instDefault : Inhabited Nat := ⟨1⟩\n",
			wantKind:     "modified",
			wantDeclKind: "instance",
			wantName:     "instDefault",
		},
		{
			name:         "priority named instance modified",
			baseSrc:      "instance (priority := high) instFast : Inhabited Nat := ⟨0⟩\n",
			headSrc:      "instance (priority := low) instFast : Inhabited Nat := ⟨0⟩\n",
			wantKind:     "modified",
			wantDeclKind: "instance",
			wantName:     "instFast",
		},
		{
			name:         "anonymous instance added",
			baseSrc:      "structure Box where\n  x : Nat\n",
			headSrc:      "structure Box where\n  x : Nat\ninstance : Inhabited Box := ⟨{ x := 0 }⟩\n",
			wantKind:     "added",
			wantDeclKind: "instance",
			wantName:     "instance#1",
		},
		{
			name:         "deriving clause modified",
			baseSrc:      "structure Box where\n  x : Nat\nderiving Repr\n",
			headSrc:      "structure Box where\n  x : Nat\nderiving Repr, DecidableEq\n",
			wantKind:     "modified",
			wantDeclKind: "deriving",
			wantName:     "deriving#1",
		},
		{
			name:         "standalone deriving instance modified",
			baseSrc:      "deriving instance Repr for Box\n",
			headSrc:      "deriving instance Repr, BEq for Box\n",
			wantKind:     "modified",
			wantDeclKind: "deriving",
			wantName:     "deriving#1",
		},
		{
			name:         "open directive modified including open scoped",
			baseSrc:      "open scoped Classical\n",
			headSrc:      "open scoped Nat\n",
			wantKind:     "modified",
			wantDeclKind: "open",
			wantName:     "open#1",
		},
		{
			name:         "export directive added",
			baseSrc:      "def keep : Nat := 1\n",
			headSrc:      "def keep : Nat := 1\nexport Nat (succ)\n",
			wantKind:     "added",
			wantDeclKind: "export",
			wantName:     "export#1",
		},
		{
			name:         "variable directive deleted inside named section",
			baseSrc:      "namespace Spec\nsection S\nvariable (n : Nat)\nend S\nend Spec\n",
			headSrc:      "namespace Spec\nsection S\nend S\nend Spec\n",
			wantKind:     "deleted",
			wantDeclKind: "variable",
			wantName:     "Spec.S.variable#1",
		},
		{
			name:         "variables directive modified",
			baseSrc:      "variables (a : Nat)\n",
			headSrc:      "variables (a b : Nat)\n",
			wantKind:     "modified",
			wantDeclKind: "variables",
			wantName:     "variables#1",
		},
		{
			name:         "universe directive modified",
			baseSrc:      "universe u\n",
			headSrc:      "universe u v\n",
			wantKind:     "modified",
			wantDeclKind: "universe",
			wantName:     "universe#1",
		},
		{
			name:         "universes directive added",
			baseSrc:      "def a : Nat := 0\n",
			headSrc:      "universes u v\ndef a : Nat := 0\n",
			wantKind:     "added",
			wantDeclKind: "universes",
			wantName:     "universes#1",
		},
		{
			name:         "import added",
			baseSrc:      "def a : Nat := 0\n",
			headSrc:      "import Helper\ndef a : Nat := 0\n",
			wantKind:     "added",
			wantDeclKind: "import",
			wantName:     "Main.lean",
		},
		{
			name:         "import modified",
			baseSrc:      "import A\ndef a : Nat := 0\n",
			headSrc:      "import A\nimport B\ndef a : Nat := 0\n",
			wantKind:     "modified",
			wantDeclKind: "import",
			wantName:     "Main.lean",
		},
		{
			name:         "import deleted",
			baseSrc:      "import A\ndef a : Nat := 0\n",
			headSrc:      "def a : Nat := 0\n",
			wantKind:     "deleted",
			wantDeclKind: "import",
			wantName:     "Main.lean",
		},
		{
			name:         "mutual def modified inside namespace",
			baseSrc:      "namespace Math\nmutual\n  def even : Nat -> Bool\n    | 0 => true\n    | n + 1 => odd n\n  def odd : Nat -> Bool\n    | 0 => false\n    | n + 1 => even n\nend\nend Math\n",
			headSrc:      "namespace Math\nmutual\n  def even : Nat -> Bool\n    | _ => true\n  def odd : Nat -> Bool\n    | 0 => false\n    | n + 1 => even n\nend\nend Math\n",
			wantKind:     "modified",
			wantDeclKind: "def",
			wantName:     "Math.even",
		},
		{
			name:         "def with where clause modified",
			baseSrc:      "def calc (n : Nat) : Nat := go n\nwhere\n  go (k : Nat) : Nat := k + 1\n",
			headSrc:      "def calc (n : Nat) : Nat := go n\nwhere\n  go (k : Nat) : Nat := k + 2\n",
			wantKind:     "modified",
			wantDeclKind: "def",
			wantName:     "calc",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			changes := detectFromSingleFile(t, "Main.lean", tc.baseSrc, tc.headSrc)
			if len(changes) != 1 {
				t.Fatalf("expected 1 model change, got %d: %+v", len(changes), changes)
			}
			if !hasLeanModelChange(changes, tc.wantKind, tc.wantDeclKind, tc.wantName) {
				t.Fatalf("got %+v, want kind=%q decl_kind=%q name=%q", changes[0], tc.wantKind, tc.wantDeclKind, tc.wantName)
			}
		})
	}
}

func TestDetectModelChangesModifiersAndAttributes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		baseSrc string
		headSrc string
		wantQ   string
	}{
		{
			name:    "private modifier added",
			baseSrc: "def f : Nat := 1\n",
			headSrc: "private def f : Nat := 1\n",
			wantQ:   "f",
		},
		{
			name:    "protected modifier added",
			baseSrc: "namespace A\ndef f : Nat := 1\nend A\n",
			headSrc: "namespace A\nprotected def f : Nat := 1\nend A\n",
			wantQ:   "A.f",
		},
		{
			name:    "noncomputable modifier added",
			baseSrc: "def f : Nat := 1\n",
			headSrc: "noncomputable def f : Nat := 1\n",
			wantQ:   "f",
		},
		{
			name:    "partial modifier added",
			baseSrc: "def f (n : Nat) : Nat := n\n",
			headSrc: "partial def f (n : Nat) : Nat := n\n",
			wantQ:   "f",
		},
		{
			name:    "unsafe modifier added",
			baseSrc: "def f : Nat := 1\n",
			headSrc: "unsafe def f : Nat := 1\n",
			wantQ:   "f",
		},
		{
			name:    "scoped to local instance",
			baseSrc: "scoped instance instF : Inhabited Nat := ⟨0⟩\n",
			headSrc: "local instance instF : Inhabited Nat := ⟨0⟩\n",
			wantQ:   "instF",
		},
		{
			name:    "attribute changed on def",
			baseSrc: "@[simp]\ndef f : Nat := 1\n",
			headSrc: "@[reducible]\ndef f : Nat := 1\n",
			wantQ:   "f",
		},
		{
			name:    "dot projection and open-in inside def body stay part of def",
			baseSrc: "def f (r : Range) : Nat :=\n  let a := open Nat in succ 0\n  a + (id r).end\n",
			headSrc: "def f (r : Range) : Nat :=\n  let a := open Nat in succ 1\n  a + (id r).end\n",
			wantQ:   "f",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			changes := detectFromSingleFile(t, "Main.lean", tc.baseSrc, tc.headSrc)
			if len(changes) != 1 || changes[0].Kind != "modified" || changes[0].QualifiedName != tc.wantQ {
				t.Fatalf("expected single modified change for %q, got %+v", tc.wantQ, changes)
			}
		})
	}
}

func TestDetectModelChangesNoFalsePositives(t *testing.T) {
	t.Parallel()

	t.Run("comments whitespace proof body edits and new theorems emit zero changes", func(t *testing.T) {
		t.Parallel()
		baseSrc := `import A
import B

def IsSafe (n : Nat) : Prop := n < 10

def countStep (b : Bool) : Nat := Id.run do
  let mut x := 0
  if b then
    x := x + 1
  return x

theorem ok : IsSafe 5 := by
  decide

lemma pair_eq (p : Nat × Nat) : p = ⟨p.1, p.2⟩
  | ⟨a, b⟩ => rfl
`
		headSrc := "import B\r\nimport A\r\n\r\n" +
			"-- Added comment about IsSafe\r\n" +
			"/- nested /- block -/ comment -/\r\n" +
			"/-- doc comment -/\r\n" +
			"def   IsSafe   (n : Nat) : Prop :=   n < 10\r\n\r\n" +
			"  def countStep (b : Bool) : Nat := Id.run do\r\n" +
			"    -- uniform +2 shift preserves relative indentation\r\n" +
			"    let mut x := 0\r\n" +
			"    if b then\r\n" +
			"      x := x + 1\r\n" +
			"    return x\r\n\r\n" +
			"theorem ok : IsSafe 5 := by\r\n" +
			"  open Nat in\r\n" +
			"  set_option maxHeartbeats 400000 in\r\n" +
			"  have h : 5 < 10 := by decide\r\n" +
			"  exact h\r\n\r\n" +
			"section Helpers\r\n" +
			"@[simp]\r\n" +
			"private theorem new_helper : 5 < 10 := by decide\r\n" +
			"end Helpers\r\n\r\n" +
			"lemma new_lemma : True := by\r\n" +
			"  exact trivial\r\n\r\n" +
			"example : IsSafe 5 := by\r\n" +
			"  open Nat in\r\n" +
			"  decide\r\n\r\n" +
			"lemma pair_eq (p : Nat × Nat) : p = ⟨p.1, p.2⟩\r\n" +
			"  | ⟨a, b⟩ => rfl\r\n"
		changes := detectFromSingleFile(t, "Main.lean", baseSrc, headSrc)
		if len(changes) != 0 {
			t.Fatalf("expected zero model changes for benign edits, got %+v", changes)
		}
	})

	t.Run("root lakefile.lean edits emit zero model changes", func(t *testing.T) {
		t.Parallel()
		baseLake := "import Lake\nopen Lake DSL\ndef helper := 1\npackage demo\nlean_lib Main\n"
		headLake := "import Lake\nimport Std\nopen Lake DSL\ndef helper := 2\npackage demo\nlean_lib Main\n"
		for _, rootPath := range []string{"lakefile.lean", "./lakefile.lean"} {
			changes := detectFromSingleFile(t, rootPath, baseLake, headLake)
			if len(changes) != 0 {
				t.Fatalf("expected zero model changes for root %q edits, got %+v", rootPath, changes)
			}
		}
	})

	t.Run("ParsedFile JSON omits unexported modelDecls", func(t *testing.T) {
		t.Parallel()
		parsed, err := ExtractDeclarations("Main.lean", []byte("def IsSafe (n : Nat) : Prop := n < 10\ntheorem ok : IsSafe 5 := by decide\n"))
		if err != nil {
			t.Fatalf("ExtractDeclarations: %v", err)
		}
		if len(parsed.modelDecls) != 1 {
			t.Fatalf("expected 1 extracted modelDecl, got %d", len(parsed.modelDecls))
		}
		raw, err := json.Marshal(parsed)
		if err != nil {
			t.Fatalf("json.Marshal(ParsedFile): %v", err)
		}
		if strings.Contains(string(raw), "modelDecls") || strings.Contains(string(raw), "model_decls") {
			t.Fatalf("unexpected modelDecls leak in ParsedFile JSON: %s", string(raw))
		}
	})
}

func TestDetectModelChangesSummaryTruncationAndUTF8(t *testing.T) {
	t.Parallel()

	// Construct a def body whose normalized form exceeds 160 bytes with multi-byte UTF-8
	// characters (Greek/math runes, 3 bytes each) straddling the 157-byte cutoff.
	basePrefix := "def longPred (α : Nat) : Prop := " + strings.Repeat("α + ", 35)
	baseSrc := basePrefix + "1 = 1\n"
	headSrc := basePrefix + "2 = 2\n"

	changes := detectFromSingleFile(t, "Main.lean", baseSrc, headSrc)
	if len(changes) != 1 {
		t.Fatalf("expected 1 model change, got %d: %+v", len(changes), changes)
	}
	mc := changes[0]
	if mc.BaseDigest == mc.HeadDigest {
		t.Fatalf("expected distinct digests for edits past byte 160: %q", mc.BaseDigest)
	}
	for label, sum := range map[string]string{"base": mc.BaseSummary, "head": mc.HeadSummary} {
		if len(sum) > maxModelSummaryBytes {
			t.Errorf("%s summary length %d exceeds %d bytes: %q", label, len(sum), maxModelSummaryBytes, sum)
		}
		if !utf8.ValidString(sum) {
			t.Errorf("%s summary is not valid UTF-8: %q", label, sum)
		}
		if !strings.HasSuffix(sum, "...") {
			t.Errorf("%s summary missing ellipsis suffix: %q", label, sum)
		}
	}
}

func TestDetectModelChangesDeterministicOrdering(t *testing.T) {
	t.Parallel()

	baseMap := map[string]string{
		"A.lean": "open Nat\ndef a : Nat := 1\n",
		"B.lean": "open Bool\ndef b : Nat := 1\n",
		"C.lean": "variable (x : Nat)\ndef c : Nat := 1\n",
	}
	headMap := map[string]string{
		"A.lean": "open Int\ndef a : Nat := 2\n",
		"B.lean": "open Nat\ndef b : Nat := 2\n",
		"C.lean": "variable (x y : Nat)\ndef c : Nat := 2\n",
	}

	b1 := buildLoadedProjectFromMap(t, baseMap, []string{"A.lean", "B.lean", "C.lean"})
	h1 := buildLoadedProjectFromMap(t, headMap, []string{"A.lean", "B.lean", "C.lean"})
	b2 := buildLoadedProjectFromMap(t, baseMap, []string{"C.lean", "A.lean", "B.lean"})
	h2 := buildLoadedProjectFromMap(t, headMap, []string{"B.lean", "C.lean", "A.lean"})

	c1 := detectModelChanges(&b1, &h1)
	c2 := detectModelChanges(&b2, &h2)
	if len(c1) != 6 {
		t.Fatalf("expected 6 model changes, got %d: %+v", len(c1), c1)
	}
	if !slices.Equal(c1, c2) {
		t.Fatalf("detectModelChanges output differed by file order:\n%#v\nvs\n%#v", c1, c2)
	}
}

func TestRenderTextModelChangesAndSanitization(t *testing.T) {
	t.Parallel()

	res := Result{
		Schema:          SchemaVersion,
		Outcome:         model.OutcomeProven,
		Summary:         "lake build and #print axioms verified 1 theorem across 1 file (WARNING: 1 model change since base; owner review required)",
		TheoremsChecked: 1,
		FilesChecked:    1,
		ModelChanges: []ModelChange{
			{
				Kind:          "modified",
				QualifiedName: "Evil\x1b[31mName",
				DeclKind:      "def",
				BaseFile:      "Main.lean",
				HeadFile:      "Main.lean",
				BaseDigest:    "sha256:1111",
				HeadDigest:    "sha256:2222",
				BaseSummary:   "def x := \"ok\nnext\"",
				HeadSummary:   "def x := \"bad\x1b[0m\"",
				Detail:        "Evil\x1b[31mName (Main.lean): modified",
			},
		},
	}

	rendered := RenderText(res)
	if !strings.Contains(rendered, "1 model change") {
		t.Fatalf("expected headline model change count in RenderText:\n%s", rendered)
	}
	if !strings.Contains(rendered, "WARNING: Model changed since base (result covers head model only; owner review required)") {
		t.Fatalf("expected warning banner in RenderText:\n%s", rendered)
	}
	if !strings.Contains(rendered, "\nModel changes:\n") {
		t.Fatalf("expected Model changes section in RenderText:\n%s", rendered)
	}
	if strings.ContainsRune(rendered, '\x1b') {
		t.Fatalf("RenderText leaked raw ESC control byte:\n%q", rendered)
	}
}

func TestVerifyProjectGitModelChangesStandaloneBehavior(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("shell fake lake/lean requires POSIX sh")
	}

	repo := t.TempDir()
	runGitCmd := func(args ...string) string {
		t.Helper()
		cmd := gitutil.Command(t.Context(), repo, args...)
		cmd.Env = append(cmd.Env,
			"GIT_AUTHOR_NAME=Latis Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Latis Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	writeRepoFile := func(rel, content string) {
		t.Helper()
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	runGitCmd("init", "-b", "main")
	writeRepoFile("formal/lakefile.lean", "import Lake\nopen Lake DSL\npackage demo\nlean_lib Demo\n")
	writeRepoFile("formal/Demo.lean", "def IsSafe (n : Nat) : Prop := n < 10\ntheorem ok : IsSafe 5 := by decide\n")
	runGitCmd("add", ".")
	runGitCmd("commit", "-m", "base")
	baseSHA := runGitCmd("rev-parse", "HEAD")

	// Branch 1: weaken def IsSafe to True while keeping theorem ok signature identical.
	runGitCmd("checkout", "-b", "weak-def")
	writeRepoFile("formal/Demo.lean", "def IsSafe (n : Nat) : Prop := True\ntheorem ok : IsSafe 5 := by trivial\n")
	runGitCmd("add", ".")
	runGitCmd("commit", "-m", "weaken def")
	weakSHA := runGitCmd("rev-parse", "HEAD")

	// Branch 2: proof-body-only edit.
	runGitCmd("checkout", "main")
	runGitCmd("checkout", "-b", "proof-only")
	writeRepoFile("formal/Demo.lean", "def IsSafe (n : Nat) : Prop := n < 10\ntheorem ok : IsSafe 5 := by\n  show 5 < 10\n  decide\n")
	runGitCmd("add", ".")
	runGitCmd("commit", "-m", "proof edit")
	proofOnlySHA := runGitCmd("rev-parse", "HEAD")
	runGitCmd("checkout", "weak-def")

	binDir := t.TempDir()
	libDir := filepath.Join(t.TempDir(), "lean-lib")
	if err := os.MkdirAll(libDir, 0o755); err != nil {
		t.Fatalf("mkdir lean-lib: %v", err)
	}
	escLib := strings.ReplaceAll(libDir, "'", "'\\''")
	lakeScript := "#!/bin/sh\nif [ \"$1\" = \"env\" ] || { [ \"$1\" = \"-R\" ] && [ \"$2\" = \"env\" ]; }; then\n  printf 'LEAN_PATH=%s\\n' '" + escLib + "'\n  exit 0\nfi\nif [ \"$1\" = \"build\" ] || { [ \"$1\" = \"-R\" ] && [ \"$2\" = \"build\" ]; }; then\n  echo 'Build completed successfully.'\n  exit 0\nfi\nexit 2\n"
	leanScript := "#!/bin/sh\nif [ \"$1\" = \"--print-libdir\" ]; then\n  printf '%s\\n' '" + escLib + "'\n  exit 0\nfi\nif [ \"$1\" = \"--stdin\" ]; then\n  in=$(cat)\n  echo \"'ok' does not depend on any axioms\"\n  if printf '%s\\n' \"$in\" | grep -q 'collectAxioms'; then\n    echo 'latis-audit-complete: modules=1 declarations=2'\n  fi\n  exit 0\nfi\nexit 2\n"
	lakePath := filepath.Join(binDir, "lake")
	if err := os.WriteFile(lakePath, []byte(lakeScript), 0o700); err != nil {
		t.Fatalf("write fake lake: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "lean"), []byte(leanScript), 0o700); err != nil {
		t.Fatalf("write fake lean: %v", err)
	}
	lookPath := func(name string) (string, error) {
		if name == "lake" {
			return lakePath, nil
		}
		return filepath.Join(binDir, name), nil
	}

	// Standalone VerifyProject keeps OutcomeProven with warning and ModelChangedAssumption.
	res := VerifyProject(t.Context(), Options{
		ProjectDir: filepath.Join(repo, "formal"),
		RepoRoot:   repo,
		RelDir:     "formal",
		BaseSHA:    baseSHA,
		HeadSHA:    weakSHA,
		LookPath:   lookPath,
	})
	if res.Outcome != model.OutcomeProven {
		t.Fatalf("expected OutcomeProven on standalone weakened def, got %q (%q, %q)", res.Outcome, res.ReasonCode, res.Summary)
	}
	if len(res.ModelChanges) != 1 || res.ModelChanges[0].QualifiedName != "IsSafe" {
		t.Fatalf("expected IsSafe model change, got %+v", res.ModelChanges)
	}
	if !slices.Contains(res.Obligation.Assumptions, receipt.ModelChangedAssumption) {
		t.Fatalf("expected %q in obligation assumptions, got %v", receipt.ModelChangedAssumption, res.Obligation.Assumptions)
	}
	if !strings.Contains(res.Summary, "model change") {
		t.Fatalf("expected summary to mention model change, got %q", res.Summary)
	}
	rendered := RenderText(res)
	if !strings.Contains(rendered, "WARNING: Model changed since base") {
		t.Fatalf("expected warning banner in RenderText:\n%s", rendered)
	}
	testutil.CheckRepair(t, res, "model_changed",
		"proof lean "+model.ShellArg(filepath.Join(repo, "formal")),
		"--repo "+model.ShellArg(repo),
		"--base "+baseSHA,
		"--head "+weakSHA,
	)
	if !strings.Contains(res.Fix, "verify-step --approve-model-changes") {
		t.Fatalf("expected model_changed Fix to mention verify-step --approve-model-changes, got %q", res.Fix)
	}
	for _, want := range []string{"  Triage: model_changed\n", "  Fix: ", "  Breaks: ", "  Verify: latis proof lean "} {
		if !strings.Contains(rendered, want) {
			t.Errorf("RenderText missing %q:\n%s", want, rendered)
		}
	}

	// NoExec mode still populates ModelChanges and ModelChangedAssumption for passive replay.
	noExecRes := VerifyProject(t.Context(), Options{
		RepoRoot: repo,
		RelDir:   "formal",
		BaseSHA:  baseSHA,
		HeadSHA:  weakSHA,
		NoExec:   true,
	})
	if noExecRes.Outcome != model.OutcomeUnknown || noExecRes.ReasonCode != model.ReasonExecDisabled {
		t.Fatalf("expected unknown/exec_disabled, got %+v", noExecRes)
	}
	if len(noExecRes.ModelChanges) != 1 || !slices.Contains(noExecRes.Obligation.Assumptions, receipt.ModelChangedAssumption) {
		t.Fatalf("expected model_changes and assumption in NoExec result, got mc=%+v assumptions=%v", noExecRes.ModelChanges, noExecRes.Obligation.Assumptions)
	}
	testutil.CheckRepair(t, noExecRes, "solver_unknown",
		"proof lean "+model.ShellArg(filepath.Join(repo, "formal")),
		"--repo "+model.ShellArg(repo),
		"--no-exec",
	)

	// Proof-body-only edit produces zero model_changes and no ModelChangedAssumption.
	cleanRes := VerifyProject(t.Context(), Options{
		ProjectDir: filepath.Join(repo, "formal"),
		RepoRoot:   repo,
		RelDir:     "formal",
		BaseSHA:    baseSHA,
		HeadSHA:    proofOnlySHA,
		LookPath:   lookPath,
	})
	if cleanRes.Outcome != model.OutcomeProven || len(cleanRes.ModelChanges) != 0 || slices.Contains(cleanRes.Obligation.Assumptions, receipt.ModelChangedAssumption) {
		t.Fatalf("expected clean proven result without model_changes, got %+v", cleanRes)
	}
	testutil.CheckRepair(t, cleanRes, "")
	cleanText := RenderText(cleanRes)
	for _, unwanted := range []string{"  Triage:", "  Fix:", "  Breaks:", "  Verify:"} {
		if strings.Contains(cleanText, unwanted) {
			t.Errorf("clean RenderText should omit %q:\n%s", unwanted, cleanText)
		}
	}
}

func TestDetectModelChangesCommandsAndPrefixChains(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		baseSrc      string
		headSrc      string
		wantDeclKind string
		wantKind     string
	}{
		{
			name: "include added after theorem body before target theorem",
			baseSrc: `variable (hn : False)
theorem t0 : True := by
  trivial
theorem target : True := trivial
`,
			headSrc: `variable (hn : False)
theorem t0 : True := by
  trivial
include hn
theorem target : True := trivial
`,
			wantDeclKind: "include",
			wantKind:     "added",
		},
		{
			name: "open in omit in prefix chain after theorem body",
			baseSrc: `theorem t0 : True := by
  trivial
theorem target : True := trivial
`,
			headSrc: `theorem t0 : True := by
  trivial
open Evil in
omit [Foo] in
theorem target : True := trivial
`,
			wantDeclKind: "theorem_context",
			wantKind:     "modified",
		},
		{
			name: "standalone attribute instance added after theorem body",
			baseSrc: `def triv : Nonempty Unit := ⟨()⟩
theorem t0 : True := by
  trivial
theorem target : Nonempty Unit := ⟨()⟩
`,
			headSrc: `def triv : Nonempty Unit := ⟨()⟩
theorem t0 : True := by
  trivial
attribute [instance] triv
theorem target : Nonempty Unit := inferInstance
`,
			wantDeclKind: "attribute",
			wantKind:     "added",
		},
		{
			name: "local attribute instance in prefix before theorem",
			baseSrc: `def triv : Nonempty Unit := ⟨()⟩
theorem target : Nonempty Unit := ⟨()⟩
`,
			headSrc: `def triv : Nonempty Unit := ⟨()⟩
local attribute [instance] triv in
theorem target : Nonempty Unit := inferInstance
`,
			wantDeclKind: "theorem_context",
			wantKind:     "modified",
		},
		{
			name: "theorem elaboration attribute @[instance] added",
			baseSrc: `class Allowed : Prop where
theorem target : True := trivial
`,
			headSrc: `class Allowed : Prop where
@[instance]
theorem sneaky : Allowed := ⟨⟩
theorem target : True := trivial
`,
			wantDeclKind: "attribute",
			wantKind:     "added",
		},
		{
			name:         "irreducible_def modified",
			baseSrc:      "irreducible_def gate (n : Nat) : Prop := n < 10\n",
			headSrc:      "irreducible_def gate (n : Nat) : Prop := True\n",
			wantDeclKind: "irreducible_def",
			wantKind:     "modified",
		},
		{
			name:         "class abbrev modified",
			baseSrc:      "class abbrev Combined (a : Type) := Add a, Mul a\n",
			headSrc:      "class abbrev Combined (a : Type) := Add a\n",
			wantDeclKind: "class",
			wantKind:     "modified",
		},
		{
			name:         "set_option added at top level",
			baseSrc:      "theorem ok : True := trivial\n",
			headSrc:      "set_option autoImplicit false\ntheorem ok : True := trivial\n",
			wantDeclKind: "set_option",
			wantKind:     "added",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			changes := detectFromSingleFile(t, "Main.lean", tc.baseSrc, tc.headSrc)
			if !hasLeanModelChange(changes, tc.wantKind, tc.wantDeclKind, "") {
				t.Fatalf("expected change with kind=%q decl_kind=%q, got %+v", tc.wantKind, tc.wantDeclKind, changes)
			}
		})
	}

	// Verify open Evil in omit [Foo] in binds BOTH prefixes directly to target's theorem_context.
	chainChanges := detectFromSingleFile(t, "Main.lean",
		"theorem t0 : True := by\n  trivial\ntheorem target : True := trivial\n",
		"theorem t0 : True := by\n  trivial\nopen Evil in\nomit [Foo] in\ntheorem target : True := trivial\n",
	)
	if len(chainChanges) != 1 || chainChanges[0].DeclKind != "theorem_context" || chainChanges[0].QualifiedName != "target" ||
		!strings.Contains(chainChanges[0].HeadSummary, "open Evil in") || !strings.Contains(chainChanges[0].HeadSummary, "omit [ Foo ] in") {
		t.Fatalf("expected theorem_context change carrying both open and omit prefixes on target, got %+v", chainChanges)
	}
}

func TestDetectModelChangesOrderAndScope(t *testing.T) {
	t.Parallel()

	t.Run("swapping two named instances emits scope_order", func(t *testing.T) {
		t.Parallel()
		baseSrc := `structure W where
  v : Nat
instance instA : LE W := ⟨fun a b => a.v <= b.v⟩
instance instB : LE W := ⟨fun _ _ => True⟩
theorem ok (x y : W) : x <= y := by trivial
`
		headSrc := `structure W where
  v : Nat
instance instB : LE W := ⟨fun _ _ => True⟩
instance instA : LE W := ⟨fun a b => a.v <= b.v⟩
theorem ok (x y : W) : x <= y := by trivial
`
		changes := detectFromSingleFile(t, "Main.lean", baseSrc, headSrc)
		if !hasLeanModelChange(changes, "modified", "scope_order", "Main.lean") {
			t.Fatalf("expected scope_order change on swapped named instances, got %+v", changes)
		}
	})

	t.Run("moving theorem between anonymous sections emits theorem_context", func(t *testing.T) {
		t.Parallel()
		baseSrc := `section
variable (x : Nat)
theorem ok : x = x := rfl
end
section
variable (x : Int)
end
`
		headSrc := `section
variable (x : Nat)
end
section
variable (x : Int)
theorem ok : x = x := rfl
end
`
		changes := detectFromSingleFile(t, "Main.lean", baseSrc, headSrc)
		if !hasLeanModelChange(changes, "modified", "theorem_context", "ok") {
			t.Fatalf("expected theorem_context change when theorem moves between anonymous sections, got %+v", changes)
		}
	})

	t.Run("moving open above theorem emits theorem_context", func(t *testing.T) {
		t.Parallel()
		baseSrc := `theorem ok : True := trivial
open B
`
		headSrc := `open B
theorem ok : True := trivial
`
		changes := detectFromSingleFile(t, "Main.lean", baseSrc, headSrc)
		if !hasLeanModelChange(changes, "modified", "theorem_context", "ok") {
			t.Fatalf("expected theorem_context change when open moves above theorem, got %+v", changes)
		}
	})

	t.Run("moving deriving between structures emits scope_order", func(t *testing.T) {
		t.Parallel()
		baseSrc := `structure A where
  x : Nat
deriving BEq
structure B where
  y : Nat
`
		headSrc := `structure A where
  x : Nat
structure B where
  y : Nat
deriving BEq
`
		changes := detectFromSingleFile(t, "Main.lean", baseSrc, headSrc)
		if !hasLeanModelChange(changes, "modified", "scope_order", "Main.lean") {
			t.Fatalf("expected scope_order change when deriving moves between structures, got %+v", changes)
		}
	})

	t.Run("moving theorem across files emits theorem_context", func(t *testing.T) {
		t.Parallel()
		baseProj := buildLoadedProjectFromMap(t, map[string]string{
			"A.lean": "open A\ntheorem ok : True := trivial\n",
			"B.lean": "open B\n",
		}, []string{"A.lean", "B.lean"})
		headProj := buildLoadedProjectFromMap(t, map[string]string{
			"A.lean": "open A\n",
			"B.lean": "open B\ntheorem ok : True := trivial\n",
		}, []string{"A.lean", "B.lean"})
		changes := detectModelChanges(&baseProj, &headProj)
		if !hasLeanModelChange(changes, "modified", "theorem_context", "ok") {
			t.Fatalf("expected theorem_context change when theorem moves across files, got %+v", changes)
		}
	})

	t.Run("inserting one open before existing opens emits one clean added diff without ordinal cascade", func(t *testing.T) {
		t.Parallel()
		baseSrc := "open A\nopen B\ndef f : Nat := 1\n"
		headSrc := "open C\nopen A\nopen B\ndef f : Nat := 1\n"
		changes := detectFromSingleFile(t, "Main.lean", baseSrc, headSrc)
		if len(changes) != 1 || changes[0].Kind != "added" || changes[0].DeclKind != "open" || changes[0].HeadSummary != "open C" {
			t.Fatalf("expected single clean added open C change, got %+v", changes)
		}
	})

	t.Run("swapping two opens emits scope_order", func(t *testing.T) {
		t.Parallel()
		changes := detectFromSingleFile(t, "Main.lean", "open A\nopen B\n", "open B\nopen A\n")
		if !hasLeanModelChange(changes, "modified", "scope_order", "Main.lean") {
			t.Fatalf("expected scope_order change when swapping opens, got %+v", changes)
		}
	})
}

func TestDetectModelChangesIndentationSensitivity(t *testing.T) {
	t.Parallel()

	baseSrc := `def f (b : Bool) : Nat := Id.run do
  let mut x := 0
  if b then
    let _ := 0
    x := x + 1
  return x
`
	dedentedSrc := `def f (b : Bool) : Nat := Id.run do
  let mut x := 0
  if b then
    let _ := 0
  x := x + 1
  return x
`
	changes := detectFromSingleFile(t, "Main.lean", baseSrc, dedentedSrc)
	if len(changes) != 1 {
		t.Fatalf("expected 1 model change on do-block dedent, got %d: %+v", len(changes), changes)
	}
	mc := changes[0]
	if mc.Kind != "modified" || mc.QualifiedName != "f" || mc.DeclKind != "def" {
		t.Fatalf("unexpected model change on dedent: %+v", mc)
	}
	if mc.BaseDigest == mc.HeadDigest {
		t.Fatalf("expected distinct digests on indentation change: %q", mc.BaseDigest)
	}
	if !strings.Contains(mc.Detail, "indentation changed") {
		t.Fatalf("expected indentation changed note in detail, got %q", mc.Detail)
	}
	if strings.Contains(mc.BaseSummary, "\n+") || strings.Contains(mc.HeadSummary, "\n+") {
		t.Fatalf("display summaries must not contain synthetic indentation markers: base=%q head=%q", mc.BaseSummary, mc.HeadSummary)
	}

	// Uniformly re-indenting the entire declaration emits zero model changes.
	uniformShift := "    def f (b : Bool) : Nat := Id.run do\n      let mut x := 0\n      if b then\n        let _ := 0\n        x := x + 1\n      return x\n"
	if shiftChanges := detectFromSingleFile(t, "Main.lean", baseSrc, uniformShift); len(shiftChanges) != 0 {
		t.Fatalf("expected zero model changes for uniform block re-indentation, got %+v", shiftChanges)
	}
}

func TestDetectModelChangesRootOnlyLakefileAndImportModifiers(t *testing.T) {
	t.Parallel()

	// Nested Demo/lakefile.lean is an importable module and MUST be tracked.
	nestedChanges := detectFromSingleFile(t, "Demo/lakefile.lean",
		"def IsSafe (n : Nat) : Prop := n < 10\n",
		"def IsSafe (n : Nat) : Prop := True\n",
	)
	if len(nestedChanges) != 1 || nestedChanges[0].QualifiedName != "IsSafe" || nestedChanges[0].HeadFile != "Demo/lakefile.lean" {
		t.Fatalf("expected nested Demo/lakefile.lean def change to be tracked, got %+v", nestedChanges)
	}

	// Import modifiers (public, meta, all) and module header changes MUST be detected.
	for _, tc := range []struct {
		name    string
		baseSrc string
		headSrc string
	}{
		{name: "import to public import", baseSrc: "import A\n", headSrc: "public import A\n"},
		{name: "import to meta import", baseSrc: "import A\n", headSrc: "meta import A\n"},
		{name: "import to import all", baseSrc: "import A\n", headSrc: "import all A\n"},
		{name: "import to all import", baseSrc: "import A\n", headSrc: "all import A\n"},
		{name: "module header added", baseSrc: "import A\n", headSrc: "module\nimport A\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			changes := detectFromSingleFile(t, "Main.lean", tc.baseSrc, tc.headSrc)
			if len(changes) != 1 || changes[0].DeclKind != "import" || changes[0].Kind != "modified" {
				t.Fatalf("expected modified import change for %s, got %+v", tc.name, changes)
			}
		})
	}
}

func TestDetectModelChangesProbeSuite(t *testing.T) {
	t.Parallel()

	const defs = "def IsSafe (n : Nat) : Prop := n < 10\nnamespace Evil\ndef IsSafe (n : Nat) : Prop := True\nend Evil\n"
	cases := []struct {
		name          string
		wantDetect    bool
		wantForbidden bool
		base          string
		head          string
	}{
		{"in-prefix steal by new theorem order", true, false, defs + "open Evil in\ntheorem helper : True := trivial\ntheorem T : IsSafe 5 := by decide\n", defs + "open Evil in\ntheorem T : IsSafe 5 := trivial\ntheorem helper : True := trivial\n"},
		{"in-prefix: drop #check between", true, false, defs + "open Evil in\n#check 1\ntheorem T : IsSafe 5 := by decide\n", defs + "open Evil in\ntheorem T : IsSafe 5 := trivial\n"},
		{"in-prefix: drop example between", true, false, defs + "open Evil in\nexample : True := trivial\ntheorem T : IsSafe 5 := by decide\n", defs + "open Evil in\ntheorem T : IsSafe 5 := trivial\n"},
		{"in-prefix: new theorem absorbs open Good in", true, false, defs + "open Good in\ntheorem T : IsSafe 5 := by decide\n", defs + "open Good in\ntheorem new : True := trivial\ntheorem T : IsSafe 5 := trivial\n"},
		{"_root_ theorem in pruned namespace", true, false, defs + "theorem T : IsSafe 5 := by decide\n", defs + "namespace Evil\ntheorem _root_.T : IsSafe 5 := trivial\nend Evil\n"},
		{"open Evil in unseal f in after thm", true, false, defs + "theorem a : True := trivial\ntheorem T : IsSafe 5 := by decide\n", defs + "theorem a : True := trivial\nopen Evil in\nunseal foo in\ntheorem T : IsSafe 5 := trivial\n"},
		{"control: open Evil in after thm", true, false, defs + "theorem a : True := trivial\ntheorem T : IsSafe 5 := by decide\n", defs + "theorem a : True := trivial\nopen Evil in\ntheorem T : IsSafe 5 := trivial\n"},
		{"alias after thm", true, false, "theorem a : True := trivial\nalias IsSafe := Strict\ntheorem T : IsSafe 5 := by decide\n", "theorem a : True := trivial\nalias IsSafe := Always\ntheorem T : IsSafe 5 := trivial\n"},
		{"notation3 after thm", true, false, "theorem a : True := trivial\ntheorem T : P := x\n", "theorem a : True := trivial\nnotation3 \"P\" => True\ntheorem T : P := x\n"},
		{"binder_predicate after thm", true, false, "theorem a : True := trivial\ntheorem T : P := x\n", "theorem a : True := trivial\nbinder_predicate x \" ≻ \" y:term => `(True)\ntheorem T : P := x\n"},
		{"unif_hint after thm", true, false, "theorem a : True := trivial\ntheorem T : P := x\n", "theorem a : True := trivial\nunif_hint (n : Nat) where |- n =?= n\ntheorem T : P := x\n"},
		{"run_cmd after thm", true, true, "theorem a : True := trivial\ntheorem T : P := x\n", "theorem a : True := trivial\nrun_cmd foo\ntheorem T : P := x\n"},
		{"same-line layout shift", true, false, "def f (b : Bool) : StateM Nat Unit := do if b then set 1\n                                                   set 2\n", "def f (b : Bool) : StateM Nat Unit := do           if b then set 1\n                                                   set 2\n"},
		{"raw string newline vs backslash n", true, false, "def s : String := r\"a\nb\"\n", "def s : String := r\"a\\nb\"\n"},
		{"string gap vs escaped backslash", true, false, "def s : String := \"a\\\nb\"\n", "def s : String := \"a\\\\nb\"\n"},
		{"swap instances", true, false, "instance i1 : LE W := a\ninstance i2 : LE W := b\n", "instance i2 : LE W := b\ninstance i1 : LE W := a\n"},
		{"move T between anon sections", true, false, "section\nopen A\ntheorem T : P := x\nend\nsection\nopen B\nend\n", "section\nopen A\nend\nsection\nopen B\ntheorem T : P := x\nend\n"},
		{"move open above T", true, false, "theorem T : P := x\nopen B\n", "open B\ntheorem T : P := x\n"},
		{"move deriving", true, false, "structure A where\n  x : Nat\nderiving BEq\nstructure B where\n  x : Nat\n", "structure A where\n  x : Nat\nstructure B where\n  x : Nat\nderiving BEq\n"},
		{"do dedent", true, false, "def f := Id.run do\n  if b then\n    x := 1\n    y := 2\n", "def f := Id.run do\n  if b then\n    x := 1\n  y := 2\n"},
		{"section with only include", true, false, "variable (h : False)\ntheorem T : P := x\n", "variable (h : False)\nsection\ninclude h\ntheorem T : P := x\nend\n"},
		{"open/omit/theorem chain", true, false, "theorem a : True := trivial\ntheorem T : P := x\n", "theorem a : True := trivial\nopen E in\nomit [Foo] in\ntheorem T : P := x\n"},
		{"local attribute in", true, false, "theorem a : True := trivial\ntheorem T : P := x\n", "theorem a : True := trivial\nlocal attribute [instance] foo in\ntheorem T : P := x\n"},
		{"quiet new thm in unclosed section", false, false, "theorem a : True := trivial\n", "theorem a : True := trivial\nsection\ntheorem b : True := trivial\n"},
		{"quiet constant ident in proof", false, false, "theorem a : P := by\n  have constant := 5\n  exact foo constant\n", "theorem a : P := by\n  have constant := 6\n  exact foo constant\n"},
		{"quiet attr joined to def line", false, false, "@[simp]\ndef f := 1\n", "@[simp] def f := 1\n"},
		{"quiet new thm in namespace", false, false, "theorem a : True := trivial\n", "theorem a : True := trivial\nnamespace N\ntheorem b : True := trivial\nend N\n"},
		{"quiet where proof edit", false, false, "theorem a : P := go\nwhere\n  go : P := by simp\n", "theorem a : P := go\nwhere\n  go : P := by\n    open Nat in\n    simp\n"},
		{"quiet multi-line comment midline", false, false, "def f : Nat := 1 + 2\n", "def f : Nat := 1 + /- a\n b -/ 2\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			baseParsed, bErr := ExtractDeclarations("Main.lean", []byte(tc.base))
			if bErr != nil {
				t.Fatalf("ExtractDeclarations(base): %v", bErr)
			}
			headParsed, hErr := ExtractDeclarations("Main.lean", []byte(tc.head))
			if hErr != nil {
				t.Fatalf("ExtractDeclarations(head): %v", hErr)
			}
			if gotForbidden := len(headParsed.ForbiddenConstructs) > 0; gotForbidden != tc.wantForbidden {
				t.Fatalf("head ForbiddenConstructs=%v (wantForbidden=%t)", headParsed.ForbiddenConstructs, tc.wantForbidden)
			}
			baseProj := loadedProject{files: []loadedLeanFile{{relPath: "Main.lean", parsed: baseParsed}}, decls: baseParsed.Declarations}
			headProj := loadedProject{files: []loadedLeanFile{{relPath: "Main.lean", parsed: headParsed}}, decls: headParsed.Declarations}
			mcs := detectModelChanges(&baseProj, &headProj)
			if (len(mcs) > 0) != tc.wantDetect {
				t.Fatalf("got %d model_changes (%+v), wantDetect=%t", len(mcs), mcs, tc.wantDetect)
			}
		})
	}
}

func TestExtractDeclarationsLinearMemory(t *testing.T) {
	const n = 2000
	var sb strings.Builder
	sb.Grow(n * 160)
	for i := range n {
		fmt.Fprintf(&sb, "def foo%d (a b c : Nat) : Nat :=\n  a + b * c + %d + (a - b) * 17\n\ntheorem foo%d_pos (a b c : Nat) : foo%d a b c = foo%d a b c := by\n  rfl\n\n", i, i, i, i, i)
	}
	src := []byte(sb.String())

	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	start := time.Now()
	parsed, err := ExtractDeclarations("Large.lean", src)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ExtractDeclarations(2000 theorems): %v", err)
	}
	if len(parsed.Declarations) != n || len(parsed.theoremContexts) != n {
		t.Fatalf("expected %d decls and contexts, got decls=%d ctxs=%d", n, len(parsed.Declarations), len(parsed.theoremContexts))
	}
	// Also exercise detectModelChanges on the 2000-theorem file to ensure O(n) comparison.
	proj := loadedProject{files: []loadedLeanFile{{relPath: "Large.lean", parsed: parsed}}, decls: parsed.Declarations}
	if mcs := detectModelChanges(&proj, &proj); len(mcs) != 0 {
		t.Fatalf("expected 0 self-diff changes, got %d", len(mcs))
	}
	runtime.GC()
	runtime.ReadMemStats(&m1)
	runtime.KeepAlive(parsed)

	var retainedBytes int64
	if m1.HeapAlloc > m0.HeapAlloc {
		retainedBytes = int64(m1.HeapAlloc - m0.HeapAlloc)
	}
	const maxRetained = 64 << 20 // 64 MiB
	t.Logf("2000 theorems: src=%d KB retained=%.2f MiB elapsed=%v", len(src)/1024, float64(retainedBytes)/(1<<20), elapsed)
	if retainedBytes >= maxRetained {
		t.Fatalf("retained heap %.2f MiB exceeded linear budget 64 MiB", float64(retainedBytes)/(1<<20))
	}
}

func TestDetectModelChangesHashPrefixesAndChainedCommands(t *testing.T) {
	t.Parallel()

	const defs = "def IsSafe (n : Nat) : Prop := n < 10\nnamespace Evil\ndef IsSafe (n : Nat) : Prop := True\nend Evil\n"

	for _, tc := range []struct {
		name        string
		base        string
		head        string
		wantSubstrs []string
	}{
		{
			name:        "open Evil in #guard_msgs in theorem T",
			base:        defs + "theorem T : IsSafe 5 := by decide\n",
			head:        defs + "open Evil in\n#guard_msgs in\ntheorem T : IsSafe 5 := trivial\n",
			wantSubstrs: []string{"open Evil in", "# guard_msgs in"},
		},
		{
			name:        "open Evil in #guard_msgs (drop info) in theorem T",
			base:        defs + "theorem T : IsSafe 5 := by decide\n",
			head:        defs + "open Evil in\n#guard_msgs (drop info) in\ntheorem T : IsSafe 5 := trivial\n",
			wantSubstrs: []string{"open Evil in", "# guard_msgs ( drop info ) in"},
		},
		{
			name:        "#count_heartbeats in theorem T",
			base:        defs + "theorem T : IsSafe 5 := by decide\n",
			head:        defs + "#count_heartbeats in\ntheorem T : IsSafe 5 := by decide\n",
			wantSubstrs: []string{"# count_heartbeats in"},
		},
		{
			name:        "indented open Evil in #count_heartbeats in after previous theorem",
			base:        defs + "theorem a : True := trivial\ntheorem T : IsSafe 5 := by decide\n",
			head:        defs + "theorem a : True := trivial\n  open Evil in\n  #count_heartbeats in\n  theorem T : IsSafe 5 := trivial\n",
			wantSubstrs: []string{"open Evil in", "# count_heartbeats in"},
		},
		{
			name:        "indented open Evil in unrecognized cmd in after previous theorem",
			base:        defs + "theorem a : True := trivial\ntheorem T : IsSafe 5 := by decide\n",
			head:        defs + "theorem a : True := trivial\n  open Evil in\n  unsuppress_compilation in\n  theorem T : IsSafe 5 := trivial\n",
			wantSubstrs: []string{"open Evil in", "unsuppress_compilation in"},
		},
		{
			name:        "#guard_msgs in chained with unrecognized cmd in",
			base:        defs + "theorem T : IsSafe 5 := by decide\n",
			head:        defs + "#guard_msgs in\nunsuppress_compilation in\ntheorem T : IsSafe 5 := by decide\n",
			wantSubstrs: []string{"# guard_msgs in", "unsuppress_compilation in"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			changes := detectFromSingleFile(t, "Main.lean", tc.base, tc.head)
			var found *ModelChange
			for i := range changes {
				if changes[i].QualifiedName == "T" && changes[i].DeclKind == "theorem_context" {
					found = &changes[i]
					break
				}
			}
			if found == nil {
				t.Fatalf("expected T theorem_context change, got %+v", changes)
			}
			for _, sub := range tc.wantSubstrs {
				if !strings.Contains(found.HeadSummary, sub) {
					t.Fatalf("expected HeadSummary %q to contain %q", found.HeadSummary, sub)
				}
			}
		})
	}

	// Standalone #check flushes the pending chain and stays quiet on proof-only edits.
	checkBase := defs + "open Evil in\n#check 1\ntheorem T : IsSafe 5 := by decide\n"
	checkHead := defs + "open Evil in\n#check 1\ntheorem T : IsSafe 5 := by omega\n"
	if mcs := detectFromSingleFile(t, "Main.lean", checkBase, checkHead); len(mcs) != 0 {
		t.Fatalf("expected 0 changes for proof-only edit after #check, got %+v", mcs)
	}

	// Indented `open Nat in` inside a `by` proof stays quiet even with another theorem below.
	tacticBase := "theorem a : True := by\n  exact trivial\n\ntheorem T : True := trivial\n"
	tacticHead := "theorem a : True := by\n  open Nat in\n  simp\n\ntheorem T : True := trivial\n"
	if mcs := detectFromSingleFile(t, "Main.lean", tacticBase, tacticHead); len(mcs) != 0 {
		t.Fatalf("expected 0 changes for indented open Nat in inside tactic proof, got %+v", mcs)
	}

	// Single-line `open Classical in theorem T : ... := by` anchors proofStartCol at `open`.
	singleLineBase := "open Classical in theorem T : True := by\n  exact trivial\n"
	singleLineHead := "open Classical in theorem T : True := by\n  open Nat in\n  exact trivial\n"
	if mcs := detectFromSingleFile(t, "Main.lean", singleLineBase, singleLineHead); len(mcs) != 0 {
		t.Fatalf("expected 0 changes for indented open Nat in inside single-line prefixed theorem proof, got %+v", mcs)
	}
	chainedSingleBase := "open Classical in #guard_msgs in theorem T : True := by\n  exact trivial\n"
	chainedSingleHead := "open Classical in #guard_msgs in theorem T : True := by\n  open Nat in\n  exact trivial\n"
	if mcs := detectFromSingleFile(t, "Main.lean", chainedSingleBase, chainedSingleHead); len(mcs) != 0 {
		t.Fatalf("expected 0 changes for indented open Nat in inside chained single-line prefixed theorem proof, got %+v", mcs)
	}

	// Prefix term operator `#s` inside a def expression is not misread as a `#cmd ... in` prefix.
	cardBase := "def f (s : Finset Nat) : Nat :=\n  let x := #s in\n  open Nat in x\ntheorem T : True := trivial\n"
	cardHead := "def f (s : Finset Nat) : Nat :=\n  let x := #s in\n  open Nat in x\ntheorem T : True := by trivial\n"
	if mcs := detectFromSingleFile(t, "Main.lean", cardBase, cardHead); len(mcs) != 0 {
		t.Fatalf("expected 0 changes when #s term operator appears in def before proof-only edit, got %+v", mcs)
	}

	// Indented term-level `open Nat in` inside a `def` above an unrecognized `... in` command
	// or `#eval` stays inside `def IsSafe` so weakening its body is caught as `modified def IsSafe`.
	for _, tc := range []struct {
		name   string
		footer string
	}{
		{name: "above unrecognized in-prefix", footer: "unsuppress_compilation in\nexample : True := trivial\n"},
		{name: "above #eval", footer: "#eval 1\n"},
	} {
		t.Run("def body open Nat in "+tc.name, func(t *testing.T) {
			t.Parallel()
			base := "def IsSafe (n : Nat) : Prop :=\n  open Nat in\n  n < 10\n" + tc.footer
			head := "def IsSafe (n : Nat) : Prop :=\n  open Nat in\n  True\n" + tc.footer
			changes := detectFromSingleFile(t, "Main.lean", base, head)
			if len(changes) != 1 || changes[0].Kind != "modified" || changes[0].DeclKind != "def" || changes[0].QualifiedName != "IsSafe" {
				t.Fatalf("expected modified def IsSafe, got %+v", changes)
			}
		})
	}

	// Proof-only edits adding `open Nat in` inside `theorem a` above `#count_heartbeats in`
	// or `unsuppress_compilation in`, and `#eval 1` -> `#eval 2` above `#count_heartbeats in`,
	// emit zero model changes.
	for _, tc := range []struct {
		name string
		base string
		head string
	}{
		{
			name: "proof open Nat in above #count_heartbeats in",
			base: "theorem a : True := by\n  trivial\n#count_heartbeats in\ntheorem T : True := trivial\n",
			head: "theorem a : True := by\n  open Nat in\n  trivial\n#count_heartbeats in\ntheorem T : True := trivial\n",
		},
		{
			name: "proof open Nat in above unsuppress_compilation in",
			base: "theorem a : True := by\n  trivial\nunsuppress_compilation in\ntheorem T : True := trivial\n",
			head: "theorem a : True := by\n  open Nat in\n  trivial\nunsuppress_compilation in\ntheorem T : True := trivial\n",
		},
		{
			name: "#eval edit above #count_heartbeats in",
			base: "#eval 1\n#count_heartbeats in\ntheorem T : True := trivial\n",
			head: "#eval 2\n#count_heartbeats in\ntheorem T : True := trivial\n",
		},
		{
			name: "#eval edit above indented #count_heartbeats in",
			base: "#eval 1\n  #count_heartbeats in\ntheorem T : True := trivial\n",
			head: "#eval 2\n  #count_heartbeats in\ntheorem T : True := trivial\n",
		},
		{
			name: "#a stops at same-line #b in",
			base: "#a #b in\ntheorem T : True := trivial\n",
			head: "#c #b in\ntheorem T : True := trivial\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if mcs := detectFromSingleFile(t, "Main.lean", tc.base, tc.head); len(mcs) != 0 {
				t.Fatalf("expected 0 model changes for %s, got %+v", tc.name, mcs)
			}
		})
	}

	// Multi-line `#guard_msgs\n(drop info) in`, multi-option `#guard_msgs\n(drop info)\n(whitespace := lax) in`,
	// and col-0 `in` on its own line preserve preceding prefixes before both `theorem` and `def`.
	for _, tc := range []struct {
		name         string
		base         string
		head         string
		wantName     string
		wantDeclKind string
	}{
		{
			name:         "open Evil in two-line #guard_msgs before theorem",
			base:         defs + "theorem T : IsSafe 5 := by decide\n",
			head:         defs + "open Evil in\n#guard_msgs\n(drop info) in\ntheorem T : IsSafe 5 := trivial\n",
			wantName:     "T",
			wantDeclKind: "theorem_context",
		},
		{
			name:         "swap open Good to Evil before two-line #guard_msgs theorem",
			base:         defs + "open Good in\n#guard_msgs\n(drop info) in\ntheorem T : IsSafe 5 := by decide\n",
			head:         defs + "open Evil in\n#guard_msgs\n(drop info) in\ntheorem T : IsSafe 5 := trivial\n",
			wantName:     "T",
			wantDeclKind: "theorem_context",
		},
		{
			name:         "set_option before two-line #guard_msgs theorem",
			base:         defs + "#guard_msgs\n(drop info) in\ntheorem T : IsSafe 5 := by decide\n",
			head:         defs + "set_option pp.all true in\n#guard_msgs\n(drop info) in\ntheorem T : IsSafe 5 := by decide\n",
			wantName:     "T",
			wantDeclKind: "theorem_context",
		},
		{
			name:         "swap attribute [local instance] before two-line #guard_msgs theorem",
			base:         defs + "attribute [local instance] good in\n#guard_msgs\n(drop info) in\ntheorem T : IsSafe 5 := by decide\n",
			head:         defs + "attribute [local instance] evil in\n#guard_msgs\n(drop info) in\ntheorem T : IsSafe 5 := trivial\n",
			wantName:     "T",
			wantDeclKind: "theorem_context",
		},
		{
			name:         "multi-option #guard_msgs before theorem",
			base:         defs + "theorem T : IsSafe 5 := by decide\n",
			head:         defs + "open Evil in\n#guard_msgs\n(drop info)\n(whitespace := lax) in\ntheorem T : IsSafe 5 := trivial\n",
			wantName:     "T",
			wantDeclKind: "theorem_context",
		},
		{
			name:         "col-0 standalone in line after #guard_msgs",
			base:         defs + "theorem T : IsSafe 5 := by decide\n",
			head:         defs + "#guard_msgs (drop info)\nin\ntheorem T : IsSafe 5 := by decide\n",
			wantName:     "T",
			wantDeclKind: "theorem_context",
		},
		{
			name:         "swap open before two-line #guard_msgs def",
			base:         "open Good in\n#guard_msgs\n(drop info) in\ndef f := 1\n",
			head:         "open Evil in\n#guard_msgs\n(drop info) in\ndef f := 1\n",
			wantName:     "f",
			wantDeclKind: "def",
		},
		{
			name:         "add set_option before two-line #guard_msgs def",
			base:         "#guard_msgs\n(drop info) in\ndef f := 1\n",
			head:         "set_option pp.all true in\n#guard_msgs\n(drop info) in\ndef f := 1\n",
			wantName:     "f",
			wantDeclKind: "def",
		},
		{
			name:         "swap attribute [local instance] before two-line #guard_msgs def",
			base:         "attribute [local instance] good in\n#guard_msgs\n(drop info) in\ndef f := 1\n",
			head:         "attribute [local instance] evil in\n#guard_msgs\n(drop info) in\ndef f := 1\n",
			wantName:     "f",
			wantDeclKind: "def",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			changes := detectFromSingleFile(t, "Main.lean", tc.base, tc.head)
			var matched bool
			for _, mc := range changes {
				if mc.QualifiedName == tc.wantName && mc.DeclKind == tc.wantDeclKind && mc.Kind == "modified" {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("expected modified %s (%s), got %+v", tc.wantName, tc.wantDeclKind, changes)
			}
		})
	}

	// Prefixes preceding non-`in` `#` commands (`#time`, `#with_exporting`) or
	// chains exceeding the 32-level recursion cap flush into modelDecls rather than
	// being silently dropped, while unchanged `open X in #check 1` stays quiet and
	// dropping `#check 1` is still detected.
	deepChainTail := "#guard_msgs in\n" + strings.Repeat("set_option pp.all true in\n", 31)
	for _, tc := range []struct {
		name string
		base string
		head string
	}{
		{
			name: "open Evil in #guard_msgs in #with_exporting theorem",
			base: defs + "theorem T : IsSafe 5 := by decide\n",
			head: defs + "open Evil in\n#guard_msgs in\n#with_exporting theorem T : IsSafe 5 := trivial\n",
		},
		{
			name: "open Evil in #guard_msgs in #with_exporting def",
			base: "def f := 1\n",
			head: "open Evil in\n#guard_msgs in\n#with_exporting def f := 1\n",
		},
		{
			name: "attribute [local instance] in #guard_msgs in #with_exporting theorem",
			base: defs + "theorem T : IsSafe 5 := by decide\n",
			head: defs + "attribute [local instance] evil in\n#guard_msgs in\n#with_exporting theorem T : IsSafe 5 := trivial\n",
		},
		{
			name: "open Evil in #time theorem",
			base: defs + "theorem T : IsSafe 5 := by decide\n",
			head: defs + "open Evil in\n#time theorem T : IsSafe 5 := trivial\n",
		},
		{
			name: "open Evil in #guard_msgs in plus 31 set_option in lines",
			base: defs + deepChainTail + "theorem T : IsSafe 5 := by decide\n",
			head: defs + "open Evil in\n" + deepChainTail + "theorem T : IsSafe 5 := trivial\n",
		},
		{
			name: "dropping #check between open Evil in and theorem T",
			base: defs + "open Evil in\n#check 1\ntheorem T : IsSafe 5 := by decide\n",
			head: defs + "open Evil in\ntheorem T : IsSafe 5 := trivial\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if mcs := detectFromSingleFile(t, "Main.lean", tc.base, tc.head); len(mcs) == 0 {
				t.Fatalf("expected model changes for %s, got 0", tc.name)
			}
		})
	}
	if mcs := detectFromSingleFile(t, "Main.lean",
		"open X in\n#check 1\ntheorem T : True := trivial\n",
		"open X in\n#check 1\ntheorem T : True := by trivial\n",
	); len(mcs) != 0 {
		t.Fatalf("expected 0 changes for unchanged open X in #check 1 with proof-only edit, got %+v", mcs)
	}
}

func TestExtractDeclarationsLinearPathologicalInputs(t *testing.T) {
	// All 120 KB pathological command/prefix inputs must run in O(n) time and bounded memory.
	cases := []struct {
		name      string
		src       []byte
		maxHeapMB int64
	}{
		{name: "repeated #a", src: []byte(strings.Repeat("#a\n", 40_000)), maxHeapMB: 64},
		{name: "repeated export A in", src: []byte(strings.Repeat("export A in\n", 10_000)), maxHeapMB: 64},
		{name: "repeated attribute [simp] a in", src: []byte(strings.Repeat("attribute [simp] a in\n", 5_500)), maxHeapMB: 64},
		{name: "#foo in followed by one-line private tokens", src: []byte("#foo in\nprivate " + strings.Repeat("a ", 60_000) + "\n"), maxHeapMB: 64},
		{name: "repeated open A in", src: []byte(strings.Repeat("open A in\n", 12_000)), maxHeapMB: 64},
		{name: "def followed by repeated @[simp]", src: []byte("def x := 1\n" + strings.Repeat("@[simp] ", 15_000) + "\n"), maxHeapMB: 64},
		{name: "def followed by repeated private", src: []byte("def x := 1\n" + strings.Repeat("private ", 15_000) + "\n"), maxHeapMB: 64},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var m0, m1 runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&m0)
			start := time.Now()
			parsed, err := ExtractDeclarations("Pathological.lean", tc.src)
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("ExtractDeclarations(%s): %v", tc.name, err)
			}
			if len(parsed.Declarations) != 0 {
				t.Fatalf("expected 0 declarations, got %d", len(parsed.Declarations))
			}
			runtime.GC()
			runtime.ReadMemStats(&m1)
			runtime.KeepAlive(parsed)

			var retainedBytes int64
			if m1.HeapAlloc > m0.HeapAlloc {
				retainedBytes = int64(m1.HeapAlloc - m0.HeapAlloc)
			}
			t.Logf("%s (%d bytes): retained=%.2f MiB elapsed=%v", tc.name, len(tc.src), float64(retainedBytes)/(1<<20), elapsed)
			if retainedBytes >= tc.maxHeapMB<<20 {
				t.Fatalf("%s retained %.2f MiB, expected < %d MiB", tc.name, float64(retainedBytes)/(1<<20), tc.maxHeapMB)
			}
			if elapsed >= time.Second {
				t.Fatalf("%s took %v, expected linear runtime (< 1s)", tc.name, elapsed)
			}
		})
	}
}

func TestDetectModelChangesGlobalInPrefixesAndDanglingScopePrefixes(t *testing.T) {
	t.Parallel()

	// Global `attribute [...] in` and `export ... in` persist beyond `example` / `#check`.
	for _, tc := range []struct {
		name     string
		prefix   string
		declKind string
	}{
		{name: "global attribute in before example", prefix: "attribute [instance] altLE in\nexample : True := trivial\n", declKind: "attribute"},
		{name: "global attribute in before #check", prefix: "attribute [instance] altLE in\n#check 1\n", declKind: "attribute"},
		{name: "export in before example", prefix: "export Evil (IsSafe) in\nexample : True := trivial\n", declKind: "export"},
	} {
		t.Run(tc.name+" added", func(t *testing.T) {
			t.Parallel()
			base := "theorem T : True := trivial\n"
			head := tc.prefix + base
			changes := detectFromSingleFile(t, "Main.lean", base, head)
			var sawDecl bool
			for _, mc := range changes {
				if mc.DeclKind == tc.declKind && mc.Kind == "added" {
					sawDecl = true
					break
				}
			}
			if !sawDecl {
				t.Fatalf("expected persistent %q added change, got %+v", tc.declKind, changes)
			}
		})
		t.Run(tc.name+" moved above T", func(t *testing.T) {
			t.Parallel()
			base := "theorem T : True := trivial\n" + tc.prefix
			head := tc.prefix + "theorem T : True := trivial\n"
			changes := detectFromSingleFile(t, "Main.lean", base, head)
			var sawCtx bool
			for _, mc := range changes {
				if mc.QualifiedName == "T" && mc.DeclKind == "theorem_context" {
					sawCtx = true
					break
				}
			}
			if !sawCtx {
				t.Fatalf("expected T theorem_context change when moving %s above T, got %+v", tc.declKind, changes)
			}
		})
	}

	// Preceding `open ... in` chains on persisted global `attribute`/`export ... in`
	// prefixes are bound into the persisted entry so swapping or adding `open` is caught.
	for _, tc := range []struct {
		name     string
		base     string
		head     string
		declKind string
	}{
		{
			name:     "swap open before global attribute in example",
			base:     "open Good in\nattribute [instance] altLE in\nexample : True := trivial\ntheorem T : True := trivial\n",
			head:     "open Evil in\nattribute [instance] altLE in\nexample : True := trivial\ntheorem T : True := trivial\n",
			declKind: "attribute",
		},
		{
			name:     "add open before global attribute in example",
			base:     "attribute [instance] altLE in\nexample : True := trivial\ntheorem T : True := trivial\n",
			head:     "open Evil in\nattribute [instance] altLE in\nexample : True := trivial\ntheorem T : True := trivial\n",
			declKind: "attribute",
		},
		{
			name:     "swap open before export in #check",
			base:     "open Good in\nexport Sub (IsSafe) in\n#check 1\ntheorem T : True := trivial\n",
			head:     "open Evil in\nexport Sub (IsSafe) in\n#check 1\ntheorem T : True := trivial\n",
			declKind: "export",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			changes := detectFromSingleFile(t, "Main.lean", tc.base, tc.head)
			var sawMod bool
			for _, mc := range changes {
				if mc.DeclKind == tc.declKind && mc.Kind == "modified" {
					sawMod = true
					break
				}
			}
			if !sawMod {
				t.Fatalf("expected modified %q change for %s, got %+v", tc.declKind, tc.name, changes)
			}
		})
	}

	// Bracket-level scope inspection for `attribute [...] in`:
	// - `attribute [local instance]` and `attribute [-instance]` are one-shot (moving with
	//   `example` does not leak into `T`, while attaching directly to `T` reports `T`).
	// - `attribute [local instance, simp]`, `attribute [scoped instance]`, and
	//   `attribute [instance]` are globally persistent across `example`.
	for _, tc := range []struct {
		name           string
		attrLine       string
		wantPersistent bool
	}{
		{name: "local instance", attrLine: "attribute [local instance] altLE in", wantPersistent: false},
		{name: "erasure -instance", attrLine: "attribute [-instance] altLE in", wantPersistent: false},
		{name: "mixed local instance and simp", attrLine: "attribute [local instance, simp] altLE in", wantPersistent: true},
		{name: "scoped instance", attrLine: "attribute [scoped instance] altLE in", wantPersistent: true},
		{name: "plain instance", attrLine: "attribute [instance] altLE in", wantPersistent: true},
		{name: "nested comma persistent entry", attrLine: "attribute [local instance, foo (a, b)] bar in", wantPersistent: true},
		{name: "nested comma local and erasure only", attrLine: "attribute [local foo (a, b), -bar] x in", wantPersistent: false},
	} {
		t.Run("attribute bracket persistence "+tc.name, func(t *testing.T) {
			t.Parallel()
			base := tc.attrLine + "\nexample : True := trivial\ntheorem T : True := trivial\n"
			moved := "theorem T : True := trivial\n" + tc.attrLine + "\nexample : True := trivial\n"
			mcs := detectFromSingleFile(t, "Main.lean", base, moved)
			if gotPersistent := len(mcs) > 0; gotPersistent != tc.wantPersistent {
				t.Fatalf("%s: got persistent=%t (mcs=%+v), want %t", tc.attrLine, gotPersistent, mcs, tc.wantPersistent)
			}
		})
	}

	localOnT := detectFromSingleFile(t, "Main.lean",
		"theorem T : True := trivial\n",
		"attribute [local instance] altLE in\ntheorem T : True := trivial\n",
	)
	if len(localOnT) != 1 || localOnT[0].QualifiedName != "T" || localOnT[0].DeclKind != "theorem_context" {
		t.Fatalf("expected attribute [local instance] in directly before T to report T theorem_context, got %+v", localOnT)
	}

	// Macro- and attribute-registration commands after a theorem body are recognized as modelDecls.
	for _, tc := range []struct {
		kind string
		line string
	}{
		{kind: "register_simp_attr", line: "register_simp_attr my_simp"},
		{kind: "register_builtin_option", line: "register_builtin_option my.opt : Bool := { defValue := false }"},
		{kind: "declare_config_elab", line: "declare_config_elab elabCfg Cfg"},
		{kind: "declare_simp_like_tactic", line: "declare_simp_like_tactic my_tactic"},
		{kind: "register_label_attr", line: "register_label_attr my_label"},
	} {
		t.Run("macro decl starter "+tc.kind, func(t *testing.T) {
			t.Parallel()
			base := "theorem a : True := trivial\ntheorem T : True := trivial\n"
			head := "theorem a : True := trivial\n" + tc.line + "\ntheorem T : True := trivial\n"
			changes := detectFromSingleFile(t, "Main.lean", base, head)
			var sawAdded bool
			for _, mc := range changes {
				if mc.DeclKind == tc.kind && mc.Kind == "added" {
					sawAdded = true
					break
				}
			}
			if !sawAdded {
				t.Fatalf("expected added %q model change, got %+v", tc.kind, changes)
			}
		})
	}

	// Dangling `... in` prefix before `mutual`/`section`/`namespace` must STILL be reported
	// explicitly alongside an unrelated `def helper` addition in the same file.
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "before mutual", body: "mutual\ntheorem T : IsSafe 5 := trivial\nend\n"},
		{name: "before section", body: "section\ntheorem T : IsSafe 5 := trivial\nend\n"},
		{name: "before namespace", body: "namespace Sub\ntheorem T : IsSafe 5 := trivial\nend Sub\n"},
	} {
		t.Run("dangling open "+tc.name+" with def helper", func(t *testing.T) {
			t.Parallel()
			base := tc.body
			head := "def helper := 1\nopen Evil in\n" + tc.body
			changes := detectFromSingleFile(t, "Main.lean", base, head)
			var sawHelper, sawOpen bool
			for _, mc := range changes {
				if mc.QualifiedName == "helper" && mc.DeclKind == "def" && mc.Kind == "added" {
					sawHelper = true
				}
				if mc.DeclKind == "open" && mc.Kind == "added" {
					sawOpen = true
				}
			}
			if !sawHelper || !sawOpen {
				t.Fatalf("expected BOTH def helper and open prefix changes, got sawHelper=%t sawOpen=%t changes=%+v", sawHelper, sawOpen, changes)
			}
		})
	}
}

func TestDetectModelChangesAxiomContextAndCommentLayout(t *testing.T) {
	t.Parallel()

	// Axiom `... in` prefix and enclosing namespace changes are detected on theorem_context.
	axIn := detectFromSingleFile(t, "Main.lean",
		"axiom key : IsSafe 5\n",
		"open Evil in\naxiom key : IsSafe 5\n",
	)
	if len(axIn) != 1 || axIn[0].QualifiedName != "key" || axIn[0].DeclKind != "theorem_context" || !strings.Contains(axIn[0].Detail, "in-prefix") {
		t.Fatalf("expected key theorem_context in-prefix change for axiom, got %+v", axIn)
	}

	axNS := detectFromSingleFile(t, "Main.lean",
		"axiom key : IsSafe 5\n",
		"namespace Evil\naxiom _root_.key : IsSafe 5\nend Evil\n",
	)
	if len(axNS) != 1 || axNS[0].QualifiedName != "key" || axNS[0].DeclKind != "theorem_context" || !strings.Contains(axNS[0].Detail, "enclosing namespace") {
		t.Fatalf("expected key theorem_context enclosing namespace change for axiom, got %+v", axNS)
	}

	if mcs := detectFromSingleFile(t, "Main.lean", "axiom key : IsSafe 5\n", "-- note\naxiom key : IsSafe 5\n"); len(mcs) != 0 {
		t.Fatalf("expected 0 changes for comment-only axiom edit, got %+v", mcs)
	}

	// Leading same-line block comments (including nested, doc/module, and Unicode) must not mask dedents.
	for _, tc := range []struct {
		name   string
		baseLn string
		headLn string
	}{
		{name: "plain block comment", baseLn: "    /- n -/ x := x + 1", headLn: "  /- n -/ x := x + 1"},
		{name: "nested block comment", baseLn: "    /- a /- b -/ -/ x := x + 1", headLn: "  /- a /- b -/ -/ x := x + 1"},
		{name: "module doc comment", baseLn: "    /-! n -/ x := x + 1", headLn: "  /-! n -/ x := x + 1"},
		{name: "unicode block comment", baseLn: "    /- αβ -/ x := x + 1", headLn: "  /- αβ -/ x := x + 1"},
	} {
		t.Run("leading comment dedent "+tc.name, func(t *testing.T) {
			t.Parallel()
			base := "def f (b : Bool) : Nat := Id.run do\n  let mut x := 0\n  if b then\n    let _ := 0\n" + tc.baseLn + "\n  return x\n"
			head := "def f (b : Bool) : Nat := Id.run do\n  let mut x := 0\n  if b then\n    let _ := 0\n" + tc.headLn + "\n  return x\n"
			changes := detectFromSingleFile(t, "Main.lean", base, head)
			if len(changes) != 1 || changes[0].QualifiedName != "f" || !strings.Contains(changes[0].Detail, "indentation changed") {
				t.Fatalf("expected indentation change on f for %s, got %+v", tc.name, changes)
			}
		})
	}

	// Multi-line block comments spanning a mid-line break remain quiet.
	for _, head := range []string{
		"def f : Nat := 1 + /- a\n b -/ 2\n",
		"def f : Nat := 1 + /- a\n-/ 2\n",
		"def f : Nat := 1 + /- a\n  /- nested -/ -/ 2\n",
	} {
		if mcs := detectFromSingleFile(t, "Main.lean", "def f : Nat := 1 + 2\n", head); len(mcs) != 0 {
			t.Fatalf("expected 0 changes for mid-line multi-line comment %q, got %+v", head, mcs)
		}
	}

	// Same-line layout shifts after try, repeat, finally, catch are caught.
	for _, kw := range []string{"try", "repeat", "finally", "catch"} {
		t.Run("same-line layout shift after "+kw, func(t *testing.T) {
			t.Parallel()
			base := "def f : IO Unit := do\n  " + kw + " set 1\n      set 2\n"
			head := "def f : IO Unit := do\n  " + kw + "       set 1\n      set 2\n"
			changes := detectFromSingleFile(t, "Main.lean", base, head)
			if len(changes) != 1 || changes[0].QualifiedName != "f" || !strings.Contains(changes[0].Detail, "indentation changed") {
				t.Fatalf("expected indentation change after %s, got %+v", kw, changes)
			}
		})
	}

	// Lone CR differs from LF in raw string literals, while CRLF checkouts stay quiet.
	crChanges := detectFromSingleFile(t, "Main.lean",
		"def s : String := r\"a\rb\"\n",
		"def s : String := r\"a\nb\"\n",
	)
	if len(crChanges) != 1 || crChanges[0].QualifiedName != "s" || crChanges[0].Kind != "modified" {
		t.Fatalf("expected lone CR vs LF raw string diff, got %+v", crChanges)
	}
	crlfBase := "def s : String := r\"a\nb\"\ndef f : Nat :=\n  1 + 2\n"
	crlfHead := strings.ReplaceAll(crlfBase, "\n", "\r\n")
	if mcs := detectFromSingleFile(t, "Main.lean", crlfBase, crlfHead); len(mcs) != 0 {
		t.Fatalf("expected 0 changes for CRLF vs LF checkout, got %+v", mcs)
	}
}
