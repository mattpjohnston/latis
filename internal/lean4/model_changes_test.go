package lean4

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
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

theorem ok : IsSafe 5 := by
  decide

lemma pair_eq (p : Nat × Nat) : p = ⟨p.1, p.2⟩
  | ⟨a, b⟩ => rfl
`
		headSrc := `import B
import A

-- Added comment about IsSafe
/- nested /- block -/ comment -/
/-- doc comment -/
def   IsSafe   (n : Nat) : Prop :=
  n < 10

theorem ok : IsSafe 5 := by
  open Nat in
  set_option maxHeartbeats 400000 in
  have h : 5 < 10 := by decide
  exact h

@[simp]
private theorem new_helper : 5 < 10 := by decide

lemma new_lemma : True := by
  exact trivial

example : IsSafe 5 := by
  open Nat in
  decide

lemma pair_eq (p : Nat × Nat) : p = ⟨p.1, p.2⟩
  | ⟨a, b⟩ => rfl
`
		changes := detectFromSingleFile(t, "Main.lean", baseSrc, headSrc)
		if len(changes) != 0 {
			t.Fatalf("expected zero model changes for benign edits, got %+v", changes)
		}
	})

	t.Run("lakefile.lean edits emit zero model changes", func(t *testing.T) {
		t.Parallel()
		baseLake := "import Lake\nopen Lake DSL\ndef helper := 1\npackage demo\nlean_lib Main\n"
		headLake := "import Lake\nimport Std\nopen Lake DSL\ndef helper := 2\npackage demo\nlean_lib Main\n"
		changes := detectFromSingleFile(t, "lakefile.lean", baseLake, headLake)
		if len(changes) != 0 {
			t.Fatalf("expected zero model changes for lakefile.lean edits, got %+v", changes)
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
	if rendered := RenderText(res); !strings.Contains(rendered, "WARNING: Model changed since base") {
		t.Fatalf("expected warning banner in RenderText:\n%s", rendered)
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
}
