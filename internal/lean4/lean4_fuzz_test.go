package lean4

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzParseLeanSignaturesAndAxioms(f *testing.F) {
	f.Add([]byte("namespace A.B\ntheorem foo' (x' : Nat := 0) : x' = x' := rfl\nend A.B\n"), "'A.B.foo'' depends on axioms: [propext]")
	f.Add([]byte("/- /- nested sorry -/ -/\ntheorem ok : True := trivial\n"), "'ok' does not depend on any axioms")
	f.Add([]byte("axiom a : Prop\ntheorem t : a := by sorry\n"), "'t' depends on axioms: [Classical.choice,\n  Quot.sound, propext]")
	f.Add([]byte("def s := r#\"hello \" sorry\"#\nlemma l : True := trivial\n"), "<stdin>:1:0: info: 'l' depends on axioms: [propext]")
	f.Add([]byte("def s := s!\"x {sorry} y\"\n"), "error: unknown constant 'x'")
	f.Add([]byte("theorem bad : True := trivial\x00"), "'bad' depends on axioms: [propext")
	f.Add([]byte("theorem t : True := trivial\n"), "' does not depend on any axioms")
	f.Add([]byte("axiom A\f\v: Prop\n"), "'A' does not depend on any axioms")
	f.Add([]byte("import Std\nopen scoped Classical\nvariable (n : Nat)\nuniverse u\nstructure S where\n  private x : Nat\nderiving Repr\ninstance : Inhabited S := ⟨{ x := 0 }⟩\n"), "'ok' does not depend on any axioms")
	f.Add([]byte("public import A\ninclude hn\nopen Evil in\nomit [Foo] in\nattribute [instance] triv\nirreducible_def f (b : Bool) : Nat := Id.run do\n  let mut x := 0\n  if b then\n    x := x + 1\n  return x\n"), "'ok' does not depend on any axioms")

	f.Fuzz(func(t *testing.T, leanSrc []byte, axiomOutput string) {
		parsed, err := ExtractDeclarations("Fuzz.lean", leanSrc)
		if err == nil {
			if bytes.IndexByte(leanSrc, 0) >= 0 {
				t.Fatalf("ExtractDeclarations accepted NUL byte")
			}
			if !utf8.Valid(leanSrc) {
				t.Fatalf("ExtractDeclarations accepted invalid UTF-8")
			}
			for _, d := range parsed.Declarations {
				if strings.TrimSpace(d.FullName) == "" {
					t.Fatalf("empty FullName in parsed declaration: %+v", d)
				}
				if strings.TrimSpace(d.SignatureNormalized) == "" {
					t.Fatalf("empty SignatureNormalized in parsed declaration: %+v", d)
				}
				if strings.ContainsAny(d.SignatureNormalized, "\n\r\t") {
					t.Fatalf("non-normalized whitespace in SignatureNormalized: %q", d.SignatureNormalized)
				}
			}
			if !slices.IsSorted(parsed.Imports) {
				t.Fatalf("parsed.Imports is not sorted: %v", parsed.Imports)
			}
			for _, imp := range parsed.Imports {
				if err := ValidateModuleName(imp); err != nil {
					t.Fatalf("ExtractDeclarations returned unsafe import %q: %v", imp, err)
				}
			}
			// Identical base and head declarations must produce zero drift violations.
			if drift := CompareSignatures(parsed.Declarations, parsed.Declarations); len(drift) != 0 {
				t.Fatalf("self-comparison produced drift violations: %+v", drift)
			}
			// CompareSignatures must be deterministic.
			d1 := CompareSignatures(parsed.Declarations, nil)
			d2 := CompareSignatures(parsed.Declarations, nil)
			if len(d1) != len(d2) {
				t.Fatalf("non-deterministic CompareSignatures lengths: %d vs %d", len(d1), len(d2))
			}

			// Model-change detection must emit zero changes on self-comparison and be deterministic.
			proj := loadedProject{files: []loadedLeanFile{{relPath: "Fuzz.lean", parsed: parsed}}}
			emptyProj := loadedProject{}
			if selfMC := detectModelChanges(&proj, &proj); len(selfMC) != 0 {
				t.Fatalf("self-comparison produced model changes: %+v", selfMC)
			}
			mc1 := detectModelChanges(&emptyProj, &proj)
			mc2 := detectModelChanges(&emptyProj, &proj)
			if !slices.Equal(mc1, mc2) {
				t.Fatalf("non-deterministic detectModelChanges:\n%#v\nvs\n%#v", mc1, mc2)
			}
			for _, mc := range mc1 {
				if mc.Kind != "added" || mc.QualifiedName == "" || !strings.HasPrefix(mc.HeadDigest, "sha256:") {
					t.Fatalf("invalid added ModelChange invariants: %+v", mc)
				}
				if len(mc.HeadSummary) > maxModelSummaryBytes || !utf8.ValidString(mc.HeadSummary) {
					t.Fatalf("invalid HeadSummary (%d bytes, validUTF8=%t): %q", len(mc.HeadSummary), utf8.ValidString(mc.HeadSummary), mc.HeadSummary)
				}
			}
			if rendered := RenderText(Result{ModelChanges: mc1}); !utf8.ValidString(rendered) {
				t.Fatalf("RenderText produced invalid UTF-8")
			}
		}

		axioms, axErr := ParsePrintAxiomsOutput(axiomOutput)
		if axErr == nil {
			if strings.ContainsRune(axiomOutput, 0) {
				t.Fatalf("ParsePrintAxiomsOutput accepted NUL byte")
			}
			for thm, list := range axioms {
				if strings.TrimSpace(thm) == "" {
					t.Fatalf("empty theorem key in parsed axioms")
				}
				if !slices.IsSorted(list) {
					t.Fatalf("axiom list for %q is not sorted: %v", thm, list)
				}
				for i := 1; i < len(list); i++ {
					if list[i] == list[i-1] {
						t.Fatalf("duplicate axiom %q in list for %q: %v", list[i], thm, list)
					}
				}
			}
		}
	})
}
