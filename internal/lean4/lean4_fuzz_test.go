package lean4_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/lean4"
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

	f.Fuzz(func(t *testing.T, leanSrc []byte, axiomOutput string) {
		parsed, err := lean4.ExtractDeclarations("Fuzz.lean", leanSrc)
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
				if err := lean4.ValidateModuleName(imp); err != nil {
					t.Fatalf("ExtractDeclarations returned unsafe import %q: %v", imp, err)
				}
			}
			// Identical base and head declarations must produce zero drift violations.
			if drift := lean4.CompareSignatures(parsed.Declarations, parsed.Declarations); len(drift) != 0 {
				t.Fatalf("self-comparison produced drift violations: %+v", drift)
			}
			// CompareSignatures must be deterministic.
			d1 := lean4.CompareSignatures(parsed.Declarations, nil)
			d2 := lean4.CompareSignatures(parsed.Declarations, nil)
			if len(d1) != len(d2) {
				t.Fatalf("non-deterministic CompareSignatures lengths: %d vs %d", len(d1), len(d2))
			}
		}

		axioms, axErr := lean4.ParsePrintAxiomsOutput(axiomOutput)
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
