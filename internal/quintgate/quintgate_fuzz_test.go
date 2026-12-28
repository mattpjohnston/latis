package quintgate_test

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/quintgate"
)

func FuzzParseQuintSpec(f *testing.F) {
	f.Add([]byte("module M { var x: int val safetyInv = x >= 0 action step = x' = x + 1 }\n"))
	f.Add([]byte("// comment\n/* block { */\nmodule A { pure def f(a: int): bool = a > 0 temporal t = always(f(1)) assume _ = true }\n"))
	f.Add([]byte("module Outer { module Inner = Base(N = 3) val s = \"escaped \\\" quote \\\\\" }\n"))
	f.Add([]byte("module M { val safetyInv = ((true)) }\n"))
	f.Add([]byte("module M { val bad = (1 + 2] }\n"))
	f.Add([]byte("module M { val bad = 1\x00 }\n"))
	f.Add([]byte("/* unclosed comment"))

	f.Fuzz(func(t *testing.T, src []byte) {
		parsed, err := quintgate.ParseSpec("Fuzz.qnt", src)
		if err != nil {
			return
		}
		if bytes.IndexByte(src, 0) >= 0 {
			t.Fatalf("ParseSpec accepted NUL byte")
		}
		if !utf8.Valid(src) {
			t.Fatalf("ParseSpec accepted invalid UTF-8")
		}
		for _, d := range parsed.Declarations {
			if strings.TrimSpace(d.FullName) == "" {
				t.Fatalf("empty FullName in parsed declaration: %+v", d)
			}
			if strings.TrimSpace(d.BodyNormalized) == "" {
				t.Fatalf("empty BodyNormalized in parsed declaration: %+v", d)
			}
		}
		// Identical base and head declarations must produce zero drift violations.
		if drift := quintgate.CompareSpecDeclarations(parsed.Declarations, parsed.Declarations, nil); len(drift) != 0 {
			t.Fatalf("self-comparison produced drift violations: %+v", drift)
		}
		// CompareSpecDeclarations and CheckVacuity must be deterministic.
		d1 := quintgate.CompareSpecDeclarations(parsed.Declarations, nil, nil)
		d2 := quintgate.CompareSpecDeclarations(parsed.Declarations, nil, nil)
		if len(d1) != len(d2) {
			t.Fatalf("non-deterministic CompareSpecDeclarations lengths: %d vs %d", len(d1), len(d2))
		}
		v1 := quintgate.CheckVacuity(parsed.Declarations, nil)
		v2 := quintgate.CheckVacuity(parsed.Declarations, nil)
		if len(v1) != len(v2) {
			t.Fatalf("non-deterministic CheckVacuity lengths: %d vs %d", len(v1), len(v2))
		}
	})
}
