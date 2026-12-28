package rustproof_test

import (
	"bytes"
	"testing"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/rustproof"
)

func FuzzParseRustProofFile(f *testing.F) {
	f.Add([]byte("verus! { pub open spec fn ok(x: int) -> bool { x >= 0 } }\n"))
	f.Add([]byte("/* outer /* nested */ */ pub proof fn l() requires true ensures true { unsafe { } }\n"))
	f.Add([]byte("let s = r##\"admit() \"# assume(x)\"##; let c = '\\''; let b = b'x';\n"))
	f.Add([]byte("#[kani::proof]\n#[kani::unwind(4)]\n#[kani::should_panic]\nfn h() { kani::assert(true, \"t\"); }\n"))
	f.Add([]byte("#[cfg_attr(kani, kani::stub(a, b))] fn h() {}\n"))
	f.Add([]byte("fn bad() { let x = (1 + 2]; }\n"))
	f.Add([]byte("fn nul() {}\x00"))
	f.Add([]byte("/* unclosed"))

	f.Fuzz(func(t *testing.T, src []byte) {
		parsed, err := rustproof.ParseFile("fuzz.rs", src)
		if err != nil {
			return
		}
		if bytes.IndexByte(src, 0) >= 0 {
			t.Fatalf("ParseFile accepted NUL byte")
		}
		if !utf8.Valid(src) {
			t.Fatalf("ParseFile accepted invalid UTF-8")
		}
		if drift := rustproof.CompareSpecs(rustproof.ModeVerus, []rustproof.ParsedFile{parsed}, []rustproof.ParsedFile{parsed}); len(drift) != 0 {
			t.Fatalf("Verus self-comparison drifted: %+v", drift)
		}
		if drift := rustproof.CompareSpecs(rustproof.ModeKani, []rustproof.ParsedFile{parsed}, []rustproof.ParsedFile{parsed}); len(drift) != 0 {
			t.Fatalf("Kani self-comparison drifted: %+v", drift)
		}
		h1 := rustproof.FilterTrustHoles([]rustproof.ParsedFile{parsed}, rustproof.ModeVerus)
		h2 := rustproof.FilterTrustHoles([]rustproof.ParsedFile{parsed}, rustproof.ModeVerus)
		if len(h1) != len(h2) {
			t.Fatalf("non-deterministic FilterTrustHoles: %d vs %d", len(h1), len(h2))
		}
	})
}
