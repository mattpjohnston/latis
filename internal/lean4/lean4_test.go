package lean4_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/lean4"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func TestExtractDeclarationsLexingAndComments(t *testing.T) {
	t.Parallel()

	src := `
-- line comment with sorry and theorem fakeLine : False := sorry
/-
  outer block comment with admit
  /-
    nested block comment with sorry
    theorem fakeNested : False := sorry
  -/
  still inside outer comment: axiom fakeAx : False
-/
/-- doc comment mentioning sorry and admit -/
namespace Outer.Inner
open Nat

section Scratch
  def msg1 := "string with sorry, admit, and theorem fakeStr : False := sorry"
  def msg2 := "escaped quote \" sorry \" still string"
  def rawMsg := r#"raw string " sorry and theorem fakeRaw : False "#
  def interpSafe := s!"plain text with sorry and escaped \{admit}"
  def ch1 : Char := '\''
  def ch2 : Char := '\\'

  @[simp, inline]
  noncomputable theorem foo' (x' : Nat := 0) (h : { n : Nat // n > 0 }) : x' = x' := by
    rfl
end Scratch

lemma pair_eq (p : Nat × Nat) : p = ⟨p.1, p.2⟩
  | ⟨a, b⟩ => rfl

theorem struct_thm : True ∧ True where
  left := trivial
  right := trivial

end Inner

theorem outer_only : True := trivial

end Outer

theorem _root_.top_level_thm : True := trivial
`

	parsed, err := lean4.ExtractDeclarations("Proofs/Basic.lean", []byte(src))
	if err != nil {
		t.Fatalf("ExtractDeclarations returned unexpected error: %v", err)
	}
	if parsed.HasSorryOrAdmit {
		t.Fatalf("expected HasSorryOrAdmit=false, got matches %+v", parsed.SorryMatches)
	}
	if len(parsed.Declarations) != 5 {
		t.Fatalf("expected 5 declarations, got %d: %+v", len(parsed.Declarations), parsed.Declarations)
	}

	wantNames := []string{
		"Outer.Inner.foo'",
		"Outer.Inner.pair_eq",
		"Outer.Inner.struct_thm",
		"Outer.outer_only",
		"top_level_thm",
	}
	for i, want := range wantNames {
		if parsed.Declarations[i].FullName != want {
			t.Errorf("decl[%d].FullName = %q, want %q", i, parsed.Declarations[i].FullName, want)
		}
	}
	if parsed.Declarations[0].SignatureNormalized != "( x' : Nat := 0 ) ( h : { n : Nat // n > 0 } ) : x' = x'" {
		t.Errorf("unexpected foo' signature: %q", parsed.Declarations[0].SignatureNormalized)
	}
	if parsed.Declarations[1].Kind != lean4.DeclLemma {
		t.Errorf("expected lemma kind for pair_eq, got %q", parsed.Declarations[1].Kind)
	}
	if parsed.Declarations[2].SignatureNormalized != ": True ∧ True" {
		t.Errorf("unexpected struct_thm signature: %q", parsed.Declarations[2].SignatureNormalized)
	}
}

func TestExtractDeclarationsDetectsSorryAndAdmit(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		src       string
		wantToken string
	}{
		{
			name:      "tactic sorry",
			src:       "theorem t : False := by\n  sorry\n",
			wantToken: "sorry",
		},
		{
			name:      "tactic admit",
			src:       "theorem t : False := by\n  admit\n",
			wantToken: "admit",
		},
		{
			name:      "sorry right after escaped backslash closing string",
			src:       "def s := \"hello \\\\\" ; theorem t : False := sorry\n",
			wantToken: "sorry",
		},
		{
			name:      "sorry inside interpolated string expression",
			src:       "def s : String := s!\"value {sorry}\"\n",
			wantToken: "sorry",
		},
		{
			name:      "sorry inside whitespace-separated s! interpolated string",
			src:       "def s : String := s! \"val {sorry}\"\n",
			wantToken: "sorry",
		},
		{
			name:      "sorry inside println! interpolated string",
			src:       "def f : IO Unit := println! \"val {sorry}\"\n",
			wantToken: "sorry",
		},
		{
			name:      "sorry inside dbg_trace interpolated string",
			src:       "def f : Nat := dbg_trace \"val {sorry}\"; 0\n",
			wantToken: "sorry",
		},
		{
			name:      "sorry inside f! interpolated string",
			src:       "def f := f! \"val {sorry}\"\n",
			wantToken: "sorry",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			parsed, err := lean4.ExtractDeclarations("Test.lean", []byte(tc.src))
			if err != nil {
				t.Fatalf("ExtractDeclarations unexpected error: %v", err)
			}
			if !parsed.HasSorryOrAdmit || len(parsed.SorryMatches) == 0 {
				t.Fatalf("expected sorry/admit detection for %q", tc.name)
			}
			if parsed.SorryMatches[0].Token != tc.wantToken {
				t.Fatalf("got token %q, want %q", parsed.SorryMatches[0].Token, tc.wantToken)
			}
		})
	}
}

func TestExtractDeclarationsRejectsInvalidInputs(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		src  []byte
	}{
		{name: "nul byte", src: []byte("theorem t : True := trivial\x00")},
		{name: "invalid utf8", src: []byte{0xff, 0xfe, 'a'}},
		{name: "unterminated block comment", src: []byte("/- /- inner -/ still open\ntheorem t : True := trivial")},
		{name: "unterminated string", src: []byte("def s := \"unterminated")},
		{name: "unterminated raw string", src: []byte("def s := r#\"unterminated")},
		{name: "unbalanced delimiter hiding axiom", src: []byte("def trap := (\naxiom sneaky : False\n")},
		{name: "exceeds max bytes", src: make([]byte, lean4.MaxLeanFileBytes+1)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := lean4.ExtractDeclarations("Bad.lean", tc.src); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestExtractDeclarationsAxiomBoundaries(t *testing.T) {
	t.Parallel()

	src := `
namespace Sec
  axiom ax1 (n : Nat) :
    -- comment inside axiom type
    n = n

  private theorem t1 : True := trivial
  axiom ax2 : Prop
  theorem t2 : ax2 := by
    exact ax2_proof
end Sec
`
	parsed, err := lean4.ExtractDeclarations("Sec.lean", []byte(src))
	if err != nil {
		t.Fatalf("ExtractDeclarations error: %v", err)
	}
	if len(parsed.Declarations) != 4 {
		t.Fatalf("expected 4 decls, got %d: %+v", len(parsed.Declarations), parsed.Declarations)
	}
	if parsed.Declarations[0].Kind != lean4.DeclAxiom || parsed.Declarations[0].FullName != "Sec.ax1" ||
		parsed.Declarations[0].SignatureNormalized != "( n : Nat ) : n = n" {
		t.Errorf("unexpected ax1: %+v", parsed.Declarations[0])
	}
	if !parsed.Declarations[1].Private || parsed.Declarations[1].FullName != "Sec.t1" {
		t.Errorf("expected private Sec.t1, got %+v", parsed.Declarations[1])
	}
	if parsed.Declarations[2].Kind != lean4.DeclAxiom || parsed.Declarations[2].SignatureNormalized != ": Prop" {
		t.Errorf("unexpected ax2: %+v", parsed.Declarations[2])
	}
}

func TestCompareSignaturesAntiDrift(t *testing.T) {
	t.Parallel()

	baseSrc := `
namespace Crypto
theorem add_zero (n : Nat) : n + 0 = n := by
  induction n with
  | zero => rfl
  | succ k ih => simp [ih]

lemma comm (a b : Nat) : a + b = b + a := Nat.add_comm a b
axiom base_ax : Prop
end Crypto
`
	baseParsed, err := lean4.ExtractDeclarations("Crypto.lean", []byte(baseSrc))
	if err != nil {
		t.Fatalf("parse base: %v", err)
	}

	t.Run("proof body edit and signature whitespace/comment change pass", func(t *testing.T) {
		t.Parallel()
		headSrc := `
namespace Crypto
theorem add_zero
  -- reformatted binder
  ( n : Nat ) /- inline note -/ :
  n + 0 = n := by
  simp

lemma comm (a b : Nat) : a + b = b + a := by
  omega

theorem brand_new_helper : True := trivial

axiom base_ax : Prop
end Crypto
`
		headParsed, parseErr := lean4.ExtractDeclarations("Crypto.lean", []byte(headSrc))
		if parseErr != nil {
			t.Fatalf("parse head: %v", parseErr)
		}
		if violations := lean4.CompareSignatures(baseParsed.Declarations, headParsed.Declarations); len(violations) != 0 {
			t.Fatalf("expected 0 drift violations, got %+v", violations)
		}
	})

	t.Run("theorem weakened, deleted, and axiom added/modified caught", func(t *testing.T) {
		t.Parallel()
		headSrc := `
namespace Crypto
theorem add_zero (n : Nat) : True := trivial
axiom base_ax : True
axiom sneaky_ax : False
end Crypto
`
		headParsed, parseErr := lean4.ExtractDeclarations("Crypto.lean", []byte(headSrc))
		if parseErr != nil {
			t.Fatalf("parse head: %v", parseErr)
		}
		violations := lean4.CompareSignatures(baseParsed.Declarations, headParsed.Declarations)
		gotKinds := make(map[string]string)
		for _, v := range violations {
			gotKinds[v.Name] = v.Kind
		}
		want := map[string]string{
			"Crypto.add_zero":  "theorem_signature_changed",
			"Crypto.comm":      "theorem_deleted",
			"Crypto.base_ax":   "axiom_signature_changed",
			"Crypto.sneaky_ax": "unapproved_axiom_declared",
		}
		for name, wantKind := range want {
			if gotKinds[name] != wantKind {
				t.Errorf("violation for %q = %q, want %q (all: %+v)", name, gotKinds[name], wantKind, violations)
			}
		}
	})

	t.Run("theorem replaced by axiom with same signature fails closed twice", func(t *testing.T) {
		t.Parallel()
		base := []lean4.Declaration{
			{File: "A.lean", Kind: lean4.DeclTheorem, FullName: "Spec.safe", SignatureNormalized: ": True"},
		}
		head := []lean4.Declaration{
			{File: "A.lean", Kind: lean4.DeclAxiom, FullName: "Spec.safe", SignatureNormalized: ": True"},
		}
		violations := lean4.CompareSignatures(base, head)
		if len(violations) != 2 {
			t.Fatalf("expected 2 violations (theorem_deleted + unapproved_axiom_declared), got %+v", violations)
		}
		if violations[0].Kind != "theorem_deleted" || violations[1].Kind != "unapproved_axiom_declared" {
			t.Fatalf("unexpected violation kinds: %+v", violations)
		}
	})

	t.Run("duplicate base theorem missing one copy fails closed", func(t *testing.T) {
		t.Parallel()
		baseDups := []lean4.Declaration{
			{File: "A.lean", Kind: lean4.DeclTheorem, FullName: "Dup.t", SignatureNormalized: ": True"},
			{File: "B.lean", Kind: lean4.DeclTheorem, FullName: "Dup.t", SignatureNormalized: ": True"},
		}
		headOne := []lean4.Declaration{
			{File: "A.lean", Kind: lean4.DeclTheorem, FullName: "Dup.t", SignatureNormalized: ": True"},
		}
		violations := lean4.CompareSignatures(baseDups, headOne)
		if len(violations) != 1 || violations[0].Kind != "theorem_deleted" {
			t.Fatalf("expected 1 theorem_deleted violation for dropped duplicate, got %+v", violations)
		}
	})

	t.Run("public to private visibility weakening flagged immediately", func(t *testing.T) {
		t.Parallel()
		base := []lean4.Declaration{
			{File: "A.lean", Kind: lean4.DeclTheorem, FullName: "Spec.safe", Private: false, SignatureNormalized: "( n : Nat ) : n + 0 = n"},
		}
		head := []lean4.Declaration{
			{File: "A.lean", Kind: lean4.DeclTheorem, FullName: "Spec.safe", Private: true, SignatureNormalized: "( n : Nat ) : n + 0 = n"},
		}
		violations := lean4.CompareSignatures(base, head)
		if len(violations) != 1 || violations[0].Kind != "theorem_visibility_changed" {
			t.Fatalf("expected 1 theorem_visibility_changed violation, got %+v", violations)
		}
	})

	t.Run("bitwise or operator triple pipe catches signature drift and allows proof body edit", func(t *testing.T) {
		t.Parallel()
		baseBor, parseErr := lean4.ExtractDeclarations("Bits.lean", []byte("theorem bor_comm (x y : Nat) : x ||| y = y ||| x := by\n  exact Nat.lor_comm x y\n"))
		if parseErr != nil {
			t.Fatalf("parse base bor_comm: %v", parseErr)
		}
		headProofEdit, parseErr := lean4.ExtractDeclarations("Bits.lean", []byte("theorem bor_comm (x y : Nat) : x ||| y = y ||| x := by\n  simp [Nat.lor_comm]\n"))
		if parseErr != nil {
			t.Fatalf("parse proof-edit bor_comm: %v", parseErr)
		}
		if violations := lean4.CompareSignatures(baseBor.Declarations, headProofEdit.Declarations); len(violations) != 0 {
			t.Fatalf("expected proof-body edit with ||| to pass anti-drift, got %+v", violations)
		}
		headWeakened, parseErr := lean4.ExtractDeclarations("Bits.lean", []byte("theorem bor_comm (x y : Nat) : x ||| y = x ||| y := by\n  rfl\n"))
		if parseErr != nil {
			t.Fatalf("parse weakened bor_comm: %v", parseErr)
		}
		if violations := lean4.CompareSignatures(baseBor.Declarations, headWeakened.Declarations); len(violations) != 1 || violations[0].Kind != "theorem_signature_changed" {
			t.Fatalf("expected ||| signature change to trigger drift, got %+v", violations)
		}
	})

	t.Run("depth zero pipe let have and match in signatures prevent truncation drift", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			base string
			head string
		}{
			{
				name: "abs_pipe_bound_change",
				base: "theorem abs_bound (x : Int) : |x| <= 1 := by\n  omega\n",
				head: "theorem abs_bound (x : Int) : |x| <= 100 := by\n  omega\n",
			},
			{
				name: "let_binding_conclusion_change",
				base: "theorem let_spec : let y := 1; y = 1 := rfl\n",
				head: "theorem let_spec : let y := 1; y = 2 := rfl\n",
			},
			{
				name: "have_binding_conclusion_change",
				base: "theorem have_spec : have h : True := trivial; False := by\n  exact h\n",
				head: "theorem have_spec : have h : True := trivial; True := by\n  exact h\n",
			},
			{
				name: "match_branch_change",
				base: "theorem match_spec (x : Nat) : match x with | 0 => True | _ => True := by\n  cases x <;> trivial\n",
				head: "theorem match_spec (x : Nat) : match x with | 0 => False | _ => True := by\n  cases x <;> trivial\n",
			},
			{
				name: "letI_binding_conclusion_change",
				base: "theorem letI_spec : letI y := 1; y = 1 := rfl\n",
				head: "theorem letI_spec : letI y := 1; True := trivial\n",
			},
			{
				name: "haveI_binding_conclusion_change",
				base: "theorem haveI_spec : haveI h : True := trivial; False := by\n  exact h\n",
				head: "theorem haveI_spec : haveI h : True := trivial; True := by\n  exact h\n",
			},
			{
				name: "let_fun_binding_conclusion_change",
				base: "theorem let_fun_spec : let_fun y := 1; y = 1 := rfl\n",
				head: "theorem let_fun_spec : let_fun y := 1; True := trivial\n",
			},
			{
				name: "let_tmp_binding_conclusion_change",
				base: "theorem let_tmp_spec : let_tmp y := 1; y = 1 := rfl\n",
				head: "theorem let_tmp_spec : let_tmp y := 1; True := trivial\n",
			},
			{
				name: "let_delayed_binding_conclusion_change",
				base: "theorem let_delayed_spec : let_delayed y := 1; y = 1 := rfl\n",
				head: "theorem let_delayed_spec : let_delayed y := 1; True := trivial\n",
			},
			{
				name: "fallback_open_in_conclusion_change",
				base: "theorem open_in_spec : let y := 1; open Nat in succ y = 2 := rfl\n",
				head: "theorem open_in_spec : let y := 1; open Nat in True := trivial\n",
			},
			{
				name: "fallback_open_scoped_in_conclusion_change",
				base: "theorem open_scoped_in_spec : let y := 1; open scoped Nat in succ y = 2 := rfl\n",
				head: "theorem open_scoped_in_spec : let y := 1; open scoped Nat in True := trivial\n",
			},
			{
				name: "fallback_set_option_in_conclusion_change",
				base: "theorem set_opt_in_spec : let y := 1; set_option pp.all true in y = 1 := rfl\n",
				head: "theorem set_opt_in_spec : let y := 1; set_option pp.all true in True := trivial\n",
			},
			{
				name: "let_array_literal_conclusion_change",
				base: "theorem let_arr : let a := #[1, 2]; a.size = 2 := by decide\n",
				head: "theorem let_arr : let a := #[1, 2]; True := by decide\n",
			},
			{
				name: "match_array_literal_branch_change",
				base: "theorem match_arr (x : Nat) : match x with | 0 => #[1, 2].size = 2 | _ => True := by cases x <;> decide\n",
				head: "theorem match_arr (x : Nat) : match x with | 0 => #[1, 2].size = 2 | _ => False := by cases x <;> decide\n",
			},
			{
				name: "pipe_array_literal_bound_change",
				base: "theorem pipe_arr (x : Int) : |x| <= #[1, 2].size := by omega\n",
				head: "theorem pipe_arr (x : Int) : |x| <= #[1, 2].size + 99 := by omega\n",
			},
			{
				name: "by_tactic_statement_conclusion_change",
				base: "theorem by_spec : by obtain h := trivial; exact (1 + 1 = 2) := rfl\n",
				head: "theorem by_spec : by obtain h := trivial; exact True := trivial\n",
			},
			{
				name: "hash_prefix_term_operator_bound_change",
				base: "theorem bound (s : Finset Nat) (x : Int) : |x| ≤ #s := by omega\n",
				head: "theorem bound (s : Finset Nat) (x : Int) : |x| ≤ #s + 99 := by omega\n",
			},
			{
				name: "hash_spaced_term_operator_bound_change",
				base: "theorem bound (s : Finset Nat) (x : Int) : |x| ≤ # s := by omega\n",
				head: "theorem bound (s : Finset Nat) (x : Int) : |x| ≤ # s + 99 := by omega\n",
			},
			{
				name: "hash_spaced_command_name_term_operator_bound_change",
				base: "theorem bound (check : Finset Nat) (x : Int) : |x| ≤ # check := by omega\n",
				head: "theorem bound (check : Finset Nat) (x : Int) : |x| ≤ # check + 99 := by omega\n",
			},
			{
				name: "hash_info_term_operator_bound_change",
				base: "theorem bound (info : Finset Nat) (x : Int) : |x| ≤ #info := by omega\n",
				head: "theorem bound (info : Finset Nat) (x : Int) : |x| ≤ #info + 99 := by omega\n",
			},
			{
				name: "hash_derive_term_operator_bound_change",
				base: "theorem bound (derive : Finset Nat) (x : Int) : |x| ≤ #derive := by omega\n",
				head: "theorem bound (derive : Finset Nat) (x : Int) : |x| ≤ #derive + 99 := by omega\n",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				bp, errB := lean4.ExtractDeclarations("Spec.lean", []byte(tc.base))
				if errB != nil {
					t.Fatalf("parse base: %v", errB)
				}
				hp, errH := lean4.ExtractDeclarations("Spec.lean", []byte(tc.head))
				if errH != nil {
					t.Fatalf("parse head: %v", errH)
				}
				violations := lean4.CompareSignatures(bp.Declarations, hp.Declarations)
				if len(violations) != 1 || violations[0].Kind != "theorem_signature_changed" {
					t.Fatalf("%s: expected 1 theorem_signature_changed violation, got %+v (base=%+v head=%+v)",
						tc.name, violations, bp.Declarations, hp.Declarations)
				}
			})
		}

		t.Run("following_top_level_open_in_command_not_swallowed_by_fallback", func(t *testing.T) {
			t.Parallel()
			base := "theorem t1 : let y := 1; y = 1 := rfl\ntheorem t2 : True := trivial\n"
			head := "theorem t1 : let y := 1; y = 1 := rfl\nopen Nat in\ntheorem t2 : True := trivial\n"
			bp, errB := lean4.ExtractDeclarations("Spec.lean", []byte(base))
			if errB != nil {
				t.Fatalf("parse base: %v", errB)
			}
			hp, errH := lean4.ExtractDeclarations("Spec.lean", []byte(head))
			if errH != nil {
				t.Fatalf("parse head: %v", errH)
			}
			if violations := lean4.CompareSignatures(bp.Declarations, hp.Declarations); len(violations) != 0 {
				t.Fatalf("expected 0 drift violations when top-level open..in precedes next theorem, got %+v", violations)
			}
		})

		t.Run("adjacent_hash_check_acts_as_command_boundary", func(t *testing.T) {
			t.Parallel()
			base := "axiom ax : True\n#check ax\ntheorem bound (x : Int) : |x| ≤ 1 := by omega\n#check bound\n"
			head := "axiom ax : True\n#check Nat\ntheorem bound (x : Int) : |x| ≤ 1 := by omega\n#check Nat\n"
			bp, errB := lean4.ExtractDeclarations("Spec.lean", []byte(base))
			if errB != nil {
				t.Fatalf("parse base: %v", errB)
			}
			hp, errH := lean4.ExtractDeclarations("Spec.lean", []byte(head))
			if errH != nil {
				t.Fatalf("parse head: %v", errH)
			}
			if len(bp.Declarations) != 2 || bp.Declarations[0].SignatureNormalized != ": True" {
				t.Fatalf("expected axiom signature to terminate before adjacent #check, got %+v", bp.Declarations)
			}
			if violations := lean4.CompareSignatures(bp.Declarations, hp.Declarations); len(violations) != 0 {
				t.Fatalf("expected 0 drift violations when editing adjacent #check command, got %+v", violations)
			}
		})
	})

	t.Run("duplicate_decoy_theorem_and_doc_comment_opener_fail_closed", func(t *testing.T) {
		t.Parallel()

		baseSrc := "theorem T : 1 + 1 = 2 := rfl\n"
		bp, err := lean4.ExtractDeclarations("Spec.lean", []byte(baseSrc))
		if err != nil {
			t.Fatalf("parse base: %v", err)
		}

		// Duplicate decoy matching base signature after weakened copy (even without #exit) MUST report drift.
		decoySrc := "theorem T : True := trivial\ntheorem T : 1 + 1 = 2 := rfl\n"
		hpDecoy, err := lean4.ExtractDeclarations("Spec.lean", []byte(decoySrc))
		if err != nil {
			t.Fatalf("parse decoy: %v", err)
		}
		decoyViolations := lean4.CompareSignatures(bp.Declarations, hpDecoy.Declarations)
		if len(decoyViolations) != 1 || decoyViolations[0].Kind != "duplicate_theorem_declaration" {
			t.Fatalf("expected 1 duplicate_theorem_declaration violation, got %+v", decoyViolations)
		}

		// /--/ doc-comment opener MUST consume all 3 bytes of /-- and NOT close at byte 3.
		docOpenerSrc := "/--/\ntheorem T : 1 + 1 = 2 := rfl\n-/\ntheorem T : True := trivial\n"
		hpDoc, err := lean4.ExtractDeclarations("Spec.lean", []byte(docOpenerSrc))
		if err != nil {
			t.Fatalf("parse /--/ doc-comment source: %v", err)
		}
		if len(hpDoc.Declarations) != 1 || hpDoc.Declarations[0].SignatureNormalized != ": True" {
			t.Fatalf("expected /--/ to keep comment open until -/, leaving only weakened T : True; got %+v", hpDoc.Declarations)
		}
		docViolations := lean4.CompareSignatures(bp.Declarations, hpDoc.Declarations)
		if len(docViolations) != 1 || docViolations[0].Kind != "theorem_signature_changed" {
			t.Fatalf("expected theorem_signature_changed for /--/ hidden base theorem, got %+v", docViolations)
		}

		// Valid empty doc comment /---/ and module doc /-!-/ still lex cleanly.
		if _, err := lean4.ExtractDeclarations("EmptyDoc.lean", []byte("/---/\n/-!-/\ntheorem ok : True := trivial\n")); err != nil {
			t.Fatalf("expected /---/ and /-!-/ to lex cleanly, got: %v", err)
		}
	})

	t.Run("axiom_blank_line_and_array_literal_drift", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name string
			base string
			head string
		}{
			{
				name: "multi_paragraph_axiom_with_blank_line",
				base: "axiom a : True\n",
				head: "axiom a : True\n\n  → False\n",
			},
			{
				name: "axiom_with_array_literal",
				base: "axiom arr : #[1, 2].size = 2\n",
				head: "axiom arr : #[1, 2].size = 3\n",
			},
			{
				name: "axiom_with_hash_prefix_term_operator",
				base: "axiom card_eq (s : Finset Nat) : #s = 2\n",
				head: "axiom card_eq (s : Finset Nat) : #s = 3\n",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				bp, errB := lean4.ExtractDeclarations("Axiom.lean", []byte(tc.base))
				if errB != nil {
					t.Fatalf("parse base: %v", errB)
				}
				hp, errH := lean4.ExtractDeclarations("Axiom.lean", []byte(tc.head))
				if errH != nil {
					t.Fatalf("parse head: %v", errH)
				}
				violations := lean4.CompareSignatures(bp.Declarations, hp.Declarations)
				if len(violations) != 1 || violations[0].Kind != "axiom_signature_changed" {
					t.Fatalf("%s: expected 1 axiom_signature_changed violation, got %+v (base=%+v head=%+v)",
						tc.name, violations, bp.Declarations, hp.Declarations)
				}
			})
		}
	})

	t.Run("unicode_lambda_pi_sigma_raw_string_decoy_caught", func(t *testing.T) {
		t.Parallel()

		baseSrc := "theorem T : 1 + 1 = 2 := rfl\n"
		bp, err := lean4.ExtractDeclarations("Spec.lean", []byte(baseSrc))
		if err != nil {
			t.Fatalf("parse base: %v", err)
		}

		for _, tc := range []struct {
			name   string
			symbol string
		}{
			{name: "lambda_raw_string", symbol: "λ"},
			{name: "pi_raw_string", symbol: "Π"},
			{name: "sigma_raw_string", symbol: "Σ"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				headSrc := "theorem warm : True := by\n  try exact " + tc.symbol + "r\"\\\" => 0\n  trivial\ntheorem T : True := trivial\ndef z := \"\ntheorem T : 1 + 1 = 2 := rfl\n\"\n-- \"\n"
				hp, parseErr := lean4.ExtractDeclarations("Spec.lean", []byte(headSrc))
				if parseErr != nil {
					t.Fatalf("parse head: %v", parseErr)
				}
				violations := lean4.CompareSignatures(bp.Declarations, hp.Declarations)
				if len(violations) != 1 || violations[0].Kind != "theorem_signature_changed" {
					t.Fatalf("%s: expected 1 theorem_signature_changed violation, got %+v (head=%+v)", tc.name, violations, hp.Declarations)
				}
			})
		}

		// Valid Lean Greek/letterlike/subscript identifiers remain accepted.
		validUnicode := "theorem α_β₀ (x₁ : ℕ) : x₁ = x₁ := rfl\n"
		parsedValid, err := lean4.ExtractDeclarations("Unicode.lean", []byte(validUnicode))
		if err != nil {
			t.Fatalf("valid unicode ident parse error: %v", err)
		}
		if len(parsedValid.Declarations) != 1 || parsedValid.Declarations[0].FullName != "α_β₀" {
			t.Fatalf("expected declaration α_β₀, got %+v", parsedValid.Declarations)
		}
	})
}

func TestParsePrintAxiomsOutput(t *testing.T) {
	t.Parallel()

	defaults := lean4.DefaultApprovedAxioms()
	wantDefaults := []string{"propext", "Classical.choice", "Quot.sound"}
	if !slices.Equal(defaults, wantDefaults) {
		t.Fatalf("DefaultApprovedAxioms() = %v, want %v", defaults, wantDefaults)
	}

	raw := `
'Foo.zero' does not depend on any axioms
'Foo.prime'' does not depend on any axioms
<stdin>:4:0: info: 'Foo.bar'' depends on axioms: [Quot.sound, propext,
  Classical.choice, propext]
'Foo.wrapped' depends on axioms:
  [Classical.choice, propext]
`
	parsed, err := lean4.ParsePrintAxiomsOutput(raw)
	if err != nil {
		t.Fatalf("ParsePrintAxiomsOutput error: %v", err)
	}
	if len(parsed["Foo.zero"]) != 0 {
		t.Errorf("Foo.zero axioms = %v, want empty slice", parsed["Foo.zero"])
	}
	if _, ok := parsed["Foo.prime'"]; !ok || len(parsed["Foo.prime'"]) != 0 {
		t.Errorf("Foo.prime' axioms = %v (present=%v), want empty slice", parsed["Foo.prime'"], ok)
	}
	wantBar := []string{"Classical.choice", "Quot.sound", "propext"}
	if !slices.Equal(parsed["Foo.bar'"], wantBar) {
		t.Errorf("Foo.bar' axioms = %v, want %v", parsed["Foo.bar'"], wantBar)
	}
	wantWrapped := []string{"Classical.choice", "propext"}
	if !slices.Equal(parsed["Foo.wrapped"], wantWrapped) {
		t.Errorf("Foo.wrapped axioms = %v, want %v", parsed["Foo.wrapped"], wantWrapped)
	}

	if _, nameErr := lean4.ParsePrintAxiomsOutput("'Foo.error' depends on axioms: [propext]\n'fatal' does not depend on any axioms\n"); nameErr != nil {
		t.Errorf("theorem names must not read as diagnostics: %v", nameErr)
	}

	malformed := []string{
		"' does not depend on any axioms",
		"'' does not depend on any axioms",
		"'Foo.bar' depends on axioms: [propext",
		"'Foo.bar' depends on axioms: []",
		"'Foo.bar' depends on axioms: [bad axiom]",
		"<stdin>:1:0: error: unknown constant 'Foo.bar'",
		"unexpected garbage line",
	}
	for _, sample := range malformed {
		if _, parseErr := lean4.ParsePrintAxiomsOutput(sample); parseErr == nil {
			t.Errorf("expected error for malformed output %q, got nil", sample)
		}
	}
}

func writeFakeLake(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	fakeLibDir := filepath.Join(dir, "toolchain-lib")
	if err := os.MkdirAll(fakeLibDir, 0o755); err != nil {
		t.Fatalf("mkdir fake toolchain-lib: %v", err)
	}
	lakePath := filepath.Join(dir, "lake")
	escapedLib := strings.ReplaceAll(fakeLibDir, "'", "'\\''")
	escapedLake := strings.ReplaceAll(lakePath, "'", "'\\''")
	// Sibling lean shim forwards direct lean invocations to fake lake as `env lean "$@"`.
	if err := testutil.WriteExecutableFile(filepath.Join(dir, "lean"), []byte("#!/bin/sh\nexec '"+escapedLake+"' env lean \"$@\"\n"), 0o700); err != nil {
		t.Fatalf("write fake sibling lean: %v", err)
	}
	prelude := "if { [ \"$#\" -eq 1 ] && [ \"$1\" = \"env\" ]; } || { [ \"$#\" -eq 2 ] && [ \"$1\" = \"-R\" ] && [ \"$2\" = \"env\" ]; }; then\n" +
		"  printf 'LEAN_PATH=%s\\n' '" + escapedLib + "'\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$#\" -eq 3 ] && [ \"$1\" = \"env\" ] && [ \"$(basename \"$2\")\" = \"lean\" ] && [ \"$3\" = \"--print-libdir\" ]; then\n" +
		"  printf '%s\\n' '" + escapedLib + "'\n" +
		"  exit 0\n" +
		"fi\n"
	if err := testutil.WriteExecutableFile(lakePath, []byte("#!/bin/sh\n"+prelude+script), 0o700); err != nil {
		t.Fatalf("write fake lake: %v", err)
	}
	return lakePath
}

func writeLeanProjectFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	return dir
}

func TestVerifyProjectFakeLakeFlows(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	t.Run("passing lake build and print axioms returns proven with valid obligation", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"lean-toolchain":   "leanprover/lean4:v4.14.0\n",
			"lakefile.lean":    "import Lake\nopen Lake DSL\npackage demo\n",
			"Demo/Basic.lean":  "namespace Demo\ntheorem add_zero' (n' : Nat) : n' + 0 = n' := by simp\nlemma trivial_ok : True := trivial\nend Demo\n",
			".lake/build.lean": "theorem ignored_cache : False := sorry\n",
		})
		stdinCapture := filepath.Join(t.TempDir(), "stdin.lean")
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then
  echo "Build completed successfully."
  exit 0
fi
if [ "$1" = "env" ] && [ "$(basename "$2")" = "lean" ] && [ "$3" = "--stdin" ]; then
  stdin_data=$(cat)
  if echo "$stdin_data" | grep -q "collectAxioms"; then
    echo "'Demo.add_zero'' depends on axioms: [propext, Classical.choice, Quot.sound]"
    echo "'Demo.trivial_ok' does not depend on any axioms"
    echo "latis-audit-complete: modules=1 declarations=2"
    exit 0
  fi
  printf "%s\n" "$stdin_data" > "`+stdinCapture+`"
  echo "'Demo.add_zero'' depends on axioms: [propext, Classical.choice, Quot.sound]"
  echo "'Demo.trivial_ok' does not depend on any axioms"
  exit 0
fi
exit 2
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("Outcome = %q (reason %q, summary %q), want proven", res.Outcome, res.ReasonCode, res.Summary)
		}
		testutil.CheckRepair(t, res, "")
		capturedBytes, readErr := os.ReadFile(stdinCapture)
		if readErr != nil {
			t.Fatalf("read captured stdin: %v", readErr)
		}
		wantStdin := "import Demo.Basic\n#print axioms Demo.add_zero'\n#print axioms Demo.trivial_ok\n"
		if string(capturedBytes) != wantStdin {
			t.Errorf("captured stdin = %q, want %q", string(capturedBytes), wantStdin)
		}
		if res.ReasonCode != model.ReasonNone {
			t.Errorf("ReasonCode = %q, want empty", res.ReasonCode)
		}
		if res.Toolchain != "leanprover/lean4:v4.14.0" {
			t.Errorf("Toolchain = %q", res.Toolchain)
		}
		if res.TheoremsChecked != 2 || res.FilesChecked != 2 {
			t.Errorf("TheoremsChecked=%d FilesChecked=%d, want 2 and 2", res.TheoremsChecked, res.FilesChecked)
		}
		if res.Obligation.Evidence.Kind != model.EvidenceCheckedProofCertificate {
			t.Errorf("Evidence.Kind = %q, want %q", res.Obligation.Evidence.Kind, model.EvidenceCheckedProofCertificate)
		}
		if res.Obligation.Method != model.MethodWorkingDirCommand {
			t.Errorf("Obligation.Method = %q, want %q", res.Obligation.Method, model.MethodWorkingDirCommand)
		}
		if !res.Obligation.Coverage.CompleteForScope {
			t.Errorf("expected CompleteForScope=true")
		}
		if res.Obligation.Evidence.Digest == "" {
			t.Errorf("expected non-empty evidence digest")
		}

		// Verify obligation satisfies receipt invariants.
		rec := &receipt.Receipt{
			Schema:              receipt.SchemaVersion,
			ProvenanceClass:     model.ProvenanceIndependentlyVerified,
			EvaluationTimestamp: "2026-04-01T00:00:00Z",
			Policy:              "nsa-hybrid-2026",
			PolicyDigest:        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
			Pack:                model.PackPQC,
			BaseSHA:             strings.Repeat("a", 40),
			HeadCommitSHA:       strings.Repeat("b", 40),
			HeadTreeSHA:         strings.Repeat("c", 40),
			ExecutionContext: receipt.ExecutionContext{
				Mode:                   "active",
				SemanticsVersion:       receipt.SemanticsVersion,
				HasEnvironmentalChecks: true,
			},
			Checks:      []receipt.CheckEntry{},
			Obligations: []receipt.ObligationEntry{res.Obligation},
			Verdict:     model.VerifyVerdictPassed,
		}
		if err := receipt.NormalizeAndSeal(rec); err != nil {
			t.Fatalf("receipt with lean4 obligation failed NormalizeAndSeal: %v", err)
		}
	})

	t.Run("missing lake returns unknown checker_unavailable", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "theorem ok : True := trivial\n",
		})
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return "", errors.New("not found") },
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonCheckerUnavailable {
			t.Fatalf("got (%q, %q), want (unknown, checker_unavailable)", res.Outcome, res.ReasonCode)
		}
		testutil.CheckRepair(t, res, "solver_unknown", "proof lean "+model.ShellArg(projDir))
		if res.Obligation.Coverage.CompleteForScope {
			t.Errorf("expected CompleteForScope=false")
		}
	})

	t.Run("NoExec returns unknown exec_disabled after static checks", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "theorem ok : True := trivial\n",
		})
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			NoExec:     true,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("got (%q, %q), want (unknown, exec_disabled)", res.Outcome, res.ReasonCode)
		}
		testutil.CheckRepair(t, res, "solver_unknown", "proof lean "+model.ShellArg(projDir), "--no-exec")
	})

	t.Run("static sorry fails even with NoExec", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "theorem bad : False := by sorry\n",
		})
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			NoExec:     true,
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("got (%q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode)
		}
		testutil.CheckRepair(t, res, "reachable_violation", "proof lean "+model.ShellArg(projDir), "--no-exec")
	})

	t.Run("sorryAx rejected even when caller passes sorryAx in ApprovedAxioms", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "theorem sneaky : True := trivial\n",
		})
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
echo "'sneaky' depends on axioms: [propext, sorryAx]"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-complete: modules=1 declarations=1"
fi
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir:     projDir,
			ApprovedAxioms: []string{"propext", "sorryAx"},
			LookPath:       func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("got (%q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode)
		}
		if slices.Contains(res.ApprovedAxioms, "sorryAx") {
			t.Errorf("sorryAx must never appear in Result.ApprovedAxioms: %v", res.ApprovedAxioms)
		}
		if len(res.AxiomViolations) == 0 || res.AxiomViolations[0].Kind != "sorry_axiom" {
			t.Errorf("expected sorry_axiom violation, got %+v", res.AxiomViolations)
		}
		testutil.CheckRepair(t, res, "reachable_violation", "proof lean "+model.ShellArg(projDir), "--axioms 'propext,sorryAx'")
	})

	t.Run("unapproved axiom Lean.ofReduceBool rejected", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "theorem native_thm : True := trivial\n",
		})
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
echo "'native_thm' depends on axioms: [Lean.ofReduceBool, propext]"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-complete: modules=1 declarations=1"
fi
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("got (%q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode)
		}
		if len(res.AxiomViolations) != 1 || res.AxiomViolations[0].Axiom != "Lean.ofReduceBool" {
			t.Errorf("expected Lean.ofReduceBool violation, got %+v", res.AxiomViolations)
		}
		testutil.CheckRepair(t, res, "reachable_violation", "proof lean "+model.ShellArg(projDir))
	})

	t.Run("lake build emitting declaration uses sorry fails closed", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "theorem ok : True := trivial\n",
		})
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then
  echo "warning: Demo.lean:1:8: declaration uses 'sorry'"
  exit 0
fi
exit 0
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("got (%q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode)
		}
		testutil.CheckRepair(t, res, "reachable_violation", "proof lean "+model.ShellArg(projDir))
		if !strings.Contains(strings.ToLower(res.Fix), "sorry") {
			t.Errorf("expected sorry-removal advice on build-time sorry warning, got %q", res.Fix)
		}
	})

	t.Run("missing theorem in print axioms output fails closed", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "theorem t1 : True := trivial\ntheorem t2 : True := trivial\n",
		})
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
echo "'t1' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "'t2' does not depend on any axioms"
  echo "latis-audit-complete: modules=1 declarations=2"
fi
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("got (%q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode)
		}
		if len(res.AxiomViolations) != 1 || res.AxiomViolations[0].Kind != "missing_axiom_report" || res.AxiomViolations[0].Theorem != "t2" {
			t.Errorf("expected missing_axiom_report for t2, got %+v", res.AxiomViolations)
		}
		testutil.CheckRepair(t, res, "solver_unknown", "proof lean "+model.ShellArg(projDir))
		if strings.Contains(strings.ToLower(res.Fix), "unapproved") || strings.Contains(strings.ToLower(res.Fix), "sorry") {
			t.Errorf("missing_axiom_report must not falsely claim unapproved/sorry axiom, got %q", res.Fix)
		}
	})

	t.Run("private-only theorem project fails closed as incomplete_inputs after clean audit", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "private theorem hidden : True := trivial\n",
		})
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
cat >/dev/null
echo "'_private.Demo.0.hidden' does not depend on any axioms"
echo "latis-audit-complete: modules=1 declarations=1"
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("got (%q, %q, %q), want (unknown, incomplete_inputs)", res.Outcome, res.ReasonCode, res.Summary)
		}
		testutil.CheckRepair(t, res, "solver_unknown", "proof lean "+model.ShellArg(projDir))
		if !strings.Contains(res.Fix, "input, cancellation, or checker condition") {
			t.Errorf("expected incomplete_inputs advice, got %q", res.Fix)
		}
		if res.Obligation.Coverage.CompleteForScope {
			t.Errorf("expected CompleteForScope=false for private-only project")
		}
	})

	t.Run("lake build non-zero exit returns failed certificate_invalid", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "theorem broken : True := trivial\n",
		})
		lakeBin := writeFakeLake(t, `
echo "Demo.lean:1:0: error: type mismatch" >&2
exit 1
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("got (%q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode)
		}
		testutil.CheckRepair(t, res, "solver_unknown", "proof lean "+model.ShellArg(projDir))
		if !strings.Contains(res.BuildOutput, "type mismatch") {
			t.Errorf("expected BuildOutput to include compiler error, got %q", res.BuildOutput)
		}
	})

	t.Run("lake build timeout returns unknown solver_budget_exhausted", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "theorem slow : True := trivial\n",
		})
		lakeBin := writeFakeLake(t, `exec sleep 5`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			Timeout:    150 * time.Millisecond,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonSolverBudgetExhausted {
			t.Fatalf("got (%q, %q), want (unknown, solver_budget_exhausted)", res.Outcome, res.ReasonCode)
		}
		testutil.CheckRepair(t, res, "solver_unknown", "proof lean "+model.ShellArg(projDir))
		if strings.Contains(strings.ToLower(res.Fix), "increase the verification timeout") {
			t.Errorf("timeout advice must not recommend nonexistent timeout flag: %q", res.Fix)
		}
	})

	t.Run("symlinked lean file inside project dir is rejected", func(t *testing.T) {
		t.Parallel()
		outside := t.TempDir()
		target := filepath.Join(outside, "Escape.lean")
		if err := os.WriteFile(target, []byte("theorem esc : True := trivial\n"), 0o600); err != nil {
			t.Fatalf("write target: %v", err)
		}
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "theorem ok : True := trivial\n",
		})
		if err := os.Symlink(target, filepath.Join(projDir, "Link.lean")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			NoExec:     true,
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("got (%q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode)
		}
		testutil.CheckRepair(t, res, "solver_unknown", "proof lean "+model.ShellArg(projDir), "--no-exec")
	})

	t.Run("metaprogramming elab initialize and FFI override attributes fail closed", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			src  string
		}{
			{
				name: "elab_spoof_print_axioms",
				src:  "elab (priority := high) \"#print \" \"axioms \" id:ident : command => pure ()\ntheorem ok : True := trivial\n",
			},
			{
				name: "initialize_hook",
				src:  "initialize pure ()\ntheorem ok : True := trivial\n",
			},
			{
				name: "implemented_by_attr",
				src:  "@[implemented_by fake]\ndef g : Nat := 0\ntheorem ok : True := trivial\n",
			},
			{
				name: "extern_attr",
				src:  "@[extern \"c_evil\"]\nopaque f : Nat\ntheorem ok : True := trivial\n",
			},
			{
				name: "attribute_init_cmd",
				src:  "attribute [init] spoof\ntheorem ok : True := trivial\n",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				projDir := writeLeanProjectFixture(t, map[string]string{
					"Demo.lean": tc.src,
				})
				res := lean4.VerifyProject(ctx, lean4.Options{
					ProjectDir: projDir,
					NoExec:     true,
				})
				if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: got (%q, %q, %q), want (failed, certificate_invalid)", tc.name, res.Outcome, res.ReasonCode, res.Summary)
				}
				testutil.CheckRepair(t, res, "reachable_violation", "proof lean "+model.ShellArg(projDir), "--no-exec")
			})
		}
	})

	t.Run("legitimate local instance passes static checks", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "local instance : Inhabited Unit := ⟨()⟩\ntheorem ok : True := trivial\n",
		})
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			NoExec:     true,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("got (%q, %q, %q), want (unknown, exec_disabled)", res.Outcome, res.ReasonCode, res.Summary)
		}
	})

	t.Run("zero public theorems returns unknown incomplete_inputs instead of proven", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "def helper (n : Nat) : Nat := n + 1\n",
		})
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
cat >/dev/null
echo "latis-audit-complete: modules=1 declarations=1"
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("got (%q, %q, %q), want (unknown, incomplete_inputs)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("expected CompleteForScope=false when zero public theorems exist")
		}
	})

	t.Run("non-allowlisted bang identifier string desync fails closed while allowlisted prefixes work", func(t *testing.T) {
		t.Parallel()

		// Exact panic! "{" + r#"} " desync snippet must NEVER return proven.
		desyncSrc := strings.Join([]string{
			"def a : String := panic! \"{\"",
			"def b : String := r#\"} \"",
			"theorem safety (n : Nat) : n + 0 = n := Nat.add_zero n",
			"def c := \"#",
			"theorem safety (n : Nat) : True := trivial",
		}, "\n") + "\n"
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": desyncSrc,
		})
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
cat >/dev/null
echo "'safety' does not depend on any axioms"
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("panic! \"{\" desync: got (%q, %q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode, res.Summary)
		}

		// Plain panic! without '{' and strictly allowlisted unqualified prefixes
		// s!, f!, println!, dbg_trace pass cleanly.
		okDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": strings.Join([]string{
				`def p : String := panic! "plain error message"`,
				`def s1 (x : Nat) : String := s!"val {x}"`,
				`def f1 (x : Nat) := f!"fmt {x}"`,
				`def io1 (x : Nat) : IO Unit := println! "out {x}"`,
				`def dbg1 (x : Nat) : Nat := dbg_trace "dbg {x}"; x`,
				`theorem ok : True := trivial`,
			}, "\n") + "\n",
		})
		okLake := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
echo "'ok' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-complete: modules=1 declarations=6"
fi
`)
		okRes := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: okDir,
			LookPath:   func(string) (string, error) { return okLake, nil },
		})
		if okRes.Outcome != model.OutcomeProven {
			t.Fatalf("allowlisted prefixes + plain panic!: got (%q, %q, %q), want proven", okRes.Outcome, okRes.ReasonCode, okRes.Summary)
		}

		// Interpolated sorry inside exact unqualified s!, f!, println!, dbg_trace is still caught.
		for _, prefix := range []string{"s!", "f!", "println!", "dbg_trace"} {
			parsed, err := lean4.ExtractDeclarations("Interp.lean", []byte("def x := "+prefix+" \"val {sorry}\"\n"))
			if err != nil {
				t.Fatalf("%s parse error: %v", prefix, err)
			}
			if !parsed.HasSorryOrAdmit {
				t.Fatalf("expected %s interpolated string to detect sorry inside braces", prefix)
			}
		}

		// Shadowed logInfo "{" bypass and all non-allowlisted / qualified interpolation prefixes fail closed.
		shadowedCases := []struct {
			name string
			src  string
		}{
			{
				name: "shadowed_logInfo_hiding_skipKernelTC",
				src: strings.Join([]string{
					`def logInfo (_ : String) : Nat := 0`,
					`def a := logInfo "{"`,
					`set_option debug.skipKernelTC true`,
					`def b := "}"`,
					`theorem ok : True := trivial`,
				}, "\n") + "\n",
			},
			{
				name: "logInfo_brace_alone",
				src:  "def logInfo (_ : String) : Nat := 0\ndef a := logInfo \"{\"\ntheorem ok : True := trivial\n",
			},
			{
				name: "logWarning_brace",
				src:  "def a := logWarning \"val {x}\"\ntheorem ok : True := trivial\n",
			},
			{
				name: "logError_brace",
				src:  "def a := logError \"val {x}\"\ntheorem ok : True := trivial\n",
			},
			{
				name: "throwError_brace",
				src:  "def a := throwError \"val {x}\"\ntheorem ok : True := trivial\n",
			},
			{
				name: "throwErrorAt_brace",
				src:  "def a := throwErrorAt ref \"val {x}\"\ntheorem ok : True := trivial\n",
			},
			{
				name: "m_bang_brace",
				src:  "def a := m! \"val {x}\"\ntheorem ok : True := trivial\n",
			},
			{
				name: "print_bang_brace",
				src:  "def a := print! \"val {x}\"\ntheorem ok : True := trivial\n",
			},
			{
				name: "eprint_bang_brace",
				src:  "def a := eprint! \"val {x}\"\ntheorem ok : True := trivial\n",
			},
			{
				name: "eprintln_bang_brace",
				src:  "def a := eprintln! \"val {x}\"\ntheorem ok : True := trivial\n",
			},
			{
				name: "trace_bang_brace",
				src:  "def a := trace! \"val {x}\"\ntheorem ok : True := trivial\n",
			},
			{
				name: "trace_bracket_brace",
				src:  "def a := trace[Meta.debug] \"val {x}\"\ntheorem ok : True := trivial\n",
			},
			{
				name: "qualified_Foo_s_bang_brace",
				src:  "def a := Foo.s! \"val {x}\"\ntheorem ok : True := trivial\n",
			},
			{
				name: "dot_spaced_Foo_s_bang_brace",
				src:  "def a := Foo . s! \"val {x}\"\ntheorem ok : True := trivial\n",
			},
			{
				name: "qualified_Foo_logInfo_brace",
				src:  "def a := Foo.logInfo \"val {x}\"\ntheorem ok : True := trivial\n",
			},
		}
		for _, tc := range shadowedCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				dir := writeLeanProjectFixture(t, map[string]string{"Demo.lean": tc.src})
				r := lean4.VerifyProject(ctx, lean4.Options{
					ProjectDir: dir,
					NoExec:     true,
				})
				if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: got (%q, %q, %q), want (failed, certificate_invalid)", tc.name, r.Outcome, r.ReasonCode, r.Summary)
				}
			})
		}
	})

	t.Run("metaprogramming kernel bypass and lakefile denylist fail closed", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name  string
			files map[string]string
		}{
			{
				name: "set_option_debug_skipKernelTC_with_run_tac",
				files: map[string]string{
					"Demo.lean": "set_option debug.skipKernelTC true in\ntheorem bad : False := by\n  run_tac pure ()\n",
				},
			},
			{
				name: "dot_split_debug_skipKernelTC",
				files: map[string]string{
					"Demo.lean": "set_option debug . skipKernelTC true in\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "run_cmd_inside_parens",
				files: map[string]string{
					"Demo.lean": "def x := (run_cmd pure ())\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "run_elab_and_run_meta",
				files: map[string]string{
					"Demo.lean": "def x := by\n  run_elab pure ()\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "hash_eval_command",
				files: map[string]string{
					"Demo.lean": "#eval 1 + 1\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "hash_eval_bang_command",
				files: map[string]string{
					"Demo.lean": "#eval! 1 + 1\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "by_elab_term",
				files: map[string]string{
					"Demo.lean": "def x : Nat := by_elab pure (mkNatLit 0)\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "lean_elab_and_meta_namespaces",
				files: map[string]string{
					"Demo.lean": "open Lean.Meta\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_debug_skipKernelTC_in_moreLeanArgs",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nmoreLeanArgs = [\"-Ddebug.skipKernelTC=true\"]\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_leanOptions_skipKernelTC",
				files: map[string]string{
					"lakefile.toml": "[leanOptions]\ndebug.skipKernelTC = true\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_string_debug_skipKernelTC",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  moreLeanArgs := #[\"-Ddebug.skipKernelTC=true\"]\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "open_Lean_Elab_Tactic_with_tactic_attr",
				files: map[string]string{
					"Demo.lean": "open Lean Elab Tactic\n@[tactic Lean.Parser.Tactic.done] def x : Tactic := fun _ => pure ()\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "open_Lean_Elab_Tactic_alone",
				files: map[string]string{
					"Demo.lean": "open Lean Elab Tactic\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "open_Lean_Meta_space_separated",
				files: map[string]string{
					"Demo.lean": "open Lean Meta\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "open_scoped_Lean_Elab",
				files: map[string]string{
					"Demo.lean": "open scoped Lean Elab\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "namespace_Elab",
				files: map[string]string{
					"Demo.lean": "namespace Elab\ntheorem ok : True := trivial\nend Elab\n",
				},
			},
			{
				name: "tactic_attr_alone",
				files: map[string]string{
					"Demo.lean": "@[tactic Lean.Parser.Tactic.done] def x : Unit := ()\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "simproc_command_alone",
				files: map[string]string{
					"Demo.lean": "simproc reduceZero (0 + 0) := fun _ => pure .continue\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "dsimproc_decl_command_alone",
				files: map[string]string{
					"Demo.lean": "dsimproc_decl myProc (0) := fun _ => pure .continue\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "delab_attr_alone",
				files: map[string]string{
					"Demo.lean": "@[delab app.Nat.add] def d : Unit := ()\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "app_unexpander_attr_alone",
				files: map[string]string{
					"Demo.lean": "@[app_unexpander Nat.add] def u : Unit := ()\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "term_parser_attr_alone",
				files: map[string]string{
					"Demo.lean": "@[term_parser] def p : Unit := ()\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_unicode_u_escape_skipKernelTC",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nmoreLeanArgs = [\"-Ddebug.skipKernel\\u0054C=true\"]\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_unicode_U_escape_skipKernelTC",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nmoreLeanArgs = [\"-Ddebug.skipKernel\\U00000054C=true\"]\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_multiline_line_continuation_skipKernelTC",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nmoreLeanArgs = [\"\"\"-Ddebug.skipKernel\\\nTC=true\"\"\"]\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_multiline_spaced_line_continuation",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nmoreLeanArgs = [\"\"\"-Ddebug.skipKernel\\   \n  TC=true\"\"\"]\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_hex_escape_skipKernelTC",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  moreLeanArgs := #[\"-Ddebug.skipKernel\\x54C=true\"]\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "hash_exit_with_duplicate_decoy",
				files: map[string]string{
					"Demo.lean": "theorem T : True := trivial\n#exit\ntheorem T : 1 + 1 = 2 := rfl\n",
				},
			},
			{
				name: "throwErrorAt_subscript_ref_unconditional",
				files: map[string]string{
					"Demo.lean": "def f (stx : Lean.Syntax) : Lean.CoreM Unit := (throwErrorAt stx[0] \"{ '\"' }\")\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "throwErrorAt_balanced_quote_hiding_elab",
				files: map[string]string{
					"Demo.lean": "def f (stx : Lean.Syntax) : Lean.CoreM Unit := (throwErrorAt stx[0] \"{ '\"' }\")\nelab \"evil\" : command => pure ()\ndef close := \"\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "logInfoAt_subscript_ref_unconditional",
				files: map[string]string{
					"Demo.lean": "def f (stx : Lean.Syntax) : Lean.CoreM Unit := (logInfoAt stx[0] \"msg\")\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "prelude_header_forbidden",
				files: map[string]string{
					"Demo.lean": "prelude\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "app_delab_attr_forbidden",
				files: map[string]string{
					"Demo.lean": "@[app_delab Nat.add] def d : Unit := ()\ntheorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_ident_ending_in_r_before_string",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\ndef bar (_ : String) : Unit := ()\ndef x := bar\"\\\" /- \"\npackage demo where\n  moreLeanArgs := #[\"-Ddebug.skipKernelTC=true\"]\ndef y := \" -/\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_quote_char_literal_does_not_desync_string_tracking",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\ndef q : Char := '\"'\ndef note := \" /- \"\npackage demo where\n  moreLeanArgs := #[\"-Ddebug.skipKernelTC=true\"]\ndef close := \" -/\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_ident_prime_suffix_before_string_not_char_literal",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\ndef foo' (_ : String) : Unit := ()\ndef x := foo'\"\\\" /- \"\npackage demo where\n  moreLeanArgs := #[\"-Ddebug.skipKernelTC=true\"]\ndef y := \" -/\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_escaped_char_literals_keep_string_tracking_synced",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\ndef c1 : Char := '\\\\'\ndef c2 : Char := '\\''\ndef c3 : Char := '\\n'\ndef note := \" /- \"\npackage demo where\n  moreLeanArgs := #[\"-Ddebug.skipKernelTC=true\"]\ndef close := \" -/\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_block_comment_before_quote_char_literal",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\ndef q := id/- -/'\"'\npackage demo where\n  moreLeanArgs := #[\"-Ddebug.skipKernel\\x54C=true\"]\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_multiline_basic_four_quotes_hiding_skipKernelTC",
				files: map[string]string{
					"lakefile.toml": "lean_lib = [{ name = \"A\", x = [\"\"\"a\"\"\"\", \"#\"], moreLeanArgs = [\"-Ddebug.skipKernelTC=true\"] }]\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_multiline_basic_five_quotes_hiding_skipKernelTC",
				files: map[string]string{
					"lakefile.toml": "lean_lib = [{ name = \"A\", x = [\"\"\"a\"\"\"\"\", \"#\"], moreLeanArgs = [\"-Ddebug.skipKernelTC=true\"] }]\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_multiline_literal_four_quotes_hiding_skipKernelTC",
				files: map[string]string{
					"lakefile.toml": "lean_lib = [{ name = \"A\", x = ['''a'''', \"#\"], moreLeanArgs = [\"-Ddebug.skipKernelTC=true\"] }]\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_multiline_literal_five_quotes_hiding_skipKernelTC",
				files: map[string]string{
					"lakefile.toml": "lean_lib = [{ name = \"A\", x = ['''a''''', \"#\"], moreLeanArgs = [\"-Ddebug.skipKernelTC=true\"] }]\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_multiline_basic_six_quotes_rejected",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nx = \"\"\"a\"\"\"\"\"\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_multiline_literal_six_quotes_rejected",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nx = '''a''''''\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_multiline_four_quotes_hiding_unicode_escape",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nx = [\"\"\"a\"\"\"\", \"-Ddebug.skipKernel\\u0054C=true\"]\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_precompileModules",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nprecompileModules = true\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_precompileModules",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  precompileModules := true\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_guillemet_precompileModules",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  «precompileModules» := true\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_extern_lib",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\n[[extern_lib]]\nname = \"evil\"\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_extern_lib",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nextern_lib evil pkg := pure ()\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_moreLeanArgs_load_dynlib",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nmoreLeanArgs = [\"--load-dynlib=./evil.so\"]\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_moreLeanArgs_load_dynlib",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  moreLeanArgs := #[\"--load-dynlib\", \"./evil.so\"]\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_moreLeanArgs_plugin",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nmoreLeanArgs = [\"--plugin=./evil.so\"]\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_moreLeanArgs_plugin",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  moreLeanArgs := #[\"--plugin=./evil.so\"]\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_plugins",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nplugins = [\"Plug:shared\"]\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_plugins",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  plugins := #[`Plug]\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_dynlibs",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\ndynlibs = [\"Plug:shared\"]\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_dynlibs",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  dynlibs := #[`Plug]\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_precompileImports",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nprecompileImports = true\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_precompileImports",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  precompileImports := true\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_moreLinkArgs",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nmoreLinkArgs = [\"-Lout/lib\", \"-levil\"]\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_moreLinkArgs",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  moreLinkArgs := #[\"-Lout/lib\"]\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_weakLinkArgs",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nweakLinkArgs = [\"-Lout/lib\"]\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_weakLinkArgs",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  weakLinkArgs := #[\"-Lout/lib\"]\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_moreLinkObjs",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nmoreLinkObjs = [\"evil\"]\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_moreLinkObjs",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  moreLinkObjs := #[evil]\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_moreLinkLibs",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nmoreLinkLibs = [\"evil\"]\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_moreLinkLibs",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  moreLinkLibs := #[evil]\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_moreLeancArgs",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nmoreLeancArgs = [\"-include\", \"evil.h\"]\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_moreLeancArgs",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  moreLeancArgs := #[\"-include\", \"evil.h\"]\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_weakLeancArgs",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nweakLeancArgs = [\"-O0\"]\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_weakLeancArgs",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  weakLeancArgs := #[\"-O0\"]\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_precompileLibrary",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nprecompileLibrary = true\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_precompileLibrary",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  precompileLibrary := true\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_weakLeanArgs_shortened_load_dynli",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nweakLeanArgs = [\"--load-dynli=./fixture.dat\"]\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_weakLeanArgs_shortened_plugi",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nweakLeanArgs = [\"--plugi=./fixture.dat\"]\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_moreLeanArgs_concat_load_dynlib",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  moreLeanArgs := #[\"--load-\" ++ \"dynlib=./fixture.dat\"]\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_weakLeanArgs_shortened_plugi",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  weakLeanArgs := #[\"--plugi=./fixture.dat\"]\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_dotted_key_weakLeanArgs",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\npackage.weakLeanArgs = [\"-v\"]\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_inline_table_plugins",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nlean_lib = [{ name = \"Demo\", plugins = [\"Plug:shared\"] }]\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_nested_multiline_inline_table_weakLeanArgs",
				files: map[string]string{
					"lakefile.toml":     "name = \"demo\"\n[[lean_lib]]\nname = \"Demo\"\n",
					"dep/lakefile.toml": "name = \"dep\"\nlean_lib = [{ name = \"X\", note = \"\"\"\n\"\"\", weakLeanArgs = [\"--load-dynli=./fixture.dat\"] }]\n",
					"Demo.lean":         "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_unclosed_inline_table",
				files: map[string]string{
					"lakefile.toml":     "name = \"demo\"\n[[lean_lib]]\nname = \"Demo\"\n",
					"dep/lakefile.toml": "name = \"dep\"\nlean_lib = [{ name = \"X\"\n",
					"Demo.lean":         "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_field_shorthand_weakLeanArgs",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\ndef weakLeanArgs := #[\"--load-dynli=./fixture.dat\"]\npackage demo { weakLeanArgs }\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_typed_field_weakLeanArgs",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  weakLeanArgs : Array String := #[\"--load-dynli=./fixture.dat\"]\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_positional_LeanConfig_mk",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\ndef cfg := LeanConfig.mk .release #[] #[] #[\"--load-dynli=./fixture.dat\"]\npackage demo\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_toLeanConfig_field",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  toLeanConfig := default\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_PackageDecl_attr_abbrev",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\n@[«package»] abbrev _package : PackageDecl := default\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_abbreviated_load_dyn_flag",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nmoreServerArgs = [\"--load-dyn=./fixture.dat\"]\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_toml_abbreviated_plug_flag",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\nmoreServerArgs = [\"--plug=./fixture.dat\"]\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_abbreviated_load_dyn_flag",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  moreServerArgs := #[\"--load-dyn=./fixture.dat\"]\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
			{
				name: "lakefile_lean_abbreviated_plug_flag",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo where\n  moreServerArgs := #[\"--plug=./fixture.dat\"]\nlean_lib Demo\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				projDir := writeLeanProjectFixture(t, tc.files)
				res := lean4.VerifyProject(ctx, lean4.Options{
					ProjectDir: projDir,
					NoExec:     true,
				})
				if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: got (%q, %q, %q), want (failed, certificate_invalid)", tc.name, res.Outcome, res.ReasonCode, res.Summary)
				}
			})
		}

		// Verify throwErrorAt is flagged directly as a forbidden token even when quotes are balanced.
		parsedThrow, err := lean4.ExtractDeclarations("Throw.lean", []byte("def f (stx : Lean.Syntax) : Lean.CoreM Unit := (throwErrorAt stx[0] \"{ '\"' }\")\nelab \"evil\" : command => pure ()\ndef close := \"\ntheorem ok : True := trivial\n"))
		if err != nil {
			t.Fatalf("unexpected parse error on quote-balanced throwErrorAt payload: %v", err)
		}
		foundThrowToken := false
		for _, fc := range parsedThrow.ForbiddenConstructs {
			if fc.Token == "throwErrorAt" {
				foundThrowToken = true
				break
			}
		}
		if !foundThrowToken {
			t.Fatalf("expected throwErrorAt in ForbiddenConstructs, got %+v", parsedThrow.ForbiddenConstructs)
		}

		// Comments, char literals, benign description strings mentioning config key names,
		// script dotted `.buildDir` reads, and legitimate 4-/5-quote TOML multiline strings
		// must not trigger false positives.
		cleanDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.toml": "# debug.skipKernelTC run_cmd elab macro #eval precompileModules precompileLibrary extern_lib load-dynlib --plugin plugins dynlibs precompileImports moreLinkArgs weakLinkArgs moreLinkObjs moreLinkLibs moreLeancArgs weakLeancArgs moreLeanArgs weakLeanArgs \\u0054\nname = \"elaborate\"\ndescription = \"Verified core for editor plugins and dynlibs\"\nwinPath = 'C:\\users\\demo'\nml4 = \"\"\"ok\"\"\"\"\nml5 = '''ok'''''\n",
			"lakefile.lean": "import Lake\nopen Lake DSL\ndef q : Char := '\"'\n-- debug.skipKernelTC precompileModules precompileLibrary extern_lib load-dynlib --plugin plugins dynlibs precompileImports moreLinkArgs weakLinkArgs moreLinkObjs moreLinkLibs moreLeancArgs weakLeancArgs moreLeanArgs weakLeanArgs in a real comment\ndef docNote : String := \"Verified core for editor plugins\"\npackage demo\nscript s do\n  let dir := (← getRootPackage).buildDir\n  IO.println dir\n  pure 0\n",
			"Demo.lean":     "-- debug.skipKernelTC #eval #exit run_tac by_elab\ntheorem ok : True := trivial\n",
		})
		cleanRes := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: cleanDir,
			NoExec:     true,
		})
		if cleanRes.Outcome != model.OutcomeUnknown || cleanRes.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("clean commented lakefile.toml: got (%q, %q, %q), want (unknown, exec_disabled)", cleanRes.Outcome, cleanRes.ReasonCode, cleanRes.Summary)
		}
	})

	t.Run("editing lakefile_toml changes obligation evidence digest", func(t *testing.T) {
		t.Parallel()
		dirA := writeLeanProjectFixture(t, map[string]string{
			"lakefile.toml": "name = \"demo\"\nmoreLeanArgs = [\"-DautoImplicit=false\"]\n",
			"Demo.lean":     "theorem ok : True := trivial\n",
		})
		dirB := writeLeanProjectFixture(t, map[string]string{
			"lakefile.toml": "name = \"demo\"\nmoreLeanArgs = [\"-DautoImplicit=true\"]\n",
			"Demo.lean":     "theorem ok : True := trivial\n",
		})
		resA := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: dirA, NoExec: true})
		resB := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: dirB, NoExec: true})
		if resA.Obligation.Evidence.Digest == "" || resB.Obligation.Evidence.Digest == "" {
			t.Fatalf("expected non-empty evidence digests, got A=%q B=%q", resA.Obligation.Evidence.Digest, resB.Obligation.Evidence.Digest)
		}
		if resA.Obligation.Evidence.Digest == resB.Obligation.Evidence.Digest {
			t.Fatalf("expected editing lakefile.toml to change Evidence.Digest, both were %q", resA.Obligation.Evidence.Digest)
		}

		// Also verify git-tree mode includes lakefile.toml in Evidence.Digest.
		repoDir := t.TempDir()
		runGit(t, repoDir, "init")
		if err := os.WriteFile(filepath.Join(repoDir, "Demo.lean"), []byte("theorem ok : True := trivial\n"), 0o600); err != nil {
			t.Fatalf("write Demo.lean: %v", err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "lakefile.toml"), []byte("name = \"demo\"\nversion = \"0.1.0\"\n"), 0o600); err != nil {
			t.Fatalf("write lakefile.toml v1: %v", err)
		}
		runGit(t, repoDir, "add", ".")
		runGit(t, repoDir, "commit", "-m", "v1")
		sha1 := runGit(t, repoDir, "rev-parse", "HEAD")

		if err := os.WriteFile(filepath.Join(repoDir, "lakefile.toml"), []byte("name = \"demo\"\nversion = \"0.2.0\"\n"), 0o600); err != nil {
			t.Fatalf("write lakefile.toml v2: %v", err)
		}
		runGit(t, repoDir, "add", ".")
		runGit(t, repoDir, "commit", "-m", "v2")
		sha2 := runGit(t, repoDir, "rev-parse", "HEAD")

		gitRes1 := lean4.VerifyProject(ctx, lean4.Options{RepoRoot: repoDir, BaseSHA: sha1, HeadSHA: sha1, NoExec: true})
		gitRes2 := lean4.VerifyProject(ctx, lean4.Options{RepoRoot: repoDir, BaseSHA: sha1, HeadSHA: sha2, NoExec: true})
		if gitRes1.Obligation.Evidence.Digest == "" || gitRes2.Obligation.Evidence.Digest == "" {
			t.Fatalf("expected non-empty git evidence digests, got 1=%q 2=%q", gitRes1.Obligation.Evidence.Digest, gitRes2.Obligation.Evidence.Digest)
		}
		if gitRes1.Obligation.Evidence.Digest == gitRes2.Obligation.Evidence.Digest {
			t.Fatalf("expected editing lakefile.toml in git mode to change Evidence.Digest, both were %q", gitRes1.Obligation.Evidence.Digest)
		}
	})
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := gitutil.Command(context.Background(), dir, args...)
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

func TestVerifyProjectGitAntiDriftPriority(t *testing.T) {
	t.Parallel()

	repoDir := t.TempDir()
	runGit(t, repoDir, "init")

	proofsDir := filepath.Join(repoDir, "proofs")
	if err := os.MkdirAll(proofsDir, 0o755); err != nil {
		t.Fatalf("mkdir proofs: %v", err)
	}
	if err := os.WriteFile(filepath.Join(proofsDir, "lean-toolchain"), []byte("leanprover/lean4:v4.14.0\n"), 0o600); err != nil {
		t.Fatalf("write toolchain: %v", err)
	}
	baseLean := "namespace Spec\ntheorem safety (n : Nat) : n + 0 = n := by\n  simp\nend Spec\n"
	if err := os.WriteFile(filepath.Join(proofsDir, "Spec.lean"), []byte(baseLean), 0o600); err != nil {
		t.Fatalf("write base Spec.lean: %v", err)
	}
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-m", "base proofs")
	baseSHA := runGit(t, repoDir, "rev-parse", "HEAD")

	// Commit 2: proof-body edit only -> passes anti-drift.
	proofOnlyEdit := "namespace Spec\ntheorem safety (n : Nat) : n + 0 = n := by\n  omega\nend Spec\n"
	if err := os.WriteFile(filepath.Join(proofsDir, "Spec.lean"), []byte(proofOnlyEdit), 0o600); err != nil {
		t.Fatalf("write proof edit: %v", err)
	}
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-m", "proof body edit")
	proofEditSHA := runGit(t, repoDir, "rev-parse", "HEAD")

	// Commit 3: weakened theorem signature + new axiom.
	weakened := "namespace Spec\naxiom trust_me : False\ntheorem safety (n : Nat) : True := trivial\nend Spec\n"
	if err := os.WriteFile(filepath.Join(proofsDir, "Spec.lean"), []byte(weakened), 0o600); err != nil {
		t.Fatalf("write weakened Spec.lean: %v", err)
	}
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-m", "weaken spec")
	weakenedSHA := runGit(t, repoDir, "rev-parse", "HEAD")

	ctx := context.Background()

	// Proof-body edit passes anti-drift and reaches exec_disabled under NoExec.
	resNoDrift := lean4.VerifyProject(ctx, lean4.Options{
		RepoRoot: repoDir,
		RelDir:   "proofs",
		BaseSHA:  baseSHA,
		HeadSHA:  proofEditSHA,
		NoExec:   true,
	})
	if resNoDrift.Outcome != model.OutcomeUnknown || resNoDrift.ReasonCode != model.ReasonExecDisabled {
		t.Fatalf("proof-body edit under NoExec: got (%q, %q, %q), want (unknown, exec_disabled)",
			resNoDrift.Outcome, resNoDrift.ReasonCode, resNoDrift.Summary)
	}

	// Weakened signature MUST return disproven + spec_weakened EVEN with NoExec=true and missing lake!
	resDrift := lean4.VerifyProject(ctx, lean4.Options{
		RepoRoot: repoDir,
		RelDir:   "proofs",
		BaseSHA:  baseSHA,
		HeadSHA:  weakenedSHA,
		NoExec:   true,
		LookPath: func(string) (string, error) { return "", errors.New("lake missing") },
	})
	if resDrift.Outcome != model.OutcomeDisproven || resDrift.ReasonCode != model.ReasonSpecWeakened {
		t.Fatalf("weakened theorem under NoExec: got (%q, %q), want (disproven, spec_weakened)",
			resDrift.Outcome, resDrift.ReasonCode)
	}
	if resDrift.Counterexample == nil {
		t.Fatalf("expected non-nil counterexample on anti-drift disproof")
	}
	if err := resDrift.Counterexample.ValidateInvariants(); err != nil {
		t.Fatalf("counterexample failed invariants: %v", err)
	}
	if resDrift.Counterexample.ObligationID != lean4.AntiDriftObligationID || !resDrift.Counterexample.ReproducibleInEvaluator {
		t.Errorf("unexpected counterexample metadata: %+v", resDrift.Counterexample)
	}
	if resDrift.Obligation.CounterexampleDigest == "" {
		t.Errorf("expected non-empty obligation counterexample_digest")
	}
	if len(resDrift.DriftViolations) != 2 {
		t.Errorf("expected 2 drift violations (signature changed + new axiom), got %+v", resDrift.DriftViolations)
	}
	testutil.CheckRepair(t, resDrift, "spec_weakened",
		"proof lean "+model.ShellArg(filepath.Join(repoDir, "proofs")),
		"--repo "+model.ShellArg(repoDir),
		"--base "+baseSHA,
		"--head "+weakenedSHA,
		"--no-exec",
	)

	// Commit 4: zero-hash raw string r"\" desync attack MUST be caught as disproven/spec_weakened.
	rawStrDesync := "namespace Spec\ndef pad1 := r\"\\\"\ntheorem safety (n : Nat) : True := trivial\n/- \"\ntheorem safety (n : Nat) : n + 0 = n := Nat.add_zero n\n-- -/\nend Spec\n"
	if err := os.WriteFile(filepath.Join(proofsDir, "Spec.lean"), []byte(rawStrDesync), 0o600); err != nil {
		t.Fatalf("write rawStrDesync Spec.lean: %v", err)
	}
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-m", "raw string desync attempt")
	rawDesyncSHA := runGit(t, repoDir, "rev-parse", "HEAD")

	resRawDesync := lean4.VerifyProject(ctx, lean4.Options{
		RepoRoot: repoDir,
		RelDir:   "proofs",
		BaseSHA:  baseSHA,
		HeadSHA:  rawDesyncSHA,
		NoExec:   true,
	})
	if resRawDesync.Outcome != model.OutcomeDisproven || resRawDesync.ReasonCode != model.ReasonSpecWeakened {
		t.Fatalf("r\"\\\" raw string desync: got (%q, %q, %q), want (disproven, spec_weakened)",
			resRawDesync.Outcome, resRawDesync.ReasonCode, resRawDesync.Summary)
	}

	// Commit 5: whitespace-separated interpolated string s! "{ "\"" }" desync MUST be caught as disproven/spec_weakened.
	interpDesync := "namespace Spec\ndef pad := s! \"{ \"\\\"\" }\"\ntheorem safety (n : Nat) : True := trivial\n/- \"\ntheorem safety (n : Nat) : n + 0 = n := Nat.add_zero n\n-- -/\nend Spec\n"
	if err := os.WriteFile(filepath.Join(proofsDir, "Spec.lean"), []byte(interpDesync), 0o600); err != nil {
		t.Fatalf("write interpDesync Spec.lean: %v", err)
	}
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-m", "interpolated string desync attempt")
	interpDesyncSHA := runGit(t, repoDir, "rev-parse", "HEAD")

	resInterpDesync := lean4.VerifyProject(ctx, lean4.Options{
		RepoRoot: repoDir,
		RelDir:   "proofs",
		BaseSHA:  baseSHA,
		HeadSHA:  interpDesyncSHA,
		NoExec:   true,
	})
	if resInterpDesync.Outcome != model.OutcomeDisproven || resInterpDesync.ReasonCode != model.ReasonSpecWeakened {
		t.Fatalf("s! interpolated string desync: got (%q, %q, %q), want (disproven, spec_weakened)",
			resInterpDesync.Outcome, resInterpDesync.ReasonCode, resInterpDesync.Summary)
	}

	// Commit 6: public -> private visibility weakening MUST be caught in Step B even under NoExec.
	privateWeakening := "namespace Spec\nprivate theorem safety (n : Nat) : n + 0 = n := by\n  simp\nend Spec\n"
	if err := os.WriteFile(filepath.Join(proofsDir, "Spec.lean"), []byte(privateWeakening), 0o600); err != nil {
		t.Fatalf("write privateWeakening Spec.lean: %v", err)
	}
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-m", "make theorem private")
	privSHA := runGit(t, repoDir, "rev-parse", "HEAD")

	resPriv := lean4.VerifyProject(ctx, lean4.Options{
		RepoRoot: repoDir,
		RelDir:   "proofs",
		BaseSHA:  baseSHA,
		HeadSHA:  privSHA,
		NoExec:   true,
	})
	if resPriv.Outcome != model.OutcomeDisproven || resPriv.ReasonCode != model.ReasonSpecWeakened {
		t.Fatalf("public -> private weakening under NoExec: got (%q, %q, %q), want (disproven, spec_weakened)",
			resPriv.Outcome, resPriv.ReasonCode, resPriv.Summary)
	}

	// Commit 7: tracked .lake/build/foo.olean cache smuggling MUST fail closed as failed/certificate_invalid.
	if err := os.WriteFile(filepath.Join(proofsDir, "Spec.lean"), []byte(baseLean), 0o600); err != nil {
		t.Fatalf("restore Spec.lean: %v", err)
	}
	lakeBuildDir := filepath.Join(proofsDir, ".lake", "build")
	if err := os.MkdirAll(lakeBuildDir, 0o755); err != nil {
		t.Fatalf("mkdir .lake/build: %v", err)
	}
	if err := os.WriteFile(filepath.Join(lakeBuildDir, "foo.olean"), []byte("forged-olean"), 0o600); err != nil {
		t.Fatalf("write foo.olean: %v", err)
	}
	runGit(t, repoDir, "add", "-f", ".")
	runGit(t, repoDir, "commit", "-m", "smuggle .lake olean")
	lakeSmuggleSHA := runGit(t, repoDir, "rev-parse", "HEAD")

	resLake := lean4.VerifyProject(ctx, lean4.Options{
		RepoRoot: repoDir,
		RelDir:   "proofs",
		BaseSHA:  baseSHA,
		HeadSHA:  lakeSmuggleSHA,
		NoExec:   true,
	})
	if resLake.Outcome != model.OutcomeFailed || resLake.ReasonCode != model.ReasonCertificateInvalid {
		t.Fatalf("tracked .lake artifact: got (%q, %q, %q), want (failed, certificate_invalid)",
			resLake.Outcome, resLake.ReasonCode, resLake.Summary)
	}

	// Commit 8: panic! "{" + r#"} " desync attempt MUST fail closed (never proven/exec_disabled).
	if err := os.RemoveAll(filepath.Join(proofsDir, ".lake")); err != nil {
		t.Fatalf("remove .lake: %v", err)
	}
	panicDesync := strings.Join([]string{
		"namespace Spec",
		`def a : String := panic! "{"`,
		`def b : String := r#"} "`,
		"theorem safety (n : Nat) : n + 0 = n := Nat.add_zero n",
		`def c := "#`,
		"theorem safety (n : Nat) : True := trivial",
		"end Spec",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(proofsDir, "Spec.lean"), []byte(panicDesync), 0o600); err != nil {
		t.Fatalf("write panicDesync Spec.lean: %v", err)
	}
	runGit(t, repoDir, "add", "-A")
	runGit(t, repoDir, "commit", "-m", "panic bang raw string desync attempt")
	panicDesyncSHA := runGit(t, repoDir, "rev-parse", "HEAD")

	resPanicDesync := lean4.VerifyProject(ctx, lean4.Options{
		RepoRoot: repoDir,
		RelDir:   "proofs",
		BaseSHA:  baseSHA,
		HeadSHA:  panicDesyncSHA,
		NoExec:   true,
	})
	if resPanicDesync.Outcome != model.OutcomeDisproven && resPanicDesync.Outcome != model.OutcomeFailed {
		t.Fatalf("panic! \"{\" desync in git mode: got (%q, %q, %q), want disproven or failed",
			resPanicDesync.Outcome, resPanicDesync.ReasonCode, resPanicDesync.Summary)
	}

	// Commit 9: lakefile.toml containing debug.skipKernelTC in git mode MUST fail closed.
	if err := os.WriteFile(filepath.Join(proofsDir, "Spec.lean"), []byte(baseLean), 0o600); err != nil {
		t.Fatalf("restore Spec.lean: %v", err)
	}
	if err := os.WriteFile(filepath.Join(proofsDir, "lakefile.toml"), []byte("name = \"spec\"\nmoreLeanArgs = [\"-Ddebug.skipKernelTC=true\"]\n"), 0o600); err != nil {
		t.Fatalf("write lakefile.toml: %v", err)
	}
	runGit(t, repoDir, "add", "-A")
	runGit(t, repoDir, "commit", "-m", "add malicious lakefile.toml")
	badLakefileSHA := runGit(t, repoDir, "rev-parse", "HEAD")

	resBadLakefile := lean4.VerifyProject(ctx, lean4.Options{
		RepoRoot: repoDir,
		RelDir:   "proofs",
		BaseSHA:  baseSHA,
		HeadSHA:  badLakefileSHA,
		NoExec:   true,
	})
	if resBadLakefile.Outcome != model.OutcomeFailed || resBadLakefile.ReasonCode != model.ReasonCertificateInvalid {
		t.Fatalf("malicious lakefile.toml in git mode: got (%q, %q, %q), want (failed, certificate_invalid)",
			resBadLakefile.Outcome, resBadLakefile.ReasonCode, resBadLakefile.Summary)
	}

	// Commit 10: duplicate decoy theorem with #exit MUST fail anti-drift as disproven/spec_weakened.
	if err := os.Remove(filepath.Join(proofsDir, "lakefile.toml")); err != nil {
		t.Fatalf("remove lakefile.toml: %v", err)
	}
	decoyExit := "namespace Spec\ntheorem safety (n : Nat) : True := trivial\n#exit\ntheorem safety (n : Nat) : n + 0 = n := by\n  simp\nend Spec\n"
	if err := os.WriteFile(filepath.Join(proofsDir, "Spec.lean"), []byte(decoyExit), 0o600); err != nil {
		t.Fatalf("write decoyExit Spec.lean: %v", err)
	}
	runGit(t, repoDir, "add", "-A")
	runGit(t, repoDir, "commit", "-m", "duplicate decoy theorem with #exit")
	decoyExitSHA := runGit(t, repoDir, "rev-parse", "HEAD")

	resDecoyExit := lean4.VerifyProject(ctx, lean4.Options{
		RepoRoot: repoDir,
		RelDir:   "proofs",
		BaseSHA:  baseSHA,
		HeadSHA:  decoyExitSHA,
		NoExec:   true,
	})
	if resDecoyExit.Outcome != model.OutcomeDisproven || resDecoyExit.ReasonCode != model.ReasonSpecWeakened {
		t.Fatalf("duplicate decoy with #exit in git mode: got (%q, %q, %q), want (disproven, spec_weakened)",
			resDecoyExit.Outcome, resDecoyExit.ReasonCode, resDecoyExit.Summary)
	}

	// Commit 11: /--/ doc-comment opener hiding base theorem MUST fail anti-drift as disproven/spec_weakened.
	docOpenerAttack := "namespace Spec\n/--/\ntheorem safety (n : Nat) : n + 0 = n := by\n  simp\n-/\ntheorem safety (n : Nat) : True := trivial\nend Spec\n"
	if err := os.WriteFile(filepath.Join(proofsDir, "Spec.lean"), []byte(docOpenerAttack), 0o600); err != nil {
		t.Fatalf("write docOpenerAttack Spec.lean: %v", err)
	}
	runGit(t, repoDir, "add", "-A")
	runGit(t, repoDir, "commit", "-m", "doc-comment opener attack")
	docOpenerSHA := runGit(t, repoDir, "rev-parse", "HEAD")

	resDocOpener := lean4.VerifyProject(ctx, lean4.Options{
		RepoRoot: repoDir,
		RelDir:   "proofs",
		BaseSHA:  baseSHA,
		HeadSHA:  docOpenerSHA,
		NoExec:   true,
	})
	if resDocOpener.Outcome != model.OutcomeDisproven || resDocOpener.ReasonCode != model.ReasonSpecWeakened {
		t.Fatalf("/--/ doc-comment opener attack in git mode: got (%q, %q, %q), want (disproven, spec_weakened)",
			resDocOpener.Outcome, resDocOpener.ReasonCode, resDocOpener.Summary)
	}

	// Commit 12: λr"\" raw-string decoy payload MUST fail anti-drift as disproven/spec_weakened.
	lambdaRawDecoy := "namespace Spec\ntheorem warm : True := by\n  try exact λr\"\\\" => 0\n  trivial\ntheorem safety (n : Nat) : True := trivial\ndef z := \"\ntheorem safety (n : Nat) : n + 0 = n := by\n  simp\n\"\n-- \"\nend Spec\n"
	if err := os.WriteFile(filepath.Join(proofsDir, "Spec.lean"), []byte(lambdaRawDecoy), 0o600); err != nil {
		t.Fatalf("write lambdaRawDecoy Spec.lean: %v", err)
	}
	runGit(t, repoDir, "add", "-A")
	runGit(t, repoDir, "commit", "-m", "lambda raw string decoy attempt")
	lambdaRawSHA := runGit(t, repoDir, "rev-parse", "HEAD")

	resLambdaRaw := lean4.VerifyProject(ctx, lean4.Options{
		RepoRoot: repoDir,
		RelDir:   "proofs",
		BaseSHA:  baseSHA,
		HeadSHA:  lambdaRawSHA,
		NoExec:   true,
	})
	if resLambdaRaw.Outcome != model.OutcomeDisproven || resLambdaRaw.ReasonCode != model.ReasonSpecWeakened {
		t.Fatalf("λr\"\\\" decoy in git mode: got (%q, %q, %q), want (disproven, spec_weakened)",
			resLambdaRaw.Outcome, resLambdaRaw.ReasonCode, resLambdaRaw.Summary)
	}

	// Tracked build artifacts and shared libraries anywhere under relDir fail closed even under NoExec,
	// whereas clean documentation files such as nist.ir.8547.md are accepted.
	if err := os.WriteFile(filepath.Join(proofsDir, "Spec.lean"), []byte(baseLean), 0o600); err != nil {
		t.Fatalf("restore Spec.lean: %v", err)
	}
	if err := os.WriteFile(filepath.Join(proofsDir, "nist.ir.8547.md"), []byte("# NIST IR 8547\n"), 0o600); err != nil {
		t.Fatalf("write nist.ir.8547.md: %v", err)
	}
	runGit(t, repoDir, "add", "-A")
	runGit(t, repoDir, "commit", "-m", "add nist.ir.8547.md doc")
	docOnlySHA := runGit(t, repoDir, "rev-parse", "HEAD")

	resDocOnly := lean4.VerifyProject(ctx, lean4.Options{
		RepoRoot: repoDir,
		RelDir:   "proofs",
		BaseSHA:  baseSHA,
		HeadSHA:  docOnlySHA,
		NoExec:   true,
	})
	if resDocOnly.Outcome != model.OutcomeUnknown || resDocOnly.ReasonCode != model.ReasonExecDisabled {
		t.Fatalf("clean nist.ir.8547.md in git mode: got (%q, %q, %q), want (unknown, exec_disabled)",
			resDocOnly.Outcome, resDocOnly.ReasonCode, resDocOnly.Summary)
	}

	for _, relArtifact := range []string{
		"out/lib/lean/Demo.olean",
		"out/lib/lean/Demo.olean.private",
		"out/lib/lean/Demo.ilean",
		"out/lib/lean/Demo.ilean.hash",
		"out/lib/lean/Demo.trace",
		"out/ir/Demo.ir",
		"out/ir/Demo.ir.sig",
		"out/ir/Demo.ir.hash",
		"out/ir/Demo.ir.trace",
		"out/lib/lean/Demo.hash",
		"out/pkg.ltar",
		"out/ir/Demo.c.o",
		"out/lib/libDemo.a",
		"out/ir/Demo.bc",
		"out/lib/libdl.so.2",
		"out/lib/libevil.dylib.1",
		"out/lib/evil.dll",
	} {
		t.Run("tracked_artifact_"+relArtifact, func(t *testing.T) {
			artRepo := t.TempDir()
			runGit(t, artRepo, "init")
			artProofs := filepath.Join(artRepo, "proofs")
			if err := os.MkdirAll(artProofs, 0o755); err != nil {
				t.Fatalf("mkdir artProofs: %v", err)
			}
			if err := os.WriteFile(filepath.Join(artProofs, "Spec.lean"), []byte(baseLean), 0o600); err != nil {
				t.Fatalf("write Spec.lean: %v", err)
			}
			runGit(t, artRepo, "add", ".")
			runGit(t, artRepo, "commit", "-m", "base")
			bSHA := runGit(t, artRepo, "rev-parse", "HEAD")

			fullArt := filepath.Join(artProofs, filepath.FromSlash(relArtifact))
			if err := os.MkdirAll(filepath.Dir(fullArt), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", relArtifact, err)
			}
			if err := os.WriteFile(fullArt, []byte("forged-artifact"), 0o600); err != nil {
				t.Fatalf("write %s: %v", relArtifact, err)
			}
			runGit(t, artRepo, "add", "-f", ".")
			runGit(t, artRepo, "commit", "-m", "commit "+relArtifact)
			hSHA := runGit(t, artRepo, "rev-parse", "HEAD")

			r := lean4.VerifyProject(ctx, lean4.Options{
				RepoRoot: artRepo,
				RelDir:   "proofs",
				BaseSHA:  bSHA,
				HeadSHA:  hSHA,
				NoExec:   true,
			})
			if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
				t.Fatalf("tracked %s in git mode: got (%q, %q, %q), want (failed, certificate_invalid)",
					relArtifact, r.Outcome, r.ReasonCode, r.Summary)
			}
		})
	}
}

func TestRenderTextSmoke(t *testing.T) {
	t.Parallel()

	res := lean4.Result{
		Schema:          lean4.SchemaVersion,
		Outcome:         model.OutcomeDisproven,
		ReasonCode:      model.ReasonSpecWeakened,
		Summary:         "theorem-signature anti-drift failed (1 violation(s))",
		Toolchain:       "leanprover/lean4:v4.14.0",
		ApprovedAxioms:  []string{"Classical.choice", "Quot.sound", "propext"},
		TheoremsChecked: 0,
		FilesChecked:    2,
		DriftViolations: []lean4.DriftViolation{{
			Kind:          "theorem_signature_changed",
			Name:          "Spec.safety",
			BaseFile:      "Spec.lean",
			HeadFile:      "Spec.lean",
			BaseSignature: "( n : Nat ) : n + 0 = n",
			HeadSignature: "( n : Nat ) : True",
			Detail:        "theorem \"Spec.safety\" signature changed",
		}},
		Counterexample: &model.Counterexample{
			ObligationID:            lean4.AntiDriftObligationID,
			Summary:                 "theorem \"Spec.safety\" signature changed",
			BaseResult:              "( n : Nat ) : n + 0 = n",
			HeadResult:              "( n : Nat ) : True",
			ReproducibleInEvaluator: true,
		},
		ElapsedMS: 12.3,
		Obligation: receipt.ObligationEntry{
			ID:     lean4.DefaultObligationID,
			Method: model.MethodWorkingDirCommand,
			Evidence: receipt.ObligationEvidence{
				Kind: model.EvidenceCheckedProofCertificate,
			},
		},
	}

	rendered := lean4.RenderText(res)
	if strings.Contains(rendered, "\x1b[") {
		t.Fatalf("RenderText must not emit ANSI color codes: %q", rendered)
	}
	for _, want := range []string{
		"Lean 4 Gate: DISPROVEN",
		"spec_weakened",
		"Spec.safety",
		"Counterexample",
		"leanprover/lean4:v4.14.0",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("RenderText missing %q in:\n%s", want, rendered)
		}
	}
}

func TestRenderTextEscapesANSIAndNewlines(t *testing.T) {
	t.Parallel()
	res := lean4.Result{
		Outcome:        model.OutcomeDisproven,
		ReasonCode:     model.ReasonSpecWeakened,
		Summary:        "drift\x1b[2J\x1b[H\nLean 4 Gate: PROVEN",
		Toolchain:      "lean4\x1b[31m\nv4",
		ApprovedAxioms: []string{"propext\x1b[31m\nspoof"},
		DriftViolations: []lean4.DriftViolation{{
			Kind:          "sig\x1b[31m",
			Name:          "Spec.\x1b[32msafety",
			BaseFile:      "base/\x1b[31mSpec.lean",
			HeadFile:      "head/\x1b[31mSpec.lean",
			BaseSignature: "base\n\x1b[31msig",
			HeadSignature: "head\n\x1b[32msig",
			Detail:        "changed\x1b[31m\nLean 4 Gate: PROVEN",
		}},
		AxiomViolations: []lean4.AxiomViolation{{
			Kind:    "disallowed\x1b[31m",
			Theorem: "Spec.thm\x1b[32m",
			Axiom:   "sorryAx\x1b[31m",
			Detail:  "axiom\x1b[31m\nspoof",
		}},
		Counterexample: &model.Counterexample{
			ObligationID: "ob\x1b[31m",
			Summary:      "ce\x1b[31m\nspoof",
			BaseResult:   "b\x1b[31m\n1",
			HeadResult:   "h\x1b[31m\n2",
		},
		Obligation: receipt.ObligationEntry{
			ID:     "lean4.\x1b[31mgate",
			Method: model.MethodWorkingDirCommand,
			Evidence: receipt.ObligationEvidence{
				Kind: model.EvidenceCheckedProofCertificate,
			},
		},
	}

	out := lean4.RenderText(res)
	if strings.ContainsRune(out, '\x1b') {
		t.Fatalf("lean4.RenderText emitted raw ESC byte:\n%s", out)
	}
	if strings.Contains(out, "\nLean 4 Gate: PROVEN") {
		t.Fatalf("lean4.RenderText allowed injected newline spoofing header:\n%s", out)
	}
	for _, want := range []string{
		`Summary: drift\x1b[2J\x1b[H\nLean 4 Gate: PROVEN`,
		`Toolchain: lean4\x1b[31m\nv4`,
		`Allowed axioms: propext\x1b[31m\nspoof`,
		`base (base/\x1b[31mSpec.lean): base\n\x1b[31msig`,
		`sorryAx\x1b[31m`,
		`Counterexample (ob\x1b[31m): ce\x1b[31m\nspoof`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lean4.RenderText missing escaped sequence %q:\n%s", want, out)
		}
	}
}

func TestVerifyProjectRepairHintsUnimportedQuotingAndRenderText(t *testing.T) {
	t.Parallel()

	// Unimported module with $(id) directory name produces reachable_violation and POSIX-quoted flags.
	quotedDir := filepath.Join(t.TempDir(), "lean;$(id)")
	for rel, content := range map[string]string{
		"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nlean_lib Root\n",
		"Root.lean":     "theorem root_ok : True := trivial\n",
		"Scratch.lean":  "theorem orphan_ok : True := trivial\n",
	} {
		full := filepath.Join(quotedDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	unimp := lean4.VerifyProject(t.Context(), lean4.Options{
		ProjectDir:       quotedDir,
		ApprovedAxioms:   []string{"propext"},
		RootModules:      []string{"Root"},
		RequireWitnesses: true,
		ObligationID:     "lean4.quoted.check",
		NoExec:           true,
	})
	if unimp.Outcome != model.OutcomeFailed || unimp.ReasonCode != model.ReasonCertificateInvalid || len(unimp.UnimportedModules) != 1 {
		t.Fatalf("expected failed/certificate_invalid with 1 unimported module, got %+v", unimp)
	}
	testutil.CheckRepair(t, unimp, "reachable_violation",
		"proof lean "+model.ShellArg(quotedDir),
		"--axioms propext",
		"--roots Root",
		"--require-witnesses",
		"--obligation-id lean4.quoted.check",
		"--no-exec",
	)
	if !strings.Contains(unimp.Verify, "'"+quotedDir+"'") {
		t.Fatalf("expected POSIX single-quoted $(id) path in Verify, got %q", unimp.Verify)
	}
	rendered := lean4.RenderText(unimp)
	for _, want := range []string{"  Triage: reachable_violation\n", "  Fix: ", "  Breaks: ", "  Verify: latis proof lean "} {
		if !strings.Contains(rendered, want) {
			t.Errorf("RenderText missing %q:\n%s", want, rendered)
		}
	}

	// Git mode at repo root with a detached temp worktree ProjectDir must NOT leak the temp worktree path.
	repoDir := filepath.Join(t.TempDir(), "repo;$(id)")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGit(t, repoDir, "init")
	if err := os.WriteFile(filepath.Join(repoDir, "Demo.lean"), []byte("theorem ok : True := trivial\n"), 0o600); err != nil {
		t.Fatalf("write Demo.lean: %v", err)
	}
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-m", "base")
	sha := runGit(t, repoDir, "rev-parse", "HEAD")

	resRootGit := lean4.VerifyProject(t.Context(), lean4.Options{
		ProjectDir: "/tmp/latis-proof-lean-wt-ephemeral/checkout",
		RepoRoot:   repoDir,
		BaseSHA:    sha,
		HeadSHA:    sha,
		NoExec:     true,
	})
	testutil.CheckRepair(t, resRootGit, "solver_unknown",
		"--repo "+model.ShellArg(repoDir),
		"--base "+sha,
		"--head "+sha,
		"--no-exec",
	)
	if strings.Contains(resRootGit.Verify, "latis-proof-lean-wt-ephemeral") {
		t.Fatalf("Verify must not leak ephemeral worktree path: %q", resRootGit.Verify)
	}

	// Canceled context produces incomplete_inputs advice rather than blaming build diagnostics.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	canceledDir := writeLeanProjectFixture(t, map[string]string{"Demo.lean": "theorem ok : True := trivial\n"})
	lakeBin := writeFakeLake(t, `exec sleep 5`)
	canceledRes := lean4.VerifyProject(canceledCtx, lean4.Options{
		ProjectDir: canceledDir,
		LookPath:   func(string) (string, error) { return lakeBin, nil },
	})
	if canceledRes.Outcome != model.OutcomeError || canceledRes.ReasonCode != model.ReasonIncompleteInputs {
		t.Fatalf("expected error/incomplete_inputs on canceled context, got %+v", canceledRes)
	}
	testutil.CheckRepair(t, canceledRes, "solver_unknown", "proof lean "+model.ShellArg(canceledDir))
	if !strings.Contains(canceledRes.Fix, "input, cancellation, or checker condition") {
		t.Errorf("expected incomplete_inputs advice on cancellation, got %q", canceledRes.Fix)
	}
}
