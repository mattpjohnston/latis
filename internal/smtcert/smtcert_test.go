package smtcert_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/smtcert"
	"github.com/mattpjohnston/latis/internal/testutil"
)

const (
	validProblem = `; SMT-LIB2 fixture
(set-logic QF_UF)
(declare-sort U 0)
(declare-const a U)
(declare-const |p q| Bool)
(assert (and |p q| (not |p q|))) ; inline comment with parens ()
(check-sat)
`
	validAletheProof = `(assume a1 (and |p q| (not |p q|)))
(step t1 (cl |p q|) :rule and_elim :premises (a1))
(step t2 (cl (not |p q|)) :rule and_elim :premises (a1))
(step t3 (cl) :rule resolution :premises (t1 t2))
`
	validCPCProof = `(declare-const p Bool)
(assume a1 p)
(assume a2 (not p))
(step t1 false :rule contra :premises (a1 a2))
`
)

func TestParseFormat(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw  string
		want smtcert.Format
		ok   bool
	}{
		{"", smtcert.FormatAuto, true},
		{"auto", smtcert.FormatAuto, true},
		{"ALETHE", smtcert.FormatAlethe, true},
		{" cpc ", smtcert.FormatCPC, true},
		{"lrat", "", false},
		{"drat", "", false},
	}
	for _, tc := range cases {
		got, err := smtcert.ParseFormat(tc.raw)
		if tc.ok && (err != nil || got != tc.want) {
			t.Fatalf("ParseFormat(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Fatalf("ParseFormat(%q) expected error, got %q", tc.raw, got)
		}
	}
}

func TestRepairHintsCheckerName(t *testing.T) {
	var opts smtcert.VerifyOptions
	for _, tc := range []struct {
		format  smtcert.Format
		checker string
	}{
		{"", "the SMT proof checker"},
		{smtcert.FormatAuto, "the SMT proof checker"},
		{smtcert.FormatAlethe, "carcara"},
		{smtcert.FormatCPC, "ethos"},
	} {
		hints := opts.RepairHints(model.OutcomeUnknown, model.ReasonCheckerUnavailable, tc.format)
		if !strings.HasPrefix(hints.Fix, "Run "+tc.checker+" in ") {
			t.Errorf("format %q: expected %q in fix %q", tc.format, tc.checker, hints.Fix)
		}
	}
}

func TestVerifySexpTokenizerAndProblemValidation(t *testing.T) {
	t.Parallel()

	t.Run("handles_comments_escaped_strings_and_quoted_symbols", func(t *testing.T) {
		t.Parallel()
		prob := `; comment with (unbalanced parens "and quotes"
(set-logic QF_S)
(declare-const s String)
(declare-const |sym (with) ; chars| String)
(assert (= s "hello ""world"" ; ( ) \"))
(assert (= |sym (with) ; chars| "ok"))
(check-sat) ; trailing comment
`
		res := smtcert.VerifyBytes([]byte(prob), []byte(validAletheProof), smtcert.VerifyOptions{NoExec: true})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected unknown/exec_disabled on valid SMT-LIB2 syntax, got %s/%s: %s", res.Outcome, res.ReasonCode, res.Summary)
		}
		testutil.CheckRepair(t, res, "solver_unknown", "proof smt-cert", "--no-exec")
		if res.AssertCount != 2 || res.StepCount != 3 || res.Format != smtcert.FormatAlethe {
			t.Fatalf("unexpected counts/format: asserts=%d steps=%d format=%q", res.AssertCount, res.StepCount, res.Format)
		}
	})

	t.Run("rejects_malformed_problems", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			prob string
		}{
			{"empty", "   ; only comments\n"},
			{"nul_byte", "(assert true)\x00(check-sat)"},
			{"unclosed_paren", "(assert true\n(check-sat)"},
			{"stray_rparen", "(assert true))(check-sat)"},
			{"unterminated_string", "(assert (= a \"oops))\n(check-sat)"},
			{"unterminated_quoted_symbol", "(assert |unclosed)\n(check-sat)"},
			{"missing_assert", "(declare-const x Int)\n(check-sat)"},
			{"empty_assert_args", "(assert)\n(check-sat)"},
			{"empty_assert_expr", "(assert ())\n(check-sat)"},
			{"missing_check_sat", "(assert (= 1 2))\n"},
			{"check_sat_in_comment", "(assert (= 1 2))\n; (check-sat)\n"},
			{"check_sat_in_string", "(assert (= \"(check-sat)\" \"x\"))\n"},
			{"extra_check_sat_arg", "(assert true)\n(check-sat true)\n"},
			{"assert_after_check_sat", "(assert true)\n(check-sat)\n(assert false)\n"},
			{"decl_after_check_sat", "(assert true)\n(check-sat)\n(declare-const y Int)\n"},
			{"define_const_after_check_sat", "(assert true)\n(check-sat)\n(define-const k Int 1)\n"},
			{"multiple_check_sat", "(assert true)\n(check-sat)\n(check-sat)\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				res := smtcert.VerifyBytes([]byte(tc.prob), []byte(validAletheProof), smtcert.VerifyOptions{NoExec: true})
				if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("case %s: got %s/%s (%s), want failed/certificate_invalid", tc.name, res.Outcome, res.ReasonCode, res.Summary)
				}
			})
		}
	})

	t.Run("rejects_scoped_and_incremental_commands_as_unsupported", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			prob string
		}{
			{"push", "(push 1)\n(assert true)\n(check-sat)\n"},
			{"pop", "(assert true)\n(pop 1)\n(check-sat)\n"},
			{"reset_assertions", "(assert true)\n(reset-assertions)\n(check-sat)\n"},
			{"reset", "(assert true)\n(reset)\n(check-sat)\n"},
			{"check_sat_assuming", "(declare-const p Bool)\n(assert true)\n(check-sat-assuming (p))\n"},
			{"unknown_declare_cmd", "(declare-foo x Int)\n(assert true)\n(check-sat)\n"},
			{"unknown_define_cmd", "(define-bar x Int 1)\n(assert true)\n(check-sat)\n"},
			{"assert_soft_cmd", "(assert-soft true)\n(assert true)\n(check-sat)\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				res := smtcert.VerifyBytes([]byte(tc.prob), []byte(validAletheProof), smtcert.VerifyOptions{NoExec: true})
				if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonUnsupportedSemantics {
					t.Fatalf("case %s: got %s/%s (%s), want unknown/unsupported_semantics", tc.name, res.Outcome, res.ReasonCode, res.Summary)
				}
			})
		}
	})

	t.Run("rejects_excessive_nesting_without_stack_overflow", func(t *testing.T) {
		t.Parallel()
		deep := strings.Repeat("(", 1200) + "x" + strings.Repeat(")", 1200)
		res := smtcert.VerifyBytes([]byte(deep), []byte(validAletheProof), smtcert.VerifyOptions{NoExec: true})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonSolverBudgetExhausted {
			t.Fatalf("expected unknown/solver_budget_exhausted for deep nesting, got %s/%s: %s", res.Outcome, res.ReasonCode, res.Summary)
		}
	})
}

func TestVerifyRejectsTrustHolesAndMalformedProofs(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		format   smtcert.Format
		proof    string
		wantHole bool
	}{
		{
			name:     "alethe_rule_hole",
			proof:    "(assume a1 p)\n(step t1 (cl) :rule hole :premises (a1))\n",
			wantHole: true,
		},
		{
			name:     "alethe_rule_trust",
			proof:    "(assume a1 p)\n(step t1 (cl) :rule trust :premises (a1))\n",
			wantHole: true,
		},
		{
			name:     "alethe_rule_sorry",
			proof:    "(assume a1 p)\n(step t1 (cl) :rule sorry)\n",
			wantHole: true,
		},
		{
			name:     "alethe_rule_oracle",
			proof:    "(assume a1 p)\n(step t1 (cl) :rule oracle)\n",
			wantHole: true,
		},
		{
			name:     "alethe_quoted_pipe_hole",
			proof:    "(assume a1 p)\n(step t1 (cl) :rule |hole|)\n",
			wantHole: true,
		},
		{
			name:     "alethe_quoted_string_trust",
			proof:    "(assume a1 p)\n(step t1 (cl) :rule \"trust\")\n",
			wantHole: true,
		},
		{
			name:     "alethe_trust_prefix_variant",
			proof:    "(assume a1 p)\n(step t1 (cl) :rule trust_fewer_premises)\n",
			wantHole: true,
		},
		{
			name:     "alethe_rule_after_premises",
			proof:    "(assume a1 p)\n(step t1 (cl) :premises (a1) :rule HOLE)\n",
			wantHole: true,
		},
		{
			name:  "alethe_duplicate_rule_keyword",
			proof: "(assume a1 p)\n(step t1 (cl) :rule resolution :rule trust)\n",
		},
		{
			name:     "cpc_trust_command",
			format:   smtcert.FormatCPC,
			proof:    "(assume a1 p)\n(trust t1 false :premises (a1))\n",
			wantHole: true,
		},
		{
			name:     "cpc_hole_command",
			format:   smtcert.FormatCPC,
			proof:    "(hole t1 false)\n",
			wantHole: true,
		},
		{
			name:     "cpc_sorry_step_rule",
			format:   smtcert.FormatCPC,
			proof:    "(assume a1 p)\n(step t1 false :rule sorry)\n",
			wantHole: true,
		},
		{
			name:     "cpc_declare_rule_sorry",
			format:   smtcert.FormatCPC,
			proof:    "(declare-rule bad () :conclusion false :sorry)\n(step t1 false :rule bad)\n",
			wantHole: true,
		},
		{
			name:  "alethe_missing_empty_clause",
			proof: "(assume a1 p)\n(step t1 (cl p) :rule resolution :premises (a1))\n",
		},
		{
			name:  "alethe_final_step_not_empty_clause",
			proof: "(assume a1 p)\n(step t1 (cl) :rule resolution :premises (a1))\n(step t2 (cl p) :rule resolution :premises (t1))\n",
		},
		{
			name:  "alethe_assume_empty_clause_only",
			proof: "(assume a1 (cl))\n",
		},
		{
			name:  "alethe_unclosed_anchor",
			proof: "(anchor :step t1)\n(step t1.t1 (cl) :rule resolution)\n",
		},
		{
			name:   "cpc_missing_false_derivation",
			format: smtcert.FormatCPC,
			proof:  "(declare-const p Bool)\n(assume a1 p)\n(step t1 p :rule refl :premises (a1))\n",
		},
		{
			name:   "cpc_assume_false_only",
			format: smtcert.FormatCPC,
			proof:  "(declare-const p Bool)\n(assume a1 false)\n",
		},
		{
			name:   "cpc_unclosed_assume_push",
			format: smtcert.FormatCPC,
			proof:  "(assume-push a1 p)\n(step t1 false :rule contra)\n",
		},
		{
			name:   "cpc_step_pop_underflow",
			format: smtcert.FormatCPC,
			proof:  "(step-pop t1 false :rule scope)\n",
		},
		{
			name:   "format_mismatch_alethe_as_cpc",
			format: smtcert.FormatCPC,
			proof:  validAletheProof,
		},
		{
			name:   "format_mismatch_cpc_as_alethe",
			format: smtcert.FormatAlethe,
			proof:  validCPCProof,
		},
		{
			name:  "proof_nul_byte",
			proof: "(step t1 (cl) :rule resolution)\x00",
		},
		{
			name:  "proof_unbalanced_paren",
			proof: "(step t1 (cl) :rule resolution",
		},
		{
			name:  "ambiguous_auto_format",
			proof: "(declare-const p Bool)\n(step t1 (cl) :rule resolution)\n",
		},
		{
			name:  "undetected_auto_format",
			proof: "(assume a1 p)\n",
		},
		{
			name:  "alethe_step_missing_rule",
			proof: "(assume a1 p)\n(step t1 (cl) :premises (a1))\n",
		},
		{
			name:   "cpc_step_missing_rule",
			format: smtcert.FormatCPC,
			proof:  "(declare-const p Bool)\n(assume a1 p)\n(step t1 false :premises (a1))\n",
		},
		{
			name:  "alethe_step_empty_rule_name",
			proof: "(assume a1 p)\n(step t1 (cl) :rule \"\")\n",
		},
		{
			name:   "cpc_embedded_reference_forbidden",
			format: smtcert.FormatCPC,
			proof:  "(reference \"/etc/passwd\")\n(step t1 false :rule contra)\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := smtcert.VerifyBytes([]byte(validProblem), []byte(tc.proof), smtcert.VerifyOptions{
				Format: tc.format,
				NoExec: true,
			})
			if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
				t.Fatalf("case %s: got %s/%s (%s), want failed/certificate_invalid", tc.name, res.Outcome, res.ReasonCode, res.Summary)
			}
			testutil.CheckRepair(t, res, "reachable_violation", "--no-exec")
			if tc.wantHole && len(res.TrustHoles) == 0 {
				t.Fatalf("case %s: expected TrustHoles to be populated, got none (%+v)", tc.name, res)
			}
			if res.Obligation.Coverage.CompleteForScope {
				t.Fatalf("case %s: CompleteForScope must be false on failed proof", tc.name)
			}
			if res.Obligation.Evidence.Kind != model.EvidenceReplayableObligation {
				t.Fatalf("case %s: Evidence.Kind = %q, want replayable_obligation", tc.name, res.Obligation.Evidence.Kind)
			}
		})
	}
}

func TestVerifyBaseRefAntiDrift(t *testing.T) {
	t.Parallel()

	base := `(declare-const x Int)
(assert (> x 0))
(assert (< x 10))
(check-sat)
`
	t.Run("comment_and_whitespace_changes_pass_antidrift", func(t *testing.T) {
		t.Parallel()
		head := `; reformatted header
(declare-const x Int)
(assert   (>   x   0) ; inline note
)
(assert (< x 10))
(assert (= x x))
(check-sat)
`
		res := smtcert.VerifyBytes([]byte(head), []byte(validAletheProof), smtcert.VerifyOptions{
			BaseProblem: []byte(base),
			ProblemPath: "proofs/model.smt2",
			NoExec:      true,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected unknown/exec_disabled when assertions preserved, got %s/%s: %s", res.Outcome, res.ReasonCode, res.Summary)
		}
		if len(res.DriftViolations) != 0 || res.Counterexample != nil {
			t.Fatalf("expected no drift violations, got %+v / %+v", res.DriftViolations, res.Counterexample)
		}
	})

	t.Run("deleted_assertion_disproven_even_under_no_exec", func(t *testing.T) {
		t.Parallel()
		head := `(declare-const x Int)
(assert (> x 0))
(check-sat)
`
		res := smtcert.VerifyBytes([]byte(head), []byte(validAletheProof), smtcert.VerifyOptions{
			BaseProblem: []byte(base),
			ProblemPath: "proofs/model.smt2",
			ProofPath:   "a;$(id).alethe", BaseRef: "main",
			NoExec: true,
		})
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected disproven/spec_weakened, got %s/%s: %s", res.Outcome, res.ReasonCode, res.Summary)
		}
		if res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator {
			t.Fatalf("expected reproducible counterexample, got %+v", res.Counterexample)
		}
		testutil.CheckRepair(t, res, "spec_weakened", "--problem proofs/model.smt2", "--proof 'a;$(id).alethe'", "--base main", "--no-exec")
		if res.Counterexample.ObligationID != smtcert.AntiDriftObligationID {
			t.Fatalf("unexpected counterexample obligation ID %q", res.Counterexample.ObligationID)
		}
		if res.Obligation.CounterexampleDigest == "" {
			t.Fatalf("expected CounterexampleDigest populated")
		}
		if len(res.DriftViolations) != 1 || res.DriftViolations[0].Kind != "assertion_removed" {
			t.Fatalf("unexpected drift violations: %+v", res.DriftViolations)
		}
	})

	t.Run("weakened_assertion_disproven_before_no_exec", func(t *testing.T) {
		t.Parallel()
		head := `(declare-const x Int)
(assert (>= x 0))
(assert (< x 10))
(check-sat)
`
		res := smtcert.VerifyBytes([]byte(head), []byte(validAletheProof), smtcert.VerifyOptions{
			BaseProblem: []byte(base),
			ProblemPath: "proofs/model.smt2",
			NoExec:      true,
		})
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected disproven/spec_weakened, got %s/%s: %s", res.Outcome, res.ReasonCode, res.Summary)
		}
		if len(res.DriftViolations) != 1 || res.DriftViolations[0].Kind != "assertion_changed" {
			t.Fatalf("unexpected drift violations: %+v", res.DriftViolations)
		}
	})

	t.Run("deleting_all_assertions_classified_as_spec_weakened", func(t *testing.T) {
		t.Parallel()
		head := "(declare-const x Int)\n(check-sat)\n"
		res := smtcert.VerifyBytes([]byte(head), []byte(validAletheProof), smtcert.VerifyOptions{
			BaseProblem: []byte(base),
			NoExec:      true,
		})
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected disproven/spec_weakened, got %s/%s: %s", res.Outcome, res.ReasonCode, res.Summary)
		}
	})

	t.Run("declaration_definition_logic_and_option_drift_disproven", func(t *testing.T) {
		t.Parallel()
		richBase := `(set-logic QF_LIA)
(set-option :produce-proofs true)
(declare-sort U 0)
(define-sort MyInt () Int)
(declare-const x MyInt)
(define-const limit Int 10)
(declare-fun f (Int) Bool)
(define-fun inv ((v Int)) Bool (> v 0))
(assert (inv x))
(check-sat)
`
		cases := []struct {
			name string
			old  string
			new  string
			kind string
		}{
			{"set_logic_changed", "(set-logic QF_LIA)", "(set-logic ALL)", "declaration_changed"},
			{"set_option_removed", "(set-option :produce-proofs true)\n", "", "declaration_removed"},
			{"declare_sort_removed", "(declare-sort U 0)\n", "", "declaration_removed"},
			{"define_sort_changed", "(define-sort MyInt () Int)", "(define-sort MyInt () Real)", "declaration_changed"},
			{"declare_const_changed", "(declare-const x MyInt)", "(declare-const x Real)", "declaration_changed"},
			{"define_const_changed", "(define-const limit Int 10)", "(define-const limit Int 20)", "declaration_changed"},
			{"declare_fun_changed", "(declare-fun f (Int) Bool)", "(declare-fun f (Real) Bool)", "declaration_changed"},
			{"define_fun_weakened", "(define-fun inv ((v Int)) Bool (> v 0))", "(define-fun inv ((v Int)) Bool (>= v 0))", "declaration_changed"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				head := strings.Replace(richBase, tc.old, tc.new, 1)
				res := smtcert.VerifyBytes([]byte(head), []byte(validAletheProof), smtcert.VerifyOptions{
					BaseProblem: []byte(richBase),
					NoExec:      true,
				})
				if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonSpecWeakened {
					t.Fatalf("case %s: got %s/%s (%s), want disproven/spec_weakened", tc.name, res.Outcome, res.ReasonCode, res.Summary)
				}
				if len(res.DriftViolations) == 0 || res.DriftViolations[0].Kind != tc.kind {
					t.Fatalf("case %s: got drift %+v, want kind %q", tc.name, res.DriftViolations, tc.kind)
				}
				if !strings.Contains(res.Summary, "spec anti-drift failed") {
					t.Fatalf("case %s: summary should say spec anti-drift, got %q", tc.name, res.Summary)
				}
			})
		}
	})
}

func TestVerifyCheckerExecutionAndFakeScripts(t *testing.T) {
	t.Parallel()

	t.Run("missing_checker_fails_closed_as_unknown", func(t *testing.T) {
		t.Parallel()
		res := smtcert.VerifyBytes([]byte(validProblem), []byte(validAletheProof), smtcert.VerifyOptions{
			LookPath: func(name string) (string, error) {
				if name != "carcara" {
					t.Fatalf("expected carcara lookup, got %q", name)
				}
				return "", errors.New("not found")
			},
		})
		testutil.CheckRepair(t, res, "solver_unknown", "proof smt-cert")
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonCheckerUnavailable {
			t.Fatalf("got %s/%s (%s), want unknown/checker_unavailable", res.Outcome, res.ReasonCode, res.Summary)
		}
		if res.Obligation.Evidence.Kind != model.EvidenceReplayableObligation || res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("unexpected obligation for missing checker: %+v", res.Obligation)
		}
	})

	t.Run("carcara_valid_never_passes_ignore_unknown_rules", func(t *testing.T) {
		t.Parallel()
		var gotArgs []string
		res := smtcert.VerifyBytes([]byte(validProblem), []byte(validAletheProof), smtcert.VerifyOptions{
			ObligationID: "smt.cert.custom",
			LookPath:     func(string) (string, error) { return "/bin/carcara", nil },
			ExecCmd: func(_ context.Context, _ string, args ...string) (string, string, error) {
				if len(args) == 1 && args[0] == "--version" {
					return "carcara 1.1.0\n", "", nil
				}
				gotArgs = slices.Clone(args)
				return "valid\n", "", nil
			},
		})
		if res.Outcome != model.OutcomeProven || res.ReasonCode != model.ReasonNone {
			t.Fatalf("got %s/%s (%s), want proven", res.Outcome, res.ReasonCode, res.Summary)
		}
		testutil.CheckRepair(t, res, "")
		if len(gotArgs) != 3 || gotArgs[0] != "check" || !strings.HasSuffix(gotArgs[1], "proof.alethe") || !strings.HasSuffix(gotArgs[2], "problem.smt2") {
			t.Fatalf("unexpected carcara args: %v", gotArgs)
		}
		if slices.Contains(gotArgs, "--ignore-unknown-rules") {
			t.Fatalf("forbidden --ignore-unknown-rules passed to carcara: %v", gotArgs)
		}
		if res.Checker != "carcara" || res.CheckerVersion != "carcara 1.1.0" {
			t.Fatalf("unexpected checker metadata: checker=%q version=%q", res.Checker, res.CheckerVersion)
		}
		if res.Obligation.ID != "smt.cert.custom" ||
			res.Obligation.Evidence.Kind != model.EvidenceCheckedProofCertificate ||
			res.Obligation.Method != model.MethodSATSMT ||
			!res.Obligation.Coverage.CompleteForScope ||
			res.Obligation.Engine.Name != "carcara" ||
			res.ProblemSHA256 == "" || res.ProofSHA256 == "" {
			t.Fatalf("unexpected proven obligation: %+v", res.Obligation)
		}
		rendered := smtcert.RenderText(res)
		if !strings.Contains(rendered, "Decision: proven") || !strings.Contains(rendered, "carcara 1.1.0") {
			t.Fatalf("unexpected RenderText output:\n%s", rendered)
		}
	})

	t.Run("ethos_correct_proves_cpc_with_require_proof_of_false", func(t *testing.T) {
		t.Parallel()
		var gotArgs []string
		res := smtcert.VerifyBytes([]byte(validProblem), []byte(validCPCProof), smtcert.VerifyOptions{
			LookPath: func(name string) (string, error) {
				if name != "ethos" {
					t.Fatalf("expected ethos lookup, got %q", name)
				}
				return "/bin/ethos", nil
			},
			ExecCmd: func(_ context.Context, _ string, args ...string) (string, string, error) {
				if len(args) == 1 && args[0] == "--version" {
					return "ethos 0.2.0\n", "", nil
				}
				gotArgs = slices.Clone(args)
				return "correct\n", "", nil
			},
		})
		if res.Outcome != model.OutcomeProven || res.Format != smtcert.FormatCPC || res.Checker != "ethos" {
			t.Fatalf("expected proven cpc via ethos, got %+v", res)
		}
		if len(gotArgs) != 3 ||
			!strings.HasPrefix(gotArgs[0], "--reference=") ||
			!strings.HasSuffix(gotArgs[0], "problem.smt2") ||
			gotArgs[1] != "--require-proof-of-false" ||
			!strings.HasSuffix(gotArgs[2], "proof.cpc") {
			t.Fatalf("unexpected ethos args (must bind --reference=<problem.smt2>): %v", gotArgs)
		}
	})

	t.Run("unrecognized_empty_and_holey_outputs", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name        string
			format      smtcert.Format
			proof       string
			stdout      string
			stderr      string
			runErr      error
			wantOutcome model.CheckOutcome
			wantReason  model.ReasonCode
		}{
			{"carcara_exit0_holey", smtcert.FormatAlethe, validAletheProof, "holey\n", "", nil, model.OutcomeFailed, model.ReasonCertificateInvalid},
			{"carcara_exit0_valid_with_stderr_holey", smtcert.FormatAlethe, validAletheProof, "valid\n", "warning: holey proof\n", nil, model.OutcomeFailed, model.ReasonCertificateInvalid},
			{"carcara_exit0_invalid", smtcert.FormatAlethe, validAletheProof, "invalid: bad step\n", "", nil, model.OutcomeFailed, model.ReasonCertificateInvalid},
			{"carcara_exit0_error_stderr", smtcert.FormatAlethe, validAletheProof, "valid\n", "ERROR: parse issue\n", nil, model.OutcomeFailed, model.ReasonCertificateInvalid},
			{"carcara_exit0_not_valid", smtcert.FormatAlethe, validAletheProof, "not valid\n", "", nil, model.OutcomeFailed, model.ReasonCertificateInvalid},
			{"carcara_valid_with_stderr_not_valid", smtcert.FormatAlethe, validAletheProof, "valid\n", "proof is not valid\n", nil, model.OutcomeFailed, model.ReasonCertificateInvalid},
			{"ethos_exit0_incomplete", smtcert.FormatCPC, validCPCProof, "incomplete\n", "", nil, model.OutcomeFailed, model.ReasonCertificateInvalid},
			{"ethos_exit0_trust_warning", smtcert.FormatCPC, validCPCProof, "correct\n", "; WARNING: add trust step\n", nil, model.OutcomeFailed, model.ReasonCertificateInvalid},
			{"nonzero_exit_even_with_valid", smtcert.FormatAlethe, validAletheProof, "valid\n", "", errors.New("exit status 1"), model.OutcomeFailed, model.ReasonCertificateInvalid},
			{"unrecognized_exit0_output", smtcert.FormatAlethe, validAletheProof, "ok\n", "", nil, model.OutcomeUnknown, model.ReasonUnsupportedSemantics},
			{"ambiguous_unknown_whether_valid", smtcert.FormatAlethe, validAletheProof, "unknown whether proof is valid\n", "", nil, model.OutcomeUnknown, model.ReasonUnsupportedSemantics},
			{"prefixed_valid_line_rejected", smtcert.FormatAlethe, validAletheProof, "carcara: valid\n", "", nil, model.OutcomeUnknown, model.ReasonUnsupportedSemantics},
			{"extra_text_after_valid_rejected", smtcert.FormatAlethe, validAletheProof, "valid\nextra note\n", "", nil, model.OutcomeUnknown, model.ReasonUnsupportedSemantics},
			{"ethos_valid_instead_of_correct_rejected", smtcert.FormatCPC, validCPCProof, "valid\n", "", nil, model.OutcomeUnknown, model.ReasonUnsupportedSemantics},
			{"ethos_prefixed_correct_rejected", smtcert.FormatCPC, validCPCProof, "ethos: correct\n", "", nil, model.OutcomeUnknown, model.ReasonUnsupportedSemantics},
			{"carcara_valid_with_warning_stderr", smtcert.FormatAlethe, validAletheProof, "valid\n", "warning: skipped check\n", nil, model.OutcomeFailed, model.ReasonCertificateInvalid},
			{"empty_exit0_output", smtcert.FormatCPC, validCPCProof, "", "", nil, model.OutcomeUnknown, model.ReasonUnsupportedSemantics},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				res := smtcert.VerifyBytes([]byte(validProblem), []byte(tc.proof), smtcert.VerifyOptions{
					Format:   tc.format,
					LookPath: func(string) (string, error) { return "/bin/checker", nil },
					ExecCmd: func(_ context.Context, _ string, args ...string) (string, string, error) {
						if len(args) == 1 && args[0] == "--version" {
							return "1.0.0\n", "", nil
						}
						return tc.stdout, tc.stderr, tc.runErr
					},
				})
				if res.Outcome != tc.wantOutcome || res.ReasonCode != tc.wantReason {
					t.Fatalf("case %s: got %s/%s (%s), want %s/%s", tc.name, res.Outcome, res.ReasonCode, res.Summary, tc.wantOutcome, tc.wantReason)
				}
				if res.Obligation.Coverage.CompleteForScope {
					t.Fatalf("case %s: CompleteForScope must be false", tc.name)
				}
			})
		}
	})
}

func TestVerifyCheckerFakeExecutableScripts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fixture test requires POSIX shell")
	}
	binDir := t.TempDir()
	carcaraScript := filepath.Join(binDir, "carcara")
	scriptBody := "#!/bin/sh\n" +
		"if [ \"$1\" = \"--version\" ]; then echo \"carcara 1.1.0-fake\"; exit 0; fi\n" +
		"if [ \"$1\" != \"check\" ] || [ ! -f \"$2\" ] || [ ! -f \"$3\" ]; then echo \"invalid args\" >&2; exit 2; fi\n" +
		"if grep -q 'HOLEY_MARKER' \"$2\"; then echo \"holey\"; exit 0; fi\n" +
		"echo \"valid\"\n"
	if err := os.WriteFile(carcaraScript, []byte(scriptBody), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	probDir := t.TempDir()
	probPath := filepath.Join(probDir, "p.smt2")
	proofPath := filepath.Join(probDir, "p.alethe")
	if err := os.WriteFile(probPath, []byte(validProblem), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(proofPath, []byte(validAletheProof), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := smtcert.VerifyFiles(probPath, proofPath, smtcert.VerifyOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("VerifyFiles: %v", err)
	}
	if res.Outcome != model.OutcomeProven || res.CheckerVersion != "carcara 1.1.0-fake" {
		t.Fatalf("expected proven via fake carcara script, got %+v", res)
	}

	holeyProofPath := filepath.Join(probDir, "holey.alethe")
	if writeErr := os.WriteFile(holeyProofPath, []byte("; HOLEY_MARKER\n"+validAletheProof), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	holeyRes, err := smtcert.VerifyFiles(probPath, holeyProofPath, smtcert.VerifyOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("VerifyFiles holey: %v", err)
	}
	if holeyRes.Outcome != model.OutcomeFailed || holeyRes.ReasonCode != model.ReasonCertificateInvalid {
		t.Fatalf("expected failed/certificate_invalid for exit-0 holey script, got %+v", holeyRes)
	}

	// Symlinks and oversized regular files must be rejected / bounded.
	symPath := filepath.Join(probDir, "sym.alethe")
	if err := os.Symlink(proofPath, symPath); err != nil {
		t.Fatal(err)
	}
	if _, symErr := smtcert.VerifyFiles(probPath, symPath, smtcert.VerifyOptions{NoExec: true}); symErr == nil {
		t.Fatal("expected symlink proof path to be rejected")
	}
	bigPath := filepath.Join(probDir, "big.smt2")
	if err := os.WriteFile(bigPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(bigPath, smtcert.MaxProblemBytes+1); err != nil {
		t.Fatal(err)
	}
	bigRes, bigErr := smtcert.VerifyFiles(bigPath, proofPath, smtcert.VerifyOptions{NoExec: true})
	if bigErr != nil {
		t.Fatalf("expected nil error for oversized problem, got %v", bigErr)
	}
	if bigRes.Outcome != model.OutcomeUnknown || bigRes.ReasonCode != model.ReasonSolverBudgetExhausted {
		t.Fatalf("expected unknown/solver_budget_exhausted for oversized problem, got %+v", bigRes)
	}
}

func TestVerifyContextCanceled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := smtcert.VerifyBytes([]byte(validProblem), []byte(validAletheProof), smtcert.VerifyOptions{Context: ctx})
	if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonSolverBudgetExhausted {
		t.Fatalf("expected unknown/solver_budget_exhausted on canceled context, got %+v", res)
	}
}
