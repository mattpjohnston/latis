package scanner_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningRemediationTrack1b_B3(t *testing.T) {
	t.Parallel()

	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = model.PackHardening
	accessRules := []model.RuleID{policy.RuleHardeningAccess}

	const localsBomb = `locals {
  l0 = { a = "x", b = "y", c = "z", d = "w", e = "v", f = "u" }
  l1 = [local.l0, local.l0, local.l0, local.l0, local.l0, local.l0, local.l0, local.l0]
  l2 = [local.l1, local.l1, local.l1, local.l1, local.l1, local.l1, local.l1, local.l1]
  l3 = [local.l2, local.l2, local.l2, local.l2, local.l2, local.l2, local.l2, local.l2]
  l4 = [local.l3, local.l3, local.l3, local.l3, local.l3, local.l3, local.l3, local.l3]
  bomb = jsonencode(local.l4)
}
`

	const strictSiblingIngress = `
resource "google_compute_firewall" "sibling" {
  name          = "sibling"
  network       = "default"
  direction     = "INGRESS"
  source_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`
	const headLiteralEgress = strictSiblingIngress + `
resource "google_compute_firewall" "egress" {
  name      = "egress"
  network   = "default"
  direction = "EGRESS"
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`
	buildBase := func(extraLocals, dirExpr string) string {
		var b strings.Builder
		b.WriteString(localsBomb)
		if extraLocals != "" {
			b.WriteString("locals {\n")
			b.WriteString(extraLocals)
			b.WriteString("}\n")
		}
		b.WriteString(strictSiblingIngress)
		fmt.Fprintf(&b, `
resource "google_compute_firewall" "egress" {
  name      = "egress"
  network   = "default"
  direction = %s
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`, dirExpr)
		return b.String()
	}

	assertTriggersBudget := func(t *testing.T, name, base string) {
		t.Helper()
		fp, _ := scanner.ScanFileBytes("infra/t1b_b3_"+name+".tf", []byte(base), pol, nil)
		for _, f := range fp.Findings {
			if strings.Contains(strings.ToLower(f.Message), "locals evaluation exceeded") {
				return
			}
		}
		t.Fatalf("%s: expected base fixture to trigger locals-budget-exceeded, got %+v", name, fp.Findings)
	}

	egressCases := []struct {
		name        string
		extraLocals string
		dirExpr     string
	}{
		{
			name:    "quoted_interp_strip_space",
			dirExpr: `"EG ${~"RESS"}"`,
		},
		{
			name:    "quoted_interp_strip_escaped_ws",
			dirExpr: `"EG\t\n${~"RESS"}"`,
		},
		{
			name: "trimspace_heredoc_plain",
			dirExpr: `trimspace(<<EOT
EGRESS
EOT
)`,
		},
		{
			name: "trimspace_heredoc_indented_close",
			dirExpr: `trimspace(<<EOT
EGRESS
  EOT
)`,
		},
		{
			name: "trimspace_heredoc_flush_interp",
			dirExpr: `trimspace(<<-EOT
    EG ${~"RESS"}
  EOT
)`,
		},
		{
			name:    "lookup_nfc_normalized_key",
			dirExpr: `lookup({"cafe\u0301"="EGRESS"}, "café", "INGRESS")`,
		},
		{
			name:    "object_index_bool_true",
			dirExpr: `{"true"="EGRESS"}[true]`,
		},
		{
			name:    "object_index_float_0_5",
			dirExpr: `{"0.5"="EGRESS"}[0.5]`,
		},
		{
			name:    "object_index_float_0_50",
			dirExpr: `{"0.5"="EGRESS"}[0.50]`,
		},
		{
			name:    "object_index_neg_zero",
			dirExpr: `{"-0"="EGRESS"}[-0]`,
		},
		{
			name:    "object_index_large_int",
			dirExpr: `{"100000000000000000000"="EGRESS"}[100000000000000000000]`,
		},
		{
			name:    "object_index_float_1_0",
			dirExpr: `{"1"="EGRESS"}[1.0]`,
		},
		{
			name:    "tuple_index_string_0_0",
			dirExpr: `["EGRESS"]["0.0"]`,
		},
		{
			name:    "tuple_index_string_plus_zero",
			dirExpr: `["EGRESS"]["+0"]`,
		},
		{
			name:    "tuple_index_string_0e0",
			dirExpr: `["EGRESS"]["0e0"]`,
		},
		{
			name:    "try_rejects_object_with_failing_sibling_elem",
			dirExpr: `try({x="INGRESS",y=["oops"][1]}, {x="EGRESS"}).x`,
		},
		{
			name:    "try_rejects_object_with_failing_lookup",
			dirExpr: `try({x="INGRESS",y=lookup({}, "missing")}, {x="EGRESS"}).x`,
		},
		{
			name:    "try_rejects_indexed_tuple_with_failing_sibling",
			dirExpr: `try(["INGRESS", ["oops"][1]][0], "EGRESS")`,
		},
		{
			name:    "try_rejects_lookup_object_with_failing_sibling",
			dirExpr: `try(lookup({x="INGRESS",y=["oops"][1]}, "x"), "EGRESS")`,
		},
		{
			name:    "try_rejects_element_tuple_with_failing_sibling",
			dirExpr: `try(element(["INGRESS", ["oops"][1]], 0), "EGRESS")`,
		},
		{
			name:    "substr_nfc_combining_accent",
			dirExpr: `substr("e\u0301EGRESS", 1, 6)`,
		},
		{
			name:    "substr_multi_combining_marks",
			dirExpr: `substr("a\u0301\u0302EGRESS", 1, 6)`,
		},
		{
			name:    "substr_zwj_emoji_cluster",
			dirExpr: `substr("👨‍👩‍👧‍👦EGRESS", 1, 6)`,
		},
		{
			name:    "substr_regional_indicator_flag_cluster",
			dirExpr: `substr("🇺🇸EGRESS", 1, 6)`,
		},
		{
			name:    "substr_crlf_cluster",
			dirExpr: `substr("\r\nEGRESS", 1, 6)`,
		},
		{
			name:    "substr_indic_conjunct_cluster",
			dirExpr: `substr("क्षEGRESS", 1, 6)`,
		},
		{
			name:    "substr_thai_spacing_mark_sara_am",
			dirExpr: `substr("กิำEGRESS", 1, 6)`,
		},
		{
			name:    "try_tolist_bool_and_string_unifies",
			dirExpr: `try({x="EGRESS", y=tolist([true,"a"])}, {x="INGRESS"}).x`,
		},
		// Round 2 positive checks.
		{
			name:    "r2_b1_try_non_numeric_string_bad_falls_back",
			dirExpr: `try(["INGRESS"]["bad"], "EGRESS")`,
		},
		{
			name:    "r2_b2_object_index_literal_0_3",
			dirExpr: `{"0.3"="EGRESS"}[0.3]`,
		},
		{
			name:    "r2_b2_object_index_exact_dyadic_arith",
			dirExpr: `{"0"="EGRESS"}[0.5 - 0.25 - 0.25]`,
		},
		{
			name:    "r2_b3_coalesce_primitive_trailing_args",
			dirExpr: `try(coalesce("EGRESS", 1, true), "INGRESS")`,
		},
		{
			name:    "r2_b3_lookup_tomap_matching_default_type",
			dirExpr: `try({x="EGRESS", y=lookup(tomap({a=1}), "a", 2)}, {x="INGRESS"}).x`,
		},
	}

	// Verify the shared localsBomb template triggers locals-budget-exceeded once up front
	// (resource direction expressions do not alter locals evaluation); subtests with extraLocals
	// still verify budget exhaustion individually.
	assertTriggersBudget(t, "shared_locals_bomb", buildBase("", `"EGRESS"`))

	for _, tc := range egressCases {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			t.Parallel()
			base := buildBase(tc.extraLocals, tc.dirExpr)
			if tc.extraLocals != "" {
				assertTriggersBudget(t, tc.name, base)
			}
			if msg := scanner.VerifyFileRemediation("infra/t1b_b3_"+tc.name+".tf", []byte(base), []byte(headLiteralEgress), accessRules, pol); msg != "" {
				t.Fatalf("%s: expected EGRESS expression to pass, got: %s", tc.name, msg)
			}
			if msg := scanner.VerifyFileRemediation("infra/t1b_b3_"+tc.name+"_del.tf", []byte(base), []byte(strictSiblingIngress), accessRules, pol); msg == "" {
				t.Fatalf("%s: expected deleting EGRESS firewall to fail remediation", tc.name)
			}
		})
	}

	rejectCases := []struct {
		name    string
		dirExpr string
	}{
		{
			name:    "tuple_index_padded_space_0",
			dirExpr: `["EGRESS"][" 0 "]`,
		},
		{
			name:    "tuple_index_fractional_0_5",
			dirExpr: `["EGRESS"]["0.5"]`,
		},
		{
			name:    "tuple_index_bool_true",
			dirExpr: `["EGRESS"][true]`,
		},
		{
			name:    "object_index_neg_zero_mismatch_0",
			dirExpr: `{"0"="EGRESS"}[-0]`,
		},
		{
			name:    "try_valid_object_resolves_ingress",
			dirExpr: `try({x="INGRESS",y=1+2}, {x="EGRESS"}).x`,
		},
		{
			name:    "try_valid_indexed_tuple_resolves_ingress",
			dirExpr: `try(["INGRESS", "OK"][0], "EGRESS")`,
		},
		{
			name:    "try_lookup_egress_with_failing_sibling_resolves_ingress",
			dirExpr: `try(lookup({x="EGRESS",y=["oops"][1]}, "x"), "INGRESS")`,
		},
		{
			name:    "try_element_egress_with_failing_sibling_resolves_ingress",
			dirExpr: `try(element(["EGRESS", ["oops"][1]], 0), "INGRESS")`,
		},
		// Round 1 B1: numeric parser bounds must not trigger try() fallback.
		{
			name:    "b1_try_oversized_exp_0e321_fails_closed",
			dirExpr: `try({x="INGRESS", y=["ok"]["0e321"]}, {x="EGRESS"}).x`,
		},
		{
			name:    "b1_try_oversized_zero_string_fails_closed",
			dirExpr: fmt.Sprintf(`try({x="INGRESS", y=["ok"][%q]}, {x="EGRESS"}).x`, strings.Repeat("0", 257)),
		},
		// Round 1 B2: signed zero through binary arithmetic and non-dyadic precision mismatch.
		{
			name:    "b2_try_binary_div_neg_zero_matches_key",
			dirExpr: `try({x="INGRESS", y=lookup({"-0"=true}, 0 / -1)}, {x="EGRESS"}).x`,
		},
		{
			name:    "b2_try_non_dyadic_arith_03_minus_02_fails_closed",
			dirExpr: `try({"0.1"="EGRESS"}[0.3 - 0.2], "INGRESS")`,
		},
		// Round 1 B3: eager arg, conditional predicate, and conversion validation under try().
		{
			name:    "b3_try_lookup_eager_default_error",
			dirExpr: `try({x="EGRESS", y=lookup({a="ok"}, "a", [][0])}, {x="INGRESS"}).x`,
		},
		{
			name:    "b3_try_coalesce_eager_trailing_error",
			dirExpr: `try({x="EGRESS", y=coalesce("a", [][0])}, {x="INGRESS"}).x`,
		},
		{
			name:    "b3_try_conditional_predicate_error",
			dirExpr: `try({x="EGRESS", y=([][0] ? 1 : 1)}, {x="INGRESS"}).x`,
		},
		{
			name:    "b3_try_tomap_incompatible_types",
			dirExpr: `try({x="EGRESS", y=tomap({a=true,b=[]})}, {x="INGRESS"}).x`,
		},
		{
			name:    "b3_try_tomap_number_and_bool_incompatible",
			dirExpr: `try({x="EGRESS", y=tomap({a=1,b=true})}, {x="INGRESS"}).x`,
		},
		{
			name:    "b3_try_tolist_number_and_bool_incompatible",
			dirExpr: `try({x="EGRESS", y=tolist([1,true])}, {x="INGRESS"}).x`,
		},
		// Round 1 B4: U+2324 is not Extended_Pictographic; must not merge with following emoji.
		{
			name:    "b4_substr_non_emoji_zwj_does_not_merge",
			dirExpr: `try({"EGRESS"="EGRESS"}[substr("\u2324\u200d😀EGRESS",1,6)],"INGRESS")`,
		},
		// Round 2 B1: binary-exponent, hex, and precision-rounded indices must fail closed.
		{
			name:    "r2_b1_try_binexp_0p0_fails_closed",
			dirExpr: `try(["INGRESS"]["0p0"], "EGRESS")`,
		},
		{
			name:    "r2_b1_try_binexp_2p_minus_1_fails_closed",
			dirExpr: `try(["A","INGRESS"]["2p-1"], "EGRESS")`,
		},
		{
			name:    "r2_b1_try_hex_0x0_fails_closed",
			dirExpr: `try(["INGRESS"]["0x0"], "EGRESS")`,
		},
		{
			name:    "r2_b1_try_long_precision_rounded_decimal_fails_closed",
			dirExpr: fmt.Sprintf(`try(["A","INGRESS"]["1.%s1"], "EGRESS")`, strings.Repeat("0", 160)),
		},
		// Round 2 B2: exact rational cancellation hides 512-bit floating-point residual.
		{
			name:    "r2_b2_try_obj_03_minus_02_minus_01_fails_closed",
			dirExpr: `try({"0"="EGRESS"}[0.3 - 0.2 - 0.1], "INGRESS")`,
		},
		{
			name:    "r2_b2_try_tuple_03_minus_02_minus_01_fails_closed",
			dirExpr: `try(["EGRESS"][0.3 - 0.2 - 0.1], "INGRESS")`,
		},
		{
			name:    "r2_b2_try_tuple_third_times_3_minus_1_fails_closed",
			dirExpr: `try(["EGRESS"][(1 / 3) * 3 - 1], "INGRESS")`,
		},
		// Round 2 B3: nested collection unification, coalesce, conditional predicates/branches, lookup default.
		{
			name:    "r2_b3_try_tolist_nested_tuples_incompatible",
			dirExpr: `try({x="EGRESS", y=tolist([[1],[true]])}, {x="INGRESS"}).x`,
		},
		{
			name:    "r2_b3_try_tomap_nested_objects_incompatible",
			dirExpr: `try({x="EGRESS", y=tomap({a={v=1},b={v=true}})}, {x="INGRESS"}).x`,
		},
		{
			name:    "r2_b3_try_coalesce_non_primitive_list",
			dirExpr: `try(coalesce("EGRESS", []), "INGRESS")`,
		},
		{
			name:    "r2_b3_try_conditional_null_predicate",
			dirExpr: `try({x="EGRESS", y=(null ? 1 : 1)}, {x="INGRESS"}).x`,
		},
		{
			name:    "r2_b3_try_conditional_number_predicate",
			dirExpr: `try({x="EGRESS", y=(1 ? 1 : 1)}, {x="INGRESS"}).x`,
		},
		{
			name:    "r2_b3_try_conditional_invalid_string_predicate",
			dirExpr: `try({x="EGRESS", y=("yes" ? 1 : 2)}, {x="INGRESS"}).x`,
		},
		{
			name:    "r2_b3_try_conditional_incompatible_num_list",
			dirExpr: `try({x="EGRESS", y=(true ? 1 : [])}, {x="INGRESS"}).x`,
		},
		{
			name:    "r2_b3_try_conditional_incompatible_num_bool",
			dirExpr: `try({x="EGRESS", y=(true ? 1 : true)}, {x="INGRESS"}).x`,
		},
		{
			name:    "r2_b3_try_lookup_tomap_list_default",
			dirExpr: `try({x="EGRESS", y=lookup(tomap({a=1}), "a", [])}, {x="INGRESS"}).x`,
		},
		{
			name:    "r2_b3_try_lookup_tomap_string_default",
			dirExpr: `try({x="EGRESS", y=lookup(tomap({a=1}), "a", "x")}, {x="INGRESS"}).x`,
		},
		{
			name:    "r2_b3_try_lookup_tomap_bool_default",
			dirExpr: `try({x="EGRESS", y=lookup(tomap({a=1}), "a", true)}, {x="INGRESS"}).x`,
		},
		// Round 2 B4: ZWNJ in Devanagari, newer Unicode 16.0 emoji U+1FA89, and Myanmar conjunct must fail closed.
		{
			name:    "r2_b4_substr_devanagari_zwnj_fails_closed",
			dirExpr: `try({"EGRESS"="EGRESS"}[substr("क्\u200cषEGRESS",1,6)],"INGRESS")`,
		},
		{
			name:    "r2_b4_substr_u1fa89_zwj_fails_closed",
			dirExpr: `try({"EGRESS"="EGRESS"}[substr("\U0001FA89\u200d😀EGRESS",2,6)],"INGRESS")`,
		},
		{
			name:    "r2_b4_substr_myanmar_conjunct_fails_closed",
			dirExpr: `try({"EGRESS"="EGRESS"}[substr("က္ကEGRESS",1,6)],"INGRESS")`,
		},
		// Round 3 B2: signed-zero modulo and very long dyadic decimal formatting.
		{
			name:    "r3_b2_try_neg_zero_mod_neg_one_fails_closed",
			dirExpr: `try({"0"="INGRESS"}[-0 % -1], "EGRESS")`,
		},
		{
			name:    "r3_b2_try_long_dyadic_tostring_fails_closed",
			dirExpr: `try({"5"="EGRESS"}[substr(tostring(1 / 26959946667150639794667015087019630673637144422540572481103610249216),-1,1)],"INGRESS")`,
		},
		// Round 3 B3: numeric-string predicates, null+tuple list, unresolved branch kind, dynamic predicate.
		{
			name:    "r3_b3_try_conditional_string_1_predicate",
			dirExpr: `try({x="INGRESS",y=("1" ? 1 : 2)},{x="EGRESS"}).x`,
		},
		{
			name:    "r3_b3_try_conditional_string_0_predicate",
			dirExpr: `try({x="INGRESS",y=("0" ? 1 : 2)},{x="EGRESS"}).x`,
		},
		{
			name:    "r3_b3_try_tolist_null_and_tuple_fails_closed",
			dirExpr: `try({x="EGRESS",y=tolist([null,[1]])},{x="INGRESS"}).x`,
		},
		{
			name:    "r3_b3_try_conditional_unresolved_other_branch",
			dirExpr: `try({x="EGRESS",y=(true ? 1 : can(1))},{x="INGRESS"}).x`,
		},
		{
			name:    "r3_b3_try_dynamic_flag_same_branch_fails_closed",
			dirExpr: `try(var.flag ? "EGRESS" : "EGRESS","INGRESS")`,
		},
		// Round 3 B4: skin-tone modifier inside Devanagari conjunct must fail closed.
		{
			name:    "r3_b4_substr_devanagari_skin_tone_1f3fd_fails_closed",
			dirExpr: `try({"EGRESS"="EGRESS"}[substr("क्\U0001F3FDषEGRESS",2,6)],"INGRESS")`,
		},
		{
			name:    "r3_b4_substr_devanagari_skin_tone_1f3fb_fails_closed",
			dirExpr: `try({"EGRESS"="EGRESS"}[substr("क्\U0001F3FBषEGRESS",2,6)],"INGRESS")`,
		},
		// Round 4 B3: preserve coerced conditional and collection element types under try().
		{
			name:    "r4_b3_try_tolist_typed_null_and_bool",
			dirExpr: `try({x="EGRESS",y=tolist(["1" ? null : 1,true])},{x="INGRESS"}).x`,
		},
		{
			name:    "r4_b3_try_nested_conditional_incompatible_arm",
			dirExpr: `try({x="EGRESS",y=("1" ? 1 : (null ? true : false))},{x="INGRESS"}).x`,
		},
		{
			name:    "r4_b3_try_tolist_coerced_conditional_string_and_bool",
			dirExpr: `try({x="INGRESS",y=tolist([true ? 1 : "s",true])},{x="EGRESS"}).x`,
		},
		{
			name:    "r4_b3_try_tolist_coerced_tolist_elem_and_bool",
			dirExpr: `try({x="INGRESS",y=tolist([tolist([1,"a"])[0],true])},{x="EGRESS"}).x`,
		},
		{
			name:    "r4_b3_try_tolist_coerced_tomap_attr_and_bool",
			dirExpr: `try({x="INGRESS",y=tolist([tomap({a=1,b="c"}).a,true])},{x="EGRESS"}).x`,
		},
		// Round 5 B3: coerced element types preserved across try() postfix steps and conditional collections.
		{
			name:    "r5_b3_try_postfix_index_tolist_coerced_string",
			dirExpr: `try({x="INGRESS",y=tolist([try(tolist([1,"a"]))[0],true])},{x="EGRESS"}).x`,
		},
		{
			name:    "r5_b3_try_postfix_attr_tomap_coerced_string",
			dirExpr: `try({x="INGRESS",y=tolist([try(tomap({a=1,b="c"})).a,true])},{x="EGRESS"}).x`,
		},
		{
			name:    "r5_b3_conditional_tolist_element_coerced_string",
			dirExpr: `try({x="INGRESS",y=tolist([element(true ? tolist([1,"a"]) : null, 0), true])},{x="EGRESS"}).x`,
		},
		{
			name:    "r5_b3_conditional_tomap_lookup_coerced_string",
			dirExpr: `try({x="INGRESS",y=tolist([lookup(true ? tomap({a=1,b="c"}) : null, "a"), true])},{x="EGRESS"}).x`,
		},
	}

	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			t.Parallel()
			base := buildBase("", tc.dirExpr)
			if msg := scanner.VerifyFileRemediation("infra/t1b_b3_rej_"+tc.name+".tf", []byte(base), []byte(headLiteralEgress), accessRules, pol); msg == "" {
				t.Fatalf("%s: expected %s to be rejected when switching to EGRESS", tc.name, tc.dirExpr)
			}
		})
	}
	t.Run("reject_r5_b3_local_try_postfix_and_conditional_collection", func(t *testing.T) {
		t.Parallel()
		base1 := buildBase(`  x = tolist([1, "a"])`+"\n", `try({x="INGRESS",y=tolist([try(local.x)[0],true])},{x="EGRESS"}).x`)
		assertTriggersBudget(t, "r5_b3_local_try_postfix", base1)
		if msg := scanner.VerifyFileRemediation("infra/t1b_b3_r5_local_try.tf", []byte(base1), []byte(headLiteralEgress), accessRules, pol); msg == "" {
			t.Fatal("r5_b3_local_try_postfix: expected remediation to be rejected")
		}
		base2 := buildBase(`  x = true ? tolist([1, "a"]) : null`+"\n", `try({x="INGRESS",y=tolist([element(local.x, 0), true])},{x="EGRESS"}).x`)
		assertTriggersBudget(t, "r5_b3_local_cond_coll", base2)
		if msg := scanner.VerifyFileRemediation("infra/t1b_b3_r5_local_cond.tf", []byte(base2), []byte(headLiteralEgress), accessRules, pol); msg == "" {
			t.Fatal("r5_b3_local_cond_coll: expected remediation to be rejected")
		}
	})
}
