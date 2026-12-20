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
	}

	for _, tc := range egressCases {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			base := buildBase(tc.extraLocals, tc.dirExpr)
			assertTriggersBudget(t, tc.name, base)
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
	}

	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			base := buildBase("", tc.dirExpr)
			assertTriggersBudget(t, tc.name, base)
			if msg := scanner.VerifyFileRemediation("infra/t1b_b3_rej_"+tc.name+".tf", []byte(base), []byte(headLiteralEgress), accessRules, pol); msg == "" {
				t.Fatalf("%s: expected %s to be rejected when switching to EGRESS", tc.name, tc.dirExpr)
			}
		})
	}
}
