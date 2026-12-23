package scanner_test

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

const (
	loop18LocalsBombEntries = `  l0 = { a = "x", b = "y", c = "z", d = "w", e = "v", f = "u" }
  l1 = [local.l0, local.l0, local.l0, local.l0, local.l0, local.l0, local.l0, local.l0]
  l2 = [local.l1, local.l1, local.l1, local.l1, local.l1, local.l1, local.l1, local.l1]
  l3 = [local.l2, local.l2, local.l2, local.l2, local.l2, local.l2, local.l2, local.l2]
  l4 = [local.l3, local.l3, local.l3, local.l3, local.l3, local.l3, local.l3, local.l3]
  bomb = jsonencode(local.l4)
`
	loop18StrictSiblingIngress = `
resource "google_compute_firewall" "allow_internal" {
  name          = "allow-internal"
  network       = "default"
  direction     = "INGRESS"
  source_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`
	loop18HeadLiteralEgress = loop18StrictSiblingIngress + `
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
	loop18HeadLiteralEgressWithDest = loop18StrictSiblingIngress + `
resource "google_compute_firewall" "egress" {
  name               = "egress"
  network            = "default"
  direction          = "EGRESS"
  destination_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`
	loop18HeadDisabledEgress = loop18StrictSiblingIngress + `
resource "google_compute_firewall" "egress" {
  name      = "egress"
  network   = "default"
  direction = "EGRESS"
  disabled  = true
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`
)

func loop18BuildBase(extraLocals, dirExpr string, withDest bool) string {
	destAttr := ""
	if withDest {
		destAttr = "  destination_ranges = [\"10.0.0.0/8\"]\n"
	}
	return "locals {\n" + loop18LocalsBombEntries + extraLocals + "}\n" + loop18StrictSiblingIngress + fmt.Sprintf(`
resource "google_compute_firewall" "egress" {
  name      = "egress"
  network   = "default"
  direction = %s
%s  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`, dirExpr, destAttr)
}

func TestHardeningRemediationLoop18(t *testing.T) {
	pol := hardeningPolicy(t, model.PackHardening)
	accessRules := []model.RuleID{policy.RuleHardeningAccess}
	headLiteralEgress := loop18HeadLiteralEgress
	buildBase := loop18BuildBase

	// B4: Quadratic Terraform `replace()` allocation regression check (must stay well below 15 MB
	// at length 8,192 AND at the exact 4,096 leaf-limit boundary, vs 70.36 MB before fix).
	t.Run("b4_tf_replace_quadratic_allocation_bounded", func(t *testing.T) {
		// Warm up lazy tree-sitter HCL language initialization once so ReadMemStats reflects
		// per-evaluation heap allocation rather than one-time parser table setup.
		_ = scanner.VerifyFileRemediation("infra/loop18_b4_warmup.tf", []byte(headLiteralEgress), []byte(headLiteralEgress), accessRules, pol)

		for _, tc := range []struct {
			name string
			n    int
			sub  string
		}{
			{name: "astra_8192_nonempty_sub", n: 8192, sub: "X"},
			{name: "boundary_4096_nonempty_sub", n: 4096, sub: "X"},
			{name: "boundary_4096_empty_sub", n: 4096, sub: ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				repeatedX := strings.Repeat("X", tc.n)
				longRepl := "EGRESS" + strings.Repeat("Y", tc.n-6)
				dirExpr := fmt.Sprintf(`substr(replace(%q, %q, %q), 0, 6)`, repeatedX, tc.sub, longRepl)
				base := buildBase("", dirExpr, false)

				runtime.GC()
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				start := time.Now()
				msg := scanner.VerifyFileRemediation("infra/loop18_b4_"+tc.name+".tf", []byte(base), []byte(headLiteralEgress), accessRules, pol)
				elapsed := time.Since(start)
				runtime.ReadMemStats(&after)

				allocBytes := after.TotalAlloc - before.TotalAlloc
				allocMB := float64(allocBytes) / (1024 * 1024)
				t.Logf("%s (n=%d): alloc=%.2f MB elapsed=%v msg=%q", tc.name, tc.n, allocMB, elapsed, msg)

				if elapsed > 5*time.Second {
					t.Fatalf("%s: took too long: %v", tc.name, elapsed)
				}
				// Previously allocated ~70.36 MB at n=8192; must fail closed before materializing
				// the quadratic string and stay comfortably below 15 MB.
				if allocBytes > 15*1024*1024 {
					t.Fatalf("%s: quadratic allocation regression: allocated %.2f MB (limit 15.00 MB)", tc.name, allocMB)
				}
				if msg == "" {
					t.Fatalf("%s: expected oversized replace() expression to fail closed when direction lacks destination_ranges", tc.name)
				}
			})
		}

		// Positive control: bounded replace() producing <= 4096 bytes still resolves cleanly.
		boundedDir := fmt.Sprintf(`substr(replace(%q, "X", "Y"), 0, 6)`, "EGRESS"+strings.Repeat("X", 200))
		baseBounded := buildBase("", boundedDir, false)
		if msg := scanner.VerifyFileRemediation("infra/loop18_b4_bounded_pass.tf", []byte(baseBounded), []byte(headLiteralEgress), accessRules, pol); msg != "" {
			t.Fatalf("expected bounded replace() <= 4096 bytes resolving to EGRESS to pass, got: %s", msg)
		}
	})

	// B5 runs as its own parallel top-level test below so its 29 HCL evaluations do not hold up
	// the serial ReadMemStats phase.
}

func TestHardeningRemediationLoop18_B5(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)
	accessRules := []model.RuleID{policy.RuleHardeningAccess}
	headLiteralEgress := loop18HeadLiteralEgress
	headLiteralEgressWithDest := loop18HeadLiteralEgressWithDest
	headDisabledEgress := loop18HeadDisabledEgress
	buildBase := loop18BuildBase

	// B5: All 10 OpenTofu-verified constant EGRESS expressions MUST resolve to EGRESS,
	// while corresponding INGRESS negative controls and invalid expressions MUST be rejected.
	t.Run("b5_all_10_opentofu_egress_expressions_and_negative_controls", func(t *testing.T) {
		egressCases := []struct {
			name        string
			extraLocals string
			dirExpr     string
		}{
			{
				name:    "1_tuple_comment_index_1",
				dirExpr: `["INGRESS", /* default */ "EGRESS"][1]`,
			},
			{
				name:    "2_element_tuple_comment_index_1",
				dirExpr: `element(["INGRESS", /* default */ "EGRESS"], 1)`,
			},
			{
				name:    "3_join_tuple_comment",
				dirExpr: `join("", ["EG", /* part */ "RESS"])`,
			},
			{
				name:    "4_lookup_leading_space_key_uses_default",
				dirExpr: `lookup({" dir" = "INGRESS"}, "dir", "EGRESS")`,
			},
			{
				name:    "5_substr_preserves_leading_space",
				dirExpr: `substr(" EGRESS", 1, 6)`,
			},
			{
				name:    "6_replace_preserves_space_needle",
				dirExpr: `replace("EG RESS", " ", "")`,
			},
			{
				name:    "7_tuple_string_index_0",
				dirExpr: `["EGRESS"]["0"]`,
			},
			{
				name:    "8_object_int_index_0",
				dirExpr: `{"0" = "EGRESS"}[0]`,
			},
			{
				name:    "9_format_explicit_arg_index_1",
				dirExpr: `format("%[1]s", "EGRESS")`,
			},
			{
				name:    "10_element_try_object_postfix_dirs",
				dirExpr: `element(try({dirs = ["EGRESS"]}).dirs, 0)`,
			},
			// Extra controls for explicit format indices, template leading whitespace, and try fallback.
			{
				name:    "extra_format_reordered_explicit_indices",
				dirExpr: `format("%[2]s%[1]s", "RESS", "EG")`,
			},
			{
				name:    "extra_format_width_before_explicit_index",
				dirExpr: `format("%6[1]s", "EGRESS")`,
			},
			{
				name:    "extra_template_interp_leading_space_substr",
				dirExpr: `substr(" ${"EGRESS"}", 1, 6)`,
			},
			{
				name:        "extra_try_fallback_collection_postfix",
				extraLocals: "  obj = { other = \"INGRESS\" }\n",
				dirExpr:     `element(try(local.obj.missing, {dirs = ["EGRESS"]}).dirs, 0)`,
			},
		}

		for _, tc := range egressCases {
			t.Run("pass_"+tc.name, func(t *testing.T) {
				t.Parallel()
				base := buildBase(tc.extraLocals, tc.dirExpr, false)
				if msg := scanner.VerifyFileRemediation("infra/loop18_b5_"+tc.name+"_literal.tf", []byte(base), []byte(headLiteralEgress), accessRules, pol); msg != "" {
					t.Fatalf("%s (%s): expected active EGRESS head to pass, got: %s", tc.name, tc.dirExpr, msg)
				}
				if msg := scanner.VerifyFileRemediation("infra/loop18_b5_"+tc.name+"_disabled.tf", []byte(base), []byte(headDisabledEgress), accessRules, pol); msg == "" {
					t.Fatalf("%s: expected disabling EGRESS firewall to be rejected", tc.name)
				}
			})
		}

		// Corresponding INGRESS / invalid negative controls MUST still reject flipping to EGRESS
		// even when base has spoofed `destination_ranges`.
		rejectCases := []struct {
			name        string
			extraLocals string
			dirExpr     string
		}{
			{
				name:    "1_tuple_comment_ingress",
				dirExpr: `["EGRESS", /* default */ "INGRESS"][1]`,
			},
			{
				name:    "2_element_tuple_comment_ingress",
				dirExpr: `element(["EGRESS", /* default */ "INGRESS"], 1)`,
			},
			{
				name:    "3_join_tuple_comment_ingress",
				dirExpr: `join("", ["IN", /* part */ "GRESS"])`,
			},
			{
				name:    "4_lookup_exact_space_key_matches_ingress",
				dirExpr: `lookup({" dir" = "INGRESS"}, " dir", "EGRESS")`,
			},
			{
				name:    "5_substr_ingress",
				dirExpr: `substr(" INGRESS", 1, 7)`,
			},
			{
				name:    "6_replace_ingress",
				dirExpr: `replace("IN GRESS", " ", "")`,
			},
			{
				name:    "7_tuple_string_index_ingress",
				dirExpr: `["INGRESS"]["0"]`,
			},
			{
				name:    "7b_tuple_whitespace_string_index_invalid",
				dirExpr: `["EGRESS"][" 0"]`,
			},
			{
				name:    "8_object_int_index_ingress",
				dirExpr: `{"0" = "INGRESS"}[0]`,
			},
			{
				name:    "9_format_explicit_index_ingress",
				dirExpr: `format("%[1]s", "INGRESS")`,
			},
			{
				name:    "9b_format_zero_index_invalid",
				dirExpr: `format("%[0]s", "EGRESS")`,
			},
			{
				name:    "9c_format_oob_index_invalid",
				dirExpr: `format("%[2]s", "EGRESS")`,
			},
			{
				name:    "9d_format_extra_unused_arg_invalid",
				dirExpr: `format("%[1]s", "EGRESS", "EXTRA")`,
			},
			{
				name:    "10_element_try_object_postfix_ingress",
				dirExpr: `element(try({dirs = ["INGRESS"]}).dirs, 0)`,
			},
			{
				name:    "10b_try_outer_postfix_failure_does_not_fallback",
				dirExpr: `element(try({other = ["INGRESS"]}, {dirs = ["EGRESS"]}).dirs, 0)`,
			},
		}

		for _, tc := range rejectCases {
			t.Run("reject_"+tc.name, func(t *testing.T) {
				t.Parallel()
				base := buildBase(tc.extraLocals, tc.dirExpr, true)
				if msg := scanner.VerifyFileRemediation("infra/loop18_b5_reject_"+tc.name+".tf", []byte(base), []byte(headLiteralEgressWithDest), accessRules, pol); msg == "" {
					t.Fatalf("%s (%s): expected VerifyFileRemediation to reject flipping to EGRESS", tc.name, tc.dirExpr)
				}
			})
		}
	})
}
