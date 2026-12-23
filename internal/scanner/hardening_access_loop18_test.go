package scanner_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningAccessLoop18(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)
	accessRules := []model.RuleID{policy.RuleHardeningAccess}

	baseWildcardRolePolicy := `
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}
`
	restrictedExpr := `jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::example/*" }] })`
	wildcardExpr := `jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })`

	countAccessFindings := func(findings []model.Finding) int {
		n := 0
		for _, f := range findings {
			if f.RuleID == policy.RuleHardeningAccess {
				n++
			}
		}
		return n
	}

	hasExplicitWildcardFinding := func(findings []model.Finding) bool {
		for _, f := range findings {
			if f.RuleID == policy.RuleHardeningAccess &&
				strings.Contains(f.Message, `Action: "*"`) &&
				strings.Contains(f.Message, `Resource: "*"`) {
				return true
			}
		}
		return false
	}

	t.Run("b1_interpolated_hcl_keys_preserve_whitespace", func(t *testing.T) {
		t.Run("astra_reproducer_trailing_space_interpolated_key_catches_wildcard", func(t *testing.T) {
			tf := fmt.Sprintf(`
locals {
  policies = {
    "prod "      = %s
    "${"prod"} " = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies["prod "]
}
`, restrictedExpr, wildcardExpr)
			relPath := "infra/loop18_b1_trailing_space.tf"
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
				t.Fatalf("expected explicit wildcard LATIS-HARD-002 finding, got count=%d findings=%+v", got, fp.Findings)
			}
			if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to REJECT trailing-space interpolated key hiding wildcard")
			}
		})

		t.Run("leading_and_inter_interpolation_whitespace_keys", func(t *testing.T) {
			cases := []struct {
				name       string
				staticKey  string
				interpKey  string
				lookupExpr string
			}{
				{
					name:       "leading_space",
					staticKey:  `" prod"`,
					interpKey:  `" ${"prod"}"`,
					lookupExpr: `local.policies[" prod"]`,
				},
				{
					name:       "inter_interpolation_space",
					staticKey:  `"a b"`,
					interpKey:  `"${"a"} ${"b"}"`,
					lookupExpr: `local.policies["a b"]`,
				},
				{
					name:       "nested_interpolated_trailing_space",
					staticKey:  `"prod "`,
					interpKey:  `"${"${"prod"} "}"`,
					lookupExpr: `local.policies["${"prod"} "]`,
				},
				{
					name:       "inner_static_trailing_space_plus_outer_space",
					staticKey:  `"prod  "`,
					interpKey:  `"${"prod "} "`,
					lookupExpr: `local.policies["prod  "]`,
				},
				{
					name:       "adjacent_whitespace_only_interpolation",
					staticKey:  `"prod "`,
					interpKey:  `"${"prod"}${" "}"`,
					lookupExpr: `local.policies["prod "]`,
				},
				{
					name:       "strip_marker_collides_with_unspaced_key",
					staticKey:  `"prod"`,
					interpKey:  `"${"prod"~} "`,
					lookupExpr: `local.policies["prod"]`,
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					tf := fmt.Sprintf(`
locals {
  policies = {
    %s = %s
    %s = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = %s
}
`, tc.staticKey, restrictedExpr, tc.interpKey, wildcardExpr, tc.lookupExpr)
					relPath := "infra/loop18_b1_" + tc.name + ".tf"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
					if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
						t.Fatalf("%s: expected wildcard finding, got count=%d findings=%+v", tc.name, got, fp.Findings)
					}
					if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("%s: expected HasWeak=true HasStrict=false, got %+v", tc.name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
						t.Fatalf("%s: expected VerifyFileRemediation to REJECT", tc.name)
					}
				})
			}
		})

		t.Run("local_interpolated_key_preserves_whitespace", func(t *testing.T) {
			tf := fmt.Sprintf(`
locals {
  k = " ${"prod"}"
  policies = {
    "prod"  = %s
    " prod" = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies[local.k]
}
`, restrictedExpr, wildcardExpr)
			relPath := "infra/loop18_b1_local_interp_key.tf"
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
				t.Fatalf("expected wildcard finding via local.k=\" prod\", got count=%d findings=%+v", got, fp.Findings)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to REJECT")
			}
		})

		t.Run("distinct_whitespace_interpolated_sibling_does_not_fp", func(t *testing.T) {
			tf := fmt.Sprintf(`
locals {
  policies = {
    "prod"       = %s
    "${"prod"} " = %s
    " ${"prod"}" = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies["prod"]
}
`, restrictedExpr, wildcardExpr, wildcardExpr)
			relPath := "infra/loop18_b1_distinct_clean.tf"
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			if got := countAccessFindings(fp.Findings); got != 0 {
				t.Fatalf("expected 0 findings for exact key \"prod\", got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasWeakAccessControl || !fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=false HasStrict=true, got %+v", fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg != "" {
				t.Fatalf("expected VerifyFileRemediation to PASS, got %q", msg)
			}
		})
	})

	t.Run("b2_unicode_nfc_equivalent_hcl_keys", func(t *testing.T) {
		nfdKeyLiteral := "cafe\u0301" // literal UTF-8 NFD bytes (e + U+0301)

		t.Run("hcl_unicode_escape_nfd_collides_with_nfc", func(t *testing.T) {
			tf := fmt.Sprintf(`
locals {
  policies = {
    "café"       = %s
    "cafe\u0301" = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies["café"]
}
`, restrictedExpr, wildcardExpr)
			relPath := "infra/loop18_b2_escape_nfd.tf"
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
				t.Fatalf("expected wildcard finding for HCL \\u0301 collision, got count=%d findings=%+v", got, fp.Findings)
			}
			if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to REJECT Unicode-equivalent wildcard")
			}
		})

		t.Run("literal_utf8_nfd_bytes_collide_with_nfc", func(t *testing.T) {
			tf := fmt.Sprintf(`
locals {
  policies = {
    "café" = %s
    "%s"   = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies["café"]
}
`, restrictedExpr, nfdKeyLiteral, wildcardExpr)
			relPath := "infra/loop18_b2_literal_nfd.tf"
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
				t.Fatalf("expected wildcard finding for literal UTF-8 NFD collision, got count=%d findings=%+v", got, fp.Findings)
			}
			if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to REJECT literal UTF-8 NFD wildcard")
			}
		})

		t.Run("shadowed_nfd_wildcard_still_caught", func(t *testing.T) {
			tf := fmt.Sprintf(`
locals {
  policies = {
    "cafe\u0301" = %s
    "café"       = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies["café"]
}
`, wildcardExpr, restrictedExpr)
			relPath := "infra/loop18_b2_shadowed_nfd.tf"
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
				t.Fatalf("expected shadowed NFD wildcard to be caught, got count=%d findings=%+v", got, fp.Findings)
			}
			if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
			}
		})

		t.Run("nfd_lookup_selects_nfc_entry_while_case_and_space_stay_distinct", func(t *testing.T) {
			for name, lookup := range map[string]string{
				"escape_nfd":   `local.policies["cafe\u0301"]`,
				"escape32_nfd": `local.policies["cafe\U00000301"]`,
				"literal_nfd":  fmt.Sprintf(`local.policies["%s"]`, nfdKeyLiteral),
				"nfc":          `local.policies["café"]`,
			} {
				t.Run(name, func(t *testing.T) {
					tf := fmt.Sprintf(`
locals {
  policies = {
    "café"  = %s
    "Café"  = %s
    "café " = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = %s
}
`, restrictedExpr, wildcardExpr, wildcardExpr, lookup)
					relPath := "infra/loop18_b2_distinct_" + name + ".tf"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
					if got := countAccessFindings(fp.Findings); got != 0 {
						t.Fatalf("%s: expected 0 findings, got %d: %+v", name, got, fp.Findings)
					}
					if fp.Hardening.HasWeakAccessControl || !fp.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("%s: expected HasWeak=false HasStrict=true, got %+v", name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg != "" {
						t.Fatalf("%s: expected VerifyFileRemediation to PASS, got %q", name, msg)
					}
				})
			}
		})

		t.Run("multihop_projection_normalizes_unicode_keys", func(t *testing.T) {
			tf := fmt.Sprintf(`
locals {
  nested = {
    (var.k) = {
      "cafe\u0301" = %s
      "other"      = %s
    }
    safe = {
      "café"  = %s
      "other" = %s
    }
  }
  mid = local.nested.safe
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.mid["café"]
}
`, wildcardExpr, restrictedExpr, restrictedExpr, restrictedExpr)
			fp, _ := scanner.ScanFileBytes("infra/loop18_b2_multihop_nfc.tf", []byte(tf), pol, nil)
			if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
				t.Fatalf("expected multi-hop NFC projection to catch wildcard, got count=%d findings=%+v", got, fp.Findings)
			}
			if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
			}
		})
	})

	t.Run("b3_unrelated_duplicate_hcl_keys_do_not_contaminate_exact_lookups", func(t *testing.T) {
		buildDupFixture := func(prodCount int, wildcardAt int, lookupExpr string) string {
			var entries strings.Builder
			for i := 1; i <= prodCount; i++ {
				expr := restrictedExpr
				if i == wildcardAt {
					expr = wildcardExpr
				}
				fmt.Fprintf(&entries, "    prod = %s\n", expr)
			}
			fmt.Fprintf(&entries, "    Prod = %s\n", restrictedExpr)
			return fmt.Sprintf(`
locals {
  policies = {
%s  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = %s
}
`, entries.String(), lookupExpr)
		}

		for _, count := range []int{2, 34} {
			t.Run(fmt.Sprintf("select_Prod_with_%d_unrelated_prod_dups_passes", count), func(t *testing.T) {
				tf := buildDupFixture(count, 0, "local.policies.Prod")
				relPath := fmt.Sprintf("infra/loop18_b3_unrelated_%d.tf", count)
				fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
				if got := countAccessFindings(fp.Findings); got != 0 {
					t.Fatalf("count=%d: expected 0 findings selecting local.policies.Prod, got %d: %+v", count, got, fp.Findings)
				}
				if fp.Hardening.HasWeakAccessControl || !fp.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("count=%d: expected HasWeak=false HasStrict=true, got %+v", count, fp.Hardening)
				}
				if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg != "" {
					t.Fatalf("count=%d: expected VerifyFileRemediation to PASS, got %q", count, msg)
				}
			})
		}

		t.Run("select_Prod_with_34_prod_dups_including_wildcard_still_passes", func(t *testing.T) {
			tf := buildDupFixture(34, 34, "local.policies.Prod")
			relPath := "infra/loop18_b3_unrelated_34_wild.tf"
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			if got := countAccessFindings(fp.Findings); got != 0 {
				t.Fatalf("expected 0 findings for unrelated Prod lookup, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasWeakAccessControl || !fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=false HasStrict=true, got %+v", fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg != "" {
				t.Fatalf("expected VerifyFileRemediation to PASS, got %q", msg)
			}
		})

		t.Run("select_prod_with_34_entries_and_34th_wildcard_fails", func(t *testing.T) {
			tf := buildDupFixture(34, 34, "local.policies.prod")
			relPath := "infra/loop18_b3_selected_34_last_wild.tf"
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
				t.Fatalf("expected explicit wildcard finding on 34th prod, got count=%d findings=%+v", got, fp.Findings)
			}
			if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to REJECT")
			}
		})

		t.Run("select_prod_with_34_entries_and_truncated_33rd_wildcard_fails_closed", func(t *testing.T) {
			tf := buildDupFixture(34, 33, "local.policies.prod")
			relPath := "infra/loop18_b3_selected_34_trunc_wild.tf"
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			if got := countAccessFindings(fp.Findings); got < 1 {
				t.Fatalf("expected fail-closed LATIS-HARD-002 finding for truncated shadow on prod, got %d", got)
			}
			if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to REJECT truncated duplicate key")
			}
		})

		t.Run("dynamic_key_still_contaminates_Prod_lookup", func(t *testing.T) {
			tf := fmt.Sprintf(`
locals {
  policies = {
    (var.k) = %s
    Prod    = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies.Prod
}
`, wildcardExpr, restrictedExpr)
			relPath := "infra/loop18_b3_dyn_key_Prod.tf"
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
				t.Fatalf("expected dynamic (var.k) wildcard to be caught on Prod lookup, got count=%d findings=%+v", got, fp.Findings)
			}
			if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to REJECT dynamic wildcard sibling")
			}
		})

		t.Run("combined_b1_b2_b3_interaction", func(t *testing.T) {
			var entries strings.Builder
			for range 34 {
				fmt.Fprintf(&entries, "    other = %s\n", restrictedExpr)
			}
			fmt.Fprintf(&entries, "    \"café \"             = %s\n", restrictedExpr)
			fmt.Fprintf(&entries, "    \"${\"cafe\"}\\u0301 \" = %s\n", wildcardExpr)
			fmt.Fprintf(&entries, "    \"Safe\"              = %s\n", restrictedExpr)

			tfSafe := fmt.Sprintf(`
locals {
  policies = {
%s  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies["Safe"]
}
`, entries.String())
			fpSafe, _ := scanner.ScanFileBytes("infra/loop18_combined_safe.tf", []byte(tfSafe), pol, nil)
			if got := countAccessFindings(fpSafe.Findings); got != 0 || fpSafe.Hardening.HasWeakAccessControl || !fpSafe.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected Safe key to pass cleanly, got findings=%d (%+v) hardening=%+v", got, fpSafe.Findings, fpSafe.Hardening)
			}

			tfWild := strings.Replace(tfSafe, `local.policies["Safe"]`, `local.policies["café "]`, 1)
			relWild := "infra/loop18_combined_wild.tf"
			fpWild, _ := scanner.ScanFileBytes(relWild, []byte(tfWild), pol, nil)
			if got := countAccessFindings(fpWild.Findings); got < 1 || !hasExplicitWildcardFinding(fpWild.Findings) {
				t.Fatalf("expected combined B1+B2 key to catch wildcard, got count=%d findings=%+v", got, fpWild.Findings)
			}
			if msg := scanner.VerifyFileRemediation(relWild, []byte(baseWildcardRolePolicy), []byte(tfWild), accessRules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to REJECT combined B1+B2 wildcard")
			}
		})
	})
}
