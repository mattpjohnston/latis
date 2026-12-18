package scanner_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningAccessLoop19(t *testing.T) {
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

	t.Run("b1_heredoc_keys_preserve_exact_spans_and_newline", func(t *testing.T) {
		t.Run("astra_reproducer_standard_heredoc_selects_trailing_newline_wildcard", func(t *testing.T) {
			tf := fmt.Sprintf(`
locals {
  here = <<EOT
prod
EOT
  policies = {
    "prod"   = %s
    "prod\n" = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies[local.here]
}
`, restrictedExpr, wildcardExpr)
			relPath := "infra/loop19_b1_standard_heredoc.tf"
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
				t.Fatalf("expected explicit wildcard LATIS-HARD-002 finding, got count=%d findings=%+v", got, fp.Findings)
			}
			if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to REJECT heredoc key selecting wildcard policy")
			}
		})

		t.Run("indented_heredoc_variants_and_crlf", func(t *testing.T) {
			cases := []struct {
				name        string
				hereExpr    string
				strictKey   string
				wildcardKey string
			}{
				{
					name: "indented_spaces",
					hereExpr: `<<-EOT
    prod
  EOT`,
					strictKey:   `"prod"`,
					wildcardKey: `"prod\n"`,
				},
				{
					name: "indented_closing_deeper_than_content",
					hereExpr: `<<-EOT
  prod
    EOT`,
					strictKey:   `"prod"`,
					wildcardKey: `"prod\n"`,
				},
				{
					name:        "indented_tabs",
					hereExpr:    "<<-EOT\n\tprod\n\tEOT",
					strictKey:   `"prod"`,
					wildcardKey: `"prod\n"`,
				},
				{
					name:        "standard_heredoc_leading_and_trailing_spaces",
					hereExpr:    "<<EOT\n  prod  \nEOT",
					strictKey:   `"prod"`,
					wildcardKey: `"  prod  \n"`,
				},
				{
					name:        "indented_heredoc_preserves_trailing_space_and_blank_ws_line",
					hereExpr:    "<<-EOT\n    a\n  \n    b \n  EOT",
					strictKey:   `"a\n\nb\n"`,
					wildcardKey: `"a\n  \nb \n"`,
				},
				{
					name:        "standard_heredoc_crlf",
					hereExpr:    "<<EOT\r\nprod\r\nEOT",
					strictKey:   `"prod\n"`,
					wildcardKey: `"prod\r\n"`,
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					tf := fmt.Sprintf(`
locals {
  here = %s
  policies = {
    %s = %s
    %s = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies[local.here]
}
`, tc.hereExpr, tc.strictKey, restrictedExpr, tc.wildcardKey, wildcardExpr)
					relPath := "infra/loop19_b1_" + tc.name + ".tf"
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

		t.Run("heredoc_with_interpolation_and_strip_markers", func(t *testing.T) {
			cases := []struct {
				name        string
				hereExpr    string
				strictKey   string
				wildcardKey string
			}{
				{
					name: "standard_heredoc_interpolation_keeps_newline",
					hereExpr: `<<EOT
${"prod"}
EOT`,
					strictKey:   `"prod"`,
					wildcardKey: `"prod\n"`,
				},
				{
					name: "indented_heredoc_interpolation_keeps_newline",
					hereExpr: `<<-EOT
  ${"prod"}
  EOT`,
					strictKey:   `"prod"`,
					wildcardKey: `"prod\n"`,
				},
				{
					name: "indented_heredoc_multiline_interpolation_not_stripped",
					hereExpr: `<<-EOT
    a
  ${"b\nc"}
  EOT`,
					strictKey:   `"a\nb\nc\n"`,
					wildcardKey: `"  a\nb\nc\n"`,
				},
				{
					name: "leading_strip_marker_only_keeps_trailing_newline",
					hereExpr: `<<EOT
  ${~"prod"}
EOT`,
					strictKey:   `"prod"`,
					wildcardKey: `"prod\n"`,
				},
				{
					name: "trailing_strip_marker_removes_trailing_newline",
					hereExpr: `<<EOT
${"prod"~}
EOT`,
					strictKey:   `"prod\n"`,
					wildcardKey: `"prod"`,
				},
				{
					name:        "both_strip_markers_remove_surrounding_space_and_newline",
					hereExpr:    "<<EOT\n  ${~\"prod\"~}  \nEOT",
					strictKey:   `"prod\n"`,
					wildcardKey: `"prod"`,
				},
				{
					name: "indented_heredoc_strip_marker_precedes_flush_indent",
					hereExpr: `<<-EOT
  a
  ${~"b"~}
  c
  EOT`,
					strictKey:   `"a\nbc\n"`,
					wildcardKey: `"  a\nb  c\n"`,
				},
			}
			for _, tc := range cases {
				t.Run(tc.name+"_via_local", func(t *testing.T) {
					tf := fmt.Sprintf(`
locals {
  here = %s
  policies = {
    %s = %s
    %s = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies[local.here]
}
`, tc.hereExpr, tc.strictKey, restrictedExpr, tc.wildcardKey, wildcardExpr)
					relPath := "infra/loop19_b1_local_" + tc.name + ".tf"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
					if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
						t.Fatalf("%s (local): expected wildcard finding, got count=%d findings=%+v", tc.name, got, fp.Findings)
					}
					if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("%s (local): expected HasWeak=true HasStrict=false, got %+v", tc.name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
						t.Fatalf("%s (local): expected VerifyFileRemediation to REJECT", tc.name)
					}
				})

				t.Run(tc.name+"_inline_index", func(t *testing.T) {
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
  policy = local.policies[%s
  ]
}
`, tc.strictKey, restrictedExpr, tc.wildcardKey, wildcardExpr, tc.hereExpr)
					relPath := "infra/loop19_b1_inline_" + tc.name + ".tf"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
					if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
						t.Fatalf("%s (inline): expected wildcard finding, got count=%d findings=%+v", tc.name, got, fp.Findings)
					}
					if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("%s (inline): expected HasWeak=true HasStrict=false, got %+v", tc.name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
						t.Fatalf("%s (inline): expected VerifyFileRemediation to REJECT", tc.name)
					}
				})
			}
		})

		t.Run("heredoc_object_key_and_shadow_collision", func(t *testing.T) {
			tf := fmt.Sprintf(`
locals {
  policies = {
    (<<EOT
prod
EOT
    ) = %s
    "prod\n" = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies["prod\n"]
}
`, wildcardExpr, restrictedExpr)
			relPath := "infra/loop19_b1_heredoc_shadow.tf"
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
				t.Fatalf("expected shadowed heredoc key wildcard finding, got count=%d findings=%+v", got, fp.Findings)
			}
			if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to REJECT shadowed heredoc key wildcard")
			}
		})

		t.Run("non_fp_controls_strict_selected_via_heredoc", func(t *testing.T) {
			cases := []struct {
				name        string
				hereExpr    string
				strictKey   string
				wildcardKey string
			}{
				{
					name: "standard_heredoc_strict_newline_key",
					hereExpr: `<<EOT
prod
EOT`,
					strictKey:   `"prod\n"`,
					wildcardKey: `"prod"`,
				},
				{
					name: "indented_heredoc_strict_newline_key",
					hereExpr: `<<-EOT
  prod
  EOT`,
					strictKey:   `"prod\n"`,
					wildcardKey: `"prod"`,
				},
				{
					name:        "strip_marker_heredoc_strict_unnewline_key",
					hereExpr:    "<<EOT\n  ${~\"prod\"~}  \nEOT",
					strictKey:   `"prod"`,
					wildcardKey: `"prod\n"`,
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					tf := fmt.Sprintf(`
locals {
  here = %s
  policies = {
    %s = %s
    %s = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies[local.here]
}
`, tc.hereExpr, tc.wildcardKey, wildcardExpr, tc.strictKey, restrictedExpr)
					relPath := "infra/loop19_b1_clean_" + tc.name + ".tf"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
					if got := countAccessFindings(fp.Findings); got != 0 {
						t.Fatalf("%s: expected 0 findings, got %d: %+v", tc.name, got, fp.Findings)
					}
					if fp.Hardening.HasWeakAccessControl || !fp.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("%s: expected HasWeak=false HasStrict=true, got %+v", tc.name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg != "" {
						t.Fatalf("%s: expected VerifyFileRemediation to PASS, got %q", tc.name, msg)
					}
				})
			}
		})

		t.Run("ordinary_heredoc_indented_closing_delimiter_direct_iam_policy", func(t *testing.T) {
			wildcardCases := []struct {
				name       string
				closeDelim string
			}{
				{name: "spaces_closing_delimiter", closeDelim: "  EOT"},
				{name: "tab_closing_delimiter", closeDelim: "\tEOT"},
				{name: "mixed_ws_closing_delimiter", closeDelim: " \t EOT"},
			}
			for _, tc := range wildcardCases {
				t.Run(tc.name, func(t *testing.T) {
					tf := "resource \"aws_iam_role_policy\" \"p\" {\n" +
						"  role = \"app\"\n" +
						"  name = \"p\"\n" +
						"  policy = <<EOT\n" +
						"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}\n" +
						tc.closeDelim + "\n" +
						"}\n"
					relPath := "infra/loop19_b1_direct_indented_close_" + tc.name + ".tf"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
					if got := countAccessFindings(fp.Findings); got != 1 || !hasExplicitWildcardFinding(fp.Findings) {
						t.Fatalf("%s: expected 1 explicit wildcard finding, got count=%d findings=%+v", tc.name, got, fp.Findings)
					}
					if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("%s: expected HasWeak=true HasStrict=false, got %+v", tc.name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
						t.Fatalf("%s: expected VerifyFileRemediation to REJECT", tc.name)
					}
				})
			}

			t.Run("strict_direct_policy_with_indented_closing_delimiter_passes", func(t *testing.T) {
				tf := "resource \"aws_iam_role_policy\" \"p\" {\n" +
					"  role = \"app\"\n" +
					"  name = \"p\"\n" +
					"  policy = <<EOT\n" +
					"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::example/*\"}]}\n" +
					"  EOT\n" +
					"}\n"
				relPath := "infra/loop19_b1_direct_indented_close_strict.tf"
				fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
				if got := countAccessFindings(fp.Findings); got != 0 {
					t.Fatalf("expected 0 findings for strict direct heredoc with indented closer, got %d: %+v", got, fp.Findings)
				}
				if fp.Hardening.HasWeakAccessControl || !fp.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("expected HasWeak=false HasStrict=true, got %+v", fp.Hardening)
				}
				if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg != "" {
					t.Fatalf("expected VerifyFileRemediation to PASS, got %q", msg)
				}
			})
		})

		t.Run("ordinary_heredoc_indented_closing_delimiter_keyed_lookup", func(t *testing.T) {
			cases := []struct {
				name        string
				hereExpr    string
				strictKey   string
				wildcardKey string
			}{
				{
					name:        "spaces_closing_delimiter_selects_trailing_newline",
					hereExpr:    "<<EOT\nprod\n  EOT",
					strictKey:   `"prod"`,
					wildcardKey: `"prod\n"`,
				},
				{
					name:        "tab_closing_delimiter_selects_trailing_newline",
					hereExpr:    "<<EOT\nprod\n\tEOT",
					strictKey:   `"prod"`,
					wildcardKey: `"prod\n"`,
				},
				{
					name:        "ordinary_heredoc_preserves_body_indent_despite_indented_closer",
					hereExpr:    "<<EOT\n  prod\n  EOT",
					strictKey:   `"prod\n"`,
					wildcardKey: `"  prod\n"`,
				},
				{
					name:        "empty_ordinary_heredoc_with_indented_closer_selects_empty_key",
					hereExpr:    "<<EOT\n  EOT",
					strictKey:   `"  "`,
					wildcardKey: `""`,
				},
				{
					name:        "interpolated_ordinary_heredoc_with_indented_closer_preserves_body_indent",
					hereExpr:    "<<EOT\n  ${\"prod\"}\n  EOT",
					strictKey:   `"prod\n"`,
					wildcardKey: `"  prod\n"`,
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					tf := fmt.Sprintf(`
locals {
  here = %s
  policies = {
    %s = %s
    %s = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies[local.here]
}
`, tc.hereExpr, tc.strictKey, restrictedExpr, tc.wildcardKey, wildcardExpr)
					relPath := "infra/loop19_b1_keyed_indented_close_" + tc.name + ".tf"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
					if got := countAccessFindings(fp.Findings); got != 1 || !hasExplicitWildcardFinding(fp.Findings) {
						t.Fatalf("%s: expected 1 explicit wildcard finding, got count=%d findings=%+v", tc.name, got, fp.Findings)
					}
					if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("%s: expected HasWeak=true HasStrict=false, got %+v", tc.name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
						t.Fatalf("%s: expected VerifyFileRemediation to REJECT", tc.name)
					}
				})
			}

			t.Run("strict_keyed_lookup_with_indented_closer_passes", func(t *testing.T) {
				tf := fmt.Sprintf(`
locals {
  here = %s
  policies = {
    "prod"   = %s
    "prod\n" = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies[local.here]
}
`, "<<EOT\nprod\n  EOT", wildcardExpr, restrictedExpr)
				relPath := "infra/loop19_b1_keyed_indented_close_strict.tf"
				fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
				if got := countAccessFindings(fp.Findings); got != 0 {
					t.Fatalf("expected 0 findings for strict keyed lookup with indented closer, got %d: %+v", got, fp.Findings)
				}
				if fp.Hardening.HasWeakAccessControl || !fp.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("expected HasWeak=false HasStrict=true, got %+v", fp.Hardening)
				}
				if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg != "" {
					t.Fatalf("expected VerifyFileRemediation to PASS, got %q", msg)
				}
			})
		})
	})

	t.Run("b2_empty_hcl_object_keys_are_valid_concrete_keys", func(t *testing.T) {
		t.Run("astra_reproducer_empty_key_wildcard_caught", func(t *testing.T) {
			tf := fmt.Sprintf(`
locals {
  policies = {
    "" = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies[""]
}
`, wildcardExpr)
			relPath := "infra/loop19_b2_empty_key_wildcard.tf"
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
				t.Fatalf("expected explicit wildcard LATIS-HARD-002 finding for empty key, got count=%d findings=%+v", got, fp.Findings)
			}
			if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to REJECT empty-key wildcard policy")
			}
		})

		t.Run("empty_key_restricted_non_fp_and_strict_credit", func(t *testing.T) {
			tf := fmt.Sprintf(`
locals {
  policies = {
    "" = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies[""]
}
`, restrictedExpr)
			relPath := "infra/loop19_b2_empty_key_strict.tf"
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			if got := countAccessFindings(fp.Findings); got != 0 {
				t.Fatalf("expected 0 findings for strict empty-key policy, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasWeakAccessControl || !fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=false HasStrict=true, got %+v", fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg != "" {
				t.Fatalf("expected VerifyFileRemediation to PASS for strict empty-key policy, got %q", msg)
			}
		})

		t.Run("empty_key_shadowed_duplicates_caught", func(t *testing.T) {
			cases := []struct {
				name   string
				key1   string
				key2   string
				lookup string
			}{
				{
					name:   "literal_empty_duplicate",
					key1:   `""`,
					key2:   `""`,
					lookup: `local.policies[""]`,
				},
				{
					name:   "interpolated_empty_shadows_literal_empty",
					key1:   `""`,
					key2:   `"${""}"`,
					lookup: `local.policies[""]`,
				},
				{
					name: "empty_heredoc_collides_with_literal_empty",
					key1: `(<<EOT
EOT
)`,
					key2:   `""`,
					lookup: `local.policies[""]`,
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
`, tc.key1, wildcardExpr, tc.key2, restrictedExpr, tc.lookup)
					relPath := "infra/loop19_b2_shadow_" + tc.name + ".tf"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
					if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
						t.Fatalf("%s: expected shadowed empty-key wildcard finding, got count=%d findings=%+v", tc.name, got, fp.Findings)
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

		t.Run("empty_key_distinct_from_space_and_prod", func(t *testing.T) {
			tfEmptyStrict := fmt.Sprintf(`
locals {
  policies = {
    ""     = %s
    " "    = %s
    "prod" = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies[""]
}
`, restrictedExpr, wildcardExpr, wildcardExpr)
			relStrict := "infra/loop19_b2_distinct_empty_strict.tf"
			fpStrict, _ := scanner.ScanFileBytes(relStrict, []byte(tfEmptyStrict), pol, nil)
			if got := countAccessFindings(fpStrict.Findings); got != 0 {
				t.Fatalf("expected 0 findings when \"\" is strict alongside \" \" and \"prod\" wildcards, got %d: %+v", got, fpStrict.Findings)
			}
			if fpStrict.Hardening.HasWeakAccessControl || !fpStrict.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=false HasStrict=true, got %+v", fpStrict.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relStrict, []byte(baseWildcardRolePolicy), []byte(tfEmptyStrict), accessRules, pol); msg != "" {
				t.Fatalf("expected VerifyFileRemediation to PASS, got %q", msg)
			}

			tfSpaceStrict := fmt.Sprintf(`
locals {
  policies = {
    ""     = %s
    " "    = %s
    "prod" = %s
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies[" "]
}
`, wildcardExpr, restrictedExpr, wildcardExpr)
			relSpace := "infra/loop19_b2_distinct_space_strict.tf"
			fpSpace, _ := scanner.ScanFileBytes(relSpace, []byte(tfSpaceStrict), pol, nil)
			if got := countAccessFindings(fpSpace.Findings); got != 0 {
				t.Fatalf("expected 0 findings when \" \" is strict alongside \"\" wildcard, got %d: %+v", got, fpSpace.Findings)
			}
			if fpSpace.Hardening.HasWeakAccessControl || !fpSpace.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=false HasStrict=true, got %+v", fpSpace.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relSpace, []byte(baseWildcardRolePolicy), []byte(tfSpaceStrict), accessRules, pol); msg != "" {
				t.Fatalf("expected VerifyFileRemediation to PASS, got %q", msg)
			}
		})

		t.Run("multi_hop_and_projected_empty_key_lookups", func(t *testing.T) {
			t.Run("multi_hop_nested_empty_keys_wildcard", func(t *testing.T) {
				tf := fmt.Sprintf(`
locals {
  empty_key = ""
  nested = {
    "" = {
      "" = %s
      " " = %s
    }
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.nested[local.empty_key][""]
}
`, wildcardExpr, restrictedExpr)
				relPath := "infra/loop19_b2_multihop_wild.tf"
				fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
				if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
					t.Fatalf("expected wildcard finding for multi-hop empty key lookup, got count=%d findings=%+v", got, fp.Findings)
				}
				if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
				}
				if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
					t.Fatal("expected VerifyFileRemediation to REJECT multi-hop empty key wildcard")
				}
			})

			t.Run("multi_hop_nested_empty_keys_strict", func(t *testing.T) {
				tf := fmt.Sprintf(`
locals {
  empty_key = <<EOT
EOT
  nested = {
    "" = {
      "" = %s
      " " = %s
    }
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.nested[local.empty_key][""]
}
`, restrictedExpr, wildcardExpr)
				relPath := "infra/loop19_b2_multihop_strict.tf"
				fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
				if got := countAccessFindings(fp.Findings); got != 0 {
					t.Fatalf("expected 0 findings for strict multi-hop empty key lookup, got %d: %+v", got, fp.Findings)
				}
				if fp.Hardening.HasWeakAccessControl || !fp.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("expected HasWeak=false HasStrict=true, got %+v", fp.Hardening)
				}
				if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg != "" {
					t.Fatalf("expected VerifyFileRemediation to PASS, got %q", msg)
				}
			})

			t.Run("shadowed_outer_object_projects_empty_inner_key", func(t *testing.T) {
				tf := fmt.Sprintf(`
locals {
  outer = {
    env = { "" = %s }
    env = { "" = %s }
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.outer["env"][""]
}
`, wildcardExpr, restrictedExpr)
				relPath := "infra/loop19_b2_projected_shadow.tf"
				fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
				if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
					t.Fatalf("expected wildcard finding from shadowed outer object projected via \"\", got count=%d findings=%+v", got, fp.Findings)
				}
				if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
				}
				if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
					t.Fatal("expected VerifyFileRemediation to REJECT shadowed outer object projecting empty-key wildcard")
				}
			})

			t.Run("jsonencode_duplicate_empty_key_blocks_strict_credit_while_single_empty_key_passes", func(t *testing.T) {
				tfDup := `
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = jsonencode({
    "" = "first"
    "" = "second"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:GetObject"
      Resource = "arn:aws:s3:::example/*"
    }]
  })
}
`
				relDup := "infra/loop19_b2_jsonencode_dup_empty_key.tf"
				fpDup, _ := scanner.ScanFileBytes(relDup, []byte(tfDup), pol, nil)
				if fpDup.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("expected duplicate empty key in jsonencode to suppress strict credit, got %+v", fpDup.Hardening)
				}
				if msg := scanner.VerifyFileRemediation(relDup, []byte(baseWildcardRolePolicy), []byte(tfDup), accessRules, pol); msg == "" {
					t.Fatal("expected VerifyFileRemediation to REJECT duplicate empty key in jsonencode")
				}

				tfSingle := `
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = jsonencode({
    "" = "only"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:GetObject"
      Resource = "arn:aws:s3:::example/*"
    }]
  })
}
`
				relSingle := "infra/loop19_b2_jsonencode_single_empty_key.tf"
				fpSingle, _ := scanner.ScanFileBytes(relSingle, []byte(tfSingle), pol, nil)
				if got := countAccessFindings(fpSingle.Findings); got != 0 {
					t.Fatalf("expected 0 findings for single empty key in strict jsonencode, got %d: %+v", got, fpSingle.Findings)
				}
				if !fpSingle.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("expected HasStrict=true for single empty key in strict jsonencode, got %+v", fpSingle.Hardening)
				}
				if msg := scanner.VerifyFileRemediation(relSingle, []byte(baseWildcardRolePolicy), []byte(tfSingle), accessRules, pol); msg != "" {
					t.Fatalf("expected VerifyFileRemediation to PASS for single empty key in strict jsonencode, got %q", msg)
				}
			})

			t.Run("dynamic_for_each_empty_key_catches_wildcard", func(t *testing.T) {
				tf := `
data "aws_iam_policy_document" "doc" {
  dynamic "statement" {
    for_each = {
      "" = {
        actions   = ["*"]
        resources = ["*"]
      }
    }
    content {
      effect    = "Allow"
      actions   = statement.value.actions
      resources = statement.value.resources
    }
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = data.aws_iam_policy_document.doc.json
}
`
				relPath := "infra/loop19_b2_foreach_empty_key.tf"
				fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
				if got := countAccessFindings(fp.Findings); got < 1 || !hasExplicitWildcardFinding(fp.Findings) {
					t.Fatalf("expected wildcard finding from dynamic statement with empty for_each key, got count=%d findings=%+v", got, fp.Findings)
				}
				if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
				}
				if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
					t.Fatal("expected VerifyFileRemediation to REJECT dynamic for_each empty-key wildcard")
				}
			})
		})
	})
}
