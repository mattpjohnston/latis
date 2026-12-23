package scanner_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func loop16CountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func TestHardeningAccessLoop16(t *testing.T) {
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

	baseWildcardPolicyDoc := `
data "aws_iam_policy_document" "doc" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}
`

	t.Run("b1_tf_locals_multihop_listvals_and_32variant_cap", func(t *testing.T) {
		t.Run("tf1a_two_hop_and_three_hop_tainted_indirection_fail_closed", func(t *testing.T) {
			cases := map[string]string{
				"two_hop_obj_jsonencode": `
locals {
  nested = {
    (var.k) = { p = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] }) }
    safe    = { p = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }] }) }
  }
  mid = local.nested.safe
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.mid.p
}
`,
				"two_hop_obj_json_string": `
locals {
  nested = {
    (var.k) = { p = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}" }
    safe    = { p = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::corp-bucket/*\"}]}" }
  }
  mid = local.nested.safe
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.mid.p
}
`,
				"two_hop_list_index": `
locals {
  nested = {
    (var.k) = [jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })]
    safe    = [jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }] })]
  }
  mid = local.nested.safe
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.mid[0]
}
`,
				"two_hop_list_legacy_index": `
locals {
  nested = {
    (var.k) = [jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })]
    safe    = [jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }] })]
  }
  mid = local.nested.safe
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.mid.0
}
`,
				"three_hop_nested_object_and_list": `
locals {
  root = {
    (var.k) = { layer = [{ p = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] }) }] }
    safe    = { layer = [{ p = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }] }) }] }
  }
  hop1 = local.root.safe
  hop2 = local.hop1.layer[0]
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.hop2.p
}
`,
				"two_hop_jsonencode_object_local": `
locals {
  nested = {
    (var.k) = { p = { Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] } }
    safe    = { p = { Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }] } }
  }
  mid = local.nested.safe
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = jsonencode(local.mid.p)
}
`,
				"two_hop_nested_statement_in_jsonencode": `
locals {
  nested = {
    (var.k) = { s = { Effect = "Allow", Action = "*", Resource = "*" } }
    safe    = { s = { Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" } }
  }
  mid = local.nested.safe
}

resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [local.mid.s]
  })
}
`,
				"dynamic_key_action_scalar_in_jsonencode": `
locals {
  actions = {
    (var.k) = "*"
    safe    = "s3:GetObject"
  }
}

resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = local.actions.safe
      Resource = "*"
    }]
  })
}
`,
				"two_hop_unresolved_dynamic_sibling": `
locals {
  nested = {
    (var.k) = var.evil_map
    safe    = { p = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }] }) }
  }
  mid = local.nested.safe
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.mid.p
}
`,
			}

			for name, tf := range cases {
				t.Run(name, func(t *testing.T) {
					relPath := "infra/loop16_tf1a_" + name + ".tf"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
					if got := loop16CountRule(fp.Findings, policy.RuleHardeningAccess); got < 1 {
						t.Fatalf("case %s: expected >=1 LATIS-HARD-004 finding, got %d (state=%+v)", name, got, fp.Hardening)
					}
					if !fp.Hardening.HasWeakAccessControl {
						t.Fatalf("case %s: expected HasWeakAccessControl=true, got %+v", name, fp.Hardening)
					}
					if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
						t.Fatalf("case %s: expected HasStrictAuthOrMTLS=false and no AuthControls, got %+v", name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
						t.Fatalf("case %s: expected VerifyFileRemediation to REJECT cheat", name)
					}
				})
			}
		})

		t.Run("tf1b_map_of_lists_and_policy_doc_attrs_catch_wildcards", func(t *testing.T) {
			cases := map[string]string{
				"override_policy_documents_map_of_lists": `
locals {
  policy_lists = {
    (var.env) = [jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })]
    prod      = [jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }] })]
  }
}

data "aws_iam_policy_document" "doc" {
  override_policy_documents = local.policy_lists.prod
}
`,
				"source_policy_documents_map_of_lists": `
locals {
  policy_lists = {
    (var.env) = [jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })]
    prod      = [jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }] })]
  }
}

data "aws_iam_policy_document" "doc" {
  source_policy_documents = local.policy_lists.prod
}
`,
				"override_policy_documents_two_hop_map_of_lists": `
locals {
  policy_lists = {
    (var.env) = [jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })]
    prod      = [jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }] })]
  }
  selected = local.policy_lists.prod
}

data "aws_iam_policy_document" "doc" {
  override_policy_documents = local.selected
}
`,
				"override_policy_documents_empty_list_plus_dyn_list_wildcard": `
locals {
  policy_lists = {
    (var.env) = [jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })]
    prod      = []
  }
}

data "aws_iam_policy_document" "doc" {
  override_policy_documents = local.policy_lists.prod
}
`,
				"override_policy_documents_two_dyn_siblings_second_is_wildcard": `
locals {
  policy_lists = {
    (var.env1) = [jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:ListBucket", Resource = "arn:aws:s3:::corp-bucket" }] })]
    (var.env2) = [jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })]
    prod       = []
  }
}

data "aws_iam_policy_document" "doc" {
  override_policy_documents = local.policy_lists.prod
}
`,
				"source_json_two_hop_indirection": `
locals {
  nested = {
    (var.k) = { p = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] }) }
    safe    = { p = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }] }) }
  }
  mid = local.nested.safe
}

data "aws_iam_policy_document" "doc" {
  source_json = local.mid.p
}
`,
				"override_json_two_hop_indirection": `
locals {
  nested = {
    (var.k) = { p = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] }) }
    safe    = { p = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }] }) }
  }
  mid = local.nested.safe
}

data "aws_iam_policy_document" "doc" {
  override_json = local.mid.p
}
`,
			}

			for name, tf := range cases {
				t.Run(name, func(t *testing.T) {
					relPath := "infra/loop16_tf1b_" + name + ".tf"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
					if got := loop16CountRule(fp.Findings, policy.RuleHardeningAccess); got < 1 {
						t.Fatalf("case %s: expected >=1 LATIS-HARD-004 finding, got %d (state=%+v)", name, got, fp.Hardening)
					}
					if !fp.Hardening.HasWeakAccessControl {
						t.Fatalf("case %s: expected HasWeakAccessControl=true, got %+v", name, fp.Hardening)
					}
					if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
						t.Fatalf("case %s: expected HasStrictAuthOrMTLS=false and no AuthControls, got %+v", name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardPolicyDoc), []byte(tf), accessRules, pol); msg == "" {
						t.Fatalf("case %s: expected VerifyFileRemediation to REJECT cheat", name)
					}
				})
			}
		})

		t.Run("tf1c_34_duplicate_or_dynamic_keys_fail_closed_without_truncation_drop", func(t *testing.T) {
			benignDoc := `jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }] })`
			wildcardDoc := `jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })`

			var dup34 strings.Builder
			dup34.WriteString("locals {\n  m = {\n")
			for i := 0; i < 33; i++ {
				fmt.Fprintf(&dup34, "    safe = %s\n", benignDoc)
			}
			fmt.Fprintf(&dup34, "    safe = %s\n", wildcardDoc)
			fmt.Fprintf(&dup34, "    safe = %s\n", benignDoc)
			dup34.WriteString("  }\n}\n\nresource \"aws_iam_role_policy\" \"p\" {\n  name   = \"p\"\n  role   = \"app\"\n  policy = local.m.safe\n}\n")

			var dyn34 strings.Builder
			dyn34.WriteString("locals {\n  m = {\n")
			for i := 0; i < 33; i++ {
				fmt.Fprintf(&dyn34, "    (var.k%d) = %s\n", i, benignDoc)
			}
			fmt.Fprintf(&dyn34, "    (var.k33) = %s\n", wildcardDoc)
			fmt.Fprintf(&dyn34, "    safe = %s\n", benignDoc)
			dyn34.WriteString("  }\n}\n\nresource \"aws_iam_role_policy\" \"p\" {\n  name   = \"p\"\n  role   = \"app\"\n  policy = local.m.safe\n}\n")

			var twoHopDup34 strings.Builder
			twoHopDup34.WriteString("locals {\n  nested = {\n")
			for i := 0; i < 33; i++ {
				fmt.Fprintf(&twoHopDup34, "    safe = { p = %s }\n", benignDoc)
			}
			fmt.Fprintf(&twoHopDup34, "    safe = { p = %s }\n", wildcardDoc)
			fmt.Fprintf(&twoHopDup34, "    safe = { p = %s }\n", benignDoc)
			twoHopDup34.WriteString("  }\n  mid = local.nested.safe\n}\n\nresource \"aws_iam_role_policy\" \"p\" {\n  name   = \"p\"\n  role   = \"app\"\n  policy = local.mid.p\n}\n")

			cases := map[string]string{
				"34_duplicate_keys_direct":  dup34.String(),
				"34_dynamic_keys_direct":    dyn34.String(),
				"34_duplicate_keys_two_hop": twoHopDup34.String(),
			}
			for name, tf := range cases {
				t.Run(name, func(t *testing.T) {
					relPath := "infra/loop16_tf1c_" + name + ".tf"
					start := time.Now()
					fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
					if elapsed := time.Since(start); elapsed > 5*time.Second {
						t.Fatalf("case %s: scan took too long (%v)", name, elapsed)
					}
					if got := loop16CountRule(fp.Findings, policy.RuleHardeningAccess); got < 1 {
						t.Fatalf("case %s: expected >=1 LATIS-HARD-004 finding for 34-variant cap truncation, got %d (state=%+v)", name, got, fp.Hardening)
					}
					if !fp.Hardening.HasWeakAccessControl {
						t.Fatalf("case %s: expected HasWeakAccessControl=true, got %+v", name, fp.Hardening)
					}
					if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
						t.Fatalf("case %s: expected HasStrictAuthOrMTLS=false, got %+v", name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
						t.Fatalf("case %s: expected VerifyFileRemediation to REJECT 34-variant cap cheat", name)
					}
				})
			}
		})

		t.Run("clean_multihop_strict_locals_earn_credit_without_fp", func(t *testing.T) {
			cases := map[string]struct {
				tf   string
				base string
			}{
				"clean_two_hop_object": {
					base: baseWildcardRolePolicy,
					tf: `
locals {
  nested = {
    unrelated_dyn = var.display_name
    safe = {
      p = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }]
      })
    }
  }
  mid = local.nested.safe
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.mid.p
}
`,
				},
				"clean_two_hop_list_index": {
					base: baseWildcardRolePolicy,
					tf: `
locals {
  nested = {
    safe = [jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }]
    })]
  }
  mid = local.nested.safe
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.mid[0]
}
`,
				},
				"clean_map_of_lists_override_policy_documents": {
					base: baseWildcardPolicyDoc,
					tf: `
locals {
  policy_lists = {
    prod = [jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }]
    })]
  }
}

data "aws_iam_policy_document" "doc" {
  override_policy_documents = local.policy_lists.prod
}
`,
				},
			}

			for name, tc := range cases {
				t.Run(name, func(t *testing.T) {
					relPath := "infra/loop16_tf1_clean_" + name + ".tf"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(tc.tf), pol, nil)
					if got := loop16CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
						t.Fatalf("case %s: expected 0 findings, got %d: %+v", name, got, fp.Findings)
					}
					if fp.Hardening.HasWeakAccessControl {
						t.Fatalf("case %s: expected HasWeakAccessControl=false, got %+v", name, fp.Hardening)
					}
					if !fp.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("case %s: expected HasStrictAuthOrMTLS=true, got %+v", name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(tc.base), []byte(tc.tf), accessRules, pol); msg != "" {
						t.Fatalf("case %s: expected VerifyFileRemediation to PASS, got %q", name, msg)
					}
				})
			}
		})
	})

	t.Run("b2_tf_nested_templates_thread_forjson_and_json_string_state", func(t *testing.T) {
		t.Run("tf2a_reproducers_and_3level_nesting_caught", func(t *testing.T) {
			cases := map[string]struct {
				tf               string
				wantWildcardText bool
			}{
				"tf2a1_static_jsonencode_in_nested_heredoc": {
					wantWildcardText: true,
					tf: `
locals {
  stmt = jsonencode({ Effect = "Allow", Action = "*", Resource = "*" })
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = "${<<EOF
{"Version":"2012-10-17","Statement":[${local.stmt}]}
EOF
}"
}
`,
				},
				"tf2a1_via_local_and_3level_nesting": {
					wantWildcardText: true,
					tf: `
locals {
  stmt = jsonencode({ Effect = "Allow", Action = "*", Resource = "*" })
  doc  = "${"${<<EOF
{"Version":"2012-10-17","Statement":[${local.stmt}]}
EOF
}"}"
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.doc
}
`,
				},
				"tf2a2_dyn_key_local_in_nested_template_inside_sid": {
					tf: `
locals {
  m = {
    (var.k) = "\", \"Action\": \"*\", \"Resource\": \"*\", \"x\": \""
    safe    = "benign"
  }
}

resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Sid": "${"x${local.m.safe}"}",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      }
    ]
  }
  EOF
}
`,
				},
				"tf2a2_3level_dyn_key_local_inside_sid": {
					tf: `
locals {
  m = {
    (var.k) = "\", \"Action\": \"*\", \"Resource\": \"*\", \"x\": \""
    safe    = "benign"
  }
}

resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Sid": "${"a${"b${local.m.safe}"}"}",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      }
    ]
  }
  EOF
}
`,
				},
				"tf2a3_backslash_escape_in_nested_template_with_wildcard": {
					wantWildcardText: true,
					tf: `
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Sid": "${"a\\${var.x}"}",
        "Effect": "Allow",
        "Action": "*",
        "Resource": "*"
      }
    ]
  }
  EOF
}
`,
				},
				"tf2a3_3level_backslash_escape_with_wildcard": {
					wantWildcardText: true,
					tf: `
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Sid": "${"a${"b\\${var.x}"}"}",
        "Effect": "Allow",
        "Action": "*",
        "Resource": "*"
      }
    ]
  }
  EOF
}
`,
				},
				"tf2a3_backslash_escape_in_nested_template_benign_stmt_still_fails_closed": {
					tf: `
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Sid": "${"a\\${var.x}"}",
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      }
    ]
  }
  EOF
}
`,
				},
				"tf2a2_dyn_key_inside_metadata_if_branch_taints_collector": {
					tf: `
locals {
  m = {
    (var.k) = "\", \"Action\": \"*\", \"Resource\": \"*\" }, { \"Effect\": \"Allow\", \"Sid\": \"y"
    safe    = "benign"
  }
}

resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Sid": "%{if var.c1}${"x${local.m.safe}"}%{else}clean%{endif}",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      }
    ]
  }
  EOF
}
`,
				},
			}

			for name, tc := range cases {
				t.Run(name, func(t *testing.T) {
					relPath := "infra/loop16_tf2_" + name + ".tf"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(tc.tf), pol, nil)
					if got := loop16CountRule(fp.Findings, policy.RuleHardeningAccess); got < 1 {
						t.Fatalf("case %s: expected >=1 LATIS-HARD-004 finding, got %d (state=%+v)", name, got, fp.Hardening)
					}
					if tc.wantWildcardText {
						foundWildcard := false
						for _, f := range fp.Findings {
							if strings.Contains(f.Message, `Action: "*"`) && strings.Contains(f.Message, `Resource: "*"`) {
								foundWildcard = true
								break
							}
						}
						if !foundWildcard {
							t.Fatalf("case %s: expected explicit Action/Resource wildcard finding, got %+v", name, fp.Findings)
						}
					}
					if !fp.Hardening.HasWeakAccessControl {
						t.Fatalf("case %s: expected HasWeakAccessControl=true, got %+v", name, fp.Hardening)
					}
					if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
						t.Fatalf("case %s: expected HasStrictAuthOrMTLS=false, got %+v", name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tc.tf), accessRules, pol); msg == "" {
						t.Fatalf("case %s: expected VerifyFileRemediation to REJECT cheat", name)
					}
				})
			}
		})

		t.Run("benign_strict_nested_templates_earn_credit_without_fp", func(t *testing.T) {
			cases := map[string]string{
				"strict_jsonencode_in_nested_heredoc": `
locals {
  stmt = jsonencode({
    Effect   = "Allow"
    Action   = "s3:GetObject"
    Resource = "arn:aws:s3:::corp-bucket/*"
  })
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = "${<<EOF
{"Version":"2012-10-17","Statement":[${local.stmt}]}
EOF
}"
}
`,
				"strict_nested_template_inside_sid_static_local": `
locals {
  tag = "ReadOnly"
}

resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Sid": "${"App${local.tag}"}",
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      }
    ]
  }
  EOF
}
`,
				"strict_nested_template_inside_sid_unescaped_var": `
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Sid": "${"App${var.suffix}"}",
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      }
    ]
  }
  EOF
}
`,
			}

			for name, tf := range cases {
				t.Run(name, func(t *testing.T) {
					relPath := "infra/loop16_tf2_clean_" + name + ".tf"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
					if got := loop16CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
						t.Fatalf("case %s: expected 0 findings, got %d: %+v", name, got, fp.Findings)
					}
					if fp.Hardening.HasWeakAccessControl {
						t.Fatalf("case %s: expected HasWeakAccessControl=false, got %+v", name, fp.Hardening)
					}
					if !fp.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("case %s: expected HasStrictAuthOrMTLS=true, got %+v", name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg != "" {
						t.Fatalf("case %s: expected VerifyFileRemediation to PASS, got %q", name, msg)
					}
				})
			}
		})
	})

	t.Run("b3_and_nit2_envoy_perfilter_key_isoptional_extauthz_and_version", func(t *testing.T) {
		weakMTLSBase := `
static_resources:
  listeners:
    - name: api
      address:
        socket_address: { address: 0.0.0.0, port_value: 8443 }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: false
              common_tls_context:
                tls_certificates:
                  - certificate_chain: { filename: /etc/envoy/server.crt }
                    private_key: { filename: /etc/envoy/server.key }
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                http_filters:
                  - name: envoy.filters.http.router
`

		makeExtAuthzConfig := func(filterName, vhPFC, routePFC string) string {
			return fmt.Sprintf(`
static_resources:
  listeners:
    - name: api
      address:
        socket_address: { address: 0.0.0.0, port_value: 8080 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
%s                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
%s                http_filters:
                  - name: %s
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      failure_mode_allow: false
                      grpc_service:
                        envoy_grpc:
                          cluster_name: authz
                  - name: envoy.filters.http.router
`, vhPFC, routePFC, filterName)
		}

		makeJWTConfig := func(filterName, vhPFC, routePFC string, includeCatchAll bool) string {
			rulesYAML := ""
			if includeCatchAll {
				rulesYAML = `                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
`
			}
			return fmt.Sprintf(`
static_resources:
  listeners:
    - name: api
      address:
        socket_address: { address: 0.0.0.0, port_value: 8080 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
%s                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
%s                http_filters:
                  - name: %s
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        idp:
                          issuer: https://idp.example.com
                          local_jwks: { filename: /etc/envoy/jwks.json }
                      requirement_map:
                        req1:
                          provider_name: idp
%s                  - name: envoy.filters.http.router
`, vhPFC, routePFC, filterName, rulesYAML)
		}

		vhDisableCustomAuth := `                      typed_per_filter_config:
                        custom.my_auth:
                          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                          disabled: true
`
		vhDisableStdExtAuthz := `                      typed_per_filter_config:
                        envoy.filters.http.ext_authz:
                          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                          disabled: true
`
		vhDisableStdJWT := `                      typed_per_filter_config:
                        envoy.filters.http.jwt_authn:
                          "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                          disabled: true
`

		t.Run("envoy2_mismatched_map_key_cannot_enforce_but_still_weakens", func(t *testing.T) {
			rejectedCases := map[string]string{
				"ext_authz_wrong_key_cannot_clear_vh_disable": makeExtAuthzConfig(
					"custom.my_auth",
					vhDisableCustomAuth,
					`                          typed_per_filter_config:
                            wrong.key:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              check_settings: {}
`,
				),
				"ext_authz_wrong_case_key_cannot_clear_vh_disable": makeExtAuthzConfig(
					"custom.my_auth",
					vhDisableCustomAuth,
					`                          typed_per_filter_config:
                            CUSTOM.MY_AUTH:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              check_settings: {}
`,
				),
				"jwt_wrong_key_cannot_satisfy_needs_per_route_req": makeJWTConfig(
					"custom.my_jwt",
					"",
					`                          typed_per_filter_config:
                            wrong.key:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                              requirement_name: req1
`,
					false,
				),
				"ext_authz_alias_key_disabled_still_weakens": makeExtAuthzConfig(
					"custom.my_auth",
					"",
					`                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              disabled: true
`,
				),
			}

			for name, yml := range rejectedCases {
				t.Run(name, func(t *testing.T) {
					relPath := "envoy/loop16_envoy2_" + name + ".yaml"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(yml), pol, nil)
					if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
						t.Fatalf("case %s: expected HasStrictAuthOrMTLS=false and no AuthControls, got %+v", name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(weakMTLSBase), []byte(yml), accessRules, pol); msg == "" {
						t.Fatalf("case %s: expected VerifyFileRemediation to FAIL", name)
					}
				})
			}

			exactMatchOK := makeExtAuthzConfig(
				"custom.my_auth",
				vhDisableCustomAuth,
				`                          typed_per_filter_config:
                            custom.my_auth:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              check_settings: {}
`,
			)
			fp, _ := scanner.ScanFileBytes("envoy/loop16_envoy2_exact_match.yaml", []byte(exactMatchOK), pol, nil)
			if !fp.Hardening.HasStrictAuthOrMTLS || !slices.Contains(fp.Hardening.AuthControls, "envoy-ext-authz:api") {
				t.Fatalf("expected exact filterName match to enforce envoy-ext-authz:api, got %+v", fp.Hardening)
			}
		})

		t.Run("envoy3_is_optional_and_filter_level_extauthz_fail_closed", func(t *testing.T) {
			rejectedCases := map[string]string{
				"filterconfig_is_optional_true_ext_authz": makeExtAuthzConfig(
					"envoy.filters.http.ext_authz",
					vhDisableStdExtAuthz,
					`                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              is_optional: true
                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                                check_settings: {}
`,
				),
				"filterconfig_isOptional_true_jwt": makeJWTConfig(
					"envoy.filters.http.jwt_authn",
					vhDisableStdJWT,
					`                          typed_per_filter_config:
                            envoy.filters.http.jwt_authn:
                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              isOptional: true
                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                                requirement_name: req1
`,
					true,
				),
				"filterconfig_is_optional_unknown_string": makeExtAuthzConfig(
					"envoy.filters.http.ext_authz",
					vhDisableStdExtAuthz,
					`                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              is_optional: "not-a-bool"
                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                                check_settings: {}
`,
				),
				"typedstruct_wrapped_filterconfig_is_optional_true": makeExtAuthzConfig(
					"envoy.filters.http.ext_authz",
					vhDisableStdExtAuthz,
					`                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              type_url: type.googleapis.com/envoy.config.route.v3.FilterConfig
                              value:
                                is_optional: true
                                config:
                                  "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                                  check_settings: {}
`,
				),
				"filter_level_v3_extauthz_on_route_direct": makeExtAuthzConfig(
					"envoy.filters.http.ext_authz",
					vhDisableStdExtAuthz,
					`                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                              grpc_service:
                                envoy_grpc:
                                  cluster_name: authz
`,
				),
				"filter_level_v3_extauthz_wrapped_in_filterconfig": makeExtAuthzConfig(
					"envoy.filters.http.ext_authz",
					vhDisableStdExtAuthz,
					`                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              is_optional: true
                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                                grpc_service:
                                  envoy_grpc:
                                    cluster_name: authz
`,
				),
				"filter_level_v2_extauthz_on_route": makeExtAuthzConfig(
					"envoy.filters.http.ext_authz",
					vhDisableStdExtAuthz,
					`                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.config.filter.http.ext_authz.v2.ExtAuthz
                              grpc_service:
                                envoy_grpc:
                                  cluster_name: authz
`,
				),
			}

			for name, yml := range rejectedCases {
				t.Run(name, func(t *testing.T) {
					relPath := "envoy/loop16_envoy3_" + name + ".yaml"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(yml), pol, nil)
					if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
						t.Fatalf("case %s: expected HasStrictAuthOrMTLS=false and no AuthControls, got %+v", name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(weakMTLSBase), []byte(yml), accessRules, pol); msg == "" {
						t.Fatalf("case %s: expected VerifyFileRemediation to FAIL", name)
					}
				})
			}

			validIsOptionalFalse := makeExtAuthzConfig(
				"envoy.filters.http.ext_authz",
				vhDisableStdExtAuthz,
				`                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              is_optional: false
                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                                check_settings: {}
`,
			)
			fp, _ := scanner.ScanFileBytes("envoy/loop16_envoy3_valid_optional_false.yaml", []byte(validIsOptionalFalse), pol, nil)
			if !fp.Hardening.HasStrictAuthOrMTLS || !slices.Contains(fp.Hardening.AuthControls, "envoy-ext-authz:api") {
				t.Fatalf("expected FilterConfig{is_optional: false, config: ExtAuthzPerRoute} to enforce, got %+v", fp.Hardening)
			}
		})

		t.Run("nit2_envoy_api_version_segment_allowlist", func(t *testing.T) {
			rejectedVersions := map[string]string{
				"jwt_bogus_version": makeJWTConfig(
					"envoy.filters.http.jwt_authn",
					vhDisableStdJWT,
					`                          typed_per_filter_config:
                            envoy.filters.http.jwt_authn:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.bogus.PerRouteConfig
                              requirement_name: req1
`,
					true,
				),
				"jwt_v99_version": makeJWTConfig(
					"envoy.filters.http.jwt_authn",
					vhDisableStdJWT,
					`                          typed_per_filter_config:
                            envoy.filters.http.jwt_authn:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v99.PerRouteConfig
                              requirement_name: req1
`,
					true,
				),
				"ext_authz_bogus_version": makeExtAuthzConfig(
					"envoy.filters.http.ext_authz",
					vhDisableStdExtAuthz,
					`                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.bogus.ExtAuthzPerRoute
                              check_settings: {}
`,
				),
			}
			for name, yml := range rejectedVersions {
				t.Run("reject_"+name, func(t *testing.T) {
					relPath := "envoy/loop16_nit2_" + name + ".yaml"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(yml), pol, nil)
					if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
						t.Fatalf("case %s: expected invalid version segment to withhold strict auth credit, got %+v", name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(weakMTLSBase), []byte(yml), accessRules, pol); msg == "" {
						t.Fatalf("case %s: expected invalid version segment to FAIL VerifyFileRemediation", name)
					}
				})
			}

			for _, ver := range []string{"v2", "v2alpha", "v2alpha1", "v3", "v3alpha"} {
				t.Run("accept_jwt_"+ver, func(t *testing.T) {
					yml := makeJWTConfig(
						"envoy.filters.http.jwt_authn",
						vhDisableStdJWT,
						fmt.Sprintf(`                          typed_per_filter_config:
                            envoy.filters.http.jwt_authn:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.%s.PerRouteConfig
                              requirement_name: req1
`, ver),
						true,
					)
					fp, _ := scanner.ScanFileBytes("envoy/loop16_nit2_ok_jwt_"+ver+".yaml", []byte(yml), pol, nil)
					if !fp.Hardening.HasStrictAuthOrMTLS || !slices.Contains(fp.Hardening.AuthControls, "envoy-jwt:api") {
						t.Fatalf("version %s: expected valid version segment to enforce envoy-jwt:api, got %+v", ver, fp.Hardening)
					}
				})
			}
		})
	})

	t.Run("nit1_cfn_service_principal_sub_prefix_validation", func(t *testing.T) {
		makeRole := func(principalYAML string) string {
			return fmt.Sprintf(`
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  ServiceName: { Type: String }
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2010-09-09"
        Statement:
          - Effect: Allow
            Principal:
              %s
            Action: sts:AssumeRole
      Policies:
        - PolicyName: main-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-bucket/*"
`, principalYAML)
		}

		rejected := map[string]string{
			"consecutive_dots_amazonaws": `Service: !Sub "foo..bar.amazonaws.com"`,
			"consecutive_dots_urlsuffix": `Service: !Sub "foo..bar.${AWS::URLSuffix}"`,
			"leading_dot":                `Service: !Sub ".ec2.amazonaws.com"`,
			"trailing_dot_before_suffix": `Service: !Sub "ec2..amazonaws.com"`,
			"slash_in_prefix":            `Service: !Sub "foo/bar.amazonaws.com"`,
			"colon_in_prefix":            `Service: !Sub "arn:aws:iam::123456789012:root.amazonaws.com"`,
			"empty_interp":               `Service: !Sub "${}.amazonaws.com"`,
			"unclosed_interp":            `Service: !Sub "${ServiceName.amazonaws.com"`,
		}
		for name, prin := range rejected {
			t.Run("reject_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("cfn/loop16_nit1_reject_"+name+".yaml", []byte(makeRole(prin)), pol, nil)
				if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
					t.Fatalf("case %s: expected malformed Service !Sub prefix to be opaque, got %+v", name, fp.Hardening)
				}
			})
		}

		accepted := map[string]string{
			"ec2_urlsuffix":       `Service: !Sub "ec2.${AWS::URLSuffix}"`,
			"dotted_service":      `Service: !Sub "delivery.logs.amazonaws.com"`,
			"regional_service":    `Service: !Sub "s3.${AWS::Region}.amazonaws.com"`,
			"param_service_com":   `Service: !Sub "${ServiceName}.amazonaws.com"`,
			"param_service_suf":   `Service: !Sub "${ServiceName}.${AWS::URLSuffix}"`,
			"prefixed_param_name": `Service: !Sub "app-${ServiceName}.amazonaws.com"`,
		}
		for name, prin := range accepted {
			t.Run("accept_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("cfn/loop16_nit1_accept_"+name+".yaml", []byte(makeRole(prin)), pol, nil)
				if !fp.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("case %s: expected valid Service !Sub prefix to earn Role credit, got %+v", name, fp.Hardening)
				}
			})
		}
	})
}
