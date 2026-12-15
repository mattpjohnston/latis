package scanner

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/policy"
)

func buildLoop12TFAcyclicLocalDAG(depth, fanout int, reverse, withJSONEncode bool) string {
	var b strings.Builder
	b.WriteString("locals {\n")
	writeLevel := func(lvl int) {
		fmt.Fprintf(&b, "  l%d = [", lvl)
		for j := 0; j < fanout; j++ {
			if j > 0 {
				b.WriteString(", ")
			}
			if lvl == 0 {
				b.WriteString("var.x")
			} else {
				fmt.Fprintf(&b, "local.l%d", lvl-1)
			}
		}
		b.WriteString("]\n")
	}
	if reverse {
		for lvl := depth; lvl >= 0; lvl-- {
			writeLevel(lvl)
		}
	} else {
		for lvl := 0; lvl <= depth; lvl++ {
			writeLevel(lvl)
		}
	}
	if withJSONEncode {
		fmt.Fprintf(&b, "  encoded = jsonencode(local.l%d)\n", depth)
	}
	b.WriteString("}\n\n")
	b.WriteString(`resource "aws_iam_policy" "strict" {
  name = "strict"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:GetObject"
      Resource = "arn:aws:s3:::corp-bucket/*"
    }]
  })
}
`)
	return b.String()
}

func TestHardeningAccessLoop12(t *testing.T) {
	t.Parallel()
	pol := loop10AccessHardeningPolicy(t)

	t.Run("b1_collect_tf_file_locals_dag_cycle_asymmetry_and_chain", func(t *testing.T) {
		for _, tc := range []struct {
			name               string
			depth              int
			reverse            bool
			withJSONEncode     bool
			expectBudgetClosed bool
		}{
			{name: "forward_dag_depth7", depth: 7, reverse: false, withJSONEncode: false},
			{name: "forward_dag_depth10", depth: 10, reverse: false, withJSONEncode: false},
			{name: "reverse_dag_depth10", depth: 10, reverse: true, withJSONEncode: false},
			// jsonencode(local.l10) expands a 10^10 DAG, exceeding the per-file locals visit
			// budget and failing closed with LATIS-HARD-002 (Loop 8 Blocking #2).
			{name: "forward_dag_depth10_jsonencode", depth: 10, reverse: false, withJSONEncode: true, expectBudgetClosed: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tf := buildLoop12TFAcyclicLocalDAG(tc.depth, 10, tc.reverse, tc.withJSONEncode)
				start := time.Now()
				fp, _ := ScanFileBytes("infra/"+tc.name+".tf", []byte(tf), pol, nil)
				elapsed := time.Since(start)
				if elapsed >= 5*time.Second {
					t.Fatalf("10-way acyclic local DAG (%s) took too long: %v (want <5s)", tc.name, elapsed)
				}
				if tc.expectBudgetClosed {
					if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got == 0 {
						t.Fatalf("expected fail-closed LATIS-HARD-002 finding on budget-exceeding local DAG (%s), got 0", tc.name)
					}
					if fp.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("expected HasStrictAuthOrMTLS=false on budget-exceeding local DAG (%s), got %+v", tc.name, fp.Hardening)
					}
					return
				}
				if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
					t.Fatalf("expected 0 findings on clean strict policy with local DAG (%s), got %d: %+v", tc.name, got, fp.Findings)
				}
				if !fp.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("expected HasStrictAuthOrMTLS=true for strict policy alongside local DAG (%s), got %+v", tc.name, fp.Hardening)
				}
			})
		}

		t.Run("cyclic_local_300x_self_and_mutual_cycle_fast", func(t *testing.T) {
			var selfB strings.Builder
			selfB.WriteString("locals {\n  a = [")
			for i := 0; i < 300; i++ {
				if i > 0 {
					selfB.WriteString(", ")
				}
				selfB.WriteString("local.a")
			}
			selfB.WriteString("]\n}\n")
			selfB.WriteString(`resource "aws_iam_policy" "bad" {
  name = "bad"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}
`)
			start := time.Now()
			fp, _ := ScanFileBytes("infra/cyclic_300x.tf", []byte(selfB.String()), pol, nil)
			elapsed := time.Since(start)
			if elapsed >= 5*time.Second {
				t.Fatalf("300x self-cyclic local took too long: %v (want <5s)", elapsed)
			}
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 1 {
				t.Fatalf("expected 1 finding for wildcard policy alongside 300x cyclic local, got %d: %+v", got, fp.Findings)
			}

			var mutualB strings.Builder
			mutualB.WriteString("locals {\n  a = [")
			for i := 0; i < 100; i++ {
				if i > 0 {
					mutualB.WriteString(", ")
				}
				mutualB.WriteString("local.b")
			}
			mutualB.WriteString("]\n  b = [")
			for i := 0; i < 100; i++ {
				if i > 0 {
					mutualB.WriteString(", ")
				}
				mutualB.WriteString("local.a")
			}
			mutualB.WriteString("]\n}\n")
			startMutual := time.Now()
			_, _ = ScanFileBytes("infra/mutual_cycle_100x.tf", []byte(mutualB.String()), pol, nil)
			if elapsedMutual := time.Since(startMutual); elapsedMutual >= 5*time.Second {
				t.Fatalf("100x mutual cyclic local took too long: %v (want <5s)", elapsedMutual)
			}
		})

		t.Run("duplicate_local_definitions_strictly_asymmetric_no_oscillation", func(t *testing.T) {
			samples := []hclLocalVal{
				{fullyResolved: false, resolvedNodes: 1, unresolvedNodes: 1},
				{fullyResolved: false, resolvedNodes: 3, unresolvedNodes: 1},
				{fullyResolved: false, resolvedNodes: 3, unresolvedNodes: 2},
				{fullyResolved: false, resolvedNodes: 7, unresolvedNodes: 2},
				{fullyResolved: false, resolvedNodes: 7, unresolvedNodes: 0},
				{fullyResolved: true, resolvedNodes: 1, unresolvedNodes: 0},
				{fullyResolved: true, resolvedNodes: 5, unresolvedNodes: 0},
			}
			for i, a := range samples {
				if hclLocalValImproved(a, a) {
					t.Fatalf("hclLocalValImproved must be irreflexive for sample[%d]=%+v", i, a)
				}
				for j, b := range samples {
					if hclLocalValImproved(a, b) && hclLocalValImproved(b, a) {
						t.Fatalf("hclLocalValImproved must be strictly asymmetric: a=%+v b=%+v", a, b)
					}
					for _, c := range samples {
						if hclLocalValImproved(a, b) && hclLocalValImproved(b, c) && !hclLocalValImproved(a, c) {
							t.Fatalf("hclLocalValImproved must be transitive: a=%+v b=%+v c=%+v", a, b, c)
						}
					}
					_ = j
				}
			}

			tf := `
locals {
  dup = [var.a, "ok"]
}
locals {
  dup = [var.a, var.b, "ok", "ok2", "ok3"]
}
resource "aws_iam_policy" "bad" {
  name = "bad"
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
			start := time.Now()
			fp, _ := ScanFileBytes("infra/dup_locals.tf", []byte(tf), pol, nil)
			if elapsed := time.Since(start); elapsed >= 5*time.Second {
				t.Fatalf("duplicate local definitions scan took too long: %v (want <5s)", elapsed)
			}
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 1 {
				t.Fatalf("expected 1 finding with duplicate local definitions, got %d: %+v", got, fp.Findings)
			}
		})

		t.Run("six_hop_reverse_ordered_local_chain_converges", func(t *testing.T) {
			wildcardTF := `
locals {
  l0 = local.l1
  l1 = local.l2
  l2 = local.l3
  l3 = local.l4
  l4 = local.l5
  l5 = local.l6
  l6 = "*"
}

resource "aws_iam_policy" "chain_wild" {
  name = "chain-wild"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = local.l0
      Resource = "*"
    }]
  })
}
`
			start := time.Now()
			fpWild, _ := ScanFileBytes("infra/chain_wild.tf", []byte(wildcardTF), pol, nil)
			if elapsed := time.Since(start); elapsed >= 5*time.Second {
				t.Fatalf("6-hop reverse local chain scan took too long: %v (want <5s)", elapsed)
			}
			if got := loop10CountRule(fpWild.Findings, policy.RuleHardeningAccess); got != 1 {
				t.Fatalf("expected 1 LATIS-HARD-002 finding for 6-hop reverse-ordered wildcard local chain, got %d: %+v", got, fpWild.Findings)
			}

			strictTF := `
locals {
  l0 = local.l1
  l1 = local.l2
  l2 = local.l3
  l3 = local.l4
  l4 = local.l5
  l5 = local.l6
  l6 = "s3:GetObject"
}

resource "aws_iam_policy" "chain_strict" {
  name = "chain-strict"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = local.l0
      Resource = "arn:aws:s3:::corp-bucket/*"
    }]
  })
}
`
			fpStrict, _ := ScanFileBytes("infra/chain_strict.tf", []byte(strictTF), pol, nil)
			if got := loop10CountRule(fpStrict.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 findings for 6-hop reverse-ordered strict local chain, got %d: %+v", got, fpStrict.Findings)
			}
			if !fpStrict.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasStrictAuthOrMTLS=true for converged 6-hop reverse-ordered local chain, got %+v", fpStrict.Hardening)
			}
		})

		t.Run("forward_partial_object_with_multiple_unresolved_fields_catches_wildcard", func(t *testing.T) {
			tf := `
locals {
  items = [local.mid]
  mid = {
    a = var.a
    b = var.b
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }]
    })
  }
}

resource "aws_iam_policy" "indexed" {
  name   = "indexed"
  policy = local.items[0].policy
}
`
			fp, _ := ScanFileBytes("infra/partial_obj_forward.tf", []byte(tf), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 1 {
				t.Fatalf("expected 1 LATIS-HARD-002 finding for forward partial object with multiple unresolved fields, got %d: %+v", got, fp.Findings)
			}
			if !fp.Hardening.HasWeakAccessControl {
				t.Fatalf("expected HasWeakAccessControl=true, got %+v", fp.Hardening)
			}
		})
	})

	t.Run("b2_tf_heredoc_if_metadata_empty_branch_and_locals_unverified_branches", func(t *testing.T) {
		t.Run("metadata_only_empty_branch_sibling_wildcard_caught", func(t *testing.T) {
			tf := `
resource "aws_iam_policy" "bypass" {
  name = "bypass"
  policy = <<-EOF
    { "Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Sid": %{if var.m1}"Safe"%{endif}%{if var.evil}"Evil", "Action": "*", "Resource": "*" }, { "Effect": "Allow", "Sid": "Pad"%{endif},
        "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bucket/*"
    }] }
  EOF
}

resource "aws_iam_policy" "bypass_whitespace_else" {
  name = "bypass-ws-else"
  policy = <<-EOF
    { "Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Sid": %{if var.m1}"Safe"%{else}   %{endif}%{if var.evil}"Evil", "Action": "*", "Resource": "*" }, { "Effect": "Allow", "Sid": "Pad"%{endif},
        "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bucket/*"
    }] }
  EOF
}
`
			fp, _ := ScanFileBytes("infra/b2_metadata_empty_branch.tf", []byte(tf), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 2 {
				t.Fatalf("expected 2 LATIS-HARD-002 findings for metadataOnly empty-branch sibling wildcard reproducers, got %d: %+v", got, fp.Findings)
			}
			if !fp.Hardening.HasWeakAccessControl {
				t.Fatalf("expected HasWeakAccessControl=true, got %+v", fp.Hardening)
			}
		})

		t.Run("valid_non_empty_two_branch_metadata_sid_still_passes", func(t *testing.T) {
			// Six benign security-slot %{if} directives plus a valid non-empty two-branch Sid %{if}:
			// Sid must still classify as metadataOnly so the policy stays within the 6-slot exact limit
			// and does not emit a false positive.
			tf := `
resource "aws_iam_policy" "valid_meta_sid" {
  name = "valid-meta-sid"
  policy = <<-EOF
    {
      "Version": "2012-10-17",
      "Statement": [
        {
          "Sid": %{if var.is_prod}"ProdRead"%{else}"DevRead"%{endif},
          "Effect": "Allow",
          "Action": "s3:GetObject",
          "Resource": "arn:aws:s3:::corp-bucket/*"
        }
        %{if var.s1},{ "Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::corp-bucket" }%{endif}
        %{if var.s2},{ "Effect": "Allow", "Action": "kms:Decrypt", "Resource": "arn:aws:kms:us-east-1:123456789012:key/k1" }%{endif}
        %{if var.s3},{ "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": "arn:aws:sqs:us-east-1:123456789012:q1" }%{endif}
        %{if var.s4},{ "Effect": "Allow", "Action": "sns:Publish", "Resource": "arn:aws:sns:us-east-1:123456789012:t1" }%{endif}
        %{if var.s5},{ "Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": "arn:aws:dynamodb:us-east-1:123456789012:table/t1" }%{endif}
        %{if var.s6},{ "Effect": "Allow", "Action": "logs:PutLogEvents", "Resource": "arn:aws:logs:us-east-1:123456789012:log-group:/aws/app/svc:*" }%{endif}
      ]
    }
  EOF
}
`
			fp, _ := ScanFileBytes("infra/b2_valid_meta_sid.tf", []byte(tf), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 findings for valid non-empty 2-branch metadataOnly Sid alongside 6 clean slots, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasWeakAccessControl {
				t.Fatalf("expected HasWeakAccessControl=false, got %+v", fp.Hardening)
			}
		})

		t.Run("seven_slot_broken_heredoc_via_locals_and_collections_caught", func(t *testing.T) {
			brokenHeredoc := `<<-EOF
%{if var.a1}{ "Version": "2012-10-17", "Statement": [%{endif}%{if var.a2}{ "Effect": "Allow", "Action": "*", "Resource": "*" }] }%{endif}%{if var.a3}BROKEN%{endif}%{if var.a4}BROKEN%{endif}%{if var.a5}BROKEN%{endif}%{if var.a6}BROKEN%{endif}%{if var.a7}BROKEN%{endif}
EOF`

			cases := []struct {
				name string
				tf   string
			}{
				{
					name: "direct_local_pol",
					tf: fmt.Sprintf(`
locals {
  pol = %s
}
resource "aws_iam_policy" "p" {
  name   = "p"
  policy = local.pol
}
`, brokenHeredoc),
				},
				{
					name: "tuple_object_index_local_items_0_policy",
					tf: fmt.Sprintf(`
locals {
  items = [
    {
      name   = "bad"
      policy = %s
    }
  ]
}
resource "aws_iam_policy" "p" {
  name   = "p"
  policy = local.items[0].policy
}
`, brokenHeredoc),
				},
				{
					name: "forward_ref_tuple_of_local_pol",
					tf: fmt.Sprintf(`
locals {
  items = [{ policy = local.pol }]
  pol   = %s
}
resource "aws_iam_policy" "p" {
  name   = "p"
  policy = local.items[0].policy
}
`, brokenHeredoc),
				},
				{
					name: "map_object_key_index_local_items",
					tf: fmt.Sprintf(`
locals {
  items = {
    bad = {
      policy = %s
    }
  }
}
resource "aws_iam_policy" "p" {
  name   = "p"
  policy = local.items["bad"].policy
}
`, brokenHeredoc),
				},
				{
					name: "iam_role_dynamic_inline_policy_from_local_items",
					tf: fmt.Sprintf(`
locals {
  items = [
    {
      name   = "bad"
      policy = %s
    }
  ]
}
resource "aws_iam_role" "r" {
  name = "r"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  dynamic "inline_policy" {
    for_each = local.items
    content {
      name   = inline_policy.value.name
      policy = inline_policy.value.policy
    }
  }
}
`, brokenHeredoc),
				},
				{
					name: "s3_bucket_policy_from_local_pol",
					tf: fmt.Sprintf(`
locals {
  pol = %s
}
resource "aws_s3_bucket_policy" "b" {
  bucket = "corp-bucket"
  policy = local.pol
}
`, brokenHeredoc),
				},
				{
					name: "sqs_queue_policy_from_local_pol",
					tf: fmt.Sprintf(`
locals {
  pol = %s
}
resource "aws_sqs_queue_policy" "q" {
  queue_url = "https://sqs.us-east-1.amazonaws.com/123456789012/q"
  policy    = local.pol
}
`, brokenHeredoc),
				},
				{
					name: "sns_topic_policy_from_local_pol",
					tf: fmt.Sprintf(`
locals {
  pol = %s
}
resource "aws_sns_topic_policy" "t" {
  arn    = "arn:aws:sns:us-east-1:123456789012:t"
  policy = local.pol
}
`, brokenHeredoc),
				},
				{
					name: "kms_key_from_local_pol",
					tf: fmt.Sprintf(`
locals {
  pol = %s
}
resource "aws_kms_key" "k" {
  policy = local.pol
}
`, brokenHeredoc),
				},
				{
					name: "policy_document_override_list_local",
					tf: fmt.Sprintf(`
locals {
  pol_list = [
    %s
  ]
}
data "aws_iam_policy_document" "doc" {
  override_policy_documents = local.pol_list
}
`, brokenHeredoc),
				},
				{
					name: "policy_document_override_list_inline_local_ref",
					tf: fmt.Sprintf(`
locals {
  pol = %s
}
data "aws_iam_policy_document" "doc" {
  override_policy_documents = [local.pol]
}
`, brokenHeredoc),
				},
				{
					name: "policy_document_source_json_local",
					tf: fmt.Sprintf(`
locals {
  pol = %s
}
data "aws_iam_policy_document" "doc" {
  source_json = local.pol
}
`, brokenHeredoc),
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					fp, _ := ScanFileBytes("infra/b2_"+tc.name+".tf", []byte(tc.tf), pol, nil)
					if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got == 0 {
						t.Fatalf("expected LATIS-HARD-002 finding for 7-slot broken heredoc (%s), got 0 findings", tc.name)
					}
					if !fp.Hardening.HasWeakAccessControl {
						t.Fatalf("expected HasWeakAccessControl=true (%s), got %+v", tc.name, fp.Hardening)
					}
				})
			}
		})
	})

	t.Run("b3_cfn_iam_role_wide_credit_leak_and_parameterized_assume_role", func(t *testing.T) {
		t.Run("case1_strict_base_plus_opaque_inline_policy_ref_withholds_role_credit", func(t *testing.T) {
			cfn := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  EvilPolicyDoc: { Type: String }
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: { Service: ecs-tasks.amazonaws.com }
            Action: sts:AssumeRole
      Policies:
        - PolicyName: base-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-base/*"
        - PolicyName: admin-policy
          PolicyDocument: !Ref EvilPolicyDoc
`
			fp, _ := ScanFileBytes("cfn/b3_opaque_inline_ref.yaml", []byte(cfn), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected HasStrictAuthOrMTLS=false and empty AuthControls when inline PolicyDocument is !Ref EvilPolicyDoc, got %+v", fp.Hardening)
			}
		})

		t.Run("case2_strict_base_plus_opaque_assume_role_ref_withholds_role_credit", func(t *testing.T) {
			cfn := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  EvilTrust: { Type: String }
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument: !Ref EvilTrust
      Policies:
        - PolicyName: base-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-base/*"
`
			fp, _ := ScanFileBytes("cfn/b3_opaque_assume_ref.yaml", []byte(cfn), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected HasStrictAuthOrMTLS=false and empty AuthControls when AssumeRolePolicyDocument is !Ref EvilTrust, got %+v", fp.Hardening)
			}
		})

		t.Run("case3_assume_role_if_novalue_plus_strict_inline_withholds_role_credit", func(t *testing.T) {
			cfn := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument: !If
        - IsProd
        - Version: "2012-10-17"
          Statement:
            - Effect: Allow
              Principal: { Service: ecs-tasks.amazonaws.com }
              Action: sts:AssumeRole
        - !Ref AWS::NoValue
      Policies:
        - PolicyName: base-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-base/*"
`
			fp, _ := ScanFileBytes("cfn/b3_assume_if_novalue.yaml", []byte(cfn), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected HasStrictAuthOrMTLS=false and empty AuthControls when AssumeRolePolicyDocument has !If AWS::NoValue branch, got %+v", fp.Hardening)
			}
		})

		t.Run("case4_concrete_parameterized_assume_role_plus_strict_inline_keeps_strict_credit", func(t *testing.T) {
			cfn := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  TrustedAccount: { Type: String }
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal:
              AWS: !Ref TrustedAccount
            Action: sts:AssumeRole
      Policies:
        - PolicyName: base-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-base/*"
`
			fp, _ := ScanFileBytes("cfn/b3_param_assume_strict_inline.yaml", []byte(cfn), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", got, fp.Findings)
			}
			if !fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasStrictAuthOrMTLS=true for concrete parameterized AssumeRolePolicyDocument + strict inline policy, got %+v", fp.Hardening)
			}
			if slices.Contains(fp.Hardening.AuthControls, "cfn-iam-strict:AppRole.AssumeRolePolicyDocument") {
				t.Fatalf("expected parameterized AssumeRolePolicyDocument itself NOT to earn credit, got %+v", fp.Hardening.AuthControls)
			}
			if !slices.Contains(fp.Hardening.AuthControls, "cfn-iam-strict:AppRole.Policies[0]") {
				t.Fatalf("expected strict inline policy to retain credit, got %+v", fp.Hardening.AuthControls)
			}
		})

		t.Run("case5_opaque_statement_ref_inside_inline_policy_withholds_role_credit", func(t *testing.T) {
			cfn := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  EvilStmts: { Type: String }
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: { Service: ecs-tasks.amazonaws.com }
            Action: sts:AssumeRole
      Policies:
        - PolicyName: base-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-base/*"
        - PolicyName: sneaky-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement: !Ref EvilStmts
`
			fp, _ := ScanFileBytes("cfn/b3_opaque_stmt_ref.yaml", []byte(cfn), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected HasStrictAuthOrMTLS=false when sibling inline policy has opaque Statement: !Ref, got %+v", fp.Hardening)
			}
		})
	})
}
