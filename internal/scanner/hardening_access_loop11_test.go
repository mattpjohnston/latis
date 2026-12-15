package scanner

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func buildLoop11CFNConditionAndIfBombYAML(condLevels, ifLevels int) string {
	var b strings.Builder
	b.WriteString("AWSTemplateFormatVersion: \"2010-09-09\"\n")
	b.WriteString("Parameters:\n")
	b.WriteString("  Env:\n")
	b.WriteString("    Type: String\n")
	b.WriteString("Conditions:\n")
	b.WriteString("  c0: &c0 !Equals [!Ref Env, prod]\n")
	for i := 1; i <= condLevels; i++ {
		fmt.Fprintf(&b, "  c%d: &c%d !And [*c%d, *c%d]\n", i, i, i-1, i-1)
	}
	b.WriteString("Metadata:\n")
	b.WriteString("  d0: &d0\n")
	b.WriteString("    Version: \"2012-10-17\"\n")
	b.WriteString("    Statement:\n")
	b.WriteString("      - Effect: Allow\n")
	b.WriteString("        Action: s3:GetObject\n")
	b.WriteString("        Resource: \"arn:aws:s3:::corp/*\"\n")
	for i := 1; i <= ifLevels; i++ {
		fmt.Fprintf(&b, "  d%d: &d%d !If [c%d, *d%d, *d%d]\n", i, i, condLevels, i-1, i-1)
	}
	b.WriteString("Resources:\n")
	b.WriteString("  AppRole:\n")
	b.WriteString("    Type: AWS::IAM::Role\n")
	b.WriteString("    Properties:\n")
	b.WriteString("      AssumeRolePolicyDocument:\n")
	b.WriteString("        Version: \"2012-10-17\"\n")
	b.WriteString("        Statement:\n")
	b.WriteString("          - Effect: Allow\n")
	b.WriteString("            Principal: { Service: ec2.amazonaws.com }\n")
	b.WriteString("            Action: sts:AssumeRole\n")
	b.WriteString("      Policies:\n")
	b.WriteString("        - PolicyName: bomb\n")
	fmt.Fprintf(&b, "          PolicyDocument: *d%d\n", ifLevels)
	return b.String()
}

func TestHardeningAccessLoop11(t *testing.T) {
	t.Parallel()
	pol := loop10AccessHardeningPolicy(t)

	t.Run("b1_collect_tf_file_locals_forward_referenced_partial_collections", func(t *testing.T) {
		t.Run("forward_referenced_bad_item_inside_tuple_caught", func(t *testing.T) {
			tf := `
locals {
  items = [
    {
      name = "ok"
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [{
          Effect   = "Allow"
          Action   = "s3:GetObject"
          Resource = "arn:aws:s3:::corp/*"
        }]
      })
    },
    local.bad_item
  ]
  bad_item = {
    name = "admin"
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

resource "aws_iam_role" "app" {
  name = "app"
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
`
			fp, _ := ScanFileBytes("infra/b1_forward_local_bypass.tf", []byte(tf), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 1 {
				t.Fatalf("expected 1 LATIS-HARD-002 finding for forward-referenced local.bad_item inside tuple, got %d: %+v", got, fp.Findings)
			}
			if !fp.Hardening.HasWeakAccessControl {
				t.Fatalf("expected HasWeakAccessControl=true when forward-referenced local contains wildcard policy, got %+v", fp.Hardening)
			}
			if slices.Contains(fp.Hardening.AuthControls, "tf-iam-strict:aws_iam_role.app.inline_policy.dynamic[0].admin") {
				t.Fatalf("expected wildcard admin item NOT to earn tf-iam-strict credit, got %+v", fp.Hardening)
			}
		})

		t.Run("forward_referenced_toset_local_remediation_succeeds", func(t *testing.T) {
			baseTF := `
locals {
  policies = toset(["good", local.second])
  second   = "other"
}

resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  dynamic "inline_policy" {
    for_each = local.policies
    content {
      name = inline_policy.value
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
}
`
			headTF := strings.Replace(
				baseTF,
				"Action   = \"*\"\n          Resource = \"*\"",
				"Action   = \"s3:GetObject\"\n          Resource = \"arn:aws:s3:::corp/${inline_policy.value}/*\"",
				1,
			)
			fpBase, _ := ScanFileBytes("infra/iam.tf", []byte(baseTF), pol, nil)
			if got := loop10CountRule(fpBase.Findings, policy.RuleHardeningAccess); got == 0 {
				t.Fatalf("expected base LATIS-HARD-002 findings, got %+v", fpBase.Findings)
			}
			fpHead, _ := ScanFileBytes("infra/iam.tf", []byte(headTF), pol, nil)
			if got := loop10CountRule(fpHead.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 head LATIS-HARD-002 findings, got %d: %+v", got, fpHead.Findings)
			}
			if !fpHead.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected headStrict=true for forward-referenced toset local, got %+v", fpHead.Hardening)
			}
			if msg := VerifyFileRemediation("infra/iam.tf", []byte(baseTF), []byte(headTF), []model.RuleID{policy.RuleHardeningAccess}, pol); msg != "" {
				t.Fatalf("expected VerifyFileRemediation to pass for forward-referenced toset local, got: %s", msg)
			}
		})

		t.Run("multilevel_partial_forward_local_resolves_wildcard", func(t *testing.T) {
			tf := `
locals {
  items = [var.extra_item, local.mid]
  mid = {
    name   = var.dyn_name
    action = local.leaf_action
  }
  leaf_action = "*"
}

resource "aws_iam_role" "app" {
  name = "app"
  dynamic "inline_policy" {
    for_each = local.items
    content {
      name = inline_policy.value.name
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [{
          Effect   = "Allow"
          Action   = inline_policy.value.action
          Resource = "*"
        }]
      })
    }
  }
}
`
			fp, _ := ScanFileBytes("infra/b1_multilevel_forward.tf", []byte(tf), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got == 0 {
				t.Fatalf("expected LATIS-HARD-002 finding for multi-level partial forward local, got %+v", fp.Findings)
			}
		})
	})

	t.Run("b2_tf_heredoc_if_in_value_pos_and_slot_limit_fail_closed", func(t *testing.T) {
		t.Run("in_value_pos_empty_if_static_and_dynamic_complementary_caught", func(t *testing.T) {
			tf := `
resource "aws_iam_policy" "static_empty_if_in_value_pos" {
  name = "static-empty-if"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Action": %{if false}"s3:GetObject"%{endif}"*",
      "Resource": "*"
    }]
  }
  EOF
}

resource "aws_iam_policy" "dynamic_complementary_if_in_value_pos" {
  name = "dynamic-complementary-if"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Action": %{if var.safe}"s3:GetObject"%{endif}%{if !var.safe}"*"%{endif},
      "Resource": "*"
    }]
  }
  EOF
}

resource "aws_iam_policy" "empty_if_before_comma_still_valid_json" {
  name = "empty-if-before-comma"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Sid": %{if var.has_sid}"s1"%{endif},
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    }]
  }
  EOF
}
`
			fp, _ := ScanFileBytes("infra/b2_in_value_pos.tf", []byte(tf), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 3 {
				t.Fatalf("expected 3 LATIS-HARD-002 findings for inValuePos empty %%{if} cases, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected HasStrictAuthOrMTLS=false, got %+v", fp.Hardening)
			}
		})

		t.Run("five_slot_realistic_s3_bucket_policy_weight2_caught", func(t *testing.T) {
			tf := `
resource "aws_s3_bucket_policy" "five_slot_public" {
  bucket = aws_s3_bucket.b.id
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": %{if var.allow_read}"Allow"%{else}"Deny"%{endif},
      "Principal": %{if var.public_access}"*"%{else}{"AWS": "arn:aws:iam::123456789012:root"}%{endif},
      "Action": %{if var.allow_list}["s3:GetObject", "s3:ListBucket"]%{else}"s3:GetObject"%{endif},
      "Resource": "arn:aws:s3:::corp/*"
      %{if var.restrict_org}
      , "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1111111111"}}
      %{else}
      %{if var.restrict_ip}
      , "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}
      %{endif}
      %{endif}
    }]
  }
  EOF
}
`
			fp, _ := ScanFileBytes("infra/b2_five_slot_s3.tf", []byte(tf), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 1 {
				t.Fatalf("expected 1 concrete LATIS-HARD-002 finding for 5-slot S3 bucket policy, got %d: %+v", got, fp.Findings)
			}
			if !strings.Contains(fp.Findings[0].Message, "Principal") {
				t.Fatalf("expected exact Principal wildcard finding from exhaustive 5-slot enumeration, got: %s", fp.Findings[0].Message)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected HasStrictAuthOrMTLS=false, got %+v", fp.Hardening)
			}
		})

		t.Run("seven_slot_and_26_slot_policies_fail_closed", func(t *testing.T) {
			var b26 strings.Builder
			b26.WriteString("resource \"aws_iam_policy\" \"slot26_bypass\" {\n")
			b26.WriteString("  name = \"slot26\"\n")
			b26.WriteString("  policy = <<-EOF\n")
			b26.WriteString("  {\n")
			b26.WriteString("    \"Version\": \"2012-10-17\",\n")
			b26.WriteString("    \"Statement\": [\n")
			b26.WriteString("      {\n")
			b26.WriteString("        \"Effect\": \"Allow\",\n")
			b26.WriteString("        \"Action\": [\n")
			b26.WriteString("          \"s3:GetObject\"\n")
			for i := 1; i <= 24; i++ {
				fmt.Fprintf(&b26, "          %%{if var.p%d}, \"s3:GetObject\"%%{endif}\n", i)
			}
			b26.WriteString("        ],\n")
			b26.WriteString("        \"Resource\": \"arn:aws:s3:::corp/*\"\n")
			b26.WriteString("      },\n")
			b26.WriteString("      {\n")
			b26.WriteString("        \"Effect\": %{if var.allow}\"Allow\"%{else}\"Deny\"%{endif},\n")
			b26.WriteString("        \"Action\": %{if var.restrict}\"s3:GetObject\"%{else}\"*\"%{endif},\n")
			b26.WriteString("        \"Resource\": \"*\"\n")
			b26.WriteString("      }\n")
			b26.WriteString("    ]\n")
			b26.WriteString("  }\n")
			b26.WriteString("  EOF\n")
			b26.WriteString("}\n")

			fp26, _ := ScanFileBytes("infra/b2_26_slots.tf", []byte(b26.String()), pol, nil)
			if got := loop10CountRule(fp26.Findings, policy.RuleHardeningAccess); got == 0 {
				t.Fatalf("expected fail-closed LATIS-HARD-002 finding for 26-slot policy, got 0")
			}
			if !fp26.Hardening.HasWeakAccessControl || fp26.Hardening.HasStrictAuthOrMTLS || len(fp26.Hardening.AuthControls) != 0 {
				t.Fatalf("expected HasWeakAccessControl=true and HasStrictAuthOrMTLS=false for 26-slot policy, got %+v", fp26.Hardening)
			}
			for i, f := range fp26.Findings {
				if err := f.ValidateInvariants(); err != nil {
					t.Fatalf("26-slot finding[%d] failed ValidateInvariants: %v", i, err)
				}
			}

			// Also verify via local indirection with 7 security slots (weight-2 wildcard beyond maxExactTemplateIfSlots=6).
			tf7Local := `
locals {
  big_policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {"Effect": "Allow", "Action": %{if var.s1}"s3:GetObject"%{else}"s3:ListBucket"%{endif}, "Resource": "arn:aws:s3:::b1/*"},
      {"Effect": "Allow", "Action": %{if var.s2}"s3:GetObject"%{else}"s3:ListBucket"%{endif}, "Resource": "arn:aws:s3:::b2/*"},
      {"Effect": "Allow", "Action": %{if var.s3}"s3:GetObject"%{else}"s3:ListBucket"%{endif}, "Resource": "arn:aws:s3:::b3/*"},
      {
        "Effect": %{if var.a}"Allow"%{else}"Deny"%{endif},
        "Principal": %{if var.b}"*"%{else}{"AWS": "arn:aws:iam::123456789012:root"}%{endif},
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp/*"
        %{if var.c}
        , "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1111111111"}}
        %{else}
        %{if var.d}
        , "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}
        %{endif}
        %{endif}
      }
    ]
  }
  EOF
}

resource "aws_s3_bucket_policy" "from_local" {
  bucket = aws_s3_bucket.b.id
  policy = local.big_policy
}
`
			fp7, _ := ScanFileBytes("infra/b2_7_slots_local.tf", []byte(tf7Local), pol, nil)
			if got := loop10CountRule(fp7.Findings, policy.RuleHardeningAccess); got == 0 {
				t.Fatalf("expected fail-closed LATIS-HARD-002 finding for 7-slot local heredoc policy, got 0")
			}
			if !fp7.Hardening.HasWeakAccessControl || fp7.Hardening.HasStrictAuthOrMTLS || len(fp7.Hardening.AuthControls) != 0 {
				t.Fatalf("expected HasWeakAccessControl=true and HasStrictAuthOrMTLS=false for 7-slot local heredoc, got %+v", fp7.Hardening)
			}
		})

		t.Run("safe_two_branch_and_five_slot_policies_zero_false_positives", func(t *testing.T) {
			tf := `
resource "aws_s3_bucket_policy" "safe_two_branch" {
  bucket = aws_s3_bucket.b.id
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Principal": "*",
      "Action": %{if var.ro}"s3:GetObject"%{endif}%{if !var.ro}"s3:ListBucket"%{endif},
      "Resource": "arn:aws:s3:::corp/*",
      %{if var.use_org}
      "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1111111111"}}
      %{else}
      "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}
      %{endif}
    }]
  }
  EOF
}

resource "aws_s3_bucket_policy" "safe_five_slot" {
  bucket = aws_s3_bucket.b.id
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": %{if var.allow_read}"Allow"%{else}"Deny"%{endif},
      "Principal": %{if var.public_access}"*"%{else}{"AWS": "arn:aws:iam::123456789012:root"}%{endif},
      "Action": %{if var.allow_list}["s3:GetObject", "s3:ListBucket"]%{else}"s3:GetObject"%{endif},
      "Resource": "arn:aws:s3:::corp/*",
      %{if var.restrict_org}
      "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1111111111"}}
      %{else}
      %{if var.restrict_ip}
      "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}
      %{else}
      "Condition": {"StringEquals": {"aws:PrincipalAccount": "123456789012"}}
      %{endif}
      %{endif}
    }]
  }
  EOF
}
`
			fp, _ := ScanFileBytes("infra/b2_safe_heredocs.tf", []byte(tf), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 false-positive findings on safe 2-branch and 5-slot heredocs, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected heredoc directives to withhold strict IAM credit, got %+v", fp.Hardening)
			}
		})
	})

	t.Run("b3_cfn_role_if_policies_scanner_posture", func(t *testing.T) {
		t.Run("no_sibling_runtime_if_all_concrete_strict_earns_strict_credit", func(t *testing.T) {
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
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: { Service: ecs-tasks.amazonaws.com }
            Action: sts:AssumeRole
      Policies:
        - !If
          - IsProd
          - PolicyName: prod-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-prod/*"
          - PolicyName: dev-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-dev/*"
`
			fp, _ := ScanFileBytes("cfn/b3_no_sibling_strict.yaml", []byte(cfn), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 findings on all-concrete strict runtime !If role, got %d: %+v", got, fp.Findings)
			}
			if !fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) == 0 {
				t.Fatalf("expected HasStrictAuthOrMTLS=true for no-sibling runtime !If strict role, got %+v", fp.Hardening)
			}
		})

		t.Run("earlier_concrete_sibling_plus_unresolved_ref_withholds_all_role_credit", func(t *testing.T) {
			cfn := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  EvilPolicy: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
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
        - !If
          - IsProd
          - PolicyName: admin-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-admin/*"
          - !Ref EvilPolicy
`
			fp, _ := ScanFileBytes("cfn/b3_smuggle_ref.yaml", []byte(cfn), pol, nil)
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected earlier concrete sibling + !Ref EvilPolicy to withhold all role AuthControls, got %+v", fp.Hardening)
			}
		})

		t.Run("earlier_concrete_sibling_plus_no_value_withholds_all_role_credit", func(t *testing.T) {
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
        - !If
          - IsProd
          - PolicyName: admin-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-admin/*"
          - !Ref AWS::NoValue
`
			fp, _ := ScanFileBytes("cfn/b3_no_value_sibling.yaml", []byte(cfn), pol, nil)
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected earlier concrete sibling + !Ref AWS::NoValue to withhold all role AuthControls, got %+v", fp.Hardening)
			}
		})

		t.Run("undefined_condition_withholds_all_role_credit", func(t *testing.T) {
			cfn := `
AWSTemplateFormatVersion: "2010-09-09"
Conditions:
  IsProd: !Equals ["a", "a"]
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
        - !If
          - MissingCond
          - PolicyName: p1
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-p1/*"
          - PolicyName: p2
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-p2/*"
`
			fp, _ := ScanFileBytes("cfn/b3_undefined_cond.yaml", []byte(cfn), pol, nil)
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected undefined !If condition to withhold all role AuthControls, got %+v", fp.Hardening)
			}
		})

		t.Run("top_level_policies_if_concrete_vs_empty_list", func(t *testing.T) {
			cfnStrict := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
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
      Policies: !If
        - IsProd
        - - PolicyName: prod
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-prod/*"
        - - PolicyName: dev
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-dev/*"
`
			fpStrict, _ := ScanFileBytes("cfn/b3_top_if_strict.yaml", []byte(cfnStrict), pol, nil)
			if got := loop10CountRule(fpStrict.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", got, fpStrict.Findings)
			}
			if !fpStrict.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasStrictAuthOrMTLS=true for concrete top-level Policies !If, got %+v", fpStrict.Hardening)
			}

			cfnEmptyElse := strings.Replace(
				cfnStrict,
				`        - - PolicyName: dev
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-dev/*"`,
				"        - []",
				1,
			)
			fpEmpty, _ := ScanFileBytes("cfn/b3_top_if_empty_else.yaml", []byte(cfnEmptyElse), pol, nil)
			if fpEmpty.Hardening.HasStrictAuthOrMTLS || len(fpEmpty.Hardening.AuthControls) != 0 {
				t.Fatalf("expected empty list branch in runtime top-level Policies !If to withhold credit, got %+v", fpEmpty.Hardening)
			}
		})
	})

	t.Run("b5_cfn_access_condition_and_if_dos_bounded", func(t *testing.T) {
		for _, ifLevels := range []int{10, 12, 14} {
			name := fmt.Sprintf("and16_if%d", ifLevels)
			t.Run(name, func(t *testing.T) {
				cfg := buildLoop11CFNConditionAndIfBombYAML(16, ifLevels)
				start := time.Now()
				fp, _ := ScanFileBytes("cfn/b5_cond_if_bomb.yaml", []byte(cfg), pol, nil)
				elapsed := time.Since(start)
				if elapsed >= 3*time.Second {
					t.Fatalf("CFN 16-level !And x %d-level !If bomb took too long: %v (want <3s)", ifLevels, elapsed)
				}
				if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 1 {
					t.Fatalf("expected 1 fail-closed LATIS-HARD-002 finding, got %d: %+v", got, fp.Findings)
				}
				if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
					t.Fatalf("expected HasWeakAccessControl=true and no AuthControls, got %+v", fp.Hardening)
				}
				for i, f := range fp.Findings {
					if err := f.ValidateInvariants(); err != nil {
						t.Fatalf("finding[%d] failed ValidateInvariants: %v", i, err)
					}
				}
			})
		}
	})

	t.Run("b8_cfn_duplicate_conditions_keys_fail_closed", func(t *testing.T) {
		t.Run("duplicate_condition_name_in_conditions_mapping_caught", func(t *testing.T) {
			cfn := `
AWSTemplateFormatVersion: "2010-09-09"
Conditions:
  UseSafe: !Equals ["a", "a"]
  UseSafe: !Equals ["a", "b"]
Resources:
  AdminRole:
    Type: AWS::IAM::Role
    Properties:
      Policies:
        - PolicyName: sneaky
          PolicyDocument: !If
            - UseSafe
            - { Version: "2012-10-17", Statement: [{ Effect: Allow, Action: s3:GetObject, Resource: "arn:aws:s3:::b/k" }] }
            - { Version: "2012-10-17", Statement: [{ Effect: Allow, Action: "*", Resource: "*" }] }
`
			fp, _ := ScanFileBytes("cfn/b8_dup_cond_key.yaml", []byte(cfn), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 1 {
				t.Fatalf("expected 1 LATIS-HARD-002 finding on duplicate Conditions key UseSafe, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected duplicate Conditions key to withhold all AuthControls, got %+v", fp.Hardening)
			}
		})

		t.Run("duplicate_top_level_conditions_mapping_caught", func(t *testing.T) {
			cfn := `
AWSTemplateFormatVersion: "2010-09-09"
Conditions:
  UseSafe: !Equals ["a", "a"]
Conditions:
  UseSafe: !Equals ["a", "b"]
Resources:
  AdminRole:
    Type: AWS::IAM::Role
    Properties:
      Policies:
        - PolicyName: sneaky
          PolicyDocument: !If
            - UseSafe
            - { Version: "2012-10-17", Statement: [{ Effect: Allow, Action: s3:GetObject, Resource: "arn:aws:s3:::b/k" }] }
            - { Version: "2012-10-17", Statement: [{ Effect: Allow, Action: "*", Resource: "*" }] }
`
			fp, _ := ScanFileBytes("cfn/b8_dup_top_conditions.yaml", []byte(cfn), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 1 {
				t.Fatalf("expected 1 LATIS-HARD-002 finding on duplicate top-level Conditions mapping, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected duplicate top-level Conditions to withhold all AuthControls, got %+v", fp.Hardening)
			}
		})
	})

	t.Run("nit3_hcl_for_each_tuple_edge_cases", func(t *testing.T) {
		extractForEachExpr := func(t *testing.T, tf string) ([]hclIterItem, bool, bool) {
			t.Helper()
			src := []byte(tf)
			tree, lang := parseHCLTree(src)
			if tree == nil {
				t.Fatal("parseHCLTree returned nil")
			}
			root := tree.RootNode()
			scope := hclEvalScope{locals: collectTFFileLocals(root, lang, src)}
			for _, blk := range hclTopLevelBlocks(root, lang) {
				_, _, blkBody := hclBlockHeader(blk, lang, src)
				for _, dyn := range hclSubBlocks(blkBody, lang, src, "dynamic") {
					_, _, dynBody := hclBlockHeader(dyn, lang, src)
					attrs := hclBodyAttrs(dynBody, lang, src, "for_each")
					if len(attrs) > 0 {
						return hclExprResolveForEachDetailed(attrs[0].expr, lang, src, scope)
					}
				}
			}
			t.Fatal("failed to locate dynamic for_each attribute in HCL fixture")
			return nil, false, false
		}

		t.Run("all_unresolved_toset_yields_two_unresolved_items", func(t *testing.T) {
			tf := `
resource "aws_iam_role" "app" {
  name = "app"
  dynamic "inline_policy" {
    for_each = toset([var.a, var.b])
    content {
      name   = inline_policy.value
      policy = "{}"
    }
  }
}
`
			items, fullyResolved, ok := extractForEachExpr(t, tf)
			if !ok {
				t.Fatal("expected ok=true for toset([var.a, var.b])")
			}
			if fullyResolved {
				t.Fatal("expected fullyResolved=false for toset([var.a, var.b])")
			}
			if len(items) != 2 {
				t.Fatalf("expected 2 unresolved items for toset([var.a, var.b]), got %d: %+v", len(items), items)
			}
			for i, it := range items {
				if it.key != hclInterpPlaceholder || !it.unresolved || !it.val.isUnresolved {
					t.Fatalf("items[%d] = %+v, want unresolved placeholder item", i, it)
				}
			}
		})

		t.Run("non_set_tuple_preserves_positional_index_after_unresolved_elem", func(t *testing.T) {
			tf := `
resource "aws_iam_role" "app" {
  name = "app"
  dynamic "inline_policy" {
    for_each = [var.a, "b"]
    content {
      name   = inline_policy.key
      policy = "{}"
    }
  }
}
`
			items, fullyResolved, ok := extractForEachExpr(t, tf)
			if !ok {
				t.Fatal("expected ok=true for [var.a, \"b\"]")
			}
			if fullyResolved {
				t.Fatal("expected fullyResolved=false for [var.a, \"b\"]")
			}
			if len(items) != 2 {
				t.Fatalf("expected 2 items for [var.a, \"b\"], got %d: %+v", len(items), items)
			}
			if items[0].key != "0" || !items[0].unresolved || !items[0].val.isUnresolved {
				t.Fatalf("expected items[0] key=\"0\" unresolved=true, got %+v", items[0])
			}
			if items[1].key != "1" || items[1].unresolved || !items[1].val.hasStr || items[1].val.str != "b" {
				t.Fatalf("expected items[1] key=\"1\" resolved \"b\", got %+v", items[1])
			}
		})
	})
}
