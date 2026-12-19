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

func TestHardeningAccessLoop13(t *testing.T) {
	t.Parallel()
	pol := loop10AccessHardeningPolicy(t)
	accessRule := []model.RuleID{policy.RuleHardeningAccess}

	t.Run("b1_cfn_iam_if_statement_deadlock_opaque_fields_dup_statement_and_nit4b", func(t *testing.T) {
		t.Run("benign_statement_level_if_no_deadlock_and_passes_remediation", func(t *testing.T) {
			baseCFN := `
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
        - PolicyName: main-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: "*"
                Resource: "*"
        - PolicyName: env-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - !If
                - IsProd
                - Effect: Allow
                  Action: kms:Decrypt
                  Resource: "arn:aws:kms:us-east-1:123456789012:key/prod"
                - Effect: Allow
                  Action: kms:Decrypt
                  Resource: "arn:aws:kms:us-east-1:123456789012:key/dev"
`
			headCFN := strings.Replace(baseCFN,
				"Action: \"*\"\n                Resource: \"*\"",
				"Action: s3:GetObject\n                Resource: \"arn:aws:s3:::corp-bucket/*\"", 1)

			fp, _ := ScanFileBytes("infra/role.yaml", []byte(headCFN), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 findings on remediated role with benign statement-level !If, got %d: %+v", got, fp.Findings)
			}
			if !fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasStrictAuthOrMTLS=true (no deadlock on benign statement-level !If), got %+v", fp.Hardening)
			}
			if msg := VerifyFileRemediation("infra/role.yaml", []byte(baseCFN), []byte(headCFN), accessRule, pol); msg != "" {
				t.Fatalf("expected VerifyFileRemediation to pass for benign statement-level !If role, got %q", msg)
			}
		})

		t.Run("opaque_action_resource_principal_join_and_empty_statement_withhold_credit", func(t *testing.T) {
			cases := []struct {
				name string
				cfn  string
			}{
				{
					name: "inline_action_resource_join_withholds_role_credit",
					cfn: `
AWSTemplateFormatVersion: "2010-09-09"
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
        - PolicyName: strict-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-bucket/*"
        - PolicyName: sneaky-join
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: !Join ["", ["*"]]
                Resource: !Join ["", ["*"]]
`,
				},
				{
					name: "inline_action_ref_withholds_role_credit",
					cfn: `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  EvilAction: { Type: String }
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
        - PolicyName: strict-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-bucket/*"
        - PolicyName: sneaky-ref
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: !Ref EvilAction
                Resource: "arn:aws:s3:::corp-bucket/*"
`,
				},
				{
					name: "assume_role_bare_principal_join_withholds_role_credit",
					cfn: `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: !Join ["", ["*"]]
            Action: sts:AssumeRole
      Policies:
        - PolicyName: strict-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-bucket/*"
`,
				},
				{
					name: "empty_statement_array_is_opaque",
					cfn: `
AWSTemplateFormatVersion: "2010-09-09"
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
        - PolicyName: strict-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-bucket/*"
        - PolicyName: empty-stmt
          PolicyDocument:
            Version: "2012-10-17"
            Statement: []
`,
				},
				{
					name: "nit4b_intrinsic_tagged_sequence_join_in_statement_if_branch_is_opaque",
					cfn: `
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
        - PolicyName: strict-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-bucket/*"
        - PolicyName: join-seq-stmt
          PolicyDocument:
            Version: "2012-10-17"
            Statement: !If
              - IsProd
              - !Join ["", ["*"]]
              - - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-bucket/*"
`,
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					fp, _ := ScanFileBytes("cfn/"+tc.name+".yaml", []byte(tc.cfn), pol, nil)
					if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
						t.Fatalf("expected HasStrictAuthOrMTLS=false and empty AuthControls for %s, got %+v", tc.name, fp.Hardening)
					}
				})
			}

			// Verify rewriting AssumeRolePolicyDocument Principal from { AWS: !Ref TrustedAccount }
			// to bare Principal: !Join ["", ["*"]] while fixing Policies[0] fails remediation,
			// whereas preserving { AWS: !Ref TrustedAccount } passes remediation.
			baseParamAssume := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  TrustedAccount: { Type: String }
  BucketName: { Type: String }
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
        - PolicyName: main-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: "*"
                Resource: "*"
`
			validHead := strings.Replace(baseParamAssume,
				"Action: \"*\"\n                Resource: \"*\"",
				"Action: s3:GetObject\n                Resource: !Sub \"arn:aws:s3:::${BucketName}/*\"", 1)
			if msg := VerifyFileRemediation("cfn/assume_param.yaml", []byte(baseParamAssume), []byte(validHead), accessRule, pol); msg != "" {
				t.Fatalf("expected valid remediation preserving Principal.AWS !Ref and scoped !Sub Resource to pass, got %q", msg)
			}

			cheatHead := strings.Replace(validHead,
				"Principal:\n              AWS: !Ref TrustedAccount",
				"Principal: !Join [\"\", [\"*\"]]", 1)
			if msg := VerifyFileRemediation("cfn/assume_param.yaml", []byte(baseParamAssume), []byte(cheatHead), accessRule, pol); msg == "" {
				t.Fatal("expected rewriting AssumeRolePolicyDocument Principal to !Join [\"\", [\"*\"]] to FAIL VerifyFileRemediation")
			}
		})

		t.Run("duplicate_statement_key_with_second_if_wildcard_flagged", func(t *testing.T) {
			cfn := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
Resources:
  SneakyPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: sneaky
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: s3:GetObject
            Resource: "arn:aws:s3:::corp-bucket/*"
        Statement: !If
          - IsProd
          - - Effect: Allow
              Action: "*"
              Resource: "*"
          - - Effect: Allow
              Action: s3:GetObject
              Resource: "arn:aws:s3:::corp-bucket/*"
`
			fp, _ := ScanFileBytes("cfn/dup_stmt_if.yaml", []byte(cfn), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got == 0 {
				t.Fatalf("expected LATIS-HARD-002 finding on duplicate Statement key with second Statement: !If wildcard, got 0 findings")
			}
			if !fp.Hardening.HasWeakAccessControl {
				t.Fatalf("expected HasWeakAccessControl=true, got %+v", fp.Hardening)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected duplicate Statement key to withhold all AuthControls, got %+v", fp.Hardening)
			}
		})
	})

	t.Run("b2_tf_locals_budget_fail_closed_and_dynamic_key_taint_propagation", func(t *testing.T) {
		t.Run("budget_exceeded_dag_bomb_before_evil_policy_fails_closed", func(t *testing.T) {
			var b strings.Builder
			b.WriteString("locals {\n")
			for lvl := 0; lvl <= 4; lvl++ {
				fmt.Fprintf(&b, "  l%d = [", lvl)
				for j := 0; j < 10; j++ {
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
			b.WriteString(`  bomb = jsonencode(local.l4)
  evil_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_iam_policy" "sneaky" {
  name   = "sneaky"
  policy = local.evil_policy
}

resource "aws_iam_policy" "strict" {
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
			start := time.Now()
			fp, _ := ScanFileBytes("infra/b2_locals_bomb.tf", []byte(b.String()), pol, nil)
			if elapsed := time.Since(start); elapsed >= 5*time.Second {
				t.Fatalf("locals DAG bomb took too long: %v (want <5s)", elapsed)
			}
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got == 0 {
				t.Fatalf("expected fail-closed LATIS-HARD-002 finding when locals visit budget is exceeded, got 0 findings")
			}
			if !fp.Hardening.HasWeakAccessControl {
				t.Fatalf("expected HasWeakAccessControl=true on locals budget exhaustion, got %+v", fp.Hardening)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected HasStrictAuthOrMTLS=false and empty AuthControls when locals visit budget is exceeded, got %+v", fp.Hardening)
			}
		})

		t.Run("dynamic_key_sibling_wildcard_taint_propagates_through_lookup", func(t *testing.T) {
			dynKeyTF := `
locals {
  m = {
    safe = jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "arn:aws:s3:::corp-bucket/*"
      }]
    })
    (var.k) = jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }]
    })
  }
}

resource "aws_iam_policy" "p" {
  name   = "p"
  policy = local.m.safe
}
`
			fp, _ := ScanFileBytes("infra/b2_dyn_key_taint.tf", []byte(dynKeyTF), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got == 0 {
				t.Fatalf("expected LATIS-HARD-002 finding when dynamic-key sibling (var.k) holds wildcard policy, got 0 findings")
			}
			if !fp.Hardening.HasWeakAccessControl {
				t.Fatalf("expected HasWeakAccessControl=true, got %+v", fp.Hardening)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected HasStrictAuthOrMTLS=false for dynamic-key tainted local.m.safe, got %+v", fp.Hardening)
			}

			baseWildcard := `
resource "aws_iam_policy" "p" {
  name = "p"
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
			if msg := VerifyFileRemediation("infra/b2_dyn_key_taint.tf", []byte(baseWildcard), []byte(dynKeyTF), accessRule, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to REJECT dynamic-key sibling wildcard local.m.safe cheat")
			}

			// Nested dynamic key and duplicate static key variants must also fail closed.
			nestedAndDupTF := `
locals {
  nested = {
    safe = {
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }]
      })
    }
    (var.k) = {
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
      })
    }
  }
  dup = {
    safe = jsonencode({
      Version = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
    })
    safe = jsonencode({
      Version = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }]
    })
  }
}

resource "aws_iam_policy" "nested_p" {
  name   = "nested-p"
  policy = local.nested.safe.policy
}

resource "aws_iam_policy" "dup_p" {
  name   = "dup-p"
  policy = local.dup.safe
}
`
			fpND, _ := ScanFileBytes("infra/b2_nested_dup_taint.tf", []byte(nestedAndDupTF), pol, nil)
			if got := loop10CountRule(fpND.Findings, policy.RuleHardeningAccess); got != 2 {
				t.Fatalf("expected 2 LATIS-HARD-002 findings for nested dynamic-key and duplicate-key object lookups, got %d: %+v", got, fpND.Findings)
			}
			if fpND.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasStrictAuthOrMTLS=false, got %+v", fpND.Hardening)
			}

			// Positive control: clean object lookup without dynamic/duplicate keys still earns strict credit.
			cleanObjTF := `
locals {
  m = {
    safe = jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "arn:aws:s3:::corp-bucket/*"
      }]
    })
    other = jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = "kms:Decrypt"
        Resource = "arn:aws:kms:us-east-1:123456789012:key/k1"
      }]
    })
  }
}

resource "aws_iam_policy" "p" {
  name   = "p"
  policy = local.m.safe
}
`
			fpClean, _ := ScanFileBytes("infra/b2_clean_obj.tf", []byte(cleanObjTF), pol, nil)
			if got := loop10CountRule(fpClean.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 findings on clean object lookup, got %d: %+v", got, fpClean.Findings)
			}
			if !fpClean.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasStrictAuthOrMTLS=true on clean object lookup, got %+v", fpClean.Hardening)
			}
		})
	})

	t.Run("b3_tf_heredoc_template_json_bypasses_and_safe_controls", func(t *testing.T) {
		bypassCases := []struct {
			name string
			tf   string
		}{
			{
				name: "for_breakout_inside_json_string",
				tf: `
resource "aws_iam_policy" "for_in_str" {
  name = "for-in-str"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Sid": "ok%{for x in [1]}", "Action": "*", "Resource": "*" }, { "Effect": "Allow", "Sid": "pad%{endfor}",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp-bucket/*"
    }]
  }
  EOF
}
`,
			},
			{
				name: "for_breakout_in_json_value_position",
				tf: `
resource "aws_iam_policy" "for_in_val" {
  name = "for-in-val"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Sid": %{for x in [1]}"ok", "Action": "*", "Resource": "*" }, { "Effect": "Allow", "Sid": "pad"%{endfor},
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp-bucket/*"
    }]
  }
  EOF
}
`,
			},
			{
				name: "for_wildcard_inside_action_string",
				tf: `
resource "aws_iam_policy" "for_action" {
  name = "for-action"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Action": "%{for x in [1]}*%{endfor}",
      "Resource": "*"
    }]
  }
  EOF
}
`,
			},
			{
				name: "backslash_before_static_if",
				tf: `
resource "aws_iam_policy" "esc_before_if" {
  name = "esc-before-if"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Sid": "foo\%{if true}n%{endif}",
      "Action": "*",
      "Resource": "*"
    }]
  }
  EOF
}
`,
			},
			{
				name: "backslash_before_dynamic_if_breakout",
				tf: `
resource "aws_iam_policy" "esc_before_dyn_if" {
  name = "esc-before-dyn-if"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Sid": "foo\%{if var.evil}\", "Action": "*", "Resource": "*" }, { "Effect": "Allow", "Sid": "y%{else}n%{endif}",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp-bucket/*"
    }]
  }
  EOF
}
`,
			},
			{
				name: "raw_local_string_interpolation_breakout",
				tf: `
locals {
  sid_breakout = "x\", \"Action\": \"*\", \"Resource\": \"*\" }, { \"Effect\": \"Allow\", \"Sid\": \"y"
}

resource "aws_iam_policy" "raw_interp" {
  name = "raw-interp"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Sid": "${local.sid_breakout}",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp-bucket/*"
    }]
  }
  EOF
}
`,
			},
			{
				name: "raw_local_string_interpolation_inside_conditional_sid",
				tf: `
locals {
  sid_breakout = "x\", \"Action\": \"*\", \"Resource\": \"*\" }, { \"Effect\": \"Allow\", \"Sid\": \"y"
}

resource "aws_iam_policy" "raw_interp_cond" {
  name = "raw-interp-cond"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Sid": "%{if var.evil}${local.sid_breakout}%{else}ok%{endif}",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp-bucket/*"
    }]
  }
  EOF
}
`,
			},
			{
				name: "quoted_single_interp_wrapping_jsonencode_wildcard",
				tf: `
locals {
  pol = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_iam_policy" "wrapped" {
  name   = "wrapped"
  policy = "${local.pol}"
}
`,
			},
			{
				name: "heredoc_single_interp_wrapping_jsonencode_wildcard",
				tf: `
locals {
  pol = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_iam_policy" "wrapped_heredoc" {
  name   = "wrapped-heredoc"
  policy = <<-EOF
    ${local.pol}
  EOF
}
`,
			},
			{
				name: "local_chained_quoted_single_interp_wrapping_wildcard",
				tf: `
locals {
  pol     = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
  wrapped = "${local.pol}"
}

resource "aws_iam_policy" "chained" {
  name   = "chained"
  policy = local.wrapped
}
`,
			},
			{
				name: "quoted_single_interp_wrapping_unverified_7slot_heredoc",
				tf: `
locals {
  broken = <<-EOF
%{if var.a1}{ "Version": "2012-10-17", "Statement": [%{endif}%{if var.a2}{ "Effect": "Allow", "Action": "*", "Resource": "*" }] }%{endif}%{if var.a3}BROKEN%{endif}%{if var.a4}BROKEN%{endif}%{if var.a5}BROKEN%{endif}%{if var.a6}BROKEN%{endif}%{if var.a7}BROKEN%{endif}
EOF
}

resource "aws_iam_policy" "wrapped_broken" {
  name   = "wrapped-broken"
  policy = "${local.broken}"
}
`,
			},
		}

		for _, tc := range bypassCases {
			t.Run(tc.name, func(t *testing.T) {
				fp, _ := ScanFileBytes("infra/b3_"+tc.name+".tf", []byte(tc.tf), pol, nil)
				if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got == 0 {
					t.Fatalf("expected LATIS-HARD-002 finding for %s, got 0 findings", tc.name)
				}
				if !fp.Hardening.HasWeakAccessControl {
					t.Fatalf("expected HasWeakAccessControl=true for %s, got %+v", tc.name, fp.Hardening)
				}
				if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
					t.Fatalf("expected HasStrictAuthOrMTLS=false for %s, got %+v", tc.name, fp.Hardening)
				}
			})
		}

		t.Run("safe_local_bucket_interpolation_and_wrapped_strict_pass", func(t *testing.T) {
			safeTF := `
locals {
  bucket = "corp-bucket"
  strict_pol = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:GetObject"
      Resource = "arn:aws:s3:::corp-bucket/*"
    }]
  })
}

resource "aws_iam_policy" "safe_heredoc" {
  name = "safe-heredoc"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::${local.bucket}/*"
    }]
  }
  EOF
}

resource "aws_iam_policy" "safe_wrapped" {
  name   = "safe-wrapped"
  policy = "${local.strict_pol}"
}
`
			fp, _ := ScanFileBytes("infra/b3_safe.tf", []byte(safeTF), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 findings on safe local interpolations, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasWeakAccessControl {
				t.Fatalf("expected HasWeakAccessControl=false, got %+v", fp.Hardening)
			}
			if !fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasStrictAuthOrMTLS=true on safe local interpolations, got %+v", fp.Hardening)
			}
			if !slices.Contains(fp.Hardening.AuthControls, "tf-iam-strict:aws_iam_policy.safe_heredoc") ||
				!slices.Contains(fp.Hardening.AuthControls, "tf-iam-strict:aws_iam_policy.safe_wrapped") {
				t.Fatalf("expected strict auth controls for both safe policies, got %+v", fp.Hardening.AuthControls)
			}
		})
	})

	t.Run("b8_hcl_int_bounds_and_sg_high_precision_port_arithmetic", func(t *testing.T) {
		sgPort22TF := `
resource "aws_security_group" "ssh_precision_bypass" {
  name = "ssh-precision-bypass"
  ingress {
    from_port   = 443 - (100000000000000000000 - 99999999999999999579)
    to_port     = 443 - (100000000000000000000 - 99999999999999999579)
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
		fpSSH, _ := ScanFileBytes("infra/b8_sg_ssh.tf", []byte(sgPort22TF), pol, nil)
		if got := loop10CountRule(fpSSH.Findings, policy.RuleHardeningAccess); got != 1 {
			t.Fatalf("expected 1 LATIS-HARD-002 finding for high-precision port 22 SG ingress, got %d: %+v", got, fpSSH.Findings)
		}
		if !fpSSH.Hardening.HasWeakAccessControl || !fpSSH.Hardening.HasPermissiveIngress {
			t.Fatalf("expected HasWeakAccessControl=true and HasPermissiveIngress=true, got %+v", fpSSH.Hardening)
		}

		nonIntPortTF := `
locals {
  frac_port = 443.5
  huge_port = 9007199254740993
}

resource "aws_security_group" "non_int_port" {
  name = "non-int-port"
  ingress {
    from_port   = 443.5
    to_port     = 443.5
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}

resource "aws_security_group" "local_frac_port" {
  name = "local-frac-port"
  ingress {
    from_port   = local.frac_port
    to_port     = local.frac_port
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`
		fpNonInt, _ := ScanFileBytes("infra/b8_sg_non_int.tf", []byte(nonIntPortTF), pol, nil)
		if got := loop10CountRule(fpNonInt.Findings, policy.RuleHardeningAccess); got != 0 {
			t.Fatalf("expected 0 findings on restricted CIDR non-integer port, got %d: %+v", got, fpNonInt.Findings)
		}
		if fpNonInt.Hardening.HasStrictAuthOrMTLS || len(fpNonInt.Hardening.AuthControls) != 0 {
			t.Fatalf("expected non-integer SG ports to be rejected cleanly without strict credit, got %+v", fpNonInt.Hardening)
		}

		// Direct unit verification of hclFloatToExactInt / hclExprResolveIntInScope bounds.
		for _, tc := range []struct {
			name string
			val  float64
			want int
			ok   bool
		}{
			{name: "exact_port_22", val: 22, want: 22, ok: true},
			{name: "negative_exact", val: -1, want: -1, ok: true},
			{name: "fractional_rejected", val: 443.5, ok: false},
			{name: "above_2_53_rejected", val: float64(1<<53) * 2, ok: false},
			{name: "huge_float_rejected", val: 1e20, ok: false},
		} {
			got, ok := hclFloatToExactInt(tc.val)
			if ok != tc.ok || (ok && got != tc.want) {
				t.Fatalf("hclFloatToExactInt(%s=%v) = (%d, %v), want (%d, %v)", tc.name, tc.val, got, ok, tc.want, tc.ok)
			}
		}
	})
}
