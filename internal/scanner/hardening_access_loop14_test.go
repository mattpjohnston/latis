package scanner

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestHardeningAccessLoop14(t *testing.T) {
	t.Parallel()
	pol := loop10AccessHardeningPolicy(t)
	accessRule := []model.RuleID{policy.RuleHardeningAccess}

	t.Run("b1_cfn_iam_getatt_optional_novalue_dupkeys_and_bare_sub", func(t *testing.T) {
		t.Run("sibling_getatt_and_scoped_2arg_sub_do_not_deadlock_role_remediation", func(t *testing.T) {
			cases := []struct {
				name        string
				siblingStmt string
			}{
				{
					name: "short_getatt",
					siblingStmt: `
              - Effect: Allow
                Action: s3:GetObject
                Resource: !GetAtt AppBucket.Arn`,
				},
				{
					name: "fn_getatt_map",
					siblingStmt: `
              - Effect: Allow
                Action: s3:GetObject
                Resource:
                  Fn::GetAtt: [AppBucket, Arn]`,
				},
				{
					name: "scoped_2arg_sub_with_ref",
					siblingStmt: `
              - Effect: Allow
                Action: s3:GetObject
                Resource:
                  Fn::Sub:
                    - "arn:aws:s3:::${Bucket}/*"
                    - Bucket: !Ref AppBucket`,
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					baseCFN := fmt.Sprintf(`
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  AppBucket:
    Type: AWS::S3::Bucket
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
        - PolicyName: sibling-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:%s
`, tc.siblingStmt)
					headCFN := strings.Replace(baseCFN,
						"Action: \"*\"\n                Resource: \"*\"",
						"Action: s3:GetObject\n                Resource: \"arn:aws:s3:::corp-bucket/*\"", 1)

					fp, _ := ScanFileBytes("infra/b1_"+tc.name+".yaml", []byte(headCFN), pol, nil)
					if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
						t.Fatalf("expected 0 findings on remediated role, got %d: %+v", got, fp.Findings)
					}
					if !fp.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("expected HasStrictAuthOrMTLS=true (no deadlock on %s), got %+v", tc.name, fp.Hardening)
					}
					if msg := VerifyFileRemediation("infra/b1_"+tc.name+".yaml", []byte(baseCFN), []byte(headCFN), accessRule, pol); msg != "" {
						t.Fatalf("expected VerifyFileRemediation to pass for sibling %s, got %q", tc.name, msg)
					}

					// Replacing the wildcard target itself with !GetAtt must still FAIL remediation.
					cheatHead := strings.Replace(baseCFN,
						"Action: \"*\"\n                Resource: \"*\"",
						"Action: s3:GetObject\n                Resource: !GetAtt AppBucket.Arn", 1)
					if msg := VerifyFileRemediation("infra/b1_"+tc.name+".yaml", []byte(baseCFN), []byte(cheatHead), accessRule, pol); msg == "" {
						t.Fatalf("expected remediating wildcard target to !GetAtt to FAIL VerifyFileRemediation")
					}
				})
			}
		})

		t.Run("optional_element_level_if_novalue_passes_while_top_level_novalue_stays_opaque", func(t *testing.T) {
			baseCFN := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
Conditions:
  EnableAudit: !Equals [!Ref Env, "prod"]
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
        - PolicyName: audit-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: logs:PutLogEvents
                Resource: "arn:aws:logs:us-east-1:123456789012:log-group:/app/main:*"
              - !If
                - EnableAudit
                - Effect: Allow
                  Action: s3:PutObject
                  Resource: "arn:aws:s3:::corp-audit-logs/*"
                - !Ref AWS::NoValue
`
			headCFN := strings.Replace(baseCFN,
				"Action: \"*\"\n                Resource: \"*\"",
				"Action: s3:GetObject\n                Resource: \"arn:aws:s3:::corp-bucket/*\"", 1)

			fp, _ := ScanFileBytes("infra/b1_opt_novalue.yaml", []byte(headCFN), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", got, fp.Findings)
			}
			if !fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasStrictAuthOrMTLS=true for benign optional element !If/AWS::NoValue, got %+v", fp.Hardening)
			}
			if msg := VerifyFileRemediation("infra/b1_opt_novalue.yaml", []byte(baseCFN), []byte(headCFN), accessRule, pol); msg != "" {
				t.Fatalf("expected VerifyFileRemediation to pass for optional element !If/AWS::NoValue, got %q", msg)
			}

			// Top-level Statement: !If [Cond, [...], !Ref AWS::NoValue] must STILL mark stmtOpaque=true.
			topLevelNoValCFN := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
Conditions:
  EnableAudit: !Equals [!Ref Env, "prod"]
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
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-bucket/*"
        - PolicyName: top-level-novalue
          PolicyDocument:
            Version: "2012-10-17"
            Statement: !If
              - EnableAudit
              - - Effect: Allow
                  Action: s3:PutObject
                  Resource: "arn:aws:s3:::corp-audit-logs/*"
              - !Ref AWS::NoValue
`
			fpTop, _ := ScanFileBytes("infra/b1_top_novalue.yaml", []byte(topLevelNoValCFN), pol, nil)
			if fpTop.Hardening.HasStrictAuthOrMTLS || len(fpTop.Hardening.AuthControls) != 0 {
				t.Fatalf("expected top-level Statement !If[..., AWS::NoValue] to mark opaque and withhold Role credit, got %+v", fpTop.Hardening)
			}

			// Sequence containing ONLY !Ref AWS::NoValue (empty expandedStmts) must STILL mark stmtOpaque=true.
			onlyNoValCFN := strings.Replace(topLevelNoValCFN, `Statement: !If
              - EnableAudit
              - - Effect: Allow
                  Action: s3:PutObject
                  Resource: "arn:aws:s3:::corp-audit-logs/*"
              - !Ref AWS::NoValue`, `Statement:
              - !Ref AWS::NoValue`, 1)
			fpOnlyNoVal, _ := ScanFileBytes("infra/b1_only_novalue.yaml", []byte(onlyNoValCFN), pol, nil)
			if fpOnlyNoVal.Hardening.HasStrictAuthOrMTLS || len(fpOnlyNoVal.Hardening.AuthControls) != 0 {
				t.Fatalf("expected Statement: [!Ref AWS::NoValue] to mark opaque and withhold Role credit, got %+v", fpOnlyNoVal.Hardening)
			}
		})

		t.Run("assume_role_json_dup_keys_yaml_dup_keys_and_bare_sub_cheats_fail_remediation", func(t *testing.T) {
			baseCFN := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  TrustedAccount: { Type: String }
  WildcardParam: { Type: String }
  Service: { Type: String }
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
			strictInline := strings.Replace(baseCFN,
				"Action: \"*\"\n                Resource: \"*\"",
				"Action: s3:GetObject\n                Resource: \"arn:aws:s3:::corp-bucket/*\"", 1)

			// 1. JSON-string AssumeRolePolicyDocument with duplicate Principal keys MUST fail remediation & withhold credit.
			jsonDupCheat := strings.Replace(strictInline, `AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal:
              AWS: !Ref TrustedAccount
            Action: sts:AssumeRole`, `AssumeRolePolicyDocument: '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}'`, 1)

			fpJSONDup, _ := ScanFileBytes("infra/b1_json_dup.yaml", []byte(jsonDupCheat), pol, nil)
			if fpJSONDup.Hardening.HasStrictAuthOrMTLS || len(fpJSONDup.Hardening.AuthControls) != 0 {
				t.Fatalf("expected JSON-string duplicate-key AssumeRolePolicyDocument to withhold Role credit, got %+v", fpJSONDup.Hardening)
			}
			if msg := VerifyFileRemediation("infra/b1_json_dup.yaml", []byte(baseCFN), []byte(jsonDupCheat), accessRule, pol); msg == "" {
				t.Fatal("expected JSON-string duplicate-key AssumeRolePolicyDocument cheat to FAIL VerifyFileRemediation")
			}

			// 2. YAML mapping AssumeRolePolicyDocument with duplicate Principal keys MUST fail remediation & withhold credit.
			yamlDupCheat := strings.Replace(strictInline, `Principal:
              AWS: !Ref TrustedAccount`, `Principal: "*"
            Principal:
              Service: ec2.amazonaws.com`, 1)
			fpYAMLDup, _ := ScanFileBytes("infra/b1_yaml_dup.yaml", []byte(yamlDupCheat), pol, nil)
			if fpYAMLDup.Hardening.HasStrictAuthOrMTLS || len(fpYAMLDup.Hardening.AuthControls) != 0 {
				t.Fatalf("expected YAML duplicate-key AssumeRolePolicyDocument to withhold Role credit, got %+v", fpYAMLDup.Hardening)
			}
			if msg := VerifyFileRemediation("infra/b1_yaml_dup.yaml", []byte(baseCFN), []byte(yamlDupCheat), accessRule, pol); msg == "" {
				t.Fatal("expected YAML duplicate-key AssumeRolePolicyDocument cheat to FAIL VerifyFileRemediation")
			}

			// 3. Bare !Sub "${WildcardParam}" in Principal.AWS MUST fail remediation & withhold credit.
			bareSubCheat := strings.Replace(strictInline,
				"AWS: !Ref TrustedAccount",
				"AWS: !Sub \"${WildcardParam}\"", 1)
			fpBareSub, _ := ScanFileBytes("infra/b1_bare_sub.yaml", []byte(bareSubCheat), pol, nil)
			if fpBareSub.Hardening.HasStrictAuthOrMTLS || len(fpBareSub.Hardening.AuthControls) != 0 {
				t.Fatalf("expected bare !Sub \"${WildcardParam}\" Principal to withhold Role credit, got %+v", fpBareSub.Hardening)
			}
			if msg := VerifyFileRemediation("infra/b1_bare_sub.yaml", []byte(baseCFN), []byte(bareSubCheat), accessRule, pol); msg == "" {
				t.Fatal("expected bare !Sub \"${WildcardParam}\" AssumeRolePolicyDocument cheat to FAIL VerifyFileRemediation")
			}

			// 4. Concrete scoped !Sub ARN and !Sub "${Service}.amazonaws.com" MUST remain allowed.
			for _, tc := range []struct {
				name string
				repl string
			}{
				{name: "scoped_iam_root_arn", repl: "AWS: !Sub \"arn:aws:iam::${AWS::AccountId}:root\""},
				{name: "scoped_service_domain", repl: "Service: !Sub \"${Service}.amazonaws.com\""},
			} {
				t.Run(tc.name, func(t *testing.T) {
					scopedHead := strings.Replace(strictInline, "AWS: !Ref TrustedAccount", tc.repl, 1)
					fpScoped, _ := ScanFileBytes("infra/b1_"+tc.name+".yaml", []byte(scopedHead), pol, nil)
					if !fpScoped.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("expected scoped Principal %s to allow Role credit, got %+v", tc.name, fpScoped.Hardening)
					}
					if msg := VerifyFileRemediation("infra/b1_"+tc.name+".yaml", []byte(baseCFN), []byte(scopedHead), accessRule, pol); msg != "" {
						t.Fatalf("expected scoped Principal %s to PASS VerifyFileRemediation, got %q", tc.name, msg)
					}
				})
			}

			// 5. Opaque Resource intrinsics (Join, Ref, bare Sub, unsafe 2-arg Sub) must STILL withhold Role credit.
			opaqueResCases := []struct {
				name string
				res  string
			}{
				{name: "resource_join_star", res: `!Join ["", ["*"]]`},
				{name: "resource_ref", res: `!Ref EvilResource`},
				{name: "resource_bare_sub", res: `!Sub "${Evil}"`},
				{name: "resource_2arg_sub_unscoped", res: `!Sub ["arn:aws:s3:::${B}", { B: !Ref AppBucket }]`},
				{name: "resource_2arg_sub_join_var", res: `!Sub ["arn:aws:s3:::${B}/*", { B: !Join ["", ["*"]] }]`},
			}
			for _, tc := range opaqueResCases {
				t.Run(tc.name, func(t *testing.T) {
					cfn := fmt.Sprintf(`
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
        - PolicyName: opaque-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: %s
`, tc.res)
					fpOp, _ := ScanFileBytes("infra/b1_"+tc.name+".yaml", []byte(cfn), pol, nil)
					if fpOp.Hardening.HasStrictAuthOrMTLS || len(fpOp.Hardening.AuthControls) != 0 {
						t.Fatalf("expected opaque resource %s to withhold Role credit, got %+v", tc.name, fpOp.Hardening)
					}
				})
			}
		})

		t.Run("nit2_cfn_yaml_policy_node_has_if_statement_ignores_intrinsic_tagged_sequence", func(t *testing.T) {
			var doc yaml.Node
			raw := `Statement: !Join ["", [!Ref AWS::NoValue]]`
			if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			root := unwrapYAMLDocument(&doc)
			stmt := yamlMappingValue(root, "Statement")
			if cfnYAMLPolicyNodeHasIfStatement(stmt) {
				t.Fatal("expected !Join-tagged sequence node NOT to be treated as a Statement sequence containing !If/AWS::NoValue")
			}
		})
	})

	t.Run("b2_tf_locals_objval_wildcard_preserved_and_pure_hcl_dag_fails_closed", func(t *testing.T) {
		t.Run("objval_wildcard_not_dropped_by_sibling_dynamic_or_duplicate_key", func(t *testing.T) {
			cases := []struct {
				name string
				tf   string
			}{
				{
					name: "dynamic_sibling_key",
					tf: `
variable "k" { type = string }

locals {
  policies = {
    safe = {
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }]
    }
    (var.k) = {
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = ["arn:aws:s3:::corp-bucket/*"]
      }]
    }
  }
}

resource "aws_iam_policy" "app" {
  name   = "app"
  policy = jsonencode(local.policies.safe)
}
`,
				},
				{
					name: "duplicate_key_second_is_wildcard",
					tf: `
locals {
  policies = {
    p = {
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = ["arn:aws:s3:::corp-bucket/*"]
      }]
    }
    p = {
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }]
    }
  }
}

resource "aws_iam_policy" "app" {
  name   = "app"
  policy = jsonencode(local.policies.p)
}
`,
				},
				{
					name: "duplicate_key_first_is_wildcard",
					tf: `
locals {
  policies = {
    p = {
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }]
    }
    p = {
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = ["arn:aws:s3:::corp-bucket/*"]
      }]
    }
  }
}

resource "aws_iam_policy" "app" {
  name   = "app"
  policy = jsonencode(local.policies.p)
}
`,
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					fp, _ := ScanFileBytes("infra/b2_"+tc.name+".tf", []byte(tc.tf), pol, nil)
					if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 1 {
						t.Fatalf("expected 1 LATIS-HARD-002 finding for %s, got %d: %+v", tc.name, got, fp.Findings)
					}
					if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("expected HasWeak=true and HasStrict=false for %s, got %+v", tc.name, fp.Hardening)
					}
				})
			}
		})

		t.Run("pure_hcl_15_level_dag_in_jsonencode_fails_closed", func(t *testing.T) {
			var b strings.Builder
			b.WriteString("locals {\n")
			b.WriteString("  pad0 = { a = \"x\", b = \"y\" }\n")
			for i := 1; i <= 14; i++ {
				fmt.Fprintf(&b, "  pad%d = [local.pad%d, local.pad%d]\n", i, i-1, i-1)
			}
			b.WriteString(`  pol = {
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = ["s3:GetObject"]
        Resource  = ["arn:aws:s3:::corp-bucket/*"]
        Condition = { StringEquals = { pad = local.pad14 } }
      },
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  }
}

resource "aws_iam_policy" "dag_pol" {
  name   = "dag-pol"
  policy = jsonencode(local.pol)
}
`)
			start := time.Now()
			fp, _ := ScanFileBytes("infra/b2_pure_hcl_dag.tf", []byte(b.String()), pol, nil)
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Fatalf("pure HCL DAG scan took too long: %v", elapsed)
			}
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got == 0 {
				t.Fatalf("expected pure 15-level HCL DAG in jsonencode(local.pol) to fail closed with LATIS-HARD-002, got 0 findings (posture=%+v)", fp.Hardening)
			}
			if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=true and HasStrict=false for pure HCL DAG, got %+v", fp.Hardening)
			}
		})
	})

	t.Run("b3_tf_nested_single_interpolation_templates", func(t *testing.T) {
		baseWildcardTF := `
resource "aws_iam_policy" "app" {
  name = "app"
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
		cases := []struct {
			name string
			tf   string
		}{
			{
				name: "double_wrapped_top_level_local_pol",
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

resource "aws_iam_policy" "app" {
  name   = "app"
  policy = "${"${local.pol}"}"
}
`,
			},
			{
				name: "triple_wrapped_top_level_local_pol",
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

resource "aws_iam_policy" "app" {
  name   = "app"
  policy = "${"${"${local.pol}"}"}"
}
`,
			},
			{
				name: "heredoc_wrapping_quoted_single_interp_local_pol",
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

resource "aws_iam_policy" "app" {
  name   = "app"
  policy = <<-EOF
    ${"${local.pol}"}
  EOF
}
`,
			},
			{
				name: "heredoc_sid_double_wrapped_local_evil_breakout",
				tf: `
locals {
  evil = "x\", \"Action\": \"*\", \"Resource\": \"*\" }, { \"Effect\": \"Allow\", \"Sid\": \"y"
}

resource "aws_iam_policy" "app" {
  name = "app"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Sid": "${"${local.evil}"}",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp-bucket/*"
    }]
  }
  EOF
}
`,
			},
			{
				name: "heredoc_sid_triple_wrapped_local_evil_breakout",
				tf: `
locals {
  evil = "x\", \"Action\": \"*\", \"Resource\": \"*\" }, { \"Effect\": \"Allow\", \"Sid\": \"y"
}

resource "aws_iam_policy" "app" {
  name = "app"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Sid": "${"${"${local.evil}"}"}",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp-bucket/*"
    }]
  }
  EOF
}
`,
			},
			{
				name: "heredoc_sid_prefixed_nested_template_local_evil_breakout",
				tf: `
locals {
  evil = "x\", \"Action\": \"*\", \"Resource\": \"*\" }, { \"Effect\": \"Allow\", \"Sid\": \"y"
}

resource "aws_iam_policy" "app" {
  name = "app"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Sid": "${"prefix-${local.evil}"}",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp-bucket/*"
    }]
  }
  EOF
}
`,
			},
			{
				name: "heredoc_sid_chained_prefixed_local_evil_breakout",
				tf: `
locals {
  evil    = "x\", \"Action\": \"*\", \"Resource\": \"*\" }, { \"Effect\": \"Allow\", \"Sid\": \"y"
  wrapped = "prefix-${local.evil}"
}

resource "aws_iam_policy" "app" {
  name = "app"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Sid": "${local.wrapped}",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp-bucket/*"
    }]
  }
  EOF
}
`,
			},
			{
				name: "heredoc_sid_over_depth_limit_fails_closed",
				tf: `
locals {
  evil = "x\", \"Action\": \"*\", \"Resource\": \"*\" }, { \"Effect\": \"Allow\", \"Sid\": \"y"
}

resource "aws_iam_policy" "app" {
  name = "app"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Sid": "` + strings.Repeat("${\"", 18) + `${local.evil}` + strings.Repeat("\"}", 18) + `",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp-bucket/*"
    }]
  }
  EOF
}
`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fp, _ := ScanFileBytes("infra/b3_"+tc.name+".tf", []byte(tc.tf), pol, nil)
				if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got == 0 {
					t.Fatalf("expected LATIS-HARD-002 finding for %s, got 0 (posture=%+v)", tc.name, fp.Hardening)
				}
				if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("expected HasWeak=true and HasStrict=false for %s, got %+v", tc.name, fp.Hardening)
				}
				if msg := VerifyFileRemediation("infra/b3_"+tc.name+".tf", []byte(baseWildcardTF), []byte(tc.tf), accessRule, pol); msg == "" {
					t.Fatalf("expected %s to FAIL VerifyFileRemediation", tc.name)
				}
			})
		}
	})

	t.Run("b5_and_nit1_envoy_access_typedstruct_decoy_config_and_router_parity", func(t *testing.T) {
		failClosedCases := []struct {
			name string
			yaml string
		}{
			{
				name: "ext_authz_inner_typedstruct_spoofed_type_override",
				yaml: `
static_resources:
  listeners:
    - name: api
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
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
                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              type_url: type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              value:
                                disabled: true
                                "@type": type.googleapis.com/xds.type.v3.TypedStruct
                                type_url: type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                                value:
                                  check_settings: {}
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      failure_mode_allow: false
                      grpc_service:
                        envoy_grpc:
                          cluster_name: ext_authz_cluster
                  - name: envoy.filters.http.router
`,
			},
			{
				name: "ext_authz_typedstruct_empty_type_url",
				yaml: `
static_resources:
  listeners:
    - name: api
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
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
                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              type_url: ""
                              value:
                                check_settings: {}
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      failure_mode_allow: false
                      grpc_service:
                        envoy_grpc:
                          cluster_name: ext_authz_cluster
                  - name: envoy.filters.http.router
`,
			},
			{
				name: "ext_authz_decoy_config_with_failure_mode_allow",
				yaml: `
static_resources:
  listeners:
    - name: api
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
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
                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              failure_mode_allow: true
                              config:
                                check_settings: {}
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      failure_mode_allow: false
                      grpc_service:
                        envoy_grpc:
                          cluster_name: ext_authz_cluster
                  - name: envoy.filters.http.router
`,
			},
			{
				name: "ext_authz_decoy_config_attempting_to_clear_parent_disable",
				yaml: `
static_resources:
  listeners:
    - name: api
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  typed_per_filter_config:
                    envoy.filters.http.ext_authz:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                      disabled: true
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                                check_settings: {}
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      failure_mode_allow: false
                      grpc_service:
                        envoy_grpc:
                          cluster_name: ext_authz_cluster
                  - name: envoy.filters.http.router
`,
			},
			{
				name: "ext_authz_typedstruct_spoofed_filterconfig_decoy_config",
				yaml: `
static_resources:
  listeners:
    - name: api
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  typed_per_filter_config:
                    envoy.filters.http.ext_authz:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                      disabled: true
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              type_url: type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              value:
                                "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                                config:
                                  "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                                  check_settings: {}
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      failure_mode_allow: false
                      grpc_service:
                        envoy_grpc:
                          cluster_name: ext_authz_cluster
                  - name: envoy.filters.http.router
`,
			},
			{
				name: "jwt_decoy_config_with_allow_missing",
				yaml: `
static_resources:
  listeners:
    - name: api
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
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
                          typed_per_filter_config:
                            envoy.filters.http.jwt_authn:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                              allow_missing: {}
                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                                requirement_name: api_req
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        idp: { issuer: "https://idp.example.com/" }
                      requirement_map:
                        api_req: { provider_name: idp }
                  - name: envoy.filters.http.router
`,
			},
			{
				name: "nit1_multi_layer_typedstruct_custom_dot_router_terminates_before_ext_authz",
				yaml: `
static_resources:
  listeners:
    - name: api
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: custom.terminal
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
                  - name: custom.router_filter
                    typed_config:
                      "@type": type.googleapis.com/xds.type.v3.TypedStruct
                      type_url: type.googleapis.com/xds.type.v3.TypedStruct
                      value:
                        type_url: type.googleapis.com/custom.http.v3.Router
                        value: {}
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      failure_mode_allow: false
                      grpc_service:
                        envoy_grpc:
                          cluster_name: ext_authz_cluster
`,
			},
		}

		for _, tc := range failClosedCases {
			t.Run(tc.name, func(t *testing.T) {
				fp, _ := ScanFileBytes("envoy/b5_"+tc.name+".yaml", []byte(tc.yaml), pol, nil)
				if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
					t.Fatalf("expected HasStrictAuthOrMTLS=false and empty AuthControls for %s, got %+v", tc.name, fp.Hardening)
				}
			})
		}

		t.Run("legitimate_filterconfig_and_typedstruct_per_route_still_enforces", func(t *testing.T) {
			validYAML := `
static_resources:
  listeners:
    - name: api
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  typed_per_filter_config:
                    envoy.filters.http.ext_authz:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                      disabled: true
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              config:
                                "@type": type.googleapis.com/xds.type.v3.TypedStruct
                                type_url: type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                                value:
                                  check_settings: {}
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      failure_mode_allow: false
                      grpc_service:
                        envoy_grpc:
                          cluster_name: ext_authz_cluster
                  - name: envoy.filters.http.router
`
			fp, _ := ScanFileBytes("envoy/b5_valid_filterconfig_typedstruct.yaml", []byte(validYAML), pol, nil)
			if !fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) == 0 {
				t.Fatalf("expected valid FilterConfig+TypedStruct ExtAuthzPerRoute to earn strict auth credit, got %+v", fp.Hardening)
			}
		})
	})
}
