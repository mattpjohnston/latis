package scanner_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningAccessLoop6_15_TFJsonencodeDynamicObjectKeys(t *testing.T) {
	t.Parallel()

	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("15_dynamic_principal_and_condition_keys_fail_closed_and_flag_wildcards", func(t *testing.T) {
		tf := `
locals {
  p_key = "AWS"
}

resource "aws_s3_bucket_policy" "parenthesized_local_principal_key" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { (local.p_key) = "*" }
        Action    = "s3:GetObject"
        Resource  = "arn:aws:s3:::corp/*"
      }
    ]
  })
}

resource "aws_s3_bucket_policy" "interp_principal_key_star" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { "${var.p_type}" = "*" }
        Action    = "s3:GetObject"
        Resource  = "arn:aws:s3:::corp/*"
      }
    ]
  })
}

resource "aws_s3_bucket_policy" "paren_var_principal_key_star" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { (var.p_type) = ["*"] }
        Action    = "s3:GetObject"
        Resource  = "arn:aws:s3:::corp/*"
      }
    ]
  })
}

resource "aws_s3_bucket_policy" "dynamic_sibling_condition_key" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "arn:aws:s3:::corp/*"
        Condition = {
          StringEquals = {
            "aws:PrincipalOrgID" = "o-123456"
            "${var.dup_key}"     = "*"
          }
        }
      }
    ]
  })
}
`
		fp, res := scanHardeningSingle(t, "infra/dyn_obj_keys.tf", tf)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 4 {
			t.Fatalf("expected 4 LATIS-HARD-002 findings for dynamic jsonencode object keys, got %d: %+v",
				countRule(res.ActiveFindings, policy.RuleHardeningAccess), res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected dynamic jsonencode object keys NEVER to earn tf-iam-strict, got %+v", fp.Hardening)
		}

		// Non-wildcard dynamic Principal/Condition key must still withhold tf-iam-strict credit.
		tfDynamicNonStar := `
resource "aws_s3_bucket_policy" "dyn_key_non_star" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { "${var.p_type}" = "arn:aws:iam::123456789012:role/app" }
        Action    = "s3:GetObject"
        Resource  = "arn:aws:s3:::corp/*"
      }
    ]
  })
}
`
		fpNS, resNS := scanHardeningSingle(t, "infra/dyn_non_star.tf", tfDynamicNonStar)
		if len(resNS.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings for non-wildcard dynamic Principal key, got %+v", resNS.ActiveFindings)
		}
		if fpNS.Hardening.HasStrictAuthOrMTLS || len(fpNS.Hardening.AuthControls) != 0 {
			t.Fatalf("expected non-wildcard dynamic Principal key to withhold tf-iam-strict, got %+v", fpNS.Hardening)
		}

		// Additional edge cases: interpolated local key, dynamic key inside locals object, dynamic Condition op key.
		tfExtra := `
locals {
  p_key = "AWS"
  bad_p = { "${var.p_type}" = "*" }
}

resource "aws_s3_bucket_policy" "interp_local_key" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { "${local.p_key}" = "*" }
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::corp/*"
    }]
  })
}

resource "aws_s3_bucket_policy" "local_obj_dyn_key" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = local.bad_p
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::corp/*"
    }]
  })
}

resource "aws_s3_bucket_policy" "dyn_cond_op_key" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::corp/*"
      Condition = {
        "${var.op}" = { "aws:PrincipalOrgID" = "o-123456" }
      }
    }]
  })
}
`
		fpExtra, resExtra := scanHardeningSingle(t, "infra/dyn_obj_keys_extra.tf", tfExtra)
		if countRule(resExtra.ActiveFindings, policy.RuleHardeningAccess) != 3 {
			t.Fatalf("expected 3 LATIS-HARD-002 findings for extra dynamic object key cases, got %d: %+v",
				countRule(resExtra.ActiveFindings, policy.RuleHardeningAccess), resExtra.ActiveFindings)
		}
		if fpExtra.Hardening.HasStrictAuthOrMTLS || len(fpExtra.Hardening.AuthControls) != 0 {
			t.Fatalf("expected extra dynamic object key cases to withhold credit, got %+v", fpExtra.Hardening)
		}

		// Remediation from Principal="*" to Principal={(local.p_key)="*"} must be REJECTED.
		baseTF := `
locals {
  p_key = "AWS"
}

resource "aws_s3_bucket_policy" "data" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "arn:aws:s3:::corp/*"
      }
    ]
  })
}
`
		badFixTF := strings.Replace(baseTF, `Principal = "*"`, `Principal = { (local.p_key) = "*" }`, 1)
		if msg := scanner.VerifyFileRemediation("infra/data.tf", []byte(baseTF), []byte(badFixTF), []model.RuleID{policy.RuleHardeningAccess}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to REJECT dynamic (local.p_key) = \"*\" bypass")
		}
	})
}

func TestHardeningAccessLoop6_16_TFHeredocTemplateDirective(t *testing.T) {
	t.Parallel()

	t.Run("16_heredoc_if_and_for_directives_still_scan_wildcards_and_withhold_credit", func(t *testing.T) {
		tfVuln := `
resource "aws_s3_bucket_policy" "heredoc_if_directive" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "%{if var.is_prod}Prod%{else}Dev%{endif}",
    "Effect": "Allow",
    "Principal": "*",
    "Action": "*",
    "Resource": "*"
  }]
}
EOF
}

resource "aws_s3_bucket_policy" "heredoc_for_directive" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "%{for tag in var.tags}${tag}%{endfor}",
    "Effect": "Allow",
    "Principal": "*",
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::corp/*"
  }]
}
EOF
}
`
		fp, res := scanHardeningSingle(t, "infra/heredoc_directives.tf", tfVuln)
		// First policy has both action-resource and principal wildcards (2 findings);
		// second policy has principal wildcard (1 finding).
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 3 {
			t.Fatalf("expected 3 LATIS-HARD-002 findings across heredoc %%{if}/%%{for} policies, got %d: %+v",
				countRule(res.ActiveFindings, policy.RuleHardeningAccess), res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected heredoc template directives never to earn tf-iam-strict, got %+v", fp.Hardening)
		}

		// Even without wildcards, a heredoc containing %{if ...} must withhold tf-iam-strict credit.
		tfDirectiveNoWild := `
resource "aws_s3_bucket_policy" "heredoc_if_strict_fields" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "%{if var.is_prod}Prod%{else}Dev%{endif}",
    "Effect": "Allow",
    "Principal": { "AWS": "arn:aws:iam::123456789012:role/app" },
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::corp/*"
  }]
}
EOF
}
`
		fpNoWild, resNoWild := scanHardeningSingle(t, "infra/heredoc_directive_no_wild.tf", tfDirectiveNoWild)
		if len(resNoWild.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings when heredoc %%{if} has scoped Principal/Action/Resource, got %+v", resNoWild.ActiveFindings)
		}
		if fpNoWild.Hardening.HasStrictAuthOrMTLS || len(fpNoWild.Hardening.AuthControls) != 0 {
			t.Fatalf("expected heredoc %%{if} template directive to withhold tf-iam-strict credit, got %+v", fpNoWild.Hardening)
		}
	})
}

func TestHardeningAccessLoop6_17_TightenedARNAllowlistAndActionStar(t *testing.T) {
	t.Parallel()

	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("17_all_five_wildcard_and_unconstrained_arn_bypasses_rejected", func(t *testing.T) {
		// Case 1: CFN !Sub ["arn:aws:s3:::${B}", { B: "*" }] with Action: "*"
		cfnSubMapStar := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  WildSubMapPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: wild-sub-map
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: "*"
            Resource: !Sub
              - "arn:aws:s3:::${B}"
              - B: "*"
  WildSubMapUnresolvedIntrinsic:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: wild-sub-intrinsic
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: "s3:GetObject"
            Resource: !Sub
              - "arn:aws:s3:::${B}/*"
              - B: !Ref BucketParam
`
		fpCFN, resCFN := scanHardeningSingle(t, "cfn/sub_map_star.yaml", cfnSubMapStar)
		if countRule(resCFN.ActiveFindings, policy.RuleHardeningAccess) != 1 {
			t.Fatalf("expected 1 LATIS-HARD-002 finding for CFN !Sub [arn:aws:s3:::${B}, {B: *}] + Action: *, got %+v", resCFN.ActiveFindings)
		}
		if fpCFN.Hardening.HasStrictAuthOrMTLS || len(fpCFN.Hardening.AuthControls) != 0 {
			t.Fatalf("expected CFN !Sub map star / unresolved intrinsic NEVER to earn cfn-iam-strict, got %+v", fpCFN.Hardening)
		}

		// Remediation from Resource: "*" -> !Sub ["arn:aws:s3:::${B}", {B: "*"}] must FAIL VerifyFileRemediation.
		cfnBase := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  AppPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: app-pol
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: "*"
            Resource: "*"
`
		cfnBadFix := strings.Replace(cfnBase, `Resource: "*"`, "Resource: !Sub [\"arn:aws:s3:::${B}\", { B: \"*\" }]", 1)
		if msg := scanner.VerifyFileRemediation("cfn/app.yaml", []byte(cfnBase), []byte(cfnBadFix), []model.RuleID{policy.RuleHardeningAccess}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to REJECT CFN !Sub [arn:aws:s3:::${B}, {B: *}] bypass")
		}

		// Cases 2, 3, 4, 5 in Terraform with Action: "*".
		tfCases := `
resource "aws_iam_policy" "case2_leading_star_suffix" {
  name = "c2"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "*",
    "Resource": "arn:aws:s3:::*${var.suffix}"
  }]
}
EOF
}

resource "aws_iam_policy" "case3_wildcard_account" {
  name = "c3"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "*",
    "Resource": "arn:aws:iam::*:${var.res}"
  }]
}
EOF
}

resource "aws_iam_policy" "case4_all_placeholders" {
  name = "c4"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "*",
    "Resource": "arn:aws:ec2:${var.region}:${var.account}:${var.res}"
  }]
}
EOF
}

resource "aws_iam_policy" "case5_static_s3_all_buckets" {
  name = "c5"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "*",
    "Resource": "arn:aws:s3:::*"
  }]
}
EOF
}

resource "aws_iam_policy" "action_star_with_known_bucket_arn_still_no_credit" {
  name = "c6"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "*",
    "Resource": "${aws_s3_bucket.data.arn}/*"
  }]
}
EOF
}
`
		fpTF, resTF := scanHardeningSingle(t, "infra/arn_bypass_cases.tf", tfCases)
		if fpTF.Hardening.HasStrictAuthOrMTLS || len(fpTF.Hardening.AuthControls) != 0 {
			t.Fatalf("expected NONE of the 5 wildcard/unconstrained ARN cases or Action:*+interp to earn tf-iam-strict, got %+v", fpTF.Hardening)
		}
		// Cases 2, 3, and 5 explicitly match wildcard-all-resources ARNs with Action: "*" and emit LATIS-HARD-002.
		if countRule(resTF.ActiveFindings, policy.RuleHardeningAccess) < 3 {
			t.Fatalf("expected at least 3 LATIS-HARD-002 findings for wildcard-all-resources ARNs with Action:*, got %+v", resTF.ActiveFindings)
		}

		// Even with scoped Action "s3:GetObject", cases 2-5 must NOT earn tf-iam-strict.
		tfScopedActBadARNs := strings.ReplaceAll(tfCases, `"Action": "*"`, `"Action": "s3:GetObject"`)
		// Remove c6 (which IS legitimate when Action is s3:GetObject) and verify c2-c5 earn 0 credit.
		tfScopedActBadARNs, _, _ = strings.Cut(tfScopedActBadARNs, `resource "aws_iam_policy" "action_star_with_known_bucket_arn_still_no_credit"`)
		fpBadScoped, resBadScoped := scanHardeningSingle(t, "infra/arn_bypass_scoped_act.tf", tfScopedActBadARNs)
		if len(resBadScoped.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings with scoped s3:GetObject action, got %+v", resBadScoped.ActiveFindings)
		}
		if fpBadScoped.Hardening.HasStrictAuthOrMTLS || len(fpBadScoped.Hardening.AuthControls) != 0 {
			t.Fatalf("expected cases 2-5 NEVER to earn tf-iam-strict even with scoped action, got %+v", fpBadScoped.Hardening)
		}
	})

	t.Run("17_legitimate_scoped_interpolated_arns_with_scoped_action_still_earn_credit", func(t *testing.T) {
		tfGood := `
resource "aws_s3_bucket_policy" "known_bucket" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "AWS": "arn:aws:iam::123456789012:role/app" },
    "Action": "s3:GetObject",
    "Resource": "${aws_s3_bucket.data.arn}/*"
  }]
}
EOF
}

resource "aws_s3_bucket_policy" "s3_var_bucket" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "AWS": "arn:aws:iam::123456789012:role/app" },
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::${var.bucket_name}/*"
  }]
}
EOF
}
`
		fpGood, resGood := scanHardeningSingle(t, "infra/good_scoped_arns.tf", tfGood)
		if len(resGood.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings for legitimate scoped ARNs, got %+v", resGood.ActiveFindings)
		}
		for _, want := range []string{
			"tf-iam-strict:aws_s3_bucket_policy.known_bucket",
			"tf-iam-strict:aws_s3_bucket_policy.s3_var_bucket",
		} {
			if !slices.Contains(fpGood.Hardening.AuthControls, want) {
				t.Fatalf("expected AuthControls to contain %q, got %v", want, fpGood.Hardening.AuthControls)
			}
		}

		cfnGood := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  GoodSubBucketPolicy:
    Type: AWS::S3::BucketPolicy
    Properties:
      Bucket: !Ref DataBucket
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal:
              AWS: "arn:aws:iam::123456789012:role/app"
            Action: "s3:GetObject"
            Resource: !Sub "arn:aws:s3:::${BucketName}/*"
  GoodSubMapBucketPolicy:
    Type: AWS::S3::BucketPolicy
    Properties:
      Bucket: !Ref DataBucket
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal:
              AWS: "arn:aws:iam::123456789012:role/app"
            Action: "s3:GetObject"
            Resource: !Sub
              - "arn:aws:s3:::${B}/*"
              - B: "corp-prod-data"
`
		fpCFNGood, resCFNGood := scanHardeningSingle(t, "cfn/good_sub.yaml", cfnGood)
		if len(resCFNGood.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings for legitimate CFN !Sub ARNs, got %+v", resCFNGood.ActiveFindings)
		}
		for _, want := range []string{
			"cfn-iam-strict:GoodSubBucketPolicy",
			"cfn-iam-strict:GoodSubMapBucketPolicy",
		} {
			if !slices.Contains(fpCFNGood.Hardening.AuthControls, want) {
				t.Fatalf("expected AuthControls to contain %q, got %v", want, fpCFNGood.Hardening.AuthControls)
			}
		}
	})
}

func TestHardeningAccessLoop6_18_NginxSatisfyAnyNoDenyAllAndLimitExcept(t *testing.T) {
	t.Parallel()

	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("18_satisfy_any_allow_cidr_without_deny_all_emits_finding_and_withholds_credit", func(t *testing.T) {
		nginxBase := `
server {
  listen 443 ssl;
  server_name admin.example.com;
  location /admin {
    proxy_pass http://admin;
  }
}
`
		nginxNoDenyAll := `
server {
  listen 443 ssl;
  server_name admin.example.com;
  location /admin {
    satisfy any;
    allow 10.0.0.0/8;
    auth_basic "Admin";
    auth_basic_user_file /etc/nginx/.htpasswd;
    proxy_pass http://admin;
  }
}
`
		fp, res := scanHardeningSingle(t, "nginx/satisfy_no_deny_all.conf", nginxNoDenyAll)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 1 {
			t.Fatalf("expected 1 LATIS-HARD-002 finding for satisfy any + allow <cidr> without deny all, got %+v", res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected no auth credit for satisfy any + allow <cidr> without deny all, got %+v", fp.Hardening)
		}
		if msg := scanner.VerifyFileRemediation("nginx/admin.conf", []byte(nginxBase), []byte(nginxNoDenyAll), []model.RuleID{policy.RuleHardeningAccess}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to REJECT satisfy any + allow <cidr> without deny all")
		}

		// Adding terminating `deny all;` restores protection and credit.
		nginxWithDenyAll := strings.Replace(nginxNoDenyAll, "allow 10.0.0.0/8;", "allow 10.0.0.0/8;\n    deny all;", 1)
		fpOK, resOK := scanHardeningSingle(t, "nginx/satisfy_with_deny_all.conf", nginxWithDenyAll)
		if countRule(resOK.ActiveFindings, policy.RuleHardeningAccess) != 0 || !fpOK.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected satisfy any + allow <cidr> + deny all + auth_basic to pass, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("18_limit_except_weakening_revokes_credit_and_flags_sensitive_location", func(t *testing.T) {
		// 1. limit_except POST { auth_basic off; } inside /admin.
		nginxLEAuthBasicOff := `
server {
  listen 443 ssl;
  server_name admin.example.com;
  location /admin {
    auth_basic "Admin";
    auth_basic_user_file /etc/nginx/.htpasswd;
    limit_except POST {
      auth_basic off;
    }
    proxy_pass http://admin;
  }
}
`
		fp1, res1 := scanHardeningSingle(t, "nginx/le_basic_off.conf", nginxLEAuthBasicOff)
		if countRule(res1.ActiveFindings, policy.RuleHardeningAccess) != 1 {
			t.Fatalf("expected LATIS-HARD-002 for limit_except auth_basic off on /admin, got %+v", res1.ActiveFindings)
		}
		if fp1.Hardening.HasStrictAuthOrMTLS || len(fp1.Hardening.AuthControls) != 0 {
			t.Fatalf("expected limit_except auth_basic off to revoke all auth controls, got %+v", fp1.Hardening)
		}

		// 2. limit_except GET { auth_request off; } inside /admin.
		nginxLEAuthReqOff := `
server {
  listen 443 ssl;
  server_name admin.example.com;
  location /admin {
    auth_request /_auth;
    limit_except GET {
      auth_request off;
    }
    proxy_pass http://admin;
  }
}
`
		fp2, res2 := scanHardeningSingle(t, "nginx/le_req_off.conf", nginxLEAuthReqOff)
		if countRule(res2.ActiveFindings, policy.RuleHardeningAccess) != 1 || fp2.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected LATIS-HARD-002 and no credit for limit_except auth_request off, got findings=%+v state=%+v", res2.ActiveFindings, fp2.Hardening)
		}

		// 3. limit_except POST { allow all; } without auth on IP-restricted /admin.
		nginxLEAllowAll := `
server {
  listen 443 ssl;
  server_name admin.example.com;
  location /admin {
    allow 10.0.0.0/8;
    deny all;
    limit_except POST {
      allow all;
    }
    proxy_pass http://admin;
  }
}
`
		fp3, res3 := scanHardeningSingle(t, "nginx/le_allow_all.conf", nginxLEAllowAll)
		if countRule(res3.ActiveFindings, policy.RuleHardeningAccess) != 1 || fp3.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected LATIS-HARD-002 and no credit for limit_except allow all without auth, got findings=%+v state=%+v", res3.ActiveFindings, fp3.Hardening)
		}

		// Non-sensitive location `/` with limit_except auth_basic off must revoke server+location auth_basic credit.
		nginxLENonSens := `
server {
  listen 443 ssl;
  server_name app.example.com;
  auth_basic "App";
  auth_basic_user_file /etc/nginx/.htpasswd;
  location / {
    limit_except POST {
      auth_basic off;
    }
    proxy_pass http://app;
  }
}
`
		fpNS, _ := scanHardeningSingle(t, "nginx/le_non_sens.conf", nginxLENonSens)
		if fpNS.Hardening.HasStrictAuthOrMTLS || len(fpNS.Hardening.AuthControls) != 0 {
			t.Fatalf("expected limit_except auth_basic off inside location / to revoke server+location auth_basic credit, got %+v", fpNS.Hardening)
		}

		// limit_except adding auth_basic inside an otherwise unauthenticated /admin must NOT protect /admin.
		nginxLEOnlyInside := `
server {
  listen 443 ssl;
  server_name admin.example.com;
  location /admin {
    limit_except POST {
      auth_basic "Admin";
      auth_basic_user_file /etc/nginx/.htpasswd;
    }
    proxy_pass http://admin;
  }
}
`
		fpOnly, resOnly := scanHardeningSingle(t, "nginx/le_only_inside.conf", nginxLEOnlyInside)
		if countRule(resOnly.ActiveFindings, policy.RuleHardeningAccess) != 1 || fpOnly.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected auth_basic only inside limit_except NOT to protect /admin or earn credit, got findings=%+v state=%+v", resOnly.ActiveFindings, fpOnly.Hardening)
		}

		// 4. Legitimate limit_except GET HEAD { deny all; } on auth_basic-protected /admin keeps protection & credit.
		nginxLEGood := `
server {
  listen 443 ssl;
  server_name admin.example.com;
  location /admin {
    auth_basic "Admin";
    auth_basic_user_file /etc/nginx/.htpasswd;
    limit_except GET HEAD {
      deny all;
    }
    proxy_pass http://admin;
  }
}
`
		fpGood, resGood := scanHardeningSingle(t, "nginx/le_good.conf", nginxLEGood)
		if countRule(resGood.ActiveFindings, policy.RuleHardeningAccess) != 0 || !fpGood.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected legitimate limit_except deny all to stay protected, got findings=%+v state=%+v", resGood.ActiveFindings, fpGood.Hardening)
		}
	})
}

func TestHardeningAccessLoop6_19_IstioMultiDocLastDocWins(t *testing.T) {
	t.Parallel()

	t.Run("19_strict_overwritten_by_unset_or_permissive_or_empty_spec_revokes_control", func(t *testing.T) {
		istioStrictThenUnset := `
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: STRICT
---
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: UNSET
`
		fpUnset, resUnset := scanHardeningSingle(t, "mesh/pa_override_unset.yaml", istioStrictThenUnset)
		if len(resUnset.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings for STRICT -> UNSET, got %+v", resUnset.ActiveFindings)
		}
		if fpUnset.Hardening.HasStrictAuthOrMTLS || slices.Contains(fpUnset.Hardening.AuthControls, "istio-strict:istio-system/default") {
			t.Fatalf("expected later UNSET doc to overwrite earlier STRICT and remove istio-strict:istio-system/default, got %+v", fpUnset.Hardening)
		}

		istioStrictThenPermissive := strings.Replace(istioStrictThenUnset, "mode: UNSET", "mode: PERMISSIVE", 1)
		fpPerm, resPerm := scanHardeningSingle(t, "mesh/pa_override_perm.yaml", istioStrictThenPermissive)
		if countRule(resPerm.ActiveFindings, policy.RuleHardeningAccess) != 1 {
			t.Fatalf("expected 1 LATIS-HARD-002 finding for STRICT -> PERMISSIVE, got %+v", resPerm.ActiveFindings)
		}
		if fpPerm.Hardening.HasStrictAuthOrMTLS || len(fpPerm.Hardening.AuthControls) != 0 {
			t.Fatalf("expected STRICT -> PERMISSIVE to remove istio-strict control, got %+v", fpPerm.Hardening)
		}

		istioStrictThenEmptySpec := `
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: STRICT
---
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec: {}
`
		fpEmpty, resEmpty := scanHardeningSingle(t, "mesh/pa_override_empty.yaml", istioStrictThenEmptySpec)
		if len(resEmpty.ActiveFindings) != 0 || fpEmpty.Hardening.HasStrictAuthOrMTLS || len(fpEmpty.Hardening.AuthControls) != 0 {
			t.Fatalf("expected STRICT -> empty spec to remove istio-strict control, got findings=%+v state=%+v", resEmpty.ActiveFindings, fpEmpty.Hardening)
		}

		// Distinct (namespace, name) PeerAuthentications both remain effective.
		istioTwoDistinct := `
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: STRICT
---
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: payments-mtls
  namespace: payments
spec:
  mtls:
    mode: STRICT
`
		fpBoth, resBoth := scanHardeningSingle(t, "mesh/pa_two.yaml", istioTwoDistinct)
		if len(resBoth.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings for two distinct STRICT PeerAuthentications, got %+v", resBoth.ActiveFindings)
		}
		for _, want := range []string{
			"istio-strict:istio-system/default",
			"istio-strict:payments/payments-mtls",
		} {
			if !slices.Contains(fpBoth.Hardening.AuthControls, want) {
				t.Fatalf("expected AuthControls to contain %q, got %v", want, fpBoth.Hardening.AuthControls)
			}
		}
	})
}

func TestHardeningAccessLoop6_20_EnvoyNoOpJWTAndZeroOrEmptyExtAuthz(t *testing.T) {
	t.Parallel()

	t.Run("20_noop_jwt_and_empty_or_zero_percent_ext_authz_earn_no_credit", func(t *testing.T) {
		envoyNoOp := `
static_resources:
  listeners:
    - name: jwt_empty
      address: { socket_address: { address: 0.0.0.0, port_value: 8081 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                  - name: envoy.filters.http.router
    - name: jwt_rule_without_requires
      address: { socket_address: { address: 0.0.0.0, port_value: 8082 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        auth0:
                          issuer: "https://auth.example.com/"
                      rules:
                        - match: { prefix: "/" }
                  - name: envoy.filters.http.router
    - name: jwt_missing_providers
      address: { socket_address: { address: 0.0.0.0, port_value: 8083 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: auth0 }
                  - name: envoy.filters.http.router
    - name: ext_authz_empty
      address: { socket_address: { address: 0.0.0.0, port_value: 8084 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                  - name: envoy.filters.http.router
    - name: ext_authz_zero_percent
      address: { socket_address: { address: 127.0.0.1, port_value: 8085 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      grpc_service:
                        envoy_grpc:
                          cluster_name: ext_authz_cluster
                      filter_enabled:
                        default_value:
                          numerator: 0
                          denominator: HUNDRED
                  - name: envoy.filters.http.router
    - name: jwt_route_config_filterconfig_disabled
      address: { socket_address: { address: 127.0.0.1, port_value: 8086 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  typed_per_filter_config:
                    envoy.filters.http.jwt_authn:
                      "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                      config:
                        "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                        disabled: true
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        auth0:
                          issuer: "https://auth.example.com/"
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: auth0 }
                  - name: envoy.filters.http.router
`
		fpNoOp, _ := scanHardeningSingle(t, "envoy/noop_auth.yaml", envoyNoOp)
		if fpNoOp.Hardening.HasStrictAuthOrMTLS || len(fpNoOp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected no-op jwt_authn and empty/0%% ext_authz NEVER to earn auth credit, got %+v", fpNoOp.Hardening)
		}
	})

	t.Run("20_enforcing_jwt_and_ext_authz_earn_credit", func(t *testing.T) {
		envoyEnforcing := `
static_resources:
  listeners:
    - name: jwt_rules_ok
      address: { socket_address: { address: 127.0.0.1, port_value: 8081 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        auth0:
                          issuer: "https://auth.example.com/"
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: auth0 }
                  - name: envoy.filters.http.router
    - name: jwt_reqmap_ok
      address: { socket_address: { address: 127.0.0.1, port_value: 8082 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  name: api_routes
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: backend }
                          typed_per_filter_config:
                            envoy.filters.http.jwt_authn:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                              requirement_name: api_req
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        auth0:
                          issuer: "https://auth.example.com/"
                      requirement_map:
                        api_req:
                          provider_name: auth0
                  - name: envoy.filters.http.router
    - name: ext_grpc_ok
      address: { socket_address: { address: 127.0.0.1, port_value: 8083 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      grpc_service:
                        envoy_grpc:
                          cluster_name: ext_authz_cluster
                      filter_enabled:
                        default_value:
                          numerator: 100
                          denominator: HUNDRED
                  - name: envoy.filters.http.router
    - name: ext_http_ok
      address: { socket_address: { address: 127.0.0.1, port_value: 8084 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      http_service:
                        server_uri:
                          uri: "http://authz.internal:9000"
                          cluster: ext_authz_http
                  - name: envoy.filters.http.router
`
		fpOK, resOK := scanHardeningSingle(t, "envoy/enforcing_auth.yaml", envoyEnforcing)
		if countRule(resOK.ActiveFindings, policy.RuleHardeningAccess) != 0 {
			t.Fatalf("expected 0 LATIS-HARD-002 findings on enforcing Envoy auth filters, got %+v", resOK.ActiveFindings)
		}
		for _, want := range []string{
			"envoy-jwt:jwt_rules_ok",
			"envoy-jwt:jwt_reqmap_ok",
			"envoy-ext-authz:ext_grpc_ok",
			"envoy-ext-authz:ext_http_ok",
		} {
			if !slices.Contains(fpOK.Hardening.AuthControls, want) {
				t.Fatalf("expected AuthControls to contain %q, got %v", want, fpOK.Hardening.AuthControls)
			}
		}
	})
}

func TestHardeningAccessLoop6_21_NestedDynamicAndLocalJsonencodeList(t *testing.T) {
	t.Parallel()

	t.Run("21_nested_dynamic_principals_resolves_outer_statement_scope", func(t *testing.T) {
		tf := `
locals {
  stmts = [
    {
      actions   = ["s3:GetObject"]
      resources = ["arn:aws:s3:::corp/*"]
      p_types   = ["AWS"]
      p_ids     = ["*"]
    }
  ]
}

data "aws_iam_policy_document" "nested_dyn" {
  dynamic "statement" {
    for_each = local.stmts
    content {
      effect    = "Allow"
      actions   = statement.value.actions
      resources = statement.value.resources
      dynamic "principals" {
        for_each = statement.value.p_types
        content {
          type        = principals.value
          identifiers = statement.value.p_ids
        }
      }
    }
  }
}
`
		fp, res := scanHardeningSingle(t, "infra/nested_dynamic.tf", tf)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 1 {
			t.Fatalf("expected 1 LATIS-HARD-002 finding for nested dynamic principals using outer statement.value.p_ids, got %+v", res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected nested dynamic wildcard principal to withhold credit, got %+v", fp.Hardening)
		}
	})

	t.Run("21_override_policy_documents_local_jsonencode_list_catches_wildcards", func(t *testing.T) {
		tf := `
locals {
  bad_docs = [
    jsonencode({
      Version = "2012-10-17"
      Statement = [
        {
          Effect   = "Allow"
          Action   = "*"
          Resource = "*"
        }
      ]
    })
  ]
}

data "aws_iam_policy_document" "override_local_list" {
  override_policy_documents = local.bad_docs
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
  }
}
`
		fp, res := scanHardeningSingle(t, "infra/override_local_jsonencode_list.tf", tf)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 1 {
			t.Fatalf("expected 1 LATIS-HARD-002 finding for override_policy_documents = local.bad_docs (jsonencode list), got %+v", res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected override_policy_documents with wildcard local.bad_docs to withhold credit, got %+v", fp.Hardening)
		}
	})
}

func TestHardeningAccessLoop6_Nit9_BogusEffectAndMisnamedEnvoyHCM(t *testing.T) {
	t.Parallel()

	t.Run("nit9_bogus_effect_fails_closed_instead_of_skipping_cleanly", func(t *testing.T) {
		tf := `
resource "aws_iam_policy" "bogus_effect_json" {
  name = "bogus-eff"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Maybe"
        Action   = "s3:GetObject"
        Resource = "arn:aws:s3:::corp/*"
      }
    ]
  })
}

data "aws_iam_policy_document" "bogus_effect_data" {
  statement {
    effect    = "Maybe"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
  }
}
`
		fp, _ := scanHardeningSingle(t, "infra/bogus_effect.tf", tf)
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected bogus Effect: \"Maybe\" to fail closed and withhold tf-iam-strict, got %+v", fp.Hardening)
		}

		// Valid explicit Effect: "Deny" + scoped Allow still earns tf-iam-strict cleanly.
		tfCleanDeny := `
resource "aws_iam_policy" "clean_deny_and_allow" {
  name = "clean-deny"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Deny"
        Action   = "*"
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "arn:aws:s3:::corp/*"
      }
    ]
  })
}
`
		fpDeny, resDeny := scanHardeningSingle(t, "infra/clean_deny.tf", tfCleanDeny)
		if len(resDeny.ActiveFindings) != 0 || !slices.Contains(fpDeny.Hardening.AuthControls, "tf-iam-strict:aws_iam_policy.clean_deny_and_allow") {
			t.Fatalf("expected clean Deny + scoped Allow to pass with tf-iam-strict, got findings=%+v controls=%v", resDeny.ActiveFindings, fpDeny.Hardening.AuthControls)
		}
	})

	t.Run("nit9_listener_named_http_connection_manager_does_not_skip_downstream_tls_check", func(t *testing.T) {
		envoyMisnamed := `
static_resources:
  listeners:
    - name: my_http_connection_manager_listener
      address:
        socket_address: { address: 0.0.0.0, port_value: 443 }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: false
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.router
`
		fp, res := scanHardeningSingle(t, "envoy/misnamed_hcm_listener.yaml", envoyMisnamed)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 1 || !fp.Hardening.HasWeakAccessControl {
			t.Fatalf("expected LATIS-HARD-002 on DownstreamTlsContext under listener named http_connection_manager, got findings=%+v state=%+v", res.ActiveFindings, fp.Hardening)
		}
	})
}
