package scanner_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningAccessLoop5_12_TFInterpBypassAndTernary(t *testing.T) {
	t.Parallel()

	t.Run("12a_condition_interp_placeholder_never_suppresses_wildcard_principal", func(t *testing.T) {
		tf := `
resource "aws_s3_bucket_policy" "heredoc_var_cidr" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "${aws_s3_bucket.data.arn}/*",
      "Condition": {
        "IpAddress": {
          "aws:SourceIp": "${var.open_cidr}"
        }
      }
    }
  ]
}
EOF
}

resource "aws_s3_bucket_policy" "jsonencode_var_cidr" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.data.arn}/*"
        Condition = {
          IpAddress = {
            "aws:SourceIp" = var.open_cidr
          }
        }
      }
    ]
  })
}

resource "aws_s3_bucket_policy" "heredoc_var_org" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "${aws_s3_bucket.data.arn}/*",
      "Condition": {
        "StringEquals": {
          "aws:PrincipalOrgID": "${var.org_id}"
        }
      }
    }
  ]
}
EOF
}

resource "aws_s3_bucket_policy" "heredoc_scoped_arn_in_condition" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "${aws_s3_bucket.data.arn}/*",
      "Condition": {
        "ArnEquals": {
          "aws:SourceArn": "${aws_s3_bucket.data.arn}"
        }
      }
    }
  ]
}
EOF
}
`
		fp, res := scanHardeningSingle(t, "infra/cond_interp_bypass.tf", tf)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 4 {
			t.Fatalf("expected 4 LATIS-HARD-002 findings for interpolated Condition values, got %d: %+v",
				countRule(res.ActiveFindings, policy.RuleHardeningAccess), res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected no strict auth credit for interpolated Conditions, got %+v", fp.Hardening)
		}

		// Literal placeholder sentinel in static CFN YAML and mixed CIDR+intrinsic lists must also be rejected.
		cfn := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  LiteralSentinelIP:
    Type: AWS::S3::BucketPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: "*"
            Action: "s3:GetObject"
            Resource: "arn:aws:s3:::corp/*"
            Condition:
              IpAddress:
                aws:SourceIp: "__latis_tf_interp__"
  LiteralScopedSentinelOrg:
    Type: AWS::S3::BucketPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: "*"
            Action: "s3:GetObject"
            Resource: "arn:aws:s3:::corp/*"
            Condition:
              StringEquals:
                aws:PrincipalOrgID: "__latis_tf_scoped_arn__"
  MixedCidrWithIntrinsic:
    Type: AWS::S3::BucketPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: "*"
            Action: "s3:GetObject"
            Resource: "arn:aws:s3:::corp/*"
            Condition:
              IpAddress:
                aws:SourceIp:
                  - "10.0.0.0/8"
                  - !Ref ExtraCidr
`
		fpCFN, resCFN := scanHardeningSingle(t, "cfn/sentinel_cond.yaml", cfn)
		if countRule(resCFN.ActiveFindings, policy.RuleHardeningAccess) != 3 {
			t.Fatalf("expected 3 LATIS-HARD-002 findings for CFN sentinel/mixed-intrinsic Conditions, got %d: %+v",
				countRule(resCFN.ActiveFindings, policy.RuleHardeningAccess), resCFN.ActiveFindings)
		}
		if fpCFN.Hardening.HasStrictAuthOrMTLS || len(fpCFN.Hardening.AuthControls) != 0 {
			t.Fatalf("expected no strict auth credit for CFN sentinel/mixed-intrinsic Conditions, got %+v", fpCFN.Hardening)
		}
	})

	t.Run("12b_interpolated_effect_evaluated_as_allow_and_withholds_credit", func(t *testing.T) {
		tf := `
resource "aws_s3_bucket_policy" "heredoc_interp_effect" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "${var.effect}",
      "Principal": "*",
      "Action": "*",
      "Resource": "*"
    }
  ]
}
EOF
}

resource "aws_iam_policy" "jsonencode_interp_effect" {
  name = "interp-eff"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = var.effect
        Principal = "*"
        Action    = "*"
        Resource  = "*"
      }
    ]
  })
}

resource "aws_iam_policy" "interp_effect_scoped_no_credit" {
  name = "interp-eff-scoped"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = var.effect
        Action   = "s3:GetObject"
        Resource = "arn:aws:s3:::corp/*"
      }
    ]
  })
}
`
		fp, res := scanHardeningSingle(t, "infra/interp_effect.tf", tf)
		// Each wildcard policy emits 2 findings (action-resource + principal) = 4 total; scoped emits 0 findings.
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 4 {
			t.Fatalf("expected 4 LATIS-HARD-002 findings for interpolated Effect wildcard policies, got %d: %+v",
				countRule(res.ActiveFindings, policy.RuleHardeningAccess), res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected interpolated Effect never to earn strict credit, got %+v", fp.Hardening)
		}
	})

	t.Run("12c_ternary_in_heredoc_jsonencode_and_locals_does_not_skip_wildcards", func(t *testing.T) {
		tf := `
locals {
  local_ternary_pol = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "${var.is_prod ? "Prod" : "Dev"}",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "${aws_s3_bucket.data.arn}/*"
    }
  ]
}
EOF
}

resource "aws_s3_bucket_policy" "heredoc_ternary_sid" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "${var.is_prod ? "Prod" : "Dev"}",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "${aws_s3_bucket.data.arn}/*"
    }
  ]
}
EOF
}

resource "aws_iam_policy" "jsonencode_ternary_sid" {
  name = "je-ternary"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = var.is_prod ? "Prod" : "Dev"
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

resource "aws_s3_bucket_policy" "jsonencode_ternary_effect" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = var.is_prod ? "Allow" : "Deny"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "arn:aws:s3:::corp/*"
      }
    ]
  })
}

resource "aws_s3_bucket_policy" "from_local_ternary" {
  bucket = aws_s3_bucket.data.id
  policy = local.local_ternary_pol
}
`
		fp, res := scanHardeningSingle(t, "infra/ternary_iam.tf", tf)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 4 {
			t.Fatalf("expected 4 LATIS-HARD-002 findings across ternary heredoc/jsonencode/locals policies, got %d: %+v",
				countRule(res.ActiveFindings, policy.RuleHardeningAccess), res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected no strict auth credit on ternary wildcard policies, got %+v", fp.Hardening)
		}
	})
}

func TestHardeningAccessLoop5_13_TFDocDynamicOverridesAndDupConditions(t *testing.T) {
	t.Parallel()

	t.Run("13a_dynamic_principals_not_principals_and_statement_blocks", func(t *testing.T) {
		tf := `
data "aws_iam_policy_document" "dyn_star_principal" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    dynamic "principals" {
      for_each = ["*"]
      content {
        type        = "AWS"
        identifiers = [principals.value]
      }
    }
  }
}

data "aws_iam_policy_document" "dyn_not_principals" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    dynamic "not_principals" {
      for_each = ["arn:aws:iam::123456789012:role/blocked"]
      content {
        type        = "AWS"
        identifiers = [not_principals.value]
      }
    }
  }
}

data "aws_iam_policy_document" "dyn_unresolved_not_principals" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    dynamic "not_principals" {
      for_each = var.blocked_roles
      content {
        type        = "AWS"
        identifiers = [not_principals.value]
      }
    }
  }
}

data "aws_iam_policy_document" "dyn_statement_only" {
  dynamic "statement" {
    for_each = ["*"]
    content {
      actions   = [statement.value]
      resources = ["*"]
    }
  }
}

data "aws_iam_policy_document" "dyn_unresolved_hides_credit" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
  }
  dynamic "statement" {
    for_each = var.extra_statements
    content {
      actions   = statement.value.actions
      resources = statement.value.resources
    }
  }
}

data "aws_iam_policy_document" "dyn_unresolved_principals_hides_credit" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    dynamic "principals" {
      for_each = var.principals
      content {
        type        = "AWS"
        identifiers = [principals.value]
      }
    }
  }
}
`
		fp, res := scanHardeningSingle(t, "infra/dyn_iam_doc.tf", tf)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 4 {
			t.Fatalf("expected 4 LATIS-HARD-002 findings for dynamic principals/not_principals/statement, got %d: %+v",
				countRule(res.ActiveFindings, policy.RuleHardeningAccess), res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected unresolved/wildcard dynamic blocks never to earn tf-iam-strict, got %+v", fp.Hardening)
		}
	})

	t.Run("13a_override_and_source_policy_documents", func(t *testing.T) {
		tfVuln := `
data "aws_iam_policy_document" "override_inline_jsonencode" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
  }
  override_policy_documents = [
    jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }]
    })
  ]
}

data "aws_iam_policy_document" "override_only_heredoc" {
  override_policy_documents = [<<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": "*",
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::corp/*"
  }]
}
EOF
  ]
}

data "aws_iam_policy_document" "bad_ref_target" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "composed_bad_ref" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
  }
  override_policy_documents = [data.aws_iam_policy_document.bad_ref_target.json]
}

data "aws_iam_policy_document" "unresolved_source_doc" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
  }
  source_policy_documents = [var.extra_policy_json]
}
`
		fpV, resV := scanHardeningSingle(t, "infra/override_vuln.tf", tfVuln)
		if countRule(resV.ActiveFindings, policy.RuleHardeningAccess) != 3 {
			t.Fatalf("expected 3 LATIS-HARD-002 findings (inline jsonencode override, heredoc override, bad_ref_target), got %d: %+v",
				countRule(resV.ActiveFindings, policy.RuleHardeningAccess), resV.ActiveFindings)
		}
		if fpV.Hardening.HasStrictAuthOrMTLS || len(fpV.Hardening.AuthControls) != 0 {
			t.Fatalf("expected no tf-iam-strict credit for tainted/unresolved override/source docs, got %+v", fpV.Hardening)
		}

		// Verified strict composition of two in-file strict policy documents SHOULD earn strict credit.
		tfStrict := `
data "aws_iam_policy_document" "base_strict" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
  }
}

data "aws_iam_policy_document" "composed_strict" {
  source_policy_documents = [data.aws_iam_policy_document.base_strict.json]
  statement {
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.app.arn]
  }
}
`
		fpS, resS := scanHardeningSingle(t, "infra/override_strict.tf", tfStrict)
		if len(resS.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings on strict composed docs, got %+v", resS.ActiveFindings)
		}
		if !slices.Contains(fpS.Hardening.AuthControls, "tf-iam-strict:data.aws_iam_policy_document.composed_strict") {
			t.Fatalf("expected composed_strict to earn tf-iam-strict, got %v", fpS.Hardening.AuthControls)
		}
	})

	t.Run("13b_duplicate_condition_blocks_and_case_insensitive_json_yaml_condition_keys", func(t *testing.T) {
		tfDupBlocks := `
data "aws_iam_policy_document" "dup_source_ip_blocks" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "IpAddress"
      variable = "aws:SourceIp"
      values   = ["10.0.0.0/8"]
    }
    condition {
      test     = "ipaddress"
      variable = "aws:sourceip"
      values   = ["0.0.0.0/0"]
    }
  }
}

data "aws_iam_policy_document" "static_plus_unresolved_dyn_cond" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "IpAddress"
      variable = "aws:SourceIp"
      values   = ["10.0.0.0/8"]
    }
    dynamic "condition" {
      for_each = var.extra_cidrs
      content {
        test     = "IpAddress"
        variable = "aws:SourceIp"
        values   = [condition.value]
      }
    }
  }
}

resource "aws_s3_bucket_policy" "dup_ci_cond_keys_heredoc" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp/*",
      "Condition": {
        "StringLike": {
          "aws:PrincipalOrgID": "o-123456",
          "aws:principalorgid": "*"
        }
      }
    }
  ]
}
EOF
}

resource "aws_s3_bucket_policy" "dup_exact_cond_keys_heredoc" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp/*",
      "Condition": {
        "StringLike": {
          "aws:PrincipalOrgID": "*",
          "aws:PrincipalOrgID": "o-123456"
        }
      }
    }
  ]
}
EOF
}

resource "aws_s3_bucket_policy" "dup_ci_operator_keys_jsonencode" {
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
          StringLike = { "aws:PrincipalOrgID" = "o-123456" }
          stringlike = { "aws:PrincipalOrgID" = "*" }
        }
      }
    ]
  })
}
`
		fpTF, resTF := scanHardeningSingle(t, "infra/dup_conds.tf", tfDupBlocks)
		if countRule(resTF.ActiveFindings, policy.RuleHardeningAccess) != 5 {
			t.Fatalf("expected 5 LATIS-HARD-002 findings for duplicate Condition blocks/keys, got %d: %+v",
				countRule(resTF.ActiveFindings, policy.RuleHardeningAccess), resTF.ActiveFindings)
		}
		if fpTF.Hardening.HasStrictAuthOrMTLS || len(fpTF.Hardening.AuthControls) != 0 {
			t.Fatalf("expected no strict credit for duplicate Condition blocks/keys, got %+v", fpTF.Hardening)
		}

		cfnDup := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  DupCondBucket:
    Type: AWS::S3::BucketPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: "*"
            Action: "s3:GetObject"
            Resource: "arn:aws:s3:::corp/*"
            Condition:
              StringLike:
                aws:PrincipalOrgID: "o-123456"
                aws:principalorgid: "*"
`
		fpCFN, resCFN := scanHardeningSingle(t, "cfn/dup_cond.yaml", cfnDup)
		if countRule(resCFN.ActiveFindings, policy.RuleHardeningAccess) != 1 {
			t.Fatalf("expected 1 LATIS-HARD-002 finding for CFN duplicate Condition keys, got %+v", resCFN.ActiveFindings)
		}
		if fpCFN.Hardening.HasStrictAuthOrMTLS || len(fpCFN.Hardening.AuthControls) != 0 {
			t.Fatalf("expected no strict credit for CFN duplicate Condition keys, got %+v", fpCFN.Hardening)
		}
	})
}

func TestHardeningAccessLoop5_14_PerFieldTaintScopedResourceARN(t *testing.T) {
	t.Parallel()

	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("14_tf_heredoc_and_jsonencode_scoped_resource_arn_passes_remediation", func(t *testing.T) {
		baseHeredoc := `
resource "aws_s3_bucket_policy" "data" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "${aws_s3_bucket.data.arn}/*"
    }
  ]
}
EOF
}
`
		fixedHeredoc := strings.Replace(baseHeredoc, `"Principal": "*"`, `"Principal": { "AWS": "arn:aws:iam::123456789012:role/app" }`, 1)

		fpFix, resFix := scanHardeningSingle(t, "infra/s3_policy.tf", fixedHeredoc)
		if len(resFix.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings after fixing Principal, got %+v", resFix.ActiveFindings)
		}
		if !fpFix.Hardening.HasStrictAuthOrMTLS || !slices.Contains(fpFix.Hardening.AuthControls, "tf-iam-strict:aws_s3_bucket_policy.data") {
			t.Fatalf("expected tf-iam-strict:aws_s3_bucket_policy.data credit, got %+v", fpFix.Hardening)
		}
		if msg := scanner.VerifyFileRemediation("infra/s3_policy.tf", []byte(baseHeredoc), []byte(fixedHeredoc), []model.RuleID{policy.RuleHardeningAccess}, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to PASS for interpolated S3 Resource ARN fix, got %q", msg)
		}

		// Also verify concrete arn:aws:s3:::${var.bucket_name}/* and jsonencode with resource traversal.
		tfScopedVariants := `
resource "aws_s3_bucket_policy" "arn_prefix_var" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::123456789012:role/app" },
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::${var.bucket_name}/*"
    }
  ]
}
EOF
}

resource "aws_s3_bucket_policy" "jsonencode_scoped_arn" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::123456789012:role/app" }
        Action    = "s3:GetObject"
        Resource  = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]
      }
    ]
  })
}
`
		fpVar, resVar := scanHardeningSingle(t, "infra/scoped_variants.tf", tfScopedVariants)
		if len(resVar.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings on scoped ARN variants, got %+v", resVar.ActiveFindings)
		}
		for _, want := range []string{
			"tf-iam-strict:aws_s3_bucket_policy.arn_prefix_var",
			"tf-iam-strict:aws_s3_bucket_policy.jsonencode_scoped_arn",
		} {
			if !slices.Contains(fpVar.Hardening.AuthControls, want) {
				t.Fatalf("expected AuthControls to contain %q, got %v", want, fpVar.Hardening.AuthControls)
			}
		}
	})

	t.Run("14_tf_data_iam_policy_document_known_resource_arns_vs_bare_var", func(t *testing.T) {
		tfGood := `
data "aws_iam_policy_document" "scoped_resources" {
  statement {
    effect  = "Allow"
    actions = ["s3:GetObject", "kms:Decrypt", "sqs:SendMessage", "sns:Publish", "dynamodb:GetItem"]
    resources = [
      aws_s3_bucket.data.arn,
      "${aws_s3_bucket.data.arn}/*",
      aws_kms_key.app.arn,
      aws_sqs_queue.jobs.arn,
      aws_sns_topic.alerts.arn,
      aws_dynamodb_table.orders.arn,
    ]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::123456789012:role/app"]
    }
  }
}
`
		fpGood, resGood := scanHardeningSingle(t, "infra/data_doc_scoped.tf", tfGood)
		if len(resGood.ActiveFindings) != 0 || !slices.Contains(fpGood.Hardening.AuthControls, "tf-iam-strict:data.aws_iam_policy_document.scoped_resources") {
			t.Fatalf("expected scoped TF resource ARNs in data doc to earn tf-iam-strict, got findings=%+v controls=%v",
				resGood.ActiveFindings, fpGood.Hardening.AuthControls)
		}

		// Bare var.* resources, wildcard ARN prefixes, or interpolated Principal/Action must NOT earn credit.
		tfUntrusted := `
data "aws_iam_policy_document" "bare_var_res" {
  statement {
    actions   = ["s3:GetObject"]
    resources = [var.bucket_arn]
  }
}

data "aws_iam_policy_document" "bare_var_interp_res" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["${var.bucket_arn}/*"]
  }
}

data "aws_iam_policy_document" "interp_principal" {
  statement {
    actions   = ["s3:GetObject"]
    resources = [aws_s3_bucket.data.arn]
    principals {
      type        = "AWS"
      identifiers = [var.role_arn]
    }
  }
}

resource "aws_s3_bucket_policy" "bare_var_heredoc" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::123456789012:role/app" },
      "Action": "s3:GetObject",
      "Resource": "${var.bucket_arn}/*"
    }
  ]
}
EOF
}

resource "aws_s3_bucket_policy" "wildcard_arn_heredoc" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::123456789012:role/app" },
      "Action": "s3:GetObject",
      "Resource": "arn:aws:${var.svc}:*:*"
    }
  ]
}
EOF
}

resource "aws_s3_bucket_policy" "interp_principal_heredoc" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "${aws_iam_role.app.arn}" },
      "Action": "s3:GetObject",
      "Resource": "${aws_s3_bucket.data.arn}/*"
    }
  ]
}
EOF
}
`
		fpUntrusted, resUntrusted := scanHardeningSingle(t, "infra/untrusted_interp.tf", tfUntrusted)
		if len(resUntrusted.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings on non-wildcard unresolved IAM policies, got %+v", resUntrusted.ActiveFindings)
		}
		if fpUntrusted.Hardening.HasStrictAuthOrMTLS || len(fpUntrusted.Hardening.AuthControls) != 0 {
			t.Fatalf("expected bare var / wildcard ARN / interpolated Principal NEVER to earn strict credit, got %+v", fpUntrusted.Hardening)
		}
	})

	t.Run("14_cfn_sub_scoped_resource_arn_passes_remediation_while_unscoped_rejected", func(t *testing.T) {
		baseCFN := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  DataBucketPolicy:
    Type: AWS::S3::BucketPolicy
    Properties:
      Bucket: !Ref DataBucket
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: "*"
            Action: "s3:GetObject"
            Resource: !Sub "arn:aws:s3:::${BucketName}/*"
`
		fixedCFN := strings.Replace(baseCFN, `Principal: "*"`, "Principal:\n              AWS: \"arn:aws:iam::123456789012:role/app\"", 1)

		fpFix, resFix := scanHardeningSingle(t, "cfn/s3_policy.yaml", fixedCFN)
		if len(resFix.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings after fixing CFN Principal, got %+v", resFix.ActiveFindings)
		}
		if !fpFix.Hardening.HasStrictAuthOrMTLS || !slices.Contains(fpFix.Hardening.AuthControls, "cfn-iam-strict:DataBucketPolicy") {
			t.Fatalf("expected cfn-iam-strict:DataBucketPolicy credit, got %+v", fpFix.Hardening)
		}
		if msg := scanner.VerifyFileRemediation("cfn/s3_policy.yaml", []byte(baseCFN), []byte(fixedCFN), []model.RuleID{policy.RuleHardeningAccess}, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to PASS for CFN !Sub S3 Resource ARN fix, got %q", msg)
		}

		// Bare !Ref, bare !Sub "${BucketArn}", wildcard !Sub "arn:aws:*:*:*", and !Sub in Principal/Action must NOT earn credit.
		cfnUntrusted := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  RefResourcePol:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: ref-res
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: "s3:GetObject"
            Resource: !Ref BucketArnParam
  BareSubResourcePol:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: bare-sub
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: "s3:GetObject"
            Resource: !Sub "${BucketArnParam}/*"
  WildcardSubResourcePol:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: wild-sub
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: "s3:GetObject"
            Resource: !Sub "arn:aws:s3:::*"
  SubActionPol:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: sub-act
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: !Sub "s3:${AllowedOp}"
            Resource: !Sub "arn:aws:s3:::${BucketName}/*"
  SubPrincipalBucket:
    Type: AWS::S3::BucketPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal:
              AWS: !Sub "arn:aws:iam::${AWS::AccountId}:role/app"
            Action: "s3:GetObject"
            Resource: !Sub "arn:aws:s3:::${BucketName}/*"
`
		fpU, resU := scanHardeningSingle(t, "cfn/untrusted_sub.yaml", cfnUntrusted)
		if len(resU.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings on non-wildcard CFN intrinsic policies, got %+v", resU.ActiveFindings)
		}
		if fpU.Hardening.HasStrictAuthOrMTLS || len(fpU.Hardening.AuthControls) != 0 {
			t.Fatalf("expected unscoped/non-Resource CFN intrinsics NEVER to earn strict credit, got %+v", fpU.Hardening)
		}
	})
}

func TestHardeningAccessLoop5_16_InPlaceWeakeningNginxIstioEnvoy(t *testing.T) {
	t.Parallel()

	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("16_nginx_child_auth_off_http_ssl_override_plaintext_ssl_and_satisfy_any", func(t *testing.T) {
		// 1. Child location setting auth_request off; must drop both server and location auth_request keys.
		nginxARBase := `
http {
  server {
    listen 443 ssl;
    server_name app.example.com;
    auth_request /_auth;
    location / {
      proxy_pass http://app;
    }
  }
}
`
		nginxARWeak := strings.Replace(nginxARBase, "proxy_pass http://app;", "auth_request off;\n      proxy_pass http://app;", 1)
		fpBase, _ := scanHardeningSingle(t, "nginx/ar.conf", nginxARBase)
		fpWeak, _ := scanHardeningSingle(t, "nginx/ar.conf", nginxARWeak)
		if !slices.Contains(fpBase.Hardening.AuthControls, "nginx-auth-request:app.example.com@443") ||
			!slices.Contains(fpBase.Hardening.AuthControls, "nginx-auth-request:app.example.com@443:/") {
			t.Fatalf("expected server + location auth-request controls on base, got %v", fpBase.Hardening.AuthControls)
		}
		if slices.Contains(fpWeak.Hardening.AuthControls, "nginx-auth-request:app.example.com@443") ||
			slices.Contains(fpWeak.Hardening.AuthControls, "nginx-auth-request:app.example.com@443:/") {
			t.Fatalf("expected auth_request off in child location to drop auth-request controls, got %v", fpWeak.Hardening.AuthControls)
		}

		// 2. Server overriding outer http { ssl_verify_client on; } with ssl_verify_client optional;
		nginxHTTPSSLBase := `
http {
  ssl_verify_client on;
  server {
    listen 443 ssl;
    server_name mtls.example.com;
    location / {
      proxy_pass http://app;
    }
  }
}
`
		nginxHTTPSSLWeak := strings.Replace(nginxHTTPSSLBase, "server_name mtls.example.com;", "server_name mtls.example.com;\n    ssl_verify_client optional;", 1)
		fpSSLBase, _ := scanHardeningSingle(t, "nginx/http_ssl.conf", nginxHTTPSSLBase)
		fpSSLWeak, _ := scanHardeningSingle(t, "nginx/http_ssl.conf", nginxHTTPSSLWeak)
		if !slices.Contains(fpSSLBase.Hardening.AuthControls, "nginx-verify-client:mtls.example.com@443") {
			t.Fatalf("expected inherited http ssl_verify_client on to credit server scope, got %v", fpSSLBase.Hardening.AuthControls)
		}
		if len(fpSSLWeak.Hardening.AuthControls) != 0 || fpSSLWeak.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected server ssl_verify_client optional override to drop verify-client credit, got %+v", fpSSLWeak.Hardening)
		}

		// 3. Plaintext listen 80 server MUST NOT earn nginx-verify-client or protect /admin.
		nginxPlain80 := `
http {
  server {
    listen 80;
    server_name plain.example.com;
    ssl_verify_client on;
    location /admin {
      proxy_pass http://admin;
    }
  }
}
`
		fpPlain, resPlain := scanHardeningSingle(t, "nginx/plain80.conf", nginxPlain80)
		if slices.Contains(fpPlain.Hardening.AuthControls, "nginx-verify-client:plain.example.com@80") {
			t.Fatalf("expected plaintext listen 80 server NEVER to earn nginx-verify-client, got %v", fpPlain.Hardening.AuthControls)
		}
		if countRule(resPlain.ActiveFindings, policy.RuleHardeningAccess) != 1 {
			t.Fatalf("expected /admin on plaintext listen 80 with ssl_verify_client on to still emit LATIS-HARD-002, got %+v", resPlain.ActiveFindings)
		}

		// Legacy `ssl on;` directive DOES satisfy SSL requirement.
		nginxLegacySSL := `
server {
  listen 443;
  ssl on;
  server_name legacy.example.com;
  ssl_verify_client on;
}
`
		fpLegacy, _ := scanHardeningSingle(t, "nginx/legacy_ssl.conf", nginxLegacySSL)
		if !slices.Contains(fpLegacy.Hardening.AuthControls, "nginx-verify-client:legacy.example.com@443") {
			t.Fatalf("expected server with `ssl on;` + `ssl_verify_client on;` to earn nginx-verify-client, got %v", fpLegacy.Hardening.AuthControls)
		}

		// 4. satisfy any + allow all / 0.0.0.0/0 / ::/0 defeats auth_basic and auth_request.
		nginxAdminBase := `
server {
  listen 443 ssl;
  server_name admin.example.com;
  location /admin {
    proxy_pass http://admin;
  }
}
`
		nginxSatisfyBypass := `
server {
  listen 443 ssl;
  server_name admin.example.com;
  location /admin {
    satisfy any;
    allow all;
    auth_basic "Admin";
    auth_basic_user_file /etc/nginx/.htpasswd;
    proxy_pass http://admin;
  }
}
`
		fpSat, resSat := scanHardeningSingle(t, "nginx/satisfy_bypass.conf", nginxSatisfyBypass)
		if countRule(resSat.ActiveFindings, policy.RuleHardeningAccess) != 1 || fpSat.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected satisfy any + allow all to defeat auth_basic on /admin, got findings=%+v state=%+v", resSat.ActiveFindings, fpSat.Hardening)
		}
		if msg := scanner.VerifyFileRemediation("nginx/admin.conf", []byte(nginxAdminBase), []byte(nginxSatisfyBypass), []model.RuleID{policy.RuleHardeningAccess}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to REJECT satisfy any + allow all bypass")
		}

		// Inherited satisfy any + allow 0.0.0.0/0 / ::/0 defeats auth_request too.
		nginxSatisfyInherited := `
http {
  satisfy any;
  allow ::/0;
  server {
    listen 443 ssl;
    server_name api.example.com;
    auth_request /_auth;
    location /admin {
      proxy_pass http://admin;
    }
  }
}
`
		fpSatInh, resSatInh := scanHardeningSingle(t, "nginx/satisfy_inherited.conf", nginxSatisfyInherited)
		if countRule(resSatInh.ActiveFindings, policy.RuleHardeningAccess) != 1 || fpSatInh.Hardening.HasStrictAuthOrMTLS || len(fpSatInh.Hardening.AuthControls) != 0 {
			t.Fatalf("expected inherited satisfy any + allow ::/0 to defeat auth_request, got findings=%+v state=%+v", resSatInh.ActiveFindings, fpSatInh.Hardening)
		}

		// satisfy any + private allow 10.0.0.0/8 + deny all + auth_basic IS still protected.
		nginxSatisfyRestricted := `
server {
  listen 443 ssl;
  server_name admin.example.com;
  location /admin {
    satisfy any;
    allow 10.0.0.0/8;
    deny all;
    auth_basic "Admin";
    auth_basic_user_file /etc/nginx/.htpasswd;
    proxy_pass http://admin;
  }
}
`
		fpSatOK, resSatOK := scanHardeningSingle(t, "nginx/satisfy_restricted.conf", nginxSatisfyRestricted)
		if countRule(resSatOK.ActiveFindings, policy.RuleHardeningAccess) != 0 || !fpSatOK.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected satisfy any + private allow/deny all + auth_basic to remain protected, got findings=%+v state=%+v", resSatOK.ActiveFindings, fpSatOK.Hardening)
		}
	})

	t.Run("16_istio_selector_matchLabels_encoded_in_control_key", func(t *testing.T) {
		istioMeshWide := `
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: STRICT
`
		istioNarrowed := `
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  selector:
    matchLabels:
      app: decoy
  mtls:
    mode: STRICT
`
		istioMultiLabels := `
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: api
  namespace: payments
spec:
  selector:
    matchLabels:
      tier: backend
      app: api
  mtls:
    mode: STRICT
`
		fpWide, _ := scanHardeningSingle(t, "mesh/pa.yaml", istioMeshWide)
		fpNar, _ := scanHardeningSingle(t, "mesh/pa.yaml", istioNarrowed)
		fpMulti, _ := scanHardeningSingle(t, "mesh/pa_multi.yaml", istioMultiLabels)

		if !slices.Contains(fpWide.Hardening.AuthControls, "istio-strict:istio-system/default") {
			t.Fatalf("expected mesh-wide key istio-strict:istio-system/default, got %v", fpWide.Hardening.AuthControls)
		}
		if slices.Contains(fpNar.Hardening.AuthControls, "istio-strict:istio-system/default") {
			t.Fatalf("expected selector-narrowed policy NOT to keep mesh-wide key, got %v", fpNar.Hardening.AuthControls)
		}
		if !slices.Contains(fpNar.Hardening.AuthControls, "istio-strict:istio-system/default?app=decoy") {
			t.Fatalf("expected narrowed key istio-strict:istio-system/default?app=decoy, got %v", fpNar.Hardening.AuthControls)
		}
		if !slices.Contains(fpMulti.Hardening.AuthControls, "istio-strict:payments/api?app=api&tier=backend") {
			t.Fatalf("expected sorted multi-label key istio-strict:payments/api?app=api&tier=backend, got %v", fpMulti.Hardening.AuthControls)
		}
	})

	t.Run("16_envoy_strict_hcm_type_disabled_failure_mode_allow_and_per_route_overrides", func(t *testing.T) {
		// 1. Decoy cluster/vhost names and name-only http_filter without typed_config.@type MUST NOT earn credit.
		envoyDecoys := `
static_resources:
  listeners:
    - name: api_name_only
      address:
        socket_address: { address: 127.0.0.1, port_value: 8080 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  virtual_hosts:
                    - name: jwt_authn_vhost
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: ext_authz_service }
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                  - name: envoy.filters.http.ext_authz
                  - name: envoy.filters.http.router
  clusters:
    - name: ext_authz_service
      connect_timeout: 0.25s
      type: STRICT_DNS
`
		fpDecoys, _ := scanHardeningSingle(t, "envoy/decoys.yaml", envoyDecoys)
		if fpDecoys.Hardening.HasStrictAuthOrMTLS || len(fpDecoys.Hardening.AuthControls) != 0 {
			t.Fatalf("expected cluster/vhost names and @type-less filters NOT to earn Envoy auth credit, got %+v", fpDecoys.Hardening)
		}

		// 2. Weakened typed filters: disabled: true, failure_mode_allow: true, allow_missing / allow_missing_or_failed, and per-route override.
		envoyWeak := `
static_resources:
  listeners:
    - name: api_disabled
      address: { socket_address: { address: 127.0.0.1, port_value: 8081 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    disabled: true
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                  - name: envoy.filters.http.router
    - name: api_ext_authz_fail_open
      address: { socket_address: { address: 127.0.0.1, port_value: 8082 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      failure_mode_allow: true
                  - name: envoy.filters.http.router
    - name: api_jwt_allow_missing
      address: { socket_address: { address: 127.0.0.1, port_value: 8083 } }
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
                          requires:
                            allow_missing_or_failed: {}
                  - name: envoy.filters.http.router
    - name: api_route_override_disabled
      address: { socket_address: { address: 127.0.0.1, port_value: 8084 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  virtual_hosts:
                    - name: local
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              disabled: true
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      failure_mode_allow: false
                      grpc_service:
                        envoy_grpc:
                          cluster_name: ext_authz_cluster
                  - name: envoy.filters.http.router
    - name: api_route_override_jwt_allow_missing
      address: { socket_address: { address: 127.0.0.1, port_value: 8085 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  virtual_hosts:
                    - name: local
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.jwt_authn:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                              allow_missing: {}
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                  - name: envoy.filters.http.router
`
		fpWeak, _ := scanHardeningSingle(t, "envoy/weak_auth.yaml", envoyWeak)
		if fpWeak.Hardening.HasStrictAuthOrMTLS || len(fpWeak.Hardening.AuthControls) != 0 {
			t.Fatalf("expected disabled/fail-open/allow_missing/per-route-disabled Envoy auth filters NOT to earn credit, got %+v", fpWeak.Hardening)
		}

		// 3. Valid typed jwt_authn and ext_authz inside HCM http_filters DO earn credit, and adding a 2nd filter_chain preserves chain 0's key.
		envoyStrict := `
static_resources:
  listeners:
    - name: api_jwt
      address: { socket_address: { address: 127.0.0.1, port_value: 8080 } }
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
                          issuer: https://auth0.example.com
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: auth0 }
                  - name: envoy.filters.http.router
    - name: api_ext
      address: { socket_address: { address: 127.0.0.1, port_value: 8081 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      failure_mode_allow: false
                      grpc_service:
                        envoy_grpc:
                          cluster_name: ext_authz_cluster
                  - name: envoy.filters.http.router
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
`
		fpStrict, _ := scanHardeningSingle(t, "envoy/strict_auth.yaml", envoyStrict)
		for _, want := range []string{
			"envoy-jwt:api_jwt",
			"envoy-ext-authz:api_ext",
			"envoy-mtls:api_ext#fc1",
		} {
			if !slices.Contains(fpStrict.Hardening.AuthControls, want) {
				t.Fatalf("expected AuthControls to contain %q, got %v", want, fpStrict.Hardening.AuthControls)
			}
		}
	})
}

func TestHardeningAccessLoop5_18_AndNit5_NginxFingerprintsAndSGKeys(t *testing.T) {
	t.Parallel()

	t.Run("18_nginx_hard_002_fingerprints_stable_across_line_shifts", func(t *testing.T) {
		base := `server {
  listen 127.0.0.1:8443 ssl;
  server_name app.example.com;
  ssl_verify_client optional_no_ca;
  location /admin {
    proxy_pass http://admin;
  }
  location /metrics {
    proxy_pass http://prom;
  }
}
`
		shifted := "# comment line 1\n# comment line 2\n# comment line 3\n# comment line 4\n# comment line 5\n" + base

		_, resBase := scanHardeningSingle(t, "nginx/site.conf", base)
		_, resShift := scanHardeningSingle(t, "nginx/site.conf", shifted)

		var baseFPs, shiftFPs []string
		var baseLines, shiftLines []int
		for _, f := range resBase.ActiveFindings {
			if f.RuleID == policy.RuleHardeningAccess {
				baseFPs = append(baseFPs, string(f.Fingerprint))
				baseLines = append(baseLines, f.Line)
			}
		}
		for _, f := range resShift.ActiveFindings {
			if f.RuleID == policy.RuleHardeningAccess {
				shiftFPs = append(shiftFPs, string(f.Fingerprint))
				shiftLines = append(shiftLines, f.Line)
			}
		}
		if len(baseFPs) != 3 || len(shiftFPs) != 3 {
			t.Fatalf("expected 3 LATIS-HARD-002 findings in base and shifted, got base=%d shifted=%d", len(baseFPs), len(shiftFPs))
		}
		if !slices.Equal(baseFPs, shiftFPs) {
			t.Fatalf("expected identical Nginx HARD-002 fingerprints after inserting comments above server {}, got base=%v shifted=%v", baseFPs, shiftFPs)
		}
		for i := range baseLines {
			if shiftLines[i] != baseLines[i]+5 {
				t.Fatalf("expected shifted line[%d] == %d, got %d", i, baseLines[i]+5, shiftLines[i])
			}
		}
	})

	t.Run("nit5_sg_tightening_preserves_resource_level_key_and_weakening_revokes_it", func(t *testing.T) {
		tfTwoRules := `
resource "aws_security_group" "db" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`
		tfTightened := `
resource "aws_security_group" "db" {
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`
		tfWeakenedUnresolved := `
resource "aws_security_group" "db" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.ssh_cidr]
  }
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`
		fpTwo, _ := scanHardeningSingle(t, "infra/sg.tf", tfTwoRules)
		fpTight, _ := scanHardeningSingle(t, "infra/sg.tf", tfTightened)
		fpWeak, _ := scanHardeningSingle(t, "infra/sg.tf", tfWeakenedUnresolved)
		if !slices.Contains(fpTwo.Hardening.AuthControls, "tf-sg-restricted:aws_security_group.db") {
			t.Fatalf("expected tf-sg-restricted:aws_security_group.db on two-rule SG, got %v", fpTwo.Hardening.AuthControls)
		}
		if !slices.Contains(fpTight.Hardening.AuthControls, "tf-sg-restricted:aws_security_group.db") {
			t.Fatalf("expected tightening SG (deleting port 22) to preserve tf-sg-restricted:aws_security_group.db, got %v", fpTight.Hardening.AuthControls)
		}
		if slices.Contains(fpWeak.Hardening.AuthControls, "tf-sg-restricted:aws_security_group.db") {
			t.Fatalf("expected unresolved ingress rule to revoke tf-sg-restricted:aws_security_group.db, got %v", fpWeak.Hardening.AuthControls)
		}

		cfnTwoRules := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  DBSG:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: db
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: 10.0.0.0/8
        - IpProtocol: tcp
          FromPort: 5432
          ToPort: 5432
          CidrIp: 10.0.0.0/8
`
		cfnTightened := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  DBSG:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: db
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 5432
          ToPort: 5432
          CidrIp: 10.0.0.0/8
`
		cfnWeakened := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  DBSG:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: db
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: !Ref OpenCidr
        - IpProtocol: tcp
          FromPort: 5432
          ToPort: 5432
          CidrIp: 10.0.0.0/8
`
		fpC2, _ := scanHardeningSingle(t, "cfn/sg.yaml", cfnTwoRules)
		fpCT, _ := scanHardeningSingle(t, "cfn/sg.yaml", cfnTightened)
		fpCW, _ := scanHardeningSingle(t, "cfn/sg.yaml", cfnWeakened)
		if !slices.Contains(fpC2.Hardening.AuthControls, "cfn-sg-restricted:DBSG") {
			t.Fatalf("expected cfn-sg-restricted:DBSG on two-rule CFN SG, got %v", fpC2.Hardening.AuthControls)
		}
		if !slices.Contains(fpCT.Hardening.AuthControls, "cfn-sg-restricted:DBSG") {
			t.Fatalf("expected tightening CFN SG to preserve cfn-sg-restricted:DBSG, got %v", fpCT.Hardening.AuthControls)
		}
		if slices.Contains(fpCW.Hardening.AuthControls, "cfn-sg-restricted:DBSG") {
			t.Fatalf("expected unresolved CFN SG rule to revoke cfn-sg-restricted:DBSG, got %v", fpCW.Hardening.AuthControls)
		}
	})
}
