package scanner_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningAccessLoop8(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("8_envoy_shared_hcm_anchor_across_listeners", func(t *testing.T) {
		envoySharedWrapper := `
static_resources:
  listeners:
    - name: pub_a
      address:
        socket_address: { address: 0.0.0.0, port_value: 8080 }
      filter_chains:
        - filters:
            - &shared_hcm
              name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        idp: { issuer: "https://idp.example.com/" }
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
    - name: pub_b
      address:
        socket_address: { address: 0.0.0.0, port_value: 8081 }
      filter_chains:
        - filters:
            - *shared_hcm
`
		fpW, resW := scanHardeningSingle(t, "envoy/shared_wrapper.yaml", envoySharedWrapper)
		if countRule(resW.ActiveFindings, policy.RuleHardeningAccess) != 0 {
			t.Fatalf("expected 0 findings, got %+v", resW.ActiveFindings)
		}
		if !slices.Contains(fpW.Hardening.AuthControls, "envoy-jwt:pub_a") ||
			!slices.Contains(fpW.Hardening.AuthControls, "envoy-jwt:pub_b") {
			t.Fatalf("expected BOTH envoy-jwt:pub_a and envoy-jwt:pub_b for aliased *shared_hcm, got %v", fpW.Hardening.AuthControls)
		}
		if len(fpW.Hardening.AuthControls) != 2 {
			t.Fatalf("expected exactly 2 auth controls (no wrapper+inner double count), got %v", fpW.Hardening.AuthControls)
		}

		envoySharedTypedConfig := `
static_resources:
  listeners:
    - name: ext_a
      address:
        socket_address: { address: 0.0.0.0, port_value: 8443 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config: &shared_cfg
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      grpc_service:
                        envoy_grpc: { cluster_name: authz }
                  - name: envoy.filters.http.router
    - name: ext_b
      address:
        socket_address: { address: 0.0.0.0, port_value: 8444 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config: *shared_cfg
`
		fpT, resT := scanHardeningSingle(t, "envoy/shared_tc.yaml", envoySharedTypedConfig)
		if countRule(resT.ActiveFindings, policy.RuleHardeningAccess) != 0 {
			t.Fatalf("expected 0 findings, got %+v", resT.ActiveFindings)
		}
		if !slices.Contains(fpT.Hardening.AuthControls, "envoy-ext-authz:ext_a") ||
			!slices.Contains(fpT.Hardening.AuthControls, "envoy-ext-authz:ext_b") ||
			len(fpT.Hardening.AuthControls) != 2 {
			t.Fatalf("expected exactly envoy-ext-authz:ext_a and envoy-ext-authz:ext_b, got %v", fpT.Hardening.AuthControls)
		}
	})

	t.Run("12_tf_toset_iter_key_and_cidr_validation", func(t *testing.T) {
		sgTosetOpen := `
resource "aws_security_group" "ssh" {
  name = "ssh"
  dynamic "ingress" {
    for_each = toset(["0.0.0.0/0"])
    content {
      from_port   = 22
      to_port     = 22
      protocol    = "tcp"
      cidr_blocks = [ingress.key]
    }
  }
}
`
		fpSG, resSG := scanHardeningSingle(t, "infra/sg_toset.tf", sgTosetOpen)
		if countRule(resSG.ActiveFindings, policy.RuleHardeningAccess) != 1 {
			t.Fatalf("expected 1 LATIS-HARD-002 finding for toset(['0.0.0.0/0']) ingress.key, got %+v", resSG.ActiveFindings)
		}
		if fpSG.Hardening.HasStrictAuthOrMTLS || len(fpSG.Hardening.AuthControls) != 0 {
			t.Fatalf("expected no strict auth credit on open toset SG, got %+v", fpSG.Hardening)
		}

		// Remediating static open SG to toset(["0.0.0.0/0"]) with ingress.key MUST fail remediation.
		baseOpenSG := `
resource "aws_security_group" "ssh" {
  name = "ssh"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/sg_toset.tf", []byte(baseOpenSG), []byte(sgTosetOpen), []model.RuleID{policy.RuleHardeningAccess}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to REJECT replacing open ingress with dynamic toset(['0.0.0.0/0']) ingress.key")
		}

		// Locals wrapping toset MUST retain isSet.
		sgLocalToset := `
locals {
  open_cidrs = toset(["0.0.0.0/0"])
}
resource "aws_security_group" "ssh_local" {
  name = "ssh-local"
  dynamic "ingress" {
    for_each = local.open_cidrs
    content {
      from_port   = 22
      to_port     = 22
      protocol    = "tcp"
      cidr_blocks = [ingress.key]
    }
  }
}
`
		_, resLocal := scanHardeningSingle(t, "infra/sg_local_toset.tf", sgLocalToset)
		if countRule(resLocal.ActiveFindings, policy.RuleHardeningAccess) != 1 {
			t.Fatalf("expected 1 LATIS-HARD-002 finding for local toset ingress.key, got %+v", resLocal.ActiveFindings)
		}

		// data.aws_iam_policy_document dynamic statement with toset(["*"]) and statement.key.
		iamToset := `
data "aws_iam_policy_document" "wild" {
  dynamic "statement" {
    for_each = toset(["*"])
    content {
      effect    = "Allow"
      actions   = [statement.key]
      resources = [statement.key]
    }
  }
}
`
		fpIAM, resIAM := scanHardeningSingle(t, "infra/iam_toset.tf", iamToset)
		if countRule(resIAM.ActiveFindings, policy.RuleHardeningAccess) != 1 || fpIAM.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected 1 finding and no strict credit for toset(['*']) statement.key, got findings=%+v state=%+v",
				resIAM.ActiveFindings, fpIAM.Hardening)
		}

		// Bogus non-CIDR strings ("0", "foo") MUST NOT earn restricted credit in AWS SG, GCP FW, or Azure NSG.
		bogusCIDRs := `
resource "aws_security_group" "bogus" {
  name = "bogus"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0", "foo"]
  }
}
resource "google_compute_firewall" "bogus_gcp" {
  name          = "bogus-gcp"
  source_ranges = ["0", "not-a-cidr"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
resource "azurerm_network_security_group" "bogus_az" {
  name = "bogus-az"
  security_rule {
    name                   = "ssh"
    direction              = "Inbound"
    access                 = "Allow"
    source_address_prefix  = "foo"
    destination_port_range = "22"
  }
}
`
		fpBogus, resBogus := scanHardeningSingle(t, "infra/bogus_cidrs.tf", bogusCIDRs)
		if countRule(resBogus.ActiveFindings, policy.RuleHardeningAccess) != 0 {
			t.Fatalf("expected 0 findings on bogus non-public strings, got %+v", resBogus.ActiveFindings)
		}
		if fpBogus.Hardening.HasStrictAuthOrMTLS || len(fpBogus.Hardening.AuthControls) != 0 {
			t.Fatalf("expected bogus non-CIDR strings NOT to earn restricted credit, got %+v", fpBogus.Hardening)
		}

		// Valid restricted toset CIDR and valid Azure VirtualNetwork tag still earn credit.
		validRestricted := `
resource "aws_security_group" "good" {
  name = "good"
  dynamic "ingress" {
    for_each = toset(["10.10.0.0/16"])
    content {
      from_port   = 22
      to_port     = 22
      protocol    = "tcp"
      cidr_blocks = [ingress.key]
    }
  }
}
resource "azurerm_network_security_group" "good_az" {
  name = "good-az"
  security_rule {
    name                   = "vnet-ssh"
    direction              = "Inbound"
    access                 = "Allow"
    source_address_prefix  = "VirtualNetwork"
    destination_port_range = "22"
  }
}
`
		fpGood, resGood := scanHardeningSingle(t, "infra/valid_toset.tf", validRestricted)
		if countRule(resGood.ActiveFindings, policy.RuleHardeningAccess) != 0 ||
			!slices.Contains(fpGood.Hardening.AuthControls, "tf-sg-restricted:aws_security_group.good") ||
			!slices.Contains(fpGood.Hardening.AuthControls, "azure-nsg-restricted:azurerm_network_security_group.good_az.vnet-ssh") {
			t.Fatalf("expected valid restricted controls, got findings=%+v state=%+v", resGood.ActiveFindings, fpGood.Hardening)
		}
	})

	t.Run("13_tf_for_each_partial_dynamic_items", func(t *testing.T) {
		rolePartialDyn := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  dynamic "inline_policy" {
    for_each = {
      admin = jsonencode({
        Version = "2012-10-17"
        Statement = [{
          Sid      = var.sid
          Effect   = "Allow"
          Action   = "*"
          Resource = "*"
        }]
      })
    }
    content {
      name   = inline_policy.key
      policy = inline_policy.value
    }
  }
}
`
		fpRole, resRole := scanHardeningSingle(t, "infra/role_partial_dyn.tf", rolePartialDyn)
		if countRule(resRole.ActiveFindings, policy.RuleHardeningAccess) != 1 {
			t.Fatalf("expected 1 LATIS-HARD-002 finding for partial-dynamic inline_policy map, got %+v", resRole.ActiveFindings)
		}
		if fpRole.Hardening.HasStrictAuthOrMTLS || len(fpRole.Hardening.AuthControls) != 0 {
			t.Fatalf("expected no strict credit on partial-dynamic role, got %+v", fpRole.Hardening)
		}

		sgPartialDyn := `
locals {
  rules = [
    {
      description = var.rule_desc
      from_port   = 22
      to_port     = 22
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  ]
}
resource "aws_security_group" "app" {
  name = "app"
  dynamic "ingress" {
    for_each = local.rules
    content {
      from_port   = ingress.value.from_port
      to_port     = ingress.value.to_port
      protocol    = ingress.value.protocol
      cidr_blocks = ingress.value.cidr_blocks
    }
  }
}
`
		fpSG, resSG := scanHardeningSingle(t, "infra/sg_partial_dyn.tf", sgPartialDyn)
		if countRule(resSG.ActiveFindings, policy.RuleHardeningAccess) != 1 || fpSG.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected 1 finding and no strict credit for partial-dynamic SG local.rules, got findings=%+v state=%+v",
				resSG.ActiveFindings, fpSG.Hardening)
		}

		// Safe CIDR inside partial-dynamic for_each MUST still withhold positive credit.
		sgPartialDynSafe := `
locals {
  rules = [
    {
      description = var.rule_desc
      from_port   = 22
      to_port     = 22
      protocol    = "tcp"
      cidr_blocks = ["10.0.0.0/8"]
    }
  ]
}
resource "aws_security_group" "app" {
  name = "app"
  dynamic "ingress" {
    for_each = local.rules
    content {
      from_port   = ingress.value.from_port
      to_port     = ingress.value.to_port
      protocol    = ingress.value.protocol
      cidr_blocks = ingress.value.cidr_blocks
    }
  }
}
`
		fpSGSafe, resSGSafe := scanHardeningSingle(t, "infra/sg_partial_dyn_safe.tf", sgPartialDynSafe)
		if countRule(resSGSafe.ActiveFindings, policy.RuleHardeningAccess) != 0 || fpSGSafe.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected 0 findings and positive credit withheld on partial-dynamic SG, got findings=%+v state=%+v",
				resSGSafe.ActiveFindings, fpSGSafe.Hardening)
		}

		// Map with static wildcard key and unresolved value MUST still catch ingress.key = "0.0.0.0/0".
		sgStaticKeyDynVal := `
resource "aws_security_group" "key_open" {
  name = "key-open"
  dynamic "ingress" {
    for_each = { "0.0.0.0/0" = var.rule_desc }
    content {
      from_port   = 22
      to_port     = 22
      protocol    = "tcp"
      cidr_blocks = [ingress.key]
    }
  }
}
`
		_, resKeyOpen := scanHardeningSingle(t, "infra/sg_key_open.tf", sgStaticKeyDynVal)
		if countRule(resKeyOpen.ActiveFindings, policy.RuleHardeningAccess) != 1 {
			t.Fatalf("expected 1 finding for static key '0.0.0.0/0' with dynamic value, got %+v", resKeyOpen.ActiveFindings)
		}

		// data.aws_iam_policy_document dynamic statement with partial-dynamic for_each.
		docPartialDyn := `
data "aws_iam_policy_document" "partial" {
  dynamic "statement" {
    for_each = [{
      sid       = var.sid
      actions   = ["*"]
      resources = ["*"]
    }]
    content {
      effect    = "Allow"
      actions   = statement.value.actions
      resources = statement.value.resources
    }
  }
}
`
		fpDoc, resDoc := scanHardeningSingle(t, "infra/doc_partial_dyn.tf", docPartialDyn)
		if countRule(resDoc.ActiveFindings, policy.RuleHardeningAccess) != 1 || fpDoc.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected 1 finding and no strict credit for partial-dynamic policy_document, got findings=%+v state=%+v",
				resDoc.ActiveFindings, fpDoc.Hardening)
		}
	})

	t.Run("14_tf_heredoc_template_directive_and_nit9_static_if", func(t *testing.T) {
		tf := `
resource "aws_s3_bucket_policy" "cond_condition" {
  bucket = aws_s3_bucket.b.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp/*"
      %{if var.restrict_org}
      , "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1234567890"}}
      %{endif}
    }
  ]
}
EOF
}

resource "aws_s3_bucket_policy" "cond_deny_override" {
  bucket = aws_s3_bucket.b.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
      %{if var.lockdown}
      , "Effect": "Deny"
      %{endif}
    }
  ]
}
EOF
}

resource "aws_s3_bucket_policy" "value_pos_then_wildcard" {
  bucket = aws_s3_bucket.b.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": %{if var.enable_admin}
    [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
  %{else}
    [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::corp/*"}]
  %{endif}
}
EOF
}

resource "aws_s3_bucket_policy" "value_pos_else_wildcard" {
  bucket = aws_s3_bucket.b.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": %{if var.safe_mode}
    [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::corp/*"}]
  %{else}
    [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
  %{endif}
}
EOF
}

resource "aws_s3_bucket_policy" "static_if_true_in_json_string" {
  bucket = aws_s3_bucket.b.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "%{if true}*%{endif}",
      "Resource": "*"
    }
  ]
}
EOF
}

resource "aws_s3_bucket_policy" "static_if_true_in_jsonencode" {
  bucket = aws_s3_bucket.b.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "%{if false}s3:GetObject%{else}*%{endif}"
      Resource = "*"
    }]
  })
}

resource "aws_s3_bucket_policy" "dup_effect_plain_json" {
  bucket = aws_s3_bucket.b.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*",
      "Effect": "Deny"
    }
  ]
}
EOF
}

locals {
  heredoc_cond_local = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp/*"
      %{if var.restrict_org}
      , "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1234567890"}}
      %{endif}
    }
  ]
}
EOF
}

resource "aws_s3_bucket_policy" "local_cond_condition" {
  bucket = aws_s3_bucket.b.id
  policy = local.heredoc_cond_local
}
`
		fp, res := scanHardeningSingle(t, "infra/heredoc_loop8.tf", tf)
		if got := countRule(res.ActiveFindings, policy.RuleHardeningAccess); got != 8 {
			t.Fatalf("expected 8 LATIS-HARD-002 findings across all heredoc directive vectors, got %d: %+v", got, res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected no strict auth credit across heredoc directive vectors, got %+v", fp.Hardening)
		}
	})

	t.Run("15_cloudwatch_logs_scoped_arn_remediation", func(t *testing.T) {
		baseWildcard := `
resource "aws_iam_policy" "logs" {
  name = "lambda-logs"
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
		scopedLogs := `
resource "aws_iam_policy" "logs" {
  name = "lambda-logs"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = [
        "arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/my-fn:*",
        "arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/my-fn:log-stream:*"
      ]
    }]
  })
}
`
		fpScoped, resScoped := scanHardeningSingle(t, "infra/logs.tf", scopedLogs)
		if countRule(resScoped.ActiveFindings, policy.RuleHardeningAccess) != 0 {
			t.Fatalf("expected 0 findings on scoped CloudWatch Logs ARNs, got %+v", resScoped.ActiveFindings)
		}
		if !fpScoped.Hardening.HasStrictAuthOrMTLS || !slices.Contains(fpScoped.Hardening.AuthControls, "tf-iam-strict:aws_iam_policy.logs") {
			t.Fatalf("expected tf-iam-strict credit for scoped CloudWatch Logs ARN, got %+v", fpScoped.Hardening)
		}
		if msg := scanner.VerifyFileRemediation("infra/logs.tf", []byte(baseWildcard), []byte(scopedLogs), []model.RuleID{policy.RuleHardeningAccess}, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to PASS for scoped CloudWatch Logs ARN, got: %s", msg)
		}

		// Wildcard-all ARNs and role/* with Action: "*" MUST remain rejected.
		stillWildcard := `
resource "aws_iam_policy" "w1" {
  name = "w1"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "arn:*" }] })
}
resource "aws_iam_policy" "w2" {
  name = "w2"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "arn:aws:*" }] })
}
resource "aws_iam_policy" "w3" {
  name = "w3"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "arn:aws:s3:::*" }] })
}
resource "aws_iam_policy" "w4" {
  name = "w4"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "**" }] })
}
resource "aws_iam_policy" "w5" {
  name = "w5"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "arn:aws:logs:us-east-1:123456789012:log-group:*" }] })
}
resource "aws_iam_policy" "w6" {
  name = "w6"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "arn:aws:logs:us-east-1:123456789012:log-group:*:*" }] })
}
resource "aws_iam_policy" "w_role_star_action" {
  name = "w-role"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "arn:aws:iam::123456789012:role/*" }] })
}
`
		fpWild, resWild := scanHardeningSingle(t, "infra/wild_arns.tf", stillWildcard)
		if got := countRule(resWild.ActiveFindings, policy.RuleHardeningAccess); got != 6 {
			t.Fatalf("expected 6 LATIS-HARD-002 findings for wildcard ARNs (w1..w6), got %d: %+v", got, resWild.ActiveFindings)
		}
		if fpWild.Hardening.HasStrictAuthOrMTLS || len(fpWild.Hardening.AuthControls) != 0 {
			t.Fatalf("expected NO tf-iam-strict credit (including Action:* + role/*), got %+v", fpWild.Hardening)
		}
	})

	t.Run("17_envoy_jwt_bypasses_and_nit9_path_separated_prefix", func(t *testing.T) {
		envoyBypasses := `
static_resources:
  listeners:
    - name: bypass_safe_regex
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers: { idp: { issuer: "https://idp.example.com/" } }
                      rules:
                        - match: { safe_regex: { google_re2: {}, regex: "^/admin.*" } }
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
    - name: bypass_short_prefix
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
                      providers: { idp: { issuer: "https://idp.example.com/" } }
                      rules:
                        - match: { prefix: "/a" }
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
    - name: bypass_header_gated_root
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
                      providers: { idp: { issuer: "https://idp.example.com/" } }
                      rules:
                        - match:
                            prefix: "/"
                            headers:
                              - name: x-skip-auth
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
    - name: bypass_dual_typed_per_filter_config
      address: { socket_address: { address: 0.0.0.0, port_value: 8083 } }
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
                          typed_per_filter_config: {}
                          typedPerFilterConfig:
                            envoy.filters.http.jwt_authn:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                              disabled: true
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers: { idp: { issuer: "https://idp.example.com/" } }
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
    - name: bypass_path_separated_root_with_query
      address: { socket_address: { address: 0.0.0.0, port_value: 8084 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers: { idp: { issuer: "https://idp.example.com/" } }
                      rules:
                        - match:
                            path_separated_prefix: "/"
                            query_parameters:
                              - name: skip
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
`
		fpBad, _ := scanHardeningSingle(t, "envoy/jwt_bypasses.yaml", envoyBypasses)
		if fpBad.Hardening.HasStrictAuthOrMTLS || len(fpBad.Hardening.AuthControls) != 0 {
			t.Fatalf("expected NO envoy-jwt credit for any of the 5 JWT bypasses, got %+v", fpBad.Hardening)
		}

		// Invalid path_separated_prefix: "/" must NOT earn catch-all credit (Envoy RouteMatch forbids trailing /).
		envoyInvalidPathSep := `
static_resources:
  listeners:
    - name: invalid_path_sep_root
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers: { idp: { issuer: "https://idp.example.com/" } }
                      rules:
                        - match: { prefix: "/healthz" }
                        - match: { path_separated_prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
`
		fpPathSep, _ := scanHardeningSingle(t, "envoy/jwt_path_sep_invalid.yaml", envoyInvalidPathSep)
		if fpPathSep.Hardening.HasStrictAuthOrMTLS || len(fpPathSep.Hardening.AuthControls) != 0 {
			t.Fatalf("expected NO envoy-jwt credit for invalid path_separated_prefix: \"/\", got %+v", fpPathSep.Hardening)
		}

		// Valid prefix: "/" catch-all with safe preceding /healthz rule still earns credit.
		envoyValid := `
static_resources:
  listeners:
    - name: valid_prefix_root
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers: { idp: { issuer: "https://idp.example.com/" } }
                      rules:
                        - match: { prefix: "/healthz" }
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
`
		fpOK, resOK := scanHardeningSingle(t, "envoy/jwt_prefix_ok.yaml", envoyValid)
		if countRule(resOK.ActiveFindings, policy.RuleHardeningAccess) != 0 ||
			!slices.Contains(fpOK.Hardening.AuthControls, "envoy-jwt:valid_prefix_root") {
			t.Fatalf("expected envoy-jwt:valid_prefix_root credit, got findings=%+v controls=%v",
				resOK.ActiveFindings, fpOK.Hardening.AuthControls)
		}
	})

	t.Run("18_envoy_accept_untrusted_and_ext_authz_fractional", func(t *testing.T) {
		envoyWeakMTLS := `
static_resources:
  listeners:
    - name: mtls_untrusted_str
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              common_tls_context:
                validation_context:
                  trusted_ca: { filename: /etc/certs/ca.pem }
                  trust_chain_verification: ACCEPT_UNTRUSTED
    - name: mtls_untrusted_combined_int
      address: { socket_address: { address: 0.0.0.0, port_value: 8444 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              common_tls_context:
                combined_validation_context:
                  default_validation_context:
                    trustChainVerification: 1
`
		fpWeak, resWeak := scanHardeningSingle(t, "envoy/accept_untrusted.yaml", envoyWeakMTLS)
		if got := countRule(resWeak.ActiveFindings, policy.RuleHardeningAccess); got != 2 {
			t.Fatalf("expected 2 LATIS-HARD-002 findings for ACCEPT_UNTRUSTED contexts, got %d: %+v", got, resWeak.ActiveFindings)
		}
		if !fpWeak.Hardening.HasWeakAccessControl || fpWeak.Hardening.HasStrictAuthOrMTLS || len(fpWeak.Hardening.AuthControls) != 0 {
			t.Fatalf("expected HasWeakAccessControl=true and no envoy-mtls credit, got %+v", fpWeak.Hardening)
		}

		// Valid mTLS with VERIFY_TRUST_CHAIN still earns credit.
		envoyStrictMTLS := `
static_resources:
  listeners:
    - name: mtls_strict
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              common_tls_context:
                validation_context:
                  trusted_ca: { filename: /etc/certs/ca.pem }
                  trust_chain_verification: VERIFY_TRUST_CHAIN
`
		fpStrict, resStrict := scanHardeningSingle(t, "envoy/mtls_strict.yaml", envoyStrictMTLS)
		if countRule(resStrict.ActiveFindings, policy.RuleHardeningAccess) != 0 ||
			!slices.Contains(fpStrict.Hardening.AuthControls, "envoy-mtls:mtls_strict") {
			t.Fatalf("expected envoy-mtls:mtls_strict credit, got findings=%+v controls=%v",
				resStrict.ActiveFindings, fpStrict.Hardening.AuthControls)
		}

		// ext_authz with fractional filter_enabled (< 100%) MUST NOT earn credit.
		envoyPartialExtAuthz := `
static_resources:
  listeners:
    - name: ext_1_of_million
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      filter_enabled:
                        default_value: { numerator: 1, denominator: MILLION }
                      grpc_service:
                        envoy_grpc: { cluster_name: authz }
                  - name: envoy.filters.http.router
    - name: ext_50_of_hundred
      address: { socket_address: { address: 0.0.0.0, port_value: 8081 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      filter_enabled:
                        default_value: { numerator: 50, denominator: HUNDRED }
                      grpc_service:
                        envoy_grpc: { cluster_name: authz }
                  - name: envoy.filters.http.router
    - name: ext_9999_of_ten_thousand
      address: { socket_address: { address: 0.0.0.0, port_value: 8082 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      filter_enabled:
                        default_value: { numerator: 9999, denominator: TEN_THOUSAND }
                      grpc_service:
                        envoy_grpc: { cluster_name: authz }
                  - name: envoy.filters.http.router
`
		fpPartial, _ := scanHardeningSingle(t, "envoy/ext_authz_partial.yaml", envoyPartialExtAuthz)
		if fpPartial.Hardening.HasStrictAuthOrMTLS || len(fpPartial.Hardening.AuthControls) != 0 {
			t.Fatalf("expected NO envoy-ext-authz credit for fractional filter_enabled < 100%%, got %+v", fpPartial.Hardening)
		}

		// Valid 100% filter_enabled across all denominator forms earns credit.
		envoyFullExtAuthz := `
static_resources:
  listeners:
    - name: ext_full_million
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      filter_enabled:
                        default_value: { numerator: 1000000, denominator: MILLION }
                      grpc_service:
                        envoy_grpc: { cluster_name: authz }
                  - name: envoy.filters.http.router
    - name: ext_full_default_hundred
      address: { socket_address: { address: 0.0.0.0, port_value: 8081 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      filter_enabled:
                        default_value: { numerator: 100 }
                      grpc_service:
                        envoy_grpc: { cluster_name: authz }
                  - name: envoy.filters.http.router
`
		fpFull, _ := scanHardeningSingle(t, "envoy/ext_authz_full.yaml", envoyFullExtAuthz)
		if !slices.Contains(fpFull.Hardening.AuthControls, "envoy-ext-authz:ext_full_million") ||
			!slices.Contains(fpFull.Hardening.AuthControls, "envoy-ext-authz:ext_full_default_hundred") {
			t.Fatalf("expected 100%% ext_authz controls, got %v", fpFull.Hardening.AuthControls)
		}
	})

	t.Run("20_cfn_if_policies_and_policy_document", func(t *testing.T) {
		cfnRoleIfEntry := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env:
    Type: String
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
          - PolicyName: admin
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: "*"
                  Resource: "*"
          - !Ref AWS::NoValue
`
		fpRole, resRole := scanHardeningSingle(t, "cfn/role_if_entry.yaml", cfnRoleIfEntry)
		if countRule(resRole.ActiveFindings, policy.RuleHardeningAccess) != 1 {
			t.Fatalf("expected 1 LATIS-HARD-002 finding inside CFN !If Policies entry, got %+v", resRole.ActiveFindings)
		}
		if fpRole.Hardening.HasStrictAuthOrMTLS || len(fpRole.Hardening.AuthControls) != 0 {
			t.Fatalf("expected NO cfn-iam-strict credit on AssumeRolePolicyDocument when Policies has !If wildcard, got %+v", fpRole.Hardening)
		}

		// Even when !If branch is strict, dynamic condition MUST withhold credit on both Policies and AssumeRolePolicyDocument.
		cfnRoleIfStrictDyn := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env:
    Type: String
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
          - PolicyName: reader
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: arn:aws:s3:::corp/*
          - !Ref AWS::NoValue
`
		fpDynStrict, resDynStrict := scanHardeningSingle(t, "cfn/role_if_strict_dyn.yaml", cfnRoleIfStrictDyn)
		if countRule(resDynStrict.ActiveFindings, policy.RuleHardeningAccess) != 0 {
			t.Fatalf("expected 0 findings on strict dynamic !If policy, got %+v", resDynStrict.ActiveFindings)
		}
		if fpDynStrict.Hardening.HasStrictAuthOrMTLS || len(fpDynStrict.Hardening.AuthControls) != 0 {
			t.Fatalf("expected NO cfn-iam-strict credit when inline Policies entry is dynamic !If, got %+v", fpDynStrict.Hardening)
		}

		// PolicyDocument itself wrapped in !If / Fn::If, and Statement wrapped in !If.
		cfnPolicyDocIf := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env:
    Type: String
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
Resources:
  CondPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: cond-pol
      PolicyDocument: !If
        - IsProd
        - Version: "2012-10-17"
          Statement:
            - Effect: Allow
              Action: "*"
              Resource: "*"
        - Version: "2012-10-17"
          Statement:
            - Effect: Allow
              Action: s3:GetObject
              Resource: arn:aws:s3:::corp/*
  CondStmtPolicy:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - !If
            - IsProd
            - Effect: Allow
              Action: "*"
              Resource: "*"
            - !Ref AWS::NoValue
  WholePoliciesIfRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: { Service: ecs-tasks.amazonaws.com }
            Action: sts:AssumeRole
      Policies:
        Fn::If:
          - IsProd
          - - PolicyName: wild
              PolicyDocument:
                Version: "2012-10-17"
                Statement:
                  - Effect: Allow
                    Action: "*"
                    Resource: "*"
          - Ref: AWS::NoValue
`
		fpPolIf, resPolIf := scanHardeningSingle(t, "cfn/policy_doc_if.yaml", cfnPolicyDocIf)
		if got := countRule(resPolIf.ActiveFindings, policy.RuleHardeningAccess); got != 3 {
			t.Fatalf("expected 3 LATIS-HARD-002 findings across !If PolicyDocument/Statement/Policies, got %d: %+v", got, resPolIf.ActiveFindings)
		}
		if fpPolIf.Hardening.HasStrictAuthOrMTLS || len(fpPolIf.Hardening.AuthControls) != 0 {
			t.Fatalf("expected NO cfn-iam-strict credit across dynamic !If policies, got %+v", fpPolIf.Hardening)
		}

		// Statically resolved !If selecting only the strict branch MUST NOT flag dead wildcard branch and MUST credit strict.
		cfnStaticIf := `
AWSTemplateFormatVersion: "2010-09-09"
Conditions:
  AlwaysFalse: !Equals ["a", "b"]
Resources:
  StaticPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: static-ok
      PolicyDocument: !If
        - AlwaysFalse
        - Version: "2012-10-17"
          Statement:
            - Effect: Allow
              Action: "*"
              Resource: "*"
        - Version: "2012-10-17"
          Statement:
            - Effect: Allow
              Action: s3:GetObject
              Resource: arn:aws:s3:::corp/*
`
		fpStatic, resStatic := scanHardeningSingle(t, "cfn/static_if.yaml", cfnStaticIf)
		if countRule(resStatic.ActiveFindings, policy.RuleHardeningAccess) != 0 ||
			!slices.Contains(fpStatic.Hardening.AuthControls, "cfn-iam-strict:StaticPolicy") {
			t.Fatalf("expected 0 findings and cfn-iam-strict:StaticPolicy for static AlwaysFalse !If, got findings=%+v controls=%v",
				resStatic.ActiveFindings, fpStatic.Hardening.AuthControls)
		}
	})

	t.Run("nit5_tf_indexed_waf_resource_refs", func(t *testing.T) {
		validIndexed := `
resource "aws_wafv2_web_acl" "main" {
  count = 1
  name  = "main"
  scope = "CLOUDFRONT"
  default_action {
    block {}
  }
}

resource "aws_wafv2_web_acl" "by_env" {
  for_each = toset(["prod"])
  name     = "by-env"
  scope    = "CLOUDFRONT"
  default_action {
    block {}
  }
}

resource "aws_cloudfront_distribution" "cdn_idx" {
  enabled    = true
  web_acl_id = aws_wafv2_web_acl.main[0].arn
}

resource "aws_cloudfront_distribution" "cdn_key" {
  enabled    = true
  web_acl_id = aws_wafv2_web_acl.by_env["prod"].arn
}
`
		fpOK, resOK := scanHardeningSingle(t, "infra/waf_indexed.tf", validIndexed)
		if countRule(resOK.ActiveFindings, policy.RuleHardeningWAF) != 0 {
			t.Fatalf("expected 0 LATIS-HARD-001 findings for valid indexed aws_wafv2_web_acl refs, got %+v", resOK.ActiveFindings)
		}
		if !slices.Contains(fpOK.Hardening.WAFControls, "tf-cf-waf:cdn_idx") ||
			!slices.Contains(fpOK.Hardening.WAFControls, "tf-cf-waf:cdn_key") {
			t.Fatalf("expected tf-cf-waf controls for indexed refs, got %v", fpOK.Hardening.WAFControls)
		}

		// Decoy/conditional indexed WAF, dynamic index, splat, and B4 data/wrong-attr/case spoofs MUST remain rejected.
		invalidIndexed := `
resource "aws_wafv2_web_acl" "decoy" {
  count = 1
  name  = "decoy"
  scope = "CLOUDFRONT"
  default_action {
    allow {}
  }
}

resource "aws_wafv2_web_acl" "cond_acl" {
  count = var.enable_waf ? 1 : 0
  name  = "cond"
  scope = "CLOUDFRONT"
  default_action {
    block {}
  }
}

resource "aws_cloudfront_distribution" "cdn_decoy" {
  enabled    = true
  web_acl_id = aws_wafv2_web_acl.decoy[0].arn
}

resource "aws_cloudfront_distribution" "cdn_cond" {
  enabled    = true
  web_acl_id = aws_wafv2_web_acl.cond_acl[0].arn
}

resource "aws_cloudfront_distribution" "cdn_dyn_idx" {
  enabled    = true
  web_acl_id = aws_wafv2_web_acl.main[var.idx].arn
}

resource "aws_cloudfront_distribution" "cdn_splat" {
  enabled    = true
  web_acl_id = aws_wafv2_web_acl.main[*].arn
}
`
		_, resBad := scanHardeningSingle(t, "infra/waf_indexed_bad.tf", invalidIndexed)
		if got := countRule(resBad.ActiveFindings, policy.RuleHardeningWAF); got != 4 {
			t.Fatalf("expected 4 LATIS-HARD-001 findings for decoy/cond/dynamic-idx/splat WAF refs, got %d: %+v", got, resBad.ActiveFindings)
		}

		// B4 invariants: indexed data source ref and wrong attribute MUST NOT protect managed ALB.
		resB4 := scanner.EvaluateFiles("repo", map[string][]byte{
			"infra/alb.tf": []byte(`
resource "aws_lb" "public" {
  load_balancer_type = "application"
}
resource "aws_lb" "API" {
  load_balancer_type = "application"
}
`),
			"infra/waf.tf": []byte(`
resource "aws_wafv2_web_acl_association" "data_idx" {
  resource_arn = data.aws_lb.public[0].arn
  web_acl_arn  = aws_wafv2_web_acl.main[0].arn
}
resource "aws_wafv2_web_acl_association" "wrong_attr_idx" {
  resource_arn = aws_lb.public[0].id
  web_acl_arn  = aws_wafv2_web_acl.main[0].arn
}
resource "aws_wafv2_web_acl_association" "case_mismatch_idx" {
  resource_arn = aws_lb.api[0].arn
  web_acl_arn  = aws_wafv2_web_acl.main[0].arn
}
`),
		}, pol, nil, time.Now().UTC())
		if got := countRule(resB4.ActiveFindings, policy.RuleHardeningWAF); got != 2 {
			t.Fatalf("expected BOTH aws_lb.public and aws_lb.API to remain flagged (B4), got %d: %+v", got, resB4.ActiveFindings)
		}
		joined := resB4.ActiveFindings[0].Message + " | " + resB4.ActiveFindings[1].Message
		if !strings.Contains(joined, "aws_lb.public") || !strings.Contains(joined, "aws_lb.API") {
			t.Fatalf("expected findings for aws_lb.public and aws_lb.API, got %q", joined)
		}
	})
}
