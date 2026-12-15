package scanner_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/policy"
)

func TestHardeningAccessLoop4_B5_NotPrincipalAndCallerConditionKeys(t *testing.T) {
	t.Parallel()

	t.Run("cfn_yaml_and_json_allow_not_principal_flagged_no_credit", func(t *testing.T) {
		cfnYAML := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  BucketMapNotPrincipal:
    Type: AWS::S3::BucketPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            NotPrincipal:
              AWS:
                - "arn:aws:iam::123456789012:role/blocked"
            Action: "s3:GetObject"
            Resource: "arn:aws:s3:::corp/*"
  BucketStringNotPrincipal:
    Type: AWS::S3::BucketPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: allow
            NotPrincipal: "arn:aws:iam::123456789012:root"
            Action: "s3:GetObject"
            Resource: "arn:aws:s3:::corp/*"
  BucketSliceNotPrincipal:
    Type: AWS::S3::BucketPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            NotPrincipal:
              - "arn:aws:iam::123456789012:role/a"
            Action: "s3:GetObject"
            Resource: "arn:aws:s3:::corp/*"
`
		fp, res := scanHardeningSingle(t, "cfn/not_principal.yaml", cfnYAML)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 3 {
			t.Fatalf("expected 3 LATIS-HARD-002 findings for CFN Allow+NotPrincipal, got %d: %+v",
				countRule(res.ActiveFindings, policy.RuleHardeningAccess), res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected no strict auth credit for Allow+NotPrincipal, got %+v", fp.Hardening)
		}
		for _, f := range res.ActiveFindings {
			if !strings.Contains(f.Message, "NotPrincipal") || !strings.Contains(strings.ToLower(f.Message), "anonymous") {
				t.Fatalf("expected clear NotPrincipal anonymous-caller message, got %q", f.Message)
			}
		}

		cfnJSON := `{"AWSTemplateFormatVersion":"2010-09-09","Resources":{"BadBucket":{"Type":"AWS::S3::BucketPolicy","Properties":{"PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotPrincipal":{"AWS":"arn:aws:iam::123456789012:role/blocked"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::corp/*"}]}}}}}`
		fpJ, resJ := scanHardeningSingle(t, "cfn/not_principal.json", cfnJSON)
		if countRule(resJ.ActiveFindings, policy.RuleHardeningAccess) != 1 || fpJ.Hardening.HasStrictAuthOrMTLS || len(fpJ.Hardening.AuthControls) != 0 {
			t.Fatalf("expected 1 LATIS-HARD-002 finding and no credit for CFN JSON Allow+NotPrincipal, got findings=%+v state=%+v",
				resJ.ActiveFindings, fpJ.Hardening)
		}
	})

	t.Run("terraform_policy_doc_not_principals_default_and_explicit_allow", func(t *testing.T) {
		tf := `
data "aws_iam_policy_document" "default_allow_not_principals" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    not_principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::123456789012:role/blocked"]
    }
  }
}

data "aws_iam_policy_document" "explicit_allow_unresolved_not_principals" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    not_principals {
      type        = "AWS"
      identifiers = [aws_iam_role.blocked.arn]
    }
  }
}
`
		fp, res := scanHardeningSingle(t, "infra/not_principals.tf", tf)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 2 {
			t.Fatalf("expected 2 LATIS-HARD-002 findings for TF not_principals, got %d: %+v",
				countRule(res.ActiveFindings, policy.RuleHardeningAccess), res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected no strict auth credit for TF Allow+not_principals, got %+v", fp.Hardening)
		}
		for _, f := range res.ActiveFindings {
			if !strings.Contains(f.Message, "not_principals") || !strings.Contains(strings.ToLower(f.Message), "anonymous") {
				t.Fatalf("expected clear not_principals anonymous-caller message, got %q", f.Message)
			}
		}

		// Deny + not_principals / NotPrincipal is the safe AWS lockdown idiom and must NOT be flagged.
		tfDeny := `
data "aws_iam_policy_document" "deny_except_admin" {
  statement {
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = ["arn:aws:s3:::corp/*"]
    not_principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::123456789012:role/admin"]
    }
  }
}
`
		fpDeny, resDeny := scanHardeningSingle(t, "infra/deny_not_principals.tf", tfDeny)
		if len(resDeny.ActiveFindings) != 0 || !fpDeny.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected Deny+not_principals to pass with strict credit, got findings=%+v state=%+v",
				resDeny.ActiveFindings, fpDeny.Hardening)
		}
	})

	t.Run("standalone_username_and_principaltag_rejected_paired_with_org_accepted", func(t *testing.T) {
		tfWeak := `
data "aws_iam_policy_document" "standalone_username" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:username"
      values   = ["deploy"]
    }
  }
}

data "aws_iam_policy_document" "standalone_principal_tag" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalTag/env"
      values   = ["prod"]
    }
  }
}
`
		fpWeak, resWeak := scanHardeningSingle(t, "infra/weak_cond_keys.tf", tfWeak)
		if countRule(resWeak.ActiveFindings, policy.RuleHardeningAccess) != 2 || fpWeak.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected 2 LATIS-HARD-002 findings and HasStrictAuthOrMTLS=false for standalone aws:username / aws:PrincipalTag, got findings=%+v state=%+v",
				resWeak.ActiveFindings, fpWeak.Hardening)
		}

		cfnWeak := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  UsernameBucket:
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
                aws:username: "deploy"
  TagBucket:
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
                aws:PrincipalTag/env: "prod"
  TagWithIfExistsOrg:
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
                aws:PrincipalTag/env: "prod"
              StringEqualsIfExists:
                aws:PrincipalOrgID: "o-123456"
`
		fpCFNWeak, resCFNWeak := scanHardeningSingle(t, "cfn/weak_cond_keys.yaml", cfnWeak)
		if countRule(resCFNWeak.ActiveFindings, policy.RuleHardeningAccess) != 3 || fpCFNWeak.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected 3 LATIS-HARD-002 findings and HasStrictAuthOrMTLS=false for CFN weak caller keys, got findings=%+v state=%+v",
				resCFNWeak.ActiveFindings, fpCFNWeak.Hardening)
		}

		// Paired in the same statement with aws:PrincipalOrgID / aws:PrincipalAccount / exact aws:PrincipalArn -> accepted.
		tfPaired := `
data "aws_iam_policy_document" "tag_with_org" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalOrgID"
      values   = ["o-123456"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalTag/env"
      values   = ["prod"]
    }
  }
}

data "aws_iam_policy_document" "user_with_account" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalAccount"
      values   = ["123456789012"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:username"
      values   = ["deploy"]
    }
  }
}
`
		fpPaired, resPaired := scanHardeningSingle(t, "infra/paired_cond_keys.tf", tfPaired)
		if len(resPaired.ActiveFindings) != 0 || !fpPaired.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected paired aws:PrincipalOrgID/aws:PrincipalAccount + tag/username to pass, got findings=%+v state=%+v",
				resPaired.ActiveFindings, fpPaired.Hardening)
		}

		cfnPaired := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  ScopedBucket:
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
                aws:PrincipalOrgID: "o-123456"
                aws:PrincipalTag/env: "prod"
`
		fpCFNPaired, resCFNPaired := scanHardeningSingle(t, "cfn/paired_cond_keys.yaml", cfnPaired)
		if len(resCFNPaired.ActiveFindings) != 0 || !fpCFNPaired.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected CFN paired aws:PrincipalOrgID + aws:PrincipalTag/env to pass, got findings=%+v state=%+v",
				resCFNPaired.ActiveFindings, fpCFNPaired.Hardening)
		}
	})
}

func TestHardeningAccessLoop4_B6_CFNUnquotedProtoAndTFInterpolatedIAM(t *testing.T) {
	t.Parallel()

	t.Run("cfn_unquoted_yaml_and_json_numeric_ip_protocol_minus_one", func(t *testing.T) {
		cfnYAML := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  OpenAllV4:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: unquoted minus one v4
      SecurityGroupIngress:
        - IpProtocol: -1
          CidrIp: 0.0.0.0/0
  OpenAllV6:
    Type: AWS::EC2::SecurityGroupIngress
    Properties:
      IpProtocol: -1
      CidrIpv6: ::/0
`
		fpY, resY := scanHardeningSingle(t, "cfn/unquoted_proto.yaml", cfnYAML)
		if countRule(resY.ActiveFindings, policy.RuleHardeningAccess) != 2 || !fpY.Hardening.HasPermissiveIngress || fpY.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected 2 LATIS-HARD-002 findings for YAML unquoted IpProtocol: -1, got findings=%+v state=%+v",
				resY.ActiveFindings, fpY.Hardening)
		}

		cfnJSON := `{"AWSTemplateFormatVersion":"2010-09-09","Resources":{"OpenJSONV4":{"Type":"AWS::EC2::SecurityGroupIngress","Properties":{"IpProtocol":-1,"CidrIp":"0.0.0.0/0"}},"OpenJSONV6":{"Type":"AWS::EC2::SecurityGroupIngress","Properties":{"IpProtocol":-1,"CidrIpv6":"::/0"}}}}`
		fpJ, resJ := scanHardeningSingle(t, "cfn/numeric_proto.json", cfnJSON)
		if countRule(resJ.ActiveFindings, policy.RuleHardeningAccess) != 2 || !fpJ.Hardening.HasPermissiveIngress || fpJ.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected 2 LATIS-HARD-002 findings for JSON numeric IpProtocol: -1, got findings=%+v state=%+v",
				resJ.ActiveFindings, fpJ.Hardening)
		}
	})

	t.Run("terraform_heredoc_indented_heredoc_quoted_and_jsonencode_interpolations", func(t *testing.T) {
		tfHeredoc := `
resource "aws_s3_bucket_policy" "heredoc_public" {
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

resource "aws_s3_bucket_policy" "indented_heredoc_public" {
  bucket = aws_s3_bucket.data.id
  policy = <<-EOF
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

resource "aws_s3_bucket_policy" "unquoted_interp_heredoc" {
  bucket = aws_s3_bucket.data.id
  policy = <<-EOF
    {
      "Version": "2012-10-17",
      "Statement": [
        {
          "Effect": "Allow",
          "Principal": "*",
          "Action": "s3:GetObject",
          "Resource": ${jsonencode(var.bucket_arns)}
        }
      ]
    }
  EOF
}

resource "aws_iam_policy" "heredoc_admin_next_to_interp" {
  name = "mixed"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "${aws_s3_bucket.data.arn}/*"
    },
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    }
  ]
}
EOF
}

resource "aws_iam_role_policy" "quoted_interp_public" {
  name   = "quoted"
  role   = aws_iam_role.app.id
  policy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"${aws_s3_bucket.data.arn}/*\"}]}"
}

resource "aws_s3_bucket_policy" "jsonencode_interp_public" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.data.arn}/*"
      }
    ]
  })
}

resource "aws_iam_policy" "jsonencode_interp_admin" {
  name = "je-admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "${aws_s3_bucket.data.arn}/*"
      },
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}
`
		fp, res := scanHardeningSingle(t, "infra/interp_iam.tf", tfHeredoc)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 7 {
			t.Fatalf("expected 7 LATIS-HARD-002 findings across interpolated heredoc/quoted/jsonencode policies, got %d: %+v",
				countRule(res.ActiveFindings, policy.RuleHardeningAccess), res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected interpolated policies never to grant strict auth credit, got %+v", fp.Hardening)
		}

		// Opaque var-interpolated heredoc and jsonencode (unproven resource ARN) must emit 0 findings AND never grant strict credit.
		tfCleanInterp := `
resource "aws_iam_policy" "scoped_heredoc" {
  name = "scoped"
  policy = <<-EOF
    {
      "Version": "2012-10-17",
      "Statement": [
        {
          "Effect": "Allow",
          "Action": "s3:GetObject",
          "Resource": "${var.unverified_resource}"
        }
      ]
    }
  EOF
}

resource "aws_iam_policy" "scoped_jsonencode" {
  name = "scoped2"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "${var.unverified_resource}"
      }
    ]
  })
}
`
		fpClean, resClean := scanHardeningSingle(t, "infra/clean_interp_iam.tf", tfCleanInterp)
		if len(resClean.ActiveFindings) != 0 || fpClean.Hardening.HasStrictAuthOrMTLS || len(fpClean.Hardening.AuthControls) != 0 {
			t.Fatalf("expected clean interpolated IAM to have 0 findings and HasStrictAuthOrMTLS=false, got findings=%+v state=%+v",
				resClean.ActiveFindings, fpClean.Hardening)
		}
	})
}

func TestHardeningAccessLoop4_B7_GranularAuthControlKeys(t *testing.T) {
	t.Parallel()

	t.Run("nginx_distinct_keys_per_server_and_control_type", func(t *testing.T) {
		nginxBoth := `
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    server_name a.example.com;
    limit_req zone=api burst=20 nodelay;
    ssl_verify_client on;
  }
  server {
    listen 443 ssl;
    server_name b.example.com;
    limit_req zone=api burst=20 nodelay;
    auth_request /_auth;
  }
}
`
		fpBoth, resBoth := scanHardeningSingle(t, "nginx/multi.conf", nginxBoth)
		if countRule(resBoth.ActiveFindings, policy.RuleHardeningAccess) != 0 || !fpBoth.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected clean multi-server nginx, got findings=%+v state=%+v", resBoth.ActiveFindings, fpBoth.Hardening)
		}
		if !slices.Contains(fpBoth.Hardening.AuthControls, "nginx-verify-client:a.example.com@443") ||
			!slices.Contains(fpBoth.Hardening.AuthControls, "nginx-auth-request:b.example.com@443") {
			t.Fatalf("expected distinct nginx-verify-client and nginx-auth-request keys, got %v", fpBoth.Hardening.AuthControls)
		}

		// Removing ssl_verify_client on from server A removes its key while server B keeps its auth-request key.
		nginxRemoved := strings.Replace(nginxBoth, "    ssl_verify_client on;\n", "", 1)
		fpRem, _ := scanHardeningSingle(t, "nginx/multi.conf", nginxRemoved)
		if slices.Contains(fpRem.Hardening.AuthControls, "nginx-verify-client:a.example.com@443") {
			t.Fatalf("expected nginx-verify-client:a.example.com@443 to be removed, got %v", fpRem.Hardening.AuthControls)
		}
		if !slices.Contains(fpRem.Hardening.AuthControls, "nginx-auth-request:b.example.com@443") {
			t.Fatalf("expected nginx-auth-request:b.example.com@443 to remain, got %v", fpRem.Hardening.AuthControls)
		}
	})

	t.Run("istio_distinct_namespace_keys", func(t *testing.T) {
		istioMulti := `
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
  namespace: payments
spec:
  mtls:
    mode: STRICT
---
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: fallback-ns
spec:
  mtls:
    mode: STRICT
`
		fp, res := scanHardeningSingle(t, "mesh/peerauth.yaml", istioMulti)
		if len(res.ActiveFindings) != 0 || !fp.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected clean Istio PeerAuthentication docs, got findings=%+v state=%+v", res.ActiveFindings, fp.Hardening)
		}
		for _, want := range []string{
			"istio-strict:istio-system/default",
			"istio-strict:payments/default",
			"istio-strict:default/fallback-ns",
		} {
			if !slices.Contains(fp.Hardening.AuthControls, want) {
				t.Fatalf("expected AuthControls to contain %q, got %v", want, fp.Hardening.AuthControls)
			}
		}
	})

	t.Run("k8s_ingress_envoy_terraform_and_cfn_granular_keys", func(t *testing.T) {
		k8s := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api
  namespace: prod
  annotations:
    nginx.ingress.kubernetes.io/limit-rps: "10"
    nginx.ingress.kubernetes.io/auth-tls-secret: "prod/ca-secret"
    nginx.ingress.kubernetes.io/auth-tls-verify-client: "on"
spec:
  ingressClassName: nginx
  rules:
    - host: prod.example.com
      http:
        paths:
          - path: /admin
            pathType: Prefix
            backend:
              service: { name: api, port: { number: 8080 } }
`
		fpK, resK := scanHardeningSingle(t, "k8s/mtls-ingress.yaml", k8s)
		if countRule(resK.ActiveFindings, policy.RuleHardeningAccess) != 0 || !slices.Contains(fpK.Hardening.AuthControls, "k8s-ingress-mtls:prod/api") {
			t.Fatalf("expected k8s-ingress-mtls:prod/api, got findings=%+v controls=%v", resK.ActiveFindings, fpK.Hardening.AuthControls)
		}

		envoy := `
static_resources:
  listeners:
    - name: api_mtls
      address:
        socket_address: { address: 0.0.0.0, port_value: 8443 }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
    - name: api_jwt
      address:
        socket_address: { address: 0.0.0.0, port_value: 8080 }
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
                        idp:
                          issuer: https://issuer.example.com
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
`
		fpE, resE := scanHardeningSingle(t, "envoy/multi.yaml", envoy)
		if countRule(resE.ActiveFindings, policy.RuleHardeningAccess) != 0 ||
			!slices.Contains(fpE.Hardening.AuthControls, "envoy-mtls:api_mtls") ||
			!slices.Contains(fpE.Hardening.AuthControls, "envoy-jwt:api_jwt") {
			t.Fatalf("expected envoy-mtls:api_mtls and envoy-jwt:api_jwt, got findings=%+v controls=%v",
				resE.ActiveFindings, fpE.Hardening.AuthControls)
		}

		tf := `
resource "aws_security_group" "db" {
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
resource "google_compute_firewall" "redis" {
  source_ranges = ["10.20.0.0/16"]
  allow {
    protocol = "tcp"
    ports    = ["6379"]
  }
}
resource "azurerm_network_security_group" "nsg" {
  security_rule {
    name                   = "ssh"
    direction              = "Inbound"
    access                 = "Allow"
    source_address_prefix  = "10.10.0.0/16"
    destination_port_range = "22"
  }
}
resource "aws_iam_policy" "readonly" {
  name = "ro"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = ["arn:aws:s3:::corp/*"]
    }]
  })
}
`
		fpTF, resTF := scanHardeningSingle(t, "infra/controls.tf", tf)
		if len(resTF.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings, got %+v", resTF.ActiveFindings)
		}
		for _, want := range []string{
			"tf-sg-restricted:aws_security_group.db",
			"gcp-fw-restricted:redis",
			"azure-nsg-restricted:azurerm_network_security_group.nsg.ssh",
			"tf-iam-strict:aws_iam_policy.readonly",
		} {
			if !slices.Contains(fpTF.Hardening.AuthControls, want) {
				t.Fatalf("expected AuthControls to contain %q, got %v", want, fpTF.Hardening.AuthControls)
			}
		}

		cfn := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  GoodSG:
    Type: AWS::EC2::SecurityGroupIngress
    Properties:
      IpProtocol: tcp
      FromPort: 5432
      ToPort: 5432
      CidrIp: 10.0.0.0/8
  GoodIAM:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: ro
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: "s3:GetObject"
            Resource: "arn:aws:s3:::corp/*"
`
		fpCFN, resCFN := scanHardeningSingle(t, "cfn/controls.yaml", cfn)
		if len(resCFN.ActiveFindings) != 0 ||
			!slices.Contains(fpCFN.Hardening.AuthControls, "cfn-sg-restricted:GoodSG") ||
			!slices.Contains(fpCFN.Hardening.AuthControls, "cfn-iam-strict:GoodIAM") {
			t.Fatalf("expected cfn-sg-restricted:GoodSG and cfn-iam-strict:GoodIAM, got findings=%+v controls=%v",
				resCFN.ActiveFindings, fpCFN.Hardening.AuthControls)
		}
	})
}

func TestHardeningAccessLoop4_Nits_K8sNamespaceGCPICMPAndCFNIntrinsics(t *testing.T) {
	t.Parallel()

	t.Run("nit15a_k8s_ingress_and_istio_fingerprints_include_namespace", func(t *testing.T) {
		k8sMulti := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  namespace: staging
spec:
  ingressClassName: nginx
  rules:
    - host: staging.example.com
      http:
        paths:
          - path: /admin
            pathType: Prefix
            backend:
              service: { name: web, port: { number: 8080 } }
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  namespace: prod
spec:
  ingressClassName: nginx
  rules:
    - host: prod.example.com
      http:
        paths:
          - path: /admin
            pathType: Prefix
            backend:
              service: { name: web, port: { number: 8080 } }
`
		_, res := scanHardeningSingle(t, "k8s/ingresses.yaml", k8sMulti)
		var hardFindings []string
		for _, f := range res.ActiveFindings {
			if f.RuleID == policy.RuleHardeningAccess {
				hardFindings = append(hardFindings, string(f.Fingerprint))
			}
		}
		if len(hardFindings) != 2 {
			t.Fatalf("expected 2 LATIS-HARD-002 findings for staging/web and prod/web, got %d: %+v", len(hardFindings), res.ActiveFindings)
		}
		if hardFindings[0] == hardFindings[1] {
			t.Fatalf("expected distinct fingerprints for staging/web vs prod/web, got identical %q", hardFindings[0])
		}

		istioMulti := `
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: web
  namespace: staging
spec:
  mtls:
    mode: PERMISSIVE
---
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: web
  namespace: prod
spec:
  mtls:
    mode: PERMISSIVE
`
		_, resI := scanHardeningSingle(t, "mesh/permissive.yaml", istioMulti)
		var istioFPs []string
		for _, f := range resI.ActiveFindings {
			if f.RuleID == policy.RuleHardeningAccess {
				istioFPs = append(istioFPs, string(f.Fingerprint))
			}
		}
		if len(istioFPs) != 2 || istioFPs[0] == istioFPs[1] {
			t.Fatalf("expected 2 distinct Istio fingerprints for staging/web vs prod/web, got %+v", resI.ActiveFindings)
		}
	})

	t.Run("nit7_gcp_icmp_not_reported_as_all_ports", func(t *testing.T) {
		tfICMP := `
resource "google_compute_firewall" "allow_icmp" {
  name          = "allow-icmp"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "icmp"
  }
}

resource "google_compute_firewall" "allow_icmpv6" {
  name          = "allow-icmpv6"
  source_ranges = ["::/0"]
  allow {
    protocol = "ipv6-icmp"
  }
}
`
		fp, res := scanHardeningSingle(t, "infra/gcp_icmp.tf", tfICMP)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 0 {
			t.Fatalf("expected GCP icmp/ipv6-icmp not to be falsely flagged as all ports, got %+v", res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected 0.0.0.0/0 GCP icmp not to earn strict auth credit, got %+v", fp.Hardening)
		}

		// Mixed icmp + portless tcp must still flag tcp all ports.
		tfMixed := `
resource "google_compute_firewall" "mixed" {
  name          = "mixed"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "icmp"
  }
  allow {
    protocol = "tcp"
  }
}
`
		_, resMixed := scanHardeningSingle(t, "infra/gcp_mixed.tf", tfMixed)
		if countRule(resMixed.ActiveFindings, policy.RuleHardeningAccess) != 1 ||
			!strings.Contains(resMixed.ActiveFindings[0].Message, "protocol tcp") {
			t.Fatalf("expected mixed icmp+tcp firewall to still flag all ports (protocol tcp), got %+v", resMixed.ActiveFindings)
		}
	})

	t.Run("nit8_cfn_cidr_and_iam_intrinsics_never_grant_credit", func(t *testing.T) {
		cfnIntrinsics := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  RefSG:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: ref cidr
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: !Ref AllowedCidrParam
  SubSG:
    Type: AWS::EC2::SecurityGroupIngress
    Properties:
      IpProtocol: tcp
      FromPort: 5432
      ToPort: 5432
      CidrIp: !Sub "${VpcCidr}"
  ImportSG:
    Type: AWS::EC2::SecurityGroupIngress
    Properties:
      IpProtocol: tcp
      FromPort: 5432
      ToPort: 5432
      CidrIp: !ImportValue CorpCidr
  MixedStaticAndIntrinsicSG:
    Type: AWS::EC2::SecurityGroupIngress
    Properties:
      IpProtocol: tcp
      FromPort: 5432
      ToPort: 5432
      CidrIp: 10.0.0.0/8
      CidrIpv6: !Ref AllowedV6Param
  SubIAMPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: sub-pol
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: "s3:GetObject"
            Resource: !Sub "${OpaqueBucketArn}"
`
		fp, res := scanHardeningSingle(t, "cfn/intrinsics.yaml", cfnIntrinsics)
		if len(res.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings for unresolved CFN intrinsics, got %+v", res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected CFN !Ref/!Sub/!ImportValue intrinsics NEVER to grant strict auth credit, got %+v", fp.Hardening)
		}

		// CFN !Ref in aws:SourceIp Condition must NOT suppress Principal: "*" or earn credit.
		cfnRefCond := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  RefSourceIPBucket:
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
                aws:SourceIp: !Ref AllowedCidrParam
`
		fpCond, resCond := scanHardeningSingle(t, "cfn/ref_cond.yaml", cfnRefCond)
		if countRule(resCond.ActiveFindings, policy.RuleHardeningAccess) != 1 || fpCond.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected CFN !Ref in aws:SourceIp not to suppress Principal:\"*\" or earn credit, got findings=%+v state=%+v",
				resCond.ActiveFindings, fpCond.Hardening)
		}
	})
}
