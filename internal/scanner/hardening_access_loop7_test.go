package scanner_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningAccessLoop7_11_HeredocTemplateDirectiveOutsideJSONStrings(t *testing.T) {
	t.Parallel()

	t.Run("11_noop_and_conditional_directives_outside_json_strings_still_scan_wildcards", func(t *testing.T) {
		tf := `
resource "aws_s3_bucket_policy" "noop_if_false" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    %{if false}%{endif}
    {"Effect": "Allow", "Action": "*", "Resource": "*"}
  ]
}
EOF
}

resource "aws_s3_bucket_policy" "indented_strip_marker" {
  bucket = aws_s3_bucket.data.id
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      %{~ if false ~}%{~ endif ~}
      {"Effect": "Allow", "Action": "*", "Resource": "*"}
    ]
  }
  EOF
}

resource "aws_s3_bucket_policy" "conditional_sibling_before_wildcard" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    %{if var.x}{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::corp/*"},%{endif}
    {"Effect": "Allow", "Action": "*", "Resource": "*"}
  ]
}
EOF
}

resource "aws_s3_bucket_policy" "if_else_without_comma_between_branches" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    %{if var.x}
    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::corp/*"}
    %{else}
    {"Effect": "Allow", "Action": "*", "Resource": "*"}
    %{endif}
  ]
}
EOF
}

resource "aws_s3_bucket_policy" "for_loop_trailing_comma_after_wildcard" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": "*", "Resource": "*"},
    %{for b in var.buckets}
    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::${b}/*"},
    %{endfor}
  ]
}
EOF
}

resource "aws_s3_bucket_policy" "directive_in_json_value_position" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": "*",
    "Action": %{if var.x}"s3:GetObject"%{else}"s3:ListBucket"%{endif},
    "Resource": "arn:aws:s3:::corp/*"
  }]
}
EOF
}

resource "aws_s3_bucket_policy" "fallback_omit_fragment_directive" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    %{if var.x} broken_non_json_fragment %{endif}
    {"Effect": "Allow", "Action": "*", "Resource": "*"}
  ]
}
EOF
}
`
		fp, res := scanHardeningSingle(t, "infra/heredoc_dir_outside.tf", tf)
		if got := countRule(res.ActiveFindings, policy.RuleHardeningAccess); got != 7 {
			t.Fatalf("expected 7 LATIS-HARD-002 findings across heredoc directives outside JSON strings, got %d: %+v", got, res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected heredoc policies with template directives never to earn tf-iam-strict, got %+v", fp.Hardening)
		}
	})

	t.Run("11_scoped_heredoc_with_noop_directive_withholds_strict_credit", func(t *testing.T) {
		tf := `
resource "aws_s3_bucket_policy" "scoped_with_noop_directive" {
  bucket = aws_s3_bucket.data.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    %{if false}%{endif}
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::123456789012:role/app" },
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp/*"
    }
  ]
}
EOF
}
`
		fp, res := scanHardeningSingle(t, "infra/heredoc_dir_scoped.tf", tf)
		if len(res.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings on scoped heredoc with %%{if false}%%{endif}, got %+v", res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected %%{if false}%%{endif} directive to withhold tf-iam-strict credit, got %+v", fp.Hardening)
		}
	})
}

func TestHardeningAccessLoop7_12_WildcardEquivalentActionAndShortWildcardARN(t *testing.T) {
	t.Parallel()

	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("12_tf_jsonencode_and_data_doc_catch_double_star_and_short_arn_wildcards", func(t *testing.T) {
		tfVuln := `
resource "aws_iam_policy" "double_star" {
  name = "double-star"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "**"
      Resource = "**"
    }]
  })
}

resource "aws_iam_policy" "star_colon_double_star_and_arn_star" {
  name = "star-colon-double-star"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*:**"
      Resource = "arn:*"
    }]
  })
}

resource "aws_iam_policy" "action_star_q_and_arn_aws_s3_star" {
  name = "star-q-s3"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*?"
      Resource = "arn:aws:s3:*"
    }]
  })
}

data "aws_iam_policy_document" "doc_star_colon_double_star" {
  statement {
    effect    = "Allow"
    actions   = ["*:**"]
    resources = ["arn:aws:*"]
  }
}
`
		fp, res := scanHardeningSingle(t, "infra/wild_equiv.tf", tfVuln)
		if got := countRule(res.ActiveFindings, policy.RuleHardeningAccess); got != 4 {
			t.Fatalf("expected 4 LATIS-HARD-002 findings for wildcard-equivalent Action/Resource, got %d: %+v", got, res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected wildcard-equivalent policies never to earn strict IAM credit, got %+v", fp.Hardening)
		}
	})

	t.Run("12_non_arn_static_and_service_wildcard_arn_star_withhold_credit", func(t *testing.T) {
		tfNoCredit := `
resource "aws_iam_policy" "s3_star_arn_star" {
  name = "s3-star-arn-star"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:*"
      Resource = "arn:*"
    }]
  })
}

resource "aws_iam_policy" "non_arn_resource" {
  name = "non-arn"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:GetObject"
      Resource = "not-an-arn"
    }]
  })
}

data "aws_iam_policy_document" "doc_non_arn" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["not-an-arn"]
  }
}
`
		fp, res := scanHardeningSingle(t, "infra/non_arn.tf", tfNoCredit)
		if len(res.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings on scoped action with non-ARN/short-ARN resource, got %+v", res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected s3:* + arn:* and static non-arn resources to withhold tf-iam-strict credit, got %+v", fp.Hardening)
		}

		// Verify remediation rejects replacing Action: "*", Resource: "*" with Action: "s3:*", Resource: "arn:*".
		baseTF := `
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
		badFixTF := strings.Replace(strings.Replace(baseTF, `Action   = "*"`, `Action   = "s3:*"`, 1), `Resource = "*"`, `Resource = "arn:*"`, 1)
		if msg := scanner.VerifyFileRemediation("infra/app.tf", []byte(baseTF), []byte(badFixTF), []model.RuleID{policy.RuleHardeningAccess}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to REJECT replacing wildcard policy with s3:* + arn:*")
		}

		// Regression check: known scoped TF resource ARN placeholder still earns strict credit.
		tfScopedRef := `
resource "aws_iam_policy" "scoped_ref" {
  name = "scoped-ref"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:GetObject"
      Resource = aws_s3_bucket.data.arn
    }]
  })
}
`
		fpRef, resRef := scanHardeningSingle(t, "infra/scoped_ref.tf", tfScopedRef)
		if len(resRef.ActiveFindings) != 0 || !slices.Contains(fpRef.Hardening.AuthControls, "tf-iam-strict:aws_iam_policy.scoped_ref") {
			t.Fatalf("expected scoped TF resource ARN ref to keep earning tf-iam-strict, got findings=%+v hardening=%+v", resRef.ActiveFindings, fpRef.Hardening)
		}
	})

	t.Run("12_cfn_double_star_and_arn_star_caught_and_withhold_credit", func(t *testing.T) {
		cfnVuln := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  DoubleStarPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: double-star
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: "**"
            Resource: "**"
  ArnStarPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: arn-star
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: "*"
            Resource: "arn:*"
  S3ArnStarPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: s3-arn-star
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: "s3:*"
            Resource: "arn:aws:*"
`
		fp, res := scanHardeningSingle(t, "cfn/iam_wild_equiv.yaml", cfnVuln)
		if got := countRule(res.ActiveFindings, policy.RuleHardeningAccess); got != 2 {
			t.Fatalf("expected 2 LATIS-HARD-002 findings in CFN wildcard-equivalent policies, got %d: %+v", got, res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected CFN s3:* + arn:aws:* to withhold cfn-iam-strict credit, got %+v", fp.Hardening)
		}
	})
}

func TestHardeningAccessLoop7_13_NginxFragmentChildDisable(t *testing.T) {
	t.Parallel()

	t.Run("13_fragment_auth_basic_off_and_auth_request_off_revoke_global_credit", func(t *testing.T) {
		fragBasicOff := `
auth_basic "Admin";
auth_basic_user_file /etc/nginx/.htpasswd;
location / {
    auth_basic off;
    proxy_pass http://app;
}
`
		fpBasic, resBasic := scanHardeningSingle(t, "nginx/conf.d/auth_basic_off.conf", fragBasicOff)
		if len(resBasic.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings on non-sensitive location fragment, got %+v", resBasic.ActiveFindings)
		}
		if fpBasic.Hardening.HasStrictAuthOrMTLS || len(fpBasic.Hardening.AuthControls) != 0 {
			t.Fatalf("expected fragment auth_basic with child location { auth_basic off; } to revoke nginx-auth-basic:global, got %+v", fpBasic.Hardening)
		}

		fragReqOff := `
auth_request /auth;
location / {
    auth_request off;
    proxy_pass http://app;
}
`
		fpReq, _ := scanHardeningSingle(t, "nginx/conf.d/auth_req_off.conf", fragReqOff)
		if fpReq.Hardening.HasStrictAuthOrMTLS || len(fpReq.Hardening.AuthControls) != 0 {
			t.Fatalf("expected fragment auth_request with child location { auth_request off; } to revoke nginx-auth-request:global, got %+v", fpReq.Hardening)
		}

		fragSatisfyAny := `
auth_basic "Admin";
auth_basic_user_file /etc/nginx/.htpasswd;
location / {
    satisfy any;
    allow all;
    proxy_pass http://app;
}
`
		fpSat, _ := scanHardeningSingle(t, "nginx/conf.d/auth_sat_any.conf", fragSatisfyAny)
		if fpSat.Hardening.HasStrictAuthOrMTLS || len(fpSat.Hardening.AuthControls) != 0 {
			t.Fatalf("expected fragment auth_basic with child satisfy any + allow all to revoke nginx-auth-basic:global, got %+v", fpSat.Hardening)
		}

		fragStrict := `
auth_basic "Admin";
auth_basic_user_file /etc/nginx/.htpasswd;
location /api {
    proxy_pass http://app;
}
`
		fpOK, _ := scanHardeningSingle(t, "nginx/conf.d/auth_ok.conf", fragStrict)
		if !slices.Contains(fpOK.Hardening.AuthControls, "nginx-auth-basic:global") {
			t.Fatalf("expected intact fragment auth_basic to retain nginx-auth-basic:global, got %+v", fpOK.Hardening)
		}
	})
}

func TestHardeningAccessLoop7_14_EnvoyJWTAndExtAuthzBypasses(t *testing.T) {
	t.Parallel()

	t.Run("14_all_jwt_and_ext_authz_bypasses_earn_zero_credit", func(t *testing.T) {
		envoyBypasses := `
static_resources:
  listeners:
    - name: bypass1_unreferenced_reqmap_no_route_config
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
                        auth0: { issuer: "https://auth.example.com/" }
                      requirement_map:
                        unused: { provider_name: auth0 }
                  - name: envoy.filters.http.router
    - name: bypass1b_reqmap_route_missing_reqname
      address: { socket_address: { address: 127.0.0.1, port_value: 8082 } }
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
                        - match: { prefix: "/protected" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.jwt_authn:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                              requirement_name: api_req
                        - match: { prefix: "/unprotected" }
                          route: { cluster: app }
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        auth0: { issuer: "https://auth.example.com/" }
                      requirement_map:
                        api_req: { provider_name: auth0 }
                  - name: envoy.filters.http.router
    - name: bypass2a_empty_prefix_and_decoy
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
                      providers:
                        auth0: { issuer: "https://auth.example.com/" }
                      rules:
                        - match: { prefix: "" }
                        - match: { prefix: "/_decoy" }
                          requires: { provider_name: auth0 }
                  - name: envoy.filters.http.router
    - name: bypass2b_case_sensitive_catchall_shadow
      address: { socket_address: { address: 127.0.0.1, port_value: 8084 } }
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
                        auth0: { issuer: "https://auth.example.com/" }
                      rules:
                        - match: { prefix: "/", case_sensitive: false }
                        - match: { prefix: "/" }
                          requires: { provider_name: auth0 }
                  - name: envoy.filters.http.router
    - name: bypass2c_safe_regex_catchall_shadow
      address: { socket_address: { address: 127.0.0.1, port_value: 8085 } }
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
                        auth0: { issuer: "https://auth.example.com/" }
                      rules:
                        - match: { safe_regex: { google_re2: {}, regex: ".*" } }
                        - match: { prefix: "/" }
                          requires: { provider_name: auth0 }
                  - name: envoy.filters.http.router
    - name: bypass2d_decoy_only_rule
      address: { socket_address: { address: 127.0.0.1, port_value: 8086 } }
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
                        auth0: { issuer: "https://auth.example.com/" }
                      rules:
                        - match: { prefix: "/_decoy" }
                          requires: { provider_name: auth0 }
                  - name: envoy.filters.http.router
    - name: bypass3a_weighted_clusters_jwt_disabled
      address: { socket_address: { address: 127.0.0.1, port_value: 8087 } }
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
                          route:
                            weighted_clusters:
                              clusters:
                                - name: c1
                                  weight: 50
                                  typed_per_filter_config:
                                    envoy.filters.http.jwt_authn:
                                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                                      disabled: true
                                - name: c2
                                  weight: 50
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        auth0: { issuer: "https://auth.example.com/" }
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: auth0 }
                  - name: envoy.filters.http.router
    - name: bypass3b_weighted_clusters_typedstruct_ext_authz_disabled
      address: { socket_address: { address: 127.0.0.1, port_value: 8088 } }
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
                          route:
                            weighted_clusters:
                              clusters:
                                - name: c1
                                  weight: 100
                                  typed_per_filter_config:
                                    envoy.filters.http.ext_authz:
                                      "@type": type.googleapis.com/xds.type.v3.TypedStruct
                                      type_url: type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                                      value:
                                        disabled: true
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      grpc_service:
                        envoy_grpc: { cluster_name: authz }
                  - name: envoy.filters.http.router
    - name: bypass4_empty_per_route_cannot_clear_parent_disable
      address: { socket_address: { address: 127.0.0.1, port_value: 8089 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  typed_per_filter_config:
                    envoy.filters.http.jwt_authn:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                      disabled: true
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.jwt_authn:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        auth0: { issuer: "https://auth.example.com/" }
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: auth0 }
                  - name: envoy.filters.http.router
    - name: bypass4b_empty_filter_config_cannot_clear_parent_disable
      address: { socket_address: { address: 127.0.0.1, port_value: 8090 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  typed_per_filter_config:
                    envoy.filters.http.ext_authz:
                      "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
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
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      grpc_service:
                        envoy_grpc: { cluster_name: authz }
                  - name: envoy.filters.http.router
    - name: bypass5_post_router_jwt_and_ext_authz
      address: { socket_address: { address: 127.0.0.1, port_value: 8091 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        auth0: { issuer: "https://auth.example.com/" }
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: auth0 }
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      grpc_service:
                        envoy_grpc: { cluster_name: authz }
`
		fp, _ := scanHardeningSingle(t, "envoy/loop7_bypasses.yaml", envoyBypasses)
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected all 11 Envoy jwt_authn/ext_authz bypasses to earn 0 auth controls, got %+v", fp.Hardening)
		}
	})

	t.Run("14_duplicate_typed_per_filter_config_key_fails_closed", func(t *testing.T) {
		envoyDup := `
static_resources:
  listeners:
    - name: dup_pfc
      address: { socket_address: { address: 127.0.0.1, port_value: 8092 } }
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
                              requirement_name: api_req
                            envoy.filters.http.jwt_authn:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                              disabled: true
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        auth0: { issuer: "https://auth.example.com/" }
                      requirement_map:
                        api_req: { provider_name: auth0 }
                  - name: envoy.filters.http.router
`
		fp, _ := scanHardeningSingle(t, "envoy/loop7_dup_pfc.yaml", envoyDup)
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected duplicate typed_per_filter_config key to fail closed, got %+v", fp.Hardening)
		}
	})

	t.Run("14_valid_referenced_reqmap_and_enforcing_rules_earn_credit", func(t *testing.T) {
		envoyValid := `
static_resources:
  listeners:
    - name: valid_reqmap_all_routes
      address: { socket_address: { address: 127.0.0.1, port_value: 8093 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      typed_per_filter_config:
                        envoy.filters.http.jwt_authn:
                          "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                          requirement_name: api_req
                      routes:
                        - match: { prefix: "/" }
                          route:
                            weighted_clusters:
                              clusters:
                                - name: c_zero_disabled
                                  weight: 0
                                  typed_per_filter_config:
                                    envoy.filters.http.jwt_authn:
                                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                                      disabled: true
                                - name: c_live
                                  weight: 100
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        auth0: { issuer: "https://auth.example.com/" }
                      requirement_map:
                        api_req: { provider_name: auth0 }
                  - name: envoy.filters.http.router
    - name: valid_safe_regex_catchall
      address: { socket_address: { address: 127.0.0.1, port_value: 8094 } }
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
                        auth0: { issuer: "https://auth.example.com/" }
                      rules:
                        - match: { prefix: "/healthz" }
                        - match: { safe_regex: { google_re2: {}, regex: "^/.*$" } }
                          requires: { provider_name: auth0 }
                  - name: envoy.filters.http.router
    - name: valid_explicit_child_reenable
      address: { socket_address: { address: 127.0.0.1, port_value: 8095 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  typed_per_filter_config:
                    envoy.filters.http.jwt_authn:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                      disabled: true
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.jwt_authn:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                              requirement_name: api_req
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        auth0: { issuer: "https://auth.example.com/" }
                      requirement_map:
                        api_req: { provider_name: auth0 }
                  - name: envoy.filters.http.router
`
		fp, res := scanHardeningSingle(t, "envoy/loop7_valid.yaml", envoyValid)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 0 {
			t.Fatalf("expected 0 findings on valid Envoy jwt_authn configs, got %+v", res.ActiveFindings)
		}
		for _, want := range []string{
			"envoy-jwt:valid_reqmap_all_routes",
			"envoy-jwt:valid_safe_regex_catchall",
			"envoy-jwt:valid_explicit_child_reenable",
		} {
			if !slices.Contains(fp.Hardening.AuthControls, want) {
				t.Fatalf("expected AuthControls to contain %q, got %v", want, fp.Hardening.AuthControls)
			}
		}
	})
}

func TestHardeningAccessLoop7_15_TFDynamicUnquotedIterator(t *testing.T) {
	t.Parallel()

	t.Run("15_unquoted_iterator_on_iam_statement_nested_principals_and_sg_ingress", func(t *testing.T) {
		tfVuln := `
locals {
  iam_stmts = [
    {
      actions   = ["*"]
      resources = ["*"]
    }
  ]
  principal_stmts = [
    {
      actions    = ["s3:GetObject"]
      resources  = ["arn:aws:s3:::corp/*"]
      principals = ["*"]
    }
  ]
  sg_rules = [
    {
      port  = 22
      cidrs = ["0.0.0.0/0"]
    }
  ]
}

data "aws_iam_policy_document" "dyn_stmt_unquoted_iter" {
  dynamic "statement" {
    for_each = local.iam_stmts
    iterator = st
    content {
      effect    = "Allow"
      actions   = st.value.actions
      resources = st.value.resources
    }
  }
}

data "aws_iam_policy_document" "dyn_nested_principals_unquoted_iter" {
  dynamic "statement" {
    for_each = local.principal_stmts
    iterator = st
    content {
      effect    = "Allow"
      actions   = st.value.actions
      resources = st.value.resources
      dynamic "principals" {
        for_each = st.value.principals
        iterator = p
        content {
          type        = "AWS"
          identifiers = [p.value]
        }
      }
    }
  }
}

resource "aws_security_group" "dyn_ingress_unquoted_iter" {
  name = "dyn-unquoted"
  dynamic "ingress" {
    for_each = local.sg_rules
    iterator = r
    content {
      from_port   = r.value.port
      to_port     = r.value.port
      protocol    = "tcp"
      cidr_blocks = r.value.cidrs
    }
  }
}
`
		fp, res := scanHardeningSingle(t, "infra/dyn_unquoted_iter.tf", tfVuln)
		if got := countRule(res.ActiveFindings, policy.RuleHardeningAccess); got != 3 {
			t.Fatalf("expected 3 LATIS-HARD-002 findings across unquoted iterator dynamic blocks, got %d: %+v", got, res.ActiveFindings)
		}
		if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
			t.Fatalf("expected vulnerable unquoted-iterator blocks never to earn auth credit, got %+v", fp.Hardening)
		}

		// Positive check: strict dynamic blocks with unquoted iterator earn strict controls.
		tfStrict := `
locals {
  strict_stmts = [
    {
      actions   = ["s3:GetObject"]
      resources = ["arn:aws:s3:::corp/*"]
    }
  ]
  strict_sg_rules = [
    {
      port  = 22
      cidrs = ["10.0.0.0/8"]
    }
  ]
}

data "aws_iam_policy_document" "strict_iter" {
  dynamic "statement" {
    for_each = local.strict_stmts
    iterator = st
    content {
      effect    = "Allow"
      actions   = st.value.actions
      resources = st.value.resources
    }
  }
}

resource "aws_security_group" "strict_sg_iter" {
  name = "strict-sg"
  dynamic "ingress" {
    for_each = local.strict_sg_rules
    iterator = r
    content {
      from_port   = r.value.port
      to_port     = r.value.port
      protocol    = "tcp"
      cidr_blocks = r.value.cidrs
    }
  }
}
`
		fpStrict, resStrict := scanHardeningSingle(t, "infra/dyn_unquoted_strict.tf", tfStrict)
		if len(resStrict.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings on strict unquoted-iterator blocks, got %+v", resStrict.ActiveFindings)
		}
		for _, want := range []string{
			"tf-iam-strict:data.aws_iam_policy_document.strict_iter",
			"tf-sg-restricted:aws_security_group.strict_sg_iter",
		} {
			if !slices.Contains(fpStrict.Hardening.AuthControls, want) {
				t.Fatalf("expected AuthControls to contain %q, got %v", want, fpStrict.Hardening.AuthControls)
			}
		}
	})
}

func TestHardeningAccessLoop7_19_AWSIAMRoleDynamicInlinePolicy(t *testing.T) {
	t.Parallel()

	t.Run("19_static_for_each_with_unquoted_iterator_detects_jsonencode_and_heredoc_wildcards", func(t *testing.T) {
		tf := `
resource "aws_iam_role" "app_jsonencode" {
  name = "app-jsonencode"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  dynamic "inline_policy" {
    for_each = { admin = "*" }
    iterator = pol
    content {
      name = pol.key
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [{
          Effect   = "Allow"
          Action   = pol.value
          Resource = "*"
        }]
      })
    }
  }
}

resource "aws_iam_role" "app_heredoc" {
  name = "app-heredoc"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  dynamic "inline_policy" {
    for_each = { admin = "*" }
    iterator = pol
    content {
      name = pol.key
      policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "${pol.value}",
    "Resource": "*"
  }]
}
EOF
    }
  }
}
`
		_, res := scanHardeningSingle(t, "infra/role_dyn_inline_static.tf", tf)
		if got := countRule(res.ActiveFindings, policy.RuleHardeningAccess); got != 2 {
			t.Fatalf("expected 2 LATIS-HARD-002 findings from aws_iam_role dynamic inline_policy, got %d: %+v", got, res.ActiveFindings)
		}
	})

	t.Run("19_unresolved_for_each_scans_static_wildcards_and_withholds_role_strict_credit", func(t *testing.T) {
		tfUnresWild := `
resource "aws_iam_role" "unres_wild" {
  name = "unres-wild"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  dynamic "inline_policy" {
    for_each = var.extra_policies
    content {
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
}
`
		fpWild, resWild := scanHardeningSingle(t, "infra/role_dyn_inline_unres_wild.tf", tfUnresWild)
		if got := countRule(resWild.ActiveFindings, policy.RuleHardeningAccess); got != 1 {
			t.Fatalf("expected 1 LATIS-HARD-002 finding from unresolved dynamic inline_policy static wildcard, got %d: %+v", got, resWild.ActiveFindings)
		}
		if fpWild.Hardening.HasStrictAuthOrMTLS || len(fpWild.Hardening.AuthControls) != 0 {
			t.Fatalf("expected unresolved dynamic inline_policy to withhold tf-iam-strict across aws_iam_role, got %+v", fpWild.Hardening)
		}

		// Even with fully dynamic content.policy (no static wildcard), unresolved for_each must withhold tf-iam-strict on aws_iam_role!
		tfUnresOpaque := `
resource "aws_iam_role" "unres_opaque" {
  name = "unres-opaque"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  dynamic "inline_policy" {
    for_each = var.extra_policies
    content {
      name   = inline_policy.key
      policy = inline_policy.value
    }
  }
}
`
		fpOpaque, resOpaque := scanHardeningSingle(t, "infra/role_dyn_inline_unres_opaque.tf", tfUnresOpaque)
		if len(resOpaque.ActiveFindings) != 0 {
			t.Fatalf("expected 0 static findings on opaque dynamic inline_policy, got %+v", resOpaque.ActiveFindings)
		}
		if fpOpaque.Hardening.HasStrictAuthOrMTLS || len(fpOpaque.Hardening.AuthControls) != 0 {
			t.Fatalf("expected unresolved dynamic inline_policy to withhold assume_role_policy tf-iam-strict credit, got %+v", fpOpaque.Hardening)
		}
	})

	t.Run("19_static_strict_dynamic_inline_policy_earns_credit", func(t *testing.T) {
		tfStrict := `
resource "aws_iam_role" "strict_dyn" {
  name = "strict-dyn"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  dynamic "inline_policy" {
    for_each = { reader = "arn:aws:s3:::corp/*" }
    iterator = pol
    content {
      name = pol.key
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [{
          Effect   = "Allow"
          Action   = "s3:GetObject"
          Resource = pol.value
        }]
      })
    }
  }
}
`
		fpStrict, resStrict := scanHardeningSingle(t, "infra/role_dyn_inline_strict.tf", tfStrict)
		if len(resStrict.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings on strict aws_iam_role dynamic inline_policy, got %+v", resStrict.ActiveFindings)
		}
		for _, want := range []string{
			"tf-iam-strict:aws_iam_role.strict_dyn.assume_role_policy",
			"tf-iam-strict:aws_iam_role.strict_dyn.inline_policy.dynamic[0].reader",
		} {
			if !slices.Contains(fpStrict.Hardening.AuthControls, want) {
				t.Fatalf("expected AuthControls to contain %q, got %v", want, fpStrict.Hardening.AuthControls)
			}
		}
	})
}
