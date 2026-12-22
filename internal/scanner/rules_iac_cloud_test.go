package scanner_test

import (
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func mustPolicy(t *testing.T, name string) policy.Policy {
	t.Helper()
	pol, err := policy.Default(name)
	if err != nil {
		t.Fatalf("policy.Default(%q): %v", name, err)
	}
	return pol
}

func TestCloudTLSTerraformResources(t *testing.T) {
	t.Parallel()
	hybrid := mustPolicy(t, "nsa-hybrid-2026")

	cases := []struct {
		name         string
		tf           string
		wantFindings int
		wantRule     model.RuleID
		wantTLS13    bool
		wantHybrid   bool
		wantAssets   int
		wantExempted bool
	}{
		// aws_alb_listener (alias of aws_lb_listener)
		{
			name: "aws_alb_listener_weak",
			tf: `resource "aws_alb_listener" "https" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-2016-08"
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_alb_listener_omitted_default",
			tf: `resource "aws_alb_listener" "https" {
  protocol = "HTTPS"
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_alb_listener_pqc",
			tf: `resource "aws_alb_listener" "https" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}`,
			wantHybrid: true,
			wantAssets: 1,
		},
		{
			name: "aws_alb_listener_count_zero_no_positive",
			tf: `resource "aws_alb_listener" "https" {
  count      = 0
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}`,
		},

		// aws_cloudfront_distribution
		{
			name: "aws_cloudfront_tls12_weak",
			tf: `resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    minimum_protocol_version = "TLSv1.2_2021"
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_cloudfront_tls11_weak",
			tf: `resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    minimum_protocol_version = "TLSv1.1_2016"
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_cloudfront_omitted_min_protocol",
			tf: `resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    cloudfront_default_certificate = true
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_cloudfront_omitted_viewer_certificate",
			tf: `resource "aws_cloudfront_distribution" "cdn" {
  enabled = true
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_cloudfront_tls13_ok",
			tf: `resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    minimum_protocol_version = "TLSv1.3_2025"
  }
}`,
			wantTLS13:  true,
			wantAssets: 1,
		},
		{
			name: "aws_cloudfront_pqc_ok",
			tf: `resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    minimum_protocol_version = "TLSv1.3-PQ-2025"
  }
}`,
			wantTLS13:  true,
			wantHybrid: true,
			wantAssets: 1,
		},
		{
			name: "aws_cloudfront_count_zero_no_positive",
			tf: `resource "aws_cloudfront_distribution" "cdn" {
  count = 0
  viewer_certificate {
    minimum_protocol_version = "TLSv1.3_2025"
  }
}`,
		},
		{
			name: "aws_cloudfront_syntax_error_no_positive",
			tf: `resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    minimum_protocol_version = "TLSv1.3_2025"
  }
  broken = [
}`,
		},

		// aws_api_gateway_domain_name
		{
			name: "aws_apigw_v1_tls12_weak",
			tf: `resource "aws_api_gateway_domain_name" "api" {
  domain_name     = "api.example.com"
  security_policy = "TLS_1_2"
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_apigw_v1_omitted_default",
			tf: `resource "aws_api_gateway_domain_name" "api" {
  domain_name = "api.example.com"
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_apigw_v1_tls13_1_2_2021_weak",
			tf: `resource "aws_api_gateway_domain_name" "api" {
  domain_name     = "api.example.com"
  security_policy = "SecurityPolicy_TLS13_1_2_2021_06"
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_apigw_v1_tls13_1_2_res_weak",
			tf: `resource "aws_api_gateway_domain_name" "api" {
  domain_name     = "api.example.com"
  security_policy = "SecurityPolicy_TLS13_1_2_Res_2021_06"
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_apigw_v1_tls13_1_2_pfs_weak",
			tf: `resource "aws_api_gateway_domain_name" "api" {
  domain_name     = "api.example.com"
  security_policy = "SecurityPolicy_TLS13_1_2_PFS_2025_09"
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_apigw_v1_tls13_ok",
			tf: `resource "aws_api_gateway_domain_name" "api" {
  domain_name     = "api.example.com"
  security_policy = "SecurityPolicy_TLS13_1_3_2025_09"
}`,
			wantTLS13:  true,
			wantAssets: 1,
		},
		{
			name: "aws_apigw_v1_tls13_2025_edge_ok",
			tf: `resource "aws_api_gateway_domain_name" "api" {
  domain_name     = "api.example.com"
  security_policy = "SecurityPolicy_TLS13_2025_EDGE"
}`,
			wantTLS13:  true,
			wantAssets: 1,
		},
		{
			name: "aws_apigw_v1_tls13_1_2_pq_ok",
			tf: `resource "aws_api_gateway_domain_name" "api" {
  domain_name     = "api.example.com"
  security_policy = "SecurityPolicy_TLS13_1_2_PQ_2025_09"
}`,
			wantTLS13:  true,
			wantHybrid: true,
			wantAssets: 1,
		},
		{
			name: "aws_apigw_v1_pqc_ok",
			tf: `resource "aws_api_gateway_domain_name" "api" {
  domain_name     = "api.example.com"
  security_policy = "SecurityPolicy_TLS13_1_3_PQ_2025_09"
}`,
			wantTLS13:  true,
			wantHybrid: true,
			wantAssets: 1,
		},
		{
			name: "aws_apigw_v1_count_zero_no_positive",
			tf: `resource "aws_api_gateway_domain_name" "api" {
  count           = 0
  domain_name     = "api.example.com"
  security_policy = "SecurityPolicy_TLS13_1_3_PQ_2025_09"
}`,
		},

		// aws_apigatewayv2_domain_name
		{
			name: "aws_apigw_v2_tls12_weak",
			tf: `resource "aws_apigatewayv2_domain_name" "api" {
  domain_name = "api.example.com"
  domain_name_configuration {
    security_policy = "TLS_1_2"
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_apigw_v2_omitted_security_policy",
			tf: `resource "aws_apigatewayv2_domain_name" "api" {
  domain_name = "api.example.com"
  domain_name_configuration {
    endpoint_type = "REGIONAL"
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_apigw_v2_pqc_ok",
			tf: `resource "aws_apigatewayv2_domain_name" "api" {
  domain_name = "api.example.com"
  domain_name_configuration {
    security_policy = "SecurityPolicy_TLS13_1_3_PQ_2025_09"
  }
}`,
			wantTLS13:  true,
			wantHybrid: true,
			wantAssets: 1,
		},
		{
			name: "aws_apigw_v2_count_zero_no_positive",
			tf: `resource "aws_apigatewayv2_domain_name" "api" {
  count       = 0
  domain_name = "api.example.com"
  domain_name_configuration {
    security_policy = "SecurityPolicy_TLS13_1_3_PQ_2025_09"
  }
}`,
		},

		// aws_transfer_server
		{
			name: "aws_transfer_server_legacy_2024",
			tf: `resource "aws_transfer_server" "sftp" {
  security_policy_name = "TransferSecurityPolicy-2024-01"
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_transfer_server_omitted_default",
			tf: `resource "aws_transfer_server" "sftp" {
  identity_provider_type = "SERVICE_MANAGED"
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_transfer_server_pqc_pq_token",
			tf: `resource "aws_transfer_server" "sftp" {
  security_policy_name = "TransferSecurityPolicy-2025-03-PQ"
}`,
			wantTLS13:  true,
			wantHybrid: true,
			wantAssets: 1,
		},
		{
			name: "aws_transfer_server_pqc_mlkem_token",
			tf: `resource "aws_transfer_server" "sftp" {
  security_policy_name = "TransferSecurityPolicy-2025-MLKEM"
}`,
			wantTLS13:  true,
			wantHybrid: true,
			wantAssets: 1,
		},
		{
			name: "aws_transfer_server_count_zero_no_positive",
			tf: `resource "aws_transfer_server" "sftp" {
  count                = 0
  security_policy_name = "TransferSecurityPolicy-2025-03-PQ"
}`,
		},

		// aws_opensearch_domain
		{
			name: "aws_opensearch_tls12_weak",
			tf: `resource "aws_opensearch_domain" "search" {
  domain_name = "logs"
  domain_endpoint_options {
    enforce_https       = true
    tls_security_policy = "Policy-Min-TLS-1-2-2019-07"
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_opensearch_omitted_default",
			tf: `resource "aws_opensearch_domain" "search" {
  domain_name = "logs"
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_opensearch_tls13_ok",
			tf: `resource "aws_opensearch_domain" "search" {
  domain_name = "logs"
  domain_endpoint_options {
    tls_security_policy = "Policy-Min-TLS-1-3-2025-09"
  }
}`,
			wantTLS13:  true,
			wantAssets: 1,
		},
		{
			name: "aws_opensearch_pqc_ok",
			tf: `resource "aws_opensearch_domain" "search" {
  domain_name = "logs"
  domain_endpoint_options {
    tls_security_policy = "Policy-Min-TLS-1-3-PQ-2025-09"
  }
}`,
			wantTLS13:  true,
			wantHybrid: true,
			wantAssets: 1,
		},
		{
			name: "aws_opensearch_count_zero_no_positive",
			tf: `resource "aws_opensearch_domain" "search" {
  count       = 0
  domain_name = "logs"
  domain_endpoint_options {
    tls_security_policy = "Policy-Min-TLS-1-3-PQ-2025-09"
  }
}`,
		},

		// azurerm_application_gateway
		{
			name: "azure_appgw_tls12_weak",
			tf: `resource "azurerm_application_gateway" "gw" {
  ssl_policy {
    policy_type          = "Custom"
    min_protocol_version = "TLSv1_2"
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "azure_appgw_predefined_2022_without_tls13_weak",
			tf: `resource "azurerm_application_gateway" "gw" {
  ssl_policy {
    policy_type = "Predefined"
    policy_name = "AppGwSslPolicy20220101S"
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "azure_appgw_predefined_2017_with_tls13_still_weak",
			tf: `resource "azurerm_application_gateway" "gw" {
  ssl_policy {
    policy_name          = "AppGwSslPolicy20170401S"
    min_protocol_version = "TLSv1_3"
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "azure_appgw_omitted_ssl_policy",
			tf: `resource "azurerm_application_gateway" "gw" {
  name = "prod-gw"
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "azure_appgw_2022s_plus_tls13_ok",
			tf: `resource "azurerm_application_gateway" "gw" {
  ssl_policy {
    policy_name          = "AppGwSslPolicy20220101S"
    min_protocol_version = "TLSv1_3"
  }
}`,
			wantTLS13:  true,
			wantAssets: 1,
		},
		{
			name: "azure_appgw_pqc_ok",
			tf: `resource "azurerm_application_gateway" "gw" {
  ssl_policy {
    policy_name = "AppGwSslPolicy20250901-PQ"
  }
}`,
			wantTLS13:  true,
			wantHybrid: true,
			wantAssets: 1,
		},
		{
			name: "azure_appgw_count_zero_no_positive",
			tf: `resource "azurerm_application_gateway" "gw" {
  count = 0
  ssl_policy {
    min_protocol_version = "TLSv1_3"
  }
}`,
		},

		// azurerm_cdn_frontdoor_custom_domain
		{
			name: "azure_frontdoor_tls12_weak",
			tf: `resource "azurerm_cdn_frontdoor_custom_domain" "cdn" {
  tls {
    minimum_tls_version = "TLS12"
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "azure_frontdoor_omitted_tls",
			tf: `resource "azurerm_cdn_frontdoor_custom_domain" "cdn" {
  host_name = "cdn.example.com"
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "azure_frontdoor_tls13_ok",
			tf: `resource "azurerm_cdn_frontdoor_custom_domain" "cdn" {
  tls {
    minimum_tls_version = "TLS13"
  }
}`,
			wantTLS13:  true,
			wantAssets: 1,
		},
		{
			name: "azure_frontdoor_count_zero_no_positive",
			tf: `resource "azurerm_cdn_frontdoor_custom_domain" "cdn" {
  count = 0
  tls {
    minimum_tls_version = "TLS13"
  }
}`,
		},

		// google_compute_ssl_policy
		{
			name: "gcp_ssl_policy_tls12_weak",
			tf: `resource "google_compute_ssl_policy" "edge" {
  name            = "edge-policy"
  min_tls_version = "TLS_1_2"
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "gcp_ssl_policy_omitted_default",
			tf: `resource "google_compute_ssl_policy" "edge" {
  name = "edge-policy"
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "gcp_ssl_policy_tls13_ok",
			tf: `resource "google_compute_ssl_policy" "edge" {
  name            = "edge-policy"
  min_tls_version = "TLS_1_3"
}`,
			wantTLS13:  true,
			wantAssets: 1,
		},
		{
			name: "gcp_ssl_policy_pqc_ok",
			tf: `resource "google_compute_ssl_policy" "edge" {
  name            = "edge-policy"
  min_tls_version = "TLS_1_3_PQ"
}`,
			wantTLS13:  true,
			wantHybrid: true,
			wantAssets: 1,
		},
		{
			name: "gcp_ssl_policy_count_zero_no_positive",
			tf: `resource "google_compute_ssl_policy" "edge" {
  count           = 0
  name            = "edge-policy"
  min_tls_version = "TLS_1_3"
}`,
		},
		{
			name: "gcp_ssl_policy_syntax_error_no_positive",
			tf: `resource "google_compute_ssl_policy" "edge" {
  min_tls_version = "TLS_1_3"
  bad = [
}`,
		},
		{
			name: "gcp_ssl_policy_inline_exemption",
			tf: `resource "google_compute_ssl_policy" "edge" {
  min_tls_version = "TLS_1_2" # latis-exempt: legacy partner client
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
			wantExempted: true,
		},

		// P1-2: Duplicate attributes must not drop earlier weak findings
		{
			name: "azure_appgw_duplicate_min_protocol_weak_then_strong",
			tf: `resource "azurerm_application_gateway" "gw" {
  ssl_policy {
    policy_type          = "CustomV2"
    min_protocol_version = "TLSv1_2"
    min_protocol_version = "TLSv1_3"
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "azure_appgw_duplicate_policy_name_weak_then_pq",
			tf: `resource "azurerm_application_gateway" "gw" {
  ssl_policy {
    policy_name = "AppGwSslPolicy20170401S"
    policy_name = "AppGwSslPolicy20250901-PQ"
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},

		// P2-4: Explicit empty/whitespace string TLS policy attributes emit LATIS-IAC-001
		{
			name: "aws_cloudfront_empty_min_protocol",
			tf: `resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    minimum_protocol_version = ""
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_cloudfront_whitespace_min_protocol",
			tf: `resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    minimum_protocol_version = "   "
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_apigw_v1_empty_security_policy",
			tf: `resource "aws_api_gateway_domain_name" "api" {
  domain_name     = "api.example.com"
  security_policy = ""
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_apigw_v2_empty_security_policy",
			tf: `resource "aws_apigatewayv2_domain_name" "api" {
  domain_name = "api.example.com"
  domain_name_configuration {
    security_policy = ""
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_transfer_empty_security_policy_name",
			tf: `resource "aws_transfer_server" "sftp" {
  security_policy_name = ""
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "aws_opensearch_empty_tls_security_policy",
			tf: `resource "aws_opensearch_domain" "search" {
  domain_name = "logs"
  domain_endpoint_options {
    tls_security_policy = ""
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "azure_appgw_empty_min_protocol",
			tf: `resource "azurerm_application_gateway" "gw" {
  ssl_policy {
    min_protocol_version = ""
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "azure_frontdoor_empty_minimum_tls_version",
			tf: `resource "azurerm_cdn_frontdoor_custom_domain" "cdn" {
  tls {
    minimum_tls_version = ""
  }
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
		{
			name: "gcp_ssl_policy_empty_min_tls_version",
			tf: `resource "google_compute_ssl_policy" "edge" {
  name            = "edge-policy"
  min_tls_version = ""
}`,
			wantFindings: 1,
			wantRule:     policy.RuleIaCWeak,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes("infra/main.tf", []byte(tc.tf), hybrid, &assets)
			if len(fp.Findings) != tc.wantFindings {
				t.Fatalf("got %d findings (%+v), want %d", len(fp.Findings), fp.Findings, tc.wantFindings)
			}
			if tc.wantFindings > 0 {
				if fp.Findings[0].RuleID != tc.wantRule {
					t.Errorf("got rule %s, want %s", fp.Findings[0].RuleID, tc.wantRule)
				}
				if fp.Findings[0].Posture != model.PostureQuantumVulnerable {
					t.Errorf("got posture %s, want %s", fp.Findings[0].Posture, model.PostureQuantumVulnerable)
				}
				if fp.Findings[0].Exempted != tc.wantExempted {
					t.Errorf("got exempted=%v, want %v", fp.Findings[0].Exempted, tc.wantExempted)
				}
			}
			if fp.TLS.HasTLS13 != tc.wantTLS13 {
				t.Errorf("HasTLS13=%v, want %v", fp.TLS.HasTLS13, tc.wantTLS13)
			}
			if fp.TLS.HasHybridKEX != tc.wantHybrid {
				t.Errorf("HasHybridKEX=%v, want %v", fp.TLS.HasHybridKEX, tc.wantHybrid)
			}
			if len(assets) != tc.wantAssets {
				t.Errorf("got %d assets (%+v), want %d", len(assets), assets, tc.wantAssets)
			}
		})
	}
}

func TestCloudFormationAWSCloudTLSResources(t *testing.T) {
	t.Parallel()
	hybrid := mustPolicy(t, "nsa-hybrid-2026")

	cases := []struct {
		name         string
		path         string
		body         string
		wantFindings int
		wantTLS13    bool
		wantHybrid   bool
		wantAssets   int
	}{
		// CloudFront YAML
		{
			name: "cfn_yaml_cloudfront_weak",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        ViewerCertificate:
          MinimumProtocolVersion: TLSv1.2_2021
`,
			wantFindings: 1,
		},
		{
			name: "cfn_yaml_cloudfront_omitted",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
`,
			wantFindings: 1,
		},
		{
			name: "cfn_yaml_cloudfront_tls13_ok",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        ViewerCertificate:
          MinimumProtocolVersion: TLSv1.3_2025
`,
			wantTLS13:  true,
			wantAssets: 1,
		},
		{
			name: "cfn_yaml_cloudfront_condition_never_no_positive",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Conditions:
  Never: !Equals [a, b]
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Condition: Never
    Properties:
      DistributionConfig:
        ViewerCertificate:
          MinimumProtocolVersion: TLSv1.3_2025
`,
		},
		{
			name: "cfn_yaml_cloudfront_condition_never_weak_still_flags",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Conditions:
  Never: !Equals [a, b]
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Condition: Never
    Properties:
      DistributionConfig:
        ViewerCertificate:
          MinimumProtocolVersion: TLSv1.2_2021
`,
			wantFindings: 1,
		},

		// CloudFront JSON
		{
			name: "cfn_json_cloudfront_weak",
			path: "infra/cfn.json",
			body: `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "CDN": {
      "Type": "AWS::CloudFront::Distribution",
      "Properties": {
        "DistributionConfig": {
          "ViewerCertificate": {
            "MinimumProtocolVersion": "TLSv1.2_2021"
          }
        }
      }
    }
  }
}`,
			wantFindings: 1,
		},
		{
			name: "cfn_json_cloudfront_pqc_ok",
			path: "infra/cfn.json",
			body: `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "CDN": {
      "Type": "AWS::CloudFront::Distribution",
      "Properties": {
        "DistributionConfig": {
          "ViewerCertificate": {
            "MinimumProtocolVersion": "TLSv1.3-PQ-2025"
          }
        }
      }
    }
  }
}`,
			wantTLS13:  true,
			wantHybrid: true,
			wantAssets: 1,
		},
		{
			name: "cfn_json_cloudfront_condition_never_no_positive",
			path: "infra/cfn.json",
			body: `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Conditions": { "Never": { "Fn::Equals": ["a", "b"] } },
  "Resources": {
    "CDN": {
      "Type": "AWS::CloudFront::Distribution",
      "Condition": "Never",
      "Properties": {
        "ViewerCertificate": {
          "MinimumProtocolVersion": "TLSv1.3_2025"
        }
      }
    }
  }
}`,
		},

		// ApiGateway v1 YAML & JSON
		{
			name: "cfn_yaml_apigw_v1_weak",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  ApiDomain:
    Type: AWS::ApiGateway::DomainName
    Properties:
      DomainName: api.example.com
      SecurityPolicy: TLS_1_2
`,
			wantFindings: 1,
		},
		{
			name: "cfn_yaml_apigw_v1_omitted",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  ApiDomain:
    Type: AWS::ApiGateway::DomainName
    Properties:
      DomainName: api.example.com
`,
			wantFindings: 1,
		},
		{
			name: "cfn_json_apigw_v1_pqc_ok",
			path: "infra/cfn.json",
			body: `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "ApiDomain": {
      "Type": "AWS::ApiGateway::DomainName",
      "Properties": {
        "DomainName": "api.example.com",
        "SecurityPolicy": "SecurityPolicy_TLS13_1_3_PQ_2025_09"
      }
    }
  }
}`,
			wantTLS13:  true,
			wantHybrid: true,
			wantAssets: 1,
		},

		// ApiGatewayV2 YAML & JSON
		{
			name: "cfn_yaml_apigw_v2_weak",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  HttpDomain:
    Type: AWS::ApiGatewayV2::DomainName
    Properties:
      DomainName: http.example.com
      DomainNameConfigurations:
        - EndpointType: REGIONAL
          SecurityPolicy: TLS_1_2
`,
			wantFindings: 1,
		},
		{
			name: "cfn_yaml_apigw_v2_omitted_policy",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  HttpDomain:
    Type: AWS::ApiGatewayV2::DomainName
    Properties:
      DomainName: http.example.com
      DomainNameConfigurations:
        - EndpointType: REGIONAL
`,
			wantFindings: 1,
		},
		{
			name: "cfn_json_apigw_v2_pqc_ok",
			path: "infra/cfn.json",
			body: `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "HttpDomain": {
      "Type": "AWS::ApiGatewayV2::DomainName",
      "Properties": {
        "DomainName": "http.example.com",
        "DomainNameConfigurations": [
          {
            "EndpointType": "REGIONAL",
            "SecurityPolicy": "SecurityPolicy_TLS13_1_3_PQ_2025_09"
          }
        ]
      }
    }
  }
}`,
			wantTLS13:  true,
			wantHybrid: true,
			wantAssets: 1,
		},
		{
			name: "cfn_json_apigw_v2_condition_never_no_positive",
			path: "infra/cfn.json",
			body: `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Conditions": { "Never": { "Fn::Equals": ["x", "y"] } },
  "Resources": {
    "HttpDomain": {
      "Type": "AWS::ApiGatewayV2::DomainName",
      "Condition": "Never",
      "Properties": {
        "DomainNameConfigurations": [
          { "SecurityPolicy": "SecurityPolicy_TLS13_1_3_PQ_2025_09" }
        ]
      }
    }
  }
}`,
		},

		// Transfer Server YAML & JSON
		{
			name: "cfn_yaml_transfer_legacy_weak",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  SftpServer:
    Type: AWS::Transfer::Server
    Properties:
      SecurityPolicyName: TransferSecurityPolicy-2024-01
`,
			wantFindings: 1,
		},
		{
			name: "cfn_yaml_transfer_omitted_default",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  SftpServer:
    Type: AWS::Transfer::Server
    Properties:
      IdentityProviderType: SERVICE_MANAGED
`,
			wantFindings: 1,
		},
		{
			name: "cfn_yaml_transfer_pqc_ok",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  SftpServer:
    Type: AWS::Transfer::Server
    Properties:
      SecurityPolicyName: TransferSecurityPolicy-2025-03-PQ
`,
			wantTLS13:  true,
			wantHybrid: true,
			wantAssets: 1,
		},
		{
			name: "cfn_json_transfer_pqc_ok",
			path: "infra/cfn.json",
			body: `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "SftpServer": {
      "Type": "AWS::Transfer::Server",
      "Properties": {
        "SecurityPolicyName": "TransferSecurityPolicy-2025-03-PQ"
      }
    }
  }
}`,
			wantTLS13:  true,
			wantHybrid: true,
			wantAssets: 1,
		},
		{
			name: "cfn_yaml_transfer_condition_never_no_positive",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Conditions:
  Never: !Equals [a, b]
Resources:
  SftpServer:
    Type: AWS::Transfer::Server
    Condition: Never
    Properties:
      SecurityPolicyName: TransferSecurityPolicy-2025-03-PQ
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes(tc.path, []byte(tc.body), hybrid, &assets)
			if len(fp.Findings) != tc.wantFindings {
				t.Fatalf("got %d findings (%+v), want %d", len(fp.Findings), fp.Findings, tc.wantFindings)
			}
			if tc.wantFindings > 0 && fp.Findings[0].RuleID != policy.RuleIaCWeak {
				t.Errorf("got rule %s, want %s", fp.Findings[0].RuleID, policy.RuleIaCWeak)
			}
			if fp.TLS.HasTLS13 != tc.wantTLS13 {
				t.Errorf("HasTLS13=%v, want %v", fp.TLS.HasTLS13, tc.wantTLS13)
			}
			if fp.TLS.HasHybridKEX != tc.wantHybrid {
				t.Errorf("HasHybridKEX=%v, want %v", fp.TLS.HasHybridKEX, tc.wantHybrid)
			}
			if len(assets) != tc.wantAssets {
				t.Errorf("got %d assets (%+v), want %d", len(assets), assets, tc.wantAssets)
			}
		})
	}
}

func TestCloudAsymmetricTerraformResourcesAcrossProfiles(t *testing.T) {
	t.Parallel()
	hybrid := mustPolicy(t, "nsa-hybrid-2026")
	cnsa := mustPolicy(t, "cnsa-2.0")

	type profileExpect struct {
		findings int
		posture  model.Posture
		assets   int
	}

	cases := []struct {
		name   string
		tf     string
		hybrid profileExpect
		cnsa   profileExpect
	}{
		// AWS ACM certificate
		{
			name: "aws_acm_rsa2048_weak",
			tf: `resource "aws_acm_certificate" "cert" {
  domain_name   = "example.com"
  key_algorithm = "RSA_2048"
}`,
			hybrid: profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "aws_acm_omitted_defaults_rsa2048",
			tf: `resource "aws_acm_certificate" "cert" {
  domain_name = "example.com"
}`,
			hybrid: profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "aws_acm_imported_cert_not_flagged_for_omitted_key_algorithm",
			tf: `resource "aws_acm_certificate" "imported" {
  private_key      = "redacted"
  certificate_body = "redacted"
}`,
			hybrid: profileExpect{findings: 0, assets: 0},
			cnsa:   profileExpect{findings: 0, assets: 0},
		},
		{
			name: "aws_acm_p256_weak",
			tf: `resource "aws_acm_certificate" "cert" {
  domain_name   = "example.com"
  key_algorithm = "EC_prime256v1"
}`,
			hybrid: profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "aws_acm_p384_stopgap",
			tf: `resource "aws_acm_certificate" "cert" {
  domain_name   = "example.com"
  key_algorithm = "EC_secp384r1"
}`,
			hybrid: profileExpect{findings: 0, posture: model.PostureStopgap, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "aws_acm_rsa3072_count_zero_no_positive",
			tf: `resource "aws_acm_certificate" "cert" {
  count         = 0
  domain_name   = "example.com"
  key_algorithm = "RSA_3072"
}`,
			hybrid: profileExpect{findings: 0, assets: 0},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},

		// AWS ACM PCA
		{
			name: "aws_acmpca_rsa2048_weak",
			tf: `resource "aws_acmpca_certificate_authority" "ca" {
  certificate_authority_configuration {
    key_algorithm     = "RSA_2048"
    signing_algorithm = "SHA256WITHRSA"
  }
}`,
			hybrid: profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "aws_acmpca_rsa4096_stopgap",
			tf: `resource "aws_acmpca_certificate_authority" "ca" {
  certificate_authority_configuration {
    key_algorithm     = "RSA_4096"
    signing_algorithm = "SHA512WITHRSA"
  }
}`,
			hybrid: profileExpect{findings: 0, posture: model.PostureStopgap, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},

		// Azure Key Vault Key
		{
			name: "azure_kv_rsa2048_weak",
			tf: `resource "azurerm_key_vault_key" "k" {
  name     = "rsa-key"
  key_type = "RSA"
  key_size = 2048
}`,
			hybrid: profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "azure_kv_rsa_hsm_3072_stopgap",
			tf: `resource "azurerm_key_vault_key" "k" {
  name     = "rsa-hsm"
  key_type = "RSA-HSM"
  key_size = 3072
}`,
			hybrid: profileExpect{findings: 0, posture: model.PostureStopgap, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "azure_kv_ec_p256k_weak",
			tf: `resource "azurerm_key_vault_key" "k" {
  name     = "ec-key"
  key_type = "EC"
  curve    = "P-256K"
}`,
			hybrid: profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "azure_kv_ec_hsm_p384_stopgap",
			tf: `resource "azurerm_key_vault_key" "k" {
  name     = "ec-hsm"
  key_type = "EC-HSM"
  curve    = "P-384"
}`,
			hybrid: profileExpect{findings: 0, posture: model.PostureStopgap, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "azure_kv_ec_omitted_curve_defaults_p256",
			tf: `resource "azurerm_key_vault_key" "k" {
  name     = "ec-default"
  key_type = "EC"
}`,
			hybrid: profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "azure_kv_count_zero_no_positive",
			tf: `resource "azurerm_key_vault_key" "k" {
  count    = 0
  name     = "ec-hsm"
  key_type = "EC-HSM"
  curve    = "P-384"
}`,
			hybrid: profileExpect{findings: 0, assets: 0},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},

		// GCP Cloud KMS Crypto Key
		{
			name: "gcp_kms_rsa2048_weak",
			tf: `resource "google_kms_crypto_key" "k" {
  name = "sign-key"
  version_template {
    algorithm = "RSA_SIGN_PSS_2048_SHA256"
  }
}`,
			hybrid: profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "gcp_kms_rsa_decrypt_2048_weak",
			tf: `resource "google_kms_crypto_key" "k" {
  name = "dec-key"
  version_template {
    algorithm = "RSA_DECRYPT_OAEP_2048_SHA256"
  }
}`,
			hybrid: profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "gcp_kms_ec_p256_weak",
			tf: `resource "google_kms_crypto_key" "k" {
  name = "ec-key"
  version_template {
    algorithm = "EC_SIGN_P256_SHA256"
  }
}`,
			hybrid: profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "gcp_kms_ed25519_weak",
			tf: `resource "google_kms_crypto_key" "k" {
  name = "ed-key"
  version_template {
    algorithm = "EC_SIGN_ED25519"
  }
}`,
			hybrid: profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "gcp_kms_p384_stopgap",
			tf: `resource "google_kms_crypto_key" "k" {
  name = "ec-384"
  version_template {
    algorithm = "EC_SIGN_P384_SHA384"
  }
}`,
			hybrid: profileExpect{findings: 0, posture: model.PostureStopgap, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "gcp_kms_mldsa65_pqc_hybrid_only",
			tf: `resource "google_kms_crypto_key" "k" {
  name = "pq-65"
  version_template {
    algorithm = "PQ_SIGN_ML_DSA_65"
  }
}`,
			hybrid: profileExpect{findings: 0, posture: model.PosturePQCReady, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureStopgap, assets: 1},
		},
		{
			name: "gcp_kms_mldsa87_pqc_both_profiles",
			tf: `resource "google_kms_crypto_key" "k" {
  name = "pq-87"
  version_template {
    algorithm = "PQ_SIGN_ML_DSA_87"
  }
}`,
			hybrid: profileExpect{findings: 0, posture: model.PosturePQCReady, assets: 1},
			cnsa:   profileExpect{findings: 0, posture: model.PosturePQCReady, assets: 1},
		},
		{
			name: "gcp_kms_slh_dsa_256_pqc_both_profiles",
			tf: `resource "google_kms_crypto_key" "k" {
  name = "pq-slh"
  version_template {
    algorithm = "PQ_SIGN_SLH_DSA_SHA2_256S"
  }
}`,
			hybrid: profileExpect{findings: 0, posture: model.PosturePQCReady, assets: 1},
			cnsa:   profileExpect{findings: 0, posture: model.PosturePQCReady, assets: 1},
		},
		{
			name: "gcp_kms_mldsa87_count_zero_no_positive",
			tf: `resource "google_kms_crypto_key" "k" {
  count = 0
  name  = "pq-87"
  version_template {
    algorithm = "PQ_SIGN_ML_DSA_87"
  }
}`,
			hybrid: profileExpect{findings: 0, assets: 0},
			cnsa:   profileExpect{findings: 0, assets: 0},
		},
		{
			name: "gcp_kms_mldsa87_syntax_error_no_positive",
			tf: `resource "google_kms_crypto_key" "k" {
  version_template {
    algorithm = "PQ_SIGN_ML_DSA_87"
  }
  broken = [
}`,
			hybrid: profileExpect{findings: 0, assets: 0},
			cnsa:   profileExpect{findings: 0, assets: 0},
		},

		// GCP PrivateCA Certificate Authority
		{
			name: "gcp_privateca_rsa2048_weak",
			tf: `resource "google_privateca_certificate_authority" "ca" {
  key_spec {
    algorithm = "RSA_PKCS1_2048_SHA256"
  }
}`,
			hybrid: profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "gcp_privateca_ec_p256_weak",
			tf: `resource "google_privateca_certificate_authority" "ca" {
  key_spec {
    algorithm = "EC_P256_SHA256"
  }
}`,
			hybrid: profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "gcp_privateca_ec_p384_stopgap",
			tf: `resource "google_privateca_certificate_authority" "ca" {
  key_spec {
    algorithm = "EC_P384_SHA384"
  }
}`,
			hybrid: profileExpect{findings: 0, posture: model.PostureStopgap, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "gcp_privateca_rsa4096_stopgap",
			tf: `resource "google_privateca_certificate_authority" "ca" {
  key_spec {
    algorithm = "RSA_PSS_4096_SHA256"
  }
}`,
			hybrid: profileExpect{findings: 0, posture: model.PostureStopgap, assets: 1},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
		{
			name: "gcp_privateca_count_zero_no_positive",
			tf: `resource "google_privateca_certificate_authority" "ca" {
  count = 0
  key_spec {
    algorithm = "EC_P384_SHA384"
  }
}`,
			hybrid: profileExpect{findings: 0, assets: 0},
			cnsa:   profileExpect{findings: 1, posture: model.PostureQuantumVulnerable, assets: 1},
		},
	}

	check := func(t *testing.T, profName string, pol policy.Policy, tf string, want profileExpect) {
		t.Helper()
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("infra/keys.tf", []byte(tf), pol, &assets)
		if len(fp.Findings) != want.findings {
			t.Fatalf("[%s] got %d findings (%+v), want %d", profName, len(fp.Findings), fp.Findings, want.findings)
		}
		if want.findings > 0 {
			if fp.Findings[0].RuleID != policy.RuleAsymWeak {
				t.Errorf("[%s] got rule %s, want %s", profName, fp.Findings[0].RuleID, policy.RuleAsymWeak)
			}
			if fp.Findings[0].Posture != want.posture {
				t.Errorf("[%s] got finding posture %s, want %s", profName, fp.Findings[0].Posture, want.posture)
			}
		}
		if len(assets) != want.assets {
			t.Fatalf("[%s] got %d assets (%+v), want %d", profName, len(assets), assets, want.assets)
		}
		if want.assets > 0 && want.posture != "" && assets[0].Posture != want.posture {
			t.Errorf("[%s] got asset posture %s, want %s", profName, assets[0].Posture, want.posture)
		}
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			check(t, "nsa-hybrid-2026", hybrid, tc.tf, tc.hybrid)
			check(t, "cnsa-2.0", cnsa, tc.tf, tc.cnsa)
		})
	}
}

func TestCloudFormationEmptyTLSPoliciesEmitWeakFinding(t *testing.T) {
	t.Parallel()
	hybrid := mustPolicy(t, "nsa-hybrid-2026")

	cases := []struct {
		name string
		path string
		body string
	}{
		{
			name: "cfn_yaml_cloudfront_empty",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        ViewerCertificate:
          MinimumProtocolVersion: ""
`,
		},
		{
			name: "cfn_json_cloudfront_empty",
			path: "infra/cfn.json",
			body: `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "CDN": {
      "Type": "AWS::CloudFront::Distribution",
      "Properties": {
        "DistributionConfig": {
          "ViewerCertificate": {
            "MinimumProtocolVersion": "   "
          }
        }
      }
    }
  }
}`,
		},
		{
			name: "cfn_yaml_apigw_v1_empty",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  ApiDomain:
    Type: AWS::ApiGateway::DomainName
    Properties:
      DomainName: api.example.com
      SecurityPolicy: ""
`,
		},
		{
			name: "cfn_json_apigw_v1_empty",
			path: "infra/cfn.json",
			body: `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "ApiDomain": {
      "Type": "AWS::ApiGateway::DomainName",
      "Properties": {
        "DomainName": "api.example.com",
        "SecurityPolicy": ""
      }
    }
  }
}`,
		},
		{
			name: "cfn_yaml_apigw_v2_empty",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  HttpDomain:
    Type: AWS::ApiGatewayV2::DomainName
    Properties:
      DomainName: http.example.com
      DomainNameConfigurations:
        - EndpointType: REGIONAL
          SecurityPolicy: ""
`,
		},
		{
			name: "cfn_json_apigw_v2_empty",
			path: "infra/cfn.json",
			body: `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "HttpDomain": {
      "Type": "AWS::ApiGatewayV2::DomainName",
      "Properties": {
        "DomainName": "http.example.com",
        "DomainNameConfigurations": [
          { "EndpointType": "REGIONAL", "SecurityPolicy": "" }
        ]
      }
    }
  }
}`,
		},
		{
			name: "cfn_yaml_transfer_empty",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  SftpServer:
    Type: AWS::Transfer::Server
    Properties:
      SecurityPolicyName: ""
`,
		},
		{
			name: "cfn_json_transfer_empty",
			path: "infra/cfn.json",
			body: `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "SftpServer": {
      "Type": "AWS::Transfer::Server",
      "Properties": {
        "SecurityPolicyName": ""
      }
    }
  }
}`,
		},
		{
			name: "cfn_yaml_apigw_v1_tls13_1_2_weak",
			path: "infra/cfn.yaml",
			body: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  ApiDomain:
    Type: AWS::ApiGateway::DomainName
    Properties:
      DomainName: api.example.com
      SecurityPolicy: SecurityPolicy_TLS13_1_2_2021_06
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes(tc.path, []byte(tc.body), hybrid, &assets)
			if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleIaCWeak {
				t.Fatalf("got findings %+v, want 1 %s finding", fp.Findings, policy.RuleIaCWeak)
			}
			if len(assets) != 0 {
				t.Fatalf("got %d assets (%+v), want 0", len(assets), assets)
			}
		})
	}
}

func TestAzureKeyVaultDuplicateAttributesDoNotDropWeakFindings(t *testing.T) {
	t.Parallel()
	hybrid := mustPolicy(t, "nsa-hybrid-2026")

	cases := []struct {
		name string
		tf   string
	}{
		{
			name: "duplicate_key_size_weak_then_strong",
			tf: `resource "azurerm_key_vault_key" "k" {
  name     = "rsa-key"
  key_type = "RSA"
  key_size = 2048
  key_size = 3072
}`,
		},
		{
			name: "duplicate_curve_weak_then_strong",
			tf: `resource "azurerm_key_vault_key" "k" {
  name     = "ec-key"
  key_type = "EC"
  curve    = "P-256"
  curve    = "P-384"
}`,
		},
		{
			name: "duplicate_key_type_weak_then_symmetric",
			tf: `resource "azurerm_key_vault_key" "k" {
  name     = "mixed-key"
  key_type = "RSA"
  key_type = "OCT"
  key_size = 2048
}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes("infra/keys.tf", []byte(tc.tf), hybrid, &assets)
			if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleAsymWeak {
				t.Fatalf("got findings %+v, want 1 %s finding", fp.Findings, policy.RuleAsymWeak)
			}
			for _, a := range assets {
				if hybrid.IsCompliantPosture(a.Posture) {
					t.Fatalf("duplicate-attribute block must not emit compliant asset, got %+v", a)
				}
			}
		})
	}
}

func TestAzureAppGatewayRemediationHintValidSyntax(t *testing.T) {
	t.Parallel()
	hybrid := mustPolicy(t, "nsa-hybrid-2026")
	inputs := []string{
		`resource "azurerm_application_gateway" "gw" {
  name = "prod-gw"
}`,
		`resource "azurerm_application_gateway" "gw" {
  ssl_policy {
    policy_type          = "Custom"
    min_protocol_version = "TLSv1_2"
  }
}`,
	}
	for i, tf := range inputs {
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("infra/appgw.tf", []byte(tf), hybrid, &assets)
		if len(fp.Findings) != 1 {
			t.Fatalf("case %d: got %d findings, want 1", i, len(fp.Findings))
		}
		rem := fp.Findings[0].Remediation
		if strings.Contains(rem, "AppGwSslPolicy20220101S") {
			t.Errorf("case %d: remediation must not combine min_protocol_version with AppGwSslPolicy20220101S: %q", i, rem)
		}
		if !strings.Contains(rem, `policy_type = "CustomV2"`) || !strings.Contains(rem, `min_protocol_version = "TLSv1_3"`) {
			t.Errorf("case %d: remediation should recommend CustomV2 with TLSv1_3, got: %q", i, rem)
		}
	}
}

func TestVerifyFileRemediationMultiCloudIaC(t *testing.T) {
	t.Parallel()
	hybrid := mustPolicy(t, "nsa-hybrid-2026")

	t.Run("deleting_weak_cloudfront_with_unrelated_compliant_resource_fails", func(t *testing.T) {
		base := []byte(`resource "aws_kms_key" "good" {
  customer_master_key_spec = "ML_DSA_87"
}
resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    minimum_protocol_version = "TLSv1.2_2021"
  }
}
`)
		deleted := []byte(`resource "aws_kms_key" "good" {
  customer_master_key_spec = "ML_DSA_87"
}
`)
		if msg := scanner.VerifyFileRemediation("infra/main.tf", base, deleted, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg == "" {
			t.Fatal("expected deleting weak CloudFront resource while leaving unrelated compliant KMS key to fail")
		}

		fixed := []byte(`resource "aws_kms_key" "good" {
  customer_master_key_spec = "ML_DSA_87"
}
resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    minimum_protocol_version = "TLSv1.3_2025"
  }
}
`)
		if msg := scanner.VerifyFileRemediation("infra/main.tf", base, fixed, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg != "" {
			t.Fatalf("expected genuine CloudFront TLS 1.3 remediation to pass, got: %s", msg)
		}
	})

	t.Run("deleting_weak_azure_appgw_with_unrelated_compliant_resource_fails", func(t *testing.T) {
		base := []byte(`resource "azurerm_cdn_frontdoor_custom_domain" "good" {
  tls {
    minimum_tls_version = "TLS13"
  }
}
resource "azurerm_application_gateway" "gw" {
  ssl_policy {
    policy_type          = "Custom"
    min_protocol_version = "TLSv1_2"
  }
}
`)
		deleted := []byte(`resource "azurerm_cdn_frontdoor_custom_domain" "good" {
  tls {
    minimum_tls_version = "TLS13"
  }
}
`)
		if msg := scanner.VerifyFileRemediation("infra/azure.tf", base, deleted, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg == "" {
			t.Fatal("expected deleting weak Azure App Gateway while leaving unrelated compliant Front Door to fail")
		}

		fixed := []byte(`resource "azurerm_cdn_frontdoor_custom_domain" "good" {
  tls {
    minimum_tls_version = "TLS13"
  }
}
resource "azurerm_application_gateway" "gw" {
  ssl_policy {
    policy_type          = "CustomV2"
    min_protocol_version = "TLSv1_3"
  }
}
`)
		if msg := scanner.VerifyFileRemediation("infra/azure.tf", base, fixed, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg != "" {
			t.Fatalf("expected genuine Azure App Gateway remediation to pass, got: %s", msg)
		}
	})

	t.Run("deleting_weak_gcp_ssl_policy_with_unrelated_compliant_resource_fails", func(t *testing.T) {
		base := []byte(`resource "aws_opensearch_domain" "good" {
  domain_name = "logs"
  domain_endpoint_options {
    tls_security_policy = "Policy-Min-TLS-1-3-PQ-2025-09"
  }
}
resource "google_compute_ssl_policy" "edge" {
  name            = "edge"
  min_tls_version = "TLS_1_2"
}
`)
		deleted := []byte(`resource "aws_opensearch_domain" "good" {
  domain_name = "logs"
  domain_endpoint_options {
    tls_security_policy = "Policy-Min-TLS-1-3-PQ-2025-09"
  }
}
`)
		if msg := scanner.VerifyFileRemediation("infra/gcp.tf", base, deleted, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg == "" {
			t.Fatal("expected deleting weak GCP SSL policy while leaving unrelated compliant OpenSearch domain to fail")
		}

		fixed := []byte(`resource "aws_opensearch_domain" "good" {
  domain_name = "logs"
  domain_endpoint_options {
    tls_security_policy = "Policy-Min-TLS-1-3-PQ-2025-09"
  }
}
resource "google_compute_ssl_policy" "edge" {
  name            = "edge"
  min_tls_version = "TLS_1_3"
}
`)
		if msg := scanner.VerifyFileRemediation("infra/gcp.tf", base, fixed, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg != "" {
			t.Fatalf("expected genuine GCP SSL policy remediation to pass, got: %s", msg)
		}
	})

	t.Run("deleting_weak_cloud_asym_with_unrelated_compliant_asym_fails", func(t *testing.T) {
		base := []byte(`resource "google_kms_crypto_key" "good" {
  name = "pq-87"
  version_template {
    algorithm = "PQ_SIGN_ML_DSA_87"
  }
}
resource "azurerm_key_vault_key" "weak" {
  name     = "rsa-key"
  key_type = "RSA"
  key_size = 2048
}
`)
		deleted := []byte(`resource "google_kms_crypto_key" "good" {
  name = "pq-87"
  version_template {
    algorithm = "PQ_SIGN_ML_DSA_87"
  }
}
`)
		if msg := scanner.VerifyFileRemediation("infra/keys.tf", base, deleted, []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
			t.Fatal("expected deleting weak Azure Key Vault key while leaving unrelated compliant GCP KMS key to fail")
		}

		fixed := []byte(`resource "google_kms_crypto_key" "good" {
  name = "pq-87"
  version_template {
    algorithm = "PQ_SIGN_ML_DSA_87"
  }
}
resource "azurerm_key_vault_key" "weak" {
  name     = "rsa-key"
  key_type = "EC"
  curve    = "P-384"
}
`)
		if msg := scanner.VerifyFileRemediation("infra/keys.tf", base, fixed, []model.RuleID{policy.RuleAsymWeak}, hybrid); msg != "" {
			t.Fatalf("expected genuine Azure Key Vault remediation to pass, got: %s", msg)
		}
	})

	t.Run("cfn_cloudfront_wrapped_in_parameter_condition_fails", func(t *testing.T) {
		base := []byte(`AWSTemplateFormatVersion: '2010-09-09'
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        ViewerCertificate:
          MinimumProtocolVersion: TLSv1.2_2021
`)
		wrapped := []byte(`AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  Env:
    Type: String
Conditions:
  IsProd: !Equals [!Ref Env, prod]
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Condition: IsProd
    Properties:
      DistributionConfig:
        ViewerCertificate:
          MinimumProtocolVersion: TLSv1.3_2025
`)
		if msg := scanner.VerifyFileRemediation("infra/cfn.yaml", base, wrapped, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg == "" {
			t.Fatal("expected wrapping previously unconditional CFN CloudFront distribution in parameter-driven Condition to fail")
		}

		fixed := []byte(`AWSTemplateFormatVersion: '2010-09-09'
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        ViewerCertificate:
          MinimumProtocolVersion: TLSv1.3_2025
`)
		if msg := scanner.VerifyFileRemediation("infra/cfn.yaml", base, fixed, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg != "" {
			t.Fatalf("expected genuine unconditional CFN CloudFront remediation to pass, got: %s", msg)
		}
	})

	t.Run("cfn_transfer_wrapped_in_parameter_condition_fails", func(t *testing.T) {
		base := []byte(`{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "SftpServer": {
      "Type": "AWS::Transfer::Server",
      "Properties": {
        "SecurityPolicyName": "TransferSecurityPolicy-2024-01"
      }
    }
  }
}`)
		wrapped := []byte(`{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Parameters": {
    "Env": { "Type": "String" }
  },
  "Conditions": {
    "IsProd": { "Fn::Equals": [{ "Ref": "Env" }, "prod"] }
  },
  "Resources": {
    "SftpServer": {
      "Type": "AWS::Transfer::Server",
      "Condition": "IsProd",
      "Properties": {
        "SecurityPolicyName": "TransferSecurityPolicy-2025-03-PQ"
      }
    }
  }
}`)
		if msg := scanner.VerifyFileRemediation("infra/transfer.json", base, wrapped, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg == "" {
			t.Fatal("expected wrapping previously unconditional CFN Transfer server in parameter-driven Condition to fail")
		}

		fixed := []byte(`{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "SftpServer": {
      "Type": "AWS::Transfer::Server",
      "Properties": {
        "SecurityPolicyName": "TransferSecurityPolicy-2025-03-PQ"
      }
    }
  }
}`)
		if msg := scanner.VerifyFileRemediation("infra/transfer.json", base, fixed, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg != "" {
			t.Fatalf("expected genuine unconditional CFN Transfer remediation to pass, got: %s", msg)
		}
	})

	t.Run("cfn_apigw_wrapped_in_parameter_condition_fails_even_with_compliant_alb", func(t *testing.T) {
		base := []byte(`AWSTemplateFormatVersion: '2010-09-09'
Resources:
  GoodListener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Protocol: HTTPS
      SslPolicy: ELBSecurityPolicy-TLS13-1-3-PQ-2025-09
  ApiDomain:
    Type: AWS::ApiGateway::DomainName
    Properties:
      DomainName: api.example.com
      SecurityPolicy: SecurityPolicy_TLS13_1_2_2021_06
`)
		wrapped := []byte(`AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  Env:
    Type: String
Conditions:
  IsProd: !Equals [!Ref Env, prod]
Resources:
  GoodListener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Protocol: HTTPS
      SslPolicy: ELBSecurityPolicy-TLS13-1-3-PQ-2025-09
  ApiDomain:
    Type: AWS::ApiGateway::DomainName
    Condition: IsProd
    Properties:
      DomainName: api.example.com
      SecurityPolicy: SecurityPolicy_TLS13_1_3_PQ_2025_09
`)
		if msg := scanner.VerifyFileRemediation("infra/api.yaml", base, wrapped, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg == "" {
			t.Fatal("expected wrapping previously unconditional CFN API Gateway domain in parameter-driven Condition to fail even alongside compliant ALB")
		}

		fixed := []byte(`AWSTemplateFormatVersion: '2010-09-09'
Resources:
  GoodListener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Protocol: HTTPS
      SslPolicy: ELBSecurityPolicy-TLS13-1-3-PQ-2025-09
  ApiDomain:
    Type: AWS::ApiGateway::DomainName
    Properties:
      DomainName: api.example.com
      SecurityPolicy: SecurityPolicy_TLS13_1_3_PQ_2025_09
`)
		if msg := scanner.VerifyFileRemediation("infra/api.yaml", base, fixed, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg != "" {
			t.Fatalf("expected genuine unconditional CFN API Gateway remediation to pass, got: %s", msg)
		}
	})
}
