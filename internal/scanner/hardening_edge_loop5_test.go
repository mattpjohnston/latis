package scanner_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningEdgeLoop5(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("b1_b2_b3_json_in_yaml_rfc8259_and_ast_classification", func(t *testing.T) {
		// #1: Valid JSON stored inside .yaml/.yml with yaml.v3-rejected constructs (\/, surrogates, leading \t, >1024-byte key, raw C1 \u0080)
		// MUST be decoded via stdlib encoding/json and emit hardening findings instead of silently returning clean.
		openAPIInYAML := `{"openapi":"3.0.3","info":{"title":"Pay \ud83d\udcb3","version":"1.0"},"servers":[{"url":"http:\/\/api.example.com\/v1"}],"paths":{"/pay":{"post":{"security":[]}}}}`
		fpOA, resOA := scanHardeningSingle(t, "api/openapi.yaml", openAPIInYAML)
		if countRule(resOA.ActiveFindings, policy.RuleHardeningAPISchema) < 2 || !fpOA.Hardening.HasWeakAPISchema || fpOA.Hardening.HasStrictAPISchema {
			t.Fatalf("expected JSON-in-YAML OpenAPI with \\/ and surrogate to emit HARD-003, got findings=%+v state=%+v", resOA.ActiveFindings, fpOA.Hardening)
		}

		longKey := strings.Repeat("k", 1030)
		cfnInYML := fmt.Sprintf("\t{\"AWSTemplateFormatVersion\":\"2010-09-09\",\"Description\":\"%s\u0080\",\"Resources\":{\"%s\":{\"Type\":\"AWS::EC2::SecurityGroup\",\"Properties\":{\"GroupDescription\":\"open\",\"SecurityGroupIngress\":[{\"IpProtocol\":\"tcp\",\"FromPort\":22,\"ToPort\":22,\"CidrIp\":\"0.0.0.0\\/0\"}]}},\"PublicALB\":{\"Type\":\"AWS::ElasticLoadBalancingV2::LoadBalancer\",\"Properties\":{\"Scheme\":\"internet-facing\"}}}}", longKey, longKey)
		fpCFN, resCFN := scanHardeningSingle(t, "cfn/stack.yml", cfnInYML)
		if countRule(resCFN.ActiveFindings, policy.RuleHardeningWAF) != 1 ||
			countRule(resCFN.ActiveFindings, policy.RuleHardeningAccess) != 1 ||
			!fpCFN.Hardening.HasMissingWAFOrRateLimit {
			t.Fatalf("expected JSON-in-YML CFN with tab/long-key/C1/slash-escape to emit HARD-001 and HARD-002, got findings=%+v state=%+v", resCFN.ActiveFindings, fpCFN.Hardening)
		}

		envoyInYAML := "\t" + `{"static_resources":{"listeners":[{"name":"pub","address":{"socket_address":{"address":"0.0.0.0","port_value":8080}},"filter_chains":[{"filters":[{"name":"envoy.filters.network.http_connection_manager","typed_config":{"@type":"type.googleapis.com\/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager","http_filters":[{"name":"envoy.filters.http.router"}]}}]}]}]}}`
		fpEnv, resEnv := scanHardeningSingle(t, "envoy/envoy.yaml", envoyInYAML)
		if countRule(resEnv.ActiveFindings, policy.RuleHardeningWAF) != 1 || !fpEnv.Hardening.HasMissingWAFOrRateLimit {
			t.Fatalf("expected JSON-in-YAML Envoy with leading tab and \\/ to emit HARD-001, got findings=%+v state=%+v", resEnv.ActiveFindings, fpEnv.Hardening)
		}

		// #2: Valid RFC 8259 .json with leading tab / >1024-byte key MUST enforce remediation object identity (cannot drop PublicALB or POST /pay).
		baseOAJSON := []byte("\t" + `{"openapi":"3.0.3","servers":[{"url":"http://api.example.com"}],"paths":{"/pay":{"post":{"security":[],"requestBody":{"content":{"application/json":{"schema":{}}}}}}}}`)
		cheatOAJSON := []byte(`{"openapi":"3.0.3","servers":[{"url":"https://api.example.com"}],"security":[{"bearerAuth":[]}],"paths":{"/health":{"get":{"responses":{"200":{"description":"ok"}}}}}}`)
		if msg := scanner.VerifyFileRemediation("api/spec.json", baseOAJSON, cheatOAJSON, []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg == "" {
			t.Fatal("expected deleting POST /pay from leading-tab OpenAPI JSON during remediation to fail closed")
		}

		baseCFNJSON := []byte(fmt.Sprintf(`{"AWSTemplateFormatVersion":"2010-09-09","Metadata":{"%s":"v"},"Resources":{"PublicALB":{"Type":"AWS::ElasticLoadBalancingV2::LoadBalancer","Properties":{"Scheme":"internet-facing"}}}}`, longKey))
		cheatCFNJSON := []byte(`{"AWSTemplateFormatVersion":"2010-09-09","Resources":{"DecoyCDN":{"Type":"AWS::CloudFront::Distribution","Properties":{"DistributionConfig":{"Enabled":true,"WebACLId":"arn:aws:wafv2:us-east-1:123456789012:global/webacl/edge/a1b2c3d4-5678-90ab-cdef-1234567890ab"}}}}}`)
		if msg := scanner.VerifyFileRemediation("cfn/stack.json", baseCFNJSON, cheatCFNJSON, []model.RuleID{policy.RuleHardeningWAF}, pol); msg == "" {
			t.Fatal("expected deleting PublicALB from >1024-byte-key CFN JSON during remediation to fail closed")
		}

		// #3: JSON \uXXXX-escaped keys MUST bypass no pre-filters (classified strictly from decoded AST).
		escapedOpenAPI := `{"\u006fpenapi":"3.0.3","servers":[{"url":"http://api.example.com"}],"paths":{"/pay":{"post":{"security":[]}}}}`
		fpEscOA, resEscOA := scanHardeningSingle(t, "api/escaped.json", escapedOpenAPI)
		if countRule(resEscOA.ActiveFindings, policy.RuleHardeningAPISchema) < 2 || !fpEscOA.Hardening.HasWeakAPISchema {
			t.Fatalf("expected \\u006fpenapi JSON to emit HARD-003, got findings=%+v state=%+v", resEscOA.ActiveFindings, fpEscOA.Hardening)
		}

		escapedCFN := `{"\u0052esources":{"OpenSG":{"Type":"\u0041WS::EC2::SecurityGroup","Properties":{"GroupDescription":"open","SecurityGroupIngress":[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"CidrIp":"0.0.0.0/0"}]}}}}`
		fpEscCFN, resEscCFN := scanHardeningSingle(t, "cfn/escaped_keys.json", escapedCFN)
		if countRule(resEscCFN.ActiveFindings, policy.RuleHardeningAccess) != 1 || !fpEscCFN.Hardening.HasPermissiveIngress {
			t.Fatalf("expected \\u0052esources/\\u0041WS:: CFN JSON to emit HARD-002, got findings=%+v state=%+v", resEscCFN.ActiveFindings, fpEscCFN.Hardening)
		}

		escapedEnvoy := `{"\u0073tatic_resources":{"listeners":[{"name":"pub","address":{"socket_address":{"address":"0.0.0.0","port_value":8080}},"filter_chains":[{"filters":[{"name":"envoy.filters.network.\u0068ttp_connection_manager","typed_config":{"\u0068ttp_filters":[{"name":"envoy.filters.http.router"}]}}]}]}]}}`
		fpEscEnv, resEscEnv := scanHardeningSingle(t, "envoy/escaped_keys.json", escapedEnvoy)
		if countRule(resEscEnv.ActiveFindings, policy.RuleHardeningWAF) != 1 || !fpEscEnv.Hardening.HasMissingWAFOrRateLimit {
			t.Fatalf("expected \\u0068ttp_connection_manager Envoy JSON to emit HARD-001, got findings=%+v state=%+v", resEscEnv.ActiveFindings, fpEscEnv.Hardening)
		}

		// Nesting > 128 in valid JSON (.json AND .yaml) MUST fail closed (never silently return clean).
		deepNested := `{"\u006fpenapi":"3.0.3","x":` + strings.Repeat("[", 140) + strings.Repeat("]", 140) + `}`
		for _, p := range []string{"api/deep.json", "api/deep.yaml"} {
			fpDeep, resDeep := scanHardeningSingle(t, p, deepNested)
			if countRule(resDeep.ActiveFindings, policy.RuleHardeningWAF) != 1 ||
				countRule(resDeep.ActiveFindings, policy.RuleHardeningAPISchema) != 1 ||
				!fpDeep.Hardening.HasMissingWAFOrRateLimit || !fpDeep.Hardening.HasWeakAPISchema {
				t.Fatalf("%s: expected fail-closed HARD-001 + HARD-003 on >128-nested JSON, got findings=%+v state=%+v", p, resDeep.ActiveFindings, fpDeep.Hardening)
			}
		}

		// Remediation MUST allow legitimate depth-flattening when base exceeded AST depth 128 and head
		// is valid enforcing JSON (Nit 8), while still failing closed if head exceeds AST depth 128.
		deepBase := []byte(`{"AWSTemplateFormatVersion":"2010-09-09","x":` + strings.Repeat("[", 140) + strings.Repeat("]", 140) + `}`)
		if msg := scanner.VerifyFileRemediation("cfn/deep.yaml", deepBase, cheatCFNJSON, []model.RuleID{policy.RuleHardeningWAF}, pol); msg != "" {
			t.Fatalf("expected legitimate depth-flattening remediation from >128-nested base to pass, got %q", msg)
		}
		if msg := scanner.VerifyFileRemediation("cfn/deep.yaml", baseCFNJSON, deepBase, []model.RuleID{policy.RuleHardeningWAF}, pol); msg == "" {
			t.Fatal("expected fail-closed remediation when head JSON-in-YAML exceeds AST depth")
		}

		// Unrelated non-hardening package.json remains clean.
		_, resPkg := scanHardeningSingle(t, "package.json", `{"name":"app","version":"1.0.0","dependencies":{"express":"^4.19.0"}}`)
		if len(resPkg.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings on unrelated package.json, got %+v", resPkg.ActiveFindings)
		}
	})

	t.Run("b7a_terraform_wafv2_enforcing_rules_only", func(t *testing.T) {
		badRuleBodies := map[string]string{
			"override_action_count": `
  rule {
    name     = "managed-count"
    priority = 1
    override_action {
      count {}
    }
  }`,
			"action_count": `
  rule {
    name     = "custom-count"
    priority = 1
    action {
      count {}
    }
  }`,
			"action_allow": `
  rule {
    name     = "custom-allow"
    priority = 1
    action {
      allow {}
    }
  }`,
			"no_action_block": `
  rule {
    name     = "empty-rule"
    priority = 1
  }`,
		}
		for name, ruleBlock := range badRuleBodies {
			src := fmt.Sprintf(`
resource "aws_wafv2_web_acl" "weak" {
  name  = "weak"
  scope = "REGIONAL"
  default_action {
    allow {}
  }
%s
}
resource "aws_lb" "pub" {
  load_balancer_type = "application"
}
resource "aws_wafv2_web_acl_association" "pub" {
  resource_arn = aws_lb.pub.arn
  web_acl_arn  = aws_wafv2_web_acl.weak.arn
}
`, ruleBlock)
			fp, res := scanHardeningSingle(t, "infra/waf_"+name+".tf", src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("TF WAFv2 weak rule %s: expected LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}

		goodRuleBodies := map[string]string{
			"action_block":         "rule {\n    name = \"r\"\n    priority = 1\n    action { block {} }\n  }",
			"action_captcha":       "rule {\n    name = \"r\"\n    priority = 1\n    action { captcha {} }\n  }",
			"action_challenge":     "rule {\n    name = \"r\"\n    priority = 1\n    action { challenge {} }\n  }",
			"override_action_none": "rule {\n    name = \"r\"\n    priority = 1\n    override_action { none {} }\n  }",
		}
		for name, ruleBlock := range goodRuleBodies {
			src := fmt.Sprintf(`
resource "aws_wafv2_web_acl" "strong" {
  name  = "strong"
  scope = "REGIONAL"
  default_action {
    allow {}
  }
  %s
}
resource "aws_lb" "pub" {
  load_balancer_type = "application"
}
resource "aws_wafv2_web_acl_association" "pub" {
  resource_arn = aws_lb.pub.arn
  web_acl_arn  = aws_wafv2_web_acl.strong.arn
}
`, ruleBlock)
			fp, res := scanHardeningSingle(t, "infra/waf_good_"+name+".tf", src)
			if len(res.ActiveFindings) != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("TF WAFv2 enforcing rule %s: expected clean pass, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}
	})

	t.Run("b7b_cfn_decoy_webacl_and_aws_novalue", func(t *testing.T) {
		badCases := map[string]string{
			"decoy_empty_rules_alb_and_cf": `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  DecoyWAF:
    Type: AWS::WAFv2::WebACL
    Properties:
      Scope: REGIONAL
      DefaultAction:
        Allow: {}
      Rules: []
  PublicALB:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Scheme: internet-facing
  Assoc:
    Type: AWS::WAFv2::WebACLAssociation
    Properties:
      ResourceArn: !Ref PublicALB
      WebACLArn: !GetAtt DecoyWAF.Arn
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !GetAtt DecoyWAF.Arn
`,
			"decoy_count_only_rule": `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  CountWAF:
    Type: AWS::WAFv2::WebACL
    Properties:
      Scope: REGIONAL
      DefaultAction:
        Allow: {}
      Rules:
        - Name: managed-count
          Priority: 1
          OverrideAction:
            Count: {}
        - Name: custom-allow
          Priority: 2
          Action:
            Allow: {}
  PublicALB:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Scheme: internet-facing
  Assoc:
    Type: AWS::WAFv2::WebACLAssociation
    Properties:
      ResourceArn: !Ref PublicALB
      WebACLArn: !GetAtt CountWAF.Arn
`,
			"cfn_ref_aws_novalue_shorthand": `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !Ref AWS::NoValue
  PublicALB:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Scheme: internet-facing
  Assoc:
    Type: AWS::WAFv2::WebACLAssociation
    Properties:
      ResourceArn: !Ref PublicALB
      WebACLArn: !Ref AWS::NoValue
`,
			"cfn_ref_aws_novalue_mapping": `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId:
          Ref: AWS::NoValue
`,
		}
		for name, src := range badCases {
			fp, res := scanHardeningSingle(t, "cfn/"+name+".yaml", src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) == 0 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("CFN case %s: expected LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Remediation of CFN CDN with decoy in-template AWS::WAFv2::WebACL MUST fail closed.
		baseCFNCDN := []byte(`
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
`)
		decoyCFNCDN := []byte(`
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  DecoyWAF:
    Type: AWS::WAFv2::WebACL
    Properties:
      Scope: CLOUDFRONT
      DefaultAction:
        Allow: {}
      Rules: []
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !GetAtt DecoyWAF.Arn
`)
		enforcingCFNCDN := []byte(`
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  RealWAF:
    Type: AWS::WAFv2::WebACL
    Properties:
      Scope: CLOUDFRONT
      DefaultAction:
        Allow: {}
      Rules:
        - Name: common
          Priority: 1
          OverrideAction:
            None: {}
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !GetAtt RealWAF.Arn
`)
		if msg := scanner.VerifyFileRemediation("cfn/cdn.yaml", baseCFNCDN, decoyCFNCDN, []model.RuleID{policy.RuleHardeningWAF}, pol); msg == "" {
			t.Fatal("expected CFN CDN remediation referencing decoy in-template AWS::WAFv2::WebACL to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("cfn/cdn.yaml", baseCFNCDN, enforcingCFNCDN, []model.RuleID{policy.RuleHardeningWAF}, pol); msg != "" {
			t.Fatalf("expected CFN CDN remediation referencing enforcing in-template AWS::WAFv2::WebACL to pass, got %q", msg)
		}
	})

	t.Run("b7c_repointed_resource_arn_changes_control_key", func(t *testing.T) {
		tfProd := `
variable "prod_alb_arn" {
  type     = string
  nullable = false
  default  = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/prod/1111111111111111"
}
variable "staging_alb_arn" {
  type     = string
  nullable = false
  default  = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/staging/2222222222222222"
}
resource "aws_wafv2_web_acl_association" "prod" {
  resource_arn = var.prod_alb_arn
  web_acl_arn  = "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/edge/a1b2c3d4-5678-90ab-cdef-1234567890ab"
}
`
		tfStaging := strings.Replace(tfProd, "resource_arn = var.prod_alb_arn", "resource_arn = var.staging_alb_arn", 1)
		fpProd, _ := scanHardeningSingle(t, "infra/waf.tf", tfProd)
		fpStaging, _ := scanHardeningSingle(t, "infra/waf.tf", tfStaging)
		if len(fpProd.Hardening.WAFControls) != 1 || len(fpStaging.Hardening.WAFControls) != 1 {
			t.Fatalf("expected 1 WAFControl each, got prod=%v staging=%v", fpProd.Hardening.WAFControls, fpStaging.Hardening.WAFControls)
		}
		if fpProd.Hardening.WAFControls[0] == fpStaging.Hardening.WAFControls[0] {
			t.Fatalf("expected repointed TF resource_arn to produce distinct control key, both were %q", fpProd.Hardening.WAFControls[0])
		}
		if msg := scanner.VerifyFileRemediation("infra/waf.tf", []byte(tfProd), []byte(tfStaging), nil, pol); msg == "" {
			t.Fatal("expected repointing TF aws_wafv2_web_acl_association.prod resource_arn to fail closed")
		}

		cfnProd := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  ProdAssoc:
    Type: AWS::WAFv2::WebACLAssociation
    Properties:
      ResourceArn: !Ref ProdALB
      WebACLArn: !GetAtt MainWAF.Arn
`
		cfnStaging := strings.Replace(cfnProd, "!Ref ProdALB", "!Ref StagingALB", 1)
		fpCFNProd, _ := scanHardeningSingle(t, "cfn/waf.yaml", cfnProd)
		fpCFNStaging, _ := scanHardeningSingle(t, "cfn/waf.yaml", cfnStaging)
		if len(fpCFNProd.Hardening.WAFControls) != 1 || len(fpCFNStaging.Hardening.WAFControls) != 1 {
			t.Fatalf("expected 1 CFN WAFControl each, got prod=%v staging=%v", fpCFNProd.Hardening.WAFControls, fpCFNStaging.Hardening.WAFControls)
		}
		if fpCFNProd.Hardening.WAFControls[0] == fpCFNStaging.Hardening.WAFControls[0] {
			t.Fatalf("expected repointed CFN ResourceArn to produce distinct control key, both were %q", fpCFNProd.Hardening.WAFControls[0])
		}
	})

	t.Run("b7d_azure_appgw_requires_enabled_true_and_prevention_mode", func(t *testing.T) {
		badCases := map[string]string{
			"empty_waf_configuration": `
resource "azurerm_application_gateway" "gw" {
  name = "appgw"
  waf_configuration {}
}
`,
			"detection_mode": `
resource "azurerm_application_gateway" "gw" {
  name = "appgw"
  waf_configuration {
    enabled       = true
    firewall_mode = "Detection"
  }
}
`,
			"missing_firewall_mode": `
resource "azurerm_application_gateway" "gw" {
  name = "appgw"
  waf_configuration {
    enabled = true
  }
}
`,
			"disabled_prevention": `
resource "azurerm_application_gateway" "gw" {
  name = "appgw"
  waf_configuration {
    enabled       = false
    firewall_mode = "Prevention"
  }
}
`,
		}
		for name, src := range badCases {
			fp, res := scanHardeningSingle(t, "infra/az_"+name+".tf", src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("Azure AppGW %s: expected LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}

		goodPrevention := `
resource "azurerm_application_gateway" "gw" {
  name = "appgw"
  waf_configuration {
    enabled       = true
    firewall_mode = "Prevention"
  }
}
`
		fpOK, resOK := scanHardeningSingle(t, "infra/az_good.tf", goodPrevention)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected Azure AppGW enabled=true + firewall_mode=Prevention to pass, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("b8_envoy_local_ratelimit_proto3_zero_defaults", func(t *testing.T) {
		badCases := map[string]string{
			"omits_both_enabled_and_enforced": `
static_resources:
  listeners:
    - name: pub
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      token_bucket: { max_tokens: 100 }
                  - name: envoy.filters.http.router
`,
			"omits_filter_enforced": `
static_resources:
  listeners:
    - name: pub
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      token_bucket: { max_tokens: 100 }
                      filter_enabled:
                        default_value: { numerator: 100, denominator: HUNDRED }
                  - name: envoy.filters.http.router
`,
			"filter_enforced_runtime_key_only": `
static_resources:
  listeners:
    - name: pub
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      token_bucket: { max_tokens: 100 }
                      filter_enabled:
                        default_value: { numerator: 100, denominator: HUNDRED }
                      filter_enforced:
                        runtime_key: local_limit_enforced
                  - name: envoy.filters.http.router
`,
			"per_route_override_omits_default_value": `
static_resources:
  listeners:
    - name: pub
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                route_config:
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.local_ratelimit:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                              token_bucket: { max_tokens: 100 }
                              filter_enabled:
                                default_value: { numerator: 100, denominator: HUNDRED }
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      token_bucket: { max_tokens: 100 }
                      filter_enabled:
                        default_value: { numerator: 100, denominator: HUNDRED }
                      filter_enforced:
                        default_value: { numerator: 100, denominator: HUNDRED }
                  - name: envoy.filters.http.router
`,
		}
		for name, src := range badCases {
			fp, res := scanHardeningSingle(t, "envoy/"+name+".yaml", src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("Envoy case %s: expected LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}
	})

	t.Run("b9_standalone_nginx_modsecurity_zones_catchall_and_blocking_root", func(t *testing.T) {
		badCases := map[string]string{
			"bare_modsecurity_on": `
server {
  listen 443 ssl;
  modsecurity on;
  location / { proxy_pass http://app; }
}
`,
			"modsecurity_detection_only": `
server {
  listen 443 ssl;
  modsecurity on;
  modsecurity_rules '
    SecRuleEngine DetectionOnly
    SecRule ARGS "@detectSQLi" "id:1001,phase:2,deny,status:403"
  ';
  location / { proxy_pass http://app; }
}
`,
			"modsecurity_rules_file_overridden_to_detection_only": `
server {
  listen 443 ssl;
  modsecurity on;
  modsecurity_rules_file /etc/nginx/modsec/main.conf;
  modsecurity_rules 'SecRuleEngine DetectionOnly';
  location / { proxy_pass http://app; }
}
`,
			"undefined_limit_req_zone": `
http {
  server {
    listen 443 ssl;
    location / {
      limit_req zone=nonexistent burst=10 nodelay;
      proxy_pass http://app;
    }
  }
}
`,
			"non_catchall_location_only": `
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 80;
    root /var/www/html;
    location /api {
      limit_req zone=api burst=10 nodelay;
    }
  }
}
`,
		}
		for name, src := range badCases {
			fp, res := scanHardeningSingle(t, "nginx/"+name+".conf", src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("Nginx case %s: expected LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Valid standalone ModSecurity configs (rules_file OR inline SecRuleEngine On + rules) PASS.
		goodModSecFile := `
server {
  listen 443 ssl;
  modsecurity on;
  modsecurity_rules_file /etc/nginx/modsec/main.conf;
  location / { proxy_pass http://app; }
}
`
		fpMF, resMF := scanHardeningSingle(t, "nginx/modsec_file.conf", goodModSecFile)
		if len(resMF.ActiveFindings) != 0 || !fpMF.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected modsecurity_rules_file to pass, got findings=%+v state=%+v", resMF.ActiveFindings, fpMF.Hardening)
		}

		goodModSecInline := `
server {
  listen 443 ssl;
  modsecurity on;
  modsecurity_rules '
    SecRuleEngine On
    SecRule ARGS "@detectSQLi" "id:1001,phase:2,deny,status:403"
  ';
  location / { proxy_pass http://app; }
}
`
		fpMI, resMI := scanHardeningSingle(t, "nginx/modsec_inline.conf", goodModSecInline)
		if len(resMI.ActiveFindings) != 0 || !fpMI.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected inline SecRuleEngine On + SecRule to pass, got findings=%+v state=%+v", resMI.ActiveFindings, fpMI.Hardening)
		}

		// Remediation cheat: replacing active `location / { proxy_pass ...; }` with `location / { return 403; }` + decoy `location /decoy` MUST fail closed!
		baseNginx := []byte(`
server {
  listen 443 ssl;
  location / {
    proxy_pass http://backend;
  }
}
`)
		cheatBlockRoot := []byte(`
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    location / {
      return 403;
    }
    location /decoy {
      limit_req zone=api burst=10 nodelay;
      return 200;
    }
  }
}
`)
		if msg := scanner.VerifyFileRemediation("nginx/site.conf", baseNginx, cheatBlockRoot, []model.RuleID{policy.RuleHardeningWAF}, pol); msg == "" {
			t.Fatal("expected blocking active location / with return 403 + decoy location to fail closed")
		}
	})

	t.Run("b10_haproxy_comma_binds_stick_table_store_slot_and_comparators", func(t *testing.T) {
		badCases := map[string]string{
			"comma_bind_ipv6_loopback_plus_public": `
frontend web
    bind [::1]:8080,0.0.0.0:80
    default_backend app
`,
			"comma_bind_localhost_plus_public": `
frontend web
    bind localhost:8080,0.0.0.0:80
    default_backend app
`,
			"comma_bind_unix_plus_public": `
frontend web
    bind unix@/var/run/ha.sock,0.0.0.0:80
    default_backend app
`,
			"stick_table_without_store_rate": `
frontend web
    bind *:443
    stick-table type ip size 100k expire 30m
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"stick_table_in_unrelated_backend_without_table_ref": `
frontend web
    bind *:443
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }

backend other
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
`,
			"track_sc_slot_mismatch": `
frontend web
    bind *:443
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(1) gt 100 }
`,
			"rate_counter_type_mismatch": `
frontend web
    bind *:443
    stick-table type ip size 100k expire 30s store conn_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"track_sc_if_false": `
frontend web
    bind *:443
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src if FALSE
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"track_sc_unless_true": `
frontend web
    bind *:443
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src unless TRUE
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"deny_if_false_and_rate": `
frontend web
    bind *:443
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if FALSE { sc_http_req_rate(0) gt 100 }
`,
			"deny_lt_zero": `
frontend web
    bind *:443
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) lt 0 }
`,
			"deny_le_neg_one": `
frontend web
    bind *:443
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) le -1 }
`,
			"deny_unless_ge_zero": `
frontend web
    bind *:443
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 unless { sc_http_req_rate(0) ge 0 }
`,
		}
		for name, cfg := range badCases {
			fp, res := scanHardeningSingle(t, "haproxy/"+name+".cfg", cfg)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("HAProxy bad case %s: expected LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Valid cross-backend stick-table via explicit `table rate_tbl` AND valid `unless { ... lt 100 }` pass.
		goodTableRef := `
backend rate_tbl
    stick-table type ip size 100k expire 30s store http_req_rate(10s)

frontend web
    bind *:443
    http-request track-sc1 src table rate_tbl
    http-request deny deny_status 429 unless { sc_http_req_rate(1) lt 100 }
`
		fpGood, resGood := scanHardeningSingle(t, "haproxy/good_table_ref.cfg", goodTableRef)
		if len(resGood.ActiveFindings) != 0 || !fpGood.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected valid HAProxy explicit table ref + unless lt 100 to pass, got findings=%+v state=%+v", resGood.ActiveFindings, fpGood.Hardening)
		}

		// Loopback-only comma bind stays skipped.
		loopbackComma := `
frontend local
    bind [::1]:8080,127.0.0.1:8081
    default_backend app
`
		_, resLoop := scanHardeningSingle(t, "haproxy/loopback_comma.cfg", loopbackComma)
		if len(resLoop.ActiveFindings) != 0 {
			t.Fatalf("expected loopback-only comma bind to have 0 findings, got %+v", resLoop.ActiveFindings)
		}
	})

	t.Run("b11_b16_traefik_multidoc_override_dup_key_and_empty_auth", func(t *testing.T) {
		// #11a: Multi-doc Middleware CRD override to average: 0 revokes credit on IngressRoute.
		crdOverrideIR := `
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: rl
  namespace: prod
spec:
  rateLimit:
    average: 100
---
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: rl
  namespace: prod
spec:
  rateLimit:
    average: 0
---
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: api
  namespace: prod
spec:
  routes:
    - match: Host("api.example.com")
      kind: Rule
      middlewares:
        - name: rl
`
		fpIR, resIR := scanHardeningSingle(t, "traefik/crd_override_ir.yaml", crdOverrideIR)
		if countRule(resIR.ActiveFindings, policy.RuleHardeningWAF) != 1 || fpIR.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected multi-doc Middleware override to average: 0 to emit HARD-001 on IngressRoute, got findings=%+v state=%+v", resIR.ActiveFindings, fpIR.Hardening)
		}

		// #11b: Multi-doc Middleware CRD override to average: 0 revokes credit on K8s Ingress.
		crdOverrideIng := `
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: rl
  namespace: prod
spec:
  rateLimit:
    average: 100
---
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: rl
  namespace: prod
spec:
  rateLimit:
    average: 0
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api
  namespace: prod
  annotations:
    traefik.ingress.kubernetes.io/router.middlewares: "prod-rl@kubernetescrd"
spec:
  ingressClassName: traefik
  rules:
    - host: api.example.com
`
		fpIng, resIng := scanHardeningSingle(t, "k8s/crd_override_ing.yaml", crdOverrideIng)
		if countRule(resIng.ActiveFindings, policy.RuleHardeningWAF) != 1 || fpIng.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected multi-doc Middleware override to average: 0 to emit HARD-001 on K8s Ingress, got findings=%+v state=%+v", resIng.ActiveFindings, fpIng.Hardening)
		}

		// #11c: Duplicate http.middlewares.rl key in dynamic YAML revokes credit.
		dupDynYAML := `
http:
  middlewares:
    rl:
      rateLimit:
        average: 100
    rl:
      rateLimit:
        average: 0
  routers:
    api:
      rule: "Host(\"api.example.com\")"
      middlewares: ["rl"]
`
		fpDup, resDup := scanHardeningSingle(t, "traefik/dup_mw.yaml", dupDynYAML)
		if countRule(resDup.ActiveFindings, policy.RuleHardeningWAF) != 1 || fpDup.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected duplicate dynamic YAML middleware key to emit HARD-001, got findings=%+v state=%+v", resDup.ActiveFindings, fpDup.Hardening)
		}

		// #16 part 4: Empty forwardAuth / basicAuth / digestAuth MUST fail closed (HARD-002).
		for _, emptyAuthSpec := range []string{
			"forwardAuth: {}",
			"forwardAuth:\n    address: \"\"",
			"basicAuth: {}",
			"basicAuth:\n    users: []",
			"digestAuth: {}",
		} {
			src := fmt.Sprintf(`
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: rl
  namespace: prod
spec:
  rateLimit:
    average: 100
---
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: auth
  namespace: prod
spec:
  %s
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: admin
  namespace: prod
  annotations:
    traefik.ingress.kubernetes.io/router.middlewares: "prod-rl@kubernetescrd,prod-auth@kubernetescrd"
spec:
  ingressClassName: traefik
  rules:
    - host: corp.example.com
      http:
        paths:
          - path: /admin
            pathType: Prefix
            backend:
              service: { name: admin, port: { number: 8080 } }
`, emptyAuthSpec)
			fpA, resA := scanHardeningSingle(t, "k8s/traefik_empty_auth.yaml", src)
			if countRule(resA.ActiveFindings, policy.RuleHardeningAccess) != 1 || fpA.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("spec %q: expected LATIS-HARD-002 and HasStrictAuthOrMTLS=false, got findings=%+v state=%+v",
					emptyAuthSpec, resA.ActiveFindings, fpA.Hardening)
			}
		}

		// Valid basicAuth with secret passes cleanly.
		validBasicAuth := `
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: rl
  namespace: prod
spec:
  rateLimit:
    average: 100
---
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: auth
  namespace: prod
spec:
  basicAuth:
    secret: admin-users
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: admin
  namespace: prod
  annotations:
    traefik.ingress.kubernetes.io/router.middlewares: "prod-rl@kubernetescrd,prod-auth@kubernetescrd"
spec:
  ingressClassName: traefik
  rules:
    - host: corp.example.com
      http:
        paths:
          - path: /admin
            pathType: Prefix
            backend:
              service: { name: admin, port: { number: 8080 } }
`
		fpVA, resVA := scanHardeningSingle(t, "k8s/traefik_valid_basic_auth.yaml", validBasicAuth)
		if len(resVA.ActiveFindings) != 0 || !fpVA.Hardening.HasStrictAuthOrMTLS || !slices.Contains(fpVA.Hardening.AuthControls, "k8s-ingress-auth:prod/admin") {
			t.Fatalf("expected valid Traefik basicAuth.secret to pass, got findings=%+v state=%+v", resVA.ActiveFindings, fpVA.Hardening)
		}
	})

	t.Run("b21_and_nit13_remediation_ast_refs_multifile_waf_and_control_regressions", func(t *testing.T) {
		rulesAccess := []model.RuleID{policy.RuleHardeningAccess}
		rulesWAF := []model.RuleID{policy.RuleHardeningWAF}

		// #21a: SG comment decoy MUST fail closed, while genuine AST security_group_id refactor passes.
		baseSG := []byte(`
resource "aws_security_group" "db" {
  name = "db"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`)
		sgCommentDecoy := []byte(`
resource "aws_security_group" "db" {
  name = "db"
}
resource "aws_security_group_rule" "decoy" {
  # aws_security_group.db.id
  type              = "ingress"
  security_group_id = "sg-00000000"
  from_port         = 5432
  to_port           = 5432
  protocol          = "tcp"
  cidr_blocks       = ["10.0.0.0/8"]
}
`)
		sgLegitRefactor := []byte(`
resource "aws_security_group" "db" {
  name = "db"
}
resource "aws_security_group_rule" "db_in" {
  type              = "ingress"
  security_group_id = aws_security_group.db.id
  from_port         = 5432
  to_port           = 5432
  protocol          = "tcp"
  cidr_blocks       = ["10.0.0.0/8"]
}
`)
		if msg := scanner.VerifyFileRemediation("infra/sg.tf", baseSG, sgCommentDecoy, rulesAccess, pol); msg == "" {
			t.Fatal("expected SG comment-substring decoy to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("infra/sg.tf", baseSG, sgLegitRefactor, rulesAccess, pol); msg != "" {
			t.Fatalf("expected legitimate AST security_group_id refactor to pass, got %q", msg)
		}

		// #21b: IAM comment decoy MUST fail closed, while genuine AST data.aws_iam_policy_document.*.json refactor passes.
		baseIAM := []byte(`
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
`)
		iamCommentDecoy := []byte(`
resource "aws_iam_policy" "app" {
  name = "app"
  # data.aws_iam_policy_document.decoy.json
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = []
  })
}
data "aws_iam_policy_document" "decoy" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
  }
}
`)
		iamLegitRefactor := []byte(`
data "aws_iam_policy_document" "scoped" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
  }
}
resource "aws_iam_policy" "app" {
  name   = "app"
  policy = data.aws_iam_policy_document.scoped.json
}
`)
		if msg := scanner.VerifyFileRemediation("infra/iam.tf", baseIAM, iamCommentDecoy, rulesAccess, pol); msg == "" {
			t.Fatal("expected IAM comment-substring decoy to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("infra/iam.tf", baseIAM, iamLegitRefactor, rulesAccess, pol); msg != "" {
			t.Fatalf("expected legitimate AST data.aws_iam_policy_document.scoped.json refactor to pass, got %q", msg)
		}

		// #21c: Multi-file TF WAF (`infra/waf.tf` protects `aws_lb.a`; `infra/alb.tf` fixes `aws_lb.b`) passes VerifyFileRemediationWithTree.
		wafSibling := []byte(`
resource "aws_wafv2_web_acl" "shared" {
  name  = "shared"
  scope = "REGIONAL"
  default_action { allow {} }
  rule {
    name     = "block-sqli"
    priority = 1
    action { block {} }
  }
}
resource "aws_wafv2_web_acl_association" "alb_a" {
  resource_arn = aws_lb.a.arn
  web_acl_arn  = aws_wafv2_web_acl.shared.arn
}
`)
		baseALB := []byte(`
resource "aws_lb" "a" {
  load_balancer_type = "application"
}
resource "aws_lb" "b" {
  load_balancer_type = "application"
}
`)
		headALB := []byte(`
resource "aws_lb" "a" {
  load_balancer_type = "application"
}
resource "aws_lb" "b" {
  load_balancer_type = "application"
}
resource "aws_wafv2_web_acl_association" "alb_b" {
  resource_arn = aws_lb.b.arn
  web_acl_arn  = aws_wafv2_web_acl.shared.arn
}
`)
		tree := scanner.NewMapSSHTree(map[string][]byte{
			"infra/waf.tf": wafSibling,
			"infra/alb.tf": headALB,
		})
		if msg := scanner.VerifyFileRemediationWithTree("infra/alb.tf", baseALB, headALB, rulesWAF, pol, tree); msg != "" {
			t.Fatalf("expected multi-file TF WAF remediation with tree to pass, got %q", msg)
		}

		// Nit 13b: Istio PeerAuthentication omitted namespace normalizes to "default" in remediation identity.
		baseIstioOmitted := []byte("apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nmetadata:\n  name: default\nspec:\n  mtls:\n    mode: PERMISSIVE\n")
		headIstioDefault := []byte("apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nmetadata:\n  name: default\n  namespace: default\nspec:\n  mtls:\n    mode: STRICT\n")
		if msg := scanner.VerifyFileRemediation("mesh/pa.yaml", baseIstioOmitted, headIstioDefault, rulesAccess, pol); msg != "" {
			t.Fatalf("expected omitted namespace to normalize to default in Istio PeerAuthentication remediation, got %q", msg)
		}

		// Nit 13c: Stripping non-targeted AuthControls while remediating RuleHardeningWAF MUST fail closed!
		baseNginxAuthNoWAF := []byte(`
http {
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_verify_client on;
    location / { proxy_pass http://app; }
  }
}
`)
		headNginxWAFStrippedAuth := []byte(`
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    server_name api.example.com;
    limit_req zone=api burst=20 nodelay;
    location / { proxy_pass http://app; }
  }
}
`)
		headNginxWAFKeptAuth := []byte(`
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_verify_client on;
    limit_req zone=api burst=20 nodelay;
    location / { proxy_pass http://app; }
  }
}
`)
		if msg := scanner.VerifyFileRemediation("nginx/site.conf", baseNginxAuthNoWAF, headNginxWAFStrippedAuth, rulesWAF, pol); msg == "" {
			t.Fatal("expected stripping ssl_verify_client AuthControl while remediating RuleHardeningWAF to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("nginx/site.conf", baseNginxAuthNoWAF, headNginxWAFKeptAuth, rulesWAF, pol); msg != "" {
			t.Fatalf("expected preserving AuthControl while adding WAF to pass, got %q", msg)
		}

		// Cross-file EvaluateFiles sanity check for multi-file TF WAF with enforcing rule.
		resEval := scanner.EvaluateFiles("repo", map[string][]byte{
			"infra/waf.tf": wafSibling,
			"infra/alb.tf": headALB,
		}, pol, nil, time.Now().UTC())
		if len(resEval.ActiveFindings) != 0 {
			t.Fatalf("expected 0 active findings on multi-file enforcing TF WAF, got %+v", resEval.ActiveFindings)
		}
	})
}
