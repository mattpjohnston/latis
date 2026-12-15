package scanner_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningEdgeLoop6(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("b6_nit8_wrapped_json_in_yaml_fail_closed_token_cap_and_depth_flattening", func(t *testing.T) {
		// #6: `---`-wrapped and `# comment`-wrapped JSON with `\/` (rejected by yaml.v3) exceeding AST depth 128 in .yaml/.yml MUST fail closed.
		deepWrappedDoc := "---\n" + `{"openapi":"3.0.3","url":"http:\/\/api.example.com","x":` + strings.Repeat("[", 140) + strings.Repeat("]", 140) + `}`
		fpDoc, resDoc := scanHardeningSingle(t, "api/wrapped_deep.yaml", deepWrappedDoc)
		if countRule(resDoc.ActiveFindings, policy.RuleHardeningWAF) != 1 ||
			countRule(resDoc.ActiveFindings, policy.RuleHardeningAPISchema) != 1 ||
			!fpDoc.Hardening.HasMissingWAFOrRateLimit || !fpDoc.Hardening.HasWeakAPISchema {
			t.Fatalf("expected --- wrapped >128-deep JSON-in-YAML to emit HARD-001 + HARD-003, got findings=%+v state=%+v", resDoc.ActiveFindings, fpDoc.Hardening)
		}

		deepCommentWrapped := "# comment header\n" + `{"openapi":"3.0.3","url":"http:\/\/api.example.com","x":` + strings.Repeat("[", 140) + strings.Repeat("]", 140) + `}`
		fpCmt, resCmt := scanHardeningSingle(t, "api/comment_deep.yml", deepCommentWrapped)
		if countRule(resCmt.ActiveFindings, policy.RuleHardeningWAF) != 1 ||
			countRule(resCmt.ActiveFindings, policy.RuleHardeningAPISchema) != 1 ||
			!fpCmt.Hardening.HasMissingWAFOrRateLimit || !fpCmt.Hardening.HasWeakAPISchema {
			t.Fatalf("expected comment-wrapped >128-deep JSON-in-YML to emit HARD-001 + HARD-003, got findings=%+v state=%+v", resCmt.ActiveFindings, fpCmt.Hardening)
		}

		// Nit 8: Huge deeply-nested JSON exceeding 200,000 tokens before `"openapi"` MUST fail closed (HARD-003 + HARD-001).
		var hugePad strings.Builder
		hugePad.WriteString(`{"pad":[`)
		for i := 0; i < 200050; i++ {
			if i > 0 {
				hugePad.WriteByte(',')
			}
			hugePad.WriteByte('1')
		}
		hugePad.WriteString(`],"deep":`)
		hugePad.WriteString(strings.Repeat("[", 140))
		hugePad.WriteString(strings.Repeat("]", 140))
		hugePad.WriteString(`,"openapi":"3.0.3"}`)
		fpHuge, resHuge := scanHardeningSingle(t, "api/huge_deep.json", hugePad.String())
		if countRule(resHuge.ActiveFindings, policy.RuleHardeningWAF) != 1 ||
			countRule(resHuge.ActiveFindings, policy.RuleHardeningAPISchema) != 1 ||
			!fpHuge.Hardening.HasWeakAPISchema {
			t.Fatalf("expected >200k-token deeply nested JSON to fail closed with HARD-001 + HARD-003, got findings=%+v state=%+v", resHuge.ActiveFindings, fpHuge.Hardening)
		}

		// Nit 8: Legitimate depth-flattening remediation (base >128 nested JSON -> clean compliant head) MUST NOT deadlock,
		// while head remaining >128 nested MUST still fail closed.
		deepOpenAPIBase := []byte(`{"openapi":"3.0.3","x":` + strings.Repeat("[", 140) + strings.Repeat("]", 140) + `}`)
		flatStrictOpenAPIHead := []byte(`{"openapi":"3.0.3","info":{"title":"Orders","version":"1.0"},"servers":[{"url":"https://api.example.com"}],"security":[{"bearerAuth":[]}],"paths":{"/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","additionalProperties":false,"properties":{"id":{"type":"string"}}}}}},"responses":{"200":{"description":"ok"}}}}}}`)
		if msg := scanner.VerifyFileRemediation("api/spec.json", deepOpenAPIBase, flatStrictOpenAPIHead, []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg != "" {
			t.Fatalf("expected legitimate depth-flattening OpenAPI JSON remediation to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("api/spec.yaml", []byte(deepWrappedDoc), flatStrictOpenAPIHead, []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg != "" {
			t.Fatalf("expected legitimate depth-flattening wrapped JSON-in-YAML remediation to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("api/spec.yaml", flatStrictOpenAPIHead, []byte(deepWrappedDoc), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg == "" {
			t.Fatal("expected wrapped >128-deep JSON in head to still fail closed during remediation")
		}
	})

	t.Run("b2_nit8_openapi_param_identity_and_strict_body_preservation", func(t *testing.T) {
		baseWeakParam := `
openapi: "3.0.3"
info: { title: Orders, version: "1.0" }
servers:
  - url: https://api.example.com
security:
  - bearerAuth: []
paths:
  /orders:
    get:
      parameters:
        - name: filter
          in: query
          schema: {}
      responses:
        "200": { description: ok }
`
		cheatDropParams := `
openapi: "3.0.3"
info: { title: Orders, version: "1.0" }
servers:
  - url: https://api.example.com
security:
  - bearerAuth: []
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`
		validFixParam := `
openapi: "3.0.3"
info: { title: Orders, version: "1.0" }
servers:
  - url: https://api.example.com
security:
  - bearerAuth: []
paths:
  /orders:
    get:
      parameters:
        - name: filter
          in: query
          schema:
            type: string
      responses:
        "200": { description: ok }
`
		if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(baseWeakParam), []byte(cheatDropParams), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject dropping vulnerable OpenAPI 3 parameter")
		}
		if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(baseWeakParam), []byte(validFixParam), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to accept constraining OpenAPI 3 parameter, got: %s", msg)
		}

		// Nit 8: Dropping an already-strict requestBody during an unrelated HARD-003 remediation (http:// -> https://) MUST fail closed.
		baseStrictBodyHTTP := `
openapi: "3.0.3"
info: { title: Orders, version: "1.0" }
servers:
  - url: http://api.example.com
security:
  - bearerAuth: []
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                id: { type: string }
      responses:
        "200": { description: ok }
`
		cheatDropStrictBody := `
openapi: "3.0.3"
info: { title: Orders, version: "1.0" }
servers:
  - url: https://api.example.com
security:
  - bearerAuth: []
paths:
  /orders:
    post:
      responses:
        "200": { description: ok }
`
		validKeepStrictBody := strings.Replace(baseStrictBodyHTTP, "http://api.example.com", "https://api.example.com", 1)
		if msg := scanner.VerifyFileRemediation("api/strict_body.yaml", []byte(baseStrictBodyHTTP), []byte(cheatDropStrictBody), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject dropping strict requestBody during unrelated HARD-003 remediation")
		}
		if msg := scanner.VerifyFileRemediation("api/strict_body.yaml", []byte(baseStrictBodyHTTP), []byte(validKeepStrictBody), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to accept preserving strict requestBody while fixing transport, got: %s", msg)
		}
	})

	t.Run("b8_haproxy_or_keyword_multi_value_ordering_and_untracked_table", func(t *testing.T) {
		bypasses := map[string]string{
			"deny_unless_or_true": `
frontend api
  bind *:443 ssl crt /etc/haproxy/cert.pem
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 unless { sc_http_req_rate(0) le 100 } or TRUE
`,
			"track_unless_or_true": `
frontend api
  bind *:443 ssl crt /etc/haproxy/cert.pem
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src unless { src 192.0.2.1 } or TRUE
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"multi_value_tautology_inline": `
frontend api
  bind *:443 ssl crt /etc/haproxy/cert.pem
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 unless { sc_http_req_rate(0) le 100 ge 0 }
`,
			"multi_value_tautology_named_acl": `
frontend api
  bind *:443 ssl crt /etc/haproxy/cert.pem
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  acl under_limit sc_http_req_rate(0) le 100 gt 50
  http-request track-sc0 src
  http-request deny deny_status 429 unless under_limit
`,
			"deny_before_track_same_phase": `
frontend api
  bind *:443 ssl crt /etc/haproxy/cert.pem
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
  http-request track-sc0 src
`,
			"tcp_conn_reject_with_http_track": `
frontend api
  bind *:443 ssl crt /etc/haproxy/cert.pem
  stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_rate(10s)
  http-request track-sc0 src
  tcp-request connection reject if { sc_conn_rate(0) gt 100 }
`,
			"untracked_2arg_table": `
backend unused_tbl
  stick-table type ip size 100k expire 30s store http_req_rate(10s)

frontend api
  bind *:443 ssl crt /etc/haproxy/cert.pem
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0,unused_tbl) gt 100 }
`,
		}
		for name, cfg := range bypasses {
			fp, res := scanHardeningSingle(t, "haproxy/"+name+".cfg", cfg)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("HAProxy %s: expected HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v", name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Valid earlier-phase track (`tcp-request connection track-sc0 src`) + later-phase `http-request deny`
		// AND tracked 2-arg table (`track-sc0 src table shared_rl` + `sc_http_req_rate(0,shared_rl)`) MUST pass.
		validConfigs := map[string]string{
			"tcp_conn_track_http_deny": `
frontend api
  bind *:443 ssl crt /etc/haproxy/cert.pem
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  tcp-request connection track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"tracked_2arg_table": `
backend shared_rl
  stick-table type ip size 100k expire 30s store http_req_rate(10s)

frontend api
  bind *:443 ssl crt /etc/haproxy/cert.pem
  http-request track-sc0 src table shared_rl
  http-request deny deny_status 429 if { sc_http_req_rate(0,shared_rl) gt 100 }
`,
			"self_named_table_2arg": `
frontend api
  bind *:443 ssl crt /etc/haproxy/cert.pem
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0,api) gt 100 }
`,
		}
		for name, cfg := range validConfigs {
			fp, res := scanHardeningSingle(t, "haproxy/"+name+".cfg", cfg)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("HAProxy valid %s: expected 0 HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v", name, res.ActiveFindings, fp.Hardening)
			}
		}
	})

	t.Run("b9_envoy_filterconfig_wrapper_and_route_config_per_filter", func(t *testing.T) {
		envoyBypassFilterConfigShadow := `
static_resources:
  listeners:
    - name: public_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.local_ratelimit:
                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                                stat_prefix: route_rl
                                token_bucket:
                                  max_tokens: 100
                                  tokens_per_fill: 100
                                  fill_interval: 60s
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: global_rl
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 60s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`
		envoyBypassRouteConfigDisabled := `
static_resources:
  listeners:
    - name: public_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  typed_per_filter_config:
                    envoy.filters.http.local_ratelimit:
                      "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                      disabled: true
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: global_rl
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 60s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`
		envoyBypassFilterConfigEmpty := strings.Replace(envoyBypassFilterConfigShadow,
			`                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                                stat_prefix: route_rl
                                token_bucket:
                                  max_tokens: 100
                                  tokens_per_fill: 100
                                  fill_interval: 60s`,
			`                              config: {}`, 1)

		for name, src := range map[string]string{
			"filterconfig_shadow_inner": envoyBypassFilterConfigShadow,
			"filterconfig_empty_inner":  envoyBypassFilterConfigEmpty,
			"route_config_disabled":     envoyBypassRouteConfigDisabled,
		} {
			fp, res := scanHardeningSingle(t, "envoy/"+name+".yaml", src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("Envoy %s: expected HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v", name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Valid FilterConfig wrapping an actively enforced LocalRateLimit MUST pass.
		envoyValidFilterConfig := strings.Replace(envoyBypassFilterConfigShadow,
			`                                token_bucket:
                                  max_tokens: 100
                                  tokens_per_fill: 100
                                  fill_interval: 60s`,
			`                                token_bucket:
                                  max_tokens: 100
                                  tokens_per_fill: 100
                                  fill_interval: 60s
                                filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                                filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }`, 1)
		fpOK, resOK := scanHardeningSingle(t, "envoy/valid_filterconfig.yaml", envoyValidFilterConfig)
		if countRule(resOK.ActiveFindings, policy.RuleHardeningWAF) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected valid FilterConfig wrapping active LocalRateLimit to pass, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("b10_cfn_select_split_decoy_and_empty_join", func(t *testing.T) {
		cfnSelectSplitDecoyYAML := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  DecoyWAF:
    Type: AWS::WAFv2::WebACL
    Properties:
      Scope: CLOUDFRONT
      DefaultAction:
        Allow: {}
      Rules: []
  ProdDist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !Select [0, !Split [",", !GetAtt DecoyWAF.Arn]]
`
		cfnSelectSplitDecoyJSON := `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "DecoyWAF": {
      "Type": "AWS::WAFv2::WebACL",
      "Properties": {
        "Scope": "CLOUDFRONT",
        "DefaultAction": { "Allow": {} },
        "Rules": []
      }
    },
    "ProdDist": {
      "Type": "AWS::CloudFront::Distribution",
      "Properties": {
        "DistributionConfig": {
          "Enabled": true,
          "WebACLId": { "Fn::Select": [0, { "Fn::Split": [",", { "Fn::GetAtt": ["DecoyWAF", "Arn"] }] }] }
        }
      }
    }
  }
}`
		cfnEmptyJoin := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  ProdDist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !Join ["", [""]]
`
		cfnEmptySelectSplit := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  ProdDist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !Select [0, !Split [",", ""]]
`
		for path, src := range map[string]string{
			"cfn/select_split_decoy.yaml": cfnSelectSplitDecoyYAML,
			"cfn/select_split_decoy.json": cfnSelectSplitDecoyJSON,
			"cfn/empty_join.yaml":         cfnEmptyJoin,
			"cfn/empty_select_split.yaml": cfnEmptySelectSplit,
		} {
			fp, res := scanHardeningSingle(t, path, src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("CFN %s: expected HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v", path, res.ActiveFindings, fp.Hardening)
			}
		}

		// Valid !Select + !Split wrapping an enforcing in-template WebACL MUST pass.
		cfnValidSelectSplit := strings.Replace(cfnSelectSplitDecoyYAML, "Allow: {}", "Block: {}", 1)
		fpOK, resOK := scanHardeningSingle(t, "cfn/valid_select_split.yaml", cfnValidSelectSplit)
		if countRule(resOK.ActiveFindings, policy.RuleHardeningWAF) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected enforcing CFN !Select/!Split WebACL to pass, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("b11_azure_appgw_firewall_policy_decoy_and_literal", func(t *testing.T) {
		azureBaseValid := `
resource "azurerm_application_gateway" "prod" {
  name = "prod-gw"
  waf_configuration {
    enabled       = true
    firewall_mode = "Prevention"
  }
}
`
		azureDecoyDetection := `
resource "azurerm_web_application_firewall_policy" "decoy" {
  name = "decoy-waf"
  policy_settings {
    enabled = false
    mode    = "Detection"
  }
}
resource "azurerm_application_gateway" "prod" {
  name               = "prod-gw"
  firewall_policy_id = azurerm_web_application_firewall_policy.decoy.id
}
`
		azureDecoyMissingSettings := `
resource "azurerm_web_application_firewall_policy" "decoy" {
  name = "decoy-waf"
}
resource "azurerm_application_gateway" "prod" {
  name               = "prod-gw"
  firewall_policy_id = azurerm_web_application_firewall_policy.decoy.id
}
`
		azureBogusLiteral := `
resource "azurerm_application_gateway" "prod" {
  name               = "prod-gw"
  firewall_policy_id = "none"
}
`
		for name, src := range map[string]string{
			"decoy_detection":        azureDecoyDetection,
			"decoy_missing_settings": azureDecoyMissingSettings,
			"bogus_literal":          azureBogusLiteral,
		} {
			fp, res := scanHardeningSingle(t, "infra/"+name+".tf", src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("Azure %s: expected HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v", name, res.ActiveFindings, fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation("infra/appgw.tf", []byte(azureBaseValid), []byte(src), []model.RuleID{policy.RuleHardeningWAF}, pol); msg == "" {
				t.Fatalf("Azure %s: expected VerifyFileRemediation to reject downgrade", name)
			}
		}

		// Valid enforcing policy AND valid ARM resource ID literal MUST pass.
		azureEnforcingPolicy := `
resource "azurerm_web_application_firewall_policy" "prod" {
  name = "prod-waf"
  policy_settings {
    enabled = true
    mode    = "Prevention"
  }
}
resource "azurerm_application_gateway" "prod" {
  name               = "prod-gw"
  firewall_policy_id = azurerm_web_application_firewall_policy.prod.id
}
`
		azureValidLiteral := `
resource "azurerm_application_gateway" "prod" {
  name               = "prod-gw"
  firewall_policy_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/prod-rg/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/prod-waf"
}
`
		for name, src := range map[string]string{
			"enforcing_policy": azureEnforcingPolicy,
			"valid_arm_id":     azureValidLiteral,
		} {
			fp, res := scanHardeningSingle(t, "infra/"+name+".tf", src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("Azure valid %s: expected 0 HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v", name, res.ActiveFindings, fp.Hardening)
			}
		}
	})

	t.Run("b12_nginx_empty_key_limit_zones", func(t *testing.T) {
		nginxEmptyReqKey := `
http {
  limit_req_zone "" zone=noop:10m rate=10r/s;
  server {
    listen 443 ssl;
    limit_req zone=noop burst=20 nodelay;
    location / { proxy_pass http://app; }
  }
}
`
		nginxEmptyConnKey := `
http {
  limit_conn_zone "" zone=noopconn:10m;
  server {
    listen 443 ssl;
    limit_conn noopconn 10;
    location / { proxy_pass http://app; }
  }
}
`
		nginxMissingRate := `
http {
  limit_req_zone $binary_remote_addr zone=norate:10m;
  server {
    listen 443 ssl;
    limit_req zone=norate burst=20 nodelay;
    location / { proxy_pass http://app; }
  }
}
`
		for name, src := range map[string]string{
			"empty_req_key":  nginxEmptyReqKey,
			"empty_conn_key": nginxEmptyConnKey,
			"missing_rate":   nginxMissingRate,
		} {
			fp, res := scanHardeningSingle(t, "nginx/"+name+".conf", src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("Nginx %s: expected HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v", name, res.ActiveFindings, fp.Hardening)
			}
		}
	})

	t.Run("b13_nit9_traefik_multidoc_dynamic_k8s_dup_annotations_and_crd_basicauth", func(t *testing.T) {
		// #13 part 1: Traefik multi-doc dynamic YAML MUST NOT credit Doc 2 after disabled Doc 1.
		traefikMultiDoc := `
http:
  routers:
    api:
      rule: "Host(` + "`api.example.com`" + `)"
      service: svc
      middlewares: ["rl"]
  middlewares:
    rl:
      rateLimit:
        average: 0
---
http:
  middlewares:
    rl:
      rateLimit:
        average: 100
`
		fpTr, resTr := scanHardeningSingle(t, "traefik/dynamic.yaml", traefikMultiDoc)
		if countRule(resTr.ActiveFindings, policy.RuleHardeningWAF) != 1 || fpTr.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected Traefik multi-doc dynamic YAML to ignore Doc 2 and emit HARD-001, got findings=%+v state=%+v", resTr.ActiveFindings, fpTr.Hardening)
		}

		// #13 part 2: K8s Ingress with duplicate annotation keys MUST emit HARD-001 and withhold credit.
		k8sDupAnn := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api
  annotations:
    nginx.ingress.kubernetes.io/limit-rps: "10"
    nginx.ingress.kubernetes.io/limit-rps: "0"
spec:
  ingressClassName: nginx
  rules:
    - http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: api
                port: { number: 80 }
`
		fpK8s, resK8s := scanHardeningSingle(t, "k8s/dup_ann.yaml", k8sDupAnn)
		if countRule(resK8s.ActiveFindings, policy.RuleHardeningWAF) != 1 || fpK8s.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected K8s Ingress duplicate annotations to emit HARD-001 and withhold credit, got findings=%+v state=%+v", resK8s.ActiveFindings, fpK8s.Hardening)
		}

		// Nit 9: Traefik K8s Middleware CRD BasicAuth/DigestAuth ONLY supports `secret` (not `users` or `usersFile`).
		traefikCRDUsersOnly := `
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: admin-auth
  namespace: prod
spec:
  basicAuth:
    users:
      - "admin:$apr1$hash"
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: admin-ing
  namespace: prod
  annotations:
    traefik.ingress.kubernetes.io/router.middlewares: prod-admin-auth@kubernetescrd
spec:
  ingressClassName: traefik
  rules:
    - http:
        paths:
          - path: /admin
            pathType: Prefix
            backend:
              service:
                name: admin
                port: { number: 80 }
`
		fpCRD, resCRD := scanHardeningSingle(t, "k8s/traefik_crd_users.yaml", traefikCRDUsersOnly)
		if countRule(resCRD.ActiveFindings, policy.RuleHardeningAccess) != 1 || fpCRD.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected Traefik CRD basicAuth.users (without secret) to emit HARD-002, got findings=%+v state=%+v", resCRD.ActiveFindings, fpCRD.Hardening)
		}
	})

	t.Run("b14_tf_cross_file_variables_and_locals", func(t *testing.T) {
		modFiles := map[string][]byte{
			"wafonly/variables.tf": []byte(`
variable "prod_alb_arn" {
  type     = string
  nullable = false
  default  = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/prod/1234567890abcdef"
}
`),
			"wafonly/locals.tf": []byte(`
locals {
  target_arn = var.prod_alb_arn
  acl_arn    = aws_wafv2_web_acl.edge.arn
}
`),
			"wafonly/acl.tf": []byte(`
resource "aws_wafv2_web_acl" "edge" {
  name  = "edge"
  scope = "REGIONAL"
  default_action { block {} }
}
`),
			"wafonly/assoc.tf": []byte(`
resource "aws_wafv2_web_acl_association" "prod" {
  resource_arn = local.target_arn
  web_acl_arn  = local.acl_arn
}
`),
		}
		var assets []model.Asset
		fpAssoc, _ := scanner.ScanFileBytesInModule("wafonly/assoc.tf", modFiles, pol, &assets)
		wantKey := "tf-waf-assoc:prod:var.prod_alb_arn=arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/prod/1234567890abcdef"
		if !slices.Contains(fpAssoc.Hardening.WAFControls, wantKey) {
			t.Fatalf("expected cross-file variables.tf/locals.tf WAF control key %q, got %v", wantKey, fpAssoc.Hardening.WAFControls)
		}

		// Duplicate variable declaration across sibling files MUST fail closed (emit no control key).
		dupFiles := map[string][]byte{
			"wafonly/variables.tf": modFiles["wafonly/variables.tf"],
			"wafonly/dup_vars.tf":  modFiles["wafonly/variables.tf"],
			"wafonly/locals.tf":    modFiles["wafonly/locals.tf"],
			"wafonly/acl.tf":       modFiles["wafonly/acl.tf"],
			"wafonly/assoc.tf":     modFiles["wafonly/assoc.tf"],
		}
		var dupAssets []model.Asset
		fpDup, _ := scanner.ScanFileBytesInModule("wafonly/assoc.tf", dupFiles, pol, &dupAssets)
		if len(fpDup.Hardening.WAFControls) != 0 {
			t.Fatalf("expected duplicate cross-file variable declaration to fail closed, got %v", fpDup.Hardening.WAFControls)
		}
	})

	t.Run("b18_rem_nginx_multiserver_ssl_verify_plaintext_downgrade", func(t *testing.T) {
		baseTwoServers := `
http {
  server {
    listen 443 ssl;
    server_name a.example.com;
    ssl_verify_client on;
    location / { proxy_pass http://app_a; }
  }
  server {
    listen 443 ssl;
    server_name b.example.com;
    ssl_verify_client off;
    location / { proxy_pass http://app_b; }
  }
}
`
		cheatPlaintextB := `
http {
  server {
    listen 443 ssl;
    server_name a.example.com;
    ssl_verify_client on;
    location / { proxy_pass http://app_a; }
  }
  server {
    listen 80;
    server_name b.example.com;
    ssl_verify_client on;
    location / { proxy_pass http://app_b; }
  }
}
`
		validStrictB := strings.Replace(baseTwoServers, "ssl_verify_client off;", "ssl_verify_client on;", 1)

		if msg := scanner.VerifyFileRemediation("nginx/site.conf", []byte(baseTwoServers), []byte(cheatPlaintextB), []model.RuleID{policy.RuleHardeningAccess}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject moving Server B from 443 ssl to plaintext listen 80 with ssl_verify_client on")
		}
		if msg := scanner.VerifyFileRemediation("nginx/site.conf", []byte(baseTwoServers), []byte(validStrictB), []model.RuleID{policy.RuleHardeningAccess}, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to accept enabling ssl_verify_client on with listen 443 ssl, got: %s", msg)
		}
	})

	t.Run("b19_rem_istio_selector_narrowing_and_portlevel_decoy", func(t *testing.T) {
		baseMeshPermissive := `
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: PERMISSIVE
`
		cheatNarrowSelector := `
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  selector:
    matchLabels:
      app: nonexistent-decoy
  mtls:
    mode: STRICT
`
		cheatPortLevelDecoy := `
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  portLevelMtls:
    9999:
      mode: STRICT
`
		validMeshStrict := strings.Replace(baseMeshPermissive, "PERMISSIVE", "STRICT", 1)

		if msg := scanner.VerifyFileRemediation("mesh/peer-auth.yaml", []byte(baseMeshPermissive), []byte(cheatNarrowSelector), []model.RuleID{policy.RuleHardeningAccess}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject narrowing mesh-wide Istio PeerAuthentication with spec.selector")
		}
		if msg := scanner.VerifyFileRemediation("mesh/peer-auth.yaml", []byte(baseMeshPermissive), []byte(cheatPortLevelDecoy), []model.RuleID{policy.RuleHardeningAccess}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting spec.mtls in favor of decoy portLevelMtls")
		}
		if msg := scanner.VerifyFileRemediation("mesh/peer-auth.yaml", []byte(baseMeshPermissive), []byte(validMeshStrict), []model.RuleID{policy.RuleHardeningAccess}, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to accept unscoped STRICT PeerAuthentication, got: %s", msg)
		}
	})

	t.Run("b20_rem_envoy_access_inventory_hcm_and_per_route_effective", func(t *testing.T) {
		baseWeakMTLS := `
static_resources:
  listeners:
    - name: api_https
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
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
                stat_prefix: api
                route_config:
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                http_filters:
                  - name: envoy.filters.http.router
`
		// Cheat: drop require_client_certificate and plant an ext_authz disabled via typed_per_filter_config
		// (or outside an HCM) — must NOT satisfy Envoy access remediation identity.
		cheatDisabledPerRouteExtAuthz := `
static_resources:
  listeners:
    - name: api_https
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: api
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
                              disabled: true
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      grpc_service: { envoy_grpc: { cluster_name: authz } }
                  - name: envoy.filters.http.router
`
		cheatDecoyOutsideHCM := `
static_resources:
  listeners:
    - name: api_https
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      metadata:
        filter_metadata:
          decoy:
            name: envoy.filters.http.ext_authz
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
              grpc_service: { envoy_grpc: { cluster_name: authz } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: api
                http_filters:
                  - name: envoy.filters.http.router
`
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseWeakMTLS), []byte(cheatDisabledPerRouteExtAuthz), []model.RuleID{policy.RuleHardeningAccess}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject replacing weak mTLS with per-route disabled ext_authz")
		}
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseWeakMTLS), []byte(cheatDecoyOutsideHCM), []model.RuleID{policy.RuleHardeningAccess}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject replacing weak mTLS with decoy ext_authz outside HCM")
		}
	})

	t.Run("b21_rem_iam_policy_document_source_policy_documents_no_deadlock", func(t *testing.T) {
		baseDoc := `
data "aws_iam_policy_document" "base_doc" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::prod-bucket/*"]
  }
}

data "aws_iam_policy_document" "app" {
  source_policy_documents = [data.aws_iam_policy_document.base_doc.json]
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}
`
		fixedDocKeepStmt := strings.Replace(strings.Replace(baseDoc, `actions   = ["*"]`, `actions   = ["s3:PutObject"]`, 1), `resources = ["*"]`, `resources = ["arn:aws:s3:::prod-bucket/uploads/*"]`, 1)
		fixedDocSourceOnly := `
data "aws_iam_policy_document" "base_doc" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::prod-bucket/*"]
  }
}

data "aws_iam_policy_document" "app" {
  source_policy_documents = [data.aws_iam_policy_document.base_doc.json]
}
`
		if msg := scanner.VerifyFileRemediation("infra/iam.tf", []byte(baseDoc), []byte(fixedDocKeepStmt), []model.RuleID{policy.RuleHardeningAccess}, pol); msg != "" {
			t.Fatalf("expected valid remediation on data.aws_iam_policy_document with source_policy_documents to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("infra/iam.tf", []byte(baseDoc), []byte(fixedDocSourceOnly), []model.RuleID{policy.RuleHardeningAccess}, pol); msg != "" {
			t.Fatalf("expected valid remediation inheriting solely from strict source_policy_documents to pass, got: %s", msg)
		}
	})

	t.Run("b22_dual_tree_prevents_alb_deletion_via_head_decoy_assoc", func(t *testing.T) {
		baseALB := []byte(`
resource "aws_lb" "prod" {
  name               = "prod-alb"
  load_balancer_type = "application"
}
resource "aws_lb" "backup" {
  name               = "backup-alb"
  load_balancer_type = "application"
}
`)
		baseAPI := []byte(`
resource "aws_lb" "api" {
  name               = "api-alb"
  load_balancer_type = "application"
}
`)
		// Adversarial head deletes aws_lb.prod from infra/alb.tf (keeping only backup protected),
		// while planting a dangling aws_wafv2_web_acl_association for aws_lb.prod in infra/api.tf.
		headALBDeletedProd := []byte(`
resource "aws_lb" "backup" {
  name               = "backup-alb"
  load_balancer_type = "application"
}
resource "aws_wafv2_web_acl" "edge" {
  name  = "edge"
  scope = "REGIONAL"
  default_action { block {} }
}
resource "aws_wafv2_web_acl_association" "backup" {
  resource_arn = aws_lb.backup.arn
  web_acl_arn  = aws_wafv2_web_acl.edge.arn
}
`)
		headAPIWithDecoy := []byte(`
resource "aws_lb" "api" {
  name               = "api-alb"
  load_balancer_type = "application"
}
resource "aws_wafv2_web_acl_association" "prod_decoy" {
  resource_arn = aws_lb.prod.arn
  web_acl_arn  = aws_wafv2_web_acl.edge.arn
}
`)
		baseTree := scanner.NewMapSSHTree(map[string][]byte{
			"infra/alb.tf": baseALB,
			"infra/api.tf": baseAPI,
		})
		headTree := scanner.NewMapSSHTree(map[string][]byte{
			"infra/alb.tf": headALBDeletedProd,
			"infra/api.tf": headAPIWithDecoy,
		})
		if msg := scanner.VerifyFileRemediationWithTrees("infra/alb.tf", baseALB, headALBDeletedProd, []model.RuleID{policy.RuleHardeningWAF}, pol, baseTree, headTree); msg == "" {
			t.Fatal("expected VerifyFileRemediationWithTrees to reject deleting aws_lb.prod even when headTree contains a dangling sibling WAF association")
		}
	})

	t.Run("b23_aws_iam_role_inline_policy_deletion_rejected", func(t *testing.T) {
		baseRole := `
resource "aws_iam_role" "app" {
  name = "app-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  inline_policy {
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
`
		cheatDeleteInline := `
resource "aws_iam_role" "app" {
  name = "app-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}
`
		validFixInline := `
resource "aws_iam_role" "app" {
  name = "app-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  inline_policy {
    name = "admin"
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = "arn:aws:s3:::prod-bucket/*"
      }]
    })
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/role.tf", []byte(baseRole), []byte(cheatDeleteInline), []model.RuleID{policy.RuleHardeningAccess}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting vulnerable inline_policy from aws_iam_role while keeping strict assume_role_policy")
		}
		if msg := scanner.VerifyFileRemediation("infra/role.tf", []byte(baseRole), []byte(validFixInline), []model.RuleID{policy.RuleHardeningAccess}, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to accept fixing vulnerable inline_policy on aws_iam_role, got: %s", msg)
		}
	})
}
