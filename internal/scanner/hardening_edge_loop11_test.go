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

func loop11EdgeHardeningPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = model.PackHardening
	return pol
}

func loop11EdgeCountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if !f.Exempted && f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func buildCFNSelectSplitOOMYAML(commaCount, reps int) string {
	var b strings.Builder
	b.WriteString("AWSTemplateFormatVersion: \"2010-09-09\"\n")
	b.WriteString("Resources:\n")
	b.WriteString("  Dist:\n")
	b.WriteString("    Type: AWS::CloudFront::Distribution\n")
	b.WriteString("    Properties:\n")
	b.WriteString("      DistributionConfig:\n")
	b.WriteString("        WebACLId:\n")
	b.WriteString("          Fn::Select:\n")
	b.WriteString("            - 0\n")
	b.WriteString("            - Fn::Split:\n")
	b.WriteString("                - \",\"\n")
	b.WriteString("                - Fn::Sub:\n")
	b.WriteString("                    - \"")
	for i := 0; i < reps; i++ {
		b.WriteString("${a}")
	}
	b.WriteString("\"\n")
	b.WriteString("                    - a: !Sub \"${AWS::Region}")
	b.WriteString(strings.Repeat(",", commaCount))
	b.WriteString("\"\n")
	return b.String()
}

func TestHardeningEdgeLoop11(t *testing.T) {
	t.Parallel()
	pol := loop11EdgeHardeningPolicy(t)

	t.Run("b5_cfn_edge_select_split_oom_bounded_and_fail_closed", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			commaCount int
			reps       int
		}{
			{name: "reps_80_60kb_commas", commaCount: 60000, reps: 80},
			{name: "reps_2048_60kb_commas", commaCount: 60000, reps: 2048},
			{name: "single_piece_60kb_commas", commaCount: 60000, reps: 1},
			{name: "just_over_segment_cap", commaCount: maxCFNEdgeTemplatePieces + 5, reps: 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := buildCFNSelectSplitOOMYAML(tc.commaCount, tc.reps)
				start := time.Now()
				fp, _ := ScanFileBytes("cfn/select_split_oom.yaml", []byte(cfg), pol, nil)
				elapsed := time.Since(start)
				if elapsed >= 2*time.Second {
					t.Fatalf("CFN Select/Split OOM (%s) took %v (want <2s)", tc.name, elapsed)
				}
				wafFindings := loop11EdgeCountRule(fp.Findings, policy.RuleHardeningWAF)
				if wafFindings == 0 || wafFindings > 5 {
					t.Fatalf("CFN Select/Split OOM (%s): expected 1..5 LATIS-HARD-001 findings, got %d: %+v",
						tc.name, wafFindings, fp.Findings)
				}
				if fp.Hardening.HasWAFOrRateLimit || len(fp.Hardening.WAFControls) != 0 {
					t.Fatalf("CFN Select/Split OOM (%s): expected fail-closed HasWAFOrRateLimit=false, got %+v",
						tc.name, fp.Hardening)
				}
				if !fp.Hardening.HasMissingWAFOrRateLimit {
					t.Fatalf("CFN Select/Split OOM (%s): expected HasMissingWAFOrRateLimit=true", tc.name)
				}
			})
		}

		t.Run("dynamic_var_amplification_hits_budget_fast", func(t *testing.T) {
			// Nested Fn::Sub binding amplification with zero static bytes still trips piece/visit budget.
			cfg := `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Select:
            - 0
            - Fn::Split:
                - ","
                - Fn::Sub:
                    - "${c}${c}${c}${c}${c}${c}${c}${c}${c}${c}${c}${c}${c}${c}${c}${c}"
                    - c:
                        Fn::Sub:
                          - "${b}${b}${b}${b}${b}${b}${b}${b}${b}${b}${b}${b}${b}${b}${b}${b}"
                          - b:
                              Fn::Sub:
                                - "${a}${a}${a}${a}${a}${a}${a}${a}${a}${a}${a}${a}${a}${a}${a}${a}"
                                - a: !Sub "${AWS::Region}"
`
			start := time.Now()
			fp, _ := ScanFileBytes("cfn/sub_amp.yaml", []byte(cfg), pol, nil)
			if elapsed := time.Since(start); elapsed >= 2*time.Second {
				t.Fatalf("CFN dynamic Sub amplification took %v (want <2s)", elapsed)
			}
			if wafFindings := loop11EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings == 0 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("expected fail-closed LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					fp.Findings, fp.Hardening)
			}
		})

		t.Run("static_split_over_segment_cap_fails_closed", func(t *testing.T) {
			cfg := fmt.Sprintf(`AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Select:
            - 0
            - Fn::Split:
                - ","
                - "arn:aws:wafv2:us-east-1:123456789012:global/webacl/ok/11111111-1111-1111-1111-111111111111%s"
`, strings.Repeat(",", maxCFNEdgeTemplatePieces+10))
			start := time.Now()
			fp, _ := ScanFileBytes("cfn/static_split_cap.yaml", []byte(cfg), pol, nil)
			if elapsed := time.Since(start); elapsed >= 2*time.Second {
				t.Fatalf("CFN static split cap took %v (want <2s)", elapsed)
			}
			if wafFindings := loop11EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings == 0 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("expected fail-closed LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					fp.Findings, fp.Hardening)
			}
		})

		t.Run("valid_select_split_sub_passes", func(t *testing.T) {
			cfg := `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Select:
            - 1
            - Fn::Split:
                - ","
                - !Sub "${AWS::Region},arn:aws:wafv2:us-east-1:123456789012:global/webacl/ok/11111111-1111-1111-1111-111111111111"
`
			fp, _ := ScanFileBytes("cfn/valid_select_split.yaml", []byte(cfg), pol, nil)
			if wafFindings := loop11EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("expected valid Select/Split/Sub to pass, got findings=%+v state=%+v", fp.Findings, fp.Hardening)
			}
		})
	})

	t.Run("b6_haproxy_allow_intervals_converters_and_quoted_options", func(t *testing.T) {
		badConfigs := map[string]string{
			"repro1_untracked_named_stick_table": `
backend unused_tbl
  stick-table type ip size 100k expire 30s store http_req_rate(10s)

frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { src_http_req_rate(unused_tbl) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"repro1b_referenced_backend_dead_track_sc": `
backend unused_tbl
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc1 src if FALSE

frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { src_http_req_rate(unused_tbl) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
  default_backend unused_tbl
`,
			"repro2a_dead_sc_inc_gpc0_if_false": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_gpc0_rate(0) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request sc-inc-gpc0(0) if FALSE
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"repro2b_wrong_slot_untracked_sc_inc_gpc0_1": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_gpc0_rate(0) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request sc-inc-gpc0(1)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"repro2c_wrong_slot_different_table_sc_inc_gpc0_1": `
backend other_tbl
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)

frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request track-sc1 src table other_tbl
  http-request allow if { sc_gpc0_rate(0) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request sc-inc-gpc0(1)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"repro2d_pre_track_sc_inc_gpc0_0": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request sc-inc-gpc0(0)
  http-request track-sc0 src
  http-request allow if { sc_gpc0_rate(0) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"repro3a_converter_mul_zero": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0),mul(0) gt 100 }
`,
			"repro3b_converter_paren_free_neg": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc0_http_req_rate,neg gt 100 }
`,
			"repro3c_converter_src_neg": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { src_http_req_rate,neg gt 100 }
`,
			"repro4a_quoted_hdr_if_injection": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl too_fast sc_http_req_rate(0) gt 100
  http-request deny deny_status 429 hdr X-A "if" hdr X-B "too_fast" hdr X-C "||" if FALSE
`,
			"repro4b_unquoted_hdr_if_injection": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl too_fast sc_http_req_rate(0) gt 100
  http-request deny deny_status 429 hdr X-A if hdr X-B too_fast hdr X-C "||" if FALSE
`,
			"repro4c_string_opt_if_injection": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl too_fast sc_http_req_rate(0) gt 100
  http-request deny deny_status 429 string "if" if FALSE
`,
			"repro4d_quoted_hdr_kw_with_unquoted_if_arg": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl too_fast sc_http_req_rate(0) gt 100
  http-request deny deny_status 429 "hdr" X-A if "hdr" X-B too_fast if FALSE
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if wafFindings := loop11EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy bypass %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodConfigs := map[string]string{
			"valid_hdr_quoted_val_with_if": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl too_fast sc_http_req_rate(0) gt 100
  http-request deny deny_status 429 hdr X-RateLimit "exceeded" if too_fast
`,
			"valid_content_type_and_string_options_with_if": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl too_fast sc_http_req_rate(0) gt 100
  http-request deny status 429 content-type application/json string '{"err":"if exceeded"}' if too_fast
`,
			"valid_reachable_sc_inc_gpc0_0": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_gpc0_rate(0) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"valid_referenced_backend_tracks_named_table": `
backend app_be
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc1 src

frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { src_http_req_rate(app_be) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
  default_backend app_be
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if wafFindings := loop11EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy valid %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("nit2_cfn_throttling_nonfinite_float_rejected", func(t *testing.T) {
		badValues := []string{
			"+Inf",
			"Inf",
			"Infinity",
			"+Infinity",
			"-Inf",
			".inf",
			"+.inf",
			"NaN",
			`"+Inf"`,
			`"Infinity"`,
			`"NaN"`,
		}
		for _, val := range badValues {
			t.Run("yaml_method_settings_"+val, func(t *testing.T) {
				cfg := fmt.Sprintf(`AWSTemplateFormatVersion: "2010-09-09"
Resources:
  ProdStage:
    Type: AWS::ApiGateway::Stage
    Properties:
      StageName: prod
      MethodSettings:
        - ResourcePath: "/*"
          HttpMethod: "*"
          ThrottlingRateLimit: %s
`, val)
				fp, _ := ScanFileBytes("cfn/apigw_inf.yaml", []byte(cfg), pol, nil)
				if wafFindings := loop11EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("ThrottlingRateLimit=%s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						val, fp.Findings, fp.Hardening)
				}
			})
			t.Run("yaml_default_route_settings_"+val, func(t *testing.T) {
				cfg := fmt.Sprintf(`AWSTemplateFormatVersion: "2010-09-09"
Resources:
  ProdStage:
    Type: AWS::ApiGatewayV2::Stage
    Properties:
      StageName: prod
      DefaultRouteSettings:
        ThrottlingBurstLimit: %s
`, val)
				fp, _ := ScanFileBytes("cfn/apigwv2_inf.yaml", []byte(cfg), pol, nil)
				if wafFindings := loop11EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("ThrottlingBurstLimit=%s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						val, fp.Findings, fp.Hardening)
				}
			})
		}

		t.Run("json_quoted_infinity_rejected", func(t *testing.T) {
			cfg := `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "ProdStage": {
      "Type": "AWS::ApiGateway::Stage",
      "Properties": {
        "StageName": "prod",
        "MethodSettings": [
          { "ResourcePath": "/*", "HttpMethod": "*", "ThrottlingRateLimit": "+Inf" }
        ]
      }
    }
  }
}`
			fp, _ := ScanFileBytes("cfn/apigw_inf.json", []byte(cfg), pol, nil)
			if wafFindings := loop11EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("JSON ThrottlingRateLimit=+Inf: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					fp.Findings, fp.Hardening)
			}
		})

		t.Run("valid_finite_throttle_passes", func(t *testing.T) {
			cfg := `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  ProdStage:
    Type: AWS::ApiGateway::Stage
    Properties:
      StageName: prod
      MethodSettings:
        - ResourcePath: "/*"
          HttpMethod: "*"
          ThrottlingRateLimit: 100.5
`
			fp, _ := ScanFileBytes("cfn/apigw_valid.yaml", []byte(cfg), pol, nil)
			if wafFindings := loop11EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("expected valid finite ThrottlingRateLimit to pass, got findings=%+v state=%+v", fp.Findings, fp.Hardening)
			}
		})
	})

	t.Run("nit4_yamlNodeHasDuplicateKeys_depth_truncation_fails_closed", func(t *testing.T) {
		buildNested := func(depth int, withDup bool) *yaml.Node {
			var leaf *yaml.Node
			if withDup {
				leaf = &yaml.Node{
					Kind: yaml.MappingNode,
					Content: []*yaml.Node{
						{Kind: yaml.ScalarNode, Value: "k"},
						{Kind: yaml.ScalarNode, Value: "1"},
						{Kind: yaml.ScalarNode, Value: "k"},
						{Kind: yaml.ScalarNode, Value: "2"},
					},
				}
			} else {
				leaf = &yaml.Node{
					Kind: yaml.MappingNode,
					Content: []*yaml.Node{
						{Kind: yaml.ScalarNode, Value: "k"},
						{Kind: yaml.ScalarNode, Value: "1"},
					},
				}
			}
			cur := leaf
			for i := 0; i < depth; i++ {
				cur = &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{cur}}
			}
			return cur
		}

		if !yamlNodeHasDuplicateKeys(buildNested(70, true)) {
			t.Fatal("expected alias-free duplicate key nested at depth 70 to fail closed (return true)")
		}
		if !yamlNodeHasDuplicateKeys(buildNested(70, false)) {
			t.Fatal("expected alias-free YAML nested deeper than depth 64 to fail closed (return true)")
		}
		if yamlNodeHasDuplicateKeys(buildNested(60, false)) {
			t.Fatal("expected clean alias-free YAML at depth 60 to return false")
		}
		if !yamlNodeHasDuplicateKeys(buildNested(60, true)) {
			t.Fatal("expected duplicate key at depth 60 to return true")
		}
	})

	t.Run("nit5_envoy_untyped_per_filter_config_fails_closed", func(t *testing.T) {
		badConfigs := map[string]string{
			"untyped_local_ratelimit_pfc": `
static_resources:
  listeners:
    - name: pub_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  virtual_hosts:
                    - name: app
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app_cluster }
                          typed_per_filter_config:
                            envoy.filters.http.local_ratelimit:
                              stat_prefix: untyped_override
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: global_rl
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`,
			"untyped_global_ratelimit_pfc": `
static_resources:
  listeners:
    - name: pub_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  virtual_hosts:
                    - name: app
                      domains: ["*"]
                      rate_limits:
                        - actions: [{ remote_address: {} }]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app_cluster }
                          typed_per_filter_config:
                            envoy.filters.http.ratelimit:
                              vh_rate_limits: INCLUDE
                http_filters:
                  - name: envoy.filters.http.ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
                      domain: api
                      failure_mode_deny: true
                  - name: envoy.filters.http.router
`,
			"typedstruct_missing_type_url": `
static_resources:
  listeners:
    - name: pub_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  virtual_hosts:
                    - name: app
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app_cluster }
                          typed_per_filter_config:
                            envoy.filters.http.local_ratelimit:
                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              value:
                                stat_prefix: untyped_struct
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: global_rl
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`,
			"filterconfig_inner_missing_type": `
static_resources:
  listeners:
    - name: pub_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  virtual_hosts:
                    - name: app
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app_cluster }
                          typed_per_filter_config:
                            envoy.filters.http.local_ratelimit:
                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              config:
                                stat_prefix: inner_without_type
                                token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                                filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                                filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: global_rl
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := ScanFileBytes("envoy/"+name+".yaml", []byte(cfg), pol, nil)
				if wafFindings := loop11EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("Envoy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		t.Run("good_typed_local_ratelimit_pfc_passes", func(t *testing.T) {
			cfg := `
static_resources:
  listeners:
    - name: pub_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  virtual_hosts:
                    - name: app
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app_cluster }
                          typed_per_filter_config:
                            envoy.filters.http.local_ratelimit:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                              stat_prefix: route_rl
                              token_bucket: { max_tokens: 50, tokens_per_fill: 50, fill_interval: 1s }
                              filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                              filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: global_rl
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`
			fp, _ := ScanFileBytes("envoy/good_typed_pfc.yaml", []byte(cfg), pol, nil)
			if wafFindings := loop11EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("expected valid typed LocalRateLimit PFC to pass, got findings=%+v state=%+v", fp.Findings, fp.Hardening)
			}
		})
	})
}
