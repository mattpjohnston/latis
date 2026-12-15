package scanner_test

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func loop12EdgeHardeningPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = model.PackHardening
	return pol
}

func loop12EdgeCountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if !f.Exempted && f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func TestHardeningEdgeLoop12(t *testing.T) {
	pol := loop12EdgeHardeningPolicy(t)

	t.Run("b5_haproxy_quoted_if_shadowed_reachability_and_default_backend", func(t *testing.T) {
		badConfigs := map[string]string{
			"quoted_double_if_track_sc0_false": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src "if" FALSE
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"quoted_single_if_track_sc0_false": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src 'if' FALSE
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"quoted_unless_track_sc0_true": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src "unless" TRUE
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"quoted_double_if_sc_inc_gpc0_false": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_gpc0_rate(0) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request sc-inc-gpc0(0) "if" FALSE
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"quoted_single_unless_sc_inc_gpc0_true": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_gpc0_rate(0) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request sc-inc-gpc0(0) 'unless' TRUE
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"shadowed_sc_inc_gpc0_if": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_gpc0_rate(0) eq 0 } { sc_http_req_rate(0) gt 5 }
  http-request sc-inc-gpc0(0) if { sc_http_req_rate(0) gt 10 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"shadowed_sc_inc_gpc0_unless": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_gpc0_rate(0) eq 0 } { sc_http_req_rate(0) gt 5 }
  http-request sc-inc-gpc0(0) unless { sc_http_req_rate(0) le 10 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"shadowed_track_sc1_in_frontend": `
backend tbl2
  stick-table type ip size 100k expire 30s store http_req_rate(10s)

frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_http_req_rate(0) gt 5 }
  http-request track-sc1 src table tbl2 if { sc_http_req_rate(0) gt 10 }
  http-request deny deny_status 429 if { sc_http_req_rate(1) gt 100 }
`,
			"shadowed_track_sc1_in_backend": `
backend app_be
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request allow if { sc_http_req_rate(0) gt 5 }
  http-request track-sc1 src if { sc_http_req_rate(0) gt 10 }

frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { src_http_req_rate(app_be) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
  default_backend app_be
`,
			"shadowed_default_backend_after_uncond_use_backend": `
backend app_be
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc1 src

frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { src_http_req_rate(app_be) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
  use_backend other_be
  default_backend app_be
`,
			"shadowed_default_backend_before_uncond_use_backend": `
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
  use_backend other_be
`,
			"shadowed_subsequent_use_backend_after_tautology_use_backend": `
backend app_be
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc1 src

frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { src_http_req_rate(app_be) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
  use_backend other_be "if" TRUE
  use_backend app_be
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if wafFindings := loop12EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodConfigs := map[string]string{
			"valid_allow_quoted_double_if": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow "if" { path_beg /health }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"valid_allow_quoted_single_if": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow 'if' { path_beg /health }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"valid_conditional_use_backend_leaves_default_backend_reachable": `
backend app_be
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc1 src

frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { src_http_req_rate(app_be) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
  use_backend other_be if { path_beg /static }
  default_backend app_be
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if wafFindings := loop12EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("nit2_haproxy_post_deny_and_backend_gpc_and_backend_phases", func(t *testing.T) {
		goodConfigs := map[string]string{
			"valid_post_deny_sc_inc_gpc0": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request sc-inc-gpc0(0)
`,
			"valid_backend_sc_inc_gpc0_same_slot": `
backend app_be
  http-request sc-inc-gpc0(0)

frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  default_backend app_be
`,
			"valid_backend_sc_inc_gpc0_shared_table_slot1": `
backend shared_tbl
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc1 src
  http-request sc-inc-gpc0(1)

frontend http_in
  bind *:80
  http-request track-sc0 src table shared_tbl
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  default_backend shared_tbl
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if wafFindings := loop12EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		badConfigs := map[string]string{
			"backend_tcp_request_connection_track_ignored": `
backend app_be
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  tcp-request connection track-sc1 src

frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { src_http_req_rate(app_be) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
  default_backend app_be
`,
			"backend_tcp_request_session_sc_inc_gpc0_ignored": `
backend app_be
  tcp-request session sc-inc-gpc0(0)

frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  default_backend app_be
`,
			"dead_post_deny_sc_inc_gpc0_if_false": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request sc-inc-gpc0(0) if FALSE
`,
			"unreachable_circular_post_deny_sc_inc_gpc0": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request sc-inc-gpc0(0) if { sc_gpc0_rate(0) gt 0 }
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if wafFindings := loop12EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("b6_envoy_typedstruct_filterconfig_vh_rate_limits_ignore", func(t *testing.T) {
		badConfigs := map[string]string{
			"typedstruct_filterconfig_ignore": `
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
                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              type_url: type.googleapis.com/envoy.config.route.v3.FilterConfig
                              value:
                                config:
                                  "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
                                  vh_rate_limits: IGNORE
                http_filters:
                  - name: envoy.filters.http.ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
                      domain: api
                      failure_mode_deny: true
                  - name: envoy.filters.http.router
`,
			"typedstruct_camel_typeUrl_filterconfig_numeric_ignore": `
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
                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              typeUrl: type.googleapis.com/envoy.config.route.v3.FilterConfig
                              value:
                                config:
                                  "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
                                  vhRateLimits: 2
                http_filters:
                  - name: envoy.filters.http.ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
                      domain: api
                      failure_mode_deny: true
                  - name: envoy.filters.http.router
`,
			"nested_typedstruct_filterconfig_typedstruct_ignore": `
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
                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              type_url: type.googleapis.com/envoy.config.route.v3.FilterConfig
                              value:
                                config:
                                  "@type": type.googleapis.com/xds.type.v3.TypedStruct
                                  type_url: type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
                                  value:
                                    vh_rate_limits: IGNORE
                http_filters:
                  - name: envoy.filters.http.ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
                      domain: api
                      failure_mode_deny: true
                  - name: envoy.filters.http.router
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("envoy/"+name+".yaml", []byte(cfg), pol, nil)
				if wafFindings := loop12EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("Envoy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		t.Run("good_typedstruct_filterconfig_include_passes", func(t *testing.T) {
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
                      rate_limits:
                        - actions: [{ remote_address: {} }]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app_cluster }
                          typed_per_filter_config:
                            envoy.filters.http.ratelimit:
                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              type_url: type.googleapis.com/envoy.config.route.v3.FilterConfig
                              value:
                                config:
                                  "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
                                  vh_rate_limits: INCLUDE
                http_filters:
                  - name: envoy.filters.http.ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
                      domain: api
                      failure_mode_deny: true
                  - name: envoy.filters.http.router
`
			fp, _ := scanner.ScanFileBytes("envoy/good_typedstruct_include.yaml", []byte(cfg), pol, nil)
			if wafFindings := loop12EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("expected TypedStruct(FilterConfig(RateLimitPerRoute{INCLUDE})) to pass, got findings=%+v state=%+v",
					fp.Findings, fp.Hardening)
			}
		})
	})

	t.Run("b9_hcl_eval_static_number_nonfinite_overflow_fails_closed", func(t *testing.T) {
		tenPow308 := "1" + strings.Repeat("0", 308)
		badCounts := map[string]string{
			"nan_inf_minus_inf":   fmt.Sprintf("%s * 10 - %s * 10", tenPow308, tenPow308),
			"pos_inf_mul":         fmt.Sprintf("%s * 10", tenPow308),
			"pos_inf_add":         fmt.Sprintf("%s + %s", tenPow308, tenPow308),
			"pos_inf_div":         "1e308 / 1e-308",
			"literal_overflow":    "1" + strings.Repeat("0", 309),
			"neg_inf_unary_minus": fmt.Sprintf("-(%s * 10)", tenPow308),
		}

		for name, countExpr := range badCounts {
			t.Run("bad_"+name, func(t *testing.T) {
				tf := fmt.Sprintf(`
resource "aws_lb" "public" {
  name               = "public-alb"
  internal           = false
  load_balancer_type = "application"
}

resource "aws_wafv2_web_acl" "main" {
  name  = "main-waf"
  scope = "REGIONAL"
  default_action {
    block {}
  }
}

resource "aws_wafv2_web_acl_association" "assoc" {
  count        = %s
  resource_arn = aws_lb.public.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
`, countExpr)
				fp, _ := scanner.ScanFileBytes("infra/"+name+".tf", []byte(tf), pol, nil)
				if wafFindings := loop12EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("TF count=%s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		t.Run("good_finite_count_arithmetic_passes", func(t *testing.T) {
			tf := `
resource "aws_lb" "public" {
  name               = "public-alb"
  internal           = false
  load_balancer_type = "application"
}

resource "aws_wafv2_web_acl" "main" {
  name  = "main-waf"
  scope = "REGIONAL"
  default_action {
    block {}
  }
}

resource "aws_wafv2_web_acl_association" "assoc" {
  count        = 2 - 1
  resource_arn = aws_lb.public.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
`
			fp, _ := scanner.ScanFileBytes("infra/good_finite_count.tf", []byte(tf), pol, nil)
			if wafFindings := loop12EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("expected valid finite count=2-1 to pass, got findings=%+v state=%+v",
					fp.Findings, fp.Hardening)
			}
		})
	})

	t.Run("nit1_cfn_edge_cumulative_bytes_and_sub_no_matches", func(t *testing.T) {
		bigPayload := strings.Repeat("a", 60000)

		t.Run("join_findinmap_repeated_aliases_bounded_and_fail_closed", func(t *testing.T) {
			var b strings.Builder
			b.WriteString("AWSTemplateFormatVersion: \"2010-09-09\"\n")
			b.WriteString("Mappings:\n")
			b.WriteString("  EnvMap:\n")
			b.WriteString("    Prod:\n")
			b.WriteString("      Chunk: &big \"")
			b.WriteString(bigPayload)
			b.WriteString("\"\n")
			b.WriteString("      Parts:\n")
			for i := 0; i < 1000; i++ {
				b.WriteString("        - *big\n")
			}
			b.WriteString("Resources:\n")
			b.WriteString("  Dist:\n")
			b.WriteString("    Type: AWS::CloudFront::Distribution\n")
			b.WriteString("    Properties:\n")
			b.WriteString("      DistributionConfig:\n")
			b.WriteString("        WebACLId:\n")
			b.WriteString("          Fn::Join:\n")
			b.WriteString("            - \"\"\n")
			b.WriteString("            - Fn::FindInMap: [EnvMap, Prod, Parts]\n")

			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			fp, _ := scanner.ScanFileBytes("cfn/join_alias_mem.yaml", []byte(b.String()), pol, nil)
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)

			if elapsed >= 5*time.Second {
				t.Fatalf("CFN Fn::Join FindInMap alias bomb took %v (want <5s)", elapsed)
			}
			if allocDelta := after.TotalAlloc - before.TotalAlloc; allocDelta > 48<<20 {
				t.Fatalf("CFN Fn::Join FindInMap alias bomb allocated %d bytes (want <= 48 MiB)", allocDelta)
			}
			if wafFindings := loop12EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings == 0 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("expected fail-closed LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					fp.Findings, fp.Hardening)
			}
		})

		t.Run("sub_varmap_repeated_aliases_bounded_and_fail_closed", func(t *testing.T) {
			for _, tmpl := range []string{"${v0}", "arn:aws:wafv2:us-east-1:123456789012:global/webacl/ok/11111111-1111-1111-1111-111111111111"} {
				var b strings.Builder
				b.WriteString("AWSTemplateFormatVersion: \"2010-09-09\"\n")
				b.WriteString("Resources:\n")
				b.WriteString("  Dist:\n")
				b.WriteString("    Type: AWS::CloudFront::Distribution\n")
				b.WriteString("    Properties:\n")
				b.WriteString("      DistributionConfig:\n")
				b.WriteString("        WebACLId:\n")
				b.WriteString("          Fn::Sub:\n")
				b.WriteString("            - \"")
				b.WriteString(tmpl)
				b.WriteString("\"\n")
				b.WriteString("            - anchor: &big \"")
				b.WriteString(bigPayload)
				b.WriteString("\"\n")
				for i := 0; i < 1000; i++ {
					fmt.Fprintf(&b, "              v%d: *big\n", i)
				}

				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				start := time.Now()
				fp, _ := scanner.ScanFileBytes("cfn/sub_alias_mem.yaml", []byte(b.String()), pol, nil)
				elapsed := time.Since(start)
				runtime.ReadMemStats(&after)

				if elapsed >= 5*time.Second {
					t.Fatalf("CFN Fn::Sub varMap alias bomb (tmpl=%q) took %v (want <5s)", tmpl, elapsed)
				}
				if allocDelta := after.TotalAlloc - before.TotalAlloc; allocDelta > 48<<20 {
					t.Fatalf("CFN Fn::Sub varMap alias bomb (tmpl=%q) allocated %d bytes (want <= 48 MiB)", tmpl, allocDelta)
				}
				if wafFindings := loop12EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings == 0 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("CFN Fn::Sub varMap alias bomb (tmpl=%q): expected fail-closed LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						tmpl, fp.Findings, fp.Hardening)
				}
			}
		})

		t.Run("sub_duplicate_varmap_keys_with_zero_matches_fails_closed", func(t *testing.T) {
			cfg := `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Sub:
            - "arn:aws:wafv2:us-east-1:123456789012:global/webacl/ok/11111111-1111-1111-1111-111111111111"
            - a: "1"
              a: "2"
`
			fp, _ := scanner.ScanFileBytes("cfn/sub_dup_varmap.yaml", []byte(cfg), pol, nil)
			if wafFindings := loop12EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("expected duplicate keys in Fn::Sub varMap (zero matches) to fail closed, got findings=%+v state=%+v",
					fp.Findings, fp.Hardening)
			}
		})

		t.Run("sub_escaped_literal_unescaped_when_zero_matches", func(t *testing.T) {
			// CloudFormation unescapes `${!X}` to `${X}` even when no variable substitutions exist.
			badSplitOnEscaped := `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Select:
            - 0
            - Fn::Split:
                - "${!X}"
                - Fn::Sub:
                    - "arn:aws:wafv2:us-east-1:123456789012:global/webacl/ok/11111111-1111-1111-1111-111111111111${!X}trailing"
                    - unused: "1"
`
			fpBad, _ := scanner.ScanFileBytes("cfn/sub_escape_bad.yaml", []byte(badSplitOnEscaped), pol, nil)
			if wafFindings := loop12EdgeCountRule(fpBad.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fpBad.Hardening.HasWAFOrRateLimit {
				t.Fatalf("expected splitting on raw '${!X}' after Fn::Sub unescaping to fail closed, got findings=%+v state=%+v",
					fpBad.Findings, fpBad.Hardening)
			}

			goodSplitOnUnescaped := `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Select:
            - 0
            - Fn::Split:
                - "${X}"
                - Fn::Sub:
                    - "arn:aws:wafv2:us-east-1:123456789012:global/webacl/ok/11111111-1111-1111-1111-111111111111${!X}trailing"
                    - unused: "1"
`
			fpGood, _ := scanner.ScanFileBytes("cfn/sub_escape_good.yaml", []byte(goodSplitOnUnescaped), pol, nil)
			if wafFindings := loop12EdgeCountRule(fpGood.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fpGood.Hardening.HasWAFOrRateLimit {
				t.Fatalf("expected splitting on unescaped '${X}' after Fn::Sub unescaping to pass, got findings=%+v state=%+v",
					fpGood.Findings, fpGood.Hardening)
			}
		})
	})
}
