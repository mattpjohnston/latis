package scanner_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func loop13EdgeHardeningPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = model.PackHardening
	return pol
}

func loop13PQCPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	return pol
}

func loop13CountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if !f.Exempted && f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func TestHardeningEdgeLoop13(t *testing.T) {
	t.Parallel()
	pol := loop13EdgeHardeningPolicy(t)

	t.Run("b5_envoy_typedstruct_spurious_inner_type_and_router", func(t *testing.T) {
		badConfigs := map[string]string{
			"spurious_inner_type_filterconfig_vh_rate_limits_ignore": `
static_resources:
  listeners:
    - name: pub_http
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8080
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  name: local_route
                  virtual_hosts:
                    - name: backend
                      domains: ["*"]
                      rate_limits:
                        - actions:
                            - remote_address: {}
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.ratelimit:
                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              type_url: type.googleapis.com/envoy.config.route.v3.FilterConfig
                              value:
                                "@type": type.googleapis.com/dummy.Other
                                config:
                                  "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
                                  vh_rate_limits: IGNORE
                http_filters:
                  - name: envoy.filters.http.ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
                      domain: edge
                      failure_mode_deny: true
                  - name: envoy.filters.http.router
`,
			"spurious_inner_type_ratelimitperroute_vh_rate_limits_ignore": `
static_resources:
  listeners:
    - name: pub_http
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8080
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  name: local_route
                  virtual_hosts:
                    - name: backend
                      domains: ["*"]
                      rate_limits:
                        - actions:
                            - remote_address: {}
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.ratelimit:
                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              type_url: type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
                              value:
                                "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                                vh_rate_limits: IGNORE
                http_filters:
                  - name: envoy.filters.http.ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
                      domain: edge
                      failure_mode_deny: true
                  - name: envoy.filters.http.router
`,
			"spurious_inner_type_local_ratelimit_disable": `
static_resources:
  listeners:
    - name: pub_http
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8080
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  name: local_route
                  virtual_hosts:
                    - name: backend
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.local_ratelimit:
                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              type_url: type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                              value:
                                "@type": type.googleapis.com/dummy.Other
                                stat_prefix: route_rl
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: http_local_rate_limiter
                      token_bucket:
                        max_tokens: 100
                        tokens_per_fill: 100
                        fill_interval: 1s
                      filter_enabled:
                        default_value: { numerator: 100, denominator: HUNDRED }
                      filter_enforced:
                        default_value: { numerator: 100, denominator: HUNDRED }
                  - name: envoy.filters.http.router
`,
			"spurious_inner_type_filterconfig_disabled_true": `
static_resources:
  listeners:
    - name: pub_http
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8080
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  name: local_route
                  virtual_hosts:
                    - name: backend
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.local_ratelimit:
                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              type_url: type.googleapis.com/envoy.config.route.v3.FilterConfig
                              value:
                                "@type": type.googleapis.com/dummy.Other
                                disabled: true
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: http_local_rate_limiter
                      token_bucket:
                        max_tokens: 100
                        tokens_per_fill: 100
                        fill_interval: 1s
                      filter_enabled:
                        default_value: { numerator: 100, denominator: HUNDRED }
                      filter_enforced:
                        default_value: { numerator: 100, denominator: HUNDRED }
                  - name: envoy.filters.http.router
`,
			"typedstruct_custom_router_before_local_ratelimit": `
static_resources:
  listeners:
    - name: pub_http
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8080
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                http_filters:
                  - name: custom.router
                    typed_config:
                      "@type": type.googleapis.com/xds.type.v3.TypedStruct
                      type_url: type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
                      value: {}
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: http_local_rate_limiter
                      token_bucket:
                        max_tokens: 100
                        tokens_per_fill: 100
                        fill_interval: 1s
                      filter_enabled:
                        default_value: { numerator: 100, denominator: HUNDRED }
                      filter_enforced:
                        default_value: { numerator: 100, denominator: HUNDRED }
`,
			"udpa_typedstruct_camel_router_before_local_ratelimit": `
static_resources:
  listeners:
    - name: pub_http
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8080
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                http_filters:
                  - name: custom.router
                    typedConfig:
                      "@type": type.googleapis.com/udpa.type.v1.TypedStruct
                      typeUrl: type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
                      value: {}
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: http_local_rate_limiter
                      token_bucket:
                        max_tokens: 100
                        tokens_per_fill: 100
                        fill_interval: 1s
                      filter_enabled:
                        default_value: { numerator: 100, denominator: HUNDRED }
                      filter_enforced:
                        default_value: { numerator: 100, denominator: HUNDRED }
`,
			"nested_typedstruct_router_before_local_ratelimit": `
static_resources:
  listeners:
    - name: pub_http
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8080
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                http_filters:
                  - name: custom.router
                    typed_config:
                      "@type": type.googleapis.com/xds.type.v3.TypedStruct
                      type_url: type.googleapis.com/xds.type.v3.TypedStruct
                      value:
                        "@type": type.googleapis.com/dummy.Other
                        type_url: type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
                        value: {}
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: http_local_rate_limiter
                      token_bucket:
                        max_tokens: 100
                        tokens_per_fill: 100
                        fill_interval: 1s
                      filter_enabled:
                        default_value: { numerator: 100, denominator: HUNDRED }
                      filter_enforced:
                        default_value: { numerator: 100, denominator: HUNDRED }
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("envoy/"+name+".yaml", []byte(cfg), pol, nil)
				if wafFindings := loop13CountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("Envoy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodConfigs := map[string]string{
			"typedstruct_custom_router_after_local_ratelimit": `
static_resources:
  listeners:
    - name: pub_http
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8080
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: http_local_rate_limiter
                      token_bucket:
                        max_tokens: 100
                        tokens_per_fill: 100
                        fill_interval: 1s
                      filter_enabled:
                        default_value: { numerator: 100, denominator: HUNDRED }
                      filter_enforced:
                        default_value: { numerator: 100, denominator: HUNDRED }
                  - name: custom.router
                    typed_config:
                      "@type": type.googleapis.com/xds.type.v3.TypedStruct
                      type_url: type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
                      value: {}
`,
			"typedstruct_active_local_ratelimit_override": `
static_resources:
  listeners:
    - name: pub_http
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8080
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  name: local_route
                  virtual_hosts:
                    - name: backend
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.local_ratelimit:
                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              type_url: type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                              value:
                                stat_prefix: route_rl
                                token_bucket:
                                  max_tokens: 50
                                  tokens_per_fill: 50
                                  fill_interval: 1s
                                filter_enabled:
                                  default_value: { numerator: 100, denominator: HUNDRED }
                                filter_enforced:
                                  default_value: { numerator: 100, denominator: HUNDRED }
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: http_local_rate_limiter
                      token_bucket:
                        max_tokens: 100
                        tokens_per_fill: 100
                        fill_interval: 1s
                      filter_enabled:
                        default_value: { numerator: 100, denominator: HUNDRED }
                      filter_enforced:
                        default_value: { numerator: 100, denominator: HUNDRED }
                  - name: envoy.filters.http.router
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("envoy/"+name+".yaml", []byte(cfg), pol, nil)
				if wafFindings := loop13CountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("Envoy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("b6_haproxy_bounded_gpc_terminal_return_redirect_and_backend_table_fp", func(t *testing.T) {
		badConfigs := map[string]string{
			"bounded_post_deny_sc_inc_gpc0_eq_0": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request sc-inc-gpc0(0) if { sc_gpc0_rate(0) eq 0 }
`,
			"bounded_pre_deny_sc_inc_gpc0_eq_0": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request sc-inc-gpc0(0) if { sc_gpc0_rate(0) eq 0 }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"bounded_post_deny_allow_ge_1_before_sc_inc_gpc0": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { sc_gpc0_rate(0) ge 1 }
  http-request sc-inc-gpc0(0)
`,
			"bounded_post_deny_allow_eq_1_gap_before_sc_inc_gpc0": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { sc_gpc0_rate(0) eq 1 }
  http-request sc-inc-gpc0(0)
`,
			"bounded_post_deny_sc_inc_gpc0_unless_ge_1": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request sc-inc-gpc0(0) unless { sc_gpc0_rate(0) ge 1 }
`,
			"bounded_backend_allow_ge_1_before_sc_inc_gpc0": `
backend app_be
  http-request allow if { sc_gpc0_rate(0) ge 1 }
  http-request sc-inc-gpc0(0)

frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  default_backend app_be
`,
			"bounded_backend_sc_inc_gpc0_eq_0": `
backend shared_tbl
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc1 src
  http-request sc-inc-gpc0(1) if { sc_gpc0_rate(1) eq 0 }

frontend http_in
  bind *:80
  http-request track-sc0 src table shared_tbl
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  default_backend shared_tbl
`,
			"terminal_uncond_return_before_deny": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request return status 200 content-type text/plain string ok
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"terminal_uncond_return_string_if_before_deny": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request return status 200 string if
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"terminal_uncond_redirect_before_deny": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request redirect location https://example.com
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"terminal_uncond_redirect_location_if_before_deny": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request redirect location if
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"terminal_return_shadowing_rate_before_deny": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request return status 200 content-type text/plain string ok if { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"terminal_frontend_return_blocks_backend_gpc_inc": `
backend app_be
  http-request sc-inc-gpc0(0)

frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request return status 200 content-type text/plain string ok
  default_backend app_be
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if wafFindings := loop13CountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodConfigs := map[string]string{
			"valid_post_deny_uncond_sc_inc_gpc0": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 100 }
  http-request sc-inc-gpc0(0)
`,
			"valid_conditional_https_redirect_unless_ssl_fc": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request redirect scheme https code 301 unless { ssl_fc }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"valid_conditional_return_health_before_deny": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request return status 200 content-type text/plain string ok if { path /health }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"valid_backend_table_track_sc1_local_table": `
backend shared_be
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src

frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc1 src if { src_http_req_rate(shared_be) gt 5 }
  http-request deny deny_status 429 if { sc_http_req_rate(1) gt 100 }
  default_backend shared_be
`,
			"valid_backend_table_track_sc1_shared_table": `
backend shared_be
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src

frontend http_in
  bind *:80
  http-request track-sc1 src table shared_be if { src_http_req_rate(shared_be) gt 5 }
  http-request deny deny_status 429 if { sc_http_req_rate(1) gt 100 }
  default_backend shared_be
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if wafFindings := loop13CountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("b8_hcl_exact_rat_arithmetic_and_integer_count", func(t *testing.T) {
		wafTemplate := `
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
`
		badCounts := map[string]string{
			"precision_loss_zero": "1 - (100000000000000000000 - 99999999999999999999)",
			"fractional_count":    "1.5",
			"near_one_fractional": "1 + 1e-30",
			"huge_exponent_dos":   "1e1000000",
			"huge_int_overflow":   "100000000000000000000",
		}
		for name, expr := range badCounts {
			t.Run("waf_bad_"+name, func(t *testing.T) {
				start := time.Now()
				fp, _ := scanner.ScanFileBytes("infra/waf_"+name+".tf", []byte(fmt.Sprintf(wafTemplate, expr)), pol, nil)
				if elapsed := time.Since(start); elapsed > 5*time.Second {
					t.Fatalf("TF count=%s took %v (want <= 5s)", expr, elapsed)
				}
				if wafFindings := loop13CountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("TF count=%s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						expr, fp.Findings, fp.Hardening)
				}
			})
		}

		t.Run("waf_good_exact_high_precision_one", func(t *testing.T) {
			expr := "100000000000000000000 - 99999999999999999999"
			fp, _ := scanner.ScanFileBytes("infra/waf_good_exact_one.tf", []byte(fmt.Sprintf(wafTemplate, expr)), pol, nil)
			if wafFindings := loop13CountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("TF count=%s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
					expr, fp.Findings, fp.Hardening)
			}
		})

		t.Run("sg_precision_loss_port_22_caught", func(t *testing.T) {
			badSG := `
resource "aws_security_group" "web" {
  name = "web-sg"

  ingress {
    from_port   = 443 - (100000000000000000000 - 99999999999999999579)
    to_port     = 443 - (100000000000000000000 - 99999999999999999579)
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
			fpBad, _ := scanner.ScanFileBytes("infra/sg_bad_precision.tf", []byte(badSG), pol, nil)
			if n := loop13CountRule(fpBad.Findings, policy.RuleHardeningAccess); n == 0 {
				t.Fatalf("TF SG precision port 22: expected LATIS-HARD-002 finding, got findings=%+v state=%+v",
					fpBad.Findings, fpBad.Hardening)
			}

			goodSG := `
resource "aws_security_group" "web" {
  name = "web-sg"

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
			fpGood, _ := scanner.ScanFileBytes("infra/sg_good_443.tf", []byte(goodSG), pol, nil)
			if n := loop13CountRule(fpGood.Findings, policy.RuleHardeningAccess); n != 0 {
				t.Fatalf("TF SG port 443 control: expected 0 LATIS-HARD-002 findings, got findings=%+v", fpGood.Findings)
			}
		})

		t.Run("pqc_azure_key_vault_rsa_1024_precision_caught", func(t *testing.T) {
			pqcPol := loop13PQCPolicy(t)
			badKV := `
resource "azurerm_key_vault_key" "app" {
  name         = "app-key"
  key_vault_id = azurerm_key_vault.main.id
  key_type     = "RSA"
  key_size     = 4096 - (100000000000000000000 - 99999999999999996928)
}
`
			fpBad, _ := scanner.ScanFileBytes("infra/kv_bad_precision.tf", []byte(badKV), pqcPol, nil)
			if n := loop13CountRule(fpBad.Findings, policy.RuleAsymWeak); n == 0 {
				t.Fatalf("Azure Key Vault RSA-1024 precision bypass: expected LATIS-ASYM-001 finding, got findings=%+v", fpBad.Findings)
			}

			goodKV := `
resource "azurerm_key_vault_key" "app" {
  name         = "app-key"
  key_vault_id = azurerm_key_vault.main.id
  key_type     = "RSA"
  key_size     = 4096
}
`
			fpGood, _ := scanner.ScanFileBytes("infra/kv_good_4096.tf", []byte(goodKV), pqcPol, nil)
			if n := loop13CountRule(fpGood.Findings, policy.RuleAsymWeak); n != 0 {
				t.Fatalf("Azure Key Vault RSA-4096 control: expected 0 LATIS-ASYM-001 findings, got findings=%+v", fpGood.Findings)
			}
		})
	})

	t.Run("nit2_cfn_sub_zero_matches_invalid_varmap_entries", func(t *testing.T) {
		badTemplates := map[string]string{
			"unused_sequence_in_varmap": `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Sub:
            - "arn:aws:wafv2:us-east-1:123456789012:global/webacl/ok/11111111-1111-1111-1111-111111111111"
            - UnusedBad: [1, 2, 3]
`,
			"unused_mapping_in_varmap": `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Sub:
            - "arn:aws:wafv2:us-east-1:123456789012:global/webacl/ok/11111111-1111-1111-1111-111111111111"
            - UnusedBad:
                nested: value
`,
			"unused_malformed_intrinsic_in_varmap": `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Sub:
            - "arn:aws:wafv2:us-east-1:123456789012:global/webacl/ok/11111111-1111-1111-1111-111111111111"
            - UnusedBad:
                Fn::Join:
                  - ","
                  - { not_a_list: true }
`,
			"invalid_template_with_unused_dynamic_ref": `AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  EnvName:
    Type: String
    Default: prod
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Sub:
            - "not-a-valid-waf"
            - UnusedParam: !Ref EnvName
`,
		}

		for name, tmpl := range badTemplates {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("cfn/"+name+".yaml", []byte(tmpl), pol, nil)
				if wafFindings := loop13CountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("CFN Fn::Sub %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		t.Run("good_valid_template_with_unused_dynamic_ref", func(t *testing.T) {
			goodTmpl := `AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  EnvName:
    Type: String
    Default: prod
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Sub:
            - "arn:aws:wafv2:us-east-1:123456789012:global/webacl/ok/11111111-1111-1111-1111-111111111111"
            - UnusedParam: !Ref EnvName
`
			fp, _ := scanner.ScanFileBytes("cfn/good_unused_ref.yaml", []byte(goodTmpl), pol, nil)
			if wafFindings := loop13CountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("CFN Fn::Sub good_unused_ref: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
					fp.Findings, fp.Hardening)
			}
		})
	})
}
