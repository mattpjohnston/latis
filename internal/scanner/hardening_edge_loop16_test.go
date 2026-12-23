package scanner_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func loop16EdgeHardeningPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = model.PackHardening
	return pol
}

func loop16EdgeCountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if !f.Exempted && f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func TestHardeningEdgeLoop16(t *testing.T) {
	pol := loop16EdgeHardeningPolicy(t)

	t.Run("b3_part1_envoy_canonical_wrapper_type_allowlist", func(t *testing.T) {
		makeEdgeRouteOverrideYAML := func(routePFC string) string {
			return fmt.Sprintf(`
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
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      typed_per_filter_config:
                        envoy.filters.http.local_ratelimit:
                          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                          disabled: true
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app_cluster }
                          typed_per_filter_config:
                            envoy.filters.http.local_ratelimit:
%s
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
`, routePFC)
		}

		badEdge := map[string]string{
			"spoofed_evil_fake_filterconfig": makeEdgeRouteOverrideYAML(`                              "@type": type.googleapis.com/evil.fake.FilterConfig
                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                                stat_prefix: route_rl
                                token_bucket:
                                  max_tokens: 50
                                  tokens_per_fill: 50
                                  fill_interval: 1s
                                filter_enabled:
                                  default_value: { numerator: 100, denominator: HUNDRED }
                                filter_enforced:
                                  default_value: { numerator: 100, denominator: HUNDRED }`),
			"spoofed_evil_fake_typedstruct": makeEdgeRouteOverrideYAML(`                              "@type": type.googleapis.com/evil.fake.TypedStruct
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
                                  default_value: { numerator: 100, denominator: HUNDRED }`),
			"spoofed_prefixed_xds_typedstruct": makeEdgeRouteOverrideYAML(`                              "@type": type.googleapis.com/evil.xds.type.v3.TypedStruct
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
                                  default_value: { numerator: 100, denominator: HUNDRED }`),
			"spoofed_prefixed_route_filterconfig": makeEdgeRouteOverrideYAML(`                              "@type": type.googleapis.com/evil.envoy.config.route.v3.FilterConfig
                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                                stat_prefix: route_rl
                                token_bucket:
                                  max_tokens: 50
                                  tokens_per_fill: 50
                                  fill_interval: 1s
                                filter_enabled:
                                  default_value: { numerator: 100, denominator: HUNDRED }
                                filter_enforced:
                                  default_value: { numerator: 100, denominator: HUNDRED }`),
		}

		for name, cfg := range badEdge {
			t.Run("bad_edge_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("envoy/"+name+".yaml", []byte(cfg), pol, nil)
				if n := loop16EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("Envoy Edge %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		// ENVOY-1 Access reproducers: spoofed FilterConfig / TypedStruct wrappers must not
		// clear parent VH `disabled: true` on jwt_authn or ext_authz.
		badAccess := map[string]string{
			"envoy1_jwt_evil_fake_filterconfig": `
static_resources:
  listeners:
    - name: pub_jwt
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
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
                      typed_per_filter_config:
                        envoy.filters.http.jwt_authn:
                          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                          disabled: true
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app_cluster }
                          typed_per_filter_config:
                            envoy.filters.http.jwt_authn:
                              "@type": type.googleapis.com/evil.fake.FilterConfig
                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                                requirement_name: req1
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        idp:
                          issuer: https://idp.example.com
                          local_jwks: { inline_string: '{"keys":[]}' }
                      requirement_map:
                        req1: { provider_name: idp }
                  - name: envoy.filters.http.router
`,
			"envoy1_ext_authz_evil_fake_typedstruct": `
static_resources:
  listeners:
    - name: pub_ext_authz
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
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
                      typed_per_filter_config:
                        envoy.filters.http.ext_authz:
                          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                          disabled: true
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app_cluster }
                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/evil.fake.TypedStruct
                              type_url: type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              value:
                                check_settings: {}
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      grpc_service:
                        envoy_grpc: { cluster_name: ext_authz_cluster }
                      failure_mode_allow: false
                  - name: envoy.filters.http.router
`,
		}

		for name, cfg := range badAccess {
			t.Run("bad_access_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("envoy/"+name+".yaml", []byte(cfg), pol, nil)
				if fp.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("Envoy Access %s: expected HasStrictAuthOrMTLS=false for spoofed wrapper, got state=%+v",
						name, fp.Hardening)
				}
			})
		}

		goodEdge := map[string]string{
			"canonical_v3_filterconfig": makeEdgeRouteOverrideYAML(`                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                                stat_prefix: route_rl
                                token_bucket:
                                  max_tokens: 50
                                  tokens_per_fill: 50
                                  fill_interval: 1s
                                filter_enabled:
                                  default_value: { numerator: 100, denominator: HUNDRED }
                                filter_enforced:
                                  default_value: { numerator: 100, denominator: HUNDRED }`),
			"canonical_v2_filterconfig": makeEdgeRouteOverrideYAML(`                              "@type": type.googleapis.com/envoy.config.route.v2.FilterConfig
                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                                stat_prefix: route_rl
                                token_bucket:
                                  max_tokens: 50
                                  tokens_per_fill: 50
                                  fill_interval: 1s
                                filter_enabled:
                                  default_value: { numerator: 100, denominator: HUNDRED }
                                filter_enforced:
                                  default_value: { numerator: 100, denominator: HUNDRED }`),
			"canonical_api_v2_filterconfig": makeEdgeRouteOverrideYAML(`                              "@type": type.googleapis.com/envoy.api.v2.route.FilterConfig
                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                                stat_prefix: route_rl
                                token_bucket:
                                  max_tokens: 50
                                  tokens_per_fill: 50
                                  fill_interval: 1s
                                filter_enabled:
                                  default_value: { numerator: 100, denominator: HUNDRED }
                                filter_enforced:
                                  default_value: { numerator: 100, denominator: HUNDRED }`),
			"canonical_xds_v3_typedstruct": makeEdgeRouteOverrideYAML(`                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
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
                                  default_value: { numerator: 100, denominator: HUNDRED }`),
			"canonical_udpa_v1_typedstruct": makeEdgeRouteOverrideYAML(`                              "@type": type.googleapis.com/udpa.type.v1.TypedStruct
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
                                  default_value: { numerator: 100, denominator: HUNDRED }`),
			"canonical_bare_xds_v3_typedstruct": makeEdgeRouteOverrideYAML(`                              "@type": xds.type.v3.TypedStruct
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
                                  default_value: { numerator: 100, denominator: HUNDRED }`),
		}

		for name, cfg := range goodEdge {
			t.Run("good_edge_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("envoy/"+name+".yaml", []byte(cfg), pol, nil)
				if n := loop16EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("Envoy Edge %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("b5_haproxy_non_target_fetch_semantics_and_non_src_aliasing", func(t *testing.T) {
		badConfigs := map[string]string{
			"hap4c_regression_http_req_rate_le_1_or_gpc0_gt_5": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request sc-inc-gpc0(0) if { sc_http_req_rate(0) le 1 } || { sc_gpc0_rate(0) gt 5 }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"hap4c_backend_http_req_rate_le_1_or_gpc0_gt_5": `
backend app
  http-request sc-inc-gpc0(0) if { sc_http_req_rate(0) le 1 } || { sc_gpc0_rate(0) gt 5 }

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  default_backend app
`,
			"hap4c_hdr_client_id_http_req_rate_le_1_or_gpc0_gt_5": `
frontend pub
  bind *:80
  stick-table type string len 64 size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 hdr(X-Client-ID)
  http-request sc-inc-gpc0(0) if { sc_http_req_rate(0) le 1 } || { sc_gpc0_rate(0) gt 5 }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"hap7_non_src_multi_slot_aliasing_eq_1_gap": `
frontend pub
  bind *:80
  stick-table type string len 64 size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 hdr(X-Client-ID)
  http-request track-sc1 hdr(X-Client-ID)
  http-request allow if { sc_gpc0_rate(0) eq 1 } { path /a }
  http-request allow if { sc_gpc0_rate(1) eq 1 } !{ path /a }
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"hap7_non_src_multi_slot_case_insensitive_aliasing": `
frontend pub
  bind *:80
  stick-table type string len 64 size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 hdr(X-Client-ID)
  http-request track-sc1 hdr(x-client-id)
  http-request allow if { sc_gpc0_rate(0) eq 1 } { path /a }
  http-request allow if { sc_gpc0_rate(1) eq 1 } !{ path /a }
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"hap7_non_src_allow_shadows_deny_across_slots": `
frontend pub
  bind *:80
  stick-table type string len 64 size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 hdr(X-Client-ID)
  http-request track-sc1 hdr(X-Client-ID)
  http-request allow if { sc_http_req_rate(1) gt 5 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"hap4_exhaustive_http_err_rate_return_partition_rejected": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_err_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request return status 429 if { sc_http_err_rate(0) le 10 }
  http-request return status 429 if { sc_http_err_rate(0) gt 10 }
  default_backend app
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop16EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodConfigs := map[string]string{
			"hap4a_valid_http_err_rate_return_before_backend_gpc0": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_err_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request return status 429 if { sc_http_err_rate(0) gt 10 }
  default_backend app
`,
			"hap4b_valid_http_err_rate_le_5_guard_on_gpc0_inc": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_err_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request sc-inc-gpc0(0) if { sc_http_err_rate(0) le 5 }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"valid_non_target_gpc1_rate_guard_on_gpc0_inc": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s),gpc1_rate(10s)
  http-request track-sc0 src
  http-request sc-inc-gpc1(0) if { path_beg /err }
  http-request sc-inc-gpc0(0) if { sc_gpc1_rate(0) le 5 }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"valid_distinct_non_src_headers_not_aliased": `
frontend pub
  bind *:80
  stick-table type string len 64 size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 hdr(X-Client-ID)
  http-request track-sc1 hdr(X-Tenant-ID)
  http-request allow if { sc_gpc0_rate(0) eq 1 } { path /a }
  http-request allow if { sc_gpc0_rate(1) eq 1 } !{ path /a }
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop16EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("b6_haproxy_cnf_coverage_gaps", func(t *testing.T) {
		badConfigs := map[string]string{
			"hap1a_allow_shadows_deny_same_path": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { path_beg /api }
  http-request deny deny_status 429 if { path_beg /api } { sc_http_req_rate(0) gt 10 }
`,
			"hap1b_compound_allow_pair_shadows_deny": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { path_beg /api } { path_beg /v1 }
  http-request allow if { path_beg /api } !{ path_beg /v1 }
  http-request deny deny_status 429 if { path_beg /api } { sc_http_req_rate(0) gt 10 }
`,
			"hap1c_allow_shadows_conditional_track_sc0": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request allow if { path_beg /api }
  http-request track-sc0 src if { path_beg /api }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"hap1d_mixed_rate_bool_tail_shadows_deny": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { path_beg /api } { sc_http_req_rate(0) gt 5 }
  http-request deny deny_status 429 if { path_beg /api } { sc_http_req_rate(0) gt 10 }
`,
			"hap1e_allow_unless_shadows_deny_unless": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow unless { path_beg /api }
  http-request deny deny_status 429 unless { path_beg /api } || { sc_http_req_rate(0) le 10 }
`,
			"hap1f_multi_branch_deny_only_rate_branch_shadowed": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { path_beg /api }
  http-request deny deny_status 429 if { path_beg /api } { sc_http_req_rate(0) gt 10 } || { path_beg /admin }
`,
			"hap2a_single_rule_mixed_rate_boolean_tautology": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { path_beg /a } { sc_http_req_rate(0) le 10 } || { path_beg /a } { sc_http_req_rate(0) gt 10 } || !{ path_beg /a }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"hap2b_single_rule_9_atom_boolean_tautology": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { path /p1 } || !{ path /p1 } { path /p2 } || !{ path /p1 } !{ path /p2 } { path /p3 } || !{ path /p1 } !{ path /p2 } !{ path /p3 } { path /p4 } || !{ path /p1 } !{ path /p2 } !{ path /p3 } !{ path /p4 } { path /p5 } || !{ path /p1 } !{ path /p2 } !{ path /p3 } !{ path /p4 } !{ path /p5 } { path /p6 } || !{ path /p1 } !{ path /p2 } !{ path /p3 } !{ path /p4 } !{ path /p5 } !{ path /p6 } { path /p7 } || !{ path /p1 } !{ path /p2 } !{ path /p3 } !{ path /p4 } !{ path /p5 } !{ path /p6 } !{ path /p7 } { path /p8 } || !{ path /p1 } !{ path /p2 } !{ path /p3 } !{ path /p4 } !{ path /p5 } !{ path /p6 } !{ path /p7 } !{ path /p8 } { path /p9 } || !{ path /p1 } !{ path /p2 } !{ path /p3 } !{ path /p4 } !{ path /p5 } !{ path /p6 } !{ path /p7 } !{ path /p8 } !{ path /p9 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"hap3a_pre_track_allow_not_eq_0_combines_with_post_track_allow": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request allow if { path_beg /a } !{ sc_http_req_rate(0) eq 0 }
  http-request track-sc0 src
  http-request allow if !{ path_beg /a }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"hap6_non_rate_deny_kills_gpc_inc": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny if { path_beg /api }
  http-request sc-inc-gpc0(0) if { path_beg /api }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"hap6_non_rate_deny_kills_rate_deny": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { path_beg /api }
  http-request deny deny_status 429 if { path_beg /api } { sc_http_req_rate(0) gt 10 }
`,
			"hap6_mixed_branch_deny_non_rate_branch_kills_gpc_inc": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny if { path_beg /api } || { sc_gpc0_rate(0) gt 10 }
  http-request sc-inc-gpc0(0) if { path_beg /api }
`,
			"hap6_pre_track_non_rate_deny_kills_conditional_track": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request deny if { path_beg /api }
  http-request track-sc0 src if { path_beg /api }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"hap6_exhaustive_non_rate_deny_blocks_backend_gpc_inc": `
backend app
  http-request sc-inc-gpc0(0)

frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request deny if { path_beg /a }
  http-request deny unless { path_beg /a }
  default_backend app
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop16EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodConfigs := map[string]string{
			"hap3b_pre_track_allow_gpc0_gt_5_is_dead_not_fp": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request allow if { sc_gpc0_rate(0) gt 5 }
  http-request track-sc0 src
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"valid_non_rate_deny_admin_leaves_api_gpc_inc_live": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny if { path_beg /admin }
  http-request sc-inc-gpc0(0) if { path_beg /api }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"valid_allow_health_leaves_api_deny_live": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { path_beg /health }
  http-request deny deny_status 429 if { path_beg /api } { sc_http_req_rate(0) gt 10 }
`,
			"valid_backend_phase3_accept_before_reject_reaches_phase4_gpc_inc": `
backend app
  tcp-request content accept if { path_beg /api }
  tcp-request content reject
  http-request sc-inc-gpc0(0)

frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  default_backend app
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop16EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("b7_haproxy_use_backend_routing_and_fe_be_coupling", func(t *testing.T) {
		badConfigs := map[string]string{
			"hap5a_allow_routes_only_to_noop_be": `
backend noop_be
  http-request set-header X-Noop 1

backend inc_be
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { path_beg /a }
  http-request return status 404
  use_backend noop_be if { path_beg /a }
  default_backend inc_be
`,
			"hap5b_use_backend_caps_gpc0_rate_le_0": `
backend inc_be
  http-request sc-inc-gpc0(0)

backend app
  http-request set-header X-App 1

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  use_backend inc_be if { sc_gpc0_rate(0) le 0 }
  default_backend app
`,
			"hap5c_exhaustive_use_backend_shadows_default_backend": `
backend noop_be
  http-request set-header X-Noop 1

backend inc_be
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  use_backend noop_be if { path_beg /a }
  use_backend noop_be unless { path_beg /a }
  default_backend inc_be
`,
			"hap5d_disjoint_frontend_backend_predicates": `
backend app
  http-request sc-inc-gpc0(0) if !{ path_beg /a }

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { path_beg /a }
  http-request return status 404
  default_backend app
`,
			"hap5d_defaults_named_acl_disjoint_fe_be": `
defaults
  acl is_a path_beg /a

backend app
  http-request sc-inc-gpc0(0) if !is_a

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if is_a
  http-request return status 404
  default_backend app
`,
			"hap5e_use_backend_conflicts_with_backend_gpc_inc": `
backend inc_be
  http-request sc-inc-gpc0(0) if !{ path_beg /api }

backend noop_be
  http-request set-header X-Noop 1

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  use_backend inc_be if { path_beg /api }
  default_backend noop_be
`,
			"hap5f_use_backend_eq_1_gap_blocks_backend_gpc_inc": `
backend noop_be
  http-request set-header X-Noop 1

backend inc_be
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  use_backend noop_be if { sc_gpc0_rate(0) eq 1 }
  default_backend inc_be
`,
			"hap5g_use_backend_conflicts_with_backend_track_sc": `
backend app_be
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc1 src if !{ path_beg /api }

backend other_be
  http-request set-header X-Other 1

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { src_http_req_rate(app_be) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
  use_backend app_be if { path_beg /api }
  default_backend other_be
`,
			"hap5h_allow_before_track_conflicts_with_use_backend": `
backend inc_be
  http-request sc-inc-gpc0(0)

backend noop_be
  http-request set-header X-Noop 1

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request allow if { path_beg /api }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  use_backend inc_be if { path_beg /api }
  default_backend noop_be
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop16EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodConfigs := map[string]string{
			"valid_use_backend_allowlist_aligned_with_backend_gpc_inc": `
backend inc_be
  http-request sc-inc-gpc0(0) if { path_beg /api }

backend noop_be
  http-request set-header X-Noop 1

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { path_beg /api }
  http-request return status 404
  use_backend inc_be if { path_beg /api }
  default_backend noop_be
`,
			"valid_multi_backend_default_reachable": `
backend static_be
  http-request set-header X-Static 1

backend assets_be
  http-request set-header X-Assets 1

backend app_be
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  use_backend static_be if { path_beg /static }
  use_backend assets_be if { path_beg /assets }
  default_backend app_be
`,
			"valid_same_named_acl_different_definitions_fe_vs_be": `
backend app
  acl target path_beg /b
  http-request sc-inc-gpc0(0) if !target

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  acl target path_beg /a
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if target
  http-request return status 404
  default_backend app
`,
			"valid_use_backend_multiple_entries_for_target_backend": `
backend inc_be
  http-request sc-inc-gpc0(0)

backend noop_be
  http-request set-header X-Noop 1

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  use_backend inc_be if { path_beg /v1 }
  use_backend noop_be if { path_beg /static }
  default_backend inc_be
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop16EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("nit3_haproxy_sat_literal_scan_bound_dos", func(t *testing.T) {
		// Construct a clause-heavy near-cap CNF formula (~12,000+ clauses combining
		// PHP(7,6) with thousands of padding clauses) so unit propagation & pure-literal
		// detection hit `haproxyMaxSATLiteralScans` well under 5s even under `-race`,
		// failing closed cleanly without DoS blowup.
		const pigeons = 7
		const holes = 6
		var sb strings.Builder
		sb.WriteString("frontend pub\n  bind *:80\n")
		sb.WriteString("  stick-table type ip size 100k expire 30s store gpc0_rate(10s)\n")
		sb.WriteString("  http-request track-sc0 src\n")
		sb.WriteString("  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }\n")
		for i := 0; i < pigeons; i++ {
			var lits []string
			for h := 0; h < holes; h++ {
				lits = append(lits, fmt.Sprintf("{ path /p%d_%d }", i, h))
			}
			fmt.Fprintf(&sb, "  http-request allow unless %s\n", strings.Join(lits, " || "))
		}
		for h := 0; h < holes; h++ {
			for i := 0; i < pigeons; i++ {
				for j := i + 1; j < pigeons; j++ {
					fmt.Fprintf(&sb, "  http-request allow if { path /p%d_%d } { path /p%d_%d }\n", i, h, j, h)
				}
			}
		}
		// Pad with ~10,000 non-trivial 3-literal clauses over fresh paired variables so
		// neither unit propagation nor pure-literal elimination collapses them immediately,
		// driving literal scan count right to `haproxyMaxSATLiteralScans`.
		for k := 0; k < 2500; k++ {
			a := fmt.Sprintf("{ hdr(X-Pad-A) a%d }", k%400)
			b := fmt.Sprintf("{ hdr(X-Pad-B) b%d }", (k+1)%400)
			c := fmt.Sprintf("{ hdr(X-Pad-C) c%d }", (k+2)%400)
			fmt.Fprintf(&sb, "  http-request allow if %s %s %s\n", a, b, c)
			fmt.Fprintf(&sb, "  http-request allow if !%s !%s %s\n", a, b, c)
			fmt.Fprintf(&sb, "  http-request allow if %s !%s !%s\n", a, b, c)
			fmt.Fprintf(&sb, "  http-request allow if !%s %s !%s\n", a, b, c)
		}
		sb.WriteString("  http-request sc-inc-gpc0(0)\n")

		start := time.Now()
		fp, _ := scanner.ScanFileBytes("haproxy/dos_near_cap_literal_scans.cfg", []byte(sb.String()), pol, nil)
		elapsed := time.Since(start)
		if elapsed >= 5*time.Second {
			t.Fatalf("near-cap literal-scan SAT bomb took %v (want < 5s)", elapsed)
		}
		if n := loop16EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
			t.Fatalf("near-cap literal-scan SAT bomb: expected fail-closed 1 LATIS-HARD-001 and HasWAF=false, got findings=%+v state=%+v",
				fp.Findings, fp.Hardening)
		}
	})
}
