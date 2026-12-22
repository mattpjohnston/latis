package scanner_test

import (
	"fmt"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func loop17EdgeHardeningPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = model.PackHardening
	return pol
}

func loop17EdgeCountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if !f.Exempted && f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func TestHardeningEdgeLoop17(t *testing.T) {
	t.Parallel()
	pol := loop17EdgeHardeningPolicy(t)

	t.Run("b3_envoy_edge_exact_filter_key_match_and_nit3_v2alpha1", func(t *testing.T) {
		makeLocalRLYAML := func(filterNameYAML, vhKeyYAML, routeKeyYAML, routeTypeURL string) string {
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
                        %s:
                          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                          disabled: true
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app_cluster }
                          typed_per_filter_config:
                            %s:
                              "@type": %s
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
                  - name: %s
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
`, vhKeyYAML, routeKeyYAML, routeTypeURL, filterNameYAML)
		}

		v3Type := "type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit"
		v2alpha1Type := "type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v2alpha1.LocalRateLimit"
		badVerType := "type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v99.LocalRateLimit"

		cases := []struct {
			name       string
			filterName string
			vhKey      string
			routeKey   string
			routeType  string
			wantWAF    bool
		}{
			{name: "exact_limit_clears_vh_disable", filterName: "limit", vhKey: "limit", routeKey: "limit", routeType: v3Type, wantWAF: true},
			{name: "unrelated_other_key", filterName: "limit", vhKey: "limit", routeKey: "other", routeType: v3Type, wantWAF: false},
			{name: "uppercase_LIMIT_does_not_clear", filterName: "limit", vhKey: "limit", routeKey: "LIMIT", routeType: v3Type, wantWAF: false},
			{name: "trailing_space_does_not_clear", filterName: "limit", vhKey: "limit", routeKey: `"limit "`, routeType: v3Type, wantWAF: false},
			{name: "leading_space_does_not_clear", filterName: "limit", vhKey: "limit", routeKey: `" limit"`, routeType: v3Type, wantWAF: false},
			{name: "canonical_alias_does_not_clear_custom_name", filterName: "limit", vhKey: "limit", routeKey: "envoy.filters.http.local_ratelimit", routeType: v3Type, wantWAF: false},
			{name: "quoted_whitespace_filter_exact_match_clears", filterName: `"limit "`, vhKey: `"limit "`, routeKey: `"limit "`, routeType: v3Type, wantWAF: true},
			{name: "quoted_whitespace_filter_trimmed_route_key_fails", filterName: `"limit "`, vhKey: `"limit "`, routeKey: "limit", routeType: v3Type, wantWAF: false},
			{name: "nit3_v2alpha1_accepted_on_exact_key", filterName: "limit", vhKey: "limit", routeKey: "limit", routeType: v2alpha1Type, wantWAF: true},
			{name: "unknown_api_version_v99_rejected", filterName: "limit", vhKey: "limit", routeKey: "limit", routeType: badVerType, wantWAF: false},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := makeLocalRLYAML(tc.filterName, tc.vhKey, tc.routeKey, tc.routeType)
				fp, _ := scanner.ScanFileBytes("envoy/"+tc.name+".yaml", []byte(cfg), pol, nil)
				n := loop17EdgeCountRule(fp.Findings, policy.RuleHardeningWAF)
				if tc.wantWAF {
					if n != 0 || !fp.Hardening.HasWAFOrRateLimit {
						t.Fatalf("Envoy Edge %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
							tc.name, fp.Findings, fp.Hardening)
					}
				} else {
					if n != 1 || fp.Hardening.HasWAFOrRateLimit {
						t.Fatalf("Envoy Edge %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
							tc.name, fp.Findings, fp.Hardening)
					}
				}
			})
		}

		// Conservative weakening: normalized/alias keys MUST still disable an active filter.
		conservativeDisable := map[string]string{
			"uppercase_key_still_disables": `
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
                    - name: api
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app_cluster }
                          typed_per_filter_config:
                            LIMIT:
                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              disabled: true
                http_filters:
                  - name: limit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: rl
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`,
			"alias_key_still_disables": `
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
                    - name: api
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app_cluster }
                          typed_per_filter_config:
                            envoy.filters.http.local_ratelimit:
                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              disabled: true
                http_filters:
                  - name: limit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: rl
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`,
			"global_rl_mismatched_key_does_not_clear_vh_ignore": `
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
                    - name: api
                      domains: ["*"]
                      rate_limits:
                        - actions: [{ remote_address: {} }]
                      typed_per_filter_config:
                        rl:
                          "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
                          vh_rate_limits: IGNORE
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app_cluster }
                          typed_per_filter_config:
                            RL:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
                              vh_rate_limits: INCLUDE
                http_filters:
                  - name: rl
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
                      domain: api
                      failure_mode_deny: true
                  - name: envoy.filters.http.router
`,
		}
		for name, cfg := range conservativeDisable {
			t.Run(name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("envoy/"+name+".yaml", []byte(cfg), pol, nil)
				if n := loop17EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("Envoy Edge %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		// Exact key clears inherited vh_rate_limits: IGNORE (using v2alpha1 too).
		globalRLCleared := `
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
                    - name: api
                      domains: ["*"]
                      rate_limits:
                        - actions: [{ remote_address: {} }]
                      typed_per_filter_config:
                        rl:
                          "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
                          vh_rate_limits: IGNORE
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app_cluster }
                          typed_per_filter_config:
                            rl:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v2alpha1.RateLimitPerRoute
                              vh_rate_limits: INCLUDE
                http_filters:
                  - name: rl
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
                      domain: api
                      failure_mode_deny: true
                  - name: envoy.filters.http.router
`
		fp, _ := scanner.ScanFileBytes("envoy/global_rl_exact_v2alpha1_clears.yaml", []byte(globalRLCleared), pol, nil)
		if n := loop17EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected exact key with v2alpha1 RateLimitPerRoute INCLUDE to pass, got findings=%+v state=%+v",
				fp.Findings, fp.Hardening)
		}
	})

	t.Run("b5_haproxy_slot_binding_predicates", func(t *testing.T) {
		badConfigs := map[string]string{
			"b5_repro_disjoint_track_and_gpc_inc": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src if { path_beg /api }
  http-request sc-inc-gpc0(0) unless { path_beg /api }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"b5_disjoint_track_and_rate_deny": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src if { path_beg /api }
  http-request deny deny_status 429 if !{ path_beg /api } { sc_http_req_rate(0) gt 10 }
`,
			"b5_disjoint_frontend_track_and_backend_gpc_inc": `
backend app
  http-request sc-inc-gpc0(0) if !{ path_beg /api }

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src if { path_beg /api }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  default_backend app
`,
			"b5_phase3_accept_skips_track_before_phase4_gpc_inc": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  tcp-request content accept if { path_beg /api }
  tcp-request content track-sc0 src
  http-request sc-inc-gpc0(0) if { path_beg /api }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"b5_conditional_track_with_capped_gpc_inc": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src if { path_beg /api }
  http-request sc-inc-gpc0(0) if { sc_gpc0_rate(0) lt 5 }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"b5_conditional_track_with_allow_shadowing_deny_unless": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src if { path_beg /api }
  http-request allow if { path_beg /api }
  http-request deny deny_status 429 unless { sc_http_req_rate(0) le 10 }
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop17EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodConfigs := map[string]string{
			"valid_matching_track_and_gpc_inc": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src if { path_beg /api }
  http-request sc-inc-gpc0(0) if { path_beg /api }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"valid_multi_conditional_track_matching_second_bind": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src if { path_beg /a }
  http-request track-sc0 src if { path_beg /b }
  http-request sc-inc-gpc0(0) if { path_beg /b }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"valid_conditional_track_with_deny_unless": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src if { path_beg /api }
  http-request deny deny_status 429 unless { sc_http_req_rate(0) le 10 }
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop17EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("b6_haproxy_unconditional_terminal_deny_before_track", func(t *testing.T) {
		badConfigs := map[string]string{
			"b6_repro_deny_unless_unbound_gt_10": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request deny unless { sc_http_req_rate(0) gt 10 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"b6_dual_deny_unless_unbound_eq_0": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request deny unless { sc_http_req_rate(0) eq 0 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"b6_dual_deny_if_not_unbound_eq_5": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request deny if !{ sc_http_req_rate(0) eq 5 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"b6_multi_branch_deny_if_not_unbound_eq_0_or_gt_10": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request deny if !{ sc_http_req_rate(0) eq 0 } || { sc_http_req_rate(0) gt 10 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"b6_compound_deny_unless_dead_branch": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request deny unless { path /health } { sc_http_req_rate(0) gt 10 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"b6_deny_unless_unbound_slot1_blocks_backend_gpc_inc": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request deny unless { sc_gpc0_rate(1) gt 10 }
  default_backend app
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop17EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		// Per HAProxy 3.2 stick_table.c / acl.c, an unbound slot fetch fails so positive
		// `{ sc_http_req_rate(0) eq 0 }` evaluates FALSE; `deny if { ... eq 0 }` is dead.
		goodDeadDeny := `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request deny if { sc_http_req_rate(0) eq 0 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`
		fp, _ := scanner.ScanFileBytes("haproxy/good_dead_deny_if_eq_0.cfg", []byte(goodDeadDeny), pol, nil)
		if n := loop17EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected dead pre-track `deny if { sc_http_req_rate(0) eq 0 }` to pass, got findings=%+v state=%+v",
				fp.Findings, fp.Hardening)
		}
	})

	t.Run("b7_haproxy_request_mutation_epochs", func(t *testing.T) {
		goodConfigs := map[string]string{
			"b7_repro_set_path": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { path /internal }
  http-request set-path /internal
  http-request deny deny_status 429 if { path /internal } { sc_http_req_rate(0) gt 10 }
`,
			"b7_named_acl_set_path": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  acl is_internal path /internal
  http-request track-sc0 src
  http-request deny if is_internal
  http-request set-path /internal
  http-request deny deny_status 429 if is_internal { sc_http_req_rate(0) gt 10 }
`,
			"b7_set_header": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { hdr(X-Role) admin }
  http-request set-header X-Role admin
  http-request deny deny_status 429 if { hdr(X-Role) admin } { sc_http_req_rate(0) gt 10 }
`,
			"b7_set_method": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { method POST }
  http-request set-method POST
  http-request deny deny_status 429 if { method POST } { sc_http_req_rate(0) gt 10 }
`,
			"b7_set_var": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { var(txn.tier) -m str vip }
  http-request set-var(txn.tier) str(vip)
  http-request deny deny_status 429 if { var(txn.tier) -m str vip } { sc_http_req_rate(0) gt 10 }
`,
			"b7_frontend_set_path_then_backend_gpc_inc": `
backend app
  http-request sc-inc-gpc0(0) if { path /internal }

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request deny if { path /internal }
  http-request set-path /internal
  default_backend app
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop17EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		badConfigs := map[string]string{
			"b7_non_mutated_hap5d_still_caught": `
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
			"b7_unrelated_set_header_does_not_invalidate_path_contradiction": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { path /internal }
  http-request set-header X-Trace 1
  http-request deny deny_status 429 if { path /internal } { sc_http_req_rate(0) gt 10 }
`,
			"b7_mutation_before_both_rules_still_contradicts": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request set-path /internal
  http-request deny if { path /internal }
  http-request deny deny_status 429 if { path /internal } { sc_http_req_rate(0) gt 10 }
`,
			"b7_unreachable_conditional_set_path_does_not_hide_shadow": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { path /a }
  http-request set-path /b if { path /a }
  http-request deny deny_status 429 if { path /a } { sc_http_req_rate(0) gt 10 }
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop17EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("b8_haproxy_case_sensitive_stick_table_keys", func(t *testing.T) {
		goodConfigs := map[string]string{
			"b8_repro_str_Api_vs_str_api_distinct": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 str(Api)
  http-request track-sc1 str(api)
  http-request allow if { sc_gpc0_rate(0) eq 1 } { path /a }
  http-request allow if { sc_gpc0_rate(1) eq 1 } !{ path /a }
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop17EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		badConfigs := map[string]string{
			"b8_hap7_hdr_case_insensitive_still_aliased": `
frontend pub
  bind *:80
  stick-table type string len 64 size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 hdr(X-Client-ID)
  http-request track-sc1 HDR(x-client-id)
  http-request allow if { sc_gpc0_rate(0) eq 1 } { path /a }
  http-request allow if { sc_gpc0_rate(1) eq 1 } !{ path /a }
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"b8_converter_case_insensitive_with_hdr_aliased": `
frontend pub
  bind *:80
  stick-table type string len 64 size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 req.hdr(X-Client-ID),LOWER
  http-request track-sc1 REQ.HDR(x-client-id),lower
  http-request allow if { sc_gpc0_rate(0) eq 1 } { path /a }
  http-request allow if { sc_gpc0_rate(1) eq 1 } !{ path /a }
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"b8_fetch_name_case_insensitive_same_str_arg_aliased": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 STR(Api)
  http-request track-sc1 str(Api)
  http-request allow if { sc_gpc0_rate(0) eq 1 } { path /a }
  http-request allow if { sc_gpc0_rate(1) eq 1 } !{ path /a }
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"b8_inc_on_str_Api_does_not_credit_deny_on_str_api": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 str(Api)
  http-request track-sc1 str(api)
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop17EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("b9_haproxy_unbound_conditional_slot_saturation", func(t *testing.T) {
		goodConfigs := map[string]string{
			"b9_repro_conditional_slot1_distinct_key": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 str(api)
  http-request track-sc1 str(health) if { path /health }
  http-request allow if { sc_http_req_rate(1) gt 5 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"b9_conditional_slot1_same_key_unbound_on_api": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 str(api)
  http-request track-sc1 str(api) if { path /health }
  http-request allow if { sc_http_req_rate(1) gt 5 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"b9_src_rate_fetch_with_conditional_slot1": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request track-sc1 src if { path /health }
  http-request allow if { sc_http_req_rate(1) gt 5 }
  http-request deny deny_status 429 if { src_http_req_rate(pub) gt 10 }
`,
			"b9_unbound_slot1_allow_if_le_5_does_not_shadow_non_health_deny": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 str(api)
  http-request track-sc1 str(health) if { path /health }
  http-request allow if { sc_http_req_rate(1) le 5 }
  http-request deny deny_status 429 if !{ path /health } { sc_http_req_rate(0) gt 10 }
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop17EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		badConfigs := map[string]string{
			"b9_hap4c_still_rejected": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request sc-inc-gpc0(0) if { sc_http_req_rate(0) le 1 } || { sc_gpc0_rate(0) gt 5 }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"b9_unconditional_same_key_allow_still_shadows_deny": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 str(api)
  http-request track-sc1 str(api)
  http-request allow if { sc_http_req_rate(1) gt 5 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"b9_unbound_slot1_negated_allow_shadows_non_health_deny": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 str(api)
  http-request track-sc1 str(health) if { path /health }
  http-request allow if !{ sc_http_req_rate(1) le 5 }
  http-request deny deny_status 429 if !{ path /health } { sc_http_req_rate(0) gt 10 }
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop17EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})
}
