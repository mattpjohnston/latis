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

func loop18EdgeHardeningPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = model.PackHardening
	return pol
}

func loop18EdgeCountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if !f.Exempted && f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func buildConditionalTrackHAProxyConfig(numTrackRules int) string {
	var sb strings.Builder
	sb.WriteString("frontend pub\n")
	sb.WriteString("  bind *:80\n")
	sb.WriteString("  stick-table type ip size 100k expire 30s store http_req_rate(10s)\n")
	for i := 0; i < numTrackRules; i++ {
		fmt.Fprintf(&sb, "  http-request track-sc0 src if { path /p%d }\n", i)
	}
	sb.WriteString("  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
	return sb.String()
}

func TestHardeningEdgeLoop18(t *testing.T) {
	pol := loop18EdgeHardeningPolicy(t)

	t.Run("envoy_edge_nit1_yaml_scalar_type_consistency", func(t *testing.T) {
		makeEnvoyYAML := func(filterNameYAML, vhKeyYAML, routeKeyYAML string, routeDisable bool) string {
			vhBlock := ""
			if vhKeyYAML != "" {
				vhBlock = fmt.Sprintf(`                      typed_per_filter_config:
                        %s:
                          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                          disabled: true
`, vhKeyYAML)
			}
			routeCfg := `                              "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                              stat_prefix: route_rl
                              token_bucket: { max_tokens: 50, tokens_per_fill: 50, fill_interval: 1s }
                              filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                              filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }`
			if routeDisable {
				routeCfg = `                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              disabled: true`
			}
			return fmt.Sprintf(`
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
%s                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app_cluster }
                          typed_per_filter_config:
                            %s:
%s
                http_filters:
                  - name: %s
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: http_rl
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`, vhBlock, routeKeyYAML, routeCfg, filterNameYAML)
		}

		cases := []struct {
			name         string
			filterName   string
			vhKey        string
			routeKey     string
			routeDisable bool
			wantWAF      bool
		}{
			{
				name:       "yaml_bool_true_does_not_clear_vh_disable_for_string_true",
				filterName: `"true"`,
				vhKey:      `"true"`,
				routeKey:   `true`,
				wantWAF:    false,
			},
			{
				name:       "yaml_string_true_clears_vh_disable_for_string_true",
				filterName: `"true"`,
				vhKey:      `"true"`,
				routeKey:   `"true"`,
				wantWAF:    true,
			},
			{
				name:         "yaml_bool_true_still_conservatively_disables_string_true",
				filterName:   `"true"`,
				vhKey:        "",
				routeKey:     `true`,
				routeDisable: true,
				wantWAF:      false,
			},
			{
				name:       "yaml_int_123_does_not_clear_vh_disable_for_string_123",
				filterName: `"123"`,
				vhKey:      `"123"`,
				routeKey:   `123`,
				wantWAF:    false,
			},
			{
				name:       "yaml_string_123_clears_vh_disable_for_string_123",
				filterName: `"123"`,
				vhKey:      `"123"`,
				routeKey:   `"123"`,
				wantWAF:    true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := makeEnvoyYAML(tc.filterName, tc.vhKey, tc.routeKey, tc.routeDisable)
				fp, _ := scanner.ScanFileBytes("envoy/"+tc.name+".yaml", []byte(cfg), pol, nil)
				n := loop18EdgeCountRule(fp.Findings, policy.RuleHardeningWAF)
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
	})

	t.Run("b6_haproxy_mutation_epochs_deterministic_and_scoped", func(t *testing.T) {
		badConfigs := map[string]string{
			"repro1_set_path_public_contradicts_internal_limiter": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { path /internal }
  http-request set-path /public
  http-request deny deny_status 429 if { path /internal } { sc_http_req_rate(0) gt 10 }
`,
			"repro2_unrelated_set_header_x_trace_preserves_x_role_contradiction": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { hdr(X-Role) admin }
  http-request set-header X-Trace 1
  http-request deny deny_status 429 if { hdr(X-Role) admin } { sc_http_req_rate(0) gt 10 }
`,
			"cond_set_path_public_cannot_produce_internal": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { path /internal }
  http-request set-path /public if { path /a }
  http-request deny deny_status 429 if { path /internal } { sc_http_req_rate(0) gt 10 }
`,
			"set_header_different_literal_contradicts_role_admin": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { hdr(X-Role) admin }
  http-request set-header X-Role guest
  http-request deny deny_status 429 if { hdr(X-Role) admin } { sc_http_req_rate(0) gt 10 }
`,
			"del_header_x_role_kills_role_admin_limiter": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request del-header X-Role
  http-request deny deny_status 429 if { hdr(X-Role) admin } { sc_http_req_rate(0) gt 10 }
`,
			"set_method_get_contradicts_post_limiter": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { method POST }
  http-request set-method GET
  http-request deny deny_status 429 if { method POST } { sc_http_req_rate(0) gt 10 }
`,
			"set_method_get_contradicts_builtin_meth_post": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request set-method GET
  http-request deny deny_status 429 if METH_POST { sc_http_req_rate(0) gt 10 }
`,
			"unrelated_set_var_preserves_tier_contradiction": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { var(txn.tier) -m str vip }
  http-request set-var(txn.other) str(1)
  http-request deny deny_status 429 if { var(txn.tier) -m str vip } { sc_http_req_rate(0) gt 10 }
`,
			"set_var_different_literal_contradicts_tier_vip": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { var(txn.tier) -m str vip }
  http-request set-var(txn.tier) str(guest)
  http-request deny deny_status 429 if { var(txn.tier) -m str vip } { sc_http_req_rate(0) gt 10 }
`,
			"named_acl_path_contradicts_set_path_public": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  acl is_internal path /internal
  http-request track-sc0 src
  http-request deny if is_internal
  http-request set-path /public
  http-request deny deny_status 429 if is_internal { sc_http_req_rate(0) gt 10 }
`,
			"frontend_set_path_public_kills_backend_internal_gpc_inc": `
backend app
  http-request sc-inc-gpc0(0) if { path /internal }

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request set-path /public
  default_backend app
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop18EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodConfigs := map[string]string{
			"loop12_b7_set_path_internal_still_passes": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { path /internal }
  http-request set-path /internal
  http-request deny deny_status 429 if { path /internal } { sc_http_req_rate(0) gt 10 }
`,
			"cond_set_path_internal_if_path_a_passes": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { path /internal }
  http-request set-path /internal if { path /a }
  http-request deny deny_status 429 if { path /internal } { sc_http_req_rate(0) gt 10 }
`,
			"allow_bypasses_frontend_set_path_public_into_backend_gpc_inc": `
backend app
  http-request sc-inc-gpc0(0) if { path /internal }

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { path /internal }
  http-request set-path /public
  default_backend app
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop18EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("b7_haproxy_failed_tracking_key_fetches", func(t *testing.T) {
		goodConfigs := map[string]string{
			"repro_del_header_x_client_falls_through_to_track_src": `
backend client_table
  stick-table type string len 64 size 100k expire 30s store gpc0

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request del-header X-Client
  http-request track-sc0 hdr(X-Client) table client_table
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"optional_hdr_x_client_falls_through_to_track_src_when_absent": `
backend client_table
  stick-table type string len 64 size 100k expire 30s store gpc0

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 hdr(X-Client) table client_table
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"cond_del_header_x_client_allows_track_src_on_anon": `
backend client_table
  stick-table type string len 64 size 100k expire 30s store gpc0

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request del-header X-Client if { path /anon }
  http-request track-sc0 hdr(X-Client) table client_table
  http-request track-sc0 src
  http-request deny deny_status 429 if { path /anon } { sc_http_req_rate(0) gt 10 }
`,
			"valid_standalone_track_hdr_client_id_still_passes": `
frontend pub
  bind *:80
  stick-table type string len 64 size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 hdr(X-Client-ID)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop18EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		badConfigs := map[string]string{
			"del_header_x_client_without_fallback_leaves_slot_unbound": `
frontend pub
  bind *:80
  stick-table type string len 64 size 100k expire 30s store http_req_rate(10s)
  http-request del-header X-Client
  http-request track-sc0 hdr(X-Client)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"set_header_x_client_guarantees_first_bind_claims_slot0": `
backend client_table
  stick-table type string len 64 size 100k expire 30s store gpc0

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X-Client fixed
  http-request track-sc0 hdr(X-Client) table client_table
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"deny_requiring_hdr_x_client_implies_client_table_won_slot0": `
backend client_table
  stick-table type string len 64 size 100k expire 30s store gpc0

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 hdr(X-Client) table client_table
  http-request track-sc0 src
  http-request deny deny_status 429 if { hdr(X-Client) admin } { sc_http_req_rate(0) gt 10 }
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop18EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("b8_haproxy_tracking_key_aliasing_across_mutations", func(t *testing.T) {
		badConfigs := map[string]string{
			"repro_set_path_limiter_vs_health_distinct_keys": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store gpc0_rate(10s)
  http-request set-path /limiter
  http-request track-sc0 path
  http-request set-path /health
  http-request track-sc1 path
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`,
			"dynamic_set_path_between_tracks_prevents_aliasing": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 path
  http-request set-path %[hdr(X-Next-Path)]
  http-request track-sc1 path
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`,
			"set_header_different_values_between_tracks_distinct_keys": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store gpc0_rate(10s)
  http-request set-header X-Key alpha
  http-request track-sc0 hdr(X-Key)
  http-request set-header X-Key beta
  http-request track-sc1 hdr(X-Key)
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop18EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodConfigs := map[string]string{
			"non_mutated_path_keys_still_aliased": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 path
  http-request track-sc1 path
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`,
			"same_literal_set_path_a_still_aliased": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store gpc0_rate(10s)
  http-request set-path /a
  http-request track-sc0 path
  http-request set-path /a
  http-request track-sc1 path
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`,
			"set_path_a_aliases_explicit_str_a": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store gpc0_rate(10s)
  http-request set-path /a
  http-request track-sc0 path
  http-request track-sc1 str(/a)
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`,
			"unrelated_header_mutation_preserves_hdr_key_aliasing": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 hdr(X-Key)
  http-request set-header X-Trace 1
  http-request track-sc1 hdr(X-Key)
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop18EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("b9_haproxy_unavailable_samples_distinct_from_zero", func(t *testing.T) {
		badConfigs := map[string]string{
			"repro_deny_unless_unbound_eq_0_denies_all": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request deny unless { sc_http_req_rate(0) eq 0 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"deny_unless_unbound_ge_0_denies_all": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request deny unless { sc_http_req_rate(0) ge 0 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"bound_slot_unincremented_gpc0_rate_still_yields_numeric_zero": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_gpc0_rate(0) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"src_http_req_rate_untracked_still_yields_numeric_zero": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request allow if { src_http_req_rate eq 0 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop18EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodConfigs := map[string]string{
			"repro_deny_if_unbound_eq_0_is_dead": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request deny if { sc_http_req_rate(0) eq 0 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"deny_if_unbound_ge_0_is_dead": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request deny if { sc_http_req_rate(0) ge 0 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"repro_conditional_slot1_allow_le_5_does_not_shadow_slot0": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 str(api)
  http-request track-sc1 str(health) if { path /health }
  http-request allow if { sc_http_req_rate(1) le 5 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"bound_slot_unstored_conn_rate_fails_fetch_and_does_not_allow": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_conn_rate(0) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop18EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("b10_haproxy_linear_binding_history_and_sat_budget", func(t *testing.T) {
		for _, count := range []int{128, 176, 256, 512} {
			count := count
			t.Run(fmt.Sprintf("conditional_tracks_%d", count), func(t *testing.T) {
				cfg := []byte(buildConditionalTrackHAProxyConfig(count))
				start := time.Now()
				fp, _ := scanner.ScanFileBytes(fmt.Sprintf("haproxy/cond_tracks_%d.cfg", count), cfg, pol, nil)
				elapsed := time.Since(start)
				if n := loop18EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("%d conditional track-sc0 rules: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						count, fp.Findings, fp.Hardening)
				}
				if elapsed >= 5*time.Second {
					t.Fatalf("%d conditional track-sc0 rules took too long: %v", count, elapsed)
				}
			})
		}

		// Heap allocation guard: 512 and 2,048 conditional track-sc0 rules must stay linear
		// (well below 25 MB for 512 and 80 MB for 2,048, vs 107 MB / 1.52 GB quadratic regression).
		measureAlloc := func(name string, cfg []byte, maxBytes uint64) (model.FilePosture, uint64, time.Duration) {
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			fp, _ := scanner.ScanFileBytes(name, cfg, pol, nil)
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)
			delta := after.TotalAlloc - before.TotalAlloc
			t.Logf("%s: TotalAlloc=%.2f MB, elapsed=%v, HasWAF=%v, findings=%d",
				name, float64(delta)/(1024*1024), elapsed, fp.Hardening.HasWAFOrRateLimit, len(fp.Findings))
			if delta > maxBytes {
				t.Fatalf("%s allocated %.2f MB (limit %.2f MB)", name, float64(delta)/(1024*1024), float64(maxBytes)/(1024*1024))
			}
			if elapsed >= 5*time.Second {
				t.Fatalf("%s took %v (limit 5s)", name, elapsed)
			}
			return fp, delta, elapsed
		}

		fp512, _, _ := measureAlloc("haproxy/alloc_512.cfg", []byte(buildConditionalTrackHAProxyConfig(512)), 25*1024*1024)
		if n := loop18EdgeCountRule(fp512.Findings, policy.RuleHardeningWAF); n != 0 || !fp512.Hardening.HasWAFOrRateLimit {
			t.Fatalf("512-rule alloc test expected valid credit, got findings=%+v state=%+v", fp512.Findings, fp512.Hardening)
		}

		measureAlloc("haproxy/alloc_2048.cfg", []byte(buildConditionalTrackHAProxyConfig(2048)), 80*1024*1024)

		// Interleaved short-circuit + track-sc rules must also scale linearly without O(N^2) clauses.
		var interleaved strings.Builder
		interleaved.WriteString("frontend pub\n")
		interleaved.WriteString("  bind *:80\n")
		interleaved.WriteString("  stick-table type ip size 100k expire 30s store http_req_rate(10s)\n")
		for i := 0; i < 200; i++ {
			fmt.Fprintf(&interleaved, "  http-request allow if { path /skip_%d }\n", i)
			fmt.Fprintf(&interleaved, "  http-request track-sc0 src if { path /hit_%d }\n", i)
		}
		interleaved.WriteString("  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
		fpInter, _, _ := measureAlloc("haproxy/interleaved_200.cfg", []byte(interleaved.String()), 25*1024*1024)
		if n := loop18EdgeCountRule(fpInter.Findings, policy.RuleHardeningWAF); n != 0 || !fpInter.Hardening.HasWAFOrRateLimit {
			t.Fatalf("interleaved 200-rule test expected valid credit, got findings=%+v state=%+v", fpInter.Findings, fpInter.Hardening)
		}

		// Oversized pathological input (5,000 rules) must fail closed deterministically within budget.
		fpHuge, _, _ := measureAlloc("haproxy/pathological_5000.cfg", []byte(buildConditionalTrackHAProxyConfig(5000)), 120*1024*1024)
		if n := loop18EdgeCountRule(fpHuge.Findings, policy.RuleHardeningWAF); n != 1 || fpHuge.Hardening.HasWAFOrRateLimit {
			t.Fatalf("5000-rule pathological test expected deterministic fail-closed (1 finding), got findings=%+v state=%+v",
				fpHuge.Findings, fpHuge.Hardening)
		}
	})
}
