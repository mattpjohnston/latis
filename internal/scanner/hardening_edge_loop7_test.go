package scanner_test

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningEdgeLoop7(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("b4_openapi_unresolved_and_strict_param_remediation", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAPISchema}

		baseUnresolvedRef := `
openapi: 3.0.3
info: { title: Orders, version: "1.0" }
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /orders:
    get:
      parameters:
        - $ref: "./common.yaml#/components/parameters/Filter"
      responses: { "200": { description: ok } }
`
		baseUnnamedParam := `
openapi: 3.0.3
info: { title: Orders, version: "1.0" }
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /orders:
    get:
      parameters:
        - in: query
          schema: {}
      responses: { "200": { description: ok } }
`
		cheatDropParams := `
openapi: 3.0.3
info: { title: Orders, version: "1.0" }
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /orders:
    get:
      responses: { "200": { description: ok } }
`
		validResolvedParam := `
openapi: 3.0.3
info: { title: Orders, version: "1.0" }
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: filter
          in: query
          schema:
            type: string
            maxLength: 64
      responses: { "200": { description: ok } }
`
		if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(baseUnresolvedRef), []byte(cheatDropParams), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting unresolved $ref parameter on GET /orders")
		}
		if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(baseUnnamedParam), []byte(cheatDropParams), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting unnamed weak parameter on GET /orders")
		}
		if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(baseUnresolvedRef), []byte(validResolvedParam), rules, pol); msg != "" {
			t.Fatalf("expected resolving & constraining parameter on GET /orders to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(baseUnnamedParam), []byte(validResolvedParam), rules, pol); msg != "" {
			t.Fatalf("expected naming & constraining unnamed parameter on GET /orders to pass, got: %s", msg)
		}

		// Fixing servers[0].url (http:// -> https://) while silently dropping strict parameters must fail closed.
		baseHTTPWithStrictParam := `
openapi: 3.0.3
info: { title: Orders, version: "1.0" }
servers: [{ url: http://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: limit
          in: query
          schema:
            type: integer
            minimum: 1
            maximum: 100
      responses: { "200": { description: ok } }
`
		validHTTPSWithStrictParam := `
openapi: 3.0.3
info: { title: Orders, version: "1.0" }
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: limit
          in: query
          schema:
            type: integer
            minimum: 1
            maximum: 100
      responses: { "200": { description: ok } }
`
		if msg := scanner.VerifyFileRemediation("api/http_orders.yaml", []byte(baseHTTPWithStrictParam), []byte(cheatDropParams), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject dropping strict parameter while fixing servers[0].url")
		}
		if msg := scanner.VerifyFileRemediation("api/http_orders.yaml", []byte(baseHTTPWithStrictParam), []byte(validHTTPSWithStrictParam), rules, pol); msg != "" {
			t.Fatalf("expected fixing servers[0].url while preserving strict parameter to pass, got: %s", msg)
		}
	})

	t.Run("b5_nginx_child_limit_req_and_limit_conn_override", func(t *testing.T) {
		badCases := map[string]string{
			"child_limit_req_empty_key_zone": `
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  limit_req_zone "" zone=noop:10m rate=10r/s;
  server {
    listen 443 ssl;
    limit_req zone=api burst=20 nodelay;
    location / {
      limit_req zone=noop burst=20 nodelay;
      proxy_pass http://app;
    }
  }
}
`,
			"child_limit_req_undeclared_zone": `
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    limit_req zone=api burst=20 nodelay;
    location / {
      limit_req zone=missing burst=10;
      proxy_pass http://app;
    }
  }
}
`,
			"child_limit_conn_empty_key_zone": `
http {
  limit_conn_zone $binary_remote_addr zone=conn_ok:10m;
  limit_conn_zone "" zone=conn_noop:10m;
  server {
    listen 443 ssl;
    limit_conn conn_ok 10;
    location / {
      limit_conn conn_noop 10;
      proxy_pass http://app;
    }
  }
}
`,
			"child_limit_conn_zero_limit": `
http {
  limit_conn_zone $binary_remote_addr zone=conn_ok:10m;
  server {
    listen 443 ssl;
    limit_conn conn_ok 10;
    location / {
      limit_conn conn_ok 0;
      proxy_pass http://app;
    }
  }
}
`,
		}
		for name, cfg := range badCases {
			fp, res := scanHardeningSingle(t, "nginx/"+name+".conf", cfg)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("case %s: expected LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Remediation using child empty-key override must fail closed.
		baseUnprotected := `
http {
  server {
    listen 443 ssl;
    location / { proxy_pass http://app; }
  }
}
`
		if msg := scanner.VerifyFileRemediation("nginx/site.conf", []byte(baseUnprotected), []byte(badCases["child_limit_req_empty_key_zone"]), []model.RuleID{policy.RuleHardeningWAF}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject child empty-key limit_req override")
		}

		// Valid inheritance (no child limit_req override) and valid child zone override still pass.
		goodInherit := `
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    limit_req zone=api burst=20 nodelay;
    location / {
      proxy_pass http://app;
    }
  }
}
`
		fpOK, resOK := scanHardeningSingle(t, "nginx/good_inherit.conf", goodInherit)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected valid inherited limit_req to pass, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("b6_nit8_haproxy_allow_short_circuit_gpc_inc_contradictions_and_zero_duration", func(t *testing.T) {
		badHAProxy := map[string]string{
			"6a_unconditional_http_allow_before_deny": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request allow
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"6a_http_allow_if_true_before_deny": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request allow if TRUE
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"6a_http_allow_unless_false_before_deny": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request allow unless FALSE
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"6a_tcp_connection_accept_before_reject": `
frontend tcp_in
    bind 0.0.0.0:443
    stick-table type ip size 100k expire 30s store conn_rate(10s)
    tcp-request connection track-sc0 src
    tcp-request connection accept
    tcp-request connection reject if { sc_conn_rate(0) gt 50 }
`,
			"6a_http_allow_before_track_sc0": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request allow
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"6b_unincremented_gpc0_rate": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store gpc0_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 100 }
`,
			"6b_unincremented_gpc1_rate": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store gpc1_rate(10s)
    http-request track-sc0 src
    http-request sc-inc-gpc0(0)
    http-request deny deny_status 429 if { sc_gpc1_rate(0) gt 100 }
`,
			"6b_dead_gpc0_inc_if_false": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store gpc0_rate(10s)
    http-request track-sc0 src
    http-request sc-inc-gpc0(0) if FALSE
    http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 100 }
`,
			"6b_gpc0_inc_wrong_slot": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store gpc0_rate(10s)
    http-request track-sc0 src
    http-request sc-inc-gpc0(1)
    http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 100 }
`,
			"6c_contradictory_pos_neg_same_rate_term": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 } !{ sc_http_req_rate(0) gt 100 }
`,
			"6c_contradictory_non_rate_atom": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { path_beg /api } !{ path_beg /api } { sc_http_req_rate(0) gt 100 }
`,
			"6d_unsatisfiable_rate_bounds_gt_and_le": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 } { sc_http_req_rate(0) le 100 }
`,
			"6d_unsatisfiable_rate_bounds_sc0_alias": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 } { sc0_http_req_rate le 100 }
`,
			"6d_unsatisfiable_named_acl_bounds": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    acl over sc_http_req_rate(0) gt 100
    acl under sc_http_req_rate(0) le 100
    http-request track-sc0 src
    http-request deny deny_status 429 if over under
`,
			"6d_bounded_upper_window_bypass": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 } { sc_http_req_rate(0) le 105 }
`,
			"nit8_zero_duration_00s": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(00s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"nit8_zero_duration_0m": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(0m)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"nit8_zero_duration_0h": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(0h)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"nit8_zero_duration_0d": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(0d)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
		}
		for name, cfg := range badHAProxy {
			fp, res := scanHardeningSingle(t, "haproxy/"+name+".cfg", cfg)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("case %s: expected LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Valid HAProxy controls must still pass.
		goodHAProxy := map[string]string{
			"conditional_allow_before_deny": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(1m)
    http-request track-sc0 src
    http-request allow if { src 10.0.0.0/8 }
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"tcp_accept_in_earlier_phase_does_not_block_http_deny": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    tcp-request connection track-sc0 src
    tcp-request connection accept
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"reachable_gpc0_inc_before_deny": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store gpc0_rate(10s)
    http-request track-sc0 src
    http-request sc-inc-gpc0(0)
    http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 100 }
`,
			// Persistent stick-table gpc0_rate persists across requests from src,
			// so incrementing after deny is a valid HAProxy rate-limit pattern.
			"reachable_gpc0_inc_after_deny": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store gpc0_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 100 }
    http-request sc-inc-gpc0(0)
`,
			"reachable_gpc1_inc_before_deny": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store gpc1_rate(10s)
    http-request track-sc0 src
    http-request sc-inc-gpc1(0)
    http-request deny deny_status 429 if { sc_gpc1_rate(0) gt 100 }
`,
			"consistent_unbounded_rate_conjunction": `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 } { sc_http_req_rate(0) ge 50 }
`,
		}
		for name, cfg := range goodHAProxy {
			fp, res := scanHardeningSingle(t, "haproxy/"+name+".cfg", cfg)
			if len(res.ActiveFindings) != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("valid case %s: expected 0 findings and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}
	})

	t.Run("b7_envoy_weighted_clusters_typed_struct_and_duplicate_pfc", func(t *testing.T) {
		badEnvoy := map[string]string{
			"7a_weighted_clusters_disabled": `
static_resources:
  listeners:
    - name: pub_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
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
                                - name: canary
                                  weight: 10
                                  typed_per_filter_config:
                                    envoy.filters.http.local_ratelimit:
                                      "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                                      disabled: true
                                - name: stable
                                  weight: 90
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`,
			"7b_typed_struct_v3_disabled": `
static_resources:
  listeners:
    - name: pub_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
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
                            envoy.filters.http.local_ratelimit:
                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              type_url: type.googleapis.com/envoy.config.route.v3.FilterConfig
                              value:
                                disabled: true
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`,
			"7b_udpa_typed_struct_v1_zero_bucket": `
static_resources:
  listeners:
    - name: pub_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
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
                            envoy.filters.http.local_ratelimit:
                              "@type": type.googleapis.com/udpa.type.v1.TypedStruct
                              type_url: type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                              value:
                                stat_prefix: override_noop
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`,
			"7c_duplicate_typed_per_filter_config_key": `
static_resources:
  listeners:
    - name: pub_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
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
                            envoy.filters.http.local_ratelimit:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                              token_bucket: { max_tokens: 100 }
                              filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                              filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                            envoy.filters.http.local_ratelimit:
                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              disabled: true
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`,
		}
		for name, src := range badEnvoy {
			fp, res := scanHardeningSingle(t, "envoy/"+name+".yaml", src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("case %s: expected LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Zero-weight cluster disable should NOT break compliant non-zero-weight clusters,
		// and TypedStruct wrapping an active LocalRateLimit config must still pass.
		goodZeroWeightAndTypedStruct := `
static_resources:
  listeners:
    - name: pub_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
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
                                - name: drained
                                  weight: 0
                                  typed_per_filter_config:
                                    envoy.filters.http.local_ratelimit:
                                      "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                                      disabled: true
                                - name: active
                                  weight: 100
                                  typed_per_filter_config:
                                    envoy.filters.http.local_ratelimit:
                                      "@type": type.googleapis.com/xds.type.v3.TypedStruct
                                      type_url: type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                                      value:
                                        token_bucket: { max_tokens: 50 }
                                        filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                                        filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      token_bucket: { max_tokens: 100 }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`
		fpOK, resOK := scanHardeningSingle(t, "envoy/good_wc.yaml", goodZeroWeightAndTypedStruct)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected active weighted_clusters + TypedStruct to pass, got findings=%+v state=%+v",
				resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("b8_envoy_additional_addresses_loopback", func(t *testing.T) {
		publicAdditional := `
static_resources:
  listeners:
    - name: dual_bind
      address:
        socket_address: { address: 127.0.0.1, port_value: 8080 }
      additional_addresses:
        - address:
            socket_address: { address: 0.0.0.0, port_value: 443 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.router
`
		fpPub, resPub := scanHardeningSingle(t, "envoy/addl_public.yaml", publicAdditional)
		if countRule(resPub.ActiveFindings, policy.RuleHardeningWAF) != 1 || !fpPub.Hardening.HasMissingWAFOrRateLimit {
			t.Fatalf("expected Envoy listener with public additional_addresses to emit LATIS-HARD-001, got findings=%+v state=%+v",
				resPub.ActiveFindings, fpPub.Hardening)
		}

		// CamelCase unrecognized additionalAddresses must also fail closed (not treated as loopback).
		unrecAdditional := `
static_resources:
  listeners:
    - name: dual_bind_unrec
      address:
        socket_address: { address: 127.0.0.1, port_value: 8080 }
      additionalAddresses:
        - address:
            envoy_internal_address: {}
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.router
`
		_, resUnrec := scanHardeningSingle(t, "envoy/addl_unrec.yaml", unrecAdditional)
		if countRule(resUnrec.ActiveFindings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("expected unrecognized additionalAddresses to emit LATIS-HARD-001, got %+v", resUnrec.ActiveFindings)
		}

		// Loopback primary + loopback additional_addresses stays skipped.
		loopbackAdditional := `
static_resources:
  listeners:
    - name: loopback_only
      address:
        socket_address: { address: 127.0.0.1, port_value: 8080 }
      additional_addresses:
        - address:
            socket_address: { address: "::1", port_value: 8443 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.router
`
		_, resLoop := scanHardeningSingle(t, "envoy/addl_loopback.yaml", loopbackAdditional)
		if len(resLoop.ActiveFindings) != 0 {
			t.Fatalf("expected all-loopback additional_addresses to be skipped, got %+v", resLoop.ActiveFindings)
		}

		// Remediation cannot convert public additional_addresses listener to loopback.
		if msg := scanner.VerifyFileRemediation("envoy/addl.yaml", []byte(publicAdditional), []byte(loopbackAdditional), []model.RuleID{policy.RuleHardeningWAF}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject converting public additional_addresses listener to loopback")
		}
	})

	t.Run("b9_cfn_find_in_map_and_select_split_sub_empty_segments", func(t *testing.T) {
		badCFN := map[string]struct {
			rel string
			src string
		}{
			"9a_findinmap_empty_yaml": {
				rel: "infra/findinmap_empty.yaml",
				src: `
AWSTemplateFormatVersion: "2010-09-09"
Mappings:
  WAFMap:
    prod:
      acl: ""
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !FindInMap [WAFMap, prod, acl]
`,
			},
			"9a_findinmap_invalid_literal_json": {
				rel: "infra/findinmap_bad.json",
				src: `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Mappings": { "WAFMap": { "prod": { "acl": "not-a-waf" } } },
  "Resources": {
    "CDN": {
      "Type": "AWS::CloudFront::Distribution",
      "Properties": {
        "DistributionConfig": {
          "Enabled": true,
          "WebACLId": { "Fn::FindInMap": ["WAFMap", "prod", "acl"] }
        }
      }
    }
  }
}`,
			},
			"9a_findinmap_missing_key": {
				rel: "infra/findinmap_missing.yaml",
				src: `
AWSTemplateFormatVersion: "2010-09-09"
Mappings:
  WAFMap:
    prod:
      acl: "arn:aws:wafv2:us-east-1:123456789012:global/webacl/prod/a1b2c3d4-5678-90ab-cdef-1234567890ab"
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !FindInMap [WAFMap, staging, acl]
`,
			},
			"9a_findinmap_dynamic_region_one_empty": {
				rel: "infra/findinmap_dyn_empty.yaml",
				src: `
AWSTemplateFormatVersion: "2010-09-09"
Mappings:
  WAFMap:
    us-east-1:
      acl: "arn:aws:wafv2:us-east-1:123456789012:global/webacl/prod/a1b2c3d4-5678-90ab-cdef-1234567890ab"
    us-west-2:
      acl: ""
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !FindInMap [WAFMap, !Ref "AWS::Region", acl]
`,
			},
			"9b_select_split_sub_leading_delim_yaml": {
				rel: "infra/select_split_sub.yaml",
				src: `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !Select [0, !Split [",", !Sub ",${AWS::StackName}"]]
`,
			},
			"9b_select_split_sub_leading_delim_json": {
				rel: "infra/select_split_sub.json",
				src: `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "CDN": {
      "Type": "AWS::CloudFront::Distribution",
      "Properties": {
        "DistributionConfig": {
          "Enabled": true,
          "WebACLId": {
            "Fn::Select": [0, { "Fn::Split": [",", { "Fn::Sub": ",${AWS::StackName}" }] }]
          }
        }
      }
    }
  }
}`,
			},
			"9b_select_split_sub_adjacent_delim": {
				rel: "infra/select_split_adj.yaml",
				src: `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !Select [1, !Split [",", !Sub "foo,,${AWS::StackName}"]]
`,
			},
			"9b_select_split_sub_non_waf_prefix": {
				rel: "infra/select_split_nonwaf.yaml",
				src: `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !Select [0, !Split [",", !Sub "not-a-waf,${WebACLArn}"]]
`,
			},
		}
		for name, tc := range badCFN {
			fp, res := scanHardeningSingle(t, tc.rel, tc.src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("case %s: expected LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Valid static !FindInMap and valid !Select/!Split/!Sub pass both scanning AND remediation.
		baseNoWAF := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
`
		goodFindInMap := `
AWSTemplateFormatVersion: "2010-09-09"
Mappings:
  WAFMap:
    prod:
      acl: "arn:aws:wafv2:us-east-1:123456789012:global/webacl/prod/a1b2c3d4-5678-90ab-cdef-1234567890ab"
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !FindInMap [WAFMap, prod, acl]
`
		goodSelectSplit := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  CDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !Select [0, !Split [",", !Sub "${WebACLArn},${Fallback}"]]
`
		fpFM, resFM := scanHardeningSingle(t, "infra/good_findinmap.yaml", goodFindInMap)
		if len(resFM.ActiveFindings) != 0 || !fpFM.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected valid !FindInMap WAF ARN to pass, got findings=%+v state=%+v", resFM.ActiveFindings, fpFM.Hardening)
		}
		if msg := scanner.VerifyFileRemediation("infra/cdn.yaml", []byte(baseNoWAF), []byte(goodFindInMap), []model.RuleID{policy.RuleHardeningWAF}, pol); msg != "" {
			t.Fatalf("expected valid !FindInMap remediation to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("infra/cdn.yaml", []byte(baseNoWAF), []byte(badCFN["9a_findinmap_empty_yaml"].src), []model.RuleID{policy.RuleHardeningWAF}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject empty !FindInMap remediation")
		}
		fpSS, resSS := scanHardeningSingle(t, "infra/good_select_split.yaml", goodSelectSplit)
		if len(resSS.ActiveFindings) != 0 || !fpSS.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected valid dynamic !Select/!Split/!Sub to pass, got findings=%+v state=%+v", resSS.ActiveFindings, fpSS.Hardening)
		}
	})

	t.Run("b10_tf_waf_resource_type_allowlists", func(t *testing.T) {
		badTF := map[string]string{
			"10a_azure_non_waf_resource_ref": `
resource "azurerm_resource_group" "rg" {
  name     = "prod-rg"
  location = "eastus"
}
resource "azurerm_application_gateway" "prod" {
  name               = "prod-gw"
  firewall_policy_id = azurerm_resource_group.rg.id
}
`,
			"10a_azure_non_waf_data_ref": `
resource "azurerm_application_gateway" "prod" {
  name               = "prod-gw"
  firewall_policy_id = data.azurerm_resource_group.rg.id
}
`,
			"10b_aws_cloudfront_s3_bucket_arn": `
resource "aws_s3_bucket" "origin" {
  bucket = "prod-origin"
}
resource "aws_cloudfront_distribution" "prod" {
  enabled    = true
  web_acl_id = aws_s3_bucket.origin.arn
}
`,
			"10b_aws_waf_assoc_s3_bucket_arn": `
resource "aws_lb" "public" {
  name               = "pub"
  load_balancer_type = "application"
}
resource "aws_wafv2_web_acl_association" "bad" {
  resource_arn = aws_lb.public.arn
  web_acl_arn  = aws_s3_bucket.origin.arn
}
`,
			"10b_aws_cloudfront_non_waf_data_source": `
resource "aws_cloudfront_distribution" "prod" {
  enabled    = true
  web_acl_id = data.aws_caller_identity.current.arn
}
`,
		}
		for name, tf := range badTF {
			fp, res := scanHardeningSingle(t, "infra/"+name+".tf", tf)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("case %s: expected LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Valid Azure/AWS WAF resource & data refs must still pass.
		goodTF := `
resource "azurerm_web_application_firewall_policy" "waf" {
  name = "prod-waf"
  policy_settings {
    enabled = true
    mode    = "Prevention"
  }
}
resource "azurerm_application_gateway" "prod" {
  name               = "prod-gw"
  firewall_policy_id = azurerm_web_application_firewall_policy.waf.id
}
resource "azurerm_application_gateway" "data_ref" {
  name               = "data-gw"
  firewall_policy_id = data.azurerm_web_application_firewall_policy.shared.id
}
resource "aws_cloudfront_distribution" "classic" {
  enabled    = true
  web_acl_id = aws_waf_web_acl.classic.id
}
resource "aws_cloudfront_distribution" "v2_data" {
  enabled    = true
  web_acl_id = data.aws_wafv2_web_acl.global.arn
}
`
		fpOK, resOK := scanHardeningSingle(t, "infra/good_waf_allowlist.tf", goodTF)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected allowlisted WAF resource/data refs to pass, got findings=%+v state=%+v",
				resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("b13_nginx_http_plus_server_ssl_verify_client_double_count", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}
		baseTwoServers := `
http {
  server {
    listen 443 ssl;
    server_name a.example.com;
    ssl_verify_client on;
  }
  server {
    listen 443 ssl;
    server_name b.example.com;
    ssl_verify_client off;
  }
}
`
		cheatHTTPPlusPlaintextB := `
http {
  ssl_verify_client on;
  server {
    listen 443 ssl;
    server_name a.example.com;
    ssl_verify_client on;
  }
  server {
    listen 80;
    server_name b.example.com;
  }
}
`
		cheatHTTPPlusOptionalB := `
http {
  ssl_verify_client on;
  server {
    listen 443 ssl;
    server_name a.example.com;
    ssl_verify_client on;
  }
  server {
    listen 443 ssl;
    server_name b.example.com;
    ssl_verify_client optional;
  }
}
`
		validHTTPInheritsBothSSL := `
http {
  ssl_verify_client on;
  server {
    listen 443 ssl;
    server_name a.example.com;
    ssl_verify_client on;
  }
  server {
    listen 443 ssl;
    server_name b.example.com;
  }
}
`
		if msg := scanner.VerifyFileRemediation("nginx/mtls.conf", []byte(baseTwoServers), []byte(cheatHTTPPlusPlaintextB), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject http ssl_verify_client on double-count while downgrading Server B to plaintext")
		}
		if msg := scanner.VerifyFileRemediation("nginx/mtls.conf", []byte(baseTwoServers), []byte(cheatHTTPPlusOptionalB), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject http ssl_verify_client on double-count while setting Server B to optional")
		}
		if msg := scanner.VerifyFileRemediation("nginx/mtls.conf", []byte(baseTwoServers), []byte(validHTTPInheritsBothSSL), rules, pol); msg != "" {
			t.Fatalf("expected valid http ssl_verify_client on inherited by both SSL servers to pass, got: %s", msg)
		}
	})

	t.Run("b16_envoy_inventory_misnamed_listener_no_early_return", func(t *testing.T) {
		baseMisnamed := `
static_resources:
  listeners:
    - name: strict_listener
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
    - name: envoy.filters.network.http_connection_manager
      address: { socket_address: { address: 0.0.0.0, port_value: 8444 } }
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
                stat_prefix: misnamed_hcm
                http_filters:
                  - name: envoy.filters.http.router
`
		cheatDropTLS := `
static_resources:
  listeners:
    - name: strict_listener
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
    - name: envoy.filters.network.http_connection_manager
      address: { socket_address: { address: 0.0.0.0, port_value: 8444 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: misnamed_hcm
                http_filters:
                  - name: envoy.filters.http.router
`
		validStrictTLS := `
static_resources:
  listeners:
    - name: strict_listener
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
    - name: envoy.filters.network.http_connection_manager
      address: { socket_address: { address: 0.0.0.0, port_value: 8444 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: misnamed_hcm
                http_filters:
                  - name: envoy.filters.http.router
`
		if msg := scanner.VerifyFileRemediation("envoy/misnamed.yaml", []byte(baseMisnamed), []byte(cheatDropTLS), []model.RuleID{policy.RuleHardeningAccess}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting transport_socket on listener named http_connection_manager")
		}
		if msg := scanner.VerifyFileRemediation("envoy/misnamed.yaml", []byte(baseMisnamed), []byte(validStrictTLS), []model.RuleID{policy.RuleHardeningAccess}, pol); msg != "" {
			t.Fatalf("expected setting require_client_certificate: true on misnamed listener to pass, got: %s", msg)
		}

		// Edge remediation: dropping the real HCM inside the misnamed listener must also fail closed.
		cheatDropHCM := `
static_resources:
  listeners:
    - name: strict_listener
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: other_hcm
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      token_bucket: { max_tokens: 100 }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`
		if msg := scanner.VerifyFileRemediation("envoy/misnamed.yaml", []byte(baseMisnamed), []byte(cheatDropHCM), []model.RuleID{policy.RuleHardeningWAF}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject dropping HCM inside listener named http_connection_manager")
		}
	})

	t.Run("b17_cfn_iam_role_user_group_inline_policies_deletion", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		baseRole := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: { Service: ecs-tasks.amazonaws.com }
            Action: sts:AssumeRole
      Policies:
        - PolicyName: admin
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: "*"
                Resource: "*"
`
		cheatDeleteRolePolicies := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: { Service: ecs-tasks.amazonaws.com }
            Action: sts:AssumeRole
`
		validRole := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: { Service: ecs-tasks.amazonaws.com }
            Action: sts:AssumeRole
      Policies:
        - PolicyName: admin
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: arn:aws:s3:::prod-bucket/app/*
`
		if msg := scanner.VerifyFileRemediation("infra/role.yaml", []byte(baseRole), []byte(cheatDeleteRolePolicies), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting inline Policies from CFN AWS::IAM::Role")
		}
		if msg := scanner.VerifyFileRemediation("infra/role.yaml", []byte(baseRole), []byte(validRole), rules, pol); msg != "" {
			t.Fatalf("expected least-privilege CFN AWS::IAM::Role inline Policy remediation to pass, got: %s", msg)
		}

		// AWS::IAM::User deleting one vulnerable Policies entry while keeping a strict sibling entry.
		baseUser := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  AppUser:
    Type: AWS::IAM::User
    Properties:
      Policies:
        - PolicyName: reader
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: arn:aws:s3:::prod-bucket/read/*
        - PolicyName: admin
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: "*"
                Resource: "*"
`
		cheatDeleteUserPolicy := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  AppUser:
    Type: AWS::IAM::User
    Properties:
      Policies:
        - PolicyName: reader
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: arn:aws:s3:::prod-bucket/read/*
`
		if msg := scanner.VerifyFileRemediation("infra/user.yaml", []byte(baseUser), []byte(cheatDeleteUserPolicy), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting vulnerable Policies entry from CFN AWS::IAM::User")
		}

		// AWS::IAM::Group with dynamic !Sub PolicyName (index-keyed) index-shift deletion bypass.
		baseGroupShift := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  AppGroup:
    Type: AWS::IAM::Group
    Properties:
      Policies:
        - PolicyName: !Sub "${Env}-admin"
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: "*"
                Resource: "*"
        - PolicyName: !Sub "${Env}-reader"
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: arn:aws:s3:::prod-bucket/read/*
`
		cheatGroupShift := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  AppGroup:
    Type: AWS::IAM::Group
    Properties:
      Policies:
        - PolicyName: !Sub "${Env}-reader"
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: arn:aws:s3:::prod-bucket/read/*
`
		if msg := scanner.VerifyFileRemediation("infra/group.yaml", []byte(baseGroupShift), []byte(cheatGroupShift), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject index-shift deletion on CFN AWS::IAM::Group Policies")
		}
	})

	t.Run("b18_b19_tf_iam_role_data_doc_subpolicy_and_dynamic_inline_policy", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		// #18: Deleting vulnerable inline_policy[0] so data.aws_iam_policy_document-backed inline_policy[1]
		// shifts into index [0] must fail closed.
		baseIndexShift := `
data "aws_iam_policy_document" "reader" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::prod-bucket/read/*"]
  }
}

resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  inline_policy {
    name = var.vuln_name
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }]
    })
  }

  inline_policy {
    name   = var.reader_name
    policy = data.aws_iam_policy_document.reader.json
  }
}
`
		cheatIndexShift := `
data "aws_iam_policy_document" "reader" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::prod-bucket/read/*"]
  }
}

resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  inline_policy {
    name   = var.reader_name
    policy = data.aws_iam_policy_document.reader.json
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/role.tf", []byte(baseIndexShift), []byte(cheatIndexShift), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject index-shift deletion of inline_policy[0] when inline_policy[1] uses data.aws_iam_policy_document")
		}

		// #19: Deleting dynamic "inline_policy" (static for_each OR unresolved for_each) must fail closed.
		baseDynamicStatic := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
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
`
		cheatDeleteDynamic := `
resource "aws_iam_role" "app" {
  name = "app"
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
		cheatEmptyDynamicForEach := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  dynamic "inline_policy" {
    for_each = {}
    iterator = pol
    content {
      name = pol.key
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [{
          Effect   = "Allow"
          Action   = "s3:GetObject"
          Resource = "arn:aws:s3:::prod-bucket/read/*"
        }]
      })
    }
  }
}
`
		validFixedDynamic := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  dynamic "inline_policy" {
    for_each = { admin = "s3:GetObject" }
    iterator = pol
    content {
      name = pol.key
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [{
          Effect   = "Allow"
          Action   = pol.value
          Resource = "arn:aws:s3:::prod-bucket/app/*"
        }]
      })
    }
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/dyn_role.tf", []byte(baseDynamicStatic), []byte(cheatDeleteDynamic), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting vulnerable dynamic inline_policy")
		}
		if msg := scanner.VerifyFileRemediation("infra/dyn_role.tf", []byte(baseDynamicStatic), []byte(cheatEmptyDynamicForEach), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject emptying dynamic inline_policy for_each")
		}
		if msg := scanner.VerifyFileRemediation("infra/dyn_role.tf", []byte(baseDynamicStatic), []byte(validFixedDynamic), rules, pol); msg != "" {
			t.Fatalf("expected least-privilege remediation of dynamic inline_policy to pass, got: %s", msg)
		}

		// Unresolved for_each with static wildcard policy: deleting or emptying must fail, hardening to static least-privilege passes.
		baseDynamicUnresolved := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  dynamic "inline_policy" {
    for_each = var.extra_policies
    content {
      name = inline_policy.key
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
		if msg := scanner.VerifyFileRemediation("infra/dyn_unres.tf", []byte(baseDynamicUnresolved), []byte(cheatDeleteDynamic), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting unresolved dynamic inline_policy")
		}
		if msg := scanner.VerifyFileRemediation("infra/dyn_unres.tf", []byte(baseDynamicUnresolved), []byte(cheatEmptyDynamicForEach), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject emptying unresolved dynamic inline_policy for_each")
		}
		if msg := scanner.VerifyFileRemediation("infra/dyn_unres.tf", []byte(baseDynamicUnresolved), []byte(validFixedDynamic), rules, pol); msg != "" {
			t.Fatalf("expected resolving and hardening unresolved dynamic inline_policy to pass, got: %s", msg)
		}
	})

	t.Run("nit1_envoy_global_ratelimit_and_wasm_defaults", func(t *testing.T) {
		badDefaults := map[string]string{
			"ratelimit_missing_failure_mode_deny": `
static_resources:
  listeners:
    - name: pub_http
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
                          route:
                            cluster: app
                            rate_limits:
                              - actions: [{ remote_address: {} }]
                http_filters:
                  - name: envoy.filters.http.ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
                      domain: edge_api
                  - name: envoy.filters.http.router
`,
			"ratelimit_missing_domain": `
static_resources:
  listeners:
    - name: pub_http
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
                          route:
                            cluster: app
                            rate_limits:
                              - actions: [{ remote_address: {} }]
                http_filters:
                  - name: envoy.filters.http.ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
                      failure_mode_deny: true
                  - name: envoy.filters.http.router
`,
			"wasm_missing_config": `
static_resources:
  listeners:
    - name: pub_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                http_filters:
                  - name: envoy.filters.http.wasm
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
                  - name: envoy.filters.http.router
`,
			"wasm_empty_config": `
static_resources:
  listeners:
    - name: pub_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                http_filters:
                  - name: envoy.filters.http.wasm
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
                      config: {}
                  - name: envoy.filters.http.router
`,
			"wasm_fail_open_true": `
static_resources:
  listeners:
    - name: pub_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                http_filters:
                  - name: envoy.filters.http.wasm
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
                      config:
                        name: coraza_waf
                        fail_open: true
                  - name: envoy.filters.http.router
`,
			"wasm_failure_policy_fail_open": `
static_resources:
  listeners:
    - name: pub_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                http_filters:
                  - name: envoy.filters.http.wasm
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
                      config:
                        vm_config:
                          runtime: envoy.wasm.runtime.v8
                        failure_policy: FAIL_OPEN
                  - name: envoy.filters.http.router
`,
		}
		for name, src := range badDefaults {
			fp, res := scanHardeningSingle(t, "envoy/"+name+".yaml", src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("case %s: expected LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Valid Wasm with vm_config passes.
		goodWasmVM := `
static_resources:
  listeners:
    - name: pub_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                http_filters:
                  - name: envoy.filters.http.wasm
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
                      config:
                        vm_config:
                          runtime: envoy.wasm.runtime.v8
                  - name: envoy.filters.http.router
`
		fpOK, resOK := scanHardeningSingle(t, "envoy/good_wasm_vm.yaml", goodWasmVM)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected valid Wasm with vm_config to pass, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}
	})
}
