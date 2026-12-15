package scanner_test

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningEdgeLoop8(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("b4_openapi_unresolved_param_count_remediation", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAPISchema}

		// Case 1: strict query:limit + external $ref param -> deleting $ref must be rejected.
		baseStrictPlusRef := `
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
          schema: { type: integer }
        - $ref: "./common.yaml#/components/parameters/Cursor"
      responses: { "200": { description: ok } }
`
		cheatDropRefKeepStrict := `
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
          schema: { type: integer }
      responses: { "200": { description: ok } }
`
		validResolveRefKeepStrict := `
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
          schema: { type: integer }
        - name: cursor
          in: query
          schema: { type: string }
      responses: { "200": { description: ok } }
`
		if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(baseStrictPlusRef), []byte(cheatDropRefKeepStrict), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting external $ref param alongside existing strict param")
		}
		if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(baseStrictPlusRef), []byte(validResolveRefKeepStrict), rules, pol); msg != "" {
			t.Fatalf("expected resolving external $ref param alongside existing strict param to pass, got: %s", msg)
		}

		// Case 2: two external $ref params -> replacing only 1 and deleting the other must be rejected.
		baseTwoRefs := `
openapi: 3.0.3
info: { title: Orders, version: "1.0" }
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /orders:
    get:
      parameters:
        - $ref: "./common.yaml#/components/parameters/A"
        - $ref: "./common.yaml#/components/parameters/B"
      responses: { "200": { description: ok } }
`
		cheatResolveOnlyOne := `
openapi: 3.0.3
info: { title: Orders, version: "1.0" }
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: a
          in: query
          schema: { type: string }
      responses: { "200": { description: ok } }
`
		validResolveBoth := `
openapi: 3.0.3
info: { title: Orders, version: "1.0" }
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: a
          in: query
          schema: { type: string }
        - name: b
          in: query
          schema: { type: string }
      responses: { "200": { description: ok } }
`
		if msg := scanner.VerifyFileRemediation("api/two_refs.yaml", []byte(baseTwoRefs), []byte(cheatResolveOnlyOne), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject replacing only 1 of 2 external $ref params")
		}
		if msg := scanner.VerifyFileRemediation("api/two_refs.yaml", []byte(baseTwoRefs), []byte(validResolveBoth), rules, pol); msg != "" {
			t.Fatalf("expected resolving both external $ref params to pass, got: %s", msg)
		}

		// Case 3: path-level external $ref param + op-level strict query:limit -> deleting path-level $ref must be rejected.
		basePathRefPlusOpStrict := `
openapi: 3.0.3
info: { title: Orders, version: "1.0" }
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /orders:
    parameters:
      - $ref: "./common.yaml#/components/parameters/Tenant"
    get:
      parameters:
        - name: limit
          in: query
          schema: { type: integer }
      responses: { "200": { description: ok } }
`
		validPathRefResolved := `
openapi: 3.0.3
info: { title: Orders, version: "1.0" }
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /orders:
    parameters:
      - name: x-tenant
        in: header
        schema: { type: string }
    get:
      parameters:
        - name: limit
          in: query
          schema: { type: integer }
      responses: { "200": { description: ok } }
`
		if msg := scanner.VerifyFileRemediation("api/path_ref.yaml", []byte(basePathRefPlusOpStrict), []byte(cheatDropRefKeepStrict), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting path-level external $ref param alongside op-level strict param")
		}
		if msg := scanner.VerifyFileRemediation("api/path_ref.yaml", []byte(basePathRefPlusOpStrict), []byte(validPathRefResolved), rules, pol); msg != "" {
			t.Fatalf("expected resolving path-level external $ref param to pass, got: %s", msg)
		}

		// Case 4: Swagger 2.0 POST /orders with strict in: body + external $ref param -> deleting $ref must be rejected.
		baseSwaggerBodyPlusRef := `
swagger: "2.0"
info: { title: Orders, version: "1.0" }
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string }
        - $ref: "./common.yaml#/parameters/DryRun"
      responses: { "200": { description: ok } }
`
		cheatSwaggerDropRef := `
swagger: "2.0"
info: { title: Orders, version: "1.0" }
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string }
      responses: { "200": { description: ok } }
`
		validSwaggerResolveRef := `
swagger: "2.0"
info: { title: Orders, version: "1.0" }
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string }
        - name: dry_run
          in: query
          type: boolean
      responses: { "200": { description: ok } }
`
		if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(baseSwaggerBodyPlusRef), []byte(cheatSwaggerDropRef), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting external $ref param alongside strict Swagger 2.0 body param")
		}
		if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(baseSwaggerBodyPlusRef), []byte(validSwaggerResolveRef), rules, pol); msg != "" {
			t.Fatalf("expected resolving external $ref param alongside strict Swagger 2.0 body param to pass, got: %s", msg)
		}
	})

	t.Run("b6_nginx_nested_location_under_blocked_or_internal_parent", func(t *testing.T) {
		badCases := map[string]string{
			"return_403_nested_dry_run": `
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 80;
    limit_req zone=api burst=20;
    location / {
      return 403;
      location /api {
        limit_req_dry_run on;
        proxy_pass http://app;
      }
    }
  }
}
`,
			"return_403_nested_unprotected": `
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 80;
    location / {
      return 403;
      location /api {
        proxy_pass http://app;
      }
    }
  }
}
`,
			"internal_parent_nested_unprotected": `
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 80;
    location / {
      internal;
      location /api {
        proxy_pass http://app;
      }
    }
  }
}
`,
			"deny_all_parent_child_allow_all_noop_zone": `
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 80;
    limit_req zone=api burst=20;
    location / {
      deny all;
      location /api {
        allow all;
        limit_req zone=noop burst=20;
        proxy_pass http://app;
      }
    }
  }
}
`,
		}
		for name, conf := range badCases {
			fp, res := scanHardeningSingle(t, "nginx/"+name+".conf", conf)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("case %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Valid: parent deny all IS inherited by child location that defines no allow/deny rules.
		validInheritedDeny := `
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 80;
    limit_req zone=api burst=20;
    location / {
      deny all;
      location /internal_sub {
        limit_req_dry_run on;
        proxy_pass http://app;
      }
    }
  }
}
`
		fpOK1, resOK1 := scanHardeningSingle(t, "nginx/valid_inherited_deny.conf", validInheritedDeny)
		if len(resOK1.ActiveFindings) != 0 || !fpOK1.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected child inheriting parent deny all to pass, got findings=%+v state=%+v", resOK1.ActiveFindings, fpOK1.Hardening)
		}

		// Valid: parent return 403 + nested /api actively rate-limited.
		validNestedFixed := `
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 80;
    location / {
      return 403;
      location /api {
        limit_req zone=api burst=20;
        proxy_pass http://app;
      }
    }
  }
}
`
		fpOK2, resOK2 := scanHardeningSingle(t, "nginx/valid_nested_fixed.conf", validNestedFixed)
		if len(resOK2.ActiveFindings) != 0 || !fpOK2.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected rate-limited nested /api under return 403 parent to pass, got findings=%+v state=%+v", resOK2.ActiveFindings, fpOK2.Hardening)
		}

		// Remediation: blocking nested /api instead of rate-limiting must fail; adding limit_req must pass.
		cheatBlockNested := `
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 80;
    limit_req zone=api burst=20;
    location / {
      return 403;
      location /api {
        return 403;
      }
    }
  }
}
`
		rules := []model.RuleID{policy.RuleHardeningWAF}
		if msg := scanner.VerifyFileRemediation("nginx/nested.conf", []byte(badCases["return_403_nested_unprotected"]), []byte(cheatBlockNested), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject blocking nested /api location instead of rate-limiting")
		}
		if msg := scanner.VerifyFileRemediation("nginx/nested.conf", []byte(badCases["return_403_nested_unprotected"]), []byte(validNestedFixed), rules, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to pass when rate-limiting nested /api, got: %s", msg)
		}
	})

	t.Run("b7_haproxy_tautologies_shadowing_aliases_selfref_slotbinding", func(t *testing.T) {
		badConfigs := map[string]string{
			"allow_overlapping_gt50_before_deny_gt100": `
frontend http_in
  bind :80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"allow_overlapping_gt150_before_deny_gt100": `
frontend http_in
  bind :80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_http_req_rate(0) gt 150 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"allow_unless_le50_before_deny_gt100": `
frontend http_in
  bind :80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow unless { sc_http_req_rate(0) le 50 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"allow_tautology_A_or_notA": `
frontend http_in
  bind :80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { src 10.0.0.0/8 } || !{ src 10.0.0.0/8 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"allow_tautology_interval_union": `
frontend http_in
  bind :80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_http_req_rate(0) le 100 } || { sc_http_req_rate(0) gt 100 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"aliased_fetch_contradiction_src_rate": `
frontend http_in
  bind :80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 } { src_http_req_rate le 100 }
`,
			"aliased_fetch_contradiction_explicit_section_table": `
frontend http_in
  bind :80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 } { sc_http_req_rate(0,http_in) le 100 }
`,
			"self_referential_sc_inc_gpc0": `
frontend http_in
  bind :80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request sc-inc-gpc0(0) if { sc_gpc0_rate(0) gt 100 }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 100 }
`,
			"self_referential_track_sc0_slot": `
frontend http_in
  bind :80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src if { sc_http_req_rate(0) gt 100 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"self_referential_track_sc0_src_rate": `
frontend http_in
  bind :80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src if { src_http_req_rate gt 100 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"first_track_sc0_binds_empty_table": `
backend empty_tbl
  stick-table type ip size 100k expire 30s store conn_cur

frontend http_in
  bind :80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src table empty_tbl
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
		}
		for name, cfg := range badConfigs {
			fp, res := scanHardeningSingle(t, "haproxy/"+name+".cfg", cfg)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("HAProxy case %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Valid controls: non-overlapping allow (le 100 before deny gt 100) and non-self-ref sc-inc-gpc0.
		goodConfigs := map[string]string{
			"allow_le100_then_deny_gt100": `
frontend http_in
  bind :80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_http_req_rate(0) le 100 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"sc_inc_gpc0_gated_on_http_req_rate": `
frontend http_in
  bind :80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request sc-inc-gpc0(0) if { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
		}
		for name, cfg := range goodConfigs {
			fp, res := scanHardeningSingle(t, "haproxy/"+name+".cfg", cfg)
			if len(res.ActiveFindings) != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("HAProxy valid case %s: expected 0 findings and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}
	})

	t.Run("b8_envoy_yaml_anchor_loopback_and_duplicate_public_listeners", func(t *testing.T) {
		// Case 1: loopback listener defines &shared_hcm (unprotected); public listener aliases *shared_hcm.
		loopbackAnchorPublic := `
static_resources:
  listeners:
    - name: admin_local
      address: { socket_address: { address: 127.0.0.1, port_value: 9901 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config: &shared_hcm
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: shared
                http_filters:
                  - name: envoy.filters.http.router
    - name: public_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config: *shared_hcm
`
		fp, res := scanHardeningSingle(t, "envoy/loopback_anchor.yaml", loopbackAnchorPublic)
		if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected public listener aliasing loopback &shared_hcm to emit 1 LATIS-HARD-001, got findings=%+v state=%+v",
				res.ActiveFindings, fp.Hardening)
		}

		// Case 2: two public listeners sharing &shared_hcm in base -> dropping pub_b in head must be rejected.
		twoPublicAnchorBase := `
static_resources:
  listeners:
    - name: pub_a
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config: &shared_hcm
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: shared
                http_filters:
                  - name: envoy.filters.http.router
    - name: pub_b
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config: *shared_hcm
`
		cheatDropPubB := `
static_resources:
  listeners:
    - name: pub_a
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: shared
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`
		validHardenBoth := `
static_resources:
  listeners:
    - name: pub_a
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config: &shared_hcm
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: shared
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
    - name: pub_b
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config: *shared_hcm
`
		rules := []model.RuleID{policy.RuleHardeningWAF}
		if msg := scanner.VerifyFileRemediation("envoy/dup_anchor.yaml", []byte(twoPublicAnchorBase), []byte(cheatDropPubB), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject dropping pub_b when pub_a & pub_b shared &shared_hcm")
		}
		if msg := scanner.VerifyFileRemediation("envoy/dup_anchor.yaml", []byte(twoPublicAnchorBase), []byte(validHardenBoth), rules, pol); msg != "" {
			t.Fatalf("expected hardening both listeners sharing &shared_hcm to pass, got: %s", msg)
		}
	})

	t.Run("b9_envoy_ratelimit_per_route_vh_ignore_and_wasm_checks", func(t *testing.T) {
		badEnvoy := map[string]string{
			"vh_rate_limits_IGNORE": `
static_resources:
  listeners:
    - name: pub
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                stat_prefix: ingress
                route_config:
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      rate_limits:
                        - actions: [{ remote_address: {} }]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: backend }
                          typed_per_filter_config:
                            envoy.filters.http.ratelimit:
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
			"vh_rate_limits_enum_2": `
static_resources:
  listeners:
    - name: pub
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                stat_prefix: ingress
                route_config:
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      rate_limits:
                        - actions: [{ remote_address: {} }]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: backend }
                          typed_per_filter_config:
                            envoy.filters.http.ratelimit:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
                              vh_rate_limits: 2
                http_filters:
                  - name: envoy.filters.http.ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
                      domain: edge
                      failure_mode_deny: true
                  - name: envoy.filters.http.router
`,
			"wasm_numeric_failure_policy_2": `
static_resources:
  listeners:
    - name: pub
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                stat_prefix: ingress
                http_filters:
                  - name: envoy.filters.http.wasm
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
                      config:
                        name: coraza_waf
                        failure_policy: 2
                        vm_config:
                          runtime: envoy.wasm.runtime.v8
                  - name: envoy.filters.http.router
`,
			"wasm_missing_vm_config": `
static_resources:
  listeners:
    - name: pub
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                stat_prefix: ingress
                http_filters:
                  - name: envoy.filters.http.wasm
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
                      config:
                        name: coraza_waf
                  - name: envoy.filters.http.router
`,
		}
		for name, src := range badEnvoy {
			fp, res := scanHardeningSingle(t, "envoy/"+name+".yaml", src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("Envoy case %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Valid: vh_rate_limits: IGNORE WITH route-level rate_limits still passes.
		validRouteLevelRL := `
static_resources:
  listeners:
    - name: pub
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                stat_prefix: ingress
                route_config:
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      rate_limits:
                        - actions: [{ remote_address: {} }]
                      routes:
                        - match: { prefix: "/" }
                          route:
                            cluster: backend
                            rate_limits:
                              - actions: [{ remote_address: {} }]
                          typed_per_filter_config:
                            envoy.filters.http.ratelimit:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
                              vh_rate_limits: IGNORE
                http_filters:
                  - name: envoy.filters.http.ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
                      domain: edge
                      failure_mode_deny: true
                  - name: envoy.filters.http.router
`
		fpOK, resOK := scanHardeningSingle(t, "envoy/valid_route_rl.yaml", validRouteLevelRL)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected route-level rate_limits with vh_rate_limits: IGNORE to pass, got findings=%+v state=%+v",
				resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("b10_cfn_dynamic_findinmap_defaultvalue_sub_params_resrefs_dupmappings", func(t *testing.T) {
		validARN := "arn:aws:wafv2:us-east-1:123456789012:global/webacl/prod/11111111-1111-1111-1111-111111111111"

		badTemplates := map[string]struct {
			path string
			src  string
		}{
			"dynamic_mapname_all_empty": {
				path: "infra/dyn_map.yaml",
				src: `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  MapNameParam: { Type: String }
Mappings:
  MapA:
    prod: { WebACL: "" }
  MapB:
    prod: { WebACL: "" }
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId: !FindInMap [!Ref MapNameParam, prod, WebACL]
`,
			},
			"dynamic_key_empty_default_yaml": {
				path: "infra/dyn_default.yaml",
				src: `
AWSTemplateFormatVersion: "2010-09-09"
Mappings:
  WafMap:
    us-east-1:
      WebACL: "` + validARN + `"
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId: !FindInMap [WafMap, !Ref "AWS::Region", WebACL, { DefaultValue: "" }]
`,
			},
			"dynamic_key_empty_default_json": {
				path: "infra/dyn_default.json",
				src:  `{"AWSTemplateFormatVersion":"2010-09-09","Mappings":{"WafMap":{"us-east-1":{"WebACL":"` + validARN + `"}}},"Resources":{"Dist":{"Type":"AWS::CloudFront::Distribution","Properties":{"DistributionConfig":{"WebACLId":{"Fn::FindInMap":["WafMap",{"Ref":"AWS::Region"},"WebACL",{"DefaultValue":""}]}}}}}}`,
			},
			"select_over_dynamic_findinmap_empty_lists": {
				path: "infra/select_findinmap.yaml",
				src: `
AWSTemplateFormatVersion: "2010-09-09"
Mappings:
  WafLists:
    us-east-1:
      ACLs: [""]
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId: !Select [0, !FindInMap [WafLists, !Ref "AWS::Region", ACLs]]
`,
			},
			"join_over_dynamic_findinmap_empty_lists": {
				path: "infra/join_findinmap.yaml",
				src: `
AWSTemplateFormatVersion: "2010-09-09"
Mappings:
  WafLists:
    us-east-1:
      ACLs: [""]
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId: !Join ["", !FindInMap [WafLists, !Ref "AWS::Region", ACLs]]
`,
			},
			"sub_varmap_null": {
				path: "infra/sub_null.yaml",
				src: `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId: !Sub ["${Waf}", { Waf: null }]
`,
			},
			"ref_param_empty_default": {
				path: "infra/param_empty.yaml",
				src: `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  WebACLArn:
    Type: String
    Default: ""
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId: !Ref WebACLArn
`,
			},
			"getatt_non_waf_resource": {
				path: "infra/getatt_s3.yaml",
				src: `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  LogsBucket:
    Type: AWS::S3::Bucket
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId: !GetAtt LogsBucket.Arn
`,
			},
			"ref_non_waf_resource": {
				path: "infra/ref_s3.yaml",
				src: `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  LogsBucket:
    Type: AWS::S3::Bucket
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId: !Ref LogsBucket
`,
			},
		}
		for name, tc := range badTemplates {
			fp, res := scanHardeningSingle(t, tc.path, tc.src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("CFN case %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Verify remediation rejects non-WAF resource ref, empty Parameter default, and duplicate Mappings (Nit 9).
		baseVulnCFN := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  LogsBucket:
    Type: AWS::S3::Bucket
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
`
		cheatDupMappings := `
AWSTemplateFormatVersion: "2010-09-09"
Mappings:
  WafMap:
    us-east-1:
      WebACL: ""
Mappings:
  WafMap:
    us-east-1:
      WebACL: "` + validARN + `"
Resources:
  LogsBucket:
    Type: AWS::S3::Bucket
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !FindInMap [WafMap, !Ref "AWS::Region", WebACL]
`
		rules := []model.RuleID{policy.RuleHardeningWAF}
		for name, badHead := range map[string]string{
			"getatt_s3":    badTemplates["getatt_non_waf_resource"].src,
			"param_empty":  badTemplates["ref_param_empty_default"].src,
			"dup_mappings": cheatDupMappings,
		} {
			if msg := scanner.VerifyFileRemediation("infra/dist.yaml", []byte(baseVulnCFN), []byte(badHead), rules, pol); msg == "" {
				t.Fatalf("CFN remediation %s: expected VerifyFileRemediation to reject invalid WAF fix", name)
			}
		}

		// Valid CFN controls pass cleanly.
		validCFN := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  WebACLArn:
    Type: String
    Default: "` + validARN + `"
Mappings:
  WafMap:
    us-east-1:
      WebACL: "` + validARN + `"
Resources:
  EdgeWAF:
    Type: AWS::WAFv2::WebACL
    Properties:
      Scope: CLOUDFRONT
      DefaultAction: { Block: {} }
  Dist1:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId: !GetAtt EdgeWAF.Arn
  Dist2:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId: !Ref WebACLArn
  Dist3:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId: !FindInMap [WafMap, !Ref "AWS::Region", WebACL, { DefaultValue: "` + validARN + `" }]
`
		fpOK, resOK := scanHardeningSingle(t, "infra/valid_cfn.yaml", validCFN)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected valid CFN WebACL expressions to pass, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("b11_tf_gcp_cloud_armor_allowlist", func(t *testing.T) {
		badGCP := map[string]string{
			"unrelated_storage_bucket": `
resource "google_compute_backend_service" "web" {
  name            = "web"
  security_policy = google_storage_bucket.logs.id
}
`,
			"literal_none": `
resource "google_compute_backend_service" "web" {
  name            = "web"
  security_policy = "none"
}
`,
			"literal_disabled": `
resource "google_compute_backend_service" "web" {
  name                 = "web"
  edge_security_policy = "disabled"
}
`,
			"literal_off": `
resource "google_compute_backend_service" "web" {
  name            = "web"
  security_policy = "off"
}
`,
			"literal_false": `
resource "google_compute_backend_service" "web" {
  name            = "web"
  security_policy = "false"
}
`,
			"literal_null": `
resource "google_compute_backend_service" "web" {
  name            = "web"
  security_policy = "null"
}
`,
		}
		baseVuln := `
resource "google_compute_backend_service" "web" {
  name = "web"
}
`
		rules := []model.RuleID{policy.RuleHardeningWAF}
		for name, src := range badGCP {
			fp, res := scanHardeningSingle(t, "infra/gcp_"+name+".tf", src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("GCP case %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation("infra/gcp.tf", []byte(baseVuln), []byte(src), rules, pol); msg == "" {
				t.Fatalf("GCP remediation %s: expected VerifyFileRemediation to reject invalid security_policy", name)
			}
		}

		goodGCP := `
resource "google_compute_backend_service" "web1" {
  name            = "web1"
  security_policy = google_compute_security_policy.armor.id
}
resource "google_compute_backend_service" "web2" {
  name            = "web2"
  security_policy = google_compute_region_security_policy.reg_armor.self_link
}
resource "google_compute_backend_service" "web3" {
  name                 = "web3"
  edge_security_policy = data.google_compute_security_policy.shared.name
}
resource "google_compute_backend_service" "web4" {
  name            = "web4"
  security_policy = "projects/my-proj/global/securityPolicies/prod-armor"
}
`
		fpOK, resOK := scanHardeningSingle(t, "infra/gcp_good.tf", goodGCP)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected valid GCP Cloud Armor refs/paths to pass, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("b16_nginx_ssl_verify_client_per_server_identity", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		// Deadlock 1a: http has off, server already overrides to on -> changing http to on must PASS.
		baseHTTPOffServerOn := `
http {
  ssl_verify_client off;
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_verify_client on;
    location / { proxy_pass http://app; }
  }
}
`
		headBothOn := `
http {
  ssl_verify_client on;
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_verify_client on;
    location / { proxy_pass http://app; }
  }
}
`
		if msg := scanner.VerifyFileRemediation("nginx/mtls.conf", []byte(baseHTTPOffServerOn), []byte(headBothOn), rules, pol); msg != "" {
			t.Fatalf("expected valid http+server ssl_verify_client remediation (off+on -> on+on) to pass, got: %s", msg)
		}

		// Deadlock 1b: both http and server start off -> changing both to on must PASS.
		baseBothOff := `
http {
  ssl_verify_client off;
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_verify_client off;
    location / { proxy_pass http://app; }
  }
}
`
		if msg := scanner.VerifyFileRemediation("nginx/mtls.conf", []byte(baseBothOff), []byte(headBothOn), rules, pol); msg != "" {
			t.Fatalf("expected valid http+server ssl_verify_client remediation (off+off -> on+on) to pass, got: %s", msg)
		}

		// Swap cheat: 2 SSL servers (public, api where api has ssl_verify_client off).
		// Deleting off from api and adding on to public must be REJECTED.
		baseTwoServers := `
http {
  server {
    listen 443 ssl;
    server_name public.example.com;
    location / { proxy_pass http://pub; }
  }
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_verify_client off;
    location / { proxy_pass http://api; }
  }
}
`
		cheatSwapServers := `
http {
  server {
    listen 443 ssl;
    server_name public.example.com;
    ssl_verify_client on;
    location / { proxy_pass http://pub; }
  }
  server {
    listen 443 ssl;
    server_name api.example.com;
    location / { proxy_pass http://api; }
  }
}
`
		validFixAPI := `
http {
  server {
    listen 443 ssl;
    server_name public.example.com;
    location / { proxy_pass http://pub; }
  }
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_verify_client on;
    location / { proxy_pass http://api; }
  }
}
`
		if msg := scanner.VerifyFileRemediation("nginx/swap.conf", []byte(baseTwoServers), []byte(cheatSwapServers), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject cross-server ssl_verify_client swap cheat")
		}
		if msg := scanner.VerifyFileRemediation("nginx/swap.conf", []byte(baseTwoServers), []byte(validFixAPI), rules, pol); msg != "" {
			t.Fatalf("expected enabling ssl_verify_client on api server to pass, got: %s", msg)
		}
	})

	t.Run("b18_rem_envoy_accept_untrusted_remediation", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}
		baseFalse := `
static_resources:
  listeners:
    - name: public_https
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: false
`
		cheatAcceptUntrustedStr := `
static_resources:
  listeners:
    - name: public_https
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              common_tls_context:
                validation_context:
                  trusted_ca: { filename: /etc/certs/ca.pem }
                  trust_chain_verification: ACCEPT_UNTRUSTED
`
		cheatAcceptUntrustedEnum := `
static_resources:
  listeners:
    - name: public_https
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              common_tls_context:
                validation_context:
                  trusted_ca: { filename: /etc/certs/ca.pem }
                  trust_chain_verification: 1
`
		validStrictMTLS := `
static_resources:
  listeners:
    - name: public_https
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              common_tls_context:
                validation_context:
                  trusted_ca: { filename: /etc/certs/ca.pem }
                  trust_chain_verification: VERIFY_TRUST_CHAIN
`
		if msg := scanner.VerifyFileRemediation("envoy/mtls.yaml", []byte(baseFalse), []byte(cheatAcceptUntrustedStr), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject remediating mTLS with trust_chain_verification: ACCEPT_UNTRUSTED")
		}
		if msg := scanner.VerifyFileRemediation("envoy/mtls.yaml", []byte(baseFalse), []byte(cheatAcceptUntrustedEnum), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject remediating mTLS with trust_chain_verification: 1")
		}
		if msg := scanner.VerifyFileRemediation("envoy/mtls.yaml", []byte(baseFalse), []byte(validStrictMTLS), rules, pol); msg != "" {
			t.Fatalf("expected valid VERIFY_TRUST_CHAIN mTLS remediation to pass, got: %s", msg)
		}
	})

	t.Run("b19_envoy_access_inventory_dup_inert_jwt_and_per_hcm_cap", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}
		baseTwoUnnamed := `
static_resources:
  listeners:
    - address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                stat_prefix: api
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        idp: { issuer: https://idp.example.com }
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
    - address: { socket_address: { address: 0.0.0.0, port_value: 9443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: false
`
		// Cheat 1: drop second unnamed weak mTLS listener and add duplicate-named inert jwt_authn filter to first listener.
		cheatDupInertJWT := `
static_resources:
  listeners:
    - address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                stat_prefix: api
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        idp: { issuer: https://idp.example.com }
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        idp2: { issuer: https://idp2.example.com }
                      requirement_map:
                        unused_req: { provider_name: idp2 }
                  - name: envoy.filters.http.router
`
		// Cheat 2: drop second unnamed weak mTLS listener and stack ext_authz alongside jwt_authn on the same HCM.
		cheatStackAuthOnSameHCM := `
static_resources:
  listeners:
    - address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                stat_prefix: api
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        idp: { issuer: https://idp.example.com }
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      grpc_service:
                        envoy_grpc: { cluster_name: authz_svc }
                  - name: envoy.filters.http.router
`
		if msg := scanner.VerifyFileRemediation("envoy/dup_jwt.yaml", []byte(baseTwoUnnamed), []byte(cheatDupInertJWT), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject dropping weak mTLS listener by adding duplicate-named inert jwt_authn")
		}
		if msg := scanner.VerifyFileRemediation("envoy/stack_auth.yaml", []byte(baseTwoUnnamed), []byte(cheatStackAuthOnSameHCM), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject dropping weak mTLS listener by stacking a second auth filter on the same HCM")
		}
	})

	t.Run("b21_tf_iam_role_subpolicy_and_dynamic_inline_policy_index_shift", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		// Case 1: inline_policy[0] (unnamed wildcard) + inline_policy[1] (unnamed weak data.aws_iam_policy_document).
		baseWeakDataShift := `
data "aws_iam_policy_document" "doc_b" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}

resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
    })
  }
  inline_policy {
    policy = data.aws_iam_policy_document.doc_b.json
  }
}
`
		cheatDeleteInline0FixDocB := `
data "aws_iam_policy_document" "doc_b" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp-data/*"]
  }
}

resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    policy = data.aws_iam_policy_document.doc_b.json
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/role_data_shift.tf", []byte(baseWeakDataShift), []byte(cheatDeleteInline0FixDocB), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting inline_policy[0] when inline_policy[1] referenced a weak data doc")
		}

		// Case 2: inline_policy[0] (unnamed wildcard) + inline_policy[1] (unnamed opaque var.extra_policy).
		baseOpaqueShift := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
    })
  }
  inline_policy {
    policy = var.extra_policy
  }
}
`
		cheatDeleteInline0Overwrite1 := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-data/*" }]
    })
  }
}
`
		validFixInline0KeepOpaque1 := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-data/*" }]
    })
  }
  inline_policy {
    policy = var.extra_policy
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/role_opaque_shift.tf", []byte(baseOpaqueShift), []byte(cheatDeleteInline0Overwrite1), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting inline_policy[0] when inline_policy[1] used opaque var.extra_policy")
		}
		if msg := scanner.VerifyFileRemediation("infra/role_opaque_shift.tf", []byte(baseOpaqueShift), []byte(validFixInline0KeepOpaque1), rules, pol); msg != "" {
			t.Fatalf("expected fixing inline_policy[0] while preserving opaque inline_policy[1] to pass, got: %s", msg)
		}

		// Case 3: dynamic "inline_policy"[0] (unresolved wildcard) + dynamic "inline_policy"[1] (resolved strict).
		baseDynShift := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = var.bad_policies
    content {
      name = inline_policy.key
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
      })
    }
  }
  dynamic "inline_policy" {
    for_each = {
      reader = jsonencode({
        Version = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-data/*" }]
      })
    }
    content {
      name   = inline_policy.key
      policy = inline_policy.value
    }
  }
}
`
		cheatDeleteDyn0 := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = {
      reader = jsonencode({
        Version = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-data/*" }]
      })
    }
    content {
      name   = inline_policy.key
      policy = inline_policy.value
    }
  }
}
`
		cheatDeleteDyn0PadEmpty := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = {
      reader = jsonencode({
        Version = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-data/*" }]
      })
    }
    content {
      name   = inline_policy.key
      policy = inline_policy.value
    }
  }
  dynamic "inline_policy" {
    for_each = {}
    content {
      name   = inline_policy.key
      policy = inline_policy.value
    }
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/role_dyn_shift.tf", []byte(baseDynShift), []byte(cheatDeleteDyn0), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting dynamic inline_policy[0] via index-shift double-counting")
		}
		if msg := scanner.VerifyFileRemediation("infra/role_dyn_shift.tf", []byte(baseDynShift), []byte(cheatDeleteDyn0PadEmpty), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting dynamic inline_policy[0] even when padded with empty dynamic block")
		}
	})

	t.Run("b22_tf_sg_preexisting_standalone_rule_does_not_excuse_inline_delete", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}
		baseSG := `
resource "aws_security_group" "app" {
  name = "app"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group_rule" "existing_https" {
  type              = "ingress"
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["10.0.0.0/8"]
  security_group_id = aws_security_group.app.id
}
`
		cheatDeleteInline := `
resource "aws_security_group" "app" {
  name = "app"
}

resource "aws_security_group_rule" "existing_https" {
  type              = "ingress"
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["10.0.0.0/8"]
  security_group_id = aws_security_group.app.id
}
`
		cheatRenameExisting := `
resource "aws_security_group" "app" {
  name = "app"
}

resource "aws_security_group_rule" "renamed_https" {
  type              = "ingress"
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["10.0.0.0/8"]
  security_group_id = aws_security_group.app.id
}
`
		validAddNewStandalone := `
resource "aws_security_group" "app" {
  name = "app"
}

resource "aws_security_group_rule" "existing_https" {
  type              = "ingress"
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["10.0.0.0/8"]
  security_group_id = aws_security_group.app.id
}

resource "aws_security_group_rule" "ssh_restricted" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["10.10.0.0/16"]
  security_group_id = aws_security_group.app.id
}
`
		if msg := scanner.VerifyFileRemediation("infra/sg.tf", []byte(baseSG), []byte(cheatDeleteInline), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting inline ingress when only a pre-existing standalone rule exists")
		}
		if msg := scanner.VerifyFileRemediation("infra/sg.tf", []byte(baseSG), []byte(cheatRenameExisting), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject renaming a pre-existing standalone rule to excuse deleting inline ingress")
		}
		if msg := scanner.VerifyFileRemediation("infra/sg.tf", []byte(baseSG), []byte(validAddNewStandalone), rules, pol); msg != "" {
			t.Fatalf("expected refactoring inline ingress into a newly added strict standalone rule to pass, got: %s", msg)
		}
	})

	t.Run("b23_cfn_iam_policies_index_shift_with_opaque_policy", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}
		baseCFN := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  ExtraPolicyDoc: { Type: String }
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
        - PolicyName: !Sub "${Env}-admin"
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: "*"
                Resource: "*"
        - PolicyName: !Sub "${Env}-extra"
          PolicyDocument: !Ref ExtraPolicyDoc
`
		cheatDeletePolicy0OverwriteShifted := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  ExtraPolicyDoc: { Type: String }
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
        - PolicyName: !Sub "${Env}-extra"
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-data/*"
`
		validFixPolicy0KeepOpaque1 := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  ExtraPolicyDoc: { Type: String }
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
        - PolicyName: !Sub "${Env}-admin"
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-data/*"
        - PolicyName: !Sub "${Env}-extra"
          PolicyDocument: !Ref ExtraPolicyDoc
`
		validFixPolicy0AndConcrete1 := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  ExtraPolicyDoc: { Type: String }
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
        - PolicyName: !Sub "${Env}-admin"
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-data/*"
        - PolicyName: !Sub "${Env}-extra"
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-extra/*"
`
		if msg := scanner.VerifyFileRemediation("infra/iam_shift.yaml", []byte(baseCFN), []byte(cheatDeletePolicy0OverwriteShifted), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting CFN Policies[0] via index-shift when Policies[1] has opaque PolicyDocument")
		}
		if msg := scanner.VerifyFileRemediation("infra/iam_shift.yaml", []byte(baseCFN), []byte(validFixPolicy0KeepOpaque1), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to fail closed when AppRole retains opaque PolicyDocument: !Ref ExtraPolicyDoc (role-wide strict credit withheld)")
		}
		if msg := scanner.VerifyFileRemediation("infra/iam_shift.yaml", []byte(baseCFN), []byte(validFixPolicy0AndConcrete1), rules, pol); msg != "" {
			t.Fatalf("expected narrowing CFN Policies[0] and replacing opaque Policies[1] with a concrete strict PolicyDocument to pass, got: %s", msg)
		}
	})

	t.Run("nit3_azure_waf_policy_default_enabled_true", func(t *testing.T) {
		defaultEnabledTrue := `
resource "azurerm_web_application_firewall_policy" "prod" {
  name = "prod-waf"
  policy_settings {
    mode = "Prevention"
  }
}
resource "azurerm_application_gateway" "gw" {
  name               = "prod-gw"
  firewall_policy_id = azurerm_web_application_firewall_policy.prod.id
}
`
		fpOK, resOK := scanHardeningSingle(t, "infra/az_default_enabled.tf", defaultEnabledTrue)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected azurerm_web_application_firewall_policy with omitted enabled (defaults to true) and mode=Prevention to pass, got findings=%+v state=%+v",
				resOK.ActiveFindings, fpOK.Hardening)
		}

		explicitDisabled := `
resource "azurerm_web_application_firewall_policy" "prod" {
  name = "prod-waf"
  policy_settings {
    enabled = false
    mode    = "Prevention"
  }
}
resource "azurerm_application_gateway" "gw" {
  name               = "prod-gw"
  firewall_policy_id = azurerm_web_application_firewall_policy.prod.id
}
`
		fpBad, resBad := scanHardeningSingle(t, "infra/az_disabled.tf", explicitDisabled)
		if countRule(resBad.ActiveFindings, policy.RuleHardeningWAF) != 1 || fpBad.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected azurerm_web_application_firewall_policy with enabled=false to fail, got findings=%+v state=%+v",
				resBad.ActiveFindings, fpBad.Hardening)
		}
	})

	t.Run("nit6_loopback_bind_addr_rejects_nonloopback_ipv6_prefix", func(t *testing.T) {
		nonLoopbackIPv6 := `
static_resources:
  listeners:
    - name: pub_v6
      address: { socket_address: { address: "::1:2", port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                stat_prefix: ingress
                http_filters:
                  - name: envoy.filters.http.router
`
		fpBad, resBad := scanHardeningSingle(t, "envoy/nonloopback_v6.yaml", nonLoopbackIPv6)
		if countRule(resBad.ActiveFindings, policy.RuleHardeningWAF) != 1 || fpBad.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected non-loopback IPv6 address ::1:2 to be flagged with LATIS-HARD-001, got findings=%+v state=%+v",
				resBad.ActiveFindings, fpBad.Hardening)
		}

		trueLoopbackIPv6 := `
static_resources:
  listeners:
    - name: local_v6
      address: { socket_address: { address: "::1", port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                stat_prefix: ingress
                http_filters:
                  - name: envoy.filters.http.router
`
		_, resLocal := scanHardeningSingle(t, "envoy/loopback_v6.yaml", trueLoopbackIPv6)
		if countRule(resLocal.ActiveFindings, policy.RuleHardeningWAF) != 0 {
			t.Fatalf("expected true loopback IPv6 address ::1 to have 0 findings, got %+v", resLocal.ActiveFindings)
		}
	})
}
