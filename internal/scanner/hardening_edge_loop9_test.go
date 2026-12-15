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

func loop9HardeningPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = model.PackHardening
	return pol
}

func loop9CountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if !f.Exempted && f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func buildEnvoyAliasBombYAML(levels int, protected bool) string {
	var b strings.Builder
	b.WriteString("static_resources:\n")
	b.WriteString("  listeners:\n")
	b.WriteString("    - name: pub\n")
	b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }\n")
	b.WriteString("      filter_chains:\n")
	b.WriteString("        - filters:\n")
	b.WriteString("            - name: envoy.filters.network.http_connection_manager\n")
	b.WriteString("              typed_config: &n0\n")
	b.WriteString("                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n")
	b.WriteString("                stat_prefix: ingress_http\n")
	b.WriteString("                http_filters:\n")
	if protected {
		b.WriteString("                  - name: envoy.filters.http.local_ratelimit\n")
		b.WriteString("                    typed_config:\n")
		b.WriteString("                      \"@type\": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit\n")
		b.WriteString("                      stat_prefix: http_local_rate_limiter\n")
		b.WriteString("                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }\n")
		b.WriteString("                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }\n")
		b.WriteString("                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }\n")
	}
	b.WriteString("                  - name: envoy.filters.http.router\n")
	b.WriteString("extra:\n")
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "  l%d: &n%d [*n%d, *n%d]\n", i, i, i-1, i-1)
	}
	return b.String()
}

func buildCleanAliasDAGYAML(levels int) string {
	var b strings.Builder
	b.WriteString("l0: &n0 { a: 1, b: 2 }\n")
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "l%d: &n%d [*n%d, *n%d]\n", i, i, i-1, i-1)
	}
	return b.String()
}

func TestHardeningEdgeLoop9(t *testing.T) {
	t.Parallel()
	pol := loop9HardeningPolicy(t)

	t.Run("b2_envoy_yaml_alias_bomb_bounded_and_fail_closed", func(t *testing.T) {
		for _, levels := range []int{12, 14, 28} {
			for _, protected := range []bool{false, true} {
				name := fmt.Sprintf("levels_%d_protected_%t", levels, protected)
				t.Run(name, func(t *testing.T) {
					cfg := buildEnvoyAliasBombYAML(levels, protected)
					start := time.Now()
					fp, _ := ScanFileBytes("envoy/bomb.yaml", []byte(cfg), pol, nil)
					elapsed := time.Since(start)
					if elapsed >= 500*time.Millisecond {
						t.Fatalf("Envoy alias bomb (%s) took too long: %v (want <500ms)", name, elapsed)
					}
					wafFindings := loop9CountRule(fp.Findings, policy.RuleHardeningWAF)
					if wafFindings == 0 || wafFindings > 5 {
						t.Fatalf("Envoy alias bomb (%s): expected 1..5 LATIS-HARD-001 findings, got %d (total=%d): %+v",
							name, wafFindings, len(fp.Findings), fp.Findings)
					}
					if fp.Hardening.HasWAFOrRateLimit || len(fp.Hardening.WAFControls) != 0 {
						t.Fatalf("Envoy alias bomb (%s): must fail closed with HasWAFOrRateLimit=false and no WAFControls, got %+v",
							name, fp.Hardening)
					}
					if !fp.Hardening.HasMissingWAFOrRateLimit {
						t.Fatalf("Envoy alias bomb (%s): expected HasMissingWAFOrRateLimit=true", name)
					}
					for i, f := range fp.Findings {
						if err := f.ValidateInvariants(); err != nil {
							t.Fatalf("finding[%d] invariant failed: %v", i, err)
						}
					}
				})
			}
		}

		t.Run("bomb_before_static_resources_fails_closed", func(t *testing.T) {
			var b strings.Builder
			b.WriteString("bomb:\n")
			b.WriteString("  l0: &b0 { x: 1 }\n")
			for i := 1; i <= 20; i++ {
				fmt.Fprintf(&b, "  l%d: &b%d [*b%d, *b%d]\n", i, i, i-1, i-1)
			}
			b.WriteString(`static_resources:
  listeners:
    - name: pub
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                http_filters:
                  - name: envoy.filters.http.router
`)
			start := time.Now()
			fp, _ := ScanFileBytes("envoy/bomb_prefix.yaml", []byte(b.String()), pol, nil)
			if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
				t.Fatalf("bomb-before-static_resources took %v (want <500ms)", elapsed)
			}
			if wafFindings := loop9CountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 {
				t.Fatalf("expected 1 fail-closed LATIS-HARD-001 finding, got %d: %+v", wafFindings, fp.Findings)
			}
			if fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("expected HasWAFOrRateLimit=false, got %+v", fp.Hardening)
			}
		})

		t.Run("multidoc_protected_doc1_and_bomb_doc2_withholds_waf_posture", func(t *testing.T) {
			doc1 := `static_resources:
  listeners:
    - name: pub_ok
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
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
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`
			combined := doc1 + "---\n" + buildEnvoyAliasBombYAML(16, true)
			start := time.Now()
			fp, _ := ScanFileBytes("envoy/multidoc_bomb.yaml", []byte(combined), pol, nil)
			if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
				t.Fatalf("multidoc bomb took %v (want <500ms)", elapsed)
			}
			if wafFindings := loop9CountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 {
				t.Fatalf("expected 1 fail-closed LATIS-HARD-001 finding, got %d: %+v", wafFindings, fp.Findings)
			}
			if fp.Hardening.HasWAFOrRateLimit || len(fp.Hardening.WAFControls) != 0 {
				t.Fatalf("expected HasWAFOrRateLimit=false and empty WAFControls, got %+v", fp.Hardening)
			}
		})

		t.Run("nested_route_weighted_cluster_alias_explosion_bounded", func(t *testing.T) {
			var b strings.Builder
			b.WriteString(`static_resources:
  listeners:
    - name: pub
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  virtual_hosts:
                    - &vh0
                      name: app
                      domains: ["*"]
                      routes:
                        - &r0
                          match: { prefix: "/" }
                          route:
                            weighted_clusters:
                              clusters:
                                - &c0 { name: app_cluster, weight: 100 }
`)
			for i := 0; i < 60; i++ {
				b.WriteString("                                - *c0\n")
			}
			for i := 0; i < 60; i++ {
				b.WriteString("                        - *r0\n")
			}
			for i := 0; i < 60; i++ {
				b.WriteString("                    - *vh0\n")
			}
			b.WriteString(`                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: http_local_rate_limiter
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`)
			start := time.Now()
			fp, _ := ScanFileBytes("envoy/route_bomb.yaml", []byte(b.String()), pol, nil)
			if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
				t.Fatalf("nested route alias explosion took %v (want <500ms)", elapsed)
			}
			if wafFindings := loop9CountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 {
				t.Fatalf("expected 1 fail-closed LATIS-HARD-001 finding, got %d: %+v", wafFindings, fp.Findings)
			}
			if fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("expected HasWAFOrRateLimit=false, got %+v", fp.Hardening)
			}
		})

		t.Run("preserves_loop3_b8_shared_anchor_semantics", func(t *testing.T) {
			loopbackAndPublic := `static_resources:
  listeners:
    - name: admin_local
      address: { socket_address: { address: 127.0.0.1, port_value: 9901 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config: &shared_hcm
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                http_filters:
                  - name: envoy.filters.http.router
    - name: public_api
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config: *shared_hcm
`
			fp, _ := ScanFileBytes("envoy/loopback_shared.yaml", []byte(loopbackAndPublic), pol, nil)
			if wafFindings := loop9CountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false for loopback+public shared anchor, got findings=%+v state=%+v",
					fp.Findings, fp.Hardening)
			}

			twoPublicProtected := `static_resources:
  listeners:
    - name: pub_a
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config: &shared_rl
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: http_local_rate_limiter
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
    - name: pub_b
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config: *shared_rl
`
			fp2, _ := ScanFileBytes("envoy/two_public_shared.yaml", []byte(twoPublicProtected), pol, nil)
			if wafFindings := loop9CountRule(fp2.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fp2.Hardening.HasWAFOrRateLimit || len(fp2.Hardening.WAFControls) != 2 {
				t.Fatalf("expected 0 WAF findings and 2 WAFControls for two protected public listeners sharing anchor, got findings=%+v state=%+v",
					fp2.Findings, fp2.Hardening)
			}
		})
	})

	t.Run("b2_yamlNodeHasDuplicateKeys_memoized_and_visit_capped", func(t *testing.T) {
		t.Run("clean_levels_28_dag_fast_and_false", func(t *testing.T) {
			var doc yaml.Node
			if err := yaml.Unmarshal([]byte(buildCleanAliasDAGYAML(28)), &doc); err != nil {
				t.Fatalf("yaml.Unmarshal: %v", err)
			}
			start := time.Now()
			got := yamlNodeHasDuplicateKeys(&doc)
			if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
				t.Fatalf("yamlNodeHasDuplicateKeys on clean levels=28 DAG took %v (want <200ms)", elapsed)
			}
			if got {
				t.Fatal("expected clean levels=28 alias DAG to return false")
			}
		})

		t.Run("dup_key_in_base_of_levels_28_dag_returns_true", func(t *testing.T) {
			raw := strings.Replace(buildCleanAliasDAGYAML(28), "{ a: 1, b: 2 }", "{ a: 1, A: 2 }", 1)
			var doc yaml.Node
			if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
				t.Fatalf("yaml.Unmarshal: %v", err)
			}
			start := time.Now()
			got := yamlNodeHasDuplicateKeys(&doc)
			if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
				t.Fatalf("yamlNodeHasDuplicateKeys on dup base levels=28 DAG took %v (want <200ms)", elapsed)
			}
			if !got {
				t.Fatal("expected levels=28 alias DAG with duplicate key in base anchor to return true")
			}
		})

		t.Run("dup_key_at_tail_of_levels_28_dag_returns_true", func(t *testing.T) {
			raw := buildCleanAliasDAGYAML(28) + "tail: { x: 1, x: 2 }\n"
			var doc yaml.Node
			if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
				t.Fatalf("yaml.Unmarshal: %v", err)
			}
			start := time.Now()
			got := yamlNodeHasDuplicateKeys(&doc)
			if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
				t.Fatalf("yamlNodeHasDuplicateKeys on dup tail levels=28 DAG took %v (want <200ms)", elapsed)
			}
			if !got {
				t.Fatal("expected levels=28 alias DAG with trailing duplicate key to return true")
			}
		})

		t.Run("cyclic_alias_dag_hits_visit_cap_and_fails_closed", func(t *testing.T) {
			// Build a self-referential cycle node and replicate it in a 2^28 alias DAG.
			// Because cyclic subtrees cannot be cached as verified-clean, the visit cap must
			// terminate traversal quickly and fail closed (return true).
			cycleNode := &yaml.Node{Kind: yaml.MappingNode}
			cycleNode.Content = []*yaml.Node{
				{Kind: yaml.ScalarNode, Value: "self"},
				{Kind: yaml.AliasNode, Alias: cycleNode},
			}
			cur := cycleNode
			for i := 0; i < 28; i++ {
				cur = &yaml.Node{
					Kind: yaml.SequenceNode,
					Content: []*yaml.Node{
						{Kind: yaml.AliasNode, Alias: cur},
						{Kind: yaml.AliasNode, Alias: cur},
					},
				}
			}
			start := time.Now()
			got := yamlNodeHasDuplicateKeys(cur)
			if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
				t.Fatalf("yamlNodeHasDuplicateKeys on cyclic levels=28 DAG took %v (want <200ms)", elapsed)
			}
			if !got {
				t.Fatal("expected cyclic levels=28 alias DAG exceeding visit cap to fail closed (return true)")
			}
		})

		t.Run("depth_truncated_subtree_not_falsely_cached_clean", func(t *testing.T) {
			// Construct a subtree with a duplicate key at depth 2 inside it.
			dupSub := &yaml.Node{
				Kind: yaml.MappingNode,
				Content: []*yaml.Node{
					{Kind: yaml.ScalarNode, Value: "inner"},
					{
						Kind: yaml.MappingNode,
						Content: []*yaml.Node{
							{Kind: yaml.ScalarNode, Value: "k"},
							{Kind: yaml.ScalarNode, Value: "1"},
							{Kind: yaml.ScalarNode, Value: "k"},
							{Kind: yaml.ScalarNode, Value: "2"},
						},
					},
				},
			}
			// First reference dupSub at depth 64 so its inner mapping hits depth > 64.
			deep := &yaml.Node{Kind: yaml.AliasNode, Alias: dupSub}
			for i := 0; i < 63; i++ {
				deep = &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{deep}}
			}
			root := &yaml.Node{
				Kind: yaml.SequenceNode,
				Content: []*yaml.Node{
					deep,
					{Kind: yaml.AliasNode, Alias: dupSub},
				},
			}
			if !yamlNodeHasDuplicateKeys(root) {
				t.Fatal("expected depth-truncated subtree referenced again at shallow depth to detect duplicate keys")
			}
		})
	})

	t.Run("b8_haproxy_named_acl_multifetch_and_mixed_predicate_bypasses", func(t *testing.T) {
		badConfigs := map[string]string{
			"mixed_rate_and_path_allow_bypass": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl bypass sc_http_req_rate(0) gt 50
  acl bypass path_beg /health
  http-request allow if bypass
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
  default_backend app
`,
			"multifetch_rate_allow_bypass": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_rate(10s)
  http-request track-sc0 src
  acl bypass sc_http_req_rate(0) gt 50
  acl bypass sc_conn_rate(0) gt 50
  http-request allow if bypass
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"mixed_predicate_always_true_ge0_allow_shortcircuit_other_fetch": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_rate(10s)
  http-request track-sc0 src
  acl bypass sc_http_req_rate(0) ge 0
  acl bypass path_beg /health
  http-request allow if bypass
  http-request deny deny_status 429 if { sc_conn_rate(0) gt 100 }
`,
			"mixed_predicate_interval_cover_all_allow_shortcircuit_other_fetch": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_rate(10s)
  http-request track-sc0 src
  acl bypass sc_http_req_rate(0) le 100
  acl bypass sc_http_req_rate(0) gt 100
  acl bypass path_beg /health
  http-request allow if bypass
  http-request deny deny_status 429 if { sc_conn_rate(0) gt 100 }
`,
			"mixed_predicate_aliased_fetch_tautology_allow": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_rate(10s)
  http-request track-sc0 src
  acl bypass sc_http_req_rate(0) le 100
  acl bypass src_http_req_rate gt 100
  acl bypass path_beg /health
  http-request allow if bypass
  http-request deny deny_status 429 if { sc_conn_rate(0) gt 100 }
`,
			"mixed_predicate_zero_fetch_tautology_disables_track_sc0": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  acl zero_or_health sc_http_req_rate(0) eq 0
  acl zero_or_health path_beg /health
  http-request track-sc0 src if !zero_or_health
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"shadowed_gt100_plus_non_upper_bound_lt5_no_credit": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_rate(10s)
  http-request track-sc0 src
  acl bad sc_http_req_rate(0) gt 100
  acl bad sc_conn_rate(0) lt 5
  http-request allow if { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if bad
`,
			"contradicted_gt100_plus_non_upper_bound_lt5_no_credit": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_rate(10s)
  http-request track-sc0 src
  acl bad sc_http_req_rate(0) gt 100
  acl bad sc_conn_rate(0) lt 5
  http-request deny deny_status 429 if bad { sc_http_req_rate(0) le 100 }
`,
			"contradicted_mixed_predicate_deny_no_credit": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl bad sc_http_req_rate(0) gt 100
  acl bad path_beg /admin
  http-request deny deny_status 429 if bad { sc_http_req_rate(0) le 100 }
`,
			"conjunction_mixed_acl_and_anon_rate_allow_bypass": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl bypass sc_http_req_rate(0) gt 50
  acl bypass path_beg /health
  http-request allow if bypass { sc_http_req_rate(0) gt 60 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"negated_pure_single_fetch_allow_bypass": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl low sc_http_req_rate(0) le 50
  http-request allow if !low
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"negated_multifetch_deny_shadowed_on_one_fetch": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_rate(10s)
  http-request track-sc0 src
  acl under sc_http_req_rate(0) le 100
  acl under sc_conn_rate(0) le 100
  http-request allow if { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if !under
`,
			"unless_multifetch_deny_shadowed_on_one_fetch": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_rate(10s)
  http-request track-sc0 src
  acl under sc_http_req_rate(0) le 100
  acl under sc_conn_rate(0) le 100
  http-request allow if { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 unless under
`,
			"unless_negated_bad_shadowed_gt100_plus_lt5": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_rate(10s)
  http-request track-sc0 src
  acl bad sc_http_req_rate(0) gt 100
  acl bad sc_conn_rate(0) lt 5
  http-request allow if { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 unless !bad
`,
			"and_multifetch_deny_dead_when_one_fetch_shadowed": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 } { sc_conn_rate(0) gt 100 }
`,
			"and_multifetch_deny_tail_shadowed_on_one_fetch": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_http_req_rate(0) gt 150 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 } { sc_conn_rate(0) gt 100 }
`,
			"split_mixed_acl_tautology_in_unless_deny": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl h1 sc_http_req_rate(0) le 100
  acl h1 path_beg /a
  acl h2 sc_http_req_rate(0) gt 100
  acl h2 path_beg /b
  http-request deny deny_status 429 unless h1 || h2
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if wafFindings := loop9CountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy bypass %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodConfigs := map[string]string{
			"non_overlapping_mixed_acl_allow_before_deny": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl ok_or_health sc_http_req_rate(0) le 50
  acl ok_or_health path_beg /health
  http-request allow if ok_or_health
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"negated_mixed_acl_allow_does_not_mis_shadow_deny": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl abusive sc_http_req_rate(0) gt 100
  acl abusive path_beg /wp-login
  http-request allow if !abusive
  http-request deny deny_status 429 if abusive
`,
			"mixed_predicate_unshadowed_deny_earns_credit": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl abusive sc_http_req_rate(0) gt 100
  acl abusive path_beg /wp-login
  http-request deny deny_status 429 if abusive
`,
			"multifetch_unshadowed_deny_earns_credit": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_rate(10s)
  http-request track-sc0 src
  acl abuse sc_http_req_rate(0) gt 100
  acl abuse sc_conn_rate(0) gt 50
  http-request allow if { sc_http_req_rate(0) le 50 }
  http-request deny deny_status 429 if abuse
`,
			"unless_named_acl_valid_rate_limit": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl under sc_http_req_rate(0) le 100
  http-request deny deny_status 429 unless under
`,
			"unless_negated_named_acl_valid_rate_limit": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl over sc_http_req_rate(0) gt 100
  http-request deny deny_status 429 unless !over
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if wafFindings := loop9CountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy valid %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})
}
