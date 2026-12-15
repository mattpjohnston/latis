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

func loop10EdgeHardeningPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = model.PackHardening
	return pol
}

func loop10EdgeCountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if !f.Exempted && f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func buildEnvoyPFCDoSYAML(vhosts, routes, filters, pfcKeys int, disableFilters bool) string {
	var b strings.Builder
	b.WriteString("static_resources:\n")
	b.WriteString("  listeners:\n")
	b.WriteString("    - name: pub\n")
	b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }\n")
	b.WriteString("      filter_chains:\n")
	b.WriteString("        - filters:\n")
	b.WriteString("            - name: envoy.filters.network.http_connection_manager\n")
	b.WriteString("              typed_config:\n")
	b.WriteString("                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n")
	b.WriteString("                stat_prefix: ingress_http\n")
	b.WriteString("                route_config:\n")
	b.WriteString("                  virtual_hosts:\n")
	b.WriteString("                    - &vh0\n")
	b.WriteString("                      name: app\n")
	b.WriteString("                      domains: [\"*\"]\n")
	b.WriteString("                      routes:\n")
	b.WriteString("                        - &r0\n")
	b.WriteString("                          match: { prefix: \"/\" }\n")
	b.WriteString("                          route: { cluster: app_cluster }\n")
	b.WriteString("                          typed_per_filter_config: &pfc0\n")
	for i := 0; i < pfcKeys; i++ {
		fmt.Fprintf(&b, "                            envoy.filters.http.custom_%d: { \"@type\": type.googleapis.com/envoy.extensions.filters.http.custom.v3.Cfg }\n", i)
	}
	if disableFilters {
		b.WriteString("                            envoy.filters.http.local_ratelimit:\n")
		b.WriteString("                              \"@type\": type.googleapis.com/envoy.config.route.v3.FilterConfig\n")
		b.WriteString("                              disabled: true\n")
	}
	for i := 1; i < routes; i++ {
		b.WriteString("                        - *r0\n")
	}
	for i := 1; i < vhosts; i++ {
		b.WriteString("                    - *vh0\n")
	}
	b.WriteString("                http_filters:\n")
	b.WriteString("                  - &f0\n")
	if disableFilters {
		b.WriteString("                    name: envoy.filters.http.local_ratelimit\n")
		b.WriteString("                    typed_config:\n")
		b.WriteString("                      \"@type\": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit\n")
		b.WriteString("                      stat_prefix: http_local_rate_limiter\n")
		b.WriteString("                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 1s }\n")
		b.WriteString("                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }\n")
		b.WriteString("                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }\n")
	} else {
		b.WriteString("                    name: envoy.filters.http.ratelimit\n")
		b.WriteString("                    typed_config:\n")
		b.WriteString("                      \"@type\": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit\n")
		b.WriteString("                      domain: api\n")
		b.WriteString("                      failure_mode_deny: true\n")
	}
	for i := 1; i < filters; i++ {
		b.WriteString("                  - *f0\n")
	}
	b.WriteString("                  - name: envoy.filters.http.router\n")
	return b.String()
}

func buildCFNEdgeAliasDiamondYAML(levels int, targetField string) string {
	var b strings.Builder
	b.WriteString("AWSTemplateFormatVersion: \"2010-09-09\"\n")
	b.WriteString("Resources:\n")
	b.WriteString("  WebACL:\n")
	b.WriteString("    Type: AWS::WAFv2::WebACL\n")
	b.WriteString("    Properties:\n")
	switch targetField {
	case "webacl_default_action":
		b.WriteString("      DefaultAction:\n")
		b.WriteString("        Block:\n")
		b.WriteString("          l0: &n0 { k: v }\n")
		for i := 1; i <= levels; i++ {
			fmt.Fprintf(&b, "          l%d: &n%d [*n%d, *n%d]\n", i, i, i-1, i-1)
		}
		b.WriteString("  Dist:\n")
		b.WriteString("    Type: AWS::CloudFront::Distribution\n")
		b.WriteString("    Properties:\n")
		b.WriteString("      DistributionConfig:\n")
		b.WriteString("        WebACLId: !GetAtt WebACL.Arn\n")
	case "cloudfront_join_webacl":
		b.WriteString("      DefaultAction: { Block: {} }\n")
		b.WriteString("  Dist:\n")
		b.WriteString("    Type: AWS::CloudFront::Distribution\n")
		b.WriteString("    Properties:\n")
		b.WriteString("      DistributionConfig:\n")
		b.WriteString("        WebACLId:\n")
		b.WriteString("          Fn::Join:\n")
		b.WriteString("            - \"\"\n")
		b.WriteString("            - - &n0 \"arn:aws:wafv2:us-east-1:123456789012:global/webacl/a/11111111-1111-1111-1111-111111111111\"\n")
		for i := 1; i <= levels; i++ {
			fmt.Fprintf(&b, "              - &n%d { \"Fn::Join\": [\"\", [*n%d, *n%d]] }\n", i, i-1, i-1)
		}
	case "standalone_assoc_resource_arn":
		b.WriteString("      DefaultAction: { Block: {} }\n")
		b.WriteString("  Assoc:\n")
		b.WriteString("    Type: AWS::WAFv2::WebACLAssociation\n")
		b.WriteString("    Properties:\n")
		b.WriteString("      WebACLArn: !GetAtt WebACL.Arn\n")
		b.WriteString("      ResourceArn:\n")
		b.WriteString("        - &n0 arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/1234567890abcdef\n")
		for i := 1; i <= levels; i++ {
			fmt.Fprintf(&b, "        - &n%d [*n%d, *n%d]\n", i, i-1, i-1)
		}
	default:
		b.WriteString("      DefaultAction: { Block: {} }\n")
		b.WriteString("  MyALB:\n")
		b.WriteString("    Type: AWS::ElasticLoadBalancingV2::LoadBalancer\n")
		b.WriteString("    Properties:\n")
		b.WriteString("      Scheme: internet-facing\n")
		b.WriteString("      Type: application\n")
		b.WriteString("  Assoc:\n")
		b.WriteString("    Type: AWS::WAFv2::WebACLAssociation\n")
		b.WriteString("    Properties:\n")
		b.WriteString("      WebACLArn: !GetAtt WebACL.Arn\n")
		b.WriteString("      ResourceArn:\n")
		b.WriteString("        - &n0 !Ref MyALB\n")
		for i := 1; i <= levels; i++ {
			fmt.Fprintf(&b, "        - &n%d [*n%d, *n%d]\n", i, i-1, i-1)
		}
	}
	return b.String()
}

func TestHardeningEdgeLoop10(t *testing.T) {
	t.Parallel()
	pol := loop10EdgeHardeningPolicy(t)

	t.Run("b5_envoy_pfc_60x60x400_bounded_and_fail_closed", func(t *testing.T) {
		for _, tc := range []struct {
			name           string
			vhosts         int
			routes         int
			filters        int
			pfcKeys        int
			disableFilters bool
			maxElapsed     time.Duration
		}{
			{
				name:           "global_rl_60x60x60x400",
				vhosts:         60,
				routes:         60,
				filters:        60,
				pfcKeys:        400,
				disableFilters: false,
				maxElapsed:     200 * time.Millisecond,
			},
			{
				name:           "local_rl_disabled_60x60x60x400",
				vhosts:         60,
				routes:         60,
				filters:        60,
				pfcKeys:        400,
				disableFilters: true,
				maxElapsed:     200 * time.Millisecond,
			},
			{
				name:           "scaled_100x100x100x1000",
				vhosts:         100,
				routes:         100,
				filters:        100,
				pfcKeys:        1000,
				disableFilters: false,
				maxElapsed:     500 * time.Millisecond,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := buildEnvoyPFCDoSYAML(tc.vhosts, tc.routes, tc.filters, tc.pfcKeys, tc.disableFilters)
				start := time.Now()
				fp, _ := ScanFileBytes("envoy/pfc_dos.yaml", []byte(cfg), pol, nil)
				elapsed := time.Since(start)
				if elapsed >= tc.maxElapsed {
					t.Fatalf("Envoy PFC DoS (%s) took %v (want <%v)", tc.name, elapsed, tc.maxElapsed)
				}
				wafFindings := loop10EdgeCountRule(fp.Findings, policy.RuleHardeningWAF)
				if wafFindings == 0 || wafFindings > 5 {
					t.Fatalf("Envoy PFC DoS (%s): expected 1..5 LATIS-HARD-001 findings, got %d: %+v",
						tc.name, wafFindings, fp.Findings)
				}
				if fp.Hardening.HasWAFOrRateLimit || len(fp.Hardening.WAFControls) != 0 {
					t.Fatalf("Envoy PFC DoS (%s): expected fail-closed HasWAFOrRateLimit=false, got %+v",
						tc.name, fp.Hardening)
				}
				if !fp.Hardening.HasMissingWAFOrRateLimit {
					t.Fatalf("Envoy PFC DoS (%s): expected HasMissingWAFOrRateLimit=true", tc.name)
				}
				for i, f := range fp.Findings {
					if err := f.ValidateInvariants(); err != nil {
						t.Fatalf("finding[%d] invariant failed: %v", i, err)
					}
				}
			})
		}

		t.Run("clean_envoy_with_large_unrelated_pfc_stays_protected_and_fast", func(t *testing.T) {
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
                  typed_per_filter_config:
`)
			for i := 0; i < 400; i++ {
				fmt.Fprintf(&b, "                    envoy.filters.http.custom_%d: { \"@type\": type.googleapis.com/envoy.extensions.filters.http.custom.v3.Cfg }\n", i)
			}
			b.WriteString(`                  virtual_hosts:
                    - name: app
                      domains: ["*"]
                      routes:
`)
			for i := 0; i < 100; i++ {
				fmt.Fprintf(&b, "                        - match: { prefix: \"/r%d\" }\n                          route: { cluster: app_cluster }\n", i)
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
			fp, _ := ScanFileBytes("envoy/clean_large_pfc.yaml", []byte(b.String()), pol, nil)
			if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
				t.Fatalf("clean Envoy with 400 PFC keys and 100 routes took %v (want <200ms)", elapsed)
			}
			if wafFindings := loop10EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("expected 0 findings and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
					fp.Findings, fp.Hardening)
			}
		})
	})

	t.Run("b5_cfn_edge_alias_diamond_bounded_and_fail_closed", func(t *testing.T) {
		for _, levels := range []int{18, 28} {
			for _, field := range []string{"assoc_resource_arn", "standalone_assoc_resource_arn", "webacl_default_action", "cloudfront_join_webacl"} {
				name := fmt.Sprintf("%s_levels_%d", field, levels)
				t.Run(name, func(t *testing.T) {
					cfg := buildCFNEdgeAliasDiamondYAML(levels, field)
					start := time.Now()
					fp, _ := ScanFileBytes("cfn/edge_bomb.yaml", []byte(cfg), pol, nil)
					elapsed := time.Since(start)
					if elapsed >= 100*time.Millisecond {
						t.Fatalf("CFN edge alias diamond (%s) took %v (want <100ms)", name, elapsed)
					}
					wafFindings := loop10EdgeCountRule(fp.Findings, policy.RuleHardeningWAF)
					if wafFindings == 0 || wafFindings > 5 {
						t.Fatalf("CFN edge alias diamond (%s): expected 1..5 LATIS-HARD-001 findings, got %d: %+v",
							name, wafFindings, fp.Findings)
					}
					if fp.Hardening.HasWAFOrRateLimit || len(fp.Hardening.WAFControls) != 0 {
						t.Fatalf("CFN edge alias diamond (%s): must fail closed with HasWAFOrRateLimit=false, got %+v",
							name, fp.Hardening)
					}
					if !fp.Hardening.HasMissingWAFOrRateLimit {
						t.Fatalf("CFN edge alias diamond (%s): expected HasMissingWAFOrRateLimit=true", name)
					}
					for i, f := range fp.Findings {
						if err := f.ValidateInvariants(); err != nil {
							t.Fatalf("finding[%d] invariant failed: %v", i, err)
						}
					}
				})
			}
		}

		t.Run("multidoc_cfn_clean_doc1_and_bomb_doc2_withholds_posture", func(t *testing.T) {
			doc1 := `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  GoodDist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId: arn:aws:wafv2:us-east-1:123456789012:global/webacl/good/11111111-1111-1111-1111-111111111111
`
			combined := doc1 + "---\n" + buildCFNEdgeAliasDiamondYAML(28, "assoc_resource_arn")
			start := time.Now()
			fp, _ := ScanFileBytes("cfn/multidoc_bomb.yaml", []byte(combined), pol, nil)
			if elapsed := time.Since(start); elapsed >= 100*time.Millisecond {
				t.Fatalf("multidoc CFN bomb took %v (want <100ms)", elapsed)
			}
			if wafFindings := loop10EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 {
				t.Fatalf("expected 1 fail-closed LATIS-HARD-001 finding, got %d: %+v", wafFindings, fp.Findings)
			}
			if fp.Hardening.HasWAFOrRateLimit || len(fp.Hardening.WAFControls) != 0 {
				t.Fatalf("expected HasWAFOrRateLimit=false and empty WAFControls, got %+v", fp.Hardening)
			}
		})
	})

	t.Run("b6_haproxy_zero_fetch_bypasses_and_sanity", func(t *testing.T) {
		badConfigs := map[string]string{
			"repro1_dead_deny_untracked_slot1": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 } { sc_http_req_rate(1) gt 0 }
`,
			"repro2_unconditional_allow_untracked_slot1_mixed_acl": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  acl bypass sc_http_req_rate(1) eq 0
  acl bypass path_beg /health
  http-request allow if bypass
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"repro3_pre_track_sc0_allow": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request allow if { sc_http_req_rate(0) eq 0 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"dead_deny_unstored_rate_type": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 } { sc_conn_rate(0) gt 0 }
`,
			"dead_deny_unincremented_gpc0_rate": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 } { sc_gpc0_rate(0) gt 0 }
`,
			"pre_track_sc0_allow_unless_gt0": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request allow unless { sc_http_req_rate(0) gt 0 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"allow_untracked_slot1_eq0_and_tracked_gt50_shadows_deny": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_http_req_rate(1) eq 0 } { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"deny_unless_or_untracked_slot1_eq0": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 unless { sc_http_req_rate(0) le 100 } || { sc_http_req_rate(1) eq 0 }
`,
			"pre_track_src_rate_eq0_blocks_population": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request allow if { src_http_req_rate eq 0 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"pre_track_src_rate_gt50_shadows_req2_plus": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request allow if { src_http_req_rate gt 50 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"tcp_accept_pre_track_sc0_eq0_skips_tcp_track": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  tcp-request connection accept if { sc_http_req_rate(0) eq 0 }
  tcp-request connection track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if wafFindings := loop10EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy bypass %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodConfigs := map[string]string{
			"dead_allow_untracked_slot1_gt0": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_http_req_rate(1) gt 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"dead_allow_pre_track_sc0_gt0": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request allow if { sc_http_req_rate(0) gt 0 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"cross_phase_tcp_track_then_http_deny": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  tcp-request connection track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"cross_phase_tcp_track_then_http_allow_eq0_and_deny": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  tcp-request connection track-sc0 src
  http-request allow if { sc_http_req_rate(0) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
			"dead_allow_untracked_slot1_gt0_and_tracked_gt50": `
frontend http_in
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_http_req_rate(1) gt 0 } { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if wafFindings := loop10EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); wafFindings != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy valid %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("nit4_walkYAMLDupKeys_large_alias_free_and_alias_bombs", func(t *testing.T) {
		t.Run("large_22000_node_clean_alias_free_yaml_returns_false", func(t *testing.T) {
			root := &yaml.Node{Kind: yaml.MappingNode, Content: make([]*yaml.Node, 0, 22000)}
			for i := 0; i < 11000; i++ {
				root.Content = append(root.Content,
					&yaml.Node{Kind: yaml.ScalarNode, Value: fmt.Sprintf("k%d", i)},
					&yaml.Node{Kind: yaml.ScalarNode, Value: fmt.Sprintf("v%d", i)},
				)
			}
			start := time.Now()
			got := yamlNodeHasDuplicateKeys(root)
			if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
				t.Fatalf("yamlNodeHasDuplicateKeys on 22,000-node alias-free YAML took %v (want <200ms)", elapsed)
			}
			if got {
				t.Fatal("expected clean 22,000-node alias-free YAML to return false")
			}
		})

		t.Run("large_22000_node_alias_free_yaml_with_tail_dup_returns_true", func(t *testing.T) {
			root := &yaml.Node{Kind: yaml.MappingNode, Content: make([]*yaml.Node, 0, 22004)}
			for i := 0; i < 11000; i++ {
				root.Content = append(root.Content,
					&yaml.Node{Kind: yaml.ScalarNode, Value: fmt.Sprintf("k%d", i)},
					&yaml.Node{Kind: yaml.ScalarNode, Value: fmt.Sprintf("v%d", i)},
				)
			}
			root.Content = append(root.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Value: "k0"},
				&yaml.Node{Kind: yaml.ScalarNode, Value: "dup"},
			)
			if !yamlNodeHasDuplicateKeys(root) {
				t.Fatal("expected 22,000-node alias-free YAML with duplicate key to return true")
			}
		})

		t.Run("clean_levels_28_alias_dag_returns_false_fast", func(t *testing.T) {
			var doc yaml.Node
			if err := yaml.Unmarshal([]byte(buildCleanAliasDAGYAML(28)), &doc); err != nil {
				t.Fatalf("yaml.Unmarshal: %v", err)
			}
			start := time.Now()
			got := yamlNodeHasDuplicateKeys(&doc)
			if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
				t.Fatalf("clean levels=28 alias DAG took %v (want <200ms)", elapsed)
			}
			if got {
				t.Fatal("expected clean levels=28 alias DAG to return false")
			}
		})

		t.Run("depth_truncated_levels_28_alias_bomb_fails_closed_fast", func(t *testing.T) {
			leaf := &yaml.Node{
				Kind: yaml.MappingNode,
				Content: []*yaml.Node{
					{Kind: yaml.ScalarNode, Value: "a"},
					{Kind: yaml.ScalarNode, Value: "1"},
				},
			}
			cur := leaf
			for i := 0; i < 28; i++ {
				cur = &yaml.Node{
					Kind: yaml.SequenceNode,
					Content: []*yaml.Node{
						{Kind: yaml.AliasNode, Alias: cur},
						{Kind: yaml.AliasNode, Alias: cur},
					},
				}
			}
			// Wrap under 20 nested sequences so the top 22 levels of the 28-level DAG
			// expand exponentially (>2^22 > 20,000 alias dereferences) while its leaves
			// sit beyond depth 64 and cannot be memoized as verifiedClean.
			wrapped := cur
			for i := 0; i < 20; i++ {
				wrapped = &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{wrapped}}
			}
			start := time.Now()
			got := yamlNodeHasDuplicateKeys(wrapped)
			if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
				t.Fatalf("depth-truncated levels=28 alias bomb took %v (want <200ms)", elapsed)
			}
			if !got {
				t.Fatal("expected depth-truncated levels=28 alias bomb to fail closed (return true)")
			}
		})
	})

	t.Run("nit5_cfn_yaml_eval_expr_recursion_bounds", func(t *testing.T) {
		t.Run("exponential_and_alias_dag_returns_invalid_fast", func(t *testing.T) {
			var b strings.Builder
			b.WriteString("AWSTemplateFormatVersion: \"2010-09-09\"\n")
			b.WriteString("Conditions:\n")
			b.WriteString("  L0: &c0 !Equals [\"a\", \"a\"]\n")
			for i := 1; i <= 28; i++ {
				fmt.Fprintf(&b, "  L%d: &c%d !And [*c%d, *c%d]\n", i, i, i-1, i-1)
			}
			b.WriteString("Resources:\n")
			b.WriteString("  Dist:\n")
			b.WriteString("    Type: AWS::CloudFront::Distribution\n")
			b.WriteString("    Condition: L28\n")
			b.WriteString("    Properties:\n")
			b.WriteString("      DistributionConfig:\n")
			b.WriteString("        WebACLId: arn:aws:wafv2:us-east-1:123456789012:global/webacl/a/11111111-1111-1111-1111-111111111111\n")

			var doc yaml.Node
			if err := yaml.Unmarshal([]byte(b.String()), &doc); err != nil {
				t.Fatalf("yaml.Unmarshal: %v", err)
			}
			root := unwrapYAMLDocument(&doc)
			resBody := yamlMappingValue(yamlMappingValue(root, "Resources"), "Dist")

			start := time.Now()
			got := evalCFNYAMLResourceCondition(root, resBody)
			if elapsed := time.Since(start); elapsed >= 100*time.Millisecond {
				t.Fatalf("evalCFNYAMLResourceCondition on levels=28 !And alias DAG took %v (want <100ms)", elapsed)
			}
			if got != cfnCondInvalid {
				t.Fatalf("expected cfnCondInvalid (fail closed) on levels=28 !And alias DAG, got %v", got)
			}

			// End-to-end scan must also complete fast and withhold positive WAF posture.
			start = time.Now()
			fp, _ := ScanFileBytes("cfn/cond_bomb.yaml", []byte(b.String()), pol, nil)
			if elapsed := time.Since(start); elapsed >= 100*time.Millisecond {
				t.Fatalf("ScanFileBytes on levels=28 !And condition DAG took %v (want <100ms)", elapsed)
			}
			if fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("expected HasWAFOrRateLimit=false when Condition hits visit cap, got %+v", fp.Hardening)
			}
		})

		t.Run("exponential_or_alias_dag_returns_invalid_fast", func(t *testing.T) {
			var b strings.Builder
			b.WriteString("Conditions:\n")
			b.WriteString("  L0: &c0 !Equals [\"a\", \"b\"]\n")
			for i := 1; i <= 24; i++ {
				fmt.Fprintf(&b, "  L%d: &c%d !Or [*c%d, *c%d]\n", i, i, i-1, i-1)
			}
			b.WriteString("Resources:\n")
			b.WriteString("  R:\n")
			b.WriteString("    Condition: L24\n")
			var doc yaml.Node
			if err := yaml.Unmarshal([]byte(b.String()), &doc); err != nil {
				t.Fatalf("yaml.Unmarshal: %v", err)
			}
			root := unwrapYAMLDocument(&doc)
			resBody := yamlMappingValue(yamlMappingValue(root, "Resources"), "R")
			start := time.Now()
			got := evalCFNYAMLResourceCondition(root, resBody)
			if elapsed := time.Since(start); elapsed >= 100*time.Millisecond {
				t.Fatalf("evalCFNYAMLResourceCondition on levels=24 !Or alias DAG took %v (want <100ms)", elapsed)
			}
			if got != cfnCondInvalid {
				t.Fatalf("expected cfnCondInvalid on levels=24 !Or alias DAG, got %v", got)
			}
		})

		t.Run("cyclic_not_alias_and_deep_not_chain_return_invalid_fast", func(t *testing.T) {
			cycleNot := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!Not"}
			cycleNot.Content = []*yaml.Node{{Kind: yaml.AliasNode, Alias: cycleNot}}
			eval := cfnYAMLEval{}
			if got := eval.evalExpr(cycleNot); got != cfnCondInvalid {
				t.Fatalf("expected cfnCondInvalid for cyclic !Not alias, got %v", got)
			}

			deep := &yaml.Node{
				Kind: yaml.SequenceNode,
				Tag:  "!Equals",
				Content: []*yaml.Node{
					{Kind: yaml.ScalarNode, Value: "a"},
					{Kind: yaml.ScalarNode, Value: "a"},
				},
			}
			for i := 0; i < 80; i++ {
				deep = &yaml.Node{
					Kind:    yaml.SequenceNode,
					Tag:     "!Not",
					Content: []*yaml.Node{deep},
				}
			}
			eval2 := cfnYAMLEval{}
			if got := eval2.evalExpr(deep); got != cfnCondInvalid {
				t.Fatalf("expected cfnCondInvalid for depth=80 !Not chain, got %v", got)
			}

			// Sanity: shallow valid !Not [!Equals ["a", "b"]] still evaluates to cfnCondTrue.
			valid := &yaml.Node{
				Kind: yaml.SequenceNode,
				Tag:  "!Not",
				Content: []*yaml.Node{
					{
						Kind: yaml.SequenceNode,
						Tag:  "!Equals",
						Content: []*yaml.Node{
							{Kind: yaml.ScalarNode, Value: "a"},
							{Kind: yaml.ScalarNode, Value: "b"},
						},
					},
				},
			}
			eval3 := cfnYAMLEval{}
			if got := eval3.evalExpr(valid); got != cfnCondTrue {
				t.Fatalf("expected cfnCondTrue for valid !Not [!Equals [a, b]], got %v", got)
			}
		})
	})
}
