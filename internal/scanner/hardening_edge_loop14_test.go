package scanner_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func loop14EdgeHardeningPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = model.PackHardening
	return pol
}

func loop14PQCPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	return pol
}

func loop14CountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if !f.Exempted && f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func TestHardeningEdgeLoop14(t *testing.T) {
	t.Parallel()
	pol := loop14EdgeHardeningPolicy(t)

	t.Run("b4_envoy_default_filter_chain_loopback_skip", func(t *testing.T) {
		loopbackConfigs := map[string]string{
			"ipv4_loopback_default_filter_chain_only": `
static_resources:
  listeners:
    - name: local_admin_proxy
      address:
        socket_address:
          address: 127.0.0.1
          port_value: 9902
      default_filter_chain:
        filters:
          - name: envoy.filters.network.http_connection_manager
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
              stat_prefix: local_http
              http_filters:
                - name: envoy.filters.http.router
`,
			"ipv6_loopback_defaultFilterChain_camel_only": `
static_resources:
  listeners:
    - name: local_v6_proxy
      address:
        socketAddress:
          address: "::1"
          portValue: 9903
      defaultFilterChain:
        filters:
          - name: envoy.filters.network.http_connection_manager
            typedConfig:
              "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
              stat_prefix: local_v6
              httpFilters:
                - name: envoy.filters.http.router
`,
		}
		for name, cfg := range loopbackConfigs {
			t.Run("loopback_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("envoy/"+name+".yaml", []byte(cfg), pol, nil)
				if len(fp.Findings) != 0 {
					t.Fatalf("Envoy %s: expected 0 findings for loopback default_filter_chain listener, got findings=%+v", name, fp.Findings)
				}
			})
		}

		publicUnprotected := `
static_resources:
  listeners:
    - name: public_default_only
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8080
      default_filter_chain:
        filters:
          - name: envoy.filters.network.http_connection_manager
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
              stat_prefix: public_http
              http_filters:
                - name: envoy.filters.http.router
`
		fpBad, _ := scanner.ScanFileBytes("envoy/public_default_only.yaml", []byte(publicUnprotected), pol, nil)
		if n := loop14CountRule(fpBad.Findings, policy.RuleHardeningWAF); n != 1 || fpBad.Hardening.HasWAFOrRateLimit {
			t.Fatalf("Envoy public default_filter_chain without rate limit: expected 1 LATIS-HARD-001 and HasWAF=false, got findings=%+v state=%+v",
				fpBad.Findings, fpBad.Hardening)
		}

		publicProtected := `
static_resources:
  listeners:
    - name: public_default_only_rl
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8080
      default_filter_chain:
        filters:
          - name: envoy.filters.network.http_connection_manager
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
              stat_prefix: public_http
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
`
		fpGood, _ := scanner.ScanFileBytes("envoy/public_default_only_rl.yaml", []byte(publicProtected), pol, nil)
		if n := loop14CountRule(fpGood.Findings, policy.RuleHardeningWAF); n != 0 || !fpGood.Hardening.HasWAFOrRateLimit {
			t.Fatalf("Envoy public default_filter_chain with rate limit: expected 0 LATIS-HARD-001 and HasWAF=true, got findings=%+v state=%+v",
				fpGood.Findings, fpGood.Hardening)
		}
	})

	t.Run("b6_haproxy_gpc_unbounded_tail_and_partitioned_return", func(t *testing.T) {
		badConfigs := map[string]string{
			"repro1_multi_fetch_positive_named_acl": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  acl gate sc_gpc0_rate(0) lt 1
  acl gate sc_http_req_rate(0) lt 1
  http-request track-sc0 src
  http-request sc-inc-gpc0(0) if gate
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"repro2_compound_unless_two_fetches": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request sc-inc-gpc0(0) unless { sc_gpc0_rate(0) ge 1 } { sc_http_req_rate(0) ge 1 }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"repro3_cross_fetch_http_req_rate_le_1": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request sc-inc-gpc0(0) if { sc_http_req_rate(0) le 1 }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"repro4_slot_ambiguous_candidate_table_cap": `
backend tbl_a
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)

backend tbl_b
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)

frontend pub
  bind *:80
  http-request track-sc0 src table tbl_a if { path_beg /a }
  http-request track-sc0 src table tbl_b if { path_beg /b }
  http-request sc-inc-gpc0(0) if { src_gpc0_rate(tbl_a) lt 1 }
  http-request deny deny_status 429 if { src_gpc0_rate(tbl_a) gt 10 }
`,
			"repro5_partitioned_return_before_backend_gpc_inc": `
backend be_tbl
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc1 src
  http-request sc-inc-gpc0(1)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request track-sc1 src table be_tbl
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
  http-request return status 200 if { sc_http_req_rate(0) le 10 }
  http-request return status 200 if { sc_http_req_rate(0) gt 10 }
  default_backend be_tbl
`,
			"partitioned_return_and_redirect_before_backend_gpc_inc": `
backend be_tbl
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc1 src
  http-request sc-inc-gpc0(1)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request track-sc1 src table be_tbl
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
  http-request return status 200 if { sc_http_req_rate(0) le 10 }
  http-request redirect location https://example.com if { sc_http_req_rate(0) gt 10 }
  default_backend be_tbl
`,
			"slot_ambiguous_table_gpc0_rate_cap": `
backend tbl_a
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)

backend tbl_b
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)

frontend pub
  bind *:80
  http-request track-sc0 src table tbl_a if { path_beg /a }
  http-request track-sc0 src table tbl_b if { path_beg /b }
  http-request sc-inc-gpc0(0) if { table_gpc0_rate(tbl_a) lt 1 }
  http-request deny deny_status 429 if { src_gpc0_rate(tbl_a) gt 10 }
`,
			"slot_ambiguous_unless_candidate_table_cap": `
backend tbl_a
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)

backend tbl_b
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)

frontend pub
  bind *:80
  http-request track-sc0 src table tbl_a if { path_beg /a }
  http-request track-sc0 src table tbl_b if { path_beg /b }
  http-request sc-inc-gpc0(0) unless { src_gpc0_rate(tbl_a) ge 1 }
  http-request deny deny_status 429 if { src_gpc0_rate(tbl_a) gt 10 }
`,
			"earlier_allow_cross_fetch_ge_1_before_uncond_gpc_inc": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { sc_http_req_rate(0) ge 1 }
  http-request sc-inc-gpc0(0)
`,
			"earlier_compound_allow_before_uncond_gpc_inc": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { sc_gpc0_rate(0) ge 1 } { sc_http_req_rate(0) ge 1 }
  http-request sc-inc-gpc0(0)
`,
			"compound_unless_tail_propositional_split": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request sc-inc-gpc0(0) unless { sc_gpc0_rate(0) ge 1 } { path /a } || { sc_gpc0_rate(0) ge 1 } !{ path /a }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"multi_fetch_non_target_bounded_acl": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_rate(10s),gpc0_rate(10s)
  acl cap sc_http_req_rate(0) lt 1
  acl cap sc_conn_rate(0) lt 1
  http-request track-sc0 src
  http-request sc-inc-gpc0(0) if cap
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"frontend_return_high_rate_caps_backend_gpc_inc": `
backend be_tbl
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc1 src
  http-request sc-inc-gpc0(1)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request track-sc1 src table be_tbl
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
  http-request return status 200 if { sc_http_req_rate(0) ge 1 }
  default_backend be_tbl
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop14CountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodConfigs := map[string]string{
			"valid_path_gated_gpc_inc": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request sc-inc-gpc0(0) if { path_beg /login }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"valid_post_deny_uncond_gpc_inc": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request sc-inc-gpc0(0)
`,
			"valid_cross_fetch_unbounded_gt_50": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request sc-inc-gpc0(0) if { sc_http_req_rate(0) gt 50 }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"valid_unless_bounded_le_50": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request sc-inc-gpc0(0) unless { sc_http_req_rate(0) le 50 }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"valid_multi_fetch_acl_with_unbounded_line": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_rate(10s),gpc0_rate(10s)
  acl abusive sc_http_req_rate(0) gt 50
  acl abusive sc_conn_rate(0) gt 10
  http-request track-sc0 src
  http-request sc-inc-gpc0(0) if abusive
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"valid_compound_unless_with_non_rate_term": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request sc-inc-gpc0(0) unless { path /health } { sc_gpc0_rate(0) ge 1 }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"valid_partial_return_before_backend_gpc_inc": `
backend be_tbl
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc1 src
  http-request sc-inc-gpc0(1)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request track-sc1 src table be_tbl
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
  http-request return status 200 if { sc_http_req_rate(0) le 10 }
  default_backend be_tbl
`,
			"valid_health_return_before_backend_gpc_inc": `
backend be_tbl
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc1 src
  http-request sc-inc-gpc0(1)

frontend pub
  bind *:80
  http-request track-sc1 src table be_tbl
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
  http-request return status 200 if { path /health }
  default_backend be_tbl
`,
			"valid_allow_excluded_from_frontend_terminated_for_backend_track": `
backend shared_be
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc2 src

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request track-sc1 src table shared_be if { src_http_req_rate(shared_be) gt 5 }
  http-request deny deny_status 429 if { sc_http_req_rate(1) gt 100 }
  http-request allow if { sc_http_req_rate(0) le 10 }
  http-request return status 200 if { sc_http_req_rate(0) gt 10 }
  default_backend shared_be
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop14CountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("nit3_hcl_modulo_and_vault_pki_static_int", func(t *testing.T) {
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
		goodCounts := map[string]string{
			"mod_10_3_eq_1":           "10 % 3",
			"mod_neg_7_3_plus_2_eq_1": "(-7 % 3) + 2",
			"mod_fractional_exact_1":  "5.5 % 1.5",
		}
		for name, expr := range goodCounts {
			t.Run("good_"+name, func(t *testing.T) {
				start := time.Now()
				fp, _ := scanner.ScanFileBytes("infra/waf_mod_"+name+".tf", []byte(fmt.Sprintf(wafTemplate, expr)), pol, nil)
				if elapsed := time.Since(start); elapsed > 5*time.Second {
					t.Fatalf("TF count=%s took %v (want <= 5s)", expr, elapsed)
				}
				if n := loop14CountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("TF count=%s: expected 0 LATIS-HARD-001 and HasWAF=true, got findings=%+v state=%+v",
						expr, fp.Findings, fp.Hardening)
				}
			})
		}

		badCounts := map[string]string{
			"mod_4_2_eq_0":             "4 % 2",
			"mod_neg_7_3_eq_neg_1":     "-7 % 3",
			"mod_neg_7_3_plus_1_eq_0":  "(-7 % 3) + 1",
			"mod_div_by_zero":          "5 % 0",
			"mod_non_integer_fraction": "5.5 % 2",
		}
		for name, expr := range badCounts {
			t.Run("bad_"+name, func(t *testing.T) {
				start := time.Now()
				fp, _ := scanner.ScanFileBytes("infra/waf_mod_"+name+".tf", []byte(fmt.Sprintf(wafTemplate, expr)), pol, nil)
				if elapsed := time.Since(start); elapsed > 5*time.Second {
					t.Fatalf("TF count=%s took %v (want <= 5s)", expr, elapsed)
				}
				if n := loop14CountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("TF count=%s: expected 1 LATIS-HARD-001 and HasWAF=false, got findings=%+v state=%+v",
						expr, fp.Findings, fp.Hardening)
				}
			})
		}

		t.Run("vault_pki_precision_and_modulo_rsa_bits", func(t *testing.T) {
			pqcPol := loop14PQCPolicy(t)
			badVault := `
resource "vault_pki_secret_backend_role" "service" {
  backend  = "pki_int"
  name     = "service-role"
  key_type = "rsa"
  key_bits = 4096 - (100000000000000000000 - 99999999999999996928)
}
`
			fpBad, _ := scanner.ScanFileBytes("infra/vault_pki_precision.tf", []byte(badVault), pqcPol, nil)
			if n := loop14CountRule(fpBad.Findings, policy.RuleAsymWeak); n != 1 {
				t.Fatalf("Vault PKI 100-quintillion precision RSA-1024: expected 1 LATIS-ASYM-001, got findings=%+v", fpBad.Findings)
			}

			badVaultMod := `
resource "vault_pki_secret_backend_role" "service_mod" {
  backend  = "pki_int"
  name     = "service-role-mod"
  key_type = "rsa"
  key_bits = 1024 + (4 % 2)
}
`
			fpBadMod, _ := scanner.ScanFileBytes("infra/vault_pki_mod.tf", []byte(badVaultMod), pqcPol, nil)
			if n := loop14CountRule(fpBadMod.Findings, policy.RuleAsymWeak); n != 1 {
				t.Fatalf("Vault PKI modulo RSA-1024: expected 1 LATIS-ASYM-001, got findings=%+v", fpBadMod.Findings)
			}

			goodVault := `
resource "vault_pki_secret_backend_role" "service_good" {
  backend  = "pki_int"
  name     = "service-role-good"
  key_type = "rsa"
  key_bits = 4096
}
`
			fpGood, _ := scanner.ScanFileBytes("infra/vault_pki_good.tf", []byte(goodVault), pqcPol, nil)
			if n := loop14CountRule(fpGood.Findings, policy.RuleAsymWeak); n != 0 {
				t.Fatalf("Vault PKI RSA-4096 control: expected 0 LATIS-ASYM-001, got findings=%+v", fpGood.Findings)
			}
		})
	})

	t.Run("nit4_cfn_sub_unused_missing_findinmap_and_oob_select", func(t *testing.T) {
		badTemplates := map[string]string{
			"unused_missing_findinmap_no_default": `AWSTemplateFormatVersion: "2010-09-09"
Mappings:
  EnvMap:
    Prod:
      Other: val
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Sub:
            - "arn:aws:wafv2:us-east-1:123456789012:global/webacl/ok/11111111-1111-1111-1111-111111111111"
            - UnusedBroken: !FindInMap [EnvMap, Prod, MissingKey]
`,
			"unused_nonscalar_findinmap": `AWSTemplateFormatVersion: "2010-09-09"
Mappings:
  EnvMap:
    Prod:
      ListVal: ["a", "b"]
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Sub:
            - "arn:aws:wafv2:us-east-1:123456789012:global/webacl/ok/11111111-1111-1111-1111-111111111111"
            - UnusedBroken: !FindInMap [EnvMap, Prod, ListVal]
`,
			"unused_oob_select_literal_list": `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Sub:
            - "arn:aws:wafv2:us-east-1:123456789012:global/webacl/ok/11111111-1111-1111-1111-111111111111"
            - UnusedBroken: !Select [5, ["a", "b"]]
`,
			"unused_oob_select_split": `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Sub:
            - "arn:aws:wafv2:us-east-1:123456789012:global/webacl/ok/11111111-1111-1111-1111-111111111111"
            - UnusedBroken: !Select [5, !Split [",", "a,b"]]
`,
			"unused_oob_select_findinmap": `AWSTemplateFormatVersion: "2010-09-09"
Mappings:
  EnvMap:
    Prod:
      ListVal: ["a", "b"]
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Sub:
            - "arn:aws:wafv2:us-east-1:123456789012:global/webacl/ok/11111111-1111-1111-1111-111111111111"
            - UnusedBroken: !Select [5, !FindInMap [EnvMap, Prod, ListVal]]
`,
		}

		for name, tmpl := range badTemplates {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("cfn/"+name+".yaml", []byte(tmpl), pol, nil)
				if n := loop14CountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("CFN Fn::Sub %s: expected 1 LATIS-HARD-001 and HasWAF=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodTmpl := `AWSTemplateFormatVersion: "2010-09-09"
Mappings:
  EnvMap:
    Prod:
      Tag: ok
Resources:
  Dist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        WebACLId:
          Fn::Sub:
            - "arn:aws:wafv2:us-east-1:123456789012:global/webacl/ok/11111111-1111-1111-1111-111111111111"
            - UnusedMap: !FindInMap [EnvMap, Prod, Tag]
              UnusedDefault: !FindInMap [EnvMap, Prod, MissingWithDefault, { DefaultValue: fallback }]
              UnusedSel: !Select [1, ["a", "b"]]
`
		fpGood, _ := scanner.ScanFileBytes("cfn/good_unused_valid_intrinsics.yaml", []byte(goodTmpl), pol, nil)
		if n := loop14CountRule(fpGood.Findings, policy.RuleHardeningWAF); n != 0 || !fpGood.Hardening.HasWAFOrRateLimit {
			t.Fatalf("CFN Fn::Sub valid unused intrinsics: expected 0 LATIS-HARD-001 and HasWAF=true, got findings=%+v state=%+v",
				fpGood.Findings, fpGood.Hardening)
		}
	})
}
