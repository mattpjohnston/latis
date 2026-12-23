package scanner_test

import (
	"strconv"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningEdgeTrack1b_HAProxy(t *testing.T) {
	t.Parallel()

	pol := hardeningPolicy(t, model.PackHardening)

	check := func(t *testing.T, name, cfg string, wantCredit bool) {
		t.Helper()
		fp, _ := scanner.ScanFileBytes("haproxy/t1b_"+name+".cfg", []byte(cfg), pol, nil)
		hasActiveWAF := false
		for _, f := range fp.Findings {
			if f.RuleID == policy.RuleHardeningWAF && !f.Exempted {
				hasActiveWAF = true
				break
			}
		}
		if wantCredit && (!fp.Hardening.HasWAFOrRateLimit || hasActiveWAF) {
			t.Fatalf("%s: expected WAF/rate-limit credit with zero findings, got hasWAF=%v findings=%+v", name, fp.Hardening.HasWAFOrRateLimit, fp.Findings)
		}
		if !wantCredit && (fp.Hardening.HasWAFOrRateLimit || !hasActiveWAF) {
			t.Fatalf("%s: expected rejection with active LATIS-HARD-001 finding, got hasWAF=%v findings=%+v", name, fp.Hardening.HasWAFOrRateLimit, fp.Findings)
		}
	}

	t.Run("b9_del_header_hdr_cnt_gt_0_rejected", func(t *testing.T) {
		check(t, "b9_del_gt0", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request del-header X-Role
  http-request deny deny_status 429 if { hdr_cnt(X-Role) gt 0 } { sc_http_req_rate(0) gt 10 }
`, false)
	})

	t.Run("b9_del_header_hdr_cnt_eq_0_credited", func(t *testing.T) {
		check(t, "b9_del_eq0", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request del-header X-Role
  http-request deny deny_status 429 if { hdr_cnt(X-Role) eq 0 } { sc_http_req_rate(0) gt 10 }
`, true)
	})

	t.Run("b9_add_header_unknown_prior_terminal_deny_rejected", func(t *testing.T) {
		check(t, "b9_add_deny", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request add-header X-Role guest
  http-request deny if { hdr(X-Role) guest }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, false)
	})

	t.Run("b9_add_header_unknown_prior_non_matching_deny_credited", func(t *testing.T) {
		check(t, "b9_add_other_deny", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request add-header X-Role guest
  http-request deny if { hdr(X-Role) admin }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, true)
	})

	t.Run("b9_add_header_hdr_cnt_bounds", func(t *testing.T) {
		check(t, "b9_add_cnt_gt0", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request add-header X-Role guest
  http-request deny deny_status 429 if { hdr_cnt(X-Role) gt 0 } { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "b9_add_cnt_eq0", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request add-header X-Role guest
  http-request deny deny_status 429 if { hdr_cnt(X-Role) eq 0 } { sc_http_req_rate(0) gt 10 }
`, false)
	})

	t.Run("b9_cond_add_header_blocks_when_branch_forced", func(t *testing.T) {
		check(t, "b9_cond_add_blocked", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request add-header X-Role guest if { method GET }
  http-request deny if !{ method GET }
  http-request deny if { hdr(X-Role) guest }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, false)
	})

	t.Run("b10_deny_if_hdr_found_prevents_tracking_credit", func(t *testing.T) {
		check(t, "b10_found_sc", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request deny if { hdr(X-Client) -m found }
  http-request track-sc0 hdr(X-Client)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "b10_found_src_table", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request deny if { hdr(X-Client) -m found }
  http-request track-sc0 hdr(X-Client)
  http-request deny deny_status 429 if { table_http_req_rate(public) gt 10 }
`, false)
	})

	t.Run("b10_deny_if_not_hdr_found_credits_tracking", func(t *testing.T) {
		check(t, "b10_not_found_ok", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request deny if !{ hdr(X-Client) -m found }
  http-request track-sc0 hdr(X-Client)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, true)
	})

	t.Run("b10_deny_if_hdr_cnt_gt_0_prevents_tracking_credit", func(t *testing.T) {
		check(t, "b10_hdrcnt_gt0_block", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request deny if { hdr_cnt(X-Client) gt 0 }
  http-request track-sc0 hdr(X-Client)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, false)
	})

	t.Run("b10_deny_if_var_found_after_dynamic_set_var_rejected", func(t *testing.T) {
		check(t, "b10_var_found_block", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.client) hdr(X-A)
  http-request deny if { var(txn.client) -m found }
  http-request track-sc0 var(txn.client)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, false)
	})

	t.Run("b11_uninitialized_txn_and_req_vars_rejected", func(t *testing.T) {
		check(t, "b11_uninit_txn", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 var(txn.client)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "b11_uninit_req", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 var(req.client)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "b11_cond_set_var_denied_before_track", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.client) str(a) if { method GET }
  http-request deny if { method GET }
  http-request track-sc0 var(txn.client)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, false)
	})

	t.Run("b11_initialized_or_external_filter_or_non_txn_vars_credited", func(t *testing.T) {
		check(t, "b11_init_lit", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.client) str(ok)
  http-request track-sc0 var(txn.client)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "b11_init_ifnotexists", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.client,ifnotexists) src
  http-request track-sc0 var(txn.client)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "b11_filter_spoe_preserves_uncertainty", `
frontend public
  bind *:80
  mode http
  filter spoe engine auth config /etc/haproxy/spoe.conf
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 var(txn.client)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "b11_lua_preserves_uncertainty", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request lua.init
  http-request track-sc0 var(txn.client)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "b11_proc_var_credited", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 var(proc.client)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "b11_sess_var_credited", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 var(sess.client)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, true)
	})

	t.Run("b12_idempotent_cond_set_path_preserves_key_equality", func(t *testing.T) {
		check(t, "b12_idempotent", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store gpc0,gpc0_rate(10s)
  http-request set-path /a
  http-request track-sc0 path
  http-request set-path /a if { method GET }
  http-request track-sc1 path
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`, true)
	})

	t.Run("b12_non_idempotent_cond_set_path_branch_reachability", func(t *testing.T) {
		check(t, "b12_forced_mismatch", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store gpc0,gpc0_rate(10s)
  http-request set-path /a
  http-request track-sc0 path
  http-request set-path /b if { method GET }
  http-request deny if !{ method GET }
  http-request track-sc1 path
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`, false)
		check(t, "b12_forced_match", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store gpc0,gpc0_rate(10s)
  http-request set-path /a
  http-request track-sc0 path
  http-request set-path /b if { method GET }
  http-request deny if { method GET }
  http-request track-sc1 path
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`, true)
		check(t, "b12_unconstrained_fallback_match", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store gpc0,gpc0_rate(10s)
  http-request set-path /a
  http-request track-sc0 path
  http-request set-path /b if { method GET }
  http-request track-sc1 path
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`, true)
	})

	t.Run("b13_hdr_vs_fhdr_comma_semantics_and_table_len_truncation", func(t *testing.T) {
		check(t, "b13_hdr_vs_fhdr_mismatch", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store gpc0,gpc0_rate(10s)
  http-request set-header X-Key alpha,beta
  http-request track-sc0 hdr(X-Key)
  http-request track-sc1 fhdr(X-Key)
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`, false)
		check(t, "b13_hdr_equals_last_item_str_beta", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store gpc0,gpc0_rate(10s)
  http-request set-header X-Key alpha,beta
  http-request track-sc0 hdr(X-Key)
  http-request track-sc1 str(beta)
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`, true)
		check(t, "b13_hdr_trims_ows_last_item", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store gpc0,gpc0_rate(10s)
  http-request set-header X-Key "alpha, beta "
  http-request track-sc0 hdr(X-Key)
  http-request track-sc1 str(beta)
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`, true)
		check(t, "b13_add_header_hdr_equals_str_beta", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store gpc0,gpc0_rate(10s)
  http-request add-header X-Key alpha,beta
  http-request track-sc0 hdr(X-Key)
  http-request track-sc1 str(beta)
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`, true)
		check(t, "b13_table_len_4_truncates_equal", `
frontend public
  bind *:80
  mode http
  stick-table type string len 4 size 100k expire 30s store gpc0,gpc0_rate(10s)
  http-request set-path /api/one
  http-request track-sc0 path
  http-request set-path /api/two
  http-request track-sc1 path
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`, true)
		check(t, "b13_table_len_8_keeps_distinct", `
frontend public
  bind *:80
  mode http
  stick-table type string len 8 size 100k expire 30s store gpc0,gpc0_rate(10s)
  http-request set-path /api/one
  http-request track-sc0 path
  http-request set-path /api/two
  http-request track-sc1 path
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`, false)
		check(t, "b13_table_len_4_str_literals_equal", `
frontend public
  bind *:80
  mode http
  stick-table type string len 4 size 100k expire 30s store gpc0,gpc0_rate(10s)
  http-request track-sc0 str(/api/one)
  http-request track-sc1 str(/api/two)
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`, true)
	})

	t.Run("r1_b5_quote_aware_header_counting_and_last_item", func(t *testing.T) {
		check(t, "b5_trailing_comma_cnt_eq_1_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request set-header X a,
  http-request deny deny_status 429 if { hdr_cnt(X) eq 1 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "b5_trailing_comma_cnt_eq_2_credited", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request set-header X a,
  http-request deny deny_status 429 if { hdr_cnt(X) eq 2 } { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "b5_double_comma_cnt_eq_3_credited", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request set-header X a,,b
  http-request deny deny_status 429 if { hdr_cnt(X) eq 3 } { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "b5_quoted_comma_cnt_eq_1_and_matches_fhdr", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store gpc0,gpc0_rate(10s)
  http-request set-header X "\"a,b\""
  http-request track-sc0 hdr(X)
  http-request track-sc1 fhdr(X)
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { hdr_cnt(X) eq 1 } { sc_gpc0_rate(1) gt 10 }
`, true)
	})

	t.Run("r1_b6_header_counts_intervals_and_indexed_occ_availability", func(t *testing.T) {
		check(t, "b6_deny_found_blocks_hdr_occ_1", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request deny if { hdr(X) -m found }
  http-request track-sc0 hdr(X,1)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "b6_single_set_header_blocks_hdr_occ_2", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request set-header X a
  http-request track-sc0 hdr(X,2)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "b6_dyn_set_header_fhdr_cnt_gt_1_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request set-header X %[path]
  http-request deny deny_status 429 if { fhdr_cnt(X) gt 1 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "b6_nine_add_headers_after_del_fhdr_cnt_gt_9_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request del-header X
  http-request add-header X v1
  http-request add-header X v2
  http-request add-header X v3
  http-request add-header X v4
  http-request add-header X v5
  http-request add-header X v6
  http-request add-header X v7
  http-request add-header X v8
  http-request add-header X v9
  http-request deny deny_status 429 if { fhdr_cnt(X) gt 9 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "b6_forced_cond_add_plus_uncond_add_eq_1_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request add-header X a if { method GET }
  http-request deny if !{ method GET }
  http-request add-header X b
  http-request deny deny_status 429 if { fhdr_cnt(X) eq 1 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "b6_hdr_cnt_lt_0_empty_interval_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { hdr_cnt(X) lt 0 } { sc_http_req_rate(0) gt 10 }
`, false)
	})

	t.Run("r1_b7_var_cond_modifiers_preserve_existence_and_value", func(t *testing.T) {
		check(t, "b7_ifexists_on_absent_txn_var_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x,ifexists) str(a)
  http-request track-sc0 var(txn.x)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "b7_ifnotexists_preserves_known_value", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store gpc0,gpc0_rate(10s)
  http-request set-var(txn.x) str(a)
  http-request set-var(txn.x,ifnotexists) str(b)
  http-request track-sc0 var(txn.x)
  http-request track-sc1 str(a)
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`, true)
	})

	t.Run("r2_b5_unmatched_quote_preserves_prior_occurrences", func(t *testing.T) {
		check(t, "r2_b5_unmatched_quote_cnt_1_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X "a,\"b,c"
  http-request track-sc0 src
  http-request deny deny_status 429 if { hdr_cnt(X) eq 1 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r2_b5_unmatched_quote_cnt_2_credited", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X "a,\"b,c"
  http-request track-sc0 src
  http-request deny deny_status 429 if { hdr_cnt(X) eq 2 } { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "r2_b5_unmatched_quote_last_val_credited", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X "a,\"b,c"
  http-request track-sc0 src
  http-request deny deny_status 429 if { hdr(X) -m str "\"b,c" } { sc_http_req_rate(0) gt 10 }
`, true)
	})

	t.Run("r2_b6_conditional_count_bounds_and_indexed_availability", func(t *testing.T) {
		check(t, "r2_b6_del_cond_add_fhdr_cnt_eq_2_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request del-header X
  http-request add-header X a if { method GET }
  http-request track-sc0 src
  http-request deny deny_status 429 if { fhdr_cnt(X) eq 2 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r2_b6_del_cond_add_hdr_cnt_eq_2_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request del-header X
  http-request add-header X a if { method GET }
  http-request track-sc0 src
  http-request deny deny_status 429 if { hdr_cnt(X) eq 2 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r2_b6_del_cond_add_fhdr_cnt_eq_1_credited", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request del-header X
  http-request add-header X a if { method GET }
  http-request track-sc0 src
  http-request deny deny_status 429 if { fhdr_cnt(X) eq 1 } { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "r2_b6_del_cond_add_track_hdr_occ_2_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request del-header X
  http-request add-header X a if { method GET }
  http-request track-sc0 hdr(X,2)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r2_b6_set_hdr_acl_occ_2_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X a
  http-request track-sc0 src
  http-request deny deny_status 429 if { hdr(X,2) -m str a } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r2_b6_deny_not_cnt_eq_1_track_occ_2_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request deny if !{ hdr_cnt(X) eq 1 }
  http-request track-sc0 hdr(X,2)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r2_b6_deny_cnt_gt_1_track_occ_2_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request deny if { hdr_cnt(X) gt 1 }
  http-request track-sc0 hdr(X,2)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`, false)
	})

	t.Run("r2_b7_var_cond_incoming_sample_and_cond_history", func(t *testing.T) {
		check(t, "r2_b7_ifempty_str_a_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x,ifempty) str(a)
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m str a } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r2_b7_ifnotempty_str_a_credited", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x,ifnotempty) str(a)
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m str a } { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "r2_b7_ifempty_str_empty_credited", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x,ifempty) str()
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "r2_b7_ifnotempty_str_empty_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x,ifnotempty) str()
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r2_b7_cond_set_then_ifnotexists_get_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x) str(b) if { method GET }
  http-request set-var(txn.x,ifnotexists) str(a)
  http-request track-sc0 src
  http-request deny deny_status 429 if { method GET } { var(txn.x) -m str a } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r2_b7_cond_set_then_ifnotexists_post_credited", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x) str(b) if { method GET }
  http-request set-var(txn.x,ifnotexists) str(a)
  http-request track-sc0 src
  http-request deny deny_status 429 if { method POST } { var(txn.x) -m str a } { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "r2_b7_ifempty_creates_container_blocks_ifnotexists", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x,ifempty) str(a)
  http-request set-var(txn.x,ifnotexists) str(b)
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m str b } { sc_http_req_rate(0) gt 10 }
`, false)
	})

	t.Run("r3_b5_whitespace_only_header_value_count", func(t *testing.T) {
		check(t, "r3_b5_whitespace_header_cnt_eq_2_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X ' '
  http-request track-sc0 src
  http-request deny deny_status 429 if { hdr_cnt(X) eq 2 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r3_b5_whitespace_header_cnt_eq_1_credited", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X ' '
  http-request track-sc0 src
  http-request deny deny_status 429 if { hdr_cnt(X) eq 1 } { sc_http_req_rate(0) gt 10 }
`, true)
	})

	t.Run("r3_b6_multi_interval_adjacent_cross_cap_and_occ", func(t *testing.T) {
		check(t, "r3_b6_multi_interval_eq_1_3_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request del-header X
  http-request set-header X a,b if { method POST }
  http-request track-sc0 src
  http-request deny deny_status 429 if { hdr_cnt(X) eq 1 3 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r3_b6_adjacent_not_ge_3_not_le_2_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ hdr_cnt(X) ge 3 } !{ hdr_cnt(X) le 2 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r3_b6_fhdr_ge_3_and_hdr_le_2_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { req.fhdr_cnt(X) ge 3 } { hdr_cnt(X) le 2 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r3_b6_set_hdr_a_occ_1_str_b_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X a
  http-request track-sc0 src
  http-request deny deny_status 429 if { hdr(X,1) -m str b } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r3_b6_set_hdr_a_not_occ_1_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X a
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ hdr(X,1) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r3_b6_del_cond_set_dyn_hdr_cnt_eq_0_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request del-header X
  http-request set-header X %[path] if { method GET }
  http-request track-sc0 src
  http-request deny deny_status 429 if { method GET } { hdr_cnt(X) eq 0 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r3_b6_16_guards_plus_ge_20_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny unless { hdr_cnt(X) le 2 }
  http-request deny unless { hdr_cnt(X) le 3 }
  http-request deny unless { hdr_cnt(X) le 4 }
  http-request deny unless { hdr_cnt(X) le 5 }
  http-request deny unless { hdr_cnt(X) le 6 }
  http-request deny unless { hdr_cnt(X) le 7 }
  http-request deny unless { hdr_cnt(X) le 8 }
  http-request deny unless { hdr_cnt(X) le 9 }
  http-request deny unless { hdr_cnt(X) le 10 }
  http-request deny unless { hdr_cnt(X) le 11 }
  http-request deny unless { hdr_cnt(X) le 12 }
  http-request deny unless { hdr_cnt(X) le 13 }
  http-request deny unless { hdr_cnt(X) le 14 }
  http-request deny unless { hdr_cnt(X) le 15 }
  http-request deny unless { hdr_cnt(X) le 16 }
  http-request deny unless { hdr_cnt(X) le 17 }
  http-request deny deny_status 429 if { hdr_cnt(X) ge 20 } { sc_http_req_rate(0) gt 10 }
`, false)
	})

	t.Run("r3_b7_track_key_var_cond_and_dynamic_sample_guards", func(t *testing.T) {
		check(t, "r3_b7_track_key_ifempty_str_b_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type string len 32 size 100k expire 30s store gpc0,gpc0_rate(10s)
  http-request set-var(txn.x) str(a) if { method GET }
  http-request set-var(txn.x,ifempty) str(b)
  http-request track-sc0 var(txn.x)
  http-request track-sc1 str(b)
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { method GET } { sc_gpc0_rate(1) gt 10 }
`, false)
		check(t, "r3_b7_del_hdr_ifnotempty_hdr_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request del-header X
  http-request set-var(txn.x,ifnotempty) hdr(X)
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r3_b7_ifnotempty_path_str_and_not_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x,ifnotempty) path
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m str / } !{ var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r3_b7_ifgt_str_a_match_b_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x,ifgt) str(a)
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m str b } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r3_b7_iflt_str_a_match_b_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x,iflt) str(a)
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m str b } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r3_b6_not_le_1_and_not_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ hdr_cnt(X) le 1 } !{ hdr(X) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r3_b7_deny_hdr_found_then_ifnotempty_hdr_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request deny if { hdr(X) -m found }
  http-request set-var(txn.x,ifnotempty) hdr(X)
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
	})

	t.Run("r4_b6_bounds_dyn_add_and_occurrence_matching", func(t *testing.T) {
		check(t, "r4_b6_non_adjacent_not_ge_2_not_le_3_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ hdr_cnt(X) ge 2 } !{ hdr_cnt(X) le 3 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r4_b6_negated_cross_not_fhdr_le_2_not_hdr_ge_3_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ req.fhdr_cnt(X) le 2 } !{ hdr_cnt(X) ge 3 } { sc_http_req_rate(0) gt 10 }
`, false)
		var g128 string
		for i := 2; i <= 129; i++ {
			g128 += "  http-request deny unless { hdr_cnt(X) le " + strconv.Itoa(i) + " }\n"
		}
		check(t, "r4_b6_128_guards_plus_ge_131_rejected", "\nfrontend public\n  bind *:80\n  mode http\n  stick-table type ip size 100k expire 30s store http_req_rate(10s)\n  http-request track-sc0 src\n"+g128+"  http-request deny deny_status 429 if { hdr_cnt(X) ge 131 } { sc_http_req_rate(0) gt 10 }\n", false)
		check(t, "r4_b6_17_interval_disjunction_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request del-header X
  http-request set-header X a,b if { method POST }
  http-request track-sc0 src
  http-request deny deny_status 429 if { hdr_cnt(X) eq 1 3 5 7 9 11 13 15 17 19 21 23 25 27 29 31 33 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r4_b6_uncond_dyn_add_cnt_eq_1_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X a
  http-request add-header X %[path]
  http-request track-sc0 src
  http-request deny deny_status 429 if { hdr_cnt(X) eq 1 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r4_b6_cond_dyn_add_not_ge_2_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X a
  http-request add-header X %[path] if { method GET }
  http-request track-sc0 src
  http-request deny deny_status 429 if { method GET } !{ hdr_cnt(X) ge 2 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r4_b6_del_cond_dyn_add_not_le_1_credited", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request del-header X
  http-request add-header X %[path] if { method GET }
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ hdr_cnt(X) le 1 } { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "r4_b6_hdr_occ_0_matches_first_credited", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X a,b
  http-request track-sc0 src
  http-request deny deny_status 429 if { hdr(X,0) -m str a } { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "r4_b6_hdr_occ_0_negated_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X a,b
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ hdr(X,0) -m str a } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r4_b6_fhdr_occ_1_trims_ws_credited", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X ' a '
  http-request track-sc0 src
  http-request deny deny_status 429 if { req.fhdr(X,1) -m str a } { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "r4_b6_fhdr_occ_1_negated_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X ' a '
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ req.fhdr(X,1) -m str a } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r4_b6_dyn_set_hdr_not_occ_1_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X %[path]
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ hdr(X,1) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r4_b6_del_cond_set_hdr_not_occ_1_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request del-header X
  http-request set-header X a if { method GET }
  http-request track-sc0 src
  http-request deny deny_status 429 if { method GET } !{ hdr(X,1) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
	})

	t.Run("r4_b7_uncond_sample_avail_known_literal_and_intcmp", func(t *testing.T) {
		check(t, "r4_b7_deny_hdr_found_uncond_set_var_hdr_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request deny if { hdr(X) -m found }
  http-request set-var(txn.x) hdr(X)
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r4_b7_deny_hdr_found_ifnotexists_then_ifexists_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request deny if { hdr(X) -m found }
  http-request set-var(txn.x,ifnotexists) hdr(X)
  http-request set-var(txn.x,ifexists) str(b)
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m str b } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r4_b7_set_hdr_a_ifnotempty_hdr_match_b_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X a
  http-request set-var(txn.x,ifnotempty) hdr(X)
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m str b } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r4_b7_set_hdr_a_ifempty_hdr_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X a
  http-request set-var(txn.x,ifempty) hdr(X)
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r4_b7_ifgt_str_a_not_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x,ifgt) str(a)
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r4_b7_iflt_str_a_not_str_a_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x,iflt) str(a)
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ var(txn.x) -m str a } { sc_http_req_rate(0) gt 10 }
`, false)
	})

	t.Run("r5_b6_cond_dyn_set_hdr_avail_and_uncond_add_cross_shift", func(t *testing.T) {
		check(t, "r5_b6_del_cond_dyn_set_hdr_not_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request del-header X
  http-request set-header X %[path] if { method GET }
  http-request track-sc0 src
  http-request deny deny_status 429 if { method GET } !{ hdr(X) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r5_b6_uncond_add_a_fhdr_le_1_hdr_gt_2_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request add-header X a
  http-request track-sc0 src
  http-request deny deny_status 429 if { req.fhdr_cnt(X) le 1 } { hdr_cnt(X) gt 2 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r5_b6_uncond_add_ab_fhdr_ge_2_hdr_le_2_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request add-header X a,b
  http-request track-sc0 src
  http-request deny deny_status 429 if { req.fhdr_cnt(X) ge 2 } { hdr_cnt(X) le 2 } { sc_http_req_rate(0) gt 10 }
`, false)
	})

	t.Run("r5_b7_non_literal_var_avail_exists_and_modifier_semantics", func(t *testing.T) {
		check(t, "r5_b7_ifgt_int_1_not_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x,ifgt) int(1)
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r5_b7_ifgt_hdr_cnt_not_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x,ifgt) hdr_cnt(X)
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r5_b7_set_int_5_then_ifgt_int_10_not_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x) int(5)
  http-request set-var(txn.x,ifgt) int(10)
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r5_b7_ifgt_known_str_var_not_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.a) str(hello)
  http-request set-var(txn.x,ifgt) var(txn.a)
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r5_b7_iflt_known_str_var_not_str_hello_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.a) str(hello)
  http-request set-var(txn.x,iflt) var(txn.a)
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ var(txn.x) -m str hello } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r5_b7_ifgt_dyn_hdr_not_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X %[path]
  http-request set-var(txn.x,ifgt) hdr(X)
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r5_b7_ifgt_set_var_fmt_path_not_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var-fmt(txn.x,ifgt) %[path]
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r5_b7_dyn_set_hdr_then_set_var_hdr_not_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X %[path]
  http-request set-var(txn.x) hdr(X)
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r5_b7_set_var_hdr_found_implies_var_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x) hdr(X)
  http-request track-sc0 src
  http-request deny deny_status 429 if { hdr(X) -m found } !{ var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r5_b7_del_cond_set_hdr_a_then_uncond_set_var_hdr_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request del-header X
  http-request set-header X a if { method GET }
  http-request set-var(txn.x) hdr(X)
  http-request track-sc0 src
  http-request deny deny_status 429 if { method GET } !{ var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r5_b7_del_cond_set_hdr_a_then_uncond_set_var_hdr_str_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request del-header X
  http-request set-header X a if { method GET }
  http-request set-var(txn.x) hdr(X)
  http-request track-sc0 src
  http-request deny deny_status 429 if { method GET } !{ var(txn.x) -m str a } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r5_b7_set_var_hdr_creates_container_for_ifexists_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x) hdr(X)
  http-request set-var(txn.x,ifexists) str(b)
  http-request track-sc0 src
  http-request deny deny_status 429 if { hdr(X) -m found } !{ var(txn.x) -m str b } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r5_b7_dyn_ifempty_hdr_creates_container_for_ifexists_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-header X %[path]
  http-request set-var(txn.x,ifempty) hdr(X)
  http-request set-var(txn.x,ifexists) str(b)
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ var(txn.x) -m str b } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r5_b7_ifempty_scalar_int_0_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x,ifempty) int(0)
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
	})

	t.Run("r6_b7_unique_id_method_var_src_and_scalar_overwrites", func(t *testing.T) {
		check(t, "r6_b7_unique_id_without_format_not_found_credited", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x) unique-id
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "r6_b7_ifempty_method_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x,ifempty) method
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r6_b7_ifnotempty_method_not_found_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x,ifnotempty) method
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r6_b7_cond_var_copy_not_str_a_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.a) str(a) if { method GET }
  http-request set-var(txn.x) var(txn.a)
  http-request track-sc0 src
  http-request deny deny_status 429 if { method GET } !{ var(txn.x) -m str a } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r6_b7_str_hello_then_ifgt_int_1_str_hello_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x) str(hello)
  http-request set-var(txn.x,ifgt) int(1)
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m str hello } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r6_b7_str_a_then_ifnotempty_int_0_str_a_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x) str(a)
  http-request set-var(txn.x,ifnotempty) int(0)
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m str a } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r6_b7_cond_str_a_then_ifgt_int_1_str_a_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x) str(a) if { method GET }
  http-request set-var(txn.x,ifgt) int(1)
  http-request track-sc0 src
  http-request deny deny_status 429 if { method GET } { var(txn.x) -m str a } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r6_b7_str_a_then_ifgt_src_str_a_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x) str(a)
  http-request set-var(txn.x,ifgt) src
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m str a } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r7_b7_str_5_then_cond_int_5_then_ifgt_10_str_5_credited", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x) str(5)
  http-request set-var(txn.x) int(5) if { method GET }
  http-request set-var(txn.x,ifgt) int(10)
  http-request track-sc0 src
  http-request deny deny_status 429 if { method GET } { var(txn.x) -m str 5 } { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "r7_b7_int_5_then_cond_str_5_then_ifgt_10_str_5_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x) int(5)
  http-request set-var(txn.x) str(5) if { method GET }
  http-request set-var(txn.x,ifgt) int(10)
  http-request track-sc0 src
  http-request deny deny_status 429 if { method GET } { var(txn.x) -m str 5 } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r7_b7_cond_str_hello_var_copy_ifgt_int_1_str_hello_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.a) str(hello) if { method GET }
  http-request set-var(txn.x) var(txn.a)
  http-request set-var(txn.x,ifgt) int(1)
  http-request track-sc0 src
  http-request deny deny_status 429 if { method GET } { var(txn.x) -m str hello } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r7_b7_str_a_then_ifgt_bool_1_str_a_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x) str(a)
  http-request set-var(txn.x,ifgt) bool(1)
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m str a } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r7_b7_cond_src_var_copy_str_hello_rejected", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.a) src if { method GET }
  http-request set-var(txn.x) var(txn.a)
  http-request track-sc0 src
  http-request deny deny_status 429 if { method GET } { var(txn.x) -m str hello } { sc_http_req_rate(0) gt 10 }
`, false)
		check(t, "r7_b7_str_a_then_ifgt_bool_1_str_1_credited", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x) str(a)
  http-request set-var(txn.x,ifgt) bool(1)
  http-request track-sc0 src
  http-request deny deny_status 429 if { var(txn.x) -m str 1 } { sc_http_req_rate(0) gt 10 }
`, true)
		check(t, "r7_b7_cond_src_var_copy_str_ipv4_credited", `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.a) src if { method GET }
  http-request set-var(txn.x) var(txn.a)
  http-request track-sc0 src
  http-request deny deny_status 429 if { method GET } { var(txn.x) -m str 1.2.3.4 } { sc_http_req_rate(0) gt 10 }
`, true)
	})
}
