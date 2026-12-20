package scanner_test

import (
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
}
