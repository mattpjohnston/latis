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

func loop15EdgeHardeningPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = model.PackHardening
	return pol
}

func loop15EdgeCountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if !f.Exempted && f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func TestHardeningEdgeLoop15(t *testing.T) {
	t.Parallel()
	pol := loop15EdgeHardeningPolicy(t)

	t.Run("b5_haproxy_frontend_allow_before_terminal_return_redirect", func(t *testing.T) {
		goodConfigs := map[string]string{
			"repro1_rate_allow_before_rate_return": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { sc_http_req_rate(0) gt 5 }
  http-request return status 404 if { sc_http_req_rate(0) gt 1 }
  default_backend app
`,
			"repro2_path_allow_before_partitioned_return": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { path_beg /api }
  http-request return status 404 if { sc_http_req_rate(0) le 10 }
  http-request return status 404 if { sc_http_req_rate(0) gt 10 }
  default_backend app
`,
			"repro3_path_allow_before_unconditional_return_404": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { path_beg /api }
  http-request return status 404
  default_backend app
`,
			"allow_unless_before_unconditional_return_403": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow unless { path_beg /admin }
  http-request return status 403
  default_backend app
`,
			"gpc0_allow_le_1_fills_return_eq_1_gap": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { sc_gpc0_rate(0) le 1 }
  http-request return status 404 if { sc_gpc0_rate(0) eq 1 }
  default_backend app
`,
			"return_on_unbound_slot_before_track_sc0_is_dead": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request return status 404 if { sc_gpc0_rate(0) gt 10 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  default_backend app
`,
			"path_allow_before_return_with_backend_own_track_sc1": `
backend app
  http-request track-sc1 src table pub
  http-request sc-inc-gpc0(1)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { path_beg /api }
  http-request return status 404
  default_backend app
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop15EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		badConfigs := map[string]string{
			"return_404_before_path_allow": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request return status 404
  http-request allow if { path_beg /api }
  default_backend app
`,
			"shadowed_path_allow_before_return_404": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request return status 404 if { path_beg /api }
  http-request allow if { path_beg /api }
  http-request return status 404
  default_backend app
`,
			"shadowed_unless_allow_before_return_404": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request return status 403 unless { path_beg /admin }
  http-request allow unless { path_beg /admin }
  http-request return status 404
  default_backend app
`,
			"bounded_http_req_rate_allow_before_return_404": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { sc_http_req_rate(0) le 5 }
  http-request return status 404
  default_backend app
`,
			"bounded_gpc0_rate_allow_le_0_before_return_404": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { sc_gpc0_rate(0) le 0 }
  http-request return status 404
  default_backend app
`,
			"bounded_src_gpc0_rate_allow_le_0_before_return_404": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { src_gpc0_rate(pub) le 0 }
  http-request return status 404
  default_backend app
`,
			"gpc0_gap_allow_gt_5_before_return_gt_1": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { sc_gpc0_rate(0) gt 5 }
  http-request return status 404 if { sc_gpc0_rate(0) gt 1 }
  default_backend app
`,
			"return_gpc0_eq_1_before_path_allow_and_return_404": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request return status 404 if { sc_gpc0_rate(0) eq 1 }
  http-request allow if { path_beg /api }
  http-request return status 404
  default_backend app
`,
			"partitioned_return_without_allow": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request return status 404 if { sc_http_req_rate(0) le 10 }
  http-request return status 404 if { sc_http_req_rate(0) gt 10 }
  default_backend app
`,
			"allow_before_track_sc0_then_return_404_unbound_backend_gpc0": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request allow if { path_beg /bypass }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request return status 404
  default_backend app
`,
			"rate_partitioned_return_shadows_path_allow_before_return_404": `
backend app
  http-request sc-inc-gpc0(0)

frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request return status 404 if { path_beg /api } { sc_http_req_rate(0) le 10 }
  http-request return status 404 if { path_beg /api } { sc_http_req_rate(0) gt 10 }
  http-request allow if { path_beg /api }
  http-request return status 404
  default_backend app
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop15EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("b6_haproxy_unless_short_circuits_and_if_branch_shadowing", func(t *testing.T) {
		badConfigs := map[string]string{
			"repro1_return_if_plus_return_unless_before_backend": `
backend app
  http-request sc-inc-gpc0(0)

frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request return status 200 if { path_beg /a }
  http-request return status 200 unless { path_beg /a }
  default_backend app
`,
			"repro2_allow_if_plus_allow_unless_before_gpc_inc": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { path_beg /a }
  http-request allow unless { path_beg /a }
  http-request sc-inc-gpc0(0)
`,
			"repro3_allow_unless_plus_gpc_inc_unless": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow unless { path_beg /a }
  http-request sc-inc-gpc0(0) unless { path_beg /a }
`,
			"repro4_allow_if_tail_shadowing_gpc_inc_if": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { path_beg /a } { sc_gpc0_rate(0) ge 1 }
  http-request sc-inc-gpc0(0) if { path_beg /a }
`,
			"allow_if_eq_1_gap_shadowing_gpc_inc_if": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { path_beg /a } { sc_gpc0_rate(0) eq 1 }
  http-request sc-inc-gpc0(0) if { path_beg /a }
`,
			"multi_clause_unless_plus_if_blocks_uncond_gpc_inc": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow unless { path /a } { method GET } || { path /b }
  http-request allow if { path /a }
  http-request allow if { path /b }
  http-request sc-inc-gpc0(0)
`,
			"allow_unless_blocks_negated_if_gpc_inc": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow unless { path_beg /a }
  http-request sc-inc-gpc0(0) if !{ path_beg /a }
`,
			"compound_split_allow_shadows_gpc_inc_if": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { path_beg /a } { path_beg /b }
  http-request allow if { path_beg /a } !{ path_beg /b }
  http-request sc-inc-gpc0(0) if { path_beg /a }
`,
			"allow_if_plus_allow_unless_blocks_subsequent_deny": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { path_beg /a }
  http-request allow unless { path_beg /a }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"rate_partitioned_eq_1_gap_blocks_gpc_inc": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { sc_gpc0_rate(0) eq 1 } { sc_http_req_rate(0) le 10 }
  http-request allow if { sc_gpc0_rate(0) eq 1 } { sc_http_req_rate(0) gt 10 }
  http-request sc-inc-gpc0(0)
`,
			"backend_allow_if_tail_shadows_backend_gpc_inc_if": `
backend app
  http-request allow if { path_beg /a } { sc_gpc0_rate(0) ge 1 }
  http-request sc-inc-gpc0(0) if { path_beg /a }

frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  default_backend app
`,
		}

		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop15EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 1 LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodConfigs := map[string]string{
			"allow_if_leaves_second_or_branch_live": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { path_beg /a }
  http-request sc-inc-gpc0(0) if { path_beg /a } || { path_beg /b }
`,
			"allow_if_tail_shadows_first_branch_second_branch_live": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { path_beg /a } { sc_gpc0_rate(0) ge 1 }
  http-request sc-inc-gpc0(0) if { path_beg /a } || { path_beg /b }
`,
			"allow_if_eq_1_different_path_leaves_gpc_inc_live": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow if { path_beg /a } { sc_gpc0_rate(0) eq 1 }
  http-request sc-inc-gpc0(0) if { path_beg /b }
`,
			"allow_unless_aligned_with_gpc_inc_if": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow unless { path_beg /a }
  http-request sc-inc-gpc0(0) if { path_beg /a }
`,
			"multi_fetch_acl_with_non_shadowing_allow": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_rate(10s),gpc0_rate(10s)
  acl abusive sc_http_req_rate(0) gt 50
  acl abusive sc_conn_rate(0) gt 10
  http-request track-sc0 src
  http-request allow if { path /health }
  http-request sc-inc-gpc0(0) if abusive
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
			"compound_unless_with_non_shadowing_allow": `
frontend api
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request allow if { path /ready }
  http-request sc-inc-gpc0(0) unless { path /health } { sc_gpc0_rate(0) ge 1 }
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
`,
		}

		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/"+name+".cfg", []byte(cfg), pol, nil)
				if n := loop15EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("HAProxy %s: expected 0 LATIS-HARD-001 and HasWAFOrRateLimit=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("dos_bounds_large_chains_multi_unless_and_sat_budget", func(t *testing.T) {
		t.Run("large_200_allow_allowlist_before_return_404", func(t *testing.T) {
			var sb strings.Builder
			sb.WriteString("backend app\n  http-request sc-inc-gpc0(0)\n\nfrontend pub\n  bind *:80\n")
			sb.WriteString("  stick-table type ip size 100k expire 30s store gpc0_rate(10s)\n")
			sb.WriteString("  http-request track-sc0 src\n")
			sb.WriteString("  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }\n")
			for i := 0; i < 200; i++ {
				fmt.Fprintf(&sb, "  http-request allow if { path_beg /svc%d }\n", i)
			}
			sb.WriteString("  http-request return status 404\n  default_backend app\n")

			start := time.Now()
			fp, _ := scanner.ScanFileBytes("haproxy/dos_200_allow.cfg", []byte(sb.String()), pol, nil)
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Fatalf("200-allow allowlist took %v (want <= 5s)", elapsed)
			}
			if n := loop15EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("200-allow allowlist: expected 0 LATIS-HARD-001 and HasWAF=true, got findings=%+v state=%+v",
					fp.Findings, fp.Hardening)
			}
		})

		t.Run("large_200_conditional_returns_before_backend", func(t *testing.T) {
			var sb strings.Builder
			sb.WriteString("backend app\n  http-request sc-inc-gpc0(0)\n\nfrontend pub\n  bind *:80\n")
			sb.WriteString("  stick-table type ip size 100k expire 30s store gpc0_rate(10s)\n")
			sb.WriteString("  http-request track-sc0 src\n")
			sb.WriteString("  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }\n")
			for i := 0; i < 200; i++ {
				fmt.Fprintf(&sb, "  http-request return status 404 if { path_beg /blocked%d }\n", i)
			}
			sb.WriteString("  default_backend app\n")

			start := time.Now()
			fp, _ := scanner.ScanFileBytes("haproxy/dos_200_return.cfg", []byte(sb.String()), pol, nil)
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Fatalf("200-return chain took %v (want <= 5s)", elapsed)
			}
			if n := loop15EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("200-return chain: expected 0 LATIS-HARD-001 and HasWAF=true, got findings=%+v state=%+v",
					fp.Findings, fp.Hardening)
			}
		})

		t.Run("wide_40_branch_multi_clause_unless_no_blowup", func(t *testing.T) {
			var branches []string
			for i := 0; i < 40; i++ {
				branches = append(branches, fmt.Sprintf("{ path /p%d } { hdr(X-Tag) t%d } { method GET }", i, i))
			}
			cfg := fmt.Sprintf(`
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }
  http-request allow unless %s
  http-request sc-inc-gpc0(0)
`, strings.Join(branches, " || "))

			start := time.Now()
			fp, _ := scanner.ScanFileBytes("haproxy/dos_40_unless.cfg", []byte(cfg), pol, nil)
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Fatalf("40-branch unless took %v (want <= 5s)", elapsed)
			}
			if n := loop15EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("40-branch unless: expected 0 LATIS-HARD-001 and HasWAF=true, got findings=%+v state=%+v",
					fp.Findings, fp.Hardening)
			}
		})

		t.Run("excessive_rate_thresholds_fail_closed_fast", func(t *testing.T) {
			var sb strings.Builder
			sb.WriteString("frontend pub\n  bind *:80\n")
			sb.WriteString("  stick-table type ip size 100k expire 30s store gpc0_rate(10s)\n")
			sb.WriteString("  http-request track-sc0 src\n")
			sb.WriteString("  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }\n")
			for i := 1; i <= 70; i++ {
				fmt.Fprintf(&sb, "  http-request allow if { path_beg /p%d } { sc_gpc0_rate(0) eq %d }\n", i, i)
			}
			sb.WriteString("  http-request sc-inc-gpc0(0)\n")

			start := time.Now()
			fp, _ := scanner.ScanFileBytes("haproxy/dos_70_thresholds.cfg", []byte(sb.String()), pol, nil)
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Fatalf("70-threshold config took %v (want <= 5s)", elapsed)
			}
			if n := loop15EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("70-threshold config: expected fail-closed 1 LATIS-HARD-001 and HasWAF=false, got findings=%+v state=%+v",
					fp.Findings, fp.Hardening)
			}
		})

		t.Run("pigeonhole_sat_bomb_bounded_and_fail_closed", func(t *testing.T) {
			// Pigeonhole principle PHP(7,6): 7 pigeons into 6 holes (UNSAT with exponential DPLL
			// search tree without CDCL). Verifies DPLL step cap stays well below 5s and fails closed.
			const pigeons = 7
			const holes = 6
			var sb strings.Builder
			sb.WriteString("frontend pub\n  bind *:80\n")
			sb.WriteString("  stick-table type ip size 100k expire 30s store gpc0_rate(10s)\n")
			sb.WriteString("  http-request track-sc0 src\n")
			sb.WriteString("  http-request deny deny_status 429 if { sc_gpc0_rate(0) gt 10 }\n")
			// Each pigeon must be in at least one hole: `allow unless { p_i_0 } || ... || { p_i_5 }`.
			for i := 0; i < pigeons; i++ {
				var lits []string
				for h := 0; h < holes; h++ {
					lits = append(lits, fmt.Sprintf("{ path /p%d_%d }", i, h))
				}
				fmt.Fprintf(&sb, "  http-request allow unless %s\n", strings.Join(lits, " || "))
			}
			// No two pigeons in the same hole: `allow if { p_i_h } { p_j_h }`.
			for h := 0; h < holes; h++ {
				for i := 0; i < pigeons; i++ {
					for j := i + 1; j < pigeons; j++ {
						fmt.Fprintf(&sb, "  http-request allow if { path /p%d_%d } { path /p%d_%d }\n", i, h, j, h)
					}
				}
			}
			sb.WriteString("  http-request sc-inc-gpc0(0)\n")

			start := time.Now()
			fp, _ := scanner.ScanFileBytes("haproxy/dos_php_sat_bomb.cfg", []byte(sb.String()), pol, nil)
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Fatalf("PHP(7,6) SAT bomb took %v (want <= 5s)", elapsed)
			}
			if n := loop15EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); n != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("PHP(7,6) SAT bomb: expected fail-closed 1 LATIS-HARD-001 and HasWAF=false, got findings=%+v state=%+v",
					fp.Findings, fp.Hardening)
			}
		})
	})
}
