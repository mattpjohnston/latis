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

func loop19EdgeHardeningPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = model.PackHardening
	return pol
}

func loop19EdgeCountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if !f.Exempted && f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func loop19MeasureAlloc(t *testing.T, pol policy.Policy, name string, cfg []byte, maxBytes uint64) (model.FilePosture, uint64, time.Duration) {
	t.Helper()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	fp, _ := scanner.ScanFileBytes(name, cfg, pol, nil)
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	delta := after.TotalAlloc - before.TotalAlloc
	t.Logf("%s: TotalAlloc=%.2f MiB, elapsed=%v, HasWAF=%v, findings=%d",
		name, float64(delta)/(1024*1024), elapsed, fp.Hardening.HasWAFOrRateLimit, len(fp.Findings))
	if delta > maxBytes {
		t.Fatalf("%s allocated %.2f MiB (limit %.2f MiB)", name, float64(delta)/(1024*1024), float64(maxBytes)/(1024*1024))
	}
	if elapsed >= 5*time.Second {
		t.Fatalf("%s took %v (limit 5s)", name, elapsed)
	}
	return fp, delta, elapsed
}

func TestHardeningEdgeLoop19(t *testing.T) {
	pol := loop19EdgeHardeningPolicy(t)
	runtime.GC()

	t.Run("b4_haproxy_linear_field_mutation_history", func(t *testing.T) {
		buildHeaderWrites := func(n int) []byte {
			var sb strings.Builder
			sb.WriteString("frontend pub\n")
			sb.WriteString("  bind *:80\n")
			sb.WriteString("  stick-table type ip size 100k expire 30s store http_req_rate(10s)\n")
			sb.WriteString("  http-request track-sc0 src\n")
			for i := 0; i < n; i++ {
				fmt.Fprintf(&sb, "  http-request set-header X-%d value\n", i)
			}
			sb.WriteString("  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
			return []byte(sb.String())
		}

		var prevAlloc uint64
		for _, n := range []int{128, 256, 512, 1024} {
			maxBytes := uint64(25 * 1024 * 1024)
			if n == 1024 {
				maxBytes = 15 * 1024 * 1024
			}
			fp, alloc, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/b4_hdr_%d.cfg", n), buildHeaderWrites(n), maxBytes)
			if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("b4 %d set-header rules: expected valid credit, got findings=%+v state=%+v", n, fp.Findings, fp.Hardening)
			}
			if prevAlloc > 0 && alloc > prevAlloc*3 {
				t.Fatalf("b4 scaling from %d to %d appears super-linear: prev=%.2f MiB cur=%.2f MiB",
					n/2, n, float64(prevAlloc)/(1024*1024), float64(alloc)/(1024*1024))
			}
			prevAlloc = alloc
		}

		// Distinct set-var writes must also scale linearly.
		var varSB strings.Builder
		varSB.WriteString("frontend pub\n")
		varSB.WriteString("  bind *:80\n")
		varSB.WriteString("  stick-table type ip size 100k expire 30s store http_req_rate(10s)\n")
		varSB.WriteString("  http-request track-sc0 src\n")
		for i := 0; i < 1024; i++ {
			fmt.Fprintf(&varSB, "  http-request set-var(txn.v%d) str(val)\n", i)
		}
		varSB.WriteString("  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
		fpVar, _, _ := loop19MeasureAlloc(t, pol, "haproxy/b4_var_1024.cfg", []byte(varSB.String()), 15*1024*1024)
		if got := loop19EdgeCountRule(fpVar.Findings, policy.RuleHardeningWAF); got != 0 || !fpVar.Hardening.HasWAFOrRateLimit {
			t.Fatalf("b4 1024 set-var rules: expected valid credit, got findings=%+v state=%+v", fpVar.Findings, fpVar.Hardening)
		}

		// Exceeding haproxyMaxMutationEntries (16,384) must fail closed deterministically.
		fpOver, _, _ := loop19MeasureAlloc(t, pol, "haproxy/b4_hdr_16500.cfg", buildHeaderWrites(16500), 120*1024*1024)
		if got := loop19EdgeCountRule(fpOver.Findings, policy.RuleHardeningWAF); got != 1 || fpOver.Hardening.HasWAFOrRateLimit {
			t.Fatalf("b4 16500 set-header rules: expected deterministic fail-closed, got findings=%+v state=%+v", fpOver.Findings, fpOver.Hardening)
		}

		// Historical snapshot binary search & wildcard clear semantics.
		histBad := `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request set-header X-Role admin
  http-request deny if { hdr(X-Role) admin }
  http-request set-header X-Role guest
  http-request set-header X-Role other
  http-request deny deny_status 429 if { hdr(X-Role) other } { sc_http_req_rate(0) gt 10 }
`
		fpHistBad, _ := scanner.ScanFileBytes("haproxy/b4_hist_bad.cfg", []byte(histBad), pol, nil)
		if got := loop19EdgeCountRule(fpHistBad.Findings, policy.RuleHardeningWAF); got != 1 || fpHistBad.Hardening.HasWAFOrRateLimit {
			t.Fatalf("b4 historical pre-overwrite deny: expected fail-closed, got findings=%+v state=%+v", fpHistBad.Findings, fpHistBad.Hardening)
		}

		// Wildcard del-header clears subsequent known values while preserving earlier snapshot.
		wildcardGood := `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request set-header X-Role guest
  http-request del-header -m beg X-
  http-request deny deny_status 429 if { hdr(X-Role) admin } { sc_http_req_rate(0) gt 10 }
`
		fpWild, _ := scanner.ScanFileBytes("haproxy/b4_wildcard_clear.cfg", []byte(wildcardGood), pol, nil)
		if got := loop19EdgeCountRule(fpWild.Findings, policy.RuleHardeningWAF); got != 0 || !fpWild.Hardening.HasWAFOrRateLimit {
			t.Fatalf("b4 wildcard clear: expected valid credit, got findings=%+v state=%+v", fpWild.Findings, fpWild.Hardening)
		}
	})

	t.Run("b5_haproxy_interleaved_allow_track_linear_and_section_budget", func(t *testing.T) {
		buildInterleaved := func(n int) []byte {
			var sb strings.Builder
			sb.WriteString("frontend pub\n")
			sb.WriteString("  bind *:80\n")
			sb.WriteString("  stick-table type ip size 100k expire 30s store http_req_rate(10s)\n")
			for i := 0; i < n; i++ {
				fmt.Fprintf(&sb, "  http-request allow if { path_beg /a_%d }\n", i)
				fmt.Fprintf(&sb, "  http-request track-sc0 src if { path_beg /t_%d }\n", i)
			}
			sb.WriteString("  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
			return []byte(sb.String())
		}

		var prevAlloc uint64
		for _, n := range []int{128, 256, 512, 1024} {
			maxBytes := uint64(40 * 1024 * 1024)
			fp, alloc, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/b5_interleaved_%d.cfg", n), buildInterleaved(n), maxBytes)
			if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("b5 %d interleaved pairs: expected valid credit, got findings=%+v state=%+v", n, fp.Findings, fp.Hardening)
			}
			if prevAlloc > 0 && alloc > prevAlloc*3 {
				t.Fatalf("b5 scaling from %d to %d appears super-linear: prev=%.2f MiB cur=%.2f MiB",
					n/2, n, float64(prevAlloc)/(1024*1024), float64(alloc)/(1024*1024))
			}
			prevAlloc = alloc
		}

		// Loop 15 B5: ACL term ordering in multi-atom blockers must be invariant at scale
		// (128 and 512 pairs for both `{ path /t%d } { method GET }` and `{ method GET } { path /t%d }`),
		// while overlapping multi-atom contradictions still fall back to SAT and reject.
		buildOrderedPairs := func(n int, pathFirst, twoAtomTarget bool) []byte {
			var sb strings.Builder
			sb.WriteString("frontend pub\n")
			sb.WriteString("  bind *:80\n")
			sb.WriteString("  stick-table type ip size 100k expire 30s store http_req_rate(10s)\n")
			for i := 0; i < n; i++ {
				if pathFirst {
					fmt.Fprintf(&sb, "  http-request allow if { path /t%d } { method GET }\n", i)
				} else {
					fmt.Fprintf(&sb, "  http-request allow if { method GET } { path /t%d }\n", i)
				}
				if twoAtomTarget {
					fmt.Fprintf(&sb, "  http-request track-sc0 src if { path /t%d } { hdr(X-A) 1 }\n", i)
				} else {
					fmt.Fprintf(&sb, "  http-request track-sc0 src if { path /t%d }\n", i)
				}
			}
			sb.WriteString("  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
			return []byte(sb.String())
		}
		for _, tc := range []struct {
			name          string
			n             int
			pathFirst     bool
			twoAtomTarget bool
			maxBytes      uint64
		}{
			{"path_then_method_128", 128, true, false, 15 * 1024 * 1024},
			{"method_then_path_128", 128, false, false, 15 * 1024 * 1024},
			{"path_then_method_512", 512, true, false, 30 * 1024 * 1024},
			{"method_then_path_512", 512, false, false, 30 * 1024 * 1024},
			{"path_then_method_1024", 1024, true, false, 80 * 1024 * 1024},
			{"method_then_path_1024", 1024, false, false, 80 * 1024 * 1024},
			{"path_then_method_two_atom_target_64", 64, true, true, 15 * 1024 * 1024},
			{"method_then_path_two_atom_target_64", 64, false, true, 15 * 1024 * 1024},
		} {
			fp, _, _ := loop19MeasureAlloc(t, pol, "haproxy/b5_"+tc.name+".cfg", buildOrderedPairs(tc.n, tc.pathFirst, tc.twoAtomTarget), tc.maxBytes)
			if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("b5 %s: expected valid credit, got findings=%+v state=%+v", tc.name, fp.Findings, fp.Hardening)
			}
		}

		// Soundness: overlapping allow + track-sc0 (single-atom and multi-atom in either order)
		// must fall back to SAT and reject unreachable tracker.
		overlapCfgs := map[string]string{
			"single_atom": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request allow if { path_beg /a_0 }
  http-request track-sc0 src if { path_beg /a_0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"multi_atom_same_order": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request allow if { path /t0 } { method GET }
  http-request track-sc0 src if { path /t0 } { method GET }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"multi_atom_reversed_order": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request allow if { path /t0 } { method GET }
  http-request track-sc0 src if { method GET } { path /t0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"multi_atom_superset_target": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request allow if { path /t0 } { method GET }
  http-request track-sc0 src if { path /t0 } { method GET } { hdr(X-A) 1 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"duplicate_blocker_atom": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request allow if { path /t0 } { path /t0 }
  http-request track-sc0 src if { path /t0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
		}
		for name, cfg := range overlapCfgs {
			fpOverlap, _ := scanner.ScanFileBytes("haproxy/b5_overlap_"+name+".cfg", []byte(cfg), pol, nil)
			if got := loop19EdgeCountRule(fpOverlap.Findings, policy.RuleHardeningWAF); got != 1 || fpOverlap.Hardening.HasWAFOrRateLimit {
				t.Fatalf("b5 overlapping allow/track %s: expected rejected, got findings=%+v state=%+v", name, fpOverlap.Findings, fpOverlap.Hardening)
			}
		}

		// Adversarial non-trivial interleaved rules (negated blockers bypass trivial fast path)
		// must hit cumulative sectionPrepWork cap deterministically with bounded memory and fail closed.
		var advSB strings.Builder
		advSB.WriteString("frontend pub\n")
		advSB.WriteString("  bind *:80\n")
		advSB.WriteString("  stick-table type ip size 100k expire 30s store http_req_rate(10s)\n")
		for i := 0; i < 400; i++ {
			fmt.Fprintf(&advSB, "  http-request allow if !{ path_beg /a_%d }\n", i)
			fmt.Fprintf(&advSB, "  http-request track-sc0 src if { path_beg /t_%d }\n", i)
		}
		advSB.WriteString("  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
		fpAdv, _, _ := loop19MeasureAlloc(t, pol, "haproxy/b5_adversarial_section_budget.cfg", []byte(advSB.String()), 50*1024*1024)
		if got := loop19EdgeCountRule(fpAdv.Findings, policy.RuleHardeningWAF); got != 1 || fpAdv.Hardening.HasWAFOrRateLimit {
			t.Fatalf("b5 adversarial section budget: expected fail-closed, got findings=%+v state=%+v", fpAdv.Findings, fpAdv.Hardening)
		}
	})

	t.Run("b6_haproxy_linear_stick_counter_slot_snapshots", func(t *testing.T) {
		buildSlots := func(n int) []byte {
			var sb strings.Builder
			fmt.Fprintf(&sb, "global\n  tune.stick-counters %d\n\n", n)
			sb.WriteString("frontend pub\n")
			sb.WriteString("  bind *:80\n")
			sb.WriteString("  stick-table type ip size 100k expire 30s store http_req_rate(10s)\n")
			for i := 0; i < n; i++ {
				fmt.Fprintf(&sb, "  http-request track-sc%d src\n", i)
			}
			sb.WriteString("  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
			return []byte(sb.String())
		}

		var prevAlloc uint64
		for _, n := range []int{128, 256, 512, 1024} {
			maxBytes := uint64(15 * 1024 * 1024)
			fp, alloc, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/b6_slots_%d.cfg", n), buildSlots(n), maxBytes)
			if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("b6 %d stick-counter slots: expected valid credit, got findings=%+v state=%+v", n, fp.Findings, fp.Hardening)
			}
			if prevAlloc > 0 && alloc > prevAlloc*3 {
				t.Fatalf("b6 scaling from %d to %d appears super-linear: prev=%.2f MiB cur=%.2f MiB",
					n/2, n, float64(prevAlloc)/(1024*1024), float64(alloc)/(1024*1024))
			}
			prevAlloc = alloc
		}

		// Interleaved allow + multi-slot tracks must also avoid O(N^2) slot map cloning.
		var interSlots strings.Builder
		interSlots.WriteString("global\n  tune.stick-counters 512\n\n")
		interSlots.WriteString("frontend pub\n")
		interSlots.WriteString("  bind *:80\n")
		interSlots.WriteString("  stick-table type ip size 100k expire 30s store http_req_rate(10s)\n")
		for i := 0; i < 512; i++ {
			fmt.Fprintf(&interSlots, "  http-request allow if { path /skip_%d }\n", i)
			fmt.Fprintf(&interSlots, "  http-request track-sc%d src if { path /hit_%d }\n", i, i)
		}
		interSlots.WriteString("  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
		fpIS, _, _ := loop19MeasureAlloc(t, pol, "haproxy/b6_interleaved_slots_512.cfg", []byte(interSlots.String()), 20*1024*1024)
		if got := loop19EdgeCountRule(fpIS.Findings, policy.RuleHardeningWAF); got != 0 || !fpIS.Hardening.HasWAFOrRateLimit {
			t.Fatalf("b6 interleaved 512 slots: expected valid credit, got findings=%+v state=%+v", fpIS.Findings, fpIS.Hardening)
		}
	})

	t.Run("b7_haproxy_cond_write_exhaustion_fails_closed", func(t *testing.T) {
		buildCondPathWrites := func(n int) string {
			var sb strings.Builder
			sb.WriteString("frontend pub\n")
			sb.WriteString("  bind *:80\n")
			sb.WriteString("  stick-table type ip size 100k expire 30s store http_req_rate(10s)\n")
			sb.WriteString("  http-request track-sc0 src\n")
			sb.WriteString("  http-request set-path /public\n")
			for i := 0; i < n; i++ {
				sb.WriteString("  http-request set-path /other if { method GET }\n")
			}
			sb.WriteString("  http-request deny deny_status 429 if { path /internal } { sc_http_req_rate(0) gt 10 }\n")
			return sb.String()
		}

		for _, n := range []int{8, 9, 20} {
			cfg := buildCondPathWrites(n)
			fp, _ := scanner.ScanFileBytes(fmt.Sprintf("haproxy/b7_path_%d.cfg", n), []byte(cfg), pol, nil)
			if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("b7 %d conditional set-path writes: expected rejected (1 finding, HasWAF=false), got findings=%+v state=%+v",
					n, fp.Findings, fp.Hardening)
			}
		}

		// Header, var, and method conditional-write exhaustion must also fail closed.
		otherExhausted := map[string]string{
			"hdr_9_cond_writes": func() string {
				var sb strings.Builder
				sb.WriteString("frontend pub\n  bind *:80\n  stick-table type ip size 100k expire 30s store http_req_rate(10s)\n")
				sb.WriteString("  http-request track-sc0 src\n  http-request set-header X-Role guest\n")
				for i := 0; i < 9; i++ {
					sb.WriteString("  http-request set-header X-Role other if { method GET }\n")
				}
				sb.WriteString("  http-request deny deny_status 429 if { hdr(X-Role) admin } { sc_http_req_rate(0) gt 10 }\n")
				return sb.String()
			}(),
			"var_9_cond_writes": func() string {
				var sb strings.Builder
				sb.WriteString("frontend pub\n  bind *:80\n  stick-table type ip size 100k expire 30s store http_req_rate(10s)\n")
				sb.WriteString("  http-request track-sc0 src\n  http-request set-var(txn.role) str(guest)\n")
				for i := 0; i < 9; i++ {
					sb.WriteString("  http-request set-var(txn.role) str(other) if { method GET }\n")
				}
				sb.WriteString("  http-request deny deny_status 429 if { var(txn.role) -m str admin } { sc_http_req_rate(0) gt 10 }\n")
				return sb.String()
			}(),
			"method_9_cond_writes": func() string {
				var sb strings.Builder
				sb.WriteString("frontend pub\n  bind *:80\n  stick-table type ip size 100k expire 30s store http_req_rate(10s)\n")
				sb.WriteString("  http-request track-sc0 src\n  http-request set-method GET\n")
				for i := 0; i < 9; i++ {
					sb.WriteString("  http-request set-method HEAD if { path /x }\n")
				}
				sb.WriteString("  http-request deny deny_status 429 if { method POST } { sc_http_req_rate(0) gt 10 }\n")
				return sb.String()
			}(),
		}
		for name, cfg := range otherExhausted {
			t.Run(name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/b7_"+name+".cfg", []byte(cfg), pol, nil)
				if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("b7 %s: expected rejected, got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
				}
			})
		}

		// Exhausting an unrelated header does not falsely reject a limiter that never inspects it.
		var unrelated strings.Builder
		unrelated.WriteString("frontend pub\n  bind *:80\n  stick-table type ip size 100k expire 30s store http_req_rate(10s)\n")
		unrelated.WriteString("  http-request track-sc0 src\n")
		for i := 0; i < 9; i++ {
			unrelated.WriteString("  http-request set-header X-Noise 1 if { method GET }\n")
		}
		unrelated.WriteString("  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
		fpUnrel, _ := scanner.ScanFileBytes("haproxy/b7_unrelated_hdr.cfg", []byte(unrelated.String()), pol, nil)
		if got := loop19EdgeCountRule(fpUnrel.Findings, policy.RuleHardeningWAF); got != 0 || !fpUnrel.Hardening.HasWAFOrRateLimit {
			t.Fatalf("b7 unrelated header exhaustion: expected valid credit, got findings=%+v state=%+v", fpUnrel.Findings, fpUnrel.Hardening)
		}
	})

	t.Run("b8_haproxy_set_query_preserves_path_identity", func(t *testing.T) {
		badConfigs := map[string]string{
			"repro1_deny_path_then_set_query_then_limiter": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { path /internal }
  http-request set-query a=b
  http-request deny deny_status 429 if { path /internal } { sc_http_req_rate(0) gt 10 }
`,
			"set_path_public_then_set_query_preserves_known_path": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request set-path /public
  http-request set-query a=b
  http-request deny deny_status 429 if { path /internal } { sc_http_req_rate(0) gt 10 }
`,
			"set_path_preserves_query_contradiction": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { query a=b }
  http-request set-path /other
  http-request deny deny_status 429 if { query a=b } { sc_http_req_rate(0) gt 10 }
`,
			"replace_path_without_query_delim_preserves_query_contradiction": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { query -m str a=b }
  http-request replace-path ^/x$ /y
  http-request deny deny_status 429 if { query -m str a=b } { sc_http_req_rate(0) gt 10 }
`,
			"set_path_with_query_sets_known_path_prefix_only_deny_matches": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request set-path /x?a=b
  http-request deny if { path /x }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"set_path_with_query_does_not_include_query_in_known_path": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request set-path /x?a=b
  http-request deny deny_status 429 if { path /x?a=b } { sc_http_req_rate(0) gt 10 }
`,
		}
		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/b8_"+name+".cfg", []byte(cfg), pol, nil)
				if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("b8 %s: expected rejected (1 finding), got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
				}
			})
		}

		goodConfigs := map[string]string{
			"repro2_track_path_set_query_track_path_aliases": `
frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store gpc0_rate(10s)
  http-request track-sc0 path
  http-request set-query a=b
  http-request track-sc1 path
  http-request sc-inc-gpc0(0)
  http-request deny deny_status 429 if { sc_gpc0_rate(1) gt 10 }
`,
			"set_query_bumps_query_epoch_for_query_predicate": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { query a=b }
  http-request set-query a=b
  http-request deny deny_status 429 if { query a=b } { sc_http_req_rate(0) gt 10 }
`,
			"set_query_bumps_combined_url_predicate": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { url /internal?a=b }
  http-request set-query a=b
  http-request deny deny_status 429 if { url /internal?a=b } { sc_http_req_rate(0) gt 10 }
`,
			"set_uri_dynamic_bumps_path_epoch": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { path /internal }
  http-request set-uri %[hdr(X-Next-Uri)]
  http-request deny deny_status 429 if { path /internal } { sc_http_req_rate(0) gt 10 }
`,
			"set_path_with_query_delimiter_bumps_query_epoch": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { query -m str a=b }
  http-request set-path /x?a=b
  http-request deny deny_status 429 if { query -m str a=b } { sc_http_req_rate(0) gt 10 }
`,
			"replace_path_with_query_delimiter_bumps_query_epoch": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { query -m str a=b }
  http-request replace-path ^/x$ /x?a=b
  http-request deny deny_status 429 if { query -m str a=b } { sc_http_req_rate(0) gt 10 }
`,
			"set_path_dynamic_fmt_bumps_query_epoch": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { query -m str a=b }
  http-request set-path /x%[hdr(X-Suffix)]
  http-request deny deny_status 429 if { query -m str a=b } { sc_http_req_rate(0) gt 10 }
`,
			"replace_path_backref_bumps_query_epoch": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny if { query -m str a=b }
  http-request replace-path ^/x/(.*)$ '/y/\1'
  http-request deny deny_status 429 if { query -m str a=b } { sc_http_req_rate(0) gt 10 }
`,
		}
		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/b8_"+name+".cfg", []byte(cfg), pol, nil)
				if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("b8 %s: expected valid credit (0 findings), got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("b14_haproxy_explicit_table_unstored_counter_unavailable", func(t *testing.T) {
		goodConfigs := map[string]string{
			"sc_conn_rate_implicit_table": `
frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_conn_rate(0) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"sc_conn_rate_explicit_self_table": `
frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_conn_rate(0,public) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"src_conn_rate_explicit_self_table": `
frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(public) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"src_conn_rate_explicit_tracked_other_table_unstored": `
backend other_tbl
  stick-table type ip size 100k expire 30s store http_req_rate(10s)

frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request track-sc1 src table other_tbl
  http-request allow if { src_conn_rate(other_tbl) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"sc_conn_rate_explicit_tracked_other_table_unstored": `
backend other_tbl
  stick-table type ip size 100k expire 30s store http_req_rate(10s)

frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request track-sc1 src table other_tbl
  http-request allow if { sc_conn_rate(0,other_tbl) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"src_conn_rate_cond_tracked_other_table_allow": `
backend other_tbl
  stick-table type ip size 100k expire 30s store http_req_rate(10s)

frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request track-sc1 src table other_tbl if { path /seed }
  http-request allow if { src_conn_rate(other_tbl) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"src_conn_rate_cond_tracked_other_table_deny_unless_disjoint": `
backend other_tbl
  stick-table type ip size 100k expire 30s store http_req_rate(10s)

frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request track-sc1 src table other_tbl if { path /seed }
  http-request deny unless { src_conn_rate(other_tbl) eq 0 }
  http-request deny deny_status 429 if { path /api } { sc_http_req_rate(0) gt 10 }
`,
			"named_acl_src_conn_rate_explicit_self_table": `
frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  acl no_conn src_conn_rate(public) eq 0
  http-request track-sc0 src
  http-request allow if no_conn
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
		}
		for name, cfg := range goodConfigs {
			t.Run("good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/b14_"+name+".cfg", []byte(cfg), pol, nil)
				if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("b14 %s: expected reachable (0 findings, HasWAF=true), got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
				}
			})
		}

		badConfigs := map[string]string{
			"src_http_req_rate_explicit_self_table_untracked_still_numeric_zero": `
frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request allow if { src_http_req_rate(public) eq 0 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"deny_unless_sc_conn_rate_explicit_self_table_denies_all": `
frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny unless { sc_conn_rate(0,public) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"deny_unless_src_conn_rate_explicit_self_table_denies_all": `
frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request deny unless { src_conn_rate(public) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"src_conn_rate_empty_alternate_table_returns_zero": `
backend empty
  stick-table type ip size 100k expire 30s store http_req_rate(10s)

frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(empty) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"sc_conn_rate_empty_alternate_table_returns_zero": `
backend empty
  stick-table type ip size 100k expire 30s store http_req_rate(10s)

frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request allow if { sc_conn_rate(0,empty) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"named_acl_src_conn_rate_empty_alternate_table_returns_zero": `
backend empty
  stick-table type ip size 100k expire 30s store http_req_rate(10s)

frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  acl no_conn src_conn_rate(empty) eq 0
  http-request track-sc0 src
  http-request allow if no_conn
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"src_conn_rate_self_table_before_track_returns_zero": `
frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request allow if { src_conn_rate(public) eq 0 }
  http-request track-sc0 src
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"cond_track_self_table_then_deny_unless_src_conn_rate_rejects": `
frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src if { path /seed }
  http-request deny unless { src_conn_rate(public) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"cond_track_other_table_allow_and_deny_unless_contradiction": `
backend other_tbl
  stick-table type ip size 100k expire 30s store http_req_rate(10s)

frontend public
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 src
  http-request track-sc1 src table other_tbl if { path /seed }
  http-request allow if { src_conn_rate(other_tbl) eq 0 }
  http-request deny unless { src_conn_rate(other_tbl) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
		}
		for name, cfg := range badConfigs {
			t.Run("bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/b14_"+name+".cfg", []byte(cfg), pol, nil)
				if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("b14 %s: expected rejected (1 finding, HasWAF=false), got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("nit1_exhaustion_branches_and_incremental_prior_bound", func(t *testing.T) {
		// 1 & 2. Compact fixtures with 200 conditional trackers (numVars << 4096) and repeated
		// slot-rate ACL checks: 350 checks overflow `*prepWork > haproxyMaxSATPrepWork` inside
		// haproxyCollectFetchBreakpoints; 250 checks pass breakpoints and overflow `b.prepWork`
		// inside haproxyCNFBuilder.chargePrep.
		buildSlotRatePrepExhaust := func(numTrackers, numChecks int) []byte {
			var sb strings.Builder
			sb.WriteString("frontend pub\n")
			sb.WriteString("  bind *:80\n")
			sb.WriteString("  stick-table type ip size 100k expire 30s store http_req_rate(10s)\n")
			sb.WriteString("  acl high sc_http_req_rate(0) gt 10\n")
			for i := 0; i < numTrackers; i++ {
				fmt.Fprintf(&sb, "  http-request track-sc0 src if { path /p%d }\n", i)
			}
			sb.WriteString("  http-request deny deny_status 429 if")
			for i := 0; i < numChecks; i++ {
				sb.WriteString(" high")
			}
			sb.WriteByte('\n')
			return []byte(sb.String())
		}

		fpBP, _, _ := loop19MeasureAlloc(t, pol, "haproxy/nit1_breakpoints_prepwork.cfg", buildSlotRatePrepExhaust(200, 350), 25*1024*1024)
		if got := loop19EdgeCountRule(fpBP.Findings, policy.RuleHardeningWAF); got != 1 || fpBP.Hardening.HasWAFOrRateLimit {
			t.Fatalf("nit1 breakpoints prepWork exhaustion: expected fail-closed, got findings=%+v state=%+v", fpBP.Findings, fpBP.Hardening)
		}

		fpCP, _, _ := loop19MeasureAlloc(t, pol, "haproxy/nit1_builder_chargeprep.cfg", buildSlotRatePrepExhaust(200, 250), 25*1024*1024)
		if got := loop19EdgeCountRule(fpCP.Findings, policy.RuleHardeningWAF); got != 1 || fpCP.Hardening.HasWAFOrRateLimit {
			t.Fatalf("nit1 builder chargePrep exhaustion: expected fail-closed, got findings=%+v state=%+v", fpCP.Findings, fpCP.Hardening)
		}

		// 3. Incremental prior-bound evaluation (`evalAnyPriorBound`) with heterogeneous slot-0 bindings.
		priorBoundGood := `
backend t_other
  stick-table type string len 32 size 100k expire 30s store gpc0

frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 str(k0) table t_other if { path /k0 }
  http-request track-sc0 str(k1) table t_other if { path /k1 }
  http-request track-sc0 str(k2) if { path /k2 }
  http-request track-sc0 str(k3) if { path /k3 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`
		fpPBGood, _ := scanner.ScanFileBytes("haproxy/nit1_prior_bound_good.cfg", []byte(priorBoundGood), pol, nil)
		if got := loop19EdgeCountRule(fpPBGood.Findings, policy.RuleHardeningWAF); got != 0 || !fpPBGood.Hardening.HasWAFOrRateLimit {
			t.Fatalf("nit1 evalAnyPriorBound reachable: expected valid credit, got findings=%+v state=%+v", fpPBGood.Findings, fpPBGood.Hardening)
		}

		priorBoundShadowed := `
backend t_other
  stick-table type string len 32 size 100k expire 30s store gpc0

frontend pub
  bind *:80
  stick-table type string len 32 size 100k expire 30s store http_req_rate(10s)
  http-request track-sc0 str(k0) table t_other if { path /k0 }
  http-request track-sc0 str(k1) table t_other if !{ path /k0 }
  http-request track-sc0 str(k2) if { path /k2 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`
		fpPBShadow, _ := scanner.ScanFileBytes("haproxy/nit1_prior_bound_shadowed.cfg", []byte(priorBoundShadowed), pol, nil)
		if got := loop19EdgeCountRule(fpPBShadow.Findings, policy.RuleHardeningWAF); got != 1 || fpPBShadow.Hardening.HasWAFOrRateLimit {
			t.Fatalf("nit1 evalAnyPriorBound shadowed: expected rejected, got findings=%+v state=%+v", fpPBShadow.Findings, fpPBShadow.Hardening)
		}
	})

	t.Run("loop16_b8_set_path_query_prefix_and_b14_shared_table_and_prefix_budget", func(t *testing.T) {
		// B8: literal `set-path /x?a=b` guarantees runtime query is `a=b` or `a=b?...`.
		b8Rejected := map[string]string{
			"impossible_exact_query_c_eq_d": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(5s)
  http-request track-sc0 src
  http-request deny if { query -m str c=d }
  http-request set-path /x?a=b
  http-request deny deny_status 429 if { query -m str c=d } { sc_http_req_rate(0) gt 10 }
`,
			"impossible_adjacent_exact_query_a_eq_b2": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(5s)
  http-request track-sc0 src
  http-request set-path /x?a=b
  http-request deny deny_status 429 if { query -m str a=b2 } { sc_http_req_rate(0) gt 10 }
`,
			"impossible_default_match_query_c_eq_d": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(5s)
  http-request track-sc0 src
  http-request set-path /x?a=b
  http-request deny deny_status 429 if { query c=d } { sc_http_req_rate(0) gt 10 }
`,
			"guaranteed_true_allow_beg_a_eq_b": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(5s)
  http-request track-sc0 src
  http-request set-path /x?a=b
  http-request allow if { query -m beg a=b }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
		}
		for name, cfg := range b8Rejected {
			t.Run("b8_bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/l16_"+name+".cfg", []byte(cfg), pol, nil)
				if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("b8 %s: expected rejected (1 finding, HasWAF=false), got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
				}
			})
		}

		b8Credited := map[string]string{
			"feasible_exact_a_eq_b": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(5s)
  http-request track-sc0 src
  http-request deny if { query -m str a=b }
  http-request set-path /x?a=b
  http-request deny deny_status 429 if { query -m str a=b } { sc_http_req_rate(0) gt 10 }
`,
			"feasible_retained_suffix_a_eq_b_q_x": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(5s)
  http-request track-sc0 src
  http-request set-path /x?a=b
  http-request deny deny_status 429 if { query -m str a=b?x=1 } { sc_http_req_rate(0) gt 10 }
`,
			"subsequent_set_query_clears_prefix": `
frontend pub
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(5s)
  http-request track-sc0 src
  http-request set-path /x?a=b
  http-request set-query c=d
  http-request deny deny_status 429 if { query -m str c=d } { sc_http_req_rate(0) gt 10 }
`,
		}
		for name, cfg := range b8Credited {
			t.Run("b8_good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/l16_"+name+".cfg", []byte(cfg), pol, nil)
				if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("b8 %s: expected credited (0 findings, HasWAF=true), got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
				}
			})
		}

		// B14 (prefix budget): 256, 350, and 512 conditional track-sc0 rules before
		// `allow if { src_conn_rate(shop) eq 0 }` must not exhaust SAT prep budget.
		for _, n := range []int{256, 350, 512} {
			t.Run(fmt.Sprintf("b14_prefix_budget_%d", n), func(t *testing.T) {
				var sb strings.Builder
				sb.WriteString("frontend shop\n")
				sb.WriteString("  bind *:80\n")
				sb.WriteString("  stick-table type ip size 100k expire 30s store http_req_rate(5s)\n")
				for i := 0; i < n; i++ {
					fmt.Fprintf(&sb, "  http-request track-sc0 src if { path /item%d }\n", i)
				}
				sb.WriteString("  http-request allow if { src_conn_rate(shop) eq 0 }\n")
				sb.WriteString("  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
				fp, _ := scanner.ScanFileBytes(fmt.Sprintf("haproxy/l16_prefix_%d.cfg", n), []byte(sb.String()), pol, nil)
				if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("b14 prefix n=%d: expected credited (0 findings, HasWAF=true), got findings=%+v state=%+v", n, fp.Findings, fp.Hardening)
				}
			})
		}

		// B14 (shared stick-table across frontends): another frontend writing to `spare`
		// makes `spare` conditionally populated in both declaration orders and for both
		// `src_conn_rate(spare)` and `sc_conn_rate(0,spare)`.
		sharedGood := map[string]string{
			"seed_before_shop_src_conn_rate": `
backend spare
  stick-table type ip size 100k expire 30s store http_req_rate(5s)

frontend seed
  bind 127.0.0.1:8081
  http-request track-sc0 src table spare

frontend shop
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(spare) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			"shop_before_seed_src_conn_rate": `
frontend shop
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(spare) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }

frontend seed
  bind 127.0.0.1:8081
  http-request track-sc0 src table spare

backend spare
  stick-table type ip size 100k expire 30s store http_req_rate(5s)
`,
			"shop_before_seed_sc_conn_rate": `
frontend shop
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { sc_conn_rate(0,spare) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }

frontend seed
  bind 127.0.0.1:8081
  http-request track-sc0 src table spare

backend spare
  stick-table type ip size 100k expire 30s store http_req_rate(5s)
`,
			"seed_via_routed_backend": `
backend spare
  stick-table type ip size 100k expire 30s store http_req_rate(5s)

backend seed_be
  http-request track-sc0 src table spare

frontend seed
  bind 127.0.0.1:8081
  default_backend seed_be

frontend shop
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(spare) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
		}
		for name, cfg := range sharedGood {
			t.Run("b14_shared_good_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/l16_shared_"+name+".cfg", []byte(cfg), pol, nil)
				if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("b14 shared %s: expected credited (0 findings, HasWAF=true), got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
				}
			})
		}

		sharedBad := map[string]string{
			"dead_seed_cannot_populate_spare": `
backend spare
  stick-table type ip size 100k expire 30s store http_req_rate(5s)

frontend seed
  bind 127.0.0.1:8081
  http-request deny
  http-request track-sc0 src table spare

frontend shop
  bind *:80
  stick-table type ip size 100k expire 30s store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(spare) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
		}
		for name, cfg := range sharedBad {
			t.Run("b14_shared_bad_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/l16_shared_"+name+".cfg", []byte(cfg), pol, nil)
				if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 1 || fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("b14 shared %s: expected rejected (1 finding, HasWAF=false), got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("loop17_b14_unreachable_external_writers_and_linear_alloc", func(t *testing.T) {
		const shopAndSpare = `
backend spare
  stick-table type ip size 50k expire 1m store http_req_rate(5s)

backend fill
  http-request track-sc0 src table spare

backend other_be
  server s1 127.0.0.1:9999

frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(spare) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`
		unreachableSeeds := map[string]string{
			"denied_frontend_routing_to_writer": `
frontend seed
  bind 127.0.0.1:8088
  http-request deny
  default_backend fill
`,
			"shadowed_use_backend_before_default_backend": `
frontend seed
  bind 127.0.0.1:8088
  use_backend other_be
  default_backend fill
`,
			"prior_uncond_local_track_sc0_occupies_slot": `
frontend seed
  bind 127.0.0.1:8088
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src
  http-request track-sc0 src table spare
`,
			"direct_writer_contradictory_exact_paths": `
frontend seed
  bind 127.0.0.1:8088
  http-request track-sc0 src table spare if { path /a } { path /b }
`,
			"backend_route_contradictory_exact_paths": `
frontend seed
  bind 127.0.0.1:8088
  use_backend fill if { path /a } { path /b }
`,
			"cross_rule_frontend_route_backend_contradiction": `
backend fill_b
  http-request track-sc0 src table spare if { path /b }

frontend seed
  bind 127.0.0.1:8088
  use_backend fill_b if { path /a }
`,
			"tcp_connection_reject_before_http_track": `
frontend seed
  bind 127.0.0.1:8088
  tcp-request connection reject
  http-request track-sc0 src table spare
`,
		}
		for name, seed := range unreachableSeeds {
			t.Run("reject_"+name, func(t *testing.T) {
				for _, order := range []struct {
					label string
					cfg   string
				}{
					{"seed_after_shop", shopAndSpare + seed},
					{"seed_before_shop", seed + shopAndSpare},
					{"sc_conn_rate", strings.Replace(shopAndSpare+seed, "src_conn_rate(spare)", "sc_conn_rate(0,spare)", 1)},
				} {
					fp, _ := scanner.ScanFileBytes("haproxy/l17_"+name+"_"+order.label+".cfg", []byte(order.cfg), pol, nil)
					if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 1 || fp.Hardening.HasWAFOrRateLimit {
						t.Fatalf("l17 %s (%s): expected rejected (1 finding, HasWAF=false), got findings=%+v state=%+v", name, order.label, fp.Findings, fp.Hardening)
					}
				}
			})
		}

		// Reachable controls must still receive credit.
		reachableSeeds := map[string]string{
			"reachable_direct_overlapping_paths": `
frontend seed
  bind 127.0.0.1:8088
  http-request track-sc0 src table spare if { path /a /b } { path /b /c }
`,
			"reachable_routed_writer": `
frontend seed
  bind 127.0.0.1:8088
  use_backend fill if { path /a }
`,
		}
		for name, seed := range reachableSeeds {
			t.Run("credit_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/l17_"+name+".cfg", []byte(shopAndSpare+seed), pol, nil)
				if got := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF); got != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("l17 %s: expected credited (0 findings, HasWAF=true), got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
				}
			})
		}

		// B14 (lazy external lookup): 256 -> 512 independent public frontends must scale linearly
		// without copying a per-frontend external writer map.
		buildIndependentFrontends := func(n int) []byte {
			var sb strings.Builder
			for i := 0; i < n; i++ {
				fmt.Fprintf(&sb, "frontend shop%d\n  bind *:%d\n  stick-table type ip size 100k expire 30s store http_req_rate(5s)\n  http-request track-sc0 src\n  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n", i, 2000+i)
			}
			return []byte(sb.String())
		}
		_, _, _ = loop19MeasureAlloc(t, pol, "haproxy/l17_fe_warm.cfg", buildIndependentFrontends(64), 30*1024*1024)
		fp256, alloc256, _ := loop19MeasureAlloc(t, pol, "haproxy/l17_fe_256.cfg", buildIndependentFrontends(256), 60*1024*1024)
		if !fp256.Hardening.HasWAFOrRateLimit || loop19EdgeCountRule(fp256.Findings, policy.RuleHardeningWAF) != 0 {
			t.Fatalf("l17 independent frontends n=256: expected credit, got findings=%+v", fp256.Findings)
		}
		fp512, alloc512, _ := loop19MeasureAlloc(t, pol, "haproxy/l17_fe_512.cfg", buildIndependentFrontends(512), 120*1024*1024)
		if !fp512.Hardening.HasWAFOrRateLimit || loop19EdgeCountRule(fp512.Findings, policy.RuleHardeningWAF) != 0 {
			t.Fatalf("l17 independent frontends n=512: expected credit, got findings=%+v", fp512.Findings)
		}
		if alloc256 > 0 {
			ratio := float64(alloc512) / float64(alloc256)
			t.Logf("l17 independent frontends alloc: n=256 %.2f MiB -> n=512 %.2f MiB (ratio=%.2fx)",
				float64(alloc256)/(1<<20), float64(alloc512)/(1<<20), ratio)
			if ratio > 2.6 {
				t.Fatalf("l17 independent frontends allocation grew super-linearly: %.2fx (%.2f -> %.2f MiB)",
					ratio, float64(alloc256)/(1<<20), float64(alloc512)/(1<<20))
			}
		}

		// B8 (zero-alloc query prefix matching): large uppercase prefix + 1,024 impossible `-i` rules
		// must stay tightly bounded in allocation.
		buildQueryPrefixStress := func(n int) []byte {
			var sb strings.Builder
			sb.WriteString("frontend pub\n  bind *:80\n  stick-table type ip size 100k expire 30s store http_req_rate(5s)\n")
			sb.WriteString("  http-request track-sc0 src\n")
			sb.WriteString("  http-request set-path /x?")
			sb.WriteString(strings.Repeat("A", 4*n))
			sb.WriteByte('\n')
			for i := 0; i < n; i++ {
				fmt.Fprintf(&sb, "  http-request allow if { query -i -m str x=%d }\n", i)
			}
			sb.WriteString("  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
			return []byte(sb.String())
		}
		fpQ512, allocQ512, _ := loop19MeasureAlloc(t, pol, "haproxy/l17_q_512.cfg", buildQueryPrefixStress(512), 40*1024*1024)
		if !fpQ512.Hardening.HasWAFOrRateLimit || loop19EdgeCountRule(fpQ512.Findings, policy.RuleHardeningWAF) != 0 {
			t.Fatalf("l17 query prefix stress n=512: expected credit, got findings=%+v", fpQ512.Findings)
		}
		fpQ1024, allocQ1024, _ := loop19MeasureAlloc(t, pol, "haproxy/l17_q_1024.cfg", buildQueryPrefixStress(1024), 80*1024*1024)
		if !fpQ1024.Hardening.HasWAFOrRateLimit || loop19EdgeCountRule(fpQ1024.Findings, policy.RuleHardeningWAF) != 0 {
			t.Fatalf("l17 query prefix stress n=1024: expected credit, got findings=%+v", fpQ1024.Findings)
		}
		if allocQ512 > 0 {
			ratio := float64(allocQ1024) / float64(allocQ512)
			t.Logf("l17 query prefix alloc: n=512 %.2f MiB -> n=1024 %.2f MiB (ratio=%.2fx)",
				float64(allocQ512)/(1<<20), float64(allocQ1024)/(1<<20), ratio)
			if ratio > 2.8 {
				t.Fatalf("l17 query prefix allocation grew super-linearly: %.2fx (%.2f -> %.2f MiB)",
					ratio, float64(allocQ512)/(1<<20), float64(allocQ1024)/(1<<20))
			}
		}
	})

	t.Run("loop18_b14_stick_conditions_fixedpoint_dynamic_backend_and_shared_alloc", func(t *testing.T) {
		// 1. Stick-store directives must respect their own `if`/`unless` conditions and routing path.
		stickCases := []struct {
			name string
			cfg  string
			want bool
		}{
			{
				name: "backend_stick_if_FALSE_rejected",
				want: false,
				cfg: `
backend spare
  stick-table type ip size 50k expire 1m store http_req_rate(5s)

frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(spare) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
  use_backend worker if { path /a }

backend worker
  stick store-request src table spare if FALSE
  server one 127.0.0.1:9001
`,
			},
			{
				name: "backend_stick_path_b_behind_route_a_rejected",
				want: false,
				cfg: `
backend spare
  stick-table type ip size 50k expire 1m store http_req_rate(5s)

frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(spare) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
  use_backend worker if { path /a }

backend worker
  stick store-request src table spare if { path /b }
  server one 127.0.0.1:9001
`,
			},
			{
				name: "listen_stick_if_FALSE_rejected",
				want: false,
				cfg: `
backend spare
  stick-table type ip size 50k expire 1m store http_req_rate(5s)

listen shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(spare) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
  stick store-request src table spare if FALSE
  server one 127.0.0.1:9001
`,
			},
			{
				name: "backend_stick_path_a_behind_route_a_credited",
				want: true,
				cfg: `
backend spare
  stick-table type ip size 50k expire 1m store http_req_rate(5s)

frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(spare) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
  use_backend worker if { path /a }

backend worker
  stick store-request src table spare if { path /a }
  server one 127.0.0.1:9001
`,
			},
			{
				name: "backend_stick_unconditional_credited",
				want: true,
				cfg: `
backend spare
  stick-table type ip size 50k expire 1m store http_req_rate(5s)

frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(spare) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
  use_backend worker if { path /a }

backend worker
  stick store-request src table spare
  server one 127.0.0.1:9001
`,
			},
		}
		for _, tc := range stickCases {
			t.Run("stick_"+tc.name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/l18_"+tc.name+".cfg", []byte(tc.cfg), pol, nil)
				wantFindings := 1
				if tc.want {
					wantFindings = 0
				}
				gotFindings := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF)
				if fp.Hardening.HasWAFOrRateLimit != tc.want || gotFindings != wantFindings {
					t.Fatalf("stick %s: got HasWAF=%v findings=%d, want HasWAF=%v findings=%d (all=%+v)",
						tc.name, fp.Hardening.HasWAFOrRateLimit, gotFindings, tc.want, wantFindings, fp.Findings)
				}
			})
		}

		// 2. Recursive external writer verification must not cache incomplete negative results.
		const recursiveTables = `
backend ta
  stick-table type ip size 50k expire 1m store http_req_rate(5s)

backend tb
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
`
		const seedAndSecond = `
frontend seed
  bind 127.0.0.1:8090
  http-request track-sc0 src table ta
  http-request track-sc1 src table ta unless { src_conn_rate(tb) eq 0 }

frontend second
  bind 127.0.0.1:8091
  http-request track-sc0 src table tb unless { src_conn_rate(ta) eq 0 }
`
		const shopTAThenTB = `
frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(ta) eq 0 }
  http-request allow if { src_conn_rate(tb) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`
		const shopTBThenTA = `
frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(tb) eq 0 }
  http-request allow if { src_conn_rate(ta) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`
		for _, tc := range []struct {
			name string
			cfg  string
		}{
			{"ta_then_tb", recursiveTables + seedAndSecond + shopTAThenTB},
			{"tb_then_ta", recursiveTables + seedAndSecond + shopTBThenTA},
			{"ta_then_tb_sc_conn_rate", strings.ReplaceAll(recursiveTables+seedAndSecond+shopTAThenTB, "src_conn_rate(", "sc_conn_rate(0,")},
		} {
			t.Run("recursive_credit_"+tc.name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/l18_rec_"+tc.name+".cfg", []byte(tc.cfg), pol, nil)
				if !fp.Hardening.HasWAFOrRateLimit || loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF) != 0 {
					t.Fatalf("recursive %s: expected credited, got findings=%+v state=%+v", tc.name, fp.Findings, fp.Hardening)
				}
			})
		}

		// Unseeded mutual cycle must still fail closed.
		const unseededCycle = recursiveTables + `
frontend seed
  bind 127.0.0.1:8090
  http-request track-sc0 src table ta unless { src_conn_rate(tb) eq 0 }

frontend second
  bind 127.0.0.1:8091
  http-request track-sc0 src table tb unless { src_conn_rate(ta) eq 0 }
` + shopTAThenTB
		fpCycle, _ := scanner.ScanFileBytes("haproxy/l18_unseeded_cycle.cfg", []byte(unseededCycle), pol, nil)
		if fpCycle.Hardening.HasWAFOrRateLimit || loop19EdgeCountRule(fpCycle.Findings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("unseeded mutual cycle: expected rejected, got findings=%+v state=%+v", fpCycle.Findings, fpCycle.Hardening)
		}

		// 3. Dynamic `use_backend` writers (`%[str(fill)]` and `%[req.hdr(X-Pool)]`).
		const dynBase = `
backend spare
  stick-table type ip size 50k expire 1m store http_req_rate(5s)

backend fill
  http-request track-sc0 src table spare

backend other_be
  server s1 127.0.0.1:9999

frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(spare) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`
		for _, tc := range []struct {
			name string
			seed string
			want bool
		}{
			{"const_str_fill", "\nfrontend seed\n  bind 127.0.0.1:8090\n  use_backend %[str(fill)]\n", true},
			{"dynamic_hdr_pool", "\nfrontend seed\n  bind 127.0.0.1:8090\n  use_backend %[req.hdr(X-Pool)]\n", true},
			{"denied_dynamic_hdr_pool", "\nfrontend seed\n  bind 127.0.0.1:8090\n  http-request deny\n  use_backend %[req.hdr(X-Pool)]\n", false},
			{"const_str_other_shadows_fill", "\nfrontend seed\n  bind 127.0.0.1:8090\n  use_backend %[str(other_be)]\n  default_backend fill\n", false},
			{"mismatched_prefix_dynamic", "\nfrontend seed\n  bind 127.0.0.1:8090\n  use_backend bk_%[req.hdr(X-Pool)]\n", false},
			{"dynamic_contradictory_cond", "\nfrontend seed\n  bind 127.0.0.1:8090\n  use_backend %[req.hdr(X-Pool)] if { path /a } { path /b }\n", false},
		} {
			t.Run("dynamic_"+tc.name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/l18_dyn_"+tc.name+".cfg", []byte(dynBase+tc.seed), pol, nil)
				wantFindings := 1
				if tc.want {
					wantFindings = 0
				}
				gotFindings := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF)
				if fp.Hardening.HasWAFOrRateLimit != tc.want || gotFindings != wantFindings {
					t.Fatalf("dynamic %s: got HasWAF=%v findings=%d, want HasWAF=%v findings=%d (all=%+v)",
						tc.name, fp.Hardening.HasWAFOrRateLimit, gotFindings, tc.want, wantFindings, fp.Findings)
				}
			})
		}

		// 4. Shared backend quadratic allocation: 1,024 loopback frontends routing to a single
		// backend with 1,024 set-header rules + dead writer must stay tightly bounded.
		buildSharedBackendStress := func(n int, conditionalDead bool) []byte {
			var sb strings.Builder
			sb.WriteString("backend spare\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n")
			sb.WriteString("frontend shop\n  bind *:8080\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n")
			sb.WriteString("  http-request track-sc0 src\n  http-request allow if { src_conn_rate(spare) eq 0 }\n")
			sb.WriteString("  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
			for i := 0; i < n; i++ {
				fmt.Fprintf(&sb, "frontend seed%d\n  bind 127.0.0.1:%d\n  default_backend fill\n", i, 4000+i)
			}
			sb.WriteString("backend fill\n")
			for i := 0; i < n; i++ {
				fmt.Fprintf(&sb, "  http-request set-header X-Tag-%d ok\n", i)
			}
			if conditionalDead {
				sb.WriteString("  http-request deny if { path /a }\n  http-request track-sc0 src table spare if { path /a }\n")
			} else {
				sb.WriteString("  http-request deny\n  http-request track-sc0 src table spare\n")
			}
			return []byte(sb.String())
		}
		fpSharedUncond, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l18_shared_uncond_1024.cfg", buildSharedBackendStress(1024, false), 15*1024*1024)
		if fpSharedUncond.Hardening.HasWAFOrRateLimit || loop19EdgeCountRule(fpSharedUncond.Findings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("shared backend uncond dead 1024: expected rejected, got findings=%+v", fpSharedUncond.Findings)
		}
		fpSharedCond, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l18_shared_cond_512.cfg", buildSharedBackendStress(512, true), 15*1024*1024)
		if fpSharedCond.Hardening.HasWAFOrRateLimit || loop19EdgeCountRule(fpSharedCond.Findings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("shared backend cond dead 512: expected rejected, got findings=%+v", fpSharedCond.Findings)
		}

		// 5. Nit: bounded/deduped exact-string branch exclusion avoids quadratic CPU.
		var conjSB strings.Builder
		conjSB.WriteString("frontend pub\n  bind *:80\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n")
		conjSB.WriteString("  http-request track-sc0 src if")
		for i := 0; i < 2048; i++ {
			conjSB.WriteString(" { path /x }")
		}
		conjSB.WriteString("\n  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
		fpConj, _, elapsedConj := loop19MeasureAlloc(t, pol, "haproxy/l18_conj_2048.cfg", []byte(conjSB.String()), 30*1024*1024)
		if !fpConj.Hardening.HasWAFOrRateLimit || loop19EdgeCountRule(fpConj.Findings, policy.RuleHardeningWAF) != 0 {
			t.Fatalf("repeated conjunction 2048: expected credited, got findings=%+v", fpConj.Findings)
		}
		if elapsedConj > 2*time.Second {
			t.Fatalf("repeated conjunction 2048 took too long: %v", elapsedConj)
		}
	})

	t.Run("loop19_exact_str_dynamic_values_cycle_budget_and_dyn_fanout", func(t *testing.T) {
		assertCredit := func(t *testing.T, name string, fp model.FilePosture, want bool) {
			t.Helper()
			wantFindings := 1
			if want {
				wantFindings = 0
			}
			gotFindings := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF)
			if fp.Hardening.HasWAFOrRateLimit != want || gotFindings != wantFindings {
				t.Fatalf("%s: got HasWAF=%v findings=%d, want HasWAF=%v findings=%d (all=%+v)",
					name, fp.Hardening.HasWAFOrRateLimit, gotFindings, want, wantFindings, fp.Findings)
			}
		}

		// 1. Exact-string comparison boundaries (9+ patterns, 16+ predicates, cross-rule CNF, mixed CS/CI, large disjoint lists).
		exactCases := []struct {
			name string
			cfg  string
			want bool
		}{
			{
				name: "eight_patterns_disjoint_y_reject",
				want: false,
				cfg: `defaults
  mode http
frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src if { path /x0 /x1 /x2 /x3 /x4 /x5 /x6 /x7 } { path /y }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			},
			{
				name: "nine_patterns_disjoint_y_reject",
				want: false,
				cfg: `defaults
  mode http
frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src if { path /x0 /x1 /x2 /x3 /x4 /x5 /x6 /x7 /x8 } { path /y }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			},
			{
				name: "nine_patterns_overlapping_x1_credit",
				want: true,
				cfg: `defaults
  mode http
frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src if { path /x0 /x1 /x2 /x3 /x4 /x5 /x6 /x7 /x8 } { path /x1 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			},
			{
				name: "sixteen_compat_preds_then_disjoint_y_reject",
				want: false,
				cfg: func() string {
					var sb strings.Builder
					sb.WriteString("defaults\n  mode http\nfrontend shop\n  bind *:8080\n")
					sb.WriteString("  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n")
					sb.WriteString("  http-request track-sc0 src if")
					for i := 0; i < 16; i++ {
						fmt.Fprintf(&sb, " { path /x /x%d }", i)
					}
					sb.WriteString(" { path /y }\n  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
					return sb.String()
				}(),
			},
			{
				name: "cross_rule_nine_patterns_disjoint_y_reject",
				want: false,
				cfg: `backend spare
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(spare) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
frontend seed
  bind 127.0.0.1:8090
  use_backend worker if { path /x0 /x1 /x2 /x3 /x4 /x5 /x6 /x7 /x8 }
backend worker
  http-request track-sc0 src table spare if { path /y }
  server one 127.0.0.1:9001
`,
			},
			{
				name: "cross_rule_nine_patterns_overlap_x1_credit",
				want: true,
				cfg: `backend spare
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(spare) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
frontend seed
  bind 127.0.0.1:8090
  use_backend worker if { path /x0 /x1 /x2 /x3 /x4 /x5 /x6 /x7 /x8 }
backend worker
  http-request track-sc0 src table spare if { path /x1 }
  server one 127.0.0.1:9001
`,
			},
			{
				name: "mixed_cs_ci_nine_patterns_disjoint_reject",
				want: false,
				cfg: `frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src if { path /A0 /A1 /A2 /A3 /A4 /A5 /A6 /A7 /A8 } { path -i /y }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			},
			{
				name: "mixed_cs_ci_nine_patterns_overlap_credit",
				want: true,
				cfg: `frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src if { path /A0 /A1 /A2 /A3 /A4 /A5 /A6 /A7 /A8 } { path -i /a1 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`,
			},
		}
		for _, tc := range exactCases {
			t.Run("exact_"+tc.name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/l19_"+tc.name+".cfg", []byte(tc.cfg), pol, nil)
				assertCredit(t, tc.name, fp, tc.want)
			})
		}

		// Large disjoint pattern lists must reject accurately in linear time.
		for _, n := range []int{512, 2048} {
			var sb strings.Builder
			sb.WriteString("frontend shop\n  bind *:8080\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n")
			sb.WriteString("  http-request track-sc0 src if { path")
			for i := 0; i < n; i++ {
				fmt.Fprintf(&sb, " /x%d", i)
			}
			sb.WriteString(" } { path")
			for i := 0; i < n; i++ {
				fmt.Fprintf(&sb, " /y%d", i)
			}
			sb.WriteString(" }\n  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
			fpDisj, _, elapsedDisj := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/l19_disjoint_%d.cfg", n), []byte(sb.String()), 25*1024*1024)
			assertCredit(t, fmt.Sprintf("disjoint_large_%d", n), fpDisj, false)
			if elapsedDisj > 2*time.Second {
				t.Fatalf("disjoint large %d took too long: %v", n, elapsedDisj)
			}
		}

		// 2. Dynamic backend expressions with provably fixed values must reject unreachable writers.
		const l19Consumer = `defaults
  mode http
backend spare
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(spare) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`
		dynValCases := []struct {
			name string
			tail string
			want bool
		}{
			{
				name: "hdr_set_other_reject",
				want: false,
				tail: `frontend seed
  bind 127.0.0.1:8090
  http-request set-header X-Pool other
  use_backend %[req.hdr(X-Pool)]
backend other
  server one 127.0.0.1:9001
backend fill
  http-request track-sc0 src table spare
  server two 127.0.0.1:9002
`,
			},
			{
				name: "hdr_set_other_shadows_default_fill_reject",
				want: false,
				tail: `frontend seed
  bind 127.0.0.1:8090
  http-request set-header X-Pool other
  use_backend %[req.hdr(X-Pool)]
  default_backend fill
backend other
  server one 127.0.0.1:9001
backend fill
  http-request track-sc0 src table spare
  server two 127.0.0.1:9002
`,
			},
			{
				name: "hdr_cond_both_branches_other_reject",
				want: false,
				tail: `frontend seed
  bind 127.0.0.1:8090
  http-request set-header X-Pool other if { method GET }
  http-request set-header X-Pool other unless { method GET }
  use_backend %[req.hdr(X-Pool)]
backend other
  server one 127.0.0.1:9001
backend fill
  http-request track-sc0 src table spare
  server two 127.0.0.1:9002
`,
			},
			{
				name: "str_other_suffix_pool_reject",
				want: false,
				tail: `frontend seed
  bind 127.0.0.1:8090
  use_backend %[str(other)]_pool
backend other_pool
  server one 127.0.0.1:9001
backend fill_pool
  http-request track-sc0 src table spare
  server two 127.0.0.1:9002
`,
			},
			{
				name: "str_concat_other_reject",
				want: false,
				tail: `frontend seed
  bind 127.0.0.1:8090
  use_backend %[str(oth)]%[str(er)]
backend other
  server one 127.0.0.1:9001
backend fill
  http-request track-sc0 src table spare
  server two 127.0.0.1:9002
`,
			},
			{
				name: "hdr_set_fill_credit",
				want: true,
				tail: `frontend seed
  bind 127.0.0.1:8090
  http-request set-header X-Pool fill
  use_backend %[req.hdr(X-Pool)]
backend other
  server one 127.0.0.1:9001
backend fill
  http-request track-sc0 src table spare
  server two 127.0.0.1:9002
`,
			},
			{
				name: "str_fill_suffix_pool_credit",
				want: true,
				tail: `frontend seed
  bind 127.0.0.1:8090
  use_backend %[str(fill)]_pool
backend other_pool
  server one 127.0.0.1:9001
backend fill_pool
  http-request track-sc0 src table spare
  server two 127.0.0.1:9002
`,
			},
		}
		for _, tc := range dynValCases {
			t.Run("dynval_"+tc.name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/l19_"+tc.name+".cfg", []byte(l19Consumer+tc.tail), pol, nil)
				assertCredit(t, tc.name, fp, tc.want)
				fpSC, _ := scanner.ScanFileBytes("haproxy/l19_sc_"+tc.name+".cfg",
					[]byte(strings.ReplaceAll(l19Consumer, "src_conn_rate(spare)", "sc_conn_rate(0,spare)")+tc.tail), pol, nil)
				assertCredit(t, tc.name+"_sc", fpSC, tc.want)
			})
		}

		// 3. Recursive unseeded cyclic dependency graph must not re-traverse exponentially.
		buildCyclicPairs := func(pairs int) string {
			var sb strings.Builder
			sb.WriteString("defaults\n  mode http\n")
			sb.WriteString("backend ta\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n")
			sb.WriteString("backend tb\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n")
			for i := 0; i < pairs; i++ {
				fmt.Fprintf(&sb, "frontend seed%02d\n  bind 127.0.0.1:%d\n  http-request track-sc0 src table ta unless { src_conn_rate(tb) eq 0 }\n", i*2, 4000+i*2)
				fmt.Fprintf(&sb, "frontend seed%02d\n  bind 127.0.0.1:%d\n  http-request track-sc0 src table tb unless { src_conn_rate(ta) eq 0 }\n", i*2+1, 4000+i*2+1)
			}
			return sb.String()
		}
		for _, pairs := range []int{1, 4, 8} {
			cfg := buildCyclicPairs(pairs) + `frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(ta) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`
			fpCyc, _, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/l19_cycle_%d.cfg", pairs), []byte(cfg), 4*1024*1024)
			assertCredit(t, fmt.Sprintf("cycle_%d", pairs), fpCyc, false)
		}

		// 4. Shared verification budget must not make legitimate credit declaration-order dependent.
		const condSpare = `frontend conditional
  bind 127.0.0.1:8100
  http-request track-sc0 src table spare unless { src_conn_rate(ta) eq 0 }
`
		const uncondSpare = `frontend seed
  bind 127.0.0.1:8090
  http-request track-sc0 src table spare
`
		fpOrdA1, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l19_ordA_cond_first.cfg",
			[]byte(buildCyclicPairs(4)+l19Consumer+condSpare+uncondSpare), 4*1024*1024)
		assertCredit(t, "ordA_cond_first", fpOrdA1, true)
		fpOrdA2, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l19_ordA_uncond_first.cfg",
			[]byte(buildCyclicPairs(4)+l19Consumer+uncondSpare+condSpare), 4*1024*1024)
		assertCredit(t, "ordA_uncond_first", fpOrdA2, true)

		buildAcyclicShared := func(distinctPaths, includeSeed, seedFirst bool) []byte {
			var sb strings.Builder
			sb.WriteString(l19Consumer)
			if includeSeed && seedFirst {
				sb.WriteString(uncondSpare)
			}
			for i := 0; i < 256; i++ {
				if distinctPaths {
					fmt.Fprintf(&sb, "frontend cand%d\n  bind 127.0.0.1:%d\n  use_backend fill if { path /a%d }\n", i, 5000+i, i)
				} else {
					fmt.Fprintf(&sb, "frontend cand%d\n  bind 127.0.0.1:%d\n  use_backend fill if { path /a }\n", i, 5000+i)
				}
			}
			sb.WriteString("backend fill\n")
			for i := 0; i < 256; i++ {
				fmt.Fprintf(&sb, "  http-request set-header X-H-%d val\n", i)
			}
			sb.WriteString("  http-request track-sc0 src table spare if { path /b }\n")
			if includeSeed && !seedFirst {
				sb.WriteString(uncondSpare)
			}
			return []byte(sb.String())
		}
		fpOrdBBefore, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l19_ordB_before.cfg", buildAcyclicShared(false, true, true), 10*1024*1024)
		assertCredit(t, "ordB_before", fpOrdBBefore, true)
		fpOrdBAfter, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l19_ordB_after.cfg", buildAcyclicShared(false, true, false), 10*1024*1024)
		assertCredit(t, "ordB_after", fpOrdBAfter, true)
		fpOrdBNoSeed, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l19_ordB_noseed.cfg", buildAcyclicShared(false, false, false), 10*1024*1024)
		assertCredit(t, "ordB_noseed", fpOrdBNoSeed, false)
		fpOrdBDistinctAfter, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l19_ordB_distinct_after.cfg", buildAcyclicShared(true, true, false), 10*1024*1024)
		assertCredit(t, "ordB_distinct_after", fpOrdBDistinctAfter, true)

		// 5. Dynamic candidate indexing must stay O(N) instead of eagerly building N^2 associations.
		buildDynFanout := func(n int) []byte {
			var sb strings.Builder
			sb.WriteString("frontend shop\n  bind *:8080\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n")
			sb.WriteString("  http-request track-sc0 src\n  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
			for i := 0; i < n; i++ {
				fmt.Fprintf(&sb, "frontend seed%d\n  bind 127.0.0.1:%d\n  use_backend %%[req.hdr(X-Pool)]\n", i, 4000+i)
				fmt.Fprintf(&sb, "backend pool%d\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n  http-request track-sc0 src\n", i)
			}
			return []byte(sb.String())
		}
		fpDyn256, allocDyn256, _ := loop19MeasureAlloc(t, pol, "haproxy/l19_dyn_fanout_256.cfg", buildDynFanout(256), 10*1024*1024)
		assertCredit(t, "dyn_fanout_256", fpDyn256, true)
		fpDyn1024, allocDyn1024, _ := loop19MeasureAlloc(t, pol, "haproxy/l19_dyn_fanout_1024.cfg", buildDynFanout(1024), 20*1024*1024)
		assertCredit(t, "dyn_fanout_1024", fpDyn1024, true)
		if allocDyn256 > 0 {
			ratio := float64(allocDyn1024) / float64(allocDyn256)
			t.Logf("l19 dyn fanout alloc: n=256 %.2f MiB -> n=1024 %.2f MiB (ratio=%.2fx)",
				float64(allocDyn256)/(1<<20), float64(allocDyn1024)/(1<<20), ratio)
			if ratio > 6.0 {
				t.Fatalf("l19 dyn fanout allocation grew super-linearly: %.2fx (%.2f -> %.2f MiB)",
					ratio, float64(allocDyn256)/(1<<20), float64(allocDyn1024)/(1<<20))
			}
		}
	})

	t.Run("loop20_dpllt_exact_str_missing_format_tier_fairness_and_expr_alloc", func(t *testing.T) {
		assertCredit := func(t *testing.T, name string, fp model.FilePosture, want bool) {
			t.Helper()
			wantFindings := 1
			if want {
				wantFindings = 0
			}
			gotFindings := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF)
			if fp.Hardening.HasWAFOrRateLimit != want || gotFindings != wantFindings {
				t.Fatalf("%s: got HasWAF=%v findings=%d, want HasWAF=%v findings=%d (all=%+v)",
					name, fp.Hardening.HasWAFOrRateLimit, gotFindings, want, wantFindings, fp.Findings)
			}
		}

		const l20Consumer = `defaults
  mode http
backend spare
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
frontend shop
  bind *:8080
  stick-table type ip size 50k expire 1m store http_req_rate(5s)
  http-request track-sc0 src
  http-request allow if { src_conn_rate(spare) eq 0 }
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }
`

		seqStr := func(n int, tmpl string) string {
			var sb strings.Builder
			for i := 0; i < n; i++ {
				fmt.Fprintf(&sb, tmpl, i)
			}
			return sb.String()
		}

		// 1. Pattern-order independence on feasible overlapping exact-string lists (direct and cross-rule).
		for _, n := range []int{128, 512} {
			shared := fmt.Sprintf("/x%d", n-1)
			second := "{ path" + seqStr(n-1, " /z%d") + " " + shared + " }"
			firstSharedLast := "{ path" + seqStr(n, " /x%d") + " }"
			firstSharedFirst := "{ path " + shared + seqStr(n-1, " /x%d") + " }"

			for _, orderCase := range []struct {
				label string
				first string
			}{
				{"shared_first", firstSharedFirst},
				{"shared_last", firstSharedLast},
			} {
				directCfg := fmt.Sprintf("defaults\n  mode http\nfrontend shop\n  bind *:8080\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n  http-request track-sc0 src if %s %s\n  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n",
					orderCase.first, second)
				fpDirect, _, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/l20_perm_direct_%d_%s.cfg", n, orderCase.label), []byte(directCfg), 10*1024*1024)
				assertCredit(t, fmt.Sprintf("perm_direct_%d_%s", n, orderCase.label), fpDirect, true)

				crossCfg := l20Consumer + fmt.Sprintf("frontend seed\n  bind 127.0.0.1:8090\n  use_backend worker if %s\nbackend worker\n  http-request track-sc0 src table spare if %s\n  server one 127.0.0.1:9001\n",
					orderCase.first, second)
				fpCross, _, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/l20_perm_cross_%d_%s.cfg", n, orderCase.label), []byte(crossCfg), 10*1024*1024)
				assertCredit(t, fmt.Sprintf("perm_cross_%d_%s", n, orderCase.label), fpCross, true)
			}

			disjointSecond := "{ path" + seqStr(n, " /z%d") + " }"
			crossDisjoint := l20Consumer + fmt.Sprintf("frontend seed\n  bind 127.0.0.1:8090\n  use_backend worker if %s\nbackend worker\n  http-request track-sc0 src table spare if %s\n  server one 127.0.0.1:9001\n",
				firstSharedLast, disjointSecond)
			fpDisjCross, _ := scanner.ScanFileBytes(fmt.Sprintf("haproxy/l20_disj_cross_%d.cfg", n), []byte(crossDisjoint), pol, nil)
			assertCredit(t, fmt.Sprintf("disj_cross_%d", n), fpDisjCross, false)
		}

		// Negated superset exact-string short-circuit must still shadow tracked subset, while disjoint allows credit.
		negShadowed := "frontend shop\n  bind *:8080\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n" +
			"  http-request allow if { path" + seqStr(16, " /x%d") + " }\n" +
			"  http-request track-sc0 src if { path /x1 }\n" +
			"  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n"
		fpNegShad, _ := scanner.ScanFileBytes("haproxy/l20_neg_shadowed.cfg", []byte(negShadowed), pol, nil)
		assertCredit(t, "neg_shadowed", fpNegShad, false)

		negDisjoint := "frontend shop\n  bind *:8080\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n" +
			"  http-request allow if { path" + seqStr(16, " /x%d") + " }\n" +
			"  http-request track-sc0 src if { path /y }\n" +
			"  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n"
		fpNegDisj, _ := scanner.ScanFileBytes("haproxy/l20_neg_disjoint.cfg", []byte(negDisjoint), pol, nil)
		assertCredit(t, "neg_disjoint", fpNegDisj, true)

		// 2. Single feasible 4,096 and 8,192 pattern predicates (direct and cross-rule) must credit.
		for _, n := range []int{4096, 8192} {
			pred := "{ path" + seqStr(n, " /x%d") + " }"
			directSingle := fmt.Sprintf("defaults\n  mode http\nfrontend shop\n  bind *:8080\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n  http-request track-sc0 src if %s\n  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n", pred)
			fpSingle, _, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/l20_single_%d.cfg", n), []byte(directSingle), 30*1024*1024)
			assertCredit(t, fmt.Sprintf("single_%d", n), fpSingle, true)

			crossOverlap := l20Consumer + fmt.Sprintf("frontend seed\n  bind 127.0.0.1:8090\n  use_backend worker if %s\nbackend worker\n  http-request track-sc0 src table spare if { path /x1 }\n  server one 127.0.0.1:9001\n", pred)
			fpCrossOvlp, _, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/l20_cross_overlap_%d.cfg", n), []byte(crossOverlap), 30*1024*1024)
			assertCredit(t, fmt.Sprintf("cross_overlap_%d", n), fpCrossOvlp, true)
		}

		// 3. Constant-folded missing backend must fall back to default_backend and stop later use_backend rules.
		missingFmtCases := []struct {
			name string
			tail string
			want bool
		}{
			{
				name: "str_concat_miss_fallback_credit",
				want: true,
				tail: `frontend seed
  bind 127.0.0.1:8090
  use_backend %[str(mi)]%[str(ss)]
  default_backend fill
backend fill
  http-request track-sc0 src table spare
`,
			},
			{
				name: "str_suffix_pool_miss_fallback_credit",
				want: true,
				tail: `frontend seed
  bind 127.0.0.1:8090
  use_backend %[str(miss)]_pool
  default_backend fill
backend fill
  http-request track-sc0 src table spare
`,
			},
			{
				name: "str_lower_miss_fallback_credit",
				want: true,
				tail: `frontend seed
  bind 127.0.0.1:8090
  use_backend %[str(MISS),lower]
  default_backend fill
backend fill
  http-request track-sc0 src table spare
`,
			},
			{
				name: "empty_str_fallback_credit",
				want: true,
				tail: `frontend seed
  bind 127.0.0.1:8090
  use_backend %[str()]
  default_backend fill
backend fill
  http-request track-sc0 src table spare
`,
			},
			{
				name: "str_concat_miss_present_nonwriter_reject",
				want: false,
				tail: `frontend seed
  bind 127.0.0.1:8090
  use_backend %[str(mi)]%[str(ss)]
  default_backend fill
backend miss
  server one 127.0.0.1:9001
backend fill
  http-request track-sc0 src table spare
`,
			},
			{
				name: "str_concat_miss_stops_later_use_backend_reject",
				want: false,
				tail: `frontend seed
  bind 127.0.0.1:8090
  use_backend %[str(mi)]%[str(ss)]
  use_backend fill
backend fill
  http-request track-sc0 src table spare
`,
			},
		}
		for _, tc := range missingFmtCases {
			t.Run("missing_fmt_"+tc.name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("haproxy/l20_"+tc.name+".cfg", []byte(l20Consumer+tc.tail), pol, nil)
				assertCredit(t, tc.name, fp, tc.want)
				fpSC, _ := scanner.ScanFileBytes("haproxy/l20_sc_"+tc.name+".cfg",
					[]byte(strings.ReplaceAll(l20Consumer, "src_conn_rate(spare)", "sc_conn_rate(0,spare)")+tc.tail), pol, nil)
				assertCredit(t, tc.name+"_sc", fpSC, tc.want)
			})
		}

		// 4. Candidate-tier scheduling must not starve inexpensive static or dynamic writers.
		const indStatic = "frontend seed\n  bind 127.0.0.1:8090\n  default_backend independent\nbackend independent\n  http-request track-sc0 src table spare\n"
		buildTierReproA := func(includeSeed, seedFirst bool) []byte {
			var sb strings.Builder
			sb.WriteString(l20Consumer)
			if includeSeed && seedFirst {
				sb.WriteString(indStatic)
			}
			for i := 0; i < 256; i++ {
				fmt.Fprintf(&sb, "frontend cand%d\n  bind 127.0.0.1:%d\n  http-request deny if { path /a }\n  http-request track-sc0 src table spare if { path /a }\n  default_backend fill\n", i, 5000+i)
			}
			sb.WriteString("backend fill\n")
			for i := 0; i < 256; i++ {
				fmt.Fprintf(&sb, "  http-request set-header X-H-%d val\n", i)
			}
			sb.WriteString("  http-request track-sc0 src table spare if { path /a }\n")
			if includeSeed && !seedFirst {
				sb.WriteString(indStatic)
			}
			return []byte(sb.String())
		}
		fpTierAFirst, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l20_tierA_seed_first.cfg", buildTierReproA(true, true), 5*1024*1024)
		assertCredit(t, "tierA_seed_first", fpTierAFirst, true)
		fpTierALast, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l20_tierA_seed_last.cfg", buildTierReproA(true, false), 5*1024*1024)
		assertCredit(t, "tierA_seed_last", fpTierALast, true)
		fpTierANoSeed, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l20_tierA_noseed.cfg", buildTierReproA(false, false), 30*1024*1024)
		assertCredit(t, "tierA_noseed", fpTierANoSeed, false)

		buildTierReproB := func(condDyn, seedFirst bool) []byte {
			var sb strings.Builder
			sb.WriteString(l20Consumer)
			seed := "frontend seed\n  bind 127.0.0.1:8090\n  use_backend %[req.hdr(X-Pool)]\nbackend independent\n  http-request track-sc0 src table spare\n"
			if condDyn {
				seed = "frontend seed\n  bind 127.0.0.1:8090\n  use_backend %[req.hdr(X-Pool)] if { path /ok }\nbackend independent\n  http-request track-sc0 src table spare\n"
			}
			if seedFirst {
				sb.WriteString(seed)
			}
			for i := 0; i < 256; i++ {
				fmt.Fprintf(&sb, "frontend cand%d\n  bind 127.0.0.1:%d\n  use_backend fill if { path /a%d }\n", i, 6000+i, i)
			}
			sb.WriteString("backend fill\n")
			for i := 0; i < 256; i++ {
				fmt.Fprintf(&sb, "  http-request set-header X-H-%d val\n", i)
			}
			sb.WriteString("  http-request track-sc0 src table spare if { path /b }\n")
			if !seedFirst {
				sb.WriteString(seed)
			}
			return []byte(sb.String())
		}
		fpTierBUncondFirst, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l20_tierB_uncond_first.cfg", buildTierReproB(false, true), 5*1024*1024)
		assertCredit(t, "tierB_uncond_first", fpTierBUncondFirst, true)
		fpTierBUncondLast, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l20_tierB_uncond_last.cfg", buildTierReproB(false, false), 5*1024*1024)
		assertCredit(t, "tierB_uncond_last", fpTierBUncondLast, true)
		fpTierBCondFirst, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l20_tierB_cond_first.cfg", buildTierReproB(true, true), 15*1024*1024)
		assertCredit(t, "tierB_cond_first", fpTierBCondFirst, true)

		// 5. Backend expression folding must concatenate in O(N) without quadratic string copies.
		buildExprHdrFold := func(n int) []byte {
			return []byte(l20Consumer +
				"frontend seed\n  bind 127.0.0.1:8090\n  http-request set-header X-Pool " +
				strings.Repeat("x", 512) + "\n  use_backend " +
				strings.Repeat("%[req.hdr(X-Pool)]", n) +
				"\nbackend fill\n  http-request track-sc0 src table spare\n")
		}
		fpExprHdr128, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l20_expr_hdr_128.cfg", buildExprHdrFold(128), 2*1024*1024)
		assertCredit(t, "expr_hdr_128", fpExprHdr128, false)
		fpExprHdr512, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l20_expr_hdr_512.cfg", buildExprHdrFold(512), 2*1024*1024)
		assertCredit(t, "expr_hdr_512", fpExprHdr512, false)

		buildExprConstFold := func(n int) []byte {
			return []byte("frontend shop\n  bind *:8080\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n  http-request track-sc0 src\n  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n" +
				"frontend other\n  bind 127.0.0.1:8090\n  use_backend " + strings.Repeat("%[str(a)]", n) + "\n")
		}
		fpExprConst2048, allocConst2048, _ := loop19MeasureAlloc(t, pol, "haproxy/l20_expr_const_2048.cfg", buildExprConstFold(2048), 5*1024*1024)
		assertCredit(t, "expr_const_2048", fpExprConst2048, true)
		fpExprConst8192, allocConst8192, _ := loop19MeasureAlloc(t, pol, "haproxy/l20_expr_const_8192.cfg", buildExprConstFold(8192), 5*1024*1024)
		assertCredit(t, "expr_const_8192", fpExprConst8192, true)
		if allocConst2048 > 0 {
			ratio := float64(allocConst8192) / float64(allocConst2048)
			t.Logf("l20 const expr fold alloc: n=2048 %.2f MiB -> n=8192 %.2f MiB (ratio=%.2fx)",
				float64(allocConst2048)/(1<<20), float64(allocConst8192)/(1<<20), ratio)
			if ratio > 6.0 {
				t.Fatalf("l20 const expr fold grew super-linearly: %.2fx (%.2f -> %.2f MiB)",
					ratio, float64(allocConst2048)/(1<<20), float64(allocConst8192)/(1<<20))
			}
		}
	})

	t.Run("loop21_theory_prop_local_unknown_listen_target_partial_cache_and_negfold", func(t *testing.T) {
		assertCredit := func(t *testing.T, label string, fp model.FilePosture, wantCredit bool) {
			t.Helper()
			gotRule := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF)
			if wantCredit {
				if gotRule != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("%s: expected credit, got findings=%+v state=%+v", label, fp.Findings, fp.Hardening)
				}
			} else if gotRule != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("%s: expected rejection, got findings=%+v state=%+v", label, fp.Findings, fp.Hardening)
			}
		}

		const l21Consumer = "defaults\n  mode http\n\nbackend spare\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n\n" +
			"frontend shop\n  bind *:8080\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n  http-request track-sc0 src\n" +
			"  http-request allow if { src_conn_rate(spare) eq 0 }\n  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n\n"

		// 1. Exact-string disjunction ordering independence (cross-rule, multi-pattern, >64 smallest, direct, negative subsumption).
		buildDisjCross := func(n int, order string, multiPat, largeTarget bool) []byte {
			alts := make([]string, 0, n+1)
			mkPat := func(s string, i int) string {
				if multiPat {
					return fmt.Sprintf("{ path %s /z%d }", s, i)
				}
				return fmt.Sprintf("{ path %s }", s)
			}
			for i := 0; i < n; i++ {
				alts = append(alts, mkPat(fmt.Sprintf("/w%d", i), i))
			}
			switch order {
			case "first":
				alts = append([]string{mkPat("/ok", n)}, alts...)
			case "last":
				alts = append(alts, mkPat("/ok", n))
			case "disjoint":
				alts = append(alts, mkPat("/none", n))
			}
			var targetSB strings.Builder
			targetSB.WriteString("/ok /other")
			if largeTarget {
				for i := 0; i < 126; i++ {
					fmt.Fprintf(&targetSB, " /p%d", i)
				}
			}
			return []byte(l21Consumer +
				fmt.Sprintf("frontend seed\n  bind 127.0.0.1:8090\n  use_backend fill if %s\n", strings.Join(alts, " or ")) +
				fmt.Sprintf("backend fill\n  http-request track-sc0 src table spare if { path %s }\n", targetSB.String()))
		}
		for _, n := range []int{256, 512} {
			for _, order := range []string{"first", "last", "disjoint"} {
				fp, _, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/l21_disj_%d_%s.cfg", n, order), buildDisjCross(n, order, false, false), 5*1024*1024)
				assertCredit(t, fmt.Sprintf("disj_%d_%s", n, order), fp, order != "disjoint")
			}
		}
		fpMultiLast, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_disj_multi_last.cfg", buildDisjCross(256, "last", true, false), 5*1024*1024)
		assertCredit(t, "disj_multi_last", fpMultiLast, true)
		fpMultiDisj, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_disj_multi_disj.cfg", buildDisjCross(256, "disjoint", true, false), 5*1024*1024)
		assertCredit(t, "disj_multi_disj", fpMultiDisj, false)
		fpLargeTgtLast, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_disj_large_tgt_last.cfg", buildDisjCross(256, "last", false, true), 5*1024*1024)
		assertCredit(t, "disj_large_tgt_last", fpLargeTgtLast, true)

		buildDirectDisj := func(lastShared bool) []byte {
			var alts []string
			for i := 0; i < 256; i++ {
				alts = append(alts, fmt.Sprintf("{ path /w%d }", i))
			}
			if lastShared {
				alts = append(alts, "{ path /ok }")
			} else {
				alts = append(alts, "{ path /none }")
			}
			return []byte("defaults\n  mode http\nfrontend pub\n  bind *:80\n" +
				"  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n" +
				"  http-request deny deny_status 403 unless { path /ok /other }\n" +
				"  http-request track-sc0 src if " + strings.Join(alts, " or ") + "\n" +
				"  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
		}
		fpDirLast, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_direct_disj_last.cfg", buildDirectDisj(true), 5*1024*1024)
		assertCredit(t, "direct_disj_last", fpDirLast, true)
		fpDirDisj, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_direct_disj_none.cfg", buildDirectDisj(false), 5*1024*1024)
		assertCredit(t, "direct_disj_none", fpDirDisj, false)

		buildNegSubsumed := func(n int, order string, ci bool) []byte {
			flag := ""
			if ci {
				flag = "-i "
			}
			var blkSB strings.Builder
			alts := make([]string, 0, n+1)
			for i := 0; i < n; i++ {
				fmt.Fprintf(&blkSB, " /w%d", i)
				alts = append(alts, fmt.Sprintf("{ path %s/w%d }", flag, i))
			}
			switch order {
			case "first":
				alts = append([]string{fmt.Sprintf("{ path %s/ok }", flag)}, alts...)
			case "last":
				alts = append(alts, fmt.Sprintf("{ path %s/ok }", flag))
			case "disjoint":
				alts = append(alts, fmt.Sprintf("{ path %s/w0 }", flag))
			}
			return []byte("defaults\n  mode http\nfrontend pub\n  bind *:80\n" +
				"  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n" +
				"  http-request allow if { path " + flag + strings.TrimPrefix(blkSB.String(), " ") + " }\n" +
				"  http-request track-sc0 src if " + strings.Join(alts, " or ") + "\n" +
				"  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
		}
		for _, n := range []int{256, 384, 512, 768} {
			for _, order := range []string{"first", "last", "disjoint"} {
				fpNegSub, _, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/l21_neg_sub_%d_%s.cfg", n, order), buildNegSubsumed(n, order, false), 8*1024*1024)
				assertCredit(t, fmt.Sprintf("neg_sub_%d_%s", n, order), fpNegSub, order != "disjoint")
			}
		}
		for _, order := range []string{"first", "last", "disjoint"} {
			fpNegSubCI, _, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/l21_neg_sub_ci_768_%s.cfg", order), buildNegSubsumed(768, order, true), 8*1024*1024)
			assertCredit(t, fmt.Sprintf("neg_sub_ci_768_%s", order), fpNegSubCI, order != "disjoint")
		}

		// 2. SAT-local exhaustion does NOT halt subsequent independent candidates.
		buildLocalUnknown := func(numDistractors int, includeGood, goodFirst bool) []byte {
			var alts []string
			for i := 0; i < numDistractors; i++ {
				alts = append(alts, fmt.Sprintf("{ path /w%d }", i))
			}
			alts = append(alts, "{ path /none }")
			seedSec := fmt.Sprintf("frontend seed\n  bind 127.0.0.1:8090\n  use_backend bad if %s\nbackend bad\n  http-request track-sc0 src table spare if { path /ok /other }\n",
				strings.Join(alts, " or "))
			goodSec := "frontend good\n  bind 127.0.0.1:8191\n  use_backend fill if { method GET }\nbackend fill\n  http-request track-sc0 src table spare\n"
			if !includeGood {
				return []byte(l21Consumer + seedSec)
			}
			if goodFirst {
				return []byte(l21Consumer + goodSec + seedSec)
			}
			return []byte(l21Consumer + seedSec + goodSec)
		}
		fpLoc4096After, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_local_4096_after.cfg", buildLocalUnknown(4096, true, false), 15*1024*1024)
		assertCredit(t, "local_4096_after", fpLoc4096After, true)
		fpLoc4096Before, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_local_4096_before.cfg", buildLocalUnknown(4096, true, true), 15*1024*1024)
		assertCredit(t, "local_4096_before", fpLoc4096Before, true)
		fpLoc4096Alone, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_local_4096_alone.cfg", buildLocalUnknown(4096, false, false), 15*1024*1024)
		assertCredit(t, "local_4096_alone", fpLoc4096Alone, false)
		fpLoc256After, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_local_256_after.cfg", buildLocalUnknown(256, true, false), 5*1024*1024)
		assertCredit(t, "local_256_after", fpLoc256After, true)

		// 3. Formatted route resolving to an existing `listen` target must NOT fall back to default_backend.
		for _, expr := range []string{"%[str(mi)]%[str(ss)]", "%[str(MISS),lower]", "%[str(miss)]"} {
			for _, secKind := range []string{"frontend", "listen"} {
				for _, rateCase := range []struct {
					fetch string
					store string
				}{
					{"src_conn_rate(spare)", "http_req_rate(5s)"},
					{"src_http_req_rate(spare)", "conn_rate(5s)"},
				} {
					for _, tgtKind := range []string{"listen", "backend", "frontend", "none"} {
						consumer := fmt.Sprintf("defaults\n  mode http\n\nbackend spare\n  stick-table type ip size 50k expire 1m store %s\n\n"+
							"%s shop\n  bind *:8080\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n  http-request track-sc0 src\n"+
							"  http-request allow if { %s eq 0 }\n  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n\n", rateCase.store, secKind, rateCase.fetch)
						seed := fmt.Sprintf("frontend seed\n  bind 127.0.0.1:8090\n  use_backend %s\n  default_backend fill\n\nbackend fill\n  http-request track-sc0 src table spare\n\n", expr)
						extra := ""
						switch tgtKind {
						case "listen":
							extra = "listen miss\n  bind 127.0.0.1:9191\n  server chosen 127.0.0.1:9001\n"
						case "backend":
							extra = "backend miss\n  server chosen 127.0.0.1:9001\n"
						case "frontend":
							extra = "frontend miss\n  bind 127.0.0.1:9192\n"
						}
						fp, _ := scanner.ScanFileBytes("haproxy/l21_listen_tgt.cfg", []byte(consumer+seed+extra), pol, nil)
						wantCredit := tgtKind == "frontend" || tgtKind == "none"
						assertCredit(t, fmt.Sprintf("expr=%s/%s/%s/%s", expr, secKind, rateCase.fetch, tgtKind), fp, wantCredit)
					}
				}
			}
		}
		longListenName := "very_long_listen_target_name_exceeding_fill"
		longListenCfg := l21Consumer +
			fmt.Sprintf("frontend seed\n  bind 127.0.0.1:8090\n  http-request set-header X-Pool %s\n  use_backend %%[req.hdr(X-Pool)]\n  default_backend fill\nbackend fill\n  http-request track-sc0 src table spare\nlisten %s\n  bind 127.0.0.1:9193\n  server s1 127.0.0.1:9002\n", longListenName, longListenName)
		fpLongListen, _ := scanner.ScanFileBytes("haproxy/l21_long_listen.cfg", []byte(longListenCfg), pol, nil)
		assertCredit(t, "long_listen_target", fpLongListen, false)

		// 4. Repeated partial dynamic verification must memoize and preserve Class B budget for reachable conditional writer.
		buildPartialDyn := func(n int, distinctHdr, includeFill bool) []byte {
			var sb strings.Builder
			sb.WriteString(l21Consumer)
			for i := 0; i < n; i++ {
				hdrName := "X-Pool"
				if distinctHdr {
					hdrName = fmt.Sprintf("X-Pool-%d", i)
				}
				fmt.Fprintf(&sb, "frontend f%d\n  bind 127.0.0.1:%d\n  use_backend %%[req.hdr(%s)]\n", i, 8100+i, hdrName)
			}
			sb.WriteString("backend bad\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n")
			for i := 0; i < 256; i++ {
				fmt.Fprintf(&sb, "  http-request set-header X-H-%d ok\n", i)
			}
			sb.WriteString("  http-request track-sc0 src\n  http-request track-sc0 src table spare\n")
			if includeFill {
				sb.WriteString("backend fill\n  http-request track-sc0 src table spare if { method GET }\n")
			}
			return []byte(sb.String())
		}
		fpPart128, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_partial_dyn_128.cfg", buildPartialDyn(128, false, true), 5*1024*1024)
		assertCredit(t, "partial_dyn_128", fpPart128, true)
		fpPart256, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_partial_dyn_256.cfg", buildPartialDyn(256, false, true), 5*1024*1024)
		assertCredit(t, "partial_dyn_256", fpPart256, true)
		fpPartNoFill, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_partial_dyn_128_nofill.cfg", buildPartialDyn(128, false, false), 5*1024*1024)
		assertCredit(t, "partial_dyn_128_nofill", fpPartNoFill, false)
		fpPartDistinct, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_partial_dyn_128_distinct_hdr.cfg", buildPartialDyn(128, true, true), 40*1024*1024)
		assertCredit(t, "partial_dyn_128_distinct_hdr", fpPartDistinct, true)

		// 5. Mixed CS/CI disjunctions must NOT rebuild negative fold maps repeatedly.
		buildNegFoldNum := func(n int) []byte {
			var blk, alts []string
			for i := 0; i < n; i++ {
				blk = append(blk, fmt.Sprintf("/%d", i))
			}
			for i := 0; i < n/8; i++ {
				alts = append(alts, fmt.Sprintf("{ path -i /%d }", i))
			}
			alts = append(alts, fmt.Sprintf("{ path -i /%d }", n-1))
			return []byte("defaults\n  mode http\nfrontend shop\n  bind *:8080\n" +
				"  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n" +
				"  http-request allow if { path " + strings.Join(blk, " ") + " }\n" +
				"  http-request track-sc0 src if " + strings.Join(alts, " or ") + "\n" +
				"  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
		}
		fpNF256, allocNF256, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_negfold_num_256.cfg", buildNegFoldNum(256), 2*1024*1024)
		assertCredit(t, "negfold_num_256", fpNF256, false)
		fpNF1024, allocNF1024, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_negfold_num_1024.cfg", buildNegFoldNum(1024), 3*1024*1024)
		assertCredit(t, "negfold_num_1024", fpNF1024, false)
		if allocNF256 > 0 {
			ratio := float64(allocNF1024) / float64(allocNF256)
			t.Logf("l21 negfold num alloc: 256=%.2f MiB -> 1024=%.2f MiB (ratio=%.2fx)",
				float64(allocNF256)/(1<<20), float64(allocNF1024)/(1<<20), ratio)
			if ratio > 6.0 {
				t.Fatalf("l21 negfold num grew super-linearly: %.2fx", ratio)
			}
		}

		buildNegFoldAlpha := func(bothCases bool) []byte {
			var blk, alts []string
			for i := 0; i < 512; i++ {
				blk = append(blk, fmt.Sprintf("/a%d", i))
				if bothCases {
					blk = append(blk, fmt.Sprintf("/A%d", i))
				}
			}
			for i := 0; i < 64; i++ {
				alts = append(alts, fmt.Sprintf("{ path -i /a%d }", i))
			}
			alts = append(alts, "{ path -i /a511 }")
			return []byte("defaults\n  mode http\nfrontend shop\n  bind *:8080\n" +
				"  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n" +
				"  http-request allow if { path " + strings.Join(blk, " ") + " }\n" +
				"  http-request track-sc0 src if " + strings.Join(alts, " or ") + "\n" +
				"  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
		}
		fpNFAlphaBlk, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_negfold_alpha_both.cfg", buildNegFoldAlpha(true), 5*1024*1024)
		assertCredit(t, "negfold_alpha_both", fpNFAlphaBlk, false)
		fpNFAlphaOpen, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l21_negfold_alpha_lower.cfg", buildNegFoldAlpha(false), 5*1024*1024)
		assertCredit(t, "negfold_alpha_lower", fpNFAlphaOpen, true)

		// 6. CPU nit: maxBackendNameLen is precomputed once instead of traversing backends per section.
		buildManyBackends := func(n int) []byte {
			var sb strings.Builder
			sb.WriteString("defaults\n  mode http\n")
			for i := 0; i < n; i++ {
				fmt.Fprintf(&sb, "frontend fe%d\n  bind *:%d\n  stick-table type ip size 10k expire 1m store http_req_rate(5s)\n  http-request track-sc0 src\n  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n", i, 10000+i)
				fmt.Fprintf(&sb, "backend be%d\n  server s1 127.0.0.1:9001\n", i)
			}
			return []byte(sb.String())
		}
		fpCPU512, _, elapsed512 := loop19MeasureAlloc(t, pol, "haproxy/l21_cpu_512.cfg", buildManyBackends(512), 30*1024*1024)
		assertCredit(t, "cpu_512", fpCPU512, true)
		fpCPU2048, _, elapsed2048 := loop19MeasureAlloc(t, pol, "haproxy/l21_cpu_2048.cfg", buildManyBackends(2048), 90*1024*1024)
		assertCredit(t, "cpu_2048", fpCPU2048, true)
		t.Logf("l21 public+unrelated backends CPU/wall: 512=%v, 2048=%v", elapsed512, elapsed2048)
	})

	t.Run("loop22_scheduler_interleave_and_bounded_dpllt_prop", func(t *testing.T) {
		assertCredit := func(t *testing.T, label string, fp model.FilePosture, wantCredit bool) {
			t.Helper()
			gotRule := loop19EdgeCountRule(fp.Findings, policy.RuleHardeningWAF)
			if wantCredit {
				if gotRule != 0 || !fp.Hardening.HasWAFOrRateLimit {
					t.Fatalf("%s: expected credit, got findings=%+v state=%+v", label, fp.Findings, fp.Hardening)
				}
			} else if gotRule != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("%s: expected rejection, got findings=%+v state=%+v", label, fp.Findings, fp.Hardening)
			}
		}

		const l22Consumer = "defaults\n  mode http\n\nbackend spare\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n\n" +
			"frontend shop\n  bind *:8080\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n  http-request track-sc0 src\n" +
			"  http-request allow if { src_conn_rate(spare) eq 0 }\n  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n\n"

		// 1. Loop 22 #1A: Class B must NOT starve resumed Class A dynamic writers.
		buildSchedDyn := func(nA int, includeOK bool) []byte {
			var sb strings.Builder
			sb.WriteString(l22Consumer)
			for i := 0; i < nA; i++ {
				fmt.Fprintf(&sb, "frontend a%d\n  bind 127.0.0.1:%d\n  use_backend bad_%%[req.hdr(X-Pool-%d)]\n", i, 9000+i, i)
			}
			if includeOK {
				sb.WriteString("frontend seed\n  bind 127.0.0.1:8090\n  use_backend ok_%[req.hdr(X-Pool)]\n")
			}
			sb.WriteString("backend bad_one\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n")
			for i := 0; i < 256; i++ {
				fmt.Fprintf(&sb, "  http-request set-header X-H-%d ok\n", i)
			}
			sb.WriteString("  http-request track-sc0 src\n  http-request track-sc0 src table spare\n")
			sb.WriteString("backend ok_one\n  http-request track-sc0 src table spare\n")
			sb.WriteString("backend fill\n  http-request track-sc0 src table spare if { method GET }\n")
			return []byte(sb.String())
		}
		for _, nA := range []int{64, 80, 96} {
			fpOK, _, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/l22_sched_dyn_%d_ok.cfg", nA), buildSchedDyn(nA, true), 15*1024*1024)
			assertCredit(t, fmt.Sprintf("sched_dyn_%d_ok", nA), fpOK, true)
		}
		fpSchedDynNoOK, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l22_sched_dyn_64_no_ok.cfg", buildSchedDyn(64, false), 15*1024*1024)
		assertCredit(t, "sched_dyn_64_no_ok", fpSchedDynNoOK, false)

		// 2. Loop 22 #1B + Neon #2A: Compact4B_v2 (Class B before Class A) & static t1 vs t4.
		buildCompact4Bv2 := func(includeGoodA bool) []byte {
			var sb strings.Builder
			sb.WriteString(l22Consumer)
			for i := 0; i < 80; i++ {
				fmt.Fprintf(&sb, "frontend fb%d\n  bind 127.0.0.1:%d\n  use_backend bad%%[req.hdr(X-B-%d)] if { method POST }\n", i, 8100+i, i)
			}
			for i := 0; i < 70; i++ {
				fmt.Fprintf(&sb, "frontend fa%d\n  bind 127.0.0.1:%d\n  use_backend bad%%[req.hdr(X-A-%d)]\n", i, 8300+i, i)
			}
			if includeGoodA {
				sb.WriteString("frontend goodA\n  bind 127.0.0.1:8999\n  use_backend fill_%[req.hdr(X-Good)]\n")
			}
			sb.WriteString("backend bad_one\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n")
			for i := 0; i < 256; i++ {
				fmt.Fprintf(&sb, "  http-request set-header X-H-%d ok\n", i)
			}
			sb.WriteString("  http-request track-sc0 src\n  http-request track-sc0 src table spare\n")
			sb.WriteString("backend fill_a\n  http-request track-sc0 src table spare\n")
			return []byte(sb.String())
		}
		fpC4B, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l22_compact4b_v2_ok.cfg", buildCompact4Bv2(true), 20*1024*1024)
		assertCredit(t, "compact4b_v2_ok", fpC4B, true)
		fpC4BNo, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l22_compact4b_v2_no.cfg", buildCompact4Bv2(false), 20*1024*1024)
		assertCredit(t, "compact4b_v2_no", fpC4BNo, false)

		buildStaticT1vsT4 := func(nA int) []byte {
			var sb strings.Builder
			sb.WriteString(l22Consumer)
			for i := 0; i < nA; i++ {
				fmt.Fprintf(&sb, "frontend fa%d\n  bind 127.0.0.1:%d\n  default_backend bad_one\n", i, 9000+i)
			}
			sb.WriteString("frontend goodA\n  bind 127.0.0.1:8999\n  default_backend ok_one\n")
			for i := 0; i < 80; i++ {
				fmt.Fprintf(&sb, "frontend fb%d\n  bind 127.0.0.1:%d\n  use_backend bad_one if { path /c%d }\n", i, 9500+i, i)
			}
			sb.WriteString("backend bad_one\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n")
			for i := 0; i < 256; i++ {
				fmt.Fprintf(&sb, "  http-request set-header X-H-%d ok\n", i)
			}
			sb.WriteString("  http-request track-sc0 src\n  http-request track-sc0 src table spare\n")
			sb.WriteString("backend ok_one\n  http-request track-sc0 src table spare\n")
			return []byte(sb.String())
		}
		for _, nA := range []int{64, 100} {
			fpSt, _, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/l22_static_t1_t4_%d.cfg", nA), buildStaticT1vsT4(nA), 25*1024*1024)
			assertCredit(t, fmt.Sprintf("static_t1_t4_%d", nA), fpSt, true)
		}

		// 3. Neon #2B: Unreachable t0 direct writers must not block t1[0] or exhaust Class A.
		buildT0StarveT1 := func(nT0 int) []byte {
			var sb strings.Builder
			sb.WriteString(l22Consumer)
			for i := 0; i < nT0; i++ {
				fmt.Fprintf(&sb, "frontend ft0_%d\n  bind 127.0.0.1:%d\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n", i, 10000+i)
				for h := 0; h < 256; h++ {
					fmt.Fprintf(&sb, "  http-request set-header X-H-%d ok\n", h)
				}
				sb.WriteString("  http-request track-sc0 src\n  http-request track-sc0 src table spare\n")
			}
			sb.WriteString("frontend goodT1_0\n  bind 127.0.0.1:8999\n  default_backend ok_one\n")
			for i := 0; i < 80; i++ {
				fmt.Fprintf(&sb, "frontend fb%d\n  bind 127.0.0.1:%d\n  use_backend bad_one if { path /c%d }\n", i, 11000+i, i)
			}
			sb.WriteString("backend bad_one\n  http-request track-sc0 src table spare if { path /only_x }\n")
			sb.WriteString("backend ok_one\n  http-request track-sc0 src table spare\n")
			return []byte(sb.String())
		}
		for _, nT0 := range []int{64, 100} {
			fpT0, _, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/l22_t0_starve_t1_%d.cfg", nT0), buildT0StarveT1(nT0), 65*1024*1024)
			assertCredit(t, fmt.Sprintf("t0_starve_t1_%d", nT0), fpT0, true)
		}

		// 4. Neon #2C: Single expensive Class A candidate must not consume all budget and starve Class B.
		buildSingleExpensiveClassA := func(dynClassA, includeFill bool) []byte {
			var sb strings.Builder
			sb.WriteString(l22Consumer)
			if dynClassA {
				sb.WriteString("frontend heavyA\n  bind 127.0.0.1:8090\n  use_backend bad_%[req.hdr(X-Pool)]\n")
			} else {
				sb.WriteString("frontend heavyA\n  bind 127.0.0.1:8090\n  default_backend bad_be\n")
			}
			sb.WriteString("frontend goodB\n  bind 127.0.0.1:8091\n  use_backend fill if { method GET }\n")
			sb.WriteString("backend bad_be\n  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n")
			for i := 0; i < 200; i++ {
				fmt.Fprintf(&sb, "  http-request track-sc0 src if { path /p%d }\n", i)
			}
			for i := 0; i < 260; i++ {
				fmt.Fprintf(&sb, "  http-request set-header X-H-%d val if { sc_http_req_rate(0) gt %d }\n", i, i+1)
			}
			sb.WriteString("  http-request track-sc0 src\n  http-request track-sc0 src table spare\n")
			if includeFill {
				sb.WriteString("backend fill\n  http-request track-sc0 src table spare if { method GET }\n")
			}
			return []byte(sb.String())
		}
		fpSingleAStatic, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l22_single_heavyA_static.cfg", buildSingleExpensiveClassA(false, true), 15*1024*1024)
		assertCredit(t, "single_heavyA_static", fpSingleAStatic, true)
		fpSingleADyn, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l22_single_heavyA_dyn.cfg", buildSingleExpensiveClassA(true, true), 15*1024*1024)
		assertCredit(t, "single_heavyA_dyn", fpSingleADyn, true)
		fpSingleANoFill, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l22_single_heavyA_nofill.cfg", buildSingleExpensiveClassA(false, false), 15*1024*1024)
		assertCredit(t, "single_heavyA_nofill", fpSingleANoFill, false)

		// 5. Loop 22 #2: Wide exact-string disjunctions with feasible first alternative must credit.
		var extra63 strings.Builder
		for j := 0; j < 63; j++ {
			fmt.Fprintf(&extra63, " /%d", j)
		}
		buildWideDisj := func(n int, firstPat string) []byte {
			alts := make([]string, 0, n+1)
			alts = append(alts, fmt.Sprintf("{ path %s }", firstPat))
			for i := 0; i < n; i++ {
				alts = append(alts, fmt.Sprintf("{ path /w%d%s }", i, extra63.String()))
			}
			return []byte(l22Consumer +
				fmt.Sprintf("frontend seed\n  bind 127.0.0.1:8090\n  use_backend fill if %s\n", strings.Join(alts, " or ")) +
				"backend fill\n  http-request track-sc0 src table spare if { path /ok /other }\n")
		}
		fpWide2048, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l22_wide_2048_64.cfg", buildWideDisj(2048, "/ok"), 140*1024*1024)
		assertCredit(t, "wide_2048_64", fpWide2048, true)
		fpWide3072, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l22_wide_3072_64.cfg", buildWideDisj(3072, "/ok"), 210*1024*1024)
		assertCredit(t, "wide_3072_64", fpWide3072, true)
		fpWideNo, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l22_wide_2048_disjoint.cfg", buildWideDisj(2048, "/no"), 140*1024*1024)
		assertCredit(t, "wide_2048_disjoint", fpWideNo, false)

		// 6. Loop 22 #3 + Neon Nit 1: Long uppercase witness must be folded once, not per CI distractor.
		sharedUpper := "/" + strings.Repeat("A", 8*1024)
		longFoldAlts := make([]string, 0, 1025)
		longFoldAlts = append(longFoldAlts, "{ path -i "+sharedUpper+" }")
		for i := 0; i < 1024; i++ {
			longFoldAlts = append(longFoldAlts, fmt.Sprintf("{ path -i /w%d }", i))
		}
		longFoldCfg := []byte(l22Consumer +
			"frontend seed\n  bind 127.0.0.1:8090\n  use_backend fill if " + strings.Join(longFoldAlts, " or ") + "\n" +
			"backend fill\n  http-request track-sc0 src table spare if { path " + sharedUpper + " }\n")
		fpLongFold, _, _ := loop19MeasureAlloc(t, pol, "haproxy/l22_long_upper_fold_1024.cfg", longFoldCfg, 12*1024*1024)
		assertCredit(t, "long_upper_fold_1024", fpLongFold, true)

		// 7. Neon #1A: 65-pattern CS target (>64) vs 256 CI singletons must be branch-order independent.
		buildCSgt64vsCI := func(order string, direct bool) []byte {
			var csPats strings.Builder
			csPats.WriteString("/ok")
			for i := 0; i < 65; i++ {
				fmt.Fprintf(&csPats, " /p%d", i)
			}
			alts := make([]string, 0, 257)
			for i := 0; i < 256; i++ {
				alts = append(alts, fmt.Sprintf("{ path -i /w%d }", i))
			}
			switch order {
			case "first":
				alts = append([]string{"{ path -i /ok }"}, alts...)
			case "last":
				alts = append(alts, "{ path -i /ok }")
			case "disjoint":
				alts = append(alts, "{ path -i /no }")
			}
			if direct {
				return []byte("defaults\n  mode http\nfrontend shop\n  bind *:8080\n" +
					"  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n" +
					"  http-request deny deny_status 403 unless { path " + csPats.String() + " }\n" +
					"  http-request track-sc0 src if " + strings.Join(alts, " or ") + "\n" +
					"  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
			}
			return []byte(l22Consumer +
				"frontend seed\n  bind 127.0.0.1:8090\n  use_backend fill if " + strings.Join(alts, " or ") + "\n" +
				"backend fill\n  http-request track-sc0 src table spare if { path " + csPats.String() + " }\n")
		}
		for _, direct := range []bool{false, true} {
			for _, order := range []string{"first", "last", "disjoint"} {
				fp, _, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/l22_cs66_ci256_dir%v_%s.cfg", direct, order), buildCSgt64vsCI(order, direct), 8*1024*1024)
				assertCredit(t, fmt.Sprintf("cs66_ci256_dir%v_%s", direct, order), fp, order != "disjoint")
			}
		}

		// 8. Neon #1B: 17-pattern alternatives must propagate cleanly in all 3 cases.
		var pad16 strings.Builder
		for j := 0; j < 16; j++ {
			fmt.Fprintf(&pad16, " /q%d", j)
		}
		build17PatCross := func(n int, order string) []byte {
			alts := make([]string, 0, n+1)
			for i := 0; i < n; i++ {
				alts = append(alts, fmt.Sprintf("{ path /w%d%s }", i, pad16.String()))
			}
			switch order {
			case "first":
				alts = append([]string{"{ path /ok" + pad16.String() + " }"}, alts...)
			case "last":
				alts = append(alts, "{ path /ok"+pad16.String()+" }")
			case "disjoint":
				alts = append(alts, "{ path /no"+pad16.String()+" }")
			}
			return []byte(l22Consumer +
				"frontend seed\n  bind 127.0.0.1:8090\n  use_backend fill if " + strings.Join(alts, " or ") + "\n" +
				"backend fill\n  http-request track-sc0 src table spare if { path -i /ok /other }\n")
		}
		for _, order := range []string{"first", "last", "disjoint"} {
			fp, _, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/l22_17pat_ci_384_%s.cfg", order), build17PatCross(384, order), 15*1024*1024)
			assertCredit(t, fmt.Sprintf("17pat_ci_384_%s", order), fp, order != "disjoint")
		}
		build17PatNegOnly := func(order string) []byte {
			var blk strings.Builder
			alts := make([]string, 0, 257)
			for i := 0; i < 256; i++ {
				fmt.Fprintf(&blk, " /w%d", i)
				alts = append(alts, fmt.Sprintf("{ path /w%d%s }", i, pad16.String()))
			}
			blk.WriteString(pad16.String())
			switch order {
			case "first":
				alts = append([]string{"{ path /ok" + pad16.String() + " }"}, alts...)
			case "last":
				alts = append(alts, "{ path /ok"+pad16.String()+" }")
			}
			return []byte("defaults\n  mode http\nfrontend shop\n  bind *:8080\n" +
				"  stick-table type ip size 50k expire 1m store http_req_rate(5s)\n" +
				"  http-request allow if { path" + blk.String() + " }\n" +
				"  http-request track-sc0 src if " + strings.Join(alts, " or ") + "\n" +
				"  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 10 }\n")
		}
		for _, order := range []string{"first", "last", "disjoint"} {
			fp, _, _ := loop19MeasureAlloc(t, pol, fmt.Sprintf("haproxy/l22_17pat_negonly_%s.cfg", order), build17PatNegOnly(order), 20*1024*1024)
			assertCredit(t, fmt.Sprintf("17pat_negonly_%s", order), fp, order != "disjoint")
		}
	})
}
